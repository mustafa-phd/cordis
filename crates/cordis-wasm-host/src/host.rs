use crate::abi::{FsWatchEvent, FsWatchEventKind, WasmEventEnvelope, encode_postcard};
use crate::error::WasmHostError;
use crate::limits::{StoreDropGuard, StoreDropTracker, WasmResourceLimits};
use crate::loader::{WasmPluginHandleSlot, WasmPluginObserver};
use cordis_core::{
    Context, CoreError, Disposable, EffectOutput, EventKey, EventOptions, Inject, SyncMode,
};
use cordis_fs::{
    DirEntry, Fs, MkdirOptions, RemoveOptions, StatOptions, WatchEventKind, WatchOptions,
    WriteOptions, WriteSource, assert_location, resolve_path,
};
use futures_util::StreamExt;
use futures_util::future::BoxFuture;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, RwLock};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{OnceCell, mpsc};
use url::Url;
use wasmtime::StoreLimits;

wasmtime::component::bindgen!({
    path: "wit/cordis-plugin.wit",
    world: "plugin",
    imports: { default: async },
    exports: { default: async },
});

/// `cordis-core` event key used for binary `postcard`-framed events emitted by
/// or delivered to WASM plugins.
pub struct WasmEvent;

impl EventKey for WasmEvent {
    const NAME: &'static str = "wasm:event";
    type Mode = SyncMode;
    type Payload = WasmEventEnvelope;
    type Output = ();
}

/// Internal shared event delivery envelope avoiding per-subscriber payload deep-copies.
#[derive(Clone)]
pub(crate) struct SharedWasmEvent {
    pub(crate) event_name: Arc<str>,
    pub(crate) payload: Arc<[u8]>,
    pub(crate) hops: u8,
}

static NEXT_STORE_ID: AtomicU64 = AtomicU64::new(1);
static ROUTER_INIT_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
const WASM_EVENT_ROUTER_SERVICE: &str = "__cordis_wasm_host::event_router";

thread_local! {
    static ACTIVE_WASM_EMIT_HOPS: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

struct HopsGuard {
    prev: u8,
}

impl HopsGuard {
    fn enter(hops: u8) -> Self {
        let prev = ACTIVE_WASM_EMIT_HOPS.with(|cell| cell.replace(hops));
        Self { prev }
    }
}

impl Drop for HopsGuard {
    fn drop(&mut self) {
        ACTIVE_WASM_EMIT_HOPS.with(|cell| cell.set(self.prev));
    }
}

fn current_wasm_emit_hops() -> u8 {
    ACTIVE_WASM_EMIT_HOPS.with(std::cell::Cell::get)
}

fn router_init_lock() -> &'static Mutex<()> {
    ROUTER_INIT_LOCK.get_or_init(|| Mutex::new(()))
}

struct TopicSubscriber {
    ref_count: usize,
    event_tx: mpsc::Sender<SharedWasmEvent>,
    observer: Option<WasmPluginObserver>,
}

#[derive(Default)]
struct TopicBucket {
    subscribers: HashMap<u64, TopicSubscriber>,
    raw_listener: Option<Disposable>,
}

/// Per-root-context topic-indexed O(1) router for WASM and native `on_raw` event deliveries.
///
/// Attaches a per-topic `EventEmitter::on_raw` listener on the root context for every active
/// WASM topic (plus a single shared `"wasm:event"` listener for legacy [`WasmEvent`] emitters),
/// indexes subscribers by topic name in a `HashMap`, deduplicates duplicate topic subscriptions
/// per plugin store, shares one `Arc<str>` + `Arc<[u8]>` event envelope across all matching
/// subscribers, and prunes empty topic buckets and listeners on unsubscribe or fiber disposal.
pub(crate) struct WasmEventRouter {
    topics: RwLock<HashMap<String, TopicBucket>>,
    shared_listener: Mutex<Option<Disposable>>,
}

impl WasmEventRouter {
    pub(crate) fn for_context(ctx: &Context) -> Result<Arc<Self>, String> {
        let root = ctx.root();
        if let Some(existing) = root.get_named::<Self>(WASM_EVENT_ROUTER_SERVICE) {
            return Ok(existing.into_inner());
        }

        let _init_guard = router_init_lock()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(existing) = root.get_named::<Self>(WASM_EVENT_ROUTER_SERVICE) {
            return Ok(existing.into_inner());
        }

        let router = Arc::new(Self {
            topics: RwLock::new(HashMap::new()),
            shared_listener: Mutex::new(None),
        });
        let _ = root
            .provide_named(WASM_EVENT_ROUTER_SERVICE, Arc::clone(&router))
            .map_err(|err| err.to_string())?;
        Ok(router)
    }

    fn ensure_listener(self: &Arc<Self>, root: &Context) -> Result<(), String> {
        let mut slot = self
            .shared_listener
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if slot.is_some() {
            return Ok(());
        }
        let router_weak = Arc::downgrade(self);
        let disposable = root
            .events()
            .on::<WasmEvent, _>(
                move |env| {
                    if let Some(router) = router_weak.upgrade() {
                        router.dispatch(env);
                    }
                    Ok::<(), CoreError>(())
                },
                EventOptions::default(),
            )
            .map_err(|err| err.to_string())?;
        *slot = Some(disposable);
        Ok(())
    }

    fn dispatch(&self, env: &WasmEventEnvelope) {
        let topic: Arc<str> = Arc::from(env.event_name.as_str());
        let payload: Arc<[u8]> = Arc::from(env.payload.as_slice());
        self.dispatch_raw(&topic, payload, env.hops);
    }

    fn dispatch_raw(&self, topic: &Arc<str>, payload: Arc<[u8]>, hops: u8) {
        let mut dropped_observers: Vec<WasmPluginObserver> = Vec::new();
        {
            let topics = self
                .topics
                .read()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(bucket) = topics.get(topic.as_ref()) else {
                return;
            };
            if bucket.subscribers.is_empty() {
                return;
            }
            let shared = SharedWasmEvent {
                event_name: Arc::clone(topic),
                payload,
                hops,
            };
            for sub in bucket.subscribers.values() {
                match sub.event_tx.try_send(shared.clone()) {
                    Ok(()) => {}
                    Err(TrySendError::Full(_)) | Err(TrySendError::Closed(_)) => {
                        if let Some(observer) = &sub.observer {
                            dropped_observers.push(observer.clone());
                        }
                    }
                }
            }
        }
        // Invoke observer drop callbacks outside the router lock to prevent deadlocks.
        for observer in dropped_observers {
            observer.record_dropped_event(topic);
        }
    }

    fn subscribe(
        self: &Arc<Self>,
        root: &Context,
        store_id: u64,
        topic: &str,
        event_tx: mpsc::Sender<SharedWasmEvent>,
        observer: Option<WasmPluginObserver>,
    ) -> Result<(), String> {
        self.ensure_listener(root)?;
        let needs_raw_listener = {
            let mut topics = self
                .topics
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let bucket = topics.entry(topic.to_owned()).or_default();
            match bucket.subscribers.get_mut(&store_id) {
                Some(existing) => {
                    existing.ref_count += 1;
                }
                None => {
                    bucket.subscribers.insert(
                        store_id,
                        TopicSubscriber {
                            ref_count: 1,
                            event_tx,
                            observer,
                        },
                    );
                }
            }
            bucket.raw_listener.is_none()
        };

        if needs_raw_listener {
            let router_weak = Arc::downgrade(self);
            let topic_arc: Arc<str> = Arc::from(topic);
            let disposable = root
                .events()
                .on_raw(
                    topic,
                    move |payload| {
                        if let Some(router) = router_weak.upgrade() {
                            router.dispatch_raw(&topic_arc, payload, current_wasm_emit_hops());
                        }
                        Ok(())
                    },
                    EventOptions::global(),
                )
                .map_err(|err| err.to_string())?;

            let redundant = {
                let mut topics = self
                    .topics
                    .write()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                if let Some(bucket) = topics.get_mut(topic) {
                    if bucket.raw_listener.is_none() {
                        bucket.raw_listener = Some(disposable);
                        None
                    } else {
                        Some(disposable)
                    }
                } else {
                    Some(disposable)
                }
            };
            if let Some(extra) = redundant {
                let _ = extra.dispose_sync();
            }
        }
        Ok(())
    }

    fn unsubscribe(&self, store_id: u64, topic: &str) {
        let (detach_raw, detach_shared) = {
            let mut topics = self
                .topics
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let remove_bucket = if let Some(bucket) = topics.get_mut(topic) {
                let remove_sub = if let Some(sub) = bucket.subscribers.get_mut(&store_id) {
                    sub.ref_count = sub.ref_count.saturating_sub(1);
                    sub.ref_count == 0
                } else {
                    false
                };
                if remove_sub {
                    bucket.subscribers.remove(&store_id);
                }
                bucket.subscribers.is_empty()
            } else {
                false
            };
            let detach_raw = if remove_bucket {
                topics.remove(topic).and_then(|mut b| b.raw_listener.take())
            } else {
                None
            };
            let detach_shared = if topics.is_empty() {
                self.shared_listener
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner())
                    .take()
            } else {
                None
            };
            (detach_raw, detach_shared)
        };
        if let Some(disposable) = detach_raw {
            let _ = disposable.dispose_sync();
        }
        if let Some(disposable) = detach_shared {
            let _ = disposable.dispose_sync();
        }
    }

    #[cfg(test)]
    fn topic_count(&self) -> usize {
        self.topics
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }
}

impl Drop for WasmEventRouter {
    fn drop(&mut self) {
        let raw_listeners: Vec<Disposable> = {
            let mut topics = self
                .topics
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            topics
                .drain()
                .filter_map(|(_, mut bucket)| bucket.raw_listener.take())
                .collect()
        };
        for disposable in raw_listeners {
            let _ = disposable.dispose_sync();
        }
        if let Some(disposable) = self
            .shared_listener
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .take()
        {
            let _ = disposable.dispose_sync();
        }
    }
}

/// Async handler callback for a binary RPC host service exposed to WASM plugins.
///
/// Both input `payload` and output `Vec<u8>` are `postcard`-encoded binary buffers.
pub type WasmRpcHandler = Arc<
    dyn Fn(&str, Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>> + Send + Sync + 'static,
>;

/// Context-aware async handler callback for a binary RPC host service exposed to WASM plugins.
///
/// Receives a lightweight [`WasmRpcCallerContext`] carrying the caller's plugin/fiber identity,
/// deny-by-default event allowlist, event hop depth, teardown context, and per-plugin quotas.
pub type WasmRpcContextHandler = Arc<
    dyn Fn(&WasmRpcCallerContext, &str, Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>>
        + Send
        + Sync
        + 'static,
>;

/// Lightweight caller identity, capability, hop-depth, and quota context propagated from
/// [`WasmStoreState`] to [`WasmRpcService`] handlers.
#[derive(Clone)]
pub struct WasmRpcCallerContext {
    owner_id: Option<u64>,
    ctx: Option<Context>,
    plugin_handle: Option<WasmPluginHandleSlot>,
    allowed_events: Option<Arc<HashSet<String>>>,
    max_payload_bytes: usize,
    active_event_hops: u8,
    max_event_hops: u8,
    max_routes_per_plugin: usize,
    max_active_timers: usize,
    min_timer_interval_ms: u64,
}

impl WasmRpcCallerContext {
    /// Creates a trusted direct host caller context (not bound to a sandboxed plugin fiber).
    pub fn host() -> Self {
        Self {
            owner_id: None,
            ctx: None,
            plugin_handle: None,
            allowed_events: None,
            max_payload_bytes: crate::limits::DEFAULT_MAX_PAYLOAD_BYTES,
            active_event_hops: 0,
            max_event_hops: crate::limits::DEFAULT_MAX_EVENT_HOPS,
            max_routes_per_plugin: crate::limits::DEFAULT_MAX_ROUTES_PER_PLUGIN,
            max_active_timers: crate::limits::DEFAULT_MAX_ACTIVE_TIMERS,
            min_timer_interval_ms: crate::limits::DEFAULT_MIN_TIMER_INTERVAL_MS,
        }
    }

    /// Creates a sandboxed plugin caller context with explicit owner ID, event allowlist,
    /// and resource limits.
    pub fn for_plugin(
        owner_id: u64,
        allowed_events: Arc<HashSet<String>>,
        limits: &WasmResourceLimits,
    ) -> Self {
        Self {
            owner_id: Some(owner_id),
            ctx: None,
            plugin_handle: None,
            allowed_events: Some(allowed_events),
            max_payload_bytes: limits.max_payload_bytes,
            active_event_hops: 0,
            max_event_hops: limits.max_event_hops,
            max_routes_per_plugin: limits.max_routes_per_plugin,
            max_active_timers: limits.max_active_timers,
            min_timer_interval_ms: limits.min_timer_interval_ms,
        }
    }

    /// Attaches the owning plugin fiber [`Context`] for registering fiber-scoped teardown effects.
    pub fn with_context(mut self, ctx: Context) -> Self {
        self.ctx = Some(ctx);
        self
    }

    /// Attaches the owning plugin fiber's deferred [`WasmPluginHandleSlot`].
    pub fn with_plugin_handle(mut self, slot: WasmPluginHandleSlot) -> Self {
        self.plugin_handle = Some(slot);
        self
    }

    /// Sets the current event propagation hop depth for this RPC invocation.
    pub fn with_active_event_hops(mut self, hops: u8) -> Self {
        self.active_event_hops = hops;
        self
    }

    /// Returns the owning plugin fiber ID, or `None` for trusted direct host calls.
    pub fn owner_id(&self) -> Option<u64> {
        self.owner_id
    }

    /// Returns `true` if this call originates directly from trusted host code.
    pub fn is_host(&self) -> bool {
        self.owner_id.is_none()
    }

    /// Returns the owning plugin fiber [`Context`], if available.
    pub fn ctx(&self) -> Option<&Context> {
        self.ctx.as_ref()
    }

    /// Returns the owning plugin fiber's [`WasmPluginHandleSlot`], if available.
    pub fn plugin_handle(&self) -> Option<&WasmPluginHandleSlot> {
        self.plugin_handle.as_ref()
    }

    /// Returns the maximum permitted hostcall payload size in bytes for this caller.
    pub fn max_payload_bytes(&self) -> usize {
        self.max_payload_bytes
    }

    /// Returns the current event propagation hop depth of the active invocation.
    pub fn active_event_hops(&self) -> u8 {
        self.active_event_hops
    }

    /// Returns the maximum permitted event propagation hop depth.
    pub fn max_event_hops(&self) -> u8 {
        self.max_event_hops
    }

    /// Returns the maximum concurrent HTTP routes permitted for this plugin.
    pub fn max_routes_per_plugin(&self) -> usize {
        self.max_routes_per_plugin
    }

    /// Returns the maximum concurrent active timers permitted for this plugin.
    pub fn max_active_timers(&self) -> usize {
        self.max_active_timers
    }

    /// Returns the minimum repeating timer interval in milliseconds permitted for this plugin.
    pub fn min_timer_interval_ms(&self) -> u64 {
        self.min_timer_interval_ms
    }

    /// Checks whether the caller is permitted to emit or schedule `event_name` using
    /// deny-by-default event allowlist enforcement for plugin callers.
    pub fn check_event_capability(&self, event_name: &str) -> Result<(), String> {
        if let Some(allowed) = &self.allowed_events
            && !allowed.contains(event_name)
        {
            return Err(format!(
                "capability denied: event \"{event_name}\" is not permitted"
            ));
        }
        Ok(())
    }

    /// Computes the next event hop count (`active_event_hops + 1`) and rejects if it exceeds
    /// `max_event_hops`.
    pub fn next_event_hops(&self, event_name: &str) -> Result<u8, String> {
        self.active_event_hops
            .checked_add(1)
            .filter(|&hops| hops <= self.max_event_hops)
            .ok_or_else(|| {
                format!(
                    "event hop limit exceeded: max {} hops allowed for \"{event_name}\"",
                    self.max_event_hops
                )
            })
    }
}

/// A host service registered in `cordis-core::ServiceRegistry` via `ctx.provide_named`
/// that handles capability-scoped binary `postcard` RPC calls from WASM plugins.
#[derive(Clone)]
pub struct WasmRpcService {
    name: String,
    handler: WasmRpcContextHandler,
}

impl WasmRpcService {
    /// Creates a new [`WasmRpcService`] backed by an async handler closure.
    pub fn new<F>(name: impl Into<String>, handler: F) -> Self
    where
        F: Fn(&str, Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>> + Send + Sync + 'static,
    {
        let handler = Arc::new(handler);
        Self {
            name: name.into(),
            handler: Arc::new(move |_caller, method, payload| handler(method, payload)),
        }
    }

    /// Creates a new [`WasmRpcService`] backed by a context-aware async handler closure.
    pub fn new_with_context<F>(name: impl Into<String>, handler: F) -> Self
    where
        F: Fn(&WasmRpcCallerContext, &str, Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>>
            + Send
            + Sync
            + 'static,
    {
        Self {
            name: name.into(),
            handler: Arc::new(handler),
        }
    }

    /// Creates a new [`WasmRpcService`] backed by a synchronous handler closure.
    pub fn new_sync<F>(name: impl Into<String>, handler: F) -> Self
    where
        F: Fn(&str, Vec<u8>) -> Result<Vec<u8>, String> + Send + Sync + 'static,
    {
        let handler = Arc::new(handler);
        Self {
            name: name.into(),
            handler: Arc::new(move |_caller, method, payload| {
                let handler = Arc::clone(&handler);
                let method = method.to_owned();
                Box::pin(async move { handler(&method, payload) })
            }),
        }
    }

    /// Returns the registered service name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Invokes a method on this host service with `postcard`-encoded bytes using a
    /// trusted host [`WasmRpcCallerContext`].
    pub async fn call(&self, method: &str, payload: Vec<u8>) -> Result<Vec<u8>, String> {
        self.call_with_context(&WasmRpcCallerContext::host(), method, payload)
            .await
    }

    /// Invokes a method on this host service with an explicit [`WasmRpcCallerContext`].
    pub async fn call_with_context(
        &self,
        caller: &WasmRpcCallerContext,
        method: &str,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, String> {
        (self.handler)(caller, method, payload).await
    }
}

/// Capability-scoped virtual filesystem view backed by [`cordis_fs::Fs`].
///
/// Guests can only access virtual paths within `root_url` mediated through
/// `cordis-fs`, never directly through `std::fs`.
#[derive(Clone)]
pub struct WasmFsScope {
    fs: Fs,
    root_url: Url,
    canonical_root: Arc<OnceCell<Url>>,
}

impl WasmFsScope {
    /// Creates a new [`WasmFsScope`] restricting guest access to paths under `root_url`.
    pub fn new(fs: Fs, root_url: Url) -> Result<Self, WasmHostError> {
        assert_location(&root_url)
            .map_err(|err| WasmHostError::CapabilityDenied(err.to_string()))?;
        let mut normalized = root_url.as_str().to_owned();
        if !normalized.ends_with('/') {
            normalized.push('/');
        }
        let root_url = Url::parse(&normalized)
            .map_err(|err| WasmHostError::CapabilityDenied(err.to_string()))?;
        Ok(Self {
            fs,
            root_url,
            canonical_root: Arc::new(OnceCell::new()),
        })
    }

    /// Resolves a guest-supplied virtual path against `root_url` and rejects escapes.
    pub fn resolve_sandboxed(&self, virtual_path: &str) -> Result<Url, String> {
        let trimmed = virtual_path.trim_start_matches('/');
        let resolved = resolve_path(trimmed, Some(&self.root_url))
            .map_err(|err| format!("invalid virtual path {virtual_path:?}: {err}"))?;
        assert_location(&resolved)
            .map_err(|err| format!("invalid virtual location {virtual_path:?}: {err}"))?;
        if !resolved.as_str().starts_with(self.root_url.as_str()) {
            return Err(format!(
                "access denied: virtual path {virtual_path:?} escapes sandbox root"
            ));
        }
        Ok(resolved)
    }

    /// Resolves a guest-supplied virtual path lexically and then canonicalizes both
    /// `root_url` and the target via [`Fs::realpath`], rejecting any symlink escape
    /// outside the canonical sandbox root.
    pub async fn resolve_canonical(&self, virtual_path: &str) -> Result<Url, String> {
        let lexical_target = self.resolve_sandboxed(virtual_path)?;
        let canonical_root = self
            .canonical_root
            .get_or_try_init(|| async {
                self.fs.realpath(self.root_url.clone()).await.map_err(|_| {
                    format!("access denied: virtual path {virtual_path:?} escapes sandbox root")
                })
            })
            .await?;
        let canonical_target = self.fs.realpath(lexical_target).await.map_err(|err| {
            format!(
                "access denied: failed to resolve virtual path {virtual_path:?}: {}",
                err.code
            )
        })?;

        let root_str = canonical_root.as_str();
        let target_str = canonical_target.as_str();
        let is_contained = if root_str.ends_with('/') {
            let root_without_slash = root_str.trim_end_matches('/');
            target_str == root_without_slash || target_str.starts_with(root_str)
        } else {
            target_str == root_str
                || (target_str.starts_with(root_str)
                    && target_str.as_bytes().get(root_str.len()) == Some(&b'/'))
        };

        if !is_contained {
            return Err(format!(
                "access denied: virtual path {virtual_path:?} escapes sandbox root"
            ));
        }

        Ok(canonical_target)
    }

    /// Returns the cached canonical sandbox root URL, resolving it lazily on first use.
    pub async fn canonical_root_url(&self) -> Result<&Url, String> {
        self.canonical_root
            .get_or_try_init(|| async {
                self.fs
                    .realpath(self.root_url.clone())
                    .await
                    .map_err(|_| "access denied: failed to resolve sandbox root".to_owned())
            })
            .await
    }

    /// Returns `true` if `url` refers to the canonical sandbox root itself.
    pub async fn is_canonical_root(&self, url: &Url) -> Result<bool, String> {
        let root = self.canonical_root_url().await?;
        Ok(url.as_str().trim_end_matches('/') == root.as_str().trim_end_matches('/'))
    }

    /// Strips the canonical sandbox root prefix from `url`, returning a sandbox-relative
    /// virtual path without exposing internal host filesystem paths.
    pub fn to_virtual_path(canonical_root: &Url, url: &Url) -> String {
        let root_trimmed = canonical_root.as_str().trim_end_matches('/');
        let target = url.as_str();
        if let Some(rest) = target.strip_prefix(root_trimmed) {
            rest.trim_start_matches('/').to_owned()
        } else {
            String::new()
        }
    }

    /// Returns the underlying [`Fs`] instance.
    pub fn fs(&self) -> &Fs {
        &self.fs
    }

    /// Returns the sandbox root URL.
    pub fn root_url(&self) -> &Url {
        &self.root_url
    }

    /// Derives a child [`WasmFsScope`] confined strictly inside `self.root_url`.
    ///
    /// Rejects absolute host paths, URL schemes, `..` traversal escapes, and (when both
    /// directories exist on a `file://` mount) symlink escapes outside the workspace root.
    pub fn sub_scope(&self, sub_root: &str) -> Result<Self, WasmHostError> {
        let trimmed = sub_root.trim();
        if trimmed.is_empty() {
            return Err(WasmHostError::InvalidManifest(
                "manifest fs_root cannot be empty".to_owned(),
            ));
        }
        if trimmed == "." || trimmed == "./" {
            return Ok(self.clone());
        }
        if trimmed.contains("://") {
            return Err(WasmHostError::CapabilityDenied(format!(
                "fs_root {sub_root:?} cannot specify a URL scheme; must be relative to workspace root"
            )));
        }
        if trimmed.starts_with('/') || trimmed.starts_with('\\') {
            return Err(WasmHostError::CapabilityDenied(format!(
                "fs_root {sub_root:?} cannot be an absolute path; must be relative to workspace root"
            )));
        }
        // Reject Windows drive-letter prefixes (e.g., `C:...`), NUL bytes, and any `..` segment
        // before URL resolution (RFC 3986 clamps `..` at `/` for root URLs like `memory:///`).
        if trimmed.contains('\0')
            || trimmed.split(['/', '\\']).any(|seg| seg == "..")
            || (trimmed.len() >= 2
                && trimmed.as_bytes()[0].is_ascii_alphabetic()
                && trimmed.as_bytes()[1] == b':')
        {
            return Err(WasmHostError::CapabilityDenied(format!(
                "fs_root {sub_root:?} contains forbidden path traversal, prefix, or NUL byte"
            )));
        }
        let resolved = resolve_path(trimmed, Some(&self.root_url)).map_err(|err| {
            WasmHostError::CapabilityDenied(format!("invalid fs_root {sub_root:?}: {err}"))
        })?;
        assert_location(&resolved).map_err(|err| {
            WasmHostError::CapabilityDenied(format!("invalid fs_root {sub_root:?}: {err}"))
        })?;
        if !resolved.as_str().starts_with(self.root_url.as_str()) {
            return Err(WasmHostError::CapabilityDenied(format!(
                "access denied: fs_root {sub_root:?} escapes workspace root"
            )));
        }

        // If backed by local `file://` URLs and the target already exists, verify canonical
        // containment immediately to reject symlinked `fs_root` escapes.
        if self.root_url.scheme() == "file"
            && let (Ok(parent_path), Ok(child_path)) =
                (self.root_url.to_file_path(), resolved.to_file_path())
            && let (Ok(canon_parent), Ok(canon_child)) = (
                std::fs::canonicalize(&parent_path),
                std::fs::canonicalize(&child_path),
            )
            && !canon_child.starts_with(&canon_parent)
        {
            return Err(WasmHostError::CapabilityDenied(format!(
                "access denied: fs_root {sub_root:?} symlink escapes workspace root"
            )));
        }

        Self::new(self.fs.clone(), resolved)
    }
}

/// Per-store state held inside each `wasmtime::Store<WasmStoreState>`.
///
/// Enforces:
/// - `StoreLimits` memory/table/instance caps
/// - Capability-scoped service access (`Inject` + `cordis-core::Context::service_named`)
/// - Virtual filesystem mediation (`WasmFsScope`)
/// - Fiber-scoped event subscriptions
/// - Deterministic drop tracking via [`StoreDropGuard`]
pub struct WasmStoreState {
    pub(crate) limits: StoreLimits,
    wasi_ctx: wasmtime_wasi::WasiCtx,
    wasi_table: wasmtime_wasi::ResourceTable,
    store_id: u64,
    ctx: Context,
    inject: Inject,
    fs_scope: Option<WasmFsScope>,
    allowed_events: Arc<HashSet<String>>,
    max_payload_bytes: usize,
    max_subscriptions: usize,
    max_event_hops: u8,
    active_event_hops: u8,
    max_routes_per_plugin: usize,
    max_active_timers: usize,
    min_timer_interval_ms: u64,
    event_tx: mpsc::Sender<SharedWasmEvent>,
    observer: Option<WasmPluginObserver>,
    handle_slot: Option<WasmPluginHandleSlot>,
    next_sub_id: AtomicU64,
    subscriptions: Mutex<HashMap<u64, Disposable>>,
    next_watch_id: AtomicU64,
    watches: Mutex<HashMap<u64, Disposable>>,
    _drop_guard: Option<StoreDropGuard>,
}

impl wasmtime_wasi::WasiView for WasmStoreState {
    fn ctx(&mut self) -> wasmtime_wasi::WasiCtxView<'_> {
        wasmtime_wasi::WasiCtxView {
            ctx: &mut self.wasi_ctx,
            table: &mut self.wasi_table,
        }
    }
}

impl WasmStoreState {
    /// Creates a new [`WasmStoreState`] bound to a plugin's `Context` and `Inject`.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn new(
        ctx: Context,
        inject: Inject,
        limits: &WasmResourceLimits,
        fs_scope: Option<WasmFsScope>,
        allowed_events: Arc<HashSet<String>>,
        event_tx: mpsc::Sender<SharedWasmEvent>,
        observer: Option<WasmPluginObserver>,
        handle_slot: Option<WasmPluginHandleSlot>,
        drop_tracker: Option<&Arc<StoreDropTracker>>,
    ) -> Self {
        Self {
            limits: limits.build_store_limits(),
            wasi_ctx: wasmtime_wasi::WasiCtxBuilder::new().build(),
            wasi_table: wasmtime_wasi::ResourceTable::new(),
            store_id: NEXT_STORE_ID.fetch_add(1, Ordering::Relaxed),
            ctx,
            inject,
            fs_scope,
            allowed_events,
            max_payload_bytes: limits.max_payload_bytes,
            max_subscriptions: limits.max_subscriptions,
            max_event_hops: limits.max_event_hops,
            active_event_hops: 0,
            max_routes_per_plugin: limits.max_routes_per_plugin,
            max_active_timers: limits.max_active_timers,
            min_timer_interval_ms: limits.min_timer_interval_ms,
            event_tx,
            observer,
            handle_slot,
            next_sub_id: AtomicU64::new(1),
            subscriptions: Mutex::new(HashMap::new()),
            next_watch_id: AtomicU64::new(1),
            watches: Mutex::new(HashMap::new()),
            _drop_guard: drop_tracker.map(StoreDropTracker::guard),
        }
    }

    pub(crate) fn set_active_event_hops(&mut self, hops: u8) {
        self.active_event_hops = hops;
    }

    fn lock_subscriptions(&self) -> MutexGuard<'_, HashMap<u64, Disposable>> {
        self.subscriptions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn lock_watches(&self) -> MutexGuard<'_, HashMap<u64, Disposable>> {
        self.watches
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn check_payload_size(&self, len: usize) -> Result<(), String> {
        if len > self.max_payload_bytes {
            return Err(format!(
                "payload size {len} exceeds maximum allowed {} bytes",
                self.max_payload_bytes
            ));
        }
        Ok(())
    }

    fn check_event_capability(&self, event_name: &str) -> Result<(), String> {
        if !self.allowed_events.contains(event_name) {
            return Err(format!(
                "capability denied: event \"{event_name}\" is not permitted"
            ));
        }
        Ok(())
    }

    fn rpc_caller_context(&self) -> WasmRpcCallerContext {
        WasmRpcCallerContext {
            owner_id: Some(self.ctx.fiber().id()),
            ctx: Some(self.ctx.clone()),
            plugin_handle: self.handle_slot.clone(),
            allowed_events: Some(Arc::clone(&self.allowed_events)),
            max_payload_bytes: self.max_payload_bytes,
            active_event_hops: self.active_event_hops,
            max_event_hops: self.max_event_hops,
            max_routes_per_plugin: self.max_routes_per_plugin,
            max_active_timers: self.max_active_timers,
            min_timer_interval_ms: self.min_timer_interval_ms,
        }
    }

    /// Returns the plugin's `cordis-core` [`Context`].
    pub fn ctx(&self) -> &Context {
        &self.ctx
    }

    /// Returns the plugin's declared [`Inject`] capability set.
    pub fn inject(&self) -> &Inject {
        &self.inject
    }
}

impl cordis::plugin::service::Host for WasmStoreState {
    async fn call(
        &mut self,
        service_name: String,
        method: String,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, String> {
        if !self.inject.contains(&service_name) {
            return Err(format!(
                "capability denied: service \"{service_name}\" is not declared in Inject"
            ));
        }
        self.check_payload_size(payload.len())?;

        let scoped = self
            .ctx
            .service_named::<WasmRpcService>(&service_name)
            .map_err(|err| format!("service \"{service_name}\" unavailable: {err}"))?;

        let caller = self.rpc_caller_context();
        let response = scoped.call_with_context(&caller, &method, payload).await?;
        self.check_payload_size(response.len())?;
        Ok(response)
    }

    async fn has_service(&mut self, service_name: String) -> bool {
        if !self.inject.contains(&service_name) {
            return false;
        }
        self.ctx
            .get_named::<WasmRpcService>(&service_name)
            .is_some()
    }
}

impl cordis::plugin::events::Host for WasmStoreState {
    async fn emit(&mut self, event_name: String, payload: Vec<u8>) -> Result<(), String> {
        self.check_event_capability(&event_name)?;
        self.check_payload_size(payload.len())?;
        let next_hops = self
            .active_event_hops
            .checked_add(1)
            .filter(|&hops| hops <= self.max_event_hops)
            .ok_or_else(|| {
                format!(
                    "event hop limit exceeded: max {} hops allowed for \"{event_name}\"",
                    self.max_event_hops
                )
            })?;
        let _hops_guard = HopsGuard::enter(next_hops);
        self.ctx
            .events()
            .emit_raw(&event_name, Arc::from(payload))
            .map_err(|err| err.to_string())
    }

    async fn subscribe(&mut self, event_name: String) -> Result<u64, String> {
        self.check_event_capability(&event_name)?;
        if self.lock_subscriptions().len() >= self.max_subscriptions {
            return Err(format!(
                "subscription limit exceeded: max {} subscriptions allowed",
                self.max_subscriptions
            ));
        }
        let root = self.ctx.root();
        let router = WasmEventRouter::for_context(&root)?;
        let id = self.next_sub_id.fetch_add(1, Ordering::Relaxed);
        let store_id = self.store_id;
        router.subscribe(
            &root,
            store_id,
            &event_name,
            self.event_tx.clone(),
            self.observer.clone(),
        )?;

        let topic = event_name;
        let removed = Arc::new(AtomicBool::new(false));
        let router_for_dispose = Arc::clone(&router);
        let topic_for_dispose = topic.clone();
        let removed_for_dispose = Arc::clone(&removed);
        let disposable = match self.ctx.effect(
            move || {
                let router_for_dispose = Arc::clone(&router_for_dispose);
                let topic_for_dispose = topic_for_dispose.clone();
                let removed_for_dispose = Arc::clone(&removed_for_dispose);
                Ok(EffectOutput::sync(move || {
                    if !removed_for_dispose.swap(true, Ordering::AcqRel) {
                        router_for_dispose.unsubscribe(store_id, &topic_for_dispose);
                    }
                    Ok(())
                }))
            },
            Some("wasm:event:subscribe"),
        ) {
            Ok(disposable) => disposable,
            Err(err) => {
                if !removed.swap(true, Ordering::AcqRel) {
                    router.unsubscribe(store_id, &topic);
                }
                return Err(err.to_string());
            }
        };

        self.lock_subscriptions().insert(id, disposable);
        Ok(id)
    }

    async fn unsubscribe(&mut self, subscription_id: u64) -> Result<(), String> {
        let entry = self.lock_subscriptions().remove(&subscription_id);
        match entry {
            Some(disposable) => disposable.dispose_sync().map_err(|err| err.to_string()),
            None => Err(format!("unknown subscription id {subscription_id}")),
        }
    }
}

impl Drop for WasmStoreState {
    fn drop(&mut self) {
        let disposables: Vec<Disposable> = {
            let mut subs = self.lock_subscriptions();
            subs.drain().map(|(_, d)| d).collect()
        };
        for disposable in disposables {
            let _ = disposable.dispose_sync();
        }
        let watch_disposables: Vec<Disposable> = {
            let mut watches = self.lock_watches();
            watches.drain().map(|(_, d)| d).collect()
        };
        for disposable in watch_disposables {
            let _ = disposable.dispose_sync();
        }
    }
}

impl cordis::plugin::fs::Host for WasmStoreState {
    async fn read_file(&mut self, virtual_path: String) -> Result<Vec<u8>, String> {
        let scope = self
            .fs_scope
            .as_ref()
            .ok_or_else(|| "capability denied: virtual filesystem not granted".to_owned())?;
        let url = scope.resolve_canonical(&virtual_path).await?;
        let stats = scope
            .fs()
            .stat(url.clone(), StatOptions::default())
            .await
            .map_err(|err| err.to_string())?;
        let size_hint = usize::try_from(stats.size).map_err(|_| {
            format!(
                "payload size {} exceeds maximum allowed {} bytes",
                stats.size, self.max_payload_bytes
            )
        })?;
        self.check_payload_size(size_hint)?;

        let file = scope.fs().file(url).map_err(|err| err.to_string())?;
        let mut stream = file.stream(None).map_err(|err| err.to_string())?;
        let mut buf = Vec::with_capacity(size_hint.min(self.max_payload_bytes));
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|err| err.to_string())?;
            let next_len = buf.len().checked_add(chunk.len()).ok_or_else(|| {
                format!(
                    "payload size exceeds maximum allowed {} bytes",
                    self.max_payload_bytes
                )
            })?;
            self.check_payload_size(next_len)?;
            buf.extend_from_slice(&chunk);
        }
        Ok(buf)
    }

    async fn write_file(&mut self, virtual_path: String, data: Vec<u8>) -> Result<(), String> {
        let scope = self
            .fs_scope
            .as_ref()
            .ok_or_else(|| "capability denied: virtual filesystem not granted".to_owned())?;
        self.check_payload_size(data.len())?;
        let url = scope.resolve_canonical(&virtual_path).await?;
        let file = scope.fs().file(url).map_err(|err| err.to_string())?;
        file.write(WriteSource::Bytes(data), WriteOptions::default())
            .await
            .map(|_| ())
            .map_err(|err| err.to_string())
    }

    async fn stat(&mut self, virtual_path: String) -> Result<Vec<u8>, String> {
        let scope = self
            .fs_scope
            .as_ref()
            .ok_or_else(|| "capability denied: virtual filesystem not granted".to_owned())?;
        let url = scope.resolve_canonical(&virtual_path).await?;
        let stats = scope
            .fs()
            .stat(url, StatOptions::default())
            .await
            .map_err(|err| err.to_string())?;
        encode_postcard(&stats).map_err(|err| err.to_string())
    }

    async fn read_dir(&mut self, virtual_path: String) -> Result<Vec<u8>, String> {
        let scope = self
            .fs_scope
            .as_ref()
            .ok_or_else(|| "capability denied: virtual filesystem not granted".to_owned())?;
        let url = scope.resolve_canonical(&virtual_path).await?;
        let entries = scope
            .fs()
            .readdir(url)
            .await
            .map_err(|err| err.to_string())?;
        let raw_entries: Vec<DirEntry> = entries
            .into_iter()
            .map(|entry| DirEntry {
                name: entry.name(),
                entry_type: entry.entry_type(),
            })
            .collect();
        encode_postcard(&raw_entries).map_err(|err| err.to_string())
    }

    async fn mkdir(&mut self, virtual_path: String, recursive: bool) -> Result<(), String> {
        let scope = self
            .fs_scope
            .as_ref()
            .ok_or_else(|| "capability denied: virtual filesystem not granted".to_owned())?;
        let url = scope.resolve_canonical(&virtual_path).await?;
        scope
            .fs()
            .mkdir(url, MkdirOptions { recursive })
            .await
            .map_err(|err| err.to_string())
    }

    async fn remove(
        &mut self,
        virtual_path: String,
        recursive: bool,
        force: bool,
    ) -> Result<(), String> {
        let scope = self
            .fs_scope
            .as_ref()
            .ok_or_else(|| "capability denied: virtual filesystem not granted".to_owned())?;
        let url = scope.resolve_canonical(&virtual_path).await?;
        if scope.is_canonical_root(&url).await? {
            return Err("access denied: cannot remove sandbox root".to_owned());
        }
        scope
            .fs()
            .remove(url, RemoveOptions { recursive, force })
            .await
            .map_err(|err| err.to_string())
    }

    async fn rename(&mut self, from_path: String, to_path: String) -> Result<(), String> {
        let scope = self
            .fs_scope
            .as_ref()
            .ok_or_else(|| "capability denied: virtual filesystem not granted".to_owned())?;
        let from_url = scope.resolve_canonical(&from_path).await?;
        if scope.is_canonical_root(&from_url).await? {
            return Err("access denied: cannot rename sandbox root".to_owned());
        }
        let to_url = scope.resolve_canonical(&to_path).await?;
        if scope.is_canonical_root(&to_url).await? {
            return Err("access denied: cannot overwrite sandbox root".to_owned());
        }
        scope
            .fs()
            .rename(from_url, to_url)
            .await
            .map_err(|err| err.to_string())
    }

    async fn watch(&mut self, virtual_path: String, event_name: String) -> Result<u64, String> {
        let scope = self
            .fs_scope
            .as_ref()
            .ok_or_else(|| "capability denied: virtual filesystem not granted".to_owned())?;
        self.check_event_capability(&event_name)?;
        if self.lock_watches().len() >= self.max_subscriptions {
            return Err(format!(
                "watch limit exceeded: max {} active watches allowed",
                self.max_subscriptions
            ));
        }

        let url = scope.resolve_canonical(&virtual_path).await?;
        let canonical_root = scope.canonical_root_url().await?.clone();
        let watcher = scope
            .fs()
            .watch(url, WatchOptions::default())
            .map_err(|err| err.to_string())?;

        let ctx_for_emit = self.ctx.clone();
        let event_name_for_emit = event_name;
        let max_payload_bytes = self.max_payload_bytes;
        let _unsub = watcher.on_event(move |event| {
            let rel_path = WasmFsScope::to_virtual_path(&canonical_root, &event.url);
            let kind = match event.kind {
                WatchEventKind::Create => FsWatchEventKind::Create,
                WatchEventKind::Modify => FsWatchEventKind::Modify,
                WatchEventKind::Remove => FsWatchEventKind::Remove,
                WatchEventKind::Any => FsWatchEventKind::Any,
                WatchEventKind::CreateDir => FsWatchEventKind::CreateDir,
                WatchEventKind::RemoveDir => FsWatchEventKind::RemoveDir,
            };
            let wire_event = FsWatchEvent {
                path: rel_path,
                kind,
            };
            if let Ok(payload) = encode_postcard(&wire_event)
                && payload.len() <= max_payload_bytes
            {
                let envelope = WasmEventEnvelope {
                    event_name: event_name_for_emit.clone(),
                    payload,
                    hops: 1,
                };
                let _ = ctx_for_emit.events().emit::<WasmEvent>(&envelope);
            }
        });

        let watch_id = self.next_watch_id.fetch_add(1, Ordering::Relaxed);
        let disposed = Arc::new(AtomicBool::new(false));
        let watcher_for_dispose = Arc::clone(&watcher);
        let disposed_for_effect = Arc::clone(&disposed);
        let disposable = match self.ctx.effect(
            move || {
                let watcher_for_dispose = Arc::clone(&watcher_for_dispose);
                let disposed_for_effect = Arc::clone(&disposed_for_effect);
                Ok(EffectOutput::sync(move || {
                    if !disposed_for_effect.swap(true, Ordering::AcqRel) {
                        watcher_for_dispose.dispose();
                    }
                    Ok(())
                }))
            },
            Some("wasm:fs:watch"),
        ) {
            Ok(disposable) => disposable,
            Err(err) => {
                if !disposed.swap(true, Ordering::AcqRel) {
                    watcher.dispose();
                }
                return Err(err.to_string());
            }
        };

        self.lock_watches().insert(watch_id, disposable);
        Ok(watch_id)
    }

    async fn unwatch(&mut self, watch_id: u64) -> Result<(), String> {
        let entry = self.lock_watches().remove(&watch_id);
        match entry {
            Some(disposable) => disposable.dispose_sync().map_err(|err| err.to_string()),
            None => Err(format!("unknown watch id {watch_id}")),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cordis_fs::{FsError, FsErrorCode, FsProvider, FsResult, RealpathResult, SupportedOps};
    use std::sync::atomic::AtomicUsize;

    struct CountingRealpathFs {
        realpath_calls: Arc<AtomicUsize>,
        fail_root: Arc<AtomicBool>,
    }

    impl FsProvider for CountingRealpathFs {
        fn supported_ops(&self) -> SupportedOps {
            SupportedOps {
                realpath: true,
                ..SupportedOps::default()
            }
        }

        fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<RealpathResult>> {
            let calls = Arc::clone(&self.realpath_calls);
            let fail_root = Arc::clone(&self.fail_root);
            Box::pin(async move {
                if url.as_str() == "counting:///sandbox/" {
                    calls.fetch_add(1, Ordering::SeqCst);
                    if fail_root.load(Ordering::SeqCst) {
                        return Err(FsError::new(
                            FsErrorCode::NotFound,
                            Some(url),
                            "transient mount error",
                        ));
                    }
                }
                Ok(RealpathResult { url })
            })
        }
    }

    #[tokio::test]
    async fn wasm_fs_scope_caches_canonical_root_only_after_success() {
        let root_realpath_calls = Arc::new(AtomicUsize::new(0));
        let fail_root = Arc::new(AtomicBool::new(true));
        let fs = Fs::new();
        let _guard = fs
            .mount(
                "counting:",
                Arc::new(CountingRealpathFs {
                    realpath_calls: Arc::clone(&root_realpath_calls),
                    fail_root: Arc::clone(&fail_root),
                }),
            )
            .unwrap();

        let scope = WasmFsScope::new(fs, Url::parse("counting:///sandbox/").unwrap()).unwrap();

        // Transient failure must not poison the cache.
        assert!(scope.resolve_canonical("a.txt").await.is_err());
        assert_eq!(root_realpath_calls.load(Ordering::SeqCst), 1);

        // Once the mount succeeds, subsequent calls reuse the cached canonical root.
        fail_root.store(false, Ordering::SeqCst);
        assert!(scope.resolve_canonical("a.txt").await.is_ok());
        assert!(scope.resolve_canonical("b.txt").await.is_ok());
        assert!(scope.resolve_canonical("nested/c.txt").await.is_ok());
        assert_eq!(
            root_realpath_calls.load(Ordering::SeqCst),
            2,
            "root realpath should be called once on transient error and once on first success"
        );
    }

    #[test]
    fn wasm_event_router_indexes_by_topic_dedups_shares_arc_and_prunes_buckets() {
        let ctx = Context::new();
        let router = WasmEventRouter::for_context(&ctx).unwrap();
        assert_eq!(ctx.events().listener_count(WasmEvent::NAME), 0);

        let (tx1, mut rx1) = mpsc::channel(8);
        let (tx2, mut rx2) = mpsc::channel(8);
        let (tx_other, mut rx_other) = mpsc::channel(8);

        // Store 1 subscribes twice to "topic:a" (must deduplicate to 1 delivery per emit).
        router
            .subscribe(&ctx, 1, "topic:a", tx1.clone(), None)
            .unwrap();
        router.subscribe(&ctx, 1, "topic:a", tx1, None).unwrap();
        // Store 2 subscribes once to "topic:a".
        router.subscribe(&ctx, 2, "topic:a", tx2, None).unwrap();
        // Store 3 subscribes to "topic:b".
        router
            .subscribe(&ctx, 3, "topic:b", tx_other, None)
            .unwrap();
        assert_eq!(router.topic_count(), 2);
        assert_eq!(ctx.events().listener_count(WasmEvent::NAME), 1);

        ctx.events()
            .emit::<WasmEvent>(&WasmEventEnvelope {
                event_name: "topic:a".to_owned(),
                payload: vec![7u8; 4096],
                hops: 1,
            })
            .unwrap();

        let ev1 = rx1.try_recv().expect("store 1 receives topic:a");
        assert!(
            rx1.try_recv().is_err(),
            "duplicate subscription on same store must deliver only once per emission"
        );
        let ev2 = rx2.try_recv().expect("store 2 receives topic:a");
        assert!(
            rx_other.try_recv().is_err(),
            "unrelated topic:b subscriber must not receive topic:a"
        );
        assert!(
            Arc::ptr_eq(&ev1.payload, &ev2.payload),
            "matching subscribers must share the same Arc<[u8]> payload buffer"
        );
        assert!(
            Arc::ptr_eq(&ev1.event_name, &ev2.event_name),
            "matching subscribers must share the same Arc<str> event name"
        );

        // First unsubscribe on store 1 leaves ref_count == 1.
        router.unsubscribe(1, "topic:a");
        assert_eq!(router.topic_count(), 2);
        // Second unsubscribe on store 1 + store 2 prunes "topic:a" bucket.
        router.unsubscribe(1, "topic:a");
        router.unsubscribe(2, "topic:a");
        assert_eq!(router.topic_count(), 1);
        router.unsubscribe(3, "topic:b");
        assert_eq!(router.topic_count(), 0);

        drop(router);
        assert_eq!(
            ctx.events().listener_count(WasmEvent::NAME),
            0,
            "dropping router must dispose the shared wasm:event listener"
        );
    }
}
