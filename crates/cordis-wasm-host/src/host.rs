use crate::abi::{encode_postcard, WasmEventEnvelope};
use crate::error::WasmHostError;
use crate::limits::{StoreDropGuard, StoreDropTracker, WasmResourceLimits};
use cordis_core::{Context, CoreError, Disposable, EventKey, EventOptions, Inject, SyncMode};
use cordis_fs::{
    assert_location, resolve_path, DirEntry, Fs, StatOptions, WriteOptions, WriteSource,
};
use futures_util::future::BoxFuture;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::mpsc;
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

/// Async handler callback for a binary RPC host service exposed to WASM plugins.
///
/// Both input `payload` and output `Vec<u8>` are `postcard`-encoded binary buffers.
pub type WasmRpcHandler = Arc<
    dyn Fn(&str, Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>> + Send + Sync + 'static,
>;

/// A host service registered in `cordis-core::ServiceRegistry` via `ctx.provide_named`
/// that handles capability-scoped binary `postcard` RPC calls from WASM plugins.
#[derive(Clone)]
pub struct WasmRpcService {
    name: String,
    handler: WasmRpcHandler,
}

impl WasmRpcService {
    /// Creates a new [`WasmRpcService`] backed by an async handler closure.
    pub fn new<F>(name: impl Into<String>, handler: F) -> Self
    where
        F: Fn(&str, Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>> + Send + Sync + 'static,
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
            handler: Arc::new(move |method, payload| {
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

    /// Invokes a method on this host service with `postcard`-encoded bytes.
    pub async fn call(&self, method: &str, payload: Vec<u8>) -> Result<Vec<u8>, String> {
        (self.handler)(method, payload).await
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
        Ok(Self { fs, root_url })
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
        let canonical_root = self.fs.realpath(self.root_url.clone()).await.map_err(|_| {
            format!("access denied: virtual path {virtual_path:?} escapes sandbox root")
        })?;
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

    /// Returns the underlying [`Fs`] instance.
    pub fn fs(&self) -> &Fs {
        &self.fs
    }

    /// Returns the sandbox root URL.
    pub fn root_url(&self) -> &Url {
        &self.root_url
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
    ctx: Context,
    inject: Inject,
    fs_scope: Option<WasmFsScope>,
    allowed_events: Arc<HashSet<String>>,
    max_payload_bytes: usize,
    max_subscriptions: usize,
    max_event_hops: u8,
    active_event_hops: u8,
    event_tx: mpsc::Sender<WasmEventEnvelope>,
    next_sub_id: AtomicU64,
    subscriptions: Mutex<HashMap<u64, (String, Disposable)>>,
    _drop_guard: Option<StoreDropGuard>,
}

impl WasmStoreState {
    /// Creates a new [`WasmStoreState`] bound to a plugin's `Context` and `Inject`.
    pub(crate) fn new(
        ctx: Context,
        inject: Inject,
        limits: &WasmResourceLimits,
        fs_scope: Option<WasmFsScope>,
        allowed_events: Arc<HashSet<String>>,
        event_tx: mpsc::Sender<WasmEventEnvelope>,
        drop_tracker: Option<&Arc<StoreDropTracker>>,
    ) -> Self {
        Self {
            limits: limits.build_store_limits(),
            ctx,
            inject,
            fs_scope,
            allowed_events,
            max_payload_bytes: limits.max_payload_bytes,
            max_subscriptions: limits.max_subscriptions,
            max_event_hops: limits.max_event_hops,
            active_event_hops: 0,
            event_tx,
            next_sub_id: AtomicU64::new(1),
            subscriptions: Mutex::new(HashMap::new()),
            _drop_guard: drop_tracker.map(StoreDropTracker::guard),
        }
    }

    pub(crate) fn set_active_event_hops(&mut self, hops: u8) {
        self.active_event_hops = hops;
    }

    fn lock_subscriptions(&self) -> MutexGuard<'_, HashMap<u64, (String, Disposable)>> {
        self.subscriptions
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

        scoped.call(&method, payload).await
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
        let envelope = WasmEventEnvelope {
            event_name,
            payload,
            hops: next_hops,
        };
        self.ctx
            .events()
            .emit::<WasmEvent>(&envelope)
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
        let id = self.next_sub_id.fetch_add(1, Ordering::Relaxed);
        let filter_name = event_name.clone();
        let event_tx = self.event_tx.clone();
        let disposable = self
            .ctx
            .events()
            .on::<WasmEvent, _>(
                move |env| {
                    if env.event_name == filter_name {
                        let _ = event_tx.try_send(env.clone());
                    }
                    Ok::<(), CoreError>(())
                },
                EventOptions::default(),
            )
            .map_err(|err| err.to_string())?;
        self.lock_subscriptions()
            .insert(id, (event_name, disposable));
        Ok(id)
    }

    async fn unsubscribe(&mut self, subscription_id: u64) -> Result<(), String> {
        let entry = self.lock_subscriptions().remove(&subscription_id);
        match entry {
            Some((_, disposable)) => disposable.dispose_sync().map_err(|err| err.to_string()),
            None => Err(format!("unknown subscription id {subscription_id}")),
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
        let file = scope.fs().file(url).map_err(|err| err.to_string())?;
        file.bytes(None).await.map_err(|err| err.to_string())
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
}
