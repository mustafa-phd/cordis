use crate::abi::{FsWatchEvent, FsWatchEventKind, WasmEventEnvelope, encode_postcard};
use crate::error::WasmHostError;
use crate::limits::{StoreDropGuard, StoreDropTracker, WasmResourceLimits};
use crate::loader::{WasmPluginHandleSlot, WasmPluginObserver};
use cordis_core::{Context, CoreError, Disposable, EventKey, EventOptions, Inject, SyncMode};
use cordis_fs::{
    DirEntry, Fs, MkdirOptions, RemoveOptions, StatOptions, WatchEventKind, WatchOptions, Watcher,
    WriteOptions, WriteSource, assert_location, resolve_path,
};
use futures_util::StreamExt;
use futures_util::future::BoxFuture;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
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

static ROUTER_INIT_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
const WASM_EVENT_ROUTER_SERVICE: &str = "__cordis_wasm_host::event_router";

/// Formats a consistent, actionable capability denial message naming the plugin,
/// denied target, and exact manifest field to update (`inject`, `allowed_events`,
/// `fs_root`, `allowed_outbound_hosts`, `allowed_env`, `allowed_kv_stores`,
/// `allowed_variables`).
pub fn format_capability_denial(
    plugin_name: Option<&str>,
    target_kind: &str,
    target: &str,
    manifest_field: &str,
) -> String {
    match plugin_name.filter(|s| !s.trim().is_empty()) {
        Some(name) => format!(
            "capability denied for plugin \"{name}\": {target_kind} \"{target}\" is not permitted (add to manifest `{manifest_field}`)"
        ),
        None => format!(
            "capability denied: {target_kind} \"{target}\" is not permitted (add to manifest `{manifest_field}`)"
        ),
    }
}

type SchemePortRule = (Option<String>, Option<u16>);

#[derive(Debug, Default, Clone)]
struct SuffixTrieNode {
    children: HashMap<String, SuffixTrieNode>,
    rules: Vec<SchemePortRule>,
}

/// Zero-regex, O(1) exact + O(label count) reverse-label suffix-trie matcher compiled
/// from a plugin manifest's `allowed_outbound_hosts` declarations.
#[derive(Debug, Default, Clone)]
pub struct OutboundHostMatcher {
    exact: HashMap<String, Vec<SchemePortRule>>,
    wildcard_root: SuffixTrieNode,
    rule_count: usize,
}

impl OutboundHostMatcher {
    /// Creates an empty deny-all [`OutboundHostMatcher`].
    pub fn empty() -> Self {
        Self::default()
    }

    /// Compiles a set of manifest `allowed_outbound_hosts` entries into an O(1) exact
    /// lookup table and a zero-regex reverse-label suffix trie.
    ///
    /// Supported pattern forms:
    /// - `"https://api.example.com"` (scheme `https`, host `api.example.com`, default port `443`)
    /// - `"https://api.example.com:8443"` (scheme `https`, host `api.example.com`, port `8443`)
    /// - `"api.example.com"` (any HTTP(S) scheme, any port)
    /// - `"api.example.com:8080"` (any HTTP(S) scheme, port `8080`)
    /// - `"*.example.com"`, `"https://*.example.com"`, `"https://*.example.com:8443"`
    pub fn compile<'a, I>(patterns: I) -> Result<Self, WasmHostError>
    where
        I: IntoIterator<Item = &'a str>,
    {
        let mut matcher = Self::default();
        for raw in patterns {
            matcher.insert_pattern(raw)?;
        }
        Ok(matcher)
    }

    fn insert_pattern(&mut self, raw: &str) -> Result<(), WasmHostError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
            return Err(WasmHostError::InvalidManifest(format!(
                "invalid allowed_outbound_hosts pattern {raw:?}: must be non-empty without whitespace"
            )));
        }

        let (scheme, rest) = if let Some((s, after)) = trimmed.split_once("://") {
            let lower = s.to_ascii_lowercase();
            if lower != "http" && lower != "https" {
                return Err(WasmHostError::InvalidManifest(format!(
                    "invalid allowed_outbound_hosts pattern {raw:?}: unsupported scheme {s:?}"
                )));
            }
            (Some(lower), after)
        } else {
            (None, trimmed)
        };

        // Strip optional trailing slash if no path is present; reject non-root paths.
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        if authority.contains('/') || authority.contains('?') || authority.contains('#') {
            return Err(WasmHostError::InvalidManifest(format!(
                "invalid allowed_outbound_hosts pattern {raw:?}: must contain only scheme, host, and optional port"
            )));
        }
        if authority.contains('@') {
            return Err(WasmHostError::InvalidManifest(format!(
                "invalid allowed_outbound_hosts pattern {raw:?}: userinfo is not allowed"
            )));
        }

        let (host_part, explicit_port) = split_host_and_port(authority, raw)?;
        let port = match (explicit_port, scheme.as_deref()) {
            (Some(p), _) => Some(p),
            (None, Some("http")) => Some(80),
            (None, Some("https")) => Some(443),
            (None, _) => None,
        };

        let host_lower = host_part.trim_end_matches('.').to_ascii_lowercase();
        if host_lower.is_empty() {
            return Err(WasmHostError::InvalidManifest(format!(
                "invalid allowed_outbound_hosts pattern {raw:?}: host cannot be empty"
            )));
        }

        if let Some(suffix) = host_lower.strip_prefix("*.") {
            if suffix.is_empty() || suffix.contains('*') {
                return Err(WasmHostError::InvalidManifest(format!(
                    "invalid allowed_outbound_hosts wildcard pattern {raw:?}"
                )));
            }
            let labels: Vec<&str> = suffix.split('.').collect();
            if labels.iter().any(|l| l.is_empty()) {
                return Err(WasmHostError::InvalidManifest(format!(
                    "invalid allowed_outbound_hosts wildcard pattern {raw:?}: empty DNS label"
                )));
            }
            let mut node = &mut self.wildcard_root;
            for label in labels.into_iter().rev() {
                node = node.children.entry(label.to_owned()).or_default();
            }
            node.rules.push((scheme, port));
        } else {
            if host_lower.contains('*') {
                return Err(WasmHostError::InvalidManifest(format!(
                    "invalid allowed_outbound_hosts pattern {raw:?}: wildcard only allowed as leading '*.'"
                )));
            }
            self.exact
                .entry(host_lower)
                .or_default()
                .push((scheme, port));
        }
        self.rule_count += 1;
        Ok(())
    }

    /// Returns `true` if no outbound hosts are permitted.
    pub fn is_empty(&self) -> bool {
        self.rule_count == 0
    }

    /// Returns `true` if `url` matches an exact or wildcard outbound host rule.
    pub fn is_allowed(&self, url: &Url) -> bool {
        if self.rule_count == 0 {
            return false;
        }
        let scheme = url.scheme();
        let Some(raw_host) = url.host_str() else {
            return false;
        };
        let trimmed = raw_host.trim_end_matches('.');
        if trimmed.is_empty() {
            return false;
        }
        let host_cow: std::borrow::Cow<'_, str> = if trimmed.bytes().any(|b| b.is_ascii_uppercase())
        {
            std::borrow::Cow::Owned(trimmed.to_ascii_lowercase())
        } else {
            std::borrow::Cow::Borrowed(trimmed)
        };
        let host = host_cow.as_ref();
        let port = url.port_or_known_default();

        if let Some(rules) = self.exact.get(host)
            && rules
                .iter()
                .any(|(rs, rp)| rule_matches(rs.as_deref(), *rp, scheme, port))
        {
            return true;
        }

        if self.wildcard_root.children.is_empty() {
            return false;
        }

        // Reverse-label suffix trie walk: a wildcard `*.example.com` matches at least one
        // subdomain label (so we stop before the leftmost label using `peekable()`).
        let mut node = &self.wildcard_root;
        let mut labels = host.rsplit('.').peekable();
        while let Some(label) = labels.next() {
            if labels.peek().is_none() {
                break;
            }
            let Some(next) = node.children.get(label) else {
                break;
            };
            node = next;
            if node
                .rules
                .iter()
                .any(|(rs, rp)| rule_matches(rs.as_deref(), *rp, scheme, port))
            {
                return true;
            }
        }
        false
    }
}

fn rule_matches(
    rule_scheme: Option<&str>,
    rule_port: Option<u16>,
    scheme: &str,
    port: Option<u16>,
) -> bool {
    if let Some(rs) = rule_scheme
        && rs != scheme
    {
        return false;
    }
    if let Some(rp) = rule_port
        && Some(rp) != port
    {
        return false;
    }
    true
}

fn split_host_and_port<'a>(
    authority: &'a str,
    raw: &str,
) -> Result<(&'a str, Option<u16>), WasmHostError> {
    if let Some(after_bracket) = authority.strip_prefix('[') {
        let Some((ipv6, rest)) = after_bracket.split_once(']') else {
            return Err(WasmHostError::InvalidManifest(format!(
                "invalid IPv6 host in allowed_outbound_hosts pattern {raw:?}"
            )));
        };
        if rest.is_empty() {
            return Ok((&authority[..ipv6.len() + 2], None));
        }
        let Some(port_str) = rest.strip_prefix(':') else {
            return Err(WasmHostError::InvalidManifest(format!(
                "invalid port syntax in allowed_outbound_hosts pattern {raw:?}"
            )));
        };
        let port = port_str.parse::<u16>().map_err(|_| {
            WasmHostError::InvalidManifest(format!(
                "invalid port {port_str:?} in allowed_outbound_hosts pattern {raw:?}"
            ))
        })?;
        return Ok((&authority[..ipv6.len() + 2], Some(port)));
    }
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        let port = port_str.parse::<u16>().map_err(|_| {
            WasmHostError::InvalidManifest(format!(
                "invalid port {port_str:?} in allowed_outbound_hosts pattern {raw:?}"
            ))
        })?;
        Ok((host, Some(port)))
    } else {
        Ok((authority, None))
    }
}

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
        fiber_id: u64,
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
            match bucket.subscribers.get_mut(&fiber_id) {
                Some(existing) => {
                    existing.ref_count += 1;
                }
                None => {
                    bucket.subscribers.insert(
                        fiber_id,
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

    fn unsubscribe(&self, fiber_id: u64, topic: &str) {
        let (detach_raw, detach_shared) = {
            let mut topics = self
                .topics
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let remove_bucket = if let Some(bucket) = topics.get_mut(topic) {
                let remove_sub = if let Some(sub) = bucket.subscribers.get_mut(&fiber_id) {
                    sub.ref_count = sub.ref_count.saturating_sub(1);
                    sub.ref_count == 0
                } else {
                    false
                };
                if remove_sub {
                    bucket.subscribers.remove(&fiber_id);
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

struct FiberSubscriptionEntry {
    topic: String,
    router: Arc<WasmEventRouter>,
    seen_slots: HashSet<u64>,
}

struct FiberWatchEntry {
    key: (String, String),
    watcher: Arc<Watcher>,
    seen_slots: HashSet<u64>,
}

#[derive(Default)]
struct PluginResourceRegistryInner {
    subs_by_id: HashMap<u64, FiberSubscriptionEntry>,
    subs_by_topic: HashMap<String, u64>,
    watches_by_id: HashMap<u64, FiberWatchEntry>,
    watches_by_key: HashMap<(String, String), u64>,
}

/// Fiber-scoped registry of event subscriptions and filesystem watches shared across
/// all pooled [`WasmStoreState`] slots of a plugin fiber.
///
/// Survives single-slot traps and recycles, deduplicates repeated `events.subscribe` and
/// `fs.watch` calls across pool slots in O(1) time, allows O(1) `unsubscribe` / `unwatch`
/// from any slot, and drains all resources deterministically on fiber disposal.
pub(crate) struct PluginResourceRegistry {
    fiber_id: u64,
    max_subscriptions: usize,
    next_slot_id: AtomicU64,
    next_sub_id: AtomicU64,
    next_watch_id: AtomicU64,
    inner: Mutex<PluginResourceRegistryInner>,
}

impl PluginResourceRegistry {
    pub(crate) fn new(fiber_id: u64, max_subscriptions: usize) -> Arc<Self> {
        Arc::new(Self {
            fiber_id,
            max_subscriptions,
            next_slot_id: AtomicU64::new(1),
            next_sub_id: AtomicU64::new(1),
            next_watch_id: AtomicU64::new(1),
            inner: Mutex::new(PluginResourceRegistryInner::default()),
        })
    }

    pub(crate) fn alloc_slot_id(&self) -> u64 {
        self.next_slot_id.fetch_add(1, Ordering::Relaxed)
    }

    pub(crate) fn subscribe(
        &self,
        slot_id: u64,
        root: &Context,
        topic: String,
        event_tx: mpsc::Sender<SharedWasmEvent>,
        observer: Option<WasmPluginObserver>,
    ) -> Result<u64, String> {
        {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(&existing_id) = guard.subs_by_topic.get(&topic)
                && let Some(entry) = guard.subs_by_id.get_mut(&existing_id)
                && entry.seen_slots.insert(slot_id)
            {
                return Ok(existing_id);
            }
            if guard.subs_by_id.len() >= self.max_subscriptions {
                return Err(format!(
                    "subscription limit exceeded: max {} subscriptions allowed",
                    self.max_subscriptions
                ));
            }
        }

        let router = WasmEventRouter::for_context(root)?;
        router.subscribe(root, self.fiber_id, &topic, event_tx, observer)?;

        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(&existing_id) = guard.subs_by_topic.get(&topic)
            && let Some(entry) = guard.subs_by_id.get_mut(&existing_id)
            && entry.seen_slots.insert(slot_id)
        {
            drop(guard);
            router.unsubscribe(self.fiber_id, &topic);
            return Ok(existing_id);
        }
        if guard.subs_by_id.len() >= self.max_subscriptions {
            drop(guard);
            router.unsubscribe(self.fiber_id, &topic);
            return Err(format!(
                "subscription limit exceeded: max {} subscriptions allowed",
                self.max_subscriptions
            ));
        }

        let id = self.next_sub_id.fetch_add(1, Ordering::Relaxed);
        guard.subs_by_topic.entry(topic.clone()).or_insert(id);
        let mut seen_slots = HashSet::with_capacity(1);
        seen_slots.insert(slot_id);
        guard.subs_by_id.insert(
            id,
            FiberSubscriptionEntry {
                topic,
                router,
                seen_slots,
            },
        );
        Ok(id)
    }

    pub(crate) fn unsubscribe(&self, subscription_id: u64) -> Result<(), String> {
        let entry = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(entry) = guard.subs_by_id.remove(&subscription_id) else {
                return Err(format!("unknown subscription id {subscription_id}"));
            };
            if guard.subs_by_topic.get(&entry.topic) == Some(&subscription_id) {
                guard.subs_by_topic.remove(&entry.topic);
            }
            entry
        };
        entry.router.unsubscribe(self.fiber_id, &entry.topic);
        Ok(())
    }

    pub(crate) async fn watch(
        &self,
        slot_id: u64,
        ctx: &Context,
        scope: &WasmFsScope,
        virtual_path: &str,
        event_name: String,
        max_payload_bytes: usize,
    ) -> Result<u64, String> {
        let url = scope.resolve_canonical(virtual_path).await?;
        let canonical_root = scope.canonical_root_url().await?.clone();
        let key = (url.as_str().to_owned(), event_name.clone());

        {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if let Some(&existing_id) = guard.watches_by_key.get(&key)
                && let Some(entry) = guard.watches_by_id.get_mut(&existing_id)
                && entry.seen_slots.insert(slot_id)
            {
                return Ok(existing_id);
            }
            if guard.watches_by_id.len() >= self.max_subscriptions {
                return Err(format!(
                    "watch limit exceeded: max {} active watches allowed",
                    self.max_subscriptions
                ));
            }
        }

        let watcher = scope
            .fs()
            .watch(url, WatchOptions::default())
            .map_err(|err| err.to_string())?;

        let ctx_for_emit = ctx.clone();
        let event_name_for_emit = event_name;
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

        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(&existing_id) = guard.watches_by_key.get(&key)
            && let Some(entry) = guard.watches_by_id.get_mut(&existing_id)
            && entry.seen_slots.insert(slot_id)
        {
            drop(guard);
            watcher.dispose();
            return Ok(existing_id);
        }
        if guard.watches_by_id.len() >= self.max_subscriptions {
            drop(guard);
            watcher.dispose();
            return Err(format!(
                "watch limit exceeded: max {} active watches allowed",
                self.max_subscriptions
            ));
        }

        let watch_id = self.next_watch_id.fetch_add(1, Ordering::Relaxed);
        guard.watches_by_key.entry(key.clone()).or_insert(watch_id);
        let mut seen_slots = HashSet::with_capacity(1);
        seen_slots.insert(slot_id);
        guard.watches_by_id.insert(
            watch_id,
            FiberWatchEntry {
                key,
                watcher,
                seen_slots,
            },
        );
        Ok(watch_id)
    }

    pub(crate) fn unwatch(&self, watch_id: u64) -> Result<(), String> {
        let entry = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let Some(entry) = guard.watches_by_id.remove(&watch_id) else {
                return Err(format!("unknown watch id {watch_id}"));
            };
            if guard.watches_by_key.get(&entry.key) == Some(&watch_id) {
                guard.watches_by_key.remove(&entry.key);
            }
            entry
        };
        entry.watcher.dispose();
        Ok(())
    }

    pub(crate) fn drain_all(&self) {
        let (subs, watches): (Vec<FiberSubscriptionEntry>, Vec<FiberWatchEntry>) = {
            let mut guard = self
                .inner
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.subs_by_topic.clear();
            guard.watches_by_key.clear();
            let subs = guard.subs_by_id.drain().map(|(_, v)| v).collect();
            let watches = guard.watches_by_id.drain().map(|(_, v)| v).collect();
            (subs, watches)
        };
        for sub in subs {
            sub.router.unsubscribe(self.fiber_id, &sub.topic);
        }
        for watch in watches {
            watch.watcher.dispose();
        }
    }

    #[cfg(test)]
    fn subscription_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .subs_by_id
            .len()
    }

    #[cfg(test)]
    fn watch_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .watches_by_id
            .len()
    }
}

impl Drop for PluginResourceRegistry {
    fn drop(&mut self) {
        self.drain_all();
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
    plugin_name: Option<Arc<str>>,
    ctx: Option<Context>,
    plugin_handle: Option<WasmPluginHandleSlot>,
    allowed_events: Option<Arc<HashSet<String>>>,
    allowed_outbound_hosts: Option<Arc<OutboundHostMatcher>>,
    allowed_env: Option<Arc<HashSet<String>>>,
    allowed_kv_stores: Option<Arc<HashSet<String>>>,
    allowed_variables: Option<Arc<HashSet<String>>>,
    max_payload_bytes: usize,
    active_event_hops: Arc<AtomicU8>,
    max_event_hops: u8,
    max_routes_per_plugin: usize,
    max_head_hooks_per_plugin: usize,
    max_active_timers: usize,
    min_timer_interval_ms: u64,
}

impl WasmRpcCallerContext {
    /// Creates a trusted direct host caller context (not bound to a sandboxed plugin fiber).
    pub fn host() -> Self {
        Self {
            owner_id: None,
            plugin_name: None,
            ctx: None,
            plugin_handle: None,
            allowed_events: None,
            allowed_outbound_hosts: None,
            allowed_env: None,
            allowed_kv_stores: None,
            allowed_variables: None,
            max_payload_bytes: crate::limits::DEFAULT_MAX_PAYLOAD_BYTES,
            active_event_hops: Arc::new(AtomicU8::new(0)),
            max_event_hops: crate::limits::DEFAULT_MAX_EVENT_HOPS,
            max_routes_per_plugin: crate::limits::DEFAULT_MAX_ROUTES_PER_PLUGIN,
            max_head_hooks_per_plugin: crate::limits::DEFAULT_MAX_HEAD_HOOKS_PER_PLUGIN,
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
            plugin_name: None,
            ctx: None,
            plugin_handle: None,
            allowed_events: Some(allowed_events),
            allowed_outbound_hosts: None,
            allowed_env: None,
            allowed_kv_stores: Some(Arc::new(HashSet::new())),
            allowed_variables: Some(Arc::new(HashSet::new())),
            max_payload_bytes: limits.max_payload_bytes,
            active_event_hops: Arc::new(AtomicU8::new(0)),
            max_event_hops: limits.max_event_hops,
            max_routes_per_plugin: limits.max_routes_per_plugin,
            max_head_hooks_per_plugin: limits.max_head_hooks_per_plugin,
            max_active_timers: limits.max_active_timers,
            min_timer_interval_ms: limits.min_timer_interval_ms,
        }
    }

    /// Attaches the logical plugin name used in structured capability denial messages.
    pub fn with_plugin_name(mut self, name: impl Into<Arc<str>>) -> Self {
        self.plugin_name = Some(name.into());
        self
    }

    /// Attaches a compiled per-plugin [`OutboundHostMatcher`].
    pub fn with_allowed_outbound_hosts(mut self, matcher: Arc<OutboundHostMatcher>) -> Self {
        self.allowed_outbound_hosts = Some(matcher);
        self
    }

    /// Attaches a per-plugin `allowed_env` key set (intersected with host allowlist).
    pub fn with_allowed_env(mut self, keys: Arc<HashSet<String>>) -> Self {
        self.allowed_env = Some(keys);
        self
    }

    /// Attaches a per-plugin `allowed_kv_stores` set.
    pub fn with_allowed_kv_stores(mut self, stores: Arc<HashSet<String>>) -> Self {
        self.allowed_kv_stores = Some(stores);
        self
    }

    /// Attaches a per-plugin `allowed_variables` key set.
    pub fn with_allowed_variables(mut self, keys: Arc<HashSet<String>>) -> Self {
        self.allowed_variables = Some(keys);
        self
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
        self.active_event_hops = Arc::new(AtomicU8::new(hops));
        self
    }

    pub(crate) fn set_active_event_hops(&self, hops: u8) {
        self.active_event_hops.store(hops, Ordering::Release);
    }

    /// Returns the owning plugin fiber ID, or `None` for trusted direct host calls.
    pub fn owner_id(&self) -> Option<u64> {
        self.owner_id
    }

    /// Returns the logical plugin name, if known.
    pub fn plugin_name(&self) -> Option<&str> {
        self.plugin_name.as_deref()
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
        self.active_event_hops.load(Ordering::Acquire)
    }

    /// Returns the maximum permitted event propagation hop depth.
    pub fn max_event_hops(&self) -> u8 {
        self.max_event_hops
    }

    /// Returns the maximum concurrent HTTP routes permitted for this plugin.
    pub fn max_routes_per_plugin(&self) -> usize {
        self.max_routes_per_plugin
    }

    /// Returns the maximum concurrent SSR `<head>` hooks permitted for this plugin.
    pub fn max_head_hooks_per_plugin(&self) -> usize {
        self.max_head_hooks_per_plugin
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
            return Err(format_capability_denial(
                self.plugin_name(),
                "event",
                event_name,
                "allowed_events",
            ));
        }
        Ok(())
    }

    /// Checks whether the caller is permitted to send an outbound HTTP request to `url`.
    pub fn check_outbound_host(&self, url: &Url) -> Result<(), String> {
        if let Some(matcher) = &self.allowed_outbound_hosts
            && !matcher.is_allowed(url)
        {
            let target = match (url.host_str(), url.port_or_known_default()) {
                (Some(h), Some(p)) => format!("{}://{h}:{p}", url.scheme()),
                (Some(h), None) => format!("{}://{h}", url.scheme()),
                _ => url.as_str().to_owned(),
            };
            return Err(format_capability_denial(
                self.plugin_name(),
                "outbound host",
                &target,
                "allowed_outbound_hosts",
            ));
        }
        Ok(())
    }

    /// Returns `true` if `key` is allowed by this caller's per-plugin `allowed_env` set
    /// (or if no per-plugin `allowed_env` restriction is attached).
    pub fn is_env_key_allowed(&self, key: &str) -> bool {
        match &self.allowed_env {
            Some(allowed) => allowed.contains(key),
            None => true,
        }
    }

    /// Checks whether the caller is permitted to read environment variable `key`.
    pub fn check_env_key(&self, key: &str) -> Result<(), String> {
        if !self.is_env_key_allowed(key) {
            return Err(format_capability_denial(
                self.plugin_name(),
                "env key",
                key,
                "allowed_env",
            ));
        }
        Ok(())
    }

    /// Checks whether the caller is permitted to access KV store `store_name`.
    pub fn check_kv_store(&self, store_name: &str) -> Result<(), String> {
        if let Some(allowed) = &self.allowed_kv_stores
            && !allowed.contains(store_name)
        {
            return Err(format_capability_denial(
                self.plugin_name(),
                "kv store",
                store_name,
                "allowed_kv_stores",
            ));
        }
        Ok(())
    }

    /// Returns `true` if `key` is permitted by this caller's `allowed_variables` set.
    pub fn is_variable_allowed(&self, key: &str) -> bool {
        match &self.allowed_variables {
            Some(allowed) => allowed.contains(key),
            None => true,
        }
    }

    /// Checks whether the caller is permitted to read scoped runtime variable `key`.
    pub fn check_variable(&self, key: &str) -> Result<(), String> {
        if !self.is_variable_allowed(key) {
            return Err(format_capability_denial(
                self.plugin_name(),
                "variable",
                key,
                "allowed_variables",
            ));
        }
        Ok(())
    }

    /// Returns this caller's per-plugin `allowed_variables` set, if attached.
    pub fn allowed_variables(&self) -> Option<&HashSet<String>> {
        self.allowed_variables.as_deref()
    }

    /// Computes the next event hop count (`active_event_hops + 1`) and rejects if it exceeds
    /// `max_event_hops`.
    pub fn next_event_hops(&self, event_name: &str) -> Result<u8, String> {
        self.active_event_hops()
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

pub(crate) enum WasmRpcOutput {
    Ready(Result<Vec<u8>, String>),
    Future(BoxFuture<'static, Result<Vec<u8>, String>>),
}

#[derive(Clone, Copy)]
pub(crate) enum WasmRpcCallerRef<'a> {
    Borrowed(&'a WasmRpcCallerContext),
    Shared(&'a Arc<WasmRpcCallerContext>),
}

impl<'a> WasmRpcCallerRef<'a> {
    pub(crate) fn as_ref(self) -> &'a WasmRpcCallerContext {
        match self {
            Self::Borrowed(caller) => caller,
            Self::Shared(caller) => caller.as_ref(),
        }
    }

    #[cfg(any(feature = "http-bridge", feature = "ssr-bridge"))]
    pub(crate) fn to_arc(self) -> Arc<WasmRpcCallerContext> {
        match self {
            Self::Borrowed(caller) => Arc::new(caller.clone()),
            Self::Shared(caller) => Arc::clone(caller),
        }
    }
}

type WasmRpcDispatchHandler =
    Arc<dyn Fn(WasmRpcCallerRef<'_>, &str, Vec<u8>) -> WasmRpcOutput + Send + Sync + 'static>;

/// A host service registered in `cordis-core::ServiceRegistry` via `ctx.provide_named`
/// that handles capability-scoped binary `postcard` RPC calls from WASM plugins.
#[derive(Clone)]
pub struct WasmRpcService {
    name: String,
    handler: WasmRpcDispatchHandler,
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
            handler: Arc::new(move |_caller, method, payload| {
                WasmRpcOutput::Future(handler(method, payload))
            }),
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
        let handler = Arc::new(handler);
        Self {
            name: name.into(),
            handler: Arc::new(move |caller, method, payload| {
                WasmRpcOutput::Future(handler(caller.as_ref(), method, payload))
            }),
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
                WasmRpcOutput::Ready(handler(method, payload))
            }),
        }
    }

    /// Creates a new [`WasmRpcService`] backed by a context-aware synchronous handler closure.
    pub fn new_sync_with_context<F>(name: impl Into<String>, handler: F) -> Self
    where
        F: Fn(&WasmRpcCallerContext, &str, Vec<u8>) -> Result<Vec<u8>, String>
            + Send
            + Sync
            + 'static,
    {
        let handler = Arc::new(handler);
        Self {
            name: name.into(),
            handler: Arc::new(move |caller, method, payload| {
                WasmRpcOutput::Ready(handler(caller.as_ref(), method, payload))
            }),
        }
    }

    pub(crate) fn new_dispatch<F>(name: impl Into<String>, handler: F) -> Self
    where
        F: Fn(WasmRpcCallerRef<'_>, &str, Vec<u8>) -> WasmRpcOutput + Send + Sync + 'static,
    {
        Self {
            name: name.into(),
            handler: Arc::new(handler),
        }
    }

    /// Returns the registered service name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Invokes a method on this host service with `postcard`-encoded bytes using a
    /// trusted host [`WasmRpcCallerContext`].
    pub async fn call(&self, method: &str, payload: Vec<u8>) -> Result<Vec<u8>, String> {
        static HOST_CALLER: OnceLock<Arc<WasmRpcCallerContext>> = OnceLock::new();
        let host = HOST_CALLER.get_or_init(|| Arc::new(WasmRpcCallerContext::host()));
        self.call_with_arc_context(host, method, payload).await
    }

    /// Invokes a method on this host service with an explicit [`WasmRpcCallerContext`].
    pub async fn call_with_context(
        &self,
        caller: &WasmRpcCallerContext,
        method: &str,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, String> {
        match (self.handler)(WasmRpcCallerRef::Borrowed(caller), method, payload) {
            WasmRpcOutput::Ready(res) => res,
            WasmRpcOutput::Future(fut) => fut.await,
        }
    }

    pub(crate) async fn call_with_arc_context(
        &self,
        caller: &Arc<WasmRpcCallerContext>,
        method: &str,
        payload: Vec<u8>,
    ) -> Result<Vec<u8>, String> {
        match (self.handler)(WasmRpcCallerRef::Shared(caller), method, payload) {
            WasmRpcOutput::Ready(res) => res,
            WasmRpcOutput::Future(fut) => fut.await,
        }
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
    plugin_name: Arc<str>,
    ctx: Context,
    inject: Inject,
    fs_scope: Option<WasmFsScope>,
    allowed_events: Arc<HashSet<String>>,
    max_payload_bytes: usize,
    max_event_hops: u8,
    caller_context: Arc<WasmRpcCallerContext>,
    event_tx: mpsc::Sender<SharedWasmEvent>,
    observer: Option<WasmPluginObserver>,
    slot_id: u64,
    resources: Arc<PluginResourceRegistry>,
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
        plugin_name: Arc<str>,
        ctx: Context,
        inject: Inject,
        limits: &WasmResourceLimits,
        fs_scope: Option<WasmFsScope>,
        allowed_events: Arc<HashSet<String>>,
        allowed_outbound_hosts: Option<Arc<OutboundHostMatcher>>,
        allowed_env: Option<Arc<HashSet<String>>>,
        allowed_kv_stores: Option<Arc<HashSet<String>>>,
        allowed_variables: Option<Arc<HashSet<String>>>,
        event_tx: mpsc::Sender<SharedWasmEvent>,
        observer: Option<WasmPluginObserver>,
        handle_slot: Option<WasmPluginHandleSlot>,
        resources: Arc<PluginResourceRegistry>,
        drop_tracker: Option<&Arc<StoreDropTracker>>,
    ) -> Self {
        let slot_id = resources.alloc_slot_id();
        let caller_context = Arc::new(WasmRpcCallerContext {
            owner_id: Some(ctx.fiber().id()),
            plugin_name: Some(Arc::clone(&plugin_name)),
            ctx: Some(ctx.clone()),
            plugin_handle: handle_slot,
            allowed_events: Some(Arc::clone(&allowed_events)),
            allowed_outbound_hosts,
            allowed_env,
            allowed_kv_stores,
            allowed_variables,
            max_payload_bytes: limits.max_payload_bytes,
            active_event_hops: Arc::new(AtomicU8::new(0)),
            max_event_hops: limits.max_event_hops,
            max_routes_per_plugin: limits.max_routes_per_plugin,
            max_head_hooks_per_plugin: limits.max_head_hooks_per_plugin,
            max_active_timers: limits.max_active_timers,
            min_timer_interval_ms: limits.min_timer_interval_ms,
        });
        Self {
            limits: limits.build_store_limits(),
            wasi_ctx: wasmtime_wasi::WasiCtxBuilder::new().build(),
            wasi_table: wasmtime_wasi::ResourceTable::new(),
            plugin_name,
            ctx,
            inject,
            fs_scope,
            allowed_events,
            max_payload_bytes: limits.max_payload_bytes,
            max_event_hops: limits.max_event_hops,
            caller_context,
            event_tx,
            observer,
            slot_id,
            resources,
            _drop_guard: drop_tracker.map(StoreDropTracker::guard),
        }
    }

    pub(crate) fn set_active_event_hops(&mut self, hops: u8) {
        self.caller_context.set_active_event_hops(hops);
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
            return Err(format_capability_denial(
                Some(self.plugin_name.as_ref()),
                "event",
                event_name,
                "allowed_events",
            ));
        }
        Ok(())
    }

    fn require_fs_scope(&self, target_path: &str) -> Result<&WasmFsScope, String> {
        self.fs_scope.as_ref().ok_or_else(|| {
            format_capability_denial(
                Some(self.plugin_name.as_ref()),
                "filesystem path",
                target_path,
                "fs_root",
            )
        })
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
            return Err(format_capability_denial(
                Some(self.plugin_name.as_ref()),
                "service",
                &service_name,
                "inject",
            ));
        }
        self.check_payload_size(payload.len())?;

        let scoped = self
            .ctx
            .service_named::<WasmRpcService>(&service_name)
            .map_err(|err| format!("service \"{service_name}\" unavailable: {err}"))?;

        let response = scoped
            .call_with_arc_context(&self.caller_context, &method, payload)
            .await?;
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
            .caller_context
            .active_event_hops()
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
        let root = self.ctx.root();
        self.resources.subscribe(
            self.slot_id,
            &root,
            event_name,
            self.event_tx.clone(),
            self.observer.clone(),
        )
    }

    async fn unsubscribe(&mut self, subscription_id: u64) -> Result<(), String> {
        self.resources.unsubscribe(subscription_id)
    }
}

impl cordis::plugin::fs::Host for WasmStoreState {
    async fn read_file(&mut self, virtual_path: String) -> Result<Vec<u8>, String> {
        let scope = self.require_fs_scope(&virtual_path)?;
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
        let scope = self.require_fs_scope(&virtual_path)?;
        self.check_payload_size(data.len())?;
        let url = scope.resolve_canonical(&virtual_path).await?;
        let file = scope.fs().file(url).map_err(|err| err.to_string())?;
        file.write(WriteSource::Bytes(data), WriteOptions::default())
            .await
            .map(|_| ())
            .map_err(|err| err.to_string())
    }

    async fn stat(&mut self, virtual_path: String) -> Result<Vec<u8>, String> {
        let scope = self.require_fs_scope(&virtual_path)?;
        let url = scope.resolve_canonical(&virtual_path).await?;
        let stats = scope
            .fs()
            .stat(url, StatOptions::default())
            .await
            .map_err(|err| err.to_string())?;
        encode_postcard(&stats).map_err(|err| err.to_string())
    }

    async fn read_dir(&mut self, virtual_path: String) -> Result<Vec<u8>, String> {
        let scope = self.require_fs_scope(&virtual_path)?;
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
        let scope = self.require_fs_scope(&virtual_path)?;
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
        let scope = self.require_fs_scope(&virtual_path)?;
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
        let scope = self.require_fs_scope(&from_path)?;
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
        let scope = self.require_fs_scope(&virtual_path)?.clone();
        self.check_event_capability(&event_name)?;
        self.resources
            .watch(
                self.slot_id,
                &self.ctx,
                &scope,
                &virtual_path,
                event_name,
                self.max_payload_bytes,
            )
            .await
    }

    async fn unwatch(&mut self, watch_id: u64) -> Result<(), String> {
        self.resources.unwatch(watch_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cordis_fs::{FsError, FsErrorCode, FsProvider, FsResult, RealpathResult, SupportedOps};
    use std::sync::atomic::AtomicBool;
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

    #[test]
    fn outbound_host_matcher_exact_wildcard_port_and_scheme_rules() {
        let matcher = OutboundHostMatcher::compile([
            "api.example.com",
            "https://secure.example.org:8443",
            "*.cdn.example.net",
            "192.0.2.10:8080",
        ])
        .expect("valid patterns compile");

        assert!(matcher.is_allowed(&Url::parse("https://api.example.com/v1").unwrap()));
        assert!(matcher.is_allowed(&Url::parse("http://API.EXAMPLE.COM/v1").unwrap()));
        assert!(!matcher.is_allowed(&Url::parse("https://other.example.com/v1").unwrap()));

        // Scheme + explicit port rule
        assert!(matcher.is_allowed(&Url::parse("https://secure.example.org:8443/data").unwrap()));
        assert!(!matcher.is_allowed(&Url::parse("http://secure.example.org:8443/data").unwrap()));
        assert!(!matcher.is_allowed(&Url::parse("https://secure.example.org:9000/data").unwrap()));

        // Reverse-label suffix trie wildcard
        assert!(matcher.is_allowed(&Url::parse("https://img.cdn.example.net/a.png").unwrap()));
        assert!(matcher.is_allowed(&Url::parse("https://a.b.cdn.example.net/a.png").unwrap()));
        assert!(!matcher.is_allowed(&Url::parse("https://cdn.example.net/a.png").unwrap()));
        assert!(!matcher.is_allowed(&Url::parse("https://evil-cdn.example.net/a.png").unwrap()));

        // Exact IP:port
        assert!(matcher.is_allowed(&Url::parse("http://192.0.2.10:8080/ping").unwrap()));
        assert!(!matcher.is_allowed(&Url::parse("http://192.0.2.10:8081/ping").unwrap()));

        // Empty matcher denies everything
        let empty = OutboundHostMatcher::empty();
        assert!(empty.is_empty());
        assert!(!empty.is_allowed(&Url::parse("https://api.example.com").unwrap()));

        // Invalid patterns rejected
        assert!(OutboundHostMatcher::compile(["*"]).is_err());
        assert!(OutboundHostMatcher::compile(["*."]).is_err());
        assert!(OutboundHostMatcher::compile(["   "]).is_err());

        // Trailing dots, mixed-case wildcard hosts, and single-label hosts
        assert!(matcher.is_allowed(&Url::parse("https://api.example.com./v1").unwrap()));
        assert!(matcher.is_allowed(&Url::parse("https://API.EXAMPLE.COM./v1").unwrap()));
        assert!(matcher.is_allowed(&Url::parse("https://IMG.CDN.EXAMPLE.NET./a.png").unwrap()));
        assert!(!matcher.is_allowed(&Url::parse("https://localhost/").unwrap()));
        assert!(!matcher.is_allowed(&Url::parse("https://localhost./").unwrap()));
    }

    #[tokio::test]
    async fn plugin_resource_registry_deduplicates_across_slots_and_drains() {
        let ctx = Context::new();
        let registry = PluginResourceRegistry::new(ctx.fiber().id(), 2);
        let slot1 = registry.alloc_slot_id();
        let slot2 = registry.alloc_slot_id();
        let (tx, _rx) = mpsc::channel(4);

        // Slot 1 subscribes to "topic:x".
        let id1 = registry
            .subscribe(slot1, &ctx, "topic:x".to_owned(), tx.clone(), None)
            .unwrap();
        assert_eq!(registry.subscription_count(), 1);

        // Slot 2 subscribing to the same topic deduplicates in O(1) without inflating cap.
        let id2 = registry
            .subscribe(slot2, &ctx, "topic:x".to_owned(), tx.clone(), None)
            .unwrap();
        assert_eq!(id1, id2);
        assert_eq!(registry.subscription_count(), 1);

        // Cross-slot unsubscribe removes it cleanly in O(1).
        registry.unsubscribe(id2).unwrap();
        assert_eq!(registry.subscription_count(), 0);

        // Watch dedup + drain_all
        let fs = Fs::new();
        let _mount = fs
            .mount("memory:///", Arc::new(cordis_fs::MemoryFs::new()))
            .unwrap();
        let scope = WasmFsScope::new(fs, Url::parse("memory:///").unwrap()).unwrap();
        let w1 = registry
            .watch(
                slot1,
                &ctx,
                &scope,
                "watched",
                "fs:changed".to_owned(),
                1024,
            )
            .await
            .unwrap();
        let w2 = registry
            .watch(
                slot2,
                &ctx,
                &scope,
                "watched",
                "fs:changed".to_owned(),
                1024,
            )
            .await
            .unwrap();
        assert_eq!(w1, w2);
        assert_eq!(registry.watch_count(), 1);

        registry.drain_all();
        assert_eq!(registry.subscription_count(), 0);
        assert_eq!(registry.watch_count(), 0);
    }

    #[test]
    fn format_capability_denial_includes_plugin_target_and_manifest_field() {
        let msg = format_capability_denial(
            Some("demo-plugin"),
            "outbound host",
            "evil.example.com",
            "allowed_outbound_hosts",
        );
        assert!(msg.contains("capability denied"));
        assert!(msg.contains("demo-plugin"));
        assert!(msg.contains("evil.example.com"));
        assert!(msg.contains("allowed_outbound_hosts"));
    }

    #[tokio::test]
    async fn cached_caller_context_updates_active_event_hops_in_place() {
        let ctx = Context::new();
        let limits = WasmResourceLimits::default();
        let (event_tx, _event_rx) = mpsc::channel(16);
        let resources = PluginResourceRegistry::new(ctx.fiber().id(), limits.max_subscriptions);

        let mut state = WasmStoreState::new(
            Arc::from("hop-plugin"),
            ctx,
            Inject::empty(),
            &limits,
            None,
            Arc::new(HashSet::new()),
            None,
            None,
            None,
            None,
            event_tx,
            None,
            None,
            resources,
            None,
        );

        let initial_ptr = Arc::as_ptr(&state.caller_context);
        assert_eq!(state.caller_context.active_event_hops(), 0);

        let svc = WasmRpcService::new_sync_with_context("hops", |caller, _method, _payload| {
            Ok(vec![caller.active_event_hops()])
        });

        state.set_active_event_hops(5);
        assert_eq!(Arc::as_ptr(&state.caller_context), initial_ptr);
        assert_eq!(state.caller_context.active_event_hops(), 5);
        let res = svc
            .call_with_arc_context(&state.caller_context, "read", Vec::new())
            .await
            .unwrap();
        assert_eq!(res, vec![5]);

        // Builder `with_active_event_hops` on a clone does not mutate the original.
        let cloned = (*state.caller_context).clone().with_active_event_hops(2);
        assert_eq!(cloned.active_event_hops(), 2);
        assert_eq!(state.caller_context.active_event_hops(), 5);

        state.set_active_event_hops(0);
        assert_eq!(state.caller_context.active_event_hops(), 0);
    }
}
