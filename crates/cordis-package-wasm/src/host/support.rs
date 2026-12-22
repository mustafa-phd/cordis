#[cfg(feature = "package-manager-bridge")]
use crate::abi::{AgentInfoResponse, PackageInfo};
use crate::abi::{
    FsWatchEvent, FsWatchEventKind, HttpRpcRequest, HttpRpcResponse, LogRpcRequest, NamedTimerInfo,
    ScheduleCronRequest, ScheduleNamedTimerRequest, ScheduleTimerRequest, WasmEventEnvelope,
    encode_postcard,
};
#[cfg(feature = "ssr-bridge")]
use crate::bridges::SsrBridge;
use crate::bridges::{KvStore, ServerRouteRegistry, VariablesStore};
use crate::error::WasmHostError;
use crate::limits::WasmResourceLimits;
use crate::loader::{WasmPluginHandleSlot, WasmPluginObserver};
use crate::manifest::WasmPluginManifest;
use cordis_core::{Context, CoreError, Disposable, EventKey, EventOptions, SyncMode};
use cordis_fs::{
    Fs, WatchEvent, WatchEventKind, WatchOptions, Watcher, assert_location, resolve_path,
};
use futures_util::future::BoxFuture;
use std::collections::{HashMap, HashSet, VecDeque};
use std::ffi::OsString;
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, RwLock};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{OnceCell, mpsc};
use url::Url;

// ---------------------------------------------------------------------------
// Events (WasmEvent, SharedWasmEvent, WasmEventRouter)
// ---------------------------------------------------------------------------

pub struct WasmEvent;

impl EventKey for WasmEvent {
    const NAME: &'static str = "wasm:event";
    type Mode = SyncMode;
    type Payload = WasmEventEnvelope;
    type Output = ();
}

#[derive(Clone)]
#[doc(hidden)]
pub struct SharedWasmEvent {
    #[doc(hidden)]
    pub event_name: Arc<str>,
    #[doc(hidden)]
    pub payload: Arc<[u8]>,
    #[doc(hidden)]
    pub hops: u8,
    pub(crate) fs_watch_event: Option<FsWatchEvent>,
}

impl SharedWasmEvent {
    pub(crate) fn fs_watch(event_name: Arc<str>, event: FsWatchEvent) -> Self {
        Self {
            event_name,
            payload: Arc::from([]),
            hops: 1,
            fs_watch_event: Some(event),
        }
    }
}

static ROUTER_INIT_LOCK: OnceLock<Mutex<()>> = OnceLock::new();
const WASM_EVENT_ROUTER_SERVICE: &str = "__cordis_package_wasm::event_router";

thread_local! {
    static ACTIVE_WASM_EMIT_HOPS: std::cell::Cell<u8> = const { std::cell::Cell::new(0) };
}

pub(super) struct HopsGuard {
    prev: u8,
}

impl HopsGuard {
    pub(super) fn enter(hops: u8) -> Self {
        Self {
            prev: ACTIVE_WASM_EMIT_HOPS.with(|c| c.replace(hops)),
        }
    }
}

impl Drop for HopsGuard {
    fn drop(&mut self) {
        ACTIVE_WASM_EMIT_HOPS.with(|c| c.set(self.prev));
    }
}

fn current_wasm_emit_hops() -> u8 {
    ACTIVE_WASM_EMIT_HOPS.with(std::cell::Cell::get)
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

#[doc(hidden)]
pub struct WasmEventRouter {
    topics: RwLock<HashMap<Arc<str>, TopicBucket>>,
    shared_listener: Mutex<Option<Disposable>>,
}

impl WasmEventRouter {
    #[doc(hidden)]
    pub fn for_context(ctx: &Context) -> Result<Arc<Self>, String> {
        let root = ctx.root();
        if let Some(existing) = root.get_named::<Self>(WASM_EVENT_ROUTER_SERVICE) {
            return Ok(existing.into_inner());
        }
        let _guard = ROUTER_INIT_LOCK
            .get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if let Some(existing) = root.get_named::<Self>(WASM_EVENT_ROUTER_SERVICE) {
            return Ok(existing.into_inner());
        }
        let router = Arc::new(Self {
            topics: RwLock::new(HashMap::new()),
            shared_listener: Mutex::new(None),
        });
        let _ = root
            .provide_named(WASM_EVENT_ROUTER_SERVICE, Arc::clone(&router))
            .map_err(|e| e.to_string())?;
        Ok(router)
    }

    fn ensure_listener(self: &Arc<Self>, root: &Context) -> Result<(), String> {
        let mut slot = self
            .shared_listener
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        if slot.is_some() {
            return Ok(());
        }
        let weak = Arc::downgrade(self);
        let disposable = root
            .events()
            .on::<WasmEvent, _>(
                move |env| {
                    if let Some(router) = weak.upgrade() {
                        router.dispatch_to_topic(
                            &env.event_name,
                            Arc::from(env.payload.as_slice()),
                            env.hops,
                        );
                    }
                    Ok::<(), CoreError>(())
                },
                EventOptions::default(),
            )
            .map_err(|e| e.to_string())?;
        *slot = Some(disposable);
        Ok(())
    }

    fn dispatch_to_topic(&self, topic: &str, payload: Arc<[u8]>, hops: u8) {
        let (topic_for_observers, dropped) = {
            let topics = self.topics.read().unwrap_or_else(|p| p.into_inner());
            let Some((topic_key, bucket)) = topics.get_key_value(topic) else {
                return;
            };
            if bucket.subscribers.is_empty() {
                return;
            }
            let shared = SharedWasmEvent {
                event_name: Arc::clone(topic_key),
                payload,
                hops,
                fs_watch_event: None,
            };
            let mut dropped = Vec::new();
            for sub in bucket.subscribers.values() {
                if matches!(
                    sub.event_tx.try_send(shared.clone()),
                    Err(TrySendError::Full(_) | TrySendError::Closed(_))
                ) && let Some(obs) = &sub.observer
                {
                    dropped.push(obs.clone());
                }
            }
            (Arc::clone(topic_key), dropped)
        };
        for obs in dropped {
            obs.record_dropped_event(&topic_for_observers);
        }
    }

    #[doc(hidden)]
    pub fn subscribe(
        self: &Arc<Self>,
        root: &Context,
        fiber_id: u64,
        topic: &str,
        event_tx: mpsc::Sender<SharedWasmEvent>,
        observer: Option<WasmPluginObserver>,
    ) -> Result<(), String> {
        self.ensure_listener(root)?;
        let (needs_raw_listener, topic_arc) = {
            let mut topics = self.topics.write().unwrap_or_else(|p| p.into_inner());
            let (topic_arc, bucket) = if let Some((key, _)) = topics.get_key_value(topic) {
                (
                    Arc::clone(key),
                    topics.get_mut(topic).expect("topic exists"),
                )
            } else {
                let key: Arc<str> = Arc::from(topic);
                topics.insert(Arc::clone(&key), TopicBucket::default());
                (key, topics.get_mut(topic).expect("topic inserted"))
            };
            match bucket.subscribers.get_mut(&fiber_id) {
                Some(existing) => existing.ref_count += 1,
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
            (bucket.raw_listener.is_none(), topic_arc)
        };

        if needs_raw_listener {
            let weak = Arc::downgrade(self);
            let disposable = root
                .events()
                .on_raw(
                    topic,
                    move |payload| {
                        if let Some(router) = weak.upgrade() {
                            router.dispatch_to_topic(&topic_arc, payload, current_wasm_emit_hops());
                        }
                        Ok(())
                    },
                    EventOptions::global(),
                )
                .map_err(|e| e.to_string())?;
            let redundant = {
                let mut topics = self.topics.write().unwrap_or_else(|p| p.into_inner());
                if let Some(bucket) = topics.get_mut(topic)
                    && bucket.raw_listener.is_none()
                {
                    bucket.raw_listener = Some(disposable);
                    None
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

    #[doc(hidden)]
    pub fn unsubscribe(&self, fiber_id: u64, topic: &str) {
        let (detach_raw, detach_shared) = {
            let mut topics = self.topics.write().unwrap_or_else(|p| p.into_inner());
            let remove_bucket = if let Some(bucket) = topics.get_mut(topic) {
                if let Some(sub) = bucket.subscribers.get_mut(&fiber_id) {
                    sub.ref_count = sub.ref_count.saturating_sub(1);
                    if sub.ref_count == 0 {
                        bucket.subscribers.remove(&fiber_id);
                    }
                }
                bucket.subscribers.is_empty()
            } else {
                false
            };
            let detach_raw = remove_bucket
                .then(|| topics.remove(topic).and_then(|mut b| b.raw_listener.take()))
                .flatten();
            let detach_shared = topics
                .is_empty()
                .then(|| {
                    self.shared_listener
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .take()
                })
                .flatten();
            (detach_raw, detach_shared)
        };
        if let Some(d) = detach_raw {
            let _ = d.dispose_sync();
        }
        if let Some(d) = detach_shared {
            let _ = d.dispose_sync();
        }
    }

    #[doc(hidden)]
    pub fn topic_count(&self) -> usize {
        self.topics.read().unwrap_or_else(|p| p.into_inner()).len()
    }
}

impl Drop for WasmEventRouter {
    fn drop(&mut self) {
        let raw_listeners: Vec<Disposable> = self
            .topics
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .drain()
            .filter_map(|(_, mut b)| b.raw_listener.take())
            .collect();
        for d in raw_listeners {
            let _ = d.dispose_sync();
        }
        if let Some(d) = self
            .shared_listener
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take()
        {
            let _ = d.dispose_sync();
        }
    }
}

// ---------------------------------------------------------------------------
// Filesystem Scope (WasmFsScope)
// ---------------------------------------------------------------------------

const MAX_SYMLINK_HOPS: usize = 40;

enum OwnedComponent {
    Prefix(OsString),
    RootDir,
    CurDir,
    ParentDir,
    Normal(OsString),
}

impl From<Component<'_>> for OwnedComponent {
    fn from(c: Component<'_>) -> Self {
        match c {
            Component::Prefix(p) => Self::Prefix(p.as_os_str().to_os_string()),
            Component::RootDir => Self::RootDir,
            Component::CurDir => Self::CurDir,
            Component::ParentDir => Self::ParentDir,
            Component::Normal(s) => Self::Normal(s.to_os_string()),
        }
    }
}

fn url_is_within_boundary(boundary: &Url, target: &Url) -> bool {
    let root_str = boundary.as_str();
    let target_str = target.as_str();
    if root_str.ends_with('/') {
        target_str == root_str.trim_end_matches('/') || target_str.starts_with(root_str)
    } else {
        target_str == root_str
            || (target_str.starts_with(root_str)
                && target_str.as_bytes().get(root_str.len()) == Some(&b'/'))
    }
}

fn validate_file_sub_scope_path(
    canon_parent: &Path,
    rel_child: &Path,
    sub_root: &str,
) -> Result<(), WasmHostError> {
    let mut current = canon_parent.to_path_buf();
    let mut pending: VecDeque<OwnedComponent> =
        rel_child.components().map(OwnedComponent::from).collect();
    let mut hops = 0usize;
    while let Some(c) = pending.pop_front() {
        match c {
            OwnedComponent::CurDir => {}
            OwnedComponent::ParentDir => {
                current.pop();
            }
            OwnedComponent::RootDir => {
                current.clear();
                current.push(Path::new(std::path::MAIN_SEPARATOR_STR));
            }
            OwnedComponent::Prefix(p) => {
                current = PathBuf::from(p);
            }
            OwnedComponent::Normal(seg) => {
                current.push(seg);
                match std::fs::symlink_metadata(&current) {
                    Ok(meta) if meta.file_type().is_symlink() => {
                        hops += 1;
                        if hops > MAX_SYMLINK_HOPS {
                            return Err(WasmHostError::CapabilityDenied(format!(
                                "access denied: fs_root {sub_root:?} exceeded maximum symlink depth"
                            )));
                        }
                        let target = std::fs::read_link(&current).map_err(|e| WasmHostError::CapabilityDenied(format!("access denied: failed to inspect symlink for fs_root {sub_root:?}: {e}")))?;
                        if target.is_absolute() {
                            current.clear();
                        } else {
                            current.pop();
                        }
                        for next in target.components().rev() {
                            pending.push_front(OwnedComponent::from(next));
                        }
                    }
                    Ok(_) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => {
                        return Err(WasmHostError::CapabilityDenied(format!(
                            "access denied: failed to validate fs_root {sub_root:?}: {e}"
                        )));
                    }
                }
            }
        }
    }
    if !current.starts_with(canon_parent) {
        return Err(WasmHostError::CapabilityDenied(format!(
            "access denied: fs_root {sub_root:?} symlink escapes workspace root"
        )));
    }
    Ok(())
}

#[derive(Clone)]
pub struct WasmFsScope {
    fs: Fs,
    root_url: Url,
    canonical_root: Arc<OnceCell<Url>>,
    parent_boundary: Option<Arc<Url>>,
}

impl WasmFsScope {
    pub fn new(fs: Fs, root_url: Url) -> Result<Self, WasmHostError> {
        Self::new_with_boundary(fs, root_url, None)
    }

    fn new_with_boundary(
        fs: Fs,
        root_url: Url,
        parent_boundary: Option<Arc<Url>>,
    ) -> Result<Self, WasmHostError> {
        assert_location(&root_url).map_err(|e| WasmHostError::CapabilityDenied(e.to_string()))?;
        let mut normalized = root_url.as_str().to_owned();
        if !normalized.ends_with('/') {
            normalized.push('/');
        }
        let root_url =
            Url::parse(&normalized).map_err(|e| WasmHostError::CapabilityDenied(e.to_string()))?;
        Ok(Self {
            fs,
            root_url,
            canonical_root: Arc::new(OnceCell::new()),
            parent_boundary,
        })
    }

    pub fn resolve_sandboxed(&self, virtual_path: &str) -> Result<Url, String> {
        let trimmed = virtual_path.trim_start_matches('/');
        let resolved = resolve_path(trimmed, Some(&self.root_url))
            .map_err(|e| format!("invalid virtual path {virtual_path:?}: {e}"))?;
        assert_location(&resolved)
            .map_err(|e| format!("invalid virtual location {virtual_path:?}: {e}"))?;
        if !resolved.as_str().starts_with(self.root_url.as_str()) {
            return Err(format!(
                "access denied: virtual path {virtual_path:?} escapes sandbox root"
            ));
        }
        Ok(resolved)
    }

    pub async fn resolve_canonical(&self, virtual_path: &str) -> Result<Url, String> {
        let lexical_target = self.resolve_sandboxed(virtual_path)?;
        let canonical_root = self.canonical_root_url().await.map_err(|_| {
            format!("access denied: virtual path {virtual_path:?} escapes sandbox root")
        })?;
        let canonical_target = self.fs.realpath(lexical_target).await.map_err(|e| {
            format!(
                "access denied: failed to resolve virtual path {virtual_path:?}: {}",
                e.code
            )
        })?;
        if !url_is_within_boundary(canonical_root, &canonical_target)
            || self
                .parent_boundary
                .as_ref()
                .is_some_and(|b| !url_is_within_boundary(b, &canonical_target))
        {
            return Err(format!(
                "access denied: virtual path {virtual_path:?} escapes sandbox root"
            ));
        }
        Ok(canonical_target)
    }

    pub async fn canonical_root_url(&self) -> Result<&Url, String> {
        self.canonical_root
            .get_or_try_init(|| async {
                let resolved = self
                    .fs
                    .realpath(self.root_url.clone())
                    .await
                    .map_err(|_| "access denied: failed to resolve sandbox root".to_owned())?;
                if self
                    .parent_boundary
                    .as_ref()
                    .is_some_and(|b| !url_is_within_boundary(b, &resolved))
                {
                    return Err(
                        "access denied: sandbox root escapes parent workspace boundary".to_owned(),
                    );
                }
                Ok(resolved)
            })
            .await
    }

    pub async fn is_canonical_root(&self, url: &Url) -> Result<bool, String> {
        let root = self.canonical_root_url().await?;
        Ok(url.as_str().trim_end_matches('/') == root.as_str().trim_end_matches('/'))
    }

    pub fn to_virtual_path(canonical_root: &Url, url: &Url) -> String {
        let root_trimmed = canonical_root.as_str().trim_end_matches('/');
        url.as_str()
            .strip_prefix(root_trimmed)
            .map(|r| r.trim_start_matches('/').to_owned())
            .unwrap_or_default()
    }

    pub fn fs(&self) -> &Fs {
        &self.fs
    }
    pub fn root_url(&self) -> &Url {
        &self.root_url
    }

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
        if trimmed.contains('\0')
            || trimmed.split(['/', '\\']).any(|s| s == "..")
            || (trimmed.len() >= 2
                && trimmed.as_bytes()[0].is_ascii_alphabetic()
                && trimmed.as_bytes()[1] == b':')
        {
            return Err(WasmHostError::CapabilityDenied(format!(
                "fs_root {sub_root:?} contains forbidden path traversal, prefix, or NUL byte"
            )));
        }
        let resolved = resolve_path(trimmed, Some(&self.root_url)).map_err(|e| {
            WasmHostError::CapabilityDenied(format!("invalid fs_root {sub_root:?}: {e}"))
        })?;
        assert_location(&resolved).map_err(|e| {
            WasmHostError::CapabilityDenied(format!("invalid fs_root {sub_root:?}: {e}"))
        })?;
        if !resolved.as_str().starts_with(self.root_url.as_str()) {
            return Err(WasmHostError::CapabilityDenied(format!(
                "access denied: fs_root {sub_root:?} escapes workspace root"
            )));
        }
        let parent_boundary = if self.root_url.scheme() == "file" {
            let parent_path = self.root_url.to_file_path().map_err(|()| {
                WasmHostError::CapabilityDenied(format!(
                    "access denied: invalid workspace file path for fs_root {sub_root:?}"
                ))
            })?;
            let child_path = resolved.to_file_path().map_err(|()| {
                WasmHostError::CapabilityDenied(format!(
                    "access denied: invalid target file path for fs_root {sub_root:?}"
                ))
            })?;
            let canon_parent = std::fs::canonicalize(&parent_path).map_err(|e| WasmHostError::CapabilityDenied(format!("access denied: failed to canonicalize workspace root for fs_root {sub_root:?}: {e}")))?;
            let canon_parent_url = Url::from_directory_path(&canon_parent).map_err(|()| WasmHostError::CapabilityDenied(format!("access denied: failed to encode canonical workspace root for fs_root {sub_root:?}")))?;
            if self
                .parent_boundary
                .as_ref()
                .is_some_and(|b| !url_is_within_boundary(b, &canon_parent_url))
            {
                return Err(WasmHostError::CapabilityDenied(format!(
                    "access denied: workspace root escapes parent boundary for fs_root {sub_root:?}"
                )));
            }
            let rel_child = child_path.strip_prefix(&parent_path).map_err(|_| {
                WasmHostError::CapabilityDenied(format!(
                    "access denied: fs_root {sub_root:?} escapes workspace root"
                ))
            })?;
            validate_file_sub_scope_path(&canon_parent, rel_child, sub_root)?;
            Some(
                self.parent_boundary
                    .clone()
                    .unwrap_or_else(|| Arc::new(canon_parent_url)),
            )
        } else {
            self.parent_boundary.clone()
        };
        Self::new_with_boundary(self.fs.clone(), resolved, parent_boundary)
    }
}

// ---------------------------------------------------------------------------
// Capability Matcher & Formatting
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CapabilitySource {
    #[default]
    Loader,
    Manifest,
}

pub fn format_capability_denial(
    plugin_name: Option<&str>,
    target_kind: &str,
    target: &str,
    manifest_field: &str,
) -> String {
    format_capability_denial_with_source(
        plugin_name,
        target_kind,
        target,
        manifest_field,
        CapabilitySource::Manifest,
    )
}

pub fn format_capability_denial_with_source(
    plugin_name: Option<&str>,
    target_kind: &str,
    target: &str,
    capability_field: &str,
    source: CapabilitySource,
) -> String {
    let hint = match source {
        CapabilitySource::Manifest => format!("add to manifest `{capability_field}`"),
        CapabilitySource::Loader => match capability_field {
            "allowed_events" => "grant via `WasmPluginLoader::with_allowed_events`".to_owned(),
            "allowed_outbound_hosts" => {
                "grant via `WasmPluginLoader::with_allowed_outbound_hosts`".to_owned()
            }
            "allowed_env" => "grant via `WasmPluginLoader::with_allowed_env`".to_owned(),
            "allowed_kv_stores" => {
                "grant via `WasmPluginLoader::with_allowed_kv_stores`".to_owned()
            }
            "allowed_variables" => {
                "grant via `WasmPluginLoader::with_allowed_variables`".to_owned()
            }
            "fs_root" => "configure via `WasmPluginLoader::with_fs_scope`".to_owned(),
            "inject" => "add to `Inject` passed to `WasmPluginLoader::into_component`".to_owned(),
            other => format!("configure `{other}` on `WasmPluginLoader`"),
        },
    };
    match plugin_name.filter(|s| !s.trim().is_empty()) {
        Some(name) => format!(
            "capability denied for plugin \"{name}\": {target_kind} \"{target}\" is not permitted ({hint})"
        ),
        None => format!("capability denied: {target_kind} \"{target}\" is not permitted ({hint})"),
    }
}

type SchemePortRule = (Option<String>, Option<u16>);

#[derive(Debug, Default, Clone)]
struct SuffixTrieNode {
    children: HashMap<String, SuffixTrieNode>,
    rules: Vec<SchemePortRule>,
}

impl SuffixTrieNode {
    fn merge(&mut self, other: Self) {
        self.rules.extend(other.rules);
        for (label, child) in other.children {
            match self.children.entry(label) {
                std::collections::hash_map::Entry::Occupied(mut o) => o.get_mut().merge(child),
                std::collections::hash_map::Entry::Vacant(v) => {
                    v.insert(child);
                }
            }
        }
    }
}

#[derive(Debug, Default, Clone)]
pub struct OutboundHostMatcher {
    exact: HashMap<String, Vec<SchemePortRule>>,
    wildcard_root: SuffixTrieNode,
    rule_count: usize,
}

impl OutboundHostMatcher {
    pub fn empty() -> Self {
        Self::default()
    }

    pub fn compile<'a, I: IntoIterator<Item = &'a str>>(
        patterns: I,
    ) -> Result<Self, WasmHostError> {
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

    pub fn is_empty(&self) -> bool {
        self.rule_count == 0
    }

    pub(crate) fn merge(&mut self, other: Self) {
        if other.rule_count == 0 {
            return;
        }
        for (host, rules) in other.exact {
            self.exact.entry(host).or_default().extend(rules);
        }
        self.wildcard_root.merge(other.wildcard_root);
        self.rule_count = self.rule_count.saturating_add(other.rule_count);
    }

    pub fn is_allowed(&self, url: &Url) -> bool {
        if self.rule_count == 0 {
            return false;
        }
        let scheme = url.scheme();
        let Some(trimmed) = url
            .host_str()
            .map(|h| h.trim_end_matches('.'))
            .filter(|h| !h.is_empty())
        else {
            return false;
        };
        let host_cow: std::borrow::Cow<'_, str> = if trimmed.bytes().any(|b| b.is_ascii_uppercase())
        {
            std::borrow::Cow::Owned(trimmed.to_ascii_lowercase())
        } else {
            std::borrow::Cow::Borrowed(trimmed)
        };
        let host = host_cow.as_ref();
        let port = url.port_or_known_default();
        if self.exact.get(host).is_some_and(|rules| {
            rules
                .iter()
                .any(|(rs, rp)| rule_matches(rs.as_deref(), *rp, scheme, port))
        }) {
            return true;
        }
        if self.wildcard_root.children.is_empty() {
            return false;
        }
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
    rule_scheme.is_none_or(|rs| rs == scheme) && rule_port.is_none_or(|rp| Some(rp) == port)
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
        let port_str = rest.strip_prefix(':').ok_or_else(|| {
            WasmHostError::InvalidManifest(format!(
                "invalid port syntax in allowed_outbound_hosts pattern {raw:?}"
            ))
        })?;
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

#[derive(Debug, Clone)]
pub struct WasmCapabilitySet {
    pub(crate) allowed_events: Arc<HashSet<String>>,
    pub(crate) allowed_outbound_hosts: Arc<OutboundHostMatcher>,
    pub(crate) allowed_env: Arc<HashSet<String>>,
    pub(crate) allowed_kv_stores: Arc<HashSet<String>>,
    pub(crate) allowed_variables: Arc<HashSet<String>>,
}

impl Default for WasmCapabilitySet {
    fn default() -> Self {
        Self {
            allowed_events: Arc::new(HashSet::new()),
            allowed_outbound_hosts: Arc::new(OutboundHostMatcher::empty()),
            allowed_env: Arc::new(HashSet::new()),
            allowed_kv_stores: Arc::new(HashSet::new()),
            allowed_variables: Arc::new(HashSet::new()),
        }
    }
}

impl WasmCapabilitySet {
    pub fn deny_all() -> Self {
        Self::default()
    }

    pub fn from_manifest(manifest: &WasmPluginManifest) -> Result<Self, WasmHostError> {
        let allowed_outbound_hosts = Arc::new(OutboundHostMatcher::compile(
            manifest.allowed_outbound_hosts.iter().map(String::as_str),
        )?);
        Ok(Self {
            allowed_events: Arc::new(manifest.allowed_events.clone()),
            allowed_outbound_hosts,
            allowed_env: Arc::new(manifest.allowed_env.clone()),
            allowed_kv_stores: Arc::new(manifest.allowed_kv_stores.clone()),
            allowed_variables: Arc::new(manifest.allowed_variables.clone()),
        })
    }

    fn extend_set(
        target: &mut Arc<HashSet<String>>,
        items: impl IntoIterator<Item = impl Into<String>>,
    ) {
        let mut allowed = (**target).clone();
        allowed.extend(items.into_iter().map(Into::into));
        *target = Arc::new(allowed);
    }

    pub fn with_allowed_events<I: IntoIterator<Item = S>, S: Into<String>>(
        mut self,
        topics: I,
    ) -> Self {
        Self::extend_set(&mut self.allowed_events, topics);
        self
    }

    pub fn with_allowed_outbound_hosts<I: IntoIterator<Item = S>, S: AsRef<str>>(
        mut self,
        hosts: I,
    ) -> Result<Self, WasmHostError> {
        let patterns: Vec<S> = hosts.into_iter().collect();
        let compiled = OutboundHostMatcher::compile(patterns.iter().map(AsRef::as_ref))?;
        if self.allowed_outbound_hosts.is_empty() {
            self.allowed_outbound_hosts = Arc::new(compiled);
        } else {
            let mut merged = (*self.allowed_outbound_hosts).clone();
            merged.merge(compiled);
            self.allowed_outbound_hosts = Arc::new(merged);
        }
        Ok(self)
    }

    pub fn with_allowed_env<I: IntoIterator<Item = S>, S: Into<String>>(mut self, keys: I) -> Self {
        Self::extend_set(&mut self.allowed_env, keys);
        self
    }

    pub fn with_allowed_kv_stores<I: IntoIterator<Item = S>, S: Into<String>>(
        mut self,
        stores: I,
    ) -> Self {
        Self::extend_set(&mut self.allowed_kv_stores, stores);
        self
    }

    pub fn with_allowed_variables<I: IntoIterator<Item = S>, S: Into<String>>(
        mut self,
        keys: I,
    ) -> Self {
        Self::extend_set(&mut self.allowed_variables, keys);
        self
    }

    pub fn allowed_events(&self) -> &HashSet<String> {
        &self.allowed_events
    }
    pub fn allowed_outbound_hosts(&self) -> &OutboundHostMatcher {
        &self.allowed_outbound_hosts
    }
    pub fn allowed_env(&self) -> &HashSet<String> {
        &self.allowed_env
    }
    pub fn allowed_kv_stores(&self) -> &HashSet<String> {
        &self.allowed_kv_stores
    }
    pub fn allowed_variables(&self) -> &HashSet<String> {
        &self.allowed_variables
    }
}

// ---------------------------------------------------------------------------
// Fiber Resource Registry (PluginResourceRegistry)
// ---------------------------------------------------------------------------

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
    closed: bool,
    subs_by_id: HashMap<u64, FiberSubscriptionEntry>,
    subs_by_topic: HashMap<String, u64>,
    watches_by_id: HashMap<u64, FiberWatchEntry>,
    watches_by_key: HashMap<(String, String), u64>,
    service_listener: Option<Disposable>,
}

pub(super) const UNCACHED_SERVICE_EPOCH: u64 = u64::MAX;

fn map_watch_kind(kind: WatchEventKind) -> FsWatchEventKind {
    match kind {
        WatchEventKind::Create => FsWatchEventKind::Create,
        WatchEventKind::Modify => FsWatchEventKind::Modify,
        WatchEventKind::Remove => FsWatchEventKind::Remove,
        WatchEventKind::Any => FsWatchEventKind::Any,
        WatchEventKind::CreateDir => FsWatchEventKind::CreateDir,
        WatchEventKind::RemoveDir => FsWatchEventKind::RemoveDir,
    }
}

#[doc(hidden)]
pub struct PluginResourceRegistry {
    fiber_id: u64,
    max_subscriptions: usize,
    next_slot_id: AtomicU64,
    next_sub_id: AtomicU64,
    next_watch_id: AtomicU64,
    service_epoch: Arc<AtomicU64>,
    inner: Mutex<PluginResourceRegistryInner>,
}

impl PluginResourceRegistry {
    #[doc(hidden)]
    pub fn new(ctx: &Context, max_subscriptions: usize) -> Arc<Self> {
        let service_epoch = Arc::new(AtomicU64::new(0));
        let epoch_for_listener = Arc::clone(&service_epoch);
        let service_listener = ctx
            .services()
            .on_service(move |_| {
                let _ =
                    epoch_for_listener.try_update(Ordering::Release, Ordering::Acquire, |cur| {
                        if cur == UNCACHED_SERVICE_EPOCH {
                            None
                        } else if cur >= UNCACHED_SERVICE_EPOCH - 1 {
                            Some(UNCACHED_SERVICE_EPOCH)
                        } else {
                            Some(cur + 1)
                        }
                    });
                Ok(())
            })
            .ok();
        if service_listener.is_none() {
            service_epoch.store(UNCACHED_SERVICE_EPOCH, Ordering::Release);
        }
        Arc::new(Self {
            fiber_id: ctx.fiber().id(),
            max_subscriptions,
            next_slot_id: AtomicU64::new(1),
            next_sub_id: AtomicU64::new(1),
            next_watch_id: AtomicU64::new(1),
            service_epoch,
            inner: Mutex::new(PluginResourceRegistryInner {
                service_listener,
                ..Default::default()
            }),
        })
    }

    #[inline]
    #[doc(hidden)]
    pub fn service_epoch(&self) -> u64 {
        self.service_epoch.load(Ordering::Acquire)
    }

    #[doc(hidden)]
    pub fn alloc_slot_id(&self) -> u64 {
        self.next_slot_id.fetch_add(1, Ordering::Relaxed)
    }

    #[doc(hidden)]
    pub fn subscribe(
        &self,
        slot_id: u64,
        root: &Context,
        topic: String,
        event_tx: mpsc::Sender<SharedWasmEvent>,
        observer: Option<WasmPluginObserver>,
    ) -> Result<u64, String> {
        {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            if guard.closed {
                return Err("plugin resource registry is closed".to_owned());
            }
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
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if guard.closed {
            drop(guard);
            router.unsubscribe(self.fiber_id, &topic);
            return Err("plugin resource registry is closed".to_owned());
        }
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

    #[doc(hidden)]
    pub fn unsubscribe(&self, subscription_id: u64) -> Result<(), String> {
        let entry = {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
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

    async fn watch_with_handler<F>(
        &self,
        slot_id: u64,
        scope: &WasmFsScope,
        virtual_path: &str,
        event_name: String,
        attach_handler: F,
    ) -> Result<u64, String>
    where
        F: FnOnce(&Arc<Watcher>, Url, String),
    {
        let url = scope.resolve_canonical(virtual_path).await?;
        let canonical_root = scope.canonical_root_url().await?.clone();
        let key = (url.as_str().to_owned(), event_name.clone());
        {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            if guard.closed {
                return Err("plugin resource registry is closed".to_owned());
            }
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
            .map_err(|e| e.to_string())?;
        attach_handler(&watcher, canonical_root, event_name);
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if guard.closed {
            drop(guard);
            watcher.dispose();
            return Err("plugin resource registry is closed".to_owned());
        }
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

    #[doc(hidden)]
    pub async fn watch(
        &self,
        slot_id: u64,
        ctx: &Context,
        scope: &WasmFsScope,
        virtual_path: &str,
        event_name: String,
        max_payload_bytes: usize,
    ) -> Result<u64, String> {
        let ctx_for_emit = ctx.clone();
        self.watch_with_handler(
            slot_id,
            scope,
            virtual_path,
            event_name,
            move |watcher, canonical_root, event_name| {
                let _unsub = watcher.on_event(move |event: WatchEvent| {
                    if ctx_for_emit.events().listener_count(&event_name) == 0 {
                        return;
                    }
                    let wire = FsWatchEvent {
                        path: WasmFsScope::to_virtual_path(&canonical_root, &event.url),
                        kind: map_watch_kind(event.kind),
                    };
                    if let Ok(payload) = encode_postcard(&wire)
                        && payload.len() <= max_payload_bytes
                    {
                        let _hops_guard = HopsGuard::enter(1);
                        let _ = ctx_for_emit
                            .events()
                            .emit_raw(&event_name, Arc::from(payload));
                    }
                });
            },
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn watch_v2(
        &self,
        slot_id: u64,
        scope: &WasmFsScope,
        virtual_path: &str,
        event_name: String,
        max_payload_bytes: usize,
        event_tx: mpsc::Sender<SharedWasmEvent>,
        observer: Option<WasmPluginObserver>,
    ) -> Result<u64, String> {
        self.watch_with_handler(
            slot_id,
            scope,
            virtual_path,
            event_name,
            move |watcher, canonical_root, event_name| {
                let event_name_arc: Arc<str> = Arc::from(event_name.as_str());
                let _unsub = watcher.on_event(move |event: WatchEvent| {
                    let rel_path = WasmFsScope::to_virtual_path(&canonical_root, &event.url);
                    if rel_path.len() > max_payload_bytes {
                        return;
                    }
                    let wire = FsWatchEvent {
                        path: rel_path,
                        kind: map_watch_kind(event.kind),
                    };
                    let shared = SharedWasmEvent::fs_watch(Arc::clone(&event_name_arc), wire);
                    if event_tx.try_send(shared).is_err()
                        && let Some(obs) = &observer
                    {
                        obs.record_dropped_event(&event_name_arc);
                    }
                });
            },
        )
        .await
    }

    #[doc(hidden)]
    pub fn unwatch(&self, watch_id: u64) -> Result<(), String> {
        let entry = {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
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

    #[doc(hidden)]
    pub fn close(&self) {
        self.service_epoch
            .store(UNCACHED_SERVICE_EPOCH, Ordering::Release);
        self.inner.lock().unwrap_or_else(|p| p.into_inner()).closed = true;
    }

    #[doc(hidden)]
    pub fn drain_all(&self) {
        self.service_epoch
            .store(UNCACHED_SERVICE_EPOCH, Ordering::Release);
        let (subs, watches, service_listener) = {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            guard.closed = true;
            guard.subs_by_topic.clear();
            guard.watches_by_key.clear();
            (
                guard.subs_by_id.drain().map(|(_, v)| v).collect::<Vec<_>>(),
                guard
                    .watches_by_id
                    .drain()
                    .map(|(_, v)| v)
                    .collect::<Vec<_>>(),
                guard.service_listener.take(),
            )
        };
        if let Some(l) = service_listener {
            let _ = l.dispose_sync();
        }
        for s in subs {
            s.router.unsubscribe(self.fiber_id, &s.topic);
        }
        for w in watches {
            w.watcher.dispose();
        }
    }

    #[doc(hidden)]
    pub fn subscription_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .subs_by_id
            .len()
    }

    #[doc(hidden)]
    pub fn watch_count(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .watches_by_id
            .len()
    }
}

impl Drop for PluginResourceRegistry {
    fn drop(&mut self) {
        self.drain_all();
    }
}

// ---------------------------------------------------------------------------
// RPC Service & Caller Context
// ---------------------------------------------------------------------------

pub type WasmRpcHandler = Arc<
    dyn Fn(&str, Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>> + Send + Sync + 'static,
>;
pub type WasmRpcContextHandler = Arc<
    dyn Fn(&WasmRpcCallerContext, &str, Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>>
        + Send
        + Sync
        + 'static,
>;

#[derive(Clone)]
pub struct WasmRpcCallerContext {
    pub(super) owner_id: Option<u64>,
    pub(super) plugin_name: Option<Arc<str>>,
    pub(super) ctx: Option<Context>,
    pub(super) plugin_handle: Option<WasmPluginHandleSlot>,
    pub(super) capability_source: CapabilitySource,
    pub(super) allowed_events: Option<Arc<HashSet<String>>>,
    pub(super) allowed_outbound_hosts: Option<Arc<OutboundHostMatcher>>,
    pub(super) allowed_env: Option<Arc<HashSet<String>>>,
    pub(super) allowed_kv_stores: Option<Arc<HashSet<String>>>,
    pub(super) allowed_variables: Option<Arc<HashSet<String>>>,
    pub(super) max_payload_bytes: usize,
    pub(super) active_event_hops: Arc<AtomicU8>,
    pub(super) max_event_hops: u8,
    pub(super) max_routes_per_plugin: usize,
    pub(super) max_head_hooks_per_plugin: usize,
    pub(super) max_active_timers: usize,
    pub(super) min_timer_interval_ms: u64,
}

impl WasmRpcCallerContext {
    pub fn host() -> Self {
        Self {
            owner_id: None,
            plugin_name: None,
            ctx: None,
            plugin_handle: None,
            capability_source: CapabilitySource::Loader,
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
            capability_source: CapabilitySource::Loader,
            allowed_events: Some(allowed_events),
            allowed_outbound_hosts: Some(Arc::new(OutboundHostMatcher::empty())),
            allowed_env: Some(Arc::new(HashSet::new())),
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

    pub fn with_plugin_name(mut self, name: impl Into<Arc<str>>) -> Self {
        self.plugin_name = Some(name.into());
        self
    }
    pub fn with_capability_source(mut self, source: CapabilitySource) -> Self {
        self.capability_source = source;
        self
    }
    pub fn with_allowed_outbound_hosts(mut self, matcher: Arc<OutboundHostMatcher>) -> Self {
        self.allowed_outbound_hosts = Some(matcher);
        self
    }
    pub fn with_allowed_env(mut self, keys: Arc<HashSet<String>>) -> Self {
        self.allowed_env = Some(keys);
        self
    }
    pub fn with_allowed_kv_stores(mut self, stores: Arc<HashSet<String>>) -> Self {
        self.allowed_kv_stores = Some(stores);
        self
    }
    pub fn with_allowed_variables(mut self, keys: Arc<HashSet<String>>) -> Self {
        self.allowed_variables = Some(keys);
        self
    }
    pub fn with_context(mut self, ctx: Context) -> Self {
        self.ctx = Some(ctx);
        self
    }
    pub fn with_plugin_handle(mut self, slot: WasmPluginHandleSlot) -> Self {
        self.plugin_handle = Some(slot);
        self
    }
    pub fn with_active_event_hops(mut self, hops: u8) -> Self {
        self.active_event_hops = Arc::new(AtomicU8::new(hops));
        self
    }
    pub(crate) fn set_active_event_hops(&self, hops: u8) {
        self.active_event_hops.store(hops, Ordering::Release);
    }

    pub fn owner_id(&self) -> Option<u64> {
        self.owner_id
    }
    pub fn plugin_name(&self) -> Option<&str> {
        self.plugin_name.as_deref()
    }
    pub fn capability_source(&self) -> CapabilitySource {
        self.capability_source
    }
    pub fn is_host(&self) -> bool {
        self.owner_id.is_none()
    }
    pub fn ctx(&self) -> Option<&Context> {
        self.ctx.as_ref()
    }
    pub fn plugin_handle(&self) -> Option<&WasmPluginHandleSlot> {
        self.plugin_handle.as_ref()
    }
    pub fn max_payload_bytes(&self) -> usize {
        self.max_payload_bytes
    }
    pub fn active_event_hops(&self) -> u8 {
        self.active_event_hops.load(Ordering::Acquire)
    }
    pub fn max_event_hops(&self) -> u8 {
        self.max_event_hops
    }
    pub fn max_routes_per_plugin(&self) -> usize {
        self.max_routes_per_plugin
    }
    pub fn max_head_hooks_per_plugin(&self) -> usize {
        self.max_head_hooks_per_plugin
    }
    pub fn max_active_timers(&self) -> usize {
        self.max_active_timers
    }
    pub fn min_timer_interval_ms(&self) -> u64 {
        self.min_timer_interval_ms
    }
    pub fn allowed_variables(&self) -> Option<&HashSet<String>> {
        self.allowed_variables.as_deref()
    }

    fn deny(&self, kind: &str, target: &str, field: &str) -> String {
        format_capability_denial_with_source(
            self.plugin_name(),
            kind,
            target,
            field,
            self.capability_source,
        )
    }

    pub fn check_event_capability(&self, event_name: &str) -> Result<(), String> {
        if self
            .allowed_events
            .as_ref()
            .is_some_and(|a| !a.contains(event_name))
        {
            return Err(self.deny("event", event_name, "allowed_events"));
        }
        Ok(())
    }

    pub fn check_outbound_host(&self, url: &Url) -> Result<(), String> {
        if self
            .allowed_outbound_hosts
            .as_ref()
            .is_some_and(|m| !m.is_allowed(url))
        {
            let target = match (url.host_str(), url.port_or_known_default()) {
                (Some(h), Some(p)) => format!("{}://{h}:{p}", url.scheme()),
                (Some(h), None) => format!("{}://{h}", url.scheme()),
                _ => url.as_str().to_owned(),
            };
            return Err(self.deny("outbound host", &target, "allowed_outbound_hosts"));
        }
        Ok(())
    }

    pub fn is_env_key_allowed(&self, key: &str) -> bool {
        self.allowed_env.as_ref().is_none_or(|a| a.contains(key))
    }

    pub fn check_env_key(&self, key: &str) -> Result<(), String> {
        if !self.is_env_key_allowed(key) {
            return Err(self.deny("env key", key, "allowed_env"));
        }
        Ok(())
    }

    pub fn check_kv_store(&self, store_name: &str) -> Result<(), String> {
        if self
            .allowed_kv_stores
            .as_ref()
            .is_some_and(|a| !a.contains(store_name))
        {
            return Err(self.deny("kv store", store_name, "allowed_kv_stores"));
        }
        Ok(())
    }

    pub fn is_variable_allowed(&self, key: &str) -> bool {
        self.allowed_variables
            .as_ref()
            .is_none_or(|a| a.contains(key))
    }

    pub fn check_variable(&self, key: &str) -> Result<(), String> {
        if !self.is_variable_allowed(key) {
            return Err(self.deny("variable", key, "allowed_variables"));
        }
        Ok(())
    }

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
            Self::Borrowed(c) => c,
            Self::Shared(c) => c.as_ref(),
        }
    }

    #[cfg(any(feature = "http-bridge", feature = "ssr-bridge"))]
    pub(crate) fn to_arc(self) -> Arc<WasmRpcCallerContext> {
        match self {
            Self::Borrowed(c) => Arc::new(c.clone()),
            Self::Shared(c) => Arc::clone(c),
        }
    }
}

type WasmRpcDispatchHandler =
    Arc<dyn Fn(WasmRpcCallerRef<'_>, &str, Vec<u8>) -> WasmRpcOutput + Send + Sync + 'static>;
pub(crate) type TypedHttpHandler = Arc<
    dyn Fn(
            Arc<WasmRpcCallerContext>,
            HttpRpcRequest,
        ) -> BoxFuture<'static, Result<HttpRpcResponse, String>>
        + Send
        + Sync
        + 'static,
>;
pub(crate) type TypedLoggerHandler =
    Arc<dyn Fn(&WasmRpcCallerContext, LogRpcRequest) + Send + Sync + 'static>;

#[allow(clippy::type_complexity)]
#[derive(Clone)]
pub(crate) struct TypedEnvBridge {
    pub(crate) get:
        Arc<dyn Fn(&WasmRpcCallerContext, &str) -> Result<Option<String>, String> + Send + Sync>,
    pub(crate) list:
        Arc<dyn Fn(&WasmRpcCallerContext) -> Result<Vec<String>, String> + Send + Sync>,
}

#[allow(clippy::type_complexity)]
#[derive(Clone)]
pub(crate) struct TypedTimerBridge {
    pub(crate) schedule: Arc<
        dyn Fn(&WasmRpcCallerContext, ScheduleTimerRequest) -> Result<u64, String>
            + Send
            + Sync
            + 'static,
    >,
    pub(crate) cancel:
        Arc<dyn Fn(&WasmRpcCallerContext, u64) -> Result<bool, String> + Send + Sync + 'static>,
    pub(crate) schedule_cron: Arc<
        dyn Fn(&WasmRpcCallerContext, ScheduleCronRequest) -> Result<u64, String>
            + Send
            + Sync
            + 'static,
    >,
    pub(crate) schedule_named: Arc<
        dyn Fn(&WasmRpcCallerContext, ScheduleNamedTimerRequest) -> Result<u64, String>
            + Send
            + Sync
            + 'static,
    >,
    pub(crate) pause_named:
        Arc<dyn Fn(&WasmRpcCallerContext, &str) -> Result<bool, String> + Send + Sync + 'static>,
    pub(crate) resume_named:
        Arc<dyn Fn(&WasmRpcCallerContext, &str) -> Result<bool, String> + Send + Sync + 'static>,
    pub(crate) cancel_named:
        Arc<dyn Fn(&WasmRpcCallerContext, &str) -> Result<bool, String> + Send + Sync + 'static>,
    pub(crate) get_named: Arc<
        dyn Fn(&WasmRpcCallerContext, String) -> Result<Option<NamedTimerInfo>, String>
            + Send
            + Sync
            + 'static,
    >,
    pub(crate) list_named: Arc<
        dyn Fn(&WasmRpcCallerContext) -> Result<Vec<NamedTimerInfo>, String>
            + Send
            + Sync
            + 'static,
    >,
}

#[cfg(feature = "package-manager-bridge")]
#[allow(clippy::type_complexity)]
#[derive(Clone)]
pub(crate) struct TypedPackageManagerBridge {
    pub(crate) get: Arc<
        dyn Fn(String) -> BoxFuture<'static, Result<Option<PackageInfo>, String>>
            + Send
            + Sync
            + 'static,
    >,
    pub(crate) list: Arc<
        dyn Fn() -> BoxFuture<'static, Result<Vec<PackageInfo>, String>> + Send + Sync + 'static,
    >,
    pub(crate) resolve: Arc<
        dyn Fn(String, Option<String>) -> BoxFuture<'static, Result<Option<String>, String>>
            + Send
            + Sync
            + 'static,
    >,
    pub(crate) agent: Arc<
        dyn Fn() -> BoxFuture<'static, Result<AgentInfoResponse, String>> + Send + Sync + 'static,
    >,
}

#[derive(Clone)]
pub(crate) enum TypedBridge {
    Http(TypedHttpHandler),
    Kv(KvStore),
    Variables(VariablesStore),
    Logger(TypedLoggerHandler),
    Env(TypedEnvBridge),
    Server(ServerRouteRegistry),
    #[cfg(feature = "ssr-bridge")]
    Ssr(SsrBridge),
    Timer(TypedTimerBridge),
    #[cfg(feature = "package-manager-bridge")]
    PackageManager(TypedPackageManagerBridge),
}

#[derive(Clone)]
pub struct WasmRpcService {
    name: String,
    handler: WasmRpcDispatchHandler,
    typed_bridge: Option<TypedBridge>,
}

impl WasmRpcService {
    pub fn new<
        F: Fn(&str, Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>> + Send + Sync + 'static,
    >(
        name: impl Into<String>,
        handler: F,
    ) -> Self {
        let h = Arc::new(handler);
        Self::new_dispatch(name, move |_, m, p| WasmRpcOutput::Future(h(m, p)))
    }

    pub fn new_with_context<
        F: Fn(&WasmRpcCallerContext, &str, Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>>
            + Send
            + Sync
            + 'static,
    >(
        name: impl Into<String>,
        handler: F,
    ) -> Self {
        let h = Arc::new(handler);
        Self::new_dispatch(name, move |c, m, p| {
            WasmRpcOutput::Future(h(c.as_ref(), m, p))
        })
    }

    pub fn new_sync<F: Fn(&str, Vec<u8>) -> Result<Vec<u8>, String> + Send + Sync + 'static>(
        name: impl Into<String>,
        handler: F,
    ) -> Self {
        let h = Arc::new(handler);
        Self::new_dispatch(name, move |_, m, p| WasmRpcOutput::Ready(h(m, p)))
    }

    pub fn new_sync_with_context<
        F: Fn(&WasmRpcCallerContext, &str, Vec<u8>) -> Result<Vec<u8>, String> + Send + Sync + 'static,
    >(
        name: impl Into<String>,
        handler: F,
    ) -> Self {
        let h = Arc::new(handler);
        Self::new_dispatch(name, move |c, m, p| {
            WasmRpcOutput::Ready(h(c.as_ref(), m, p))
        })
    }

    pub(crate) fn new_dispatch<
        F: Fn(WasmRpcCallerRef<'_>, &str, Vec<u8>) -> WasmRpcOutput + Send + Sync + 'static,
    >(
        name: impl Into<String>,
        handler: F,
    ) -> Self {
        Self {
            name: name.into(),
            handler: Arc::new(handler),
            typed_bridge: None,
        }
    }

    #[inline]
    pub(crate) fn typed_bridge(&self) -> Option<&TypedBridge> {
        self.typed_bridge.as_ref()
    }

    pub(crate) fn with_typed_http<
        F: Fn(
                Arc<WasmRpcCallerContext>,
                HttpRpcRequest,
            ) -> BoxFuture<'static, Result<HttpRpcResponse, String>>
            + Send
            + Sync
            + 'static,
    >(
        mut self,
        handler: F,
    ) -> Self {
        self.typed_bridge = Some(TypedBridge::Http(Arc::new(handler)));
        self
    }

    pub(crate) fn with_typed_kv(mut self, store: KvStore) -> Self {
        self.typed_bridge = Some(TypedBridge::Kv(store));
        self
    }
    pub(crate) fn with_typed_variables(mut self, store: VariablesStore) -> Self {
        self.typed_bridge = Some(TypedBridge::Variables(store));
        self
    }
    pub(crate) fn with_typed_logger<
        F: Fn(&WasmRpcCallerContext, LogRpcRequest) + Send + Sync + 'static,
    >(
        mut self,
        handler: F,
    ) -> Self {
        self.typed_bridge = Some(TypedBridge::Logger(Arc::new(handler)));
        self
    }

    pub(crate) fn with_typed_env<G, L>(mut self, get: G, list: L) -> Self
    where
        G: Fn(&WasmRpcCallerContext, &str) -> Result<Option<String>, String>
            + Send
            + Sync
            + 'static,
        L: Fn(&WasmRpcCallerContext) -> Result<Vec<String>, String> + Send + Sync + 'static,
    {
        self.typed_bridge = Some(TypedBridge::Env(TypedEnvBridge {
            get: Arc::new(get),
            list: Arc::new(list),
        }));
        self
    }

    pub(crate) fn with_typed_server(mut self, registry: ServerRouteRegistry) -> Self {
        self.typed_bridge = Some(TypedBridge::Server(registry));
        self
    }

    #[cfg(feature = "ssr-bridge")]
    pub(crate) fn with_typed_ssr(mut self, bridge: SsrBridge) -> Self {
        self.typed_bridge = Some(TypedBridge::Ssr(bridge));
        self
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn with_typed_timer(
        mut self,
        schedule: impl Fn(&WasmRpcCallerContext, ScheduleTimerRequest) -> Result<u64, String>
        + Send
        + Sync
        + 'static,
        cancel: impl Fn(&WasmRpcCallerContext, u64) -> Result<bool, String> + Send + Sync + 'static,
        schedule_cron: impl Fn(&WasmRpcCallerContext, ScheduleCronRequest) -> Result<u64, String>
        + Send
        + Sync
        + 'static,
        schedule_named: impl Fn(&WasmRpcCallerContext, ScheduleNamedTimerRequest) -> Result<u64, String>
        + Send
        + Sync
        + 'static,
        pause_named: impl Fn(&WasmRpcCallerContext, &str) -> Result<bool, String>
        + Send
        + Sync
        + 'static,
        resume_named: impl Fn(&WasmRpcCallerContext, &str) -> Result<bool, String>
        + Send
        + Sync
        + 'static,
        cancel_named: impl Fn(&WasmRpcCallerContext, &str) -> Result<bool, String>
        + Send
        + Sync
        + 'static,
        get_named: impl Fn(&WasmRpcCallerContext, String) -> Result<Option<NamedTimerInfo>, String>
        + Send
        + Sync
        + 'static,
        list_named: impl Fn(&WasmRpcCallerContext) -> Result<Vec<NamedTimerInfo>, String>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.typed_bridge = Some(TypedBridge::Timer(TypedTimerBridge {
            schedule: Arc::new(schedule),
            cancel: Arc::new(cancel),
            schedule_cron: Arc::new(schedule_cron),
            schedule_named: Arc::new(schedule_named),
            pause_named: Arc::new(pause_named),
            resume_named: Arc::new(resume_named),
            cancel_named: Arc::new(cancel_named),
            get_named: Arc::new(get_named),
            list_named: Arc::new(list_named),
        }));
        self
    }

    #[cfg(feature = "package-manager-bridge")]
    pub(crate) fn with_typed_package_manager(
        mut self,
        get: impl Fn(String) -> BoxFuture<'static, Result<Option<PackageInfo>, String>>
        + Send
        + Sync
        + 'static,
        list: impl Fn() -> BoxFuture<'static, Result<Vec<PackageInfo>, String>> + Send + Sync + 'static,
        resolve: impl Fn(String, Option<String>) -> BoxFuture<'static, Result<Option<String>, String>>
        + Send
        + Sync
        + 'static,
        agent: impl Fn() -> BoxFuture<'static, Result<AgentInfoResponse, String>>
        + Send
        + Sync
        + 'static,
    ) -> Self {
        self.typed_bridge = Some(TypedBridge::PackageManager(TypedPackageManagerBridge {
            get: Arc::new(get),
            list: Arc::new(list),
            resolve: Arc::new(resolve),
            agent: Arc::new(agent),
        }));
        self
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub async fn call(&self, method: &str, payload: Vec<u8>) -> Result<Vec<u8>, String> {
        static HOST_CALLER: OnceLock<Arc<WasmRpcCallerContext>> = OnceLock::new();
        let host = HOST_CALLER.get_or_init(|| Arc::new(WasmRpcCallerContext::host()));
        self.call_with_arc_context(host, method, payload).await
    }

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

    #[doc(hidden)]
    pub async fn call_with_arc_context(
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
