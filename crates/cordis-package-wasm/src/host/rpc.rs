use super::matcher::{CapabilitySource, OutboundHostMatcher, format_capability_denial_with_source};
#[cfg(feature = "package-manager-bridge")]
use crate::abi::{AgentInfoResponse, PackageInfo};
use crate::abi::{
    HttpRpcRequest, HttpRpcResponse, LogRpcRequest, NamedTimerInfo, ScheduleCronRequest,
    ScheduleNamedTimerRequest, ScheduleTimerRequest,
};
#[cfg(feature = "ssr-bridge")]
use crate::bridges::SsrBridge;
use crate::bridges::{KvStore, ServerRouteRegistry, VariablesStore};
use crate::limits::WasmResourceLimits;
use crate::loader::WasmPluginHandleSlot;
use cordis_core::Context;
use futures_util::future::BoxFuture;
use std::collections::HashSet;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, OnceLock};
use url::Url;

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
    /// Creates a trusted direct host caller context (not bound to a sandboxed plugin fiber).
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

    /// Attaches the logical plugin name used in structured capability denial messages.
    pub fn with_plugin_name(mut self, name: impl Into<Arc<str>>) -> Self {
        self.plugin_name = Some(name.into());
        self
    }

    /// Sets the [`CapabilitySource`] used to tailor capability denial hints.
    pub fn with_capability_source(mut self, source: CapabilitySource) -> Self {
        self.capability_source = source;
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

    /// Returns the [`CapabilitySource`] for this caller context.
    pub fn capability_source(&self) -> CapabilitySource {
        self.capability_source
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
            return Err(format_capability_denial_with_source(
                self.plugin_name(),
                "event",
                event_name,
                "allowed_events",
                self.capability_source,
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
            return Err(format_capability_denial_with_source(
                self.plugin_name(),
                "outbound host",
                &target,
                "allowed_outbound_hosts",
                self.capability_source,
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
            return Err(format_capability_denial_with_source(
                self.plugin_name(),
                "env key",
                key,
                "allowed_env",
                self.capability_source,
            ));
        }
        Ok(())
    }

    /// Checks whether the caller is permitted to access KV store `store_name`.
    pub fn check_kv_store(&self, store_name: &str) -> Result<(), String> {
        if let Some(allowed) = &self.allowed_kv_stores
            && !allowed.contains(store_name)
        {
            return Err(format_capability_denial_with_source(
                self.plugin_name(),
                "kv store",
                store_name,
                "allowed_kv_stores",
                self.capability_source,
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
            return Err(format_capability_denial_with_source(
                self.plugin_name(),
                "variable",
                key,
                "allowed_variables",
                self.capability_source,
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

type TypedEnvGetHandler =
    Arc<dyn Fn(&WasmRpcCallerContext, &str) -> Result<Option<String>, String> + Send + Sync>;

type TypedEnvListHandler =
    Arc<dyn Fn(&WasmRpcCallerContext) -> Result<Vec<String>, String> + Send + Sync>;

#[derive(Clone)]
pub(crate) struct TypedEnvBridge {
    pub(crate) get: TypedEnvGetHandler,
    pub(crate) list: TypedEnvListHandler,
}

type TypedTimerScheduleFn = Arc<
    dyn Fn(&WasmRpcCallerContext, ScheduleTimerRequest) -> Result<u64, String>
        + Send
        + Sync
        + 'static,
>;
type TypedTimerCancelFn =
    Arc<dyn Fn(&WasmRpcCallerContext, u64) -> Result<bool, String> + Send + Sync + 'static>;
type TypedTimerScheduleCronFn = Arc<
    dyn Fn(&WasmRpcCallerContext, ScheduleCronRequest) -> Result<u64, String>
        + Send
        + Sync
        + 'static,
>;
type TypedTimerScheduleNamedFn = Arc<
    dyn Fn(&WasmRpcCallerContext, ScheduleNamedTimerRequest) -> Result<u64, String>
        + Send
        + Sync
        + 'static,
>;
type TypedTimerNamedBoolFn =
    Arc<dyn Fn(&WasmRpcCallerContext, &str) -> Result<bool, String> + Send + Sync + 'static>;
type TypedTimerGetNamedFn = Arc<
    dyn Fn(&WasmRpcCallerContext, String) -> Result<Option<NamedTimerInfo>, String>
        + Send
        + Sync
        + 'static,
>;
type TypedTimerListNamedFn = Arc<
    dyn Fn(&WasmRpcCallerContext) -> Result<Vec<NamedTimerInfo>, String> + Send + Sync + 'static,
>;

#[derive(Clone)]
pub(crate) struct TypedTimerBridge {
    pub(crate) schedule: TypedTimerScheduleFn,
    pub(crate) cancel: TypedTimerCancelFn,
    pub(crate) schedule_cron: TypedTimerScheduleCronFn,
    pub(crate) schedule_named: TypedTimerScheduleNamedFn,
    pub(crate) pause_named: TypedTimerNamedBoolFn,
    pub(crate) resume_named: TypedTimerNamedBoolFn,
    pub(crate) cancel_named: TypedTimerNamedBoolFn,
    pub(crate) get_named: TypedTimerGetNamedFn,
    pub(crate) list_named: TypedTimerListNamedFn,
}

#[cfg(feature = "package-manager-bridge")]
type TypedPmGetFn = Arc<
    dyn Fn(String) -> BoxFuture<'static, Result<Option<PackageInfo>, String>>
        + Send
        + Sync
        + 'static,
>;
#[cfg(feature = "package-manager-bridge")]
type TypedPmListFn =
    Arc<dyn Fn() -> BoxFuture<'static, Result<Vec<PackageInfo>, String>> + Send + Sync + 'static>;
#[cfg(feature = "package-manager-bridge")]
type TypedPmResolveFn = Arc<
    dyn Fn(String, Option<String>) -> BoxFuture<'static, Result<Option<String>, String>>
        + Send
        + Sync
        + 'static,
>;
#[cfg(feature = "package-manager-bridge")]
type TypedPmAgentFn =
    Arc<dyn Fn() -> BoxFuture<'static, Result<AgentInfoResponse, String>> + Send + Sync + 'static>;

#[cfg(feature = "package-manager-bridge")]
#[derive(Clone)]
pub(crate) struct TypedPackageManagerBridge {
    pub(crate) get: TypedPmGetFn,
    pub(crate) list: TypedPmListFn,
    pub(crate) resolve: TypedPmResolveFn,
    pub(crate) agent: TypedPmAgentFn,
}

/// Internal O(1) direct typed dispatch handle attached by built-in host bridges
/// so `cordis:plugin@0.2.0` typed hostcalls bypass `postcard` framing entirely.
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

/// A host service registered in `cordis-core::ServiceRegistry` via `ctx.provide_named`
/// that handles capability-scoped binary `postcard` RPC calls from WASM plugins.
#[derive(Clone)]
pub struct WasmRpcService {
    name: String,
    handler: WasmRpcDispatchHandler,
    typed_bridge: Option<TypedBridge>,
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
            typed_bridge: None,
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
            typed_bridge: None,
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
            typed_bridge: None,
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
            typed_bridge: None,
        }
    }

    pub(crate) fn new_dispatch<F>(name: impl Into<String>, handler: F) -> Self
    where
        F: Fn(WasmRpcCallerRef<'_>, &str, Vec<u8>) -> WasmRpcOutput + Send + Sync + 'static,
    {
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

    pub(crate) fn with_typed_http<F>(mut self, handler: F) -> Self
    where
        F: Fn(
                Arc<WasmRpcCallerContext>,
                HttpRpcRequest,
            ) -> BoxFuture<'static, Result<HttpRpcResponse, String>>
            + Send
            + Sync
            + 'static,
    {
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

    pub(crate) fn with_typed_logger<F>(mut self, handler: F) -> Self
    where
        F: Fn(&WasmRpcCallerContext, LogRpcRequest) + Send + Sync + 'static,
    {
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
