//! Pre-wired binary `postcard` [`WasmRpcService`] bridges for core Cordis host services:
//! `http`, `timer`, `logger`, `env`, and `server`.
//!
//! Every bridge uses O(1) method/allowlist lookups (`HashMap` / `HashSet`), strict
//! `postcard::take_from_bytes` decoding (rejecting trailing bytes, zero JSON),
//! and relies on [`crate::host::WasmStoreState`] `Inject` capability enforcement.

use crate::abi::{
    CancelTimerRequest, CancelTimerResponse, EnvGetRequest, EnvGetResponse, EnvListResponse,
    HttpRequestEnvelope, HttpResponseEnvelope, HttpRpcRequest, HttpRpcResponse, LogRpcLevel,
    LogRpcRequest, RegisterRouteRequest, RegisterRouteResponse, SERVICE_ENV, SERVICE_HTTP,
    SERVICE_LOGGER, SERVICE_SERVER, SERVICE_TIMER, ScheduleTimerRequest, ScheduleTimerResponse,
    UnregisterRouteRequest, UnregisterRouteResponse, WasmEventEnvelope, decode_postcard,
    encode_postcard,
};
use crate::error::{WasmErrorContext, WasmHostError, WasmLifecycleStage};
use crate::host::{WasmEvent, WasmRpcCallerContext, WasmRpcService};
use crate::limits::{DEFAULT_MAX_GLOBAL_ACTIVE_TIMERS, DEFAULT_MAX_GLOBAL_ROUTES};
use crate::loader::WasmPluginHandle;
use cordis_core::{Context, EffectOutput};
use cordis_logger::{LogValue, LoggerLevel, LoggerService, LoggerType};
use cordis_timer::{CancellationScope, TimerHandle, TimerService};
use futures_util::future::BoxFuture;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

type MethodFn =
    Arc<dyn Fn(Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>> + Send + Sync + 'static>;

type ContextMethodFn = Arc<
    dyn Fn(&WasmRpcCallerContext, Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>>
        + Send
        + Sync
        + 'static,
>;

fn build_routed_service(
    service_name: &'static str,
    routes: HashMap<&'static str, MethodFn>,
) -> WasmRpcService {
    let routes = Arc::new(routes);
    WasmRpcService::new(service_name, move |method, payload| {
        let handler = routes.get(method).cloned();
        let method_owned = method.to_owned();
        Box::pin(async move {
            match handler {
                Some(func) => func(payload).await,
                None => Err(format!(
                    "unknown method \"{method_owned}\" on service \"{service_name}\""
                )),
            }
        })
    })
}

fn build_context_routed_service(
    service_name: &'static str,
    routes: HashMap<&'static str, ContextMethodFn>,
) -> WasmRpcService {
    let routes = Arc::new(routes);
    WasmRpcService::new_with_context(service_name, move |caller, method, payload| {
        let handler = routes.get(method).cloned();
        let method_owned = method.to_owned();
        let caller = caller.clone();
        Box::pin(async move {
            match handler {
                Some(func) => func(&caller, payload).await,
                None => Err(format!(
                    "unknown method \"{method_owned}\" on service \"{service_name}\""
                )),
            }
        })
    })
}

/// Async handler callback invoked by [`http_rpc_service`] for outbound HTTP requests.
pub type HttpRpcExecutor = Arc<
    dyn Fn(HttpRpcRequest) -> BoxFuture<'static, Result<HttpRpcResponse, String>>
        + Send
        + Sync
        + 'static,
>;

/// Creates a pre-wired `http` [`WasmRpcService`] bridge backed by an async HTTP executor.
///
/// Supported methods:
/// - `"request"`: [`HttpRpcRequest`] -> [`HttpRpcResponse`]
pub fn http_rpc_service<F>(executor: F) -> WasmRpcService
where
    F: Fn(HttpRpcRequest) -> BoxFuture<'static, Result<HttpRpcResponse, String>>
        + Send
        + Sync
        + 'static,
{
    let executor: HttpRpcExecutor = Arc::new(executor);
    let mut routes: HashMap<&'static str, MethodFn> = HashMap::with_capacity(1);
    routes.insert(
        "request",
        Arc::new(move |payload| {
            let executor = Arc::clone(&executor);
            Box::pin(async move {
                let req: HttpRpcRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                let resp = executor(req).await?;
                encode_postcard(&resp).map_err(|err| err.to_string())
            })
        }),
    );
    build_routed_service(SERVICE_HTTP, routes)
}

struct OwnedTimer {
    owner_id: Option<u64>,
    handle: Option<TimerHandle>,
}

#[derive(Default)]
struct TimerRegistryInner {
    by_id: HashMap<u64, OwnedTimer>,
    by_owner: HashMap<u64, HashSet<u64>>,
    hooked_owners: HashSet<u64>,
}

struct TimerRegistryState {
    next_id: AtomicU64,
    max_global_timers: usize,
    inner: Mutex<TimerRegistryInner>,
}

impl TimerRegistryState {
    fn new(max_global_timers: usize) -> Arc<Self> {
        Arc::new(Self {
            next_id: AtomicU64::new(1),
            max_global_timers,
            inner: Mutex::new(TimerRegistryInner::default()),
        })
    }

    fn ensure_owner_teardown(
        self: &Arc<Self>,
        caller: &WasmRpcCallerContext,
    ) -> Result<(), String> {
        let (Some(owner_id), Some(ctx)) = (caller.owner_id(), caller.ctx()) else {
            return Ok(());
        };
        let needs_hook = {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            guard.hooked_owners.insert(owner_id)
        };
        if !needs_hook {
            return Ok(());
        }
        let state = Arc::clone(self);
        if let Err(err) = ctx.effect(
            move || {
                let state = Arc::clone(&state);
                Ok(EffectOutput::sync(move || {
                    state.cancel_owner(owner_id);
                    Ok(())
                }))
            },
            Some("wasm:timer:owner"),
        ) {
            self.inner
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .hooked_owners
                .remove(&owner_id);
            return Err(format!(
                "failed to bind timer cleanup to plugin fiber: {err}"
            ));
        }
        Ok(())
    }

    fn reserve(&self, caller: &WasmRpcCallerContext) -> Result<u64, String> {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if guard.by_id.len() >= self.max_global_timers {
            return Err(format!(
                "timer limit exceeded: global max {} active timers reached",
                self.max_global_timers
            ));
        }
        let owner_id = caller.owner_id();
        if let Some(oid) = owner_id {
            let owned = guard.by_owner.get(&oid).map_or(0, HashSet::len);
            if owned >= caller.max_active_timers() {
                return Err(format!(
                    "timer limit exceeded: max {} active timers allowed per plugin",
                    caller.max_active_timers()
                ));
            }
        }
        let timer_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        guard.by_id.insert(
            timer_id,
            OwnedTimer {
                owner_id,
                handle: None,
            },
        );
        if let Some(oid) = owner_id {
            guard.by_owner.entry(oid).or_default().insert(timer_id);
        }
        Ok(timer_id)
    }

    fn attach_handle(&self, timer_id: u64, handle: TimerHandle) {
        let disposed_early = {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            if let Some(entry) = guard.by_id.get_mut(&timer_id) {
                entry.handle = Some(handle);
                None
            } else {
                Some(handle)
            }
        };
        if let Some(handle) = disposed_early {
            handle.dispose();
        }
    }

    fn remove_fired(&self, timer_id: u64) {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(entry) = guard.by_id.remove(&timer_id)
            && let Some(oid) = entry.owner_id
        {
            let empty = if let Some(set) = guard.by_owner.get_mut(&oid) {
                set.remove(&timer_id);
                set.is_empty()
            } else {
                false
            };
            if empty {
                guard.by_owner.remove(&oid);
            }
        }
    }

    fn cancel_for_caller(
        &self,
        caller: &WasmRpcCallerContext,
        timer_id: u64,
    ) -> Result<bool, String> {
        let handle = {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            let Some(entry) = guard.by_id.get(&timer_id) else {
                return Ok(false);
            };
            if caller.owner_id().is_some() && entry.owner_id != caller.owner_id() {
                return Err(format!(
                    "permission denied: timer {timer_id} is owned by another plugin"
                ));
            }
            let entry = guard.by_id.remove(&timer_id).expect("timer present");
            if let Some(oid) = entry.owner_id {
                let empty = if let Some(set) = guard.by_owner.get_mut(&oid) {
                    set.remove(&timer_id);
                    set.is_empty()
                } else {
                    false
                };
                if empty {
                    guard.by_owner.remove(&oid);
                }
            }
            entry.handle
        };
        if let Some(handle) = handle {
            handle.dispose();
        }
        Ok(true)
    }

    fn cancel_owner(&self, owner_id: u64) {
        let handles: Vec<TimerHandle> = {
            let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
            guard.hooked_owners.remove(&owner_id);
            let Some(ids) = guard.by_owner.remove(&owner_id) else {
                return;
            };
            ids.into_iter()
                .filter_map(|id| guard.by_id.remove(&id).and_then(|entry| entry.handle))
                .collect()
        };
        for handle in handles {
            handle.dispose();
        }
    }

    fn clear_all(&self) {
        let mut guard = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        guard.by_id.clear();
        guard.by_owner.clear();
        guard.hooked_owners.clear();
    }
}

/// Creates a pre-wired `timer` [`WasmRpcService`] bridge backed by [`cordis_timer::TimerService`].
///
/// Timers scheduled through this bridge are bound to `scope` and to each calling plugin's
/// `cordis-core` fiber: when either `scope.dispose()` or the owning plugin fiber is disposed,
/// pending timeouts and intervals are cancelled automatically.
///
/// Enforces:
/// - Caller deny-by-default `allowed_events` capability check on `event_name`
/// - Event hop-depth limit (`active_event_hops + 1 <= max_event_hops`) propagated on emitted events
/// - Per-plugin and global active timer quotas
/// - Minimum repeating timer interval (`min_timer_interval_ms`) to prevent 0ms interval DoS
/// - Caller ownership verification on `cancel`
///
/// Supported methods:
/// - `"schedule"`: [`ScheduleTimerRequest`] -> [`ScheduleTimerResponse`]
/// - `"cancel"`: [`CancelTimerRequest`] -> [`CancelTimerResponse`]
pub fn timer_rpc_service(scope: CancellationScope, ctx: Context) -> WasmRpcService {
    timer_rpc_service_with_global_limit(scope, ctx, DEFAULT_MAX_GLOBAL_ACTIVE_TIMERS)
}

/// Creates a pre-wired `timer` [`WasmRpcService`] bridge with an explicit global active timer cap.
pub fn timer_rpc_service_with_global_limit(
    scope: CancellationScope,
    ctx: Context,
    max_global_timers: usize,
) -> WasmRpcService {
    let state = TimerRegistryState::new(max_global_timers);
    let state_for_scope = Arc::clone(&state);
    scope.on_dispose(move || {
        state_for_scope.clear_all();
    });

    let timer = Arc::new(TimerService::new(scope));
    let mut routes: HashMap<&'static str, ContextMethodFn> = HashMap::with_capacity(2);

    {
        let timer = Arc::clone(&timer);
        let state = Arc::clone(&state);
        let ctx = ctx.clone();
        routes.insert(
            "schedule",
            Arc::new(move |caller, payload| {
                let timer = Arc::clone(&timer);
                let state = Arc::clone(&state);
                let ctx = ctx.clone();
                let caller = caller.clone();
                Box::pin(async move {
                    let req: ScheduleTimerRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    if timer.scope().is_disposed() {
                        return Err("timer scope has been disposed".to_owned());
                    }
                    caller.check_event_capability(&req.event_name)?;
                    let next_hops = caller.next_event_hops(&req.event_name)?;
                    if req.repeat && req.delay_ms < caller.min_timer_interval_ms() {
                        return Err(format!(
                            "timer interval {}ms is below minimum allowed {}ms",
                            req.delay_ms,
                            caller.min_timer_interval_ms()
                        ));
                    }
                    state.ensure_owner_teardown(&caller)?;
                    let timer_id = state.reserve(&caller)?;

                    let delay = Duration::from_millis(req.delay_ms);
                    let handle = if req.repeat {
                        let event_name = req.event_name;
                        let event_payload = req.payload;
                        timer.interval_cb(delay, move || {
                            let envelope = WasmEventEnvelope {
                                event_name: event_name.clone(),
                                payload: event_payload.clone(),
                                hops: next_hops,
                            };
                            let _ = ctx.events().emit::<WasmEvent>(&envelope);
                        })
                    } else {
                        let state_cleanup = Arc::clone(&state);
                        let event_name = req.event_name;
                        let event_payload = req.payload;
                        timer.timeout_cb(delay, move || {
                            state_cleanup.remove_fired(timer_id);
                            let envelope = WasmEventEnvelope {
                                event_name,
                                payload: event_payload,
                                hops: next_hops,
                            };
                            let _ = ctx.events().emit::<WasmEvent>(&envelope);
                        })
                    };
                    state.attach_handle(timer_id, handle);
                    encode_postcard(&ScheduleTimerResponse { timer_id })
                        .map_err(|err| err.to_string())
                })
            }),
        );
    }

    {
        let state = Arc::clone(&state);
        routes.insert(
            "cancel",
            Arc::new(move |caller, payload| {
                let state = Arc::clone(&state);
                let caller = caller.clone();
                Box::pin(async move {
                    let req: CancelTimerRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    let cancelled = state.cancel_for_caller(&caller, req.timer_id)?;
                    encode_postcard(&CancelTimerResponse { cancelled })
                        .map_err(|err| err.to_string())
                })
            }),
        );
    }

    build_context_routed_service(SERVICE_TIMER, routes)
}

/// Creates a pre-wired `logger` [`WasmRpcService`] bridge forwarding structured log entries
/// into [`cordis_logger::LoggerService`].
///
/// Supported methods:
/// - `"log"`: [`LogRpcRequest`] -> `()`
pub fn logger_rpc_service(logger: Arc<LoggerService>) -> WasmRpcService {
    logger_rpc_service_with_sink(move |entry| {
        let (kind, level) = match entry.level {
            LogRpcLevel::Error => (LoggerType::Error, LoggerLevel::Error.as_u8()),
            LogRpcLevel::Warn => (LoggerType::Warn, LoggerLevel::Warn.as_u8()),
            LogRpcLevel::Info => (LoggerType::Info, LoggerLevel::Info.as_u8()),
            LogRpcLevel::Debug => (LoggerType::Debug, LoggerLevel::Debug.as_u8()),
        };
        let bindings: BTreeMap<String, LogValue> = entry
            .fields
            .into_iter()
            .map(|(k, v)| (k, LogValue::String(v)))
            .collect();
        logger.log_with_bindings(
            kind,
            level,
            vec![LogValue::String(entry.message)],
            &entry.target,
            None,
            None,
            &bindings,
        );
    })
}

/// Creates a pre-wired `logger` [`WasmRpcService`] bridge backed by a custom sink callback.
///
/// Supported methods:
/// - `"log"`: [`LogRpcRequest`] -> `()`
pub fn logger_rpc_service_with_sink<F>(sink: F) -> WasmRpcService
where
    F: Fn(LogRpcRequest) + Send + Sync + 'static,
{
    let sink = Arc::new(sink);
    let mut routes: HashMap<&'static str, MethodFn> = HashMap::with_capacity(1);
    routes.insert(
        "log",
        Arc::new(move |payload| {
            let sink = Arc::clone(&sink);
            Box::pin(async move {
                let entry: LogRpcRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                sink(entry);
                encode_postcard(&()).map_err(|err| err.to_string())
            })
        }),
    );
    build_routed_service(SERVICE_LOGGER, routes)
}

/// Creates a read-only `env` [`WasmRpcService`] bridge guarded by an explicit O(1) key allowlist.
///
/// Any request for a key absent from `allowlist` is rejected with a `"capability denied"` error
/// so sandboxed WASM plugins can never read arbitrary host secrets.
///
/// Supported methods:
/// - `"get"`: [`EnvGetRequest`] -> [`EnvGetResponse`]
/// - `"list"`: `()` -> [`EnvListResponse`]
pub fn env_rpc_service<I, S, F>(allowlist: I, lookup: F) -> WasmRpcService
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
    F: Fn(&str) -> Option<String> + Send + Sync + 'static,
{
    let allowed: Arc<HashSet<String>> = Arc::new(allowlist.into_iter().map(Into::into).collect());
    let lookup = Arc::new(lookup);

    let mut routes: HashMap<&'static str, MethodFn> = HashMap::with_capacity(2);

    {
        let allowed = Arc::clone(&allowed);
        let lookup = Arc::clone(&lookup);
        routes.insert(
            "get",
            Arc::new(move |payload| {
                let allowed = Arc::clone(&allowed);
                let lookup = Arc::clone(&lookup);
                Box::pin(async move {
                    let req: EnvGetRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    if !allowed.contains(&req.key) {
                        return Err(format!(
                            "capability denied: env key \"{}\" is not allowlisted",
                            req.key
                        ));
                    }
                    let value = lookup(&req.key);
                    encode_postcard(&EnvGetResponse { value }).map_err(|err| err.to_string())
                })
            }),
        );
    }

    {
        let allowed = Arc::clone(&allowed);
        routes.insert(
            "list",
            Arc::new(move |payload| {
                let allowed = Arc::clone(&allowed);
                Box::pin(async move {
                    decode_postcard::<()>(&payload).map_err(|err| err.to_string())?;
                    let mut keys: Vec<String> = allowed.iter().cloned().collect();
                    keys.sort();
                    encode_postcard(&EnvListResponse { keys }).map_err(|err| err.to_string())
                })
            }),
        );
    }

    build_routed_service(SERVICE_ENV, routes)
}

/// Creates a read-only `env` [`WasmRpcService`] bridge backed by an explicit in-memory map
/// and an explicit O(1) key allowlist.
pub fn env_rpc_service_from_map<I, S>(
    allowlist: I,
    values: HashMap<String, String>,
) -> WasmRpcService
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    env_rpc_service(allowlist, move |key| values.get(key).cloned())
}

/// Creates a read-only `env` [`WasmRpcService`] bridge backed by `std::env::var`
/// and restricted strictly to the explicit O(1) `allowlist`.
pub fn env_rpc_service_process<I, S>(allowlist: I) -> WasmRpcService
where
    I: IntoIterator<Item = S>,
    S: Into<String>,
{
    env_rpc_service(allowlist, |key| std::env::var(key).ok())
}

/// A route registered by a WASM plugin through the `server` RPC bridge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredWasmRoute {
    /// Unique host-assigned route ID.
    pub route_id: u64,
    /// Owning plugin fiber ID (`None` for routes registered directly by trusted host code).
    pub owner_id: Option<u64>,
    /// Uppercase HTTP method (e.g. `"GET"`, `"POST"`).
    pub method: String,
    /// Route path (e.g. `"/api/v1/echo"`).
    pub path: String,
    /// Guest event name invoked via `lifecycle.on-event`.
    pub event_name: String,
}

const STACK_METHOD_LEN: usize = 32;

#[inline]
fn with_upper_ascii_method<R>(method: &str, f: impl FnOnce(&str) -> R) -> R {
    if !method.bytes().any(|b| b.is_ascii_lowercase()) {
        return f(method);
    }
    let bytes = method.as_bytes();
    if bytes.len() <= STACK_METHOD_LEN {
        let mut buf = [0u8; STACK_METHOD_LEN];
        for (dst, &src) in buf[..bytes.len()].iter_mut().zip(bytes) {
            *dst = src.to_ascii_uppercase();
        }
        let upper =
            std::str::from_utf8(&buf[..bytes.len()]).expect("ASCII uppercasing preserves UTF-8");
        f(upper)
    } else {
        let upper = method.to_ascii_uppercase();
        f(&upper)
    }
}

#[derive(Default)]
struct RouteRegistryInner {
    by_id: HashMap<u64, RegisteredWasmRoute>,
    by_key: HashMap<String, HashMap<String, u64>>,
    by_owner: HashMap<u64, HashSet<u64>>,
    hooked_owners: HashSet<u64>,
}

impl RouteRegistryInner {
    #[inline]
    fn get_route_id(&self, upper_method: &str, path: &str) -> Option<u64> {
        self.by_key.get(upper_method)?.get(path).copied()
    }

    fn insert_key(&mut self, upper_method: String, path: String, route_id: u64) -> Option<u64> {
        self.by_key
            .entry(upper_method)
            .or_default()
            .insert(path, route_id)
    }

    fn remove_key(&mut self, upper_method: &str, path: &str) {
        let empty = if let Some(paths) = self.by_key.get_mut(upper_method) {
            paths.remove(path);
            paths.is_empty()
        } else {
            false
        };
        if empty {
            self.by_key.remove(upper_method);
        }
    }
}

/// O(1) thread-safe HTTP route registry shared between [`server_rpc_service`] and host dispatchers.
///
/// Tracks owning plugin/fiber identity per route, prevents cross-plugin route hijacking and
/// cross-plugin deletion, enforces per-plugin and global route limits, and automatically
/// cleans up routes on plugin/fiber teardown.
#[derive(Clone)]
pub struct ServerRouteRegistry {
    next_id: Arc<AtomicU64>,
    max_routes_per_plugin: Option<usize>,
    max_global_routes: usize,
    inner: Arc<RwLock<RouteRegistryInner>>,
}

impl Default for ServerRouteRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ServerRouteRegistry {
    /// Creates an empty [`ServerRouteRegistry`] with default route limits.
    pub fn new() -> Self {
        Self {
            next_id: Arc::new(AtomicU64::new(1)),
            max_routes_per_plugin: None,
            max_global_routes: DEFAULT_MAX_GLOBAL_ROUTES,
            inner: Arc::new(RwLock::new(RouteRegistryInner::default())),
        }
    }

    /// Creates an empty [`ServerRouteRegistry`] with explicit per-plugin and global route caps.
    pub fn with_limits(max_routes_per_plugin: usize, max_global_routes: usize) -> Self {
        Self {
            next_id: Arc::new(AtomicU64::new(1)),
            max_routes_per_plugin: Some(max_routes_per_plugin),
            max_global_routes,
            inner: Arc::new(RwLock::new(RouteRegistryInner::default())),
        }
    }

    fn ensure_owner_teardown(&self, caller: &WasmRpcCallerContext) -> Result<(), String> {
        let (Some(owner_id), Some(ctx)) = (caller.owner_id(), caller.ctx()) else {
            return Ok(());
        };
        let needs_hook = {
            let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
            guard.hooked_owners.insert(owner_id)
        };
        if !needs_hook {
            return Ok(());
        }
        let registry = self.clone();
        if let Err(err) = ctx.effect(
            move || {
                let registry = registry.clone();
                Ok(EffectOutput::sync(move || {
                    registry.unregister_owner(owner_id);
                    Ok(())
                }))
            },
            Some("wasm:server:routes"),
        ) {
            self.inner
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .hooked_owners
                .remove(&owner_id);
            return Err(format!(
                "failed to bind route cleanup to plugin fiber: {err}"
            ));
        }
        Ok(())
    }

    /// Registers `(method, path) -> event_name` directly as trusted host code in O(1) time
    /// and returns its assigned `route_id`.
    pub fn register(
        &self,
        method: impl Into<String>,
        path: impl Into<String>,
        event_name: impl Into<String>,
    ) -> u64 {
        let route_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let route = RegisteredWasmRoute {
            route_id,
            owner_id: None,
            method: method.into().to_ascii_uppercase(),
            path: path.into(),
            event_name: event_name.into(),
        };
        let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
        if let Some(prev_id) = guard.insert_key(route.method.clone(), route.path.clone(), route_id)
            && let Some(prev) = guard.by_id.remove(&prev_id)
            && let Some(prev_owner) = prev.owner_id
        {
            let empty = if let Some(set) = guard.by_owner.get_mut(&prev_owner) {
                set.remove(&prev_id);
                set.is_empty()
            } else {
                false
            };
            if empty {
                guard.by_owner.remove(&prev_owner);
            }
        }
        guard.by_id.insert(route_id, route);
        route_id
    }

    /// Registers `(method, path) -> event_name` enforcing caller ownership isolation,
    /// per-plugin and global route caps, and fiber-scoped teardown cleanup in O(1) time.
    pub fn register_for_caller(
        &self,
        caller: &WasmRpcCallerContext,
        method: impl Into<String>,
        path: impl Into<String>,
        event_name: impl Into<String>,
    ) -> Result<u64, String> {
        let method = method.into().to_ascii_uppercase();
        let path = path.into();
        let event_name = event_name.into();
        let owner_id = caller.owner_id();

        self.ensure_owner_teardown(caller)?;

        let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());

        let replacing_id = if let Some(existing_id) = guard.get_route_id(&method, &path) {
            if let Some(existing) = guard.by_id.get(&existing_id)
                && owner_id.is_some()
                && existing.owner_id != owner_id
            {
                return Err(format!(
                    "permission denied: route \"{method} {path}\" is already owned by another plugin"
                ));
            }
            Some(existing_id)
        } else {
            None
        };

        if replacing_id.is_none() {
            if guard.by_id.len() >= self.max_global_routes {
                return Err(format!(
                    "route limit exceeded: global max {} routes reached",
                    self.max_global_routes
                ));
            }
            if let Some(oid) = owner_id {
                let effective_cap = self
                    .max_routes_per_plugin
                    .map_or(caller.max_routes_per_plugin(), |cap| {
                        cap.min(caller.max_routes_per_plugin())
                    });
                let owned = guard.by_owner.get(&oid).map_or(0, HashSet::len);
                if owned >= effective_cap {
                    return Err(format!(
                        "route limit exceeded: max {effective_cap} routes allowed per plugin"
                    ));
                }
            }
        }

        let route_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        if let Some(prev_id) = replacing_id
            && let Some(prev) = guard.by_id.remove(&prev_id)
            && let Some(prev_owner) = prev.owner_id
        {
            let empty = if let Some(set) = guard.by_owner.get_mut(&prev_owner) {
                set.remove(&prev_id);
                set.is_empty()
            } else {
                false
            };
            if empty {
                guard.by_owner.remove(&prev_owner);
            }
        }

        guard.insert_key(method.clone(), path.clone(), route_id);
        let route = RegisteredWasmRoute {
            route_id,
            owner_id,
            method,
            path,
            event_name,
        };
        guard.by_id.insert(route_id, route);
        if let Some(oid) = owner_id {
            guard.by_owner.entry(oid).or_default().insert(route_id);
        }
        Ok(route_id)
    }

    /// Removes a route by `route_id` directly as trusted host code in O(1) time.
    /// Returns `true` if it existed.
    pub fn unregister(&self, route_id: u64) -> bool {
        self.unregister_for_caller(&WasmRpcCallerContext::host(), route_id)
            .unwrap_or(false)
    }

    /// Removes a route by `route_id` in O(1) time after verifying caller ownership.
    pub fn unregister_for_caller(
        &self,
        caller: &WasmRpcCallerContext,
        route_id: u64,
    ) -> Result<bool, String> {
        let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
        let Some(route) = guard.by_id.get(&route_id) else {
            return Ok(false);
        };
        if caller.owner_id().is_some() && route.owner_id != caller.owner_id() {
            return Err(format!(
                "permission denied: route {route_id} is owned by another plugin"
            ));
        }
        let route = guard.by_id.remove(&route_id).expect("route present");
        guard.remove_key(&route.method, &route.path);
        if let Some(oid) = route.owner_id {
            let empty = if let Some(set) = guard.by_owner.get_mut(&oid) {
                set.remove(&route_id);
                set.is_empty()
            } else {
                false
            };
            if empty {
                guard.by_owner.remove(&oid);
            }
        }
        Ok(true)
    }

    /// Removes all routes owned by `owner_id` (e.g. on plugin/fiber teardown) and returns
    /// the number of routes removed.
    pub fn unregister_owner(&self, owner_id: u64) -> usize {
        let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
        guard.hooked_owners.remove(&owner_id);
        let Some(route_ids) = guard.by_owner.remove(&owner_id) else {
            return 0;
        };
        let mut removed = 0usize;
        for route_id in route_ids {
            if let Some(route) = guard.by_id.remove(&route_id) {
                guard.remove_key(&route.method, &route.path);
                removed += 1;
            }
        }
        removed
    }

    /// Returns the number of routes currently owned by `owner_id` in O(1) time.
    pub fn owner_route_count(&self, owner_id: u64) -> usize {
        self.inner
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .by_owner
            .get(&owner_id)
            .map_or(0, HashSet::len)
    }

    /// Looks up a registered route by `(method, path)` in O(1) time without heap allocations
    /// for standard ASCII HTTP methods.
    pub fn lookup(&self, method: &str, path: &str) -> Option<RegisteredWasmRoute> {
        let guard = self.inner.read().unwrap_or_else(|p| p.into_inner());
        let route_id = with_upper_ascii_method(method, |upper| guard.get_route_id(upper, path))?;
        guard.by_id.get(&route_id).cloned()
    }

    /// Returns the number of currently registered routes.
    pub fn len(&self) -> usize {
        self.inner
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .by_id
            .len()
    }

    /// Returns `true` if no routes are currently registered.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Dispatches an [`HttpRequestEnvelope`] to the matching route on `handle` over `postcard`.
    /// Returns `404` if no route matches `(request.method, request.path)`.
    pub async fn dispatch(
        &self,
        handle: &WasmPluginHandle,
        request: &HttpRequestEnvelope,
    ) -> Result<HttpResponseEnvelope, WasmHostError> {
        let Some(route) = self.lookup(&request.method, &request.path) else {
            return Ok(HttpResponseEnvelope::new(404, b"route not found".to_vec()));
        };
        let encoded_req = encode_postcard(request)?;
        let encoded_res = handle.call_event(&route.event_name, encoded_req).await?;
        decode_postcard(&encoded_res).map_err(|err| {
            err.with_context(
                WasmErrorContext::new(handle.name(), WasmLifecycleStage::Decode)
                    .with_event(route.event_name),
            )
        })
    }
}

/// Creates a pre-wired `server` [`WasmRpcService`] bridge backed by [`ServerRouteRegistry`].
///
/// Supported methods:
/// - `"register_route"`: [`RegisterRouteRequest`] -> [`RegisterRouteResponse`]
/// - `"unregister_route"`: [`UnregisterRouteRequest`] -> [`UnregisterRouteResponse`]
pub fn server_rpc_service(registry: ServerRouteRegistry) -> WasmRpcService {
    let mut routes: HashMap<&'static str, ContextMethodFn> = HashMap::with_capacity(2);

    {
        let registry = registry.clone();
        routes.insert(
            "register_route",
            Arc::new(move |caller, payload| {
                let registry = registry.clone();
                let caller = caller.clone();
                Box::pin(async move {
                    let req: RegisterRouteRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    if req.method.trim().is_empty()
                        || req.path.trim().is_empty()
                        || req.event_name.trim().is_empty()
                    {
                        return Err(
                            "route method, path, and event_name must be non-empty".to_owned()
                        );
                    }
                    let route_id = registry.register_for_caller(
                        &caller,
                        req.method,
                        req.path,
                        req.event_name,
                    )?;
                    encode_postcard(&RegisterRouteResponse { route_id })
                        .map_err(|err| err.to_string())
                })
            }),
        );
    }

    routes.insert(
        "unregister_route",
        Arc::new(move |caller, payload| {
            let registry = registry.clone();
            let caller = caller.clone();
            Box::pin(async move {
                let req: UnregisterRouteRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                let removed = registry.unregister_for_caller(&caller, req.route_id)?;
                encode_postcard(&UnregisterRouteResponse { removed }).map_err(|err| err.to_string())
            })
        }),
    );

    build_context_routed_service(SERVICE_SERVER, routes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_registry_lookup_handles_ascii_case_long_methods_and_bucket_cleanup() {
        let registry = ServerRouteRegistry::new();
        let get_id = registry.register("get", "/api/items", "ev.items");
        let long_method = format!("x-custom-{}", "m".repeat(48));
        let long_id = registry.register(long_method.as_str(), "/api/custom", "ev.custom");

        // Standard ASCII methods match case-insensitively.
        assert_eq!(
            registry.lookup("GET", "/api/items").map(|r| r.route_id),
            Some(get_id)
        );
        assert_eq!(
            registry.lookup("get", "/api/items").map(|r| r.route_id),
            Some(get_id)
        );
        assert_eq!(
            registry.lookup("GeT", "/api/items").map(|r| r.route_id),
            Some(get_id)
        );
        assert!(registry.lookup("POST", "/api/items").is_none());
        assert!(registry.lookup("GET", "/api/other").is_none());

        // Long custom methods (> STACK_METHOD_LEN) fall back cleanly.
        assert_eq!(
            registry
                .lookup(&long_method, "/api/custom")
                .map(|r| r.route_id),
            Some(long_id)
        );
        assert_eq!(
            registry
                .lookup(&long_method.to_ascii_uppercase(), "/api/custom")
                .map(|r| r.route_id),
            Some(long_id)
        );

        // Non-ASCII method bytes do not panic.
        assert!(registry.lookup("café", "/api/items").is_none());

        // Unregistering cleans up empty method buckets.
        assert!(registry.unregister(get_id));
        assert!(registry.lookup("GET", "/api/items").is_none());
        assert!(registry.unregister(long_id));
        assert!(registry.is_empty());
        assert!(
            registry
                .inner
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .by_key
                .is_empty()
        );
    }
}
