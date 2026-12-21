//! Pre-wired binary `postcard` [`WasmRpcService`] bridges for core Cordis host services:
//! `http`, `timer`, `logger`, `env`, `server`, and (behind optional Cargo features)
//! `cordis-http`, `ssr`, and `package_manager`.
//!
//! Every bridge uses O(1) method/allowlist lookups (`HashMap` / `HashSet`), strict
//! `postcard::take_from_bytes` decoding (rejecting trailing bytes, zero JSON),
//! and relies on [`crate::host::WasmStoreState`] `Inject` capability enforcement.

#[cfg(feature = "package-manager-bridge")]
use crate::abi::{
    AgentInfoResponse, GetPackageRequest, GetPackageResponse, ListPackagesResponse, PackageInfo,
    ResolvePackageRequest, ResolvePackageResponse, SERVICE_PACKAGE_MANAGER,
};
use crate::abi::{
    CancelTimerRequest, CancelTimerResponse, EnvGetRequest, EnvGetResponse, EnvListResponse,
    HttpRequestEnvelope, HttpResponseEnvelope, HttpRpcRequest, HttpRpcResponse, LogRpcLevel,
    LogRpcRequest, RegisterRouteRequest, RegisterRouteResponse, SERVICE_ENV, SERVICE_HTTP,
    SERVICE_LOGGER, SERVICE_SERVER, SERVICE_TIMER, ScheduleTimerRequest, ScheduleTimerResponse,
    UnregisterRouteRequest, UnregisterRouteResponse, WasmEventEnvelope, decode_postcard,
    encode_postcard,
};
#[cfg(feature = "ssr-bridge")]
use crate::abi::{
    RegisterHeadHookRequest, RegisterHeadHookResponse, RenderFragmentRequest,
    RenderFragmentResponse, SERVICE_SSR, SsrFragmentBody, SsrHeadElement,
    UnregisterHeadHookRequest, UnregisterHeadHookResponse,
};
use crate::error::{WasmErrorContext, WasmHostError, WasmLifecycleStage};
use crate::host::{WasmEvent, WasmRpcCallerContext, WasmRpcService};
use crate::limits::{DEFAULT_MAX_GLOBAL_ACTIVE_TIMERS, DEFAULT_MAX_GLOBAL_ROUTES};
use crate::loader::WasmPluginHandle;
#[cfg(feature = "ssr-bridge")]
use crate::loader::WasmPluginHandleSlot;
use cordis_core::{Context, EffectOutput};
use cordis_logger::{LogValue, LoggerLevel, LoggerService, LoggerType};
use cordis_timer::{CancellationScope, TimerHandle, TimerService};
#[cfg(feature = "http-bridge")]
use futures_util::StreamExt;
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

/// Creates a pre-wired `http` [`WasmRpcService`] bridge backed directly by [`cordis_http::Http`].
///
/// Enforces the calling plugin's `max_payload_bytes` limit while streaming the response body
/// so an oversized upstream response cannot exhaust host memory.
///
/// Supported methods:
/// - `"request"`: [`HttpRpcRequest`] -> [`HttpRpcResponse`]
#[cfg(feature = "http-bridge")]
pub fn http_client_rpc_service(http: Arc<cordis_http::Http>) -> WasmRpcService {
    let mut routes: HashMap<&'static str, ContextMethodFn> = HashMap::with_capacity(1);
    routes.insert(
        "request",
        Arc::new(move |caller, payload| {
            let http = Arc::clone(&http);
            let max_payload_bytes = caller.max_payload_bytes();
            Box::pin(async move {
                let req: HttpRpcRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                if req.url.trim().is_empty() {
                    return Err("http request url must be non-empty".to_owned());
                }
                let mut cfg = cordis_http::RequestConfig::new();
                if !req.method.trim().is_empty() {
                    cfg.method = Some(req.method.to_ascii_uppercase());
                }
                for (name, value) in req.headers {
                    cfg.config.headers.push_append(name, value);
                }
                if let Some(timeout_ms) = req.timeout_ms {
                    cfg.config.timeout = Some(timeout_ms);
                }
                if !req.body.is_empty() {
                    cfg.body = cordis_http::RequestBody::bytes(req.body);
                }

                let response = http
                    .request(&req.url, cfg)
                    .await
                    .map_err(|err| err.to_string())?;
                let status = response.status;
                let headers: Vec<(String, String)> = response
                    .headers
                    .iter()
                    .map(|(k, v)| (k.to_owned(), v.to_owned()))
                    .collect();

                let mut body = Vec::new();
                let mut stream = response.stream();
                while let Some(chunk) = stream.next().await {
                    let bytes = chunk.map_err(|err| err.to_string())?;
                    if body.len().saturating_add(bytes.len()) > max_payload_bytes {
                        response.body.cancel();
                        return Err(format!(
                            "http response body exceeds max_payload_bytes ({max_payload_bytes})"
                        ));
                    }
                    body.extend_from_slice(&bytes);
                }

                let rpc_resp = HttpRpcResponse {
                    status,
                    headers,
                    body,
                };
                encode_postcard(&rpc_resp).map_err(|err| err.to_string())
            })
        }),
    );
    build_context_routed_service(SERVICE_HTTP, routes)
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
    #[cfg(feature = "ntex")]
    mounted: HashMap<u64, Arc<cordis_server::HttpRoute>>,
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
    #[cfg(feature = "ntex")]
    http_bridge: Option<crate::http::WasmHttpBridge>,
    #[cfg(feature = "ntex")]
    default_route_options: cordis_server::RouteOptions,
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
            #[cfg(feature = "ntex")]
            http_bridge: None,
            #[cfg(feature = "ntex")]
            default_route_options: cordis_server::RouteOptions::default(),
        }
    }

    /// Creates an empty [`ServerRouteRegistry`] with explicit per-plugin and global route caps.
    pub fn with_limits(max_routes_per_plugin: usize, max_global_routes: usize) -> Self {
        Self {
            next_id: Arc::new(AtomicU64::new(1)),
            max_routes_per_plugin: Some(max_routes_per_plugin),
            max_global_routes,
            inner: Arc::new(RwLock::new(RouteRegistryInner::default())),
            #[cfg(feature = "ntex")]
            http_bridge: None,
            #[cfg(feature = "ntex")]
            default_route_options: cordis_server::RouteOptions::default(),
        }
    }

    /// Creates a [`ServerRouteRegistry`] connected directly to a live [`crate::http::WasmHttpBridge`].
    ///
    /// Routes registered via `server::register_route` are mounted live onto the underlying
    /// `cordis-server::Server` with full path parameter, ACL, body-limit, and fiber-teardown support.
    #[cfg(feature = "ntex")]
    pub fn with_http_bridge(bridge: crate::http::WasmHttpBridge) -> Self {
        Self {
            next_id: Arc::new(AtomicU64::new(1)),
            max_routes_per_plugin: None,
            max_global_routes: DEFAULT_MAX_GLOBAL_ROUTES,
            inner: Arc::new(RwLock::new(RouteRegistryInner::default())),
            http_bridge: Some(bridge),
            default_route_options: cordis_server::RouteOptions::default(),
        }
    }

    /// Creates a [`ServerRouteRegistry`] connected to a live [`crate::http::WasmHttpBridge`]
    /// with explicit per-plugin and global route caps.
    #[cfg(feature = "ntex")]
    pub fn with_http_bridge_and_limits(
        bridge: crate::http::WasmHttpBridge,
        max_routes_per_plugin: usize,
        max_global_routes: usize,
    ) -> Self {
        Self {
            next_id: Arc::new(AtomicU64::new(1)),
            max_routes_per_plugin: Some(max_routes_per_plugin),
            max_global_routes,
            inner: Arc::new(RwLock::new(RouteRegistryInner::default())),
            http_bridge: Some(bridge),
            default_route_options: cordis_server::RouteOptions::default(),
        }
    }

    /// Sets default [`cordis_server::RouteOptions`] (e.g. `body_limit`) applied to every
    /// live route mounted through this registry's [`crate::http::WasmHttpBridge`].
    #[cfg(feature = "ntex")]
    pub fn with_default_route_options(mut self, options: cordis_server::RouteOptions) -> Self {
        self.default_route_options = options;
        self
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
        #[cfg(feature = "ntex")]
        let replaced_mounted: Option<Arc<cordis_server::HttpRoute>>;
        {
            let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
            #[cfg(feature = "ntex")]
            let mut prev_mounted = None;
            if let Some(prev_id) =
                guard.insert_key(route.method.clone(), route.path.clone(), route_id)
            {
                #[cfg(feature = "ntex")]
                {
                    prev_mounted = guard.mounted.remove(&prev_id);
                }
                if let Some(prev) = guard.by_id.remove(&prev_id)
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
            }
            guard.by_id.insert(route_id, route);
            #[cfg(feature = "ntex")]
            {
                replaced_mounted = prev_mounted;
            }
        }
        #[cfg(feature = "ntex")]
        if let Some(live_route) = replaced_mounted {
            live_route.dispose();
        }
        route_id
    }

    /// Registers `(method, path) -> event_name` enforcing caller ownership isolation,
    /// per-plugin and global route caps, live `cordis-server` route mounting (when connected
    /// to a [`crate::http::WasmHttpBridge`]), and fiber-scoped teardown cleanup in O(1) time.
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

        #[cfg(feature = "ntex")]
        let replaced_mounted: Option<Arc<cordis_server::HttpRoute>>;
        let route_id = {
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
            #[cfg(feature = "ntex")]
            let mut prev_mounted = None;
            if let Some(prev_id) = replacing_id {
                #[cfg(feature = "ntex")]
                {
                    prev_mounted = guard.mounted.remove(&prev_id);
                }
                if let Some(prev) = guard.by_id.remove(&prev_id)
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
            }

            guard.insert_key(method.clone(), path.clone(), route_id);
            let route = RegisteredWasmRoute {
                route_id,
                owner_id,
                method: method.clone(),
                path: path.clone(),
                event_name: event_name.clone(),
            };
            guard.by_id.insert(route_id, route);
            if let Some(oid) = owner_id {
                guard.by_owner.entry(oid).or_default().insert(route_id);
            }
            #[cfg(feature = "ntex")]
            {
                replaced_mounted = prev_mounted;
            }
            route_id
        };

        #[cfg(feature = "ntex")]
        if let Some(live_route) = replaced_mounted {
            live_route.dispose();
        }

        #[cfg(feature = "ntex")]
        if let Some(ref bridge) = self.http_bridge
            && let (Some(ctx), Some(slot)) = (caller.ctx(), caller.plugin_handle())
        {
            match bridge.register_route_from_slot(
                ctx,
                &method,
                path.as_str(),
                event_name.as_str(),
                slot.clone(),
                self.default_route_options.clone(),
            ) {
                Ok(live_route) => {
                    let disposed_early = {
                        let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
                        if guard.by_id.contains_key(&route_id) {
                            guard.mounted.insert(route_id, live_route);
                            None
                        } else {
                            Some(live_route)
                        }
                    };
                    if let Some(live_route) = disposed_early {
                        live_route.dispose();
                    }
                }
                Err(err) => {
                    let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
                    if let Some(route) = guard.by_id.remove(&route_id) {
                        if guard.get_route_id(&route.method, &route.path) == Some(route_id) {
                            guard.remove_key(&route.method, &route.path);
                        }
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
                    }
                    return Err(format!("failed to mount live HTTP route: {err}"));
                }
            }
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
        #[cfg(feature = "ntex")]
        let mounted_route: Option<Arc<cordis_server::HttpRoute>>;
        {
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
            #[cfg(feature = "ntex")]
            {
                mounted_route = guard.mounted.remove(&route_id);
            }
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
        }
        #[cfg(feature = "ntex")]
        if let Some(live_route) = mounted_route {
            live_route.dispose();
        }
        Ok(true)
    }

    /// Removes all routes owned by `owner_id` (e.g. on plugin/fiber teardown) and returns
    /// the number of routes removed.
    pub fn unregister_owner(&self, owner_id: u64) -> usize {
        #[cfg(feature = "ntex")]
        let mut mounted_routes: Vec<Arc<cordis_server::HttpRoute>> = Vec::new();
        let removed = {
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
                #[cfg(feature = "ntex")]
                if let Some(live_route) = guard.mounted.remove(&route_id) {
                    mounted_routes.push(live_route);
                }
            }
            removed
        };
        #[cfg(feature = "ntex")]
        for live_route in mounted_routes {
            live_route.dispose();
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

/// Convenience constructor creating a live `server` [`WasmRpcService`] backed by a
/// [`ServerRouteRegistry`] connected to `bridge`.
#[cfg(feature = "ntex")]
pub fn server_rpc_service_with_bridge(bridge: crate::http::WasmHttpBridge) -> WasmRpcService {
    server_rpc_service(ServerRouteRegistry::with_http_bridge(bridge))
}

/// Async fragment renderer callback registered on [`SsrBridge`].
#[cfg(feature = "ssr-bridge")]
pub type SsrFragmentRenderer = Arc<
    dyn Fn(RenderFragmentRequest) -> BoxFuture<'static, Result<RenderFragmentResponse, String>>
        + Send
        + Sync
        + 'static,
>;

/// A `<head>` rendering hook registered by a WASM plugin through the `ssr` RPC bridge.
#[cfg(feature = "ssr-bridge")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredHeadHook {
    /// Unique host-assigned hook ID.
    pub hook_id: u64,
    /// Owning plugin fiber ID (`None` for trusted host registrations).
    pub owner_id: Option<u64>,
    /// Guest event name invoked via `lifecycle.on-event`.
    pub event_name: String,
    /// Ordering priority (lower values execute earlier).
    pub priority: i32,
}

#[cfg(feature = "ssr-bridge")]
#[derive(Default)]
struct SsrHooksInner {
    by_id: HashMap<u64, RegisteredHeadHook>,
    handles: HashMap<u64, WasmPluginHandleSlot>,
    by_owner: HashMap<u64, HashSet<u64>>,
    hooked_owners: HashSet<u64>,
}

/// Thread-safe SSR fragment and `<head>` hook bridge shared between [`ssr_rpc_service`]
/// and the host's [`cordis_ssr`] renderer.
#[cfg(feature = "ssr-bridge")]
#[derive(Clone)]
pub struct SsrBridge {
    next_id: Arc<AtomicU64>,
    renderers: Arc<RwLock<HashMap<String, SsrFragmentRenderer>>>,
    default_renderer: Arc<RwLock<Option<SsrFragmentRenderer>>>,
    hooks: Arc<RwLock<SsrHooksInner>>,
}

#[cfg(feature = "ssr-bridge")]
impl Default for SsrBridge {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "ssr-bridge")]
impl SsrBridge {
    /// Creates an empty [`SsrBridge`].
    pub fn new() -> Self {
        Self {
            next_id: Arc::new(AtomicU64::new(1)),
            renderers: Arc::new(RwLock::new(HashMap::new())),
            default_renderer: Arc::new(RwLock::new(None)),
            hooks: Arc::new(RwLock::new(SsrHooksInner::default())),
        }
    }

    /// Registers an async renderer for a named SSR fragment (O(1) lookup).
    pub fn register_fragment<F>(&self, name: impl Into<String>, renderer: F)
    where
        F: Fn(RenderFragmentRequest) -> BoxFuture<'static, Result<RenderFragmentResponse, String>>
            + Send
            + Sync
            + 'static,
    {
        self.renderers
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .insert(name.into(), Arc::new(renderer));
    }

    /// Builder-style helper for registering a named SSR fragment renderer.
    pub fn with_fragment<F>(self, name: impl Into<String>, renderer: F) -> Self
    where
        F: Fn(RenderFragmentRequest) -> BoxFuture<'static, Result<RenderFragmentResponse, String>>
            + Send
            + Sync
            + 'static,
    {
        self.register_fragment(name, renderer);
        self
    }

    /// Sets a fallback renderer invoked when no named fragment renderer matches.
    pub fn set_default_renderer<F>(&self, renderer: F)
    where
        F: Fn(RenderFragmentRequest) -> BoxFuture<'static, Result<RenderFragmentResponse, String>>
            + Send
            + Sync
            + 'static,
    {
        *self
            .default_renderer
            .write()
            .unwrap_or_else(|p| p.into_inner()) = Some(Arc::new(renderer));
    }

    /// Builder-style helper for setting a fallback SSR fragment renderer.
    pub fn with_default_renderer<F>(self, renderer: F) -> Self
    where
        F: Fn(RenderFragmentRequest) -> BoxFuture<'static, Result<RenderFragmentResponse, String>>
            + Send
            + Sync
            + 'static,
    {
        self.set_default_renderer(renderer);
        self
    }

    /// Converts a wire [`SsrHeadElement`] into a [`cordis_ssr::HeadElement`].
    pub fn to_ssr_head_element(element: &SsrHeadElement) -> cordis_ssr::HeadElement {
        match element {
            SsrHeadElement::Meta { name, content } => cordis_ssr::HeadElement::Meta {
                name: name.clone(),
                content: content.clone(),
            },
            SsrHeadElement::Link { rel, href } => cordis_ssr::HeadElement::Link {
                rel: rel.clone(),
                href: href.clone(),
            },
            SsrHeadElement::Style(css) => cordis_ssr::HeadElement::Style(css.clone()),
        }
    }

    /// Converts a wire [`SsrFragmentBody`] into a [`cordis_ssr::FragmentBody`].
    pub fn to_ssr_fragment_body(body: &SsrFragmentBody) -> cordis_ssr::FragmentBody {
        match body {
            SsrFragmentBody::Text(text) => cordis_ssr::FragmentBody::Text(text.clone()),
            SsrFragmentBody::Markup(markup) => cordis_ssr::FragmentBody::Markup(markup.clone()),
            SsrFragmentBody::Error(err) => cordis_ssr::FragmentBody::Error(err.clone()),
        }
    }

    /// Returns all currently registered `<head>` hooks ordered by `(priority, hook_id)`.
    pub fn hooks(&self) -> Vec<RegisteredHeadHook> {
        let guard = self.hooks.read().unwrap_or_else(|p| p.into_inner());
        let mut list: Vec<RegisteredHeadHook> = guard.by_id.values().cloned().collect();
        list.sort_by_key(|h| (h.priority, h.hook_id));
        list
    }

    /// Returns the number of currently registered `<head>` hooks.
    pub fn hook_count(&self) -> usize {
        self.hooks
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .by_id
            .len()
    }

    /// Invokes all registered guest `<head>` hooks in priority order for `page` and
    /// collects their escaped [`cordis_ssr::HeadElement`] contributions.
    pub async fn collect_head_elements(
        &self,
        page: &cordis_ssr::PageInfo,
    ) -> Vec<cordis_ssr::HeadElement> {
        let snapshot: Vec<(RegisteredHeadHook, Option<WasmPluginHandle>)> = {
            let guard = self.hooks.read().unwrap_or_else(|p| p.into_inner());
            let mut entries: Vec<_> = guard
                .by_id
                .values()
                .map(|hook| {
                    let handle = guard
                        .handles
                        .get(&hook.hook_id)
                        .and_then(WasmPluginHandleSlot::get);
                    (hook.clone(), handle)
                })
                .collect();
            entries.sort_by_key(|(h, _)| (h.priority, h.hook_id));
            entries
        };

        let payload = match encode_postcard(&(&page.path, &page.title)) {
            Ok(bytes) => bytes,
            Err(_) => return Vec::new(),
        };

        let mut elements = Vec::new();
        for (hook, handle) in snapshot {
            let Some(handle) = handle else {
                continue;
            };
            if let Ok(resp_bytes) = handle.call_event(&hook.event_name, payload.clone()).await
                && let Ok(wire_elements) = decode_postcard::<Vec<SsrHeadElement>>(&resp_bytes)
            {
                elements.extend(wire_elements.iter().map(Self::to_ssr_head_element));
            }
        }
        elements
    }

    fn ensure_owner_teardown(&self, caller: &WasmRpcCallerContext) -> Result<(), String> {
        let (Some(owner_id), Some(ctx)) = (caller.owner_id(), caller.ctx()) else {
            return Ok(());
        };
        let needs_hook = {
            let mut guard = self.hooks.write().unwrap_or_else(|p| p.into_inner());
            guard.hooked_owners.insert(owner_id)
        };
        if !needs_hook {
            return Ok(());
        }
        let bridge = self.clone();
        if let Err(err) = ctx.effect(
            move || {
                let bridge = bridge.clone();
                Ok(EffectOutput::sync(move || {
                    bridge.unregister_owner(owner_id);
                    Ok(())
                }))
            },
            Some("wasm:ssr:head-hooks"),
        ) {
            self.hooks
                .write()
                .unwrap_or_else(|p| p.into_inner())
                .hooked_owners
                .remove(&owner_id);
            return Err(format!(
                "failed to bind ssr head-hook cleanup to plugin fiber: {err}"
            ));
        }
        Ok(())
    }

    fn register_head_hook_for_caller(
        &self,
        caller: &WasmRpcCallerContext,
        event_name: String,
        priority: i32,
    ) -> Result<u64, String> {
        if event_name.trim().is_empty() {
            return Err("ssr head hook event_name must be non-empty".to_owned());
        }
        self.ensure_owner_teardown(caller)?;
        let hook_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let owner_id = caller.owner_id();
        let mut guard = self.hooks.write().unwrap_or_else(|p| p.into_inner());
        guard.by_id.insert(
            hook_id,
            RegisteredHeadHook {
                hook_id,
                owner_id,
                event_name,
                priority,
            },
        );
        if let Some(slot) = caller.plugin_handle() {
            guard.handles.insert(hook_id, slot.clone());
        }
        if let Some(oid) = owner_id {
            guard.by_owner.entry(oid).or_default().insert(hook_id);
        }
        Ok(hook_id)
    }

    fn unregister_head_hook_for_caller(
        &self,
        caller: &WasmRpcCallerContext,
        hook_id: u64,
    ) -> Result<bool, String> {
        let mut guard = self.hooks.write().unwrap_or_else(|p| p.into_inner());
        let Some(existing) = guard.by_id.get(&hook_id) else {
            return Ok(false);
        };
        if caller.owner_id().is_some() && existing.owner_id != caller.owner_id() {
            return Err(format!(
                "permission denied: ssr head hook {hook_id} is owned by another plugin"
            ));
        }
        let removed = guard.by_id.remove(&hook_id).expect("hook present");
        guard.handles.remove(&hook_id);
        if let Some(oid) = removed.owner_id {
            let empty = if let Some(set) = guard.by_owner.get_mut(&oid) {
                set.remove(&hook_id);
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

    /// Removes all `<head>` hooks owned by `owner_id` and returns how many were removed.
    pub fn unregister_owner(&self, owner_id: u64) -> usize {
        let mut guard = self.hooks.write().unwrap_or_else(|p| p.into_inner());
        guard.hooked_owners.remove(&owner_id);
        let Some(ids) = guard.by_owner.remove(&owner_id) else {
            return 0;
        };
        let mut removed = 0usize;
        for id in ids {
            guard.handles.remove(&id);
            if guard.by_id.remove(&id).is_some() {
                removed += 1;
            }
        }
        removed
    }
}

/// Creates a pre-wired `ssr` [`WasmRpcService`] bridge backed by [`SsrBridge`].
///
/// Supported methods:
/// - `"render_fragment"`: [`RenderFragmentRequest`] -> [`RenderFragmentResponse`]
/// - `"register_head_hook"`: [`RegisterHeadHookRequest`] -> [`RegisterHeadHookResponse`]
/// - `"unregister_head_hook"`: [`UnregisterHeadHookRequest`] -> [`UnregisterHeadHookResponse`]
#[cfg(feature = "ssr-bridge")]
pub fn ssr_rpc_service(bridge: SsrBridge) -> WasmRpcService {
    let mut routes: HashMap<&'static str, ContextMethodFn> = HashMap::with_capacity(3);

    {
        let bridge = bridge.clone();
        routes.insert(
            "render_fragment",
            Arc::new(move |_caller, payload| {
                let bridge = bridge.clone();
                Box::pin(async move {
                    let req: RenderFragmentRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    let renderer = {
                        let map = bridge.renderers.read().unwrap_or_else(|p| p.into_inner());
                        map.get(&req.fragment).cloned()
                    }
                    .or_else(|| {
                        bridge
                            .default_renderer
                            .read()
                            .unwrap_or_else(|p| p.into_inner())
                            .clone()
                    });
                    let Some(renderer) = renderer else {
                        return Err(format!("unknown SSR fragment \"{}\"", req.fragment));
                    };
                    let resp = renderer(req).await?;
                    encode_postcard(&resp).map_err(|err| err.to_string())
                })
            }),
        );
    }

    {
        let bridge = bridge.clone();
        routes.insert(
            "register_head_hook",
            Arc::new(move |caller, payload| {
                let bridge = bridge.clone();
                let caller = caller.clone();
                Box::pin(async move {
                    let req: RegisterHeadHookRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    let hook_id = bridge.register_head_hook_for_caller(
                        &caller,
                        req.event_name,
                        req.priority,
                    )?;
                    encode_postcard(&RegisterHeadHookResponse { hook_id })
                        .map_err(|err| err.to_string())
                })
            }),
        );
    }

    routes.insert(
        "unregister_head_hook",
        Arc::new(move |caller, payload| {
            let bridge = bridge.clone();
            let caller = caller.clone();
            Box::pin(async move {
                let req: UnregisterHeadHookRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                let removed = bridge.unregister_head_hook_for_caller(&caller, req.hook_id)?;
                encode_postcard(&UnregisterHeadHookResponse { removed })
                    .map_err(|err| err.to_string())
            })
        }),
    );

    build_context_routed_service(SERVICE_SSR, routes)
}

#[cfg(feature = "package-manager-bridge")]
async fn read_workspace_packages(
    pm: &cordis_package_manager::PackageManager,
) -> Result<Vec<PackageInfo>, String> {
    let env = cordis_package_manager::create_env(None);
    let state =
        match cordis_package_manager::detect_agent(pm.root(), &env, Some(Duration::from_secs(5)))
            .await
        {
            Ok(agent) => match agent.read_state().await {
                Ok(state) => state,
                Err(_) => cordis_package_manager::read_npm_state(pm.root())
                    .await
                    .unwrap_or_default(),
            },
            Err(_) => cordis_package_manager::read_npm_state(pm.root())
                .await
                .unwrap_or_default(),
        };

    let mut packages: Vec<PackageInfo> = state
        .into_values()
        .map(|pkg| PackageInfo {
            name: pkg.name,
            version: pkg.version,
            resolution: pkg.resolution,
            local: pkg.local,
            realpath: pkg.realpath,
        })
        .collect();
    packages.sort_by(|a, b| {
        a.name
            .cmp(&b.name)
            .then_with(|| a.realpath.cmp(&b.realpath))
    });
    Ok(packages)
}

/// Creates a read-only `package_manager` [`WasmRpcService`] bridge backed directly by
/// [`cordis_package_manager::PackageManager`].
///
/// Supported methods:
/// - `"get"`: [`GetPackageRequest`] -> [`GetPackageResponse`]
/// - `"list"`: `()` -> [`ListPackagesResponse`]
/// - `"resolve"`: [`ResolvePackageRequest`] -> [`ResolvePackageResponse`]
/// - `"agent"`: `()` -> [`AgentInfoResponse`]
#[cfg(feature = "package-manager-bridge")]
pub fn package_manager_rpc_service(
    pm: Arc<cordis_package_manager::PackageManager>,
) -> WasmRpcService {
    let mut routes: HashMap<&'static str, MethodFn> = HashMap::with_capacity(4);

    {
        let pm = Arc::clone(&pm);
        routes.insert(
            "get",
            Arc::new(move |payload| {
                let pm = Arc::clone(&pm);
                Box::pin(async move {
                    let req: GetPackageRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    let packages = read_workspace_packages(&pm).await?;
                    let package = packages.into_iter().find(|pkg| pkg.name == req.name);
                    encode_postcard(&GetPackageResponse { package }).map_err(|err| err.to_string())
                })
            }),
        );
    }

    {
        let pm = Arc::clone(&pm);
        routes.insert(
            "list",
            Arc::new(move |payload| {
                let pm = Arc::clone(&pm);
                Box::pin(async move {
                    decode_postcard::<()>(&payload).map_err(|err| err.to_string())?;
                    let packages = read_workspace_packages(&pm).await?;
                    encode_postcard(&ListPackagesResponse { packages })
                        .map_err(|err| err.to_string())
                })
            }),
        );
    }

    {
        let pm = Arc::clone(&pm);
        routes.insert(
            "resolve",
            Arc::new(move |payload| {
                let pm = Arc::clone(&pm);
                Box::pin(async move {
                    let req: ResolvePackageRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    if req.specifier.trim().is_empty() {
                        return Err("package specifier must be non-empty".to_owned());
                    }
                    if req.specifier.contains("..") {
                        return Err(
                            "package specifier must not contain parent traversal".to_owned()
                        );
                    }
                    let packages = read_workspace_packages(&pm).await?;
                    if let Some(pkg) = packages.into_iter().find(|p| p.name == req.specifier) {
                        return encode_postcard(&ResolvePackageResponse {
                            resolved_path: Some(pkg.realpath),
                        })
                        .map_err(|err| err.to_string());
                    }

                    let root = pm.root();
                    let base = match req.from_dir {
                        Some(ref rel) if !rel.is_empty() => {
                            if rel.contains("..") || std::path::Path::new(rel).is_absolute() {
                                return Err(
                                    "from_dir must be a relative path inside the workspace root"
                                        .to_owned(),
                                );
                            }
                            root.join(rel)
                        }
                        _ => root.to_path_buf(),
                    };
                    let candidate = base.join("node_modules").join(&req.specifier);
                    let resolved_path = if tokio::fs::try_exists(&candidate).await.unwrap_or(false)
                    {
                        match tokio::fs::canonicalize(&candidate).await {
                            Ok(canonical) if canonical.starts_with(root) => {
                                Some(canonical.to_string_lossy().into_owned())
                            }
                            _ => None,
                        }
                    } else {
                        None
                    };
                    encode_postcard(&ResolvePackageResponse { resolved_path })
                        .map_err(|err| err.to_string())
                })
            }),
        );
    }

    routes.insert(
        "agent",
        Arc::new(move |payload| {
            let pm = Arc::clone(&pm);
            Box::pin(async move {
                decode_postcard::<()>(&payload).map_err(|err| err.to_string())?;
                let info = pm.agent().await.map_err(|err| err.to_string())?;
                let resp = AgentInfoResponse {
                    name: info.name.as_str().to_owned(),
                    version: if info.version.is_empty() {
                        None
                    } else {
                        Some(info.version)
                    },
                };
                encode_postcard(&resp).map_err(|err| err.to_string())
            })
        }),
    );

    build_routed_service(SERVICE_PACKAGE_MANAGER, routes)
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
