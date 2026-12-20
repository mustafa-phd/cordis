//! Pre-wired binary `postcard` [`WasmRpcService`] bridges for core Cordis host services:
//! `http`, `timer`, `logger`, `env`, and `server`.
//!
//! Every bridge uses O(1) method/allowlist lookups (`HashMap` / `HashSet`), strict
//! `postcard::take_from_bytes` decoding (rejecting trailing bytes, zero JSON),
//! and relies on [`crate::host::WasmStoreState`] `Inject` capability enforcement.

use crate::abi::{
    decode_postcard, encode_postcard, CancelTimerRequest, CancelTimerResponse, EnvGetRequest,
    EnvGetResponse, EnvListResponse, HttpRequestEnvelope, HttpResponseEnvelope, HttpRpcRequest,
    HttpRpcResponse, LogRpcLevel, LogRpcRequest, RegisterRouteRequest, RegisterRouteResponse,
    ScheduleTimerRequest, ScheduleTimerResponse, UnregisterRouteRequest, UnregisterRouteResponse,
    WasmEventEnvelope, SERVICE_ENV, SERVICE_HTTP, SERVICE_LOGGER, SERVICE_SERVER, SERVICE_TIMER,
};
use crate::error::{WasmErrorContext, WasmHostError, WasmLifecycleStage};
use crate::host::{WasmEvent, WasmRpcService};
use crate::loader::WasmPluginHandle;
use cordis_core::Context;
use cordis_logger::{LogValue, LoggerLevel, LoggerService, LoggerType};
use cordis_timer::{CancellationScope, TimerHandle, TimerService};
use futures_util::future::BoxFuture;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

type MethodFn =
    Arc<dyn Fn(Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>> + Send + Sync + 'static>;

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

/// Creates a pre-wired `timer` [`WasmRpcService`] bridge backed by [`cordis_timer::TimerService`].
///
/// Timers scheduled through this bridge are bound to `scope`: when `scope.dispose()` runs
/// (for example on fiber teardown), every pending timeout and interval is cancelled automatically.
/// When a timer fires, it emits a [`WasmEvent`] carrying the scheduled `(event_name, payload)`
/// onto `ctx.events()`.
///
/// Supported methods:
/// - `"schedule"`: [`ScheduleTimerRequest`] -> [`ScheduleTimerResponse`]
/// - `"cancel"`: [`CancelTimerRequest`] -> [`CancelTimerResponse`]
pub fn timer_rpc_service(scope: CancellationScope, ctx: Context) -> WasmRpcService {
    let timer = Arc::new(TimerService::new(scope));
    let handles: Arc<Mutex<HashMap<u64, TimerHandle>>> = Arc::new(Mutex::new(HashMap::new()));
    let next_id = Arc::new(AtomicU64::new(1));

    let mut routes: HashMap<&'static str, MethodFn> = HashMap::with_capacity(2);

    {
        let timer = Arc::clone(&timer);
        let handles = Arc::clone(&handles);
        let next_id = Arc::clone(&next_id);
        let ctx = ctx.clone();
        routes.insert(
            "schedule",
            Arc::new(move |payload| {
                let timer = Arc::clone(&timer);
                let handles = Arc::clone(&handles);
                let next_id = Arc::clone(&next_id);
                let ctx = ctx.clone();
                Box::pin(async move {
                    let req: ScheduleTimerRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    if timer.scope().is_disposed() {
                        return Err("timer scope has been disposed".to_owned());
                    }
                    let timer_id = next_id.fetch_add(1, Ordering::Relaxed);
                    let delay = Duration::from_millis(req.delay_ms);
                    let handle = if req.repeat {
                        let event_name = req.event_name;
                        let event_payload = req.payload;
                        timer.interval_cb(delay, move || {
                            let envelope = WasmEventEnvelope {
                                event_name: event_name.clone(),
                                payload: event_payload.clone(),
                                hops: 0,
                            };
                            let _ = ctx.events().emit::<WasmEvent>(&envelope);
                        })
                    } else {
                        let handles_cleanup = Arc::clone(&handles);
                        let event_name = req.event_name;
                        let event_payload = req.payload;
                        timer.timeout_cb(delay, move || {
                            handles_cleanup
                                .lock()
                                .unwrap_or_else(|p| p.into_inner())
                                .remove(&timer_id);
                            let envelope = WasmEventEnvelope {
                                event_name,
                                payload: event_payload,
                                hops: 0,
                            };
                            let _ = ctx.events().emit::<WasmEvent>(&envelope);
                        })
                    };
                    handles
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .insert(timer_id, handle);
                    encode_postcard(&ScheduleTimerResponse { timer_id })
                        .map_err(|err| err.to_string())
                })
            }),
        );
    }

    {
        let handles = Arc::clone(&handles);
        routes.insert(
            "cancel",
            Arc::new(move |payload| {
                let handles = Arc::clone(&handles);
                Box::pin(async move {
                    let req: CancelTimerRequest =
                        decode_postcard(&payload).map_err(|err| err.to_string())?;
                    let removed = handles
                        .lock()
                        .unwrap_or_else(|p| p.into_inner())
                        .remove(&req.timer_id);
                    let cancelled = if let Some(handle) = removed {
                        handle.dispose();
                        true
                    } else {
                        false
                    };
                    encode_postcard(&CancelTimerResponse { cancelled })
                        .map_err(|err| err.to_string())
                })
            }),
        );
    }

    build_routed_service(SERVICE_TIMER, routes)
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
    /// Uppercase HTTP method (e.g. `"GET"`, `"POST"`).
    pub method: String,
    /// Route path (e.g. `"/api/v1/echo"`).
    pub path: String,
    /// Guest event name invoked via `lifecycle.on-event`.
    pub event_name: String,
}

#[derive(Default)]
struct RouteRegistryInner {
    by_id: HashMap<u64, RegisteredWasmRoute>,
    by_key: HashMap<(String, String), RegisteredWasmRoute>,
}

/// O(1) thread-safe HTTP route registry shared between [`server_rpc_service`] and host dispatchers.
#[derive(Clone, Default)]
pub struct ServerRouteRegistry {
    next_id: Arc<AtomicU64>,
    inner: Arc<RwLock<RouteRegistryInner>>,
}

impl ServerRouteRegistry {
    /// Creates an empty [`ServerRouteRegistry`].
    pub fn new() -> Self {
        Self {
            next_id: Arc::new(AtomicU64::new(1)),
            inner: Arc::new(RwLock::new(RouteRegistryInner::default())),
        }
    }

    /// Registers `(method, path) -> event_name` in O(1) time and returns its assigned `route_id`.
    pub fn register(
        &self,
        method: impl Into<String>,
        path: impl Into<String>,
        event_name: impl Into<String>,
    ) -> u64 {
        let route_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let route = RegisteredWasmRoute {
            route_id,
            method: method.into().to_ascii_uppercase(),
            path: path.into(),
            event_name: event_name.into(),
        };
        let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
        let key = (route.method.clone(), route.path.clone());
        if let Some(prev) = guard.by_key.insert(key, route.clone()) {
            guard.by_id.remove(&prev.route_id);
        }
        guard.by_id.insert(route_id, route);
        route_id
    }

    /// Removes a route by `route_id` in O(1) time. Returns `true` if it existed.
    pub fn unregister(&self, route_id: u64) -> bool {
        let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
        if let Some(route) = guard.by_id.remove(&route_id) {
            guard.by_key.remove(&(route.method, route.path));
            true
        } else {
            false
        }
    }

    /// Looks up a registered route by `(method, path)` in O(1) time.
    pub fn lookup(&self, method: &str, path: &str) -> Option<RegisteredWasmRoute> {
        let guard = self.inner.read().unwrap_or_else(|p| p.into_inner());
        guard
            .by_key
            .get(&(method.to_ascii_uppercase(), path.to_owned()))
            .cloned()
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
    let mut routes: HashMap<&'static str, MethodFn> = HashMap::with_capacity(2);

    {
        let registry = registry.clone();
        routes.insert(
            "register_route",
            Arc::new(move |payload| {
                let registry = registry.clone();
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
                    let route_id = registry.register(req.method, req.path, req.event_name);
                    encode_postcard(&RegisterRouteResponse { route_id })
                        .map_err(|err| err.to_string())
                })
            }),
        );
    }

    routes.insert(
        "unregister_route",
        Arc::new(move |payload| {
            let registry = registry.clone();
            Box::pin(async move {
                let req: UnregisterRouteRequest =
                    decode_postcard(&payload).map_err(|err| err.to_string())?;
                let removed = registry.unregister(req.route_id);
                encode_postcard(&UnregisterRouteResponse { removed }).map_err(|err| err.to_string())
            })
        }),
    );

    build_routed_service(SERVICE_SERVER, routes)
}
