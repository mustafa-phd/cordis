use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
#[cfg(feature = "http")]
use std::sync::RwLock;
#[cfg(feature = "http")]
use std::sync::atomic::{AtomicU64, Ordering};

use cordis_core::{Context, CoreError};
#[cfg(feature = "http")]
use cordis_http::{Http, HttpConfig};
use cordis_logger::Logger;
#[cfg(feature = "timer")]
use cordis_timer::CancellationScope;
#[cfg(feature = "http")]
use cordis_wasm_host::{
    HttpRpcRequest, HttpRpcResponse, SERVICE_HTTP, WasmHttpPolicy, WasmRpcService, decode_postcard,
    encode_postcard, http_client_rpc_service_with_policy,
};
use cordis_wasm_host::{
    LogRpcLevel, SERVICE_ENV, SERVICE_LOGGER, ServerRouteRegistry, env_rpc_service,
    env_rpc_service_process, logger_rpc_service_with_sink,
};
#[cfg(feature = "server")]
use cordis_wasm_host::{SERVICE_SERVER, server_rpc_service};
#[cfg(feature = "timer")]
use cordis_wasm_host::{SERVICE_TIMER, timer_rpc_service};
#[cfg(feature = "http")]
use futures_util::StreamExt;

/// Named service key under which [`WasmHttpBridge`] is provided when `@cordisjs/server` starts.
pub const WASM_HTTP_BRIDGE_SERVICE: &str = "std:wasm-http-bridge";

/// Named service key under which [`SsrBridge`] is provided when `@cordisjs/ssr` starts.
pub const SSR_BRIDGE_SERVICE: &str = "std:ssr-bridge";

#[cfg(feature = "http")]
#[derive(Default)]
struct LateBindingHttpBridgeInner {
    active: Option<(u64, Arc<WasmRpcService>)>,
    fallback: Option<Arc<WasmRpcService>>,
}

/// Shared O(1) late-binding handle backing the `http` WASM RPC bridge.
///
/// Allows preloaded `--wasm-inject http` plugins to bind once to `SERVICE_HTTP` at boot and
/// transparently route requests through declarative `@cordisjs/http` once it starts (and swap
/// or restore cleanly when `@cordisjs/http` reloads or disposes).
#[cfg(feature = "http")]
#[derive(Clone)]
pub struct LateBindingHttpBridge {
    inner: Arc<RwLock<LateBindingHttpBridgeInner>>,
    next_generation: Arc<AtomicU64>,
}

#[cfg(feature = "http")]
impl Default for LateBindingHttpBridge {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "http")]
impl LateBindingHttpBridge {
    /// Creates an empty [`LateBindingHttpBridge`] with no active or fallback target.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(RwLock::new(LateBindingHttpBridgeInner::default())),
            next_generation: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Installs or replaces the fallback `SERVICE_HTTP` implementation used when no declarative
    /// `@cordisjs/http` component is currently active.
    pub fn set_fallback(&self, service: Arc<WasmRpcService>) {
        self.inner
            .write()
            .unwrap_or_else(|p| p.into_inner())
            .fallback = Some(service);
    }

    /// Installs a live declarative `@cordisjs/http` RPC service as the active target and returns
    /// its monotonic generation token for safe disposal via [`Self::clear_active_if`].
    pub fn set_active(&self, service: Arc<WasmRpcService>) -> u64 {
        let generation = self.next_generation.fetch_add(1, Ordering::Relaxed);
        self.inner.write().unwrap_or_else(|p| p.into_inner()).active = Some((generation, service));
        generation
    }

    /// Clears the active declarative `@cordisjs/http` target only if its generation matches
    /// `generation`, restoring any configured fallback target.
    pub fn clear_active_if(&self, generation: u64) -> bool {
        let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
        if guard
            .active
            .as_ref()
            .is_some_and(|(gen_id, _)| *gen_id == generation)
        {
            guard.active = None;
            true
        } else {
            false
        }
    }

    /// Clears both active and fallback targets (used on full runtime shutdown).
    pub fn clear_all(&self) {
        let mut guard = self.inner.write().unwrap_or_else(|p| p.into_inner());
        guard.active = None;
        guard.fallback = None;
    }

    /// Returns `true` if a declarative `@cordisjs/http` target is currently active.
    pub fn has_active(&self) -> bool {
        self.inner
            .read()
            .unwrap_or_else(|p| p.into_inner())
            .active
            .is_some()
    }

    /// Wraps this late-binding handle as a [`WasmRpcService`] for `SERVICE_HTTP` that resolves
    /// the current target in O(1) time per request.
    pub fn as_rpc_service(&self) -> WasmRpcService {
        let inner = Arc::clone(&self.inner);
        WasmRpcService::new_with_context(SERVICE_HTTP, move |caller, method, payload| {
            let target = {
                let guard = inner.read().unwrap_or_else(|p| p.into_inner());
                guard
                    .active
                    .as_ref()
                    .map(|(_, svc)| Arc::clone(svc))
                    .or_else(|| guard.fallback.as_ref().map(Arc::clone))
            };
            let caller = caller.clone();
            let method = method.to_owned();
            Box::pin(async move {
                let Some(svc) = target else {
                    return Err("http service is not currently active".to_owned());
                };
                svc.call_with_context(&caller, &method, payload).await
            })
        })
    }
}

#[cfg(feature = "http")]
pub(super) fn build_cli_http_rpc_service(
    http: Arc<Http>,
    allow_loopback_http: bool,
) -> WasmRpcService {
    if !allow_loopback_http {
        return http_client_rpc_service_with_policy(http, WasmHttpPolicy::default());
    }

    let policy = Arc::new(WasmHttpPolicy::default().with_allow_loopback(true));
    WasmRpcService::new_with_context(SERVICE_HTTP, move |caller, method, payload| {
        if method != "request" {
            let err = format!("unknown method \"{method}\" on service \"{SERVICE_HTTP}\"");
            return Box::pin(async move { Err(err) });
        }
        let http = Arc::clone(&http);
        let policy = Arc::clone(&policy);
        let caller = caller.clone();
        let max_payload_bytes = caller.max_payload_bytes();
        Box::pin(async move {
            let req: HttpRpcRequest = decode_postcard(&payload).map_err(|err| err.to_string())?;
            if req.url.trim().is_empty() {
                return Err("http request url must be non-empty".to_owned());
            }

            let mut current_url = req.url;
            let mut current_method = if req.method.trim().is_empty() {
                "GET".to_owned()
            } else {
                req.method.to_ascii_uppercase()
            };
            let mut current_headers = req.headers;
            let mut current_body = cordis_http::Bytes::from(req.body);
            let timeout_ms = req.timeout_ms;

            for hop in 0..=policy.max_redirects {
                let (validated_url, pinned_addrs) = policy
                    .validate_and_resolve_url(&current_url, &caller)
                    .await?;
                let all_loopback = !pinned_addrs.is_empty()
                    && pinned_addrs.iter().all(|addr| addr.ip().is_loopback());

                let mut cfg = cordis_http::RequestConfig::new();
                cfg.method = Some(current_method.clone());
                cfg.redirect = cordis_http::RedirectMode::Manual;
                cfg.pinned_addrs = Some(pinned_addrs);
                cfg.block_private_ips = !all_loopback;
                for (name, value) in &current_headers {
                    cfg.config.headers.push_append(name.clone(), value.clone());
                }
                if let Some(ms) = timeout_ms {
                    cfg.config.timeout = Some(ms);
                }
                if !current_body.is_empty() {
                    cfg.body = cordis_http::RequestBody::bytes(current_body.clone());
                }

                let response = http
                    .request(validated_url.as_str(), cfg)
                    .await
                    .map_err(|err| err.to_string())?;
                let status = response.status;

                let location = if matches!(status, 301 | 302 | 303 | 307 | 308) {
                    response
                        .headers
                        .iter()
                        .find(|(k, _)| k.eq_ignore_ascii_case("location"))
                        .map(|(_, v)| v.to_owned())
                } else {
                    None
                };

                if let Some(loc) = location {
                    response.body.cancel();
                    if hop >= policy.max_redirects {
                        return Err(format!(
                            "http redirect limit exceeded: max {} redirects allowed",
                            policy.max_redirects
                        ));
                    }
                    let next_url = validated_url
                        .join(&loc)
                        .map_err(|err| format!("invalid redirect location \"{loc}\": {err}"))?;
                    if next_url.origin() != validated_url.origin() {
                        current_headers.retain(|(k, _)| {
                            !k.eq_ignore_ascii_case("authorization")
                                && !k.eq_ignore_ascii_case("cookie")
                                && !k.eq_ignore_ascii_case("proxy-authorization")
                        });
                    }
                    if status == 303
                        || ((status == 301 || status == 302) && current_method == "POST")
                    {
                        current_method = "GET".to_owned();
                        current_body = cordis_http::Bytes::new();
                    }
                    current_url = next_url.into();
                    continue;
                }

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
                return encode_postcard(&rpc_resp).map_err(|err| err.to_string());
            }

            Err(format!(
                "http redirect limit exceeded: max {} redirects allowed",
                policy.max_redirects
            ))
        })
    })
}

/// Lifecycle guard owning host resources created for WASM RPC bridges (e.g. timer cancellation scope).
pub struct WasmRpcBridges {
    #[cfg(feature = "timer")]
    timer_scope: Option<CancellationScope>,
    server_route_registry: ServerRouteRegistry,
    #[cfg(feature = "http")]
    http_bridge: LateBindingHttpBridge,
}

impl WasmRpcBridges {
    /// Returns the shared [`ServerRouteRegistry`] backing the `server` WASM RPC bridge.
    pub fn server_route_registry(&self) -> &ServerRouteRegistry {
        &self.server_route_registry
    }

    /// Returns the shared [`LateBindingHttpBridge`] backing the `http` WASM RPC bridge.
    #[cfg(feature = "http")]
    pub fn http_bridge(&self) -> &LateBindingHttpBridge {
        &self.http_bridge
    }

    /// Disposes any host bridge resources (such as active WASM timers).
    pub fn dispose(&self) {
        #[cfg(feature = "timer")]
        if let Some(ref scope) = self.timer_scope {
            scope.dispose();
        }
        #[cfg(feature = "server")]
        {
            self.server_route_registry.detach_http_bridge();
        }
        #[cfg(feature = "http")]
        {
            self.http_bridge.clear_all();
        }
    }
}

/// Registers binary `postcard` [`cordis_wasm_host::WasmRpcService`] host bridges on `ctx`.
///
/// - `logger`: forwards structured logs into the runtime [`Logger`].
/// - `env`: read-only `std::env::var` restricted strictly to the O(1) `env_allow` allowlist
///   (empty by default so no host secrets leak).
/// - `timer` (feature `timer`): cancellation-scoped timer bridge disposed on runtime shutdown.
/// - `http` (feature `http`): outbound HTTP bridge backed lazily by `cordis-http::Http`.
/// - `server` (feature `server`): coupled to `@cordisjs/server`'s lifecycle (and also provided
///   on root `ctx` if explicitly requested in `preload_inject` for standalone `--wasm` plugins).
pub fn register_wasm_rpc_bridges(
    ctx: &Context,
    logger: &Logger,
    env_allow: &[String],
    env_map: Option<Arc<BTreeMap<String, String>>>,
    preload_inject: &[String],
    allow_loopback_http: bool,
    server_route_registry: ServerRouteRegistry,
) -> Result<WasmRpcBridges, CoreError> {
    // 1. Logger RPC bridge.
    let log_target = logger.clone();
    let logger_svc = Arc::new(logger_rpc_service_with_sink(move |entry| {
        let mut child = log_target.clone();
        let trimmed = entry.target.trim();
        if !trimmed.is_empty() {
            child.name = trimmed.to_owned();
        }
        let args = vec![entry.message.into()];
        match entry.level {
            LogRpcLevel::Error => child.error(args),
            LogRpcLevel::Warn => child.warn(args),
            LogRpcLevel::Info => child.info(args),
            LogRpcLevel::Debug => child.debug(args),
        }
    }));
    ctx.provide_named(SERVICE_LOGGER, logger_svc)?;

    // 2. Env RPC bridge with strict O(1) allowlist (empty by default).
    let allowlist: HashSet<String> = env_allow
        .iter()
        .map(|k| k.trim())
        .filter(|k| !k.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    let env_svc = match env_map {
        Some(map) => Arc::new(env_rpc_service(allowlist, move |key| map.get(key).cloned())),
        None => Arc::new(env_rpc_service_process(allowlist)),
    };
    ctx.provide_named(SERVICE_ENV, env_svc)?;

    // 3. Timer RPC bridge (feature-gated).
    #[cfg(feature = "timer")]
    let timer_scope = {
        let scope = CancellationScope::new();
        let timer_svc = Arc::new(timer_rpc_service(scope.clone(), ctx.clone()));
        ctx.provide_named(SERVICE_TIMER, timer_svc)?;
        Some(scope)
    };

    // 4. HTTP RPC bridge: coupled to @cordisjs/http's lifecycle via LateBindingHttpBridge;
    //    also provided on root ctx if explicitly requested via `--wasm-inject http` before
    //    declarative config loads.
    #[cfg(feature = "http")]
    let http_bridge = {
        let bridge = LateBindingHttpBridge::new();
        if preload_inject.iter().any(|s| s == SERVICE_HTTP) {
            let http = match ctx.get_service::<Http>() {
                Some(existing) => Arc::new((*existing).clone()),
                None => {
                    let isolated = Context::new();
                    Arc::new(Http::register(&isolated, HttpConfig::default())?)
                }
            };
            let fallback_svc = Arc::new(build_cli_http_rpc_service(http, allow_loopback_http));
            bridge.set_fallback(fallback_svc);
            ctx.provide_named(SERVICE_HTTP, Arc::new(bridge.as_rpc_service()))?;
        }
        bridge
    };
    #[cfg(not(feature = "http"))]
    let _ = allow_loopback_http;

    // 5. Server RPC bridge: coupled to @cordisjs/server's lifecycle; also provided on root ctx
    //    if explicitly requested via `--wasm-inject server` before declarative config loads.
    #[cfg(feature = "server")]
    if preload_inject.iter().any(|s| s == SERVICE_SERVER) {
        let server_svc = Arc::new(server_rpc_service(server_route_registry.clone()));
        ctx.provide_named(SERVICE_SERVER, server_svc)?;
    }
    #[cfg(not(any(feature = "server", feature = "http")))]
    let _ = preload_inject;

    Ok(WasmRpcBridges {
        #[cfg(feature = "timer")]
        timer_scope,
        server_route_registry,
        #[cfg(feature = "http")]
        http_bridge,
    })
}
