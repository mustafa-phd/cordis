use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;

use cordis_core::{Context, CoreError};
#[cfg(feature = "http")]
use cordis_http::{Http, HttpConfig};
use cordis_logger::Logger;
#[cfg(feature = "timer")]
use cordis_timer::CancellationScope;
use cordis_wasm_host::{
    LogRpcLevel, SERVICE_ENV, SERVICE_LOGGER, ServerRouteRegistry, env_rpc_service,
    env_rpc_service_process, logger_rpc_service_with_sink,
};
#[cfg(feature = "http")]
use cordis_wasm_host::{
    SERVICE_HTTP, WasmHttpPolicy, http_client_rpc_service, http_client_rpc_service_with_policy,
};
#[cfg(feature = "server")]
use cordis_wasm_host::{SERVICE_SERVER, server_rpc_service};
#[cfg(feature = "timer")]
use cordis_wasm_host::{SERVICE_TIMER, timer_rpc_service};

/// Named service key under which [`WasmHttpBridge`] is provided when `@cordisjs/server` starts.
pub const WASM_HTTP_BRIDGE_SERVICE: &str = "std:wasm-http-bridge";

/// Named service key under which [`SsrBridge`] is provided when `@cordisjs/ssr` starts.
pub const SSR_BRIDGE_SERVICE: &str = "std:ssr-bridge";

/// Lifecycle guard owning host resources created for WASM RPC bridges (e.g. timer cancellation scope).
pub struct WasmRpcBridges {
    #[cfg(feature = "timer")]
    timer_scope: Option<CancellationScope>,
    server_route_registry: ServerRouteRegistry,
}

impl WasmRpcBridges {
    /// Returns the shared [`ServerRouteRegistry`] backing the `server` WASM RPC bridge.
    pub fn server_route_registry(&self) -> &ServerRouteRegistry {
        &self.server_route_registry
    }

    /// Disposes any host bridge resources (such as active WASM timers).
    pub fn dispose(&self) {
        #[cfg(feature = "timer")]
        if let Some(ref scope) = self.timer_scope {
            scope.dispose();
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

    // 4. HTTP RPC bridge: coupled to @cordisjs/http's lifecycle; also provided on root ctx
    //    if explicitly requested via `--wasm-inject http` before declarative config loads.
    #[cfg(feature = "http")]
    if preload_inject.iter().any(|s| s == SERVICE_HTTP) {
        let http = match ctx.get_service::<Http>() {
            Some(existing) => Arc::new((*existing).clone()),
            None => {
                let isolated = Context::new();
                Arc::new(Http::register(&isolated, HttpConfig::default())?)
            }
        };
        let http_svc = if allow_loopback_http {
            Arc::new(http_client_rpc_service_with_policy(
                http,
                WasmHttpPolicy::default().with_allow_loopback(true),
            ))
        } else {
            Arc::new(http_client_rpc_service(http))
        };
        ctx.provide_named(SERVICE_HTTP, http_svc)?;
    }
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
    })
}
