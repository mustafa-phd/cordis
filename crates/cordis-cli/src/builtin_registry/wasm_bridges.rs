use std::collections::{BTreeMap, HashSet};
#[cfg(feature = "http")]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

use cordis_core::{Context, CoreError};
#[cfg(feature = "http")]
use cordis_http::{Http, HttpConfig};
use cordis_logger::{LogValue, Logger};
use cordis_package_wasm::{
    KvStore, LogRpcLevel, SERVICE_ENV, SERVICE_KV, SERVICE_LOGGER, SERVICE_VARIABLES,
    ServerRouteRegistry, VariablesStore, env_rpc_service, env_rpc_service_process, kv_rpc_service,
    logger_rpc_service_with_sink, variables_rpc_service,
};
#[cfg(feature = "http")]
use cordis_package_wasm::{
    SERVICE_HTTP, WasmHttpPolicy, WasmRpcService, http_client_rpc_service_with_policy,
};
#[cfg(feature = "server")]
use cordis_package_wasm::{SERVICE_SERVER, server_rpc_service};
#[cfg(feature = "timer")]
use cordis_package_wasm::{SERVICE_TIMER, timer_rpc_service};

/// Named service key under which [`WasmHttpBridge`] is provided when `@cordisjs/server` starts.
pub const WASM_HTTP_BRIDGE_SERVICE: &str = "std:wasm-http-bridge";

/// Named service key under which [`SsrBridge`] is provided when `@cordisjs/ssr` starts.
pub const SSR_BRIDGE_SERVICE: &str = "std:ssr-bridge";

/// Lock-guarded live environment snapshot shared with WASM RPC bridges (`SERVICE_ENV` and
/// `SERVICE_VARIABLES`) so `.env` reloads serve updated values in O(1) time without restarts.
pub type LiveEnvMap = Arc<RwLock<Arc<BTreeMap<String, String>>>>;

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
    http_client_rpc_service_with_policy(
        http,
        WasmHttpPolicy::default().with_allow_loopback(allow_loopback_http),
    )
}

/// Lifecycle guard owning host resources created for WASM RPC bridges.
pub struct WasmRpcBridges {
    server_route_registry: ServerRouteRegistry,
    kv_store: KvStore,
    variables_store: VariablesStore,
    #[cfg(feature = "http")]
    http_bridge: LateBindingHttpBridge,
}

impl WasmRpcBridges {
    /// Returns the shared [`ServerRouteRegistry`] backing the `server` WASM RPC bridge.
    pub fn server_route_registry(&self) -> &ServerRouteRegistry {
        &self.server_route_registry
    }

    /// Returns the shared [`KvStore`] backing the `kv` WASM RPC bridge.
    pub fn kv_store(&self) -> &KvStore {
        &self.kv_store
    }

    /// Returns the shared [`VariablesStore`] backing the `variables` WASM RPC bridge.
    pub fn variables_store(&self) -> &VariablesStore {
        &self.variables_store
    }

    /// Returns the shared [`LateBindingHttpBridge`] backing the `http` WASM RPC bridge.
    #[cfg(feature = "http")]
    pub fn http_bridge(&self) -> &LateBindingHttpBridge {
        &self.http_bridge
    }

    /// Disposes any host bridge resources.
    pub fn dispose(&self) {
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

/// Registers binary `postcard` [`cordis_package_wasm::WasmRpcService`] host bridges on `ctx`.
///
/// - `logger`: forwards structured logs (including host-verified attribution and `entry.fields`)
///   into the runtime [`Logger`].
/// - `env`: read-only `std::env::var` restricted strictly to the O(1) `env_allow` allowlist
///   (empty by default so no host secrets leak).
/// - `kv`: bounded O(1) in-memory [`KvStore`] enforcing per-plugin `allowed_kv_stores` grants.
/// - `variables`: O(1) [`VariablesStore`] backed by `env_map` (or `std::env::var` fallback)
///   enforcing per-plugin `allowed_variables` grants.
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
    let live_env = env_map.map(|map| Arc::new(RwLock::new(map)));
    register_wasm_rpc_bridges_live(
        ctx,
        logger,
        env_allow,
        live_env,
        preload_inject,
        allow_loopback_http,
        server_route_registry,
    )
}

/// Registers binary `postcard` [`cordis_package_wasm::WasmRpcService`] host bridges on `ctx`
/// backed by a live lock-guarded [`LiveEnvMap`] handle so `.env` hot reloads immediately
/// propagate to `SERVICE_ENV` and `SERVICE_VARIABLES` in O(1) time.
pub fn register_wasm_rpc_bridges_live(
    ctx: &Context,
    logger: &Logger,
    env_allow: &[String],
    env_map: Option<LiveEnvMap>,
    preload_inject: &[String],
    allow_loopback_http: bool,
    server_route_registry: ServerRouteRegistry,
) -> Result<WasmRpcBridges, CoreError> {
    // 1. Logger RPC bridge.
    let log_target = logger.clone();
    let logger_svc = Arc::new(logger_rpc_service_with_sink(move |entry| {
        let mut child = if entry.fields.is_empty() {
            log_target.clone()
        } else {
            log_target.child(
                entry
                    .fields
                    .into_iter()
                    .map(|(k, v)| (k, LogValue::String(v))),
            )
        };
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
    let env_svc = match env_map.as_ref() {
        Some(live_map) => {
            let live_map = Arc::clone(live_map);
            Arc::new(env_rpc_service(allowlist, move |key| {
                live_map
                    .read()
                    .unwrap_or_else(|p| p.into_inner())
                    .get(key)
                    .cloned()
            }))
        }
        None => Arc::new(env_rpc_service_process(allowlist)),
    };
    ctx.provide_named(SERVICE_ENV, env_svc)?;

    // 3. KV RPC bridge with default KvStoreLimits and deny-by-default caller.check_kv_store.
    let kv_store = KvStore::new();
    let kv_svc = Arc::new(kv_rpc_service(kv_store.clone()));
    ctx.provide_named(SERVICE_KV, kv_svc)?;

    // 4. Variables RPC bridge backed by live env_map when present or std::env::var fallback,
    //    enforcing deny-by-default caller.check_variable and caller.allowed_variables().
    let variables_store = match env_map.as_ref() {
        Some(live_map) => {
            let live_map = Arc::clone(live_map);
            VariablesStore::new().with_provider(move |_plugin, key| {
                live_map
                    .read()
                    .unwrap_or_else(|p| p.into_inner())
                    .get(key)
                    .cloned()
            })
        }
        None => VariablesStore::new().with_provider(|_plugin, key| std::env::var(key).ok()),
    };
    let variables_svc = Arc::new(variables_rpc_service(variables_store.clone()));
    ctx.provide_named(SERVICE_VARIABLES, variables_svc)?;

    // 5. Timer RPC bridge (feature-gated).
    #[cfg(feature = "timer")]
    {
        let timer_svc = Arc::new(timer_rpc_service(ctx.clone()));
        ctx.provide_named(SERVICE_TIMER, timer_svc)?;
    }

    // 6. HTTP RPC bridge: coupled to @cordisjs/http's lifecycle via LateBindingHttpBridge;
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

    // 7. Server RPC bridge: coupled to @cordisjs/server's lifecycle; also provided on root ctx
    //    if explicitly requested via `--wasm-inject server` before declarative config loads.
    #[cfg(feature = "server")]
    if preload_inject.iter().any(|s| s == SERVICE_SERVER) {
        let server_svc = Arc::new(server_rpc_service(server_route_registry.clone()));
        ctx.provide_named(SERVICE_SERVER, server_svc)?;
    }
    #[cfg(not(any(feature = "server", feature = "http")))]
    let _ = preload_inject;

    Ok(WasmRpcBridges {
        server_route_registry,
        kv_store,
        variables_store,
        #[cfg(feature = "http")]
        http_bridge,
    })
}
