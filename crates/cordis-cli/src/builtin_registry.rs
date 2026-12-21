//! Centralized O(1) registry of built-in `@cordisjs/*` service components and binary `postcard`
//! [`WasmRpcService`] host bridges for the native Cordis CLI runtime.

use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
#[cfg(any(feature = "hmr", feature = "package-manager"))]
use std::time::Duration;

use cordis_config_core::ConfigValue;
#[cfg(feature = "server")]
use cordis_core::Inject;
use cordis_core::{Component, Context, CoreError, EffectOutput};
use cordis_env::{load_env_with_config, EnvConfig, FsFileReader};
use cordis_fs::Fs;
use cordis_include::ComponentMap;
use cordis_logger::Logger;
use cordis_wasm_host::{
    env_rpc_service_process, logger_rpc_service_with_sink, LogRpcLevel, ServerRouteRegistry,
    WasmPluginLoader, SERVICE_ENV, SERVICE_LOGGER,
};
#[cfg(feature = "server")]
use cordis_wasm_host::{server_rpc_service, WasmHttpBridge, SERVICE_SERVER};

#[cfg(feature = "http")]
use cordis_http::{HeaderPatch, Http, HttpConfig, RequestBody, RequestConfig};
#[cfg(feature = "http")]
use cordis_wasm_host::{http_rpc_service, HttpRpcResponse, SERVICE_HTTP};

#[cfg(feature = "timer")]
use cordis_timer::{CancellationScope, TimerService};
#[cfg(feature = "timer")]
use cordis_wasm_host::{timer_rpc_service, SERVICE_TIMER};

#[cfg(feature = "hmr")]
use cordis_hmr::{HmrConfig, WasmHmr};

#[cfg(feature = "package-manager")]
use cordis_package_manager::{PackageManager, PackageManagerConfig};

#[cfg(feature = "server")]
use cordis_server::{
    acl::{AclConfig, AllowedHosts},
    cors::{CorsConfig, OriginPolicy},
    echo::EchoConfig,
    proxy::ProxyConfig,
    static_files::StaticConfig,
    Server, ServerConfig,
};

#[cfg(feature = "ssr")]
use cordis_ssr::RenderHead;

/// Named service key under which [`WasmHttpBridge`] is provided when `@cordisjs/server` starts.
pub const WASM_HTTP_BRIDGE_SERVICE: &str = "std:wasm-http-bridge";

/// Shared runtime dependencies supplied to built-in `@cordisjs/*` component adapters.
#[derive(Clone)]
pub struct BuiltinServiceContext {
    pub fs: Fs,
    pub loader: WasmPluginLoader,
    pub logger: Logger,
    pub base_dir: Option<PathBuf>,
    pub server_route_registry: ServerRouteRegistry,
}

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
    preload_inject: &[String],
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
    let env_svc = Arc::new(env_rpc_service_process(allowlist));
    ctx.provide_named(SERVICE_ENV, env_svc)?;

    // 3. Timer RPC bridge (feature-gated).
    #[cfg(feature = "timer")]
    let timer_scope = {
        let scope = CancellationScope::new();
        let timer_svc = Arc::new(timer_rpc_service(scope.clone(), ctx.clone()));
        ctx.provide_named(SERVICE_TIMER, timer_svc)?;
        Some(scope)
    };

    // 4. HTTP RPC bridge backed lazily by cordis-http (feature-gated).
    #[cfg(feature = "http")]
    {
        let http_ctx = ctx.clone();
        let http_svc = Arc::new(http_rpc_service(move |req| {
            let ctx = http_ctx.clone();
            Box::pin(async move {
                let http = match ctx.get_service::<Http>() {
                    Some(existing) => (*existing).clone(),
                    None => Http::register(&ctx, HttpConfig::default())
                        .map_err(|err| format!("failed to initialize std:http client: {err}"))?,
                };

                let mut headers = HeaderPatch::new();
                for (name, value) in req.headers {
                    headers.insert(name, Some(value));
                }

                let mut cfg = HttpConfig {
                    headers,
                    timeout: req.timeout_ms,
                    ..HttpConfig::default()
                };
                cfg.precompile_no_proxy();

                let body = if req.body.is_empty() {
                    RequestBody::Empty
                } else {
                    RequestBody::Bytes {
                        data: req.body.into(),
                        content_type: None,
                    }
                };

                let req_cfg = RequestConfig {
                    method: Some(req.method),
                    body,
                    config: cfg,
                    ..RequestConfig::default()
                };

                let resp = http
                    .request(&req.url, req_cfg)
                    .await
                    .map_err(|err| err.to_string())?;
                let status = resp.status;
                let resp_headers = resp
                    .headers
                    .iter()
                    .map(|(k, v)| (k.to_owned(), v.to_owned()))
                    .collect();
                let resp_body = resp.bytes().await.map_err(|err| err.to_string())?.to_vec();

                Ok(HttpRpcResponse {
                    status,
                    headers: resp_headers,
                    body: resp_body,
                })
            })
        }));
        ctx.provide_named(SERVICE_HTTP, http_svc)?;
    }

    // 5. Server RPC bridge: coupled to @cordisjs/server's lifecycle; also provided on root ctx
    //    if explicitly requested via `--wasm-inject server` before declarative config loads.
    #[cfg(feature = "server")]
    if preload_inject.iter().any(|s| s == SERVICE_SERVER) {
        let server_svc = Arc::new(server_rpc_service(server_route_registry.clone()));
        ctx.provide_named(SERVICE_SERVER, server_svc)?;
    }
    #[cfg(not(feature = "server"))]
    let _ = preload_inject;

    Ok(WasmRpcBridges {
        #[cfg(feature = "timer")]
        timer_scope,
        server_route_registry,
    })
}

/// Builds an O(1) [`ComponentMap`] containing all built-in `@cordisjs/*` service components.
///
/// Built-in services whose Cargo feature is disabled register a clear `FEATURE_DISABLED`
/// diagnostic stub, while unknown non-`.wasm` specifiers remain unregistered so
/// `cordis-include` rejects them with `MODULE_NOT_FOUND`.
pub fn build_builtin_components(services: BuiltinServiceContext) -> ComponentMap {
    let map = ComponentMap::new();

    // Always-available runtime services.
    register_env_component(&map, services.base_dir.clone());
    register_logger_component(&map, services.logger.clone());

    // Feature-gated services.
    #[cfg(feature = "server")]
    register_server_components(&map, services.server_route_registry.clone());
    #[cfg(not(feature = "server"))]
    {
        for (specifier, feature) in [
            ("@cordisjs/server", "server"),
            ("@cordisjs/wasm-http", "server"),
            ("@cordisjs/server-static", "server"),
            ("@cordisjs/server-cors", "server"),
            ("@cordisjs/server-proxy", "server"),
            ("@cordisjs/server-acl", "server"),
            ("@cordisjs/server-echo", "server"),
        ] {
            map.register(specifier, feature_disabled_component(specifier, feature));
        }
    }

    #[cfg(feature = "http")]
    register_http_component(&map);
    #[cfg(not(feature = "http"))]
    map.register(
        "@cordisjs/http",
        feature_disabled_component("@cordisjs/http", "http"),
    );

    #[cfg(feature = "timer")]
    register_timer_component(&map);
    #[cfg(not(feature = "timer"))]
    map.register(
        "@cordisjs/timer",
        feature_disabled_component("@cordisjs/timer", "timer"),
    );

    #[cfg(feature = "ssr")]
    register_ssr_component(&map);
    #[cfg(not(feature = "ssr"))]
    map.register(
        "@cordisjs/ssr",
        feature_disabled_component("@cordisjs/ssr", "ssr"),
    );

    #[cfg(feature = "hmr")]
    register_hmr_component(&map, services.loader.clone());
    #[cfg(not(feature = "hmr"))]
    map.register(
        "@cordisjs/hmr",
        feature_disabled_component("@cordisjs/hmr", "hmr"),
    );

    #[cfg(feature = "package-manager")]
    register_package_manager_component(&map, services.base_dir.clone());
    #[cfg(not(feature = "package-manager"))]
    map.register(
        "@cordisjs/package-manager",
        feature_disabled_component("@cordisjs/package-manager", "package-manager"),
    );

    let _ = services.fs;
    map
}

#[cfg(not(all(
    feature = "server",
    feature = "http",
    feature = "timer",
    feature = "ssr",
    feature = "hmr",
    feature = "package-manager"
)))]
fn feature_disabled_component(specifier: &'static str, feature: &'static str) -> Component {
    Component::with_config::<ConfigValue, _>(move |_ctx, _decl| {
        Err(CoreError::custom(format!(
            "FEATURE_DISABLED: built-in service `{specifier}` is disabled in this build (enable Cargo feature `{feature}`)"
        )))
    })
    .with_name(specifier)
}

fn unwrap_decl_config(decl: &ConfigValue) -> Option<&ConfigValue> {
    let raw = decl.get("config")?;
    Some(match raw {
        ConfigValue::RawValue(inner) => inner.as_ref(),
        other => other,
    })
}

fn cfg_str<'a>(cfg: &'a ConfigValue, keys: &[&str]) -> Option<&'a str> {
    for &key in keys {
        if let Some(val) = cfg.get(key).and_then(ConfigValue::as_str) {
            return Some(val);
        }
    }
    None
}

fn cfg_bool(cfg: &ConfigValue, keys: &[&str]) -> Option<bool> {
    for &key in keys {
        if let Some(ConfigValue::Bool(b)) = cfg.get(key) {
            return Some(*b);
        }
    }
    None
}

#[cfg(any(
    feature = "server",
    feature = "http",
    feature = "hmr",
    feature = "package-manager"
))]
fn cfg_u64(cfg: &ConfigValue, keys: &[&str]) -> Option<u64> {
    for &key in keys {
        match cfg.get(key) {
            Some(ConfigValue::Int(n)) if *n >= 0 => return Some(*n as u64),
            Some(ConfigValue::Float(f)) if *f >= 0.0 && f.is_finite() => return Some(*f as u64),
            _ => {}
        }
    }
    None
}

fn cfg_string_list(cfg: &ConfigValue, keys: &[&str]) -> Option<Vec<String>> {
    for &key in keys {
        match cfg.get(key) {
            Some(ConfigValue::Array(items)) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    if let Some(s) = item.as_str() {
                        out.push(s.to_owned());
                    }
                }
                return Some(out);
            }
            Some(ConfigValue::String(s)) => return Some(vec![s.clone()]),
            _ => {}
        }
    }
    None
}

fn register_env_component(map: &ComponentMap, base_dir: Option<PathBuf>) {
    let comp = Component::with_config::<ConfigValue, _>(move |ctx, decl| {
        let mut cfg = EnvConfig::default();
        if let Some(base) = &base_dir {
            cfg.env_dir = Some(base.to_string_lossy().into_owned());
        }
        if let Some(raw) = unwrap_decl_config(&decl) {
            if let Some(populate) = cfg_bool(raw, &["populate"]) {
                cfg.populate = populate;
            }
            if let Some(mode) = cfg_str(raw, &["mode"]) {
                cfg.mode = Some(mode.to_owned());
            }
            if let Some(dir) = cfg_str(raw, &["env_dir", "envDir"]) {
                cfg.env_dir = Some(dir.to_owned());
            }
            if let Some(paths) = cfg_string_list(raw, &["env_file_path", "envFilePath"]) {
                cfg.env_file_path = paths;
            }
            if let Some(prefixes) = cfg_string_list(raw, &["env_prefix", "envPrefix"]) {
                cfg.env_prefix = prefixes;
            }
        }
        let reader_dir = cfg
            .env_dir
            .as_deref()
            .map(PathBuf::from)
            .or_else(|| base_dir.clone())
            .unwrap_or_else(|| PathBuf::from("."));
        let reader = FsFileReader::new(reader_dir);
        let process_env: BTreeMap<String, String> = std::env::vars().collect();
        let loaded = load_env_with_config(&reader, &process_env, &cfg)
            .map_err(|err| CoreError::custom(format!("@cordisjs/env failed: {err}")))?;
        ctx.provide_named("std:env", Arc::new(loaded))?;
        Ok(EffectOutput::None)
    })
    .with_name("@cordisjs/env");
    map.register("@cordisjs/env", comp);
}

fn register_logger_component(map: &ComponentMap, logger: Logger) {
    let comp = Component::with_config::<ConfigValue, _>(move |ctx, decl| {
        let mut child = logger.clone();
        if let Some(name) = unwrap_decl_config(&decl)
            .and_then(|raw| cfg_str(raw, &["name", "namespace"]))
            .filter(|name| !name.is_empty())
        {
            child.name = name.to_owned();
        }
        ctx.provide_named("std:logger", Arc::new(child))?;
        Ok(EffectOutput::None)
    })
    .with_name("@cordisjs/logger");
    map.register("@cordisjs/logger", comp);
}

#[cfg(feature = "server")]
fn parse_server_config(decl: &ConfigValue) -> ServerConfig {
    let mut cfg = ServerConfig::default();
    let Some(raw) = unwrap_decl_config(decl) else {
        return cfg;
    };
    if let Some(host) = cfg_str(raw, &["host"]) {
        cfg.host = host.to_owned();
    }
    if let Some(port) = cfg_u64(raw, &["port"]).and_then(|v| u16::try_from(v).ok()) {
        cfg.port = port;
    }
    if let Some(max_port) =
        cfg_u64(raw, &["max_port", "maxPort"]).and_then(|v| u16::try_from(v).ok())
    {
        cfg.max_port = Some(max_port);
    }
    if let Some(public_url) = cfg_str(raw, &["public_url", "publicUrl", "selfUrl"]) {
        cfg.public_url = Some(public_url.to_owned());
    }
    if let Some(workers) = cfg_u64(raw, &["workers"]).and_then(|v| usize::try_from(v).ok()) {
        cfg.workers = Some(workers);
    }
    if let Some(keep_alive) = cfg_u64(raw, &["keep_alive_ms", "keepAliveMs"]) {
        cfg.keep_alive_ms = keep_alive;
    }
    if let Some(timeout) = cfg_u64(raw, &["request_timeout_ms", "requestTimeoutMs"]) {
        cfg.request_timeout_ms = timeout;
    }
    if let Some(close_timeout) = cfg_u64(raw, &["close_timeout_ms", "closeTimeoutMs"]) {
        cfg.close_timeout_ms = Some(close_timeout);
    }
    if let Some(max_conns) =
        cfg_u64(raw, &["max_connections", "maxConnections"]).and_then(|v| usize::try_from(v).ok())
    {
        cfg.max_connections = max_conns;
    }
    if let Some(max_hdr) =
        cfg_u64(raw, &["max_header_bytes", "maxHeaderBytes"]).and_then(|v| usize::try_from(v).ok())
    {
        cfg.max_header_bytes = max_hdr;
    }
    if let Some(ret_503) = cfg_bool(raw, &["return_503_on_closing", "return503OnClosing"]) {
        cfg.return_503_on_closing = ret_503;
    }
    cfg
}

#[cfg(feature = "server")]
fn register_server_components(map: &ComponentMap, route_registry: ServerRouteRegistry) {
    // @cordisjs/server
    let server_registry = route_registry.clone();
    let server_comp = Component::from_executor(Arc::new(move |ctx, raw_config| {
        let route_registry = server_registry.clone();
        Box::pin(async move {
            let decl = raw_config
                .downcast::<ConfigValue>()
                .map_err(|_| CoreError::custom("@cordisjs/server config type mismatch"))?;
            let cfg = parse_server_config(&decl);
            let server = Server::start(&ctx, cfg)
                .await
                .map_err(|err| CoreError::custom(format!("@cordisjs/server failed: {err}")))?;

            let bridge = Arc::new(WasmHttpBridge::new(server));
            ctx.provide_named(WASM_HTTP_BRIDGE_SERVICE, bridge)?;

            let rpc_svc = Arc::new(server_rpc_service(route_registry));
            ctx.provide_named(SERVICE_SERVER, rpc_svc)?;

            Ok(EffectOutput::None)
        })
    }))
    .with_name("@cordisjs/server");
    map.register("@cordisjs/server", server_comp);

    // @cordisjs/wasm-http (explicit opt-in bridge adapter binding WasmHttpBridge to active Server)
    let wasm_http_comp = Component::with_config::<ConfigValue, _>(|ctx, _decl| {
        let server = ctx.service::<Server>().map_err(|err| {
            CoreError::custom(format!("@cordisjs/wasm-http requires server: {err}"))
        })?;
        let bridge = Arc::new(WasmHttpBridge::new((*server).clone()));
        ctx.provide_named(WASM_HTTP_BRIDGE_SERVICE, bridge)?;
        Ok(EffectOutput::None)
    })
    .with_name("@cordisjs/wasm-http")
    .with_inject(Inject::from(["std:server"]));
    map.register("@cordisjs/wasm-http", wasm_http_comp);

    // @cordisjs/server-static
    let static_comp = Component::with_config::<ConfigValue, _>(|ctx, decl| {
        let raw = unwrap_decl_config(&decl);
        let root = raw
            .and_then(|c| cfg_str(c, &["root"]))
            .unwrap_or(".")
            .to_owned();
        let mut cfg = StaticConfig::new(root);
        if let Some(c) = raw {
            if let Some(v) = cfg_bool(c, &["fallthrough"]) {
                cfg.fallthrough = v;
            }
            if let Some(v) = cfg_bool(c, &["redirect"]) {
                cfg.redirect = v;
            }
            if let Some(v) = cfg_bool(c, &["etag"]) {
                cfg.etag = v;
            }
            if let Some(v) = cfg_bool(c, &["last_modified", "lastModified"]) {
                cfg.last_modified = v;
            }
            if let Some(v) = cfg_bool(c, &["cache_control", "cacheControl"]) {
                cfg.cache_control = v;
            }
            if let Some(v) = cfg_u64(c, &["max_age", "maxAge"]) {
                cfg.max_age = v;
            }
            if let Some(v) = cfg_bool(c, &["immutable"]) {
                cfg.immutable = v;
            }
            if let Some(v) = cfg_bool(c, &["accept_ranges", "acceptRanges"]) {
                cfg.accept_ranges = v;
            }
            if let Some(v) = cfg_bool(c, &["precompressed"]) {
                cfg.precompressed = v;
            }
            if let Some(v) = cfg_str(c, &["spa_fallback", "spaFallback"]) {
                cfg.spa_fallback = Some(v.to_owned());
            }
            if let Some(v) = cfg_string_list(c, &["index"]) {
                cfg.index = v;
            }
            if let Some(v) = cfg_string_list(c, &["exclude"]) {
                cfg.exclude = v;
            }
            if let Some(v) = cfg_string_list(c, &["extensions"]) {
                cfg.extensions = v;
            }
        }
        let _handle = cordis_server::static_files::register(&ctx, cfg)
            .map_err(|err| CoreError::custom(format!("@cordisjs/server-static failed: {err}")))?;
        Ok(EffectOutput::None)
    })
    .with_name("@cordisjs/server-static")
    .with_inject(Inject::from(["std:server"]));
    map.register("@cordisjs/server-static", static_comp);

    // @cordisjs/server-cors
    let cors_comp = Component::with_config::<ConfigValue, _>(|ctx, decl| {
        let mut cfg = CorsConfig::default();
        if let Some(c) = unwrap_decl_config(&decl) {
            if let Some(origins) = cfg_string_list(c, &["origin"]) {
                if origins.len() == 1 && origins[0] == "*" {
                    cfg.origin = OriginPolicy::Any;
                } else {
                    cfg.origin = OriginPolicy::List(origins);
                }
            }
            if let Some(methods) = cfg_string_list(c, &["methods"]) {
                cfg.methods = methods;
            }
            if let Some(headers) = cfg_string_list(c, &["allowed_headers", "allowedHeaders"]) {
                cfg.allowed_headers = Some(headers);
            }
            if let Some(headers) = cfg_string_list(c, &["exposed_headers", "exposedHeaders"]) {
                cfg.exposed_headers = headers;
            }
            if let Some(v) = cfg_bool(c, &["credentials"]) {
                cfg.credentials = v;
            }
            if let Some(v) = cfg_u64(c, &["max_age", "maxAge"]).and_then(|n| u32::try_from(n).ok())
            {
                cfg.max_age = Some(v);
            }
            if let Some(v) = cfg_u64(c, &["options_success_status", "optionsSuccessStatus"])
                .and_then(|n| u16::try_from(n).ok())
            {
                cfg.options_success_status = v;
            }
            if let Some(v) = cfg_bool(c, &["preflight_continue", "preflightContinue"]) {
                cfg.preflight_continue = v;
            }
        }
        let _handle = cordis_server::cors::register(&ctx, cfg)
            .map_err(|err| CoreError::custom(format!("@cordisjs/server-cors failed: {err}")))?;
        Ok(EffectOutput::None)
    })
    .with_name("@cordisjs/server-cors")
    .with_inject(Inject::from(["std:server"]));
    map.register("@cordisjs/server-cors", cors_comp);

    // @cordisjs/server-proxy
    let proxy_comp = Component::with_config::<ConfigValue, _>(|ctx, decl| {
        let raw = unwrap_decl_config(&decl);
        let target = raw
            .and_then(|c| cfg_str(c, &["target"]))
            .unwrap_or_default()
            .to_owned();
        let mut cfg = ProxyConfig::new(target);
        if let Some(c) = raw {
            if let Some(v) = cfg_bool(c, &["isolate_origin", "isolateOrigin"]) {
                cfg.isolate_origin = v;
            }
            if let Some(hdrs) = c
                .get("request_headers")
                .or_else(|| c.get("requestHeaders"))
                .and_then(ConfigValue::as_object)
            {
                for (k, v) in hdrs {
                    if let Some(src) = v.as_str() {
                        cfg.request_headers.insert(k.clone(), src.to_owned());
                    }
                }
            }
        }
        let _handle = cordis_server::proxy::register(&ctx, cfg)
            .map_err(|err| CoreError::custom(format!("@cordisjs/server-proxy failed: {err}")))?;
        Ok(EffectOutput::None)
    })
    .with_name("@cordisjs/server-proxy")
    .with_inject(Inject::from(["std:server", "std:http"]));
    map.register("@cordisjs/server-proxy", proxy_comp);

    // @cordisjs/server-acl
    let acl_comp = Component::with_config::<ConfigValue, _>(|ctx, decl| {
        let mut cfg = AclConfig::default();
        if let Some(c) = unwrap_decl_config(&decl) {
            if let Some(hosts) = cfg_string_list(c, &["allowed_hosts", "allowedHosts"]) {
                if hosts.len() == 1 && hosts[0] == "*" {
                    cfg.allowed_hosts = Some(AllowedHosts::Any);
                } else {
                    cfg.allowed_hosts = Some(AllowedHosts::List(hosts));
                }
            }
        }
        let _disposable = cordis_server::acl::register(&ctx, cfg)?;
        Ok(EffectOutput::None)
    })
    .with_name("@cordisjs/server-acl")
    .with_inject(Inject::from(["std:server"]));
    map.register("@cordisjs/server-acl", acl_comp);

    // @cordisjs/server-echo
    let echo_comp = Component::with_config::<ConfigValue, _>(|ctx, _decl| {
        let _handle = cordis_server::echo::register(&ctx, EchoConfig {})
            .map_err(|err| CoreError::custom(format!("@cordisjs/server-echo failed: {err}")))?;
        Ok(EffectOutput::None)
    })
    .with_name("@cordisjs/server-echo")
    .with_inject(Inject::from(["std:server"]));
    map.register("@cordisjs/server-echo", echo_comp);
}

#[cfg(feature = "http")]
fn register_http_component(map: &ComponentMap) {
    let comp = Component::with_config::<ConfigValue, _>(|ctx, decl| {
        let mut cfg = HttpConfig::default();
        if let Some(c) = unwrap_decl_config(&decl) {
            if let Some(v) = cfg_str(c, &["base_url", "baseUrl"]) {
                cfg.base_url = Some(v.to_owned());
            }
            if let Some(v) = cfg_u64(c, &["timeout"]) {
                cfg.timeout = Some(v);
            }
            if let Some(v) = cfg_u64(c, &["connect_timeout", "connectTimeout"]) {
                cfg.connect_timeout = Some(v);
            }
            if let Some(v) = cfg_u64(c, &["headers_timeout", "headersTimeout"]) {
                cfg.headers_timeout = Some(v);
            }
            if let Some(v) = cfg_u64(c, &["body_timeout", "bodyTimeout"]) {
                cfg.body_timeout = Some(v);
            }
            if let Some(v) =
                cfg_u64(c, &["max_redirects", "maxRedirects"]).and_then(|n| usize::try_from(n).ok())
            {
                cfg.max_redirects = Some(v);
            }
            if let Some(v) = cfg_bool(c, &["keep_alive", "keepAlive"]) {
                cfg.keep_alive = Some(v);
            }
            if let Some(v) = cfg_str(c, &["proxy_agent", "proxyAgent"]) {
                cfg.proxy_agent = Some(v.to_owned());
            }
            if let Some(v) = cfg_string_list(c, &["no_proxy", "noProxy"]) {
                cfg.no_proxy = Some(v);
            }
        }
        let _http = Http::register(&ctx, cfg)?;
        Ok(EffectOutput::None)
    })
    .with_name("@cordisjs/http");
    map.register("@cordisjs/http", comp);
}

#[cfg(feature = "timer")]
fn register_timer_component(map: &ComponentMap) {
    let comp = Component::with_config::<ConfigValue, _>(|ctx, _decl| {
        let scope = CancellationScope::new();
        let timer = Arc::new(TimerService::new(scope.clone()));
        ctx.provide_named("std:timer", timer)?;
        Ok(EffectOutput::sync(move || {
            scope.dispose();
            Ok(())
        }))
    })
    .with_name("@cordisjs/timer");
    map.register("@cordisjs/timer", comp);
}

#[cfg(feature = "ssr")]
fn register_ssr_component(map: &ComponentMap) {
    let comp = Component::with_config::<ConfigValue, _>(|ctx, _decl| {
        ctx.provide_named("std:ssr", Arc::new(RenderHead::new()))?;
        Ok(EffectOutput::None)
    })
    .with_name("@cordisjs/ssr");
    map.register("@cordisjs/ssr", comp);
}

#[cfg(feature = "hmr")]
fn register_hmr_component(map: &ComponentMap, loader: WasmPluginLoader) {
    let comp = Component::with_config::<ConfigValue, _>(move |ctx, decl| {
        let mut cfg = HmrConfig::default();
        if let Some(c) = unwrap_decl_config(&decl) {
            if let Some(ms) = cfg_u64(c, &["debounce_ms", "debounceMs", "debounce"]) {
                cfg.debounce = Duration::from_millis(ms);
            }
        }
        let hmr = WasmHmr::new(ctx.clone(), loader.clone(), cfg);
        let hmr_for_dispose = hmr.clone();
        ctx.provide_named("std:hmr", Arc::new(hmr))?;
        Ok(EffectOutput::sync(move || {
            hmr_for_dispose.dispose();
            Ok(())
        }))
    })
    .with_name("@cordisjs/hmr");
    map.register("@cordisjs/hmr", comp);
}

#[cfg(feature = "package-manager")]
fn register_package_manager_component(map: &ComponentMap, base_dir: Option<PathBuf>) {
    let comp = Component::from_executor(Arc::new(move |ctx, raw_config| {
        let base_dir = base_dir.clone();
        Box::pin(async move {
            let decl = raw_config
                .downcast::<ConfigValue>()
                .map_err(|_| CoreError::custom("@cordisjs/package-manager config type mismatch"))?;
            let mut cfg = PackageManagerConfig::default();
            let mut root = base_dir.unwrap_or_else(|| PathBuf::from("."));
            if let Some(c) = unwrap_decl_config(&decl) {
                if let Some(ms) = cfg_u64(c, &["timeout_ms", "timeoutMs", "timeout"]) {
                    cfg.timeout = Duration::from_millis(ms);
                }
                if let Some(dir) = cfg_str(c, &["root", "cwd"]) {
                    root = PathBuf::from(dir);
                }
            }
            let pm = PackageManager::new(&root, cfg).await.map_err(|err| {
                CoreError::custom(format!("@cordisjs/package-manager failed: {err}"))
            })?;
            ctx.provide_named("std:package-manager", Arc::new(pm))?;
            Ok(EffectOutput::None)
        })
    }))
    .with_name("@cordisjs/package-manager");
    map.register("@cordisjs/package-manager", comp);
}
