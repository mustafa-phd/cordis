//! Centralized O(1) registry of built-in `@cordisjs/*` service components and binary `postcard`
//! [`WasmRpcService`] host bridges for the native Cordis CLI runtime.

use std::collections::{BTreeMap, HashSet};
#[cfg(feature = "server")]
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
#[cfg(any(feature = "hmr", feature = "package-manager"))]
use std::time::Duration;

use cordis_config_core::ConfigValue;
#[cfg(feature = "server")]
use cordis_core::Inject;
use cordis_core::{Component, Context, CoreError, EffectOutput};
use cordis_env::{EnvConfig, FsFileReader, load_env_with_config};
use cordis_fs::Fs;
use cordis_include::ComponentMap;
use cordis_logger::Logger;
use cordis_wasm_host::{
    LogRpcLevel, SERVICE_ENV, SERVICE_LOGGER, ServerRouteRegistry, WasmPluginLoader,
    env_rpc_service, env_rpc_service_process, logger_rpc_service_with_sink,
};
#[cfg(feature = "server")]
use cordis_wasm_host::{
    SERVICE_SERVER, WasmHttpBridge, server_rpc_service, server_rpc_service_with_bridge,
};

#[cfg(feature = "http")]
use cordis_http::{Http, HttpConfig, RedirectMode, RetryConfig, validate_http_config};
#[cfg(feature = "http")]
use cordis_wasm_host::{
    SERVICE_HTTP, WasmHttpPolicy, http_client_rpc_service, http_client_rpc_service_with_policy,
};

#[cfg(feature = "timer")]
use cordis_timer::{CancellationScope, TimerService};
#[cfg(feature = "timer")]
use cordis_wasm_host::{SERVICE_TIMER, timer_rpc_service};

#[cfg(feature = "hmr")]
use cordis_hmr::{HmrConfig, WasmHmr};

#[cfg(feature = "package-manager")]
use cordis_package_manager::{PackageManager, PackageManagerConfig};
#[cfg(feature = "package-manager")]
use cordis_wasm_host::{SERVICE_PACKAGE_MANAGER, package_manager_rpc_service};

#[cfg(feature = "server")]
use cordis_server::{
    BodyLimit, CompressionConfig, CompressionEncoding, ErrorFormat, ForceCloseConnections,
    HealthProbeConfig, SecurityHeadersConfig, Server, ServerConfig, ServerTlsConfig,
    acl::{AclConfig, AllowedHosts},
    cors::{CorsConfig, OriginPolicy},
    echo::EchoConfig,
    proxy::ProxyConfig,
    static_files::StaticConfig,
};

#[cfg(feature = "ssr")]
use cordis_ssr::RenderHead;
#[cfg(feature = "template")]
use cordis_template::{TemplateConfig, TemplateService};
#[cfg(feature = "ssr")]
use cordis_wasm_host::{SERVICE_SSR, SsrBridge, ssr_rpc_service};

/// Named service key under which [`WasmHttpBridge`] is provided when `@cordisjs/server` starts.
pub const WASM_HTTP_BRIDGE_SERVICE: &str = "std:wasm-http-bridge";

/// Named service key under which [`SsrBridge`] is provided when `@cordisjs/ssr` starts.
pub const SSR_BRIDGE_SERVICE: &str = "std:ssr-bridge";

/// Shared runtime dependencies supplied to built-in `@cordisjs/*` component adapters.
#[derive(Clone)]
pub struct BuiltinServiceContext {
    pub fs: Fs,
    pub loader: WasmPluginLoader,
    pub logger: Logger,
    pub base_dir: Option<PathBuf>,
    pub server_route_registry: ServerRouteRegistry,
    pub env_map: Option<Arc<BTreeMap<String, String>>>,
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

/// Builds an O(1) [`ComponentMap`] containing all built-in `@cordisjs/*` service components.
///
/// Built-in services whose Cargo feature is disabled register a clear `FEATURE_DISABLED`
/// diagnostic stub, while unknown non-`.wasm` specifiers remain unregistered so
/// `cordis-include` rejects them with `MODULE_NOT_FOUND`.
pub fn build_builtin_components(services: BuiltinServiceContext) -> ComponentMap {
    let map = ComponentMap::new();

    // Always-available runtime services.
    register_env_component(&map, services.base_dir.clone(), services.env_map.clone());
    register_logger_component(&map, services.logger.clone());

    // Feature-gated services.
    #[cfg(feature = "server")]
    register_server_components(&map, services.base_dir.clone());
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
    register_http_component(&map, services.base_dir.clone());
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

    #[cfg(feature = "template")]
    register_template_component(&map);
    #[cfg(not(feature = "template"))]
    map.register(
        "@cordisjs/template",
        feature_disabled_component("@cordisjs/template", "template"),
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
    let _ = services.server_route_registry;
    map
}

#[cfg(not(all(
    feature = "server",
    feature = "http",
    feature = "timer",
    feature = "ssr",
    feature = "template",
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

fn register_env_component(
    map: &ComponentMap,
    base_dir: Option<PathBuf>,
    env_map: Option<Arc<BTreeMap<String, String>>>,
) {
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
        let process_env: BTreeMap<String, String> = match env_map.as_ref() {
            Some(explicit) => (**explicit).clone(),
            None => std::env::vars().collect(),
        };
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

#[cfg(any(feature = "server", feature = "http"))]
fn unwrap_raw_value(value: &ConfigValue) -> &ConfigValue {
    match value {
        ConfigValue::RawValue(inner) => inner.as_ref(),
        other => other,
    }
}

#[cfg(any(feature = "server", feature = "http"))]
fn parse_u64_strict(value: &ConfigValue, field: &str) -> Result<u64, CoreError> {
    match unwrap_raw_value(value) {
        ConfigValue::Int(n) if *n >= 0 => Ok(*n as u64),
        ConfigValue::Float(f) if *f >= 0.0 && f.is_finite() && f.fract() == 0.0 => Ok(*f as u64),
        ConfigValue::String(s) => s
            .trim()
            .parse::<u64>()
            .map_err(|_| CoreError::custom(format!("{field}: expected a non-negative integer"))),
        _ => Err(CoreError::custom(format!(
            "{field}: expected a non-negative integer"
        ))),
    }
}

#[cfg(any(feature = "server", feature = "http"))]
fn parse_usize_strict(value: &ConfigValue, field: &str) -> Result<usize, CoreError> {
    let raw = parse_u64_strict(value, field)?;
    usize::try_from(raw)
        .map_err(|_| CoreError::custom(format!("{field}: integer value exceeds platform usize")))
}

#[cfg(any(feature = "server", feature = "http"))]
fn parse_u16_strict(value: &ConfigValue, field: &str) -> Result<u16, CoreError> {
    let raw = parse_u64_strict(value, field)?;
    u16::try_from(raw).map_err(|_| CoreError::custom(format!("{field}: expected u16 (0..=65535)")))
}

#[cfg(any(feature = "server", feature = "http"))]
fn parse_bool_strict(value: &ConfigValue, field: &str) -> Result<bool, CoreError> {
    match unwrap_raw_value(value) {
        ConfigValue::Bool(b) => Ok(*b),
        ConfigValue::String(s) if s.trim().eq_ignore_ascii_case("true") => Ok(true),
        ConfigValue::String(s) if s.trim().eq_ignore_ascii_case("false") => Ok(false),
        _ => Err(CoreError::custom(format!("{field}: expected a boolean"))),
    }
}

#[cfg(any(feature = "server", feature = "http"))]
fn parse_string_strict(value: &ConfigValue, field: &str) -> Result<String, CoreError> {
    match unwrap_raw_value(value) {
        ConfigValue::String(s) => Ok(s.clone()),
        _ => Err(CoreError::custom(format!("{field}: expected a string"))),
    }
}

#[cfg(any(feature = "server", feature = "http"))]
fn parse_string_list_strict(value: &ConfigValue, field: &str) -> Result<Vec<String>, CoreError> {
    match unwrap_raw_value(value) {
        ConfigValue::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                let s = parse_string_strict(item, &format!("{field}[{idx}]"))?;
                out.push(s);
            }
            Ok(out)
        }
        ConfigValue::String(s) => Ok(vec![s.clone()]),
        _ => Err(CoreError::custom(format!(
            "{field}: expected a string or array of strings"
        ))),
    }
}

#[cfg(feature = "server")]
fn parse_byte_vec_strict(value: &ConfigValue, field: &str) -> Result<Vec<u8>, CoreError> {
    match unwrap_raw_value(value) {
        ConfigValue::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                let byte = parse_u64_strict(item, &format!("{field}[{idx}]"))?;
                let b = u8::try_from(byte).map_err(|_| {
                    CoreError::custom(format!("{field}[{idx}]: expected byte value (0..=255)"))
                })?;
                out.push(b);
            }
            Ok(out)
        }
        _ => Err(CoreError::custom(format!(
            "{field}: expected an array of bytes (0..=255)"
        ))),
    }
}

#[cfg(feature = "server")]
fn parse_pem_bytes_strict(value: &ConfigValue, field: &str) -> Result<Vec<u8>, CoreError> {
    match unwrap_raw_value(value) {
        ConfigValue::String(s) => Ok(s.as_bytes().to_vec()),
        ConfigValue::Array(_) => parse_byte_vec_strict(value, field),
        _ => Err(CoreError::custom(format!(
            "{field}: expected a PEM string or byte array"
        ))),
    }
}

#[cfg(feature = "server")]
fn resolve_tls_file_path(raw_path: &str, base_dir: Option<&Path>) -> PathBuf {
    let p = Path::new(raw_path);
    if p.is_absolute() {
        p.to_path_buf()
    } else if let Some(base) = base_dir {
        base.join(p)
    } else {
        p.to_path_buf()
    }
}

#[cfg(feature = "server")]
fn read_tls_material_file(
    raw_path: &str,
    base_dir: Option<&Path>,
    field: &str,
) -> Result<Vec<u8>, CoreError> {
    let trimmed = raw_path.trim();
    if trimmed.is_empty() {
        return Err(CoreError::custom(format!(
            "{field}: file path must not be empty"
        )));
    }
    let resolved = resolve_tls_file_path(trimmed, base_dir);
    std::fs::read(&resolved).map_err(|err| {
        CoreError::custom(format!(
            "{field}: failed to read TLS material from `{}`: {err}",
            resolved.display()
        ))
    })
}

#[cfg(feature = "server")]
fn parse_body_limit(value: &ConfigValue, field: &str) -> Result<BodyLimit, CoreError> {
    match unwrap_raw_value(value) {
        ConfigValue::Null => Ok(BodyLimit::Unlimited),
        ConfigValue::Int(_) | ConfigValue::Float(_) => {
            Ok(BodyLimit::from_bytes(parse_usize_strict(value, field)?))
        }
        ConfigValue::String(s) => {
            let trimmed = s.trim();
            if trimmed.eq_ignore_ascii_case("unlimited")
                || trimmed.eq_ignore_ascii_case("none")
                || trimmed.eq_ignore_ascii_case("infinity")
            {
                Ok(BodyLimit::Unlimited)
            } else {
                Err(CoreError::custom(format!(
                    "{field}: expected a non-negative byte count or \"unlimited\""
                )))
            }
        }
        _ => Err(CoreError::custom(format!(
            "{field}: expected a non-negative byte count, null, or \"unlimited\""
        ))),
    }
}

#[cfg(feature = "server")]
fn parse_force_close_connections(
    value: &ConfigValue,
    field: &str,
) -> Result<ForceCloseConnections, CoreError> {
    match unwrap_raw_value(value) {
        ConfigValue::Bool(true) => Ok(ForceCloseConnections::Force),
        ConfigValue::Bool(false) => Ok(ForceCloseConnections::Wait),
        ConfigValue::String(s) => {
            let trimmed = s.trim();
            if trimmed.eq_ignore_ascii_case("idle") {
                Ok(ForceCloseConnections::Idle)
            } else if trimmed.eq_ignore_ascii_case("force") {
                Ok(ForceCloseConnections::Force)
            } else if trimmed.eq_ignore_ascii_case("wait") {
                Ok(ForceCloseConnections::Wait)
            } else {
                Err(CoreError::custom(format!(
                    "{field}: expected \"idle\", \"force\", \"wait\", or boolean"
                )))
            }
        }
        _ => Err(CoreError::custom(format!(
            "{field}: expected \"idle\", \"force\", \"wait\", or boolean"
        ))),
    }
}

#[cfg(feature = "server")]
fn parse_compression_config(
    value: &ConfigValue,
    field: &str,
) -> Result<CompressionConfig, CoreError> {
    match unwrap_raw_value(value) {
        ConfigValue::Bool(true) => Ok(CompressionConfig::default()),
        ConfigValue::Bool(false) => Ok(CompressionConfig::disabled()),
        ConfigValue::Object(entries) => {
            let mut cfg = CompressionConfig::default();
            for (k, v) in entries {
                match k.as_str() {
                    "enabled" => cfg.enabled = parse_bool_strict(v, &format!("{field}.{k}"))?,
                    "threshold" => cfg.threshold = parse_usize_strict(v, &format!("{field}.{k}"))?,
                    "encodings" => {
                        let raw_list = parse_string_list_strict(v, &format!("{field}.{k}"))?;
                        let mut encs = Vec::with_capacity(raw_list.len());
                        for token in raw_list {
                            let enc = CompressionEncoding::parse(token.trim()).ok_or_else(|| {
                                CoreError::custom(format!(
                                    "{field}.{k}: unsupported encoding `{token}` (expected br, gzip, or deflate)"
                                ))
                            })?;
                            encs.push(enc);
                        }
                        cfg.encodings = encs;
                    }
                    "mime_types" | "mimeTypes" => {
                        cfg.mime_types = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                            None
                        } else {
                            Some(parse_string_list_strict(v, &format!("{field}.{k}"))?)
                        };
                    }
                    unknown => {
                        return Err(CoreError::custom(format!(
                            "{field}: unknown configuration key `{unknown}`"
                        )));
                    }
                }
            }
            Ok(cfg)
        }
        _ => Err(CoreError::custom(format!(
            "{field}: expected a boolean or configuration object"
        ))),
    }
}

#[cfg(feature = "server")]
fn parse_security_headers_config(
    value: &ConfigValue,
    field: &str,
) -> Result<SecurityHeadersConfig, CoreError> {
    match unwrap_raw_value(value) {
        ConfigValue::Bool(true) => Ok(SecurityHeadersConfig::default()),
        ConfigValue::Bool(false) => Ok(SecurityHeadersConfig::disabled()),
        ConfigValue::Object(entries) => {
            let mut cfg = SecurityHeadersConfig::default();
            for (k, v) in entries {
                match k.as_str() {
                    "enabled" => cfg.enabled = parse_bool_strict(v, &format!("{field}.{k}"))?,
                    "x_content_type_options" | "xContentTypeOptions" => {
                        cfg.x_content_type_options =
                            parse_optional_header_string(v, &format!("{field}.{k}"))?;
                    }
                    "x_frame_options" | "xFrameOptions" => {
                        cfg.x_frame_options =
                            parse_optional_header_string(v, &format!("{field}.{k}"))?;
                    }
                    "referrer_policy" | "referrerPolicy" => {
                        cfg.referrer_policy =
                            parse_optional_header_string(v, &format!("{field}.{k}"))?;
                    }
                    "custom" => match unwrap_raw_value(v) {
                        ConfigValue::Null => cfg.custom.clear(),
                        ConfigValue::Object(map) => {
                            let mut custom = Vec::with_capacity(map.len());
                            for (hk, hv) in map {
                                custom.push((
                                    hk.clone(),
                                    parse_string_strict(hv, &format!("{field}.custom.{hk}"))?,
                                ));
                            }
                            cfg.custom = custom;
                        }
                        ConfigValue::Array(items) => {
                            let mut custom = Vec::with_capacity(items.len());
                            for (idx, item) in items.iter().enumerate() {
                                match unwrap_raw_value(item) {
                                    ConfigValue::Array(pair) if pair.len() == 2 => {
                                        let name = parse_string_strict(
                                            &pair[0],
                                            &format!("{field}.custom[{idx}][0]"),
                                        )?;
                                        let val = parse_string_strict(
                                            &pair[1],
                                            &format!("{field}.custom[{idx}][1]"),
                                        )?;
                                        custom.push((name, val));
                                    }
                                    _ => {
                                        return Err(CoreError::custom(format!(
                                            "{field}.custom[{idx}]: expected [name, value] string pair"
                                        )));
                                    }
                                }
                            }
                            cfg.custom = custom;
                        }
                        _ => {
                            return Err(CoreError::custom(format!(
                                "{field}.custom: expected an object or array of [name, value] pairs"
                            )));
                        }
                    },
                    unknown => {
                        return Err(CoreError::custom(format!(
                            "{field}: unknown configuration key `{unknown}`"
                        )));
                    }
                }
            }
            Ok(cfg)
        }
        _ => Err(CoreError::custom(format!(
            "{field}: expected a boolean or configuration object"
        ))),
    }
}

#[cfg(feature = "server")]
fn parse_optional_header_string(
    value: &ConfigValue,
    field: &str,
) -> Result<Option<String>, CoreError> {
    match unwrap_raw_value(value) {
        ConfigValue::Null | ConfigValue::Bool(false) => Ok(None),
        ConfigValue::String(s) => {
            if s.is_empty() {
                Ok(None)
            } else {
                Ok(Some(s.clone()))
            }
        }
        _ => Err(CoreError::custom(format!(
            "{field}: expected a string, null, or false"
        ))),
    }
}

#[cfg(feature = "server")]
fn parse_health_probe_config(
    value: &ConfigValue,
    field: &str,
) -> Result<HealthProbeConfig, CoreError> {
    match unwrap_raw_value(value) {
        ConfigValue::Bool(true) => Ok(HealthProbeConfig::default()),
        ConfigValue::Bool(false) => Ok(HealthProbeConfig::disabled()),
        ConfigValue::Object(entries) => {
            let mut cfg = HealthProbeConfig::default();
            for (k, v) in entries {
                match k.as_str() {
                    "enabled" => cfg.enabled = parse_bool_strict(v, &format!("{field}.{k}"))?,
                    "liveness_path" | "livenessPath" => {
                        cfg.liveness_path = parse_string_strict(v, &format!("{field}.{k}"))?;
                    }
                    "readiness_path" | "readinessPath" => {
                        cfg.readiness_path = parse_string_strict(v, &format!("{field}.{k}"))?;
                    }
                    "indicator_timeout_ms" | "indicatorTimeoutMs" => {
                        cfg.indicator_timeout_ms = parse_u64_strict(v, &format!("{field}.{k}"))?;
                    }
                    unknown => {
                        return Err(CoreError::custom(format!(
                            "{field}: unknown configuration key `{unknown}`"
                        )));
                    }
                }
            }
            Ok(cfg)
        }
        _ => Err(CoreError::custom(format!(
            "{field}: expected a boolean or configuration object"
        ))),
    }
}

#[cfg(feature = "server")]
fn parse_error_format(value: &ConfigValue, field: &str) -> Result<ErrorFormat, CoreError> {
    let raw = parse_string_strict(value, field)?;
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("legacy") {
        Ok(ErrorFormat::Legacy)
    } else if trimmed.eq_ignore_ascii_case("problem_details")
        || trimmed.eq_ignore_ascii_case("problem-details")
        || trimmed.eq_ignore_ascii_case("problemdetails")
        || trimmed.eq_ignore_ascii_case("rfc9457")
    {
        Ok(ErrorFormat::ProblemDetails)
    } else {
        Err(CoreError::custom(format!(
            "{field}: expected \"legacy\" or \"problem_details\""
        )))
    }
}

#[cfg(feature = "server")]
fn parse_server_tls_config(
    value: &ConfigValue,
    base_dir: Option<&Path>,
    field: &str,
) -> Result<Option<ServerTlsConfig>, CoreError> {
    match unwrap_raw_value(value) {
        ConfigValue::Null | ConfigValue::Bool(false) => Ok(None),
        ConfigValue::Object(entries) => {
            let mut tls = ServerTlsConfig::default();
            for (k, v) in entries {
                let sub = format!("{field}.{k}");
                match k.as_str() {
                    "cert_path" | "certPath" | "cert_chain_path" | "certChainPath"
                    | "cert_file" | "certFile" => {
                        let path = parse_string_strict(v, &sub)?;
                        tls.cert_chain_pem = Some(read_tls_material_file(&path, base_dir, &sub)?);
                    }
                    "key_path" | "keyPath" | "private_key_path" | "privateKeyPath" | "key_file"
                    | "keyFile" => {
                        let path = parse_string_strict(v, &sub)?;
                        tls.private_key_pem = Some(read_tls_material_file(&path, base_dir, &sub)?);
                    }
                    "cert_der_paths"
                    | "certDerPaths"
                    | "cert_chain_der_paths"
                    | "certChainDerPaths" => {
                        let paths = parse_string_list_strict(v, &sub)?;
                        for (idx, path) in paths.iter().enumerate() {
                            tls.cert_chain_der.push(read_tls_material_file(
                                path,
                                base_dir,
                                &format!("{sub}[{idx}]"),
                            )?);
                        }
                    }
                    "key_der_path"
                    | "keyDerPath"
                    | "private_key_der_path"
                    | "privateKeyDerPath" => {
                        let path = parse_string_strict(v, &sub)?;
                        tls.private_key_der = Some(read_tls_material_file(&path, base_dir, &sub)?);
                    }
                    "client_ca_paths" | "clientCaPaths" | "client_ca_path" | "clientCaPath" => {
                        let paths = parse_string_list_strict(v, &sub)?;
                        for (idx, path) in paths.iter().enumerate() {
                            tls.client_ca_pem.push(read_tls_material_file(
                                path,
                                base_dir,
                                &format!("{sub}[{idx}]"),
                            )?);
                        }
                    }
                    "client_ca_der_paths" | "clientCaDerPaths" => {
                        let paths = parse_string_list_strict(v, &sub)?;
                        for (idx, path) in paths.iter().enumerate() {
                            tls.client_ca_der.push(read_tls_material_file(
                                path,
                                base_dir,
                                &format!("{sub}[{idx}]"),
                            )?);
                        }
                    }
                    "cert_chain_pem" | "certChainPem" | "cert_pem" | "certPem" => {
                        tls.cert_chain_pem = Some(parse_pem_bytes_strict(v, &sub)?);
                    }
                    "private_key_pem" | "privateKeyPem" | "key_pem" | "keyPem" => {
                        // Never include private key content in error messages.
                        let bytes = match unwrap_raw_value(v) {
                            ConfigValue::String(s) => s.as_bytes().to_vec(),
                            ConfigValue::Array(_) => parse_byte_vec_strict(v, &sub)?,
                            _ => {
                                return Err(CoreError::custom(format!(
                                    "{sub}: expected a PEM string or byte array"
                                )));
                            }
                        };
                        tls.private_key_pem = Some(bytes);
                    }
                    "cert_chain_der" | "certChainDer" => match unwrap_raw_value(v) {
                        ConfigValue::Array(items) => {
                            for (idx, item) in items.iter().enumerate() {
                                tls.cert_chain_der
                                    .push(parse_byte_vec_strict(item, &format!("{sub}[{idx}]"))?);
                            }
                        }
                        _ => {
                            return Err(CoreError::custom(format!(
                                "{sub}: expected an array of DER byte arrays"
                            )));
                        }
                    },
                    "private_key_der" | "privateKeyDer" => {
                        tls.private_key_der = Some(parse_byte_vec_strict(v, &sub)?);
                    }
                    "client_ca_pem" | "clientCaPem" => match unwrap_raw_value(v) {
                        ConfigValue::String(s) => tls.client_ca_pem.push(s.as_bytes().to_vec()),
                        ConfigValue::Array(items) => {
                            for (idx, item) in items.iter().enumerate() {
                                tls.client_ca_pem
                                    .push(parse_pem_bytes_strict(item, &format!("{sub}[{idx}]"))?);
                            }
                        }
                        _ => {
                            return Err(CoreError::custom(format!(
                                "{sub}: expected a PEM string or array of PEM entries"
                            )));
                        }
                    },
                    "client_ca_der" | "clientCaDer" => match unwrap_raw_value(v) {
                        ConfigValue::Array(items) => {
                            for (idx, item) in items.iter().enumerate() {
                                tls.client_ca_der
                                    .push(parse_byte_vec_strict(item, &format!("{sub}[{idx}]"))?);
                            }
                        }
                        _ => {
                            return Err(CoreError::custom(format!(
                                "{sub}: expected an array of DER byte arrays"
                            )));
                        }
                    },
                    "require_client_cert" | "requireClientCert" => {
                        tls.require_client_cert = parse_bool_strict(v, &sub)?;
                    }
                    "alpn_protocols" | "alpnProtocols" | "alpn" => {
                        let protos = parse_string_list_strict(v, &sub)?;
                        tls.alpn_protocols = protos.into_iter().map(String::into_bytes).collect();
                    }
                    "require_pq_kex" | "requirePqKex" => {
                        tls.require_pq_kex = parse_bool_strict(v, &sub)?;
                    }
                    unknown => {
                        return Err(CoreError::custom(format!(
                            "{field}: unknown configuration key `{unknown}`"
                        )));
                    }
                }
            }

            let has_cert = tls.cert_chain_pem.as_ref().is_some_and(|b| !b.is_empty())
                || !tls.cert_chain_der.is_empty();
            let has_key = tls.private_key_pem.as_ref().is_some_and(|b| !b.is_empty())
                || tls.private_key_der.as_ref().is_some_and(|b| !b.is_empty());
            if !has_cert || !has_key {
                return Err(CoreError::custom(format!(
                    "{field}: TLS configuration requires both a certificate chain and a private key"
                )));
            }
            if tls.require_client_cert
                && tls.client_ca_pem.is_empty()
                && tls.client_ca_der.is_empty()
            {
                return Err(CoreError::custom(format!(
                    "{field}: require_client_cert requires at least one client CA certificate"
                )));
            }

            Ok(Some(tls))
        }
        _ => Err(CoreError::custom(format!(
            "{field}: expected a TLS configuration object, null, or false"
        ))),
    }
}

/// Parses a raw `@cordisjs/server` configuration object supporting all 23 [`ServerConfig`] fields
/// in both `snake_case` and `camelCase`, resolving relative TLS file paths against `base_dir`.
#[cfg(feature = "server")]
pub fn parse_server_config_value(
    raw: &ConfigValue,
    base_dir: Option<&Path>,
) -> Result<ServerConfig, CoreError> {
    let mut cfg = ServerConfig::default();
    let raw = unwrap_raw_value(raw);
    if matches!(raw, ConfigValue::Null) {
        return Ok(cfg);
    }
    let Some(entries) = raw.as_object() else {
        return Err(CoreError::custom(
            "@cordisjs/server config must be a mapping object",
        ));
    };

    for (k, v) in entries {
        match k.as_str() {
            "host" => cfg.host = parse_string_strict(v, k)?,
            "port" => cfg.port = parse_u16_strict(v, k)?,
            "max_port" | "maxPort" => {
                cfg.max_port = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                    None
                } else {
                    Some(parse_u16_strict(v, k)?)
                };
            }
            "public_url" | "publicUrl" | "selfUrl" => {
                cfg.public_url = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                    None
                } else {
                    Some(parse_string_strict(v, k)?)
                };
            }
            "body_limit" | "bodyLimit" => cfg.body_limit = parse_body_limit(v, k)?,
            "force_close_connections" | "forceCloseConnections" => {
                cfg.force_close_connections = parse_force_close_connections(v, k)?;
            }
            "return_503_on_closing" | "return503OnClosing" => {
                cfg.return_503_on_closing = parse_bool_strict(v, k)?;
            }
            "close_timeout_ms" | "closeTimeoutMs" => {
                cfg.close_timeout_ms = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                    None
                } else {
                    Some(parse_u64_strict(v, k)?)
                };
            }
            "workers" => {
                cfg.workers = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                    None
                } else {
                    Some(parse_usize_strict(v, k)?)
                };
            }
            "compression" => cfg.compression = parse_compression_config(v, k)?,
            "request_id_header" | "requestIdHeader" => {
                cfg.request_id_header = parse_optional_header_string(v, k)?;
            }
            "max_payload" | "maxPayload" => cfg.max_payload = parse_usize_strict(v, k)?,
            "heartbeat_interval_ms" | "heartbeatIntervalMs" => {
                cfg.heartbeat_interval_ms = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                    None
                } else {
                    Some(parse_u64_strict(v, k)?)
                };
            }
            "heartbeat_timeout_ms" | "heartbeatTimeoutMs" => {
                cfg.heartbeat_timeout_ms = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                    None
                } else {
                    Some(parse_u64_strict(v, k)?)
                };
            }
            "keep_alive_ms" | "keepAliveMs" => cfg.keep_alive_ms = parse_u64_strict(v, k)?,
            "client_request_timeout_ms" | "clientRequestTimeoutMs" => {
                cfg.client_request_timeout_ms = parse_u64_strict(v, k)?;
            }
            "request_timeout_ms" | "requestTimeoutMs" => {
                cfg.request_timeout_ms = parse_u64_strict(v, k)?;
            }
            "max_connections" | "maxConnections" => {
                cfg.max_connections = parse_usize_strict(v, k)?;
            }
            "max_header_bytes" | "maxHeaderBytes" => {
                cfg.max_header_bytes = parse_usize_strict(v, k)?;
            }
            "security_headers" | "securityHeaders" => {
                cfg.security_headers = parse_security_headers_config(v, k)?;
            }
            "health" => cfg.health = parse_health_probe_config(v, k)?,
            "error_format" | "errorFormat" => cfg.error_format = parse_error_format(v, k)?,
            "tls" => cfg.tls = parse_server_tls_config(v, base_dir, k)?,
            unknown => {
                return Err(CoreError::custom(format!(
                    "@cordisjs/server: unknown configuration key `{unknown}`"
                )));
            }
        }
    }

    Ok(cfg)
}

#[cfg(feature = "server")]
fn parse_server_config(
    decl: &ConfigValue,
    base_dir: Option<&Path>,
) -> Result<ServerConfig, CoreError> {
    let Some(raw) = unwrap_decl_config(decl) else {
        return Ok(ServerConfig::default());
    };
    parse_server_config_value(raw, base_dir)
}

#[cfg(feature = "server")]
fn register_server_components(map: &ComponentMap, base_dir: Option<PathBuf>) {
    // @cordisjs/server
    let server_base_dir = base_dir;
    let server_comp = Component::from_executor(Arc::new(move |ctx, raw_config| {
        let base_dir = server_base_dir.clone();
        Box::pin(async move {
            let decl = raw_config
                .downcast::<ConfigValue>()
                .map_err(|_| CoreError::custom("@cordisjs/server config type mismatch"))?;
            let cfg = parse_server_config(&decl, base_dir.as_deref())?;
            let server = Server::start(&ctx, cfg)
                .await
                .map_err(|err| CoreError::custom(format!("@cordisjs/server failed: {err}")))?;

            let bridge = Arc::new(WasmHttpBridge::new(server));
            ctx.provide_named(WASM_HTTP_BRIDGE_SERVICE, Arc::clone(&bridge))?;

            let rpc_svc = Arc::new(server_rpc_service_with_bridge((*bridge).clone()));
            if ctx
                .get_named::<cordis_wasm_host::WasmRpcService>(SERVICE_SERVER)
                .is_none()
            {
                ctx.provide_named(SERVICE_SERVER, rpc_svc)?;
            }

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
        if let Some(c) = unwrap_decl_config(&decl)
            && let Some(hosts) = cfg_string_list(c, &["allowed_hosts", "allowedHosts"])
        {
            if hosts.len() == 1 && hosts[0] == "*" {
                cfg.allowed_hosts = Some(AllowedHosts::Any);
            } else {
                cfg.allowed_hosts = Some(AllowedHosts::List(hosts));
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
fn parse_retry_config(value: &ConfigValue, field: &str) -> Result<Option<RetryConfig>, CoreError> {
    match unwrap_raw_value(value) {
        ConfigValue::Null | ConfigValue::Bool(false) => Ok(None),
        ConfigValue::Object(entries) => {
            let mut retry = RetryConfig::default();
            for (k, v) in entries {
                let sub = format!("{field}.{k}");
                match k.as_str() {
                    "max_retries" | "maxRetries" => {
                        let raw = parse_u64_strict(v, &sub)?;
                        retry.max_retries =
                            Some(u32::try_from(raw).map_err(|_| {
                                CoreError::custom(format!("{sub}: value exceeds u32"))
                            })?);
                    }
                    "delay" => retry.delay = Some(parse_u64_strict(v, &sub)?),
                    "max_delay" | "maxDelay" => retry.max_delay = Some(parse_u64_strict(v, &sub)?),
                    "backoff_factor" | "backoffFactor" => {
                        let factor = match unwrap_raw_value(v) {
                            ConfigValue::Float(f) if f.is_finite() && *f > 0.0 => *f,
                            ConfigValue::Int(n) if *n > 0 => *n as f64,
                            _ => {
                                return Err(CoreError::custom(format!(
                                    "{sub}: expected a positive finite number"
                                )));
                            }
                        };
                        retry.backoff_factor = Some(factor);
                    }
                    "jitter" => retry.jitter = Some(parse_bool_strict(v, &sub)?),
                    "methods" => retry.methods = Some(parse_string_list_strict(v, &sub)?),
                    "status_codes" | "statusCodes" => match unwrap_raw_value(v) {
                        ConfigValue::Array(items) => {
                            let mut codes = Vec::with_capacity(items.len());
                            for (idx, item) in items.iter().enumerate() {
                                codes.push(parse_u16_strict(item, &format!("{sub}[{idx}]"))?);
                            }
                            retry.status_codes = Some(codes);
                        }
                        _ => {
                            return Err(CoreError::custom(format!(
                                "{sub}: expected an array of HTTP status codes"
                            )));
                        }
                    },
                    unknown => {
                        return Err(CoreError::custom(format!(
                            "{field}: unknown configuration key `{unknown}`"
                        )));
                    }
                }
            }
            Ok(Some(retry))
        }
        _ => Err(CoreError::custom(format!(
            "{field}: expected a retry configuration object, null, or false"
        ))),
    }
}

/// Parses and validates a raw `@cordisjs/http` configuration object supporting all
/// [`HttpConfig`] fields in both `snake_case` and `camelCase`.
#[cfg(feature = "http")]
pub fn parse_http_config_value(raw: &ConfigValue) -> Result<HttpConfig, CoreError> {
    let mut cfg = HttpConfig::default();
    let raw = unwrap_raw_value(raw);
    if matches!(raw, ConfigValue::Null) {
        return Ok(cfg);
    }
    let Some(entries) = raw.as_object() else {
        return Err(CoreError::custom(
            "@cordisjs/http config must be a mapping object",
        ));
    };

    for (k, v) in entries {
        match k.as_str() {
            "base_url" | "baseUrl" => {
                cfg.base_url = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                    None
                } else {
                    Some(parse_string_strict(v, k)?)
                };
            }
            "headers" => match unwrap_raw_value(v) {
                ConfigValue::Null => {}
                ConfigValue::Object(hdrs) => {
                    for (hk, hv) in hdrs {
                        match unwrap_raw_value(hv) {
                            ConfigValue::Null => cfg.headers.insert(hk.clone(), None),
                            ConfigValue::String(s) => {
                                cfg.headers.insert(hk.clone(), Some(s.clone()))
                            }
                            ConfigValue::Array(vals) => {
                                for (idx, item) in vals.iter().enumerate() {
                                    let s =
                                        parse_string_strict(item, &format!("headers.{hk}[{idx}]"))?;
                                    cfg.headers.push_append(hk.clone(), s);
                                }
                            }
                            _ => {
                                return Err(CoreError::custom(format!(
                                    "headers.{hk}: expected a string, array of strings, or null"
                                )));
                            }
                        }
                    }
                }
                _ => {
                    return Err(CoreError::custom(
                        "headers: expected an object mapping header names to values",
                    ));
                }
            },
            "timeout" => {
                cfg.timeout = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                    None
                } else {
                    Some(parse_u64_strict(v, k)?)
                };
            }
            "connect_timeout" | "connectTimeout" => {
                cfg.connect_timeout = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                    None
                } else {
                    Some(parse_u64_strict(v, k)?)
                };
            }
            "headers_timeout" | "headersTimeout" => {
                cfg.headers_timeout = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                    None
                } else {
                    Some(parse_u64_strict(v, k)?)
                };
            }
            "body_timeout" | "bodyTimeout" => {
                cfg.body_timeout = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                    None
                } else {
                    Some(parse_u64_strict(v, k)?)
                };
            }
            "redirect" => {
                cfg.redirect = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                    None
                } else {
                    let s = parse_string_strict(v, k)?;
                    let trimmed = s.trim();
                    let mode = if trimmed.eq_ignore_ascii_case("follow") {
                        RedirectMode::Follow
                    } else if trimmed.eq_ignore_ascii_case("manual") {
                        RedirectMode::Manual
                    } else if trimmed.eq_ignore_ascii_case("error") {
                        RedirectMode::Error
                    } else {
                        return Err(CoreError::custom(
                            "redirect: expected one of \"follow\", \"manual\", or \"error\"",
                        ));
                    };
                    Some(mode)
                };
            }
            "max_redirects" | "maxRedirects" => {
                cfg.max_redirects = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                    None
                } else {
                    Some(parse_usize_strict(v, k)?)
                };
            }
            "keep_alive" | "keepAlive" => {
                cfg.keep_alive = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                    None
                } else {
                    Some(parse_bool_strict(v, k)?)
                };
            }
            "proxy_agent" | "proxyAgent" => {
                cfg.proxy_agent = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                    None
                } else {
                    Some(parse_string_strict(v, k)?)
                };
            }
            "no_proxy" | "noProxy" => {
                cfg.no_proxy = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                    None
                } else {
                    Some(parse_string_list_strict(v, k)?)
                };
            }
            "retry" => cfg.retry = parse_retry_config(v, k)?,
            unknown => {
                return Err(CoreError::custom(format!(
                    "@cordisjs/http: unknown configuration key `{unknown}`"
                )));
            }
        }
    }

    validate_http_config(&cfg)
        .map_err(|err| CoreError::custom(format!("@cordisjs/http invalid config: {err}")))?;
    Ok(cfg)
}

#[cfg(feature = "http")]
fn register_http_component(map: &ComponentMap, _base_dir: Option<PathBuf>) {
    let comp = Component::with_config::<ConfigValue, _>(|ctx, decl| {
        let cfg = match unwrap_decl_config(&decl) {
            Some(raw) => parse_http_config_value(raw)?,
            None => HttpConfig::default(),
        };
        let http = Http::register(&ctx, cfg)?;
        let rpc_svc = Arc::new(http_client_rpc_service(Arc::new(http)));
        if ctx
            .get_named::<cordis_wasm_host::WasmRpcService>(SERVICE_HTTP)
            .is_none()
        {
            ctx.provide_named(SERVICE_HTTP, rpc_svc)?;
        }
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
        let bridge = SsrBridge::new();
        ctx.provide_named(SSR_BRIDGE_SERVICE, Arc::new(bridge.clone()))?;
        ctx.provide_named(SERVICE_SSR, Arc::new(ssr_rpc_service(bridge)))?;
        Ok(EffectOutput::None)
    })
    .with_name("@cordisjs/ssr");
    map.register("@cordisjs/ssr", comp);
}

#[cfg(feature = "template")]
fn register_template_component(map: &ComponentMap) {
    let comp = Component::with_config::<ConfigValue, _>(|ctx, _decl| {
        let service = Arc::new(TemplateService::with_config(TemplateConfig::default()));
        let disposable = ctx.provide(service)?;
        Ok(EffectOutput::children(vec![disposable]))
    })
    .with_name("@cordisjs/template");
    map.register("@cordisjs/template", comp);
}

#[cfg(feature = "hmr")]
fn register_hmr_component(map: &ComponentMap, loader: WasmPluginLoader) {
    let comp = Component::with_config::<ConfigValue, _>(move |ctx, decl| {
        let mut cfg = HmrConfig::default();
        if let Some(c) = unwrap_decl_config(&decl)
            && let Some(ms) = cfg_u64(c, &["debounce_ms", "debounceMs", "debounce"])
        {
            cfg.debounce = Duration::from_millis(ms);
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
            let pm = Arc::new(PackageManager::new(&root, cfg).await.map_err(|err| {
                CoreError::custom(format!("@cordisjs/package-manager failed: {err}"))
            })?);
            ctx.provide_named("std:package-manager", Arc::clone(&pm))?;
            ctx.provide_named(
                SERVICE_PACKAGE_MANAGER,
                Arc::new(package_manager_rpc_service(pm)),
            )?;
            Ok(EffectOutput::None)
        })
    }))
    .with_name("@cordisjs/package-manager");
    map.register("@cordisjs/package-manager", comp);
}

#[cfg(test)]
mod tests {
    use super::*;
    use cordis_logger::LoggerService;

    fn test_service_context() -> BuiltinServiceContext {
        let logger_service = LoggerService::new();
        BuiltinServiceContext {
            fs: Fs::new(),
            loader: WasmPluginLoader::with_defaults().expect("create wasm plugin loader"),
            logger: logger_service.logger("builtin-registry-test"),
            base_dir: None,
            server_route_registry: ServerRouteRegistry::new(),
            env_map: None,
        }
    }

    #[cfg(feature = "template")]
    #[tokio::test]
    async fn builtin_registry_registers_template_service_when_feature_enabled() {
        let components = build_builtin_components(test_service_context());
        let comp = components
            .get("@cordisjs/template")
            .expect("@cordisjs/template must be registered");
        let ctx = Context::new();
        let fiber = ctx
            .use_component_with(
                comp,
                Arc::new(ConfigValue::Null),
                cordis_core::FiberOptions::default(),
            )
            .expect("create @cordisjs/template fiber");
        fiber
            .await_active()
            .await
            .expect("@cordisjs/template must mount cleanly");
        assert!(
            ctx.get_service::<TemplateService>().is_some(),
            "TemplateService must be provided by type"
        );
        assert!(
            ctx.get_named::<TemplateService>(cordis_template::TEMPLATE_SERVICE_NAME)
                .is_some(),
            "std:template must be provided by name"
        );
    }

    #[cfg(not(feature = "template"))]
    #[tokio::test]
    async fn builtin_registry_registers_feature_disabled_stub_when_template_feature_off() {
        let components = build_builtin_components(test_service_context());
        let comp = components
            .get("@cordisjs/template")
            .expect("@cordisjs/template stub must be registered");
        let ctx = Context::new();
        let fiber = ctx
            .use_component_with(
                comp,
                Arc::new(ConfigValue::Null),
                cordis_core::FiberOptions::default(),
            )
            .expect("create @cordisjs/template stub fiber");
        let err = fiber
            .await_active()
            .await
            .err()
            .expect("@cordisjs/template stub must return FEATURE_DISABLED error");
        let msg = err.to_string();
        assert!(
            msg.contains("FEATURE_DISABLED")
                && msg.contains("@cordisjs/template")
                && msg.contains("template"),
            "unexpected error message: {msg}"
        );
    }
}
