use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
#[cfg(any(feature = "hmr", feature = "package-manager", feature = "template"))]
use std::time::Duration;

#[cfg(feature = "server")]
use cordis_core::Inject;
#[cfg(feature = "template")]
use cordis_core::integrity::{ML_DSA_65_PUBLIC_KEY_LEN, MlDsa65PublicKey};
use cordis_core::{Component, CoreError, EffectOutput, Service};
use cordis_env::{EnvConfig, FsFileReader, load_env_with_config};
use cordis_fs::{Fs, FsIntercept, FsPermissionSet};
#[cfg(feature = "hmr")]
use cordis_hmr::{HmrConfig, WasmHmr};
use cordis_include::ComponentMap;
use cordis_logger::Logger;
#[cfg(feature = "package-manager")]
use cordis_package_manager::{PackageManager, PackageManagerConfig};
#[cfg(any(feature = "ssr", feature = "template"))]
use cordis_package_wasm::SsrBridge;
#[cfg(feature = "package-manager")]
use cordis_package_wasm::{SERVICE_PACKAGE_MANAGER, package_manager_rpc_service};
#[cfg(feature = "server")]
use cordis_package_wasm::{SERVICE_SERVER, WasmHttpBridge, server_rpc_service};
#[cfg(feature = "ssr")]
use cordis_package_wasm::{SERVICE_SSR, ssr_rpc_service};
use cordis_package_wasm::{ServerRouteRegistry, WasmPluginLoader};
#[cfg(feature = "server")]
use cordis_server::{
    Server,
    acl::{AclConfig, AllowedHosts},
    cors::{CorsConfig, OriginPolicy},
    echo::EchoConfig,
    proxy::ProxyConfig,
    static_files::StaticConfig,
};
use cordis_spec::ConfigValue;
#[cfg(feature = "template")]
use cordis_ssr::ErrorMode;
#[cfg(feature = "ssr")]
use cordis_ssr::RenderHead;
#[cfg(feature = "template")]
use cordis_template::{TemplateConfig, TemplateService, VmLimits};
#[cfg(feature = "timer")]
use cordis_timer::TimerService;
use url::Url;

#[cfg(any(feature = "server", feature = "hmr", feature = "package-manager"))]
use super::config_parsers::cfg_u64;
use super::config_parsers::{
    cfg_bool, cfg_str, cfg_string_list, parse_bool_strict, parse_string_strict, unwrap_decl_config,
    unwrap_raw_value,
};
#[cfg(feature = "http")]
use super::http_config::register_http_component;
#[cfg(feature = "server")]
use super::server_config::parse_server_config;
#[cfg(feature = "http")]
use super::wasm_bridges::LateBindingHttpBridge;
#[cfg(any(feature = "ssr", feature = "template"))]
use super::wasm_bridges::SSR_BRIDGE_SERVICE;
#[cfg(feature = "server")]
use super::wasm_bridges::WASM_HTTP_BRIDGE_SERVICE;

static NEXT_ROOT_OVERRIDE_TOKEN: AtomicU64 = AtomicU64::new(1);

/// Atomic single-owner guard for overriding a root-provisioned service (`std:fs` or `std:logger`).
///
/// Value `0` indicates the default root-provisioned service is active; any nonzero value holds the
/// unique token of the currently active top-level declarative override.
#[derive(Clone, Debug)]
pub struct RootServiceOverrideSlot {
    active_token: Arc<AtomicU64>,
}

impl RootServiceOverrideSlot {
    /// Creates an unclaimed root service override slot (initial state `0`).
    pub fn new() -> Self {
        Self {
            active_token: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Atomically claims this slot from `0` to a fresh nonzero token.
    ///
    /// Returns `Some(token)` on success or `None` if another override already owns the slot.
    pub fn try_claim(&self) -> Option<u64> {
        let mut token = NEXT_ROOT_OVERRIDE_TOKEN.fetch_add(1, Ordering::Relaxed);
        if token == 0 {
            token = NEXT_ROOT_OVERRIDE_TOKEN.fetch_add(1, Ordering::Relaxed);
        }
        self.active_token
            .compare_exchange(0, token, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| token)
    }

    /// Returns `true` if `token` is currently the active owner of this slot.
    pub fn is_active(&self, token: u64) -> bool {
        token != 0 && self.active_token.load(Ordering::Acquire) == token
    }

    /// Atomically resets this slot back to `0` iff it currently holds `token`.
    pub fn release_if(&self, token: u64) -> bool {
        self.active_token
            .compare_exchange(token, 0, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
    }
}

impl Default for RootServiceOverrideSlot {
    fn default() -> Self {
        Self::new()
    }
}

/// Shared runtime dependencies supplied to built-in `@cordisjs/*` component adapters.
#[derive(Clone)]
pub struct BuiltinServiceContext {
    pub fs: Fs,
    pub loader: WasmPluginLoader,
    pub logger: Logger,
    pub base_dir: Option<PathBuf>,
    pub server_route_registry: ServerRouteRegistry,
    pub env_map: Option<Arc<BTreeMap<String, String>>>,
    pub allow_loopback_http: bool,
    #[cfg(feature = "http")]
    pub http_bridge: LateBindingHttpBridge,
    pub fs_root_override: Option<RootServiceOverrideSlot>,
    pub logger_root_override: Option<RootServiceOverrideSlot>,
}

impl BuiltinServiceContext {
    /// Creates an unclaimed [`RootServiceOverrideSlot`] for wiring root service overrides.
    pub fn new_root_override_slot() -> RootServiceOverrideSlot {
        RootServiceOverrideSlot::new()
    }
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
    register_fs_component(
        &map,
        services.fs.clone(),
        services.base_dir.clone(),
        services.fs_root_override.clone(),
    );
    register_logger_component(
        &map,
        services.logger.clone(),
        services.logger_root_override.clone(),
    );

    // Feature-gated services.
    #[cfg(feature = "server")]
    register_server_components(
        &map,
        services.base_dir.clone(),
        services.server_route_registry.clone(),
    );
    #[cfg(not(feature = "server"))]
    {
        let _ = services.server_route_registry;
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
    register_http_component(
        &map,
        services.base_dir.clone(),
        services.allow_loopback_http,
        services.http_bridge.clone(),
    );
    #[cfg(not(feature = "http"))]
    {
        let _ = services.allow_loopback_http;
        map.register(
            "@cordisjs/http",
            feature_disabled_component("@cordisjs/http", "http"),
        );
    }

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
    register_template_component(&map, services.base_dir.clone());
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

fn register_fs_component(
    map: &ComponentMap,
    fs: Fs,
    base_dir: Option<PathBuf>,
    root_override: Option<RootServiceOverrideSlot>,
) {
    let comp = Component::with_config::<ConfigValue, _>(move |ctx, decl| {
        let mut root: Option<String> = None;
        let mut base_url: Option<String> = None;
        let mut readonly = false;

        if let Some(raw) = unwrap_decl_config(&decl) {
            let raw = unwrap_raw_value(raw);
            if !matches!(raw, ConfigValue::Null) {
                let Some(entries) = raw.as_object() else {
                    return Err(CoreError::custom(
                        "@cordisjs/fs config must be a mapping object",
                    ));
                };
                for (k, v) in entries {
                    match k.as_str() {
                        "root" => {
                            root = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                                None
                            } else {
                                Some(parse_string_strict(v, k)?)
                            };
                        }
                        "base_url" | "baseUrl" => {
                            base_url = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                                None
                            } else {
                                Some(parse_string_strict(v, k)?)
                            };
                        }
                        "readonly" => {
                            readonly = if matches!(unwrap_raw_value(v), ConfigValue::Null) {
                                false
                            } else {
                                parse_bool_strict(v, k)?
                            };
                        }
                        unknown => {
                            return Err(CoreError::custom(format!(
                                "@cordisjs/fs: unknown configuration key `{unknown}`"
                            )));
                        }
                    }
                }
            }
        }

        let fallback_base: Option<Url> = fs.base_url().cloned().or_else(|| {
            base_dir
                .as_deref()
                .and_then(|d| Url::from_directory_path(d).ok())
        });

        let resolved_root =
            match root.as_deref() {
                Some(r) => Some(fs.resolve_from(r, fallback_base.as_ref()).map_err(|err| {
                    CoreError::custom(format!("@cordisjs/fs invalid root: {err}"))
                })?),
                None => None,
            };
        let resolved_base_url = match base_url.as_deref() {
            Some(b) => Some(fs.resolve_from(b, fallback_base.as_ref()).map_err(|err| {
                CoreError::custom(format!("@cordisjs/fs invalid base_url: {err}"))
            })?),
            None => None,
        };

        let perms = if readonly {
            FsPermissionSet::READ_WATCH
        } else {
            FsPermissionSet::ALL
        };
        let mut intercept = match &resolved_root {
            Some(root_url) => FsIntercept::allow(root_url.as_str(), perms),
            None if readonly => FsIntercept::allow("", perms),
            None => FsIntercept::unrestricted(),
        };
        if let Some(view_base) = resolved_base_url.or(resolved_root) {
            intercept = intercept.with_base_url(view_base);
        }

        let scoped_fs = fs
            .with_intercept(intercept)
            .map_err(|err| CoreError::custom(format!("@cordisjs/fs failed: {err}")))?;

        let is_root_realm = ctx.realm_of(Fs::NAME) == ctx.root().realm_of(Fs::NAME);
        if !is_root_realm || ctx.get_service::<Fs>().is_none() {
            ctx.provide(Arc::new(scoped_fs))?;
            return Ok(EffectOutput::None);
        }

        let Some(slot) = root_override.as_ref() else {
            return Err(CoreError::custom(
                "@cordisjs/fs cannot override existing root std:fs service without an override slot",
            ));
        };
        let Some(token) = slot.try_claim() else {
            return Err(CoreError::custom(
                "@cordisjs/fs duplicate top-level declaration: root std:fs override is already active",
            ));
        };

        let root_ctx = ctx.root();
        if let Err(err) = root_ctx.set_service(Arc::new(scoped_fs)) {
            slot.release_if(token);
            return Err(CoreError::custom(format!(
                "@cordisjs/fs failed to override root std:fs service: {err}"
            )));
        }

        let restore_slot = slot.clone();
        let default_fs = fs.clone();
        Ok(EffectOutput::sync(move || {
            if restore_slot.is_active(token) {
                let _ = root_ctx.set_service(Arc::new(default_fs));
                restore_slot.release_if(token);
            }
            Ok(())
        }))
    })
    .with_name("@cordisjs/fs");
    map.register("@cordisjs/fs", comp);
}

fn register_logger_component(
    map: &ComponentMap,
    logger: Logger,
    root_override: Option<RootServiceOverrideSlot>,
) {
    let comp = Component::with_config::<ConfigValue, _>(move |ctx, decl| {
        let mut child = logger.clone();
        if let Some(name) = unwrap_decl_config(&decl)
            .and_then(|raw| cfg_str(raw, &["name", "namespace"]))
            .filter(|name| !name.is_empty())
        {
            child.name = name.to_owned();
        }

        let is_root_realm = ctx.realm_of("std:logger") == ctx.root().realm_of("std:logger");
        if !is_root_realm || ctx.get_named::<Logger>("std:logger").is_none() {
            ctx.provide_named("std:logger", Arc::new(child))?;
            return Ok(EffectOutput::None);
        }

        let Some(slot) = root_override.as_ref() else {
            return Err(CoreError::custom(
                "@cordisjs/logger cannot override existing root std:logger service without an override slot",
            ));
        };
        let Some(token) = slot.try_claim() else {
            return Err(CoreError::custom(
                "@cordisjs/logger duplicate top-level declaration: root std:logger override is already active",
            ));
        };

        let root_ctx = ctx.root();
        if let Err(err) = root_ctx.set_named("std:logger", Arc::new(child)) {
            slot.release_if(token);
            return Err(CoreError::custom(format!(
                "@cordisjs/logger failed to override root std:logger service: {err}"
            )));
        }

        let restore_slot = slot.clone();
        let default_logger = logger.clone();
        Ok(EffectOutput::sync(move || {
            if restore_slot.is_active(token) {
                let _ = root_ctx.set_named("std:logger", Arc::new(default_logger));
                restore_slot.release_if(token);
            }
            Ok(())
        }))
    })
    .with_name("@cordisjs/logger");
    map.register("@cordisjs/logger", comp);
}

#[cfg(feature = "server")]
fn register_server_components(
    map: &ComponentMap,
    base_dir: Option<PathBuf>,
    server_route_registry: ServerRouteRegistry,
) {
    // @cordisjs/server
    let server_base_dir = base_dir;
    let server_comp = Component::from_executor(Arc::new(move |ctx, raw_config| {
        let base_dir = server_base_dir.clone();
        let route_registry = server_route_registry.clone();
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

            let attachment_id = route_registry
                .attach_http_bridge((*bridge).clone())
                .map_err(|err| {
                    CoreError::custom(format!(
                        "@cordisjs/server failed to attach WASM route registry: {err}"
                    ))
                })?;

            if ctx
                .get_named::<cordis_package_wasm::WasmRpcService>(SERVICE_SERVER)
                .is_none()
            {
                let rpc_svc = Arc::new(server_rpc_service(route_registry.clone()));
                if let Err(err) = ctx.provide_named(SERVICE_SERVER, rpc_svc) {
                    route_registry.detach_http_bridge_if(attachment_id);
                    return Err(err);
                }
            }

            Ok(EffectOutput::sync(move || {
                route_registry.detach_http_bridge_if(attachment_id);
                Ok(())
            }))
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

#[cfg(feature = "timer")]
fn register_timer_component(map: &ComponentMap) {
    let comp = Component::with_config::<ConfigValue, _>(|ctx, _decl| {
        let timer = Arc::new(TimerService::for_context(&ctx));
        ctx.provide(timer)?;
        Ok(EffectOutput::None)
    })
    .with_name("@cordisjs/timer");
    map.register("@cordisjs/timer", comp);
}

#[cfg(feature = "ssr")]
fn register_ssr_component(map: &ComponentMap) {
    let comp = Component::with_config::<ConfigValue, _>(|ctx, _decl| {
        ctx.provide_named("std:ssr", Arc::new(RenderHead::new()))?;
        let bridge = SsrBridge::new();
        #[cfg(feature = "template")]
        if let Some(template_service) = ctx.get_service::<TemplateService>() {
            bridge.set_template_service(template_service.into_inner());
        }
        ctx.provide_named(SSR_BRIDGE_SERVICE, Arc::new(bridge.clone()))?;
        ctx.provide_named(SERVICE_SSR, Arc::new(ssr_rpc_service(bridge)))?;
        Ok(EffectOutput::None)
    })
    .with_name("@cordisjs/ssr");
    map.register("@cordisjs/ssr", comp);
}

#[cfg(feature = "template")]
fn parse_template_u64_strict(value: &ConfigValue, field: &str) -> Result<u64, CoreError> {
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

#[cfg(feature = "template")]
fn parse_template_usize_strict(value: &ConfigValue, field: &str) -> Result<usize, CoreError> {
    let raw = parse_template_u64_strict(value, field)?;
    usize::try_from(raw)
        .map_err(|_| CoreError::custom(format!("{field}: integer value exceeds platform usize")))
}

#[cfg(feature = "template")]
fn decode_hex_bytes(hex: &str, field: &str) -> Result<Vec<u8>, CoreError> {
    let trimmed = hex.trim();
    let body = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if !body.len().is_multiple_of(2) {
        return Err(CoreError::custom(format!(
            "{field}: expected even-length hexadecimal string"
        )));
    }
    let mut out = Vec::with_capacity(body.len() / 2);
    let bytes = body.as_bytes();
    let mut idx = 0;
    while idx < bytes.len() {
        let hi = (bytes[idx] as char)
            .to_digit(16)
            .ok_or_else(|| CoreError::custom(format!("{field}: invalid hexadecimal character")))?;
        let lo = (bytes[idx + 1] as char)
            .to_digit(16)
            .ok_or_else(|| CoreError::custom(format!("{field}: invalid hexadecimal character")))?;
        out.push(((hi << 4) | lo) as u8);
        idx += 2;
    }
    Ok(out)
}

#[cfg(feature = "template")]
fn parse_template_public_key(
    value: &ConfigValue,
    field: &str,
) -> Result<Option<MlDsa65PublicKey>, CoreError> {
    match unwrap_raw_value(value) {
        ConfigValue::Null => Ok(None),
        ConfigValue::String(s) => {
            let bytes = decode_hex_bytes(s, field)?;
            let pk = MlDsa65PublicKey::try_from_slice(&bytes).map_err(|err| {
                CoreError::custom(format!("{field}: invalid ML-DSA-65 public key: {err}"))
            })?;
            Ok(Some(pk))
        }
        ConfigValue::Array(items) => {
            if items.len() != ML_DSA_65_PUBLIC_KEY_LEN {
                return Err(CoreError::custom(format!(
                    "{field}: expected {ML_DSA_65_PUBLIC_KEY_LEN} bytes, got {}",
                    items.len()
                )));
            }
            let mut bytes = Vec::with_capacity(items.len());
            for (idx, item) in items.iter().enumerate() {
                let raw = parse_template_u64_strict(item, &format!("{field}[{idx}]"))?;
                let byte = u8::try_from(raw).map_err(|_| {
                    CoreError::custom(format!("{field}[{idx}]: expected byte (0..=255)"))
                })?;
                bytes.push(byte);
            }
            let pk = MlDsa65PublicKey::try_from_slice(&bytes).map_err(|err| {
                CoreError::custom(format!("{field}: invalid ML-DSA-65 public key: {err}"))
            })?;
            Ok(Some(pk))
        }
        _ => Err(CoreError::custom(format!(
            "{field}: expected a hex-encoded ML-DSA-65 public key string, byte array, or null"
        ))),
    }
}

#[cfg(feature = "template")]
fn parse_template_limits(value: &ConfigValue, field: &str) -> Result<VmLimits, CoreError> {
    let mut limits = VmLimits::default();
    match unwrap_raw_value(value) {
        ConfigValue::Null => Ok(limits),
        ConfigValue::Object(entries) => {
            for (k, v) in entries {
                let sub = format!("{field}.{k}");
                match k.as_str() {
                    "max_fuel" | "maxFuel" => {
                        limits.max_fuel = parse_template_u64_strict(v, &sub)?;
                    }
                    "max_depth" | "maxDepth" => {
                        limits.max_depth = parse_template_usize_strict(v, &sub)?;
                    }
                    "max_loop_iterations" | "maxLoopIterations" => {
                        limits.max_loop_iterations = parse_template_usize_strict(v, &sub)?;
                    }
                    "max_allocations" | "maxAllocations" => {
                        limits.max_allocations = parse_template_usize_strict(v, &sub)?;
                    }
                    unknown => {
                        return Err(CoreError::custom(format!(
                            "{field}: unknown configuration key `{unknown}`"
                        )));
                    }
                }
            }
            Ok(limits)
        }
        _ => Err(CoreError::custom(format!(
            "{field}: expected a limits configuration object or null"
        ))),
    }
}

#[cfg(feature = "template")]
fn parse_template_timeout_opt(
    value: &ConfigValue,
    field: &str,
) -> Result<Option<Duration>, CoreError> {
    match unwrap_raw_value(value) {
        ConfigValue::Null => Ok(None),
        other => Ok(Some(Duration::from_millis(parse_template_u64_strict(
            other, field,
        )?))),
    }
}

#[cfg(feature = "template")]
fn parse_template_config_value(
    raw: &ConfigValue,
    base_dir: Option<&PathBuf>,
) -> Result<TemplateConfig, CoreError> {
    let mut cfg = TemplateConfig::default();
    let raw = unwrap_raw_value(raw);
    if matches!(raw, ConfigValue::Null) {
        return Ok(cfg);
    }
    let Some(entries) = raw.as_object() else {
        return Err(CoreError::custom(
            "@cordisjs/template config must be a mapping object",
        ));
    };

    for (k, v) in entries {
        match k.as_str() {
            "limits" => {
                cfg.limits = parse_template_limits(v, "limits")?;
            }
            "render_options" | "renderOptions" => match unwrap_raw_value(v) {
                ConfigValue::Null => {}
                ConfigValue::Object(opts) => {
                    for (ok, ov) in opts {
                        let sub = format!("{k}.{ok}");
                        match ok.as_str() {
                            "nonce" => {
                                cfg.render_options.nonce =
                                    if matches!(unwrap_raw_value(ov), ConfigValue::Null) {
                                        None
                                    } else {
                                        Some(parse_string_strict(ov, &sub)?)
                                    };
                            }
                            "error_mode" | "errorMode" => {
                                let mode = parse_string_strict(ov, &sub)?;
                                cfg.render_options.error_mode = match mode
                                    .trim()
                                    .to_ascii_lowercase()
                                    .as_str()
                                {
                                    "fallback" => ErrorMode::Fallback,
                                    "strict" => ErrorMode::Strict,
                                    other => {
                                        return Err(CoreError::custom(format!(
                                            "{sub}: expected `fallback` or `strict`, got `{other}`"
                                        )));
                                    }
                                };
                            }
                            "boundary_timeout_ms"
                            | "boundaryTimeoutMs"
                            | "boundary_timeout"
                            | "boundaryTimeout" => {
                                cfg.render_options.boundary_timeout =
                                    parse_template_timeout_opt(ov, &sub)?;
                            }
                            "render_timeout_ms" | "renderTimeoutMs" | "render_timeout"
                            | "renderTimeout" => {
                                cfg.render_options.render_timeout =
                                    parse_template_timeout_opt(ov, &sub)?;
                            }
                            unknown => {
                                return Err(CoreError::custom(format!(
                                    "{k}: unknown configuration key `{unknown}`"
                                )));
                            }
                        }
                    }
                }
                _ => {
                    return Err(CoreError::custom(format!(
                        "{k}: expected a render_options configuration object or null"
                    )));
                }
            },
            "public_key" | "publicKey" => {
                cfg.public_key = parse_template_public_key(v, k)?;
            }
            "public_key_path" | "publicKeyPath" => match unwrap_raw_value(v) {
                ConfigValue::Null => {
                    cfg.public_key = None;
                }
                other => {
                    let path_str = parse_string_strict(other, k)?;
                    let mut path = PathBuf::from(&path_str);
                    if path.is_relative()
                        && let Some(base) = base_dir
                    {
                        path = base.join(path);
                    }
                    let pk = crate::integrity_cli::load_public_key(&path).map_err(|err| {
                        CoreError::custom(format!("{k}: failed to load public key: {err}"))
                    })?;
                    cfg.public_key = Some(pk);
                }
            },
            unknown => {
                return Err(CoreError::custom(format!(
                    "@cordisjs/template: unknown configuration key `{unknown}`"
                )));
            }
        }
    }

    Ok(cfg)
}

#[cfg(feature = "template")]
fn register_template_component(map: &ComponentMap, base_dir: Option<PathBuf>) {
    let comp = Component::with_config::<ConfigValue, _>(move |ctx, decl| {
        let cfg = match unwrap_decl_config(&decl) {
            Some(raw) => parse_template_config_value(raw, base_dir.as_ref())?,
            None => TemplateConfig::default(),
        };
        let service = Arc::new(TemplateService::with_config(cfg));
        let disposable = ctx.provide(Arc::clone(&service))?;
        if let Some(bridge) = ctx.get_named::<SsrBridge>(SSR_BRIDGE_SERVICE) {
            bridge.set_template_service(Arc::clone(&service));
        }
        let ctx_for_dispose = ctx.clone();
        let clear_disposable = ctx.effect(
            move || {
                let ctx_for_dispose = ctx_for_dispose.clone();
                Ok(EffectOutput::sync(move || {
                    if let Some(bridge) = ctx_for_dispose.get_named::<SsrBridge>(SSR_BRIDGE_SERVICE)
                    {
                        bridge.clear_template_renderer();
                    }
                    Ok(())
                }))
            },
            Some("@cordisjs/template:ssr-bridge"),
        )?;
        Ok(EffectOutput::children(vec![disposable, clear_disposable]))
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
