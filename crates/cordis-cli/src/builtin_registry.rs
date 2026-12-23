//! Native built-in `@cordisjs/*` service registry, unified `serde::Deserialize` config
//! decoding over `cordis_spec::ConfigValue` (`snake_case` + `camelCase`), and WASM RPC bridges.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::future::Future;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use cordis_core::{Component, Context, CoreError, Disposable, EffectOutput, FiberState};
use cordis_env::{EnvConfig, FsFileReader, load_env_with_config};
use cordis_fs::Fs;
use cordis_include::ComponentMap;
use cordis_logger::{LogValue, Logger};
use cordis_package_wasm as wasm;
use cordis_spec::ConfigValue;
use serde::Deserialize;

#[cfg(feature = "http")]
use cordis_http::{Http, HttpConfig};

pub use crate::config::normalize_config_keys;

pub const WASM_HTTP_BRIDGE_SERVICE: &str = "std:wasm-http-bridge";
pub const SSR_BRIDGE_SERVICE: &str = "std:ssr-bridge";
pub type LiveEnvMap = Arc<RwLock<Arc<BTreeMap<String, String>>>>;

struct EnvReloadEntry {
    ctx: Context,
    config: EnvConfig,
    reader_dir: PathBuf,
    process_env: BTreeMap<String, String>,
    disposable: Option<Disposable>,
}

/// Tracks active `@cordisjs/env` fibers so watch-mode `.env` hot reloads can refresh `std:env`.
#[derive(Clone, Default)]
pub struct EnvReloadRegistry {
    entries: Arc<Mutex<HashMap<u64, EnvReloadEntry>>>,
    next_id: Arc<AtomicU64>,
}

impl EnvReloadRegistry {
    pub fn new() -> Self {
        Self {
            entries: Arc::new(Mutex::new(HashMap::new())),
            next_id: Arc::new(AtomicU64::new(1)),
        }
    }

    pub fn register(
        &self,
        ctx: Context,
        config: EnvConfig,
        reader_dir: PathBuf,
        process_env: BTreeMap<String, String>,
        disposable: Disposable,
    ) -> u64 {
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut entries = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        entries.insert(
            id,
            EnvReloadEntry {
                ctx,
                config,
                reader_dir,
                process_env,
                disposable: Some(disposable),
            },
        );
        id
    }

    pub fn unregister(&self, id: u64) {
        let mut entries = self.entries.lock().unwrap_or_else(|p| p.into_inner());
        entries.remove(&id);
    }

    /// Reloads all active `@cordisjs/env` fibers, replacing each fiber's `std:env` registration.
    /// Fibers that have already been disposed are pruned cleanly, and fibers whose reload fails
    /// keep their prior `std:env` registration.
    pub async fn reload_all(&self) {
        struct ReloadSnapshot {
            id: u64,
            ctx: Context,
            config: EnvConfig,
            reader_dir: PathBuf,
            process_env: BTreeMap<String, String>,
        }
        let snapshot: Vec<ReloadSnapshot> = {
            let mut entries = self.entries.lock().unwrap_or_else(|p| p.into_inner());
            entries.retain(|_, e| {
                !matches!(
                    e.ctx.fiber().state(),
                    FiberState::Disposed | FiberState::Unloading | FiberState::Failed
                )
            });
            entries
                .iter()
                .map(|(&id, e)| ReloadSnapshot {
                    id,
                    ctx: e.ctx.clone(),
                    config: e.config.clone(),
                    reader_dir: e.reader_dir.clone(),
                    process_env: e.process_env.clone(),
                })
                .collect()
        };

        for item in snapshot {
            let ReloadSnapshot {
                id,
                ctx,
                config,
                reader_dir,
                process_env,
            } = item;
            if matches!(
                ctx.fiber().state(),
                FiberState::Disposed | FiberState::Unloading | FiberState::Failed
            ) {
                self.unregister(id);
                continue;
            }
            let reader = FsFileReader::new(reader_dir);
            let Ok(loaded) = load_env_with_config(&reader, &process_env, &config) else {
                continue;
            };
            let prior = {
                let mut entries = self.entries.lock().unwrap_or_else(|p| p.into_inner());
                let Some(entry) = entries.get_mut(&id) else {
                    continue;
                };
                entry.disposable.take()
            };
            if let Some(old) = prior {
                let _ = old.dispose().await;
            }
            if let Ok(new_disp) = ctx.provide_named("std:env", Arc::new(loaded)) {
                let orphaned = {
                    let mut entries = self.entries.lock().unwrap_or_else(|p| p.into_inner());
                    if let Some(entry) = entries.get_mut(&id) {
                        entry.disposable = Some(new_disp);
                        None
                    } else {
                        Some(new_disp)
                    }
                };
                if let Some(d) = orphaned {
                    let _ = d.dispose().await;
                }
            }
        }
    }
}

fn ce(ctx: &str, e: impl std::fmt::Display) -> CoreError {
    CoreError::custom(format!("{ctx}: {e}"))
}
fn pn<T: Send + Sync + 'static>(ctx: &Context, k: &str, v: T) -> Result<(), CoreError> {
    ctx.provide_named(k, Arc::new(v)).map(|_| ())
}
fn decode_cv<T: Default + serde::de::DeserializeOwned>(mut v: &ConfigValue) -> Result<T, String> {
    while let ConfigValue::RawValue(i) = v {
        v = i;
    }
    if matches!(v, ConfigValue::Null) {
        Ok(T::default())
    } else {
        crate::config::extract_config::<T>(v).map_err(|e| e.to_string())
    }
}

#[cfg(feature = "server")]
pub fn parse_server_config_value(
    v: &ConfigValue,
    _: Option<&Path>,
) -> Result<cordis_server::ServerConfig, String> {
    decode_cv(v)
}
#[cfg(feature = "http")]
pub fn parse_http_config_value(v: &ConfigValue) -> Result<HttpConfig, String> {
    decode_cv(v)
}
pub fn parse_env_config_value(v: &ConfigValue) -> Result<EnvConfig, String> {
    decode_cv(v)
}
#[cfg(feature = "template")]
pub fn parse_template_config_value(
    v: &ConfigValue,
) -> Result<cordis_template::TemplateConfig, String> {
    #[derive(Default, Deserialize)]
    #[serde(default)]
    struct Dto {
        max_fuel: Option<u64>,
        max_depth: Option<usize>,
        max_loop_iterations: Option<usize>,
        max_allocations: Option<usize>,
    }
    let d: Dto = decode_cv(v)?;
    let mut cfg = cordis_template::TemplateConfig::default();
    let l = &mut cfg.limits;
    l.max_fuel = d.max_fuel.unwrap_or(l.max_fuel);
    l.max_depth = d.max_depth.unwrap_or(l.max_depth);
    l.max_loop_iterations = d.max_loop_iterations.unwrap_or(l.max_loop_iterations);
    l.max_allocations = d.max_allocations.unwrap_or(l.max_allocations);
    Ok(cfg)
}

pub fn validate_builtin_service_config(name: &str, cfg: &ConfigValue) -> Result<(), String> {
    match name {
        "@cordisjs/env" => parse_env_config_value(cfg).map(|_| ()),
        #[cfg(feature = "server")]
        "@cordisjs/server" => parse_server_config_value(cfg, None).map(|_| ()),
        #[cfg(feature = "http")]
        "@cordisjs/http" => parse_http_config_value(cfg).map(|_| ()),
        #[cfg(feature = "template")]
        "@cordisjs/template" => parse_template_config_value(cfg).map(|_| ()),
        _ => Ok(()),
    }
}

#[cfg(feature = "http")]
type BridgeSlot = (
    Option<(u64, Arc<wasm::WasmRpcService>)>,
    Option<Arc<wasm::WasmRpcService>>,
);

#[cfg(feature = "http")]
#[derive(Clone, Default)]
pub struct LateBindingHttpBridge {
    inner: Arc<RwLock<BridgeSlot>>,
    next_id: Arc<AtomicU64>,
}

#[cfg(feature = "http")]
impl LateBindingHttpBridge {
    pub fn new() -> Self {
        Self {
            inner: Arc::default(),
            next_id: Arc::new(AtomicU64::new(1)),
        }
    }
    fn w(&self) -> std::sync::RwLockWriteGuard<'_, BridgeSlot> {
        self.inner.write().unwrap_or_else(|p| p.into_inner())
    }
    pub fn set_fallback(&self, s: Arc<wasm::WasmRpcService>) {
        self.w().1 = Some(s);
    }
    pub fn set_active(&self, s: Arc<wasm::WasmRpcService>) -> u64 {
        let g = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.w().0 = Some((g, s));
        g
    }
    pub fn clear_active_if(&self, id: u64) -> bool {
        let mut g = self.w();
        let hit = g.0.as_ref().is_some_and(|(x, _)| *x == id);
        if hit {
            g.0 = None;
        }
        hit
    }
    pub fn clear_all(&self) {
        *self.w() = (None, None);
    }
    pub fn as_rpc_service(&self) -> wasm::WasmRpcService {
        let inner = Arc::clone(&self.inner);
        wasm::WasmRpcService::new_with_context(
            wasm::SERVICE_HTTP,
            move |caller, method, payload| {
                let target = {
                    let g = inner.read().unwrap_or_else(|p| p.into_inner());
                    g.0.as_ref()
                        .map(|(_, s)| Arc::clone(s))
                        .or_else(|| g.1.clone())
                };
                let (caller, method) = (caller.clone(), method.to_owned());
                Box::pin(async move {
                    match target {
                        Some(s) => s.call_with_context(&caller, &method, payload).await,
                        None => Err("http service is not currently active".into()),
                    }
                })
            },
        )
    }
}

pub struct RegisteredWasmBridges {
    pub live_env: LiveEnvMap,
    pub kv: wasm::KvStore,
    pub variables: wasm::VariablesStore,
    pub route_registry: wasm::ServerRouteRegistry,
    #[cfg(feature = "http")]
    pub http_bridge: LateBindingHttpBridge,
}
impl RegisteredWasmBridges {
    pub fn dispose(&self) {
        #[cfg(feature = "server")]
        self.route_registry.detach_http_bridge();
        #[cfg(feature = "http")]
        self.http_bridge.clear_all();
    }
}

pub fn register_wasm_rpc_bridges(
    ctx: &Context,
    logger: &Logger,
    env_allow: &[String],
    initial_env: Option<Arc<BTreeMap<String, String>>>,
    allow_loopback_http: bool,
) -> Result<RegisteredWasmBridges, CoreError> {
    let allow: HashSet<String> = env_allow
        .iter()
        .map(|k| k.trim())
        .filter(|k| !k.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    let live_env: LiveEnvMap = Arc::new(RwLock::new(
        initial_env.unwrap_or_else(|| Arc::new(std::env::vars().collect())),
    ));
    let (kv, ev, route_registry) = (
        wasm::KvStore::new(),
        Arc::clone(&live_env),
        wasm::ServerRouteRegistry::new(),
    );
    let variables = wasm::VariablesStore::new()
        .with_provider(move |_, k| ev.read().unwrap_or_else(|p| p.into_inner()).get(k).cloned());

    let lt = logger.clone();
    pn(
        ctx,
        wasm::SERVICE_LOGGER,
        wasm::logger_rpc_service_with_sink(move |e| {
            let mut ch = if e.fields.is_empty() {
                lt.clone()
            } else {
                lt.child(e.fields.into_iter().map(|(k, v)| (k, LogValue::String(v))))
            };
            if !e.target.trim().is_empty() {
                ch.name = e.target.trim().to_owned();
            }
            let args = vec![e.message.into()];
            match e.level {
                wasm::LogRpcLevel::Error => ch.error(args),
                wasm::LogRpcLevel::Warn => ch.warn(args),
                wasm::LogRpcLevel::Info => ch.info(args),
                wasm::LogRpcLevel::Debug => ch.debug(args),
            }
        }),
    )?;
    let er = Arc::clone(&live_env);
    let env_svc = if allow.is_empty() {
        wasm::env_rpc_service_process(allow)
    } else {
        wasm::env_rpc_service(allow, move |k| {
            er.read().unwrap_or_else(|p| p.into_inner()).get(k).cloned()
        })
    };
    pn(ctx, wasm::SERVICE_ENV, env_svc)?;
    pn(ctx, wasm::SERVICE_KV, wasm::kv_rpc_service(kv.clone()))?;
    pn(
        ctx,
        wasm::SERVICE_VARIABLES,
        wasm::variables_rpc_service(variables.clone()),
    )?;
    #[cfg(feature = "server")]
    pn(
        ctx,
        wasm::SERVICE_SERVER,
        wasm::server_rpc_service(route_registry.clone()),
    )?;
    #[cfg(feature = "timer")]
    pn(
        ctx,
        wasm::SERVICE_TIMER,
        wasm::timer_rpc_service(ctx.clone()),
    )?;
    #[cfg(feature = "http")]
    let http_bridge = {
        let bridge = LateBindingHttpBridge::new();
        if let Ok(fb) = Http::register(ctx, HttpConfig::default()) {
            let pol = wasm::WasmHttpPolicy::default().with_allow_loopback(allow_loopback_http);
            bridge.set_fallback(Arc::new(wasm::http_client_rpc_service_with_policy(
                Arc::new(fb),
                pol,
            )));
        }
        pn(ctx, wasm::SERVICE_HTTP, bridge.as_rpc_service())?;
        bridge
    };
    #[cfg(not(feature = "http"))]
    let _ = allow_loopback_http;

    Ok(RegisteredWasmBridges {
        live_env,
        kv,
        variables,
        route_registry,
        #[cfg(feature = "http")]
        http_bridge,
    })
}

fn reg_sync<F>(map: &ComponentMap, name: &'static str, f: F)
where
    F: Fn(Context, Arc<ConfigValue>) -> Result<EffectOutput, CoreError> + Send + Sync + 'static,
{
    map.register(
        name,
        Component::with_config::<ConfigValue, _>(f).with_name(name),
    );
}

#[cfg(feature = "server")]
fn reg_async<F, Fut>(map: &ComponentMap, name: &'static str, f: F)
where
    F: Fn(Context, Arc<ConfigValue>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<EffectOutput, CoreError>> + Send + 'static,
{
    let f = Arc::new(f);
    map.register(
        name,
        Component::from_executor(Arc::new(move |ctx, raw| {
            let f = Arc::clone(&f);
            Box::pin(async move {
                let d = raw
                    .downcast::<ConfigValue>()
                    .map_err(|_| CoreError::custom(format!("{name} config mismatch")))?;
                f(ctx, d).await
            })
        }))
        .with_name(name),
    );
}

#[allow(clippy::too_many_arguments)]
pub fn register_builtin_components(
    map: &ComponentMap,
    fs: Fs,
    logger: Logger,
    base_dir: Option<PathBuf>,
    env_map: Option<Arc<BTreeMap<String, String>>>,
    route_registry: wasm::ServerRouteRegistry,
    allow_loopback_http: bool,
    #[cfg(feature = "http")] http_bridge: Option<LateBindingHttpBridge>,
) {
    register_builtin_components_with_wasm_loader(
        map,
        fs,
        logger,
        base_dir,
        env_map,
        route_registry,
        allow_loopback_http,
        None,
        None,
        #[cfg(feature = "http")]
        http_bridge,
    );
}

#[allow(clippy::too_many_arguments)]
pub fn register_builtin_components_with_wasm_loader(
    map: &ComponentMap,
    fs: Fs,
    logger: Logger,
    base_dir: Option<PathBuf>,
    env_map: Option<Arc<BTreeMap<String, String>>>,
    route_registry: wasm::ServerRouteRegistry,
    allow_loopback_http: bool,
    wasm_loader: Option<wasm::WasmPluginLoader>,
    env_reload: Option<EnvReloadRegistry>,
    #[cfg(feature = "http")] http_bridge: Option<LateBindingHttpBridge>,
) {
    // `@cordisjs/env`: anchored strictly to `base_dir` (default `"."`) without double-prefixing.
    let (bd, em) = (base_dir.clone(), env_map.clone());
    reg_sync(map, "@cordisjs/env", move |ctx, decl| {
        let cfg = parse_env_config_value(&decl).map_err(|e| ce("@cordisjs/env config", e))?;
        let reader_dir = bd.clone().unwrap_or_else(|| PathBuf::from("."));
        let reader = FsFileReader::new(reader_dir.clone());
        let penv = em
            .as_ref()
            .map_or_else(|| std::env::vars().collect(), |m| (**m).clone());
        let loaded =
            load_env_with_config(&reader, &penv, &cfg).map_err(|e| ce("@cordisjs/env", e))?;
        let disp = ctx.provide_named("std:env", Arc::new(loaded))?;
        if let Some(ref reg) = env_reload {
            let id = reg.register(ctx.clone(), cfg, reader_dir, penv, disp);
            let reg_c = reg.clone();
            return Ok(EffectOutput::sync(move || {
                reg_c.unregister(id);
                Ok(())
            }));
        }
        Ok(EffectOutput::None)
    });
    reg_sync(map, "@cordisjs/fs", move |ctx, _| {
        ctx.provide(Arc::new(fs.clone()))?;
        Ok(EffectOutput::None)
    });
    reg_sync(map, "@cordisjs/logger", move |ctx, _| {
        pn(&ctx, "std:logger", logger.clone())?;
        Ok(EffectOutput::None)
    });

    #[cfg(feature = "server")]
    {
        let (bd, rr) = (base_dir.clone(), route_registry);
        reg_async(map, "@cordisjs/server", move |ctx, decl| {
            let (bd, rr) = (bd.clone(), rr.clone());
            async move {
                let cfg = parse_server_config_value(&decl, bd.as_deref())
                    .map_err(|e| ce("@cordisjs/server config", e))?;
                let srv = cordis_server::Server::start(&ctx, cfg)
                    .await
                    .map_err(|e| ce("@cordisjs/server", e))?;
                let br = Arc::new(wasm::WasmHttpBridge::new(srv));
                ctx.provide_named(WASM_HTTP_BRIDGE_SERVICE, Arc::clone(&br))?;
                let id = rr
                    .attach_http_bridge((*br).clone())
                    .map_err(|e| ce("@cordisjs/server attach", e))?;
                Ok(EffectOutput::sync(move || {
                    rr.detach_http_bridge_if(id);
                    Ok(())
                }))
            }
        });
    }
    #[cfg(not(feature = "server"))]
    let _ = route_registry;

    #[cfg(feature = "http")]
    reg_sync(map, "@cordisjs/http", move |ctx, decl| {
        let cfg = parse_http_config_value(&decl).map_err(|e| ce("@cordisjs/http config", e))?;
        let http = Http::register(&ctx, cfg)?;
        if let Some(ref bridge) = http_bridge {
            let pol = wasm::WasmHttpPolicy::default().with_allow_loopback(allow_loopback_http);
            let rpc = Arc::new(wasm::http_client_rpc_service_with_policy(
                Arc::new(http),
                pol,
            ));
            let (gid, b) = (bridge.set_active(rpc), bridge.clone());
            return Ok(EffectOutput::sync(move || {
                b.clear_active_if(gid);
                Ok(())
            }));
        }
        Ok(EffectOutput::None)
    });
    #[cfg(not(feature = "http"))]
    let _ = allow_loopback_http;

    #[cfg(feature = "timer")]
    reg_sync(map, "@cordisjs/timer", |ctx, _| {
        ctx.provide(Arc::new(cordis_timer::TimerService::for_context(&ctx)))?;
        Ok(EffectOutput::None)
    });

    #[cfg(feature = "ssr")]
    reg_sync(map, "@cordisjs/ssr", |ctx, _| {
        pn(&ctx, "std:ssr", cordis_ssr::RenderHead::new())?;
        let br = wasm::SsrBridge::new();
        pn(&ctx, SSR_BRIDGE_SERVICE, br.clone())?;
        pn(&ctx, wasm::SERVICE_SSR, wasm::ssr_rpc_service(br))?;
        Ok(EffectOutput::None)
    });

    #[cfg(feature = "template")]
    reg_sync(map, "@cordisjs/template", |ctx, decl| {
        let cfg =
            parse_template_config_value(&decl).map_err(|e| ce("@cordisjs/template config", e))?;
        ctx.provide(Arc::new(cordis_template::TemplateService::with_config(cfg)))?;
        Ok(EffectOutput::None)
    });

    #[cfg(feature = "hmr")]
    {
        let hmr_loader = wasm_loader;
        reg_sync(map, "@cordisjs/hmr", move |ctx, _| {
            let loader = match &hmr_loader {
                Some(l) => l.clone(),
                None => wasm::WasmPluginLoader::new(wasm::WasmResourceLimits::default())
                    .map_err(|e| ce("@cordisjs/hmr", e))?,
            };
            let hmr =
                crate::hmr::WasmHmr::new(ctx.clone(), loader, crate::hmr::HmrConfig::default());
            let h = hmr.clone();
            pn(&ctx, "std:hmr", hmr)?;
            Ok(EffectOutput::sync(move || {
                h.dispose();
                Ok(())
            }))
        });
    }
    #[cfg(not(feature = "hmr"))]
    let _ = wasm_loader;
}
