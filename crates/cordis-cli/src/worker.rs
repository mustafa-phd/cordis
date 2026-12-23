//! Native Cordis worker runtime, unified debounced watch coordinator,
//! and supervised IPC worker loop.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::fmt;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use crate::include::{
    ComponentMap, Include, IncludeConfig, PatchOptions, apply_patches, overlay_layers_to_patches,
    parse_overlay_yaml, parse_yaml, resolve_overlay_paths,
};
use cordis_core::Context;
use cordis_core::integrity::IntegrityLedger;
use cordis_fs::{Fs, LocalFs, MountGuard, WatchFilter, WatchOptions, Watcher};
use cordis_logger::{
    ConsoleExporter, ExporterConfig, FileExporter, FileExporterConfig, Logger, LoggerService,
    RotationPolicy,
};
use cordis_package_wasm::{WasmPluginLoader, WasmResourceLimits, WasmTrustPolicy};
use cordis_spec::ConfigValue;
use tokio::net::UnixStream;
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use url::Url;

use crate::builtin_registry::{
    EnvReloadRegistry, RegisteredWasmBridges, register_builtin_components_with_wasm_loader,
    register_wasm_rpc_bridges,
};
use crate::config::{
    EnvLoadOptions, SignalKind, WorkerConfig, json_to_config_value, load_wasm_manifest_file,
    parse_cli_config_value,
};
use crate::env_loader::{load_cli_env_for_config_with_process_env, resolve_cli_env_files};
use crate::integrity::{load_trust_store_from_paths, write_file_atomic};
use crate::ipc::{
    DEFAULT_MAX_FRAME_SIZE, ExitPayload, IpcError, IpcMessage, StartPayload,
    async_io::{read_frame, write_frame},
};

pub use crate::debouncer::{DEFAULT_WATCH_MAX_PENDING, WatchBatch, WatchDebouncer};

pub fn now_epoch_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64)
}

pub fn build_logger(config: &WorkerConfig) -> Result<Arc<LoggerService>, StartupError> {
    let svc = LoggerService::new();
    if let Some(ref lvl) = config.log_level {
        svc.refresh_env_log_filter_from(|k| (k == "CORDIS_LOG_LEVEL").then(|| lvl.clone()));
    }
    let exp_cfg = config.log_format.map_or_else(ExporterConfig::default, |f| {
        ExporterConfig::default().with_format(f)
    });
    if config.log_format.is_some() {
        if let Some(id) = svc.console_exporter_id() {
            svc.remove_exporter(id);
        }
        svc.register_exporter(Arc::new(ConsoleExporter::with_config(exp_cfg.clone())));
    }
    let rotation = match config.log_rotate.as_deref() {
        Some(spec) => RotationPolicy::parse(spec).map_err(StartupError::boot)?,
        None => RotationPolicy::None,
    };
    if let Some(ref path) = config.log_file {
        let mut fcfg = FileExporterConfig::new(path)
            .with_rotation(rotation)
            .with_exporter_config(exp_cfg);
        if let Some(max_files) = config.log_max_files {
            fcfg = fcfg.with_max_files(max_files);
        }
        let exp = FileExporter::new(fcfg)
            .map_err(|e| StartupError::boot(format!("failed to open log file `{path}`: {e}")))?;
        svc.register_exporter(Arc::new(exp));
    }
    Ok(Arc::new(svc))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartupErrorKind {
    MissingConfig { path: String },
    BootFailed { message: String },
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartupError {
    pub kind: StartupErrorKind,
}
impl StartupError {
    fn boot(e: impl fmt::Display) -> Self {
        Self {
            kind: StartupErrorKind::BootFailed {
                message: e.to_string(),
            },
        }
    }
}
impl fmt::Display for StartupError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.kind {
            StartupErrorKind::MissingConfig { path } => write!(f, "config file not found: {path}"),
            StartupErrorKind::BootFailed { message } => f.write_str(message),
        }
    }
}
impl std::error::Error for StartupError {}

pub fn format_startup_error(prefix: &str, err: &dyn fmt::Display, path: Option<&str>) -> String {
    path.map_or_else(
        || format!("{prefix}: {err}"),
        |p| format!("{prefix} ({p}): {err}"),
    )
}

/// Resolves all `.env` file paths that dev/watch mode should monitor, using `resolve_cli_env_files`
/// so absolute `--env-file` paths are never dropped.
pub fn resolve_watched_env_paths(
    config_file_path: &Path,
    env_options: &EnvLoadOptions,
    process_env: &BTreeMap<String, String>,
) -> Vec<PathBuf> {
    if env_options.no_env {
        return Vec::new();
    }
    let Ok(candidates) = resolve_cli_env_files(env_options, process_env) else {
        return Vec::new();
    };
    let dir = config_file_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    candidates
        .into_iter()
        .map(|c| {
            let p = Path::new(&c);
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                dir.join(p)
            }
        })
        .collect()
}

const DECL_RESERVED_FIELDS: &[&str] = &[
    "id", "name", "config", "disabled", "inject", "isolate", "when", "manifest",
];

fn has_exact_decl(items: &[ConfigValue], target: &str) -> bool {
    items.iter().any(|item| {
        item.spec_id() == Some(target)
            || item
                .group_members()
                .is_some_and(|m| has_exact_decl(m, target))
    })
}

fn find_decl_by_id_mut<'a>(
    items: &'a mut [ConfigValue],
    target: &str,
) -> Option<&'a mut ConfigValue> {
    let exact = has_exact_decl(items, target);
    find_decl_by_id_mut_mode(items, target, exact)
}

fn find_decl_by_id_mut_mode<'a>(
    items: &'a mut [ConfigValue],
    target: &str,
    exact: bool,
) -> Option<&'a mut ConfigValue> {
    for item in items {
        let matched = item.spec_id().is_some_and(|id| {
            if exact {
                id == target
            } else {
                id.eq_ignore_ascii_case(target)
            }
        });
        if matched {
            return Some(item);
        }
        if let Some(found) = item
            .group_members_mut()
            .and_then(|m| find_decl_by_id_mut_mode(m, target, exact))
        {
            return Some(found);
        }
    }
    None
}

fn set_nested_config_field(root: &mut ConfigValue, segments: &[&str], value: ConfigValue) -> bool {
    if segments.is_empty() {
        return false;
    }
    let mut cur = root;
    for (idx, seg) in segments.iter().enumerate() {
        let Some(obj) = cur.as_object_mut() else {
            return false;
        };
        let key = if obj.contains_key(seg) {
            (*seg).to_owned()
        } else {
            obj.iter()
                .find(|(k, _)| k.eq_ignore_ascii_case(seg))
                .map_or_else(|| (*seg).to_owned(), |(k, _)| k.clone())
        };
        if idx + 1 == segments.len() {
            obj.insert(key, value);
            return true;
        }
        if !obj.contains_key(&key) {
            obj.insert(
                key.clone(),
                ConfigValue::Object(cordis_spec::ConfigObject::new()),
            );
        }
        let Some(next) = obj.get_mut(&key) else {
            return false;
        };
        cur = next;
    }
    false
}

fn build_cli_config_override_patches(config: &WorkerConfig, cfg_path: &Path) -> Vec<PatchOptions> {
    if config.config_overrides.is_empty() {
        return Vec::new();
    }
    let cs = cfg_path.to_string_lossy().into_owned();
    let Ok(raw) = std::fs::read_to_string(cfg_path) else {
        return Vec::new();
    };
    let doc = parse_yaml(&raw);
    let ConfigValue::Array(mut items) = doc.value else {
        return Vec::new();
    };
    if let Ok(ov_paths) = resolve_overlay_paths(&cs, config.mode.as_deref()) {
        for ov_path in ov_paths.into_iter().flatten() {
            if let Ok(ov_raw) = std::fs::read_to_string(&ov_path)
                && let Ok(layer) = parse_overlay_yaml(&ov_path, &ov_raw)
            {
                let ov_patches = overlay_layers_to_patches(&items, &[layer.as_slice()]);
                items = apply_patches(&items, &ov_patches).data;
            }
        }
    }

    let mut dirty: Vec<(String, String)> = Vec::new();
    for (raw_key, raw_val) in &config.config_overrides {
        let segs: Vec<&str> = raw_key
            .split('.')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect();
        if segs.len() < 2 {
            continue;
        }
        let decl = if let Ok(idx) = segs[0].parse::<usize>() {
            items.get_mut(idx)
        } else {
            find_decl_by_id_mut(&mut items, segs[0])
        };
        let Some(decl) = decl else {
            continue;
        };
        let Some(decl_id) = decl.spec_id().map(str::to_owned) else {
            continue;
        };
        let first = segs[1];
        if first.eq_ignore_ascii_case("id") {
            continue;
        }
        let is_reserved_or_existing = DECL_RESERVED_FIELDS
            .iter()
            .any(|f| f.eq_ignore_ascii_case(first))
            || decl
                .as_object_ref()
                .is_some_and(|o| o.iter().any(|(k, _)| k.eq_ignore_ascii_case(first)));
        let parsed_val = parse_cli_config_value(raw_val);
        let top_field = if !is_reserved_or_existing {
            let mut path = Vec::with_capacity(segs.len());
            path.push("config");
            path.extend_from_slice(&segs[1..]);
            if set_nested_config_field(decl, &path, parsed_val) {
                Some("config".to_owned())
            } else {
                None
            }
        } else if set_nested_config_field(decl, &segs[1..], parsed_val) {
            Some(
                decl.as_object_ref()
                    .and_then(|o| {
                        o.iter()
                            .find(|(k, _)| k.eq_ignore_ascii_case(first))
                            .map(|(k, _)| k.clone())
                    })
                    .unwrap_or_else(|| first.to_owned()),
            )
        } else {
            None
        };
        if let Some(tf) = top_field
            && !dirty.iter().any(|(id, f)| id == &decl_id && f == &tf)
        {
            dirty.push((decl_id, tf));
        }
    }

    let mut patches: Vec<PatchOptions> = Vec::new();
    for (decl_id, field) in dirty {
        let Some(decl) = find_decl_by_id_mut(&mut items, &decl_id) else {
            continue;
        };
        let Some(val) = decl.get(&field).cloned() else {
            continue;
        };
        if let Some(existing) = patches
            .iter_mut()
            .find(|p| p.id.as_deref() == Some(decl_id.as_str()))
        {
            existing.set_override(field, val);
        } else {
            let mut patch = PatchOptions {
                id: Some(decl_id),
                ..Default::default()
            };
            patch.set_override(field, val);
            patches.push(patch);
        }
    }
    patches
}

fn build_cli_wasm_patches(
    config: &WorkerConfig,
    base_dir: &Path,
    cfg_dir: &Path,
) -> Result<Vec<PatchOptions>, StartupError> {
    let mut manifests = Vec::with_capacity(config.wasm_manifests.len());
    for raw in &config.wasm_manifests {
        let p = Path::new(raw);
        let resolved = if p.is_absolute() {
            p.to_path_buf()
        } else {
            base_dir.join(p)
        };
        manifests.push(load_wasm_manifest_file(&resolved).map_err(StartupError::boot)?);
    }
    if config.wasm_plugins.is_empty() {
        return Ok(Vec::new());
    }
    let canon_cfg_dir = std::fs::canonicalize(cfg_dir).ok();
    let mut patches = Vec::with_capacity(config.wasm_plugins.len());
    for (idx, raw) in config.wasm_plugins.iter().enumerate() {
        let specifier = {
            let p = Path::new(raw);
            if p.is_absolute() {
                if let (Some(cb), Ok(cp)) = (canon_cfg_dir.as_deref(), std::fs::canonicalize(p))
                    && let Ok(rel) = cp.strip_prefix(cb)
                {
                    rel.to_string_lossy().replace('\\', "/")
                } else {
                    raw.clone()
                }
            } else {
                raw.clone()
            }
        };
        let stem = Path::new(raw).file_stem().and_then(|s| s.to_str());
        let matched = manifests
            .get(idx)
            .or_else(|| stem.and_then(|st| manifests.iter().find(|m| m.name == st)));
        let plugin_id = matched
            .filter(|m| !m.name.is_empty())
            .map_or_else(|| format!("cli-wasm-{idx}"), |m| m.name.clone());
        let mut fields: Vec<(String, ConfigValue)> = vec![
            ("id".into(), ConfigValue::String(plugin_id)),
            ("name".into(), ConfigValue::String(specifier)),
        ];
        let mut inject_set: Vec<String> = Vec::new();
        if let Some(m) = matched
            && let Ok(serde_json::Value::Object(obj)) = serde_json::to_value(m)
        {
            for (k, v) in obj {
                if k == "name" || v.is_null() {
                    continue;
                }
                if k == "inject" {
                    if let serde_json::Value::Array(arr) = v {
                        for item in arr {
                            if let Some(s) = item.as_str()
                                && !inject_set.iter().any(|x| x == s)
                            {
                                inject_set.push(s.to_owned());
                            }
                        }
                    }
                    continue;
                }
                if matches!(&v, serde_json::Value::Array(a) if a.is_empty()) {
                    continue;
                }
                fields.push((k, json_to_config_value(v)));
            }
        }
        for svc in &config.wasm_inject {
            let t = svc.trim();
            if !t.is_empty() && !inject_set.iter().any(|x| x == t) {
                inject_set.push(t.to_owned());
            }
        }
        if !inject_set.is_empty() {
            fields.push((
                "inject".into(),
                ConfigValue::Array(inject_set.into_iter().map(ConfigValue::String).collect()),
            ));
        }
        patches.push(PatchOptions {
            insert: Some(vec![ConfigValue::object(fields)]),
            ..Default::default()
        });
    }
    Ok(patches)
}

type EnvWatchHandle = (Arc<Watcher>, Box<dyn FnOnce() + Send>);

pub struct NativeRuntime {
    ctx: Context,
    include: Include,
    loader: WasmPluginLoader,
    bridges: RegisteredWasmBridges,
    env_reload: EnvReloadRegistry,
    logger: Logger,
    ledger_out: Option<PathBuf>,
    _fs_mount: MountGuard,
    watched_env_paths: Vec<PathBuf>,
    env_watches: Vec<EnvWatchHandle>,
    env_watch_task: Option<JoinHandle<()>>,
}
impl NativeRuntime {
    pub fn ctx(&self) -> &Context {
        &self.ctx
    }
    pub fn include(&self) -> &Include {
        &self.include
    }
    pub fn wasm_loader(&self) -> &WasmPluginLoader {
        &self.loader
    }
    pub fn watched_env_paths(&self) -> &[PathBuf] {
        &self.watched_env_paths
    }
    pub fn env_watch_count(&self) -> usize {
        self.env_watches.len()
    }
    pub fn env_reload(&self) -> &EnvReloadRegistry {
        &self.env_reload
    }
    pub fn ledger_out(&self) -> Option<&Path> {
        self.ledger_out.as_deref()
    }
    fn snapshot_template_ledger(&self) -> Option<IntegrityLedger> {
        #[cfg(feature = "template")]
        {
            let svc = self
                .ctx
                .get_service::<cordis_template::TemplateService>()
                .or_else(|| {
                    self.include.children().into_iter().find_map(|(_, f)| {
                        f.ctx().get_service::<cordis_template::TemplateService>()
                    })
                });
            svc.map(|s| cordis_core::lock::read(&s.cache()).ledger().clone())
        }
        #[cfg(not(feature = "template"))]
        {
            None
        }
    }
    fn build_unified_ledger(&self, template_ledger: Option<IntegrityLedger>) -> IntegrityLedger {
        let mut unified = IntegrityLedger::new();
        for src in [
            Some(self.include.ledger_snapshot()),
            Some(self.include.wasm_plugins().ledger_snapshot()),
            Some(self.loader.ledger_snapshot()),
            template_ledger,
        ]
        .into_iter()
        .flatten()
        {
            for entry in src.iter() {
                unified.append(entry.kind.clone(), entry.payload_hash);
            }
        }
        unified
    }
    pub fn collect_unified_ledger(&self) -> IntegrityLedger {
        let tpl = self.snapshot_template_ledger();
        self.build_unified_ledger(tpl)
    }
    pub async fn boot(config: &WorkerConfig, logger: &Logger) -> Result<Self, StartupError> {
        Self::boot_with_env(config, logger, Some(&std::env::vars().collect())).await
    }

    pub async fn boot_with_env(
        config: &WorkerConfig,
        logger: &Logger,
        explicit_env: Option<&BTreeMap<String, String>>,
    ) -> Result<Self, StartupError> {
        config.validate_plugins().map_err(StartupError::boot)?;
        let cwd = || std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
        let base_dir = config.base_url.as_ref().map_or_else(cwd, PathBuf::from);
        let cfg_p = Path::new(&config.path);
        let cfg_path = if cfg_p.is_absolute() {
            cfg_p.to_path_buf()
        } else {
            base_dir.join(cfg_p)
        };
        if !cfg_path.exists() {
            let path = cfg_path.display().to_string();
            return Err(StartupError {
                kind: StartupErrorKind::MissingConfig { path },
            });
        }
        let cfg_dir = cfg_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(&base_dir);
        let penv = explicit_env
            .cloned()
            .unwrap_or_else(|| std::env::vars().collect());
        let cfg_str = cfg_path.to_string_lossy().into_owned();
        let env_map = Arc::new(
            load_cli_env_for_config_with_process_env(&cfg_str, &config.env, &penv)
                .map_or_else(|_| penv.clone(), |r| r.loaded.env.as_map().clone()),
        );
        let base_dir_canon = std::fs::canonicalize(&base_dir).unwrap_or_else(|_| base_dir.clone());
        let base_url = Url::from_directory_path(&base_dir_canon).map_err(|()| {
            StartupError::boot(format!(
                "invalid base directory: {}",
                base_dir_canon.display()
            ))
        })?;
        let (ctx, fs) = (
            Context::new(),
            Fs::with_base_url(base_url).map_err(StartupError::boot)?,
        );
        let fs_mount = fs
            .mount("file:", Arc::new(LocalFs::new()))
            .map_err(StartupError::boot)?;
        ctx.provide(Arc::new(fs.clone()))
            .map_err(StartupError::boot)?;
        ctx.provide_named("std:logger", Arc::new(logger.clone()))
            .map_err(StartupError::boot)?;

        let bridges = register_wasm_rpc_bridges(
            &ctx,
            logger,
            &config.env_allow,
            Some(Arc::clone(&env_map)),
            config.allow_loopback_http,
        )
        .map_err(StartupError::boot)?;
        let limits = WasmResourceLimits::from_profile(config.wasm_profile);
        let mut loader = WasmPluginLoader::new(limits).map_err(StartupError::boot)?;
        if !config.trust_keys.is_empty() {
            let store = load_trust_store_from_paths(&config.trust_keys, Some(&base_dir))
                .map_err(StartupError::boot)?;
            loader = loader.with_trust_store(store);
        }
        let policy = if config.allow_unsigned_wasm {
            WasmTrustPolicy::AllowUnsigned
        } else {
            WasmTrustPolicy::Strict
        };
        loader = loader.with_trust_policy(policy);

        let startup_process_env = Arc::new(penv.clone());
        let env_reload = EnvReloadRegistry::new();
        let components = ComponentMap::new();
        register_builtin_components_with_wasm_loader(
            &components,
            fs.clone(),
            logger.clone(),
            Some(cfg_dir.to_path_buf()),
            Some(Arc::clone(&startup_process_env)),
            bridges.route_registry.clone(),
            config.allow_loopback_http,
            Some(loader.clone()),
            Some(env_reload.clone()),
            #[cfg(feature = "http")]
            Some(bridges.http_bridge.clone()),
        );
        let mut patches = build_cli_wasm_patches(config, &base_dir, cfg_dir)?;
        patches.extend(build_cli_config_override_patches(config, &cfg_path));
        let ienv: HashMap<String, String> = env_map
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        let env_prefix = config
            .env
            .env_prefix
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        let icfg = IncludeConfig {
            path: cfg_str.clone(),
            mode: config.mode.clone(),
            initial: None,
            patches,
            watch: config.watch,
            env: Some(Arc::new(ienv)),
            env_prefix,
            ..Default::default()
        };
        let include = Include::start_with_wasm_loader(
            ctx.clone(),
            fs.clone(),
            icfg,
            components,
            loader.clone(),
            None,
        )
        .await
        .map_err(StartupError::boot)?;
        include.settle().await.map_err(StartupError::boot)?;
        let (watched_env_paths, env_watches, env_watch_task) = if config.watch {
            let (confined_paths, by_dir) =
                collect_confined_env_watch_targets(cfg_dir, &config.env, &penv, logger);
            let (watches, task) = if !by_dir.is_empty() {
                spawn_env_watcher(
                    &fs,
                    by_dir,
                    cfg_str,
                    config.env.clone(),
                    penv,
                    include.clone(),
                    Arc::clone(&bridges.live_env),
                    env_reload.clone(),
                )
            } else {
                (Vec::new(), None)
            };
            (confined_paths, watches, task)
        } else {
            (Vec::new(), Vec::new(), None)
        };
        let ledger_out = config
            .ledger_out
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|raw| {
                let p = Path::new(raw);
                if p.is_absolute() {
                    p.to_path_buf()
                } else {
                    base_dir.join(p)
                }
            });
        Ok(Self {
            ctx,
            include,
            loader,
            bridges,
            env_reload,
            logger: logger.clone(),
            ledger_out,
            _fs_mount: fs_mount,
            watched_env_paths,
            env_watches,
            env_watch_task,
        })
    }

    pub async fn shutdown(mut self, _signal: Option<SignalKind>) {
        if let Some(task) = self.env_watch_task.take() {
            task.abort();
        }
        for (w, unsub) in self.env_watches.drain(..) {
            unsub();
            w.dispose();
        }
        let template_ledger = self
            .ledger_out
            .is_some()
            .then(|| self.snapshot_template_ledger())
            .flatten();
        let _ = self.include.dispose().await;
        let _ = self.ctx.fiber().dispose().await;
        self.bridges.dispose();
        if let Some(ref out_path) = self.ledger_out {
            let unified = self.build_unified_ledger(template_ledger);
            match unified
                .to_postcard()
                .map_err(|e| format!("encode integrity ledger: {e}"))
                .and_then(|bytes| write_file_atomic(out_path, &bytes, "integrity ledger"))
            {
                Ok(()) => {}
                Err(err) => {
                    self.logger.error(vec![
                        format!(
                            "failed to persist integrity ledger to `{}`: {err}",
                            out_path.display()
                        )
                        .into(),
                    ]);
                }
            }
        }
    }
}

fn collect_confined_env_watch_targets(
    cfg_dir: &Path,
    env_options: &EnvLoadOptions,
    process_env: &BTreeMap<String, String>,
    logger: &Logger,
) -> (Vec<PathBuf>, HashMap<PathBuf, HashSet<String>>) {
    if env_options.no_env {
        return (Vec::new(), HashMap::new());
    }
    let candidates: Vec<String> = if !env_options.env_files.is_empty() {
        env_options.env_files.clone()
    } else {
        match resolve_cli_env_files(env_options, process_env) {
            Ok(c) => c,
            Err(_) => return (Vec::new(), HashMap::new()),
        }
    };
    let Ok(config_dir_canon) = std::fs::canonicalize(cfg_dir) else {
        return (Vec::new(), HashMap::new());
    };
    let mut watched_paths = Vec::new();
    let mut by_dir: HashMap<PathBuf, HashSet<String>> = HashMap::new();
    for raw in candidates {
        if raw.as_bytes().contains(&0) {
            logger.warn(vec![
                format!("skipping .env watcher candidate containing NUL byte: {raw:?}").into(),
            ]);
            continue;
        }
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let p = Path::new(trimmed);
        let escapes_lexically = p.is_absolute()
            || p.components().any(|c| {
                matches!(
                    c,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            });
        if escapes_lexically {
            logger.warn(vec![
                format!(
                    "skipping .env watcher candidate `{trimmed}`: path must be relative to config directory"
                )
                .into(),
            ]);
            continue;
        }
        let joined = cfg_dir.join(p);
        let parent = joined
            .parent()
            .filter(|d| !d.as_os_str().is_empty())
            .unwrap_or(cfg_dir);
        let Ok(parent_canon) = std::fs::canonicalize(parent) else {
            continue;
        };
        if !parent_canon.starts_with(&config_dir_canon) {
            logger.warn(vec![
                format!(
                    "skipping .env watcher candidate `{trimmed}`: resolved parent `{}` escapes config directory `{}`",
                    parent_canon.display(),
                    config_dir_canon.display()
                )
                .into(),
            ]);
            continue;
        }
        if let Some(name) = joined.file_name().and_then(|n| n.to_str()) {
            by_dir
                .entry(parent_canon.clone())
                .or_default()
                .insert(name.to_owned());
            watched_paths.push(parent_canon.join(name));
        }
    }
    (watched_paths, by_dir)
}

#[allow(clippy::too_many_arguments)]
fn spawn_env_watcher(
    fs: &Fs,
    by_dir: HashMap<PathBuf, HashSet<String>>,
    cfg_str: String,
    env_opts: EnvLoadOptions,
    penv: BTreeMap<String, String>,
    include: Include,
    live_env: crate::builtin_registry::LiveEnvMap,
    env_reload: EnvReloadRegistry,
) -> (Vec<EnvWatchHandle>, Option<JoinHandle<()>>) {
    if by_dir.is_empty() {
        return (Vec::new(), None);
    }
    let notify = Arc::new(Notify::new());
    let mut handles = Vec::with_capacity(by_dir.len());
    for (dir, names) in by_dir {
        let Ok(url) = Url::from_directory_path(&dir) else {
            continue;
        };
        let filter = WatchFilter::Predicate(Arc::new(move |rel: &str, _| {
            let norm = rel.replace('\\', "/");
            let fname = norm.rsplit('/').next().unwrap_or(&norm);
            names.contains(fname)
        }));
        if let Ok(w) = fs.watch(
            url,
            WatchOptions {
                debounce_ms: Some(15),
                filter: Some(filter),
            },
        ) {
            let notify_c = Arc::clone(&notify);
            let unsub = w.on_change(move |_| {
                notify_c.notify_one();
            });
            handles.push((w, unsub));
        }
    }
    if handles.is_empty() {
        return (Vec::new(), None);
    }
    let task = tokio::spawn(async move {
        let mut deb =
            WatchDebouncer::with_limits(Duration::from_millis(50), Duration::from_millis(250), 1);
        loop {
            tokio::select! {
                biased;
                _ = async {
                    if let Some(dl) = deb.deadline() {
                        tokio::time::sleep_until(dl.into()).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => {
                    if deb.drain_ready(Instant::now()).is_some()
                        && let Ok(res) = load_cli_env_for_config_with_process_env(&cfg_str, &env_opts, &penv)
                    {
                        let next_map = Arc::new(res.loaded.env.as_map().clone());
                        let ienv: HashMap<String, String> = next_map
                            .iter()
                            .map(|(k, v)| (k.clone(), v.clone()))
                            .collect();
                        if include.refresh_with_env(Arc::new(ienv)).await.is_ok() {
                            *cordis_core::lock::write(&live_env) = next_map;
                            env_reload.reload_all().await;
                        }
                    }
                }
                _ = notify.notified() => deb.push((), Instant::now()),
            }
        }
    });
    (handles, Some(task))
}

pub async fn run_in_process_with_env(
    config: WorkerConfig,
    explicit_env: Option<&BTreeMap<String, String>>,
) -> Result<i32, StartupError> {
    let svc = build_logger(&config)?;
    let rt = NativeRuntime::boot_with_env(&config, &svc.logger("cordis"), explicit_env).await?;
    let _ = tokio::signal::ctrl_c().await;
    rt.shutdown(Some(SignalKind::SigInt)).await;
    Ok(0)
}

pub async fn run_supervised_worker(socket_path: &Path) -> Result<i32, IpcError> {
    let mut stream = UnixStream::connect(socket_path).await?;
    let Some(IpcMessage::ConfigBootstrap(bs)) =
        read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE).await?
    else {
        return Ok(1);
    };
    let svc = match build_logger(&bs.config) {
        Ok(svc) => svc,
        Err(e) => {
            eprintln!("cordis worker boot error: {e}");
            return Ok(1);
        }
    };
    let rt = match NativeRuntime::boot(&bs.config, &svc.logger("worker")).await {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("cordis worker boot error: {e}");
            return Ok(1);
        }
    };
    let start = IpcMessage::Start(StartPayload {
        daemon: bs.config.daemon.clone(),
    });
    write_frame(&mut stream, &start, DEFAULT_MAX_FRAME_SIZE).await?;
    loop {
        tokio::select! {
            msg = read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE) => match msg? {
                Some(IpcMessage::Exit(ExitPayload { signal, .. })) => { rt.shutdown(signal).await; return Ok(0); }
                None => { rt.shutdown(None).await; return Ok(0); }
                _ => {}
            },
            _ = tokio::signal::ctrl_c() => { rt.shutdown(Some(SignalKind::SigInt)).await; return Ok(0); }
        }
    }
}
