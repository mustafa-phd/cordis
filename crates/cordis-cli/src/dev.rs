#[cfg(not(feature = "hmr"))]
use crate::ensure;
use crate::{
  builder::{PluginBuildOutcome, ResolvedPluginBuild, build_all_plugins_with_signing_and_env},
  cli::{CliOutputOptions, DevOptions},
  env::{CliEnvResult, EnvLoadOptions, load_cli_env_for_config, resolve_base_process_env},
  runtime::{BootOptions, EnvWatchGuard, NativeRuntime, WatchDebouncer, build_logger_async, flush_logger_async, next_debounced_batch, run_debounced_channel_loop},
  signing::BuildRunOptions,
};
#[cfg(feature = "hmr")]
use crate::{
  hmr::{HmrConfig, HmrHttpControl, HmrServerHandle, ReloadError, ReloadErrorPhase, ReloadEvent, WasmHmr},
  include::Include,
  wasm_host::WasmPluginTable,
};
use cordis_core::lock::lock;
use cordis_fs::{Fs, LocalFs, WatchFilter, WatchOptions, non_empty_parent, parent_dir_or_dot, resolve_relative_path};
use cordis_integrity::MlDsa65Keypair;
#[cfg(feature = "server")]
use cordis_spec::value::ConfigValue;
use std::{
  collections::{BTreeMap, HashMap, HashSet},
  path::{Path, PathBuf},
  process::Stdio,
  sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
  },
  time::Duration,
};
use tokio::sync::mpsc;
use url::Url;

#[doc(hidden)]
#[derive(Clone, Copy)]
pub struct DevSpecReloadInput<'a> {
  pub config_path: &'a str,
  pub build_opts: &'a BuildRunOptions,
  pub env_opts: &'a EnvLoadOptions,
  pub base_process_env: &'a BTreeMap<String, String>,
  pub config_overrides: &'a [(String, String)],
  pub plugins_filter: &'a [String],
}
#[derive(Default)]
pub struct DevExec<'a> {
  pub cli_env: Option<&'a CliEnvResult>,
  pub process_env: Option<&'a BTreeMap<String, String>>,
  pub output: CliOutputOptions,
  pub ready: Option<tokio::sync::oneshot::Sender<()>>,
  pub shortcut_rx: Option<mpsc::Receiver<DevShortcut>>,
  pub enable_tty_shortcuts: bool,
}

#[doc(hidden)]
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DevWatchEvent {
  Plugin(String),
  ConfigReload,
  RebuildAll,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DevShortcut {
  Help,
  Rebuild,
  ShowUrls,
  OpenBrowser,
  ClearScreen,
  Quit,
}

struct DevWatchContext {
  fs: Fs,
  _fs_mount: cordis_fs::MountGuard,
  tx: mpsc::Sender<DevWatchEvent>,
  rx: mpsc::Receiver<DevWatchEvent>,
  overflow: Arc<AtomicBool>,
  fs_debounce_ms: u64,
  plugin_ws: EnvWatchGuard,
  config_ws: EnvWatchGuard,
}
struct ReloadedWatchSpecs {
  env: CliEnvResult,
  specs: Option<(Vec<ResolvedPluginBuild>, EnvWatchGuard, Vec<ResolvedPluginBuild>)>,
}
pub(crate) struct WatchReloadSpec {
  pub(crate) config_path: String,
  pub(crate) build: BuildRunOptions,
  pub(crate) env: EnvLoadOptions,
  pub(crate) base_process_env: BTreeMap<String, String>,
  pub(crate) config_overrides: Vec<(String, String)>,
  pub(crate) plugins: Vec<String>,
}
struct WatchReloadConfig {
  spec: WatchReloadSpec,
  fs: Fs,
  fs_debounce_ms: u64,
  tx: mpsc::Sender<DevWatchEvent>,
  overflow: Arc<AtomicBool>,
  log_prefix: &'static str,
}

#[cfg(all(not(target_arch = "wasm32"), feature = "builder", feature = "hmr"))]
pub fn sync_hmr_wasm_plugins(hmr: &WasmHmr, plugins: &WasmPluginTable) {
  let active = plugins.all();
  let mut active_paths = HashSet::with_capacity(active.len());
  for p in active {
    active_paths.insert(std::fs::canonicalize(&p.path).unwrap_or_else(|_| p.path.clone()));
    if hmr.source_component_id(&p.path) != Some(p.component.id()) {
      let _ = hmr.register_with_reload_context(&p.path, p.component, (*p.manifest).clone(), Some(p.observer), p.reload_context);
    }
  }
  hmr.registered_paths().into_iter().filter(|r| !active_paths.contains(r)).for_each(|r| _ = hmr.unregister(&r));
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder", feature = "hmr"))]
pub fn format_hmr_reload_event(event: &ReloadEvent) -> Option<(bool, String)> {
  match event {
    ReloadEvent::Reloaded { path, plugin_name, replaced_fibers } => Some((false, format!("HMR reloaded {plugin_name} ({path}, {replaced_fibers} fiber(s))"))),
    ReloadEvent::Failed { path, error } => Some((true, format!("HMR reload failed [{:?}:{}] ({path}): {}", error.phase, error.plugin_name, error.message))),
    _ => None,
  }
}

pub fn should_enable_dev_shortcuts(stdin_is_tty: bool, quiet: bool) -> bool {
  stdin_is_tty && !quiet
}
pub fn format_dev_shortcut_help() -> &'static str {
  "Shortcuts (press key + Enter):\n  h  show shortcut help\n  r  trigger full rebuild and HMR reload\n  u  show active server and HMR URLs\n  o  open in browser\n  c  clear screen\n  q  quit"
}
pub fn format_dev_urls(server_url: Option<&str>, hmr_url: Option<&str>) -> String {
  format!("Server: {}\nHMR:    {}", server_url.unwrap_or("not running"), hmr_url.unwrap_or("disabled"))
}
#[doc(hidden)]
pub async fn reload_dev_specs_on_watch_batch(batch_items: &[DevWatchEvent], overflowed: bool, input: DevSpecReloadInput<'_>) -> Option<crate::builder::BuildResult<Vec<ResolvedPluginBuild>>> {
  reload_dev_specs_with_env_on_watch_batch(batch_items, overflowed, input).await.map(|r| r.map(|(specs, _)| specs))
}
pub fn format_dev_readiness_banner(mode: &str, config_path: &str, hmr_status: &str, watched_plugins: usize) -> String {
  format!("cordis dev ready (mode={mode}, config={config_path}, hmr={hmr_status}, watched_plugins={watched_plugins})")
}

pub fn parse_dev_shortcut(line: &str) -> Option<DevShortcut> {
  let [b] = line.trim().as_bytes() else { return None };
  match b.to_ascii_lowercase() {
    b'h' | b'?' => Some(DevShortcut::Help),
    b'r' => Some(DevShortcut::Rebuild),
    b'u' => Some(DevShortcut::ShowUrls),
    b'o' => Some(DevShortcut::OpenBrowser),
    b'c' => Some(DevShortcut::ClearScreen),
    b'q' => Some(DevShortcut::Quit),
    _ => None,
  }
}
#[doc(hidden)]
pub fn diff_plugin_specs(prev: &[ResolvedPluginBuild], next: &[ResolvedPluginBuild]) -> (bool, Vec<ResolvedPluginBuild>) {
  let mut prev_by_id: HashMap<&str, Vec<&ResolvedPluginBuild>> = HashMap::with_capacity(prev.len());
  for ps in prev {
    prev_by_id.entry(ps.id.as_str()).or_default().push(ps);
  }
  let changed: Vec<ResolvedPluginBuild> = next.iter().filter(|ns| !prev_by_id.get(ns.id.as_str()).is_some_and(|group| group.iter().any(|ps| plugin_build_eq(ps, ns)))).cloned().collect();
  (prev.len() != next.len() || !changed.is_empty(), changed)
}
async fn refresh_dev_trust_keys(
  allow_unsigned_wasm: bool, key: Option<Arc<cordis_integrity::MlDsa65SecretKey>>, specs: Vec<ResolvedPluginBuild>,
) -> crate::builder::BuildResult<Vec<cordis_integrity::MlDsa65PublicKey>> {
  if allow_unsigned_wasm {
    return Ok(Vec::new());
  }
  crate::macros::blocking(move || crate::builder::collect_build_trust_keys(key.as_deref(), &specs), |e| crate::builder::bctx("load plugin signing public keys task failed", e)).await
}
async fn refresh_dev_trust_store(
  trust_keys: &[String], key: Option<Arc<cordis_integrity::MlDsa65SecretKey>>, specs: Vec<ResolvedPluginBuild>, base_dir: PathBuf, cfg_dir: PathBuf,
) -> crate::builder::BuildResult<cordis_integrity::TrustStore> {
  let (extra, trust_keys) = (refresh_dev_trust_keys(false, key, specs).await?, trust_keys.to_vec());
  let store = crate::macros::blocking(
    move || crate::runtime::build_runtime_trust_store(&trust_keys, &extra, Some(&base_dir), Some(&cfg_dir)).map_err(crate::builder::bmsg),
    |e| crate::builder::bctx("refresh dev trust store task failed", e),
  )
  .await?;
  Ok(store.unwrap_or_default())
}
pub fn browser_open_command(url: &str) -> (&'static str, Vec<String>) {
  #[cfg(target_os = "macos")]
  return ("open", vec![url.to_owned()]);
  #[cfg(target_os = "windows")]
  return ("rundll32.exe", vec!["url.dll,FileProtocolHandler".into(), url.to_owned()]);
  #[cfg(not(any(target_arch = "wasm32", target_os = "macos", target_os = "windows")))]
  ("xdg-open", vec![url.to_owned()])
}
pub fn resolve_dev_open_url(base_url: &str, open_path: Option<&str>) -> Result<String, String> {
  let base = Url::parse(base_url).map_err(|e| format!("invalid dev server URL `{base_url}`: {e}"))?;
  if !matches!(base.scheme(), "http" | "https") {
    return Err(format!("invalid dev server URL `{base_url}`: only http and https URLs are supported"));
  }
  let Some(raw) = open_path else {
    return Ok(base.into());
  };
  if raw.chars().any(char::is_control) {
    return Err("invalid `--open` path: control characters and NUL bytes are not allowed".to_owned());
  }
  let trimmed = raw.trim();
  if trimmed.is_empty() {
    return Ok(base.into());
  }
  if trimmed.chars().any(char::is_whitespace) {
    return Err(format!("invalid `--open` path `{raw}`: whitespace is not allowed"));
  }
  if trimmed.contains('\\') {
    return Err(format!("invalid `--open` path `{raw}`: backslashes are not allowed"));
  }
  if trimmed.contains("://") || trimmed.starts_with("//") || trimmed.split(['/', '?', '#']).next().is_some_and(|seg| seg.contains(':')) {
    return Err(format!("invalid `--open` path `{raw}`: expected a relative path"));
  }
  let joined = base.join(trimmed).map_err(|e| format!("invalid `--open` path `{raw}`: {e}"))?;
  if !matches!(joined.scheme(), "http" | "https") || joined.origin() != base.origin() || joined.username() != base.username() || joined.password() != base.password() {
    return Err(format!("invalid `--open` path `{raw}`: resolved URL must stay on the dev server origin"));
  }
  Ok(joined.into())
}
fn clear_terminal_screen() {
  let _ = std::io::Write::write_all(&mut std::io::stdout(), b"\x1b[2J\x1b[H").and_then(|_| std::io::Write::flush(&mut std::io::stdout()));
}
fn maybe_clear_dev_screen(clear_screen: bool, output: CliOutputOptions) {
  if clear_screen && !output.quiet && std::io::IsTerminal::is_terminal(&std::io::stdout()) {
    clear_terminal_screen();
  }
}
fn open_dev_browser(base_url: Option<&str>, open_path: Option<&str>) {
  match base_url {
    Some(base) => match resolve_dev_open_url(base, open_path) {
      Ok(url) => {
        let (prog, args) = browser_open_command(&url);
        if let Err(e) = tokio::process::Command::new(prog).args(&args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn() {
          eprintln!("cordis dev: failed to open `{url}` with `{prog}`: {e}");
        }
      }
      Err(e) => eprintln!("cordis dev: {e}"),
    },
    None => println!("cordis dev: no active server or HMR URL to open"),
  }
}
pub async fn run_dev(mut opts: DevOptions, exec: DevExec<'_>, shutdown: impl std::future::Future<Output = ()>) -> crate::builder::BuildResult<i32> {
  let base_process_env = resolve_base_process_env(exec.process_env, exec.cli_env);
  let mut current_env = match exec.cli_env {
    Some(e) => e.clone(),
    None => crate::builder::load_env_async(&opts.config.path, &opts.env, Some(&base_process_env)).await?,
  };
  let (output, ready) = (exec.output, exec.ready);
  let shortcut_rx =
    exec.shortcut_rx.or_else(|| (exec.enable_tty_shortcuts && should_enable_dev_shortcuts(std::io::IsTerminal::is_terminal(&std::io::stdin()), output.quiet)).then(spawn_tty_shortcut_reader));
  #[cfg(not(feature = "hmr"))]
  ensure(!opts.hmr_port_explicit, || {
    crate::builder::bmsg(format!("`--hmr-port {}` requires the `hmr` feature, which is not enabled in this build; rebuild with `--features hmr` or `--features full-services`", opts.hmr_port))
  })?;
  opts.config.apply_output_log_level(output);
  opts.config.mode = opts.config.mode.or_else(|| Some(current_env.mode.clone()));
  let (mut specs, mut key) = crate::builder::prepare_builds_async(&opts.config.path, &opts.build, &current_env, opts.config.env.env_prefix.as_deref(), &opts.config.config_overrides).await?;
  if !opts.plugins.is_empty() {
    let selected = crate::builder::select_plugin_ids(&specs, &opts.plugins, &opts.config.path)?;
    if !opts.config.allow_unsigned_wasm {
      let (specs_check, selected_owned, cfg_check) = (specs.clone(), selected.iter().map(|s| (*s).to_owned()).collect::<HashSet<_>>(), opts.config.clone());
      crate::macros::blocking(
        move || crate::builder::check_unselected_signed(&specs_check, &selected_owned.iter().map(String::as_str).collect(), &cfg_check),
        |e| crate::builder::bctx("verify unselected plugin signatures task failed", e),
      )
      .await?;
    }
    specs.retain(|s| selected.contains(s.id.as_str()));
  }
  if !opts.config.allow_unsigned_wasm && key.is_none() {
    let kp = crate::macros::blocking(
      || MlDsa65Keypair::generate().map_err(|e| crate::builder::bctx("generate ephemeral dev signing key", e)),
      |e| crate::builder::bctx("generate ephemeral dev signing key task failed", e),
    )
    .await?;
    key = Some(Arc::new(kp.secret_key().clone()));
  }
  let mut extra_trust_keys = refresh_dev_trust_keys(opts.config.allow_unsigned_wasm, key.clone(), specs.clone()).await?;
  let (win, max_wait) = watch_debounce_window(opts.debounce_ms);
  let DevWatchContext { fs, _fs_mount, tx, mut rx, overflow, fs_debounce_ms, mut plugin_ws, config_ws } = start_watch_context(&specs, &opts.config.path, opts.debounce_ms).await?;
  let (config_path, build, env, config_overrides, plugins) = (opts.config.path.clone(), opts.build.clone(), opts.config.env.clone(), opts.config.config_overrides.clone(), opts.plugins.clone());
  let reload_spec = WatchReloadSpec { config_path, build, env, base_process_env: base_process_env.clone(), config_overrides, plugins };
  let reload_cfg = Arc::new(WatchReloadConfig::new(reload_spec, &fs, fs_debounce_ms, &tx, &overflow, "cordis dev"));
  tokio::pin!(shutdown);
  if !opts.skip_build && !specs.is_empty() {
    let sum = build_all_plugins_with_signing_and_env(&specs, opts.build.jobs, key.clone(), Some(current_env.loaded.env.as_map())).await;
    crate::builder::print_build_summary_with_output(&sum, output);
    if !sum.all_succeeded() {
      let mut failed: HashSet<String> = sum.outcomes.iter().zip(specs.iter()).filter(|&(o, _)| matches!(o, PluginBuildOutcome::Failed { .. })).map(|(_, sp)| sp.id.clone()).collect();
      eprintln!("cordis dev: initial build failed; watching for source changes before booting runtime...");
      let mut deb = WatchDebouncer::with_limits(win, max_wait, specs.len().max(1));
      while !failed.is_empty() {
        let Some(batch) = (tokio::select! { () = &mut shutdown => None, b = next_debounced_batch(&mut rx, &overflow, &mut deb) => b }) else { return Ok(1) };
        let overflowed = batch.overflowed || overflow.swap(false, Ordering::AcqRel);
        let mut reloaded_cfg = false;
        if let Some(reloaded) = reload_cfg.reload_on_batch(&batch.items, overflowed, &specs).await {
          let env_changed = reloaded.env.loaded.env != current_env.loaded.env;
          current_env = reloaded.env;
          if let Some((new_specs, new_ws, _)) = reloaded.specs {
            (specs, plugin_ws, reloaded_cfg) = (new_specs, new_ws, true);
            match refresh_dev_trust_keys(opts.config.allow_unsigned_wasm, key.clone(), specs.clone()).await {
              Ok(refreshed) => extra_trust_keys = refreshed,
              Err(e) => {
                extra_trust_keys.clear();
                eprintln!("cordis dev: failed to refresh dev trust keys after config reload: {e}");
              }
            }
            failed = specs.iter().map(|sp| sp.id.clone()).collect();
            if specs.is_empty() {
              break;
            }
          } else {
            reloaded_cfg = env_changed;
          }
        }
        let rebuild: Vec<ResolvedPluginBuild> = if reloaded_cfg || overflowed {
          specs.clone()
        } else {
          let mut wanted = failed.clone();
          wanted.extend(batch.items.into_iter().filter_map(|ev| match ev {
            DevWatchEvent::Plugin(id) => Some(id),
            _ => None,
          }));
          specs.iter().filter(|sp| wanted.contains(&sp.id)).cloned().collect()
        };
        if rebuild.is_empty() {
          continue;
        }
        let rsum = build_all_plugins_with_signing_and_env(&rebuild, opts.build.jobs, key.clone(), Some(current_env.loaded.env.as_map())).await;
        maybe_clear_dev_screen(opts.clear_screen, output);
        crate::builder::print_build_summary_with_output(&rsum, output);
        for (sp, o) in rebuild.iter().zip(rsum.outcomes.iter()) {
          if matches!(o, PluginBuildOutcome::Success(_)) {
            failed.remove(&sp.id);
          } else {
            failed.insert(sp.id.clone());
          }
        }
      }
    }
  }
  let svc = build_logger_async(&opts.config).await.map_err(crate::builder::bmsg)?;
  let rt =
    match NativeRuntime::boot(&opts.config, &svc.logger("cordis"), BootOptions { preloaded_env: Some(&current_env), base_process_env: Some(&base_process_env), extra_trust_keys: &extra_trust_keys })
      .await
    {
      Ok(rt) => rt,
      Err(e) => {
        flush_logger_async(svc).await;
        return Err(crate::builder::bmsg(e));
      }
    };
  #[cfg(feature = "hmr")]
  let (hmr, hmr_server) = if !opts.no_hmr {
    let hmr = WasmHmr::new(rt.ctx().clone(), rt.wasm_loader().clone(), HmrConfig { debounce: win, max_wait, ..Default::default() });
    #[cfg(feature = "template")]
    hmr.bind_template_registry(rt.template_services());
    let cfg_dir = parent_dir_or_dot(Path::new(&opts.config.path)).to_path_buf();
    sync_hmr_wasm_plugins_async(&hmr, rt.include(), &fs, std::slice::from_ref(&cfg_dir)).await;
    let srv = match HmrHttpControl::try_new(hmr.clone()).map_err(crate::builder::bmsg) {
      Ok(ctrl) => HmrServerHandle::start(opts.hmr_port, ctrl).await.map_err(crate::builder::bmsg),
      Err(e) => Err(e),
    };
    let srv = match srv {
      Ok(srv) => srv,
      Err(e) => {
        hmr.dispose();
        rt.shutdown().await;
        flush_logger_async(svc).await;
        return Err(e);
      }
    };
    if !output.quiet {
      println!("HMR server listening on http://{}", srv.addr());
    }
    (Some(hmr), Some(srv))
  } else {
    (None, None)
  };
  #[cfg(not(feature = "hmr"))]
  if !opts.no_hmr {
    eprintln!("cordis dev warning: HMR is unavailable in this build (missing `hmr` feature); rebuild with `--features hmr` or `--features full-services` to enable hot reload");
  }
  #[cfg(feature = "hmr")]
  let (hmr_url, hmr_fallback) = (hmr_server.as_ref().map(|srv| format!("http://{}", srv.addr())), "disabled");
  #[cfg(not(feature = "hmr"))]
  let (hmr_url, hmr_fallback): (Option<String>, &str) = (None, if opts.no_hmr { "disabled" } else { "unavailable" });
  let hmr_status = hmr_url.as_deref().unwrap_or(hmr_fallback);
  let active_mode = opts.config.mode.as_deref().unwrap_or(&current_env.mode);
  maybe_clear_dev_screen(opts.clear_screen, output);
  if !output.quiet {
    println!("{}", format_dev_readiness_banner_with_color(active_mode, &opts.config.path, hmr_status, specs.len(), output.color.should_color_stdout()));
    if shortcut_rx.is_some() {
      println!("press h + enter to show help");
    }
  }
  if let Some(ref open_path) = opts.open {
    open_dev_browser(active_dev_server_url(&rt).or_else(|| hmr_url.clone()).as_deref(), Some(open_path.as_str()));
  }
  let has_runtime_env_watch = rt.env_watch_count() > 0;
  let bg_state = Arc::new(std::sync::Mutex::new((specs, plugin_ws, Arc::new(current_env.loaded.env.as_map().clone()))));
  let (bg_state_main, kc, jobs, live_env, initial_len, ov_task) = (Arc::clone(&bg_state), key, opts.build.jobs, rt.live_env(), lock(&bg_state).0.len().max(1), Arc::clone(&overflow));
  let (wasm_loader_bg, trust_keys_bg, allow_unsigned_bg) = (rt.wasm_loader().clone(), opts.config.trust_keys.clone(), opts.config.allow_unsigned_wasm);
  let base_dir_bg = opts.config.base_url.as_ref().map_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")), PathBuf::from);
  let cfg_path_bg = resolve_relative_path(&base_dir_bg, &opts.config.path);
  let cfg_dir_bg = non_empty_parent(&cfg_path_bg).unwrap_or(&base_dir_bg).to_path_buf();
  #[cfg(feature = "hmr")]
  let reload_sync_task = hmr.as_ref().map(|hmr_ref| {
    let (hmr_sub, include_sub, fs_sub) = (hmr_ref.clone(), rt.include().clone(), fs.clone());
    let mut reload_rx = include_sub.subscribe_reload();
    tokio::spawn(async move {
      while reload_rx.changed().await.is_ok() {
        let _ = include_sub.settle().await;
        sync_hmr_wasm_plugins_async(&hmr_sub, &include_sub, &fs_sub, &[]).await;
      }
    })
  });
  #[cfg(feature = "hmr")]
  let (hmr_bg, include_bg) = (hmr.clone(), rt.include().clone());
  #[cfg(not(feature = "hmr"))]
  let no_hmr_bg = opts.no_hmr;
  let clear_screen_bg = opts.clear_screen;
  let task = tokio::spawn(async move {
    let deb = WatchDebouncer::with_limits(win, max_wait, initial_len);
    run_debounced_channel_loop(rx, ov_task, deb, move |batch| {
      let (bg_state, reload_cfg, kc, live_env) = (Arc::clone(&bg_state), Arc::clone(&reload_cfg), kc.clone(), live_env.clone());
      let (wasm_loader_bg, trust_keys_bg, base_dir_bg, cfg_dir_bg) = (wasm_loader_bg.clone(), trust_keys_bg.clone(), base_dir_bg.clone(), cfg_dir_bg.clone());
      #[cfg(feature = "hmr")]
      let (hmr_bg, include_bg) = (hmr_bg.clone(), include_bg.clone());
      async move {
        let (mut dirty, mut reloaded_env_map) = (Vec::new(), None);
        let overflowed = batch.overflowed || reload_cfg.overflow.swap(false, Ordering::AcqRel);
        let cur_specs = lock(&bg_state).0.clone();
        if let Some(reloaded) = reload_cfg.reload_on_batch(&batch.items, overflowed, &cur_specs).await {
          let next_env = Arc::new(reloaded.env.loaded.env.as_map().clone());
          reloaded_env_map = Some(Arc::clone(&next_env));
          let updated_specs = {
            let mut guard = lock(&bg_state);
            guard.2 = next_env;
            reloaded.specs.map(|(new_specs, new_ws, changed)| {
              let for_trust = new_specs.clone();
              (guard.0, guard.1) = (new_specs, new_ws);
              dirty.extend(changed);
              for_trust
            })
          };
          if !allow_unsigned_bg && let Some(new_specs) = updated_specs {
            match refresh_dev_trust_store(&trust_keys_bg, kc.clone(), new_specs, base_dir_bg, cfg_dir_bg).await {
              Ok(store) => wasm_loader_bg.replace_trust_store(store),
              Err(e) => eprintln!("cordis dev: failed to refresh dev trust store after config reload: {e}"),
            }
          }
        }
        collect_dirty_specs(&lock(&bg_state).0, &batch.items, overflowed, &mut dirty);
        if !dirty.is_empty() {
          let build_env = reloaded_env_map.unwrap_or_else(|| if has_runtime_env_watch { live_env.snapshot() } else { Arc::clone(&lock(&bg_state).2) });
          let sum = build_all_plugins_with_signing_and_env(&dirty, jobs, kc, Some(build_env.as_ref())).await;
          maybe_clear_dev_screen(clear_screen_bg, output);
          crate::builder::print_build_summary_with_output(&sum, output);
          #[cfg(feature = "hmr")]
          if let Some(ref hmr_bg) = hmr_bg {
            let mut rebuilt = Vec::new();
            for (o, sp) in sum.outcomes.iter().zip(dirty.iter()) {
              match o {
                PluginBuildOutcome::Success(s) => rebuilt.push(s.output_path.to_string_lossy().into_owned()),
                PluginBuildOutcome::Failed { id, error } => {
                  let out_path = sp.output_path.clone();
                  let path = tokio::task::spawn_blocking(move || std::fs::canonicalize(&out_path))
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .map_or_else(|| sp.output_path.to_string_lossy().into_owned(), |p| p.to_string_lossy().into_owned());
                  let ev = hmr_bg.publish_event(ReloadEvent::Failed {
                    path: path.clone(),
                    error: ReloadError { phase: ReloadErrorPhase::Compile, plugin_name: id.clone(), path, message: error.to_string(), fiber_ids: vec![] },
                  });
                  log_hmr_reload_events(std::slice::from_ref(&ev.event), output);
                }
              }
            }
            if !rebuilt.is_empty() {
              sync_hmr_wasm_plugins_async(hmr_bg, &include_bg, &reload_cfg.fs, &[]).await;
              log_hmr_reload_events(&hmr_bg.reload_paths(&rebuilt).await, output);
            }
          }
          #[cfg(not(feature = "hmr"))]
          if !no_hmr_bg && sum.outcomes.iter().any(|o| matches!(o, PluginBuildOutcome::Success(_))) {
            eprintln!("cordis dev warning: plugin(s) rebuilt, but HMR is unavailable in this build (missing `hmr` feature); restart `cordis` to apply changes or rebuild with `--features hmr`");
          }
        }
        true
      }
    })
    .await;
  });
  if let Some(tx) = ready {
    let _ = tx.send(());
  }
  if let Some(mut sc_rx) = shortcut_rx {
    loop {
      tokio::select! {
        () = &mut shutdown => break,
        ev = sc_rx.recv() => match ev {
          Some(DevShortcut::Help) => println!("{}", format_dev_shortcut_help()),
          Some(DevShortcut::ShowUrls) => println!("{}", format_dev_urls(active_dev_server_url(&rt).as_deref(), hmr_url.as_deref())),
          Some(DevShortcut::ClearScreen) => clear_terminal_screen(),
          Some(DevShortcut::OpenBrowser) => open_dev_browser(active_dev_server_url(&rt).or_else(|| hmr_url.clone()).as_deref(), None),
          Some(DevShortcut::Rebuild) => {
            if !output.quiet { println!("cordis dev: triggering full rebuild and HMR reload..."); }
            if !lock(&bg_state_main).0.is_empty() {
              if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(DevWatchEvent::RebuildAll) { overflow.store(true, Ordering::Release); }
            } else {
              #[cfg(feature = "hmr")]
              if let Some(ref hmr) = hmr {
                let paths: Vec<_> = rt.include().wasm_plugins().all().into_iter().map(|p| p.path.to_string_lossy().into_owned()).collect();
                if !paths.is_empty() {
                  sync_hmr_wasm_plugins_async(hmr, rt.include(), &fs, &[]).await;
                  log_hmr_reload_events(&hmr.reload_paths(&paths).await, output);
                }
              }
            }
          }
          Some(DevShortcut::Quit) => break,
          None => { shutdown.await; break; }
        }
      }
    }
  } else {
    shutdown.await;
  }
  task.abort();
  _ = task.await;
  #[cfg(feature = "hmr")]
  if let Some(sub_task) = reload_sync_task {
    sub_task.abort();
    _ = sub_task.await;
  }
  drop(config_ws);
  #[cfg(feature = "hmr")]
  {
    if let Some(srv) = hmr_server {
      srv.shutdown().await;
    }
    hmr.into_iter().for_each(|h| h.dispose());
  }
  rt.shutdown().await;
  flush_logger_async(svc).await;
  Ok(0)
}
#[cfg(feature = "hmr")]
fn log_hmr_reload_events(events: &[ReloadEvent], output: CliOutputOptions) {
  let (c_out, c_err) = (output.color.should_color_stdout(), output.color.should_color_stderr());
  for (is_err, line) in events.iter().filter_map(format_hmr_reload_event) {
    if is_err {
      if c_err { eprintln!("\x1b[1;31m{line}\x1b[0m") } else { eprintln!("{line}") }
    } else if !output.quiet {
      if c_out { println!("\x1b[32m{line}\x1b[0m") } else { println!("{line}") }
    }
  }
}
#[cfg(feature = "hmr")]
async fn sync_hmr_wasm_plugins_async(hmr: &WasmHmr, include: &Include, fs: &Fs, extra_dirs: &[PathBuf]) {
  let plugins = include.wasm_plugins();
  let (hmr_b, plugins_b) = (hmr.clone(), plugins.clone());
  let _ = tokio::task::spawn_blocking(move || sync_hmr_wasm_plugins(&hmr_b, &plugins_b)).await;
  let raw_dirs: Vec<PathBuf> = extra_dirs.iter().cloned().chain(plugins.all().into_iter().filter_map(|p| non_empty_parent(&p.path).map(Path::to_path_buf))).collect();
  if raw_dirs.is_empty() {
    return;
  }
  let mut candidates: Vec<PathBuf> = tokio::task::spawn_blocking(move || raw_dirs.into_iter().filter_map(|d| std::fs::canonicalize(&d).ok()).collect()).await.unwrap_or_default();
  candidates.sort_by(|a, b| a.components().count().cmp(&b.components().count()).then_with(|| a.cmp(b)));
  let mut watched = HashSet::with_capacity(candidates.len());
  for dir in candidates {
    if !hmr.is_dir_watched(&dir)
      && !dir.ancestors().any(|a| watched.contains(a))
      && let Ok(url) = Url::from_directory_path(&dir)
      && let Ok(watcher) = hmr.watch_dir_async(fs, url).await
    {
      #[cfg(feature = "template")]
      let _ = hmr.attach_child_template_watchers(&watcher, include.children().into_iter().map(|(_, f)| f));
      #[cfg(not(feature = "template"))]
      let _ = watcher;
      watched.insert(dir);
    }
  }
}
fn active_dev_server_url(rt: &NativeRuntime) -> Option<String> {
  #[cfg(feature = "server")]
  {
    let srv = rt.ctx().get_named::<cordis_server::Server>("std:server")?;
    let cfg = rt.include().effective_tree().into_iter().find(|d| d.spec_name() == Some("@cordisjs/server")).and_then(|d| d.get("config").cloned());
    let host = cfg.as_ref().and_then(|c| c.get("host")).and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()).unwrap_or("127.0.0.1");
    let scheme = if cfg.as_ref().and_then(|c| c.get("tls")).is_some_and(|v| !matches!(v, ConfigValue::Null)) { "https" } else { "http" };
    let display_host = match host {
      "0.0.0.0" => "127.0.0.1".to_owned(),
      "::" | "[::]" => "[::1]".to_owned(),
      h if h.contains(':') && !h.starts_with('[') => format!("[{h}]"),
      h => h.to_owned(),
    };
    Some(format!("{scheme}://{display_host}:{}", srv.port()))
  }
  #[cfg(not(feature = "server"))]
  {
    let _ = rt;
    None
  }
}
fn spawn_tty_shortcut_reader() -> mpsc::Receiver<DevShortcut> {
  let (tx, rx) = mpsc::channel(16);
  let _ = std::thread::Builder::new().name("cordis-dev-tty".into()).spawn(move || {
    use std::io::BufRead;
    let stdin = std::io::stdin();
    let mut locked = stdin.lock();
    let mut line = String::new();
    while let Ok(n) = locked.read_line(&mut line) {
      if n == 0 {
        break;
      }
      if let Some(sc) = parse_dev_shortcut(&line)
        && tx.blocking_send(sc).is_err()
      {
        break;
      }
      line.clear();
    }
  });
  rx
}
async fn start_watch_context(specs: &[ResolvedPluginBuild], config_path: &str, debounce_ms: u64) -> crate::builder::BuildResult<DevWatchContext> {
  let fs = Fs::new();
  let _fs_mount = fs.mount("file:", Arc::new(LocalFs::new())).map_err(crate::builder::bmsg)?;
  let (tx, rx) = mpsc::channel::<DevWatchEvent>(specs.len().saturating_mul(4).clamp(64, 1024));
  let overflow = Arc::new(AtomicBool::new(false));
  let fs_debounce_ms = (debounce_ms / 4).clamp(10, 40);
  let plugin_ws = spawn_plugin_watchers(&fs, specs, fs_debounce_ms, &tx, &overflow).await?;
  let config_ws = spawn_config_watcher(&fs, config_path, fs_debounce_ms, &tx, &overflow).await;
  Ok(DevWatchContext { fs, _fs_mount, tx, rx, overflow, fs_debounce_ms, plugin_ws, config_ws })
}
pub(crate) async fn run_build_watch_loop<F, Fut>(
  specs: &mut Vec<ResolvedPluginBuild>, current_env: &mut CliEnvResult, spec: WatchReloadSpec, debounce_ms: u64, shutdown: impl std::future::Future<Output = ()>, mut on_dirty: F,
) -> crate::builder::BuildResult<()>
where
  F: FnMut(Vec<ResolvedPluginBuild>, BTreeMap<String, String>) -> Fut,
  Fut: std::future::Future<Output = crate::builder::BuildResult<()>>,
{
  let (win, max_wait) = watch_debounce_window(debounce_ms);
  let mut wctx = start_watch_context(specs, &spec.config_path, debounce_ms).await?;
  let reload_cfg = WatchReloadConfig::new(spec, &wctx.fs, wctx.fs_debounce_ms, &wctx.tx, &wctx.overflow, "cordis build --watch");
  let mut deb = WatchDebouncer::with_limits(win, max_wait, specs.len().max(1));
  tokio::pin!(shutdown);
  loop {
    let batch = tokio::select! {
      () = &mut shutdown => break,
      b = crate::runtime::next_debounced_batch(&mut wctx.rx, &wctx.overflow, &mut deb) => match b { Some(b) => b, None => break }
    };
    let overflowed = batch.overflowed || wctx.overflow.swap(false, Ordering::AcqRel);
    let mut dirty = Vec::new();
    if let Some(reloaded) = reload_cfg.reload_on_batch(&batch.items, overflowed, specs).await {
      *current_env = reloaded.env;
      if let Some((new_specs, new_ws, changed)) = reloaded.specs {
        (*specs, wctx.plugin_ws) = (new_specs, new_ws);
        dirty.extend(changed);
      }
    }
    collect_dirty_specs(specs, &batch.items, overflowed, &mut dirty);
    if !dirty.is_empty() {
      on_dirty(dirty, current_env.loaded.env.as_map().clone()).await?;
    }
  }
  drop(wctx);
  Ok(())
}
fn collect_dirty_specs(specs: &[ResolvedPluginBuild], items: &[DevWatchEvent], overflowed: bool, dirty: &mut Vec<ResolvedPluginBuild>) {
  let mut seen: HashSet<String> = dirty.iter().map(|d| d.id.clone()).collect();
  let mut push_unique = |sp: &ResolvedPluginBuild| {
    if seen.insert(sp.id.clone()) {
      dirty.push(sp.clone());
    }
  };
  if overflowed || items.contains(&DevWatchEvent::RebuildAll) {
    specs.iter().for_each(&mut push_unique);
  } else {
    let by_id: HashMap<&str, &ResolvedPluginBuild> = specs.iter().map(|sp| (sp.id.as_str(), sp)).collect();
    items
      .iter()
      .filter_map(|ev| match ev {
        DevWatchEvent::Plugin(id) => by_id.get(id.as_str()).copied(),
        _ => None,
      })
      .for_each(push_unique);
  }
}

fn watch_debounce_window(debounce_ms: u64) -> (Duration, Duration) {
  let win = Duration::from_millis(debounce_ms.max(10));
  (win, win.saturating_mul(4))
}
fn plugin_build_eq(a: &ResolvedPluginBuild, b: &ResolvedPluginBuild) -> bool {
  a.world == b.world
    && (&a.id, &a.source_dir, a.toolchain, &a.sign_key_path, &a.watch_ignore, &a.ignore_dirs, &a.watch_extensions, &a.output_path, &a.artifact_path, &a.command_steps, &a.target, a.release)
      == (&b.id, &b.source_dir, b.toolchain, &b.sign_key_path, &b.watch_ignore, &b.ignore_dirs, &b.watch_extensions, &b.output_path, &b.artifact_path, &b.command_steps, &b.target, b.release)
}
fn format_dev_readiness_banner_with_color(mode: &str, config_path: &str, hmr_status: &str, watched_plugins: usize, use_color: bool) -> String {
  if use_color {
    format!("\x1b[32mcordis dev ready\x1b[0m (mode={mode}, config={config_path}, hmr={hmr_status}, watched_plugins={watched_plugins})")
  } else {
    format_dev_readiness_banner(mode, config_path, hmr_status, watched_plugins)
  }
}
fn is_matching_config_file(rel: &str, file_name: &str, stem: &str) -> bool {
  let base = rel.rsplit(['/', '\\']).next().unwrap_or(rel);
  base == file_name || (!stem.is_empty() && base.strip_prefix(stem).is_some_and(|rest| rest.starts_with('.') && (rest.ends_with(".yml") || rest.ends_with(".yaml") || rest.ends_with(".json"))))
}
impl WatchReloadSpec {
  fn as_input(&self) -> DevSpecReloadInput<'_> {
    let (config_path, build_opts, env_opts, base_process_env, config_overrides, plugins_filter) =
      (&self.config_path, &self.build, &self.env, &self.base_process_env, self.config_overrides.as_slice(), self.plugins.as_slice());
    DevSpecReloadInput { config_path, build_opts, env_opts, base_process_env, config_overrides, plugins_filter }
  }
}

async fn push_dir_watcher(ws: &mut EnvWatchGuard, fs: &Fs, dir: &Path, fs_debounce_ms: u64, filter: WatchFilter, sink: (&mpsc::Sender<DevWatchEvent>, &Arc<AtomicBool>), event: DevWatchEvent) {
  if let Ok(url) = Url::from_directory_path(dir)
    && let Ok(w) = fs.watch_async_with(url, WatchOptions { debounce_ms: Some(fs_debounce_ms), filter: Some(filter) }).await
  {
    let (tx_i, ov_i) = (sink.0.clone(), Arc::clone(sink.1));
    let unsub = w.on_change(move |_| {
      if let Err(mpsc::error::TrySendError::Full(_)) = tx_i.try_send(event.clone()) {
        ov_i.store(true, Ordering::Release);
      }
    });
    ws.push(w, unsub);
  }
}
async fn spawn_config_watcher(fs: &Fs, config_path: &str, fs_debounce_ms: u64, tx: &mpsc::Sender<DevWatchEvent>, overflow: &Arc<AtomicBool>) -> EnvWatchGuard {
  let mut ws = EnvWatchGuard::new();
  let cfg = Path::new(config_path);
  let file_name = cfg.file_name().and_then(|s| s.to_str()).unwrap_or("cordis.yml").to_owned();
  let stem = cfg.file_stem().and_then(|s| s.to_str()).unwrap_or("cordis").to_owned();
  let parent = parent_dir_or_dot(cfg).to_path_buf();
  if let Some(canon_dir) = tokio::task::spawn_blocking(move || std::fs::canonicalize(&parent).ok()).await.ok().flatten() {
    let filter = WatchFilter::Predicate(Arc::new(move |rel: &str, is_dir: bool| !is_dir && is_matching_config_file(rel, &file_name, &stem)));
    push_dir_watcher(&mut ws, fs, &canon_dir, fs_debounce_ms, filter, (tx, overflow), DevWatchEvent::ConfigReload).await;
  }
  ws
}
fn reload_dev_specs(
  config_path: &str, build_opts: &BuildRunOptions, env_opts: &EnvLoadOptions, base_process_env: &BTreeMap<String, String>, config_overrides: &[(String, String)], plugins_filter: &[String],
) -> crate::builder::BuildResult<(Vec<ResolvedPluginBuild>, CliEnvResult)> {
  let env_res = load_cli_env_for_config(config_path, env_opts, Some(base_process_env)).map_err(|e| crate::builder::bctx("failed to load .env files", e))?;
  let (mut specs, _) = crate::builder::prepare_builds(config_path, build_opts, &env_res, env_opts.env_prefix.as_deref(), config_overrides)?;
  if !plugins_filter.is_empty() {
    let selected = crate::builder::select_plugin_ids(&specs, plugins_filter, config_path)?;
    specs.retain(|s| selected.contains(s.id.as_str()));
  }
  Ok((specs, env_res))
}
async fn reload_dev_specs_with_env_on_watch_batch(
  batch_items: &[DevWatchEvent], overflowed: bool, input: DevSpecReloadInput<'_>,
) -> Option<crate::builder::BuildResult<(Vec<ResolvedPluginBuild>, CliEnvResult)>> {
  if !overflowed && !batch_items.contains(&DevWatchEvent::ConfigReload) {
    return None;
  }
  let (cp, bo, eo, pe, ov, pl) =
    (input.config_path.to_owned(), input.build_opts.clone(), input.env_opts.clone(), input.base_process_env.clone(), input.config_overrides.to_vec(), input.plugins_filter.to_vec());
  Some(crate::macros::blocking(move || reload_dev_specs(&cp, &bo, &eo, &pe, &ov, &pl), |e| crate::builder::bctx("reload dev specs task failed", e)).await)
}
async fn spawn_plugin_watchers(
  fs: &Fs, specs: &[ResolvedPluginBuild], fs_debounce_ms: u64, tx: &mpsc::Sender<DevWatchEvent>, overflow: &Arc<AtomicBool>,
) -> crate::builder::BuildResult<EnvWatchGuard> {
  let dirs: Vec<PathBuf> = specs.iter().map(|sp| sp.source_dir.clone()).collect();
  let canonicals = tokio::task::spawn_blocking(move || dirs.into_iter().map(|d| std::fs::canonicalize(&d).ok()).collect::<Vec<_>>())
    .await
    .map_err(|e| crate::builder::bctx("canonicalize plugin watch dirs task failed", e))?;
  let mut ws = EnvWatchGuard::new();
  for (sp, canon) in specs.iter().zip(canonicals) {
    if let Some(canon) = canon {
      let filter = crate::builder::try_source_watch_filter(sp.toolchain, sp.watch_extensions.clone(), sp.ignore_dirs.iter().cloned().collect(), &sp.watch_ignore)?;
      push_dir_watcher(&mut ws, fs, &canon, fs_debounce_ms, filter, (tx, overflow), DevWatchEvent::Plugin(sp.id.clone())).await;
    }
  }
  Ok(ws)
}
impl WatchReloadConfig {
  fn new(spec: WatchReloadSpec, fs: &Fs, fs_debounce_ms: u64, tx: &mpsc::Sender<DevWatchEvent>, overflow: &Arc<AtomicBool>, log_prefix: &'static str) -> Self {
    Self { spec, fs: fs.clone(), fs_debounce_ms, tx: tx.clone(), overflow: Arc::clone(overflow), log_prefix }
  }
  async fn reload_on_batch(&self, batch_items: &[DevWatchEvent], overflowed: bool, current_specs: &[ResolvedPluginBuild]) -> Option<ReloadedWatchSpecs> {
    match reload_dev_specs_with_env_on_watch_batch(batch_items, overflowed, self.spec.as_input()).await? {
      Ok((new_specs, env)) => {
        let (changed_any, changed) = diff_plugin_specs(current_specs, &new_specs);
        if !changed_any {
          return Some(ReloadedWatchSpecs { env, specs: None });
        }
        match spawn_plugin_watchers(&self.fs, &new_specs, self.fs_debounce_ms, &self.tx, &self.overflow).await {
          Ok(new_ws) => Some(ReloadedWatchSpecs { env, specs: Some((new_specs, new_ws, changed)) }),
          Err(e) => {
            eprintln!("{}: failed to update plugin watchers after config reload: {e}", self.log_prefix);
            Some(ReloadedWatchSpecs { env, specs: None })
          }
        }
      }
      Err(e) => {
        eprintln!("{}: failed to reload build specs from {}: {e}", self.log_prefix, self.spec.config_path);
        None
      }
    }
  }
}
