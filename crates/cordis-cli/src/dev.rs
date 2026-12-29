use crate::builder::{PluginBuildOutcome, ResolvedPluginBuild, build_all_plugins_with_signing_and_env};
use crate::cli::{CliOutputOptions, DevOptions};
#[cfg(not(feature = "hmr"))]
use crate::ensure;
use crate::env::{CliEnvResult, EnvLoadOptions, load_cli_env_for_config, resolve_base_process_env};
#[cfg(feature = "hmr")]
use crate::hmr::{HmrConfig, HmrHttpControl, HmrServerHandle, ReloadError, ReloadErrorPhase, ReloadEvent, WasmHmr};
#[cfg(feature = "hmr")]
use crate::include::Include;
use crate::runtime::{BootOptions, EnvWatchGuard, NativeRuntime, WatchBatch, WatchDebouncer, build_logger_async, flush_logger_async, next_debounced_batch, run_debounced_channel_loop};
use crate::signing::BuildRunOptions;
#[cfg(feature = "hmr")]
use crate::wasm_host::WasmPluginTable;
use cordis_core::lock::lock;
use cordis_fs::{Fs, LocalFs, WatchFilter, WatchOptions, non_empty_parent, parent_dir_or_dot, resolve_relative_path};
use cordis_integrity::MlDsa65Keypair;
#[cfg(feature = "server")]
use cordis_spec::value::ConfigValue;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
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
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DevServerUrls {
  pub local: String,
  pub network: Vec<String>,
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
type ReloadedWatchSpecs = (CliEnvResult, Option<(Vec<ResolvedPluginBuild>, EnvWatchGuard, Vec<ResolvedPluginBuild>)>);
struct WatchBatchReload {
  overflowed: bool,
  env: Option<CliEnvResult>,
  updated: Option<(Vec<ResolvedPluginBuild>, EnvWatchGuard, Vec<ResolvedPluginBuild>)>,
}
pub(crate) struct WatchReloadSpec {
  config_path: String,
  build: BuildRunOptions,
  env: EnvLoadOptions,
  base_process_env: BTreeMap<String, String>,
  config_overrides: Vec<(String, String)>,
  plugins: Vec<String>,
}
#[cfg(all(not(target_arch = "wasm32"), feature = "builder", feature = "hmr"))]
pub fn sync_hmr_wasm_plugins(hmr: &WasmHmr, plugins: &WasmPluginTable) {
  let active = plugins.all();
  let mut active_paths = HashSet::with_capacity(active.len());
  for p in active {
    active_paths.insert(std::fs::canonicalize(&p.path).unwrap_or_else(|_| p.path.clone()));
    (hmr.source_component_id(&p.path) != Some(p.component.id())).then(|| hmr.register_with_reload_context(&p.path, p.component, (*p.manifest).clone(), Some(p.observer), p.reload_context));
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
pub fn format_dev_server_urls(urls: &DevServerUrls) -> String {
  let mut lines = Vec::with_capacity(1 + urls.network.len().max(1));
  lines.push(format!("  Local:   {}", urls.local));
  if urls.network.is_empty() {
    lines.push("  Network: use --host to expose".to_owned());
  } else {
    for net in &urls.network {
      lines.push(format!("  Network: {net}"));
    }
  }
  lines.join("\n")
}
fn format_dev_shortcut_urls(server_urls: Option<&DevServerUrls>, hmr_url: Option<&str>) -> String {
  match server_urls {
    Some(urls) => format!("{}\n  HMR:     {}", format_dev_server_urls(urls), hmr_url.unwrap_or("disabled")),
    None => format_dev_urls(None, hmr_url),
  }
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
  prev.iter().for_each(|ps| prev_by_id.entry(ps.id.as_str()).or_default().push(ps));
  let changed: Vec<ResolvedPluginBuild> = next.iter().filter(|ns| !prev_by_id.get(ns.id.as_str()).is_some_and(|group| group.iter().any(|ps| plugin_build_eq(ps, ns)))).cloned().collect();
  (prev.len() != next.len() || !changed.is_empty(), changed)
}
async fn refresh_dev_trust_keys(
  allow_unsigned_wasm: bool, key: Option<Arc<cordis_integrity::MlDsa65SecretKey>>, specs: Vec<ResolvedPluginBuild>,
) -> crate::builder::BuildResult<Vec<cordis_integrity::MlDsa65PublicKey>> {
  let false = allow_unsigned_wasm else { return Ok(Vec::new()) };
  crate::blocking(move || crate::builder::collect_build_trust_keys(key.as_deref(), &specs), |e| crate::builder::bctx("load plugin signing public keys task failed", e)).await
}
pub fn browser_open_command(url: &str) -> (&'static str, Vec<String>) {
  #[cfg(target_os = "macos")]
  return ("open", vec![url.to_owned()]);
  #[cfg(target_os = "windows")]
  return ("rundll32.exe", vec!["url.dll,FileProtocolHandler".into(), url.to_owned()]);
  #[cfg(not(any(target_arch = "wasm32", target_os = "macos", target_os = "windows")))]
  ("xdg-open", vec![url.to_owned()])
}
#[doc(hidden)]
pub const fn dev_watch_max_pending(spec_count: usize) -> usize {
  spec_count.saturating_add(2)
}
fn dev_watch_debouncer(win: Duration, spec_count: usize) -> WatchDebouncer<DevWatchEvent> {
  WatchDebouncer::with_limits(win, win.saturating_mul(4), dev_watch_max_pending(spec_count))
}
pub fn resolve_dev_open_url(base_url: &str, open_path: Option<&str>) -> Result<String, String> {
  let base = Url::parse(base_url).map_err(|e| format!("invalid dev server URL `{base_url}`: {e}"))?;
  crate::ensure(matches!(base.scheme(), "http" | "https"), || format!("invalid dev server URL `{base_url}`: only http and https URLs are supported"))?;
  let Some(raw) = open_path else { return Ok(base.into()) };
  let trimmed = crate::cli::validate_open_path(raw)?;
  let false = trimmed.is_empty() else { return Ok(base.into()) };
  let inv = |msg: &str| format!("invalid `--open` path `{raw}`: {msg}");
  let joined = base.join(trimmed).map_err(|e| inv(&e.to_string()))?;
  crate::ensure(matches!(joined.scheme(), "http" | "https") && (joined.origin(), joined.username(), joined.password()) == (base.origin(), base.username(), base.password()), || {
    inv("resolved URL must stay on the dev server origin")
  })?;
  Ok(joined.into())
}
fn clear_terminal_screen() {
  let _ = std::io::Write::write_all(&mut std::io::stdout(), b"\x1b[2J\x1b[H").and_then(|_| std::io::Write::flush(&mut std::io::stdout()));
}
fn maybe_clear_dev_screen(clear_screen: bool, output: CliOutputOptions) {
  (clear_screen && !output.quiet && std::io::IsTerminal::is_terminal(&std::io::stdout())).then(clear_terminal_screen);
}
fn open_dev_browser(base_url: Option<&str>, open_path: Option<&str>) {
  let Some(base) = base_url else { return println!("cordis dev: no active server or HMR URL to open") };
  match resolve_dev_open_url(base, open_path) {
    Ok(url) => {
      let (prog, args) = browser_open_command(&url);
      let res = tokio::process::Command::new(prog).args(&args).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn();
      _ = res.inspect_err(|e| eprintln!("cordis dev: failed to open `{url}` with `{prog}`: {e}"));
    }
    Err(e) => eprintln!("cordis dev: {e}"),
  }
}
pub async fn run_dev(mut opts: DevOptions, exec: DevExec<'_>, shutdown: impl std::future::Future<Output = ()>) -> crate::builder::BuildResult<i32> {
  let base_dir = opts.config.base_url.as_ref().map_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")), PathBuf::from);
  let cfg_path = resolve_relative_path(&base_dir, &opts.config.path);
  let cfg_dir = non_empty_parent(&cfg_path).unwrap_or(&base_dir).to_path_buf();
  let cfg_path_str = cfg_path.to_string_lossy().into_owned();
  let base_process_env = resolve_base_process_env(exec.process_env, exec.cli_env);
  let mut current_env = if let Some(e) = exec.cli_env { e.clone() } else { crate::builder::load_env_async(&cfg_path_str, &opts.env, Some(&base_process_env)).await? };
  let (output, ready) = (exec.output, exec.ready);
  let shortcut_rx =
    exec.shortcut_rx.or_else(|| (exec.enable_tty_shortcuts && should_enable_dev_shortcuts(std::io::IsTerminal::is_terminal(&std::io::stdin()), output.quiet)).then(spawn_tty_shortcut_reader));
  #[cfg(not(feature = "hmr"))]
  ensure(!opts.hmr_port_explicit, || {
    crate::builder::bmsg(format!("`--hmr-port {}` requires the `hmr` feature, which is not enabled in this build; rebuild with `--features hmr` or `--features full-services`", opts.hmr_port))
  })?;
  _ = (opts.config.apply_output_log_level(output), opts.config.mode = opts.config.mode.or_else(|| Some(current_env.mode.clone())));
  let (mut specs, mut key) = crate::builder::prepare_builds_async(&cfg_path_str, &opts.build, &current_env, opts.config.env.env_prefix.as_deref(), &opts.config.config_overrides).await?;
  if !opts.plugins.is_empty() {
    let selected = crate::builder::select_plugin_ids(&specs, &opts.plugins, &cfg_path_str)?;
    if !opts.config.allow_unsigned_wasm {
      let (specs_check, selected_owned, cfg_check) = (specs.clone(), selected.iter().map(|s| (*s).to_owned()).collect::<HashSet<_>>(), opts.config.clone());
      crate::blocking(
        move || crate::builder::check_unselected_signed(&specs_check, &selected_owned.iter().map(String::as_str).collect(), &cfg_check),
        |e| crate::builder::bctx("verify unselected plugin signatures task failed", e),
      )
      .await?;
    }
    specs.retain(|s| selected.contains(s.id.as_str()));
  }
  if !opts.config.allow_unsigned_wasm && key.is_none() {
    let kp = crate::blocking(
      || MlDsa65Keypair::generate().map_err(|e| crate::builder::bctx("generate ephemeral dev signing key", e)),
      |e| crate::builder::bctx("generate ephemeral dev signing key task failed", e),
    )
    .await?;
    key = Some(Arc::new(kp.secret_key().clone()));
  }
  let (mut extra_trust_keys, win) = (refresh_dev_trust_keys(opts.config.allow_unsigned_wasm, key.clone(), specs.clone()).await?, Duration::from_millis(opts.debounce_ms.max(10)));
  let max_wait = win.saturating_mul(4);
  let DevWatchContext { fs, _fs_mount, tx, mut rx, overflow, fs_debounce_ms, mut plugin_ws, config_ws } = start_watch_context(&specs, &cfg_path_str, opts.debounce_ms).await?;
  let reload_spec = Arc::new(WatchReloadSpec::new(cfg_path_str, opts.build.clone(), opts.config.env.clone(), base_process_env.clone(), opts.config.config_overrides.clone(), opts.plugins.clone()));
  tokio::pin!(shutdown);
  if !opts.skip_build && !specs.is_empty() {
    let sum = build_all_plugins_with_signing_and_env(&specs, opts.build.jobs, key.clone(), Some(current_env.loaded.env.as_map())).await;
    crate::builder::print_build_summary_with_output(&sum, output);
    if !sum.all_succeeded() {
      let mut failed: HashSet<String> = sum.outcomes.iter().zip(specs.iter()).filter(|&(o, _)| matches!(o, PluginBuildOutcome::Failed { .. })).map(|(_, sp)| sp.id.clone()).collect();
      eprintln!("cordis dev: initial build failed; watching for source changes before booting runtime...");
      let mut deb = dev_watch_debouncer(win, specs.len());
      while !failed.is_empty() {
        let Some(batch) = (tokio::select! { () = &mut shutdown => None, b = next_debounced_batch(&mut rx, &overflow, &mut deb) => b }) else { return Ok(1) };
        let mut reloaded = reload_watch_batch(&reload_spec, &batch, &specs, (&fs, fs_debounce_ms, &tx, &overflow), "cordis dev").await;
        let env_changed = reloaded.env.take().is_some_and(|env| {
          let changed = env.loaded.env != current_env.loaded.env;
          current_env = env;
          changed
        });
        let force_all = reloaded.updated.is_some() || env_changed;
        let (specs_updated, rebuild) = reloaded.apply(&mut specs, &mut plugin_ws, &batch.items, force_all, Some(&failed));
        if specs_updated {
          extra_trust_keys = refresh_dev_trust_keys(opts.config.allow_unsigned_wasm, key.clone(), specs.clone())
            .await
            .unwrap_or_else(|e| (eprintln!("cordis dev: failed to refresh dev trust keys after config reload: {e}"), Vec::new()).1);
          failed = specs.iter().map(|sp| sp.id.clone()).collect();
          let false = specs.is_empty() else { break };
        }
        let false = rebuild.is_empty() else { continue };
        let rsum = rebuild_dev_plugins(&rebuild, opts.build.jobs, key.clone(), current_env.loaded.env.as_map(), opts.clear_screen, output).await;
        rebuild.iter().zip(rsum.outcomes.iter()).for_each(|(sp, o)| _ = if matches!(o, PluginBuildOutcome::Success(_)) { failed.remove(&sp.id) } else { failed.insert(sp.id.clone()) });
      }
    }
  }
  let svc = build_logger_async(&opts.config).await.map_err(crate::builder::bmsg)?;
  let boot = BootOptions { preloaded_env: Some(&current_env), base_process_env: Some(&base_process_env), extra_trust_keys: &extra_trust_keys, port_fallback: Some(!opts.strict_port) };
  let rt = match NativeRuntime::boot(&opts.config, &svc.logger("cordis"), boot).await {
    Ok(rt) => rt,
    Err(e) => return (flush_logger_async(svc).await, Err(crate::builder::bmsg(e))).1,
  };
  #[cfg(feature = "hmr")]
  let (hmr, hmr_server) = if !opts.no_hmr {
    let hmr = WasmHmr::new(rt.ctx().clone(), rt.wasm_loader().clone(), HmrConfig { debounce: win, max_wait, ..Default::default() });
    #[cfg(feature = "template")]
    hmr.bind_template_registry(rt.template_services());
    let hmr_dirs = collect_hmr_extra_dirs(
      &cfg_dir,
      #[cfg(feature = "template")]
      rt.template_services(),
    );
    sync_hmr_wasm_plugins_async(&hmr, rt.include(), &fs, &hmr_dirs).await;
    let srv = match HmrHttpControl::try_new(hmr.clone()).map_err(crate::builder::bmsg) {
      Ok(ctrl) => HmrServerHandle::start_with_port_fallback(opts.hmr_port, opts.strict_port, ctrl).await.map_err(crate::builder::bmsg),
      Err(e) => Err(e),
    };
    let Ok(srv) = srv else { return (_ = (hmr.dispose(), rt.shutdown().await, flush_logger_async(svc).await), srv.map(|_| 0)).1 };
    if !opts.strict_port && opts.hmr_port > 0 && srv.addr().port() != opts.hmr_port && !output.quiet {
      eprintln!("cordis dev: HMR port {} is in use, trying another one: {}", opts.hmr_port, srv.addr().port());
    }
    (!output.quiet).then(|| println!("HMR server listening on http://{}", srv.addr()));
    (Some(hmr), Some(srv))
  } else {
    (None, None)
  };
  #[cfg(not(feature = "hmr"))]
  (!opts.no_hmr).then(|| eprintln!("cordis dev warning: HMR is unavailable in this build (missing `hmr` feature); rebuild with `--features hmr` or `--features full-services` to enable hot reload"));
  #[cfg(feature = "hmr")]
  let (hmr_url, hmr_fallback) = (hmr_server.as_ref().map(|srv| format!("http://{}", srv.addr())), "disabled");
  #[cfg(not(feature = "hmr"))]
  let (hmr_url, hmr_fallback): (Option<String>, &str) = (None, if opts.no_hmr { "disabled" } else { "unavailable" });
  let (hmr_status, active_mode) = (hmr_url.as_deref().unwrap_or(hmr_fallback), opts.config.mode.as_deref().unwrap_or(&current_env.mode));
  maybe_clear_dev_screen(opts.clear_screen, output);
  if !output.quiet {
    let banner = format_dev_readiness_banner(active_mode, &opts.config.path, hmr_status, specs.len());
    println!("{}", if output.color.should_color_stdout() { banner.replacen("cordis dev ready", "\x1b[32mcordis dev ready\x1b[0m", 1) } else { banner });
    if let Some(urls) = active_dev_server_urls(&rt) {
      println!("{}", format_dev_server_urls(&urls));
    }
    shortcut_rx.is_some().then(|| println!("press h + enter to show help"));
  }
  let open_url = |rt: &NativeRuntime| active_dev_server_url(rt).or_else(|| hmr_url.clone());
  opts.open.as_deref().into_iter().for_each(|p| open_dev_browser(open_url(&rt).as_deref(), Some(p)));
  let (has_runtime_env_watch, bg_state) = (rt.env_watch_count() > 0, Arc::new(std::sync::Mutex::new((specs, plugin_ws, Arc::new(current_env.loaded.env.as_map().clone())))));
  let (bg_state_main, kc, jobs, live_env, initial_len, ov_task) = (Arc::clone(&bg_state), key, opts.build.jobs, rt.live_env(), dev_watch_max_pending(lock(&bg_state).0.len()), Arc::clone(&overflow));
  let (wasm_loader_bg, trust_keys_bg, allow_unsigned_bg) = (rt.wasm_loader().clone(), opts.config.trust_keys.clone(), opts.config.allow_unsigned_wasm);
  let (base_dir_bg, cfg_dir_bg) = (base_dir, cfg_dir);
  #[cfg(feature = "hmr")]
  let reload_sync_task = hmr.as_ref().map(|hmr_ref| {
    let (hmr_sub, include_sub, fs_sub, cfg_dir_sub, mut reload_rx) = (hmr_ref.clone(), rt.include().clone(), fs.clone(), cfg_dir_bg.clone(), rt.include().subscribe_reload());
    #[cfg(feature = "template")]
    let tpl_sub = rt.template_services().clone();
    tokio::spawn(async move {
      while reload_rx.changed().await.is_ok() {
        _ = include_sub.settle().await;
        let extra = collect_hmr_extra_dirs(
          &cfg_dir_sub, #[cfg(feature = "template")]
          &tpl_sub,
        );
        sync_hmr_wasm_plugins_async(&hmr_sub, &include_sub, &fs_sub, &extra).await;
      }
    })
  });
  #[cfg(feature = "hmr")]
  let (hmr_bg, include_bg) = (hmr.clone(), rt.include().clone());
  #[cfg(all(feature = "hmr", feature = "template"))]
  let tpl_bg = rt.template_services().clone();
  #[cfg(feature = "hmr")]
  let cfg_dir_main = cfg_dir_bg.clone();
  #[cfg(not(feature = "hmr"))]
  let no_hmr_bg = opts.no_hmr;
  let (clear_screen_bg, fs_bg, tx_bg, ov_bg) = (opts.clear_screen, fs.clone(), tx.clone(), Arc::clone(&overflow));
  let task = tokio::spawn(async move {
    let deb = WatchDebouncer::with_limits(win, max_wait, initial_len);
    run_debounced_channel_loop(rx, ov_task, deb, move |batch| {
      let (bg_state, reload_spec, kc, live_env, fs_bg, tx_bg, ov_bg) =
        (Arc::clone(&bg_state), Arc::clone(&reload_spec), kc.clone(), live_env.clone(), fs_bg.clone(), tx_bg.clone(), Arc::clone(&ov_bg));
      let (wasm_loader_bg, trust_keys_bg, base_dir_bg, cfg_dir_bg) = (wasm_loader_bg.clone(), trust_keys_bg.clone(), base_dir_bg.clone(), cfg_dir_bg.clone());
      #[cfg(feature = "hmr")]
      let (hmr_bg, include_bg) = (hmr_bg.clone(), include_bg.clone());
      #[cfg(all(feature = "hmr", feature = "template"))]
      let tpl_bg = tpl_bg.clone();
      async move {
        let cur_specs = lock(&bg_state).0.clone();
        let mut reloaded = reload_watch_batch(&reload_spec, &batch, &cur_specs, (&fs_bg, fs_debounce_ms, &tx_bg, &ov_bg), "cordis dev").await;
        let reloaded_env_map = reloaded.env.take().map(|env| Arc::new(env.loaded.env.as_map().clone()));
        let (dirty, updated_specs) = {
          let mut guard = lock(&bg_state);
          if let Some(ref next_env) = reloaded_env_map {
            guard.2 = Arc::clone(next_env);
          }
          let (specs_ref, ws_ref, _) = &mut *guard;
          let (specs_updated, dirty) = reloaded.apply(specs_ref, ws_ref, &batch.items, false, None);
          (dirty, (specs_updated && !allow_unsigned_bg).then(|| specs_ref.clone()))
        };
        if let Some(new_specs) = updated_specs {
          let res: crate::builder::BuildResult<_> = async {
            let extra = refresh_dev_trust_keys(false, kc.clone(), new_specs).await?;
            let (tk, bd, cd) = (trust_keys_bg.clone(), base_dir_bg.clone(), cfg_dir_bg.clone());
            crate::blocking(
              move || crate::runtime::build_runtime_trust_store(&tk, &extra, Some(&bd), Some(&cd)).map_err(crate::builder::bmsg),
              |e| crate::builder::bctx("refresh dev trust store task failed", e),
            )
            .await
          }
          .await;
          match res {
            Ok(store) => wasm_loader_bg.replace_trust_store(store.unwrap_or_default()),
            Err(e) => eprintln!("cordis dev: failed to refresh dev trust store after config reload: {e}"),
          }
        }
        if !dirty.is_empty() {
          let build_env = reloaded_env_map.unwrap_or_else(|| if has_runtime_env_watch { live_env.snapshot() } else { Arc::clone(&lock(&bg_state).2) });
          let sum = rebuild_dev_plugins(&dirty, jobs, kc, build_env.as_ref(), clear_screen_bg, output).await;
          #[cfg(feature = "hmr")]
          if let Some(ref hmr_bg) = hmr_bg {
            let mut rebuilt = Vec::new();
            for (o, sp) in sum.outcomes.iter().zip(dirty.iter()) {
              match o {
                PluginBuildOutcome::Success(s) => rebuilt.push(s.output_path.to_string_lossy().into_owned()),
                PluginBuildOutcome::Failed { id, error } => {
                  let out_path = sp.output_path.clone();
                  let path =
                    tokio::task::spawn_blocking(move || std::fs::canonicalize(&out_path)).await.ok().and_then(Result::ok).unwrap_or_else(|| sp.output_path.clone()).to_string_lossy().into_owned();
                  let ev = hmr_bg.publish_event(ReloadEvent::Failed {
                    path: path.clone(),
                    error: ReloadError { phase: ReloadErrorPhase::Compile, plugin_name: id.clone(), path, message: error.to_string(), fiber_ids: vec![] },
                  });
                  log_hmr_reload_events(std::slice::from_ref(&ev.event), output);
                }
              }
            }
            if !rebuilt.is_empty() {
              let extra = collect_hmr_extra_dirs(
                &cfg_dir_bg, #[cfg(feature = "template")]
                &tpl_bg,
              );
              sync_and_reload_hmr(hmr_bg, &include_bg, &fs_bg, &extra, &rebuilt, output).await;
            }
          }
          #[cfg(not(feature = "hmr"))]
          (!no_hmr_bg && sum.outcomes.iter().any(|o| matches!(o, PluginBuildOutcome::Success(_)))).then(|| {
            eprintln!("cordis dev warning: plugin(s) rebuilt, but HMR is unavailable in this build (missing `hmr` feature); restart `cordis` to apply changes or rebuild with `--features hmr`")
          });
        }
        true
      }
    })
    .await;
  });
  ready.into_iter().for_each(|tx| _ = tx.send(()));
  if let Some(mut sc_rx) = shortcut_rx {
    loop {
      tokio::select! {
        () = &mut shutdown => break,
        ev = sc_rx.recv() => match ev {
          Some(DevShortcut::Help) => println!("{}", format_dev_shortcut_help()),
          Some(DevShortcut::ShowUrls) => println!("{}", format_dev_shortcut_urls(active_dev_server_urls(&rt).as_ref(), hmr_url.as_deref())),
          Some(DevShortcut::ClearScreen) => clear_terminal_screen(),
          Some(DevShortcut::OpenBrowser) => open_dev_browser(open_url(&rt).as_deref(), opts.open.as_deref()),
          Some(DevShortcut::Rebuild) => {
            (!output.quiet).then(|| println!("cordis dev: triggering full rebuild and HMR reload..."));
            if !lock(&bg_state_main).0.is_empty() {
              if let Err(mpsc::error::TrySendError::Full(_)) = tx.try_send(DevWatchEvent::RebuildAll) { overflow.store(true, Ordering::Release); }
            } else {
              #[cfg(feature = "hmr")]
              if let Some(ref hmr) = hmr {
                let paths: Vec<_> = rt.include().wasm_plugins().all().into_iter().map(|p| p.path.to_string_lossy().into_owned()).collect();
                if !paths.is_empty() {
                  let extra = collect_hmr_extra_dirs(
                    &cfg_dir_main,
                    #[cfg(feature = "template")]
                    rt.template_services(),
                  );
                  sync_and_reload_hmr(hmr, rt.include(), &fs, &extra, &paths, output).await;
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
  _ = (task.abort(), task.await);
  drop(config_ws);
  #[cfg(feature = "hmr")]
  {
    if let Some(sub_task) = reload_sync_task {
      _ = (sub_task.abort(), sub_task.await);
    }
    if let Some(srv) = hmr_server {
      srv.shutdown().await;
    }
    hmr.into_iter().for_each(|h| h.dispose());
  }
  _ = (rt.shutdown().await, flush_logger_async(svc).await);
  Ok(0)
}
#[cfg(feature = "hmr")]
fn collect_hmr_extra_dirs(cfg_dir: &Path, #[cfg(feature = "template")] tpl_services: &crate::runtime::TemplateServiceRegistry) -> Vec<PathBuf> {
  #[cfg(feature = "template")]
  {
    std::iter::once(cfg_dir.to_path_buf()).chain(tpl_services.root_dirs()).collect()
  }
  #[cfg(not(feature = "template"))]
  {
    vec![cfg_dir.to_path_buf()]
  }
}
#[cfg(feature = "hmr")]
async fn sync_and_reload_hmr(hmr: &WasmHmr, include: &Include, fs: &Fs, extra_dirs: &[PathBuf], paths: &[String], output: CliOutputOptions) {
  _ = (sync_hmr_wasm_plugins_async(hmr, include, fs, extra_dirs).await, log_hmr_reload_events(&hmr.reload_paths(paths).await, output));
}
#[cfg(feature = "hmr")]
fn log_hmr_reload_events(events: &[ReloadEvent], output: CliOutputOptions) {
  let (c_out, c_err) = (output.color.should_color_stdout(), output.color.should_color_stderr());
  events.iter().filter_map(format_hmr_reload_event).for_each(|(is_err, line)| {
    if is_err {
      eprintln!("{}", if c_err { format!("\x1b[1;31m{line}\x1b[0m") } else { line })
    } else if !output.quiet {
      println!("{}", if c_out { format!("\x1b[32m{line}\x1b[0m") } else { line })
    }
  });
}
#[cfg(feature = "hmr")]
async fn sync_hmr_wasm_plugins_async(hmr: &WasmHmr, include: &Include, fs: &Fs, extra_dirs: &[PathBuf]) {
  let (plugins, hmr_b) = (include.wasm_plugins(), hmr.clone());
  let plugins_b = plugins.clone();
  _ = tokio::task::spawn_blocking(move || sync_hmr_wasm_plugins(&hmr_b, &plugins_b)).await;
  let raw_dirs: Vec<PathBuf> = extra_dirs.iter().cloned().chain(plugins.all().into_iter().filter_map(|p| non_empty_parent(&p.path).map(Path::to_path_buf))).collect();
  let false = raw_dirs.is_empty() else { return };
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
fn is_routable_lan_ip(ip: std::net::IpAddr) -> bool {
  match ip {
    std::net::IpAddr::V4(v4) => !v4.is_loopback() && !v4.is_unspecified() && !v4.is_link_local(),
    std::net::IpAddr::V6(v6) => !v6.is_loopback() && !v6.is_unspecified() && !v6.is_unicast_link_local(),
  }
}
fn format_host_port_url(scheme: &str, host: &str, port: u16) -> String {
  let display = if host.contains(':') && !host.starts_with('[') { format!("[{host}]") } else { host.to_owned() };
  format!("{scheme}://{display}:{port}")
}
pub fn resolve_dev_server_urls_with_lan_ips(host: &str, tls: bool, port: u16, lan_ips: &[std::net::IpAddr]) -> DevServerUrls {
  let scheme = if tls { "https" } else { "http" };
  let trimmed = host.trim();
  let host = if trimmed.is_empty() { "127.0.0.1" } else { trimmed };
  let (local, accept_v4, accept_v6) = match host {
    "0.0.0.0" => (format!("{scheme}://127.0.0.1:{port}"), true, false),
    "::" | "[::]" => (format!("{scheme}://[::1]:{port}"), true, true),
    h => (format_host_port_url(scheme, h, port), false, false),
  };
  let mut network = Vec::new();
  if accept_v4 || accept_v6 {
    for &ip in lan_ips {
      if is_routable_lan_ip(ip) && ((accept_v4 && ip.is_ipv4()) || (accept_v6 && ip.is_ipv6())) {
        let url = format_host_port_url(scheme, &ip.to_string(), port);
        if !network.contains(&url) {
          network.push(url);
        }
      }
    }
  }
  DevServerUrls { local, network }
}
#[cfg(feature = "server")]
fn detect_lan_ips(v4: bool, v6: bool) -> Vec<std::net::IpAddr> {
  let mut ips = Vec::new();
  let mut probe = |bind: &str, target: &str| {
    if let Ok(sock) = std::net::UdpSocket::bind(bind)
      && sock.connect(target).is_ok()
      && let Ok(addr) = sock.local_addr()
      && is_routable_lan_ip(addr.ip())
      && !ips.contains(&addr.ip())
    {
      ips.push(addr.ip());
    }
  };
  if v4 {
    probe("0.0.0.0:0", "192.0.2.1:80");
  }
  if v6 {
    probe("[::]:0", "[2001:db8::1]:80");
  }
  ips
}
#[cfg(feature = "server")]
fn server_host_and_tls_from_tree(tree: &[ConfigValue]) -> (String, bool) {
  let mut cfg: Option<ConfigValue> = None;
  for item in tree {
    if crate::wasm_host::walk_config_objects(item, &["plugins"], &mut |decl, _, disabled| {
      if !disabled && decl.spec_name() == Some("@cordisjs/server") {
        cfg = decl.get("config").cloned();
        Err(())
      } else {
        Ok(())
      }
    })
    .is_err()
    {
      break;
    }
  }
  let host = cfg.as_ref().and_then(|c| c.get("host")).and_then(|v| v.as_str()).map(str::trim).filter(|s| !s.is_empty()).unwrap_or("127.0.0.1").to_owned();
  let tls = cfg.as_ref().and_then(|c| c.get("tls")).is_some_and(|v| !matches!(v, ConfigValue::Null));
  (host, tls)
}
#[cfg(feature = "server")]
fn resolve_dev_server_urls_inner(tree: &[ConfigValue], port: u16, probe_lan: bool) -> DevServerUrls {
  let (host, tls) = server_host_and_tls_from_tree(tree);
  let lan_ips = match (probe_lan, host.as_str()) {
    (true, "0.0.0.0") => detect_lan_ips(true, false),
    (true, "::" | "[::]") => detect_lan_ips(true, true),
    _ => Vec::new(),
  };
  resolve_dev_server_urls_with_lan_ips(&host, tls, port, &lan_ips)
}
#[cfg(feature = "server")]
pub fn resolve_dev_server_urls_from_tree(tree: &[ConfigValue], port: u16) -> DevServerUrls {
  resolve_dev_server_urls_inner(tree, port, true)
}
#[cfg(feature = "server")]
#[doc(hidden)]
pub fn resolve_dev_server_url_from_tree(tree: &[ConfigValue], port: u16) -> String {
  resolve_dev_server_urls_inner(tree, port, false).local
}
fn active_dev_server_urls_inner(rt: &NativeRuntime, probe_lan: bool) -> Option<DevServerUrls> {
  #[cfg(feature = "server")]
  {
    let srv = rt.ctx().get_named::<cordis_server::Server>("std:server")?;
    Some(resolve_dev_server_urls_inner(&rt.include().effective_tree(), srv.port(), probe_lan))
  }
  #[cfg(not(feature = "server"))]
  {
    let _ = (rt, probe_lan);
    None
  }
}
fn active_dev_server_urls(rt: &NativeRuntime) -> Option<DevServerUrls> {
  active_dev_server_urls_inner(rt, true)
}
fn active_dev_server_url(rt: &NativeRuntime) -> Option<String> {
  active_dev_server_urls_inner(rt, false).map(|u| u.local)
}
fn spawn_tty_shortcut_reader() -> mpsc::Receiver<DevShortcut> {
  let (tx, rx) = mpsc::channel(16);
  _ = std::thread::Builder::new().name("cordis-dev-tty".into()).spawn(move || {
    use std::io::BufRead;
    let (stdin, mut line) = (std::io::stdin(), String::new());
    let mut locked = stdin.lock();
    while locked.read_line(&mut line).is_ok_and(|n| n > 0) {
      let false = parse_dev_shortcut(&line).is_some_and(|sc| tx.blocking_send(sc).is_err()) else { break };
      line.clear();
    }
  });
  rx
}
async fn start_watch_context(specs: &[ResolvedPluginBuild], config_path: &str, debounce_ms: u64) -> crate::builder::BuildResult<DevWatchContext> {
  let fs = Fs::new();
  let (_fs_mount, (tx, rx), overflow, fs_debounce_ms) = (
    fs.mount("file:", Arc::new(LocalFs::new())).map_err(crate::builder::bmsg)?,
    mpsc::channel::<DevWatchEvent>(specs.len().saturating_mul(4).clamp(64, 1024)),
    Arc::new(AtomicBool::new(false)),
    (debounce_ms / 4).clamp(10, 40),
  );
  let (plugin_ws, config_ws) = (spawn_plugin_watchers(&fs, specs, fs_debounce_ms, &tx, &overflow).await?, spawn_config_watcher(&fs, config_path, fs_debounce_ms, &tx, &overflow).await);
  Ok(DevWatchContext { fs, _fs_mount, tx, rx, overflow, fs_debounce_ms, plugin_ws, config_ws })
}
pub(crate) async fn run_build_watch_loop<F, Fut>(
  specs: &mut Vec<ResolvedPluginBuild>, current_env: &mut CliEnvResult, spec: WatchReloadSpec, debounce_ms: u64, shutdown: impl std::future::Future<Output = ()>, mut on_dirty: F,
) -> crate::builder::BuildResult<()>
where
  F: FnMut(Vec<ResolvedPluginBuild>, BTreeMap<String, String>) -> Fut,
  Fut: std::future::Future<Output = crate::builder::BuildResult<()>>,
{
  let (win, mut wctx) = (Duration::from_millis(debounce_ms.max(10)), start_watch_context(specs, &spec.config_path, debounce_ms).await?);
  let mut deb = dev_watch_debouncer(win, specs.len());
  tokio::pin!(shutdown);
  while let Some(batch) = tokio::select! { () = &mut shutdown => None, b = next_debounced_batch(&mut wctx.rx, &wctx.overflow, &mut deb) => b } {
    let mut reloaded = reload_watch_batch(&spec, &batch, specs, (&wctx.fs, wctx.fs_debounce_ms, &wctx.tx, &wctx.overflow), "cordis build --watch").await;
    if let Some(env) = reloaded.env.take() {
      *current_env = env;
    }
    let (_, dirty) = reloaded.apply(specs, &mut wctx.plugin_ws, &batch.items, false, None);
    if !dirty.is_empty() {
      on_dirty(dirty, current_env.loaded.env.as_map().clone()).await?;
    }
  }
  Ok(())
}
async fn reload_watch_batch(
  reload_spec: &WatchReloadSpec, batch: &WatchBatch<DevWatchEvent>, current_specs: &[ResolvedPluginBuild], sink: (&Fs, u64, &mpsc::Sender<DevWatchEvent>, &Arc<AtomicBool>), log_prefix: &'static str,
) -> WatchBatchReload {
  let overflowed = batch.overflowed || sink.3.swap(false, Ordering::AcqRel);
  let (env, updated) = match reload_spec.reload_on_batch((&batch.items, overflowed), current_specs, sink, log_prefix).await {
    Some((env, updated)) => (Some(env), updated),
    None => (None, None),
  };
  WatchBatchReload { overflowed, env, updated }
}
impl WatchBatchReload {
  fn apply(
    &mut self, specs: &mut Vec<ResolvedPluginBuild>, plugin_ws: &mut EnvWatchGuard, items: &[DevWatchEvent], force_all: bool, extra_ids: Option<&HashSet<String>>,
  ) -> (bool, Vec<ResolvedPluginBuild>) {
    let mut dirty = Vec::new();
    let specs_updated = if let Some((new_specs, new_ws, changed)) = self.updated.take() {
      (*specs, *plugin_ws) = (new_specs, new_ws);
      if !force_all {
        dirty.extend(changed);
      }
      true
    } else {
      false
    };
    collect_dirty_specs(specs, items, self.overflowed, force_all, extra_ids, &mut dirty);
    (specs_updated, dirty)
  }
}
async fn rebuild_dev_plugins(
  specs: &[ResolvedPluginBuild], jobs: Option<usize>, key: Option<Arc<cordis_integrity::MlDsa65SecretKey>>, env: &BTreeMap<String, String>, clear_screen: bool, output: CliOutputOptions,
) -> crate::builder::BuildSummary {
  let sum = build_all_plugins_with_signing_and_env(specs, jobs, key, Some(env)).await;
  _ = (maybe_clear_dev_screen(clear_screen, output), crate::builder::print_build_summary_with_output(&sum, output));
  sum
}
fn collect_dirty_specs(specs: &[ResolvedPluginBuild], items: &[DevWatchEvent], overflowed: bool, force_all: bool, extra_ids: Option<&HashSet<String>>, dirty: &mut Vec<ResolvedPluginBuild>) {
  let mut seen: HashSet<String> = dirty.iter().map(|d| d.id.clone()).collect();
  let mut push_unique = |sp: &ResolvedPluginBuild| _ = seen.insert(sp.id.clone()).then(|| dirty.push(sp.clone()));
  if force_all || overflowed || items.contains(&DevWatchEvent::RebuildAll) {
    specs.iter().for_each(push_unique);
  } else {
    let by_id: HashMap<&str, &ResolvedPluginBuild> = specs.iter().map(|sp| (sp.id.as_str(), sp)).collect();
    if let Some(extra) = extra_ids {
      specs.iter().filter(|sp| extra.contains(&sp.id)).for_each(&mut push_unique);
    }
    items.iter().filter_map(|ev| if let DevWatchEvent::Plugin(id) = ev { by_id.get(id.as_str()).copied() } else { None }).for_each(push_unique);
  }
}
fn plugin_build_eq(a: &ResolvedPluginBuild, b: &ResolvedPluginBuild) -> bool {
  a.world == b.world
    && a.watch == b.watch
    && a.allowed_crates == b.allowed_crates
    && (&a.id, &a.source_dir, a.toolchain, &a.sign_key_path, &a.watch_ignore, &a.ignore_dirs, &a.watch_extensions, &a.output_path, &a.artifact_path, &a.command_steps, &a.target, a.release)
      == (&b.id, &b.source_dir, b.toolchain, &b.sign_key_path, &b.watch_ignore, &b.ignore_dirs, &b.watch_extensions, &b.output_path, &b.artifact_path, &b.command_steps, &b.target, b.release)
}
impl WatchReloadSpec {
  pub(crate) fn new(
    config_path: String, build: BuildRunOptions, env: EnvLoadOptions, base_process_env: BTreeMap<String, String>, config_overrides: Vec<(String, String)>, plugins: Vec<String>,
  ) -> Self {
    Self { config_path, build, env, base_process_env, config_overrides, plugins }
  }
  async fn reload_on_batch(
    &self, (batch_items, overflowed): (&[DevWatchEvent], bool), current_specs: &[ResolvedPluginBuild], (fs, fs_debounce_ms, tx, ov): (&Fs, u64, &mpsc::Sender<DevWatchEvent>, &Arc<AtomicBool>),
    log_prefix: &'static str,
  ) -> Option<ReloadedWatchSpecs> {
    let input = DevSpecReloadInput {
      config_path: &self.config_path,
      build_opts: &self.build,
      env_opts: &self.env,
      base_process_env: &self.base_process_env,
      config_overrides: &self.config_overrides,
      plugins_filter: &self.plugins,
    };
    match reload_dev_specs_with_env_on_watch_batch(batch_items, overflowed, input).await? {
      Ok((new_specs, env)) => {
        let (changed_any, changed) = diff_plugin_specs(current_specs, &new_specs);
        let true = changed_any else { return Some((env, None)) };
        match spawn_plugin_watchers(fs, &new_specs, fs_debounce_ms, tx, ov).await {
          Ok(new_ws) => Some((env, Some((new_specs, new_ws, changed)))),
          Err(e) => (eprintln!("{log_prefix}: failed to update plugin watchers after config reload: {e}"), Some((env, None))).1,
        }
      }
      Err(e) => (eprintln!("{log_prefix}: failed to reload build specs from {}: {e}", self.config_path), None).1,
    }
  }
}
async fn push_dir_watcher(ws: &mut EnvWatchGuard, fs: &Fs, dir: &Path, opts: WatchOptions, sink: (&mpsc::Sender<DevWatchEvent>, &Arc<AtomicBool>), event: DevWatchEvent) {
  if let Ok(url) = Url::from_directory_path(dir)
    && let Ok(w) = fs.watch_async_with(url, opts).await
  {
    let (tx_i, ov_i) = (sink.0.clone(), Arc::clone(sink.1));
    let unsub = w.on_change(move |_| _ = matches!(tx_i.try_send(event.clone()), Err(mpsc::error::TrySendError::Full(_))).then(|| ov_i.store(true, Ordering::Release)));
    ws.push(w, unsub);
  }
}
async fn spawn_config_watcher(fs: &Fs, config_path: &str, fs_debounce_ms: u64, tx: &mpsc::Sender<DevWatchEvent>, overflow: &Arc<AtomicBool>) -> EnvWatchGuard {
  let (mut ws, cfg) = (EnvWatchGuard::new(), Path::new(config_path));
  let (file_name, stem, parent) =
    (cfg.file_name().and_then(|s| s.to_str()).unwrap_or("cordis.yml").to_owned(), cfg.file_stem().and_then(|s| s.to_str()).unwrap_or("cordis").to_owned(), parent_dir_or_dot(cfg).to_path_buf());
  if let Some(canon_dir) = tokio::task::spawn_blocking(move || std::fs::canonicalize(&parent).ok()).await.ok().flatten() {
    let filter = WatchFilter::Predicate(Arc::new(move |rel: &str, is_dir: bool| {
      !is_dir
        && !rel.contains(['/', '\\'])
        && (rel == file_name || (!stem.is_empty() && rel.strip_prefix(&stem).is_some_and(|r| r.starts_with('.') && (r.ends_with(".yml") || r.ends_with(".yaml") || r.ends_with(".json")))))
    }));
    let opts = WatchOptions { debounce_ms: Some(fs_debounce_ms), filter: Some(filter), recursive: false };
    push_dir_watcher(&mut ws, fs, &canon_dir, opts, (tx, overflow), DevWatchEvent::ConfigReload).await;
  }
  ws
}
async fn reload_dev_specs_with_env_on_watch_batch(
  batch_items: &[DevWatchEvent], overflowed: bool, input: DevSpecReloadInput<'_>,
) -> Option<crate::builder::BuildResult<(Vec<ResolvedPluginBuild>, CliEnvResult)>> {
  let true = (overflowed || batch_items.contains(&DevWatchEvent::ConfigReload)) else { return None };
  let (cp, bo, eo, pe, ov, pl) =
    (input.config_path.to_owned(), input.build_opts.clone(), input.env_opts.clone(), input.base_process_env.clone(), input.config_overrides.to_vec(), input.plugins_filter.to_vec());
  Some(
    crate::blocking(
      move || {
        let env_res = load_cli_env_for_config(&cp, &eo, Some(&pe)).map_err(|e| crate::builder::bctx("failed to load .env files", e))?;
        let (mut specs, _) = crate::builder::prepare_builds(&cp, &bo, &env_res, eo.env_prefix.as_deref(), &ov)?;
        if !pl.is_empty() {
          let selected = crate::builder::select_plugin_ids(&specs, &pl, &cp)?;
          specs.retain(|s| selected.contains(s.id.as_str()));
        }
        Ok((specs, env_res))
      },
      |e| crate::builder::bctx("reload dev specs task failed", e),
    )
    .await,
  )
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
    let Some(canon) = canon else { continue };
    let filter = crate::builder::try_source_watch_filter(sp.toolchain, &sp.watch, sp.watch_extensions.clone(), sp.ignore_dirs.iter().cloned().collect(), &sp.watch_ignore)?;
    let opts = WatchOptions { debounce_ms: Some(fs_debounce_ms), filter: Some(filter), recursive: true };
    push_dir_watcher(&mut ws, fs, &canon, opts, (tx, overflow), DevWatchEvent::Plugin(sp.id.clone())).await;
  }
  Ok(ws)
}
