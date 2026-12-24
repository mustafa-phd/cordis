//! Native WASM plugin builder, dev watch loop, and automatic WASM/CSS hot reload (HMR).

#[cfg(feature = "hmr")]
pub mod hmr {
  //! Automatic WASM plugin and CSS stylesheet hot reload for Cordis.
  pub use crate::hmr::http::{HMR_CLIENT_ROUTE, HMR_EVENTS_ROUTE, HMR_RELOAD_ROUTE, HMR_SESSION_COOKIE_NAME, HmrHttpControl, HmrServerHandle, JS_CONTENT_TYPE, loopback_bind_addr};
  pub use crate::hmr::{
    HmrConfig, HmrError, HmrReloadRequest, HmrReloadResponse, ReloadError, ReloadErrorPhase, ReloadEvent, WasmHmr, decode_postcard, encode_postcard, http, is_css_path, is_forbidden_native_extension,
    is_wasm_path, watcher,
  };
  pub use cordis_package_wasm::wire::services::server::POSTCARD_CONTENT_TYPE;
  pub use cordis_server::sse::SSE_CONTENT_TYPE;
}

#[cfg(feature = "builder")]
mod build_impl {
  use std::collections::{BTreeMap, HashSet};
  use std::fmt;
  use std::path::{Path, PathBuf};
  use std::sync::Arc;
  use std::sync::atomic::{AtomicBool, Ordering};
  use std::time::Duration;

  #[cfg(feature = "hmr")]
  use crate::builder::hmr::{HmrConfig, HmrHttpControl, HmrServerHandle, ReloadError, ReloadErrorPhase, ReloadEvent, WasmHmr};
  use crate::cli::env::loader::{CliEnvResult, load_cli_env_for_config_with_process_env};
  use crate::cli::{BuildOptions, CliOutputOptions, DevOptions};
  pub use crate::runtime::config::{BuildRunOptions, DEFAULT_IGNORED_WATCH_DIRS};
  use crate::runtime::config::{extract_plugin_builds, validate_secret_key_permissions};
  use crate::runtime::diagnostics::integrity::{load_secret_key, load_trust_store_from_paths};
  use crate::runtime::include::resolve_config_sync;
  use crate::runtime::worker::debouncer::{next_debounced_batch, run_debounced_channel_loop};
  use crate::runtime::worker::{NativeRuntime, WatchDebouncer, build_logger};
  #[cfg(feature = "hmr")]
  use cordis_fs::non_empty_parent;
  use cordis_fs::{Fs, LocalFs, WatchOptions, parent_dir_or_dot};
  use cordis_integrity::{MlDsa65Keypair, MlDsa65SecretKey};
  use cordis_package_wasm::{decode_wasm_envelope, verify_wasm_envelope, wasm_signature_sidecar_path};
  use tokio::sync::mpsc;
  use url::Url;

  type Result<T> = std::result::Result<T, BuildError>;
  pub use crate::builder_core::{
    BuildError, BuildSummary, PluginBuildOutcome, PluginBuildSuccess, ResolvedPluginBuild, atomic_write_wasm, build_all_plugins_with_signing_and_env, build_single_plugin_with_signing,
    build_single_plugin_with_signing_and_env, detect_plugin_toolchain, is_allowed_preset_compiler, matches_source_watch_path_with_filters, preset_build_steps, resolve_plugin_builds,
    resolve_plugin_toolchain, try_source_watch_filter, validate_polyglot_plugin_source, validate_rust_plugin_source,
  };

  type WatchHandle = (Arc<cordis_fs::Watcher>, Box<dyn FnOnce() + Send>);
  struct WatchHandles(Vec<WatchHandle>);
  impl Drop for WatchHandles {
    fn drop(&mut self) {
      for (w, unsub) in self.0.drain(..) {
        unsub();
        w.dispose();
      }
    }
  }

  fn bmsg(m: impl fmt::Display) -> BuildError {
    BuildError::Message(m.to_string())
  }
  fn bctx(ctx: &str, e: impl fmt::Display) -> BuildError {
    BuildError::Message(format!("{ctx}: {e}"))
  }

  fn prepare_builds(
    path: &str, opts: &BuildRunOptions, env: &CliEnvResult, env_prefix: Option<&str>, config_overrides: &[(String, String)],
  ) -> Result<(Vec<ResolvedPluginBuild>, Option<Arc<MlDsa65SecretKey>>)> {
    let p = Path::new(path);
    let resolved = resolve_config_sync(p, env, env_prefix, config_overrides).map_err(bmsg)?;
    let specs = resolve_plugin_builds(parent_dir_or_dot(p), &extract_plugin_builds(&resolved.value)?, opts)?;
    let key = opts
      .sign_key
      .as_deref()
      .map(|k| {
        let kp = Path::new(k);
        validate_secret_key_permissions(kp)?;
        load_secret_key(kp).map(Arc::new)
      })
      .transpose()
      .map_err(bmsg)?;
    Ok((specs, key))
  }

  #[cfg(feature = "hmr")]
  pub fn sync_hmr_wasm_plugins(hmr: &WasmHmr, plugins: &crate::runtime::include::WasmPluginTable) {
    for p in plugins.all() {
      if hmr.get_component(&p.path).is_none() {
        let _ = hmr.register_with_reload_context(&p.path, p.component, (*p.manifest).clone(), Some(p.observer), p.reload_context);
      }
    }
  }

  #[cfg(feature = "hmr")]
  pub fn format_hmr_reload_event(event: &ReloadEvent) -> Option<(bool, String)> {
    match event {
      ReloadEvent::Reloaded { path, plugin_name, replaced_fibers } => Some((false, format!("HMR reloaded {plugin_name} ({path}, {replaced_fibers} fiber(s))"))),
      ReloadEvent::Failed { path, error } => Some((true, format!("HMR reload failed [{:?}:{}] ({path}): {}", error.phase, error.plugin_name, error.message))),
      _ => None,
    }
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

  #[doc(hidden)]
  pub fn format_build_summary_lines(sum: &BuildSummary, quiet: bool, color_stdout: bool, color_stderr: bool) -> (Vec<String>, Vec<String>) {
    let (mut stdout_lines, mut stderr_lines) = (Vec::new(), Vec::new());
    for o in &sum.outcomes {
      match o {
        PluginBuildOutcome::Success(s) if !quiet => {
          let label = if color_stdout { "\x1b[32mBuilt\x1b[0m" } else { "Built" };
          stdout_lines.push(format!("{label} {} -> {} ({} bytes, {}ms{})", s.id, s.output_path.display(), s.bytes, s.duration_ms, if s.signed { ", signed" } else { "" }));
        }
        PluginBuildOutcome::Success(_) => {}
        PluginBuildOutcome::Failed { id, error } => {
          let label = if color_stderr { format!("\x1b[1;31mFailed to build {id}:\x1b[0m") } else { format!("Failed to build {id}:") };
          stderr_lines.push(format!("{label} {error}"));
        }
      }
    }
    (stdout_lines, stderr_lines)
  }

  fn print_build_summary_with_output(sum: &BuildSummary, output: CliOutputOptions) {
    let (stdout_lines, stderr_lines) = format_build_summary_lines(sum, output.quiet, output.color.should_color_stdout(), output.color.should_color_stderr());
    for line in stdout_lines {
      println!("{line}");
    }
    for line in stderr_lines {
      eprintln!("{line}");
    }
  }

  pub fn format_build_summary_json(sum: &BuildSummary) -> Result<String> {
    #[derive(serde::Serialize)]
    #[serde(tag = "status", rename_all = "lowercase")]
    enum Outcome<'a> {
      Success { id: &'a str, output_path: std::borrow::Cow<'a, str>, bytes: usize, duration_ms: u64, signed: bool },
      Failed { id: &'a str, error: String },
    }
    #[derive(serde::Serialize)]
    struct Summary<'a> {
      ok: bool,
      outcomes: Vec<Outcome<'a>>,
    }
    let outcomes = sum
      .outcomes
      .iter()
      .map(|o| match o {
        PluginBuildOutcome::Success(s) => Outcome::Success { id: &s.id, output_path: s.output_path.to_string_lossy(), bytes: s.bytes, duration_ms: s.duration_ms, signed: s.signed },
        PluginBuildOutcome::Failed { id, error } => Outcome::Failed { id, error: error.to_string() },
      })
      .collect();
    serde_json::to_string_pretty(&Summary { ok: sum.all_succeeded(), outcomes }).map_err(bmsg)
  }

  fn select_plugin_ids<'a>(specs: &[ResolvedPluginBuild], plugins: &'a [String], config_path: &str) -> Result<HashSet<&'a str>> {
    let available: HashSet<&str> = specs.iter().map(|s| s.id.as_str()).collect();
    let mut selected = HashSet::with_capacity(plugins.len());
    for raw in plugins {
      let id = raw.trim();
      if id.is_empty() {
        return Err(bmsg("`--plugin` filter cannot be empty"));
      }
      if !available.contains(id) {
        let mut known: Vec<&str> = available.iter().copied().collect();
        known.sort_unstable();
        return Err(bmsg(format!("unknown plugin `{id}` in `{config_path}` (configured: {})", if known.is_empty() { "<none>".to_owned() } else { known.join(", ") })));
      }
      selected.insert(id);
    }
    Ok(selected)
  }

  pub async fn run_build(opts: &BuildOptions, env_map: &BTreeMap<String, String>) -> Result<i32> {
    let (path, env_opts, env_map_owned) = (opts.path.clone(), opts.env.clone(), env_map.clone());
    let env = tokio::task::spawn_blocking(move || load_cli_env_for_config_with_process_env(&path, &env_opts, &env_map_owned))
      .await
      .map_err(|e| bctx("env load task failed", e))?
      .map_err(|e| bctx("failed to load .env files", e))?;
    run_build_with_cli_env(opts, &env, opts.env.env_prefix.as_deref(), &opts.config_overrides).await
  }

  pub async fn run_build_with_cli_env(opts: &BuildOptions, env: &CliEnvResult, env_prefix: Option<&str>, config_overrides: &[(String, String)]) -> Result<i32> {
    run_build_with_cli_env_and_output(opts, env, env_prefix, config_overrides, CliOutputOptions::default()).await
  }

  pub async fn run_build_with_cli_env_and_output(opts: &BuildOptions, env: &CliEnvResult, env_prefix: Option<&str>, config_overrides: &[(String, String)], output: CliOutputOptions) -> Result<i32> {
    let (path, build_opts, env_owned, prefix_owned, overrides_owned) = (opts.path.clone(), opts.build.clone(), env.clone(), env_prefix.map(str::to_owned), config_overrides.to_vec());
    let (mut specs, key) =
      tokio::task::spawn_blocking(move || prepare_builds(&path, &build_opts, &env_owned, prefix_owned.as_deref(), &overrides_owned)).await.map_err(|e| bctx("prepare builds task failed", e))??;
    if !opts.plugins.is_empty() {
      let selected = select_plugin_ids(&specs, &opts.plugins, &opts.path)?;
      specs.retain(|s| selected.contains(s.id.as_str()));
    }
    if specs.is_empty() {
      if opts.json {
        println!("{}", format_build_summary_json(&BuildSummary::default())?);
      } else if !output.quiet {
        println!("No plugin builds configured in {}", opts.path);
      }
      return Ok(0);
    }
    let sum = build_all_plugins_with_signing_and_env(&specs, opts.build.jobs, key, Some(env.loaded.env.as_map())).await;
    if opts.json {
      println!("{}", format_build_summary_json(&sum)?);
    } else {
      print_build_summary_with_output(&sum, output);
    }
    Ok(i32::from(!sum.all_succeeded()))
  }

  pub async fn run_dev_with_cli_env(opts: DevOptions, env: &CliEnvResult) -> Result<i32> {
    run_dev_with_cli_env_and_output(opts, env, CliOutputOptions::default()).await
  }

  pub async fn run_dev_with_cli_env_and_output(opts: DevOptions, env: &CliEnvResult, output: CliOutputOptions) -> Result<i32> {
    let mut signals = crate::runtime::worker::supervisor::ShutdownSignals::new().map_err(|e| bctx("register shutdown signals", e))?;
    run_dev_with_shutdown_and_cli_env_and_output(opts, env, output, async move {
      let _ = signals.recv().await;
    })
    .await
  }

  pub async fn run_dev_with_shutdown(opts: DevOptions, env_map: &BTreeMap<String, String>, shutdown: impl std::future::Future<Output = ()>) -> Result<i32> {
    let (path, env_opts, env_map_owned) = (opts.config.path.clone(), opts.env.clone(), env_map.clone());
    let env = tokio::task::spawn_blocking(move || load_cli_env_for_config_with_process_env(&path, &env_opts, &env_map_owned))
      .await
      .map_err(|e| bctx("env load task failed", e))?
      .map_err(|e| bctx("failed to load .env files", e))?;
    run_dev_with_shutdown_and_cli_env(opts, &env, shutdown).await
  }

  fn check_unselected_signed(specs: &[ResolvedPluginBuild], selected: &HashSet<&str>, cfg: &crate::runtime::config::WorkerConfig) -> Result<()> {
    let unselected: Vec<_> = specs.iter().filter(|s| !selected.contains(s.id.as_str()) && s.output_path.is_file()).collect();
    if unselected.is_empty() {
      return Ok(());
    }
    let base_dir = cfg.base_url.as_ref().map_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")), PathBuf::from);
    let store = (!cfg.trust_keys.is_empty()).then(|| load_trust_store_from_paths(&cfg.trust_keys, Some(&base_dir)).map_err(bmsg)).transpose()?;
    let unsigned: Vec<&str> = unselected
      .iter()
      .filter(|u| {
        !store.as_ref().is_some_and(|st| {
          let wb = crate::cli::env::io::read_bounded_bytes(&u.output_path, crate::cli::env::io::MAX_WASM_FILE_BYTES).ok();
          let sb = crate::cli::env::io::read_bounded_bytes(&wasm_signature_sidecar_path(&u.output_path), crate::cli::env::io::MAX_MANIFEST_FILE_BYTES).ok();
          wb.zip(sb).and_then(|(w, s)| decode_wasm_envelope(&s).ok().and_then(|e| verify_wasm_envelope(st, &w, &e, None, None).ok())).is_some()
        })
      })
      .map(|u| u.id.as_str())
      .collect();
    if unsigned.is_empty() {
      Ok(())
    } else {
      Err(bmsg(format!(
        "unselected plugin(s) [{}] are excluded by `--plugin` and lack a valid ML-DSA-65 signature under configured `--trust-key`s; \
         remove `--plugin`, sign them with `cordis sign-wasm` and pass `--trust-key`, or pass `--allow-unsigned-wasm`",
        unsigned.join(", ")
      )))
    }
  }

  #[doc(hidden)]
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
  pub enum DevWatchEvent {
    Plugin(usize),
    ConfigReload,
  }

  fn plugin_build_eq(a: &ResolvedPluginBuild, b: &ResolvedPluginBuild) -> bool {
    a.id == b.id
      && a.source_dir == b.source_dir
      && a.toolchain == b.toolchain
      && a.sign_key_path == b.sign_key_path
      && a.watch_ignore == b.watch_ignore
      && a.ignore_dirs == b.ignore_dirs
      && a.watch_extensions == b.watch_extensions
      && a.output_path == b.output_path
      && a.artifact_path == b.artifact_path
      && a.command_steps == b.command_steps
      && a.target == b.target
      && a.world == b.world
  }

  fn diff_plugin_specs(prev: &[ResolvedPluginBuild], next: &[ResolvedPluginBuild]) -> (bool, Vec<ResolvedPluginBuild>) {
    let changed: Vec<ResolvedPluginBuild> = next.iter().filter(|ns| !prev.iter().any(|ps| plugin_build_eq(ps, ns))).cloned().collect();
    (prev.len() != next.len() || !changed.is_empty(), changed)
  }

  #[doc(hidden)]
  #[allow(clippy::too_many_arguments)]
  pub async fn reload_dev_specs_on_watch_batch(
    batch_items: &[DevWatchEvent], overflowed: bool, config_path: &str, build_opts: &BuildRunOptions, env_opts: &crate::runtime::config::EnvLoadOptions, env_map: &BTreeMap<String, String>,
    config_overrides: &[(String, String)], plugins_filter: &[String],
  ) -> Option<Result<Vec<ResolvedPluginBuild>>> {
    if !overflowed && !batch_items.contains(&DevWatchEvent::ConfigReload) {
      return None;
    }
    let (cp, bo, eo, em, ov, pl) = (config_path.to_owned(), build_opts.clone(), env_opts.clone(), env_map.clone(), config_overrides.to_vec(), plugins_filter.to_vec());
    Some(tokio::task::spawn_blocking(move || reload_dev_specs(&cp, &bo, &eo, &em, &ov, &pl)).await.map_err(|e| bctx("reload dev specs task failed", e)).and_then(|r| r))
  }

  pub fn format_dev_readiness_banner(mode: &str, config_path: &str, hmr_status: &str, watched_plugins: usize) -> String {
    format!("cordis dev ready (mode={mode}, config={config_path}, hmr={hmr_status}, watched_plugins={watched_plugins})")
  }

  fn format_dev_readiness_banner_with_color(mode: &str, config_path: &str, hmr_status: &str, watched_plugins: usize, use_color: bool) -> String {
    if use_color {
      format!("\x1b[32mcordis dev ready\x1b[0m (mode={mode}, config={config_path}, hmr={hmr_status}, watched_plugins={watched_plugins})")
    } else {
      format_dev_readiness_banner(mode, config_path, hmr_status, watched_plugins)
    }
  }

  async fn spawn_plugin_watchers(fs: &Fs, specs: &[ResolvedPluginBuild], fs_debounce_ms: u64, tx: &mpsc::Sender<DevWatchEvent>, overflow: &Arc<AtomicBool>) -> Result<WatchHandles> {
    let dirs: Vec<PathBuf> = specs.iter().map(|sp| sp.source_dir.clone()).collect();
    let canonicals =
      tokio::task::spawn_blocking(move || dirs.into_iter().map(|d| std::fs::canonicalize(&d).ok()).collect::<Vec<_>>()).await.map_err(|e| bctx("canonicalize plugin watch dirs task failed", e))?;
    let mut ws = WatchHandles(Vec::new());
    for ((idx, sp), canon) in specs.iter().enumerate().zip(canonicals) {
      if let Some(canon) = canon
        && let Ok(url) = Url::from_directory_path(&canon)
        && let Ok(w) = fs.watch_with(
          url,
          WatchOptions {
            debounce_ms: Some(fs_debounce_ms),
            filter: Some(try_source_watch_filter(sp.toolchain, sp.watch_extensions.clone(), sp.ignore_dirs.iter().cloned().collect(), &sp.watch_ignore)?),
          },
        )
      {
        let (tx_i, ov_i) = (tx.clone(), Arc::clone(overflow));
        let unsub = w.on_change(move |_| {
          if let Err(mpsc::error::TrySendError::Full(_)) = tx_i.try_send(DevWatchEvent::Plugin(idx)) {
            ov_i.store(true, Ordering::Release);
          }
        });
        ws.0.push((w, unsub));
      }
    }
    Ok(ws)
  }

  fn is_matching_config_file(rel: &str, file_name: &str, stem: &str) -> bool {
    let base = rel.rsplit(['/', '\\']).next().unwrap_or(rel);
    if base == file_name {
      return true;
    }
    if !stem.is_empty()
      && let Some(rest) = base.strip_prefix(stem)
      && rest.starts_with('.')
    {
      return rest.ends_with(".yml") || rest.ends_with(".yaml") || rest.ends_with(".json");
    }
    false
  }

  async fn spawn_config_watcher(fs: &Fs, config_path: &str, fs_debounce_ms: u64, tx: &mpsc::Sender<DevWatchEvent>, overflow: &Arc<AtomicBool>) -> WatchHandles {
    let mut ws = WatchHandles(Vec::new());
    let cfg = Path::new(config_path);
    let file_name = cfg.file_name().and_then(|s| s.to_str()).unwrap_or("cordis.yml").to_owned();
    let stem = cfg.file_stem().and_then(|s| s.to_str()).unwrap_or("cordis").to_owned();
    let parent = parent_dir_or_dot(cfg).to_path_buf();
    let canon_dir = tokio::task::spawn_blocking(move || std::fs::canonicalize(&parent).ok()).await.ok().flatten();
    if let Some(canon_dir) = canon_dir
      && let Ok(url) = Url::from_directory_path(&canon_dir)
      && let Ok(w) = fs.watch_with(
        url,
        WatchOptions {
          debounce_ms: Some(fs_debounce_ms),
          filter: Some(cordis_fs::WatchFilter::Predicate(Arc::new(move |rel: &str, is_dir: bool| !is_dir && is_matching_config_file(rel, &file_name, &stem)))),
        },
      )
    {
      let (tx_c, ov_c) = (tx.clone(), Arc::clone(overflow));
      let unsub = w.on_change(move |_| {
        if let Err(mpsc::error::TrySendError::Full(_)) = tx_c.try_send(DevWatchEvent::ConfigReload) {
          ov_c.store(true, Ordering::Release);
        }
      });
      ws.0.push((w, unsub));
    }
    ws
  }

  fn reload_dev_specs(
    config_path: &str, build_opts: &BuildRunOptions, env_opts: &crate::runtime::config::EnvLoadOptions, env_map: &BTreeMap<String, String>, config_overrides: &[(String, String)],
    plugins_filter: &[String],
  ) -> Result<Vec<ResolvedPluginBuild>> {
    let env_res = load_cli_env_for_config_with_process_env(config_path, env_opts, env_map).map_err(|e| bctx("failed to load .env files", e))?;
    let (mut specs, _) = prepare_builds(config_path, build_opts, &env_res, env_opts.env_prefix.as_deref(), config_overrides)?;
    if !plugins_filter.is_empty() {
      let selected = select_plugin_ids(&specs, plugins_filter, config_path)?;
      specs.retain(|s| selected.contains(s.id.as_str()));
    }
    Ok(specs)
  }

  pub async fn run_dev_with_shutdown_and_cli_env(opts: DevOptions, env: &CliEnvResult, shutdown: impl std::future::Future<Output = ()>) -> Result<i32> {
    run_dev_with_shutdown_and_cli_env_and_output(opts, env, CliOutputOptions::default(), shutdown).await
  }

  pub async fn run_dev_with_shutdown_and_cli_env_and_output(mut opts: DevOptions, env: &CliEnvResult, output: CliOutputOptions, shutdown: impl std::future::Future<Output = ()>) -> Result<i32> {
    #[cfg(not(feature = "hmr"))]
    if opts.hmr_port_explicit {
      return Err(bmsg(format!("`--hmr-port {}` requires the `hmr` feature, which is not enabled in this build; rebuild with `--features hmr` or `--features full-services`", opts.hmr_port)));
    }
    if output.quiet && opts.config.log_level.is_none() {
      opts.config.log_level = Some("error".to_owned());
    }
    opts.config.mode = opts.config.mode.or_else(|| Some(env.mode.clone()));
    let (mut specs, mut key) = {
      let (path, build_opts, env_owned, prefix_owned, overrides_owned) =
        (opts.config.path.clone(), opts.build.clone(), env.clone(), opts.config.env.env_prefix.clone(), opts.config.config_overrides.clone());
      tokio::task::spawn_blocking(move || prepare_builds(&path, &build_opts, &env_owned, prefix_owned.as_deref(), &overrides_owned)).await.map_err(|e| bctx("prepare builds task failed", e))??
    };
    if !opts.plugins.is_empty() {
      let selected = select_plugin_ids(&specs, &opts.plugins, &opts.config.path)?;
      if !opts.config.allow_unsigned_wasm {
        let specs_check = specs.clone();
        let selected_owned: HashSet<String> = selected.iter().map(|s| (*s).to_owned()).collect();
        let cfg_check = opts.config.clone();
        tokio::task::spawn_blocking(move || {
          let sel_ref: HashSet<&str> = selected_owned.iter().map(String::as_str).collect();
          check_unselected_signed(&specs_check, &sel_ref, &cfg_check)
        })
        .await
        .map_err(|e| bctx("verify unselected plugin signatures task failed", e))??;
      }
      specs.retain(|s| selected.contains(s.id.as_str()));
    }
    let mut extra_trust_keys = Vec::new();
    if key.is_none() && !opts.config.allow_unsigned_wasm {
      let kp = tokio::task::spawn_blocking(MlDsa65Keypair::generate)
        .await
        .map_err(|e| bctx("generate ephemeral dev signing key task failed", e))?
        .map_err(|e| bctx("generate ephemeral dev signing key", e))?;
      extra_trust_keys.push(kp.public_key().clone());
      key = Some(Arc::new(kp.secret_key().clone()));
    }
    let (env_map, win) = (env.loaded.env.as_map(), Duration::from_millis(opts.debounce_ms.max(10)));
    let max_wait = win.saturating_mul(4);
    let fs = Fs::new();
    let _fs_mount = fs.mount("file:", Arc::new(LocalFs::new())).map_err(bmsg)?;
    let (tx, mut rx) = mpsc::channel::<DevWatchEvent>(specs.len().saturating_mul(4).clamp(64, 1024));
    let overflow = Arc::new(AtomicBool::new(false));
    let fs_debounce_ms = (opts.debounce_ms / 4).clamp(10, 40);
    let mut plugin_ws = spawn_plugin_watchers(&fs, &specs, fs_debounce_ms, &tx, &overflow).await?;
    let config_ws = spawn_config_watcher(&fs, &opts.config.path, fs_debounce_ms, &tx, &overflow).await;
    tokio::pin!(shutdown);
    if !opts.skip_build && !specs.is_empty() {
      let sum = build_all_plugins_with_signing_and_env(&specs, opts.build.jobs, key.clone(), Some(env_map)).await;
      print_build_summary_with_output(&sum, output);
      if !sum.all_succeeded() {
        let mut failed: HashSet<usize> = sum.outcomes.iter().enumerate().filter_map(|(i, o)| matches!(o, PluginBuildOutcome::Failed { .. }).then_some(i)).collect();
        eprintln!("cordis dev: initial build failed; watching for source changes before booting runtime...");
        let mut deb = WatchDebouncer::with_limits(win, max_wait, specs.len().max(1));
        while !failed.is_empty() {
          let batch = tokio::select! {
            () = &mut shutdown => return Ok(1),
            b = next_debounced_batch(&mut rx, &overflow, &mut deb) => match b { Some(b) => b, None => return Ok(1) }
          };
          let overflowed = batch.overflowed || overflow.swap(false, Ordering::AcqRel);
          let mut reloaded_cfg = false;
          if let Some(res) = reload_dev_specs_on_watch_batch(&batch.items, overflowed, &opts.config.path, &opts.build, &opts.config.env, env_map, &opts.config.config_overrides, &opts.plugins).await {
            match res {
              Ok(new_specs) => {
                let (specs_changed, _) = diff_plugin_specs(&specs, &new_specs);
                if specs_changed {
                  if let Ok(new_ws) = spawn_plugin_watchers(&fs, &new_specs, fs_debounce_ms, &tx, &overflow).await {
                    specs = new_specs;
                    plugin_ws = new_ws;
                    failed = (0..specs.len()).collect();
                    reloaded_cfg = true;
                    if specs.is_empty() {
                      break;
                    }
                  }
                } else if specs.is_empty() {
                  break;
                }
              }
              Err(e) => eprintln!("cordis dev: failed to reload build specs from {}: {e}", opts.config.path),
            }
          }
          let mut indices: Vec<usize> = if reloaded_cfg || overflowed {
            (0..specs.len()).collect()
          } else {
            let mut v: Vec<usize> = batch
              .items
              .into_iter()
              .filter_map(|ev| match ev {
                DevWatchEvent::Plugin(i) => Some(i),
                DevWatchEvent::ConfigReload => None,
              })
              .collect();
            v.extend(failed.iter().copied());
            v.sort_unstable();
            v.dedup();
            v
          };
          indices.retain(|&i| i < specs.len());
          if indices.is_empty() {
            continue;
          }
          let rebuild: Vec<_> = indices.iter().map(|&i| specs[i].clone()).collect();
          let rsum = build_all_plugins_with_signing_and_env(&rebuild, opts.build.jobs, key.clone(), Some(env_map)).await;
          print_build_summary_with_output(&rsum, output);
          for (&idx, o) in indices.iter().zip(rsum.outcomes.iter()) {
            if matches!(o, PluginBuildOutcome::Success(_)) {
              failed.remove(&idx);
            } else {
              failed.insert(idx);
            }
          }
        }
      }
    }
    let svc = build_logger(&opts.config).map_err(bmsg)?;
    let rt = NativeRuntime::boot_with_preloaded_env_and_trust_keys(&opts.config, &svc.logger("cordis"), None, Some(env), &extra_trust_keys).await.map_err(bmsg)?;
    #[cfg(feature = "hmr")]
    let hmr = (!opts.no_hmr).then(|| {
      let hmr = WasmHmr::new(rt.ctx().clone(), rt.wasm_loader().clone(), HmrConfig { debounce: win, max_wait, ..Default::default() });
      #[cfg(feature = "template")]
      hmr.bind_template_registry(rt.template_services());
      sync_hmr_wasm_plugins(&hmr, &rt.include().wasm_plugins());
      hmr
    });
    #[cfg(feature = "hmr")]
    let hmr_server = if let Some(ref hmr) = hmr {
      let raw_dirs: Vec<PathBuf> = std::iter::once(parent_dir_or_dot(Path::new(&opts.config.path)).to_path_buf())
        .chain(rt.include().wasm_plugins().all().into_iter().filter_map(|p| non_empty_parent(&p.path).map(Path::to_path_buf)))
        .collect();
      let mut candidates: Vec<PathBuf> = tokio::task::spawn_blocking(move || raw_dirs.into_iter().filter_map(|d| std::fs::canonicalize(&d).ok()).collect()).await.unwrap_or_default();
      candidates.sort_by(|a, b| a.components().count().cmp(&b.components().count()).then_with(|| a.cmp(b)));
      let mut watched = HashSet::with_capacity(candidates.len());
      for dir in candidates {
        if !dir.ancestors().any(|a| watched.contains(a))
          && let Ok(url) = Url::from_directory_path(&dir)
          && let Ok(watcher) = hmr.watch_dir(&fs, url)
        {
          #[cfg(feature = "template")]
          let _ = hmr.attach_child_template_watchers(&watcher, rt.include().children().into_iter().map(|(_, f)| f));
          #[cfg(not(feature = "template"))]
          let _ = watcher;
          watched.insert(dir);
        }
      }
      let srv = match HmrServerHandle::start(opts.hmr_port, HmrHttpControl::new(hmr.clone())).await.map_err(bmsg) {
        Ok(srv) => srv,
        Err(e) => {
          hmr.dispose();
          rt.shutdown().await;
          return Err(e);
        }
      };
      if !output.quiet {
        println!("HMR server listening on http://{}", srv.addr());
      }
      Some(srv)
    } else {
      None
    };
    #[cfg(not(feature = "hmr"))]
    if !opts.no_hmr {
      eprintln!("cordis dev warning: HMR is unavailable in this build (missing `hmr` feature); rebuild with `--features hmr` or `--features full-services` to enable hot reload");
    }
    let hmr_status = {
      #[cfg(feature = "hmr")]
      {
        if let Some(ref srv) = hmr_server { format!("http://{}", srv.addr()) } else { "disabled".to_owned() }
      }
      #[cfg(not(feature = "hmr"))]
      {
        if opts.no_hmr { "disabled".to_owned() } else { "unavailable".to_owned() }
      }
    };
    let active_mode = opts.config.mode.as_deref().unwrap_or(&env.mode);
    if !output.quiet {
      println!("{}", format_dev_readiness_banner_with_color(active_mode, &opts.config.path, &hmr_status, specs.len(), output.color.should_color_stdout()));
    }
    let initial_len = specs.len().max(1);
    let bg_state = Arc::new(std::sync::Mutex::new((specs, plugin_ws)));
    let (kc, jobs, live_env) = (key, opts.build.jobs, rt.live_env());
    let (cfg_path_bg, build_opts_bg, env_opts_bg, overrides_bg, plugins_bg) =
      (opts.config.path.clone(), opts.build.clone(), opts.config.env.clone(), opts.config.config_overrides.clone(), opts.plugins.clone());
    let (fs_bg, tx_bg, ov_bg) = (fs.clone(), tx, Arc::clone(&overflow));
    #[cfg(feature = "hmr")]
    let (hmr_bg, include_bg) = (hmr.clone(), rt.include().clone());
    #[cfg(not(feature = "hmr"))]
    let no_hmr_bg = opts.no_hmr;
    let task = tokio::spawn(async move {
      let deb = WatchDebouncer::with_limits(win, max_wait, initial_len);
      run_debounced_channel_loop(rx, overflow, deb, move |batch| {
        let (bg_state, kc, live_env) = (Arc::clone(&bg_state), kc.clone(), live_env.clone());
        let (cfg_path_bg, build_opts_bg, env_opts_bg, overrides_bg, plugins_bg) = (cfg_path_bg.clone(), build_opts_bg.clone(), env_opts_bg.clone(), overrides_bg.clone(), plugins_bg.clone());
        let (fs_bg, tx_bg, ov_bg) = (fs_bg.clone(), tx_bg.clone(), Arc::clone(&ov_bg));
        #[cfg(feature = "hmr")]
        let (hmr_bg, include_bg) = (hmr_bg.clone(), include_bg.clone());
        async move {
          let mut dirty: Vec<ResolvedPluginBuild> = Vec::new();
          let overflowed = batch.overflowed || ov_bg.swap(false, Ordering::AcqRel);
          if let Some(res) = reload_dev_specs_on_watch_batch(&batch.items, overflowed, &cfg_path_bg, &build_opts_bg, &env_opts_bg, live_env.snapshot().as_ref(), &overrides_bg, &plugins_bg).await {
            match res {
              Ok(new_specs) => {
                let (specs_changed, changed) = {
                  let guard = bg_state.lock().unwrap_or_else(|e| e.into_inner());
                  diff_plugin_specs(&guard.0, &new_specs)
                };
                let changed_specs = if specs_changed {
                  match spawn_plugin_watchers(&fs_bg, &new_specs, fs_debounce_ms, &tx_bg, &ov_bg).await {
                    Ok(new_ws) => {
                      let mut guard = bg_state.lock().unwrap_or_else(|e| e.into_inner());
                      guard.0 = new_specs;
                      guard.1 = new_ws;
                      changed
                    }
                    Err(e) => {
                      eprintln!("cordis dev: failed to update plugin watchers after config reload: {e}");
                      Vec::new()
                    }
                  }
                } else {
                  Vec::new()
                };
                dirty.extend(changed_specs);
              }
              Err(e) => eprintln!("cordis dev: failed to reload build specs from {cfg_path_bg}: {e}"),
            }
          }
          {
            let guard = bg_state.lock().unwrap_or_else(|e| e.into_inner());
            let sc = &guard.0;
            if overflowed {
              for sp in sc {
                if !dirty.iter().any(|d| d.id == sp.id) {
                  dirty.push(sp.clone());
                }
              }
            } else {
              for ev in batch.items {
                if let DevWatchEvent::Plugin(i) = ev
                  && let Some(sp) = sc.get(i)
                  && !dirty.iter().any(|d| d.id == sp.id)
                {
                  dirty.push(sp.clone());
                }
              }
            }
          }
          if !dirty.is_empty() {
            let sum = build_all_plugins_with_signing_and_env(&dirty, jobs, kc, Some(live_env.snapshot().as_ref())).await;
            print_build_summary_with_output(&sum, output);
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
                      .and_then(std::result::Result::ok)
                      .map(|p| p.to_string_lossy().into_owned())
                      .unwrap_or_else(|| sp.output_path.to_string_lossy().into_owned());
                    let ev = hmr_bg.publish_event(ReloadEvent::Failed {
                      path: path.clone(),
                      error: ReloadError { phase: ReloadErrorPhase::Compile, plugin_name: id.clone(), path, message: error.to_string(), fiber_ids: Vec::new() },
                    });
                    log_hmr_reload_events(std::slice::from_ref(&ev.event), output);
                  }
                }
              }
              if !rebuilt.is_empty() {
                sync_hmr_wasm_plugins(hmr_bg, &include_bg.wasm_plugins());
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
    shutdown.await;
    task.abort();
    drop(config_ws);
    #[cfg(feature = "hmr")]
    {
      if let Some(srv) = hmr_server {
        srv.shutdown().await;
      }
      if let Some(hmr) = hmr {
        hmr.dispose();
      }
    }
    rt.shutdown().await;
    Ok(0)
  }
}
#[cfg(feature = "builder")]
pub use build_impl::*;
