//! Native WASM plugin builder, dev watch loop, and automatic WASM/CSS hot reload (HMR).

#[cfg(feature = "hmr")]
pub mod hmr {
  //! Automatic WASM plugin and CSS stylesheet hot reload for Cordis.

  pub use cordis_package_sdk::POSTCARD_CONTENT_TYPE;
  pub use cordis_package_wasm::bridges::hmr::{
    DEFAULT_CHANNEL_CAPACITY, DEFAULT_DEBOUNCE, DEFAULT_MAX_PENDING, DEFAULT_MAX_WAIT, HmrConfig, HmrError, HmrEventEnvelope, HmrReloadRequest, HmrReloadResponse, ReloadError, ReloadErrorPhase,
    ReloadEvent, WasmHmr, decode_postcard, encode_postcard, is_css_path, is_forbidden_native_extension, is_wasm_path, watcher,
  };
  pub use cordis_server::sse::SSE_CONTENT_TYPE;
  pub use http::{HMR_CLIENT_ROUTE, HMR_EVENTS_ROUTE, HMR_RELOAD_ROUTE, HMR_SESSION_COOKIE_NAME, HmrHttpControl, HmrServerHandle, JS_CONTENT_TYPE, loopback_bind_addr};

  pub use cordis_package_wasm::bridges::hmr::http;
}

#[cfg(feature = "builder")]
mod build_impl {
  //! Polyglot WASM plugin builder, source-watch filtering (`GlobMatcher` + `load_workspace_manifests`),
  //! atomic artifact staging, and `cordis dev` loop sharing `WatchDebouncer`.

  use std::collections::{BTreeMap, HashSet};
  use std::fmt;
  use std::path::{Path, PathBuf};
  use std::sync::Arc;
  use std::sync::atomic::{AtomicBool, Ordering};
  use std::time::Duration;

  use crate::runtime::include::resolve_config_sync;
  use cordis_fs::{Fs, LocalFs, WatchOptions};
  use cordis_integrity::{MlDsa65Keypair, MlDsa65SecretKey};
  use cordis_package_wasm::{decode_wasm_envelope, verify_wasm_envelope, wasm_signature_sidecar_path};
  use tokio::sync::mpsc;
  use url::Url;

  #[cfg(feature = "hmr")]
  use crate::builder::hmr::{HmrConfig, HmrHttpControl, HmrServerHandle, ReloadError, ReloadErrorPhase, ReloadEvent, WasmHmr};
  use crate::cli::env::loader::{CliEnvResult, load_cli_env_for_config_with_process_env};
  use crate::cli::internal::{non_empty_parent, parent_dir_or_dot};
  use crate::cli::{BuildOptions, DevOptions};
  pub use crate::runtime::config::{BuildRunOptions, DEFAULT_IGNORED_WATCH_DIRS};
  use crate::runtime::config::{extract_plugin_builds, validate_secret_key_permissions};
  use crate::runtime::diagnostics::integrity::{load_secret_key, load_trust_store_from_paths};
  use crate::runtime::worker::debouncer::{next_debounced_batch, run_debounced_channel_loop};
  use crate::runtime::worker::{NativeRuntime, WatchDebouncer, build_logger};

  type Result<T> = std::result::Result<T, BuildError>;
  pub(crate) use cordis_package_wasm::bridges::builder::preset_required_binaries;
  pub use cordis_package_wasm::bridges::builder::{
    BuildError, BuildSummary, PluginBuildOutcome, PluginBuildSuccess, ResolvedPluginBuild, atomic_write_wasm, atomic_write_wasm_signature, build_all_plugins_with_signing_and_env,
    build_single_plugin_with_signing, build_single_plugin_with_signing_and_env, detect_plugin_toolchain, is_allowed_preset_compiler, matches_source_watch_path_with_filters, preset_build_steps,
    resolve_plugin_builds, resolve_plugin_toolchain, try_source_watch_filter, validate_polyglot_plugin_source, validate_rust_plugin_source,
  };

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
    let base = parent_dir_or_dot(p);
    let resolved = resolve_config_sync(p, env, env_prefix, config_overrides).map_err(bmsg)?;
    let specs = resolve_plugin_builds(base, &extract_plugin_builds(&resolved.value)?, opts)?;
    let key = opts
      .sign_key
      .as_deref()
      .map(|k| {
        let p = Path::new(k);
        validate_secret_key_permissions(p)?;
        load_secret_key(p).map(Arc::new)
      })
      .transpose()
      .map_err(bmsg)?;
    Ok((specs, key))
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
  fn log_hmr_reload_events(events: &[ReloadEvent]) {
    for ev in events {
      if let Some((is_err, line)) = format_hmr_reload_event(ev) {
        if is_err {
          eprintln!("{line}");
        } else {
          println!("{line}");
        }
      }
    }
  }

  fn print_build_summary(sum: &BuildSummary) {
    for o in &sum.outcomes {
      match o {
        PluginBuildOutcome::Success(s) => println!("Built {} -> {} ({} bytes, {}ms{})", s.id, s.output_path.display(), s.bytes, s.duration_ms, if s.signed { ", signed" } else { "" }),
        PluginBuildOutcome::Failed { id, error } => eprintln!("Failed to build {id}: {error}"),
      }
    }
  }

  pub fn format_build_summary_json(sum: &BuildSummary) -> Result<String> {
    #[derive(serde::Serialize)]
    #[serde(tag = "status", rename_all = "lowercase")]
    enum BuildOutcomeJson<'a> {
      Success { id: &'a str, output_path: std::borrow::Cow<'a, str>, bytes: usize, duration_ms: u64, signed: bool },
      Failed { id: &'a str, error: String },
    }
    #[derive(serde::Serialize)]
    struct BuildSummaryJson<'a> {
      ok: bool,
      outcomes: Vec<BuildOutcomeJson<'a>>,
    }
    let outcomes = sum
      .outcomes
      .iter()
      .map(|o| match o {
        PluginBuildOutcome::Success(s) => BuildOutcomeJson::Success { id: &s.id, output_path: s.output_path.to_string_lossy(), bytes: s.bytes, duration_ms: s.duration_ms, signed: s.signed },
        PluginBuildOutcome::Failed { id, error } => BuildOutcomeJson::Failed { id, error: error.to_string() },
      })
      .collect();
    serde_json::to_string_pretty(&BuildSummaryJson { ok: sum.all_succeeded(), outcomes }).map_err(bmsg)
  }

  pub async fn run_build(opts: &BuildOptions, env_map: &BTreeMap<String, String>) -> Result<i32> {
    let env = load_cli_env_for_config_with_process_env(&opts.path, &opts.env, env_map).map_err(|e| bctx("failed to load .env files", e))?;
    run_build_with_cli_env(opts, &env, opts.env.env_prefix.as_deref(), &opts.config_overrides).await
  }

  fn filter_plugin_specs(specs: &mut Vec<ResolvedPluginBuild>, plugins: &[String], config_path: &str) -> Result<()> {
    if plugins.is_empty() {
      return Ok(());
    }
    let available: HashSet<&str> = specs.iter().map(|s| s.id.as_str()).collect();
    let mut selected: HashSet<&str> = HashSet::with_capacity(plugins.len());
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
    specs.retain(|s| selected.contains(s.id.as_str()));
    Ok(())
  }

  pub async fn run_build_with_cli_env(opts: &BuildOptions, env: &CliEnvResult, env_prefix: Option<&str>, config_overrides: &[(String, String)]) -> Result<i32> {
    let (mut specs, key) = prepare_builds(&opts.path, &opts.build, env, env_prefix, config_overrides)?;
    filter_plugin_specs(&mut specs, &opts.plugins, &opts.path)?;
    if specs.is_empty() {
      if opts.json {
        println!("{}", format_build_summary_json(&BuildSummary::default())?);
      } else {
        println!("No plugin builds configured in {}", opts.path);
      }
      return Ok(0);
    }
    let sum = build_all_plugins_with_signing_and_env(&specs, opts.build.jobs, key, Some(env.loaded.env.as_map())).await;
    if opts.json {
      println!("{}", format_build_summary_json(&sum)?);
    } else {
      print_build_summary(&sum);
    }
    Ok(i32::from(!sum.all_succeeded()))
  }

  pub async fn run_dev_with_cli_env(opts: DevOptions, env: &CliEnvResult) -> Result<i32> {
    let mut signals = crate::runtime::worker::supervisor::ShutdownSignals::new().map_err(|e| bctx("register shutdown signals", e))?;
    run_dev_with_shutdown_and_cli_env(opts, env, async move {
      let _ = signals.recv().await;
    })
    .await
  }

  pub async fn run_dev_with_shutdown(opts: DevOptions, env_map: &BTreeMap<String, String>, shutdown: impl std::future::Future<Output = ()>) -> Result<i32> {
    let env = load_cli_env_for_config_with_process_env(&opts.config.path, &opts.env, env_map).map_err(|e| bctx("failed to load .env files", e))?;
    run_dev_with_shutdown_and_cli_env(opts, &env, shutdown).await
  }

  pub async fn run_dev_with_shutdown_and_cli_env(mut opts: DevOptions, env: &CliEnvResult, shutdown: impl std::future::Future<Output = ()>) -> Result<i32> {
    #[cfg(not(feature = "hmr"))]
    if opts.hmr_port_explicit {
      return Err(bmsg(format!("`--hmr-port {}` requires the `hmr` feature, which is not enabled in this build; rebuild with `--features hmr` or `--features full-services`", opts.hmr_port)));
    }
    opts.config.mode = opts.config.mode.or_else(|| Some(env.mode.clone()));
    let (mut specs, mut key) = prepare_builds(&opts.config.path, &opts.build, env, opts.config.env.env_prefix.as_deref(), &opts.config.config_overrides)?;
    let all_specs = if opts.plugins.is_empty() { Vec::new() } else { specs.clone() };
    filter_plugin_specs(&mut specs, &opts.plugins, &opts.config.path)?;
    if !opts.plugins.is_empty() && !opts.config.allow_unsigned_wasm {
      let selected: HashSet<&str> = specs.iter().map(|s| s.id.as_str()).collect();
      let unselected: Vec<_> = all_specs.iter().filter(|s| !selected.contains(s.id.as_str()) && s.output_path.is_file()).collect();
      if !unselected.is_empty() {
        let base_dir = opts.config.base_url.as_ref().map_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")), PathBuf::from);
        let store = (!opts.config.trust_keys.is_empty()).then(|| load_trust_store_from_paths(&opts.config.trust_keys, Some(&base_dir)).map_err(bmsg)).transpose()?;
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
        if !unsigned.is_empty() {
          return Err(bmsg(format!(
            "unselected plugin(s) [{}] are excluded by `--plugin` and lack a valid ML-DSA-65 signature under configured `--trust-key`s; \
             remove `--plugin`, sign them with `cordis sign-wasm` and pass `--trust-key`, or pass `--allow-unsigned-wasm`",
            unsigned.join(", ")
          )));
        }
      }
    }
    let mut extra_trust_keys = Vec::new();
    if !opts.skip_build && !specs.is_empty() && key.is_none() && !opts.config.allow_unsigned_wasm && specs.iter().any(|s| s.sign_key_path.is_none()) {
      let kp = MlDsa65Keypair::generate().map_err(|e| bctx("generate ephemeral dev signing key", e))?;
      extra_trust_keys.push(kp.public_key().clone());
      key = Some(Arc::new(kp.secret_key().clone()));
    }
    let (env_map, win) = (env.loaded.env.as_map(), Duration::from_millis(opts.debounce_ms.max(10)));
    let max_wait = win.saturating_mul(4);
    let fs = Fs::new();
    let _fs_mount = fs.mount("file:", Arc::new(LocalFs::new())).map_err(bmsg)?;
    let (tx, mut rx) = mpsc::channel::<usize>(specs.len().saturating_mul(4).clamp(64, 1024));
    let overflow = Arc::new(AtomicBool::new(false));
    let fs_debounce_ms = (opts.debounce_ms / 4).clamp(10, 40);
    let mut ws = Vec::new();
    for (idx, sp) in specs.iter().enumerate() {
      if let Ok(canon) = std::fs::canonicalize(&sp.source_dir)
        && let Ok(url) = Url::from_directory_path(&canon)
        && let Ok(w) = fs.watch(
          url,
          WatchOptions {
            debounce_ms: Some(fs_debounce_ms),
            filter: Some(try_source_watch_filter(sp.toolchain, sp.watch_extensions.clone(), sp.ignore_dirs.iter().cloned().collect(), &sp.watch_ignore)?),
          },
        )
      {
        let (tx_i, ov_i) = (tx.clone(), Arc::clone(&overflow));
        ws.push((
          w.clone(),
          w.on_change(move |_| {
            if let Err(mpsc::error::TrySendError::Full(_)) = tx_i.try_send(idx) {
              ov_i.store(true, Ordering::Release);
            }
          }),
        ));
      }
    }
    drop(tx);
    type SourceWatchHandle = (Arc<cordis_fs::Watcher>, Box<dyn FnOnce() + Send>);
    let dispose_ws = |ws: &mut Vec<SourceWatchHandle>| {
      for (w, unsub) in ws.drain(..) {
        unsub();
        w.dispose();
      }
    };
    tokio::pin!(shutdown);
    if !opts.skip_build && !specs.is_empty() {
      let sum = build_all_plugins_with_signing_and_env(&specs, opts.build.jobs, key.clone(), Some(env_map)).await;
      print_build_summary(&sum);
      if !sum.all_succeeded() {
        let mut failed: HashSet<usize> = sum.outcomes.iter().enumerate().filter_map(|(i, o)| matches!(o, PluginBuildOutcome::Failed { .. }).then_some(i)).collect();
        eprintln!("cordis dev: initial build failed; watching for source changes before booting runtime...");
        let mut deb = WatchDebouncer::with_limits(win, max_wait, specs.len().max(1));
        while !failed.is_empty() {
          let batch = tokio::select! {
            () = &mut shutdown => { dispose_ws(&mut ws); return Ok(1); }
            b = next_debounced_batch(&mut rx, &overflow, &mut deb) => match b { Some(b) => b, None => { dispose_ws(&mut ws); return Ok(1); } }
          };
          let mut indices: Vec<usize> = if batch.overflowed || overflow.swap(false, Ordering::AcqRel) {
            (0..specs.len()).collect()
          } else {
            let mut v = batch.items;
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
          print_build_summary(&rsum);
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
    let svc = build_logger(&opts.config).map_err(|e| {
      dispose_ws(&mut ws);
      bmsg(e)
    })?;
    let rt = match NativeRuntime::boot_with_env_and_trust_keys(&opts.config, &svc.logger("cordis"), None, &extra_trust_keys).await {
      Ok(rt) => rt,
      Err(e) => {
        dispose_ws(&mut ws);
        return Err(bmsg(e));
      }
    };
    #[cfg(feature = "hmr")]
    let hmr = (!opts.no_hmr).then(|| {
      let hmr = WasmHmr::new(rt.ctx().clone(), rt.wasm_loader().clone(), HmrConfig { debounce: win, max_wait, ..Default::default() });
      #[cfg(feature = "template")]
      hmr.bind_template_registry(rt.template_services());
      for p in rt.include().wasm_plugins().all() {
        let _ = hmr.register_with_reload_context(&p.path, p.component, (*p.manifest).clone(), Some(p.observer), p.reload_context);
      }
      hmr
    });
    #[cfg(feature = "hmr")]
    let hmr_server = if let Some(ref hmr) = hmr {
      let mut candidates: Vec<PathBuf> = std::fs::canonicalize(parent_dir_or_dot(Path::new(&opts.config.path))).into_iter().collect();
      for p in rt.include().wasm_plugins().all() {
        if let Some(canon) = non_empty_parent(&p.path).and_then(|d| std::fs::canonicalize(d).ok()) {
          candidates.push(canon);
        }
      }
      candidates.sort_by(|a, b| a.components().count().cmp(&b.components().count()).then_with(|| a.cmp(b)));
      let mut watched: HashSet<PathBuf> = HashSet::with_capacity(candidates.len());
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
          dispose_ws(&mut ws);
          hmr.dispose();
          rt.shutdown().await;
          return Err(e);
        }
      };
      println!("HMR server listening on http://{}", srv.addr());
      Some(srv)
    } else {
      None
    };
    #[cfg(not(feature = "hmr"))]
    if !opts.no_hmr {
      eprintln!("cordis dev warning: HMR is unavailable in this build (missing `hmr` feature); rebuild with `--features hmr` or `--features full-services` to enable hot reload");
    }
    let (sc, kc, jobs, live_env) = (specs, key, opts.build.jobs, rt.live_env());
    #[cfg(feature = "hmr")]
    let (hmr_bg, include_bg) = (hmr.clone(), rt.include().clone());
    #[cfg(not(feature = "hmr"))]
    let no_hmr_bg = opts.no_hmr;
    let task = tokio::spawn(async move {
      let deb = WatchDebouncer::with_limits(win, max_wait, sc.len().max(1));
      run_debounced_channel_loop(rx, overflow, deb, move |batch| {
        let (sc, kc, live_env) = (sc.clone(), kc.clone(), live_env.clone());
        #[cfg(feature = "hmr")]
        let (hmr_bg, include_bg) = (hmr_bg.clone(), include_bg.clone());
        async move {
          let dirty: Vec<_> = if batch.overflowed { sc } else { batch.items.into_iter().filter_map(|i| sc.get(i).cloned()).collect() };
          if !dirty.is_empty() {
            let sum = build_all_plugins_with_signing_and_env(&dirty, jobs, kc, Some(live_env.snapshot().as_ref())).await;
            print_build_summary(&sum);
            #[cfg(feature = "hmr")]
            if let Some(ref hmr_bg) = hmr_bg {
              let mut rebuilt = Vec::new();
              for (o, sp) in sum.outcomes.iter().zip(dirty.iter()) {
                match o {
                  PluginBuildOutcome::Success(s) => rebuilt.push(s.output_path.to_string_lossy().into_owned()),
                  PluginBuildOutcome::Failed { id, error } => {
                    let path = std::fs::canonicalize(&sp.output_path).unwrap_or_else(|_| sp.output_path.clone()).to_string_lossy().into_owned();
                    let ev = hmr_bg.publish_event(ReloadEvent::Failed {
                      path: path.clone(),
                      error: ReloadError { phase: ReloadErrorPhase::Compile, plugin_name: id.clone(), path, message: error.to_string(), fiber_ids: Vec::new() },
                    });
                    log_hmr_reload_events(std::slice::from_ref(&ev.event));
                  }
                }
              }
              if !rebuilt.is_empty() {
                for p in include_bg.wasm_plugins().all() {
                  if hmr_bg.get_component(&p.path).is_none() {
                    let _ = hmr_bg.register(&p.path, p.component, (*p.manifest).clone(), Some(p.observer));
                  }
                }
                log_hmr_reload_events(&hmr_bg.reload_paths(&rebuilt).await);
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
    dispose_ws(&mut ws);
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
