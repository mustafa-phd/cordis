use super::*;

async fn rollback_boot(prelude_include: Option<Include>, include: Option<Include>, ctx: &Context, bridges: RegisteredWasmBridges, otlp_exporter: Option<cordis_package_wasm::OtlpExporterHandle>) {
  if let Some(include) = include {
    let _ = include.dispose().await;
  }
  if let Some(prelude) = prelude_include {
    let _ = prelude.dispose().await;
  }
  let _ = ctx.fiber().dispose().await;
  bridges.dispose();
  #[cfg(feature = "http")]
  if let Some(iso_ctx) = bridges.http_bridge_ctx {
    let _ = iso_ctx.fiber().dispose().await;
  }
  if let Some(exporter) = otlp_exporter {
    exporter.shutdown().await;
  }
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
    self.env_watches.0.len()
  }
  pub fn env_watchers_are_non_recursive(&self) -> bool {
    !self.env_watches.0.is_empty() && self.env_watches.0.iter().all(|w| !w.0.options().recursive)
  }
  pub fn env_reload(&self) -> &EnvReloadRegistry {
    &self.env_reload
  }
  #[cfg(feature = "template")]
  pub fn template_services(&self) -> &TemplateServiceRegistry {
    &self.template_services
  }
  pub fn live_env(&self) -> LiveEnvReader {
    LiveEnvReader(Arc::clone(&self.bridges.live_env))
  }
  pub fn ledger_out(&self) -> Option<&Path> {
    self.ledger_out.as_deref()
  }
  pub fn otlp_exporter(&self) -> Option<&cordis_package_wasm::OtlpExporterHandle> {
    self.otlp_exporter.as_ref()
  }
  pub async fn boot(config: &WorkerConfig, logger: &Logger, opts: BootOptions<'_>) -> Result<Self, StartupError> {
    config.validate_plugins().map_err(StartupError::boot)?;
    let base_dir = config.base_url.as_ref().map_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")), PathBuf::from);
    let cfg_path = resolve_relative_path(&base_dir, &config.path);
    let cfg_dir = non_empty_parent(&cfg_path).unwrap_or(&base_dir).to_path_buf();
    let penv = Arc::new(opts.base_process_env.cloned().unwrap_or_else(|| std::env::vars().collect()));
    let cfg_str = cfg_path.to_string_lossy().into_owned();
    let preloaded_env_map = opts.preloaded_env.map(|e| Arc::new(e.loaded.env.as_map().clone()));
    let (env_map, inserts, wasm_manifests, base_dir_canon, resolved_preopened_dirs) = {
      let (cfg_b, cfg_path_b, cfg_str_b, cfg_dir_b, base_dir_b, penv_b) = (config.clone(), cfg_path.clone(), cfg_str.clone(), cfg_dir.clone(), base_dir.clone(), Arc::clone(&penv));
      boot_blocking("boot blocking", move || {
        ensure(cfg_path_b.exists(), || StartupError { kind: StartupErrorKind::MissingConfig { path: cfg_path_b.display().to_string() } })?;
        let env_map =
          preloaded_env_map.map_or_else(|| load_cli_env_for_config(&cfg_str_b, &cfg_b.env, Some(&penv_b)).map(|r| Arc::new(r.loaded.env.as_map().clone())).map_err(StartupError::boot), Ok)?;
        let resolved_preopened_dirs = resolve_host_wasi_preopened_dirs(&cfg_b.wasm_preopened_dirs, &base_dir_b).map_err(StartupError::boot)?;
        let (inserts, wasm_manifests) =
          crate::wasm_host::build_cli_wasm_inserts(&cfg_b.wasm_plugins, &cfg_b.wasm_manifests, &cfg_b.wasm_inject, &resolved_preopened_dirs, &base_dir_b, &cfg_dir_b).map_err(StartupError::boot)?;
        Ok((env_map, inserts, wasm_manifests, std::fs::canonicalize(&base_dir_b).unwrap_or(base_dir_b), resolved_preopened_dirs))
      })
      .await?
    };
    let patches = inserts.into_iter().map(|v| PatchOptions { insert: Some(vec![v]), ..Default::default() }).collect();
    let base_url = Url::from_directory_path(&base_dir_canon).map_err(|()| StartupError::boot(format!("invalid base directory: {}", base_dir_canon.display())))?;
    let (ctx, fs) = (Context::new(), Fs::with_base_url(base_url.clone()).map_err(StartupError::boot)?);
    let _fs_mount = fs.mount("file:", Arc::new(LocalFs::new())).map_err(StartupError::boot)?;
    ctx.provide(Arc::new(fs.clone())).map_err(StartupError::boot)?;
    let logger_svc = Arc::new(logger.service().clone());
    ctx.provide(Arc::clone(&logger_svc)).map_err(StartupError::boot)?;
    let _logger_attach = logger_svc.attach(&ctx).map_err(StartupError::boot)?;
    let validated_wasm_fs_root = config.wasm_fs_root.as_deref().map(cordis_package_wasm::validate_fs_root).transpose().map_err(StartupError::boot)?;
    let (intercept, wasm_confined_root) = match validated_wasm_fs_root.as_deref() {
      Some(root) => {
        let mut u = cordis_fs::resolve_path(root, Some(&base_url)).map_err(StartupError::boot)?;
        crate::ensure_url_trailing_slash(&mut u);
        let confined_path = u.to_file_path().map_or_else(
          |()| base_dir_canon.clone(),
          |p| {
            let canon = std::fs::canonicalize(&p).unwrap_or(p);
            if let Ok(cu) = Url::from_directory_path(&canon) {
              u = cu;
            }
            canon
          },
        );
        (cordis_fs::FsIntercept::allow(u.as_str(), cordis_fs::FsPermissionSet::ALL), confined_path)
      }
      None => (cordis_fs::FsIntercept::deny_all(), base_dir_canon.clone()),
    };
    let wasm_fs = Fs::with_base_url(base_url.clone()).map_err(StartupError::boot)?;
    let _wasm_fs_mount = wasm_fs.mount("file:", Arc::new(LocalFs::confined(wasm_confined_root))).map_err(StartupError::boot)?;
    let fs_scope = wasm_bridges::WasmFsScope::new_canonical(wasm_fs.with_intercept(intercept).map_err(StartupError::boot)?, base_url).map_err(StartupError::boot)?;
    ctx.provide_named(cordis_package_wasm::wire::services::SERVICE_FS, Arc::new(wasm_bridges::fs_rpc_service(fs_scope))).map_err(StartupError::boot)?;
    let (icfg_env, icfg_pfx) =
      (Some(Arc::new(env_map.iter().map(|(k, v)| (k.clone(), v.clone())).collect())), config.env.env_prefix.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(ToOwned::to_owned));
    let (mode, watch, ov, wi) = (config.mode.clone(), config.watch, config.config_overrides.clone(), config.wasm_inject.clone());
    let icfg = IncludeConfig { path: cfg_str.clone(), mode, patches, watch, env: icfg_env, env_prefix: icfg_pfx, cli_overrides: ov, wasm_inject: wi, ..Default::default() };
    let mut preloaded = Include::preload_config(&fs, &icfg).await.map_err(StartupError::boot)?;
    materialize_declarative_oci_plugins(&mut preloaded.effective_tree, config, opts.extra_trust_keys, &base_dir, &cfg_dir).await.map_err(StartupError::boot)?;
    let (trust_store, crate::wasm_host::BootWasmPolicy { effective_profile, capabilities, sidecar_manifests, verified_boot }) = {
      let (cfg_b, extra_keys_b, base_dir_b, cfg_dir_b, wasm_manifests_b, tree_b) =
        (config.clone(), opts.extra_trust_keys.to_vec(), base_dir.clone(), cfg_dir.clone(), wasm_manifests.clone(), preloaded.effective_tree.clone());
      boot_blocking("trust verification", move || {
        let trust_store = build_runtime_trust_store(&cfg_b.trust_keys, &extra_keys_b, Some(&base_dir_b), Some(&cfg_dir_b)).map_err(StartupError::boot)?;
        let policy = crate::wasm_host::prepare_boot_wasm_policy(&cfg_b, &wasm_manifests_b, &cfg_dir_b, &tree_b, trust_store.as_ref(), MAX_WASM_FILE_BYTES).map_err(StartupError::boot)?;
        Ok((trust_store, policy))
      })
      .await?
    };
    let has_http_decl = preloaded
      .effective_tree
      .iter()
      .any(|item| crate::wasm_host::walk_config_objects(item, &["plugins"], &mut |decl, _, disabled| if !disabled && decl.spec_name() == Some("@cordisjs/http") { Err(()) } else { Ok(()) }).is_err());
    let bridges = register_wasm_rpc_bridges(&ctx, logger, &config.env_allow, &config.variables, Some(Arc::clone(&env_map)), config.allow_loopback_http, !has_http_decl).map_err(StartupError::boot)?;
    let kv_store_path = resolve_kv_store_path(config.kv_store.as_deref(), &base_dir, &cfg_dir);
    if let Some(kv_path) = kv_store_path.clone() {
      load_kv_store_snapshot(&bridges.kv_store, kv_path).await.map_err(StartupError::boot)?;
    }
    let sink_logger = logger.clone();
    let log_sink: cordis_package_wasm::WasmLogSink = Arc::new(move |plugin, level, msg| {
      use cordis_package_wasm::WasmLogLevel::*;
      emit_wasm_log(&sink_logger, &[Error, Warn, Info, Debug, Trace], &level, plugin, msg.to_owned(), Vec::new());
    });
    #[cfg(any(feature = "http", feature = "server"))]
    let allow_loopback_http = config.allow_loopback_http;
    let (allow_unsigned_wasm, kv_store, variables_store, messaging_broker, preopen_for_loader) =
      (config.allow_unsigned_wasm, bridges.kv_store.clone(), bridges.variables_store.clone(), bridges.messaging_broker.clone(), resolved_preopened_dirs);
    let provenance_policy =
      build_slsa_provenance_policy(config.require_provenance, &config.provenance_builders, &config.provenance_build_types, config.provenance_max_age_secs, config.provenance_min_finished_on_unix_secs)
        .map_err(StartupError::boot)?;
    let tuf_policy = build_tuf_freshness_policy(config.require_tuf, config.tuf_state.as_deref(), config.tuf_targets_threshold, &base_dir).map_err(StartupError::boot)?;
    let secrets_store = cordis_package_wasm::SecretsStore::new();
    for (k, v) in &config.secrets {
      secrets_store.set(k.clone(), v.to_wasm_secret());
    }
    let blob_store_path = resolve_blob_store_path(config.blob_store.as_deref(), &base_dir);
    let cli_wasm_deps = config.wasm_deps.clone();
    let base_dir_for_deps = base_dir.clone();
    let loader = boot_blocking("WASM loader init", move || {
      let blob_store = match blob_store_path {
        Some(ref path) => cordis_package_wasm::BlobStore::with_fs(path).map_err(|e| StartupError::boot(format!("failed to open blob store `{}`: {e}", path.display())))?,
        None => cordis_package_wasm::BlobStore::new(),
      };
      let limits = WasmResourceLimits::from_profile(effective_profile);
      let loaded_cli_deps = crate::wasm_host::load_cli_wasm_dependencies(&cli_wasm_deps, &base_dir_for_deps, limits.max_wasm_module_bytes, provenance_policy.is_some(), tuf_policy.is_some())
        .map_err(StartupError::boot)?;
      let mut loader = WasmPluginLoader::new(limits)
        .map_err(StartupError::boot)?
        .with_log_sink(log_sink)
        .with_kv_store(kv_store)
        .with_variables_store(variables_store)
        .with_blob_store(blob_store)
        .with_messaging_broker(messaging_broker)
        .with_sql_store(default_sql_store())
        .with_secrets_store(secrets_store)
        .with_capability_ceiling(capabilities)
        .with_trust_policy(if allow_unsigned_wasm { WasmTrustPolicy::AllowUnsigned } else { WasmTrustPolicy::Strict });
      for dep in loaded_cli_deps {
        loader = loader.with_dependency(dep);
      }
      if !preopen_for_loader.is_empty() {
        let mut wp = cordis_package_wasm::WasmWasiPolicy::bounded_logger();
        _ = (wp.preopened_dirs = preopen_for_loader, loader = loader.with_wasi_policy(wp));
      }
      #[cfg(any(feature = "http", feature = "server"))]
      let mut loader = loader.with_allow_loopback_http(allow_loopback_http);
      loader = if let Some(root) = validated_wasm_fs_root { loader.with_fs_root(root).map_err(StartupError::boot)? } else { loader };
      loader = if let Some(store) = trust_store { loader.with_trust_store(store) } else { loader };
      loader = if let Some(policy) = provenance_policy { loader.with_provenance_policy(policy) } else { loader };
      loader = if let Some(policy) = tuf_policy { loader.with_tuf_policy(policy).map_err(StartupError::boot)? } else { loader };
      Ok(loader)
    })
    .await?;
    warn_clamped_wasi_preopened_dirs(logger, &loader, &preloaded.effective_tree, &wasm_manifests, &sidecar_manifests);
    let (env_reload, components) = (EnvReloadRegistry::new(), ComponentMap::new());
    #[cfg(feature = "template")]
    let template_services = TemplateServiceRegistry::new();
    let deps = BuiltinComponentDeps {
      fs: fs.clone(),
      logger: logger.clone(),
      base_dir: Some(cfg_dir.clone()),
      env_map: Some(Arc::clone(&penv)),
      route_registry: bridges.route_registry.clone(),
      allow_loopback_http: config.allow_loopback_http,
      wasm_loader: Some(loader.clone()),
      env_reload: Some(env_reload.clone()),
      #[cfg(feature = "template")]
      template_registry: Some(template_services.clone()),
    };
    register_builtin_components_internal(&components, deps, opts.port_fallback, opts.inject_hmr_client, Some(Arc::clone(&bridges.live_env)));
    let (watched_env_paths, env_watches, env_watch_rx) = if config.watch {
      let (cfg_dir_b, env_opts_b, penv_b, logger_b) = (cfg_dir.clone(), config.env.clone(), Arc::clone(&penv), logger.clone());
      let (paths, by_dir) = boot_blocking("env watch target scan", move || Ok(collect_confined_env_watch_targets(&cfg_dir_b, &env_opts_b, &penv_b, &logger_b))).await?;
      let (watches, rx) = arm_env_watchers(&fs, by_dir).await;
      (paths, EnvWatchGuard(watches), rx)
    } else {
      (Vec::new(), EnvWatchGuard::new(), None)
    };
    let otlp_exporter = build_otlp_exporter_config(
      OtlpCliOverrides {
        endpoint: config.otlp_endpoint.as_deref(),
        traces_endpoint: config.otlp_traces_endpoint.as_deref(),
        metrics_endpoint: config.otlp_metrics_endpoint.as_deref(),
        logs_endpoint: config.otlp_logs_endpoint.as_deref(),
        headers: &config.otlp_headers,
        service_name: config.otlp_service_name.as_deref(),
        allow_private_ips: config.otlp_allow_private_ips,
        allow_loopback: config.allow_loopback_http,
      },
      |k| env_map.get(k).or_else(|| penv.get(k)).cloned(),
    )
    .map(|otlp_cfg| cordis_package_wasm::OtlpExporterHandle::start(otlp_cfg).map_err(|e| StartupError::boot(format!("failed to start OTLP exporter: {e}"))))
    .transpose()?;
    let oci_materializer: crate::include::OciMaterializer = {
      let (cfg_m, extra_keys_m, base_dir_m, cfg_dir_m) = (config.clone(), opts.extra_trust_keys.to_vec(), base_dir.clone(), cfg_dir.clone());
      Arc::new(move |mut tree| {
        let (cfg_m, extra_keys_m, base_dir_m, cfg_dir_m) = (cfg_m.clone(), extra_keys_m.clone(), base_dir_m.clone(), cfg_dir_m.clone());
        Box::pin(async move {
          materialize_declarative_oci_plugins(&mut tree, &cfg_m, &extra_keys_m, &base_dir_m, &cfg_dir_m).await?;
          Ok(tree)
        })
      })
    };
    let prelude_include = if config.prelude.is_empty() {
      None
    } else {
      let prelude_cfg = IncludeConfig { path: cfg_str.clone(), watch: false, env: icfg.env.clone(), env_prefix: icfg.env_prefix.clone(), ..Default::default() };
      let prelude_preloaded = crate::include::PreloadedInclude::from_items(config.prelude.clone());
      let prelude = match Include::start_with_wasm_loader_and_preloaded(
        ctx.clone(),
        fs.clone(),
        prelude_cfg,
        components.clone(),
        loader.clone(),
        prelude_preloaded,
        (wasm_manifests.clone(), Default::default(), otlp_exporter.clone(), Some(Arc::clone(&oci_materializer))),
      )
      .await
      {
        Ok(inc) => inc,
        Err(err) => {
          rollback_boot(None, None, &ctx, bridges, otlp_exporter).await;
          return Err(StartupError::boot(format!("prelude boot failed: {err}")));
        }
      };
      if let Err(err) = prelude.settle().await {
        rollback_boot(Some(prelude), None, &ctx, bridges, otlp_exporter).await;
        return Err(StartupError::boot(format!("prelude settle failed: {err}")));
      }
      Some(prelude)
    };
    let include =
      match Include::start_with_wasm_loader_and_preloaded(ctx.clone(), fs, icfg, components, loader.clone(), preloaded, (wasm_manifests, verified_boot, otlp_exporter.clone(), Some(oci_materializer)))
        .await
      {
        Ok(include) => include,
        Err(err) => {
          rollback_boot(prelude_include, None, &ctx, bridges, otlp_exporter).await;
          return Err(StartupError::boot(err));
        }
      };
    if let Err(err) = include.settle().await {
      rollback_boot(prelude_include, Some(include), &ctx, bridges, otlp_exporter).await;
      return Err(StartupError::boot(err));
    }
    include.clear_verified_boot_cache();
    let env_watch_task = env_watch_rx.map(|rx| {
      spawn_env_watcher_task(
        rx,
        EnvWatchCtx {
          cfg_path: cfg_str,
          env_opts: config.env.clone(),
          process_env: penv,
          include: include.clone(),
          live_env: Arc::clone(&bridges.live_env),
          env_reload: env_reload.clone(),
          logger: logger.clone(),
        },
      )
    });
    let ledger_out = config.ledger_out.as_deref().map(str::trim).filter(|s| !s.is_empty()).map(|raw| resolve_relative_path(&base_dir, raw));
    Ok(Self {
      ctx,
      prelude_include,
      include,
      loader,
      bridges,
      env_reload,
      #[cfg(feature = "template")]
      template_services,
      logger: logger.clone(),
      ledger_out,
      kv_store_path,
      otlp_exporter,
      _fs_mount,
      _wasm_fs_mount,
      watched_env_paths,
      env_watches,
      env_watch_task,
    })
  }
  pub async fn shutdown(mut self) {
    self.env_watch_task.take().into_iter().for_each(|t| t.abort());
    self.env_watches = EnvWatchGuard::new();
    #[cfg(feature = "template")]
    let template_ledger = self.ledger_out.is_some().then(|| self.template_services.snapshot_unified_ledger(self.ctx.get_service::<cordis_template::TemplateService>().map(|s| s.cache()))).flatten();
    #[cfg(not(feature = "template"))]
    let template_ledger: Option<IntegrityLedger> = None;
    let _ = self.include.dispose().await;
    if let Some(prelude) = self.prelude_include.take() {
      let _ = prelude.dispose().await;
    }
    let _ = (self.ctx.fiber().dispose().await, self.bridges.dispose());
    #[cfg(feature = "http")]
    if let Some(iso_ctx) = self.bridges.http_bridge_ctx.take() {
      let _ = iso_ctx.fiber().dispose().await;
    }
    if let Some(kv_path) = self.kv_store_path.clone().filter(|p| !self.bridges.kv_store.is_empty() || p.exists()) {
      persist_artifact_async(kv_path, "kv store snapshot", self.bridges.kv_store.export_snapshot(), &self.logger).await;
    }
    if let Some(exporter) = self.otlp_exporter.take() {
      exporter.shutdown().await;
    }
    if let Some(out_path) = self.ledger_out.clone() {
      let mut unified = IntegrityLedger::new();
      [Some(self.include.ledger_snapshot()), Some(self.include.wasm_plugins().ledger_snapshot()), Some(self.loader.ledger_snapshot()), template_ledger]
        .into_iter()
        .flatten()
        .for_each(|src| src.iter().for_each(|e| _ = unified.append(e.kind.clone(), e.payload_hash)));
      persist_artifact_async(out_path, "integrity ledger", unified.to_postcard().map_err(|e| format!("encode integrity ledger: {e}")), &self.logger).await;
    }
  }
}
pub(crate) async fn load_kv_store_snapshot(kv_store: &cordis_package_wasm::bridges::KvStore, kv_path: PathBuf) -> Result<(), String> {
  let kv = kv_store.clone();
  crate::blocking(
    move || -> Result<(), String> {
      let max_bytes = cordis_package_wasm::bridges::kv::DEFAULT_MAX_TOTAL_BYTES.saturating_mul(2).max(16 * 1024 * 1024);
      match cordis_fs::read_bounded_bytes(&kv_path, max_bytes) {
        Ok(bytes) => kv.import_snapshot(&bytes).map(|_| ()).map_err(|e| format!("failed to load kv store snapshot `{}`: {e}", kv_path.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("failed to read kv store snapshot `{}`: {e}", kv_path.display())),
      }
    },
    |e| format!("kv store snapshot load task failed: {e}"),
  )
  .await
}
async fn persist_artifact_async(path: PathBuf, label: &'static str, encoded: Result<Vec<u8>, String>, logger: &Logger) {
  let res = match encoded {
    Ok(bytes) => {
      let p = path.clone();
      tokio::task::spawn_blocking(move || write_file_atomic(&p, &bytes, label)).await.unwrap_or_else(|e| Err(format!("{label} write task failed: {e}")))
    }
    Err(e) => Err(e),
  };
  _ = res.inspect_err(|err| logger.error(vec![format!("failed to persist {label} to `{}`: {err}", path.display()).into()]));
}
#[doc(hidden)]
pub fn matches_env_watch_path(names: &HashSet<String>, rel: &str, is_dir: bool) -> bool {
  !is_dir && names.contains(rel)
}
pub async fn build_logger_async(config: &WorkerConfig) -> Result<Arc<LoggerService>, StartupError> {
  let Some(_) = config.log_file else { return build_logger(config) };
  let cfg = config.clone();
  boot_blocking("logger init", move || build_logger(&cfg)).await
}
pub(crate) async fn flush_logger_async(svc: Arc<LoggerService>) {
  let _ = tokio::task::spawn_blocking(move || svc.flush()).await;
}
pub async fn run_in_process_with_env(config: WorkerConfig, base_process_env: Option<&BTreeMap<String, String>>) -> Result<i32, StartupError> {
  run_in_process_with_boot_options(config, base_process_env, &[]).await
}
pub async fn run_in_process_with_boot_options(config: WorkerConfig, base_process_env: Option<&BTreeMap<String, String>>, extra_trust_keys: &[MlDsa65PublicKey]) -> Result<i32, StartupError> {
  let mut signals = ShutdownSignals::new().map_err(StartupError::boot)?;
  let svc = build_logger_async(&config).await?;
  let rt = match NativeRuntime::boot(&config, &svc.logger("cordis"), BootOptions { base_process_env, extra_trust_keys, ..Default::default() }).await {
    Ok(rt) => rt,
    Err(e) => return (flush_logger_async(svc).await, Err(e)).1,
  };
  _ = (signals.recv().await, rt.shutdown().await, flush_logger_async(svc).await);
  Ok(0)
}
pub async fn run_supervised_worker(socket_path: &Path) -> Result<i32, IpcError> {
  let mut signals = ShutdownSignals::new()?;
  let mut stream = UnixStream::connect(socket_path).await?;
  let Some(IpcMessage::ConfigBootstrap(bs)) = read_frame(&mut stream, DEFAULT_MAX_FRAME_SIZE).await? else { return Ok(1) };
  let Ok(svc) = build_logger_async(&bs.config).await.inspect_err(|e| eprintln!("cordis worker boot error: {e}")) else { return Ok(1) };
  let rt = match NativeRuntime::boot(&bs.config, &svc.logger("worker"), BootOptions::default()).await {
    Ok(rt) => rt,
    Err(e) => return (_ = (eprintln!("cordis worker boot error: {e}"), flush_logger_async(svc).await), Ok(1)).1,
  };
  let exit_code = if let Err(err) = write_frame(&mut stream, &IpcMessage::Start(StartPayload { daemon: bs.config.daemon.clone() }), DEFAULT_MAX_FRAME_SIZE).await {
    eprintln!("cordis worker ipc error: {err}");
    1
  } else {
    let (mut rd, mut wr) = stream.into_split();
    let mut heartbeat = bs.config.daemon.heartbeat_interval_ms.filter(|&ms| ms > 0).or_else(|| bs.config.daemon.heartbeat_timeout_ms.filter(|&ms| ms > 0).map(|ms| (ms / 3).max(1))).and_then(|ms| {
      let period = Duration::from_millis(ms);
      let start = tokio::time::Instant::now().checked_add(period)?;
      let mut iv = tokio::time::interval_at(start, period);
      iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
      Some(iv)
    });
    loop {
      let mut read_fut = std::pin::pin!(read_frame(&mut rd, DEFAULT_MAX_FRAME_SIZE));
      let msg = loop {
        tokio::select! {
          res = &mut read_fut => break Some(res),
          _ = async { match heartbeat.as_mut() { Some(iv) => { iv.tick().await; } None => std::future::pending::<()>().await } } => {
            if write_frame(&mut wr, &IpcMessage::Heartbeat(HeartbeatPayload { timestamp_ms: now_epoch_ms() }), DEFAULT_MAX_FRAME_SIZE).await.is_err() { break None; }
          }
          sig = signals.recv() => {
            let _ = write_frame(&mut wr, &IpcMessage::Exit(ExitPayload { signal: Some(sig), reason: None }), DEFAULT_MAX_FRAME_SIZE).await;
            break None;
          }
        }
      };
      match msg {
        None | Some(Ok(Some(IpcMessage::Exit(_)) | None)) => break 0,
        Some(Ok(_)) => {}
        Some(Err(err)) => break (eprintln!("cordis worker ipc error: {err}"), 1).1,
      }
    }
  };
  _ = (rt.shutdown().await, flush_logger_async(svc).await);
  Ok(exit_code)
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WatchBatch<T> {
  pub items: Vec<T>,
  pub overflowed: bool,
}
#[derive(Debug)]
pub struct WatchDebouncer<T: Eq + Hash> {
  window: Duration,
  max_wait: Duration,
  max_pending: usize,
  pending: FxHashSet<T>,
  first_event_at: Option<Instant>,
  deadline: Option<Instant>,
  overflowed: bool,
}
impl<T: Eq + Hash> WatchDebouncer<T> {
  pub fn new(window: Duration) -> Self {
    Self::with_limits(window, window.saturating_mul(4), DEFAULT_WATCH_MAX_PENDING)
  }
  pub fn with_limits(window: Duration, max_wait: Duration, max_pending: usize) -> Self {
    Self { window, max_wait: max_wait.max(window), max_pending, pending: FxHashSet::default(), first_event_at: None, deadline: None, overflowed: false }
  }
  fn bump_deadline(&mut self, now: Instant) {
    let first = *self.first_event_at.get_or_insert(now);
    self.deadline = match (now.checked_add(self.window), first.checked_add(self.max_wait)) {
      (Some(a), Some(b)) => Some(a.min(b)),
      (Some(a), None) | (None, Some(a)) => Some(a),
      (None, None) => None,
    };
  }
  pub fn push(&mut self, item: T, now: Instant) {
    if self.pending.len() < self.max_pending {
      _ = self.pending.insert(item)
    } else if !self.pending.contains(&item) {
      self.overflowed = true
    }
    self.bump_deadline(now);
  }
  fn mark_overflow(&mut self, now: Instant) {
    (self.overflowed = true, self.bump_deadline(now)).0
  }
  pub fn deadline(&self) -> Option<Instant> {
    self.deadline
  }
  pub fn pending_len(&self) -> usize {
    self.pending.len()
  }
  pub fn is_overflowed(&self) -> bool {
    self.overflowed
  }
  pub fn drain_ready(&mut self, now: Instant) -> Option<WatchBatch<T>> {
    let true = now >= self.deadline? else { return None };
    (self.deadline, self.first_event_at) = (None, None);
    Some(WatchBatch { items: self.pending.drain().collect(), overflowed: std::mem::take(&mut self.overflowed) })
  }
}
pub async fn next_debounced_batch<T: Eq + Hash>(rx: &mut mpsc::Receiver<T>, overflow: &AtomicBool, deb: &mut WatchDebouncer<T>) -> Option<WatchBatch<T>> {
  loop {
    overflow.swap(false, Ordering::AcqRel).then(|| deb.mark_overflow(tokio::time::Instant::now().into_std()));
    tokio::select! {
      biased;
      _ = async { if let Some(dl) = deb.deadline() { tokio::time::sleep_until(dl.into()).await; } else { std::future::pending::<()>().await; } } => {
        let now = tokio::time::Instant::now().into_std();
        overflow.swap(false, Ordering::AcqRel).then(|| deb.mark_overflow(now));
        if let Some(mut batch) = deb.drain_ready(now) {
          batch.overflowed |= overflow.swap(false, Ordering::AcqRel);
          return Some(batch);
        }
      }
      maybe_item = rx.recv() => {
        let item = maybe_item?;
        let now = tokio::time::Instant::now().into_std();
        _ = (deb.push(item, now), overflow.swap(false, Ordering::AcqRel).then(|| deb.mark_overflow(now)));
      }
    }
  }
}
pub(crate) fn build_tuf_freshness_policy(
  require_tuf: bool, tuf_state: Option<&str>, tuf_targets_threshold: Option<usize>, base_dir: &Path,
) -> Result<Option<cordis_package_wasm::TufFreshnessPolicy>, String> {
  if !require_tuf && tuf_state.is_none() && tuf_targets_threshold.is_none() {
    return Ok(None);
  }
  let threshold = tuf_targets_threshold.unwrap_or(1);
  ensure(threshold > 0, || "`--tuf-targets-threshold` must be greater than zero".to_owned())?;
  let mut policy = cordis_package_wasm::TufFreshnessPolicy::new().with_targets_threshold(threshold);
  if let Some(raw) = tuf_state {
    let trimmed = raw.trim();
    ensure(!trimmed.is_empty(), || "`--tuf-state` requires a non-empty file path".to_owned())?;
    policy = policy.with_state_path(resolve_relative_path(base_dir, trimmed));
  }
  Ok(Some(policy))
}
pub(crate) fn build_slsa_provenance_policy(
  require_provenance: bool, builders: &[String], build_types: &[String], max_age_secs: Option<u64>, min_finished_on_unix_secs: Option<u64>,
) -> Result<Option<cordis_package_wasm::SlsaProvenancePolicy>, String> {
  let mut trimmed_builders = Vec::with_capacity(builders.len());
  for raw in builders {
    let t = raw.trim();
    ensure(!t.is_empty(), || "SLSA provenance builder URI cannot be empty or whitespace-only".to_owned())?;
    trimmed_builders.push(t);
  }
  let mut trimmed_build_types = Vec::with_capacity(build_types.len());
  for raw in build_types {
    let t = raw.trim();
    ensure(!t.is_empty(), || "SLSA provenance buildType URI cannot be empty or whitespace-only".to_owned())?;
    trimmed_build_types.push(t);
  }
  if !require_provenance && trimmed_builders.is_empty() && trimmed_build_types.is_empty() && max_age_secs.is_none() && min_finished_on_unix_secs.is_none() {
    return Ok(None);
  }
  let mut policy = cordis_package_wasm::SlsaProvenancePolicy::new();
  if trimmed_builders.is_empty() {
    policy = policy.allow_any_builder();
  } else {
    for bid in trimmed_builders {
      policy = policy.allow_builder(bid);
    }
  }
  if trimmed_build_types.is_empty() {
    policy = policy.allow_any_build_type();
  } else {
    for bt in trimmed_build_types {
      policy = policy.allow_build_type(bt);
    }
  }
  if let Some(max_age) = max_age_secs {
    policy = policy.with_max_age_secs(max_age);
  }
  if let Some(min_ts) = min_finished_on_unix_secs {
    policy = policy.require_min_finished_on(min_ts);
  }
  Ok(Some(policy))
}
pub async fn run_debounced_channel_loop<T: Eq + Hash, F: FnMut(WatchBatch<T>) -> Fut, Fut: Future<Output = bool>>(
  mut rx: mpsc::Receiver<T>, overflow: Arc<AtomicBool>, mut deb: WatchDebouncer<T>, mut on_batch: F,
) {
  while let Some(batch) = next_debounced_batch(&mut rx, &overflow, &mut deb).await {
    let true = on_batch(batch).await else { break };
  }
}

#[cfg(all(feature = "http", feature = "json"))]
fn is_loopback_oci_registry(registry: &str) -> bool {
  let host = if let Some(rest) = registry.strip_prefix('[') { rest.split(']').next().unwrap_or("") } else { registry.split(':').next().unwrap_or("") };
  host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1"
}

fn collect_oci_plugin_refs(items: &[ConfigValue], out: &mut Vec<String>) {
  for item in items {
    if item.get("disabled") == Some(&ConfigValue::Bool(true)) {
      continue;
    }
    if let Some(name) = item.get("name").and_then(ConfigValue::as_str) {
      if name == "@cordisjs/group" {
        if let Some(ConfigValue::Array(children)) = item.get("config") {
          collect_oci_plugin_refs(children, out);
        }
      } else if crate::signing::is_oci_plugin_ref(name) {
        out.push(name.trim().to_owned());
      }
    }
    if let Some(ConfigValue::Array(plugins)) = item.get("plugins") {
      collect_oci_plugin_refs(plugins, out);
    }
  }
}

#[cfg(all(feature = "http", feature = "json"))]
fn rewrite_oci_plugin_refs(items: &mut [ConfigValue], resolved: &HashMap<String, String>) {
  for item in items {
    if item.get("disabled") == Some(&ConfigValue::Bool(true)) {
      continue;
    }
    let is_group = item.get("name").and_then(ConfigValue::as_str) == Some("@cordisjs/group");
    if let Some(obj) = item.as_object_mut() {
      if is_group {
        if let Some(ConfigValue::Array(children)) = obj.get_mut("config") {
          rewrite_oci_plugin_refs(children, resolved);
        }
      } else if let Some(ConfigValue::String(name)) = obj.get_mut("name")
        && let Some(local_rel) = resolved.get(name.trim())
      {
        *name = local_rel.clone();
      }
      if let Some(ConfigValue::Array(plugins)) = obj.get_mut("plugins") {
        rewrite_oci_plugin_refs(plugins, resolved);
      }
    }
  }
}

async fn materialize_declarative_oci_plugins(effective_tree: &mut [ConfigValue], config: &WorkerConfig, extra_trust_keys: &[MlDsa65PublicKey], base_dir: &Path, cfg_dir: &Path) -> Result<(), String> {
  let mut refs = Vec::new();
  collect_oci_plugin_refs(effective_tree, &mut refs);
  if refs.is_empty() {
    return Ok(());
  }
  #[cfg(not(all(feature = "http", feature = "json")))]
  {
    let _ = (config, extra_trust_keys, base_dir, cfg_dir);
    Err("declarative `oci://` plugins require the `http` and `json` features".to_owned())
  }
  #[cfg(all(feature = "http", feature = "json"))]
  {
    let resolve_key = |raw: &str| -> String {
      let p = resolve_relative_path(base_dir, raw);
      if p.exists() {
        return p.to_string_lossy().into_owned();
      }
      let p2 = resolve_relative_path(cfg_dir, raw);
      if p2.exists() { p2.to_string_lossy().into_owned() } else { p.to_string_lossy().into_owned() }
    };
    let trust_keys: Vec<String> = config.trust_keys.iter().map(|k| resolve_key(k)).collect();
    let cache_dir = config.oci_cache_dir.as_deref().map(|p| resolve_relative_path(base_dir, p).to_string_lossy().into_owned());
    let ca_cert = config.oci_ca_cert.as_deref().map(|p| resolve_relative_path(base_dir, p).to_string_lossy().into_owned());
    let mut resolved = HashMap::with_capacity(refs.len());
    for full_ref in refs {
      if resolved.contains_key(&full_ref) {
        continue;
      }
      let raw_ref = full_ref.strip_prefix("oci://").unwrap_or(&full_ref).trim();
      let parsed = crate::oci::OciReference::parse(raw_ref)?;
      let ref_hash = cordis_integrity::blake3_hash(raw_ref.as_bytes()).to_hex();
      let rel_wasm = format!(".cordis/oci-plugins/{}/{}", &ref_hash[..16], parsed.default_wasm_filename());
      let abs_wasm = cfg_dir.join(&rel_wasm);
      let insecure_http = config.oci_insecure_http || (config.allow_loopback_http && is_loopback_oci_registry(&parsed.registry));
      crate::oci::run_oci_pull_with_extra_keys(
        &crate::OciPullOptions {
          reference: raw_ref.to_owned(),
          out_path: Some(abs_wasm.to_string_lossy().into_owned()),
          trust_keys: trust_keys.clone(),
          allow_unsigned_wasm: config.allow_unsigned_wasm,
          require_provenance: config.require_provenance,
          provenance_builders: config.provenance_builders.clone(),
          provenance_build_types: config.provenance_build_types.clone(),
          provenance_max_age_secs: config.provenance_max_age_secs,
          provenance_min_finished_on_unix_secs: config.provenance_min_finished_on_unix_secs,
          require_tuf: config.require_tuf,
          tuf_state: config.tuf_state.as_deref().map(|p| resolve_relative_path(base_dir, p).to_string_lossy().into_owned()),
          tuf_targets_threshold: config.tuf_targets_threshold,
          cache_dir: cache_dir.clone(),
          ca_cert: ca_cert.clone(),
          insecure_http,
          ..Default::default()
        },
        extra_trust_keys,
      )
      .await?;
      resolved.insert(full_ref, rel_wasm);
    }
    rewrite_oci_plugin_refs(effective_tree, &resolved);
    Ok(())
  }
}
