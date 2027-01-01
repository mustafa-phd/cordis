use super::*;

#[cfg(all(feature = "runtime", not(target_arch = "wasm32"), feature = "template"))]
impl TemplateServiceRegistry {
  pub fn new() -> Self {
    Self { state: Arc::new(Mutex::new(State::default())), next_id: Arc::new(AtomicU64::new(1)) }
  }
  #[doc(hidden)]
  pub fn identity_key(&self) -> usize {
    Arc::as_ptr(&self.state) as usize
  }
  fn active_in(st: &State) -> Vec<Arc<cordis_template::TemplateService>> {
    st.entries.values().map(|(s, _, _)| Arc::clone(s)).collect()
  }
  pub fn active_services(&self) -> Vec<Arc<cordis_template::TemplateService>> {
    Self::active_in(&lock(&self.state))
  }
  pub fn register(&self, svc: Arc<cordis_template::TemplateService>) -> u64 {
    self.register_with_root_and_paths(svc, None, Vec::new())
  }
  pub fn register_with_root(&self, svc: Arc<cordis_template::TemplateService>, root: Option<PathBuf>) -> u64 {
    let root = root.map(|r| std::fs::canonicalize(&r).unwrap_or(r));
    self.register_with_root_and_paths(svc, root, Vec::new())
  }
  #[cfg(feature = "hmr")]
  pub(crate) fn cache_info(&self, cache: &Arc<RwLock<cordis_template::TemplateCache>>) -> (Option<PathBuf>, Vec<PathBuf>) {
    lock(&self.state).entries.values().find_map(|(svc, root, paths)| Arc::ptr_eq(&svc.cache(), cache).then(|| (root.clone(), paths.clone()))).unwrap_or_default()
  }
  #[cfg(all(feature = "hmr", feature = "builder"))]
  pub(crate) fn root_dirs(&self) -> Vec<PathBuf> {
    lock(&self.state).entries.values().filter_map(|(_, root, _)| root.as_ref().filter(|p| !p.as_os_str().is_empty()).cloned()).collect()
  }
  pub(super) fn register_with_root_and_paths(&self, svc: Arc<cordis_template::TemplateService>, root: Option<PathBuf>, paths: Vec<PathBuf>) -> u64 {
    let id = self.next_id.fetch_add(1, Ordering::Relaxed);
    let (listeners, notify_svc) = {
      let mut st = lock(&self.state);
      let listeners: Vec<_> = st.listeners.values().cloned().collect();
      let notify_svc = (!listeners.is_empty()).then(|| Arc::clone(&svc));
      st.entries.insert(id, (svc, root, paths));
      (listeners, notify_svc)
    };
    if let Some(svc) = notify_svc {
      listeners.into_iter().for_each(|cb| cb(TemplateServiceEvent::Added(Arc::clone(&svc))));
    }
    id
  }
  pub fn unregister(&self, id: u64) {
    let Some((svc, _, _)) = lock(&self.state).entries.remove(&id) else { return };
    let archived: Vec<_> = read(&svc.cache()).ledger().iter().cloned().collect();
    let listeners: Vec<_> = {
      let mut st = lock(&self.state);
      (!st.entries.values().any(|(a, _, _)| Arc::ptr_eq(&a.cache(), &svc.cache()))).then(|| archived.into_iter().for_each(|e| _ = st.archived_ledger.append(e.kind, e.payload_hash)));
      st.listeners.values().cloned().collect()
    };
    listeners.into_iter().for_each(|cb| cb(TemplateServiceEvent::Removed(Arc::clone(&svc))));
  }
  pub fn subscribe<F: Fn(TemplateServiceEvent) + Send + Sync + 'static>(&self, cb: F) -> (Vec<Arc<cordis_template::TemplateService>>, Box<dyn FnOnce() + Send>) {
    let sub_id = self.next_id.fetch_add(1, Ordering::Relaxed);
    let active = {
      let mut st = lock(&self.state);
      st.listeners.insert(sub_id, Arc::new(cb));
      Self::active_in(&st)
    };
    let state = Arc::clone(&self.state);
    (active, Box::new(move || _ = lock(&state).listeners.remove(&sub_id)))
  }
  pub(super) fn snapshot_unified_ledger(&self, root_cache: Option<Arc<RwLock<cordis_template::TemplateCache>>>) -> Option<IntegrityLedger> {
    let (active, mut merged) = {
      let st = lock(&self.state);
      (Self::active_in(&st), st.archived_ledger.clone())
    };
    let mut seen = HashSet::with_capacity(active.len() + 1);
    let deduped: Vec<_> = root_cache.into_iter().chain(active.into_iter().map(|s| s.cache())).filter(|c| seen.insert(Arc::as_ptr(c) as usize)).collect();
    let false = (merged.is_empty() && deduped.is_empty()) else { return None };
    deduped.into_iter().for_each(|c| read(&c).ledger().iter().for_each(|e| _ = merged.append(e.kind.clone(), e.payload_hash)));
    Some(merged)
  }
}
pub(super) fn reg_async<F: Fn(Context, Arc<ConfigValue>) -> Fut + Send + Sync + 'static, Fut: Future<Output = Result<EffectOutput, CoreError>> + Send + 'static>(
  map: &ComponentMap, name: &'static str, f: F,
) {
  let f = Arc::new(f);
  map.register(
    name,
    CoreComponent::from_executor(Arc::new(move |ctx, raw| {
      let f = Arc::clone(&f);
      Box::pin(async move { f(ctx, raw.downcast::<ConfigValue>().map_err(|_| CoreError::custom(format!("{name} config mismatch")))?).await })
    }))
    .with_name(name),
  );
}
pub(super) fn emit_log(logger: &Logger, target: &str, level: u8, message: String, fields: Vec<(String, String)>) {
  let mut ch = if fields.is_empty() { logger.clone() } else { logger.child(fields.into_iter().map(|(k, v)| (k, LogValue::String(v)))) };
  (!target.trim().is_empty()).then(|| ch.name = target.trim().to_owned());
  [Logger::error, Logger::warn, Logger::info, Logger::debug, Logger::trace][usize::from(level.min(4))](&ch, vec![message.into()]);
}
pub(super) fn sync_disposer<R>(f: impl FnOnce() -> R + Send + 'static) -> EffectOutput {
  EffectOutput::sync(move || (_ = f(), Ok(())).1)
}
pub(super) fn resolve_kv_store_path(kv_store: Option<&str>, base_dir: &Path, cfg_dir: &Path) -> Option<PathBuf> {
  match kv_store.map(str::trim).filter(|s| !s.is_empty()) {
    Some(raw) if raw.eq_ignore_ascii_case("memory") => None,
    Some(raw) => Some(resolve_relative_path(base_dir, raw)),
    None => Some(cfg_dir.join(".cordis").join("kv.postcard")),
  }
}
pub(super) fn resolve_blob_store_path(blob_store: Option<&str>, base_dir: &Path) -> Option<PathBuf> {
  match blob_store.map(str::trim).filter(|s| !s.is_empty()) {
    Some(raw) if raw.eq_ignore_ascii_case("memory") => None,
    Some(raw) => Some(resolve_relative_path(base_dir, raw)),
    None => None,
  }
}
pub(super) fn reg_sync<F: Fn(Context, Arc<ConfigValue>) -> Result<EffectOutput, CoreError> + Send + Sync + 'static>(map: &ComponentMap, name: &'static str, f: F) {
  map.register(name, CoreComponent::with_config::<ConfigValue, _>(f).with_name(name));
}
pub(super) async fn arm_env_watchers(fs: &Fs, by_dir: HashMap<PathBuf, HashSet<String>>) -> (Vec<(Arc<Watcher>, Box<dyn FnOnce() + Send>)>, Option<mpsc::Receiver<()>>) {
  let false = by_dir.is_empty() else { return (Vec::new(), None) };
  let ((tx, rx), mut handles) = (mpsc::channel::<()>(1), Vec::new());
  for (dir, names) in by_dir {
    let Ok(url) = Url::from_directory_path(&dir) else { continue };
    let filter = WatchFilter::Predicate(Arc::new(move |rel, is_dir| matches_env_watch_path(&names, rel, is_dir)));
    if let Ok(w) = fs.watch_async_with(url, WatchOptions { debounce_ms: Some(15), filter: Some(filter), recursive: false, ..Default::default() }).await {
      let tx_c = tx.clone();
      let unsub = w.on_change(move |_| _ = tx_c.try_send(()));
      if w.wait_ready().await.is_err() {
        unsub();
        w.dispose();
        continue;
      }
      handles.push((w, unsub));
    }
  }
  if handles.is_empty() { (Vec::new(), None) } else { (handles, Some(rx)) }
}
pub(super) fn register_wasm_rpc_bridges(
  ctx: &Context, logger: &Logger, env_allow: &[String], variables_entries: &[(String, String)], initial_env: Option<Arc<BTreeMap<String, String>>>, allow_loopback_http: bool,
  provide_default_http: bool,
) -> Result<RegisteredWasmBridges, CoreError> {
  use cordis_package_wasm::wire::services as ws;
  let allow: HashSet<String> = env_allow.iter().map(|k| k.trim()).filter(|k| !k.is_empty()).map(ToOwned::to_owned).collect();
  let var_allow = allow.clone();
  let live_env: LiveEnvMap = Arc::new(RwLock::new(initial_env.unwrap_or_else(|| Arc::new(std::env::vars().collect()))));
  let (kv, ev, route_registry) = (wasm_bridges::KvStore::new(), Arc::clone(&live_env), wasm_bridges::ServerRouteRegistry::new());
  let (messaging_broker, messaging_backend) = cordis_package_wasm::MessagingBroker::in_memory();
  ctx.provide_named(WASM_MESSAGING_BROKER_SERVICE, Arc::clone(&messaging_backend))?;
  let variables = wasm_bridges::VariablesStore::new().with_provider(move |_, k| var_allow.contains(k).then(|| read(&ev).get(k).cloned()).flatten());
  variables_entries.iter().for_each(|(k, v)| variables.set(k.clone(), v.clone()));
  let lt = logger.clone();
  let log_svc = wasm_bridges::logger_rpc_service_with_sink(move |e| {
    use ws::logger::LogLevel::*;
    emit_wasm_log(&lt, &[Error, Warn, Info, Debug, Trace], &e.level, &e.target, e.message, e.fields);
  });
  pn(ctx, ws::SERVICE_LOGGER, log_svc)?;
  let er = Arc::clone(&live_env);
  pn(ctx, ws::SERVICE_ENV, wasm_bridges::env_rpc_service_with_keys(allow, move |k| read(&er).get(k).cloned()))?;
  pn(ctx, ws::SERVICE_KV, wasm_bridges::kv_rpc_service(kv.clone()))?;
  pn(ctx, ws::SERVICE_VARIABLES, wasm_bridges::variables_rpc_service(variables.clone()))?;
  #[cfg(feature = "server")]
  pn(ctx, ws::SERVICE_SERVER, wasm_bridges::server_rpc_service(route_registry.clone()))?;
  #[cfg(feature = "timer")]
  pn(ctx, ws::SERVICE_TIMER, wasm_bridges::timer_rpc_service(ctx.clone()))?;
  #[cfg(feature = "http")]
  let http_bridge_ctx = {
    let isolated_ctx = Context::new();
    if let Ok(fb) = Http::register(&isolated_ctx, HttpConfig::default()) {
      provide_default_http.then(|| pn(ctx, "std:http", fb.clone())).transpose()?;
      let policy = wasm_bridges::WasmHttpPolicy::default().with_allow_loopback(allow_loopback_http);
      pn(ctx, ws::SERVICE_HTTP, wasm_bridges::http_client_rpc_service_with_policy(Arc::new(fb), policy))?;
      Some(isolated_ctx)
    } else {
      None
    }
  };
  #[cfg(not(feature = "http"))]
  let _ = (allow_loopback_http, provide_default_http);
  Ok(RegisteredWasmBridges {
    live_env,
    route_registry,
    kv_store: kv,
    variables_store: variables,
    messaging_broker,
    messaging_backend,
    #[cfg(feature = "http")]
    http_bridge_ctx,
  })
}
pub(super) fn collect_confined_env_watch_targets(
  cfg_dir: &Path, env_options: &EnvLoadOptions, process_env: &BTreeMap<String, String>, logger: &Logger,
) -> (Vec<PathBuf>, HashMap<PathBuf, HashSet<String>>) {
  let empty = || (Vec::new(), HashMap::new());
  let false = env_options.no_env else { return empty() };
  let candidates = if !env_options.env_files.is_empty() {
    env_options.env_files.clone()
  } else {
    let Ok(c) = resolve_cli_env_files(env_options, process_env) else { return empty() };
    c
  };
  let Ok(cfg_canon) = std::fs::canonicalize(cfg_dir) else { return empty() };
  let warn = |msg: String| logger.warn(vec![msg.into()]);
  let (mut watched, mut by_dir) = (Vec::new(), HashMap::<PathBuf, HashSet<String>>::new());
  for raw in candidates {
    if raw.as_bytes().contains(&0) {
      warn(format!("skipping .env watcher candidate containing NUL byte: {raw:?}"));
      continue;
    }
    let trimmed = raw.trim();
    if trimmed.is_empty() {
      continue;
    }
    let p = Path::new(trimmed);
    if has_traversal_or_abs(p) {
      warn(format!("skipping .env watcher candidate `{trimmed}`: path must be relative to config directory"));
      continue;
    }
    let joined = cfg_dir.join(p);
    let parent_canon = match canonicalize_under_canon_root(&cfg_canon, non_empty_parent(&joined).unwrap_or(cfg_dir), true) {
      Ok(c) => c,
      Err(ConfineError::Escapes) => {
        warn(format!("skipping .env watcher candidate `{trimmed}`: resolved parent escapes config directory `{}`", cfg_canon.display()));
        continue;
      }
      Err(_) => continue,
    };
    joined.file_name().and_then(|n| n.to_str()).into_iter().for_each(|name| _ = (by_dir.entry(parent_canon.clone()).or_default().insert(name.to_owned()), watched.push(parent_canon.join(name))));
  }
  (watched, by_dir)
}
pub(super) struct EnvWatchCtx {
  pub(super) cfg_path: String,
  pub(super) env_opts: EnvLoadOptions,
  pub(super) process_env: Arc<BTreeMap<String, String>>,
  pub(super) include: Include,
  pub(super) live_env: LiveEnvMap,
  pub(super) env_reload: EnvReloadRegistry,
  pub(super) logger: Logger,
}
pub(super) fn spawn_env_watcher_task(rx: mpsc::Receiver<()>, w: EnvWatchCtx) -> JoinHandle<()> {
  let w = Arc::new(w);
  tokio::spawn(async move {
    let deb = WatchDebouncer::with_limits(Duration::from_millis(50), Duration::from_millis(250), 1);
    run_debounced_channel_loop(rx, Arc::new(AtomicBool::new(false)), deb, move |_| {
      let w = Arc::clone(&w);
      async move {
        let (cfg_str, env_opts, penv) = (w.cfg_path.clone(), w.env_opts.clone(), Arc::clone(&w.process_env));
        match tokio::task::spawn_blocking(move || load_cli_env_for_config(&cfg_str, &env_opts, Some(&penv))).await {
          Ok(Ok(res)) => {
            let next_map = Arc::new(res.loaded.env.as_map().clone());
            let ienv: HashMap<String, String> = next_map.iter().map(|(k, v)| (k.clone(), v.clone())).collect();
            let prev_map = std::mem::replace(&mut *cordis_core::lock::write(&w.live_env), next_map);
            match w.include.refresh_with_env(Arc::new(ienv)).await {
              Ok(()) => w.env_reload.reload_all().await,
              Err(err) => {
                *cordis_core::lock::write(&w.live_env) = prev_map;
                w.logger.error(vec![format!("failed to refresh config after .env reload: {err}").into()]);
              }
            }
          }
          Ok(Err(err)) => w.logger.error(vec![format!("failed to reload .env files: {err}").into()]),
          Err(err) => w.logger.error(vec![format!("failed to reload .env files: task failed: {err}").into()]),
        }
        true
      }
    })
    .await;
  })
}
pub(crate) fn resolve_host_wasi_preopened_dirs(dirs: &[cordis_package_wasm::WasmWasiPreopenDir], base_dir: &Path) -> Result<Vec<cordis_package_wasm::WasmWasiPreopenDir>, String> {
  let mut seen_guests = HashSet::with_capacity(dirs.len());
  let mut out = Vec::with_capacity(dirs.len());
  for dir in dirs {
    let (host, guest) = crate::cli::validate_wasi_dir_paths(&dir.host_path, &dir.guest_path, None)?;
    ensure(seen_guests.insert(crate::cli::normalize_wasi_guest_path(guest)), || format!("duplicate `--dir` guest path `{guest}`"))?;
    let canon = std::fs::canonicalize(resolve_relative_path(base_dir, host)).map_err(|e| format!("WASI `--dir` host path `{host}`: {e}"))?;
    ensure(canon.is_dir(), || format!("WASI `--dir` host path `{host}` is not a directory"))?;
    out.push(cordis_package_wasm::WasmWasiPreopenDir { host_path: canon.to_string_lossy().into_owned(), guest_path: guest.to_owned(), mode: dir.mode });
  }
  Ok(out)
}
pub(super) fn warn_clamped_wasi_preopened_dirs(
  logger: &Logger, loader: &WasmPluginLoader, effective_tree: &[ConfigValue], wasm_manifests: &crate::wasm_host::WasmManifestRegistry,
  sidecar_manifests: &[(Option<String>, cordis_package_wasm::WasmPluginManifest)],
) {
  let mut warned = HashSet::new();
  let mut check_manifest = |m: &cordis_package_wasm::WasmPluginManifest| {
    let Some(req_wasi) = m.wasi.as_ref().filter(|w| !w.preopened_dirs.is_empty()) else { return };
    let Ok(eff) = loader.resolve_manifest_wasi_policy(m) else { return };
    for req in &req_wasi.preopened_dirs {
      let norm_guest = crate::cli::normalize_wasi_guest_path(&req.guest_path);
      let true = warned.insert((m.name.clone(), norm_guest.clone())) else { continue };
      let msg = match eff.preopened_dirs.iter().find(|e| crate::cli::normalize_wasi_guest_path(&e.guest_path) == norm_guest) {
        None => Some(format!("WASM plugin `{}` requested WASI preopened dir `{}::{}` ({:?}) which was dropped by host `--dir` ceiling", m.name, req.host_path, req.guest_path, req.mode)),
        Some(e) if req.mode == cordis_package_wasm::WasmWasiPreopenMode::ReadWrite && e.mode == cordis_package_wasm::WasmWasiPreopenMode::ReadOnly => {
          Some(format!("WASM plugin `{}` requested read-write WASI preopened dir `{}::{}` which was downgraded to read-only by host `--dir` ceiling", m.name, req.host_path, req.guest_path))
        }
        Some(_) => None,
      };
      msg.into_iter().for_each(|msg| emit_log(logger, "cordis", 1, msg, Vec::new()));
    }
  };
  sidecar_manifests.iter().map(|(_, m)| m).chain(wasm_manifests.all_manifests().map(|(_, m)| m)).for_each(&mut check_manifest);
  _ = crate::wasm_host::walk_wasm_decls(effective_tree, |decl, _| -> Result<(), ()> {
    crate::wasm_host::parse_decl_wasm_manifest(decl).into_iter().for_each(|m| check_manifest(&m));
    Ok(())
  });
}

type SqlRow = Vec<cordis_package_wasm::SqlValue>;
type SqlTablesMap = HashMap<(String, String), Vec<SqlRow>>;
type SqlStagedTx = (String, Vec<(String, SqlRow)>);
type ParsedSqlExec = (Option<String>, Option<SqlRow>, bool);

struct InMemorySqlBackend {
  tables: std::sync::Mutex<SqlTablesMap>,
  connections: std::sync::Mutex<HashMap<String, String>>,
  transactions: std::sync::Mutex<HashMap<String, SqlStagedTx>>,
  next_id: std::sync::atomic::AtomicU64,
}

impl InMemorySqlBackend {
  fn new() -> Arc<Self> {
    Arc::new(Self {
      tables: std::sync::Mutex::new(HashMap::new()),
      connections: std::sync::Mutex::new(HashMap::new()),
      transactions: std::sync::Mutex::new(HashMap::new()),
      next_id: std::sync::atomic::AtomicU64::new(1),
    })
  }
  fn lock_err() -> cordis_package_wasm::SqlError {
    cordis_package_wasm::SqlError::Connection("in-memory sql store lock poisoned".to_owned())
  }
  fn run_query(&self, db: &str, sql: &str, params: &[cordis_package_wasm::SqlValue]) -> Result<cordis_package_wasm::SqlRowSet, cordis_package_wasm::SqlError> {
    use cordis_package_wasm::{SqlColumn, SqlError, SqlRowSet, SqlValue};
    let trimmed = sql.trim().trim_end_matches(';').trim();
    let upper = trimmed.to_ascii_uppercase();
    if upper == "SELECT 1" {
      return Ok(SqlRowSet { columns: vec![SqlColumn { name: "1".into(), type_name: "s64".into() }], rows: vec![vec![SqlValue::S64(1)]] });
    }
    if upper == "SELECT $1" || upper == "SELECT ?" {
      let val = params.first().cloned().unwrap_or(SqlValue::Null);
      return Ok(SqlRowSet { columns: vec![SqlColumn { name: "value".into(), type_name: "any".into() }], rows: vec![vec![val]] });
    }
    if let Some(rest) = upper.strip_prefix("SELECT * FROM ") {
      let table = rest.split_whitespace().next().unwrap_or("").trim_matches(['"', '`', '\'']).to_ascii_lowercase();
      let tables = self.tables.lock().map_err(|_| Self::lock_err())?;
      let rows = tables.get(&(db.to_owned(), table)).cloned().unwrap_or_default();
      let cols = rows.first().map(|r| (0..r.len()).map(|i| SqlColumn { name: format!("col_{i}"), type_name: "any".into() }).collect()).unwrap_or_default();
      return Ok(SqlRowSet { columns: cols, rows });
    }
    Err(SqlError::InvalidQuery(format!("unsupported in-memory sql query: {trimmed}")))
  }
  fn parse_execute(sql: &str, params: &[cordis_package_wasm::SqlValue]) -> Result<ParsedSqlExec, cordis_package_wasm::SqlError> {
    use cordis_package_wasm::SqlError;
    let trimmed = sql.trim().trim_end_matches(';').trim();
    let upper = trimmed.to_ascii_uppercase();
    if upper.starts_with("CREATE TABLE ") {
      let rest = upper.trim_start_matches("CREATE TABLE ").trim_start_matches("IF NOT EXISTS ").trim();
      let table = rest.split(|c: char| c.is_whitespace() || c == '(').next().unwrap_or("").trim_matches(['"', '`', '\'']).to_ascii_lowercase();
      return Ok((Some(table), None, false));
    }
    if let Some(rest) = upper.strip_prefix("INSERT INTO ") {
      let table = rest.split(|c: char| c.is_whitespace() || c == '(').next().unwrap_or("").trim_matches(['"', '`', '\'']).to_ascii_lowercase();
      return Ok((Some(table), Some(params.to_vec()), false));
    }
    if let Some(rest) = upper.strip_prefix("DELETE FROM ") {
      let table = rest.split_whitespace().next().unwrap_or("").trim_matches(['"', '`', '\'']).to_ascii_lowercase();
      return Ok((Some(table), None, true));
    }
    Err(SqlError::InvalidQuery(format!("unsupported in-memory sql execute: {trimmed}")))
  }
}

impl cordis_package_wasm::SqlBackend for InMemorySqlBackend {
  fn open<'a>(&'a self, database: &'a str) -> cordis_package_wasm::SqlFuture<'a, String> {
    let db = database.to_owned();
    Box::pin(async move {
      let id = format!("sql-conn-{}", self.next_id.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
      self.connections.lock().map_err(|_| Self::lock_err())?.insert(id.clone(), db);
      Ok(id)
    })
  }
  fn close_connection<'a>(&'a self, connection_id: &'a str) -> cordis_package_wasm::SqlFuture<'a, ()> {
    let id = connection_id.to_owned();
    Box::pin(async move {
      self.connections.lock().map_err(|_| Self::lock_err())?.remove(&id);
      Ok(())
    })
  }
  fn query<'a>(&'a self, connection_id: &'a str, sql: &'a str, params: &'a [cordis_package_wasm::SqlValue]) -> cordis_package_wasm::SqlFuture<'a, cordis_package_wasm::SqlRowSet> {
    let (id, sql, params) = (connection_id.to_owned(), sql.to_owned(), params.to_vec());
    Box::pin(async move {
      let db = self.connections.lock().map_err(|_| Self::lock_err())?.get(&id).cloned().ok_or_else(|| cordis_package_wasm::SqlError::Connection("unknown sql connection".into()))?;
      self.run_query(&db, &sql, &params)
    })
  }
  fn execute<'a>(&'a self, connection_id: &'a str, sql: &'a str, params: &'a [cordis_package_wasm::SqlValue]) -> cordis_package_wasm::SqlFuture<'a, cordis_package_wasm::SqlExecuteResult> {
    let (id, sql, params) = (connection_id.to_owned(), sql.to_owned(), params.to_vec());
    Box::pin(async move {
      let db = self.connections.lock().map_err(|_| Self::lock_err())?.get(&id).cloned().ok_or_else(|| cordis_package_wasm::SqlError::Connection("unknown sql connection".into()))?;
      let (table, row, clear) = Self::parse_execute(&sql, &params)?;
      let mut tables = self.tables.lock().map_err(|_| Self::lock_err())?;
      let key = (db, table.unwrap_or_default());
      if clear {
        let removed = tables.remove(&key).map_or(0, |r| r.len() as u64);
        return Ok(cordis_package_wasm::SqlExecuteResult { rows_affected: removed, last_insert_id: None });
      }
      let entry = tables.entry(key).or_default();
      if let Some(vals) = row {
        entry.push(vals);
        return Ok(cordis_package_wasm::SqlExecuteResult { rows_affected: 1, last_insert_id: Some(entry.len() as i64) });
      }
      Ok(cordis_package_wasm::SqlExecuteResult::default())
    })
  }
  fn begin<'a>(&'a self, connection_id: &'a str) -> cordis_package_wasm::SqlFuture<'a, String> {
    let id = connection_id.to_owned();
    Box::pin(async move {
      let db = self.connections.lock().map_err(|_| Self::lock_err())?.get(&id).cloned().ok_or_else(|| cordis_package_wasm::SqlError::Connection("unknown sql connection".into()))?;
      let tx_id = format!("sql-tx-{}", self.next_id.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
      self.transactions.lock().map_err(|_| Self::lock_err())?.insert(tx_id.clone(), (db, Vec::new()));
      Ok(tx_id)
    })
  }
  fn tx_query<'a>(&'a self, tx_id: &'a str, sql: &'a str, params: &'a [cordis_package_wasm::SqlValue]) -> cordis_package_wasm::SqlFuture<'a, cordis_package_wasm::SqlRowSet> {
    let (id, sql, params) = (tx_id.to_owned(), sql.to_owned(), params.to_vec());
    Box::pin(async move {
      let db = self.transactions.lock().map_err(|_| Self::lock_err())?.get(&id).map(|(d, _)| d.clone()).ok_or_else(|| cordis_package_wasm::SqlError::Connection("unknown sql transaction".into()))?;
      self.run_query(&db, &sql, &params)
    })
  }
  fn tx_execute<'a>(&'a self, tx_id: &'a str, sql: &'a str, params: &'a [cordis_package_wasm::SqlValue]) -> cordis_package_wasm::SqlFuture<'a, cordis_package_wasm::SqlExecuteResult> {
    let (id, sql, params) = (tx_id.to_owned(), sql.to_owned(), params.to_vec());
    Box::pin(async move {
      let (table, row, _) = Self::parse_execute(&sql, &params)?;
      let mut txs = self.transactions.lock().map_err(|_| Self::lock_err())?;
      let (_, staged) = txs.get_mut(&id).ok_or_else(|| cordis_package_wasm::SqlError::Connection("unknown sql transaction".into()))?;
      if let Some(vals) = row {
        staged.push((table.unwrap_or_default(), vals));
        return Ok(cordis_package_wasm::SqlExecuteResult { rows_affected: 1, last_insert_id: Some(staged.len() as i64) });
      }
      Ok(cordis_package_wasm::SqlExecuteResult::default())
    })
  }
  fn commit<'a>(&'a self, tx_id: &'a str) -> cordis_package_wasm::SqlFuture<'a, ()> {
    let id = tx_id.to_owned();
    Box::pin(async move {
      let (db, staged) = self.transactions.lock().map_err(|_| Self::lock_err())?.remove(&id).ok_or_else(|| cordis_package_wasm::SqlError::Connection("unknown sql transaction".into()))?;
      let mut tables = self.tables.lock().map_err(|_| Self::lock_err())?;
      for (table, row) in staged {
        tables.entry((db.clone(), table)).or_default().push(row);
      }
      Ok(())
    })
  }
  fn rollback<'a>(&'a self, tx_id: &'a str) -> cordis_package_wasm::SqlFuture<'a, ()> {
    let id = tx_id.to_owned();
    Box::pin(async move {
      self.transactions.lock().map_err(|_| Self::lock_err())?.remove(&id);
      Ok(())
    })
  }
}

pub(crate) fn default_sql_store() -> cordis_package_wasm::SqlStore {
  cordis_package_wasm::SqlStore::new(InMemorySqlBackend::new())
}
