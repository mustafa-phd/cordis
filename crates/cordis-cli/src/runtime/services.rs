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
type SqlTableKey = (String, String);

#[derive(Clone, Default)]
struct SqlTable {
  rows: Vec<SqlRow>,
  columns: Vec<String>,
  col_index: HashMap<String, usize>,
}

impl SqlTable {
  fn set_columns(&mut self, columns: Vec<String>) {
    self.col_index.clear();
    self.col_index.reserve(columns.len());
    for (idx, col) in columns.iter().enumerate() {
      self.col_index.insert(col.clone(), idx);
    }
    self.columns = columns;
  }

  fn resolve_col_index(&self, col: &str) -> Result<usize, cordis_package_wasm::SqlError> {
    if let Some(&idx) = self.col_index.get(col) {
      return Ok(idx);
    }
    if let Some(idx) = col.strip_prefix("col_").and_then(|n| n.parse::<usize>().ok()) {
      return Ok(idx);
    }
    if self.columns.is_empty() && col == "id" {
      return Ok(0);
    }
    Err(cordis_package_wasm::SqlError::InvalidQuery(format!("unknown column `{col}` in WHERE clause")))
  }
}

type SqlTablesMap = HashMap<SqlTableKey, SqlTable>;

#[derive(Clone)]
enum SqlPredicateOp {
  Eq(cordis_package_wasm::SqlValue),
  IsNull,
  IsNotNull,
}

#[derive(Clone)]
struct SqlPredicate {
  col: String,
  op: SqlPredicateOp,
}

#[derive(Clone)]
enum SqlStagedOp {
  CreateTable { table: String, columns: Vec<String>, if_not_exists: bool },
  Insert { table: String, columns: Option<Vec<String>>, values: SqlRow },
  Delete { table: String, predicates: Vec<SqlPredicate> },
}

impl SqlStagedOp {
  fn table(&self) -> &str {
    match self {
      Self::CreateTable { table, .. } | Self::Insert { table, .. } | Self::Delete { table, .. } => table.as_str(),
    }
  }
}

struct SqlTxState {
  db: String,
  ops: Vec<SqlStagedOp>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InMemorySqlLimits {
  pub max_connections: usize,
  pub max_transactions: usize,
  pub max_tables: usize,
  pub max_rows_per_table: usize,
  pub max_total_rows: usize,
  pub max_tx_ops: usize,
}

impl Default for InMemorySqlLimits {
  fn default() -> Self {
    Self { max_connections: 64, max_transactions: 64, max_tables: 256, max_rows_per_table: 10_000, max_total_rows: 100_000, max_tx_ops: 10_000 }
  }
}

struct SqlTablesState {
  tables: SqlTablesMap,
}

struct SqlOverlay<'a> {
  base: &'a SqlTablesMap,
  touched: HashMap<SqlTableKey, Option<SqlTable>>,
  table_count: usize,
  total_rows: usize,
}

impl<'a> SqlOverlay<'a> {
  fn new(base: &'a SqlTablesMap) -> Self {
    let total_rows = base.values().map(|t| t.rows.len()).sum();
    Self { base, touched: HashMap::new(), table_count: base.len(), total_rows }
  }

  fn get(&self, key: &SqlTableKey) -> Option<&SqlTable> {
    match self.touched.get(key) {
      Some(opt) => opt.as_ref(),
      None => self.base.get(key),
    }
  }

  fn get_mut_or_clone(&mut self, key: &SqlTableKey) -> Option<&mut SqlTable> {
    if !self.touched.contains_key(key) {
      let cloned = self.base.get(key).cloned();
      self.touched.insert(key.clone(), cloned);
    }
    self.touched.get_mut(key).and_then(Option::as_mut)
  }

  fn into_touched(self) -> HashMap<SqlTableKey, Option<SqlTable>> {
    self.touched
  }
}

struct InMemorySqlBackend {
  state: Mutex<SqlTablesState>,
  connections: Mutex<HashMap<String, String>>,
  transactions: Mutex<HashMap<String, SqlTxState>>,
  next_id: AtomicU64,
  limits: InMemorySqlLimits,
}

impl InMemorySqlBackend {
  fn new() -> Arc<Self> {
    Self::with_limits(InMemorySqlLimits::default())
  }
  fn with_limits(limits: InMemorySqlLimits) -> Arc<Self> {
    Arc::new(Self {
      state: Mutex::new(SqlTablesState { tables: HashMap::new() }),
      connections: Mutex::new(HashMap::new()),
      transactions: Mutex::new(HashMap::new()),
      next_id: AtomicU64::new(1),
      limits,
    })
  }
  fn limit_err(msg: impl Into<String>) -> cordis_package_wasm::SqlError {
    cordis_package_wasm::SqlError::LimitExceeded(msg.into())
  }
  fn apply_op_to_state(&self, tables: &mut SqlTablesMap, db: &str, op: &SqlStagedOp) -> Result<cordis_package_wasm::SqlExecuteResult, cordis_package_wasm::SqlError> {
    let key = (db.to_owned(), op.table().to_owned());
    let exists = tables.contains_key(&key);
    let current_total_rows: usize = tables.values().map(|t| t.rows.len()).sum();
    if !exists && matches!(op, SqlStagedOp::CreateTable { .. } | SqlStagedOp::Insert { .. }) && tables.len() >= self.limits.max_tables {
      return Err(Self::limit_err(format!("in-memory sql table limit exceeded (max {})", self.limits.max_tables)));
    }
    if matches!(op, SqlStagedOp::Insert { .. }) {
      let existing_rows = tables.get(&key).map_or(0, |t| t.rows.len());
      if existing_rows >= self.limits.max_rows_per_table {
        return Err(Self::limit_err(format!("in-memory sql table `{}` row limit exceeded (max {})", key.1, self.limits.max_rows_per_table)));
      }
      if current_total_rows >= self.limits.max_total_rows {
        return Err(Self::limit_err(format!("in-memory sql total row limit exceeded (max {})", self.limits.max_total_rows)));
      }
    }
    match op {
      SqlStagedOp::Delete { .. } => {
        let Some(table) = tables.get_mut(&key) else {
          let empty = SqlTable::default();
          Self::validate_delete_predicates(&empty, op)?;
          return Ok(cordis_package_wasm::SqlExecuteResult::default());
        };
        let res = Self::apply_op(table, op)?;
        if table.rows.is_empty() && table.columns.is_empty() {
          tables.remove(&key);
        }
        Ok(res)
      }
      SqlStagedOp::CreateTable { .. } | SqlStagedOp::Insert { .. } => {
        if let Some(table) = tables.get_mut(&key) {
          Self::apply_op(table, op)
        } else {
          let mut table = SqlTable::default();
          let res = Self::apply_op(&mut table, op)?;
          tables.insert(key, table);
          Ok(res)
        }
      }
    }
  }
  fn apply_op_to_overlay(&self, overlay: &mut SqlOverlay<'_>, db: &str, op: &SqlStagedOp) -> Result<cordis_package_wasm::SqlExecuteResult, cordis_package_wasm::SqlError> {
    let key = (db.to_owned(), op.table().to_owned());
    let exists = overlay.get(&key).is_some();
    if !exists && matches!(op, SqlStagedOp::CreateTable { .. } | SqlStagedOp::Insert { .. }) && overlay.table_count >= self.limits.max_tables {
      return Err(Self::limit_err(format!("in-memory sql table limit exceeded (max {})", self.limits.max_tables)));
    }
    if matches!(op, SqlStagedOp::Insert { .. }) {
      let existing_rows = overlay.get(&key).map_or(0, |t| t.rows.len());
      if existing_rows >= self.limits.max_rows_per_table {
        return Err(Self::limit_err(format!("in-memory sql table `{}` row limit exceeded (max {})", key.1, self.limits.max_rows_per_table)));
      }
      if overlay.total_rows >= self.limits.max_total_rows {
        return Err(Self::limit_err(format!("in-memory sql total row limit exceeded (max {})", self.limits.max_total_rows)));
      }
    }
    match op {
      SqlStagedOp::Delete { .. } => {
        let Some(table) = overlay.get_mut_or_clone(&key) else {
          let empty = SqlTable::default();
          Self::validate_delete_predicates(&empty, op)?;
          return Ok(cordis_package_wasm::SqlExecuteResult::default());
        };
        let before_rows = table.rows.len();
        let res = Self::apply_op(table, op)?;
        let after_rows = table.rows.len();
        let remove_empty = table.rows.is_empty() && table.columns.is_empty();
        overlay.total_rows = overlay.total_rows.saturating_sub(before_rows.saturating_sub(after_rows));
        if remove_empty {
          overlay.touched.insert(key, None);
          overlay.table_count = overlay.table_count.saturating_sub(1);
        }
        Ok(res)
      }
      SqlStagedOp::CreateTable { .. } | SqlStagedOp::Insert { .. } => {
        if let Some(table) = overlay.get_mut_or_clone(&key) {
          let before_rows = table.rows.len();
          let res = Self::apply_op(table, op)?;
          overlay.total_rows += table.rows.len().saturating_sub(before_rows);
          Ok(res)
        } else {
          let mut table = SqlTable::default();
          let res = Self::apply_op(&mut table, op)?;
          overlay.total_rows += table.rows.len();
          overlay.table_count += 1;
          overlay.touched.insert(key, Some(table));
          Ok(res)
        }
      }
    }
  }
  fn lock_err() -> cordis_package_wasm::SqlError {
    cordis_package_wasm::SqlError::Connection("in-memory sql store lock poisoned".to_owned())
  }
  fn strip_ident(raw: &str) -> String {
    raw.trim().trim_matches(['"', '`', '\'']).to_ascii_lowercase()
  }
  fn find_keyword_ascii(s: &str, kw: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    let kbytes = kw.as_bytes();
    if kbytes.is_empty() || bytes.len() < kbytes.len() {
      return None;
    }
    let mut in_single = false;
    let mut i = 0;
    while i + kbytes.len() <= bytes.len() {
      if bytes[i] == b'\'' {
        if in_single && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
          i += 2;
          continue;
        }
        in_single = !in_single;
        i += 1;
        continue;
      }
      if !in_single && bytes[i..i + kbytes.len()].eq_ignore_ascii_case(kbytes) {
        let before_ok = i == 0 || bytes[i - 1].is_ascii_whitespace();
        let after = i + kbytes.len();
        let after_ok = after == bytes.len() || bytes[after].is_ascii_whitespace();
        if before_ok && after_ok {
          return Some(i);
        }
      }
      i += 1;
    }
    None
  }
  fn split_csv_quote_aware(input: &str) -> Result<Vec<&str>, cordis_package_wasm::SqlError> {
    let mut parts = Vec::new();
    let bytes = input.as_bytes();
    let mut start = 0usize;
    let mut i = 0usize;
    let mut in_single = false;
    while i < bytes.len() {
      match bytes[i] {
        b'\'' => {
          if in_single && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
            i += 2;
            continue;
          }
          in_single = !in_single;
        }
        b',' if !in_single => {
          parts.push(input[start..i].trim());
          start = i + 1;
        }
        _ => {}
      }
      i += 1;
    }
    if in_single {
      return Err(cordis_package_wasm::SqlError::InvalidQuery("unterminated string literal in SQL".into()));
    }
    parts.push(input[start..].trim());
    Ok(parts)
  }
  fn find_matching_paren(input: &str) -> Result<usize, cordis_package_wasm::SqlError> {
    let bytes = input.as_bytes();
    if bytes.first() != Some(&b'(') {
      return Err(cordis_package_wasm::SqlError::InvalidQuery("expected `(` in SQL clause".into()));
    }
    let mut in_single = false;
    let mut depth = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
      match bytes[i] {
        b'\'' => {
          if in_single && i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
            i += 2;
            continue;
          }
          in_single = !in_single;
        }
        b'(' if !in_single => depth += 1,
        b')' if !in_single => {
          depth -= 1;
          if depth == 0 {
            return Ok(i);
          }
        }
        _ => {}
      }
      i += 1;
    }
    Err(cordis_package_wasm::SqlError::InvalidQuery("unterminated `(` in SQL clause".into()))
  }
  fn parse_literal_or_param(raw: &str, params: &[cordis_package_wasm::SqlValue], next_qmark: &mut usize) -> Result<cordis_package_wasm::SqlValue, cordis_package_wasm::SqlError> {
    use cordis_package_wasm::{SqlError, SqlValue};
    let t = raw.trim();
    if t == "?" {
      let idx = *next_qmark;
      *next_qmark += 1;
      return params.get(idx).cloned().ok_or_else(|| SqlError::InvalidQuery(format!("missing sql parameter at position {}", idx + 1)));
    }
    if let Some(rest) = t.strip_prefix('$') {
      let pos: usize = rest.parse().map_err(|_| SqlError::InvalidQuery(format!("invalid sql parameter placeholder `{t}`")))?;
      if pos == 0 {
        return Err(SqlError::InvalidQuery("sql parameter placeholder `$0` is invalid (1-indexed)".into()));
      }
      *next_qmark = (*next_qmark).max(pos);
      return params.get(pos - 1).cloned().ok_or_else(|| SqlError::InvalidQuery(format!("missing sql parameter `${pos}`")));
    }
    if t.eq_ignore_ascii_case("null") {
      return Ok(SqlValue::Null);
    }
    if t.eq_ignore_ascii_case("true") {
      return Ok(SqlValue::Bool(true));
    }
    if t.eq_ignore_ascii_case("false") {
      return Ok(SqlValue::Bool(false));
    }
    if t.len() >= 2 && t.starts_with('\'') && t.ends_with('\'') {
      return Ok(SqlValue::Text(t[1..t.len() - 1].replace("''", "'")));
    }
    if let Ok(v) = t.parse::<i64>() {
      return Ok(SqlValue::S64(v));
    }
    if let Ok(v) = t.parse::<f64>() {
      return Ok(SqlValue::F64(v));
    }
    Err(SqlError::InvalidQuery(format!("unsupported sql value `{t}`")))
  }
  fn parse_where_clause(clause: &str, params: &[cordis_package_wasm::SqlValue]) -> Result<Vec<SqlPredicate>, cordis_package_wasm::SqlError> {
    use cordis_package_wasm::SqlError;
    let mut predicates = Vec::new();
    let mut rest = clause.trim();
    let mut next_qmark = 0usize;
    while !rest.is_empty() {
      let (part, next_rest) = match Self::find_keyword_ascii(rest, "AND") {
        Some(idx) => (&rest[..idx], rest[idx + 3..].trim()),
        None => (rest, ""),
      };
      let part = part.trim();
      if part.is_empty() {
        return Err(SqlError::InvalidQuery("empty predicate in WHERE clause".into()));
      }
      let upper = part.to_ascii_uppercase();
      if let Some(lhs) = upper.strip_suffix(" IS NOT NULL") {
        let col = Self::strip_ident(&part[..lhs.len()]);
        if col.is_empty() {
          return Err(SqlError::InvalidQuery(format!("invalid WHERE predicate `{part}`")));
        }
        predicates.push(SqlPredicate { col, op: SqlPredicateOp::IsNotNull });
      } else if let Some(lhs) = upper.strip_suffix(" IS NULL") {
        let col = Self::strip_ident(&part[..lhs.len()]);
        if col.is_empty() {
          return Err(SqlError::InvalidQuery(format!("invalid WHERE predicate `{part}`")));
        }
        predicates.push(SqlPredicate { col, op: SqlPredicateOp::IsNull });
      } else if let Some((lhs, rhs)) = part.split_once('=') {
        let col = Self::strip_ident(lhs);
        if col.is_empty() {
          return Err(SqlError::InvalidQuery(format!("invalid WHERE predicate `{part}`")));
        }
        let val = Self::parse_literal_or_param(rhs, params, &mut next_qmark)?;
        predicates.push(SqlPredicate { col, op: SqlPredicateOp::Eq(val) });
      } else {
        return Err(SqlError::InvalidQuery(format!("unsupported WHERE predicate `{part}`")));
      }
      rest = next_rest;
    }
    Ok(predicates)
  }
  fn parse_table_and_where(rest: &str, params: &[cordis_package_wasm::SqlValue]) -> Result<(String, Vec<SqlPredicate>), cordis_package_wasm::SqlError> {
    use cordis_package_wasm::SqlError;
    let (table_part, where_part) = match Self::find_keyword_ascii(rest, "WHERE") {
      Some(idx) => (&rest[..idx], Some(rest[idx + 5..].trim())),
      None => (rest, None),
    };
    let mut tokens = table_part.split_whitespace();
    let raw_table = tokens.next().unwrap_or("");
    if let Some(extra) = tokens.next() {
      return Err(SqlError::InvalidQuery(format!("unsupported trailing clause `{extra}` after table name")));
    }
    let table = Self::strip_ident(raw_table);
    if table.is_empty() {
      return Err(SqlError::InvalidQuery("SQL query requires a table name".into()));
    }
    let predicates = match where_part {
      Some(clause) => Self::parse_where_clause(clause, params)?,
      None => Vec::new(),
    };
    Ok((table, predicates))
  }
  fn resolve_predicates<'a>(table: &SqlTable, predicates: &'a [SqlPredicate]) -> Result<Vec<(usize, &'a SqlPredicateOp)>, cordis_package_wasm::SqlError> {
    let mut resolved = Vec::with_capacity(predicates.len());
    for pred in predicates {
      resolved.push((table.resolve_col_index(&pred.col)?, &pred.op));
    }
    Ok(resolved)
  }
  fn validate_delete_predicates(table: &SqlTable, op: &SqlStagedOp) -> Result<(), cordis_package_wasm::SqlError> {
    if let SqlStagedOp::Delete { predicates, .. } = op {
      let _ = Self::resolve_predicates(table, predicates)?;
    }
    Ok(())
  }
  fn row_matches_resolved(row: &SqlRow, resolved: &[(usize, &SqlPredicateOp)]) -> bool {
    use cordis_package_wasm::SqlValue;
    for &(idx, op) in resolved {
      let cell = row.get(idx).unwrap_or(&SqlValue::Null);
      let matched = match op {
        SqlPredicateOp::IsNull => matches!(cell, SqlValue::Null),
        SqlPredicateOp::IsNotNull => !matches!(cell, SqlValue::Null),
        SqlPredicateOp::Eq(expected) => cell == expected,
      };
      if !matched {
        return false;
      }
    }
    true
  }
  fn parse_create_table_columns(after_table: &str) -> Vec<String> {
    let Some(open) = after_table.find('(') else { return Vec::new() };
    let Some(close) = after_table.rfind(')') else { return Vec::new() };
    if close <= open + 1 {
      return Vec::new();
    }
    after_table[open + 1..close]
      .split(',')
      .filter_map(|def| {
        let first = def.split_whitespace().next()?;
        let name = Self::strip_ident(first);
        let upper = name.to_ascii_uppercase();
        (!name.is_empty() && !matches!(upper.as_str(), "PRIMARY" | "FOREIGN" | "UNIQUE" | "CHECK" | "CONSTRAINT")).then_some(name)
      })
      .collect()
  }
  fn parse_insert(rest: &str, params: &[cordis_package_wasm::SqlValue]) -> Result<SqlStagedOp, cordis_package_wasm::SqlError> {
    use cordis_package_wasm::SqlError;
    let table_end = rest.find(|c: char| c.is_whitespace() || c == '(').unwrap_or(rest.len());
    let table = Self::strip_ident(&rest[..table_end]);
    if table.is_empty() {
      return Err(SqlError::InvalidQuery("INSERT INTO requires a table name".into()));
    }
    let mut tail = rest[table_end..].trim_start();
    let columns = if tail.starts_with('(') {
      let close = Self::find_matching_paren(tail)?;
      let inner = tail[1..close].trim();
      if inner.is_empty() {
        return Err(SqlError::InvalidQuery("INSERT INTO column list cannot be empty".into()));
      }
      let mut cols = Vec::new();
      let mut seen = HashSet::new();
      for raw_col in inner.split(',') {
        let col = Self::strip_ident(raw_col);
        if col.is_empty() {
          return Err(SqlError::InvalidQuery("empty column name in INSERT INTO column list".into()));
        }
        if !seen.insert(col.clone()) {
          return Err(SqlError::InvalidQuery(format!("duplicate column `{col}` in INSERT INTO column list")));
        }
        cols.push(col);
      }
      tail = tail[close + 1..].trim_start();
      Some(cols)
    } else {
      None
    };
    if tail.len() < 6 || !tail[..6].eq_ignore_ascii_case("VALUES") {
      return Err(SqlError::InvalidQuery("INSERT INTO requires a VALUES (...) clause".into()));
    }
    let after_values = &tail[6..];
    if !after_values.is_empty() && !after_values.starts_with(|c: char| c.is_whitespace() || c == '(') {
      return Err(SqlError::InvalidQuery("INSERT INTO requires a VALUES (...) clause".into()));
    }
    let vals_tail = after_values.trim_start();
    if !vals_tail.starts_with('(') {
      return Err(SqlError::InvalidQuery("INSERT INTO VALUES requires a parenthesized value list".into()));
    }
    let close = Self::find_matching_paren(vals_tail)?;
    if !vals_tail[close + 1..].trim().is_empty() {
      return Err(SqlError::InvalidQuery(format!("unexpected trailing tokens after INSERT VALUES: `{}`", vals_tail[close + 1..].trim())));
    }
    let inner = vals_tail[1..close].trim();
    if inner.is_empty() {
      return Err(SqlError::InvalidQuery("INSERT INTO VALUES (...) cannot be empty".into()));
    }
    let raw_vals = Self::split_csv_quote_aware(inner)?;
    let mut values = Vec::with_capacity(raw_vals.len());
    let mut next_qmark = 0usize;
    for raw in raw_vals {
      if raw.is_empty() {
        return Err(SqlError::InvalidQuery("empty value in INSERT INTO VALUES (...)".into()));
      }
      values.push(Self::parse_literal_or_param(raw, params, &mut next_qmark)?);
    }
    if let Some(ref cols) = columns
      && cols.len() != values.len()
    {
      return Err(SqlError::InvalidQuery(format!("INSERT INTO column count ({}) does not match VALUES count ({})", cols.len(), values.len())));
    }
    Ok(SqlStagedOp::Insert { table, columns, values })
  }
  fn apply_op(table: &mut SqlTable, op: &SqlStagedOp) -> Result<cordis_package_wasm::SqlExecuteResult, cordis_package_wasm::SqlError> {
    use cordis_package_wasm::{SqlError, SqlExecuteResult, SqlValue};
    match op {
      SqlStagedOp::CreateTable { table: table_name, columns, if_not_exists } => {
        let already_exists = !table.columns.is_empty() || !table.rows.is_empty();
        if already_exists {
          if *if_not_exists {
            return Ok(SqlExecuteResult::default());
          }
          return Err(SqlError::InvalidQuery(format!("table `{table_name}` already exists")));
        }
        if !columns.is_empty() {
          table.set_columns(columns.clone());
        }
        Ok(SqlExecuteResult::default())
      }
      SqlStagedOp::Insert { columns, values, .. } => {
        let row = match columns {
          Some(cols) => {
            if table.columns.is_empty() {
              table.set_columns(cols.clone());
              values.clone()
            } else {
              let mut row = vec![SqlValue::Null; table.columns.len()];
              for (col, val) in cols.iter().zip(values.iter()) {
                let Some(&idx) = table.col_index.get(col) else {
                  return Err(SqlError::InvalidQuery(format!("unknown column `{col}` in INSERT INTO")));
                };
                row[idx] = val.clone();
              }
              row
            }
          }
          None => {
            if !table.columns.is_empty() && values.len() != table.columns.len() {
              return Err(SqlError::InvalidQuery(format!("INSERT INTO VALUES count ({}) does not match table column count ({})", values.len(), table.columns.len())));
            }
            values.clone()
          }
        };
        table.rows.push(row);
        Ok(SqlExecuteResult { rows_affected: 1, last_insert_id: Some(table.rows.len() as i64) })
      }
      SqlStagedOp::Delete { predicates, .. } => {
        if predicates.is_empty() {
          let removed = table.rows.len() as u64;
          table.rows.clear();
          return Ok(SqlExecuteResult { rows_affected: removed, last_insert_id: None });
        }
        // Validate and resolve all WHERE predicates before mutating rows so errors never wipe the table.
        let resolved = Self::resolve_predicates(table, predicates)?;
        let before = table.rows.len();
        table.rows.retain(|row| !Self::row_matches_resolved(row, &resolved));
        let removed = (before - table.rows.len()) as u64;
        Ok(SqlExecuteResult { rows_affected: removed, last_insert_id: None })
      }
    }
  }
  fn effective_table(&self, db: &str, table: &str, staged_ops: Option<&[SqlStagedOp]>) -> Result<SqlTable, cordis_package_wasm::SqlError> {
    let key = (db.to_owned(), table.to_owned());
    let mut entry = {
      let st = self.state.lock().map_err(|_| Self::lock_err())?;
      st.tables.get(&key).cloned().unwrap_or_default()
    };
    if let Some(ops) = staged_ops {
      for op in ops {
        if op.table() == table {
          let _ = Self::apply_op(&mut entry, op)?;
        }
      }
    }
    Ok(entry)
  }
  fn run_query(&self, db: &str, sql: &str, params: &[cordis_package_wasm::SqlValue], staged_ops: Option<&[SqlStagedOp]>) -> Result<cordis_package_wasm::SqlRowSet, cordis_package_wasm::SqlError> {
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
    if upper.starts_with("SELECT * FROM ") {
      let rest = trimmed["SELECT * FROM ".len()..].trim();
      let (table_name, predicates) = Self::parse_table_and_where(rest, params)?;
      let table = self.effective_table(db, &table_name, staged_ops)?;
      let resolved = Self::resolve_predicates(&table, &predicates)?;
      let rows: Vec<SqlRow> = if resolved.is_empty() { table.rows } else { table.rows.into_iter().filter(|row| Self::row_matches_resolved(row, &resolved)).collect() };
      let col_count = rows.first().map_or(table.columns.len(), Vec::len);
      let cols = (0..col_count).map(|i| SqlColumn { name: table.columns.get(i).cloned().unwrap_or_else(|| format!("col_{i}")), type_name: "any".into() }).collect();
      return Ok(SqlRowSet { columns: cols, rows });
    }
    Err(SqlError::InvalidQuery(format!("unsupported in-memory sql query: {trimmed}")))
  }
  fn parse_execute(sql: &str, params: &[cordis_package_wasm::SqlValue]) -> Result<SqlStagedOp, cordis_package_wasm::SqlError> {
    use cordis_package_wasm::SqlError;
    let trimmed = sql.trim().trim_end_matches(';').trim();
    let upper = trimmed.to_ascii_uppercase();
    if upper.starts_with("CREATE TABLE ") {
      let mut rest = trimmed["CREATE TABLE ".len()..].trim();
      let if_not_exists = if rest.len() >= 14 && rest[..14].eq_ignore_ascii_case("IF NOT EXISTS ") {
        rest = rest[14..].trim();
        true
      } else {
        false
      };
      let table = Self::strip_ident(rest.split(|c: char| c.is_whitespace() || c == '(').next().unwrap_or(""));
      if table.is_empty() {
        return Err(SqlError::InvalidQuery("CREATE TABLE requires a table name".into()));
      }
      let columns = Self::parse_create_table_columns(rest);
      return Ok(SqlStagedOp::CreateTable { table, columns, if_not_exists });
    }
    if upper.starts_with("INSERT INTO ") {
      let rest = trimmed["INSERT INTO ".len()..].trim();
      return Self::parse_insert(rest, params);
    }
    if upper.starts_with("DELETE FROM ") {
      let rest = trimmed["DELETE FROM ".len()..].trim();
      let (table, predicates) = Self::parse_table_and_where(rest, params)?;
      return Ok(SqlStagedOp::Delete { table, predicates });
    }
    Err(SqlError::InvalidQuery(format!("unsupported in-memory sql execute: {trimmed}")))
  }
}

impl cordis_package_wasm::SqlBackend for InMemorySqlBackend {
  fn open<'a>(&'a self, database: &'a str) -> cordis_package_wasm::SqlFuture<'a, String> {
    let db = database.to_owned();
    Box::pin(async move {
      let mut conns = self.connections.lock().map_err(|_| Self::lock_err())?;
      if conns.len() >= self.limits.max_connections {
        return Err(Self::limit_err(format!("in-memory sql connection limit exceeded (max {})", self.limits.max_connections)));
      }
      let id = format!("sql-conn-{}", self.next_id.fetch_add(1, Ordering::Relaxed));
      conns.insert(id.clone(), db);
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
      self.run_query(&db, &sql, &params, None)
    })
  }
  fn execute<'a>(&'a self, connection_id: &'a str, sql: &'a str, params: &'a [cordis_package_wasm::SqlValue]) -> cordis_package_wasm::SqlFuture<'a, cordis_package_wasm::SqlExecuteResult> {
    let (id, sql, params) = (connection_id.to_owned(), sql.to_owned(), params.to_vec());
    Box::pin(async move {
      let db = self.connections.lock().map_err(|_| Self::lock_err())?.get(&id).cloned().ok_or_else(|| cordis_package_wasm::SqlError::Connection("unknown sql connection".into()))?;
      let op = Self::parse_execute(&sql, &params)?;
      let mut st = self.state.lock().map_err(|_| Self::lock_err())?;
      self.apply_op_to_state(&mut st.tables, &db, &op)
    })
  }
  fn begin<'a>(&'a self, connection_id: &'a str) -> cordis_package_wasm::SqlFuture<'a, String> {
    let id = connection_id.to_owned();
    Box::pin(async move {
      let db = self.connections.lock().map_err(|_| Self::lock_err())?.get(&id).cloned().ok_or_else(|| cordis_package_wasm::SqlError::Connection("unknown sql connection".into()))?;
      let mut txs = self.transactions.lock().map_err(|_| Self::lock_err())?;
      if txs.len() >= self.limits.max_transactions {
        return Err(Self::limit_err(format!("in-memory sql transaction limit exceeded (max {})", self.limits.max_transactions)));
      }
      let tx_id = format!("sql-tx-{}", self.next_id.fetch_add(1, Ordering::Relaxed));
      txs.insert(tx_id.clone(), SqlTxState { db, ops: Vec::new() });
      Ok(tx_id)
    })
  }
  fn tx_query<'a>(&'a self, tx_id: &'a str, sql: &'a str, params: &'a [cordis_package_wasm::SqlValue]) -> cordis_package_wasm::SqlFuture<'a, cordis_package_wasm::SqlRowSet> {
    let (id, sql, params) = (tx_id.to_owned(), sql.to_owned(), params.to_vec());
    Box::pin(async move {
      let (db, ops) = {
        let txs = self.transactions.lock().map_err(|_| Self::lock_err())?;
        let tx = txs.get(&id).ok_or_else(|| cordis_package_wasm::SqlError::Connection("unknown sql transaction".into()))?;
        (tx.db.clone(), tx.ops.clone())
      };
      self.run_query(&db, &sql, &params, Some(&ops))
    })
  }
  fn tx_execute<'a>(&'a self, tx_id: &'a str, sql: &'a str, params: &'a [cordis_package_wasm::SqlValue]) -> cordis_package_wasm::SqlFuture<'a, cordis_package_wasm::SqlExecuteResult> {
    let (id, sql, params) = (tx_id.to_owned(), sql.to_owned(), params.to_vec());
    Box::pin(async move {
      let op = Self::parse_execute(&sql, &params)?;
      let (db, prev_ops) = {
        let txs = self.transactions.lock().map_err(|_| Self::lock_err())?;
        let tx = txs.get(&id).ok_or_else(|| cordis_package_wasm::SqlError::Connection("unknown sql transaction".into()))?;
        if tx.ops.len() >= self.limits.max_tx_ops {
          return Err(Self::limit_err(format!("in-memory sql transaction operation limit exceeded (max {})", self.limits.max_tx_ops)));
        }
        (tx.db.clone(), tx.ops.clone())
      };
      let res = {
        let st = self.state.lock().map_err(|_| Self::lock_err())?;
        let mut overlay = SqlOverlay::new(&st.tables);
        for prev in &prev_ops {
          let _ = self.apply_op_to_overlay(&mut overlay, &db, prev)?;
        }
        self.apply_op_to_overlay(&mut overlay, &db, &op)?
      };
      let mut txs = self.transactions.lock().map_err(|_| Self::lock_err())?;
      let tx = txs.get_mut(&id).ok_or_else(|| cordis_package_wasm::SqlError::Connection("unknown sql transaction".into()))?;
      if tx.ops.len() >= self.limits.max_tx_ops {
        return Err(Self::limit_err(format!("in-memory sql transaction operation limit exceeded (max {})", self.limits.max_tx_ops)));
      }
      tx.ops.push(op);
      Ok(res)
    })
  }
  fn commit<'a>(&'a self, tx_id: &'a str) -> cordis_package_wasm::SqlFuture<'a, ()> {
    let id = tx_id.to_owned();
    Box::pin(async move {
      let tx = self.transactions.lock().map_err(|_| Self::lock_err())?.remove(&id).ok_or_else(|| cordis_package_wasm::SqlError::Connection("unknown sql transaction".into()))?;
      let mut st = self.state.lock().map_err(|_| Self::lock_err())?;
      let touched = {
        let mut overlay = SqlOverlay::new(&st.tables);
        for op in &tx.ops {
          let _ = self.apply_op_to_overlay(&mut overlay, &tx.db, op)?;
        }
        overlay.into_touched()
      };
      for (key, entry) in touched {
        match entry {
          Some(table) => {
            st.tables.insert(key, table);
          }
          None => {
            st.tables.remove(&key);
          }
        }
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

pub fn sql_store_with_limits(limits: InMemorySqlLimits) -> cordis_package_wasm::SqlStore {
  cordis_package_wasm::SqlStore::new(InMemorySqlBackend::with_limits(limits))
}
