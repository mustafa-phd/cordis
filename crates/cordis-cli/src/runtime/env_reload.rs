use super::*;

pub(super) struct EnvReloadEntry {
  ctx: Context,
  config: EnvConfig,
  reader_dir: PathBuf,
  has_base_dir: bool,
  process_env: Arc<BTreeMap<String, String>>,
  populate_tracker: Option<Arc<Mutex<EnvPopulateTracker>>>,
}
pub(super) struct EnvPopulateTracker {
  live_env: LiveEnvMap,
  populated: BTreeMap<String, String>,
}
impl EnvPopulateTracker {
  pub(super) fn new(live_env: LiveEnvMap) -> Self {
    Self { live_env, populated: BTreeMap::new() }
  }
  pub(super) fn apply(&mut self, loaded: &crate::env::LoadedEnv) {
    let mut desired = BTreeMap::new();
    for key in &loaded.file_keys {
      if crate::env::is_dangerous_env_key(key) {
        continue;
      }
      if let Some(val) = loaded.env.get(key) {
        desired.insert(key.clone(), val.to_owned());
      }
    }
    let mut guard = cordis_core::lock::write(&self.live_env);
    let mut next_map = (**guard).clone();
    for (k, prev_v) in &self.populated {
      if !desired.contains_key(k) && next_map.get(k) == Some(prev_v) {
        next_map.remove(k);
      }
    }
    let mut next_populated = BTreeMap::new();
    for (k, v) in desired {
      let can_write = match self.populated.get(&k) {
        Some(prev_v) => next_map.get(&k) == Some(prev_v),
        None => !next_map.contains_key(&k),
      };
      if can_write {
        next_map.insert(k.clone(), v.clone());
        next_populated.insert(k, v);
      }
    }
    *guard = Arc::new(next_map);
    self.populated = next_populated;
  }
  pub(super) fn restore(&mut self) {
    let prev = std::mem::take(&mut self.populated);
    if prev.is_empty() {
      return;
    }
    let mut guard = cordis_core::lock::write(&self.live_env);
    let mut next_map = (**guard).clone();
    for (k, written_v) in prev {
      if next_map.get(&k) == Some(&written_v) {
        next_map.remove(&k);
      }
    }
    *guard = Arc::new(next_map);
  }
}
struct PrefetchedEnvReader(HashMap<String, Result<String, crate::env::EnvError>>);
impl crate::env::FileReader for PrefetchedEnvReader {
  fn read_to_string(&self, path: &str) -> Result<String, crate::env::EnvError> {
    self.0.get(path).cloned().unwrap_or_else(|| Err(crate::env::EnvError::NotFound(path.to_owned())))
  }
}
async fn read_env_file_via_fs(fs: &Fs, path: &str, reader_dir: &Path, has_base_dir: bool) -> Result<String, crate::env::EnvError> {
  use futures_util::StreamExt;
  let input = if has_base_dir && fs.base_url().is_some_and(|u| u.scheme() == "file") {
    Url::from_file_path(resolve_relative_path(reader_dir, path)).map_or_else(|()| cordis_fs::PathInput::from(path), cordis_fs::PathInput::from)
  } else {
    cordis_fs::PathInput::from(path)
  };
  let file = fs.file(input).map_err(|e| map_fs_env_err(path, &e))?;
  let mut stream = file.stream().map_err(|e| map_fs_env_err(path, &e))?;
  let mut buf = Vec::new();
  while let Some(chunk) = stream.next().await {
    let bytes = chunk.map_err(|e| map_fs_env_err(path, &e))?;
    if buf.len().saturating_add(bytes.len()) > crate::env::DEFAULT_MAX_ENV_FILE_BYTES {
      return Err(crate::env::EnvError::Io(format!("env file `{path}` exceeds maximum allowed size of {} bytes", crate::env::DEFAULT_MAX_ENV_FILE_BYTES)));
    }
    buf.extend_from_slice(&bytes);
  }
  String::from_utf8(buf).map_err(|e| crate::env::EnvError::Io(format!("env file `{path}` is not valid UTF-8: {e}")))
}
fn map_fs_env_err(path: &str, err: &cordis_fs::FsError) -> crate::env::EnvError {
  match err.code {
    cordis_fs::FsErrorCode::NotFound => crate::env::EnvError::NotFound(path.to_owned()),
    cordis_fs::FsErrorCode::PermissionDenied => crate::env::EnvError::PermissionDenied(err.to_string()),
    _ => crate::env::EnvError::Io(err.to_string()),
  }
}
pub(super) async fn load_env_for_context(
  ctx: &Context, reader_dir: &Path, has_base_dir: bool, process_env: &Arc<BTreeMap<String, String>>, cfg: &EnvConfig,
) -> Result<crate::env::LoadedEnv, CoreError> {
  if let Some(ctx_fs) = ctx.get_service::<Fs>() {
    let files = crate::env::try_resolve_env_files(cfg, process_env).map_err(|e| ce("@cordisjs/env", e))?;
    let mut prefetched = HashMap::with_capacity(files.len());
    for file in &files {
      let res = read_env_file_via_fs(&ctx_fs, file, reader_dir, has_base_dir).await;
      prefetched.insert(file.clone(), res);
    }
    return crate::env::load_env_from_files(&PrefetchedEnvReader(prefetched), process_env, &files, !cfg.env_file_path.is_empty(), cfg).map_err(|e| ce("@cordisjs/env", e));
  }
  let (rd_b, penv_b, cfg_b) = (reader_dir.to_path_buf(), Arc::clone(process_env), cfg.clone());
  crate::blocking(move || load_env_with_config(&FsFileReader::new(rd_b), &penv_b, &cfg_b).map_err(|e| ce("@cordisjs/env", e)), |e| ce("@cordisjs/env task", e)).await
}

#[derive(Clone, Default)]
pub struct EnvReloadRegistry {
  entries: Arc<Mutex<HashMap<u64, EnvReloadEntry>>>,
  next_id: Arc<AtomicU64>,
}
impl EnvWatchGuard {
  pub(crate) fn new() -> Self {
    Self(Vec::new())
  }
  #[cfg(feature = "builder")]
  pub(crate) fn push(&mut self, w: Arc<Watcher>, unsub: Box<dyn FnOnce() + Send>) {
    self.0.push((w, unsub));
  }
}
impl Drop for EnvWatchGuard {
  fn drop(&mut self) {
    self.0.drain(..).for_each(|(w, unsub)| _ = (unsub(), w.dispose()));
  }
}
impl LiveEnvReader {
  pub fn snapshot(&self) -> Arc<BTreeMap<String, String>> {
    Arc::clone(&read(&self.0))
  }
}
impl EnvReloadRegistry {
  pub fn new() -> Self {
    Self { entries: Arc::new(Mutex::new(HashMap::new())), next_id: Arc::new(AtomicU64::new(1)) }
  }
  pub fn register(&self, ctx: Context, config: EnvConfig, reader_dir: PathBuf, process_env: BTreeMap<String, String>) -> u64 {
    self.register_arc(ctx, config, reader_dir, true, Arc::new(process_env), None)
  }
  pub(super) fn register_arc(
    &self, ctx: Context, config: EnvConfig, reader_dir: PathBuf, has_base_dir: bool, process_env: Arc<BTreeMap<String, String>>, populate_tracker: Option<Arc<Mutex<EnvPopulateTracker>>>,
  ) -> u64 {
    let id = self.next_id.fetch_add(1, Ordering::Relaxed);
    lock(&self.entries).insert(id, EnvReloadEntry { ctx, config, reader_dir, has_base_dir, process_env, populate_tracker });
    id
  }
  pub fn unregister(&self, id: u64) {
    lock(&self.entries).remove(&id);
  }
  pub async fn reload_all(&self) {
    let dead = |c: &Context| matches!(c.fiber().state(), FiberState::Disposed | FiberState::Unloading | FiberState::Failed);
    let snapshot: Vec<_> = {
      let mut entries = lock(&self.entries);
      entries.retain(|_, e| !dead(&e.ctx));
      entries.iter().map(|(&id, e)| (id, e.ctx.clone(), e.config.clone(), e.reader_dir.clone(), e.has_base_dir, Arc::clone(&e.process_env), e.populate_tracker.clone())).collect()
    };
    for (id, ctx, config, reader_dir, has_base_dir, process_env, populate_tracker) in snapshot {
      if dead(&ctx) {
        self.unregister(id);
      } else if let Ok(loaded) = load_env_for_context(&ctx, &reader_dir, has_base_dir, &process_env, &config).await
        && lock(&self.entries).contains_key(&id)
      {
        if let Some(ref tracker) = populate_tracker {
          lock(tracker).apply(&loaded);
        }
        let _ = ctx.set_named("std:env", Arc::new(loaded));
      }
    }
  }
}

pub fn resolve_watched_env_paths(config_file_path: &Path, env_options: &EnvLoadOptions, process_env: &BTreeMap<String, String>) -> Vec<PathBuf> {
  let false = env_options.no_env else { return Vec::new() };
  let dir = parent_dir_or_dot(config_file_path);
  resolve_cli_env_files(env_options, process_env).map_or_else(|_| Vec::new(), |cs| cs.into_iter().map(|c| resolve_relative_path(dir, c)).collect())
}

type WatchHandle = (Arc<Watcher>, Box<dyn FnOnce() + Send>);
pub(crate) struct EnvWatchGuard(pub(super) Vec<WatchHandle>);

#[derive(Clone)]
pub struct LiveEnvReader(pub(super) LiveEnvMap);
