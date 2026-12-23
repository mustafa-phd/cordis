#![allow(dead_code)]

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use cordis_core::lock::lock;
use cordis_fs::entry::{EntryType, RealpathResult, Stats, TransferOptions, WriteResult};
use cordis_fs::error::{FsError, FsErrorCode, FsResult};
use cordis_fs::provider::{BoxFuture, ByteStream, Capabilities, FsProvider, OpContext, SupportedOps};
use cordis_fs::watcher::{WatchDisposer, Watcher};
use futures_util::StreamExt;
use url::Url;

pub fn u(s: &str) -> Url {
  Url::parse(s).expect("valid test URL")
}

pub fn assert_err<T>(res: FsResult<T>, expected: FsErrorCode) -> FsError {
  match res {
    Ok(_) => panic!("expected FsError({expected:?}), got Ok"),
    Err(err) => {
      assert_eq!(err.code, expected, "unexpected error: {err}");
      err
    }
  }
}

#[cfg(feature = "memory")]
pub fn mem_fs() -> (cordis_fs::Fs, Arc<cordis_fs::MemoryFs>) {
  let fs = cordis_fs::Fs::with_base_url("memory:///").unwrap();
  let mem = Arc::new(cordis_fs::MemoryFs::new());
  fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>).unwrap().detach();
  (fs, mem)
}

#[cfg(feature = "local")]
mod local_helpers {
  use std::path::{Path, PathBuf};
  use std::sync::atomic::{AtomicU64, Ordering};
  use std::sync::{Arc, Mutex};
  use std::time::Duration;

  use cordis_fs::{Fs, LocalFs, WatchEvent, Watcher};
  use url::Url;

  static DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

  pub fn local_fs() -> Fs {
    let fs = Fs::new();
    fs.mount("file:", Arc::new(LocalFs::new())).unwrap().detach();
    fs
  }

  pub fn watch_events(watcher: &Arc<Watcher>) -> (tokio::sync::mpsc::UnboundedReceiver<WatchEvent>, Box<dyn FnOnce() + Send>) {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let unsub = watcher.on_event(move |ev| {
      let _ = tx.send(ev);
    });
    (rx, unsub)
  }

  pub struct TempDir {
    path: PathBuf,
  }

  impl TempDir {
    pub fn new(prefix: &str) -> Self {
      let id = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
      let pid = std::process::id();
      let raw = std::env::temp_dir().join(format!("cordis-fs-{prefix}-{pid}-{id}"));
      let _ = std::fs::remove_dir_all(&raw);
      std::fs::create_dir_all(&raw).expect("create temp test dir");
      let path = std::fs::canonicalize(&raw).unwrap_or(raw);
      Self { path }
    }

    pub fn path(&self) -> &Path {
      &self.path
    }

    pub fn join(&self, rel: impl AsRef<Path>) -> PathBuf {
      self.path.join(rel)
    }

    pub fn mkdir(&self, rel: impl AsRef<Path>) -> PathBuf {
      let p = self.path.join(rel);
      std::fs::create_dir_all(&p).expect("create test dir");
      p
    }

    pub fn write(&self, rel: impl AsRef<Path>, data: impl AsRef<[u8]>) -> PathBuf {
      let p = self.path.join(rel);
      if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent).expect("create parent dir");
      }
      std::fs::write(&p, data).expect("write test file");
      p
    }

    pub fn read(&self, rel: impl AsRef<Path>) -> Vec<u8> {
      std::fs::read(self.path.join(rel)).expect("read test file")
    }

    #[cfg(unix)]
    pub fn symlink(&self, target: impl AsRef<Path>, link_rel: impl AsRef<Path>) -> PathBuf {
      let p = self.path.join(link_rel);
      std::os::unix::fs::symlink(target, &p).expect("create test symlink");
      p
    }

    pub fn url(&self, rel: &str) -> Url {
      let mut base = Url::from_directory_path(self.path()).expect("dir URL");
      if !rel.is_empty() {
        base = base.join(rel).expect("join rel URL");
      }
      base
    }
  }

  impl Drop for TempDir {
    fn drop(&mut self) {
      let _ = std::fs::remove_dir_all(&self.path);
    }
  }

  #[cfg(unix)]
  pub struct ModeRestore(pub PathBuf, pub u32);

  #[cfg(unix)]
  impl Drop for ModeRestore {
    fn drop(&mut self) {
      use std::os::unix::fs::PermissionsExt;
      let _ = std::fs::set_permissions(&self.0, std::fs::Permissions::from_mode(self.1));
    }
  }

  #[cfg(unix)]
  pub fn dir_url(path: &Path) -> Url {
    Url::from_directory_path(path).expect("dir url")
  }

  #[cfg(unix)]
  pub fn file_url(path: &Path) -> Url {
    Url::from_file_path(path).expect("file url")
  }

  #[cfg(unix)]
  pub fn make_confined_fs(allowed_dir: &Path) -> (cordis_fs::Fs, cordis_fs::MountGuard) {
    let root = std::fs::canonicalize(allowed_dir).expect("canonicalize allowed_dir");
    let root_url = dir_url(&root);
    let base = cordis_fs::Fs::new();
    let guard = base.mount("file:", Arc::new(cordis_fs::LocalFs::new())).expect("mount LocalFs");
    let confined = base.with_intercept(cordis_fs::FsIntercept::allow(root_url.as_str(), cordis_fs::FsPermissionSet::ALL)).expect("apply FsIntercept");
    (confined, guard)
  }

  #[cfg(unix)]
  pub fn make_confined_pair(prefix: &str) -> (TempDir, PathBuf, PathBuf, Fs, cordis_fs::MountGuard) {
    let base = TempDir::new(prefix);
    let inside = base.mkdir("inside");
    let outside = base.mkdir("outside");
    let (fs, guard) = make_confined_fs(&inside);
    (base, inside, outside, fs, guard)
  }

  pub async fn wait_for_ready(watcher: &Arc<Watcher>) {
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let tx_cell = Arc::new(Mutex::new(Some(tx)));
    let _unsub = watcher.on_ready(move || {
      if let Some(tx) = tx_cell.lock().unwrap().take() {
        let _ = tx.send(());
      }
    });
    tokio::time::timeout(Duration::from_secs(5), rx).await.expect("timed out waiting for watcher on_ready").expect("watcher on_ready channel");
  }

  pub async fn wait_for_event_suffix(rx: &mut tokio::sync::mpsc::UnboundedReceiver<WatchEvent>, suffix: &str, timeout: Duration) -> WatchEvent {
    tokio::time::timeout(timeout, async {
      loop {
        let ev = rx.recv().await.expect("watch event channel closed");
        if ev.url.as_str().ends_with(suffix) {
          return ev;
        }
      }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for watch event ending with {suffix}"))
  }

  pub async fn wait_for_suffixes(rx: &mut tokio::sync::mpsc::UnboundedReceiver<WatchEvent>, suffixes: &[&str], timeout: Duration) -> Vec<WatchEvent> {
    let mut seen = vec![false; suffixes.len()];
    let mut recorded = Vec::new();
    tokio::time::timeout(timeout, async {
      while !seen.iter().all(|&s| s) {
        let ev = rx.recv().await.expect("watch event channel closed");
        for (i, suf) in suffixes.iter().enumerate() {
          if ev.url.as_str().ends_with(suf) {
            seen[i] = true;
          }
        }
        recorded.push(ev);
      }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for suffixes {suffixes:?} (seen={seen:?}), got: {recorded:?}"));
    recorded
  }

  #[cfg(unix)]
  pub async fn assert_no_event_matching(rx: &mut tokio::sync::mpsc::UnboundedReceiver<WatchEvent>, predicate: impl Fn(&WatchEvent) -> bool, window: Duration) {
    let deadline = tokio::time::Instant::now() + window;
    while let Ok(Some(ev)) = tokio::time::timeout_at(deadline, rx.recv()).await {
      assert!(!predicate(&ev), "unexpected watch event received: {ev:?}");
    }
  }

  pub async fn sync_watcher_with_sentinel(dir: &Path, rx: &mut tokio::sync::mpsc::UnboundedReceiver<WatchEvent>, marker: &str, expected_suffix: &str) {
    std::fs::write(dir.join(marker), b"sync").unwrap();
    wait_for_event_suffix(rx, expected_suffix, Duration::from_secs(3)).await;
  }
}

#[cfg(feature = "local")]
pub use local_helpers::*;

type StatHook = Box<dyn Fn(Url, bool) -> FsResult<Stats> + Send + Sync>;
type RealpathHook = Box<dyn Fn(Url) -> FsResult<RealpathResult> + Send + Sync>;
type WatchUrlHook = Box<dyn Fn(&Url) -> Option<FsResult<Url>> + Send + Sync>;
type RenameHook = Box<dyn Fn(Url, Url) -> FsResult<()> + Send + Sync>;
type RemoveHook = Box<dyn Fn(Url, bool) -> FsResult<()> + Send + Sync>;
type WatchHook = Box<dyn Fn(Arc<Watcher>) -> FsResult<WatchDisposer> + Send + Sync>;

/// Shared configurable `FsProvider` test double that optionally delegates to a real
/// provider (e.g. `MemoryFs`) or uses a compact built-in store when built with
/// `--no-default-features`.
pub struct TestProvider {
  #[cfg(feature = "memory")]
  inner: Option<Arc<dyn FsProvider>>,
  caps: Capabilities,
  ops: SupportedOps,
  pub files: Mutex<HashMap<String, Vec<u8>>>,
  pub write_calls: AtomicUsize,
  pub rename_calls: AtomicUsize,
  pub remove_calls: AtomicUsize,
  #[cfg(feature = "memory")]
  pub stat_calls: AtomicUsize,
  #[cfg(feature = "memory")]
  pub realpath_calls: AtomicUsize,
  pub recorded_writes: Mutex<Vec<TransferOptions>>,
  #[cfg(feature = "memory")]
  pub recorded_realpath: Mutex<Vec<String>>,
  #[cfg(feature = "memory")]
  pub recorded_stat: Mutex<Vec<(String, bool)>>,
  collisions_left: AtomicUsize,
  poll_before_collision: bool,
  set_permissions_ok: bool,
  store_writes: bool,
  stat_hook: Option<StatHook>,
  realpath_hook: Option<RealpathHook>,
  resolve_watch_url_hook: Option<WatchUrlHook>,
  rename_hook: Option<RenameHook>,
  remove_hook: Option<RemoveHook>,
  watch_hook: Option<WatchHook>,
}

impl TestProvider {
  pub fn new(ops: SupportedOps) -> Self {
    Self {
      #[cfg(feature = "memory")]
      inner: None,
      caps: Capabilities::default(),
      ops,
      files: Mutex::new(HashMap::new()),
      write_calls: AtomicUsize::new(0),
      rename_calls: AtomicUsize::new(0),
      remove_calls: AtomicUsize::new(0),
      #[cfg(feature = "memory")]
      stat_calls: AtomicUsize::new(0),
      #[cfg(feature = "memory")]
      realpath_calls: AtomicUsize::new(0),
      recorded_writes: Mutex::new(Vec::new()),
      #[cfg(feature = "memory")]
      recorded_realpath: Mutex::new(Vec::new()),
      #[cfg(feature = "memory")]
      recorded_stat: Mutex::new(Vec::new()),
      collisions_left: AtomicUsize::new(0),
      poll_before_collision: false,
      set_permissions_ok: false,
      store_writes: false,
      stat_hook: None,
      realpath_hook: None,
      resolve_watch_url_hook: None,
      rename_hook: None,
      remove_hook: None,
      watch_hook: None,
    }
  }

  #[cfg(feature = "memory")]
  pub fn wrapping(inner: Arc<dyn FsProvider>) -> Self {
    let caps = inner.capabilities();
    let ops = inner.supported_ops();
    Self { inner: Some(inner), caps, ops, ..Self::new(ops) }
  }

  #[cfg(feature = "memory")]
  pub fn with_ops(mut self, ops: SupportedOps) -> Self {
    self.ops = ops;
    self
  }

  pub fn with_caps(mut self, caps: Capabilities) -> Self {
    self.caps = caps;
    self
  }

  pub fn with_store(mut self, initial: impl IntoIterator<Item = (String, Vec<u8>)>) -> Self {
    self.store_writes = true;
    self.files = Mutex::new(initial.into_iter().collect());
    self
  }

  pub fn with_collisions(self, count: usize, poll_before: bool) -> Self {
    self.collisions_left.store(count, Ordering::SeqCst);
    Self { poll_before_collision: poll_before, ..self }
  }

  pub fn with_set_permissions_ok(mut self) -> Self {
    self.set_permissions_ok = true;
    self
  }

  pub fn with_stat(mut self, f: impl Fn(Url, bool) -> FsResult<Stats> + Send + Sync + 'static) -> Self {
    self.stat_hook = Some(Box::new(f));
    self
  }

  #[cfg(any(feature = "memory", all(feature = "local", unix)))]
  pub fn with_realpath(mut self, f: impl Fn(Url) -> FsResult<RealpathResult> + Send + Sync + 'static) -> Self {
    self.realpath_hook = Some(Box::new(f));
    self
  }

  pub fn with_resolve_watch_url(mut self, f: impl Fn(&Url) -> Option<FsResult<Url>> + Send + Sync + 'static) -> Self {
    self.resolve_watch_url_hook = Some(Box::new(f));
    self
  }

  pub fn with_rename(mut self, f: impl Fn(Url, Url) -> FsResult<()> + Send + Sync + 'static) -> Self {
    self.rename_hook = Some(Box::new(f));
    self
  }

  pub fn with_remove(mut self, f: impl Fn(Url, bool) -> FsResult<()> + Send + Sync + 'static) -> Self {
    self.remove_hook = Some(Box::new(f));
    self
  }

  pub fn with_watch(mut self, f: impl Fn(Arc<Watcher>) -> FsResult<WatchDisposer> + Send + Sync + 'static) -> Self {
    self.watch_hook = Some(Box::new(f));
    self
  }

  pub fn tagged(tag: &'static str) -> Arc<Self> {
    Arc::new(
      Self::new(SupportedOps { stat: true, ..SupportedOps::default() })
        .with_stat(move |_, _| Ok(Stats { entry_type: EntryType::File, size: tag.len() as u64, mtime_ms: 0, mode: None, ino: None, dev: None, version: Some(tag.to_owned()) })),
    )
  }

  pub fn arc(self) -> Arc<Self> {
    Arc::new(self)
  }
}

impl FsProvider for TestProvider {
  fn capabilities(&self) -> Capabilities {
    self.caps
  }

  fn supported_ops(&self) -> SupportedOps {
    self.ops
  }

  fn stat(&self, url: Url, follow: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
    #[cfg(feature = "memory")]
    {
      self.stat_calls.fetch_add(1, Ordering::SeqCst);
      lock(&self.recorded_stat).push((url.as_str().to_owned(), follow));
    }
    if let Some(ref hook) = self.stat_hook {
      let res = hook(url, follow);
      return Box::pin(async move { res });
    }
    #[cfg(feature = "memory")]
    if let Some(ref inner) = self.inner {
      let mapped = Url::parse(&format!("memory://{}", url.path())).unwrap_or(url);
      let (inner, ctx) = (Arc::clone(inner), ctx.clone());
      return Box::pin(async move { inner.stat(mapped, follow, &ctx).await });
    }
    let _ = ctx;
    if self.store_writes {
      let size = lock(&self.files).get(url.path()).map(Vec::len);
      return Box::pin(async move {
        match size {
          Some(len) => Ok(Stats { entry_type: EntryType::File, size: len as u64, mtime_ms: 0, mode: Some(0o644), ino: None, dev: None, version: None }),
          None => Err(FsError::new(FsErrorCode::NotFound, Some(url), "not found")),
        }
      });
    }
    Box::pin(async { Ok(Stats { entry_type: EntryType::File, size: 0, mtime_ms: 0, mode: Some(0o644), ino: None, dev: None, version: None }) })
  }

  fn write(&self, url: Url, mut body: ByteStream, options: TransferOptions, _ctx: &OpContext) -> BoxFuture<'_, FsResult<WriteResult>> {
    self.write_calls.fetch_add(1, Ordering::SeqCst);
    lock(&self.recorded_writes).push(options.clone());
    Box::pin(async move {
      if options.exclusive && self.collisions_left.try_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1)).is_ok() {
        if self.poll_before_collision {
          let _ = body.next().await;
        }
        return Err(FsError::new(FsErrorCode::AlreadyExists, Some(url), "simulated temp collision"));
      }
      if self.store_writes {
        let data = cordis_fs::provider::collect_stream(body).await?;
        lock(&self.files).insert(url.path().to_owned(), data);
      }
      Ok(WriteResult::default())
    })
  }

  fn rename(&self, src: Url, dest: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    self.rename_calls.fetch_add(1, Ordering::SeqCst);
    if let Some(ref hook) = self.rename_hook {
      let res = hook(src, dest);
      return Box::pin(async move { res });
    }
    if self.store_writes {
      return Box::pin(async move {
        let mut files = lock(&self.files);
        let data = files.remove(src.path()).ok_or_else(|| FsError::new(FsErrorCode::NotFound, Some(src), "missing temp"))?;
        files.insert(dest.path().to_owned(), data);
        Ok(())
      });
    }
    Box::pin(async { Ok(()) })
  }

  fn remove(&self, url: Url, recursive: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    self.remove_calls.fetch_add(1, Ordering::SeqCst);
    if let Some(ref hook) = self.remove_hook {
      let res = hook(url, recursive);
      return Box::pin(async move { res });
    }
    if self.store_writes {
      lock(&self.files).remove(url.path());
    }
    Box::pin(async { Ok(()) })
  }

  fn realpath(&self, url: Url, _ctx: &OpContext) -> BoxFuture<'_, FsResult<RealpathResult>> {
    #[cfg(feature = "memory")]
    {
      self.realpath_calls.fetch_add(1, Ordering::SeqCst);
      lock(&self.recorded_realpath).push(url.as_str().to_owned());
    }
    if let Some(ref hook) = self.realpath_hook {
      let res = hook(url);
      return Box::pin(async move { res });
    }
    Box::pin(async move { Err(FsError::not_supported(Some(url), "realpath not configured")) })
  }

  fn set_permissions(&self, url: Url, _mode: u32, _ctx: &OpContext) -> BoxFuture<'_, FsResult<()>> {
    if self.set_permissions_ok { Box::pin(async { Ok(()) }) } else { Box::pin(async move { Err(FsError::not_supported(Some(url), "set_permissions not supported")) }) }
  }

  fn watch(&self, watcher: Arc<Watcher>) -> FsResult<WatchDisposer> {
    if let Some(ref hook) = self.watch_hook {
      return hook(watcher);
    }
    Ok(Box::new(|| {}))
  }

  fn resolve_watch_url(&self, url: &Url) -> Option<FsResult<Url>> {
    self.resolve_watch_url_hook.as_ref().and_then(|f| f(url))
  }
}

/// Thin wrapper for testing custom `resolve_and_stat` providers where `ops.realpath == false`
/// (kept separate so `TestProvider` preserves the real default `FsProvider::resolve_and_stat`).
#[cfg(feature = "local")]
pub struct ResolveStatProvider {
  entries: HashMap<Url, FsResult<cordis_fs::ResolveAndStatResult>>,
  pub calls: Arc<AtomicUsize>,
}

#[cfg(feature = "local")]
impl ResolveStatProvider {
  pub fn new(entries: HashMap<Url, FsResult<cordis_fs::ResolveAndStatResult>>, calls: Arc<AtomicUsize>) -> Arc<Self> {
    Arc::new(Self { entries, calls })
  }
}

#[cfg(feature = "local")]
impl FsProvider for ResolveStatProvider {
  fn supported_ops(&self) -> SupportedOps {
    SupportedOps { stat: true, ..SupportedOps::default() }
  }

  fn resolve_and_stat(&self, url: Url, _follow: bool, _ctx: &OpContext) -> BoxFuture<'_, FsResult<cordis_fs::ResolveAndStatResult>> {
    self.calls.fetch_add(1, Ordering::Relaxed);
    let found = self.entries.get(&url).cloned();
    Box::pin(async move { found.unwrap_or_else(|| Err(FsError::new(FsErrorCode::NotFound, Some(url), "not found"))) })
  }
}
