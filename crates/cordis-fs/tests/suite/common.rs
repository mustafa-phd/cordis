#![allow(dead_code)]

use cordis_fs::error::{FsError, FsErrorCode, FsResult};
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

#[cfg(not(target_arch = "wasm32"))]
mod native {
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

  #[cfg(feature = "memory")]
  pub fn mem_fs() -> (cordis_fs::Fs, Arc<cordis_fs::MemoryFs>) {
    let fs = cordis_fs::Fs::with_base_url("memory:///").unwrap();
    let mem = Arc::new(cordis_fs::MemoryFs::new());
    fs.mount("memory:", Arc::clone(&mem) as Arc<dyn FsProvider>).unwrap().detach();
    (fs, mem)
  }

  mod temp_helpers {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};

    use url::Url;

    static DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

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
  }

  pub use temp_helpers::*;

  #[cfg(feature = "local")]
  mod local_helpers {
    use std::path::{Path, PathBuf};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use cordis_fs::{Fs, LocalFs, WatchEvent, Watcher};
    use url::Url;

    use super::TempDir;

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
}

#[cfg(not(target_arch = "wasm32"))]
pub use native::*;

#[cfg(all(any(feature = "local", feature = "memory"), not(target_arch = "wasm32")))]
pub mod conformance {
  //! Parameterized conformance test harness for any [`cordis_fs::FsProvider`] implementation.

  #![allow(dead_code)]

  use cordis_core::lock::lock;
  use futures_util::{StreamExt, future, stream};
  use serde::{Deserialize, Serialize};
  use url::Url;

  use cordis_fs::{BoxFuture, ByteStream, EntryType, FileRef, Fs, FsError, FsErrorCode, FsResult, MkdirOptions, ReaddirEntry, RemoveOptions, StatOptions, Stats, WriteOptions};

  #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
  pub struct ConformanceConditional {
    pub stat: bool,
    pub read: bool,
    pub write: bool,
    pub atomic_write: bool,
  }

  impl ConformanceConditional {
    pub fn any(self) -> bool {
      self.stat || self.read || self.write || self.atomic_write
    }
  }

  #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
  pub struct ConformanceCapabilities {
    pub symlink: bool,
    pub exclusive: bool,
    pub atomic: bool,
    pub conditional: ConformanceConditional,
    pub windows: bool,
  }

  type VersionLookupFn = Box<dyn Fn(&Fs, Url) -> BoxFuture<'static, FsResult<String>> + Send + Sync>;

  pub struct ConformanceFixture {
    pub fs: Fs,
    pub base: Url,
    pub capabilities: ConformanceCapabilities,
    version_fn: Option<VersionLookupFn>,
    teardown: Option<Box<dyn FnOnce() + Send>>,
  }

  impl ConformanceFixture {
    pub fn new(fs: Fs, base: Url, capabilities: ConformanceCapabilities) -> Self {
      Self { fs, base, capabilities, version_fn: None, teardown: None }
    }
    pub fn with_version_fn(mut self, f: impl Fn(&Fs, Url) -> BoxFuture<'static, FsResult<String>> + Send + Sync + 'static) -> Self {
      self.version_fn = Some(Box::new(f));
      self
    }
    pub fn with_teardown(mut self, f: impl FnOnce() + Send + 'static) -> Self {
      self.teardown = Some(Box::new(f));
      self
    }
    pub fn url(&self, path: &str) -> Url {
      self.base.join(path).expect("valid conformance relative URL")
    }
    pub fn below_file_codes(&self) -> &'static [FsErrorCode] {
      if self.capabilities.windows { &[FsErrorCode::NotADirectory, FsErrorCode::NotFound] } else { &[FsErrorCode::NotADirectory] }
    }
    pub async fn write_bytes(&self, path: &str, content: Vec<u8>) {
      let target = self.url(path);
      self.fs.mkdir(target.join(".").unwrap(), MkdirOptions { recursive: true }).await.unwrap();
      self.fs.file(target).unwrap().write(content, WriteOptions::default()).await.unwrap();
    }
    pub async fn write_text(&self, path: &str, content: &str) {
      self.write_bytes(path, content.as_bytes().to_vec()).await;
    }
    pub async fn text(&self, path: &str) -> String {
      self.file(path).text(None).await.unwrap()
    }
    pub async fn list(&self, path: &str) -> Vec<ReaddirEntry> {
      self.fs.readdir(self.url(path)).await.unwrap()
    }
    pub async fn names(&self, path: &str) -> Vec<(String, EntryType)> {
      let mut entries: Vec<_> = self.list(path).await.into_iter().map(|e| (e.name().to_owned(), e.entry_type())).collect();
      entries.sort_by(|a, b| a.0.cmp(&b.0));
      entries
    }
    pub async fn version(&self, path: &str) -> String {
      let target = self.url(path);
      if let Some(ref f) = self.version_fn {
        return f(&self.fs, target).await.unwrap();
      }
      self.fs.stat(target, StatOptions::default()).await.unwrap().version.expect("Stats.version")
    }
    fn file(&self, path: &str) -> FileRef {
      self.fs.file(self.url(path)).unwrap()
    }
    async fn mkdir(&self, path: &str) {
      self.fs.mkdir(self.url(path), MkdirOptions::default()).await.unwrap();
    }
    async fn exists(&self, path: &str) -> bool {
      self.fs.exists(self.url(path)).await.unwrap()
    }
    async fn stat(&self, path: &str) -> Stats {
      self.fs.stat(self.url(path), StatOptions::default()).await.unwrap()
    }
    async fn rm(&self, path: &str, opts: RemoveOptions) {
      self.fs.remove(self.url(path), opts).await.unwrap();
    }
    async fn mv(&self, src: &str, dst: &str) {
      self.fs.rename(self.url(src), self.url(dst)).await.unwrap();
    }
  }

  impl Drop for ConformanceFixture {
    fn drop(&mut self) {
      if let Some(teardown) = self.teardown.take() {
        teardown();
      }
    }
  }

  pub trait ConformanceHarness: Send + Sync {
    fn setup(&self) -> BoxFuture<'_, ConformanceFixture>;
  }

  fn assert_code<T: std::fmt::Debug>(res: FsResult<T>, expected: &[FsErrorCode]) -> FsError {
    match res {
      Ok(val) => panic!("expected FsError in {expected:?}, got Ok({val:?})"),
      Err(err) => {
        assert!(expected.contains(&err.code), "expected FsError code in {expected:?}, got {:?} ({})", err.code, err.message);
        err
      }
    }
  }

  fn blob_slice(content: &[u8], start: Option<i64>, end: Option<i64>) -> Vec<u8> {
    let len = content.len() as i128;
    let clamp = |v: i64| -> usize { (if (v as i128) < 0 { (len + v as i128).max(0) } else { (v as i128).min(len) }) as usize };
    let (from, to) = (start.map(clamp).unwrap_or(0), end.map(clamp).unwrap_or(content.len()));
    if from >= to { Vec::new() } else { content[from..to].to_vec() }
  }

  fn names_vec(items: &[(&str, EntryType)]) -> Vec<(String, EntryType)> {
    items.iter().map(|&(n, t)| (n.to_owned(), t)).collect()
  }

  fn atomic_write() -> WriteOptions {
    WriteOptions { atomic: true, ..Default::default() }
  }

  fn rm_rec() -> RemoveOptions {
    RemoveOptions { recursive: true, force: false }
  }

  fn conditional_write_modes(cond: ConformanceConditional) -> Vec<WriteOptions> {
    let mut out = Vec::new();
    if cond.write {
      out.push(WriteOptions::default());
    }
    if cond.atomic_write {
      out.push(atomic_write());
    }
    out
  }

  #[derive(Clone, Default)]
  struct NotifySignal(std::sync::Arc<std::sync::Mutex<(bool, Option<std::task::Waker>)>>);

  impl NotifySignal {
    fn trigger(&self) {
      let mut g = lock(&self.0);
      g.0 = true;
      if let Some(w) = g.1.take() {
        w.wake();
      }
    }
    async fn wait(&self) {
      let s = self.0.clone();
      std::future::poll_fn(move |cx| {
        let mut g = lock(&s);
        if g.0 {
          std::task::Poll::Ready(())
        } else {
          g.1 = Some(cx.waker().clone());
          std::task::Poll::Pending
        }
      })
      .await
    }
  }

  // 1. file
  pub async fn suite_file(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("a.txt", "foo").await;
    assert_eq!(f.text("a.txt").await, "foo");
    f.write_text("a.txt", "bar").await;
    assert_eq!(f.text("a.txt").await, "bar");

    // multi-chunk
    let content: Vec<u8> = (0..(200 * 1024)).map(|i| (i % 251) as u8).collect();
    f.write_bytes("a.bin", content.clone()).await;
    assert_eq!(f.file("a.bin").bytes(None).await.unwrap(), content);
    let s = f.file("a.bin").stream(None).unwrap();
    f.file("b.bin").write(s, WriteOptions::default()).await.unwrap();
    assert_eq!(f.file("b.bin").bytes(None).await.unwrap(), content);

    // exclusive concurrent creator
    if f.capabilities.exclusive {
      let dest = f.file("dest");
      let opts = WriteOptions { exclusive: true, ..Default::default() };
      let (r1, r2) = future::join(dest.write("first", opts.clone()), dest.write("second", opts)).await;
      match (r1, r2) {
        (Ok(_), Err(e)) => {
          assert_eq!((e.code, dest.text(None).await.unwrap()), (FsErrorCode::AlreadyExists, "first".into()));
        }
        (Err(e), Ok(_)) => {
          assert_eq!((e.code, dest.text(None).await.unwrap()), (FsErrorCode::AlreadyExists, "second".into()));
        }
        other => panic!("expected one winner and one AlreadyExists, got {other:?}"),
      }
    }

    // parent missing, stream error, missing location, dir, trailing sep, below file
    assert_code(f.file("missing/a.txt").write("foo", WriteOptions::default()).await, &[FsErrorCode::NotFound]);
    assert!(!f.exists("missing").await);
    let body: ByteStream = Box::pin(stream::iter(vec![Ok(b"foo".to_vec()), Err(FsError::new(FsErrorCode::Unknown, None, "aborted"))]));
    assert_eq!(f.file("err.txt").write(body, WriteOptions::default()).await.unwrap_err().message, "aborted");
    let mf = f.file("missing.txt");
    assert_eq!(assert_code(mf.text(None).await, &[FsErrorCode::NotFound]).url().map(Url::as_str), Some(mf.url().as_str()));
    f.mkdir("dir").await;
    assert_code(f.file("dir").text(None).await, &[FsErrorCode::IsADirectory]);
    assert_code(f.file("dir").write("foo", WriteOptions::default()).await, &[FsErrorCode::IsADirectory]);
    assert_code(f.file("dir/").text(None).await, &[FsErrorCode::IsADirectory]);
    assert_code(f.file("missing2/").write("foo", WriteOptions::default()).await, &[FsErrorCode::IsADirectory]);
    assert!(!f.exists("missing2").await);
    assert_code(f.file("a.txt/b.txt").text(None).await, f.below_file_codes());
  }

  // 2. atomic write
  pub async fn suite_atomic(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.atomic {
      return;
    }
    f.write_text("a.txt", "foo").await;
    f.file("a.txt").write("bar", atomic_write()).await.unwrap();
    f.file("b.txt").write("baz", atomic_write()).await.unwrap();
    assert_eq!((f.text("a.txt").await, f.text("b.txt").await), ("bar".into(), "baz".into()));
    assert_eq!(f.names("").await, names_vec(&[("a.txt", EntryType::File), ("b.txt", EntryType::File)]));

    // previous content readable until stream ends
    let f2 = h.setup().await;
    f2.write_text("a", "old").await;
    let (consumed, finish) = (NotifySignal::default(), NotifySignal::default());
    let (c_tx, f_rx) = (consumed.clone(), finish.clone());
    let body: ByteStream = Box::pin(stream::unfold((0u8, c_tx, f_rx), |(step, c_tx, f_rx)| async move {
      match step {
        0 => Some((Ok(vec![b'A']), (1, c_tx, f_rx))),
        1 => {
          c_tx.trigger();
          f_rx.wait().await;
          Some((Ok(vec![b'B']), (2, c_tx, f_rx)))
        }
        _ => None,
      }
    }));
    let (w_res, ()) = future::join(f2.file("a").write(body, atomic_write()), async {
      consumed.wait().await;
      assert_eq!(f2.text("a").await, "old");
      finish.trigger();
    })
    .await;
    w_res.unwrap();
    assert_eq!(f2.text("a").await, "AB");

    // stream error leaves previous content and no temp file
    let f3 = h.setup().await;
    f3.write_text("a.txt", "foo").await;
    let err_body: ByteStream = Box::pin(stream::iter(vec![Ok(b"bar".to_vec()), Err(FsError::new(FsErrorCode::Unknown, None, "aborted"))]));
    assert_eq!(f3.file("a.txt").write(err_body, atomic_write()).await.unwrap_err().message, "aborted");
    assert_eq!(f3.text("a.txt").await, "foo");
    assert_eq!(f3.names("").await, names_vec(&[("a.txt", EntryType::File)]));

    // missing parent, dir, trailing sep
    assert_code(f3.file("missing/a.txt").write("foo", atomic_write()).await, &[FsErrorCode::NotFound]);
    assert!(!f3.exists("missing").await);
    f3.mkdir("dir").await;
    assert_code(f3.file("dir").write("foo", atomic_write()).await, &[FsErrorCode::IsADirectory]);
    assert_code(f3.file("missing/").write("foo", atomic_write()).await, &[FsErrorCode::IsADirectory]);
    assert_eq!(f3.names("").await, names_vec(&[("a.txt", EntryType::File), ("dir", EntryType::Directory)]));
  }

  // 3. conditional
  pub async fn suite_conditional(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    if !f.capabilities.conditional.any() {
      return;
    }
    if f.capabilities.conditional.stat {
      f.write_text("s.txt", "foo").await;
      let before = f.stat("s.txt").await.version.unwrap();
      assert_eq!(f.stat("s.txt").await.version.as_deref(), Some(before.as_str()));
      f.write_text("s.txt", "foobar").await;
      assert_ne!(f.stat("s.txt").await.version.unwrap(), before);
    }
    if f.capabilities.conditional.read {
      f.write_text("r.txt", "0123456789").await;
      let file = f.file("r.txt");
      let cur = f.version("r.txt").await;
      assert_eq!(file.text(Some(cur.clone())).await.unwrap(), "0123456789");
      assert_eq!(file.slice(Some(2), Some(8)).text(Some(cur.clone())).await.unwrap(), "234567");
      assert_eq!(file.slice(Some(-3), None).text(Some(cur.clone())).await.unwrap(), "789");

      f.write_text("r.txt", "changed").await;
      for r in [file.clone(), file.slice(Some(1), Some(2)), file.slice(Some(-2), None), file.slice(Some(0), Some(0))] {
        let mut s = r.stream(Some(cur.clone())).unwrap();
        assert_code(s.next().await.unwrap(), &[FsErrorCode::VersionMismatch]);
      }
      f.mkdir("rdir").await;
      assert_code(f.file("rdir").text(Some(cur.clone())).await, &[FsErrorCode::VersionMismatch]);
      assert_code(f.file("missing.txt").text(Some(cur)).await, &[FsErrorCode::NotFound, FsErrorCode::VersionMismatch]);
    }
    for mut opts in conditional_write_modes(f.capabilities.conditional) {
      let f2 = h.setup().await;
      f2.write_text("a.txt", "foo").await;
      opts.if_match = Some(f2.version("a.txt").await);
      let res = f2.file("a.txt").write("foobar", opts.clone()).await.unwrap();
      assert_eq!(f2.text("a.txt").await, "foobar");
      if let Some(ver) = res.version {
        assert_eq!(f2.version("a.txt").await, ver);
      }

      // stale version keeps file
      let prev = f2.version("a.txt").await;
      f2.write_text("a.txt", "foobar2").await;
      opts.if_match = Some(prev);
      assert_code(f2.file("a.txt").write("baz", opts.clone()).await, &[FsErrorCode::VersionMismatch]);
      assert_eq!(f2.text("a.txt").await, "foobar2");
      assert_eq!(f2.names("").await, names_vec(&[("a.txt", EntryType::File)]));

      // does not replace directory
      let cur = f2.version("a.txt").await;
      f2.mkdir("dir").await;
      opts.if_match = Some(cur);
      assert_code(f2.file("dir").write("bar", opts.clone()).await, &[FsErrorCode::VersionMismatch]);
      assert_eq!(f2.stat("dir").await.entry_type, EntryType::Directory);

      // does not create missing file or removed parent
      let f3 = h.setup().await;
      f3.write_text("dir/a.txt", "foo").await;
      opts.if_match = Some(f3.version("dir/a.txt").await);
      assert_code(f3.file("dir/b.txt").write("bar", opts.clone()).await, &[FsErrorCode::VersionMismatch]);
      f3.rm("dir/a.txt", RemoveOptions::default()).await;
      assert_code(f3.file("dir/a.txt").write("bar", opts.clone()).await, &[FsErrorCode::VersionMismatch]);
      f3.rm("dir", RemoveOptions::default()).await;
      assert_code(f3.file("dir/a.txt").write("bar", opts).await, &[FsErrorCode::VersionMismatch]);
      assert!(f3.names("").await.is_empty());
    }

    // version invalidated after rename
    let f4 = h.setup().await;
    f4.write_text("a.txt", "foo").await;
    let prev = f4.version("a.txt").await;
    f4.write_text("b.txt", "foobar").await;
    f4.mv("b.txt", "a.txt").await;
    assert_ne!(f4.version("a.txt").await, prev);
    if f4.capabilities.conditional.read {
      assert_code(f4.file("a.txt").text(Some(prev.clone())).await, &[FsErrorCode::VersionMismatch]);
    }
    for mut opts in conditional_write_modes(f4.capabilities.conditional) {
      opts.if_match = Some(prev.clone());
      assert_code(f4.file("a.txt").write("baz", opts).await, &[FsErrorCode::VersionMismatch]);
    }
    assert_eq!(f4.text("a.txt").await, "foobar");
  }

  // 4-6. metadata, stat, exists
  pub async fn suite_metadata_stat_exists(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("script.sh", "#!/bin/sh\necho hi\n").await;
    if !f.capabilities.windows {
      let url = f.url("script.sh");
      for m in [0o755, 0o444, 0o644] {
        f.fs.set_permissions(&url, m).await.unwrap();
        assert_eq!(f.stat("script.sh").await.mode, Some(m));
      }
    }
    assert_code(f.fs.set_permissions(f.url("missing.txt"), 0o644).await, &[FsErrorCode::NotFound]);

    f.write_text("a.txt", "foo").await;
    f.mkdir("dir").await;
    let st = f.stat("a.txt").await;
    assert_eq!((st.entry_type, st.size), (EntryType::File, 3));
    assert_eq!(f.stat("dir").await.entry_type, EntryType::Directory);
    assert_eq!(f.stat("dir/").await.entry_type, EntryType::Directory);
    assert_eq!(f.fs.stat(f.base.clone(), StatOptions::default()).await.unwrap().entry_type, EntryType::Directory);
    assert_code(f.fs.stat(f.url("missing.txt"), StatOptions::default()).await, &[FsErrorCode::NotFound]);
    assert_code(f.fs.stat(f.url("missing/a.txt"), StatOptions::default()).await, &[FsErrorCode::NotFound]);
    assert_code(f.fs.stat(f.url("a.txt/"), StatOptions::default()).await, &[FsErrorCode::NotADirectory]);
    assert_code(f.fs.stat(f.url("a.txt/b.txt"), StatOptions::default()).await, f.below_file_codes());

    assert!(f.exists("a.txt").await && f.exists("dir").await && f.exists("dir/").await);
    assert!(!f.exists("missing.txt").await && !f.exists("missing/a.txt").await && !f.exists("a.txt/").await && !f.exists("a.txt/b.txt").await);
  }

  // 7-8. list & mkdir
  pub async fn suite_list_and_mkdir(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.mkdir("empty").await;
    assert!(f.list("empty").await.is_empty());

    f.write_text("dir/a.txt", "").await;
    f.mkdir("dir/sub/").await;
    assert_eq!(f.stat("dir/sub").await.entry_type, EntryType::Directory);
    assert_eq!(f.names("dir").await, names_vec(&[("a.txt", EntryType::File), ("sub", EntryType::Directory)]));
    assert_eq!(f.names("dir/").await, names_vec(&[("a.txt", EntryType::File), ("sub", EntryType::Directory)]));

    f.write_text("sp/a%20%23%25b.txt", "foo").await;
    assert_eq!(f.list("sp").await[0].name(), "a #%b.txt");
    assert_eq!(f.text("sp/a%20%23%25b.txt").await, "foo");

    f.write_text("a.txt", "foo").await;
    assert_code(f.fs.readdir(f.url("a.txt")).await.map(|_| ()), &[FsErrorCode::NotADirectory]);
    assert_code(f.fs.readdir(f.url("missing")).await.map(|_| ()), &[FsErrorCode::NotFound]);

    assert_code(f.fs.mkdir(f.url("dir"), MkdirOptions::default()).await, &[FsErrorCode::AlreadyExists]);
    assert_code(f.fs.mkdir(f.url("a.txt"), MkdirOptions::default()).await, &[FsErrorCode::AlreadyExists]);
    assert_code(f.fs.mkdir(f.url("missing/dir"), MkdirOptions::default()).await, &[FsErrorCode::NotFound]);
    assert!(!f.exists("missing").await);

    f.fs.mkdir(f.url("x/y/z"), MkdirOptions { recursive: true }).await.unwrap();
    assert_eq!(f.stat("x/y/z").await.entry_type, EntryType::Directory);
    f.fs.mkdir(f.url("dir"), MkdirOptions { recursive: true }).await.unwrap();
    f.fs.mkdir(f.base.clone(), MkdirOptions { recursive: true }).await.unwrap();
    assert_code(f.fs.mkdir(f.url("a.txt"), MkdirOptions { recursive: true }).await, &[FsErrorCode::AlreadyExists]);
    assert_code(f.fs.mkdir(f.url("a.txt/dir"), MkdirOptions { recursive: true }).await, &[FsErrorCode::NotADirectory]);
    assert_eq!(f.text("a.txt").await, "foo");
  }

  // 9. rename
  pub async fn suite_rename(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("a.txt", "foo").await;
    f.write_text("b.txt", "bar").await;
    f.mv("a.txt", "b.txt").await;
    assert!(!f.exists("a.txt").await && f.text("b.txt").await == "foo");

    f.write_text("src/a.txt", "foo").await;
    f.mv("src", "dest/").await;
    assert!(!f.exists("src").await && f.text("dest/a.txt").await == "foo");

    if !f.capabilities.windows {
      f.write_text("src2/a.txt", "foo").await;
      f.mkdir("dest2").await;
      f.mv("src2", "dest2/").await;
      assert!(!f.exists("src2").await && f.text("dest2/a.txt").await == "foo");

      f.mkdir("ne_a").await;
      f.write_text("ne_b/c.txt", "").await;
      assert_code(f.fs.rename(f.url("ne_a"), f.url("ne_b")).await, &[FsErrorCode::DirectoryNotEmpty]);
      assert!(f.exists("ne_b/c.txt").await);

      f.write_text("ft.txt", "foo").await;
      f.mkdir("dt").await;
      assert_code(f.fs.rename(f.url("ft.txt"), f.url("dt")).await, &[FsErrorCode::IsADirectory]);
      assert_code(f.fs.rename(f.url("dt"), f.url("ft.txt")).await, &[FsErrorCode::NotADirectory]);
      assert_eq!(f.text("ft.txt").await, "foo");
    }

    f.write_text("ts.txt", "foo").await;
    assert_code(f.fs.rename(f.url("ts.txt"), f.url("ts_dest/")).await, &[FsErrorCode::NotADirectory]);
    f.mkdir("ts_src").await;
    f.mv("ts_src", "ts_dest/").await;
    assert_eq!(f.stat("ts_dest").await.entry_type, EntryType::Directory);

    f.write_text("self_dir/a.txt", "foo").await;
    assert!(f.fs.rename(f.url("self_dir"), f.url("self_dir/sub")).await.is_err());
    assert_eq!(f.text("self_dir/a.txt").await, "foo");

    assert_code(f.fs.rename(f.url("missing.txt"), f.url("out.txt")).await, &[FsErrorCode::NotFound]);
    assert_code(f.fs.rename(f.url("ts.txt"), f.url("missing/out.txt")).await, &[FsErrorCode::NotFound]);
    assert_eq!(f.text("ts.txt").await, "foo");
  }

  // 10. remove
  pub async fn suite_remove(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    f.write_text("a.txt", "").await;
    f.mkdir("empty").await;
    f.rm("a.txt", RemoveOptions::default()).await;
    f.rm("empty", RemoveOptions::default()).await;
    assert!(!f.exists("a.txt").await && !f.exists("empty").await);

    f.write_text("dir/a.txt", "").await;
    f.write_text("dir/sub/b.txt", "").await;
    f.write_text("c.txt", "").await;
    assert_code(f.fs.remove(f.url("dir"), RemoveOptions::default()).await, &[FsErrorCode::DirectoryNotEmpty]);
    f.rm("dir", rm_rec()).await;
    assert!(!f.exists("dir").await);
    assert_eq!(f.names(".").await, names_vec(&[("c.txt", EntryType::File)]));

    f.rm("c.txt", rm_rec()).await;
    assert!(!f.exists("c.txt").await);

    f.write_text("t.txt", "").await;
    assert_code(f.fs.remove(f.url("t.txt/"), RemoveOptions::default()).await, &[FsErrorCode::NotADirectory]);
    assert_code(f.fs.remove(f.url("t.txt/"), rm_rec()).await, &[FsErrorCode::NotADirectory]);
    assert!(f.exists("t.txt").await);

    assert_code(f.fs.remove(f.url("missing.txt"), RemoveOptions::default()).await, &[FsErrorCode::NotFound]);
    assert_code(f.fs.remove(f.url("missing"), rm_rec()).await, &[FsErrorCode::NotFound]);
    f.rm("missing.txt", RemoveOptions { recursive: false, force: true }).await;
    f.rm("missing", RemoveOptions { recursive: true, force: true }).await;
  }

  // 11-13. slice, location, append
  pub async fn suite_slice_location_and_append(h: &dyn ConformanceHarness) {
    let f = h.setup().await;
    let content = "0123456789";
    f.write_text("a.txt", content).await;
    let file = f.file("a.txt");
    for &(s, e) in &[
      (None, None),
      (Some(2), None),
      (Some(2), Some(5)),
      (Some(-3), None),
      (Some(-5), Some(-2)),
      (Some(3), Some(-2)),
      (Some(-20), Some(2)),
      (Some(8), Some(-5)),
      (Some(5), Some(2)),
      (Some(20), None),
      (Some(0), Some(20)),
      (Some(10), None),
      (Some(1i64 << 53), None),
      (Some(0), Some(1i64 << 60)),
      (Some(-(1i64 << 60)), None),
    ] {
      assert_eq!(file.slice(s, e).bytes(None).await.unwrap(), blob_slice(content.as_bytes(), s, e), "slice({s:?}, {e:?})");
    }

    let bytes: Vec<u8> = (0..(200 * 1024)).map(|i| (i % 251) as u8).collect();
    f.write_bytes("a.bin", bytes.clone()).await;
    let bf = f.file("a.bin");
    assert_eq!(bf.slice(Some(70_000), Some(140_000)).bytes(None).await.unwrap(), bytes[70_000..140_000]);
    assert_eq!(bf.slice(Some(-70_000), None).bytes(None).await.unwrap(), bytes[(bytes.len() - 70_000)..]);

    f.mkdir("dir").await;
    for (s, e) in [(Some(1), Some(2)), (Some(0), Some(0)), (Some(-2), None)] {
      assert_code(f.file("missing.txt").slice(s, e).text(None).await, &[FsErrorCode::NotFound]);
      assert_code(f.file("dir").slice(s, e).text(None).await, &[FsErrorCode::IsADirectory]);
    }
    assert_code(file.slice(Some(1), None).write("foo", WriteOptions::default()).await, &[FsErrorCode::InvalidPath]);
    assert_eq!(f.text("a.txt").await, content);

    // location: directory ops fail on file with trailing slash
    let dir_u = f.url("a.txt/");
    assert_code(f.fs.file(&dir_u).unwrap().text(None).await, &[FsErrorCode::IsADirectory]);
    assert_code(f.fs.file(&dir_u).unwrap().write("bar", WriteOptions::default()).await, &[FsErrorCode::IsADirectory]);
    assert_code(f.fs.stat(&dir_u, StatOptions::default()).await, &[FsErrorCode::NotADirectory]);
    assert_code(f.fs.readdir(&dir_u).await.map(|_| ()), &[FsErrorCode::NotADirectory]);
    assert_code(f.fs.rename(&dir_u, f.url("b.txt")).await, &[FsErrorCode::NotADirectory]);
    assert_code(f.fs.remove(&dir_u, RemoveOptions::default()).await, &[FsErrorCode::NotADirectory]);
    assert_eq!(f.text("a.txt").await, content);

    // append
    let log = f.file("log.txt");
    log.append("hello", WriteOptions::default()).await.unwrap();
    f.fs.append_file(f.url("log.txt"), ", ", WriteOptions::default()).await.unwrap();
    let chunks: ByteStream = Box::pin(stream::iter(vec![Ok(b"world".to_vec()), Ok(b"!".to_vec())]));
    log.append(chunks, WriteOptions::default()).await.unwrap();
    assert_eq!(f.text("log.txt").await, "hello, world!");

    assert_code(f.fs.append_file(f.url("a.txt"), "def", atomic_write()).await, &[FsErrorCode::InvalidPath]);
    assert_code(file.slice(Some(0), Some(2)).append("def", WriteOptions::default()).await, &[FsErrorCode::InvalidPath]);
    assert_code(f.fs.append_file(f.url("dir"), "def", WriteOptions::default()).await, &[FsErrorCode::IsADirectory]);

    if f.capabilities.conditional.write {
      f.write_text("ver.txt", "line1\n").await;
      let opts = WriteOptions { if_match: Some(f.version("ver.txt").await), ..Default::default() };
      f.fs.append_file(f.url("ver.txt"), "line2\n", opts.clone()).await.unwrap();
      assert_eq!(f.text("ver.txt").await, "line1\nline2\n");
      assert_code(f.fs.append_file(f.url("ver.txt"), "line3\n", opts).await, &[FsErrorCode::VersionMismatch]);
      assert_eq!(f.text("ver.txt").await, "line1\nline2\n");
    }
  }
}

#[cfg(all(any(feature = "local", feature = "memory"), not(target_arch = "wasm32")))]
macro_rules! define_conformance_tests {
  (@cases $($fn_name:ident),* $(,)?) => {
    $(
      #[tokio::test]
      async fn $fn_name() {
        let h = harness();
        crate::common::conformance::$fn_name(&h).await;
      }
    )*
  };
  ($mod_name:ident, $harness_expr:expr) => {
    mod $mod_name {
      use super::*;
      fn harness() -> impl crate::common::conformance::ConformanceHarness { $harness_expr }
      define_conformance_tests!(@cases
        suite_file,
        suite_atomic,
        suite_conditional,
        suite_metadata_stat_exists,
        suite_list_and_mkdir,
        suite_rename,
        suite_remove,
        suite_slice_location_and_append,
      );
    }
  };
}
