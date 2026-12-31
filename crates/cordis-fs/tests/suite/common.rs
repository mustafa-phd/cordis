#[cfg(feature = "local")]
use crate::common_temp_dir::TempDir;
#[cfg(feature = "local")]
use cordis_fs::LocalFs;
#[cfg(any(feature = "memory", feature = "local"))]
use cordis_fs::{FileTimes, Fs, FsErrorCode, FsIntercept, FsPermissionSet, FsProvider, MAX_READ_AT_LEN, OpContext, OpenOptions};
use cordis_fs::{WatchEvent, Watcher};
#[cfg(feature = "local")]
use cordis_fs::{WatchEventKind, WatchOptions};
#[cfg(feature = "local")]
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(feature = "local")]
use std::sync::OnceLock;
use std::time::Duration;
use tokio::sync::mpsc;
#[cfg(feature = "local")]
use tokio::sync::{OwnedRwLockReadGuard, RwLock};
#[cfg(any(feature = "memory", feature = "local"))]
use url::Url;

#[cfg(feature = "local")]
pub(crate) struct DropNotify(pub(crate) Option<tokio::sync::oneshot::Sender<()>>);

#[cfg(feature = "local")]
impl Drop for DropNotify {
  fn drop(&mut self) {
    if let Some(tx) = self.0.take() {
      let _ = tx.send(());
    }
  }
}

#[cfg(all(feature = "local", target_os = "linux"))]
pub(crate) fn count_inotify_watches() -> usize {
  let Ok(rd) = std::fs::read_dir("/proc/self/fdinfo") else { return 0 };
  rd.flatten().filter_map(|e| std::fs::read_to_string(e.path()).ok()).map(|content| content.lines().filter(|l| l.starts_with("inotify wd:")).count()).sum()
}

#[cfg(feature = "local")]
pub(crate) fn watch_hub_lock() -> &'static Arc<RwLock<()>> {
  static LOCK: OnceLock<Arc<RwLock<()>>> = OnceLock::new();
  LOCK.get_or_init(|| Arc::new(RwLock::new(())))
}

#[cfg(feature = "local")]
pub(crate) fn file_url(p: &Path) -> Url {
  Url::from_file_path(p).expect("file url")
}

#[cfg(feature = "local")]
pub(crate) fn dir_url(p: &Path) -> Url {
  Url::from_directory_path(p).expect("dir url")
}

#[cfg(feature = "local")]
pub(crate) async fn wait_until<F, Fut>(msg: &str, mut pred: F)
where
  F: FnMut() -> Fut,
  Fut: Future<Output = bool>,
{
  let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
  loop {
    if pred().await {
      return;
    }
    assert!(tokio::time::Instant::now() < deadline, "timed out waiting for {msg}");
    tokio::task::yield_now().await;
  }
}

#[allow(unused_macros)]
macro_rules! assert_err {
  ($res:expr, $code:ident) => {
    assert_eq!($res.unwrap_err().code, cordis_fs::FsErrorCode::$code)
  };
  ($res:expr, $code:ident, $($msg:tt)+) => {
    assert_eq!($res.unwrap_err().code, cordis_fs::FsErrorCode::$code, $($msg)+)
  };
}
#[allow(unused_imports)]
pub(crate) use assert_err;

#[cfg(any(feature = "memory", feature = "local"))]
#[allow(dead_code)]
pub(crate) async fn mkdirs(fs: &Fs, urls: &[&str]) {
  for &u in urls {
    fs.mkdir_all(u).await.unwrap();
  }
}

#[cfg(any(feature = "memory", feature = "local"))]
#[allow(dead_code)]
pub(crate) async fn writes(fs: &Fs, files: &[(&str, &str)]) {
  for &(u, data) in files {
    fs.write_file(u, data).await.unwrap();
  }
}

#[cfg(any(feature = "memory", feature = "local"))]
pub(crate) fn pos_lt(items: &[String], a: &str, b: &str) {
  let pa = items.iter().position(|x| x == a).unwrap_or_else(|| panic!("missing {a} in {items:?}"));
  let pb = items.iter().position(|x| x == b).unwrap_or_else(|| panic!("missing {b} in {items:?}"));
  assert!(pa < pb, "expected {a} ({pa}) before {b} ({pb}) in {items:?}");
}

#[cfg(any(feature = "memory", feature = "local"))]
pub(crate) async fn set_mtime(fs: &Fs, url: &str, ms: i64) {
  fs.set_times(url, FileTimes { accessed_ms: None, modified_ms: Some(ms) }).await.unwrap();
}

#[cfg(feature = "local")]
pub(crate) struct WatchHarness {
  pub watcher: Arc<Watcher>,
  pub rx: mpsc::UnboundedReceiver<WatchEvent>,
  _unsub: Box<dyn FnOnce() + Send>,
  _hub_guard: Option<OwnedRwLockReadGuard<()>>,
}

#[cfg(feature = "local")]
impl WatchHarness {
  pub(crate) async fn start(fs: &Fs, root: &Url, opts: WatchOptions) -> Self {
    let guard = Arc::clone(watch_hub_lock()).read_owned().await;
    Self::start_with_guard(fs, root, opts, Some(guard)).await
  }

  pub(crate) async fn start_exclusive(fs: &Fs, root: &Url, opts: WatchOptions) -> Self {
    Self::start_with_guard(fs, root, opts, None).await
  }

  async fn start_with_guard(fs: &Fs, root: &Url, opts: WatchOptions, _hub_guard: Option<OwnedRwLockReadGuard<()>>) -> Self {
    let watcher = fs.watch_async_with(root, opts).await.unwrap();
    let (rx, _unsub) = watch_rx(&watcher);
    wait_ready(&watcher).await;
    Self { watcher, rx, _unsub, _hub_guard }
  }

  pub(crate) async fn expect(&mut self, kind: WatchEventKind, suffix: &str) -> WatchEvent {
    next_matching_event(&mut self.rx, Duration::from_secs(5), |_| {}, |e| e.kind == kind && e.url.as_str().ends_with(suffix)).await.unwrap_or_else(|| panic!("expected {kind:?} ending with {suffix}"))
  }

  pub(crate) async fn expect_dir_rename(&mut self, from_suffix: &str, to_suffix: &str) {
    let (mut saw_rm, mut saw_mk, mut saw_paired) = (false, false, false);
    let _ = next_matching_event(
      &mut self.rx,
      Duration::from_secs(3),
      |_| {},
      |e| {
        if e.kind == WatchEventKind::RenameDir && e.url.as_str().ends_with(to_suffix) && e.from_url.as_ref().is_some_and(|u| u.as_str().ends_with(from_suffix)) {
          saw_paired = true;
          return true;
        }
        if e.kind == WatchEventKind::RemoveDir && e.url.as_str().ends_with(from_suffix) {
          saw_rm = true;
        }
        if e.kind == WatchEventKind::CreateDir && e.url.as_str().ends_with(to_suffix) {
          saw_mk = true;
        }
        saw_rm && saw_mk
      },
    )
    .await;
    assert!(saw_paired || (saw_rm && saw_mk), "expected RenameDir({from_suffix} -> {to_suffix})={saw_paired} or RemoveDir({from_suffix})={saw_rm} & CreateDir({to_suffix})={saw_mk}");
  }

  pub(crate) fn dispose(self) {
    drop(self._unsub);
    self.watcher.dispose();
    drop(self._hub_guard);
  }
}

#[cfg(feature = "local")]
pub(crate) struct TestDir(TempDir);

#[cfg(feature = "local")]
pub(crate) fn temp_url(dir: &TempDir, rel: &str) -> Url {
  let is_dir = rel.is_empty() || rel.ends_with('/');
  let trimmed = rel.trim_matches('/');
  let p = if trimmed.is_empty() { dir.path().to_path_buf() } else { dir.join(trimmed) };
  if is_dir { dir_url(&p) } else { file_url(&p) }
}

#[cfg(feature = "local")]
impl TestDir {
  pub(crate) fn new(prefix: &str) -> Self {
    Self(TempDir::new_canonical(&format!("fs-{prefix}")))
  }
  pub(crate) fn path(&self) -> &Path {
    self.0.path()
  }
  pub(crate) fn join(&self, rel: &str) -> PathBuf {
    self.0.join(rel)
  }
  pub(crate) fn url(&self, rel: &str) -> Url {
    temp_url(&self.0, rel)
  }
  pub(crate) fn write(&self, rel: &str, data: impl AsRef<[u8]>) -> PathBuf {
    self.0.write_file(rel, data)
  }
  pub(crate) fn mkdir(&self, rel: &str) -> PathBuf {
    self.0.create_dir(rel)
  }
  #[cfg(unix)]
  pub(crate) fn symlink(&self, target: impl AsRef<Path>, link_rel: &str) -> PathBuf {
    let p = self.0.join(link_rel);
    if let Some(par) = p.parent() {
      std::fs::create_dir_all(par).expect("mkdir parent");
    }
    std::os::unix::fs::symlink(target, &p).expect("symlink");
    p
  }
}

#[cfg(feature = "local")]
pub(crate) fn local_fs() -> Fs {
  let fs = Fs::new();
  std::mem::forget(fs.mount("file:", Arc::new(LocalFs::new())).expect("mount file:"));
  fs
}

#[cfg(feature = "local")]
pub(crate) fn confined_local_fs(root: &Url, perms: FsPermissionSet) -> Fs {
  local_fs().with_intercept(FsIntercept::allow(root.as_str(), perms)).expect("with_intercept")
}

#[cfg(all(feature = "local", unix))]
pub(crate) fn create_fifo(path: &Path) {
  if let Some(par) = path.parent() {
    std::fs::create_dir_all(par).expect("mkdir parent");
  }
  assert!(std::process::Command::new("mkfifo").arg(path).status().expect("run mkfifo").success(), "mkfifo failed for {}", path.display());
}

pub(crate) fn watch_rx(w: &Arc<Watcher>) -> (mpsc::UnboundedReceiver<WatchEvent>, Box<dyn FnOnce() + Send>) {
  let (tx, rx) = mpsc::unbounded_channel();
  let unsub = w.on_event(move |ev| {
    let _ = tx.send(ev.clone());
  });
  (rx, unsub)
}

pub(crate) async fn recv_timeout<T>(rx: &mut mpsc::UnboundedReceiver<T>) -> T {
  tokio::time::timeout(Duration::from_secs(5), rx.recv()).await.expect("timed out waiting for channel message").expect("channel closed unexpectedly")
}

#[cfg(feature = "local")]
#[path = "../../../../tests/common_async.rs"]
mod common_async;

#[cfg(feature = "local")]
pub(crate) fn watch_off_runtime<R: Send + 'static>(f: impl FnOnce() -> R + Send + 'static) -> R {
  std::thread::spawn(f).join().expect("watch_off_runtime thread panicked")
}

#[cfg(feature = "local")]
pub(crate) async fn wait_ready(w: &Arc<Watcher>) {
  if w.is_ready() {
    return;
  }
  let (signal, rx) = common_async::ready_signal();
  let _unsub = w.on_ready(signal);
  if !w.is_ready() {
    common_async::wait_ready(Duration::from_secs(5), rx, "watcher").await;
  }
}

#[cfg(feature = "local")]
pub(crate) async fn next_matching_event(
  rx: &mut mpsc::UnboundedReceiver<WatchEvent>, timeout: Duration, mut inspect: impl FnMut(&WatchEvent), mut pred: impl FnMut(&WatchEvent) -> bool,
) -> Option<WatchEvent> {
  let deadline = tokio::time::Instant::now() + timeout;
  loop {
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    if rem.is_zero() {
      return None;
    }
    match tokio::time::timeout(rem, rx.recv()).await {
      Ok(Some(ev)) => {
        inspect(&ev);
        if pred(&ev) {
          return Some(ev);
        }
      }
      Ok(None) | Err(_) => return None,
    }
  }
}

#[cfg(any(feature = "memory", feature = "local"))]
pub(crate) async fn assert_file_handle_conformance(fs: &Fs, dir_url: &Url) {
  let file_url = dir_url.join("handle_test.bin").expect("file url");
  let h = fs.open(&file_url, OpenOptions::new().read(true).write(true).create(true)).await.unwrap();
  assert!(h.url() == &file_url && !h.is_closed());
  assert_eq!(h.write_at(0, b"hello").await.unwrap(), 5);
  assert_eq!(h.read_at(0, 5).await.unwrap(), b"hello");
  assert_eq!(h.read_at(2, 10).await.unwrap(), b"llo");
  assert!(h.read_at(50, 10).await.unwrap().is_empty());

  assert_eq!(h.write_at(10, b"world").await.unwrap(), 5);
  assert_eq!(h.read_at(0, 20).await.unwrap(), b"hello\0\0\0\0\0world");
  let st1 = h.stat().await.unwrap();
  assert_eq!(st1.size, 15);
  let ver1 = st1.version.clone().expect("version");
  h.sync_data().await.unwrap();
  h.sync_all().await.unwrap();

  h.truncate(5).await.unwrap();
  assert_eq!(h.stat().await.unwrap().size, 5);
  assert_eq!(h.read_at(0, 10).await.unwrap(), b"hello");
  h.truncate(8).await.unwrap();
  assert_eq!(h.read_at(0, 10).await.unwrap(), b"hello\0\0\0");
  let st2 = h.stat().await.unwrap();
  assert!(st2.size == 8 && st2.version.as_deref() != Some(ver1.as_str()));

  let (h1, h2) = (h.clone(), h.clone());
  let (w1, w2) = tokio::join!(h1.write_at(0, b"AAAA"), h2.write_at(4, b"BBBB"));
  assert_eq!((w1.unwrap(), w2.unwrap()), (4, 4));
  let (r1, r2) = tokio::join!(h1.read_at(0, 4), h2.read_at(4, 4));
  assert_eq!((r1.unwrap(), r2.unwrap()), (b"AAAA".to_vec(), b"BBBB".to_vec()));

  h.set_permissions(0o600).await.unwrap();
  let target_times = FileTimes { accessed_ms: Some(1_700_000_000_000), modified_ms: Some(1_700_000_123_000) };
  h.set_times(target_times).await.unwrap();
  let st_meta = h.stat().await.unwrap();
  assert_eq!(st_meta.mtime_ms, 1_700_000_123_000);
  #[cfg(unix)]
  assert_eq!(st_meta.mode.map(|m| m & 0o777), Some(0o600));
  let fh_meta: &dyn cordis_fs::FileHandle = &h;
  fh_meta.set_permissions(0o644).await.unwrap();
  fh_meta.set_times(FileTimes { accessed_ms: None, modified_ms: Some(1_700_000_456_000) }).await.unwrap();
  assert_eq!(h.stat().await.unwrap().mtime_ms, 1_700_000_456_000);

  h.close().await.unwrap();
  assert!(h.is_closed() && h1.is_closed());
  h.close().await.unwrap();
  assert_err!(h.read_at(0, 4).await, InvalidPath);
  assert_err!(h.write_at(0, b"x").await, InvalidPath);
  assert_err!(h.truncate(0).await, InvalidPath);
  assert_err!(h.stat().await, InvalidPath);
  assert_err!(h.sync_data().await, InvalidPath);
  assert_err!(h.sync_all().await, InvalidPath);
  assert_err!(h.set_permissions(0o600).await, InvalidPath);
  assert_err!(h.set_times(FileTimes::default()).await, InvalidPath);
  assert_err!(h.lock().await, InvalidPath);
  assert_err!(h.lock_shared().await, InvalidPath);
  assert_err!(h.try_lock().await, InvalidPath);
  assert_err!(h.try_lock_shared().await, InvalidPath);
  assert_err!(h.unlock().await, InvalidPath);

  let fref = fs.file(&file_url).unwrap();
  assert_err!(fref.slice(Some(0), Some(4)).open(OpenOptions::new().read(true)).await, InvalidPath);
  let ro = fref.open(OpenOptions::new().read(true)).await.unwrap();
  assert_eq!(ro.read_at(0, 8).await.unwrap(), b"AAAABBBB");
  assert_err!(ro.write_at(0, b"z").await, PermissionDenied);
  assert_err!(ro.truncate(0).await, PermissionDenied);
  assert_err!(ro.set_permissions(0o600).await, PermissionDenied);
  assert_err!(ro.set_times(FileTimes::default()).await, PermissionDenied);
  ro.close().await.unwrap();

  let wo = fs.open(&file_url, OpenOptions::new().write(true)).await.unwrap();
  assert_err!(wo.read_at(0, 4).await, PermissionDenied);
  assert_eq!(wo.write_at(0, b"CCCC").await.unwrap(), 4);
  wo.close().await.unwrap();

  let excl_url = dir_url.join("excl_handle.bin").expect("excl url");
  let eh = fs.open(&excl_url, OpenOptions::new().read(true).write(true).create_new(true)).await.unwrap();
  eh.write_at(0, b"init").await.unwrap();
  eh.close().await.unwrap();
  assert_err!(fs.open(&excl_url, OpenOptions::new().write(true).create_new(true)).await, AlreadyExists);

  let cur_ver = fs.stat(&excl_url).await.unwrap().version.expect("ver");
  assert_err!(fs.open(&excl_url, OpenOptions::new().write(true).truncate(true).if_match("stale")).await, VersionMismatch);
  assert_eq!(fs.read_bytes(&excl_url).await.unwrap(), b"init");
  let mh = fs.open(&excl_url, OpenOptions::new().read(true).write(true).create(true).truncate(true).if_match(cur_ver)).await.unwrap();
  assert!(mh.read_at(0, 10).await.unwrap().is_empty());
  mh.close().await.unwrap();

  let missing_im = dir_url.join("missing_if_match.bin").expect("missing_im url");
  for opts in [OpenOptions::new().write(true).create(true).if_match("v1"), OpenOptions::new().append(true).create(true).if_match("v1")] {
    assert_err!(fs.open(&missing_im, opts).await, VersionMismatch);
    assert_err!(fs.stat(&missing_im).await, NotFound);
  }
  assert_err!(fs.open(dir_url.join("no_such_parent/missing_if_match.bin").unwrap(), OpenOptions::new().write(true).create(true).if_match("v1")).await, VersionMismatch);
  let created_after = fs.open(&missing_im, OpenOptions::new().write(true).create_new(true)).await.unwrap();
  assert_eq!(created_after.write_at(0, b"created").await.unwrap(), 7);
  created_after.close().await.unwrap();

  let ro_fs = fs.with_intercept(FsIntercept::allow(dir_url.as_str(), FsPermissionSet::READ)).unwrap();
  let ro_pol_h = ro_fs.open(&file_url, OpenOptions::new().read(true)).await.unwrap();
  assert_eq!(ro_pol_h.read_at(0, 4).await.unwrap(), b"CCCC");
  assert_err!(ro_pol_h.write_at(0, b"x").await, PermissionDenied);
  assert_err!(ro_pol_h.truncate(1).await, PermissionDenied);
  assert_err!(ro_pol_h.set_permissions(0o600).await, PermissionDenied);
  assert_err!(ro_pol_h.set_times(FileTimes::default()).await, PermissionDenied);
  ro_pol_h.close().await.unwrap();
  for denied in [
    OpenOptions::new().write(true),
    OpenOptions::new().append(true),
    OpenOptions::new().write(true).create(true),
    OpenOptions::new().write(true).truncate(true),
    OpenOptions::new().read(true).write(true),
  ] {
    assert_err!(ro_fs.open(&file_url, denied).await, InterceptDenied);
  }

  let wo_fs = fs.with_intercept(FsIntercept::allow(dir_url.as_str(), FsPermissionSet::WRITE)).unwrap();
  for denied in [OpenOptions::new().read(true), OpenOptions::new().read(true).write(true)] {
    assert_err!(wo_fs.open(&file_url, denied).await, InterceptDenied);
  }
  wo_fs.open(&file_url, OpenOptions::new().write(true)).await.unwrap().close().await.unwrap();

  let sh = fs.open(dir_url.join("small_oversized.bin").unwrap(), OpenOptions::new().read(true).write(true).create(true)).await.unwrap();
  assert_eq!(sh.write_at(0, b"x").await.unwrap(), 1);
  assert_eq!(sh.read_at(0, usize::MAX).await.unwrap(), b"x");
  assert_eq!(sh.read_at(0, 1 << 30).await.unwrap(), b"x");
  assert!(sh.read_at(1, usize::MAX).await.unwrap().is_empty() && sh.read_at(0, 0).await.unwrap().is_empty());
  sh.close().await.unwrap();

  let app_url = dir_url.join("append_handle.bin").expect("append url");
  fs.write_file(&app_url, "base").await.unwrap();
  let ah = fs.open(&app_url, OpenOptions::new().append(true)).await.unwrap();
  assert_err!(ah.read_at(0, 4).await, PermissionDenied);
  assert_eq!(ah.write_at(0, b"-one").await.unwrap(), 4);
  assert_eq!(ah.write_at(999, b"-two").await.unwrap(), 4);
  ah.close().await.unwrap();
  assert_eq!(fs.read_bytes(&app_url).await.unwrap(), b"base-one-two");

  let rah = fs.open(&app_url, OpenOptions::new().read(true).append(true)).await.unwrap();
  assert_eq!(rah.read_at(0, 4).await.unwrap(), b"base");
  assert_eq!(rah.write_at(0, b"-three").await.unwrap(), 6);
  assert_eq!(rah.read_at(0, 32).await.unwrap(), b"base-one-two-three");
  rah.close().await.unwrap();

  assert_file_handle_locking_conformance(fs, dir_url).await;
}

#[cfg(any(feature = "memory", feature = "local"))]
async fn assert_file_handle_locking_conformance(fs: &Fs, dir_url: &Url) {
  let lock_url = dir_url.join("lock_test.bin").expect("lock url");
  let opts = OpenOptions::new().read(true).write(true).create(true);
  let a = fs.open(&lock_url, opts.clone()).await.unwrap();
  let b = fs.open(&lock_url, opts.clone()).await.unwrap();
  let c = fs.open(&lock_url, opts.clone()).await.unwrap();

  // Shared coexistence & exclusive contention while shared locks are held.
  a.try_lock_shared().await.unwrap();
  b.try_lock_shared().await.unwrap();
  a.lock_shared().await.unwrap();
  assert_err!(b.try_lock().await, Busy);
  assert_err!(c.try_lock().await, Busy);
  a.unlock().await.unwrap();
  b.unlock().await.unwrap();
  b.unlock().await.unwrap();

  // Exclusive mutual exclusion & Busy on contention.
  a.try_lock().await.unwrap();
  assert_err!(b.try_lock().await, Busy);
  assert_err!(b.try_lock_shared().await, Busy);
  a.unlock().await.unwrap();

  // Trait-object forwarding via FileHandle on OpenedFile.
  let fh: &dyn cordis_fs::FileHandle = &a;
  fh.try_lock().await.unwrap();
  assert_err!(b.try_lock().await, Busy);
  fh.unlock().await.unwrap();

  async fn assert_handoff(waiter_handle: cordis_fs::OpenedFile, shared: bool, label: &str, release: impl FnOnce() -> cordis_fs::BoxFuture<'static, ()>) {
    let (started_tx, started_rx) = tokio::sync::oneshot::channel();
    let (acquired_tx, mut acquired_rx) = tokio::sync::oneshot::channel();
    let task = tokio::spawn(async move {
      let _ = started_tx.send(());
      if shared {
        waiter_handle.lock_shared().await.unwrap()
      } else {
        waiter_handle.lock().await.unwrap()
      }
      let _ = acquired_tx.send(());
    });
    started_rx.await.unwrap();
    tokio::task::yield_now().await;
    assert_eq!(acquired_rx.try_recv(), Err(tokio::sync::oneshot::error::TryRecvError::Empty));
    release().await;
    tokio::time::timeout(Duration::from_secs(5), acquired_rx).await.unwrap_or_else(|_| panic!("{label} timed out")).unwrap();
    task.await.unwrap();
  }

  // Unlock handoff to a blocked exclusive waiter.
  a.lock().await.unwrap();
  let a_rel = a.clone();
  assert_handoff(b.clone(), false, "exclusive lock handoff", move || Box::pin(async move { a_rel.unlock().await.unwrap() })).await;
  assert_err!(a.try_lock().await, Busy);
  b.unlock().await.unwrap();

  // Unlock handoff to a blocked shared waiter + subsequent shared coexistence.
  a.lock().await.unwrap();
  let a_rel = a.clone();
  assert_handoff(b.clone(), true, "shared lock handoff", move || Box::pin(async move { a_rel.unlock().await.unwrap() })).await;
  a.try_lock_shared().await.unwrap();
  a.unlock().await.unwrap();
  b.unlock().await.unwrap();

  // Automatic release on close().
  a.lock().await.unwrap();
  assert_err!(b.try_lock().await, Busy);
  a.close().await.unwrap();
  b.try_lock().await.unwrap();
  b.unlock().await.unwrap();

  // Automatic release on Drop waking a blocked waiter.
  let d = fs.open(&lock_url, opts).await.unwrap();
  d.lock().await.unwrap();
  assert_err!(b.try_lock().await, Busy);
  assert_handoff(b.clone(), false, "drop lock release", move || {
    drop(d);
    Box::pin(std::future::ready(()))
  })
  .await;
  b.close().await.unwrap();
  c.try_lock().await.unwrap();
  c.close().await.unwrap();
}

#[cfg(any(feature = "memory", feature = "local"))]
pub(crate) async fn assert_direct_provider_handle_invariants(provider: &dyn FsProvider, dir_url: &Url, ctx: &OpContext) {
  let target = dir_url.join("direct_invariants.bin").expect("target url");
  for invalid in [
    OpenOptions::new(),
    OpenOptions::new().create(true),
    OpenOptions::new().read(true).create(true),
    OpenOptions::new().read(true).create_new(true),
    OpenOptions::new().read(true).truncate(true),
    OpenOptions::new().write(true).create_new(true).if_match("v1"),
  ] {
    assert_eq!(provider.open(target.clone(), invalid.clone(), ctx).await.err().expect("expected InvalidPath").code, FsErrorCode::InvalidPath, "opts={invalid:?}");
  }

  let rw = provider.open(target.clone(), OpenOptions::new().read(true).write(true).create(true), ctx).await.unwrap();
  assert_eq!(rw.write_at(0, b"a".to_vec()).await.unwrap(), 1);
  assert_eq!(rw.read_at(0, usize::MAX).await.unwrap(), b"a");
  assert_eq!(rw.read_at(0, 1 << 30).await.unwrap(), b"a");
  assert!(rw.read_at(1, usize::MAX).await.unwrap().is_empty() && rw.read_at(u64::MAX, usize::MAX).await.unwrap().is_empty() && rw.read_at(0, 0).await.unwrap().is_empty());
  assert_eq!(rw.write_at(0, Vec::new()).await.unwrap(), 0);
  rw.close().await.unwrap();

  let ro = provider.open(target.clone(), OpenOptions::new().read(true), ctx).await.unwrap();
  assert!(ro.read_at(0, 1).await.unwrap() == b"a" && ro.read_at(0, 0).await.unwrap().is_empty());
  assert_err!(ro.write_at(0, b"b".to_vec()).await, PermissionDenied);
  assert_err!(ro.write_at(0, Vec::new()).await, PermissionDenied);
  assert_err!(ro.truncate(0).await, PermissionDenied);
  assert_err!(ro.set_permissions(0o600).await, PermissionDenied);
  assert_err!(ro.set_times(FileTimes::default()).await, PermissionDenied);
  ro.close().await.unwrap();
  assert_err!(ro.read_at(0, 0).await, InvalidPath);
  assert_err!(ro.write_at(0, Vec::new()).await, InvalidPath);
  assert_err!(ro.truncate(0).await, InvalidPath);
  assert_err!(ro.set_permissions(0o600).await, InvalidPath);
  assert_err!(ro.set_times(FileTimes::default()).await, InvalidPath);

  let wo = provider.open(target.clone(), OpenOptions::new().write(true), ctx).await.unwrap();
  assert_err!(wo.read_at(0, 1).await, PermissionDenied);
  assert_err!(wo.read_at(0, 0).await, PermissionDenied);
  assert_eq!((wo.write_at(0, b"ab".to_vec()).await.unwrap(), wo.write_at(0, Vec::new()).await.unwrap()), (2, 0));
  wo.truncate(1).await.unwrap();
  wo.set_permissions(0o600).await.unwrap();
  wo.set_times(FileTimes { accessed_ms: None, modified_ms: Some(1_700_000_555_000) }).await.unwrap();
  wo.close().await.unwrap();

  let ap = provider.open(target.clone(), OpenOptions::new().append(true), ctx).await.unwrap();
  assert_err!(ap.read_at(0, 1).await, PermissionDenied);
  assert_err!(ap.read_at(0, 0).await, PermissionDenied);
  assert_eq!((ap.write_at(0, b"cd".to_vec()).await.unwrap(), ap.write_at(100, b"ef".to_vec()).await.unwrap(), ap.write_at(0, Vec::new()).await.unwrap()), (2, 2, 0));
  ap.close().await.unwrap();

  let rap = provider.open(target.clone(), OpenOptions::new().read(true).append(true), ctx).await.unwrap();
  assert_eq!(rap.read_at(0, 16).await.unwrap(), b"acdef");
  assert_eq!(rap.write_at(0, b"gh".to_vec()).await.unwrap(), 2);
  assert_eq!(rap.read_at(0, 16).await.unwrap(), b"acdefgh");
  rap.close().await.unwrap();

  let mut payload = vec![b'a'; MAX_READ_AT_LEN + 17];
  *payload.last_mut().unwrap() = b'z';
  let lh = provider.open(dir_url.join("direct_large_cap.bin").unwrap(), OpenOptions::new().read(true).write(true).create(true), ctx).await.unwrap();
  assert_eq!(lh.write_at(0, payload).await.unwrap(), MAX_READ_AT_LEN + 17);
  let capped = lh.read_at(0, MAX_READ_AT_LEN + 1024).await.unwrap();
  assert!(capped.len() == MAX_READ_AT_LEN && capped.iter().all(|&b| b == b'a'));
  assert_eq!(lh.read_at(0, usize::MAX).await.unwrap().len(), MAX_READ_AT_LEN);
  let tail = lh.read_at(MAX_READ_AT_LEN as u64, 1024).await.unwrap();
  assert!(tail.len() == 17 && tail.last() == Some(&b'z'));
  lh.close().await.unwrap();
}
