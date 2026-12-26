#[cfg(feature = "local")]
use crate::common_temp_dir::TempDir;
#[cfg(feature = "local")]
use cordis_fs::LocalFs;
#[cfg(any(feature = "memory", feature = "local"))]
use cordis_fs::{Fs, FsErrorCode, FsIntercept, FsPermissionSet, FsProvider, MAX_READ_AT_LEN, OpContext, OpenOptions};
use cordis_fs::{WatchEvent, Watcher};
#[cfg(feature = "local")]
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(feature = "local")]
use std::time::Duration;
use tokio::sync::mpsc;
#[cfg(any(feature = "memory", feature = "local"))]
use url::Url;

#[cfg(feature = "local")]
pub struct TestDir(TempDir);

#[cfg(feature = "local")]
impl TestDir {
  pub fn new(prefix: &str) -> Self {
    Self(TempDir::new_canonical(&format!("fs-{prefix}")))
  }

  pub fn path(&self) -> &Path {
    self.0.path()
  }

  pub fn join(&self, rel: &str) -> PathBuf {
    self.0.join(rel)
  }

  pub fn url(&self, rel: &str) -> Url {
    let is_dir = rel.is_empty() || rel.ends_with('/');
    let trimmed = rel.trim_matches('/');
    let p = if trimmed.is_empty() { self.0.path().to_path_buf() } else { self.0.join(trimmed) };
    if is_dir { Url::from_directory_path(&p).expect("dir url") } else { Url::from_file_path(&p).expect("file url") }
  }

  pub fn write(&self, rel: &str, data: impl AsRef<[u8]>) -> PathBuf {
    self.0.write_file(rel, data)
  }

  pub fn mkdir(&self, rel: &str) -> PathBuf {
    self.0.create_dir(rel)
  }

  #[cfg(unix)]
  pub fn symlink(&self, target: impl AsRef<Path>, link_rel: &str) -> PathBuf {
    let p = self.0.join(link_rel);
    if let Some(par) = p.parent() {
      std::fs::create_dir_all(par).expect("mkdir parent");
    }
    std::os::unix::fs::symlink(target, &p).expect("symlink");
    p
  }
}

#[cfg(feature = "local")]
pub fn local_fs() -> Fs {
  let fs = Fs::new();
  let guard = fs.mount("file:", Arc::new(LocalFs::new())).expect("mount file:");
  std::mem::forget(guard);
  fs
}

#[cfg(feature = "local")]
pub fn confined_local_fs(root: &Url, perms: FsPermissionSet) -> Fs {
  let fs = local_fs();
  fs.with_intercept(FsIntercept::allow(root.as_str(), perms)).expect("with_intercept")
}

#[cfg(all(feature = "local", unix))]
pub fn create_fifo(path: &Path) {
  if let Some(par) = path.parent() {
    std::fs::create_dir_all(par).expect("mkdir parent");
  }
  let status = std::process::Command::new("mkfifo").arg(path).status().expect("run mkfifo");
  assert!(status.success(), "mkfifo failed for {}", path.display());
}

pub fn watch_rx(w: &Arc<Watcher>) -> (mpsc::UnboundedReceiver<WatchEvent>, Box<dyn FnOnce() + Send>) {
  let (tx, rx) = mpsc::unbounded_channel();
  let unsub = w.on_event(move |ev| {
    let _ = tx.send(ev.clone());
  });
  (rx, unsub)
}

pub async fn recv_timeout<T>(rx: &mut mpsc::UnboundedReceiver<T>) -> T {
  tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv()).await.expect("timed out waiting for channel message").expect("channel closed unexpectedly")
}

#[cfg(feature = "local")]
#[path = "../../../../tests/common_async.rs"]
mod common_async;

#[cfg(feature = "local")]
pub async fn wait_ready(w: &Arc<Watcher>) {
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
pub async fn next_matching_event(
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
pub async fn assert_file_handle_conformance(fs: &Fs, dir_url: &Url) {
  let file_url = dir_url.join("handle_test.bin").expect("file url");

  // Open with read+write+create, positional write & read, zero-fill beyond EOF.
  let h = fs.open(&file_url, OpenOptions::new().read(true).write(true).create(true)).await.unwrap();
  assert_eq!(h.url(), &file_url);
  assert!(!h.is_closed());
  assert_eq!(h.write_at(0, b"hello").await.unwrap(), 5);
  assert_eq!(h.read_at(0, 5).await.unwrap(), b"hello");
  assert_eq!(h.read_at(2, 10).await.unwrap(), b"llo");
  assert!(h.read_at(50, 10).await.unwrap().is_empty());

  // Write beyond EOF zero-fills gap.
  assert_eq!(h.write_at(10, b"world").await.unwrap(), 5);
  assert_eq!(h.read_at(0, 20).await.unwrap(), b"hello\0\0\0\0\0world");
  let st1 = h.stat().await.unwrap();
  assert_eq!(st1.size, 15);
  let ver1 = st1.version.clone().expect("version");

  // Sync data & sync all.
  h.sync_data().await.unwrap();
  h.sync_all().await.unwrap();

  // Truncate shrink and grow (zero-fill).
  h.truncate(5).await.unwrap();
  assert_eq!(h.stat().await.unwrap().size, 5);
  assert_eq!(h.read_at(0, 10).await.unwrap(), b"hello");
  h.truncate(8).await.unwrap();
  assert_eq!(h.read_at(0, 10).await.unwrap(), b"hello\0\0\0");
  let st2 = h.stat().await.unwrap();
  assert_eq!(st2.size, 8);
  assert_ne!(st2.version.as_deref(), Some(ver1.as_str()));

  // Concurrent lock-free positional read_at / write_at on cloned handle.
  let (h1, h2) = (h.clone(), h.clone());
  let (w1, w2) = tokio::join!(h1.write_at(0, b"AAAA"), h2.write_at(4, b"BBBB"));
  assert_eq!(w1.unwrap(), 4);
  assert_eq!(w2.unwrap(), 4);
  let (r1, r2) = tokio::join!(h1.read_at(0, 4), h2.read_at(4, 4));
  assert_eq!(r1.unwrap(), b"AAAA");
  assert_eq!(r2.unwrap(), b"BBBB");

  // Close rejects all further operations with a consistent FsError; double close is idempotent.
  h.close().await.unwrap();
  assert!(h.is_closed());
  assert!(h1.is_closed());
  h.close().await.unwrap();
  assert_eq!(h.read_at(0, 4).await.unwrap_err().code, FsErrorCode::InvalidPath);
  assert_eq!(h.write_at(0, b"x").await.unwrap_err().code, FsErrorCode::InvalidPath);
  assert_eq!(h.truncate(0).await.unwrap_err().code, FsErrorCode::InvalidPath);
  assert_eq!(h.stat().await.unwrap_err().code, FsErrorCode::InvalidPath);
  assert_eq!(h.sync_data().await.unwrap_err().code, FsErrorCode::InvalidPath);
  assert_eq!(h.sync_all().await.unwrap_err().code, FsErrorCode::InvalidPath);

  // FileRef::open works and rejects slices.
  let fref = fs.file(&file_url).unwrap();
  assert_eq!(fref.slice(Some(0), Some(4)).open(OpenOptions::new().read(true)).await.unwrap_err().code, FsErrorCode::InvalidPath);
  let ro = fref.open(OpenOptions::new().read(true)).await.unwrap();
  assert_eq!(ro.read_at(0, 8).await.unwrap(), b"AAAABBBB");
  assert_eq!(ro.write_at(0, b"z").await.unwrap_err().code, FsErrorCode::PermissionDenied);
  assert_eq!(ro.truncate(0).await.unwrap_err().code, FsErrorCode::PermissionDenied);
  ro.close().await.unwrap();

  // Write-only handle rejects read_at.
  let wo = fs.open(&file_url, OpenOptions::new().write(true)).await.unwrap();
  assert_eq!(wo.read_at(0, 4).await.unwrap_err().code, FsErrorCode::PermissionDenied);
  assert_eq!(wo.write_at(0, b"CCCC").await.unwrap(), 4);
  wo.close().await.unwrap();

  // create_new succeeds once, then fails with AlreadyExists.
  let excl_url = dir_url.join("excl_handle.bin").expect("excl url");
  let eh = fs.open(&excl_url, OpenOptions::new().read(true).write(true).create_new(true)).await.unwrap();
  eh.write_at(0, b"init").await.unwrap();
  eh.close().await.unwrap();
  assert_eq!(fs.open(&excl_url, OpenOptions::new().write(true).create_new(true)).await.unwrap_err().code, FsErrorCode::AlreadyExists);

  // if_match rejects stale version without truncating, accepts matching version.
  let cur_ver = fs.stat(&excl_url).await.unwrap().version.expect("ver");
  assert_eq!(fs.open(&excl_url, OpenOptions::new().write(true).truncate(true).if_match("stale")).await.unwrap_err().code, FsErrorCode::VersionMismatch);
  assert_eq!(fs.read_bytes(&excl_url).await.unwrap(), b"init");
  let mh = fs.open(&excl_url, OpenOptions::new().read(true).write(true).create(true).truncate(true).if_match(cur_ver)).await.unwrap();
  assert!(mh.read_at(0, 10).await.unwrap().is_empty());
  mh.close().await.unwrap();

  // create(true) + if_match on missing file/parent must fail with VersionMismatch without leaking an empty file.
  let missing_im = dir_url.join("missing_if_match.bin").expect("missing_im url");
  assert_eq!(fs.open(&missing_im, OpenOptions::new().write(true).create(true).if_match("v1")).await.unwrap_err().code, FsErrorCode::VersionMismatch);
  assert_eq!(fs.stat(&missing_im).await.unwrap_err().code, FsErrorCode::NotFound);
  assert_eq!(fs.open(&missing_im, OpenOptions::new().append(true).create(true).if_match("v1")).await.unwrap_err().code, FsErrorCode::VersionMismatch);
  assert_eq!(fs.stat(&missing_im).await.unwrap_err().code, FsErrorCode::NotFound);
  let missing_parent_im = dir_url.join("no_such_parent/missing_if_match.bin").expect("missing_parent_im url");
  assert_eq!(fs.open(&missing_parent_im, OpenOptions::new().write(true).create(true).if_match("v1")).await.unwrap_err().code, FsErrorCode::VersionMismatch);
  let created_after = fs.open(&missing_im, OpenOptions::new().write(true).create_new(true)).await.unwrap();
  assert_eq!(created_after.write_at(0, b"created").await.unwrap(), 7);
  created_after.close().await.unwrap();

  // FsPolicy enforcement: READ vs WRITE vs READ|WRITE.
  let ro_fs = fs.with_intercept(FsIntercept::allow(dir_url.as_str(), FsPermissionSet::READ)).unwrap();
  let ro_pol_h = ro_fs.open(&file_url, OpenOptions::new().read(true)).await.unwrap();
  assert_eq!(ro_pol_h.read_at(0, 4).await.unwrap(), b"CCCC");
  assert_eq!(ro_pol_h.write_at(0, b"x").await.unwrap_err().code, FsErrorCode::PermissionDenied);
  assert_eq!(ro_pol_h.truncate(1).await.unwrap_err().code, FsErrorCode::PermissionDenied);
  ro_pol_h.close().await.unwrap();
  for denied_opts in [
    OpenOptions::new().write(true),
    OpenOptions::new().append(true),
    OpenOptions::new().write(true).create(true),
    OpenOptions::new().write(true).truncate(true),
    OpenOptions::new().read(true).write(true),
  ] {
    assert_eq!(ro_fs.open(&file_url, denied_opts).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  }

  let wo_fs = fs.with_intercept(FsIntercept::allow(dir_url.as_str(), FsPermissionSet::WRITE)).unwrap();
  assert_eq!(wo_fs.open(&file_url, OpenOptions::new().read(true)).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  assert_eq!(wo_fs.open(&file_url, OpenOptions::new().read(true).write(true)).await.unwrap_err().code, FsErrorCode::InterceptDenied);
  let wo_pol_h = wo_fs.open(&file_url, OpenOptions::new().write(true)).await.unwrap();
  wo_pol_h.close().await.unwrap();

  // Oversized read_at on a small file returns only existing bytes without OOM/panic.
  let small_url = dir_url.join("small_oversized.bin").expect("small url");
  let sh = fs.open(&small_url, OpenOptions::new().read(true).write(true).create(true)).await.unwrap();
  assert_eq!(sh.write_at(0, b"x").await.unwrap(), 1);
  assert_eq!(sh.read_at(0, usize::MAX).await.unwrap(), b"x");
  assert_eq!(sh.read_at(0, 1 << 30).await.unwrap(), b"x");
  assert!(sh.read_at(1, usize::MAX).await.unwrap().is_empty());
  assert!(sh.read_at(0, 0).await.unwrap().is_empty());
  sh.close().await.unwrap();

  // Unified OpenOptions::append + write_at semantics: always appends at EOF regardless of offset.
  let app_url = dir_url.join("append_handle.bin").expect("append url");
  fs.write_file(&app_url, "base").await.unwrap();
  let ah = fs.open(&app_url, OpenOptions::new().append(true)).await.unwrap();
  assert_eq!(ah.read_at(0, 4).await.unwrap_err().code, FsErrorCode::PermissionDenied);
  assert_eq!(ah.write_at(0, b"-one").await.unwrap(), 4);
  assert_eq!(ah.write_at(999, b"-two").await.unwrap(), 4);
  ah.close().await.unwrap();
  assert_eq!(fs.read_bytes(&app_url).await.unwrap(), b"base-one-two");

  let rah = fs.open(&app_url, OpenOptions::new().read(true).append(true)).await.unwrap();
  assert_eq!(rah.read_at(0, 4).await.unwrap(), b"base");
  assert_eq!(rah.write_at(0, b"-three").await.unwrap(), 6);
  assert_eq!(rah.read_at(0, 32).await.unwrap(), b"base-one-two-three");
  rah.close().await.unwrap();
}

#[cfg(any(feature = "memory", feature = "local"))]
pub async fn assert_direct_provider_handle_invariants(provider: &dyn FsProvider, dir_url: &Url, ctx: &OpContext) {
  let target = dir_url.join("direct_invariants.bin").expect("target url");

  // OpenOptions validation directly on provider::open.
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

  // Create 1-byte file and verify oversized read_at bounds.
  let rw = provider.open(target.clone(), OpenOptions::new().read(true).write(true).create(true), ctx).await.unwrap();
  assert_eq!(rw.write_at(0, b"a".to_vec()).await.unwrap(), 1);
  assert_eq!(rw.read_at(0, usize::MAX).await.unwrap(), b"a");
  assert_eq!(rw.read_at(0, 1 << 30).await.unwrap(), b"a");
  assert!(rw.read_at(1, usize::MAX).await.unwrap().is_empty());
  assert!(rw.read_at(u64::MAX, usize::MAX).await.unwrap().is_empty());
  assert!(rw.read_at(0, 0).await.unwrap().is_empty());
  assert_eq!(rw.write_at(0, Vec::new()).await.unwrap(), 0);
  rw.close().await.unwrap();

  // Direct read-only handle rejects write_at (including 0-length) and truncate with PermissionDenied.
  let ro = provider.open(target.clone(), OpenOptions::new().read(true), ctx).await.unwrap();
  assert_eq!(ro.read_at(0, 1).await.unwrap(), b"a");
  assert!(ro.read_at(0, 0).await.unwrap().is_empty());
  assert_eq!(ro.write_at(0, b"b".to_vec()).await.unwrap_err().code, FsErrorCode::PermissionDenied);
  assert_eq!(ro.write_at(0, Vec::new()).await.unwrap_err().code, FsErrorCode::PermissionDenied);
  assert_eq!(ro.truncate(0).await.unwrap_err().code, FsErrorCode::PermissionDenied);
  ro.close().await.unwrap();
  assert_eq!(ro.read_at(0, 0).await.unwrap_err().code, FsErrorCode::InvalidPath);
  assert_eq!(ro.write_at(0, Vec::new()).await.unwrap_err().code, FsErrorCode::InvalidPath);
  assert_eq!(ro.truncate(0).await.unwrap_err().code, FsErrorCode::InvalidPath);

  // Direct write-only handle rejects read_at (including 0-length) with PermissionDenied.
  let wo = provider.open(target.clone(), OpenOptions::new().write(true), ctx).await.unwrap();
  assert_eq!(wo.read_at(0, 1).await.unwrap_err().code, FsErrorCode::PermissionDenied);
  assert_eq!(wo.read_at(0, 0).await.unwrap_err().code, FsErrorCode::PermissionDenied);
  assert_eq!(wo.write_at(0, b"ab".to_vec()).await.unwrap(), 2);
  assert_eq!(wo.write_at(0, Vec::new()).await.unwrap(), 0);
  wo.truncate(1).await.unwrap();
  wo.close().await.unwrap();

  // Direct append-only handle rejects read_at and appends at EOF regardless of offset.
  let ap = provider.open(target.clone(), OpenOptions::new().append(true), ctx).await.unwrap();
  assert_eq!(ap.read_at(0, 1).await.unwrap_err().code, FsErrorCode::PermissionDenied);
  assert_eq!(ap.read_at(0, 0).await.unwrap_err().code, FsErrorCode::PermissionDenied);
  assert_eq!(ap.write_at(0, b"cd".to_vec()).await.unwrap(), 2);
  assert_eq!(ap.write_at(100, b"ef".to_vec()).await.unwrap(), 2);
  assert_eq!(ap.write_at(0, Vec::new()).await.unwrap(), 0);
  ap.close().await.unwrap();

  // Direct read+append handle reads at offset and appends at EOF.
  let rap = provider.open(target.clone(), OpenOptions::new().read(true).append(true), ctx).await.unwrap();
  assert_eq!(rap.read_at(0, 16).await.unwrap(), b"acdef");
  assert_eq!(rap.write_at(0, b"gh".to_vec()).await.unwrap(), 2);
  assert_eq!(rap.read_at(0, 16).await.unwrap(), b"acdefgh");
  rap.close().await.unwrap();

  // Hard read cap (MAX_READ_AT_LEN) enforced consistently on files larger than the cap.
  let large_url = dir_url.join("direct_large_cap.bin").expect("large url");
  let mut payload = vec![b'a'; MAX_READ_AT_LEN + 17];
  *payload.last_mut().unwrap() = b'z';
  let lh = provider.open(large_url, OpenOptions::new().read(true).write(true).create(true), ctx).await.unwrap();
  assert_eq!(lh.write_at(0, payload).await.unwrap(), MAX_READ_AT_LEN + 17);
  let capped = lh.read_at(0, MAX_READ_AT_LEN + 1024).await.unwrap();
  assert_eq!(capped.len(), MAX_READ_AT_LEN);
  assert!(capped.iter().all(|&b| b == b'a'));
  let capped_max = lh.read_at(0, usize::MAX).await.unwrap();
  assert_eq!(capped_max.len(), MAX_READ_AT_LEN);
  let tail = lh.read_at(MAX_READ_AT_LEN as u64, 1024).await.unwrap();
  assert_eq!(tail.len(), 17);
  assert_eq!(tail.last(), Some(&b'z'));
  lh.close().await.unwrap();
}
