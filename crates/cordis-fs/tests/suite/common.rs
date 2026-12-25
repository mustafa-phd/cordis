#[cfg(feature = "local")]
use crate::common_temp_dir::TempDir;
#[cfg(feature = "local")]
use cordis_fs::{Fs, FsIntercept, FsPermissionSet, LocalFs};
use cordis_fs::{WatchEvent, Watcher};
#[cfg(feature = "local")]
use std::path::{Path, PathBuf};
use std::sync::Arc;
#[cfg(feature = "local")]
use std::time::Duration;
use tokio::sync::mpsc;
#[cfg(feature = "local")]
use tokio::sync::oneshot;
#[cfg(feature = "local")]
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

#[cfg(feature = "local")]
pub async fn wait_ready(w: &Arc<Watcher>) {
  if w.is_ready() {
    return;
  }
  let (tx, rx) = oneshot::channel();
  let tx = std::sync::Mutex::new(Some(tx));
  let _unsub = w.on_ready(move || {
    if let Ok(mut guard) = tx.lock()
      && let Some(sender) = guard.take()
    {
      let _ = sender.send(());
    }
  });
  if !w.is_ready() {
    tokio::time::timeout(Duration::from_secs(5), rx).await.expect("timed out waiting for watcher readiness").expect("watcher ready channel closed before readiness");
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
