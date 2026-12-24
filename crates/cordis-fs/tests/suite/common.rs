use cordis_fs::{Fs, FsIntercept, FsPermissionSet, LocalFs, WatchEvent, Watcher};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::{mpsc, oneshot};
use url::Url;

static COUNTER: AtomicU64 = AtomicU64::new(0);

pub struct TestDir {
  path: PathBuf,
}

impl TestDir {
  pub fn new(prefix: &str) -> Self {
    let ts = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
    let base = std::env::temp_dir().join(format!("cordis-fs-{prefix}-{}-{ts}-{seq}", std::process::id()));
    std::fs::create_dir_all(&base).expect("create temp test dir");
    let canon = std::fs::canonicalize(&base).unwrap_or(base);
    Self { path: canon }
  }

  pub fn path(&self) -> &Path {
    &self.path
  }

  pub fn join(&self, rel: &str) -> PathBuf {
    self.path.join(rel)
  }

  pub fn url(&self, rel: &str) -> Url {
    let is_dir = rel.is_empty() || rel.ends_with('/');
    let trimmed = rel.trim_matches('/');
    let p = if trimmed.is_empty() { self.path.clone() } else { self.path.join(trimmed) };
    if is_dir { Url::from_directory_path(&p).expect("dir url") } else { Url::from_file_path(&p).expect("file url") }
  }

  pub fn write(&self, rel: &str, data: impl AsRef<[u8]>) -> PathBuf {
    let p = self.path.join(rel);
    if let Some(par) = p.parent() {
      std::fs::create_dir_all(par).expect("mkdir parent");
    }
    std::fs::write(&p, data).expect("write file");
    p
  }

  pub fn mkdir(&self, rel: &str) -> PathBuf {
    let p = self.path.join(rel);
    std::fs::create_dir_all(&p).expect("mkdir");
    p
  }

  #[cfg(unix)]
  pub fn symlink(&self, target: impl AsRef<Path>, link_rel: &str) -> PathBuf {
    let p = self.path.join(link_rel);
    if let Some(par) = p.parent() {
      std::fs::create_dir_all(par).expect("mkdir parent");
    }
    std::os::unix::fs::symlink(target, &p).expect("symlink");
    p
  }
}

impl Drop for TestDir {
  fn drop(&mut self) {
    let _ = std::fs::remove_dir_all(&self.path);
  }
}

pub fn local_fs() -> Fs {
  let fs = Fs::new();
  let guard = fs.mount("file:", Arc::new(LocalFs::new())).expect("mount file:");
  std::mem::forget(guard);
  fs
}

pub fn confined_local_fs(root: &Url, perms: FsPermissionSet) -> Fs {
  let fs = local_fs();
  fs.with_intercept(FsIntercept::allow(root.as_str(), perms)).expect("with_intercept")
}

#[cfg(unix)]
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
    let _ = rx.await;
  }
}

pub async fn next_matching_event(rx: &mut mpsc::UnboundedReceiver<WatchEvent>, timeout: Duration, mut pred: impl FnMut(&WatchEvent) -> bool) -> Option<WatchEvent> {
  let deadline = tokio::time::Instant::now() + timeout;
  loop {
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    if rem.is_zero() {
      return None;
    }
    match tokio::time::timeout(rem, rx.recv()).await {
      Ok(Some(ev)) if pred(&ev) => return Some(ev),
      Ok(Some(_)) => continue,
      Ok(None) | Err(_) => return None,
    }
  }
}
