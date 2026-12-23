use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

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
}

impl AsRef<Path> for TempDir {
  fn as_ref(&self) -> &Path {
    &self.path
  }
}

impl Drop for TempDir {
  fn drop(&mut self) {
    let _ = std::fs::remove_dir_all(&self.path);
  }
}
