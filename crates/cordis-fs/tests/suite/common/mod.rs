#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use url::Url;

#[cfg(any(feature = "local", feature = "memory"))]
#[macro_use]
pub mod conformance;

static DIR_COUNTER: AtomicU64 = AtomicU64::new(1);

pub fn unique_temp_path(prefix: &str) -> PathBuf {
  let id = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
  let pid = std::process::id();
  std::env::temp_dir().join(format!("cordis-fs-{prefix}-{pid}-{id}"))
}

pub struct TempDir {
  path: PathBuf,
}

impl TempDir {
  pub fn new(prefix: &str) -> Self {
    let raw = unique_temp_path(prefix);
    let _ = std::fs::remove_dir_all(&raw);
    std::fs::create_dir_all(&raw).expect("create temp test dir");
    let path = std::fs::canonicalize(&raw).unwrap_or(raw);
    Self { path }
  }

  pub fn path(&self) -> &Path {
    &self.path
  }

  pub fn url(&self, rel: &str) -> Url {
    let mut base = Url::from_directory_path(self.path()).expect("dir URL");
    if rel.is_empty() {
      return base;
    }
    base = base.join(rel).expect("join rel URL");
    base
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
