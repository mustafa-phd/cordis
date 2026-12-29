#![allow(dead_code)]

#[cfg(not(target_arch = "wasm32"))]
mod imp {
  use std::ops::Deref;
  use std::path::{Path, PathBuf};
  use std::sync::atomic::{AtomicU64, Ordering};
  use std::time::{SystemTime, UNIX_EPOCH};

  static COUNTER: AtomicU64 = AtomicU64::new(0);

  #[cfg(unix)]
  fn restore_writable_permissions_recursively(root: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mut stack = vec![root.to_path_buf()];
    while let Some(path) = stack.pop() {
      let Ok(meta) = std::fs::symlink_metadata(&path) else {
        continue;
      };
      if meta.file_type().is_symlink() {
        continue;
      }
      if meta.is_dir() {
        let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700));
        if let Ok(entries) = std::fs::read_dir(&path) {
          for entry in entries.flatten() {
            stack.push(entry.path());
          }
        }
      }
    }
  }

  /// Shared RAII temporary directory guard for workspace integration tests.
  ///
  /// Creates a unique directory with restrictive `0o700` permissions on Unix,
  /// restores directory write permissions recursively on `Drop` (for read-only
  /// fault tests), and removes the directory tree automatically.
  #[derive(Debug)]
  pub(crate) struct TempDir(PathBuf);

  impl TempDir {
    fn create(prefix: &str, canonicalize: bool) -> Self {
      let ts = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
      let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
      let dir = std::env::temp_dir().join(format!("cordis-{prefix}-{}-{ts}-{seq}", std::process::id()));
      let _ = std::fs::remove_dir_all(&dir);
      let mut builder = std::fs::DirBuilder::new();
      builder.recursive(true);
      #[cfg(unix)]
      {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
      }
      builder.create(&dir).expect("create temp test directory");
      #[cfg(unix)]
      {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).expect("set temp test directory permissions");
      }
      let path = if canonicalize { std::fs::canonicalize(&dir).unwrap_or(dir) } else { dir };
      Self(path)
    }

    pub(crate) fn new(prefix: &str) -> Self {
      Self::create(prefix, false)
    }

    pub(crate) fn new_canonical(prefix: &str) -> Self {
      Self::create(prefix, true)
    }

    pub(crate) fn from_existing(path: PathBuf) -> Self {
      Self(path)
    }

    pub(crate) fn path(&self) -> &Path {
      &self.0
    }

    pub(crate) fn join(&self, rel: impl AsRef<Path>) -> PathBuf {
      self.0.join(rel)
    }

    pub(crate) fn write_file(&self, rel: impl AsRef<Path>, content: impl AsRef<[u8]>) -> PathBuf {
      let p = self.0.join(rel);
      if let Some(parent) = p.parent() {
        std::fs::create_dir_all(parent).expect("create parent directory");
      }
      std::fs::write(&p, content).expect("write temp file");
      p
    }

    pub(crate) fn create_dir(&self, rel: impl AsRef<Path>) -> PathBuf {
      let p = self.0.join(rel);
      std::fs::create_dir_all(&p).expect("create temp subdirectory");
      p
    }

    pub(crate) fn remove_file(&self, rel: impl AsRef<Path>) {
      let _ = std::fs::remove_file(self.0.join(rel));
    }
  }

  impl Deref for TempDir {
    type Target = Path;

    fn deref(&self) -> &Self::Target {
      &self.0
    }
  }

  impl AsRef<Path> for TempDir {
    fn as_ref(&self) -> &Path {
      &self.0
    }
  }

  impl AsRef<std::ffi::OsStr> for TempDir {
    fn as_ref(&self) -> &std::ffi::OsStr {
      self.0.as_os_str()
    }
  }

  impl Drop for TempDir {
    fn drop(&mut self) {
      #[cfg(unix)]
      restore_writable_permissions_recursively(&self.0);
      let _ = std::fs::remove_dir_all(&self.0);
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) use imp::TempDir;
