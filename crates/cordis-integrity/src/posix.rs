//! Shared `cap-std` POSIX root wrapper with striped writer locks, exclusive OS file locks,
//! and error mapping backed by [`crate::fs_confinement`].

use crate::error::IntegrityError;
use crate::fs_confinement::{
  self, BoundedReadError, CapDir, SafeOpenOptions, TempFileGuard, create_temp_file, open_ambient_nofollow, open_leaf_nofollow_in_dir, read_bounded_file_into, step_or_create_dir_status,
};
use std::ffi::OsStr;
use std::fs;
use std::io::{ErrorKind, Write as _};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

const WRITE_LOCK_STRIPES: usize = 64;
static POSIX_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);

fn io_err(path: &Path, err: &std::io::Error) -> IntegrityError {
  IntegrityError::Io { path: path.display().to_string(), message: err.to_string() }
}

/// Confined POSIX root directory handle with striped writer locks and atomic `O_NOFOLLOW` I/O.
#[derive(Debug)]
pub(in crate::transparency) struct PosixRoot {
  root: PathBuf,
  dir: CapDir,
  stripes: Box<[Mutex<()>; WRITE_LOCK_STRIPES]>,
  kind: &'static str,
}

impl PosixRoot {
  pub(in crate::transparency) fn open(root: PathBuf, kind: &'static str) -> Result<Self, IntegrityError> {
    let dir = open_ambient_nofollow(&root, true, Some(None)).map_err(|e| io_err(&root, &e))?;
    Ok(Self { dir, root, stripes: Box::new(std::array::from_fn(|_| Mutex::new(()))), kind })
  }

  pub(in crate::transparency) fn path(&self) -> &Path {
    &self.root
  }

  pub(in crate::transparency) fn rel_err(&self, rel: &Path, err: &std::io::Error) -> IntegrityError {
    io_err(&self.root.join(rel), err)
  }

  pub(in crate::transparency) fn lock_stripe(&self, hash: u64) -> MutexGuard<'_, ()> {
    self.stripes[(hash as usize) & (WRITE_LOCK_STRIPES - 1)].lock().unwrap_or_else(PoisonError::into_inner)
  }

  fn split_parent_leaf<'a>(&self, rel: &'a Path) -> Result<(&'a Path, &'a OsStr), IntegrityError> {
    let leaf = rel
      .file_name()
      .filter(|_| rel.components().all(|c| matches!(c, Component::Normal(_))))
      .ok_or_else(|| IntegrityError::Serialization(format!("invalid relative {} path: {}", self.kind, rel.display())))?;
    Ok((rel.parent().unwrap_or_else(|| Path::new("")), leaf))
  }

  pub(in crate::transparency) fn with_dir<R>(&self, rel_dir: &Path, create: bool, f: impl FnOnce(&CapDir) -> Result<R, IntegrityError>) -> Result<Option<R>, IntegrityError> {
    let false = rel_dir.as_os_str().is_empty() else { return f(&self.dir).map(Some) };
    let (mut cur_path, mut owned) = (PathBuf::new(), None::<CapDir>);
    for comp in rel_dir.components() {
      let Component::Normal(seg) = comp else { return Err(IntegrityError::Serialization(format!("invalid {} directory path: {}", self.kind, rel_dir.display()))) };
      let parent = owned.as_ref().unwrap_or(&self.dir);
      match step_or_create_dir_status(parent, seg, create.then_some(None)) {
        Ok((next, created)) => {
          if created {
            fs_confinement::sync_dir(parent).map_err(|e| self.rel_err(&cur_path, &e))?;
          }
          cur_path.push(seg);
          owned = Some(next);
        }
        Err(e) if !create && e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => {
          cur_path.push(seg);
          return Err(self.rel_err(&cur_path, &e));
        }
      }
    }
    f(owned.as_ref().unwrap_or(&self.dir)).map(Some)
  }

  fn with_ensured_dir<R>(&self, rel_dir: &Path, f: impl FnOnce(&CapDir) -> Result<R, IntegrityError>) -> Result<R, IntegrityError> {
    self.with_dir(rel_dir, true, f)?.ok_or_else(|| self.rel_err(rel_dir, &std::io::Error::new(ErrorKind::NotFound, "directory not found")))
  }

  pub(in crate::transparency) fn read_leaf(&self, parent_dir: &CapDir, full_rel: &Path, leaf: &OsStr, max_bytes: usize, limit_kind: &'static str) -> Result<Option<Vec<u8>>, IntegrityError> {
    let file = match open_leaf_nofollow_in_dir(parent_dir, leaf, SafeOpenOptions::read_only()) {
      Ok(f) => f,
      Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
      Err(e) => return Err(self.rel_err(full_rel, &e)),
    };
    let mut bytes = Vec::new();
    read_bounded_file_into(file, max_bytes, &mut bytes).map_err(|e| match e {
      BoundedReadError::Io(io) => self.rel_err(full_rel, &io),
      BoundedReadError::TooLarge(_) => IntegrityError::LimitExceeded { kind: limit_kind, limit: max_bytes, actual: max_bytes.saturating_add(1) },
    })?;
    Ok(Some(bytes))
  }

  pub(in crate::transparency) fn read_file(&self, rel: &Path, max_bytes: usize, limit_kind: &'static str) -> Result<Option<Vec<u8>>, IntegrityError> {
    let (parent, leaf) = self.split_parent_leaf(rel)?;
    Ok(self.with_dir(parent, false, |d| self.read_leaf(d, rel, leaf, max_bytes, limit_kind))?.flatten())
  }

  pub(in crate::transparency) fn stage_temp(&self, target_rel: &Path, bytes: &[u8]) -> Result<TempFileGuard, IntegrityError> {
    const MAX_TEMP_RETRIES: usize = 64;
    let (parent, _) = self.split_parent_leaf(target_rel)?;
    let pid = std::process::id();
    for attempt in 0..MAX_TEMP_RETRIES {
      let parent_dir = self.with_ensured_dir(parent, |d| d.try_clone().map_err(|e| self.rel_err(parent, &e)))?;
      let mut last_name = String::new();
      let res = create_temp_file(parent_dir, MAX_TEMP_RETRIES, None, true, || {
        last_name = format!(".tmp.{pid}.{}", POSIX_TEMP_SEQ.fetch_add(1, Ordering::Relaxed));
        last_name.clone()
      });
      match res {
        Ok((mut file, guard)) => {
          let tmp_rel = parent.join(guard.temp_name());
          file.write_all(bytes).and_then(|()| file.sync_all()).map_err(|err| self.rel_err(&tmp_rel, &err))?;
          return Ok(guard);
        }
        Err(err) if err.kind() == ErrorKind::NotFound && !parent.as_os_str().is_empty() && attempt + 1 < MAX_TEMP_RETRIES => continue,
        Err(err) => {
          let err_rel = if last_name.is_empty() { target_rel.to_path_buf() } else { parent.join(&last_name) };
          return Err(self.rel_err(&err_rel, &err));
        }
      }
    }
    Err(IntegrityError::Io { path: self.root.join(target_rel).display().to_string(), message: format!("failed to allocate unique temporary {} file", self.kind) })
  }

  pub(in crate::transparency) fn publish_temp<'a>(&self, staged: &TempFileGuard, target_rel: &'a Path) -> Result<&'a Path, IntegrityError> {
    let (parent, target_leaf) = self.split_parent_leaf(target_rel)?;
    self.with_ensured_dir(parent, |target_parent| {
      (!target_parent.symlink_metadata(Path::new(target_leaf)).is_ok_and(|m| m.file_type().is_symlink()))
        .then_some(())
        .ok_or_else(|| IntegrityError::Io { path: self.root.join(target_rel).display().to_string(), message: format!("refusing to traverse symlink inside {} store", self.kind) })?;
      staged.commit_to(target_parent, target_leaf).map_err(|e| self.rel_err(target_rel, &e))
    })?;
    Ok(parent)
  }

  pub(in crate::transparency) fn remove_file(&self, rel: &Path) -> Result<(), IntegrityError> {
    let (parent, leaf) = self.split_parent_leaf(rel)?;
    self.with_dir(parent, false, |d| d.remove_file(Path::new(leaf)).or_else(|e| if e.kind() == ErrorKind::NotFound { Ok(()) } else { Err(self.rel_err(rel, &e)) })).map(|_| ())
  }

  pub(in crate::transparency) fn remove_empty_dir(&self, rel: &Path) {
    let _ = self.split_parent_leaf(rel).and_then(|(gp, leaf)| self.with_dir(gp, false, |c| c.remove_dir(Path::new(leaf)).map_err(|e| self.rel_err(gp, &e))));
  }

  pub(in crate::transparency) fn sync_dir(&self, rel_dir: &Path) -> Result<(), IntegrityError> {
    #[cfg(unix)]
    return self
      .with_dir(rel_dir, false, |d| fs_confinement::sync_dir(d).map_err(|e| self.rel_err(rel_dir, &e)))?
      .ok_or_else(|| self.rel_err(rel_dir, &std::io::Error::new(ErrorKind::NotFound, "directory not found")));
    #[cfg(not(unix))]
    Ok(drop(rel_dir))
  }

  #[cfg(feature = "c2sp")]
  pub(in crate::transparency) fn sweep_temp_files(&self, prefix: &str) -> Result<usize, IntegrityError> {
    fs_confinement::sweep_temp_files(&self.dir, prefix).map_err(|e| self.rel_err(Path::new(""), &e))
  }

  #[cfg(feature = "c2sp")]
  pub(in crate::transparency) fn write_atomic_synced(&self, rel: &Path, bytes: &[u8]) -> Result<(), IntegrityError> {
    let staged = self.stage_temp(rel, bytes)?;
    let parent = self.publish_temp(&staged, rel)?;
    self.sync_dir(parent)
  }

  pub(in crate::transparency) fn lock_exclusive(&self, rel: &Path) -> Result<fs::File, IntegrityError> {
    let (parent, leaf) = self.split_parent_leaf(rel)?;
    let opts = SafeOpenOptions { read: true, write: true, create: true, ..SafeOpenOptions::default() };
    let file = self.with_ensured_dir(parent, |d| open_leaf_nofollow_in_dir(d, leaf, opts).map_err(|e| self.rel_err(rel, &e)))?;
    file.lock().map_err(|e| self.rel_err(rel, &e))?;
    Ok(file)
  }

  pub(in crate::transparency) fn open_read_only(&self, rel: &Path) -> Result<Option<fs::File>, IntegrityError> {
    let (parent, leaf) = self.split_parent_leaf(rel)?;
    Ok(
      self
        .with_dir(parent, false, |d| match open_leaf_nofollow_in_dir(d, leaf, SafeOpenOptions::read_only()) {
          Ok(f) => Ok(Some(f)),
          Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
          Err(e) => Err(self.rel_err(rel, &e)),
        })?
        .flatten(),
    )
  }

  #[cfg(feature = "c2sp")]
  pub(in crate::transparency) fn read_prefix<const N: usize>(&self, rel: &Path) -> Result<Option<([u8; N], usize)>, IntegrityError> {
    use std::io::Read as _;
    let Some(mut file) = self.open_read_only(rel)? else { return Ok(None) };
    let (mut buf, mut len) = ([0u8; N], 0usize);
    while len < N {
      match file.read(&mut buf[len..]) {
        Ok(0) => break,
        Ok(n) => len += n,
        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
        Err(e) => return Err(self.rel_err(rel, &e)),
      }
    }
    Ok(Some((buf, len)))
  }

  pub(in crate::transparency) fn open_wal_file(&self, rel: &Path, create: bool) -> Result<Option<fs::File>, IntegrityError> {
    let (parent, leaf) = self.split_parent_leaf(rel)?;
    let opts = SafeOpenOptions { read: true, write: true, create, ..SafeOpenOptions::default() };
    let open_in = |d: &CapDir| match open_leaf_nofollow_in_dir(d, leaf, opts) {
      Ok(f) => Ok(Some(f)),
      Err(e) if !create && e.kind() == ErrorKind::NotFound => Ok(None),
      Err(e) => Err(self.rel_err(rel, &e)),
    };
    if create { self.with_ensured_dir(parent, open_in) } else { Ok(self.with_dir(parent, false, open_in)?.flatten()) }
  }
}
