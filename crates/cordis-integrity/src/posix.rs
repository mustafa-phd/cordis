//! Shared `cap-std` POSIX confinement, atomic `O_NOFOLLOW` directory hops, bounded reads,
//! RAII temp-file staging, directory syncing, and exclusive OS file-locking helpers for
//! `PosixTileStore` and `PosixWitnessStore`.

use crate::error::IntegrityError;
use cap_std::ambient_authority;
#[cfg(any(unix, windows))]
use cap_std::fs::OpenOptionsExt as _;
use cap_std::fs::{Dir as CapDir, OpenOptions as CapOpenOptions};
#[cfg(unix)]
use rustix::fs::OFlags;
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{ErrorKind, Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

const WRITE_LOCK_STRIPES: usize = 64;
#[cfg(windows)]
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
static POSIX_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
fn io_err(path: &Path, err: std::io::Error) -> IntegrityError {
  IntegrityError::Io { path: path.display().to_string(), message: err.to_string() }
}
pub(crate) struct StagedTemp {
  parent_dir: CapDir,
  leaf: OsString,
  armed: bool,
}
impl StagedTemp {
  pub(crate) fn publish_to(mut self, root: &PosixRoot, target_parent: &CapDir, target_rel: &Path, target_leaf: &OsStr) -> Result<(), IntegrityError> {
    (!target_parent.symlink_metadata(Path::new(target_leaf)).is_ok_and(|m| m.file_type().is_symlink()))
      .then_some(())
      .ok_or_else(|| IntegrityError::Io { path: root.root.join(target_rel).display().to_string(), message: format!("refusing to traverse symlink inside {} store", root.kind) })?;
    self.parent_dir.rename(Path::new(&self.leaf), target_parent, Path::new(target_leaf)).map_err(|e| root.rel_err(target_rel, e))?;
    self.armed = false;
    Ok(())
  }
}
impl Drop for StagedTemp {
  fn drop(&mut self) {
    self.armed.then(|| _ = self.parent_dir.remove_file(Path::new(&self.leaf)));
  }
}
fn nofollow_opts(read: bool, write: bool, create: bool, create_new: bool) -> CapOpenOptions {
  let mut opts = CapOpenOptions::new();
  opts.read(read).write(write).create(create).create_new(create_new);
  #[cfg(unix)]
  opts.custom_flags(OFlags::NOFOLLOW.bits() as i32);
  #[cfg(windows)]
  opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
  opts
}
pub(crate) fn open_child_dir_nofollow(parent: &CapDir, seg: &OsStr) -> std::io::Result<CapDir> {
  #[cfg(unix)]
  {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let flags = OFlags::NOFOLLOW | OFlags::DIRECTORY | OFlags::PATH;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let flags = OFlags::NOFOLLOW | OFlags::DIRECTORY;
    let mut opts = CapOpenOptions::new();
    opts.read(true).custom_flags(flags.bits() as i32);
    Ok(CapDir::from_std_file(parent.open_with(Path::new(seg), &opts)?.into_std()))
  }
  #[cfg(windows)]
  {
    let mut opts = CapOpenOptions::new();
    opts.read(true).custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
    let f = parent.open_with(Path::new(seg), &opts)?;
    let m = f.metadata()?;
    if m.file_type().is_symlink() {
      return Err(std::io::Error::new(ErrorKind::InvalidInput, "refusing to traverse symlink"));
    }
    if !m.is_dir() {
      return Err(std::io::Error::new(ErrorKind::NotADirectory, format!("not a directory: {}", Path::new(seg).display())));
    }
    Ok(CapDir::from_std_file(f.into_std()))
  }
  #[cfg(not(any(unix, windows)))]
  {
    let _ = (parent, seg);
    Err(std::io::Error::new(ErrorKind::Unsupported, "atomic symlink-safe directory open unsupported"))
  }
}
fn ensure_child_dir_nofollow(parent: &CapDir, seg: &OsStr) -> std::io::Result<CapDir> {
  match open_child_dir_nofollow(parent, seg) {
    Err(e) if e.kind() == ErrorKind::NotFound => {
      parent.create_dir(Path::new(seg)).or_else(|e| if e.kind() == ErrorKind::AlreadyExists { Ok(()) } else { Err(e) })?;
      open_child_dir_nofollow(parent, seg)
    }
    other => other,
  }
}
fn open_root_dir(root: &Path) -> Result<CapDir, IntegrityError> {
  (!root.as_os_str().is_empty() && !root.components().any(|c| matches!(c, Component::ParentDir)))
    .then_some(())
    .ok_or_else(|| io_err(root, std::io::Error::new(ErrorKind::InvalidInput, "invalid store root path")))?;
  let try_strip = |base: &Path| root.strip_prefix(base).ok().and_then(|rest| fs::canonicalize(base).ok().map(|c| (c, rest)));
  let temp_dir = std::env::temp_dir();
  let temp_stripped = try_strip(&temp_dir).or_else(|| try_strip(Path::new("/tmp")));
  let open_ambient = |p: &Path| CapDir::open_ambient_dir(p, ambient_authority()).map_err(|e| io_err(p, e));
  let (mut dir, mut walked, rest): (CapDir, PathBuf, &Path) = if let Some((canon_base, suffix)) = temp_stripped {
    (open_ambient(&canon_base)?, canon_base, suffix)
  } else {
    let (mut base_path, mut comps) = (PathBuf::new(), root.components());
    while let Some(comp @ (Component::Prefix(_) | Component::RootDir)) = comps.clone().next() {
      base_path.push(comp.as_os_str());
      comps.next();
    }
    (open_ambient(if base_path.as_os_str().is_empty() { Path::new(".") } else { base_path.as_path() })?, base_path, comps.as_path())
  };
  for comp in rest.components() {
    match comp {
      Component::CurDir => {}
      Component::Normal(seg) => {
        walked.push(seg);
        dir = ensure_child_dir_nofollow(&dir, seg).map_err(|e| io_err(&walked, e))?;
      }
      _ => return Err(io_err(root, std::io::Error::new(ErrorKind::InvalidInput, "invalid store root component"))),
    }
  }
  Ok(dir)
}
/// Confined POSIX root directory handle with striped writer locks and atomic `O_NOFOLLOW` I/O.
#[derive(Debug)]
pub(crate) struct PosixRoot {
  root: PathBuf,
  dir: CapDir,
  stripes: Box<[Mutex<()>; WRITE_LOCK_STRIPES]>,
  kind: &'static str,
}
impl PosixRoot {
  pub(crate) fn open(root: PathBuf, kind: &'static str) -> Result<Self, IntegrityError> {
    Ok(Self { dir: open_root_dir(&root)?, root, stripes: Box::new(std::array::from_fn(|_| Mutex::new(()))), kind })
  }
  pub(crate) fn path(&self) -> &Path {
    &self.root
  }
  pub(crate) fn rel_err(&self, rel: &Path, err: std::io::Error) -> IntegrityError {
    io_err(&self.root.join(rel), err)
  }
  pub(crate) fn lock_stripe(&self, hash: u64) -> MutexGuard<'_, ()> {
    self.stripes[(hash as usize) & (WRITE_LOCK_STRIPES - 1)].lock().unwrap_or_else(PoisonError::into_inner)
  }
  pub(crate) fn split_parent_leaf<'a>(&self, rel: &'a Path) -> Result<(&'a Path, &'a OsStr), IntegrityError> {
    let leaf = rel
      .file_name()
      .filter(|_| rel.components().all(|c| matches!(c, Component::Normal(_))))
      .ok_or_else(|| IntegrityError::Serialization(format!("invalid relative {} path: {}", self.kind, rel.display())))?;
    Ok((rel.parent().unwrap_or_else(|| Path::new("")), leaf))
  }
  pub(crate) fn with_dir<R>(&self, rel_dir: &Path, create: bool, f: impl FnOnce(&CapDir) -> Result<R, IntegrityError>) -> Result<Option<R>, IntegrityError> {
    let false = rel_dir.as_os_str().is_empty() else { return f(&self.dir).map(Some) };
    let (mut cur_path, mut owned) = (PathBuf::new(), None::<CapDir>);
    for comp in rel_dir.components() {
      let Component::Normal(seg) = comp else { return Err(IntegrityError::Serialization(format!("invalid {} directory path: {}", self.kind, rel_dir.display()))) };
      cur_path.push(seg);
      let parent = owned.as_ref().unwrap_or(&self.dir);
      match if create { ensure_child_dir_nofollow(parent, seg) } else { open_child_dir_nofollow(parent, seg) } {
        Ok(next) => owned = Some(next),
        Err(e) if !create && e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(self.rel_err(&cur_path, e)),
      }
    }
    f(owned.as_ref().unwrap_or(&self.dir)).map(Some)
  }
  pub(crate) fn with_ensured_dir<R>(&self, rel_dir: &Path, f: impl FnOnce(&CapDir) -> Result<R, IntegrityError>) -> Result<R, IntegrityError> {
    self.with_dir(rel_dir, true, f)?.ok_or_else(|| self.rel_err(rel_dir, std::io::Error::new(ErrorKind::NotFound, "directory not found")))
  }
  pub(crate) fn read_leaf(&self, parent_dir: &CapDir, full_rel: &Path, leaf: &OsStr, max_bytes: usize, limit_kind: &'static str) -> Result<Option<Vec<u8>>, IntegrityError> {
    let file = match parent_dir.open_with(Path::new(leaf), &nofollow_opts(true, false, false, false)) {
      Ok(f) => f,
      Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
      Err(e) => return Err(self.rel_err(full_rel, e)),
    };
    let mut bytes = Vec::new();
    file.take((max_bytes as u64).saturating_add(1)).read_to_end(&mut bytes).map_err(|e| self.rel_err(full_rel, e))?;
    crate::error::check_limit(bytes.len(), max_bytes, limit_kind)?;
    Ok(Some(bytes))
  }
  pub(crate) fn read_file(&self, rel: &Path, max_bytes: usize, limit_kind: &'static str) -> Result<Option<Vec<u8>>, IntegrityError> {
    let (parent, leaf) = self.split_parent_leaf(rel)?;
    Ok(self.with_dir(parent, false, |d| self.read_leaf(d, rel, leaf, max_bytes, limit_kind))?.flatten())
  }
  pub(crate) fn stage_temp(&self, target_rel: &Path, bytes: &[u8]) -> Result<StagedTemp, IntegrityError> {
    const MAX_TEMP_RETRIES: usize = 64;
    let (parent, _) = self.split_parent_leaf(target_rel)?;
    let clone_parent = || self.with_ensured_dir(parent, |d| d.try_clone().map_err(|e| self.rel_err(parent, e)));
    let (mut parent_dir, pid, opts) = (clone_parent()?, std::process::id(), nofollow_opts(false, true, false, true));
    for attempt in 0..MAX_TEMP_RETRIES {
      let tmp_name = format!(".tmp.{pid}.{}", POSIX_TEMP_SEQ.fetch_add(1, Ordering::Relaxed));
      let tmp_rel = if parent.as_os_str().is_empty() { PathBuf::from(&tmp_name) } else { parent.join(&tmp_name) };
      let mut file = match parent_dir.open_with(Path::new(&tmp_name), &opts) {
        Ok(f) => f,
        Err(err) if err.kind() == ErrorKind::AlreadyExists && attempt + 1 < MAX_TEMP_RETRIES => continue,
        Err(err) if err.kind() == ErrorKind::NotFound && !parent.as_os_str().is_empty() && attempt + 1 < MAX_TEMP_RETRIES => {
          parent_dir = clone_parent()?;
          continue;
        }
        Err(err) => return Err(self.rel_err(&tmp_rel, err)),
      };
      let staged = StagedTemp { parent_dir, leaf: OsString::from(tmp_name), armed: true };
      file.write_all(bytes).and_then(|()| file.sync_all()).map_err(|err| self.rel_err(&tmp_rel, err))?;
      return Ok(staged);
    }
    Err(IntegrityError::Io { path: self.root.join(target_rel).display().to_string(), message: format!("failed to allocate unique temporary {} file", self.kind) })
  }
  pub(crate) fn remove_file(&self, rel: &Path) -> Result<(), IntegrityError> {
    let (parent, leaf) = self.split_parent_leaf(rel)?;
    self.with_dir(parent, false, |d| d.remove_file(Path::new(leaf)).or_else(|e| if e.kind() == ErrorKind::NotFound { Ok(()) } else { Err(self.rel_err(rel, e)) })).map(|_| ())
  }
  pub(crate) fn sync_dir(&self, rel_dir: &Path) -> Result<(), IntegrityError> {
    #[cfg(unix)]
    return self
      .with_dir(rel_dir, false, |d| d.open_with(Path::new("."), &nofollow_opts(true, false, false, false)).and_then(|f| f.sync_all()).map_err(|e| self.rel_err(rel_dir, e)))?
      .ok_or_else(|| self.rel_err(rel_dir, std::io::Error::new(ErrorKind::NotFound, "directory not found")));
    #[cfg(not(unix))]
    Ok(drop(rel_dir))
  }
  #[cfg(feature = "c2sp")]
  pub(crate) fn write_atomic_synced(&self, rel: &Path, bytes: &[u8]) -> Result<(), IntegrityError> {
    let (parent, leaf) = self.split_parent_leaf(rel)?;
    let staged = self.stage_temp(rel, bytes)?;
    self.with_ensured_dir(parent, |d| staged.publish_to(self, d, rel, leaf))?;
    self.sync_dir(parent)
  }
  pub(crate) fn lock_exclusive(&self, rel: &Path) -> Result<fs::File, IntegrityError> {
    let (parent, leaf) = self.split_parent_leaf(rel)?;
    let file = self.with_ensured_dir(parent, |d| d.open_with(Path::new(leaf), &nofollow_opts(true, true, true, false)).map_err(|e| self.rel_err(rel, e)))?.into_std();
    file.lock().map_err(|e| self.rel_err(rel, e))?;
    Ok(file)
  }
  pub(crate) fn open_wal_file(&self, rel: &Path, create: bool) -> Result<Option<fs::File>, IntegrityError> {
    let (parent, leaf) = self.split_parent_leaf(rel)?;
    let open_in = |d: &CapDir| match d.open_with(Path::new(leaf), &nofollow_opts(true, true, create, false)) {
      Ok(f) => {
        let std_f = f.into_std();
        #[cfg(windows)]
        if std_f.metadata().map_err(|e| self.rel_err(rel, e))?.file_type().is_symlink() {
          return Err(self.rel_err(rel, std::io::Error::new(ErrorKind::InvalidInput, "refusing to traverse symlink")));
        }
        Ok(Some(std_f))
      }
      Err(e) if !create && e.kind() == ErrorKind::NotFound => Ok(None),
      Err(e) => Err(self.rel_err(rel, e)),
    };
    if create { self.with_ensured_dir(parent, open_in) } else { Ok(self.with_dir(parent, false, open_in)?.flatten()) }
  }
}
