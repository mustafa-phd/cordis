//! Shared `cap-std` POSIX confinement, atomic `O_NOFOLLOW` directory hops, bounded reads,
//! RAII temp-file staging, directory syncing, and exclusive OS file-locking helpers for
//! `PosixTileStore` and `PosixWitnessStore`.

use crate::error::IntegrityError;
use cap_std::ambient_authority;
#[cfg(any(unix, windows))]
use cap_std::fs::OpenOptionsExt as _;
use cap_std::fs::{Dir as CapDir, OpenOptions as CapOpenOptions};
use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{ErrorKind, Read as _, Write as _};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

const WRITE_LOCK_STRIPES: usize = 64;
static POSIX_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
// Kernel-ABI `(O_NOFOLLOW, O_DIRECTORY)` and `O_PATH` values verified against `linux-raw-sys` and `libc`.
#[cfg(all(any(target_os = "linux", target_os = "android"), any(target_arch = "arm", target_arch = "aarch64", target_arch = "m68k", target_arch = "powerpc", target_arch = "powerpc64")))]
const UNIX_FLAGS: (i32, i32) = (0o100_000, 0o040_000);
#[cfg(all(any(target_os = "linux", target_os = "android"), not(any(target_arch = "arm", target_arch = "aarch64", target_arch = "m68k", target_arch = "powerpc", target_arch = "powerpc64"))))]
const UNIX_FLAGS: (i32, i32) = (0o400_000, 0o200_000);
#[cfg(any(target_os = "macos", target_os = "ios"))]
const UNIX_FLAGS: (i32, i32) = (0x0100, 0x0010_0000);
#[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
const UNIX_FLAGS: (i32, i32) = (0x0100, 0x0002_0000);
#[cfg(target_os = "netbsd")]
const UNIX_FLAGS: (i32, i32) = (0x0100, 0x0020_0000);
#[cfg(target_os = "dragonfly")]
const UNIX_FLAGS: (i32, i32) = (0x0100, 0x0800_0000);
#[cfg(any(target_os = "solaris", target_os = "illumos"))]
const UNIX_FLAGS: (i32, i32) = (0x20000, 0);
#[cfg(all(any(target_os = "linux", target_os = "android"), any(target_arch = "sparc", target_arch = "sparc64")))]
const O_PATH_FLAG: i32 = 0x0100_0000;
#[cfg(all(any(target_os = "linux", target_os = "android"), not(any(target_arch = "sparc", target_arch = "sparc64"))))]
const O_PATH_FLAG: i32 = 0o10_000_000;
#[cfg(all(unix, not(any(target_os = "linux", target_os = "android"))))]
const O_PATH_FLAG: i32 = 0;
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
  opts.custom_flags(UNIX_FLAGS.0);
  #[cfg(windows)]
  opts.custom_flags(0x0020_0000);
  opts
}
fn open_child_dir_nofollow(parent: &CapDir, seg: &OsStr) -> std::io::Result<CapDir> {
  #[cfg(unix)]
  if UNIX_FLAGS.1 != 0 {
    let mut opts = CapOpenOptions::new();
    opts.read(true).custom_flags(UNIX_FLAGS.0 | UNIX_FLAGS.1 | O_PATH_FLAG);
    Ok(CapDir::from_std_file(parent.open_with(Path::new(seg), &opts)?.into_std()))
  } else {
    let file = parent.open_with(Path::new(seg), &nofollow_opts(true, false, false, false))?;
    file.metadata()?.is_dir().then(|| CapDir::from_std_file(file.into_std())).ok_or_else(|| std::io::Error::new(ErrorKind::NotADirectory, "path component is not a directory"))
  }
  #[cfg(not(unix))]
  {
    if parent.symlink_metadata(Path::new(seg))?.file_type().is_symlink() {
      return Err(std::io::Error::new(ErrorKind::InvalidInput, "refusing to traverse symlink"));
    }
    parent.open_dir(Path::new(seg))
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
  #[cfg(target_os = "macos")]
  let temp_stripped = try_strip(&std::env::temp_dir()).or_else(|| try_strip(Path::new("/tmp")));
  #[cfg(not(target_os = "macos"))]
  let temp_stripped = try_strip(&std::env::temp_dir());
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
  #[cfg(feature = "c2sp")]
  pub(crate) fn lock_stripe(&self, hash: u64) -> MutexGuard<'_, ()> {
    self.stripes[(hash as usize) & (WRITE_LOCK_STRIPES - 1)].lock().unwrap_or_else(PoisonError::into_inner)
  }
  pub(crate) fn lock_stripes(&self, hashes: impl Iterator<Item = u64>) -> Vec<MutexGuard<'_, ()>> {
    let mut ids: Vec<usize> = hashes.map(|h| (h as usize) & (WRITE_LOCK_STRIPES - 1)).collect();
    ids.sort_unstable();
    ids.dedup();
    ids.into_iter().map(|s| self.stripes[s].lock().unwrap_or_else(PoisonError::into_inner)).collect()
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
  #[cfg(feature = "c2sp")]
  pub(crate) fn lock_exclusive(&self, rel: &Path) -> Result<fs::File, IntegrityError> {
    let (parent, leaf) = self.split_parent_leaf(rel)?;
    let file = self.with_ensured_dir(parent, |d| d.open_with(Path::new(leaf), &nofollow_opts(true, true, true, false)).map_err(|e| self.rel_err(rel, e)))?.into_std();
    file.lock().map_err(|e| self.rel_err(rel, e))?;
    Ok(file)
  }
}
