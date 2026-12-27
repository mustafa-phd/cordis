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
use std::ops::Deref;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

pub(crate) const WRITE_LOCK_STRIPES: usize = 64;
pub(crate) type WriteLockStripes = Box<[Mutex<()>; WRITE_LOCK_STRIPES]>;
pub(crate) fn new_write_lock_stripes() -> WriteLockStripes {
  Box::new(std::array::from_fn(|_| Mutex::new(())))
}
#[inline]
pub(crate) fn stripe_index(hash: u64) -> usize {
  (hash as usize) & (WRITE_LOCK_STRIPES - 1)
}
static POSIX_TEMP_SEQ: AtomicU64 = AtomicU64::new(0);
// Kernel-ABI `O_NOFOLLOW` / `O_DIRECTORY` / `O_PATH` values verified against `linux-raw-sys` and `libc`.
#[cfg(all(any(target_os = "linux", target_os = "android"), any(target_arch = "arm", target_arch = "aarch64", target_arch = "m68k", target_arch = "powerpc", target_arch = "powerpc64")))]
const O_NOFOLLOW_FLAG: i32 = 0o100_000;
#[cfg(all(any(target_os = "linux", target_os = "android"), not(any(target_arch = "arm", target_arch = "aarch64", target_arch = "m68k", target_arch = "powerpc", target_arch = "powerpc64"))))]
const O_NOFOLLOW_FLAG: i32 = 0o400_000;
#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "dragonfly", target_os = "openbsd", target_os = "netbsd"))]
const O_NOFOLLOW_FLAG: i32 = 0x0100;
#[cfg(any(target_os = "solaris", target_os = "illumos"))]
const O_NOFOLLOW_FLAG: i32 = 0x20000;
#[cfg(all(any(target_os = "linux", target_os = "android"), any(target_arch = "arm", target_arch = "aarch64", target_arch = "m68k", target_arch = "powerpc", target_arch = "powerpc64")))]
const O_DIRECTORY_FLAG: i32 = 0o040_000;
#[cfg(all(any(target_os = "linux", target_os = "android"), not(any(target_arch = "arm", target_arch = "aarch64", target_arch = "m68k", target_arch = "powerpc", target_arch = "powerpc64"))))]
const O_DIRECTORY_FLAG: i32 = 0o200_000;
#[cfg(any(target_os = "macos", target_os = "ios"))]
const O_DIRECTORY_FLAG: i32 = 0x0010_0000;
#[cfg(any(target_os = "freebsd", target_os = "openbsd"))]
const O_DIRECTORY_FLAG: i32 = 0x0002_0000;
#[cfg(target_os = "netbsd")]
const O_DIRECTORY_FLAG: i32 = 0x0020_0000;
#[cfg(target_os = "dragonfly")]
const O_DIRECTORY_FLAG: i32 = 0x0800_0000;
#[cfg(all(any(target_os = "linux", target_os = "android"), any(target_arch = "sparc", target_arch = "sparc64")))]
const O_PATH_FLAG: i32 = 0x0100_0000;
#[cfg(all(any(target_os = "linux", target_os = "android"), not(any(target_arch = "sparc", target_arch = "sparc64"))))]
const O_PATH_FLAG: i32 = 0o10_000_000;
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
fn io_err(path: &Path, err: std::io::Error) -> IntegrityError {
  IntegrityError::Io { path: path.display().to_string(), message: err.to_string() }
}
pub(crate) fn rel_io_err(root: &Path, rel: &Path, err: std::io::Error) -> IntegrityError {
  io_err(&root.join(rel), err)
}
pub(crate) enum PinnedDir<'a> {
  Borrowed(&'a CapDir),
  Owned(CapDir),
}
impl Deref for PinnedDir<'_> {
  type Target = CapDir;
  #[inline]
  fn deref(&self) -> &CapDir {
    match self {
      Self::Borrowed(d) => d,
      Self::Owned(d) => d,
    }
  }
}
impl PinnedDir<'_> {
  fn into_owned(self) -> std::io::Result<CapDir> {
    match self {
      Self::Borrowed(d) => d.try_clone(),
      Self::Owned(d) => Ok(d),
    }
  }
}
pub(crate) struct StagedTemp {
  parent_dir: CapDir,
  leaf: OsString,
  armed: bool,
}
impl StagedTemp {
  pub(crate) fn publish_to(mut self, root: &Path, target_parent: &CapDir, target_rel: &Path, target_leaf: &OsStr, store_kind: &str) -> Result<(), IntegrityError> {
    (!target_parent.symlink_metadata(Path::new(target_leaf)).is_ok_and(|m| m.file_type().is_symlink()))
      .then_some(())
      .ok_or_else(|| IntegrityError::Io { path: root.join(target_rel).display().to_string(), message: format!("refusing to traverse symlink inside {store_kind} store") })?;
    self.parent_dir.rename(Path::new(&self.leaf), target_parent, Path::new(target_leaf)).map_err(|e| rel_io_err(root, target_rel, e))?;
    self.armed = false;
    Ok(())
  }
}
impl Drop for StagedTemp {
  fn drop(&mut self) {
    if self.armed {
      let _ = self.parent_dir.remove_file(Path::new(&self.leaf));
    }
  }
}
fn nofollow_opts(read: bool, write: bool, create: bool, create_new: bool) -> CapOpenOptions {
  let mut opts = CapOpenOptions::new();
  opts.read(read).write(write).create(create).create_new(create_new);
  #[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "freebsd",
    target_os = "dragonfly",
    target_os = "openbsd",
    target_os = "netbsd",
    target_os = "solaris",
    target_os = "illumos"
  ))]
  opts.custom_flags(O_NOFOLLOW_FLAG);
  #[cfg(windows)]
  opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
  opts
}
fn open_child_dir_nofollow(parent: &CapDir, seg: &OsStr) -> std::io::Result<CapDir> {
  #[cfg(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "dragonfly", target_os = "openbsd", target_os = "netbsd"))]
  {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const FLAGS: i32 = O_NOFOLLOW_FLAG | O_DIRECTORY_FLAG | O_PATH_FLAG;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    const FLAGS: i32 = O_NOFOLLOW_FLAG | O_DIRECTORY_FLAG;
    let mut opts = CapOpenOptions::new();
    opts.read(true).custom_flags(FLAGS);
    Ok(CapDir::from_std_file(parent.open_with(Path::new(seg), &opts)?.into_std()))
  }
  #[cfg(all(
    unix,
    not(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "dragonfly", target_os = "openbsd", target_os = "netbsd"))
  ))]
  {
    let file = parent.open_with(Path::new(seg), &nofollow_opts(true, false, false, false))?;
    if !file.metadata()?.is_dir() {
      return Err(std::io::Error::new(ErrorKind::NotADirectory, "path component is not a directory"));
    }
    Ok(CapDir::from_std_file(file.into_std()))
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
      if let Err(err) = parent.create_dir(Path::new(seg))
        && err.kind() != ErrorKind::AlreadyExists
      {
        return Err(err);
      }
      open_child_dir_nofollow(parent, seg)
    }
    other => other,
  }
}
fn strip_canonical_temp_prefix(root: &Path) -> Option<(PathBuf, &Path)> {
  let try_strip = |base: &Path| root.strip_prefix(base).ok().and_then(|rest| fs::canonicalize(base).ok().map(|c| (c, rest)));
  #[cfg(target_os = "macos")]
  if let Some(hit) = try_strip(&std::env::temp_dir()).or_else(|| try_strip(Path::new("/tmp"))) {
    return Some(hit);
  }
  #[cfg(not(target_os = "macos"))]
  if let Some(hit) = try_strip(&std::env::temp_dir()) {
    return Some(hit);
  }
  None
}
/// Opens (or creates) the store root directory atomically with `O_NOFOLLOW | O_DIRECTORY`.
pub(crate) fn open_root_dir(root: &Path) -> Result<CapDir, IntegrityError> {
  (!root.as_os_str().is_empty() && !root.components().any(|c| matches!(c, Component::ParentDir)))
    .then_some(())
    .ok_or_else(|| io_err(root, std::io::Error::new(ErrorKind::InvalidInput, "invalid store root path")))?;
  let (mut dir, mut walked, rest): (CapDir, PathBuf, &Path) = if let Some((canon_base, suffix)) = strip_canonical_temp_prefix(root) {
    (CapDir::open_ambient_dir(&canon_base, ambient_authority()).map_err(|e| io_err(&canon_base, e))?, canon_base, suffix)
  } else {
    let (mut base_path, mut comps) = (PathBuf::new(), root.components());
    while let Some(comp @ (Component::Prefix(_) | Component::RootDir)) = comps.clone().next() {
      base_path.push(comp.as_os_str());
      comps.next();
    }
    let open_path = if base_path.as_os_str().is_empty() { Path::new(".") } else { base_path.as_path() };
    (CapDir::open_ambient_dir(open_path, ambient_authority()).map_err(|e| io_err(open_path, e))?, base_path, comps.as_path())
  };
  for comp in rest.components() {
    match comp {
      Component::CurDir => continue,
      Component::Normal(seg) => {
        walked.push(seg);
        dir = ensure_child_dir_nofollow(&dir, seg).map_err(|e| io_err(&walked, e))?;
      }
      _ => return Err(io_err(root, std::io::Error::new(ErrorKind::InvalidInput, "invalid store root component"))),
    }
  }
  Ok(dir)
}
pub(crate) fn split_parent_leaf<'a>(rel: &'a Path, store_kind: &str) -> Result<(&'a Path, &'a OsStr), IntegrityError> {
  let leaf = rel
    .file_name()
    .filter(|_| rel.components().all(|c| matches!(c, Component::Normal(_))))
    .ok_or_else(|| IntegrityError::Serialization(format!("invalid relative {store_kind} path: {}", rel.display())))?;
  Ok((rel.parent().unwrap_or_else(|| Path::new("")), leaf))
}
fn walk_dir_nofollow<'a>(root: &Path, root_dir: &'a CapDir, rel_dir: &Path, store_kind: &str, create: bool) -> Result<Option<PinnedDir<'a>>, IntegrityError> {
  if rel_dir.as_os_str().is_empty() {
    return Ok(Some(PinnedDir::Borrowed(root_dir)));
  }
  let (mut cur_path, mut cur_dir) = (PathBuf::new(), PinnedDir::Borrowed(root_dir));
  for comp in rel_dir.components() {
    let Component::Normal(seg) = comp else { return Err(IntegrityError::Serialization(format!("invalid {store_kind} directory path: {}", rel_dir.display()))) };
    cur_path.push(seg);
    match if create { ensure_child_dir_nofollow(&cur_dir, seg) } else { open_child_dir_nofollow(&cur_dir, seg) } {
      Ok(next) => cur_dir = PinnedDir::Owned(next),
      Err(e) if !create && e.kind() == ErrorKind::NotFound => return Ok(None),
      Err(e) => return Err(rel_io_err(root, &cur_path, e)),
    }
  }
  Ok(Some(cur_dir))
}
pub(crate) fn open_dir_nofollow<'a>(root: &Path, root_dir: &'a CapDir, rel_dir: &Path, store_kind: &str) -> Result<Option<PinnedDir<'a>>, IntegrityError> {
  walk_dir_nofollow(root, root_dir, rel_dir, store_kind, false)
}
pub(crate) fn ensure_dir_nofollow<'a>(root: &Path, root_dir: &'a CapDir, rel_dir: &Path, store_kind: &str) -> Result<PinnedDir<'a>, IntegrityError> {
  walk_dir_nofollow(root, root_dir, rel_dir, store_kind, true)?.ok_or_else(|| rel_io_err(root, rel_dir, std::io::Error::new(ErrorKind::NotFound, "directory not found")))
}
pub(crate) fn read_leaf_nofollow_bounded(root: &Path, parent_dir: &CapDir, full_rel: &Path, leaf: &OsStr, max_bytes: usize, limit_kind: &'static str) -> Result<Option<Vec<u8>>, IntegrityError> {
  let file = match parent_dir.open_with(Path::new(leaf), &nofollow_opts(true, false, false, false)) {
    Ok(f) => f,
    Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
    Err(e) => return Err(rel_io_err(root, full_rel, e)),
  };
  let mut bytes = Vec::new();
  file.take((max_bytes as u64).saturating_add(1)).read_to_end(&mut bytes).map_err(|e| rel_io_err(root, full_rel, e))?;
  crate::error::check_limit(bytes.len(), max_bytes, limit_kind)?;
  Ok(Some(bytes))
}
pub(crate) fn read_file_nofollow_bounded(root: &Path, root_dir: &CapDir, rel: &Path, max_bytes: usize, limit_kind: &'static str, store_kind: &str) -> Result<Option<Vec<u8>>, IntegrityError> {
  let (parent, leaf) = split_parent_leaf(rel, store_kind)?;
  let Some(parent_dir) = open_dir_nofollow(root, root_dir, parent, store_kind)? else { return Ok(None) };
  read_leaf_nofollow_bounded(root, &parent_dir, rel, leaf, max_bytes, limit_kind)
}
pub(crate) fn stage_temp_file(root: &Path, root_dir: &CapDir, target_rel: &Path, bytes: &[u8], store_kind: &str) -> Result<StagedTemp, IntegrityError> {
  const MAX_TEMP_RETRIES: usize = 64;
  let (parent, _) = split_parent_leaf(target_rel, store_kind)?;
  let (mut parent_dir, pid, opts) = (ensure_dir_nofollow(root, root_dir, parent, store_kind)?, std::process::id(), nofollow_opts(false, true, false, true));
  for attempt in 0..MAX_TEMP_RETRIES {
    let tmp_name = format!(".tmp.{pid}.{}", POSIX_TEMP_SEQ.fetch_add(1, Ordering::Relaxed));
    let tmp_rel = if parent.as_os_str().is_empty() { PathBuf::from(&tmp_name) } else { parent.join(&tmp_name) };
    let mut file = match parent_dir.open_with(Path::new(&tmp_name), &opts) {
      Ok(f) => f,
      Err(err) if err.kind() == ErrorKind::AlreadyExists && attempt + 1 < MAX_TEMP_RETRIES => continue,
      Err(err) if err.kind() == ErrorKind::NotFound && !parent.as_os_str().is_empty() && attempt + 1 < MAX_TEMP_RETRIES => {
        parent_dir = ensure_dir_nofollow(root, root_dir, parent, store_kind)?;
        continue;
      }
      Err(err) => return Err(rel_io_err(root, &tmp_rel, err)),
    };
    let owned_parent = match parent_dir.into_owned() {
      Ok(p) => p,
      Err(err) => {
        drop(file);
        let _ = root_dir.remove_file(&tmp_rel);
        return Err(rel_io_err(root, &tmp_rel, err));
      }
    };
    let staged = StagedTemp { parent_dir: owned_parent, leaf: OsString::from(tmp_name), armed: true };
    file.write_all(bytes).and_then(|()| file.sync_all()).map_err(|err| rel_io_err(root, &tmp_rel, err))?;
    return Ok(staged);
  }
  Err(IntegrityError::Io { path: root.join(target_rel).display().to_string(), message: format!("failed to allocate unique temporary {store_kind} file") })
}
pub(crate) fn remove_file_nofollow(root: &Path, root_dir: &CapDir, rel: &Path, store_kind: &str) -> Result<(), IntegrityError> {
  let (parent, leaf) = split_parent_leaf(rel, store_kind)?;
  let Some(parent_dir) = open_dir_nofollow(root, root_dir, parent, store_kind)? else { return Ok(()) };
  match parent_dir.remove_file(Path::new(leaf)) {
    Ok(()) => Ok(()),
    Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
    Err(e) => Err(rel_io_err(root, rel, e)),
  }
}
pub(crate) fn sync_dir(root: &Path, root_dir: &CapDir, rel_dir: &Path, store_kind: &str) -> Result<(), IntegrityError> {
  #[cfg(unix)]
  {
    let pinned = open_dir_nofollow(root, root_dir, rel_dir, store_kind)?.ok_or_else(|| rel_io_err(root, rel_dir, std::io::Error::new(ErrorKind::NotFound, "directory not found")))?;
    pinned.open_with(Path::new("."), &nofollow_opts(true, false, false, false)).and_then(|f| f.sync_all()).map_err(|e| rel_io_err(root, rel_dir, e))?;
  }
  #[cfg(not(unix))]
  let _ = (root, root_dir, rel_dir, store_kind);
  Ok(())
}
#[cfg(feature = "c2sp")]
pub(crate) fn write_file_atomic_synced(root: &Path, root_dir: &CapDir, rel: &Path, bytes: &[u8], store_kind: &str) -> Result<(), IntegrityError> {
  let (parent, leaf) = split_parent_leaf(rel, store_kind)?;
  let target_parent = ensure_dir_nofollow(root, root_dir, parent, store_kind)?;
  stage_temp_file(root, root_dir, rel, bytes, store_kind)?.publish_to(root, &target_parent, rel, leaf, store_kind)?;
  sync_dir(root, root_dir, parent, store_kind)
}
#[cfg(feature = "c2sp")]
pub(crate) fn lock_exclusive_nofollow(root: &Path, root_dir: &CapDir, rel: &Path, store_kind: &str) -> Result<fs::File, IntegrityError> {
  let (parent, leaf) = split_parent_leaf(rel, store_kind)?;
  let parent_dir = ensure_dir_nofollow(root, root_dir, parent, store_kind)?;
  let file = parent_dir.open_with(Path::new(leaf), &nofollow_opts(true, true, true, false)).map_err(|e| rel_io_err(root, rel, e))?.into_std();
  file.lock().map_err(|e| rel_io_err(root, rel, e))?;
  Ok(file)
}
