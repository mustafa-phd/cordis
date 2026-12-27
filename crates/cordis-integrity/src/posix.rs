//! Shared `cap-std` POSIX confinement, atomic `O_NOFOLLOW` directory hops, bounded reads,
//! RAII temp-file staging, directory syncing, and exclusive OS file-locking helpers for
//! `PosixTileStore` and `PosixWitnessStore`.

use std::ffi::{OsStr, OsString};
use std::fs;
use std::io::{ErrorKind, Read as _, Write as _};
use std::ops::Deref;
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, Ordering};

use cap_std::ambient_authority;
#[cfg(any(unix, windows))]
use cap_std::fs::OpenOptionsExt as _;
use cap_std::fs::{Dir as CapDir, OpenOptions as CapOpenOptions};

use crate::error::IntegrityError;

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

// Kernel-ABI `O_NOFOLLOW` values verified against `linux-raw-sys` and `libc`:
// - Linux/Android `arm`, `aarch64`, `m68k`, `powerpc`, `powerpc64`: octal `0100000` (`0x8000`)
// - Linux/Android `x86`, `x86_64`, `riscv*`, `s390x`, `loongarch64`, `mips*`, `sparc*`, `csky`, `hexagon`: octal `0400000` (`0x20000`)
// - macOS/iOS/BSD: `0x0100`; Solarish: `0x20000`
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

fn symlink_err(path: &Path, store_kind: &str) -> IntegrityError {
  IntegrityError::Io { path: path.display().to_string(), message: format!("refusing to traverse symlink inside {store_kind} store") }
}

/// Either a borrowed reference to the root `CapDir` (zero-syscall fast path for flat stores)
/// or an owned `CapDir` pinned via atomic per-component `O_NOFOLLOW | O_DIRECTORY` hops.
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

/// RAII guard for a staged temporary file pinned inside its parent `CapDir`.
/// Automatically unlinks the temp file on drop unless disarmed by a successful atomic rename.
pub(crate) struct StagedTemp {
  parent_dir: CapDir,
  leaf: OsString,
  armed: bool,
}

impl StagedTemp {
  fn new(parent_dir: CapDir, leaf: OsString) -> Self {
    Self { parent_dir, leaf, armed: true }
  }

  /// Atomically renames this staged temp file to `target_leaf` inside `target_parent`,
  /// rejecting a pre-existing symlink at `target_leaf` and disarming cleanup on success.
  pub(crate) fn publish_to(mut self, root: &Path, target_parent: &CapDir, target_rel: &Path, target_leaf: &OsStr, store_kind: &str) -> Result<(), IntegrityError> {
    if let Ok(meta) = target_parent.symlink_metadata(Path::new(target_leaf))
      && meta.file_type().is_symlink()
    {
      return Err(symlink_err(&root.join(target_rel), store_kind));
    }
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

fn apply_nofollow(opts: &mut CapOpenOptions) {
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
  {
    opts.custom_flags(O_NOFOLLOW_FLAG);
  }
  #[cfg(windows)]
  {
    opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
  }
}

fn read_nofollow_opts() -> CapOpenOptions {
  let mut opts = CapOpenOptions::new();
  opts.read(true);
  apply_nofollow(&mut opts);
  opts
}

fn create_new_nofollow_opts() -> CapOpenOptions {
  let mut opts = CapOpenOptions::new();
  opts.write(true).create_new(true);
  apply_nofollow(&mut opts);
  opts
}

fn open_child_dir_nofollow(parent: &CapDir, seg: &OsStr) -> std::io::Result<CapDir> {
  #[cfg(any(target_os = "linux", target_os = "android"))]
  {
    let mut opts = CapOpenOptions::new();
    opts.read(true);
    opts.custom_flags(O_NOFOLLOW_FLAG | O_DIRECTORY_FLAG | O_PATH_FLAG);
    let file = parent.open_with(Path::new(seg), &opts)?;
    Ok(CapDir::from_std_file(file.into_std()))
  }
  #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "dragonfly", target_os = "openbsd", target_os = "netbsd"))]
  {
    let mut opts = CapOpenOptions::new();
    opts.read(true);
    opts.custom_flags(O_NOFOLLOW_FLAG | O_DIRECTORY_FLAG);
    let file = parent.open_with(Path::new(seg), &opts)?;
    Ok(CapDir::from_std_file(file.into_std()))
  }
  #[cfg(all(
    unix,
    not(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "dragonfly", target_os = "openbsd", target_os = "netbsd"))
  ))]
  {
    let file = parent.open_with(Path::new(seg), &read_nofollow_opts())?;
    if !file.metadata()?.is_dir() {
      return Err(std::io::Error::new(ErrorKind::NotADirectory, "path component is not a directory"));
    }
    Ok(CapDir::from_std_file(file.into_std()))
  }
  #[cfg(not(unix))]
  {
    let meta = parent.symlink_metadata(Path::new(seg))?;
    if meta.file_type().is_symlink() {
      return Err(std::io::Error::new(ErrorKind::InvalidInput, "refusing to traverse symlink"));
    }
    parent.open_dir(Path::new(seg))
  }
}

fn ensure_child_dir_nofollow(parent: &CapDir, seg: &OsStr) -> std::io::Result<CapDir> {
  match open_child_dir_nofollow(parent, seg) {
    Ok(dir) => Ok(dir),
    Err(e) if e.kind() == ErrorKind::NotFound => {
      match parent.create_dir(Path::new(seg)) {
        Ok(()) => {}
        Err(err) if err.kind() == ErrorKind::AlreadyExists => {}
        Err(err) => return Err(err),
      }
      open_child_dir_nofollow(parent, seg)
    }
    Err(e) => Err(e),
  }
}

fn strip_canonical_temp_prefix(root: &Path) -> Option<(PathBuf, &Path)> {
  let temp_dir = std::env::temp_dir();
  if let Ok(rest) = root.strip_prefix(&temp_dir)
    && let Ok(canon) = fs::canonicalize(&temp_dir)
  {
    return Some((canon, rest));
  }
  #[cfg(target_os = "macos")]
  if let Ok(rest) = root.strip_prefix(Path::new("/tmp"))
    && let Ok(canon) = fs::canonicalize("/tmp")
  {
    return Some((canon, rest));
  }
  None
}

/// Opens (or creates) the store root directory by walking each component atomically with
/// `O_NOFOLLOW | O_DIRECTORY`, rejecting `..` components and symlinks at or below the base prefix.
pub(crate) fn open_root_dir(root: &Path) -> Result<CapDir, IntegrityError> {
  if root.as_os_str().is_empty() || root.components().any(|c| matches!(c, Component::ParentDir)) {
    return Err(io_err(root, std::io::Error::new(ErrorKind::InvalidInput, "invalid store root path")));
  }

  let (mut dir, mut walked, rest): (CapDir, PathBuf, &Path) = if let Some((canon_base, suffix)) = strip_canonical_temp_prefix(root) {
    let base = CapDir::open_ambient_dir(&canon_base, ambient_authority()).map_err(|e| io_err(&canon_base, e))?;
    (base, canon_base, suffix)
  } else {
    let mut base_path = PathBuf::new();
    let mut comps = root.components();
    while let Some(comp) = comps.clone().next() {
      match comp {
        Component::Prefix(_) | Component::RootDir => {
          base_path.push(comp.as_os_str());
          comps.next();
        }
        _ => break,
      }
    }
    let open_path = if base_path.as_os_str().is_empty() { Path::new(".") } else { base_path.as_path() };
    let base = CapDir::open_ambient_dir(open_path, ambient_authority()).map_err(|e| io_err(open_path, e))?;
    (base, base_path, comps.as_path())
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
  if !rel.components().all(|c| matches!(c, Component::Normal(_))) {
    return Err(IntegrityError::Serialization(format!("invalid relative {store_kind} path: {}", rel.display())));
  }
  let Some(leaf) = rel.file_name() else {
    return Err(IntegrityError::Serialization(format!("invalid relative {store_kind} path: {}", rel.display())));
  };
  Ok((rel.parent().unwrap_or_else(|| Path::new("")), leaf))
}

/// Atomically walks `rel_dir` one `Component::Normal` hop at a time with `O_NOFOLLOW | O_DIRECTORY`.
/// Returns `Ok(None)` if any component does not exist.
pub(crate) fn open_dir_nofollow<'a>(root: &Path, root_dir: &'a CapDir, rel_dir: &Path, store_kind: &str) -> Result<Option<PinnedDir<'a>>, IntegrityError> {
  if rel_dir.as_os_str().is_empty() {
    return Ok(Some(PinnedDir::Borrowed(root_dir)));
  }
  let mut cur_path = PathBuf::new();
  let mut cur_dir = PinnedDir::Borrowed(root_dir);
  for comp in rel_dir.components() {
    let Component::Normal(seg) = comp else {
      return Err(IntegrityError::Serialization(format!("invalid {store_kind} directory path: {}", rel_dir.display())));
    };
    cur_path.push(seg);
    match open_child_dir_nofollow(&cur_dir, seg) {
      Ok(next) => cur_dir = PinnedDir::Owned(next),
      Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
      Err(e) => return Err(rel_io_err(root, &cur_path, e)),
    }
  }
  Ok(Some(cur_dir))
}

/// Atomically walks and creates `rel_dir` one `Component::Normal` hop at a time with `O_NOFOLLOW | O_DIRECTORY`.
pub(crate) fn ensure_dir_nofollow<'a>(root: &Path, root_dir: &'a CapDir, rel_dir: &Path, store_kind: &str) -> Result<PinnedDir<'a>, IntegrityError> {
  if rel_dir.as_os_str().is_empty() {
    return Ok(PinnedDir::Borrowed(root_dir));
  }
  let mut cur_path = PathBuf::new();
  let mut cur_dir = PinnedDir::Borrowed(root_dir);
  for comp in rel_dir.components() {
    let Component::Normal(seg) = comp else {
      return Err(IntegrityError::Serialization(format!("invalid {store_kind} directory path: {}", rel_dir.display())));
    };
    cur_path.push(seg);
    let next = ensure_child_dir_nofollow(&cur_dir, seg).map_err(|e| rel_io_err(root, &cur_path, e))?;
    cur_dir = PinnedDir::Owned(next);
  }
  Ok(cur_dir)
}

pub(crate) fn read_leaf_nofollow_bounded(root: &Path, parent_dir: &CapDir, full_rel: &Path, leaf: &OsStr, max_bytes: usize, limit_kind: &'static str) -> Result<Option<Vec<u8>>, IntegrityError> {
  let file = match parent_dir.open_with(Path::new(leaf), &read_nofollow_opts()) {
    Ok(f) => f,
    Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
    Err(e) => return Err(rel_io_err(root, full_rel, e)),
  };
  let mut bytes = Vec::new();
  file.take((max_bytes as u64).saturating_add(1)).read_to_end(&mut bytes).map_err(|e| rel_io_err(root, full_rel, e))?;
  if bytes.len() > max_bytes {
    return Err(IntegrityError::LimitExceeded { kind: limit_kind, limit: max_bytes, actual: bytes.len() });
  }
  Ok(Some(bytes))
}

pub(crate) fn read_file_nofollow_bounded(root: &Path, root_dir: &CapDir, rel: &Path, max_bytes: usize, limit_kind: &'static str, store_kind: &str) -> Result<Option<Vec<u8>>, IntegrityError> {
  let (parent, leaf) = split_parent_leaf(rel, store_kind)?;
  let Some(parent_dir) = open_dir_nofollow(root, root_dir, parent, store_kind)? else {
    return Ok(None);
  };
  read_leaf_nofollow_bounded(root, &parent_dir, rel, leaf, max_bytes, limit_kind)
}

pub(crate) fn stage_temp_file(root: &Path, root_dir: &CapDir, target_rel: &Path, bytes: &[u8], store_kind: &str) -> Result<StagedTemp, IntegrityError> {
  const MAX_TEMP_RETRIES: usize = 64;
  let (parent, _) = split_parent_leaf(target_rel, store_kind)?;
  let mut parent_dir = ensure_dir_nofollow(root, root_dir, parent, store_kind)?;
  let pid = std::process::id();
  let opts = create_new_nofollow_opts();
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
      Ok(d) => d,
      Err(err) => {
        drop(file);
        let _ = root_dir.remove_file(&tmp_rel);
        return Err(rel_io_err(root, &tmp_rel, err));
      }
    };
    let staged = StagedTemp::new(owned_parent, OsString::from(tmp_name));
    file.write_all(bytes).and_then(|()| file.sync_all()).map_err(|err| rel_io_err(root, &tmp_rel, err))?;
    return Ok(staged);
  }
  Err(IntegrityError::Io { path: root.join(target_rel).display().to_string(), message: format!("failed to allocate unique temporary {store_kind} file") })
}

pub(crate) fn remove_file_nofollow(root: &Path, root_dir: &CapDir, rel: &Path, store_kind: &str) -> Result<(), IntegrityError> {
  let (parent, leaf) = split_parent_leaf(rel, store_kind)?;
  let Some(parent_dir) = open_dir_nofollow(root, root_dir, parent, store_kind)? else {
    return Ok(());
  };
  match parent_dir.remove_file(Path::new(leaf)) {
    Ok(()) => Ok(()),
    Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
    Err(e) => Err(rel_io_err(root, rel, e)),
  }
}

pub(crate) fn sync_dir(root: &Path, root_dir: &CapDir, rel_dir: &Path, store_kind: &str) -> Result<(), IntegrityError> {
  #[cfg(unix)]
  {
    let Some(pinned) = open_dir_nofollow(root, root_dir, rel_dir, store_kind)? else {
      return Err(rel_io_err(root, rel_dir, std::io::Error::new(ErrorKind::NotFound, "directory not found")));
    };
    pinned.open_with(Path::new("."), &read_nofollow_opts()).and_then(|f| f.sync_all()).map_err(|e| rel_io_err(root, rel_dir, e))?;
  }
  #[cfg(not(unix))]
  let _ = (root, root_dir, rel_dir, store_kind);
  Ok(())
}

#[cfg(feature = "c2sp")]
pub(crate) fn lock_exclusive_nofollow(root: &Path, root_dir: &CapDir, rel: &Path, store_kind: &str) -> Result<fs::File, IntegrityError> {
  let (parent, leaf) = split_parent_leaf(rel, store_kind)?;
  let parent_dir = ensure_dir_nofollow(root, root_dir, parent, store_kind)?;
  let mut opts = CapOpenOptions::new();
  opts.read(true).write(true).create(true);
  apply_nofollow(&mut opts);
  let file = parent_dir.open_with(Path::new(leaf), &opts).map_err(|e| rel_io_err(root, rel, e))?.into_std();
  file.lock().map_err(|e| rel_io_err(root, rel, e))?;
  Ok(file)
}
