//! Shared native-only `cap-std` atomic symlink-safe directory confinement,
//! bounded file reads, directory syncing, and RAII temp-file staging primitives.

pub use cap_std::fs::Dir as CapDir;
#[cfg(unix)]
pub use cap_std::fs::MetadataExt as CapMetadataExt;
#[cfg(any(unix, windows))]
use cap_std::fs::OpenOptionsExt as _;
use cap_std::{ambient_authority, fs::OpenOptions as CapOpenOptions};
#[cfg(unix)]
use rustix::{fs::OFlags, io::Errno};
use std::{
  borrow::Borrow,
  ffi::OsStr,
  fs::File,
  io::{self, Read as _},
  path::{Component, Path, PathBuf},
  sync::atomic::{AtomicBool, Ordering},
};

const FILE_WRITE_ATTRIBUTES: u32 = 0x0100;
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

/// Target opened by [`open_path_nofollow`].
pub enum PathTarget {
  File(File),
  Dir(CapDir),
}

/// Error returned by [`read_bounded_file_into`].
#[derive(Debug)]
pub enum BoundedReadError {
  Io(io::Error),
  TooLarge(usize),
}

/// Cross-platform open options for symlink-safe file operations.
#[derive(Debug, Clone, Copy, Default)]
pub struct SafeOpenOptions {
  pub read: bool,
  pub write: bool,
  pub append: bool,
  pub create: bool,
  pub create_new: bool,
  pub truncate: bool,
  pub mode: Option<u32>,
  pub backup_semantics: bool,
  pub write_attributes: bool,
}

impl SafeOpenOptions {
  const EMPTY: Self = Self { read: false, write: false, append: false, create: false, create_new: false, truncate: false, mode: None, backup_semantics: false, write_attributes: false };

  pub const fn read_only() -> Self {
    Self { read: true, ..Self::EMPTY }
  }

  pub const fn append_create() -> Self {
    Self { append: true, create: true, ..Self::EMPTY }
  }

  pub const fn write_create_new() -> Self {
    Self { write: true, create_new: true, ..Self::EMPTY }
  }

  pub const fn for_set_times() -> Self {
    Self { backup_semantics: true, write_attributes: true, ..Self::EMPTY }
  }

  pub const fn with_mode(mut self, mode: u32) -> Self {
    self.mode = Some(mode);
    self
  }

  pub const fn windows_open_flags(self, nofollow: bool) -> (Option<u32>, u32) {
    let access = if self.write_attributes && !self.read && !self.write && !self.append { Some(FILE_WRITE_ATTRIBUTES) } else { None };
    let flags = (if self.backup_semantics { FILE_FLAG_BACKUP_SEMANTICS } else { 0 }) | (if nofollow { FILE_FLAG_OPEN_REPARSE_POINT } else { 0 });
    (access, flags)
  }

  pub fn to_cap_options(self, nofollow: bool) -> CapOpenOptions {
    let mut o = CapOpenOptions::new();
    o.read(self.read).write(self.write).append(self.append).create(!self.create_new && self.create).create_new(self.create_new).truncate(self.truncate);
    #[cfg(unix)]
    {
      o.custom_flags((if nofollow { OFlags::NOFOLLOW | OFlags::NONBLOCK } else { OFlags::NONBLOCK }).bits() as i32);
      if let Some(m) = self.mode {
        o.mode(m & 0o7777);
      }
    }
    #[cfg(windows)]
    {
      let (access, flags) = self.windows_open_flags(nofollow);
      if let Some(m) = access {
        o.access_mode(m);
      }
      if flags != 0 {
        o.custom_flags(flags);
      }
    }
    #[cfg(not(any(unix, windows)))]
    let _ = nofollow;
    o
  }
}

fn invalid(msg: String) -> io::Error {
  io::Error::new(io::ErrorKind::InvalidInput, msg)
}

fn symlink_err(name: &OsStr) -> io::Error {
  invalid(format!("path {} must not be a symlink", Path::new(name).display()))
}

/// Returns `true` when `e` represents Unix `ELOOP`.
pub fn is_eloop(e: &io::Error) -> bool {
  #[cfg(unix)]
  {
    e.raw_os_error() == Some(Errno::LOOP.raw_os_error())
  }
  #[cfg(not(unix))]
  {
    let _ = e;
    false
  }
}

fn check_platform() -> io::Result<()> {
  if cfg!(any(unix, windows)) { Ok(()) } else { Err(io::Error::new(io::ErrorKind::Unsupported, "atomic symlink-safe open unsupported")) }
}

fn map_integrity_err(e: io::Error, name: &OsStr) -> io::Error {
  if is_eloop(&e) { symlink_err(name) } else { e }
}

fn map_leaf_err(dir: &CapDir, name: &OsStr, e: io::Error, require_file: bool) -> io::Error {
  if is_eloop(&e) || (e.kind() != io::ErrorKind::NotFound && dir.symlink_metadata(name).is_ok_and(|m| m.file_type().is_symlink())) {
    symlink_err(name)
  } else if require_file && e.kind() != io::ErrorKind::InvalidInput && dir.symlink_metadata(name).is_ok_and(|m| !m.is_file()) {
    invalid(format!("path {} is not a regular file", Path::new(name).display()))
  } else {
    e
  }
}

/// Opens a directory using ambient authority.
pub fn open_ambient_dir(path: &Path) -> io::Result<CapDir> {
  CapDir::open_ambient_dir(path, ambient_authority())
}

/// Returns `true` if `path` ends with a platform path separator.
pub fn has_trailing_separator(path: &Path) -> bool {
  let raw = path.as_os_str().as_encoded_bytes();
  raw.ends_with(b"/") || (cfg!(windows) && raw.ends_with(b"\\"))
}

/// Splits `path` into an anchor base directory and normal relative components, rejecting `..`.
///
/// When `allow_temp_prefix` is `true`, prefixes matching `std::env::temp_dir()` or `/tmp`
/// are canonicalized uniformly across targets before walking remaining components.
pub fn split_anchor_comps<'a>(path: &'a Path, allow_temp_prefix: bool, empty_msg: &str) -> io::Result<(PathBuf, Vec<&'a OsStr>)> {
  if path.as_os_str().is_empty() {
    return Err(invalid(empty_msg.into()));
  }
  let (mut base, mut rest) = (PathBuf::new(), path);
  if allow_temp_prefix {
    let temp_dir = std::env::temp_dir();
    for trusted in [temp_dir.as_path(), Path::new("/tmp")] {
      if let Ok(stripped) = path.strip_prefix(trusted)
        && let Ok(canon) = std::fs::canonicalize(trusted)
      {
        (base, rest) = (canon, stripped);
        break;
      }
    }
  }
  let mut comps = Vec::new();
  for c in rest.components() {
    match c {
      Component::Prefix(p) => base.push(p.as_os_str()),
      Component::RootDir => base.push(c.as_os_str()),
      Component::CurDir => {}
      Component::Normal(s) => comps.push(s),
      Component::ParentDir => return Err(invalid(format!("parent traversal ('..') disallowed: {}", path.display()))),
    }
  }
  if base.as_os_str().is_empty() {
    base.push(".");
  }
  Ok((base, comps))
}

/// Atomically opens a single child directory inside `dir` without following symlinks.
pub fn open_dir_step(dir: &CapDir, name: &OsStr, for_hop: bool) -> io::Result<CapDir> {
  #[cfg(unix)]
  {
    let mut opts = CapOpenOptions::new();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let flags = if for_hop { OFlags::PATH | OFlags::NOFOLLOW | OFlags::DIRECTORY } else { OFlags::NOFOLLOW | OFlags::DIRECTORY };
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let flags = OFlags::NOFOLLOW | OFlags::DIRECTORY;
    opts.read(true).custom_flags(flags.bits() as i32);
    match dir.open_with(name, &opts) {
      Ok(f) => Ok(CapDir::from_std_file(f.into_std())),
      Err(e) if e.kind() != io::ErrorKind::NotFound && dir.symlink_metadata(name).is_ok_and(|m| m.file_type().is_symlink()) => Err(io::Error::from_raw_os_error(Errno::LOOP.raw_os_error())),
      Err(e) => Err(e),
    }
  }
  #[cfg(windows)]
  {
    let _ = for_hop;
    let mut opts = CapOpenOptions::new();
    opts.read(true).custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
    let f = dir.open_with(name, &opts)?;
    let m = f.metadata()?;
    if m.file_type().is_symlink() {
      return Err(invalid(format!("symlink directory rejected: {}", Path::new(name).display())));
    }
    if !m.is_dir() {
      return Err(io::Error::new(io::ErrorKind::NotADirectory, format!("not a directory: {}", Path::new(name).display())));
    }
    Ok(CapDir::from_std_file(f.into_std()))
  }
  #[cfg(not(any(unix, windows)))]
  {
    let _ = (dir, name, for_hop);
    Err(io::Error::new(io::ErrorKind::Unsupported, "atomic symlink-safe open unsupported"))
  }
}

/// Steps into child directory `comp`, optionally creating it (with optional Unix mode) if missing,
/// and reports whether the directory was newly created (including concurrent creation races).
pub fn step_or_create_dir_status(cur: &CapDir, comp: &OsStr, create: Option<Option<u32>>) -> io::Result<(CapDir, bool)> {
  match open_dir_step(cur, comp, false) {
    Ok(next) => Ok((next, false)),
    Err(e) if e.kind() == io::ErrorKind::NotFound => {
      let Some(mode_opt) = create else { return Err(e) };
      #[cfg(unix)]
      let res = {
        use cap_std::fs::DirBuilderExt as _;
        let mut b = cap_std::fs::DirBuilder::new();
        if let Some(m) = mode_opt {
          b.mode(m & 0o7777);
        }
        cur.create_dir_with(comp, &b)
      };
      #[cfg(not(unix))]
      let res = {
        let _ = mode_opt;
        cur.create_dir(comp)
      };
      res.or_else(|ce| if ce.kind() == io::ErrorKind::AlreadyExists { Ok(()) } else { Err(ce) })?;
      Ok((open_dir_step(cur, comp, false)?, true))
    }
    Err(e) => Err(e),
  }
}

/// Steps into child directory `comp`, optionally creating it (with optional Unix mode) if missing.
pub fn step_or_create_dir(cur: &CapDir, comp: &OsStr, create: Option<Option<u32>>) -> io::Result<CapDir> {
  step_or_create_dir_status(cur, comp, create).map(|(dir, _)| dir)
}

/// Walks `comps` starting from `cur` without following symlinks, optionally creating missing dirs.
pub fn walk_dirs_nofollow(cur: CapDir, comps: &[&OsStr], create: Option<Option<u32>>) -> io::Result<CapDir> {
  comps.iter().try_fold(cur, |c, &comp| step_or_create_dir(&c, comp, create))
}

/// Walks `comps` from a borrowed `dir`, returning `Ok(None)` if `comps` is empty.
pub fn walk_dirs_nofollow_ref(dir: &CapDir, comps: &[&OsStr], create: Option<Option<u32>>) -> io::Result<Option<CapDir>> {
  let Some((&first, rest)) = comps.split_first() else { return Ok(None) };
  walk_dirs_nofollow(step_or_create_dir(dir, first, create)?, rest, create).map(Some)
}

fn open_leaf_nofollow_with_opts(dir: &CapDir, name: &OsStr, cap_o: &CapOpenOptions) -> io::Result<File> {
  let file = dir.open_with(name, cap_o)?.into_std();
  let m = file.metadata()?;
  if m.file_type().is_symlink() || !m.is_file() { Err(invalid(format!("path {} is not a regular file", Path::new(name).display()))) } else { Ok(file) }
}

/// Atomically opens a regular file leaf inside `dir` without following symlinks.
pub fn open_leaf_nofollow_in_dir(dir: &CapDir, name: &OsStr, opts: SafeOpenOptions) -> io::Result<File> {
  check_platform()?;
  open_leaf_nofollow_with_opts(dir, name, &opts.to_cap_options(true))
}

/// Opens (and optionally creates) a directory from an ambient path without following symlinks.
pub fn open_ambient_nofollow(path: &Path, allow_temp_prefix: bool, create: Option<Option<u32>>) -> io::Result<CapDir> {
  let (base, comps) = split_anchor_comps(path, allow_temp_prefix, "directory path cannot be empty")?;
  walk_dirs_nofollow(open_ambient_dir(&base)?, &comps, create)
}

/// Opens or creates a directory without following symlink components.
pub fn create_dir_all_nofollow(path: &Path, allow_temp_prefix: bool) -> io::Result<CapDir> {
  open_ambient_nofollow(path, allow_temp_prefix, Some(None)).map_err(|e| map_integrity_err(e, path.as_os_str()))
}

/// Opens a regular file inside a pinned [`CapDir`] with `O_NOFOLLOW | O_NONBLOCK` (Unix)
/// or `FILE_FLAG_OPEN_REPARSE_POINT` (Windows).
pub fn open_regular_file_in_dir(dir: &CapDir, name: &OsStr, append_create: bool) -> io::Result<File> {
  let opts = if append_create { SafeOpenOptions::append_create() } else { SafeOpenOptions::read_only() };
  open_leaf_nofollow_in_dir(dir, name, opts).map_err(|e| map_leaf_err(dir, name, e, true))
}

/// Atomically opens a regular file or directory without following symlinks in any component.
pub fn open_path_nofollow(path: &Path) -> io::Result<PathTarget> {
  let (base, comps) = split_anchor_comps(path, true, "path cannot be empty")?;
  let anchor = open_ambient_dir(&base)?;
  let Some((&leaf, parents)) = comps.split_last() else { return Ok(PathTarget::Dir(anchor)) };
  let parent_dir = walk_dirs_nofollow(anchor, parents, None).map_err(|e| map_integrity_err(e, path.as_os_str()))?;
  if has_trailing_separator(path) {
    return Ok(PathTarget::Dir(open_dir_step(&parent_dir, leaf, false).map_err(|e| map_integrity_err(e, leaf))?));
  }
  check_platform()?;
  let opts = SafeOpenOptions { backup_semantics: cfg!(windows), ..SafeOpenOptions::read_only() }.to_cap_options(true);
  let file = parent_dir.open_with(leaf, &opts).map_err(|e| map_leaf_err(&parent_dir, leaf, e, false))?.into_std();
  let meta = file.metadata()?;
  match (meta.file_type().is_symlink(), meta.is_file(), meta.is_dir()) {
    (true, _, _) => Err(symlink_err(leaf)),
    (_, true, _) => Ok(PathTarget::File(file)),
    (_, _, true) => Ok(PathTarget::Dir(CapDir::from_std_file(file))),
    _ => Err(io::Error::new(io::ErrorKind::InvalidData, format!("path {} is neither a regular file nor a directory", path.display()))),
  }
}

/// Reads an open file into `buf` up to `max_bytes`, failing fast if metadata or read length exceeds `max_bytes`.
pub fn read_bounded_file_into(file: File, max_bytes: usize, buf: &mut Vec<u8>) -> Result<(), BoundedReadError> {
  let len = file.metadata().map_err(BoundedReadError::Io)?.len();
  if len > max_bytes as u64 {
    return Err(BoundedReadError::TooLarge(usize::try_from(len).unwrap_or(usize::MAX)));
  }
  buf.clear();
  let want = usize::try_from(len).unwrap_or(max_bytes).min(max_bytes);
  if buf.capacity() < want {
    buf.reserve(want - buf.len());
  }
  file.take((max_bytes as u64).saturating_add(1)).read_to_end(buf).map_err(BoundedReadError::Io)?;
  if buf.len() > max_bytes { Err(BoundedReadError::TooLarge(buf.len())) } else { Ok(()) }
}

/// Flushes directory metadata to disk on Unix; no-op on non-Unix targets.
pub fn sync_dir(dir: &CapDir) -> io::Result<()> {
  #[cfg(unix)]
  {
    dir.open_with(Path::new("."), &SafeOpenOptions::read_only().to_cap_options(true))?.sync_all()
  }
  #[cfg(not(unix))]
  {
    let _ = dir;
    Ok(())
  }
}

/// Atomically renames `from` to `to` inside `dir` without overwriting an existing destination.
///
/// Uses `renameat2(..., RENAME_NOREPLACE)` on Linux/Android and falls back to
/// `hard_link` + `remove_file` on other platforms or filesystems without `RENAME_NOREPLACE`.
pub fn rename_noreplace(dir: &CapDir, from: &OsStr, to: &OsStr) -> io::Result<()> {
  #[cfg(any(target_os = "linux", target_os = "android"))]
  {
    use rustix::fs::{RenameFlags, renameat_with};
    use std::os::fd::AsFd as _;
    use std::os::unix::ffi::OsStrExt as _;
    let is_single_leaf = |b: &[u8]| !b.is_empty() && b != b"." && b != b".." && !b.contains(&b'/');
    let (from_bytes, to_bytes) = (from.as_bytes(), to.as_bytes());
    if is_single_leaf(from_bytes) && is_single_leaf(to_bytes) {
      match renameat_with(dir.as_fd(), from_bytes, dir.as_fd(), to_bytes, RenameFlags::NOREPLACE) {
        Ok(()) => return Ok(()),
        Err(Errno::EXIST) => return Err(io::Error::from_raw_os_error(Errno::EXIST.raw_os_error())),
        Err(Errno::NOSYS | Errno::INVAL | Errno::OPNOTSUPP) => {}
        Err(e) => return Err(io::Error::from_raw_os_error(e.raw_os_error())),
      }
    }
  }
  dir.hard_link(from, dir, to)?;
  if let Err(e) = dir.remove_file(from)
    && e.kind() != io::ErrorKind::NotFound
  {
    let _ = dir.remove_file(to);
    return Err(e);
  }
  Ok(())
}

/// Removes orphaned temporary regular files matching `prefix` directly inside `dir`
/// without following symlinks or removing subdirectories.
pub fn sweep_temp_files(dir: &CapDir, prefix: &str) -> io::Result<usize> {
  if prefix.is_empty() {
    return Err(invalid("temp file prefix cannot be empty".into()));
  }
  let mut removed = 0usize;
  for entry in dir.entries()? {
    let entry = match entry {
      Ok(e) => e,
      Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
      Err(e) => return Err(e),
    };
    let name = entry.file_name();
    if !name.as_encoded_bytes().starts_with(prefix.as_bytes()) {
      continue;
    }
    if dir.symlink_metadata(&name).is_ok_and(|m| m.is_file()) {
      match dir.remove_file(&name) {
        Ok(()) => removed += 1,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
      }
    }
  }
  Ok(removed)
}

/// RAII guard for a staged temporary file inside a confined parent directory.
///
/// Automatically removes the temporary file on [`Drop`] unless committed via
/// [`TempFileGuard::commit`] or [`TempFileGuard::commit_to`].
pub struct TempFileGuard<D: Borrow<CapDir> = CapDir> {
  parent: D,
  temp_name: String,
  committed: AtomicBool,
}

impl<D: Borrow<CapDir>> TempFileGuard<D> {
  pub fn new(parent: D, temp_name: String) -> Self {
    Self { parent, temp_name, committed: AtomicBool::new(false) }
  }

  pub fn parent(&self) -> &CapDir {
    self.parent.borrow()
  }

  pub fn parent_handle(&self) -> &D {
    &self.parent
  }

  pub fn temp_name(&self) -> &str {
    &self.temp_name
  }

  /// Publishes the staged temp file to `leaf` in the same parent directory.
  pub fn commit(&self, leaf: &OsStr, exclusive: bool) -> io::Result<()> {
    let dir = self.parent.borrow();
    if exclusive {
      rename_noreplace(dir, OsStr::new(&self.temp_name), leaf)?;
    } else {
      dir.rename(&self.temp_name, dir, leaf)?;
    }
    self.committed.store(true, Ordering::Release);
    Ok(())
  }

  /// Publishes the staged temp file to `leaf` in `target_parent` via rename.
  pub fn commit_to(&self, target_parent: &CapDir, leaf: &OsStr) -> io::Result<()> {
    self.parent.borrow().rename(Path::new(&self.temp_name), target_parent, Path::new(leaf))?;
    self.committed.store(true, Ordering::Release);
    Ok(())
  }
}

impl<D: Borrow<CapDir>> Drop for TempFileGuard<D> {
  fn drop(&mut self) {
    if !self.committed.load(Ordering::Acquire) {
      let _ = self.parent.borrow().remove_file(&self.temp_name);
    }
  }
}

/// Allocates a unique staged temporary file inside `parent`, retrying on `AlreadyExists`.
pub fn create_temp_file<D: Borrow<CapDir>>(parent: D, attempts: usize, mode: Option<u32>, nofollow: bool, mut next_name: impl FnMut() -> String) -> io::Result<(File, TempFileGuard<D>)> {
  let opts = SafeOpenOptions { mode, ..SafeOpenOptions::write_create_new() };
  if nofollow {
    check_platform()?;
  }
  let cap_o = opts.to_cap_options(nofollow);
  let max_attempts = attempts.max(1);
  let mut last_err = None;
  let mut opened = None;
  for attempt in 0..max_attempts {
    let name = next_name();
    let res = if nofollow { open_leaf_nofollow_with_opts(parent.borrow(), OsStr::new(&name), &cap_o) } else { parent.borrow().open_with(&name, &cap_o).map(cap_std::fs::File::into_std) };
    match res {
      Ok(file) => {
        opened = Some((name, file));
        break;
      }
      Err(e) if e.kind() == io::ErrorKind::AlreadyExists && attempt + 1 < max_attempts => {
        last_err = Some(e);
      }
      Err(e) => return Err(e),
    }
  }
  let Some((temp_name, file)) = opened else {
    return Err(last_err.unwrap_or_else(|| io::Error::new(io::ErrorKind::AlreadyExists, "failed to allocate unique temporary file")));
  };
  let guard = TempFileGuard::new(parent, temp_name);
  #[cfg(unix)]
  if let Some(m) = mode {
    use std::os::unix::fs::PermissionsExt as _;
    file.set_permissions(std::fs::Permissions::from_mode(m & 0o7777))?;
  }
  Ok((file, guard))
}
