//! `cap-std`-backed atomic symlink-safe file and directory open helpers.
use super::confine::parent_dir_or_dot;
pub use cap_std::fs::Dir as CapDir;
#[cfg(unix)]
pub use cap_std::fs::MetadataExt as CapMetadataExt;
#[cfg(any(unix, windows))]
use cap_std::fs::OpenOptionsExt as _;
use cap_std::{ambient_authority, fs::OpenOptions as CapOpenOptions};
use std::{
  ffi::OsStr,
  fs::File,
  io,
  path::{Component, Path, PathBuf},
};

#[cfg(windows)]
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

#[derive(Debug, Clone, Copy, Default)]
pub struct SafeOpenOptions {
  pub read: bool,
  pub write: bool,
  pub append: bool,
  pub create: bool,
  pub create_new: bool,
  pub truncate: bool,
  pub mode: Option<u32>,
}
impl SafeOpenOptions {
  const EMPTY: Self = Self { read: false, write: false, append: false, create: false, create_new: false, truncate: false, mode: None };
  pub const fn read_only() -> Self {
    Self { read: true, ..Self::EMPTY }
  }
  pub const fn append_create() -> Self {
    Self { append: true, create: true, ..Self::EMPTY }
  }
  pub const fn write_create_new() -> Self {
    Self { write: true, create_new: true, ..Self::EMPTY }
  }
  pub const fn with_mode(mut self, mode: u32) -> Self {
    self.mode = Some(mode);
    self
  }
  pub(super) fn to_cap_options(self, nofollow: bool) -> CapOpenOptions {
    let mut o = CapOpenOptions::new();
    o.read(self.read).write(self.write).append(self.append).create(!self.create_new && self.create).create_new(self.create_new).truncate(self.truncate);
    #[cfg(unix)]
    {
      o.custom_flags(if nofollow { libc::O_NOFOLLOW | libc::O_NONBLOCK } else { libc::O_NONBLOCK });
      self.mode.into_iter().for_each(|m| _ = o.mode(m & 0o7777));
    }
    #[cfg(windows)]
    if nofollow {
      o.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    #[cfg(not(any(unix, windows)))]
    let _ = nofollow;
    o
  }
}

fn inv(msg: impl Into<String>) -> io::Error {
  io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}
fn require_non_empty_dir(path: &Path) -> io::Result<()> {
  if path.as_os_str().is_empty() { Err(inv("directory path cannot be empty")) } else { Ok(()) }
}
fn open_ambient_dir(path: &Path) -> io::Result<CapDir> {
  CapDir::open_ambient_dir(path, ambient_authority())
}
fn require_file_path(path: &Path, rel_only: bool) -> io::Result<()> {
  if rel_only && path.is_absolute() {
    return Err(inv(format!("relative path required, got {}", path.display())));
  }
  let b = path.as_os_str().as_encoded_bytes();
  let bad =
    b.is_empty() || b == b"." || b == b".." || b.ends_with(b"/") || b.ends_with(b"/.") || b.ends_with(b"/..") || (cfg!(windows) && (b.ends_with(b"\\") || b.ends_with(b"\\.") || b.ends_with(b"\\..")));
  if bad { Err(inv(format!("path {} has no file name", path.display()))) } else { Ok(()) }
}
fn split_comps(path: &Path) -> io::Result<(PathBuf, Vec<&OsStr>)> {
  let (mut base, mut comps) = (PathBuf::new(), Vec::new());
  for c in path.components() {
    match c {
      Component::Prefix(p) => base.push(p.as_os_str()),
      Component::RootDir => base.push(c.as_os_str()),
      Component::CurDir => {}
      Component::Normal(s) => comps.push(s),
      Component::ParentDir => return Err(inv(format!("parent traversal ('..') disallowed: {}", path.display()))),
    }
  }
  if base.as_os_str().is_empty() {
    base.push(".");
  }
  Ok((base, comps))
}
pub(super) fn open_dir_step(dir: &CapDir, name: &OsStr, for_hop: bool) -> io::Result<CapDir> {
  #[cfg(unix)]
  {
    let mut opts = CapOpenOptions::new();
    #[cfg(target_os = "linux")]
    let flags = if for_hop { libc::O_PATH | libc::O_NOFOLLOW | libc::O_DIRECTORY } else { libc::O_NOFOLLOW | libc::O_DIRECTORY };
    #[cfg(not(target_os = "linux"))]
    let flags = libc::O_NOFOLLOW | libc::O_DIRECTORY;
    opts.read(true).custom_flags(flags);
    match dir.open_with(name, &opts) {
      Ok(f) => Ok(CapDir::from_std_file(f.into_std())),
      Err(e) if !for_hop && e.kind() != io::ErrorKind::NotFound && dir.symlink_metadata(name).is_ok_and(|m| m.file_type().is_symlink()) => Err(io::Error::from_raw_os_error(libc::ELOOP)),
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
      return Err(inv(format!("symlink directory rejected: {}", Path::new(name).display())));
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
fn walk_dirs(mut cur: CapDir, comps: &[&OsStr], create: Option<Option<u32>>) -> io::Result<CapDir> {
  for &comp in comps {
    cur = match open_dir_step(&cur, comp, false) {
      Ok(next) => next,
      Err(e) if e.kind() == io::ErrorKind::NotFound => {
        let Some(mode_opt) = create else { return Err(e) };
        #[cfg(unix)]
        let res = {
          use cap_std::fs::DirBuilderExt as _;
          let mut b = cap_std::fs::DirBuilder::new();
          mode_opt.into_iter().for_each(|m| _ = b.mode(m & 0o7777));
          cur.create_dir_with(comp, &b)
        };
        #[cfg(not(unix))]
        let res = {
          let _ = mode_opt;
          cur.create_dir(comp)
        };
        if let Err(ce) = res
          && ce.kind() != io::ErrorKind::AlreadyExists
        {
          return Err(ce);
        }
        open_dir_step(&cur, comp, false)?
      }
      Err(e) => return Err(e),
    };
  }
  Ok(cur)
}
fn open_leaf_in_dir(dir: &CapDir, name: &OsStr, opts: SafeOpenOptions) -> io::Result<File> {
  if !cfg!(any(unix, windows)) {
    return Err(io::Error::new(io::ErrorKind::Unsupported, "atomic symlink-safe open unsupported"));
  }
  let file = dir.open_with(name, &opts.to_cap_options(true))?.into_std();
  let m = file.metadata()?;
  if m.file_type().is_symlink() || !m.is_file() { Err(inv(format!("path {} is not a regular file", Path::new(name).display()))) } else { Ok(file) }
}
fn open_leaf_from(anchor: &CapDir, comps: &[&OsStr], path: &Path, opts: SafeOpenOptions) -> io::Result<File> {
  let (&leaf, parents) = comps.split_last().ok_or_else(|| inv(format!("path {} has no file name", path.display())))?;
  match parents.split_first() {
    None => open_leaf_in_dir(anchor, leaf, opts),
    Some((&first, rest)) => open_leaf_in_dir(&walk_dirs(open_dir_step(anchor, first, false)?, rest, None)?, leaf, opts),
  }
}
fn open_ambient(path: &Path, create: Option<Option<u32>>) -> io::Result<CapDir> {
  require_non_empty_dir(path)?;
  let (base, comps) = split_comps(path)?;
  walk_dirs(open_ambient_dir(&base)?, &comps, create)
}
fn map_symlink_err(e: io::Error, path: &Path) -> io::Error {
  #[cfg(unix)]
  if e.raw_os_error() == Some(libc::ELOOP) {
    return inv(format!("symlink directory rejected: {}", path.display()));
  }
  let _ = path;
  e
}
pub fn open_dir_nofollow(path: &Path) -> io::Result<CapDir> {
  open_ambient(path, None)
}
pub fn create_dir_all_nofollow(path: &Path, mode: Option<u32>) -> io::Result<CapDir> {
  open_ambient(path, Some(mode))
}
pub fn open_file_nofollow(path: &Path, opts: SafeOpenOptions) -> io::Result<File> {
  require_file_path(path, false)?;
  let (base, comps) = split_comps(path)?;
  open_leaf_from(&open_ambient_dir(&base)?, &comps, path, opts)
}
pub fn open_file_nofollow_in(base_dir: &Path, rel_path: &Path, opts: SafeOpenOptions) -> io::Result<File> {
  open_file_nofollow_in_dir(&open_dir_nofollow(base_dir)?, rel_path, opts)
}
pub fn open_file_nofollow_in_dir(anchor: &CapDir, rel_path: &Path, opts: SafeOpenOptions) -> io::Result<File> {
  require_file_path(rel_path, true)?;
  open_leaf_from(anchor, &split_comps(rel_path)?.1, rel_path, opts)
}
pub fn open_file_leaf_nofollow(path: &Path, opts: SafeOpenOptions) -> io::Result<File> {
  require_file_path(path, false)?;
  let leaf = path.file_name().ok_or_else(|| inv(format!("path {} has no file name", path.display())))?;
  open_leaf_in_dir(&open_ambient_dir(parent_dir_or_dot(path))?, leaf, opts)
}
pub fn open_dir_leaf_nofollow(path: &Path) -> io::Result<CapDir> {
  require_non_empty_dir(path)?;
  let Some(leaf) = path.file_name() else { return open_dir_nofollow(path) };
  open_dir_step(&open_ambient_dir(parent_dir_or_dot(path))?, leaf, false)
}
pub fn is_symlink_io_error(err: &io::Error, anchor: &CapDir, rel: &Path) -> bool {
  if err.kind() == io::ErrorKind::InvalidInput && err.to_string().contains("symlink") {
    return true;
  }
  let mut prefix = PathBuf::new();
  rel.components().any(|c| matches!(c, Component::Normal(s) if { prefix.push(s); anchor.symlink_metadata(&prefix).is_ok_and(|m| m.file_type().is_symlink()) }))
}
pub fn create_dir_all_leaf_nofollow(path: &Path, mode: Option<u32>) -> io::Result<CapDir> {
  require_non_empty_dir(path)?;
  let norm: PathBuf = path.components().collect();
  if !matches!(norm.components().next_back(), Some(Component::Normal(_))) {
    return open_ambient_dir(&norm);
  }
  let (mut cur, mut missing) = (norm.as_path(), Vec::new());
  let dir = loop {
    match cur.components().next_back() {
      Some(Component::Normal(name)) => (missing.push(name), cur = cur.parent().unwrap_or_else(|| Path::new(""))).0,
      Some(Component::CurDir) => cur = cur.parent().unwrap_or_else(|| Path::new("")),
      Some(Component::ParentDir) => return Err(inv(format!("parent traversal ('..') disallowed: {}", path.display()))),
      None | Some(Component::RootDir | Component::Prefix(_)) => break open_ambient_dir(if cur.as_os_str().is_empty() { Path::new(".") } else { cur })?,
    }
    match open_ambient_dir(if cur.as_os_str().is_empty() { Path::new(".") } else { cur }) {
      Ok(d) => break d,
      Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
      Err(e) => return Err(e),
    }
  };
  missing.reverse();
  walk_dirs(dir, &missing, Some(mode)).map_err(|e| map_symlink_err(e, path))
}
