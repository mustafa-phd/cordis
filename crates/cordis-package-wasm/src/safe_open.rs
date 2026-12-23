//! `cap-std`-backed atomic symlink-safe file and directory open helpers.

#[cfg(any(unix, windows))]
use cap_std::fs::OpenOptionsExt as _;
use cap_std::{
  ambient_authority,
  fs::{Dir as CapDir, OpenOptions as CapOpenOptions},
};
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

  pub fn to_std_options(self) -> std::fs::OpenOptions {
    let mut o = std::fs::OpenOptions::new();
    o.read(self.read).write(self.write).append(self.append).create(!self.create_new && self.create).create_new(self.create_new).truncate(self.truncate);
    #[cfg(unix)]
    {
      use std::os::unix::fs::OpenOptionsExt as _;
      o.custom_flags(libc::O_NONBLOCK);
      if let Some(m) = self.mode {
        o.mode(m & 0o7777);
      }
    }
    o
  }

  pub fn to_cap_options(self, nofollow: bool) -> CapOpenOptions {
    let mut o = CapOpenOptions::new();
    o.read(self.read).write(self.write).append(self.append).create(!self.create_new && self.create).create_new(self.create_new).truncate(self.truncate);
    #[cfg(unix)]
    {
      o.custom_flags(if nofollow { libc::O_NOFOLLOW | libc::O_NONBLOCK } else { libc::O_NONBLOCK });
      if let Some(m) = self.mode {
        o.mode(m & 0o7777);
      }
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

fn invalid(msg: impl Into<String>) -> io::Error {
  io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

fn has_non_file_suffix(path: &Path) -> bool {
  let bytes = path.as_os_str().as_encoded_bytes();
  let bad_unix = bytes.is_empty() || bytes == b"." || bytes == b".." || bytes.ends_with(b"/") || bytes.ends_with(b"/.") || bytes.ends_with(b"/..");
  #[cfg(windows)]
  let bad_win = bytes.ends_with(b"\\") || bytes.ends_with(b"\\.") || bytes.ends_with(b"\\..");
  #[cfg(not(windows))]
  let bad_win = false;
  bad_unix || bad_win
}

fn split_comps(path: &Path) -> io::Result<(PathBuf, Vec<&OsStr>)> {
  let (mut base, mut comps) = (PathBuf::new(), Vec::new());
  for c in path.components() {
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

fn open_dir_step(dir: &CapDir, name: &OsStr) -> io::Result<CapDir> {
  #[cfg(unix)]
  {
    let mut opts = CapOpenOptions::new();
    opts.read(true).custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY);
    match dir.open_with(name, &opts) {
      Ok(f) => Ok(CapDir::from_std_file(f.into_std())),
      Err(e) if e.kind() != io::ErrorKind::NotFound && dir.symlink_metadata(name).is_ok_and(|m| m.file_type().is_symlink()) => Err(io::Error::from_raw_os_error(libc::ELOOP)),
      Err(e) => Err(e),
    }
  }
  #[cfg(windows)]
  {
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
    let _ = (dir, name);
    Err(io::Error::new(io::ErrorKind::Unsupported, "atomic symlink-safe open unsupported"))
  }
}

fn walk_dirs(mut cur: CapDir, comps: &[&OsStr], create: Option<Option<u32>>) -> io::Result<CapDir> {
  for &comp in comps {
    cur = match open_dir_step(&cur, comp) {
      Ok(next) => next,
      Err(e) if e.kind() == io::ErrorKind::NotFound && create.is_some() => {
        #[cfg(unix)]
        let res = {
          use cap_std::fs::DirBuilderExt as _;
          let mut b = cap_std::fs::DirBuilder::new();
          if let Some(m) = create.unwrap() {
            b.mode(m & 0o7777);
          }
          cur.create_dir_with(comp, &b)
        };
        #[cfg(not(unix))]
        let res = cur.create_dir(comp);
        if let Err(ce) = res
          && ce.kind() != io::ErrorKind::AlreadyExists
        {
          return Err(ce);
        }
        open_dir_step(&cur, comp)?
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
  if m.file_type().is_symlink() || !m.is_file() { Err(invalid(format!("path {} is not a regular file", Path::new(name).display()))) } else { Ok(file) }
}

fn open_leaf_under(dir: CapDir, comps: &[&OsStr], path: &Path, opts: SafeOpenOptions) -> io::Result<File> {
  let (&leaf, parents) = comps.split_last().ok_or_else(|| invalid(format!("path {} has no file name", path.display())))?;
  open_leaf_in_dir(&walk_dirs(dir, parents, None)?, leaf, opts)
}

fn open_ambient(path: &Path, create: Option<Option<u32>>) -> io::Result<CapDir> {
  if path.as_os_str().is_empty() {
    return Err(invalid("directory path cannot be empty"));
  }
  let (base, comps) = split_comps(path)?;
  walk_dirs(CapDir::open_ambient_dir(&base, ambient_authority())?, &comps, create)
}

pub fn open_dir_nofollow(path: &Path) -> io::Result<CapDir> {
  open_ambient(path, None)
}

pub fn create_dir_all_nofollow(path: &Path, mode: Option<u32>) -> io::Result<CapDir> {
  open_ambient(path, Some(mode))
}

pub fn open_file_nofollow(path: &Path, opts: SafeOpenOptions) -> io::Result<File> {
  if has_non_file_suffix(path) {
    return Err(invalid(format!("path {} has no file name", path.display())));
  }
  let (base, comps) = split_comps(path)?;
  open_leaf_under(CapDir::open_ambient_dir(&base, ambient_authority())?, &comps, path, opts)
}

pub fn open_file_nofollow_in(base_dir: &Path, rel_path: &Path, opts: SafeOpenOptions) -> io::Result<File> {
  if rel_path.is_absolute() {
    return Err(invalid(format!("relative path required, got {}", rel_path.display())));
  }
  if has_non_file_suffix(rel_path) {
    return Err(invalid(format!("path {} has no file name", rel_path.display())));
  }
  open_leaf_under(open_dir_nofollow(base_dir)?, &split_comps(rel_path)?.1, rel_path, opts)
}

pub fn open_file_nofollow_in_dir(anchor: &CapDir, rel_path: &Path, opts: SafeOpenOptions) -> io::Result<File> {
  if rel_path.is_absolute() {
    return Err(invalid(format!("relative path required, got {}", rel_path.display())));
  }
  if has_non_file_suffix(rel_path) {
    return Err(invalid(format!("path {} has no file name", rel_path.display())));
  }
  let comps = split_comps(rel_path)?.1;
  let (&leaf, parents) = comps.split_last().ok_or_else(|| invalid(format!("path {} has no file name", rel_path.display())))?;
  let Some((&first, rest)) = parents.split_first() else {
    return open_leaf_in_dir(anchor, leaf, opts);
  };
  let cur = walk_dirs(open_dir_step(anchor, first)?, rest, None)?;
  open_leaf_in_dir(&cur, leaf, opts)
}

/// Opens a regular file rejecting a symlink at the leaf while permitting symlinked ancestors.
pub fn open_file_leaf_nofollow(path: &Path, opts: SafeOpenOptions) -> io::Result<File> {
  if has_non_file_suffix(path) {
    return Err(invalid(format!("path {} has no file name", path.display())));
  }
  let leaf = path.file_name().ok_or_else(|| invalid(format!("path {} has no file name", path.display())))?;
  let parent = match path.parent() {
    Some(p) if !p.as_os_str().is_empty() => p,
    _ => Path::new("."),
  };
  let canon_parent = std::fs::canonicalize(parent)?;
  let dir = CapDir::open_ambient_dir(&canon_parent, ambient_authority())?;
  open_leaf_in_dir(&dir, leaf, opts)
}

/// Opens or creates a directory rejecting symlinks at the leaf and any newly created suffix while
/// permitting symlinked existing ancestors.
pub fn create_dir_all_leaf_nofollow(path: &Path, mode: Option<u32>) -> io::Result<CapDir> {
  if path.as_os_str().is_empty() {
    return Err(invalid("directory path cannot be empty"));
  }
  let normalized: PathBuf = path.components().collect();
  match std::fs::symlink_metadata(&normalized) {
    Ok(meta) => {
      if meta.file_type().is_symlink() {
        return Err(invalid(format!("symlink directory rejected: {}", path.display())));
      }
      if !meta.is_dir() {
        return Err(io::Error::new(io::ErrorKind::NotADirectory, format!("path {} is not a directory", path.display())));
      }
      if let Some(Component::Normal(leaf)) = normalized.components().next_back() {
        let parent = match normalized.parent() {
          Some(p) if !p.as_os_str().is_empty() => p,
          _ => Path::new("."),
        };
        let canon_parent = std::fs::canonicalize(parent)?;
        return open_dir_step(&CapDir::open_ambient_dir(&canon_parent, ambient_authority())?, leaf);
      }
      return CapDir::open_ambient_dir(&std::fs::canonicalize(&normalized)?, ambient_authority());
    }
    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
    Err(e) => return Err(e),
  }
  let mut cur_path = normalized.as_path();
  let mut missing = Vec::new();
  let anchor_path = loop {
    match cur_path.components().next_back() {
      Some(Component::Normal(name)) => {
        missing.push(name);
        cur_path = cur_path.parent().unwrap_or_else(|| Path::new(""));
      }
      Some(Component::CurDir) => cur_path = cur_path.parent().unwrap_or_else(|| Path::new("")),
      Some(Component::ParentDir) => return Err(invalid(format!("parent traversal ('..') disallowed in missing directory suffix: {}", path.display()))),
      None | Some(Component::RootDir | Component::Prefix(_)) => break if cur_path.as_os_str().is_empty() { Path::new(".") } else { cur_path },
    }
    let probe = if cur_path.as_os_str().is_empty() { Path::new(".") } else { cur_path };
    match std::fs::symlink_metadata(probe) {
      Ok(_) => break probe,
      Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
      Err(e) => return Err(e),
    }
  };
  let anchor = CapDir::open_ambient_dir(&std::fs::canonicalize(anchor_path)?, ambient_authority())?;
  missing.reverse();
  walk_dirs(anchor, &missing, Some(mode))
}
