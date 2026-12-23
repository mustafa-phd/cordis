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

/// Options controlling how [`open_file_nofollow`] opens a regular file.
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
  pub const fn read_only() -> Self {
    Self { read: true, write: false, append: false, create: false, create_new: false, truncate: false, mode: None }
  }

  pub const fn append_create() -> Self {
    Self { read: false, write: false, append: true, create: true, create_new: false, truncate: false, mode: None }
  }

  pub const fn write_create_new() -> Self {
    Self { read: false, write: true, append: false, create: false, create_new: true, truncate: false, mode: None }
  }

  pub const fn with_mode(mut self, mode: u32) -> Self {
    self.mode = Some(mode);
    self
  }
}

#[cfg(not(any(unix, windows)))]
fn unsupported_target() -> io::Error {
  io::Error::new(io::ErrorKind::Unsupported, "atomic symlink-safe open is not supported on this target")
}

fn split_base_and_components(path: &Path) -> io::Result<(PathBuf, Vec<&OsStr>)> {
  let mut base = PathBuf::new();
  let mut comps = Vec::new();
  for comp in path.components() {
    match comp {
      Component::Prefix(p) => base.push(p.as_os_str()),
      Component::RootDir => base.push(comp.as_os_str()),
      Component::CurDir => {}
      Component::Normal(s) => comps.push(s),
      Component::ParentDir => return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("parent traversal ('..') disallowed in symlink-safe path: {}", path.display()))),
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
    let f = dir.open_with(name, &opts)?;
    Ok(CapDir::from_std_file(f.into_std()))
  }
  #[cfg(windows)]
  {
    let mut opts = CapOpenOptions::new();
    opts.read(true).custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT);
    let f = dir.open_with(name, &opts)?;
    let meta = f.metadata()?;
    if meta.file_type().is_symlink() {
      return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("symlink directory component rejected: {}", Path::new(name).display())));
    }
    if !meta.is_dir() {
      return Err(io::Error::new(io::ErrorKind::NotADirectory, format!("path component is not a directory: {}", Path::new(name).display())));
    }
    Ok(CapDir::from_std_file(f.into_std()))
  }
  #[cfg(not(any(unix, windows)))]
  {
    let _ = (dir, name);
    Err(unsupported_target())
  }
}

fn open_leaf_in_dir(dir: &CapDir, name: &OsStr, opts: SafeOpenOptions) -> io::Result<File> {
  #[cfg(not(any(unix, windows)))]
  {
    let _ = (dir, name, opts);
    return Err(unsupported_target());
  }
  #[cfg(any(unix, windows))]
  {
    let mut cap_opts = CapOpenOptions::new();
    cap_opts.read(opts.read).write(opts.write).append(opts.append).create(!opts.create_new && opts.create).create_new(opts.create_new).truncate(opts.truncate);
    #[cfg(unix)]
    {
      if let Some(m) = opts.mode {
        cap_opts.mode(m & 0o7777);
      }
      cap_opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    }
    #[cfg(windows)]
    {
      cap_opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let file = dir.open_with(name, &cap_opts)?.into_std();
    let meta = file.metadata()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
      return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("path {} is not a regular file", Path::new(name).display())));
    }
    Ok(file)
  }
}

/// Atomically opens a directory while rejecting symlinks in any parent or leaf component.
pub fn open_dir_nofollow(path: &Path) -> io::Result<CapDir> {
  #[cfg(not(any(unix, windows)))]
  {
    let _ = path;
    return Err(unsupported_target());
  }
  #[cfg(any(unix, windows))]
  {
    let (base, comps) = split_base_and_components(path)?;
    let mut cur = CapDir::open_ambient_dir(&base, ambient_authority())?;
    for comp in comps {
      cur = open_dir_step(&cur, comp)?;
    }
    Ok(cur)
  }
}

/// Creates missing directory components safely without traversing symlinks, returning the opened leaf [`CapDir`].
pub fn create_dir_all_nofollow(path: &Path, mode: Option<u32>) -> io::Result<CapDir> {
  #[cfg(not(any(unix, windows)))]
  {
    let _ = (path, mode);
    return Err(unsupported_target());
  }
  #[cfg(any(unix, windows))]
  {
    let (base, comps) = split_base_and_components(path)?;
    let mut cur = CapDir::open_ambient_dir(&base, ambient_authority())?;
    for comp in comps {
      cur = match open_dir_step(&cur, comp) {
        Ok(next) => next,
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
          #[cfg(unix)]
          {
            use cap_std::fs::DirBuilderExt as _;
            let mut b = cap_std::fs::DirBuilder::new();
            if let Some(m) = mode {
              b.mode(m & 0o7777);
            }
            match cur.create_dir_with(comp, &b) {
              Ok(()) => {}
              Err(ce) if ce.kind() == io::ErrorKind::AlreadyExists => {}
              Err(ce) => return Err(ce),
            }
          }
          #[cfg(not(unix))]
          {
            let _ = mode;
            match cur.create_dir(comp) {
              Ok(()) => {}
              Err(ce) if ce.kind() == io::ErrorKind::AlreadyExists => {}
              Err(ce) => return Err(ce),
            }
          }
          open_dir_step(&cur, comp)?
        }
        Err(e) => return Err(e),
      };
    }
    Ok(cur)
  }
}

/// Atomically opens a regular file while rejecting symlinks in any parent directory component and the leaf.
pub fn open_file_nofollow(path: &Path, opts: SafeOpenOptions) -> io::Result<File> {
  #[cfg(not(any(unix, windows)))]
  {
    let _ = (path, opts);
    return Err(unsupported_target());
  }
  #[cfg(any(unix, windows))]
  {
    let (base, comps) = split_base_and_components(path)?;
    let Some((&leaf, parents)) = comps.split_last() else {
      return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("path {} has no file name", path.display())));
    };
    let mut cur = CapDir::open_ambient_dir(&base, ambient_authority())?;
    for comp in parents {
      cur = open_dir_step(&cur, comp)?;
    }
    open_leaf_in_dir(&cur, leaf, opts)
  }
}

/// Atomically opens a regular file relative to `base_dir`, rejecting symlinks in all relative directory components and the leaf.
pub fn open_file_nofollow_in(base_dir: &Path, rel_path: &Path, opts: SafeOpenOptions) -> io::Result<File> {
  #[cfg(not(any(unix, windows)))]
  {
    let _ = (base_dir, rel_path, opts);
    return Err(unsupported_target());
  }
  #[cfg(any(unix, windows))]
  {
    if rel_path.is_absolute() {
      return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("relative path required, got {}", rel_path.display())));
    }
    let (_, comps) = split_base_and_components(rel_path)?;
    let Some((&leaf, parents)) = comps.split_last() else {
      return Err(io::Error::new(io::ErrorKind::InvalidInput, format!("path {} has no file name", rel_path.display())));
    };
    let mut cur = open_dir_nofollow(base_dir)?;
    for comp in parents {
      cur = open_dir_step(&cur, comp)?;
    }
    open_leaf_in_dir(&cur, leaf, opts)
  }
}
