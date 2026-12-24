//! Native-only `cap-std` atomic symlink-safe directory and file open helpers.

pub use cap_std::fs::Dir as CapDir;
#[cfg(any(unix, windows))]
use cap_std::fs::OpenOptionsExt as _;
use cap_std::{ambient_authority, fs::OpenOptions as CapOpenOptions};
use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::path::{Component, Path, PathBuf};

#[cfg(windows)]
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;
#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

pub enum PathTarget {
  File(File),
  Dir(CapDir),
}

fn invalid(msg: impl Into<String>) -> io::Error {
  io::Error::new(io::ErrorKind::InvalidInput, msg.into())
}

fn symlink_err(name: &OsStr) -> io::Error {
  invalid(format!("path {} must not be a symlink", Path::new(name).display()))
}

fn is_symlink_open_err(dir: &CapDir, name: &OsStr, err: &io::Error) -> bool {
  #[cfg(unix)]
  if err.raw_os_error() == Some(libc::ELOOP) {
    return true;
  }
  err.kind() != io::ErrorKind::NotFound && dir.symlink_metadata(name).is_ok_and(|m| m.file_type().is_symlink())
}

fn ensure_supported() -> io::Result<()> {
  if cfg!(any(unix, windows)) { Ok(()) } else { Err(io::Error::new(io::ErrorKind::Unsupported, "atomic symlink-safe open unsupported")) }
}

fn split_base_and_steps(path: &Path, allow_temp_prefix: bool) -> (PathBuf, Vec<Option<&OsStr>>) {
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
  let mut steps = Vec::new();
  for c in rest.components() {
    match c {
      Component::Prefix(p) => base.push(p.as_os_str()),
      Component::RootDir => base.push(c.as_os_str()),
      Component::CurDir => {}
      Component::Normal(s) => steps.push(Some(s)),
      Component::ParentDir => steps.push(None),
    }
  }
  if base.as_os_str().is_empty() {
    base.push(".");
  }
  (base, steps)
}

fn open_nofollow_in_dir(dir: &CapDir, name: &OsStr, opts: &mut CapOpenOptions, dir_only: bool, allow_dir: bool) -> io::Result<(File, std::fs::Metadata)> {
  ensure_supported()?;
  let _ = (dir_only, allow_dir);
  #[cfg(unix)]
  opts.custom_flags(libc::O_NOFOLLOW | if dir_only { libc::O_DIRECTORY } else { libc::O_NONBLOCK });
  #[cfg(windows)]
  opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | if dir_only || allow_dir { FILE_FLAG_BACKUP_SEMANTICS } else { 0 });
  let f = dir.open_with(name, opts).map_err(|e| if is_symlink_open_err(dir, name, &e) { symlink_err(name) } else { e })?.into_std();
  let meta = f.metadata()?;
  if meta.file_type().is_symlink() {
    return Err(symlink_err(name));
  }
  Ok((f, meta))
}

fn open_dir_step(dir: &CapDir, name: &OsStr) -> io::Result<CapDir> {
  let mut opts = CapOpenOptions::new();
  opts.read(true);
  let (f, meta) = open_nofollow_in_dir(dir, name, &mut opts, true, true)?;
  if !meta.is_dir() {
    return Err(invalid(format!("not a directory: {}", Path::new(name).display())));
  }
  Ok(CapDir::from_std_file(f))
}

fn walk_dirs(mut cur: CapDir, steps: &[Option<&OsStr>], path: &Path, create: bool) -> io::Result<CapDir> {
  for &step in steps {
    let comp = step.ok_or_else(|| invalid(format!("parent traversal ('..') disallowed: {}", path.display())))?;
    cur = match open_dir_step(&cur, comp) {
      Ok(next) => next,
      Err(e) if create && e.kind() == io::ErrorKind::NotFound => {
        if let Err(ce) = cur.create_dir(comp)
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

fn open_anchor<'a>(path: &'a Path, allow_temp_prefix: bool, empty_msg: &str) -> io::Result<(CapDir, Vec<Option<&'a OsStr>>)> {
  if path.as_os_str().is_empty() {
    return Err(invalid(empty_msg));
  }
  let (base, steps) = split_base_and_steps(path, allow_temp_prefix);
  Ok((CapDir::open_ambient_dir(&base, ambient_authority())?, steps))
}

/// Opens or creates a directory without following symlink components.
pub fn create_dir_all_nofollow(path: &Path, allow_temp_prefix: bool) -> io::Result<CapDir> {
  let (anchor, steps) = open_anchor(path, allow_temp_prefix, "directory path cannot be empty")?;
  walk_dirs(anchor, &steps, path, true)
}

/// Opens a regular file inside a pinned [`CapDir`] with `O_NOFOLLOW | O_NONBLOCK` (Unix)
/// or `FILE_FLAG_OPEN_REPARSE_POINT` (Windows).
pub fn open_regular_file_in_dir(dir: &CapDir, name: &OsStr, append_create: bool) -> io::Result<File> {
  let mut opts = CapOpenOptions::new();
  if append_create {
    opts.create(true).append(true);
  } else {
    opts.read(true);
  }
  let (file, meta) = open_nofollow_in_dir(dir, name, &mut opts, false, false).map_err(|e| {
    if e.kind() != io::ErrorKind::InvalidInput && dir.symlink_metadata(name).is_ok_and(|m| !m.is_file()) { invalid(format!("path {} is not a regular file", Path::new(name).display())) } else { e }
  })?;
  if !meta.is_file() {
    return Err(invalid(format!("path {} is not a regular file", Path::new(name).display())));
  }
  Ok(file)
}

pub fn has_trailing_separator(path: &Path) -> bool {
  let raw = path.as_os_str().as_encoded_bytes();
  raw.ends_with(b"/") || (cfg!(windows) && raw.ends_with(b"\\"))
}

/// Atomically opens a regular file or directory without following symlinks in any component.
pub fn open_path_nofollow(path: &Path) -> io::Result<PathTarget> {
  ensure_supported()?;
  let (anchor, steps) = open_anchor(path, true, "path cannot be empty")?;
  let Some((&last, parents)) = steps.split_last() else {
    return Ok(PathTarget::Dir(anchor));
  };
  let parent_dir = walk_dirs(anchor, parents, path, false)?;
  let leaf = last.ok_or_else(|| invalid(format!("parent traversal ('..') disallowed: {}", path.display())))?;
  if has_trailing_separator(path) {
    return Ok(PathTarget::Dir(open_dir_step(&parent_dir, leaf)?));
  }
  let mut opts = CapOpenOptions::new();
  opts.read(true);
  let (file, meta) = open_nofollow_in_dir(&parent_dir, leaf, &mut opts, false, true)?;
  if meta.is_file() {
    Ok(PathTarget::File(file))
  } else if meta.is_dir() {
    Ok(PathTarget::Dir(CapDir::from_std_file(file)))
  } else {
    Err(io::Error::new(io::ErrorKind::InvalidData, format!("path {} is neither a regular file nor a directory", path.display())))
  }
}
