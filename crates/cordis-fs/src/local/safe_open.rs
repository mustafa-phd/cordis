//! `cap-std`-backed atomic symlink-safe file and directory open helpers.
use super::confine::parent_dir_or_dot;
#[cfg(unix)]
pub use cordis_integrity::safe_open::CapMetadataExt;
pub(super) use cordis_integrity::safe_open::open_dir_step;
pub use cordis_integrity::safe_open::{CapDir, SafeOpenOptions};
use cordis_integrity::safe_open::{open_ambient_dir, open_leaf_nofollow_in_dir, split_anchor_comps, walk_dirs_nofollow};
use std::{
  ffi::OsStr,
  fs::File,
  io,
  path::{Component, Path, PathBuf},
};

fn inv(msg: impl Into<String>) -> io::Error {
  io::Error::new(io::ErrorKind::InvalidInput, msg.into())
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
fn open_leaf_from(anchor: &CapDir, comps: &[&OsStr], path: &Path, opts: SafeOpenOptions) -> io::Result<File> {
  let (&leaf, parents) = comps.split_last().ok_or_else(|| inv(format!("path {} has no file name", path.display())))?;
  match parents.split_first() {
    None => open_leaf_nofollow_in_dir(anchor, leaf, opts),
    Some((&first, rest)) => open_leaf_nofollow_in_dir(&walk_dirs_nofollow(open_dir_step(anchor, first, false)?, rest, None)?, leaf, opts),
  }
}
fn open_ambient(path: &Path, create: Option<Option<u32>>) -> io::Result<CapDir> {
  let (base, comps) = split_anchor_comps(path, false, "directory path cannot be empty")?;
  walk_dirs_nofollow(open_ambient_dir(&base)?, &comps, create)
}
pub fn open_dir_nofollow(path: &Path) -> io::Result<CapDir> {
  open_ambient(path, None)
}
pub fn create_dir_all_nofollow(path: &Path, mode: Option<u32>) -> io::Result<CapDir> {
  open_ambient(path, Some(mode))
}
pub fn open_file_nofollow(path: &Path, opts: SafeOpenOptions) -> io::Result<File> {
  require_file_path(path, false)?;
  let (base, comps) = split_anchor_comps(path, false, "path cannot be empty")?;
  open_leaf_from(&open_ambient_dir(&base)?, &comps, path, opts)
}
pub fn open_file_nofollow_in(base_dir: &Path, rel_path: &Path, opts: SafeOpenOptions) -> io::Result<File> {
  open_file_nofollow_in_dir(&open_dir_nofollow(base_dir)?, rel_path, opts)
}
pub fn open_file_nofollow_in_dir(anchor: &CapDir, rel_path: &Path, opts: SafeOpenOptions) -> io::Result<File> {
  require_file_path(rel_path, true)?;
  open_leaf_from(anchor, &split_anchor_comps(rel_path, false, "path cannot be empty")?.1, rel_path, opts)
}
pub fn open_file_leaf_nofollow(path: &Path, opts: SafeOpenOptions) -> io::Result<File> {
  require_file_path(path, false)?;
  let leaf = path.file_name().ok_or_else(|| inv(format!("path {} has no file name", path.display())))?;
  open_leaf_nofollow_in_dir(&open_ambient_dir(parent_dir_or_dot(path))?, leaf, opts)
}
pub fn open_dir_leaf_nofollow(path: &Path) -> io::Result<CapDir> {
  if path.as_os_str().is_empty() {
    return Err(inv("directory path cannot be empty"));
  }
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
  if path.as_os_str().is_empty() {
    return Err(inv("directory path cannot be empty"));
  }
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
  walk_dirs_nofollow(dir, &missing, Some(mode)).map_err(|e| {
    #[cfg(unix)]
    if e.raw_os_error() == Some(libc::ELOOP) {
      return inv(format!("symlink directory rejected: {}", path.display()));
    }
    e
  })
}
