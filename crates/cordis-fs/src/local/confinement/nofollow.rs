//! Path confinement helpers, bounded reads, and `O_NOFOLLOW` open/create primitives.

use super::target::CapHandle;
use cordis_integrity::fs_confinement::{
  BoundedReadError, CapDir, SafeOpenOptions, is_eloop, open_ambient_dir, open_ambient_nofollow, open_dir_step, open_leaf_nofollow_in_dir, read_bounded_file_into, split_anchor_comps, sync_dir,
  walk_dirs_nofollow, walk_dirs_nofollow_ref,
};
use std::{
  ffi::OsStr,
  fs::File,
  io::{self, ErrorKind},
  path::{Component, Path, PathBuf},
};

#[derive(Debug)]
pub enum ConfineError {
  BaseIo(io::Error),
  TargetIo(io::Error),
  Escapes,
}

pub fn normalize_confined_rel_path(path: &Path) -> Option<PathBuf> {
  path.components().try_fold(PathBuf::new(), |mut norm, c| match c {
    Component::Normal(s) => (norm.push(s), Some(norm)).1,
    Component::CurDir => Some(norm),
    Component::ParentDir => norm.pop().then_some(norm),
    Component::RootDir | Component::Prefix(_) => None,
  })
}

pub fn has_traversal_or_abs(path: &Path) -> bool {
  path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
}

pub fn canonicalize_under_canon_root(canon_base: &Path, target: &Path, allow_equal: bool) -> Result<PathBuf, ConfineError> {
  let resolved = std::fs::canonicalize(target).map_err(ConfineError::TargetIo)?;
  (resolved.starts_with(canon_base) && (allow_equal || resolved != canon_base)).then_some(resolved).ok_or(ConfineError::Escapes)
}

pub fn canonicalize_confined(base: &Path, target: &Path, allow_equal: bool) -> Result<PathBuf, ConfineError> {
  canonicalize_under_canon_root(&std::fs::canonicalize(base).map_err(ConfineError::BaseIo)?, target, allow_equal)
}

pub fn canonicalize_best_effort(path: &Path) -> Option<PathBuf> {
  let norm = |p: &Path| -> PathBuf { p.components().filter(|c| !matches!(c, Component::CurDir)).collect() };
  if let Ok(canon) = std::fs::canonicalize(path) {
    return Some(norm(&canon));
  }
  let (normalized, mut missing) = (norm(path), Vec::new());
  let mut cur = normalized.as_path();
  while let Some(parent) = cur.parent().filter(|p| *p != cur && !p.as_os_str().is_empty()) {
    (!std::fs::symlink_metadata(cur).is_ok_and(|m| m.file_type().is_symlink())).then_some(())?;
    missing.push(cur.file_name()?);
    if let Ok(mut canon) = std::fs::canonicalize(parent) {
      missing.into_iter().rev().for_each(|comp| canon.push(comp));
      return Some(norm(&canon));
    }
    cur = parent;
  }
  None
}

pub fn non_empty_parent(path: &Path) -> Option<&Path> {
  path.parent().filter(|p| !p.as_os_str().is_empty())
}

pub(super) fn dir_or_dot(path: &Path) -> &Path {
  if path.as_os_str().is_empty() { Path::new(".") } else { path }
}

pub fn parent_dir_or_dot(path: &Path) -> &Path {
  non_empty_parent(path).unwrap_or_else(|| Path::new("."))
}

pub fn resolve_relative_path(base: &Path, path: impl AsRef<Path>) -> PathBuf {
  let p = path.as_ref();
  if p.is_absolute() { p.to_path_buf() } else { base.join(p) }
}

pub fn ensure_parent(p: &Path) -> Result<(), String> {
  non_empty_parent(p).map_or(Ok(()), |par| std::fs::create_dir_all(par).map_err(|e| format!("failed to create directory {}: {e}", par.display())))
}

fn read_bounded_file(file: File, display_path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
  let mut buf = Vec::new();
  read_bounded_file_into(file, max_bytes, &mut buf).map(|()| buf).map_err(|e| match e {
    BoundedReadError::Io(io) => io,
    BoundedReadError::TooLarge(_) => io::Error::new(ErrorKind::InvalidData, format!("file {} exceeds maximum allowed size ({max_bytes} bytes)", display_path.display())),
  })
}

fn read_bounded_str(file: File, display_path: &Path, max_bytes: usize) -> io::Result<String> {
  String::from_utf8(read_bounded_file(file, display_path, max_bytes)?).map_err(|_| io::Error::new(ErrorKind::InvalidData, format!("file {} is not valid UTF-8", display_path.display())))
}

pub fn read_bounded_string_in_dir(anchor: &CapDir, rel_path: &Path, display_path: &Path, max_bytes: usize) -> io::Result<String> {
  read_bounded_str(open_file_nofollow_in_dir(anchor, rel_path, SafeOpenOptions::read_only())?, display_path, max_bytes)
}

pub fn read_bounded_bytes(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
  read_bounded_file(open_file_leaf_nofollow(path, SafeOpenOptions::read_only())?, path, max_bytes)
}

pub fn read_bounded_string_display(target: &Path, display_path: &Path, max_bytes: usize) -> io::Result<String> {
  read_bounded_str(open_file_leaf_nofollow(target, SafeOpenOptions::read_only())?, display_path, max_bytes)
}

pub fn read_bounded_string(path: &Path, max_bytes: usize) -> io::Result<String> {
  read_bounded_string_display(path, path, max_bytes)
}

pub fn read_bounded_string_nofollow(path: &Path, max_bytes: usize) -> io::Result<String> {
  read_bounded_str(open_file_nofollow(path, SafeOpenOptions::read_only())?, path, max_bytes)
}

async fn spawn_bounded<T: Send + 'static>(path: &Path, max_bytes: usize, f: fn(&Path, usize) -> io::Result<T>) -> io::Result<T> {
  let p = path.to_path_buf();
  tokio::task::spawn_blocking(move || f(&p, max_bytes)).await.map_err(io::Error::other)?
}

pub async fn read_bounded_bytes_async(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
  spawn_bounded(path, max_bytes, read_bounded_bytes).await
}

pub async fn read_bounded_string_async(path: &Path, max_bytes: usize) -> io::Result<String> {
  spawn_bounded(path, max_bytes, read_bounded_string).await
}

fn inv_io(msg: impl Into<String>) -> io::Error {
  io::Error::new(ErrorKind::InvalidInput, msg.into())
}

fn reject_parent_dir(path: &Path) -> io::Result<()> {
  if path.components().any(|c| matches!(c, Component::ParentDir)) {
    return Err(inv_io(format!("parent traversal ('..') disallowed: {}", path.display())));
  }
  Ok(())
}

fn require_file_path(path: &Path, rel_only: bool) -> io::Result<()> {
  if rel_only && path.is_absolute() {
    return Err(inv_io(format!("relative path required, got {}", path.display())));
  }
  let b = path.as_os_str().as_encoded_bytes();
  let bad =
    b.is_empty() || b == b"." || b == b".." || b.ends_with(b"/") || b.ends_with(b"/.") || b.ends_with(b"/..") || (cfg!(windows) && (b.ends_with(b"\\") || b.ends_with(b"\\.") || b.ends_with(b"\\..")));
  if bad { Err(inv_io(format!("path {} has no file name", path.display()))) } else { Ok(()) }
}

fn open_leaf_from(anchor: &CapDir, comps: &[&OsStr], path: &Path, opts: SafeOpenOptions) -> io::Result<File> {
  let (&leaf, parents) = comps.split_last().ok_or_else(|| inv_io(format!("path {} has no file name", path.display())))?;
  let dir = walk_dirs_nofollow_ref(anchor, parents, None)?;
  open_leaf_nofollow_in_dir(dir.as_ref().unwrap_or(anchor), leaf, opts)
}

pub fn open_dir_nofollow(path: &Path) -> io::Result<CapDir> {
  open_ambient_nofollow(path, false, None)
}

pub fn create_dir_all_nofollow(path: &Path, mode: Option<u32>) -> io::Result<CapDir> {
  open_ambient_nofollow(path, false, Some(mode))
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

/// Opens a regular file using ambient resolution for ancestor components (allowing
/// symlinked ancestors and interior `..` for unconfined callers) while enforcing
/// `O_NOFOLLOW` on the leaf and rejecting trailing `.`/`..` via `require_file_path`.
pub fn open_file_leaf_nofollow(path: &Path, opts: SafeOpenOptions) -> io::Result<File> {
  require_file_path(path, false)?;
  let leaf = path.file_name().ok_or_else(|| inv_io(format!("path {} has no file name", path.display())))?;
  open_leaf_nofollow_in_dir(&open_ambient_dir(parent_dir_or_dot(path))?, leaf, opts)
}

pub fn open_dir_leaf_nofollow(path: &Path) -> io::Result<CapDir> {
  if path.as_os_str().is_empty() {
    return Err(inv_io("directory path cannot be empty"));
  }
  reject_parent_dir(path)?;
  let Some(leaf) = path.file_name() else { return open_dir_nofollow(path) };
  open_dir_step(&open_ambient_dir(parent_dir_or_dot(path))?, leaf, false)
}

pub fn is_symlink_io_error(err: &io::Error, anchor: &CapDir, rel: &Path) -> bool {
  if err.kind() == ErrorKind::InvalidInput && err.to_string().contains("symlink") {
    return true;
  }
  let mut prefix = PathBuf::new();
  rel.components().any(|c| {
    matches!(c, Component::Normal(s) if {
      prefix.push(s);
      anchor.symlink_metadata(&prefix).is_ok_and(|m| m.file_type().is_symlink())
    })
  })
}

pub fn create_dir_all_leaf_nofollow(path: &Path, mode: Option<u32>) -> io::Result<CapDir> {
  if path.as_os_str().is_empty() {
    return Err(inv_io("directory path cannot be empty"));
  }
  reject_parent_dir(path)?;
  let norm: PathBuf = path.components().collect();
  if !matches!(norm.components().next_back(), Some(Component::Normal(_))) {
    return open_ambient_dir(&norm);
  }
  let open = |p: &Path| open_ambient_dir(dir_or_dot(p));
  let (mut cur, mut missing) = (norm.as_path(), Vec::new());
  let dir = loop {
    match cur.components().next_back() {
      Some(Component::Normal(name)) => (missing.push(name), cur = cur.parent().unwrap_or_else(|| Path::new(""))).0,
      Some(Component::CurDir) => cur = cur.parent().unwrap_or_else(|| Path::new("")),
      Some(Component::ParentDir) => return Err(inv_io(format!("parent traversal ('..') disallowed: {}", path.display()))),
      None | Some(Component::RootDir | Component::Prefix(_)) => break open(cur)?,
    }
    match open(cur) {
      Ok(d) => break d,
      Err(e) if e.kind() == ErrorKind::NotFound => continue,
      Err(e) => return Err(e),
    }
  };
  missing.reverse();
  walk_dirs_nofollow(dir, &missing, Some(mode)).map_err(|e| if is_eloop(&e) { inv_io(format!("symlink directory rejected: {}", path.display())) } else { e })
}

pub fn write_file_atomic_nofollow(path: &Path, bytes: &[u8], mode: u32, label: &str, force: bool) -> Result<(), String> {
  let leaf = path.file_name().ok_or_else(|| format!("create {label}: path {} has no file name", path.display()))?;
  let parent_dir = create_dir_all_leaf_nofollow(parent_dir_or_dot(path), None).map_err(|e| format!("create parent dir for {label}: {e}"))?;
  let check_target = |dir: &CapDir| -> Result<(), String> {
    let refuse = |what| format!("refusing to overwrite {what} {label} {}", path.display());
    match dir.symlink_metadata(leaf) {
      Ok(m) if m.file_type().is_symlink() => Err(refuse("symlink")),
      Ok(m) if m.is_dir() => Err(refuse("directory")),
      Ok(_) if !force => Err(format!("{} without --force", refuse("existing"))),
      Ok(_) => Ok(()),
      Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
      Err(e) => Err(format!("inspect {label}: {e}")),
    }
  };
  check_target(&parent_dir)?;
  let (mut gf, guard) = super::super::atomic::alloc_temp_file(CapHandle::Owned(parent_dir), leaf, Some(mode), true).map_err(|e| format!("create temp {label}: {e}"))?;
  super::super::atomic::flush_file(&mut gf.file, bytes, true).map_err(|e| format!("write {label}: {e}"))?;
  drop(gf);
  if !force {
    match guard.commit(leaf, true) {
      Ok(()) => return sync_dir(guard.parent()).map_err(|e| format!("sync parent dir for {label}: {e}")),
      Err(e) if e.kind() == ErrorKind::AlreadyExists => return Err(format!("refusing to overwrite existing {label} {} without --force", path.display())),
      Err(e) if e.kind() != ErrorKind::Unsupported => return Err(format!("replace {label}: {e}")),
      Err(_) => {}
    }
  }
  check_target(guard.parent())?;
  guard.commit(leaf, false).map_err(|e| format!("replace {label}: {e}"))?;
  sync_dir(guard.parent()).map_err(|e| format!("sync parent dir for {label}: {e}"))
}
