use std::io;
use std::path::{Component, Path, PathBuf};

#[derive(Debug)]
pub enum ConfineError {
  BaseIo(io::Error),
  TargetIo(io::Error),
  Escapes,
}

pub fn normalize_confined_rel_path(path: &Path) -> Option<PathBuf> {
  let mut norm = PathBuf::new();
  for c in path.components() {
    match c {
      Component::Normal(s) => norm.push(s),
      Component::CurDir => {}
      Component::ParentDir => {
        norm.pop().then_some(())?;
      }
      Component::RootDir | Component::Prefix(_) => return None,
    }
  }
  Some(norm)
}
pub fn has_traversal_or_abs(path: &Path) -> bool {
  path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
}
pub fn canonicalize_under_canon_root(canon_base: &Path, target: &Path, allow_equal: bool) -> Result<PathBuf, ConfineError> {
  let resolved = std::fs::canonicalize(target).map_err(ConfineError::TargetIo)?;
  if !resolved.starts_with(canon_base) || (!allow_equal && resolved == canon_base) {
    return Err(ConfineError::Escapes);
  }
  Ok(resolved)
}
pub fn canonicalize_confined(base: &Path, target: &Path, allow_equal: bool) -> Result<PathBuf, ConfineError> {
  canonicalize_under_canon_root(&std::fs::canonicalize(base).map_err(ConfineError::BaseIo)?, target, allow_equal)
}
pub fn non_empty_parent(path: &Path) -> Option<&Path> {
  path.parent().filter(|p| !p.as_os_str().is_empty())
}
pub fn parent_dir_or_dot(path: &Path) -> &Path {
  non_empty_parent(path).unwrap_or_else(|| Path::new("."))
}
pub fn resolve_relative_path(base: &Path, path: impl AsRef<Path>) -> PathBuf {
  let p = path.as_ref();
  if p.is_absolute() { p.to_path_buf() } else { base.join(p) }
}
pub fn ensure_parent(p: &Path) -> Result<(), String> {
  match non_empty_parent(p) {
    Some(par) => std::fs::create_dir_all(par).map_err(|e| format!("failed to create directory {}: {e}", par.display())),
    None => Ok(()),
  }
}
fn read_bounded_file(file: std::fs::File, display_path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
  let mut buf = Vec::new();
  cordis_integrity::safe_open::read_bounded_file_into(file, max_bytes, &mut buf).map_err(|e| match e {
    cordis_integrity::safe_open::BoundedReadError::Io(io) => io,
    cordis_integrity::safe_open::BoundedReadError::TooLarge(_) => {
      io::Error::new(io::ErrorKind::InvalidData, format!("file {} exceeds maximum allowed size ({max_bytes} bytes)", display_path.display()))
    }
  })?;
  Ok(buf)
}
fn read_bounded_str(file: std::fs::File, display_path: &Path, max_bytes: usize) -> io::Result<String> {
  String::from_utf8(read_bounded_file(file, display_path, max_bytes)?).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, format!("file {} is not valid UTF-8", display_path.display())))
}
pub fn read_bounded_string_in_dir(anchor: &super::safe_open::CapDir, rel_path: &Path, display_path: &Path, max_bytes: usize) -> io::Result<String> {
  read_bounded_str(super::safe_open::open_file_nofollow_in_dir(anchor, rel_path, super::safe_open::SafeOpenOptions::read_only())?, display_path, max_bytes)
}
pub fn read_bounded_bytes(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
  read_bounded_file(super::safe_open::open_file_leaf_nofollow(path, super::safe_open::SafeOpenOptions::read_only())?, path, max_bytes)
}
pub fn read_bounded_string_display(target: &Path, display_path: &Path, max_bytes: usize) -> io::Result<String> {
  read_bounded_str(super::safe_open::open_file_leaf_nofollow(target, super::safe_open::SafeOpenOptions::read_only())?, display_path, max_bytes)
}
pub fn read_bounded_string(path: &Path, max_bytes: usize) -> io::Result<String> {
  read_bounded_string_display(path, path, max_bytes)
}
pub fn read_bounded_string_nofollow(path: &Path, max_bytes: usize) -> io::Result<String> {
  read_bounded_str(super::safe_open::open_file_nofollow(path, super::safe_open::SafeOpenOptions::read_only())?, path, max_bytes)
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
