use crate::{
  EntryType, FsError, FsErrorCode, FsResult, Stats,
  error::{ensure, fserr},
  path::ensure_trailing_slash,
};
#[cfg(unix)]
use cap_std::fs::MetadataExt as CapMetadataExt;
use cap_std::fs::{Dir as CapDir, Metadata as CapMetadata};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::{
  ffi::OsStr,
  fs::Metadata,
  io::{self, ErrorKind},
  path::{Path, PathBuf},
  time::{SystemTime, UNIX_EPOCH},
};
use url::Url;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Op {
  Read,
  Mut,
  DirMut,
  Other,
}

pub(super) fn is_eloop(err: &io::Error) -> bool {
  #[cfg(unix)]
  {
    err.raw_os_error() == Some(libc::ELOOP)
  }
  #[cfg(not(unix))]
  {
    let _ = err;
    false
  }
}
pub(super) fn classify_io(err: &io::Error, op: Op) -> FsErrorCode {
  use {ErrorKind as K, FsErrorCode as C};
  #[cfg(windows)]
  match err.raw_os_error() {
    Some(5) if matches!(op, Op::Mut | Op::DirMut) => return C::Busy,
    Some(32 | 33) => return C::Busy,
    Some(17) => return C::CrossesDevices,
    Some(145) => return C::DirectoryNotEmpty,
    Some(1921 | 206) => return C::InvalidPath,
    _ => {}
  }
  if is_eloop(err) {
    return C::InvalidPath;
  }
  match err.kind() {
    K::NotFound => C::NotFound,
    K::AlreadyExists => {
      if op == Op::DirMut {
        C::DirectoryNotEmpty
      } else {
        C::AlreadyExists
      }
    }
    K::NotADirectory => C::NotADirectory,
    K::IsADirectory => C::IsADirectory,
    K::DirectoryNotEmpty => C::DirectoryNotEmpty,
    K::PermissionDenied if cfg!(windows) && matches!(op, Op::Mut | Op::DirMut) => C::Busy,
    K::PermissionDenied | K::ReadOnlyFilesystem => C::PermissionDenied,
    K::ResourceBusy => C::Busy,
    K::CrossesDevices => C::CrossesDevices,
    K::InvalidFilename => C::InvalidPath,
    K::Unsupported => C::NotSupported,
    _ => C::Unknown,
  }
}
pub(super) fn io_err(err: io::Error, url: &Url, op: Op) -> FsError {
  fserr(classify_io(&err, op), url, err.to_string()).with_cause(err)
}
pub(super) fn is_escape_err(e: &io::Error) -> bool {
  e.kind() == ErrorKind::CrossesDevices || is_eloop(e) || (e.kind() == ErrorKind::PermissionDenied && e.raw_os_error().is_none()) || (cfg!(windows) && e.kind() == ErrorKind::InvalidInput)
}
pub(super) fn denied(u: &Url, msg: &str) -> FsError {
  fserr(FsErrorCode::InterceptDenied, u, msg)
}
pub(super) fn not_dir(u: &Url) -> FsError {
  fserr(FsErrorCode::NotADirectory, u, "expected dir")
}
pub(super) fn is_dir_err(u: &Url) -> FsError {
  fserr(FsErrorCode::IsADirectory, u, "is a directory")
}
pub(super) fn inv(u: &Url, msg: &str) -> FsError {
  fserr(FsErrorCode::InvalidPath, u, msg)
}
pub(super) fn mismatch(u: &Url, exp: &str, found: &str) -> FsError {
  fserr(FsErrorCode::VersionMismatch, u, format!("version mismatch: expected {exp:?}, found {found}"))
}
pub(super) fn err_for(conf: bool, e: io::Error, u: &Url, op: Op) -> FsError {
  if conf && is_escape_err(&e) { denied(u, "confinement blocked").with_cause(e) } else { io_err(e, u, op) }
}
pub(super) fn map_open_err(e: io::Error, u: &Url, op: Op, im: Option<&str>, conf: bool) -> FsError {
  match (im, e.kind()) {
    _ if conf && is_escape_err(&e) => denied(u, "confinement blocked").with_cause(e),
    (Some(exp), ErrorKind::NotFound) => mismatch(u, exp, "no entry").with_cause(e),
    (Some(exp), ErrorKind::IsADirectory) => mismatch(u, exp, "a directory").with_cause(e),
    _ => io_err(e, u, op),
  }
}
pub(super) fn has_trailing_sep(s: &str) -> bool {
  s.ends_with('/') || (cfg!(windows) && s.ends_with('\\'))
}
pub(super) fn to_path(url: &Url) -> FsResult<(PathBuf, bool)> {
  ensure(url.scheme() == "file", || inv(url, "expected file URL"))?;
  let p = url.to_file_path().map_err(|()| inv(url, "invalid file URL"))?;
  let b = p.as_os_str().as_encoded_bytes();
  let trail = (b.ends_with(b"/") || (cfg!(windows) && b.ends_with(b"\\"))) && p.parent().is_some();
  Ok((p, trail))
}
pub(super) fn to_entry(p: &Path) -> std::borrow::Cow<'_, Path> {
  let b = p.as_os_str().as_encoded_bytes();
  if !(b.ends_with(b"/") || (cfg!(windows) && b.ends_with(b"\\"))) {
    return std::borrow::Cow::Borrowed(p);
  }
  let s = p.as_os_str().to_string_lossy();
  let t = if cfg!(windows) { s.trim_end_matches(['/', '\\']) } else { s.trim_end_matches('/') };
  if t.is_empty() || t.len() == s.len() || (cfg!(windows) && t.ends_with(':')) { std::borrow::Cow::Borrowed(p) } else { std::borrow::Cow::Owned(PathBuf::from(t)) }
}
pub(super) fn to_entry_owned(p: PathBuf) -> PathBuf {
  match to_entry(&p) {
    std::borrow::Cow::Borrowed(_) => p,
    std::borrow::Cow::Owned(owned) => owned,
  }
}
pub(super) fn assert_file(trail: bool, u: &Url) -> FsResult<()> {
  if trail { Err(is_dir_err(u)) } else { Ok(()) }
}
pub(super) fn decode_os(s: &OsStr, u: &Url) -> FsResult<String> {
  s.to_str().map(str::to_owned).ok_or_else(|| inv(u, "non-UTF-8 path"))
}
pub(super) fn path_to_url(p: &Path, dir: bool, orig: &Url) -> FsResult<Url> {
  let mut u = (if dir { Url::from_directory_path(p) } else { Url::from_file_path(p) }).map_err(|()| inv(orig, "invalid path"))?;
  if dir {
    ensure_trailing_slash(&mut u);
  }
  Ok(u)
}
pub(super) fn entry_type_of(f: bool, d: bool, s: bool) -> EntryType {
  match (f, d, s) {
    (true, _, _) => EntryType::File,
    (_, true, _) => EntryType::Directory,
    (_, _, true) => EntryType::Symlink,
    _ => EntryType::Other,
  }
}
fn push_hex_u128(buf: &mut Vec<u8>, mut val: u128) {
  const HEX: &[u8; 16] = b"0123456789abcdef";
  if val == 0 {
    buf.push(b'0');
    return;
  }
  let mut tmp = [0u8; 32];
  let mut i = tmp.len();
  while val > 0 {
    i -= 1;
    tmp[i] = HEX[(val & 0xf) as usize];
    val >>= 4;
  }
  buf.extend_from_slice(&tmp[i..]);
}

pub(super) fn version_str(len: u64, modified: Option<SystemTime>, di: Option<(u64, u64)>) -> String {
  let mt = modified.and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos());
  let mut out = Vec::with_capacity(64);
  if let Some((d, i)) = di {
    push_hex_u128(&mut out, u128::from(d));
    out.push(b':');
    push_hex_u128(&mut out, u128::from(i));
    out.push(b':');
  }
  push_hex_u128(&mut out, u128::from(len));
  out.push(b':');
  push_hex_u128(&mut out, mt);
  String::from_utf8(out).unwrap_or_default()
}
pub(super) fn to_version(m: &Metadata) -> String {
  #[cfg(unix)]
  let di = Some((m.dev(), m.ino()));
  #[cfg(not(unix))]
  let di = None;
  version_str(m.len(), m.modified().ok(), di)
}
pub(super) fn cap_to_stats(m: &CapMetadata) -> Stats {
  let ft = m.file_type();
  #[cfg(unix)]
  let (mode, di) = (m.mode() & 0o7777, Some((m.dev(), m.ino())));
  #[cfg(not(unix))]
  let (mode, di) = (if m.permissions().readonly() { 0o444 } else { 0o666 }, None);
  let modified = m.modified().ok().map(cap_std::time::SystemTime::into_std);
  let et = entry_type_of(ft.is_file(), ft.is_dir(), ft.is_symlink());
  let mtime_ms = modified.map_or(0, |t| match t.duration_since(UNIX_EPOCH) {
    Ok(d) => d.as_millis() as i64,
    Err(e) => -(e.duration().as_millis() as i64),
  });
  Stats {
    entry_type: et,
    size: if et == EntryType::File { m.len() } else { 0 },
    mtime_ms,
    mode: Some(mode),
    version: (et == EntryType::File).then(|| version_str(m.len(), modified, di)),
    dev: di.map(|(d, _)| d),
    ino: di.map(|(_, i)| i),
  }
}
pub(super) fn cap_meta(dir: &CapDir, rel: &Path, follow: bool) -> io::Result<CapMetadata> {
  if rel.as_os_str().is_empty() {
    dir.dir_metadata()
  } else if follow {
    dir.metadata(rel)
  } else {
    dir.symlink_metadata(rel)
  }
}

pub(super) fn ms_to_system_time(ms: i64, url: &Url) -> FsResult<SystemTime> {
  let dur = std::time::Duration::from_millis(ms.unsigned_abs());
  (if ms >= 0 { UNIX_EPOCH.checked_add(dur) } else { UNIX_EPOCH.checked_sub(dur) }).ok_or_else(|| inv(url, &format!("timestamp out of range: {ms}")))
}

pub(super) fn dev_ino_of(meta: &Metadata) -> (u64, u64) {
  #[cfg(unix)]
  {
    (meta.dev(), meta.ino())
  }
  #[cfg(not(unix))]
  {
    let _ = meta;
    (0, 0)
  }
}
