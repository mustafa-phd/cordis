pub(super) use super::safe_open_prim::{has_trailing_separator, is_eloop};
use crate::{
  EntryType, FsError, FsErrorCode, FsResult, Stats,
  error::{ensure, fserr},
  path::{HEX_LOWER, ensure_trailing_slash},
};
#[cfg(unix)]
use cap_std::fs::MetadataExt as CapMetadataExt;
use cap_std::fs::{Dir as CapDir, Metadata as CapMetadata};
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::{
  borrow::Cow,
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
  has_trailing_separator(Path::new(s))
}
pub(super) fn to_path(url: &Url) -> FsResult<(PathBuf, bool)> {
  ensure(url.scheme() == "file", || inv(url, "expected file URL"))?;
  let p = url.to_file_path().map_err(|()| inv(url, "invalid file URL"))?;
  let trail = has_trailing_separator(&p) && p.parent().is_some();
  Ok((p, trail))
}
pub(super) fn to_path_cow(url: &Url) -> FsResult<(Cow<'_, Path>, bool)> {
  ensure(url.scheme() == "file", || inv(url, "expected file URL"))?;
  #[cfg(unix)]
  {
    let path_str = url.path();
    if path_str.starts_with('/') && url.host_str().is_none_or(|h| h.is_empty() || h == "localhost") && !path_str.as_bytes().contains(&b'%') {
      let trail = path_str.len() > 1 && path_str.as_bytes()[path_str.len() - 1] == b'/';
      return Ok((Cow::Borrowed(Path::new(path_str)), trail));
    }
  }
  let (p, trail) = to_path(url)?;
  Ok((Cow::Owned(p), trail))
}
pub(super) fn to_entry(p: &Path) -> std::borrow::Cow<'_, Path> {
  if !has_trailing_separator(p) {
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
pub(super) fn join_rel_to_url(base_url: Option<&Url>, canon_root: &Path, rel: &Path, dir: bool, orig: &Url) -> FsResult<Url> {
  #[cfg(unix)]
  if let Some(base) = base_url {
    if rel.as_os_str().is_empty() {
      let mut u = base.clone();
      if !dir && u.path().len() > 1 && u.path().ends_with('/') {
        let trimmed = u.path().trim_end_matches('/').to_owned();
        u.set_path(&trimmed);
      }
      return Ok(u);
    }
    if let Some(rs) = rel.to_str()
      && rs.as_bytes().iter().all(|&b| b > 0x20 && !matches!(b, b'%' | b'?' | b'#' | b'\\') && b < 0x80)
    {
      let bp = base.path().trim_end_matches('/');
      let total = bp.len() + 1 + rs.len() + usize::from(dir);
      if total <= 512 {
        let mut buf = [0u8; 512];
        buf[..bp.len()].copy_from_slice(bp.as_bytes());
        buf[bp.len()] = b'/';
        buf[bp.len() + 1..bp.len() + 1 + rs.len()].copy_from_slice(rs.as_bytes());
        if dir {
          buf[total - 1] = b'/';
        }
        if let Ok(p) = std::str::from_utf8(&buf[..total]) {
          let mut out = base.clone();
          out.set_path(p);
          return Ok(out);
        }
      }
    }
  }
  #[cfg(not(unix))]
  let _ = base_url;
  path_to_url(&canon_root.join(rel), dir, orig)
}
pub(super) fn entry_type_of(f: bool, d: bool, s: bool) -> EntryType {
  match (f, d, s) {
    (true, _, _) => EntryType::File,
    (_, true, _) => EntryType::Directory,
    (_, _, true) => EntryType::Symlink,
    _ => EntryType::Other,
  }
}
fn push_hex_u128(buf: &mut [u8], pos: &mut usize, mut v: u128) {
  let start = *pos;
  loop {
    buf[*pos] = HEX_LOWER[(v & 0xf) as usize];
    *pos += 1;
    v >>= 4;
    if v == 0 {
      break;
    }
  }
  buf[start..*pos].reverse();
}
fn version_str_nanos(len: u64, mt: u128, di: Option<(u64, u64)>) -> String {
  let mut buf = [0u8; 96];
  let mut pos = 0usize;
  if let Some((d, i)) = di {
    push_hex_u128(&mut buf, &mut pos, d as u128);
    buf[pos] = b':';
    pos += 1;
    push_hex_u128(&mut buf, &mut pos, i as u128);
    buf[pos] = b':';
    pos += 1;
  }
  push_hex_u128(&mut buf, &mut pos, len as u128);
  buf[pos] = b':';
  pos += 1;
  push_hex_u128(&mut buf, &mut pos, mt);
  std::str::from_utf8(&buf[..pos]).map_or_else(|_| format!("{len:x}:{mt:x}"), str::to_owned)
}
#[cfg(not(unix))]
pub(super) fn version_str(len: u64, modified: Option<SystemTime>, di: Option<(u64, u64)>) -> String {
  let mt = modified.and_then(|t| t.duration_since(UNIX_EPOCH).ok()).map_or(0, |d| d.as_nanos());
  version_str_nanos(len, mt, di)
}
#[cfg(unix)]
#[inline]
fn unix_ts_to_ms(sec: i64, nsec: i64) -> i64 {
  if sec >= 0 {
    sec.saturating_mul(1000).saturating_add(nsec / 1_000_000)
  } else {
    let neg_secs = sec.unsigned_abs();
    let ns = nsec.clamp(0, 999_999_999) as u64;
    let total_ms = if ns == 0 { neg_secs.saturating_mul(1000) } else { neg_secs.saturating_sub(1).saturating_mul(1000).saturating_add((1_000_000_000 - ns) / 1_000_000) };
    i64::try_from(total_ms).map_or(i64::MIN, |v| -v)
  }
}
#[cfg(unix)]
#[inline]
fn unix_ts_to_nanos(sec: i64, nsec: i64) -> u128 {
  if sec >= 0 { (sec as u128) * 1_000_000_000 + (nsec.clamp(0, 999_999_999) as u128) } else { 0 }
}
pub(super) fn to_version(m: &Metadata) -> String {
  #[cfg(unix)]
  {
    version_str_nanos(m.len(), unix_ts_to_nanos(m.mtime(), m.mtime_nsec()), Some((m.dev(), m.ino())))
  }
  #[cfg(not(unix))]
  {
    version_str(m.len(), m.modified().ok(), None)
  }
}
fn system_time_to_ms(t: SystemTime) -> i64 {
  match t.duration_since(UNIX_EPOCH) {
    Ok(d) => i64::try_from(d.as_millis()).unwrap_or(i64::MAX),
    Err(e) => i64::try_from(e.duration().as_millis()).map_or(i64::MIN, |v| -v),
  }
}
pub(super) fn std_to_stats(m: &Metadata) -> Stats {
  let ft = m.file_type();
  let et = entry_type_of(ft.is_file(), ft.is_dir(), ft.is_symlink());
  let birthtime_ms = m.created().ok().map(system_time_to_ms);
  #[cfg(unix)]
  {
    let (mode, di) = (m.mode() & 0o7777, (m.dev(), m.ino()));
    let (mtime_sec, mtime_nsec) = (m.mtime(), m.mtime_nsec());
    let mtime_ms = unix_ts_to_ms(mtime_sec, mtime_nsec);
    let atime_ms = Some(unix_ts_to_ms(m.atime(), m.atime_nsec()));
    let len = if et == EntryType::File { m.len() } else { 0 };
    Stats {
      entry_type: et,
      size: len,
      mtime_ms,
      atime_ms,
      birthtime_ms,
      mode: Some(mode),
      version: (et == EntryType::File).then(|| version_str_nanos(len, unix_ts_to_nanos(mtime_sec, mtime_nsec), Some(di))),
      dev: Some(di.0),
      ino: Some(di.1),
    }
  }
  #[cfg(not(unix))]
  {
    let mode = if m.permissions().readonly() { 0o444 } else { 0o666 };
    let modified = m.modified().ok();
    let atime_ms = m.accessed().ok().map(system_time_to_ms);
    let mtime_ms = modified.map_or(0, system_time_to_ms);
    Stats {
      entry_type: et,
      size: if et == EntryType::File { m.len() } else { 0 },
      mtime_ms,
      atime_ms,
      birthtime_ms,
      mode: Some(mode),
      version: (et == EntryType::File).then(|| version_str(m.len(), modified, None)),
      dev: None,
      ino: None,
    }
  }
}
pub(super) fn cap_to_stats(m: &CapMetadata) -> Stats {
  let ft = m.file_type();
  let et = entry_type_of(ft.is_file(), ft.is_dir(), ft.is_symlink());
  let birthtime_ms = m.created().ok().map(cap_std::time::SystemTime::into_std).map(system_time_to_ms);
  #[cfg(unix)]
  {
    let (mode, di) = (m.mode() & 0o7777, (m.dev(), m.ino()));
    let (mtime_sec, mtime_nsec) = (m.mtime(), m.mtime_nsec());
    let mtime_ms = unix_ts_to_ms(mtime_sec, mtime_nsec);
    let atime_ms = Some(unix_ts_to_ms(m.atime(), m.atime_nsec()));
    let len = if et == EntryType::File { m.len() } else { 0 };
    Stats {
      entry_type: et,
      size: len,
      mtime_ms,
      atime_ms,
      birthtime_ms,
      mode: Some(mode),
      version: (et == EntryType::File).then(|| version_str_nanos(len, unix_ts_to_nanos(mtime_sec, mtime_nsec), Some(di))),
      dev: Some(di.0),
      ino: Some(di.1),
    }
  }
  #[cfg(not(unix))]
  {
    let mode = if m.permissions().readonly() { 0o444 } else { 0o666 };
    let modified = m.modified().ok().map(cap_std::time::SystemTime::into_std);
    let atime_ms = m.accessed().ok().map(cap_std::time::SystemTime::into_std).map(system_time_to_ms);
    let mtime_ms = modified.map_or(0, system_time_to_ms);
    Stats {
      entry_type: et,
      size: if et == EntryType::File { m.len() } else { 0 },
      mtime_ms,
      atime_ms,
      birthtime_ms,
      mode: Some(mode),
      version: (et == EntryType::File).then(|| version_str(m.len(), modified, None)),
      dev: None,
      ino: None,
    }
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
