pub(super) use crate::error::{denied, inv_path as inv};
use crate::{
  EntryType, FsError, FsErrorCode, FsResult, Stats,
  error::{ensure, fserr},
  path::ensure_trailing_slash,
};
#[cfg(unix)]
use cap_std::fs::MetadataExt as CapMetadataExt;
use cap_std::fs::{Dir as CapDir, Metadata as CapMetadata};
pub(super) use cordis_integrity::fs_confinement::{has_trailing_separator, is_eloop};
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
  ReadLink,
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
    Some(4390) if op == Op::ReadLink => return C::NotALink,
    _ => {}
  }
  if is_eloop(err) {
    return C::InvalidPath;
  }
  match err.kind() {
    K::NotFound => C::NotFound,
    K::AlreadyExists if op == Op::DirMut => C::DirectoryNotEmpty,
    K::AlreadyExists => C::AlreadyExists,
    K::NotADirectory => C::NotADirectory,
    K::IsADirectory => C::IsADirectory,
    K::DirectoryNotEmpty => C::DirectoryNotEmpty,
    K::PermissionDenied if cfg!(windows) && matches!(op, Op::Mut | Op::DirMut) => C::Busy,
    K::PermissionDenied | K::ReadOnlyFilesystem => C::PermissionDenied,
    K::ResourceBusy => C::Busy,
    K::CrossesDevices => C::CrossesDevices,
    K::InvalidFilename => C::InvalidPath,
    K::InvalidInput if op == Op::ReadLink => C::NotALink,
    K::InvalidInput if op == Op::DirMut => C::InvalidPath,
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
pub(super) fn not_dir(u: &Url) -> FsError {
  fserr(FsErrorCode::NotADirectory, u, "expected dir")
}
pub(super) fn is_dir_err(u: &Url) -> FsError {
  fserr(FsErrorCode::IsADirectory, u, "is a directory")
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
  Ok((p.clone(), has_trailing_separator(&p) && p.parent().is_some()))
}
pub(super) fn to_path_cow(url: &Url) -> FsResult<(Cow<'_, Path>, bool)> {
  ensure(url.scheme() == "file", || inv(url, "expected file URL"))?;
  #[cfg(unix)]
  if url.path().starts_with('/') && url.host_str().is_none_or(|h| h.is_empty() || h == "localhost") && !url.path().as_bytes().contains(&b'%') {
    let s = url.path();
    return Ok((Cow::Borrowed(Path::new(s)), s.len() > 1 && s.as_bytes()[s.len() - 1] == b'/'));
  }
  to_path(url).map(|(p, t)| (Cow::Owned(p), t))
}
pub(super) fn to_entry(p: &Path) -> Cow<'_, Path> {
  if !has_trailing_separator(p) {
    return Cow::Borrowed(p);
  }
  let s = p.as_os_str().to_string_lossy();
  let t = if cfg!(windows) { s.trim_end_matches(['/', '\\']) } else { s.trim_end_matches('/') };
  if t.is_empty() || t.len() == s.len() || (cfg!(windows) && t.ends_with(':')) { Cow::Borrowed(p) } else { Cow::Owned(PathBuf::from(t)) }
}
pub(super) fn to_entry_owned(p: PathBuf) -> PathBuf {
  if let Cow::Owned(owned) = to_entry(&p) { owned } else { p }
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
      && rs.as_bytes().iter().all(|&b| !crate::path::needs_name_encode(b))
    {
      if !dir && orig.as_str().strip_prefix(base.as_str()) == Some(rs) {
        return Ok(orig.clone());
      }
      let mut out = base.clone();
      out.set_path(&format!("{}/{rs}{}", base.path().trim_end_matches('/'), if dir { "/" } else { "" }));
      return Ok(out);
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
pub(super) fn permissions_from_mode(mode: u32, current: impl FnOnce() -> io::Result<std::fs::Permissions>) -> io::Result<std::fs::Permissions> {
  #[cfg(unix)]
  {
    let _ = current;
    Ok(std::os::unix::fs::PermissionsExt::from_mode(mode & 0o7777))
  }
  #[cfg(not(unix))]
  {
    let mut perms = current()?;
    perms.set_readonly((mode & 0o222) == 0);
    Ok(perms)
  }
}
pub(super) fn cap_permissions_from_mode(mode: u32, current: impl FnOnce() -> io::Result<cap_std::fs::Permissions>) -> io::Result<cap_std::fs::Permissions> {
  #[cfg(unix)]
  {
    let _ = current;
    Ok(cap_std::fs::Permissions::from_std(std::os::unix::fs::PermissionsExt::from_mode(mode & 0o7777)))
  }
  #[cfg(not(unix))]
  {
    let mut perms = current()?;
    perms.set_readonly((mode & 0o222) == 0);
    Ok(perms)
  }
}
fn version_str_nanos(len: u64, mt: u128, di: Option<(u64, u64)>) -> String {
  match di {
    Some((d, i)) => format!("{d:x}:{i:x}:{len:x}:{mt:x}"),
    None => format!("{len:x}:{mt:x}"),
  }
}
#[cfg(not(unix))]
fn version_str(len: u64, modified: Option<SystemTime>, di: Option<(u64, u64)>) -> String {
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
  return version_str_nanos(m.len(), unix_ts_to_nanos(m.mtime(), m.mtime_nsec()), Some((m.dev(), m.ino())));
  #[cfg(not(unix))]
  return version_str(m.len(), m.modified().ok(), None);
}
fn system_time_to_ms(t: SystemTime) -> i64 {
  match t.duration_since(UNIX_EPOCH) {
    Ok(d) => i64::try_from(d.as_millis()).unwrap_or(i64::MAX),
    Err(e) => i64::try_from(e.duration().as_millis()).map_or(i64::MIN, |v| -v),
  }
}
#[cfg(unix)]
fn build_stats(et: EntryType, raw_len: u64, birthtime_ms: Option<i64>, mode: u32, di: (u64, u64), mtime: (i64, i64), atime: (i64, i64)) -> Stats {
  let (len, mtime_ms, atime_ms) = (if et == EntryType::File { raw_len } else { 0 }, unix_ts_to_ms(mtime.0, mtime.1), Some(unix_ts_to_ms(atime.0, atime.1)));
  let version = (et == EntryType::File).then(|| version_str_nanos(len, unix_ts_to_nanos(mtime.0, mtime.1), Some(di)));
  Stats { entry_type: et, size: len, mtime_ms, atime_ms, birthtime_ms, mode: Some(mode & 0o7777), version, dev: Some(di.0), ino: Some(di.1) }
}
#[cfg(not(unix))]
fn build_stats(et: EntryType, raw_len: u64, birthtime_ms: Option<i64>, readonly: bool, modified: Option<SystemTime>, atime_ms: Option<i64>) -> Stats {
  let len = if et == EntryType::File { raw_len } else { 0 };
  let version = (et == EntryType::File).then(|| version_str(len, modified, None));
  Stats { entry_type: et, size: len, mtime_ms: modified.map_or(0, system_time_to_ms), atime_ms, birthtime_ms, mode: Some(if readonly { 0o444 } else { 0o666 }), version, dev: None, ino: None }
}
macro_rules! meta_to_stats {
  ($m:expr, $conv:expr) => {{
    let m = $m;
    let ft = m.file_type();
    let (et, bt) = (entry_type_of(ft.is_file(), ft.is_dir(), ft.is_symlink()), m.created().ok().map($conv).map(system_time_to_ms));
    #[cfg(unix)]
    {
      build_stats(et, m.len(), bt, m.mode(), (m.dev(), m.ino()), (m.mtime(), m.mtime_nsec()), (m.atime(), m.atime_nsec()))
    }
    #[cfg(not(unix))]
    {
      build_stats(et, m.len(), bt, m.permissions().readonly(), m.modified().ok().map($conv), m.accessed().ok().map($conv).map(system_time_to_ms))
    }
  }};
}
pub(super) fn std_to_stats(m: &Metadata) -> Stats {
  meta_to_stats!(m, |t| t)
}
pub(super) fn cap_to_stats(m: &CapMetadata) -> Stats {
  meta_to_stats!(m, cap_std::time::SystemTime::into_std)
}
pub(super) fn cap_meta(dir: &CapDir, rel: &Path, follow: bool) -> io::Result<CapMetadata> {
  match (rel.as_os_str().is_empty(), follow) {
    (true, _) => dir.dir_metadata(),
    (_, true) => dir.metadata(rel),
    _ => dir.symlink_metadata(rel),
  }
}
#[cfg(target_os = "linux")]
pub(super) fn statx_lstat(dir: &CapDir, rel: &Path) -> io::Result<Stats> {
  use rustix::fs::{AtFlags, FileType, StatxFlags, makedev, statx};
  use std::os::fd::AsFd as _;
  let st = statx(dir.as_fd(), rel, AtFlags::SYMLINK_NOFOLLOW, StatxFlags::BASIC_STATS | StatxFlags::BTIME).map_err(io::Error::from)?;
  let ft = FileType::from_raw_mode(st.stx_mode.into());
  let et = entry_type_of(ft == FileType::RegularFile, ft == FileType::Directory, ft == FileType::Symlink);
  let bt = (st.stx_mask & StatxFlags::BTIME.bits() != 0).then(|| unix_ts_to_ms(st.stx_btime.tv_sec, st.stx_btime.tv_nsec.into()));
  let dev = makedev(st.stx_dev_major, st.stx_dev_minor);
  Ok(build_stats(et, st.stx_size, bt, st.stx_mode.into(), (dev, st.stx_ino), (st.stx_mtime.tv_sec, st.stx_mtime.tv_nsec.into()), (st.stx_atime.tv_sec, st.stx_atime.tv_nsec.into())))
}
#[cfg(target_os = "linux")]
pub(super) fn statx_nofollow(dir: &CapDir, rel: &Path) -> io::Result<Option<Stats>> {
  statx_lstat(dir, rel).map(|st| (st.entry_type != EntryType::Symlink).then_some(st))
}

pub(super) fn ms_to_system_time(ms: i64, url: &Url) -> FsResult<SystemTime> {
  let dur = std::time::Duration::from_millis(ms.unsigned_abs());
  (if ms >= 0 { UNIX_EPOCH.checked_add(dur) } else { UNIX_EPOCH.checked_sub(dur) }).ok_or_else(|| inv(url, format!("timestamp out of range: {ms}")))
}

pub(super) fn dev_ino_of(meta: &Metadata) -> (u64, u64) {
  #[cfg(unix)]
  return (meta.dev(), meta.ino());
  #[cfg(not(unix))]
  {
    let _ = meta;
    (0, 0)
  }
}
