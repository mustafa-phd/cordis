use super::{
  confinement::{
    CapDir, CapHandle, ConfinedDir, ConfinedRoot, RootCache, Target, clean_rel, clean_rel_cow, fast_confined_root, get_or_open_root, reopen_rel_dir, resolve_realpath_sync, resolve_rel_in_dir,
  },
  io_util::{
    Op, cap_meta, cap_to_stats, decode_os, denied, dev_ino_of, entry_type_of, err_for, inv, io_err, is_dir_err, is_escape_err, map_open_err, mismatch, ms_to_system_time, not_dir, path_to_url,
    permissions_from_mode, std_to_stats, to_entry, to_path, to_path_cow, to_version,
  },
  safe_open::{SafeOpenOptions, open_dir_nofollow, walk_dirs_nofollow},
};
use crate::{
  BoxFuture, ByteStream, CopyOptions, DirEntry, EntryType, FileHandle, FileTimes, FsError, FsErrorCode, FsPermissionSet, FsPolicy, FsResult, GlobMatcher, MAX_READ_AT_LEN, OpenedBody,
  ResolveAndOpenResult, StatFs, Stats, WalkEntry, WalkOptions, WriteOptions,
  error::{ensure, fserr},
  provider::{WaiterFuture, WaiterQueue, fwd_file_handle, ready_fut},
  service::{AncestorIgnoreLayer, WalkBackend, WalkDriver, WalkSymTarget, parse_gitdir_file},
};
use cordis_core::{
  FastMap as FastHashMap,
  lock::{lock as lock_mutex, read as lock_read, write as lock_write},
};
use cordis_integrity::fs_confinement::{open_ambient_dir, open_dir_step, walk_dirs_nofollow_ref};
use futures_util::{StreamExt, future, pin_mut, stream};
#[cfg(unix)]
use rustix::{fs::OFlags, io::Errno};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::{
  collections::VecDeque,
  ffi::{OsStr, OsString},
  fs::Metadata,
  io::{self, ErrorKind, Read},
  path::{Component, Path, PathBuf},
  sync::{
    Arc, LazyLock, Mutex, RwLock, Weak,
    atomic::{AtomicU64, Ordering},
  },
  task::Poll,
};
use url::Url;

const CHUNK: usize = 256 * 1024;
const READ_BATCH_CHUNKS: usize = 4;
pub(in crate::local) const READDIR_BATCH: usize = 256;
const WALK_BATCH: usize = 2048;
const SMALL_READ_STACK: usize = 4096;
const MAX_IOV: usize = 1024;

pub(in crate::local) async fn spawn_fs<T: Send + 'static>(f: impl FnOnce() -> FsResult<T> + Send + 'static) -> FsResult<T> {
  tokio::task::spawn_blocking(f).await.map_err(|e| FsError::new(FsErrorCode::Unknown, None, format!("task failed: {e}")))?
}

pub(in crate::local) fn ensure_dir_stats(st: &Stats, trail: bool, url: &Url) -> FsResult<()> {
  if trail && st.entry_type != EntryType::Directory { Err(not_dir(url)) } else { Ok(()) }
}
fn check_preopen_type(is_file: bool, is_dir: bool, url: &Url, im: Option<&str>) -> FsResult<()> {
  match (im, is_file, is_dir) {
    (Some(exp), false, _) => Err(mismatch(url, exp, if is_dir { "a directory" } else { "other type" })),
    (None, _, true) => Err(is_dir_err(url)),
    (None, false, false) => Err(fserr(FsErrorCode::NotSupported, url, "non-regular file")),
    _ => Ok(()),
  }
}
fn verify_opened_file(file: std::fs::File, url: &Url, op: Op, im: Option<&str>) -> FsResult<(std::fs::File, Metadata)> {
  let meta = file.metadata().map_err(|e| io_err(e, url, op))?;
  check_preopen_type(meta.is_file(), meta.is_dir(), url, im)?;
  im.map_or(Ok(()), |exp| {
    let ver = to_version(&meta);
    ensure(ver == exp, || mismatch(url, exp, &format!("version {ver:?}")))
  })?;
  Ok((file, meta))
}
#[cfg(unix)]
fn openat_nofollow_single(dir: &CapDir, leaf: &Path, s: SafeOpenOptions) -> io::Result<std::fs::File> {
  use rustix::fs::{Mode, openat};
  use std::os::fd::AsFd as _;
  let access = match (s.read, s.write || s.append) {
    (true, true) => OFlags::RDWR,
    (false, true) => OFlags::WRONLY,
    _ => OFlags::RDONLY,
  };
  let create = match (s.create_new, s.create) {
    (true, _) => OFlags::CREATE | OFlags::EXCL,
    (false, true) => OFlags::CREATE,
    _ => OFlags::empty(),
  };
  let flags =
    access | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC | create | if s.append { OFlags::APPEND } else { OFlags::empty() } | if s.truncate { OFlags::TRUNC } else { OFlags::empty() };
  openat(dir.as_fd(), leaf, flags, Mode::from_raw_mode((s.mode.unwrap_or(0o666) & 0o7777) as _)).map(std::fs::File::from).map_err(io::Error::from)
}
#[inline]
fn is_single_comp(rel: &Path) -> bool {
  rel.parent().is_some_and(|p| p.as_os_str().is_empty())
}
#[inline]
fn try_stat_nofollow(dir: &CapDir, leaf: &Path, follow: bool) -> io::Result<Option<Stats>> {
  #[cfg(target_os = "linux")]
  {
    let _ = follow;
    match super::io_util::statx_nofollow(dir, leaf) {
      Err(e) if e.raw_os_error() == Some(Errno::NOSYS.raw_os_error()) => Ok(None),
      res => res,
    }
  }
  #[cfg(not(target_os = "linux"))]
  if follow { dir.symlink_metadata(leaf).map(|m| (!m.file_type().is_symlink()).then(|| cap_to_stats(&m))) } else { Ok(None) }
}
#[cfg(unix)]
fn check_nxio(e: &io::Error, url: &Url, im: Option<&str>, get_type: impl FnOnce() -> Option<(bool, bool)>) -> FsResult<()> {
  if e.raw_os_error() == Some(Errno::NXIO.raw_os_error())
    && let Some((is_file, is_dir)) = get_type()
  {
    check_preopen_type(is_file, is_dir, url, im)?;
  }
  Ok(())
}
#[inline]
fn open_in_cap_dir(dir: &CapDir, rel: &Path, s: SafeOpenOptions, single: bool, nofollow: bool) -> io::Result<std::fs::File> {
  #[cfg(unix)]
  if single {
    return openat_nofollow_single(dir, rel, s);
  }
  let _ = single;
  dir.open_with(rel, &s.to_cap_options(nofollow)).map(cap_std::fs::File::into_std)
}
pub(in crate::local) fn open_local(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url, op: Op, s: SafeOpenOptions, im: Option<&str>) -> FsResult<(std::fs::File, Metadata)> {
  open_local_inner((path, root, url), cache, op, s, im, false)?.ok_or_else(|| io_err(io::Error::new(ErrorKind::InvalidInput, "unexpected symlink"), url, op))
}
fn open_local_nofollow(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url, op: Op, s: SafeOpenOptions, im: Option<&str>) -> FsResult<Option<(std::fs::File, Metadata)>> {
  open_local_inner((path, root, url), cache, op, s, im, true)
}
fn open_local_inner(
  (path, root, url): (&Path, Option<&Path>, &Url), cache: Option<&RootCache>, op: Op, s: SafeOpenOptions, im: Option<&str>, nofollow: bool,
) -> FsResult<Option<(std::fs::File, Metadata)>> {
  #[cfg(unix)]
  if root.is_none() {
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut o = std::fs::OpenOptions::new();
    let flags = if nofollow { OFlags::NONBLOCK | OFlags::NOFOLLOW } else { OFlags::NONBLOCK };
    o.read(s.read).write(s.write).append(s.append).create(!s.create_new && s.create).create_new(s.create_new).truncate(s.truncate).custom_flags(flags.bits() as i32);
    s.mode.map(|m| o.mode(m & 0o7777));
    return match o.open(path) {
      Ok(f) => verify_opened_file(f, url, op, im).map(Some),
      Err(e) => {
        if nofollow && super::io_util::is_eloop(&e) && std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) {
          return Ok(None);
        }
        check_nxio(&e, url, im, || std::fs::metadata(path).ok().map(|m| (m.is_file(), m.is_dir())))?;
        Err(map_open_err(e, url, op, im, false))
      }
    };
  }
  #[cfg(unix)]
  if let Some((vd, rel)) = fast_confined_root(root, path, cache, url, op, false) {
    let single = is_single_comp(&rel);
    match open_in_cap_dir(&vd.dir, &rel, s, single, nofollow) {
      Ok(f) => return verify_opened_file(f, url, op, im).map(Some),
      Err(e) if nofollow && super::io_util::is_eloop(&e) && (single || vd.dir.symlink_metadata(&rel).is_ok_and(|m| m.file_type().is_symlink())) => {
        return Ok(None);
      }
      Err(e) if !is_escape_err(&e) && e.raw_os_error() != Some(Errno::NXIO.raw_os_error()) && !(s.create_new && e.kind() == ErrorKind::AlreadyExists) => {
        return Err(map_open_err(e, url, op, im, true));
      }
      Err(_) => {}
    }
  }
  let create_any = s.create || s.create_new;
  let mut target =
    Target::open(path, root, cache, url, op, false, create_any).map_err(|e| if let Some(exp) = im.filter(|_| e.code == FsErrorCode::NotFound) { mismatch(url, exp, "no entry") } else { e })?;
  #[cfg(not(unix))]
  {
    if nofollow {
      if let Ok(st) = target.retry_io(false, false, url, create_any, |t| t.stat_raw(false))?
        && st.entry_type == EntryType::Symlink
      {
        return Ok(None);
      }
    }
    match target.retry_io(!nofollow, false, url, create_any, |t| t.stat_raw(!nofollow))? {
      Ok(st) => check_preopen_type(st.entry_type == EntryType::File, st.entry_type == EntryType::Directory, url, im)?,
      Err(e) if e.kind() == ErrorKind::NotFound => {
        if let Some(exp) = im {
          return Err(mismatch(url, exp, "no entry").with_cause(e));
        }
      }
      Err(e) if target.confined && is_escape_err(&e) => return Err(err_for(true, e, url, op)),
      Err(_) => {}
    }
  }
  let is_conf = target.confined;
  let file = match target.retry_io(!nofollow, false, url, create_any, |t| t.handle.open_with(&t.rel, &s.to_cap_options(nofollow)).map(cap_std::fs::File::into_std))? {
    Ok(f) => f,
    Err(e) => {
      #[cfg(unix)]
      {
        if nofollow && super::io_util::is_eloop(&e) && target.stat_raw(false).is_ok_and(|st| st.entry_type == EntryType::Symlink) {
          return Ok(None);
        }
        check_nxio(&e, url, im, || target.stat_raw(!nofollow).ok().map(|st| (st.entry_type == EntryType::File, st.entry_type == EntryType::Directory)))?;
        if is_conf
          && s.create_new
          && e.kind() == ErrorKind::AlreadyExists
          && let Err(se) = target.stat_raw(true)
          && is_escape_err(&se)
          && !target.resolve_on_escape(true, false, url, true)?
        {
          return Err(err_for(true, se, url, op));
        }
      }
      return Err(map_open_err(e, url, op, im, is_conf));
    }
  };
  verify_opened_file(file, url, op, im).map(Some)
}
#[inline]
fn checked_stats(st: Stats, trail: bool, url: &Url) -> FsResult<Stats> {
  ensure_dir_stats(&st, trail, url).map(|()| st)
}
pub(in crate::local) fn stat_sync(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, follow: bool, trail: bool, url: &Url) -> FsResult<Stats> {
  let fl = follow || trail;
  if root.is_none() {
    let m = (if fl { std::fs::metadata(path) } else { std::fs::symlink_metadata(path) }).map_err(|e| io_err(e, url, Op::Other))?;
    return checked_stats(std_to_stats(&m), trail, url);
  }
  if let Some((vd, rel)) = fast_confined_root(root, path, cache, url, Op::Other, false) {
    if is_single_comp(&rel) {
      match try_stat_nofollow(&vd.dir, &rel, fl) {
        Ok(Some(st)) => return checked_stats(st, trail, url),
        Err(e) if !is_escape_err(&e) => return Err(err_for(true, e, url, Op::Other)),
        _ => {}
      }
    }
    match cap_meta(&vd.dir, &rel, fl) {
      Ok(m) => return checked_stats(cap_to_stats(&m), trail, url),
      Err(e) if !is_escape_err(&e) => return Err(err_for(true, e, url, Op::Other)),
      Err(_) => {}
    }
  }
  checked_stats(Target::open(path, root, cache, url, Op::Other, false, false)?.run_io(fl, trail, url, Op::Other, false, |t| t.stat_raw(fl))?, trail, url)
}

#[cfg(unix)]
pub(in crate::local) fn statfs_sync(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, trail: bool, url: &Url) -> FsResult<StatFs> {
  let sv = if root.is_some() {
    use cap_std::fs::{OpenOptions as CapOpenOptions, OpenOptionsExt as _};
    use std::os::fd::AsFd as _;
    Target::open(path, root, cache, url, Op::Other, false, false)?.run_io(true, trail, url, Op::Other, false, |t| {
      let fv = |fd| rustix::fs::fstatvfs(fd).map_err(io::Error::from);
      match (t.is_root, trail) {
        (true, _) => fv(t.handle.as_fd()),
        (false, true) => fv(t.handle.open_dir(&t.rel)?.as_fd()),
        (false, false) => match t.handle.open_with(&t.rel, CapOpenOptions::new().read(true).custom_flags(OFlags::NONBLOCK.bits() as i32)) {
          Ok(f) => fv(f.as_fd()),
          Err(e) if e.kind() == ErrorKind::IsADirectory => fv(t.handle.open_dir(&t.rel)?.as_fd()),
          Err(e) => Err(e),
        },
      }
    })?
  } else {
    ensure(!trail || std::fs::metadata(path).map_err(|e| io_err(e, url, Op::Other))?.is_dir(), || not_dir(url))?;
    rustix::fs::statvfs(path).map_err(|e| io_err(io::Error::from(e), url, Op::Other))?
  };
  Ok(StatFs { fs_type: 0, bsize: if sv.f_frsize > 0 { sv.f_frsize } else { sv.f_bsize }, blocks: sv.f_blocks, bfree: sv.f_bfree, bavail: sv.f_bavail, files: sv.f_files, ffree: sv.f_ffree })
}

#[cfg(not(unix))]
pub(in crate::local) fn statfs_sync(_path: &Path, _root: Option<&Path>, _cache: Option<&RootCache>, _trail: bool, url: &Url) -> FsResult<StatFs> {
  Err(FsError::not_supported(Some(url.clone()), "provider does not support statfs()"))
}

pub(in crate::local) fn read_dir_batch(iter: &mut cap_std::fs::ReadDir, is_conf: bool, url: &Url, limit: usize) -> (VecDeque<FsResult<DirEntry>>, bool) {
  let mut out = VecDeque::with_capacity(limit.min(64));
  for _ in 0..limit {
    let Some(raw) = iter.next() else { return (out, true) };
    let item = raw
      .and_then(|e| e.file_type().map(|ft| (e.file_name(), ft.is_file(), ft.is_dir(), ft.is_symlink())))
      .map_err(|e| err_for(is_conf, e, url, Op::Other))
      .and_then(|(n, f, d, s)| Ok(DirEntry { name: decode_os(&n, url)?, entry_type: entry_type_of(f, d, s) }));
    let err = item.is_err();
    out.push_back(item);
    if err {
      return (out, true);
    }
  }
  (out, false)
}

#[inline(always)]
fn retry_io<T>(url: &Url, op: Op, mut f: impl FnMut() -> FsResult<io::Result<T>>) -> FsResult<T> {
  loop {
    match f()? {
      Ok(v) => return Ok(v),
      Err(e) if e.kind() == ErrorKind::Interrupted => continue,
      Err(e) => return Err(io_err(e, url, op)),
    }
  }
}

#[inline(always)]
fn read_loop(dst: &mut [u8], url: &Url, mut f: impl FnMut(&mut [u8], usize) -> FsResult<io::Result<usize>>) -> FsResult<usize> {
  let mut filled = 0;
  while filled < dst.len() {
    match retry_io(url, Op::Read, || f(&mut dst[filled..], filled))? {
      0 => break,
      n => filled += n,
    }
  }
  Ok(filled)
}

#[inline(always)]
fn write_all_loop(data: &[u8], url: &Url, mut f: impl FnMut(&[u8], usize) -> FsResult<io::Result<usize>>) -> FsResult<usize> {
  let mut written = 0;
  while written < data.len() {
    match retry_io(url, Op::Mut, || f(&data[written..], written))? {
      0 => return Err(io_err(io::Error::new(ErrorKind::WriteZero, "failed to write whole buffer"), url, Op::Mut)),
      n => written += n,
    }
  }
  Ok(written)
}

#[inline]
fn read_chunk_with(to_read: usize, f: impl FnOnce(&mut [u8]) -> FsResult<usize>) -> FsResult<Vec<u8>> {
  if to_read == 0 {
    return Ok(Vec::new());
  }
  if to_read <= SMALL_READ_STACK {
    let mut stack = [0u8; SMALL_READ_STACK];
    let filled = f(&mut stack[..to_read])?;
    return Ok(if filled == 0 { Vec::new() } else { stack[..filled].to_vec() });
  }
  let mut buf = vec![0u8; to_read];
  let filled = f(&mut buf)?;
  buf.truncate(filled);
  Ok(buf)
}

fn read_limit_err(len: u64, max: u64, url: &Url) -> FsError {
  fserr(FsErrorCode::PermissionDenied, url, format!("file size {len} exceeds limit of {max} bytes"))
}
pub(in crate::local) fn check_read_limit(len: u64, max_bytes: Option<u64>, url: &Url) -> FsResult<()> {
  if let Some(max) = max_bytes {
    ensure(len <= max, || read_limit_err(len, max, url))?;
  }
  Ok(())
}
fn read_probe_cap(already: u64, max: u64, url: &Url) -> FsResult<usize> {
  ensure(already <= max, || read_limit_err(already, max, url))?;
  Ok(usize::try_from(max - already).unwrap_or(usize::MAX).saturating_add(1))
}
pub(in crate::local) fn max_probe_for(max_bytes: Option<u64>) -> usize {
  max_bytes.map_or(usize::MAX, |max| usize::try_from(max).unwrap_or(usize::MAX).saturating_add(1))
}
fn check_read_limit_atomic(bytes_read: &AtomicU64, delta: usize, max_bytes: Option<u64>, url: &Url) -> FsResult<()> {
  if let Some(max) = max_bytes
    && delta > 0
  {
    let new_total = bytes_read.fetch_add(delta as u64, Ordering::AcqRel).saturating_add(delta as u64);
    ensure(new_total <= max, || read_limit_err(new_total, max, url))?;
  }
  Ok(())
}
pub(in crate::local) fn to_std_file_times(times: FileTimes, url: &Url) -> FsResult<std::fs::FileTimes> {
  let mut st = std::fs::FileTimes::new();
  if let Some(a) = times.accessed_ms {
    st = st.set_accessed(ms_to_system_time(a, url)?);
  }
  if let Some(m) = times.modified_ms {
    st = st.set_modified(ms_to_system_time(m, url)?);
  }
  Ok(st)
}
fn set_std_permissions(file: &std::fs::File, mode: u32, url: &Url) -> FsResult<()> {
  let perms = permissions_from_mode(mode, || Ok(file.metadata()?.permissions())).map_err(|e| io_err(e, url, Op::Mut))?;
  file.set_permissions(perms).map_err(|e| io_err(e, url, Op::Mut))
}

pub(in crate::local) fn read_to_eof_std(sf: &mut std::fs::File, size_hint: u64, max_bytes: Option<u64>, url: &Url) -> FsResult<Vec<u8>> {
  check_read_limit(size_hint, max_bytes, url)?;
  let read_cap = max_probe_for(max_bytes);
  let mut buf = if size_hint == 0 {
    read_chunk_std(sf, SMALL_READ_STACK.min(read_cap), url)?
  } else {
    let cap =
      usize::try_from(size_hint).ok().and_then(|n| n.checked_add(1)).ok_or_else(|| fserr(FsErrorCode::Unknown, url, format!("file size {size_hint} exceeds addressable memory")))?.min(read_cap);
    let mut b = Vec::new();
    read_grow(&mut b, cap, cap, url, |_, dst| read_loop(dst, url, |s, _| Ok(sf.read(s))).map(Some))?;
    b
  };
  check_read_limit(buf.len() as u64, max_bytes, url)?;
  if (size_hint == 0 && buf.len() < SMALL_READ_STACK.min(read_cap)) || (size_hint > 0 && (buf.len() as u64) <= size_hint) {
    return Ok(buf);
  }
  read_grow(&mut buf, read_cap, CHUNK, url, |_, dst| read_loop(dst, url, |s, _| Ok(sf.read(s))).map(Some))?;
  check_read_limit(buf.len() as u64, max_bytes, url)?;
  Ok(buf)
}

pub(in crate::local) fn initial_read_len(meta_len: u64, start: u64, rem: Option<u64>) -> usize {
  let est = || meta_len.saturating_sub(start).saturating_add(1).min(CHUNK as u64);
  match rem {
    Some(0) => 0,
    Some(r) => (if meta_len > 0 { r.min(est()) } else { r.min(CHUNK as u64) }) as usize,
    None if meta_len == 0 => SMALL_READ_STACK,
    None => est() as usize,
  }
}

pub(in crate::local) fn read_chunk_std(sf: &mut std::fs::File, to_read: usize, url: &Url) -> FsResult<Vec<u8>> {
  read_chunk_with(to_read, |dst| read_loop(dst, url, |s, _| Ok(sf.read(s))))
}

macro_rules! impl_pos_io {
  ($fn_name:ident, $buf_ty:ty, $unix:ident, $win:ident, $what:literal) => {
    #[inline]
    fn $fn_name(file: &std::fs::File, buf: $buf_ty, offset: u64) -> io::Result<usize> {
      #[cfg(unix)]
      {
        use std::os::unix::fs::FileExt as _;
        file.$unix(buf, offset)
      }
      #[cfg(windows)]
      {
        use std::os::windows::fs::FileExt as _;
        file.$win(buf, offset)
      }
      #[cfg(not(any(unix, windows)))]
      {
        let _ = (file, buf, offset);
        Err(io::Error::new(ErrorKind::Unsupported, concat!("positional ", $what, " unsupported")))
      }
    }
  };
}
impl_pos_io!(read_at_file, &mut [u8], read_at, seek_read, "read");
impl_pos_io!(write_at_file, &[u8], write_at, seek_write, "write");

mod handle;
mod mut_ops;
mod walk;
use handle::read_grow;
pub(in crate::local) use handle::{LocalFileHandle, batched_stream, open_anon_temp_in_dir, open_for_write, open_temp_file_sync, stream_from_file, stream_write_chunks};
pub(in crate::local) use mut_ops::{access_sync, copy_sync, hard_link_sync, mkdir_sync, read_link_sync, rename_sync, symlink_sync, sync_parent_dir_sync, unlink_if_inode, walk_missing_ancestors};
pub(in crate::local) use walk::{LocalWalkState, ParallelWalkConfig, resolve_with_root, walk_next_batch, walk_parallel_stream};
