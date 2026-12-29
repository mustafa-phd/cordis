use super::{
  confinement::{
    CapDir, CapHandle, ConfinedDir, ConfinedRoot, RootCache, Target, clean_rel, clean_rel_cow, fast_confined_root, get_or_open_root, reopen_rel_dir, resolve_realpath_sync, resolve_rel_in_dir,
  },
  io_util::{
    Op, cap_meta, cap_to_stats, decode_os, denied, dev_ino_of, entry_type_of, err_for, inv, io_err, is_dir_err, is_escape_err, map_open_err, mismatch, ms_to_system_time, not_dir, path_to_url,
    std_to_stats, to_entry, to_path, to_path_cow, to_version,
  },
  safe_open::{SafeOpenOptions, open_dir_nofollow, walk_dirs_nofollow},
};
use crate::{
  BoxFuture, ByteStream, CopyOptions, DirEntry, EntryType, FileHandle, FileTimes, FsError, FsErrorCode, FsPolicy, FsResult, GlobMatcher, MAX_READ_AT_LEN, OpenedBody, ResolveAndOpenResult, StatFs,
  Stats, WalkEntry, WalkOptions, WriteOptions,
  error::{ensure, fserr},
  provider::{WaiterFuture, WaiterQueue, fwd_file_handle, ready_fut},
  service::{WalkBackend, WalkDriver},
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

pub(super) const CHUNK: usize = 256 * 1024;
pub(super) const READ_BATCH_CHUNKS: usize = 4;
pub(super) const READDIR_BATCH: usize = 256;
pub(super) const WALK_BATCH: usize = 512;
const SMALL_READ_STACK: usize = 4096;
const MAX_IOV: usize = 1024;

pub(super) async fn spawn_fs<T: Send + 'static>(f: impl FnOnce() -> FsResult<T> + Send + 'static) -> FsResult<T> {
  tokio::task::spawn_blocking(f).await.map_err(|e| FsError::new(FsErrorCode::Unknown, None, format!("task failed: {e}")))?
}

pub(super) fn ensure_dir_stats(st: &Stats, trail: bool, url: &Url) -> FsResult<()> {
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
pub(super) fn open_local(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url, op: Op, s: SafeOpenOptions, im: Option<&str>) -> FsResult<(std::fs::File, Metadata)> {
  #[cfg(unix)]
  if root.is_none() {
    use std::os::unix::fs::OpenOptionsExt as _;
    let mut o = std::fs::OpenOptions::new();
    o.read(s.read).write(s.write).append(s.append).create(!s.create_new && s.create).create_new(s.create_new).truncate(s.truncate).custom_flags(OFlags::NONBLOCK.bits() as i32);
    s.mode.map(|m| o.mode(m & 0o7777));
    return match o.open(path) {
      Ok(f) => verify_opened_file(f, url, op, im),
      Err(e) => {
        check_nxio(&e, url, im, || std::fs::metadata(path).ok().map(|m| (m.is_file(), m.is_dir())))?;
        Err(map_open_err(e, url, op, im, false))
      }
    };
  }
  #[cfg(unix)]
  if let Some((vd, rel)) = fast_confined_root(root, path, cache, url, op, false) {
    match open_in_cap_dir(&vd.dir, &rel, s, is_single_comp(&rel), false) {
      Ok(f) => return verify_opened_file(f, url, op, im),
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
  match target.retry_io(true, false, url, create_any, |t| t.stat_raw(true))? {
    Ok(st) => check_preopen_type(st.entry_type == EntryType::File, st.entry_type == EntryType::Directory, url, im)?,
    Err(e) if e.kind() == ErrorKind::NotFound => {
      if let Some(exp) = im {
        return Err(mismatch(url, exp, "no entry").with_cause(e));
      }
    }
    Err(e) if target.confined && is_escape_err(&e) => return Err(err_for(true, e, url, op)),
    Err(_) => {}
  }
  let is_conf = target.confined;
  let file = match target.retry_io(true, false, url, create_any, |t| t.handle.open_with(&t.rel, &s.to_cap_options(false)).map(cap_std::fs::File::into_std))? {
    Ok(f) => f,
    Err(e) => {
      #[cfg(unix)]
      {
        check_nxio(&e, url, im, || target.stat_raw(true).ok().map(|st| (st.entry_type == EntryType::File, st.entry_type == EntryType::Directory)))?;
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
  verify_opened_file(file, url, op, im)
}
#[inline]
fn checked_stats(st: Stats, trail: bool, url: &Url) -> FsResult<Stats> {
  ensure_dir_stats(&st, trail, url).map(|()| st)
}
pub(super) fn stat_sync(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, follow: bool, trail: bool, url: &Url) -> FsResult<Stats> {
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
pub(super) fn statfs_sync(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, trail: bool, url: &Url) -> FsResult<StatFs> {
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
pub(super) fn statfs_sync(_path: &Path, _root: Option<&Path>, _cache: Option<&RootCache>, _trail: bool, url: &Url) -> FsResult<StatFs> {
  Err(FsError::not_supported(Some(url.clone()), "provider does not support statfs()"))
}

pub(super) fn unlink_if_inode(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, dev_ino: (u64, u64), url: &Url) {
  let Ok(mut target) = Target::open(path, root, cache, url, Op::DirMut, true, false) else { return };
  #[cfg(unix)]
  if !target.retry_io(false, false, url, false, |t| t.stat_raw(false)).ok().and_then(Result::ok).is_some_and(|s| s.dev == Some(dev_ino.0) && s.ino == Some(dev_ino.1)) {
    return;
  }
  #[cfg(not(unix))]
  let _ = dev_ino;
  let _ = target.retry_io(false, false, url, false, |t| t.remove(false, false));
}
pub(super) fn walk_missing_ancestors<'a>(start: &'a Path, url: &Url) -> FsResult<(&'a Path, Vec<&'a OsStr>)> {
  let (mut cur, mut missing) = (start, Vec::new());
  while let Err(err) = std::fs::symlink_metadata(cur) {
    ensure(err.kind() == ErrorKind::NotFound, || err_for(true, err, url, Op::Other))?;
    missing.push(cur.file_name().ok_or_else(|| fserr(FsErrorCode::NotFound, url, "no existing ancestor"))?);
    cur = cur.parent().ok_or_else(|| fserr(FsErrorCode::NotFound, url, "no existing ancestor"))?;
  }
  Ok((cur, missing))
}
pub(super) fn mkdir_sync(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, recursive: bool, url: &Url) -> FsResult<()> {
  let Some(rp) = root else {
    return (if recursive { std::fs::create_dir_all(path) } else { std::fs::create_dir(path) }).map_err(|e| io_err(e, url, Op::Other));
  };
  let (rel, me) = (clean_rel(rp, path, url)?, |e| err_for(true, e, url, Op::Other));
  let dir = match get_or_open_root(cache, rp, url, Op::Other) {
    Ok(_) if rel.as_os_str().is_empty() => return ensure(recursive, || fserr(FsErrorCode::AlreadyExists, url, "already exists")),
    Ok(d) => CapHandle::Cached(d),
    Err(e) if e.code == FsErrorCode::NotFound && (recursive || rel.as_os_str().is_empty()) => {
      let (cur, mut missing) = walk_missing_ancestors(rp, url)?;
      ensure(recursive || missing.len() <= 1, || fserr(FsErrorCode::NotFound, url, "parent not found"))?;
      if !missing.is_empty() {
        let base_dir = open_dir_nofollow(cur).map_err(me)?;
        missing.reverse();
        (if recursive { walk_dirs_nofollow(base_dir, &missing, Some(None)).map(|_| ()) } else { base_dir.create_dir(missing[0]) }).map_err(me)?;
      }
      let d = CapHandle::Cached(get_or_open_root(cache, rp, url, Op::Other)?);
      if rel.as_os_str().is_empty() {
        return Ok(());
      }
      d
    }
    Err(e) => return Err(e),
  };
  let comps: Vec<&OsStr> = rel.components().filter_map(|c| if let Component::Normal(s) = c { Some(s) } else { None }).collect();
  if recursive {
    return walk_dirs_nofollow_ref(&dir, &comps, Some(None)).map(|_| ()).map_err(me);
  }
  let (&leaf, parents) = comps.split_last().ok_or_else(|| fserr(FsErrorCode::AlreadyExists, url, "already exists"))?;
  let par = walk_dirs_nofollow_ref(&dir, parents, None).map_err(me)?.map_or(dir, CapHandle::Owned);
  let is_sym = || par.symlink_metadata(leaf).is_ok_and(|m| m.file_type().is_symlink());
  ensure(!is_sym(), || denied(url, "symlink component rejected"))?;
  par.create_dir(leaf).map_err(|e| if e.kind() == ErrorKind::AlreadyExists && is_sym() { denied(url, "symlink component rejected") } else { me(e) })
}
pub(super) fn rename_sync(src: (&Path, Option<&Path>, &Url), dst: (&Path, Option<&Path>, &Url), cache: Option<&RootCache>, require_dir: bool) -> FsResult<()> {
  let (mut sc, mut dc) = Target::open_pair(src, dst, cache, Op::DirMut, true)?;
  if require_dir {
    ensure_dir_stats(&sc.run_io(false, false, src.2, Op::DirMut, false, |t| t.stat_raw(false))?, true, src.2)?;
  }
  let confined = sc.confined || dc.confined;
  Target::run_pair(&mut sc, &mut dc, src.2, dst.2, |sh, sr, dh, dr| sh.rename(sr, dh, dr))?.map_err(|e| err_for(confined, e, src.2, Op::DirMut))?;
  if let Some((rp, c)) = src.1.filter(|&rp| src.0 == rp).zip(cache) {
    c.remove(rp);
  }
  Ok(())
}
pub(super) fn copy_sync(src: (&Path, Option<&Path>, &Url), dst: (&Path, Option<&Path>, &Url), cache: Option<&RootCache>, opts: CopyOptions) -> FsResult<u64> {
  let (mut r, sm) = open_local(src.0, src.1, cache, src.2, Op::Read, SafeOpenOptions::read_only(), None)?;
  let spec = SafeOpenOptions { write: true, create: opts.force, create_new: !opts.force, ..Default::default() };
  let (mut w, dm) = match open_local(dst.0, dst.1, cache, dst.2, Op::Mut, spec, None) {
    Ok(pair) => pair,
    Err(e) if !opts.force && e.code == FsErrorCode::AlreadyExists => match stat_sync(dst.0, dst.1, cache, false, false, dst.2) {
      Ok(st) if st.entry_type == EntryType::Directory => return Err(is_dir_err(dst.2)),
      Err(se) if se.code == FsErrorCode::InterceptDenied => return Err(se),
      _ => return if opts.error_on_exist { Err(e) } else { Ok(0) },
    },
    Err(e) => return Err(e),
  };
  #[cfg(unix)]
  if sm.dev() == dm.dev() && sm.ino() == dm.ino() {
    return Ok(sm.len());
  }
  #[cfg(not(unix))]
  {
    let _ = dm;
    if let (Ok(sc), Ok(dc)) = (std::fs::canonicalize(src.0), std::fs::canonicalize(dst.0))
      && sc == dc
    {
      return Ok(sm.len());
    }
  }
  let created = (!opts.force).then(|| dev_ino_of(&dm));
  let res = (|| -> FsResult<u64> {
    let map = |e| err_for(dst.1.is_some(), e, dst.2, Op::Mut);
    opts.force.then(|| w.set_len(0)).transpose().map_err(map)?;
    let n = io::copy(&mut r, &mut w).map_err(map)?;
    if opts.preserve_timestamps {
      let mut times = std::fs::FileTimes::new();
      times = sm.accessed().map_or(times, |a| times.set_accessed(a));
      times = sm.modified().map_or(times, |m| times.set_modified(m));
      w.set_times(times).map_err(map)?;
    }
    w.set_permissions(sm.permissions()).map_err(map).map(|()| n)
  })();
  drop(w);
  res.is_err().then(|| created.map(|di| unlink_if_inode(dst.0, dst.1, cache, di, dst.2)));
  res
}
pub(super) fn hard_link_sync(src: (&Path, Option<&Path>, &Url), dst: (&Path, Option<&Path>, &Url), cache: Option<&RootCache>) -> FsResult<()> {
  let (mut sc, mut dc) = Target::open_pair(src, dst, cache, Op::Mut, false)?;
  let confined = sc.confined || dc.confined;
  let st = sc.run_io(false, false, src.2, Op::Mut, false, |t| t.stat_raw(false))?;
  match st.entry_type {
    EntryType::File => {}
    EntryType::Directory => return Err(is_dir_err(src.2)),
    EntryType::Symlink | EntryType::Other => return Err(fserr(FsErrorCode::NotSupported, src.2, "hard_link requires a regular file")),
  }
  Target::run_pair(&mut sc, &mut dc, src.2, dst.2, |sh, sr, dh, dr| sh.hard_link(sr, dh, dr))?.map_err(|e| {
    if e.kind() == ErrorKind::PermissionDenied && sc.stat_raw(false).is_ok_and(|s| s.entry_type == EntryType::Directory) {
      return is_dir_err(src.2);
    }
    let u = if e.kind() == ErrorKind::AlreadyExists { dst.2 } else { src.2 };
    err_for(confined, e, u, Op::Mut)
  })
}
fn validate_symlink_target_confined(root: &Path, canon_root: &Path, link_rel: &Path, target: &str, url: &Url) -> FsResult<()> {
  let (deny, t) = (|| denied(url, "symlink escapes confinement"), Path::new(target));
  let (depth, comps_path) = if t.is_absolute() {
    (0, t.strip_prefix(canon_root).or_else(|_| t.strip_prefix(root)).map_err(|_| deny())?)
  } else {
    (link_rel.parent().map_or(0, |p| p.components().filter(|c| matches!(c, Component::Normal(_))).count()), t)
  };
  comps_path.components().try_fold(depth, |d, c| match c {
    Component::Normal(_) => Ok(d + 1),
    Component::CurDir => Ok(d),
    Component::ParentDir => d.checked_sub(1).ok_or_else(deny),
    _ => Err(deny()),
  })?;
  Ok(())
}
type SymlinkTarget = (CapHandle, OsString, Option<(PathBuf, PathBuf)>);
fn open_symlink_target(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url, op: Op) -> FsResult<SymlinkTarget> {
  let t = Target::open(path, root, cache, url, op, false, false)?;
  let Some(rp) = root else {
    ensure(!t.is_root, || inv(url, "no filename"))?;
    return Ok((t.handle, t.rel.into_os_string(), None));
  };
  ensure(!t.is_root, || inv(url, "cannot operate on confinement root"))?;
  let leaf = t.rel.file_name().filter(|n| !n.is_empty()).ok_or_else(|| inv(url, "no filename"))?.to_os_string();
  let canon_root = match &t.handle {
    CapHandle::Cached(vd) => vd.canon_root.clone(),
    CapHandle::Owned(_) => std::fs::canonicalize(rp).map_err(|e| err_for(true, e, url, op))?,
  };
  let par = t.rel.parent().unwrap_or_else(|| Path::new(""));
  let par_rel = if par.as_os_str().is_empty() { PathBuf::new() } else { resolve_rel_in_dir(&t.handle, rp, &canon_root, par, true, url, false)?.0 };
  let par_handle = if par_rel.as_os_str().is_empty() { t.handle } else { CapHandle::Owned(t.handle.open_dir(&par_rel).map_err(|e| err_for(true, e, url, op))?) };
  let canon_rel = par_rel.join(&leaf);
  Ok((par_handle, leaf, Some((canon_rel, canon_root))))
}
pub(super) fn symlink_sync(target: &str, link: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url) -> FsResult<()> {
  let (ph, leaf, conf) = open_symlink_target(link, root, cache, url, Op::Mut)?;
  if let (Some(rp), Some((crel, croot))) = (root, &conf) {
    validate_symlink_target_confined(rp, croot, crel, target, url)?;
  }
  #[cfg(not(windows))]
  let res = ph.symlink_contents(target, &leaf);
  #[cfg(windows)]
  let res = if ph.metadata(target).is_ok_and(|m| m.is_dir()) { ph.symlink_dir(target, &leaf) } else { ph.symlink_file(target, &leaf) };
  res.map_err(|e| err_for(conf.is_some(), e, url, Op::Mut))
}
pub(super) fn read_link_sync(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url) -> FsResult<String> {
  let (ph, leaf, conf) = open_symlink_target(path, root, cache, url, Op::Read)?;
  let s = decode_os(ph.read_link_contents(&leaf).map_err(|e| err_for(conf.is_some(), e, url, Op::Read))?.as_os_str(), url)?;
  if let (Some(rp), Some((crel, croot))) = (root, &conf) {
    validate_symlink_target_confined(rp, croot, crel, &s, url)?;
  }
  Ok(s)
}
pub(super) fn read_dir_batch(iter: &mut cap_std::fs::ReadDir, is_conf: bool, url: &Url, limit: usize) -> (VecDeque<FsResult<DirEntry>>, bool) {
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
fn read_loop(dst: &mut [u8], url: &Url, mut f: impl FnMut(&mut [u8], usize) -> FsResult<io::Result<usize>>) -> FsResult<usize> {
  let mut filled = 0;
  while filled < dst.len() {
    match f(&mut dst[filled..], filled)? {
      Ok(0) => break,
      Ok(n) => filled += n,
      Err(e) if e.kind() == ErrorKind::Interrupted => continue,
      Err(e) => return Err(io_err(e, url, Op::Read)),
    }
  }
  Ok(filled)
}

#[inline(always)]
fn write_all_loop(data: &[u8], url: &Url, mut f: impl FnMut(&[u8], usize) -> FsResult<io::Result<usize>>) -> FsResult<usize> {
  let mut written = 0;
  while written < data.len() {
    match f(&data[written..], written)? {
      Ok(0) => return Err(io_err(io::Error::new(ErrorKind::WriteZero, "failed to write whole buffer"), url, Op::Mut)),
      Ok(n) => written += n,
      Err(e) if e.kind() == ErrorKind::Interrupted => continue,
      Err(e) => return Err(io_err(e, url, Op::Mut)),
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
  (buf.truncate(filled), Ok(buf)).1
}

pub(super) fn read_limit_err(len: u64, max: u64, url: &Url) -> FsError {
  fserr(FsErrorCode::PermissionDenied, url, format!("file size {len} exceeds limit of {max} bytes"))
}

pub(super) fn read_to_eof_std(sf: &mut std::fs::File, size_hint: u64, max_bytes: Option<u64>, url: &Url) -> FsResult<Vec<u8>> {
  if let Some(max) = max_bytes {
    ensure(size_hint <= max, || read_limit_err(size_hint, max, url))?;
  }
  let read_cap = max_bytes.map_or(usize::MAX, |max| usize::try_from(max).unwrap_or(usize::MAX).saturating_add(1));
  let check_len = |len: usize| -> FsResult<()> {
    if let Some(max) = max_bytes {
      ensure((len as u64) <= max, || read_limit_err(len as u64, max, url))?;
    }
    Ok(())
  };
  let mut buf = if size_hint == 0 {
    read_chunk_std(sf, SMALL_READ_STACK.min(read_cap), url)?
  } else {
    let cap =
      usize::try_from(size_hint).ok().and_then(|n| n.checked_add(1)).ok_or_else(|| fserr(FsErrorCode::Unknown, url, format!("file size {size_hint} exceeds addressable memory")))?.min(read_cap);
    let mut b = Vec::new();
    read_grow(&mut b, cap, cap, url, |_, dst| read_loop(dst, url, |s, _| Ok(sf.read(s))).map(Some))?;
    b
  };
  check_len(buf.len())?;
  if (size_hint == 0 && buf.len() < SMALL_READ_STACK.min(read_cap)) || (size_hint > 0 && (buf.len() as u64) <= size_hint) {
    return Ok(buf);
  }
  read_grow(&mut buf, read_cap, CHUNK, url, |_, dst| read_loop(dst, url, |s, _| Ok(sf.read(s))).map(Some))?;
  check_len(buf.len())?;
  Ok(buf)
}

pub(super) fn initial_read_len(meta_len: u64, start: u64, rem: Option<u64>) -> usize {
  let est = || meta_len.saturating_sub(start).saturating_add(1).min(CHUNK as u64);
  match rem {
    Some(0) => 0,
    Some(r) => (if meta_len > 0 { r.min(est()) } else { r.min(CHUNK as u64) }) as usize,
    None if meta_len == 0 => SMALL_READ_STACK,
    None => est() as usize,
  }
}

pub(super) fn read_chunk_std(sf: &mut std::fs::File, to_read: usize, url: &Url) -> FsResult<Vec<u8>> {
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

fn read_grow(buf: &mut Vec<u8>, max_len: usize, mut chunk: usize, url: &Url, mut read_next: impl FnMut(usize, &mut [u8]) -> FsResult<Option<usize>>) -> FsResult<()> {
  while buf.len() < max_len {
    let (want, start) = ((max_len - buf.len()).min(chunk), buf.len());
    buf.try_reserve(want).map_err(|e| fserr(FsErrorCode::Unknown, url, format!("failed to allocate read buffer: {e}")))?;
    buf.resize(start + want, 0);
    let Some(filled) = read_next(start, &mut buf[start..])? else {
      buf.truncate(start);
      break;
    };
    buf.truncate(start + filled);
    if filled < want {
      break;
    }
    chunk = (chunk * 2).min(CHUNK);
  }
  Ok(())
}

fn read_at_buf(file: &std::fs::File, offset: u64, dst: &mut [u8], url: &Url) -> FsResult<usize> {
  read_loop(dst, url, |slice, done| Ok(read_at_file(file, slice, offset.checked_add(done as u64).ok_or_else(|| inv(url, "read offset overflow"))?)))
}

fn advance_iov_cursor(bufs: &[Vec<u8>], idx: &mut usize, in_buf: &mut usize, mut rem: usize) {
  while rem > 0 && *idx < bufs.len() {
    let avail = bufs[*idx].len() - *in_buf;
    if rem < avail {
      *in_buf += rem;
      return;
    }
    rem -= avail;
    *idx += 1;
    *in_buf = 0;
  }
}

#[cfg(unix)]
fn preadv_bufs(file: &std::fs::File, offset: u64, bufs: &mut [Vec<u8>], url: &Url) -> FsResult<usize> {
  let (mut total, mut idx, mut in_buf) = (0usize, 0usize, 0usize);
  while idx < bufs.len() {
    if in_buf >= bufs[idx].len() {
      (idx, in_buf) = (idx + 1, 0);
      continue;
    }
    let cur_off = offset.checked_add(total as u64).ok_or_else(|| inv(url, "read offset overflow"))?;
    if cur_off > i64::MAX as u64 {
      break;
    }
    let mut iov = Vec::with_capacity((bufs.len() - idx).min(MAX_IOV));
    let (first, rest) = bufs[idx..].split_first_mut().unwrap();
    iov.push(io::IoSliceMut::new(&mut first[in_buf..]));
    for b in rest.iter_mut().filter(|b| !b.is_empty()).take(MAX_IOV - 1) {
      iov.push(io::IoSliceMut::new(b));
    }
    let n = loop {
      match rustix::io::preadv(file, &mut iov, cur_off) {
        Ok(n) => break n,
        Err(Errno::INTR) => continue,
        Err(e) => return Err(io_err(io::Error::from(e), url, Op::Read)),
      }
    };
    if n == 0 {
      break;
    }
    total += n;
    advance_iov_cursor(bufs, &mut idx, &mut in_buf, n);
  }
  Ok(total)
}

#[cfg(not(unix))]
fn preadv_bufs(file: &std::fs::File, offset: u64, bufs: &mut [Vec<u8>], url: &Url) -> FsResult<usize> {
  let mut total = 0usize;
  for b in bufs {
    if b.is_empty() {
      continue;
    }
    let cur_off = offset.checked_add(total as u64).ok_or_else(|| inv(url, "read offset overflow"))?;
    let n = read_at_buf(file, cur_off, b, url)?;
    total += n;
    if n < b.len() {
      break;
    }
  }
  Ok(total)
}

fn write_vectored_loop(bufs: &[Vec<u8>], url: &Url, mut f: impl FnMut(&[io::IoSlice<'_>], usize) -> FsResult<io::Result<usize>>) -> FsResult<usize> {
  let (mut total, mut idx, mut in_buf) = (0usize, 0usize, 0usize);
  while idx < bufs.len() {
    if in_buf >= bufs[idx].len() {
      (idx, in_buf) = (idx + 1, 0);
      continue;
    }
    let mut iov = Vec::with_capacity((bufs.len() - idx).min(MAX_IOV));
    iov.push(io::IoSlice::new(&bufs[idx][in_buf..]));
    for b in bufs[idx + 1..].iter().filter(|b| !b.is_empty()).take(MAX_IOV - 1) {
      iov.push(io::IoSlice::new(b));
    }
    let n = loop {
      match f(&iov, total)? {
        Ok(0) => return Err(io_err(io::Error::new(ErrorKind::WriteZero, "failed to write whole buffer"), url, Op::Mut)),
        Ok(n) => break n,
        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
        Err(e) => return Err(io_err(e, url, Op::Mut)),
      }
    };
    total += n;
    advance_iov_cursor(bufs, &mut idx, &mut in_buf, n);
  }
  Ok(total)
}

#[cfg(unix)]
type LockKey = (u64, u64);
#[cfg(not(unix))]
type LockKey = String;

struct LockWaiters {
  key: LockKey,
  state: Mutex<WaiterQueue>,
}
impl Drop for LockWaiters {
  fn drop(&mut self) {
    let mut table = lock_mutex(&LOCAL_LOCK_TABLE);
    table.get(&self.key).is_some_and(|w| w.strong_count() == 0).then(|| table.remove(&self.key));
  }
}
static LOCAL_LOCK_TABLE: LazyLock<Mutex<FastHashMap<LockKey, Weak<LockWaiters>>>> = LazyLock::new(|| Mutex::new(FastHashMap::default()));

pub(super) struct LocalFileHandle {
  file: RwLock<Option<Arc<std::fs::File>>>,
  waiters: Arc<LockWaiters>,
  url: Url,
  can_read: bool,
  can_write: bool,
  append: bool,
  max_read_bytes: Option<u64>,
  bytes_read: Arc<AtomicU64>,
}
impl LocalFileHandle {
  pub(super) fn new(file: std::fs::File, meta: &Metadata, url: Url, can_read: bool, can_write: bool, append: bool, max_read_bytes: Option<u64>) -> Self {
    #[cfg(unix)]
    let key = dev_ino_of(meta);
    #[cfg(not(unix))]
    let key = (meta, url.as_str().to_owned()).1;
    let waiters = {
      let mut table = lock_mutex(&LOCAL_LOCK_TABLE);
      table.get(&key).and_then(Weak::upgrade).unwrap_or_else(|| {
        #[cfg(unix)]
        let k2 = key;
        #[cfg(not(unix))]
        let k2 = key.clone();
        let arc = Arc::new(LockWaiters { key: k2, state: Mutex::new(WaiterQueue::default()) });
        table.insert(key, Arc::downgrade(&arc));
        arc
      })
    };
    Self { file: RwLock::new(Some(Arc::new(file))), waiters, url, can_read, can_write, append, max_read_bytes, bytes_read: Arc::new(AtomicU64::new(0)) }
  }
  fn wake_waiters(&self) {
    WaiterQueue::wake(lock_mutex(&self.waiters.state).take_all());
  }
  fn close_inner(&self) {
    drop(lock_write(&self.file).take());
    self.wake_waiters();
  }
  fn try_lock_raw(&self, exclusive: bool) -> FsResult<bool> {
    let file = self.get_file()?;
    match if exclusive { file.try_lock() } else { file.try_lock_shared() } {
      Ok(()) => Ok(true),
      Err(std::fs::TryLockError::WouldBlock) => Ok(false),
      Err(std::fs::TryLockError::Error(e)) => Err(io_err(e, &self.url, Op::Mut)),
    }
  }
  fn try_lock_sync(&self, exclusive: bool) -> FsResult<()> {
    ensure(self.try_lock_raw(exclusive)?, || fserr(FsErrorCode::Busy, &self.url, "file is locked"))?;
    (!exclusive).then(|| self.wake_waiters());
    Ok(())
  }
  fn lock_async(&self, exclusive: bool) -> BoxFuture<'_, FsResult<()>> {
    match self.try_lock_sync(exclusive) {
      Err(e) if e.code == FsErrorCode::Busy => {}
      res => return ready_fut(res),
    }
    Box::pin(async move {
      let mut backoff_ms = 1u64;
      loop {
        let notified = WaiterFuture::new(
          |slot, waker| {
            let mut st = lock_mutex(&self.waiters.state);
            match self.try_lock_raw(exclusive) {
              Ok(false) => (st.register(slot, waker), Poll::Pending).1,
              res => (st.unregister(slot), Poll::Ready(res.map(|_| ()))).1,
            }
          },
          |slot| lock_mutex(&self.waiters.state).unregister(slot),
        );
        let timer = cordis_core::sleep_ms(backoff_ms);
        pin_mut!(notified, timer);
        match future::select(notified, timer).await {
          future::Either::Left((res, _)) => return ((res.is_ok() && !exclusive).then(|| self.wake_waiters()), res).1,
          future::Either::Right(((), _)) => backoff_ms = (backoff_ms * 2).min(50),
        }
      }
    })
  }
  fn get_file(&self) -> FsResult<Arc<std::fs::File>> {
    lock_read(&self.file).as_ref().map(Arc::clone).ok_or_else(|| inv(&self.url, "file handle is closed"))
  }
  fn get_file_for(&self, allowed: bool, what: &str) -> FsResult<Arc<std::fs::File>> {
    let file = self.get_file()?;
    ensure(allowed, || fserr(FsErrorCode::PermissionDenied, &self.url, format!("file handle not opened for {what}")))?;
    Ok(file)
  }
  fn run_with<T: Send + 'static>(&self, res: FsResult<Arc<std::fs::File>>, f: impl FnOnce(Arc<std::fs::File>, Url) -> FsResult<T> + Send + 'static) -> BoxFuture<'_, FsResult<T>> {
    let url = self.url.clone();
    Box::pin(async move { spawn_fs(move || f(res?, url)).await })
  }
  fn run_write(&self, offset: u64, is_empty: bool, want_pos: bool, f: impl FnOnce(&std::fs::File, &Url, bool) -> FsResult<usize> + Send + 'static) -> BoxFuture<'_, FsResult<(usize, u64)>> {
    let file_res = self.get_file_for(self.can_write, "writing");
    if is_empty {
      return ready_fut(file_res.map(|_| (0, offset)));
    }
    let append = self.append;
    self.run_with(file_res, move |file, url| {
      let n = f(&file, &url, append)?;
      let pos = if append {
        if want_pos {
          use std::io::Seek as _;
          (&*file).stream_position().map_err(|e| io_err(e, &url, Op::Mut))?
        } else {
          0
        }
      } else {
        offset.saturating_add(n as u64)
      };
      Ok((n, pos))
    })
  }
  fn write_impl(&self, offset: u64, data: Vec<u8>, want_pos: bool) -> BoxFuture<'_, FsResult<(usize, u64)>> {
    self.run_write(offset, data.is_empty(), want_pos, move |file, url, append| {
      if append {
        use std::io::Write as _;
        write_all_loop(&data, url, |slice, _| Ok((&*file).write(slice)))
      } else {
        write_all_loop(&data, url, |slice, done| Ok(write_at_file(file, slice, offset.checked_add(done as u64).ok_or_else(|| inv(url, "write offset overflow"))?)))
      }
    })
  }
  fn write_vectored_impl(&self, offset: u64, bufs: Vec<Vec<u8>>, want_pos: bool) -> BoxFuture<'_, FsResult<(usize, u64)>> {
    self.run_write(offset, bufs.iter().all(Vec::is_empty), want_pos, move |file, url, append| {
      if append {
        use std::io::Write as _;
        write_vectored_loop(&bufs, url, |iov, _| Ok((&*file).write_vectored(iov)))
      } else {
        #[cfg(unix)]
        {
          write_vectored_loop(&bufs, url, |iov, done| {
            let cur_off = offset.checked_add(done as u64).filter(|&o| o <= i64::MAX as u64).ok_or_else(|| inv(url, "write offset overflow"))?;
            Ok(rustix::io::pwritev(file, iov, cur_off).map_err(io::Error::from))
          })
        }
        #[cfg(not(unix))]
        {
          let mut total = 0usize;
          for b in &bufs {
            if !b.is_empty() {
              total += write_all_loop(b, url, |slice, done| {
                let cur_off = offset.checked_add((total + done) as u64).ok_or_else(|| inv(url, "write offset overflow"))?;
                Ok(write_at_file(file, slice, cur_off))
              })?;
            }
          }
          Ok(total)
        }
      }
    })
  }
}
impl FileHandle for LocalFileHandle {
  fn read_at(&self, offset: u64, len: usize) -> BoxFuture<'_, FsResult<Vec<u8>>> {
    let file_res = self.get_file_for(self.can_read, "reading");
    if len == 0 || (cfg!(unix) && offset > i64::MAX as u64) {
      return ready_fut(file_res.map(|_| Vec::new()));
    }
    let (max_read_bytes, bytes_read) = (self.max_read_bytes, Arc::clone(&self.bytes_read));
    self.run_with(file_res, move |file, url| {
      let mut max_len = len.min(MAX_READ_AT_LEN);
      if let Some(max) = max_read_bytes {
        let already = bytes_read.load(Ordering::Acquire);
        ensure(already <= max, || read_limit_err(already, max, &url))?;
        let probe = usize::try_from(max - already).unwrap_or(usize::MAX).saturating_add(1);
        max_len = max_len.min(probe);
      }
      let out = if max_len <= SMALL_READ_STACK {
        read_chunk_with(max_len, |dst| read_at_buf(&file, offset, dst, &url))?
      } else {
        let meta_hint = file.metadata().ok().map_or(0, |m| m.len()).saturating_sub(offset);
        let first_cap = if meta_hint == 0 { SMALL_READ_STACK.min(max_len) } else { usize::try_from(meta_hint).unwrap_or(max_len).saturating_add(1).min(max_len) };
        let mut out = read_chunk_with(first_cap, |dst| read_at_buf(&file, offset, dst, &url))?;
        if out.len() == first_cap {
          let init_chunk = SMALL_READ_STACK.max(CHUNK.min(max_len - out.len()));
          read_grow(&mut out, max_len, init_chunk, &url, |start, dst| match offset.checked_add(start as u64).filter(|&o| !cfg!(unix) || o <= i64::MAX as u64) {
            Some(cur_off) => read_at_buf(&file, cur_off, dst, &url).map(Some),
            None => Ok(None),
          })?;
        }
        out
      };
      if let Some(max) = max_read_bytes
        && !out.is_empty()
      {
        let new_total = bytes_read.fetch_add(out.len() as u64, Ordering::AcqRel).saturating_add(out.len() as u64);
        ensure(new_total <= max, || read_limit_err(new_total, max, &url))?;
      }
      Ok(out)
    })
  }
  fn read_vectored_at(&self, offset: u64, lens: Vec<usize>) -> BoxFuture<'_, FsResult<Vec<Vec<u8>>>> {
    let file_res = self.get_file_for(self.can_read, "reading");
    let max_read_bytes = self.max_read_bytes;
    let total_budget = if let Some(max) = max_read_bytes {
      let already = self.bytes_read.load(Ordering::Acquire);
      if already > max {
        return ready_fut(file_res.and_then(|_| Err(read_limit_err(already, max, &self.url))));
      }
      MAX_READ_AT_LEN.min(usize::try_from(max - already).unwrap_or(usize::MAX).saturating_add(1))
    } else {
      MAX_READ_AT_LEN
    };
    let (mut rem, mut total) = (total_budget, 0usize);
    let mut clamped = Vec::with_capacity(lens.len());
    for len in lens {
      let take = len.min(rem);
      clamped.push(take);
      rem -= take;
      total += take;
    }
    if total == 0 || (cfg!(unix) && offset > i64::MAX as u64) {
      return ready_fut(file_res.map(|_| vec![Vec::new(); clamped.len()]));
    }
    let bytes_read = Arc::clone(&self.bytes_read);
    self.run_with(file_res, move |file, url| {
      let mut bufs = Vec::with_capacity(clamped.len());
      for l in clamped {
        let mut v = Vec::new();
        if l > 0 {
          v.try_reserve_exact(l).map_err(|e| fserr(FsErrorCode::Unknown, &url, format!("failed to allocate read buffer: {e}")))?;
          v.resize(l, 0);
        }
        bufs.push(v);
      }
      let read_n = preadv_bufs(&file, offset, &mut bufs, &url)?;
      if let Some(max) = max_read_bytes
        && read_n > 0
      {
        let new_total = bytes_read.fetch_add(read_n as u64, Ordering::AcqRel).saturating_add(read_n as u64);
        ensure(new_total <= max, || read_limit_err(new_total, max, &url))?;
      }
      let mut rem = read_n;
      for b in &mut bufs {
        let filled = b.len().min(rem);
        b.truncate(filled);
        rem -= filled;
      }
      Ok(bufs)
    })
  }
  fwd_file_handle! {
    write_at(&self, offset: u64, data: Vec<u8>) -> usize => { let f = self.write_impl(offset, data, false); Box::pin(async move { f.await.map(|(n, _)| n) }) };
    write_vectored_at(&self, offset: u64, bufs: Vec<Vec<u8>>) -> usize => { let f = self.write_vectored_impl(offset, bufs, false); Box::pin(async move { f.await.map(|(n, _)| n) }) };
    append_write(&self, offset: u64, data: Vec<u8>) -> (usize, u64) => self.write_impl(offset, data, true);
    append_write_vectored(&self, offset: u64, bufs: Vec<Vec<u8>>) -> (usize, u64) => self.write_vectored_impl(offset, bufs, true);
    truncate(&self, len: u64) -> () => self.run_with(self.get_file_for(self.can_write, "writing"), move |file, url| file.set_len(len).map_err(|e| io_err(e, &url, Op::Mut)));
    stat(&self) -> Stats => self.run_with(self.get_file(), move |file, url| file.metadata().map(|m| std_to_stats(&m)).map_err(|e| io_err(e, &url, Op::Read)));
    set_permissions(&self, mode: u32) -> () => self.run_with(self.get_file_for(self.can_write, "writing"), move |file, url| {
      #[cfg(unix)]
      let perms = std::fs::Permissions::from_mode(mode & 0o7777);
      #[cfg(not(unix))]
      let perms = {
        let mut p = file.metadata().map_err(|e| io_err(e, &url, Op::Mut))?.permissions();
        p.set_readonly((mode & 0o222) == 0);
        p
      };
      file.set_permissions(perms).map_err(|e| io_err(e, &url, Op::Mut))
    });
    set_times(&self, times: FileTimes) -> () => self.run_with(self.get_file_for(self.can_write, "writing"), move |file, url| {
      let mut st = std::fs::FileTimes::new();
      st = times.accessed_ms.map(|a| ms_to_system_time(a, &url)).transpose()?.map_or(st, |a| st.set_accessed(a));
      st = times.modified_ms.map(|m| ms_to_system_time(m, &url)).transpose()?.map_or(st, |m| st.set_modified(m));
      file.set_times(st).map_err(|e| io_err(e, &url, Op::Mut))
    });
    sync_data(&self) -> () => self.run_with(self.get_file(), move |file, url| file.sync_data().map_err(|e| io_err(e, &url, Op::Mut)));
    sync_all(&self) -> () => self.run_with(self.get_file(), move |file, url| file.sync_all().map_err(|e| io_err(e, &url, Op::Mut)));
    lock(&self) -> () => self.lock_async(true);
    lock_shared(&self) -> () => self.lock_async(false);
    try_lock(&self) -> () => ready_fut(self.try_lock_sync(true));
    try_lock_shared(&self) -> () => ready_fut(self.try_lock_sync(false));
    unlock(&self) -> () => ready_fut(self.get_file().and_then(|f| f.unlock().map_err(|e| io_err(e, &self.url, Op::Mut)).map(|()| (drop(f), self.wake_waiters()).1)));
    close(&self) -> () => ready_fut((self.close_inner(), Ok(())).1);
  }
}
impl Drop for LocalFileHandle {
  fn drop(&mut self) {
    self.close_inner();
  }
}

pub(super) fn stream_from_file(sf: std::fs::File, initial: Option<Vec<u8>>, rem: Option<u64>, max_read: Option<(u64, u64)>, url: Url) -> ByteStream {
  let queue = initial.filter(|b| !b.is_empty()).map_or_else(VecDeque::new, |b| VecDeque::from([Ok(b)]));
  batched_stream((sf, rem, max_read), queue, url, |(mut sf, mut rem, mut max_read), u| {
    let mut batch = VecDeque::with_capacity(READ_BATCH_CHUNKS);
    for _ in 0..READ_BATCH_CHUNKS {
      let mut to_read = rem.map_or(CHUNK, |r| r.min(CHUNK as u64) as usize);
      if let Some((read_so_far, max)) = max_read {
        ensure(read_so_far <= max, || read_limit_err(read_so_far, max, u))?;
        let probe = usize::try_from(max - read_so_far).unwrap_or(usize::MAX).saturating_add(1);
        to_read = to_read.min(probe);
      }
      if to_read == 0 {
        break;
      }
      let buf = read_chunk_std(&mut sf, to_read, u)?;
      let n = buf.len();
      if let Some((ref mut read_so_far, max)) = max_read {
        *read_so_far = read_so_far.saturating_add(n as u64);
        ensure(*read_so_far <= max, || read_limit_err(*read_so_far, max, u))?;
      }
      (n > 0).then(|| (rem = rem.map(|r| r.saturating_sub(n as u64)), batch.push_back(Ok(buf))));
      if n < to_read {
        return Ok((batch, None));
      }
    }
    Ok((batch, (rem != Some(0)).then_some((sf, rem, max_read))))
  })
}
pub(super) type BatchFn<S, T> = fn(S, &Url) -> FsResult<(VecDeque<FsResult<T>>, Option<S>)>;
pub(super) fn batched_stream<S: Send + 'static, T: Send + 'static>(
  state: S, initial: VecDeque<FsResult<T>>, url: Url, next_batch: BatchFn<S, T>,
) -> std::pin::Pin<Box<dyn futures_util::Stream<Item = FsResult<T>> + Send>> {
  Box::pin(stream::unfold((Some(state), initial, Arc::new(url)), move |(st_opt, mut q, u)| async move {
    if let Some(item) = q.pop_front() {
      return Some((item, (st_opt, q, u)));
    }
    let (st, u_t) = (st_opt?, Arc::clone(&u));
    match spawn_fs(move || next_batch(st, &u_t)).await {
      Ok((mut batch, next_st)) => Some((batch.pop_front()?, (next_st, batch, u))),
      Err(e) => Some((Err(e), (None, VecDeque::new(), u))),
    }
  }))
}
pub(super) async fn stream_write_chunks<F: Send + 'static>(
  mut file: F, mut body: ByteStream, url: &Arc<Url>, is_conf: bool, flush_first: bool, write_fn: fn(&mut F, &[u8]) -> io::Result<()>,
) -> FsResult<(F, Vec<u8>)> {
  let (mut pending, mut wrote_first) = (Vec::new(), false);
  while let Some(chunk) = body.next().await.transpose()? {
    if chunk.is_empty() {
      continue;
    }
    let direct = pending.is_empty() && (chunk.len() >= CHUNK || (flush_first && !wrote_first));
    if !direct {
      pending.is_empty().then(|| pending.reserve(CHUNK.min(chunk.len().max(8192))));
      pending.extend_from_slice(&chunk);
      if pending.len() < CHUNK {
        continue;
      }
    }
    wrote_first |= direct;
    let (batch, u) = (if direct { chunk } else { std::mem::take(&mut pending) }, Arc::clone(url));
    let (next_f, mut buf) = spawn_fs(move || write_fn(&mut file, &batch).map_err(|e| err_for(is_conf, e, &u, Op::Mut)).map(|()| (file, batch))).await?;
    file = next_f;
    (!direct).then(|| (buf.clear(), pending = buf));
  }
  Ok((file, pending))
}
pub(super) type OpenWriteResult = (std::fs::File, Option<(u64, u64)>, u64);
pub(super) fn open_for_write(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url, opts: &WriteOptions, truncate_on_open: bool) -> FsResult<OpenWriteResult> {
  let (no_im, create_new) = (opts.if_match.is_none(), opts.if_match.is_none() && opts.exclusive);
  let spec = SafeOpenOptions {
    read: false,
    write: !opts.append,
    append: opts.append,
    create: no_im && !opts.exclusive,
    create_new,
    truncate: truncate_on_open && no_im && !opts.append && !opts.exclusive,
    mode: no_im.then_some(opts.mode).flatten(),
    ..Default::default()
  };
  let (sf, meta) = open_local(path, root, cache, url, Op::Mut, spec, opts.if_match.as_deref())?;
  let (orig_len, created, me) = (meta.len(), create_new.then(|| dev_ino_of(&meta)), |e| io_err(e, url, Op::Mut));
  let prep = (|| -> FsResult<()> {
    #[cfg(unix)]
    opts.mode.map(|m| sf.set_permissions(std::fs::Permissions::from_mode(m & 0o7777))).transpose().map_err(me)?;
    (!no_im && !opts.append).then(|| sf.set_len(0)).transpose().map_err(me)?;
    Ok(())
  })();
  if let Err(err) = prep {
    drop(sf);
    if let Some(di) = created {
      unlink_if_inode(path, root, cache, di, url);
    }
    return Err(err);
  }
  Ok((sf, created, orig_len))
}

enum ConfinedTarget {
  Direct,
  Cached,
  Rel(PathBuf),
}
fn resolve_confined_dir(vd: &ConfinedDir, rel: &Path, fl: bool, t: bool, url: &Url, mut batch_parent: Option<&mut Option<(PathBuf, CapDir)>>) -> FsResult<(ConfinedTarget, Url, Stats)> {
  if fl
    && !t
    && let (Some(par), Some(leaf)) = (rel.parent(), rel.file_name())
  {
    if par.as_os_str().is_empty() {
      if let Ok(Some(st)) = try_stat_nofollow(&vd.dir, Path::new(leaf), true) {
        return Ok((ConfinedTarget::Direct, vd.join_canon_url(rel, false, url)?, st));
      }
    } else if let Some(ref mut slot) = batch_parent
      && let Some((cp, cd)) = slot.as_ref()
      && cp == par
      && let Ok(Some(st)) = try_stat_nofollow(cd, Path::new(leaf), true)
    {
      return Ok((ConfinedTarget::Cached, vd.join_canon_url(rel, false, url)?, st));
    }
  }
  let (target_rel, trail_u, leaf_meta) = if !fl && !rel.as_os_str().is_empty() {
    (vd.resolve_parent_leaf(rel, url, true, true)?, false, None)
  } else if let Some(ref mut slot) = batch_parent {
    let (rr, tu, lm, par_dir) = resolve_rel_in_dir(&vd.dir, &vd.root, &vd.canon_root, rel, fl && t, url, false)?;
    if let Some(pd) = par_dir
      && let Some(par) = rr.parent().filter(|p| !p.as_os_str().is_empty() && rel.parent() == Some(*p))
    {
      **slot = Some((par.to_path_buf(), pd));
    }
    (rr, tu, lm)
  } else {
    vd.resolve_rel(rel, fl && t, url, false)?
  };
  let canonical = vd.join_canon_url(&target_rel, trail_u, url)?;
  let m = match leaf_meta {
    Some(m) if fl && !target_rel.as_os_str().is_empty() => m,
    _ => cap_meta(&vd.dir, &target_rel, fl).map_err(|err| err_for(true, err, &canonical, Op::Other))?,
  };
  let stats = cap_to_stats(&m);
  ensure_dir_stats(&stats, t, &canonical)?;
  Ok((ConfinedTarget::Rel(target_rel), canonical, stats))
}
fn read_opened_file(mut file: std::fs::File, canonical: Url, inline_limit: usize, max_read_bytes: Option<u64>, confined: bool) -> FsResult<ResolveAndOpenResult> {
  let meta = file.metadata().map_err(|e| err_for(confined, e, &canonical, Op::Read))?;
  let stats = std_to_stats(&meta);
  if stats.entry_type != EntryType::File {
    return Ok(ResolveAndOpenResult { url: canonical, stats, body: OpenedBody::None });
  }
  if let Some(max) = max_read_bytes {
    ensure(meta.len() <= max, || read_limit_err(meta.len(), max, &canonical))?;
  }
  if meta.len() > inline_limit as u64 {
    return Ok(ResolveAndOpenResult { url: canonical.clone(), stats, body: OpenedBody::Stream(stream_from_file(file, None, None, max_read_bytes.map(|m| (0, m)), canonical)) });
  }
  let max_probe = max_read_bytes.map_or(usize::MAX, |m| usize::try_from(m).unwrap_or(usize::MAX).saturating_add(1));
  let cap_plus_one = inline_limit.saturating_add(1).min(max_probe);
  let first_cap = if meta.len() == 0 { cap_plus_one.min(SMALL_READ_STACK) } else { usize::try_from(meta.len()).unwrap_or(inline_limit).saturating_add(1).min(cap_plus_one) };
  let mut buf = read_chunk_std(&mut file, first_cap, &canonical)?;
  if buf.len() == first_cap && buf.len() < cap_plus_one {
    buf.extend_from_slice(&read_chunk_std(&mut file, cap_plus_one - buf.len(), &canonical)?);
  }
  if let Some(max) = max_read_bytes {
    ensure((buf.len() as u64) <= max, || read_limit_err(buf.len() as u64, max, &canonical))?;
  }
  let body = if buf.len() <= inline_limit {
    OpenedBody::Inline(buf)
  } else {
    let read_so_far = buf.len() as u64;
    OpenedBody::Stream(stream_from_file(file, Some(buf), None, max_read_bytes.map(|m| (read_so_far, m)), canonical.clone()))
  };
  Ok(ResolveAndOpenResult { url: canonical, stats, body })
}

pub(super) fn resolve_with_root(
  url: &Url, opened: Option<(&Path, Result<&ConfinedRoot, &FsError>)>, follow: bool, inline_limit: Option<usize>, max_read_bytes: Option<u64>, mut batch_parent: Option<&mut Option<(PathBuf, CapDir)>>,
) -> FsResult<ResolveAndOpenResult> {
  let none = |url, stats| Ok(ResolveAndOpenResult { url, stats, body: OpenedBody::None });
  let inline = inline_limit.filter(|&l| l > 0);
  let (p, t) = to_path_cow(url)?;
  let (e, fl) = (to_entry(&p), follow || t);
  let Some((rp, res)) = opened else {
    let canonical = if !fl && let (Some(par), Some(leaf)) = (e.parent(), e.file_name()) {
      let mut c = to_path(&resolve_realpath_sync(par, false, None, None, url, true)?)?.0;
      c.push(decode_os(leaf, url)?);
      path_to_url(&c, false, url)?
    } else {
      resolve_realpath_sync(&p, fl && t, None, None, url, false)?
    };
    let (cp, _) = to_path_cow(&canonical)?;
    let stats = stat_sync(&to_entry(&cp), None, None, fl, t, &canonical)?;
    let Some(lim) = inline.filter(|_| stats.entry_type == EntryType::File) else { return none(canonical, stats) };
    let (file, _) = open_local(&to_entry(&cp), None, None, &canonical, Op::Read, SafeOpenOptions::read_only(), None)?;
    return read_opened_file(file, canonical, lim, max_read_bytes, false);
  };
  let rel = clean_rel_cow(rp, &e, url)?;
  match res {
    Err(err) => Err(fserr(err.code, url, err.message.clone())),
    Ok(ConfinedRoot::File { identity, dir, name }) => {
      ensure(rel.as_os_str().is_empty() && !t, || not_dir(url))?;
      let canonical = path_to_url(&identity.canon_path, false, url)?;
      let stat_file = |fl| cap_meta(dir, Path::new(name), fl).map(|m| cap_to_stats(&m));
      let Some(lim) = inline else {
        return none(canonical.clone(), stat_file(fl).map_err(|err| err_for(true, err, &canonical, Op::Other))?);
      };
      if !fl {
        let stats = stat_file(false).map_err(|err| err_for(true, err, &canonical, Op::Other))?;
        if stats.entry_type != EntryType::File {
          return none(canonical, stats);
        }
      }
      match dir.open_with(name, &SafeOpenOptions::read_only().to_cap_options(!fl)) {
        Ok(f) => read_opened_file(f.into_std(), canonical, lim, max_read_bytes, true),
        Err(err) => {
          if let Some(st) = (!is_escape_err(&err)).then(|| stat_file(fl).ok()).flatten().filter(|s| s.entry_type != EntryType::File) {
            return none(canonical, st);
          }
          Err(err_for(true, err, &canonical, Op::Read))
        }
      }
    }
    Ok(ConfinedRoot::Dir(vd)) => {
      let (target, canonical, stats) = resolve_confined_dir(vd, &rel, fl, t, url, batch_parent.as_deref_mut())?;
      let Some(lim) = inline.filter(|_| stats.entry_type == EntryType::File) else { return none(canonical, stats) };
      let ro = SafeOpenOptions::read_only();
      let f = match target {
        ConfinedTarget::Direct => open_in_cap_dir(&vd.dir, &rel, ro, true, true),
        ConfinedTarget::Cached => match (batch_parent.as_deref(), rel.file_name()) {
          (Some(Some((_, cached_dir))), Some(leaf)) => open_in_cap_dir(cached_dir, Path::new(leaf), ro, true, true),
          _ => open_in_cap_dir(&vd.dir, &rel, ro, false, true),
        },
        ConfinedTarget::Rel(target_rel) if target_rel.as_os_str().is_empty() => return none(canonical, stats),
        ConfinedTarget::Rel(target_rel) => open_in_cap_dir(&vd.dir, &target_rel, ro, is_single_comp(&target_rel), true),
      }
      .map_err(|err| err_for(true, err, &canonical, Op::Read))?;
      read_opened_file(f, canonical, lim, max_read_bytes, true)
    }
  }
}

enum WalkRoot {
  Uninit { root_path: Option<PathBuf>, roots: Arc<RootCache> },
  Confined { vd: Arc<ConfinedDir> },
  Unconfined,
}
enum LocalWalkDir {
  Root,
  Child(String),
  Jump(PathBuf),
}
pub(super) struct LocalWalkState {
  driver: WalkDriver<LocalWalkDir>,
  backend: LocalWalkBackend,
}
struct LocalWalkBackend {
  root: WalkRoot,
  root_url: Url,
  follow_symlinks: bool,
  dir_stack: Vec<CapDir>,
  path_stack: Vec<PathBuf>,
  #[cfg(unix)]
  dir_buf: Vec<std::mem::MaybeUninit<u8>>,
}
fn open_walk_dir(parent: Option<&CapDir>, path: &Path) -> io::Result<CapDir> {
  match parent {
    Some(p) => open_dir_step(p, path.as_os_str(), false),
    None => open_dir_step(&open_ambient_dir(path)?, OsStr::new("."), false),
  }
}
fn open_rel_walk_dir(root_dir: &CapDir, rel: &Path) -> io::Result<CapDir> {
  reopen_rel_dir(root_dir, rel, false)
}
impl LocalWalkBackend {
  fn read_dir_entries(&mut self, is_conf: bool) -> FsResult<Option<Vec<DirEntry>>> {
    let Some(dir) = self.dir_stack.last() else { return Ok(None) };
    let (mut entries, map_e) = (Vec::new(), |e| err_for(is_conf, e, &self.root_url, Op::Other));
    #[cfg(unix)]
    {
      use rustix::fs::{FileType, RawDir};
      use std::os::fd::AsFd as _;
      self.dir_buf.is_empty().then(|| self.dir_buf.resize(16 * 1024, std::mem::MaybeUninit::uninit()));
      let mut rd = RawDir::new(dir.as_fd(), self.dir_buf.as_mut_slice());
      while let Some(raw) = rd.next() {
        let ent = raw.map_err(|e| map_e(io::Error::from(e)))?;
        let name_bytes = ent.file_name().to_bytes();
        if name_bytes == b"." || name_bytes == b".." {
          continue;
        }
        let name = std::str::from_utf8(name_bytes).map_err(|_| inv(&self.root_url, "non-UTF-8 path"))?.to_owned();
        let entry_type = match ent.file_type() {
          FileType::RegularFile => EntryType::File,
          FileType::Directory => EntryType::Directory,
          FileType::Symlink => EntryType::Symlink,
          FileType::Unknown => {
            let ft = dir.symlink_metadata(&name).map_err(map_e)?.file_type();
            entry_type_of(ft.is_file(), ft.is_dir(), ft.is_symlink())
          }
          _ => EntryType::Other,
        };
        entries.push(DirEntry { name, entry_type });
      }
    }
    #[cfg(not(unix))]
    for raw in dir.entries().map_err(map_e)? {
      let ent = raw.map_err(map_e)?;
      let ft = ent.file_type().map_err(map_e)?;
      entries.push(DirEntry { name: decode_os(&ent.file_name(), &self.root_url)?, entry_type: entry_type_of(ft.is_file(), ft.is_dir(), ft.is_symlink()) });
    }
    Ok(Some(entries))
  }
}

impl WalkBackend for LocalWalkBackend {
  type Dir = LocalWalkDir;
  fn child_dir(_parent: &LocalWalkDir, name: &str) -> LocalWalkDir {
    LocalWalkDir::Child(name.to_owned())
  }
  fn init(&mut self, root_url: &Url, follow_symlinks: bool, same_fs: bool) -> impl std::future::Future<Output = FsResult<Option<(LocalWalkDir, Option<u64>, Option<Url>)>>> {
    std::future::ready((|| {
      let WalkRoot::Uninit { root_path, roots } = std::mem::replace(&mut self.root, WalkRoot::Unconfined) else { return Ok(None) };
      self.follow_symlinks = follow_symlinks;
      let entry = to_entry(&to_path_cow(root_url)?.0).into_owned();
      let (opened, canon, root_rel) = if let Some(rp) = root_path {
        let vd = get_or_open_root(Some(&roots), &rp, root_url, Op::Other)?;
        let start_rel = clean_rel(&rp, &entry, root_url)?;
        let rr = if start_rel.as_os_str().is_empty() { PathBuf::new() } else { vd.resolve_rel(&start_rel, true, root_url, false)?.0 };
        let opened = open_rel_walk_dir(&vd.dir, &rr).map_err(|e| err_for(true, e, root_url, Op::Other))?;
        let canon = follow_symlinks.then(|| vd.join_canon_url(&rr, true, root_url)).transpose()?;
        self.root = WalkRoot::Confined { vd };
        (opened, canon, rr)
      } else {
        let opened = open_walk_dir(None, &entry).map_err(|e| io_err(e, root_url, Op::Other))?;
        let canon = follow_symlinks.then(|| resolve_realpath_sync(&entry, true, None, None, root_url, false)).transpose()?;
        (opened, canon, entry)
      };
      let dev = same_fs.then(|| opened.dir_metadata().ok().and_then(|m| cap_to_stats(&m).dev)).flatten();
      self.dir_stack.push(opened);
      follow_symlinks.then(|| self.path_stack.push(root_rel));
      Ok(Some((LocalWalkDir::Root, dev, canon)))
    })())
  }
  fn read_dir(&mut self, dir: &LocalWalkDir, _dir_url: &Url, depth: usize) -> impl std::future::Future<Output = FsResult<Option<Vec<DirEntry>>>> {
    std::future::ready((|| {
      let is_conf = matches!(self.root, WalkRoot::Confined { .. });
      if !matches!(dir, LocalWalkDir::Root) {
        let target_len = depth.saturating_sub(1);
        self.dir_stack.truncate(target_len);
        self.follow_symlinks.then(|| self.path_stack.truncate(target_len));
        let open_res = match dir {
          LocalWalkDir::Child(leaf) => {
            let Some(parent) = self.dir_stack.last() else { return Ok(None) };
            open_walk_dir(Some(parent), Path::new(leaf)).map(|d| (d, self.follow_symlinks.then(|| self.path_stack.last().map(|p| p.join(leaf))).flatten()))
          }
          LocalWalkDir::Jump(tp) => match &self.root {
            WalkRoot::Confined { vd } => open_rel_walk_dir(&vd.dir, tp),
            WalkRoot::Unconfined => open_walk_dir(None, tp),
            WalkRoot::Uninit { .. } => return Ok(None),
          }
          .map(|d| (d, self.follow_symlinks.then(|| tp.clone()))),
          LocalWalkDir::Root => unreachable!(),
        };
        match open_res {
          Ok((opened, next_path)) => (self.dir_stack.push(opened), next_path.map(|p| self.path_stack.push(p))).0,
          Err(e) => {
            let fe = err_for(is_conf, e, &self.root_url, Op::Other);
            return if is_conf && fe.code == FsErrorCode::InterceptDenied { Ok(None) } else { Err(fe) };
          }
        }
      }
      self.read_dir_entries(is_conf)
    })())
  }
  fn stat_child(&self, _parent: &LocalWalkDir, name: &str, _url: &Url) -> impl std::future::Future<Output = FsResult<Option<Stats>>> {
    std::future::ready((|| {
      let Some(cur_dir) = self.dir_stack.last() else { return Ok(None) };
      let is_conf = matches!(self.root, WalkRoot::Confined { .. });
      let map = |e: io::Error| if e.kind() == ErrorKind::NotFound || (is_conf && is_escape_err(&e)) { Ok(None) } else { Err(err_for(is_conf, e, &self.root_url, Op::Other)) };
      #[cfg(target_os = "linux")]
      match super::io_util::statx_lstat(cur_dir, Path::new(name)) {
        Ok(st) => return Ok(Some(st)),
        Err(e) if e.raw_os_error() != Some(Errno::NOSYS.raw_os_error()) => return map(e),
        Err(_) => {}
      }
      cur_dir.symlink_metadata(name).map(|m| Some(cap_to_stats(&m))).or_else(map)
    })())
  }
  fn resolve_symlink(&mut self, _parent: &LocalWalkDir, name: &str, sym_url: &Url) -> impl std::future::Future<Output = FsResult<Option<(Url, EntryType, LocalWalkDir, Option<Stats>)>>> {
    std::future::ready((|| {
      let path = self.path_stack.last().map_or_else(|| PathBuf::from(name), |p| p.join(name));
      match &self.root {
        WalkRoot::Confined { vd } => {
          let (rr, _, leaf_meta) = vd.resolve_rel(&path, false, sym_url, false)?;
          let m = leaf_meta.map_or_else(|| cap_meta(&vd.dir, &rr, true).map_err(|e| err_for(true, e, sym_url, Op::Other)), Ok)?;
          let st = cap_to_stats(&m);
          Ok(Some((vd.join_canon_url(&rr, st.entry_type == EntryType::Directory, sym_url)?, st.entry_type, LocalWalkDir::Jump(rr), Some(st))))
        }
        WalkRoot::Unconfined => {
          let canon = resolve_realpath_sync(&path, false, None, None, sym_url, false)?;
          let cp = to_path_cow(&canon)?.0.into_owned();
          let st = std_to_stats(&std::fs::metadata(&cp).map_err(|e| io_err(e, sym_url, Op::Other))?);
          Ok(Some((canon, st.entry_type, LocalWalkDir::Jump(cp), Some(st))))
        }
        WalkRoot::Uninit { .. } => Ok(None),
      }
    })())
  }
}

impl LocalWalkState {
  pub(super) fn new(
    root_url: Url, root_path: Option<PathBuf>, roots: Arc<RootCache>, opts: WalkOptions, exclude: Option<GlobMatcher>, matcher: Option<GlobMatcher>, policy: Option<Arc<FsPolicy>>,
  ) -> Self {
    let driver = WalkDriver::new(root_url.clone(), opts, exclude, matcher, policy);
    let backend = LocalWalkBackend {
      root: WalkRoot::Uninit { root_path, roots },
      root_url,
      follow_symlinks: false,
      dir_stack: Vec::new(),
      path_stack: Vec::new(),
      #[cfg(unix)]
      dir_buf: Vec::new(),
    };
    Self { driver, backend }
  }
}
pub(super) fn walk_next_batch(mut state: LocalWalkState, _url: &Url) -> FsResult<(VecDeque<FsResult<WalkEntry>>, Option<LocalWalkState>)> {
  let mut batch = VecDeque::with_capacity(WALK_BATCH.min(64));
  while batch.len() < WALK_BATCH {
    match state.driver.next_entry_sync(&mut state.backend).transpose() {
      Some(Ok(entry)) => batch.push_back(Ok(entry)),
      Some(Err(err)) => return (batch.push_back(Err(err)), Ok((batch, None))).1,
      None => return Ok((batch, None)),
    }
  }
  Ok((batch, Some(state)))
}
