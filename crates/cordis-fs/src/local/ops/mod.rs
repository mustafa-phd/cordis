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

const CHUNK: usize = 256 * 1024;
const READ_BATCH_CHUNKS: usize = 4;
pub(in crate::local) const READDIR_BATCH: usize = 256;
const WALK_BATCH: usize = 512;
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

pub(in crate::local) fn unlink_if_inode(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, dev_ino: (u64, u64), url: &Url) {
  let Ok(mut target) = Target::open(path, root, cache, url, Op::DirMut, true, false) else { return };
  #[cfg(unix)]
  if !target.retry_io(false, false, url, false, |t| t.stat_raw(false)).ok().and_then(Result::ok).is_some_and(|s| s.dev == Some(dev_ino.0) && s.ino == Some(dev_ino.1)) {
    return;
  }
  #[cfg(not(unix))]
  let _ = dev_ino;
  let _ = target.retry_io(false, false, url, false, |t| t.remove(false, false));
}
pub(in crate::local) fn walk_missing_ancestors<'a>(start: &'a Path, url: &Url) -> FsResult<(&'a Path, Vec<&'a OsStr>)> {
  let (mut cur, mut missing) = (start, Vec::new());
  while let Err(err) = std::fs::symlink_metadata(cur) {
    ensure(err.kind() == ErrorKind::NotFound, || err_for(true, err, url, Op::Other))?;
    missing.push(cur.file_name().ok_or_else(|| fserr(FsErrorCode::NotFound, url, "no existing ancestor"))?);
    cur = cur.parent().ok_or_else(|| fserr(FsErrorCode::NotFound, url, "no existing ancestor"))?;
  }
  Ok((cur, missing))
}
fn create_dir_with_mode(dir: &CapDir, name: &OsStr, mode: Option<u32>) -> io::Result<()> {
  #[cfg(unix)]
  if let Some(m) = mode {
    use cap_std::fs::DirBuilderExt as _;
    let mut b = cap_std::fs::DirBuilder::new();
    b.mode(m & 0o7777);
    return dir.create_dir_with(name, &b);
  }
  #[cfg(not(unix))]
  let _ = mode;
  dir.create_dir(name)
}
pub(in crate::local) fn mkdir_sync(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, recursive: bool, mode: Option<u32>, url: &Url) -> FsResult<()> {
  let Some(rp) = root else {
    #[cfg(unix)]
    {
      use std::os::unix::fs::DirBuilderExt as _;
      let mut b = std::fs::DirBuilder::new();
      b.recursive(recursive);
      if let Some(m) = mode {
        b.mode(m & 0o7777);
      }
      return b.create(path).map_err(|e| io_err(e, url, Op::Other));
    }
    #[cfg(not(unix))]
    {
      let _ = mode;
      return (if recursive { std::fs::create_dir_all(path) } else { std::fs::create_dir(path) }).map_err(|e| io_err(e, url, Op::Other));
    }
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
        (if recursive { walk_dirs_nofollow(base_dir, &missing, Some(mode)).map(|_| ()) } else { create_dir_with_mode(&base_dir, missing[0], mode) }).map_err(me)?;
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
    return walk_dirs_nofollow_ref(&dir, &comps, Some(mode)).map(|_| ()).map_err(me);
  }
  let (&leaf, parents) = comps.split_last().ok_or_else(|| fserr(FsErrorCode::AlreadyExists, url, "already exists"))?;
  let par = walk_dirs_nofollow_ref(&dir, parents, None).map_err(me)?.map_or(dir, CapHandle::Owned);
  let is_sym = || par.symlink_metadata(leaf).is_ok_and(|m| m.file_type().is_symlink());
  ensure(!is_sym(), || denied(url, "symlink component rejected"))?;
  create_dir_with_mode(&par, leaf, mode).map_err(|e| if e.kind() == ErrorKind::AlreadyExists && is_sym() { denied(url, "symlink component rejected") } else { me(e) })
}
pub(in crate::local) fn sync_parent_dir_sync(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url) -> FsResult<()> {
  #[cfg(unix)]
  {
    let target = Target::open(path, root, cache, url, Op::Mut, true, false)?;
    if target.is_root {
      let _ = cordis_integrity::fs_confinement::sync_dir(&target.handle);
      return Ok(());
    }
    if let Some(rel_parent) = target.rel.parent().filter(|p| !p.as_os_str().is_empty()) {
      if let Ok(dir) = reopen_rel_dir(&target.handle, rel_parent, false) {
        let _ = cordis_integrity::fs_confinement::sync_dir(&dir);
      }
    } else {
      let _ = cordis_integrity::fs_confinement::sync_dir(&target.handle);
    }
  }
  #[cfg(not(unix))]
  let _ = (path, root, cache, url);
  Ok(())
}
pub(in crate::local) fn rename_sync(src: (&Path, Option<&Path>, &Url), dst: (&Path, Option<&Path>, &Url), cache: Option<&RootCache>, require_dir: bool) -> FsResult<()> {
  let (mut sc, mut dc) = Target::open_pair(src, dst, cache, Op::DirMut, true)?;
  if require_dir {
    ensure_dir_stats(&sc.run_io(false, false, src.2, Op::DirMut, false, |t| t.stat_raw(false))?, true, src.2)?;
  }
  let confined = sc.confined || dc.confined;
  Target::run_pair(&mut sc, &mut dc, src.2, dst.2, |sh, sr, dh, dr| sh.rename(sr, dh, dr))?.map_err(|e| err_for(confined, e, src.2, Op::DirMut))?;
  if let Some(c) = cache {
    c.invalidate_path(src.0);
    c.invalidate_path(dst.0);
  }
  Ok(())
}
pub(in crate::local) fn copy_sync(src: (&Path, Option<&Path>, &Url), dst: (&Path, Option<&Path>, &Url), cache: Option<&RootCache>, opts: CopyOptions) -> FsResult<u64> {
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
pub(in crate::local) fn hard_link_sync(src: (&Path, Option<&Path>, &Url), dst: (&Path, Option<&Path>, &Url), cache: Option<&RootCache>) -> FsResult<()> {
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
pub(in crate::local) fn symlink_sync(target: &str, link: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url) -> FsResult<()> {
  let (ph, leaf, conf) = open_symlink_target(link, root, cache, url, Op::Mut)?;
  if let (Some(rp), Some((crel, croot))) = (root, &conf) {
    validate_symlink_target_confined(rp, croot, crel, target, url)?;
  }
  #[cfg(not(windows))]
  let res = ph.symlink_contents(target, &leaf);
  #[cfg(windows)]
  let res = if ph.metadata(target).is_ok_and(|m| m.is_dir()) { ph.symlink_dir(target, &leaf) } else { ph.symlink_file(target, &leaf) };
  res.map_err(|e| err_for(conf.is_some(), e, url, Op::Mut))?;
  if let Some(c) = cache {
    c.invalidate_path(link);
  }
  Ok(())
}
pub(in crate::local) fn read_link_sync(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url) -> FsResult<String> {
  let (ph, leaf, conf) = open_symlink_target(path, root, cache, url, Op::Read)?;
  let s = decode_os(ph.read_link_contents(&leaf).map_err(|e| err_for(conf.is_some(), e, url, Op::Read))?.as_os_str(), url)?;
  if let (Some(rp), Some((crel, croot))) = (root, &conf) {
    validate_symlink_target_confined(rp, croot, crel, &s, url)?;
  }
  Ok(s)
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
  (buf.truncate(filled), Ok(buf)).1
}

pub(in crate::local) fn read_limit_err(len: u64, max: u64, url: &Url) -> FsError {
  fserr(FsErrorCode::PermissionDenied, url, format!("file size {len} exceeds limit of {max} bytes"))
}
pub(in crate::local) fn check_read_limit(len: u64, max_bytes: Option<u64>, url: &Url) -> FsResult<()> {
  if let Some(max) = max_bytes {
    ensure(len <= max, || read_limit_err(len, max, url))?;
  }
  Ok(())
}
pub(in crate::local) fn read_probe_cap(already: u64, max: u64, url: &Url) -> FsResult<usize> {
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
  #[cfg(unix)]
  let perms = std::fs::Permissions::from_mode(mode & 0o7777);
  #[cfg(not(unix))]
  let perms = {
    let mut p = file.metadata().map_err(|e| io_err(e, url, Op::Mut))?.permissions();
    p.set_readonly((mode & 0o222) == 0);
    p
  };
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
mod walk;
use handle::read_grow;
pub(in crate::local) use handle::{LocalFileHandle, batched_stream, open_for_write, stream_from_file, stream_write_chunks};
pub(in crate::local) use walk::{LocalWalkState, resolve_with_root, walk_next_batch};
