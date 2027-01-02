//! Local filesystem mutating and link operations (mkdir, rename, copy, links, unlink, sync).

use super::*;
use crate::local::confinement::validate_symlink_target_in_dir;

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

#[cfg(unix)]
fn sync_dir_checked(dir: &CapDir, confined: bool, url: &Url) -> FsResult<()> {
  match cordis_integrity::fs_confinement::sync_dir(dir) {
    Ok(()) => Ok(()),
    Err(e) if e.kind() == ErrorKind::Unsupported => Ok(()),
    Err(e) => Err(err_for(confined, e, url, Op::Mut)),
  }
}

pub(in crate::local) fn sync_parent_dir_sync(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url) -> FsResult<()> {
  #[cfg(unix)]
  {
    let target = Target::open(path, root, cache, url, Op::Mut, true, false)?;
    if target.is_root {
      return sync_dir_checked(&target.handle, target.confined, url);
    }
    if let Some(rel_parent) = target.rel.parent().filter(|p| !p.as_os_str().is_empty()) {
      let dir = reopen_rel_dir(&target.handle, rel_parent, false).map_err(|e| err_for(target.confined, e, url, Op::Mut))?;
      return sync_dir_checked(&dir, target.confined, url);
    }
    sync_dir_checked(&target.handle, target.confined, url)
  }
  #[cfg(not(unix))]
  {
    let _ = (path, root, cache, url);
    Ok(())
  }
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

#[cfg(unix)]
fn access_flags_unix(mode: crate::AccessMode) -> rustix::fs::Access {
  use rustix::fs::Access;
  let mut flags = Access::empty();
  if mode.wants_read() {
    flags |= Access::READ_OK;
  }
  if mode.wants_write() {
    flags |= Access::WRITE_OK;
  }
  if mode.wants_execute() {
    flags |= Access::EXEC_OK;
  }
  if flags.is_empty() { Access::EXISTS } else { flags }
}

fn access_op(mode: crate::AccessMode) -> Op {
  if mode.wants_write() { Op::Mut } else { Op::Read }
}

#[cfg(unix)]
fn check_mode_bits_unix(mode_bits: u32, mode: crate::AccessMode, url: &Url) -> FsResult<()> {
  let deny = || fserr(FsErrorCode::PermissionDenied, url, "permission denied");
  if mode.wants_read() {
    ensure((mode_bits & 0o444) != 0, deny)?;
  }
  if mode.wants_write() {
    ensure((mode_bits & 0o222) != 0, deny)?;
  }
  if mode.wants_execute() {
    ensure((mode_bits & 0o111) != 0, deny)?;
  }
  Ok(())
}

#[cfg(unix)]
fn access_dir_fd_unix(dir: &CapDir, confined: bool, mode: crate::AccessMode, url: &Url) -> FsResult<()> {
  use rustix::fs::{AtFlags, accessat};
  use std::os::fd::AsFd as _;
  accessat(dir.as_fd(), Path::new("."), access_flags_unix(mode), AtFlags::EACCESS).map_err(|e| err_for(confined, io::Error::from(e), url, access_op(mode)))
}

#[cfg(unix)]
fn access_leaf_unix(parent_dir: &CapDir, leaf: &OsStr, is_dir: bool, mode: crate::AccessMode, url: &Url) -> FsResult<()> {
  use cap_std::fs::MetadataExt as _;
  use rustix::fs::{AtFlags, Mode, OFlags, accessat, openat};
  use std::os::fd::AsFd as _;
  let op = access_op(mode);
  let leaf_path = Path::new(leaf);
  match accessat(parent_dir.as_fd(), leaf_path, access_flags_unix(mode), AtFlags::EACCESS | AtFlags::SYMLINK_NOFOLLOW) {
    Ok(()) => {
      ensure(!parent_dir.symlink_metadata(leaf_path).is_ok_and(|m| m.file_type().is_symlink()), || denied(url, "symlink component rejected"))?;
      Ok(())
    }
    Err(Errno::NOSYS | Errno::INVAL | Errno::OPNOTSUPP) => {
      if is_dir {
        let dir = open_dir_step(parent_dir, leaf, false).map_err(|e| err_for(true, e, url, op))?;
        return access_dir_fd_unix(&dir, true, mode, url);
      }
      if mode.is_exists_only() {
        let meta = parent_dir.symlink_metadata(leaf_path).map_err(|e| err_for(true, e, url, op))?;
        ensure(!meta.file_type().is_symlink(), || denied(url, "symlink component rejected"))?;
        return Ok(());
      }
      if !mode.wants_read() && !mode.wants_write() {
        let meta = parent_dir.symlink_metadata(leaf_path).map_err(|e| err_for(true, e, url, op))?;
        ensure(!meta.file_type().is_symlink(), || denied(url, "symlink component rejected"))?;
        if meta.is_dir() {
          let dir = open_dir_step(parent_dir, leaf, false).map_err(|e| err_for(true, e, url, op))?;
          return access_dir_fd_unix(&dir, true, mode, url);
        }
        return check_mode_bits_unix(meta.mode(), mode, url);
      }
      let access = match (mode.wants_read(), mode.wants_write()) {
        (true, true) => OFlags::RDWR,
        (false, true) => OFlags::WRONLY,
        _ => OFlags::RDONLY,
      };
      match openat(parent_dir.as_fd(), leaf_path, access | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC, Mode::empty()) {
        Ok(fd) => {
          if mode.wants_execute() {
            let file = std::fs::File::from(fd);
            let meta = file.metadata().map_err(|e| err_for(true, e, url, op))?;
            check_mode_bits_unix(meta.mode(), mode, url)?;
          }
          Ok(())
        }
        Err(Errno::ISDIR) => {
          let dir = open_dir_step(parent_dir, leaf, false).map_err(|e| err_for(true, e, url, op))?;
          access_dir_fd_unix(&dir, true, mode, url)
        }
        Err(Errno::LOOP) => Err(denied(url, "symlink component rejected")),
        Err(Errno::NXIO | Errno::TXTBSY) => {
          let meta = parent_dir.symlink_metadata(leaf_path).map_err(|e| err_for(true, e, url, op))?;
          ensure(!meta.file_type().is_symlink(), || denied(url, "symlink component rejected"))?;
          check_mode_bits_unix(meta.mode(), mode, url)
        }
        Err(e) => Err(err_for(true, io::Error::from(e), url, op)),
      }
    }
    Err(Errno::LOOP) => Err(denied(url, "symlink component rejected")),
    Err(e) => Err(err_for(true, io::Error::from(e), url, op)),
  }
}

#[cfg(not(unix))]
fn check_access_mode(readonly: bool, mode: crate::AccessMode, url: &Url) -> FsResult<()> {
  if mode.wants_write() && readonly { Err(fserr(FsErrorCode::PermissionDenied, url, "read-only")) } else { Ok(()) }
}

fn check_dir_fd_access(dir: &CapDir, meta: &cap_std::fs::Metadata, confined: bool, mode: crate::AccessMode, url: &Url) -> FsResult<()> {
  #[cfg(unix)]
  {
    let _ = meta;
    access_dir_fd_unix(dir, confined, mode, url)
  }
  #[cfg(not(unix))]
  {
    let _ = (dir, confined);
    check_access_mode(meta.permissions().readonly(), mode, url)
  }
}

fn check_leaf_access(parent_dir: &CapDir, leaf: &OsStr, meta: &cap_std::fs::Metadata, mode: crate::AccessMode, url: &Url) -> FsResult<()> {
  #[cfg(unix)]
  {
    access_leaf_unix(parent_dir, leaf, meta.is_dir(), mode, url)
  }
  #[cfg(not(unix))]
  {
    let _ = (parent_dir, leaf);
    check_access_mode(meta.permissions().readonly(), mode, url)
  }
}

fn check_access_root(dir: &CapDir, trail: bool, mode: crate::AccessMode, url: &Url, op: Op) -> FsResult<()> {
  let meta = dir.dir_metadata().map_err(|e| err_for(true, e, url, op))?;
  ensure_dir_stats(&cap_to_stats(&meta), trail, url)?;
  check_dir_fd_access(dir, &meta, true, mode, url)
}

pub(in crate::local) fn access_sync(path: &Path, trail: bool, root: Option<&Path>, cache: Option<&RootCache>, url: &Url, mode: crate::AccessMode) -> FsResult<()> {
  let op = access_op(mode);
  let Some(rp) = root else {
    let mut target = Target::open(path, None, cache, url, op, false, true)?;
    let st = target.run_io(true, trail, url, op, false, |tg| tg.stat_raw(true))?;
    ensure_dir_stats(&st, trail, url)?;
    #[cfg(unix)]
    {
      use rustix::fs::{AtFlags, accessat};
      use std::os::fd::AsFd as _;
      let flags = access_flags_unix(mode);
      return target.run_io(true, trail, url, op, false, |tg| {
        let rel = if tg.is_root { Path::new(".") } else { &tg.rel };
        accessat(tg.handle.as_fd(), rel, flags, AtFlags::EACCESS).map_err(io::Error::from)
      });
    }
    #[cfg(not(unix))]
    {
      if mode.wants_write() {
        let meta = target.run_io(true, trail, url, op, false, |tg| tg.meta(true))?;
        check_access_mode(meta.permissions().readonly(), mode, url)?;
      }
      return Ok(());
    }
  };
  let rel_is_empty = clean_rel(rp, path, url)?.as_os_str().is_empty();
  let target = Target::open(path, Some(rp), cache, url, op, false, true)?;
  if target.is_root {
    return check_access_root(&target.handle, trail, mode, url, op);
  }
  if rel_is_empty {
    let leaf = target.rel.as_os_str();
    let meta = target.handle.symlink_metadata(&target.rel).map_err(|e| err_for(true, e, url, op))?;
    ensure(!meta.file_type().is_symlink(), || denied(url, "confinement root is symlink"))?;
    ensure_dir_stats(&cap_to_stats(&meta), trail, url)?;
    return check_leaf_access(&target.handle, leaf, &meta, mode, url);
  }
  let canon_root = match &target.handle {
    CapHandle::Cached(vd) => std::borrow::Cow::Borrowed(vd.canon_root.as_path()),
    CapHandle::Owned(_) => std::borrow::Cow::Owned(std::fs::canonicalize(rp).map_err(|e| err_for(true, e, url, op))?),
  };
  let resolved = resolve_rel_in_dir(&target.handle, rp, &canon_root, &target.rel, trail, url, false)?;
  if resolved.rel.as_os_str().is_empty() {
    return check_access_root(&target.handle, trail, mode, url, op);
  }
  let Some(meta) = resolved.meta else {
    return Err(fserr(FsErrorCode::NotFound, url, "not found"));
  };
  ensure_dir_stats(&cap_to_stats(&meta), trail, url)?;
  let parent_dir = resolved.parent_dir.as_ref().unwrap_or(&target.handle);
  let leaf = resolved.rel.file_name().ok_or_else(|| inv(url, "no filename"))?;
  check_leaf_access(parent_dir, leaf, &meta, mode, url)
}

pub(in crate::local) fn copy_sync(src: (&Path, Option<&Path>, &Url), dst: (&Path, Option<&Path>, &Url), cache: Option<&RootCache>, opts: &CopyOptions) -> FsResult<u64> {
  let no_clobber = opts.is_no_clobber();
  let err_on_exist = opts.is_error_on_exist();
  let (mut r, sm) = if opts.dereference {
    open_local(src.0, src.1, cache, src.2, Op::Read, SafeOpenOptions::read_only(), None)?
  } else {
    match open_local_nofollow(src.0, src.1, cache, src.2, Op::Read, SafeOpenOptions::read_only(), None)? {
      Some(pair) => pair,
      None => return copy_symlink_sync(src, dst, cache, opts),
    }
  };
  let spec = SafeOpenOptions { write: true, create: !no_clobber, create_new: no_clobber, ..Default::default() };
  let (mut w, dm) = match open_local(dst.0, dst.1, cache, dst.2, Op::Mut, spec, None) {
    Ok(pair) => pair,
    Err(e) if no_clobber && e.code == FsErrorCode::AlreadyExists => match stat_sync(dst.0, dst.1, cache, false, false, dst.2) {
      Ok(st) if st.entry_type == EntryType::Directory => return Err(is_dir_err(dst.2)),
      Err(se) if se.code == FsErrorCode::InterceptDenied => return Err(se),
      _ => return if err_on_exist { Err(e) } else { Ok(0) },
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
  let created = no_clobber.then(|| dev_ino_of(&dm));
  let res = (|| -> FsResult<u64> {
    let map = |e| err_for(dst.1.is_some(), e, dst.2, Op::Mut);
    (!no_clobber).then(|| w.set_len(0)).transpose().map_err(map)?;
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
  if res.is_err()
    && let Some(di) = created
  {
    unlink_if_inode(dst.0, dst.1, cache, di, dst.2);
  }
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

struct SymlinkTarget {
  root: CapHandle,
  par: Option<CapDir>,
  leaf: OsString,
  confined: Option<(PathBuf, PathBuf)>,
}

impl SymlinkTarget {
  fn parent_dir(&self) -> &CapDir {
    self.par.as_ref().unwrap_or(&self.root)
  }
}

fn open_symlink_target(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url, op: Op) -> FsResult<SymlinkTarget> {
  let t = Target::open(path, root, cache, url, op, false, false)?;
  let Some(rp) = root else {
    ensure(!t.is_root, || inv(url, "no filename"))?;
    return Ok(SymlinkTarget { root: t.handle, par: None, leaf: t.rel.into_os_string(), confined: None });
  };
  ensure(!t.is_root, || inv(url, "cannot operate on confinement root"))?;
  let leaf = t.rel.file_name().filter(|n| !n.is_empty()).ok_or_else(|| inv(url, "no filename"))?.to_os_string();
  let canon_root = match &t.handle {
    CapHandle::Cached(vd) => vd.canon_root.clone(),
    CapHandle::Owned(_) => std::fs::canonicalize(rp).map_err(|e| err_for(true, e, url, op))?,
  };
  let par = t.rel.parent().unwrap_or_else(|| Path::new(""));
  let par_rel = if par.as_os_str().is_empty() { PathBuf::new() } else { resolve_rel_in_dir(&t.handle, rp, &canon_root, par, true, url, false)?.rel };
  let par_dir = (!par_rel.as_os_str().is_empty()).then(|| t.handle.open_dir(&par_rel).map_err(|e| err_for(true, e, url, op))).transpose()?;
  Ok(SymlinkTarget { root: t.handle, par: par_dir, leaf, confined: Some((par_rel, canon_root)) })
}

fn create_symlink_in_dir(ph: &CapDir, target: &str, leaf: &OsStr) -> io::Result<()> {
  #[cfg(not(windows))]
  {
    ph.symlink_contents(target, leaf)
  }
  #[cfg(windows)]
  {
    if ph.metadata(target).is_ok_and(|m| m.is_dir()) { ph.symlink_dir(target, leaf) } else { ph.symlink_file(target, leaf) }
  }
}

fn copy_symlink_sync(src: (&Path, Option<&Path>, &Url), dst: (&Path, Option<&Path>, &Url), cache: Option<&RootCache>, opts: &CopyOptions) -> FsResult<u64> {
  let target = read_link_sync(src.0, src.1, cache, src.2)?;
  match symlink_sync(&target, dst.0, dst.1, cache, dst.2) {
    Ok(()) => Ok(0),
    Err(e) if e.code == FsErrorCode::AlreadyExists => {
      let dst_st = match stat_sync(dst.0, dst.1, cache, false, false, dst.2) {
        Ok(st) if st.entry_type == EntryType::Directory => return Err(is_dir_err(dst.2)),
        Ok(st) => Some(st),
        Err(se) if se.code == FsErrorCode::InterceptDenied => return Err(se),
        Err(_) => None,
      };
      if opts.is_no_clobber() {
        return if opts.is_error_on_exist() { Err(e) } else { Ok(0) };
      }
      #[cfg(unix)]
      if let Some(ds) = dst_st
        && ds.entry_type == EntryType::Symlink
        && let Ok(ss) = stat_sync(src.0, src.1, cache, false, false, src.2)
        && ss.entry_type == EntryType::Symlink
        && matches!((ss.dev, ss.ino, ds.dev, ds.ino), (Some(sd), Some(si), Some(dd), Some(di)) if sd == dd && si == di)
      {
        return Ok(0);
      }
      #[cfg(not(unix))]
      {
        let _ = dst_st;
        if src.0 == dst.0 {
          return Ok(0);
        }
      }
      let st = open_symlink_target(dst.0, dst.1, cache, dst.2, Op::Mut)?;
      let confined = st.confined.is_some();
      if let (Some(rp), Some((par_rel, croot))) = (dst.1, &st.confined) {
        validate_symlink_target_in_dir(&st.root, rp, croot, par_rel, &target, dst.2)?;
      }
      let ph = st.parent_dir();
      let leaf_str = st.leaf.to_string_lossy();
      for _ in 0..crate::service::ATOMIC_TEMP_ATTEMPTS {
        let tmp_name = crate::path::next_temp_name(&leaf_str);
        match create_symlink_in_dir(ph, &target, OsStr::new(&tmp_name)) {
          Ok(()) => match ph.rename(&tmp_name, ph, &st.leaf) {
            Ok(()) => {
              if let Some(c) = cache {
                c.invalidate_path(dst.0);
              }
              return Ok(0);
            }
            Err(re) => {
              let _ = ph.remove_file(&tmp_name);
              return Err(err_for(confined, re, dst.2, Op::DirMut));
            }
          },
          Err(te) if te.kind() == ErrorKind::AlreadyExists => continue,
          Err(te) => return Err(err_for(confined, te, dst.2, Op::Mut)),
        }
      }
      Err(fserr(FsErrorCode::AlreadyExists, dst.2, "failed to allocate temporary symlink"))
    }
    Err(e) => Err(e),
  }
}

pub(in crate::local) fn symlink_sync(target: &str, link: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url) -> FsResult<()> {
  let st = open_symlink_target(link, root, cache, url, Op::Mut)?;
  if let (Some(rp), Some((par_rel, croot))) = (root, &st.confined) {
    validate_symlink_target_in_dir(&st.root, rp, croot, par_rel, target, url)?;
  }
  create_symlink_in_dir(st.parent_dir(), target, &st.leaf).map_err(|e| err_for(st.confined.is_some(), e, url, Op::Mut))?;
  if let Some(c) = cache {
    c.invalidate_path(link);
  }
  Ok(())
}

pub(in crate::local) fn read_link_sync(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url) -> FsResult<String> {
  let st = open_symlink_target(path, root, cache, url, Op::Read)?;
  let s = decode_os(st.parent_dir().read_link_contents(&st.leaf).map_err(|e| err_for(st.confined.is_some(), e, url, Op::ReadLink))?.as_os_str(), url)?;
  if let (Some(rp), Some((par_rel, croot))) = (root, &st.confined) {
    validate_symlink_target_in_dir(&st.root, rp, croot, par_rel, &s, url)?;
  }
  Ok(s)
}
