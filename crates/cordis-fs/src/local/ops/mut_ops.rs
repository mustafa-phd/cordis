//! Local filesystem mutating and link operations (mkdir, rename, copy, links, unlink, sync).

use super::*;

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

pub(in crate::local) fn copy_sync(src: (&Path, Option<&Path>, &Url), dst: (&Path, Option<&Path>, &Url), cache: Option<&RootCache>, opts: &CopyOptions) -> FsResult<u64> {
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
