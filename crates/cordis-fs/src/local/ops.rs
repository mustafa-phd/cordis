use super::{
  confinement::{CapDir, CapHandle, ConfinedDir, ConfinedRoot, RootCache, Target, clean_rel, clean_rel_cow, get_or_open_root, resolve_realpath_sync, resolve_rel_in_dir},
  io_util::{
    Op, cap_meta, cap_to_stats, decode_os, denied, dev_ino_of, entry_type_of, err_for, inv, io_err, is_dir_err, is_escape_err, map_open_err, mismatch, not_dir, path_to_url, std_to_stats, to_entry,
    to_path, to_path_cow, to_version,
  },
  safe_open::{SafeOpenOptions, open_dir_nofollow, open_dir_step, walk_dirs_nofollow},
};
use crate::{
  BoxFuture, ByteStream, CopyOptions, DirEntry, EntryType, FileHandle, FsError, FsErrorCode, FsPolicy, FsResult, GlobMatcher, MAX_READ_AT_LEN, OpenedBody, ResolveAndOpenResult, ResolveAndStatResult,
  Stats, WalkEntry, WalkOptions, WriteOptions,
  error::{ensure, fserr},
  path::{FastHashMap, ensure_trailing_slash, join_rel_url},
  service::{ResolvedSym, WalkCore, WalkFrame, WalkStep},
};
use cordis_core::lock::{lock as lock_mutex, read as lock_read, write as lock_write};
use futures_util::{StreamExt, future, pin_mut, stream};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::{
  collections::VecDeque,
  ffi::{OsStr, OsString},
  fs::Metadata,
  future::Future,
  io::{self, ErrorKind, Read},
  path::{Component, Path, PathBuf},
  pin::Pin,
  sync::{Arc, LazyLock, Mutex, RwLock, Weak},
  task::{Context, Poll, Waker},
};
use url::Url;

pub(super) const CHUNK: usize = 256 * 1024;
pub(super) const READ_BATCH_CHUNKS: usize = 4;
pub(super) const READDIR_BATCH: usize = 256;
pub(super) const WALK_BATCH: usize = 512;
const SMALL_READ_STACK: usize = 4096;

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
  if let Some(exp) = im {
    let ver = to_version(&meta);
    ensure(ver == exp, || mismatch(url, exp, &format!("version {ver:?}")))?;
  }
  Ok((file, meta))
}
pub(super) fn open_local(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url, op: Op, s: SafeOpenOptions, im: Option<&str>) -> FsResult<(std::fs::File, Metadata)> {
  #[cfg(unix)]
  if let Some(rp) = root
    && let Some(c) = cache
    && let Ok(rel) = clean_rel_cow(rp, path, url)
    && !rel.as_os_str().is_empty()
    && let Ok(vd) = get_or_open_root(Some(c), rp, url, op)
  {
    match vd.dir.open_with(&*rel, &s.to_cap_options(false)) {
      Ok(f) => return verify_opened_file(f.into_std(), url, op, im),
      Err(e) if !is_escape_err(&e) && e.raw_os_error() != Some(libc::ENXIO) && !(s.create_new && e.kind() == ErrorKind::AlreadyExists) => return Err(map_open_err(e, url, op, im, true)),
      Err(_) => {}
    }
  }
  let mut target = Target::open(path, root, cache, url, op, false, s.create || s.create_new).map_err(|e| match im {
    Some(exp) if e.code == FsErrorCode::NotFound => mismatch(url, exp, "no entry"),
    _ => e,
  })?;
  #[cfg(not(unix))]
  match target.retry_io(true, false, url, s.create || s.create_new, |t| t.stat_raw(true))? {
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
  let file = match target.retry_io(true, false, url, s.create || s.create_new, |t| t.open_file(s))? {
    Ok(f) => f,
    Err(e) => {
      #[cfg(unix)]
      if e.raw_os_error() == Some(libc::ENXIO)
        && let Ok(st) = target.stat_raw(true)
      {
        check_preopen_type(st.entry_type == EntryType::File, st.entry_type == EntryType::Directory, url, im)?;
      }
      #[cfg(unix)]
      if is_conf
        && s.create_new
        && e.kind() == ErrorKind::AlreadyExists
        && let Err(se) = target.stat_raw(true)
        && is_escape_err(&se)
        && !target.resolve_on_escape(true, false, url, true)?
      {
        return Err(err_for(true, se, url, op));
      }
      return Err(map_open_err(e, url, op, im, is_conf));
    }
  };
  verify_opened_file(file, url, op, im)
}
pub(super) fn stat_sync(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, follow: bool, trail: bool, url: &Url) -> FsResult<Stats> {
  let fl = follow || trail;
  if let Some(rp) = root
    && let Ok(rel) = clean_rel_cow(rp, path, url)
    && !rel.as_os_str().is_empty()
    && let Some(c) = cache
    && let Ok(vd) = get_or_open_root(Some(c), rp, url, Op::Other)
  {
    if fl && rel.parent().is_some_and(|p| p.as_os_str().is_empty()) {
      match vd.dir.symlink_metadata(&*rel) {
        Ok(m) if !m.file_type().is_symlink() => {
          let st = cap_to_stats(&m);
          return ensure_dir_stats(&st, trail, url).map(|()| st);
        }
        Ok(_) => {}
        Err(e) if !is_escape_err(&e) => return Err(err_for(true, e, url, Op::Other)),
        Err(_) => {}
      }
    }
    match cap_meta(&vd.dir, &rel, fl) {
      Ok(m) => {
        let st = cap_to_stats(&m);
        return ensure_dir_stats(&st, trail, url).map(|()| st);
      }
      Err(e) if !is_escape_err(&e) => return Err(err_for(true, e, url, Op::Other)),
      Err(_) => {}
    }
  }
  let mut target = Target::open(path, root, cache, url, Op::Other, false, false)?;
  let st = target.run_io(fl, trail, url, Op::Other, false, |t| t.stat_raw(fl))?;
  ensure_dir_stats(&st, trail, url).map(|()| st)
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
  let rel = clean_rel(rp, path, url)?;
  let dir = match get_or_open_root(cache, rp, url, Op::Other) {
    Ok(_) if rel.as_os_str().is_empty() => return ensure(recursive, || fserr(FsErrorCode::AlreadyExists, url, "already exists")),
    Ok(d) => CapHandle::Cached(d),
    Err(e) if e.code == FsErrorCode::NotFound && (recursive || rel.as_os_str().is_empty()) => {
      let (cur, missing) = walk_missing_ancestors(rp, url)?;
      ensure(recursive || missing.len() <= 1, || fserr(FsErrorCode::NotFound, url, "parent not found"))?;
      if !missing.is_empty() {
        let base_dir = open_dir_nofollow(cur).map_err(|e| err_for(true, e, url, Op::Other))?;
        let missing_rev: Vec<&OsStr> = missing.into_iter().rev().collect();
        if recursive {
          walk_dirs_nofollow(base_dir, &missing_rev, Some(None)).map_err(|e| err_for(true, e, url, Op::Other))?;
        } else {
          base_dir.create_dir(missing_rev[0]).map_err(|e| err_for(true, e, url, Op::Other))?;
        }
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
    let Some((&first, rest)) = comps.split_first() else { return Ok(()) };
    let first_dir = match open_dir_step(&dir, first, false) {
      Ok(next) => next,
      Err(e) if e.kind() == ErrorKind::NotFound => {
        if let Err(ce) = dir.create_dir(first)
          && ce.kind() != ErrorKind::AlreadyExists
        {
          return Err(err_for(true, ce, url, Op::Other));
        }
        open_dir_step(&dir, first, false).map_err(|e| err_for(true, e, url, Op::Other))?
      }
      Err(e) => return Err(err_for(true, e, url, Op::Other)),
    };
    walk_dirs_nofollow(first_dir, rest, Some(None)).map_err(|e| err_for(true, e, url, Op::Other))?;
    Ok(())
  } else {
    let (&leaf, parents) = comps.split_last().ok_or_else(|| fserr(FsErrorCode::AlreadyExists, url, "already exists"))?;
    let par = match parents.split_first() {
      None => dir,
      Some((&first, rest)) => CapHandle::Owned(open_dir_step(&dir, first, false).and_then(|cur| walk_dirs_nofollow(cur, rest, None)).map_err(|e| err_for(true, e, url, Op::Other))?),
    };
    ensure(!par.symlink_metadata(leaf).is_ok_and(|m| m.file_type().is_symlink()), || denied(url, "symlink component rejected"))?;
    par.create_dir(leaf).map_err(|e| {
      if e.kind() == ErrorKind::AlreadyExists && par.symlink_metadata(leaf).is_ok_and(|m| m.file_type().is_symlink()) {
        denied(url, "symlink component rejected")
      } else {
        err_for(true, e, url, Op::Other)
      }
    })
  }
}
pub(super) fn rename_sync(src: (&Path, Option<&Path>, &Url), dst: (&Path, Option<&Path>, &Url), cache: Option<&RootCache>, require_dir: bool) -> FsResult<()> {
  let (mut sc, mut dc) = Target::open_pair(src, dst, cache, Op::DirMut, true)?;
  if require_dir {
    let st = sc.run_io(false, false, src.2, Op::DirMut, false, |t| t.stat_raw(false))?;
    ensure_dir_stats(&st, true, src.2)?;
  }
  let confined = sc.confined || dc.confined;
  Target::run_pair(&mut sc, &mut dc, src.2, dst.2, |sh, sr, dh, dr| sh.rename(sr, dh, dr))?.map_err(|e| err_for(confined, e, src.2, Op::DirMut))?;
  if let Some(c) = cache
    && let Some(rp) = src.1
    && src.0 == rp
  {
    c.remove(rp);
  }
  Ok(())
}
pub(super) fn copy_sync(src: (&Path, Option<&Path>, &Url), dst: (&Path, Option<&Path>, &Url), cache: Option<&RootCache>, opts: CopyOptions) -> FsResult<u64> {
  let (mut r, sm) = open_local(src.0, src.1, cache, src.2, Op::Read, SafeOpenOptions::read_only(), None)?;
  let spec = SafeOpenOptions { write: true, create: opts.force, create_new: !opts.force, ..Default::default() };
  let (mut w, dm) = match open_local(dst.0, dst.1, cache, dst.2, Op::Mut, spec, None) {
    Ok(pair) => pair,
    Err(e) if !opts.force && e.code == FsErrorCode::AlreadyExists => {
      match stat_sync(dst.0, dst.1, cache, false, false, dst.2) {
        Ok(st) if st.entry_type == EntryType::Directory => return Err(is_dir_err(dst.2)),
        Err(se) if se.code == FsErrorCode::InterceptDenied => return Err(se),
        _ => {}
      }
      return if opts.error_on_exist { Err(e) } else { Ok(0) };
    }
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
    if opts.force {
      w.set_len(0).map_err(map)?;
    }
    let n = io::copy(&mut r, &mut w).map_err(map)?;
    if opts.preserve_timestamps {
      let mut times = std::fs::FileTimes::new();
      if let Ok(a) = sm.accessed() {
        times = times.set_accessed(a);
      }
      if let Ok(m) = sm.modified() {
        times = times.set_modified(m);
      }
      w.set_times(times).map_err(map)?;
    }
    w.set_permissions(sm.permissions()).map_err(map)?;
    Ok(n)
  })();
  drop(w);
  if res.is_err()
    && let Some(di) = created
  {
    unlink_if_inode(dst.0, dst.1, cache, di, dst.2);
  }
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
  let (mut depth, comps_path): (usize, PathBuf) = if t.is_absolute() {
    (0, t.strip_prefix(canon_root).or_else(|_| t.strip_prefix(root)).map_err(|_| deny())?.to_path_buf())
  } else {
    (link_rel.parent().map_or(0, |p| p.components().filter(|c| matches!(c, Component::Normal(_))).count()), t.to_path_buf())
  };
  for c in comps_path.components() {
    match c {
      Component::Normal(_) => depth += 1,
      Component::CurDir => {}
      Component::ParentDir => depth = depth.checked_sub(1).ok_or_else(deny)?,
      _ => return Err(deny()),
    }
  }
  Ok(())
}
pub(super) fn resolve_symlink_parent(handle: CapHandle, root: &Path, rel: &Path, is_root: bool, url: &Url, op: Op) -> FsResult<(CapHandle, OsString, PathBuf, PathBuf)> {
  ensure(!is_root, || inv(url, "cannot operate on confinement root"))?;
  let leaf = rel.file_name().filter(|n| !n.is_empty()).ok_or_else(|| inv(url, "no filename"))?.to_os_string();
  let canon_root = match &handle {
    CapHandle::Cached(vd) => vd.canon_root.clone(),
    CapHandle::Owned(_) => std::fs::canonicalize(root).map_err(|e| err_for(true, e, url, op))?,
  };
  let par = rel.parent().unwrap_or_else(|| Path::new(""));
  let par_rel = if par.as_os_str().is_empty() { PathBuf::new() } else { resolve_rel_in_dir(&handle, root, &canon_root, par, true, url, false)?.0 };
  let canon_rel = par_rel.join(&leaf);
  let par_handle = if par_rel.as_os_str().is_empty() { handle } else { CapHandle::Owned(handle.open_dir(&par_rel).map_err(|e| err_for(true, e, url, op))?) };
  Ok((par_handle, leaf, canon_rel, canon_root))
}
pub(super) fn symlink_sync(target: &str, link: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url) -> FsResult<()> {
  let t = Target::open(link, root, cache, url, Op::Mut, false, false)?;
  let (ph, leaf, is_conf) = if let Some(rp) = root {
    let (ph, leaf, crel, croot) = resolve_symlink_parent(t.handle, rp, &t.rel, t.is_root, url, Op::Mut)?;
    validate_symlink_target_confined(rp, &croot, &crel, target, url)?;
    (ph, leaf, true)
  } else {
    ensure(!t.is_root, || inv(url, "no filename"))?;
    (t.handle, t.rel.into_os_string(), false)
  };
  #[cfg(not(windows))]
  let res = ph.symlink_contents(target, &leaf);
  #[cfg(windows)]
  let res = if ph.metadata(target).is_ok_and(|m| m.is_dir()) { ph.symlink_dir(target, &leaf) } else { ph.symlink_file(target, &leaf) };
  res.map_err(|e| err_for(is_conf, e, url, Op::Mut))
}
pub(super) fn read_link_sync(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url) -> FsResult<String> {
  let t = Target::open(path, root, cache, url, Op::Read, false, false)?;
  if let Some(rp) = root {
    let (ph, leaf, crel, croot) = resolve_symlink_parent(t.handle, rp, &t.rel, t.is_root, url, Op::Read)?;
    let s = decode_os(ph.read_link_contents(&leaf).map_err(|e| err_for(true, e, url, Op::Read))?.as_os_str(), url)?;
    validate_symlink_target_confined(rp, &croot, &crel, &s, url)?;
    Ok(s)
  } else {
    ensure(!t.is_root, || inv(url, "no filename"))?;
    decode_os(t.handle.read_link_contents(&t.rel).map_err(|e| io_err(e, url, Op::Read))?.as_os_str(), url)
  }
}
pub(super) fn read_dir_batch(iter: &mut cap_std::fs::ReadDir, is_conf: bool, url: &Url, limit: usize) -> (VecDeque<FsResult<DirEntry>>, bool) {
  let mut out = VecDeque::with_capacity(limit.min(64));
  for _ in 0..limit {
    let Some(raw) = iter.next() else { return (out, true) };
    let item = raw
      .and_then(|e| {
        let ft = e.file_type()?;
        Ok((e.file_name(), ft.is_file(), ft.is_dir(), ft.is_symlink()))
      })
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
  buf.truncate(filled);
  Ok(buf)
}

#[inline]
fn read_into_buf(sf: &mut std::fs::File, dst: &mut [u8], url: &Url) -> FsResult<usize> {
  read_loop(dst, url, |slice, _| Ok(sf.read(slice)))
}

pub(super) fn read_to_eof_std(sf: &mut std::fs::File, size_hint: u64, url: &Url) -> FsResult<Vec<u8>> {
  let mut buf = if size_hint == 0 {
    let v = read_chunk_with(SMALL_READ_STACK, |dst| read_into_buf(sf, dst, url))?;
    if v.len() < SMALL_READ_STACK {
      return Ok(v);
    }
    v
  } else {
    let cap = usize::try_from(size_hint).ok().and_then(|n| n.checked_add(1)).ok_or_else(|| fserr(FsErrorCode::Unknown, url, format!("file size {size_hint} exceeds addressable memory")))?;
    let mut buf = Vec::new();
    buf.try_reserve(cap).map_err(|e| fserr(FsErrorCode::Unknown, url, format!("failed to allocate read buffer: {e}")))?;
    buf.resize(cap, 0);
    let filled = read_into_buf(sf, &mut buf, url)?;
    buf.truncate(filled);
    if filled < cap {
      return Ok(buf);
    }
    buf
  };
  loop {
    let start = buf.len();
    buf.try_reserve(CHUNK).map_err(|e| fserr(FsErrorCode::Unknown, url, format!("failed to allocate read buffer: {e}")))?;
    buf.resize(start + CHUNK, 0);
    let filled = read_into_buf(sf, &mut buf[start..], url)?;
    buf.truncate(start + filled);
    if filled < CHUNK {
      return Ok(buf);
    }
  }
}

pub(super) fn initial_read_len(meta_len: u64, start: u64, rem: Option<u64>) -> usize {
  match rem {
    Some(0) => 0,
    Some(r) if meta_len > 0 => r.min(meta_len.saturating_sub(start).saturating_add(1)).min(CHUNK as u64) as usize,
    Some(r) => r.min(CHUNK as u64) as usize,
    None if meta_len == 0 => SMALL_READ_STACK,
    None => meta_len.saturating_sub(start).saturating_add(1).min(CHUNK as u64) as usize,
  }
}

pub(super) fn read_chunk_std(sf: &mut std::fs::File, to_read: usize, url: &Url) -> FsResult<Vec<u8>> {
  read_chunk_with(to_read, |dst| read_into_buf(sf, dst, url))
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

fn read_at_buf(file: &std::fs::File, offset: u64, dst: &mut [u8], url: &Url) -> FsResult<usize> {
  read_loop(dst, url, |slice, done| {
    let off = offset.checked_add(done as u64).ok_or_else(|| inv(url, "read offset overflow"))?;
    Ok(read_at_file(file, slice, off))
  })
}

fn write_at_all(file: &std::fs::File, offset: u64, data: &[u8], url: &Url) -> FsResult<usize> {
  write_all_loop(data, url, |slice, done| {
    let off = offset.checked_add(done as u64).ok_or_else(|| inv(url, "write offset overflow"))?;
    Ok(write_at_file(file, slice, off))
  })
}

fn write_append_all(file: &std::fs::File, data: &[u8], url: &Url) -> FsResult<usize> {
  use std::io::Write as _;
  write_all_loop(data, url, |slice, _| Ok((&*file).write(slice)))
}

fn map_try_lock_err(e: std::fs::TryLockError, url: &Url) -> FsError {
  match e {
    std::fs::TryLockError::WouldBlock => fserr(FsErrorCode::Busy, url, "file is locked"),
    std::fs::TryLockError::Error(io) => io_err(io, url, Op::Mut),
  }
}

#[cfg(unix)]
type LockKey = (u64, u64);
#[cfg(not(unix))]
type LockKey = String;

#[derive(Default)]
struct LockWaiterState {
  next_id: u64,
  waiters: FastHashMap<u64, Waker>,
}
struct LockWaiters {
  key: LockKey,
  state: Mutex<LockWaiterState>,
}
impl LockWaiters {
  fn wake_all(&self) {
    let wakers: Vec<Waker> = {
      let mut st = lock_mutex(&self.state);
      if st.waiters.is_empty() {
        return;
      }
      st.waiters.drain().map(|(_, w)| w).collect()
    };
    for w in wakers {
      w.wake();
    }
  }
}
impl Drop for LockWaiters {
  fn drop(&mut self) {
    let mut table = lock_mutex(&LOCAL_LOCK_TABLE);
    if table.get(&self.key).is_some_and(|w| w.strong_count() == 0) {
      table.remove(&self.key);
    }
  }
}
static LOCAL_LOCK_TABLE: LazyLock<Mutex<FastHashMap<LockKey, Weak<LockWaiters>>>> = LazyLock::new(|| Mutex::new(FastHashMap::default()));

fn get_lock_waiters(meta: &Metadata, url: &Url) -> Arc<LockWaiters> {
  #[cfg(unix)]
  let key: LockKey = {
    let _ = url;
    dev_ino_of(meta)
  };
  #[cfg(not(unix))]
  let key: LockKey = {
    let _ = meta;
    url.as_str().to_owned()
  };
  let mut table = lock_mutex(&LOCAL_LOCK_TABLE);
  if let Some(existing) = table.get(&key).and_then(Weak::upgrade) {
    return existing;
  }
  #[cfg(unix)]
  let table_key = key;
  #[cfg(not(unix))]
  let table_key = key.clone();
  let arc = Arc::new(LockWaiters { key, state: Mutex::new(LockWaiterState::default()) });
  table.insert(table_key, Arc::downgrade(&arc));
  arc
}

fn try_lock_file(file: &std::fs::File, exclusive: bool) -> Result<(), std::fs::TryLockError> {
  if exclusive { file.try_lock() } else { file.try_lock_shared() }
}

struct WaitForUnlock<'a> {
  handle: &'a LocalFileHandle,
  exclusive: bool,
  waiter_id: Option<u64>,
}
impl Future for WaitForUnlock<'_> {
  type Output = FsResult<()>;
  fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    let mut st = lock_mutex(&self.handle.waiters.state);
    let file = match self.handle.get_file() {
      Ok(f) => f,
      Err(e) => {
        if let Some(id) = self.waiter_id.take() {
          st.waiters.remove(&id);
        }
        return Poll::Ready(Err(e));
      }
    };
    match try_lock_file(&file, self.exclusive) {
      Ok(()) => {
        if let Some(id) = self.waiter_id.take() {
          st.waiters.remove(&id);
        }
        Poll::Ready(Ok(()))
      }
      Err(std::fs::TryLockError::Error(e)) => {
        if let Some(id) = self.waiter_id.take() {
          st.waiters.remove(&id);
        }
        Poll::Ready(Err(io_err(e, &self.handle.url, Op::Mut)))
      }
      Err(std::fs::TryLockError::WouldBlock) => {
        drop(file);
        let id = *self.waiter_id.get_or_insert_with(|| {
          st.next_id = st.next_id.wrapping_add(1);
          st.next_id
        });
        st.waiters.insert(id, cx.waker().clone());
        Poll::Pending
      }
    }
  }
}
impl Drop for WaitForUnlock<'_> {
  fn drop(&mut self) {
    if let Some(id) = self.waiter_id.take() {
      lock_mutex(&self.handle.waiters.state).waiters.remove(&id);
    }
  }
}

pub(super) struct LocalFileHandle {
  file: RwLock<Option<Arc<std::fs::File>>>,
  waiters: Arc<LockWaiters>,
  url: Url,
  can_read: bool,
  can_write: bool,
  append: bool,
}
impl LocalFileHandle {
  pub(super) fn new(file: std::fs::File, meta: &Metadata, url: Url, can_read: bool, can_write: bool, append: bool) -> Self {
    let waiters = get_lock_waiters(meta, &url);
    Self { file: RwLock::new(Some(Arc::new(file))), waiters, url, can_read, can_write, append }
  }
  fn close_and_wake(&self) {
    let taken = lock_write(&self.file).take();
    drop(taken);
    self.waiters.wake_all();
  }
  fn try_lock_sync(&self, exclusive: bool) -> FsResult<()> {
    let file = self.get_file()?;
    try_lock_file(&file, exclusive).map_err(|e| map_try_lock_err(e, &self.url))?;
    if !exclusive {
      self.waiters.wake_all();
    }
    Ok(())
  }
  fn lock_async(&self, exclusive: bool) -> BoxFuture<'_, FsResult<()>> {
    let fast = match self.get_file() {
      Err(e) => Some(Err(e)),
      Ok(file) => match try_lock_file(&file, exclusive) {
        Ok(()) => {
          if !exclusive {
            self.waiters.wake_all();
          }
          Some(Ok(()))
        }
        Err(std::fs::TryLockError::Error(e)) => Some(Err(io_err(e, &self.url, Op::Mut))),
        Err(std::fs::TryLockError::WouldBlock) => None,
      },
    };
    if let Some(res) = fast {
      return Box::pin(std::future::ready(res));
    }
    Box::pin(async move {
      let mut backoff_ms = 1u64;
      loop {
        let notified = WaitForUnlock { handle: self, exclusive, waiter_id: None };
        let timer = cordis_core::sleep_ms(backoff_ms);
        pin_mut!(notified, timer);
        match future::select(notified, timer).await {
          future::Either::Left((res, _)) => {
            if res.is_ok() && !exclusive {
              self.waiters.wake_all();
            }
            return res;
          }
          future::Either::Right(((), _)) => {
            backoff_ms = (backoff_ms * 2).min(50);
          }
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
    Box::pin(async move {
      let file = res?;
      spawn_fs(move || f(file, url)).await
    })
  }
  fn run_file<T: Send + 'static>(&self, f: impl FnOnce(Arc<std::fs::File>, Url) -> FsResult<T> + Send + 'static) -> BoxFuture<'_, FsResult<T>> {
    self.run_with(self.get_file(), f)
  }
}
impl FileHandle for LocalFileHandle {
  fn read_at(&self, offset: u64, len: usize) -> BoxFuture<'_, FsResult<Vec<u8>>> {
    let file_res = self.get_file_for(self.can_read, "reading");
    if len == 0 {
      return Box::pin(std::future::ready(file_res.map(|_| Vec::new())));
    }
    #[cfg(unix)]
    if offset > i64::MAX as u64 {
      return Box::pin(std::future::ready(file_res.map(|_| Vec::new())));
    }
    self.run_with(file_res, move |file, url| {
      let max_len = len.min(MAX_READ_AT_LEN);
      if max_len <= SMALL_READ_STACK {
        return read_chunk_with(max_len, |dst| read_at_buf(&file, offset, dst, &url));
      }
      let meta_hint = file.metadata().ok().map_or(0, |m| m.len()).saturating_sub(offset);
      let first_cap = if meta_hint == 0 { SMALL_READ_STACK.min(max_len) } else { usize::try_from(meta_hint).unwrap_or(max_len).saturating_add(1).min(max_len) };
      let mut out = read_chunk_with(first_cap, |dst| read_at_buf(&file, offset, dst, &url))?;
      if out.len() < first_cap {
        return Ok(out);
      }
      let mut chunk = SMALL_READ_STACK.max(CHUNK.min(max_len - out.len()));
      while out.len() < max_len {
        let want = (max_len - out.len()).min(chunk);
        let Some(cur_off) = offset.checked_add(out.len() as u64) else { break };
        #[cfg(unix)]
        if cur_off > i64::MAX as u64 {
          break;
        }
        let start = out.len();
        out.resize(start + want, 0);
        let filled = read_at_buf(&file, cur_off, &mut out[start..], &url)?;
        out.truncate(start + filled);
        if filled < want {
          break;
        }
        chunk = (chunk * 2).min(CHUNK);
      }
      Ok(out)
    })
  }
  fn write_at(&self, offset: u64, data: Vec<u8>) -> BoxFuture<'_, FsResult<usize>> {
    let file_res = self.get_file_for(self.can_write, "writing");
    if data.is_empty() {
      return Box::pin(std::future::ready(file_res.map(|_| 0)));
    }
    let append = self.append;
    self.run_with(file_res, move |file, url| if append { write_append_all(&file, &data, &url) } else { write_at_all(&file, offset, &data, &url) })
  }
  fn truncate(&self, len: u64) -> BoxFuture<'_, FsResult<()>> {
    self.run_with(self.get_file_for(self.can_write, "writing"), move |file, url| file.set_len(len).map_err(|e| io_err(e, &url, Op::Mut)))
  }
  fn stat(&self) -> BoxFuture<'_, FsResult<Stats>> {
    self.run_file(move |file, url| file.metadata().map(|m| std_to_stats(&m)).map_err(|e| io_err(e, &url, Op::Read)))
  }
  fn sync_data(&self) -> BoxFuture<'_, FsResult<()>> {
    self.run_file(move |file, url| file.sync_data().map_err(|e| io_err(e, &url, Op::Mut)))
  }
  fn sync_all(&self) -> BoxFuture<'_, FsResult<()>> {
    self.run_file(move |file, url| file.sync_all().map_err(|e| io_err(e, &url, Op::Mut)))
  }
  fn lock(&self) -> BoxFuture<'_, FsResult<()>> {
    self.lock_async(true)
  }
  fn lock_shared(&self) -> BoxFuture<'_, FsResult<()>> {
    self.lock_async(false)
  }
  fn try_lock(&self) -> BoxFuture<'_, FsResult<()>> {
    Box::pin(std::future::ready(self.try_lock_sync(true)))
  }
  fn try_lock_shared(&self) -> BoxFuture<'_, FsResult<()>> {
    Box::pin(std::future::ready(self.try_lock_sync(false)))
  }
  fn unlock(&self) -> BoxFuture<'_, FsResult<()>> {
    let res = self.get_file().and_then(|file| {
      file.unlock().map_err(|e| io_err(e, &self.url, Op::Mut))?;
      drop(file);
      self.waiters.wake_all();
      Ok(())
    });
    Box::pin(std::future::ready(res))
  }
  fn close(&self) -> BoxFuture<'_, FsResult<()>> {
    self.close_and_wake();
    Box::pin(std::future::ready(Ok(())))
  }
}
impl Drop for LocalFileHandle {
  fn drop(&mut self) {
    self.close_and_wake();
  }
}

pub(super) fn stream_from_file(sf: std::fs::File, initial: Option<Vec<u8>>, rem: Option<u64>, url: Url) -> ByteStream {
  let queue = initial.filter(|b| !b.is_empty()).map_or_else(VecDeque::new, |b| VecDeque::from([Ok(b)]));
  batched_stream((sf, rem), queue, url, |(mut sf, mut rem), u| {
    let (mut batch, mut eof) = (VecDeque::with_capacity(READ_BATCH_CHUNKS), false);
    for _ in 0..READ_BATCH_CHUNKS {
      let to_read = rem.map_or(CHUNK, |r| r.min(CHUNK as u64) as usize);
      if to_read == 0 {
        break;
      }
      let buf = read_chunk_std(&mut sf, to_read, u)?;
      let n = buf.len();
      if n > 0 {
        rem = rem.map(|r| r.saturating_sub(n as u64));
        batch.push_back(Ok(buf));
      }
      if n < to_read {
        eof = true;
        break;
      }
    }
    Ok((batch, (!eof && rem != Some(0)).then_some((sf, rem))))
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
  while let Some(c) = body.next().await {
    let chunk = c?;
    if chunk.is_empty() {
      continue;
    }
    let direct = pending.is_empty() && (chunk.len() >= CHUNK || (flush_first && !wrote_first));
    if !direct {
      if pending.is_empty() {
        pending.reserve(CHUNK.min(chunk.len().max(8192)));
      }
      pending.extend_from_slice(&chunk);
      if pending.len() < CHUNK {
        continue;
      }
    }
    wrote_first |= direct;
    let (batch, u) = (if direct { chunk } else { std::mem::take(&mut pending) }, Arc::clone(url));
    let (next_f, mut buf) = spawn_fs(move || write_fn(&mut file, &batch).map_err(|e| err_for(is_conf, e, &u, Op::Mut)).map(|()| (file, batch))).await?;
    file = next_f;
    if !direct {
      buf.clear();
      pending = buf;
    }
  }
  Ok((file, pending))
}
pub(super) type OpenWriteResult = (std::fs::File, Option<(u64, u64)>, u64);
pub(super) fn open_for_write(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url, opts: &WriteOptions, truncate_on_open: bool) -> FsResult<OpenWriteResult> {
  let no_im = opts.if_match.is_none();
  let spec = SafeOpenOptions {
    read: false,
    write: !opts.append,
    append: opts.append,
    create: no_im && !opts.exclusive,
    create_new: no_im && opts.exclusive,
    truncate: truncate_on_open && no_im && !opts.append && !opts.exclusive,
    mode: no_im.then_some(opts.mode).flatten(),
    ..Default::default()
  };
  let (sf, meta) = open_local(path, root, cache, url, Op::Mut, spec, opts.if_match.as_deref())?;
  let (orig_len, created, me) = (meta.len(), opts.exclusive.then(|| dev_ino_of(&meta)), |e| io_err(e, url, Op::Mut));
  let prep = (|| -> FsResult<()> {
    #[cfg(unix)]
    if let Some(m) = opts.mode {
      sf.set_permissions(std::fs::Permissions::from_mode(m & 0o7777)).map_err(me)?;
    }
    if opts.if_match.is_some() && !opts.append {
      sf.set_len(0).map_err(me)?;
    }
    Ok(())
  })();
  if let Err(err) = prep {
    drop(sf);
    created.into_iter().for_each(|di| unlink_if_inode(path, root, cache, di, url));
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
      if let Ok(m) = vd.dir.symlink_metadata(leaf)
        && !m.file_type().is_symlink()
      {
        return Ok((ConfinedTarget::Direct, vd.join_canon_url(rel, false, url)?, cap_to_stats(&m)));
      }
    } else if let Some(ref mut cache_slot) = batch_parent
      && let Some((cached_par, cached_dir)) = cache_slot.as_ref()
      && cached_par == par
      && let Ok(m) = cached_dir.symlink_metadata(leaf)
      && !m.file_type().is_symlink()
    {
      return Ok((ConfinedTarget::Cached, vd.join_canon_url(rel, false, url)?, cap_to_stats(&m)));
    }
  }
  let (target_rel, canonical, leaf_meta) = if !fl && !rel.as_os_str().is_empty() {
    let rpar = vd.resolve_parent_leaf(rel, url, true, true)?;
    let canonical = vd.join_canon_url(&rpar, false, url)?;
    (rpar, canonical, None)
  } else if let Some(ref mut cache_slot) = batch_parent {
    let (rr, tu, lm, par_dir) = vd.resolve_rel_with_parent(rel, fl && t, url, false)?;
    if let Some(pd) = par_dir
      && let Some(par) = rr.parent()
      && !par.as_os_str().is_empty()
      && rel.parent() == Some(par)
    {
      **cache_slot = Some((par.to_path_buf(), pd));
    }
    let canonical = vd.join_canon_url(&rr, tu, url)?;
    (rr, canonical, lm)
  } else {
    let (rr, tu, lm) = vd.resolve_rel(rel, fl && t, url, false)?;
    let canonical = vd.join_canon_url(&rr, tu, url)?;
    (rr, canonical, lm)
  };
  let m = match leaf_meta {
    Some(m) if fl && !target_rel.as_os_str().is_empty() => m,
    _ => cap_meta(&vd.dir, &target_rel, fl).map_err(|err| err_for(true, err, &canonical, Op::Other))?,
  };
  let stats = cap_to_stats(&m);
  ensure_dir_stats(&stats, t, &canonical)?;
  Ok((ConfinedTarget::Rel(target_rel), canonical, stats))
}

pub(super) fn resolve_and_stat_with_root(
  url: &Url, opened: Option<(&Path, Result<&ConfinedRoot, &FsError>)>, follow: bool, batch_parent: Option<&mut Option<(PathBuf, CapDir)>>,
) -> FsResult<ResolveAndStatResult> {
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
    return Ok(ResolveAndStatResult { stats: stat_sync(&to_entry(&to_path_cow(&canonical)?.0), None, None, fl, t, &canonical)?, url: canonical });
  };
  let rel = clean_rel_cow(rp, &e, url)?;
  match res {
    Err(err) => Err(fserr(err.code, url, err.message.clone())),
    Ok(ConfinedRoot::File { identity, dir, name }) => {
      ensure(rel.as_os_str().is_empty() && !t, || not_dir(url))?;
      let canonical = path_to_url(&identity.canon_path, false, url)?;
      let m = (if fl { dir.metadata(name) } else { dir.symlink_metadata(name) }).map_err(|err| err_for(true, err, &canonical, Op::Other))?;
      Ok(ResolveAndStatResult { stats: cap_to_stats(&m), url: canonical })
    }
    Ok(ConfinedRoot::Dir(vd)) => {
      let (_, canonical, stats) = resolve_confined_dir(vd, &rel, fl, t, url, batch_parent)?;
      Ok(ResolveAndStatResult { stats, url: canonical })
    }
  }
}

fn read_opened_file(mut file: std::fs::File, canonical: Url, inline_limit: usize, confined: bool) -> FsResult<ResolveAndOpenResult> {
  let meta = file.metadata().map_err(|e| err_for(confined, e, &canonical, Op::Read))?;
  let stats = std_to_stats(&meta);
  if stats.entry_type != EntryType::File {
    return Ok(ResolveAndOpenResult { url: canonical, stats, body: OpenedBody::None });
  }
  if meta.len() > inline_limit as u64 {
    return Ok(ResolveAndOpenResult { url: canonical.clone(), stats, body: OpenedBody::Stream(stream_from_file(file, None, None, canonical)) });
  }
  let cap_plus_one = inline_limit.saturating_add(1);
  let first_cap = if meta.len() == 0 { cap_plus_one.min(SMALL_READ_STACK) } else { usize::try_from(meta.len()).unwrap_or(inline_limit).saturating_add(1).min(cap_plus_one) };
  let mut buf = read_chunk_std(&mut file, first_cap, &canonical)?;
  if buf.len() == first_cap && buf.len() <= inline_limit {
    let more_cap = cap_plus_one.saturating_sub(buf.len());
    if more_cap > 0 {
      buf.extend_from_slice(&read_chunk_std(&mut file, more_cap, &canonical)?);
    }
  }
  let body = if buf.len() <= inline_limit { OpenedBody::Inline(buf) } else { OpenedBody::Stream(stream_from_file(file, Some(buf), None, canonical.clone())) };
  Ok(ResolveAndOpenResult { url: canonical, stats, body })
}

pub(super) fn resolve_and_open_with_root(
  url: &Url, opened: Option<(&Path, Result<&ConfinedRoot, &FsError>)>, follow: bool, inline_limit: usize, mut batch_parent: Option<&mut Option<(PathBuf, CapDir)>>,
) -> FsResult<ResolveAndOpenResult> {
  if inline_limit == 0 {
    let rs = resolve_and_stat_with_root(url, opened, follow, batch_parent)?;
    return Ok(ResolveAndOpenResult { url: rs.url, stats: rs.stats, body: OpenedBody::None });
  }
  let (p, t) = to_path_cow(url)?;
  let (e, fl) = (to_entry(&p), follow || t);
  let Some((rp, res)) = opened else {
    let rs = resolve_and_stat_with_root(url, None, follow, None)?;
    if rs.stats.entry_type != EntryType::File {
      return Ok(ResolveAndOpenResult { url: rs.url, stats: rs.stats, body: OpenedBody::None });
    }
    let (cp, _) = to_path_cow(&rs.url)?;
    let (file, _) = open_local(&to_entry(&cp), None, None, &rs.url, Op::Read, SafeOpenOptions::read_only(), None)?;
    return read_opened_file(file, rs.url, inline_limit, false);
  };
  let rel = clean_rel_cow(rp, &e, url)?;
  match res {
    Err(err) => Err(fserr(err.code, url, err.message.clone())),
    Ok(ConfinedRoot::File { identity, dir, name }) => {
      ensure(rel.as_os_str().is_empty() && !t, || not_dir(url))?;
      let canonical = path_to_url(&identity.canon_path, false, url)?;
      if !fl {
        let m = dir.symlink_metadata(name).map_err(|err| err_for(true, err, &canonical, Op::Other))?;
        let stats = cap_to_stats(&m);
        if stats.entry_type != EntryType::File {
          return Ok(ResolveAndOpenResult { url: canonical, stats, body: OpenedBody::None });
        }
      }
      match dir.open_with(name, &SafeOpenOptions::read_only().to_cap_options(!fl)) {
        Ok(f) => read_opened_file(f.into_std(), canonical, inline_limit, true),
        Err(err) => {
          if !is_escape_err(&err)
            && let Ok(m) = if fl { dir.metadata(name) } else { dir.symlink_metadata(name) }
          {
            let stats = cap_to_stats(&m);
            if stats.entry_type != EntryType::File {
              return Ok(ResolveAndOpenResult { url: canonical, stats, body: OpenedBody::None });
            }
          }
          Err(err_for(true, err, &canonical, Op::Read))
        }
      }
    }
    Ok(ConfinedRoot::Dir(vd)) => {
      let (target, canonical, stats) = resolve_confined_dir(vd, &rel, fl, t, url, batch_parent.as_deref_mut())?;
      if stats.entry_type != EntryType::File {
        return Ok(ResolveAndOpenResult { url: canonical, stats, body: OpenedBody::None });
      }
      let ro = SafeOpenOptions::read_only().to_cap_options(true);
      let f = match target {
        ConfinedTarget::Direct => vd.dir.open_with(&*rel, &ro),
        ConfinedTarget::Cached => match (batch_parent.as_deref(), rel.file_name()) {
          (Some(Some((_, cached_dir))), Some(leaf)) => cached_dir.open_with(leaf, &ro),
          _ => vd.dir.open_with(&*rel, &ro),
        },
        ConfinedTarget::Rel(target_rel) => {
          if target_rel.as_os_str().is_empty() {
            return Ok(ResolveAndOpenResult { url: canonical, stats, body: OpenedBody::None });
          }
          vd.dir.open_with(&target_rel, &ro)
        }
      }
      .map_err(|err| err_for(true, err, &canonical, Op::Read))?;
      read_opened_file(f.into_std(), canonical, inline_limit, true)
    }
  }
}

enum WalkRoot {
  Uninit { root_path: Option<PathBuf>, roots: Arc<RootCache> },
  Confined { vd: Arc<ConfinedDir> },
  Unconfined,
}

pub(super) struct LocalWalkState {
  root_url: Url,
  root: WalkRoot,
  core: WalkCore<PathBuf>,
}

impl LocalWalkState {
  pub(super) fn new(
    root_url: Url, root_path: Option<PathBuf>, roots: Arc<RootCache>, opts: WalkOptions, exclude: Option<GlobMatcher>, matcher: Option<GlobMatcher>, policy: Option<Arc<FsPolicy>>,
  ) -> Self {
    Self { root_url, root: WalkRoot::Uninit { root_path, roots }, core: WalkCore::new(opts, exclude, matcher, policy) }
  }
  fn stat_entry_opt(&self, fs_path: &Path, follow: bool) -> FsResult<Option<Stats>> {
    match &self.root {
      WalkRoot::Confined { vd } => match cap_meta(&vd.dir, fs_path, follow) {
        Ok(m) => Ok(Some(cap_to_stats(&m))),
        Err(e) if e.kind() == ErrorKind::NotFound || is_escape_err(&e) => Ok(None),
        Err(e) => Err(err_for(true, e, &self.root_url, Op::Other)),
      },
      WalkRoot::Unconfined => match if follow { std::fs::metadata(fs_path) } else { std::fs::symlink_metadata(fs_path) } {
        Ok(m) => Ok(Some(std_to_stats(&m))),
        Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
        Err(e) => Err(io_err(e, &self.root_url, Op::Other)),
      },
      WalkRoot::Uninit { .. } => Ok(None),
    }
  }
  fn finish_dir(&mut self, fs_path: PathBuf, url: Option<Url>, canon: Option<Url>, rel: String, meta: (usize, bool, bool), stat: Option<Stats>) -> FsResult<Option<WalkEntry>> {
    let (depth, descend, yield_dir) = meta;
    let entry =
      yield_dir.then(|| Ok(WalkEntry { url: url.map_or_else(|| join_rel_url(&self.root_url, &rel), Ok)?, relative_path: rel.clone(), entry_type: EntryType::Directory, depth, stat })).transpose()?;
    Ok(self.core.finish_dir(descend.then_some(fs_path), entry, canon, rel, depth))
  }
  fn init(&mut self) -> FsResult<bool> {
    if !self.core.permits_read(&self.root_url) {
      return Err(denied(&self.root_url, &format!("policy denied walk() for {}", self.root_url)));
    }
    if self.core.opts.max_depth == Some(0) {
      return Ok(false);
    }
    let WalkRoot::Uninit { root_path, roots } = std::mem::replace(&mut self.root, WalkRoot::Unconfined) else {
      return Ok(true);
    };
    let (p, _) = to_path_cow(&self.root_url)?;
    let entry = to_entry(&p).into_owned();
    if let Some(rp) = root_path {
      let vd = get_or_open_root(Some(&roots), &rp, &self.root_url, Op::Other)?;
      let start_rel = clean_rel(&rp, &entry, &self.root_url)?;
      let resolved_rel = if start_rel.as_os_str().is_empty() { PathBuf::new() } else { vd.resolve_rel(&start_rel, true, &self.root_url, false)?.0 };
      if self.core.opts.same_file_system {
        let dev = cap_meta(&vd.dir, &resolved_rel, true).ok().and_then(|m| cap_to_stats(&m).dev);
        self.core.set_root_dev(dev);
      }
      let canon = if self.core.opts.follow_symlinks { self.core.visit_canon(vd.join_canon_url(&resolved_rel, true, &self.root_url)?) } else { None };
      self.root = WalkRoot::Confined { vd };
      self.core.push_root(resolved_rel, canon);
    } else {
      if self.core.opts.same_file_system {
        let dev = std::fs::metadata(&entry).ok().and_then(|m| std_to_stats(&m).dev);
        self.core.set_root_dev(dev);
      }
      let canon = if self.core.opts.follow_symlinks { self.core.visit_canon(resolve_realpath_sync(&entry, true, None, None, &self.root_url, false)?) } else { None };
      self.root = WalkRoot::Unconfined;
      self.core.push_root(entry, canon);
    }
    Ok(true)
  }
  fn read_frame_dir(&mut self, frame: &WalkFrame<PathBuf>) -> FsResult<Option<Vec<DirEntry>>> {
    if self.core.policy.is_some() {
      let mut dir_url = join_rel_url(&self.root_url, &frame.rel)?;
      ensure_trailing_slash(&mut dir_url);
      if !self.core.permits_read(&dir_url) {
        return Ok(None);
      }
    }
    let mut entries = Vec::new();
    macro_rules! collect_entries {
      ($iter:expr, $conf:expr) => {
        for raw in $iter {
          let ent = raw.map_err(|e| err_for($conf, e, &self.root_url, Op::Other))?;
          let ft = ent.file_type().map_err(|e| err_for($conf, e, &self.root_url, Op::Other))?;
          entries.push(DirEntry { name: decode_os(&ent.file_name(), &self.root_url)?, entry_type: entry_type_of(ft.is_file(), ft.is_dir(), ft.is_symlink()) });
        }
      };
    }
    match &self.root {
      WalkRoot::Confined { vd } => match if frame.dir.as_os_str().is_empty() { vd.dir.entries() } else { vd.dir.read_dir(&frame.dir) } {
        Ok(iter) => collect_entries!(iter, true),
        Err(e) => {
          let fe = err_for(true, e, &self.root_url, Op::Other);
          return if fe.code == FsErrorCode::InterceptDenied { Ok(None) } else { Err(fe) };
        }
      },
      WalkRoot::Unconfined => collect_entries!(std::fs::read_dir(&frame.dir).map_err(|e| io_err(e, &self.root_url, Op::Other))?, false),
      WalkRoot::Uninit { .. } => return Ok(None),
    }
    Ok(Some(entries))
  }
  fn resolve_symlink_entry(&self, child_fs_path: &Path, sym_url: &Url) -> FsResult<Option<(Url, EntryType, PathBuf, Stats)>> {
    match &self.root {
      WalkRoot::Confined { vd } => {
        let (rr, _, leaf_meta) = vd.resolve_rel(child_fs_path, false, sym_url, false)?;
        let m = match leaf_meta {
          Some(m) => m,
          None => cap_meta(&vd.dir, &rr, true).map_err(|e| err_for(true, e, sym_url, Op::Other))?,
        };
        let st = cap_to_stats(&m);
        let canon = vd.join_canon_url(&rr, st.entry_type == EntryType::Directory, sym_url)?;
        Ok(Some((canon, st.entry_type, rr, st)))
      }
      WalkRoot::Unconfined => {
        let canon = resolve_realpath_sync(child_fs_path, false, None, None, sym_url, false)?;
        let (cp, _) = to_path_cow(&canon)?;
        let m = std::fs::metadata(cp.as_ref()).map_err(|e| io_err(e, sym_url, Op::Other))?;
        let st = std_to_stats(&m);
        let target_path = cp.into_owned();
        Ok(Some((canon, st.entry_type, target_path, st)))
      }
      WalkRoot::Uninit { .. } => Ok(None),
    }
  }
  fn next_entry_inner(&mut self) -> FsResult<Option<WalkEntry>> {
    if self.core.check_limit() {
      return Ok(None);
    }
    if matches!(self.root, WalkRoot::Uninit { .. }) {
      match self.init() {
        Ok(true) => {}
        res => {
          self.core.done = true;
          res?;
          return Ok(None);
        }
      }
    }
    loop {
      match self.core.next_step() {
        WalkStep::Done => return Ok(None),
        WalkStep::Yield(entry) => return Ok(Some(entry)),
        WalkStep::EnterDir(frame) => {
          if let Some(entries) = self.read_frame_dir(&frame)? {
            self.core.enter_dir(frame, entries);
          }
        }
        WalkStep::Entry { name, raw_type, plan: p } => {
          let checked_url = if self.core.policy.is_some() {
            let u = join_rel_url(&self.root_url, self.core.rel_str(&name, p.rel_is_name))?;
            if !self.core.permits_read(&u) {
              continue;
            }
            Some(u)
          } else {
            None
          };
          let Some(child_fs_path) = self.core.cur.as_ref().map(|f| f.dir.join(&name)) else { continue };
          let canon_child = if p.is_dir {
            let Some(c) = self.core.visit_dir_canon(&name)? else { continue };
            c
          } else {
            None
          };
          let rel = self.core.take_rel(name, p.rel_is_name);
          let item = if p.is_dir {
            let need_stat = (self.core.opts.stat && p.can_yield) || (self.core.opts.same_file_system && self.core.has_root_dev() && p.descend);
            let st = if need_stat { self.stat_entry_opt(&child_fs_path, false)? } else { None };
            let descend = p.descend && !self.core.crosses_fs(st.as_ref().and_then(|s| s.dev));
            let stat = self.core.opts.stat.then_some(st).flatten();
            self.finish_dir(child_fs_path, checked_url, canon_child, rel, (p.depth, descend, p.can_yield), stat)?
          } else if p.is_sym {
            let sym_url = checked_url.map_or_else(|| join_rel_url(&self.root_url, &rel), Ok)?;
            let (canon, et, target_fs_path, st) = match self.resolve_symlink_entry(&child_fs_path, &sym_url) {
              Ok(Some(v)) if self.core.permits_read(&v.0) => v,
              Ok(_) => continue,
              Err(e) if e.code == FsErrorCode::InterceptDenied => continue,
              Err(e) if e.code == FsErrorCode::NotFound => {
                if p.can_yield {
                  let stat = if self.core.opts.stat { self.stat_entry_opt(&child_fs_path, false)? } else { None };
                  return Ok(Some(self.core.record_yield(WalkEntry { url: sym_url, relative_path: rel, entry_type: EntryType::Symlink, depth: p.depth, stat })));
                }
                continue;
              }
              Err(e) => return Err(e),
            };
            let dev = st.dev;
            let stat = self.core.opts.stat.then_some(st);
            self.core.finish_symlink(&p, ResolvedSym { url: sym_url, rel, canon, entry_type: et, dir: target_fs_path, stat, dev })
          } else if p.can_yield {
            let entry_url = checked_url.map_or_else(|| join_rel_url(&self.root_url, &rel), Ok)?;
            let stat = if self.core.opts.stat { self.stat_entry_opt(&child_fs_path, false)? } else { None };
            Some(WalkEntry { url: entry_url, relative_path: rel, entry_type: raw_type, depth: p.depth, stat })
          } else {
            None
          };
          if let Some(entry) = item {
            return Ok(Some(self.core.record_yield(entry)));
          }
        }
      }
    }
  }
}

pub(super) fn walk_next_batch(mut state: LocalWalkState, _url: &Url) -> FsResult<(VecDeque<FsResult<WalkEntry>>, Option<LocalWalkState>)> {
  let mut batch = VecDeque::with_capacity(WALK_BATCH.min(64));
  while batch.len() < WALK_BATCH {
    match state.next_entry_inner().transpose() {
      Some(Ok(entry)) => batch.push_back(Ok(entry)),
      Some(Err(err)) => {
        batch.push_back(Err(err));
        return Ok((batch, None));
      }
      None => return Ok((batch, None)),
    }
  }
  Ok((batch, Some(state)))
}
