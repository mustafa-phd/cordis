use super::{
  confinement::{CapDir, CapHandle, ConfinedDir, ConfinedRoot, RootCache, Target, clean_rel, clean_rel_cow, get_or_open_root, resolve_realpath_sync, resolve_rel_in_dir},
  io_util::{
    Op, cap_meta, cap_to_stats, decode_os, denied, dev_ino_of, entry_type_of, err_for, inv, io_err, is_dir_err, is_escape_err, map_open_err, mismatch, not_dir, path_to_url, std_to_stats, to_entry,
    to_path, to_path_cow, to_version,
  },
  safe_open::{SafeOpenOptions, open_dir_nofollow},
};
use crate::{
  ByteStream, CopyOptions, DirEntry, EntryType, FsError, FsErrorCode, FsPermissionSet, FsPolicy, FsResult, GlobMatcher, OpenedBody, ResolveAndOpenResult, ResolveAndStatResult, Stats, WalkEntry,
  WalkOptions, WriteOptions,
  error::{ensure, fserr},
  path::{FastHashSet, ensure_trailing_slash, join_child_url, join_rel_url},
};
use futures_util::{StreamExt, stream};
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::{
  collections::VecDeque,
  ffi::{OsStr, OsString},
  fs::Metadata,
  io::{self, ErrorKind, Read},
  path::{Component, Path, PathBuf},
  sync::Arc,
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
pub(super) fn open_local(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url, op: Op, s: SafeOpenOptions, im: Option<&str>) -> FsResult<(std::fs::File, Metadata)> {
  #[cfg(unix)]
  if let Some(rp) = root
    && let Some(c) = cache
    && let Ok(rel) = clean_rel_cow(rp, path, url)
    && !rel.as_os_str().is_empty()
    && let Ok(vd) = get_or_open_root(Some(c), rp, url, op)
  {
    match vd.dir.open_with(&*rel, &s.to_cap_options(false)) {
      Ok(f) => {
        let file = f.into_std();
        let meta = file.metadata().map_err(|e| io_err(e, url, op))?;
        check_preopen_type(meta.is_file(), meta.is_dir(), url, im)?;
        if let Some(exp) = im {
          let ver = to_version(&meta);
          ensure(ver == exp, || mismatch(url, exp, &format!("version {ver:?}")))?;
        }
        return Ok((file, meta));
      }
      Err(e) if !is_escape_err(&e) && e.raw_os_error() != Some(libc::ENXIO) && !(s.create_new && e.kind() == ErrorKind::AlreadyExists) => {
        return Err(map_open_err(e, url, op, im, true));
      }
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
  let meta = file.metadata().map_err(|e| io_err(e, url, op))?;
  check_preopen_type(meta.is_file(), meta.is_dir(), url, im)?;
  if let Some(exp) = im {
    let ver = to_version(&meta);
    ensure(ver == exp, || mismatch(url, exp, &format!("version {ver:?}")))?;
  }
  Ok((file, meta))
}
pub(super) fn stat_sync(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, follow: bool, trail: bool, url: &Url) -> FsResult<Stats> {
  let fl = follow || trail;
  if let Some(rp) = root
    && let Ok(rel) = clean_rel_cow(rp, path, url)
    && !rel.as_os_str().is_empty()
    && let Some(c) = cache
    && let Ok(vd) = get_or_open_root(Some(c), rp, url, Op::Other)
  {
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
        let (base_dir, sub) = (open_dir_nofollow(cur).map_err(|e| err_for(true, e, url, Op::Other))?, missing.into_iter().rev().collect::<PathBuf>());
        match if recursive { base_dir.create_dir_all(&sub) } else { base_dir.create_dir(&sub) } {
          Ok(()) => {}
          Err(e) if recursive && e.kind() == ErrorKind::AlreadyExists => {}
          Err(e) => return Err(err_for(true, e, url, Op::Other)),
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
  let mut target = Target { handle: dir, rel, is_root: false, confined: true, ambient_path: None };
  target.run_io(true, false, url, Op::Other, recursive, |t| t.create_dir(recursive))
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

pub(super) fn read_to_eof_std(sf: &mut std::fs::File, size_hint: u64, url: &Url) -> FsResult<Vec<u8>> {
  let cap = usize::try_from(size_hint).ok().and_then(|n| n.checked_add(1)).ok_or_else(|| fserr(FsErrorCode::Unknown, url, format!("file size {size_hint} exceeds addressable memory")))?;
  let mut buf = Vec::new();
  if size_hint > 0 {
    buf.try_reserve(cap).map_err(|e| fserr(FsErrorCode::Unknown, url, format!("failed to allocate read buffer: {e}")))?;
  }
  sf.read_to_end(&mut buf).map_err(|e| io_err(e, url, Op::Read))?;
  Ok(buf)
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
  if to_read == 0 {
    return Ok(Vec::new());
  }
  if to_read <= SMALL_READ_STACK {
    let mut stack = [0u8; SMALL_READ_STACK];
    let mut filled = 0;
    while filled < to_read {
      match sf.read(&mut stack[filled..to_read]) {
        Ok(0) => break,
        Ok(n) => filled += n,
        Err(e) if e.kind() == ErrorKind::Interrupted => continue,
        Err(e) => return Err(io_err(e, url, Op::Read)),
      }
    }
    return Ok(if filled == 0 { Vec::new() } else { stack[..filled].to_vec() });
  }
  let mut buf = vec![0u8; to_read];
  let mut filled = 0;
  while filled < to_read {
    match sf.read(&mut buf[filled..]) {
      Ok(0) => break,
      Ok(n) => filled += n,
      Err(e) if e.kind() == ErrorKind::Interrupted => continue,
      Err(e) => return Err(io_err(e, url, Op::Read)),
    }
  }
  buf.truncate(filled);
  Ok(buf)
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

pub(super) fn resolve_and_stat_with_root(
  url: &Url, opened: Option<(&Path, Result<&ConfinedRoot, &FsError>)>, follow: bool, mut batch_parent: Option<&mut Option<(PathBuf, CapDir)>>,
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
      if fl
        && !t
        && let (Some(par), Some(leaf)) = (rel.parent(), rel.file_name())
      {
        if par.as_os_str().is_empty() {
          if let Ok(m) = vd.dir.symlink_metadata(leaf)
            && !m.file_type().is_symlink()
          {
            let canonical = vd.join_canon_url(&rel, false, url)?;
            return Ok(ResolveAndStatResult { stats: cap_to_stats(&m), url: canonical });
          }
        } else if let Some(ref mut cache_slot) = batch_parent
          && let Some((cached_par, cached_dir)) = cache_slot.as_ref()
          && cached_par == par
          && let Ok(m) = cached_dir.symlink_metadata(leaf)
          && !m.file_type().is_symlink()
        {
          let canonical = vd.join_canon_url(&rel, false, url)?;
          let stats = cap_to_stats(&m);
          return Ok(ResolveAndStatResult { stats, url: canonical });
        }
      }
      let (target_rel, canonical, leaf_meta) = if !fl && !rel.as_os_str().is_empty() {
        let rpar = vd.resolve_parent_leaf(&rel, url, true, true)?;
        let canonical = vd.join_canon_url(&rpar, false, url)?;
        (rpar, canonical, None)
      } else if let Some(ref mut cache_slot) = batch_parent {
        let (rr, tu, lm, par_dir) = vd.resolve_rel_with_parent(&rel, fl && t, url, false)?;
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
        let (rr, tu, lm) = vd.resolve_rel(&rel, fl && t, url, false)?;
        let canonical = vd.join_canon_url(&rr, tu, url)?;
        (rr, canonical, lm)
      };
      let m = match leaf_meta {
        Some(m) if fl && !target_rel.as_os_str().is_empty() => m,
        _ => cap_meta(&vd.dir, &target_rel, fl).map_err(|err| err_for(true, err, &canonical, Op::Other))?,
      };
      let stats = cap_to_stats(&m);
      ensure_dir_stats(&stats, t, &canonical)?;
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
  if buf.len() < first_cap {
    return Ok(ResolveAndOpenResult { url: canonical, stats, body: OpenedBody::Inline(buf) });
  }
  if buf.len() > inline_limit {
    return Ok(ResolveAndOpenResult { url: canonical.clone(), stats, body: OpenedBody::Stream(stream_from_file(file, Some(buf), None, canonical)) });
  }
  let more_cap = cap_plus_one.saturating_sub(buf.len());
  if more_cap > 0 {
    let tail = read_chunk_std(&mut file, more_cap, &canonical)?;
    buf.extend_from_slice(&tail);
  }
  if buf.len() <= inline_limit {
    Ok(ResolveAndOpenResult { url: canonical, stats, body: OpenedBody::Inline(buf) })
  } else {
    Ok(ResolveAndOpenResult { url: canonical.clone(), stats, body: OpenedBody::Stream(stream_from_file(file, Some(buf), None, canonical)) })
  }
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
          let m = dir.metadata(name).map_err(|_| err_for(true, err, &canonical, Op::Read))?;
          Ok(ResolveAndOpenResult { url: canonical, stats: cap_to_stats(&m), body: OpenedBody::None })
        }
      }
    }
    Ok(ConfinedRoot::Dir(vd)) => {
      let ro = SafeOpenOptions::read_only().to_cap_options(true);
      if fl
        && !t
        && let Some(ref mut cache_slot) = batch_parent
        && let (Some(par), Some(leaf)) = (rel.parent(), rel.file_name())
        && !par.as_os_str().is_empty()
        && let Some((cached_par, cached_dir)) = cache_slot.as_ref()
        && cached_par == par
        && let Ok(m) = cached_dir.symlink_metadata(leaf)
        && !m.file_type().is_symlink()
      {
        let canonical = vd.join_canon_url(&rel, false, url)?;
        if m.is_file() {
          let f = cached_dir.open_with(leaf, &ro).map_err(|err| err_for(true, err, &canonical, Op::Read))?;
          return read_opened_file(f.into_std(), canonical, inline_limit, true);
        }
        return Ok(ResolveAndOpenResult { url: canonical, stats: cap_to_stats(&m), body: OpenedBody::None });
      }
      let (target_rel, canonical, leaf_meta) = if !fl && !rel.as_os_str().is_empty() {
        let rpar = vd.resolve_parent_leaf(&rel, url, true, true)?;
        let canonical = vd.join_canon_url(&rpar, false, url)?;
        (rpar, canonical, None)
      } else if let Some(ref mut cache_slot) = batch_parent {
        let (rr, tu, lm, par_dir) = vd.resolve_rel_with_parent(&rel, fl && t, url, false)?;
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
        let (rr, tu, lm) = vd.resolve_rel(&rel, fl && t, url, false)?;
        let canonical = vd.join_canon_url(&rr, tu, url)?;
        (rr, canonical, lm)
      };
      let m = match leaf_meta {
        Some(m) if fl && !target_rel.as_os_str().is_empty() => m,
        _ => cap_meta(&vd.dir, &target_rel, fl).map_err(|err| err_for(true, err, &canonical, Op::Other))?,
      };
      let stats = cap_to_stats(&m);
      ensure_dir_stats(&stats, t, &canonical)?;
      if stats.entry_type != EntryType::File || target_rel.as_os_str().is_empty() {
        return Ok(ResolveAndOpenResult { url: canonical, stats, body: OpenedBody::None });
      }
      let f = vd.dir.open_with(&target_rel, &ro).map_err(|err| err_for(true, err, &canonical, Op::Read))?;
      read_opened_file(f.into_std(), canonical, inline_limit, true)
    }
  }
}

enum WalkRoot {
  Uninit { root_path: Option<PathBuf>, roots: Arc<RootCache> },
  Confined { vd: Arc<ConfinedDir> },
  Unconfined,
}

struct LocalWalkFrame {
  fs_path: PathBuf,
  canon: Option<Url>,
  rel: String,
  depth: usize,
}

enum LocalWalkTask {
  Enter(LocalWalkFrame),
  Leave(WalkEntry),
}

pub(super) struct LocalWalkState {
  root_url: Url,
  root: WalkRoot,
  opts: WalkOptions,
  exclude: Option<GlobMatcher>,
  matcher: Option<GlobMatcher>,
  policy: Option<Arc<FsPolicy>>,
  stack: Vec<LocalWalkTask>,
  frame_dirs: Vec<(LocalWalkFrame, Option<WalkEntry>)>,
  cur: Option<LocalWalkFrame>,
  pending: Vec<(String, EntryType)>,
  rel_buf: String,
  visited: FastHashSet<Url>,
  yielded: usize,
  done: bool,
}

impl LocalWalkState {
  pub(super) fn new(
    root_url: Url, root_path: Option<PathBuf>, roots: Arc<RootCache>, opts: WalkOptions, exclude: Option<GlobMatcher>, matcher: Option<GlobMatcher>, policy: Option<Arc<FsPolicy>>,
  ) -> Self {
    Self {
      root_url,
      root: WalkRoot::Uninit { root_path, roots },
      opts,
      exclude,
      matcher,
      policy,
      stack: Vec::new(),
      frame_dirs: Vec::new(),
      cur: None,
      pending: Vec::new(),
      rel_buf: String::new(),
      visited: FastHashSet::default(),
      yielded: 0,
      done: false,
    }
  }
  fn is_excluded(&self, rel: &str, is_dir: bool) -> bool {
    self.exclude.as_ref().is_some_and(|ex| if is_dir { ex.is_match_dir(rel) } else { ex.is_match(rel) })
  }
  fn permits_read(&self, url: &Url) -> bool {
    self.policy.as_ref().is_none_or(|p| p.permits(url, FsPermissionSet::READ))
  }
  fn can_descend(&self, depth: usize) -> bool {
    self.opts.max_depth.is_none_or(|m| depth < m)
  }
  fn matches_entry(&self, rel: &str, depth: usize, is_dir: bool) -> bool {
    depth >= self.opts.min_depth && (!is_dir || self.opts.include_dirs) && self.matcher.as_ref().is_none_or(|m| if is_dir { m.is_match_dir(rel) } else { m.is_match(rel) })
  }
  fn visit_canon(&mut self, mut canon: Url) -> Option<Url> {
    ensure_trailing_slash(&mut canon);
    (self.permits_read(&canon) && self.visited.insert(canon.clone())).then_some(canon)
  }
  fn finish_dir(&mut self, fs_path: PathBuf, url: Option<Url>, canon: Option<Url>, rel: String, depth: usize, flags: (bool, bool)) -> FsResult<Option<WalkEntry>> {
    let (descend, yield_dir) = flags;
    if descend {
      if yield_dir {
        let entry_url = match url {
          Some(u) => u,
          None => join_rel_url(&self.root_url, &rel)?,
        };
        let frame = LocalWalkFrame { fs_path, canon, rel: rel.clone(), depth: depth + 1 };
        let entry = WalkEntry { url: entry_url, relative_path: rel, entry_type: EntryType::Directory, depth };
        if self.opts.contents_first {
          self.frame_dirs.push((frame, Some(entry)));
          return Ok(None);
        }
        self.frame_dirs.push((frame, None));
        return Ok(Some(entry));
      }
      self.frame_dirs.push((LocalWalkFrame { fs_path, canon, rel, depth: depth + 1 }, None));
      return Ok(None);
    }
    if yield_dir {
      let entry_url = match url {
        Some(u) => u,
        None => join_rel_url(&self.root_url, &rel)?,
      };
      return Ok(Some(WalkEntry { url: entry_url, relative_path: rel, entry_type: EntryType::Directory, depth }));
    }
    Ok(None)
  }
  fn init(&mut self) -> FsResult<bool> {
    if !self.permits_read(&self.root_url) {
      return Err(denied(&self.root_url, &format!("policy denied walk() for {}", self.root_url)));
    }
    if self.opts.max_depth == Some(0) {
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
      let canon = if self.opts.follow_symlinks {
        let c = vd.join_canon_url(&resolved_rel, true, &self.root_url)?;
        self.visit_canon(c)
      } else {
        None
      };
      self.root = WalkRoot::Confined { vd };
      self.stack.push(LocalWalkTask::Enter(LocalWalkFrame { fs_path: resolved_rel, canon, rel: String::new(), depth: 1 }));
    } else {
      let canon = if self.opts.follow_symlinks {
        let c = resolve_realpath_sync(&entry, true, None, None, &self.root_url, false)?;
        self.visit_canon(c)
      } else {
        None
      };
      self.root = WalkRoot::Unconfined;
      self.stack.push(LocalWalkTask::Enter(LocalWalkFrame { fs_path: entry, canon, rel: String::new(), depth: 1 }));
    }
    Ok(true)
  }
  fn read_frame_dir(&mut self, frame: &LocalWalkFrame) -> FsResult<bool> {
    if self.policy.is_some() {
      let mut dir_url = join_rel_url(&self.root_url, &frame.rel)?;
      ensure_trailing_slash(&mut dir_url);
      if !self.permits_read(&dir_url) {
        return Ok(false);
      }
    }
    self.pending.clear();
    match &self.root {
      WalkRoot::Confined { vd } => {
        let rd = if frame.fs_path.as_os_str().is_empty() { vd.dir.entries() } else { vd.dir.read_dir(&frame.fs_path) };
        match rd {
          Ok(iter) => {
            for raw in iter {
              let ent = raw.map_err(|e| err_for(true, e, &self.root_url, Op::Other))?;
              let ft = ent.file_type().map_err(|e| err_for(true, e, &self.root_url, Op::Other))?;
              let name = decode_os(&ent.file_name(), &self.root_url)?;
              self.pending.push((name, entry_type_of(ft.is_file(), ft.is_dir(), ft.is_symlink())));
            }
          }
          Err(e) => {
            let fe = err_for(true, e, &self.root_url, Op::Other);
            if fe.code == FsErrorCode::InterceptDenied {
              return Ok(false);
            }
            return Err(fe);
          }
        }
      }
      WalkRoot::Unconfined => match std::fs::read_dir(&frame.fs_path) {
        Ok(iter) => {
          for raw in iter {
            let ent = raw.map_err(|e| io_err(e, &self.root_url, Op::Other))?;
            let ft = ent.file_type().map_err(|e| io_err(e, &self.root_url, Op::Other))?;
            let name = decode_os(&ent.file_name(), &self.root_url)?;
            self.pending.push((name, entry_type_of(ft.is_file(), ft.is_dir(), ft.is_symlink())));
          }
        }
        Err(e) => return Err(io_err(e, &self.root_url, Op::Other)),
      },
      WalkRoot::Uninit { .. } => return Ok(false),
    }
    self.pending.sort_unstable_by(|a, b| b.0.cmp(&a.0));
    Ok(true)
  }
  fn next_entry(&mut self) -> Option<FsResult<WalkEntry>> {
    if self.done || self.opts.max_entries.is_some_and(|m| self.yielded >= m) {
      self.done = true;
      return None;
    }
    if matches!(self.root, WalkRoot::Uninit { .. }) {
      match self.init() {
        Ok(true) => {}
        res => {
          self.done = true;
          return res.err().map(Err);
        }
      }
    }
    loop {
      if let Some((name, raw_type)) = self.pending.pop()
        && let Some(f) = self.cur.as_ref()
      {
        let (is_dir, is_sym, depth) = (raw_type == EntryType::Directory, raw_type == EntryType::Symlink && self.opts.follow_symlinks, f.depth);
        let rel_is_name = f.rel.is_empty();
        if !rel_is_name {
          self.rel_buf.clear();
          self.rel_buf.reserve(f.rel.len() + 1 + name.len());
          self.rel_buf.push_str(&f.rel);
          self.rel_buf.push('/');
          self.rel_buf.push_str(&name);
        }
        let rel_str: &str = if rel_is_name { &name } else { &self.rel_buf };
        if self.is_excluded(rel_str, is_dir) {
          continue;
        }
        let descend = (is_dir || is_sym) && self.can_descend(depth) && (!is_dir || self.matcher.as_ref().is_none_or(|m| m.may_match_descendant(rel_str)));
        let can_yield = self.matches_entry(rel_str, depth, is_dir);
        let can_yield_dir = is_sym && self.matches_entry(rel_str, depth, true);
        if !descend && !can_yield && !can_yield_dir && !(is_dir && self.opts.follow_symlinks) {
          continue;
        }
        let checked_url = if self.policy.is_some() {
          let u = match join_rel_url(&self.root_url, rel_str) {
            Ok(u) => u,
            Err(e) => return Some(Err(e)),
          };
          if !self.permits_read(&u) {
            continue;
          }
          Some(u)
        } else {
          None
        };
        let child_fs_path = f.fs_path.join(&name);
        let f_canon = f.canon.clone();
        let rel = if rel_is_name { name.clone() } else { self.rel_buf.clone() };
        let item = if is_dir {
          let canon_child = match f_canon.filter(|_| self.opts.follow_symlinks) {
            Some(bc) => match join_child_url(&bc, &name) {
              Ok(u) => match self.visit_canon(u) {
                Some(c) => Some(c),
                None => continue,
              },
              Err(e) => return Some(Err(e)),
            },
            None => None,
          };
          match self.finish_dir(child_fs_path, checked_url, canon_child, rel, depth, (descend, can_yield)) {
            Ok(it) => it,
            Err(e) => return Some(Err(e)),
          }
        } else if is_sym {
          let sym_url = match checked_url {
            Some(u) => u,
            None => match join_rel_url(&self.root_url, &rel) {
              Ok(u) => u,
              Err(e) => return Some(Err(e)),
            },
          };
          let resolved = match &self.root {
            WalkRoot::Confined { vd } => match vd.resolve_rel(&child_fs_path, false, &sym_url, false) {
              Ok((rr, _, leaf_meta)) => {
                let meta = match leaf_meta {
                  Some(m) => Ok(m),
                  None => cap_meta(&vd.dir, &rr, true).map_err(|e| err_for(true, e, &sym_url, Op::Other)),
                };
                match meta {
                  Ok(m) => {
                    let et = entry_type_of(m.is_file(), m.is_dir(), m.file_type().is_symlink());
                    match vd.join_canon_url(&rr, et == EntryType::Directory, &sym_url) {
                      Ok(canon) => Ok((canon, et, rr)),
                      Err(e) => Err(e),
                    }
                  }
                  Err(e) => Err(e),
                }
              }
              Err(e) => Err(e),
            },
            WalkRoot::Unconfined => match resolve_realpath_sync(&child_fs_path, false, None, None, &sym_url, false) {
              Ok(canon) => match to_path_cow(&canon) {
                Ok((cp, _)) => match std::fs::metadata(cp.as_ref()) {
                  Ok(m) => {
                    let target_path = cp.into_owned();
                    Ok((canon, entry_type_of(m.is_file(), m.is_dir(), m.file_type().is_symlink()), target_path))
                  }
                  Err(e) => Err(io_err(e, &sym_url, Op::Other)),
                },
                Err(e) => Err(e),
              },
              Err(e) => Err(e),
            },
            WalkRoot::Uninit { .. } => continue,
          };
          let (canon, et, target_fs_path) = match resolved {
            Ok(v) if self.permits_read(&v.0) => v,
            Ok(_) => continue,
            Err(e) if e.code == FsErrorCode::InterceptDenied => continue,
            Err(e) if e.code == FsErrorCode::NotFound => {
              if can_yield {
                self.yielded += 1;
                return Some(Ok(WalkEntry { url: sym_url, relative_path: rel, entry_type: EntryType::Symlink, depth }));
              }
              continue;
            }
            Err(e) => return Some(Err(e)),
          };
          if et == EntryType::Directory {
            let Some(c) = (!self.is_excluded(&rel, true)).then(|| self.visit_canon(canon)).flatten() else { continue };
            match self.finish_dir(target_fs_path, Some(sym_url), Some(c), rel, depth, (descend, can_yield_dir)) {
              Ok(it) => it,
              Err(e) => return Some(Err(e)),
            }
          } else {
            can_yield.then_some(WalkEntry { url: sym_url, relative_path: rel, entry_type: et, depth })
          }
        } else if can_yield {
          let entry_url = match checked_url {
            Some(u) => u,
            None => match join_rel_url(&self.root_url, &rel) {
              Ok(u) => u,
              Err(e) => return Some(Err(e)),
            },
          };
          Some(WalkEntry { url: entry_url, relative_path: rel, entry_type: raw_type, depth })
        } else {
          None
        };
        if let Some(entry) = item {
          self.yielded += 1;
          return Some(Ok(entry));
        }
        continue;
      }
      self.cur = None;
      for (frame, leave) in self.frame_dirs.drain(..).rev() {
        if let Some(entry) = leave {
          self.stack.push(LocalWalkTask::Leave(entry));
        }
        self.stack.push(LocalWalkTask::Enter(frame));
      }
      let frame = match self.stack.pop()? {
        LocalWalkTask::Leave(entry) => {
          self.yielded += 1;
          return Some(Ok(entry));
        }
        LocalWalkTask::Enter(frame) => frame,
      };
      match self.read_frame_dir(&frame) {
        Ok(true) => self.cur = Some(frame),
        Ok(false) => continue,
        Err(e) => return Some(Err(e)),
      }
    }
  }
}

pub(super) fn walk_next_batch(mut state: LocalWalkState, _url: &Url) -> FsResult<(VecDeque<FsResult<WalkEntry>>, Option<LocalWalkState>)> {
  let mut batch = VecDeque::with_capacity(WALK_BATCH.min(64));
  while batch.len() < WALK_BATCH {
    match state.next_entry() {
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
