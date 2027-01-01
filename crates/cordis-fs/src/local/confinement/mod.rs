mod nofollow;
mod target;
mod watch_cache;

use super::{
  io_util::{
    Op, cap_meta, cap_permissions_from_mode, cap_to_stats, decode_os, denied, err_for, has_trailing_sep, inv, io_err, is_escape_err, join_rel_to_url, not_dir, path_to_url, to_entry, to_entry_owned,
    to_path,
  },
  ops::{ensure_dir_stats, walk_missing_ancestors},
};
use crate::{
  FsErrorCode, FsResult, Stats,
  error::{ensure, fserr},
};
use arc_swap::ArcSwapOption;
use cap_std::{ambient_authority, fs::Metadata as CapMetadata};
use cordis_core::{
  FastMap as FastHashMap, FastSet as FastHashSet,
  lock::{lock, read, write},
};
pub(in crate::local) use cordis_integrity::fs_confinement::CapDir;
#[cfg(unix)]
pub(in crate::local) use cordis_integrity::fs_confinement::CapMetadataExt;
use cordis_integrity::fs_confinement::open_dir_step;
#[cfg(not(target_os = "linux"))]
use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher as NotifyWatcher, event::ModifyKind};
#[cfg(target_os = "linux")]
use std::ffi::CStr;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
use std::{
  borrow::Cow,
  cell::RefCell,
  collections::VecDeque,
  ffi::{OsStr, OsString},
  io::{self, ErrorKind},
  ops::Deref,
  path::{Component, Path, PathBuf},
  sync::{
    Arc, Mutex, RwLock, Weak,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
  },
};
use url::Url;

const MAX_LINKS: usize = 40;

use nofollow::dir_or_dot;
pub use nofollow::{
  ConfineError, canonicalize_best_effort, canonicalize_confined, canonicalize_under_canon_root, create_dir_all_leaf_nofollow, create_dir_all_nofollow, ensure_parent, has_traversal_or_abs,
  is_symlink_io_error, non_empty_parent, normalize_confined_rel_path, open_dir_leaf_nofollow, open_dir_nofollow, open_file_leaf_nofollow, open_file_nofollow, open_file_nofollow_in,
  open_file_nofollow_in_dir, parent_dir_or_dot, read_bounded_bytes, read_bounded_string, read_bounded_string_async, read_bounded_string_display, read_bounded_string_in_dir,
  read_bounded_string_nofollow, resolve_relative_path, write_file_atomic_nofollow,
};
pub(in crate::local) use target::{CapHandle, ConfinedRoot, FileRootIdentity, Target, reopen_rel_dir, resolve_realpath_sync, resolve_rel_in_dir, validate_symlink_target_in_dir};
pub(in crate::local) use watch_cache::RootCache;
use watch_cache::{RootWatchGuard, RootWatchHub, WATCH_ACTIVE, WATCH_DETACHED, WATCH_DIRTY, WATCH_EVICTED, collect_watch_paths, mark_watch_detached, mark_watch_evicted};

pub(in crate::local) fn clean_rel_cow<'a>(root: &Path, path: &'a Path, url: &Url) -> FsResult<Cow<'a, Path>> {
  let stripped = path.strip_prefix(root).map_err(|_| denied(url, "escapes confinement"))?;
  if stripped.components().all(|c| matches!(c, Component::Normal(_))) {
    return Ok(Cow::Borrowed(stripped));
  }
  normalize_confined_rel_path(stripped).map(Cow::Owned).ok_or_else(|| denied(url, "escapes confinement"))
}
pub(in crate::local) fn clean_rel(root: &Path, path: &Path, url: &Url) -> FsResult<PathBuf> {
  clean_rel_cow(root, path, url).map(Cow::into_owned)
}

// Canonical confinement layer backed by `open_dir_nofollow`.

#[cfg(unix)]
fn verify_dir_identity(dir: &CapDir, root: &Path, canon: &Path, url: &Url, op: Op, msg: &str) -> FsResult<(u64, u64)> {
  let dm = dir.dir_metadata().map_err(|e| err_for(true, e, url, op))?;
  ensure(dm.nlink() > 0, || denied(url, msg))?;
  let (entry, di) = (to_entry(root), (dm.dev(), dm.ino()));
  let rm = std::fs::symlink_metadata(&entry).map_err(|e| err_for(true, e, url, op))?;
  ensure(!rm.file_type().is_symlink() && rm.is_dir() && di == (rm.dev(), rm.ino()), || denied(url, msg))?;
  if entry.as_ref() != canon {
    let cm = std::fs::symlink_metadata(canon).map_err(|e| err_for(true, e, url, op))?;
    ensure(di == (cm.dev(), cm.ino()), || denied(url, msg))?;
  }
  Ok(di)
}

#[cfg(not(unix))]
fn verify_dir_identity(_: &CapDir, _: &Path, _: &Path, _: &Url, _: Op, _: &str) -> FsResult<(u64, u64)> {
  Ok((0, 0))
}

fn is_live_dir(m: &std::fs::Metadata) -> bool {
  #[cfg(unix)]
  let live = m.nlink() > 0;
  #[cfg(not(unix))]
  let live = true;
  live && !m.file_type().is_symlink() && m.is_dir()
}

fn ancestors_are_real_dirs(path: &Path) -> bool {
  std::iter::successors(path.parent(), |a| a.parent()).take_while(|a| !a.as_os_str().is_empty() && a.parent().is_some()).all(|anc| std::fs::symlink_metadata(anc).is_ok_and(|m| is_live_dir(&m)))
}

#[cfg(target_os = "linux")]
thread_local! {
  static READLINK_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

#[cfg(target_os = "linux")]
pub(in crate::local) fn proc_fd_cstr<'a>(dir: &CapDir, buf: &'a mut [u8; 32]) -> Option<&'a CStr> {
  use std::os::fd::{AsFd as _, AsRawFd as _};
  const PREFIX: &[u8] = b"/proc/self/fd/";
  let fd = dir.as_fd().as_raw_fd();
  if fd < 0 {
    return None;
  }
  let mut digits_buf = [0u8; 20];
  let digits = cordis_integrity::ascii::fmt_u64(fd as u64, &mut digits_buf);
  buf[..PREFIX.len()].copy_from_slice(PREFIX);
  let end = PREFIX.len() + digits.len();
  buf[PREFIX.len()..end].copy_from_slice(digits);
  buf[end] = 0;
  CStr::from_bytes_with_nul(&buf[..=end]).ok()
}

#[cfg(target_os = "linux")]
fn proc_fd_path_matches(dir: &CapDir, expected: &Path) -> Option<bool> {
  let mut path_buf = [0u8; 32];
  let path = proc_fd_cstr(dir, &mut path_buf)?;
  READLINK_BUF
    .try_with(|cell| {
      let mut buf = cell.borrow_mut();
      buf.clear();
      rustix::fs::readlink(path, std::mem::take(&mut *buf)).ok().map(|link| (link.as_bytes() == expected.as_os_str().as_encoded_bytes(), *buf = link.into_bytes()).0)
    })
    .ok()
    .flatten()
}

fn dir_is_live(dir: &CapDir, entry_path: &Path, canon: &Path, has_distinct_canon: bool, dev_ino: (u64, u64)) -> bool {
  #[cfg(unix)]
  {
    let same = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| is_live_dir(&m) && (m.dev(), m.ino()) == dev_ino);
    #[cfg(target_os = "linux")]
    if let Some(matches_canon) = proc_fd_path_matches(dir, canon) {
      return matches_canon && (!has_distinct_canon || (same(entry_path) && same(canon) && ancestors_are_real_dirs(entry_path)));
    }
    dir.dir_metadata().is_ok_and(|m| m.nlink() > 0 && (m.dev(), m.ino()) == dev_ino)
      && same(entry_path)
      && ancestors_are_real_dirs(entry_path)
      && (!has_distinct_canon || (same(canon) && ancestors_are_real_dirs(canon)))
  }
  #[cfg(not(unix))]
  {
    let _ = (dir, has_distinct_canon, dev_ino);
    std::fs::symlink_metadata(entry_path).is_ok_and(|m| is_live_dir(&m)) && ancestors_are_real_dirs(entry_path) && std::fs::canonicalize(entry_path).ok().as_deref() == Some(canon)
  }
}

pub(in crate::local) struct ConfinedDir {
  pub(in crate::local) root: PathBuf,
  entry_root: PathBuf,
  pub(in crate::local) canon_root: PathBuf,
  canon_root_url: Option<Url>,
  has_distinct_canon: bool,
  pub(in crate::local) dir: CapDir,
  referenced: AtomicBool,
  dev_ino: (u64, u64),
  watch_state: Arc<AtomicU64>,
  watch: Mutex<Option<RootWatchGuard>>,
}
impl std::fmt::Debug for ConfinedDir {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("ConfinedDir").field("root", &self.root).field("canon_root", &self.canon_root).finish()
  }
}
impl Drop for ConfinedDir {
  fn drop(&mut self) {
    mark_watch_detached(&self.watch_state);
  }
}
impl ConfinedDir {
  #[inline]
  fn touch(&self) {
    if !self.referenced.load(Ordering::Relaxed) {
      self.referenced.store(true, Ordering::Relaxed);
    }
  }
  #[inline]
  fn is_evicted(&self) -> bool {
    (self.watch_state.load(Ordering::Acquire) & WATCH_EVICTED) != 0
  }
  fn matches_ancestor(&self, mutated: &Path) -> bool {
    self.root.starts_with(mutated) || self.entry_root.starts_with(mutated) || self.canon_root.starts_with(mutated)
  }
  fn detach_watch(&self) {
    mark_watch_detached(&self.watch_state);
    drop(lock(&self.watch).take());
  }
  fn evict_watch(&self) {
    mark_watch_evicted(&self.watch_state);
    self.detach_watch();
  }
  pub(in crate::local) fn open(root: &Path, url: &Url, op: Op) -> FsResult<Self> {
    Self::open_watched(root, None, url, op)
  }
  fn open_watched(root: &Path, hub: Option<&'static RootWatchHub>, url: &Url, op: Op) -> FsResult<Self> {
    let dir = open_dir_nofollow(root).map_err(|e| err_for(true, e, url, op))?;
    let canon_root = std::fs::canonicalize(root).map_err(|e| err_for(true, e, url, op))?;
    let (dev_ino, entry_root) = (verify_dir_identity(&dir, root, &canon_root, url, op, "confinement root changed")?, to_entry(root).into_owned());
    let (has_distinct_canon, canon_root_url) = (entry_root != canon_root, Url::from_directory_path(&canon_root).ok());
    let watch_state = Arc::new(AtomicU64::new(0));
    let guard = hub.and_then(|h| h.register(collect_watch_paths(&entry_root, &canon_root, has_distinct_canon), &watch_state));
    if guard.is_some() {
      ensure(dir_is_live(&dir, &entry_root, &canon_root, has_distinct_canon, dev_ino), || denied(url, "confinement root changed"))?;
      let _ = watch_state.try_update(Ordering::AcqRel, Ordering::Acquire, |s| ((s & (WATCH_DETACHED | WATCH_EVICTED)) == 0).then_some(s | WATCH_ACTIVE));
    }
    Ok(Self { root: root.to_path_buf(), entry_root, canon_root, canon_root_url, has_distinct_canon, dir, referenced: AtomicBool::new(false), dev_ino, watch_state, watch: Mutex::new(guard) })
  }
  pub(in crate::local) fn join_canon_url(&self, rel: &Path, dir: bool, orig: &Url) -> FsResult<Url> {
    join_rel_to_url(self.canon_root_url.as_ref(), &self.canon_root, rel, dir, orig)
  }
  fn rel_for(&self, p: &Path, url: &Url) -> FsResult<PathBuf> {
    let entry = to_entry(p);
    clean_rel(&self.canon_root, &entry, url).or_else(|_| clean_rel(&self.root, &entry, url))
  }
  #[inline]
  fn is_still_valid(&self) -> bool {
    let snap = self.watch_state.load(Ordering::Acquire);
    if (snap & (WATCH_ACTIVE | WATCH_DIRTY | WATCH_DETACHED | WATCH_EVICTED)) == WATCH_ACTIVE {
      return true;
    }
    let live = dir_is_live(&self.dir, &self.entry_root, &self.canon_root, self.has_distinct_canon, self.dev_ino);
    if live && (snap & (WATCH_ACTIVE | WATCH_DETACHED | WATCH_EVICTED)) == WATCH_ACTIVE {
      let _ = self.watch_state.compare_exchange(snap, snap & !WATCH_DIRTY, Ordering::AcqRel, Ordering::Acquire);
    }
    live
  }
  pub(in crate::local) fn is_live_now(&self) -> bool {
    dir_is_live(&self.dir, &self.entry_root, &self.canon_root, self.has_distinct_canon, self.dev_ino)
  }
  pub(in crate::local) fn watched_handle(&self) -> Option<crate::WatchedRoot> {
    const MASK: u64 = WATCH_ACTIVE | WATCH_DIRTY | WATCH_DETACHED | WATCH_EVICTED;
    ((self.watch_state.load(Ordering::Acquire) & MASK) == WATCH_ACTIVE).then(|| crate::WatchedRoot::new(Arc::clone(&self.watch_state), MASK, WATCH_ACTIVE))
  }
  pub(in crate::local) fn is_subdir_still_valid(&self, dir: &CapDir, rel_parent: &Path, dev_ino: (u64, u64)) -> bool {
    let canon = self.canon_root.join(rel_parent);
    let entry = self.has_distinct_canon.then(|| self.entry_root.join(rel_parent));
    dir_is_live(dir, entry.as_deref().unwrap_or(&canon), &canon, self.has_distinct_canon, dev_ino)
  }
  pub(in crate::local) fn resolve_rel(&self, rel: &Path, trailing: bool, url: &Url, deep_missing: bool) -> FsResult<(PathBuf, bool, Option<CapMetadata>)> {
    let resolved = resolve_rel_in_dir(&self.dir, &self.root, &self.canon_root, rel, trailing, url, deep_missing)?;
    Ok((resolved.rel, resolved.is_dir, resolved.meta))
  }
  pub(in crate::local) fn resolve_parent_leaf(&self, rel: &Path, url: &Url, deep_missing: bool, decode: bool) -> FsResult<PathBuf> {
    let leaf = rel.file_name().ok_or_else(|| inv(url, "no filename"))?;
    let mut rp = self.resolve_rel(rel.parent().unwrap_or_else(|| Path::new("")), false, url, deep_missing)?.0;
    let seg: Cow<'_, OsStr> = if decode { Cow::Owned(decode_os(leaf, url)?.into()) } else { Cow::Borrowed(leaf) };
    rp.push(&*seg);
    Ok(rp)
  }
}
#[inline]
pub(in crate::local) fn fast_confined_root<'a>(root: Option<&Path>, path: &'a Path, cache: Option<&RootCache>, url: &Url, op: Op, allow_empty: bool) -> Option<(Arc<ConfinedDir>, Cow<'a, Path>)> {
  let (rp, c) = (root?, cache?);
  let rel = clean_rel_cow(rp, path, url).ok().filter(|r| allow_empty || !r.as_os_str().is_empty())?;
  Some((get_or_open_root(Some(c), rp, url, op).ok()?, rel))
}
pub(in crate::local) fn get_or_open_root(cache: Option<&RootCache>, root: &Path, url: &Url, op: Op) -> FsResult<Arc<ConfinedDir>> {
  if let Some(c) = cache {
    if let Some(vd) = c.get_pinned(root) {
      if vd.is_still_valid() {
        return Ok(vd);
      }
      vd.evict_watch();
      c.evict_if(root, |d| Arc::ptr_eq(d, &vd));
    }
    if let Some(vd) = c.get(root) {
      if vd.is_still_valid() {
        return Ok(vd);
      }
      c.evict_if(root, |d| Arc::ptr_eq(d, &vd));
    }
  }
  ConfinedDir::open_watched(root, cache.map(|_| RootWatchHub::global()), url, op)
    .map(|vd| {
      let arc = Arc::new(vd);
      if let Some(c) = cache { c.insert(root.to_path_buf(), arc) } else { arc }
    })
    .inspect_err(|_| _ = cache.map(|c| c.evict_if(root, |_| true)))
}
fn open_parent_nofollow<'a>(root: &'a Path, url: &Url, op: Op) -> FsResult<(CapDir, OsString, &'a Path)> {
  let (par, name) = (root.parent().ok_or_else(|| denied(url, "no parent"))?, root.file_name().ok_or_else(|| denied(url, "no filename"))?);
  let dir = open_dir_nofollow(par).map_err(|e| err_for(true, e, url, op))?;
  ensure(!dir.symlink_metadata(name).is_ok_and(|m| m.file_type().is_symlink()), || denied(url, "confinement root is symlink"))?;
  Ok((dir, name.to_os_string(), par))
}
