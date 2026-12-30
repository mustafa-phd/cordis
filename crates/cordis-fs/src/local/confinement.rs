use super::{
  io_util::{Op, cap_meta, cap_to_stats, decode_os, denied, err_for, has_trailing_sep, inv, io_err, is_escape_err, join_rel_to_url, not_dir, path_to_url, to_entry, to_entry_owned, to_path},
  ops::{ensure_dir_stats, walk_missing_ancestors},
};
use crate::{
  FsErrorCode, FsResult, Stats,
  error::{ensure, fserr},
};
use cap_std::{
  ambient_authority,
  fs::{Metadata as CapMetadata, Permissions as CapPermissions},
};
use cordis_core::{
  FastMap as FastHashMap,
  lock::{lock, read, write},
};
#[cfg(unix)]
pub(crate) use cordis_integrity::fs_confinement::CapMetadataExt;
use cordis_integrity::fs_confinement::{
  BoundedReadError, is_eloop, open_ambient_dir, open_ambient_nofollow, open_dir_step, open_leaf_nofollow_in_dir, read_bounded_file_into, split_anchor_comps, sync_dir, walk_dirs_nofollow,
  walk_dirs_nofollow_ref,
};
pub(crate) use cordis_integrity::fs_confinement::{CapDir, SafeOpenOptions};
#[cfg(not(target_os = "linux"))]
use notify::{Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher as NotifyWatcher, event::ModifyKind};
#[cfg(target_os = "linux")]
use rustix::{
  fs::inotify::{self, CreateFlags as InotifyCreateFlags, ReadFlags as InotifyReadFlags, WatchFlags as InotifyWatchFlags},
  io::Errno,
};
const MAX_LINKS: usize = 40;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::{
  borrow::Cow,
  cell::RefCell,
  collections::VecDeque,
  ffi::{OsStr, OsString},
  fs::File,
  io::{self, ErrorKind},
  ops::Deref,
  path::{Component, Path, PathBuf},
  sync::{
    Arc, Mutex, OnceLock, RwLock, Weak,
    atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
  },
};
#[cfg(target_os = "linux")]
use std::{ffi::CStr, os::fd::OwnedFd, os::unix::ffi::OsStrExt};
use url::Url;

#[derive(Debug)]
pub enum ConfineError {
  BaseIo(io::Error),
  TargetIo(io::Error),
  Escapes,
}

pub fn normalize_confined_rel_path(path: &Path) -> Option<PathBuf> {
  path.components().try_fold(PathBuf::new(), |mut norm, c| match c {
    Component::Normal(s) => (norm.push(s), Some(norm)).1,
    Component::CurDir => Some(norm),
    Component::ParentDir => norm.pop().then_some(norm),
    Component::RootDir | Component::Prefix(_) => None,
  })
}
pub fn has_traversal_or_abs(path: &Path) -> bool {
  path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
}
pub fn canonicalize_under_canon_root(canon_base: &Path, target: &Path, allow_equal: bool) -> Result<PathBuf, ConfineError> {
  let resolved = std::fs::canonicalize(target).map_err(ConfineError::TargetIo)?;
  (resolved.starts_with(canon_base) && (allow_equal || resolved != canon_base)).then_some(resolved).ok_or(ConfineError::Escapes)
}
pub fn canonicalize_confined(base: &Path, target: &Path, allow_equal: bool) -> Result<PathBuf, ConfineError> {
  canonicalize_under_canon_root(&std::fs::canonicalize(base).map_err(ConfineError::BaseIo)?, target, allow_equal)
}
pub fn canonicalize_best_effort(path: &Path) -> Option<PathBuf> {
  let norm = |p: &Path| -> PathBuf { p.components().filter(|c| !matches!(c, Component::CurDir)).collect() };
  if let Ok(canon) = std::fs::canonicalize(path) {
    return Some(norm(&canon));
  }
  let (normalized, mut missing) = (norm(path), Vec::new());
  let mut cur = normalized.as_path();
  while let Some(parent) = cur.parent().filter(|p| *p != cur && !p.as_os_str().is_empty()) {
    (!std::fs::symlink_metadata(cur).is_ok_and(|m| m.file_type().is_symlink())).then_some(())?;
    missing.push(cur.file_name()?);
    if let Ok(mut canon) = std::fs::canonicalize(parent) {
      missing.into_iter().rev().for_each(|comp| canon.push(comp));
      return Some(norm(&canon));
    }
    cur = parent;
  }
  None
}
pub fn non_empty_parent(path: &Path) -> Option<&Path> {
  path.parent().filter(|p| !p.as_os_str().is_empty())
}
fn dir_or_dot(path: &Path) -> &Path {
  if path.as_os_str().is_empty() { Path::new(".") } else { path }
}
pub fn parent_dir_or_dot(path: &Path) -> &Path {
  non_empty_parent(path).unwrap_or_else(|| Path::new("."))
}
pub fn resolve_relative_path(base: &Path, path: impl AsRef<Path>) -> PathBuf {
  let p = path.as_ref();
  if p.is_absolute() { p.to_path_buf() } else { base.join(p) }
}
pub fn ensure_parent(p: &Path) -> Result<(), String> {
  non_empty_parent(p).map_or(Ok(()), |par| std::fs::create_dir_all(par).map_err(|e| format!("failed to create directory {}: {e}", par.display())))
}
fn read_bounded_file(file: File, display_path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
  let mut buf = Vec::new();
  read_bounded_file_into(file, max_bytes, &mut buf).map(|()| buf).map_err(|e| match e {
    BoundedReadError::Io(io) => io,
    BoundedReadError::TooLarge(_) => io::Error::new(ErrorKind::InvalidData, format!("file {} exceeds maximum allowed size ({max_bytes} bytes)", display_path.display())),
  })
}
fn read_bounded_str(file: File, display_path: &Path, max_bytes: usize) -> io::Result<String> {
  String::from_utf8(read_bounded_file(file, display_path, max_bytes)?).map_err(|_| io::Error::new(ErrorKind::InvalidData, format!("file {} is not valid UTF-8", display_path.display())))
}
pub fn read_bounded_string_in_dir(anchor: &CapDir, rel_path: &Path, display_path: &Path, max_bytes: usize) -> io::Result<String> {
  read_bounded_str(open_file_nofollow_in_dir(anchor, rel_path, SafeOpenOptions::read_only())?, display_path, max_bytes)
}
pub fn read_bounded_bytes(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
  read_bounded_file(open_file_leaf_nofollow(path, SafeOpenOptions::read_only())?, path, max_bytes)
}
pub fn read_bounded_string_display(target: &Path, display_path: &Path, max_bytes: usize) -> io::Result<String> {
  read_bounded_str(open_file_leaf_nofollow(target, SafeOpenOptions::read_only())?, display_path, max_bytes)
}
pub fn read_bounded_string(path: &Path, max_bytes: usize) -> io::Result<String> {
  read_bounded_string_display(path, path, max_bytes)
}
pub fn read_bounded_string_nofollow(path: &Path, max_bytes: usize) -> io::Result<String> {
  read_bounded_str(open_file_nofollow(path, SafeOpenOptions::read_only())?, path, max_bytes)
}
async fn spawn_bounded<T: Send + 'static>(path: &Path, max_bytes: usize, f: fn(&Path, usize) -> io::Result<T>) -> io::Result<T> {
  let p = path.to_path_buf();
  tokio::task::spawn_blocking(move || f(&p, max_bytes)).await.map_err(io::Error::other)?
}
pub async fn read_bounded_bytes_async(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
  spawn_bounded(path, max_bytes, read_bounded_bytes).await
}
pub async fn read_bounded_string_async(path: &Path, max_bytes: usize) -> io::Result<String> {
  spawn_bounded(path, max_bytes, read_bounded_string).await
}

fn inv_io(msg: impl Into<String>) -> io::Error {
  io::Error::new(ErrorKind::InvalidInput, msg.into())
}
fn require_file_path(path: &Path, rel_only: bool) -> io::Result<()> {
  if rel_only && path.is_absolute() {
    return Err(inv_io(format!("relative path required, got {}", path.display())));
  }
  let b = path.as_os_str().as_encoded_bytes();
  let bad =
    b.is_empty() || b == b"." || b == b".." || b.ends_with(b"/") || b.ends_with(b"/.") || b.ends_with(b"/..") || (cfg!(windows) && (b.ends_with(b"\\") || b.ends_with(b"\\.") || b.ends_with(b"\\..")));
  if bad { Err(inv_io(format!("path {} has no file name", path.display()))) } else { Ok(()) }
}
fn open_leaf_from(anchor: &CapDir, comps: &[&OsStr], path: &Path, opts: SafeOpenOptions) -> io::Result<File> {
  let (&leaf, parents) = comps.split_last().ok_or_else(|| inv_io(format!("path {} has no file name", path.display())))?;
  let dir = walk_dirs_nofollow_ref(anchor, parents, None)?;
  open_leaf_nofollow_in_dir(dir.as_ref().unwrap_or(anchor), leaf, opts)
}
pub fn open_dir_nofollow(path: &Path) -> io::Result<CapDir> {
  open_ambient_nofollow(path, false, None)
}
pub fn create_dir_all_nofollow(path: &Path, mode: Option<u32>) -> io::Result<CapDir> {
  open_ambient_nofollow(path, false, Some(mode))
}
pub fn open_file_nofollow(path: &Path, opts: SafeOpenOptions) -> io::Result<File> {
  require_file_path(path, false)?;
  let (base, comps) = split_anchor_comps(path, false, "path cannot be empty")?;
  open_leaf_from(&open_ambient_dir(&base)?, &comps, path, opts)
}
pub fn open_file_nofollow_in(base_dir: &Path, rel_path: &Path, opts: SafeOpenOptions) -> io::Result<File> {
  open_file_nofollow_in_dir(&open_dir_nofollow(base_dir)?, rel_path, opts)
}
pub fn open_file_nofollow_in_dir(anchor: &CapDir, rel_path: &Path, opts: SafeOpenOptions) -> io::Result<File> {
  require_file_path(rel_path, true)?;
  open_leaf_from(anchor, &split_anchor_comps(rel_path, false, "path cannot be empty")?.1, rel_path, opts)
}
pub fn open_file_leaf_nofollow(path: &Path, opts: SafeOpenOptions) -> io::Result<File> {
  require_file_path(path, false)?;
  let leaf = path.file_name().ok_or_else(|| inv_io(format!("path {} has no file name", path.display())))?;
  open_leaf_nofollow_in_dir(&open_ambient_dir(parent_dir_or_dot(path))?, leaf, opts)
}
pub fn open_dir_leaf_nofollow(path: &Path) -> io::Result<CapDir> {
  if path.as_os_str().is_empty() {
    return Err(inv_io("directory path cannot be empty"));
  }
  let Some(leaf) = path.file_name() else { return open_dir_nofollow(path) };
  open_dir_step(&open_ambient_dir(parent_dir_or_dot(path))?, leaf, false)
}
pub fn is_symlink_io_error(err: &io::Error, anchor: &CapDir, rel: &Path) -> bool {
  if err.kind() == ErrorKind::InvalidInput && err.to_string().contains("symlink") {
    return true;
  }
  let mut prefix = PathBuf::new();
  rel.components().any(|c| matches!(c, Component::Normal(s) if { prefix.push(s); anchor.symlink_metadata(&prefix).is_ok_and(|m| m.file_type().is_symlink()) }))
}
pub fn create_dir_all_leaf_nofollow(path: &Path, mode: Option<u32>) -> io::Result<CapDir> {
  if path.as_os_str().is_empty() {
    return Err(inv_io("directory path cannot be empty"));
  }
  let norm: PathBuf = path.components().collect();
  if !matches!(norm.components().next_back(), Some(Component::Normal(_))) {
    return open_ambient_dir(&norm);
  }
  let open = |p: &Path| open_ambient_dir(dir_or_dot(p));
  let (mut cur, mut missing) = (norm.as_path(), Vec::new());
  let dir = loop {
    match cur.components().next_back() {
      Some(Component::Normal(name)) => (missing.push(name), cur = cur.parent().unwrap_or_else(|| Path::new(""))).0,
      Some(Component::CurDir) => cur = cur.parent().unwrap_or_else(|| Path::new("")),
      Some(Component::ParentDir) => return Err(inv_io(format!("parent traversal ('..') disallowed: {}", path.display()))),
      None | Some(Component::RootDir | Component::Prefix(_)) => break open(cur)?,
    }
    match open(cur) {
      Ok(d) => break d,
      Err(e) if e.kind() == ErrorKind::NotFound => continue,
      Err(e) => return Err(e),
    }
  };
  missing.reverse();
  walk_dirs_nofollow(dir, &missing, Some(mode)).map_err(|e| if is_eloop(&e) { inv_io(format!("symlink directory rejected: {}", path.display())) } else { e })
}
pub fn write_file_atomic_nofollow(path: &Path, bytes: &[u8], mode: u32, label: &str, force: bool) -> Result<(), String> {
  let leaf = path.file_name().ok_or_else(|| format!("create {label}: path {} has no file name", path.display()))?;
  let parent_dir = create_dir_all_leaf_nofollow(parent_dir_or_dot(path), None).map_err(|e| format!("create parent dir for {label}: {e}"))?;
  let check_target = |dir: &CapDir| -> Result<(), String> {
    let refuse = |what| format!("refusing to overwrite {what} {label} {}", path.display());
    match dir.symlink_metadata(leaf) {
      Ok(m) if m.file_type().is_symlink() => Err(refuse("symlink")),
      Ok(m) if m.is_dir() => Err(refuse("directory")),
      Ok(_) if !force => Err(format!("{} without --force", refuse("existing"))),
      Ok(_) => Ok(()),
      Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
      Err(e) => Err(format!("inspect {label}: {e}")),
    }
  };
  check_target(&parent_dir)?;
  let (mut gf, guard) = super::atomic::alloc_temp_file(CapHandle::Owned(parent_dir), leaf, Some(mode), true).map_err(|e| format!("create temp {label}: {e}"))?;
  super::atomic::flush_file(&mut gf.file, bytes, true).map_err(|e| format!("write {label}: {e}"))?;
  drop(gf);
  if !force {
    match guard.commit(leaf, true) {
      Ok(()) => return sync_dir(guard.parent()).map_err(|e| format!("sync parent dir for {label}: {e}")),
      Err(e) if e.kind() == ErrorKind::AlreadyExists => return Err(format!("refusing to overwrite existing {label} {} without --force", path.display())),
      Err(e) if e.kind() != ErrorKind::Unsupported => return Err(format!("replace {label}: {e}")),
      Err(_) => {}
    }
  }
  check_target(guard.parent())?;
  guard.commit(leaf, false).map_err(|e| format!("replace {label}: {e}"))?;
  sync_dir(guard.parent()).map_err(|e| format!("sync parent dir for {label}: {e}"))
}

const ROOT_CACHE_MAX: usize = 256;
const WATCH_ACTIVE: u64 = 1 << 0;
const WATCH_DIRTY: u64 = 1 << 1;
const WATCH_EVICTED: u64 = 1 << 2;
const WATCH_GEN_STEP: u64 = 1 << 3;

#[inline]
fn mark_watch_dirty(state: &AtomicU64) {
  let _ = state.try_update(Ordering::AcqRel, Ordering::Acquire, |s| Some(s.wrapping_add(WATCH_GEN_STEP) | WATCH_DIRTY));
}
#[inline]
fn mark_watch_evicted(state: &AtomicU64) {
  let _ = state.try_update(Ordering::AcqRel, Ordering::Acquire, |s| Some((s.wrapping_add(WATCH_GEN_STEP) & !WATCH_ACTIVE) | WATCH_DIRTY | WATCH_EVICTED));
}
#[cfg(not(target_os = "linux"))]
fn is_invalidating_event(kind: &EventKind) -> bool {
  matches!(kind, EventKind::Create(_) | EventKind::Remove(_) | EventKind::Modify(ModifyKind::Name(_) | ModifyKind::Any) | EventKind::Any | EventKind::Other)
}
fn mark_weak_list_dirty(list: &mut Vec<Weak<AtomicU64>>) {
  list.retain(|w| {
    w.upgrade().is_some_and(|st| {
      mark_watch_dirty(&st);
      true
    })
  });
}
fn collect_watch_paths(entry_root: &Path, canon_root: &Path, has_distinct_canon: bool) -> Vec<PathBuf> {
  let mut paths = Vec::new();
  let mut push_ancestors = |p: &Path| {
    for anc in p.ancestors() {
      if !anc.as_os_str().is_empty() && !paths.iter().any(|x: &PathBuf| x.as_path() == anc) {
        paths.push(anc.to_path_buf());
      }
    }
  };
  push_ancestors(entry_root);
  if has_distinct_canon {
    push_ancestors(canon_root);
  }
  paths
}

#[derive(Default)]
struct WatchRegistry {
  by_path: FastHashMap<PathBuf, Vec<Weak<AtomicU64>>>,
  os_refs: FastHashMap<PathBuf, usize>,
  all: Vec<Weak<AtomicU64>>,
}
impl WatchRegistry {
  fn mark_all(&mut self) {
    mark_weak_list_dirty(&mut self.all);
  }
  fn mark_paths(&mut self, paths: &[PathBuf]) {
    for p in paths {
      if let Some(list) = self.by_path.get_mut(p) {
        mark_weak_list_dirty(list);
      }
    }
  }
  fn missing_paths(&self, paths: &[PathBuf]) -> Vec<PathBuf> {
    paths.iter().filter(|p| !self.os_refs.contains_key(*p)).cloned().collect()
  }
  fn add_refs(&mut self, paths: &[PathBuf], state: &Arc<AtomicU64>) {
    for p in paths {
      *self.os_refs.entry(p.clone()).or_insert(0) += 1;
      self.by_path.entry(p.clone()).or_default().push(Arc::downgrade(state));
    }
    self.all.push(Arc::downgrade(state));
  }
  fn remove_refs(&mut self, paths: &[PathBuf], state: &Arc<AtomicU64>) -> (Vec<PathBuf>, bool) {
    let target = Arc::downgrade(state);
    let mut dropped_paths = Vec::new();
    for p in paths {
      if let Some(list) = self.by_path.get_mut(p) {
        list.retain(|w| w.strong_count() > 0 && !Weak::ptr_eq(w, &target));
        if list.is_empty() {
          self.by_path.remove(p);
        }
      }
      if let Some(rc) = self.os_refs.get_mut(p) {
        *rc = rc.saturating_sub(1);
        if *rc == 0 {
          self.os_refs.remove(p);
          dropped_paths.push(p.clone());
        }
      }
    }
    self.all.retain(|w| w.strong_count() > 0 && !Weak::ptr_eq(w, &target));
    (dropped_paths, self.os_refs.is_empty())
  }
}

#[cfg(target_os = "linux")]
const LINUX_WATCH_MASK: InotifyWatchFlags = InotifyWatchFlags::from_bits_truncate(
  InotifyWatchFlags::CREATE.bits()
    | InotifyWatchFlags::DELETE.bits()
    | InotifyWatchFlags::DELETE_SELF.bits()
    | InotifyWatchFlags::MOVE_SELF.bits()
    | InotifyWatchFlags::MOVED_FROM.bits()
    | InotifyWatchFlags::MOVED_TO.bits()
    | InotifyWatchFlags::DONT_FOLLOW.bits(),
);

#[cfg(target_os = "linux")]
#[derive(Default)]
struct LinuxWatchState {
  fd: Option<OwnedFd>,
  reg: WatchRegistry,
  path_to_wd: FastHashMap<PathBuf, i32>,
  wd_to_paths: FastHashMap<i32, Vec<PathBuf>>,
}
#[cfg(target_os = "linux")]
struct RootWatchHub {
  state: Mutex<LinuxWatchState>,
}
#[cfg(target_os = "linux")]
impl RootWatchHub {
  fn new() -> Self {
    Self { state: Mutex::new(LinuxWatchState::default()) }
  }
  fn poll_pending(&self) {
    let mut st = lock(&self.state);
    let Some(fd) = st.fd.as_ref() else { return };
    let mut buf = [std::mem::MaybeUninit::<u8>::uninit(); 4096];
    let (mut dirty_all, mut dirty_paths) = (false, Vec::new());
    let mut reader = inotify::Reader::new(fd, &mut buf);
    loop {
      match reader.next() {
        Err(Errno::AGAIN) => break,
        Err(_) => {
          dirty_all = true;
          break;
        }
        Ok(ev) => {
          let flags = ev.events();
          if flags.contains(InotifyReadFlags::QUEUE_OVERFLOW) || flags.contains(InotifyReadFlags::UNMOUNT) {
            dirty_all = true;
          } else if let Some(dirs) = st.wd_to_paths.get(&ev.wd()) {
            if let Some(name) = ev.file_name() {
              let name_os = OsStr::from_bytes(name.to_bytes());
              dirty_paths.extend(dirs.iter().map(|d| d.join(name_os)));
            } else {
              dirty_paths.extend(dirs.iter().cloned());
            }
          }
        }
      }
    }
    if dirty_all { st.reg.mark_all() } else { st.reg.mark_paths(&dirty_paths) }
  }
  fn register(self: &Arc<Self>, paths: Vec<PathBuf>, state: &Arc<AtomicU64>) -> Option<RootWatchGuard> {
    if paths.is_empty() {
      return None;
    }
    let mut st = lock(&self.state);
    if st.fd.is_none() {
      st.fd = Some(inotify::init(InotifyCreateFlags::NONBLOCK | InotifyCreateFlags::CLOEXEC).ok()?);
    }
    let to_watch = st.reg.missing_paths(&paths);
    let mut added = Vec::with_capacity(to_watch.len());
    let mut failed = false;
    if let Some(fd) = st.fd.as_ref() {
      for p in &to_watch {
        match inotify::add_watch(fd, p, LINUX_WATCH_MASK) {
          Ok(wd) => added.push((p.clone(), wd)),
          Err(_) => {
            failed = true;
            break;
          }
        }
      }
    }
    if failed {
      if let Some(fd) = st.fd.as_ref() {
        for (_, wd) in &added {
          if !st.wd_to_paths.contains_key(wd) {
            let _ = inotify::remove_watch(fd, *wd);
          }
        }
      }
      if st.reg.os_refs.is_empty() {
        st.fd = None;
      }
      return None;
    }
    for (p, wd) in added {
      st.path_to_wd.insert(p.clone(), wd);
      let entry = st.wd_to_paths.entry(wd).or_default();
      if !entry.iter().any(|x| x == &p) {
        entry.push(p);
      }
    }
    st.reg.add_refs(&paths, state);
    drop(st);
    Some(RootWatchGuard { hub: Arc::clone(self), paths, state: Arc::clone(state) })
  }
  fn unregister(&self, paths: &[PathBuf], state: &Arc<AtomicU64>) {
    let mut st = lock(&self.state);
    let (dropped_paths, empty) = st.reg.remove_refs(paths, state);
    let mut rm_wds = Vec::new();
    for p in &dropped_paths {
      if let Some(wd) = st.path_to_wd.remove(p)
        && let Some(dirs) = st.wd_to_paths.get_mut(&wd)
      {
        dirs.retain(|d| d != p);
        if dirs.is_empty() {
          st.wd_to_paths.remove(&wd);
          rm_wds.push(wd);
        }
      }
    }
    if let Some(fd) = st.fd.as_ref() {
      for wd in rm_wds {
        let _ = inotify::remove_watch(fd, wd);
      }
    }
    if empty {
      st.fd = None;
    }
  }
}

#[cfg(not(target_os = "linux"))]
struct RootWatchHub {
  watcher: Mutex<Option<RecommendedWatcher>>,
  registry: Arc<Mutex<WatchRegistry>>,
}
#[cfg(not(target_os = "linux"))]
impl RootWatchHub {
  fn new() -> Self {
    Self { watcher: Mutex::new(None), registry: Arc::new(Mutex::new(WatchRegistry::default())) }
  }
  #[inline]
  fn poll_pending(&self) {}
  fn handle_event(registry: &Mutex<WatchRegistry>, res: notify::Result<Event>) {
    match res {
      Err(_) => lock(registry).mark_all(),
      Ok(ev) if ev.need_rescan() || (is_invalidating_event(&ev.kind) && ev.paths.is_empty()) => lock(registry).mark_all(),
      Ok(ev) if is_invalidating_event(&ev.kind) => lock(registry).mark_paths(&ev.paths),
      Ok(_) => {}
    }
  }
  fn register(self: &Arc<Self>, paths: Vec<PathBuf>, state: &Arc<AtomicU64>) -> Option<RootWatchGuard> {
    if paths.is_empty() {
      return None;
    }
    let mut watcher_slot = lock(&self.watcher);
    if watcher_slot.is_none() {
      let reg = Arc::clone(&self.registry);
      let nw = RecommendedWatcher::new(move |res| Self::handle_event(&reg, res), Config::default().with_follow_symlinks(false)).ok()?;
      *watcher_slot = Some(nw);
    }
    let to_watch = lock(&self.registry).missing_paths(&paths);
    let mut added = Vec::with_capacity(to_watch.len());
    let mut failed = false;
    if let Some(nw) = watcher_slot.as_mut() {
      for p in &to_watch {
        if nw.watch(p, RecursiveMode::NonRecursive).is_ok() {
          added.push(p.clone());
        } else {
          failed = true;
          break;
        }
      }
      if failed {
        for p in &added {
          let _ = nw.unwatch(p);
        }
      }
    }
    if failed {
      let dropped = lock(&self.registry).os_refs.is_empty().then(|| watcher_slot.take()).flatten();
      drop(watcher_slot);
      drop(dropped);
      return None;
    }
    lock(&self.registry).add_refs(&paths, state);
    drop(watcher_slot);
    Some(RootWatchGuard { hub: Arc::clone(self), paths, state: Arc::clone(state) })
  }
  fn unregister(&self, paths: &[PathBuf], state: &Arc<AtomicU64>) {
    let mut watcher_slot = lock(&self.watcher);
    let (to_unwatch, should_drop) = lock(&self.registry).remove_refs(paths, state);
    if let Some(nw) = watcher_slot.as_mut() {
      for p in &to_unwatch {
        let _ = nw.unwatch(p);
      }
    }
    let dropped = should_drop.then(|| watcher_slot.take()).flatten();
    drop(watcher_slot);
    drop(dropped);
  }
}

struct RootWatchGuard {
  hub: Arc<RootWatchHub>,
  paths: Vec<PathBuf>,
  state: Arc<AtomicU64>,
}
impl Drop for RootWatchGuard {
  fn drop(&mut self) {
    self.hub.unregister(&self.paths, &self.state);
  }
}

type RootCacheInner = (FastHashMap<Arc<Path>, Arc<ConfinedDir>>, VecDeque<Arc<Path>>);

pub(super) struct RootCache {
  inner: RwLock<RootCacheInner>,
  count: AtomicUsize,
  pinned: Option<(Arc<Path>, OnceLock<Arc<ConfinedDir>>)>,
  watcher: Arc<RootWatchHub>,
}
impl RootCache {
  pub(super) fn new() -> Self {
    Self::with_pinned(None)
  }
  pub(super) fn new_pinned(root: Arc<Path>) -> Self {
    Self::with_pinned(Some(root))
  }
  fn with_pinned(pinned: Option<Arc<Path>>) -> Self {
    Self {
      inner: RwLock::new((FastHashMap::with_capacity_and_hasher(ROOT_CACHE_MAX, Default::default()), VecDeque::with_capacity(ROOT_CACHE_MAX))),
      count: AtomicUsize::new(0),
      pinned: pinned.map(|p| (p, OnceLock::new())),
      watcher: Arc::new(RootWatchHub::new()),
    }
  }
  pub(super) fn len(&self) -> usize {
    read(&self.inner).0.len()
  }
  #[inline]
  fn get_pinned(&self, root: &Path) -> Option<Arc<ConfinedDir>> {
    let (pinned_path, slot) = self.pinned.as_ref()?;
    if pinned_path.as_ref() != root {
      return None;
    }
    let vd = slot.get()?;
    if vd.is_evicted() {
      return None;
    }
    Some(Arc::clone(vd))
  }
  pub(super) fn get(&self, root: &Path) -> Option<Arc<ConfinedDir>> {
    let dir = Arc::clone(read(&self.inner).0.get(root)?);
    dir.touch();
    Some(dir)
  }
  pub(super) fn insert(&self, root: PathBuf, dir: Arc<ConfinedDir>) {
    dir.referenced.store(false, Ordering::Relaxed);
    if let Some((ref pinned_path, ref slot)) = self.pinned
      && pinned_path.as_ref() == root.as_path()
    {
      let _ = slot.set(Arc::clone(&dir));
    }
    let (ref mut map, ref mut order) = *write(&self.inner);
    if let Some(slot) = map.get_mut(root.as_path()) {
      let prev = std::mem::replace(slot, dir);
      prev.detach_watch();
      return;
    }
    while map.len() >= ROOT_CACHE_MAX {
      let Some(key) = order.pop_front() else { break };
      if map.get(key.as_ref()).is_some_and(|d| d.referenced.swap(false, Ordering::Relaxed)) {
        order.push_back(key);
      } else if let Some(evicted) = map.remove(key.as_ref()) {
        evicted.detach_watch();
      }
    }
    let key: Arc<Path> = Arc::from(root.into_boxed_path());
    order.push_back(Arc::clone(&key));
    map.insert(key, dir);
    self.count.store(map.len(), Ordering::Relaxed);
  }
  pub(super) fn invalidate_path(&self, mutated: &Path) {
    let has_pinned = self.pinned.as_ref().is_some_and(|(_, slot)| slot.get().is_some());
    if self.count.load(Ordering::Relaxed) == 0 && !has_pinned {
      return;
    }
    if let Some((_, ref slot)) = self.pinned
      && let Some(vd) = slot.get()
      && vd.matches_ancestor(mutated)
    {
      vd.evict_watch();
    }
    let mut removed = Vec::new();
    {
      let (ref mut map, ref mut order) = *write(&self.inner);
      let keys: Vec<Arc<Path>> = map.iter().filter(|(k, d)| k.starts_with(mutated) || d.matches_ancestor(mutated)).map(|(k, _)| Arc::clone(k)).collect();
      for k in keys {
        if let Some(d) = map.remove(k.as_ref()) {
          d.evict_watch();
          removed.push(d);
        }
        order.iter().position(|o| o.as_ref() == k.as_ref()).map(|pos| order.remove(pos));
      }
      self.count.store(map.len(), Ordering::Relaxed);
    }
    drop(removed);
  }
  fn evict_if(&self, root: &Path, pred: impl FnOnce(&Arc<ConfinedDir>) -> bool) {
    let evicted = {
      let (ref mut map, ref mut order) = *write(&self.inner);
      if map.get(root).is_some_and(pred) {
        let removed = map.remove(root);
        order.iter().position(|k| k.as_ref() == root).map(|pos| order.remove(pos));
        self.count.store(map.len(), Ordering::Relaxed);
        removed
      } else {
        None
      }
    };
    if let Some(d) = evicted {
      d.evict_watch();
    }
  }
}

pub(super) fn clean_rel_cow<'a>(root: &Path, path: &'a Path, url: &Url) -> FsResult<Cow<'a, Path>> {
  let stripped = path.strip_prefix(root).map_err(|_| denied(url, "escapes confinement"))?;
  if stripped.components().all(|c| matches!(c, Component::Normal(_))) {
    return Ok(Cow::Borrowed(stripped));
  }
  normalize_confined_rel_path(stripped).map(Cow::Owned).ok_or_else(|| denied(url, "escapes confinement"))
}
pub(super) fn clean_rel(root: &Path, path: &Path, url: &Url) -> FsResult<PathBuf> {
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
fn proc_fd_cstr<'a>(dir: &CapDir, buf: &'a mut [u8; 32]) -> Option<&'a CStr> {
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

pub(super) struct ConfinedDir {
  pub(super) root: PathBuf,
  entry_root: PathBuf,
  pub(super) canon_root: PathBuf,
  pub(super) canon_root_url: Option<Url>,
  has_distinct_canon: bool,
  pub(super) dir: CapDir,
  referenced: AtomicBool,
  dev_ino: (u64, u64),
  watch_state: Arc<AtomicU64>,
  watch_hub: Option<Arc<RootWatchHub>>,
  watch: Mutex<Option<RootWatchGuard>>,
}
impl std::fmt::Debug for ConfinedDir {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("ConfinedDir").field("root", &self.root).field("canon_root", &self.canon_root).finish()
  }
}
impl ConfinedDir {
  #[inline]
  fn touch(&self) {
    (!self.referenced.load(Ordering::Relaxed)).then(|| self.referenced.store(true, Ordering::Relaxed));
  }
  #[inline]
  fn is_evicted(&self) -> bool {
    (self.watch_state.load(Ordering::Acquire) & WATCH_EVICTED) != 0
  }
  fn matches_ancestor(&self, mutated: &Path) -> bool {
    self.root.starts_with(mutated) || self.entry_root.starts_with(mutated) || self.canon_root.starts_with(mutated)
  }
  fn detach_watch(&self) {
    drop(lock(&self.watch).take());
  }
  fn evict_watch(&self) {
    mark_watch_evicted(&self.watch_state);
    self.detach_watch();
  }
  pub(super) fn open(root: &Path, url: &Url, op: Op) -> FsResult<Self> {
    Self::open_watched(root, None, url, op)
  }
  fn open_watched(root: &Path, hub: Option<&Arc<RootWatchHub>>, url: &Url, op: Op) -> FsResult<Self> {
    let dir = open_dir_nofollow(root).map_err(|e| err_for(true, e, url, op))?;
    let canon_root = std::fs::canonicalize(root).map_err(|e| err_for(true, e, url, op))?;
    let (dev_ino, entry_root) = (verify_dir_identity(&dir, root, &canon_root, url, op, "confinement root changed")?, to_entry(root).into_owned());
    let (has_distinct_canon, canon_root_url) = (entry_root != canon_root, Url::from_directory_path(&canon_root).ok());
    let watch_state = Arc::new(AtomicU64::new(0));
    let guard = hub.and_then(|h| h.register(collect_watch_paths(&entry_root, &canon_root, has_distinct_canon), &watch_state));
    let watch_hub = guard.as_ref().map(|g| Arc::clone(&g.hub));
    if guard.is_some() {
      ensure(dir_is_live(&dir, &entry_root, &canon_root, has_distinct_canon, dev_ino), || denied(url, "confinement root changed"))?;
      let _ = watch_state.try_update(Ordering::AcqRel, Ordering::Acquire, |s| Some(s | WATCH_ACTIVE));
    }
    Ok(Self {
      root: root.to_path_buf(),
      entry_root,
      canon_root,
      canon_root_url,
      has_distinct_canon,
      dir,
      referenced: AtomicBool::new(false),
      dev_ino,
      watch_state,
      watch_hub,
      watch: Mutex::new(guard),
    })
  }
  pub(super) fn join_canon_url(&self, rel: &Path, dir: bool, orig: &Url) -> FsResult<Url> {
    join_rel_to_url(self.canon_root_url.as_ref(), &self.canon_root, rel, dir, orig)
  }
  fn rel_for(&self, p: &Path, url: &Url) -> FsResult<PathBuf> {
    let entry = to_entry(p);
    clean_rel(&self.canon_root, &entry, url).or_else(|_| clean_rel(&self.root, &entry, url))
  }
  #[inline]
  pub(super) fn is_still_valid(&self) -> bool {
    if let Some(ref hub) = self.watch_hub {
      hub.poll_pending();
    }
    let snap = self.watch_state.load(Ordering::Acquire);
    if (snap & (WATCH_ACTIVE | WATCH_DIRTY | WATCH_EVICTED)) == WATCH_ACTIVE {
      return true;
    }
    let live = dir_is_live(&self.dir, &self.entry_root, &self.canon_root, self.has_distinct_canon, self.dev_ino);
    if live && (snap & (WATCH_ACTIVE | WATCH_EVICTED)) == WATCH_ACTIVE {
      let _ = self.watch_state.compare_exchange(snap, snap & !WATCH_DIRTY, Ordering::AcqRel, Ordering::Acquire);
    }
    live
  }
  pub(super) fn is_live_now(&self) -> bool {
    dir_is_live(&self.dir, &self.entry_root, &self.canon_root, self.has_distinct_canon, self.dev_ino)
  }
  pub(super) fn is_subdir_still_valid(&self, dir: &CapDir, rel_parent: &Path, dev_ino: (u64, u64)) -> bool {
    let canon = self.canon_root.join(rel_parent);
    let entry = self.has_distinct_canon.then(|| self.entry_root.join(rel_parent));
    dir_is_live(dir, entry.as_deref().unwrap_or(&canon), &canon, self.has_distinct_canon, dev_ino)
  }
  pub(super) fn resolve_rel(&self, rel: &Path, trailing: bool, url: &Url, deep_missing: bool) -> FsResult<(PathBuf, bool, Option<CapMetadata>)> {
    let (p, t, m, _) = resolve_rel_in_dir(&self.dir, &self.root, &self.canon_root, rel, trailing, url, deep_missing)?;
    Ok((p, t, m))
  }
  pub(super) fn resolve_parent_leaf(&self, rel: &Path, url: &Url, deep_missing: bool, decode: bool) -> FsResult<PathBuf> {
    let leaf = rel.file_name().ok_or_else(|| inv(url, "no filename"))?;
    let mut rp = self.resolve_rel(rel.parent().unwrap_or_else(|| Path::new("")), false, url, deep_missing)?.0;
    let seg: Cow<'_, OsStr> = if decode { Cow::Owned(decode_os(leaf, url)?.into()) } else { Cow::Borrowed(leaf) };
    rp.push(&*seg);
    Ok(rp)
  }
}
#[inline]
pub(super) fn fast_confined_root<'a>(root: Option<&Path>, path: &'a Path, cache: Option<&RootCache>, url: &Url, op: Op, allow_empty: bool) -> Option<(Arc<ConfinedDir>, Cow<'a, Path>)> {
  let (rp, c) = (root?, cache?);
  let rel = clean_rel_cow(rp, path, url).ok().filter(|r| allow_empty || !r.as_os_str().is_empty())?;
  Some((get_or_open_root(Some(c), rp, url, op).ok()?, rel))
}
pub(super) fn get_or_open_root(cache: Option<&RootCache>, root: &Path, url: &Url, op: Op) -> FsResult<Arc<ConfinedDir>> {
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
  ConfinedDir::open_watched(root, cache.map(|c| &c.watcher), url, op)
    .map(|vd| {
      let arc = Arc::new(vd);
      if let Some(c) = cache {
        c.insert(root.to_path_buf(), Arc::clone(&arc));
      }
      arc
    })
    .inspect_err(|_| _ = cache.map(|c| c.evict_if(root, |_| true)))
}
fn open_parent_nofollow<'a>(root: &'a Path, url: &Url, op: Op) -> FsResult<(CapDir, OsString, &'a Path)> {
  let (par, name) = (root.parent().ok_or_else(|| denied(url, "no parent"))?, root.file_name().ok_or_else(|| denied(url, "no filename"))?);
  let dir = open_dir_nofollow(par).map_err(|e| err_for(true, e, url, op))?;
  ensure(!dir.symlink_metadata(name).is_ok_and(|m| m.file_type().is_symlink()), || denied(url, "confinement root is symlink"))?;
  Ok((dir, name.to_os_string(), par))
}

#[derive(Debug, Clone)]
pub(super) struct FileRootIdentity {
  pub(super) root: PathBuf,
  pub(super) canon_path: PathBuf,
  pub(super) parent_dev_ino: (u64, u64),
}
impl FileRootIdentity {
  pub(super) fn is_still_valid(&self, dir: &CapDir, name: &OsStr) -> bool {
    self.root.parent().zip(self.canon_path.parent()).is_some_and(|(par, cp)| {
      let ep = to_entry(par);
      dir_is_live(dir, &ep, cp, ep.as_ref() != cp, self.parent_dev_ino)
    }) && !dir.symlink_metadata(name).is_ok_and(|m| m.file_type().is_symlink())
  }
}

pub(super) enum ConfinedRoot {
  Dir(Arc<ConfinedDir>),
  File { identity: FileRootIdentity, dir: CapDir, name: OsString },
}
impl ConfinedRoot {
  pub(super) fn open(root: &Path, cache: Option<&RootCache>, url: &Url, op: Op, allow_missing: bool) -> FsResult<Self> {
    match get_or_open_root(cache, root, url, op) {
      Ok(vd) => Ok(Self::Dir(vd)),
      Err(e) if (e.code == FsErrorCode::NotADirectory || (allow_missing && e.code == FsErrorCode::NotFound)) && root.parent().is_some() && root.file_name().is_some() => {
        let (dir, name, par) = open_parent_nofollow(root, url, op)?;
        let mut canon_path = std::fs::canonicalize(par).map_err(|e| err_for(true, e, url, op))?;
        let parent_dev_ino = verify_dir_identity(&dir, par, &canon_path, url, op, "confinement parent changed")?;
        canon_path.push(decode_os(&name, url)?);
        Ok(Self::File { identity: FileRootIdentity { root: root.to_path_buf(), canon_path, parent_dev_ino }, dir, name })
      }
      Err(e) => Err(e),
    }
  }
  pub(super) fn refresh(&mut self, url: &Url) -> FsResult<()> {
    match self {
      Self::Dir(vd) if !vd.is_still_valid() => *vd = Arc::new(ConfinedDir::open(&vd.root, url, Op::Other)?),
      Self::File { identity, dir, name } if !identity.is_still_valid(dir, name) => *self = Self::open(&identity.root.clone(), None, url, Op::Other, false)?,
      _ => {}
    }
    Ok(())
  }
  pub(super) fn symlink_meta(&self, p: &Path, url: &Url) -> Option<(bool, bool, bool)> {
    let m = match self {
      Self::Dir(vd) => {
        let rel = vd.rel_for(p, url).ok()?;
        if rel.as_os_str().is_empty() {
          vd.dir.dir_metadata().ok()?
        } else {
          match vd.dir.symlink_metadata(&rel) {
            Ok(m) => m,
            Err(e) if is_escape_err(&e) => vd.dir.symlink_metadata(vd.resolve_parent_leaf(&rel, url, false, false).ok()?).ok()?,
            Err(_) => return None,
          }
        }
      }
      Self::File { identity, dir, name } => (p == identity.root || p == identity.canon_path).then(|| dir.symlink_metadata(name).ok()).flatten()?,
    };
    Some((m.is_file(), m.is_dir(), m.file_type().is_symlink()))
  }
  pub(super) fn follow_is_dir(&self, p: &Path, url: &Url) -> bool {
    match self {
      Self::Dir(vd) => {
        let Ok(rel) = vd.rel_for(p, url) else { return false };
        let Ok((rr, _, meta)) = vd.resolve_rel(&rel, false, url, false) else { return false };
        meta.map_or_else(|| cap_meta(&vd.dir, &rr, true).is_ok_and(|m| m.is_dir()), |m| m.is_dir())
      }
      Self::File { identity, dir, name } => (p == identity.root || p == identity.canon_path) && dir.metadata(name).is_ok_and(|m| m.is_dir()),
    }
  }
  pub(super) fn resolve_path_buf(&self, p: &Path, url: &Url, deep_missing: bool) -> FsResult<PathBuf> {
    match self {
      Self::Dir(vd) => Ok(vd.canon_root.join(vd.resolve_rel(&vd.rel_for(p, url)?, false, url, deep_missing)?.0)),
      Self::File { identity, .. } => resolve_realpath_sync(p, false, Some(&identity.root), None, url, deep_missing).and_then(|u| u.to_file_path().map_err(|()| inv(url, "invalid path"))),
    }
  }
  pub(super) fn read_dir(&self, dir: &Path, url: &Url) -> FsResult<impl Iterator<Item = PathBuf> + use<>> {
    let rd = match self {
      Self::Dir(vd) => {
        let rel = vd.rel_for(dir, url)?;
        let entries = if rel.as_os_str().is_empty() { vd.dir.entries() } else { reopen_rel_dir(&vd.dir, &rel, false).and_then(|d| d.entries()) };
        Some(entries.map_err(|e| err_for(true, e, url, Op::Other))?)
      }
      Self::File { .. } => None,
    };
    let base = dir.to_path_buf();
    Ok(rd.into_iter().flatten().flatten().filter_map(move |entry| entry.file_type().is_ok_and(|ft| !ft.is_symlink() && ft.is_dir()).then(|| base.join(entry.file_name()))))
  }
}

pub(super) enum CapHandle {
  Cached(Arc<ConfinedDir>),
  Owned(CapDir),
}
impl Deref for CapHandle {
  type Target = CapDir;
  fn deref(&self) -> &CapDir {
    match self {
      Self::Cached(vd) => &vd.dir,
      Self::Owned(d) => d,
    }
  }
}
impl std::borrow::Borrow<CapDir> for CapHandle {
  fn borrow(&self) -> &CapDir {
    self
  }
}

pub(super) struct Target {
  pub(super) handle: CapHandle,
  pub(super) rel: PathBuf,
  pub(super) is_root: bool,
  pub(super) confined: bool,
  pub(super) ambient_path: Option<PathBuf>,
}
impl Target {
  pub(super) fn open(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url, op: Op, parent_for_root: bool, allow_missing_root: bool) -> FsResult<Self> {
    let Some(rp) = root else { return Self::open_ambient(path, url, op, parent_for_root) };
    let rel = clean_rel(rp, path, url)?;
    let (handle, rel, is_root) = if rel.as_os_str().is_empty() {
      if parent_for_root && rp.parent().is_some() && rp.file_name().is_some() {
        let (dir, name, _) = open_parent_nofollow(rp, url, op)?;
        (CapHandle::Owned(dir), PathBuf::from(name), false)
      } else {
        match ConfinedRoot::open(rp, cache, url, op, allow_missing_root)? {
          ConfinedRoot::Dir(vd) => (CapHandle::Cached(vd), PathBuf::from("."), true),
          ConfinedRoot::File { dir, name, .. } => (CapHandle::Owned(dir), PathBuf::from(name), false),
        }
      }
    } else {
      let h = if cache.is_some() { CapHandle::Cached(get_or_open_root(cache, rp, url, op)?) } else { CapHandle::Owned(open_dir_nofollow(rp).map_err(|e| err_for(true, e, url, op))?) };
      (h, rel, false)
    };
    Ok(Self { handle, rel, is_root, confined: true, ambient_path: None })
  }
  fn open_ambient(path: &Path, url: &Url, op: Op, require_parent: bool) -> FsResult<Self> {
    let (dir_path, rel, is_root) = match (path.parent(), path.file_name()) {
      (Some(par), Some(name)) => (dir_or_dot(par), PathBuf::from(name), false),
      _ => {
        ensure(!require_parent, || fserr(FsErrorCode::PermissionDenied, url, "no parent"))?;
        (path, PathBuf::from("."), true)
      }
    };
    let handle = CapHandle::Owned(CapDir::open_ambient_dir(dir_path, ambient_authority()).map_err(|e| io_err(e, url, op))?);
    Ok(Self { handle, rel, is_root, confined: false, ambient_path: Some(path.to_path_buf()) })
  }
  pub(super) fn open_pair(src: (&Path, Option<&Path>, &Url), dst: (&Path, Option<&Path>, &Url), cache: Option<&RootCache>, op: Op, allow_missing_dst: bool) -> FsResult<(Self, Self)> {
    Ok((Self::open(src.0, src.1, cache, src.2, op, true, false)?, Self::open(dst.0, dst.1, cache, dst.2, op, true, allow_missing_dst)?))
  }
  pub(super) fn run_pair<T>(src: &mut Self, dst: &mut Self, su: &Url, du: &Url, mut f: impl FnMut(&CapDir, &Path, &CapDir, &Path) -> io::Result<T>) -> FsResult<io::Result<T>> {
    match f(&src.handle, &src.rel, &dst.handle, &dst.rel) {
      Err(e) if (src.confined || dst.confined) && is_escape_err(&e) => {
        let (sc, dc) = (src.resolve_on_escape(false, false, su, false)?, dst.resolve_on_escape(false, false, du, false)?);
        if sc || dc { Ok(f(&src.handle, &src.rel, &dst.handle, &dst.rel)) } else { Ok(Err(e)) }
      }
      other => Ok(other),
    }
  }
  pub(super) fn resolve_on_escape(&mut self, follow: bool, trailing: bool, url: &Url, deep_missing: bool) -> FsResult<bool> {
    if !self.confined {
      let Some(ref orig) = self.ambient_path else { return Ok(false) };
      let resolved = to_entry_owned(to_path(&resolve_realpath_sync(orig, trailing, None, None, url, deep_missing)?)?.0);
      return if resolved == *orig { Ok(false) } else { (*self = Self::open_ambient(&resolved, url, Op::Other, false)?, Ok(true)).1 };
    }
    let CapHandle::Cached(ref vd) = self.handle else { return Ok(false) };
    let resolved = if self.is_root {
      return Ok(false);
    } else if !follow {
      vd.resolve_parent_leaf(&self.rel, url, true, false)?
    } else {
      vd.resolve_rel(&self.rel, trailing, url, deep_missing)?.0
    };
    if resolved == self.rel {
      return Ok(false);
    }
    (self.rel, self.is_root) = if resolved.as_os_str().is_empty() { (PathBuf::from("."), true) } else { (resolved, false) };
    Ok(true)
  }
  pub(super) fn retry_io<T>(&mut self, follow: bool, trail: bool, url: &Url, deep_missing: bool, mut f: impl FnMut(&Self) -> io::Result<T>) -> FsResult<io::Result<T>> {
    match f(self) {
      Err(e) if is_escape_err(&e) && self.resolve_on_escape(follow, trail, url, deep_missing)? => Ok(f(self)),
      other => Ok(other),
    }
  }
  pub(super) fn run_io<T>(&mut self, follow: bool, trail: bool, url: &Url, op: Op, deep_missing: bool, f: impl FnMut(&Self) -> io::Result<T>) -> FsResult<T> {
    self.retry_io(follow, trail, url, deep_missing, f)?.map_err(|e| err_for(self.confined, e, url, op))
  }
  pub(super) fn stat_raw(&self, follow: bool) -> io::Result<Stats> {
    Ok(cap_to_stats(&cap_meta(&self.handle, if self.is_root { Path::new("") } else { &self.rel }, follow)?))
  }
  pub(super) fn set_permissions(&self, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    let perms = CapPermissions::from_std(std::fs::Permissions::from_mode(mode & 0o7777));
    #[cfg(not(unix))]
    let perms = {
      let mut p = self.handle.metadata(&self.rel)?.permissions();
      p.set_readonly((mode & 0o222) == 0);
      p
    };
    self.handle.set_permissions(&self.rel, perms)
  }
  pub(super) fn remove(&self, is_dir: bool, recursive: bool) -> io::Result<()> {
    match (is_dir, recursive) {
      (false, _) => self.handle.remove_file(&self.rel),
      (true, true) => self.handle.remove_dir_all(&self.rel),
      (true, false) => self.handle.remove_dir(&self.rel),
    }
  }
  pub(super) fn read_dir(&self) -> io::Result<cap_std::fs::ReadDir> {
    if self.is_root { self.handle.entries() } else { self.handle.read_dir(&self.rel) }
  }
  pub(super) fn require_dir_if(&mut self, trail: bool, url: &Url, op: Op) -> FsResult<()> {
    if trail { ensure_dir_stats(&self.run_io(true, true, url, op, false, |t| t.stat_raw(true))?, true, url) } else { Ok(()) }
  }
}

fn push_target_front(queue: &mut VecDeque<OsString>, target: &Path, url: &Url) -> FsResult<()> {
  let comps: Vec<OsString> = target
    .components()
    .filter_map(|c| match c {
      Component::Normal(s) => Some(Ok(s.to_os_string())),
      Component::ParentDir => Some(Ok(OsString::from(".."))),
      Component::CurDir => None,
      Component::RootDir | Component::Prefix(_) => Some(Err(denied(url, "escapes confinement"))),
    })
    .collect::<FsResult<_>>()?;
  comps.into_iter().rev().for_each(|c| queue.push_front(c));
  Ok(())
}
pub(super) fn reopen_rel_dir(root_dir: &CapDir, rel: &Path, for_hop: bool) -> io::Result<CapDir> {
  let mut comps = rel.components().filter_map(|c| if let Component::Normal(s) = c { Some(s) } else { None }).peekable();
  let Some(first) = comps.next() else {
    return open_dir_step(root_dir, OsStr::new("."), for_hop);
  };
  let mut cur = open_dir_step(root_dir, first, for_hop || comps.peek().is_some())?;
  while let Some(seg) = comps.next() {
    cur = open_dir_step(&cur, seg, for_hop || comps.peek().is_some())?;
  }
  Ok(cur)
}
pub(super) fn resolve_rel_in_dir(
  root_dir: &CapDir, root: &Path, canon_root: &Path, rel: &Path, trailing: bool, url: &Url, deep_missing: bool,
) -> FsResult<(PathBuf, bool, Option<CapMetadata>, Option<CapDir>)> {
  let me = |e| err_for(true, e, url, Op::Other);
  let (mut comps, mut queue) = (rel.components().filter_map(|c| if let Component::Normal(s) = c { Some(s) } else { None }).peekable(), None::<VecDeque<OsString>>);
  let (mut cur_rel, mut cur_dir, mut dir_flag, mut links) = (PathBuf::new(), None::<CapDir>, trailing, 0usize);
  while let Some(seg) = queue.as_mut().and_then(VecDeque::pop_front).map(Cow::Owned).or_else(|| comps.next().map(Cow::Borrowed)) {
    let seg_os: &OsStr = &seg;
    if seg_os == OsStr::new("..") {
      ensure(cur_rel.pop(), || denied(url, "escapes confinement"))?;
      while queue.as_ref().and_then(VecDeque::front).is_some_and(|s| s == OsStr::new("..")) {
        queue.as_mut().map(VecDeque::pop_front);
        ensure(cur_rel.pop(), || denied(url, "escapes confinement"))?;
      }
      let more = queue.as_ref().is_some_and(|q| !q.is_empty()) || comps.peek().is_some();
      cur_dir = (!cur_rel.as_os_str().is_empty() && more).then(|| reopen_rel_dir(root_dir, &cur_rel, true).map_err(me)).transpose()?;
      continue;
    }
    let is_last = queue.as_ref().is_none_or(VecDeque::is_empty) && comps.peek().is_none();
    let (base, seg_path) = (cur_dir.as_ref().unwrap_or(root_dir), Path::new(seg_os));
    let drain_missing = |cur_rel: &mut PathBuf, q: Option<VecDeque<OsString>>, rem_comps: &mut dyn Iterator<Item = &OsStr>, e: io::Error| {
      ensure(deep_missing, || me(e))?;
      cur_rel.push(seg_os);
      for rem in q.into_iter().flatten().map(Cow::Owned).chain(rem_comps.map(Cow::Borrowed)) {
        if &*rem == OsStr::new("..") { ensure(cur_rel.pop(), || denied(url, "escapes confinement"))? } else { cur_rel.push(decode_os(&rem, url)?) }
      }
      Ok((std::mem::take(cur_rel), dir_flag, None, None))
    };
    let meta = if !is_last {
      match open_dir_step(base, seg_os, true) {
        Ok(next_dir) => {
          cur_rel.push(seg_os);
          cur_dir = Some(next_dir);
          continue;
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return drain_missing(&mut cur_rel, queue, &mut comps, e),
        Err(hop_err) => match base.symlink_metadata(seg_path) {
          Ok(m) if m.file_type().is_symlink() => m,
          Ok(m) if !m.is_dir() => return Err(not_dir(url)),
          Ok(_) => return Err(me(hop_err)),
          Err(e) if e.kind() == ErrorKind::NotFound => return drain_missing(&mut cur_rel, queue, &mut comps, e),
          Err(e) => return Err(me(e)),
        },
      }
    } else {
      match base.symlink_metadata(seg_path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return (cur_rel.push(seg_os), Ok((cur_rel, dir_flag, None, cur_dir))).1,
        Err(e) => return Err(me(e)),
      }
    };
    if meta.file_type().is_symlink() {
      ensure(links < MAX_LINKS, || inv(url, "too many symlinks"))?;
      links += 1;
      let target = base.read_link_contents(seg_path).map_err(me)?;
      dir_flag |= is_last && has_trailing_sep(&decode_os(target.as_os_str(), url)?);
      let target_rel = if target.is_absolute() {
        cur_rel.clear();
        cur_dir = None;
        target.strip_prefix(canon_root).or_else(|_| target.strip_prefix(root)).map_err(|_| denied(url, "escapes confinement"))?
      } else {
        target.as_path()
      };
      push_target_front(queue.get_or_insert_with(VecDeque::new), target_rel, url)?;
    } else {
      ensure(meta.is_dir() || (is_last && !dir_flag), || not_dir(url))?;
      cur_rel.push(seg_os);
      if is_last {
        return Ok((cur_rel, false, Some(meta), cur_dir));
      }
    }
  }
  Ok((cur_rel, false, None, None))
}
pub(super) fn resolve_realpath_sync(path: &Path, trailing: bool, root: Option<&Path>, cache: Option<&RootCache>, url: &Url, deep_missing: bool) -> FsResult<Url> {
  if let Some(rp) = root {
    let entry = to_entry(path);
    let rel = clean_rel_cow(rp, &entry, url)?;
    return match ConfinedRoot::open(rp, cache, url, Op::Other, false) {
      Ok(ConfinedRoot::Dir(vd)) => {
        let (cur_rel, trail_u, _) = vd.resolve_rel(&rel, trailing, url, deep_missing)?;
        vd.join_canon_url(&cur_rel, trail_u, url)
      }
      Ok(ConfinedRoot::File { identity, .. }) => {
        ensure(rel.as_os_str().is_empty() && !trailing, || not_dir(url))?;
        path_to_url(&identity.canon_path, false, url)
      }
      Err(e) if e.code == FsErrorCode::NotFound => {
        let me = |err| err_for(true, err, url, Op::Other);
        let (cur, root_missing) = walk_missing_ancestors(rp, url)?;
        ensure(!root_missing.is_empty(), || e)?;
        ensure(deep_missing || root_missing.len() + rel.components().count() <= 1, || fserr(FsErrorCode::NotFound, url, "not found"))?;
        open_dir_nofollow(cur).map_err(me)?;
        let mut c = std::fs::canonicalize(cur).map_err(me)?;
        for seg in root_missing.into_iter().rev().chain(rel.components().filter_map(|c| if let Component::Normal(s) = c { Some(s) } else { None })) {
          c.push(decode_os(seg, url)?);
        }
        path_to_url(&c, trailing, url)
      }
      Err(e) => Err(e),
    };
  }
  let me = |e| io_err(e, url, Op::Other);
  if let Ok(c) = std::fs::canonicalize(path) {
    ensure(!trailing || std::fs::metadata(&c).map_err(me)?.is_dir(), || not_dir(url))?;
    return path_to_url(&c, false, url);
  }
  let (mut entry, mut dir, mut suffix, mut links) = (to_entry(path).into_owned(), trailing, Vec::<OsString>::new(), 0usize);
  loop {
    match std::fs::symlink_metadata(&entry) {
      Ok(m) if m.file_type().is_symlink() => {
        ensure(links < MAX_LINKS, || inv(url, "too many symlinks"))?;
        links += 1;
        let t = decode_os(std::fs::read_link(&entry).map_err(me)?.as_os_str(), url)?;
        dir |= suffix.is_empty() && has_trailing_sep(&t);
        let tp = Path::new(&t);
        entry = to_entry_owned(if tp.is_absolute() { tp.to_path_buf() } else { entry.parent().map_or_else(|| tp.to_path_buf(), |p| p.join(tp)) });
        suffix.drain(..).rev().for_each(|s| entry.push(s));
      }
      Ok(m) => {
        ensure(!(suffix.is_empty() && dir && !m.is_dir()), || not_dir(url))?;
        let mut c = std::fs::canonicalize(&entry).map_err(me)?;
        for seg in suffix.iter().rev() {
          c.push(decode_os(seg, url)?);
        }
        return path_to_url(&c, !suffix.is_empty() && dir, url);
      }
      Err(e) if e.kind() == ErrorKind::NotFound => {
        ensure(deep_missing || suffix.is_empty(), || me(e))?;
        suffix.push(entry.file_name().ok_or_else(|| inv(url, "no filename"))?.to_os_string());
        entry = entry.parent().ok_or_else(|| fserr(FsErrorCode::NotFound, url, "no parent"))?.to_path_buf();
      }
      Err(e) => return Err(me(e)),
    }
  }
}
