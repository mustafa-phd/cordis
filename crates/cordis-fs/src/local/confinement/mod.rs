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

pub(in crate::local) struct ConfinedDir {
  pub(in crate::local) root: PathBuf,
  entry_root: PathBuf,
  pub(in crate::local) canon_root: PathBuf,
  pub(in crate::local) canon_root_url: Option<Url>,
  has_distinct_canon: bool,
  pub(in crate::local) dir: CapDir,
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
  pub(in crate::local) fn join_canon_url(&self, rel: &Path, dir: bool, orig: &Url) -> FsResult<Url> {
    join_rel_to_url(self.canon_root_url.as_ref(), &self.canon_root, rel, dir, orig)
  }
  fn rel_for(&self, p: &Path, url: &Url) -> FsResult<PathBuf> {
    let entry = to_entry(p);
    clean_rel(&self.canon_root, &entry, url).or_else(|_| clean_rel(&self.root, &entry, url))
  }
  #[inline]
  pub(in crate::local) fn is_still_valid(&self) -> bool {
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
  pub(in crate::local) fn is_live_now(&self) -> bool {
    dir_is_live(&self.dir, &self.entry_root, &self.canon_root, self.has_distinct_canon, self.dev_ino)
  }
  pub(in crate::local) fn is_subdir_still_valid(&self, dir: &CapDir, rel_parent: &Path, dev_ino: (u64, u64)) -> bool {
    let canon = self.canon_root.join(rel_parent);
    let entry = self.has_distinct_canon.then(|| self.entry_root.join(rel_parent));
    dir_is_live(dir, entry.as_deref().unwrap_or(&canon), &canon, self.has_distinct_canon, dev_ino)
  }
  pub(in crate::local) fn resolve_rel(&self, rel: &Path, trailing: bool, url: &Url, deep_missing: bool) -> FsResult<(PathBuf, bool, Option<CapMetadata>)> {
    let (p, t, m, _) = resolve_rel_in_dir(&self.dir, &self.root, &self.canon_root, rel, trailing, url, deep_missing)?;
    Ok((p, t, m))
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
  ConfinedDir::open_watched(root, cache.map(|c| &c.watcher), url, op)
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

mod target;
mod watch_cache;
pub(in crate::local) use target::{CapHandle, ConfinedRoot, FileRootIdentity, Target, reopen_rel_dir, resolve_realpath_sync, resolve_rel_in_dir};
pub(in crate::local) use watch_cache::RootCache;
use watch_cache::{RootWatchGuard, RootWatchHub, WATCH_ACTIVE, WATCH_DIRTY, WATCH_EVICTED, collect_watch_paths, mark_watch_detached, mark_watch_evicted};
