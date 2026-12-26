#[cfg(unix)]
pub use super::safe_open_prim::CapMetadataExt;
use super::safe_open_prim::{BoundedReadError, open_ambient_dir, open_ambient_nofollow, open_dir_step, open_leaf_nofollow_in_dir, read_bounded_file_into, split_anchor_comps, walk_dirs_nofollow};
pub use super::safe_open_prim::{CapDir, SafeOpenOptions};
use super::{
  io_util::{Op, cap_meta, cap_to_stats, decode_os, denied, err_for, has_trailing_sep, inv, io_err, is_escape_err, join_rel_to_url, not_dir, path_to_url, to_entry, to_entry_owned, to_path},
  ops::{ensure_dir_stats, walk_missing_ancestors},
};
use crate::{
  FsError, FsErrorCode, FsResult, Stats,
  error::{ensure, fserr},
  path::{FastHashMap, MAX_LINKS, next_temp_name, retry_temp_alloc},
};
use cap_std::{
  ambient_authority,
  fs::{Metadata as CapMetadata, Permissions as CapPermissions},
};
use cordis_core::lock::{read, write};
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
    Arc, RwLock, Weak,
    atomic::{AtomicBool, AtomicU64, Ordering},
  },
};
use url::Url;

// ---------------------------------------------------------------------------
// Path confinement, bounded reads, and symlink-safe open primitives
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum ConfineError {
  BaseIo(io::Error),
  TargetIo(io::Error),
  Escapes,
}

pub fn normalize_confined_rel_path(path: &Path) -> Option<PathBuf> {
  let mut norm = PathBuf::new();
  for c in path.components() {
    match c {
      Component::Normal(s) => norm.push(s),
      Component::CurDir => {}
      Component::ParentDir => {
        norm.pop().then_some(())?;
      }
      Component::RootDir | Component::Prefix(_) => return None,
    }
  }
  Some(norm)
}
pub fn has_traversal_or_abs(path: &Path) -> bool {
  path.is_absolute() || path.components().any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
}
pub fn canonicalize_under_canon_root(canon_base: &Path, target: &Path, allow_equal: bool) -> Result<PathBuf, ConfineError> {
  let resolved = std::fs::canonicalize(target).map_err(ConfineError::TargetIo)?;
  if !resolved.starts_with(canon_base) || (!allow_equal && resolved == canon_base) {
    return Err(ConfineError::Escapes);
  }
  Ok(resolved)
}
pub fn canonicalize_confined(base: &Path, target: &Path, allow_equal: bool) -> Result<PathBuf, ConfineError> {
  canonicalize_under_canon_root(&std::fs::canonicalize(base).map_err(ConfineError::BaseIo)?, target, allow_equal)
}
pub fn canonicalize_best_effort(path: &Path) -> Option<PathBuf> {
  let norm = |p: &Path| -> PathBuf { p.components().filter(|c| !matches!(c, Component::CurDir)).collect() };
  if let Ok(canon) = std::fs::canonicalize(path) {
    return Some(norm(&canon));
  }
  let normalized = norm(path);
  let (mut missing, mut cur) = (Vec::new(), normalized.as_path());
  while let Some(parent) = cur.parent() {
    if std::fs::symlink_metadata(cur).is_ok_and(|m| m.file_type().is_symlink()) {
      return None;
    }
    if parent == cur || parent.as_os_str().is_empty() {
      break;
    }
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
pub fn parent_dir_or_dot(path: &Path) -> &Path {
  non_empty_parent(path).unwrap_or_else(|| Path::new("."))
}
pub fn resolve_relative_path(base: &Path, path: impl AsRef<Path>) -> PathBuf {
  let p = path.as_ref();
  if p.is_absolute() { p.to_path_buf() } else { base.join(p) }
}
pub fn ensure_parent(p: &Path) -> Result<(), String> {
  match non_empty_parent(p) {
    Some(par) => std::fs::create_dir_all(par).map_err(|e| format!("failed to create directory {}: {e}", par.display())),
    None => Ok(()),
  }
}
fn read_bounded_file(file: File, display_path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
  let mut buf = Vec::new();
  read_bounded_file_into(file, max_bytes, &mut buf).map_err(|e| match e {
    BoundedReadError::Io(io) => io,
    BoundedReadError::TooLarge(_) => io::Error::new(ErrorKind::InvalidData, format!("file {} exceeds maximum allowed size ({max_bytes} bytes)", display_path.display())),
  })?;
  Ok(buf)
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
  match parents.split_first() {
    None => open_leaf_nofollow_in_dir(anchor, leaf, opts),
    Some((&first, rest)) => open_leaf_nofollow_in_dir(&walk_dirs_nofollow(open_dir_step(anchor, first, false)?, rest, None)?, leaf, opts),
  }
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
  let (mut cur, mut missing) = (norm.as_path(), Vec::new());
  let dir = loop {
    match cur.components().next_back() {
      Some(Component::Normal(name)) => (missing.push(name), cur = cur.parent().unwrap_or_else(|| Path::new(""))).0,
      Some(Component::CurDir) => cur = cur.parent().unwrap_or_else(|| Path::new("")),
      Some(Component::ParentDir) => return Err(inv_io(format!("parent traversal ('..') disallowed: {}", path.display()))),
      None | Some(Component::RootDir | Component::Prefix(_)) => break open_ambient_dir(if cur.as_os_str().is_empty() { Path::new(".") } else { cur })?,
    }
    match open_ambient_dir(if cur.as_os_str().is_empty() { Path::new(".") } else { cur }) {
      Ok(d) => break d,
      Err(e) if e.kind() == ErrorKind::NotFound => continue,
      Err(e) => return Err(e),
    }
  };
  missing.reverse();
  walk_dirs_nofollow(dir, &missing, Some(mode)).map_err(|e| {
    #[cfg(unix)]
    if e.raw_os_error() == Some(libc::ELOOP) {
      return inv_io(format!("symlink directory rejected: {}", path.display()));
    }
    e
  })
}
pub fn write_file_atomic_nofollow(path: &Path, bytes: &[u8], mode: u32, label: &str, force: bool) -> Result<(), String> {
  struct TempGuard<'a> {
    parent: &'a CapDir,
    name: String,
    committed: bool,
  }
  impl Drop for TempGuard<'_> {
    fn drop(&mut self) {
      if !self.committed {
        let _ = self.parent.remove_file(&self.name);
      }
    }
  }
  let leaf = path.file_name().ok_or_else(|| format!("create {label}: path {} has no file name", path.display()))?;
  let parent_dir = create_dir_all_leaf_nofollow(parent_dir_or_dot(path), None).map_err(|e| format!("create parent dir for {label}: {e}"))?;
  let check_target = |dir: &CapDir| -> Result<(), String> {
    match dir.symlink_metadata(leaf) {
      Ok(m) if m.file_type().is_symlink() => Err(format!("refusing to overwrite symlink {label} {}", path.display())),
      Ok(m) if m.is_dir() => Err(format!("refusing to overwrite directory {label} {}", path.display())),
      Ok(_) if !force => Err(format!("refusing to overwrite existing {label} {} without --force", path.display())),
      Ok(_) => Ok(()),
      Err(e) if e.kind() == ErrorKind::NotFound => Ok(()),
      Err(e) => Err(format!("inspect {label}: {e}")),
    }
  };
  check_target(&parent_dir)?;
  let opts = SafeOpenOptions::write_create_new().with_mode(mode);
  let (tmp_name, mut f) = retry_temp_alloc(|| {
    let name = next_temp_name(&leaf.to_string_lossy());
    open_file_nofollow_in_dir(&parent_dir, Path::new(&name), opts).map(|f| (name, f)).map_err(|e| {
      let retry = e.kind() == ErrorKind::AlreadyExists;
      (format!("create temp {label}: {e}"), retry)
    })
  })?;
  let mut guard = TempGuard { parent: &parent_dir, name: tmp_name, committed: false };
  #[cfg(unix)]
  f.set_permissions(std::fs::Permissions::from_mode(mode & 0o7777)).map_err(|e| format!("set permissions for {label}: {e}"))?;
  super::atomic::flush_file(&mut f, bytes, true).map_err(|e| format!("write {label}: {e}"))?;
  drop(f);
  if !force {
    match parent_dir.hard_link(&guard.name, &parent_dir, leaf) {
      Ok(()) => {
        let _ = parent_dir.remove_file(&guard.name);
        guard.committed = true;
        return Ok(());
      }
      Err(e) if e.kind() == ErrorKind::AlreadyExists => return Err(format!("refusing to overwrite existing {label} {} without --force", path.display())),
      Err(e) if e.kind() != ErrorKind::Unsupported => return Err(format!("replace {label}: {e}")),
      Err(_) => {}
    }
  }
  check_target(&parent_dir)?;
  parent_dir.rename(&guard.name, &parent_dir, leaf).map_err(|e| format!("replace {label}: {e}"))?;
  guard.committed = true;
  Ok(())
}

// ---------------------------------------------------------------------------
// Read-shared confinement root cache and ConfinedDir validation
// ---------------------------------------------------------------------------

const ROOT_CACHE_MAX: usize = 256;
const L1_SLOTS: usize = 4;

static NEXT_ROOT_CACHE_ID: AtomicU64 = AtomicU64::new(1);

struct L1RootCache {
  slots: [(u64, Weak<ConfinedDir>); L1_SLOTS],
  next: usize,
}
impl L1RootCache {
  const fn new() -> Self {
    Self { slots: [(0, Weak::new()), (0, Weak::new()), (0, Weak::new()), (0, Weak::new())], next: 0 }
  }
  fn get(&self, cache_id: u64, root: &Path) -> Option<Arc<ConfinedDir>> {
    self.slots.iter().find_map(|(id, weak)| (*id == cache_id).then(|| weak.upgrade().filter(|d| d.root.as_path() == root)).flatten())
  }
  fn put(&mut self, cache_id: u64, dir: &Arc<ConfinedDir>) {
    if let Some((_, weak)) = self.slots.iter_mut().find(|(id, weak)| *id == cache_id && weak.upgrade().is_some_and(|d| d.root == dir.root)) {
      *weak = Arc::downgrade(dir);
      return;
    }
    let idx = self.next % L1_SLOTS;
    self.slots[idx] = (cache_id, Arc::downgrade(dir));
    self.next = (idx + 1) % L1_SLOTS;
  }
}

thread_local! {
  static L1_ROOTS: RefCell<L1RootCache> = const { RefCell::new(L1RootCache::new()) };
}

struct RootSlot {
  key: Arc<Path>,
  dir: Arc<ConfinedDir>,
}

struct RootCacheInner {
  index: FastHashMap<Arc<Path>, usize>,
  slots: Vec<Option<RootSlot>>,
  free: Vec<usize>,
  hand: usize,
}

pub(super) struct RootCache {
  id: u64,
  inner: RwLock<RootCacheInner>,
}
impl RootCache {
  pub(super) fn new() -> Self {
    Self {
      id: NEXT_ROOT_CACHE_ID.fetch_add(1, Ordering::Relaxed),
      inner: RwLock::new(RootCacheInner { index: FastHashMap::with_capacity_and_hasher(ROOT_CACHE_MAX, Default::default()), slots: Vec::with_capacity(ROOT_CACHE_MAX), free: Vec::new(), hand: 0 }),
    }
  }
  pub(super) fn len(&self) -> usize {
    read(&self.inner).index.len()
  }
  pub(super) fn get(&self, root: &Path) -> Option<Arc<ConfinedDir>> {
    if let Ok(Some(dir)) = L1_ROOTS.try_with(|cell| cell.borrow().get(self.id, root)) {
      dir.touch();
      return Some(dir);
    }
    let dir = {
      let guard = read(&self.inner);
      let &idx = guard.index.get(root)?;
      Arc::clone(&guard.slots[idx].as_ref()?.dir)
    };
    dir.touch();
    let _ = L1_ROOTS.try_with(|cell| cell.borrow_mut().put(self.id, &dir));
    Some(dir)
  }
  pub(super) fn insert(&self, root: PathBuf, dir: Arc<ConfinedDir>) {
    dir.referenced.store(false, Ordering::Relaxed);
    let _ = L1_ROOTS.try_with(|cell| cell.borrow_mut().put(self.id, &dir));
    let mut guard = write(&self.inner);
    if let Some(&idx) = guard.index.get(root.as_path())
      && let Some(slot) = guard.slots[idx].as_mut()
    {
      slot.dir = dir;
      return;
    }
    let key: Arc<Path> = Arc::from(root.into_boxed_path());
    let slot_idx = if let Some(idx) = guard.free.pop() {
      guard.slots[idx] = Some(RootSlot { key: Arc::clone(&key), dir });
      idx
    } else if guard.slots.len() < ROOT_CACHE_MAX {
      let idx = guard.slots.len();
      guard.slots.push(Some(RootSlot { key: Arc::clone(&key), dir }));
      idx
    } else {
      let n = guard.slots.len();
      let mut hand = guard.hand % n;
      loop {
        if let Some(slot) = guard.slots[hand].as_ref() {
          if slot.dir.referenced.swap(false, Ordering::Relaxed) {
            hand = (hand + 1) % n;
            continue;
          }
          let old_key = Arc::clone(&slot.key);
          guard.index.remove(&old_key);
        }
        guard.slots[hand] = Some(RootSlot { key: Arc::clone(&key), dir });
        guard.hand = (hand + 1) % n;
        break hand;
      }
    };
    guard.index.insert(key, slot_idx);
  }
  pub(super) fn invalidate_if_same(&self, root: &Path, stale: &Arc<ConfinedDir>) {
    let mut guard = write(&self.inner);
    if let Some(&idx) = guard.index.get(root)
      && guard.slots[idx].as_ref().is_some_and(|s| Arc::ptr_eq(&s.dir, stale))
    {
      guard.index.remove(root);
      guard.slots[idx] = None;
      guard.free.push(idx);
    }
  }
  pub(super) fn remove(&self, root: &Path) {
    let mut guard = write(&self.inner);
    if let Some(idx) = guard.index.remove(root) {
      guard.slots[idx] = None;
      guard.free.push(idx);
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
  let entry = to_entry(root);
  let rm = std::fs::symlink_metadata(&entry).map_err(|e| err_for(true, e, url, op))?;
  ensure(!rm.file_type().is_symlink() && rm.is_dir() && (dm.dev(), dm.ino()) == (rm.dev(), rm.ino()), || denied(url, msg))?;
  if entry.as_ref() != canon {
    let cm = std::fs::symlink_metadata(canon).map_err(|e| err_for(true, e, url, op))?;
    ensure((dm.dev(), dm.ino()) == (cm.dev(), cm.ino()), || denied(url, msg))?;
  }
  Ok((dm.dev(), dm.ino()))
}

fn ancestors_are_real_dirs(path: &Path) -> bool {
  let mut cur = path.parent();
  while let Some(anc) = cur {
    if anc.as_os_str().is_empty() || anc.parent().is_none() {
      break;
    }
    let ok = std::fs::symlink_metadata(anc).is_ok_and(|m| {
      #[cfg(unix)]
      let live = m.nlink() > 0;
      #[cfg(not(unix))]
      let live = true;
      live && !m.file_type().is_symlink() && m.is_dir()
    });
    if !ok {
      return false;
    }
    cur = anc.parent();
  }
  true
}

#[cfg(target_os = "linux")]
#[derive(Debug, Clone, Copy)]
struct ProcFdPath {
  buf: [u8; 40],
  len: u8,
}
#[cfg(target_os = "linux")]
impl ProcFdPath {
  fn from_dir(dir: &CapDir) -> Option<Self> {
    use std::os::fd::{AsFd as _, AsRawFd as _};
    let fd = dir.as_fd().as_raw_fd();
    if fd < 0 {
      return None;
    }
    const PREFIX: &[u8] = b"/proc/self/fd/";
    let mut num = [0u8; 20];
    let digits = cordis_integrity::ascii::fmt_u64(fd as u64, &mut num);
    let len = PREFIX.len() + digits.len();
    let mut buf = [0u8; 40];
    buf[..PREFIX.len()].copy_from_slice(PREFIX);
    buf[PREFIX.len()..len].copy_from_slice(digits);
    Some(Self { buf, len: len as u8 })
  }
  #[inline]
  fn as_path(&self) -> Option<&Path> {
    std::str::from_utf8(&self.buf[..self.len as usize]).ok().map(Path::new)
  }
}

#[cfg(target_os = "linux")]
fn proc_fd_path_matches(dir: &CapDir, cached_path: Option<&ProcFdPath>, expected: &Path) -> Option<bool> {
  let computed;
  let path = match cached_path {
    Some(p) => p,
    None => match ProcFdPath::from_dir(dir) {
      Some(p) => {
        computed = p;
        &computed
      }
      None => return Some(false),
    },
  };
  std::fs::read_link(path.as_path()?).ok().map(|actual| actual == expected)
}

fn dir_is_live(dir: &CapDir, #[cfg(target_os = "linux")] cached_proc_path: Option<&ProcFdPath>, entry_path: &Path, canon: &Path, has_distinct_canon: bool, #[cfg(unix)] dev_ino: (u64, u64)) -> bool {
  #[cfg(unix)]
  {
    let same = |p: &Path| std::fs::symlink_metadata(p).is_ok_and(|m| m.nlink() > 0 && !m.file_type().is_symlink() && m.is_dir() && (m.dev(), m.ino()) == dev_ino);
    #[cfg(target_os = "linux")]
    if let Some(matches_canon) = proc_fd_path_matches(dir, cached_proc_path, canon) {
      return matches_canon && (!has_distinct_canon || (same(entry_path) && same(canon) && ancestors_are_real_dirs(entry_path)));
    }
    dir.dir_metadata().is_ok_and(|m| m.nlink() > 0 && (m.dev(), m.ino()) == dev_ino)
      && same(entry_path)
      && ancestors_are_real_dirs(entry_path)
      && (!has_distinct_canon || (same(canon) && ancestors_are_real_dirs(canon)))
  }
  #[cfg(not(unix))]
  {
    let _ = (dir, has_distinct_canon);
    std::fs::symlink_metadata(entry_path).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
      && ancestors_are_real_dirs(entry_path)
      && std::fs::canonicalize(entry_path).ok().as_deref() == Some(canon)
  }
}

#[derive(Debug)]
pub(super) struct ConfinedDir {
  pub(super) root: PathBuf,
  entry_root: PathBuf,
  pub(super) canon_root: PathBuf,
  pub(super) canon_root_url: Option<Url>,
  has_distinct_canon: bool,
  pub(super) dir: CapDir,
  referenced: AtomicBool,
  #[cfg(target_os = "linux")]
  proc_fd_path: Option<ProcFdPath>,
  #[cfg(unix)]
  dev_ino: (u64, u64),
}
impl ConfinedDir {
  #[inline]
  fn touch(&self) {
    if !self.referenced.load(Ordering::Relaxed) {
      self.referenced.store(true, Ordering::Relaxed);
    }
  }
  pub(super) fn open(root: &Path, url: &Url, op: Op) -> FsResult<Self> {
    let dir = open_dir_nofollow(root).map_err(|e| err_for(true, e, url, op))?;
    let canon_root = std::fs::canonicalize(root).map_err(|e| err_for(true, e, url, op))?;
    #[cfg(unix)]
    let dev_ino = verify_dir_identity(&dir, root, &canon_root, url, op, "confinement root changed")?;
    let entry_root = to_entry(root).into_owned();
    let has_distinct_canon = entry_root != canon_root;
    let canon_root_url = Url::from_directory_path(&canon_root).ok();
    #[cfg(target_os = "linux")]
    let proc_fd_path = ProcFdPath::from_dir(&dir);
    Ok(Self {
      root: root.to_path_buf(),
      entry_root,
      canon_root,
      canon_root_url,
      has_distinct_canon,
      dir,
      referenced: AtomicBool::new(false),
      #[cfg(target_os = "linux")]
      proc_fd_path,
      #[cfg(unix)]
      dev_ino,
    })
  }
  pub(super) fn join_canon_url(&self, rel: &Path, dir: bool, orig: &Url) -> FsResult<Url> {
    join_rel_to_url(self.canon_root_url.as_ref(), &self.canon_root, rel, dir, orig)
  }
  pub(super) fn rel_for(&self, p: &Path, url: &Url) -> FsResult<PathBuf> {
    let entry = to_entry(p);
    clean_rel(&self.canon_root, &entry, url).or_else(|_| clean_rel(&self.root, &entry, url))
  }
  pub(super) fn is_still_valid(&self) -> bool {
    dir_is_live(
      &self.dir,
      #[cfg(target_os = "linux")]
      self.proc_fd_path.as_ref(),
      &self.entry_root,
      &self.canon_root,
      self.has_distinct_canon,
      #[cfg(unix)]
      self.dev_ino,
    )
  }
  pub(super) fn resolve_rel(&self, rel: &Path, trailing: bool, url: &Url, deep_missing: bool) -> FsResult<(PathBuf, bool, Option<CapMetadata>)> {
    let (p, t, m, _) = resolve_rel_in_dir(&self.dir, &self.root, &self.canon_root, rel, trailing, url, deep_missing)?;
    Ok((p, t, m))
  }
  pub(super) fn resolve_rel_with_parent(&self, rel: &Path, trailing: bool, url: &Url, deep_missing: bool) -> FsResult<(PathBuf, bool, Option<CapMetadata>, Option<CapDir>)> {
    resolve_rel_in_dir(&self.dir, &self.root, &self.canon_root, rel, trailing, url, deep_missing)
  }
  pub(super) fn resolve_parent_leaf(&self, rel: &Path, url: &Url, deep_missing: bool, decode: bool) -> FsResult<PathBuf> {
    let leaf = rel.file_name().ok_or_else(|| inv(url, "no filename"))?;
    let mut rp = self.resolve_rel(rel.parent().unwrap_or_else(|| Path::new("")), false, url, deep_missing)?.0;
    if decode {
      rp.push(decode_os(leaf, url)?)
    } else {
      rp.push(leaf)
    }
    Ok(rp)
  }
}
pub(super) fn get_or_open_root(cache: Option<&RootCache>, root: &Path, url: &Url, op: Op) -> FsResult<Arc<ConfinedDir>> {
  if let Some(vd) = cache.and_then(|c| c.get(root)) {
    if vd.is_still_valid() {
      return Ok(vd);
    }
    if let Some(c) = cache {
      c.invalidate_if_same(root, &vd);
    }
  }
  match ConfinedDir::open(root, url, op) {
    Ok(vd) => {
      let arc = Arc::new(vd);
      if let Some(c) = cache {
        c.insert(root.to_path_buf(), Arc::clone(&arc));
      }
      Ok(arc)
    }
    Err(e) => {
      if let Some(c) = cache {
        c.remove(root);
      }
      Err(e)
    }
  }
}
pub(super) fn open_parent_nofollow<'a>(root: &'a Path, url: &Url, op: Op) -> FsResult<(CapDir, OsString, &'a Path)> {
  let (par, name) = (root.parent().ok_or_else(|| denied(url, "no parent"))?, root.file_name().ok_or_else(|| denied(url, "no filename"))?);
  let dir = open_dir_nofollow(par).map_err(|e| err_for(true, e, url, op))?;
  ensure(!dir.symlink_metadata(name).is_ok_and(|m| m.file_type().is_symlink()), || denied(url, "confinement root is symlink"))?;
  Ok((dir, name.to_os_string(), par))
}

#[derive(Debug, Clone)]
pub(super) struct FileRootIdentity {
  pub(super) root: PathBuf,
  pub(super) canon_path: PathBuf,
  #[cfg(unix)]
  pub(super) parent_dev_ino: (u64, u64),
}
impl FileRootIdentity {
  pub(super) fn is_still_valid(&self, dir: &CapDir, name: &OsStr) -> bool {
    let Some(par) = self.root.parent() else { return false };
    let entry_par = to_entry(par);
    self.canon_path.parent().is_some_and(|cp| {
      dir_is_live(
        dir,
        #[cfg(target_os = "linux")]
        None,
        &entry_par,
        cp,
        entry_par.as_ref() != cp,
        #[cfg(unix)]
        self.parent_dev_ino,
      )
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
        #[cfg(unix)]
        let parent_dev_ino = verify_dir_identity(&dir, par, &canon_path, url, op, "confinement parent changed")?;
        canon_path.push(decode_os(&name, url)?);
        Ok(Self::File {
          identity: FileRootIdentity {
            root: root.to_path_buf(),
            canon_path,
            #[cfg(unix)]
            parent_dev_ino,
          },
          dir,
          name,
        })
      }
      Err(e) => Err(e),
    }
  }
  pub(super) fn refresh(&mut self, url: &Url) -> FsResult<()> {
    match self {
      Self::Dir(vd) => {
        if !vd.is_still_valid() {
          *vd = Arc::new(ConfinedDir::open(&vd.root, url, Op::Other)?);
        }
        Ok(())
      }
      Self::File { identity, dir, name } => {
        if !identity.is_still_valid(dir, name) {
          let root = identity.root.clone();
          *self = Self::open(&root, None, url, Op::Other, false)?;
        }
        Ok(())
      }
    }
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
        let entries = if rel.as_os_str().is_empty() { vd.dir.entries() } else { reopen_rel_dir(&vd.dir, &rel).and_then(|d| d.entries()) };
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

pub(super) struct Target {
  pub(super) handle: CapHandle,
  pub(super) rel: PathBuf,
  pub(super) is_root: bool,
  pub(super) confined: bool,
  pub(super) ambient_path: Option<PathBuf>,
}
impl Target {
  fn new(handle: CapHandle, rel: PathBuf, is_root: bool, confined: bool, ambient_path: Option<PathBuf>) -> Self {
    Self { handle, rel, is_root, confined, ambient_path }
  }
  pub(super) fn open(path: &Path, root: Option<&Path>, cache: Option<&RootCache>, url: &Url, op: Op, parent_for_root: bool, allow_missing_root: bool) -> FsResult<Self> {
    let Some(rp) = root else { return Self::open_ambient(path, url, op, parent_for_root) };
    let rel = clean_rel(rp, path, url)?;
    if rel.as_os_str().is_empty() {
      if parent_for_root && rp.parent().is_some() && rp.file_name().is_some() {
        let (dir, name, _) = open_parent_nofollow(rp, url, op)?;
        return Ok(Self::new(CapHandle::Owned(dir), PathBuf::from(name), false, true, None));
      }
      return match ConfinedRoot::open(rp, cache, url, op, allow_missing_root)? {
        ConfinedRoot::Dir(vd) => Ok(Self::new(CapHandle::Cached(vd), PathBuf::from("."), true, true, None)),
        ConfinedRoot::File { dir, name, .. } => Ok(Self::new(CapHandle::Owned(dir), PathBuf::from(name), false, true, None)),
      };
    }
    let handle = match cache {
      Some(_) => CapHandle::Cached(get_or_open_root(cache, rp, url, op)?),
      None => CapHandle::Owned(open_dir_nofollow(rp).map_err(|e| err_for(true, e, url, op))?),
    };
    Ok(Self::new(handle, rel, false, true, None))
  }
  pub(super) fn open_ambient(path: &Path, url: &Url, op: Op, require_parent: bool) -> FsResult<Self> {
    let (dir_path, rel, is_root) = match (path.parent(), path.file_name()) {
      (Some(par), Some(name)) => (if par.as_os_str().is_empty() { Path::new(".") } else { par }, PathBuf::from(name), false),
      _ => {
        ensure(!require_parent, || fserr(FsErrorCode::PermissionDenied, url, "no parent"))?;
        (path, PathBuf::from("."), true)
      }
    };
    let dir = CapDir::open_ambient_dir(dir_path, ambient_authority()).map_err(|e| io_err(e, url, op))?;
    Ok(Self::new(CapHandle::Owned(dir), rel, is_root, false, Some(path.to_path_buf())))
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
  pub(super) fn map_err(&self, err: io::Error, url: &Url, op: Op) -> FsError {
    err_for(self.confined, err, url, op)
  }
  pub(super) fn resolve_on_escape(&mut self, follow: bool, trailing: bool, url: &Url, deep_missing: bool) -> FsResult<bool> {
    if !self.confined {
      let Some(ref orig) = self.ambient_path else { return Ok(false) };
      let resolved_url = resolve_realpath_sync(orig, trailing, None, None, url, deep_missing)?;
      let resolved = to_entry_owned(to_path(&resolved_url)?.0);
      if resolved == *orig {
        return Ok(false);
      }
      let next = Self::open_ambient(&resolved, url, Op::Other, false)?;
      *self = next;
      return Ok(true);
    }
    let CapHandle::Cached(ref vd) = self.handle else { return Ok(false) };
    if self.is_root {
      return Ok(false);
    }
    let resolved = if !follow { vd.resolve_parent_leaf(&self.rel, url, true, false)? } else { vd.resolve_rel(&self.rel, trailing, url, deep_missing)?.0 };
    if resolved == self.rel {
      return Ok(false);
    }
    if resolved.as_os_str().is_empty() {
      (self.rel, self.is_root) = (PathBuf::from("."), true);
    } else {
      self.rel = resolved;
    }
    Ok(true)
  }
  pub(super) fn retry_io<T>(&mut self, follow: bool, trail: bool, url: &Url, deep_missing: bool, mut f: impl FnMut(&Self) -> io::Result<T>) -> FsResult<io::Result<T>> {
    match f(self) {
      Err(e) if is_escape_err(&e) && self.resolve_on_escape(follow, trail, url, deep_missing)? => Ok(f(self)),
      other => Ok(other),
    }
  }
  pub(super) fn run_io<T>(&mut self, follow: bool, trail: bool, url: &Url, op: Op, deep_missing: bool, f: impl FnMut(&Self) -> io::Result<T>) -> FsResult<T> {
    self.retry_io(follow, trail, url, deep_missing, f)?.map_err(|e| self.map_err(e, url, op))
  }
  pub(super) fn stat_raw(&self, follow: bool) -> io::Result<Stats> {
    Ok(cap_to_stats(&cap_meta(&self.handle, if self.is_root { Path::new("") } else { &self.rel }, follow)?))
  }
  pub(super) fn open_file(&self, s: SafeOpenOptions) -> io::Result<std::fs::File> {
    self.handle.open_with(&self.rel, &s.to_cap_options(false)).map(cap_std::fs::File::into_std)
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
    if !trail {
      return Ok(());
    }
    let st = self.run_io(true, true, url, op, false, |t| t.stat_raw(true))?;
    ensure_dir_stats(&st, true, url)
  }
}

fn push_target_front(queue: &mut VecDeque<OsString>, target: &Path, url: &Url) -> FsResult<()> {
  let mut comps = Vec::new();
  for c in target.components() {
    match c {
      Component::Normal(s) => comps.push(s.to_os_string()),
      Component::ParentDir => comps.push(OsString::from("..")),
      Component::CurDir => {}
      Component::RootDir | Component::Prefix(_) => return Err(denied(url, "escapes confinement")),
    }
  }
  comps.into_iter().rev().for_each(|c| queue.push_front(c));
  Ok(())
}
fn reopen_rel_dir(root_dir: &CapDir, rel: &Path) -> io::Result<CapDir> {
  let mut comps = rel.components().filter_map(|c| if let Component::Normal(s) = c { Some(s) } else { None });
  let Some(first) = comps.next() else {
    return Err(io::Error::new(ErrorKind::InvalidInput, "empty relative path"));
  };
  let mut cur = open_dir_step(root_dir, first, true)?;
  for seg in comps {
    cur = open_dir_step(&cur, seg, true)?;
  }
  Ok(cur)
}
pub(super) fn resolve_rel_in_dir(
  root_dir: &CapDir, root: &Path, canon_root: &Path, rel: &Path, trailing: bool, url: &Url, deep_missing: bool,
) -> FsResult<(PathBuf, bool, Option<CapMetadata>, Option<CapDir>)> {
  let mut comps = rel.components().filter_map(|c| if let Component::Normal(s) = c { Some(s) } else { None }).peekable();
  let mut queue: Option<VecDeque<OsString>> = None;
  let (mut cur_rel, mut cur_dir, mut dir_flag, mut links) = (PathBuf::new(), None::<CapDir>, trailing, 0usize);
  loop {
    let seg: Cow<'_, OsStr> = if let Some(s) = queue.as_mut().and_then(VecDeque::pop_front) {
      Cow::Owned(s)
    } else if let Some(s) = comps.next() {
      Cow::Borrowed(s)
    } else {
      break;
    };
    let seg_os: &OsStr = &seg;
    if seg_os == OsStr::new("..") {
      ensure(cur_rel.pop(), || denied(url, "escapes confinement"))?;
      while queue.as_ref().and_then(VecDeque::front).is_some_and(|s| s == OsStr::new("..")) {
        if let Some(q) = queue.as_mut() {
          q.pop_front();
        }
        ensure(cur_rel.pop(), || denied(url, "escapes confinement"))?;
      }
      let more = queue.as_ref().is_some_and(|q| !q.is_empty()) || comps.peek().is_some();
      cur_dir = if cur_rel.as_os_str().is_empty() || !more { None } else { Some(reopen_rel_dir(root_dir, &cur_rel).map_err(|e| err_for(true, e, url, Op::Other))?) };
      continue;
    }
    let is_last = queue.as_ref().is_none_or(VecDeque::is_empty) && comps.peek().is_none();
    let (base, seg_path) = (cur_dir.as_ref().unwrap_or(root_dir), Path::new(seg_os));
    let drain_missing = |cur_rel: &mut PathBuf,
                         seg: &OsStr,
                         q: Option<VecDeque<OsString>>,
                         rem_comps: &mut dyn Iterator<Item = &OsStr>,
                         df: bool,
                         e: io::Error|
     -> FsResult<(PathBuf, bool, Option<CapMetadata>, Option<CapDir>)> {
      ensure(deep_missing, || err_for(true, e, url, Op::Other))?;
      cur_rel.push(seg);
      if let Some(q) = q {
        for rem in q {
          if rem == OsStr::new("..") { ensure(cur_rel.pop(), || denied(url, "escapes confinement"))? } else { cur_rel.push(decode_os(&rem, url)?) }
        }
      }
      for rem in rem_comps {
        cur_rel.push(decode_os(rem, url)?);
      }
      Ok((std::mem::take(cur_rel), df, None, None))
    };
    let meta = if !is_last {
      match open_dir_step(base, seg_os, true) {
        Ok(next_dir) => {
          cur_rel.push(seg_os);
          cur_dir = Some(next_dir);
          continue;
        }
        Err(e) if e.kind() == ErrorKind::NotFound => return drain_missing(&mut cur_rel, seg_os, queue, &mut comps, dir_flag, e),
        Err(hop_err) => match base.symlink_metadata(seg_path) {
          Ok(m) if m.file_type().is_symlink() => m,
          Ok(m) if !m.is_dir() => return Err(not_dir(url)),
          Ok(_) => return Err(err_for(true, hop_err, url, Op::Other)),
          Err(e) if e.kind() == ErrorKind::NotFound => return drain_missing(&mut cur_rel, seg_os, queue, &mut comps, dir_flag, e),
          Err(e) => return Err(err_for(true, e, url, Op::Other)),
        },
      }
    } else {
      match base.symlink_metadata(seg_path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => {
          cur_rel.push(seg_os);
          return Ok((cur_rel, dir_flag, None, cur_dir));
        }
        Err(e) => return Err(err_for(true, e, url, Op::Other)),
      }
    };
    if meta.file_type().is_symlink() {
      ensure(links < MAX_LINKS, || inv(url, "too many symlinks"))?;
      links += 1;
      let target = base.read_link_contents(seg_path).map_err(|e| err_for(true, e, url, Op::Other))?;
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
        let (cur, root_missing) = walk_missing_ancestors(rp, url)?;
        ensure(!root_missing.is_empty(), || e)?;
        ensure(deep_missing || root_missing.len() + rel.components().count() <= 1, || fserr(FsErrorCode::NotFound, url, "not found"))?;
        let _ = open_dir_nofollow(cur).map_err(|err| err_for(true, err, url, Op::Other))?;
        let mut c = std::fs::canonicalize(cur).map_err(|err| err_for(true, err, url, Op::Other))?;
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
