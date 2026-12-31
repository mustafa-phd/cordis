use super::{
  confinement::{ConfinedRoot, RootCache},
  io_util::{Op, classify_io, denied, io_err},
  ops::stat_sync,
};
use crate::{CompiledWatchFilter, EntryType, FsError, FsErrorCode, FsPermissionSet, FsResult, WatchDisposer, WatchEvent, WatchEventKind, Watcher, error::fserr, is_temporary_file};
use cordis_core::{FastMap as FastHashMap, FastSet as FastHashSet, lock::lock};
#[cfg(not(target_os = "linux"))]
use notify::{Config, RecommendedWatcher, RecursiveMode, Watcher as NotifyWatcher};
use notify::{
  Event, EventKind,
  event::{ModifyKind as MK, RemoveKind as RK, RenameMode as RM},
};
use std::{
  borrow::Cow,
  cmp::Reverse,
  collections::{BTreeMap, BinaryHeap, VecDeque},
  ffi::{OsStr, OsString},
  ops::Bound,
  path::{Path, PathBuf},
  sync::{
    Arc, Mutex, Weak,
    atomic::{AtomicBool, AtomicUsize, Ordering},
    mpsc::{self, RecvTimeoutError, TryRecvError, TrySendError},
  },
  time::{Duration, Instant},
};
use url::Url;

const MAX_DEBOUNCE_PENDING: usize = 16_384;
const MAX_KNOWN_DIRS: usize = 16_384;
const MAX_CANON_CACHE: usize = 4_096;
const MAX_SEED_DEPTH: usize = 32;
const SEED_SLICE_DIRS: usize = 32;
const WATCH_SLICE_DIRS: usize = 16;
const PRUNE_SLICE_DIRS: usize = 256;
const HUB_CHANNEL_CAPACITY: usize = 4_096;
const MAX_OVERFLOW_PATHS: usize = 4_096;
const MAX_OVERFLOW_DIRS: usize = 1_024;

pub(in crate::local) struct WatcherQuotaSlot {
  counter: Arc<AtomicUsize>,
  released: AtomicBool,
}
impl WatcherQuotaSlot {
  pub(in crate::local) fn new(counter: Arc<AtomicUsize>) -> Self {
    Self { counter, released: AtomicBool::new(false) }
  }
  pub(in crate::local) fn release(&self) {
    if !self.released.swap(true, Ordering::AcqRel) {
      self.counter.fetch_sub(1, Ordering::AcqRel);
    }
  }
}

#[derive(Default)]
struct OverflowState {
  global: bool,
  paths: FastHashSet<PathBuf>,
  collapsed_dirs: FastHashSet<PathBuf>,
}
impl OverflowState {
  fn record(&mut self, dropped: notify::Result<Event>) {
    if self.global {
      return;
    }
    let paths = match dropped {
      Ok(ev) => ev.paths,
      Err(e) => e.paths,
    };
    if paths.is_empty() {
      self.global = true;
      self.paths.clear();
      self.collapsed_dirs.clear();
      return;
    }
    for p in paths {
      if self.paths.contains(&p) {
        continue;
      }
      if self.paths.len() < MAX_OVERFLOW_PATHS {
        self.paths.insert(p);
      } else {
        let dir = p.parent().unwrap_or(p.as_path());
        if !self.collapsed_dirs.contains(dir) {
          if self.collapsed_dirs.len() < MAX_OVERFLOW_DIRS {
            self.collapsed_dirs.insert(dir.to_path_buf());
          } else {
            self.global = true;
            self.paths.clear();
            self.collapsed_dirs.clear();
            return;
          }
        }
      }
    }
  }
}

fn path_url(p: &Path, is_dir: bool) -> Result<Url, ()> {
  if is_dir { Url::from_directory_path(p) } else { Url::from_file_path(p) }
}
pub fn map_event_kind(kind: &EventKind) -> Option<WatchEventKind> {
  match kind {
    EventKind::Create(_) => Some(WatchEventKind::Create),
    EventKind::Modify(_) => Some(WatchEventKind::Modify),
    EventKind::Remove(_) => Some(WatchEventKind::Remove),
    EventKind::Any => Some(WatchEventKind::Any),
    _ => None,
  }
}
pub fn classify_event_kind(kind: &EventKind, exists: bool, is_dir: bool, was_dir: bool) -> Option<WatchEventKind> {
  let base = map_event_kind(kind)?;
  if matches!(kind, EventKind::Remove(RK::Folder | RK::Any) | EventKind::Modify(MK::Name(RM::From))) || (matches!(kind, EventKind::Modify(MK::Name(RM::Any | RM::Both))) && !exists) {
    return Some(if matches!(kind, EventKind::Remove(RK::Folder)) || was_dir { WatchEventKind::RemoveDir } else { WatchEventKind::Remove });
  }
  if exists && is_dir && matches!(kind, EventKind::Modify(MK::Name(RM::To | RM::Both | RM::Any))) {
    return Some(WatchEventKind::CreateDir);
  }
  match base {
    WatchEventKind::Create if is_dir => Some(WatchEventKind::CreateDir),
    WatchEventKind::Modify | WatchEventKind::Any if is_dir => None,
    k => Some(k),
  }
}
pub fn merge_event_kind(prev: WatchEventKind, next: WatchEventKind) -> WatchEventKind {
  use WatchEventKind as K;
  match (prev, next) {
    (_, K::Remove) => K::Remove,
    (_, K::RemoveDir) => K::RemoveDir,
    (_, K::CreateDir) => K::CreateDir,
    (K::Remove | K::RemoveDir | K::CreateDir, K::Modify | K::Any) => prev,
    (_, K::Create) | (K::Create, K::Modify | K::Any) => K::Create,
    (K::Any, o) => o,
    (_, K::Modify | K::Any) => K::Modify,
  }
}
fn notify_err_code(kind: &notify::ErrorKind) -> FsErrorCode {
  match kind {
    notify::ErrorKind::PathNotFound => FsErrorCode::NotFound,
    notify::ErrorKind::MaxFilesWatch => FsErrorCode::Busy,
    notify::ErrorKind::Io(e) => classify_io(e, Op::Other),
    _ => FsErrorCode::Unknown,
  }
}
fn notify_err(err: notify::Error, url: &Url) -> FsError {
  fserr(notify_err_code(&err.kind), url, err.to_string()).with_cause(err)
}
fn emit_one(w: &Watcher, p: &Path, kind: WatchEventKind) {
  let _ = path_url(p, kind.is_dir()).or_else(|_| Url::from_file_path(p)).map(|url| w.emit_event(WatchEvent { url, kind }));
}
fn stat_path(conf: Option<&ConfinedRoot>, path: &Path, url: &Url) -> (Option<(bool, bool, bool)>, bool) {
  let meta = conf.map_or_else(|| std::fs::symlink_metadata(path).ok().map(|m| (m.is_file(), m.is_dir(), m.file_type().is_symlink())), |cs| cs.symlink_meta(path, url));
  let is_dir = meta.is_some_and(|(_, d, s)| d || (s && conf.map_or_else(|| std::fs::metadata(path).is_ok_and(|m| m.is_dir()), |cs| cs.follow_is_dir(path, url))));
  (meta, is_dir)
}

enum HubMsg {
  Ev(notify::Result<Event>),
  Overflow,
  Wake,
}
struct GenQueue<T> {
  queue: VecDeque<T>,
  next_seq: u64,
}
impl<T> Default for GenQueue<T> {
  fn default() -> Self {
    Self { queue: VecDeque::new(), next_seq: 0 }
  }
}
impl<T> GenQueue<T> {
  fn next_seq(&mut self) -> u64 {
    self.next_seq = self.next_seq.wrapping_add(1);
    self.next_seq
  }
  fn maybe_compact(&mut self, live_len: usize, mut is_live: impl FnMut(&T) -> bool) {
    if self.queue.len() > live_len * 2 + 256 {
      self.queue.retain(|item| is_live(item));
    }
  }
}

#[derive(Default)]
struct KnownDirs {
  cap: usize,
  entries: BTreeMap<PathBuf, u64>,
  gq: GenQueue<(u64, PathBuf)>,
}
impl KnownDirs {
  fn maybe_compact(&mut self) {
    self.gq.maybe_compact(self.entries.len(), |(seq, p)| self.entries.get(p) == Some(seq));
  }
  fn insert(&mut self, p: PathBuf) -> bool {
    if self.cap == 0 {
      return false;
    }
    let seq = self.gq.next_seq();
    let is_new = if let Some(cur) = self.entries.get_mut(&p) {
      *cur = seq;
      false
    } else {
      while self.entries.len() >= self.cap {
        let Some((old_seq, old_p)) = self.gq.queue.pop_front() else { break };
        (self.entries.get(&old_p) == Some(&old_seq)).then(|| self.entries.remove(&old_p));
      }
      self.entries.insert(p.clone(), seq);
      true
    };
    self.gq.queue.push_back((seq, p));
    self.maybe_compact();
    is_new
  }
  fn remove_subtree(&mut self, prefix: &Path) -> Vec<PathBuf> {
    let keys: Vec<PathBuf> = self.entries.range::<Path, _>((Bound::Included(prefix), Bound::Unbounded)).take_while(|(k, _)| k.starts_with(prefix)).map(|(k, _)| k.clone()).collect();
    keys.iter().for_each(|k| _ = self.entries.remove(k));
    (!keys.is_empty()).then(|| self.maybe_compact());
    keys
  }
}

#[derive(Default)]
struct CanonDirCache {
  entries: BTreeMap<PathBuf, (PathBuf, u64)>,
  gq: GenQueue<(u64, PathBuf)>,
}
impl CanonDirCache {
  fn maybe_compact(&mut self) {
    self.gq.maybe_compact(self.entries.len(), |(seq, p)| self.entries.get(p).is_some_and(|&(_, cur)| cur == *seq));
  }
  fn clear(&mut self) {
    if !self.entries.is_empty() {
      self.entries.clear();
      self.gq.queue.clear();
    }
  }
  fn remove_subtree(&mut self, prefix: &Path) {
    if self.entries.is_empty() {
      return;
    }
    let keys: Vec<PathBuf> = self.entries.range::<Path, _>((Bound::Included(prefix), Bound::Unbounded)).take_while(|(k, _)| k.starts_with(prefix)).map(|(k, _)| k.clone()).collect();
    if !keys.is_empty() {
      keys.iter().for_each(|k| _ = self.entries.remove(k));
      self.maybe_compact();
    }
  }
  fn resolve_dir(&mut self, dir: &Path) -> Option<PathBuf> {
    if let Some((canon, _)) = self.entries.get(dir) {
      return Some(canon.clone());
    }
    let canon = std::fs::canonicalize(dir).ok()?;
    let seq = self.gq.next_seq();
    while self.entries.len() >= MAX_CANON_CACHE {
      let Some((old_seq, old_p)) = self.gq.queue.pop_front() else { break };
      if self.entries.get(&old_p).is_some_and(|&(_, cur)| cur == old_seq) {
        self.entries.remove(&old_p);
      }
    }
    let key = dir.to_path_buf();
    self.entries.insert(key.clone(), (canon.clone(), seq));
    self.gq.queue.push_back((seq, key));
    self.maybe_compact();
    Some(canon)
  }
  fn join_parent(&mut self, p: &Path) -> PathBuf {
    p.parent().and_then(|par| self.resolve_dir(par)).zip(p.file_name()).map_or_else(|| p.to_path_buf(), |(par, n)| par.join(n))
  }
  fn resolve_unconfined(&mut self, p: &Path, is_dir: bool, is_symlink: bool) -> PathBuf {
    if is_symlink {
      self.remove_subtree(p);
      std::fs::canonicalize(p).unwrap_or_else(|_| self.join_parent(p))
    } else if is_dir {
      self.resolve_dir(p).unwrap_or_else(|| self.join_parent(p))
    } else {
      self.join_parent(p)
    }
  }
}

#[derive(Default)]
struct DebounceQueue {
  pending: FastHashMap<PathBuf, (WatchEventKind, u64)>,
  gq: GenQueue<(Instant, PathBuf, u64)>,
}
impl DebounceQueue {
  fn push(&mut self, w: &Watcher, path: PathBuf, kind: WatchEventKind, now: Instant, debounce: Duration) {
    if debounce.is_zero() || (self.pending.len() >= MAX_DEBOUNCE_PENDING && !self.pending.contains_key(&path)) {
      return emit_one(w, &path, kind);
    }
    let seq = self.gq.next_seq();
    if let Some((pk, pg)) = self.pending.get_mut(&path) {
      (*pk, *pg) = (merge_event_kind(*pk, kind), seq);
    } else {
      self.pending.insert(path.clone(), (kind, seq));
    }
    self.gq.queue.push_back((now + debounce, path, seq));
    self.gq.maybe_compact(self.pending.len(), |(_, p, s)| self.pending.get(p).is_some_and(|&(_, cur)| cur == *s));
  }
  fn next_due(&mut self) -> Option<Instant> {
    while let Some(&(d, ref p, seq)) = self.gq.queue.front() {
      if self.pending.get(p).is_some_and(|&(_, cur)| cur == seq) {
        return Some(d);
      }
      self.gq.queue.pop_front();
    }
    None
  }
  fn flush_due(&mut self, w: &Watcher, now: Instant) {
    while self.gq.queue.front().is_some_and(|(due, _, _)| *due <= now) {
      let Some((_, p, seq)) = self.gq.queue.pop_front() else { break };
      if self.pending.get(&p).is_some_and(|&(_, cur)| cur == seq)
        && let Some((k, _)) = self.pending.remove(&p)
      {
        emit_one(w, &p, k);
      }
    }
  }
}

struct Subscriber {
  id: u64,
  hub_epoch: u64,
  hub_released: Arc<AtomicBool>,
  quota_slot: Option<Arc<WatcherQuotaSlot>>,
  root: PathBuf,
  is_file: bool,
  recursive: bool,
  target_file: Option<OsString>,
  filter: Option<CompiledWatchFilter>,
  conf: Option<ConfinedRoot>,
  debounce: Duration,
  deb: DebounceQueue,
  scheduled_due: Option<Instant>,
  known_dirs: KnownDirs,
  pending_seed: VecDeque<(PathBuf, usize)>,
  weak: Weak<Watcher>,
  last_refresh_gen: u64,
  last_refresh_ok: bool,
}
impl Drop for Subscriber {
  fn drop(&mut self) {
    if let Some(q) = self.quota_slot.take() {
      q.release();
    }
  }
}
struct DispatchCtx<'a> {
  kind: EventKind,
  both_dst: Option<&'a Path>,
  batch_gen: u64,
  now: Instant,
  shutdown: &'a AtomicBool,
}
impl Subscriber {
  fn os_recursive(&self) -> bool {
    !self.is_file && self.recursive
  }
  fn alive(&self) -> Option<Arc<Watcher>> {
    (!self.hub_released.load(Ordering::Acquire)).then(|| self.weak.upgrade().filter(|w| !w.is_closed())).flatten()
  }
  fn filter_ok(&self, cand: &Path, is_dir: Option<bool>) -> bool {
    self.is_file
      || self.filter.as_ref().is_none_or(|f| {
        cand.strip_prefix(&self.root).ok().and_then(Path::to_str).is_some_and(|s| {
          let rel = if cfg!(windows) && s.contains('\\') { Cow::Owned(s.replace('\\', "/")) } else { Cow::Borrowed(s) };
          rel.is_empty() || is_dir.map_or_else(|| f.may_match(&rel), |d| f.matches(&rel, d))
        })
      })
  }
  fn queue_seed(&mut self, start: PathBuf, start_depth: usize) {
    if !self.is_file {
      self.pending_seed.push_back((start, start_depth));
    }
  }
  fn has_pending_seed(&self) -> bool {
    !self.pending_seed.is_empty()
  }
  fn seed_dir(&mut self, w: &Watcher, dir: &Path, shutdown: &AtomicBool) -> bool {
    let depth = dir.strip_prefix(&self.root).map_or(0, |r| r.components().count());
    self.queue_seed(dir.to_path_buf(), depth);
    self.seed_slice(w, shutdown, SEED_SLICE_DIRS)
  }
  fn seed_slice(&mut self, w: &Watcher, shutdown: &AtomicBool, budget: usize) -> bool {
    let max_depth = if self.recursive { MAX_SEED_DEPTH } else { 1 };
    let mut visited = 0usize;
    while visited < budget {
      let Some((dir, depth)) = self.pending_seed.pop_front() else { break };
      if shutdown.load(Ordering::Acquire) || w.is_closed() || self.hub_released.load(Ordering::Acquire) || self.known_dirs.entries.len() >= MAX_KNOWN_DIRS {
        self.pending_seed.clear();
        break;
      }
      if depth >= max_depth {
        continue;
      }
      visited += 1;
      let subdirs: Vec<PathBuf> = if let Some(cs) = self.conf.as_ref() {
        match cs.read_dir(&dir, w.url()) {
          Ok(it) => it.collect(),
          Err(e) if matches!(e.code, FsErrorCode::NotFound | FsErrorCode::NotADirectory | FsErrorCode::PermissionDenied | FsErrorCode::InterceptDenied) => continue,
          Err(e) => {
            w.emit_error(e);
            continue;
          }
        }
      } else {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        rd.flatten().filter_map(|e| e.file_type().is_ok_and(|ft| !ft.is_symlink() && ft.is_dir()).then(|| e.path())).collect()
      };
      for p in subdirs {
        if shutdown.load(Ordering::Acquire) || w.is_closed() || self.hub_released.load(Ordering::Acquire) || self.known_dirs.entries.len() >= MAX_KNOWN_DIRS {
          self.pending_seed.clear();
          break;
        }
        (self.filter_ok(&p, None) && self.known_dirs.insert(p.clone()) && depth + 1 < max_depth).then(|| self.pending_seed.push_back((p, depth + 1)));
      }
    }
    !self.pending_seed.is_empty()
  }
  fn handle_path(&mut self, p: &Path, idx: usize, ctx: &DispatchCtx<'_>, canon_dirs: &mut CanonDirCache) -> Result<(Option<Instant>, bool), ()> {
    let Some(w) = self.alive() else { return Err(()) };
    if if self.is_file {
      p.parent() != Some(self.root.as_path()) || self.target_file.as_deref() != p.file_name()
    } else {
      p.file_name().and_then(OsStr::to_str).is_some_and(is_temporary_file)
        || !p.starts_with(&self.root)
        || (!self.recursive && p != self.root && p.parent() != Some(self.root.as_path()))
        || !self.filter_ok(p, None)
    } {
      return Ok((None, false));
    }
    if let Some(cs) = self.conf.as_mut() {
      if self.last_refresh_gen != ctx.batch_gen {
        self.last_refresh_gen = ctx.batch_gen;
        self.last_refresh_ok = cs.refresh(w.url()).is_ok();
      }
      if !self.last_refresh_ok {
        return Ok((None, false));
      }
    }
    let (meta, is_dir) = stat_path(self.conf.as_ref(), p, w.url());
    if meta.is_some_and(|(f, d, s)| !f && !d && !s) {
      return Ok((None, false));
    }
    let pol = w.policy().map(Arc::as_ref);
    let is_both_src = idx == 0 && matches!(ctx.kind, EventKind::Modify(MK::Name(RM::Both)));
    let both_dst_is_dir = is_both_src && ctx.both_dst.is_some_and(|dst| stat_path(self.conf.as_ref(), dst, w.url()).1);
    let kind = if is_both_src { EventKind::Modify(MK::Name(RM::From)) } else { ctx.kind };
    let was_dir = (!self.is_file && p == self.root) || self.known_dirs.entries.contains_key(p) || both_dst_is_dir || self.deb.pending.get(p).is_some_and(|&(k, _)| k == WatchEventKind::RemoveDir);
    let classified = classify_event_kind(&kind, meta.is_some(), is_dir, was_dir);
    let cp = match &self.conf {
      Some(cs) => cs.resolve_path_buf(p, w.url(), true).ok(),
      None => pol.is_some().then(|| canon_dirs.resolve_unconfined(p, is_dir, meta.is_some_and(|(_, _, s)| s))),
    };
    let perm_ok = pol.is_none_or(|po| path_url(cp.as_deref().unwrap_or(p), is_dir || classified == Some(WatchEventKind::RemoveDir)).is_ok_and(|u| po.permits(&u, FsPermissionSet::WATCH)));
    if (self.conf.is_some() && cp.is_none()) || !perm_ok {
      return Ok((None, false));
    }
    let mut needs_seed = false;
    if !self.is_file {
      match (is_both_src && both_dst_is_dir, is_dir) {
        (true, _) => {
          let removed = self.known_dirs.remove_subtree(p);
          if let Some(dst) = ctx.both_dst.filter(|d| d.starts_with(&self.root) && (self.recursive || d.parent() == Some(self.root.as_path())) && self.filter_ok(d, None)) {
            let is_new = self.known_dirs.insert(dst.to_path_buf());
            if self.recursive {
              for old in removed {
                if let Some(np) = old.strip_prefix(p).ok().filter(|r| !r.as_os_str().is_empty()).map(|rel| dst.join(rel)).filter(|np| self.filter_ok(np, None)) {
                  self.known_dirs.insert(np);
                }
              }
              if is_new && self.seed_dir(&w, dst, ctx.shutdown) {
                needs_seed = true;
              }
            }
          }
        }
        (false, true) => {
          if self.known_dirs.insert(p.to_path_buf()) && self.recursive && self.seed_dir(&w, p, ctx.shutdown) {
            needs_seed = true;
          }
        }
        (false, false) if classified == Some(WatchEventKind::RemoveDir) || meta.is_some() => _ = self.known_dirs.remove_subtree(p),
        _ => {}
      }
    }
    let mut next_due = None;
    if let Some(k) = classified.filter(|k| self.filter_ok(p, Some(is_dir || k.is_dir()))) {
      self.deb.push(&w, p.to_path_buf(), k, ctx.now, self.debounce);
      if let Some(d) = self.deb.next_due()
        && self.scheduled_due.is_none_or(|cur| d < cur)
      {
        self.scheduled_due = Some(d);
        next_due = Some(d);
      }
    }
    Ok((next_due, needs_seed))
  }
}

pub fn watch_path(watcher: &Arc<Watcher>, filename: PathBuf) -> FsResult<WatchDisposer> {
  watch_path_with_root(watcher, filename, None, None, None)
}

pub(in crate::local) fn watch_path_with_root(
  watcher: &Arc<Watcher>, filename: PathBuf, conf_root: Option<&Path>, roots: Option<&RootCache>, quota_slot: Option<Arc<WatcherQuotaSlot>>,
) -> FsResult<WatchDisposer> {
  let (u, map_io) = (watcher.url(), |e| io_err(e, watcher.url(), Op::Other));
  let pol_root = match (conf_root, watcher.policy()) {
    (None, Some(p)) => p.check_and_confinement_path(u, FsPermissionSet::WATCH).map_err(|()| denied(u, format!("policy denied watch() for {u}")))?,
    _ => None,
  };
  let effective_root = conf_root.or(pol_root.as_deref());
  let conf = effective_root.map(|rp| ConfinedRoot::open(rp, roots, u, Op::Other, false)).transpose()?;
  let resolved = if let Some(ref cs) = conf { cs.resolve_path_buf(&filename, u, false)? } else { filename };
  let st = stat_sync(&resolved, effective_root, roots, true, false, u)?;
  let is_file = st.entry_type == EntryType::File;
  crate::error::ensure(is_file || st.entry_type == EntryType::Directory, || FsError::not_supported(Some(u.clone()), "cannot watch non-regular path"))?;
  let (base_dir, target_file) =
    if is_file { (resolved.parent().ok_or_else(|| FsError::invalid_path(Some(u.clone()), "no parent"))?, resolved.file_name().map(OsStr::to_os_string)) } else { (resolved.as_path(), None) };
  let root = if conf.is_some() { base_dir.to_path_buf() } else { std::fs::canonicalize(base_dir).map_err(map_io)? };
  let (filter, debounce) = (watcher.options().filter.as_ref().map(CompiledWatchFilter::compile).transpose()?, Duration::from_millis(watcher.options().debounce_ms.unwrap_or(50)));
  let recursive = watcher.options().recursive;
  let known_dirs = KnownDirs { cap: if is_file { 0 } else { MAX_KNOWN_DIRS }, ..Default::default() };
  let sub = Subscriber {
    id: 0,
    hub_epoch: 0,
    hub_released: Arc::new(AtomicBool::new(false)),
    quota_slot,
    root,
    is_file,
    recursive,
    target_file,
    filter,
    conf,
    debounce,
    deb: DebounceQueue::default(),
    scheduled_due: None,
    known_dirs,
    pending_seed: VecDeque::new(),
    weak: Arc::downgrade(watcher),
    last_refresh_gen: 0,
    last_refresh_ok: true,
  };
  LocalWatchHub::register(sub, u)
}

mod hub;
mod os_watch;
use hub::LocalWatchHub;
pub use os_watch::set_max_os_watches;
