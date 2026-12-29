use super::{
  confinement::{ConfinedRoot, RootCache},
  io_util::{Op, classify_io, denied, io_err},
  ops::stat_sync,
};
use crate::{CompiledWatchFilter, EntryType, FsError, FsErrorCode, FsPermissionSet, FsResult, WatchDisposer, WatchEvent, WatchEventKind, Watcher, error::fserr, is_temporary_file};
use cordis_core::{FastMap as FastHashMap, FastSet as FastHashSet, lock::lock};
use notify::{
  Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher as NotifyWatcher,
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
const MAX_SEED_DEPTH: usize = 32;
const HUB_CHANNEL_CAPACITY: usize = 4_096;
const MAX_OVERFLOW_PATHS: usize = 4_096;
const MAX_OVERFLOW_DIRS: usize = 1_024;

pub(super) struct WatcherQuotaSlot {
  counter: Arc<AtomicUsize>,
  released: AtomicBool,
}
impl WatcherQuotaSlot {
  pub(super) fn new(counter: Arc<AtomicUsize>) -> Self {
    Self { counter, released: AtomicBool::new(false) }
  }
  pub(super) fn release(&self) {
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
    (K::Create, K::Create | K::Modify | K::Any) => K::Create,
    (K::Any, o) => o,
    (_, K::Create) => K::Create,
    (_, K::Modify | K::Any) => K::Modify,
  }
}
fn notify_err(err: notify::Error, url: &Url) -> FsError {
  let code = match &err.kind {
    notify::ErrorKind::PathNotFound => FsErrorCode::NotFound,
    notify::ErrorKind::MaxFilesWatch => FsErrorCode::Busy,
    notify::ErrorKind::Io(e) => classify_io(e, Op::Other),
    _ => FsErrorCode::Unknown,
  };
  fserr(code, url, err.to_string()).with_cause(err)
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
  weak: Weak<Watcher>,
  last_refresh_gen: u64,
  last_refresh_ok: bool,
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
    self.weak.upgrade().filter(|w| !w.is_closed())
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
  fn seed_dir(&mut self, w: &Watcher, dir: &Path, shutdown: &AtomicBool) {
    self.seed_from(w, dir.to_path_buf(), dir.strip_prefix(&self.root).map_or(0, |r| r.components().count()), shutdown);
  }
  fn seed_from(&mut self, w: &Watcher, start: PathBuf, start_depth: usize, shutdown: &AtomicBool) {
    let max_depth = if self.recursive { MAX_SEED_DEPTH } else { 1 };
    let mut queue = VecDeque::from([(start, start_depth)]);
    while let Some((dir, depth)) = queue.pop_front() {
      if shutdown.load(Ordering::Acquire) || w.is_closed() || self.known_dirs.entries.len() >= MAX_KNOWN_DIRS || depth >= max_depth {
        break;
      }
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
        if shutdown.load(Ordering::Acquire) || w.is_closed() || self.known_dirs.entries.len() >= MAX_KNOWN_DIRS {
          break;
        }
        (self.filter_ok(&p, None) && self.known_dirs.insert(p.clone()) && depth + 1 < max_depth).then(|| queue.push_back((p, depth + 1)));
      }
    }
  }
  fn handle_path(&mut self, p: &Path, idx: usize, ctx: &DispatchCtx<'_>) -> Result<Option<Instant>, ()> {
    let Some(w) = self.alive() else { return Err(()) };
    if if self.is_file {
      p.parent() != Some(self.root.as_path()) || self.target_file.as_deref() != p.file_name()
    } else {
      p.file_name().and_then(OsStr::to_str).is_some_and(is_temporary_file)
        || !p.starts_with(&self.root)
        || (!self.recursive && p != self.root && p.parent() != Some(self.root.as_path()))
        || !self.filter_ok(p, None)
    } {
      return Ok(None);
    }
    if let Some(cs) = self.conf.as_mut() {
      if self.last_refresh_gen != ctx.batch_gen {
        self.last_refresh_gen = ctx.batch_gen;
        self.last_refresh_ok = cs.refresh(w.url()).is_ok();
      }
      if !self.last_refresh_ok {
        return Ok(None);
      }
    }
    let (meta, is_dir) = stat_path(self.conf.as_ref(), p, w.url());
    if meta.is_some_and(|(f, d, s)| !f && !d && !s) {
      return Ok(None);
    }
    let pol = w.policy().map(Arc::as_ref);
    let is_both_src = idx == 0 && matches!(ctx.kind, EventKind::Modify(MK::Name(RM::Both)));
    let both_dst_is_dir = is_both_src && ctx.both_dst.is_some_and(|dst| stat_path(self.conf.as_ref(), dst, w.url()).1);
    let kind = if is_both_src { EventKind::Modify(MK::Name(RM::From)) } else { ctx.kind };
    let was_dir = (!self.is_file && p == self.root) || self.known_dirs.entries.contains_key(p) || both_dst_is_dir || self.deb.pending.get(p).is_some_and(|&(k, _)| k == WatchEventKind::RemoveDir);
    let classified = classify_event_kind(&kind, meta.is_some(), is_dir, was_dir);
    let cp = match &self.conf {
      Some(cs) => cs.resolve_path_buf(p, w.url(), true).ok(),
      None => pol
        .is_some()
        .then(|| std::fs::canonicalize(p).unwrap_or_else(|_| p.parent().and_then(|par| std::fs::canonicalize(par).ok()).zip(p.file_name()).map_or_else(|| p.to_path_buf(), |(par, n)| par.join(n)))),
    };
    let perm_ok = pol.is_none_or(|po| path_url(cp.as_deref().unwrap_or(p), is_dir || classified == Some(WatchEventKind::RemoveDir)).is_ok_and(|u| po.permits(&u, FsPermissionSet::WATCH)));
    if (self.conf.is_some() && cp.is_none()) || !perm_ok {
      return Ok(None);
    }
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
              is_new.then(|| self.seed_dir(&w, dst, ctx.shutdown));
            }
          }
        }
        (false, true) => _ = (self.known_dirs.insert(p.to_path_buf()) && self.recursive).then(|| self.seed_dir(&w, p, ctx.shutdown)),
        (false, false) if classified == Some(WatchEventKind::RemoveDir) || meta.is_some() => _ = self.known_dirs.remove_subtree(p),
        _ => {}
      }
    }
    if let Some(k) = classified.filter(|k| self.filter_ok(p, Some(is_dir || k.is_dir()))) {
      self.deb.push(&w, p.to_path_buf(), k, ctx.now, self.debounce);
      if let Some(d) = self.deb.next_due()
        && self.scheduled_due.is_none_or(|cur| d < cur)
      {
        self.scheduled_due = Some(d);
        return Ok(Some(d));
      }
    }
    Ok(None)
  }
}

#[derive(Default)]
struct PathBucket {
  recursive: Vec<Subscriber>,
  direct: Vec<Subscriber>,
}
impl PathBucket {
  fn is_empty(&self) -> bool {
    self.recursive.is_empty() && self.direct.is_empty()
  }
  fn vec_mut(&mut self, recursive: bool) -> &mut Vec<Subscriber> {
    if recursive { &mut self.recursive } else { &mut self.direct }
  }
}
struct SubLoc {
  root: PathBuf,
  recursive: bool,
  idx: usize,
}
struct OsWatchRef {
  non_recursive: usize,
  recursive: usize,
}

struct HubWorker {
  nw: RecommendedWatcher,
  by_root: FastHashMap<PathBuf, PathBucket>,
  by_id: FastHashMap<u64, SubLoc>,
  os_watches: FastHashMap<PathBuf, OsWatchRef>,
  due_heap: BinaryHeap<Reverse<(Instant, u64)>>,
  shutdown: Arc<AtomicBool>,
  pending_registers: Arc<Mutex<Vec<Subscriber>>>,
  pending_removals: Arc<Mutex<Vec<u64>>>,
  batch_gen: u64,
}
impl HubWorker {
  fn new(nw: RecommendedWatcher, shutdown: Arc<AtomicBool>, pending_registers: Arc<Mutex<Vec<Subscriber>>>, pending_removals: Arc<Mutex<Vec<u64>>>) -> Self {
    Self {
      nw,
      by_root: FastHashMap::default(),
      by_id: FastHashMap::default(),
      os_watches: FastHashMap::default(),
      due_heap: BinaryHeap::new(),
      shutdown,
      pending_registers,
      pending_removals,
      batch_gen: 0,
    }
  }
  fn add_os_watch(&mut self, root: &Path, recursive: bool) -> notify::Result<()> {
    if let Some(rc) = self.os_watches.get_mut(root) {
      if recursive && rc.recursive == 0 {
        self.nw.watch(root, RecursiveMode::Recursive)?;
      }
      if recursive {
        rc.recursive += 1;
      } else {
        rc.non_recursive += 1;
      }
      return Ok(());
    }
    self.nw.watch(root, if recursive { RecursiveMode::Recursive } else { RecursiveMode::NonRecursive })?;
    self.os_watches.insert(root.to_path_buf(), OsWatchRef { non_recursive: usize::from(!recursive), recursive: usize::from(recursive) });
    Ok(())
  }
  fn reassert_descendant_watches(&mut self, root: &Path) {
    let descendants: Vec<(PathBuf, RecursiveMode)> = self
      .os_watches
      .iter()
      .filter(|(p, _)| p.as_path() != root && p.starts_with(root))
      .map(|(p, rc)| (p.clone(), if rc.recursive > 0 { RecursiveMode::Recursive } else { RecursiveMode::NonRecursive }))
      .collect();
    for (p, mode) in descendants {
      let _ = self.nw.watch(&p, mode);
    }
  }
  fn remove_os_watch(&mut self, root: &Path, recursive: bool) {
    enum Action {
      None,
      Unwatch,
      Downgrade,
    }
    let action = if let Some(rc) = self.os_watches.get_mut(root) {
      if recursive {
        let was_rec = rc.recursive > 0;
        rc.recursive = rc.recursive.saturating_sub(1);
        if rc.recursive == 0 && rc.non_recursive == 0 {
          Action::Unwatch
        } else if was_rec && rc.recursive == 0 && rc.non_recursive > 0 {
          Action::Downgrade
        } else {
          Action::None
        }
      } else {
        rc.non_recursive = rc.non_recursive.saturating_sub(1);
        if rc.recursive == 0 && rc.non_recursive == 0 { Action::Unwatch } else { Action::None }
      }
    } else {
      Action::None
    };
    match action {
      Action::None => {}
      Action::Unwatch => {
        self.os_watches.remove(root);
        let _ = self.nw.unwatch(root);
        if recursive {
          self.reassert_descendant_watches(root);
        }
      }
      Action::Downgrade => {
        #[cfg(target_os = "linux")]
        let res = {
          let r = self.nw.watch(root, RecursiveMode::NonRecursive);
          if r.is_ok()
            && let Ok(rd) = std::fs::read_dir(root)
          {
            for entry in rd.flatten() {
              if entry.file_type().is_ok_and(|ft| !ft.is_symlink() && ft.is_dir()) {
                let child = entry.path();
                if !self.os_watches.contains_key(&child) {
                  let _ = self.nw.unwatch(&child);
                }
              }
            }
          }
          r
        };
        #[cfg(not(target_os = "linux"))]
        let res = {
          let _ = self.nw.unwatch(root);
          self.nw.watch(root, RecursiveMode::NonRecursive)
        };
        if let Err(e) = res {
          self.os_watches.remove(root);
          let mut dead = Vec::new();
          if let Some(bucket) = self.by_root.get(root) {
            let msg = e.to_string();
            let code = match &e.kind {
              notify::ErrorKind::PathNotFound => FsErrorCode::NotFound,
              notify::ErrorKind::MaxFilesWatch => FsErrorCode::Busy,
              notify::ErrorKind::Io(io) => classify_io(io, Op::Other),
              _ => FsErrorCode::Unknown,
            };
            for sub in bucket.direct.iter().chain(bucket.recursive.iter()) {
              if let Some(w) = sub.alive() {
                w.emit_error(fserr(code, w.url(), msg.clone()));
              } else {
                dead.push(sub.id);
              }
            }
          }
          for id in dead {
            self.remove_subscriber(id);
          }
        }
        self.reassert_descendant_watches(root);
      }
    }
  }
  fn remove_subscriber(&mut self, id: u64) {
    let Some(loc) = self.by_id.remove(&id) else { return };
    if let Some(bucket) = self.by_root.get_mut(&loc.root) {
      let subs = bucket.vec_mut(loc.recursive);
      if loc.idx < subs.len() {
        let removed = subs.swap_remove(loc.idx);
        if let Some(q) = removed.quota_slot {
          q.release();
        }
        if let Some(moved) = subs.get(loc.idx)
          && let Some(moved_loc) = self.by_id.get_mut(&moved.id)
        {
          moved_loc.idx = loc.idx;
        }
      }
      if bucket.is_empty() {
        self.by_root.remove(&loc.root);
      }
    }
    self.remove_os_watch(&loc.root, loc.recursive);
  }
  fn drain_control(&mut self) {
    let regs = std::mem::take(&mut *lock(&self.pending_registers));
    for mut sub in regs {
      if self.shutdown.load(Ordering::Acquire) {
        if let Some(q) = sub.quota_slot.take() {
          q.release();
        }
        break;
      }
      let Some(w) = sub.alive() else {
        if let Some(q) = sub.quota_slot.take() {
          q.release();
        }
        LocalWatchHub::release_active(sub.hub_epoch, &sub.hub_released);
        continue;
      };
      let os_rec = sub.os_recursive();
      if let Err(e) = self.add_os_watch(&sub.root, os_rec) {
        if let Some(q) = sub.quota_slot.take() {
          q.release();
        }
        w.emit_error(notify_err(e, w.url()));
        LocalWatchHub::release_active(sub.hub_epoch, &sub.hub_released);
        continue;
      }
      if !sub.is_file && sub.conf.as_mut().is_none_or(|cs| cs.refresh(w.url()).is_ok()) {
        sub.seed_from(&w, sub.root.clone(), 0, &self.shutdown);
      }
      if self.shutdown.load(Ordering::Acquire) || w.is_closed() {
        if let Some(q) = sub.quota_slot.take() {
          q.release();
        }
        self.remove_os_watch(&sub.root, os_rec);
        LocalWatchHub::release_active(sub.hub_epoch, &sub.hub_released);
        continue;
      }
      let (id, root) = (sub.id, sub.root.clone());
      let bucket = self.by_root.entry(root.clone()).or_default();
      let subs = bucket.vec_mut(os_rec);
      let idx = subs.len();
      subs.push(sub);
      self.by_id.insert(id, SubLoc { root, recursive: os_rec, idx });
      w.emit_ready();
    }
    let rems = std::mem::take(&mut *lock(&self.pending_removals));
    for id in rems {
      self.remove_subscriber(id);
    }
  }
  fn visit_matching_path(&self, p: &Path, start_depth: usize, seen: &mut FastHashSet<u64>, dead: &mut Vec<u64>, mut f: impl FnMut(&Watcher)) {
    let mut cur: Option<&Path> = Some(p);
    let mut depth = start_depth;
    while let Some(anc) = cur {
      if let Some(bucket) = self.by_root.get(anc) {
        if depth <= 1 {
          for sub in &bucket.direct {
            if sub.is_file && start_depth == 0 && p != sub.root && (p.parent() != Some(sub.root.as_path()) || sub.target_file.as_deref() != p.file_name()) {
              continue;
            }
            if seen.insert(sub.id) {
              if let Some(w) = sub.alive() {
                f(&w);
              } else {
                dead.push(sub.id);
              }
            }
          }
        }
        for sub in &bucket.recursive {
          if seen.insert(sub.id) {
            if let Some(w) = sub.alive() {
              f(&w);
            } else {
              dead.push(sub.id);
            }
          }
        }
      }
      cur = anc.parent();
      depth += 1;
    }
  }
  fn emit_any_global(&mut self) {
    let mut dead = Vec::new();
    for bucket in self.by_root.values() {
      for sub in bucket.recursive.iter().chain(bucket.direct.iter()) {
        if let Some(w) = sub.alive() {
          w.emit_event(WatchEvent { url: w.url().clone(), kind: WatchEventKind::Any });
        } else {
          dead.push(sub.id);
        }
      }
    }
    for id in dead {
      self.remove_subscriber(id);
    }
  }
  fn emit_any_for_paths(&mut self, paths: &[PathBuf]) {
    if paths.is_empty() {
      return self.emit_any_global();
    }
    let (mut seen, mut dead) = (FastHashSet::default(), Vec::new());
    for p in paths {
      self.visit_matching_path(p, 0, &mut seen, &mut dead, |w| {
        w.emit_event(WatchEvent { url: w.url().clone(), kind: WatchEventKind::Any });
      });
    }
    for id in dead {
      self.remove_subscriber(id);
    }
  }
  fn emit_overflow(&mut self, state: OverflowState) {
    if state.global {
      return self.emit_any_global();
    }
    let (mut seen, mut dead) = (FastHashSet::default(), Vec::new());
    for p in &state.paths {
      self.visit_matching_path(p, 0, &mut seen, &mut dead, |w| {
        w.emit_event(WatchEvent { url: w.url().clone(), kind: WatchEventKind::Any });
      });
    }
    for d in &state.collapsed_dirs {
      self.visit_matching_path(d, 1, &mut seen, &mut dead, |w| {
        w.emit_event(WatchEvent { url: w.url().clone(), kind: WatchEventKind::Any });
      });
    }
    for id in dead {
      self.remove_subscriber(id);
    }
  }
  fn next_due(&mut self) -> Option<Instant> {
    while let Some(&Reverse((due, id))) = self.due_heap.peek() {
      let Some(loc) = self.by_id.get(&id) else {
        self.due_heap.pop();
        continue;
      };
      let Some(sub) = self.by_root.get_mut(&loc.root).and_then(|b| b.vec_mut(loc.recursive).get_mut(loc.idx)) else {
        self.due_heap.pop();
        continue;
      };
      match sub.deb.next_due() {
        Some(actual) if actual == due => return Some(due),
        Some(actual) => {
          self.due_heap.pop();
          sub.scheduled_due = Some(actual);
          self.due_heap.push(Reverse((actual, id)));
        }
        None => {
          self.due_heap.pop();
          sub.scheduled_due = None;
        }
      }
    }
    None
  }
  fn flush_due(&mut self, now: Instant) {
    let mut dead = Vec::new();
    while let Some(&Reverse((due, id))) = self.due_heap.peek() {
      if due > now {
        break;
      }
      self.due_heap.pop();
      let Some(loc) = self.by_id.get(&id) else { continue };
      let Some(sub) = self.by_root.get_mut(&loc.root).and_then(|b| b.vec_mut(loc.recursive).get_mut(loc.idx)) else { continue };
      let Some(w) = sub.alive() else {
        dead.push(id);
        continue;
      };
      sub.deb.flush_due(&w, now);
      sub.scheduled_due = sub.deb.next_due();
      if let Some(next_d) = sub.scheduled_due {
        self.due_heap.push(Reverse((next_d, id)));
      }
    }
    for id in dead {
      self.remove_subscriber(id);
    }
  }
  fn handle(&mut self, res: notify::Result<Event>, now: Instant) {
    let ev = match res {
      Ok(ev) => ev,
      Err(e) => {
        let mut dead = Vec::new();
        let msg = e.to_string();
        let code = match &e.kind {
          notify::ErrorKind::PathNotFound => FsErrorCode::NotFound,
          notify::ErrorKind::MaxFilesWatch => FsErrorCode::Busy,
          notify::ErrorKind::Io(io) => classify_io(io, Op::Other),
          _ => FsErrorCode::Unknown,
        };
        if e.paths.is_empty() {
          for bucket in self.by_root.values() {
            for sub in bucket.recursive.iter().chain(bucket.direct.iter()) {
              if let Some(w) = sub.alive() {
                w.emit_error(fserr(code, w.url(), msg.clone()));
              } else {
                dead.push(sub.id);
              }
            }
          }
        } else {
          let mut seen = FastHashSet::default();
          for p in &e.paths {
            self.visit_matching_path(p, 0, &mut seen, &mut dead, |w| {
              w.emit_error(fserr(code, w.url(), msg.clone()));
            });
          }
        }
        for id in dead {
          self.remove_subscriber(id);
        }
        return;
      }
    };
    if ev.need_rescan() {
      self.emit_any_for_paths(&ev.paths);
    }
    if map_event_kind(&ev.kind).is_none() {
      return;
    }
    let both_dst = matches!(ev.kind, EventKind::Modify(MK::Name(RM::Both))).then(|| ev.paths.get(1).cloned()).flatten();
    let ctx = DispatchCtx { kind: ev.kind, both_dst: both_dst.as_deref(), batch_gen: self.batch_gen, now, shutdown: &self.shutdown };
    let mut dead = Vec::new();
    let mut new_dues = Vec::new();
    for (idx, p) in ev.paths.iter().enumerate() {
      let mut cur: Option<&Path> = Some(p.as_path());
      let mut depth = 0usize;
      while let Some(anc) = cur {
        if let Some(bucket) = self.by_root.get_mut(anc) {
          if depth <= 1 {
            for sub in &mut bucket.direct {
              if self.shutdown.load(Ordering::Acquire) {
                return;
              }
              match sub.handle_path(p, idx, &ctx) {
                Ok(Some(due)) => new_dues.push((due, sub.id)),
                Ok(None) => {}
                Err(()) => dead.push(sub.id),
              }
            }
          }
          for sub in &mut bucket.recursive {
            if self.shutdown.load(Ordering::Acquire) {
              return;
            }
            match sub.handle_path(p, idx, &ctx) {
              Ok(Some(due)) => new_dues.push((due, sub.id)),
              Ok(None) => {}
              Err(()) => dead.push(sub.id),
            }
          }
        }
        cur = anc.parent();
        depth += 1;
      }
    }
    for (due, id) in new_dues {
      self.due_heap.push(Reverse((due, id)));
    }
    for id in dead {
      self.remove_subscriber(id);
    }
  }
  fn run(mut self, rx: mpsc::Receiver<HubMsg>, overflow_flag: Arc<AtomicBool>, overflow_state: Arc<Mutex<OverflowState>>) {
    'outer: while !self.shutdown.load(Ordering::Acquire) {
      self.drain_control();
      if self.shutdown.load(Ordering::Acquire) {
        break;
      }
      if overflow_flag.swap(false, Ordering::AcqRel) {
        let state = std::mem::take(&mut *lock(&overflow_state));
        self.emit_overflow(state);
      }
      let mut first = match self.next_due() {
        None => match rx.recv() {
          Err(_) => break,
          Ok(HubMsg::Ev(res)) => Some(res),
          Ok(HubMsg::Overflow | HubMsg::Wake) => None,
        },
        Some(due) => match rx.recv_timeout(due.saturating_duration_since(Instant::now())) {
          Err(RecvTimeoutError::Disconnected) => break,
          Ok(HubMsg::Ev(res)) => Some(res),
          Ok(HubMsg::Overflow | HubMsg::Wake) | Err(RecvTimeoutError::Timeout) => None,
        },
      };
      if self.shutdown.load(Ordering::Acquire) {
        break;
      }
      self.drain_control();
      let batch_now = Instant::now();
      self.batch_gen = self.batch_gen.wrapping_add(1);
      for _ in 0..256 {
        let Some(res) = first.take().or_else(|| match rx.try_recv() {
          Ok(HubMsg::Ev(r)) => Some(r),
          Ok(HubMsg::Overflow | HubMsg::Wake) => None,
          Err(TryRecvError::Disconnected) => (self.shutdown.store(true, Ordering::Release), None).1,
          Err(TryRecvError::Empty) => None,
        }) else {
          break;
        };
        if self.shutdown.load(Ordering::Acquire) {
          break 'outer;
        }
        self.handle(res, batch_now);
      }
      if !self.shutdown.load(Ordering::Acquire) {
        self.flush_due(Instant::now());
      }
    }
  }
}

struct HubState {
  epoch: u64,
  active: usize,
  next_id: u64,
  tx: mpsc::SyncSender<HubMsg>,
  shutdown: Arc<AtomicBool>,
  pending_registers: Arc<Mutex<Vec<Subscriber>>>,
  pending_removals: Arc<Mutex<Vec<u64>>>,
}
struct LocalWatchHub {
  next_epoch: u64,
  slot: Option<HubState>,
}
static HUB: Mutex<LocalWatchHub> = Mutex::new(LocalWatchHub { next_epoch: 1, slot: None });

impl LocalWatchHub {
  fn register(mut sub: Subscriber, url: &Url) -> FsResult<WatchDisposer> {
    let (map_io, map_n) = (|e| io_err(e, url, Op::Other), |e| notify_err(e, url));
    let hub_released = Arc::clone(&sub.hub_released);
    let (hub_epoch, id, tx) = {
      let mut hub = lock(&HUB);
      if hub.slot.is_none() {
        let (tx, rx) = mpsc::sync_channel::<HubMsg>(HUB_CHANNEL_CAPACITY);
        let overflow_flag = Arc::new(AtomicBool::new(false));
        let overflow_state = Arc::new(Mutex::new(OverflowState::default()));
        let shutdown = Arc::new(AtomicBool::new(false));
        let pending_registers = Arc::new(Mutex::new(Vec::new()));
        let pending_removals = Arc::new(Mutex::new(Vec::new()));
        let (ctx, cov_flag, cov_state, csh) = (tx.clone(), Arc::clone(&overflow_flag), Arc::clone(&overflow_state), Arc::clone(&shutdown));
        let nw = RecommendedWatcher::new(
          move |res| {
            if !csh.load(Ordering::Acquire)
              && let Err(TrySendError::Full(HubMsg::Ev(dropped))) = ctx.try_send(HubMsg::Ev(res))
            {
              lock(&cov_state).record(dropped);
              cov_flag.store(true, Ordering::Release);
              let _ = ctx.try_send(HubMsg::Overflow);
            }
          },
          Config::default().with_follow_symlinks(false),
        )
        .map_err(map_n)?;
        let worker = HubWorker::new(nw, Arc::clone(&shutdown), Arc::clone(&pending_registers), Arc::clone(&pending_removals));
        std::thread::Builder::new().name("cordis-fs-watcher".into()).spawn(move || worker.run(rx, overflow_flag, overflow_state)).map_err(map_io)?;
        let epoch = hub.next_epoch;
        hub.next_epoch = epoch.wrapping_add(1);
        hub.slot = Some(HubState { epoch, active: 0, next_id: 1, tx, shutdown, pending_registers, pending_removals });
      }
      let Some(slot) = hub.slot.as_mut() else {
        return Err(fserr(FsErrorCode::Unknown, url, "local watch hub unavailable"));
      };
      let id = slot.next_id;
      slot.next_id = id.wrapping_add(1);
      slot.active += 1;
      sub.id = id;
      sub.hub_epoch = slot.epoch;
      lock(&slot.pending_registers).push(sub);
      (slot.epoch, id, slot.tx.clone())
    };
    let _ = tx.try_send(HubMsg::Wake);
    Ok(Box::new(move || Self::unregister(hub_epoch, id, &hub_released)))
  }
  fn release_active(hub_epoch: u64, hub_released: &AtomicBool) {
    if hub_released.swap(true, Ordering::AcqRel) {
      return;
    }
    let mut hub = lock(&HUB);
    let Some(slot) = hub.slot.as_mut().filter(|s| s.epoch == hub_epoch) else { return };
    slot.active = slot.active.saturating_sub(1);
    if slot.active == 0 {
      slot.shutdown.store(true, Ordering::Release);
      hub.slot = None;
    }
  }
  fn unregister(hub_epoch: u64, id: u64, hub_released: &AtomicBool) {
    if hub_released.swap(true, Ordering::AcqRel) {
      return;
    }
    let mut hub = lock(&HUB);
    let Some(slot) = hub.slot.as_mut().filter(|s| s.epoch == hub_epoch) else { return };
    slot.active = slot.active.saturating_sub(1);
    let last = slot.active == 0;
    let tx = slot.tx.clone();
    if last {
      slot.shutdown.store(true, Ordering::Release);
      hub.slot = None;
    } else {
      lock(&slot.pending_removals).push(id);
    }
    drop(hub);
    let _ = tx.try_send(HubMsg::Wake);
  }
}

pub fn watch_path(watcher: Arc<Watcher>, filename: PathBuf) -> FsResult<WatchDisposer> {
  watch_path_with_root(watcher, filename, None, None, None)
}

pub(super) fn watch_path_with_root(
  watcher: Arc<Watcher>, filename: PathBuf, conf_root: Option<&Path>, roots: Option<&RootCache>, quota_slot: Option<Arc<WatcherQuotaSlot>>,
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
    weak: Arc::downgrade(&watcher),
    last_refresh_gen: 0,
    last_refresh_ok: true,
  };
  LocalWatchHub::register(sub, u)
}
