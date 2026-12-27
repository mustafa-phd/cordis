use super::{
  confinement::{ConfinedRoot, RootCache},
  io_util::{Op, classify_io, denied, io_err},
  ops::stat_sync,
};
use crate::{CompiledWatchFilter, EntryType, FsError, FsErrorCode, FsPermissionSet, FsResult, WatchDisposer, WatchEvent, WatchEventKind, Watcher, error::fserr, is_temporary_file};
use cordis_core::{FastMap as FastHashMap, lock::lock};
use notify::{
  Config, Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher as NotifyWatcher,
  event::{ModifyKind as MK, RemoveKind as RK, RenameMode as RM},
};
use std::{
  borrow::Cow,
  collections::{BTreeMap, VecDeque},
  ffi::{OsStr, OsString},
  path::{Path, PathBuf},
  sync::{
    Arc, Mutex, Weak,
    atomic::{AtomicBool, Ordering},
    mpsc::{self, RecvTimeoutError, TryRecvError, TrySendError},
  },
  time::{Duration, Instant},
};
use url::Url;

const MAX_DEBOUNCE_PENDING: usize = 16_384;
const MAX_KNOWN_DIRS: usize = 16_384;
const MAX_SEED_DEPTH: usize = 32;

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

enum Msg {
  Ev(notify::Result<Event>),
  Stop,
}
struct KnownDirs {
  cap: usize,
  entries: BTreeMap<PathBuf, u64>,
  order: VecDeque<(u64, PathBuf)>,
  next_seq: u64,
}
impl KnownDirs {
  fn maybe_compact(&mut self) {
    (self.order.len() > self.entries.len() * 2 + 256).then(|| self.order.retain(|(seq, p)| self.entries.get(p) == Some(seq)));
  }
  fn insert(&mut self, p: PathBuf) -> bool {
    if self.cap == 0 {
      return false;
    }
    self.next_seq = self.next_seq.wrapping_add(1);
    let seq = self.next_seq;
    let is_new = if let Some(cur) = self.entries.get_mut(&p) {
      *cur = seq;
      false
    } else {
      while self.entries.len() >= self.cap {
        let Some((old_seq, old_p)) = self.order.pop_front() else { break };
        (self.entries.get(&old_p) == Some(&old_seq)).then(|| self.entries.remove(&old_p));
      }
      self.entries.insert(p.clone(), seq);
      true
    };
    self.order.push_back((seq, p));
    self.maybe_compact();
    is_new
  }
  fn remove_subtree(&mut self, prefix: &Path) -> Vec<PathBuf> {
    let keys: Vec<PathBuf> = self.entries.range(prefix.to_path_buf()..).take_while(|(k, _)| k.starts_with(prefix)).map(|(k, _)| k.clone()).collect();
    keys.iter().for_each(|k| _ = self.entries.remove(k));
    (!keys.is_empty()).then(|| self.maybe_compact());
    keys
  }
}

struct Worker {
  root: PathBuf,
  is_file: bool,
  target_file: Option<OsString>,
  filter: Option<CompiledWatchFilter>,
  conf: Option<ConfinedRoot>,
  debounce: Duration,
  pending: FastHashMap<PathBuf, (WatchEventKind, u64)>,
  debounce_queue: VecDeque<(Instant, PathBuf, u64)>,
  next_gen: u64,
  known_dirs: KnownDirs,
  nw: Arc<Mutex<Option<RecommendedWatcher>>>,
  weak: Weak<Watcher>,
  stop: Arc<AtomicBool>,
}
impl Worker {
  fn alive(&self) -> Option<Arc<Watcher>> {
    self.weak.upgrade().filter(|w| !w.is_closed())
  }
  fn filter_ok(&self, cand: &Path, is_dir: Option<bool>) -> bool {
    self.is_file
      || self.filter.as_ref().is_none_or(|f| {
        cand.strip_prefix(&self.root).ok().and_then(Path::to_str).is_some_and(|s| {
          let rel = if cfg!(windows) && s.contains('\\') { Cow::Owned(s.replace('\\', "/")) } else { Cow::Borrowed(s) };
          !rel.is_empty() && is_dir.map_or_else(|| f.may_match(&rel), |d| f.matches(&rel, d))
        })
      })
  }
  fn push(&mut self, w: &Watcher, path: PathBuf, kind: WatchEventKind, now: Instant) {
    if self.debounce.is_zero() || (self.pending.len() >= MAX_DEBOUNCE_PENDING && !self.pending.contains_key(&path)) {
      return emit_one(w, &path, kind);
    }
    self.next_gen = self.next_gen.wrapping_add(1);
    let seq = self.next_gen;
    self.pending.entry(path.clone()).and_modify(|(pk, pg)| (*pk, *pg) = (merge_event_kind(*pk, kind), seq)).or_insert((kind, seq));
    self.debounce_queue.push_back((now + self.debounce, path, seq));
    (self.debounce_queue.len() > self.pending.len() * 2 + 256).then(|| self.debounce_queue.retain(|(_, p, s)| self.pending.get(p).is_some_and(|&(_, cur)| cur == *s)));
  }
  fn seed_from(&mut self, w: &Watcher, start: PathBuf, start_depth: usize) {
    let mut queue = VecDeque::from([(start, start_depth)]);
    while let Some((dir, depth)) = queue.pop_front() {
      if self.stop.load(Ordering::Acquire) || self.known_dirs.entries.len() >= MAX_KNOWN_DIRS || depth >= MAX_SEED_DEPTH {
        break;
      }
      let subdirs: Vec<PathBuf> = if let Some(cs) = self.conf.as_ref() {
        let Ok(it) = cs.read_dir(&dir, w.url()) else { continue };
        it.collect()
      } else {
        let Ok(rd) = std::fs::read_dir(&dir) else { continue };
        rd.flatten().filter_map(|e| e.file_type().is_ok_and(|ft| !ft.is_symlink() && ft.is_dir()).then(|| e.path())).collect()
      };
      for p in subdirs {
        if self.stop.load(Ordering::Acquire) || self.known_dirs.entries.len() >= MAX_KNOWN_DIRS {
          break;
        }
        (self.filter_ok(&p, None) && self.known_dirs.insert(p.clone()) && depth + 1 < MAX_SEED_DEPTH).then(|| queue.push_back((p, depth + 1)));
      }
    }
  }
  fn handle(&mut self, res: notify::Result<Event>, refresh_state: &mut Option<bool>, now: Instant) -> bool {
    let Some(w) = self.alive() else { return false };
    let ev = match res {
      Ok(ev) => ev,
      Err(e) => return (w.emit_error(notify_err(e, w.url())), true).1,
    };
    if map_event_kind(&ev.kind).is_none() {
      return true;
    }
    let pol = w.policy().map(Arc::as_ref);
    let both_dst = matches!(ev.kind, EventKind::Modify(MK::Name(RM::Both))).then(|| ev.paths.get(1).cloned()).flatten();
    for (idx, p) in ev.paths.into_iter().enumerate() {
      if self.stop.load(Ordering::Acquire) {
        return false;
      }
      let skip_name = if self.is_file {
        self.target_file.as_deref() != p.file_name()
      } else {
        p.file_name().and_then(OsStr::to_str).is_some_and(is_temporary_file) || !p.starts_with(&self.root) || !self.filter_ok(&p, None)
      };
      if skip_name {
        continue;
      }
      if let Some(cs) = self.conf.as_mut()
        && !*refresh_state.get_or_insert_with(|| cs.refresh(w.url()).is_ok())
      {
        return true;
      }
      let (meta, is_dir) = stat_path(self.conf.as_ref(), &p, w.url());
      if meta.is_some_and(|(f, d, s)| !f && !d && !s) {
        continue;
      }
      let is_both_src = idx == 0 && matches!(ev.kind, EventKind::Modify(MK::Name(RM::Both)));
      let both_dst_is_dir = is_both_src && both_dst.as_deref().is_some_and(|dst| stat_path(self.conf.as_ref(), dst, w.url()).1);
      let kind = if is_both_src { EventKind::Modify(MK::Name(RM::From)) } else { ev.kind };
      let was_dir = self.known_dirs.entries.contains_key(&p) || both_dst_is_dir || self.pending.get(&p).is_some_and(|&(k, _)| k == WatchEventKind::RemoveDir);
      let classified = classify_event_kind(&kind, meta.is_some(), is_dir, was_dir);
      let cp = match &self.conf {
        Some(cs) => cs.resolve_path_buf(&p, w.url(), true).ok(),
        None => pol
          .is_some()
          .then(|| std::fs::canonicalize(&p).unwrap_or_else(|_| p.parent().and_then(|par| std::fs::canonicalize(par).ok()).zip(p.file_name()).map_or_else(|| p.clone(), |(par, n)| par.join(n)))),
      };
      let perm_ok = pol.is_none_or(|po| path_url(cp.as_deref().unwrap_or(&p), is_dir || classified == Some(WatchEventKind::RemoveDir)).is_ok_and(|u| po.permits(&u, FsPermissionSet::WATCH)));
      if (self.conf.is_some() && cp.is_none()) || !perm_ok {
        continue;
      }
      if !self.is_file {
        if is_both_src && both_dst_is_dir {
          let removed = self.known_dirs.remove_subtree(&p);
          if let Some(dst) = both_dst.as_deref().filter(|d| d.starts_with(&self.root) && self.filter_ok(d, None)) {
            let is_new = self.known_dirs.insert(dst.to_path_buf());
            for old in removed {
              if let Some(rel) = old.strip_prefix(&p).ok().filter(|r| !r.as_os_str().is_empty()) {
                let np = dst.join(rel);
                self.filter_ok(&np, None).then(|| self.known_dirs.insert(np));
              }
            }
            is_new.then(|| self.seed_from(&w, dst.to_path_buf(), dst.strip_prefix(&self.root).map_or(0, |r| r.components().count())));
          }
        } else if is_dir {
          self.known_dirs.insert(p.clone()).then(|| self.seed_from(&w, p.clone(), p.strip_prefix(&self.root).map_or(0, |r| r.components().count())));
        } else if classified == Some(WatchEventKind::RemoveDir) || meta.is_some() {
          self.known_dirs.remove_subtree(&p);
        }
      }
      if let Some(k) = classified.filter(|k| self.filter_ok(&p, Some(is_dir || k.is_dir()))) {
        self.push(&w, p, k, now);
      }
    }
    true
  }
  fn run(mut self, rx: mpsc::Receiver<Msg>, overflow: Arc<AtomicBool>) {
    if !self.is_file
      && !self.stop.load(Ordering::Acquire)
      && let Some(w) = self.alive()
      && self.conf.as_mut().is_none_or(|cs| cs.refresh(w.url()).is_ok())
    {
      self.seed_from(&w, self.root.clone(), 0);
    }
    'outer: while !self.stop.load(Ordering::Acquire) {
      if overflow.swap(false, Ordering::AcqRel)
        && let Some(w) = self.alive()
      {
        w.emit_event(WatchEvent { url: w.url().clone(), kind: WatchEventKind::Any });
      }
      let due = loop {
        match self.debounce_queue.front() {
          Some((d, p, seq)) if self.pending.get(p).is_some_and(|&(_, cur)| cur == *seq) => break Some(*d),
          Some(_) => _ = self.debounce_queue.pop_front(),
          None => break None,
        }
      };
      let timeout = due.map_or(Duration::from_millis(50), |t| t.saturating_duration_since(Instant::now()).min(Duration::from_millis(50)));
      let mut first = match rx.recv_timeout(timeout) {
        Ok(Msg::Stop) | Err(RecvTimeoutError::Disconnected) => break,
        Ok(Msg::Ev(res)) => Some(res),
        Err(RecvTimeoutError::Timeout) => None,
      };
      let (mut refresh_state, batch_now) = (None, Instant::now());
      for _ in 0..256 {
        let Some(res) = first.take().or_else(|| match rx.try_recv() {
          Ok(Msg::Ev(r)) => Some(r),
          Ok(Msg::Stop) | Err(TryRecvError::Disconnected) => (self.stop.store(true, Ordering::Release), None).1,
          Err(TryRecvError::Empty) => None,
        }) else {
          break;
        };
        if self.stop.load(Ordering::Acquire) || !self.handle(res, &mut refresh_state, batch_now) {
          break 'outer;
        }
      }
      if !self.stop.load(Ordering::Acquire) && !self.pending.is_empty() {
        let Some(w) = self.alive() else { break };
        let now = Instant::now();
        while self.debounce_queue.front().is_some_and(|(due, _, _)| *due <= now) {
          let Some((_, p, seq)) = self.debounce_queue.pop_front() else { break };
          if self.pending.get(&p).is_some_and(|&(_, cur)| cur == seq)
            && let Some((k, _)) = self.pending.remove(&p)
          {
            emit_one(&w, &p, k);
          }
        }
      }
    }
    *lock(&self.nw) = None;
  }
}

pub fn watch_path(watcher: Arc<Watcher>, filename: PathBuf) -> FsResult<WatchDisposer> {
  watch_path_with_root(watcher, filename, None, None)
}

pub(super) fn watch_path_with_root(watcher: Arc<Watcher>, filename: PathBuf, conf_root: Option<&Path>, roots: Option<&RootCache>) -> FsResult<WatchDisposer> {
  let (u, map_io, map_n) = (watcher.url(), |e| io_err(e, watcher.url(), Op::Other), |e| notify_err(e, watcher.url()));
  let pol_root = conf_root
    .is_none()
    .then(|| watcher.policy().map(|p| p.check_and_confinement_path(u, FsPermissionSet::WATCH).map_err(|()| denied(u, format!("policy denied watch() for {u}")))).transpose())
    .transpose()?
    .flatten()
    .flatten();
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
  let ((tx, rx), overflow, stop) = (mpsc::sync_channel::<Msg>(4096), Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
  let (ctx, cov, cst) = (tx.clone(), Arc::clone(&overflow), Arc::clone(&stop));
  let mut nw = RecommendedWatcher::new(
    move |res| {
      if !cst.load(Ordering::Acquire) && matches!(ctx.try_send(Msg::Ev(res)), Err(TrySendError::Full(_))) {
        cov.store(true, Ordering::Release);
      }
    },
    Config::default().with_follow_symlinks(false),
  )
  .map_err(map_n)?;
  nw.watch(&root, if is_file { RecursiveMode::NonRecursive } else { RecursiveMode::Recursive }).map_err(map_n)?;
  let known_dirs = KnownDirs { cap: if is_file { 0 } else { MAX_KNOWN_DIRS }, entries: BTreeMap::new(), order: VecDeque::new(), next_seq: 0 };
  let nw_slot = Arc::new(Mutex::new(Some(nw)));
  let worker = Worker {
    root,
    is_file,
    target_file,
    filter,
    conf,
    debounce,
    pending: FastHashMap::default(),
    debounce_queue: VecDeque::new(),
    next_gen: 0,
    known_dirs,
    nw: Arc::clone(&nw_slot),
    weak: Arc::downgrade(&watcher),
    stop: Arc::clone(&stop),
  };
  std::thread::Builder::new().name("cordis-fs-watcher".into()).spawn(move || worker.run(rx, overflow)).map_err(map_io)?;
  watcher.emit_ready();
  Ok(Box::new(move || {
    stop.store(true, Ordering::Release);
    let _ = tx.try_send(Msg::Stop);
    *lock(&nw_slot) = None;
  }))
}
