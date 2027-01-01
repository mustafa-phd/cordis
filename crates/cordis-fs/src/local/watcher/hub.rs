use super::os_watch::{OsWatchTable, PollWatchTable};
use super::*;

type PathBucket = crate::watcher::WatchBucket<Subscriber>;

struct SubLoc {
  root: PathBuf,
  recursive: bool,
  idx: usize,
}

fn matches_source(sub: &Subscriber, source: Option<EventSource>) -> bool {
  source.is_none_or(|s| sub.using_poll == (s == EventSource::Poll))
}

fn is_os_watch_limit_err(err: &notify::Error) -> bool {
  if matches!(err.kind, notify::ErrorKind::MaxFilesWatch) {
    return true;
  }
  #[cfg(unix)]
  if let notify::ErrorKind::Io(io_err) = &err.kind
    && let Some(raw) = io_err.raw_os_error()
  {
    let errno = rustix::io::Errno::from_raw_os_error(raw);
    return matches!(errno, rustix::io::Errno::MFILE | rustix::io::Errno::NFILE | rustix::io::Errno::NOSPC);
  }
  false
}

struct HubWorker {
  tx: mpsc::SyncSender<HubMsg>,
  overflow_flag: Arc<AtomicBool>,
  overflow_state: Arc<Mutex<OverflowState>>,
  os_watches: Option<OsWatchTable>,
  poll_watches: PollWatchTable,
  by_root: FastHashMap<PathBuf, PathBucket>,
  by_id: FastHashMap<u64, SubLoc>,
  due_heap: BinaryHeap<Reverse<(Instant, u64)>>,
  seeding_ids: VecDeque<u64>,
  canon_dirs: CanonDirCache,
  shutdown: Arc<AtomicBool>,
  pending_registers: Arc<Mutex<Vec<Subscriber>>>,
  pending_removals: Arc<Mutex<Vec<u64>>>,
  batch_gen: u64,
}

impl HubWorker {
  fn new(
    tx: mpsc::SyncSender<HubMsg>, overflow_flag: Arc<AtomicBool>, overflow_state: Arc<Mutex<OverflowState>>, poll_watches: PollWatchTable, shutdown: Arc<AtomicBool>,
    pending_registers: Arc<Mutex<Vec<Subscriber>>>, pending_removals: Arc<Mutex<Vec<u64>>>,
  ) -> Self {
    Self {
      tx,
      overflow_flag,
      overflow_state,
      os_watches: None,
      poll_watches,
      by_root: FastHashMap::default(),
      by_id: FastHashMap::default(),
      due_heap: BinaryHeap::new(),
      seeding_ids: VecDeque::new(),
      canon_dirs: CanonDirCache::default(),
      shutdown,
      pending_registers,
      pending_removals,
      batch_gen: 0,
    }
  }

  fn ensure_os_watches(&mut self) -> notify::Result<&mut OsWatchTable> {
    if self.os_watches.is_none() {
      let os = OsWatchTable::start(self.tx.clone(), Arc::clone(&self.overflow_flag), Arc::clone(&self.overflow_state), Arc::clone(&self.shutdown))?;
      self.os_watches = Some(os);
    }
    Ok(self.os_watches.as_mut().expect("os_watches initialized"))
  }

  fn remove_os_watch(&mut self, root: &Path, recursive: bool) {
    let Some(os) = self.os_watches.as_mut() else { return };
    if let Err(e) = os.remove(root, recursive) {
      let (code, msg) = (notify_err_code(&e.kind), e.to_string());
      let mut dead = Vec::new();
      if let Some(bucket) = self.by_root.get(root) {
        for sub in bucket.iter_all() {
          if sub.using_poll {
            continue;
          }
          if let Some(w) = sub.alive() {
            w.emit_error(fserr(code, w.url(), msg.clone()));
          } else {
            dead.push(sub.id);
          }
        }
      }
      self.prune_dead(dead);
    }
  }

  fn prune_dead(&mut self, dead: Vec<u64>) {
    for id in dead {
      self.remove_subscriber(id);
    }
  }

  fn broadcast_all(&mut self, source: Option<EventSource>, mut f: impl FnMut(&Watcher)) {
    let mut dead = Vec::new();
    for bucket in self.by_root.values() {
      for sub in bucket.iter_all() {
        if !matches_source(sub, source) {
          continue;
        }
        if let Some(w) = sub.alive() {
          f(&w);
        } else {
          dead.push(sub.id);
        }
      }
    }
    self.prune_dead(dead);
  }

  fn remove_subscriber(&mut self, id: u64) {
    let Some(loc) = self.by_id.remove(&id) else { return };
    let removed = if let Some(bucket) = self.by_root.get_mut(&loc.root) {
      let removed = bucket.swap_remove(loc.recursive, loc.idx, |moved, new_idx| {
        if let Some(moved_loc) = self.by_id.get_mut(&moved.id) {
          moved_loc.idx = new_idx;
        }
      });
      if bucket.is_empty() {
        self.by_root.remove(&loc.root);
      }
      removed
    } else {
      None
    };
    let (using_poll, poll_interval_ms, compare_contents) = if let Some(sub) = removed {
      let info = (sub.using_poll, sub.poll_interval_ms, sub.compare_contents);
      LocalWatchHub::release_active(sub.hub_epoch, &sub.hub_released);
      drop(sub);
      info
    } else {
      (false, None, false)
    };
    if using_poll {
      self.poll_watches.remove(&loc.root, loc.recursive, poll_interval_ms, compare_contents);
    } else {
      self.remove_os_watch(&loc.root, loc.recursive);
    }
  }

  fn step_seeding(&mut self) {
    let Some(id) = self.seeding_ids.pop_front() else { return };
    let Some(loc) = self.by_id.get(&id) else { return };
    let Some(sub) = self.by_root.get_mut(&loc.root).and_then(|b| b.vec_mut(loc.recursive).get_mut(loc.idx)) else {
      return;
    };
    let Some(w) = sub.alive() else {
      self.remove_subscriber(id);
      return;
    };
    if sub.seed_slice(&w, &self.shutdown, SEED_SLICE_DIRS) {
      self.seeding_ids.push_back(id);
    }
  }

  fn drain_control(&mut self) {
    let regs = std::mem::take(&mut *lock(&self.pending_registers));
    for mut sub in regs {
      if self.shutdown.load(Ordering::Acquire) {
        break;
      }
      let Some(w) = sub.alive() else {
        LocalWatchHub::release_active(sub.hub_epoch, &sub.hub_released);
        continue;
      };
      let os_rec = sub.os_recursive();
      let reg_res = match sub.mode {
        WatchMode::Poll => {
          sub.using_poll = true;
          self.poll_watches.add(&sub.root, os_rec, sub.poll_interval_ms, sub.compare_contents)
        }
        WatchMode::Native => self.ensure_os_watches().and_then(|os| os.add(&sub.root, os_rec)),
        WatchMode::Auto => match self.ensure_os_watches().and_then(|os| os.add(&sub.root, os_rec)) {
          Ok(()) => Ok(()),
          Err(e) if is_os_watch_limit_err(&e) => {
            sub.using_poll = true;
            self.poll_watches.add(&sub.root, os_rec, sub.poll_interval_ms, sub.compare_contents)
          }
          Err(e) => Err(e),
        },
      };
      if let Err(e) = reg_res {
        LocalWatchHub::release_active(sub.hub_epoch, &sub.hub_released);
        drop(sub);
        w.emit_error(notify_err(e, w.url()));
        continue;
      }
      if !sub.is_file && sub.conf.as_mut().is_none_or(|cs| cs.refresh(w.url()).is_ok()) {
        sub.queue_seed(sub.root.clone(), 0);
        sub.seed_slice(&w, &self.shutdown, SEED_SLICE_DIRS);
      }
      if self.shutdown.load(Ordering::Acquire) || w.is_closed() || sub.hub_released.load(Ordering::Acquire) {
        let (root, using_poll, poll_interval_ms, compare_contents) = (sub.root.clone(), sub.using_poll, sub.poll_interval_ms, sub.compare_contents);
        LocalWatchHub::release_active(sub.hub_epoch, &sub.hub_released);
        drop(sub);
        if using_poll {
          self.poll_watches.remove(&root, os_rec, poll_interval_ms, compare_contents);
        } else {
          self.remove_os_watch(&root, os_rec);
        }
        continue;
      }
      let (id, root, more_seed) = (sub.id, sub.root.clone(), sub.has_pending_seed());
      let idx = self.by_root.entry(root.clone()).or_default().push(os_rec, sub);
      self.by_id.insert(id, SubLoc { root, recursive: os_rec, idx });
      if more_seed {
        self.seeding_ids.push_back(id);
      }
      w.emit_ready();
    }
    let rems = std::mem::take(&mut *lock(&self.pending_removals));
    for id in rems {
      self.remove_subscriber(id);
    }
  }

  fn visit_matching_path(&self, p: &Path, start_depth: usize, source: Option<EventSource>, seen: &mut FastHashSet<u64>, dead: &mut Vec<u64>, mut f: impl FnMut(&Watcher)) {
    let mut visit = |sub: &Subscriber| {
      if !matches_source(sub, source) {
        return;
      }
      if seen.insert(sub.id) {
        if let Some(w) = sub.alive() {
          f(&w);
        } else {
          dead.push(sub.id);
        }
      }
    };
    let (mut cur, mut depth) = (Some(p), start_depth);
    while let Some(anc) = cur {
      if let Some(bucket) = self.by_root.get(anc) {
        if depth <= 1 {
          for sub in &bucket.direct {
            if !(sub.is_file && start_depth == 0 && p != sub.root && (p.parent() != Some(sub.root.as_path()) || sub.target_file.as_deref() != p.file_name())) {
              visit(sub);
            }
          }
        }
        bucket.recursive.iter().for_each(&mut visit);
      }
      cur = anc.parent();
      depth += 1;
    }
  }

  fn emit_any_global(&mut self, source: Option<EventSource>) {
    self.broadcast_all(source, |w| w.emit_event(WatchEvent { url: w.url().clone(), kind: WatchEventKind::Any, from_url: None }));
  }

  fn emit_any_paths<'a>(&mut self, source: Option<EventSource>, items: impl IntoIterator<Item = (&'a Path, usize)>) {
    let (mut seen, mut dead) = (FastHashSet::default(), Vec::new());
    for (p, depth) in items {
      self.visit_matching_path(p, depth, source, &mut seen, &mut dead, |w| w.emit_event(WatchEvent { url: w.url().clone(), kind: WatchEventKind::Any, from_url: None }));
    }
    self.prune_dead(dead);
  }

  fn emit_any_for_paths(&mut self, source: Option<EventSource>, paths: &[PathBuf]) {
    if paths.is_empty() {
      return self.emit_any_global(source);
    }
    self.emit_any_paths(source, paths.iter().map(|p| (p.as_path(), 0)));
  }

  fn emit_overflow(&mut self, state: &OverflowState) {
    self.canon_dirs.clear();
    if state.global {
      return self.emit_any_global(None);
    }
    self.emit_any_paths(None, state.paths.iter().map(|p| (p.as_path(), 0)).chain(state.collapsed_dirs.iter().map(|d| (d.as_path(), 1))));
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
    self.prune_dead(dead);
  }

  fn flush_nospc(&mut self) {
    let Some(os) = self.os_watches.as_mut() else { return };
    let paths = os.take_nospc_paths();
    if paths.is_empty() {
      return;
    }
    let (mut seen, mut dead, mut matched) = (FastHashSet::default(), Vec::new(), Vec::new());
    for p in &paths {
      let mut cur: Option<&Path> = Some(p.as_path());
      let mut depth = 0usize;
      while let Some(anc) = cur {
        if let Some(bucket) = self.by_root.get(anc) {
          let slices: [&[Subscriber]; 2] = if depth <= 1 { [&bucket.direct, &bucket.recursive] } else { [&[], &bucket.recursive] };
          for slice in slices {
            for sub in slice {
              if sub.using_poll || !seen.insert(sub.id) {
                continue;
              }
              if sub.alive().is_some() {
                matched.push((sub.id, p.clone()));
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
    for (id, p) in matched {
      let Some(loc) = self.by_id.get(&id) else { continue };
      let (root, os_rec, idx) = (loc.root.clone(), loc.recursive, loc.idx);
      let (w, mode, poll_interval_ms, compare_contents) = {
        let Some(sub) = self.by_root.get(&root).and_then(|b| (if os_rec { &b.recursive } else { &b.direct }).get(idx)) else { continue };
        let Some(w) = sub.alive() else {
          dead.push(id);
          continue;
        };
        if sub.using_poll {
          continue;
        }
        (w, sub.mode, sub.poll_interval_ms, sub.compare_contents)
      };
      if mode == WatchMode::Auto {
        match self.poll_watches.add(&root, os_rec, poll_interval_ms, compare_contents) {
          Ok(()) => {
            if let Some(sub) = self.by_root.get_mut(&root).and_then(|b| b.vec_mut(os_rec).get_mut(idx)) {
              sub.using_poll = true;
            }
            self.remove_os_watch(&root, os_rec);
            w.emit_event(WatchEvent { url: w.url().clone(), kind: WatchEventKind::Any, from_url: None });
          }
          Err(e) => w.emit_error(notify_err(e, w.url())),
        }
      } else {
        let msg = format!("inotify watch limit reached while watching {}", p.display());
        w.emit_error(fserr(FsErrorCode::Busy, w.url(), msg));
        w.emit_event(WatchEvent { url: w.url().clone(), kind: WatchEventKind::Any, from_url: None });
      }
    }
    self.prune_dead(dead);
  }

  fn handle(&mut self, source: EventSource, res: notify::Result<Event>, now: Instant) {
    let ev = match res {
      Ok(ev) => ev,
      Err(e) => {
        let (code, msg) = (notify_err_code(&e.kind), e.to_string());
        if e.paths.is_empty() {
          self.broadcast_all(Some(source), |w| w.emit_error(fserr(code, w.url(), msg.clone())));
        } else {
          let (mut seen, mut dead) = (FastHashSet::default(), Vec::new());
          for p in &e.paths {
            self.visit_matching_path(p, 0, Some(source), &mut seen, &mut dead, |w| {
              w.emit_error(fserr(code, w.url(), msg.clone()));
            });
          }
          self.prune_dead(dead);
        }
        return;
      }
    };
    if ev.need_rescan() {
      self.canon_dirs.clear();
      self.emit_any_for_paths(Some(source), &ev.paths);
    }
    if map_event_kind(&ev.kind).is_none() {
      return;
    }
    if source == EventSource::Native {
      if let Some(os) = self.os_watches.as_mut() {
        os.sync_linux_event(&ev);
      }
      self.flush_nospc();
    }
    if matches!(ev.kind, EventKind::Remove(_) | EventKind::Modify(MK::Name(_))) {
      for p in &ev.paths {
        self.canon_dirs.remove_subtree(p);
      }
    }
    type SubHandler<'a> = &'a mut dyn FnMut(&mut Subscriber, &mut CanonDirCache) -> Option<Result<(Option<Instant>, bool), ()>>;
    let ctx = DispatchCtx { kind: ev.kind, batch_gen: self.batch_gen, now, shutdown: &self.shutdown };
    let (mut dead, mut new_dues, mut new_seeds) = (Vec::new(), Vec::new(), Vec::new());
    let expect_poll = source == EventSource::Poll;
    let mut dispatch_ancestors = |p: &Path, handle: SubHandler<'_>| -> bool {
      let mut cur: Option<&Path> = Some(p);
      let mut depth = 0usize;
      while let Some(anc) = cur {
        if let Some(bucket) = self.by_root.get_mut(anc) {
          let slices: [&mut [Subscriber]; 2] = if depth <= 1 { [&mut bucket.direct, &mut bucket.recursive] } else { [&mut [], &mut bucket.recursive] };
          for slice in slices {
            for sub in slice {
              if self.shutdown.load(Ordering::Acquire) {
                return false;
              }
              if sub.using_poll != expect_poll {
                continue;
              }
              let Some(res) = handle(sub, &mut self.canon_dirs) else { continue };
              match res {
                Ok((due, needs_seed)) => {
                  if let Some(d) = due {
                    new_dues.push((d, sub.id));
                  }
                  if needs_seed {
                    new_seeds.push(sub.id);
                  }
                }
                Err(()) => dead.push(sub.id),
              }
            }
          }
        }
        cur = anc.parent();
        depth += 1;
      }
      true
    };
    if matches!(ev.kind, EventKind::Modify(MK::Name(RM::Both)))
      && let [src, dst, ..] = ev.paths.as_slice()
    {
      let mut seen = FastHashSet::default();
      for p in [src.as_path(), dst.as_path()] {
        if !dispatch_ancestors(p, &mut |sub, canon| seen.insert(sub.id).then(|| sub.handle_rename(src, dst, &ctx, canon))) {
          return;
        }
      }
    } else {
      for p in &ev.paths {
        if !dispatch_ancestors(p.as_path(), &mut |sub, canon| Some(sub.handle_path(p, &ctx, canon))) {
          return;
        }
      }
    }
    for (due, id) in new_dues {
      self.due_heap.push(Reverse((due, id)));
    }
    for id in new_seeds {
      self.seeding_ids.push_back(id);
    }
    self.prune_dead(dead);
  }

  fn run(mut self, rx: &mpsc::Receiver<HubMsg>, overflow_flag: &AtomicBool, overflow_state: &Mutex<OverflowState>) {
    'outer: while !self.shutdown.load(Ordering::Acquire) {
      self.drain_control();
      if self.shutdown.load(Ordering::Acquire) {
        break;
      }
      if overflow_flag.swap(false, Ordering::AcqRel) {
        let state = std::mem::take(&mut *lock(overflow_state));
        self.emit_overflow(&state);
        if self.shutdown.load(Ordering::Acquire) {
          break;
        }
      }
      let mut stepped_watch = 0usize;
      let has_pending_watch = self.os_watches.as_ref().is_some_and(OsWatchTable::has_pending_watch);
      let has_pending_unwatch = self.os_watches.as_ref().is_some_and(OsWatchTable::has_pending_unwatch);
      let mut first = if has_pending_watch || has_pending_unwatch || !self.seeding_ids.is_empty() {
        if has_pending_watch {
          if let Some(os) = self.os_watches.as_mut() {
            stepped_watch = os.step_watch(WATCH_SLICE_DIRS);
          }
          self.flush_nospc();
        } else if has_pending_unwatch {
          if let Some(os) = self.os_watches.as_mut() {
            os.step_unwatch(PRUNE_SLICE_DIRS);
          }
        } else {
          self.step_seeding();
        }
        match rx.try_recv() {
          Err(TryRecvError::Disconnected) => break,
          Ok(HubMsg::Ev(src, res)) => Some((src, res)),
          Ok(HubMsg::Overflow | HubMsg::Wake) | Err(TryRecvError::Empty) => None,
        }
      } else {
        match self.next_due() {
          None => match rx.recv() {
            Err(_) => break,
            Ok(HubMsg::Ev(src, res)) => Some((src, res)),
            Ok(HubMsg::Overflow | HubMsg::Wake) => None,
          },
          Some(due) => match rx.recv_timeout(due.saturating_duration_since(Instant::now())) {
            Err(RecvTimeoutError::Disconnected) => break,
            Ok(HubMsg::Ev(src, res)) => Some((src, res)),
            Ok(HubMsg::Overflow | HubMsg::Wake) | Err(RecvTimeoutError::Timeout) => None,
          },
        }
      };
      if self.shutdown.load(Ordering::Acquire) {
        break;
      }
      self.drain_control();
      let batch_now = Instant::now();
      self.batch_gen = self.batch_gen.wrapping_add(1);
      if let Some(os) = self.os_watches.as_mut() {
        os.reset_watch_budget(WATCH_SLICE_DIRS.saturating_sub(stepped_watch));
      }
      for _ in 0..256 {
        let Some((src, res)) = first.take().or_else(|| match rx.try_recv() {
          Ok(HubMsg::Ev(s, r)) => Some((s, r)),
          Ok(HubMsg::Overflow | HubMsg::Wake) | Err(TryRecvError::Empty) => None,
          Err(TryRecvError::Disconnected) => {
            self.shutdown.store(true, Ordering::Release);
            None
          }
        }) else {
          break;
        };
        if self.shutdown.load(Ordering::Acquire) {
          break 'outer;
        }
        self.handle(src, res, batch_now);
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

pub(super) struct LocalWatchHub {
  next_epoch: u64,
  slot: Option<HubState>,
}

static HUB: Mutex<LocalWatchHub> = Mutex::new(LocalWatchHub { next_epoch: 1, slot: None });

impl LocalWatchHub {
  pub(super) fn register(mut sub: Subscriber, url: &Url) -> FsResult<WatchDisposer> {
    let map_io = |e| io_err(e, url, Op::Other);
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
        let (ctx, cov_flag, cov_state) = (tx.clone(), Arc::clone(&overflow_flag), Arc::clone(&overflow_state));
        let (ptx, pov_flag, pov_state, psh) = (tx.clone(), Arc::clone(&overflow_flag), Arc::clone(&overflow_state), Arc::clone(&shutdown));
        let poll_watches = PollWatchTable::new(ptx, pov_flag, pov_state, psh);
        let worker = HubWorker::new(ctx, cov_flag, cov_state, poll_watches, Arc::clone(&shutdown), Arc::clone(&pending_registers), Arc::clone(&pending_removals));
        std::thread::Builder::new().name("cordis-fs-watcher".into()).spawn(move || worker.run(&rx, &overflow_flag, &overflow_state)).map_err(map_io)?;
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

  fn detach_active(hub_epoch: u64, remove_id: Option<u64>, hub_released: &AtomicBool) {
    if hub_released.swap(true, Ordering::AcqRel) {
      return;
    }
    let mut hub = lock(&HUB);
    let Some(slot) = hub.slot.as_mut().filter(|s| s.epoch == hub_epoch) else { return };
    slot.active = slot.active.saturating_sub(1);
    let tx = if slot.active == 0 {
      slot.shutdown.store(true, Ordering::Release);
      let tx = remove_id.map(|_| slot.tx.clone());
      hub.slot = None;
      tx
    } else if let Some(id) = remove_id {
      lock(&slot.pending_removals).push(id);
      Some(slot.tx.clone())
    } else {
      None
    };
    drop(hub);
    if let Some(tx) = tx {
      let _ = tx.try_send(HubMsg::Wake);
    }
  }

  fn release_active(hub_epoch: u64, hub_released: &AtomicBool) {
    Self::detach_active(hub_epoch, None, hub_released);
  }

  fn unregister(hub_epoch: u64, id: u64, hub_released: &AtomicBool) {
    Self::detach_active(hub_epoch, Some(id), hub_released);
  }
}
