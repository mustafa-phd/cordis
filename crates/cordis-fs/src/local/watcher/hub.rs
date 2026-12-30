use super::*;

type PathBucket = crate::watcher::WatchBucket<Subscriber>;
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
          let (code, msg) = (notify_err_code(&e.kind), e.to_string());
          let mut dead = Vec::new();
          if let Some(bucket) = self.by_root.get(root) {
            for sub in bucket.iter_all() {
              if let Some(w) = sub.alive() {
                w.emit_error(fserr(code, w.url(), msg.clone()));
              } else {
                dead.push(sub.id);
              }
            }
          }
          self.prune_dead(dead);
        }
        self.reassert_descendant_watches(root);
      }
    }
  }
  fn prune_dead(&mut self, dead: Vec<u64>) {
    for id in dead {
      self.remove_subscriber(id);
    }
  }
  fn broadcast_all(&mut self, mut f: impl FnMut(&Watcher)) {
    let mut dead = Vec::new();
    for bucket in self.by_root.values() {
      for sub in bucket.iter_all() {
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
    self.remove_os_watch(&loc.root, loc.recursive);
    if let Some(sub) = removed {
      LocalWatchHub::release_active(sub.hub_epoch, &sub.hub_released);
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
      if let Err(e) = self.add_os_watch(&sub.root, os_rec) {
        w.emit_error(notify_err(e, w.url()));
        LocalWatchHub::release_active(sub.hub_epoch, &sub.hub_released);
        continue;
      }
      if !sub.is_file && sub.conf.as_mut().is_none_or(|cs| cs.refresh(w.url()).is_ok()) {
        sub.seed_from(&w, sub.root.clone(), 0, &self.shutdown);
      }
      if self.shutdown.load(Ordering::Acquire) || w.is_closed() {
        self.remove_os_watch(&sub.root, os_rec);
        LocalWatchHub::release_active(sub.hub_epoch, &sub.hub_released);
        continue;
      }
      let (id, root) = (sub.id, sub.root.clone());
      let idx = self.by_root.entry(root.clone()).or_default().push(os_rec, sub);
      self.by_id.insert(id, SubLoc { root, recursive: os_rec, idx });
      w.emit_ready();
    }
    let rems = std::mem::take(&mut *lock(&self.pending_removals));
    for id in rems {
      self.remove_subscriber(id);
    }
  }
  fn visit_matching_path(&self, p: &Path, start_depth: usize, seen: &mut FastHashSet<u64>, dead: &mut Vec<u64>, mut f: impl FnMut(&Watcher)) {
    let mut visit = |sub: &Subscriber| {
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
  fn emit_any_global(&mut self) {
    self.broadcast_all(|w| w.emit_event(WatchEvent { url: w.url().clone(), kind: WatchEventKind::Any }));
  }
  fn emit_any_paths<'a>(&mut self, items: impl IntoIterator<Item = (&'a Path, usize)>) {
    let (mut seen, mut dead) = (FastHashSet::default(), Vec::new());
    for (p, depth) in items {
      self.visit_matching_path(p, depth, &mut seen, &mut dead, |w| w.emit_event(WatchEvent { url: w.url().clone(), kind: WatchEventKind::Any }));
    }
    self.prune_dead(dead);
  }
  fn emit_any_for_paths(&mut self, paths: &[PathBuf]) {
    if paths.is_empty() {
      return self.emit_any_global();
    }
    self.emit_any_paths(paths.iter().map(|p| (p.as_path(), 0)));
  }
  fn emit_overflow(&mut self, state: OverflowState) {
    if state.global {
      return self.emit_any_global();
    }
    self.emit_any_paths(state.paths.iter().map(|p| (p.as_path(), 0)).chain(state.collapsed_dirs.iter().map(|d| (d.as_path(), 1))));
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
  fn handle(&mut self, res: notify::Result<Event>, now: Instant) {
    let ev = match res {
      Ok(ev) => ev,
      Err(e) => {
        let (code, msg) = (notify_err_code(&e.kind), e.to_string());
        if e.paths.is_empty() {
          self.broadcast_all(|w| w.emit_error(fserr(code, w.url(), msg.clone())));
        } else {
          let (mut seen, mut dead) = (FastHashSet::default(), Vec::new());
          for p in &e.paths {
            self.visit_matching_path(p, 0, &mut seen, &mut dead, |w| {
              w.emit_error(fserr(code, w.url(), msg.clone()));
            });
          }
          self.prune_dead(dead);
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
        if self.shutdown.load(Ordering::Acquire) {
          break;
        }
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
pub(super) struct LocalWatchHub {
  next_epoch: u64,
  slot: Option<HubState>,
}
static HUB: Mutex<LocalWatchHub> = Mutex::new(LocalWatchHub { next_epoch: 1, slot: None });

impl LocalWatchHub {
  pub(super) fn register(mut sub: Subscriber, url: &Url) -> FsResult<WatchDisposer> {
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
