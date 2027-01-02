use super::{
  super::{EventSource, HubMsg, OverflowState},
  confined_poll::ConfinedPollSlot,
  send_hub_ev,
  watch_trie::{IntervalSet, RemoveAction, WatchRefSet, reassert_descendants},
};
use notify::{Config, PollWatcher, RecursiveMode, Watcher as NotifyWatcher};
use std::{
  path::Path,
  sync::{Arc, Mutex, atomic::AtomicBool, mpsc},
  time::Duration,
};

pub(super) const DEFAULT_POLL_INTERVAL_MS: u64 = 1_000;

pub(super) fn effective_poll_interval_ms(interval_ms: Option<u64>) -> u64 {
  interval_ms.filter(|&ms| ms > 0).unwrap_or(DEFAULT_POLL_INTERVAL_MS)
}

fn check_poll_root(root: &Path) -> notify::Result<()> {
  std::fs::metadata(root).map(|_| ()).map_err(|e| {
    let err = if e.kind() == std::io::ErrorKind::NotFound { notify::Error::new(notify::ErrorKind::PathNotFound) } else { notify::Error::io(e) };
    err.add_path(root.to_path_buf())
  })
}

pub(super) struct PollSink {
  pub(super) tx: mpsc::SyncSender<HubMsg>,
  pub(super) overflow_flag: Arc<AtomicBool>,
  pub(super) overflow_state: Arc<Mutex<OverflowState>>,
  pub(super) shutdown: Arc<AtomicBool>,
}

struct PollWatchSlot {
  compare_contents: bool,
  follow_symlinks: bool,
  pw: Option<PollWatcher>,
  active_interval_ms: Option<u64>,
  refs: WatchRefSet,
  intervals: IntervalSet,
}

impl PollWatchSlot {
  fn new(compare_contents: bool, follow_symlinks: bool) -> Self {
    Self { compare_contents, follow_symlinks, pw: None, active_interval_ms: None, refs: WatchRefSet::new(), intervals: IntervalSet::default() }
  }

  fn spawn_watcher(&self, sink: &PollSink, interval_ms: u64) -> notify::Result<PollWatcher> {
    let (tx, ov_flag, ov_state, sh) = (sink.tx.clone(), Arc::clone(&sink.overflow_flag), Arc::clone(&sink.overflow_state), Arc::clone(&sink.shutdown));
    let source = EventSource::Poll { compare_contents: self.compare_contents, follow_symlinks: self.follow_symlinks, confined: false };
    let cfg = Config::default().with_follow_symlinks(self.follow_symlinks).with_poll_interval(Duration::from_millis(interval_ms)).with_compare_contents(self.compare_contents);
    PollWatcher::new(move |res| send_hub_ev(&tx, &ov_flag, &ov_state, &sh, source, res), cfg)
  }

  fn watch_all_maximal(&self, pw: &mut PollWatcher, skip: Option<&Path>) {
    for (p, rc) in self.refs.iter() {
      if skip.is_some_and(|s| s == p.as_path()) {
        continue;
      }
      if !self.refs.has_recursive_ancestor(p) {
        let mode = if rc.recursive > 0 { RecursiveMode::Recursive } else { RecursiveMode::NonRecursive };
        let _ = pw.watch(p, mode);
      }
    }
  }

  fn add(&mut self, sink: &PollSink, root: &Path, recursive: bool, poll_interval_ms: Option<u64>) -> notify::Result<()> {
    check_poll_root(root)?;
    let eff_ms = effective_poll_interval_ms(poll_interval_ms);
    let new_min_ms = self.intervals.min_with(eff_ms);
    let covered = self.refs.has_recursive_ancestor(root);
    if self.pw.is_none() || self.active_interval_ms != Some(new_min_ms) {
      let mut new_pw = self.spawn_watcher(sink, new_min_ms)?;
      if !covered {
        let effective_rec = recursive || self.refs.is_recursive(root);
        let mode = if effective_rec { RecursiveMode::Recursive } else { RecursiveMode::NonRecursive };
        new_pw.watch(root, mode)?;
      }
      self.refs.record_add(root, recursive, None);
      self.intervals.add(eff_ms);
      self.watch_all_maximal(&mut new_pw, (!covered).then_some(root));
      self.pw = Some(new_pw);
      self.active_interval_ms = Some(new_min_ms);
      return Ok(());
    }
    let needs_watch = self.refs.get(root).is_none_or(|rc| recursive && rc.recursive == 0);
    if !covered
      && needs_watch
      && let Some(pw) = self.pw.as_mut()
    {
      let mode = if recursive { RecursiveMode::Recursive } else { RecursiveMode::NonRecursive };
      pw.watch(root, mode)?;
      if recursive {
        let mut subsumed = Vec::new();
        self.refs.maximal_descendants(root, &mut subsumed);
        for (desc, _) in subsumed {
          let _ = pw.unwatch(&desc);
        }
      }
    }
    self.refs.record_add(root, recursive, None);
    self.intervals.add(eff_ms);
    Ok(())
  }

  fn remove(&mut self, sink: &PollSink, root: &Path, recursive: bool, poll_interval_ms: Option<u64>) {
    self.intervals.remove(effective_poll_interval_ms(poll_interval_ms));
    let (action, covered) = self.refs.decrement(root, recursive, None);
    if self.refs.is_empty() {
      self.pw = None;
      self.active_interval_ms = None;
      return;
    }
    let new_min_ms = self.intervals.min_or(DEFAULT_POLL_INTERVAL_MS);
    if self.active_interval_ms != Some(new_min_ms)
      && let Ok(mut new_pw) = self.spawn_watcher(sink, new_min_ms)
    {
      self.watch_all_maximal(&mut new_pw, None);
      self.pw = Some(new_pw);
      self.active_interval_ms = Some(new_min_ms);
      return;
    }
    if covered {
      return;
    }
    if let Some(pw) = self.pw.as_mut() {
      match action {
        RemoveAction::None => {}
        RemoveAction::Unwatch => {
          let _ = pw.unwatch(root);
          if recursive {
            reassert_descendants(&self.refs, pw, root);
          }
        }
        RemoveAction::Downgrade => {
          let _ = pw.unwatch(root);
          let _ = pw.watch(root, RecursiveMode::NonRecursive);
          reassert_descendants(&self.refs, pw, root);
        }
      }
    }
  }
}

const fn poll_slot_idx(compare_contents: bool, follow_symlinks: bool) -> usize {
  ((compare_contents as usize) << 1) | (follow_symlinks as usize)
}

pub(in crate::local::watcher) struct PollWatchTable {
  sink: PollSink,
  slots: [PollWatchSlot; 4],
  confined_slots: [ConfinedPollSlot; 2],
}

impl PollWatchTable {
  pub(in crate::local::watcher) fn new(tx: mpsc::SyncSender<HubMsg>, overflow_flag: Arc<AtomicBool>, overflow_state: Arc<Mutex<OverflowState>>, shutdown: Arc<AtomicBool>) -> Self {
    Self {
      sink: PollSink { tx, overflow_flag, overflow_state, shutdown },
      slots: [PollWatchSlot::new(false, false), PollWatchSlot::new(false, true), PollWatchSlot::new(true, false), PollWatchSlot::new(true, true)],
      confined_slots: [ConfinedPollSlot::new(false), ConfinedPollSlot::new(true)],
    }
  }

  pub(in crate::local::watcher) fn add(
    &mut self, root: &Path, recursive: bool, poll_interval_ms: Option<u64>, compare_contents: bool, follow_symlinks: bool, confine_root: Option<&Path>,
  ) -> notify::Result<()> {
    if follow_symlinks && let Some(conf) = confine_root {
      self.confined_slots[usize::from(compare_contents)].add(&self.sink, root, recursive, poll_interval_ms, conf)
    } else {
      self.slots[poll_slot_idx(compare_contents, follow_symlinks)].add(&self.sink, root, recursive, poll_interval_ms)
    }
  }

  pub(in crate::local::watcher) fn remove(&mut self, root: &Path, recursive: bool, poll_interval_ms: Option<u64>, compare_contents: bool, follow_symlinks: bool, confine_root: Option<&Path>) {
    if follow_symlinks && let Some(conf) = confine_root {
      self.confined_slots[usize::from(compare_contents)].remove(root, recursive, poll_interval_ms, Some(conf));
    } else {
      self.slots[poll_slot_idx(compare_contents, follow_symlinks)].remove(&self.sink, root, recursive, poll_interval_ms);
    }
  }
}
