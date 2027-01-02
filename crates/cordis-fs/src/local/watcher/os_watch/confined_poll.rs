use super::{
  super::{EventSource, MAX_KNOWN_DIRS, MK, RK},
  poll::{DEFAULT_POLL_INTERVAL_MS, PollSink, effective_poll_interval_ms},
  reopen_canon_dir_in_cap, resolve_confined_in_cap, send_hub_ev,
  watch_trie::{IntervalSet, RemoveAction, WatchRefSet},
};
use crate::local::{
  confinement::{CapDir, open_dir_nofollow, open_file_nofollow, resolve_rel_in_dir},
  safe_open::SafeOpenOptions,
};
use cordis_core::{FastMap as FastHashMap, FastSet as FastHashSet, lock::lock};
use cordis_integrity::fs_confinement::{open_dir_step, open_leaf_nofollow_in_dir};
use notify::{
  Event, EventKind,
  event::{CreateKind, DataChange, MetadataKind},
};
use std::{
  collections::hash_map::RandomState,
  hash::{BuildHasher, Hasher},
  io::Read,
  path::{Path, PathBuf},
  sync::{Arc, Condvar, Mutex, atomic::Ordering},
  thread::JoinHandle,
  time::{Duration, Instant, SystemTime},
};
use url::Url;

pub const MAX_POLL_HASH_BYTES: u64 = 4 * 1024 * 1024;
const MAX_OPEN_SCAN_DIRS: usize = 64;

#[derive(Clone, PartialEq, Eq)]
struct ConfinedPathData {
  mtime: Option<SystemTime>,
  len: u64,
  hash: Option<u64>,
}

struct ConfinedPollWatch {
  recursive: bool,
  confine_root: PathBuf,
  entries: FastHashMap<PathBuf, ConfinedPathData>,
}

struct ConfinedPollState {
  stop: bool,
  interval_ms: u64,
  next_tick: Instant,
  watches: FastHashMap<PathBuf, ConfinedPollWatch>,
}

fn hash_opened_file(file: std::fs::File, hasher_state: &RandomState) -> Option<u64> {
  let meta = file.metadata().ok()?;
  if !meta.is_file() || meta.len() > MAX_POLL_HASH_BYTES {
    return None;
  }
  let mut limited = file.take(MAX_POLL_HASH_BYTES + 1);
  let mut hasher = hasher_state.build_hasher();
  let mut buf = [0u8; 4096];
  let mut total = 0u64;
  loop {
    match limited.read(&mut buf) {
      Ok(0) => break,
      Ok(n) => {
        total += n as u64;
        if total > MAX_POLL_HASH_BYTES {
          return None;
        }
        hasher.write(&buf[..n]);
      }
      Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
      Err(_) => return None,
    }
  }
  Some(hasher.finish())
}

enum ScanFrame {
  Enter { logical_dir: PathBuf, canon_dir: PathBuf, depth: usize, dir_cap: Option<CapDir> },
  Exit(PathBuf),
}

fn scan_confined_tree(root: &Path, recursive: bool, confine_root: &Path, hasher_state: Option<&RandomState>) -> FastHashMap<PathBuf, ConfinedPathData> {
  let mut out = FastHashMap::default();
  let Ok(root_cap) = open_dir_nofollow(confine_root) else {
    if root == confine_root
      && let Ok(file) = open_file_nofollow(confine_root, SafeOpenOptions::read_only())
      && let Ok(meta) = file.metadata()
      && meta.is_file()
    {
      let mtime = meta.modified().ok();
      let len = meta.len();
      let hash = hasher_state.and_then(|hs| hash_opened_file(file, hs));
      out.insert(confine_root.to_path_buf(), ConfinedPathData { mtime, len, hash });
    }
    return out;
  };
  let Ok(url) = Url::parse("file:///") else { return out };
  let Ok(root_rel) = root.strip_prefix(confine_root) else { return out };
  let (canon_start, start_cap) = if root_rel.as_os_str().is_empty() {
    let Ok(cap) = root_cap.try_clone() else { return out };
    (confine_root.to_path_buf(), cap)
  } else {
    let Ok(resolved) = resolve_rel_in_dir(&root_cap, confine_root, confine_root, root_rel, false, &url, false) else {
      return out;
    };
    if resolved.rel.as_os_str().is_empty() {
      let Ok(cap) = root_cap.try_clone() else { return out };
      (confine_root.to_path_buf(), cap)
    } else {
      let Some(start_meta) = resolved.meta else { return out };
      let base = resolved.parent_dir.as_ref().unwrap_or(&root_cap);
      let Some(leaf) = resolved.rel.file_name() else { return out };
      if !start_meta.is_dir() {
        if start_meta.is_file() {
          let hash = hasher_state.and_then(|hs| open_leaf_nofollow_in_dir(base, leaf, SafeOpenOptions::read_only()).ok().and_then(|f| hash_opened_file(f, hs)));
          out.insert(root.to_path_buf(), ConfinedPathData { mtime: start_meta.modified().ok().map(cap_std::time::SystemTime::into_std), len: start_meta.len(), hash });
        }
        return out;
      }
      let Ok(cap) = open_dir_step(base, leaf, false) else { return out };
      (confine_root.join(&resolved.rel), cap)
    }
  };
  let max_depth = if recursive { usize::MAX } else { 1 };
  let mut active_ancestors = FastHashSet::default();
  let mut scanned_dirs = 0usize;
  let mut open_stack_dirs = 1usize;
  let mut stack = vec![ScanFrame::Enter { logical_dir: root.to_path_buf(), canon_dir: canon_start, depth: 0, dir_cap: Some(start_cap) }];
  let try_preopen = |open_stack_dirs: &mut usize, open: &mut dyn FnMut() -> Option<CapDir>| -> Option<CapDir> {
    if *open_stack_dirs >= MAX_OPEN_SCAN_DIRS {
      return None;
    }
    let cap = open()?;
    *open_stack_dirs += 1;
    Some(cap)
  };
  while let Some(frame) = stack.pop() {
    let (logical_dir, canon_dir, depth, dir_cap) = match frame {
      ScanFrame::Exit(canon_dir) => {
        active_ancestors.remove(&canon_dir);
        continue;
      }
      ScanFrame::Enter { logical_dir, canon_dir, depth, dir_cap } => {
        if dir_cap.is_some() {
          open_stack_dirs = open_stack_dirs.saturating_sub(1);
        }
        if scanned_dirs >= MAX_KNOWN_DIRS {
          break;
        }
        if !active_ancestors.insert(canon_dir.clone()) {
          continue;
        }
        scanned_dirs += 1;
        stack.push(ScanFrame::Exit(canon_dir.clone()));
        (logical_dir, canon_dir, depth, dir_cap)
      }
    };
    out.insert(logical_dir.clone(), ConfinedPathData { mtime: None, len: 0, hash: None });
    if depth >= max_depth {
      continue;
    }
    let Some(dir_cap) = dir_cap.or_else(|| reopen_canon_dir_in_cap(&root_cap, confine_root, &canon_dir)) else {
      continue;
    };
    let Ok(rd) = dir_cap.entries() else { continue };
    for entry in rd.flatten() {
      let Ok(ft) = entry.file_type() else { continue };
      let entry_name = entry.file_name();
      let child_logical = logical_dir.join(&entry_name);
      if ft.is_symlink() {
        let Ok(child_rel) = child_logical.strip_prefix(confine_root) else { continue };
        let Ok(resolved) = resolve_rel_in_dir(&root_cap, confine_root, confine_root, child_rel, false, &url, false) else {
          continue;
        };
        let canon_target = if resolved.rel.as_os_str().is_empty() { confine_root.to_path_buf() } else { confine_root.join(&resolved.rel) };
        let Some(target_meta) = (match resolved.meta {
          Some(m) => Some(m),
          None if resolved.rel.as_os_str().is_empty() => root_cap.dir_metadata().ok(),
          None => None,
        }) else {
          continue;
        };
        if target_meta.is_dir() {
          if !active_ancestors.contains(&canon_target) && !child_logical.starts_with(&canon_target) {
            if depth + 1 < max_depth {
              let child_cap = try_preopen(&mut open_stack_dirs, &mut || {
                if resolved.rel.as_os_str().is_empty() {
                  root_cap.try_clone().ok()
                } else {
                  let base = resolved.parent_dir.as_ref().unwrap_or(&root_cap);
                  resolved.rel.file_name().and_then(|leaf| open_dir_step(base, leaf, false).ok())
                }
              });
              stack.push(ScanFrame::Enter { logical_dir: child_logical, canon_dir: canon_target, depth: depth + 1, dir_cap: child_cap });
            } else {
              out.insert(child_logical, ConfinedPathData { mtime: None, len: 0, hash: None });
            }
          }
        } else if target_meta.is_file() {
          let base = resolved.parent_dir.as_ref().unwrap_or(&root_cap);
          let hash =
            hasher_state.and_then(|hs| resolved.rel.file_name().and_then(|leaf| open_leaf_nofollow_in_dir(base, leaf, SafeOpenOptions::read_only()).ok()).and_then(|f| hash_opened_file(f, hs)));
          out.insert(child_logical, ConfinedPathData { mtime: target_meta.modified().ok().map(cap_std::time::SystemTime::into_std), len: target_meta.len(), hash });
        }
      } else if ft.is_dir() {
        let child_canon = canon_dir.join(&entry_name);
        if !active_ancestors.contains(&child_canon) {
          if depth + 1 < max_depth {
            let child_cap = try_preopen(&mut open_stack_dirs, &mut || open_dir_step(&dir_cap, &entry_name, false).ok());
            stack.push(ScanFrame::Enter { logical_dir: child_logical, canon_dir: child_canon, depth: depth + 1, dir_cap: child_cap });
          } else {
            out.insert(child_logical, ConfinedPathData { mtime: None, len: 0, hash: None });
          }
        }
      } else if ft.is_file() {
        if let Some(hs) = hasher_state {
          if let Ok(file) = open_leaf_nofollow_in_dir(&dir_cap, &entry_name, SafeOpenOptions::read_only())
            && let Ok(meta) = file.metadata()
            && meta.is_file()
          {
            let mtime = meta.modified().ok();
            let len = meta.len();
            let hash = hash_opened_file(file, hs);
            out.insert(child_logical, ConfinedPathData { mtime, len, hash });
          }
        } else if let Ok(meta) = entry.metadata() {
          out.insert(child_logical, ConfinedPathData { mtime: meta.modified().ok().map(cap_std::time::SystemTime::into_std), len: meta.len(), hash: None });
        }
      }
    }
  }
  out
}

fn check_confined_poll_root(root: &Path, confine_root: &Path) -> notify::Result<()> {
  match open_dir_nofollow(confine_root) {
    Ok(root_cap) => {
      if resolve_confined_in_cap(&root_cap, confine_root, root).is_some_and(|(_, meta)| meta.is_dir() || meta.is_file()) {
        return Ok(());
      }
      Err(notify::Error::new(notify::ErrorKind::PathNotFound))
    }
    Err(dir_err) => {
      if root == confine_root {
        match open_file_nofollow(confine_root, SafeOpenOptions::read_only()) {
          Ok(file) if file.metadata().is_ok_and(|meta| meta.is_file()) => return Ok(()),
          Err(file_err) if file_err.kind() == std::io::ErrorKind::PermissionDenied => return Err(notify::Error::io(file_err)),
          _ => {}
        }
      }
      let err = match dir_err.kind() {
        std::io::ErrorKind::PermissionDenied => notify::Error::io(dir_err),
        _ => notify::Error::new(notify::ErrorKind::PathNotFound),
      };
      Err(err)
    }
  }
}

pub(super) struct ConfinedPollSlot {
  compare_contents: bool,
  hasher_state: Option<RandomState>,
  refs: WatchRefSet,
  intervals: IntervalSet,
  shared: Option<Arc<(Mutex<ConfinedPollState>, Condvar)>>,
  thread: Option<JoinHandle<()>>,
}

impl Drop for ConfinedPollSlot {
  fn drop(&mut self) {
    self.stop_worker();
  }
}

impl ConfinedPollSlot {
  pub(super) fn new(compare_contents: bool) -> Self {
    Self { compare_contents, hasher_state: compare_contents.then(RandomState::default), refs: WatchRefSet::new(), intervals: IntervalSet::default(), shared: None, thread: None }
  }

  fn stop_worker(&mut self) {
    if let Some(shared) = self.shared.take() {
      {
        let mut st = lock(&shared.0);
        st.stop = true;
        st.watches.clear();
      }
      shared.1.notify_all();
    }
    if let Some(handle) = self.thread.take()
      && handle.thread().id() != std::thread::current().id()
    {
      let _ = handle.join();
    }
  }

  fn ensure_worker(&mut self, sink: &PollSink, interval_ms: u64) -> notify::Result<&Arc<(Mutex<ConfinedPollState>, Condvar)>> {
    if let Some(ref shared) = self.shared {
      return Ok(shared);
    }
    let next_tick = Instant::now() + Duration::from_millis(interval_ms);
    let shared = Arc::new((Mutex::new(ConfinedPollState { stop: false, interval_ms, next_tick, watches: FastHashMap::default() }), Condvar::new()));
    let worker_shared = Arc::clone(&shared);
    let (tx, ov_flag, ov_state, shutdown) = (sink.tx.clone(), Arc::clone(&sink.overflow_flag), Arc::clone(&sink.overflow_state), Arc::clone(&sink.shutdown));
    let source = EventSource::Poll { compare_contents: self.compare_contents, follow_symlinks: true, confined: true };
    let hasher_state = self.hasher_state.clone();
    let handle = std::thread::Builder::new()
      .name("notify-rs poll".into())
      .spawn(move || {
        let (mu, cvar) = &*worker_shared;
        loop {
          let targets: Vec<(PathBuf, bool, PathBuf)> = {
            let mut guard = lock(mu);
            loop {
              if guard.stop || shutdown.load(Ordering::Acquire) {
                return;
              }
              let now = Instant::now();
              if now >= guard.next_tick {
                guard.next_tick = now + Duration::from_millis(guard.interval_ms);
                break;
              }
              let dur = guard.next_tick.saturating_duration_since(now);
              guard = cvar.wait_timeout(guard, dur).unwrap_or_else(|e| e.into_inner()).0;
            }
            guard.watches.iter().map(|(r, w)| (r.clone(), w.recursive, w.confine_root.clone())).collect()
          };
          for (root, recursive, confine_root) in targets {
            if shutdown.load(Ordering::Acquire) {
              return;
            }
            let next = scan_confined_tree(&root, recursive, &confine_root, hasher_state.as_ref());
            let events = {
              let mut guard = lock(mu);
              if guard.stop {
                return;
              }
              let Some(entry) = guard.watches.get_mut(&root) else { continue };
              let prev = std::mem::replace(&mut entry.entries, next);
              let mut evs = Vec::new();
              for (path, cur) in &entry.entries {
                match prev.get(path) {
                  None => evs.push(Event::new(EventKind::Create(CreateKind::Any)).add_path(path.clone())),
                  Some(old) => {
                    if cur.mtime != old.mtime || cur.len != old.len {
                      evs.push(Event::new(EventKind::Modify(MK::Metadata(MetadataKind::WriteTime))).add_path(path.clone()));
                    } else if cur.hash != old.hash {
                      evs.push(Event::new(EventKind::Modify(MK::Data(DataChange::Any))).add_path(path.clone()));
                    }
                  }
                }
              }
              for path in prev.keys() {
                if !entry.entries.contains_key(path) {
                  evs.push(Event::new(EventKind::Remove(RK::Any)).add_path(path.clone()));
                }
              }
              evs
            };
            for ev in events {
              send_hub_ev(&tx, &ov_flag, &ov_state, &shutdown, source, Ok(ev));
            }
          }
        }
      })
      .map_err(notify::Error::io)?;
    self.thread = Some(handle);
    Ok(self.shared.insert(shared))
  }

  pub(super) fn add(&mut self, sink: &PollSink, root: &Path, recursive: bool, poll_interval_ms: Option<u64>, confine_root: &Path) -> notify::Result<()> {
    check_confined_poll_root(root, confine_root)?;
    let eff_ms = effective_poll_interval_ms(poll_interval_ms);
    let new_min_ms = self.intervals.min_with(eff_ms);
    let covered = self.refs.has_recursive_ancestor(root);
    let prev_conf = self.refs.widest_confine_root_for(root);
    let needs_watch = !covered && self.refs.get(root).is_none_or(|rc| recursive && rc.recursive == 0);
    let has_subsumed = needs_watch && recursive;
    let mut subsumed = Vec::new();
    if has_subsumed {
      self.refs.maximal_descendants(root, &mut subsumed);
    }
    let shared = Arc::clone(self.ensure_worker(sink, new_min_ms)?);
    self.refs.record_add(root, recursive, Some(confine_root));
    self.intervals.add(eff_ms);
    let next_conf = self.refs.widest_confine_root_for(root);
    let effective_rec = self.refs.is_recursive(root);
    let snapshot = (needs_watch || next_conf != prev_conf).then(|| {
      let conf = next_conf.clone().unwrap_or_else(|| confine_root.to_path_buf());
      let entries = scan_confined_tree(root, effective_rec, &conf, self.hasher_state.as_ref());
      ConfinedPollWatch { recursive: effective_rec, confine_root: conf, entries }
    });
    let subsumed_to_remove: Vec<PathBuf> =
      if snapshot.is_some() { subsumed.into_iter().filter(|(desc, _)| self.refs.widest_confine_root_for(desc) == next_conf).map(|(desc, _)| desc).collect() } else { Vec::new() };
    let wake = {
      let mut st = lock(&shared.0);
      let was_empty = st.watches.is_empty();
      let prev_interval = st.interval_ms;
      st.interval_ms = new_min_ms;
      if let Some(watch) = snapshot {
        st.watches.insert(root.to_path_buf(), watch);
        for desc in subsumed_to_remove {
          st.watches.remove(&desc);
        }
      }
      let now = Instant::now();
      if was_empty {
        st.next_tick = now + Duration::from_millis(new_min_ms);
        true
      } else if new_min_ms < prev_interval {
        let earlier = now + Duration::from_millis(new_min_ms);
        if earlier < st.next_tick {
          st.next_tick = earlier;
          true
        } else {
          false
        }
      } else {
        false
      }
    };
    if wake {
      shared.1.notify_one();
    }
    Ok(())
  }

  pub(super) fn remove(&mut self, root: &Path, recursive: bool, poll_interval_ms: Option<u64>, confine_root: Option<&Path>) {
    self.intervals.remove(effective_poll_interval_ms(poll_interval_ms));
    let prev_conf = self.refs.widest_confine_root_for(root);
    let (action, covered) = self.refs.decrement(root, recursive, confine_root);
    if self.refs.is_empty() {
      self.stop_worker();
      return;
    }
    let new_min_ms = self.intervals.min_or(DEFAULT_POLL_INTERVAL_MS);
    let next_conf = self.refs.widest_confine_root_for(root);
    let mut reseed = Vec::new();
    let remove_root = if !covered && matches!(action, RemoveAction::Unwatch | RemoveAction::Downgrade) {
      if action == RemoveAction::Downgrade
        && let Some(conf) = next_conf
      {
        reseed.push((root.to_path_buf(), false, conf));
      }
      if recursive || action == RemoveAction::Downgrade {
        let mut descendants = Vec::new();
        self.refs.maximal_descendants(root, &mut descendants);
        for (desc, desc_rec) in descendants {
          if let Some(conf) = self.refs.widest_confine_root_for(&desc) {
            reseed.push((desc, desc_rec, conf));
          }
        }
      }
      true
    } else if action == RemoveAction::Unwatch {
      true
    } else {
      if next_conf != prev_conf
        && let Some(conf) = next_conf
      {
        reseed.push((root.to_path_buf(), self.refs.is_recursive(root), conf));
      }
      false
    };
    let seeded: Vec<_> = reseed
      .into_iter()
      .map(|(p, rec, conf)| {
        let entries = scan_confined_tree(&p, rec, &conf, self.hasher_state.as_ref());
        (p, ConfinedPollWatch { recursive: rec, confine_root: conf, entries })
      })
      .collect();
    if let Some(ref shared) = self.shared {
      let mut st = lock(&shared.0);
      st.interval_ms = new_min_ms;
      if remove_root {
        st.watches.remove(root);
      }
      for (p, watch) in seeded {
        st.watches.insert(p, watch);
      }
    }
  }
}
