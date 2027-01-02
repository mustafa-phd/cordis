use super::{
  super::{EventSource, HubMsg, MK, NativeMode, OverflowState, RK, RM},
  decrement_count, open_confined_dir_in_cap, resolve_confined_in_cap, send_hub_ev,
};
use crate::local::{
  confinement::{CapDir, open_dir_nofollow},
  linux_inotify::{InotifyStep, assemble_event_path, run_inotify_loop},
};
use cordis_core::{
  FastMap as FastHashMap,
  lock::{lock, read},
};
use notify::{
  Event, EventKind,
  event::{CreateKind, DataChange, Flag, MetadataKind},
};
use rustix::{
  fd::OwnedFd,
  fs::inotify::{ReadFlags, WatchFlags},
  io::Errno,
};
use std::{
  collections::VecDeque,
  ops::ControlFlow,
  path::{Path, PathBuf},
  sync::{
    Arc, Mutex, RwLock,
    atomic::{AtomicBool, Ordering},
    mpsc::{self, TrySendError},
  },
};

pub(super) const LINUX_WATCH_FLAGS_FOLLOW: WatchFlags = WatchFlags::ATTRIB
  .union(WatchFlags::CREATE)
  .union(WatchFlags::DELETE)
  .union(WatchFlags::DELETE_SELF)
  .union(WatchFlags::MODIFY)
  .union(WatchFlags::MOVE_SELF)
  .union(WatchFlags::MOVED_FROM)
  .union(WatchFlags::MOVED_TO);

pub(super) const LINUX_WATCH_FLAGS: WatchFlags = LINUX_WATCH_FLAGS_FOLLOW.union(WatchFlags::DONT_FOLLOW);

pub(super) fn errno_to_notify(e: Errno, path: Option<&Path>) -> notify::Error {
  let err = match e {
    Errno::NOSPC => notify::Error::new(notify::ErrorKind::MaxFilesWatch),
    Errno::NOENT => notify::Error::new(notify::ErrorKind::PathNotFound),
    _ => notify::Error::io(std::io::Error::from_raw_os_error(e.raw_os_error())),
  };
  match path {
    Some(p) => err.add_path(p.to_path_buf()),
    None => err,
  }
}

pub(super) fn resolve_confined_dir_path(canon_root: &Path, path: &Path) -> Option<PathBuf> {
  let root_cap = open_dir_nofollow(canon_root).ok()?;
  let (canon, meta) = resolve_confined_in_cap(&root_cap, canon_root, path)?;
  (meta.is_dir() && (canon == path || !path.starts_with(&canon))).then_some(canon)
}

pub(super) fn open_confined_dir(canon_root: &Path, path: &Path) -> Option<(PathBuf, CapDir)> {
  let root_cap = open_dir_nofollow(canon_root).ok()?;
  open_confined_dir_in_cap(&root_cap, canon_root, path)
}

fn send_hub_ignored(tx: &mpsc::SyncSender<HubMsg>, overflow_flag: &AtomicBool, overflow_state: &Mutex<OverflowState>, shutdown: &AtomicBool, mode: NativeMode, wd: i32, epoch: u64) {
  if !shutdown.load(Ordering::Acquire)
    && let Err(TrySendError::Full(_)) = tx.try_send(HubMsg::LinuxIgnored { mode, wd, epoch })
  {
    lock(overflow_state).ignored_wds.push((mode, wd, epoch));
    overflow_flag.store(true, Ordering::Release);
    let _ = tx.try_send(HubMsg::Overflow);
  }
}

pub(super) struct WdEntry {
  pub(super) epoch: u64,
  pub(super) paths: Vec<Arc<Path>>,
}

pub(super) type WdMap = FastHashMap<i32, WdEntry>;

pub(super) struct WdRegistry {
  pub(super) mode: NativeMode,
  pub(super) map: RwLock<WdMap>,
  pending_ignored: Mutex<FastHashMap<i32, usize>>,
  pub(super) reg_gate: Mutex<()>,
}

impl WdRegistry {
  pub(super) fn new(mode: NativeMode) -> Self {
    Self { mode, map: RwLock::new(FastHashMap::default()), pending_ignored: Mutex::new(FastHashMap::default()), reg_gate: Mutex::new(()) }
  }

  pub(super) fn note_removing(&self, wd: i32) {
    *lock(&self.pending_ignored).entry(wd).or_insert(0) += 1;
  }

  pub(super) fn rollback_removing(&self, wd: i32) {
    let _ = decrement_count(&mut lock(&self.pending_ignored), &wd);
  }

  fn consume_ignored(&self, wd: i32) -> Option<u64> {
    if decrement_count(&mut lock(&self.pending_ignored), &wd) {
      return None;
    }
    let mut epoch = read(&self.map).get(&wd).map(|e| e.epoch);
    if epoch.is_none() {
      let _reg = lock(&self.reg_gate);
      epoch = read(&self.map).get(&wd).map(|e| e.epoch);
    }
    epoch
  }
}

pub(super) fn wd_map_insert(map: &mut WdMap, next_epoch: &mut u64, wd: i32, path: Arc<Path>) -> usize {
  let entry = map.entry(wd).or_insert_with(|| {
    *next_epoch = next_epoch.wrapping_add(1);
    WdEntry { epoch: *next_epoch, paths: Vec::new() }
  });
  if !entry.paths.iter().any(|p| p.as_ref() == path.as_ref()) {
    entry.paths.push(path);
  }
  entry.paths.len()
}

fn wd_map_remove(map: &mut WdMap, wd: i32, path: &Path) -> bool {
  let Some(entry) = map.get_mut(&wd) else { return false };
  if let Some(pos) = entry.paths.iter().position(|p| p.as_ref() == path) {
    entry.paths.swap_remove(pos);
  }
  if entry.paths.is_empty() {
    map.remove(&wd);
    true
  } else {
    false
  }
}

pub(super) fn wd_map_remove_tracked(map: &mut WdMap, counts: &mut FastHashMap<i32, usize>, wd: i32, path: &Path) -> bool {
  let emptied = wd_map_remove(map, wd, path);
  match map.get(&wd) {
    Some(entry) => {
      counts.insert(wd, entry.paths.len());
    }
    None => {
      counts.remove(&wd);
    }
  }
  emptied
}

const LINUX_EMIT_FLAGS: ReadFlags = ReadFlags::MOVED_FROM
  .union(ReadFlags::MOVED_TO)
  .union(ReadFlags::MOVE_SELF)
  .union(ReadFlags::CREATE)
  .union(ReadFlags::DELETE)
  .union(ReadFlags::DELETE_SELF)
  .union(ReadFlags::MODIFY)
  .union(ReadFlags::ATTRIB);

const MAX_PENDING_RENAMES: usize = 64;

pub(super) fn for_each_subdir<E>(dir: &Path, mode: NativeMode, confine_root: Option<&Path>, mut f: impl FnMut(PathBuf) -> Result<(), E>) -> Result<(), E> {
  match mode {
    NativeMode::NoFollow => {
      let Ok(dir_cap) = open_dir_nofollow(dir) else { return Ok(()) };
      let Ok(rd) = dir_cap.entries() else { return Ok(()) };
      for entry in rd.flatten() {
        if entry.file_type().is_ok_and(|ft| !ft.is_symlink() && ft.is_dir()) {
          f(dir.join(entry.file_name()))?;
        }
      }
      Ok(())
    }
    NativeMode::FollowConfined => {
      let Some(canon_root) = confine_root else { return Ok(()) };
      let Ok(root_cap) = open_dir_nofollow(canon_root) else { return Ok(()) };
      let Some((_canon_dir, dir_cap)) = open_confined_dir_in_cap(&root_cap, canon_root, dir) else { return Ok(()) };
      let Ok(rd) = dir_cap.entries() else { return Ok(()) };
      for entry in rd.flatten() {
        let Ok(ft) = entry.file_type() else { continue };
        let child = dir.join(entry.file_name());
        if ft.is_dir() && !ft.is_symlink() {
          f(child)?;
        } else if ft.is_symlink()
          && let Some((canon_target, target_meta)) = resolve_confined_in_cap(&root_cap, canon_root, &child)
          && target_meta.is_dir()
          && !child.starts_with(&canon_target)
        {
          f(child)?;
        }
      }
      Ok(())
    }
    NativeMode::FollowUnconfined => {
      let Ok(rd) = std::fs::read_dir(dir) else { return Ok(()) };
      for entry in rd.flatten() {
        let Ok(ft) = entry.file_type() else { continue };
        let path = entry.path();
        if (ft.is_dir() && !ft.is_symlink()) || (ft.is_symlink() && std::fs::canonicalize(&path).is_ok_and(|canon| canon.is_dir() && !path.starts_with(&canon))) {
          f(path)?;
        }
      }
      Ok(())
    }
  }
}

pub(super) fn run_linux_inotify_reader(
  fd: &OwnedFd, wake_fd: &OwnedFd, wd_reg: &WdRegistry, tx: &mpsc::SyncSender<HubMsg>, overflow_flag: &AtomicBool, overflow_state: &Mutex<OverflowState>, shutdown: &AtomicBool,
) {
  let mode = wd_reg.mode;
  let source = EventSource::Native(mode);
  let mut pending_renames: VecDeque<(u32, Vec<PathBuf>, bool)> = VecDeque::new();
  let mut paired_dirs_in_batch: Vec<PathBuf> = Vec::new();
  run_inotify_loop(fd, wake_fd, shutdown, |step| {
    let ev = match step {
      InotifyStep::Event(ev) => ev,
      InotifyStep::Again => {
        paired_dirs_in_batch.clear();
        for (_, from_paths, emitted) in &mut pending_renames {
          if !*emitted {
            *emitted = true;
            for from_path in from_paths.iter() {
              send_hub_ev(tx, overflow_flag, overflow_state, shutdown, source, Ok(Event::new(EventKind::Modify(MK::Name(RM::From))).add_path(from_path.clone())));
            }
          }
        }
        return ControlFlow::Continue(());
      }
      InotifyStep::Err(e) => {
        send_hub_ev(tx, overflow_flag, overflow_state, shutdown, source, Err(errno_to_notify(e, None)));
        return ControlFlow::Break(());
      }
    };
    let flags = ev.events();
    if flags.contains(ReadFlags::QUEUE_OVERFLOW) {
      send_hub_ev(tx, overflow_flag, overflow_state, shutdown, source, Ok(Event::new(EventKind::Other).set_flag(Flag::Rescan)));
      return ControlFlow::Continue(());
    }
    if flags.contains(ReadFlags::IGNORED) {
      if let Some(epoch) = wd_reg.consume_ignored(ev.wd()) {
        send_hub_ignored(tx, overflow_flag, overflow_state, shutdown, mode, ev.wd(), epoch);
      }
      return ControlFlow::Continue(());
    }
    let mut rem = flags & LINUX_EMIT_FLAGS;
    if rem.is_empty() {
      return ControlFlow::Continue(());
    }
    let resolve_paths = |map: &WdMap| -> Option<Vec<PathBuf>> { map.get(&ev.wd()).map(|entry| entry.paths.iter().map(|base| assemble_event_path(base.as_ref(), ev.file_name())).collect()) };
    let mut paths = {
      let map = read(&wd_reg.map);
      resolve_paths(&map)
    };
    if paths.is_none() {
      let _reg = lock(&wd_reg.reg_gate);
      let map = read(&wd_reg.map);
      paths = resolve_paths(&map);
    }
    let Some(mut paths) = paths else {
      return ControlFlow::Continue(());
    };
    let is_dir = flags.contains(ReadFlags::ISDIR);
    let emit = |event: Event| send_hub_ev(tx, overflow_flag, overflow_state, shutdown, source, Ok(event));
    let mut take_paths = |more: bool| if more { paths.clone() } else { std::mem::take(&mut paths) };
    if rem.contains(ReadFlags::MOVED_FROM) {
      rem.remove(ReadFlags::MOVED_FROM | ReadFlags::MOVED_TO);
      let ev_paths = take_paths(!rem.is_empty());
      let cookie = ev.cookie();
      if cookie != 0 {
        let evicted = if let Some(pos) = pending_renames.iter().position(|(c, _, _)| *c == cookie) {
          pending_renames.remove(pos)
        } else if pending_renames.len() >= MAX_PENDING_RENAMES {
          pending_renames.pop_front()
        } else {
          None
        };
        if let Some((_, old_paths, false)) = evicted {
          for old_p in old_paths {
            emit(Event::new(EventKind::Modify(MK::Name(RM::From))).add_path(old_p));
          }
        }
        pending_renames.push_back((cookie, ev_paths, false));
      } else {
        for p in ev_paths {
          emit(Event::new(EventKind::Modify(MK::Name(RM::From))).add_path(p));
        }
      }
    } else if rem.contains(ReadFlags::MOVED_TO) {
      rem.remove(ReadFlags::MOVED_TO);
      let ev_paths = take_paths(!rem.is_empty());
      let cookie = ev.cookie();
      let paired = (cookie != 0).then(|| pending_renames.iter().position(|(c, _, _)| *c == cookie).and_then(|pos| pending_renames.remove(pos))).flatten();
      if let Some((_, from_paths, emitted)) = paired {
        if from_paths.len() == ev_paths.len() {
          for (from_path, p) in from_paths.into_iter().zip(ev_paths) {
            if is_dir {
              paired_dirs_in_batch.push(from_path.clone());
            }
            emit(Event::new(EventKind::Modify(MK::Name(RM::Both))).add_path(from_path).add_path(p));
          }
        } else {
          if !emitted {
            for from_path in from_paths {
              emit(Event::new(EventKind::Modify(MK::Name(RM::From))).add_path(from_path));
            }
          }
          for p in ev_paths {
            emit(Event::new(EventKind::Modify(MK::Name(RM::To))).add_path(p));
          }
        }
      } else {
        for p in ev_paths {
          emit(Event::new(EventKind::Modify(MK::Name(RM::To))).add_path(p));
        }
      }
    }
    if rem.contains(ReadFlags::MOVE_SELF) {
      rem.remove(ReadFlags::MOVE_SELF);
      for p in take_paths(!rem.is_empty()) {
        if !paired_dirs_in_batch.iter().any(|d| d == &p) {
          emit(Event::new(EventKind::Remove(RK::Folder)).add_path(p));
        }
      }
    }
    for (flag, kind) in [
      (ReadFlags::CREATE, EventKind::Create(if is_dir { CreateKind::Folder } else { CreateKind::File })),
      (ReadFlags::DELETE, EventKind::Remove(if is_dir { RK::Folder } else { RK::File })),
      (ReadFlags::DELETE_SELF, EventKind::Remove(RK::Folder)),
      (ReadFlags::MODIFY, EventKind::Modify(MK::Data(DataChange::Any))),
      (ReadFlags::ATTRIB, EventKind::Modify(MK::Metadata(MetadataKind::Any))),
    ] {
      if rem.contains(flag) {
        rem.remove(flag);
        for p in take_paths(!rem.is_empty()) {
          emit(Event::new(kind).add_path(p));
        }
      }
    }
    ControlFlow::Continue(())
  });
}
