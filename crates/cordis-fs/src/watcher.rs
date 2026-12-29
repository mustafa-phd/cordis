use super::{FsError, FsPermissionSet, FsPolicy, WatchFilter, is_temporary_file};
use cordis_core::lock::{read, write};
use serde::{Deserialize, Serialize};
use std::sync::{Arc, RwLock};
use url::Url;
pub type ChangeListener = Arc<dyn Fn(Url) + Send + Sync>;
pub type EventListener = Arc<dyn Fn(WatchEvent) + Send + Sync>;
pub type ReadyListener = Arc<dyn Fn() + Send + Sync>;
pub type ErrorListener = Arc<dyn Fn(FsError) + Send + Sync>;
pub type WatchDisposer = Box<dyn FnOnce() + Send + Sync>;
#[derive(Debug, Clone)]
pub struct WatchOptions {
  pub filter: Option<WatchFilter>,
  pub debounce_ms: Option<u64>,
  pub recursive: bool,
}
impl Default for WatchOptions {
  fn default() -> Self {
    Self { filter: None, debounce_ms: None, recursive: true }
  }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum WatchEventKind {
  Create,
  Modify,
  Remove,
  Any,
  CreateDir,
  RemoveDir,
}
impl WatchEventKind {
  pub const fn is_dir(self) -> bool {
    matches!(self, Self::CreateDir | Self::RemoveDir)
  }
  pub const fn is_file(self) -> bool {
    !self.is_dir()
  }
}
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct WatchEvent {
  pub url: Url,
  pub kind: WatchEventKind,
}
impl WatchEvent {
  pub const fn is_dir(&self) -> bool {
    self.kind.is_dir()
  }
  pub const fn is_file(&self) -> bool {
    self.kind.is_file()
  }
}
enum Hook {
  Change(ChangeListener),
  Event(EventListener),
  Ready(ReadyListener),
  Error(ErrorListener),
}
#[derive(Default)]
struct ListenerSnapshot {
  events: Vec<EventListener>,
  changes: Vec<ChangeListener>,
}
#[derive(Default)]
struct State {
  next_id: u64,
  hooks: Vec<(u64, Hook)>,
  snapshot: Arc<ListenerSnapshot>,
  ready: bool,
  closed: bool,
  disposer: Option<WatchDisposer>,
  unregister: Option<WatchDisposer>,
}
impl State {
  fn rebuild_snapshot(&mut self) {
    let (mut events, mut changes) = (Vec::new(), Vec::new());
    for (_, h) in &self.hooks {
      if let Hook::Event(f) = h {
        events.push(Arc::clone(f));
      } else if let Hook::Change(f) = h {
        changes.push(Arc::clone(f));
      }
    }
    self.snapshot = Arc::new(ListenerSnapshot { events, changes });
  }
}
pub struct Watcher {
  url: Url,
  options: WatchOptions,
  policy: Option<Arc<FsPolicy>>,
  state: RwLock<State>,
}
impl Watcher {
  pub fn new(url: Url, options: WatchOptions) -> Self {
    Self { url, options, policy: None, state: RwLock::new(State::default()) }
  }
  pub fn with_policy(mut self, p: Option<Arc<FsPolicy>>) -> Self {
    self.policy = p;
    self
  }
  pub fn url(&self) -> &Url {
    &self.url
  }
  pub fn options(&self) -> &WatchOptions {
    &self.options
  }
  pub fn policy(&self) -> Option<&Arc<FsPolicy>> {
    self.policy.as_ref()
  }
  pub fn is_ready(&self) -> bool {
    read(&self.state).ready
  }
  pub fn is_closed(&self) -> bool {
    read(&self.state).closed
  }
  fn replace_slot(&self, d: Option<WatchDisposer>, slot: impl FnOnce(&mut State) -> &mut Option<WatchDisposer>) -> Result<Option<WatchDisposer>, WatchDisposer> {
    let mut s = write(&self.state);
    if s.closed {
      match d {
        Some(rejected) => Err(rejected),
        None => Ok(None),
      }
    } else {
      Ok(std::mem::replace(slot(&mut s), d))
    }
  }
  pub(super) fn set_disposer(&self, d: Option<WatchDisposer>) -> Result<Option<WatchDisposer>, WatchDisposer> {
    self.replace_slot(d, |s| &mut s.disposer)
  }
  pub(super) fn set_unregister(&self, u: Option<WatchDisposer>) -> Result<Option<WatchDisposer>, WatchDisposer> {
    self.replace_slot(u, |s| &mut s.unregister)
  }
  pub fn on_change(self: &Arc<Self>, l: impl Fn(Url) + Send + Sync + 'static) -> Box<dyn FnOnce() + Send> {
    self.add_hook(Hook::Change(Arc::new(l))).0
  }
  pub fn on_event(self: &Arc<Self>, l: impl Fn(WatchEvent) + Send + Sync + 'static) -> Box<dyn FnOnce() + Send> {
    self.add_hook(Hook::Event(Arc::new(l))).0
  }
  pub fn on_error(self: &Arc<Self>, l: impl Fn(FsError) + Send + Sync + 'static) -> Box<dyn FnOnce() + Send> {
    self.add_hook(Hook::Error(Arc::new(l))).0
  }
  pub fn on_ready(self: &Arc<Self>, l: impl Fn() + Send + Sync + 'static) -> Box<dyn FnOnce() + Send> {
    let cb: ReadyListener = Arc::new(l);
    let (unsub, ready) = self.add_hook(Hook::Ready(Arc::clone(&cb)));
    ready.then(|| cb());
    unsub
  }
  fn add_hook(self: &Arc<Self>, hook: Hook) -> (Box<dyn FnOnce() + Send>, bool) {
    let (id, ready) = {
      let mut s = write(&self.state);
      if s.closed {
        return (Box::new(|| {}), false);
      }
      s.next_id += 1;
      let (id, affects) = (s.next_id, matches!(hook, Hook::Event(_) | Hook::Change(_)));
      s.hooks.push((id, hook));
      affects.then(|| s.rebuild_snapshot());
      (id, s.ready)
    };
    let weak = Arc::downgrade(self);
    let unsub = Box::new(move || {
      if let Some(w) = weak.upgrade() {
        let mut s = write(&w.state);
        if let Some(pos) = s.hooks.iter().position(|(k, _)| *k == id)
          && matches!(s.hooks.swap_remove(pos).1, Hook::Event(_) | Hook::Change(_))
        {
          s.rebuild_snapshot();
        }
      }
    });
    (unsub, ready)
  }
  fn dispatch<T: Clone>(ls: &[Arc<dyn Fn(T) + Send + Sync>], val: T) {
    if let Some((last, rest)) = ls.split_last() {
      rest.iter().for_each(|l| l(val.clone()));
      last(val);
    }
  }
  pub fn emit_event(&self, ev: WatchEvent) {
    if (ev.url.as_str() != self.url.as_str() && is_temporary_file(ev.url.path().rsplit('/').next().unwrap_or(""))) || self.policy.as_ref().is_some_and(|p| !p.permits(&ev.url, FsPermissionSet::WATCH))
    {
      return;
    }
    let snap = {
      let s = read(&self.state);
      if s.closed || (s.snapshot.events.is_empty() && s.snapshot.changes.is_empty()) {
        return;
      }
      Arc::clone(&s.snapshot)
    };
    if ev.is_file() && !snap.changes.is_empty() {
      (!snap.events.is_empty()).then(|| Self::dispatch(&snap.events, ev.clone()));
      Self::dispatch(&snap.changes, ev.url);
    } else {
      Self::dispatch(&snap.events, ev);
    }
  }
  pub fn emit_ready(&self) {
    let ls: Vec<_> = {
      let mut s = write(&self.state);
      if s.closed || s.ready {
        return;
      }
      s.ready = true;
      s.hooks.iter().filter_map(|(_, h)| if let Hook::Ready(f) = h { Some(Arc::clone(f)) } else { None }).collect()
    };
    ls.into_iter().for_each(|l| l());
  }
  pub fn emit_error(&self, err: FsError) {
    let ls: Vec<_> = {
      let s = read(&self.state);
      if s.closed {
        return;
      }
      s.hooks.iter().filter_map(|(_, h)| if let Hook::Error(f) = h { Some(Arc::clone(f)) } else { None }).collect()
    };
    Self::dispatch(&ls, err);
  }
  pub fn dispose(&self) {
    let (d, u) = {
      let mut s = write(&self.state);
      if s.closed {
        return;
      }
      (s.closed, s.snapshot) = (true, Arc::new(ListenerSnapshot::default()));
      s.hooks.clear();
      (s.disposer.take(), s.unregister.take())
    };
    [d, u].into_iter().flatten().for_each(|f| f());
  }
}
impl Drop for Watcher {
  fn drop(&mut self) {
    self.dispose();
  }
}
