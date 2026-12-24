use super::{FsError, FsPermissionSet, FsPolicy, WatchFilter, is_temporary_file};
use cordis_core::lock::{read, write};
use serde::{Deserialize, Serialize};
use std::{
  collections::HashMap,
  sync::{Arc, RwLock},
};
use url::Url;
pub type ChangeListener = Arc<dyn Fn(Url) + Send + Sync>;
pub type EventListener = Arc<dyn Fn(WatchEvent) + Send + Sync>;
pub type ReadyListener = Arc<dyn Fn() + Send + Sync>;
pub type ErrorListener = Arc<dyn Fn(FsError) + Send + Sync>;
pub type WatchDisposer = Box<dyn FnOnce() + Send + Sync>;
#[derive(Debug, Clone, Default)]
pub struct WatchOptions {
  pub filter: Option<WatchFilter>,
  pub debounce_ms: Option<u64>,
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
struct State {
  next_id: u64,
  hooks: HashMap<u64, Hook>,
  ready: bool,
  closed: bool,
  disposer: Option<WatchDisposer>,
  unregister: Option<WatchDisposer>,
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
  fn replace_slot(&self, d: Option<WatchDisposer>, slot: impl FnOnce(&mut State) -> &mut Option<WatchDisposer>) -> Option<WatchDisposer> {
    let mut s = write(&self.state);
    if s.closed { d } else { std::mem::replace(slot(&mut s), d) }
  }
  pub(super) fn set_disposer(&self, d: Option<WatchDisposer>) -> Option<WatchDisposer> {
    self.replace_slot(d, |s| &mut s.disposer)
  }
  pub(super) fn set_unregister(&self, u: Option<WatchDisposer>) -> Option<WatchDisposer> {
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
      let id = s.next_id;
      s.hooks.insert(id, hook);
      (id, s.ready)
    };
    let weak = Arc::downgrade(self);
    (Box::new(move || weak.upgrade().into_iter().for_each(|w| _ = write(&w.state).hooks.remove(&id))), ready)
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
    let (evs, chs) = {
      let s = read(&self.state);
      if s.closed || s.hooks.is_empty() {
        return;
      }
      let (mut e, mut c) = (Vec::new(), Vec::new());
      for h in s.hooks.values() {
        match h {
          Hook::Event(f) => e.push(Arc::clone(f)),
          Hook::Change(f) if ev.is_file() => c.push(Arc::clone(f)),
          _ => {}
        }
      }
      (e, c)
    };
    if chs.is_empty() {
      Self::dispatch(&evs, ev);
    } else {
      Self::dispatch(&evs, ev.clone());
      Self::dispatch(&chs, ev.url);
    }
  }
  pub fn emit_ready(&self) {
    let ls: Vec<_> = {
      let mut s = write(&self.state);
      if s.closed || s.ready {
        return;
      }
      s.ready = true;
      s.hooks.values().filter_map(|h| if let Hook::Ready(f) = h { Some(Arc::clone(f)) } else { None }).collect()
    };
    ls.into_iter().for_each(|l| l());
  }
  pub fn emit_error(&self, err: FsError) {
    let ls: Vec<_> = {
      let s = read(&self.state);
      if s.closed {
        return;
      }
      s.hooks.values().filter_map(|h| if let Hook::Error(f) = h { Some(Arc::clone(f)) } else { None }).collect()
    };
    Self::dispatch(&ls, err);
  }
  pub fn dispose(&self) {
    let (d, u) = {
      let mut s = write(&self.state);
      if s.closed {
        return;
      }
      s.closed = true;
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
