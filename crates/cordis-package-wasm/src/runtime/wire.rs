use super::{handle::WasmPluginObserver, rpc::WasmRpcService};
use crate::abi::WasmEventEnvelope;
use cordis_core::{
  lock::{read, write},
  {Context, CoreError, Disposable, EventKey, EventOptions, SyncMode},
};
use cordis_integrity::fxhash::{FxHashMap, FxHashSet};
use std::{
  cell::Cell,
  collections::hash_map::Entry,
  sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
  sync::{Arc, LazyLock, RwLock, Weak},
  thread::LocalKey,
};
use tokio::{sync::mpsc, sync::mpsc::error::TrySendError};
pub struct WasmEvent;
impl EventKey for WasmEvent {
  const NAME: &'static str = "wasm:event";
  type Mode = SyncMode;
  type Payload = WasmEventEnvelope;
  type Output = ();
}
#[derive(Clone)]
pub(super) struct SharedWasmEvent {
  pub(super) topic: Arc<str>,
  pub(super) payload: Arc<[u8]>,
  pub(super) hops: u8,
}
pub(super) struct ActiveListener {
  pub(super) disposable: Disposable,
  pub(super) active: Arc<AtomicBool>,
  pub(super) owner_fiber_id: u64,
}
pub(super) struct TopicSubscriber {
  pub(super) ref_count: usize,
  pub(super) event_tx: mpsc::Sender<SharedWasmEvent>,
  pub(super) observer: Option<WasmPluginObserver>,
  pub(super) ctx: Context,
}
#[derive(Default)]
pub(super) struct TopicBucket {
  pub(super) subscribers: FxHashMap<u64, TopicSubscriber>,
}
#[derive(Default)]
pub(super) struct TopicsState {
  pub(super) map: FxHashMap<Arc<str>, TopicBucket>,
  pub(super) shared_listener: Option<ActiveListener>,
}
pub(super) struct OwnedService {
  pub(super) owner_id: u64,
  pub(super) rpc: Arc<WasmRpcService>,
}
/// O(1) binary `postcard` byte-bus connecting WASM plugins and host services on a `Context`.
pub struct Wire {
  pub(super) runtime_id: u64,
  pub(super) topics: RwLock<TopicsState>,
  pub(super) topic_count: AtomicUsize,
  pub(super) services: RwLock<FxHashMap<String, OwnedService>>,
  pub(super) service_epoch: AtomicU64,
  pub(super) anchored_on_root: AtomicBool,
}
thread_local! {
  static ACTIVE_WASM_EMIT_HOPS: Cell<Option<u8>> = const { Cell::new(None) };
}
pub(super) struct TlsGuard<T: 'static> {
  pub(super) key: &'static LocalKey<Cell<T>>,
  pub(super) prev: Option<T>,
}
impl<T: 'static> TlsGuard<T> {
  pub(super) fn enter(key: &'static LocalKey<Cell<T>>, value: T) -> Self {
    Self { key, prev: Some(key.with(|c| c.replace(value))) }
  }
}
impl<T: 'static> Drop for TlsGuard<T> {
  fn drop(&mut self) {
    if let Some(prev) = self.prev.take() {
      self.key.with(|c| c.set(prev));
    }
  }
}
pub(super) static WIRE_REGISTRY: LazyLock<RwLock<FxHashMap<u64, Weak<Wire>>>> = LazyLock::new(|| RwLock::new(FxHashMap::default()));
pub(super) const WASM_WIRE_SERVICE: &str = "__cordis_package_wasm::wire";
impl ActiveListener {
  pub(super) fn new(disposable: Disposable, active: Arc<AtomicBool>, owner_fiber_id: u64) -> Self {
    Self { disposable, active, owner_fiber_id }
  }
  pub(super) fn activate(&self) {
    self.active.store(true, Ordering::Release)
  }
  pub(super) fn deactivate(self) -> Disposable {
    self.active.store(false, Ordering::Release);
    self.disposable
  }
}
impl Wire {
  pub(super) fn register_shared_listener(self: &Arc<Self>, ctx: &Context, owner_fiber_id: u64) -> Result<ActiveListener, String> {
    let (weak, active) = (Arc::downgrade(self), Arc::new(AtomicBool::new(false)));
    let active_cb = Arc::clone(&active);
    let opts = if ctx.fiber().is_root() { EventOptions::default().with_global(true) } else { EventOptions::default() };
    let disposable = ctx
      .on::<WasmEvent, _>(
        move |env| {
          if active_cb.load(Ordering::Acquire)
            && ACTIVE_WASM_EMIT_HOPS.with(Cell::get).is_none()
            && let Some(wire) = weak.upgrade()
          {
            let _ = wire.dispatch_to_topic(&env.event_name, Arc::clone(&env.payload), env.hops);
          }
          Ok::<(), CoreError>(())
        },
        opts,
      )
      .map_err(|e| e.to_string())?;
    Ok(ActiveListener::new(disposable, active, owner_fiber_id))
  }
  pub(super) fn subscribe(self: &Arc<Self>, ctx: &Context, fiber_id: u64, topic: &str, event_tx: mpsc::Sender<SharedWasmEvent>, observer: Option<WasmPluginObserver>) -> Result<(), String> {
    let needs_shared = {
      let mut topics = write(&self.topics);
      let bucket = match topics.map.get_mut(topic) {
        Some(b) => b,
        None => topics.map.entry(Arc::from(topic)).or_default(),
      };
      match bucket.subscribers.entry(fiber_id) {
        Entry::Occupied(mut entry) => entry.get_mut().ref_count += 1,
        Entry::Vacant(slot) => {
          slot.insert(TopicSubscriber { ref_count: 1, event_tx, observer, ctx: ctx.clone() });
        }
      }
      self.topic_count.store(topics.map.len(), Ordering::Release);
      topics.shared_listener.is_none()
    };
    if needs_shared {
      let listener = self.register_shared_listener(ctx, fiber_id).inspect_err(|_| self.unsubscribe(fiber_id, topic))?;
      let extra = {
        let mut topics = write(&self.topics);
        if !topics.map.is_empty() && topics.shared_listener.is_none() {
          listener.activate();
          topics.shared_listener = Some(listener);
          None
        } else {
          Some(listener.deactivate())
        }
      };
      if let Some(d) = extra {
        let _ = d.dispose_sync();
      }
    }
    Ok(())
  }
  pub fn for_context(ctx: &Context) -> Result<Arc<Self>, String> {
    let runtime_id = ctx.runtime_id();
    let wire = if let Some(existing) = read(&WIRE_REGISTRY).get(&runtime_id).and_then(Weak::upgrade) {
      existing
    } else {
      let mut reg = write(&WIRE_REGISTRY);
      if let Some(existing) = reg.get(&runtime_id).and_then(Weak::upgrade) {
        existing
      } else {
        let wire = Arc::new(Self {
          runtime_id,
          topics: RwLock::new(TopicsState::default()),
          topic_count: AtomicUsize::new(0),
          services: RwLock::new(FxHashMap::default()),
          service_epoch: AtomicU64::new(0),
          anchored_on_root: AtomicBool::new(false),
        });
        reg.insert(runtime_id, Arc::downgrade(&wire));
        wire
      }
    };
    if !wire.anchored_on_root.load(Ordering::Acquire)
      && ctx.fiber().is_root()
      && wire.anchored_on_root.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire).is_ok()
      && ctx.provide_named(WASM_WIRE_SERVICE, Arc::clone(&wire)).is_err()
    {
      wire.anchored_on_root.store(false, Ordering::Release);
    }
    Ok(wire)
  }
  pub(super) fn dispatch_bucket(topic_key: &Arc<str>, bucket: &TopicBucket, payload: Arc<[u8]>, hops: u8) -> (u32, Vec<WasmPluginObserver>) {
    let (mut shared, mut reached, mut dropped, mut rem) = (Some(SharedWasmEvent { topic: Arc::clone(topic_key), payload, hops }), 0u32, Vec::new(), bucket.subscribers.len());
    for sub in bucket.subscribers.values() {
      rem -= 1;
      let Some(ev) = (if rem == 0 { shared.take() } else { shared.clone() }) else {
        break;
      };
      match sub.event_tx.try_send(ev) {
        Ok(()) => reached = reached.saturating_add(1),
        Err(TrySendError::Full(_) | TrySendError::Closed(_)) => {
          if let Some(obs) = &sub.observer {
            dropped.push(obs.clone());
          }
        }
      }
    }
    (reached, dropped)
  }
  pub(super) fn dispatch_to_topic(&self, topic: &str, payload: Arc<[u8]>, hops: u8) -> u32 {
    if self.topic_count.load(Ordering::Acquire) == 0 {
      return 0;
    }
    let (reached, dropped_info) = {
      let topics = read(&self.topics);
      let Some((k, bucket)) = topics.map.get_key_value(topic) else {
        return 0;
      };
      if bucket.subscribers.is_empty() {
        return 0;
      }
      let (reached, dropped) = Self::dispatch_bucket(k, bucket, payload, hops);
      (reached, (!dropped.is_empty()).then(|| (Arc::clone(k), dropped)))
    };
    if let Some((topic_key, dropped)) = dropped_info {
      for obs in dropped {
        obs.record_dropped_event(&topic_key);
      }
    }
    reached
  }
  pub(super) fn unsubscribe(self: &Arc<Self>, fiber_id: u64, topic: &str) {
    let (shared, candidates) = {
      let mut topics = write(&self.topics);
      let empty = topics.map.get_mut(topic).is_some_and(|bucket| {
        if let Entry::Occupied(mut entry) = bucket.subscribers.entry(fiber_id) {
          entry.get_mut().ref_count = entry.get().ref_count.saturating_sub(1);
          if entry.get().ref_count == 0 {
            entry.remove();
          }
        }
        bucket.subscribers.is_empty()
      });
      if empty {
        topics.map.remove(topic);
      }
      self.topic_count.store(topics.map.len(), Ordering::Release);
      if topics.map.is_empty() {
        (topics.shared_listener.take().map(ActiveListener::deactivate), Vec::new())
      } else if topics.shared_listener.as_ref().is_some_and(|l| l.owner_fiber_id == fiber_id) {
        let old = topics.shared_listener.take().map(ActiveListener::deactivate);
        let (mut seen, mut candidates, mut self_ctx) = (FxHashSet::default(), Vec::new(), None);
        for (&fid, sub) in topics.map.values().flat_map(|b| b.subscribers.iter()) {
          if fid == fiber_id {
            self_ctx.get_or_insert_with(|| sub.ctx.clone());
          } else if seen.insert(fid) {
            candidates.push((fid, sub.ctx.clone()));
          }
        }
        if let Some(ctx) = self_ctx {
          candidates.push((fiber_id, ctx));
        }
        (old, candidates)
      } else {
        (None, Vec::new())
      }
    };
    if let Some(d) = shared {
      let _ = d.dispose_sync();
    }
    for (next_fid, next_ctx) in candidates {
      let Ok(listener) = self.register_shared_listener(&next_ctx, next_fid) else {
        continue;
      };
      let (extra, done) = {
        let mut topics = write(&self.topics);
        if topics.map.is_empty() || topics.shared_listener.is_some() {
          (Some(listener.deactivate()), true)
        } else if topics.map.values().any(|b| b.subscribers.contains_key(&next_fid)) {
          listener.activate();
          topics.shared_listener = Some(listener);
          (None, true)
        } else {
          (Some(listener.deactivate()), false)
        }
      };
      if let Some(d) = extra {
        let _ = d.dispose_sync();
      }
      if done {
        break;
      }
    }
  }
  pub fn publish(&self, root: &Context, topic: &str, payload: Vec<u8>, hops: u8) -> Result<u32, String> {
    self.publish_shared(root, topic, || Arc::from(payload), hops)
  }
  pub(super) fn publish_slice(&self, root: &Context, topic: &str, payload: &[u8], hops: u8) -> Result<u32, String> {
    self.publish_shared(root, topic, || Arc::from(payload), hops)
  }
  fn emit_external(root: &Context, topic: &str, payload: Arc<[u8]>, hops: u8) -> Result<(), String> {
    let (_hops_guard, env) = (TlsGuard::enter(&ACTIVE_WASM_EMIT_HOPS, Some(hops)), WasmEventEnvelope { event_name: topic.to_owned(), payload, hops });
    root.emit::<WasmEvent>(&env).map_err(|e| e.to_string())
  }
  pub fn service_epoch(&self) -> u64 {
    self.service_epoch.load(Ordering::Acquire)
  }
  pub fn try_serve(&self, owner_id: u64, service: impl Into<String>, rpc: Arc<WasmRpcService>) -> Result<(), String> {
    let mut services = write(&self.services);
    match services.entry(service.into()) {
      Entry::Vacant(slot) => {
        slot.insert(OwnedService { owner_id, rpc });
        self.service_epoch.fetch_add(1, Ordering::Release);
        Ok(())
      }
      Entry::Occupied(existing) => Err(format!("service \"{}\" is already registered", existing.key())),
    }
  }
  pub fn unserve_owned(&self, owner_id: u64, service: &str) -> bool {
    let mut services = write(&self.services);
    if services.get(service).is_some_and(|entry| entry.owner_id == owner_id) {
      services.remove(service);
      self.service_epoch.fetch_add(1, Ordering::Release);
      true
    } else {
      false
    }
  }
  pub fn get_service(&self, service: &str) -> Option<Arc<WasmRpcService>> {
    read(&self.services).get(service).map(|entry| Arc::clone(&entry.rpc))
  }
  pub fn topic_count(&self) -> usize {
    self.topic_count.load(Ordering::Acquire)
  }
  pub fn service_count(&self) -> usize {
    read(&self.services).len()
  }
  pub(super) fn publish_shared(&self, root: &Context, topic: &str, into_shared: impl FnOnce() -> Arc<[u8]>, hops: u8) -> Result<u32, String> {
    if self.topic_count.load(Ordering::Acquire) == 0 {
      if !root.has_any_hooks() {
        return Ok(0);
      }
      Self::emit_external(root, topic, into_shared(), hops)?;
      return Ok(0);
    }
    let (reached, dropped_info, ext_shared) = {
      let topics = read(&self.topics);
      let entry = topics.map.get_key_value(topic);
      let (has_local_subs, ext_wasm) = (entry.is_some_and(|(_, bucket)| !bucket.subscribers.is_empty()), root.has_any_hooks());
      if !has_local_subs && !ext_wasm {
        return Ok(0);
      }
      let shared = into_shared();
      if let Some((k, bucket)) = entry.filter(|(_, b)| !b.subscribers.is_empty()) {
        let ext_payload = ext_wasm.then(|| Arc::clone(&shared));
        let (reached, dropped) = Self::dispatch_bucket(k, bucket, shared, hops);
        (reached, (!dropped.is_empty()).then(|| (Arc::clone(k), dropped)), ext_payload)
      } else {
        (0, None, Some(shared))
      }
    };
    if let Some((topic_key, dropped)) = dropped_info {
      for obs in dropped {
        obs.record_dropped_event(&topic_key);
      }
    }
    if let Some(shared) = ext_shared {
      Self::emit_external(root, topic, shared, hops)?;
    }
    Ok(reached)
  }
}
impl Drop for Wire {
  fn drop(&mut self) {
    {
      let mut reg = write(&WIRE_REGISTRY);
      if reg.get(&self.runtime_id).is_some_and(|w| w.strong_count() == 0) {
        reg.remove(&self.runtime_id);
      }
    }
    let shared = {
      let mut topics = write(&self.topics);
      topics.map.clear();
      self.topic_count.store(0, Ordering::Release);
      topics.shared_listener.take().map(ActiveListener::deactivate)
    };
    if let Some(d) = shared {
      drop(d.dispose_sync());
    }
  }
}
