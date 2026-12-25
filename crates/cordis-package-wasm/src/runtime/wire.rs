use super::handle::WasmPluginObserver;
use super::rpc::WasmRpcService;
use crate::abi::WasmEventEnvelope;
use cordis_core::lock::{lock, read, write};
use cordis_core::{Context, CoreError, Disposable, EventKey, EventOptions, SyncMode};
use std::cell::Cell;
use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::LocalKey;
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;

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

pub(super) static WIRE_INIT_LOCK: Mutex<()> = Mutex::new(());
pub(super) const WASM_WIRE_SERVICE: &str = "__cordis_package_wasm::wire";

pub(super) struct ActiveListener {
  pub(super) disposable: Disposable,
  pub(super) active: Arc<AtomicBool>,
}

impl ActiveListener {
  pub(super) fn new(disposable: Disposable, active: Arc<AtomicBool>) -> Self {
    Self { disposable, active }
  }

  pub(super) fn activate(&self) {
    self.active.store(true, Ordering::Release);
  }

  pub(super) fn deactivate(self) -> Disposable {
    self.active.store(false, Ordering::Release);
    self.disposable
  }
}

pub(super) struct TopicSubscriber {
  pub(super) ref_count: usize,
  pub(super) event_tx: mpsc::Sender<SharedWasmEvent>,
  pub(super) observer: Option<WasmPluginObserver>,
}

#[derive(Default)]
pub(super) struct TopicBucket {
  pub(super) subscribers: Vec<(u64, TopicSubscriber)>,
}

#[derive(Default)]
pub(super) struct TopicsState {
  pub(super) map: HashMap<Arc<str>, TopicBucket>,
  pub(super) shared_listener: Option<ActiveListener>,
}

pub(super) struct OwnedService {
  pub(super) owner_id: u64,
  pub(super) rpc: Arc<WasmRpcService>,
}

/// O(1) binary `postcard` byte-bus connecting WASM plugins and host services on a `Context`.
pub struct Wire {
  pub(super) topics: RwLock<TopicsState>,
  pub(super) topic_count: AtomicUsize,
  pub(super) services: RwLock<HashMap<String, OwnedService>>,
  pub(super) service_epoch: AtomicU64,
}

impl Wire {
  pub fn for_context(ctx: &Context) -> Result<Arc<Self>, String> {
    let root = ctx.root();
    if let Some(existing) = root.get_named::<Self>(WASM_WIRE_SERVICE) {
      return Ok(existing.into_inner());
    }
    let _guard = lock(&WIRE_INIT_LOCK);
    if let Some(existing) = root.get_named::<Self>(WASM_WIRE_SERVICE) {
      return Ok(existing.into_inner());
    }
    let wire = Arc::new(Self { topics: RwLock::new(TopicsState::default()), topic_count: AtomicUsize::new(0), services: RwLock::new(HashMap::new()), service_epoch: AtomicU64::new(0) });
    let _ = root.provide_named(WASM_WIRE_SERVICE, Arc::clone(&wire)).map_err(|e| e.to_string())?;
    Ok(wire)
  }

  pub(super) fn register_shared_listener(self: &Arc<Self>, root: &Context) -> Result<ActiveListener, String> {
    let weak = Arc::downgrade(self);
    let active = Arc::new(AtomicBool::new(false));
    let active_cb = Arc::clone(&active);
    let disposable = root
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
        EventOptions::default(),
      )
      .map_err(|e| e.to_string())?;
    Ok(ActiveListener::new(disposable, active))
  }

  pub(super) fn dispatch_bucket(topic_key: &Arc<str>, bucket: &TopicBucket, payload: Arc<[u8]>, hops: u8) -> (u32, Vec<WasmPluginObserver>) {
    let mut shared = Some(SharedWasmEvent { topic: Arc::clone(topic_key), payload, hops });
    let mut reached = 0u32;
    let mut dropped = Vec::new();
    let mut remaining = bucket.subscribers.len();
    for (_, sub) in &bucket.subscribers {
      remaining -= 1;
      let ev = if remaining == 0 {
        match shared.take() {
          Some(s) => s,
          None => break,
        }
      } else {
        match shared.as_ref() {
          Some(s) => s.clone(),
          None => break,
        }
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

  pub(super) fn subscribe(self: &Arc<Self>, root: &Context, fiber_id: u64, topic: &str, event_tx: mpsc::Sender<SharedWasmEvent>, observer: Option<WasmPluginObserver>) -> Result<(), String> {
    let needs_shared = {
      let mut topics = write(&self.topics);
      let bucket = match topics.map.get_mut(topic) {
        Some(b) => b,
        None => topics.map.entry(Arc::from(topic)).or_default(),
      };
      match bucket.subscribers.iter_mut().find(|(id, _)| *id == fiber_id) {
        Some((_, entry)) => entry.ref_count += 1,
        None => {
          bucket.subscribers.push((fiber_id, TopicSubscriber { ref_count: 1, event_tx, observer }));
        }
      }
      self.topic_count.store(topics.map.len(), Ordering::Release);
      topics.shared_listener.is_none()
    };
    if needs_shared {
      let listener = match self.register_shared_listener(root) {
        Ok(listener) => listener,
        Err(err) => {
          self.unsubscribe(fiber_id, topic);
          return Err(err);
        }
      };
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

  pub(super) fn unsubscribe(&self, fiber_id: u64, topic: &str) {
    let shared = {
      let mut topics = write(&self.topics);
      let empty = if let Some(bucket) = topics.map.get_mut(topic) {
        if let Some(pos) = bucket.subscribers.iter().position(|(id, _)| *id == fiber_id) {
          bucket.subscribers[pos].1.ref_count = bucket.subscribers[pos].1.ref_count.saturating_sub(1);
          if bucket.subscribers[pos].1.ref_count == 0 {
            bucket.subscribers.swap_remove(pos);
          }
        }
        bucket.subscribers.is_empty()
      } else {
        false
      };
      if empty {
        topics.map.remove(topic);
      }
      self.topic_count.store(topics.map.len(), Ordering::Release);
      topics.map.is_empty().then(|| topics.shared_listener.take().map(ActiveListener::deactivate)).flatten()
    };
    if let Some(d) = shared {
      let _ = d.dispose_sync();
    }
  }

  pub fn publish(&self, root: &Context, topic: &str, payload: Vec<u8>, hops: u8) -> Result<u32, String> {
    self.publish_shared(root, topic, || Arc::from(payload), hops)
  }

  pub(super) fn publish_slice(&self, root: &Context, topic: &str, payload: &[u8], hops: u8) -> Result<u32, String> {
    self.publish_shared(root, topic, || Arc::from(payload), hops)
  }

  pub(super) fn publish_shared(&self, root: &Context, topic: &str, into_shared: impl FnOnce() -> Arc<[u8]>, hops: u8) -> Result<u32, String> {
    if self.topic_count.load(Ordering::Acquire) == 0 {
      if !root.has_any_hooks() || root.listener_count_of::<WasmEvent>() == 0 {
        return Ok(0);
      }
      let shared = into_shared();
      let _hops_guard = TlsGuard::enter(&ACTIVE_WASM_EMIT_HOPS, Some(hops));
      let env = WasmEventEnvelope { event_name: topic.to_owned(), payload: shared, hops };
      root.emit::<WasmEvent>(&env).map_err(|e| e.to_string())?;
      return Ok(0);
    }
    let (reached, dropped_info, ext_shared) = {
      let topics = read(&self.topics);
      let own_shared = usize::from(topics.shared_listener.is_some());
      let entry = topics.map.get_key_value(topic);
      let has_local_subs = entry.is_some_and(|(_, bucket)| !bucket.subscribers.is_empty());
      let ext_wasm = root.listener_count_of::<WasmEvent>() > own_shared;
      if !has_local_subs && !ext_wasm {
        return Ok(0);
      }
      let shared = into_shared();
      if let Some((k, bucket)) = entry.filter(|(_, b)| !b.subscribers.is_empty()) {
        let ext_payload = ext_wasm.then(|| Arc::clone(&shared));
        let (reached, dropped) = Self::dispatch_bucket(k, bucket, shared, hops);
        let dropped_info = (!dropped.is_empty()).then(|| (Arc::clone(k), dropped));
        (reached, dropped_info, ext_payload)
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
      let _hops_guard = TlsGuard::enter(&ACTIVE_WASM_EMIT_HOPS, Some(hops));
      let env = WasmEventEnvelope { event_name: topic.to_owned(), payload: shared, hops };
      root.emit::<WasmEvent>(&env).map_err(|e| e.to_string())?;
    }
    Ok(reached)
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
}

impl Drop for Wire {
  fn drop(&mut self) {
    let shared = {
      let mut topics = write(&self.topics);
      topics.map.clear();
      self.topic_count.store(0, Ordering::Release);
      topics.shared_listener.take().map(ActiveListener::deactivate)
    };
    if let Some(d) = shared {
      let _ = d.dispose_sync();
    }
  }
}
