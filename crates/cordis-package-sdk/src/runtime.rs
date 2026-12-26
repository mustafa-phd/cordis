//! Guest byte-bus runtime, local callback dispatch, and declarative RPC router.

use crate::codec::{DEFAULT_MAX_WIRE_DEPTH, DEFAULT_MAX_WIRE_PAYLOAD_BYTES, GuestError};
use crate::{HostLogLevel, String, Vec, decode_str, encode_str, format, host, vec};
use alloc::boxed::Box;
use alloc::rc::Rc;
use cordis_integrity::codec::PostcardDecodeError;
use cordis_integrity::fxhash::{fx_hash_str, fx_hash_str_pair};
use core::cell::{Cell, RefCell};
use serde::Serialize;
use serde::de::DeserializeOwned;

type EventHandler = dyn FnMut(&[u8]) -> Result<(), String> + Send;
type RpcHandler = dyn FnMut(&str, &[u8]) -> Result<Vec<u8>, String> + Send;
type CallbackHandler = dyn FnMut(&[u8]) -> Result<Vec<u8>, String> + Send;
type DisposeCallback = Box<dyn FnOnce() + Send>;

// --- FxHash + flat open-addressing O(1) dispatch tables ---

trait FlatKey: Sized {
  type Lookup<'a>: Copy;
  fn hash(lookup: Self::Lookup<'_>) -> u64;
  fn matches(&self, lookup: Self::Lookup<'_>) -> bool;
  fn from_lookup(lookup: Self::Lookup<'_>) -> Self;
}

struct StrKey(Box<str>);

impl FlatKey for StrKey {
  type Lookup<'a> = &'a str;

  #[inline(always)]
  fn hash(lookup: &str) -> u64 {
    fx_hash_str(lookup)
  }

  #[inline(always)]
  fn matches(&self, lookup: &str) -> bool {
    &*self.0 == lookup
  }

  #[inline]
  fn from_lookup(lookup: &str) -> Self {
    Self(Box::from(lookup))
  }
}

struct PairKey {
  key: Box<str>,
  a_len: usize,
}

impl FlatKey for PairKey {
  type Lookup<'a> = (&'a str, &'a str);

  #[inline(always)]
  fn hash((a, b): (&str, &str)) -> u64 {
    fx_hash_str_pair(a, b)
  }

  #[inline(always)]
  fn matches(&self, (a, b): (&str, &str)) -> bool {
    let kb = self.key.as_bytes();
    self.a_len == a.len() && kb.len() == a.len() + b.len() && kb.starts_with(a.as_bytes()) && kb.ends_with(b.as_bytes())
  }

  #[inline]
  fn from_lookup((a, b): (&str, &str)) -> Self {
    let mut s = String::with_capacity(a.len() + b.len());
    s.push_str(a);
    s.push_str(b);
    Self { key: s.into_boxed_str(), a_len: a.len() }
  }
}

struct Slot<K, V> {
  hash: u64,
  key: K,
  val: V,
}

struct FlatTable<K: FlatKey, V> {
  slots: Vec<Option<Slot<K, V>>>,
  len: usize,
}

impl<K: FlatKey, V> Default for FlatTable<K, V> {
  fn default() -> Self {
    Self { slots: Vec::new(), len: 0 }
  }
}

impl<K: FlatKey, V> FlatTable<K, V> {
  #[inline]
  fn is_empty(&self) -> bool {
    self.len == 0
  }

  fn grow(&mut self) {
    let new_cap = (self.slots.len() * 2).max(16);
    let mask = new_cap - 1;
    let mut next: Vec<Option<Slot<K, V>>> = Vec::with_capacity(new_cap);
    next.resize_with(new_cap, || None);
    for slot in self.slots.drain(..).flatten() {
      let mut idx = (slot.hash as usize) & mask;
      while next[idx].is_some() {
        idx = (idx + 1) & mask;
      }
      next[idx] = Some(slot);
    }
    self.slots = next;
  }

  #[inline(always)]
  fn get(&self, key: K::Lookup<'_>) -> Option<&V> {
    if self.len == 0 {
      return None;
    }
    let hash = K::hash(key);
    let mask = self.slots.len() - 1;
    let mut idx = (hash as usize) & mask;
    while let Some(slot) = &self.slots[idx] {
      if slot.hash == hash && slot.key.matches(key) {
        return Some(&slot.val);
      }
      idx = (idx + 1) & mask;
    }
    None
  }

  #[inline(always)]
  fn get_mut(&mut self, key: K::Lookup<'_>) -> Option<&mut V> {
    if self.len == 0 {
      return None;
    }
    let hash = K::hash(key);
    let mask = self.slots.len() - 1;
    let mut idx = (hash as usize) & mask;
    while let Some(slot) = &self.slots[idx] {
      if slot.hash == hash && slot.key.matches(key) {
        return self.slots[idx].as_mut().map(|s| &mut s.val);
      }
      idx = (idx + 1) & mask;
    }
    None
  }

  fn upsert(&mut self, key: K::Lookup<'_>, val: V) {
    if (self.len + 1) * 2 > self.slots.len() {
      self.grow();
    }
    let hash = K::hash(key);
    let mask = self.slots.len() - 1;
    let mut idx = (hash as usize) & mask;
    while let Some(slot) = &mut self.slots[idx] {
      if slot.hash == hash && slot.key.matches(key) {
        slot.val = val;
        return;
      }
      idx = (idx + 1) & mask;
    }
    self.slots[idx] = Some(Slot { hash, key: K::from_lookup(key), val });
    self.len += 1;
  }

  fn remove(&mut self, key: K::Lookup<'_>) -> bool {
    if self.len == 0 {
      return false;
    }
    let hash = K::hash(key);
    let mask = self.slots.len() - 1;
    let mut idx = (hash as usize) & mask;
    while let Some(slot) = &self.slots[idx] {
      if slot.hash == hash && slot.key.matches(key) {
        // Backward-shift deletion to preserve open-addressing probe chains without tombstones.
        self.slots[idx] = None;
        self.len -= 1;
        let mut hole = idx;
        let mut cur = (idx + 1) & mask;
        while let Some(cand) = &self.slots[cur] {
          let ideal = (cand.hash as usize) & mask;
          let dist_cur = cur.wrapping_sub(ideal) & mask;
          let dist_hole = hole.wrapping_sub(ideal) & mask;
          if dist_hole < dist_cur {
            self.slots[hole] = self.slots[cur].take();
            hole = cur;
          }
          cur = (cur + 1) & mask;
        }
        return true;
      }
      idx = (idx + 1) & mask;
    }
    false
  }
}

type FlatStrTable<V> = FlatTable<StrKey, V>;
type FlatPairTable<V> = FlatTable<PairKey, V>;

// --- Stack-to-scratch bounded postcard encoder ---

const STACK_ENCODE_CAP: usize = 128;
const MAX_SCRATCH_CAP: usize = 64 * 1024;
const MAX_SCRATCH_SPILL: usize = 5;

enum EncodeBuf {
  Stack { buf: [u8; STACK_ENCODE_CAP], len: usize },
  Heap(Vec<u8>),
}

impl EncodeBuf {
  #[inline]
  const fn new() -> Self {
    Self::Stack { buf: [0u8; STACK_ENCODE_CAP], len: 0 }
  }

  #[inline]
  fn as_slice(&self) -> &[u8] {
    match self {
      Self::Stack { buf, len } => &buf[..*len],
      Self::Heap(v) => v.as_slice(),
    }
  }

  #[cold]
  fn spill_to_heap(&mut self, extra: usize, overflow_size: &mut usize) -> Result<&mut Vec<u8>, postcard::Error> {
    let (cur_len, stack_copy) = match self {
      Self::Stack { buf, len } => (*len, Some((*buf, *len))),
      Self::Heap(v) => return Ok(v),
    };
    let needed = cur_len.saturating_add(extra);
    if needed > DEFAULT_MAX_WIRE_PAYLOAD_BYTES {
      *overflow_size = needed;
      return Err(postcard::Error::SerializeBufferFull);
    }
    let mut v = take_scratch(needed);
    if let Some((buf, len)) = stack_copy {
      v.extend_from_slice(&buf[..len]);
    }
    *self = Self::Heap(v);
    match self {
      Self::Heap(v) => Ok(v),
      Self::Stack { .. } => {
        *overflow_size = needed;
        Err(postcard::Error::SerializeBufferFull)
      }
    }
  }
}

struct EncodeBufFlavor<'a> {
  buf: &'a mut EncodeBuf,
  overflow_size: &'a mut usize,
}

impl postcard::ser_flavors::Flavor for EncodeBufFlavor<'_> {
  type Output = ();

  #[inline]
  fn try_push(&mut self, b: u8) -> Result<(), postcard::Error> {
    match self.buf {
      EncodeBuf::Stack { buf, len } if *len < STACK_ENCODE_CAP => {
        buf[*len] = b;
        *len += 1;
        Ok(())
      }
      EncodeBuf::Stack { .. } => {
        let v = self.buf.spill_to_heap(1, self.overflow_size)?;
        v.push(b);
        Ok(())
      }
      EncodeBuf::Heap(v) => {
        let next = v.len().saturating_add(1);
        if next > DEFAULT_MAX_WIRE_PAYLOAD_BYTES {
          *self.overflow_size = next;
          return Err(postcard::Error::SerializeBufferFull);
        }
        v.push(b);
        Ok(())
      }
    }
  }

  #[inline]
  fn try_extend(&mut self, bytes: &[u8]) -> Result<(), postcard::Error> {
    match self.buf {
      EncodeBuf::Stack { buf, len } if bytes.len() <= STACK_ENCODE_CAP - *len => {
        if let [b] = bytes {
          buf[*len] = *b;
          *len += 1;
        } else {
          let end = *len + bytes.len();
          buf[*len..end].copy_from_slice(bytes);
          *len = end;
        }
        Ok(())
      }
      EncodeBuf::Stack { .. } => {
        let v = self.buf.spill_to_heap(bytes.len(), self.overflow_size)?;
        v.extend_from_slice(bytes);
        Ok(())
      }
      EncodeBuf::Heap(v) => {
        let next = v.len().saturating_add(bytes.len());
        if next > DEFAULT_MAX_WIRE_PAYLOAD_BYTES {
          *self.overflow_size = next;
          return Err(postcard::Error::SerializeBufferFull);
        }
        v.extend_from_slice(bytes);
        Ok(())
      }
    }
  }

  #[inline]
  fn finalize(self) -> Result<Self::Output, postcard::Error> {
    Ok(())
  }
}

impl Drop for EncodeBuf {
  #[inline]
  fn drop(&mut self) {
    if let Self::Heap(buf) = self {
      let mut v = core::mem::take(buf);
      if v.capacity() > 0 && v.capacity() <= MAX_SCRATCH_CAP {
        v.clear();
        let prev = SCRATCH_FAST.with(|c| c.replace(v));
        if prev.capacity() > 0 {
          SCRATCH_SPILL.with(|p| {
            let mut pool = p.borrow_mut();
            if pool.len() < MAX_SCRATCH_SPILL {
              pool.push(prev);
            }
          });
        }
      }
    }
  }
}

fn take_scratch(min_cap: usize) -> Vec<u8> {
  let mut v = SCRATCH_FAST.with(Cell::take);
  if v.capacity() == 0 {
    v = SCRATCH_SPILL.with(|p| p.borrow_mut().pop()).unwrap_or_default();
  }
  v.clear();
  if v.capacity() < min_cap {
    v.reserve(min_cap - v.len());
  }
  v
}

/// Zero-allocation-on-error bounded postcard decoder for speculative callers.
#[inline]
pub(crate) fn decode_raw<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, PostcardDecodeError> {
  cordis_integrity::codec::decode_postcard_with_limits(bytes, DEFAULT_MAX_WIRE_PAYLOAD_BYTES, DEFAULT_MAX_WIRE_DEPTH)
}

/// Fast inline bounded-size and bounded-depth postcard decoder.
#[inline]
pub(crate) fn decode_fast<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, GuestError> {
  decode_raw(bytes).map_err(GuestError::from)
}

/// Encodes `value` with single-pass stack-to-scratch bounded `postcard` serialization and passes `&[u8]` to `f`.
#[inline]
pub(crate) fn with_encoded<T: Serialize + ?Sized, R>(value: &T, f: impl FnOnce(&[u8]) -> R) -> Result<R, GuestError> {
  let mut buf = EncodeBuf::new();
  let mut overflow_size = 0usize;
  let flavor = EncodeBufFlavor { buf: &mut buf, overflow_size: &mut overflow_size };
  match postcard::serialize_with_flavor(value, flavor) {
    Ok(()) => Ok(f(buf.as_slice())),
    Err(postcard::Error::SerializeBufferFull) if overflow_size > 0 => Err(GuestError::PayloadTooLarge { size: overflow_size, limit: DEFAULT_MAX_WIRE_PAYLOAD_BYTES }),
    Err(err) => Err(GuestError::Postcard(err)),
  }
}

/// Encodes `value` into a bounded `Vec<u8>` via direct single-pass `postcard` serialization.
#[inline]
pub(crate) fn encode_to_vec<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, GuestError> {
  crate::codec::encode(value)
}

// --- Thread-local runtime state ---

#[derive(Default)]
struct RuntimeState {
  event_handlers: FlatStrTable<Vec<Rc<RefCell<EventHandler>>>>,
  callback_handlers: FlatPairTable<Rc<RefCell<CallbackHandler>>>,
  service_handlers: FlatStrTable<Rc<RefCell<RpcHandler>>>,
  disposers: Vec<DisposeCallback>,
}

std::thread_local! {
  static RUNTIME: RefCell<RuntimeState> = RefCell::new(RuntimeState::default());
  static HAS_EVENTS: Cell<bool> = const { Cell::new(false) };
  static SCRATCH_FAST: Cell<Vec<u8>> = const { Cell::new(Vec::new()) };
  static SCRATCH_SPILL: RefCell<Vec<Vec<u8>>> = const { RefCell::new(Vec::new()) };
}

#[inline]
fn with_state<R>(f: impl FnOnce(&mut RuntimeState) -> R) -> R {
  RUNTIME.with(|cell| f(&mut cell.borrow_mut()))
}

#[inline]
fn with_state_ref<R>(f: impl FnOnce(&RuntimeState) -> R) -> R {
  RUNTIME.with(|cell| f(&cell.borrow()))
}

/// Logs a message to the host log sink.
pub fn log(level: HostLogLevel, message: &str) {
  host::log(level, message);
}

macro_rules! host_log_fns {
  ($($name:ident => $level:ident;)*) => { $(pub fn $name(message: &str) { log(HostLogLevel::$level, message); })* };
}
host_log_fns! { trace => Trace; debug => Debug; info => Info; warn => Warn; error => Error; }

/// Subscribes to `topic` and invokes `handler` with `postcard`-decoded payloads.
pub fn on<T: DeserializeOwned + 'static, F: FnMut(T) -> Result<(), String> + Send + 'static>(topic: &str, mut handler: F) -> Result<(), GuestError> {
  on_raw(topic, move |payload| handler(decode_str(payload)?))
}

/// Subscribes to `topic` with a raw byte handler.
pub fn on_raw<F: FnMut(&[u8]) -> Result<(), String> + Send + 'static>(topic: &str, handler: F) -> Result<(), GuestError> {
  host::subscribe(topic).map_err(GuestError::Host)?;
  with_state(|state| {
    let cb: Rc<RefCell<EventHandler>> = Rc::new(RefCell::new(handler));
    if let Some(list) = state.event_handlers.get_mut(topic) {
      list.push(cb);
    } else {
      state.event_handlers.upsert(topic, vec![cb]);
    }
  });
  HAS_EVENTS.with(|f| f.set(true));
  Ok(())
}

/// Encodes `value` with `postcard` and emits it on `topic`.
pub fn emit<T: Serialize + ?Sized>(topic: &str, value: &T) -> Result<u32, GuestError> {
  with_encoded(value, |bytes| host::emit(topic, bytes).map_err(GuestError::Host))?
}

/// Emits raw bytes on `topic`.
pub fn emit_raw(topic: &str, payload: &[u8]) -> Result<u32, GuestError> {
  host::emit(topic, payload).map_err(GuestError::Host)
}

/// Registers a service RPC handler on the byte-bus via `host::provide`.
pub fn provide<F: FnMut(&str, &[u8]) -> Result<Vec<u8>, String> + Send + 'static>(service: &str, handler: F) -> Result<(), GuestError> {
  host::provide(service).map_err(GuestError::Host)?;
  with_state(|state| {
    let h: Rc<RefCell<RpcHandler>> = Rc::new(RefCell::new(handler));
    state.service_handlers.upsert(service, h);
  });
  Ok(())
}

#[inline]
fn typed_callback<Req: DeserializeOwned + 'static, Res: Serialize + 'static, F: FnMut(Req) -> Result<Res, String> + Send + 'static>(
  mut handler: F,
) -> impl FnMut(&[u8]) -> Result<Vec<u8>, String> + Send + 'static {
  move |payload| encode_str(&handler(decode_str(payload)?)?)
}

/// Registers a typed local `(service, method)` callback without calling `host::provide`.
pub fn register_callback<Req: DeserializeOwned + 'static, Res: Serialize + 'static, F: FnMut(Req) -> Result<Res, String> + Send + 'static>(service: &str, method: &str, handler: F) {
  register_callback_raw(service, method, typed_callback(handler));
}

/// Registers a raw byte local `(service, method)` callback without calling `host::provide`.
pub fn register_callback_raw<F: FnMut(&[u8]) -> Result<Vec<u8>, String> + Send + 'static>(service: &str, method: &str, handler: F) {
  with_state(|state| {
    let cb: Rc<RefCell<CallbackHandler>> = Rc::new(RefCell::new(handler));
    state.callback_handlers.upsert((service, method), cb);
  });
}

/// Removes a local `(service, method)` callback.
pub fn unregister_callback(service: &str, method: &str) -> bool {
  with_state(|state| state.callback_handlers.remove((service, method)))
}

/// Calls a host or guest service over the binary `postcard` byte-bus.
pub fn call<Req: Serialize + ?Sized, Res: DeserializeOwned>(service: &str, method: &str, req: &Req) -> Result<Res, GuestError> {
  decode_fast(&with_encoded(req, |payload| host::call(service, method, payload).map_err(GuestError::Host))??)
}

/// Calls a host or guest service with raw bytes over the byte-bus.
#[inline]
pub fn call_raw(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
  host::call(service, method, payload)
}

/// Registers a callback to execute during `guest.dispose`.
pub fn on_dispose<F: FnOnce() + Send + 'static>(cb: F) {
  with_state(|state| state.disposers.push(Box::new(cb)));
}

#[inline(never)]
fn no_handler_err(service: &str, method: &str) -> String {
  let mut s = String::with_capacity(46 + service.len() + method.len());
  s.push_str("no handler registered for service \"");
  s.push_str(service);
  s.push_str("\" method \"");
  s.push_str(method);
  s.push('"');
  s
}

#[cold]
fn reentrant_call_err(service: &str, method: &str) -> String {
  format!("reentrant call to service \"{service}\" method \"{method}\"")
}

#[cold]
fn reentrant_event_err(topic: &str) -> String {
  format!("reentrant event dispatch for topic \"{topic}\"")
}

#[inline(never)]
fn unknown_method_err(method: &str) -> String {
  let mut s = String::with_capacity(17 + method.len());
  s.push_str("unknown method \"");
  s.push_str(method);
  s.push('"');
  s
}

enum EventBatch {
  Empty,
  One(Rc<RefCell<EventHandler>>),
  Inline { items: [Option<Rc<RefCell<EventHandler>>>; 8], len: usize },
  Spill(Vec<Rc<RefCell<EventHandler>>>),
}

/// Dispatches an incoming `guest.on-event` call to registered topic handlers.
#[inline]
pub fn dispatch_event(topic: &str, payload: &[u8]) -> Result<(), String> {
  if !HAS_EVENTS.with(Cell::get) {
    return Ok(());
  }
  let batch = with_state_ref(|state| {
    let Some(list) = state.event_handlers.get(topic) else {
      return EventBatch::Empty;
    };
    match list.as_slice() {
      [] => EventBatch::Empty,
      [single] => EventBatch::One(Rc::clone(single)),
      many if many.len() <= 8 => {
        let mut items: [Option<Rc<RefCell<EventHandler>>>; 8] = [None, None, None, None, None, None, None, None];
        for (slot, h) in items.iter_mut().zip(many.iter()) {
          *slot = Some(Rc::clone(h));
        }
        EventBatch::Inline { items, len: many.len() }
      }
      many => EventBatch::Spill(many.to_vec()),
    }
  });
  match batch {
    EventBatch::Empty => Ok(()),
    EventBatch::One(h) => h.try_borrow_mut().map_err(|_| reentrant_event_err(topic))?(payload),
    EventBatch::Inline { items, len } => {
      for h in items[..len].iter().flatten() {
        h.try_borrow_mut().map_err(|_| reentrant_event_err(topic))?(payload)?;
      }
      Ok(())
    }
    EventBatch::Spill(handlers) => {
      for h in handlers {
        h.try_borrow_mut().map_err(|_| reentrant_event_err(topic))?(payload)?;
      }
      Ok(())
    }
  }
}

enum DispatchTarget {
  Callback(Rc<RefCell<CallbackHandler>>),
  Service(Rc<RefCell<RpcHandler>>),
}

/// Dispatches an incoming `guest.on-call` request to a local callback or service handler.
#[inline]
pub fn dispatch_call(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
  let target = with_state_ref(|s| {
    if let Some(cb) = s.callback_handlers.get((service, method)) {
      return Some(DispatchTarget::Callback(Rc::clone(cb)));
    }
    if s.service_handlers.is_empty() {
      return None;
    }
    s.service_handlers.get(service).map(|h| DispatchTarget::Service(Rc::clone(h)))
  });
  match target {
    Some(DispatchTarget::Callback(cb)) => cb.try_borrow_mut().map_err(|_| reentrant_call_err(service, method))?(payload),
    Some(DispatchTarget::Service(handler)) => handler.try_borrow_mut().map_err(|_| reentrant_call_err(service, method))?(method, payload),
    None => Err(no_handler_err(service, method)),
  }
}

/// Runs all registered disposers in LIFO order and clears runtime state.
pub fn run_disposers() {
  HAS_EVENTS.with(|f| f.set(false));
  let RuntimeState { disposers, .. } = with_state(core::mem::take);
  disposers.into_iter().rev().for_each(|cb| cb());
}

/// Declarative method dispatcher for a guest-provided RPC service.
#[derive(Default)]
pub struct ServiceRouter {
  handlers: FlatStrTable<Box<CallbackHandler>>,
}

impl ServiceRouter {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn method<Req: DeserializeOwned + 'static, Res: Serialize + 'static, F: FnMut(Req) -> Result<Res, String> + Send + 'static>(self, name: impl Into<String>, handler: F) -> Self {
    self.method_raw(name, typed_callback(handler))
  }
  pub fn method_raw<F: FnMut(&[u8]) -> Result<Vec<u8>, String> + Send + 'static>(mut self, name: impl Into<String>, handler: F) -> Self {
    let key = name.into();
    self.handlers.upsert(&key, Box::new(handler));
    self
  }
  #[inline]
  pub fn dispatch(&mut self, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    self.handlers.get_mut(method).map_or_else(|| Err(unknown_method_err(method)), |h| h(payload))
  }
  pub fn register(mut self, service: &str) -> Result<(), GuestError> {
    provide(service, move |method, payload| self.dispatch(method, payload))
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub use crate::host::{NativeHostOverride, with_native_host};
