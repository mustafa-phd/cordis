//! Guest byte-bus runtime, local callback dispatch, and declarative RPC router.
use crate::codec::{DEFAULT_MAX_WIRE_DEPTH, DEFAULT_MAX_WIRE_PAYLOAD_BYTES, GuestError};
use crate::{HostLogLevel, String, Vec, decode_str, encode_str, host, vec};
use alloc::boxed::Box;
use alloc::rc::Rc;
use cordis_integrity::HeapTable;
use cordis_integrity::codec::PostcardDecodeError;
use cordis_integrity::fxhash::{fx_hash_str, fx_hash_str_pair};
use core::cell::{Cell, RefCell};
use serde::Serialize;
use serde::de::DeserializeOwned;
type EventHandler = dyn FnMut(&[u8]) -> Result<(), String> + Send;
type RpcHandler = dyn FnMut(&str, &[u8]) -> Result<Vec<u8>, String> + Send;
type CallbackHandler = dyn FnMut(&[u8]) -> Result<Vec<u8>, String> + Send;
type DisposeCallback = Box<dyn FnOnce() + Send>;
// --- FxHash + HeapTable O(1) dispatch helpers ---
struct PairKey {
  key: Box<str>,
  a_len: usize,
}
impl PairKey {
  #[inline(always)]
  fn matches(&self, (a, b): (&str, &str)) -> bool {
    let kb = self.key.as_bytes();
    self.a_len == a.len() && kb.len() == a.len() + b.len() && kb.starts_with(a.as_bytes()) && kb.ends_with(b.as_bytes())
  }
  #[inline]
  fn from_pair((a, b): (&str, &str)) -> Self {
    let mut s = String::with_capacity(a.len() + b.len());
    s.push_str(a);
    s.push_str(b);
    Self { key: s.into_boxed_str(), a_len: a.len() }
  }
}
macro_rules! impl_heap_table_wrapper {
  ($name:ident, $key:ty, $lookup:ty, $hash:expr, |$k:ident, $lk:ident| $eq:expr, $make:expr) => {
    struct $name<V>(HeapTable<$key, V>);
    impl<V> Default for $name<V> {
      fn default() -> Self {
        Self(HeapTable::with_seed(0))
      }
    }
    impl<V> $name<V> {
      #[inline(always)]
      fn get(&self, $lk: $lookup) -> Option<&V> {
        self.0.get_by_hash($hash($lk), |$k| $eq)
      }
      fn upsert(&mut self, $lk: $lookup, val: V) {
        self.0.upsert_by_hash($hash($lk), |$k| $eq, || $make($lk), val, true);
      }
    }
  };
}
impl_heap_table_wrapper!(StrTable, Box<str>, &str, fx_hash_str, |k, key| &**k == key, Box::from);
impl<V> StrTable<V> {
  #[inline]
  fn is_empty(&self) -> bool {
    self.0.is_empty()
  }
  #[inline(always)]
  fn get_mut(&mut self, key: &str) -> Option<&mut V> {
    self.0.get_mut_by_hash(fx_hash_str(key), |k| &**k == key)
  }
}
impl_heap_table_wrapper!(PairTable, PairKey, (&str, &str), |(a, b)| fx_hash_str_pair(a, b), |k, key| k.matches(key), PairKey::from_pair);
impl<V> PairTable<V> {
  fn remove(&mut self, key: (&str, &str)) -> bool {
    self.0.remove_by_hash(fx_hash_str_pair(key.0, key.1), |k| k.matches(key)).is_some()
  }
}
// --- Bounded postcard codec helpers ---
#[inline]
pub(crate) fn decode_raw<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, PostcardDecodeError> {
  cordis_integrity::codec::decode_postcard_with_limits(bytes, DEFAULT_MAX_WIRE_PAYLOAD_BYTES, DEFAULT_MAX_WIRE_DEPTH)
}
#[inline]
pub(crate) fn decode_fast<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, GuestError> {
  decode_raw(bytes).map_err(GuestError::from)
}
#[inline]
pub(crate) fn with_encoded<T: Serialize + ?Sized, R>(value: &T, f: impl FnOnce(&[u8]) -> R) -> Result<R, GuestError> {
  cordis_integrity::codec::with_encoded_postcard_bounded(value, DEFAULT_MAX_WIRE_PAYLOAD_BYTES, f).map_err(GuestError::from)
}
#[inline]
pub(crate) fn encode_to_vec<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, GuestError> {
  crate::codec::encode(value)
}
// --- Thread-local runtime state ---
#[derive(Default)]
struct RuntimeState {
  event_handlers: StrTable<Vec<Rc<RefCell<EventHandler>>>>,
  callback_handlers: PairTable<Rc<RefCell<CallbackHandler>>>,
  service_handlers: StrTable<Rc<RefCell<RpcHandler>>>,
  disposers: Vec<DisposeCallback>,
}
std::thread_local! {
  static RUNTIME: RefCell<RuntimeState> = RefCell::new(RuntimeState::default());
  static HAS_EVENTS: Cell<bool> = const { Cell::new(false) };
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
fn concat_strs(parts: &[&str]) -> String {
  let mut s = String::with_capacity(parts.iter().map(|p| p.len()).sum());
  for p in parts {
    s.push_str(p);
  }
  s
}
#[inline(never)]
fn no_handler_err(service: &str, method: &str) -> String {
  concat_strs(&["no handler registered for service \"", service, "\" method \"", method, "\""])
}
#[cold]
fn reentrant_call_err(service: &str, method: &str) -> String {
  concat_strs(&["reentrant call to service \"", service, "\" method \"", method, "\""])
}
#[cold]
fn reentrant_event_err(topic: &str) -> String {
  concat_strs(&["reentrant event dispatch for topic \"", topic, "\""])
}
#[inline(never)]
fn unknown_method_err(method: &str) -> String {
  concat_strs(&["unknown method \"", method, "\""])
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
  bail_if!(!HAS_EVENTS.with(Cell::get), Ok(()));
  let batch = with_state_ref(|state| match state.event_handlers.get(topic).map(Vec::as_slice) {
    None | Some([]) => EventBatch::Empty,
    Some([single]) => EventBatch::One(Rc::clone(single)),
    Some(many) if many.len() <= 8 => {
      let mut items: [Option<Rc<RefCell<EventHandler>>>; 8] = [const { None }; 8];
      for (slot, h) in items.iter_mut().zip(many) {
        *slot = Some(Rc::clone(h));
      }
      EventBatch::Inline { items, len: many.len() }
    }
    Some(many) => EventBatch::Spill(many.to_vec()),
  });
  let call = |h: &Rc<RefCell<EventHandler>>| h.try_borrow_mut().map_err(|_| reentrant_event_err(topic))?(payload);
  match batch {
    EventBatch::Empty => Ok(()),
    EventBatch::One(h) => call(&h),
    EventBatch::Inline { items, len } => items[..len].iter().flatten().try_for_each(call),
    EventBatch::Spill(handlers) => handlers.iter().try_for_each(call),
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
    (!s.service_handlers.is_empty()).then(|| s.service_handlers.get(service).map(|h| DispatchTarget::Service(Rc::clone(h)))).flatten()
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
  handlers: StrTable<Box<CallbackHandler>>,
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
