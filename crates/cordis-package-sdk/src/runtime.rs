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

struct PairKey {
  key: Box<str>,
  a_len: usize,
}
impl PairKey {
  #[inline(always)]
  fn matches(&self, (a, b): (&str, &str)) -> bool {
    let kb = self.key.as_bytes();
    let (al, bl) = (a.len(), b.len());
    self.a_len == al && kb.len() == al + bl && &kb[al..] == b.as_bytes() && &kb[..al] == a.as_bytes()
  }

  #[inline]
  fn from_pair((a, b): (&str, &str)) -> Self {
    let mut s = String::with_capacity(a.len() + b.len());
    s.push_str(a);
    s.push_str(b);
    Self { key: s.into_boxed_str(), a_len: a.len() }
  }
}

macro_rules! impl_table {
  ($name:ident, $key:ty, $lk:ty, $hash:expr, |$k:ident, $q:ident| $eq:expr, $make:expr) => {
    struct $name<V>(HeapTable<$key, V>);
    impl<V> Default for $name<V> {
      fn default() -> Self {
        Self(HeapTable::with_seed(0))
      }
    }
    impl<V> $name<V> {
      #[inline(always)]
      fn get(&self, $q: $lk) -> Option<&V> {
        self.0.get_by_hash($hash($q), |$k| $eq)
      }

      fn upsert(&mut self, $q: $lk, val: V) {
        self.0.upsert_by_hash($hash($q), |$k| $eq, || $make($q), val, true);
      }
    }
  };
}
impl_table!(StrTable, Box<str>, &str, fx_hash_str, |k, key| &**k == key, Box::from);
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
impl_table!(PairTable, PairKey, (&str, &str), |(a, b)| fx_hash_str_pair(a, b), |k, key| k.matches(key), PairKey::from_pair);
impl<V> PairTable<V> {
  fn remove(&mut self, key: (&str, &str)) -> bool {
    self.0.remove_by_hash(fx_hash_str_pair(key.0, key.1), |k| k.matches(key)).is_some()
  }
}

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
  with_encoded(value, <[u8]>::to_vec)
}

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

pub fn log(level: HostLogLevel, message: &str) {
  host::log(level, message);
}

pub fn on<T: DeserializeOwned + 'static, F: FnMut(T) -> Result<(), String> + Send + 'static>(topic: &str, mut handler: F) -> Result<(), GuestError> {
  on_raw(topic, move |payload| handler(decode_str(payload)?))
}

pub fn emit<T: Serialize + ?Sized>(topic: &str, value: &T) -> Result<u32, GuestError> {
  with_encoded(value, |bytes| host::emit(topic, bytes).map_err(GuestError::Host))?
}

pub fn emit_raw(topic: &str, payload: &[u8]) -> Result<u32, GuestError> {
  host::emit(topic, payload).map_err(GuestError::Host)
}

pub fn provide<F: FnMut(&str, &[u8]) -> Result<Vec<u8>, String> + Send + 'static>(service: &str, handler: F) -> Result<(), GuestError> {
  host::provide(service).map_err(GuestError::Host)?;
  with_state(|s| s.service_handlers.upsert(service, Rc::new(RefCell::new(handler))));
  Ok(())
}

pub fn register_callback<Req: DeserializeOwned + 'static, Res: Serialize + 'static, F: FnMut(Req) -> Result<Res, String> + Send + 'static>(service: &str, method: &str, handler: F) {
  register_callback_raw(service, method, typed_callback(handler));
}

pub fn register_callback_raw<F: FnMut(&[u8]) -> Result<Vec<u8>, String> + Send + 'static>(service: &str, method: &str, handler: F) {
  with_state(|s| s.callback_handlers.upsert((service, method), Rc::new(RefCell::new(handler))));
}

pub fn unregister_callback(service: &str, method: &str) -> bool {
  with_state(|s| s.callback_handlers.remove((service, method)))
}

pub fn call<Req: Serialize + ?Sized, Res: DeserializeOwned>(service: &str, method: &str, req: &Req) -> Result<Res, GuestError> {
  decode_fast(&with_encoded(req, |payload| host::call(service, method, payload).map_err(GuestError::Host))??)
}

#[inline]
pub fn call_raw(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
  host::call(service, method, payload)
}

pub fn on_dispose<F: FnOnce() + Send + 'static>(cb: F) {
  with_state(|s| s.disposers.push(Box::new(cb)));
}
macro_rules! host_log_fns {
  ($($name:ident => $level:ident;)*) => {
    $(
      pub fn $name(message: &str) {
        log(HostLogLevel::$level, message);
      }
    )*
  };
}
host_log_fns! {
  trace => Trace;
  debug => Debug;
  info => Info;
  warn => Warn;
  error => Error;
}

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
#[inline]
fn typed_callback<Req: DeserializeOwned + 'static, Res: Serialize + 'static, F: FnMut(Req) -> Result<Res, String> + Send + 'static>(
  mut handler: F,
) -> impl FnMut(&[u8]) -> Result<Vec<u8>, String> + Send + 'static {
  move |payload| encode_str(&handler(decode_str(payload)?)?)
}

#[cold]
fn svc_method_err(prefix: &str, service: &str, method: &str) -> String {
  let mut s = String::with_capacity(prefix.len() + service.len() + method.len() + 11);
  s.push_str(prefix);
  s.push_str(service);
  s.push_str("\" method \"");
  s.push_str(method);
  s.push('"');
  s
}
#[cold]
fn quoted_err(prefix: &str, val: &str) -> String {
  let mut s = String::with_capacity(prefix.len() + val.len() + 1);
  s.push_str(prefix);
  s.push_str(val);
  s.push('"');
  s
}

enum EventBatch {
  Empty,
  One(Rc<RefCell<EventHandler>>),
  Inline { items: [Option<Rc<RefCell<EventHandler>>>; 8], len: usize },
  Spill(Vec<Rc<RefCell<EventHandler>>>),
}
#[inline]
pub fn dispatch_event(topic: &str, payload: &[u8]) -> Result<(), String> {
  if !HAS_EVENTS.with(Cell::get) {
    return Ok(());
  }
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
  let invoke = |h: &Rc<RefCell<EventHandler>>| h.try_borrow_mut().map_err(|_| quoted_err("reentrant event dispatch for topic \"", topic))?(payload);
  match batch {
    EventBatch::Empty => Ok(()),
    EventBatch::One(h) => invoke(&h),
    EventBatch::Inline { items, len } => items[..len].iter().flatten().try_for_each(invoke),
    EventBatch::Spill(handlers) => handlers.iter().try_for_each(invoke),
  }
}

enum DispatchTarget {
  Callback(Rc<RefCell<CallbackHandler>>),
  Service(Rc<RefCell<RpcHandler>>),
}
#[inline]
pub fn dispatch_call(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
  let target = with_state_ref(|s| {
    if let Some(cb) = s.callback_handlers.get((service, method)) {
      return Some(DispatchTarget::Callback(Rc::clone(cb)));
    }
    (!s.service_handlers.is_empty()).then(|| s.service_handlers.get(service).map(|h| DispatchTarget::Service(Rc::clone(h)))).flatten()
  });
  match target {
    Some(DispatchTarget::Callback(cb)) => cb.try_borrow_mut().map_err(|_| svc_method_err("reentrant call to service \"", service, method))?(payload),
    Some(DispatchTarget::Service(h)) => h.try_borrow_mut().map_err(|_| svc_method_err("reentrant call to service \"", service, method))?(method, payload),
    None => Err(svc_method_err("no handler registered for service \"", service, method)),
  }
}

pub fn run_disposers() {
  HAS_EVENTS.with(|f| f.set(false));
  let RuntimeState { disposers, .. } = with_state(core::mem::take);
  disposers.into_iter().rev().for_each(|cb| cb());
}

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
    self.handlers.upsert(&name.into(), Box::new(handler));
    self
  }

  #[inline]
  pub fn dispatch(&mut self, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    self.handlers.get_mut(method).map_or_else(|| Err(quoted_err("unknown method \"", method)), |h| h(payload))
  }

  pub fn register(mut self, service: &str) -> Result<(), GuestError> {
    provide(service, move |method, payload| self.dispatch(method, payload))
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub use crate::host::{NativeHostOverride, with_native_host};
