//! Guest byte-bus runtime, local callback dispatch, and declarative RPC router.

use crate::codec::{DEFAULT_MAX_WIRE_PAYLOAD_BYTES, GuestError, encode_bounded};
use crate::{BTreeMap, HostLogLevel, String, Vec, decode, decode_str, encode_str, format, host, vec};
use alloc::boxed::Box;
use alloc::rc::Rc;
use core::cell::RefCell;
use serde::{Serialize, de::DeserializeOwned};

type EventHandler = dyn FnMut(&[u8]) -> Result<(), String> + Send;
type RpcHandler = dyn FnMut(&str, &[u8]) -> Result<Vec<u8>, String> + Send;
type CallbackHandler = dyn FnMut(&[u8]) -> Result<Vec<u8>, String> + Send;
type DisposeCallback = Box<dyn FnOnce() + Send>;

#[derive(Default)]
struct RuntimeState {
  event_handlers: BTreeMap<String, Vec<Rc<RefCell<EventHandler>>>>,
  callback_handlers: BTreeMap<String, BTreeMap<String, Rc<RefCell<CallbackHandler>>>>,
  service_handlers: BTreeMap<String, Rc<RefCell<RpcHandler>>>,
  disposers: Vec<DisposeCallback>,
}

std::thread_local! {
  static RUNTIME: RefCell<RuntimeState> = const { RefCell::new(RuntimeState {
    event_handlers: BTreeMap::new(),
    callback_handlers: BTreeMap::new(),
    service_handlers: BTreeMap::new(),
    disposers: Vec::new(),
  }) };
}

#[inline]
fn with_state<R>(f: impl FnOnce(&mut RuntimeState) -> R) -> R {
  RUNTIME.with(|cell| f(&mut cell.borrow_mut()))
}

#[inline]
fn with_state_ref<R>(f: impl FnOnce(&RuntimeState) -> R) -> R {
  RUNTIME.with(|cell| f(&cell.borrow()))
}

/// Encodes `value` with standard bounded `postcard` serialization and passes `&[u8]` to `f`.
#[inline]
pub(crate) fn with_encoded<T: Serialize + ?Sized, R>(value: &T, f: impl FnOnce(&[u8]) -> R) -> Result<R, GuestError> {
  let buf = encode_to_vec(value)?;
  Ok(f(&buf))
}

/// Encodes `value` into a bounded `Vec<u8>` via standard `postcard` serialization.
#[inline]
pub(crate) fn encode_to_vec<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, GuestError> {
  encode_bounded(value, DEFAULT_MAX_WIRE_PAYLOAD_BYTES)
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
      state.event_handlers.insert(String::from(topic), vec![cb]);
    }
  });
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
    state.service_handlers.insert(String::from(service), h);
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
    state.callback_handlers.entry(String::from(service)).or_default().insert(String::from(method), cb);
  });
}

/// Removes a local `(service, method)` callback.
pub fn unregister_callback(service: &str, method: &str) -> bool {
  with_state(|state| {
    let Some(methods) = state.callback_handlers.get_mut(service) else {
      return false;
    };
    let removed = methods.remove(method).is_some();
    if methods.is_empty() {
      state.callback_handlers.remove(service);
    }
    removed
  })
}

/// Calls a host or guest service over the binary `postcard` byte-bus.
pub fn call<Req: Serialize + ?Sized, Res: DeserializeOwned>(service: &str, method: &str, req: &Req) -> Result<Res, GuestError> {
  decode(&with_encoded(req, |payload| host::call(service, method, payload).map_err(GuestError::Host))??)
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

#[cold]
fn no_handler_err(service: &str, method: &str) -> String {
  format!("no handler registered for service \"{service}\" method \"{method}\"")
}

#[cold]
fn reentrant_call_err(service: &str, method: &str) -> String {
  format!("reentrant call to service \"{service}\" method \"{method}\"")
}

#[cold]
fn reentrant_event_err(topic: &str) -> String {
  format!("reentrant event dispatch for topic \"{topic}\"")
}

#[cold]
fn unknown_method_err(method: &str) -> String {
  format!("unknown method \"{method}\"")
}

/// Dispatches an incoming `guest.on-event` call to registered topic handlers.
pub fn dispatch_event(topic: &str, payload: &[u8]) -> Result<(), String> {
  let Some((first, len)) = with_state_ref(|state| state.event_handlers.get(topic).and_then(|list| list.first().map(|h| (Rc::clone(h), list.len())))) else {
    return Ok(());
  };
  first.try_borrow_mut().map_err(|_| reentrant_event_err(topic))?(payload)?;
  for idx in 1..len {
    let Some(handler) = with_state_ref(|state| state.event_handlers.get(topic).and_then(|list| list.get(idx).cloned())) else {
      break;
    };
    handler.try_borrow_mut().map_err(|_| reentrant_event_err(topic))?(payload)?;
  }
  Ok(())
}

enum DispatchTarget {
  Callback(Rc<RefCell<CallbackHandler>>),
  Service(Rc<RefCell<RpcHandler>>),
}

/// Dispatches an incoming `guest.on-call` request to a local callback or service handler.
#[inline]
pub fn dispatch_call(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
  let target = with_state_ref(|s| {
    if let Some(cb) = s.callback_handlers.get(service).and_then(|m| m.get(method)) {
      return Some(DispatchTarget::Callback(Rc::clone(cb)));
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
  let RuntimeState { disposers, .. } = with_state(core::mem::take);
  disposers.into_iter().rev().for_each(|cb| cb());
}

/// Declarative method dispatcher for a guest-provided RPC service.
#[derive(Default)]
pub struct ServiceRouter {
  handlers: BTreeMap<String, Box<CallbackHandler>>,
}

impl ServiceRouter {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn method<Req: DeserializeOwned + 'static, Res: Serialize + 'static, F: FnMut(Req) -> Result<Res, String> + Send + 'static>(self, name: impl Into<String>, handler: F) -> Self {
    self.method_raw(name, typed_callback(handler))
  }
  pub fn method_raw<F: FnMut(&[u8]) -> Result<Vec<u8>, String> + Send + 'static>(mut self, name: impl Into<String>, handler: F) -> Self {
    self.handlers.insert(name.into(), Box::new(handler));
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
