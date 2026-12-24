//! Guest byte-bus runtime, local callback dispatch, and declarative RPC router.

use crate::codec::{DEFAULT_MAX_WIRE_PAYLOAD_BYTES, GuestError, decode, encode_into_bounded};
use crate::{HostLogLevel, String, ToString, Vec, decode_str, encode_str, format, host, vec};
use alloc::boxed::Box;
use serde::{Serialize, de::DeserializeOwned};
use std::collections::HashMap as Map;

type EventHandler = Box<dyn FnMut(&[u8]) -> Result<(), String> + Send>;
type RpcHandler = Box<dyn FnMut(&str, &[u8]) -> Result<Vec<u8>, String> + Send>;
type CallbackHandler = Box<dyn FnMut(&[u8]) -> Result<Vec<u8>, String> + Send>;
type DisposeCallback = Box<dyn FnOnce() + Send>;

#[derive(Default)]
struct RuntimeState {
  event_handlers: Map<String, Vec<EventHandler>>,
  callback_handlers: Map<String, Map<String, Option<CallbackHandler>>>,
  service_handlers: Map<String, RpcHandler>,
  disposers: Vec<DisposeCallback>,
  encode_buf: Vec<u8>,
}

mod state_cell {
  use super::RuntimeState;
  use core::cell::RefCell;
  std::thread_local! { static RUNTIME: RefCell<RuntimeState> = RefCell::new(RuntimeState::default()); }
  pub(super) fn with_state<R>(f: impl FnOnce(&mut RuntimeState) -> R) -> R {
    RUNTIME.with(|cell| f(&mut cell.borrow_mut()))
  }
}

fn with_state<R>(f: impl FnOnce(&mut RuntimeState) -> R) -> R {
  state_cell::with_state(f)
}

fn map_upsert<V>(map: &mut Map<String, V>, key: &str, val: V) {
  if let Some(slot) = map.get_mut(key) {
    *slot = val;
  } else {
    map.insert(key.to_string(), val);
  }
}

/// Encodes `value` into a reusable scratch buffer (reentrancy-safe, capped at 64 KiB) and passes `&[u8]` to `f`.
pub(crate) fn with_encoded<T: Serialize + ?Sized, R>(value: &T, f: impl FnOnce(&[u8]) -> R) -> Result<R, GuestError> {
  const MAX_SCRATCH_CAP: usize = 64 * 1024;
  let mut buf = with_state(|s| core::mem::take(&mut s.encode_buf));
  let res = encode_into_bounded(value, &mut buf, DEFAULT_MAX_WIRE_PAYLOAD_BYTES).map(|()| f(&buf));
  buf.clear();
  if buf.capacity() <= MAX_SCRATCH_CAP {
    with_state(|s| {
      if s.encode_buf.capacity() < buf.capacity() {
        s.encode_buf = buf;
      }
    });
  }
  res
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
    let cb: EventHandler = Box::new(handler);
    if let Some(list) = state.event_handlers.get_mut(topic) {
      list.push(cb);
    } else {
      state.event_handlers.insert(topic.to_string(), vec![cb]);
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
  with_state(|state| map_upsert(&mut state.service_handlers, service, Box::new(handler)));
  Ok(())
}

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
    let cb = Some(Box::new(handler) as CallbackHandler);
    if let Some(methods) = state.callback_handlers.get_mut(service) {
      map_upsert(methods, method, cb);
    } else {
      state.callback_handlers.insert(service.to_string(), Map::from([(method.to_string(), cb)]));
    }
  });
}

/// Removes a local `(service, method)` callback.
pub fn unregister_callback(service: &str, method: &str) -> bool {
  with_state(|state| {
    let removed = state.callback_handlers.get_mut(service).and_then(|m| m.remove(method)).is_some();
    if removed && state.callback_handlers.get(service).is_some_and(Map::is_empty) {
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
pub fn call_raw(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
  host::call(service, method, payload)
}

/// Runs `f` with a thread-local native host call handler (for host-side SDK testing).
#[cfg(not(target_arch = "wasm32"))]
pub fn with_host_call_handler<F, R>(handler: F, f: impl FnOnce() -> R) -> R
where
  F: FnMut(&str, &str, &[u8]) -> Result<Vec<u8>, String> + 'static,
{
  host::with_call_handler(handler, f)
}

/// Registers a callback to execute during `guest.dispose`.
pub fn on_dispose<F: FnOnce() + Send + 'static>(cb: F) {
  with_state(|state| state.disposers.push(Box::new(cb)));
}

/// Dispatches an incoming `guest.on-event` call to registered topic handlers.
pub fn dispatch_event(topic: &str, payload: &[u8]) -> Result<(), String> {
  let Some((key, mut handlers)) = with_state(|state| state.event_handlers.remove_entry(topic)) else {
    return Ok(());
  };
  let res = handlers.iter_mut().try_for_each(|h| h(payload));
  with_state(|state| {
    if let Some(reentrant) = state.event_handlers.get_mut(&key) {
      handlers.append(reentrant);
      *reentrant = handlers;
    } else if !handlers.is_empty() {
      state.event_handlers.insert(key, handlers);
    }
  });
  res
}

fn call_slot(mut slot_of: impl FnMut(&mut RuntimeState) -> Option<&mut Option<CallbackHandler>>, payload: &[u8]) -> Option<Result<Vec<u8>, String>> {
  let mut cb = with_state(|state| slot_of(state).and_then(Option::take))?;
  let res = cb(payload);
  with_state(|state| _ = slot_of(state).map(|slot| slot.get_or_insert(cb)));
  Some(res)
}

/// Dispatches an incoming `guest.on-call` request to a local callback or service handler.
pub fn dispatch_call(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
  if let Some(res) = call_slot(|s| s.callback_handlers.get_mut(service).and_then(|m| m.get_mut(method)), payload) {
    return res;
  }
  let (key, mut handler) = with_state(|s| s.service_handlers.remove_entry(service)).ok_or_else(|| format!("no handler registered for service \"{service}\" method \"{method}\""))?;
  let res = handler(method, payload);
  with_state(|s| {
    s.service_handlers.entry(key).or_insert(handler);
  });
  res
}

/// Runs all registered disposers in LIFO order and clears runtime state.
pub fn run_disposers() {
  let RuntimeState { disposers, .. } = with_state(core::mem::take);
  disposers.into_iter().rev().for_each(|cb| cb());
}

/// O(1) method dispatcher for a guest-provided RPC service.
#[derive(Default)]
pub struct ServiceRouter {
  handlers: Map<String, CallbackHandler>,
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
  pub fn dispatch(&mut self, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    self.handlers.get_mut(method).map_or_else(|| Err(format!("unknown method \"{method}\"")), |h| h(payload))
  }
  pub fn register(mut self, service: &str) -> Result<(), GuestError> {
    provide(service, move |method, payload| self.dispatch(method, payload))
  }
}
