use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use hashbrown::HashMap;
use serde::{Serialize, de::DeserializeOwned};

use crate::codec::{GuestError, decode, encode};
use crate::host::{self, HostLogLevel};

type EventHandler = Box<dyn FnMut(&[u8]) -> Result<(), String> + Send>;
type RpcHandler = Box<dyn FnMut(&str, &[u8]) -> Result<Vec<u8>, String> + Send>;
type DisposeCallback = Box<dyn FnOnce() + Send>;

struct RuntimeState {
  event_handlers: HashMap<String, Vec<EventHandler>>,
  service_handlers: HashMap<String, RpcHandler>,
  disposers: Vec<DisposeCallback>,
}

impl RuntimeState {
  fn new() -> Self {
    Self { event_handlers: HashMap::new(), service_handlers: HashMap::new(), disposers: Vec::new() }
  }
}

mod state_cell {
  extern crate std;

  use super::RuntimeState;
  use core::cell::RefCell;

  std::thread_local! {
      static RUNTIME: RefCell<RuntimeState> = RefCell::new(RuntimeState::new());
  }

  pub(super) fn with_state<R>(f: impl FnOnce(&mut RuntimeState) -> R) -> R {
    RUNTIME.with(|cell| f(&mut cell.borrow_mut()))
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn reset() {
  state_cell::with_state(|state| {
    *state = RuntimeState::new();
  });
}

/// Logs a message to the host log sink.
pub fn log(level: HostLogLevel, message: &str) {
  host::log(level, message);
}

/// Subscribes to `topic` and invokes `handler` with `postcard`-decoded payloads.
pub fn on<T, F>(topic: &str, mut handler: F) -> Result<(), GuestError>
where
  T: DeserializeOwned + 'static,
  F: FnMut(T) -> Result<(), String> + Send + 'static,
{
  host::subscribe(topic).map_err(GuestError::Host)?;
  state_cell::with_state(|state| {
    state.event_handlers.entry(topic.to_string()).or_default().push(Box::new(move |payload| {
      let decoded: T = decode(payload).map_err(|e| e.to_string())?;
      handler(decoded)
    }));
  });
  Ok(())
}

/// Subscribes to `topic` with a raw byte handler.
pub fn on_raw<F>(topic: &str, handler: F) -> Result<(), GuestError>
where
  F: FnMut(&[u8]) -> Result<(), String> + Send + 'static,
{
  host::subscribe(topic).map_err(GuestError::Host)?;
  state_cell::with_state(|state| {
    state.event_handlers.entry(topic.to_string()).or_default().push(Box::new(handler));
  });
  Ok(())
}

/// Encodes `value` with `postcard` and emits it on `topic`. Returns subscriber count reached.
pub fn emit<T: Serialize + ?Sized>(topic: &str, value: &T) -> Result<u32, GuestError> {
  let bytes = encode(value)?;
  Ok(host::emit(topic, &bytes))
}

/// Emits raw bytes on `topic`. Returns subscriber count reached.
pub fn emit_raw(topic: &str, payload: &[u8]) -> u32 {
  host::emit(topic, payload)
}

/// Registers a service RPC handler on the byte-bus via `host::provide`.
pub fn provide<F>(service: &str, handler: F) -> Result<(), GuestError>
where
  F: FnMut(&str, &[u8]) -> Result<Vec<u8>, String> + Send + 'static,
{
  host::provide(service).map_err(GuestError::Host)?;
  state_cell::with_state(|state| {
    state.service_handlers.insert(service.to_string(), Box::new(handler));
  });
  Ok(())
}

/// Calls a host or guest service over the binary `postcard` byte-bus.
pub fn call<Req: Serialize + ?Sized, Res: DeserializeOwned>(service: &str, method: &str, req: &Req) -> Result<Res, GuestError> {
  let payload = encode(req)?;
  let reply = host::call(service, method, &payload).map_err(GuestError::Host)?;
  decode(&reply)
}

/// Calls a host or guest service with raw bytes over the byte-bus.
pub fn call_raw(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
  host::call(service, method, payload)
}

/// Registers a callback to execute during `guest.dispose`.
pub fn on_dispose<F>(cb: F)
where
  F: FnOnce() + Send + 'static,
{
  state_cell::with_state(|state| state.disposers.push(Box::new(cb)));
}

/// Dispatches an incoming `guest.on-event` call to registered topic handlers.
pub fn dispatch_event(topic: &str, payload: &[u8]) -> Result<(), String> {
  let mut handlers = state_cell::with_state(|state| state.event_handlers.remove(topic).unwrap_or_default());
  let mut err_out = None;
  for h in &mut handlers {
    if let Err(e) = h(payload) {
      err_out = Some(e);
      break;
    }
  }
  state_cell::with_state(|state| {
    let slot = state.event_handlers.entry(topic.to_string()).or_default();
    handlers.append(slot);
    *slot = handlers;
  });
  match err_out {
    Some(e) => Err(e),
    None => Ok(()),
  }
}

/// Dispatches an incoming `guest.on-call` request to the registered service handler.
pub fn dispatch_call(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
  let mut handler = state_cell::with_state(|state| state.service_handlers.remove(service)).ok_or_else(|| format!("no handler registered for service \"{service}\""))?;
  let res = handler(method, payload);
  state_cell::with_state(|state| {
    state.service_handlers.entry(service.to_string()).or_insert(handler);
  });
  res
}

/// Runs all registered disposers in LIFO order and clears runtime state.
pub fn run_disposers() {
  let disposers = state_cell::with_state(|state| {
    state.event_handlers.clear();
    state.service_handlers.clear();
    core::mem::take(&mut state.disposers)
  });
  for cb in disposers.into_iter().rev() {
    cb();
  }
}
