use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use hashbrown::{Equivalent, HashMap};
use serde::{Serialize, de::DeserializeOwned};

use crate::codec::{GuestError, decode, encode};
use crate::host::{self, HostLogLevel};

type EventHandler = Box<dyn FnMut(&[u8]) -> Result<(), String> + Send>;
type RpcHandler = Box<dyn FnMut(&str, &[u8]) -> Result<Vec<u8>, String> + Send>;
type CallbackHandler = Box<dyn FnMut(&[u8]) -> Result<Vec<u8>, String> + Send>;
type DisposeCallback = Box<dyn FnOnce() + Send>;

#[derive(Hash)]
struct CallbackKey<'a>(&'a str, &'a str);

impl Equivalent<(String, String)> for CallbackKey<'_> {
  fn equivalent(&self, key: &(String, String)) -> bool {
    self.0 == key.0 && self.1 == key.1
  }
}

struct RuntimeState {
  event_handlers: HashMap<String, Vec<EventHandler>>,
  callback_handlers: HashMap<(String, String), Option<CallbackHandler>>,
  service_handlers: HashMap<String, RpcHandler>,
  disposers: Vec<DisposeCallback>,
}

impl RuntimeState {
  fn new() -> Self {
    Self { event_handlers: HashMap::new(), callback_handlers: HashMap::new(), service_handlers: HashMap::new(), disposers: Vec::new() }
  }
}

#[cfg(feature = "std")]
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

/// Registers a typed local `(service, method)` callback without calling `host::provide`.
///
/// Use this for host-to-guest callbacks on reserved services (such as `"server"` and `"ssr"`)
/// that are dispatched via `guest.on-call(service, method, payload)`.
pub fn register_callback<Req, Res, F>(service: &str, method: &str, mut handler: F)
where
  Req: DeserializeOwned + 'static,
  Res: Serialize + 'static,
  F: FnMut(Req) -> Result<Res, String> + Send + 'static,
{
  register_callback_raw(service, method, move |payload| {
    let req: Req = decode(payload).map_err(|e| e.to_string())?;
    let res = handler(req)?;
    encode(&res).map_err(|e| e.to_string())
  });
}

/// Registers a raw byte local `(service, method)` callback without calling `host::provide`.
pub fn register_callback_raw<F>(service: &str, method: &str, handler: F)
where
  F: FnMut(&[u8]) -> Result<Vec<u8>, String> + Send + 'static,
{
  state_cell::with_state(|state| {
    state.callback_handlers.insert((service.to_string(), method.to_string()), Some(Box::new(handler)));
  });
}

/// Removes a local `(service, method)` callback. Returns `true` if a callback was registered.
pub fn unregister_callback(service: &str, method: &str) -> bool {
  state_cell::with_state(|state| state.callback_handlers.remove(&CallbackKey(service, method)).is_some())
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
  let Some((key, mut handlers)) = state_cell::with_state(|state| state.event_handlers.remove_entry(topic)) else {
    return Ok(());
  };
  let mut err_out = None;
  for h in &mut handlers {
    if let Err(e) = h(payload) {
      err_out = Some(e);
      break;
    }
  }
  state_cell::with_state(|state| {
    if let Some(reentrant) = state.event_handlers.get_mut(&key) {
      handlers.append(reentrant);
      *reentrant = handlers;
    } else if !handlers.is_empty() {
      state.event_handlers.insert(key, handlers);
    }
  });
  match err_out {
    Some(e) => Err(e),
    None => Ok(()),
  }
}

/// Dispatches an incoming `guest.on-call` request to a local `(service, method)` callback
/// or falls back to a service-level handler registered via [`provide`].
pub fn dispatch_call(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
  if let Some(mut cb) = state_cell::with_state(|state| state.callback_handlers.get_mut(&CallbackKey(service, method)).and_then(Option::take)) {
    let res = cb(payload);
    state_cell::with_state(|state| {
      if let Some(slot) = state.callback_handlers.get_mut(&CallbackKey(service, method))
        && slot.is_none()
      {
        *slot = Some(cb);
      }
    });
    return res;
  }
  let (key, mut handler) =
    state_cell::with_state(|state| state.service_handlers.remove_entry(service)).ok_or_else(|| format!("no handler registered for service \"{service}\" method \"{method}\""))?;
  let res = handler(method, payload);
  state_cell::with_state(|state| {
    if !state.service_handlers.contains_key(&key) {
      state.service_handlers.insert(key, handler);
    }
  });
  res
}

/// Runs all registered disposers in LIFO order and clears runtime state.
pub fn run_disposers() {
  let disposers = state_cell::with_state(|state| {
    state.event_handlers.clear();
    state.callback_handlers.clear();
    state.service_handlers.clear();
    core::mem::take(&mut state.disposers)
  });
  for cb in disposers.into_iter().rev() {
    cb();
  }
}
