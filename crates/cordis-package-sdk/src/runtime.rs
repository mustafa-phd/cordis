use alloc::boxed::Box;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::sync::Arc;
use alloc::vec::Vec;
use hashbrown::{Equivalent, HashMap};
use serde::{Serialize, de::DeserializeOwned};

use crate::codec::{GuestError, decode, encode};
use crate::host::{self, HostLogLevel};
use crate::rpc;
use crate::services::SERVICE_SERVER;
use crate::services::server::{HttpRequestEnvelope, HttpResponseEnvelope};

/// Next-handler callback passed to [`HttpRouter::wrap`] middleware layers.
pub type HttpNext<'a> = &'a mut dyn FnMut(HttpRequestEnvelope) -> Result<HttpResponseEnvelope, String>;

type EventHandler = Box<dyn FnMut(&[u8]) -> Result<(), String> + Send>;
type RpcHandler = Box<dyn FnMut(&str, &[u8]) -> Result<Vec<u8>, String> + Send>;
type CallbackHandler = Box<dyn FnMut(&[u8]) -> Result<Vec<u8>, String> + Send>;
type HttpHandler = Box<dyn FnMut(HttpRequestEnvelope) -> Result<HttpResponseEnvelope, String> + Send>;
type HttpMiddleware = Arc<dyn Fn(HttpRequestEnvelope, HttpNext<'_>) -> Result<HttpResponseEnvelope, String> + Send + Sync>;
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
  http_route_handlers: HashMap<String, Option<CallbackHandler>>,
  next_http_route_key: u64,
  disposers: Vec<DisposeCallback>,
}

impl RuntimeState {
  fn new() -> Self {
    Self { event_handlers: HashMap::new(), callback_handlers: HashMap::new(), service_handlers: HashMap::new(), http_route_handlers: HashMap::new(), next_http_route_key: 0, disposers: Vec::new() }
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
  host::emit(topic, &bytes).map_err(GuestError::Host)
}

/// Emits raw bytes on `topic`. Returns subscriber count reached.
pub fn emit_raw(topic: &str, payload: &[u8]) -> Result<u32, GuestError> {
  host::emit(topic, payload).map_err(GuestError::Host)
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
  if service == SERVICE_SERVER
    && let Some(mut cb) = state_cell::with_state(|state| state.http_route_handlers.get_mut(method).and_then(Option::take))
  {
    let res = cb(payload);
    state_cell::with_state(|state| {
      if let Some(slot) = state.http_route_handlers.get_mut(method)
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
    state.http_route_handlers.clear();
    state.next_http_route_key = 0;
    core::mem::take(&mut state.disposers)
  });
  for cb in disposers.into_iter().rev() {
    cb();
  }
}

/// O(1) method dispatcher for a guest-provided RPC service.
#[derive(Default)]
pub struct ServiceRouter {
  handlers: HashMap<String, CallbackHandler>,
}

impl ServiceRouter {
  /// Creates an empty [`ServiceRouter`].
  pub fn new() -> Self {
    Self::default()
  }

  /// Registers a typed `postcard` method handler. Replaces any existing handler for `name`.
  pub fn method<Req, Res, F>(self, name: impl Into<String>, mut handler: F) -> Self
  where
    Req: DeserializeOwned + 'static,
    Res: Serialize + 'static,
    F: FnMut(Req) -> Result<Res, String> + Send + 'static,
  {
    self.method_raw(name, move |payload| {
      let req: Req = decode(payload).map_err(|e| e.to_string())?;
      let res = handler(req)?;
      encode(&res).map_err(|e| e.to_string())
    })
  }

  /// Registers a raw byte method handler. Replaces any existing handler for `name`.
  pub fn method_raw<F>(mut self, name: impl Into<String>, handler: F) -> Self
  where
    F: FnMut(&[u8]) -> Result<Vec<u8>, String> + Send + 'static,
  {
    self.handlers.insert(name.into(), Box::new(handler));
    self
  }

  /// Dispatches `method` with `payload` in O(1), returning an error naming unknown methods.
  pub fn dispatch(&mut self, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    match self.handlers.get_mut(method) {
      Some(handler) => handler(payload),
      None => Err(format!("unknown method \"{method}\"")),
    }
  }

  /// Registers this router for `service` on the byte-bus via [`provide`].
  pub fn register(mut self, service: &str) -> Result<(), GuestError> {
    provide(service, move |method, payload| self.dispatch(method, payload))
  }
}

struct HttpRouteEntry {
  method: String,
  path: String,
  handler: HttpHandler,
}

fn join_paths(prefix: &str, path: &str) -> String {
  let mut out = String::new();
  for seg in prefix.split('/').chain(path.split('/')).filter(|s| !s.is_empty()) {
    out.push('/');
    out.push_str(seg);
  }
  if out.is_empty() {
    out.push('/');
  }
  out
}

fn apply_middlewares(mut routes: Vec<HttpRouteEntry>, middlewares: Vec<HttpMiddleware>) -> Vec<HttpRouteEntry> {
  for mw in middlewares.into_iter().rev() {
    for entry in &mut routes {
      let mut inner = core::mem::replace(&mut entry.handler, Box::new(|_| unreachable!()));
      let layer = Arc::clone(&mw);
      entry.handler = Box::new(move |req| layer(req, &mut *inner));
    }
  }
  routes
}

/// Declarative HTTP route builder that registers routes with the host server and dispatches
/// incoming [`HttpRequestEnvelope`] calls in O(1) on [`SERVICE_SERVER`].
#[derive(Default)]
pub struct HttpRouter {
  routes: Vec<HttpRouteEntry>,
  middlewares: Vec<HttpMiddleware>,
}

impl HttpRouter {
  /// Creates an empty [`HttpRouter`].
  pub fn new() -> Self {
    Self::default()
  }

  /// Adds an HTTP route handler for `method` and `path`.
  pub fn route<F>(mut self, method: impl Into<String>, path: impl Into<String>, handler: F) -> Self
  where
    F: FnMut(HttpRequestEnvelope) -> Result<HttpResponseEnvelope, String> + Send + 'static,
  {
    self.routes.push(HttpRouteEntry { method: method.into(), path: path.into(), handler: Box::new(handler) });
    self
  }

  /// Adds a `GET` route handler for `path`.
  pub fn get<F>(self, path: impl Into<String>, handler: F) -> Self
  where
    F: FnMut(HttpRequestEnvelope) -> Result<HttpResponseEnvelope, String> + Send + 'static,
  {
    self.route("GET", path, handler)
  }

  /// Adds a `POST` route handler for `path`.
  pub fn post<F>(self, path: impl Into<String>, handler: F) -> Self
  where
    F: FnMut(HttpRequestEnvelope) -> Result<HttpResponseEnvelope, String> + Send + 'static,
  {
    self.route("POST", path, handler)
  }

  /// Adds a `PUT` route handler for `path`.
  pub fn put<F>(self, path: impl Into<String>, handler: F) -> Self
  where
    F: FnMut(HttpRequestEnvelope) -> Result<HttpResponseEnvelope, String> + Send + 'static,
  {
    self.route("PUT", path, handler)
  }

  /// Adds a `PATCH` route handler for `path`.
  pub fn patch<F>(self, path: impl Into<String>, handler: F) -> Self
  where
    F: FnMut(HttpRequestEnvelope) -> Result<HttpResponseEnvelope, String> + Send + 'static,
  {
    self.route("PATCH", path, handler)
  }

  /// Adds a `DELETE` route handler for `path`.
  pub fn delete<F>(self, path: impl Into<String>, handler: F) -> Self
  where
    F: FnMut(HttpRequestEnvelope) -> Result<HttpResponseEnvelope, String> + Send + 'static,
  {
    self.route("DELETE", path, handler)
  }

  /// Attaches a middleware layer to this router.
  ///
  /// Middleware layers execute in outer-to-inner registration order: the first layer attached with
  /// `wrap` runs first on the request and last on the response. Parent router middleware always
  /// wraps nested sub-router middleware, which in turn wraps leaf route handlers.
  pub fn wrap<M>(mut self, middleware: M) -> Self
  where
    M: Fn(HttpRequestEnvelope, HttpNext<'_>) -> Result<HttpResponseEnvelope, String> + Send + Sync + 'static,
  {
    self.middlewares.push(Arc::new(middleware));
    self
  }

  /// Mounts `sub_router` under `prefix`, normalizing leading and trailing slashes.
  ///
  /// Any middleware attached to `sub_router` is preserved and executes inside this router's
  /// middleware layers.
  pub fn nest(mut self, prefix: impl AsRef<str>, sub_router: HttpRouter) -> Self {
    let prefix = prefix.as_ref();
    for mut entry in sub_router.into_wrapped_routes() {
      entry.path = join_paths(prefix, &entry.path);
      self.routes.push(entry);
    }
    self
  }

  /// Merges all routes from `other` into this router while preserving per-router middleware
  /// isolation.
  ///
  /// Existing middleware on `self` only wraps `self`'s routes, and middleware on `other` only
  /// wraps `other`'s routes. Calling [`HttpRouter::wrap`] after `merge` wraps all merged routes.
  pub fn merge(mut self, other: HttpRouter) -> Self {
    self.routes = apply_middlewares(self.routes, core::mem::take(&mut self.middlewares));
    self.routes.extend(other.into_wrapped_routes());
    self
  }

  fn into_wrapped_routes(self) -> Vec<HttpRouteEntry> {
    apply_middlewares(self.routes, self.middlewares)
  }

  /// Registers all routes with the host via [`rpc::server::register_route`] and additively binds
  /// their handlers on [`SERVICE_SERVER`] for O(1) envelope dispatch.
  ///
  /// If registration fails partway through, any routes already registered in this call are
  /// unregistered before returning the error without disturbing previously registered routers.
  pub fn register(self) -> Result<Vec<u64>, String> {
    self.register_with(|method, path, key| rpc::server::register_route(method, path, key), rpc::server::unregister_route)
  }

  /// Registers all routes using custom host registration and rollback hooks, then additively binds
  /// their handlers on [`SERVICE_SERVER`] for O(1) envelope dispatch.
  pub fn register_with<R, U>(self, mut register_route: R, mut unregister_route: U) -> Result<Vec<u64>, String>
  where
    R: FnMut(&str, &str, &str) -> Result<u64, String>,
    U: FnMut(u64) -> Result<bool, String>,
  {
    let routes = self.into_wrapped_routes();
    let mut registered_ids = Vec::with_capacity(routes.len());
    let mut pending_handlers: Vec<(String, CallbackHandler)> = Vec::with_capacity(routes.len());
    let base_key = state_cell::with_state(|state| {
      let start = state.next_http_route_key;
      state.next_http_route_key = start.saturating_add(routes.len() as u64);
      start
    });
    for (offset, mut entry) in routes.into_iter().enumerate() {
      let key_id = base_key.saturating_add(offset as u64);
      let key = format!("http:{key_id}:{}:{}", entry.method, entry.path);
      match register_route(&entry.method, &entry.path, &key) {
        Ok(route_id) => {
          registered_ids.push(route_id);
          let cb: CallbackHandler = Box::new(move |payload| {
            let req: HttpRequestEnvelope = decode(payload).map_err(|e| e.to_string())?;
            let res = (entry.handler)(req)?;
            encode(&res).map_err(|e| e.to_string())
          });
          pending_handlers.push((key, cb));
        }
        Err(err) => {
          for route_id in registered_ids.into_iter().rev() {
            let _ = unregister_route(route_id);
          }
          return Err(err);
        }
      }
    }
    state_cell::with_state(|state| {
      for (key, cb) in pending_handlers {
        state.http_route_handlers.insert(key, Some(cb));
      }
    });
    Ok(registered_ids)
  }
}
