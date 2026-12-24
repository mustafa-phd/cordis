//! `#![no_std]` + `alloc` WebAssembly Component Model guest SDK for Cordis (`cordis:plugin@1.0.0`).
//!
//! Write a sandboxed Cordis WASM plugin using [`CordisPlugin`] + [`export_plugin!`] or [`plugin!`],
//! exchanging typed binary `postcard` messages over the minimal `cordis:plugin@1.0.0` byte-bus
//! (`log`, `subscribe`, `emit`, `provide`, `call`).

#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(not(all(target_arch = "wasm32", feature = "runtime")), forbid(unsafe_code))]
#![cfg_attr(all(target_arch = "wasm32", feature = "runtime"), deny(unsafe_code))]

extern crate alloc;

pub use cordis_package_wasm::wire::{codec, config, fs, services};
#[cfg(feature = "runtime")]
pub mod rpc;

#[cfg(all(feature = "runtime", target_arch = "wasm32"))]
#[doc(hidden)]
#[allow(unsafe_code)]
pub mod wit {
  wit_bindgen::generate!({
      path: "../cordis-package-wasm/wit/plugin.wit",
      world: "plugin",
      pub_export_macro: true,
      export_macro_name: "export_wit_plugin",
  });
}

pub use alloc::collections::BTreeMap;
pub use alloc::format;
pub use alloc::string::{String, ToString};
pub use alloc::vec;
pub use alloc::vec::Vec;
pub use codec::{DEFAULT_MAX_WIRE_DEPTH, DEFAULT_MAX_WIRE_PAYLOAD_BYTES, GuestError, MAX_WIRE_PAYLOAD_BYTES, decode, decode_bounded, decode_bounded_with_depth, encode, encode_bounded};
pub use config::{
  ConfigFieldSchema, ConfigFieldType, ConfigSchema, MAX_CONFIG_DECODE_DEPTH, WasmConfigEntry, WasmConfigField, WasmConfigValue, WireConfigValue, config_entry_str, decode_config_entries,
};
#[cfg(feature = "runtime")]
pub use rpc::http::{HttpRequestStream, HttpResponseStream};
#[cfg(feature = "runtime")]
pub use rpc::kv::KvStore;
#[cfg(feature = "runtime")]
pub use runtime::{
  HttpNext, HttpRouteKind, HttpRouter, HttpStreamBody, HttpStreamProducer, ServiceRouter, call, call_raw, emit, emit_raw, log, on, on_dispose, on_raw, provide, register_callback,
  register_callback_raw, unregister_callback,
};
pub use serde::{Deserialize, Serialize};
pub use services::logger::HostLogLevel;
pub use services::server::{HttpRequestEnvelope, HttpResponseEnvelope, POSTCARD_CONTENT_TYPE};
pub use services::{
  SERVICE_ENV, SERVICE_FS, SERVICE_HTTP, SERVICE_KV, SERVICE_LOGGER, SERVICE_SERVER, SERVICE_SSR, SERVICE_TIMER, SERVICE_VARIABLES, env, http, kv, logger, server, ssr, timer, variables,
};

/// Guest byte-bus runtime, local callback dispatch, and declarative RPC/HTTP routers.
#[cfg(feature = "runtime")]
pub mod runtime {
  use alloc::boxed::Box;
  #[cfg(not(feature = "std"))]
  use alloc::collections::BTreeMap as Map;
  use alloc::format;
  use alloc::string::{String, ToString};
  use alloc::sync::Arc;
  use alloc::vec::Vec;
  use serde::{Serialize, de::DeserializeOwned};
  #[cfg(feature = "std")]
  use std::collections::HashMap as Map;

  use crate::HostLogLevel;
  use crate::codec::{GuestError, decode, encode};
  use crate::rpc;
  use crate::services::SERVICE_SERVER;
  use crate::services::server::{
    HttpRequestEnvelope, HttpResponseEnvelope, HttpStreamChunkRequest, HttpStreamChunkResponse, HttpStreamRouteCloseRequest, HttpStreamRouteCloseResponse, HttpStreamRouteResponse,
  };

  #[cfg(target_arch = "wasm32")]
  mod host {
    use super::*;
    use crate::wit::cordis::plugin::host as wit_host;

    pub(super) fn log(level: HostLogLevel, message: &str) {
      let lvl = match level {
        HostLogLevel::Trace => wit_host::Level::Trace,
        HostLogLevel::Debug => wit_host::Level::Debug,
        HostLogLevel::Info => wit_host::Level::Info,
        HostLogLevel::Warn => wit_host::Level::Warn,
        HostLogLevel::Error => wit_host::Level::Error,
      };
      wit_host::log(lvl, message);
    }

    pub(super) fn subscribe(topic: &str) -> Result<(), String> {
      wit_host::subscribe(topic)
    }

    pub(super) fn emit(topic: &str, payload: &[u8]) -> Result<u32, String> {
      wit_host::emit(topic, payload)
    }

    pub(super) fn provide(service: &str) -> Result<(), String> {
      wit_host::provide(service)
    }

    pub(super) fn call(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
      wit_host::call(service, method, payload)
    }
  }

  #[cfg(not(target_arch = "wasm32"))]
  mod host {
    use super::*;

    const UNSUPPORTED_HOST_MSG: &str = "cordis:plugin/host@1.0.0 is only available on wasm32 targets";

    #[cfg(feature = "std")]
    type HostCallHandler = Box<dyn FnMut(&str, &str, &[u8]) -> Result<Vec<u8>, String>>;

    #[cfg(feature = "std")]
    std::thread_local! {
      static HOST_CALL_HANDLER: core::cell::RefCell<Option<HostCallHandler>> = core::cell::RefCell::new(None);
    }

    #[cfg(feature = "std")]
    struct HostCallGuard(Option<HostCallHandler>);

    #[cfg(feature = "std")]
    impl Drop for HostCallGuard {
      fn drop(&mut self) {
        HOST_CALL_HANDLER.with(|cell| {
          *cell.borrow_mut() = self.0.take();
        });
      }
    }

    #[cfg(feature = "std")]
    pub(super) fn with_call_handler<R>(handler: impl FnMut(&str, &str, &[u8]) -> Result<Vec<u8>, String> + 'static, f: impl FnOnce() -> R) -> R {
      let prev = HOST_CALL_HANDLER.with(|cell| cell.borrow_mut().replace(Box::new(handler)));
      let _guard = HostCallGuard(prev);
      f()
    }

    pub(super) fn log(_level: HostLogLevel, _message: &str) {}

    pub(super) fn subscribe(_topic: &str) -> Result<(), String> {
      Err(String::from(UNSUPPORTED_HOST_MSG))
    }

    pub(super) fn emit(_topic: &str, _payload: &[u8]) -> Result<u32, String> {
      Err(String::from(UNSUPPORTED_HOST_MSG))
    }

    pub(super) fn provide(_service: &str) -> Result<(), String> {
      Err(String::from(UNSUPPORTED_HOST_MSG))
    }

    pub(super) fn call(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
      #[cfg(feature = "std")]
      {
        let handler = HOST_CALL_HANDLER.with(|cell| cell.borrow_mut().take());
        if let Some(mut handler) = handler {
          let res = handler(service, method, payload);
          HOST_CALL_HANDLER.with(|cell| {
            let mut slot = cell.borrow_mut();
            if slot.is_none() {
              *slot = Some(handler);
            }
          });
          return res;
        }
      }
      #[cfg(not(feature = "std"))]
      let _ = (service, method, payload);
      Err(String::from(UNSUPPORTED_HOST_MSG))
    }
  }

  /// Installs a thread-local host-call handler for native tests and restores the previous handler on exit.
  #[cfg(all(not(target_arch = "wasm32"), feature = "std"))]
  #[doc(hidden)]
  pub fn with_host_call_handler<R>(handler: impl FnMut(&str, &str, &[u8]) -> Result<Vec<u8>, String> + 'static, f: impl FnOnce() -> R) -> R {
    host::with_call_handler(handler, f)
  }

  /// Next-handler callback passed to [`HttpRouter::wrap`] middleware layers.
  pub type HttpNext<'a> = &'a mut dyn FnMut(HttpRequestEnvelope) -> Result<HttpResponseEnvelope, String>;

  /// Pull-based chunk producer for a managed streaming HTTP route.
  pub type HttpStreamProducer = Box<dyn FnMut(Option<usize>) -> Result<HttpStreamChunkResponse, String> + Send>;

  /// Kind of HTTP route registered by [`HttpRouter`].
  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub enum HttpRouteKind {
    /// Buffered route returning an [`HttpResponseEnvelope`].
    Buffered,
    /// Streaming route returning an [`HttpStreamRouteResponse`] with managed chunk pulls.
    Streaming,
  }

  /// Streaming HTTP route response head paired with an optional pull-based chunk producer.
  pub struct HttpStreamBody {
    pub status: u16,
    pub status_text: String,
    pub headers: Vec<(String, String)>,
    pub initial_chunk: Vec<u8>,
    pub eof: bool,
    producer: Option<HttpStreamProducer>,
    on_close: Option<DisposeCallback>,
  }

  impl HttpStreamBody {
    /// Creates a streaming response with `status` and no initial chunk.
    pub fn new(status: u16) -> Self {
      Self { status, status_text: String::new(), headers: Vec::new(), initial_chunk: Vec::new(), eof: false, producer: None, on_close: None }
    }

    /// Creates a `200 OK` streaming response.
    pub fn ok() -> Self {
      Self::new(200)
    }

    /// Creates a `200 OK` Server-Sent Events (`text/event-stream`) streaming response.
    pub fn sse() -> Self {
      Self::ok().header("content-type", "text/event-stream; charset=utf-8").header("cache-control", "no-cache")
    }

    /// Sets the HTTP status code.
    pub fn status(mut self, status: u16) -> Self {
      self.status = status;
      self
    }

    /// Sets the HTTP status reason phrase.
    pub fn status_text(mut self, status_text: impl Into<String>) -> Self {
      self.status_text = status_text.into();
      self
    }

    /// Appends a response header.
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
      self.headers.push((name.into(), value.into()));
      self
    }

    /// Sets the initial body chunk delivered with the response head.
    pub fn initial_chunk(mut self, chunk: impl Into<Vec<u8>>) -> Self {
      self.initial_chunk = chunk.into();
      self
    }

    /// Marks whether the stream ends after `initial_chunk`.
    pub fn eof(mut self, eof: bool) -> Self {
      self.eof = eof;
      self
    }

    /// Attaches a pull-based chunk producer invoked on each host `stream_chunk` request.
    pub fn chunks<F>(mut self, producer: F) -> Self
    where
      F: FnMut(Option<usize>) -> Result<HttpStreamChunkResponse, String> + Send + 'static,
    {
      self.producer = Some(Box::new(producer));
      self
    }

    /// Attaches a finite iterator of byte chunks as the pull-based chunk producer.
    pub fn from_chunks<I>(self, chunks: I) -> Self
    where
      I: IntoIterator<Item = Vec<u8>>,
      I::IntoIter: Send + 'static,
    {
      let mut iter = chunks.into_iter().peekable();
      if iter.peek().is_none() {
        return self.eof(true);
      }
      self.chunks(move |_max_bytes| {
        let chunk = iter.next().unwrap_or_default();
        let eof = iter.peek().is_none();
        Ok(HttpStreamChunkResponse { chunk, eof })
      })
    }

    /// Attaches a cleanup callback invoked if the client disconnects (`stream_close`) or on dispose.
    pub fn on_close<F>(mut self, cb: F) -> Self
    where
      F: FnOnce() + Send + 'static,
    {
      self.on_close = Some(Box::new(cb));
      self
    }
  }

  enum HttpRouteOutput {
    Buffered(HttpResponseEnvelope),
    Streaming(HttpStreamBody),
  }

  struct ActiveStream {
    producer: HttpStreamProducer,
    on_close: Option<DisposeCallback>,
  }

  type EventHandler = Box<dyn FnMut(&[u8]) -> Result<(), String> + Send>;
  type RpcHandler = Box<dyn FnMut(&str, &[u8]) -> Result<Vec<u8>, String> + Send>;
  type CallbackHandler = Box<dyn FnMut(&[u8]) -> Result<Vec<u8>, String> + Send>;
  type UnifiedHttpHandler = Box<dyn FnMut(HttpRequestEnvelope) -> Result<HttpRouteOutput, String> + Send>;
  type HttpMiddleware = Arc<dyn Fn(HttpRequestEnvelope, HttpNext<'_>) -> Result<HttpResponseEnvelope, String> + Send + Sync>;
  type DisposeCallback = Box<dyn FnOnce() + Send>;

  struct RuntimeState {
    event_handlers: Map<String, Vec<EventHandler>>,
    callback_handlers: Map<String, Map<String, Option<CallbackHandler>>>,
    service_handlers: Map<String, RpcHandler>,
    http_route_handlers: Map<String, Option<CallbackHandler>>,
    active_streams: Map<u64, ActiveStream>,
    has_managed_streams: bool,
    next_http_route_key: u64,
    next_stream_id: u64,
    disposers: Vec<DisposeCallback>,
  }

  impl RuntimeState {
    fn new() -> Self {
      Self {
        event_handlers: Map::new(),
        callback_handlers: Map::new(),
        service_handlers: Map::new(),
        http_route_handlers: Map::new(),
        active_streams: Map::new(),
        has_managed_streams: false,
        next_http_route_key: 0,
        next_stream_id: 1,
        disposers: Vec::new(),
      }
    }
  }

  #[cfg(feature = "std")]
  mod state_cell {
    use super::RuntimeState;
    use core::cell::RefCell;

    std::thread_local! {
      static RUNTIME: RefCell<RuntimeState> = RefCell::new(RuntimeState::new());
    }

    pub(super) fn with_state<R>(f: impl FnOnce(&mut RuntimeState) -> R) -> R {
      RUNTIME.with(|cell| f(&mut cell.borrow_mut()))
    }
  }

  #[cfg(all(not(feature = "std"), target_arch = "wasm32", not(target_feature = "atomics")))]
  #[allow(unsafe_code)]
  mod state_cell {
    use super::RuntimeState;
    use core::cell::RefCell;

    struct WasmSingleThreadCell(RefCell<Option<RuntimeState>>);

    // SAFETY: Compiled exclusively for single-threaded wasm32 targets without the `atomics`
    // target feature, so no concurrent thread can access this static.
    unsafe impl Sync for WasmSingleThreadCell {}

    static RUNTIME: WasmSingleThreadCell = WasmSingleThreadCell(RefCell::new(None));

    pub(super) fn with_state<R>(f: impl FnOnce(&mut RuntimeState) -> R) -> R {
      let mut guard = RUNTIME.0.borrow_mut();
      let state = guard.get_or_insert_with(RuntimeState::new);
      f(state)
    }
  }

  #[cfg(all(not(feature = "std"), not(all(target_arch = "wasm32", not(target_feature = "atomics")))))]
  compile_error!("cordis-package-sdk `runtime` feature without `std` is only supported on single-threaded wasm32 targets without `atomics`; enable the `std` feature on other targets");

  fn with_state<R>(f: impl FnOnce(&mut RuntimeState) -> R) -> R {
    state_cell::with_state(f)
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
    with_state(|state| {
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
    with_state(|state| {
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
    with_state(|state| {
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
    with_state(|state| {
      let cb: CallbackHandler = Box::new(handler);
      if let Some(methods) = state.callback_handlers.get_mut(service) {
        methods.insert(method.to_string(), Some(cb));
      } else {
        state.callback_handlers.insert(service.to_string(), Map::from([(method.to_string(), Some(cb))]));
      }
    });
  }

  /// Removes a local `(service, method)` callback. Returns `true` if a callback was registered.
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
    with_state(|state| state.disposers.push(Box::new(cb)));
  }

  /// Dispatches an incoming `guest.on-event` call to registered topic handlers.
  pub fn dispatch_event(topic: &str, payload: &[u8]) -> Result<(), String> {
    let Some((key, mut handlers)) = with_state(|state| state.event_handlers.remove_entry(topic)) else {
      return Ok(());
    };
    let mut err_out = None;
    for h in &mut handlers {
      if let Err(e) = h(payload) {
        err_out = Some(e);
        break;
      }
    }
    with_state(|state| {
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
    if let Some(mut cb) = with_state(|state| state.callback_handlers.get_mut(service).and_then(|m| m.get_mut(method)).and_then(Option::take)) {
      let res = cb(payload);
      with_state(|state| {
        if let Some(slot) = state.callback_handlers.get_mut(service).and_then(|m| m.get_mut(method))
          && slot.is_none()
        {
          *slot = Some(cb);
        }
      });
      return res;
    }
    if service == SERVICE_SERVER {
      if let Some(mut cb) = with_state(|state| state.http_route_handlers.get_mut(method).and_then(Option::take)) {
        let res = cb(payload);
        with_state(|state| {
          if let Some(slot) = state.http_route_handlers.get_mut(method)
            && slot.is_none()
          {
            *slot = Some(cb);
          }
        });
        return res;
      }
      if method == rpc::server::METHOD_STREAM_CHUNK && with_state(|state| state.has_managed_streams) {
        let req: HttpStreamChunkRequest = decode(payload).map_err(|e| e.to_string())?;
        let mut stream = with_state(|state| state.active_streams.remove(&req.stream_id)).ok_or_else(|| format!("unknown stream {}", req.stream_id))?;
        let resp = (stream.producer)(req.max_bytes)?;
        if !resp.eof {
          with_state(|state| {
            state.active_streams.entry(req.stream_id).or_insert(stream);
          });
        }
        return encode(&resp).map_err(|e| e.to_string());
      }
      if method == rpc::server::METHOD_STREAM_CLOSE && with_state(|state| state.has_managed_streams) {
        let req: HttpStreamRouteCloseRequest = decode(payload).map_err(|e| e.to_string())?;
        let removed = with_state(|state| state.active_streams.remove(&req.stream_id));
        let closed = if let Some(stream) = removed {
          if let Some(on_close) = stream.on_close {
            on_close();
          }
          true
        } else {
          false
        };
        return encode(&HttpStreamRouteCloseResponse { closed }).map_err(|e| e.to_string());
      }
    }
    let (key, mut handler) = with_state(|state| state.service_handlers.remove_entry(service)).ok_or_else(|| format!("no handler registered for service \"{service}\" method \"{method}\""))?;
    let res = handler(method, payload);
    with_state(|state| {
      state.service_handlers.entry(key).or_insert(handler);
    });
    res
  }

  /// Runs all registered disposers in LIFO order and clears runtime state.
  pub fn run_disposers() {
    let (disposers, stream_closers) = with_state(|state| {
      state.event_handlers.clear();
      state.callback_handlers.clear();
      state.service_handlers.clear();
      state.http_route_handlers.clear();
      state.has_managed_streams = false;
      state.next_http_route_key = 0;
      state.next_stream_id = 1;
      let stream_closers: Vec<DisposeCallback> = core::mem::take(&mut state.active_streams).into_values().filter_map(|s| s.on_close).collect();
      (core::mem::take(&mut state.disposers), stream_closers)
    });
    for cb in stream_closers {
      cb();
    }
    for cb in disposers.into_iter().rev() {
      cb();
    }
  }

  /// O(1) method dispatcher for a guest-provided RPC service.
  #[derive(Default)]
  pub struct ServiceRouter {
    handlers: Map<String, CallbackHandler>,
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
    kind: HttpRouteKind,
    method: String,
    path: String,
    handler: UnifiedHttpHandler,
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
        let is_streaming = entry.kind == HttpRouteKind::Streaming;
        entry.handler = Box::new(move |req| {
          if !is_streaming {
            let mut next = |req: HttpRequestEnvelope| match inner(req)? {
              HttpRouteOutput::Buffered(res) => Ok(res),
              HttpRouteOutput::Streaming(_) => unreachable!(),
            };
            return layer(req, &mut next).map(HttpRouteOutput::Buffered);
          }
          let mut stashed: Option<HttpStreamBody> = None;
          let mut next = |req: HttpRequestEnvelope| match inner(req)? {
            HttpRouteOutput::Buffered(res) => Ok(res),
            HttpRouteOutput::Streaming(mut body) => {
              let head = HttpResponseEnvelope { status: body.status, status_text: core::mem::take(&mut body.status_text), headers: core::mem::take(&mut body.headers), body: Vec::new() };
              stashed = Some(body);
              Ok(head)
            }
          };
          let res = layer(req, &mut next)?;
          match stashed {
            Some(mut body) if res.body.is_empty() => {
              body.status = res.status;
              body.status_text = res.status_text;
              body.headers = res.headers;
              Ok(HttpRouteOutput::Streaming(body))
            }
            _ => Ok(HttpRouteOutput::Streaming(HttpStreamBody {
              status: res.status,
              status_text: res.status_text,
              headers: res.headers,
              initial_chunk: res.body,
              eof: true,
              producer: None,
              on_close: None,
            })),
          }
        });
      }
    }
    routes
  }

  fn alloc_stream_id() -> u64 {
    with_state(|state| {
      let id = state.next_stream_id;
      state.next_stream_id = id.checked_add(1).unwrap_or(1);
      id
    })
  }

  fn finish_stream_response(body: HttpStreamBody) -> HttpStreamRouteResponse {
    let stream_id = alloc_stream_id();
    let eof = body.eof || body.producer.is_none();
    if !eof && let Some(producer) = body.producer {
      with_state(|state| {
        state.active_streams.insert(stream_id, ActiveStream { producer, on_close: body.on_close });
      });
    }
    HttpStreamRouteResponse { status: body.status, status_text: body.status_text, headers: body.headers, stream_id, initial_chunk: body.initial_chunk, eof }
  }

  /// Declarative HTTP route builder that registers buffered and streaming routes with the host
  /// server and dispatches incoming [`HttpRequestEnvelope`] calls in O(1) on [`SERVICE_SERVER`].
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

    /// Adds a buffered HTTP route handler for `method` and `path`.
    pub fn route<F>(mut self, method: impl Into<String>, path: impl Into<String>, mut handler: F) -> Self
    where
      F: FnMut(HttpRequestEnvelope) -> Result<HttpResponseEnvelope, String> + Send + 'static,
    {
      self.routes.push(HttpRouteEntry { kind: HttpRouteKind::Buffered, method: method.into(), path: path.into(), handler: Box::new(move |req| handler(req).map(HttpRouteOutput::Buffered)) });
      self
    }

    /// Adds a buffered `GET` route handler for `path`.
    pub fn get<F>(self, path: impl Into<String>, handler: F) -> Self
    where
      F: FnMut(HttpRequestEnvelope) -> Result<HttpResponseEnvelope, String> + Send + 'static,
    {
      self.route("GET", path, handler)
    }

    /// Adds a buffered `POST` route handler for `path`.
    pub fn post<F>(self, path: impl Into<String>, handler: F) -> Self
    where
      F: FnMut(HttpRequestEnvelope) -> Result<HttpResponseEnvelope, String> + Send + 'static,
    {
      self.route("POST", path, handler)
    }

    /// Adds a buffered `PUT` route handler for `path`.
    pub fn put<F>(self, path: impl Into<String>, handler: F) -> Self
    where
      F: FnMut(HttpRequestEnvelope) -> Result<HttpResponseEnvelope, String> + Send + 'static,
    {
      self.route("PUT", path, handler)
    }

    /// Adds a buffered `PATCH` route handler for `path`.
    pub fn patch<F>(self, path: impl Into<String>, handler: F) -> Self
    where
      F: FnMut(HttpRequestEnvelope) -> Result<HttpResponseEnvelope, String> + Send + 'static,
    {
      self.route("PATCH", path, handler)
    }

    /// Adds a buffered `DELETE` route handler for `path`.
    pub fn delete<F>(self, path: impl Into<String>, handler: F) -> Self
    where
      F: FnMut(HttpRequestEnvelope) -> Result<HttpResponseEnvelope, String> + Send + 'static,
    {
      self.route("DELETE", path, handler)
    }

    /// Adds a streaming HTTP route handler for `method` and `path`.
    pub fn stream_route<F>(mut self, method: impl Into<String>, path: impl Into<String>, mut handler: F) -> Self
    where
      F: FnMut(HttpRequestEnvelope) -> Result<HttpStreamBody, String> + Send + 'static,
    {
      self.routes.push(HttpRouteEntry { kind: HttpRouteKind::Streaming, method: method.into(), path: path.into(), handler: Box::new(move |req| handler(req).map(HttpRouteOutput::Streaming)) });
      self
    }

    /// Adds a streaming `GET` route handler for `path`.
    pub fn stream_get<F>(self, path: impl Into<String>, handler: F) -> Self
    where
      F: FnMut(HttpRequestEnvelope) -> Result<HttpStreamBody, String> + Send + 'static,
    {
      self.stream_route("GET", path, handler)
    }

    /// Adds a streaming `POST` route handler for `path`.
    pub fn stream_post<F>(self, path: impl Into<String>, handler: F) -> Self
    where
      F: FnMut(HttpRequestEnvelope) -> Result<HttpStreamBody, String> + Send + 'static,
    {
      self.stream_route("POST", path, handler)
    }

    /// Adds a streaming `PUT` route handler for `path`.
    pub fn stream_put<F>(self, path: impl Into<String>, handler: F) -> Self
    where
      F: FnMut(HttpRequestEnvelope) -> Result<HttpStreamBody, String> + Send + 'static,
    {
      self.stream_route("PUT", path, handler)
    }

    /// Adds a streaming `PATCH` route handler for `path`.
    pub fn stream_patch<F>(self, path: impl Into<String>, handler: F) -> Self
    where
      F: FnMut(HttpRequestEnvelope) -> Result<HttpStreamBody, String> + Send + 'static,
    {
      self.stream_route("PATCH", path, handler)
    }

    /// Adds a streaming `DELETE` route handler for `path`.
    pub fn stream_delete<F>(self, path: impl Into<String>, handler: F) -> Self
    where
      F: FnMut(HttpRequestEnvelope) -> Result<HttpStreamBody, String> + Send + 'static,
    {
      self.stream_route("DELETE", path, handler)
    }

    /// Attaches a middleware layer to this router.
    ///
    /// Middleware layers execute in outer-to-inner registration order across both buffered and
    /// streaming routes: the first layer attached with `wrap` runs first on the request and last on
    /// the response. Parent router middleware always wraps nested sub-router middleware, which in
    /// turn wraps leaf route handlers.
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

    /// Registers all buffered and streaming routes with the host via [`rpc::server::register_route`]
    /// and [`rpc::server::register_streaming_route`], additively binding their handlers on
    /// [`SERVICE_SERVER`] for O(1) envelope dispatch.
    ///
    /// If registration fails partway through, any routes already registered in this call are
    /// unregistered before returning the error without disturbing previously registered routers.
    pub fn register(self) -> Result<Vec<u64>, String> {
      self.register_routes_with(
        |kind, method, path, key| match kind {
          HttpRouteKind::Buffered => rpc::server::register_route(method, path, key),
          HttpRouteKind::Streaming => rpc::server::register_streaming_route(method, path, key),
        },
        rpc::server::unregister_route,
      )
    }

    /// Registers all routes using custom host registration and rollback hooks, then additively binds
    /// their handlers on [`SERVICE_SERVER`] for O(1) envelope dispatch.
    pub fn register_with<R, U>(self, mut register_route: R, unregister_route: U) -> Result<Vec<u64>, String>
    where
      R: FnMut(&str, &str, &str) -> Result<u64, String>,
      U: FnMut(u64) -> Result<bool, String>,
    {
      self.register_routes_with(|_kind, method, path, key| register_route(method, path, key), unregister_route)
    }

    /// Registers all buffered and streaming routes using custom host registration and rollback hooks
    /// that receive each route's [`HttpRouteKind`], rolling back all routes on partial failure.
    pub fn register_routes_with<R, U>(self, mut register_route: R, mut unregister_route: U) -> Result<Vec<u64>, String>
    where
      R: FnMut(HttpRouteKind, &str, &str, &str) -> Result<u64, String>,
      U: FnMut(u64) -> Result<bool, String>,
    {
      let routes = self.into_wrapped_routes();
      let has_streaming = routes.iter().any(|r| r.kind == HttpRouteKind::Streaming);
      let mut registered_ids = Vec::with_capacity(routes.len());
      let mut pending_handlers: Vec<(String, CallbackHandler)> = Vec::with_capacity(routes.len());
      let base_key = with_state(|state| {
        let start = state.next_http_route_key;
        state.next_http_route_key = start.saturating_add(routes.len() as u64);
        start
      });
      for (offset, mut entry) in routes.into_iter().enumerate() {
        let key_id = base_key.saturating_add(offset as u64);
        let key = format!("http:{key_id}:{}:{}", entry.method, entry.path);
        match register_route(entry.kind, &entry.method, &entry.path, &key) {
          Ok(route_id) => {
            registered_ids.push(route_id);
            let cb: CallbackHandler = Box::new(move |payload| {
              let req: HttpRequestEnvelope = decode(payload).map_err(|e| e.to_string())?;
              match (entry.handler)(req)? {
                HttpRouteOutput::Buffered(res) => encode(&res).map_err(|e| e.to_string()),
                HttpRouteOutput::Streaming(body) => encode(&finish_stream_response(body)).map_err(|e| e.to_string()),
              }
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
      with_state(|state| {
        if has_streaming {
          state.has_managed_streams = true;
        }
        for (key, cb) in pending_handlers {
          state.http_route_handlers.insert(key, Some(cb));
        }
      });
      Ok(registered_ids)
    }
  }
}

/// Trait implemented by `cordis:plugin@1.0.0` guest plugins.
#[cfg(feature = "runtime")]
pub trait CordisPlugin {
  /// Typed configuration decoded from `postcard` bytes passed to `guest.apply`.
  type Config: serde::de::DeserializeOwned;

  /// Initializes the plugin with its decoded configuration.
  fn apply(config: Self::Config) -> Result<(), String>;

  /// Handles an event delivered on a subscribed topic.
  fn on_event(topic: &str, payload: &[u8]) -> Result<(), String> {
    runtime::dispatch_event(topic, payload)
  }

  /// Handles an RPC call to a service provided by this plugin.
  fn on_call(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    runtime::dispatch_call(service, method, payload)
  }

  /// Cleans up plugin resources before instance drop.
  fn dispose() {
    runtime::run_disposers();
  }
}

/// Decodes `apply` bytes into `P::Config` and calls `P::apply`.
///
/// - Empty slices `&[]` deserialize through an empty [`WasmConfigEntry`] map (supporting both `()`
///   and `#[serde(default)]` structs).
/// - Non-empty slices are decoded as `Vec<WasmConfigEntry>` first:
///   - When the decoded entry list is empty (such as `[0x00]`, which also matches falsy positional
///     single-field payloads like `false`, `0`, `""`, `None`, or `vec![]`), positional
///     `decode::<P::Config>` is tried first, falling back to `decode_config_entries(&[])` on error.
///   - When the decoded entry list is non-empty, [`decode_config_entries`] is tried first, falling
///     back to positional `decode::<P::Config>` on error.
/// - If `Vec<WasmConfigEntry>` decoding fails, positional `decode::<P::Config>` is used directly.
#[cfg(feature = "runtime")]
#[doc(hidden)]
pub fn __apply_trait_plugin<P: CordisPlugin>(config_bytes: &[u8]) -> Result<(), String> {
  let cfg: P::Config = if config_bytes.is_empty() {
    decode_config_entries(&[]).map_err(|e| format!("config decode failed: {e}"))?
  } else if let Ok(entries) = decode::<Vec<WasmConfigEntry>>(config_bytes) {
    if entries.is_empty() {
      decode(config_bytes).or_else(|_| decode_config_entries(&[])).map_err(|e| format!("config decode failed: {e}"))?
    } else {
      decode_config_entries(&entries).or_else(|entry_err| decode(config_bytes).map_err(|_| entry_err)).map_err(|e| format!("config decode failed: {e}"))?
    }
  } else {
    decode(config_bytes).map_err(|e| format!("config decode failed: {e}"))?
  };
  P::apply(cfg)
}

/// Convenient prelude re-exporting commonly used SDK items.
#[cfg(feature = "runtime")]
pub mod prelude {
  pub use crate::{
    ConfigFieldSchema, ConfigFieldType, ConfigSchema, CordisPlugin, DEFAULT_MAX_WIRE_DEPTH, DEFAULT_MAX_WIRE_PAYLOAD_BYTES, Deserialize, GuestError, HostLogLevel, HttpNext, HttpRequestEnvelope,
    HttpRequestStream, HttpResponseEnvelope, HttpResponseStream, HttpRouteKind, HttpRouter, HttpStreamBody, HttpStreamProducer, KvStore, MAX_CONFIG_DECODE_DEPTH, MAX_WIRE_PAYLOAD_BYTES, SERVICE_ENV,
    SERVICE_FS, SERVICE_HTTP, SERVICE_KV, SERVICE_LOGGER, SERVICE_SERVER, SERVICE_SSR, SERVICE_TIMER, SERVICE_VARIABLES, Serialize, ServiceRouter, String, ToString, Vec, WasmConfigEntry,
    WasmConfigField, WasmConfigValue, WireConfigValue, call, call_raw, config_entry_str, decode, decode_bounded, decode_bounded_with_depth, decode_config_entries, emit, emit_raw, encode,
    encode_bounded, env, export_plugin, format, fs, http, kv, log, logger, on, on_dispose, on_raw, plugin, provide, register_callback, register_callback_raw, rpc, server, ssr, timer,
    unregister_callback, variables, vec,
  };
}

/// Exports a [`CordisPlugin`] trait implementation for `cordis:plugin@1.0.0`.
#[cfg(feature = "runtime")]
#[macro_export]
macro_rules! export_plugin {
  ($plugin:ty) => {
    #[cfg(target_arch = "wasm32")]
    mod __cordis_plugin_export {
      use super::*;

      struct __CordisGuest;

      impl $crate::wit::exports::cordis::plugin::guest::Guest for __CordisGuest {
        fn apply(config: $crate::Vec<u8>) -> Result<(), $crate::String> {
          $crate::__apply_trait_plugin::<$plugin>(&config)
        }

        fn on_event(topic: $crate::String, payload: $crate::Vec<u8>) -> Result<(), $crate::String> {
          <$plugin as $crate::CordisPlugin>::on_event(&topic, &payload)
        }

        fn on_call(service: $crate::String, method: $crate::String, payload: $crate::Vec<u8>) -> Result<$crate::Vec<u8>, $crate::String> {
          <$plugin as $crate::CordisPlugin>::on_call(&service, &method, &payload)
        }

        fn dispose() {
          <$plugin as $crate::CordisPlugin>::dispose();
        }
      }

      $crate::wit::export_wit_plugin!(__CordisGuest with_types_in $crate::wit);
    }
  };
}

/// Exports a function-based Cordis WASM plugin for `cordis:plugin@1.0.0`.
#[cfg(feature = "runtime")]
#[macro_export]
macro_rules! plugin {
  ($config:ty, $apply:expr) => {
    struct __CordisFnPlugin;

    impl $crate::CordisPlugin for __CordisFnPlugin {
      type Config = $config;

      fn apply(config: Self::Config) -> Result<(), $crate::String> {
        let f: fn($config) -> Result<(), $crate::String> = $apply;
        f(config)
      }
    }

    $crate::export_plugin!(__CordisFnPlugin);
  };
}
