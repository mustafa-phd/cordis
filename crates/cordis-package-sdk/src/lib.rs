//! `#![no_std]` + `alloc` WebAssembly Component Model guest SDK for Cordis (`cordis:plugin@1.0.0`).
//!
//! Write a sandboxed Cordis WASM plugin using [`CordisPlugin`] + [`export_plugin!`] or [`plugin!`],
//! exchanging typed binary `postcard` messages over the minimal `cordis:plugin@1.0.0` byte-bus
//! (`log`, `subscribe`, `emit`, `provide`, `call`).

#![cfg_attr(not(feature = "std"), no_std)]
#![cfg_attr(not(all(target_arch = "wasm32", feature = "runtime")), forbid(unsafe_code))]
#![cfg_attr(all(target_arch = "wasm32", feature = "runtime"), deny(unsafe_code))]

extern crate alloc;

mod wire_services;
pub use wire_services::{codec, config, fs, services};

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
pub use rpc::logger::Logger;
#[cfg(feature = "runtime")]
pub use runtime::{
  HttpNext, HttpRouteKind, HttpRouter, HttpStreamBody, HttpStreamProducer, ServiceRouter, call, call_raw, debug, emit, emit_raw, error, info, log, on, on_dispose, on_raw, provide, register_callback,
  register_callback_raw, trace, unregister_callback, warn,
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
  #[cfg(not(feature = "std"))]
  use alloc::collections::btree_map::Entry as MapEntry;
  use alloc::format;
  use alloc::string::{String, ToString};
  use alloc::sync::Arc;
  use alloc::vec::Vec;
  use serde::{Serialize, de::DeserializeOwned};
  #[cfg(feature = "std")]
  use std::collections::HashMap as Map;
  #[cfg(feature = "std")]
  use std::collections::hash_map::Entry as MapEntry;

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
    type HostLogHandler = Box<dyn FnMut(HostLogLevel, &str)>;

    #[cfg(feature = "std")]
    std::thread_local! {
      static HOST_CALL_HANDLER: core::cell::RefCell<Option<HostCallHandler>> = core::cell::RefCell::new(None);
      static HOST_LOG_HANDLER: core::cell::RefCell<Option<HostLogHandler>> = core::cell::RefCell::new(None);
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
    struct HostLogGuard(Option<HostLogHandler>);

    #[cfg(feature = "std")]
    impl Drop for HostLogGuard {
      fn drop(&mut self) {
        HOST_LOG_HANDLER.with(|cell| {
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

    #[cfg(feature = "std")]
    pub(super) fn with_log_handler<R>(handler: impl FnMut(HostLogLevel, &str) + 'static, f: impl FnOnce() -> R) -> R {
      let prev = HOST_LOG_HANDLER.with(|cell| cell.borrow_mut().replace(Box::new(handler)));
      let _guard = HostLogGuard(prev);
      f()
    }

    pub(super) fn log(level: HostLogLevel, message: &str) {
      #[cfg(feature = "std")]
      {
        let handler = HOST_LOG_HANDLER.with(|cell| cell.borrow_mut().take());
        if let Some(mut handler) = handler {
          handler(level, message);
          HOST_LOG_HANDLER.with(|cell| {
            let mut slot = cell.borrow_mut();
            if slot.is_none() {
              *slot = Some(handler);
            }
          });
        }
      }
      #[cfg(not(feature = "std"))]
      let _ = (level, message);
    }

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

  /// Installs a thread-local host-log handler for native tests and restores the previous handler on exit.
  #[cfg(all(not(target_arch = "wasm32"), feature = "std"))]
  #[doc(hidden)]
  pub fn with_host_log_handler<R>(handler: impl FnMut(HostLogLevel, &str) + 'static, f: impl FnOnce() -> R) -> R {
    host::with_log_handler(handler, f)
  }

  /// Next-handler callback passed to [`HttpRouter::wrap`] middleware layers.
  pub type HttpNext<'a> = &'a mut dyn FnMut(HttpRequestEnvelope) -> Result<HttpResponseEnvelope, String>;

  /// Pull-based chunk producer for a managed streaming HTTP route.
  pub type HttpStreamProducer = Box<dyn FnMut(Option<u32>) -> Result<HttpStreamChunkResponse, String> + Send>;

  /// Kind of HTTP route registered by [`HttpRouter`].
  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub enum HttpRouteKind {
    /// Buffered route returning an [`HttpResponseEnvelope`].
    Buffered,
    /// Streaming route returning an [`HttpStreamRouteResponse`] with managed chunk pulls.
    Streaming,
  }

  struct StreamCloseGuard(Option<DisposeCallback>);

  impl StreamCloseGuard {
    fn new(cb: DisposeCallback) -> Self {
      Self(Some(cb))
    }
  }

  impl Drop for StreamCloseGuard {
    fn drop(&mut self) {
      if let Some(cb) = self.0.take() {
        cb();
      }
    }
  }

  /// Streaming HTTP route response head paired with an optional pull-based chunk producer.
  pub struct HttpStreamBody {
    pub status: u16,
    pub status_text: String,
    pub headers: Vec<(String, String)>,
    pub initial_chunk: Vec<u8>,
    pub eof: bool,
    producer: Option<HttpStreamProducer>,
    on_close: Option<StreamCloseGuard>,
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
      F: FnMut(Option<u32>) -> Result<HttpStreamChunkResponse, String> + Send + 'static,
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

    /// Attaches a cleanup callback invoked once when the stream ends or is dropped (normal EOF,
    /// immediate EOF, producer error, middleware override/error, `stream_close`, or dispose).
    pub fn on_close<F>(mut self, cb: F) -> Self
    where
      F: FnOnce() + Send + 'static,
    {
      if let Some(mut old) = self.on_close.replace(StreamCloseGuard::new(Box::new(cb))) {
        old.0 = None;
      }
      self
    }
  }

  enum HttpRouteOutput {
    Buffered(HttpResponseEnvelope),
    Streaming(HttpStreamBody),
  }

  struct ActiveStream {
    producer: HttpStreamProducer,
    _on_close: Option<StreamCloseGuard>,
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

  /// Logs a `Trace`-level message to the host log sink.
  pub fn trace(message: &str) {
    log(HostLogLevel::Trace, message);
  }

  /// Logs a `Debug`-level message to the host log sink.
  pub fn debug(message: &str) {
    log(HostLogLevel::Debug, message);
  }

  /// Logs an `Info`-level message to the host log sink.
  pub fn info(message: &str) {
    log(HostLogLevel::Info, message);
  }

  /// Logs a `Warn`-level message to the host log sink.
  pub fn warn(message: &str) {
    log(HostLogLevel::Warn, message);
  }

  /// Logs an `Error`-level message to the host log sink.
  pub fn error(message: &str) {
    log(HostLogLevel::Error, message);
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

  fn typed_callback<Req, Res, F>(mut handler: F) -> impl FnMut(&[u8]) -> Result<Vec<u8>, String> + Send + 'static
  where
    Req: DeserializeOwned + 'static,
    Res: Serialize + 'static,
    F: FnMut(Req) -> Result<Res, String> + Send + 'static,
  {
    move |payload| {
      let req: Req = decode(payload).map_err(|e| e.to_string())?;
      encode(&handler(req)?).map_err(|e| e.to_string())
    }
  }

  /// Registers a typed local `(service, method)` callback without calling `host::provide`.
  ///
  /// Use this for host-to-guest callbacks on reserved services (such as `"server"` and `"ssr"`)
  /// that are dispatched via `guest.on-call(service, method, payload)`.
  pub fn register_callback<Req, Res, F>(service: &str, method: &str, handler: F)
  where
    Req: DeserializeOwned + 'static,
    Res: Serialize + 'static,
    F: FnMut(Req) -> Result<Res, String> + Send + 'static,
  {
    register_callback_raw(service, method, typed_callback(handler));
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

  fn call_slot(mut slot_of: impl FnMut(&mut RuntimeState) -> Option<&mut Option<CallbackHandler>>, payload: &[u8]) -> Option<Result<Vec<u8>, String>> {
    let mut cb = with_state(|state| slot_of(state).and_then(Option::take))?;
    let res = cb(payload);
    with_state(|state| {
      if let Some(slot) = slot_of(state)
        && slot.is_none()
      {
        *slot = Some(cb);
      }
    });
    Some(res)
  }

  /// Dispatches an incoming `guest.on-call` request to a local `(service, method)` callback
  /// or falls back to a service-level handler registered via [`provide`].
  pub fn dispatch_call(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    if let Some(res) = call_slot(|s| s.callback_handlers.get_mut(service).and_then(|m| m.get_mut(method)), payload) {
      return res;
    }
    if service == SERVICE_SERVER {
      if let Some(res) = call_slot(|s| s.http_route_handlers.get_mut(method), payload) {
        return res;
      }
      match method {
        rpc::server::METHOD_STREAM_CHUNK if with_state(|s| s.has_managed_streams) => {
          let req: HttpStreamChunkRequest = decode(payload).map_err(|e| e.to_string())?;
          let mut stream = with_state(|s| s.active_streams.remove(&req.stream_id)).ok_or_else(|| format!("unknown stream {}", req.stream_id))?;
          let resp = (stream.producer)(req.max_bytes)?;
          if !resp.eof {
            let leftover = with_state(|s| match s.active_streams.entry(req.stream_id) {
              MapEntry::Vacant(slot) => {
                slot.insert(stream);
                None
              }
              MapEntry::Occupied(_) => Some(stream),
            });
            drop(leftover);
          } else {
            drop(stream);
          }
          return encode(&resp).map_err(|e| e.to_string());
        }
        rpc::server::METHOD_STREAM_CLOSE if with_state(|s| s.has_managed_streams) => {
          let req: HttpStreamRouteCloseRequest = decode(payload).map_err(|e| e.to_string())?;
          let removed = with_state(|s| s.active_streams.remove(&req.stream_id));
          let closed = removed.is_some();
          drop(removed);
          return encode(&HttpStreamRouteCloseResponse { closed }).map_err(|e| e.to_string());
        }
        _ => {}
      }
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
    let (disposers, active_streams) = with_state(|state| {
      state.event_handlers.clear();
      state.callback_handlers.clear();
      state.service_handlers.clear();
      state.http_route_handlers.clear();
      state.has_managed_streams = false;
      state.next_http_route_key = 0;
      state.next_stream_id = 1;
      (core::mem::take(&mut state.disposers), core::mem::take(&mut state.active_streams))
    });
    drop(active_streams);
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
    pub fn method<Req, Res, F>(self, name: impl Into<String>, handler: F) -> Self
    where
      Req: DeserializeOwned + 'static,
      Res: Serialize + 'static,
      F: FnMut(Req) -> Result<Res, String> + Send + 'static,
    {
      self.method_raw(name, typed_callback(handler))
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

  fn finish_stream_response(mut body: HttpStreamBody) -> HttpStreamRouteResponse {
    let stream_id = alloc_stream_id();
    let eof = body.eof || body.producer.is_none();
    if !eof && let Some(producer) = body.producer.take() {
      let on_close = body.on_close.take();
      let replaced = with_state(|state| state.active_streams.insert(stream_id, ActiveStream { producer, _on_close: on_close }));
      drop(replaced);
    }
    HttpStreamRouteResponse { status: body.status, status_text: body.status_text, headers: body.headers, stream_id, initial_chunk: body.initial_chunk, eof }
  }

  macro_rules! http_verb_methods {
    ($($fn_name:ident => $target:ident ($verb:literal, $res:ty, $doc:literal);)*) => {
      $(
        #[doc = $doc]
        pub fn $fn_name<F>(self, path: impl Into<String>, handler: F) -> Self
        where
          F: FnMut(HttpRequestEnvelope) -> Result<$res, String> + Send + 'static,
        {
          self.$target($verb, path, handler)
        }
      )*
    };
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

    /// Adds a streaming HTTP route handler for `method` and `path`.
    pub fn stream_route<F>(mut self, method: impl Into<String>, path: impl Into<String>, mut handler: F) -> Self
    where
      F: FnMut(HttpRequestEnvelope) -> Result<HttpStreamBody, String> + Send + 'static,
    {
      self.routes.push(HttpRouteEntry { kind: HttpRouteKind::Streaming, method: method.into(), path: path.into(), handler: Box::new(move |req| handler(req).map(HttpRouteOutput::Streaming)) });
      self
    }

    http_verb_methods! {
      get => route("GET", HttpResponseEnvelope, "Adds a buffered `GET` route handler for `path`.");
      post => route("POST", HttpResponseEnvelope, "Adds a buffered `POST` route handler for `path`.");
      put => route("PUT", HttpResponseEnvelope, "Adds a buffered `PUT` route handler for `path`.");
      patch => route("PATCH", HttpResponseEnvelope, "Adds a buffered `PATCH` route handler for `path`.");
      delete => route("DELETE", HttpResponseEnvelope, "Adds a buffered `DELETE` route handler for `path`.");
      stream_get => stream_route("GET", HttpStreamBody, "Adds a streaming `GET` route handler for `path`.");
      stream_post => stream_route("POST", HttpStreamBody, "Adds a streaming `POST` route handler for `path`.");
      stream_put => stream_route("PUT", HttpStreamBody, "Adds a streaming `PUT` route handler for `path`.");
      stream_patch => stream_route("PATCH", HttpStreamBody, "Adds a streaming `PATCH` route handler for `path`.");
      stream_delete => stream_route("DELETE", HttpStreamBody, "Adds a streaming `DELETE` route handler for `path`.");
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

/// Typed binary `postcard` RPC client wrappers for built-in Cordis host services
/// over `cordis:plugin@1.0.0` `host.call`.
#[cfg(feature = "runtime")]
pub mod rpc {
  use alloc::format;
  use alloc::string::{String, ToString};
  use alloc::vec::Vec;
  use serde::{Serialize, de::DeserializeOwned};

  use crate::codec::{decode, encode};
  use crate::runtime::{call_raw, register_callback, unregister_callback};

  fn rpc_raw<Req: Serialize + ?Sized>(service: &str, method: &str, req: &Req) -> Result<Vec<u8>, String> {
    let payload = encode(req).map_err(|e| e.to_string())?;
    call_raw(service, method, &payload)
  }

  fn rpc<Req: Serialize + ?Sized, Res: DeserializeOwned>(service: &str, method: &str, req: &Req) -> Result<Res, String> {
    decode(&rpc_raw(service, method, req)?).map_err(|e| e.to_string())
  }

  fn register_and_bind(reg: Result<u64, String>, bind: impl FnOnce()) -> Result<u64, String> {
    let id = reg?;
    bind();
    Ok(id)
  }

  fn unregister_and_unbind(unreg: Result<bool, String>, service: &str, event_name: &str) -> Result<bool, String> {
    let removed = unreg?;
    if removed {
      unregister_callback(service, event_name);
    }
    Ok(removed)
  }

  /// Zero-copy borrowed equivalent of [`crate::services::ssr::SlotProviderSource`] for `postcard` serialization.
  #[doc(hidden)]
  #[derive(Serialize)]
  pub enum BorrowedSlotProviderSource<'a> {
    Text(&'a str),
    Event(&'a str),
  }

  macro_rules! rpc_fn {
    ($service:expr, $name:ident ($($arg:ident : $ty:ty),* $(,)?) => $method:literal, $req:expr => ()) => {
      pub fn $name($($arg: $ty),*) -> Result<(), String> {
        rpc_raw($service, $method, $req).map(|_| ())
      }
    };
    ($service:expr, $name:ident ($($arg:ident : $ty:ty),* $(,)?) => $method:literal, $req:expr => $res:ty : $field:ident -> $out:ty) => {
      pub fn $name($($arg: $ty),*) -> Result<$out, String> {
        let resp: $res = rpc($service, $method, $req)?;
        Ok(resp.$field)
      }
    };
    ($service:expr, $name:ident ($($arg:ident : $ty:ty),* $(,)?) => $method:literal, $req:expr => $res:ty) => {
      pub fn $name($($arg: $ty),*) -> Result<$res, String> {
        rpc($service, $method, $req)
      }
    };
  }

  macro_rules! callback_wrappers {
    ($service:expr, on $name:ident ($req:ty) -> $res:ty) => {
      pub fn $name<F>(event_name: &str, handler: F)
      where
        F: FnMut($req) -> Result<$res, String> + Send + 'static,
      {
        register_callback($service, event_name, handler);
      }
    };
    ($service:expr, on $name:ident ($a:ty, $b:ty) -> $res:ty) => {
      pub fn $name<F>(event_name: &str, mut handler: F)
      where
        F: FnMut($a, $b) -> Result<$res, String> + Send + 'static,
      {
        register_callback($service, event_name, move |(a, b): ($a, $b)| handler(a, b));
      }
    };
    ($service:expr, off $name:ident) => {
      pub fn $name(event_name: &str) -> bool {
        unregister_callback($service, event_name)
      }
    };
    ($service:expr, fixed $on:ident / $off:ident : $method:expr, ($req:ty) -> $res:ty) => {
      pub fn $on<F>(handler: F)
      where
        F: FnMut($req) -> Result<$res, String> + Send + 'static,
      {
        register_callback($service, $method, handler);
      }

      pub fn $off() -> bool {
        unregister_callback($service, $method)
      }
    };
    ($service:expr, unbind $name:ident ($id:ident) => $unreg:ident) => {
      pub fn $name($id: u64, event_name: &str) -> Result<bool, String> {
        unregister_and_unbind($unreg($id), $service, event_name)
      }
    };
    (bind $name:ident ($($arg:ident : $ty:ty),* ; $ev:ident : impl AsRef<str> $(, $tail:ident : $tail_ty:ty)*) : ($($req:ty),+) -> $res:ty => $reg:expr, $on:ident) => {
      pub fn $name<F>($($arg: $ty,)* $ev: impl AsRef<str>, $($tail: $tail_ty,)* handler: F) -> Result<u64, String>
      where
        F: FnMut($($req),+) -> Result<$res, String> + Send + 'static,
      {
        let $ev = $ev.as_ref();
        register_and_bind($reg, || $on($ev, handler))
      }
    };
  }

  /// Sandboxed virtual filesystem RPC client (`service = "fs"`).
  pub mod fs {
    use super::*;
    use crate::fs::{DirEntry, ReadDirResponse, ReadFileResponse, Stats};
    use crate::services::SERVICE_FS;

    rpc_fn!(SERVICE_FS, read_file(path: impl AsRef<str>) => "read_file", &(path.as_ref(),) => ReadFileResponse : data -> Vec<u8>);
    rpc_fn!(SERVICE_FS, write_file(path: impl AsRef<str>, data: impl AsRef<[u8]>) => "write_file", &(path.as_ref(), data.as_ref()) => ());
    rpc_fn!(SERVICE_FS, stat(path: impl AsRef<str>) => "stat", &(path.as_ref(),) => Stats);
    rpc_fn!(SERVICE_FS, read_dir(path: impl AsRef<str>) => "read_dir", &(path.as_ref(),) => ReadDirResponse : entries -> Vec<DirEntry>);
    rpc_fn!(SERVICE_FS, mkdir(path: impl AsRef<str>, recursive: bool) => "mkdir", &(path.as_ref(), recursive) => ());
    rpc_fn!(SERVICE_FS, remove(path: impl AsRef<str>, recursive: bool, force: bool) => "remove", &(path.as_ref(), recursive, force) => ());
    rpc_fn!(SERVICE_FS, rename(from: impl AsRef<str>, to: impl AsRef<str>) => "rename", &(from.as_ref(), to.as_ref()) => ());
  }

  /// Outbound HTTP RPC client (`service = "http"`).
  pub mod http {
    use super::*;
    use crate::services::SERVICE_HTTP;
    use crate::services::http::{
      HttpRequest, HttpResponse, HttpStreamCloseRequest, HttpStreamCloseResponse, HttpStreamFinishRequest, HttpStreamOpenRequest, HttpStreamOpenResponse, HttpStreamReadRequest,
      HttpStreamReadResponse, HttpStreamRequestOpenRequest, HttpStreamRequestOpenResponse, HttpStreamWriteResponse,
    };
    use crate::services::server::POSTCARD_CONTENT_TYPE;

    rpc_fn!(SERVICE_HTTP, request(req: &HttpRequest) => "request", req => HttpResponse);
    rpc_fn!(SERVICE_HTTP, stream_open(req: &HttpStreamOpenRequest) => "stream_open", req => HttpStreamOpenResponse);
    rpc_fn!(SERVICE_HTTP, stream_read(stream_id: u64, max_bytes: Option<u32>) => "stream_read", &HttpStreamReadRequest { stream_id, max_bytes } => HttpStreamReadResponse);
    rpc_fn!(SERVICE_HTTP, stream_close(stream_id: u64) => "stream_close", &HttpStreamCloseRequest { stream_id } => HttpStreamCloseResponse : closed -> bool);
    rpc_fn!(SERVICE_HTTP, stream_request_open(req: &HttpStreamRequestOpenRequest) => "stream_request_open", req => HttpStreamRequestOpenResponse : stream_id -> u64);
    rpc_fn!(SERVICE_HTTP, stream_write(stream_id: u64, chunk: impl AsRef<[u8]>) => "stream_write", &(stream_id, chunk.as_ref()) => HttpStreamWriteResponse : written -> u32);
    rpc_fn!(SERVICE_HTTP, stream_finish(stream_id: u64) => "stream_finish", &HttpStreamFinishRequest { stream_id } => HttpStreamOpenResponse);

    fn send_request(method: &str, url: &str, headers: &[(&str, &str)], body: &[u8]) -> Result<HttpResponse, String> {
      rpc(SERVICE_HTTP, "request", &(method, url, headers, body, None::<u64>))
    }

    /// Sends a `GET` request to `url`.
    pub fn get(url: impl AsRef<str>) -> Result<HttpResponse, String> {
      send_request("GET", url.as_ref(), &[], &[])
    }

    /// Sends a `POST` request with raw `body` bytes to `url`.
    pub fn post_bytes(url: impl AsRef<str>, body: impl Into<Vec<u8>>) -> Result<HttpResponse, String> {
      let body = body.into();
      send_request("POST", url.as_ref(), &[], &body)
    }

    /// Encodes `value` with `postcard` and sends a `POST` request to `url`.
    pub fn post_postcard<T: Serialize + ?Sized>(url: impl AsRef<str>, value: &T) -> Result<HttpResponse, String> {
      let body = encode(value).map_err(|e| e.to_string())?;
      send_request("POST", url.as_ref(), &[("content-type", POSTCARD_CONTENT_TYPE)], &body)
    }

    fn is_host_closed_stream_error(err: &str) -> bool {
      let lower = err.to_ascii_lowercase();
      lower.contains("closed") || lower.contains("not found") || lower.contains("timed out") || lower.contains("not in readable download state")
    }

    #[derive(Debug)]
    struct StreamHandle {
      stream_id: u64,
      closed: bool,
    }

    impl StreamHandle {
      const fn new(stream_id: u64) -> Self {
        Self { stream_id, closed: false }
      }

      fn ensure_open(&self, kind: &str) -> Result<u64, String> {
        if self.closed {
          return Err(format!("http {kind} stream is already closed"));
        }
        Ok(self.stream_id)
      }

      fn take_open(&mut self, kind: &str) -> Result<u64, String> {
        let id = self.ensure_open(kind)?;
        self.closed = true;
        Ok(id)
      }

      fn close(&mut self) -> Result<bool, String> {
        if self.closed {
          return Ok(false);
        }
        self.closed = true;
        stream_close(self.stream_id)
      }
    }

    impl Drop for StreamHandle {
      fn drop(&mut self) {
        if !self.closed {
          self.closed = true;
          let _ = stream_close(self.stream_id);
        }
      }
    }

    macro_rules! delegate_stream_handle {
      ($kind:literal) => {
        pub const fn stream_id(&self) -> u64 {
          self.handle.stream_id
        }

        pub const fn is_closed(&self) -> bool {
          self.handle.closed
        }

        #[doc = concat!("Explicitly closes the ", $kind, " stream. Subsequent calls and `Drop` are no-ops.")]
        pub fn close(&mut self) -> Result<bool, String> {
          self.handle.close()
        }
      };
    }

    /// RAII guard for an outbound HTTP response stream that closes the stream on drop.
    #[derive(Debug)]
    pub struct HttpResponseStream {
      handle: StreamHandle,
      status: u16,
      headers: Vec<(String, String)>,
    }

    impl HttpResponseStream {
      /// Opens an outbound HTTP response stream and wraps it in an RAII guard.
      pub fn open(req: &HttpStreamOpenRequest) -> Result<Self, String> {
        stream_open(req).map(Self::from_open_response)
      }

      /// Wraps an [`HttpStreamOpenResponse`] in an RAII guard.
      pub fn from_open_response(resp: HttpStreamOpenResponse) -> Self {
        Self { handle: StreamHandle::new(resp.stream_id), status: resp.status, headers: resp.headers }
      }

      /// Wraps a raw `stream_id` in an RAII guard.
      pub const fn from_stream_id(stream_id: u64) -> Self {
        Self { handle: StreamHandle::new(stream_id), status: 0, headers: Vec::new() }
      }

      delegate_stream_handle!("response");

      pub const fn status(&self) -> u16 {
        self.status
      }

      pub const fn is_success(&self) -> bool {
        self.status >= 200 && self.status < 300
      }

      pub const fn is_client_error(&self) -> bool {
        self.status >= 400 && self.status < 500
      }

      pub const fn is_server_error(&self) -> bool {
        self.status >= 500 && self.status < 600
      }

      pub fn headers(&self) -> &[(String, String)] {
        &self.headers
      }

      pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
      }

      /// Reads the next chunk from the response stream.
      pub fn read(&mut self, max_bytes: Option<u32>) -> Result<HttpStreamReadResponse, String> {
        let stream_id = self.handle.ensure_open("response")?;
        match stream_read(stream_id, max_bytes) {
          Ok(resp) => {
            if resp.eof {
              self.handle.closed = true;
            }
            Ok(resp)
          }
          Err(err) => {
            if is_host_closed_stream_error(&err) {
              self.handle.closed = true;
            }
            Err(err)
          }
        }
      }

      /// Reads all remaining chunks until EOF, closing the stream on completion, error, or overflow.
      ///
      /// Returns an error if the accumulated body exceeds `max_bytes`.
      pub fn read_all(&mut self, max_bytes: usize) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        loop {
          let remaining = max_bytes.saturating_sub(out.len());
          let read_limit = u32::try_from(remaining.saturating_add(1)).unwrap_or(u32::MAX);
          let resp = match self.read(Some(read_limit)) {
            Ok(resp) => resp,
            Err(err) => {
              let _ = self.close();
              return Err(err);
            }
          };
          if resp.chunk.len() > remaining {
            let total = out.len().saturating_add(resp.chunk.len());
            let _ = self.close();
            return Err(format!("http response stream exceeded max_bytes limit ({total} > {max_bytes})"));
          }
          out.extend_from_slice(&resp.chunk);
          if resp.eof {
            let _ = self.close();
            return Ok(out);
          }
        }
      }
    }

    impl From<HttpStreamOpenResponse> for HttpResponseStream {
      fn from(resp: HttpStreamOpenResponse) -> Self {
        Self::from_open_response(resp)
      }
    }

    /// RAII guard for a streaming outbound HTTP request that closes the stream on drop unless
    /// explicitly closed or finished.
    #[derive(Debug)]
    pub struct HttpRequestStream {
      handle: StreamHandle,
    }

    impl HttpRequestStream {
      /// Opens a streaming outbound HTTP request and wraps it in an RAII guard.
      pub fn open(req: &HttpStreamRequestOpenRequest) -> Result<Self, String> {
        stream_request_open(req).map(Self::from_stream_id)
      }

      /// Wraps a raw request `stream_id` in an RAII guard.
      pub const fn from_stream_id(stream_id: u64) -> Self {
        Self { handle: StreamHandle::new(stream_id) }
      }

      delegate_stream_handle!("request");

      /// Writes a body chunk to the request stream.
      pub fn write(&mut self, chunk: impl AsRef<[u8]>) -> Result<u32, String> {
        stream_write(self.handle.ensure_open("request")?, chunk)
      }

      /// Finishes the request stream and returns an RAII-guarded [`HttpResponseStream`].
      pub fn finish(mut self) -> Result<HttpResponseStream, String> {
        stream_finish(self.handle.take_open("request")?).map(HttpResponseStream::from_open_response)
      }
    }
  }

  /// Scoped timer RPC client (`service = "timer"`).
  pub mod timer {
    use super::*;
    use crate::services::SERVICE_TIMER;
    use crate::services::timer::*;

    rpc_fn!(SERVICE_TIMER, schedule(req: &ScheduleTimerRequest) => "schedule", req => ScheduleTimerResponse : timer_id -> u64);
    rpc_fn!(SERVICE_TIMER, cancel(timer_id: u64) => "cancel", &CancelTimerRequest { timer_id } => CancelTimerResponse : cancelled -> bool);
    rpc_fn!(SERVICE_TIMER, schedule_cron(req: &ScheduleCronRequest) => "schedule_cron", req => ScheduleTimerResponse : timer_id -> u64);
    rpc_fn!(SERVICE_TIMER, schedule_named(req: &ScheduleNamedTimerRequest) => "schedule_named", req => ScheduleTimerResponse : timer_id -> u64);
    rpc_fn!(SERVICE_TIMER, cancel_named(name: impl AsRef<str>) => "cancel_named", &(name.as_ref(),) => CancelTimerResponse : cancelled -> bool);
    rpc_fn!(SERVICE_TIMER, pause_named(name: impl AsRef<str>) => "pause_named", &(name.as_ref(),) => PauseNamedTimerResponse : paused -> bool);
    rpc_fn!(SERVICE_TIMER, resume_named(name: impl AsRef<str>) => "resume_named", &(name.as_ref(),) => ResumeNamedTimerResponse : resumed -> bool);
    rpc_fn!(SERVICE_TIMER, get_named(name: impl AsRef<str>) => "get_named", &(name.as_ref(),) => GetNamedTimerResponse : info -> Option<NamedTimerInfo>);
    rpc_fn!(SERVICE_TIMER, list_named() => "list_named", &() => ListNamedTimersResponse : timers -> Vec<NamedTimerInfo>);
  }

  /// Structured logger RPC client (`service = "logger"`).
  pub mod logger {
    use super::*;
    use crate::services::SERVICE_LOGGER;
    use crate::services::logger::{LogEntry, LogLevel};

    rpc_fn!(SERVICE_LOGGER, log(entry: &LogEntry) => "log", entry => ());

    fn log_borrowed<F: Serialize + ?Sized>(level: LogLevel, target: &str, message: &str, fields: &F) -> Result<(), String> {
      rpc_raw(SERVICE_LOGGER, "log", &(level, target, message, fields)).map(|_| ())
    }

    macro_rules! logger_level_fns {
      ($($name:ident => $level:ident, $doc:literal;)*) => {
        $(
          #[doc = $doc]
          pub fn $name(target: impl AsRef<str>, message: impl AsRef<str>) -> Result<(), String> {
            log_borrowed(LogLevel::$level, target.as_ref(), message.as_ref(), &[] as &[(&str, &str)])
          }
        )*
      };
    }

    logger_level_fns! {
      error => Error, "Logs a structured `Error` entry for `target`.";
      warn => Warn, "Logs a structured `Warn` entry for `target`.";
      info => Info, "Logs a structured `Info` entry for `target`.";
      debug => Debug, "Logs a structured `Debug` entry for `target`.";
      trace => Trace, "Logs a structured `Trace` entry for `target`.";
    }

    macro_rules! logger_methods {
      ($($name:ident / $with_name:ident => $level:ident;)*) => {
        $(
          pub fn $name(&self, message: impl AsRef<str>) -> Result<(), String> {
            self.log(LogLevel::$level, message)
          }

          pub fn $with_name<I, K, V>(&self, message: impl AsRef<str>, fields: I) -> Result<(), String>
          where
            I: IntoIterator<Item = (K, V)>,
            K: AsRef<str>,
            V: AsRef<str>,
          {
            self.log_with_fields(LogLevel::$level, message, fields)
          }
        )*
      };
    }

    /// Scoped handle for the Cordis structured `logger` service with a bound target and optional default fields.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Logger {
      target: String,
      fields: Vec<(String, String)>,
    }

    impl Logger {
      /// Creates a scoped logger targeting `target`.
      pub fn new(target: impl Into<String>) -> Self {
        Self { target: target.into(), fields: Vec::new() }
      }

      /// Returns the bound target name.
      pub fn target(&self) -> &str {
        &self.target
      }

      /// Returns the default structured fields attached to every entry emitted by this logger.
      pub fn default_fields(&self) -> &[(String, String)] {
        &self.fields
      }

      /// Appends a default `(key, value)` structured field to this logger.
      pub fn with_field(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.fields.push((key.into(), value.into()));
        self
      }

      /// Appends multiple default `(key, value)` structured fields to this logger.
      pub fn with_fields<I, K, V>(mut self, fields: I) -> Self
      where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
      {
        self.fields.extend(fields.into_iter().map(|(k, v)| (k.into(), v.into())));
        self
      }

      /// Builds a [`LogEntry`] pre-populated with this logger's target and default fields.
      pub fn entry(&self, level: LogLevel, message: impl Into<String>) -> LogEntry {
        LogEntry { level, target: self.target.clone(), message: message.into(), fields: self.fields.clone() }
      }

      /// Emits a structured log entry at `level` with this logger's bound target and default fields.
      pub fn log(&self, level: LogLevel, message: impl AsRef<str>) -> Result<(), String> {
        log_borrowed(level, &self.target, message.as_ref(), self.fields.as_slice())
      }

      /// Emits a structured log entry at `level` combining default fields with per-call `fields`.
      pub fn log_with_fields<I, K, V>(&self, level: LogLevel, message: impl AsRef<str>, fields: I) -> Result<(), String>
      where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
      {
        let extra = fields.into_iter();
        let (lower, _) = extra.size_hint();
        let mut combined = Vec::with_capacity(self.fields.len().saturating_add(lower));
        combined.extend(self.fields.iter().cloned());
        combined.extend(extra.map(|(k, v)| (k.as_ref().to_string(), v.as_ref().to_string())));
        log_borrowed(level, &self.target, message.as_ref(), combined.as_slice())
      }

      logger_methods! {
        error / error_with => Error;
        warn / warn_with => Warn;
        info / info_with => Info;
        debug / debug_with => Debug;
        trace / trace_with => Trace;
      }
    }
  }

  /// Allowlisted environment RPC client (`service = "env"`).
  pub mod env {
    use super::*;
    use crate::services::SERVICE_ENV;
    use crate::services::env::{EnvGetResponse, EnvListResponse};

    rpc_fn!(SERVICE_ENV, get(key: impl AsRef<str>) => "get", &(key.as_ref(),) => EnvGetResponse : value -> Option<String>);
    rpc_fn!(SERVICE_ENV, list() => "list_keys", &() => EnvListResponse : keys -> Vec<String>);
  }

  /// Isolated key-value storage RPC client (`service = "kv"`).
  pub mod kv {
    use super::*;
    use crate::services::SERVICE_KV;
    use crate::services::kv::{KvDeleteResponse, KvExistsResponse, KvGetResponse, KvIncrementResponse, KvListKeysResponse};

    rpc_fn!(SERVICE_KV, get(store: impl AsRef<str>, key: impl AsRef<str>) => "get", &(store.as_ref(), key.as_ref()) => KvGetResponse : value -> Option<Vec<u8>>);
    rpc_fn!(SERVICE_KV, set(store: impl AsRef<str>, key: impl AsRef<str>, value: impl AsRef<[u8]>) => "set", &(store.as_ref(), key.as_ref(), value.as_ref()) => ());
    rpc_fn!(
      SERVICE_KV,
      set_with_ttl(store: impl AsRef<str>, key: impl AsRef<str>, value: impl AsRef<[u8]>, ttl_ms: u64) => "set_with_ttl",
      &(store.as_ref(), key.as_ref(), value.as_ref(), ttl_ms) => ()
    );
    rpc_fn!(SERVICE_KV, delete(store: impl AsRef<str>, key: impl AsRef<str>) => "delete", &(store.as_ref(), key.as_ref()) => KvDeleteResponse : deleted -> bool);
    rpc_fn!(SERVICE_KV, exists(store: impl AsRef<str>, key: impl AsRef<str>) => "exists", &(store.as_ref(), key.as_ref()) => KvExistsResponse : exists -> bool);
    rpc_fn!(SERVICE_KV, list_keys(store: impl AsRef<str>) => "list_keys", &(store.as_ref(),) => KvListKeysResponse : keys -> Vec<String>);
    rpc_fn!(
      SERVICE_KV,
      list_keys_prefix(store: impl AsRef<str>, prefix: impl AsRef<str>) => "list_keys_prefix",
      &(store.as_ref(), prefix.as_ref()) => KvListKeysResponse : keys -> Vec<String>
    );
    rpc_fn!(
      SERVICE_KV,
      increment(store: impl AsRef<str>, key: impl AsRef<str>, delta: i64, ttl_ms: Option<u64>) => "increment",
      &(store.as_ref(), key.as_ref(), delta, ttl_ms) => KvIncrementResponse : value -> i64
    );

    macro_rules! kv_forward {
      ($name:ident($($arg:ident: $ty:ty),*) -> $ret:ty) => {
        pub fn $name(&self, $($arg: $ty),*) -> Result<$ret, String> {
          $name(&self.store, $($arg),*)
        }
      };
    }

    /// Scoped handle for an isolated Cordis key-value store.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct KvStore {
      store: String,
    }

    impl KvStore {
      /// Opens a scoped handle targeting `store`.
      pub fn open(store: impl Into<String>) -> Self {
        Self { store: store.into() }
      }

      /// Returns the underlying store name.
      pub fn name(&self) -> &str {
        &self.store
      }

      kv_forward!(get(key: impl AsRef<str>) -> Option<Vec<u8>>);
      kv_forward!(set(key: impl AsRef<str>, value: impl AsRef<[u8]>) -> ());
      kv_forward!(set_with_ttl(key: impl AsRef<str>, value: impl AsRef<[u8]>, ttl_ms: u64) -> ());
      kv_forward!(delete(key: impl AsRef<str>) -> bool);
      kv_forward!(exists(key: impl AsRef<str>) -> bool);
      kv_forward!(list_keys() -> Vec<String>);
      kv_forward!(list_keys_prefix(prefix: impl AsRef<str>) -> Vec<String>);
      kv_forward!(increment(key: impl AsRef<str>, delta: i64, ttl_ms: Option<u64>) -> i64);

      /// Gets and decodes a bounded `postcard` value. Returns `Ok(None)` when missing and `Err` on decode failure.
      pub fn get_postcard<T: DeserializeOwned>(&self, key: impl AsRef<str>) -> Result<Option<T>, String> {
        self.get(key)?.map(|bytes| decode(&bytes).map_err(|e| e.to_string())).transpose()
      }

      /// Encodes `value` with bounded `postcard` and stores it under `key`.
      pub fn set_postcard<T: Serialize + ?Sized>(&self, key: impl AsRef<str>, value: &T) -> Result<(), String> {
        self.set(key, encode(value).map_err(|e| e.to_string())?)
      }

      /// Encodes `value` with bounded `postcard` and stores it under `key` with a TTL in milliseconds.
      pub fn set_postcard_with_ttl<T: Serialize + ?Sized>(&self, key: impl AsRef<str>, value: &T, ttl_ms: u64) -> Result<(), String> {
        self.set_with_ttl(key, encode(value).map_err(|e| e.to_string())?, ttl_ms)
      }

      /// Gets a UTF-8 string value. Returns `Ok(None)` when missing and `Err` on invalid UTF-8.
      pub fn get_str(&self, key: impl AsRef<str>) -> Result<Option<String>, String> {
        self.get(key)?.map(|bytes| String::from_utf8(bytes).map_err(|e| e.to_string())).transpose()
      }

      /// Stores a UTF-8 string value under `key`.
      pub fn set_str(&self, key: impl AsRef<str>, value: impl AsRef<str>) -> Result<(), String> {
        self.set(key, value.as_ref().as_bytes())
      }
    }
  }

  /// Per-plugin runtime variables RPC client (`service = "variables"`).
  pub mod variables {
    use super::*;
    use crate::services::SERVICE_VARIABLES;
    use crate::services::variables::{VariableGetResponse, VariableListKeysResponse};

    rpc_fn!(SERVICE_VARIABLES, get(key: impl AsRef<str>) => "get", &(key.as_ref(),) => VariableGetResponse : value -> Option<String>);
    rpc_fn!(SERVICE_VARIABLES, list() => "list_keys", &() => VariableListKeysResponse : keys -> Vec<String>);
  }

  /// HTTP server route registration RPC client (`service = "server"`).
  pub mod server {
    use super::*;
    use crate::services::SERVICE_SERVER;
    use crate::services::server::*;

    /// Host-to-guest callback method name for streaming response chunk pulls.
    pub const METHOD_STREAM_CHUNK: &str = "stream_chunk";
    /// Host-to-guest callback method name for streaming client disconnect notices.
    pub const METHOD_STREAM_CLOSE: &str = "stream_close";

    rpc_fn!(
      SERVICE_SERVER,
      register_route(method: impl AsRef<str>, path: impl AsRef<str>, event_name: impl AsRef<str>) => "register_route",
      &(method.as_ref(), path.as_ref(), event_name.as_ref()) => RegisterRouteResponse : route_id -> u64
    );
    rpc_fn!(
      SERVICE_SERVER,
      register_streaming_route(method: impl AsRef<str>, path: impl AsRef<str>, event_name: impl AsRef<str>) => "register_streaming_route",
      &(method.as_ref(), path.as_ref(), event_name.as_ref()) => RegisterRouteResponse : route_id -> u64
    );
    rpc_fn!(SERVICE_SERVER, unregister_route(route_id: u64) => "unregister_route", &UnregisterRouteRequest { route_id } => UnregisterRouteResponse : removed -> bool);

    callback_wrappers!(SERVICE_SERVER, on on_route(HttpRequestEnvelope) -> HttpResponseEnvelope);
    callback_wrappers!(SERVICE_SERVER, on on_streaming_route(HttpRequestEnvelope) -> HttpStreamRouteResponse);
    callback_wrappers!(SERVICE_SERVER, off off_route);
    callback_wrappers!(SERVICE_SERVER, fixed on_stream_chunk / off_stream_chunk: METHOD_STREAM_CHUNK, (HttpStreamChunkRequest) -> HttpStreamChunkResponse);
    callback_wrappers!(SERVICE_SERVER, fixed on_stream_close / off_stream_close: METHOD_STREAM_CLOSE, (HttpStreamRouteCloseRequest) -> HttpStreamRouteCloseResponse);
    callback_wrappers!(
      bind register_route_handler(method: impl AsRef<str>, path: impl AsRef<str>; event_name: impl AsRef<str>): (HttpRequestEnvelope) -> HttpResponseEnvelope => register_route(method, path, event_name),
      on_route
    );
    callback_wrappers!(
      bind register_streaming_route_handler(method: impl AsRef<str>, path: impl AsRef<str>; event_name: impl AsRef<str>): (HttpRequestEnvelope) -> HttpStreamRouteResponse =>
        register_streaming_route(method, path, event_name),
      on_streaming_route
    );
    callback_wrappers!(SERVICE_SERVER, unbind unregister_route_handler(route_id) => unregister_route);
  }

  /// Server-side rendering RPC client (`service = "ssr"`).
  pub mod ssr {
    use super::*;
    use crate::services::SERVICE_SSR;
    use crate::services::ssr::*;

    rpc_fn!(
      SERVICE_SSR,
      register_head_hook(event_name: impl AsRef<str>, priority: i32) => "register_head_hook",
      &(event_name.as_ref(), priority) => RegisterHeadHookResponse : hook_id -> u64
    );
    rpc_fn!(SERVICE_SSR, unregister_head_hook(hook_id: u64) => "unregister_head_hook", &UnregisterHeadHookRequest { hook_id } => UnregisterHeadHookResponse : removed -> bool);
    rpc_fn!(SERVICE_SSR, unregister_slot_provider(slot_id: u64) => "unregister_slot_provider", &UnregisterSlotProviderRequest { slot_id } => UnregisterSlotProviderResponse : removed -> bool);
    rpc_fn!(SERVICE_SSR, render_fragment(req: &RenderFragmentRequest) => "render_fragment", req => RenderFragmentResponse);
    rpc_fn!(SERVICE_SSR, render_template(req: &RenderTemplateRequest) => "render_template", req => RenderTemplateResponse);

    fn register_slot_provider_borrowed(slot_name: &str, source: BorrowedSlotProviderSource<'_>, priority: i32) -> Result<u64, String> {
      let resp: RegisterSlotProviderResponse = rpc(SERVICE_SSR, "register_slot_provider", &(slot_name, source, priority))?;
      Ok(resp.slot_id)
    }

    pub fn register_slot_provider(slot_name: impl AsRef<str>, source: SlotProviderSource, priority: i32) -> Result<u64, String> {
      let source = match &source {
        SlotProviderSource::Text(text) => BorrowedSlotProviderSource::Text(text),
        SlotProviderSource::Event(event) => BorrowedSlotProviderSource::Event(event),
      };
      register_slot_provider_borrowed(slot_name.as_ref(), source, priority)
    }

    callback_wrappers!(SERVICE_SSR, on on_head_hook(String, String) -> Vec<HeadElement>);
    callback_wrappers!(SERVICE_SSR, off off_head_hook);
    callback_wrappers!(SERVICE_SSR, on on_slot_provider(String, Vec<u8>) -> String);
    callback_wrappers!(SERVICE_SSR, off off_slot_provider);
    callback_wrappers!(
      bind register_head_hook_handler(; event_name: impl AsRef<str>, priority: i32): (String, String) -> Vec<HeadElement> => register_head_hook(event_name, priority),
      on_head_hook
    );
    callback_wrappers!(SERVICE_SSR, unbind unregister_head_hook_handler(hook_id) => unregister_head_hook);
    callback_wrappers!(
      bind register_slot_provider_handler(slot_name: impl AsRef<str>; event_name: impl AsRef<str>, priority: i32): (String, Vec<u8>) -> String =>
        register_slot_provider_borrowed(slot_name.as_ref(), BorrowedSlotProviderSource::Event(event_name), priority),
      on_slot_provider
    );
    callback_wrappers!(SERVICE_SSR, unbind unregister_slot_provider_handler(slot_id) => unregister_slot_provider);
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
    HttpRequestStream, HttpResponseEnvelope, HttpResponseStream, HttpRouteKind, HttpRouter, HttpStreamBody, HttpStreamProducer, KvStore, Logger, MAX_CONFIG_DECODE_DEPTH, MAX_WIRE_PAYLOAD_BYTES,
    SERVICE_ENV, SERVICE_FS, SERVICE_HTTP, SERVICE_KV, SERVICE_LOGGER, SERVICE_SERVER, SERVICE_SSR, SERVICE_TIMER, SERVICE_VARIABLES, Serialize, ServiceRouter, String, ToString, Vec, WasmConfigEntry,
    WasmConfigField, WasmConfigValue, WireConfigValue, call, call_raw, config_entry_str, debug, decode, decode_bounded, decode_bounded_with_depth, decode_config_entries, emit, emit_raw, encode,
    encode_bounded, env, error, export_plugin, format, fs, http, info, kv, log, logger, on, on_dispose, on_raw, plugin, provide, register_callback, register_callback_raw, rpc, server, ssr, timer,
    trace, unregister_callback, variables, vec, warn,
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
