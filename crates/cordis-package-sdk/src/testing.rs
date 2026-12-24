//! Native (non-`wasm32`) thread-local plugin test harness for fast `cargo test` suites.
//!
//! [`TestHarness`] intercepts all `cordis:plugin/host@1.0.0` capabilities (`subscribe`, `emit`,
//! `provide`, `call`, and `log`) on the current thread, isolates the guest [`crate::runtime`]
//! state for the lifetime of the guard, and restores previous handlers and state on drop
//! (including during panics).

use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

use serde::{Serialize, de::DeserializeOwned};

use crate::codec::{GuestError, decode, encode};
use crate::runtime::{
  self, CallHandler, EmitHandler, HttpRouteKind, LogHandler, ProvideHandler, RuntimeStateGuard, SlotGuard, SubscribeHandler, decode_str, encode_str, install_call_handler, install_emit_handler,
  install_log_handler, install_provide_handler, install_subscribe_handler,
};
use crate::services::SERVICE_SERVER;
use crate::services::server::{
  HttpRequestEnvelope, HttpResponseEnvelope, HttpStreamChunkRequest, HttpStreamChunkResponse, HttpStreamRouteCloseRequest, HttpStreamRouteCloseResponse, HttpStreamRouteResponse, RegisterRouteRequest,
  RegisterRouteResponse, UnregisterRouteRequest, UnregisterRouteResponse,
};
use crate::{BTreeMap, CordisPlugin, HostLogLevel, String, ToString, Vec, format};

/// A host log entry captured by [`TestHarness`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecordedLog {
  pub level: HostLogLevel,
  pub message: String,
}

/// An event emitted via `host::emit` and captured by [`TestHarness`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EmittedEvent {
  pub topic: String,
  pub payload: Vec<u8>,
}

impl EmittedEvent {
  /// Decodes the recorded `postcard` payload into `T`.
  pub fn decode<T: DeserializeOwned>(&self) -> Result<T, GuestError> {
    decode(&self.payload)
  }
}

/// An HTTP route registered against the built-in `SERVICE_SERVER` mock in [`TestHarness`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegisteredRoute {
  pub id: u64,
  pub kind: HttpRouteKind,
  pub method: String,
  pub path: String,
  pub event_name: String,
}

/// Full response collected from a streaming HTTP route by [`TestHarness::dispatch_http_stream`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamedHttpResponse {
  pub status: u16,
  pub status_text: String,
  pub headers: Vec<(String, String)>,
  pub stream_id: u64,
  pub initial_chunk: Vec<u8>,
  pub chunks: Vec<Vec<u8>>,
  pub body: Vec<u8>,
}

/// Constructs a minimal [`HttpRequestEnvelope`] for native HTTP route tests.
pub fn http_request(method: impl Into<String>, path: impl Into<String>) -> HttpRequestEnvelope {
  let path = path.into();
  HttpRequestEnvelope { method: method.into(), url: path.clone(), path, query: Vec::new(), headers: Vec::new(), params: BTreeMap::new(), body: Vec::new() }
}

type MethodMock = Box<dyn FnMut(&[u8]) -> Result<Vec<u8>, String>>;
type ServiceMock = Box<dyn FnMut(&str, &[u8]) -> Result<Vec<u8>, String>>;
type FallbackMock = Box<dyn FnMut(&str, &str, &[u8]) -> Result<Vec<u8>, String>>;
type SubscribeHook = Box<dyn FnMut(&str) -> Result<(), String>>;
type EmitHook = Box<dyn FnMut(&str, &[u8]) -> Result<u32, String>>;
type ProvideHook = Box<dyn FnMut(&str) -> Result<(), String>>;

#[derive(Default)]
struct HarnessState {
  logs: Vec<RecordedLog>,
  subscriptions: Vec<String>,
  emitted_events: Vec<EmittedEvent>,
  provided_services: Vec<String>,
  routes: Vec<RegisteredRoute>,
  next_route_id: u64,
  method_mocks: HashMap<(String, String), MethodMock>,
  service_mocks: HashMap<String, ServiceMock>,
  call_fallback: Option<FallbackMock>,
  subscribe_hook: Option<SubscribeHook>,
  emit_hook: Option<EmitHook>,
  provide_hook: Option<ProvideHook>,
}

struct RestoreMapEntry<K: Eq + std::hash::Hash, V> {
  state: Rc<RefCell<HarnessState>>,
  select: fn(&mut HarnessState) -> &mut HashMap<K, V>,
  key: Option<K>,
  val: Option<V>,
}

impl<K: Eq + std::hash::Hash, V> Drop for RestoreMapEntry<K, V> {
  fn drop(&mut self) {
    if let (Some(k), Some(v)) = (self.key.take(), self.val.take()) {
      (self.select)(&mut self.state.borrow_mut()).entry(k).or_insert(v);
    }
  }
}

struct RestoreOpt<V> {
  state: Rc<RefCell<HarnessState>>,
  select: fn(&mut HarnessState) -> &mut Option<V>,
  val: Option<V>,
}

impl<V> Drop for RestoreOpt<V> {
  fn drop(&mut self) {
    if let Some(v) = self.val.take() {
      (self.select)(&mut self.state.borrow_mut()).get_or_insert(v);
    }
  }
}

fn handle_builtin_server_call(state: &Rc<RefCell<HarnessState>>, method: &str, payload: &[u8]) -> Option<Result<Vec<u8>, String>> {
  match method {
    "register_route" | "register_streaming_route" => {
      let kind = if method == "register_streaming_route" { HttpRouteKind::Streaming } else { HttpRouteKind::Buffered };
      let req: RegisterRouteRequest = match decode_str(payload) {
        Ok(r) => r,
        Err(e) => return Some(Err(e)),
      };
      let route_id = {
        let mut st = state.borrow_mut();
        st.next_route_id = st.next_route_id.checked_add(1).unwrap_or(1);
        let id = st.next_route_id;
        st.routes.push(RegisteredRoute { id, kind, method: req.method, path: req.path, event_name: req.event_name });
        id
      };
      Some(encode_str(&RegisterRouteResponse { route_id }))
    }
    "unregister_route" => {
      let req: UnregisterRouteRequest = match decode_str(payload) {
        Ok(r) => r,
        Err(e) => return Some(Err(e)),
      };
      let removed = {
        let mut st = state.borrow_mut();
        let before = st.routes.len();
        st.routes.retain(|r| r.id != req.route_id);
        st.routes.len() != before
      };
      Some(encode_str(&UnregisterRouteResponse { removed }))
    }
    _ => None,
  }
}

fn dispatch_mock_call(state: &Rc<RefCell<HarnessState>>, service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
  let key = (service.to_string(), method.to_string());
  let method_entry = state.borrow_mut().method_mocks.remove_entry(&key);
  if let Some((k, handler)) = method_entry {
    let mut guard = RestoreMapEntry { state: Rc::clone(state), select: |s| &mut s.method_mocks, key: Some(k), val: Some(handler) };
    return (guard.val.as_mut().expect("present"))(payload);
  }
  let service_entry = state.borrow_mut().service_mocks.remove_entry(service);
  if let Some((k, handler)) = service_entry {
    let mut guard = RestoreMapEntry { state: Rc::clone(state), select: |s| &mut s.service_mocks, key: Some(k), val: Some(handler) };
    return (guard.val.as_mut().expect("present"))(method, payload);
  }
  if service == SERVICE_SERVER
    && let Some(res) = handle_builtin_server_call(state, method, payload)
  {
    return res;
  }
  let fallback = state.borrow_mut().call_fallback.take();
  if let Some(handler) = fallback {
    let mut guard = RestoreOpt { state: Rc::clone(state), select: |s| &mut s.call_fallback, val: Some(handler) };
    return (guard.val.as_mut().expect("present"))(service, method, payload);
  }
  Err(format!("no mock handler registered for service \"{service}\" method \"{method}\""))
}

fn match_path_pattern(pattern: &str, path: &str) -> Option<Vec<(String, String)>> {
  let pat_segs: Vec<&str> = pattern.split('/').filter(|s| !s.is_empty()).collect();
  let path_segs: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
  if pat_segs.len() != path_segs.len() {
    return None;
  }
  let mut params = Vec::new();
  for (pat, actual) in pat_segs.into_iter().zip(path_segs) {
    if let Some(name) = pat.strip_prefix(':') {
      if name.is_empty() {
        return None;
      }
      params.push((name.to_string(), actual.to_string()));
    } else if pat != actual {
      return None;
    }
  }
  Some(params)
}

/// Thread-local RAII test harness for running Cordis guest plugins natively under `cargo test`.
///
/// While alive, `TestHarness` intercepts all `host::*` capabilities on the current thread and
/// isolates the guest runtime state. Dropping the harness runs any remaining guest disposers
/// while the mock host hooks are still active, then restores the previous runtime state and
/// host handlers—even if a test panics.
///
/// # Example
///
/// ```
/// use cordis_package_sdk::prelude::*;
/// use cordis_package_sdk::testing::TestHarness;
///
/// let harness = TestHarness::new();
/// on::<String, _>("greet", |name| {
///   info(&format!("hello {name}"));
///   emit("greeted", &name).map_err(|e| e.to_string())?;
///   Ok(())
/// })
/// .unwrap();
///
/// harness.dispatch_event("greet", &"world").unwrap();
/// assert_eq!(harness.subscriptions(), vec!["greet"]);
/// assert_eq!(harness.logs().len(), 1);
/// assert_eq!(harness.emitted_events()[0].decode::<String>().unwrap(), "world");
/// ```
pub struct TestHarness {
  state: Rc<RefCell<HarnessState>>,
  // Drop order matters: `_runtime_guard` drops first so `run_disposers()` can still call
  // host hooks, followed by restoring the previous host slot handlers.
  _runtime_guard: RuntimeStateGuard,
  _call_guard: SlotGuard<CallHandler>,
  _log_guard: SlotGuard<LogHandler>,
  _subscribe_guard: SlotGuard<SubscribeHandler>,
  _emit_guard: SlotGuard<EmitHandler>,
  _provide_guard: SlotGuard<ProvideHandler>,
}

impl Default for TestHarness {
  fn default() -> Self {
    Self::new()
  }
}

impl TestHarness {
  /// Creates and activates a new thread-local test harness with fresh guest runtime state.
  pub fn new() -> Self {
    let state = Rc::new(RefCell::new(HarnessState::default()));
    let runtime_guard = RuntimeStateGuard::enter_fresh();

    let call_state = Rc::clone(&state);
    let call_guard = install_call_handler(Rc::new(move |service, method, payload| dispatch_mock_call(&call_state, service, method, payload)));

    let log_state = Rc::clone(&state);
    let log_guard = install_log_handler(Rc::new(move |level, message| {
      log_state.borrow_mut().logs.push(RecordedLog { level, message: message.to_string() });
    }));

    let sub_state = Rc::clone(&state);
    let subscribe_guard = install_subscribe_handler(Rc::new(move |topic| {
      let hook = sub_state.borrow_mut().subscribe_hook.take();
      if let Some(hook) = hook {
        let mut guard = RestoreOpt { state: Rc::clone(&sub_state), select: |s| &mut s.subscribe_hook, val: Some(hook) };
        (guard.val.as_mut().expect("present"))(topic)?;
      }
      sub_state.borrow_mut().subscriptions.push(topic.to_string());
      Ok(())
    }));

    let emit_state = Rc::clone(&state);
    let emit_guard = install_emit_handler(Rc::new(move |topic, payload| {
      let hook = emit_state.borrow_mut().emit_hook.take();
      let res = if let Some(hook) = hook {
        let mut guard = RestoreOpt { state: Rc::clone(&emit_state), select: |s| &mut s.emit_hook, val: Some(hook) };
        (guard.val.as_mut().expect("present"))(topic, payload)?
      } else {
        let count = emit_state.borrow().subscriptions.iter().filter(|t| t.as_str() == topic).count();
        u32::try_from(count).unwrap_or(u32::MAX)
      };
      emit_state.borrow_mut().emitted_events.push(EmittedEvent { topic: topic.to_string(), payload: payload.to_vec() });
      Ok(res)
    }));

    let provide_state = Rc::clone(&state);
    let provide_guard = install_provide_handler(Rc::new(move |service| {
      let hook = provide_state.borrow_mut().provide_hook.take();
      if let Some(hook) = hook {
        let mut guard = RestoreOpt { state: Rc::clone(&provide_state), select: |s| &mut s.provide_hook, val: Some(hook) };
        (guard.val.as_mut().expect("present"))(service)?;
      }
      provide_state.borrow_mut().provided_services.push(service.to_string());
      Ok(())
    }));

    Self { state, _runtime_guard: runtime_guard, _call_guard: call_guard, _log_guard: log_guard, _subscribe_guard: subscribe_guard, _emit_guard: emit_guard, _provide_guard: provide_guard }
  }

  /// Registers a typed `postcard` mock handler for a specific `(service, method)` host call.
  pub fn mock_method<Req, Res, F>(&self, service: impl Into<String>, method: impl Into<String>, mut handler: F) -> &Self
  where
    Req: DeserializeOwned + 'static,
    Res: Serialize + 'static,
    F: FnMut(Req) -> Result<Res, String> + 'static,
  {
    self.mock_method_raw(service, method, move |payload| encode_str(&handler(decode_str(payload)?)?))
  }

  /// Registers a raw-byte mock handler for a specific `(service, method)` host call.
  pub fn mock_method_raw<F>(&self, service: impl Into<String>, method: impl Into<String>, handler: F) -> &Self
  where
    F: FnMut(&[u8]) -> Result<Vec<u8>, String> + 'static,
  {
    self.state.borrow_mut().method_mocks.insert((service.into(), method.into()), Box::new(handler));
    self
  }

  /// Registers a raw-byte mock handler for all methods on `service`.
  ///
  /// Method-specific mocks registered via [`Self::mock_method`] or [`Self::mock_method_raw`]
  /// take precedence over service-wide mocks.
  pub fn mock_service_raw<F>(&self, service: impl Into<String>, handler: F) -> &Self
  where
    F: FnMut(&str, &[u8]) -> Result<Vec<u8>, String> + 'static,
  {
    self.state.borrow_mut().service_mocks.insert(service.into(), Box::new(handler));
    self
  }

  /// Registers a catch-all fallback handler for any unmocked `host::call`.
  pub fn mock_call_fallback<F>(&self, handler: F) -> &Self
  where
    F: FnMut(&str, &str, &[u8]) -> Result<Vec<u8>, String> + 'static,
  {
    self.state.borrow_mut().call_fallback = Some(Box::new(handler));
    self
  }

  /// Installs a custom hook invoked on `host::subscribe` before recording the subscription.
  pub fn on_subscribe<F>(&self, handler: F) -> &Self
  where
    F: FnMut(&str) -> Result<(), String> + 'static,
  {
    self.state.borrow_mut().subscribe_hook = Some(Box::new(handler));
    self
  }

  /// Installs a custom hook invoked on `host::emit` to customize its return value or error.
  pub fn on_emit<F>(&self, handler: F) -> &Self
  where
    F: FnMut(&str, &[u8]) -> Result<u32, String> + 'static,
  {
    self.state.borrow_mut().emit_hook = Some(Box::new(handler));
    self
  }

  /// Installs a custom hook invoked on `host::provide` before recording the service.
  pub fn on_provide<F>(&self, handler: F) -> &Self
  where
    F: FnMut(&str) -> Result<(), String> + 'static,
  {
    self.state.borrow_mut().provide_hook = Some(Box::new(handler));
    self
  }

  /// Returns all host logs captured so far.
  pub fn logs(&self) -> Vec<RecordedLog> {
    self.state.borrow().logs.clone()
  }

  /// Clears all captured host logs.
  pub fn clear_logs(&self) {
    self.state.borrow_mut().logs.clear();
  }

  /// Returns all topics subscribed via `host::subscribe` in registration order.
  pub fn subscriptions(&self) -> Vec<String> {
    self.state.borrow().subscriptions.clone()
  }

  /// Returns all events emitted via `host::emit` in emission order.
  pub fn emitted_events(&self) -> Vec<EmittedEvent> {
    self.state.borrow().emitted_events.clone()
  }

  /// Returns all emitted events matching `topic` in emission order.
  pub fn emitted_events_for(&self, topic: &str) -> Vec<EmittedEvent> {
    self.state.borrow().emitted_events.iter().filter(|e| e.topic == topic).cloned().collect()
  }

  /// Clears all captured emitted events.
  pub fn clear_emitted_events(&self) {
    self.state.borrow_mut().emitted_events.clear();
  }

  /// Returns all services registered via `host::provide` in registration order.
  pub fn provided_services(&self) -> Vec<String> {
    self.state.borrow().provided_services.clone()
  }

  /// Returns all HTTP routes currently registered with the built-in `SERVICE_SERVER` mock.
  pub fn routes(&self) -> Vec<RegisteredRoute> {
    self.state.borrow().routes.clone()
  }

  /// Runs [`CordisPlugin::apply`] with a typed configuration value.
  pub fn apply_plugin<P: CordisPlugin>(&self, config: P::Config) -> Result<(), String> {
    P::apply(config)
  }

  /// Decodes raw `postcard` / config-entry bytes and runs [`CordisPlugin::apply`].
  pub fn apply_plugin_bytes<P: CordisPlugin>(&self, config_bytes: &[u8]) -> Result<(), String> {
    crate::__apply_trait_plugin::<P>(config_bytes)
  }

  /// Runs [`CordisPlugin::dispose`].
  pub fn dispose_plugin<P: CordisPlugin>(&self) {
    P::dispose();
  }

  /// Runs all registered runtime disposers and drops any active managed streams.
  pub fn dispose(&self) {
    runtime::run_disposers();
  }

  /// Dispatches a raw incoming event to registered guest event handlers.
  pub fn dispatch_event_raw(&self, topic: &str, payload: &[u8]) -> Result<(), String> {
    runtime::dispatch_event(topic, payload)
  }

  /// Encodes `value` with `postcard` and dispatches an incoming event to guest handlers.
  pub fn dispatch_event<T: Serialize + ?Sized>(&self, topic: &str, value: &T) -> Result<(), String> {
    let bytes = encode(value).map_err(|e| e.to_string())?;
    runtime::dispatch_event(topic, &bytes)
  }

  /// Encodes `value` with `postcard` and dispatches an incoming event via [`CordisPlugin::on_event`].
  pub fn dispatch_plugin_event<P: CordisPlugin, T: Serialize + ?Sized>(&self, topic: &str, value: &T) -> Result<(), String> {
    let bytes = encode(value).map_err(|e| e.to_string())?;
    P::on_event(topic, &bytes)
  }

  /// Dispatches a raw incoming service RPC call to guest callbacks or service handlers.
  pub fn dispatch_call_raw(&self, service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
    runtime::dispatch_call(service, method, payload)
  }

  /// Dispatches a typed `postcard` incoming service RPC call to guest handlers.
  pub fn dispatch_call<Req: Serialize + ?Sized, Res: DeserializeOwned>(&self, service: &str, method: &str, req: &Req) -> Result<Res, String> {
    let bytes = encode_str(req)?;
    let resp = runtime::dispatch_call(service, method, &bytes)?;
    decode_str(&resp)
  }

  /// Dispatches a typed `postcard` incoming service RPC call via [`CordisPlugin::on_call`].
  pub fn dispatch_plugin_call<P: CordisPlugin, Req: Serialize + ?Sized, Res: DeserializeOwned>(&self, service: &str, method: &str, req: &Req) -> Result<Res, String> {
    let bytes = encode_str(req)?;
    let resp = P::on_call(service, method, &bytes)?;
    decode_str(&resp)
  }

  fn resolve_route(&self, kind: HttpRouteKind, req: &HttpRequestEnvelope) -> Result<(String, HttpRequestEnvelope), String> {
    let target_path = if req.path.is_empty() { req.url.split('?').next().unwrap_or("") } else { req.path.as_str() };
    let routes = self.state.borrow();
    if let Some(route) = routes.routes.iter().find(|r| r.kind == kind && r.method.eq_ignore_ascii_case(&req.method) && r.path == target_path) {
      return Ok((route.event_name.clone(), req.clone()));
    }
    for route in routes.routes.iter().filter(|r| r.kind == kind && r.method.eq_ignore_ascii_case(&req.method)) {
      if let Some(matched_params) = match_path_pattern(&route.path, target_path) {
        let mut cloned = req.clone();
        for (k, v) in matched_params {
          cloned.params.entry(k).or_insert(v);
        }
        return Ok((route.event_name.clone(), cloned));
      }
    }
    let kind_label = match kind {
      HttpRouteKind::Buffered => "buffered",
      HttpRouteKind::Streaming => "streaming",
    };
    Err(format!("no {kind_label} HTTP route registered for {} {target_path}", req.method))
  }

  /// Dispatches a simulated HTTP request to a registered buffered route.
  pub fn dispatch_http(&self, req: &HttpRequestEnvelope) -> Result<HttpResponseEnvelope, String> {
    let (event_name, matched_req) = self.resolve_route(HttpRouteKind::Buffered, req)?;
    self.dispatch_call(SERVICE_SERVER, &event_name, &matched_req)
  }

  /// Opens a simulated streaming HTTP request on a registered streaming route without pulling chunks.
  pub fn open_http_stream(&self, req: &HttpRequestEnvelope) -> Result<HttpStreamRouteResponse, String> {
    let (event_name, matched_req) = self.resolve_route(HttpRouteKind::Streaming, req)?;
    self.dispatch_call(SERVICE_SERVER, &event_name, &matched_req)
  }

  /// Pulls a single chunk from an active streaming HTTP response managed by the guest runtime.
  pub fn pull_http_stream_chunk(&self, stream_id: u64, max_bytes: Option<u32>) -> Result<HttpStreamChunkResponse, String> {
    self.dispatch_call(SERVICE_SERVER, crate::rpc::server::METHOD_STREAM_CHUNK, &HttpStreamChunkRequest { stream_id, max_bytes })
  }

  /// Closes an active streaming HTTP response managed by the guest runtime.
  pub fn close_http_stream(&self, stream_id: u64) -> Result<bool, String> {
    let resp: HttpStreamRouteCloseResponse = self.dispatch_call(SERVICE_SERVER, crate::rpc::server::METHOD_STREAM_CLOSE, &HttpStreamRouteCloseRequest { stream_id })?;
    Ok(resp.closed)
  }

  /// Dispatches a simulated HTTP request to a registered streaming route and pulls all chunks
  /// until `eof`, using `max_chunk_bytes` as the per-pull budget.
  pub fn dispatch_http_stream(&self, req: &HttpRequestEnvelope, max_chunk_bytes: Option<u32>) -> Result<StreamedHttpResponse, String> {
    const MAX_CONSECUTIVE_EMPTY_PULLS: usize = 64;

    let open = self.open_http_stream(req)?;
    let mut chunks = Vec::new();
    let mut body = open.initial_chunk.clone();
    let mut empty_pulls = 0usize;

    if !open.eof {
      loop {
        let resp = self.pull_http_stream_chunk(open.stream_id, max_chunk_bytes)?;
        if resp.chunk.is_empty() && !resp.eof {
          empty_pulls += 1;
          if empty_pulls > MAX_CONSECUTIVE_EMPTY_PULLS {
            let _ = self.close_http_stream(open.stream_id);
            return Err(String::from("streaming HTTP route exceeded maximum consecutive empty non-EOF pulls"));
          }
        } else {
          empty_pulls = 0;
        }
        if !resp.chunk.is_empty() {
          body.extend_from_slice(&resp.chunk);
          chunks.push(resp.chunk);
        }
        if resp.eof {
          break;
        }
      }
    }

    Ok(StreamedHttpResponse { status: open.status, status_text: open.status_text, headers: open.headers, stream_id: open.stream_id, initial_chunk: open.initial_chunk, chunks, body })
  }
}
