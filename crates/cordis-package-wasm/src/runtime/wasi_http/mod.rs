mod body;
mod fields;
mod lift;
mod linker;
mod outbound;
mod resources;
mod tracker;

use super::{handle::WasmPluginHandle, http_policy::WasmHttpPolicy, store::HostHeapReservation};
use crate::wire::services::http::{MAX_HTTP_HEADER_NAME_BYTES, MAX_HTTP_HEADER_VALUE_BYTES, MAX_HTTP_HEADERS, MAX_HTTP_TOTAL_HEADER_BYTES};
use cordis_core::lock::{lock, read, write};
use cordis_http::{BoxByteStream, Bytes, Http, HttpConfig};
use cordis_integrity::fxhash::FxHashMap;
use std::{
  future::Future,
  pin::Pin,
  sync::atomic::{AtomicBool, Ordering},
  sync::{Arc, Mutex},
  time::Duration,
};
use tokio::sync::{Semaphore, oneshot};

pub(super) use body::ClientCancelGuard;
pub use fields::WasiHttpFields;
pub(super) use linker::{WasiHttpProxy, WasiHttpProxyPre, add_to_linker, find_incoming_handler_export};
pub(super) use resources::{
  CapturedOutgoingResponse, CapturedResponseError, finalize_captured_response, into_streaming_response, push_incoming_request_and_outparam, push_streaming_incoming_request_and_outparam,
};
pub use resources::{
  WasiHttpFutureIncomingResponse, WasiHttpFutureTrailers, WasiHttpIncomingBody, WasiHttpIncomingRequest, WasiHttpIncomingResponse, WasiHttpOutgoingBody, WasiHttpOutgoingRequest,
  WasiHttpOutgoingResponse, WasiHttpRequestOptions, WasiHttpResponseOutparam,
};
pub(super) use tracker::WasiHttpTaskTracker;

const MAX_WASI_HTTP_METHOD_BYTES: usize = 32;
const MAX_WASI_HTTP_PATH_WITH_QUERY_BYTES: usize = 8 * 1024;
const MAX_WASI_HTTP_AUTHORITY_BYTES: usize = 256;
const MAX_WASI_HTTP_SCHEME_BYTES: usize = 16;
const WASI_HTTP_WRITE_CHUNK_LIMIT: usize = 64 * 1024;
const WASI_HTTP_REQ_BODY_CHANNEL_CAPACITY: usize = 4;
const WASI_HTTP_RESP_BODY_CHANNEL_CAPACITY: usize = 8;
const MAX_CONSECUTIVE_EMPTY_CHUNKS: usize = 8;
const DEFAULT_WASI_HTTP_INBOUND_BETWEEN_BYTES_TIMEOUT: Duration = Duration::from_secs(30);
const HOST_HEAP_BUDGET_ERR: &str = "WASI HTTP host heap budget exceeded";
pub const LOCAL_HTTP_SERVICE_DOMAIN: &str = ".cordis.internal";
pub const DEFAULT_MAX_HTTP_CHAIN_DEPTH: u8 = 8;
pub const MAX_HTTP_CHAIN_DEPTH_CAP: u8 = 32;

tokio::task_local! {
  static ACTIVE_HTTP_CHAIN_DEPTH: u8;
}

#[inline]
fn current_http_chain_depth() -> u8 {
  ACTIVE_HTTP_CHAIN_DEPTH.try_with(|d| *d).unwrap_or(0)
}

pub fn ready_wasi_http_trailers_receiver(trailers: Option<Vec<(String, Vec<u8>)>>) -> WasiHttpTrailersReceiver {
  let (tx, rx) = oneshot::channel();
  let _ = tx.send(Ok(trailers));
  rx
}

fn normalize_local_service_name(name: &str) -> Result<String, crate::error::WasmHostError> {
  let trimmed = name.trim();
  if trimmed.is_empty() || trimmed.len() > 63 || trimmed.starts_with('-') || trimmed.ends_with('-') || !trimmed.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
    return Err(crate::error::WasmHostError::InvalidManifest(format!("invalid local HTTP service name {name:?}: expected a non-empty ASCII DNS label")));
  }
  Ok(trimmed.to_ascii_lowercase())
}

fn parse_local_service_host(host: &str) -> Option<String> {
  let trimmed = host.trim_end_matches('.');
  if trimmed.len() <= LOCAL_HTTP_SERVICE_DOMAIN.len() {
    return None;
  }
  let split = trimmed.len() - LOCAL_HTTP_SERVICE_DOMAIN.len();
  if !trimmed[split..].eq_ignore_ascii_case(LOCAL_HTTP_SERVICE_DOMAIN) {
    return None;
  }
  let label = &trimmed[..split];
  if label.is_empty() || label.contains('.') {
    return None;
  }
  Some(label.to_ascii_lowercase())
}

pub type WasiHttpTrailersReceiver = oneshot::Receiver<Result<Option<Vec<(String, Vec<u8>)>>, ErrorCode>>;

pub struct WasiHttpOutboundHookRequest {
  pub method: String,
  pub url: String,
  pub scheme: Option<String>,
  pub authority: Option<String>,
  pub path_with_query: Option<String>,
  pub headers: Vec<(String, Vec<u8>)>,
  pub body: Option<BoxByteStream>,
  pub trailers: Option<WasiHttpTrailersReceiver>,
  pub max_response_bytes: usize,
  pub timeout: Duration,
  pub between_bytes_timeout: Duration,
}

pub struct WasiHttpOutboundHookResponse {
  pub status: u16,
  pub headers: Vec<(String, Vec<u8>)>,
  pub body: BoxByteStream,
  pub trailers: Option<WasiHttpTrailersReceiver>,
}

impl WasiHttpOutboundHookResponse {
  pub fn buffered(status: u16, headers: Vec<(String, Vec<u8>)>, body: Vec<u8>) -> Self {
    let body: BoxByteStream = if body.is_empty() {
      Box::pin(futures_util::stream::empty())
    } else {
      let b = Bytes::from(body);
      Box::pin(futures_util::stream::once(async move { Ok(b) }))
    };
    Self { status, headers, body, trailers: None }
  }
  pub fn with_trailers(mut self, trailers: Vec<(String, Vec<u8>)>) -> Self {
    self.trailers = Some(ready_wasi_http_trailers_receiver(Some(trailers)));
    self
  }
}

pub enum WasiHttpOutboundHookOutcome {
  Handled(Result<WasiHttpOutboundHookResponse, ErrorCode>),
  Passthrough(WasiHttpOutboundHookRequest),
}

pub type WasiHttpOutboundHook = Arc<dyn Fn(WasiHttpOutboundHookRequest) -> Pin<Box<dyn Future<Output = WasiHttpOutboundHookOutcome> + Send>> + Send + Sync>;

wasmtime::component::bindgen!({
  path: "wit/wasi-http",
  world: "proxy",
  with: {
    "wasi:io/poll": wasmtime_wasi::p2::bindings::io::poll,
    "wasi:io/streams": wasmtime_wasi::p2::bindings::io::streams,
    "wasi:io/error": wasmtime_wasi::p2::bindings::io::error,
    "wasi:clocks/monotonic-clock": wasmtime_wasi::p2::bindings::clocks::monotonic_clock,
    "wasi:http/types.fields": WasiHttpFields,
    "wasi:http/types.incoming-request": WasiHttpIncomingRequest,
    "wasi:http/types.outgoing-request": WasiHttpOutgoingRequest,
    "wasi:http/types.request-options": WasiHttpRequestOptions,
    "wasi:http/types.response-outparam": WasiHttpResponseOutparam,
    "wasi:http/types.incoming-response": WasiHttpIncomingResponse,
    "wasi:http/types.incoming-body": WasiHttpIncomingBody,
    "wasi:http/types.future-trailers": WasiHttpFutureTrailers,
    "wasi:http/types.outgoing-response": WasiHttpOutgoingResponse,
    "wasi:http/types.outgoing-body": WasiHttpOutgoingBody,
    "wasi:http/types.future-incoming-response": WasiHttpFutureIncomingResponse
  },
  imports: { default: trappable },
  exports: { default: async },
});

pub use wasi::http::types::{ErrorCode, HeaderError, Method, Scheme};

#[derive(Debug, Clone)]
pub struct WasiHttpIncomingRequestData {
  pub method: String,
  pub scheme: Option<String>,
  pub authority: Option<String>,
  pub path_with_query: Option<String>,
  pub headers: Vec<(String, Vec<u8>)>,
  pub body: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct WasiHttpOutgoingResponseData {
  pub status: u16,
  pub headers: Vec<(String, Vec<u8>)>,
  pub body: Vec<u8>,
  pub trailers: Option<Vec<(String, Vec<u8>)>>,
}

pub struct WasiHttpStreamingIncomingRequest {
  pub method: String,
  pub scheme: Option<String>,
  pub authority: Option<String>,
  pub path_with_query: Option<String>,
  pub headers: Vec<(String, Vec<u8>)>,
  pub body: BoxByteStream,
  pub max_body_bytes: usize,
  pub between_bytes_timeout: Option<Duration>,
  #[doc(hidden)]
  pub trailers: Option<WasiHttpTrailersReceiver>,
}

pub struct WasiHttpStreamingOutgoingResponse {
  pub status: u16,
  pub headers: Vec<(String, Vec<u8>)>,
  pub body: BoxByteStream,
  channel: Arc<Mutex<body::BodyChannel>>,
}

impl WasiHttpStreamingOutgoingResponse {
  fn new(status: u16, headers: Vec<(String, Vec<u8>)>, body: BoxByteStream, channel: Arc<Mutex<body::BodyChannel>>) -> Self {
    Self { status, headers, body, channel }
  }
  /// Returns any sanitized HTTP trailers delivered when the streaming response body finished.
  pub fn trailers(&self) -> Option<Vec<(String, Vec<u8>)>> {
    lock(&self.channel).trailers.as_ref().map(|(t, _)| t.clone())
  }
  /// Attaches an async receiver that resolves with any sanitized HTTP trailers once the body finishes.
  pub fn take_trailers_receiver(&self) -> WasiHttpTrailersReceiver {
    lock(&self.channel).attach_trailers_receiver()
  }
}

#[derive(Clone, Default)]
pub(super) struct WasiHttpHostState {
  http_client_fast: IsolatedHttpClientFast,
  http_client_init: Arc<Mutex<()>>,
  outbound_semaphore: Arc<std::sync::OnceLock<Arc<Semaphore>>>,
  max_open_streams: usize,
  pub(super) allow_loopback: bool,
  pub(super) block_private_ips: bool,
  pub(super) max_redirects: usize,
  pub(super) default_timeout_ms: u64,
  pub(super) max_timeout_ms: u64,
  local_services: Arc<std::sync::RwLock<FxHashMap<String, WasmPluginHandle>>>,
  outbound_hook: Arc<std::sync::RwLock<Option<WasiHttpOutboundHook>>>,
  has_outbound_hook: Arc<AtomicBool>,
  pub(super) max_chain_depth: u8,
}

type IsolatedHttpClientFast = Arc<std::sync::OnceLock<(cordis_core::Context, Arc<Http>)>>;

impl WasiHttpHostState {
  pub(super) fn new() -> Self {
    let policy = WasmHttpPolicy::default();
    Self {
      max_open_streams: crate::limits::DEFAULT_MAX_OPEN_HTTP_STREAMS,
      allow_loopback: policy.allow_loopback,
      block_private_ips: policy.block_private_ips,
      max_redirects: policy.max_redirects,
      default_timeout_ms: policy.default_timeout_ms,
      max_timeout_ms: policy.max_timeout_ms,
      max_chain_depth: DEFAULT_MAX_HTTP_CHAIN_DEPTH,
      ..Self::default()
    }
  }
  pub(super) fn apply_policy(&mut self, policy: WasmHttpPolicy) {
    self.allow_loopback = policy.allow_loopback;
    self.block_private_ips = policy.block_private_ips;
    self.max_redirects = policy.max_redirects;
    self.default_timeout_ms = policy.default_timeout_ms;
    self.max_timeout_ms = policy.max_timeout_ms;
  }
  pub(super) fn register_local_service(&self, service_name: &str, handle: WasmPluginHandle) -> Result<(), crate::error::WasmHostError> {
    write(&self.local_services).insert(normalize_local_service_name(service_name)?, handle);
    Ok(())
  }
  pub(super) fn unregister_local_service(&self, service_name: &str) -> bool {
    write(&self.local_services).remove(&service_name.trim().to_ascii_lowercase()).is_some()
  }
  fn lookup_local_service(&self, service_name: &str) -> Option<WasmPluginHandle> {
    read(&self.local_services).get(service_name).cloned()
  }
  pub(super) fn set_outbound_hook(&self, hook: Option<WasiHttpOutboundHook>) {
    self.has_outbound_hook.store(hook.is_some(), Ordering::Release);
    *write(&self.outbound_hook) = hook;
  }
  fn outbound_hook(&self) -> Option<WasiHttpOutboundHook> {
    self.has_outbound_hook.load(Ordering::Acquire).then(|| read(&self.outbound_hook).clone()).flatten()
  }
  pub(super) fn for_plugin(&self, max_open_streams: usize) -> Self {
    Self { outbound_semaphore: Arc::default(), max_open_streams: max_open_streams.max(1), ..self.clone() }
  }
  fn policy(&self) -> WasmHttpPolicy {
    WasmHttpPolicy {
      allow_loopback: self.allow_loopback,
      block_private_ips: self.block_private_ips,
      max_redirects: self.max_redirects,
      default_timeout_ms: self.default_timeout_ms,
      max_timeout_ms: self.max_timeout_ms,
    }
  }
  fn outbound_semaphore(&self) -> &Arc<Semaphore> {
    let max = self.max_open_streams.max(1);
    self.outbound_semaphore.get_or_init(|| Arc::new(Semaphore::new(max)))
  }
  fn resolve_isolated_client(&self) -> Result<Arc<Http>, ErrorCode> {
    if let Some((_, c)) = self.http_client_fast.get() {
      return Ok(Arc::clone(c));
    }
    let _g = lock(&self.http_client_init);
    if let Some((_, c)) = self.http_client_fast.get() {
      return Ok(Arc::clone(c));
    }
    let isolated_ctx = cordis_core::Context::new();
    let created = Arc::new(Http::register(&isolated_ctx, HttpConfig::default()).map_err(|_| ErrorCode::InternalError(None))?);
    let _ = self.http_client_fast.set((isolated_ctx, Arc::clone(&created)));
    Ok(created)
  }
}

type ReservedHeaderEntries = (Vec<(String, Vec<u8>)>, HostHeapReservation);
