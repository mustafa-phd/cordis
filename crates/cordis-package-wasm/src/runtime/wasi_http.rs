use super::WasmStoreState;
use cordis_core::lock::lock;
use cordis_http::{Bytes, Http, HttpConfig, HttpError, RedirectAction, RedirectMode, RequestBody, RequestConfig, is_valid_http_field_value, is_valid_http_token};
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use tokio::sync::{Notify, oneshot};
use url::Url;
use wasmtime::component::{HasSelf, Linker, Resource};
use wasmtime_wasi::p2::{DynInputStream, DynOutputStream, DynPollable, InputStream, OutputStream, Pollable, StreamError, StreamResult, subscribe};

const MAX_WASI_HTTP_HEADERS: usize = 256;
const MAX_WASI_HTTP_HEADER_NAME_BYTES: usize = 256;
const MAX_WASI_HTTP_HEADER_VALUE_BYTES: usize = 8 * 1024;
const MAX_WASI_HTTP_TOTAL_HEADER_BYTES: usize = 64 * 1024;
const WASI_HTTP_WRITE_CHUNK_LIMIT: usize = 64 * 1024;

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
    "wasi:http/types.future-incoming-response": WasiHttpFutureIncomingResponse,
  },
  imports: { default: async },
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

#[derive(Clone)]
pub(super) struct WasiHttpHostState {
  pub(super) http_client: Arc<Mutex<Option<Arc<Http>>>>,
  pub(super) allow_loopback: bool,
  pub(super) block_private_ips: bool,
  pub(super) max_redirects: usize,
}

impl WasiHttpHostState {
  pub(super) fn new() -> Self {
    Self { http_client: Arc::new(Mutex::new(None)), allow_loopback: false, block_private_ips: true, max_redirects: 5 }
  }

  fn resolve_client(&self, ctx: &cordis_core::Context, root_ctx: &cordis_core::Context) -> Result<Arc<Http>, ErrorCode> {
    let name = <Http as cordis_core::Service>::NAME;
    if let Some(svc) = ctx.get_named::<Http>(name) {
      return Ok(svc.into_inner());
    }
    if let Some(svc) = root_ctx.get_named::<Http>(name) {
      return Ok(svc.into_inner());
    }
    let mut g = lock(&self.http_client);
    if let Some(ref c) = *g {
      return Ok(Arc::clone(c));
    }
    let created = Arc::new(Http::register(root_ctx, HttpConfig::default()).map_err(|e| ErrorCode::InternalError(Some(e.to_string())))?);
    *g = Some(Arc::clone(&created));
    Ok(created)
  }
}

#[derive(Default)]
struct FieldsInner {
  entries: Vec<(String, Vec<u8>)>,
  total_bytes: usize,
}

fn is_forbidden_header(name: &str) -> bool {
  matches!(name.to_ascii_lowercase().as_str(), "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "upgrade" | "te")
}

fn validate_header_name(name: &str) -> Result<(), HeaderError> {
  if name.is_empty() || name.len() > MAX_WASI_HTTP_HEADER_NAME_BYTES || !is_valid_http_token(name) {
    return Err(HeaderError::InvalidSyntax);
  }
  if is_forbidden_header(name) {
    return Err(HeaderError::Forbidden);
  }
  Ok(())
}

fn validate_header_value(value: &[u8]) -> Result<(), HeaderError> {
  if value.len() > MAX_WASI_HTTP_HEADER_VALUE_BYTES {
    return Err(HeaderError::Other("header value size limit exceeded".to_owned()));
  }
  if !value.iter().all(|&b| b == b'\t' || (0x20..=0x7E).contains(&b) || b >= 0x80) {
    return Err(HeaderError::InvalidSyntax);
  }
  Ok(())
}

impl FieldsInner {
  fn from_entries_unchecked_immutable(entries: Vec<(String, Vec<u8>)>) -> Self {
    let mut out = Self::default();
    for (k, v) in entries {
      if out.entries.len() >= MAX_WASI_HTTP_HEADERS {
        break;
      }
      let add = k.len().saturating_add(v.len());
      if out.total_bytes.saturating_add(add) > MAX_WASI_HTTP_TOTAL_HEADER_BYTES {
        break;
      }
      out.total_bytes = out.total_bytes.saturating_add(add);
      out.entries.push((k, v));
    }
    out
  }

  fn append(&mut self, name: String, value: Vec<u8>) -> Result<(), HeaderError> {
    validate_header_name(&name)?;
    validate_header_value(&value)?;
    if self.entries.len() >= MAX_WASI_HTTP_HEADERS {
      return Err(HeaderError::Other(format!("header count exceeds limit ({MAX_WASI_HTTP_HEADERS})")));
    }
    let add = name.len().saturating_add(value.len());
    let next_total = self.total_bytes.checked_add(add).ok_or_else(|| HeaderError::Other("header section size overflow".to_owned()))?;
    if next_total > MAX_WASI_HTTP_TOTAL_HEADER_BYTES {
      return Err(HeaderError::Other(format!("header section exceeds limit ({MAX_WASI_HTTP_TOTAL_HEADER_BYTES} bytes)")));
    }
    self.total_bytes = next_total;
    self.entries.push((name.to_ascii_lowercase(), value));
    Ok(())
  }

  fn set(&mut self, name: String, values: Vec<Vec<u8>>) -> Result<(), HeaderError> {
    validate_header_name(&name)?;
    for v in &values {
      validate_header_value(v)?;
    }
    let key = name.to_ascii_lowercase();
    let mut removed_count = 0usize;
    let mut removed_bytes = 0usize;
    for (k, v) in &self.entries {
      if k.eq_ignore_ascii_case(&key) {
        removed_count += 1;
        removed_bytes = removed_bytes.saturating_add(k.len().saturating_add(v.len()));
      }
    }
    let added_bytes = values.iter().try_fold(0usize, |acc, v| acc.checked_add(key.len().saturating_add(v.len()))).ok_or_else(|| HeaderError::Other("header section size overflow".to_owned()))?;
    let next_count = self.entries.len().saturating_sub(removed_count).saturating_add(values.len());
    if next_count > MAX_WASI_HTTP_HEADERS {
      return Err(HeaderError::Other(format!("header count exceeds limit ({MAX_WASI_HTTP_HEADERS})")));
    }
    let next_total = self.total_bytes.saturating_sub(removed_bytes).saturating_add(added_bytes);
    if next_total > MAX_WASI_HTTP_TOTAL_HEADER_BYTES {
      return Err(HeaderError::Other(format!("header section exceeds limit ({MAX_WASI_HTTP_TOTAL_HEADER_BYTES} bytes)")));
    }
    self.entries.retain(|(k, _)| !k.eq_ignore_ascii_case(&key));
    self.total_bytes = next_total;
    for v in values {
      self.entries.push((key.clone(), v));
    }
    Ok(())
  }

  fn delete(&mut self, name: &str) -> Result<(), HeaderError> {
    validate_header_name(name)?;
    let mut removed_bytes = 0usize;
    self.entries.retain(|(k, v)| {
      if k.eq_ignore_ascii_case(name) {
        removed_bytes = removed_bytes.saturating_add(k.len().saturating_add(v.len()));
        false
      } else {
        true
      }
    });
    self.total_bytes = self.total_bytes.saturating_sub(removed_bytes);
    Ok(())
  }

  fn get(&self, name: &str) -> Vec<Vec<u8>> {
    self.entries.iter().filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.clone()).collect()
  }

  fn has(&self, name: &str) -> bool {
    self.entries.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))
  }

  fn snapshot(&self) -> Vec<(String, Vec<u8>)> {
    self.entries.clone()
  }
}

#[derive(Clone)]
pub struct WasiHttpFields {
  inner: Arc<Mutex<FieldsInner>>,
  mutable: bool,
}

impl WasiHttpFields {
  fn new_mutable() -> Self {
    Self { inner: Arc::new(Mutex::new(FieldsInner::default())), mutable: true }
  }

  fn from_immutable_entries(entries: Vec<(String, Vec<u8>)>) -> Self {
    Self { inner: Arc::new(Mutex::new(FieldsInner::from_entries_unchecked_immutable(entries))), mutable: false }
  }

  fn clone_mutable(&self) -> Self {
    let g = lock(&self.inner);
    Self { inner: Arc::new(Mutex::new(FieldsInner { entries: g.entries.clone(), total_bytes: g.total_bytes })), mutable: true }
  }

  fn share_immutable(&self) -> Self {
    Self { inner: Arc::clone(&self.inner), mutable: false }
  }

  fn share_mutable(&self) -> Self {
    Self { inner: Arc::clone(&self.inner), mutable: true }
  }

  fn snapshot(&self) -> Vec<(String, Vec<u8>)> {
    lock(&self.inner).snapshot()
  }
}

struct BodyBuffer {
  data: Vec<u8>,
  max_bytes: usize,
  finished: bool,
  overflowed: bool,
  is_response: bool,
  trailers: Option<Vec<(String, Vec<u8>)>>,
  notify: Arc<Notify>,
}

impl BodyBuffer {
  fn new(max_bytes: usize, is_response: bool) -> Arc<Mutex<Self>> {
    Arc::new(Mutex::new(Self { data: Vec::new(), max_bytes, finished: false, overflowed: false, is_response, trailers: None, notify: Arc::new(Notify::new()) }))
  }
}

struct BoundedWasiInputStream {
  data: Bytes,
  offset: usize,
}

impl Pollable for BoundedWasiInputStream {
  fn ready<'life0, 'async_trait>(&'life0 mut self) -> Pin<Box<dyn Future<Output = ()> + Send + 'async_trait>>
  where
    'life0: 'async_trait,
    Self: 'async_trait,
  {
    Box::pin(async {})
  }
}

impl InputStream for BoundedWasiInputStream {
  fn read(&mut self, size: usize) -> StreamResult<Bytes> {
    if self.offset >= self.data.len() {
      return Err(StreamError::Closed);
    }
    let avail = self.data.len() - self.offset;
    let take = avail.min(size);
    let chunk = self.data.slice(self.offset..self.offset + take);
    self.offset += take;
    Ok(chunk)
  }
}

struct BoundedWasiOutputStream {
  buf: Arc<Mutex<BodyBuffer>>,
}

impl Pollable for BoundedWasiOutputStream {
  fn ready<'life0, 'async_trait>(&'life0 mut self) -> Pin<Box<dyn Future<Output = ()> + Send + 'async_trait>>
  where
    'life0: 'async_trait,
    Self: 'async_trait,
  {
    Box::pin(async {})
  }
}

impl OutputStream for BoundedWasiOutputStream {
  fn write(&mut self, bytes: Bytes) -> StreamResult<()> {
    let mut g = lock(&self.buf);
    if g.finished {
      return Err(StreamError::Closed);
    }
    if g.overflowed {
      return Err(StreamError::LastOperationFailed(wasmtime::Error::msg("HTTP body size limit exceeded")));
    }
    let Some(next) = g.data.len().checked_add(bytes.len()) else {
      g.overflowed = true;
      return Err(StreamError::LastOperationFailed(wasmtime::Error::msg("HTTP body size limit exceeded")));
    };
    if next > g.max_bytes {
      g.overflowed = true;
      return Err(StreamError::LastOperationFailed(wasmtime::Error::msg(format!("HTTP body ({next} bytes) exceeds maximum allowed ({} bytes)", g.max_bytes))));
    }
    g.data.extend_from_slice(&bytes);
    Ok(())
  }

  fn flush(&mut self) -> StreamResult<()> {
    let g = lock(&self.buf);
    if g.finished {
      return Err(StreamError::Closed);
    }
    if g.overflowed {
      return Err(StreamError::LastOperationFailed(wasmtime::Error::msg("HTTP body size limit exceeded")));
    }
    Ok(())
  }

  fn check_write(&mut self) -> StreamResult<usize> {
    let g = lock(&self.buf);
    if g.finished {
      return Err(StreamError::Closed);
    }
    if g.overflowed {
      return Err(StreamError::LastOperationFailed(wasmtime::Error::msg("HTTP body size limit exceeded")));
    }
    Ok(WASI_HTTP_WRITE_CHUNK_LIMIT)
  }
}

pub struct WasiHttpIncomingBody {
  data: Option<Bytes>,
  trailers: Option<WasiHttpFields>,
}

pub struct WasiHttpFutureTrailers {
  trailers: Option<Option<WasiHttpFields>>,
  taken: bool,
}

impl Pollable for WasiHttpFutureTrailers {
  fn ready<'life0, 'async_trait>(&'life0 mut self) -> Pin<Box<dyn Future<Output = ()> + Send + 'async_trait>>
  where
    'life0: 'async_trait,
    Self: 'async_trait,
  {
    Box::pin(async {})
  }
}

pub struct WasiHttpOutgoingBody {
  buf: Arc<Mutex<BodyBuffer>>,
  stream_taken: bool,
}

pub struct WasiHttpIncomingRequest {
  method: Method,
  path_with_query: Option<String>,
  scheme: Option<Scheme>,
  authority: Option<String>,
  headers: WasiHttpFields,
  body: Option<WasiHttpIncomingBody>,
}

pub struct WasiHttpOutgoingRequest {
  method: Method,
  path_with_query: Option<String>,
  scheme: Option<Scheme>,
  authority: Option<String>,
  headers: WasiHttpFields,
  body_buf: Arc<Mutex<BodyBuffer>>,
  body_taken: bool,
}

#[derive(Default)]
pub struct WasiHttpRequestOptions {
  connect_timeout: Option<u64>,
  first_byte_timeout: Option<u64>,
  between_bytes_timeout: Option<u64>,
}

pub(super) struct CapturedOutgoingResponse {
  status: u16,
  headers: WasiHttpFields,
  body_buf: Arc<Mutex<BodyBuffer>>,
}

pub struct WasiHttpOutgoingResponse {
  status_code: u16,
  headers: WasiHttpFields,
  body_buf: Arc<Mutex<BodyBuffer>>,
  body_taken: bool,
}

pub struct WasiHttpResponseOutparam {
  tx: Option<oneshot::Sender<Result<CapturedOutgoingResponse, ErrorCode>>>,
}

impl Drop for WasiHttpResponseOutparam {
  fn drop(&mut self) {
    if let Some(tx) = self.tx.take() {
      let _ = tx.send(Err(ErrorCode::HttpResponseIncomplete));
    }
  }
}

struct IncomingResponseData {
  status: u16,
  headers: Vec<(String, Vec<u8>)>,
  body: Bytes,
}

pub struct WasiHttpIncomingResponse {
  status: u16,
  headers: WasiHttpFields,
  body: Option<WasiHttpIncomingBody>,
}

pub struct WasiHttpFutureIncomingResponse {
  rx: Option<oneshot::Receiver<Result<IncomingResponseData, ErrorCode>>>,
  ready_result: Option<Result<IncomingResponseData, ErrorCode>>,
  taken: bool,
}

impl Pollable for WasiHttpFutureIncomingResponse {
  fn ready<'life0, 'async_trait>(&'life0 mut self) -> Pin<Box<dyn Future<Output = ()> + Send + 'async_trait>>
  where
    'life0: 'async_trait,
    Self: 'async_trait,
  {
    Box::pin(async move {
      if self.ready_result.is_some() || self.taken {
        return;
      }
      if let Some(rx) = self.rx.take() {
        self.ready_result = Some(match rx.await {
          Ok(res) => res,
          Err(_) => Err(ErrorCode::HttpResponseIncomplete),
        });
      }
    })
  }
}

fn method_from_str(m: &str) -> Method {
  match m {
    "GET" => Method::Get,
    "HEAD" => Method::Head,
    "POST" => Method::Post,
    "PUT" => Method::Put,
    "DELETE" => Method::Delete,
    "CONNECT" => Method::Connect,
    "OPTIONS" => Method::Options,
    "TRACE" => Method::Trace,
    "PATCH" => Method::Patch,
    other => Method::Other(other.to_owned()),
  }
}

fn method_to_string(m: &Method) -> Result<String, ErrorCode> {
  Ok(match m {
    Method::Get => "GET".to_owned(),
    Method::Head => "HEAD".to_owned(),
    Method::Post => "POST".to_owned(),
    Method::Put => "PUT".to_owned(),
    Method::Delete => "DELETE".to_owned(),
    Method::Connect => "CONNECT".to_owned(),
    Method::Options => "OPTIONS".to_owned(),
    Method::Trace => "TRACE".to_owned(),
    Method::Patch => "PATCH".to_owned(),
    Method::Other(s) => {
      if !is_valid_http_token(s) {
        return Err(ErrorCode::HttpRequestMethodInvalid);
      }
      s.clone()
    }
  })
}

fn scheme_from_str(s: &str) -> Scheme {
  if s.eq_ignore_ascii_case("http") {
    Scheme::Http
  } else if s.eq_ignore_ascii_case("https") {
    Scheme::Https
  } else {
    Scheme::Other(s.to_owned())
  }
}

fn map_http_error(err: &HttpError) -> ErrorCode {
  let msg = err.to_string();
  let lower = msg.to_ascii_lowercase();
  if lower.contains("loopback") || lower.contains("private") || lower.contains("blocked") || lower.contains("denied") || lower.contains("not allowed") {
    ErrorCode::HttpRequestDenied
  } else if lower.contains("timed out") || lower.contains("timeout") {
    ErrorCode::ConnectionTimeout
  } else if lower.contains("dns") || lower.contains("failed to lookup") || lower.contains("resolve") {
    ErrorCode::DnsError(wasi::http::types::DnsErrorPayload { rcode: None, info_code: None })
  } else if lower.contains("connection refused") {
    ErrorCode::ConnectionRefused
  } else if lower.contains("tls") || lower.contains("certificate") {
    ErrorCode::TlsProtocolError
  } else if lower.contains("redirect") {
    ErrorCode::LoopDetected
  } else if lower.contains("body") && lower.contains("exceed") {
    ErrorCode::HttpResponseBodySize(None)
  } else {
    ErrorCode::InternalError(Some(msg))
  }
}

fn is_loopback_host(host: &str) -> bool {
  let trimmed = host.trim_start_matches('[').trim_end_matches(']');
  if trimmed.eq_ignore_ascii_case("localhost") || trimmed.ends_with(".localhost") {
    return true;
  }
  trimmed.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

pub(super) type IncomingRequestHandles = (Resource<WasiHttpIncomingRequest>, Resource<WasiHttpResponseOutparam>, oneshot::Receiver<Result<CapturedOutgoingResponse, ErrorCode>>);

pub(super) fn push_incoming_request_and_outparam(state: &mut WasmStoreState, req: WasiHttpIncomingRequestData) -> Result<IncomingRequestHandles, wasmtime::Error> {
  let incoming = WasiHttpIncomingRequest {
    method: method_from_str(&req.method),
    path_with_query: req.path_with_query,
    scheme: req.scheme.as_deref().map(scheme_from_str),
    authority: req.authority,
    headers: WasiHttpFields::from_immutable_entries(req.headers),
    body: Some(WasiHttpIncomingBody { data: Some(Bytes::from(req.body)), trailers: None }),
  };
  let (tx, rx) = oneshot::channel();
  let outparam = WasiHttpResponseOutparam { tx: Some(tx) };
  let req_res = state.wasi_table.push(incoming)?;
  let out_res = state.wasi_table.push(outparam)?;
  Ok((req_res, out_res, rx))
}

pub(super) fn finalize_captured_response(captured: CapturedOutgoingResponse) -> Result<WasiHttpOutgoingResponseData, String> {
  let headers = captured.headers.snapshot();
  let g = lock(&captured.body_buf);
  if g.overflowed {
    return Err(format!("wasi:http response body exceeded maximum allowed ({} bytes)", g.max_bytes));
  }
  Ok(WasiHttpOutgoingResponseData { status: captured.status, headers, body: g.data.clone(), trailers: g.trailers.clone() })
}

pub(super) fn add_to_linker(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  wasi::http::types::add_to_linker::<WasmStoreState, HasSelf<WasmStoreState>>(linker, |s| s)?;
  wasi::http::outgoing_handler::add_to_linker::<WasmStoreState, HasSelf<WasmStoreState>>(linker, |s| s)?;
  Ok(())
}

impl wasi::http::types::Host for WasmStoreState {
  async fn http_error_code(&mut self, _err: Resource<wasmtime_wasi::p2::IoError>) -> Option<ErrorCode> {
    None
  }
}

impl wasi::http::types::HostFields for WasmStoreState {
  async fn new(&mut self) -> Resource<WasiHttpFields> {
    self.wasi_table.push(WasiHttpFields::new_mutable()).unwrap_or_else(|_| Resource::new_own(0))
  }

  async fn from_list(&mut self, entries: Vec<(String, Vec<u8>)>) -> Result<Resource<WasiHttpFields>, HeaderError> {
    let fields = WasiHttpFields::new_mutable();
    {
      let mut g = lock(&fields.inner);
      for (k, v) in entries {
        g.append(k, v)?;
      }
    }
    self.wasi_table.push(fields).map_err(|e| HeaderError::Other(e.to_string()))
  }

  async fn get(&mut self, self_: Resource<WasiHttpFields>, name: String) -> Vec<Vec<u8>> {
    self.wasi_table.get(&self_).map(|f| lock(&f.inner).get(&name)).unwrap_or_default()
  }

  async fn has(&mut self, self_: Resource<WasiHttpFields>, name: String) -> bool {
    self.wasi_table.get(&self_).is_ok_and(|f| lock(&f.inner).has(&name))
  }

  async fn set(&mut self, self_: Resource<WasiHttpFields>, name: String, value: Vec<Vec<u8>>) -> Result<(), HeaderError> {
    let f = self.wasi_table.get(&self_).map_err(|e| HeaderError::Other(e.to_string()))?;
    if !f.mutable {
      return Err(HeaderError::Immutable);
    }
    lock(&f.inner).set(name, value)
  }

  async fn delete(&mut self, self_: Resource<WasiHttpFields>, name: String) -> Result<(), HeaderError> {
    let f = self.wasi_table.get(&self_).map_err(|e| HeaderError::Other(e.to_string()))?;
    if !f.mutable {
      return Err(HeaderError::Immutable);
    }
    lock(&f.inner).delete(&name)
  }

  async fn append(&mut self, self_: Resource<WasiHttpFields>, name: String, value: Vec<u8>) -> Result<(), HeaderError> {
    let f = self.wasi_table.get(&self_).map_err(|e| HeaderError::Other(e.to_string()))?;
    if !f.mutable {
      return Err(HeaderError::Immutable);
    }
    lock(&f.inner).append(name, value)
  }

  async fn entries(&mut self, self_: Resource<WasiHttpFields>) -> Vec<(String, Vec<u8>)> {
    self.wasi_table.get(&self_).map(WasiHttpFields::snapshot).unwrap_or_default()
  }

  async fn clone(&mut self, self_: Resource<WasiHttpFields>) -> Resource<WasiHttpFields> {
    let cloned = self.wasi_table.get(&self_).map(WasiHttpFields::clone_mutable).unwrap_or_else(|_| WasiHttpFields::new_mutable());
    self.wasi_table.push(cloned).unwrap_or_else(|_| Resource::new_own(0))
  }

  async fn drop(&mut self, rep: Resource<WasiHttpFields>) -> wasmtime::Result<()> {
    let _ = self.wasi_table.delete(rep)?;
    Ok(())
  }
}

impl wasi::http::types::HostIncomingRequest for WasmStoreState {
  async fn method(&mut self, self_: Resource<WasiHttpIncomingRequest>) -> Method {
    self.wasi_table.get(&self_).map(|r| r.method.clone()).unwrap_or(Method::Get)
  }

  async fn path_with_query(&mut self, self_: Resource<WasiHttpIncomingRequest>) -> Option<String> {
    self.wasi_table.get(&self_).ok().and_then(|r| r.path_with_query.clone())
  }

  async fn scheme(&mut self, self_: Resource<WasiHttpIncomingRequest>) -> Option<Scheme> {
    self.wasi_table.get(&self_).ok().and_then(|r| r.scheme.clone())
  }

  async fn authority(&mut self, self_: Resource<WasiHttpIncomingRequest>) -> Option<String> {
    self.wasi_table.get(&self_).ok().and_then(|r| r.authority.clone())
  }

  async fn headers(&mut self, self_: Resource<WasiHttpIncomingRequest>) -> Resource<WasiHttpFields> {
    let h = self.wasi_table.get(&self_).map(|r| r.headers.share_immutable()).unwrap_or_else(|_| WasiHttpFields::from_immutable_entries(Vec::new()));
    self.wasi_table.push(h).unwrap_or_else(|_| Resource::new_own(0))
  }

  async fn consume(&mut self, self_: Resource<WasiHttpIncomingRequest>) -> Result<Resource<WasiHttpIncomingBody>, ()> {
    let body = self.wasi_table.get_mut(&self_).map_err(|_| ())?.body.take().ok_or(())?;
    self.wasi_table.push(body).map_err(|_| ())
  }

  async fn drop(&mut self, rep: Resource<WasiHttpIncomingRequest>) -> wasmtime::Result<()> {
    let _ = self.wasi_table.delete(rep)?;
    Ok(())
  }
}

impl wasi::http::types::HostOutgoingRequest for WasmStoreState {
  async fn new(&mut self, headers: Resource<WasiHttpFields>) -> Resource<WasiHttpOutgoingRequest> {
    let fields = self.wasi_table.delete(headers).unwrap_or_else(|_| WasiHttpFields::new_mutable()).clone_mutable();
    let max_bytes = self.caller_context.max_payload_bytes();
    let req = WasiHttpOutgoingRequest { method: Method::Get, path_with_query: None, scheme: None, authority: None, headers: fields, body_buf: BodyBuffer::new(max_bytes, false), body_taken: false };
    self.wasi_table.push(req).unwrap_or_else(|_| Resource::new_own(0))
  }

  async fn body(&mut self, self_: Resource<WasiHttpOutgoingRequest>) -> Result<Resource<WasiHttpOutgoingBody>, ()> {
    let req = self.wasi_table.get_mut(&self_).map_err(|_| ())?;
    if req.body_taken {
      return Err(());
    }
    req.body_taken = true;
    let buf = Arc::clone(&req.body_buf);
    self.wasi_table.push(WasiHttpOutgoingBody { buf, stream_taken: false }).map_err(|_| ())
  }

  async fn method(&mut self, self_: Resource<WasiHttpOutgoingRequest>) -> Method {
    self.wasi_table.get(&self_).map(|r| r.method.clone()).unwrap_or(Method::Get)
  }

  async fn set_method(&mut self, self_: Resource<WasiHttpOutgoingRequest>, method: Method) -> Result<(), ()> {
    if let Method::Other(ref s) = method
      && !is_valid_http_token(s)
    {
      return Err(());
    }
    self.wasi_table.get_mut(&self_).map_err(|_| ())?.method = method;
    Ok(())
  }

  async fn path_with_query(&mut self, self_: Resource<WasiHttpOutgoingRequest>) -> Option<String> {
    self.wasi_table.get(&self_).ok().and_then(|r| r.path_with_query.clone())
  }

  async fn set_path_with_query(&mut self, self_: Resource<WasiHttpOutgoingRequest>, path_with_query: Option<String>) -> Result<(), ()> {
    if let Some(ref p) = path_with_query
      && (p.bytes().any(|b| b <= 0x20 || b == 0x7F) || (!p.starts_with('/') && p != "*"))
    {
      return Err(());
    }
    self.wasi_table.get_mut(&self_).map_err(|_| ())?.path_with_query = path_with_query;
    Ok(())
  }

  async fn scheme(&mut self, self_: Resource<WasiHttpOutgoingRequest>) -> Option<Scheme> {
    self.wasi_table.get(&self_).ok().and_then(|r| r.scheme.clone())
  }

  async fn set_scheme(&mut self, self_: Resource<WasiHttpOutgoingRequest>, scheme: Option<Scheme>) -> Result<(), ()> {
    if let Some(Scheme::Other(ref s)) = scheme
      && (s.is_empty() || !s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')))
    {
      return Err(());
    }
    self.wasi_table.get_mut(&self_).map_err(|_| ())?.scheme = scheme;
    Ok(())
  }

  async fn authority(&mut self, self_: Resource<WasiHttpOutgoingRequest>) -> Option<String> {
    self.wasi_table.get(&self_).ok().and_then(|r| r.authority.clone())
  }

  async fn set_authority(&mut self, self_: Resource<WasiHttpOutgoingRequest>, authority: Option<String>) -> Result<(), ()> {
    if let Some(ref a) = authority
      && (a.is_empty() || a.contains('@') || a.bytes().any(|b| b <= 0x20 || b == 0x7F || b == b'/' || b == b'?' || b == b'#'))
    {
      return Err(());
    }
    self.wasi_table.get_mut(&self_).map_err(|_| ())?.authority = authority;
    Ok(())
  }

  async fn headers(&mut self, self_: Resource<WasiHttpOutgoingRequest>) -> Resource<WasiHttpFields> {
    let h = self.wasi_table.get(&self_).map(|r| r.headers.share_mutable()).unwrap_or_else(|_| WasiHttpFields::new_mutable());
    self.wasi_table.push(h).unwrap_or_else(|_| Resource::new_own(0))
  }

  async fn drop(&mut self, rep: Resource<WasiHttpOutgoingRequest>) -> wasmtime::Result<()> {
    let _ = self.wasi_table.delete(rep)?;
    Ok(())
  }
}

impl wasi::http::types::HostRequestOptions for WasmStoreState {
  async fn new(&mut self) -> Resource<WasiHttpRequestOptions> {
    self.wasi_table.push(WasiHttpRequestOptions::default()).unwrap_or_else(|_| Resource::new_own(0))
  }

  async fn connect_timeout(&mut self, self_: Resource<WasiHttpRequestOptions>) -> Option<u64> {
    self.wasi_table.get(&self_).ok().and_then(|o| o.connect_timeout)
  }

  async fn set_connect_timeout(&mut self, self_: Resource<WasiHttpRequestOptions>, duration: Option<u64>) -> Result<(), ()> {
    self.wasi_table.get_mut(&self_).map_err(|_| ())?.connect_timeout = duration;
    Ok(())
  }

  async fn first_byte_timeout(&mut self, self_: Resource<WasiHttpRequestOptions>) -> Option<u64> {
    self.wasi_table.get(&self_).ok().and_then(|o| o.first_byte_timeout)
  }

  async fn set_first_byte_timeout(&mut self, self_: Resource<WasiHttpRequestOptions>, duration: Option<u64>) -> Result<(), ()> {
    self.wasi_table.get_mut(&self_).map_err(|_| ())?.first_byte_timeout = duration;
    Ok(())
  }

  async fn between_bytes_timeout(&mut self, self_: Resource<WasiHttpRequestOptions>) -> Option<u64> {
    self.wasi_table.get(&self_).ok().and_then(|o| o.between_bytes_timeout)
  }

  async fn set_between_bytes_timeout(&mut self, self_: Resource<WasiHttpRequestOptions>, duration: Option<u64>) -> Result<(), ()> {
    self.wasi_table.get_mut(&self_).map_err(|_| ())?.between_bytes_timeout = duration;
    Ok(())
  }

  async fn drop(&mut self, rep: Resource<WasiHttpRequestOptions>) -> wasmtime::Result<()> {
    let _ = self.wasi_table.delete(rep)?;
    Ok(())
  }
}

impl wasi::http::types::HostResponseOutparam for WasmStoreState {
  async fn set(&mut self, param: Resource<WasiHttpResponseOutparam>, response: Result<Resource<WasiHttpOutgoingResponse>, ErrorCode>) {
    let Ok(mut outparam) = self.wasi_table.delete(param) else {
      return;
    };
    let Some(tx) = outparam.tx.take() else {
      return;
    };
    match response {
      Ok(resp_res) => match self.wasi_table.delete(resp_res) {
        Ok(resp) => {
          let _ = tx.send(Ok(CapturedOutgoingResponse { status: resp.status_code, headers: resp.headers, body_buf: resp.body_buf }));
        }
        Err(_) => {
          let _ = tx.send(Err(ErrorCode::InternalError(Some("invalid outgoing-response handle".to_owned()))));
        }
      },
      Err(code) => {
        let _ = tx.send(Err(code));
      }
    }
  }

  async fn drop(&mut self, rep: Resource<WasiHttpResponseOutparam>) -> wasmtime::Result<()> {
    let _ = self.wasi_table.delete(rep)?;
    Ok(())
  }
}

impl wasi::http::types::HostIncomingResponse for WasmStoreState {
  async fn status(&mut self, self_: Resource<WasiHttpIncomingResponse>) -> u16 {
    self.wasi_table.get(&self_).map(|r| r.status).unwrap_or(500)
  }

  async fn headers(&mut self, self_: Resource<WasiHttpIncomingResponse>) -> Resource<WasiHttpFields> {
    let h = self.wasi_table.get(&self_).map(|r| r.headers.share_immutable()).unwrap_or_else(|_| WasiHttpFields::from_immutable_entries(Vec::new()));
    self.wasi_table.push(h).unwrap_or_else(|_| Resource::new_own(0))
  }

  async fn consume(&mut self, self_: Resource<WasiHttpIncomingResponse>) -> Result<Resource<WasiHttpIncomingBody>, ()> {
    let body = self.wasi_table.get_mut(&self_).map_err(|_| ())?.body.take().ok_or(())?;
    self.wasi_table.push(body).map_err(|_| ())
  }

  async fn drop(&mut self, rep: Resource<WasiHttpIncomingResponse>) -> wasmtime::Result<()> {
    let _ = self.wasi_table.delete(rep)?;
    Ok(())
  }
}

impl wasi::http::types::HostIncomingBody for WasmStoreState {
  async fn stream(&mut self, self_: Resource<WasiHttpIncomingBody>) -> Result<Resource<DynInputStream>, ()> {
    let data = self.wasi_table.get_mut(&self_).map_err(|_| ())?.data.take().ok_or(())?;
    let stream: DynInputStream = Box::new(BoundedWasiInputStream { data, offset: 0 });
    self.wasi_table.push(stream).map_err(|_| ())
  }

  async fn finish(&mut self, this: Resource<WasiHttpIncomingBody>) -> Resource<WasiHttpFutureTrailers> {
    let trailers = self.wasi_table.delete(this).ok().and_then(|b| b.trailers);
    self.wasi_table.push(WasiHttpFutureTrailers { trailers: Some(trailers), taken: false }).unwrap_or_else(|_| Resource::new_own(0))
  }

  async fn drop(&mut self, rep: Resource<WasiHttpIncomingBody>) -> wasmtime::Result<()> {
    let _ = self.wasi_table.delete(rep)?;
    Ok(())
  }
}

impl wasi::http::types::HostFutureTrailers for WasmStoreState {
  async fn subscribe(&mut self, self_: Resource<WasiHttpFutureTrailers>) -> Resource<DynPollable> {
    subscribe(&mut self.wasi_table, self_).unwrap_or_else(|_| Resource::new_own(0))
  }

  async fn get(&mut self, self_: Resource<WasiHttpFutureTrailers>) -> Option<Result<Result<Option<Resource<WasiHttpFields>>, ErrorCode>, ()>> {
    let fut = self.wasi_table.get_mut(&self_).ok()?;
    if fut.taken {
      return Some(Err(()));
    }
    fut.taken = true;
    let trailers = fut.trailers.take().flatten();
    match trailers {
      Some(f) => match self.wasi_table.push(f) {
        Ok(res) => Some(Ok(Ok(Some(res)))),
        Err(e) => Some(Ok(Err(ErrorCode::InternalError(Some(e.to_string()))))),
      },
      None => Some(Ok(Ok(None))),
    }
  }

  async fn drop(&mut self, rep: Resource<WasiHttpFutureTrailers>) -> wasmtime::Result<()> {
    let _ = self.wasi_table.delete(rep)?;
    Ok(())
  }
}

impl wasi::http::types::HostOutgoingResponse for WasmStoreState {
  async fn new(&mut self, headers: Resource<WasiHttpFields>) -> Resource<WasiHttpOutgoingResponse> {
    let fields = self.wasi_table.delete(headers).unwrap_or_else(|_| WasiHttpFields::new_mutable()).clone_mutable();
    let max_bytes = self.caller_context.max_payload_bytes();
    let resp = WasiHttpOutgoingResponse { status_code: 200, headers: fields, body_buf: BodyBuffer::new(max_bytes, true), body_taken: false };
    self.wasi_table.push(resp).unwrap_or_else(|_| Resource::new_own(0))
  }

  async fn status_code(&mut self, self_: Resource<WasiHttpOutgoingResponse>) -> u16 {
    self.wasi_table.get(&self_).map(|r| r.status_code).unwrap_or(200)
  }

  async fn set_status_code(&mut self, self_: Resource<WasiHttpOutgoingResponse>, status_code: u16) -> Result<(), ()> {
    if !(100..=599).contains(&status_code) {
      return Err(());
    }
    self.wasi_table.get_mut(&self_).map_err(|_| ())?.status_code = status_code;
    Ok(())
  }

  async fn headers(&mut self, self_: Resource<WasiHttpOutgoingResponse>) -> Resource<WasiHttpFields> {
    let h = self.wasi_table.get(&self_).map(|r| r.headers.share_mutable()).unwrap_or_else(|_| WasiHttpFields::new_mutable());
    self.wasi_table.push(h).unwrap_or_else(|_| Resource::new_own(0))
  }

  async fn body(&mut self, self_: Resource<WasiHttpOutgoingResponse>) -> Result<Resource<WasiHttpOutgoingBody>, ()> {
    let resp = self.wasi_table.get_mut(&self_).map_err(|_| ())?;
    if resp.body_taken {
      return Err(());
    }
    resp.body_taken = true;
    let buf = Arc::clone(&resp.body_buf);
    self.wasi_table.push(WasiHttpOutgoingBody { buf, stream_taken: false }).map_err(|_| ())
  }

  async fn drop(&mut self, rep: Resource<WasiHttpOutgoingResponse>) -> wasmtime::Result<()> {
    let _ = self.wasi_table.delete(rep)?;
    Ok(())
  }
}

impl wasi::http::types::HostOutgoingBody for WasmStoreState {
  async fn write(&mut self, self_: Resource<WasiHttpOutgoingBody>) -> Result<Resource<DynOutputStream>, ()> {
    let body = self.wasi_table.get_mut(&self_).map_err(|_| ())?;
    if body.stream_taken {
      return Err(());
    }
    body.stream_taken = true;
    let stream: DynOutputStream = Box::new(BoundedWasiOutputStream { buf: Arc::clone(&body.buf) });
    self.wasi_table.push(stream).map_err(|_| ())
  }

  async fn finish(&mut self, this: Resource<WasiHttpOutgoingBody>, trailers: Option<Resource<WasiHttpFields>>) -> Result<(), ErrorCode> {
    let body = self.wasi_table.delete(this).map_err(|e| ErrorCode::InternalError(Some(e.to_string())))?;
    let trailer_entries = match trailers {
      Some(t) => Some(self.wasi_table.delete(t).map_err(|e| ErrorCode::InternalError(Some(e.to_string())))?.snapshot()),
      None => None,
    };
    let mut g = lock(&body.buf);
    g.finished = true;
    g.trailers = trailer_entries;
    let overflowed = g.overflowed;
    let is_response = g.is_response;
    let max_bytes = g.max_bytes as u64;
    let notify = Arc::clone(&g.notify);
    drop(g);
    notify.notify_waiters();
    if overflowed {
      return Err(if is_response { ErrorCode::HttpResponseBodySize(Some(max_bytes)) } else { ErrorCode::HttpRequestBodySize(Some(max_bytes)) });
    }
    Ok(())
  }

  async fn drop(&mut self, rep: Resource<WasiHttpOutgoingBody>) -> wasmtime::Result<()> {
    if let Ok(body) = self.wasi_table.delete(rep) {
      let notify = {
        let mut g = lock(&body.buf);
        g.finished = true;
        Arc::clone(&g.notify)
      };
      notify.notify_waiters();
    }
    Ok(())
  }
}

impl wasi::http::types::HostFutureIncomingResponse for WasmStoreState {
  async fn subscribe(&mut self, self_: Resource<WasiHttpFutureIncomingResponse>) -> Resource<DynPollable> {
    subscribe(&mut self.wasi_table, self_).unwrap_or_else(|_| Resource::new_own(0))
  }

  async fn get(&mut self, self_: Resource<WasiHttpFutureIncomingResponse>) -> Option<Result<Result<Resource<WasiHttpIncomingResponse>, ErrorCode>, ()>> {
    let ready_opt = {
      let fut = self.wasi_table.get_mut(&self_).ok()?;
      if fut.taken {
        return Some(Err(()));
      }
      if fut.ready_result.is_none()
        && let Some(ref mut rx) = fut.rx
      {
        match rx.try_recv() {
          Ok(res) => {
            fut.ready_result = Some(res);
            fut.rx = None;
          }
          Err(oneshot::error::TryRecvError::Empty) => return None,
          Err(oneshot::error::TryRecvError::Closed) => {
            fut.ready_result = Some(Err(ErrorCode::HttpResponseIncomplete));
            fut.rx = None;
          }
        }
      }
      let res = fut.ready_result.take()?;
      fut.taken = true;
      res
    };
    match ready_opt {
      Ok(resp) => {
        let incoming =
          WasiHttpIncomingResponse { status: resp.status, headers: WasiHttpFields::from_immutable_entries(resp.headers), body: Some(WasiHttpIncomingBody { data: Some(resp.body), trailers: None }) };
        match self.wasi_table.push(incoming) {
          Ok(res) => Some(Ok(Ok(res))),
          Err(e) => Some(Ok(Err(ErrorCode::InternalError(Some(e.to_string()))))),
        }
      }
      Err(code) => Some(Ok(Err(code))),
    }
  }

  async fn drop(&mut self, rep: Resource<WasiHttpFutureIncomingResponse>) -> wasmtime::Result<()> {
    let _ = self.wasi_table.delete(rep)?;
    Ok(())
  }
}

impl wasi::http::outgoing_handler::Host for WasmStoreState {
  async fn handle(&mut self, request: Resource<WasiHttpOutgoingRequest>, options: Option<Resource<WasiHttpRequestOptions>>) -> Result<Resource<WasiHttpFutureIncomingResponse>, ErrorCode> {
    let req = self.wasi_table.delete(request).map_err(|e| ErrorCode::InternalError(Some(e.to_string())))?;
    let opts = match options {
      Some(o) => self.wasi_table.delete(o).map_err(|e| ErrorCode::InternalError(Some(e.to_string())))?,
      None => WasiHttpRequestOptions::default(),
    };
    let scheme_str = match req.scheme {
      Some(Scheme::Http) => "http",
      Some(Scheme::Https) => "https",
      _ => return Err(ErrorCode::HttpRequestUriInvalid),
    };
    let authority = req.authority.as_deref().filter(|a| !a.is_empty()).ok_or(ErrorCode::HttpRequestUriInvalid)?;
    let path_and_query = req.path_with_query.as_deref().unwrap_or("/");
    let url_str = format!("{scheme_str}://{authority}{path_and_query}");
    let parsed = Url::parse(&url_str).map_err(|_| ErrorCode::HttpRequestUriInvalid)?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
      return Err(ErrorCode::HttpRequestUriInvalid);
    }

    // Enforce Cordis OutboundHostMatcher allowlist & capability ceiling before opening any socket.
    self.caller_context.check_outbound_host(&parsed).map_err(|_| ErrorCode::HttpRequestDenied)?;

    // Enforce loopback guard before opening any socket.
    if !self.wasi_http.allow_loopback && parsed.host_str().is_some_and(is_loopback_host) {
      return Err(ErrorCode::HttpRequestDenied);
    }

    let method = method_to_string(&req.method)?;
    let host_cap_ms = self.caller_context.max_outbound_http_timeout_ms().max(1);
    let req_timeout_ns = opts.first_byte_timeout.or(opts.connect_timeout).or(opts.between_bytes_timeout);
    let timeout_ms = req_timeout_ns.map(|ns| (ns / 1_000_000).max(1)).unwrap_or(10_000).clamp(1, host_cap_ms);

    let mut cfg = RequestConfig::new()
      .method(method)
      .redirect(if self.wasi_http.max_redirects > 0 { RedirectMode::Follow } else { RedirectMode::Manual })
      .block_private_ips(self.wasi_http.block_private_ips)
      .allow_loopback(self.wasi_http.allow_loopback)
      .timeout(timeout_ms);

    for (k, v) in req.headers.snapshot() {
      let Ok(v_str) = String::from_utf8(v) else {
        return Err(ErrorCode::HttpProtocolError);
      };
      if !is_valid_http_field_value(&v_str) {
        return Err(ErrorCode::HttpProtocolError);
      }
      cfg.config.headers.push_append(k, v_str);
    }

    let redirect_caller = Arc::clone(&self.caller_context);
    let max_redirects = self.wasi_http.max_redirects;
    cfg.on_redirect = Some(Arc::new(move |hop| {
      let rc = Arc::clone(&redirect_caller);
      Box::pin(async move {
        if hop.hop > max_redirects {
          return Err(HttpError::config_error(format!("redirect limit exceeded ({max_redirects})")));
        }
        rc.check_outbound_host(&hop.to).map_err(HttpError::config_error)?;
        Ok(RedirectAction::default())
      })
    }));

    let http_client = self.wasi_http.resolve_client(&self.ctx, &self.root_ctx)?;
    let body_buf = req.body_buf;
    let body_taken = req.body_taken;
    let max_resp_bytes = self.caller_context.max_payload_bytes();
    let (tx, rx) = oneshot::channel();

    tokio::spawn(async move {
      let req_body_bytes = if body_taken {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
        loop {
          let (done, overflowed, notify, data) = {
            let g = lock(&body_buf);
            if g.finished { (true, g.overflowed, Arc::clone(&g.notify), Some(g.data.clone())) } else { (false, g.overflowed, Arc::clone(&g.notify), None) }
          };
          if done {
            if overflowed {
              let _ = tx.send(Err(ErrorCode::HttpRequestBodySize(None)));
              return;
            }
            break data.unwrap_or_default();
          }
          if tokio::time::timeout_at(deadline, notify.notified()).await.is_err() {
            let _ = tx.send(Err(ErrorCode::ConnectionWriteTimeout));
            return;
          }
        }
      } else {
        Vec::new()
      };

      if !req_body_bytes.is_empty() {
        cfg.body = RequestBody::from(req_body_bytes);
      }

      let resp = match http_client.request(&url_str, cfg).await {
        Ok(r) => r,
        Err(e) => {
          let _ = tx.send(Err(map_http_error(&e)));
          return;
        }
      };
      let status = resp.status;
      let headers: Vec<(String, Vec<u8>)> = resp.headers.iter().map(|(k, v)| (k.to_owned(), v.as_bytes().to_vec())).collect();
      let body = match resp.bytes().await {
        Ok(b) => {
          if b.len() > max_resp_bytes {
            let _ = tx.send(Err(ErrorCode::HttpResponseBodySize(Some(max_resp_bytes as u64))));
            return;
          }
          b
        }
        Err(e) => {
          let _ = tx.send(Err(map_http_error(&e)));
          return;
        }
      };
      let _ = tx.send(Ok(IncomingResponseData { status, headers, body }));
    });

    self.wasi_table.push(WasiHttpFutureIncomingResponse { rx: Some(rx), ready_result: None, taken: false }).map_err(|e| ErrorCode::InternalError(Some(e.to_string())))
  }
}
