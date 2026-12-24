use super::WasmStoreState;
use cordis_core::lock::lock;
use cordis_http::{BoxByteStream, Bytes, Http, HttpConfig, HttpError, RedirectAction, RedirectMode, RequestBody, RequestConfig, ResponseBody, is_valid_http_field_value, is_valid_http_token};
use futures_util::{StreamExt, stream};
use std::borrow::Cow;
use std::collections::HashMap;
use std::future::Future;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, oneshot};
use url::Url;
use wasmtime::component::{HasSelf, Linker, Resource};
use wasmtime_wasi::p2::{DynInputStream, DynOutputStream, DynPollable, InputStream, OutputStream, Pollable, StreamError, StreamResult, subscribe};

const MAX_WASI_HTTP_HEADERS: usize = 256;
const MAX_WASI_HTTP_HEADER_NAME_BYTES: usize = 256;
const MAX_WASI_HTTP_HEADER_VALUE_BYTES: usize = 8 * 1024;
const MAX_WASI_HTTP_TOTAL_HEADER_BYTES: usize = 64 * 1024;
const MAX_WASI_HTTP_METHOD_BYTES: usize = 32;
const WASI_HTTP_WRITE_CHUNK_LIMIT: usize = 64 * 1024;
const DEFAULT_WASI_HTTP_TIMEOUT_MS: u64 = 10_000;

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
  imports: { default: async | trappable },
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

type IsolatedHttpClientSlot = Arc<Mutex<Option<(cordis_core::Context, Arc<Http>)>>>;

#[derive(Clone)]
pub(super) struct WasiHttpHostState {
  http_client: IsolatedHttpClientSlot,
  outbound_semaphore: Arc<Semaphore>,
  pub(super) allow_loopback: bool,
  pub(super) block_private_ips: bool,
  pub(super) max_redirects: usize,
}

impl WasiHttpHostState {
  pub(super) fn new() -> Self {
    Self {
      http_client: Arc::new(Mutex::new(None)),
      outbound_semaphore: Arc::new(Semaphore::new(crate::limits::DEFAULT_MAX_OPEN_HTTP_STREAMS)),
      allow_loopback: false,
      block_private_ips: true,
      max_redirects: 5,
    }
  }

  pub(super) fn for_plugin(&self, max_open_streams: usize) -> Self {
    Self {
      http_client: Arc::clone(&self.http_client),
      outbound_semaphore: Arc::new(Semaphore::new(max_open_streams.max(1))),
      allow_loopback: self.allow_loopback,
      block_private_ips: self.block_private_ips,
      max_redirects: self.max_redirects,
    }
  }

  /// Resolves an isolated outbound HTTP client that NEVER inherits host
  /// `std:http` credentials, cookies, proxy auth, interceptors, or mTLS identities.
  fn resolve_isolated_client(&self) -> Result<Arc<Http>, ErrorCode> {
    let mut g = lock(&self.http_client);
    if let Some((_, ref c)) = *g {
      return Ok(Arc::clone(c));
    }
    let isolated_ctx = cordis_core::Context::new();
    let created = Arc::new(Http::register(&isolated_ctx, HttpConfig::default()).map_err(|_| ErrorCode::InternalError(None))?);
    *g = Some((isolated_ctx, Arc::clone(&created)));
    Ok(created)
  }
}

#[derive(Default)]
pub(super) struct WasiHttpTaskTracker {
  tasks: Vec<tokio::task::AbortHandle>,
}

impl WasiHttpTaskTracker {
  fn register(&mut self, handle: tokio::task::AbortHandle) {
    self.tasks.retain(|h| !h.is_finished());
    self.tasks.push(handle);
  }

  pub(super) fn abort_all(&mut self) {
    for handle in self.tasks.drain(..) {
      handle.abort();
    }
  }
}

impl Drop for WasiHttpTaskTracker {
  fn drop(&mut self) {
    self.abort_all();
  }
}

#[derive(Default)]
struct FieldsInner {
  entries: HashMap<String, Vec<Bytes>>,
  entry_count: usize,
  total_bytes: usize,
}

#[inline]
fn lower_key(name: &str) -> Cow<'_, str> {
  if name.bytes().any(|b| b.is_ascii_uppercase()) { Cow::Owned(name.to_ascii_lowercase()) } else { Cow::Borrowed(name) }
}

#[inline]
fn is_forbidden_header(name: &str) -> bool {
  name.eq_ignore_ascii_case("host")
    || name.eq_ignore_ascii_case("connection")
    || name.eq_ignore_ascii_case("keep-alive")
    || name.eq_ignore_ascii_case("proxy-connection")
    || name.eq_ignore_ascii_case("transfer-encoding")
    || name.eq_ignore_ascii_case("upgrade")
    || name.eq_ignore_ascii_case("te")
    || name.eq_ignore_ascii_case("proxy-authenticate")
    || name.eq_ignore_ascii_case("proxy-authorization")
    || name.eq_ignore_ascii_case("trailer")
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
      if out.entry_count >= MAX_WASI_HTTP_HEADERS {
        break;
      }
      let add = k.len().saturating_add(v.len());
      if out.total_bytes.saturating_add(add) > MAX_WASI_HTTP_TOTAL_HEADER_BYTES {
        break;
      }
      let key = lower_key(&k).into_owned();
      out.total_bytes = out.total_bytes.saturating_add(add);
      out.entry_count += 1;
      out.entries.entry(key).or_default().push(Bytes::from(v));
    }
    out
  }

  fn append(&mut self, name: String, value: Vec<u8>) -> Result<(), HeaderError> {
    validate_header_name(&name)?;
    validate_header_value(&value)?;
    if self.entry_count >= MAX_WASI_HTTP_HEADERS {
      return Err(HeaderError::Other(format!("header count exceeds limit ({MAX_WASI_HTTP_HEADERS})")));
    }
    let add = name.len().saturating_add(value.len());
    let next_total = self.total_bytes.checked_add(add).ok_or_else(|| HeaderError::Other("header section size overflow".to_owned()))?;
    if next_total > MAX_WASI_HTTP_TOTAL_HEADER_BYTES {
      return Err(HeaderError::Other(format!("header section exceeds limit ({MAX_WASI_HTTP_TOTAL_HEADER_BYTES} bytes)")));
    }
    let key = lower_key(&name).into_owned();
    self.total_bytes = next_total;
    self.entry_count += 1;
    self.entries.entry(key).or_default().push(Bytes::from(value));
    Ok(())
  }

  fn set(&mut self, name: String, values: Vec<Vec<u8>>) -> Result<(), HeaderError> {
    validate_header_name(&name)?;
    for v in &values {
      validate_header_value(v)?;
    }
    let key = lower_key(&name).into_owned();
    let (removed_count, removed_bytes) = self.entries.get(&key).map_or((0, 0), |vs| {
      let bytes = vs.iter().fold(0usize, |acc, v| acc.saturating_add(key.len().saturating_add(v.len())));
      (vs.len(), bytes)
    });
    let added_bytes = values.iter().try_fold(0usize, |acc, v| acc.checked_add(key.len().saturating_add(v.len()))).ok_or_else(|| HeaderError::Other("header section size overflow".to_owned()))?;
    let next_count = self.entry_count.saturating_sub(removed_count).saturating_add(values.len());
    if next_count > MAX_WASI_HTTP_HEADERS {
      return Err(HeaderError::Other(format!("header count exceeds limit ({MAX_WASI_HTTP_HEADERS})")));
    }
    let next_total = self.total_bytes.saturating_sub(removed_bytes).saturating_add(added_bytes);
    if next_total > MAX_WASI_HTTP_TOTAL_HEADER_BYTES {
      return Err(HeaderError::Other(format!("header section exceeds limit ({MAX_WASI_HTTP_TOTAL_HEADER_BYTES} bytes)")));
    }
    if values.is_empty() {
      self.entries.remove(&key);
    } else {
      self.entries.insert(key, values.into_iter().map(Bytes::from).collect());
    }
    self.entry_count = next_count;
    self.total_bytes = next_total;
    Ok(())
  }

  fn delete(&mut self, name: &str) -> Result<(), HeaderError> {
    validate_header_name(name)?;
    let key = lower_key(name);
    if let Some(removed) = self.entries.remove(key.as_ref()) {
      let removed_bytes = removed.iter().fold(0usize, |acc, v| acc.saturating_add(key.len().saturating_add(v.len())));
      self.entry_count = self.entry_count.saturating_sub(removed.len());
      self.total_bytes = self.total_bytes.saturating_sub(removed_bytes);
    }
    Ok(())
  }

  fn get(&self, name: &str) -> Vec<Vec<u8>> {
    let key = lower_key(name);
    self.entries.get(key.as_ref()).map_or_else(Vec::new, |vs| vs.iter().map(|b| b.to_vec()).collect())
  }

  fn has(&self, name: &str) -> bool {
    let key = lower_key(name);
    self.entries.get(key.as_ref()).is_some_and(|vs| !vs.is_empty())
  }

  fn snapshot(&self) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::with_capacity(self.entry_count);
    for (k, vs) in &self.entries {
      for v in vs {
        out.push((k.clone(), v.to_vec()));
      }
    }
    out
  }

  fn snapshot_bytes(&self) -> Vec<(String, Bytes)> {
    let mut out = Vec::with_capacity(self.entry_count);
    for (k, vs) in &self.entries {
      for v in vs {
        out.push((k.clone(), v.clone()));
      }
    }
    out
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
    Self { inner: Arc::new(Mutex::new(FieldsInner { entries: g.entries.clone(), entry_count: g.entry_count, total_bytes: g.total_bytes })), mutable: true }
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

  fn snapshot_bytes(&self) -> Vec<(String, Bytes)> {
    lock(&self.inner).snapshot_bytes()
  }
}

struct ResponseBodyBuffer {
  data: Vec<u8>,
  max_bytes: usize,
  finished: bool,
  aborted: bool,
  overflowed: bool,
  trailers: Option<Vec<(String, Vec<u8>)>>,
}

impl ResponseBodyBuffer {
  fn new(max_bytes: usize) -> Arc<Mutex<Self>> {
    Arc::new(Mutex::new(Self { data: Vec::new(), max_bytes, finished: false, aborted: false, overflowed: false, trailers: None }))
  }
}

struct RequestBodyChannel {
  tx: Option<mpsc::UnboundedSender<Result<Bytes, HttpError>>>,
  bytes_written: usize,
  max_bytes: usize,
  finished: bool,
  aborted: bool,
  overflowed: bool,
}

impl RequestBodyChannel {
  fn new(max_bytes: usize) -> (Arc<Mutex<Self>>, mpsc::UnboundedReceiver<Result<Bytes, HttpError>>) {
    let (tx, rx) = mpsc::unbounded_channel();
    let chan = Arc::new(Mutex::new(Self { tx: Some(tx), bytes_written: 0, max_bytes, finished: false, aborted: false, overflowed: false }));
    (chan, rx)
  }
}

#[derive(Clone)]
enum OutgoingBodySink {
  Response(Arc<Mutex<ResponseBodyBuffer>>),
  Request(Arc<Mutex<RequestBodyChannel>>),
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

struct StreamingBodyInner {
  stream: BoxByteStream,
  cancel_body: ResponseBody,
  max_bytes: usize,
  between_bytes_timeout: Duration,
  _permit: OwnedSemaphorePermit,
}

impl Drop for StreamingBodyInner {
  fn drop(&mut self) {
    self.cancel_body.cancel();
  }
}

struct StreamingWasiInputStream {
  inner: StreamingBodyInner,
  pending: Bytes,
  bytes_read: usize,
  eof: bool,
  failed: bool,
}

impl Pollable for StreamingWasiInputStream {
  fn ready<'life0, 'async_trait>(&'life0 mut self) -> Pin<Box<dyn Future<Output = ()> + Send + 'async_trait>>
  where
    'life0: 'async_trait,
    Self: 'async_trait,
  {
    Box::pin(async move {
      if !self.pending.is_empty() || self.eof || self.failed {
        return;
      }
      loop {
        match tokio::time::timeout(self.inner.between_bytes_timeout, self.inner.stream.next()).await {
          Ok(Some(Ok(chunk))) => {
            if chunk.is_empty() {
              continue;
            }
            let Some(next) = self.bytes_read.checked_add(chunk.len()) else {
              self.failed = true;
              self.inner.cancel_body.cancel();
              return;
            };
            if next > self.inner.max_bytes {
              self.failed = true;
              self.inner.cancel_body.cancel();
              return;
            }
            self.bytes_read = next;
            self.pending = chunk;
            return;
          }
          Ok(None) => {
            self.eof = true;
            return;
          }
          Ok(Some(Err(_))) | Err(_) => {
            self.failed = true;
            self.inner.cancel_body.cancel();
            return;
          }
        }
      }
    })
  }
}

impl InputStream for StreamingWasiInputStream {
  fn read(&mut self, size: usize) -> StreamResult<Bytes> {
    if self.failed {
      return Err(StreamError::LastOperationFailed(wasmtime::Error::msg("HTTP response body stream failed")));
    }
    if !self.pending.is_empty() {
      let take = size.min(self.pending.len());
      return Ok(self.pending.split_to(take));
    }
    if self.eof {
      return Err(StreamError::Closed);
    }
    Ok(Bytes::new())
  }
}

struct BoundedWasiOutputStream {
  sink: OutgoingBodySink,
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
    match &self.sink {
      OutgoingBodySink::Response(buf) => {
        let mut g = lock(buf);
        if g.finished || g.aborted {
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
      OutgoingBodySink::Request(chan) => {
        let mut g = lock(chan);
        if g.finished || g.aborted {
          return Err(StreamError::Closed);
        }
        if g.overflowed {
          return Err(StreamError::LastOperationFailed(wasmtime::Error::msg("HTTP body size limit exceeded")));
        }
        let Some(next) = g.bytes_written.checked_add(bytes.len()) else {
          g.overflowed = true;
          return Err(StreamError::LastOperationFailed(wasmtime::Error::msg("HTTP body size limit exceeded")));
        };
        if next > g.max_bytes {
          g.overflowed = true;
          return Err(StreamError::LastOperationFailed(wasmtime::Error::msg(format!("HTTP body ({next} bytes) exceeds maximum allowed ({} bytes)", g.max_bytes))));
        }
        g.bytes_written = next;
        if !bytes.is_empty()
          && let Some(ref tx) = g.tx
          && tx.send(Ok(bytes)).is_err()
        {
          return Err(StreamError::Closed);
        }
        Ok(())
      }
    }
  }

  fn flush(&mut self) -> StreamResult<()> {
    match &self.sink {
      OutgoingBodySink::Response(buf) => {
        let g = lock(buf);
        if g.finished || g.aborted {
          return Err(StreamError::Closed);
        }
        if g.overflowed {
          return Err(StreamError::LastOperationFailed(wasmtime::Error::msg("HTTP body size limit exceeded")));
        }
        Ok(())
      }
      OutgoingBodySink::Request(chan) => {
        let g = lock(chan);
        if g.finished || g.aborted {
          return Err(StreamError::Closed);
        }
        if g.overflowed {
          return Err(StreamError::LastOperationFailed(wasmtime::Error::msg("HTTP body size limit exceeded")));
        }
        Ok(())
      }
    }
  }

  fn check_write(&mut self) -> StreamResult<usize> {
    match &self.sink {
      OutgoingBodySink::Response(buf) => {
        let g = lock(buf);
        if g.finished || g.aborted {
          return Err(StreamError::Closed);
        }
        if g.overflowed {
          return Err(StreamError::LastOperationFailed(wasmtime::Error::msg("HTTP body size limit exceeded")));
        }
        Ok(WASI_HTTP_WRITE_CHUNK_LIMIT)
      }
      OutgoingBodySink::Request(chan) => {
        let g = lock(chan);
        if g.finished || g.aborted {
          return Err(StreamError::Closed);
        }
        if g.overflowed {
          return Err(StreamError::LastOperationFailed(wasmtime::Error::msg("HTTP body size limit exceeded")));
        }
        Ok(WASI_HTTP_WRITE_CHUNK_LIMIT)
      }
    }
  }
}

enum IncomingBodySource {
  Buffered(Bytes),
  Streaming(StreamingBodyInner),
}

pub struct WasiHttpIncomingBody {
  source: Option<IncomingBodySource>,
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
  sink: OutgoingBodySink,
  stream_taken: bool,
  finished: bool,
}

impl Drop for WasiHttpOutgoingBody {
  fn drop(&mut self) {
    if self.finished {
      return;
    }
    match &self.sink {
      OutgoingBodySink::Response(buf) => {
        let mut g = lock(buf);
        if !g.finished {
          g.aborted = true;
        }
      }
      OutgoingBodySink::Request(chan) => {
        let mut g = lock(chan);
        if !g.finished {
          g.aborted = true;
          if let Some(tx) = g.tx.take() {
            let _ = tx.send(Err(HttpError::config_error("outgoing request body dropped before finish")));
          }
        }
      }
    }
  }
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
  body_channel: Arc<Mutex<RequestBodyChannel>>,
  body_rx: Option<mpsc::UnboundedReceiver<Result<Bytes, HttpError>>>,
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
  body_buf: Arc<Mutex<ResponseBodyBuffer>>,
  body_taken: bool,
}

pub struct WasiHttpOutgoingResponse {
  status_code: u16,
  headers: WasiHttpFields,
  body_buf: Arc<Mutex<ResponseBodyBuffer>>,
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
  body: StreamingBodyInner,
}

pub struct WasiHttpIncomingResponse {
  status: u16,
  headers: WasiHttpFields,
  body: Option<WasiHttpIncomingBody>,
}

pub struct WasiHttpFutureIncomingResponse {
  rx: Option<oneshot::Receiver<Result<IncomingResponseData, ErrorCode>>>,
  ready_result: Option<Result<IncomingResponseData, ErrorCode>>,
  abort_handle: Option<tokio::task::AbortHandle>,
  taken: bool,
}

impl Drop for WasiHttpFutureIncomingResponse {
  fn drop(&mut self) {
    if !self.taken
      && let Some(handle) = self.abort_handle.take()
    {
      handle.abort();
    }
  }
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
      // Cancel-safe: borrow `self.rx` in place rather than `.take()`, so dropping
      // this future during `wasi:io/poll` never loses the pending HTTP response.
      if let Some(rx) = self.rx.as_mut() {
        let res = match rx.await {
          Ok(res) => res,
          Err(_) => Err(ErrorCode::HttpResponseIncomplete),
        };
        self.rx = None;
        self.abort_handle = None;
        self.ready_result = Some(res);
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
    Method::Options => "OPTIONS".to_owned(),
    Method::Patch => "PATCH".to_owned(),
    Method::Connect | Method::Trace => return Err(ErrorCode::HttpRequestMethodInvalid),
    Method::Other(s) => {
      if s.len() > MAX_WASI_HTTP_METHOD_BYTES || !is_valid_http_token(s) || s.eq_ignore_ascii_case("CONNECT") || s.eq_ignore_ascii_case("TRACE") {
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
  } else if lower.contains("certificate") {
    ErrorCode::TlsCertificateError
  } else if lower.contains("tls") {
    ErrorCode::TlsProtocolError
  } else if lower.contains("redirect") {
    ErrorCode::LoopDetected
  } else if lower.contains("max_body_bytes") || (lower.contains("body") && lower.contains("exceed")) {
    ErrorCode::HttpResponseBodySize(None)
  } else if lower.contains("dropped before finish") {
    ErrorCode::HttpProtocolError
  } else {
    // Sanitize internal host error details before returning to guest.
    ErrorCode::InternalError(None)
  }
}

fn is_private_v4(v4: Ipv4Addr) -> bool {
  let [a, b, ..] = v4.octets();
  v4.is_private()
    || v4.is_link_local()
    || v4.is_broadcast()
    || v4.is_documentation()
    || v4.is_multicast()
    || v4.is_unspecified()
    || (a == 100 && (64..=127).contains(&b))
    || (a == 192 && b == 0)
    || (a == 198 && (b == 18 || b == 19))
    || a >= 240
}

fn is_private_v6(v6: Ipv6Addr) -> bool {
  let seg0 = v6.segments()[0];
  v6.is_unspecified() || v6.is_multicast() || (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
}

fn is_blocked_ip_for_policy(ip: IpAddr, allow_loopback: bool, block_private_ips: bool) -> bool {
  match ip {
    IpAddr::V4(v4) => {
      if v4.is_loopback() {
        return !allow_loopback;
      }
      if v4.is_unspecified() {
        return true;
      }
      block_private_ips && is_private_v4(v4)
    }
    IpAddr::V6(v6) => {
      if let Some(v4) = v6.to_ipv4_mapped() {
        return is_blocked_ip_for_policy(IpAddr::V4(v4), allow_loopback, block_private_ips);
      }
      if v6.is_loopback() {
        return !allow_loopback;
      }
      if v6.is_unspecified() {
        return true;
      }
      block_private_ips && is_private_v6(v6)
    }
  }
}

pub(crate) fn is_blocked_host_for_policy(host: &str, allow_loopback: bool, block_private_ips: bool) -> bool {
  let trimmed = host.trim_start_matches('[').trim_end_matches(']').trim_end_matches('.');
  if trimmed.is_empty() {
    return true;
  }
  if let Ok(ip) = trimmed.parse::<IpAddr>() {
    return is_blocked_ip_for_policy(ip, allow_loopback, block_private_ips);
  }
  if trimmed.eq_ignore_ascii_case("localhost") || trimmed.to_ascii_lowercase().ends_with(".localhost") {
    return !allow_loopback;
  }
  if block_private_ips {
    let lower = trimmed.to_ascii_lowercase();
    if lower == "metadata.google.internal" || lower.ends_with(".internal") || lower.ends_with(".local") {
      return true;
    }
  }
  false
}

fn check_target_url_policy(url: &Url, caller: &super::rpc::WasmRpcCallerContext, allow_loopback: bool, block_private_ips: bool) -> Result<(), ErrorCode> {
  if url.scheme() != "http" && url.scheme() != "https" {
    return Err(ErrorCode::HttpRequestUriInvalid);
  }
  if !url.username().is_empty() || url.password().is_some() {
    return Err(ErrorCode::HttpRequestUriInvalid);
  }
  caller.check_outbound_host(url).map_err(|_| ErrorCode::HttpRequestDenied)?;
  let host = url.host_str().ok_or(ErrorCode::HttpRequestUriInvalid)?;
  if is_blocked_host_for_policy(host, allow_loopback, block_private_ips) {
    return Err(ErrorCode::HttpRequestDenied);
  }
  Ok(())
}

pub(super) type IncomingRequestHandles = (Resource<WasiHttpIncomingRequest>, Resource<WasiHttpResponseOutparam>, oneshot::Receiver<Result<CapturedOutgoingResponse, ErrorCode>>);

pub(super) fn push_incoming_request_and_outparam(state: &mut WasmStoreState, req: WasiHttpIncomingRequestData) -> Result<IncomingRequestHandles, wasmtime::Error> {
  let incoming = WasiHttpIncomingRequest {
    method: method_from_str(&req.method),
    path_with_query: req.path_with_query,
    scheme: req.scheme.as_deref().map(scheme_from_str),
    authority: req.authority,
    headers: WasiHttpFields::from_immutable_entries(req.headers),
    body: Some(WasiHttpIncomingBody { source: Some(IncomingBodySource::Buffered(Bytes::from(req.body))), trailers: None }),
  };
  let (tx, rx) = oneshot::channel();
  let outparam = WasiHttpResponseOutparam { tx: Some(tx) };
  let req_res = state.wasi_table.push(incoming)?;
  let out_res = state.wasi_table.push(outparam)?;
  Ok((req_res, out_res, rx))
}

pub(super) fn finalize_captured_response(captured: CapturedOutgoingResponse) -> Result<WasiHttpOutgoingResponseData, String> {
  let headers = captured.headers.snapshot();
  let mut g = lock(&captured.body_buf);
  if g.overflowed {
    return Err(format!("wasi:http response body exceeded maximum allowed ({} bytes)", g.max_bytes));
  }
  if g.aborted || (captured.body_taken && !g.finished) {
    return Err("wasi:http response body dropped before finish (http-response-incomplete)".to_owned());
  }
  Ok(WasiHttpOutgoingResponseData { status: captured.status, headers, body: std::mem::take(&mut g.data), trailers: g.trailers.take() })
}

pub(super) fn add_to_linker(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  wasi::http::types::add_to_linker::<WasmStoreState, HasSelf<WasmStoreState>>(linker, |s| s)?;
  wasi::http::outgoing_handler::add_to_linker::<WasmStoreState, HasSelf<WasmStoreState>>(linker, |s| s)?;
  Ok(())
}

impl wasi::http::types::Host for WasmStoreState {
  async fn http_error_code(&mut self, _err: Resource<wasmtime_wasi::p2::IoError>) -> wasmtime::Result<Option<ErrorCode>> {
    Ok(None)
  }
}

impl wasi::http::types::HostFields for WasmStoreState {
  async fn new(&mut self) -> wasmtime::Result<Resource<WasiHttpFields>> {
    Ok(self.wasi_table.push(WasiHttpFields::new_mutable())?)
  }

  async fn from_list(&mut self, entries: Vec<(String, Vec<u8>)>) -> wasmtime::Result<Result<Resource<WasiHttpFields>, HeaderError>> {
    let fields = WasiHttpFields::new_mutable();
    {
      let mut g = lock(&fields.inner);
      for (k, v) in entries {
        if let Err(e) = g.append(k, v) {
          return Ok(Err(e));
        }
      }
    }
    Ok(Ok(self.wasi_table.push(fields)?))
  }

  async fn get(&mut self, self_: Resource<WasiHttpFields>, name: String) -> wasmtime::Result<Vec<Vec<u8>>> {
    let f = self.wasi_table.get(&self_)?;
    Ok(lock(&f.inner).get(&name))
  }

  async fn has(&mut self, self_: Resource<WasiHttpFields>, name: String) -> wasmtime::Result<bool> {
    let f = self.wasi_table.get(&self_)?;
    Ok(lock(&f.inner).has(&name))
  }

  async fn set(&mut self, self_: Resource<WasiHttpFields>, name: String, value: Vec<Vec<u8>>) -> wasmtime::Result<Result<(), HeaderError>> {
    let f = self.wasi_table.get(&self_)?;
    if !f.mutable {
      return Ok(Err(HeaderError::Immutable));
    }
    Ok(lock(&f.inner).set(name, value))
  }

  async fn delete(&mut self, self_: Resource<WasiHttpFields>, name: String) -> wasmtime::Result<Result<(), HeaderError>> {
    let f = self.wasi_table.get(&self_)?;
    if !f.mutable {
      return Ok(Err(HeaderError::Immutable));
    }
    Ok(lock(&f.inner).delete(&name))
  }

  async fn append(&mut self, self_: Resource<WasiHttpFields>, name: String, value: Vec<u8>) -> wasmtime::Result<Result<(), HeaderError>> {
    let f = self.wasi_table.get(&self_)?;
    if !f.mutable {
      return Ok(Err(HeaderError::Immutable));
    }
    Ok(lock(&f.inner).append(name, value))
  }

  async fn entries(&mut self, self_: Resource<WasiHttpFields>) -> wasmtime::Result<Vec<(String, Vec<u8>)>> {
    let f = self.wasi_table.get(&self_)?;
    Ok(f.snapshot())
  }

  async fn clone(&mut self, self_: Resource<WasiHttpFields>) -> wasmtime::Result<Resource<WasiHttpFields>> {
    let cloned = self.wasi_table.get(&self_)?.clone_mutable();
    Ok(self.wasi_table.push(cloned)?)
  }

  async fn drop(&mut self, rep: Resource<WasiHttpFields>) -> wasmtime::Result<()> {
    let _ = self.wasi_table.delete(rep)?;
    Ok(())
  }
}

impl wasi::http::types::HostIncomingRequest for WasmStoreState {
  async fn method(&mut self, self_: Resource<WasiHttpIncomingRequest>) -> wasmtime::Result<Method> {
    Ok(self.wasi_table.get(&self_)?.method.clone())
  }

  async fn path_with_query(&mut self, self_: Resource<WasiHttpIncomingRequest>) -> wasmtime::Result<Option<String>> {
    Ok(self.wasi_table.get(&self_)?.path_with_query.clone())
  }

  async fn scheme(&mut self, self_: Resource<WasiHttpIncomingRequest>) -> wasmtime::Result<Option<Scheme>> {
    Ok(self.wasi_table.get(&self_)?.scheme.clone())
  }

  async fn authority(&mut self, self_: Resource<WasiHttpIncomingRequest>) -> wasmtime::Result<Option<String>> {
    Ok(self.wasi_table.get(&self_)?.authority.clone())
  }

  async fn headers(&mut self, self_: Resource<WasiHttpIncomingRequest>) -> wasmtime::Result<Resource<WasiHttpFields>> {
    let h = self.wasi_table.get(&self_)?.headers.share_immutable();
    Ok(self.wasi_table.push(h)?)
  }

  async fn consume(&mut self, self_: Resource<WasiHttpIncomingRequest>) -> wasmtime::Result<Result<Resource<WasiHttpIncomingBody>, ()>> {
    let Some(body) = self.wasi_table.get_mut(&self_)?.body.take() else {
      return Ok(Err(()));
    };
    Ok(Ok(self.wasi_table.push(body)?))
  }

  async fn drop(&mut self, rep: Resource<WasiHttpIncomingRequest>) -> wasmtime::Result<()> {
    let _ = self.wasi_table.delete(rep)?;
    Ok(())
  }
}

impl wasi::http::types::HostOutgoingRequest for WasmStoreState {
  async fn new(&mut self, headers: Resource<WasiHttpFields>) -> wasmtime::Result<Resource<WasiHttpOutgoingRequest>> {
    let fields = self.wasi_table.delete(headers)?.clone_mutable();
    let max_bytes = self.caller_context.max_payload_bytes();
    let (body_channel, body_rx) = RequestBodyChannel::new(max_bytes);
    let req = WasiHttpOutgoingRequest { method: Method::Get, path_with_query: None, scheme: None, authority: None, headers: fields, body_channel, body_rx: Some(body_rx), body_taken: false };
    Ok(self.wasi_table.push(req)?)
  }

  async fn body(&mut self, self_: Resource<WasiHttpOutgoingRequest>) -> wasmtime::Result<Result<Resource<WasiHttpOutgoingBody>, ()>> {
    let req = self.wasi_table.get_mut(&self_)?;
    if req.body_taken {
      return Ok(Err(()));
    }
    req.body_taken = true;
    let chan = Arc::clone(&req.body_channel);
    Ok(Ok(self.wasi_table.push(WasiHttpOutgoingBody { sink: OutgoingBodySink::Request(chan), stream_taken: false, finished: false })?))
  }

  async fn method(&mut self, self_: Resource<WasiHttpOutgoingRequest>) -> wasmtime::Result<Method> {
    Ok(self.wasi_table.get(&self_)?.method.clone())
  }

  async fn set_method(&mut self, self_: Resource<WasiHttpOutgoingRequest>, method: Method) -> wasmtime::Result<Result<(), ()>> {
    if let Method::Other(ref s) = method
      && (s.len() > MAX_WASI_HTTP_METHOD_BYTES || !is_valid_http_token(s))
    {
      return Ok(Err(()));
    }
    self.wasi_table.get_mut(&self_)?.method = method;
    Ok(Ok(()))
  }

  async fn path_with_query(&mut self, self_: Resource<WasiHttpOutgoingRequest>) -> wasmtime::Result<Option<String>> {
    Ok(self.wasi_table.get(&self_)?.path_with_query.clone())
  }

  async fn set_path_with_query(&mut self, self_: Resource<WasiHttpOutgoingRequest>, path_with_query: Option<String>) -> wasmtime::Result<Result<(), ()>> {
    if let Some(ref p) = path_with_query
      && (p.bytes().any(|b| b <= 0x20 || b == 0x7F) || (!p.starts_with('/') && p != "*"))
    {
      return Ok(Err(()));
    }
    self.wasi_table.get_mut(&self_)?.path_with_query = path_with_query;
    Ok(Ok(()))
  }

  async fn scheme(&mut self, self_: Resource<WasiHttpOutgoingRequest>) -> wasmtime::Result<Option<Scheme>> {
    Ok(self.wasi_table.get(&self_)?.scheme.clone())
  }

  async fn set_scheme(&mut self, self_: Resource<WasiHttpOutgoingRequest>, scheme: Option<Scheme>) -> wasmtime::Result<Result<(), ()>> {
    if let Some(Scheme::Other(ref s)) = scheme
      && (s.is_empty() || !s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.')))
    {
      return Ok(Err(()));
    }
    self.wasi_table.get_mut(&self_)?.scheme = scheme;
    Ok(Ok(()))
  }

  async fn authority(&mut self, self_: Resource<WasiHttpOutgoingRequest>) -> wasmtime::Result<Option<String>> {
    Ok(self.wasi_table.get(&self_)?.authority.clone())
  }

  async fn set_authority(&mut self, self_: Resource<WasiHttpOutgoingRequest>, authority: Option<String>) -> wasmtime::Result<Result<(), ()>> {
    if let Some(ref a) = authority
      && (a.is_empty() || a.contains('@') || a.bytes().any(|b| b <= 0x20 || b == 0x7F || b == b'/' || b == b'?' || b == b'#' || b == b'\\'))
    {
      return Ok(Err(()));
    }
    self.wasi_table.get_mut(&self_)?.authority = authority;
    Ok(Ok(()))
  }

  async fn headers(&mut self, self_: Resource<WasiHttpOutgoingRequest>) -> wasmtime::Result<Resource<WasiHttpFields>> {
    let h = self.wasi_table.get(&self_)?.headers.share_mutable();
    Ok(self.wasi_table.push(h)?)
  }

  async fn drop(&mut self, rep: Resource<WasiHttpOutgoingRequest>) -> wasmtime::Result<()> {
    let _ = self.wasi_table.delete(rep)?;
    Ok(())
  }
}

impl wasi::http::types::HostRequestOptions for WasmStoreState {
  async fn new(&mut self) -> wasmtime::Result<Resource<WasiHttpRequestOptions>> {
    Ok(self.wasi_table.push(WasiHttpRequestOptions::default())?)
  }

  async fn connect_timeout(&mut self, self_: Resource<WasiHttpRequestOptions>) -> wasmtime::Result<Option<u64>> {
    Ok(self.wasi_table.get(&self_)?.connect_timeout)
  }

  async fn set_connect_timeout(&mut self, self_: Resource<WasiHttpRequestOptions>, duration: Option<u64>) -> wasmtime::Result<Result<(), ()>> {
    self.wasi_table.get_mut(&self_)?.connect_timeout = duration;
    Ok(Ok(()))
  }

  async fn first_byte_timeout(&mut self, self_: Resource<WasiHttpRequestOptions>) -> wasmtime::Result<Option<u64>> {
    Ok(self.wasi_table.get(&self_)?.first_byte_timeout)
  }

  async fn set_first_byte_timeout(&mut self, self_: Resource<WasiHttpRequestOptions>, duration: Option<u64>) -> wasmtime::Result<Result<(), ()>> {
    self.wasi_table.get_mut(&self_)?.first_byte_timeout = duration;
    Ok(Ok(()))
  }

  async fn between_bytes_timeout(&mut self, self_: Resource<WasiHttpRequestOptions>) -> wasmtime::Result<Option<u64>> {
    Ok(self.wasi_table.get(&self_)?.between_bytes_timeout)
  }

  async fn set_between_bytes_timeout(&mut self, self_: Resource<WasiHttpRequestOptions>, duration: Option<u64>) -> wasmtime::Result<Result<(), ()>> {
    self.wasi_table.get_mut(&self_)?.between_bytes_timeout = duration;
    Ok(Ok(()))
  }

  async fn drop(&mut self, rep: Resource<WasiHttpRequestOptions>) -> wasmtime::Result<()> {
    let _ = self.wasi_table.delete(rep)?;
    Ok(())
  }
}

impl wasi::http::types::HostResponseOutparam for WasmStoreState {
  async fn set(&mut self, param: Resource<WasiHttpResponseOutparam>, response: Result<Resource<WasiHttpOutgoingResponse>, ErrorCode>) -> wasmtime::Result<()> {
    let mut outparam = self.wasi_table.delete(param)?;
    let Some(tx) = outparam.tx.take() else {
      return Ok(());
    };
    match response {
      Ok(resp_res) => {
        let resp = self.wasi_table.delete(resp_res)?;
        let _ = tx.send(Ok(CapturedOutgoingResponse { status: resp.status_code, headers: resp.headers, body_buf: resp.body_buf, body_taken: resp.body_taken }));
      }
      Err(code) => {
        let _ = tx.send(Err(code));
      }
    }
    Ok(())
  }

  async fn drop(&mut self, rep: Resource<WasiHttpResponseOutparam>) -> wasmtime::Result<()> {
    let _ = self.wasi_table.delete(rep)?;
    Ok(())
  }
}

impl wasi::http::types::HostIncomingResponse for WasmStoreState {
  async fn status(&mut self, self_: Resource<WasiHttpIncomingResponse>) -> wasmtime::Result<u16> {
    Ok(self.wasi_table.get(&self_)?.status)
  }

  async fn headers(&mut self, self_: Resource<WasiHttpIncomingResponse>) -> wasmtime::Result<Resource<WasiHttpFields>> {
    let h = self.wasi_table.get(&self_)?.headers.share_immutable();
    Ok(self.wasi_table.push(h)?)
  }

  async fn consume(&mut self, self_: Resource<WasiHttpIncomingResponse>) -> wasmtime::Result<Result<Resource<WasiHttpIncomingBody>, ()>> {
    let Some(body) = self.wasi_table.get_mut(&self_)?.body.take() else {
      return Ok(Err(()));
    };
    Ok(Ok(self.wasi_table.push(body)?))
  }

  async fn drop(&mut self, rep: Resource<WasiHttpIncomingResponse>) -> wasmtime::Result<()> {
    let _ = self.wasi_table.delete(rep)?;
    Ok(())
  }
}

impl wasi::http::types::HostIncomingBody for WasmStoreState {
  async fn stream(&mut self, self_: Resource<WasiHttpIncomingBody>) -> wasmtime::Result<Result<Resource<DynInputStream>, ()>> {
    let Some(source) = self.wasi_table.get_mut(&self_)?.source.take() else {
      return Ok(Err(()));
    };
    let stream: DynInputStream = match source {
      IncomingBodySource::Buffered(data) => Box::new(BoundedWasiInputStream { data, offset: 0 }),
      IncomingBodySource::Streaming(inner) => Box::new(StreamingWasiInputStream { inner, pending: Bytes::new(), bytes_read: 0, eof: false, failed: false }),
    };
    Ok(Ok(self.wasi_table.push(stream)?))
  }

  async fn finish(&mut self, this: Resource<WasiHttpIncomingBody>) -> wasmtime::Result<Resource<WasiHttpFutureTrailers>> {
    let trailers = self.wasi_table.delete(this)?.trailers;
    Ok(self.wasi_table.push(WasiHttpFutureTrailers { trailers: Some(trailers), taken: false })?)
  }

  async fn drop(&mut self, rep: Resource<WasiHttpIncomingBody>) -> wasmtime::Result<()> {
    let _ = self.wasi_table.delete(rep)?;
    Ok(())
  }
}

impl wasi::http::types::HostFutureTrailers for WasmStoreState {
  async fn subscribe(&mut self, self_: Resource<WasiHttpFutureTrailers>) -> wasmtime::Result<Resource<DynPollable>> {
    subscribe(&mut self.wasi_table, self_)
  }

  async fn get(&mut self, self_: Resource<WasiHttpFutureTrailers>) -> wasmtime::Result<Option<Result<Result<Option<Resource<WasiHttpFields>>, ErrorCode>, ()>>> {
    let fut = self.wasi_table.get_mut(&self_)?;
    if fut.taken {
      return Ok(Some(Err(())));
    }
    fut.taken = true;
    let trailers = fut.trailers.take().flatten();
    match trailers {
      Some(f) => Ok(Some(Ok(Ok(Some(self.wasi_table.push(f)?))))),
      None => Ok(Some(Ok(Ok(None)))),
    }
  }

  async fn drop(&mut self, rep: Resource<WasiHttpFutureTrailers>) -> wasmtime::Result<()> {
    let _ = self.wasi_table.delete(rep)?;
    Ok(())
  }
}

impl wasi::http::types::HostOutgoingResponse for WasmStoreState {
  async fn new(&mut self, headers: Resource<WasiHttpFields>) -> wasmtime::Result<Resource<WasiHttpOutgoingResponse>> {
    let fields = self.wasi_table.delete(headers)?.clone_mutable();
    let max_bytes = self.caller_context.max_payload_bytes();
    let resp = WasiHttpOutgoingResponse { status_code: 200, headers: fields, body_buf: ResponseBodyBuffer::new(max_bytes), body_taken: false };
    Ok(self.wasi_table.push(resp)?)
  }

  async fn status_code(&mut self, self_: Resource<WasiHttpOutgoingResponse>) -> wasmtime::Result<u16> {
    Ok(self.wasi_table.get(&self_)?.status_code)
  }

  async fn set_status_code(&mut self, self_: Resource<WasiHttpOutgoingResponse>, status_code: u16) -> wasmtime::Result<Result<(), ()>> {
    if !(100..=599).contains(&status_code) {
      return Ok(Err(()));
    }
    self.wasi_table.get_mut(&self_)?.status_code = status_code;
    Ok(Ok(()))
  }

  async fn headers(&mut self, self_: Resource<WasiHttpOutgoingResponse>) -> wasmtime::Result<Resource<WasiHttpFields>> {
    let h = self.wasi_table.get(&self_)?.headers.share_mutable();
    Ok(self.wasi_table.push(h)?)
  }

  async fn body(&mut self, self_: Resource<WasiHttpOutgoingResponse>) -> wasmtime::Result<Result<Resource<WasiHttpOutgoingBody>, ()>> {
    let resp = self.wasi_table.get_mut(&self_)?;
    if resp.body_taken {
      return Ok(Err(()));
    }
    resp.body_taken = true;
    let buf = Arc::clone(&resp.body_buf);
    Ok(Ok(self.wasi_table.push(WasiHttpOutgoingBody { sink: OutgoingBodySink::Response(buf), stream_taken: false, finished: false })?))
  }

  async fn drop(&mut self, rep: Resource<WasiHttpOutgoingResponse>) -> wasmtime::Result<()> {
    let _ = self.wasi_table.delete(rep)?;
    Ok(())
  }
}

impl wasi::http::types::HostOutgoingBody for WasmStoreState {
  async fn write(&mut self, self_: Resource<WasiHttpOutgoingBody>) -> wasmtime::Result<Result<Resource<DynOutputStream>, ()>> {
    let body = self.wasi_table.get_mut(&self_)?;
    if body.stream_taken {
      return Ok(Err(()));
    }
    body.stream_taken = true;
    let stream: DynOutputStream = Box::new(BoundedWasiOutputStream { sink: body.sink.clone() });
    Ok(Ok(self.wasi_table.push(stream)?))
  }

  async fn finish(&mut self, this: Resource<WasiHttpOutgoingBody>, trailers: Option<Resource<WasiHttpFields>>) -> wasmtime::Result<Result<(), ErrorCode>> {
    let mut body = self.wasi_table.delete(this)?;
    let trailer_entries = match trailers {
      Some(t) => Some(self.wasi_table.delete(t)?.snapshot()),
      None => None,
    };
    body.finished = true;
    match &body.sink {
      OutgoingBodySink::Response(buf) => {
        let mut g = lock(buf);
        g.finished = true;
        g.trailers = trailer_entries;
        if g.overflowed {
          return Ok(Err(ErrorCode::HttpResponseBodySize(Some(g.max_bytes as u64))));
        }
      }
      OutgoingBodySink::Request(chan) => {
        let mut g = lock(chan);
        g.finished = true;
        // Drop sender cleanly to signal EOF to streaming request body without any wakeup race.
        g.tx.take();
        if g.overflowed {
          return Ok(Err(ErrorCode::HttpRequestBodySize(Some(g.max_bytes as u64))));
        }
      }
    }
    Ok(Ok(()))
  }

  async fn drop(&mut self, rep: Resource<WasiHttpOutgoingBody>) -> wasmtime::Result<()> {
    let _ = self.wasi_table.delete(rep)?;
    Ok(())
  }
}

impl wasi::http::types::HostFutureIncomingResponse for WasmStoreState {
  async fn subscribe(&mut self, self_: Resource<WasiHttpFutureIncomingResponse>) -> wasmtime::Result<Resource<DynPollable>> {
    subscribe(&mut self.wasi_table, self_)
  }

  async fn get(&mut self, self_: Resource<WasiHttpFutureIncomingResponse>) -> wasmtime::Result<Option<Result<Result<Resource<WasiHttpIncomingResponse>, ErrorCode>, ()>>> {
    let ready_opt = {
      let fut = self.wasi_table.get_mut(&self_)?;
      if fut.taken {
        return Ok(Some(Err(())));
      }
      if fut.ready_result.is_none()
        && let Some(ref mut rx) = fut.rx
      {
        match rx.try_recv() {
          Ok(res) => {
            fut.ready_result = Some(res);
            fut.rx = None;
            fut.abort_handle = None;
          }
          Err(oneshot::error::TryRecvError::Empty) => return Ok(None),
          Err(oneshot::error::TryRecvError::Closed) => {
            fut.ready_result = Some(Err(ErrorCode::HttpResponseIncomplete));
            fut.rx = None;
            fut.abort_handle = None;
          }
        }
      }
      let Some(res) = fut.ready_result.take() else {
        return Ok(None);
      };
      fut.taken = true;
      res
    };
    match ready_opt {
      Ok(resp) => {
        let incoming = WasiHttpIncomingResponse {
          status: resp.status,
          headers: WasiHttpFields::from_immutable_entries(resp.headers),
          body: Some(WasiHttpIncomingBody { source: Some(IncomingBodySource::Streaming(resp.body)), trailers: None }),
        };
        Ok(Some(Ok(Ok(self.wasi_table.push(incoming)?))))
      }
      Err(code) => Ok(Some(Ok(Err(code)))),
    }
  }

  async fn drop(&mut self, rep: Resource<WasiHttpFutureIncomingResponse>) -> wasmtime::Result<()> {
    let _ = self.wasi_table.delete(rep)?;
    Ok(())
  }
}

fn ns_to_clamped_ms(ns: Option<u64>, host_cap_ms: u64) -> Option<u64> {
  ns.map(|n| (n / 1_000_000).max(1).min(host_cap_ms))
}

impl wasi::http::outgoing_handler::Host for WasmStoreState {
  async fn handle(
    &mut self, request: Resource<WasiHttpOutgoingRequest>, options: Option<Resource<WasiHttpRequestOptions>>,
  ) -> wasmtime::Result<Result<Resource<WasiHttpFutureIncomingResponse>, ErrorCode>> {
    let mut req = self.wasi_table.delete(request)?;
    let opts = match options {
      Some(o) => self.wasi_table.delete(o)?,
      None => WasiHttpRequestOptions::default(),
    };
    let scheme_str = match req.scheme {
      Some(Scheme::Http) => "http",
      Some(Scheme::Https) => "https",
      _ => return Ok(Err(ErrorCode::HttpRequestUriInvalid)),
    };
    let Some(authority) = req.authority.as_deref().filter(|a| !a.is_empty()) else {
      return Ok(Err(ErrorCode::HttpRequestUriInvalid));
    };
    let path_and_query = req.path_with_query.as_deref().unwrap_or("/");
    let url_str = format!("{scheme_str}://{authority}{path_and_query}");
    let Ok(parsed) = Url::parse(&url_str) else {
      return Ok(Err(ErrorCode::HttpRequestUriInvalid));
    };

    let allow_loopback = self.wasi_http.allow_loopback;
    let block_private_ips = self.wasi_http.block_private_ips;
    if let Err(code) = check_target_url_policy(&parsed, &self.caller_context, allow_loopback, block_private_ips) {
      return Ok(Err(code));
    }

    let method = match method_to_string(&req.method) {
      Ok(m) => m,
      Err(code) => return Ok(Err(code)),
    };

    let Ok(permit) = Arc::clone(&self.wasi_http.outbound_semaphore).try_acquire_owned() else {
      return Ok(Err(ErrorCode::ConnectionLimitReached));
    };

    let host_cap_ms = self.caller_context.max_outbound_http_timeout_ms().max(1);
    let connect_ms = ns_to_clamped_ms(opts.connect_timeout, host_cap_ms);
    let first_byte_ms = ns_to_clamped_ms(opts.first_byte_timeout, host_cap_ms);
    let between_bytes_ms = ns_to_clamped_ms(opts.between_bytes_timeout, host_cap_ms);
    let overall_timeout_ms = first_byte_ms.or(connect_ms).or(between_bytes_ms).unwrap_or(DEFAULT_WASI_HTTP_TIMEOUT_MS).clamp(1, host_cap_ms);
    let between_bytes_timeout = Duration::from_millis(between_bytes_ms.unwrap_or(overall_timeout_ms));
    let max_resp_bytes = self.caller_context.max_payload_bytes();

    let mut cfg = RequestConfig::new()
      .method(method)
      .redirect(if self.wasi_http.max_redirects > 0 { RedirectMode::Follow } else { RedirectMode::Manual })
      .block_private_ips(block_private_ips)
      .allow_loopback(allow_loopback)
      .max_body_bytes(max_resp_bytes.max(1))
      .timeout(overall_timeout_ms);
    if let Some(ms) = connect_ms {
      cfg = cfg.connect_timeout(ms);
    }
    if let Some(ms) = first_byte_ms {
      cfg = cfg.headers_timeout(ms);
    }
    if let Some(ms) = between_bytes_ms {
      cfg = cfg.body_timeout(ms);
    }

    for (k, v) in req.headers.snapshot_bytes() {
      if validate_header_name(&k).is_err() || validate_header_value(&v).is_err() {
        return Ok(Err(ErrorCode::HttpProtocolError));
      }
      let Ok(v_str) = std::str::from_utf8(&v) else {
        return Ok(Err(ErrorCode::HttpProtocolError));
      };
      if !is_valid_http_field_value(v_str) {
        return Ok(Err(ErrorCode::HttpProtocolError));
      }
      cfg.config.headers.push_append(k, v_str.to_owned());
    }

    let redirect_caller = Arc::clone(&self.caller_context);
    let max_redirects = self.wasi_http.max_redirects;
    cfg.on_redirect = Some(Arc::new(move |hop| {
      let rc = Arc::clone(&redirect_caller);
      Box::pin(async move {
        if hop.hop > max_redirects {
          return Err(HttpError::config_error(format!("redirect limit exceeded ({max_redirects})")));
        }
        check_target_url_policy(&hop.to, &rc, allow_loopback, block_private_ips).map_err(|_| HttpError::config_error("redirect target denied by policy"))?;
        Ok(RedirectAction::default())
      })
    }));

    if req.body_taken {
      let (finished, aborted, overflowed, max_req_bytes) = {
        let g = lock(&req.body_channel);
        (g.finished, g.aborted, g.overflowed, g.max_bytes)
      };
      if overflowed {
        return Ok(Err(ErrorCode::HttpRequestBodySize(Some(max_req_bytes as u64))));
      }
      if aborted {
        return Ok(Err(ErrorCode::HttpProtocolError));
      }
      if let Some(mut rx) = req.body_rx.take() {
        if finished {
          let mut chunks = Vec::new();
          let mut total = 0usize;
          while let Ok(item) = rx.try_recv() {
            match item {
              Ok(chunk) => {
                total = total.saturating_add(chunk.len());
                chunks.push(chunk);
              }
              Err(_) => return Ok(Err(ErrorCode::HttpProtocolError)),
            }
          }
          if chunks.len() == 1 {
            cfg.body = RequestBody::from(chunks.pop().unwrap_or_default());
          } else if total > 0 {
            let mut merged = Vec::with_capacity(total);
            for c in chunks {
              merged.extend_from_slice(&c);
            }
            cfg.body = RequestBody::from(merged);
          }
        } else {
          cfg.body = RequestBody::stream(stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|item| (item, rx)) }), None);
        }
      }
    }

    let http_client = match self.wasi_http.resolve_isolated_client() {
      Ok(c) => c,
      Err(code) => return Ok(Err(code)),
    };
    let (tx, rx) = oneshot::channel();

    let join = tokio::spawn(async move {
      let resp = match http_client.request(&url_str, cfg).await {
        Ok(r) => r,
        Err(e) => {
          let _ = tx.send(Err(map_http_error(&e)));
          return;
        }
      };
      if resp.content_length().is_some_and(|len| len > max_resp_bytes as u64) {
        resp.cancel();
        let _ = tx.send(Err(ErrorCode::HttpResponseBodySize(Some(max_resp_bytes as u64))));
        return;
      }
      let status = resp.status;
      let headers: Vec<(String, Vec<u8>)> = resp.headers.iter().map(|(k, v)| (k.to_owned(), v.as_bytes().to_vec())).collect();
      let cancel_body = resp.body.clone();
      let body_stream = resp.stream();
      let _ = tx.send(Ok(IncomingResponseData { status, headers, body: StreamingBodyInner { stream: body_stream, cancel_body, max_bytes: max_resp_bytes, between_bytes_timeout, _permit: permit } }));
    });
    let abort_handle = join.abort_handle();
    self.wasi_http_tasks.register(abort_handle.clone());

    let fut = WasiHttpFutureIncomingResponse { rx: Some(rx), ready_result: None, abort_handle: Some(abort_handle), taken: false };
    Ok(Ok(self.wasi_table.push(fut)?))
  }
}
