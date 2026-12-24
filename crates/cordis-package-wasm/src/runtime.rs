use crate::abi::{WasmEventEnvelope, WasmLogLevel, WasmLogSink, WasmPluginAbiVersion, WasmPluginConfig, decode_postcard, encode_postcard, is_reserved_service_name};
use crate::error::{WasmErrorContext, WasmHostError, WasmLifecycleStage, WasmTrapKind};
use crate::limits::{DEFAULT_FUEL_ASYNC_YIELD_INTERVAL, WasmResourceLimits, WasmResourceProfile};
use crate::manifest::{WasmConfigSchema, WasmPluginManifest, WasmWasiPolicy, WasmWasiPreopenMode, parse_blake3_hex, read_regular_file_bounded_io, read_regular_file_relative_bounded_io};
use crate::safe_open::{CapDir, is_symlink_io_error, open_dir_nofollow};
use crate::signature::{
  TrustStore, VerifiedWasmArtifact, WasmSignedEnvelope, WasmTrustPolicy, decode_wasm_envelope, manifest_canonical_digest, verify_wasm_envelope_with_digest, wasm_signature_sidecar_path,
};
use crate::wasm_policy::FORBIDDEN_NATIVE_EXTENSIONS;
use cordis_core::lock::{lock, read, write};
use cordis_core::{Component, Context, CoreError, Disposable, EffectOutput, ErrorEvent, EventKey, EventOptions, FiberErrorReport, Inject, LruCache, SyncMode};
use cordis_integrity::{Blake3Hash, Blake3Hasher, IntegrityError, IntegrityLedger, MlDsa65PublicKey, blake3_hash};
use cordis_spec::ConfigValue;
use futures_util::future::{BoxFuture, Either, select};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::any::Any;
use std::borrow::Cow;
use std::cell::Cell;
use std::cmp::Reverse;
use std::collections::hash_map::Entry;
use std::collections::{BinaryHeap, HashMap, HashSet};
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, LazyLock, Mutex, OnceLock, RwLock};
use std::task::{Context as TaskContext, Poll};
use std::thread::LocalKey;
use std::time::{Duration, Instant};
use tokio::io::AsyncWrite;
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{mpsc, watch};
use url::Url;
use wasmtime::component::{Component as WasmComponent, Linker, WasmList, WasmStr};
use wasmtime::{Config, Engine, EngineWeak, InstanceAllocationStrategy, PoolingAllocationConfig, ResourceLimiter, Store, StoreContextMut, StoreLimits, Trap, UpdateDeadline};
use wasmtime_wasi::FsPerms;
use wasmtime_wasi::cli::{IsTerminal, StdoutStream};
use wasmtime_wasi::clocks::{HostMonotonicClock, HostWallClock};
use wasmtime_wasi::p2::OutputStream;
use wasmtime_wasi::p2::pipe::{AsyncWriteStream, SinkOutputStream};

mod bindings {
  wasmtime::component::bindgen!({
    path: "wit/plugin.wit",
    world: "plugin",
    imports: { default: async },
    exports: { default: async },
  });
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WasmComponentWorld {
  CordisPlugin,
  #[cfg(feature = "wasi-http")]
  WasiHttpProxy,
}

#[cfg(feature = "wasi-http")]
mod wasi_http {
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
}

#[cfg(feature = "wasi-http")]
pub use wasi_http::{WasiHttpIncomingRequestData, WasiHttpOutgoingResponseData};

pub struct WasmEvent;
impl EventKey for WasmEvent {
  const NAME: &'static str = "wasm:event";
  type Mode = SyncMode;
  type Payload = WasmEventEnvelope;
  type Output = ();
}

#[derive(Clone)]
struct SharedWasmEvent {
  topic: Arc<str>,
  payload: Arc<[u8]>,
  hops: u8,
}

thread_local! {
  static ACTIVE_WASM_EMIT_HOPS: Cell<Option<u8>> = const { Cell::new(None) };
}

struct TlsGuard<T: 'static> {
  key: &'static LocalKey<Cell<T>>,
  prev: Option<T>,
}

impl<T: 'static> TlsGuard<T> {
  fn enter(key: &'static LocalKey<Cell<T>>, value: T) -> Self {
    Self { key, prev: Some(key.with(|c| c.replace(value))) }
  }
}

impl<T: 'static> Drop for TlsGuard<T> {
  fn drop(&mut self) {
    if let Some(prev) = self.prev.take() {
      self.key.with(|c| c.set(prev));
    }
  }
}

static WIRE_INIT_LOCK: Mutex<()> = Mutex::new(());
const WASM_WIRE_SERVICE: &str = "__cordis_package_wasm::wire";

struct ActiveListener {
  disposable: Disposable,
  active: Arc<AtomicBool>,
}

impl ActiveListener {
  fn new(disposable: Disposable, active: Arc<AtomicBool>) -> Self {
    Self { disposable, active }
  }

  fn activate(&self) {
    self.active.store(true, Ordering::Release);
  }

  fn deactivate(self) -> Disposable {
    self.active.store(false, Ordering::Release);
    self.disposable
  }
}

struct TopicSubscriber {
  ref_count: usize,
  event_tx: mpsc::Sender<SharedWasmEvent>,
  observer: Option<WasmPluginObserver>,
}

#[derive(Default)]
struct TopicBucket {
  subscribers: HashMap<u64, TopicSubscriber>,
}

#[derive(Default)]
struct TopicsState {
  map: HashMap<Arc<str>, TopicBucket>,
  shared_listener: Option<ActiveListener>,
}

struct OwnedService {
  owner_id: u64,
  rpc: Arc<WasmRpcService>,
}

/// O(1) binary `postcard` byte-bus connecting WASM plugins and host services on a `Context`.
pub struct Wire {
  topics: RwLock<TopicsState>,
  services: RwLock<HashMap<String, OwnedService>>,
  service_epoch: AtomicU64,
}

impl Wire {
  pub fn for_context(ctx: &Context) -> Result<Arc<Self>, String> {
    let root = ctx.root();
    if let Some(existing) = root.get_named::<Self>(WASM_WIRE_SERVICE) {
      return Ok(existing.into_inner());
    }
    let _guard = lock(&WIRE_INIT_LOCK);
    if let Some(existing) = root.get_named::<Self>(WASM_WIRE_SERVICE) {
      return Ok(existing.into_inner());
    }
    let wire = Arc::new(Self { topics: RwLock::new(TopicsState::default()), services: RwLock::new(HashMap::new()), service_epoch: AtomicU64::new(0) });
    let _ = root.provide_named(WASM_WIRE_SERVICE, Arc::clone(&wire)).map_err(|e| e.to_string())?;
    Ok(wire)
  }

  fn register_shared_listener(self: &Arc<Self>, root: &Context) -> Result<ActiveListener, String> {
    let weak = Arc::downgrade(self);
    let active = Arc::new(AtomicBool::new(false));
    let active_cb = Arc::clone(&active);
    let disposable = root
      .events()
      .on::<WasmEvent, _>(
        move |env| {
          if active_cb.load(Ordering::Acquire)
            && ACTIVE_WASM_EMIT_HOPS.with(Cell::get).is_none()
            && let Some(wire) = weak.upgrade()
          {
            let _ = wire.dispatch_to_topic(&env.event_name, Arc::clone(&env.payload), env.hops);
          }
          Ok::<(), CoreError>(())
        },
        EventOptions::default(),
      )
      .map_err(|e| e.to_string())?;
    Ok(ActiveListener::new(disposable, active))
  }

  fn dispatch_bucket(topic_key: &Arc<str>, bucket: &TopicBucket, payload: Arc<[u8]>, hops: u8) -> (u32, Vec<WasmPluginObserver>) {
    let mut shared = Some(SharedWasmEvent { topic: Arc::clone(topic_key), payload, hops });
    let mut reached = 0u32;
    let mut dropped = Vec::new();
    let mut remaining = bucket.subscribers.len();
    for sub in bucket.subscribers.values() {
      remaining -= 1;
      let ev = if remaining == 0 {
        match shared.take() {
          Some(s) => s,
          None => break,
        }
      } else {
        match shared.as_ref() {
          Some(s) => s.clone(),
          None => break,
        }
      };
      match sub.event_tx.try_send(ev) {
        Ok(()) => reached = reached.saturating_add(1),
        Err(TrySendError::Full(_) | TrySendError::Closed(_)) => {
          if let Some(obs) = &sub.observer {
            dropped.push(obs.clone());
          }
        }
      }
    }
    (reached, dropped)
  }

  fn dispatch_to_topic(&self, topic: &str, payload: Arc<[u8]>, hops: u8) -> u32 {
    let (reached, dropped_info) = {
      let topics = read(&self.topics);
      let Some((k, bucket)) = topics.map.get_key_value(topic) else {
        return 0;
      };
      if bucket.subscribers.is_empty() {
        return 0;
      }
      let (reached, dropped) = Self::dispatch_bucket(k, bucket, payload, hops);
      (reached, (!dropped.is_empty()).then(|| (Arc::clone(k), dropped)))
    };
    if let Some((topic_key, dropped)) = dropped_info {
      for obs in dropped {
        obs.record_dropped_event(&topic_key);
      }
    }
    reached
  }

  fn subscribe(self: &Arc<Self>, root: &Context, fiber_id: u64, topic: &str, event_tx: mpsc::Sender<SharedWasmEvent>, observer: Option<WasmPluginObserver>) -> Result<(), String> {
    let needs_shared = {
      let mut topics = write(&self.topics);
      let bucket = match topics.map.get_mut(topic) {
        Some(b) => b,
        None => topics.map.entry(Arc::from(topic)).or_default(),
      };
      match bucket.subscribers.get_mut(&fiber_id) {
        Some(entry) => entry.ref_count += 1,
        None => {
          bucket.subscribers.insert(fiber_id, TopicSubscriber { ref_count: 1, event_tx, observer });
        }
      }
      topics.shared_listener.is_none()
    };
    if needs_shared {
      let listener = match self.register_shared_listener(root) {
        Ok(listener) => listener,
        Err(err) => {
          self.unsubscribe(fiber_id, topic);
          return Err(err);
        }
      };
      let extra = {
        let mut topics = write(&self.topics);
        if !topics.map.is_empty() && topics.shared_listener.is_none() {
          listener.activate();
          topics.shared_listener = Some(listener);
          None
        } else {
          Some(listener.deactivate())
        }
      };
      if let Some(d) = extra {
        let _ = d.dispose_sync();
      }
    }
    Ok(())
  }

  fn unsubscribe(&self, fiber_id: u64, topic: &str) {
    let shared = {
      let mut topics = write(&self.topics);
      let empty = if let Some(bucket) = topics.map.get_mut(topic) {
        if let Some(sub) = bucket.subscribers.get_mut(&fiber_id) {
          sub.ref_count = sub.ref_count.saturating_sub(1);
          if sub.ref_count == 0 {
            bucket.subscribers.remove(&fiber_id);
          }
        }
        bucket.subscribers.is_empty()
      } else {
        false
      };
      if empty {
        topics.map.remove(topic);
      }
      topics.map.is_empty().then(|| topics.shared_listener.take().map(ActiveListener::deactivate)).flatten()
    };
    if let Some(d) = shared {
      let _ = d.dispose_sync();
    }
  }

  pub fn publish(&self, root: &Context, topic: &str, payload: Vec<u8>, hops: u8) -> Result<u32, String> {
    self.publish_shared(root, topic, || Arc::from(payload), hops)
  }

  fn publish_slice(&self, root: &Context, topic: &str, payload: &[u8], hops: u8) -> Result<u32, String> {
    self.publish_shared(root, topic, || Arc::from(payload), hops)
  }

  fn publish_shared(&self, root: &Context, topic: &str, into_shared: impl FnOnce() -> Arc<[u8]>, hops: u8) -> Result<u32, String> {
    let events = root.events();
    let (reached, dropped_info, ext_wasm, shared) = {
      let topics = read(&self.topics);
      let own_shared = usize::from(topics.shared_listener.is_some());
      let entry = topics.map.get_key_value(topic);
      let has_local_subs = entry.is_some_and(|(_, bucket)| !bucket.subscribers.is_empty());
      let ext_wasm = events.listener_count_of::<WasmEvent>() > own_shared;
      if !has_local_subs && !ext_wasm {
        return Ok(0);
      }
      let shared = into_shared();
      if let Some((k, bucket)) = entry.filter(|(_, b)| !b.subscribers.is_empty()) {
        let (reached, dropped) = Self::dispatch_bucket(k, bucket, Arc::clone(&shared), hops);
        let dropped_info = (!dropped.is_empty()).then(|| (Arc::clone(k), dropped));
        (reached, dropped_info, ext_wasm, shared)
      } else {
        (0, None, ext_wasm, shared)
      }
    };
    if let Some((topic_key, dropped)) = dropped_info {
      for obs in dropped {
        obs.record_dropped_event(&topic_key);
      }
    }
    if ext_wasm {
      let _hops_guard = TlsGuard::enter(&ACTIVE_WASM_EMIT_HOPS, Some(hops));
      let env = WasmEventEnvelope { event_name: topic.to_owned(), payload: shared, hops };
      events.emit::<WasmEvent>(&env).map_err(|e| e.to_string())?;
    }
    Ok(reached)
  }

  pub fn service_epoch(&self) -> u64 {
    self.service_epoch.load(Ordering::Acquire)
  }

  pub fn try_serve(&self, owner_id: u64, service: impl Into<String>, rpc: Arc<WasmRpcService>) -> Result<(), String> {
    let mut services = write(&self.services);
    match services.entry(service.into()) {
      Entry::Vacant(slot) => {
        slot.insert(OwnedService { owner_id, rpc });
        self.service_epoch.fetch_add(1, Ordering::Release);
        Ok(())
      }
      Entry::Occupied(existing) => Err(format!("service \"{}\" is already registered", existing.key())),
    }
  }

  pub fn unserve_owned(&self, owner_id: u64, service: &str) -> bool {
    let mut services = write(&self.services);
    if services.get(service).is_some_and(|entry| entry.owner_id == owner_id) {
      services.remove(service);
      self.service_epoch.fetch_add(1, Ordering::Release);
      true
    } else {
      false
    }
  }

  pub fn get_service(&self, service: &str) -> Option<Arc<WasmRpcService>> {
    read(&self.services).get(service).map(|entry| Arc::clone(&entry.rpc))
  }

  pub fn topic_count(&self) -> usize {
    read(&self.topics).map.len()
  }

  pub fn service_count(&self) -> usize {
    read(&self.services).len()
  }
}

impl Drop for Wire {
  fn drop(&mut self) {
    let shared = {
      let mut topics = write(&self.topics);
      topics.map.clear();
      topics.shared_listener.take().map(ActiveListener::deactivate)
    };
    if let Some(d) = shared {
      let _ = d.dispose_sync();
    }
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum CapabilitySource {
  #[default]
  Loader,
  Manifest,
}

pub fn format_capability_denial(plugin: Option<&str>, kind: &str, target: &str, field: &str) -> String {
  format_capability_denial_with_source(plugin, kind, target, field, CapabilitySource::Manifest)
}

const MAX_HOST_IDENT_BYTES: usize = 256;

pub fn format_capability_denial_with_source(plugin: Option<&str>, kind: &str, target: &str, field: &str, source: CapabilitySource) -> String {
  let target = if target.len() > MAX_HOST_IDENT_BYTES { &target[..target.floor_char_boundary(MAX_HOST_IDENT_BYTES)] } else { target };
  let hint = match source {
    CapabilitySource::Manifest => format!("add to manifest `{field}`"),
    CapabilitySource::Loader => match field {
      "allowed_inject" | "allowed_events" | "allowed_outbound_hosts" | "allowed_env" | "allowed_kv_stores" | "allowed_variables" | "allowed_provides" => {
        format!("grant via `WasmPluginLoader::with_{field}`")
      }
      "fs_root" => "configure via `WasmPluginLoader::with_fs_root`".into(),
      "inject" => "add to `Inject` passed to `WasmPluginLoader::into_component`".into(),
      other => format!("configure `{other}` on `WasmPluginLoader`"),
    },
  };
  match plugin.filter(|s| !s.trim().is_empty()) {
    Some(name) => format!("capability denied for plugin \"{name}\": {kind} \"{target}\" is not permitted ({hint})"),
    None => format!("capability denied: {kind} \"{target}\" is not permitted ({hint})"),
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum SchemeFilter {
  Any,
  Http,
  Https,
}

impl SchemeFilter {
  fn from_str(s: &str) -> Option<Self> {
    match s {
      "http" => Some(Self::Http),
      "https" => Some(Self::Https),
      _ => None,
    }
  }
}

type SchemePortRule = (SchemeFilter, Option<u16>);

fn rule_set_matches(rules: &HashSet<SchemePortRule>, scheme: SchemeFilter, port: Option<u16>) -> bool {
  rules.contains(&(SchemeFilter::Any, None)) || rules.contains(&(scheme, None)) || port.is_some_and(|p| rules.contains(&(SchemeFilter::Any, Some(p))) || rules.contains(&(scheme, Some(p))))
}

fn intersect_rule_sets(a: &HashSet<SchemePortRule>, b: &HashSet<SchemePortRule>, dst: &mut HashSet<SchemePortRule>) -> usize {
  let mut added = 0;
  let mut emit_if_covered = |src: &HashSet<SchemePortRule>, other: &HashSet<SchemePortRule>| {
    for &(s, p) in src {
      let covered = match s {
        SchemeFilter::Any => other.contains(&(SchemeFilter::Any, None)) || p.is_some_and(|port| other.contains(&(SchemeFilter::Any, Some(port)))),
        specific => rule_set_matches(other, specific, p),
      };
      if covered && dst.insert((s, p)) {
        added += 1;
      } else if s == SchemeFilter::Any {
        for specific in [SchemeFilter::Http, SchemeFilter::Https] {
          if rule_set_matches(other, specific, p) && dst.insert((specific, p)) {
            added += 1;
          }
        }
      }
    }
  };
  emit_if_covered(a, b);
  emit_if_covered(b, a);
  added
}

fn dot_suffixes(host: &str) -> impl Iterator<Item = &str> {
  host.match_indices('.').map(|(i, _)| &host[i + 1..]).filter(|s| !s.is_empty())
}

#[derive(Debug, Default, Clone)]
pub struct OutboundHostMatcher {
  exact: HashMap<String, HashSet<SchemePortRule>>,
  wildcards: HashMap<String, HashSet<SchemePortRule>>,
  rule_count: usize,
}

fn bad_host_pattern(raw: &str, detail: &str) -> WasmHostError {
  WasmHostError::InvalidManifest(format!("invalid allowed_outbound_hosts pattern {raw:?}: {detail}"))
}

impl OutboundHostMatcher {
  pub fn empty() -> Self {
    Self::default()
  }

  pub fn compile<'a, I: IntoIterator<Item = &'a str>>(patterns: I) -> Result<Self, WasmHostError> {
    let mut matcher = Self::default();
    for raw in patterns {
      matcher.insert_pattern(raw)?;
    }
    Ok(matcher)
  }

  fn insert_pattern(&mut self, raw: &str) -> Result<(), WasmHostError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.bytes().any(|b| b.is_ascii_whitespace()) {
      return Err(bad_host_pattern(raw, "must be non-empty without whitespace"));
    }
    if trimmed.contains('@') {
      return Err(bad_host_pattern(raw, "userinfo is not allowed"));
    }
    let has_scheme = trimmed.contains("://");
    let (parsed, port) = if has_scheme {
      let url = Url::parse(trimmed).map_err(|e| bad_host_pattern(raw, &format!("invalid URL: {e}")))?;
      let port = url.port_or_known_default();
      (url, port)
    } else {
      let url = Url::parse(&format!("http://{trimmed}")).map_err(|e| bad_host_pattern(raw, &format!("invalid host/port: {e}")))?;
      let port = url.port().or_else(|| Url::parse(&format!("https://{trimmed}")).ok().and_then(|u| u.port()).filter(|&p| p == 80));
      (url, port)
    };
    let scheme = if has_scheme {
      let s = parsed.scheme();
      SchemeFilter::from_str(s).ok_or_else(|| bad_host_pattern(raw, &format!("unsupported scheme {s:?}")))?
    } else {
      SchemeFilter::Any
    };
    if (!parsed.path().is_empty() && parsed.path() != "/") || parsed.query().is_some() || parsed.fragment().is_some() {
      return Err(bad_host_pattern(raw, "must contain only scheme, host, and optional port"));
    }
    if trimmed.strip_suffix('/').unwrap_or(trimmed).ends_with(':') {
      return Err(bad_host_pattern(raw, "invalid empty port"));
    }
    let host_lower = parsed.host_str().ok_or_else(|| bad_host_pattern(raw, "host cannot be empty"))?.trim_end_matches('.').to_ascii_lowercase();
    if host_lower.is_empty() {
      return Err(bad_host_pattern(raw, "host cannot be empty"));
    }
    if let Some(suffix) = host_lower.strip_prefix("*.") {
      if suffix.is_empty() || suffix.contains('*') {
        return Err(WasmHostError::InvalidManifest(format!("invalid allowed_outbound_hosts wildcard pattern {raw:?}")));
      }
      if suffix.split('.').any(str::is_empty) {
        return Err(WasmHostError::InvalidManifest(format!("invalid allowed_outbound_hosts wildcard pattern {raw:?}: empty DNS label")));
      }
      self.rule_count += usize::from(self.wildcards.entry(suffix.to_owned()).or_default().insert((scheme, port)));
    } else {
      if host_lower.contains('*') {
        return Err(bad_host_pattern(raw, "wildcard only allowed as leading '*.'"));
      }
      self.rule_count += usize::from(self.exact.entry(host_lower).or_default().insert((scheme, port)));
    }
    Ok(())
  }

  pub fn is_empty(&self) -> bool {
    self.rule_count == 0
  }

  fn insert_intersected(dst_map: &mut HashMap<String, HashSet<SchemePortRule>>, count: &mut usize, key: &str, a: &HashSet<SchemePortRule>, b: &HashSet<SchemePortRule>) {
    let mut matched = HashSet::new();
    if intersect_rule_sets(a, b, &mut matched) > 0 {
      let entry = dst_map.entry(key.to_owned()).or_default();
      for r in matched {
        *count += usize::from(entry.insert(r));
      }
    }
  }

  fn intersect_against_wildcards(
    src: &HashMap<String, HashSet<SchemePortRule>>, wild: &HashMap<String, HashSet<SchemePortRule>>, dst: &mut HashMap<String, HashSet<SchemePortRule>>, count: &mut usize, include_self: bool,
  ) {
    if src.is_empty() || wild.is_empty() {
      return;
    }
    for (host, rules) in src {
      if include_self && let Some(w_rules) = wild.get(host) {
        Self::insert_intersected(dst, count, host, rules, w_rules);
      }
      for suffix in dot_suffixes(host) {
        if let Some(w_rules) = wild.get(suffix) {
          Self::insert_intersected(dst, count, host, rules, w_rules);
        }
      }
    }
  }

  pub fn clamp_to(&self, ceiling: &Self) -> Self {
    if self.is_empty() || ceiling.is_empty() {
      return Self::empty();
    }
    let mut out = Self::empty();
    let (small, large) = if self.exact.len() <= ceiling.exact.len() { (&self.exact, &ceiling.exact) } else { (&ceiling.exact, &self.exact) };
    for (host, s_rules) in small {
      if let Some(l_rules) = large.get(host) {
        Self::insert_intersected(&mut out.exact, &mut out.rule_count, host, s_rules, l_rules);
      }
    }
    Self::intersect_against_wildcards(&self.exact, &ceiling.wildcards, &mut out.exact, &mut out.rule_count, false);
    Self::intersect_against_wildcards(&ceiling.exact, &self.wildcards, &mut out.exact, &mut out.rule_count, false);
    Self::intersect_against_wildcards(&self.wildcards, &ceiling.wildcards, &mut out.wildcards, &mut out.rule_count, true);
    Self::intersect_against_wildcards(&ceiling.wildcards, &self.wildcards, &mut out.wildcards, &mut out.rule_count, false);
    out
  }

  fn merge(&mut self, other: Self) {
    if other.rule_count == 0 {
      return;
    }
    for (src, dst) in [(other.exact, &mut self.exact), (other.wildcards, &mut self.wildcards)] {
      for (host, rules) in src {
        let entry = dst.entry(host).or_default();
        for rule in rules {
          self.rule_count += usize::from(entry.insert(rule));
        }
      }
    }
  }

  fn matches_local(&self, scheme: &str, host: &str, port: Option<u16>) -> bool {
    let Some(sf) = SchemeFilter::from_str(scheme) else { return false };
    self.exact.get(host).is_some_and(|r| rule_set_matches(r, sf, port))
      || (!self.wildcards.is_empty() && dot_suffixes(host).any(|suffix| self.wildcards.get(suffix).is_some_and(|r| rule_set_matches(r, sf, port))))
  }

  fn is_allowed_parts(&self, scheme: &str, host: &str, port: Option<u16>) -> bool {
    self.rule_count > 0 && self.matches_local(scheme, host, port)
  }

  pub fn is_allowed(&self, url: &Url) -> bool {
    if self.is_empty() {
      return false;
    }
    let scheme = url.scheme();
    if scheme != "http" && scheme != "https" {
      return false;
    }
    let Some(trimmed) = url.host_str().map(|h| h.trim_end_matches('.')).filter(|h| !h.is_empty()) else {
      return false;
    };
    let host_cow: Cow<'_, str> = if trimmed.bytes().any(|b| b.is_ascii_uppercase()) { Cow::Owned(trimmed.to_ascii_lowercase()) } else { Cow::Borrowed(trimmed) };
    self.is_allowed_parts(scheme, host_cow.as_ref(), url.port_or_known_default())
  }
}

#[derive(Debug, Clone, Default)]
pub struct WasmCapabilitySet {
  allowed_inject: Arc<HashSet<String>>,
  allowed_events: Arc<HashSet<String>>,
  allowed_outbound_hosts: Arc<OutboundHostMatcher>,
  allowed_env: Arc<HashSet<String>>,
  allowed_kv_stores: Arc<HashSet<String>>,
  allowed_variables: Arc<HashSet<String>>,
  allowed_provides: Arc<HashSet<String>>,
}

macro_rules! cap_set_accessors {
  ($($with_fn:ident, $get_fn:ident => $field:ident);+ $(;)?) => {
    $(
      pub fn $with_fn<I: IntoIterator<Item = S>, S: Into<String>>(mut self, i: I) -> Self {
        Arc::make_mut(&mut self.$field).extend(i.into_iter().map(Into::into));
        self
      }
      pub fn $get_fn(&self) -> &HashSet<String> {
        &self.$field
      }
    )+
  };
}

impl WasmCapabilitySet {
  pub fn deny_all() -> Self {
    Self::default()
  }

  pub fn from_manifest(m: &WasmPluginManifest) -> Result<Self, WasmHostError> {
    Ok(Self {
      allowed_inject: Arc::new(m.inject.clone()),
      allowed_events: Arc::new(m.allowed_events.clone()),
      allowed_outbound_hosts: Arc::new(OutboundHostMatcher::compile(m.allowed_outbound_hosts.iter().map(String::as_str))?),
      allowed_env: Arc::new(m.allowed_env.clone()),
      allowed_kv_stores: Arc::new(m.allowed_kv_stores.clone()),
      allowed_variables: Arc::new(m.allowed_variables.clone()),
      allowed_provides: Arc::new(m.allowed_provides.clone()),
    })
  }

  cap_set_accessors! {
    with_allowed_inject, allowed_inject => allowed_inject;
    with_allowed_events, allowed_events => allowed_events;
    with_allowed_env, allowed_env => allowed_env;
    with_allowed_kv_stores, allowed_kv_stores => allowed_kv_stores;
    with_allowed_variables, allowed_variables => allowed_variables;
    with_allowed_provides, allowed_provides => allowed_provides;
  }

  pub fn with_allowed_outbound_hosts<I: IntoIterator<Item = S>, S: AsRef<str>>(mut self, hosts: I) -> Result<Self, WasmHostError> {
    let pats: Vec<S> = hosts.into_iter().collect();
    let compiled = OutboundHostMatcher::compile(pats.iter().map(AsRef::as_ref))?;
    if self.allowed_outbound_hosts.is_empty() {
      self.allowed_outbound_hosts = Arc::new(compiled);
    } else {
      Arc::make_mut(&mut self.allowed_outbound_hosts).merge(compiled);
    }
    Ok(self)
  }
  pub fn allowed_outbound_hosts(&self) -> &OutboundHostMatcher {
    &self.allowed_outbound_hosts
  }

  pub fn is_empty(&self) -> bool {
    self.allowed_inject.is_empty()
      && self.allowed_events.is_empty()
      && self.allowed_outbound_hosts.is_empty()
      && self.allowed_env.is_empty()
      && self.allowed_kv_stores.is_empty()
      && self.allowed_variables.is_empty()
      && self.allowed_provides.is_empty()
  }

  pub fn merge(&self, other: &Self) -> Self {
    fn union(a: &Arc<HashSet<String>>, b: &Arc<HashSet<String>>) -> Arc<HashSet<String>> {
      if a.is_empty() {
        return Arc::clone(b);
      }
      if b.is_empty() || Arc::ptr_eq(a, b) {
        return Arc::clone(a);
      }
      let mut out = (**a).clone();
      out.extend(b.iter().cloned());
      Arc::new(out)
    }
    let allowed_outbound_hosts = if self.allowed_outbound_hosts.is_empty() {
      Arc::clone(&other.allowed_outbound_hosts)
    } else if other.allowed_outbound_hosts.is_empty() || Arc::ptr_eq(&self.allowed_outbound_hosts, &other.allowed_outbound_hosts) {
      Arc::clone(&self.allowed_outbound_hosts)
    } else {
      let mut merged = (*self.allowed_outbound_hosts).clone();
      merged.merge((*other.allowed_outbound_hosts).clone());
      Arc::new(merged)
    };
    Self {
      allowed_inject: union(&self.allowed_inject, &other.allowed_inject),
      allowed_events: union(&self.allowed_events, &other.allowed_events),
      allowed_outbound_hosts,
      allowed_env: union(&self.allowed_env, &other.allowed_env),
      allowed_kv_stores: union(&self.allowed_kv_stores, &other.allowed_kv_stores),
      allowed_variables: union(&self.allowed_variables, &other.allowed_variables),
      allowed_provides: union(&self.allowed_provides, &other.allowed_provides),
    }
  }

  pub fn clamp_to(&self, ceiling: &Self) -> Self {
    fn intersect(a: &Arc<HashSet<String>>, b: &Arc<HashSet<String>>) -> Arc<HashSet<String>> {
      if a.is_empty() || b.is_empty() {
        return Arc::new(HashSet::new());
      }
      if Arc::ptr_eq(a, b) {
        return Arc::clone(a);
      }
      let (small, large) = if a.len() <= b.len() { (a, b) } else { (b, a) };
      Arc::new(small.iter().filter(|k| large.contains(*k)).cloned().collect())
    }
    Self {
      allowed_inject: intersect(&self.allowed_inject, &ceiling.allowed_inject),
      allowed_events: intersect(&self.allowed_events, &ceiling.allowed_events),
      allowed_outbound_hosts: Arc::new(self.allowed_outbound_hosts.clamp_to(&ceiling.allowed_outbound_hosts)),
      allowed_env: intersect(&self.allowed_env, &ceiling.allowed_env),
      allowed_kv_stores: intersect(&self.allowed_kv_stores, &ceiling.allowed_kv_stores),
      allowed_variables: intersect(&self.allowed_variables, &ceiling.allowed_variables),
      allowed_provides: intersect(&self.allowed_provides, &ceiling.allowed_provides),
    }
  }

  pub fn clamp_to_policy(&self, policy: &WasmCapabilityCeilingPolicy, trust_verified: bool) -> Self {
    self.clamp_to_policy_for_plugin(policy, "", trust_verified)
  }

  pub fn clamp_to_policy_for_plugin(&self, policy: &WasmCapabilityCeilingPolicy, plugin_name: &str, trust_verified: bool) -> Self {
    match policy {
      WasmCapabilityCeilingPolicy::Allowlist(ceiling) => self.clamp_to(ceiling),
      WasmCapabilityCeilingPolicy::PerPlugin { ceilings, default } => {
        let key = plugin_name.trim();
        self.clamp_to(if key.is_empty() { default } else { ceilings.get(key).unwrap_or(default) })
      }
      WasmCapabilityCeilingPolicy::TrustGatedPassthrough { fallback } => {
        if trust_verified {
          self.clone()
        } else {
          self.clamp_to(fallback)
        }
      }
    }
  }
}

#[derive(Debug, Clone)]
pub enum WasmCapabilityCeilingPolicy {
  Allowlist(WasmCapabilitySet),
  PerPlugin { ceilings: Arc<HashMap<String, WasmCapabilitySet>>, default: WasmCapabilitySet },
  TrustGatedPassthrough { fallback: WasmCapabilitySet },
}

impl Default for WasmCapabilityCeilingPolicy {
  fn default() -> Self {
    Self::deny_all()
  }
}

impl WasmCapabilityCeilingPolicy {
  pub fn deny_all() -> Self {
    Self::Allowlist(WasmCapabilitySet::deny_all())
  }

  pub fn allowlist(capabilities: WasmCapabilitySet) -> Self {
    Self::Allowlist(capabilities)
  }

  pub fn per_plugin(ceilings: impl Into<Arc<HashMap<String, WasmCapabilitySet>>>) -> Self {
    Self::PerPlugin { ceilings: ceilings.into(), default: WasmCapabilitySet::deny_all() }
  }

  pub fn per_plugin_with_default(ceilings: impl Into<Arc<HashMap<String, WasmCapabilitySet>>>, default: WasmCapabilitySet) -> Self {
    Self::PerPlugin { ceilings: ceilings.into(), default }
  }

  pub fn trust_gated_passthrough() -> Self {
    Self::TrustGatedPassthrough { fallback: WasmCapabilitySet::deny_all() }
  }

  pub fn trust_gated_passthrough_with_fallback(fallback: WasmCapabilitySet) -> Self {
    Self::TrustGatedPassthrough { fallback }
  }

  pub fn as_allowlist(&self) -> &WasmCapabilitySet {
    match self {
      Self::Allowlist(caps) | Self::PerPlugin { default: caps, .. } | Self::TrustGatedPassthrough { fallback: caps } => caps,
    }
  }

  fn as_allowlist_mut(&mut self) -> &mut WasmCapabilitySet {
    match self {
      Self::Allowlist(caps) | Self::PerPlugin { default: caps, .. } | Self::TrustGatedPassthrough { fallback: caps } => caps,
    }
  }

  pub fn ceiling_for_plugin(&self, plugin_name: &str) -> &WasmCapabilitySet {
    match self {
      Self::Allowlist(caps) => caps,
      Self::PerPlugin { ceilings, default } => {
        let key = plugin_name.trim();
        if key.is_empty() { default } else { ceilings.get(key).unwrap_or(default) }
      }
      Self::TrustGatedPassthrough { fallback } => fallback,
    }
  }

  pub fn is_per_plugin(&self) -> bool {
    matches!(self, Self::PerPlugin { .. })
  }

  pub fn per_plugin_ceilings(&self) -> Option<&HashMap<String, WasmCapabilitySet>> {
    match self {
      Self::PerPlugin { ceilings, .. } => Some(ceilings.as_ref()),
      _ => None,
    }
  }

  pub fn is_trust_gated_passthrough(&self) -> bool {
    matches!(self, Self::TrustGatedPassthrough { .. })
  }
}

struct FiberSubEntry {
  topic: String,
  wire: Arc<Wire>,
  seen_slots: HashSet<u64>,
}

struct FiberServiceEntry {
  name: String,
  wire: Arc<Wire>,
  ctx_disposable: Disposable,
}

#[derive(Default)]
struct RegistryInner {
  closed: bool,
  subs_by_topic: HashMap<String, FiberSubEntry>,
  provided_services: HashMap<String, FiberServiceEntry>,
  service_listener: Option<Disposable>,
}

const UNCACHED_SERVICE_EPOCH: u64 = u64::MAX;

struct PluginResourceRegistry {
  fiber_id: u64,
  max_subscriptions: usize,
  max_provided_services: usize,
  next_slot_id: AtomicU64,
  service_epoch: Arc<AtomicU64>,
  provide_lock: Mutex<()>,
  inner: Mutex<RegistryInner>,
}

impl PluginResourceRegistry {
  fn new(ctx: &Context, max_subscriptions: usize, max_provided_services: usize) -> Arc<Self> {
    let service_epoch = Arc::new(AtomicU64::new(0));
    let ep = Arc::clone(&service_epoch);
    let listener = ctx
      .services()
      .on_service(move |_| {
        let _ = ep.try_update(Ordering::Release, Ordering::Acquire, |c| {
          if c == UNCACHED_SERVICE_EPOCH {
            None
          } else if c >= UNCACHED_SERVICE_EPOCH - 1 {
            Some(UNCACHED_SERVICE_EPOCH)
          } else {
            Some(c + 1)
          }
        });
        Ok(())
      })
      .ok();
    if listener.is_none() {
      service_epoch.store(UNCACHED_SERVICE_EPOCH, Ordering::Release);
    }
    Arc::new(Self {
      fiber_id: ctx.fiber().id(),
      max_subscriptions,
      max_provided_services,
      next_slot_id: AtomicU64::new(1),
      service_epoch,
      provide_lock: Mutex::new(()),
      inner: Mutex::new(RegistryInner { service_listener: listener, ..Default::default() }),
    })
  }

  fn fiber_id(&self) -> u64 {
    self.fiber_id
  }

  fn service_epoch(&self) -> u64 {
    self.service_epoch.load(Ordering::Acquire)
  }

  fn alloc_slot_id(&self) -> u64 {
    self.next_slot_id.fetch_add(1, Ordering::Relaxed)
  }

  fn check_capacity(closed: bool, len: usize, max: usize, kind: &str) -> Result<(), String> {
    if closed {
      Err("plugin resource registry is closed".into())
    } else if len >= max {
      Err(format!("{kind} limit exceeded: max {max} {kind}s allowed"))
    } else {
      Ok(())
    }
  }

  fn subscribe(&self, slot_id: u64, root: &Context, topic: String, event_tx: mpsc::Sender<SharedWasmEvent>, observer: Option<WasmPluginObserver>) -> Result<(), String> {
    {
      let mut g = lock(&self.inner);
      if !g.closed
        && let Some(entry) = g.subs_by_topic.get_mut(&topic)
      {
        entry.seen_slots.insert(slot_id);
        return Ok(());
      }
      Self::check_capacity(g.closed, g.subs_by_topic.len(), self.max_subscriptions, "subscription")?;
    }
    let wire = Wire::for_context(root)?;
    wire.subscribe(root, self.fiber_id, &topic, event_tx, observer)?;
    let mut g = lock(&self.inner);
    if !g.closed
      && let Some(entry) = g.subs_by_topic.get_mut(&topic)
    {
      entry.seen_slots.insert(slot_id);
      drop(g);
      wire.unsubscribe(self.fiber_id, &topic);
      return Ok(());
    }
    if let Err(err) = Self::check_capacity(g.closed, g.subs_by_topic.len(), self.max_subscriptions, "subscription") {
      drop(g);
      wire.unsubscribe(self.fiber_id, &topic);
      return Err(err);
    }
    g.subs_by_topic.insert(topic.clone(), FiberSubEntry { topic, wire, seen_slots: HashSet::from([slot_id]) });
    Ok(())
  }

  fn provide(&self, ctx: &Context, service: String, rpc: Arc<WasmRpcService>) -> Result<(), String> {
    {
      let g = lock(&self.inner);
      if g.closed {
        return Err("plugin resource registry is closed".into());
      }
      if g.provided_services.contains_key(&service) {
        return Ok(());
      }
    }
    let _provide_guard = lock(&self.provide_lock);
    {
      let g = lock(&self.inner);
      if !g.closed && g.provided_services.contains_key(&service) {
        return Ok(());
      }
      Self::check_capacity(g.closed, g.provided_services.len(), self.max_provided_services, "provided service")?;
    }
    let wire = Wire::for_context(ctx)?;
    let ctx_disposable = ctx.provide_named(&service, Arc::clone(&rpc)).map_err(|e| format!("service \"{service}\" is already registered: {e}"))?;
    if let Err(err) = wire.try_serve(self.fiber_id, service.clone(), rpc) {
      let _ = ctx_disposable.dispose_sync();
      return Err(err);
    }
    let mut g = lock(&self.inner);
    if !g.closed && g.provided_services.contains_key(&service) {
      drop(g);
      let _ = ctx_disposable.dispose_sync();
      return Ok(());
    }
    if let Err(err) = Self::check_capacity(g.closed, g.provided_services.len(), self.max_provided_services, "provided service") {
      drop(g);
      wire.unserve_owned(self.fiber_id, &service);
      let _ = ctx_disposable.dispose_sync();
      return Err(err);
    }
    g.provided_services.insert(service.clone(), FiberServiceEntry { name: service, wire, ctx_disposable });
    Ok(())
  }

  fn close(&self) {
    self.service_epoch.store(UNCACHED_SERVICE_EPOCH, Ordering::Release);
    lock(&self.inner).closed = true;
  }

  fn drain_all(&self) {
    self.service_epoch.store(UNCACHED_SERVICE_EPOCH, Ordering::Release);
    let (subs, svcs, listener) = {
      let mut g = lock(&self.inner);
      g.closed = true;
      (g.subs_by_topic.drain().map(|(_, v)| v).collect::<Vec<_>>(), g.provided_services.drain().map(|(_, v)| v).collect::<Vec<_>>(), g.service_listener.take())
    };
    if let Some(l) = listener {
      let _ = l.dispose_sync();
    }
    for sub in subs {
      sub.wire.unsubscribe(self.fiber_id, &sub.topic);
    }
    for svc in svcs {
      svc.wire.unserve_owned(self.fiber_id, &svc.name);
      let _ = svc.ctx_disposable.dispose_sync();
    }
  }
}

impl Drop for PluginResourceRegistry {
  fn drop(&mut self) {
    self.drain_all();
  }
}

#[derive(Clone)]
pub struct WasmRpcCallerContext {
  owner_id: Option<u64>,
  plugin_name: Option<Arc<str>>,
  ctx: Option<Context>,
  plugin_handle: Option<WasmPluginHandleSlot>,
  capability_source: CapabilitySource,
  fs_root: Option<Arc<str>>,
  capabilities: Option<WasmCapabilitySet>,
  limits: Arc<WasmResourceLimits>,
  trusted: bool,
  active_event_hops: Arc<AtomicU8>,
}

impl WasmRpcCallerContext {
  pub fn host() -> Self {
    Self {
      owner_id: None,
      plugin_name: None,
      ctx: None,
      plugin_handle: None,
      capability_source: CapabilitySource::Loader,
      fs_root: None,
      capabilities: None,
      limits: Arc::new(WasmResourceLimits::default()),
      trusted: true,
      active_event_hops: Arc::new(AtomicU8::new(0)),
    }
  }

  pub fn for_plugin(owner_id: u64, allowed_events: Arc<HashSet<String>>, limits: &WasmResourceLimits) -> Self {
    Self { owner_id: Some(owner_id), capabilities: Some(WasmCapabilitySet { allowed_events, ..WasmCapabilitySet::deny_all() }), limits: Arc::new(limits.clone()), trusted: false, ..Self::host() }
  }

  opt_builders! {
    with_plugin_name(n: impl Into<Arc<str>>) => plugin_name = Some(n.into());
    with_capability_source(s: CapabilitySource) => capability_source = s;
    with_fs_root(r: Option<String>) => fs_root = r.map(Arc::from);
    with_context(v: Context) => ctx = Some(v);
    with_plugin_handle(v: WasmPluginHandleSlot) => plugin_handle = Some(v);
    with_trusted(t: bool) => trusted = t;
  }
  fn set_active_event_hops(&self, h: u8) {
    self.active_event_hops.store(h, Ordering::Release);
  }

  pub fn owner_id(&self) -> Option<u64> {
    self.owner_id
  }
  pub fn capability_source(&self) -> CapabilitySource {
    self.capability_source
  }
  pub fn fs_root(&self) -> Option<&str> {
    self.fs_root.as_deref()
  }
  pub fn plugin_name(&self) -> Option<&str> {
    self.plugin_name.as_deref()
  }
  pub fn is_host(&self) -> bool {
    self.owner_id.is_none()
  }
  pub fn is_trusted(&self) -> bool {
    self.trusted
  }
  pub fn ctx(&self) -> Option<&Context> {
    self.ctx.as_ref()
  }
  pub fn plugin_handle(&self) -> Option<&WasmPluginHandleSlot> {
    self.plugin_handle.as_ref()
  }
  pub fn active_event_hops(&self) -> u8 {
    self.active_event_hops.load(Ordering::Acquire)
  }
  pub fn allowed_variables(&self) -> Option<&HashSet<String>> {
    self.capabilities.as_ref().map(|c| c.allowed_variables())
  }

  fn deny(&self, k: &str, t: &str, f: &str) -> String {
    format_capability_denial_with_source(self.plugin_name(), k, t, f, self.capability_source)
  }

  fn check_set(&self, kind: &str, target: &str, field: &str, get: impl FnOnce(&WasmCapabilitySet) -> &HashSet<String>) -> Result<(), String> {
    if self.capabilities.as_ref().is_some_and(|c| !get(c).contains(target)) {
      return Err(self.deny(kind, target, field));
    }
    Ok(())
  }

  pub fn check_event_capability(&self, ev: &str) -> Result<(), String> {
    self.check_set("event", ev, "allowed_events", WasmCapabilitySet::allowed_events)
  }

  pub fn check_inject_capability(&self, service: &str) -> Result<(), String> {
    self.check_set("injected service", service, "inject", WasmCapabilitySet::allowed_inject)
  }

  pub fn check_outbound_host(&self, url: &Url) -> Result<(), String> {
    if self.capabilities.as_ref().is_some_and(|c| !c.allowed_outbound_hosts().is_allowed(url)) {
      let target = match (url.host_str(), url.port_or_known_default()) {
        (Some(h), Some(p)) => format!("{}://{h}:{p}", url.scheme()),
        (Some(h), None) => format!("{}://{h}", url.scheme()),
        _ => url.as_str().to_owned(),
      };
      return Err(self.deny("outbound host", &target, "allowed_outbound_hosts"));
    }
    Ok(())
  }

  pub fn is_env_key_allowed(&self, k: &str) -> bool {
    self.capabilities.as_ref().is_none_or(|c| c.allowed_env().contains(k))
  }
  pub fn check_env_key(&self, k: &str) -> Result<(), String> {
    self.check_set("env key", k, "allowed_env", WasmCapabilitySet::allowed_env)
  }

  pub fn check_kv_store(&self, s: &str) -> Result<(), String> {
    self.check_set("kv store", s, "allowed_kv_stores", WasmCapabilitySet::allowed_kv_stores)
  }

  pub fn is_variable_allowed(&self, k: &str) -> bool {
    self.capabilities.as_ref().is_none_or(|c| c.allowed_variables().contains(k))
  }
  pub fn check_variable(&self, k: &str) -> Result<(), String> {
    self.check_set("variable", k, "allowed_variables", WasmCapabilitySet::allowed_variables)
  }

  fn check_provide_capability(&self, service: &str) -> Result<(), String> {
    self.check_set("provided service", service, "allowed_provides", WasmCapabilitySet::allowed_provides)?;
    if is_reserved_service_name(service) {
      return Err(format!("cannot provide reserved host service \"{service}\""));
    }
    Ok(())
  }

  pub fn next_event_hops(&self, ev: &str) -> Result<u8, String> {
    self.active_event_hops().checked_add(1).filter(|&h| h <= self.max_event_hops()).ok_or_else(|| format!("event hop limit exceeded: max {} hops allowed for \"{ev}\"", self.max_event_hops()))
  }
}

macro_rules! caller_cap_setters {
  ($($fn:ident($ty:ty) => $field:ident);+ $(;)?) => {
    impl WasmRpcCallerContext {
      $(
        pub fn $fn(mut self, v: $ty) -> Self {
          self.capabilities.get_or_insert_with(WasmCapabilitySet::deny_all).$field = v;
          self
        }
      )+
    }
  };
}
caller_cap_setters! {
  with_allowed_inject(Arc<HashSet<String>>) => allowed_inject;
  with_allowed_outbound_hosts(Arc<OutboundHostMatcher>) => allowed_outbound_hosts;
  with_allowed_env(Arc<HashSet<String>>) => allowed_env;
  with_allowed_kv_stores(Arc<HashSet<String>>) => allowed_kv_stores;
  with_allowed_variables(Arc<HashSet<String>>) => allowed_variables;
}

macro_rules! caller_limit_getters {
  ($($field:ident: $ty:ty),+ $(,)?) => {
    impl WasmRpcCallerContext {
      $(
        pub fn $field(&self) -> $ty {
          self.limits.$field
        }
      )+
    }
  };
}
caller_limit_getters!(
  max_payload_bytes: usize,
  max_event_hops: u8,
  max_routes_per_plugin: usize,
  max_head_hooks_per_plugin: usize,
  max_active_timers: usize,
  min_timer_interval_ms: u64,
  max_outbound_http_timeout_ms: u64,
  max_open_http_streams: usize,
  max_inbound_stream_bytes: usize,
);

enum WasmRpcOutput {
  Ready(Result<Vec<u8>, String>),
  Future(BoxFuture<'static, Result<Vec<u8>, String>>),
}

type WasmRpcDispatchHandler = Arc<dyn Fn(&WasmRpcCallerContext, &str, Vec<u8>) -> WasmRpcOutput + Send + Sync + 'static>;
type WasmRpcBorrowedSyncHandler = Arc<dyn Fn(&WasmRpcCallerContext, &str, &[u8]) -> Result<Vec<u8>, String> + Send + Sync + 'static>;

#[derive(Clone)]
enum WasmRpcHandler {
  Dynamic(WasmRpcDispatchHandler),
  SyncBorrowed(WasmRpcBorrowedSyncHandler),
}

#[derive(Clone)]
pub struct WasmRpcService {
  name: String,
  handler: WasmRpcHandler,
}

impl WasmRpcService {
  pub fn new<F: Fn(&str, Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>> + Send + Sync + 'static>(n: impl Into<String>, h: F) -> Self {
    let h = Arc::new(h);
    Self { name: n.into(), handler: WasmRpcHandler::Dynamic(Arc::new(move |_, m, p| WasmRpcOutput::Future(h(m, p)))) }
  }

  pub fn new_with_context<F: Fn(&WasmRpcCallerContext, &str, Vec<u8>) -> BoxFuture<'static, Result<Vec<u8>, String>> + Send + Sync + 'static>(n: impl Into<String>, h: F) -> Self {
    let h = Arc::new(h);
    Self { name: n.into(), handler: WasmRpcHandler::Dynamic(Arc::new(move |c, m, p| WasmRpcOutput::Future(h(c, m, p)))) }
  }

  pub fn new_sync<F: Fn(&str, Vec<u8>) -> Result<Vec<u8>, String> + Send + Sync + 'static>(n: impl Into<String>, h: F) -> Self {
    let h = Arc::new(h);
    Self { name: n.into(), handler: WasmRpcHandler::Dynamic(Arc::new(move |_, m, p| WasmRpcOutput::Ready(h(m, p)))) }
  }

  pub fn new_sync_with_context<F: Fn(&WasmRpcCallerContext, &str, Vec<u8>) -> Result<Vec<u8>, String> + Send + Sync + 'static>(n: impl Into<String>, h: F) -> Self {
    let h = Arc::new(h);
    Self { name: n.into(), handler: WasmRpcHandler::Dynamic(Arc::new(move |c, m, p| WasmRpcOutput::Ready(h(c, m, p)))) }
  }

  pub fn new_sync_borrowed_with_context<F: Fn(&WasmRpcCallerContext, &str, &[u8]) -> Result<Vec<u8>, String> + Send + Sync + 'static>(n: impl Into<String>, h: F) -> Self {
    Self { name: n.into(), handler: WasmRpcHandler::SyncBorrowed(Arc::new(h)) }
  }

  pub fn name(&self) -> &str {
    &self.name
  }

  pub async fn call(&self, method: &str, payload: Vec<u8>) -> Result<Vec<u8>, String> {
    static HOST: LazyLock<WasmRpcCallerContext> = LazyLock::new(WasmRpcCallerContext::host);
    self.call_with_context(&HOST, method, payload).await
  }

  fn dispatch_sync_borrowed(&self, caller: &WasmRpcCallerContext, method: &str, payload: &[u8]) -> Option<Result<Vec<u8>, String>> {
    match &self.handler {
      WasmRpcHandler::SyncBorrowed(h) => Some(h(caller, method, payload)),
      WasmRpcHandler::Dynamic(_) => None,
    }
  }

  fn dispatch_with_context(&self, caller: &WasmRpcCallerContext, method: &str, payload: Vec<u8>) -> WasmRpcOutput {
    match &self.handler {
      WasmRpcHandler::Dynamic(h) => h(caller, method, payload),
      WasmRpcHandler::SyncBorrowed(h) => WasmRpcOutput::Ready(h(caller, method, &payload)),
    }
  }

  pub async fn call_with_context(&self, caller: &WasmRpcCallerContext, method: &str, payload: Vec<u8>) -> Result<Vec<u8>, String> {
    match self.dispatch_with_context(caller, method, payload) {
      WasmRpcOutput::Ready(r) => r,
      WasmRpcOutput::Future(f) => f.await,
    }
  }
}

const STDIO_WRITE_BUDGET: usize = 64 * 1024;

struct DeniedWallClock;
impl HostWallClock for DeniedWallClock {
  fn resolution(&self) -> Duration {
    Duration::from_secs(1)
  }
  fn now(&self) -> Duration {
    Duration::ZERO
  }
}

struct DeniedMonotonicClock;
impl HostMonotonicClock for DeniedMonotonicClock {
  fn resolution(&self) -> u64 {
    1_000_000_000
  }
  fn now(&self) -> u64 {
    0
  }
}

#[derive(Default)]
struct BoundedStdioBuffer {
  bytes: Vec<u8>,
  current_line_len: usize,
}

#[derive(Clone)]
struct BoundedStdioStream {
  buffer: Arc<Mutex<BoundedStdioBuffer>>,
  max_line_bytes: usize,
  max_buffer_bytes: usize,
  non_empty: Arc<AtomicBool>,
}

impl BoundedStdioStream {
  fn new(max_line_bytes: usize, max_buffer_bytes: usize) -> Self {
    Self { buffer: Arc::new(Mutex::new(BoundedStdioBuffer::default())), max_line_bytes: max_line_bytes.min(max_buffer_bytes), max_buffer_bytes, non_empty: Arc::new(AtomicBool::new(false)) }
  }
  fn disabled() -> Self {
    Self::new(0, 0)
  }
  fn is_non_empty(&self) -> bool {
    self.non_empty.load(Ordering::Acquire)
  }
  fn write_bytes(&self, bytes: &[u8]) {
    if self.max_buffer_bytes == 0 || self.max_line_bytes == 0 || bytes.is_empty() {
      return;
    }
    let mut g = lock(&self.buffer);
    let mut cursor = bytes;
    while !cursor.is_empty() && g.bytes.len() < self.max_buffer_bytes {
      let (seg, nl, rest) = match cursor.iter().position(|&b| b == b'\n') {
        Some(p) => (&cursor[..p], true, &cursor[p + 1..]),
        None => (cursor, false, &[][..]),
      };
      if !seg.is_empty() {
        let take = seg.len().min(self.max_line_bytes.saturating_sub(g.current_line_len)).min(self.max_buffer_bytes.saturating_sub(g.bytes.len()));
        if take > 0 {
          g.bytes.extend_from_slice(&seg[..take]);
          g.current_line_len = g.current_line_len.saturating_add(take);
          self.non_empty.store(true, Ordering::Release);
        }
      }
      if nl {
        if g.bytes.len() < self.max_buffer_bytes {
          g.bytes.push(b'\n');
          self.non_empty.store(true, Ordering::Release);
        }
        g.current_line_len = 0;
      }
      cursor = rest;
    }
  }
  fn drain_bytes(&self) -> Vec<u8> {
    if !self.is_non_empty() {
      return Vec::new();
    }
    let mut g = lock(&self.buffer);
    self.non_empty.store(false, Ordering::Release);
    g.current_line_len = 0;
    std::mem::take(&mut g.bytes)
  }
}

impl IsTerminal for BoundedStdioStream {
  fn is_terminal(&self) -> bool {
    false
  }
}

impl AsyncWrite for BoundedStdioStream {
  fn poll_write(self: Pin<&mut Self>, _: &mut TaskContext<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    self.write_bytes(buf);
    Poll::Ready(Ok(buf.len()))
  }
  fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
    Poll::Ready(Ok(()))
  }
  fn poll_shutdown(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
    Poll::Ready(Ok(()))
  }
}

impl StdoutStream for BoundedStdioStream {
  fn async_stream(&self) -> Box<dyn AsyncWrite + Send + Sync> {
    Box::new(self.clone())
  }
  fn p2_stream(&self) -> Box<dyn OutputStream> {
    if self.max_buffer_bytes == 0 || self.max_line_bytes == 0 { Box::new(SinkOutputStream) } else { Box::new(AsyncWriteStream::new(STDIO_WRITE_BUDGET, Pin::from(self.async_stream()))) }
  }
}

struct TrackingStoreLimits {
  inner: StoreLimits,
  current_memory_bytes: usize,
}

impl TrackingStoreLimits {
  const fn new(inner: StoreLimits) -> Self {
    Self { inner, current_memory_bytes: 0 }
  }
}

impl ResourceLimiter for TrackingStoreLimits {
  fn memory_growing(&mut self, current: usize, desired: usize, maximum: Option<usize>) -> wasmtime::Result<bool> {
    let allowed = self.inner.memory_growing(current, desired, maximum)?;
    if allowed {
      self.current_memory_bytes = self.current_memory_bytes.saturating_sub(current).saturating_add(desired);
    }
    Ok(allowed)
  }

  fn table_growing(&mut self, current: usize, desired: usize, maximum: Option<usize>) -> wasmtime::Result<bool> {
    self.inner.table_growing(current, desired, maximum)
  }

  fn memory_grow_failed(&mut self, error: wasmtime::Error) -> wasmtime::Result<()> {
    self.inner.memory_grow_failed(error)
  }

  fn table_grow_failed(&mut self, error: wasmtime::Error) -> wasmtime::Result<()> {
    self.inner.table_grow_failed(error)
  }

  fn instances(&self) -> usize {
    self.inner.instances()
  }

  fn tables(&self) -> usize {
    self.inner.tables()
  }

  fn memories(&self) -> usize {
    self.inner.memories()
  }
}

pub struct WasmStoreState {
  limits: TrackingStoreLimits,
  wasi_ctx: wasmtime_wasi::WasiCtx,
  wasi_table: wasmtime_wasi::ResourceTable,
  #[cfg(feature = "wasi-http")]
  wasi_http: wasi_http::WasiHttpHostState,
  stdout_stream: BoundedStdioStream,
  stderr_stream: BoundedStdioStream,
  max_stdio_line_bytes: usize,
  max_stdio_buffer_bytes: usize,
  log_sink: Option<WasmLogSink>,
  ctx: Context,
  root_ctx: Context,
  wire: Option<Arc<Wire>>,
  inject: Inject,
  caller_context: Arc<WasmRpcCallerContext>,
  event_tx: mpsc::Sender<SharedWasmEvent>,
  observer: Option<WasmPluginObserver>,
  slot_id: u64,
  resources: Arc<PluginResourceRegistry>,
  service_cache: HashMap<String, Arc<WasmRpcService>>,
  service_cache_epoch: (u64, u64),
  host_calls_used: u32,
  invocation_fuel_budget: Option<u64>,
}

impl wasmtime_wasi::WasiView for WasmStoreState {
  fn ctx(&mut self) -> wasmtime_wasi::WasiCtxView<'_> {
    wasmtime_wasi::WasiCtxView { ctx: &mut self.wasi_ctx, table: &mut self.wasi_table }
  }
}

impl Drop for WasmStoreState {
  fn drop(&mut self) {
    self.flush_stdio();
  }
}

impl WasmStoreState {
  fn current_memory_bytes(&self) -> usize {
    self.limits.current_memory_bytes
  }

  #[allow(clippy::too_many_arguments)]
  fn new_with_capabilities(
    plugin_name: Arc<str>, ctx: Context, inject: Inject, limits: Arc<WasmResourceLimits>, wp: &WasmWasiPolicy, fs_root: Option<Arc<str>>, cap: &WasmCapabilitySet, capability_source: CapabilitySource,
    event_tx: mpsc::Sender<SharedWasmEvent>, observer: Option<WasmPluginObserver>, handle_slot: Option<WasmPluginHandleSlot>, resources: Arc<PluginResourceRegistry>, log_sink: Option<WasmLogSink>,
    trusted: bool, #[cfg(feature = "wasi-http")] wasi_http: wasi_http::WasiHttpHostState,
  ) -> Result<Self, WasmHostError> {
    let slot_id = resources.alloc_slot_id();
    let max_buf = wp.max_stdio_buffer_bytes.unwrap_or(limits.effective_max_stdio_buffer_bytes()).min(limits.effective_max_stdio_buffer_bytes());
    let max_line = wp.max_stdio_line_bytes.unwrap_or(limits.effective_max_stdio_line_bytes()).min(limits.effective_max_stdio_line_bytes()).min(max_buf);
    let mk = |allow: bool| if allow { BoundedStdioStream::new(max_line, max_buf) } else { BoundedStdioStream::disabled() };
    let (stdout_stream, stderr_stream) = (mk(wp.effective_allow_stdout()), mk(wp.effective_allow_stderr()));
    let mut wb = wasmtime_wasi::WasiCtxBuilder::new();
    wb.stdout(stdout_stream.clone()).stderr(stderr_stream.clone());
    if !wp.args.is_empty() {
      wb.args(&wp.args);
    }
    if !wp.env.is_empty() {
      let env: Vec<(&str, &str)> = wp.env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
      wb.envs(&env);
    }
    if !wp.allow_wall_clock {
      wb.wall_clock(DeniedWallClock);
    }
    if !wp.allow_monotonic_clock {
      wb.monotonic_clock(DeniedMonotonicClock);
    }
    for mount in &wp.preopened_dirs {
      let canon_host =
        std::fs::canonicalize(&mount.host_path).map_err(|e| WasmHostError::CapabilityDenied(format!("failed to canonicalize WASI preopened host directory {:?}: {e}", mount.host_path)))?;
      if !canon_host.is_dir() {
        return Err(WasmHostError::CapabilityDenied(format!("WASI preopened host path {:?} is not a directory", mount.host_path)));
      }
      let perms = match mount.mode {
        WasmWasiPreopenMode::ReadOnly => FsPerms::ReadOnly,
        WasmWasiPreopenMode::ReadWrite => FsPerms::ReadWrite,
      };
      wb.preopened_dir(&canon_host, &mount.guest_path, perms)
        .map_err(|e| WasmHostError::CapabilityDenied(format!("failed to configure WASI preopened directory {:?} -> {:?}: {e}", mount.host_path, mount.guest_path)))?;
    }
    let store_limits = TrackingStoreLimits::new(limits.build_store_limits());
    let invocation_fuel_budget = limits.effective_init_fuel();
    let caller_context = Arc::new(WasmRpcCallerContext {
      owner_id: Some(ctx.fiber().id()),
      plugin_name: Some(plugin_name),
      ctx: Some(ctx.clone()),
      plugin_handle: handle_slot,
      capability_source,
      fs_root,
      capabilities: Some(cap.clone()),
      limits,
      trusted,
      active_event_hops: Arc::new(AtomicU8::new(0)),
    });
    let root_ctx = ctx.root();
    let wire = Wire::for_context(&root_ctx).ok();
    let service_cache_epoch = (resources.service_epoch(), wire.as_ref().map_or(0, |w| w.service_epoch()));
    Ok(Self {
      limits: store_limits,
      wasi_ctx: wb.build(),
      wasi_table: wasmtime_wasi::ResourceTable::new(),
      #[cfg(feature = "wasi-http")]
      wasi_http,
      stdout_stream,
      stderr_stream,
      max_stdio_line_bytes: max_line,
      max_stdio_buffer_bytes: max_buf,
      log_sink,
      ctx,
      root_ctx,
      wire,
      inject,
      caller_context,
      event_tx,
      observer,
      slot_id,
      service_cache_epoch,
      service_cache: HashMap::new(),
      resources,
      host_calls_used: 0,
      invocation_fuel_budget,
    })
  }

  fn plugin_name(&self) -> &str {
    self.caller_context.plugin_name().unwrap_or("")
  }

  fn set_active_event_hops(&mut self, h: u8) {
    self.caller_context.set_active_event_hops(h);
  }

  fn reset_host_call_budget(&mut self, fuel_budget: Option<u64>) {
    self.host_calls_used = 0;
    self.invocation_fuel_budget = fuel_budget;
  }

  pub fn ctx(&self) -> &Context {
    &self.ctx
  }

  pub fn inject(&self) -> &Inject {
    &self.inject
  }

  fn emit_stdio_lines(sink: &WasmLogSink, plugin: &str, level: WasmLogLevel, bytes: &[u8], max_line: usize) {
    if bytes.is_empty() || max_line == 0 {
      return;
    }
    let mut start = 0usize;
    while start < bytes.len() {
      let (end, next) = match bytes[start..].iter().position(|&b| b == b'\n') {
        Some(r) => (start + r, start + r + 1),
        None => (bytes.len(), bytes.len()),
      };
      let slice = bytes[start..end].strip_suffix(b"\r").unwrap_or(&bytes[start..end]);
      let lossy = String::from_utf8_lossy(slice);
      sink(plugin, level, &lossy[..lossy.floor_char_boundary(max_line)]);
      start = next;
    }
  }

  fn flush_stdio_inner(&mut self, take_excerpt: bool) -> Option<String> {
    if !self.stdout_stream.is_non_empty() && !self.stderr_stream.is_non_empty() {
      return None;
    }
    let (out, err) = (self.stdout_stream.drain_bytes(), self.stderr_stream.drain_bytes());
    let excerpt = (take_excerpt && !err.is_empty() && self.max_stdio_buffer_bytes > 0)
      .then(|| {
        let lossy = String::from_utf8_lossy(&err);
        let trimmed = lossy.trim();
        let bounded = trimmed[..trimmed.floor_char_boundary(self.max_stdio_buffer_bytes)].trim_end();
        (!bounded.is_empty()).then(|| bounded.to_owned())
      })
      .flatten();
    if let Some(sink) = &self.log_sink {
      let name = self.plugin_name();
      Self::emit_stdio_lines(sink, name, WasmLogLevel::Info, &out, self.max_stdio_line_bytes);
      Self::emit_stdio_lines(sink, name, WasmLogLevel::Error, &err, self.max_stdio_line_bytes);
    }
    excerpt
  }

  fn flush_stdio(&mut self) {
    let _ = self.flush_stdio_inner(false);
  }

  fn flush_stdio_and_take_stderr_excerpt(&mut self) -> Option<String> {
    self.flush_stdio_inner(true)
  }

  fn check_payload_size(&self, len: usize) -> Result<(), String> {
    let max = self.caller_context.max_payload_bytes();
    (len <= max).then_some(()).ok_or_else(|| format!("payload size {len} exceeds maximum allowed {max} bytes"))
  }

  fn check_ident_len(&self, kind: &str, value: &str) -> Result<(), String> {
    let max = MAX_HOST_IDENT_BYTES.min(self.caller_context.max_payload_bytes());
    (value.len() <= max).then_some(()).ok_or_else(|| format!("{kind} length {} exceeds maximum allowed {max} bytes", value.len()))
  }

  fn check_service_capability(&self, service: &str) -> Result<(), String> {
    if !self.inject.contains(service) {
      return Err(self.caller_context.deny("service", service, "inject"));
    }
    if self.caller_context.capability_source() == CapabilitySource::Manifest {
      self.caller_context.check_set("service", service, "inject", WasmCapabilitySet::allowed_inject)?;
    }
    Ok(())
  }

  fn cached_wire_ref(&mut self) -> Option<&Wire> {
    if self.wire.is_none() {
      self.wire = Wire::for_context(&self.root_ctx).ok();
    }
    self.wire.as_deref()
  }

  fn sync_service_cache_epoch(&mut self) -> bool {
    let ctx_epoch = self.resources.service_epoch();
    if ctx_epoch == UNCACHED_SERVICE_EPOCH {
      self.service_cache.clear();
      self.service_cache_epoch = (ctx_epoch, 0);
      return false;
    }
    let wire_epoch = self.cached_wire_ref().map_or(0, |w| w.service_epoch());
    let cur = (ctx_epoch, wire_epoch);
    if self.service_cache_epoch != cur {
      self.service_cache.clear();
      self.service_cache_epoch = cur;
    }
    true
  }

  fn resolve_rpc_service(&mut self, service: &str) -> Result<Arc<WasmRpcService>, String> {
    let cacheable = self.sync_service_cache_epoch();
    if cacheable && let Some(cached) = self.service_cache.get(service) {
      return Ok(Arc::clone(cached));
    }
    let resolved = self.ctx.get_named::<WasmRpcService>(service).map(|svc| svc.into_inner()).or_else(|| self.cached_wire_ref().and_then(|wire| wire.get_service(service)));
    if let Some(svc) = resolved {
      if cacheable {
        self.service_cache.insert(service.to_owned(), Arc::clone(&svc));
      }
      return Ok(svc);
    }
    Err(format!("service \"{service}\" is not registered"))
  }
  fn host_log_str(&self, level: bindings::cordis::plugin::host::Level, message: &str) {
    use bindings::cordis::plugin::host::Level as L;
    let mapped = match level {
      L::Trace => WasmLogLevel::Trace,
      L::Debug => WasmLogLevel::Debug,
      L::Info => WasmLogLevel::Info,
      L::Warn => WasmLogLevel::Warn,
      L::Error => WasmLogLevel::Error,
    };
    if let Some(sink) = &self.log_sink {
      let max_bytes = self.max_stdio_line_bytes.min(self.caller_context.max_payload_bytes());
      let bounded = &message[..message.floor_char_boundary(max_bytes)];
      sink(self.plugin_name(), mapped, bounded);
    }
  }

  fn validate_host_subscribe(&self, topic: &str) -> Result<(), String> {
    self.check_ident_len("event topic", topic)?;
    self.caller_context.check_event_capability(topic)
  }

  fn host_subscribe_validated(&mut self, topic: String) -> Result<(), String> {
    self.resources.subscribe(self.slot_id, &self.root_ctx, topic, self.event_tx.clone(), self.observer.clone())
  }

  fn validate_host_emit(&self, topic: &str, payload_len: usize) -> Result<u8, String> {
    let check = self
      .check_ident_len("event topic", topic)
      .and_then(|()| self.caller_context.check_event_capability(topic))
      .and_then(|()| self.check_payload_size(payload_len))
      .and_then(|()| self.caller_context.next_event_hops(topic));
    if let Err(ref err) = check
      && let Some(sink) = &self.log_sink
    {
      sink(self.plugin_name(), WasmLogLevel::Warn, err);
    }
    check
  }

  fn ensure_wire(&mut self) -> Option<Arc<Wire>> {
    if self.wire.is_none() {
      self.wire = Wire::for_context(&self.root_ctx).ok();
    }
    self.wire.clone()
  }

  fn host_emit_slice(&self, wire: Option<&Wire>, topic: &str, payload: &[u8], next_hops: u8) -> Result<u32, String> {
    let Some(wire) = wire else {
      let err = "event wire is unavailable for this plugin context".to_owned();
      if let Some(sink) = &self.log_sink {
        sink(self.plugin_name(), WasmLogLevel::Warn, &err);
      }
      return Err(err);
    };
    wire.publish_slice(&self.root_ctx, topic, payload, next_hops).inspect_err(|err| {
      if let Some(sink) = &self.log_sink {
        sink(self.plugin_name(), WasmLogLevel::Warn, err);
      }
    })
  }

  fn validate_host_provide(&self, service: &str) -> Result<(), String> {
    self.check_ident_len("service name", service)?;
    if service.trim().is_empty() {
      return Err("service name cannot be empty".into());
    }
    self.caller_context.check_provide_capability(service)?;
    if self.caller_context.plugin_handle().is_none() {
      return Err("cannot provide a service outside a running plugin fiber".into());
    }
    Ok(())
  }

  fn host_provide_validated(&mut self, service: String) -> Result<(), String> {
    let Some(handle_slot) = self.caller_context.plugin_handle().cloned() else {
      return Err("cannot provide a service outside a running plugin fiber".into());
    };
    let service_name: Arc<str> = Arc::from(service.as_str());
    let rpc = Arc::new(WasmRpcService::new(service.clone(), move |method, payload| {
      let slot = handle_slot.clone();
      let svc = Arc::clone(&service_name);
      let m = method.to_owned();
      Box::pin(async move {
        let Some(handle) = slot.get() else {
          return Err(format!("plugin providing service \"{svc}\" is not ready or has been disposed"));
        };
        handle.call_service(&svc, &m, payload).await.map_err(|e| e.to_string())
      })
    }));
    self.resources.provide(&self.ctx, service, rpc)
  }

  fn validate_host_call(&self, service: &str, method: &str, payload_len: usize) -> Result<(), String> {
    self.check_ident_len("service name", service)?;
    self.check_ident_len("rpc method name", method)?;
    self.check_service_capability(service)?;
    self.check_payload_size(payload_len)
  }

  async fn host_call_with_service(&mut self, svc: Arc<WasmRpcService>, service: &str, method: &str, payload: Vec<u8>) -> Result<Vec<u8>, String> {
    let response = match svc.dispatch_with_context(&self.caller_context, method, payload) {
      WasmRpcOutput::Ready(res) => res?,
      WasmRpcOutput::Future(fut) => {
        let fiber_id = self.resources.fiber_id();
        let in_active_call = active_plugin_fiber_depth(fiber_id) > 0;
        let call_fut = async { if in_active_call { fut.await } else { with_active_plugin_fiber(fiber_id, fut).await } };
        match self.caller_context.limits.max_call_duration {
          Some(dur) => {
            let budget = if in_active_call { dur.saturating_add(Duration::from_millis(10)) } else { dur };
            tokio::time::timeout(budget, call_fut).await.map_err(|_| format!("rpc call \"{service}.{method}\" timed out after {}ms", dur.as_millis()))??
          }
          None => call_fut.await?,
        }
      }
    };
    self.check_payload_size(response.len())?;
    Ok(response)
  }
}

fn charge_host_call(store: &mut StoreContextMut<'_, WasmStoreState>, import_name: &str) -> wasmtime::Result<Result<(), String>> {
  let next_calls = store.data().host_calls_used.saturating_add(1);
  if let Some(max_calls) = store.data().caller_context.limits.max_host_calls
    && next_calls > max_calls
  {
    return Ok(Err(format!("host call limit exceeded on `{import_name}`: max {max_calls} host calls per invocation")));
  }
  let fuel_cost = store.data().caller_context.limits.host_call_fuel_cost.unwrap_or(0);
  if fuel_cost > 0
    && let Ok(remaining) = store.get_fuel()
  {
    if store.data().invocation_fuel_budget.is_some() {
      if remaining < fuel_cost {
        let _ = store.set_fuel(0);
        return Err(wasmtime::Error::from(Trap::OutOfFuel));
      }
      store.set_fuel(remaining - fuel_cost)?;
    } else {
      let _ = store.set_fuel(remaining.saturating_sub(fuel_cost));
    }
  }
  store.data_mut().host_calls_used = next_calls;
  Ok(Ok(()))
}

fn add_host_to_linker(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  let mut inst = linker.instance("cordis:plugin/host@1.0.0")?;
  inst.func_wrap("log", |mut store, (level, message): (bindings::cordis::plugin::host::Level, WasmStr)| {
    if charge_host_call(&mut store, "log")?.is_ok() && store.data().log_sink.is_some() {
      let msg = message.to_str(&store)?;
      store.data().host_log_str(level, &msg);
    }
    Ok(())
  })?;
  inst.func_wrap("subscribe", |mut store, (topic,): (WasmStr,)| {
    if let Err(err) = charge_host_call(&mut store, "subscribe")? {
      return Ok((Err(err),));
    }
    let topic_owned = {
      let topic_str = topic.to_str(&store)?;
      if let Err(err) = store.data().validate_host_subscribe(&topic_str) {
        return Ok((Err(err),));
      }
      topic_str.into_owned()
    };
    Ok((store.data_mut().host_subscribe_validated(topic_owned),))
  })?;
  inst.func_wrap("provide", |mut store, (service,): (WasmStr,)| {
    if let Err(err) = charge_host_call(&mut store, "provide")? {
      return Ok((Err(err),));
    }
    let service_owned = {
      let service_str = service.to_str(&store)?;
      if let Err(err) = store.data().validate_host_provide(&service_str) {
        return Ok((Err(err),));
      }
      service_str.into_owned()
    };
    Ok((store.data_mut().host_provide_validated(service_owned),))
  })?;
  inst.func_wrap("emit", |mut store, (topic, payload): (WasmStr, WasmList<u8>)| {
    if let Err(err) = charge_host_call(&mut store, "emit")? {
      let state = store.data();
      if let Some(sink) = &state.log_sink {
        sink(state.plugin_name(), WasmLogLevel::Warn, &err);
      }
      return Ok((Err(err),));
    }
    let wire = store.data_mut().ensure_wire();
    let topic_str = topic.to_str(&store)?;
    let payload_slice = payload.as_le_slice(&store);
    let next_hops = match store.data().validate_host_emit(&topic_str, payload_slice.len()) {
      Ok(h) => h,
      Err(err) => return Ok((Err(err),)),
    };
    Ok((store.data().host_emit_slice(wire.as_deref(), &topic_str, payload_slice, next_hops),))
  })?;
  inst.func_wrap_async("call", |mut store, (service, method, payload): (WasmStr, WasmStr, WasmList<u8>)| {
    Box::new(async move {
      if let Err(err) = charge_host_call(&mut store, "call")? {
        return Ok((Err(err),));
      }
      let cacheable = store.data_mut().sync_service_cache_epoch();
      let (cached_svc, service_owned, method_owned) = {
        let svc_str = service.to_str(&store)?;
        let meth_str = method.to_str(&store)?;
        let payload_slice = payload.as_le_slice(&store);
        if let Err(err) = store.data().validate_host_call(&svc_str, &meth_str, payload_slice.len()) {
          return Ok((Err(err),));
        }
        let cached = if cacheable { store.data().service_cache.get(svc_str.as_ref()).cloned() } else { None };
        if let Some(ref svc) = cached
          && let Some(res) = svc.dispatch_sync_borrowed(&store.data().caller_context, &meth_str, payload_slice)
        {
          return Ok((res.and_then(|resp| store.data().check_payload_size(resp.len()).map(|()| resp)),));
        }
        (cached, svc_str.into_owned(), meth_str.into_owned())
      };
      let svc = match cached_svc {
        Some(svc) => svc,
        None => match store.data_mut().resolve_rpc_service(&service_owned) {
          Ok(svc) => {
            if let Some(res) = svc.dispatch_sync_borrowed(&store.data().caller_context, &method_owned, payload.as_le_slice(&store)) {
              return Ok((res.and_then(|resp| store.data().check_payload_size(resp.len()).map(|()| resp)),));
            }
            svc
          }
          Err(err) => return Ok((Err(err),)),
        },
      };
      let payload_vec = payload.as_le_slice(&store).to_vec();
      Ok((store.data_mut().host_call_with_service(svc, &service_owned, &method_owned, payload_vec).await,))
    })
  })?;
  Ok(())
}

type WasmEventDropHook = Arc<dyn Fn(&str) + Send + Sync + 'static>;
type WasmPluginErrorHook = Arc<dyn Fn(&WasmHostError) + Send + Sync + 'static>;

const MAX_GUEST_ERROR_BYTES: usize = 4 * 1024;

fn truncate_guest_error(mut msg: String) -> String {
  if msg.len() > MAX_GUEST_ERROR_BYTES {
    let end = msg.floor_char_boundary(MAX_GUEST_ERROR_BYTES);
    msg.truncate(end);
  }
  msg
}

enum PluginPre {
  CordisPlugin(bindings::PluginPre<WasmStoreState>),
  #[cfg(feature = "wasi-http")]
  WasiHttpProxy(wasi_http::ProxyPre<WasmStoreState>),
}

impl PluginPre {
  fn world(&self) -> WasmComponentWorld {
    match self {
      Self::CordisPlugin(_) => WasmComponentWorld::CordisPlugin,
      #[cfg(feature = "wasi-http")]
      Self::WasiHttpProxy(_) => WasmComponentWorld::WasiHttpProxy,
    }
  }

  async fn instantiate_async(&self, store: &mut Store<WasmStoreState>) -> wasmtime::Result<LiveBindings> {
    match self {
      Self::CordisPlugin(pre) => Ok(LiveBindings::CordisPlugin(pre.instantiate_async(store).await?)),
      #[cfg(feature = "wasi-http")]
      Self::WasiHttpProxy(pre) => Ok(LiveBindings::WasiHttpProxy(pre.instantiate_async(store).await?)),
    }
  }
}

enum LiveBindings {
  CordisPlugin(bindings::Plugin),
  #[cfg(feature = "wasi-http")]
  WasiHttpProxy(wasi_http::Proxy),
}

#[derive(Clone)]
struct CachedCompiledPlugin {
  plugin_pre: Arc<PluginPre>,
}

type InFlightCompileOutcome = Option<Result<CachedCompiledPlugin, String>>;
type InFlightCompileSender = watch::Sender<InFlightCompileOutcome>;
type InFlightCompileMap = Arc<Mutex<HashMap<Blake3Hash, InFlightCompileSender>>>;

const WASM_MAGIC: &[u8] = b"\0asm";
const WASM_CORE_MODULE_VERSION: &[u8] = b"\x01\x00\x00\x00";
const WASM_COMPONENT_MODEL_VERSION: &[u8] = b"\x0d\x00\x01\x00";
const WASM_LEDGER_PAYLOAD_DOMAIN: &[u8] = b"cordis:wasm:ledger:v1\0";

#[derive(Clone)]
pub struct CompiledWasmPlugin {
  name: String,
  digest: Blake3Hash,
  signer_key_id: Option<Blake3Hash>,
  verified_manifest_digest: Option<Blake3Hash>,
  plugin_pre: Arc<PluginPre>,
}

impl CompiledWasmPlugin {
  pub fn name(&self) -> &str {
    &self.name
  }
  #[inline]
  pub fn abi_version(&self) -> WasmPluginAbiVersion {
    WasmPluginAbiVersion::V1_0_0
  }
  #[inline]
  pub fn world(&self) -> WasmComponentWorld {
    self.plugin_pre.world()
  }
  pub fn digest(&self) -> Blake3Hash {
    self.digest
  }
  pub fn signer_key_id(&self) -> Option<Blake3Hash> {
    self.signer_key_id
  }
  pub fn verified_manifest_digest(&self) -> Option<Blake3Hash> {
    self.verified_manifest_digest
  }
  #[doc(hidden)]
  pub fn same_pre(&self, other: &Self) -> bool {
    Arc::ptr_eq(&self.plugin_pre, &other.plugin_pre)
  }
}

#[derive(Clone)]
struct ActivePluginStack(Vec<u64>);

impl ActivePluginStack {
  #[inline]
  fn single(fiber_id: u64) -> Self {
    Self(vec![fiber_id])
  }
  #[inline]
  fn push_cloned(&self, fiber_id: u64) -> Self {
    let mut next = Vec::with_capacity(self.0.len() + 1);
    next.extend_from_slice(&self.0);
    next.push(fiber_id);
    Self(next)
  }
  #[inline]
  fn count(&self, fiber_id: u64) -> usize {
    self.0.iter().filter(|&&id| id == fiber_id).count()
  }
}

tokio::task_local! {
  static ACTIVE_PLUGIN_STACK: ActivePluginStack;
}

fn active_plugin_fiber_depth(fiber_id: u64) -> usize {
  ACTIVE_PLUGIN_STACK.try_with(|s| s.count(fiber_id)).unwrap_or(0)
}

async fn with_active_plugin_fiber<F, T>(fiber_id: u64, fut: F) -> T
where
  F: Future<Output = T>,
{
  let next = ACTIVE_PLUGIN_STACK.try_with(|s| s.push_cloned(fiber_id)).unwrap_or_else(|_| ActivePluginStack::single(fiber_id));
  ACTIVE_PLUGIN_STACK.scope(next, fut).await
}

fn current_active_plugin_stack() -> Option<ActivePluginStack> {
  ACTIVE_PLUGIN_STACK.try_with(Clone::clone).ok()
}

async fn with_inherited_plugin_stack<F, T>(stack: Option<ActivePluginStack>, fut: F) -> T
where
  F: Future<Output = T>,
{
  match stack {
    Some(stack) => ACTIVE_PLUGIN_STACK.scope(stack, fut).await,
    None => fut.await,
  }
}

async fn run_with_timeout<T, F: Future<Output = T>>(timeout: Option<Duration>, fut: F) -> Result<T, Duration> {
  match timeout {
    Some(dur) => tokio::time::timeout(dur, fut).await.map_err(|_| dur),
    None => Ok(fut.await),
  }
}

async fn race_disposed_inner<T, F: Future<Output = T>>(
  disposed: &AtomicBool, dispose_tx: &watch::Sender<bool>, dispose_rx: &mut Option<watch::Receiver<bool>>, timeout: Option<(Duration, &mut Option<Option<tokio::time::Instant>>)>, fut: F,
) -> Option<Result<T, Duration>> {
  if disposed.load(Ordering::Acquire) {
    return None;
  }
  if let Some((dur, ref deadline)) = timeout
    && let Some(Some(dl)) = **deadline
    && tokio::time::Instant::now() >= dl
  {
    return Some(Err(dur));
  }
  let mut fut = pin!(fut);
  if let Some(val) = std::future::poll_fn(|cx| match fut.as_mut().poll(cx) {
    std::task::Poll::Ready(val) => std::task::Poll::Ready(Some(val)),
    std::task::Poll::Pending => std::task::Poll::Ready(None),
  })
  .await
  {
    return Some(Ok(val));
  }
  let rx = dispose_rx.get_or_insert_with(|| dispose_tx.subscribe());
  if *rx.borrow() || disposed.load(Ordering::Acquire) {
    return None;
  }
  if let Some((dur, deadline)) = timeout
    && let Some(instant) = *deadline.get_or_insert_with(|| tokio::time::Instant::now().checked_add(dur))
  {
    return match select(pin!(rx.wait_for(|&d| d)), pin!(tokio::time::timeout_at(instant, fut))).await {
      Either::Left(_) => None,
      Either::Right((res, _)) => Some(res.map_err(|_| dur)),
    };
  }
  match select(pin!(rx.wait_for(|&d| d)), fut).await {
    Either::Left(_) => None,
    Either::Right((val, _)) => Some(Ok(val)),
  }
}

struct InFlightCompileGuard {
  map: InFlightCompileMap,
  digest: Blake3Hash,
  tx: InFlightCompileSender,
}

impl Drop for InFlightCompileGuard {
  fn drop(&mut self) {
    let mut map = lock(&self.map);
    if map.get(&self.digest).is_some_and(|e| e.same_channel(&self.tx)) {
      map.remove(&self.digest);
    }
  }
}

#[derive(Clone)]
pub struct WasmPluginHandle {
  plugin_name: Arc<str>,
  host: Arc<PluginInstanceHost>,
}

impl WasmPluginHandle {
  pub fn name(&self) -> &str {
    &self.plugin_name
  }
  #[inline]
  pub fn abi_version(&self) -> WasmPluginAbiVersion {
    WasmPluginAbiVersion::V1_0_0
  }
  #[inline]
  pub fn world(&self) -> WasmComponentWorld {
    self.host.factory.spec.plugin_pre.world()
  }

  fn decode_ctx(&self, ev: Option<&str>) -> WasmErrorContext {
    let ctx = WasmErrorContext::new(&*self.plugin_name, WasmLifecycleStage::Decode);
    match ev {
      Some(e) => ctx.with_event(e),
      None => ctx,
    }
  }

  async fn run_call<'a, T, L, F>(&self, stage: WasmLifecycleStage, label: L, hops: u8, f: F) -> Result<T, WasmHostError>
  where
    L: Fn() -> Cow<'a, str>,
    F: AsyncFnOnce(&mut LivePluginInstance) -> Result<Result<T, String>, wasmtime::Error>,
  {
    let err_ctx = || WasmErrorContext::new(&*self.plugin_name, stage).with_event(label().as_ref());
    let disposed = || WasmHostError::GuestError(format!("plugin \"{}\" has been disposed", self.plugin_name)).with_context(err_ctx());
    let aborted = || WasmHostError::GuestError(format!("plugin \"{}\" has been aborted", self.plugin_name)).with_context(err_ctx());
    let timed_out = |timeout| WasmHostError::CallTimedOut { timeout }.with_context(err_ctx().with_trap(WasmTrapKind::CallTimedOut { timeout }));
    if self.host.disposing.load(Ordering::Acquire) {
      return Err(disposed());
    }
    let fiber_id = self.host.resources.fiber_id();
    let active_depth = active_plugin_fiber_depth(fiber_id);
    if active_depth >= 1 {
      return Err(
        WasmHostError::GuestError(format!("re-entrant call cycle detected for plugin \"{}\" (fiber #{fiber_id}, active depth {active_depth} >= 1)", self.plugin_name)).with_context(err_ctx()),
      );
    }
    let timeout = self.host.factory.spec.limits.max_call_duration;
    let mut deadline: Option<Option<tokio::time::Instant>> = None;
    let mut dispose_rx: Option<watch::Receiver<bool>> = None;

    let mut slot = match race_disposed_inner(&self.host.disposing, &self.host.dispose_tx, &mut dispose_rx, timeout.map(|dur| (dur, &mut deadline)), self.host.slot.lock()).await {
      None => return Err(disposed()),
      Some(Ok(guard)) => guard,
      Some(Err(dur)) => return Err(timed_out(dur)),
    };
    if self.host.disposing.load(Ordering::Acquire) {
      return Err(disposed());
    }
    if self.host.factory.aborted.load(Ordering::Acquire) {
      return Err(aborted());
    }
    if slot.as_ref().is_some_and(|inst| self.host.factory.spec.limits.idle_ttl.is_some() && inst.is_idle_expired(tokio::time::Instant::now())) {
      drop(slot.take());
    }
    let mut live = match slot.take() {
      Some(l) => l,
      None => {
        let inst_fut: Pin<Box<dyn Future<Output = Result<LivePluginInstance, WasmHostError>> + Send + '_>> = Box::pin(self.host.factory.instantiate_and_apply());
        match race_disposed_inner(&self.host.disposing, &self.host.dispose_tx, &mut dispose_rx, None, inst_fut).await.and_then(Result::ok) {
          Some(res) => res?,
          None => return Err(disposed()),
        }
      }
    };

    let initial_fuel = match live.arm_invocation(live.limits.initial_fuel, hops) {
      Ok(fuel) => fuel,
      Err(err) => {
        let lbl = label();
        drop(live);
        return Err(contextualize_wasmtime_error(&self.plugin_name, stage, Some(lbl.as_ref()), &self.host.factory.spec.limits, err, None));
      }
    };
    let started = self.host.factory.spec.observer.as_ref().map(|_| Instant::now());
    let call_outcome =
      race_disposed_inner(&self.host.disposing, &self.host.dispose_tx, &mut dispose_rx, timeout.map(|dur| (dur, &mut deadline)), with_active_plugin_fiber(fiber_id, f(&mut live))).await;
    let result = match call_outcome {
      None => {
        drop(live);
        return Err(disposed());
      }
      Some(Ok(res)) => res,
      Some(Err(dur)) => {
        if let (Some(obs), Some(started)) = (&self.host.factory.spec.observer, started) {
          let consumed = match live.store.get_fuel() {
            Ok(rem) => initial_fuel.saturating_sub(rem),
            Err(_) => live.limits.initial_fuel.unwrap_or(0),
          };
          obs.record_invocation(consumed, u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX));
        }
        drop(live);
        return Err(timed_out(dur));
      }
    };
    if let (Some(obs), Some(started)) = (&self.host.factory.spec.observer, started) {
      let rem = live.store.get_fuel().unwrap_or(initial_fuel);
      obs.record_invocation(initial_fuel.saturating_sub(rem), u64::try_from(started.elapsed().as_micros()).unwrap_or(u64::MAX));
    }
    match result {
      Ok(guest_res) => {
        live.store.data_mut().flush_stdio();
        live.store.data_mut().set_active_event_hops(0);
        live.invocations = live.invocations.saturating_add(1);
        if live.limits.idle_ttl.is_some() {
          live.last_used_at = tokio::time::Instant::now();
        }
        let keep_alive = !live.should_recycle_on_checkin() && !self.host.disposing.load(Ordering::Acquire) && !self.host.factory.aborted.load(Ordering::Acquire);
        if keep_alive {
          *slot = Some(live);
        }
        guest_res.map_err(|msg| WasmHostError::GuestError(truncate_guest_error(msg)).with_context(err_ctx()))
      }
      Err(err) => {
        let lbl = label();
        let ex = live.store.data_mut().flush_stdio_and_take_stderr_excerpt();
        drop(live);
        Err(contextualize_wasmtime_error(&self.plugin_name, stage, Some(lbl.as_ref()), &self.host.factory.spec.limits, err, ex))
      }
    }
  }

  fn check_payload_size<'a, L>(&self, stage: WasmLifecycleStage, label: L, actual: usize, max: usize) -> Result<(), WasmHostError>
  where
    L: FnOnce() -> Cow<'a, str>,
  {
    if actual > max {
      let lbl = label();
      return Err(WasmHostError::PayloadTooLarge { actual_bytes: actual, max_bytes: max }.with_context(WasmErrorContext::new(&*self.plugin_name, stage).with_event(lbl.as_ref())));
    }
    Ok(())
  }

  fn check_return_size<'a, L>(&self, label: L, actual: usize, max: usize) -> Result<(), WasmHostError>
  where
    L: FnOnce() -> Cow<'a, str>,
  {
    if actual > max {
      let lbl = label();
      return Err(WasmHostError::PayloadTooLarge { actual_bytes: actual, max_bytes: max }.with_context(self.decode_ctx(Some(lbl.as_ref()))));
    }
    Ok(())
  }

  pub async fn call_event(&self, topic: &str, payload: Vec<u8>) -> Result<(), WasmHostError> {
    self.call_event_with_hops(topic, &payload, 0).await
  }

  pub async fn call_event_bytes(&self, topic: &str, payload: &[u8]) -> Result<(), WasmHostError> {
    self.call_event_with_hops(topic, payload, 0).await
  }

  async fn call_event_with_hops(&self, topic: &str, payload: &[u8], hops: u8) -> Result<(), WasmHostError> {
    self.check_payload_size(WasmLifecycleStage::Event, || Cow::Borrowed(topic), payload.len(), self.host.factory.spec.limits.max_payload_bytes)?;
    self
      .run_call(
        WasmLifecycleStage::Event,
        || Cow::Borrowed(topic),
        hops,
        async |live| match &live.bindings {
          LiveBindings::CordisPlugin(b) => b.cordis_plugin_guest().call_on_event(&mut live.store, topic, payload).await,
          #[cfg(feature = "wasi-http")]
          LiveBindings::WasiHttpProxy(_) => Ok(Err("component exports wasi:http/incoming-handler@0.2.0, not cordis:plugin/guest@1.0.0".to_owned())),
        },
      )
      .await
  }

  pub async fn call_service(&self, service: &str, method: &str, payload: Vec<u8>) -> Result<Vec<u8>, WasmHostError> {
    self.call_service_bytes(service, method, &payload).await
  }

  pub async fn call_service_bytes(&self, service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, WasmHostError> {
    let label = || Cow::Owned(format!("{service}.{method}"));
    let max = self.host.factory.spec.limits.max_payload_bytes;
    self.check_payload_size(WasmLifecycleStage::Call, label, payload.len(), max)?;
    let bytes = self
      .run_call(WasmLifecycleStage::Call, label, 0, async |live| match &live.bindings {
        LiveBindings::CordisPlugin(b) => b.cordis_plugin_guest().call_on_call(&mut live.store, service, method, payload).await,
        #[cfg(feature = "wasi-http")]
        LiveBindings::WasiHttpProxy(_) => Ok(Err("component exports wasi:http/incoming-handler@0.2.0, not cordis:plugin/guest@1.0.0".to_owned())),
      })
      .await?;
    self.check_return_size(label, bytes.len(), max)?;
    Ok(bytes)
  }

  #[cfg(feature = "wasi-http")]
  pub async fn handle_wasi_http_request(&self, req: WasiHttpIncomingRequestData) -> Result<WasiHttpOutgoingResponseData, WasmHostError> {
    let label = || Cow::Borrowed("wasi:http/incoming-handler.handle");
    let max = self.host.factory.spec.limits.max_payload_bytes;
    self.check_payload_size(WasmLifecycleStage::Call, label, req.body.len(), max)?;
    let resp = self
      .run_call(WasmLifecycleStage::Call, label, 0, async |live| {
        let LiveBindings::WasiHttpProxy(proxy) = &live.bindings else {
          return Ok(Err("component exports cordis:plugin/guest@1.0.0, not wasi:http/incoming-handler@0.2.0".to_owned()));
        };
        let (req_res, out_res, mut rx) = wasi_http::push_incoming_request_and_outparam(live.store.data_mut(), req)?;
        proxy.wasi_http_incoming_handler().call_handle(&mut live.store, req_res, out_res).await?;
        match rx.try_recv() {
          Ok(Ok(captured)) => Ok(wasi_http::finalize_captured_response(captured)),
          Ok(Err(code)) => Ok(Err(format!("wasi:http response error: {code:?}"))),
          Err(_) => Ok(Err("wasi:http response-outparam dropped without setting response (http-response-incomplete)".to_owned())),
        }
      })
      .await?;
    self.check_return_size(label, resp.body.len(), max)?;
    Ok(resp)
  }

  pub async fn call_service_typed<Req: Serialize + ?Sized, Res: DeserializeOwned>(&self, service: &str, method: &str, req: &Req) -> Result<Res, WasmHostError> {
    let payload = encode_postcard(req)?;
    let bytes = self.call_service_bytes(service, method, &payload).await?;
    decode_postcard(&bytes).map_err(|e| e.with_context(self.decode_ctx(Some(&format!("{service}.{method}")))))
  }

  pub async fn is_alive(&self) -> bool {
    !self.host.disposing.load(Ordering::Acquire) && !self.host.disposed.load(Ordering::Acquire)
  }

  pub fn health(&self) -> WasmPluginHealth {
    if self.host.disposed.load(Ordering::Acquire) {
      WasmPluginHealth::Disposed
    } else if self.host.disposing.load(Ordering::Acquire) || self.host.factory.aborted.load(Ordering::Acquire) {
      WasmPluginHealth::Aborted
    } else {
      WasmPluginHealth::Healthy
    }
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WasmPluginHealth {
  Healthy,
  Aborted,
  Disposed,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmPluginMetricsSnapshot {
  pub dropped_events: u64,
  pub error_count: u64,
  pub invocation_count: u64,
  pub total_fuel_consumed: u64,
  pub last_fuel_consumed: u64,
  pub total_latency_us: u64,
  pub max_latency_us: u64,
  pub avg_latency_us: u64,
}

#[derive(Clone, Default)]
pub struct WasmPluginHandleSlot {
  inner: Arc<RwLock<Option<WasmPluginHandle>>>,
}

impl WasmPluginHandleSlot {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn set(&self, h: WasmPluginHandle) {
    *write(&self.inner) = Some(h);
  }
  pub fn get(&self) -> Option<WasmPluginHandle> {
    read(&self.inner).clone()
  }
  pub fn clear(&self) {
    *write(&self.inner) = None;
  }
}

#[derive(Default)]
struct ObserverInner {
  // Type-erased `WasmPluginHandle` to break auto-trait (`Send`/`Sync`) recursion
  // through `WasmPluginObserver -> WasmPluginHandle -> InstancePool -> Context`.
  latest_handle: Mutex<Option<Box<dyn std::any::Any + Send + Sync>>>,
  dropped_events: AtomicU64,
  error_count: AtomicU64,
  invocation_count: AtomicU64,
  total_fuel_consumed: AtomicU64,
  last_fuel_consumed: AtomicU64,
  total_latency_us: AtomicU64,
  max_latency_us: AtomicU64,
  has_drop_hook: AtomicBool,
  has_error_hook: AtomicBool,
  on_event_dropped: Mutex<Option<WasmEventDropHook>>,
  on_error: Mutex<Option<WasmPluginErrorHook>>,
}

#[derive(Clone, Default)]
pub struct WasmPluginObserver {
  inner: Arc<ObserverInner>,
}

macro_rules! observer_atomic_getters {
  ($($fn:ident => $field:ident),+ $(,)?) => {
    impl WasmPluginObserver {
      $(
        pub fn $fn(&self) -> u64 {
          self.inner.$field.load(Ordering::Acquire)
        }
      )+
    }
  };
}
observer_atomic_getters!(
  dropped_event_count => dropped_events,
  error_count => error_count,
  invocation_count => invocation_count,
  total_fuel_consumed => total_fuel_consumed,
  last_fuel_consumed => last_fuel_consumed,
  total_latency_us => total_latency_us,
  max_latency_us => max_latency_us,
);

impl WasmPluginObserver {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn latest_handle(&self) -> Option<WasmPluginHandle> {
    lock(&self.inner.latest_handle).as_ref().and_then(|h| h.downcast_ref::<WasmPluginHandle>()).cloned()
  }
  pub fn snapshot(&self) -> WasmPluginMetricsSnapshot {
    let invocation_count = self.invocation_count();
    let total_latency_us = self.total_latency_us();
    WasmPluginMetricsSnapshot {
      dropped_events: self.dropped_event_count(),
      error_count: self.error_count(),
      invocation_count,
      total_fuel_consumed: self.total_fuel_consumed(),
      last_fuel_consumed: self.last_fuel_consumed(),
      total_latency_us,
      max_latency_us: self.max_latency_us(),
      avg_latency_us: total_latency_us.checked_div(invocation_count).unwrap_or(0),
    }
  }
  pub fn reset_metrics(&self) {
    for counter in [
      &self.inner.dropped_events, &self.inner.error_count, &self.inner.invocation_count, &self.inner.total_fuel_consumed, &self.inner.last_fuel_consumed, &self.inner.total_latency_us,
      &self.inner.max_latency_us,
    ] {
      counter.swap(0, Ordering::AcqRel);
    }
  }
  pub fn with_on_event_dropped<F: Fn(&str) + Send + Sync + 'static>(self, h: F) -> Self {
    self.set_on_event_dropped(h);
    self
  }
  pub fn set_on_event_dropped<F: Fn(&str) + Send + Sync + 'static>(&self, h: F) {
    *lock(&self.inner.on_event_dropped) = Some(Arc::new(h));
    self.inner.has_drop_hook.store(true, Ordering::Release);
  }
  pub fn with_on_error<F: Fn(&WasmHostError) + Send + Sync + 'static>(self, h: F) -> Self {
    self.set_on_error(h);
    self
  }
  pub fn set_on_error<F: Fn(&WasmHostError) + Send + Sync + 'static>(&self, h: F) {
    *lock(&self.inner.on_error) = Some(Arc::new(h));
    self.inner.has_error_hook.store(true, Ordering::Release);
  }
  fn record_handle(&self, h: WasmPluginHandle) {
    *lock(&self.inner.latest_handle) = Some(Box::new(h));
  }
  fn record_dropped_event(&self, topic: &str) {
    self.inner.dropped_events.fetch_add(1, Ordering::Release);
    if self.inner.has_drop_hook.load(Ordering::Acquire)
      && let Some(h) = lock(&self.inner.on_event_dropped).clone()
    {
      h(topic);
    }
  }
  fn record_invocation(&self, fuel: u64, us: u64) {
    self.inner.invocation_count.fetch_add(1, Ordering::Release);
    self.inner.total_fuel_consumed.fetch_add(fuel, Ordering::Release);
    self.inner.last_fuel_consumed.store(fuel, Ordering::Release);
    self.inner.total_latency_us.fetch_add(us, Ordering::Release);
    self.inner.max_latency_us.fetch_max(us, Ordering::AcqRel);
  }
  fn record_error(&self, err: &WasmHostError) {
    self.inner.error_count.fetch_add(1, Ordering::Release);
    if self.inner.has_error_hook.load(Ordering::Acquire)
      && let Some(h) = lock(&self.inner.on_error).clone()
    {
      h(err);
    }
  }
}

fn validate_artifact_file_path(path: &Path, expected_ext: &str, label: &str) -> Result<(), WasmHostError> {
  if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
    if FORBIDDEN_NATIVE_EXTENSIONS.iter().any(|f| f.strip_prefix('.').is_some_and(|stem| ext.eq_ignore_ascii_case(stem))) {
      return Err(WasmHostError::NativeAddonForbidden { path: path.to_path_buf() });
    }
    if ext.eq_ignore_ascii_case(expected_ext) {
      return Ok(());
    }
  }
  Err(WasmHostError::InvalidArtifact { message: format!("expected a .{expected_ext} {label} file, got {}", path.display()) })
}

fn validate_wasm_file_path(path: &Path) -> Result<(), WasmHostError> {
  validate_artifact_file_path(path, "wasm", "component")
}

pub fn validate_wasm_component_header(path: Option<&Path>, bytes: &[u8]) -> Result<(), WasmHostError> {
  let label = path.map_or_else(|| "binary".to_owned(), |p| format!("file {}", p.display()));
  if !bytes.starts_with(WASM_MAGIC) {
    return Err(WasmHostError::InvalidArtifact { message: format!("{label} does not start with WebAssembly magic header") });
  }
  if bytes.len() < 8 {
    return Err(WasmHostError::InvalidArtifact { message: format!("{label} is truncated ({} bytes; expected at least 8-byte WebAssembly header)", bytes.len()) });
  }
  match &bytes[4..8] {
    WASM_COMPONENT_MODEL_VERSION => Ok(()),
    WASM_CORE_MODULE_VERSION => Err(WasmHostError::UnsupportedCoreModule { path: path.map(Path::to_path_buf) }),
    v => Err(WasmHostError::InvalidArtifact { message: format!("{label} has unsupported WebAssembly header version {v:02x?}; expected Component Model header {WASM_COMPONENT_MODEL_VERSION:02x?}") }),
  }
}

pub fn validate_fs_root(sub_root: &str) -> Result<String, WasmHostError> {
  let t = sub_root.trim();
  if t.is_empty() {
    return Err(WasmHostError::InvalidManifest("manifest fs_root cannot be empty".into()));
  }
  if t.contains("://") {
    return Err(WasmHostError::CapabilityDenied(format!("fs_root {sub_root:?} cannot specify a URL scheme; must be relative to workspace root")));
  }
  if t.starts_with('/') || t.starts_with('\\') {
    return Err(WasmHostError::CapabilityDenied(format!("fs_root {sub_root:?} cannot be an absolute path; must be relative to workspace root")));
  }
  if t.contains('\0') || t.split(['/', '\\']).any(|s| s == "..") || (t.len() >= 2 && t.as_bytes()[0].is_ascii_alphabetic() && t.as_bytes()[1] == b':') {
    return Err(WasmHostError::CapabilityDenied(format!("fs_root {sub_root:?} contains forbidden path traversal, prefix, or NUL byte")));
  }
  if !t.split(['/', '\\']).any(|s| !s.is_empty() && s != ".") {
    return Err(WasmHostError::CapabilityDenied(format!("fs_root {sub_root:?} cannot be unconfined workspace root `.`; specify a confined subdirectory")));
  }
  Ok(t.to_owned())
}

fn default_plugin_name_from_path(path: &Path) -> String {
  path.file_stem().and_then(|s| s.to_str()).unwrap_or("wasm-plugin").to_owned()
}

fn resolve_manifest_plugin_name(m: &WasmPluginManifest, path: Option<&Path>) -> String {
  if m.name.trim().is_empty() { path.map_or_else(|| "wasm-plugin".to_owned(), default_plugin_name_from_path) } else { m.name.clone() }
}

fn has_wasm_sig_suffix(path: &Path) -> bool {
  path.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
    let b = n.as_bytes();
    (b.len() >= 9 && b[b.len() - 9..].eq_ignore_ascii_case(b".wasm.sig")) || (b.len() >= 10 && b[b.len() - 10..].eq_ignore_ascii_case(b".cwasm.sig"))
  })
}

fn record_wasm_ledger_event(ledger: &Mutex<IntegrityLedger>, kind: &str, plugin: &str, digest: Blake3Hash, signer: Option<Blake3Hash>) {
  let mut h = Blake3Hasher::new();
  h.update(WASM_LEDGER_PAYLOAD_DOMAIN).update_len_prefixed(kind.as_bytes()).update_len_prefixed(plugin.as_bytes()).update(digest.as_bytes());
  match signer {
    Some(k) => {
      h.update(&[1u8]).update(k.as_bytes());
    }
    None => {
      h.update(&[0u8]);
    }
  }
  lock(ledger).append(kind, h.finalize());
}

fn report_delivery_error(ctx: &Context, err: &WasmHostError) {
  let report = FiberErrorReport { fiber: ctx.fiber().clone(), error: CoreError::custom(err.to_string()) };
  let events = ctx.components().events();
  if !events.has_hooks(ErrorEvent::NAME) {
    eprintln!("[cordis-package-wasm] unhandled event delivery error on fiber #{}: {err}", ctx.fiber().id());
  } else if let Err(le) = events.emit::<ErrorEvent>(&report) {
    eprintln!("[cordis-package-wasm] error listener failed while reporting fiber #{} error ({err}): {le}", ctx.fiber().id());
  }
}

fn classify_wasmtime_error(err: &wasmtime::Error, limits: &WasmResourceLimits, stage: WasmLifecycleStage) -> WasmTrapKind {
  if let Some(trap) = err.downcast_ref::<Trap>().copied().or_else(|| err.chain().find_map(|c| c.downcast_ref::<Trap>().copied())) {
    return match trap {
      Trap::OutOfFuel => WasmTrapKind::OutOfFuel {
        budget: match stage {
          WasmLifecycleStage::Instantiate | WasmLifecycleStage::Init => limits.effective_init_fuel(),
          WasmLifecycleStage::Dispose => limits.dispose_fuel,
          _ => limits.initial_fuel,
        },
      },
      Trap::Interrupt => WasmTrapKind::EpochInterrupted { deadline_ticks: limits.epoch_deadline },
      Trap::UnreachableCodeReached => WasmTrapKind::Unreachable,
      other => WasmTrapKind::Other { detail: other.to_string() },
    };
  }
  for cause in err.chain() {
    let msg = cause.to_string();
    if ["growing memory", "memory growth", "memory minimum size", "memory limit", "maximum memory size", "exceeds the maximum"].iter().any(|k| msg.contains(k)) {
      return WasmTrapKind::MemoryLimitExceeded { max_memory_bytes: limits.max_memory_bytes };
    }
  }
  WasmTrapKind::Other { detail: err.root_cause().to_string() }
}

fn contextualize_wasmtime_error(plugin: &str, stage: WasmLifecycleStage, event: Option<&str>, limits: &WasmResourceLimits, err: wasmtime::Error, stderr: Option<String>) -> WasmHostError {
  let mut ctx = WasmErrorContext::new(plugin, stage).with_trap(classify_wasmtime_error(&err, limits, stage));
  if let Some(ev) = event {
    ctx = ctx.with_event(ev);
  }
  if let Some(ex) = stderr {
    ctx = ctx.with_stderr_excerpt(ex);
  }
  WasmHostError::Wasmtime(err).with_context(ctx)
}

struct EpochTickerEntry {
  engine: EngineWeak,
  tick_epoch: Arc<AtomicU64>,
  interval: Duration,
}
struct EpochTickerRegistry {
  entries: HashMap<u64, EpochTickerEntry>,
  heap: BinaryHeap<Reverse<(Instant, u64)>>,
  next_id: u64,
  generation: u64,
}
struct SharedEpochTicker {
  registry: Mutex<EpochTickerRegistry>,
  notify: Condvar,
}
static SHARED_EPOCH_TICKER: LazyLock<Arc<SharedEpochTicker>> = LazyLock::new(|| {
  let state = Arc::new(SharedEpochTicker { registry: Mutex::new(EpochTickerRegistry { entries: HashMap::new(), heap: BinaryHeap::new(), next_id: 0, generation: 0 }), notify: Condvar::new() });
  let worker_state = Arc::clone(&state);
  let _ = std::thread::Builder::new().name("cordis-wasm-epoch-ticker".to_owned()).spawn(move || {
    let mut to_tick: Vec<(Engine, Arc<AtomicU64>)> = Vec::new();
    loop {
      let (gen_before, earliest) = {
        let mut guard = lock(&worker_state.registry);
        let now = Instant::now();
        while let Some(&Reverse((deadline, _))) = guard.heap.peek() {
          if deadline > now {
            break;
          }
          let Some(Reverse((_, id))) = guard.heap.pop() else {
            break;
          };
          let upgraded = guard.entries.get(&id).and_then(|entry| entry.engine.upgrade().map(|e| (e, Arc::clone(&entry.tick_epoch), entry.interval)));
          match upgraded {
            Some((engine, tick_epoch, interval)) => {
              to_tick.push((engine, tick_epoch));
              guard.heap.push(Reverse((now + interval, id)));
            }
            None => {
              guard.entries.remove(&id);
            }
          }
        }
        let earliest = guard.heap.peek().map(|&Reverse((deadline, _))| deadline);
        (guard.generation, earliest)
      };
      for (engine, tick_epoch) in to_tick.drain(..) {
        tick_epoch.fetch_add(1, Ordering::Release);
        engine.increment_epoch();
      }
      let guard = lock(&worker_state.registry);
      if guard.generation != gen_before {
        continue;
      }
      match earliest {
        None => drop(worker_state.notify.wait(guard)),
        Some(deadline) => {
          let now = Instant::now();
          if deadline > now {
            drop(worker_state.notify.wait_timeout(guard, deadline.saturating_duration_since(now)));
          }
        }
      }
    }
  });
  state
});

fn register_epoch_ticker(engine: &Engine, tick_epoch: Arc<AtomicU64>, interval: Duration) -> Duration {
  let interval = interval.max(Duration::from_millis(1));
  let ticker = &*SHARED_EPOCH_TICKER;
  let mut guard = lock(&ticker.registry);
  let id = guard.next_id;
  guard.next_id = guard.next_id.wrapping_add(1);
  let next_tick = Instant::now() + interval;
  guard.entries.insert(id, EpochTickerEntry { engine: engine.weak(), tick_epoch, interval });
  guard.heap.push(Reverse((next_tick, id)));
  guard.generation = guard.generation.wrapping_add(1);
  ticker.notify.notify_one();
  interval
}

fn extract_config_bytes(raw: &Arc<dyn Any + Send + Sync>, max_bytes: usize) -> Result<Vec<u8>, CoreError> {
  let bytes = if let Some(cfg) = raw.downcast_ref::<WasmPluginConfig>() {
    cfg.as_bytes().to_vec()
  } else if let Some(raw_bytes) = raw.downcast_ref::<Vec<u8>>() {
    raw_bytes.clone()
  } else if raw.downcast_ref::<()>().is_some() {
    Vec::new()
  } else {
    return Err(CoreError::custom("WASM 1.0.0 plugin config must be WasmPluginConfig, Vec<u8>, or ()"));
  };
  if bytes.len() > max_bytes {
    return Err(CoreError::custom(format!("config payload size {} exceeds maximum allowed {max_bytes} bytes", bytes.len())));
  }
  Ok(bytes)
}

fn add_selective_wasi_to_linker_async(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  use wasmtime_wasi::cli::{WasiCli, WasiCliView};
  use wasmtime_wasi::filesystem::{WasiFilesystem, WasiFilesystemView};
  use wasmtime_wasi::p2::bindings::{cli, filesystem, random};
  use wasmtime_wasi::random::{WasiRandom, WasiRandomView};
  macro_rules! link_wasi {
    ($ns:ident, $ty:ty, $view:expr; $($iface:ident),+ $(,)?) => {
      $($ns::$iface::add_to_linker::<WasmStoreState, $ty>(linker, $view)?;)+
    };
  }
  wasmtime_wasi::p2::add_to_linker_proxy_interfaces_async(linker)?;
  #[cfg(feature = "wasi-http")]
  wasi_http::add_to_linker(linker)?;
  link_wasi!(random, WasiRandom, WasiRandomView::random; insecure, insecure_seed);
  link_wasi!(cli, WasiCli, WasiCliView::cli; environment, exit, terminal_input, terminal_output, terminal_stdin, terminal_stdout, terminal_stderr);
  link_wasi!(filesystem, WasiFilesystem, WasiFilesystemView::filesystem; types, preopens);
  Ok(())
}

struct BuiltEngineComponents {
  engine: Engine,
  linker: Arc<Linker<WasmStoreState>>,
  tick_epoch: Arc<AtomicU64>,
  epoch_tick_interval: Option<Duration>,
}

fn build_engine_components(limits: &WasmResourceLimits) -> Result<BuiltEngineComponents, WasmHostError> {
  limits.validate()?;
  let mut cfg = Config::new();
  cfg
    .wasm_component_model(true)
    .consume_fuel(true)
    .epoch_interruption(true)
    .max_wasm_stack(limits.max_wasm_stack_bytes)
    .async_stack_size(limits.max_wasm_stack_bytes.saturating_add(1024 * 1024).max(2 * 1024 * 1024));
  if limits.enable_pooling_allocator {
    let mut p = PoolingAllocationConfig::default();
    let tc = limits.pool_total_component_instances.max(1);
    let mi = u32::try_from(limits.max_instances.max(1)).unwrap_or(u32::MAX);
    let mm = u32::try_from(limits.max_memories.max(1)).unwrap_or(u32::MAX);
    let mt = u32::try_from(limits.max_tables.max(1)).unwrap_or(u32::MAX);
    p.total_component_instances(tc)
      .total_core_instances(tc.saturating_mul(mi).max(tc))
      .total_memories(limits.pool_total_memories.max(1))
      .total_tables(limits.pool_total_tables.max(1))
      .max_memories_per_component(mm)
      .max_memories_per_module(mm)
      .max_tables_per_component(mt)
      .max_tables_per_module(mt)
      .max_core_instances_per_component(mi)
      .max_memory_size(limits.max_memory_bytes)
      .table_elements(limits.max_table_elements as usize);
    cfg.memory_reservation(limits.max_memory_bytes.max(64 * 1024) as u64);
    cfg.allocation_strategy(InstanceAllocationStrategy::Pooling(p));
  }
  let engine = Engine::new(&cfg)?;
  let mut linker = Linker::<WasmStoreState>::new(&engine);
  add_selective_wasi_to_linker_async(&mut linker)?;
  add_host_to_linker(&mut linker)?;
  let tick_epoch = Arc::new(AtomicU64::new(0));
  let epoch_tick_interval = limits.epoch_tick_interval.map(|interval| register_epoch_ticker(&engine, Arc::clone(&tick_epoch), interval));
  Ok(BuiltEngineComponents { engine, linker: Arc::new(linker), tick_epoch, epoch_tick_interval })
}

fn instantiate_plugin_pre(linker: &Linker<WasmStoreState>, component: &WasmComponent) -> Result<PluginPre, wasmtime::Error> {
  if component.get_export_index(None, "cordis:plugin/guest@1.0.0").is_some() {
    let instance_pre =
      linker.instantiate_pre(component).map_err(|err| wasmtime::Error::msg(format!("ABI mismatch: cordis:plugin@1.0.0 component failed to link against 1.0.0 host imports: {err}")))?;
    return Ok(PluginPre::CordisPlugin(bindings::PluginPre::new(instance_pre)?));
  }
  #[cfg(feature = "wasi-http")]
  if component.get_export_index(None, "wasi:http/incoming-handler@0.2.0").is_some() {
    let instance_pre = linker.instantiate_pre(component).map_err(|err| wasmtime::Error::msg(format!("ABI mismatch: wasi:http/proxy@0.2.0 component failed to link against host imports: {err}")))?;
    return Ok(PluginPre::WasiHttpProxy(wasi_http::ProxyPre::new(instance_pre)?));
  }
  Err(wasmtime::Error::msg("ABI mismatch: component must export `cordis:plugin/guest@1.0.0` or `wasi:http/incoming-handler@0.2.0`"))
}

struct LivePluginInstance {
  store: Store<WasmStoreState>,
  bindings: LiveBindings,
  limits: Arc<WasmResourceLimits>,
  tick_epoch: Arc<AtomicU64>,
  deadline_tick: Arc<AtomicU64>,
  ignore_pool_abort: Arc<AtomicBool>,
  invocations: u64,
  last_used_at: tokio::time::Instant,
  disposed: bool,
}

impl LivePluginInstance {
  fn should_recycle_on_checkin(&self) -> bool {
    self.limits.max_invocations_per_instance.is_some_and(|max| self.invocations >= max) || self.limits.max_idle_memory_bytes.is_some_and(|max| self.store.data().current_memory_bytes() > max)
  }

  fn is_idle_expired(&self, now: tokio::time::Instant) -> bool {
    self.limits.idle_ttl.is_some_and(|ttl| now.saturating_duration_since(self.last_used_at) >= ttl)
  }
  fn arm_epoch_deadline(&mut self) {
    arm_store_epoch_deadline(&mut self.store, &self.tick_epoch, &self.deadline_tick, self.limits.epoch_deadline);
  }

  fn arm_invocation(&mut self, fuel_budget: Option<u64>, hops: u8) -> wasmtime::Result<u64> {
    let fuel = fuel_budget.unwrap_or(u64::MAX);
    self.store.set_fuel(fuel)?;
    self.arm_epoch_deadline();
    self.store.data_mut().set_active_event_hops(hops);
    self.store.data_mut().reset_host_call_budget(fuel_budget);
    Ok(fuel)
  }
}

fn arm_store_epoch_deadline(store: &mut Store<WasmStoreState>, tick_epoch: &AtomicU64, deadline_tick: &AtomicU64, budget: Option<u64>) {
  deadline_tick.store(budget.map_or(u64::MAX, |t| tick_epoch.load(Ordering::Acquire).saturating_add(t)), Ordering::Release);
  store.set_epoch_deadline(1);
}

struct ConfiguredStore {
  store: Store<WasmStoreState>,
  deadline_tick: Arc<AtomicU64>,
  ignore_pool_abort: Arc<AtomicBool>,
}

fn configure_store(
  engine: &Engine, state: WasmStoreState, plugin: &str, limits: &WasmResourceLimits, tick_epoch: &Arc<AtomicU64>, aborted: Option<&Arc<AtomicBool>>,
) -> Result<ConfiguredStore, WasmHostError> {
  let mut store = Store::new(engine, state);
  store.limiter(|s| &mut s.limits);
  let hostcall_fuel_cap = limits.max_payload_bytes.saturating_add(2 * MAX_HOST_IDENT_BYTES).saturating_add(MAX_GUEST_ERROR_BYTES);
  store.set_hostcall_fuel(hostcall_fuel_cap);
  let map_inst = |e| contextualize_wasmtime_error(plugin, WasmLifecycleStage::Instantiate, None, limits, e, None);
  store.set_fuel(limits.effective_init_fuel().unwrap_or(u64::MAX)).map_err(map_inst)?;
  let yield_iv = match limits.fuel_async_yield_interval {
    Some(0) => Some(1),
    Some(i) => Some(i),
    None if limits.epoch_tick_interval.is_none() => Some(DEFAULT_FUEL_ASYNC_YIELD_INTERVAL),
    None => None,
  };
  store.fuel_async_yield_interval(yield_iv).map_err(map_inst)?;
  let deadline_tick = Arc::new(AtomicU64::new(u64::MAX));
  let ignore_pool_abort = Arc::new(AtomicBool::new(false));
  let (tick_cb, dead_cb, abort_cb, ignore_abort_cb) = (Arc::clone(tick_epoch), Arc::clone(&deadline_tick), aborted.cloned(), Arc::clone(&ignore_pool_abort));
  store.epoch_deadline_callback(move |_| {
    if !ignore_abort_cb.load(Ordering::Acquire) && abort_cb.as_ref().is_some_and(|a| a.load(Ordering::Acquire)) {
      return Ok(UpdateDeadline::Interrupt);
    }
    let d = dead_cb.load(Ordering::Acquire);
    if d != u64::MAX && tick_cb.load(Ordering::Acquire) >= d {
      return Ok(UpdateDeadline::Interrupt);
    }
    Ok(UpdateDeadline::Yield(1))
  });
  arm_store_epoch_deadline(&mut store, tick_epoch, &deadline_tick, limits.epoch_deadline);
  Ok(ConfiguredStore { store, deadline_tick, ignore_pool_abort })
}

struct ComponentSpec {
  engine: Engine,
  plugin_pre: Arc<PluginPre>,
  plugin_name: Arc<str>,
  inject: Inject,
  limits: Arc<WasmResourceLimits>,
  wasi_policy: WasmWasiPolicy,
  #[cfg(feature = "wasi-http")]
  wasi_http: wasi_http::WasiHttpHostState,
  fs_root: Option<String>,
  log_sink: Option<WasmLogSink>,
  capabilities: WasmCapabilitySet,
  capability_source: CapabilitySource,
  manifest_schema: Option<Arc<WasmConfigSchema>>,
  observer: Option<WasmPluginObserver>,
  tick_epoch: Arc<AtomicU64>,
  ledger: Arc<Mutex<IntegrityLedger>>,
  digest: Blake3Hash,
  signer: Option<Blake3Hash>,
}

struct InstanceFactory {
  spec: Arc<ComponentSpec>,
  ctx: Context,
  event_tx: mpsc::Sender<SharedWasmEvent>,
  handle_slot: WasmPluginHandleSlot,
  resources: Arc<PluginResourceRegistry>,
  aborted: Arc<AtomicBool>,
  config_bytes: Arc<[u8]>,
}

fn validate_manifest_config_bytes(schema: &WasmConfigSchema, plugin_name: &str, config_bytes: &[u8]) -> Result<(), WasmHostError> {
  if config_bytes.is_empty() {
    schema.validate_config_value(plugin_name, None)
  } else if let Ok(val) = decode_postcard::<ConfigValue>(config_bytes) {
    schema.validate_config_value(plugin_name, Some(&val))
  } else {
    Err(
      WasmHostError::InvalidManifest(format!("wasm plugin `{plugin_name}`: config payload could not be decoded as WireConfigValue for config_schema validation"))
        .with_context(WasmErrorContext::new(plugin_name, WasmLifecycleStage::Init)),
    )
  }
}

impl InstanceFactory {
  async fn instantiate_and_apply(&self) -> Result<LivePluginInstance, WasmHostError> {
    let spec = &self.spec;
    let fs_root = spec.fs_root.as_deref().map(Arc::from);
    let state = if spec.wasi_policy.preopened_dirs.is_empty() {
      WasmStoreState::new_with_capabilities(
        Arc::clone(&spec.plugin_name),
        self.ctx.clone(),
        spec.inject.clone(),
        Arc::clone(&spec.limits),
        &spec.wasi_policy,
        fs_root,
        &spec.capabilities,
        spec.capability_source,
        self.event_tx.clone(),
        spec.observer.clone(),
        Some(self.handle_slot.clone()),
        Arc::clone(&self.resources),
        spec.log_sink.clone(),
        spec.signer.is_some(),
        #[cfg(feature = "wasi-http")]
        spec.wasi_http.clone(),
      )?
    } else {
      let spec = Arc::clone(spec);
      let ctx = self.ctx.clone();
      let event_tx = self.event_tx.clone();
      let handle_slot = self.handle_slot.clone();
      let resources = Arc::clone(&self.resources);
      tokio::task::spawn_blocking(move || {
        WasmStoreState::new_with_capabilities(
          Arc::clone(&spec.plugin_name),
          ctx,
          spec.inject.clone(),
          Arc::clone(&spec.limits),
          &spec.wasi_policy,
          fs_root,
          &spec.capabilities,
          spec.capability_source,
          event_tx,
          spec.observer.clone(),
          Some(handle_slot),
          resources,
          spec.log_sink.clone(),
          spec.signer.is_some(),
          #[cfg(feature = "wasi-http")]
          spec.wasi_http.clone(),
        )
      })
      .await
      .map_err(|e| WasmHostError::from(e).with_context(WasmErrorContext::new(&*self.spec.plugin_name, WasmLifecycleStage::Instantiate)))??
    };
    let ConfiguredStore { mut store, deadline_tick, ignore_pool_abort } = configure_store(&spec.engine, state, &spec.plugin_name, &spec.limits, &spec.tick_epoch, Some(&self.aborted))?;
    let init_started = spec.limits.max_call_duration.map(|_| Instant::now());
    let bindings = match run_with_timeout(spec.limits.max_call_duration, spec.plugin_pre.instantiate_async(&mut store)).await {
      Ok(Ok(bindings)) => bindings,
      Ok(Err(e)) => {
        let ex = store.data_mut().flush_stdio_and_take_stderr_excerpt();
        return Err(contextualize_wasmtime_error(&spec.plugin_name, WasmLifecycleStage::Instantiate, None, &spec.limits, e, ex));
      }
      Err(timeout) => {
        drop(store);
        return Err(WasmHostError::CallTimedOut { timeout }.with_context(WasmErrorContext::new(&*spec.plugin_name, WasmLifecycleStage::Instantiate).with_trap(WasmTrapKind::CallTimedOut { timeout })));
      }
    };
    store.data_mut().reset_host_call_budget(spec.limits.effective_init_fuel());
    if let LiveBindings::CordisPlugin(ref plugin_bindings) = bindings {
      let apply_outcome = match (spec.limits.max_call_duration, init_started) {
        (Some(total), Some(started)) => {
          let remaining = total.saturating_sub(started.elapsed());
          if remaining.is_zero() {
            Err(total)
          } else {
            run_with_timeout(Some(remaining), with_active_plugin_fiber(self.resources.fiber_id(), plugin_bindings.cordis_plugin_guest().call_apply(&mut store, &self.config_bytes)))
              .await
              .map_err(|_| total)
          }
        }
        _ => run_with_timeout(None, with_active_plugin_fiber(self.resources.fiber_id(), plugin_bindings.cordis_plugin_guest().call_apply(&mut store, &self.config_bytes))).await,
      };
      match apply_outcome {
        Ok(Ok(Ok(()))) => {
          store.data_mut().flush_stdio();
        }
        Ok(Ok(Err(msg))) => {
          store.data_mut().flush_stdio();
          return Err(WasmHostError::GuestError(truncate_guest_error(msg)).with_context(WasmErrorContext::new(&*spec.plugin_name, WasmLifecycleStage::Init)));
        }
        Ok(Err(e)) => {
          let ex = store.data_mut().flush_stdio_and_take_stderr_excerpt();
          return Err(contextualize_wasmtime_error(&spec.plugin_name, WasmLifecycleStage::Init, None, &spec.limits, e, ex));
        }
        Err(timeout) => {
          drop(store);
          return Err(WasmHostError::CallTimedOut { timeout }.with_context(WasmErrorContext::new(&*spec.plugin_name, WasmLifecycleStage::Init).with_trap(WasmTrapKind::CallTimedOut { timeout })));
        }
      }
    } else {
      store.data_mut().flush_stdio();
    }
    Ok(LivePluginInstance {
      store,
      bindings,
      limits: Arc::clone(&spec.limits),
      tick_epoch: Arc::clone(&spec.tick_epoch),
      deadline_tick,
      ignore_pool_abort,
      invocations: 0,
      last_used_at: tokio::time::Instant::now(),
      disposed: false,
    })
  }
}

struct PluginInstanceHost {
  slot: tokio::sync::Mutex<Option<LivePluginInstance>>,
  disposing: AtomicBool,
  disposed: AtomicBool,
  dispose_tx: watch::Sender<bool>,
  resources: Arc<PluginResourceRegistry>,
  factory: InstanceFactory,
}

fn handle_delivery_err(alive: bool, obs: &Option<WasmPluginObserver>, ctx: &Context, err: &WasmHostError) -> bool {
  if !alive {
    return false;
  }
  if let Some(o) = obs {
    o.record_error(err);
  }
  report_delivery_error(ctx, err);
  true
}

struct PreparedWasmMeta {
  name: String,
  digest: Blake3Hash,
  signer: Option<Blake3Hash>,
  verified_manifest_digest: Option<Blake3Hash>,
}

impl PreparedWasmMeta {
  fn into_compiled(self, cached: CachedCompiledPlugin) -> CompiledWasmPlugin {
    CompiledWasmPlugin { name: self.name, digest: self.digest, signer_key_id: self.signer, verified_manifest_digest: self.verified_manifest_digest, plugin_pre: cached.plugin_pre }
  }
}

struct PreparedWasmModule {
  bytes: Vec<u8>,
  meta: PreparedWasmMeta,
}

/// Source artifact passed to [`WasmPluginLoader::compile`].
#[derive(Debug, Clone)]
pub enum WasmSource {
  Bytes { name: String, bytes: Vec<u8> },
  File(PathBuf),
}

impl WasmSource {
  pub fn bytes(name: impl Into<String>, bytes: Vec<u8>) -> Self {
    Self::Bytes { name: name.into(), bytes }
  }
  pub fn file(path: impl Into<PathBuf>) -> Self {
    Self::File(path.into())
  }
}

/// Options controlling verification, manifest binding, and digest-skip caching in [`WasmPluginLoader::compile`].
#[derive(Debug, Clone, Default)]
pub struct CompileOptions {
  pub envelope: Option<WasmSignedEnvelope>,
  pub manifest: Option<WasmPluginManifest>,
  pub skip_if_digest: Option<Blake3Hash>,
}

impl CompileOptions {
  pub fn new() -> Self {
    Self::default()
  }
  opt_builders! {
    with_envelope(envelope: WasmSignedEnvelope) => envelope = Some(envelope);
    with_manifest(manifest: WasmPluginManifest) => manifest = Some(manifest);
    with_skip_if_digest(digest: Option<Blake3Hash>) => skip_if_digest = digest;
  }
}

/// Options for building a Cordis [`Component`] via [`WasmPluginLoader::into_component`].
#[derive(Clone, Default)]
pub struct ComponentOptions {
  pub inject: Inject,
  pub manifest: Option<WasmPluginManifest>,
  pub observer: Option<WasmPluginObserver>,
}

impl ComponentOptions {
  pub fn new() -> Self {
    Self::default()
  }
  opt_builders! {
    with_inject(inject: Inject) => inject = inject;
    with_manifest(manifest: WasmPluginManifest) => manifest = Some(manifest);
    with_observer(observer: WasmPluginObserver) => observer = Some(observer);
    with_optional_observer(observer: Option<WasmPluginObserver>) => observer = observer;
  }
}

fn compile_component_pre(engine: &Engine, linker: &Linker<WasmStoreState>, bytes: &[u8]) -> wasmtime::Result<PluginPre> {
  let comp = WasmComponent::new(engine, bytes)?;
  instantiate_plugin_pre(linker, &comp)
}

fn clamp_wasi_with_limits(policy: &WasmWasiPolicy, ceiling: &WasmWasiPolicy, l: &WasmResourceLimits) -> WasmWasiPolicy {
  policy.clamp_to(
    ceiling,
    l.wasi_allow_stdout,
    l.wasi_allow_stderr,
    l.wasi_allow_env,
    l.wasi_allow_args,
    l.wasi_allow_wall_clock,
    l.wasi_allow_monotonic_clock,
    l.max_wasi_env_entries,
    l.max_wasi_args,
    l.effective_max_stdio_line_bytes(),
    l.effective_max_stdio_buffer_bytes(),
  )
}

struct ModuleRootAnchor {
  canonical_root: PathBuf,
  dir: CapDir,
}

enum ResolvedModuleTarget<'a> {
  Confined { anchor: &'a ModuleRootAnchor, rel: PathBuf, display: PathBuf },
  Unconfined(PathBuf),
}

impl ResolvedModuleTarget<'_> {
  fn display_path(&self) -> &Path {
    match self {
      Self::Confined { display, .. } => display,
      Self::Unconfined(p) => p,
    }
  }
}

#[derive(Clone)]
pub struct WasmPluginLoader {
  engine: Engine,
  linker: Arc<Linker<WasmStoreState>>,
  limits: WasmResourceLimits,
  wasi_policy: WasmWasiPolicy,
  #[cfg(feature = "wasi-http")]
  wasi_http: wasi_http::WasiHttpHostState,
  wasi_policy_error: Option<String>,
  fs_root: Option<String>,
  log_sink: Option<WasmLogSink>,
  module_root: Option<PathBuf>,
  module_root_anchor: Arc<OnceLock<ModuleRootAnchor>>,
  capability_ceiling: WasmCapabilityCeilingPolicy,
  trust_policy: WasmTrustPolicy,
  trust_store: Arc<TrustStore>,
  ledger: Arc<Mutex<IntegrityLedger>>,
  component_cache: Arc<Mutex<LruCache<Blake3Hash, CachedCompiledPlugin>>>,
  in_flight: InFlightCompileMap,
  tick_epoch: Arc<AtomicU64>,
  epoch_tick_interval: Option<Duration>,
  compile_count: Arc<AtomicU64>,
}

macro_rules! loader_accessors {
  ($($(#[$meta:meta])* $name:ident (&$self:ident) -> $ret:ty => $body:expr;)+) => {
    $($(#[$meta])* pub fn $name(&$self) -> $ret { $body })+
  };
}

impl WasmPluginLoader {
  pub fn new(limits: WasmResourceLimits) -> Result<Self, WasmHostError> {
    Self::build_with_log_sink(limits, None)
  }
  pub fn with_defaults() -> Result<Self, WasmHostError> {
    Self::new(WasmResourceLimits::default())
  }
  pub fn with_profile(profile: WasmResourceProfile) -> Result<Self, WasmHostError> {
    Self::new(WasmResourceLimits::from_profile(profile))
  }

  fn build_with_log_sink(limits: WasmResourceLimits, log_sink: Option<WasmLogSink>) -> Result<Self, WasmHostError> {
    let built = build_engine_components(&limits)?;
    let dw = WasmWasiPolicy::bounded_logger();
    let wasi_policy = clamp_wasi_with_limits(&dw, &dw, &limits);
    let cap = limits.max_cached_components;
    Ok(Self {
      engine: built.engine,
      linker: built.linker,
      limits,
      wasi_policy,
      #[cfg(feature = "wasi-http")]
      wasi_http: wasi_http::WasiHttpHostState::new(),
      wasi_policy_error: None,
      fs_root: None,
      log_sink,
      module_root: None,
      module_root_anchor: Arc::new(OnceLock::new()),
      capability_ceiling: WasmCapabilityCeilingPolicy::deny_all(),
      trust_policy: WasmTrustPolicy::Strict,
      trust_store: Arc::new(TrustStore::new()),
      ledger: Arc::new(Mutex::new(IntegrityLedger::new())),
      component_cache: Arc::new(Mutex::new(LruCache::with_capacity(cap))),
      in_flight: Arc::new(Mutex::new(HashMap::new())),
      tick_epoch: built.tick_epoch,
      epoch_tick_interval: built.epoch_tick_interval,
      compile_count: Arc::new(AtomicU64::new(0)),
    })
  }

  pub fn with_trusted_key(mut self, pk: MlDsa65PublicKey) -> Self {
    let _ = Arc::make_mut(&mut self.trust_store).insert(pk);
    self
  }
  pub fn with_fs_root(mut self, root: impl Into<String>) -> Result<Self, WasmHostError> {
    self.fs_root = Some(validate_fs_root(&root.into())?);
    Ok(self)
  }
  pub fn with_log_sink(mut self, sink: WasmLogSink) -> Self {
    self.log_sink = Some(sink);
    self
  }
  pub fn with_wasi_policy(mut self, policy: WasmWasiPolicy) -> Self {
    self.wasi_policy_error = policy.validate().err().map(|e| e.to_string());
    self.wasi_policy = clamp_wasi_with_limits(&policy, &policy, &self.limits);
    self
  }
  pub fn with_module_root(mut self, root: impl Into<PathBuf>) -> Self {
    self.module_root = Some(root.into());
    self.module_root_anchor = Arc::new(OnceLock::new());
    self
  }
  pub fn with_allowed_outbound_hosts<I: IntoIterator<Item = S>, S: AsRef<str>>(mut self, h: I) -> Result<Self, WasmHostError> {
    let caps = self.capability_ceiling.as_allowlist_mut();
    *caps = std::mem::take(caps).with_allowed_outbound_hosts(h)?;
    Ok(self)
  }
  #[cfg(feature = "wasi-http")]
  pub fn with_allow_loopback_http(mut self, allow: bool) -> Self {
    self.wasi_http.allow_loopback = allow;
    self
  }
  #[cfg(feature = "wasi-http")]
  pub fn with_block_private_ips(mut self, block: bool) -> Self {
    self.wasi_http.block_private_ips = block;
    self
  }
  #[cfg(feature = "wasi-http")]
  pub fn allow_loopback_http(&self) -> bool {
    self.wasi_http.allow_loopback
  }
  opt_builders! {
    with_trust_policy(p: WasmTrustPolicy) => trust_policy = p;
    with_trust_store(s: TrustStore) => trust_store = Arc::new(s);
    with_capabilities(c: WasmCapabilitySet) => capability_ceiling = WasmCapabilityCeilingPolicy::Allowlist(c);
    with_per_plugin_capabilities(c: impl Into<Arc<HashMap<String, WasmCapabilitySet>>>) => capability_ceiling = WasmCapabilityCeilingPolicy::per_plugin(c);
    with_capability_ceiling(p: WasmCapabilityCeilingPolicy) => capability_ceiling = p;
  }
  loader_accessors! {
    trust_policy(&self) -> WasmTrustPolicy => self.trust_policy;
    trust_store(&self) -> &TrustStore => &self.trust_store;
    #[doc(hidden)] compile_count(&self) -> u64 => self.compile_count.load(Ordering::Acquire);
    #[doc(hidden)] tick_epoch(&self) -> u64 => self.tick_epoch.load(Ordering::Acquire);
    #[doc(hidden)] effective_epoch_tick_interval(&self) -> Option<Duration> => self.epoch_tick_interval;
    #[doc(hidden)] tick_epoch_weak(&self) -> std::sync::Weak<AtomicU64> => Arc::downgrade(&self.tick_epoch);
    #[doc(hidden)] in_flight_len(&self) -> usize => self.lock_in_flight().len();
    ledger_snapshot(&self) -> IntegrityLedger => lock(&self.ledger).clone();
    ledger_len(&self) -> usize => lock(&self.ledger).len();
    verify_ledger(&self) -> Result<(), IntegrityError> => lock(&self.ledger).verify();
    fs_root(&self) -> Option<&str> => self.fs_root.as_deref();
    log_sink(&self) -> Option<&WasmLogSink> => self.log_sink.as_ref();
    wasi_policy(&self) -> &WasmWasiPolicy => &self.wasi_policy;
    module_root(&self) -> Option<&Path> => self.module_root.as_deref();
    capabilities(&self) -> &WasmCapabilitySet => self.capability_ceiling.as_allowlist();
    capability_ceiling(&self) -> &WasmCapabilityCeilingPolicy => &self.capability_ceiling;
  }
  fn record_ledger_event(&self, kind: &str, name: &str, digest: Blake3Hash, signer: Option<Blake3Hash>) {
    record_wasm_ledger_event(&self.ledger, kind, name, digest, signer);
  }
  fn validate_loader_wasi_policy(&self) -> Result<(), WasmHostError> {
    if let Some(ref msg) = self.wasi_policy_error {
      return Err(WasmHostError::InvalidManifest(msg.clone()));
    }
    Ok(())
  }
}

macro_rules! loader_cap_builders {
  ($($fn:ident),+ $(,)?) => {
    impl WasmPluginLoader {
      $(
        pub fn $fn<I: IntoIterator<Item = S>, S: Into<String>>(mut self, items: I) -> Self {
          let caps = self.capability_ceiling.as_allowlist_mut();
          *caps = std::mem::take(caps).$fn(items);
          self
        }
      )+
    }
  };
}
loader_cap_builders!(with_allowed_inject, with_allowed_events, with_allowed_env, with_allowed_kv_stores, with_allowed_variables, with_allowed_provides);

impl WasmPluginLoader {
  fn manifest_signature_eligible_for_passthrough(&self, m: &WasmPluginManifest) -> bool {
    let Some(ref env) = m.signature else {
      return false;
    };
    let digest = match m.expected_blake3.as_deref() {
      Some(hex) => match parse_blake3_hex(hex) {
        Ok(d) => d,
        Err(_) => return false,
      },
      None => env.body.artifact_digest,
    };
    let expected_name = (!m.name.trim().is_empty()).then_some(m.name.as_str()).filter(|_| env.body.plugin_name.is_some());
    verify_wasm_envelope_with_digest(&self.trust_store, digest, env, expected_name, Some(m)).is_ok()
  }

  pub fn resolve_manifest_inject(&self, m: &WasmPluginManifest) -> Inject {
    if m.inject.is_empty() {
      return Inject::default();
    }
    let allowed = match &self.capability_ceiling {
      WasmCapabilityCeilingPolicy::Allowlist(ceiling) => ceiling.allowed_inject(),
      WasmCapabilityCeilingPolicy::PerPlugin { ceilings, default } => {
        let key = m.name.trim();
        let ceiling = if key.is_empty() { default } else { ceilings.get(key).unwrap_or(default) };
        ceiling.allowed_inject()
      }
      WasmCapabilityCeilingPolicy::TrustGatedPassthrough { fallback } => {
        if self.manifest_signature_eligible_for_passthrough(m) {
          return Inject::from_names(m.inject.iter().cloned());
        }
        fallback.allowed_inject()
      }
    };
    if allowed.is_empty() {
      return Inject::default();
    }
    let (small, large) = if m.inject.len() <= allowed.len() { (&m.inject, allowed) } else { (allowed, &m.inject) };
    Inject::from_names(small.iter().filter(|s| large.contains(*s)).cloned())
  }
  pub fn resolve_manifest_limits(&self, m: &WasmPluginManifest) -> Result<WasmResourceLimits, WasmHostError> {
    self.limits.apply_manifest_profile_and_limits(m.profile, m.limits.as_ref())
  }
  pub fn resolve_manifest_wasi_policy(&self, m: &WasmPluginManifest) -> Result<WasmWasiPolicy, WasmHostError> {
    let l = self.resolve_manifest_limits(m)?;
    self.resolve_manifest_wasi_policy_with_limits(m, &l)
  }
  fn resolve_manifest_wasi_policy_with_limits(&self, m: &WasmPluginManifest, l: &WasmResourceLimits) -> Result<WasmWasiPolicy, WasmHostError> {
    self.validate_loader_wasi_policy()?;
    let req = match &m.wasi {
      Some(p) => {
        p.validate()?;
        p
      }
      None => &self.wasi_policy,
    };
    Ok(clamp_wasi_with_limits(req, &self.wasi_policy, l))
  }
  pub fn resolve_manifest_fs_root(&self, m: &WasmPluginManifest) -> Result<Option<String>, WasmHostError> {
    let manifest_root = m.fs_root.as_deref().map(validate_fs_root).transpose()?;
    let (Some(loader_root), Some(manifest_root)) = (self.fs_root.as_deref(), manifest_root) else {
      return Ok(None);
    };
    fn norm(p: &str) -> Vec<&str> {
      p.split(['/', '\\']).filter(|s| !s.is_empty() && *s != ".").collect()
    }
    let (a, b) = (norm(loader_root), norm(&manifest_root));
    let narrower = if b.starts_with(&a) {
      &b
    } else if a.starts_with(&b) {
      &a
    } else {
      return Ok(None);
    };
    if narrower.is_empty() {
      return Ok(None);
    }
    Ok(Some(narrower.join("/")))
  }

  pub fn cached_component_count(&self) -> usize {
    self.lock_cache().len()
  }
  pub fn evict_cached_component(&self, bytes: &[u8]) -> bool {
    self.lock_cache().remove(&blake3_hash(bytes)).is_some()
  }
  pub fn clear_component_cache(&self) {
    self.lock_cache().clear();
  }
  fn lock_cache(&self) -> std::sync::MutexGuard<'_, LruCache<Blake3Hash, CachedCompiledPlugin>> {
    lock(&self.component_cache)
  }
  fn lock_in_flight(&self) -> std::sync::MutexGuard<'_, HashMap<Blake3Hash, InFlightCompileSender>> {
    lock(&self.in_flight)
  }
  pub fn engine(&self) -> &Engine {
    &self.engine
  }
  pub fn limits(&self) -> &WasmResourceLimits {
    &self.limits
  }
  pub fn increment_epoch(&self) {
    self.tick_epoch.fetch_add(1, Ordering::Release);
    self.engine.increment_epoch();
  }

  fn verify_manifest_integrity(&self, manifest: &WasmPluginManifest, plugin_name: &str, existing_signer: Option<Blake3Hash>, digest: Blake3Hash) -> Result<VerifiedWasmArtifact, WasmHostError> {
    manifest.validate()?;
    let reject = |key_id| self.record_ledger_event("wasm.rejected", plugin_name, digest, key_id);
    if let Some(ref hex) = manifest.expected_blake3 {
      let expected = parse_blake3_hex(hex)?;
      if digest != expected {
        reject(None);
        return Err(WasmHostError::DigestMismatch { expected, actual: digest });
      }
    }
    let signer_key_id = if let Some(ref env) = manifest.signature {
      let expected_name = (!manifest.name.trim().is_empty()).then_some(manifest.name.as_str()).filter(|_| env.body.plugin_name.is_some());
      let verified = verify_wasm_envelope_with_digest(&self.trust_store, digest, env, expected_name, Some(manifest)).inspect_err(|_| reject(Some(env.key_id)))?;
      verified.signer_key_id
    } else {
      existing_signer
    };
    Ok(VerifiedWasmArtifact { digest, signer_key_id })
  }

  fn module_root_anchor_sync(&self) -> Result<Option<&ModuleRootAnchor>, WasmHostError> {
    let Some(ref root) = self.module_root else {
      return Ok(None);
    };
    if let Some(anchor) = self.module_root_anchor.get() {
      return Ok(Some(anchor));
    }
    let canonical_root = std::fs::canonicalize(root).map_err(|e| WasmHostError::CapabilityDenied(format!("failed to canonicalize wasm module root {}: {e}", root.display())))?;
    let dir = open_dir_nofollow(&canonical_root).map_err(|e| WasmHostError::CapabilityDenied(format!("failed to open wasm module root {}: {e}", root.display())))?;
    Ok(Some(self.module_root_anchor.get_or_init(|| ModuleRootAnchor { canonical_root, dir })))
  }

  fn resolve_confined_path_sync(&self, path: &Path, is_sig: bool) -> Result<ResolvedModuleTarget<'_>, WasmHostError> {
    if is_sig {
      if !has_wasm_sig_suffix(path) {
        return Err(WasmHostError::CapabilityDenied(format!("wasm signature path {} lacks required .wasm.sig suffix", path.display())));
      }
    } else {
      validate_wasm_file_path(path)?;
    }
    let Some(anchor) = self.module_root_anchor_sync()? else {
      return Ok(ResolvedModuleTarget::Unconfined(path.to_path_buf()));
    };
    let raw_rel = if !path.is_absolute() {
      path
    } else if let Ok(r) = path.strip_prefix(&anchor.canonical_root) {
      r
    } else if let Some(raw_root) = self.module_root.as_deref()
      && let Ok(r) = path.strip_prefix(raw_root)
    {
      r
    } else {
      let matched = path.ancestors().skip(1).find_map(|anc| if std::fs::canonicalize(anc).ok().as_deref() == Some(anchor.canonical_root.as_path()) { path.strip_prefix(anc).ok() } else { None });
      let Some(r) = matched else {
        let kind = if is_sig { "signature" } else { "module" };
        return Err(WasmHostError::CapabilityDenied(format!("wasm {kind} path {} escapes configured module root {}", path.display(), anchor.canonical_root.display())));
      };
      r
    };
    let rel = crate::normalize_confined_rel(raw_rel, path, &anchor.canonical_root, if is_sig { "signature" } else { "module" }, "configured module root")?;
    let display = anchor.canonical_root.join(&rel);
    Ok(ResolvedModuleTarget::Confined { anchor, rel, display })
  }

  fn read_resolved_file_bounded(&self, target: &ResolvedModuleTarget<'_>, max_bytes: usize, is_sig: bool) -> Result<Vec<u8>, WasmHostError> {
    match target {
      ResolvedModuleTarget::Unconfined(path) => read_regular_file_bounded_io(path, max_bytes).map_err(|err| match err {
        WasmHostError::Io { path, source } if is_sig && source.kind() == std::io::ErrorKind::NotFound => WasmHostError::MissingSignature { path },
        other => other,
      }),
      ResolvedModuleTarget::Confined { anchor, rel, display } => read_regular_file_relative_bounded_io(&anchor.dir, rel, display, max_bytes).map_err(|err| match err {
        WasmHostError::Io { path, source } if source.kind() == std::io::ErrorKind::NotFound => {
          if is_sig {
            WasmHostError::MissingSignature { path }
          } else {
            WasmHostError::CapabilityDenied(format!("failed to open wasm module path {} within module root {}: {source}", path.display(), anchor.canonical_root.display()))
          }
        }
        WasmHostError::Io { path, source } if is_symlink_io_error(&source, &anchor.dir, rel) => {
          if !is_sig
            && let Ok(link_target) = anchor.dir.read_link_contents(rel)
            && let Err(e @ WasmHostError::NativeAddonForbidden { .. }) = validate_wasm_file_path(&link_target)
          {
            return e;
          }
          let kind = if is_sig { "signature" } else { "module" };
          WasmHostError::CapabilityDenied(format!("symlink rejected for wasm {kind} path {} within module root {}: {source}", path.display(), anchor.canonical_root.display()))
        }
        other => other,
      }),
    }
  }

  fn check_wasm_bytes_len(&self, name: &str, bytes: &[u8]) -> Result<(), WasmHostError> {
    if bytes.len() > self.limits.max_wasm_module_bytes {
      return Err(WasmHostError::PayloadTooLarge { actual_bytes: bytes.len(), max_bytes: self.limits.max_wasm_module_bytes }.with_context(WasmErrorContext::new(name, WasmLifecycleStage::Compile)));
    }
    Ok(())
  }

  fn verify_envelope_sync(&self, name: &str, digest: Blake3Hash, env: &WasmSignedEnvelope, manifest: Option<&WasmPluginManifest>) -> Result<VerifiedWasmArtifact, WasmHostError> {
    verify_wasm_envelope_with_digest(&self.trust_store, digest, env, Some(name), manifest).inspect_err(|_| self.record_ledger_event("wasm.rejected", name, digest, Some(env.key_id)))
  }

  fn load_sidecar_envelope_sync(&self, path: &Path, name: &str, bytes: &[u8], digest: Option<Blake3Hash>) -> Result<WasmSignedEnvelope, WasmHostError> {
    let sig_path = wasm_signature_sidecar_path(path);
    let reject = || self.record_ledger_event("wasm.rejected", name, digest.unwrap_or_else(|| blake3_hash(bytes)), None);
    let confined = self.resolve_confined_path_sync(&sig_path, true).inspect_err(|_| reject())?;
    let sig_bytes = self.read_resolved_file_bounded(&confined, self.limits.max_signature_bytes, true).inspect_err(|_| reject())?;
    decode_wasm_envelope(&sig_bytes).inspect_err(|_| reject())
  }

  fn read_verified_wasm_file(&self, path: &Path) -> Result<(PathBuf, Vec<u8>, Blake3Hash), WasmHostError> {
    let resolved = self.resolve_confined_path_sync(path, false)?;
    let bytes = self.read_resolved_file_bounded(&resolved, self.limits.max_wasm_module_bytes, false)?;
    let display = resolved.display_path().to_path_buf();
    validate_wasm_component_header(Some(&display), &bytes)?;
    let digest = blake3_hash(&bytes);
    Ok((display, bytes, digest))
  }

  fn prepare_input(&self, source: WasmSource, options: CompileOptions) -> Result<Option<PreparedWasmModule>, WasmHostError> {
    let CompileOptions { envelope, manifest, skip_if_digest } = options;
    let (bytes, digest, path, fallback_name) = match source {
      WasmSource::Bytes { name, bytes } => {
        let resolved_name = manifest.as_ref().map_or(name, |m| resolve_manifest_plugin_name(m, None));
        self.check_wasm_bytes_len(&resolved_name, &bytes)?;
        let digest = blake3_hash(&bytes);
        (bytes, digest, None, resolved_name)
      }
      WasmSource::File(path) => {
        let (resolved_path, bytes, digest) = self.read_verified_wasm_file(&path)?;
        let default_name = default_plugin_name_from_path(&resolved_path);
        (bytes, digest, Some(resolved_path), default_name)
      }
    };
    let require_signature = self.trust_policy == WasmTrustPolicy::Strict;
    let (name, signer, verified_manifest_digest) = match (manifest.as_ref(), envelope.as_ref()) {
      (Some(m), opt_env) => {
        let v = self.verify_manifest_integrity(m, &m.name, None, digest)?;
        let name = if path.is_some() { resolve_manifest_plugin_name(m, path.as_deref()) } else { fallback_name };
        let (signer, verified_md) = if let Some(env) = opt_env {
          if require_signature && m.has_policy_overrides() && env.body.manifest_digest.is_none() {
            self.record_ledger_event("wasm.rejected", &name, digest, None);
            return Err(WasmHostError::UnsignedPluginRejected { plugin_name: name });
          }
          let check_manifest = env.body.manifest_digest.is_some().then_some(m);
          let verified = self.verify_envelope_sync(&name, digest, env, check_manifest)?;
          (verified.signer_key_id, env.body.manifest_digest)
        } else if m.signature.is_some() {
          (v.signer_key_id, Some(manifest_canonical_digest(m)))
        } else if require_signature {
          let Some(p) = path.as_deref() else {
            self.record_ledger_event("wasm.rejected", &name, digest, None);
            return Err(WasmHostError::UnsignedPluginRejected { plugin_name: name });
          };
          let sidecar = self.load_sidecar_envelope_sync(p, &name, &bytes, Some(digest))?;
          if m.has_policy_overrides() && sidecar.body.manifest_digest.is_none() {
            self.record_ledger_event("wasm.rejected", &name, digest, None);
            return Err(WasmHostError::UnsignedPluginRejected { plugin_name: name });
          }
          let check_manifest = sidecar.body.manifest_digest.is_some().then_some(m);
          let verified = self.verify_envelope_sync(&name, digest, &sidecar, check_manifest)?;
          (verified.signer_key_id, sidecar.body.manifest_digest)
        } else {
          (v.signer_key_id, None)
        };
        (name, signer, verified_md)
      }
      (None, Some(e)) => {
        let verified = self.verify_envelope_sync(&fallback_name, digest, e, None)?;
        (fallback_name, verified.signer_key_id, e.body.manifest_digest)
      }
      (None, None) => {
        let (signer, verified_md) = if require_signature {
          match path.as_deref() {
            Some(p) => {
              let sidecar = self.load_sidecar_envelope_sync(p, &fallback_name, &bytes, Some(digest))?;
              let verified = self.verify_envelope_sync(&fallback_name, digest, &sidecar, None)?;
              (verified.signer_key_id, sidecar.body.manifest_digest)
            }
            None => {
              self.record_ledger_event("wasm.rejected", &fallback_name, digest, None);
              return Err(WasmHostError::UnsignedPluginRejected { plugin_name: fallback_name });
            }
          }
        } else {
          (None, None)
        };
        (fallback_name, signer, verified_md)
      }
    };
    if skip_if_digest.is_some_and(|d| d != Blake3Hash::ZERO && d == digest) {
      return Ok(None);
    }
    Ok(Some(PreparedWasmModule { bytes, meta: PreparedWasmMeta { name, digest, signer, verified_manifest_digest } }))
  }

  async fn compile_verified_bytes_async_inner(&self, prepared: PreparedWasmModule) -> Result<CompiledWasmPlugin, WasmHostError> {
    let PreparedWasmModule { bytes, meta } = prepared;
    let digest = meta.digest;
    self.check_wasm_bytes_len(&meta.name, &bytes)?;
    if let Some(c) = self.lock_cache().get(&digest).cloned() {
      drop(bytes);
      return Ok(meta.into_compiled(c));
    }
    let ctx = || WasmErrorContext::new(&meta.name, WasmLifecycleStage::Compile);
    validate_wasm_component_header(None, &bytes).map_err(|e| e.with_context(ctx()))?;
    enum CompileRole {
      Waiter(watch::Receiver<InFlightCompileOutcome>),
      Leader(InFlightCompileSender),
    }
    loop {
      let role = {
        let mut map = self.lock_in_flight();
        if let Some(ex) = map.get(&digest) {
          CompileRole::Waiter(ex.subscribe())
        } else if let Some(c) = self.lock_cache().get(&digest).cloned() {
          drop(bytes);
          return Ok(meta.into_compiled(c));
        } else {
          let (tx, _rx) = watch::channel(None);
          map.insert(digest, tx.clone());
          CompileRole::Leader(tx)
        }
      };
      let tx = match role {
        CompileRole::Waiter(mut rx) => match rx.wait_for(|v| v.is_some()).await {
          Ok(g) => match g.as_ref() {
            Some(Ok(c)) => {
              let c = c.clone();
              drop(g);
              drop(bytes);
              return Ok(meta.into_compiled(c));
            }
            Some(Err(m)) => return Err(WasmHostError::InvalidArtifact { message: m.clone() }.with_context(ctx())),
            None => continue,
          },
          Err(_) => continue,
        },
        CompileRole::Leader(tx) => tx,
      };
      let guard = InFlightCompileGuard { map: Arc::clone(&self.in_flight), digest, tx: tx.clone() };
      self.compile_count.fetch_add(1, Ordering::Release);
      let (engine, linker) = (self.engine.clone(), Arc::clone(&self.linker));
      let res = tokio::task::spawn_blocking(move || compile_component_pre(&engine, &linker, &bytes))
        .await
        .map_err(|e| WasmHostError::from(e).with_context(ctx()))
        .and_then(|r| r.map_err(|e| WasmHostError::from(e).with_context(ctx())));
      match res {
        Ok(pre) => {
          let c = {
            let mut cache = self.lock_cache();
            if let Some(existing) = cache.get(&digest) {
              existing.clone()
            } else {
              let entry = CachedCompiledPlugin { plugin_pre: Arc::new(pre) };
              cache.insert(digest, entry.clone());
              entry
            }
          };
          drop(guard);
          let _ = tx.send(Some(Ok(c.clone())));
          return Ok(meta.into_compiled(c));
        }
        Err(err) => {
          let msg = err.to_string();
          drop(guard);
          let _ = tx.send(Some(Err(msg)));
          return Err(err);
        }
      }
    }
  }

  /// Compiles a WASM plugin from bytes or a `.wasm` file with optional signature envelope, manifest, and skip-if-digest caching.
  pub async fn compile(&self, source: WasmSource, options: CompileOptions) -> Result<Option<CompiledWasmPlugin>, WasmHostError> {
    let err_info = match &source {
      WasmSource::Bytes { name, .. } => Err(options.manifest.as_ref().map_or_else(|| name.clone(), |m| resolve_manifest_plugin_name(m, None))),
      WasmSource::File(path) => Ok(path.clone()),
    };
    let loader = self.clone();
    let prepared = tokio::task::spawn_blocking(move || loader.prepare_input(source, options)).await.map_err(|e| match err_info {
      Ok(path) => WasmHostError::Io { path, source: std::io::Error::other(e.to_string()) },
      Err(name) => WasmHostError::from(e).with_context(WasmErrorContext::new(&name, WasmLifecycleStage::Compile)),
    })??;
    let Some(prepared) = prepared else {
      return Ok(None);
    };
    self.compile_verified_bytes_async_inner(prepared).await.map(Some)
  }

  /// Compiles a WASM plugin from in-memory bytes and wraps it into a Cordis [`Component`] in one step.
  pub async fn load_bytes(&self, name: impl Into<String>, bytes: impl Into<Vec<u8>>, options: ComponentOptions) -> Result<Component, WasmHostError> {
    let compile_opts = CompileOptions { manifest: options.manifest.clone(), ..Default::default() };
    let compiled =
      self.compile(WasmSource::bytes(name, bytes.into()), compile_opts).await?.ok_or_else(|| WasmHostError::InvalidArtifact { message: "compile returned None without skip_if_digest".into() })?;
    self.into_component(compiled, options)
  }

  /// Compiles a WASM plugin from a `.wasm` file path and wraps it into a Cordis [`Component`] in one step.
  pub async fn load_file(&self, path: impl Into<PathBuf>, options: ComponentOptions) -> Result<Component, WasmHostError> {
    let compile_opts = CompileOptions { manifest: options.manifest.clone(), ..Default::default() };
    let compiled = self.compile(WasmSource::file(path), compile_opts).await?.ok_or_else(|| WasmHostError::InvalidArtifact { message: "compile returned None without skip_if_digest".into() })?;
    self.into_component(compiled, options)
  }

  fn resolve_manifestless_capabilities(&self, plugin_name: &str) -> WasmCapabilitySet {
    match &self.capability_ceiling {
      WasmCapabilityCeilingPolicy::Allowlist(ceiling) => ceiling.clone(),
      WasmCapabilityCeilingPolicy::PerPlugin { ceilings, default } => {
        let key = plugin_name.trim();
        if key.is_empty() { default } else { ceilings.get(key).unwrap_or(default) }.clone()
      }
      WasmCapabilityCeilingPolicy::TrustGatedPassthrough { fallback } => fallback.clone(),
    }
  }

  /// Wraps a [`CompiledWasmPlugin`] into a Cordis [`Component`] with optional manifest policy clamping and lifecycle observer.
  pub fn into_component(&self, mut compiled: CompiledWasmPlugin, options: ComponentOptions) -> Result<Component, WasmHostError> {
    let Some(ref m) = options.manifest else {
      if self.trust_policy == WasmTrustPolicy::Strict && compiled.signer_key_id().is_none() {
        let plugin_name = compiled.name().to_owned();
        self.record_ledger_event("wasm.rejected", &plugin_name, compiled.digest(), None);
        return Err(WasmHostError::UnsignedPluginRejected { plugin_name });
      }
      self.validate_loader_wasi_policy()?;
      let caps = self.resolve_manifestless_capabilities(compiled.name());
      return Ok(self.build_component(compiled, options.inject, self.limits.clone(), self.wasi_policy.clone(), self.fs_root.clone(), caps, CapabilitySource::Loader, None, options.observer));
    };
    let digest = compiled.digest();
    let plugin_name = if !m.name.trim().is_empty() { m.name.clone() } else { compiled.name().to_owned() };
    let v = self.verify_manifest_integrity(m, &plugin_name, compiled.signer_key_id, digest)?;
    compiled.signer_key_id = v.signer_key_id;
    let manifest_digest = manifest_canonical_digest(m);
    let manifest_sig_verified = m.signature.is_some() || (compiled.signer_key_id.is_some() && compiled.verified_manifest_digest == Some(manifest_digest));
    if self.trust_policy == WasmTrustPolicy::Strict
      && (compiled.signer_key_id().is_none() || (m.has_policy_overrides() && !manifest_sig_verified) || (!manifest_sig_verified && !m.name.trim().is_empty() && m.name != compiled.name()))
    {
      self.record_ledger_event("wasm.rejected", &plugin_name, digest, None);
      return Err(WasmHostError::UnsignedPluginRejected { plugin_name });
    }
    let limits = self.resolve_manifest_limits(m)?;
    let wasi = self.resolve_manifest_wasi_policy_with_limits(m, &limits)?;
    let fs_root = self.resolve_manifest_fs_root(m)?;
    let trust_verified = compiled.signer_key_id().is_some() && (!m.has_policy_overrides() || manifest_sig_verified);
    let requested_caps = WasmCapabilitySet::from_manifest(m)?;
    let caps = match &self.capability_ceiling {
      WasmCapabilityCeilingPolicy::PerPlugin { ceilings, default } => {
        let canonical_id = compiled.name().trim();
        let ceiling = if !canonical_id.is_empty() { ceilings.get(canonical_id).unwrap_or(default) } else { default };
        requested_caps.clamp_to(ceiling)
      }
      _ => requested_caps.clamp_to_policy(&self.capability_ceiling, trust_verified),
    };
    let schema = m.config_schema.clone().map(Arc::new);
    let inject = if !options.inject.names().is_empty() {
      options.inject
    } else if caps.allowed_inject().is_empty() {
      Inject::default()
    } else {
      Inject::from_names(caps.allowed_inject().iter().cloned())
    };
    if !m.name.trim().is_empty() {
      compiled.name = m.name.clone();
    }
    Ok(self.build_component(compiled, inject, limits, wasi, fs_root, caps, CapabilitySource::Manifest, schema, options.observer))
  }

  #[allow(clippy::too_many_arguments)]
  fn build_component(
    &self, compiled: CompiledWasmPlugin, inject: Inject, limits: WasmResourceLimits, wasi_policy: WasmWasiPolicy, fs_root: Option<String>, capabilities: WasmCapabilitySet,
    capability_source: CapabilitySource, manifest_schema: Option<Arc<WasmConfigSchema>>, observer: Option<WasmPluginObserver>,
  ) -> Component {
    let component_name = compiled.name;
    let spec = Arc::new(ComponentSpec {
      engine: self.engine.clone(),
      plugin_pre: compiled.plugin_pre,
      plugin_name: Arc::from(component_name.as_str()),
      inject: inject.clone(),
      limits: Arc::new(limits),
      wasi_policy,
      #[cfg(feature = "wasi-http")]
      wasi_http: self.wasi_http.clone(),
      fs_root,
      log_sink: self.log_sink.clone(),
      capabilities,
      capability_source,
      manifest_schema,
      observer,
      tick_epoch: Arc::clone(&self.tick_epoch),
      ledger: Arc::clone(&self.ledger),
      digest: compiled.digest,
      signer: compiled.signer_key_id,
    });
    Component::from_executor(Arc::new(move |ctx, raw_config| {
      let spec = Arc::clone(&spec);
      Box::pin(async move {
        let config_bytes: Arc<[u8]> = Arc::from(extract_config_bytes(&raw_config, spec.limits.max_payload_bytes)?);
        if let Some(schema) = spec.manifest_schema.as_deref() {
          validate_manifest_config_bytes(schema, &spec.plugin_name, &config_bytes)?;
        }
        let (event_tx, event_rx) = mpsc::channel(spec.limits.event_queue_capacity.max(1));
        let aborted = Arc::new(AtomicBool::new(false));
        let (ea, aa) = (spec.engine.clone(), Arc::clone(&aborted));
        ctx.fiber().signal().on_abort(move || {
          aa.store(true, Ordering::Release);
          ea.increment_epoch();
        });
        let handle_slot = WasmPluginHandleSlot::new();
        let resources = PluginResourceRegistry::new(&ctx, spec.limits.max_subscriptions, spec.limits.max_provided_services);
        let factory = InstanceFactory { spec: Arc::clone(&spec), ctx: ctx.clone(), event_tx, handle_slot: handle_slot.clone(), resources: Arc::clone(&resources), aborted, config_bytes };
        let initial = factory.instantiate_and_apply().await?;
        let (dispose_tx, _dispose_rx) = watch::channel(false);
        let host = Arc::new(PluginInstanceHost { slot: tokio::sync::Mutex::new(Some(initial)), disposing: AtomicBool::new(false), disposed: AtomicBool::new(false), dispose_tx, resources, factory });
        let handle = WasmPluginHandle { plugin_name: Arc::clone(&spec.plugin_name), host: Arc::clone(&host) };
        handle_slot.set(handle.clone());
        if let Some(obs) = &spec.observer {
          obs.record_handle(handle.clone());
        }
        record_wasm_ledger_event(&spec.ledger, if spec.signer.is_some() { "wasm.load" } else { "wasm.load.unsigned" }, &spec.plugin_name, spec.digest, spec.signer);
        let (dh, dc, dobs) = (handle, ctx, spec.observer.clone());
        let delivery_stack = current_active_plugin_stack();
        let mut event_rx = event_rx;
        let delivery_task = tokio::spawn(with_inherited_plugin_stack(delivery_stack.clone(), async move {
          let mut workers = tokio::task::JoinSet::new();
          let (h, c, obs, stack) = (dh.clone(), dc.clone(), dobs.clone(), delivery_stack);
          workers.spawn(with_inherited_plugin_stack(stack, async move {
            while h.is_alive().await {
              let Some(env) = event_rx.recv().await else {
                break;
              };
              if !h.is_alive().await {
                break;
              }
              if let Err(err) = h.call_event_with_hops(&env.topic, &env.payload, env.hops).await
                && !handle_delivery_err(h.is_alive().await, &obs, &c, &err)
              {
                break;
              }
            }
          }));
          while let Some(res) = workers.join_next().await {
            if let Err(join_err) = res {
              if !dh.is_alive().await && join_err.is_cancelled() {
                break;
              }
              let err = WasmHostError::TaskJoin(join_err.to_string()).with_context(WasmErrorContext::new(dh.name(), WasmLifecycleStage::Event));
              let _ = handle_delivery_err(dh.is_alive().await || join_err.is_panic(), &dobs, &dc, &err);
            }
          }
        }));
        Ok(EffectOutput::async_disposer(move || {
          let (spec, slot, host) = (Arc::clone(&spec), handle_slot.clone(), Arc::clone(&host));
          Box::pin(async move {
            host.disposing.store(true, Ordering::Release);
            let _ = host.dispose_tx.send(true);
            host.factory.aborted.store(true, Ordering::Release);
            spec.engine.increment_epoch();
            slot.clear();
            host.resources.close();
            delivery_task.abort();
            let _ = delivery_task.await;
            let live = run_with_timeout(spec.limits.max_call_duration, host.slot.lock()).await.ok().and_then(|mut g| g.take());
            let mut dispose_err = None;
            if let Some(mut live) = live {
              if !live.disposed {
                live.disposed = true;
                live.ignore_pool_abort.store(true, Ordering::Release);
                if matches!(live.bindings, LiveBindings::CordisPlugin(_)) {
                  if let Err(e) = live.arm_invocation(live.limits.dispose_fuel, 0) {
                    dispose_err = Some(contextualize_wasmtime_error(&spec.plugin_name, WasmLifecycleStage::Dispose, None, &live.limits, e, None));
                  } else if let LiveBindings::CordisPlugin(ref plugin_bindings) = live.bindings {
                    match run_with_timeout(live.limits.max_call_duration, plugin_bindings.cordis_plugin_guest().call_dispose(&mut live.store)).await {
                      Ok(Ok(())) => {
                        live.store.data_mut().flush_stdio();
                      }
                      Ok(Err(e)) => {
                        let ex = live.store.data_mut().flush_stdio_and_take_stderr_excerpt();
                        dispose_err = Some(contextualize_wasmtime_error(&spec.plugin_name, WasmLifecycleStage::Dispose, None, &live.limits, e, ex));
                      }
                      Err(timeout) => {
                        dispose_err = Some(
                          WasmHostError::CallTimedOut { timeout }
                            .with_context(WasmErrorContext::new(&*spec.plugin_name, WasmLifecycleStage::Dispose).with_trap(WasmTrapKind::CallTimedOut { timeout })),
                        );
                      }
                    }
                  }
                }
              }
              drop(live);
            }
            host.resources.drain_all();
            record_wasm_ledger_event(&spec.ledger, "wasm.unload", &spec.plugin_name, spec.digest, spec.signer);
            host.disposed.store(true, Ordering::Release);
            if let Some(err) = dispose_err {
              return Err(CoreError::from(err));
            }
            Ok(())
          })
        }))
      })
    }))
    .with_name(component_name)
    .with_inject(inject)
  }
}
