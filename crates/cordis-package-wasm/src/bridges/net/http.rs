use crate::bridges::encode_rpc_bounded;
use crate::wire::services::SERVICE_HTTP;
use crate::wire::services::http::{
  HttpRequest as HttpRpcRequest, HttpResponse as HttpRpcResponse, HttpStreamCloseRequest, HttpStreamCloseResponse, HttpStreamFinishRequest, HttpStreamOpenRequest, HttpStreamOpenResponse,
  HttpStreamReadRequest, HttpStreamRequestOpenRequest, HttpStreamRequestOpenResponse, HttpStreamWriteRequest, HttpStreamWriteResponse,
};
use crate::{WasmRpcCallerContext, WasmRpcService};
use cordis_core::Context;
use cordis_core::lock::lock;
use cordis_http::{BoxByteStream, Bytes, Http, HttpError, RedirectAction, RedirectMode, RequestBody, RequestConfig, ResponseBody};
use futures_util::stream;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::{Mutex as AsyncMutex, mpsc};
use tokio::time::Instant;
use url::Url;

const UPLOAD_CHANNEL_CAPACITY: usize = 4;
pub const DEFAULT_MAX_UPLOAD_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_MAX_DOWNLOAD_BYTES: usize = 64 * 1024 * 1024;
const MAX_UPLOAD_PAYLOAD_MULTIPLIER: usize = 64;
const MAX_DOWNLOAD_PAYLOAD_MULTIPLIER: usize = 64;

#[derive(Debug, Clone)]
pub struct WasmHttpPolicy {
  pub block_private_ips: bool,
  pub allow_loopback: bool,
  pub max_redirects: usize,
  pub default_timeout_ms: u64,
  pub max_timeout_ms: u64,
}

impl Default for WasmHttpPolicy {
  fn default() -> Self {
    Self { block_private_ips: true, allow_loopback: false, max_redirects: 5, default_timeout_ms: 10_000, max_timeout_ms: 60_000 }
  }
}

impl WasmHttpPolicy {
  pub fn with_allow_loopback(mut self, allow: bool) -> Self {
    self.allow_loopback = allow;
    self
  }
  pub fn with_block_private_ips(mut self, block: bool) -> Self {
    self.block_private_ips = block;
    self
  }
  pub fn with_default_timeout_ms(mut self, ms: u64) -> Self {
    self.default_timeout_ms = ms;
    self
  }
  pub fn with_max_timeout_ms(mut self, ms: u64) -> Self {
    self.max_timeout_ms = ms;
    self
  }
}

fn resolve_timeout_ms(policy: &WasmHttpPolicy, caller: &WasmRpcCallerContext, requested: Option<u64>) -> u64 {
  let host_cap = policy.max_timeout_ms.min(caller.max_outbound_http_timeout_ms()).max(1);
  let default_ms = policy.default_timeout_ms.clamp(1, host_cap);
  requested.unwrap_or(default_ms).clamp(1, host_cap)
}

fn is_forbidden_outbound_header(name: &str) -> bool {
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

fn build_request_config(url: &str, method: String, headers: Vec<(String, String)>, timeout_ms: u64, policy: &WasmHttpPolicy, caller: &WasmRpcCallerContext) -> Result<RequestConfig, String> {
  let parsed = Url::parse(url).map_err(|e| format!("invalid URL {url:?}: {e}"))?;
  if parsed.scheme() != "http" && parsed.scheme() != "https" {
    return Err(format!("unsupported HTTP URL scheme {:?}", parsed.scheme()));
  }
  if !parsed.username().is_empty() || parsed.password().is_some() {
    return Err("HTTP URL userinfo is not allowed".to_owned());
  }
  caller.check_outbound_host(&parsed)?;

  let mut cfg = RequestConfig::new()
    .method(method)
    .redirect(if policy.max_redirects > 0 { RedirectMode::Follow } else { RedirectMode::Manual })
    .block_private_ips(policy.block_private_ips)
    .allow_loopback(policy.allow_loopback)
    .timeout(timeout_ms);

  for (k, v) in headers {
    if !cordis_http::is_valid_http_token(&k) || !cordis_http::is_valid_http_field_value(&v) {
      return Err(format!("invalid HTTP header {k:?}"));
    }
    if is_forbidden_outbound_header(&k) {
      return Err(format!("forbidden HTTP header {k:?}"));
    }
    cfg.config.headers.push_append(k, v);
  }

  let redirect_caller = caller.clone();
  let max_redirects = policy.max_redirects;
  let allow_loopback = policy.allow_loopback;
  cfg.on_redirect = Some(Arc::new(move |hop| {
    let rc = redirect_caller.clone();
    Box::pin(async move {
      if hop.hop > max_redirects {
        return Err(HttpError::config_error(format!("redirect limit exceeded ({max_redirects})")));
      }
      if hop.to.scheme() != "http" && hop.to.scheme() != "https" {
        return Err(HttpError::config_error(format!("unsupported redirect scheme {:?}", hop.to.scheme())));
      }
      if !hop.to.username().is_empty() || hop.to.password().is_some() {
        return Err(HttpError::config_error("redirect URL userinfo is not allowed"));
      }
      if !allow_loopback
        && hop.to.host_str().is_some_and(|h| {
          let t = h.trim_start_matches('[').trim_end_matches(']').trim_end_matches('.');
          t.eq_ignore_ascii_case("localhost") || t.to_ascii_lowercase().ends_with(".localhost") || t.parse::<std::net::IpAddr>().is_ok_and(|ip| ip.is_loopback() || ip.is_unspecified())
        })
      {
        return Err(HttpError::config_error("redirect to loopback host denied"));
      }
      rc.check_outbound_host(&hop.to).map_err(HttpError::config_error)?;
      Ok(RedirectAction::default())
    })
  }));

  Ok(cfg)
}

enum CancelHandle {
  Download(ResponseBody),
  Upload(tokio::task::AbortHandle),
}

impl CancelHandle {
  fn cancel(self) {
    match self {
      Self::Download(body) => body.cancel(),
      Self::Upload(abort) => abort.abort(),
    }
  }
}

enum StreamState {
  Download {
    stream: BoxByteStream,
    pending: Vec<u8>,
    pending_offset: usize,
    bytes_read: usize,
    max_download_bytes: usize,
  },
  Upload {
    tx: Option<mpsc::Sender<Result<Bytes, HttpError>>>,
    response_task: Option<tokio::task::JoinHandle<Result<cordis_http::HttpResponse, String>>>,
    bytes_written: usize,
    max_upload_bytes: usize,
  },
  Closed,
}

struct HttpStreamHandle {
  timeout_ms: u64,
  deadline: Instant,
  cancel: Mutex<Option<CancelHandle>>,
  state: AsyncMutex<StreamState>,
}

impl HttpStreamHandle {
  fn cancel(&self) {
    if let Some(c) = lock(&self.cancel).take() {
      c.cancel();
    }
  }
}

impl Drop for HttpStreamHandle {
  fn drop(&mut self) {
    self.cancel();
  }
}

#[derive(Default)]
struct HttpStreamRegistry {
  streams: super::super::OwnedBridgeTable<Arc<HttpStreamHandle>>,
}

impl HttpStreamRegistry {
  fn get_owned(&self, id: u64, caller: &WasmRpcCallerContext) -> Result<Arc<HttpStreamHandle>, String> {
    self.streams.get_owned(id, caller, "HTTP stream")
  }
}

type HttpQuotaReservation = super::super::BridgeQuotaReservation<HttpStreamRegistry, Arc<HttpStreamHandle>, fn(&mut HttpStreamRegistry) -> &mut super::super::OwnedBridgeTable<Arc<HttpStreamHandle>>>;

fn acquire_http_stream(registry: &Arc<Mutex<HttpStreamRegistry>>, owner: Option<u64>, max_streams: usize) -> Result<HttpQuotaReservation, String> {
  super::super::BridgeQuotaReservation::acquire(registry, owner, max_streams, |g| &mut g.streams, || format!("open HTTP stream limit exceeded (max {max_streams} open streams per plugin)"))
}

fn commit_http_stream(
  reservation: HttpQuotaReservation, next_id: &AtomicU64, caller: &WasmRpcCallerContext, timeout_ms: u64, deadline: Instant, cancel: CancelHandle, state: StreamState,
) -> Result<u64, String> {
  let registry = Arc::clone(reservation.registry());
  let stream_id = next_id.fetch_add(1, Ordering::Relaxed);
  let handle = Arc::new(HttpStreamHandle { timeout_ms, deadline, cancel: Mutex::new(Some(cancel)), state: AsyncMutex::new(state) });
  reservation.commit(stream_id, handle);
  register_stream_cleanup(caller.ctx(), &registry, stream_id)?;
  Ok(stream_id)
}

fn register_stream_cleanup(ctx: Option<&Context>, registry: &Arc<Mutex<HttpStreamRegistry>>, id: u64) -> Result<(), String> {
  super::super::register_bridge_cleanup(ctx, registry, id, "http:stream", "HTTP stream", |g| &mut g.streams, |g, id| g.streams.remove(id), |h| h.cancel())
}

fn close_and_remove(registry: &Arc<Mutex<HttpStreamRegistry>>, id: u64) {
  let removed = lock(registry).streams.remove(id);
  if let Some(entry) = removed {
    let h = entry.into_value_and_detach();
    h.cancel();
  }
}

fn close_stream_state(mut state: tokio::sync::MutexGuard<'_, StreamState>, registry: &Arc<Mutex<HttpStreamRegistry>>, id: u64) {
  *state = StreamState::Closed;
  drop(state);
  close_and_remove(registry, id);
}

fn fail_stream<T>(state: tokio::sync::MutexGuard<'_, StreamState>, registry: &Arc<Mutex<HttpStreamRegistry>>, id: u64, msg: String) -> Result<T, String> {
  close_stream_state(state, registry, id);
  Err(msg)
}

fn extract_response_headers(resp: &cordis_http::HttpResponse) -> Vec<(String, String)> {
  resp.headers.iter().map(|(k, v)| (k.to_owned(), v.to_owned())).collect()
}

fn prepare_buffered_request(
  url: &str, method: String, headers: Vec<(String, String)>, body: Vec<u8>, timeout_ms: Option<u64>, policy: &WasmHttpPolicy, caller: &WasmRpcCallerContext,
) -> Result<(RequestConfig, u64, usize), String> {
  let max_bytes = caller.max_payload_bytes();
  if body.len() > max_bytes {
    return Err(format!("HTTP request body ({} bytes) exceeds maximum allowed ({max_bytes} bytes)", body.len()));
  }
  let timeout_ms = resolve_timeout_ms(policy, caller, timeout_ms);
  let mut cfg = build_request_config(url, method, headers, timeout_ms, policy, caller)?;
  if !body.is_empty() {
    cfg.body = RequestBody::from(body);
  }
  Ok((cfg, timeout_ms, max_bytes))
}

pub fn http_client_rpc_service_with_policy(http: Arc<Http>, policy: WasmHttpPolicy) -> WasmRpcService {
  http_client_rpc_service_with_limits(http, policy, DEFAULT_MAX_UPLOAD_BYTES, DEFAULT_MAX_DOWNLOAD_BYTES)
}

pub fn http_client_rpc_service_with_upload_limit(http: Arc<Http>, policy: WasmHttpPolicy, max_upload_bytes_cap: usize) -> WasmRpcService {
  http_client_rpc_service_with_limits(http, policy, max_upload_bytes_cap, DEFAULT_MAX_DOWNLOAD_BYTES)
}

pub fn http_client_rpc_service_with_limits(http: Arc<Http>, policy: WasmHttpPolicy, max_upload_bytes_cap: usize, max_download_bytes_cap: usize) -> WasmRpcService {
  let registry: Arc<Mutex<HttpStreamRegistry>> = Arc::new(Mutex::new(HttpStreamRegistry::default()));
  let next_id = Arc::new(AtomicU64::new(1));

  WasmRpcService::new_with_context(SERVICE_HTTP, move |caller, method, payload| {
    let (http, policy, caller, registry, next_id, method) = (Arc::clone(&http), policy.clone(), caller.clone(), Arc::clone(&registry), Arc::clone(&next_id), method.to_owned());
    Box::pin(async move {
      let caller_max_bytes = caller.max_payload_bytes();
      rpc_dispatch! {
        "http", method.as_str(), payload, caller_max_bytes;
        "request" (req: HttpRpcRequest) => {
          let (cfg, timeout_ms, max_bytes) = prepare_buffered_request(&req.url, req.method, req.headers, req.body, req.timeout_ms, &policy, &caller)?;
          let cfg = cfg.max_body_bytes(max_bytes.max(1));
          let map_http_err = |e: HttpError| {
            let msg = e.to_string();
            if msg.contains("max_body_bytes") { format!("HTTP response body exceeds maximum allowed ({max_bytes} bytes): {msg}") } else { msg }
          };
          let (status, headers, body) = tokio::time::timeout(Duration::from_millis(timeout_ms), async {
            let resp = http.request(&req.url, cfg).await.map_err(map_http_err)?;
            let status = resp.status;
            let headers = extract_response_headers(&resp);
            let body = resp.bytes().await.map_err(map_http_err)?.to_vec();
            Ok::<_, String>((status, headers, body))
          })
          .await
          .map_err(|_| format!("HTTP request timed out after {timeout_ms}ms"))??;
          if body.len() > max_bytes {
            return Err(format!("HTTP response body ({} bytes) exceeds maximum allowed ({max_bytes} bytes)", body.len()));
          }
          encode_rpc_bounded(&HttpRpcResponse { status, headers, body }, caller_max_bytes)
        },
        "stream_open" (req: HttpStreamOpenRequest) => {
          let (cfg, timeout_ms, _) = prepare_buffered_request(&req.url, req.method, req.headers, req.body, req.timeout_ms, &policy, &caller)?;
          let reservation = acquire_http_stream(&registry, caller.owner_id(), caller.max_open_http_streams())?;
          let deadline = Instant::now() + Duration::from_millis(timeout_ms);
          let resp = tokio::time::timeout_at(deadline, http.request(&req.url, cfg)).await.map_err(|_| format!("HTTP stream open timed out after {timeout_ms}ms"))?.map_err(|e| e.to_string())?;
          let (status, headers, cancel_body, stream) = (resp.status, extract_response_headers(&resp), resp.body.clone(), resp.stream());
          let max_download_bytes = caller_max_bytes.saturating_mul(MAX_DOWNLOAD_PAYLOAD_MULTIPLIER).min(max_download_bytes_cap);
          let stream_id = commit_http_stream(
            reservation,
            &next_id,
            &caller,
            timeout_ms,
            deadline,
            CancelHandle::Download(cancel_body),
            StreamState::Download { stream, pending: Vec::new(), pending_offset: 0, bytes_read: 0, max_download_bytes },
          )?;
          encode_rpc_bounded(&HttpStreamOpenResponse { stream_id, status, headers }, caller_max_bytes)
        },
        "stream_read" (req: HttpStreamReadRequest) => {
          let handle = lock(&registry).get_owned(req.stream_id, &caller)?;
          let limit = super::compute_stream_chunk_limit(caller_max_bytes, req.max_bytes);
          let mut state = handle.state.lock().await;
          let StreamState::Download { stream, pending, pending_offset, bytes_read, max_download_bytes } = &mut *state else {
            return Err(format!("HTTP stream {} is not in readable download state", req.stream_id));
          };
          let outcome = super::read_bounded_stream_chunk(stream, pending, pending_offset, bytes_read, *max_download_bytes, limit, caller_max_bytes, handle.deadline, |cap| {
            format!("HTTP download stream {} exceeds maximum cumulative download size ({cap} bytes)", req.stream_id)
          })
          .await;
          match outcome {
            super::StreamReadOutcome::Chunk(out) => Ok(out),
            super::StreamReadOutcome::Eof => {
              close_stream_state(state, &registry, req.stream_id);
              encode_rpc_bounded(&super::BorrowedHttpStreamReadResponse { chunk: &[], eof: true }, caller_max_bytes)
            }
            super::StreamReadOutcome::Timeout => fail_stream(state, &registry, req.stream_id, format!("HTTP stream {} timed out after {}ms", req.stream_id, handle.timeout_ms)),
            super::StreamReadOutcome::Overflow(msg) | super::StreamReadOutcome::EncodeErr(msg) => fail_stream(state, &registry, req.stream_id, msg),
            super::StreamReadOutcome::StreamErr(err) => fail_stream(state, &registry, req.stream_id, err.to_string()),
          }
        },
        "stream_close" (req: HttpStreamCloseRequest) -> {
          let closed = super::super::remove_owned_entry(&registry, req.stream_id, &caller, |g| &g.streams, |g, id| g.streams.remove(id), |h| h.cancel());
          Ok::<_, String>(HttpStreamCloseResponse { closed })
        },
        "stream_request_open" (req: HttpStreamRequestOpenRequest) => {
          let timeout_ms = resolve_timeout_ms(&policy, &caller, req.timeout_ms);
          let mut cfg = build_request_config(&req.url, req.method, req.headers, timeout_ms, &policy, &caller)?;
          let reservation = acquire_http_stream(&registry, caller.owner_id(), caller.max_open_http_streams())?;
          let deadline = Instant::now() + Duration::from_millis(timeout_ms);
          let max_upload_bytes = caller_max_bytes.saturating_mul(MAX_UPLOAD_PAYLOAD_MULTIPLIER).min(max_upload_bytes_cap);
          let (tx, rx) = mpsc::channel::<Result<Bytes, HttpError>>(UPLOAD_CHANNEL_CAPACITY);
          cfg.body = RequestBody::stream(stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|item| (item, rx)) }), None);
          let url = req.url;
          let response_task = tokio::spawn(async move {
            tokio::time::timeout_at(deadline, http.request(&url, cfg)).await.map_err(|_| format!("HTTP upload stream timed out after {timeout_ms}ms"))?.map_err(|e| e.to_string())
          });
          let abort_handle = response_task.abort_handle();
          let stream_id = commit_http_stream(
            reservation,
            &next_id,
            &caller,
            timeout_ms,
            deadline,
            CancelHandle::Upload(abort_handle),
            StreamState::Upload { tx: Some(tx), response_task: Some(response_task), bytes_written: 0, max_upload_bytes },
          )?;
          encode_rpc_bounded(&HttpStreamRequestOpenResponse { stream_id }, caller_max_bytes)
        },
        "stream_write" (req: HttpStreamWriteRequest) => {
          if req.chunk.len() > caller_max_bytes {
            return Err(format!("HTTP upload chunk ({} bytes) exceeds maximum allowed ({caller_max_bytes} bytes)", req.chunk.len()));
          }
          let handle = lock(&registry).get_owned(req.stream_id, &caller)?;
          let mut state = handle.state.lock().await;
          let StreamState::Upload { tx: Some(tx), bytes_written, max_upload_bytes, .. } = &mut *state else {
            return Err(format!("HTTP stream {} is not in writable upload state", req.stream_id));
          };
          let (len, limit) = (req.chunk.len(), *max_upload_bytes);
          match super::super::send_bounded_stream_chunk(tx, bytes_written, limit, handle.deadline, len, || Bytes::from(req.chunk), "HTTP upload chunk").await? {
            super::super::StreamWriteOutcome::Written(written) => encode_rpc_bounded(&HttpStreamWriteResponse { written }, caller_max_bytes),
            super::super::StreamWriteOutcome::Overflow => fail_stream(state, &registry, req.stream_id, format!("HTTP upload stream {} exceeds maximum cumulative upload size ({limit} bytes)", req.stream_id)),
            super::super::StreamWriteOutcome::Closed => fail_stream(state, &registry, req.stream_id, format!("HTTP upload stream {} closed by remote", req.stream_id)),
            super::super::StreamWriteOutcome::Timeout => fail_stream(state, &registry, req.stream_id, format!("HTTP upload stream {} timed out after {}ms", req.stream_id, handle.timeout_ms)),
          }
        },
        "stream_finish" (req: HttpStreamFinishRequest) => {
          let handle = lock(&registry).get_owned(req.stream_id, &caller)?;
          let mut state = handle.state.lock().await;
          let task = match &mut *state {
            StreamState::Upload { tx, response_task, .. } => {
              tx.take();
              response_task.take().ok_or_else(|| format!("HTTP upload stream {} already finished", req.stream_id))?
            }
            _ => return Err(format!("HTTP stream {} is not an active upload stream", req.stream_id)),
          };
          let mut finish_guard = super::super::TaskAbortGuard::new(task.abort_handle(), || close_and_remove(&registry, req.stream_id));
          let resp = match tokio::time::timeout_at(handle.deadline, task).await {
            Ok(Ok(Ok(r))) => r,
            Ok(Ok(Err(err))) => {
              finish_guard.disarm();
              return fail_stream(state, &registry, req.stream_id, err);
            }
            Ok(Err(join_err)) => {
              finish_guard.disarm();
              return fail_stream(state, &registry, req.stream_id, format!("HTTP upload task failed: {join_err}"));
            }
            Err(_) => {
              finish_guard.abort_now();
              finish_guard.disarm();
              return fail_stream(state, &registry, req.stream_id, format!("HTTP upload stream {} timed out after {}ms", req.stream_id, handle.timeout_ms));
            }
          };
          let (status, headers) = (resp.status, extract_response_headers(&resp));
          let mut cancel_body = Some(resp.body.clone());
          let stream = resp.stream();
          let max_download_bytes = caller_max_bytes.saturating_mul(MAX_DOWNLOAD_PAYLOAD_MULTIPLIER).min(max_download_bytes_cap);
          let still_registered = {
            let reg = lock(&registry);
            if reg.streams.get_entry(req.stream_id).is_some_and(|e| Arc::ptr_eq(&e.value, &handle)) {
              *lock(&handle.cancel) = cancel_body.take().map(CancelHandle::Download);
              true
            } else {
              false
            }
          };
          if !still_registered {
            if let Some(body) = cancel_body {
              body.cancel();
            }
            drop(stream);
            *state = StreamState::Closed;
            finish_guard.disarm();
            return Err(format!("HTTP stream {} was closed while finishing", req.stream_id));
          }
          *state = StreamState::Download { stream, pending: Vec::new(), pending_offset: 0, bytes_read: 0, max_download_bytes };
          let encoded = encode_rpc_bounded(&HttpStreamOpenResponse { stream_id: req.stream_id, status, headers }, caller_max_bytes)?;
          finish_guard.disarm();
          Ok(encoded)
        },
      }
    })
  })
}
