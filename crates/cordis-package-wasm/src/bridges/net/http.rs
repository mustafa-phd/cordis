use crate::bridges::encode_rpc_bounded;
pub use crate::runtime::http_policy::{ClientIdentity, HttpTlsConfig, WasmHttpPolicy, WasmOutboundTlsConfig, WasmOutboundTlsPolicy};
use crate::wire::services::http::{
  HttpRequest as HttpRpcRequest, HttpResponse as HttpRpcResponse, HttpStreamCloseRequest, HttpStreamCloseResponse, HttpStreamFinishRequest, HttpStreamOpenRequest, HttpStreamOpenResponse,
  HttpStreamReadRequest, HttpStreamRequestOpenRequest, HttpStreamRequestOpenResponse, HttpStreamWriteRequest, HttpStreamWriteResponse,
};
use crate::{WasmRpcCallerContext, WasmRpcService};
use crate::{
  runtime::{
    http_policy::{build_validated_request_config, check_response_content_length, resolve_timeout_ms},
    stream_core::{ByteCapTracker, SharedChunkQueue, SharedSendOutcome},
  },
  wire::services::SERVICE_HTTP,
};
use cordis_core::{
  Context,
  lock::{lock, read, write},
};
use cordis_http::{BoxByteStream, Bytes, Http, HttpError, RequestBody, RequestConfig, ResponseBody};
use std::{
  sync::atomic::{AtomicU64, Ordering},
  sync::{Arc, Mutex, RwLock},
  time::Duration,
};
use tokio::{sync::Mutex as AsyncMutex, time::Instant};
const UPLOAD_CHANNEL_CAPACITY: usize = 4;
pub const DEFAULT_MAX_UPLOAD_BYTES: usize = 64 * 1024 * 1024;
pub const DEFAULT_MAX_DOWNLOAD_BYTES: usize = 64 * 1024 * 1024;
const MAX_UPLOAD_PAYLOAD_MULTIPLIER: usize = 64;
const MAX_DOWNLOAD_PAYLOAD_MULTIPLIER: usize = 64;
enum CancelHandle {
  Download(ResponseBody),
  Upload(tokio::task::AbortHandle),
}
enum StreamState {
  Download { stream: BoxByteStream, pending: Vec<u8>, pending_offset: usize, cap: ByteCapTracker },
  Upload { queue: Option<SharedChunkQueue<Bytes, HttpError>>, response_task: Option<tokio::task::JoinHandle<Result<cordis_http::HttpResponse, String>>> },
  Closed,
}
impl CancelHandle {
  fn cancel(self) {
    match self {
      Self::Download(body) => body.cancel(),
      Self::Upload(abort) => abort.abort(),
    }
  }
}
struct HttpStreamHandle {
  timeout_ms: u64,
  deadline: Instant,
  cancel: Mutex<Option<CancelHandle>>,
  state: AsyncMutex<StreamState>,
}
#[derive(Default)]
struct HttpStreamRegistry {
  streams: super::super::DeadlineBridgeTable<Arc<HttpStreamHandle>>,
}
impl HttpStreamHandle {
  fn cancel(&self) {
    let c = lock(&self.cancel).take();
    if let Some(c) = c {
      c.cancel();
    }
  }
}
impl Drop for HttpStreamHandle {
  fn drop(&mut self) {
    self.cancel()
  }
}
impl HttpStreamRegistry {
  fn get_owned(&self, id: u64, caller: &WasmRpcCallerContext) -> Result<Arc<HttpStreamHandle>, String> {
    self.streams.get_owned(id, caller, "HTTP stream")
  }
}
type HttpQuotaReservation =
  super::super::BridgeQuotaReservation<HttpStreamRegistry, Arc<HttpStreamHandle>, fn(&mut HttpStreamRegistry) -> &mut super::super::DeadlineBridgeTable<Arc<HttpStreamHandle>>>;
fn http_streams_mut(g: &mut HttpStreamRegistry) -> &mut super::super::DeadlineBridgeTable<Arc<HttpStreamHandle>> {
  &mut g.streams
}
fn acquire_http_quota(registry: &Arc<RwLock<HttpStreamRegistry>>, owner: Option<u64>, max_streams: usize) -> Result<HttpQuotaReservation, String> {
  if max_streams == 0 {
    return Err("open HTTP stream limit exceeded (max 0 open streams per plugin)".to_owned());
  }
  super::super::BridgeQuotaReservation::acquire(
    registry,
    owner,
    max_streams,
    http_streams_mut as fn(&mut HttpStreamRegistry) -> &mut super::super::DeadlineBridgeTable<Arc<HttpStreamHandle>>,
    |_, _, _| {},
    |h| h.cancel(),
    || format!("open HTTP stream limit exceeded (max {max_streams} open streams per plugin)"),
  )
}
fn commit_http_stream(
  reservation: HttpQuotaReservation, stream_id: u64, caller: &WasmRpcCallerContext, timeout_ms: u64, deadline: Instant, cancel: CancelHandle, state: StreamState,
) -> Result<(), String> {
  let registry = Arc::clone(reservation.registry());
  reservation.commit_with_deadline(
    stream_id,
    Arc::new(HttpStreamHandle { timeout_ms, deadline, cancel: Mutex::new(Some(cancel)), state: AsyncMutex::new(state) }),
    deadline,
    |_, _, _| {},
    |h| h.cancel(),
  );
  register_stream_cleanup(caller.ctx(), &registry, stream_id)
}
fn register_stream_cleanup(ctx: Option<&Context>, registry: &Arc<RwLock<HttpStreamRegistry>>, id: u64) -> Result<(), String> {
  super::super::register_bridge_cleanup(
    super::super::BridgeCleanupTarget { ctx, state: registry, id, label: "http:stream", kind: "HTTP stream" },
    |g| g.streams.table_mut(),
    |g, id| g.streams.remove(id),
    |h| h.cancel(),
  )
}
fn close_and_remove(registry: &Arc<RwLock<HttpStreamRegistry>>, id: u64) {
  let entry = write(registry).streams.remove(id);
  if let Some(entry) = entry {
    entry.into_value_and_detach().cancel();
  }
}
fn close_stream_state(state: tokio::sync::MutexGuard<'_, StreamState>, registry: &Arc<RwLock<HttpStreamRegistry>>, id: u64) {
  let mut state = state;
  *state = StreamState::Closed;
  drop(state);
  close_and_remove(registry, id);
}
fn extract_response_headers(resp: &cordis_http::HttpResponse) -> crate::wire::services::http::HttpHeaders {
  crate::wire::services::http::HttpHeaders::from_pairs(resp.headers.iter().map(|(k, v)| (k.to_owned(), v.to_owned())))
}
struct BufferedHttpInput<'a> {
  url: &'a str,
  method: String,
  headers: crate::wire::services::http::HttpHeaders,
  body: Vec<u8>,
  timeout_ms: Option<u64>,
  max_body_bytes: Option<usize>,
}
fn prepare_buffered_request(
  input: BufferedHttpInput<'_>, policy: &WasmHttpPolicy, tls_policy: &WasmOutboundTlsPolicy, caller: &Arc<WasmRpcCallerContext>,
) -> Result<(RequestConfig, u64, usize), String> {
  let max_bytes = caller.max_payload_bytes();
  if input.body.len() > max_bytes {
    return Err(format!("HTTP request body ({} bytes) exceeds maximum allowed ({max_bytes} bytes)", input.body.len()));
  }
  let timeout_ms = resolve_timeout_ms(policy, caller, input.timeout_ms);
  let mut cfg = build_validated_request_config(input.url, input.method, input.headers, timeout_ms, input.max_body_bytes, policy, tls_policy, caller)?;
  if !input.body.is_empty() {
    cfg.body = RequestBody::from(input.body);
  }
  Ok((cfg, timeout_ms, max_bytes))
}
pub fn http_client_rpc_service_with_policy(http: Arc<Http>, policy: WasmHttpPolicy) -> WasmRpcService {
  http_client_rpc_service_with_limits_and_tls(http, policy, WasmOutboundTlsPolicy::default(), DEFAULT_MAX_UPLOAD_BYTES, DEFAULT_MAX_DOWNLOAD_BYTES)
}
pub fn http_client_rpc_service_with_tls(http: Arc<Http>, policy: WasmHttpPolicy, tls_policy: WasmOutboundTlsPolicy) -> WasmRpcService {
  http_client_rpc_service_with_limits_and_tls(http, policy, tls_policy, DEFAULT_MAX_UPLOAD_BYTES, DEFAULT_MAX_DOWNLOAD_BYTES)
}
pub fn http_client_rpc_service_with_upload_limit(http: Arc<Http>, policy: WasmHttpPolicy, max_upload_bytes_cap: usize) -> WasmRpcService {
  http_client_rpc_service_with_limits_and_tls(http, policy, WasmOutboundTlsPolicy::default(), max_upload_bytes_cap, DEFAULT_MAX_DOWNLOAD_BYTES)
}
fn fail_stream<T>(state: tokio::sync::MutexGuard<'_, StreamState>, registry: &Arc<RwLock<HttpStreamRegistry>>, id: u64, msg: String) -> Result<T, String> {
  close_stream_state(state, registry, id);
  Err(msg)
}
#[derive(serde::Serialize)]
enum BorrowedHttpStreamReadOutcome<'a> {
  Chunk(super::BorrowedHttpStreamReadResponse<'a>),
  Closed { message: &'a str },
}
fn encode_read_chunk(chunk: &[u8], eof: bool, max_bytes: usize) -> Result<Vec<u8>, String> {
  encode_rpc_bounded(&BorrowedHttpStreamReadOutcome::Chunk(super::BorrowedHttpStreamReadResponse { chunk, eof }), max_bytes)
}
fn encode_read_closed(message: String, max_bytes: usize) -> Result<Vec<u8>, String> {
  encode_rpc_bounded(&BorrowedHttpStreamReadOutcome::Closed { message: &message }, max_bytes).or(Err(message))
}
fn fail_read_stream(state: tokio::sync::MutexGuard<'_, StreamState>, registry: &Arc<RwLock<HttpStreamRegistry>>, id: u64, msg: String, max_bytes: usize) -> Result<Vec<u8>, String> {
  close_stream_state(state, registry, id);
  encode_read_closed(msg, max_bytes)
}
pub fn http_client_rpc_service_with_limits(http: Arc<Http>, policy: WasmHttpPolicy, max_upload_bytes_cap: usize, max_download_bytes_cap: usize) -> WasmRpcService {
  http_client_rpc_service_with_limits_and_tls(http, policy, WasmOutboundTlsPolicy::default(), max_upload_bytes_cap, max_download_bytes_cap)
}
pub fn http_client_rpc_service_with_limits_and_tls(
  http: Arc<Http>, policy: WasmHttpPolicy, tls_policy: WasmOutboundTlsPolicy, max_upload_bytes_cap: usize, max_download_bytes_cap: usize,
) -> WasmRpcService {
  let registry: Arc<RwLock<HttpStreamRegistry>> = Arc::new(RwLock::new(HttpStreamRegistry::default()));
  let next_id = Arc::new(AtomicU64::new(1));
  WasmRpcService::new_with_context(SERVICE_HTTP, move |caller, method, payload| {
    let (http, policy, tls_policy, caller, registry, next_id, method) =
      (Arc::clone(&http), policy.clone(), tls_policy.clone(), Arc::new(caller.clone()), Arc::clone(&registry), Arc::clone(&next_id), method.to_owned());
    Box::pin(async move {
      let caller_max_bytes = caller.max_payload_bytes();
      rpc_dispatch! {
        "http", method.as_str(), payload, caller_max_bytes;
        "request" (req: HttpRpcRequest) => {
          let (cfg, timeout_ms, max_bytes) = prepare_buffered_request(
            BufferedHttpInput { url: &req.url, method: req.method, headers: req.headers, body: req.body, timeout_ms: req.timeout_ms, max_body_bytes: Some(caller_max_bytes) },
            &policy,
            &tls_policy,
            &caller,
          )?;
          let _quota = acquire_http_quota(&registry, caller.owner_id(), caller.max_open_http_streams())?;
          let map_http_err = |e: HttpError| {
            let msg = e.to_string();
            if msg.contains("max_body_bytes") { format!("HTTP response body exceeds maximum allowed ({max_bytes} bytes): {msg}") } else { msg }
          };
          let (status, headers, body) = tokio::time::timeout(Duration::from_millis(timeout_ms), async {
            let resp = http.request(&req.url, cfg).await.map_err(map_http_err)?;
            check_response_content_length(&resp, max_bytes).map_err(|cap| format!("HTTP response body exceeds maximum allowed ({cap} bytes)"))?;
            Ok::<_, String>((resp.status, extract_response_headers(&resp), resp.bytes().await.map_err(map_http_err)?.to_vec()))
          }).await.map_err(|_| format!("HTTP request timed out after {timeout_ms}ms"))??;
          if body.len() > max_bytes { return Err(format!("HTTP response body ({} bytes) exceeds maximum allowed ({max_bytes} bytes)", body.len())); }
          encode_rpc_bounded(&HttpRpcResponse { status, headers, body }, caller_max_bytes)
        },
        "stream_open" (req: HttpStreamOpenRequest) => {
          let (cfg, timeout_ms, _) = prepare_buffered_request(
            BufferedHttpInput { url: &req.url, method: req.method, headers: req.headers, body: req.body, timeout_ms: req.timeout_ms, max_body_bytes: None },
            &policy,
            &tls_policy,
            &caller,
          )?;
          let (reservation, deadline) = (acquire_http_quota(&registry, caller.owner_id(), caller.max_open_http_streams())?, Instant::now() + Duration::from_millis(timeout_ms));
          let resp = tokio::time::timeout_at(deadline, http.request(&req.url, cfg)).await.map_err(|_| format!("HTTP stream open timed out after {timeout_ms}ms"))?.map_err(|e| e.to_string())?;
          let (status, headers, cancel_body, stream, stream_id) = (resp.status, extract_response_headers(&resp), resp.body.clone(), resp.stream(), next_id.fetch_add(1, Ordering::Relaxed));
          let encoded = encode_rpc_bounded(&HttpStreamOpenResponse { stream_id, status, headers }, caller_max_bytes).inspect_err(|_| { cancel_body.cancel(); })?;
          let max_download_bytes = caller_max_bytes.saturating_mul(MAX_DOWNLOAD_PAYLOAD_MULTIPLIER).min(max_download_bytes_cap);
          commit_http_stream(
            reservation,
            stream_id,
            &caller,
            timeout_ms,
            deadline,
            CancelHandle::Download(cancel_body),
            StreamState::Download { stream, pending: Vec::new(), pending_offset: 0, cap: ByteCapTracker::new(Some(max_download_bytes)) },
          )?;
          Ok(encoded)
        },
        "stream_read" (req: HttpStreamReadRequest) => {
          let handle = {
            let reg = read(&registry);
            let Some(entry) = reg.streams.get_entry(req.stream_id) else {
              return encode_read_closed(format!("HTTP stream {} not found or already closed", req.stream_id), caller_max_bytes);
            };
            if !caller.is_host() && entry.owner != caller.owner_id() {
              return Err(format!("HTTP stream {} does not belong to caller", req.stream_id));
            }
            Arc::clone(&entry.value)
          };
          let limit = super::compute_stream_chunk_limit(caller_max_bytes, req.max_bytes);
          let mut state = handle.state.lock().await;
          let StreamState::Download { stream, pending, pending_offset, cap } = &mut *state else {
            return encode_read_closed(format!("HTTP stream {} is not in readable download state", req.stream_id), caller_max_bytes);
          };
          match super::read_bounded_stream_chunk(
            stream,
            super::StreamReadBuffer { pending, offset: pending_offset, cap },
            super::StreamReadLimits { chunk_limit: limit, max_rpc_bytes: caller_max_bytes, deadline: handle.deadline },
            |chunk, cap| encode_read_chunk(chunk, false, cap),
            |cap| format!("HTTP download stream {} exceeds maximum cumulative download size ({cap} bytes)", req.stream_id),
          )
          .await
          {
            super::StreamReadOutcome::Chunk(out) => Ok(out),
            super::StreamReadOutcome::Eof => { close_stream_state(state, &registry, req.stream_id); encode_read_chunk(&[], true, caller_max_bytes) }
            super::StreamReadOutcome::Timeout => fail_read_stream(state, &registry, req.stream_id, format!("HTTP stream {} timed out after {}ms", req.stream_id, handle.timeout_ms), caller_max_bytes),
            super::StreamReadOutcome::Overflow(msg) | super::StreamReadOutcome::EncodeErr(msg) => fail_read_stream(state, &registry, req.stream_id, msg, caller_max_bytes),
            super::StreamReadOutcome::StreamErr(err) => fail_read_stream(state, &registry, req.stream_id, err.to_string(), caller_max_bytes),
          }
        },
        "stream_close" (req: HttpStreamCloseRequest) -> Ok::<_, String>(HttpStreamCloseResponse {
          closed: super::super::remove_owned_entry(&registry, req.stream_id, &caller, |g| g.streams.table(), |g, id| g.streams.remove(id), |h| h.cancel()),
        }),
        "stream_request_open" (req: HttpStreamRequestOpenRequest) => {
          let timeout_ms = resolve_timeout_ms(&policy, &caller, req.timeout_ms);
          let mut cfg = build_validated_request_config(&req.url, req.method, req.headers, timeout_ms, None, &policy, &tls_policy, &caller)?;
          let (reservation, deadline) = (acquire_http_quota(&registry, caller.owner_id(), caller.max_open_http_streams())?, Instant::now() + Duration::from_millis(timeout_ms));
          let max_upload_bytes = caller_max_bytes.saturating_mul(MAX_UPLOAD_PAYLOAD_MULTIPLIER).min(max_upload_bytes_cap);
          let queue = SharedChunkQueue::<Bytes, HttpError>::new(UPLOAD_CHANNEL_CAPACITY, Some(max_upload_bytes));
          cfg.body = RequestBody::stream(queue.clone().into_stream(), None);
          let url = req.url;
          let response_task = tokio::spawn(async move {
            tokio::time::timeout_at(deadline, http.request(&url, cfg)).await.map_err(|_| format!("HTTP upload stream timed out after {timeout_ms}ms"))?.map_err(|e| e.to_string())
          });
          let (abort_handle, stream_id) = (response_task.abort_handle(), next_id.fetch_add(1, Ordering::Relaxed));
          let encoded = encode_rpc_bounded(&HttpStreamRequestOpenResponse { stream_id }, caller_max_bytes).inspect_err(|_| { abort_handle.abort(); })?;
          commit_http_stream(
            reservation,
            stream_id,
            &caller,
            timeout_ms,
            deadline,
            CancelHandle::Upload(abort_handle),
            StreamState::Upload { queue: Some(queue), response_task: Some(response_task) },
          )?;
          Ok(encoded)
        },
        "stream_write" (req: HttpStreamWriteRequest) => {
          if req.chunk.len() > caller_max_bytes { return Err(format!("HTTP upload chunk ({} bytes) exceeds maximum allowed ({caller_max_bytes} bytes)", req.chunk.len())); }
          let handle = read(&registry).get_owned(req.stream_id, &caller)?;
          let mut state = handle.state.lock().await;
          let StreamState::Upload { queue: Some(queue), .. } = &mut *state else { return Err(format!("HTTP stream {} is not in writable upload state", req.stream_id)); };
          let len = req.chunk.len();
          let limit = caller_max_bytes.saturating_mul(MAX_UPLOAD_PAYLOAD_MULTIPLIER).min(max_upload_bytes_cap);
          match queue.send_chunk(len, || Bytes::from(req.chunk), handle.deadline, "HTTP upload chunk").await? {
            SharedSendOutcome::Written(written) => encode_rpc_bounded(&HttpStreamWriteResponse { written }, caller_max_bytes),
            SharedSendOutcome::Overflow => fail_stream(state, &registry, req.stream_id, format!("HTTP upload stream {} exceeds maximum cumulative upload size ({limit} bytes)", req.stream_id)),
            SharedSendOutcome::Closed => fail_stream(state, &registry, req.stream_id, format!("HTTP upload stream {} closed by remote", req.stream_id)),
            SharedSendOutcome::Timeout => fail_stream(state, &registry, req.stream_id, format!("HTTP upload stream {} timed out after {}ms", req.stream_id, handle.timeout_ms)),
          }
        },
        "stream_finish" (req: HttpStreamFinishRequest) => {
          let handle = read(&registry).get_owned(req.stream_id, &caller)?;
          let mut state = handle.state.lock().await;
          let task = match &mut *state {
            StreamState::Upload { queue, response_task } => {
              if let Some(q) = queue.take() {
                q.finish();
              }
              response_task.take().ok_or_else(|| format!("HTTP upload stream {} already finished", req.stream_id))?
            }
            _ => return Err(format!("HTTP stream {} is not an active upload stream", req.stream_id)),
          };
          let mut finish_guard = super::super::TaskAbortGuard::new(task.abort_handle(), || close_and_remove(&registry, req.stream_id));
          let resp = match tokio::time::timeout_at(handle.deadline, task).await {
            Ok(Ok(Ok(r))) => r,
            Ok(Ok(Err(err))) => { finish_guard.disarm(); return fail_stream(state, &registry, req.stream_id, err); }
            Ok(Err(join_err)) => { finish_guard.disarm(); return fail_stream(state, &registry, req.stream_id, format!("HTTP upload task failed: {join_err}")); }
            Err(_) => {
              finish_guard.abort_now();
              finish_guard.disarm();
              return fail_stream(state, &registry, req.stream_id, format!("HTTP upload stream {} timed out after {}ms", req.stream_id, handle.timeout_ms));
            }
          };
          let (status, headers, mut cancel_body, stream) = (resp.status, extract_response_headers(&resp), Some(resp.body.clone()), resp.stream());
          let max_download_bytes = caller_max_bytes.saturating_mul(MAX_DOWNLOAD_PAYLOAD_MULTIPLIER).min(max_download_bytes_cap);
          let still_registered = read(&registry).streams.get_entry(req.stream_id).is_some_and(|e| Arc::ptr_eq(&e.value, &handle)) && {
            *lock(&handle.cancel) = cancel_body.take().map(CancelHandle::Download);
            true
          };
          if !still_registered {
            if let Some(body) = cancel_body { body.cancel(); }
            drop(stream);
            *state = StreamState::Closed;
            finish_guard.disarm();
            return Err(format!("HTTP stream {} was closed while finishing", req.stream_id));
          }
          *state = StreamState::Download { stream, pending: Vec::new(), pending_offset: 0, cap: ByteCapTracker::new(Some(max_download_bytes)) };
          let encoded = encode_rpc_bounded(&HttpStreamOpenResponse { stream_id: req.stream_id, status, headers }, caller_max_bytes)?;
          finish_guard.disarm();
          Ok(encoded)
        }
      }
    })
  })
}
