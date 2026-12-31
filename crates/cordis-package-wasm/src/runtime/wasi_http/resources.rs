use super::{
  DEFAULT_WASI_HTTP_INBOUND_BETWEEN_BYTES_TIMEOUT, ErrorCode, HOST_HEAP_BUDGET_ERR, HeaderError, MAX_WASI_HTTP_METHOD_BYTES, Method, Scheme, WASI_HTTP_RESP_BODY_CHANNEL_CAPACITY,
  WasiHttpIncomingRequestData, WasiHttpOutgoingResponseData, WasiHttpStreamingIncomingRequest, WasiHttpStreamingOutgoingResponse, WasiHttpTrailersReceiver,
  body::{BodyChannel, BodyChannelKind, BoundedWasiInputStream, BoundedWasiOutputStream, ClientCancelGuard, StreamingBodyInner, StreamingWasiInputStream, body_channel_stream, impl_pollable},
  current_http_chain_depth,
  fields::{FieldsInner, FieldsStorage, WasiHttpFields},
};
use crate::runtime::store::{HostHeapBudget, HostHeapReservation, WasmStoreState};
use cordis_core::lock::lock;
use cordis_http::{Bytes, HttpError, HttpHeaders, TrailersFuture, is_valid_http_token};
use futures_util::FutureExt;
use std::{
  future::Future,
  pin::Pin,
  sync::{Arc, Mutex, atomic::AtomicBool},
};
use tokio::sync::{OwnedSemaphorePermit, oneshot};
use wasmtime::component::Resource;
use wasmtime_wasi::p2::{DynInputStream, DynOutputStream, DynPollable, Pollable, subscribe};
pub(super) enum IncomingBodySource {
  Buffered(Bytes),
  Streaming(StreamingBodyInner),
}
pub(super) enum ResponseOutparamTarget {
  Buffered,
  Streaming(StreamingOutparamSlot),
}
pub(super) enum OneShotFuture<T> {
  Pending(oneshot::Receiver<T>),
  Ready(T),
  Taken,
}
impl<T> OneShotFuture<T> {
  async fn poll_ready(&mut self, on_closed: impl FnOnce() -> T) {
    // Cancel-safe: borrow `rx` in place so dropping during `wasi:io/poll` never loses the result.
    if let Self::Pending(rx) = self {
      *self = Self::Ready(rx.await.unwrap_or_else(|_| on_closed()));
    }
  }
  pub(super) fn try_take(&mut self, on_closed: impl FnOnce() -> T) -> Option<Result<T, ()>> {
    match self {
      Self::Taken => Some(Err(())),
      Self::Pending(rx) => match rx.try_recv() {
        Ok(res) => {
          *self = Self::Taken;
          Some(Ok(res))
        }
        Err(oneshot::error::TryRecvError::Empty) => None,
        Err(oneshot::error::TryRecvError::Closed) => {
          *self = Self::Taken;
          Some(Ok(on_closed()))
        }
      },
      Self::Ready(_) => {
        if let Self::Ready(res) = std::mem::replace(self, Self::Taken) {
          Some(Ok(res))
        } else {
          Some(Err(()))
        }
      }
    }
  }
}
pub(super) type TrailersOutcome = Result<Option<Vec<(String, Vec<u8>)>>, ErrorCode>;
pub(super) enum IncomingTrailers {
  Receiver(WasiHttpTrailersReceiver),
  External(TrailersFuture),
}
pub(super) enum ReadyTrailers {
  Receiver(TrailersOutcome),
  External(Result<Option<HttpHeaders>, HttpError>),
}
pub(super) enum FutureTrailersState {
  PendingReceiver(WasiHttpTrailersReceiver),
  PendingExternal(TrailersFuture),
  Ready(ReadyTrailers),
  Taken,
}
impl FutureTrailersState {
  async fn poll_ready(&mut self) {
    // Cancel-safe: borrow `rx` / `fut` in place so dropping during `wasi:io/poll` never loses the result.
    match self {
      Self::PendingReceiver(rx) => *self = Self::Ready(ReadyTrailers::Receiver(rx.await.unwrap_or(Ok(None)))),
      Self::PendingExternal(fut) => *self = Self::Ready(ReadyTrailers::External(fut.await)),
      Self::Ready(_) | Self::Taken => {}
    }
  }
  pub(super) fn try_take(&mut self) -> Option<Result<ReadyTrailers, ()>> {
    match self {
      Self::Taken => Some(Err(())),
      Self::PendingReceiver(rx) => match rx.try_recv() {
        Ok(res) => {
          *self = Self::Taken;
          Some(Ok(ReadyTrailers::Receiver(res)))
        }
        Err(oneshot::error::TryRecvError::Empty) => None,
        Err(oneshot::error::TryRecvError::Closed) => {
          *self = Self::Taken;
          Some(Ok(ReadyTrailers::Receiver(Ok(None))))
        }
      },
      Self::PendingExternal(fut) => {
        let res = fut.as_mut().now_or_never()?;
        *self = Self::Taken;
        Some(Ok(ReadyTrailers::External(res)))
      }
      Self::Ready(_) => {
        if let Self::Ready(res) = std::mem::replace(self, Self::Taken) {
          Some(Ok(res))
        } else {
          Some(Err(()))
        }
      }
    }
  }
}
// Required to be `pub` by `wasmtime::component::bindgen!` `with:` re-exports.
#[allow(unreachable_pub)]
pub struct WasiHttpIncomingBody {
  pub(super) source: Option<IncomingBodySource>,
  pub(super) trailers: Option<IncomingTrailers>,
}
#[allow(unreachable_pub)]
pub struct WasiHttpFutureTrailers {
  pub(super) state: FutureTrailersState,
  pub(super) budget: HostHeapBudget,
}
#[allow(unreachable_pub)]
pub struct WasiHttpOutgoingBody {
  pub(super) channel: Arc<Mutex<BodyChannel>>,
  pub(super) stream_taken: bool,
  pub(super) finished: bool,
}
#[allow(unreachable_pub)]
pub struct WasiHttpIncomingRequest {
  pub(super) method: Method,
  pub(super) path_with_query: Option<String>,
  pub(super) scheme: Option<Scheme>,
  pub(super) authority: Option<String>,
  pub(super) headers: WasiHttpFields,
  pub(super) body: Option<WasiHttpIncomingBody>,
}
#[allow(unreachable_pub)]
pub struct WasiHttpOutgoingRequest {
  pub(super) method: Method,
  pub(super) path_with_query: Option<String>,
  pub(super) scheme: Option<Scheme>,
  pub(super) authority: Option<String>,
  pub(super) string_reservation: HostHeapReservation,
  pub(super) headers: WasiHttpFields,
  pub(super) body_channel: Option<Arc<Mutex<BodyChannel>>>,
  pub(super) body_taken: bool,
}
#[derive(Default)]
#[allow(unreachable_pub)]
pub struct WasiHttpRequestOptions {
  pub(super) connect_timeout: Option<u64>,
  pub(super) first_byte_timeout: Option<u64>,
  pub(super) between_bytes_timeout: Option<u64>,
}
pub(in super::super) struct CapturedOutgoingResponse {
  status: u16,
  headers: Vec<(String, Vec<u8>)>,
  _headers_reservation: HostHeapReservation,
  channel: Arc<Mutex<BodyChannel>>,
  body_taken: bool,
  streaming: bool,
}
pub(in super::super) struct CapturedResponseError {
  pub(super) message: String,
  pub(super) is_incomplete: bool,
  pub(super) _reservation: HostHeapReservation,
}
pub(in super::super) struct StreamingOutparamSlot {
  slot: Arc<Mutex<Option<Result<CapturedOutgoingResponse, CapturedResponseError>>>>,
}
#[allow(unreachable_pub)]
pub struct WasiHttpOutgoingResponse {
  pub(super) status_code: u16,
  pub(super) headers: WasiHttpFields,
  pub(super) channel: Arc<Mutex<BodyChannel>>,
  pub(super) body_taken: bool,
}
#[allow(unreachable_pub)]
pub struct WasiHttpResponseOutparam {
  pub(super) target: Option<ResponseOutparamTarget>,
}
pub(super) struct IncomingResponseData {
  pub(super) status: u16,
  pub(super) headers: Vec<(String, Vec<u8>)>,
  pub(super) headers_reservation: HostHeapReservation,
  pub(super) body: StreamingBodyInner,
  pub(super) trailers: Option<IncomingTrailers>,
}
#[allow(unreachable_pub)]
pub struct WasiHttpIncomingResponse {
  pub(super) status: u16,
  pub(super) headers: WasiHttpFields,
  pub(super) body: Option<WasiHttpIncomingBody>,
}
#[allow(unreachable_pub)]
pub struct WasiHttpFutureIncomingResponse {
  pub(super) state: OneShotFuture<Result<IncomingResponseData, ErrorCode>>,
  pub(super) abort_handle: Option<tokio::task::AbortHandle>,
  pub(super) permit: Arc<Mutex<Option<OwnedSemaphorePermit>>>,
}
impl_pollable!(WasiHttpFutureTrailers => |self| Box::pin(self.state.poll_ready()));
impl Drop for WasiHttpOutgoingBody {
  fn drop(&mut self) {
    if self.finished {
      return;
    }
    let mut g = lock(&self.channel);
    if !g.finished {
      let (kind, err_code) = (g.kind.label(), g.kind.aborted_err());
      g.fail_and_close(true, err_code, format!("outgoing {kind} body dropped before finish"));
    }
  }
}
fn method_other_len(m: &Method) -> usize {
  match m {
    Method::Other(s) => s.len(),
    _ => 0,
  }
}
fn scheme_other_len(s: &Option<Scheme>) -> usize {
  match s {
    Some(Scheme::Other(s)) => s.len(),
    _ => 0,
  }
}
impl WasiHttpOutgoingRequest {
  fn update_field<T>(&mut self, old_len: usize, new_len: usize, assign: impl FnOnce(&mut Self, T), owned: T) -> wasmtime::Result<()> {
    let tracked = method_other_len(&self.method) + self.path_with_query.as_ref().map_or(0, String::len) + scheme_other_len(&self.scheme) + self.authority.as_ref().map_or(0, String::len);
    if !self.string_reservation.try_resize(tracked.saturating_sub(old_len).saturating_add(new_len)) {
      return Err(wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR));
    }
    assign(self, owned);
    Ok(())
  }
  pub(super) fn apply_method(&mut self, owned: Method) -> wasmtime::Result<()> {
    self.update_field(method_other_len(&self.method), method_other_len(&owned), |s, v| s.method = v, owned)
  }
  pub(super) fn apply_path_with_query(&mut self, owned: Option<String>) -> wasmtime::Result<()> {
    self.update_field(self.path_with_query.as_ref().map_or(0, String::len), owned.as_ref().map_or(0, String::len), |s, v| s.path_with_query = v, owned)
  }
  pub(super) fn apply_scheme(&mut self, owned: Option<Scheme>) -> wasmtime::Result<()> {
    self.update_field(scheme_other_len(&self.scheme), scheme_other_len(&owned), |s, v| s.scheme = v, owned)
  }
  pub(super) fn apply_authority(&mut self, owned: Option<String>) -> wasmtime::Result<()> {
    self.update_field(self.authority.as_ref().map_or(0, String::len), owned.as_ref().map_or(0, String::len), |s, v| s.authority = v, owned)
  }
}
impl CapturedResponseError {
  #[inline]
  pub(in super::super) fn is_incomplete(&self) -> bool {
    self.is_incomplete
  }
  #[inline]
  pub(in super::super) fn into_message(self) -> String {
    self.message
  }
}
impl StreamingOutparamSlot {
  fn new() -> Self {
    Self { slot: Arc::new(Mutex::new(None)) }
  }
  fn clone_handle(&self) -> Self {
    Self { slot: Arc::clone(&self.slot) }
  }
  pub(super) fn set(&self, val: Result<CapturedOutgoingResponse, CapturedResponseError>) {
    *lock(&self.slot) = Some(val)
  }
  pub(in super::super) fn take(&self) -> Option<Result<CapturedOutgoingResponse, CapturedResponseError>> {
    lock(&self.slot).take()
  }
}
impl Drop for WasiHttpFutureIncomingResponse {
  fn drop(&mut self) {
    if !matches!(self.state, OneShotFuture::Taken) {
      if let Some(handle) = self.abort_handle.take() {
        handle.abort();
      }
      let _ = lock(&self.permit).take();
    }
  }
}
impl_pollable!(WasiHttpFutureIncomingResponse => |self| Box::pin(async move {
  let permit = &self.permit;
  self.state.poll_ready(|| {
    let _ = lock(permit).take();
    Err(ErrorCode::HttpResponseIncomplete)
  }).await;
  if matches!(self.state, OneShotFuture::Ready(_)) { self.abort_handle = None; }
}));
pub(super) fn method_from_str(m: &str) -> Method {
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
pub(super) fn method_to_string(m: &Method) -> Result<String, ErrorCode> {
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
pub(in super::super) type BufferedIncomingRequestHandles = (Resource<WasiHttpIncomingRequest>, Resource<WasiHttpResponseOutparam>);
pub(in super::super) type IncomingRequestHandles = (Resource<WasiHttpIncomingRequest>, Resource<WasiHttpResponseOutparam>, StreamingOutparamSlot);
struct IncomingRequestMeta<'a> {
  method: &'a str,
  path_with_query: Option<String>,
  scheme: Option<&'a str>,
  authority: Option<String>,
  headers: Vec<(String, Vec<u8>)>,
}
fn push_incoming_common(
  state: &mut WasmStoreState, streaming: bool, meta: IncomingRequestMeta<'_>, body: WasiHttpIncomingBody, target: ResponseOutparamTarget,
) -> Result<BufferedIncomingRequestHandles, wasmtime::Error> {
  let IncomingRequestMeta { method, path_with_query, scheme, authority, headers } = meta;
  (state.wasi_http_tasks.streaming_response, state.wasi_http_tasks.buffered_response, state.wasi_http_tasks.chain_depth) = (streaming, None, current_http_chain_depth());
  let budget = state.wasi_http_tasks.budget().clone();
  let incoming = WasiHttpIncomingRequest {
    method: method_from_str(method),
    path_with_query,
    scheme: scheme.map(scheme_from_str),
    authority,
    headers: WasiHttpFields::from_immutable_entries(headers, &budget)?,
    body: Some(body),
  };
  Ok((state.push_http(incoming)?, state.push_http(WasiHttpResponseOutparam { target: Some(target) })?))
}
pub(in super::super) fn push_incoming_request_and_outparam(state: &mut WasmStoreState, req: WasiHttpIncomingRequestData) -> Result<BufferedIncomingRequestHandles, wasmtime::Error> {
  push_incoming_common(
    state,
    false,
    IncomingRequestMeta { method: &req.method, path_with_query: req.path_with_query, scheme: req.scheme.as_deref(), authority: req.authority, headers: req.headers },
    WasiHttpIncomingBody { source: Some(IncomingBodySource::Buffered(Bytes::from(req.body))), trailers: None },
    ResponseOutparamTarget::Buffered,
  )
}
pub(in super::super) fn push_streaming_incoming_request_and_outparam(
  state: &mut WasmStoreState, req: WasiHttpStreamingIncomingRequest, max_bytes: usize, overflowed: Arc<AtomicBool>,
) -> Result<IncomingRequestHandles, wasmtime::Error> {
  let body = WasiHttpIncomingBody {
    source: Some(IncomingBodySource::Streaming(StreamingBodyInner {
      kind: BodyChannelKind::Request,
      stream: req.body,
      cancel_body: None,
      max_bytes,
      between_bytes_timeout: req.between_bytes_timeout.unwrap_or(DEFAULT_WASI_HTTP_INBOUND_BETWEEN_BYTES_TIMEOUT),
      overflowed: Some(overflowed),
      _permit: None,
    })),
    trailers: req.trailers.map(IncomingTrailers::Receiver),
  };
  let slot = StreamingOutparamSlot::new();
  let (inc, out) = push_incoming_common(
    state,
    true,
    IncomingRequestMeta { method: &req.method, path_with_query: req.path_with_query, scheme: req.scheme.as_deref(), authority: req.authority, headers: req.headers },
    body,
    ResponseOutparamTarget::Streaming(slot.clone_handle()),
  )?;
  Ok((inc, out, slot))
}
impl WasmStoreState {
  pub(super) fn push_http<T: Send + 'static>(&mut self, val: T) -> wasmtime::Result<Resource<T>> {
    self.wasi_http_tasks.push_resource(&mut self.wasi_table, val)
  }
  pub(super) fn delete_http<T: Send + 'static>(&mut self, rep: Resource<T>) -> wasmtime::Result<T> {
    self.wasi_http_tasks.untrack_resource(rep.rep());
    Ok(self.wasi_table.delete(rep)?)
  }
  pub(super) fn subscribe_http<T: Pollable + Send + 'static>(&mut self, self_: Resource<T>) -> wasmtime::Result<Resource<DynPollable>> {
    let parent_rep = self_.rep();
    let pollable = subscribe(&mut self.wasi_table, self_)?;
    self.wasi_http_tasks.track_child_pollable::<T>(&mut self.wasi_table, pollable.rep(), parent_rep)?;
    Ok(pollable)
  }
  pub(super) fn mutate_fields(
    &mut self, self_: &Resource<WasiHttpFields>, op: impl FnOnce(&mut FieldsInner) -> wasmtime::Result<Result<(), HeaderError>>,
  ) -> wasmtime::Result<Result<(), HeaderError>> {
    let f = self.wasi_table.get_mut(self_)?;
    match (&mut f.storage, f.mutable) {
      (FieldsStorage::Owned(inner), true) => op(inner),
      _ => Ok(Err(HeaderError::Immutable)),
    }
  }
  pub(super) fn share_headers_of<T: Send + 'static>(&mut self, self_: &Resource<T>, fields: fn(&mut T) -> &mut WasiHttpFields) -> wasmtime::Result<Resource<WasiHttpFields>> {
    let budget = self.wasi_http_tasks.budget().clone();
    let h = fields(self.wasi_table.get_mut(self_)?).share_immutable(&budget);
    self.push_http(h)
  }
  pub(super) fn consume_body_of<T: Send + 'static>(
    &mut self, self_: &Resource<T>, body: fn(&mut T) -> &mut Option<WasiHttpIncomingBody>,
  ) -> wasmtime::Result<Result<Resource<WasiHttpIncomingBody>, ()>> {
    let Some(b) = body(self.wasi_table.get_mut(self_)?).take() else {
      return Ok(Err(()));
    };
    Ok(Ok(self.push_http(b)?))
  }
  pub(super) fn http_incoming_body_finish(&mut self, this: Resource<WasiHttpIncomingBody>) -> wasmtime::Result<Resource<WasiHttpFutureTrailers>> {
    let state = match self.delete_http(this)?.trailers {
      None => FutureTrailersState::Ready(ReadyTrailers::Receiver(Ok(None))),
      Some(IncomingTrailers::Receiver(rx)) => FutureTrailersState::PendingReceiver(rx),
      Some(IncomingTrailers::External(fut)) => FutureTrailersState::PendingExternal(fut),
    };
    let budget = self.wasi_http_tasks.budget().clone();
    self.push_http(WasiHttpFutureTrailers { state, budget })
  }
  pub(super) fn http_outgoing_response_new(&mut self, headers: Resource<WasiHttpFields>) -> wasmtime::Result<Resource<WasiHttpOutgoingResponse>> {
    let budget = self.wasi_http_tasks.budget().clone();
    let (headers, max_bytes) = (self.delete_http(headers)?.into_owned_mutable(&budget)?, self.caller_context.max_payload_bytes());
    let channel = if self.wasi_http_tasks.is_streaming_response() {
      BodyChannel::new_streaming(BodyChannelKind::Response, Some(max_bytes), WASI_HTTP_RESP_BODY_CHANNEL_CAPACITY, &budget)
    } else {
      BodyChannel::new_buffered(BodyChannelKind::Response, Some(max_bytes), &budget)
    };
    self.push_http(WasiHttpOutgoingResponse { status_code: 200, headers, channel, body_taken: false })
  }
  pub(super) fn http_outgoing_response_set_status_code(&mut self, self_: &Resource<WasiHttpOutgoingResponse>, status_code: u16) -> wasmtime::Result<Result<(), ()>> {
    if !(100..=599).contains(&status_code) {
      return Ok(Err(()));
    }
    self.wasi_table.get_mut(self_)?.status_code = status_code;
    Ok(Ok(()))
  }
  pub(super) fn http_outgoing_response_body(&mut self, self_: &Resource<WasiHttpOutgoingResponse>) -> wasmtime::Result<Result<Resource<WasiHttpOutgoingBody>, ()>> {
    let resp = self.wasi_table.get_mut(self_)?;
    if resp.body_taken {
      return Ok(Err(()));
    }
    resp.body_taken = true;
    let channel = Arc::clone(&resp.channel);
    Ok(Ok(self.push_http(WasiHttpOutgoingBody { channel, stream_taken: false, finished: false })?))
  }
  pub(super) fn http_outgoing_body_write(&mut self, self_: &Resource<WasiHttpOutgoingBody>) -> wasmtime::Result<Result<Resource<DynOutputStream>, ()>> {
    let body = self.wasi_table.get_mut(self_)?;
    if body.stream_taken {
      return Ok(Err(()));
    }
    body.stream_taken = true;
    let (channel, token) = (Arc::clone(&body.channel), Arc::new(()));
    let stream: DynOutputStream = Box::new(BoundedWasiOutputStream { channel, _token: Arc::clone(&token) });
    let res = self.wasi_table.push_child(stream, self_)?;
    self.wasi_http_tasks.track_stream(&mut self.wasi_table, res.rep(), &token, true)?;
    Ok(Ok(res))
  }
  pub(super) fn capture_outgoing_response(&mut self, resp_res: Resource<WasiHttpOutgoingResponse>) -> wasmtime::Result<CapturedOutgoingResponse> {
    let budget = self.wasi_http_tasks.budget().clone();
    let resp = self.delete_http(resp_res)?;
    let (headers, _headers_reservation) = resp.headers.into_sanitized_entries(&budget)?;
    let streaming = {
      let mut g = lock(&resp.channel);
      let streaming = g.is_streaming();
      if streaming && !resp.body_taken {
        g.finished = true;
        g.close_transport(None);
      }
      streaming
    };
    Ok(CapturedOutgoingResponse { status: resp.status_code, headers, _headers_reservation, channel: resp.channel, body_taken: resp.body_taken, streaming })
  }
  pub(super) fn http_incoming_body_stream(&mut self, self_: &Resource<WasiHttpIncomingBody>) -> wasmtime::Result<Result<Resource<DynInputStream>, ()>> {
    let Some(source) = self.wasi_table.get_mut(self_)?.source.take() else {
      return Ok(Err(()));
    };
    let token = Arc::new(());
    let stream: DynInputStream = match source {
      IncomingBodySource::Buffered(data) => Box::new(BoundedWasiInputStream { data, offset: 0, _token: Arc::clone(&token) }),
      IncomingBodySource::Streaming(inner) => Box::new(StreamingWasiInputStream { inner, pending: Bytes::new(), bytes_read: 0, eof: false, error: None, _token: Arc::clone(&token) }),
    };
    let res = self.wasi_table.push_child(stream, self_)?;
    self.wasi_http_tasks.track_stream(&mut self.wasi_table, res.rep(), &token, false)?;
    Ok(Ok(res))
  }
}
pub(in super::super) fn finalize_captured_response(captured: CapturedOutgoingResponse) -> Result<WasiHttpOutgoingResponseData, String> {
  let CapturedOutgoingResponse { status, headers, _headers_reservation, channel, body_taken, streaming } = captured;
  if streaming {
    return Err("internal error: expected buffered wasi:http response".to_owned());
  }
  let mut g = lock(&channel);
  if g.cap.is_overflowed() {
    return Err(format!("wasi:http response body exceeded maximum allowed ({} bytes)", g.cap.max_bytes().unwrap_or(0)));
  }
  if g.aborted || (body_taken && !g.finished) {
    return Err("wasi:http response body dropped before finish (http-response-incomplete)".to_owned());
  }
  let (trailers, (body, _body_reservation)) = (g.trailers.take().map(|(t, _)| t), g.take_buffered_bytes());
  Ok(WasiHttpOutgoingResponseData { status, headers, body, trailers })
}
pub(in super::super) fn into_streaming_response(captured: CapturedOutgoingResponse, cancel_guard: Option<ClientCancelGuard>) -> Result<WasiHttpStreamingOutgoingResponse, String> {
  let CapturedOutgoingResponse { status, headers, _headers_reservation, channel, streaming, .. } = captured;
  if !streaming {
    return Err("internal error: expected streaming wasi:http response".to_owned());
  }
  Ok(WasiHttpStreamingOutgoingResponse::new(status, headers, Box::pin(body_channel_stream(None, Arc::clone(&channel), "response", cancel_guard)), channel))
}
