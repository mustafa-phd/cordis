use super::{
  ACTIVE_HTTP_CHAIN_DEPTH, ErrorCode, HOST_HEAP_BUDGET_ERR, MAX_HTTP_HEADERS, MAX_HTTP_TOTAL_HEADER_BYTES, Method, Scheme, WASI_HTTP_REQ_BODY_CHANNEL_CAPACITY, WasiHttpHostState,
  WasiHttpOutboundHook, WasiHttpOutboundHookOutcome, WasiHttpOutboundHookRequest, WasiHttpStreamingIncomingRequest, WasiHttpTrailersReceiver,
  body::{BodyChannel, BodyChannelKind, BudgetedChunk, StreamingBodyInner, body_channel_stream, body_size_err_msg, body_size_error},
  fields::{WasiHttpFields, is_valid_header_value_within_limit, sanitize_inbound_http_headers_trailers, sanitize_inbound_trailers, validate_header_name},
  lift::{map_http_error, map_policy_error},
  linker::{CollectedResponseHeaders, collect_response_headers},
  parse_local_service_host,
  resources::{
    IncomingBodySource, IncomingResponseData, IncomingTrailers, OneShotFuture, ReadyTrailers, WasiHttpFutureIncomingResponse, WasiHttpFutureTrailers, WasiHttpIncomingBody, WasiHttpIncomingResponse,
    WasiHttpOutgoingBody, WasiHttpOutgoingRequest, WasiHttpRequestOptions, method_from_str, method_to_string,
  },
};
use crate::runtime::{
  handle::{ActivePluginStack, WasmPluginHandle, current_active_plugin_stack, with_inherited_plugin_stack},
  http_policy::{OutboundHttpTimeouts, WasmHttpPolicy, build_outbound_request_config, check_response_content_length, check_target_url_policy_with_local},
  rpc::WasmRpcCallerContext,
  store::{HostHeapBudget, HostHeapReservation, WasmStoreState},
};
use crate::wire::services::http::is_forbidden_http_trailer;
use cordis_core::lock::lock;
use cordis_http::{BoxByteStream, Bytes, HeaderPatch, HttpError, HttpHeaders, RequestBody, ResponseBody, TrailersFuture, ready_trailers};
use std::{
  pin::Pin,
  sync::{Arc, Mutex},
  task::{Context as TaskContext, Poll},
  time::Duration,
};
use tokio::sync::{OwnedSemaphorePermit, oneshot};
use url::Url;
use wasmtime::component::Resource;
type FutureTrailersGetResult = wasmtime::Result<Option<Result<Result<Option<Resource<WasiHttpFields>>, ErrorCode>, ()>>>;
type FutureResponseGetResult = wasmtime::Result<Option<Result<Result<Resource<WasiHttpIncomingResponse>, ErrorCode>, ()>>>;
type DirectHeadersResult = wasmtime::Result<Result<HeaderPatch, ErrorCode>>;
type OutgoingHeadersResult = wasmtime::Result<Result<Vec<(String, Vec<u8>)>, ErrorCode>>;
struct ReservedBytesStream {
  bytes: Option<Bytes>,
  _reservation: HostHeapReservation,
}
impl futures_util::Stream for ReservedBytesStream {
  type Item = Result<Bytes, HttpError>;
  fn poll_next(mut self: Pin<&mut Self>, _cx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
    Poll::Ready(self.bytes.take().map(Ok))
  }
}
fn validate_outgoing_header(k: &str, v: &[u8], check_syntax: bool) -> Result<(), ErrorCode> {
  if check_syntax && (validate_header_name(k).is_err() || !is_valid_header_value_within_limit(v)) {
    return Err(ErrorCode::HttpProtocolError);
  }
  if std::str::from_utf8(v).is_err() {
    return Err(ErrorCode::HttpProtocolError);
  }
  Ok(())
}
fn validate_passthrough_headers(headers: &[(String, Vec<u8>)]) -> Result<(), ErrorCode> {
  if headers.len() > MAX_HTTP_HEADERS {
    return Err(ErrorCode::HttpProtocolError);
  }
  let mut total = 0usize;
  for (k, v) in headers {
    validate_outgoing_header(k, v, true)?;
    total = total.checked_add(k.len().saturating_add(v.len())).ok_or(ErrorCode::HttpProtocolError)?;
    if total > MAX_HTTP_TOTAL_HEADER_BYTES {
      return Err(ErrorCode::HttpProtocolError);
    }
  }
  Ok(())
}
fn validate_and_convert_outgoing_trailers(raw: Vec<(String, Vec<u8>)>) -> Result<HttpHeaders, ErrorCode> {
  if raw.len() > MAX_HTTP_HEADERS {
    return Err(ErrorCode::HttpProtocolError);
  }
  let mut total = 0usize;
  let mut headers = HttpHeaders::new();
  for (k, v) in raw {
    if is_forbidden_http_trailer(&k) {
      return Err(ErrorCode::HttpProtocolError);
    }
    validate_outgoing_header(&k, &v, true)?;
    total = total.checked_add(k.len().saturating_add(v.len())).ok_or(ErrorCode::HttpProtocolError)?;
    if total > MAX_HTTP_TOTAL_HEADER_BYTES {
      return Err(ErrorCode::HttpProtocolError);
    }
    let val = String::from_utf8(v).map_err(|_| ErrorCode::HttpProtocolError)?;
    headers.append(k, val);
  }
  Ok(headers)
}
fn map_request_trailers(rx: WasiHttpTrailersReceiver) -> TrailersFuture {
  Box::pin(async move {
    match rx.await {
      Ok(Ok(Some(raw))) if !raw.is_empty() => validate_and_convert_outgoing_trailers(raw).map(Some).map_err(|_| HttpError::protocol_error("invalid or forbidden HTTP request trailer")),
      Ok(Ok(_)) | Err(_) => Ok(None),
      Ok(Err(code)) => Err(HttpError::protocol_error(format!("HTTP request trailer error: {code:?}"))),
    }
  })
}
fn resolve_outbound_target(
  parsed: &Url, caller_context: &WasmRpcCallerContext, policy: &WasmHttpPolicy, wasi_http: &WasiHttpHostState, current_chain_depth: u8, lookup_local: bool,
) -> Result<Option<(WasmPluginHandle, u8)>, ErrorCode> {
  let local_service_name = parsed.host_str().and_then(parse_local_service_host);
  check_target_url_policy_with_local(parsed, caller_context, policy, "HTTP", local_service_name.is_some()).map_err(|e| map_policy_error(&e))?;
  let Some(ref svc_name) = local_service_name.filter(|_| lookup_local) else {
    return Ok(None);
  };
  let handle = wasi_http.lookup_local_service(svc_name).ok_or(ErrorCode::DestinationNotFound)?;
  if current_chain_depth >= wasi_http.max_chain_depth {
    return Err(ErrorCode::LoopDetected);
  }
  Ok(Some((handle, current_chain_depth.saturating_add(1))))
}
fn extract_outgoing_headers_direct(headers: WasiHttpFields, request_reservation: &mut HostHeapReservation) -> DirectHeadersResult {
  let sanitized = headers.sanitized;
  let trace_ctx = crate::runtime::trace::current_trace_context().map(|c| c.child());
  let (has_tp, has_ts) = if trace_ctx.is_some() {
    let inner = headers.inner();
    (inner.has("traceparent"), inner.has("tracestate"))
  } else {
    (true, true)
  };
  let mut out = HeaderPatch::default();
  let mut push_hdr = |k: String, v: Vec<u8>| -> Result<(), ErrorCode> {
    if !sanitized && (validate_header_name(&k).is_err() || !is_valid_header_value_within_limit(&v)) {
      return Err(ErrorCode::HttpProtocolError);
    }
    let val = String::from_utf8(v).map_err(|_| ErrorCode::HttpProtocolError)?;
    out.push_append(k, val);
    Ok(())
  };
  match headers.storage.into_owned_or_arc() {
    Ok(mut inner) => {
      request_reservation.absorb(inner.reservation.take());
      if let Err(e) = inner.drain_entries(&mut push_hdr) {
        return Ok(Err(e));
      }
    }
    Err(arc) => {
      if !request_reservation.try_grow(arc.total_bytes) {
        return Err(wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR));
      }
      if let Err(e) = arc.for_each_valid_entry(false, |k, v| {
        if !sanitized && (validate_header_name(k).is_err() || !is_valid_header_value_within_limit(v)) {
          return Err(ErrorCode::HttpProtocolError);
        }
        let val = std::str::from_utf8(v).map_err(|_| ErrorCode::HttpProtocolError)?;
        out.push_append(k.to_owned(), val.to_owned());
        Ok(true)
      }) {
        return Ok(Err(e));
      }
    }
  }
  if let Some(ctx) = trace_ctx {
    if !has_tp {
      out.push_append("traceparent".to_owned(), ctx.to_traceparent());
    }
    if !has_ts && let Some(ts) = ctx.tracestate {
      out.push_append("tracestate".to_owned(), ts);
    }
  }
  Ok(Ok(out))
}
fn extract_outgoing_headers_raw(headers: WasiHttpFields, request_reservation: &mut HostHeapReservation) -> OutgoingHeadersResult {
  let sanitized = headers.sanitized;
  let trace_ctx = crate::runtime::trace::current_trace_context().map(|c| c.child());
  let (entry_count, has_tp, has_ts) = {
    let inner = headers.inner();
    if trace_ctx.is_some() { (inner.entry_count, inner.has("traceparent"), inner.has("tracestate")) } else { (inner.entry_count, true, true) }
  };
  let mut raw_headers = Vec::with_capacity(entry_count.saturating_add(usize::from(!has_tp) + usize::from(!has_ts)));
  let mut push_hdr = |k: String, v: Vec<u8>| -> Result<(), ErrorCode> {
    validate_outgoing_header(&k, &v, !sanitized)?;
    raw_headers.push((k, v));
    Ok(())
  };
  match headers.storage.into_owned_or_arc() {
    Ok(mut inner) => {
      request_reservation.absorb(inner.reservation.take());
      if let Err(e) = inner.drain_entries(&mut push_hdr) {
        return Ok(Err(e));
      }
    }
    Err(arc) => {
      if !request_reservation.try_grow(arc.total_bytes) {
        return Err(wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR));
      }
      if let Err(e) = arc.for_each_valid_entry(false, |k, v| push_hdr(k.to_owned(), v.to_vec()).map(|()| true)) {
        return Ok(Err(e));
      }
    }
  }
  if let Some(ctx) = trace_ctx {
    if !has_tp {
      raw_headers.push(("traceparent".to_owned(), ctx.to_traceparent().into_bytes()));
    }
    if !has_ts && let Some(ts) = ctx.tracestate {
      raw_headers.push(("tracestate".to_owned(), ts.into_bytes()));
    }
  }
  Ok(Ok(raw_headers))
}
struct OutboundTimeouts {
  kernel: OutboundHttpTimeouts,
  between_bytes: Duration,
}
impl OutboundTimeouts {
  fn from_opts(opts: &WasiHttpRequestOptions, policy: &WasmHttpPolicy, caller: &WasmRpcCallerContext) -> Self {
    let host_cap_ms = policy.max_timeout_ms.min(caller.max_outbound_http_timeout_ms()).max(1);
    let default_base_ms = policy.default_timeout_ms.clamp(1, host_cap_ms);
    let (kernel, between_bytes) = OutboundHttpTimeouts::from_wasi_ns(default_base_ms, host_cap_ms, opts.connect_timeout, opts.first_byte_timeout, opts.between_bytes_timeout);
    Self { kernel, between_bytes }
  }
  fn overall(&self) -> Duration {
    self.kernel.overall()
  }
}
struct OutboundDispatchTask {
  req: WasiHttpOutboundHookRequest,
  direct_headers: Option<HeaderPatch>,
  buffered_body: Option<Vec<u8>>,
  local_target: Option<(WasmPluginHandle, u8)>,
  outbound_hook: Option<WasiHttpOutboundHook>,
  request_reservation: Option<HostHeapReservation>,
  budget: HostHeapBudget,
  wasi_http: WasiHttpHostState,
  policy: WasmHttpPolicy,
  caller_context: Arc<WasmRpcCallerContext>,
  inherited_stack: Option<ActivePluginStack>,
  current_chain_depth: u8,
  timeouts: OutboundTimeouts,
  task_permit: Arc<Mutex<Option<OwnedSemaphorePermit>>>,
}
async fn execute_outbound_request(mut t: OutboundDispatchTask) -> Result<IncomingResponseData, ErrorCode> {
  let max_resp_bytes = t.req.max_response_bytes;
  let make_resp = |status, hdrs: Result<CollectedResponseHeaders, ErrorCode>, stream, cancel_body: Option<ResponseBody>, trailers| match hdrs {
    Ok((headers, headers_reservation)) => Ok(IncomingResponseData {
      status,
      headers,
      headers_reservation,
      trailers,
      body: StreamingBodyInner {
        kind: BodyChannelKind::Response,
        stream,
        cancel_body,
        max_bytes: max_resp_bytes,
        between_bytes_timeout: t.timeouts.between_bytes,
        overflowed: None,
        _permit: Some(Arc::clone(&t.task_permit)),
      },
    }),
    Err(code) => {
      if let Some(cancel) = cancel_body {
        cancel.cancel();
      }
      Err(code)
    }
  };
  if let Some(hook) = t.outbound_hook.take() {
    match tokio::time::timeout(t.timeouts.overall(), hook(t.req)).await {
      Err(_) => return Err(ErrorCode::HttpResponseTimeout),
      Ok(WasiHttpOutboundHookOutcome::Handled(Err(code))) => return Err(code),
      Ok(WasiHttpOutboundHookOutcome::Handled(Ok(resp))) => {
        t.request_reservation = None;
        return make_resp(
          resp.status,
          collect_response_headers(resp.headers.iter().map(|(k, v)| (k.as_str(), v.as_slice())), &t.budget),
          resp.body,
          None,
          resp.trailers.map(IncomingTrailers::Receiver),
        );
      }
      Ok(WasiHttpOutboundHookOutcome::Passthrough(mut ret)) => {
        ret.method = method_to_string(&method_from_str(&ret.method))?;
        validate_passthrough_headers(&ret.headers)?;
        let next_url =
          if !ret.url.is_empty() { ret.url } else { format!("{}://{}{}", ret.scheme.as_deref().unwrap_or(""), ret.authority.as_deref().unwrap_or(""), ret.path_with_query.as_deref().unwrap_or("/")) };
        let parsed = Url::parse(&next_url).map_err(|_| ErrorCode::HttpRequestUriInvalid)?;
        t.local_target = resolve_outbound_target(&parsed, &t.caller_context, &t.policy, &t.wasi_http, t.current_chain_depth, true)?;
        (ret.url, ret.scheme) = (parsed.to_string(), Some(parsed.scheme().to_owned()));
        ret.authority = parsed.host_str().map(|h| parsed.port().map_or_else(|| h.to_owned(), |p| format!("{h}:{p}")));
        ret.path_with_query = Some(parsed.query().map_or_else(|| parsed.path().to_owned(), |q| format!("{}?{q}", parsed.path())));
        t.req = ret;
      }
    }
  }
  if let Some((target_handle, next_depth)) = t.local_target.take() {
    let incoming = WasiHttpStreamingIncomingRequest {
      method: t.req.method,
      scheme: t.req.scheme,
      authority: t.req.authority,
      path_with_query: t.req.path_with_query,
      headers: t.req.headers,
      body: t.req.body.unwrap_or_else(|| Box::pin(futures_util::stream::empty())),
      max_body_bytes: max_resp_bytes,
      between_bytes_timeout: Some(t.timeouts.between_bytes),
      trailers: t.req.trailers,
    };
    let chained = {
      let _req_res = t.request_reservation.take();
      Box::pin(tokio::time::timeout(
        t.timeouts.overall(),
        with_inherited_plugin_stack(t.inherited_stack, ACTIVE_HTTP_CHAIN_DEPTH.scope(next_depth, target_handle.handle_wasi_http_request_streaming(incoming))),
      ))
      .await
    };
    let resp = match chained {
      Ok(Ok(r)) => r,
      Ok(Err(err)) if err.is_reentrant() => return Err(ErrorCode::LoopDetected),
      Ok(Err(err)) if err.is_payload_too_large() => return Err(ErrorCode::HttpRequestBodySize(Some(max_resp_bytes as u64))),
      Ok(Err(_)) => return Err(ErrorCode::InternalError(None)),
      Err(_) => return Err(ErrorCode::HttpResponseTimeout),
    };
    let resp_trailers_rx = resp.take_trailers_receiver();
    return make_resp(
      resp.status,
      collect_response_headers(resp.headers.iter().map(|(k, v)| (k.as_str(), v.as_slice())), &t.budget),
      resp.body,
      None,
      Some(IncomingTrailers::Receiver(resp_trailers_rx)),
    );
  }
  let req_trailers: Option<TrailersFuture> = match t.req.trailers {
    None => None,
    Some(mut rx) => match rx.try_recv() {
      Ok(Ok(None)) | Err(oneshot::error::TryRecvError::Closed) => None,
      Ok(Ok(Some(raw))) if raw.is_empty() => None,
      Ok(Ok(Some(raw))) => Some(ready_trailers(Some(validate_and_convert_outgoing_trailers(raw)?))),
      Ok(Err(code)) if t.req.body.is_none() => return Err(code),
      Ok(Err(code)) => Some(Box::pin(async move { Err(HttpError::protocol_error(format!("HTTP request trailer error: {code:?}"))) })),
      Err(oneshot::error::TryRecvError::Empty) => Some(map_request_trailers(rx)),
    },
  };
  let http_client = t.wasi_http.resolve_isolated_client()?;
  let mut cfg = build_outbound_request_config(t.req.method, &t.policy, &t.caller_context, t.timeouts.kernel, Some(max_resp_bytes));
  if let Some(direct) = t.direct_headers.take() {
    cfg.config.headers = direct;
  } else {
    for (k, v) in t.req.headers {
      cfg.config.headers.push_append(k, String::from_utf8(v).map_err(|_| ErrorCode::HttpProtocolError)?);
    }
  }
  if let Some(stream) = t.req.body {
    cfg.body = RequestBody::stream(stream, None);
  } else if let Some(buf) = t.buffered_body {
    cfg.body = RequestBody::bytes(buf);
  }
  if let Some(trailers) = req_trailers {
    cfg.body = cfg.body.with_trailers(trailers);
  }
  let resp = {
    let _req_res = t.request_reservation.take();
    http_client.request(&t.req.url, cfg).await.map_err(|e| map_http_error(&e))?
  };
  if let Err(cap) = check_response_content_length(&resp, max_resp_bytes) {
    return Err(ErrorCode::HttpResponseBodySize(Some(cap as u64)));
  }
  let hdrs = collect_response_headers(resp.headers.iter().map(|(k, v)| (k, v.as_bytes())), &t.budget);
  let resp_trailers = resp.take_trailers_receiver().map(IncomingTrailers::External);
  let (status, cancel_body) = (resp.status, resp.body.clone());
  make_resp(status, hdrs, resp.stream(), Some(cancel_body), resp_trailers)
}
impl WasmStoreState {
  pub(super) fn http_outgoing_request_new(&mut self, headers: Resource<WasiHttpFields>) -> wasmtime::Result<Resource<WasiHttpOutgoingRequest>> {
    if !self.caller_context.has_outbound_http_capability() {
      return Err(wasmtime::Error::msg(format!("HttpRequestDenied: {}", self.caller_context.deny("outbound HTTP", "outgoing-request", "allowed_outbound_hosts"))));
    }
    let budget = self.wasi_http_tasks.budget().clone();
    let headers = self.delete_http(headers)?.into_owned_mutable(&budget)?;
    self.push_http(WasiHttpOutgoingRequest {
      method: Method::Get,
      path_with_query: None,
      scheme: None,
      authority: None,
      string_reservation: budget.empty_reservation(),
      headers,
      body_channel: None,
      body_taken: false,
    })
  }
  pub(super) fn http_outgoing_request_body(&mut self, self_: &Resource<WasiHttpOutgoingRequest>) -> wasmtime::Result<Result<Resource<WasiHttpOutgoingBody>, ()>> {
    if !self.caller_context.has_outbound_http_capability() {
      return Err(wasmtime::Error::msg(format!("HttpRequestDenied: {}", self.caller_context.deny("outbound HTTP", "outgoing-request.body", "allowed_outbound_hosts"))));
    }
    let (max_payload, budget, req) = (self.caller_context.max_payload_bytes(), self.wasi_http_tasks.budget().clone(), self.wasi_table.get_mut(self_)?);
    if req.body_taken {
      return Ok(Err(()));
    }
    req.body_taken = true;
    let channel = Arc::clone(req.body_channel.get_or_insert_with(|| BodyChannel::new_buffered(BodyChannelKind::Request, Some(max_payload), &budget)));
    Ok(Ok(self.push_http(WasiHttpOutgoingBody { channel, stream_taken: false, finished: false })?))
  }
  pub(super) fn http_future_trailers_get(&mut self, self_: &Resource<WasiHttpFutureTrailers>) -> FutureTrailersGetResult {
    let (res, budget) = {
      let fut = self.wasi_table.get_mut(self_)?;
      let Some(taken) = fut.state.try_take() else {
        return Ok(None);
      };
      let Ok(res) = taken else {
        return Ok(Some(Err(())));
      };
      (res, fut.budget.clone())
    };
    let fields = match res {
      ReadyTrailers::Receiver(Ok(Some(raw))) => sanitize_inbound_trailers(raw, &budget)?,
      ReadyTrailers::Receiver(Ok(None)) | ReadyTrailers::External(Ok(None)) => None,
      ReadyTrailers::Receiver(Err(code)) => return Ok(Some(Ok(Err(code)))),
      ReadyTrailers::External(Ok(Some(hdrs))) => sanitize_inbound_http_headers_trailers(&hdrs, &budget)?,
      ReadyTrailers::External(Err(err)) => return Ok(Some(Ok(Err(map_http_error(&err))))),
    };
    Ok(Some(Ok(Ok(fields.map(|f| self.push_http(f)).transpose()?))))
  }
  pub(super) fn http_outgoing_body_finish(&mut self, this: Resource<WasiHttpOutgoingBody>, trailers: Option<Resource<WasiHttpFields>>) -> wasmtime::Result<Result<(), ErrorCode>> {
    let mut body = self.delete_http(this)?;
    let budget = self.wasi_http_tasks.budget().clone();
    let trailer_entries = trailers.map(|t| self.delete_http(t)?.into_sanitized_entries(&budget)).transpose()?;
    body.finished = true;
    if trailer_entries.as_ref().is_some_and(|(e, _)| e.iter().any(|(k, _)| is_forbidden_http_trailer(k))) {
      drop(trailer_entries);
      lock(&body.channel).fail_and_close(true, ErrorCode::HttpProtocolError, "forbidden HTTP trailer".to_owned());
      return Ok(Err(ErrorCode::HttpProtocolError));
    }
    let mut g = lock(&body.channel);
    g.finished = true;
    if g.cap.is_overflowed() {
      drop(trailer_entries);
      let max = g.cap.max_bytes();
      let err_code = body_size_error(g.kind, max);
      let msg = body_size_err_msg(g.kind.label(), max);
      g.fail_and_close(false, err_code.clone(), msg);
      return Ok(Err(err_code));
    }
    if g.trailers_tx.is_some() {
      g.notify_trailers(Ok(trailer_entries.as_ref().map(|(t, _)| t.clone())));
    }
    g.trailers = trailer_entries;
    g.close_transport(None);
    Ok(Ok(()))
  }
  pub(super) fn http_future_incoming_response_get(&mut self, self_: &Resource<WasiHttpFutureIncomingResponse>) -> FutureResponseGetResult {
    let res = {
      let fut = self.wasi_table.get_mut(self_)?;
      let permit = &fut.permit;
      let Some(taken) = fut.state.try_take(|| {
        let _ = lock(permit).take();
        Err(ErrorCode::HttpResponseIncomplete)
      }) else {
        return Ok(None);
      };
      fut.abort_handle = None;
      let Ok(res) = taken else {
        return Ok(Some(Err(())));
      };
      res
    };
    match res {
      Ok(resp) => {
        let incoming = WasiHttpIncomingResponse {
          status: resp.status,
          headers: WasiHttpFields::from_reserved_immutable_entries(resp.headers, resp.headers_reservation),
          body: Some(WasiHttpIncomingBody { source: Some(IncomingBodySource::Streaming(resp.body)), trailers: resp.trailers }),
        };
        Ok(Some(Ok(Ok(self.push_http(incoming)?))))
      }
      Err(code) => Ok(Some(Ok(Err(code)))),
    }
  }
  pub(super) fn http_outgoing_handle(
    &mut self, request: Resource<WasiHttpOutgoingRequest>, options: Option<Resource<WasiHttpRequestOptions>>,
  ) -> wasmtime::Result<Result<Resource<WasiHttpFutureIncomingResponse>, ErrorCode>> {
    let req = self.delete_http(request)?;
    let opts = options.map(|o| self.delete_http(o)).transpose()?.unwrap_or_default();
    let scheme_str = match req.scheme {
      Some(Scheme::Http) => "http",
      Some(Scheme::Https) => "https",
      _ => return Ok(Err(ErrorCode::HttpRequestUriInvalid)),
    };
    let Some(authority) = req.authority.as_deref().filter(|a| !a.is_empty()) else {
      return Ok(Err(ErrorCode::HttpRequestUriInvalid));
    };
    let path_and_query = req.path_with_query.as_deref().unwrap_or("/");
    if !path_and_query.starts_with('/') {
      return Ok(Err(ErrorCode::HttpRequestUriInvalid));
    }
    let url_str = format!("{scheme_str}://{authority}{path_and_query}");
    let Ok(parsed) = Url::parse(&url_str) else {
      return Ok(Err(ErrorCode::HttpRequestUriInvalid));
    };
    let (policy, current_chain_depth, outbound_hook) = (self.wasi_http.policy(), self.wasi_http_tasks.chain_depth, self.wasi_http.outbound_hook());
    let local_target = match resolve_outbound_target(&parsed, &self.caller_context, &policy, &self.wasi_http, current_chain_depth, outbound_hook.is_none()) {
      Ok(v) => v,
      Err(c) => return Ok(Err(c)),
    };
    let method = match method_to_string(&req.method) {
      Ok(m) => m,
      Err(c) => return Ok(Err(c)),
    };
    let Ok(permit) = Arc::clone(self.wasi_http.outbound_semaphore()).try_acquire_owned() else {
      return Ok(Err(ErrorCode::ConnectionLimitReached));
    };
    let timeouts = OutboundTimeouts::from_opts(&opts, &policy, &self.caller_context);
    let mut request_reservation = req.string_reservation;
    let (raw_headers, direct_headers) = if outbound_hook.is_none() && local_target.is_none() {
      match extract_outgoing_headers_direct(req.headers, &mut request_reservation)? {
        Ok(h) => (Vec::new(), Some(h)),
        Err(c) => return Ok(Err(c)),
      }
    } else {
      match extract_outgoing_headers_raw(req.headers, &mut request_reservation)? {
        Ok(h) => (h, None),
        Err(c) => return Ok(Err(c)),
      }
    };
    let (mut buffered_body, mut stream_body, mut req_trailers_rx): (_, Option<BoxByteStream>, _) = (None, None, None);
    if let Some(body_channel) = req.body_channel {
      let attached = {
        let mut g = lock(&body_channel);
        if g.cap.is_overflowed() {
          return Ok(Err(ErrorCode::HttpRequestBodySize(g.cap.max_bytes().map(|m| m as u64))));
        }
        if g.aborted {
          return Ok(Err(ErrorCode::HttpProtocolError));
        }
        let (rx, (prefix, prefix_reservation)) = (g.attach_trailers_receiver(), g.take_buffered_bytes());
        if g.finished {
          Ok((prefix, prefix_reservation, rx))
        } else {
          g.transport = BodyChannel::streaming_transport(WASI_HTTP_REQ_BODY_CHANNEL_CAPACITY);
          Err(((!prefix.is_empty()).then(|| BudgetedChunk { bytes: Bytes::from(prefix), _reservation: prefix_reservation }), rx))
        }
      };
      match attached {
        Ok((buf, buf_res, rx)) => {
          req_trailers_rx = Some(rx);
          if !buf.is_empty() {
            if outbound_hook.is_some() || local_target.is_some() {
              stream_body = Some(Box::pin(ReservedBytesStream { bytes: Some(Bytes::from(buf)), _reservation: buf_res }));
            } else {
              request_reservation.absorb(buf_res);
              buffered_body = Some(buf);
            }
          }
        }
        Err((prefix, rx)) => {
          req_trailers_rx = Some(rx);
          stream_body = Some(Box::pin(body_channel_stream(prefix, body_channel, "request", None)));
        }
      }
    }
    let ((tx, rx), shared_permit) = (oneshot::channel(), Arc::new(Mutex::new(Some(permit))));
    let task_permit = Arc::clone(&shared_permit);
    let (slot_idx, slot_guard) = self.wasi_http_tasks.reserve_task_slot(Arc::clone(&shared_permit));
    let max_resp_bytes = self.caller_context.max_payload_bytes();
    let task = OutboundDispatchTask {
      req: WasiHttpOutboundHookRequest {
        method,
        url: url_str,
        scheme: Some(scheme_str.to_owned()),
        authority: Some(authority.to_owned()),
        path_with_query: Some(path_and_query.to_owned()),
        headers: raw_headers,
        body: stream_body,
        trailers: req_trailers_rx,
        max_response_bytes: max_resp_bytes,
        timeout: timeouts.overall(),
        between_bytes_timeout: timeouts.between_bytes,
      },
      direct_headers,
      buffered_body,
      local_target,
      outbound_hook,
      request_reservation: Some(request_reservation),
      budget: self.wasi_http_tasks.budget().clone(),
      wasi_http: self.wasi_http.clone(),
      policy,
      caller_context: Arc::clone(&self.caller_context),
      inherited_stack: current_active_plugin_stack(),
      current_chain_depth,
      timeouts,
      task_permit: Arc::clone(&task_permit),
    };
    let join = tokio::spawn(async move {
      let _slot_guard = slot_guard;
      let res = Box::pin(execute_outbound_request(task)).await;
      if res.is_err() {
        let _ = lock(&task_permit).take();
      }
      let _ = tx.send(res);
    });
    let abort_handle = join.abort_handle();
    self.wasi_http_tasks.bind_task_handle(slot_idx, abort_handle.clone());
    Ok(Ok(self.push_http(WasiHttpFutureIncomingResponse { state: OneShotFuture::Pending(rx), abort_handle: Some(abort_handle), permit: shared_permit })?))
  }
}
