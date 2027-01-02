use super::*;
use alloc::rc::Rc;
use cordis_package_wasm::wire::services::http::{is_forbidden_http_header, is_forbidden_http_trailer, is_valid_http_field_value, is_valid_http_token};
use core::cell::RefCell;
#[inline]
pub(super) fn validate_headers(headers: &HttpHeaders, is_trailer: bool) -> Result<(), HttpError> {
  if headers.is_empty() {
    return Ok(());
  }
  for (n, v) in headers.iter() {
    if !is_valid_http_token(n) {
      return Err(HttpError::InvalidHeader(String::from("invalid HTTP header name")));
    }
    if !is_valid_http_field_value(v) {
      return Err(HttpError::InvalidHeader(String::from("invalid HTTP header value")));
    }
    if is_forbidden_http_header(n) {
      return Err(HttpError::InvalidHeader(format!("forbidden HTTP header `{n}`")));
    }
    if is_trailer && is_forbidden_http_trailer(n) {
      return Err(HttpError::InvalidHeader(format!("forbidden HTTP trailer `{n}`")));
    }
  }
  Ok(())
}
#[inline]
pub(super) fn validate_head(status: u16, headers: &HttpHeaders) -> Result<(), HttpError> {
  if !(100..=599).contains(&status) { Err(HttpError::InvalidStatus(status)) } else { validate_headers(headers, false) }
}
#[doc(hidden)]
pub enum __StreamReadOutcome {
  Chunk(Vec<u8>),
  Closed,
  Failed(HttpError),
}
#[doc(hidden)]
pub struct __IncomingBodyState<S, B, F> {
  stream: Option<S>,
  body: Option<B>,
  future_trailers: Option<F>,
  trailers: Option<Result<Option<HttpHeaders>, HttpError>>,
  read_error: Option<HttpError>,
}
impl<S, B, F> __IncomingBodyState<S, B, F> {
  pub fn new(stream: S, body: B) -> Self {
    Self { stream: Some(stream), body: Some(body), future_trailers: None, trailers: None, read_error: None }
  }
  pub fn next_chunk(&mut self, mut read_fn: impl FnMut(&S) -> __StreamReadOutcome, finish_body: impl FnOnce(B) -> F) -> Result<Option<Vec<u8>>, HttpError> {
    if let Some(err) = &self.read_error {
      return Err(err.clone());
    }
    let Some(st) = self.stream.as_ref() else { return Ok(None) };
    loop {
      match read_fn(st) {
        __StreamReadOutcome::Chunk(c) if c.is_empty() => continue,
        __StreamReadOutcome::Chunk(c) => return Ok(Some(c)),
        __StreamReadOutcome::Closed => {
          drop(self.stream.take());
          self.future_trailers = self.body.take().map(finish_body);
          return Ok(None);
        }
        __StreamReadOutcome::Failed(err) => {
          drop(self.stream.take());
          drop(self.body.take());
          drop(self.future_trailers.take());
          self.read_error = Some(err.clone());
          return Err(err);
        }
      }
    }
  }
  pub fn trailers(&mut self, resolve_trailers: impl FnOnce(F) -> Result<Option<HttpHeaders>, HttpError>) -> Result<Option<HttpHeaders>, HttpError> {
    if let Some(err) = &self.read_error {
      return Err(err.clone());
    }
    if self.stream.is_some() || self.body.is_some() {
      return Err(transport_err(TRAILERS_BEFORE_EOF_ERR));
    }
    let Some(fut) = self.future_trailers.take() else { return self.trailers.clone().unwrap_or(Ok(None)) };
    let out = resolve_trailers(fut);
    self.trailers = Some(out.clone());
    out
  }
  pub fn drop_with(&mut self, finish_body: impl FnOnce(B) -> F) {
    drop(self.stream.take());
    drop(self.future_trailers.take());
    drop(self.body.take().map(finish_body));
  }
}
#[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
enum IncomingBodyInner {
  Wasi(__IncomingBodyState<wit::wasi::io::streams::InputStream, wit::wasi::http::types::IncomingBody, wit::wasi::http::types::FutureTrailers>),
  Memory { data: Vec<u8>, offset: usize, eof: bool, trailers: Option<HttpHeaders> },
}
#[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
pub struct IncomingBodyStream {
  is_request: bool,
  inner: IncomingBodyInner,
}
#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
pub struct IncomingBodyStream {
  is_request: bool,
  data: Vec<u8>,
  offset: usize,
  eof: bool,
  trailers: Option<HttpHeaders>,
}
impl IncomingBodyStream {
  pub fn read_to_end(&mut self, max_bytes: usize) -> Result<Vec<u8>, HttpError> {
    let mut out = Vec::new();
    while let Some(chunk) = self.next_chunk(65_536)? {
      let next = out.len().saturating_add(chunk.len());
      if next > max_bytes {
        return Err(if self.is_request { HttpError::RequestBodyTooLarge { size: next, limit: max_bytes } } else { HttpError::BodyTooLarge { size: next, limit: max_bytes } });
      }
      if out.is_empty() { out = chunk } else { out.extend_from_slice(&chunk) }
    }
    Ok(out)
  }
}
#[cfg(feature = "std")]
impl std::io::Read for IncomingBodyStream {
  fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
    crate::read_chunked_into(buf, |n| self.next_chunk(n))
  }
}
#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
enum NativeResponseSlot {
  Unstarted,
  Streaming(Response),
  Finished(Response),
  Aborted,
}
pub struct OutgoingBodyWriter {
  suppress_body: bool,
  #[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
  stream: Option<wit::wasi::io::streams::OutputStream>,
  #[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
  body: Option<wit::wasi::http::types::OutgoingBody>,
  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
  slot: Rc<RefCell<NativeResponseSlot>>,
}
impl OutgoingBodyWriter {
  pub fn write_chunk(&mut self, rem: &[u8]) -> Result<(), HttpError> {
    if rem.is_empty() || self.suppress_body {
      return Ok(());
    }
    crate::write_chunked_and_flush(self, rem, Self::write_single_chunk, Self::flush_stream)
  }
  pub fn write_str(&mut self, text: &str) -> Result<(), HttpError> {
    self.write_chunk(text.as_bytes())
  }
  pub fn finish(self) -> Result<(), HttpError> {
    self.finish_validated(None)
  }
  pub fn finish_with_trailers(self, trailers: impl Into<HttpHeaders>) -> Result<(), HttpError> {
    let trailers = trailers.into();
    validate_headers(&trailers, true)?;
    let trailers = (!self.suppress_body && !trailers.is_empty()).then_some(trailers);
    self.finish_validated(trailers)
  }
}
impl fmt::Write for OutgoingBodyWriter {
  fn write_str(&mut self, s: &str) -> fmt::Result {
    self.write_chunk(s.as_bytes()).map_err(|_| fmt::Error)
  }
}
#[cfg(feature = "std")]
impl std::io::Write for OutgoingBodyWriter {
  fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
    self.write_single_chunk(buf).map_err(|e| std::io::Error::other(e.to_string()))
  }
  fn flush(&mut self) -> std::io::Result<()> {
    self.flush_stream().map_err(|e| std::io::Error::other(e.to_string()))
  }
}
pub struct ResponseWriter {
  suppress_body: bool,
  extra_headers: HttpHeaders,
  #[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
  outparam: Rc<RefCell<Option<wit::wasi::http::types::ResponseOutparam>>>,
  #[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
  slot: Rc<RefCell<NativeResponseSlot>>,
}
impl ResponseWriter {
  pub(super) fn append_headers(&mut self, headers: HttpHeaders) {
    if self.extra_headers.is_empty() {
      self.extra_headers = headers;
    } else {
      for (k, v) in headers.iter() {
        self.extra_headers.append(k, v);
      }
    }
  }
  pub(super) fn suppress_body(&mut self) {
    self.suppress_body = true;
  }
  pub fn start(mut self, status: u16, headers: impl Into<HttpHeaders>) -> Result<OutgoingBodyWriter, HttpError> {
    let mut headers = headers.into();
    if !self.extra_headers.is_empty() {
      if headers.is_empty() {
        headers = core::mem::take(&mut self.extra_headers);
      } else {
        for (k, v) in self.extra_headers.iter() {
          headers.append(k, v);
        }
      }
    }
    validate_head(status, &headers)?;
    self.start_validated(status, headers)
  }
  pub fn send(self, response: Response) -> Result<(), HttpError> {
    let trailers = response.trailers.filter(|t| !t.is_empty());
    trailers.as_ref().map(|t| validate_headers(t, true)).transpose()?;
    let trailers = (!self.suppress_body).then_some(trailers).flatten();
    let mut writer = self.start(response.status, response.headers)?;
    writer.write_chunk(&response.body)?;
    writer.finish_validated(trailers)
  }
}
macro_rules! delegate_body {
  ($($fn:ident($($a:ident : $t:ty),*) -> $ret:ty => $op:ident($($c:expr),*);)*) => { $(pub fn $fn(&mut self, $($a: $t),*) -> $ret { self.body.$op($($c),*) })* };
}
impl StreamingResponse {
  delegate_body! {
    next_chunk(max_bytes: usize) -> Result<Option<Vec<u8>>, HttpError> => next_chunk(max_bytes);
    read_body_to_end(max_bytes: usize) -> Result<Vec<u8>, HttpError> => read_to_end(max_bytes);
    trailers() -> Result<Option<HttpHeaders>, HttpError> => trailers();
  }
}
pub struct PendingOutgoingResponse {
  #[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
  future: Option<wit::wasi::http::types::FutureIncomingResponse>,
}
pub type OutgoingResponseResult = Result<StreamingResponse, HttpError>;
pub fn start_request(request: &Request) -> Result<PendingOutgoingResponse, HttpError> {
  start_request_with_options(request, None)
}
pub fn send_streaming_with_options(request: &Request, options: Option<&RequestOptions>) -> Result<StreamingResponse, HttpError> {
  start_request_with_options(request, options)?.wait()
}
pub fn send_streaming(request: &Request) -> Result<StreamingResponse, HttpError> {
  send_streaming_with_options(request, None)
}
pub fn send_with_options(request: &Request, options: Option<&RequestOptions>, max_response_bytes: usize) -> Result<Response, HttpError> {
  let mut s = send_streaming_with_options(request, options)?;
  let (body, trailers) = (s.read_body_to_end(max_response_bytes)?, s.trailers()?);
  Ok(Response { status: s.status, headers: s.headers, body, trailers })
}
pub fn send(request: &Request) -> Result<Response, HttpError> {
  send_with_options(request, None, DEFAULT_MAX_HTTP_BODY_BYTES)
}
const NO_RESPONSE_ERR: &str = "streaming HTTP handler returned without starting a response";
const TRAILERS_BEFORE_EOF_ERR: &str = "cannot read HTTP trailers before body stream reaches EOF";
const STREAM_FINISHED_ERR: &str = "outgoing HTTP body stream already finished";
const WASI_CHUNK_BYTES: usize = 65_536;
pub fn wait_any(pending: &mut Vec<PendingOutgoingResponse>) -> Result<Option<(usize, OutgoingResponseResult)>, HttpError> {
  if pending.is_empty() {
    return Ok(None);
  }
  let idx = *poll_ready(pending)?.first().ok_or_else(|| transport_err("wasi:io/poll returned no ready responses"))?;
  Ok(Some((idx, pending.remove(idx).wait())))
}
#[doc(hidden)]
pub fn __wait_all_with<T, R>(mut pending: Vec<T>, mut poll_fn: impl FnMut(&[T]) -> Result<Vec<usize>, HttpError>, mut wait_fn: impl FnMut(T) -> Result<R, HttpError>) -> Vec<Result<R, HttpError>> {
  if pending.is_empty() {
    return Vec::new();
  }
  let len = pending.len();
  let mut indices: Vec<usize> = (0..len).collect();
  let mut results: Vec<Option<Result<R, HttpError>>> = (0..len).map(|_| None).collect();
  while !pending.is_empty() {
    if pending.len() == 1 {
      let orig = indices.pop().expect("non-empty indices");
      let item = pending.pop().expect("non-empty pending");
      results[orig] = Some(wait_fn(item));
      break;
    }
    let mut ready = match poll_fn(&pending) {
      Ok(mut r) => {
        r.retain(|&i| i < pending.len());
        if r.is_empty() {
          let err = transport_err("wasi:io/poll returned no ready responses");
          indices.drain(..).for_each(|i| results[i] = Some(Err(err.clone())));
          break;
        }
        r
      }
      Err(err) => {
        indices.drain(..).for_each(|i| results[i] = Some(Err(err.clone())));
        break;
      }
    };
    ready.sort_unstable_by(|a, b| b.cmp(a));
    ready.dedup();
    for idx in ready {
      let orig = indices.swap_remove(idx);
      let item = pending.swap_remove(idx);
      results[orig] = Some(wait_fn(item));
    }
  }
  results.into_iter().map(|o| o.unwrap_or_else(|| Err(transport_err("pending outgoing HTTP response missing result")))).collect()
}
pub fn wait_all(pending: Vec<PendingOutgoingResponse>) -> Vec<OutgoingResponseResult> {
  __wait_all_with(pending, poll_ready, PendingOutgoingResponse::wait)
}
#[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
mod imp {
  use super::*;
  use crate::wasi_http::wit::wasi::http::{outgoing_handler, types};
  use crate::wasi_http::wit::wasi::io::{poll, streams::StreamError};
  const AWAITED: &str = "pending outgoing HTTP response already awaited";
  macro_rules! wit_enum_conv {
    ($from_fn:ident, $to_fn:ident, $wit_ty:path, $sdk_ty:path; $($u:ident),+; other $o:ident) => {
      fn $from_fn(v: $wit_ty) -> $sdk_ty { use {$sdk_ty as S, $wit_ty as W}; match v { $(W::$u => S::$u,)+ W::$o(s) => S::$o(s) } }
      fn $to_fn(v: &$sdk_ty) -> $wit_ty { use {$sdk_ty as S, $wit_ty as W}; match v { $(S::$u => W::$u,)+ S::$o(s) => W::$o(s.clone()) } }
    };
  }
  wit_enum_conv!(from_wit_method, to_wit_method, types::Method, Method; Get, Head, Post, Put, Delete, Connect, Options, Trace, Patch; other Other);
  wit_enum_conv!(from_wit_scheme, to_wit_scheme, types::Scheme, Scheme; Http, Https; other Other);
  fn wit_ok<T>(r: Result<T, ()>, msg: &str) -> Result<T, HttpError> {
    r.map_err(|()| transport_err(msg))
  }
  fn set_opt<T>(v: Option<T>, f: impl FnOnce(T) -> Result<(), ()>, msg: &str) -> Result<(), HttpError> {
    v.map(|x| wit_ok(f(x), msg)).transpose().map(|_| ())
  }
  fn decode_headers(fields: &types::Fields) -> HttpHeaders {
    HttpHeaders::from_pairs(fields.entries().into_iter().map(|(k, v)| {
      let val = String::from_utf8(v).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned());
      (k, val)
    }))
  }
  fn encode_headers(headers: &HttpHeaders) -> Result<types::Fields, HttpError> {
    if headers.is_empty() {
      return Ok(types::Fields::new());
    }
    let pairs: Vec<(&str, &[u8])> = headers.iter().map(|(k, v)| (k, v.as_bytes())).collect();
    types::Fields::from_list(&pairs).map_err(|e| HttpError::InvalidHeader(format!("{e:?}")))
  }
  impl IncomingBodyStream {
    fn from_wit(is_request: bool, b: types::IncomingBody, err_msg: &str) -> Result<Self, HttpError> {
      Ok(Self { is_request, inner: IncomingBodyInner::Wasi(__IncomingBodyState::new(wit_ok(b.stream(), err_msg)?, b)) })
    }
    pub(in super::super) fn from_buffered_request(data: Vec<u8>, trailers: Option<HttpHeaders>) -> Self {
      Self { is_request: true, inner: IncomingBodyInner::Memory { data, offset: 0, eof: false, trailers: trailers.filter(|t| !t.is_empty()) } }
    }
    pub fn next_chunk(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, HttpError> {
      match &mut self.inner {
        IncomingBodyInner::Wasi(state) => {
          let limit = max_bytes.clamp(1, WASI_CHUNK_BYTES) as u64;
          state.next_chunk(
            |st| match st.blocking_read(limit) {
              Ok(c) => __StreamReadOutcome::Chunk(c),
              Err(StreamError::Closed) => __StreamReadOutcome::Closed,
              Err(StreamError::LastOperationFailed(err)) => {
                __StreamReadOutcome::Failed(types::http_error_code(&err).map_or_else(|| transport_err("HTTP stream operation failed"), |c| map_wit_error_code(&c)))
              }
            },
            types::IncomingBody::finish,
          )
        }
        IncomingBodyInner::Memory { data, offset, eof, .. } => {
          let chunk = crate::take_memory_chunk(data, offset, max_bytes);
          if chunk.is_none() {
            *eof = true;
          }
          Ok(chunk)
        }
      }
    }
    pub fn trailers(&mut self) -> Result<Option<HttpHeaders>, HttpError> {
      match &mut self.inner {
        IncomingBodyInner::Wasi(state) => state.trailers(|fut| {
          fut.subscribe().block();
          let res = fut.get().ok_or_else(|| transport_err("incoming HTTP trailers not ready after block"))?.map_err(|()| transport_err("incoming HTTP trailers already consumed"));
          res.and_then(|r| r.map_err(|e| map_wit_error_code(&e))).map(|f| f.map(|f| decode_headers(&f)).filter(|h| !h.is_empty()))
        }),
        IncomingBodyInner::Memory { eof, trailers, .. } => {
          if !*eof {
            Err(transport_err(TRAILERS_BEFORE_EOF_ERR))
          } else {
            Ok(trailers.clone())
          }
        }
      }
    }
  }
  impl Drop for IncomingBodyStream {
    fn drop(&mut self) {
      if let IncomingBodyInner::Wasi(state) = &mut self.inner {
        state.drop_with(types::IncomingBody::finish);
      }
    }
  }
  fn map_write_stream_err(e: StreamError) -> HttpError {
    match e {
      StreamError::Closed => transport_err("outgoing HTTP body stream closed unexpectedly"),
      StreamError::LastOperationFailed(e) => types::http_error_code(&e).map_or_else(|| transport_err("HTTP stream operation failed"), |c| map_wit_error_code(&c)),
    }
  }
  impl OutgoingBodyWriter {
    pub(super) fn write_single_chunk(&mut self, buf: &[u8]) -> Result<usize, HttpError> {
      if buf.is_empty() {
        return Ok(0);
      }
      if self.suppress_body {
        return Ok(buf.len());
      }
      let st = self.stream.as_ref().ok_or_else(|| transport_err(STREAM_FINISHED_ERR))?;
      loop {
        match usize::try_from(st.check_write().map_err(map_write_stream_err)?).unwrap_or(usize::MAX) {
          0 => st.subscribe().block(),
          avail => {
            let n = avail.min(WASI_CHUNK_BYTES).min(buf.len());
            st.write(&buf[..n]).map_err(map_write_stream_err)?;
            return Ok(n);
          }
        }
      }
    }
    pub(super) fn flush_stream(&mut self) -> Result<(), HttpError> {
      if self.suppress_body {
        return Ok(());
      }
      let st = self.stream.as_ref().ok_or_else(|| transport_err(STREAM_FINISHED_ERR))?;
      st.blocking_flush().map_err(map_write_stream_err)
    }
    pub(super) fn finish_validated(mut self, trailers: Option<HttpHeaders>) -> Result<(), HttpError> {
      let encoded = trailers.as_ref().map(encode_headers).transpose()?;
      self.stream = None;
      self.body.take().map(|b| types::OutgoingBody::finish(b, encoded).map_err(|e| map_wit_error_code(&e))).transpose().map(|_| ())
    }
  }
  impl ResponseWriter {
    fn from_out(out: types::ResponseOutparam, suppress_body: bool) -> (Rc<RefCell<Option<types::ResponseOutparam>>>, Self) {
      let slot = Rc::new(RefCell::new(Some(out)));
      (Rc::clone(&slot), Self { suppress_body, extra_headers: HttpHeaders::new(), outparam: slot })
    }
    pub(super) fn start_validated(self, status: u16, headers: HttpHeaders) -> Result<OutgoingBodyWriter, HttpError> {
      const CONSUMED: &str = "response-outparam already consumed";
      if self.outparam.borrow().is_none() {
        return Err(transport_err(CONSUMED));
      }
      let out_resp = types::OutgoingResponse::new(encode_headers(&headers)?);
      out_resp.set_status_code(status).map_err(|()| HttpError::InvalidStatus(status))?;
      let body = wit_ok(out_resp.body(), "failed to acquire outgoing HTTP response body")?;
      let stream = wit_ok(body.write(), "failed to open outgoing HTTP response stream")?;
      types::ResponseOutparam::set(self.outparam.borrow_mut().take().ok_or_else(|| transport_err(CONSUMED))?, Ok(out_resp));
      Ok(OutgoingBodyWriter { suppress_body: self.suppress_body, body: Some(body), stream: Some(stream) })
    }
  }
  fn write_response_out(response_out: types::ResponseOutparam, resp: Response, suppress_body: bool) {
    let (slot, writer) = ResponseWriter::from_out(response_out, suppress_body);
    if let Err(err) = writer.send(resp)
      && let Some(out) = slot.borrow_mut().take()
    {
      let _ = ResponseWriter::from_out(out, suppress_body).1.send(err.to_response());
    }
  }
  fn dispatch_incoming(r: types::IncomingRequest, response_out: types::ResponseOutparam, run: impl FnOnce(StreamingRequest, types::ResponseOutparam, bool)) {
    let (method, path_with_query, scheme, authority, headers) =
      (from_wit_method(r.method()), r.path_with_query().unwrap_or_else(|| String::from("/")), r.scheme().map(from_wit_scheme), r.authority(), decode_headers(&r.headers()));
    let is_head = method == Method::Head;
    match wit_ok(r.consume(), "failed to consume incoming HTTP request body").and_then(|b| IncomingBodyStream::from_wit(true, b, "failed to open incoming HTTP body stream")) {
      Ok(body) => run(StreamingRequest { method, path_with_query, scheme, authority, headers, body, extensions: Extensions::new() }, response_out, is_head),
      Err(err) => write_response_out(response_out, err.to_response(), is_head),
    }
  }
  pub fn handle_incoming<H: HttpHandler>(request: types::IncomingRequest, response_out: types::ResponseOutparam) {
    dispatch_incoming(request, response_out, |mut req, out, is_head| {
      let resp = req.body.read_to_end(H::max_request_body_bytes()).map_or_else(|e| e.to_response(), |body| H::handle(req.map_body(|_| body)).into_response());
      write_response_out(out, resp, is_head);
    });
  }
  pub fn handle_streaming_incoming<H: StreamingHttpHandler>(request: types::IncomingRequest, response_out: types::ResponseOutparam) {
    dispatch_incoming(request, response_out, |req, out, is_head| {
      let (slot, writer) = ResponseWriter::from_out(out, is_head);
      let res = H::handle(req, writer);
      if let Some(out) = slot.borrow_mut().take() {
        write_response_out(out, res.err().map_or_else(|| Response::internal_error(NO_RESPONSE_ERR), |e| e.to_response()), is_head);
      }
    });
  }
  fn build_outgoing_request(request: &Request, options: Option<&RequestOptions>) -> Result<(types::OutgoingRequest, Option<types::RequestOptions>), HttpError> {
    let out_req = types::OutgoingRequest::new(encode_headers(&request.headers)?);
    wit_ok(out_req.set_method(&to_wit_method(&request.method)), "invalid outgoing HTTP method")?;
    wit_ok(out_req.set_path_with_query(Some(&request.path_with_query)), "invalid outgoing HTTP path")?;
    set_opt(request.scheme.as_ref(), |s| out_req.set_scheme(Some(&to_wit_scheme(s))), "invalid outgoing HTTP scheme")?;
    set_opt(request.authority.as_deref(), |a| out_req.set_authority(Some(a)), "invalid outgoing HTTP authority")?;
    let Some(opts) = options else { return Ok((out_req, None)) };
    let o = types::RequestOptions::new();
    set_opt(opts.connect_timeout_ns, |d| o.set_connect_timeout(Some(d)), "failed to set connect timeout")?;
    set_opt(opts.first_byte_timeout_ns, |d| o.set_first_byte_timeout(Some(d)), "failed to set first-byte timeout")?;
    set_opt(opts.between_bytes_timeout_ns, |d| o.set_between_bytes_timeout(Some(d)), "failed to set between-bytes timeout")?;
    Ok((out_req, Some(o)))
  }
  impl PendingOutgoingResponse {
    pub fn is_ready(&self) -> Result<bool, HttpError> {
      Ok(self.future.as_ref().is_some_and(|fut| fut.subscribe().ready()))
    }
    pub fn try_take(&mut self) -> Result<Option<StreamingResponse>, HttpError> {
      let Some(fut) = self.future.as_ref() else { return Err(transport_err(AWAITED)) };
      let Some(res) = fut.get() else { return Ok(None) };
      self.future = None;
      let resp = res.map_err(|()| transport_err("outgoing HTTP response already consumed"))?.map_err(|e| map_wit_error_code(&e))?;
      let (status, headers) = (resp.status(), decode_headers(&resp.headers()));
      let body = IncomingBodyStream::from_wit(false, wit_ok(resp.consume(), "failed to consume incoming HTTP response body")?, "failed to open incoming HTTP response body stream")?;
      Ok(Some(StreamingResponse { status, headers, body, trailers: None }))
    }
    pub fn wait(mut self) -> Result<StreamingResponse, HttpError> {
      self.future.as_ref().ok_or_else(|| transport_err(AWAITED))?.subscribe().block();
      self.try_take()?.ok_or_else(|| transport_err("outgoing HTTP response not ready after block"))
    }
  }
  pub(super) fn poll_ready_impl(pending: &[PendingOutgoingResponse]) -> Result<Vec<usize>, HttpError> {
    let mut pollables = Vec::with_capacity(pending.len());
    for item in pending {
      pollables.push(item.future.as_ref().ok_or_else(|| transport_err(AWAITED))?.subscribe());
    }
    let refs: Vec<_> = pollables.iter().collect();
    let ready = poll::poll(&refs);
    let mut out = Vec::with_capacity(ready.len());
    for idx in ready {
      let i = idx as usize;
      if i < pending.len() {
        out.push(i);
      }
    }
    Ok(out)
  }
  pub(super) fn start_request_impl(request: &Request, options: Option<&RequestOptions>) -> Result<PendingOutgoingResponse, HttpError> {
    if request.body.is_empty() {
      let (out_req, wit_opts) = build_outgoing_request(request, options)?;
      return Ok(PendingOutgoingResponse { future: Some(outgoing_handler::handle(out_req, wit_opts).map_err(|e| map_wit_error_code(&e))?) });
    }
    let (mut writer, pending) = start_streaming_impl(request, options)?;
    writer.write_chunk(&request.body)?;
    writer.finish().map(|()| pending)
  }
  pub(super) fn start_streaming_impl(request: &Request, options: Option<&RequestOptions>) -> Result<(OutgoingBodyWriter, PendingOutgoingResponse), HttpError> {
    let (out_req, wit_opts) = build_outgoing_request(request, options)?;
    let out_body = wit_ok(out_req.body(), "failed to acquire outgoing HTTP request body")?;
    let stream = wit_ok(out_body.write(), "failed to open outgoing HTTP request stream")?;
    let future = Some(outgoing_handler::handle(out_req, wit_opts).map_err(|e| map_wit_error_code(&e))?);
    Ok((OutgoingBodyWriter { suppress_body: false, stream: Some(stream), body: Some(out_body) }, PendingOutgoingResponse { future }))
  }
}
#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
mod imp {
  use super::*;
  impl IncomingBodyStream {
    pub fn from_request_bytes(data: impl Into<Vec<u8>>) -> Self {
      Self { is_request: true, data: data.into(), offset: 0, eof: false, trailers: None }
    }
    pub(in super::super) fn from_buffered_request(data: Vec<u8>, trailers: Option<HttpHeaders>) -> Self {
      Self { is_request: true, data, offset: 0, eof: false, trailers: trailers.filter(|t| !t.is_empty()) }
    }
    pub fn from_response_bytes(data: impl Into<Vec<u8>>) -> Self {
      Self { is_request: false, data: data.into(), offset: 0, eof: false, trailers: None }
    }
    pub fn with_trailers(mut self, trailers: impl Into<HttpHeaders>) -> Self {
      self.trailers = Some(trailers.into()).filter(|t| !t.is_empty());
      self
    }
    pub fn next_chunk(&mut self, max_bytes: usize) -> Result<Option<Vec<u8>>, HttpError> {
      let chunk = crate::take_memory_chunk(&mut self.data, &mut self.offset, max_bytes);
      if chunk.is_none() {
        self.eof = true;
      }
      Ok(chunk)
    }
    pub fn trailers(&mut self) -> Result<Option<HttpHeaders>, HttpError> {
      if !self.eof { Err(transport_err(TRAILERS_BEFORE_EOF_ERR)) } else { Ok(self.trailers.clone()) }
    }
  }
  const STREAM_ABORTED_ERR: &str = "outgoing HTTP body stream dropped without finishing";
  impl OutgoingBodyWriter {
    pub(super) fn write_single_chunk(&mut self, buf: &[u8]) -> Result<usize, HttpError> {
      if buf.is_empty() {
        return Ok(0);
      }
      if self.suppress_body {
        return Ok(buf.len());
      }
      let n = buf.len().min(WASI_CHUNK_BYTES);
      match &mut *self.slot.borrow_mut() {
        NativeResponseSlot::Streaming(resp) => {
          resp.body.extend_from_slice(&buf[..n]);
          Ok(n)
        }
        _ => Err(transport_err(STREAM_FINISHED_ERR)),
      }
    }
    pub(super) fn flush_stream(&mut self) -> Result<(), HttpError> {
      if self.suppress_body {
        return Ok(());
      }
      match &*self.slot.borrow() {
        NativeResponseSlot::Streaming(_) => Ok(()),
        _ => Err(transport_err(STREAM_FINISHED_ERR)),
      }
    }
    pub(super) fn finish_validated(self, trailers: Option<HttpHeaders>) -> Result<(), HttpError> {
      let mut slot = self.slot.borrow_mut();
      match core::mem::replace(&mut *slot, NativeResponseSlot::Aborted) {
        NativeResponseSlot::Streaming(mut resp) => {
          resp.trailers = trailers;
          *slot = NativeResponseSlot::Finished(resp);
          Ok(())
        }
        other => {
          *slot = other;
          Err(transport_err(STREAM_FINISHED_ERR))
        }
      }
    }
  }
  impl Drop for OutgoingBodyWriter {
    fn drop(&mut self) {
      let mut slot = self.slot.borrow_mut();
      if matches!(*slot, NativeResponseSlot::Streaming(_)) {
        *slot = NativeResponseSlot::Aborted;
      }
    }
  }
  impl ResponseWriter {
    pub(super) fn start_validated(self, status: u16, headers: HttpHeaders) -> Result<OutgoingBodyWriter, HttpError> {
      *self.slot.borrow_mut() = NativeResponseSlot::Streaming(Response { status, headers, body: Vec::new(), trailers: None });
      Ok(OutgoingBodyWriter { suppress_body: self.suppress_body, slot: self.slot })
    }
  }
  macro_rules! unsup_outgoing {
    ($($vis:vis fn $name:ident ($($args:tt)*) -> $ret:ty;)*) => {
      $($vis fn $name($($args)*) -> Result<$ret, HttpError> {
        Err(HttpError::Unsupported("wasi:http/outgoing-handler@0.2.0 requires wasm32 with the `wasi-http` feature"))
      })*
    };
  }
  impl PendingOutgoingResponse {
    unsup_outgoing! { pub fn is_ready(&self) -> bool; pub fn try_take(&mut self) -> Option<StreamingResponse>; pub fn wait(self) -> StreamingResponse; }
  }
  unsup_outgoing! {
    pub(super) fn poll_ready_impl(_p: &[PendingOutgoingResponse]) -> Vec<usize>;
    pub(super) fn start_request_impl(_r: &Request, _o: Option<&RequestOptions>) -> PendingOutgoingResponse;
    pub(super) fn start_streaming_impl(_r: &Request, _o: Option<&RequestOptions>) -> (OutgoingBodyWriter, PendingOutgoingResponse);
  }
  pub(in super::super) fn run_in_memory_streaming(r: Request, run: impl FnOnce(StreamingRequest, ResponseWriter) -> Result<(), HttpError>) -> Result<Response, HttpError> {
    let is_head = r.method == Method::Head;
    let slot = Rc::new(RefCell::new(NativeResponseSlot::Unstarted));
    run(r.map_body(IncomingBodyStream::from_request_bytes), ResponseWriter { suppress_body: is_head, extra_headers: HttpHeaders::new(), slot: Rc::clone(&slot) })?;
    match core::mem::replace(&mut *slot.borrow_mut(), NativeResponseSlot::Aborted) {
      NativeResponseSlot::Finished(resp) => Ok(resp),
      NativeResponseSlot::Unstarted => Err(transport_err(NO_RESPONSE_ERR)),
      NativeResponseSlot::Streaming(_) | NativeResponseSlot::Aborted => Err(transport_err(STREAM_ABORTED_ERR)),
    }
  }
  pub fn dispatch_streaming_handler<H: StreamingHttpHandler>(request: Request) -> Result<Response, HttpError> {
    run_in_memory_streaming(request, H::handle)
  }
}
pub fn poll_ready(pending: &[PendingOutgoingResponse]) -> Result<Vec<usize>, HttpError> {
  if pending.is_empty() { Ok(Vec::new()) } else { imp::poll_ready_impl(pending) }
}
pub fn start_request_with_options(request: &Request, options: Option<&RequestOptions>) -> Result<PendingOutgoingResponse, HttpError> {
  validate_headers(&request.headers, false)?;
  imp::start_request_impl(request, options)
}
pub fn start_streaming_request(request: &Request, options: Option<&RequestOptions>) -> Result<(OutgoingBodyWriter, PendingOutgoingResponse), HttpError> {
  validate_headers(&request.headers, false)?;
  imp::start_streaming_impl(request, options)
}
#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
pub use imp::dispatch_streaming_handler;
#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
pub(super) use imp::run_in_memory_streaming;
#[cfg(all(target_arch = "wasm32", feature = "wasi-http"))]
#[doc(hidden)]
pub use imp::{handle_incoming as __handle_wasi_incoming, handle_streaming_incoming as __handle_wasi_streaming_incoming};
