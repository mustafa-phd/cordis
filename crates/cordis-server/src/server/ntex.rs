use super::dispatch::{check_early_reject, early_response, execute_http_pipeline_with_snap, single_content_length};
use super::{DispatchSnapshot, Res, ServerState};
use crate::request::{IncomingBody, Request, payload_too_large};
use crate::response::{FinalizedBody, HttpResponseData, ResponseTrailers};
use crate::{Headers, NativeBytes, ServerError};
use bytes::Bytes;
use cordis_core::FastBuildHasher;
use cordis_http::bytes_to_native;
use futures_util::{Stream, StreamExt, future::Either};
use ntex::http::body::{Body, SizedStream};
use ntex::http::header::{self, HeaderValue};
use ntex::http::{ConnectionType, HttpServiceConfig, KeepAlive, StatusCode, Version};
use ntex::web::{self, HttpResponse};
use ntex::{SharedCfg, time::Seconds};
use std::cell::RefCell;
use std::collections::HashMap;
use std::future::Future;
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll};
use std::thread::ThreadId;
use std::{pin::Pin, rc::Rc};
use tokio::sync::{mpsc, oneshot};

type NtexBoxErr = Rc<dyn std::error::Error>;
pub(super) enum ServerListener {
  Tcp(std::net::TcpListener),
  #[cfg(unix)]
  Unix(std::os::unix::net::UnixListener),
}
pub(super) fn run_ntex(
  st: Arc<ServerState>, listener: ServerListener, #[cfg(feature = "tls")] tls: Option<ntex::tls::server::TlsServerConfig>, workers: usize,
  rtx: oneshot::Sender<Result<(ntex::server::Server, ntex::rt::System), String>>,
) {
  ntex::rt::System::new("cordis-server", ntex::rt::DefaultRuntime).block_on(async move {
    let secs = |ms: u64| Seconds(ms.div_ceil(1000).min(u16::MAX as u64) as u16);
    let ka = if st.config.keep_alive_ms == 0 { KeepAlive::Disabled } else { KeepAlive::Timeout(secs(st.config.keep_alive_ms)) };
    let mut hcfg = HttpServiceConfig::new().set_request_target_validation(true).set_request_target_normalization(false).set_keepalive(ka).set_client_timeout(secs(st.config.client_request_timeout_ms));
    hcfg = if st.config.max_header_bytes > 65_535 { hcfg.set_max_buf_size(st.config.max_header_bytes.saturating_add(4096)) } else { hcfg };
    let (scfg, sf) = (SharedCfg::new("cordis-server").add(hcfg), Arc::clone(&st));
    let mut b = web::HttpServer::new(async move |_| {
      let s = Arc::clone(&sf);
      ntex::service::fn_service(move |r: ntex::http::Request| {
        let (s, snap) = (Arc::clone(&s), s.load_dispatch());
        async move { Ok::<_, ntex::http::error::HttpError>(handle_ntex_request(s, snap, r).await) }
      })
    })
    .workers(workers)
    .disable_signals();
    b = if st.config.max_connections > 0 { b.max_connections(st.config.max_connections) } else { b };
    let res = match listener {
      ServerListener::Tcp(l) => {
        #[cfg(feature = "tls")]
        if let Some(t) = tls.as_ref() {
          b.listen_tls(l, t, ntex::tls::Rustls, scfg)
        } else {
          b.listen(l, scfg)
        }
        #[cfg(not(feature = "tls"))]
        b.listen(l, scfg)
      }
      #[cfg(unix)]
      ServerListener::Unix(l) => b.listen_uds(l, scfg),
    };
    match res {
      Ok(b) => {
        let srv = b.run();
        let _ = rtx.send(Ok((srv.clone(), ntex::rt::System::current())));
        let _ = srv.await;
      }
      Err(e) => _ = rtx.send(Err(e.to_string())),
    }
  });
}
const SLAB_SHRINK_THRESHOLD: usize = 256;
enum SlabCmd {
  Promote { id: u64, tx: mpsc::Sender<Res<NativeBytes>> },
  Drop(u64),
}
struct PayloadBridge {
  cmd_tx: mpsc::UnboundedSender<SlabCmd>,
}
struct PayloadEntry {
  pre: [Option<NativeBytes>; 2],
  payload: ntex::http::Payload,
}
impl PayloadEntry {
  #[inline]
  fn take_pre(&mut self) -> Option<NativeBytes> {
    self.pre[0].take().or_else(|| self.pre[1].take())
  }
}
struct PayloadSlab {
  entries: HashMap<u64, PayloadEntry, FastBuildHasher>,
  next_id: u64,
  bridge: Option<Arc<PayloadBridge>>,
}
impl PayloadSlab {
  fn new() -> Self {
    Self { entries: HashMap::with_hasher(FastBuildHasher::default()), next_id: 1, bridge: None }
  }
  #[inline]
  fn ensure_bridge(&mut self) -> Arc<PayloadBridge> {
    if let Some(bridge) = self.bridge.as_ref().filter(|b| !b.cmd_tx.is_closed()) {
      return Arc::clone(bridge);
    }
    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<SlabCmd>();
    ntex::rt::spawn(async move {
      while let Some(cmd) = cmd_rx.recv().await {
        match cmd {
          SlabCmd::Drop(id) => slab_remove(id),
          SlabCmd::Promote { id, tx } => match slab_take(id) {
            Some(entry) => {
              ntex::rt::spawn(drain_promoted_payload(entry.pre, entry.payload, tx));
            }
            None => {
              let _ = tx.try_send(Err(ServerError::internal("payload slab slot missing")));
            }
          },
        }
      }
    });
    let bridge = Arc::new(PayloadBridge { cmd_tx });
    self.bridge = Some(Arc::clone(&bridge));
    bridge
  }
  fn insert(&mut self, pre: [Option<NativeBytes>; 2], payload: ntex::http::Payload) -> (u64, Arc<PayloadBridge>) {
    let bridge = self.ensure_bridge();
    let id = self.next_id;
    self.next_id = self.next_id.wrapping_add(1).max(1);
    self.entries.insert(id, PayloadEntry { pre, payload });
    (id, bridge)
  }
  #[inline]
  fn release(&mut self, id: u64) -> Option<PayloadEntry> {
    let old = self.entries.remove(&id);
    if self.entries.capacity() > SLAB_SHRINK_THRESHOLD && self.entries.len().saturating_mul(4) < self.entries.capacity() {
      self.entries.shrink_to(self.entries.len().saturating_mul(2).max(64));
    }
    old
  }
}
thread_local! {
  static THIS_THREAD_ID: ThreadId = std::thread::current().id();
  static PAYLOAD_SLAB: RefCell<PayloadSlab> = RefCell::new(PayloadSlab::new());
}
#[inline(always)]
fn current_thread_id() -> ThreadId {
  THIS_THREAD_ID.with(|&id| id)
}
fn slab_take(id: u64) -> Option<PayloadEntry> {
  PAYLOAD_SLAB.with(|cell| cell.borrow_mut().release(id))
}
fn slab_remove(id: u64) {
  drop(slab_take(id));
}
async fn drain_promoted_payload(pre: [Option<NativeBytes>; 2], mut payload: ntex::http::Payload, tx: mpsc::Sender<Res<NativeBytes>>) {
  for chunk in pre.into_iter().flatten() {
    if tx.send(Ok(chunk)).await.is_err() {
      return;
    }
  }
  while let Ok(permit) = tx.reserve().await {
    let (next, closed) = (payload.next(), tx.closed());
    futures_util::pin_mut!(next, closed);
    let Either::Left((Some(c), _)) = futures_util::future::select(next, closed).await else { break };
    permit.send(c.map_err(|e| ServerError::internal(format!("payload read: {e}"))));
  }
}
pub(crate) struct NtexPayloadHandle {
  owner: ThreadId,
  id: u64,
  bridge: Arc<PayloadBridge>,
}
impl Drop for NtexPayloadHandle {
  fn drop(&mut self) {
    let id = std::mem::replace(&mut self.id, 0);
    if id == 0 {
      return;
    }
    if current_thread_id() == self.owner {
      slab_remove(id);
    } else {
      let _ = self.bridge.cmd_tx.send(SlabCmd::Drop(id));
    }
  }
}
impl NtexPayloadHandle {
  fn promote(&mut self) -> mpsc::Receiver<Res<NativeBytes>> {
    let id = std::mem::replace(&mut self.id, 0);
    let (tx, rx) = mpsc::channel::<Res<NativeBytes>>(4);
    if id != 0
      && let Err(mpsc::error::SendError(SlabCmd::Promote { tx, .. })) = self.bridge.cmd_tx.send(SlabCmd::Promote { id, tx })
    {
      let _ = tx.try_send(Err(ServerError::internal("payload worker unavailable")));
    }
    rx
  }
  fn into_state(mut self) -> SlabStreamState {
    if current_thread_id() == self.owner { SlabStreamState::Local(self) } else { SlabStreamState::Promoted(self.promote()) }
  }
  pub(crate) fn into_stream(self, limit: Option<usize>) -> impl Stream<Item = Res<Bytes>> + Send + Unpin + 'static {
    SlabPayloadStream { state: self.into_state(), limit, seen: 0 }
  }
  pub(crate) fn read_all(self, limit: Option<usize>) -> impl Future<Output = Res<Bytes>> + Send + 'static {
    SlabReadAll { state: self.into_state(), limit, acc: cordis_http::ChunkBatch::default() }
  }
}
enum SlabStreamState {
  Local(NtexPayloadHandle),
  Promoted(mpsc::Receiver<Res<NativeBytes>>),
  Done,
}
impl SlabStreamState {
  fn poll_next_native(&mut self, cx: &mut Context<'_>) -> Poll<Option<Res<NativeBytes>>> {
    loop {
      match self {
        Self::Done => return Poll::Ready(None),
        Self::Local(handle) => {
          if current_thread_id() != handle.owner {
            let rx = handle.promote();
            *self = Self::Promoted(rx);
            continue;
          }
          let id = handle.id;
          let (poll_res, dropped) = PAYLOAD_SLAB.with(|cell| {
            let mut slab = cell.borrow_mut();
            let Some(entry) = slab.entries.get_mut(&id) else {
              return (Poll::Ready(Some(Err(ServerError::internal("payload slab slot missing")))), None);
            };
            if let Some(chunk) = entry.take_pre() {
              return (Poll::Ready(Some(Ok(chunk))), None);
            }
            match Pin::new(&mut entry.payload).poll_next(cx) {
              Poll::Pending => (Poll::Pending, None),
              Poll::Ready(Some(Ok(chunk))) => (Poll::Ready(Some(Ok(chunk))), None),
              Poll::Ready(Some(Err(e))) => (Poll::Ready(Some(Err(ServerError::internal(format!("payload read: {e}"))))), slab.release(id)),
              Poll::Ready(None) => (Poll::Ready(None), slab.release(id)),
            }
          });
          drop(dropped);
          if matches!(poll_res, Poll::Ready(None | Some(Err(_)))) {
            handle.id = 0;
            *self = Self::Done;
          }
          return poll_res;
        }
        Self::Promoted(rx) => {
          let res = rx.poll_recv(cx);
          if matches!(res, Poll::Ready(None | Some(Err(_)))) {
            *self = Self::Done;
          }
          return res;
        }
      }
    }
  }
}
struct SlabPayloadStream {
  state: SlabStreamState,
  limit: Option<usize>,
  seen: usize,
}
impl Stream for SlabPayloadStream {
  type Item = Res<Bytes>;
  fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    let this = self.get_mut();
    match this.state.poll_next_native(cx) {
      Poll::Pending => Poll::Pending,
      Poll::Ready(None) => Poll::Ready(None),
      Poll::Ready(Some(Err(e))) => Poll::Ready(Some(Err(e))),
      Poll::Ready(Some(Ok(chunk))) => {
        if this.limit.is_some_and(|max| this.seen.saturating_add(chunk.len()) > max) {
          this.state = SlabStreamState::Done;
          return Poll::Ready(Some(Err(payload_too_large())));
        }
        this.seen += chunk.len();
        Poll::Ready(Some(Ok(Bytes::from_owner(chunk))))
      }
    }
  }
}
struct SlabReadAll {
  state: SlabStreamState,
  limit: Option<usize>,
  acc: cordis_http::ChunkBatch<NativeBytes>,
}
impl Future for SlabReadAll {
  type Output = Res<Bytes>;
  fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    let this = self.get_mut();
    loop {
      match this.state.poll_next_native(cx) {
        Poll::Pending => return Poll::Pending,
        Poll::Ready(None) => return Poll::Ready(Ok(std::mem::take(&mut this.acc).into_option().map_or_else(Bytes::new, Bytes::from_owner))),
        Poll::Ready(Some(Err(e))) => return Poll::Ready(Err(e)),
        Poll::Ready(Some(Ok(chunk))) => {
          if this.limit.is_some_and(|max| this.acc.len().saturating_add(chunk.len()) > max) {
            this.state = SlabStreamState::Done;
            return Poll::Ready(Err(payload_too_large()));
          }
          this.acc.push(chunk);
        }
      }
    }
  }
}
fn insert_slab_body(pre: [Option<NativeBytes>; 2], payload: ntex::http::Payload) -> IncomingBody {
  let owner = current_thread_id();
  let (id, bridge) = PAYLOAD_SLAB.with(|cell| cell.borrow_mut().insert(pre, payload));
  IncomingBody::NtexSlabUnique(NtexPayloadHandle { owner, id, bridge })
}
fn poll_ntex_body_eager(mut payload: ntex::http::Payload) -> IncomingBody {
  bail_if!(matches!(payload, ntex::http::Payload::None), IncomingBody::Empty);
  let mut cx = Context::from_waker(std::task::Waker::noop());
  let first = loop {
    match Pin::new(&mut payload).poll_next(&mut cx) {
      Poll::Ready(None) => return IncomingBody::Empty,
      Poll::Ready(Some(Err(e))) => return IncomingBody::PayloadError(Box::new((None, ServerError::internal(format!("payload read: {e}"))))),
      Poll::Ready(Some(Ok(c))) if c.is_empty() => {}
      Poll::Ready(Some(Ok(c))) => break c,
      Poll::Pending => return insert_slab_body([None, None], payload),
    }
  };
  loop {
    match Pin::new(&mut payload).poll_next(&mut cx) {
      Poll::Ready(None) => return IncomingBody::Buffered(first),
      Poll::Ready(Some(Err(e))) => return IncomingBody::PayloadError(Box::new((Some(first), ServerError::internal(format!("payload read: {e}"))))),
      Poll::Ready(Some(Ok(c))) if c.is_empty() => {}
      Poll::Ready(Some(Ok(second))) => return insert_slab_body([Some(first), Some(second)], payload),
      Poll::Pending => return insert_slab_body([Some(first), None], payload),
    }
  }
}
async fn handle_ntex_request(state: Arc<ServerState>, snap: Arc<DispatchSnapshot>, mut nreq: ntex::http::Request) -> HttpResponse {
  type NoH2Trailers = fn(ntex::http::HeaderMap) -> Result<(), std::io::Error>;
  let version = nreq.version();
  let hbytes = if state.config.max_header_bytes > 0 { nreq.headers().iter().fold(0usize, |acc, (k, v)| acc.saturating_add(k.as_str().len() + v.as_bytes().len() + 4)) } else { 0 };
  if let Some(early) = check_early_reject(&state, hbytes, version != Version::HTTP_2) {
    return encode_ntex_response(early, version, None::<NoH2Trailers>);
  }
  let bad_req = || encode_ntex_response(early_response(400, b"Bad Request", version != Version::HTTP_2), version, None::<NoH2Trailers>);
  let authority = match (nreq.head().authority(), nreq.uri().authority().map(ntex::url::Authority::as_str)) {
    (Some(a), Some(b)) if !a.eq_ignore_ascii_case(b) => return bad_req(),
    (a, b) => a.or(b),
  };
  let insert_host = match cordis_integrity::validate_authority_and_host(authority, nreq.headers().get_all(&header::HOST).map(HeaderValue::as_bytes)) {
    Ok(Some(auth)) if !nreq.headers().contains_key(&header::HOST) => HeaderValue::from_str(auth).ok(),
    Ok(_) => None,
    Err(_) => return bad_req(),
  };
  let h2_trailers = nreq.head().stream().cloned().map(|s| move |hdrs: ntex::http::HeaderMap| s.send_trailers(&hdrs).map_err(|e| std::io::Error::other(e.to_string())));
  let inc = poll_ntex_body_eager(nreq.take_payload());
  let (peer_ip, uri) = (nreq.peer_addr().map(|a| a.ip()), nreq.uri().path_and_query().as_str().to_owned());
  let mut raw_headers = std::mem::take(nreq.headers_mut());
  if let Some(hv) = insert_host {
    raw_headers.insert(header::HOST, hv);
  }
  let req = Request::from_ntex(nreq.method().as_str(), uri, Headers::from_ntex_owned(raw_headers), inc, state.config.body_limit, peer_ip);
  let resp = execute_http_pipeline_with_snap(&state, &snap, req, hbytes).await;
  encode_ntex_response(resp, version, h2_trailers)
}
fn encode_final_chunk_with_trailers(trailers: &ResponseTrailers) -> NativeBytes {
  trailers.with_headers(|hdrs| {
    let Some(hdrs) = hdrs.filter(|h| !h.is_empty()) else { return NativeBytes::from_static(b"0\r\n\r\n") };
    let cap = hdrs.iter().fold(5usize, |acc, (k, v)| acc.saturating_add(k.len() + v.len() + 4));
    let mut buf = ntex::util::BytesMut::with_capacity(cap);
    buf.extend_from_slice(b"0\r\n");
    hdrs.iter().for_each(|(k, v)| [k.as_bytes(), b": ", v.as_bytes(), b"\r\n"].into_iter().for_each(|p| buf.extend_from_slice(p)));
    buf.extend_from_slice(b"\r\n");
    buf.freeze()
  })
}
struct ChunkedTrailerStream<S> {
  stream: S,
  trailers: ResponseTrailers,
  scratch: ntex::util::BytesMut,
  pending: Option<NativeBytes>,
  need_crlf: bool,
  done: bool,
}
impl<S: Stream<Item = Res<NativeBytes>> + Unpin> Stream for ChunkedTrailerStream<S> {
  type Item = Result<NativeBytes, std::io::Error>;
  fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    let this = self.get_mut();
    if this.done {
      return Poll::Ready(None);
    }
    if let Some(chunk) = this.pending.take() {
      this.need_crlf = true;
      return Poll::Ready(Some(Ok(chunk)));
    }
    if this.need_crlf {
      this.need_crlf = false;
      return Poll::Ready(Some(Ok(NativeBytes::from_static(b"\r\n"))));
    }
    loop {
      match Pin::new(&mut this.stream).poll_next(cx) {
        Poll::Pending => return Poll::Pending,
        Poll::Ready(Some(Ok(chunk))) if chunk.is_empty() => {}
        Poll::Ready(Some(Ok(chunk))) => {
          let mut hdr_buf = [0u8; 18];
          let hdr = crate::fmt_stack(format_args!("{:x}\r\n", chunk.len()), &mut hdr_buf);
          if chunk.len() <= 4096 {
            let need = hdr.len() + chunk.len() + 2;
            if this.scratch.capacity() < need {
              this.scratch.reserve(need.max(8192));
            }
            this.scratch.extend_from_slice(hdr);
            this.scratch.extend_from_slice(&chunk);
            this.scratch.extend_from_slice(b"\r\n");
            return Poll::Ready(Some(Ok(this.scratch.take())));
          }
          if this.scratch.capacity() < hdr.len() {
            this.scratch.reserve(hdr.len().max(256));
          }
          this.scratch.extend_from_slice(hdr);
          this.pending = Some(chunk);
          return Poll::Ready(Some(Ok(this.scratch.take())));
        }
        Poll::Ready(Some(Err(e))) => {
          this.done = true;
          return Poll::Ready(Some(Err(std::io::Error::other(e.to_string()))));
        }
        Poll::Ready(None) => {
          this.done = true;
          return Poll::Ready(Some(Ok(encode_final_chunk_with_trailers(&this.trailers))));
        }
      }
    }
  }
}
fn frame_chunked_stream<S: Stream<Item = Res<NativeBytes>> + Unpin + 'static>(stream: S, trailers: ResponseTrailers) -> impl Stream<Item = Result<NativeBytes, std::io::Error>> + Unpin {
  ChunkedTrailerStream { stream, trailers, scratch: ntex::util::BytesMut::new(), pending: None, need_crlf: false, done: false }
}
fn frame_h2_trailer_stream<S, F>(stream: S, trailers: ResponseTrailers, send_trailers: F) -> impl Stream<Item = Result<NativeBytes, std::io::Error>> + Unpin
where
  S: Stream<Item = Res<NativeBytes>> + Unpin + 'static,
  F: FnOnce(ntex::http::HeaderMap) -> Result<(), std::io::Error> + 'static,
{
  Box::pin(futures_util::stream::unfold((Some(stream), trailers, Some(send_trailers)), |(strm, trailers, mut send_trailers)| async move {
    let mut stream = strm?;
    loop {
      match stream.next().await {
        Some(Ok(chunk)) if chunk.is_empty() => {}
        Some(Ok(chunk)) => return Some((Ok(chunk), (Some(stream), trailers, send_trailers))),
        Some(Err(e)) => return Some((Err(std::io::Error::other(e.to_string())), (None, trailers, None))),
        None => {
          if let Some(send) = send_trailers.take() {
            let trailer_map = trailers.with_headers(|hdrs| {
              hdrs.filter(|h| !h.is_empty()).map(|h| {
                let mut map = ntex::http::HeaderMap::new();
                h.write_to_ntex(&mut map);
                map
              })
            });
            if let Some(map) = trailer_map
              && let Err(e) = send(map)
            {
              return Some((Err(e), (None, trailers, None)));
            }
          }
          return None;
        }
      }
    }
  }))
}
struct ExactLengthStream<S> {
  stream: Option<S>,
  rem: u64,
}
impl<S: Stream<Item = Res<NativeBytes>> + Unpin> Stream for ExactLengthStream<S> {
  type Item = Result<NativeBytes, NtexBoxErr>;
  fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    let this = self.get_mut();
    let Some(strm) = this.stream.as_mut() else { return Poll::Ready(None) };
    loop {
      match Pin::new(&mut *strm).poll_next(cx) {
        Poll::Pending => return Poll::Pending,
        Poll::Ready(Some(Ok(c))) if c.is_empty() => {}
        Poll::Ready(Some(Ok(c))) if c.len() as u64 > this.rem => {
          (this.stream, this.rem) = (None, 0);
          return Poll::Ready(Some(Err(Rc::new(std::io::Error::other("response stream exceeded content-length")) as NtexBoxErr)));
        }
        Poll::Ready(Some(Ok(c))) => {
          this.rem -= c.len() as u64;
          return Poll::Ready(Some(Ok(c)));
        }
        Poll::Ready(Some(Err(e))) => {
          (this.stream, this.rem) = (None, 0);
          return Poll::Ready(Some(Err(Rc::new(e) as NtexBoxErr)));
        }
        Poll::Ready(None) => {
          this.stream = None;
          let rem = std::mem::take(&mut this.rem);
          return Poll::Ready((rem > 0).then(|| Err(Rc::new(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "response stream truncated")) as NtexBoxErr)));
        }
      }
    }
  }
}
fn encode_ntex_stream<S: Stream<Item = Res<NativeBytes>> + Unpin + 'static>(mut b: ntex::http::ResponseBuilder, stream: S, content_length: Option<u64>) -> HttpResponse {
  match content_length {
    Some(0) => b.body(NativeBytes::new()),
    Some(len) => b.body(Body::from_message(SizedStream::new(len, ExactLengthStream { stream: Some(stream), rem: len }))),
    None => b.streaming(stream.map(|x| x.map_err(|e| std::io::Error::other(e.to_string())))),
  }
}
fn encode_ntex_response<F>(mut resp: HttpResponseData, version: Version, h2_trailers: Option<F>) -> HttpResponse
where
  F: FnOnce(ntex::http::HeaderMap) -> Result<(), std::io::Error> + 'static,
{
  static REASONS: LazyLock<std::collections::HashSet<&'static str>> = LazyLock::new(|| (100..=599).filter_map(|c| StatusCode::from_u16(c).ok().and_then(|s| s.canonical_reason())).collect());
  let status_code = resp.status_code();
  let bodyless = status_code == StatusCode::NO_CONTENT || status_code == StatusCode::NOT_MODIFIED || (status_code.is_informational() && status_code != StatusCode::SWITCHING_PROTOCOLS);
  let trailers = (!bodyless && !matches!(resp.body, FinalizedBody::Head { .. })).then(|| resp.trailers.take()).flatten();
  let h2_send = (version == Version::HTTP_2).then_some(h2_trailers).flatten();
  if trailers.is_some() && version != Version::HTTP_11 && h2_send.is_none() {
    return HttpResponse::builder(StatusCode::NOT_IMPLEMENTED)
      .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
      .body(NativeBytes::from_static(b"streaming response trailers require HTTP/1.1"));
  }
  let mut b = HttpResponse::builder(status_code);
  resp.status_text.as_deref().filter(|&t| status_code.canonical_reason() != Some(t)).and_then(|t| REASONS.get(t)).map(|&reason| b.reason(reason));
  let close = resp.force_close || (resp.headers.contains_ntex(&header::CONNECTION) && resp.headers.get_all_iter("connection").any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close"))));
  if version == Version::HTTP_2 {
    if resp.headers.contains_ntex(&header::CONNECTION) {
      let nominated: Vec<String> = resp.headers.get_all_iter("connection").flat_map(|v| v.split(',')).map(str::trim).filter(|t| !t.is_empty()).map(str::to_owned).collect();
      nominated.iter().for_each(|name| resp.headers.delete(name));
      resp.headers.remove_ntex(&header::CONNECTION);
    }
    resp.headers.remove_ntex(&header::TRANSFER_ENCODING);
    resp.headers.remove_ntex(&header::UPGRADE);
    resp.headers.delete("keep-alive");
    resp.headers.delete("proxy-connection");
  }
  let mut r = if let Some(trailers) = trailers {
    resp.headers.remove_ntex(&header::CONTENT_LENGTH);
    if let Some(send) = h2_send {
      match resp.body {
        FinalizedBody::Stream { stream, .. } => b.streaming(frame_h2_trailer_stream(stream.map(|x| x.map(bytes_to_native)), trailers, send)),
        FinalizedBody::NativeStream { stream, .. } => b.streaming(frame_h2_trailer_stream(stream, trailers, send)),
        FinalizedBody::Bytes(nb) => b.streaming(frame_h2_trailer_stream(futures_util::stream::iter([Ok(nb)]), trailers, send)),
        FinalizedBody::Empty | FinalizedBody::Head { .. } => b.streaming(frame_h2_trailer_stream(futures_util::stream::empty::<Res<NativeBytes>>(), trailers, send)),
      }
    } else {
      resp.headers.set_ntex_header(header::TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
      let mut r = match resp.body {
        FinalizedBody::Stream { stream, .. } => b.streaming(frame_chunked_stream(stream.map(|x| x.map(bytes_to_native)), trailers)),
        FinalizedBody::NativeStream { stream, .. } => b.streaming(frame_chunked_stream(stream, trailers)),
        FinalizedBody::Bytes(nb) => b.streaming(frame_chunked_stream(futures_util::stream::iter([Ok(nb)]), trailers)),
        FinalizedBody::Empty | FinalizedBody::Head { .. } => b.streaming(frame_chunked_stream(futures_util::stream::empty::<Res<NativeBytes>>(), trailers)),
      };
      r.head_mut().no_chunking(true);
      r
    }
  } else {
    if matches!(resp.body, FinalizedBody::Empty) {
      let keep_zero = resp.headers.contains_ntex(&header::CONTENT_LENGTH) && single_content_length(&resp.headers) == Some(0);
      if !keep_zero {
        resp.headers.remove_ntex(&header::CONTENT_LENGTH);
      }
    } else {
      resp.headers.remove_ntex(&header::CONTENT_LENGTH);
    }
    match (bodyless, resp.body) {
      (true, _) | (false, FinalizedBody::Head { content_length: None }) => b.body(Body::None),
      (false, FinalizedBody::Empty) => b.build(),
      (false, FinalizedBody::Head { content_length: Some(len) }) => b.body(Body::from_message(SizedStream::new(len, futures_util::stream::empty::<Result<NativeBytes, NtexBoxErr>>()))),
      (false, FinalizedBody::Bytes(nb)) => b.body(nb),
      (false, FinalizedBody::Stream { stream, content_length }) => encode_ntex_stream(b, stream.map(|x| x.map(bytes_to_native)), content_length),
      (false, FinalizedBody::NativeStream { stream, content_length }) => encode_ntex_stream(b, stream, content_length),
    }
  };
  if r.headers().is_empty() {
    *r.headers_mut() = resp.headers.into_ntex()
  } else {
    resp.headers.write_to_ntex(r.headers_mut())
  }
  close.then(|| r.head_mut().set_connection_type(ConnectionType::Close));
  r
}
