use super::dispatch::{check_early_reject_native, early_response_native, execute_http_pipeline_native, single_content_length};
use super::{DispatchSnapshot, Res, ServerState};
use crate::request::{IncomingBody, NtexSlabBody, Request, payload_too_large};
use crate::response::{FinalizedBody, HttpResponseData, NativeBody, ResponseTrailers};
use crate::{Headers, NativeBytes, ServerError};
use bytes::Bytes;
use cordis_core::lock::into_inner;
use cordis_http::bytes_to_native;
use futures_util::{Stream, StreamExt, future::Either};
use ntex::http::body::{Body, SizedStream};
use ntex::http::header::{self, HeaderValue};
use ntex::http::{ConnectionType, HttpServiceConfig, KeepAlive, StatusCode, Version};
use ntex::web::{self, HttpResponse};
use ntex::{SharedCfg, time::Seconds};
use std::cell::RefCell;
use std::future::Future;
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll};
use std::thread::ThreadId;
use std::{pin::Pin, rc::Rc};
use tokio::sync::{mpsc, oneshot};

type NtexBoxErr = Rc<dyn std::error::Error>;
pub(super) fn run_ntex(
  st: Arc<ServerState>, listener: std::net::TcpListener, #[cfg(feature = "tls")] tls: Option<ntex::tls::server::TlsServerConfig>, workers: usize,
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
    #[cfg(feature = "tls")]
    let res = if let Some(t) = tls.as_ref() { b.listen_tls(listener, t, ntex::tls::Rustls, scfg) } else { b.listen(listener, scfg) };
    #[cfg(not(feature = "tls"))]
    let res = b.listen(listener, scfg);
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
enum BridgeCmd {
  Promote { idx: u32, generation: u64, tx: mpsc::Sender<Res<NativeBytes>> },
  Drop { idx: u32, generation: u64 },
}
type BridgeRegistry = std::sync::RwLock<Vec<(ThreadId, mpsc::UnboundedSender<BridgeCmd>)>>;
static WORKER_BRIDGES: LazyLock<BridgeRegistry> = LazyLock::new(|| std::sync::RwLock::new(Vec::new()));
fn register_worker_bridge(owner: ThreadId, tx: mpsc::UnboundedSender<BridgeCmd>) {
  let mut guard = cordis_core::lock::write(&WORKER_BRIDGES);
  guard.retain(|(tid, sender)| *tid != owner && !sender.is_closed());
  guard.push((owner, tx));
}
fn send_worker_bridge(owner: ThreadId, cmd: BridgeCmd) {
  let guard = cordis_core::lock::read(&WORKER_BRIDGES);
  if let Some((_, tx)) = guard.iter().find(|(tid, _)| *tid == owner) {
    let _ = tx.send(cmd);
  }
}
struct PayloadEntry {
  pre: [Option<NativeBytes>; 2],
  payload: ntex::http::Payload,
  claimed: bool,
}
impl PayloadEntry {
  #[inline]
  fn take_pre(&mut self) -> Option<NativeBytes> {
    self.pre[0].take().or_else(|| self.pre[1].take())
  }
}
struct SlabSlot {
  generation: u64,
  entry: Option<PayloadEntry>,
}
struct PayloadSlab {
  slots: Vec<SlabSlot>,
  free: Vec<u32>,
  next_gen: u64,
  bridge_tx: Option<mpsc::UnboundedSender<BridgeCmd>>,
}
impl PayloadSlab {
  fn new() -> Self {
    Self { slots: Vec::new(), free: Vec::new(), next_gen: 1, bridge_tx: None }
  }
  #[inline]
  fn ensure_bridge(&mut self, owner: ThreadId) {
    if self.bridge_tx.as_ref().is_some_and(|tx| !tx.is_closed()) {
      return;
    }
    let (tx, mut rx) = mpsc::unbounded_channel::<BridgeCmd>();
    ntex::rt::spawn(async move {
      while let Some(cmd) = rx.recv().await {
        match cmd {
          BridgeCmd::Drop { idx, generation } => slab_remove(idx, generation),
          BridgeCmd::Promote { idx, generation, tx } => {
            if let Some(entry) = slab_take(idx, generation) {
              ntex::rt::spawn(drain_promoted_payload(entry.pre, entry.payload, tx));
            }
          }
        }
      }
    });
    register_worker_bridge(owner, tx.clone());
    self.bridge_tx = Some(tx);
  }
  fn insert(&mut self, owner: ThreadId, pre: [Option<NativeBytes>; 2], payload: ntex::http::Payload) -> (u32, u64) {
    self.ensure_bridge(owner);
    let generation = self.next_gen;
    self.next_gen = self.next_gen.wrapping_add(1).max(1);
    let entry = Some(PayloadEntry { pre, payload, claimed: false });
    let idx = if let Some(idx) = self.free.pop() {
      self.slots[idx as usize] = SlabSlot { generation, entry };
      idx
    } else {
      let idx = u32::try_from(self.slots.len()).expect("payload slab capacity exceeded u32::MAX");
      self.slots.push(SlabSlot { generation, entry });
      idx
    };
    (idx, generation)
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
fn slab_take(idx: u32, generation: u64) -> Option<PayloadEntry> {
  PAYLOAD_SLAB.with(|cell| {
    let mut slab = cell.borrow_mut();
    let slot = slab.slots.get_mut(idx as usize)?;
    if slot.generation != generation {
      return None;
    }
    slot.generation = 0;
    let entry = slot.entry.take();
    slab.free.push(idx);
    entry
  })
}
fn slab_remove(idx: u32, generation: u64) {
  drop(slab_take(idx, generation));
}
fn slab_remove_unconsumed(idx: u32, generation: u64) {
  let dropped = PAYLOAD_SLAB.with(|cell| {
    let mut slab = cell.borrow_mut();
    let slot = slab.slots.get_mut(idx as usize)?;
    if slot.generation != generation || slot.entry.as_ref().is_none_or(|e| e.claimed) {
      return None;
    }
    slot.generation = 0;
    let entry = slot.entry.take();
    slab.free.push(idx);
    entry
  });
  drop(dropped);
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
struct UnconsumedSlabGuard {
  idx: u32,
  generation: u64,
}
impl Drop for UnconsumedSlabGuard {
  #[inline]
  fn drop(&mut self) {
    slab_remove_unconsumed(self.idx, self.generation);
  }
}
pub(crate) struct NtexPayloadHandle {
  owner: ThreadId,
  idx: u32,
  generation: u64,
}
impl Drop for NtexPayloadHandle {
  fn drop(&mut self) {
    let generation = std::mem::replace(&mut self.generation, 0);
    if generation == 0 {
      return;
    }
    if current_thread_id() == self.owner {
      slab_remove(self.idx, generation);
    } else {
      send_worker_bridge(self.owner, BridgeCmd::Drop { idx: self.idx, generation });
    }
  }
}
impl NtexPayloadHandle {
  fn mark_claimed(&self) {
    if current_thread_id() == self.owner {
      PAYLOAD_SLAB.with(|cell| {
        if let Some(slot) = cell.borrow_mut().slots.get_mut(self.idx as usize)
          && slot.generation == self.generation
          && let Some(entry) = slot.entry.as_mut()
        {
          entry.claimed = true;
        }
      });
    }
  }
  fn promote(&mut self) -> mpsc::Receiver<Res<NativeBytes>> {
    let generation = std::mem::replace(&mut self.generation, 0);
    let (tx, rx) = mpsc::channel::<Res<NativeBytes>>(4);
    if generation != 0 {
      send_worker_bridge(self.owner, BridgeCmd::Promote { idx: self.idx, generation, tx });
    }
    rx
  }
  pub(crate) fn into_stream(mut self, limit: Option<usize>) -> SlabPayloadStream {
    let state = if current_thread_id() == self.owner {
      self.mark_claimed();
      SlabStreamState::Local(self)
    } else {
      SlabStreamState::Promoted(self.promote())
    };
    SlabPayloadStream { state, limit, seen: 0 }
  }
  pub(crate) fn read_all(self, limit: Option<usize>) -> SlabReadAll {
    SlabReadAll { state: SlabStreamState::Local(self), limit, acc: cordis_http::ChunkBatch::default() }
  }
}
enum SlabStreamState {
  Local(NtexPayloadHandle),
  Promoted(mpsc::Receiver<Res<NativeBytes>>),
  Done,
}
pub(crate) struct SlabPayloadStream {
  state: SlabStreamState,
  limit: Option<usize>,
  seen: usize,
}
impl SlabPayloadStream {
  #[inline]
  fn check_chunk(&mut self, chunk: NativeBytes) -> Res<Bytes> {
    if self.limit.is_some_and(|max| self.seen.saturating_add(chunk.len()) > max) {
      return Err(payload_too_large());
    }
    self.seen += chunk.len();
    Ok(Bytes::from_owner(chunk))
  }
}
impl Stream for SlabPayloadStream {
  type Item = Res<Bytes>;
  fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    let this = self.get_mut();
    loop {
      match &mut this.state {
        SlabStreamState::Done => return Poll::Ready(None),
        SlabStreamState::Local(handle) => {
          if current_thread_id() != handle.owner {
            let rx = handle.promote();
            this.state = SlabStreamState::Promoted(rx);
            continue;
          }
          let (idx, generation) = (handle.idx, handle.generation);
          let (poll_res, dropped) = PAYLOAD_SLAB.with(|cell| {
            let mut slab = cell.borrow_mut();
            let Some(slot) = slab.slots.get_mut(idx as usize).filter(|s| s.generation == generation) else {
              return (Poll::Ready(None), None);
            };
            let Some(entry) = slot.entry.as_mut() else {
              return (Poll::Ready(None), None);
            };
            if let Some(chunk) = entry.take_pre() {
              return (Poll::Ready(Some(Ok(chunk))), None);
            }
            match Pin::new(&mut entry.payload).poll_next(cx) {
              Poll::Pending => (Poll::Pending, None),
              Poll::Ready(Some(Ok(chunk))) => (Poll::Ready(Some(Ok(chunk))), None),
              Poll::Ready(Some(Err(e))) => {
                slot.generation = 0;
                let old = slot.entry.take();
                slab.free.push(idx);
                (Poll::Ready(Some(Err(ServerError::internal(format!("payload read: {e}"))))), old)
              }
              Poll::Ready(None) => {
                slot.generation = 0;
                let old = slot.entry.take();
                slab.free.push(idx);
                (Poll::Ready(None), old)
              }
            }
          });
          drop(dropped);
          return match poll_res {
            Poll::Pending => Poll::Pending,
            Poll::Ready(None) => {
              handle.generation = 0;
              this.state = SlabStreamState::Done;
              Poll::Ready(None)
            }
            Poll::Ready(Some(Err(e))) => {
              handle.generation = 0;
              this.state = SlabStreamState::Done;
              Poll::Ready(Some(Err(e)))
            }
            Poll::Ready(Some(Ok(chunk))) => match this.check_chunk(chunk) {
              Ok(b) => Poll::Ready(Some(Ok(b))),
              Err(e) => {
                this.state = SlabStreamState::Done;
                Poll::Ready(Some(Err(e)))
              }
            },
          };
        }
        SlabStreamState::Promoted(rx) => match rx.poll_recv(cx) {
          Poll::Pending => return Poll::Pending,
          Poll::Ready(None) => {
            this.state = SlabStreamState::Done;
            return Poll::Ready(None);
          }
          Poll::Ready(Some(Err(e))) => {
            this.state = SlabStreamState::Done;
            return Poll::Ready(Some(Err(e)));
          }
          Poll::Ready(Some(Ok(chunk))) => match this.check_chunk(chunk) {
            Ok(b) => return Poll::Ready(Some(Ok(b))),
            Err(e) => {
              this.state = SlabStreamState::Done;
              return Poll::Ready(Some(Err(e)));
            }
          },
        },
      }
    }
  }
}
pub(crate) struct SlabReadAll {
  state: SlabStreamState,
  limit: Option<usize>,
  acc: cordis_http::ChunkBatch<NativeBytes>,
}
impl Future for SlabReadAll {
  type Output = Res<Bytes>;
  fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
    let this = self.get_mut();
    loop {
      match &mut this.state {
        SlabStreamState::Done => return Poll::Ready(Ok(Bytes::new())),
        SlabStreamState::Local(handle) => {
          if current_thread_id() != handle.owner {
            let rx = handle.promote();
            this.state = SlabStreamState::Promoted(rx);
            continue;
          }
          let (idx, generation, limit) = (handle.idx, handle.generation, this.limit);
          let acc = &mut this.acc;
          let (res, dropped) = PAYLOAD_SLAB.with(|cell| {
            let mut slab = cell.borrow_mut();
            let Some(slot) = slab.slots.get_mut(idx as usize).filter(|s| s.generation == generation) else {
              return (Poll::Ready(Ok(())), None);
            };
            let Some(entry) = slot.entry.as_mut() else {
              return (Poll::Ready(Ok(())), None);
            };
            while let Some(chunk) = entry.take_pre() {
              if limit.is_some_and(|max| acc.len().saturating_add(chunk.len()) > max) {
                slot.generation = 0;
                let old = slot.entry.take();
                slab.free.push(idx);
                return (Poll::Ready(Err(payload_too_large())), old);
              }
              acc.push(chunk);
            }
            loop {
              match Pin::new(&mut entry.payload).poll_next(cx) {
                Poll::Pending => {
                  entry.claimed = true;
                  return (Poll::Pending, None);
                }
                Poll::Ready(None) => {
                  slot.generation = 0;
                  let old = slot.entry.take();
                  slab.free.push(idx);
                  return (Poll::Ready(Ok(())), old);
                }
                Poll::Ready(Some(Err(e))) => {
                  slot.generation = 0;
                  let old = slot.entry.take();
                  slab.free.push(idx);
                  return (Poll::Ready(Err(ServerError::internal(format!("payload read: {e}")))), old);
                }
                Poll::Ready(Some(Ok(chunk))) => {
                  if limit.is_some_and(|max| acc.len().saturating_add(chunk.len()) > max) {
                    slot.generation = 0;
                    let old = slot.entry.take();
                    slab.free.push(idx);
                    return (Poll::Ready(Err(payload_too_large())), old);
                  }
                  acc.push(chunk);
                }
              }
            }
          });
          drop(dropped);
          return match res {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
              handle.generation = 0;
              this.state = SlabStreamState::Done;
              let acc = std::mem::take(&mut this.acc);
              Poll::Ready(Ok(acc.into_option().map_or_else(Bytes::new, Bytes::from_owner)))
            }
            Poll::Ready(Err(e)) => {
              handle.generation = 0;
              this.state = SlabStreamState::Done;
              Poll::Ready(Err(e))
            }
          };
        }
        SlabStreamState::Promoted(rx) => loop {
          match rx.poll_recv(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(None) => {
              this.state = SlabStreamState::Done;
              let acc = std::mem::take(&mut this.acc);
              return Poll::Ready(Ok(acc.into_option().map_or_else(Bytes::new, Bytes::from_owner)));
            }
            Poll::Ready(Some(Err(e))) => {
              this.state = SlabStreamState::Done;
              return Poll::Ready(Err(e));
            }
            Poll::Ready(Some(Ok(chunk))) => {
              if this.limit.is_some_and(|max| this.acc.len().saturating_add(chunk.len()) > max) {
                this.state = SlabStreamState::Done;
                return Poll::Ready(Err(payload_too_large()));
              }
              this.acc.push(chunk);
            }
          }
        },
      }
    }
  }
}
fn insert_slab_body(pre: [Option<NativeBytes>; 2], payload: ntex::http::Payload) -> (IncomingBody, Option<UnconsumedSlabGuard>) {
  let owner = current_thread_id();
  let (idx, generation) = PAYLOAD_SLAB.with(|cell| cell.borrow_mut().insert(owner, pre, payload));
  let handle = NtexPayloadHandle { owner, idx, generation };
  (IncomingBody::NtexSlab(NtexSlabBody::Unique(handle)), Some(UnconsumedSlabGuard { idx, generation }))
}
fn poll_ntex_body_eager(mut payload: ntex::http::Payload) -> (IncomingBody, Option<UnconsumedSlabGuard>) {
  bail_if!(matches!(payload, ntex::http::Payload::None), (IncomingBody::Empty, None));
  let mut cx = Context::from_waker(std::task::Waker::noop());
  let first = loop {
    match Pin::new(&mut payload).poll_next(&mut cx) {
      Poll::Ready(None) => return (IncomingBody::Empty, None),
      Poll::Ready(Some(Err(e))) => return (IncomingBody::PayloadError(Box::new((None, ServerError::internal(format!("payload read: {e}"))))), None),
      Poll::Ready(Some(Ok(c))) if c.is_empty() => continue,
      Poll::Ready(Some(Ok(c))) => break c,
      Poll::Pending => return insert_slab_body([None, None], payload),
    }
  };
  loop {
    match Pin::new(&mut payload).poll_next(&mut cx) {
      Poll::Ready(None) => return (IncomingBody::Buffered(first), None),
      Poll::Ready(Some(Err(e))) => return (IncomingBody::PayloadError(Box::new((Some(first), ServerError::internal(format!("payload read: {e}"))))), None),
      Poll::Ready(Some(Ok(c))) if c.is_empty() => continue,
      Poll::Ready(Some(Ok(second))) => return insert_slab_body([Some(first), Some(second)], payload),
      Poll::Pending => return insert_slab_body([Some(first), None], payload),
    }
  }
}
async fn handle_ntex_request(state: Arc<ServerState>, snap: Arc<DispatchSnapshot>, mut nreq: ntex::http::Request) -> HttpResponse {
  let version = nreq.version();
  let hbytes = if state.config.max_header_bytes > 0 { nreq.headers().iter().fold(0usize, |acc, (k, v)| acc.saturating_add(k.as_str().len() + v.as_bytes().len() + 4)) } else { 0 };
  if let Some((early, native)) = check_early_reject_native(&state, hbytes) {
    return encode_ntex_response(early, native, version);
  }
  let bad_req = || {
    let (e, n) = early_response_native(400, b"Bad Request", version != Version::HTTP_2);
    encode_ntex_response(e, n, version)
  };
  let authority = match (nreq.head().authority(), nreq.uri().authority().map(|a| a.as_str())) {
    (Some(a), Some(b)) if !a.eq_ignore_ascii_case(b) => return bad_req(),
    (a, b) => a.or(b),
  };
  let insert_host = match cordis_integrity::validate_authority_and_host(authority, nreq.headers().get_all(&header::HOST).map(|v| v.as_bytes())) {
    Ok(Some(auth)) if !nreq.headers().contains_key(&header::HOST) => HeaderValue::from_str(auth).ok(),
    Ok(_) => None,
    Err(_) => return bad_req(),
  };
  let (inc, _slab_guard) = poll_ntex_body_eager(nreq.take_payload());
  let (peer_ip, uri) = (nreq.peer_addr().map(|a| a.ip()), nreq.uri().path_and_query().as_str().to_owned());
  let mut raw_headers = std::mem::take(nreq.headers_mut());
  if let Some(hv) = insert_host {
    raw_headers.insert(header::HOST, hv);
  }
  let req = Request::from_ntex(nreq.method().as_str(), uri, Headers::from_ntex_owned(raw_headers), inc, state.config.body_limit, peer_ip);
  let (resp, native) = execute_http_pipeline_native(&state, &snap, req, hbytes).await;
  encode_ntex_response(resp, native, version)
}
fn encode_final_chunk_with_trailers(trailers: &ResponseTrailers) -> NativeBytes {
  trailers.with_headers(|hdrs| {
    let Some(hdrs) = hdrs.filter(|h| !h.is_empty()) else { return NativeBytes::from_static(b"0\r\n\r\n") };
    let mut buf = ntex::util::BytesMut::with_capacity(hdrs.iter().fold(5usize, |acc, (k, v)| acc.saturating_add(k.len() + v.len() + 4)));
    buf.extend_from_slice(b"0\r\n");
    hdrs.iter().for_each(|(k, v)| [k.as_bytes(), b": ", v.as_bytes(), b"\r\n"].into_iter().for_each(|p| buf.extend_from_slice(p)));
    buf.extend_from_slice(b"\r\n");
    buf.freeze()
  })
}
enum ChunkTrailerEmit {
  Poll,
  Data(NativeBytes),
  Crlf,
  Done,
}
struct ChunkedTrailerStream<S> {
  stream: S,
  trailers: ResponseTrailers,
  state: ChunkTrailerEmit,
}
impl<S: Stream<Item = Res<NativeBytes>> + Unpin> Stream for ChunkedTrailerStream<S> {
  type Item = Result<NativeBytes, std::io::Error>;
  fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    let this = self.get_mut();
    match std::mem::replace(&mut this.state, ChunkTrailerEmit::Poll) {
      ChunkTrailerEmit::Done => {
        this.state = ChunkTrailerEmit::Done;
        Poll::Ready(None)
      }
      ChunkTrailerEmit::Data(chunk) => {
        this.state = ChunkTrailerEmit::Crlf;
        Poll::Ready(Some(Ok(chunk)))
      }
      ChunkTrailerEmit::Crlf => Poll::Ready(Some(Ok(NativeBytes::from_static(b"\r\n")))),
      ChunkTrailerEmit::Poll => loop {
        match Pin::new(&mut this.stream).poll_next(cx) {
          Poll::Pending => return Poll::Pending,
          Poll::Ready(Some(Ok(chunk))) if chunk.is_empty() => continue,
          Poll::Ready(Some(Ok(chunk))) => {
            let mut hdr_buf = [0u8; 18];
            let hdr = crate::fmt_stack(format_args!("{:x}\r\n", chunk.len()), &mut hdr_buf);
            if chunk.len() <= 4096 {
              let mut framed = ntex::util::BytesMut::with_capacity(hdr.len() + chunk.len() + 2);
              [hdr, &chunk, b"\r\n"].into_iter().for_each(|p| framed.extend_from_slice(p));
              return Poll::Ready(Some(Ok(framed.freeze())));
            }
            this.state = ChunkTrailerEmit::Data(chunk);
            return Poll::Ready(Some(Ok(NativeBytes::copy_from_slice(hdr))));
          }
          Poll::Ready(Some(Err(e))) => {
            this.state = ChunkTrailerEmit::Done;
            return Poll::Ready(Some(Err(std::io::Error::other(e.to_string()))));
          }
          Poll::Ready(None) => {
            this.state = ChunkTrailerEmit::Done;
            return Poll::Ready(Some(Ok(encode_final_chunk_with_trailers(&this.trailers))));
          }
        }
      },
    }
  }
}
fn encode_ntex_stream<S: Stream<Item = Res<NativeBytes>> + Unpin + 'static>(mut b: ntex::http::ResponseBuilder, stream: S, content_length: Option<u64>) -> HttpResponse {
  match content_length {
    Some(0) => b.body(NativeBytes::new()),
    Some(len) => b.body(Body::from_message(SizedStream::new(
      len,
      Box::pin(futures_util::stream::unfold((Some(stream), len), |(strm, mut rem)| async move {
        let mut s = strm?;
        loop {
          match s.next().await {
            Some(Ok(c)) if c.is_empty() => continue,
            Some(Ok(c)) if c.len() as u64 > rem => return Some((Err(Rc::new(std::io::Error::other("response stream exceeded content-length")) as NtexBoxErr), (None, 0))),
            Some(Ok(c)) => {
              rem -= c.len() as u64;
              return Some((Ok(c), (Some(s), rem)));
            }
            Some(Err(e)) => return Some((Err(Rc::new(e) as NtexBoxErr), (None, 0))),
            None => return (rem > 0).then(|| (Err(Rc::new(std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "response stream truncated")) as NtexBoxErr), (None, 0))),
          }
        }
      })),
    ))),
    None => b.streaming(stream.map(|x| x.map_err(|e| std::io::Error::other(e.to_string())))),
  }
}
fn encode_ntex_response(mut resp: HttpResponseData, native: Option<NativeBody>, version: Version) -> HttpResponse {
  static REASONS: LazyLock<std::collections::HashSet<&'static str>> = LazyLock::new(|| (100..=599).filter_map(|c| StatusCode::from_u16(c).ok().and_then(|s| s.canonical_reason())).collect());
  let status_code = resp.status_code();
  let bodyless = status_code == StatusCode::NO_CONTENT || status_code == StatusCode::NOT_MODIFIED || (status_code.is_informational() && status_code != StatusCode::SWITCHING_PROTOCOLS);
  let trailers = (!bodyless && !matches!(resp.body, FinalizedBody::Head { .. })).then(|| resp.trailers.take()).flatten();
  if trailers.is_some() && version != Version::HTTP_11 {
    return HttpResponse::builder(StatusCode::NOT_IMPLEMENTED)
      .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
      .body(NativeBytes::from_static(b"streaming response trailers require HTTP/1.1"));
  }
  let mut b = HttpResponse::builder(status_code);
  resp.status_text.as_deref().filter(|&t| status_code.canonical_reason() != Some(t)).and_then(|t| REASONS.get(t)).map(|&reason| b.reason(reason));
  let close = resp.force_close || (resp.headers.contains_ntex(&header::CONNECTION) && resp.headers.get_all_iter("connection").any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close"))));
  let mut r = if let Some(trailers) = trailers {
    resp.headers.remove_ntex(&header::CONTENT_LENGTH);
    resp.headers.set_ntex_header(header::TRANSFER_ENCODING, HeaderValue::from_static("chunked"));
    macro_rules! trail_stream {
      ($s:expr) => {
        b.streaming(ChunkedTrailerStream { stream: $s, trailers, state: ChunkTrailerEmit::Poll })
      };
    }
    let mut r = match (native, resp.body) {
      (Some(NativeBody::Stream(ns)), _) => trail_stream!(ns),
      (Some(NativeBody::Bytes(nb)), _) => trail_stream!(futures_util::stream::iter([Ok(nb)])),
      (None, FinalizedBody::Stream { stream, .. }) => trail_stream!(into_inner(stream).map(|x| x.map(bytes_to_native))),
      (None, FinalizedBody::Bytes(d)) => trail_stream!(futures_util::stream::iter([Ok(bytes_to_native(d))])),
      (None, FinalizedBody::Empty | FinalizedBody::Head { .. }) => trail_stream!(futures_util::stream::empty::<Res<NativeBytes>>()),
    };
    r.head_mut().no_chunking(true);
    r
  } else {
    let single = resp.headers.contains_ntex(&header::CONTENT_LENGTH).then(|| single_content_length(&resp.headers)).flatten();
    let native_stream_cl = matches!(native, Some(NativeBody::Stream(_))).then_some(single).flatten();
    (!(native.is_none() && matches!(resp.body, FinalizedBody::Empty) && single == Some(0))).then(|| resp.headers.remove_ntex(&header::CONTENT_LENGTH));
    match (bodyless, native, resp.body) {
      (true, _, _) | (false, None, FinalizedBody::Head { content_length: None }) => b.body(Body::None),
      (false, Some(NativeBody::Bytes(nb)), _) => b.body(nb),
      (false, Some(NativeBody::Stream(ns)), _) => encode_ntex_stream(b, ns, native_stream_cl),
      (false, None, FinalizedBody::Empty) => b.build(),
      (false, None, FinalizedBody::Head { content_length: Some(len) }) => b.body(Body::from_message(SizedStream::new(len, futures_util::stream::empty::<Result<NativeBytes, NtexBoxErr>>()))),
      (false, None, FinalizedBody::Bytes(d)) => b.body(bytes_to_native(d)),
      (false, None, FinalizedBody::Stream { stream, content_length }) => encode_ntex_stream(b, into_inner(stream).map(|x| x.map(bytes_to_native)), content_length),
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
