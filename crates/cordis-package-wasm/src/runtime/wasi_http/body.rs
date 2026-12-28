use super::{
  ErrorCode, HOST_HEAP_BUDGET_ERR, MAX_CONSECUTIVE_EMPTY_CHUNKS, ReservedHeaderEntries, WASI_HTTP_WRITE_CHUNK_LIMIT, WasiHttpTrailersReceiver,
  lift::{map_http_error, stream_error_from_code},
  resources::TrailersOutcome,
};
use crate::runtime::store::{HostHeapBudget, HostHeapReservation};
use cordis_core::lock::lock;
use cordis_http::{BoxByteStream, Bytes, HttpError, HttpErrorCode, ResponseBody};
use futures_util::{FutureExt, StreamExt};
use std::{
  collections::VecDeque,
  future::Future,
  pin::Pin,
  sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
  },
  task::{Context as TaskContext, Poll, Waker},
  time::Duration,
};
use tokio::sync::{OwnedSemaphorePermit, oneshot};
use wasmtime_wasi::p2::{InputStream, OutputStream, Pollable, StreamError, StreamResult};
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum BodyChannelKind {
  Request,
  Response,
}
impl BodyChannelKind {
  #[inline]
  pub(super) const fn label(self) -> &'static str {
    if matches!(self, Self::Request) { "request" } else { "response" }
  }
  #[inline]
  pub(super) const fn timeout_err(self) -> ErrorCode {
    if matches!(self, Self::Request) { ErrorCode::ConnectionReadTimeout } else { ErrorCode::HttpResponseTimeout }
  }
  #[inline]
  pub(super) const fn aborted_err(self) -> ErrorCode {
    if matches!(self, Self::Request) { ErrorCode::ConnectionTerminated } else { ErrorCode::HttpResponseIncomplete }
  }
}
pub(super) struct BudgetedChunk {
  pub(super) bytes: Bytes,
  pub(super) _reservation: HostHeapReservation,
}
pub(super) enum BodyChannelTransport {
  Buffered(Vec<u8>),
  Streaming { queue: VecDeque<Result<BudgetedChunk, HttpError>>, capacity: usize, receiver_dropped: bool, reader_waker: Option<Waker>, writer_waker: Option<Waker> },
}
pub(super) struct BodyChannel {
  pub(super) kind: BodyChannelKind,
  pub(super) transport: BodyChannelTransport,
  reservation: HostHeapReservation,
  bytes_written: usize,
  pub(super) max_bytes: Option<usize>,
  pub(super) finished: bool,
  pub(super) aborted: bool,
  pub(super) overflowed: bool,
  pub(super) disallow_trailers: bool,
  pub(super) trailers: Option<ReservedHeaderEntries>,
  pub(super) trailers_tx: Option<oneshot::Sender<TrailersOutcome>>,
}
impl BodyChannel {
  pub(super) fn streaming_transport(capacity: usize) -> BodyChannelTransport {
    BodyChannelTransport::Streaming { queue: VecDeque::with_capacity(capacity), capacity, receiver_dropped: false, reader_waker: None, writer_waker: None }
  }
  fn new(kind: BodyChannelKind, max_bytes: Option<usize>, transport: BodyChannelTransport, budget: &HostHeapBudget) -> Arc<Mutex<Self>> {
    Arc::new(Mutex::new(Self {
      kind,
      transport,
      reservation: budget.empty_reservation(),
      bytes_written: 0,
      max_bytes,
      finished: false,
      aborted: false,
      overflowed: false,
      disallow_trailers: false,
      trailers: None,
      trailers_tx: None,
    }))
  }
  pub(super) fn new_streaming(kind: BodyChannelKind, max_bytes: Option<usize>, capacity: usize, budget: &HostHeapBudget) -> Arc<Mutex<Self>> {
    Self::new(kind, max_bytes, Self::streaming_transport(capacity), budget)
  }
  pub(super) fn new_buffered(kind: BodyChannelKind, max_bytes: Option<usize>, budget: &HostHeapBudget) -> Arc<Mutex<Self>> {
    Self::new(kind, max_bytes, BodyChannelTransport::Buffered(Vec::new()), budget)
  }
  pub(super) fn is_streaming(&self) -> bool {
    matches!(self.transport, BodyChannelTransport::Streaming { .. })
  }
  pub(super) fn notify_trailers(&mut self, outcome: TrailersOutcome) {
    if let Some(tx) = self.trailers_tx.take() {
      let _ = tx.send(outcome);
    }
  }
  pub(super) fn fail_and_close(&mut self, abort: bool, err_code: ErrorCode, msg: String) {
    if abort {
      self.aborted = true;
    }
    let http_err = match &err_code {
      ErrorCode::HttpRequestBodySize(_) => HttpError::request_body_too_large(msg),
      ErrorCode::HttpResponseBodySize(_) => HttpError::response_body_too_large(msg),
      _ => HttpError::protocol_error(msg),
    };
    self.notify_trailers(Err(err_code));
    self.close_transport(Some(http_err));
  }
  pub(super) fn take_buffered_bytes(&mut self) -> (Vec<u8>, HostHeapReservation) {
    (
      match &mut self.transport {
        BodyChannelTransport::Buffered(buf) => std::mem::take(buf),
        BodyChannelTransport::Streaming { .. } => Vec::new(),
      },
      self.reservation.take(),
    )
  }
  pub(super) fn attach_trailers_receiver(&mut self) -> WasiHttpTrailersReceiver {
    let (tx, rx) = oneshot::channel();
    if self.finished {
      let _ = tx.send(if self.overflowed { Err(body_size_error(self.kind, self.max_bytes)) } else { Ok(self.trailers.as_ref().map(|(t, _)| t.clone())) });
    } else if self.aborted {
      let _ = tx.send(Err(self.kind.aborted_err()));
    } else {
      self.trailers_tx = Some(tx);
    }
    rx
  }
  pub(super) fn close_transport(&mut self, err: Option<HttpError>) {
    match &mut self.transport {
      BodyChannelTransport::Buffered(buf) if err.is_some() => {
        buf.clear();
        buf.shrink_to_fit();
        self.reservation.release_all();
      }
      BodyChannelTransport::Buffered(_) => {}
      BodyChannelTransport::Streaming { queue, reader_waker, writer_waker, .. } => {
        if let Some(err) = err {
          queue.push_back(Err(err));
        }
        [reader_waker.take(), writer_waker.take()].into_iter().flatten().for_each(Waker::wake);
      }
    }
  }
}
macro_rules! impl_pollable {
  ($ty:ty => |$self:ident| $body:expr) => {
    impl Pollable for $ty {
      fn ready<'life0, 'async_trait>(&'life0 mut $self) -> Pin<Box<dyn Future<Output = ()> + Send + 'async_trait>>
      where
        'life0: 'async_trait,
        Self: 'async_trait,
      {
        $body
      }
    }
  };
}
pub(super) use impl_pollable;
pub(super) struct BoundedWasiInputStream {
  pub(super) data: Bytes,
  pub(super) offset: usize,
  pub(super) _token: Arc<()>,
}
impl InputStream for BoundedWasiInputStream {
  fn read(&mut self, size: usize) -> StreamResult<Bytes> {
    if self.offset >= self.data.len() {
      return Err(StreamError::Closed);
    }
    let take = (self.data.len() - self.offset).min(size);
    let chunk = self.data.slice(self.offset..self.offset + take);
    self.offset += take;
    Ok(chunk)
  }
}
impl_pollable!(BoundedWasiInputStream => |self| Box::pin(async {}));
#[inline]
pub(super) fn body_size_error(kind: BodyChannelKind, max_bytes: Option<usize>) -> ErrorCode {
  let l = max_bytes.map(|n| n as u64);
  if matches!(kind, BodyChannelKind::Request) { ErrorCode::HttpRequestBodySize(l) } else { ErrorCode::HttpResponseBodySize(l) }
}
pub(super) fn body_size_err_msg(label: &str, max_bytes: Option<usize>) -> String {
  match max_bytes {
    Some(m) => format!("HTTP {label} body exceeds maximum allowed ({m} bytes)"),
    None => format!("HTTP {label} body size limit exceeded"),
  }
}
fn check_body_sink_open(finished: bool, aborted: bool, overflowed: bool, kind: BodyChannelKind, max_bytes: Option<usize>) -> StreamResult<()> {
  if finished || aborted {
    return Err(StreamError::Closed);
  }
  if overflowed {
    return Err(stream_error_from_code(body_size_error(kind, max_bytes)));
  }
  Ok(())
}
fn check_body_sink_advance(current: usize, add: usize, max_bytes: usize, overflowed: &mut bool, kind: BodyChannelKind) -> StreamResult<usize> {
  match current.checked_add(add) {
    Some(next) if next <= max_bytes => Ok(next),
    _ => {
      *overflowed = true;
      Err(stream_error_from_code(body_size_error(kind, Some(max_bytes))))
    }
  }
}
fn map_stream_http_error(err: &HttpError, kind: BodyChannelKind) -> ErrorCode {
  match err.code() {
    Some(HttpErrorCode::Timeout) => kind.timeout_err(),
    Some(HttpErrorCode::RedirectError) => ErrorCode::LoopDetected,
    Some(HttpErrorCode::DecodeError) => ErrorCode::HttpProtocolError,
    Some(HttpErrorCode::Aborted) => kind.aborted_err(),
    Some(HttpErrorCode::NetworkError) => match map_http_error(err) {
      ErrorCode::InternalError(None) => kind.aborted_err(),
      other => other,
    },
    _ => map_http_error(err),
  }
}
pub(super) struct StreamingBodyInner {
  pub(super) kind: BodyChannelKind,
  pub(super) stream: BoxByteStream,
  pub(super) cancel_body: Option<ResponseBody>,
  pub(super) max_bytes: usize,
  pub(super) between_bytes_timeout: Duration,
  pub(super) overflowed: Option<Arc<AtomicBool>>,
  pub(super) _permit: Option<Arc<Mutex<Option<OwnedSemaphorePermit>>>>,
}
impl StreamingBodyInner {
  fn cancel_and_release(&mut self) {
    if let Some(cancel) = &self.cancel_body {
      cancel.cancel();
    }
    self.release_permit();
  }
  fn release_permit(&mut self) {
    if let Some(permit) = &self._permit {
      let _ = lock(permit).take();
    }
  }
}
impl Drop for StreamingBodyInner {
  fn drop(&mut self) {
    self.cancel_and_release()
  }
}
pub(super) struct StreamingWasiInputStream {
  pub(super) inner: StreamingBodyInner,
  pub(super) pending: Bytes,
  pub(super) bytes_read: usize,
  pub(super) eof: bool,
  pub(super) error: Option<ErrorCode>,
  pub(super) _token: Arc<()>,
}
impl StreamingWasiInputStream {
  fn fail(&mut self, code: ErrorCode) {
    self.error = Some(code);
    self.inner.cancel_and_release();
  }
}
impl_pollable!(StreamingWasiInputStream => |self| Box::pin(async move {
  if !self.pending.is_empty() || self.eof || self.error.is_some() { return; }
  let (mut deadline, mut empty_chunks) = (None, 0usize);
  loop {
    let next_item = if let Some(ready) = self.inner.stream.next().now_or_never() {
      Ok(ready)
    } else {
      let dl = *deadline.get_or_insert_with(|| tokio::time::Instant::now() + self.inner.between_bytes_timeout);
      tokio::time::timeout_at(dl, self.inner.stream.next()).await
    };
    match next_item {
      Ok(Some(Ok(chunk))) if chunk.is_empty() => {
        empty_chunks = empty_chunks.saturating_add(1);
        if empty_chunks >= MAX_CONSECUTIVE_EMPTY_CHUNKS { return self.fail(ErrorCode::HttpProtocolError); }
      }
      Ok(Some(Ok(chunk))) => {
        let Some(next) = self.bytes_read.checked_add(chunk.len()).filter(|&n| n <= self.inner.max_bytes) else {
          if let Some(flag) = &self.inner.overflowed { flag.store(true, Ordering::Release); }
          return self.fail(body_size_error(self.inner.kind, Some(self.inner.max_bytes)));
        };
        self.bytes_read = next;
        self.pending = chunk;
        return;
      }
      Ok(None) => {
        self.eof = true;
        return self.inner.release_permit();
      }
      Ok(Some(Err(err))) => return self.fail(map_stream_http_error(&err, self.inner.kind)),
      Err(_) => return self.fail(self.inner.kind.timeout_err()),
    }
  }
}));
impl InputStream for StreamingWasiInputStream {
  fn read(&mut self, size: usize) -> StreamResult<Bytes> {
    if let Some(ref code) = self.error {
      return Err(stream_error_from_code(code.clone()));
    }
    if !self.pending.is_empty() {
      let take = size.min(self.pending.len());
      return Ok(self.pending.split_to(take));
    }
    if self.eof { Err(StreamError::Closed) } else { Ok(Bytes::new()) }
  }
}
pub(super) struct BoundedWasiOutputStream {
  pub(super) channel: Arc<Mutex<BodyChannel>>,
  pub(super) _token: Arc<()>,
}
impl BoundedWasiOutputStream {
  fn check_open(&self) -> StreamResult<()> {
    let g = lock(&self.channel);
    check_body_sink_open(g.finished, g.aborted, g.overflowed, g.kind, g.max_bytes)
  }
}
impl_pollable!(BoundedWasiOutputStream => |self| {
  let channel = Arc::clone(&self.channel);
  Box::pin(std::future::poll_fn(move |cx| {
    let mut g = lock(&channel);
    if g.finished || g.aborted || g.overflowed { return Poll::Ready(()); }
    match &mut g.transport {
      BodyChannelTransport::Buffered(_) => Poll::Ready(()),
      BodyChannelTransport::Streaming { queue, capacity, receiver_dropped, writer_waker, .. } => {
        if *receiver_dropped || queue.len() < *capacity {
          Poll::Ready(())
        } else {
          *writer_waker = Some(cx.waker().clone());
          Poll::Pending
        }
      }
    }
  }))
});
impl OutputStream for BoundedWasiOutputStream {
  fn write(&mut self, bytes: Bytes) -> StreamResult<()> {
    if bytes.len() > WASI_HTTP_WRITE_CHUNK_LIMIT {
      return Err(StreamError::Trap(wasmtime::Error::msg(format!("write chunk ({} bytes) exceeds per-chunk limit ({WASI_HTTP_WRITE_CHUNK_LIMIT} bytes)", bytes.len()))));
    }
    let mut g = lock(&self.channel);
    let (kind, max_bytes) = (g.kind, g.max_bytes);
    check_body_sink_open(g.finished, g.aborted, g.overflowed, kind, max_bytes)?;
    let next = if let Some(max) = max_bytes {
      let cur = g.bytes_written;
      match check_body_sink_advance(cur, bytes.len(), max, &mut g.overflowed, kind) {
        Ok(next) => next,
        Err(err) => {
          let msg = body_size_err_msg(kind.label(), Some(max));
          let http_err = if matches!(kind, BodyChannelKind::Request) { HttpError::request_body_too_large(msg) } else { HttpError::response_body_too_large(msg) };
          g.close_transport(Some(http_err));
          return Err(err);
        }
      }
    } else {
      g.bytes_written.saturating_add(bytes.len())
    };
    let mut wake_reader = None;
    let abort_budget = |g: &mut BodyChannel| {
      g.aborted = true;
      g.close_transport(Some(HttpError::config_error(HOST_HEAP_BUDGET_ERR)));
      StreamError::Trap(wasmtime::Error::msg(HOST_HEAP_BUDGET_ERR))
    };
    if !bytes.is_empty() {
      match &mut g.transport {
        BodyChannelTransport::Buffered(_) => {
          if !g.reservation.try_grow(bytes.len()) {
            return Err(abort_budget(&mut g));
          }
          if let BodyChannelTransport::Buffered(buf) = &mut g.transport {
            buf.extend_from_slice(&bytes);
          }
        }
        BodyChannelTransport::Streaming { .. } => {
          let Some(chunk_reservation) = g.reservation.budget().try_reserve(bytes.len()) else { return Err(abort_budget(&mut g)) };
          let chunk = BudgetedChunk { bytes, _reservation: chunk_reservation };
          if let BodyChannelTransport::Streaming { queue, capacity, receiver_dropped, reader_waker, .. } = &mut g.transport {
            if *receiver_dropped {
              return Err(StreamError::Closed);
            }
            if queue.len() >= *capacity {
              return Err(StreamError::Trap(wasmtime::Error::msg("write exceeds check-write budget")));
            }
            queue.push_back(Ok(chunk));
            wake_reader = reader_waker.take();
          }
        }
      }
    }
    g.bytes_written = next;
    drop(g);
    if let Some(w) = wake_reader {
      w.wake();
    }
    Ok(())
  }
  fn flush(&mut self) -> StreamResult<()> {
    self.check_open()
  }
  fn check_write(&mut self) -> StreamResult<usize> {
    let g = lock(&self.channel);
    check_body_sink_open(g.finished, g.aborted, g.overflowed, g.kind, g.max_bytes)?;
    match &g.transport {
      BodyChannelTransport::Buffered(_) => Ok(WASI_HTTP_WRITE_CHUNK_LIMIT),
      BodyChannelTransport::Streaming { receiver_dropped: true, .. } => Err(StreamError::Closed),
      BodyChannelTransport::Streaming { queue, capacity, .. } => Ok(if queue.len() < *capacity { WASI_HTTP_WRITE_CHUNK_LIMIT } else { 0 }),
    }
  }
}
pub(in super::super) struct ClientCancelGuard(Option<oneshot::Sender<()>>);
impl ClientCancelGuard {
  pub(in super::super) fn new(tx: oneshot::Sender<()>) -> Self {
    Self(Some(tx))
  }
  pub(in super::super) fn disarm(&mut self) {
    self.0 = None
  }
}
impl Drop for ClientCancelGuard {
  fn drop(&mut self) {
    if let Some(tx) = self.0.take() {
      let _ = tx.send(());
    }
  }
}
pub(super) struct BodyChannelStream {
  prefix: Option<BudgetedChunk>,
  channel: Arc<Mutex<BodyChannel>>,
  kind: &'static str,
  cancel_guard: Option<ClientCancelGuard>,
  done: bool,
}
impl futures_util::Stream for BodyChannelStream {
  type Item = Result<Bytes, HttpError>;
  fn poll_next(mut self: Pin<&mut Self>, cx: &mut TaskContext<'_>) -> Poll<Option<Self::Item>> {
    if self.done {
      return Poll::Ready(None);
    }
    if let Some(chunk) = self.prefix.take() {
      return Poll::Ready(Some(Ok(chunk.bytes)));
    }
    let mut g = lock(&self.channel);
    if let BodyChannelTransport::Streaming { queue, writer_waker, .. } = &mut g.transport
      && let Some(item) = queue.pop_front()
    {
      let wake_writer = writer_waker.take();
      drop(g);
      if let Some(w) = wake_writer {
        w.wake();
      }
      let is_err = item.is_err();
      if is_err {
        self.done = true;
        if let Some(guard) = self.cancel_guard.as_mut() {
          guard.disarm();
        }
      }
      return Poll::Ready(Some(item.map(|c| c.bytes)));
    }
    let (overflowed, aborted, finished, max) = (g.overflowed, g.aborted, g.finished, g.max_bytes);
    if overflowed || aborted || finished {
      drop(g);
      self.done = true;
      if let Some(guard) = self.cancel_guard.as_mut() {
        guard.disarm();
      }
      return if overflowed {
        let msg = body_size_err_msg(self.kind, max);
        let http_err = if self.kind == "request" { HttpError::request_body_too_large(msg) } else { HttpError::response_body_too_large(msg) };
        Poll::Ready(Some(Err(http_err)))
      } else if aborted || !finished {
        Poll::Ready(Some(Err(HttpError::protocol_error(format!("outgoing {} body dropped before finish", self.kind)))))
      } else {
        Poll::Ready(None)
      };
    }
    if let BodyChannelTransport::Streaming { reader_waker, .. } = &mut g.transport {
      *reader_waker = Some(cx.waker().clone());
    }
    Poll::Pending
  }
}
impl Drop for BodyChannelStream {
  fn drop(&mut self) {
    let wake_writer = if let BodyChannelTransport::Streaming { receiver_dropped, writer_waker, reader_waker, .. } = &mut lock(&self.channel).transport {
      *receiver_dropped = true;
      *reader_waker = None;
      writer_waker.take()
    } else {
      None
    };
    if let Some(w) = wake_writer {
      w.wake();
    }
  }
}
pub(super) fn body_channel_stream(prefix: Option<BudgetedChunk>, channel: Arc<Mutex<BodyChannel>>, kind: &'static str, cancel_guard: Option<ClientCancelGuard>) -> BodyChannelStream {
  BodyChannelStream { prefix, channel, kind, cancel_guard, done: false }
}
