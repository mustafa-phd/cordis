use crate::Res;
use crate::protocol::ServerError;
#[cfg(not(target_arch = "wasm32"))]
use crate::{BoxByteStream, FinalizedBody};
use bytes::{Bytes, BytesMut};
use std::time::Duration;
pub const SSE_CONTENT_TYPE: &str = "text/event-stream";
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SseEvent {
  buf: BytesMut,
}
impl SseEvent {
  fn field(mut self, pfx: &[u8], val: &str, nul: bool) -> Res<Self> {
    let b = val.as_bytes();
    if b.iter().any(|&c| c == b'\r' || c == b'\n' || (nul && c == 0)) {
      return Err(ServerError::internal("invalid SSE field"));
    }
    self.buf.reserve(pfx.len() + b.len() + 1);
    self.buf.extend_from_slice(pfx);
    self.buf.extend_from_slice(b);
    self.buf.extend_from_slice(b"\n");
    Ok(self)
  }
  impl_delegators! {
    pub fn new() -> Self => Self::default();
    pub fn event(self, name: impl AsRef<str>) -> Res<Self> => self.field(b"event: ", name.as_ref(), false);
    pub fn id(self, id: impl AsRef<str>) -> Res<Self> => self.field(b"id: ", id.as_ref(), true);
    pub fn retry(mut self, duration: Duration) -> Self => { use std::fmt::Write; let _ = writeln!(self.buf, "retry: {}", duration.as_millis()); self };
    pub fn comment(self, text: impl AsRef<str>) -> Res<Self> => self.field(b":", text.as_ref(), false);
    pub fn into_bytes(mut self) -> Bytes => { self.buf.extend_from_slice(b"\n"); self.buf.freeze() };
  }
  pub fn data(mut self, data: impl AsRef<str>) -> Self {
    let mut rem = data.as_ref().as_bytes();
    self.buf.reserve(rem.len() + 7);
    loop {
      let (line, next) = match rem.iter().position(|&c| c == b'\r' || c == b'\n') {
        Some(i) => (&rem[..i], Some(&rem[i + 1 + usize::from(rem[i] == b'\r' && rem.get(i + 1) == Some(&b'\n'))..])),
        None => (rem, None),
      };
      self.buf.extend_from_slice(b"data: ");
      self.buf.extend_from_slice(line);
      self.buf.extend_from_slice(b"\n");
      match next {
        Some(r) => rem = r,
        None => return self,
      }
    }
  }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseKeepAlive {
  interval: Duration,
  frame: Bytes,
}
impl Default for SseKeepAlive {
  fn default() -> Self {
    Self { interval: Duration::from_secs(15), frame: Bytes::from_static(b":\n\n") }
  }
}
impl SseKeepAlive {
  impl_delegators! {
    pub fn new() -> Self => Self::default();
    pub fn interval(mut self, interval: Duration) -> Self => { self.interval = interval; self };
    pub fn text(mut self, text: impl AsRef<str>) -> Res<Self> => { self.frame = SseEvent::new().comment(text)?.into_bytes(); Ok(self) };
    pub fn event(mut self, event: SseEvent) -> Self => { self.frame = event.into_bytes(); self };
  }
}
#[cfg(not(target_arch = "wasm32"))]
impl crate::Response {
  fn sse_stream(&self, s: BoxByteStream) -> &Self {
    self.with_data(|d, fin| {
      d.headers.set_str("content-type", SSE_CONTENT_TYPE);
      d.headers.set_str("cache-control", "no-cache");
      (d.body, *fin) = (FinalizedBody::Stream { stream: std::sync::Mutex::new(s), content_length: None }, true);
    })
  }
  pub fn sse<S: futures_util::Stream<Item = Result<SseEvent, E>> + Send + 'static, E: Into<ServerError> + 'static>(&self, events: S) -> &Self {
    use futures_util::StreamExt;
    self.sse_stream(Box::pin(events.map(|r| r.map(SseEvent::into_bytes).map_err(Into::into))))
  }
  pub fn sse_with_keepalive<S: futures_util::Stream<Item = Result<SseEvent, E>> + Send + 'static, E: Into<ServerError> + 'static>(&self, events: S, keep_alive: SseKeepAlive) -> &Self {
    use std::task::Poll;
    let SseKeepAlive { interval: period, frame } = keep_alive;
    if period.is_zero() {
      return self.sse(events);
    }
    let mut events = Box::pin(events);
    let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    self.sse_stream(Box::pin(futures_util::stream::poll_fn(move |cx| match events.as_mut().poll_next(cx) {
      Poll::Ready(Some(item)) => {
        ticker.reset();
        Poll::Ready(Some(item.map(SseEvent::into_bytes).map_err(Into::into)))
      }
      Poll::Ready(None) => Poll::Ready(None),
      Poll::Pending => ticker.poll_tick(cx).map(|_| Some(Ok(Bytes::clone(&frame)))),
    })))
  }
}
