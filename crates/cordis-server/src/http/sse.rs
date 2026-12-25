use crate::Res;
use crate::protocol::ServerError;
#[cfg(not(target_arch = "wasm32"))]
use crate::response::NativeBody;
#[cfg(not(target_arch = "wasm32"))]
use crate::{BoxNativeByteStream, NativeBytes};
use bytes::Bytes;
use std::time::Duration;

#[cfg(not(target_arch = "wasm32"))]
type SseBytes = NativeBytes;
#[cfg(not(target_arch = "wasm32"))]
type SseBytesMut = ntex::util::BytesMut;
#[cfg(target_arch = "wasm32")]
type SseBytes = Bytes;
#[cfg(target_arch = "wasm32")]
type SseBytesMut = bytes::BytesMut;

pub const SSE_CONTENT_TYPE: &str = "text/event-stream";
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SseEvent {
  buf: SseBytesMut,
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
  fn into_frame(mut self) -> SseBytes {
    self.buf.extend_from_slice(b"\n");
    self.buf.freeze()
  }
  impl_delegators! {
    pub fn new() -> Self => Self { buf: SseBytesMut::with_capacity(64) };
    pub fn event(self, name: impl AsRef<str>) -> Res<Self> => self.field(b"event: ", name.as_ref(), false);
    pub fn id(self, id: impl AsRef<str>) -> Res<Self> => self.field(b"id: ", id.as_ref(), true);
    pub fn retry(mut self, duration: Duration) -> Self => {
      let mut tmp = [0u8; 40];
      let mut idx = tmp.len();
      let mut v = duration.as_millis();
      if v == 0 {
        idx -= 1;
        tmp[idx] = b'0';
      } else {
        while v > 0 {
          idx -= 1;
          tmp[idx] = b'0' + (v % 10) as u8;
          v /= 10;
        }
      }
      self.buf.reserve(7 + (tmp.len() - idx) + 1);
      self.buf.extend_from_slice(b"retry: ");
      self.buf.extend_from_slice(&tmp[idx..]);
      self.buf.extend_from_slice(b"\n");
      self
    };
    pub fn comment(self, text: impl AsRef<str>) -> Res<Self> => self.field(b":", text.as_ref(), false);
    pub fn into_bytes(self) -> Bytes => {
      #[cfg(not(target_arch = "wasm32"))]
      { cordis_http::native_to_bytes(self.into_frame()) }
      #[cfg(target_arch = "wasm32")]
      { self.into_frame() }
    };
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
  pub fn json_data<T: serde::Serialize>(self, data: T) -> Res<Self> {
    #[cfg(not(target_arch = "wasm32"))]
    {
      let mut this = self;
      this.buf.reserve(72);
      this.buf.extend_from_slice(b"data: ");
      let mut w = cordis_http::NativeBytesWriter(this.buf);
      serde_json::to_writer(&mut w, &data).map_err(|e| ServerError::internal(format!("SSE JSON error: {e}")))?;
      this.buf = w.0;
      this.buf.extend_from_slice(b"\n");
      Ok(this)
    }
    #[cfg(target_arch = "wasm32")]
    {
      let json = serde_json::to_string(&data).map_err(|e| ServerError::internal(format!("SSE JSON error: {e}")))?;
      Ok(self.data(json))
    }
  }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseKeepAlive {
  interval: Duration,
  frame: SseBytes,
}
impl Default for SseKeepAlive {
  fn default() -> Self {
    Self { interval: Duration::from_secs(15), frame: SseBytes::from_static(b":\n\n") }
  }
}
impl SseKeepAlive {
  impl_delegators! {
    pub fn new() -> Self => Self::default();
    pub fn interval(mut self, interval: Duration) -> Self => { self.interval = interval; self };
    pub fn text(mut self, text: impl AsRef<str>) -> Res<Self> => { self.frame = SseEvent::new().comment(text)?.into_frame(); Ok(self) };
    pub fn event(mut self, event: SseEvent) -> Self => { self.frame = event.into_frame(); self };
  }
}
#[cfg(not(target_arch = "wasm32"))]
impl crate::Response {
  fn sse_stream(&self, s: BoxNativeByteStream) -> &Self {
    self.finish_native_with(
      |d| {
        d.headers.set_str("content-type", SSE_CONTENT_TYPE);
        d.headers.set_str("cache-control", "no-cache");
      },
      Some(NativeBody::Stream(s)),
    )
  }
  pub fn sse<S: futures_util::Stream<Item = Result<SseEvent, E>> + Send + 'static, E: Into<ServerError> + 'static>(&self, events: S) -> &Self {
    use futures_util::StreamExt;
    self.sse_stream(Box::pin(events.map(|r| r.map(SseEvent::into_frame).map_err(Into::into))))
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
        Poll::Ready(Some(item.map(SseEvent::into_frame).map_err(Into::into)))
      }
      Poll::Ready(None) => Poll::Ready(None),
      Poll::Pending => ticker.poll_tick(cx).map(|_| Some(Ok(NativeBytes::clone(&frame)))),
    })))
  }
}
/// Server-Sent Events (`text/event-stream`) [`IntoResponse`](crate::IntoResponse) wrapper.
#[cfg(not(target_arch = "wasm32"))]
pub struct Sse<S> {
  stream: S,
  keep_alive: Option<SseKeepAlive>,
}
#[cfg(not(target_arch = "wasm32"))]
impl<S> Sse<S> {
  impl_delegators! {
    pub fn new(stream: S) -> Self => Self { stream, keep_alive: None };
    pub fn keep_alive(mut self, keep_alive: SseKeepAlive) -> Self => { self.keep_alive = Some(keep_alive); self };
  }
}
#[cfg(not(target_arch = "wasm32"))]
impl<S, E> crate::IntoResponse for Sse<S>
where
  S: futures_util::Stream<Item = Result<SseEvent, E>> + Send + 'static,
  E: Into<ServerError> + 'static,
{
  fn into_response(self, res: &crate::Response) -> Res<()> {
    match self.keep_alive {
      Some(ka) => {
        res.sse_with_keepalive(self.stream, ka);
      }
      None => {
        res.sse(self.stream);
      }
    }
    Ok(())
  }
}
