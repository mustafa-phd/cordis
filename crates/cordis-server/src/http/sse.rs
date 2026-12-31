use crate::Res;
use crate::protocol::ServerError;
use bytes::Bytes;
use std::time::Duration;

#[cfg(not(target_arch = "wasm32"))]
type SseBuf = ntex::util::BytesMut;
#[cfg(target_arch = "wasm32")]
type SseBuf = bytes::BytesMut;

#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
struct SseBufWriter<'a>(&'a mut ntex::util::BytesMut);

#[cfg(all(not(target_arch = "wasm32"), feature = "json"))]
impl std::io::Write for SseBufWriter<'_> {
  #[inline]
  fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
    self.0.extend_from_slice(buf);
    Ok(buf.len())
  }
  #[inline]
  fn flush(&mut self) -> std::io::Result<()> {
    Ok(())
  }
}

use cordis_integrity::ascii::{fmt_u128, has_zero_byte};
const CR_MASK: u64 = u64::from_ne_bytes([b'\r'; 8]);
const LF_MASK: u64 = u64::from_ne_bytes([b'\n'; 8]);
#[inline]
fn find_crlf_swar(bytes: &[u8]) -> Option<usize> {
  let (chunks, rem) = bytes.as_chunks::<8>();
  for (ci, chunk) in chunks.iter().enumerate() {
    let w = u64::from_ne_bytes(*chunk);
    let hit = has_zero_byte(w ^ CR_MASK) | has_zero_byte(w ^ LF_MASK);
    if hit != 0 {
      #[cfg(target_endian = "little")]
      let j = (hit.trailing_zeros() >> 3) as usize;
      #[cfg(target_endian = "big")]
      let j = (hit.leading_zeros() >> 3) as usize;
      return Some(ci * 8 + j);
    }
  }
  rem.iter().position(|&c| c == b'\r' || c == b'\n').map(|j| chunks.len() * 8 + j)
}
pub const SSE_CONTENT_TYPE: &str = "text/event-stream";
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SseEvent {
  buf: SseBuf,
}
impl SseEvent {
  #[inline]
  fn push_line(&mut self, pfx: &[u8], val: &[u8]) {
    self.buf.reserve(pfx.len() + val.len() + 1);
    self.buf.extend_from_slice(pfx);
    self.buf.extend_from_slice(val);
    self.buf.extend_from_slice(b"\n");
  }
  #[inline]
  fn field(mut self, pfx: &[u8], val: &str, nul: bool) -> Res<Self> {
    let (chunks, rem) = val.as_bytes().as_chunks::<8>();
    let bad = chunks.iter().any(|c| {
      let w = u64::from_ne_bytes(*c);
      (has_zero_byte(w ^ CR_MASK) | has_zero_byte(w ^ LF_MASK) | if nul { has_zero_byte(w) } else { 0 }) != 0
    }) || rem.iter().any(|&c| c == b'\r' || c == b'\n' || (nul && c == 0));
    ensure!(!bad, ServerError::internal("invalid SSE field"));
    self.push_line(pfx, val.as_bytes());
    Ok(self)
  }
  #[cfg(target_arch = "wasm32")]
  #[inline]
  fn into_frame(mut self) -> Bytes {
    self.buf.extend_from_slice(b"\n");
    self.buf.freeze()
  }
  #[cfg(not(target_arch = "wasm32"))]
  #[inline]
  fn into_native_frame(mut self) -> crate::NativeBytes {
    self.buf.extend_from_slice(b"\n");
    self.buf.freeze()
  }
  #[inline]
  pub fn new() -> Self {
    Self { buf: SseBuf::with_capacity(256) }
  }
  #[inline]
  pub fn event(self, name: impl AsRef<str>) -> Res<Self> {
    self.field(b"event: ", name.as_ref(), false)
  }
  #[inline]
  pub fn id(self, id: impl AsRef<str>) -> Res<Self> {
    self.field(b"id: ", id.as_ref(), true)
  }
  #[inline]
  pub fn comment(self, text: impl AsRef<str>) -> Res<Self> {
    self.field(b":", text.as_ref(), false)
  }
  #[inline]
  pub fn retry(mut self, duration: Duration) -> Self {
    self.push_line(b"retry: ", fmt_u128(duration.as_millis(), &mut [0u8; 40]));
    self
  }
  #[inline]
  pub fn into_bytes(self) -> Bytes {
    #[cfg(not(target_arch = "wasm32"))]
    return cordis_http::native_to_bytes(self.into_native_frame());
    #[cfg(target_arch = "wasm32")]
    self.into_frame()
  }
  #[inline]
  pub fn data(mut self, data: impl AsRef<str>) -> Self {
    let mut rem = data.as_ref().as_bytes();
    self.buf.reserve(rem.len() + 28);
    loop {
      let (line, next) = match find_crlf_swar(rem) {
        Some(i) => (&rem[..i], Some(&rem[i + 1 + usize::from(rem[i] == b'\r' && rem.get(i + 1) == Some(&b'\n'))..])),
        None => (rem, None),
      };
      self.buf.extend_from_slice(b"data: ");
      self.buf.extend_from_slice(line);
      self.buf.extend_from_slice(b"\n");
      let Some(r) = next else { return self };
      rem = r;
    }
  }
  #[cfg(feature = "json")]
  pub fn json_data<T: serde::Serialize>(mut self, data: T) -> Res<Self> {
    self.buf.reserve(72);
    self.buf.extend_from_slice(b"data: ");
    #[cfg(not(target_arch = "wasm32"))]
    serde_json::to_writer(&mut SseBufWriter(&mut self.buf), &data).map_err(|e| ServerError::internal(format!("SSE JSON error: {e}")))?;
    #[cfg(target_arch = "wasm32")]
    {
      use bytes::BufMut;
      serde_json::to_writer((&mut self.buf).writer(), &data).map_err(|e| ServerError::internal(format!("SSE JSON error: {e}")))?;
    }
    self.buf.extend_from_slice(b"\n");
    Ok(self)
  }
}
#[cfg(not(target_arch = "wasm32"))]
type KeepAliveFrame = crate::NativeBytes;
#[cfg(target_arch = "wasm32")]
type KeepAliveFrame = Bytes;
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseKeepAlive {
  interval: Duration,
  frame: KeepAliveFrame,
}
impl Default for SseKeepAlive {
  fn default() -> Self {
    Self { interval: Duration::from_secs(15), frame: KeepAliveFrame::from_static(b":\n\n") }
  }
}
impl SseKeepAlive {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn interval(mut self, interval: Duration) -> Self {
    self.interval = interval;
    self
  }
  pub fn text(self, text: impl AsRef<str>) -> Res<Self> {
    Ok(self.event(SseEvent::new().comment(text)?))
  }
  pub fn event(mut self, event: SseEvent) -> Self {
    #[cfg(not(target_arch = "wasm32"))]
    {
      self.frame = event.into_native_frame();
    }
    #[cfg(target_arch = "wasm32")]
    {
      self.frame = event.into_frame();
    }
    self
  }
}
#[cfg(not(target_arch = "wasm32"))]
mod native {
  use super::{SSE_CONTENT_TYPE, SseEvent, SseKeepAlive};
  use crate::{BoxNativeByteStream, NativeBytes, Res, ServerError, response::FinalizedBody};
  impl crate::Response {
    fn sse_stream(&self, s: BoxNativeByteStream) -> &Self {
      use ntex::http::header::{CACHE_CONTROL, CONTENT_TYPE, HeaderValue};
      self.finish_with(
        |d| [(CONTENT_TYPE, SSE_CONTENT_TYPE), (CACHE_CONTROL, "no-cache")].into_iter().for_each(|(k, v)| d.headers.set_ntex_header(k, HeaderValue::from_static(v))),
        FinalizedBody::NativeStream { stream: s, content_length: None },
      )
    }
    pub fn sse<S: futures_util::Stream<Item = Result<SseEvent, E>> + Send + 'static, E: Into<ServerError> + 'static>(&self, events: S) -> &Self {
      use futures_util::StreamExt;
      self.sse_stream(Box::pin(events.map(|r| r.map(SseEvent::into_native_frame).map_err(Into::into))))
    }
    pub fn sse_with_keepalive<S: futures_util::Stream<Item = Result<SseEvent, E>> + Send + 'static, E: Into<ServerError> + 'static>(&self, events: S, keep_alive: SseKeepAlive) -> &Self {
      use std::task::Poll;
      let SseKeepAlive { interval: period, frame } = keep_alive;
      bail_if!(period.is_zero(), self.sse(events));
      let mut events = Box::pin(events);
      let mut ticker = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
      ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
      self.sse_stream(Box::pin(futures_util::stream::poll_fn(move |cx| match events.as_mut().poll_next(cx) {
        Poll::Ready(Some(item)) => {
          ticker.reset();
          Poll::Ready(Some(item.map(SseEvent::into_native_frame).map_err(Into::into)))
        }
        Poll::Ready(None) => Poll::Ready(None),
        Poll::Pending => ticker.poll_tick(cx).map(|_| Some(Ok(NativeBytes::clone(&frame)))),
      })))
    }
  }
  pub struct Sse<S> {
    stream: S,
    keep_alive: Option<SseKeepAlive>,
  }
  impl<S> Sse<S> {
    pub fn new(stream: S) -> Self {
      Self { stream, keep_alive: None }
    }
    pub fn keep_alive(mut self, keep_alive: SseKeepAlive) -> Self {
      self.keep_alive = Some(keep_alive);
      self
    }
  }
  impl<S: futures_util::Stream<Item = Result<SseEvent, E>> + Send + 'static, E: Into<ServerError> + 'static> crate::IntoResponse for Sse<S> {
    fn into_response(self, res: &crate::Response) -> Res<()> {
      let _ = if let Some(ka) = self.keep_alive { res.sse_with_keepalive(self.stream, ka) } else { res.sse(self.stream) };
      Ok(())
    }
  }
}
#[cfg(not(target_arch = "wasm32"))]
pub use native::Sse;
