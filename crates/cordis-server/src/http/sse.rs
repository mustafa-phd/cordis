#[cfg(not(target_arch = "wasm32"))]
use crate::NativeBytes;
use crate::Res;
use crate::protocol::ServerError;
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
use cordis_integrity::ascii::{fmt_u128, has_zero_byte};
const CR_MASK: u64 = u64::from_ne_bytes([b'\r'; 8]);
const LF_MASK: u64 = u64::from_ne_bytes([b'\n'; 8]);
#[inline]
fn find_cr_or_lf(bytes: &[u8]) -> Option<usize> {
  super::find_byte_swar(bytes, |w| has_zero_byte(w ^ CR_MASK) | has_zero_byte(w ^ LF_MASK), |c| c == b'\r' || c == b'\n')
}
#[inline]
fn has_invalid_field_byte(bytes: &[u8], nul: bool) -> bool {
  let (chunks, rem) = bytes.as_chunks::<8>();
  chunks.iter().any(|chunk| {
    let w = u64::from_ne_bytes(*chunk);
    (has_zero_byte(w ^ CR_MASK) | has_zero_byte(w ^ LF_MASK) | if nul { has_zero_byte(w) } else { 0 }) != 0
  }) || rem.iter().any(|&c| c == b'\r' || c == b'\n' || (nul && c == 0))
}
pub const SSE_CONTENT_TYPE: &str = "text/event-stream";
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SseEvent {
  buf: SseBytesMut,
}
impl SseEvent {
  def_fns! {
    #[inline] fn push_line(&mut self, pfx: &[u8], val: &[u8]) { self.buf.reserve(pfx.len() + val.len() + 1); self.buf.extend_from_slice(pfx); self.buf.extend_from_slice(val); self.buf.extend_from_slice(b"\n"); }
    #[inline] fn field(mut self, pfx: &[u8], val: &str, nul: bool) -> Res<Self> { if has_invalid_field_byte(val.as_bytes(), nul) { return Err(ServerError::internal("invalid SSE field")); } self.push_line(pfx, val.as_bytes()); Ok(self) }
    #[inline] fn into_frame(mut self) -> SseBytes { self.buf.extend_from_slice(b"\n"); self.buf.freeze() }
    #[inline] pub fn new() -> Self { Self { buf: SseBytesMut::with_capacity(256) } }
    #[inline] pub fn event(self, name: impl AsRef<str>) -> Res<Self> { self.field(b"event: ", name.as_ref(), false) }
    #[inline] pub fn id(self, id: impl AsRef<str>) -> Res<Self> { self.field(b"id: ", id.as_ref(), true) }
    #[inline] pub fn comment(self, text: impl AsRef<str>) -> Res<Self> { self.field(b":", text.as_ref(), false) }
    #[inline] pub fn retry(mut self, duration: Duration) -> Self { self.push_line(b"retry: ", fmt_u128(duration.as_millis(), &mut [0u8; 40])); self }
    #[inline] pub fn into_bytes(self) -> Bytes { #[cfg(not(target_arch = "wasm32"))] { cordis_http::native_to_bytes(self.into_frame()) } #[cfg(target_arch = "wasm32")] { self.into_frame() } }
  }
  #[inline]
  pub fn data(mut self, data: impl AsRef<str>) -> Self {
    let mut rem = data.as_ref().as_bytes();
    self.buf.reserve(rem.len() + 28);
    loop {
      let (line, next) = match find_cr_or_lf(rem) {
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
    #[cfg(not(target_arch = "wasm32"))]
    {
      self.buf.reserve(72);
      self.buf.extend_from_slice(b"data: ");
      let mut w = cordis_http::NativeBytesWriter(self.buf);
      serde_json::to_writer(&mut w, &data).map_err(|e| ServerError::internal(format!("SSE JSON error: {e}")))?;
      self.buf = w.0;
      self.buf.extend_from_slice(b"\n");
      Ok(self)
    }
    #[cfg(target_arch = "wasm32")]
    Ok(self.data(serde_json::to_string(&data).map_err(|e| ServerError::internal(format!("SSE JSON error: {e}")))?))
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
  def_fns! {
    pub fn new() -> Self { Self::default() }
    pub fn interval(mut self, interval: Duration) -> Self { self.interval = interval; self }
    pub fn text(mut self, text: impl AsRef<str>) -> Res<Self> { self.frame = SseEvent::new().comment(text)?.into_frame(); Ok(self) }
    pub fn event(mut self, event: SseEvent) -> Self { self.frame = event.into_frame(); self }
  }
}
#[cfg(not(target_arch = "wasm32"))]
mod native {
  use super::{SSE_CONTENT_TYPE, SseEvent, SseKeepAlive};
  use crate::{BoxNativeByteStream, NativeBytes, Res, ServerError, response::NativeBody};
  impl crate::Response {
    fn sse_stream(&self, s: BoxNativeByteStream) -> &Self {
      self.finish_native_with(
        |d| {
          d.headers.set_ntex_header(ntex::http::header::CONTENT_TYPE, ntex::http::header::HeaderValue::from_static(SSE_CONTENT_TYPE));
          d.headers.set_ntex_header(ntex::http::header::CACHE_CONTROL, ntex::http::header::HeaderValue::from_static("no-cache"));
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
  pub struct Sse<S> {
    stream: S,
    keep_alive: Option<SseKeepAlive>,
  }
  impl<S> Sse<S> {
    def_fns! {
      pub fn new(stream: S) -> Self { Self { stream, keep_alive: None } }
      pub fn keep_alive(mut self, keep_alive: SseKeepAlive) -> Self { self.keep_alive = Some(keep_alive); self }
    }
  }
  impl<S: futures_util::Stream<Item = Result<SseEvent, E>> + Send + 'static, E: Into<ServerError> + 'static> crate::IntoResponse for Sse<S> {
    fn into_response(self, res: &crate::Response) -> Res<()> {
      match self.keep_alive {
        Some(ka) => res.sse_with_keepalive(self.stream, ka),
        None => res.sse(self.stream),
      };
      Ok(())
    }
  }
}
#[cfg(not(target_arch = "wasm32"))]
pub use native::Sse;
