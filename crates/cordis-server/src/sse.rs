//! Server-Sent Events (SSE) encoding and keep-alive streaming.

use std::fmt::{self, Write as _};
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use serde::Serialize;

use crate::error::ServerError;

pub const SSE_CONTENT_TYPE: &str = "text/event-stream";
pub const DEFAULT_SSE_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(15);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SseError {
    InvalidEventName,
    InvalidEventId,
    JsonSerialize(String),
}

impl fmt::Display for SseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidEventName => f.write_str("SSE event name must not contain '\\r' or '\\n'"),
            Self::InvalidEventId => {
                f.write_str("SSE event id must not contain '\\r', '\\n', or '\\0'")
            }
            Self::JsonSerialize(err) => write!(f, "SSE JSON serialization failed: {err}"),
        }
    }
}

impl std::error::Error for SseError {}
impl From<SseError> for ServerError {
    fn from(v: SseError) -> Self {
        Self::internal(v.to_string())
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SseEvent {
    buffer: BytesMut,
}

impl SseEvent {
    #[inline]
    pub fn new() -> Self {
        Self {
            buffer: BytesMut::new(),
        }
    }

    #[inline]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buffer: BytesMut::with_capacity(capacity),
        }
    }

    pub fn event(mut self, event: impl AsRef<str>) -> Result<Self, SseError> {
        let bytes = event.as_ref().as_bytes();
        if memchr::memchr2(b'\r', b'\n', bytes).is_some() {
            return Err(SseError::InvalidEventName);
        }
        self.buffer.reserve(bytes.len() + 8);
        self.buffer.put_slice(b"event: ");
        self.buffer.put_slice(bytes);
        self.buffer.put_u8(b'\n');
        Ok(self)
    }

    pub fn id(mut self, id: impl AsRef<str>) -> Result<Self, SseError> {
        let bytes = id.as_ref().as_bytes();
        if memchr::memchr3(b'\r', b'\n', b'\0', bytes).is_some() {
            return Err(SseError::InvalidEventId);
        }
        self.buffer.reserve(bytes.len() + 5);
        self.buffer.put_slice(b"id: ");
        self.buffer.put_slice(bytes);
        self.buffer.put_u8(b'\n');
        Ok(self)
    }

    pub fn retry(mut self, duration: Duration) -> Self {
        self.buffer.reserve(24);
        self.buffer.put_slice(b"retry: ");
        let _ = write!(&mut self.buffer, "{}", duration.as_millis());
        self.buffer.put_u8(b'\n');
        self
    }

    pub fn data(mut self, data: impl AsRef<str>) -> Self {
        write_prefixed_lines(&mut self.buffer, b"data: ", data.as_ref().as_bytes());
        self
    }

    pub fn json_data<T: Serialize>(mut self, value: &T) -> Result<Self, SseError> {
        let encoded = crate::http_util::to_json_vec(value).map_err(SseError::JsonSerialize)?;
        self.buffer.reserve(encoded.len() + 7);
        self.buffer.put_slice(b"data: ");
        self.buffer.put_slice(&encoded);
        self.buffer.put_u8(b'\n');
        Ok(self)
    }

    pub fn comment(mut self, comment: impl AsRef<str>) -> Self {
        let bytes = comment.as_ref().as_bytes();
        if bytes.is_empty() {
            self.buffer.reserve(2);
            self.buffer.put_slice(b":\n");
            return self;
        }
        write_prefixed_lines(&mut self.buffer, b": ", bytes);
        self
    }

    #[inline]
    pub fn into_bytes(mut self) -> Bytes {
        self.buffer.put_u8(b'\n');
        self.buffer.freeze()
    }
}

impl From<SseEvent> for Bytes {
    #[inline]
    fn from(event: SseEvent) -> Self {
        event.into_bytes()
    }
}

#[inline]
fn write_prefixed_lines(buf: &mut BytesMut, prefix: &[u8], mut remaining: &[u8]) {
    buf.reserve(remaining.len() + prefix.len() + 1);
    loop {
        match memchr::memchr2(b'\r', b'\n', remaining) {
            Some(idx) => {
                buf.put_slice(prefix);
                buf.put_slice(&remaining[..idx]);
                buf.put_u8(b'\n');
                let step =
                    usize::from(remaining[idx] == b'\r' && remaining.get(idx + 1) == Some(&b'\n'))
                        + 1;
                remaining = &remaining[idx + step..];
            }
            None => {
                buf.put_slice(prefix);
                buf.put_slice(remaining);
                buf.put_u8(b'\n');
                break;
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseKeepAlive {
    interval: Duration,
    comment: Bytes,
}

impl Default for SseKeepAlive {
    #[inline]
    fn default() -> Self {
        Self::new()
    }
}

impl SseKeepAlive {
    #[inline]
    pub fn new() -> Self {
        Self {
            interval: DEFAULT_SSE_KEEP_ALIVE_INTERVAL,
            comment: Bytes::from_static(b":\n\n"),
        }
    }
    #[inline]
    pub fn interval(mut self, interval: Duration) -> Self {
        self.interval = interval;
        self
    }
    pub fn text(mut self, text: impl AsRef<str>) -> Self {
        self.comment = SseEvent::new().comment(text).into_bytes();
        self
    }
    #[inline]
    pub fn event(mut self, event: SseEvent) -> Self {
        self.comment = event.into_bytes();
        self
    }
    #[inline]
    pub fn interval_duration(&self) -> Duration {
        self.interval
    }
    #[inline]
    pub fn comment_bytes(&self) -> &Bytes {
        &self.comment
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub struct SseStream<S> {
    inner: std::pin::Pin<Box<S>>,
    timer: tokio::time::Interval,
    comment: Bytes,
}

#[cfg(not(target_arch = "wasm32"))]
impl<S> SseStream<S> {
    pub fn new(stream: S, keep_alive: SseKeepAlive) -> Self {
        let period = keep_alive.interval.max(Duration::from_millis(1));
        let mut timer = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
        timer.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        Self {
            inner: Box::pin(stream),
            timer,
            comment: keep_alive.comment,
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl<S, E> futures_util::Stream for SseStream<S>
where
    S: futures_util::Stream<Item = Result<SseEvent, E>>,
{
    type Item = Result<Bytes, E>;

    fn poll_next(
        self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        let this = self.get_mut();
        match this.inner.as_mut().poll_next(cx) {
            std::task::Poll::Ready(Some(Ok(event))) => {
                this.timer.reset();
                std::task::Poll::Ready(Some(Ok(event.into_bytes())))
            }
            std::task::Poll::Ready(Some(Err(err))) => std::task::Poll::Ready(Some(Err(err))),
            std::task::Poll::Ready(None) => std::task::Poll::Ready(None),
            std::task::Poll::Pending => match this.timer.poll_tick(cx) {
                std::task::Poll::Ready(_) => std::task::Poll::Ready(Some(Ok(this.comment.clone()))),
                std::task::Poll::Pending => std::task::Poll::Pending,
            },
        }
    }
}
