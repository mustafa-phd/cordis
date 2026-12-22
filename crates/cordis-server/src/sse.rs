//! Server-Sent Events (SSE) encoding and keep-alive streaming for `cordis-server`.
//!
//! - Single-pass `bytes::BytesMut` framing using `memchr` (zero `regex`, `#![forbid(unsafe_code)]`)
//! - Typed JSON payloads via `crate::http_util::to_json_vec` (`sonic-rs` on native, `serde_json` on `wasm32`)
//! - Strict rejection of forbidden control characters (`\r`, `\n` in `event`; `\r`, `\n`, `\0` in `id`)
//! - O(1) polling [`SseStream`] keep-alive adapter on non-`wasm32` targets backed by `tokio::time::Interval`
//!   with pre-encoded static comment bytes (no background task spawned per connection)

use std::fmt::{self, Write as _};
use std::time::Duration;

use bytes::{BufMut, Bytes, BytesMut};
use serde::Serialize;

use crate::error::ServerError;

/// Canonical MIME type for Server-Sent Events (`text/event-stream`).
pub const SSE_CONTENT_TYPE: &str = "text/event-stream";

/// Default idle interval between SSE keep-alive comment heartbeats (15 seconds).
pub const DEFAULT_SSE_KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(15);

/// Errors produced when building or encoding an [`SseEvent`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SseError {
    /// The `event` field contained a forbidden `\r` or `\n` byte.
    InvalidEventName,
    /// The `id` field contained a forbidden `\r`, `\n`, or `\0` byte.
    InvalidEventId,
    /// Serializing a JSON payload via [`SseEvent::json_data`] failed.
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
    fn from(value: SseError) -> Self {
        Self::internal(value.to_string())
    }
}

/// A single Server-Sent Event encoded in a single pass into a [`BytesMut`] buffer.
///
/// Field lines are written directly as builder methods are chained, and [`Self::into_bytes`]
/// appends the terminating `\n` and freezes the buffer into zero-copy [`Bytes`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SseEvent {
    buffer: BytesMut,
}

impl SseEvent {
    /// Creates an empty [`SseEvent`] builder.
    #[inline]
    pub fn new() -> Self {
        Self {
            buffer: BytesMut::new(),
        }
    }

    /// Creates an empty [`SseEvent`] builder with pre-allocated buffer capacity.
    #[inline]
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            buffer: BytesMut::with_capacity(capacity),
        }
    }

    /// Sets the `event` field (`event: <name>\n`).
    ///
    /// Returns [`SseError::InvalidEventName`] without panicking if `event` contains `\r` or `\n`.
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

    /// Sets the `id` field (`id: <id>\n`).
    ///
    /// Returns [`SseError::InvalidEventId`] without panicking if `id` contains `\r`, `\n`, or `\0`.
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

    /// Sets the `retry` reconnection interval in milliseconds (`retry: <ms>\n`).
    pub fn retry(mut self, duration: Duration) -> Self {
        let millis = duration.as_millis();
        self.buffer.reserve(24);
        self.buffer.put_slice(b"retry: ");
        let _ = write!(&mut self.buffer, "{millis}");
        self.buffer.put_u8(b'\n');
        self
    }

    /// Appends one or more `data: <line>\n` fields, splitting on `\r\n`, `\r`, and `\n`
    /// in a single pass using `memchr`.
    pub fn data(mut self, data: impl AsRef<str>) -> Self {
        write_prefixed_lines(&mut self.buffer, b"data: ", data.as_ref().as_bytes());
        self
    }

    /// Serializes `value` as JSON via [`crate::http_util::to_json_vec`] (`sonic-rs` on native,
    /// `serde_json` on `wasm32`) and appends it as a `data: <json>\n` field.
    pub fn json_data<T: Serialize>(mut self, value: &T) -> Result<Self, SseError> {
        let encoded = crate::http_util::to_json_vec(value).map_err(SseError::JsonSerialize)?;
        self.buffer.reserve(encoded.len() + 7);
        self.buffer.put_slice(b"data: ");
        self.buffer.put_slice(&encoded);
        self.buffer.put_u8(b'\n');
        Ok(self)
    }

    /// Appends one or more SSE comment lines (`: <line>\n`), splitting on `\r\n`, `\r`, and `\n`
    /// in a single pass using `memchr` so comment payloads cannot inject arbitrary SSE fields.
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

    /// Appends the terminating blank line (`\n`) and freezes this event into wire-ready [`Bytes`].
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

/// Writes `bytes` split on `\r\n`, `\r`, and `\n` in a single pass using `memchr`,
/// prefixing every line with `prefix` and terminating each with `\n`.
#[inline]
fn write_prefixed_lines(buf: &mut BytesMut, prefix: &[u8], mut remaining: &[u8]) {
    buf.reserve(remaining.len() + prefix.len() + 1);
    loop {
        match memchr::memchr2(b'\r', b'\n', remaining) {
            Some(idx) => {
                buf.put_slice(prefix);
                buf.put_slice(&remaining[..idx]);
                buf.put_u8(b'\n');
                if remaining[idx] == b'\r' && remaining.get(idx + 1) == Some(&b'\n') {
                    remaining = &remaining[idx + 2..];
                } else {
                    remaining = &remaining[idx + 1..];
                }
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

/// Keep-alive heartbeat configuration for Server-Sent Events streams.
///
/// Comment bytes are pre-encoded once so every heartbeat tick is an O(1) [`Bytes::clone`]
/// with zero heap allocation on the hot path.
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
    /// Creates a new [`SseKeepAlive`] with the default 15-second interval and `":\n\n"` heartbeat.
    #[inline]
    pub fn new() -> Self {
        Self {
            interval: DEFAULT_SSE_KEEP_ALIVE_INTERVAL,
            comment: Bytes::from_static(b":\n\n"),
        }
    }

    /// Configures the idle interval between keep-alive heartbeats.
    #[inline]
    pub fn interval(mut self, interval: Duration) -> Self {
        self.interval = interval;
        self
    }

    /// Configures the keep-alive comment text, pre-encoded once into static wire bytes.
    pub fn text(mut self, text: impl AsRef<str>) -> Self {
        self.comment = SseEvent::new().comment(text).into_bytes();
        self
    }

    /// Configures a custom pre-encoded [`SseEvent`] to emit on each keep-alive tick.
    #[inline]
    pub fn event(mut self, event: SseEvent) -> Self {
        self.comment = event.into_bytes();
        self
    }

    /// Returns the configured keep-alive interval.
    #[inline]
    pub fn interval_duration(&self) -> Duration {
        self.interval
    }

    /// Returns the pre-encoded keep-alive frame bytes.
    #[inline]
    pub fn comment_bytes(&self) -> &Bytes {
        &self.comment
    }
}

/// O(1) polling SSE stream adapter that encodes [`SseEvent`] items and emits pre-encoded
/// keep-alive comment heartbeats after idle intervals without spawning a background task.
#[cfg(not(target_arch = "wasm32"))]
pub struct SseStream<S> {
    inner: std::pin::Pin<Box<S>>,
    timer: tokio::time::Interval,
    comment: Bytes,
}

#[cfg(not(target_arch = "wasm32"))]
impl<S> SseStream<S> {
    /// Wraps `stream` with periodic keep-alive heartbeats configured by `keep_alive`.
    pub fn new(stream: S, keep_alive: SseKeepAlive) -> Self {
        let period = keep_alive.interval.max(Duration::from_millis(1));
        let start = tokio::time::Instant::now() + period;
        let mut timer = tokio::time::interval_at(start, period);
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
