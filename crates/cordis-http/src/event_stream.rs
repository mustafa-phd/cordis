//! WHATWG `text/event-stream` (Server-Sent Events) parser over `futures-util` streams.
//!
//! Mirrors `packages/http/src/event-stream.ts`:
//! - Strips a leading UTF-8 BOM (`\u{FEFF}`).
//! - Decodes multi-byte UTF-8 sequences split across arbitrary chunk boundaries.
//! - Splits lines on `CRLF`, `CR`, and `LF` across chunk boundaries.
//! - Tracks `event` (defaulting to `"message"`), `data` (joined by `\n`), `id` (ignoring values with NUL),
//!   and `retry` (last valid ASCII-digit reconnection time in milliseconds).
//! - Discards unterminated trailing events at EOF.

use std::collections::VecDeque;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use futures_util::Stream;
use serde::{Deserialize, Serialize};

use crate::config::DEFAULT_MAX_SSE_EVENT_BYTES;
use crate::error::HttpError;

/// An event of a `text/event-stream` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerSentEvent {
    /// The `event` field of the event, or `"message"` if omitted.
    pub event: String,
    /// The `data` fields of the event, joined by `\n`.
    pub data: String,
    /// The last event ID, persisted across subsequent events until replaced.
    pub id: String,
    /// The reconnection time in milliseconds, set by the last valid `retry` field.
    pub retry: Option<u64>,
}

/// Boxed `Send` stream of parsed [`ServerSentEvent`] items.
pub type EventStream = Pin<Box<dyn Stream<Item = Result<ServerSentEvent, HttpError>> + Send>>;

/// Incremental WHATWG Server-Sent Events parser state machine.
#[derive(Debug)]
struct SseParser {
    /// Leftover incomplete UTF-8 bytes from the previous chunk (at most 3 bytes).
    utf8_pending: Vec<u8>,
    /// Whether the leading UTF-8 BOM has already been checked/stripped.
    bom_checked: bool,
    /// Pieces of the current line that has not ended yet.
    pending_line: String,
    /// Whether the previous chunk ended with `\r` so a leading `\n` continues the same line break.
    skip_lf: bool,
    event: String,
    data: String,
    has_data: bool,
    id: String,
    retry: Option<u64>,
    ready: VecDeque<ServerSentEvent>,
    /// Optional maximum byte size for buffered lines and events (`None` disables the limit).
    max_event_bytes: Option<usize>,
}

impl Default for SseParser {
    fn default() -> Self {
        Self::with_limit(Some(DEFAULT_MAX_SSE_EVENT_BYTES))
    }
}

impl SseParser {
    fn with_limit(max_event_bytes: Option<usize>) -> Self {
        Self {
            utf8_pending: Vec::new(),
            bom_checked: false,
            pending_line: String::new(),
            skip_lf: false,
            event: String::new(),
            data: String::new(),
            has_data: false,
            id: String::new(),
            retry: None,
            ready: VecDeque::new(),
            max_event_bytes: max_event_bytes.filter(|&n| n > 0),
        }
    }

    #[inline]
    fn check_limit(&self, projected_bytes: usize) -> Result<(), HttpError> {
        if let Some(limit) = self.max_event_bytes
            && projected_bytes > limit
        {
            return Err(HttpError::decode_error(format!(
                "SSE event exceeds maximum size of {limit} bytes"
            )));
        }
        Ok(())
    }

    #[inline]
    fn buffered_event_bytes(&self) -> usize {
        self.event
            .len()
            .saturating_add(self.data.len())
            .saturating_add(self.id.len())
    }

    fn feed(&mut self, chunk: &[u8]) -> Result<(), HttpError> {
        if chunk.is_empty() {
            return Ok(());
        }
        let decoded = self.decode_utf8_stream(chunk);
        if decoded.is_empty() {
            return Ok(());
        }
        self.process_str(&decoded)
    }

    fn decode_utf8_stream(&mut self, chunk: &[u8]) -> String {
        let mut combined: Vec<u8> = if self.utf8_pending.is_empty() {
            Vec::new()
        } else {
            let mut v = Vec::with_capacity(self.utf8_pending.len() + chunk.len());
            v.extend_from_slice(&self.utf8_pending);
            v.extend_from_slice(chunk);
            self.utf8_pending.clear();
            v
        };

        let mut slice: &[u8] = if combined.is_empty() {
            chunk
        } else {
            combined.as_slice()
        };

        // Strip leading UTF-8 BOM (EF BB BF) if present at the very start of the stream.
        if !self.bom_checked {
            if slice.len() < 3 {
                // Could still be a partial BOM prefix.
                if (slice.len() == 1 && slice[0] == 0xEF)
                    || (slice.len() == 2 && slice[0] == 0xEF && slice[1] == 0xBB)
                {
                    self.utf8_pending.extend_from_slice(slice);
                    return String::new();
                }
                self.bom_checked = true;
            } else {
                self.bom_checked = true;
                if slice[0] == 0xEF && slice[1] == 0xBB && slice[2] == 0xBF {
                    slice = &slice[3..];
                }
            }
        }

        let mut out = String::new();
        while !slice.is_empty() {
            match std::str::from_utf8(slice) {
                Ok(valid) => {
                    out.push_str(valid);
                    break;
                }
                Err(err) => {
                    let valid_up_to = err.valid_up_to();
                    if valid_up_to > 0 {
                        // Safe because from_utf8 verified slice[..valid_up_to].
                        if let Ok(valid) = std::str::from_utf8(&slice[..valid_up_to]) {
                            out.push_str(valid);
                        }
                    }
                    match err.error_len() {
                        Some(invalid_len) => {
                            out.push('\u{FFFD}');
                            slice = &slice[valid_up_to + invalid_len..];
                        }
                        None => {
                            // Incomplete trailing UTF-8 sequence; save for next chunk.
                            self.utf8_pending.extend_from_slice(&slice[valid_up_to..]);
                            break;
                        }
                    }
                }
            }
        }
        // Keep combined alive until here if borrowed.
        combined.clear();
        out
    }

    fn process_str(&mut self, mut chunk: &str) -> Result<(), HttpError> {
        if self.skip_lf {
            if let Some(rest) = chunk.strip_prefix('\n') {
                chunk = rest;
            }
            self.skip_lf = false;
        }

        let bytes = chunk.as_bytes();
        let mut start = 0;
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'\r' {
                let seg = &chunk[start..i];
                self.check_limit(self.pending_line.len().saturating_add(seg.len()))?;
                self.pending_line.push_str(seg);
                let line = std::mem::take(&mut self.pending_line);
                self.process_line(&line)?;
                if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                    i += 2;
                } else {
                    if i + 1 == bytes.len() {
                        self.skip_lf = true;
                    }
                    i += 1;
                }
                start = i;
            } else if bytes[i] == b'\n' {
                let seg = &chunk[start..i];
                self.check_limit(self.pending_line.len().saturating_add(seg.len()))?;
                self.pending_line.push_str(seg);
                let line = std::mem::take(&mut self.pending_line);
                self.process_line(&line)?;
                i += 1;
                start = i;
            } else {
                i += 1;
            }
        }

        if start < chunk.len() {
            let seg = &chunk[start..];
            self.check_limit(self.pending_line.len().saturating_add(seg.len()))?;
            self.pending_line.push_str(seg);
        }
        Ok(())
    }

    fn process_line(&mut self, line: &str) -> Result<(), HttpError> {
        if line.is_empty() {
            if self.has_data {
                let event = if self.event.is_empty() {
                    "message".to_owned()
                } else {
                    std::mem::take(&mut self.event)
                };
                let data = std::mem::take(&mut self.data);
                self.ready.push_back(ServerSentEvent {
                    event,
                    data,
                    id: self.id.clone(),
                    retry: self.retry.take(),
                });
            }
            self.event.clear();
            self.data.clear();
            self.has_data = false;
            self.retry = None;
            return Ok(());
        }

        if line.starts_with(':') {
            return Ok(());
        }

        let (field, raw_value) = match line.find(':') {
            Some(idx) => (&line[..idx], &line[idx + 1..]),
            None => (line, ""),
        };
        let value = raw_value.strip_prefix(' ').unwrap_or(raw_value);

        match field {
            "event" => {
                let projected = value
                    .len()
                    .saturating_add(self.data.len())
                    .saturating_add(self.id.len());
                self.check_limit(projected)?;
                self.event = value.to_owned();
            }
            "data" => {
                let extra = usize::from(self.has_data).saturating_add(value.len());
                let projected = self.buffered_event_bytes().saturating_add(extra);
                self.check_limit(projected)?;
                if self.has_data {
                    self.data.push('\n');
                }
                self.data.push_str(value);
                self.has_data = true;
            }
            "id" => {
                if !value.contains('\0') {
                    let projected = self
                        .event
                        .len()
                        .saturating_add(self.data.len())
                        .saturating_add(value.len());
                    self.check_limit(projected)?;
                    self.id = value.to_owned();
                }
            }
            "retry" if !value.is_empty() && value.bytes().all(|b| b.is_ascii_digit()) => {
                if let Ok(ms) = value.parse::<u64>() {
                    self.retry = Some(ms);
                }
            }
            _ => {}
        }
        Ok(())
    }
}

struct ParsedEventStream<S> {
    inner: Pin<Box<S>>,
    parser: SseParser,
    pending_error: Option<HttpError>,
    done: bool,
}

impl<S> Stream for ParsedEventStream<S>
where
    S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static,
{
    type Item = Result<ServerSentEvent, HttpError>;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        loop {
            if let Some(ev) = self.parser.ready.pop_front() {
                return Poll::Ready(Some(Ok(ev)));
            }
            if let Some(err) = self.pending_error.take() {
                self.done = true;
                return Poll::Ready(Some(Err(err)));
            }
            if self.done {
                return Poll::Ready(None);
            }
            match self.inner.as_mut().poll_next(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => {
                    self.done = true;
                    return Poll::Ready(None);
                }
                Poll::Ready(Some(Err(err))) => {
                    self.done = true;
                    return Poll::Ready(Some(Err(err)));
                }
                Poll::Ready(Some(Ok(bytes))) => {
                    if let Err(err) = self.parser.feed(&bytes) {
                        self.pending_error = Some(err);
                    }
                }
            }
        }
    }
}

/// Parses a byte stream of a `text/event-stream` body into a stream of [`ServerSentEvent`]s
/// using the default per-event byte limit ([`DEFAULT_MAX_SSE_EVENT_BYTES`]).
///
/// Dropping the returned stream drops (and cancels) the underlying byte stream.
pub fn parse_event_stream<S>(body: S) -> EventStream
where
    S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static,
{
    parse_event_stream_with_limit(body, Some(DEFAULT_MAX_SSE_EVENT_BYTES))
}

/// Parses a byte stream of a `text/event-stream` body into a stream of [`ServerSentEvent`]s
/// with an explicit per-line/per-event byte limit (`None` or `Some(0)` disables the limit).
///
/// Dropping the returned stream drops (and cancels) the underlying byte stream.
pub fn parse_event_stream_with_limit<S>(body: S, max_event_bytes: Option<usize>) -> EventStream
where
    S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static,
{
    Box::pin(ParsedEventStream {
        inner: Box::pin(body),
        parser: SseParser::with_limit(max_event_bytes),
        pending_error: None,
        done: false,
    })
}
