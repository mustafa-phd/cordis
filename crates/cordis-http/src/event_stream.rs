//! WHATWG `text/event-stream` (Server-Sent Events) parser over `futures-util` streams.
//!
//! Mirrors `packages/http/src/event-stream.ts`:
//! - Strips a leading UTF-8 BOM (`\u{FEFF}`).
//! - Decodes multi-byte UTF-8 sequences split across arbitrary chunk boundaries.
//! - Splits lines on `CRLF`, `CR`, and `LF` across chunk boundaries.
//! - Tracks `event` (defaulting to `"message"`), `data` (joined by `\n`), `id` (ignoring values with NUL),
//!   and `retry` (last valid ASCII-digit reconnection time in milliseconds).
//! - Discards unterminated trailing events at EOF.

use std::any::Any;
use std::collections::VecDeque;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use futures_util::Stream;
use serde::{Deserialize, Serialize};

use crate::body::BoxByteStream;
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
    /// Leftover incomplete UTF-8 (or partial leading BOM) bytes from the previous chunk (at most 3 bytes).
    utf8_pending: [u8; 4],
    /// Number of valid bytes currently stored in `utf8_pending` (`0..=3`).
    utf8_pending_len: usize,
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
            utf8_pending: [0; 4],
            utf8_pending_len: 0,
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

    fn feed(&mut self, mut chunk: &[u8]) -> Result<(), HttpError> {
        if chunk.is_empty() {
            return Ok(());
        }

        // Strip leading UTF-8 BOM (EF BB BF) if present at the very start of the stream.
        if !self.bom_checked {
            if self.utf8_pending_len == 0 {
                if chunk.len() >= 3 {
                    self.bom_checked = true;
                    if chunk.starts_with(&[0xEF, 0xBB, 0xBF]) {
                        chunk = &chunk[3..];
                        if chunk.is_empty() {
                            return Ok(());
                        }
                    }
                } else if (chunk.len() == 1 && chunk[0] == 0xEF)
                    || (chunk.len() == 2 && chunk[0] == 0xEF && chunk[1] == 0xBB)
                {
                    self.utf8_pending[..chunk.len()].copy_from_slice(chunk);
                    self.utf8_pending_len = chunk.len();
                    return Ok(());
                } else {
                    self.bom_checked = true;
                }
            } else {
                let needed = 3 - self.utf8_pending_len;
                let take = needed.min(chunk.len());
                self.utf8_pending[self.utf8_pending_len..self.utf8_pending_len + take]
                    .copy_from_slice(&chunk[..take]);
                self.utf8_pending_len += take;
                chunk = &chunk[take..];

                if self.utf8_pending_len == 2 {
                    if self.utf8_pending[1] == 0xBB {
                        return Ok(());
                    }
                    self.bom_checked = true;
                } else {
                    self.bom_checked = true;
                    if self.utf8_pending[..3] == [0xEF, 0xBB, 0xBF] {
                        self.utf8_pending_len = 0;
                        if chunk.is_empty() {
                            return Ok(());
                        }
                    }
                }
            }
        }

        // Complete any leftover 1..=3 UTF-8 bytes using a 4-byte stack buffer.
        while self.utf8_pending_len > 0 {
            let pending_len = self.utf8_pending_len;
            let take = (4 - pending_len).min(chunk.len());
            let mut buf = self.utf8_pending;
            buf[pending_len..pending_len + take].copy_from_slice(&chunk[..take]);
            let total = pending_len + take;
            chunk = &chunk[take..];
            self.utf8_pending_len = 0;

            self.feed_utf8_slice(&buf[..total])?;

            if chunk.is_empty() {
                return Ok(());
            }
        }

        self.feed_utf8_slice(chunk)
    }

    fn feed_utf8_slice(&mut self, slice: &[u8]) -> Result<(), HttpError> {
        let mut remaining = slice.len();
        for utf8_chunk in slice.utf8_chunks() {
            let valid = utf8_chunk.valid();
            let invalid = utf8_chunk.invalid();
            remaining -= valid.len() + invalid.len();

            if !valid.is_empty() {
                self.process_str(valid)?;
            }

            if !invalid.is_empty() {
                if remaining == 0
                    && std::str::from_utf8(invalid)
                        .err()
                        .is_some_and(|err| err.error_len().is_none())
                {
                    self.utf8_pending[..invalid.len()].copy_from_slice(invalid);
                    self.utf8_pending_len = invalid.len();
                } else {
                    self.process_str("\u{FFFD}")?;
                }
            }
        }
        Ok(())
    }

    fn dispatch_line(&mut self, seg: &str) -> Result<(), HttpError> {
        if self.pending_line.is_empty() {
            self.check_limit(seg.len())?;
            self.process_line(seg)
        } else {
            self.check_limit(self.pending_line.len().saturating_add(seg.len()))?;
            self.pending_line.push_str(seg);
            let mut line = std::mem::take(&mut self.pending_line);
            let result = self.process_line(&line);
            line.clear();
            self.pending_line = line;
            result
        }
    }

    fn process_str(&mut self, mut chunk: &str) -> Result<(), HttpError> {
        if chunk.is_empty() {
            return Ok(());
        }
        if self.skip_lf {
            if let Some(rest) = chunk.strip_prefix('\n') {
                chunk = rest;
            }
            self.skip_lf = false;
        }

        let bytes = chunk.as_bytes();
        let mut start = 0;
        while let Some(offset) = memchr::memchr2(b'\r', b'\n', &bytes[start..]) {
            let idx = start + offset;
            self.dispatch_line(&chunk[start..idx])?;
            if bytes[idx] == b'\r' {
                if bytes.get(idx + 1) == Some(&b'\n') {
                    start = idx + 2;
                } else {
                    if idx + 1 == bytes.len() {
                        self.skip_lf = true;
                    }
                    start = idx + 1;
                }
            } else {
                start = idx + 1;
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

        let (field, raw_value) = match memchr::memchr(b':', line.as_bytes()) {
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
                self.event.clear();
                self.event.push_str(value);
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
                if memchr::memchr(b'\0', value.as_bytes()).is_none() {
                    let projected = self
                        .event
                        .len()
                        .saturating_add(self.data.len())
                        .saturating_add(value.len());
                    self.check_limit(projected)?;
                    self.id.clear();
                    self.id.push_str(value);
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
    inner: S,
    parser: SseParser,
    pending_error: Option<HttpError>,
    done: bool,
}

impl<S> Stream for ParsedEventStream<S>
where
    S: Stream<Item = Result<Bytes, HttpError>> + Unpin + Send + 'static,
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
            match Pin::new(&mut self.inner).poll_next(cx) {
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

pub(crate) fn parse_unpin_event_stream_with_limit<S>(
    body: S,
    max_event_bytes: Option<usize>,
) -> EventStream
where
    S: Stream<Item = Result<Bytes, HttpError>> + Unpin + Send + 'static,
{
    Box::pin(ParsedEventStream {
        inner: body,
        parser: SseParser::with_limit(max_event_bytes),
        pending_error: None,
        done: false,
    })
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
    let mut slot = Some(body);
    if let Some(boxed) = (&mut slot as &mut dyn Any).downcast_mut::<Option<BoxByteStream>>()
        && let Some(stream) = boxed.take()
    {
        return parse_unpin_event_stream_with_limit(stream, max_event_bytes);
    }
    let Some(body) = slot else {
        unreachable!("stream slot is always populated when downcast fails")
    };
    parse_unpin_event_stream_with_limit(Box::pin(body), max_event_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::HttpErrorCode;

    fn feed_chunks(
        chunks: &[&[u8]],
        limit: Option<usize>,
    ) -> Result<Vec<ServerSentEvent>, HttpError> {
        let mut parser = SseParser::with_limit(limit);
        for chunk in chunks {
            parser.feed(chunk)?;
        }
        Ok(parser.ready.into_iter().collect())
    }

    #[test]
    fn split_utf8_bom_variants() {
        // 1 + 1 + 1 split BOM
        let events = feed_chunks(
            &[b"\xEF", b"\xBB", b"\xBF", b"data: one\n\n"],
            Some(DEFAULT_MAX_SSE_EVENT_BYTES),
        )
        .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data, "one");

        // 2 + 1 split BOM with payload in same chunk
        let events = feed_chunks(
            &[b"\xEF\xBB", b"\xBFdata: two\n\n"],
            Some(DEFAULT_MAX_SSE_EVENT_BYTES),
        )
        .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data, "two");

        // 1 + 2 split BOM
        let events = feed_chunks(
            &[b"\xEF", b"\xBB\xBF", b"data: three\n\n"],
            Some(DEFAULT_MAX_SSE_EVENT_BYTES),
        )
        .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data, "three");

        // Only the very first BOM is stripped; a second BOM stays in the first field name
        let events = feed_chunks(
            &[b"\xEF\xBB\xBF\xEF\xBB\xBFdata: ignored\ndata: kept\n\n"],
            Some(DEFAULT_MAX_SSE_EVENT_BYTES),
        )
        .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data, "kept");
    }

    #[test]
    fn non_bom_0xef_prefixes() {
        // Valid 3-byte UTF-8 starting with 0xEF: U+FF01 (EF BC 81) split 1 + 2
        let events = feed_chunks(
            &[b"\xEF", b"\xBC\x81: comment\ndata: ok\n\n"],
            Some(DEFAULT_MAX_SSE_EVENT_BYTES),
        )
        .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data, "ok");

        // Valid 3-byte UTF-8 starting with 0xEF 0xBB: U+FEFE (EF BB BE) split 2 + 1
        let events = feed_chunks(
            &[b"\xEF\xBB", b"\xBE\ndata: after-fefe\n\n"],
            Some(DEFAULT_MAX_SSE_EVENT_BYTES),
        )
        .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data, "after-fefe");

        // Invalid 0xEF followed by ASCII in 1-byte chunks
        let events = feed_chunks(
            &[b"\xEF", b"x", b"\ndata: after-bad-ef\n\n"],
            Some(DEFAULT_MAX_SSE_EVENT_BYTES),
        )
        .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data, "after-bad-ef");

        // Invalid 0xEF 0xBB followed by newline then valid data
        let events = feed_chunks(
            &[b"\xEF\xBB", b"\ndata: after-bad-efbb\n\n"],
            Some(DEFAULT_MAX_SSE_EVENT_BYTES),
        )
        .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data, "after-bad-efbb");

        // Invalid 0xEF followed by a 4-byte emoji split across chunks in pending recovery
        let events = feed_chunks(
            &[b"\xEF", b"\n\xF0", b"\x9F\x98\x80\ndata: emoji\n\n"],
            Some(DEFAULT_MAX_SSE_EVENT_BYTES),
        )
        .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data, "emoji");
    }

    #[test]
    fn split_multibyte_utf8_characters() {
        // 2-byte (é = C3 A9), 3-byte (中 = E4 B8 AD), 4-byte (😀 = F0 9F 98 80)
        // split at every possible byte boundary
        let payload = "data: é中😀\n\n".as_bytes();
        for chunk_size in 1..=5 {
            let chunks: Vec<&[u8]> = payload.chunks(chunk_size).collect();
            let events = feed_chunks(&chunks, Some(DEFAULT_MAX_SSE_EVENT_BYTES)).unwrap();
            assert_eq!(events.len(), 1, "chunk_size={chunk_size}");
            assert_eq!(events[0].data, "é中😀", "chunk_size={chunk_size}");
        }
    }

    #[test]
    fn invalid_utf8_replacement() {
        // Single invalid byte mid-chunk and at end-of-chunk (must emit U+FFFD immediately)
        let events = feed_chunks(
            &[b"data: a\xFF", b"b\xFE\n\n"],
            Some(DEFAULT_MAX_SSE_EVENT_BYTES),
        )
        .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data, "a\u{FFFD}b\u{FFFD}");

        // Truncated 4-byte sequence followed by ASCII mid-chunk (not at end of slice)
        let events = feed_chunks(
            &[b"data: \xF0\x9F\x98ok\n\n"],
            Some(DEFAULT_MAX_SSE_EVENT_BYTES),
        )
        .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data, "\u{FFFD}ok");

        // Truncated 3-byte sequence at end of chunk 1 followed by ASCII in chunk 2
        let events = feed_chunks(
            &[b"data: \xE4\xB8", b"ok\n\n"],
            Some(DEFAULT_MAX_SSE_EVENT_BYTES),
        )
        .unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data, "\u{FFFD}ok");

        // Overlong sequence (C0 AF) emits two replacement characters
        let events =
            feed_chunks(&[b"data: \xC0\xAF\n\n"], Some(DEFAULT_MAX_SSE_EVENT_BYTES)).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].data, "\u{FFFD}\u{FFFD}");
    }

    #[test]
    fn split_crlf_endings() {
        // \r at end of chunk followed by \n at start of next chunk must be a single line break
        let events = feed_chunks(
            &[
                b"data: line1\r",
                b"\ndata: line2\r",
                b"\n\r",
                b"\ndata: next\r",
                b"\r",
            ],
            Some(DEFAULT_MAX_SSE_EVENT_BYTES),
        )
        .unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].data, "line1\nline2");
        assert_eq!(events[1].data, "next");
    }

    #[test]
    fn max_event_bytes_zero_copy_and_split_lines_and_capacity_reuse() {
        // Zero-copy complete line exceeding limit
        let err = feed_chunks(&[b"data: 1234567890\n"], Some(10)).unwrap_err();
        assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

        // Split line exceeding limit when combined
        let err = feed_chunks(&[b"data: 1234", b"567890\n"], Some(10)).unwrap_err();
        assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

        // Split line within limit reuses pending_line capacity across subsequent split lines
        let mut parser = SseParser::with_limit(Some(64));
        parser.feed(b"data: first-part-").unwrap();
        parser.feed(b"second-part\n\n").unwrap();
        let cap_after_first = parser.pending_line.capacity();
        assert!(cap_after_first >= "data: first-part-second-part".len());
        assert!(parser.pending_line.is_empty());

        parser.feed(b"data: short").unwrap();
        parser.feed(b"\n\n").unwrap();
        assert_eq!(parser.pending_line.capacity(), cap_after_first);
        assert_eq!(parser.ready.len(), 2);
        assert_eq!(parser.ready[0].data, "first-part-second-part");
        assert_eq!(parser.ready[1].data, "short");
    }

    #[test]
    fn repeated_event_and_id_updates_reuse_buffers() {
        let mut parser = SseParser::with_limit(Some(DEFAULT_MAX_SSE_EVENT_BYTES));
        parser
            .feed(
                b"event: long-event-name-for-capacity\nevent: short\nid: long-identifier-for-capacity\nid: 1\ndata: a\n\n",
            )
            .unwrap();
        let id_cap = parser.id.capacity();
        assert!(id_cap >= "long-identifier-for-capacity".len());

        // Subsequent id update (shorter) reuses id buffer; NUL id is ignored; empty id resets
        parser
            .feed(b"id: 2\nid: bad\0id\ndata: b\n\nid:\ndata: c\n\n")
            .unwrap();
        assert_eq!(parser.id.capacity(), id_cap);

        let events: Vec<_> = parser.ready.into_iter().collect();
        assert_eq!(events.len(), 3);
        assert_eq!(events[0].event, "short");
        assert_eq!(events[0].id, "1");
        assert_eq!(events[0].data, "a");

        assert_eq!(events[1].event, "message");
        assert_eq!(events[1].id, "2");
        assert_eq!(events[1].data, "b");

        assert_eq!(events[2].event, "message");
        assert_eq!(events[2].id, "");
        assert_eq!(events[2].data, "c");
    }

    #[test]
    fn crlf_cr_lf_colon_and_nul_edge_cases() {
        let events = feed_chunks(
            &[
                b":comment line\r\n",
                b"::double colon comment\r",
                b"id: initial\n",
                b"id: \0leading-nul\r\n",
                b"id: trailing-nul\0\r",
                b"data: a:b:c\r\n",
                b"data:no-space\r",
                b"data:  two-spaces\n",
                b"data\n\r",
                b"\ndata: second\r\r",
            ],
            Some(DEFAULT_MAX_SSE_EVENT_BYTES),
        )
        .unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].id, "initial");
        assert_eq!(events[0].data, "a:b:c\nno-space\n two-spaces\n");
        assert_eq!(events[1].id, "initial");
        assert_eq!(events[1].data, "second");
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn parse_event_stream_with_limit_handles_boxed_and_non_unpin_streams() {
        use futures_util::{StreamExt, stream};

        // BoxByteStream takes the single-box Unpin downcast path
        let boxed: BoxByteStream = Box::pin(stream::iter(vec![Ok(Bytes::from_static(
            b"event: boxed\ndata: ok\n\n",
        ))]));
        let events: Vec<_> =
            parse_event_stream_with_limit(boxed, Some(DEFAULT_MAX_SSE_EVENT_BYTES))
                .collect()
                .await;
        assert_eq!(events.len(), 1);
        let ev = events[0].as_ref().unwrap();
        assert_eq!(ev.event, "boxed");
        assert_eq!(ev.data, "ok");

        // !Unpin stream::once works identically
        let non_unpin = stream::once(async move { Ok(Bytes::from_static(b"data: once\n\n")) });
        let events: Vec<_> =
            parse_event_stream_with_limit(non_unpin, Some(DEFAULT_MAX_SSE_EVENT_BYTES))
                .collect()
                .await;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].as_ref().unwrap().data, "once");
    }
}
