//! WHATWG `text/event-stream` (Server-Sent Events) parser over `futures-util` streams.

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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerSentEvent {
    pub event: String,
    pub data: String,
    pub id: String,
    pub retry: Option<u64>,
}

pub type EventStream = Pin<Box<dyn Stream<Item = Result<ServerSentEvent, HttpError>> + Send>>;

#[doc(hidden)]
#[derive(Debug)]
pub struct SseParser {
    utf8_pending: [u8; 4],
    utf8_pending_len: usize,
    bom_checked: bool,
    pending_line: String,
    skip_lf: bool,
    event: String,
    data: String,
    has_data: bool,
    id: String,
    retry: Option<u64>,
    ready: VecDeque<ServerSentEvent>,
    max_event_bytes: Option<usize>,
}

impl Default for SseParser {
    fn default() -> Self {
        Self::with_limit(Some(DEFAULT_MAX_SSE_EVENT_BYTES))
    }
}

impl SseParser {
    #[doc(hidden)]
    pub fn with_limit(max_event_bytes: Option<usize>) -> Self {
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

    #[doc(hidden)]
    pub fn pending_line_capacity(&self) -> usize {
        self.pending_line.capacity()
    }
    #[doc(hidden)]
    pub fn pending_line_is_empty(&self) -> bool {
        self.pending_line.is_empty()
    }
    #[doc(hidden)]
    pub fn id_capacity(&self) -> usize {
        self.id.capacity()
    }
    #[doc(hidden)]
    pub fn ready_events(&self) -> &VecDeque<ServerSentEvent> {
        &self.ready
    }
    #[doc(hidden)]
    pub fn into_ready_events(self) -> Vec<ServerSentEvent> {
        self.ready.into_iter().collect()
    }

    #[inline]
    fn check_limit(&self, projected: usize) -> Result<(), HttpError> {
        if let Some(limit) = self.max_event_bytes
            && projected > limit
        {
            return Err(HttpError::decode_error(format!(
                "SSE event exceeds maximum size of {limit} bytes"
            )));
        }
        Ok(())
    }

    #[doc(hidden)]
    pub fn feed(&mut self, mut chunk: &[u8]) -> Result<(), HttpError> {
        if chunk.is_empty() {
            return Ok(());
        }
        if !self.bom_checked {
            const BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];
            let take = (3 - self.utf8_pending_len).min(chunk.len());
            self.utf8_pending[self.utf8_pending_len..self.utf8_pending_len + take]
                .copy_from_slice(&chunk[..take]);
            self.utf8_pending_len += take;
            chunk = &chunk[take..];
            if !BOM.starts_with(&self.utf8_pending[..self.utf8_pending_len]) {
                self.bom_checked = true;
            } else if self.utf8_pending_len == 3 {
                self.bom_checked = true;
                self.utf8_pending_len = 0;
                if chunk.is_empty() {
                    return Ok(());
                }
            } else {
                return Ok(());
            }
        }

        while self.utf8_pending_len > 0 {
            let pending = self.utf8_pending_len;
            let take = (4 - pending).min(chunk.len());
            let mut buf = self.utf8_pending;
            buf[pending..pending + take].copy_from_slice(&chunk[..take]);
            chunk = &chunk[take..];
            self.utf8_pending_len = 0;
            self.feed_utf8_slice(&buf[..pending + take])?;
            if chunk.is_empty() {
                return Ok(());
            }
        }
        self.feed_utf8_slice(chunk)
    }

    fn feed_utf8_slice(&mut self, slice: &[u8]) -> Result<(), HttpError> {
        let mut remaining = slice.len();
        for c in slice.utf8_chunks() {
            let (valid, invalid) = (c.valid(), c.invalid());
            remaining -= valid.len() + invalid.len();
            if !valid.is_empty() {
                self.process_str(valid)?;
            }
            if !invalid.is_empty() {
                if remaining == 0
                    && std::str::from_utf8(invalid)
                        .err()
                        .is_some_and(|e| e.error_len().is_none())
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
            let res = self.process_line(&line);
            line.clear();
            self.pending_line = line;
            res
        }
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
        while let Some(offset) = memchr::memchr2(b'\r', b'\n', &bytes[start..]) {
            let idx = start + offset;
            self.dispatch_line(&chunk[start..idx])?;
            if bytes[idx] == b'\r' && bytes.get(idx + 1) == Some(&b'\n') {
                start = idx + 2;
            } else {
                if bytes[idx] == b'\r' && idx + 1 == bytes.len() {
                    self.skip_lf = true;
                }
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
                self.ready.push_back(ServerSentEvent {
                    event,
                    data: std::mem::take(&mut self.data),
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
        let (field, raw) = match memchr::memchr(b':', line.as_bytes()) {
            Some(i) => (&line[..i], &line[i + 1..]),
            None => (line, ""),
        };
        let value = raw.strip_prefix(' ').unwrap_or(raw);
        match field {
            "event" => {
                self.check_limit(
                    value
                        .len()
                        .saturating_add(self.data.len())
                        .saturating_add(self.id.len()),
                )?;
                self.event.clear();
                self.event.push_str(value);
            }
            "data" => {
                let projected = self
                    .event
                    .len()
                    .saturating_add(self.data.len())
                    .saturating_add(self.id.len())
                    .saturating_add(usize::from(self.has_data))
                    .saturating_add(value.len());
                self.check_limit(projected)?;
                if self.has_data {
                    self.data.push('\n');
                }
                self.data.push_str(value);
                self.has_data = true;
            }
            "id" if memchr::memchr(b'\0', value.as_bytes()).is_none() => {
                self.check_limit(
                    self.event
                        .len()
                        .saturating_add(self.data.len())
                        .saturating_add(value.len()),
                )?;
                self.id.clear();
                self.id.push_str(value);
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

impl<S: Stream<Item = Result<Bytes, HttpError>> + Unpin + Send + 'static> Stream
    for ParsedEventStream<S>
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

pub(crate) fn parse_unpin_event_stream_with_limit<
    S: Stream<Item = Result<Bytes, HttpError>> + Unpin + Send + 'static,
>(
    body: S,
    max_event_bytes: Option<usize>,
) -> EventStream {
    Box::pin(ParsedEventStream {
        inner: body,
        parser: SseParser::with_limit(max_event_bytes),
        pending_error: None,
        done: false,
    })
}

pub fn parse_event_stream<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(
    body: S,
) -> EventStream {
    parse_event_stream_with_limit(body, Some(DEFAULT_MAX_SSE_EVENT_BYTES))
}

pub fn parse_event_stream_with_limit<
    S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static,
>(
    body: S,
    max_event_bytes: Option<usize>,
) -> EventStream {
    let mut slot = Some(body);
    if let Some(boxed) = (&mut slot as &mut dyn Any).downcast_mut::<Option<BoxByteStream>>()
        && let Some(stream) = boxed.take()
    {
        return parse_unpin_event_stream_with_limit(stream, max_event_bytes);
    }
    parse_unpin_event_stream_with_limit(Box::pin(slot.expect("stream slot")), max_event_bytes)
}
