//! WHATWG Server-Sent Events (`text/event-stream`) streaming parser.

use std::collections::VecDeque;
use std::pin::Pin;

use bytes::Bytes;
use futures_util::stream::{self, Stream, StreamExt};
use serde::{Deserialize, Serialize};

use crate::types::HttpError;

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ServerSentEvent {
    pub event: String,
    pub data: String,
    pub id: String,
    pub retry: Option<u64>,
}

pub type EventStream = Pin<Box<dyn Stream<Item = Result<ServerSentEvent, HttpError>> + Send>>;

#[derive(Default)]
struct SseParser {
    line: Vec<u8>,
    event: String,
    data: Vec<String>,
    last_id: String,
    retry: Option<u64>,
    saw_cr: bool,
    bom_done: bool,
    bytes: usize,
    limit: Option<usize>,
    ready: VecDeque<ServerSentEvent>,
}

impl SseParser {
    fn feed(&mut self, mut chunk: &[u8]) -> Result<(), HttpError> {
        if !self.bom_done {
            self.bom_done = true;
            chunk = chunk.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(chunk);
        }
        for &b in chunk {
            if std::mem::take(&mut self.saw_cr) && b == b'\n' {
                continue;
            }
            if b == b'\r' || b == b'\n' {
                self.saw_cr = b == b'\r';
                self.finish_line()?;
            } else {
                self.line.push(b);
                if self.limit.is_some_and(|m| self.bytes + self.line.len() > m) {
                    return Err(HttpError::decode_error(
                        "SSE event exceeded max_sse_event_bytes",
                    ));
                }
            }
        }
        Ok(())
    }

    fn finish_line(&mut self) -> Result<(), HttpError> {
        let raw = std::mem::take(&mut self.line);
        if raw.is_empty() {
            if !self.data.is_empty() {
                let ev = std::mem::take(&mut self.event);
                self.ready.push_back(ServerSentEvent {
                    event: if ev.is_empty() { "message".into() } else { ev },
                    data: std::mem::take(&mut self.data).join("\n"),
                    id: self.last_id.clone(),
                    retry: self.retry.take(),
                });
            } else {
                self.event.clear();
                self.retry = None;
            }
            self.bytes = 0;
            return Ok(());
        }
        let line = String::from_utf8_lossy(&raw);
        if line.starts_with(':') {
            return Ok(());
        }
        let (field, val) = line.split_once(':').map_or((line.as_ref(), ""), |(f, r)| {
            (f, r.strip_prefix(' ').unwrap_or(r))
        });
        match field {
            "event" => self.event = val.to_owned(),
            "data" => {
                self.bytes = self.bytes.saturating_add(val.len() + 1);
                if self.limit.is_some_and(|m| self.bytes > m) {
                    return Err(HttpError::decode_error(
                        "SSE event exceeded max_sse_event_bytes",
                    ));
                }
                self.data.push(val.to_owned());
            }
            "id" if !val.contains('\0') => self.last_id = val.to_owned(),
            "retry" if !val.is_empty() && val.bytes().all(|b| b.is_ascii_digit()) => {
                self.retry = val.parse().ok().or(self.retry);
            }
            _ => {}
        }
        Ok(())
    }
}

pub fn parse_event_stream<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(
    s: S,
) -> EventStream {
    parse_event_stream_with_limit(s, None)
}

pub fn parse_event_stream_with_limit<
    S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static,
>(
    s: S,
    limit: Option<usize>,
) -> EventStream {
    let p = SseParser {
        limit,
        ..Default::default()
    };
    Box::pin(stream::unfold(
        (Box::pin(s), p, false, None::<HttpError>),
        |(mut s, mut p, mut eof, mut err)| async move {
            loop {
                if let Some(ev) = p.ready.pop_front() {
                    return Some((Ok(ev), (s, p, eof, err)));
                }
                if let Some(e) = err.take() {
                    return Some((Err(e), (s, p, true, None)));
                }
                if eof {
                    return None;
                }
                match s.next().await {
                    Some(Ok(c)) => {
                        if let Err(e) = p.feed(&c) {
                            err = Some(e);
                            eof = true;
                        }
                    }
                    Some(Err(e)) => {
                        err = Some(e);
                        eof = true;
                    }
                    None => {
                        eof = true;
                    }
                }
            }
        },
    ))
}
