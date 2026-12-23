//! WHATWG EventSource-compliant incremental Server-Sent Events (SSE) stream parser.

use std::collections::VecDeque;
use std::pin::Pin;
use std::task::{Context, Poll};

use futures_util::Stream;
use serde::de::DeserializeOwned;

use crate::body::{BoxByteStream, decode_json_bytes};
use crate::types::HttpError;

const UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
  pub event: String,
  pub data: String,
  pub id: Option<String>,
  pub retry: Option<u64>,
}

impl SseEvent {
  pub fn json<T: DeserializeOwned>(&self) -> Result<T, HttpError> {
    decode_json_bytes(self.data.as_bytes())
  }
}

pub struct SseStream {
  inner: BoxByteStream,
  buf: Vec<u8>,
  pending: VecDeque<SseEvent>,
  bom_checked: bool,
  pending_cr: bool,
  eof: bool,
  event_type: String,
  data: String,
  last_event_id_buf: String,
  last_event_id: String,
  retry_ms: Option<u64>,
  pending_retry: Option<u64>,
}

impl SseStream {
  pub fn new(inner: BoxByteStream) -> Self {
    Self {
      inner,
      buf: Vec::new(),
      pending: VecDeque::new(),
      bom_checked: false,
      pending_cr: false,
      eof: false,
      event_type: String::new(),
      data: String::new(),
      last_event_id_buf: String::new(),
      last_event_id: String::new(),
      retry_ms: None,
      pending_retry: None,
    }
  }

  pub fn last_event_id(&self) -> &str {
    &self.last_event_id
  }

  pub fn retry_ms(&self) -> Option<u64> {
    self.retry_ms
  }

  fn push_bytes(&mut self, chunk: &[u8]) {
    if chunk.is_empty() {
      return;
    }
    self.buf.extend_from_slice(chunk);
    if !self.bom_checked {
      if self.buf.len() >= 3 {
        if self.buf.starts_with(&UTF8_BOM) {
          self.buf.drain(..3);
        }
        self.bom_checked = true;
      } else if self.buf[0] != UTF8_BOM[0] || (self.buf.len() == 2 && self.buf[1] != UTF8_BOM[1]) {
        self.bom_checked = true;
      } else {
        return;
      }
    }
    self.drain_lines();
  }

  fn drain_lines(&mut self) {
    let mut start = 0;
    if self.pending_cr {
      self.pending_cr = false;
      if self.buf.first() == Some(&b'\n') {
        start = 1;
      }
    }
    while let Some(rel) = memchr::memchr2(b'\n', b'\r', &self.buf[start..]) {
      let end = start + rel;
      let line = String::from_utf8_lossy(&self.buf[start..end]).into_owned();
      let delim = self.buf[end];
      if delim == b'\r' {
        if end + 1 < self.buf.len() {
          start = if self.buf[end + 1] == b'\n' { end + 2 } else { end + 1 };
        } else {
          self.pending_cr = true;
          start = end + 1;
        }
      } else {
        start = end + 1;
      }
      self.process_line(&line);
    }
    if start > 0 {
      self.buf.drain(..start);
    }
  }

  fn process_line(&mut self, line: &str) {
    if line.is_empty() {
      self.dispatch_event();
      return;
    }
    if line.starts_with(':') {
      return;
    }
    let (field, value) = match line.split_once(':') {
      Some((f, v)) => (f, v.strip_prefix(' ').unwrap_or(v)),
      None => (line, ""),
    };
    match field {
      "event" => {
        self.event_type.clear();
        self.event_type.push_str(value);
      }
      "data" => {
        self.data.push_str(value);
        self.data.push('\n');
      }
      "id" => {
        if !value.contains('\0') {
          self.last_event_id_buf.clear();
          self.last_event_id_buf.push_str(value);
        }
      }
      "retry" => {
        if !value.is_empty()
          && value.bytes().all(|b| b.is_ascii_digit())
          && let Ok(ms) = value.parse::<u64>()
        {
          self.retry_ms = Some(ms);
          self.pending_retry = Some(ms);
        }
      }
      _ => {}
    }
  }

  fn dispatch_event(&mut self) {
    self.last_event_id.clear();
    self.last_event_id.push_str(&self.last_event_id_buf);
    let retry = self.pending_retry.take();
    if self.data.is_empty() {
      self.event_type.clear();
      return;
    }
    if self.data.ends_with('\n') {
      self.data.pop();
    }
    let event = if self.event_type.is_empty() { "message".to_owned() } else { std::mem::take(&mut self.event_type) };
    let data = std::mem::take(&mut self.data);
    let id = (!self.last_event_id.is_empty()).then(|| self.last_event_id.clone());
    self.pending.push_back(SseEvent { event, data, id, retry });
  }
}

impl Stream for SseStream {
  type Item = Result<SseEvent, HttpError>;

  fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    let this = self.get_mut();
    loop {
      if let Some(ev) = this.pending.pop_front() {
        return Poll::Ready(Some(Ok(ev)));
      }
      if this.eof {
        return Poll::Ready(None);
      }
      match this.inner.as_mut().poll_next(cx) {
        Poll::Ready(Some(Ok(chunk))) => this.push_bytes(&chunk),
        Poll::Ready(Some(Err(err))) => {
          this.eof = true;
          return Poll::Ready(Some(Err(err)));
        }
        Poll::Ready(None) => {
          this.eof = true;
          this.buf.clear();
          return Poll::Ready(None);
        }
        Poll::Pending => return Poll::Pending,
      }
    }
  }
}
