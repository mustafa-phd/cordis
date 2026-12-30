//! Streaming WHATWG Server-Sent Events (SSE) client parser with bounded buffers.

use crate::body::BoxByteStream;
use crate::error::HttpError;
use bytes::Bytes;
use futures_util::{Stream, StreamExt};
use std::borrow::Cow;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

const UTF8_BOM: [u8; 3] = [0xEF, 0xBB, 0xBF];

/// Default maximum byte length for a single SSE line (64 KiB).
pub const DEFAULT_SSE_MAX_LINE_BYTES: usize = 64 * 1024;
/// Default maximum accumulated byte length for a single SSE event's `data` payload (1 MiB).
pub const DEFAULT_SSE_MAX_EVENT_BYTES: usize = 1024 * 1024;

/// Buffer limits for [`SseStream`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SseConfig {
  pub max_line_bytes: usize,
  pub max_event_bytes: usize,
}

impl Default for SseConfig {
  fn default() -> Self {
    Self { max_line_bytes: DEFAULT_SSE_MAX_LINE_BYTES, max_event_bytes: DEFAULT_SSE_MAX_EVENT_BYTES }
  }
}

impl SseConfig {
  pub fn new() -> Self {
    Self::default()
  }

  pub fn with_max_line_bytes(mut self, max_line_bytes: usize) -> Self {
    self.max_line_bytes = max_line_bytes;
    self
  }

  pub fn with_max_event_bytes(mut self, max_event_bytes: usize) -> Self {
    self.max_event_bytes = max_event_bytes;
    self
  }
}

/// A parsed Server-Sent Event yielded by [`SseStream`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
  /// Event type (`"message"` when omitted or empty, per WHATWG SSE).
  pub event: Cow<'static, str>,
  /// Event data payload (multi-line `data:` fields joined with `'\n'`).
  pub data: String,
  /// Active last-event-ID at dispatch time, if non-empty.
  pub id: Option<Arc<str>>,
  /// Reconnection delay in milliseconds if set by a `retry:` field on this event.
  pub retry: Option<u64>,
}

impl SseEvent {
  pub fn event_type(&self) -> &str {
    &self.event
  }

  pub fn retry_duration(&self) -> Option<Duration> {
    self.retry.map(Duration::from_millis)
  }

  #[cfg(feature = "json")]
  pub fn json<T: serde::de::DeserializeOwned>(&self) -> Result<T, HttpError> {
    serde_json::from_str(&self.data).map_err(|e| HttpError::decode_error(format!("SSE JSON decode: {e}")))
  }
}

struct SseParser {
  config: SseConfig,
  bom_len: u8,
  bom_done: bool,
  pending_lf: bool,
  terminated: bool,
  line_buf: Vec<u8>,
  event_type: String,
  data_buf: String,
  has_data: bool,
  prev_data_len: usize,
  last_event_id: Option<Arc<str>>,
  retry_ms: Option<u64>,
  event_retry: Option<u64>,
}

impl SseParser {
  fn new(config: SseConfig) -> Self {
    Self {
      config,
      bom_len: 0,
      bom_done: false,
      pending_lf: false,
      terminated: false,
      line_buf: Vec::new(),
      event_type: String::new(),
      data_buf: String::new(),
      has_data: false,
      prev_data_len: 0,
      last_event_id: None,
      retry_ms: None,
      event_retry: None,
    }
  }

  fn fail(&mut self, err: HttpError) -> HttpError {
    self.terminated = true;
    self.line_buf.clear();
    self.data_buf.clear();
    self.event_type.clear();
    self.has_data = false;
    self.event_retry = None;
    err
  }

  fn line_too_large(&mut self) -> HttpError {
    self.fail(HttpError::response_body_too_large(format!("SSE line exceeded max_line_bytes ({})", self.config.max_line_bytes)))
  }

  fn push_line_bytes(&mut self, seg: &[u8]) -> Result<(), HttpError> {
    if self.line_buf.len().saturating_add(seg.len()) > self.config.max_line_bytes {
      return Err(self.line_too_large());
    }
    self.line_buf.extend_from_slice(seg);
    Ok(())
  }

  fn process_line_bytes(&mut self, raw: &[u8]) -> Result<Option<SseEvent>, HttpError> {
    if raw.is_empty() {
      return Ok(self.dispatch_event());
    }
    if raw[0] == b':' {
      return Ok(None);
    }
    let line = match std::str::from_utf8(raw) {
      Ok(s) => Cow::Borrowed(s),
      Err(_) => String::from_utf8_lossy(raw),
    };
    let (field, raw_val) = line.split_once(':').unwrap_or((&line, ""));
    let val = raw_val.strip_prefix(' ').unwrap_or(raw_val);
    match field {
      "data" => {
        let extra = usize::from(self.has_data).saturating_add(val.len());
        if self.data_buf.len().saturating_add(extra) > self.config.max_event_bytes {
          return Err(self.fail(HttpError::response_body_too_large(format!("SSE event exceeded max_event_bytes ({})", self.config.max_event_bytes))));
        }
        if !self.has_data {
          let reserve = self.prev_data_len.max(val.len()).min(self.config.max_event_bytes);
          if self.data_buf.capacity() < reserve {
            self.data_buf.reserve_exact(reserve - self.data_buf.len());
          }
        } else {
          self.data_buf.push('\n');
        }
        self.data_buf.push_str(val);
        self.has_data = true;
      }
      "event" => {
        self.event_type.clear();
        self.event_type.push_str(val);
      }
      "id" => {
        if memchr::memchr(0, val.as_bytes()).is_none() {
          if val.is_empty() {
            self.last_event_id = None;
          } else if self.last_event_id.as_deref() != Some(val) {
            self.last_event_id = Some(Arc::from(val));
          }
        }
      }
      "retry" => {
        if !val.is_empty()
          && val.bytes().all(|b| b.is_ascii_digit())
          && let Ok(ms) = val.parse::<u64>()
        {
          self.retry_ms = Some(ms);
          self.event_retry = Some(ms);
        }
      }
      _ => {}
    }
    Ok(None)
  }

  fn process_buffered_line(&mut self) -> Result<Option<SseEvent>, HttpError> {
    let buf = std::mem::take(&mut self.line_buf);
    let res = self.process_line_bytes(&buf);
    if res.is_ok() {
      self.line_buf = buf;
      self.line_buf.clear();
    }
    res
  }

  fn dispatch_event(&mut self) -> Option<SseEvent> {
    let retry = self.event_retry.take();
    if !self.has_data {
      self.event_type.clear();
      return None;
    }
    self.has_data = false;
    let event = if self.event_type.is_empty() { Cow::Borrowed("message") } else { Cow::Owned(std::mem::take(&mut self.event_type)) };
    let data = std::mem::take(&mut self.data_buf);
    self.prev_data_len = data.len();
    let id = self.last_event_id.clone();
    Some(SseEvent { event, data, id, retry })
  }
}

/// Streaming WHATWG SSE parser over an [`HttpResponse`](crate::HttpResponse) byte stream.
pub struct SseStream {
  inner: BoxByteStream,
  cur_chunk: Bytes,
  cursor: usize,
  parser: SseParser,
}

impl std::fmt::Debug for SseStream {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("SseStream")
      .field("config", &self.parser.config)
      .field("last_event_id", &self.last_event_id())
      .field("retry_ms", &self.parser.retry_ms)
      .field("terminated", &self.parser.terminated)
      .finish()
  }
}

impl SseStream {
  pub fn new(inner: BoxByteStream) -> Self {
    Self::with_config(inner, SseConfig::default())
  }

  pub fn with_config(inner: BoxByteStream, config: SseConfig) -> Self {
    Self { inner, cur_chunk: Bytes::new(), cursor: 0, parser: SseParser::new(config) }
  }

  /// Most recent non-empty `id:` value observed on this stream.
  pub fn last_event_id(&self) -> Option<&str> {
    self.parser.last_event_id.as_deref()
  }

  /// Most recent `retry:` delay in milliseconds observed on this stream.
  pub fn retry_ms(&self) -> Option<u64> {
    self.parser.retry_ms
  }

  /// Most recent `retry:` delay as a [`Duration`].
  pub fn retry(&self) -> Option<Duration> {
    self.parser.retry_ms.map(Duration::from_millis)
  }

  /// Convenience async method to fetch the next [`SseEvent`].
  pub async fn next_event(&mut self) -> Option<Result<SseEvent, HttpError>> {
    self.next().await
  }

  fn fail(&mut self, err: HttpError) -> HttpError {
    self.cur_chunk = Bytes::new();
    self.cursor = 0;
    self.parser.fail(err)
  }

  fn parse_cur_chunk(&mut self) -> Result<Option<SseEvent>, HttpError> {
    let chunk = &self.cur_chunk[..];
    if !self.parser.bom_done {
      while self.cursor < chunk.len() && !self.parser.bom_done {
        let b = chunk[self.cursor];
        if b == UTF8_BOM[self.parser.bom_len as usize] {
          self.cursor += 1;
          self.parser.bom_len += 1;
          if self.parser.bom_len == 3 {
            self.parser.bom_done = true;
          }
        } else {
          self.parser.bom_done = true;
          let matched = self.parser.bom_len as usize;
          if matched > 0 {
            self.parser.push_line_bytes(&UTF8_BOM[..matched])?;
          }
        }
      }
      if !self.parser.bom_done {
        self.cur_chunk = Bytes::new();
        self.cursor = 0;
        return Ok(None);
      }
    }

    while self.cursor < chunk.len() {
      if self.parser.pending_lf {
        self.parser.pending_lf = false;
        if chunk[self.cursor] == b'\n' {
          self.cursor += 1;
          continue;
        }
      }
      let rem = &chunk[self.cursor..];
      if let Some(pos) = memchr::memchr2(b'\n', b'\r', rem) {
        let delim = rem[pos];
        let mut consume = pos + 1;
        if delim == b'\r' {
          if rem.get(pos + 1) == Some(&b'\n') {
            consume += 1;
          } else {
            self.parser.pending_lf = true;
          }
        }
        let line = &rem[..pos];
        self.cursor += consume;
        if self.parser.line_buf.is_empty() {
          if pos > self.parser.config.max_line_bytes {
            let err = self.parser.line_too_large();
            self.cur_chunk = Bytes::new();
            self.cursor = 0;
            return Err(err);
          }
          if let Some(ev) = self.parser.process_line_bytes(line)? {
            if self.cursor >= chunk.len() {
              self.cur_chunk = Bytes::new();
              self.cursor = 0;
            }
            return Ok(Some(ev));
          }
        } else {
          if pos > 0
            && let Err(err) = self.parser.push_line_bytes(line)
          {
            self.cur_chunk = Bytes::new();
            self.cursor = 0;
            return Err(err);
          }
          if let Some(ev) = self.parser.process_buffered_line()? {
            if self.cursor >= chunk.len() {
              self.cur_chunk = Bytes::new();
              self.cursor = 0;
            }
            return Ok(Some(ev));
          }
        }
      } else {
        if let Err(err) = self.parser.push_line_bytes(rem) {
          self.cur_chunk = Bytes::new();
          self.cursor = 0;
          return Err(err);
        }
        self.cursor = chunk.len();
      }
    }
    self.cur_chunk = Bytes::new();
    self.cursor = 0;
    Ok(None)
  }
}

impl Stream for SseStream {
  type Item = Result<SseEvent, HttpError>;

  fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    loop {
      if self.parser.terminated {
        return Poll::Ready(None);
      }
      if self.cursor < self.cur_chunk.len() {
        match self.parse_cur_chunk() {
          Ok(Some(ev)) => return Poll::Ready(Some(Ok(ev))),
          Ok(None) => {}
          Err(err) => return Poll::Ready(Some(Err(err))),
        }
      }
      match self.inner.as_mut().poll_next(cx) {
        Poll::Pending => return Poll::Pending,
        Poll::Ready(Some(Ok(chunk))) => {
          if !chunk.is_empty() {
            self.cur_chunk = chunk;
            self.cursor = 0;
          }
        }
        Poll::Ready(Some(Err(err))) => return Poll::Ready(Some(Err(self.fail(err)))),
        Poll::Ready(None) => {
          self.parser.terminated = true;
          return Poll::Ready(None);
        }
      }
    }
  }
}
