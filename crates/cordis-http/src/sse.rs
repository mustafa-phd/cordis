//! Streaming WHATWG Server-Sent Events (SSE) client parser with bounded buffers.
use crate::{body::BoxByteStream, error::HttpError};
use futures_util::{Stream, StreamExt};
use std::{borrow::Cow, pin::Pin, sync::Arc, task::Context, task::Poll, time::Duration};
pub const DEFAULT_SSE_MAX_LINE_BYTES: usize = 64 * 1024;
pub const DEFAULT_SSE_MAX_EVENT_BYTES: usize = 1024 * 1024;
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
  default_new!();
  pub fn with_max_line_bytes(mut self, n: usize) -> Self {
    (self.max_line_bytes = n, self).1
  }
  pub fn with_max_event_bytes(mut self, n: usize) -> Self {
    (self.max_event_bytes = n, self).1
  }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SseEvent {
  pub event: Cow<'static, str>,
  pub data: String,
  pub id: Option<Arc<str>>,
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
#[derive(Default)]
struct State {
  buf: Vec<u8>,
  pos: usize,
  bom_done: bool,
  pending_lf: bool,
  terminated: bool,
  event: String,
  data: Option<String>,
  last_id: Option<Arc<str>>,
  retry_ms: Option<u64>,
  event_retry: Option<u64>,
}
/// Streaming WHATWG SSE parser over an [`HttpResponse`](crate::HttpResponse) byte stream.
pub struct SseStream {
  inner: BoxByteStream,
  config: SseConfig,
  s: State,
}
impl std::fmt::Debug for SseStream {
  fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    f.debug_struct("SseStream").field("config", &self.config).field("last_event_id", &self.last_event_id()).field("retry_ms", &self.s.retry_ms).field("terminated", &self.s.terminated).finish()
  }
}
impl SseStream {
  pub fn new(inner: BoxByteStream) -> Self {
    Self::with_config(inner, SseConfig::default())
  }
  pub fn with_config(inner: BoxByteStream, config: SseConfig) -> Self {
    Self { inner, config, s: State::default() }
  }
  pub fn last_event_id(&self) -> Option<&str> {
    self.s.last_id.as_deref()
  }
  pub fn retry_ms(&self) -> Option<u64> {
    self.s.retry_ms
  }
  pub fn retry(&self) -> Option<Duration> {
    self.s.retry_ms.map(Duration::from_millis)
  }
  pub async fn next_event(&mut self) -> Option<Result<SseEvent, HttpError>> {
    self.next().await
  }
  fn fail(&mut self, err: HttpError) -> HttpError {
    self.s = State { terminated: true, last_id: self.s.last_id.take(), retry_ms: self.s.retry_ms, ..State::default() };
    err
  }
  fn parse_buf(&mut self) -> Result<Option<SseEvent>, HttpError> {
    if !self.s.bom_done {
      let rem = &self.s.buf[self.s.pos..];
      bail_if!(rem.len() < 3 && b"\xEF\xBB\xBF".starts_with(rem), Ok(None));
      (self.s.bom_done, self.s.pos) = (true, self.s.pos + 3 * usize::from(rem.starts_with(b"\xEF\xBB\xBF")));
    }
    while self.s.pos < self.s.buf.len() {
      self.s.pos += usize::from(std::mem::take(&mut self.s.pending_lf) && self.s.buf[self.s.pos] == b'\n');
      let Some(rem) = self.s.buf.get(self.s.pos..).filter(|r| !r.is_empty()) else { break };
      let found = memchr::memchr2(b'\n', b'\r', rem);
      ensure!(found.unwrap_or(rem.len()) <= self.config.max_line_bytes, self.fail(HttpError::response_body_too_large(format!("SSE line exceeded max_line_bytes ({})", self.config.max_line_bytes))));
      let Some(end) = found else { break };
      let crlf = rem[end] == b'\r' && rem.get(end + 1) == Some(&b'\n');
      self.s.pending_lf = rem[end] == b'\r' && !crlf;
      let raw = &self.s.buf[self.s.pos..self.s.pos + end];
      self.s.pos += end + 1 + usize::from(crlf);
      if raw.is_empty() {
        let (retry, data, ev) = (self.s.event_retry.take(), self.s.data.take(), std::mem::take(&mut self.s.event));
        if let Some(data) = data {
          return Ok(Some(SseEvent { event: if ev.is_empty() { Cow::Borrowed("message") } else { Cow::Owned(ev) }, data, id: self.s.last_id.clone(), retry }));
        }
      } else if raw[0] != b':' {
        let line = String::from_utf8_lossy(raw);
        let (field, val) = line.split_once(':').map_or((&*line, ""), |(f, v)| (f, v.strip_prefix(' ').unwrap_or(v)));
        match field {
          "data" => {
            let next = self.s.data.as_ref().map_or(0, |d| d.len() + 1).saturating_add(val.len());
            ensure!(next <= self.config.max_event_bytes, self.fail(HttpError::response_body_too_large(format!("SSE event exceeded max_event_bytes ({})", self.config.max_event_bytes))));
            let sep = self.s.data.is_some().then_some("\n");
            self.s.data.get_or_insert_with(String::new).extend(sep.into_iter().chain([val]));
          }
          "event" => self.s.event = val.to_owned(),
          "id" if !val.as_bytes().contains(&0) => self.s.last_id = (!val.is_empty()).then(|| self.s.last_id.as_ref().filter(|p| p.as_ref() == val).cloned().unwrap_or_else(|| Arc::from(val))),
          "retry" if !val.is_empty() && val.bytes().all(|b| b.is_ascii_digit()) => _ = val.parse::<u64>().map(|ms| (self.s.retry_ms, self.s.event_retry) = (Some(ms), Some(ms))),
          _ => {}
        }
      }
    }
    self.s.buf.drain(..std::mem::take(&mut self.s.pos));
    Ok(None)
  }
}
impl Stream for SseStream {
  type Item = Result<SseEvent, HttpError>;
  fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    while !self.s.terminated {
      if let Some(res) = self.parse_buf().transpose() {
        return Poll::Ready(Some(res));
      }
      match std::task::ready!(self.inner.as_mut().poll_next(cx)) {
        Some(Ok(c)) => self.s.buf.extend_from_slice(&c),
        Some(Err(e)) => return Poll::Ready(Some(Err(self.fail(e)))),
        None => self.s.terminated = true,
      }
    }
    Poll::Ready(None)
  }
}
