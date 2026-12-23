//! `RequestBody`, `ResponseBody`, `HttpResponse`, `DecodedValue`, SSE parser, and decompression.

use std::any::Any;
use std::collections::VecDeque;
use std::fmt;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use bytes::Bytes;
use futures_util::stream::{self, Stream, StreamExt};
use serde::{Serialize, de::DeserializeOwned};

use crate::config::HttpHeaders;
use crate::service::HttpError;

pub type BoxByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, HttpError>> + Send>>;

fn json_to_vec<T: Serialize + ?Sized>(v: &T) -> Result<Vec<u8>, HttpError> {
  serde_json::to_vec(v).map_err(|e| HttpError::decode_error(format!("JSON encode: {e}")))
}
fn decode_json_bytes<T: DeserializeOwned>(b: &[u8]) -> Result<T, HttpError> {
  serde_json::from_slice(b).map_err(|e| HttpError::decode_error(format!("JSON decode: {e}")))
}

#[derive(Clone, Default)]
pub enum RequestBody {
  #[default]
  Empty,
  Bytes {
    data: Bytes,
    content_type: Option<String>,
  },
  Stream {
    stream: Arc<Mutex<Option<BoxByteStream>>>,
    content_type: Option<String>,
  },
}
impl fmt::Debug for RequestBody {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Empty => f.write_str("RequestBody::Empty"),
      Self::Bytes { data, content_type } => write!(f, "RequestBody::Bytes({}B, ct={content_type:?})", data.len()),
      Self::Stream { content_type, .. } => {
        write!(f, "RequestBody::Stream(ct={content_type:?})")
      }
    }
  }
}
macro_rules! body_from { ($($ty:ty => $f:ident),*) => { $(impl From<$ty> for RequestBody { fn from(v: $ty) -> Self { Self::$f(v) } })* }; }
body_from!(&str => text, String => text, Bytes => bytes, Vec<u8> => bytes);

impl RequestBody {
  pub fn empty() -> Self {
    Self::Empty
  }
  pub fn text(s: impl Into<String>) -> Self {
    Self::bytes_with_content_type(Bytes::from(s.into()), "text/plain; charset=utf-8")
  }
  pub fn bytes(data: impl Into<Bytes>) -> Self {
    Self::Bytes { data: data.into(), content_type: None }
  }
  pub fn bytes_with_content_type(data: impl Into<Bytes>, ct: impl Into<String>) -> Self {
    Self::Bytes { data: data.into(), content_type: Some(ct.into()) }
  }
  pub fn json<T: Serialize + ?Sized>(v: &T) -> Result<Self, HttpError> {
    Ok(Self::bytes_with_content_type(Bytes::from(json_to_vec(v).map_err(|e| HttpError::config_error(e.message()))?), "application/json"))
  }
  pub fn postcard<T: Serialize + ?Sized>(v: &T) -> Result<Self, HttpError> {
    Ok(Self::bytes_with_content_type(Bytes::from(crate::config::to_postcard_bytes(v).map_err(|e| HttpError::config_error(e.message()))?), "application/x-postcard"))
  }
  pub fn form<T: Serialize + ?Sized>(v: &T) -> Result<Self, HttpError> {
    let s = serde_urlencoded::to_string(v).map_err(|e| HttpError::config_error(format!("form encode: {e}")))?;
    Ok(Self::bytes_with_content_type(Bytes::from(s), "application/x-www-form-urlencoded"))
  }
  pub fn form_pairs<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(pairs: I) -> Self {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in pairs {
      ser.append_pair(k.as_ref(), v.as_ref());
    }
    Self::bytes_with_content_type(Bytes::from(ser.finish()), "application/x-www-form-urlencoded")
  }
  pub fn is_empty(&self) -> bool {
    matches!(self, Self::Empty)
  }
  pub fn is_replayable(&self) -> bool {
    matches!(self, Self::Empty | Self::Bytes { .. })
  }
  pub fn try_clone_replayable(&self) -> Option<Self> {
    self.is_replayable().then(|| self.clone())
  }
  pub fn default_content_type(&self) -> Option<&str> {
    match self {
      Self::Empty => None,
      Self::Bytes { content_type, .. } | Self::Stream { content_type, .. } => content_type.as_deref(),
    }
  }
  pub fn stream<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(s: S, content_type: Option<String>) -> Self {
    Self::Stream { stream: Arc::new(Mutex::new(Some(Box::pin(s)))), content_type }
  }
  pub fn take_stream(&self) -> Option<BoxByteStream> {
    match self {
      Self::Stream { stream, .. } => stream.lock().ok().and_then(|mut g| g.take()),
      _ => None,
    }
  }
}

#[derive(Debug, Clone, Default)]
pub struct HttpRequestMeta {
  pub method: String,
  pub url: String,
}

enum BodyInner {
  Empty,
  Buffered(Bytes),
  Stream(BoxByteStream),
}
type AbortGuard = Arc<dyn Any + Send + Sync>;

#[derive(Clone)]
pub struct ResponseBody {
  inner: Arc<Mutex<Option<BodyInner>>>,
  guard: Arc<Mutex<Option<AbortGuard>>>,
  cancelled: Arc<AtomicBool>,
  max_body_bytes: Option<usize>,
  declared_len: Option<u64>,
}
impl fmt::Debug for ResponseBody {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("ResponseBody").field("max_body_bytes", &self.max_body_bytes).finish()
  }
}
impl Default for ResponseBody {
  fn default() -> Self {
    Self::empty()
  }
}
impl ResponseBody {
  fn wrap(inner: BodyInner) -> Self {
    Self { inner: Arc::new(Mutex::new(Some(inner))), guard: Arc::new(Mutex::new(None)), cancelled: Arc::new(AtomicBool::new(false)), max_body_bytes: None, declared_len: None }
  }
  pub fn empty() -> Self {
    Self::wrap(BodyInner::Empty)
  }
  pub fn from_stream<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(s: S) -> Self {
    Self::wrap(BodyInner::Stream(Box::pin(s)))
  }
  pub fn with_max_body_bytes(mut self, max: Option<usize>) -> Self {
    self.max_body_bytes = max;
    self
  }
  pub fn set_max_body_bytes(&mut self, max: Option<usize>) {
    self.max_body_bytes = max;
  }
  pub fn set_declared_content_length(&mut self, len: Option<u64>) {
    self.declared_len = len;
  }
  pub fn max_body_bytes(&self) -> Option<usize> {
    self.max_body_bytes
  }
  pub(crate) fn set_abort_guard(&self, g: AbortGuard) {
    if let Ok(mut slot) = self.guard.lock() {
      *slot = Some(g);
    }
  }
  fn take_abort_guard(&self) -> Option<AbortGuard> {
    self.guard.lock().ok().and_then(|mut g| g.take())
  }
  pub fn cancel(&self) {
    self.cancelled.store(true, Ordering::Release);
    if let Ok(mut g) = self.inner.lock() {
      *g = None;
    }
    if let Ok(mut g) = self.guard.lock() {
      *g = None;
    }
  }
  pub fn into_stream(&self) -> BoxByteStream {
    let (max, cancelled, guard) = (self.max_body_bytes, Arc::clone(&self.cancelled), self.take_abort_guard());
    match self.inner.lock().ok().and_then(|mut g| g.take()) {
      None | Some(BodyInner::Empty) => Box::pin(stream::empty()),
      Some(BodyInner::Buffered(c)) => {
        Box::pin(stream::once(async move { if max.is_some_and(|m| c.len() > m) { Err(HttpError::decode_error("response body exceeded max_body_bytes")) } else { Ok(c) } }))
      }
      Some(BodyInner::Stream(inner)) => Box::pin(stream::unfold((inner, cancelled, guard, 0usize), move |(mut s, c, g, mut seen)| async move {
        if c.load(Ordering::Acquire) {
          return None;
        }
        match s.next().await? {
          Ok(chunk) => {
            seen = seen.saturating_add(chunk.len());
            let res = if max.is_some_and(|m| seen > m) { Err(HttpError::decode_error("response body exceeded max_body_bytes")) } else { Ok(chunk) };
            Some((res, (s, c, g, seen)))
          }
          Err(e) => Some((Err(e), (s, c, g, seen))),
        }
      })),
    }
  }
  pub fn from_bytes(bytes: impl Into<Bytes>) -> Self {
    let b = bytes.into();
    if b.is_empty() { Self::empty() } else { Self::wrap(BodyInner::Buffered(b)) }
  }
  pub async fn bytes(&self) -> Result<Bytes, HttpError> {
    if let (Some(max), Some(decl)) = (self.max_body_bytes, self.declared_len)
      && decl > max as u64
    {
      self.cancel();
      return Err(HttpError::decode_error(format!("response Content-Length ({decl}) exceeds max_body_bytes ({max})")));
    }
    let mut s = self.into_stream();
    let Some(first) = s.next().await.transpose()? else {
      return Ok(Bytes::new());
    };
    let Some(second) = s.next().await.transpose()? else {
      return Ok(first);
    };
    let cap =
      self.declared_len.and_then(|d| usize::try_from(d).ok()).map(|d| d.min(self.max_body_bytes.unwrap_or(usize::MAX)).min(4 * 1024 * 1024)).unwrap_or(0).max(first.len().saturating_add(second.len()));
    let mut buf = Vec::with_capacity(cap);
    buf.extend_from_slice(&first);
    buf.extend_from_slice(&second);
    while let Some(c) = s.next().await {
      buf.extend_from_slice(&c?);
    }
    Ok(Bytes::from(buf))
  }
}

#[derive(Debug, Clone)]
pub struct HttpResponse {
  pub status: u16,
  pub status_text: String,
  pub headers: HttpHeaders,
  pub url: String,
  pub body: ResponseBody,
  meta: Option<HttpRequestMeta>,
}
impl HttpResponse {
  fn with_body(status: u16, status_text: impl Into<String>, body: ResponseBody) -> Self {
    Self { status, status_text: status_text.into(), headers: HttpHeaders::new(), url: String::new(), body, meta: None }
  }
  pub fn new(s: u16, t: impl Into<String>, b: impl Into<Bytes>) -> Self {
    Self::with_body(s, t, ResponseBody::from_bytes(b))
  }
  pub fn empty(s: u16, t: impl Into<String>) -> Self {
    Self::with_body(s, t, ResponseBody::empty())
  }
  pub fn streaming<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(s: u16, t: impl Into<String>, st: S) -> Self {
    Self::with_body(s, t, ResponseBody::from_stream(st))
  }
  pub fn with_max_body_bytes(mut self, m: Option<usize>) -> Self {
    self.body.set_max_body_bytes(m);
    self
  }
  pub fn with_header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
    self.headers.append(k, v);
    self
  }
  pub fn with_url(mut self, u: impl Into<String>) -> Self {
    self.url = u.into();
    self
  }
  pub fn with_meta(mut self, m: HttpRequestMeta) -> Self {
    self.meta = Some(m);
    self
  }
  pub fn with_headers(mut self, h: HttpHeaders) -> Self {
    self.headers = h;
    self
  }
  pub fn is_success(&self) -> bool {
    (200..300).contains(&self.status)
  }
  pub fn stream(&self) -> BoxByteStream {
    self.body.into_stream()
  }
  pub fn sse_stream(&self) -> SseStream {
    SseStream::new(self.stream())
  }
  pub fn sse(self) -> SseStream {
    self.sse_stream()
  }
  pub fn cancel(&self) {
    self.body.cancel()
  }
  fn err_meta(&self) -> (&str, &str) {
    (self.meta.as_ref().map_or("GET", |x| x.method.as_str()), self.meta.as_ref().map_or(self.url.as_str(), |x| x.url.as_str()))
  }
  pub fn error_for_status(self) -> Result<Self, HttpError> {
    if self.is_success() {
      return Ok(self);
    }
    let (m, u) = (self.err_meta().0.to_owned(), self.err_meta().1.to_owned());
    let (st, txt) = (self.status, self.status_text.clone());
    Err(HttpError::status_error(m, &u, st, &txt, Some(self)))
  }
  pub async fn bytes(&self) -> Result<Bytes, HttpError> {
    self.body.bytes().await
  }
  pub async fn text(&self) -> Result<String, HttpError> {
    Ok(String::from_utf8_lossy(&self.bytes().await?).into_owned())
  }
  pub async fn json<T: DeserializeOwned>(&self) -> Result<T, HttpError> {
    decode_json_bytes(&self.bytes().await?)
  }
  pub async fn postcard<T: DeserializeOwned>(&self) -> Result<T, HttpError> {
    crate::config::from_postcard_bytes(&self.bytes().await?)
  }
  pub async fn json_bytes(&self) -> Result<Bytes, HttpError> {
    let b = self.bytes().await?;
    let _: serde_json::Value = decode_json_bytes(&b)?;
    Ok(b)
  }
}

pub enum DecodedValue {
  Text(String),
  JsonBytes(Bytes),
  Bytes(Bytes),
  Headers(HttpHeaders),
  Stream(BoxByteStream),
}
impl fmt::Debug for DecodedValue {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Text(s) => write!(f, "DecodedValue::Text({s:?})"),
      Self::JsonBytes(b) => write!(f, "DecodedValue::JsonBytes({}B)", b.len()),
      Self::Bytes(b) => write!(f, "DecodedValue::Bytes({}B)", b.len()),
      Self::Headers(h) => write!(f, "DecodedValue::Headers({h:?})"),
      Self::Stream(_) => f.write_str("DecodedValue::Stream(..)"),
    }
  }
}
macro_rules! decoded_into {
    ($($f:ident => $v:ident ($t:ty),)*) => {
        $(pub fn $f(self) -> Result<$t, HttpError> {
            match self { Self::$v(x) => Ok(x), _ => Err(HttpError::decode_error(concat!("expected ", stringify!($v)))) }
        })*
    };
}
impl DecodedValue {
  pub fn from_json<T: Serialize + ?Sized>(v: &T) -> Result<Self, HttpError> {
    Ok(Self::JsonBytes(Bytes::from(json_to_vec(v)?)))
  }
  pub fn into_json<T: DeserializeOwned>(self) -> Result<T, HttpError> {
    decode_json_bytes(&self.into_json_bytes()?)
  }
  decoded_into!(into_text => Text(String), into_json_bytes => JsonBytes(Bytes), into_bytes => Bytes(Bytes),
                  into_headers => Headers(HttpHeaders), into_stream => Stream(BoxByteStream),);
}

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

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
mod decompress {
  use std::io::{self, Write};

  use bytes::Bytes;
  use futures_util::stream::{self, StreamExt};

  use super::{HttpResponse, ResponseBody};
  use crate::service::HttpError;

  const INLINE_THRESHOLD: usize = 8 * 1024;

  #[derive(Clone, Copy)]
  struct DecBudget {
    remaining: Option<usize>,
    reason: &'static str,
  }
  impl DecBudget {
    fn compute(max_body: Option<usize>, max_ratio: Option<usize>, comp_in: usize, dec_out: usize) -> Result<Self, HttpError> {
      let ratio_cap = max_ratio.map(|r| comp_in.max(1).saturating_mul(r).max(64 * 1024));
      let (cap, reason) = match (max_body, ratio_cap) {
        (Some(m), Some(rc)) if m <= rc => (Some(m), "decompressed body exceeded max_body_bytes"),
        (Some(_), Some(rc)) | (None, Some(rc)) => (Some(rc), "decompressed body exceeded safety ratio"),
        (Some(m), None) => (Some(m), "decompressed body exceeded max_body_bytes"),
        (None, None) => (None, ""),
      };
      let remaining = match cap {
        Some(c) if dec_out > c => return Err(HttpError::decode_error(reason)),
        Some(c) => Some(c - dec_out),
        None => None,
      };
      Ok(Self { remaining, reason })
    }
    fn consume(self, n: usize) -> Result<Self, HttpError> {
      match self.remaining {
        Some(rem) if n > rem => Err(HttpError::decode_error(self.reason)),
        Some(rem) => Ok(Self { remaining: Some(rem - n), reason: self.reason }),
        None => Ok(self),
      }
    }
  }

  #[derive(Default)]
  struct LimitedVecWriter {
    buf: Vec<u8>,
    remaining: Option<usize>,
    reason: &'static str,
    exceeded: Option<&'static str>,
  }
  impl LimitedVecWriter {
    fn set_budget(&mut self, b: DecBudget) {
      (self.remaining, self.reason, self.exceeded) = (b.remaining, b.reason, None);
    }
    fn map_err(&self, e: io::Error) -> HttpError {
      self.exceeded.map_or_else(|| HttpError::decode_error(format!("decompress: {e}")), HttpError::decode_error)
    }
  }
  impl Write for LimitedVecWriter {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
      if let Some(rem) = self.remaining {
        if data.len() > rem {
          self.exceeded = Some(self.reason);
          return Err(io::Error::other(self.reason));
        }
        self.remaining = Some(rem - data.len());
      }
      self.buf.extend_from_slice(data);
      Ok(data.len())
    }
    fn flush(&mut self) -> io::Result<()> {
      Ok(())
    }
  }

  enum LayerDec {
    Gz(flate2::write::GzDecoder<LimitedVecWriter>),
    DeflateInit,
    Zlib(flate2::write::ZlibDecoder<LimitedVecWriter>),
    DeflateRaw(flate2::write::DeflateDecoder<LimitedVecWriter>),
    Br(Box<brotli::DecompressorWriter<LimitedVecWriter>>),
  }
  impl LayerDec {
    fn new(enc: &str) -> Self {
      match enc {
        "gzip" | "x-gzip" => Self::Gz(flate2::write::GzDecoder::new(LimitedVecWriter::default())),
        "deflate" => Self::DeflateInit,
        "br" => Self::Br(Box::new(brotli::DecompressorWriter::new(LimitedVecWriter::default(), 4096))),
        _ => unreachable!(),
      }
    }
    fn map_finish(e: io::Error, budget: DecBudget) -> HttpError {
      if e.kind() == io::ErrorKind::Other && !budget.reason.is_empty() && e.to_string() == budget.reason {
        HttpError::decode_error(budget.reason)
      } else {
        HttpError::decode_error(format!("decompress: {e}"))
      }
    }
    fn write_flush<W: Write>(w: &mut W, input: &[u8], budget: DecBudget, inner: fn(&mut W) -> &mut LimitedVecWriter) -> Result<Vec<u8>, HttpError> {
      inner(w).set_budget(budget);
      if let Err(e) = w.write_all(input).and_then(|()| w.flush()) {
        return Err(inner(w).map_err(e));
      }
      Ok(std::mem::take(&mut inner(w).buf))
    }
    fn push(&mut self, mut input: &[u8], budget: DecBudget) -> Result<Vec<u8>, HttpError> {
      if input.is_empty() {
        return Ok(Vec::new());
      }
      match self {
        Self::Gz(d) => {
          d.get_mut().set_budget(budget);
          while !input.is_empty() {
            let n = d.write(input).map_err(|e| d.get_ref().map_err(e))?;
            if n == 0 {
              let w = std::mem::replace(d, flate2::write::GzDecoder::new(LimitedVecWriter::default())).finish().map_err(|e| Self::map_finish(e, budget))?;
              *d = flate2::write::GzDecoder::new(w);
              let n2 = d.write(input).map_err(|e| d.get_ref().map_err(e))?;
              if n2 == 0 {
                return Err(HttpError::decode_error("decompress: stalled gzip stream"));
              }
              input = &input[n2..];
            } else {
              input = &input[n..];
            }
          }
          d.flush().map_err(|e| d.get_ref().map_err(e))?;
          Ok(std::mem::take(&mut d.get_mut().buf))
        }
        Self::DeflateInit => {
          let mut z = flate2::write::ZlibDecoder::new(LimitedVecWriter::default());
          if let Ok(out) = Self::write_flush(&mut z, input, budget, flate2::write::ZlibDecoder::get_mut) {
            *self = Self::Zlib(z);
            return Ok(out);
          }
          if let Some(reason) = z.get_ref().exceeded {
            return Err(HttpError::decode_error(reason));
          }
          let mut r = flate2::write::DeflateDecoder::new(LimitedVecWriter::default());
          let out = Self::write_flush(&mut r, input, budget, flate2::write::DeflateDecoder::get_mut)?;
          *self = Self::DeflateRaw(r);
          Ok(out)
        }
        Self::Zlib(d) => Self::write_flush(d, input, budget, flate2::write::ZlibDecoder::get_mut),
        Self::DeflateRaw(d) => Self::write_flush(d, input, budget, flate2::write::DeflateDecoder::get_mut),
        Self::Br(d) => Self::write_flush(d.as_mut(), input, budget, brotli::DecompressorWriter::get_mut),
      }
    }
    fn finish(self, budget: DecBudget) -> Result<Vec<u8>, HttpError> {
      match self {
        Self::DeflateInit => Ok(Vec::new()),
        Self::Gz(mut d) => {
          d.get_mut().set_budget(budget);
          d.finish().map(|w| w.buf).map_err(|e| Self::map_finish(e, budget))
        }
        Self::Zlib(mut d) => {
          d.get_mut().set_budget(budget);
          d.finish().map(|w| w.buf).map_err(|e| Self::map_finish(e, budget))
        }
        Self::DeflateRaw(mut d) => {
          d.get_mut().set_budget(budget);
          d.finish().map(|w| w.buf).map_err(|e| Self::map_finish(e, budget))
        }
        Self::Br(mut d) => {
          d.get_mut().set_budget(budget);
          d.into_inner().map(|w| w.buf).map_err(|w| HttpError::decode_error(w.exceeded.unwrap_or("decompress: brotli truncated")))
        }
      }
    }
  }

  fn push_all(layers: &mut [LayerDec], input: &[u8], budget: DecBudget) -> Result<Vec<u8>, HttpError> {
    let mut cur = input.to_vec();
    for dec in layers {
      cur = dec.push(&cur, budget)?;
    }
    Ok(cur)
  }

  fn finish_all(layers: Vec<LayerDec>, budget: DecBudget) -> Result<Vec<u8>, HttpError> {
    let mut cur = Vec::new();
    for mut dec in layers {
      let mut next = if cur.is_empty() { Vec::new() } else { dec.push(&cur, budget)? };
      next.extend_from_slice(&dec.finish(budget.consume(next.len())?)?);
      cur = next;
    }
    Ok(cur)
  }

  pub(super) fn wrap(mut resp: HttpResponse, encs: &[String], max_body: Option<usize>, max_ratio: Option<usize>) -> Result<HttpResponse, HttpError> {
    if encs.len() > 4 {
      return Err(HttpError::decode_error("too many stacked content-encoding layers"));
    }
    let (guard, raw) = (resp.body.take_abort_guard(), resp.body.into_stream());
    let layers: Vec<LayerDec> = encs.iter().rev().map(|e| LayerDec::new(e)).collect();
    let decoded = stream::unfold((raw, Some(layers), 0usize, 0usize, false), move |(mut raw, mut layers_opt, mut comp_in, mut dec_out, mut seen_any)| async move {
      layers_opt.as_ref()?;
      let step: Result<Option<Bytes>, HttpError> = async {
        loop {
          match raw.next().await {
            Some(Ok(chunk)) if chunk.is_empty() => continue,
            Some(Ok(chunk)) => {
              seen_any = true;
              comp_in = comp_in.saturating_add(chunk.len());
              if max_body.is_some_and(|m| comp_in > m) {
                return Err(HttpError::decode_error("compressed body exceeded max_body_bytes"));
              }
              let budget = DecBudget::compute(max_body, max_ratio, comp_in, dec_out)?;
              let cur = if chunk.len() > INLINE_THRESHOLD && tokio::runtime::Handle::try_current().is_ok() {
                let mut ls = layers_opt.take().expect("present");
                let (ls, res) = tokio::task::spawn_blocking(move || {
                  let r = push_all(&mut ls, &chunk, budget);
                  (ls, r)
                })
                .await
                .map_err(|e| HttpError::decode_error(format!("decompress task failed: {e}")))?;
                layers_opt = Some(ls);
                res?
              } else {
                push_all(layers_opt.as_mut().expect("present"), &chunk, budget)?
              };
              if !cur.is_empty() {
                dec_out = dec_out.saturating_add(cur.len());
                DecBudget::compute(max_body, max_ratio, comp_in, dec_out)?;
                return Ok(Some(Bytes::from(cur)));
              }
            }
            Some(Err(e)) => return Err(e),
            None => {
              let finished = layers_opt.take().unwrap_or_default();
              if !seen_any {
                return Ok(None);
              }
              let budget = DecBudget::compute(max_body, max_ratio, comp_in, dec_out)?;
              let cur = if comp_in > INLINE_THRESHOLD && tokio::runtime::Handle::try_current().is_ok() {
                tokio::task::spawn_blocking(move || finish_all(finished, budget)).await.map_err(|e| HttpError::decode_error(format!("decompress finish task failed: {e}")))??
              } else {
                finish_all(finished, budget)?
              };
              if cur.is_empty() {
                return Ok(None);
              }
              dec_out = dec_out.saturating_add(cur.len());
              DecBudget::compute(max_body, max_ratio, comp_in, dec_out)?;
              return Ok(Some(Bytes::from(cur)));
            }
          }
        }
      }
      .await;
      match step {
        Ok(Some(b)) => Some((Ok(b), (raw, layers_opt, comp_in, dec_out, seen_any))),
        Ok(None) => None,
        Err(e) => Some((Err(e), (raw, None, comp_in, dec_out, seen_any))),
      }
    });
    resp.headers.remove("content-encoding");
    resp.headers.remove("content-length");
    resp.body = ResponseBody::from_stream(decoded).with_max_body_bytes(max_body);
    if let Some(g) = guard {
      resp.body.set_abort_guard(g);
    }
    Ok(resp)
  }
}

pub(crate) fn maybe_decompress_response(#[allow(unused_mut)] mut resp: HttpResponse, max_body: Option<usize>, max_ratio: Option<usize>) -> Result<HttpResponse, HttpError> {
  #[cfg(target_arch = "wasm32")]
  {
    let _ = (max_body, max_ratio);
    Ok(resp)
  }
  #[cfg(not(target_arch = "wasm32"))]
  {
    if matches!(resp.status, 100..=199 | 204 | 304) || resp.meta.as_ref().is_some_and(|m| m.method.eq_ignore_ascii_case("HEAD")) || resp.headers.get("content-length").is_some_and(|v| v.trim() == "0")
    {
      return Ok(resp);
    }
    let Some(ce) = resp.headers.get("content-encoding") else {
      return Ok(resp);
    };
    let encs: Vec<String> = ce.split(',').map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty() && s != "identity").collect();
    if encs.is_empty() || !encs.iter().all(|e| matches!(e.as_str(), "gzip" | "x-gzip" | "deflate" | "br")) {
      return Ok(resp);
    }
    #[cfg(not(feature = "compression"))]
    {
      let _ = (max_body, max_ratio);
      let ce_owned = ce.to_owned();
      resp.cancel();
      Err(HttpError::decode_error(format!("compressed response ('{ce_owned}') requires the `compression` feature")))
    }
    #[cfg(feature = "compression")]
    decompress::wrap(resp, &encs, max_body, max_ratio)
  }
}
