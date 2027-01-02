use super::super::{HttpError, HttpHeaders, IntoResponse, OutgoingBodyWriter, Response, ResponseWriter, transport::validate_headers};
use alloc::{boxed::Box, string::String, vec::Vec};
use core::fmt::{self, Write as _};
#[cfg(feature = "json")]
use serde::Serialize;

/// Standard MIME type for Server-Sent Events (`text/event-stream`).
pub const EVENT_STREAM_CONTENT_TYPE: &str = "text/event-stream";

type BoxedBodyWriter = Box<dyn FnOnce(&mut OutgoingBodyWriter) -> Result<(), HttpError>>;
type BoxedSseProducer = Box<dyn FnOnce(&mut SseWriter<'_>) -> Result<(), HttpError>>;

/// Streaming or buffered HTTP response body for [`Router`](super::Router) streaming handlers.
#[derive(Default)]
pub enum Body {
  #[default]
  Empty,
  Bytes(Vec<u8>),
  Stream(BoxedBodyWriter),
}

impl Body {
  #[inline]
  pub const fn empty() -> Self {
    Self::Empty
  }

  #[inline]
  pub fn from_bytes(bytes: impl Into<Vec<u8>>) -> Self {
    Self::Bytes(bytes.into())
  }

  #[inline]
  pub fn from_text(text: impl Into<String>) -> Self {
    Self::Bytes(text.into().into_bytes())
  }

  #[inline]
  pub fn stream(writer: impl FnOnce(&mut OutgoingBodyWriter) -> Result<(), HttpError> + 'static) -> Self {
    Self::Stream(Box::new(writer))
  }

  /// Writes this body directly into an [`OutgoingBodyWriter`].
  pub fn write_to(self, out: &mut OutgoingBodyWriter) -> Result<(), HttpError> {
    match self {
      Self::Empty => Ok(()),
      Self::Bytes(bytes) => out.write_chunk(&bytes),
      Self::Stream(write_fn) => write_fn(out),
    }
  }
}

impl From<Vec<u8>> for Body {
  #[inline]
  fn from(bytes: Vec<u8>) -> Self {
    Self::Bytes(bytes)
  }
}

impl From<String> for Body {
  #[inline]
  fn from(text: String) -> Self {
    Self::Bytes(text.into_bytes())
  }
}

impl From<&'static str> for Body {
  #[inline]
  fn from(text: &'static str) -> Self {
    Self::Bytes(text.as_bytes().to_vec())
  }
}

impl From<&'static [u8]> for Body {
  #[inline]
  fn from(bytes: &'static [u8]) -> Self {
    Self::Bytes(bytes.to_vec())
  }
}

impl Response<Body> {
  /// Builds a streaming HTTP response with `status` and a chunked body writer closure.
  pub fn streaming(status: u16, writer: impl FnOnce(&mut OutgoingBodyWriter) -> Result<(), HttpError> + 'static) -> Self {
    Self { status, headers: HttpHeaders::new(), body: Body::stream(writer), trailers: None }
  }

  /// Converts a buffered [`Response`] into a `Response<Body>`.
  pub fn from_buffered(resp: Response) -> Self {
    let body = if resp.body.is_empty() { Body::Empty } else { Body::Bytes(resp.body) };
    Self { status: resp.status, headers: resp.headers, body, trailers: resp.trailers }
  }

  /// Streams this response directly into a [`ResponseWriter`].
  pub fn send_to(self, writer: ResponseWriter) -> Result<(), HttpError> {
    let trailers = self.trailers.filter(|t| !t.is_empty());
    trailers.as_ref().map(|t| validate_headers(t, true)).transpose()?;
    let mut out = writer.start(self.status, self.headers)?;
    self.body.write_to(&mut out)?;
    match trailers {
      Some(t) => out.finish_with_trailers(t),
      None => out.finish(),
    }
  }
}

impl From<Response> for Response<Body> {
  #[inline]
  fn from(resp: Response) -> Self {
    Self::from_buffered(resp)
  }
}

/// A single Server-Sent Events (SSE) frame.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Event {
  event: Option<String>,
  data: Option<String>,
  id: Option<String>,
  retry_ms: Option<u64>,
  comment: Option<String>,
}

fn push_sanitized_line(out: &mut String, prefix: &str, value: &str) {
  out.push_str(prefix);
  for ch in value.chars() {
    if ch == '\r' || ch == '\n' {
      continue;
    }
    out.push(ch);
  }
  out.push('\n');
}

fn push_multiline(out: &mut String, prefix: &str, mut rest: &str) {
  loop {
    match rest.find(['\r', '\n']) {
      Some(idx) => {
        out.push_str(prefix);
        out.push_str(&rest[..idx]);
        out.push('\n');
        let bytes = rest.as_bytes();
        let next = if bytes[idx] == b'\r' && bytes.get(idx + 1) == Some(&b'\n') { idx + 2 } else { idx + 1 };
        rest = &rest[next..];
      }
      None => {
        out.push_str(prefix);
        out.push_str(rest);
        out.push('\n');
        return;
      }
    }
  }
}

impl Event {
  #[inline]
  pub fn new() -> Self {
    Self::default()
  }

  /// Sets the `data:` payload (multi-line strings emit one `data:` line per line).
  #[inline]
  pub fn data(mut self, data: impl Into<String>) -> Self {
    self.data = Some(data.into());
    self
  }

  /// Serializes `value` as JSON and sets it as the `data:` payload.
  #[cfg(feature = "json")]
  pub fn json_data<T: Serialize + ?Sized>(mut self, value: &T) -> Result<Self, HttpError> {
    self.data = Some(serde_json::to_string(value)?);
    Ok(self)
  }

  /// Sets the `event:` type (CR/LF characters are stripped to prevent frame injection).
  #[inline]
  pub fn event(mut self, name: impl Into<String>) -> Self {
    self.event = Some(name.into());
    self
  }

  /// Sets the `id:` field (per the SSE specification, IDs containing NUL are omitted on format; CR/LF are stripped to prevent frame injection).
  #[inline]
  pub fn id(mut self, id: impl Into<String>) -> Self {
    self.id = Some(id.into());
    self
  }

  /// Sets the `retry:` reconnection time in milliseconds.
  #[inline]
  pub const fn retry(mut self, ms: u64) -> Self {
    self.retry_ms = Some(ms);
    self
  }

  /// Sets an SSE comment line (`: <comment>`), useful for keep-alive pings.
  #[inline]
  pub fn comment(mut self, comment: impl Into<String>) -> Self {
    self.comment = Some(comment.into());
    self
  }

  /// Formats this event into `out` using standard SSE wire framing (`\n\n`-terminated).
  pub fn format_into(&self, out: &mut String) {
    let start_len = out.len();
    if let Some(comment) = &self.comment {
      push_multiline(out, ":", comment);
    }
    if let Some(id) = &self.id
      && !id.contains('\0')
    {
      push_sanitized_line(out, "id: ", id);
    }
    if let Some(event) = &self.event {
      push_sanitized_line(out, "event: ", event);
    }
    if let Some(ms) = self.retry_ms {
      let _ = writeln!(out, "retry: {ms}");
    }
    if let Some(data) = &self.data {
      push_multiline(out, "data: ", data);
    }
    if out.len() > start_len {
      out.push('\n');
    }
  }

  /// Formats this event into a freshly allocated SSE frame [`String`].
  pub fn to_sse_string(&self) -> String {
    let mut out = String::new();
    self.format_into(&mut out);
    out
  }

  /// Writes and flushes this event directly to an [`OutgoingBodyWriter`].
  pub fn write_to(&self, writer: &mut OutgoingBodyWriter) -> Result<(), HttpError> {
    let frame = self.to_sse_string();
    writer.write_str(&frame)
  }
}

impl fmt::Display for Event {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.to_sse_string())
  }
}

fn sse_headers(mut headers: HttpHeaders) -> HttpHeaders {
  if !headers.contains_key("content-type") {
    headers.append("content-type", EVENT_STREAM_CONTENT_TYPE);
  }
  if !headers.contains_key("cache-control") {
    headers.append("cache-control", "no-cache");
  }
  headers
}

enum SseSink<'a> {
  Owned(OutgoingBodyWriter),
  Borrowed(&'a mut OutgoingBodyWriter),
  Buffer(&'a mut Vec<u8>),
}

/// Incremental Server-Sent Events writer backed by an [`OutgoingBodyWriter`] or in-memory buffer.
pub struct SseWriter<'a> {
  sink: SseSink<'a>,
}

impl<'a> SseWriter<'a> {
  /// Starts an HTTP 200 SSE response with standard `text/event-stream` and `cache-control: no-cache` headers.
  pub fn start(writer: ResponseWriter) -> Result<SseWriter<'static>, HttpError> {
    Self::start_with_headers(writer, HttpHeaders::new())
  }

  /// Starts an HTTP 200 SSE response, adding default SSE headers if not already present in `headers`.
  pub fn start_with_headers(writer: ResponseWriter, headers: HttpHeaders) -> Result<SseWriter<'static>, HttpError> {
    let out = writer.start(200, sse_headers(headers))?;
    Ok(SseWriter { sink: SseSink::Owned(out) })
  }

  /// Wraps an existing [`OutgoingBodyWriter`] for writing SSE frames.
  #[inline]
  pub fn from_writer(writer: &'a mut OutgoingBodyWriter) -> Self {
    Self { sink: SseSink::Borrowed(writer) }
  }

  #[inline]
  fn from_buffer(buf: &'a mut Vec<u8>) -> Self {
    Self { sink: SseSink::Buffer(buf) }
  }

  /// Formats and flushes a single [`Event`] to the underlying stream.
  pub fn send(&mut self, event: &Event) -> Result<(), HttpError> {
    let frame = event.to_sse_string();
    if frame.is_empty() {
      return Ok(());
    }
    match &mut self.sink {
      SseSink::Owned(w) => w.write_str(&frame),
      SseSink::Borrowed(w) => OutgoingBodyWriter::write_str(w, &frame),
      SseSink::Buffer(b) => {
        b.extend_from_slice(frame.as_bytes());
        Ok(())
      }
    }
  }

  /// Convenience helper for sending a data-only SSE event.
  pub fn send_data(&mut self, data: &str) -> Result<(), HttpError> {
    self.send(&Event::new().data(data))
  }

  /// Convenience helper for sending an SSE keep-alive comment frame.
  pub fn send_comment(&mut self, comment: &str) -> Result<(), HttpError> {
    self.send(&Event::new().comment(comment))
  }

  /// Finishes the underlying outgoing body stream (no-op for borrowed writers).
  pub fn finish(self) -> Result<(), HttpError> {
    match self.sink {
      SseSink::Owned(w) => w.finish(),
      SseSink::Borrowed(_) | SseSink::Buffer(_) => Ok(()),
    }
  }
}

/// First-class Server-Sent Events response supporting both buffered [`IntoResponse`]
/// and incremental streaming via [`Response<Body>`] or [`Sse::write_to`].
pub struct Sse {
  headers: HttpHeaders,
  producer: BoxedSseProducer,
}

impl Sse {
  /// Creates an SSE response driven by a streaming producer callback.
  pub fn stream(producer: impl FnOnce(&mut SseWriter<'_>) -> Result<(), HttpError> + 'static) -> Self {
    Self { headers: HttpHeaders::new(), producer: Box::new(producer) }
  }

  /// Creates an SSE response from an iterator of [`Event`]s.
  pub fn from_events(events: impl IntoIterator<Item = Event> + 'static) -> Self {
    Self::stream(move |sse| {
      for event in events {
        sse.send(&event)?;
      }
      Ok(())
    })
  }

  /// Appends a custom response header to the SSE response.
  #[inline]
  pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
    self.headers.append(name, value);
    self
  }

  /// Streams all SSE events directly into a [`ResponseWriter`].
  pub fn write_to(self, writer: ResponseWriter) -> Result<(), HttpError> {
    let mut sse = SseWriter::start_with_headers(writer, self.headers)?;
    (self.producer)(&mut sse)?;
    sse.finish()
  }

  /// Converts this SSE response into a streaming [`Response<Body>`].
  pub fn into_body_response(self) -> Response<Body> {
    let producer = self.producer;
    Response {
      status: 200,
      headers: sse_headers(self.headers),
      body: Body::stream(move |out| {
        let mut sse = SseWriter::from_writer(out);
        producer(&mut sse)
      }),
      trailers: None,
    }
  }
}

impl From<Sse> for Response<Body> {
  #[inline]
  fn from(sse: Sse) -> Self {
    sse.into_body_response()
  }
}

impl IntoResponse for Sse {
  fn into_response(self) -> Response {
    let mut buf = Vec::new();
    let mut sse = SseWriter::from_buffer(&mut buf);
    if let Err(err) = (self.producer)(&mut sse) {
      return err.to_response();
    }
    Response { status: 200, headers: sse_headers(self.headers), body: buf, trailers: None }
  }
}
