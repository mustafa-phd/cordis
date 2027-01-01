//! RFC 7578 `multipart/form-data` builder with buffered fast-path and lazy streaming encoder.

use crate::body::RequestBody;
#[cfg(not(target_arch = "wasm32"))]
use crate::body::bytes_to_native;
use crate::error::HttpError;
#[cfg(not(target_arch = "wasm32"))]
use crate::error::HttpErrorCode;
use crate::headers::{is_valid_http_field_value, is_valid_http_token};
use crate::url::mime_type_for_path;
use bytes::Bytes;
#[cfg(not(target_arch = "wasm32"))]
use bytes::BytesMut;
#[cfg(not(target_arch = "wasm32"))]
use futures_util::StreamExt;
use futures_util::stream::Stream;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
#[cfg(not(target_arch = "wasm32"))]
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::task::{Context, Poll};
use std::{fmt, pin::Pin};
#[cfg(not(target_arch = "wasm32"))]
use tokio::io::AsyncReadExt;

const INLINE_BUFFERED_PART_MAX: usize = 4096;
#[cfg(not(target_arch = "wasm32"))]
const FILE_STREAM_CHUNK_SIZE: usize = 64 * 1024;

#[cfg(not(target_arch = "wasm32"))]
type StreamChunk = ntex::util::Bytes;
#[cfg(target_arch = "wasm32")]
type StreamChunk = Bytes;
type BoxChunkStream = Pin<Box<dyn Stream<Item = Result<StreamChunk, HttpError>> + Send>>;

fn generate_boundary() -> String {
  #[cfg(not(target_arch = "wasm32"))]
  {
    let mut os_rand = [0u8; 16];
    if getrandom::fill(&mut os_rand).is_ok() {
      return cordis_integrity::encode_hex_lower(&os_rand);
    }
  }
  static SEQ: AtomicU64 = AtomicU64::new(1);
  let mut h = cordis_integrity::Blake3Hasher::new();
  h.update(b"cordis-http:multipart-boundary:v1");
  h.update(&SEQ.fetch_add(1, Ordering::Relaxed).to_le_bytes());
  let mut r = RandomState::new().build_hasher();
  r.write_u64(0x9e37_79b9_7f4a_7c15);
  h.update(&r.finish().to_le_bytes());
  cordis_integrity::encode_hex_lower(&h.finalize().as_bytes()[..16])
}

fn is_valid_boundary(boundary: &str) -> bool {
  let bytes = boundary.as_bytes();
  if !(1..=70).contains(&bytes.len()) || bytes[bytes.len() - 1] == b' ' {
    return false;
  }
  bytes.iter().all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'\'' | b'(' | b')' | b'+' | b'_' | b',' | b'-' | b'.' | b'/' | b':' | b'=' | b'?' | b' '))
}

fn escaped_param_len(s: &str) -> usize {
  let extra = s.bytes().filter(|&b| matches!(b, b'"' | b'\r' | b'\n')).count();
  s.len() + extra * 2
}

fn write_escaped_param(out: &mut Vec<u8>, s: &str) {
  let bytes = s.as_bytes();
  let mut seg = 0usize;
  for (i, &b) in bytes.iter().enumerate() {
    let repl: &[u8] = match b {
      b'"' => b"%22",
      b'\r' => b"%0D",
      b'\n' => b"%0A",
      _ => continue,
    };
    out.extend_from_slice(&bytes[seg..i]);
    out.extend_from_slice(repl);
    seg = i + 1;
  }
  out.extend_from_slice(&bytes[seg..]);
}

enum PartBody {
  Buffered(StreamChunk),
  Stream(BoxChunkStream, Option<u64>),
}

impl PartBody {
  fn is_buffered(&self) -> bool {
    matches!(self, Self::Buffered(_))
  }

  fn known_len(&self) -> Option<u64> {
    match self {
      Self::Buffered(b) => Some(b.len() as u64),
      Self::Stream(_, len) => *len,
    }
  }

  fn as_slice(&self) -> Option<&[u8]> {
    match self {
      Self::Buffered(b) => Some(b.as_ref()),
      Self::Stream(_, _) => None,
    }
  }
}

/// A single part in a `multipart/form-data` [`Form`].
pub struct Part {
  body: PartBody,
  file_name: Option<String>,
  mime: Option<String>,
  headers: Vec<(String, String)>,
}

impl fmt::Debug for Part {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Part")
      .field("buffered", &self.body.is_buffered())
      .field("known_len", &self.body.known_len())
      .field("file_name", &self.file_name)
      .field("mime", &self.mime)
      .field("headers", &self.headers.len())
      .finish()
  }
}

impl Part {
  fn from_body(body: PartBody) -> Self {
    Self { body, file_name: None, mime: None, headers: Vec::new() }
  }

  pub fn text(value: impl Into<String>) -> Self {
    Self::from_body(PartBody::Buffered(StreamChunk::from(value.into().into_bytes())))
  }

  pub fn bytes(value: impl Into<Bytes>) -> Self {
    #[cfg(not(target_arch = "wasm32"))]
    let chunk = bytes_to_native(value.into());
    #[cfg(target_arch = "wasm32")]
    let chunk = value.into();
    Self::from_body(PartBody::Buffered(chunk))
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn native_bytes(value: impl Into<ntex::util::Bytes>) -> Self {
    Self::from_body(PartBody::Buffered(value.into()))
  }

  fn from_bytes_stream<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(stream: S, length: Option<u64>) -> Self {
    #[cfg(not(target_arch = "wasm32"))]
    let boxed: BoxChunkStream = Box::pin(stream.map(|r| r.map(bytes_to_native)));
    #[cfg(target_arch = "wasm32")]
    let boxed: BoxChunkStream = Box::pin(stream);
    Self::from_body(PartBody::Stream(boxed, length))
  }

  pub fn stream<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(stream: S) -> Self {
    Self::from_bytes_stream(stream, None)
  }

  pub fn stream_with_length<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(stream: S, length: u64) -> Self {
    Self::from_bytes_stream(stream, Some(length))
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn native_stream<S: Stream<Item = Result<ntex::util::Bytes, HttpError>> + Send + 'static>(stream: S) -> Self {
    Self::from_body(PartBody::Stream(Box::pin(stream), None))
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn native_stream_with_length<S: Stream<Item = Result<ntex::util::Bytes, HttpError>> + Send + 'static>(stream: S, length: u64) -> Self {
    Self::from_body(PartBody::Stream(Box::pin(stream), Some(length)))
  }

  /// Opens a file from disk asynchronously and creates a streaming multipart [`Part`].
  ///
  /// Directories are rejected with [`std::io::ErrorKind::IsADirectory`].
  /// Regular files set an exact length so [`Form::into_body`] can compute `Content-Length`,
  /// while non-regular files (such as pipes or FIFOs) stream without a fixed length.
  /// The path basename is attached via [`Part::file_name`] so `Content-Type` is inferred automatically.
  #[cfg(not(target_arch = "wasm32"))]
  pub async fn file(path: impl AsRef<Path>) -> std::io::Result<Self> {
    let path = path.as_ref();
    let file = tokio::fs::File::open(path).await?;
    let metadata = file.metadata().await?;
    if metadata.is_dir() {
      return Err(std::io::Error::new(std::io::ErrorKind::IsADirectory, format!("multipart file path '{}' is a directory", path.display())));
    }
    let remaining = metadata.is_file().then_some(metadata.len());
    let stream = futures_util::stream::unfold((Some(file), remaining), |(file_opt, remaining)| async move {
      let mut file = file_opt?;
      let cap = remaining.map_or(FILE_STREAM_CHUNK_SIZE, |rem| rem.min(FILE_STREAM_CHUNK_SIZE as u64).max(1) as usize);
      let mut buf = BytesMut::with_capacity(cap);
      match file.read_buf(&mut buf).await {
        Ok(0) => None,
        Ok(n) => {
          let next_rem = remaining.map(|rem| rem.saturating_sub(n as u64));
          let chunk = ntex::util::Bytes::from(Vec::from(buf));
          Some((Ok(chunk), (Some(file), next_rem)))
        }
        Err(err) => {
          let http_err = HttpError::new(format!("failed to read multipart file: {err}"), Some(HttpErrorCode::NetworkError), None, None, None, None, None).with_cause(err);
          Some((Err(http_err), (None, remaining)))
        }
      }
    });
    let mut part = if let Some(len) = remaining { Self::native_stream_with_length(stream, len) } else { Self::native_stream(stream) };
    if let Some(name) = path.file_name() {
      part = part.file_name(name.to_string_lossy().into_owned());
    }
    Ok(part)
  }

  pub fn file_name(mut self, name: impl Into<String>) -> Self {
    self.file_name = Some(name.into());
    self
  }

  pub fn mime_str(mut self, mime: impl Into<String>) -> Result<Self, HttpError> {
    let mime = mime.into();
    ensure!(!mime.trim().is_empty() && is_valid_http_field_value(&mime), HttpError::config_error("invalid multipart part MIME type"));
    self.mime = Some(mime);
    Ok(self)
  }

  pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Result<Self, HttpError> {
    let (name, value) = (name.into(), value.into());
    ensure!(is_valid_http_token(&name), HttpError::config_error(format!("invalid multipart part header name '{name}'")));
    ensure!(is_valid_http_field_value(&value), HttpError::config_error(format!("invalid multipart part header value for '{name}'")));
    self.headers.push((name, value));
    Ok(self)
  }

  fn effective_mime(&self) -> Option<&str> {
    self.mime.as_deref().or_else(|| self.file_name.as_deref().map(mime_type_for_path))
  }
}

fn part_header_len(boundary: &str, is_first: bool, name: &str, part: &Part) -> usize {
  let prefix = if is_first { 2 + boundary.len() + 2 } else { 4 + boundary.len() + 2 };
  let disp = 38 + escaped_param_len(name) + 1 + part.file_name.as_deref().map_or(0, |f| 12 + escaped_param_len(f) + 1) + 2;
  let ct = part.effective_mime().map_or(0, |m| 14 + m.len() + 2);
  let custom: usize = part.headers.iter().map(|(k, v)| k.len() + 2 + v.len() + 2).sum();
  prefix + disp + ct + custom + 2
}

fn write_part_header(out: &mut Vec<u8>, boundary: &str, is_first: bool, name: &str, part: &Part) {
  if !is_first {
    out.extend_from_slice(b"\r\n");
  }
  out.extend_from_slice(b"--");
  out.extend_from_slice(boundary.as_bytes());
  out.extend_from_slice(b"\r\nContent-Disposition: form-data; name=\"");
  write_escaped_param(out, name);
  out.push(b'"');
  if let Some(fname) = part.file_name.as_deref() {
    out.extend_from_slice(b"; filename=\"");
    write_escaped_param(out, fname);
    out.push(b'"');
  }
  out.extend_from_slice(b"\r\n");
  if let Some(mime) = part.effective_mime() {
    out.extend_from_slice(b"Content-Type: ");
    out.extend_from_slice(mime.as_bytes());
    out.extend_from_slice(b"\r\n");
  }
  for (k, v) in &part.headers {
    out.extend_from_slice(k.as_bytes());
    out.extend_from_slice(b": ");
    out.extend_from_slice(v.as_bytes());
    out.extend_from_slice(b"\r\n");
  }
  out.extend_from_slice(b"\r\n");
}

fn closing_boundary_len(boundary: &str, has_parts: bool) -> usize {
  (if has_parts { 4 } else { 2 }) + boundary.len() + 4
}

fn write_closing_boundary(out: &mut Vec<u8>, boundary: &str, has_parts: bool) {
  if has_parts {
    out.extend_from_slice(b"\r\n");
  }
  out.extend_from_slice(b"--");
  out.extend_from_slice(boundary.as_bytes());
  out.extend_from_slice(b"--\r\n");
}

/// An RFC 7578 `multipart/form-data` form builder.
pub struct Form {
  boundary: String,
  parts: Vec<(String, Part)>,
}

impl fmt::Debug for Form {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Form").field("boundary", &self.boundary).field("parts", &self.parts.len()).finish()
  }
}

impl Default for Form {
  fn default() -> Self {
    Self::new()
  }
}

impl Form {
  pub fn new() -> Self {
    Self { boundary: generate_boundary(), parts: Vec::new() }
  }

  pub fn with_boundary(boundary: impl Into<String>) -> Result<Self, HttpError> {
    let boundary = boundary.into();
    ensure!(is_valid_boundary(&boundary), HttpError::config_error("invalid multipart boundary (must be 1..=70 RFC 2046 ASCII chars)"));
    Ok(Self { boundary, parts: Vec::new() })
  }

  pub fn boundary(&self) -> &str {
    &self.boundary
  }

  pub fn text(self, name: impl Into<String>, value: impl Into<String>) -> Self {
    self.part(name, Part::text(value))
  }

  pub fn part(mut self, name: impl Into<String>, part: Part) -> Self {
    self.parts.push((name.into(), part));
    self
  }

  /// Opens a file from disk asynchronously and attaches it as a named multipart part.
  #[cfg(not(target_arch = "wasm32"))]
  pub async fn file(self, name: impl Into<String>, path: impl AsRef<Path>) -> std::io::Result<Self> {
    let part = Part::file(path).await?;
    Ok(self.part(name, part))
  }

  pub fn into_body(self) -> RequestBody {
    let content_type = if is_valid_http_token(&self.boundary) { format!("multipart/form-data; boundary={}", self.boundary) } else { format!("multipart/form-data; boundary=\"{}\"", self.boundary) };
    if self.parts.iter().all(|(_, p)| p.body.is_buffered()) {
      let mut total = closing_boundary_len(&self.boundary, !self.parts.is_empty());
      for (idx, (name, part)) in self.parts.iter().enumerate() {
        total += part_header_len(&self.boundary, idx == 0, name, part) + part.body.as_slice().map_or(0, <[u8]>::len);
      }
      let mut buf = Vec::with_capacity(total);
      for (idx, (name, part)) in self.parts.iter().enumerate() {
        write_part_header(&mut buf, &self.boundary, idx == 0, name, part);
        if let Some(slice) = part.body.as_slice() {
          buf.extend_from_slice(slice);
        }
      }
      write_closing_boundary(&mut buf, &self.boundary, !self.parts.is_empty());
      return RequestBody::from_owned_with_content_type(buf, content_type);
    }

    let mut total_len: Option<u64> = Some(closing_boundary_len(&self.boundary, !self.parts.is_empty()) as u64);
    for (idx, (name, part)) in self.parts.iter().enumerate() {
      let hdr_len = part_header_len(&self.boundary, idx == 0, name, part) as u64;
      total_len = total_len.and_then(|acc| acc.checked_add(hdr_len)).and_then(|acc| part.body.known_len().and_then(|len| acc.checked_add(len)));
    }
    let stream = MultipartStream { boundary: self.boundary, parts: self.parts.into_iter(), part_idx: 0, state: StreamState::NextPart };
    #[cfg(not(target_arch = "wasm32"))]
    return RequestBody::native_stream_with_length(stream, Some(content_type), total_len);
    #[cfg(target_arch = "wasm32")]
    RequestBody::stream_with_length(stream, Some(content_type), total_len)
  }
}

impl From<Form> for RequestBody {
  fn from(form: Form) -> Self {
    form.into_body()
  }
}

enum StreamState {
  NextPart,
  YieldChunk(StreamChunk),
  Active(BoxChunkStream, Option<u64>),
  Done,
}

struct MultipartStream {
  boundary: String,
  parts: std::vec::IntoIter<(String, Part)>,
  part_idx: usize,
  state: StreamState,
}

impl Stream for MultipartStream {
  type Item = Result<StreamChunk, HttpError>;

  fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
    loop {
      match std::mem::replace(&mut self.state, StreamState::NextPart) {
        StreamState::Done => {
          self.state = StreamState::Done;
          return Poll::Ready(None);
        }
        StreamState::YieldChunk(chunk) => {
          return Poll::Ready(Some(Ok(chunk)));
        }
        StreamState::Active(mut active, remaining) => match active.as_mut().poll_next(cx) {
          Poll::Pending => {
            self.state = StreamState::Active(active, remaining);
            return Poll::Pending;
          }
          Poll::Ready(Some(Ok(chunk))) if chunk.is_empty() => {
            self.state = StreamState::Active(active, remaining);
          }
          Poll::Ready(Some(Ok(chunk))) => {
            let next_remaining = match remaining {
              Some(rem) => match rem.checked_sub(chunk.len() as u64) {
                Some(next) => Some(next),
                None => {
                  self.state = StreamState::Done;
                  return Poll::Ready(Some(Err(HttpError::protocol_error(format!("multipart part stream exceeded declared length (chunk of {} bytes with {} bytes remaining)", chunk.len(), rem)))));
                }
              },
              None => None,
            };
            self.state = StreamState::Active(active, next_remaining);
            return Poll::Ready(Some(Ok(chunk)));
          }
          Poll::Ready(Some(Err(err))) => {
            self.state = StreamState::Done;
            return Poll::Ready(Some(Err(err)));
          }
          Poll::Ready(None) => {
            if let Some(rem) = remaining.filter(|&r| r > 0) {
              self.state = StreamState::Done;
              return Poll::Ready(Some(Err(HttpError::protocol_error(format!("multipart part stream ended early ({rem} declared bytes remaining)")))));
            }
          }
        },
        StreamState::NextPart => {
          let Some((name, part)) = self.parts.next() else {
            let has_parts = self.part_idx > 0;
            let mut closing = Vec::with_capacity(closing_boundary_len(&self.boundary, has_parts));
            write_closing_boundary(&mut closing, &self.boundary, has_parts);
            self.state = StreamState::Done;
            return Poll::Ready(Some(Ok(StreamChunk::from(closing))));
          };
          let is_first = self.part_idx == 0;
          self.part_idx += 1;
          let hdr_len = part_header_len(&self.boundary, is_first, &name, &part);
          let inline_len = part.body.as_slice().filter(|s| s.len() <= INLINE_BUFFERED_PART_MAX).map_or(0, <[u8]>::len);
          let mut hdr = Vec::with_capacity(hdr_len + inline_len);
          write_part_header(&mut hdr, &self.boundary, is_first, &name, &part);
          match part.body {
            PartBody::Buffered(b) if b.len() <= INLINE_BUFFERED_PART_MAX => hdr.extend_from_slice(&b),
            PartBody::Buffered(b) => self.state = StreamState::YieldChunk(b),
            PartBody::Stream(s, len) => self.state = StreamState::Active(s, len),
          }
          return Poll::Ready(Some(Ok(StreamChunk::from(hdr))));
        }
      }
    }
  }
}
