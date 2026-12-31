use crate::{BodyLimit, BoxByteStream, Headers, Res, ServerError};
#[cfg(not(target_arch = "wasm32"))]
use crate::{BoxNativeByteStream, NativeBytes};
use bytes::Bytes;
use cordis_core::lock::lock;
use futures_util::StreamExt;
#[cfg(feature = "json")]
use serde::de::DeserializeOwned;
use std::borrow::Cow;
use std::sync::{Arc, Mutex};

#[cfg(not(target_arch = "wasm32"))]
type BodyBytes = NativeBytes;
#[cfg(target_arch = "wasm32")]
type BodyBytes = Bytes;

#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct ExactLengthStream<S, E = ServerError> {
  stream: Option<S>,
  rem: u64,
  map_err: fn(ServerError) -> E,
  overflow_err: fn() -> E,
  trunc_err: fn() -> E,
}

#[cfg(not(target_arch = "wasm32"))]
impl<S, E> ExactLengthStream<S, E> {
  pub(crate) fn new(stream: S, expected_len: u64, map_err: fn(ServerError) -> E, overflow_err: fn() -> E, trunc_err: fn() -> E) -> Self {
    Self { stream: Some(stream), rem: expected_len, map_err, overflow_err, trunc_err }
  }
}

#[cfg(not(target_arch = "wasm32"))]
impl<S: futures_util::Stream<Item = Res<NativeBytes>> + Unpin, E> futures_util::Stream for ExactLengthStream<S, E> {
  type Item = Result<NativeBytes, E>;

  fn poll_next(self: std::pin::Pin<&mut Self>, cx: &mut std::task::Context<'_>) -> std::task::Poll<Option<Self::Item>> {
    use std::task::Poll;
    let this = self.get_mut();
    let Some(strm) = this.stream.as_mut() else { return Poll::Ready(None) };
    loop {
      match std::pin::Pin::new(&mut *strm).poll_next(cx) {
        Poll::Pending => return Poll::Pending,
        Poll::Ready(Some(Ok(c))) if c.is_empty() => {}
        Poll::Ready(Some(Ok(c))) => {
          return match this.rem.checked_sub(c.len() as u64) {
            Some(next_rem) => {
              this.rem = next_rem;
              if next_rem == 0 {
                this.stream = None;
              }
              Poll::Ready(Some(Ok(c)))
            }
            None => {
              (this.stream, this.rem) = (None, 0);
              Poll::Ready(Some(Err((this.overflow_err)())))
            }
          };
        }
        Poll::Ready(Some(Err(e))) => {
          (this.stream, this.rem) = (None, 0);
          return Poll::Ready(Some(Err((this.map_err)(e))));
        }
        Poll::Ready(None) => {
          this.stream = None;
          let rem = std::mem::take(&mut this.rem);
          return Poll::Ready((rem > 0).then(|| Err((this.trunc_err)())));
        }
      }
    }
  }
}

pub enum FinalizedBody {
  Empty,
  Head {
    content_length: Option<u64>,
  },
  Bytes(BodyBytes),
  Stream {
    stream: BoxByteStream,
    content_length: Option<u64>,
  },
  #[cfg(not(target_arch = "wasm32"))]
  NativeStream {
    stream: BoxNativeByteStream,
    content_length: Option<u64>,
  },
}

async fn collect_limited_stream<B: AsRef<[u8]>>(
  mut s: std::pin::Pin<Box<dyn futures_util::Stream<Item = Res<B>> + Send>>, content_length: Option<u64>, max: Option<usize>, too_large: impl Fn(usize) -> ServerError,
) -> Res<Bytes> {
  if let Some(m) = max {
    ensure!(content_length.is_none_or(|cl| cl <= m as u64), too_large(m));
  }
  let mut out = bytes::BytesMut::new();
  while let Some(chunk) = s.next().await.transpose()? {
    let chunk = chunk.as_ref();
    let total = out.len().checked_add(chunk.len()).ok_or_else(|| ServerError::payload_too_large("response body size overflow").with_code("PAYLOAD_TOO_LARGE"))?;
    if let Some(m) = max {
      ensure!(total <= m, too_large(m));
    }
    out.extend_from_slice(chunk);
  }
  Ok(out.freeze())
}

impl FinalizedBody {
  pub(super) fn from_bytes(b: Bytes) -> Self {
    if b.is_empty() {
      Self::Empty
    } else {
      #[cfg(not(target_arch = "wasm32"))]
      return Self::Bytes(cordis_http::bytes_to_native(b));
      #[cfg(target_arch = "wasm32")]
      Self::Bytes(b)
    }
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn from_native_bytes(b: NativeBytes) -> Self {
    if b.is_empty() { Self::Empty } else { Self::Bytes(b) }
  }

  pub(super) fn from_vec(b: Vec<u8>) -> Self {
    if b.is_empty() { Self::Empty } else { Self::Bytes(BodyBytes::from(b)) }
  }

  pub(crate) fn from_static(b: &'static [u8]) -> Self {
    if b.is_empty() { Self::Empty } else { Self::Bytes(BodyBytes::from_static(b)) }
  }

  pub fn as_bytes(&self) -> Option<&[u8]> {
    match self {
      Self::Empty | Self::Head { .. } => Some(&[]),
      Self::Bytes(b) => Some(b.as_ref()),
      Self::Stream { .. } => None,
      #[cfg(not(target_arch = "wasm32"))]
      Self::NativeStream { .. } => None,
    }
  }

  pub fn into_stream(self) -> Option<BoxByteStream> {
    match self {
      Self::Stream { stream, .. } => Some(stream),
      #[cfg(not(target_arch = "wasm32"))]
      Self::NativeStream { stream, .. } => Some(Box::pin(stream.map(|r| r.map(cordis_http::native_to_bytes)))),
      _ => None,
    }
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn into_native_stream(self) -> Option<BoxNativeByteStream> {
    match self {
      Self::NativeStream { stream, .. } => Some(stream),
      Self::Stream { stream, .. } => Some(Box::pin(stream.map(|r| r.map(cordis_http::bytes_to_native)))),
      _ => None,
    }
  }

  pub async fn into_bytes(self) -> Res<Bytes> {
    self.into_bytes_with_limit(BodyLimit::default()).await
  }

  pub async fn into_text(self) -> Res<String> {
    self.into_text_with_limit(BodyLimit::default()).await
  }

  pub async fn into_text_with_limit(self, limit: BodyLimit) -> Res<String> {
    String::from_utf8(self.into_bytes_with_limit(limit).await?.to_vec()).map_err(|e| ServerError::internal(format!("invalid UTF-8 response body: {e}")))
  }

  #[cfg(feature = "json")]
  pub async fn into_json<T: DeserializeOwned>(self) -> Res<T> {
    self.into_json_with_limit(BodyLimit::default()).await
  }

  #[cfg(feature = "json")]
  pub async fn into_json_with_limit<T: DeserializeOwned>(self, limit: BodyLimit) -> Res<T> {
    serde_json::from_slice(&self.into_bytes_with_limit(limit).await?).map_err(|e| ServerError::internal(format!("invalid JSON response body: {e}")))
  }

  pub async fn into_bytes_with_limit(self, limit: BodyLimit) -> Res<Bytes> {
    let max = limit.as_option();
    let too_large = |m: usize| ServerError::payload_too_large(format!("response body exceeds limit of {m} bytes")).with_code("PAYLOAD_TOO_LARGE");
    match self {
      Self::Empty | Self::Head { .. } => Ok(Bytes::new()),
      Self::Bytes(b) => max.filter(|&m| b.len() > m).map_or_else(
        || {
          #[cfg(not(target_arch = "wasm32"))]
          return Ok(cordis_http::native_to_bytes(b));
          #[cfg(target_arch = "wasm32")]
          Ok(b)
        },
        |m| Err(too_large(m)),
      ),
      Self::Stream { stream, content_length } => collect_limited_stream(stream, content_length, max, too_large).await,
      #[cfg(not(target_arch = "wasm32"))]
      Self::NativeStream { stream, content_length } => collect_limited_stream(stream, content_length, max, too_large).await,
    }
  }
}

fn is_forbidden_trailer_name(name: &str) -> bool {
  const FORBIDDEN: &[&str] = &[
    "te", "age", "date", "host", "vary", "range", "cookie", "expect", "pragma", "expires", "trailer", "upgrade", "warning", "if-match", "if-range", "location", "connection", "keep-alive",
    "set-cookie", "retry-after", "content-type", "max-forwards", "authorization", "cache-control", "content-range", "if-none-match", "content-length", "content-encoding", "proxy-connection",
    "www-authenticate", "if-modified-since", "transfer-encoding", "proxy-authenticate", "if-unmodified-since", "proxy-authorization",
  ];
  (2..=19).contains(&name.len()) && FORBIDDEN.iter().any(|s| s.len() == name.len() && name.eq_ignore_ascii_case(s))
}

fn filter_valid_trailers(mut trailers: Headers) -> Option<Headers> {
  trailers.retain_keys(|k| cordis_http::is_valid_http_token(k) && !is_forbidden_trailer_name(k));
  if trailers.iter().any(|(_, v)| !cordis_http::is_valid_http_field_value(v)) {
    let mut clean = Headers::new();
    trailers.iter().filter(|(_, v)| cordis_http::is_valid_http_field_value(v)).for_each(|(k, v)| clean.append_str(k, v));
    trailers = clean;
  }
  (!trailers.is_empty()).then_some(trailers)
}

#[derive(Clone, Default)]
pub struct ResponseTrailers {
  inner: Arc<Mutex<Option<Headers>>>,
}

impl ResponseTrailers {
  pub fn new() -> Self {
    Self::default()
  }

  pub fn set(&self, trailers: Headers) {
    *lock(&self.inner) = filter_valid_trailers(trailers);
  }

  pub fn get(&self) -> Option<Headers> {
    lock(&self.inner).clone()
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn with_headers<R>(&self, f: impl FnOnce(Option<&Headers>) -> R) -> R {
    f(lock(&self.inner).as_ref())
  }
}

#[derive(Debug, Clone)]
pub struct ResponseInfo {
  status: u16,
  latency: std::time::Duration,
  request_id: Option<Arc<str>>,
  matched_route: Option<Arc<str>>,
  path: Arc<str>,
  headers: Arc<Headers>,
}

impl ResponseInfo {
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn new(status: u16, latency: std::time::Duration, request_id: Option<Arc<str>>, matched_route: Option<Arc<str>>, path: Arc<str>, headers: Arc<Headers>) -> Self {
    Self { status, latency, request_id, matched_route, path, headers }
  }

  #[inline]
  pub fn status(&self) -> u16 {
    self.status
  }

  #[cfg(not(target_arch = "wasm32"))]
  #[inline]
  pub fn status_code(&self) -> ntex::http::StatusCode {
    ntex::http::StatusCode::from_u16(self.status).unwrap_or(ntex::http::StatusCode::INTERNAL_SERVER_ERROR)
  }

  #[inline]
  pub fn latency(&self) -> std::time::Duration {
    self.latency
  }

  #[inline]
  pub fn request_id(&self) -> Option<&str> {
    self.request_id.as_deref()
  }

  #[inline]
  pub fn matched_route(&self) -> Option<&str> {
    self.matched_route.as_deref()
  }

  #[inline]
  pub fn path(&self) -> &str {
    &self.path
  }

  #[inline]
  pub fn headers(&self) -> &Headers {
    &self.headers
  }

  #[inline]
  pub fn header(&self, name: &str) -> Option<Cow<'_, str>> {
    self.headers.get_joined(name)
  }
}

#[derive(Debug, Clone, Copy)]
pub struct ResponseRef<'a> {
  status: u16,
  latency: std::time::Duration,
  request_id: Option<&'a str>,
  matched_route: Option<&'a str>,
  path: &'a str,
  headers: &'a Headers,
}

impl<'a> ResponseRef<'a> {
  #[cfg(not(target_arch = "wasm32"))]
  #[inline]
  pub(crate) fn new(status: u16, latency: std::time::Duration, request_id: Option<&'a str>, matched_route: Option<&'a str>, path: &'a str, headers: &'a Headers) -> Self {
    Self { status, latency, request_id, matched_route, path, headers }
  }

  #[inline]
  pub fn status(&self) -> u16 {
    self.status
  }

  #[cfg(not(target_arch = "wasm32"))]
  #[inline]
  pub fn status_code(&self) -> ntex::http::StatusCode {
    ntex::http::StatusCode::from_u16(self.status).unwrap_or(ntex::http::StatusCode::INTERNAL_SERVER_ERROR)
  }

  #[inline]
  pub fn latency(&self) -> std::time::Duration {
    self.latency
  }

  #[inline]
  pub fn request_id(&self) -> Option<&'a str> {
    self.request_id
  }

  #[inline]
  pub fn matched_route(&self) -> Option<&'a str> {
    self.matched_route
  }

  #[inline]
  pub fn path(&self) -> &'a str {
    self.path
  }

  #[inline]
  pub fn headers(&self) -> &'a Headers {
    self.headers
  }

  #[inline]
  pub fn header(&self, name: &str) -> Option<Cow<'a, str>> {
    self.headers.get_joined(name)
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn to_owned_info(&self) -> ResponseInfo {
    ResponseInfo::new(self.status, self.latency, self.request_id.map(Arc::<str>::from), self.matched_route.map(Arc::<str>::from), Arc::<str>::from(self.path), Arc::new(self.headers.clone()))
  }
}
