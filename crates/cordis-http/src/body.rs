use crate::error::HttpError;
use crate::headers::HttpHeaders;
use crate::url::{from_postcard_bytes, to_postcard_bytes};
use bytes::Bytes;
use futures_util::stream::{self, Stream, StreamExt};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::fmt;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

#[cfg(not(target_arch = "wasm32"))]
pub fn bytes_to_native(data: Bytes) -> ntex::util::Bytes {
  if data.is_empty() { ntex::util::Bytes::new() } else { ntex::util::Bytes::copy_from_slice(&data) }
}
#[cfg(not(target_arch = "wasm32"))]
pub fn native_to_bytes(b: ntex::util::Bytes) -> Bytes {
  if b.is_empty() { Bytes::new() } else { Bytes::from_owner(b) }
}
#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
pub struct NativeBytesWriter(pub ntex::util::BytesMut);
#[cfg(not(target_arch = "wasm32"))]
impl std::io::Write for NativeBytesWriter {
  fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
    self.0.extend_from_slice(buf);
    Ok(buf.len())
  }
  fn flush(&mut self) -> std::io::Result<()> {
    Ok(())
  }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum HttpVersion {
  Http09,
  Http10,
  Http11,
  Http2,
  Http3,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum CompressionEncoding {
  Zstd,
  Br,
  Gzip,
  Deflate,
}
impl CompressionEncoding {
  pub const fn as_str(self) -> &'static str {
    match self {
      Self::Zstd => "zstd",
      Self::Br => "br",
      Self::Gzip => "gzip",
      Self::Deflate => "deflate",
    }
  }
  pub fn parse(t: &str) -> Option<Self> {
    match t.as_bytes() {
      b if b.eq_ignore_ascii_case(b"zstd") => Some(Self::Zstd),
      b if b.eq_ignore_ascii_case(b"br") => Some(Self::Br),
      b if b.eq_ignore_ascii_case(b"gzip") || b.eq_ignore_ascii_case(b"x-gzip") => Some(Self::Gzip),
      b if b.eq_ignore_ascii_case(b"deflate") => Some(Self::Deflate),
      _ => None,
    }
  }
}
pub type BoxByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, HttpError>> + Send>>;
#[cfg(not(target_arch = "wasm32"))]
pub type BoxNativeByteStream = Pin<Box<dyn Stream<Item = Result<ntex::util::Bytes, HttpError>> + Send>>;
#[cfg(feature = "json")]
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
  #[cfg(not(target_arch = "wasm32"))]
  NativeBytes {
    data: ntex::util::Bytes,
    content_type: Option<String>,
  },
  Stream {
    stream: Arc<Mutex<Option<BoxByteStream>>>,
    content_type: Option<String>,
    content_length: Option<u64>,
  },
  #[cfg(not(target_arch = "wasm32"))]
  NativeStream {
    stream: Arc<Mutex<Option<BoxNativeByteStream>>>,
    content_type: Option<String>,
    content_length: Option<u64>,
  },
}
impl fmt::Debug for RequestBody {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Empty => f.write_str("RequestBody::Empty"),
      Self::Bytes { data, content_type } => write!(f, "RequestBody::Bytes({}B, ct={content_type:?})", data.len()),
      #[cfg(not(target_arch = "wasm32"))]
      Self::NativeBytes { data, content_type } => write!(f, "RequestBody::NativeBytes({}B, ct={content_type:?})", data.len()),
      Self::Stream { content_type, content_length, .. } => write!(f, "RequestBody::Stream(ct={content_type:?}, len={content_length:?})"),
      #[cfg(not(target_arch = "wasm32"))]
      Self::NativeStream { content_type, content_length, .. } => write!(f, "RequestBody::NativeStream(ct={content_type:?}, len={content_length:?})"),
    }
  }
}
macro_rules! req_body_from {
  ($($(#[$m:meta])* $t:ty => |$v:ident| $e:expr),* $(,)?) => { $($(#[$m])* impl From<$t> for RequestBody { fn from($v: $t) -> Self { $e } })* };
}
req_body_from!(
  String => |v| Self::text(v),
  Bytes => |v| Self::bytes(v),
  #[cfg(not(target_arch = "wasm32"))] &str => |v| Self::native_bytes_with_content_type(ntex::util::Bytes::copy_from_slice(v.as_bytes()), "text/plain; charset=utf-8"),
  #[cfg(target_arch = "wasm32")] &str => |v| Self::text(v),
  #[cfg(not(target_arch = "wasm32"))] Vec<u8> => |v| Self::native_bytes(ntex::util::Bytes::from(v)),
  #[cfg(target_arch = "wasm32")] Vec<u8> => |v| Self::bytes(v),
  #[cfg(not(target_arch = "wasm32"))] ntex::util::Bytes => |v| Self::native_bytes(v),
);
macro_rules! req_body_variants {
  (bytes: [$($(#[$m:meta])* $v:ident ($ty:ty): $f:ident, $fct:ident),*]; streams: [$($(#[$sm:meta])* $sv:ident ($sty:ty, $box:ty): $sf:ident, $sfl:ident, $stake:ident),*]) => {
    $($(#[$m])* pub fn $f(data: impl Into<$ty>) -> Self { Self::$v { data: data.into(), content_type: None } }
      $(#[$m])* pub fn $fct(data: impl Into<$ty>, ct: impl Into<String>) -> Self { Self::$v { data: data.into(), content_type: Some(ct.into()) } })*
    $($(#[$sm])* pub fn $sf<S: Stream<Item = Result<$sty, HttpError>> + Send + 'static>(s: S, ct: Option<String>) -> Self { Self::$sfl(s, ct, None) }
      $(#[$sm])* pub fn $sfl<S: Stream<Item = Result<$sty, HttpError>> + Send + 'static>(s: S, content_type: Option<String>, content_length: Option<u64>) -> Self { Self::$sv { stream: Arc::new(Mutex::new(Some(Box::pin(s)))), content_type, content_length } }
      $(#[$sm])* pub fn $stake(&self) -> Option<$box> { match self { Self::$sv { stream, .. } => stream.lock().ok().and_then(|mut g| g.take()), _ => None } })*
  };
}
impl RequestBody {
  req_body_variants!(
    bytes: [
      Bytes (Bytes): bytes, bytes_with_content_type,
      #[cfg(not(target_arch = "wasm32"))] NativeBytes (ntex::util::Bytes): native_bytes, native_bytes_with_content_type
    ];
    streams: [
      Stream (Bytes, BoxByteStream): stream, stream_with_length, take_stream,
      #[cfg(not(target_arch = "wasm32"))] NativeStream (ntex::util::Bytes, BoxNativeByteStream): native_stream, native_stream_with_length, take_native_stream
    ]
  );
  pub fn empty() -> Self {
    Self::Empty
  }
  pub fn text(s: impl Into<String>) -> Self {
    Self::encoded_bytes(s.into().into_bytes(), "text/plain; charset=utf-8")
  }
  pub fn is_empty(&self) -> bool {
    matches!(self, Self::Empty)
  }
  pub fn is_replayable(&self) -> bool {
    self.as_bytes().is_some()
  }
  pub fn try_clone_replayable(&self) -> Option<Self> {
    self.is_replayable().then(|| self.clone())
  }
  pub fn content_length(&self) -> Option<u64> {
    self.as_bytes().map(|b| b.len() as u64).or_else(|| self.stream_content_length())
  }
  pub fn postcard<T: Serialize + ?Sized>(v: &T) -> Result<Self, HttpError> {
    Ok(Self::encoded_bytes(to_postcard_bytes(v).map_err(|e| HttpError::config_error(e.message()))?, "application/x-postcard"))
  }
  pub fn form<T: Serialize + ?Sized>(v: &T) -> Result<Self, HttpError> {
    Ok(Self::encoded_bytes(serde_urlencoded::to_string(v).map_err(|e| HttpError::config_error(format!("form encode: {e}")))?.into_bytes(), "application/x-www-form-urlencoded"))
  }
  fn encoded_bytes(b: Vec<u8>, ct: &'static str) -> Self {
    #[cfg(not(target_arch = "wasm32"))]
    return Self::native_bytes_with_content_type(ntex::util::Bytes::from(b), ct);
    #[cfg(target_arch = "wasm32")]
    Self::bytes_with_content_type(b, ct)
  }
  pub fn as_bytes(&self) -> Option<&[u8]> {
    match self {
      Self::Empty => Some(&[]),
      Self::Bytes { data, .. } => Some(data.as_ref()),
      #[cfg(not(target_arch = "wasm32"))]
      Self::NativeBytes { data, .. } => Some(data.as_ref()),
      _ => None,
    }
  }
  pub fn default_content_type(&self) -> Option<&str> {
    match self {
      Self::Empty => None,
      Self::Bytes { content_type, .. } | Self::Stream { content_type, .. } => content_type.as_deref(),
      #[cfg(not(target_arch = "wasm32"))]
      Self::NativeBytes { content_type, .. } | Self::NativeStream { content_type, .. } => content_type.as_deref(),
    }
  }
  pub(crate) fn stream_content_length(&self) -> Option<u64> {
    match self {
      Self::Stream { content_length, .. } => *content_length,
      #[cfg(not(target_arch = "wasm32"))]
      Self::NativeStream { content_length, .. } => *content_length,
      _ => None,
    }
  }
  pub fn form_pairs<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(pairs: I) -> Self {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    ser.extend_pairs(pairs);
    Self::encoded_bytes(ser.finish().into_bytes(), "application/x-www-form-urlencoded")
  }
  #[cfg(feature = "json")]
  pub fn json<T: Serialize + ?Sized>(v: &T) -> Result<Self, HttpError> {
    #[cfg(not(target_arch = "wasm32"))]
    {
      let mut w = NativeBytesWriter(ntex::util::BytesMut::with_capacity(128));
      serde_json::to_writer(&mut w, v).map_err(|e| HttpError::config_error(format!("JSON encode: {e}")))?;
      Ok(Self::native_bytes_with_content_type(w.0.freeze(), "application/json"))
    }
    #[cfg(target_arch = "wasm32")]
    Ok(Self::bytes_with_content_type(serde_json::to_vec(v).map_err(|e| HttpError::config_error(format!("JSON encode: {e}")))?, "application/json"))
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
  ReadyStream(BoxByteStream),
}
struct ResponseBodyState {
  slot: Mutex<Option<BodyInner>>,
  cancelled: AtomicBool,
}

#[derive(Clone)]
pub struct ResponseBody {
  state: Arc<ResponseBodyState>,
  max_body_bytes: Option<usize>,
  declared_len: Option<u64>,
  #[cfg(not(target_arch = "wasm32"))]
  is_streaming: bool,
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
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn is_streaming(&self) -> bool {
    self.is_streaming
  }
  pub fn from_stream<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(s: S) -> Self {
    Self::wrap(BodyInner::Stream(Box::pin(s)))
  }
  pub fn empty() -> Self {
    Self::wrap(BodyInner::Empty)
  }
  pub fn from_bytes(bytes: impl Into<Bytes>) -> Self {
    let b = bytes.into();
    let len = b.len() as u64;
    Self { declared_len: Some(len), ..Self::wrap(if b.is_empty() { BodyInner::Empty } else { BodyInner::Buffered(b) }) }
  }
  pub fn with_max_body_bytes(mut self, max: Option<usize>) -> Self {
    self.max_body_bytes = max;
    self
  }
  pub fn set_max_body_bytes(&mut self, max: Option<usize>) {
    self.max_body_bytes = max
  }
  pub fn set_declared_content_length(&mut self, len: Option<u64>) {
    self.declared_len = len
  }
  pub fn content_length(&self) -> Option<u64> {
    self.declared_len
  }
  pub fn max_body_bytes(&self) -> Option<usize> {
    self.max_body_bytes
  }
  pub fn cancel(&self) {
    self.state.cancelled.store(true, Ordering::Release);
    drop(self.state.slot.lock().ok().and_then(|mut s| s.take()));
  }
  fn check_declared_len(&self) -> Result<(), HttpError> {
    if let (Some(max), Some(decl)) = (self.max_body_bytes, self.declared_len)
      && decl > max as u64
    {
      self.cancel();
      return Err(HttpError::decode_error(format!("response Content-Length ({decl}) exceeds max_body_bytes ({max})")));
    }
    Ok(())
  }
  fn wrap(inner: BodyInner) -> Self {
    #[cfg(not(target_arch = "wasm32"))]
    let is_streaming = matches!(inner, BodyInner::Stream(_) | BodyInner::ReadyStream(_));
    Self {
      state: Arc::new(ResponseBodyState { slot: Mutex::new(Some(inner)), cancelled: AtomicBool::new(false) }),
      max_body_bytes: None,
      declared_len: None,
      #[cfg(not(target_arch = "wasm32"))]
      is_streaming,
    }
  }
  #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
  pub(crate) fn take_buffered(&self) -> Option<Bytes> {
    bail_if!(self.state.cancelled.load(Ordering::Acquire), None);
    let mut slot = self.state.slot.lock().ok()?;
    match slot.take() {
      Some(BodyInner::Buffered(b)) => Some(b),
      Some(BodyInner::Empty) => Some(Bytes::new()),
      other => (*slot = other, None).1,
    }
  }
  pub fn into_stream(&self) -> BoxByteStream {
    bail_if!(self.state.cancelled.load(Ordering::Acquire), Box::pin(stream::empty()));
    if let Err(err) = self.check_declared_len() {
      return Box::pin(stream::once(async move { Err(err) }));
    }
    let (max, state) = (self.max_body_bytes, Arc::clone(&self.state));
    let cancel_err = |st: &ResponseBodyState, e: HttpError| {
      st.cancelled.store(true, Ordering::Release);
      Err(e)
    };
    match self.state.slot.lock().ok().and_then(|mut s| s.take()) {
      None | Some(BodyInner::Empty) => Box::pin(stream::empty()),
      Some(BodyInner::ReadyStream(s)) => s,
      Some(BodyInner::Buffered(c)) => {
        Box::pin(stream::once(async move { if max.is_some_and(|m| c.len() > m) { cancel_err(&state, HttpError::decode_error("response body exceeded max_body_bytes")) } else { Ok(c) } }))
      }
      Some(BodyInner::Stream(inner)) => Box::pin(stream::unfold(Some((inner, state, 0usize)), move |st| async move {
        let (mut s, state, mut seen) = st?;
        bail_if!(state.cancelled.load(Ordering::Acquire), None);
        match s.next().await? {
          Ok(chunk) => {
            seen = seen.saturating_add(chunk.len());
            if max.is_some_and(|m| seen > m) { Some((cancel_err(&state, HttpError::decode_error("response body exceeded max_body_bytes")), None)) } else { Some((Ok(chunk), Some((s, state, seen)))) }
          }
          Err(e) => Some((cancel_err(&state, e), None)),
        }
      })),
    }
  }
  pub async fn chunk(&mut self) -> Result<Option<Bytes>, HttpError> {
    self.check_declared_len()?;
    bail_if!(self.state.cancelled.load(Ordering::Acquire), Ok(None));
    let mut stream = self.into_stream();
    let res = stream.next().await.transpose()?;
    if res.is_some()
      && !self.state.cancelled.load(Ordering::Acquire)
      && let Ok(mut s) = self.state.slot.lock()
      && !self.state.cancelled.load(Ordering::Acquire)
    {
      *s = Some(BodyInner::ReadyStream(stream));
    }
    Ok(res)
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn wrap_deadline(&self, dl: tokio::time::Instant, ms: u64, method: String, url: String) {
    if let Ok(mut slot) = self.state.slot.lock() {
      let (s, ready) = match slot.take() {
        Some(BodyInner::Stream(s)) => (s, false),
        Some(BodyInner::ReadyStream(s)) => (s, true),
        other => return *slot = other,
      };
      let timed: BoxByteStream = Box::pin(stream::unfold(Some((s, Box::pin(tokio::time::sleep_until(dl)), method, url)), move |state| async move {
        let (mut s, mut sleep, m, u) = state?;
        let next = s.next();
        futures_util::pin_mut!(next);
        match futures_util::future::select(next, sleep.as_mut()).await {
          futures_util::future::Either::Left((Some(item), _)) => Some((item, Some((s, sleep, m, u)))),
          futures_util::future::Either::Left((None, _)) => None,
          futures_util::future::Either::Right(_) => Some((Err(HttpError::timeout(&m, &u, ms)), None)),
        }
      }));
      *slot = Some(if ready { BodyInner::ReadyStream(timed) } else { BodyInner::Stream(timed) });
    }
  }
  pub async fn bytes(&self) -> Result<Bytes, HttpError> {
    self.check_declared_len()?;
    if let Ok(mut slot) = self.state.slot.lock() {
      match slot.take() {
        None | Some(BodyInner::Empty) => return Ok(Bytes::new()),
        Some(BodyInner::Buffered(c)) => return if self.max_body_bytes.is_some_and(|m| c.len() > m) { Err(HttpError::decode_error("response body exceeded max_body_bytes")) } else { Ok(c) },
        other => *slot = other,
      }
    }
    let mut s = self.into_stream();
    let Some(first) = s.next().await.transpose()? else { return Ok(Bytes::new()) };
    let Some(second) = s.next().await.transpose()? else { return Ok(first) };
    let cap =
      self.declared_len.and_then(|d| usize::try_from(d).ok()).map(|d| d.min(self.max_body_bytes.unwrap_or(usize::MAX)).min(4 * 1024 * 1024)).unwrap_or(0).max(first.len().saturating_add(second.len()));
    let mut buf = bytes::BytesMut::with_capacity(cap);
    buf.extend_from_slice(&first);
    buf.extend_from_slice(&second);
    while let Some(c) = s.next().await {
      buf.extend_from_slice(&c?);
    }
    Ok(buf.freeze())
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
  version: Option<HttpVersion>,
  remote_addr: Option<SocketAddr>,
}
macro_rules! resp_accessors {
  (opt: [$($wf:ident => $f:ident : $t:ty),*]; preds: [$($pf:ident => $lo:literal .. $hi:literal),*]; field: [$($gf:ident -> $gt:ty),*]; body_fwd: [$($bf:ident -> $bt:ty : $bm:ident),*]) => {
    $(pub fn $wf(mut self, v: $t) -> Self { self.$f = Some(v); self })*
    $(pub fn $pf(&self) -> bool { ($lo..$hi).contains(&self.status) })*
    $(pub fn $gf(&self) -> $gt { self.$gf })*
    $(pub fn $bf(&self) -> $bt { self.body.$bm() })*
  };
}
impl HttpResponse {
  resp_accessors!(
    opt: [with_meta => meta: HttpRequestMeta, with_version => version: HttpVersion, with_remote_addr => remote_addr: SocketAddr];
    preds: [is_informational => 100..200, is_success => 200..300, is_redirection => 300..400, is_client_error => 400..500, is_server_error => 500..600];
    field: [version -> Option<HttpVersion>, remote_addr -> Option<SocketAddr>];
    body_fwd: [content_length -> Option<u64>: content_length, stream -> BoxByteStream: into_stream, cancel -> (): cancel]
  );
  fn with_body(status: u16, status_text: impl Into<String>, body: ResponseBody) -> Self {
    Self { status, status_text: status_text.into(), headers: HttpHeaders::new(), url: String::new(), body, meta: None, version: None, remote_addr: None }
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
  pub fn with_headers(mut self, h: HttpHeaders) -> Self {
    self.headers = h;
    self
  }
  pub fn with_header(mut self, k: impl AsRef<str>, v: impl Into<String>) -> Self {
    self.headers.append(k, v);
    self
  }
  pub fn with_url(mut self, u: impl Into<String>) -> Self {
    self.url = u.into();
    self
  }
  pub fn error_for_status(self) -> Result<Self, HttpError> {
    bail_if!(self.is_success(), Ok(self));
    let (m, u, st, txt) =
      self.meta.as_ref().map_or(("GET".to_owned(), self.url.clone(), self.status, self.status_text.clone()), |x| (x.method.clone(), x.url.clone(), self.status, self.status_text.clone()));
    Err(HttpError::status_error(m, &u, st, &txt, Some(self)))
  }
  pub fn error_for_status_ref(&self) -> Result<&Self, HttpError> {
    bail_if!(self.is_success(), Ok(self));
    let (m, u) = self.meta.as_ref().map_or(("GET", self.url.as_str()), |x| (x.method.as_str(), x.url.as_str()));
    Err(HttpError::status_error(m, u, self.status, &self.status_text, None))
  }
  pub async fn chunk(&mut self) -> Result<Option<Bytes>, HttpError> {
    self.body.chunk().await
  }
  pub async fn bytes(&self) -> Result<Bytes, HttpError> {
    self.body.bytes().await
  }
  #[cfg(feature = "json")]
  pub async fn json<T: DeserializeOwned>(&self) -> Result<T, HttpError> {
    decode_json_bytes(&self.bytes().await?)
  }
  pub async fn postcard<T: DeserializeOwned>(&self) -> Result<T, HttpError> {
    from_postcard_bytes(&self.bytes().await?)
  }
  pub async fn text(&self) -> Result<String, HttpError> {
    Ok(String::from_utf8(self.bytes().await?.into()).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
  }
  #[cfg(feature = "json")]
  pub async fn json_bytes(&self) -> Result<Bytes, HttpError> {
    let b = self.bytes().await?;
    let _: serde::de::IgnoredAny = decode_json_bytes(&b)?;
    Ok(b)
  }
}

#[derive(Default)]
pub enum ChunkBatch<B> {
  #[default]
  Empty,
  Single(B),
  Multi(Vec<u8>),
}
impl<B: AsRef<[u8]>> ChunkBatch<B> {
  pub fn len(&self) -> usize {
    self.as_slice().len()
  }
  pub fn is_empty(&self) -> bool {
    self.len() == 0
  }
  pub fn as_slice(&self) -> &[u8] {
    match self {
      Self::Empty => &[],
      Self::Single(b) => b.as_ref(),
      Self::Multi(v) => v.as_slice(),
    }
  }
  #[inline]
  pub fn push(&mut self, chunk: B) {
    bail_if!(chunk.as_ref().is_empty());
    match self {
      Self::Empty => *self = Self::Single(chunk),
      Self::Single(first) => {
        let (f, c) = (first.as_ref(), chunk.as_ref());
        let mut v = Vec::with_capacity(f.len().saturating_add(c.len()));
        v.extend_from_slice(f);
        v.extend_from_slice(c);
        *self = Self::Multi(v);
      }
      Self::Multi(v) => v.extend_from_slice(chunk.as_ref()),
    }
  }
  #[inline]
  pub fn into_option(self) -> Option<B>
  where
    B: From<Vec<u8>>,
  {
    match self {
      Self::Empty => None,
      Self::Single(b) => Some(b),
      Self::Multi(v) => Some(B::from(v)),
    }
  }
}
#[inline]
pub fn iter_content_encoding_tokens<'a>(values: impl Iterator<Item = &'a str>) -> impl Iterator<Item = &'a str> {
  values.flat_map(|v| v.split(',')).map(|s| s.trim_matches([' ', '\t'])).filter(|t| !t.is_empty() && !t.eq_ignore_ascii_case("identity"))
}
pub(crate) fn maybe_decompress_response(resp: HttpResponse, max_body: Option<usize>, max_ratio: Option<usize>) -> Result<HttpResponse, HttpError> {
  #[cfg(target_arch = "wasm32")]
  {
    let _ = (max_body, max_ratio);
    Ok(resp)
  }
  #[cfg(not(target_arch = "wasm32"))]
  {
    bail_if!(resp.headers.is_empty() || matches!(resp.status, 100..=199 | 204 | 304) || resp.meta.as_ref().is_some_and(|m| m.method.eq_ignore_ascii_case("HEAD")), Ok(resp));
    let Some(ce) = resp.headers.get_ntex_joined(&ntex::http::header::CONTENT_ENCODING) else { return Ok(resp) };
    bail_if!(resp.headers.get_ntex_first(&ntex::http::header::CONTENT_LENGTH).is_some_and(|v| v.trim() == "0") && !resp.headers.contains_ntex(&ntex::http::header::TRANSFER_ENCODING), Ok(resp));
    let (mut encs, mut enc_len, mut unknown) = ([CompressionEncoding::Gzip; 4], 0usize, false);
    for tok in iter_content_encoding_tokens(std::iter::once(ce.as_ref())) {
      let Some(enc) = CompressionEncoding::parse(tok) else {
        unknown = true;
        break;
      };
      if enc_len < encs.len() {
        encs[enc_len] = enc;
      }
      enc_len += 1;
    }
    drop(ce);
    bail_if!(unknown || enc_len == 0, Ok(resp));
    if enc_len > encs.len() {
      return (resp.cancel(), Err(HttpError::decode_error("too many stacked content-encoding layers"))).1;
    }
    #[cfg(not(feature = "compression"))]
    {
      let _ = (max_body, max_ratio);
      let ce_owned = resp.headers.get_ntex_joined(&ntex::http::header::CONTENT_ENCODING).map_or_else(String::new, std::borrow::Cow::into_owned);
      resp.cancel();
      Err(HttpError::decode_error(format!("compressed response ('{ce_owned}') requires the `compression` feature")))
    }
    #[cfg(feature = "compression")]
    crate::codec::wrap_response(resp, &encs[..enc_len], max_body, max_ratio)
  }
}
