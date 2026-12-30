use crate::{error::HttpError, headers::HttpHeaders, url::from_postcard_bytes, url::to_postcard_bytes};
use bytes::Bytes;
use futures_util::stream::{self, Stream, StreamExt};
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::{borrow::Cow, fmt, future::Future, net::SocketAddr, pin::Pin, sync::Arc, sync::Mutex, sync::atomic::AtomicBool, sync::atomic::Ordering};
#[cfg(not(target_arch = "wasm32"))]
#[inline]
pub fn bytes_to_native(data: Bytes) -> ntex::util::Bytes {
  if data.is_empty() {
    return ntex::util::Bytes::new();
  }
  match data.try_into_mut() {
    Ok(bm) => ntex::util::Bytes::from(Vec::from(bm)),
    Err(shared) => ntex::util::Bytes::copy_from_slice(&shared),
  }
}
#[cfg(not(target_arch = "wasm32"))]
#[inline]
pub fn native_to_bytes(b: ntex::util::Bytes) -> Bytes {
  if b.is_empty() { Bytes::new() } else { Bytes::from_owner(b) }
}
#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
pub struct NativeBytesWriter(pub ntex::util::BytesMut);
#[cfg(not(target_arch = "wasm32"))]
impl std::io::Write for NativeBytesWriter {
  fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
    (self.0.extend_from_slice(buf), Ok(buf.len())).1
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
    ["zstd", "br", "gzip", "deflate"][self as usize]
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
pub type TrailersFuture = Pin<Box<dyn Future<Output = Result<Option<HttpHeaders>, HttpError>> + Send>>;
pub fn ready_trailers(trailers: Option<HttpHeaders>) -> TrailersFuture {
  Box::pin(std::future::ready(Ok(trailers)))
}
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
    content_type: Option<Cow<'static, str>>,
  },
  #[cfg(not(target_arch = "wasm32"))]
  NativeBytes {
    data: ntex::util::Bytes,
    content_type: Option<Cow<'static, str>>,
  },
  Stream {
    stream: Arc<Mutex<Option<BoxByteStream>>>,
    content_type: Option<Cow<'static, str>>,
    content_length: Option<u64>,
    trailers: Option<Arc<Mutex<Option<TrailersFuture>>>>,
  },
  #[cfg(not(target_arch = "wasm32"))]
  NativeStream {
    stream: Arc<Mutex<Option<BoxNativeByteStream>>>,
    content_type: Option<Cow<'static, str>>,
    content_length: Option<u64>,
    trailers: Option<Arc<Mutex<Option<TrailersFuture>>>>,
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
  (bytes: [$($(#[$m:meta])* $v:ident ($ty:ty): $f:ident, $fct:ident),*]; streams: [$($(#[$sm:meta])* $sv:ident ($sty:ty): $sf:ident, $sfl:ident),*]) => {
    $($(#[$m])* pub fn $f(data: impl Into<$ty>) -> Self { Self::$v { data: data.into(), content_type: None } }
      $(#[$m])* pub fn $fct(data: impl Into<$ty>, ct: impl Into<Cow<'static, str>>) -> Self { Self::$v { data: data.into(), content_type: Some(ct.into()) } })*
    $($(#[$sm])* pub fn $sf<S: Stream<Item = Result<$sty, HttpError>> + Send + 'static>(s: S, ct: Option<String>) -> Self { Self::$sfl(s, ct, None) }
      $(#[$sm])* pub fn $sfl<S: Stream<Item = Result<$sty, HttpError>> + Send + 'static>(s: S, content_type: Option<String>, content_length: Option<u64>) -> Self {
        Self::$sv { stream: Arc::new(Mutex::new(Some(Box::pin(s)))), content_type: content_type.map(Cow::Owned), content_length, trailers: None }
      })*
  };
}
impl RequestBody {
  req_body_variants!(
    bytes: [
      Bytes (Bytes): bytes, bytes_with_content_type,
      #[cfg(not(target_arch = "wasm32"))] NativeBytes (ntex::util::Bytes): native_bytes, native_bytes_with_content_type
    ];
    streams: [
      Stream (Bytes): stream, stream_with_length,
      #[cfg(not(target_arch = "wasm32"))] NativeStream (ntex::util::Bytes): native_stream, native_stream_with_length
    ]
  );
  pub fn stream_with_trailers<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static, F: Future<Output = Result<Option<HttpHeaders>, HttpError>> + Send + 'static>(
    s: S, content_type: Option<String>, trailers: F,
  ) -> Self {
    Self::Stream { stream: Arc::new(Mutex::new(Some(Box::pin(s)))), content_type: content_type.map(Cow::Owned), content_length: None, trailers: Some(Arc::new(Mutex::new(Some(Box::pin(trailers))))) }
  }
  pub fn with_trailers<F: Future<Output = Result<Option<HttpHeaders>, HttpError>> + Send + 'static>(self, trailers: F) -> Self {
    let slot = Some(Arc::new(Mutex::new(Some(Box::pin(trailers) as TrailersFuture))));
    match self {
      Self::Empty => Self::Stream { stream: Arc::new(Mutex::new(Some(Box::pin(stream::empty())))), content_type: None, content_length: None, trailers: slot },
      Self::Bytes { data, content_type } => {
        let s: BoxByteStream = if data.is_empty() { Box::pin(stream::empty()) } else { Box::pin(stream::once(std::future::ready(Ok(data)))) };
        Self::Stream { stream: Arc::new(Mutex::new(Some(s))), content_type, content_length: None, trailers: slot }
      }
      #[cfg(not(target_arch = "wasm32"))]
      Self::NativeBytes { data, content_type } => {
        let s: BoxNativeByteStream = if data.is_empty() { Box::pin(stream::empty()) } else { Box::pin(stream::once(std::future::ready(Ok(data)))) };
        Self::NativeStream { stream: Arc::new(Mutex::new(Some(s))), content_type, content_length: None, trailers: slot }
      }
      Self::Stream { stream, content_type, .. } => Self::Stream { stream, content_type, content_length: None, trailers: slot },
      #[cfg(not(target_arch = "wasm32"))]
      Self::NativeStream { stream, content_type, .. } => Self::NativeStream { stream, content_type, content_length: None, trailers: slot },
    }
  }
  pub fn has_trailers(&self) -> bool {
    match self {
      Self::Stream { trailers, .. } => trailers.is_some(),
      #[cfg(not(target_arch = "wasm32"))]
      Self::NativeStream { trailers, .. } => trailers.is_some(),
      _ => false,
    }
  }
  pub fn take_trailers(&self) -> Option<TrailersFuture> {
    match self {
      Self::Stream { trailers: Some(t), .. } => t.lock().ok().and_then(|mut g| g.take()),
      #[cfg(not(target_arch = "wasm32"))]
      Self::NativeStream { trailers: Some(t), .. } => t.lock().ok().and_then(|mut g| g.take()),
      _ => None,
    }
  }
  pub fn take_stream(&self) -> Option<BoxByteStream> {
    match self {
      Self::Stream { stream, .. } => stream.lock().ok().and_then(|mut g| g.take()),
      #[cfg(not(target_arch = "wasm32"))]
      Self::NativeStream { stream, .. } => stream.lock().ok().and_then(|mut g| g.take()).map(|s| Box::pin(s.map(|r| r.map(native_to_bytes))) as BoxByteStream),
      _ => None,
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn take_native_stream(&self) -> Option<BoxNativeByteStream> {
    match self {
      Self::NativeStream { stream, .. } => stream.lock().ok().and_then(|mut g| g.take()),
      _ => None,
    }
  }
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
  pub fn postcard<T: Serialize + ?Sized>(v: &T) -> Result<Self, HttpError> {
    Ok(Self::encoded_bytes(to_postcard_bytes(v).map_err(|e| HttpError::config_error(e.message()))?, "application/x-postcard"))
  }
  pub fn form<T: Serialize + ?Sized>(v: &T) -> Result<Self, HttpError> {
    Ok(Self::encoded_bytes(serde_urlencoded::to_string(v).map_err(|e| HttpError::config_error(format!("form encode: {e}")))?.into_bytes(), "application/x-www-form-urlencoded"))
  }
  pub fn form_pairs<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(pairs: I) -> Self {
    Self::encoded_bytes(url::form_urlencoded::Serializer::new(String::new()).extend_pairs(pairs).finish().into_bytes(), "application/x-www-form-urlencoded")
  }
  pub fn multipart(form: crate::multipart::Form) -> Self {
    form.into_body()
  }
  pub fn content_length(&self) -> Option<u64> {
    self.as_bytes().map(|b| b.len() as u64).or(match self {
      Self::Stream { content_length, .. } => *content_length,
      #[cfg(not(target_arch = "wasm32"))]
      Self::NativeStream { content_length, .. } => *content_length,
      _ => None,
    })
  }
  pub(crate) fn from_owned_with_content_type(b: Vec<u8>, ct: impl Into<Cow<'static, str>>) -> Self {
    #[cfg(not(target_arch = "wasm32"))]
    return Self::native_bytes_with_content_type(ntex::util::Bytes::from(b), ct);
    #[cfg(target_arch = "wasm32")]
    Self::bytes_with_content_type(b, ct)
  }
  fn encoded_bytes(b: Vec<u8>, ct: &'static str) -> Self {
    Self::from_owned_with_content_type(b, ct)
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
  #[cfg(feature = "json")]
  pub fn json<T: Serialize + ?Sized>(v: &T) -> Result<Self, HttpError> {
    Ok(Self::encoded_bytes(serde_json::to_vec(v).map_err(|e| HttpError::config_error(format!("JSON encode: {e}")))?, "application/json"))
  }
}
#[derive(Debug, Clone, Default)]
pub struct HttpRequestMeta {
  pub method: Cow<'static, str>,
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
  trailers: Mutex<Option<TrailersFuture>>,
  cancelled: AtomicBool,
}
#[derive(Clone)]
pub struct ResponseBody {
  state: Arc<ResponseBodyState>,
  max_body_bytes: Option<usize>,
  max_body_is_default: bool,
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
macro_rules! body_field_accessors {
  ($($get:ident, $set:ident => $f:ident : $t:ty),*) => {
    $(pub fn $get(&self) -> $t { self.$f } pub fn $set(&mut self, v: $t) { self.$f = v })*
  };
}
impl ResponseBody {
  body_field_accessors!(content_length, set_declared_content_length => declared_len: Option<u64>);
  pub fn max_body_bytes(&self) -> Option<usize> {
    self.max_body_bytes
  }
  pub fn set_max_body_bytes(&mut self, v: Option<usize>) {
    self.max_body_bytes = v;
    self.max_body_is_default = false;
  }
  pub(crate) fn set_max_body_bytes_with_source(&mut self, v: Option<usize>, is_default: bool) {
    self.max_body_bytes = v;
    self.max_body_is_default = is_default && v.is_some();
  }
  pub fn from_stream<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(s: S) -> Self {
    Self::wrap(BodyInner::Stream(Box::pin(s)))
  }
  pub fn empty() -> Self {
    Self::wrap(BodyInner::Empty)
  }
  pub fn with_max_body_bytes(mut self, max: Option<usize>) -> Self {
    self.set_max_body_bytes(max);
    self
  }
  fn is_cancelled(&self) -> bool {
    self.state.cancelled.load(Ordering::Acquire)
  }
  pub fn from_bytes(bytes: impl Into<Bytes>) -> Self {
    let b = bytes.into();
    Self { declared_len: Some(b.len() as u64), ..Self::wrap(if b.is_empty() { BodyInner::Empty } else { BodyInner::Buffered(b) }) }
  }
  pub fn with_trailers(self, trailers: TrailersFuture) -> Self {
    self.set_trailers(trailers);
    self
  }
  pub fn set_trailers(&self, trailers: TrailersFuture) {
    if let Ok(mut g) = self.state.trailers.lock() {
      *g = Some(trailers);
    }
  }
  pub fn take_trailers_receiver(&self) -> Option<TrailersFuture> {
    self.state.trailers.lock().ok().and_then(|mut g| g.take())
  }
  pub fn cancel(&self) {
    self.state.cancelled.store(true, Ordering::Release);
    drop(self.state.slot.lock().ok().and_then(|mut s| s.take()));
  }
  fn check_declared_len_with(&self, max: Option<usize>) -> Result<(), HttpError> {
    let bad = max.zip(self.declared_len).filter(|&(m, d)| d > m as u64);
    bad.map_or(Ok(()), |(m, d)| (self.cancel(), Err(HttpError::response_body_too_large(format!("response Content-Length ({d}) exceeds max_body_bytes ({m})")))).1)
  }
  fn check_declared_len(&self) -> Result<(), HttpError> {
    self.check_declared_len_with(self.max_body_bytes)
  }
  fn wrap(inner: BodyInner) -> Self {
    #[cfg(not(target_arch = "wasm32"))]
    let is_streaming = matches!(inner, BodyInner::Stream(_) | BodyInner::ReadyStream(_));
    let state = Arc::new(ResponseBodyState { slot: Mutex::new(Some(inner)), trailers: Mutex::new(None), cancelled: AtomicBool::new(false) });
    #[cfg(not(target_arch = "wasm32"))]
    return Self { state, max_body_bytes: None, max_body_is_default: false, declared_len: None, is_streaming };
    #[cfg(target_arch = "wasm32")]
    Self { state, max_body_bytes: None, max_body_is_default: false, declared_len: None }
  }
  #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
  pub(crate) fn take_buffered(&self) -> Option<Bytes> {
    bail_if!(self.is_streaming || self.is_cancelled(), None);
    let mut slot = self.state.slot.lock().ok()?;
    match slot.take() {
      Some(BodyInner::Buffered(b)) => Some(b),
      Some(BodyInner::Empty) => Some(Bytes::new()),
      other => (*slot = other, None).1,
    }
  }
  pub fn into_stream(&self) -> BoxByteStream {
    self.stream_with_limit(self.max_body_bytes)
  }
  pub(crate) fn sse_stream(&self) -> BoxByteStream {
    self.stream_with_limit(if self.max_body_is_default { None } else { self.max_body_bytes })
  }
  fn stream_with_limit(&self, max: Option<usize>) -> BoxByteStream {
    bail_if!(self.is_cancelled(), Box::pin(stream::empty()));
    if let Err(err) = self.check_declared_len_with(max) {
      return Box::pin(stream::once(async move { Err(err) }));
    }
    let state = Arc::clone(&self.state);
    let cancel_err = |st: &ResponseBodyState, e: HttpError| (st.cancelled.store(true, Ordering::Release), Err(e)).1;
    let limit_err = || HttpError::response_body_too_large("response body exceeded max_body_bytes");
    match self.state.slot.lock().ok().and_then(|mut s| s.take()) {
      None | Some(BodyInner::Empty) => Box::pin(stream::empty()),
      Some(BodyInner::ReadyStream(s)) => s,
      Some(BodyInner::Buffered(c)) => Box::pin(stream::once(async move { if max.is_some_and(|m| c.len() > m) { cancel_err(&state, limit_err()) } else { Ok(c) } })),
      Some(BodyInner::Stream(inner)) => Box::pin(stream::unfold(Some((inner, state, 0usize)), move |st| async move {
        let (mut s, state, mut seen) = st?;
        bail_if!(state.cancelled.load(Ordering::Acquire), None);
        match s.next().await? {
          Ok(chunk) => {
            seen = seen.saturating_add(chunk.len());
            if max.is_some_and(|m| seen > m) { Some((cancel_err(&state, limit_err()), None)) } else { Some((Ok(chunk), Some((s, state, seen)))) }
          }
          Err(e) => Some((cancel_err(&state, e), None)),
        }
      })),
    }
  }
  pub async fn chunk(&mut self) -> Result<Option<Bytes>, HttpError> {
    self.check_declared_len()?;
    bail_if!(self.is_cancelled(), Ok(None));
    let mut stream = self.into_stream();
    let res = stream.next().await.transpose()?;
    (res.is_some() && !self.is_cancelled()).then(|| self.state.slot.lock().ok().map(|mut s| *s = Some(BodyInner::ReadyStream(stream))));
    Ok(res)
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub(crate) fn wrap_deadline(&self, dl: tokio::time::Instant, ms: u64, method: String, url: String) {
    bail_if!(!self.is_streaming);
    let Ok(mut slot) = self.state.slot.lock() else { return };
    let (s, ready) = match slot.take() {
      Some(BodyInner::Stream(s)) => (s, false),
      Some(BodyInner::ReadyStream(s)) => (s, true),
      other => return *slot = other,
    };
    let timed: BoxByteStream = Box::pin(stream::unfold(Some((s, Box::pin(tokio::time::sleep_until(dl)), method, url)), move |state| async move {
      let (mut s, mut sleep, m, u) = state?;
      match crate::select_either(s.next(), sleep.as_mut()).await {
        Ok(Some(item)) => Some((item, Some((s, sleep, m, u)))),
        Ok(None) => None,
        Err(_) => Some((Err(HttpError::timeout(&m, &u, ms)), None)),
      }
    }));
    *slot = Some(if ready { BodyInner::ReadyStream(timed) } else { BodyInner::Stream(timed) });
  }
  pub async fn bytes(&self) -> Result<Bytes, HttpError> {
    self.check_declared_len()?;
    if let Ok(mut slot) = self.state.slot.lock() {
      match slot.take() {
        None | Some(BodyInner::Empty) => return Ok(Bytes::new()),
        Some(BodyInner::Buffered(c)) => return if self.max_body_bytes.is_some_and(|m| c.len() > m) { Err(HttpError::response_body_too_large("response body exceeded max_body_bytes")) } else { Ok(c) },
        other => *slot = other,
      }
    }
    let mut s = self.into_stream();
    let Some(first) = s.next().await.transpose()? else { return Ok(Bytes::new()) };
    let Some(second) = s.next().await.transpose()? else { return Ok(first) };
    let cap =
      self.declared_len.and_then(|d| usize::try_from(d).ok()).map_or(0, |d| d.min(self.max_body_bytes.unwrap_or(usize::MAX)).min(4 * 1024 * 1024)).max(first.len().saturating_add(second.len()));
    let mut b = bytes::BytesMut::with_capacity(cap);
    b.extend_from_slice(&first);
    b.extend_from_slice(&second);
    while let Some(c) = s.next().await {
      b.extend_from_slice(&c?);
    }
    Ok(b.freeze())
  }
}
#[derive(Debug, Clone)]
pub struct HttpResponse {
  pub status: u16,
  pub status_text: Cow<'static, str>,
  pub headers: HttpHeaders,
  pub url: String,
  pub body: ResponseBody,
  meta: Option<HttpRequestMeta>,
  version: Option<HttpVersion>,
  remote_addr: Option<SocketAddr>,
}
macro_rules! resp_accessors {
  (
    opt: [$($wf:ident => $f:ident : $t:ty),*];
    val: [$($vf:ident => $vfield:ident : $vt:ty = $vexpr:expr),*];
    preds: [$($pf:ident => $lo:literal .. $hi:literal),*];
    field: [$($gf:ident -> $gt:ty),*];
    body_fwd: [$($bf:ident -> $bt:ty : $bm:ident),*];
    dec: [$($(#[$dm:meta])* $df:ident => $dfn:ident),*]
  ) => {
    $(pub fn $wf(mut self, v: $t) -> Self { self.$f = Some(v); self })*
    $(pub fn $vf(mut self, v: $vt) -> Self { self.$vfield = $vexpr(v); self })*
    $(pub fn $pf(&self) -> bool { ($lo..$hi).contains(&self.status) })*
    $(pub fn $gf(&self) -> $gt { self.$gf })*
    $(pub fn $bf(&self) -> $bt { self.body.$bm() })*
    $($(#[$dm])* pub async fn $df<T: DeserializeOwned>(&self) -> Result<T, HttpError> { $dfn(&self.bytes().await?) })*
  };
}
impl HttpResponse {
  resp_accessors!(
    opt: [with_meta => meta: HttpRequestMeta, with_version => version: HttpVersion, with_remote_addr => remote_addr: SocketAddr];
    val: [with_headers => headers: HttpHeaders = std::convert::identity, with_url => url: impl Into<String> = Into::into];
    preds: [is_informational => 100..200, is_success => 200..300, is_redirection => 300..400, is_client_error => 400..500, is_server_error => 500..600];
    field: [version -> Option<HttpVersion>, remote_addr -> Option<SocketAddr>];
    body_fwd: [content_length -> Option<u64>: content_length, stream -> BoxByteStream: into_stream, cancel -> (): cancel, take_trailers_receiver -> Option<TrailersFuture>: take_trailers_receiver];
    dec: [#[cfg(feature = "json")] json => decode_json_bytes, postcard => from_postcard_bytes]
  );
  pub fn new(s: u16, t: impl Into<Cow<'static, str>>, b: impl Into<Bytes>) -> Self {
    Self::with_body(s, t, ResponseBody::from_bytes(b))
  }
  pub fn empty(s: u16, t: impl Into<Cow<'static, str>>) -> Self {
    Self::with_body(s, t, ResponseBody::empty())
  }
  pub fn streaming<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(s: u16, t: impl Into<Cow<'static, str>>, st: S) -> Self {
    Self::with_body(s, t, ResponseBody::from_stream(st))
  }
  pub fn with_max_body_bytes(mut self, m: Option<usize>) -> Self {
    (self.body.set_max_body_bytes(m), self).1
  }
  pub fn with_trailers(self, trailers: TrailersFuture) -> Self {
    self.body.set_trailers(trailers);
    self
  }
  pub fn with_header(mut self, k: impl AsRef<str>, v: impl Into<String>) -> Self {
    (self.headers.append(k, v), self).1
  }
  pub async fn chunk(&mut self) -> Result<Option<Bytes>, HttpError> {
    self.body.chunk().await
  }
  pub async fn bytes(&self) -> Result<Bytes, HttpError> {
    self.body.bytes().await
  }
  fn with_body(status: u16, status_text: impl Into<Cow<'static, str>>, body: ResponseBody) -> Self {
    Self { status, status_text: status_text.into(), headers: HttpHeaders::new(), url: String::new(), body, meta: None, version: None, remote_addr: None }
  }
  fn status_err(&self, with_resp: Option<Self>) -> HttpError {
    let (m, u) = self.meta.as_ref().map_or(("GET", self.url.as_str()), |x| (x.method.as_ref(), if x.url.is_empty() { self.url.as_str() } else { x.url.as_str() }));
    HttpError::status_error(m, u, self.status, &self.status_text, with_resp)
  }
  pub fn error_for_status(self) -> Result<Self, HttpError> {
    if self.is_success() { Ok(self) } else { Err(self.clone().status_err(Some(self))) }
  }
  pub fn error_for_status_ref(&self) -> Result<&Self, HttpError> {
    if self.is_success() { Ok(self) } else { Err(self.status_err(None)) }
  }
  pub async fn text(&self) -> Result<String, HttpError> {
    Ok(String::from_utf8(self.bytes().await?.into()).unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
  }
  #[cfg(feature = "json")]
  pub async fn json_bytes(&self) -> Result<Bytes, HttpError> {
    let b = self.bytes().await?;
    decode_json_bytes::<serde::de::IgnoredAny>(&b).map(|_| b)
  }
  pub fn sse(&self) -> crate::sse::SseStream {
    crate::sse::SseStream::new(self.body.sse_stream())
  }
  pub fn sse_with_config(&self, config: crate::sse::SseConfig) -> crate::sse::SseStream {
    crate::sse::SseStream::with_config(self.body.sse_stream(), config)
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
      Self::Single(first) => *self = Self::Multi([first.as_ref(), chunk.as_ref()].concat()),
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
    let (mut encs, mut enc_len, mut ok) = ([CompressionEncoding::Gzip; 4], 0usize, true);
    if let Some(ce) = resp.headers.get_ntex_joined(&ntex::http::header::CONTENT_ENCODING) {
      bail_if!(resp.headers.get_ntex_first(&ntex::http::header::CONTENT_LENGTH).is_some_and(|v| v.trim() == "0") && !resp.headers.contains_ntex(&ntex::http::header::TRANSFER_ENCODING), Ok(resp));
      ok = iter_content_encoding_tokens(std::iter::once(ce.as_ref()))
        .try_for_each(|tok| CompressionEncoding::parse(tok).ok_or(()).map(|e| ((enc_len < encs.len()).then(|| encs[enc_len] = e), enc_len += 1).1))
        .is_ok();
    }
    bail_if!(!ok || enc_len == 0, Ok(resp));
    bail_if!(enc_len > encs.len(), (resp.cancel(), Err(HttpError::decode_error("too many stacked content-encoding layers"))).1);
    #[cfg(not(feature = "compression"))]
    {
      let _ = (max_body, max_ratio);
      let ce_owned = resp.headers.get_ntex_joined(&ntex::http::header::CONTENT_ENCODING).map_or_else(String::new, std::borrow::Cow::into_owned);
      (resp.cancel(), Err(HttpError::decode_error(format!("compressed response ('{ce_owned}') requires the `compression` feature")))).1
    }
    #[cfg(feature = "compression")]
    crate::codec::wrap_response(resp, &encs[..enc_len], max_body, max_ratio)
  }
}
