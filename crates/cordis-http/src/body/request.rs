use super::{BoxByteStream, BoxWireByteStream, TrailersFuture, WireBytes, bytes_to_wire, wire_to_bytes};
use crate::{error::HttpError, headers::HttpHeaders, url::to_postcard_bytes};
use bytes::Bytes;
#[cfg(not(target_arch = "wasm32"))]
use futures_util::stream::StreamExt;
use futures_util::stream::{self, Stream};
use serde::Serialize;
use std::{borrow::Cow, fmt, future::Future, sync::Arc, sync::Mutex};

fn lock_take<T>(slot: &Mutex<Option<T>>) -> Option<T> {
  slot.lock().ok().and_then(|mut g| g.take())
}

fn single_chunk_stream(data: WireBytes) -> BoxWireByteStream {
  if data.is_empty() { Box::pin(stream::empty()) } else { Box::pin(stream::once(std::future::ready(Ok(data)))) }
}

fn wrap_bytes_stream<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(s: S) -> BoxWireByteStream {
  #[cfg(not(target_arch = "wasm32"))]
  {
    Box::pin(s.map(|r| r.map(bytes_to_wire)))
  }
  #[cfg(target_arch = "wasm32")]
  {
    Box::pin(s)
  }
}

#[derive(Clone, Default)]
pub enum RequestBody {
  #[default]
  Empty,
  Bytes {
    data: WireBytes,
    content_type: Option<Cow<'static, str>>,
  },
  Stream {
    stream: Arc<Mutex<Option<BoxWireByteStream>>>,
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
      Self::Stream { content_type, content_length, .. } => write!(f, "RequestBody::Stream(ct={content_type:?}, len={content_length:?})"),
    }
  }
}

macro_rules! req_body_from {
  ($($(#[$m:meta])* $t:ty => |$v:ident| $e:expr),* $(,)?) => { $($(#[$m])* impl From<$t> for RequestBody { fn from($v: $t) -> Self { $e } })* };
}

req_body_from!(
  String => |v| Self::text(v),
  &str => |v| Self::Bytes { data: WireBytes::copy_from_slice(v.as_bytes()), content_type: Some(Cow::Borrowed("text/plain; charset=utf-8")) },
  Vec<u8> => |v| Self::Bytes { data: WireBytes::from(v), content_type: None },
  Bytes => |v| Self::bytes(v),
  #[cfg(not(target_arch = "wasm32"))] ntex::util::Bytes => |v| Self::native_bytes(v),
);

impl RequestBody {
  pub fn bytes(data: impl Into<Bytes>) -> Self {
    Self::Bytes { data: bytes_to_wire(data.into()), content_type: None }
  }

  pub fn bytes_with_content_type(data: impl Into<Bytes>, ct: impl Into<Cow<'static, str>>) -> Self {
    Self::Bytes { data: bytes_to_wire(data.into()), content_type: Some(ct.into()) }
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn native_bytes(data: impl Into<ntex::util::Bytes>) -> Self {
    Self::Bytes { data: data.into(), content_type: None }
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn native_bytes_with_content_type(data: impl Into<ntex::util::Bytes>, ct: impl Into<Cow<'static, str>>) -> Self {
    Self::Bytes { data: data.into(), content_type: Some(ct.into()) }
  }

  fn from_wire_stream(stream: BoxWireByteStream, content_type: Option<String>, content_length: Option<u64>, trailers: Option<Arc<Mutex<Option<TrailersFuture>>>>) -> Self {
    Self::Stream { stream: Arc::new(Mutex::new(Some(stream))), content_type: content_type.map(Cow::Owned), content_length, trailers }
  }

  pub fn stream<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(s: S, ct: Option<String>) -> Self {
    Self::stream_with_length(s, ct, None)
  }

  pub fn stream_with_length<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(s: S, content_type: Option<String>, content_length: Option<u64>) -> Self {
    Self::from_wire_stream(wrap_bytes_stream(s), content_type, content_length, None)
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn native_stream<S: Stream<Item = Result<ntex::util::Bytes, HttpError>> + Send + 'static>(s: S, ct: Option<String>) -> Self {
    Self::native_stream_with_length(s, ct, None)
  }

  #[cfg(not(target_arch = "wasm32"))]
  pub fn native_stream_with_length<S: Stream<Item = Result<ntex::util::Bytes, HttpError>> + Send + 'static>(s: S, content_type: Option<String>, content_length: Option<u64>) -> Self {
    Self::from_wire_stream(Box::pin(s), content_type, content_length, None)
  }

  pub fn stream_with_trailers<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static, F: Future<Output = Result<Option<HttpHeaders>, HttpError>> + Send + 'static>(
    s: S, content_type: Option<String>, trailers: F,
  ) -> Self {
    Self::from_wire_stream(wrap_bytes_stream(s), content_type, None, Some(Arc::new(Mutex::new(Some(Box::pin(trailers))))))
  }

  fn trailers_slot(&self) -> Option<&Arc<Mutex<Option<TrailersFuture>>>> {
    match self {
      Self::Stream { trailers, .. } => trailers.as_ref(),
      _ => None,
    }
  }

  pub fn with_trailers<F: Future<Output = Result<Option<HttpHeaders>, HttpError>> + Send + 'static>(self, trailers: F) -> Self {
    let slot = Some(Arc::new(Mutex::new(Some(Box::pin(trailers) as TrailersFuture))));
    match self {
      Self::Empty => Self::Stream { stream: Arc::new(Mutex::new(Some(Box::pin(stream::empty())))), content_type: None, content_length: None, trailers: slot },
      Self::Bytes { data, content_type } => Self::Stream { stream: Arc::new(Mutex::new(Some(single_chunk_stream(data)))), content_type, content_length: None, trailers: slot },
      Self::Stream { stream, content_type, .. } => Self::Stream { stream, content_type, content_length: None, trailers: slot },
    }
  }

  pub fn has_trailers(&self) -> bool {
    self.trailers_slot().is_some()
  }

  pub fn take_trailers(&self) -> Option<TrailersFuture> {
    self.trailers_slot().and_then(|t| lock_take(t))
  }

  pub fn take_stream(&self) -> Option<BoxByteStream> {
    let s = self.take_wire_stream()?;
    #[cfg(not(target_arch = "wasm32"))]
    {
      Some(Box::pin(s.map(|r| r.map(wire_to_bytes))))
    }
    #[cfg(target_arch = "wasm32")]
    {
      let _ = wire_to_bytes;
      Some(s)
    }
  }

  pub(crate) fn take_wire_stream(&self) -> Option<BoxWireByteStream> {
    match self {
      Self::Stream { stream, .. } => lock_take(stream),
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
      _ => None,
    })
  }

  pub(crate) fn from_owned_with_content_type(b: Vec<u8>, ct: impl Into<Cow<'static, str>>) -> Self {
    Self::Bytes { data: WireBytes::from(b), content_type: Some(ct.into()) }
  }

  fn encoded_bytes(b: Vec<u8>, ct: &'static str) -> Self {
    Self::from_owned_with_content_type(b, ct)
  }

  pub fn as_bytes(&self) -> Option<&[u8]> {
    match self {
      Self::Empty => Some(&[]),
      Self::Bytes { data, .. } => Some(data.as_ref()),
      Self::Stream { .. } => None,
    }
  }

  pub fn default_content_type(&self) -> Option<&str> {
    match self {
      Self::Empty => None,
      Self::Bytes { content_type, .. } | Self::Stream { content_type, .. } => content_type.as_deref(),
    }
  }

  #[cfg(feature = "json")]
  pub fn json<T: Serialize + ?Sized>(v: &T) -> Result<Self, HttpError> {
    Ok(Self::encoded_bytes(serde_json::to_vec(v).map_err(|e| HttpError::config_error(format!("JSON encode: {e}")))?, "application/json"))
  }
}
