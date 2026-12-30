use super::{BoxByteStream, TrailersFuture};
#[cfg(not(target_arch = "wasm32"))]
use super::{BoxNativeByteStream, native_to_bytes};
use crate::{error::HttpError, headers::HttpHeaders, url::to_postcard_bytes};
use bytes::Bytes;
#[cfg(not(target_arch = "wasm32"))]
use futures_util::stream::StreamExt;
use futures_util::stream::{self, Stream};
use serde::Serialize;
use std::{borrow::Cow, fmt, future::Future, sync::Arc, sync::Mutex};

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
