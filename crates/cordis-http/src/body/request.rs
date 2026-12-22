use std::fmt;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use cordis_core::lock::lock;
use futures_util::Stream;
#[cfg(not(target_arch = "wasm32"))]
use futures_util::StreamExt;
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::error::HttpError;
use crate::multipart::MultipartForm;

use super::form::encode_form_urlencoded;

/// Boxed `Send` byte stream for streaming request/response bodies.
pub type BoxByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, HttpError>> + Send>>;

/// Dual-buffer byte chunk on native targets carrying either a native `ntex::util::Bytes`
/// buffer (zero-copy handoff) or a foreign `bytes::Bytes` buffer (single-copy fallback
/// when converting to `ntex::util::Bytes`).
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BodyChunk {
    /// Native `ntex` buffer — zero-copy `clone()` / move when handed back to `ntex`.
    Ntex(ntex::util::Bytes),
    /// Standard `bytes::Bytes` buffer — single-copy `copy_from_slice` fallback into `ntex`.
    Bytes(Bytes),
}

#[cfg(not(target_arch = "wasm32"))]
impl BodyChunk {
    /// Returns the underlying byte slice.
    #[inline]
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Ntex(b) => b.as_ref(),
            Self::Bytes(b) => b.as_ref(),
        }
    }

    /// Returns the number of bytes in this chunk.
    #[inline]
    pub fn len(&self) -> usize {
        self.as_slice().len()
    }

    /// Returns `true` if this chunk contains no bytes.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.as_slice().is_empty()
    }

    /// Converts this chunk into `ntex::util::Bytes` with zero copy for [`Self::Ntex`]
    /// and a single slice copy for foreign [`Self::Bytes`].
    #[inline]
    pub fn into_ntex(self) -> ntex::util::Bytes {
        match self {
            Self::Ntex(b) => b,
            Self::Bytes(b) => ntex::util::Bytes::copy_from_slice(&b),
        }
    }

    /// Converts this chunk into `ntex::util::Bytes` by O(1) refcount clone for [`Self::Ntex`]
    /// and a single slice copy for foreign [`Self::Bytes`].
    #[inline]
    pub fn to_ntex(&self) -> ntex::util::Bytes {
        match self {
            Self::Ntex(b) => b.clone(),
            Self::Bytes(b) => ntex::util::Bytes::copy_from_slice(b),
        }
    }

    /// Converts this chunk into `bytes::Bytes` without copying payload bytes.
    #[inline]
    pub fn into_bytes(self) -> Bytes {
        match self {
            Self::Ntex(b) => Bytes::from_owner(b),
            Self::Bytes(b) => b,
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl AsRef<[u8]> for BodyChunk {
    #[inline]
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl From<ntex::util::Bytes> for BodyChunk {
    #[inline]
    fn from(bytes: ntex::util::Bytes) -> Self {
        Self::Ntex(bytes)
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl From<Bytes> for BodyChunk {
    #[inline]
    fn from(bytes: Bytes) -> Self {
        Self::Bytes(bytes)
    }
}

/// Boxed `Send` dual-buffer chunk stream preserving native `ntex::util::Bytes` ownership.
#[cfg(not(target_arch = "wasm32"))]
pub type BoxChunkStream = Pin<Box<dyn Stream<Item = Result<BodyChunk, HttpError>> + Send>>;

/// Boxed `Send` stream yielding native `ntex::util::Bytes` chunks.
#[cfg(not(target_arch = "wasm32"))]
pub type BoxNtexByteStream =
    Pin<Box<dyn Stream<Item = Result<ntex::util::Bytes, HttpError>> + Send>>;

/// Serializes `value` directly to JSON bytes without intermediate DOM allocations
/// (`sonic-rs` on native targets, `serde_json` fallback on `wasm32`).
#[doc(hidden)]
#[cfg(not(target_arch = "wasm32"))]
pub fn encode_json_bytes<T: Serialize + ?Sized>(value: &T) -> Result<Bytes, HttpError> {
    sonic_rs::to_vec(value)
        .map(Bytes::from)
        .map_err(|e| HttpError::config_error(format!("JSON encode failed: {e}")).with_cause(e))
}

#[doc(hidden)]
#[cfg(target_arch = "wasm32")]
pub fn encode_json_bytes<T: Serialize + ?Sized>(value: &T) -> Result<Bytes, HttpError> {
    serde_json::to_vec(value)
        .map(Bytes::from)
        .map_err(|e| HttpError::config_error(format!("JSON encode failed: {e}")).with_cause(e))
}

/// Deserializes `T` directly from JSON bytes without intermediate DOM allocations
/// (`sonic-rs` on native targets, `serde_json` fallback on `wasm32`).
#[doc(hidden)]
#[cfg(not(target_arch = "wasm32"))]
pub fn decode_json_bytes<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, HttpError> {
    sonic_rs::from_slice(bytes).map_err(|e| {
        HttpError::decode_error(format!("failed to decode JSON response: {e}")).with_cause(e)
    })
}

#[doc(hidden)]
#[cfg(target_arch = "wasm32")]
pub fn decode_json_bytes<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, HttpError> {
    serde_json::from_slice(bytes).map_err(|e| {
        HttpError::decode_error(format!("failed to decode JSON response: {e}")).with_cause(e)
    })
}

/// Validates JSON syntax in `bytes` without allocating a DOM tree.
pub(crate) fn validate_json_bytes(bytes: &[u8]) -> Result<(), HttpError> {
    let _: serde::de::IgnoredAny = decode_json_bytes(bytes)?;
    Ok(())
}

/// Outgoing HTTP request body.
#[derive(Default)]
pub enum RequestBody {
    /// No request body.
    #[default]
    Empty,
    /// Raw bytes with optional explicit content-type.
    Bytes {
        data: Bytes,
        content_type: Option<String>,
    },
    /// UTF-8 text body.
    Text(String),
    /// Pre-serialized external HTTP `application/json` payload bytes (zero DOM allocation).
    Json(Bytes),
    /// Single-use streaming body (never retried automatically), with optional dynamic content-type
    /// (e.g. `multipart/form-data; boundary=<token>`).
    Stream {
        stream: Arc<Mutex<Option<BoxByteStream>>>,
        content_type: Option<String>,
    },
    /// Native `ntex::util::Bytes` buffered body avoiding `copy_from_slice` on outgoing requests.
    #[cfg(not(target_arch = "wasm32"))]
    NtexBytes {
        data: ntex::util::Bytes,
        content_type: Option<String>,
    },
    /// Single-use streaming body carrying [`BodyChunk`] items for zero-copy native `ntex` handoff.
    #[cfg(not(target_arch = "wasm32"))]
    NtexStream {
        stream: Arc<Mutex<Option<BoxChunkStream>>>,
        content_type: Option<String>,
    },
}

impl Clone for RequestBody {
    fn clone(&self) -> Self {
        match self {
            Self::Empty => Self::Empty,
            Self::Bytes { data, content_type } => Self::Bytes {
                data: data.clone(),
                content_type: content_type.clone(),
            },
            Self::Text(s) => Self::Text(s.clone()),
            Self::Json(v) => Self::Json(v.clone()),
            Self::Stream {
                stream,
                content_type,
            } => Self::Stream {
                stream: Arc::clone(stream),
                content_type: content_type.clone(),
            },
            #[cfg(not(target_arch = "wasm32"))]
            Self::NtexBytes { data, content_type } => Self::NtexBytes {
                data: data.clone(),
                content_type: content_type.clone(),
            },
            #[cfg(not(target_arch = "wasm32"))]
            Self::NtexStream {
                stream,
                content_type,
            } => Self::NtexStream {
                stream: Arc::clone(stream),
                content_type: content_type.clone(),
            },
        }
    }
}

impl fmt::Debug for RequestBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("RequestBody::Empty"),
            Self::Bytes { data, content_type } => f
                .debug_struct("RequestBody::Bytes")
                .field("len", &data.len())
                .field("content_type", content_type)
                .finish(),
            Self::Text(s) => f.debug_tuple("RequestBody::Text").field(&s.len()).finish(),
            Self::Json(_) => f.write_str("RequestBody::Json(..)"),
            Self::Stream { content_type, .. } => f
                .debug_struct("RequestBody::Stream")
                .field("content_type", content_type)
                .finish(),
            #[cfg(not(target_arch = "wasm32"))]
            Self::NtexBytes { data, content_type } => f
                .debug_struct("RequestBody::NtexBytes")
                .field("len", &data.len())
                .field("content_type", content_type)
                .finish(),
            #[cfg(not(target_arch = "wasm32"))]
            Self::NtexStream { content_type, .. } => f
                .debug_struct("RequestBody::NtexStream")
                .field("content_type", content_type)
                .finish(),
        }
    }
}

impl RequestBody {
    /// Creates an empty body.
    pub fn empty() -> Self {
        Self::Empty
    }

    /// Creates a raw bytes body without setting a default content-type.
    pub fn bytes(data: impl Into<Bytes>) -> Self {
        Self::Bytes {
            data: data.into(),
            content_type: None,
        }
    }

    /// Creates a UTF-8 text body.
    pub fn text(text: impl Into<String>) -> Self {
        Self::Text(text.into())
    }

    /// Creates a JSON body (for external HTTP `application/json` payloads) directly
    /// serialized without intermediate DOM allocations.
    pub fn json<T: Serialize + ?Sized>(value: &T) -> Result<Self, HttpError> {
        Ok(Self::Json(encode_json_bytes(value)?))
    }

    /// Creates a binary `postcard` body (`application/x-postcard`).
    pub fn postcard<T: Serialize + ?Sized>(value: &T) -> Result<Self, HttpError> {
        let bytes = cordis_core::encode_postcard(value).map_err(|e| {
            HttpError::config_error(format!("postcard encode failed: {e}")).with_cause(e)
        })?;
        Ok(Self::Bytes {
            data: Bytes::from(bytes),
            content_type: Some("application/x-postcard".to_owned()),
        })
    }

    /// Encodes a `serde::Serialize` struct, map, or sequence of `(key, value)` pairs as
    /// `application/x-www-form-urlencoded` using `url::form_urlencoded`.
    pub fn form<T: Serialize + ?Sized>(value: &T) -> Result<Self, HttpError> {
        let encoded = encode_form_urlencoded(value)?;
        Ok(Self::Bytes {
            data: Bytes::from(encoded),
            content_type: Some("application/x-www-form-urlencoded".to_owned()),
        })
    }

    /// Encodes an iterator of `(key, value)` pairs as `application/x-www-form-urlencoded`.
    pub fn form_pairs<I, K, V>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in pairs {
            ser.append_pair(k.as_ref(), v.as_ref());
        }
        Self::Bytes {
            data: Bytes::from(ser.finish()),
            content_type: Some("application/x-www-form-urlencoded".to_owned()),
        }
    }

    /// Creates a single-use streaming body.
    pub fn stream<S>(stream: S) -> Self
    where
        S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static,
    {
        Self::Stream {
            stream: Arc::new(Mutex::new(Some(Box::pin(stream)))),
            content_type: None,
        }
    }

    /// Creates a single-use streaming body with an associated default `Content-Type` header.
    pub fn stream_with_content_type<S>(stream: S, content_type: impl Into<String>) -> Self
    where
        S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static,
    {
        Self::Stream {
            stream: Arc::new(Mutex::new(Some(Box::pin(stream)))),
            content_type: Some(content_type.into()),
        }
    }

    /// Creates a raw native `ntex::util::Bytes` body without copying when sent over `ntex`.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn ntex_bytes(data: ntex::util::Bytes) -> Self {
        Self::NtexBytes {
            data,
            content_type: None,
        }
    }

    /// Creates a single-use streaming body carrying [`BodyChunk`] items for zero-copy `ntex` handoff.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn ntex_stream<S>(stream: S) -> Self
    where
        S: Stream<Item = Result<BodyChunk, HttpError>> + Send + 'static,
    {
        Self::NtexStream {
            stream: Arc::new(Mutex::new(Some(Box::pin(stream)))),
            content_type: None,
        }
    }

    /// Creates a single-use [`BodyChunk`] streaming body with an associated default `Content-Type`.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn ntex_stream_with_content_type<S>(stream: S, content_type: impl Into<String>) -> Self
    where
        S: Stream<Item = Result<BodyChunk, HttpError>> + Send + 'static,
    {
        Self::NtexStream {
            stream: Arc::new(Mutex::new(Some(Box::pin(stream)))),
            content_type: Some(content_type.into()),
        }
    }

    /// Returns true if this body is a single-use stream.
    pub fn is_stream(&self) -> bool {
        #[cfg(not(target_arch = "wasm32"))]
        {
            matches!(self, Self::Stream { .. } | Self::NtexStream { .. })
        }
        #[cfg(target_arch = "wasm32")]
        {
            matches!(self, Self::Stream { .. })
        }
    }

    /// Returns true if this body is empty.
    pub fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }

    /// Encodes a non-streaming body into `(default_content_type, bytes)`.
    /// Returns an error for [`RequestBody::Stream`] (caller must consume via [`Self::take_stream`]).
    pub fn encode_buffered(&self) -> Result<(Option<&'static str>, Bytes), HttpError> {
        match self {
            Self::Empty => Ok((None, Bytes::new())),
            Self::Bytes { data, .. } => Ok((None, data.clone())),
            Self::Text(s) => Ok((None, Bytes::copy_from_slice(s.as_bytes()))),
            Self::Json(bytes) => Ok((Some("application/json"), bytes.clone())),
            #[cfg(not(target_arch = "wasm32"))]
            Self::NtexBytes { data, .. } => Ok((None, Bytes::from_owner(data.clone()))),
            Self::Stream { .. } => Err(HttpError::config_error(
                "cannot buffer a streaming RequestBody; consume via take_stream()",
            )),
            #[cfg(not(target_arch = "wasm32"))]
            Self::NtexStream { .. } => Err(HttpError::config_error(
                "cannot buffer a streaming RequestBody; consume via take_stream()",
            )),
        }
    }

    /// Encodes a non-streaming body directly into native `ntex::util::Bytes`, using O(1)
    /// `ntex::util::Bytes::clone()` for [`Self::NtexBytes`] and falling back to single-copy
    /// `copy_from_slice` only for foreign `bytes::Bytes` / text / JSON payloads.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn encode_buffered_ntex(
        &self,
    ) -> Result<(Option<&'static str>, ntex::util::Bytes), HttpError> {
        match self {
            Self::Empty => Ok((None, ntex::util::Bytes::new())),
            Self::NtexBytes { data, .. } => Ok((None, data.clone())),
            Self::Bytes { data, .. } => Ok((None, ntex::util::Bytes::copy_from_slice(data))),
            Self::Text(s) => Ok((None, ntex::util::Bytes::copy_from_slice(s.as_bytes()))),
            Self::Json(bytes) => Ok((
                Some("application/json"),
                ntex::util::Bytes::copy_from_slice(bytes),
            )),
            Self::Stream { .. } | Self::NtexStream { .. } => Err(HttpError::config_error(
                "cannot buffer a streaming RequestBody; consume via take_stream()",
            )),
        }
    }

    /// Returns the explicit content-type hint for this body, if any.
    pub fn default_content_type(&self) -> Option<&str> {
        match self {
            Self::Bytes { content_type, .. } => content_type.as_deref(),
            Self::Json(_) => Some("application/json"),
            Self::Stream { content_type, .. } => content_type.as_deref(),
            #[cfg(not(target_arch = "wasm32"))]
            Self::NtexBytes { content_type, .. } => content_type.as_deref(),
            #[cfg(not(target_arch = "wasm32"))]
            Self::NtexStream { content_type, .. } => content_type.as_deref(),
            _ => None,
        }
    }

    /// Takes the inner stream if this is a [`RequestBody::Stream`].
    pub fn take_stream(&self) -> Option<BoxByteStream> {
        match self {
            Self::Stream { stream: cell, .. } => lock(cell).take(),
            #[cfg(not(target_arch = "wasm32"))]
            Self::NtexStream { stream: cell, .. } => lock(cell)
                .take()
                .map(|s| Box::pin(s.map(|item| item.map(BodyChunk::into_bytes))) as BoxByteStream),
            _ => None,
        }
    }

    /// Takes the inner stream yielding native `ntex::util::Bytes` chunks, using zero-copy
    /// passthrough for [`BodyChunk::Ntex`] and single-copy `copy_from_slice` fallback for
    /// foreign `bytes::Bytes`.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn take_ntex_stream(&self) -> Option<BoxNtexByteStream> {
        match self {
            Self::NtexStream { stream: cell, .. } => lock(cell).take().map(|s| {
                Box::pin(s.map(|item| item.map(BodyChunk::into_ntex))) as BoxNtexByteStream
            }),
            Self::Stream { stream: cell, .. } => lock(cell).take().map(|s| {
                Box::pin(s.map(|item| item.map(|chunk| ntex::util::Bytes::copy_from_slice(&chunk))))
                    as BoxNtexByteStream
            }),
            _ => None,
        }
    }
}

impl From<MultipartForm> for RequestBody {
    fn from(form: MultipartForm) -> Self {
        let content_type = form.content_type();
        let stream = form.into_stream();
        Self::stream_with_content_type(stream, content_type)
    }
}

impl From<String> for RequestBody {
    fn from(s: String) -> Self {
        Self::Text(s)
    }
}

impl From<&str> for RequestBody {
    fn from(s: &str) -> Self {
        Self::Text(s.to_owned())
    }
}

impl From<Vec<u8>> for RequestBody {
    fn from(v: Vec<u8>) -> Self {
        Self::bytes(v)
    }
}

impl From<Bytes> for RequestBody {
    fn from(b: Bytes) -> Self {
        Self::bytes(b)
    }
}

/// Request metadata attached to an [`HttpResponse`] for error reporting during decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequestMeta {
    pub method: String,
    pub url: String,
}
