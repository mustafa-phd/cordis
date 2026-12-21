//! Request/response bodies, streaming abstractions, and decoded HTTP responses.

use cordis_core::lock::lock;
use std::fmt;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures_util::{Stream, StreamExt, stream};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::config::{DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_SSE_EVENT_BYTES, HttpHeaders};
use crate::error::HttpError;
use crate::event_stream::{EventStream, parse_event_stream_with_limit};
use crate::events::AbortSubscription;
use crate::multipart::MultipartForm;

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
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn encode_json_bytes<T: Serialize + ?Sized>(value: &T) -> Result<Bytes, HttpError> {
    sonic_rs::to_vec(value)
        .map(Bytes::from)
        .map_err(|e| HttpError::config_error(format!("JSON encode failed: {e}")).with_cause(e))
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn encode_json_bytes<T: Serialize + ?Sized>(value: &T) -> Result<Bytes, HttpError> {
    serde_json::to_vec(value)
        .map(Bytes::from)
        .map_err(|e| HttpError::config_error(format!("JSON encode failed: {e}")).with_cause(e))
}

/// Deserializes `T` directly from JSON bytes without intermediate DOM allocations
/// (`sonic-rs` on native targets, `serde_json` fallback on `wasm32`).
#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn decode_json_bytes<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, HttpError> {
    sonic_rs::from_slice(bytes).map_err(|e| {
        HttpError::decode_error(format!("failed to decode JSON response: {e}")).with_cause(e)
    })
}

#[cfg(target_arch = "wasm32")]
pub(crate) fn decode_json_bytes<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, HttpError> {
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

struct AbortGuardedStream<S> {
    inner: S,
    guard: Option<AbortSubscription>,
}

impl<S: Stream + Unpin> Stream for AbortGuardedStream<S> {
    type Item = S::Item;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        let poll = Pin::new(&mut self.inner).poll_next(cx);
        if matches!(poll, std::task::Poll::Ready(None)) {
            self.guard = None;
        }
        poll
    }
}

enum ResponseBodyInner {
    Buffered(Option<Bytes>),
    Stream(Option<BoxByteStream>),
    #[cfg(not(target_arch = "wasm32"))]
    NtexBuffered(Option<ntex::util::Bytes>),
    #[cfg(not(target_arch = "wasm32"))]
    NtexStream(Option<BoxChunkStream>),
}

/// HTTP response body supporting both buffered bytes and live streaming chunks.
pub struct ResponseBody {
    inner: Mutex<ResponseBodyInner>,
    /// Optional maximum byte limit enforced by [`Self::read_all`] (`None` = unlimited).
    max_body_bytes: Option<usize>,
    /// Optional declared `Content-Length` from response headers for O(1) pre-check in [`Self::read_all`].
    declared_content_length: Option<u64>,
}

impl fmt::Debug for ResponseBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponseBody")
            .field("max_body_bytes", &self.max_body_bytes)
            .field("declared_content_length", &self.declared_content_length)
            .finish()
    }
}

impl ResponseBody {
    /// Creates an empty response body.
    pub fn empty() -> Self {
        Self {
            inner: Mutex::new(ResponseBodyInner::Buffered(Some(Bytes::new()))),
            max_body_bytes: Some(DEFAULT_MAX_BODY_BYTES),
            declared_content_length: Some(0),
        }
    }

    /// Creates a buffered response body from bytes.
    pub fn from_bytes(bytes: impl Into<Bytes>) -> Self {
        let bytes = bytes.into();
        let len = bytes.len() as u64;
        Self {
            inner: Mutex::new(ResponseBodyInner::Buffered(Some(bytes))),
            max_body_bytes: Some(DEFAULT_MAX_BODY_BYTES),
            declared_content_length: Some(len),
        }
    }

    /// Creates a streaming response body.
    pub fn from_stream<S>(stream: S) -> Self
    where
        S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static,
    {
        Self {
            inner: Mutex::new(ResponseBodyInner::Stream(Some(Box::pin(stream)))),
            max_body_bytes: Some(DEFAULT_MAX_BODY_BYTES),
            declared_content_length: None,
        }
    }

    /// Creates a buffered response body owning native `ntex::util::Bytes` without copying.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn from_ntex_bytes(bytes: ntex::util::Bytes) -> Self {
        let len = bytes.len() as u64;
        Self {
            inner: Mutex::new(ResponseBodyInner::NtexBuffered(Some(bytes))),
            max_body_bytes: Some(DEFAULT_MAX_BODY_BYTES),
            declared_content_length: Some(len),
        }
    }

    /// Creates a streaming response body carrying [`BodyChunk`] items without copying.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn from_ntex_stream<S>(stream: S) -> Self
    where
        S: Stream<Item = Result<BodyChunk, HttpError>> + Send + 'static,
    {
        Self {
            inner: Mutex::new(ResponseBodyInner::NtexStream(Some(Box::pin(stream)))),
            max_body_bytes: Some(DEFAULT_MAX_BODY_BYTES),
            declared_content_length: None,
        }
    }

    /// Configures the maximum byte limit enforced by [`Self::read_all`]
    /// (`None` or `Some(0)` disables the limit).
    pub fn with_max_body_bytes(mut self, max_body_bytes: Option<usize>) -> Self {
        self.max_body_bytes = max_body_bytes.filter(|&n| n > 0);
        self
    }

    /// Updates the maximum byte limit enforced by [`Self::read_all`]
    /// (`None` or `Some(0)` disables the limit).
    pub fn set_max_body_bytes(&mut self, max_body_bytes: Option<usize>) {
        self.max_body_bytes = max_body_bytes.filter(|&n| n > 0);
    }

    /// Updates the declared `Content-Length` hint used for O(1) overflow rejection in [`Self::read_all`].
    pub(crate) fn set_declared_content_length(&mut self, content_length: Option<u64>) {
        self.declared_content_length = content_length;
    }

    /// Returns the active [`Self::read_all`] byte limit, or `None` when disabled.
    pub fn max_body_bytes(&self) -> Option<usize> {
        self.max_body_bytes
    }

    /// Returns `true` if this body is a buffered buffer known to be empty (0 bytes).
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn is_known_empty(&self) -> bool {
        let guard = lock(&self.inner);
        match &*guard {
            ResponseBodyInner::Buffered(b) => b.as_ref().is_none_or(Bytes::is_empty),
            ResponseBodyInner::NtexBuffered(b) => b.as_ref().is_none_or(|v| v.is_empty()),
            ResponseBodyInner::Stream(s) => s.is_none(),
            ResponseBodyInner::NtexStream(s) => s.is_none(),
        }
    }

    /// Replaces the inner body with a wrapped streaming body (e.g. streaming decompression)
    /// and clears `declared_content_length`.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn replace_with_stream(
        &mut self,
        stream: BoxByteStream,
        max_body_bytes: Option<usize>,
    ) {
        *lock(&self.inner) = ResponseBodyInner::Stream(Some(stream));
        self.max_body_bytes = max_body_bytes.filter(|&n| n > 0);
        self.declared_content_length = None;
    }

    /// Attaches an [`AbortSubscription`] to a streaming response body so the
    /// subscription stays alive while chunks are being read and unregisters
    /// immediately once the stream completes, is cancelled, or is dropped.
    ///
    /// For already-buffered or empty bodies, `guard` is dropped immediately.
    pub(crate) fn attach_abort_guard(&mut self, guard: AbortSubscription) {
        let mut inner = lock(&self.inner);
        match &mut *inner {
            ResponseBodyInner::Stream(slot) => {
                if let Some(stream) = slot.take() {
                    *slot = Some(Box::pin(AbortGuardedStream {
                        inner: stream,
                        guard: Some(guard),
                    }));
                }
            }
            #[cfg(not(target_arch = "wasm32"))]
            ResponseBodyInner::NtexStream(slot) => {
                if let Some(stream) = slot.take() {
                    *slot = Some(Box::pin(AbortGuardedStream {
                        inner: stream,
                        guard: Some(guard),
                    }));
                }
            }
            ResponseBodyInner::Buffered(_) => {}
            #[cfg(not(target_arch = "wasm32"))]
            ResponseBodyInner::NtexBuffered(_) => {}
        }
    }

    /// Cancels and drops any unread stream or buffer.
    pub fn cancel(&self) {
        let mut guard = lock(&self.inner);
        match &mut *guard {
            ResponseBodyInner::Buffered(b) => {
                b.take();
            }
            ResponseBodyInner::Stream(s) => {
                s.take();
            }
            #[cfg(not(target_arch = "wasm32"))]
            ResponseBodyInner::NtexBuffered(b) => {
                b.take();
            }
            #[cfg(not(target_arch = "wasm32"))]
            ResponseBodyInner::NtexStream(s) => {
                s.take();
            }
        }
    }

    /// Takes the body as a [`BoxByteStream`].
    pub fn into_stream(&self) -> BoxByteStream {
        let mut guard = lock(&self.inner);
        match &mut *guard {
            ResponseBodyInner::Buffered(b) => match b.take() {
                Some(bytes) if !bytes.is_empty() => {
                    Box::pin(stream::once(async move { Ok(bytes) }))
                }
                _ => Box::pin(stream::empty()),
            },
            ResponseBodyInner::Stream(s) => s.take().unwrap_or_else(|| Box::pin(stream::empty())),
            #[cfg(not(target_arch = "wasm32"))]
            ResponseBodyInner::NtexBuffered(b) => match b.take() {
                Some(bytes) if !bytes.is_empty() => {
                    Box::pin(stream::once(async move { Ok(Bytes::from_owner(bytes)) }))
                }
                _ => Box::pin(stream::empty()),
            },
            #[cfg(not(target_arch = "wasm32"))]
            ResponseBodyInner::NtexStream(s) => match s.take() {
                Some(stream) => Box::pin(stream.map(|item| item.map(BodyChunk::into_bytes))),
                None => Box::pin(stream::empty()),
            },
        }
    }

    /// Takes the body as a [`BoxChunkStream`], preserving native `ntex::util::Bytes` ownership
    /// without copying.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn into_chunk_stream(&self) -> BoxChunkStream {
        let mut guard = lock(&self.inner);
        match &mut *guard {
            ResponseBodyInner::NtexBuffered(b) => match b.take() {
                Some(bytes) if !bytes.is_empty() => {
                    Box::pin(stream::once(async move { Ok(BodyChunk::Ntex(bytes)) }))
                }
                _ => Box::pin(stream::empty()),
            },
            ResponseBodyInner::NtexStream(s) => {
                s.take().unwrap_or_else(|| Box::pin(stream::empty()))
            }
            ResponseBodyInner::Buffered(b) => match b.take() {
                Some(bytes) if !bytes.is_empty() => {
                    Box::pin(stream::once(async move { Ok(BodyChunk::Bytes(bytes)) }))
                }
                _ => Box::pin(stream::empty()),
            },
            ResponseBodyInner::Stream(s) => match s.take() {
                Some(stream) => Box::pin(stream.map(|item| item.map(BodyChunk::Bytes))),
                None => Box::pin(stream::empty()),
            },
        }
    }

    /// Reads the entire response body into memory, enforcing [`Self::max_body_bytes`] in O(1)
    /// upfront (if `Content-Length` is known) and per chunk, cancelling the underlying stream
    /// immediately on overflow.
    pub async fn read_all(&self) -> Result<Bytes, HttpError> {
        if let (Some(limit), Some(declared)) = (self.max_body_bytes, self.declared_content_length)
            && declared > limit as u64
        {
            self.cancel();
            return Err(HttpError::decode_error(format!(
                "response body exceeds maximum size of {limit} bytes"
            )));
        }
        let taken = {
            let mut guard = lock(&self.inner);
            match &mut *guard {
                ResponseBodyInner::Buffered(b) => {
                    let bytes = b.take().unwrap_or_default();
                    if let Some(limit) = self.max_body_bytes
                        && bytes.len() > limit
                    {
                        return Err(HttpError::decode_error(format!(
                            "response body exceeds maximum size of {limit} bytes"
                        )));
                    }
                    return Ok(bytes);
                }
                #[cfg(not(target_arch = "wasm32"))]
                ResponseBodyInner::NtexBuffered(b) => {
                    let bytes = b.take().map(Bytes::from_owner).unwrap_or_default();
                    if let Some(limit) = self.max_body_bytes
                        && bytes.len() > limit
                    {
                        return Err(HttpError::decode_error(format!(
                            "response body exceeds maximum size of {limit} bytes"
                        )));
                    }
                    return Ok(bytes);
                }
                ResponseBodyInner::Stream(s) => s.take(),
                #[cfg(not(target_arch = "wasm32"))]
                ResponseBodyInner::NtexStream(s) => s.take().map(|stream| {
                    Box::pin(stream.map(|item| item.map(BodyChunk::into_bytes))) as BoxByteStream
                }),
            }
        };
        let Some(mut stream) = taken else {
            return Ok(Bytes::new());
        };
        let mut out = Vec::new();
        while let Some(chunk) = stream.next().await {
            let bytes = chunk?;
            if let Some(limit) = self.max_body_bytes
                && out.len().saturating_add(bytes.len()) > limit
            {
                drop(stream);
                return Err(HttpError::decode_error(format!(
                    "response body exceeds maximum size of {limit} bytes"
                )));
            }
            out.extend_from_slice(&bytes);
        }
        Ok(Bytes::from(out))
    }
}

/// Raw HTTP response returned by `Http::request` and passed to `http/fetch` listeners.
pub struct HttpResponse {
    pub url: String,
    pub status: u16,
    pub status_text: String,
    pub headers: HttpHeaders,
    pub body: ResponseBody,
    pub(crate) meta: Option<HttpRequestMeta>,
    pub(crate) max_sse_event_bytes: Option<usize>,
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponse")
            .field("url", &self.url)
            .field("status", &self.status)
            .field("status_text", &self.status_text)
            .field("headers", &self.headers)
            .field("max_body_bytes", &self.body.max_body_bytes())
            .field("max_sse_event_bytes", &self.max_sse_event_bytes)
            .finish()
    }
}

impl HttpResponse {
    /// Creates a new [`HttpResponse`] with a buffered body.
    pub fn new(status: u16, status_text: impl Into<String>, body: impl Into<Bytes>) -> Self {
        Self {
            url: String::new(),
            status,
            status_text: status_text.into(),
            headers: HttpHeaders::new(),
            body: ResponseBody::from_bytes(body),
            meta: None,
            max_sse_event_bytes: Some(DEFAULT_MAX_SSE_EVENT_BYTES),
        }
    }

    /// Creates a new [`HttpResponse`] with an empty body.
    pub fn empty(status: u16, status_text: impl Into<String>) -> Self {
        Self {
            url: String::new(),
            status,
            status_text: status_text.into(),
            headers: HttpHeaders::new(),
            body: ResponseBody::empty(),
            meta: None,
            max_sse_event_bytes: Some(DEFAULT_MAX_SSE_EVENT_BYTES),
        }
    }

    /// Creates a new [`HttpResponse`] backed by a live byte stream.
    pub fn streaming<S>(
        status: u16,
        status_text: impl Into<String>,
        headers: HttpHeaders,
        stream: S,
    ) -> Self
    where
        S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static,
    {
        let content_length = parse_content_length_header(&headers);
        let mut body = ResponseBody::from_stream(stream);
        body.set_declared_content_length(content_length);
        Self {
            url: String::new(),
            status,
            status_text: status_text.into(),
            headers,
            body,
            meta: None,
            max_sse_event_bytes: Some(DEFAULT_MAX_SSE_EVENT_BYTES),
        }
    }

    /// Creates a new [`HttpResponse`] backed by a native `ntex::util::Bytes` buffer.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn from_ntex_bytes(
        status: u16,
        status_text: impl Into<String>,
        bytes: ntex::util::Bytes,
    ) -> Self {
        Self {
            url: String::new(),
            status,
            status_text: status_text.into(),
            headers: HttpHeaders::new(),
            body: ResponseBody::from_ntex_bytes(bytes),
            meta: None,
            max_sse_event_bytes: Some(DEFAULT_MAX_SSE_EVENT_BYTES),
        }
    }

    /// Creates a new [`HttpResponse`] backed by a live [`BodyChunk`] stream.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn streaming_ntex<S>(
        status: u16,
        status_text: impl Into<String>,
        headers: HttpHeaders,
        stream: S,
    ) -> Self
    where
        S: Stream<Item = Result<BodyChunk, HttpError>> + Send + 'static,
    {
        let content_length = parse_content_length_header(&headers);
        let mut body = ResponseBody::from_ntex_stream(stream);
        body.set_declared_content_length(content_length);
        Self {
            url: String::new(),
            status,
            status_text: status_text.into(),
            headers,
            body,
            meta: None,
            max_sse_event_bytes: Some(DEFAULT_MAX_SSE_EVENT_BYTES),
        }
    }

    /// Sets the response URL.
    pub fn with_url(mut self, url: impl Into<String>) -> Self {
        self.url = url.into();
        self
    }

    /// Sets a response header.
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.set(name, value);
        if let Some(cl) = parse_content_length_header(&self.headers) {
            self.body.set_declared_content_length(Some(cl));
        }
        self
    }

    /// Sets the full response header map.
    pub fn with_headers(mut self, headers: HttpHeaders) -> Self {
        self.headers = headers;
        if let Some(cl) = parse_content_length_header(&self.headers) {
            self.body.set_declared_content_length(Some(cl));
        }
        self
    }

    /// Configures the maximum buffered response body size (`None` or `Some(0)` disables).
    pub fn with_max_body_bytes(mut self, max_body_bytes: Option<usize>) -> Self {
        self.body.set_max_body_bytes(max_body_bytes);
        self
    }

    /// Configures the maximum SSE event/line buffer size (`None` or `Some(0)` disables).
    pub fn with_max_sse_event_bytes(mut self, max_sse_event_bytes: Option<usize>) -> Self {
        self.max_sse_event_bytes = max_sse_event_bytes.filter(|&n| n > 0);
        self
    }

    /// Propagates resolved consumer-layer body and SSE limits onto this response.
    pub(crate) fn apply_consumer_limits(
        &mut self,
        max_body_bytes: Option<usize>,
        max_sse_event_bytes: Option<usize>,
    ) {
        self.body.set_max_body_bytes(max_body_bytes);
        if let Some(cl) = parse_content_length_header(&self.headers) {
            self.body.set_declared_content_length(Some(cl));
        }
        self.max_sse_event_bytes = max_sse_event_bytes.filter(|&n| n > 0);
    }

    /// Reads the response body as raw bytes.
    pub async fn bytes(&self) -> Result<Bytes, HttpError> {
        self.body.read_all().await
    }

    /// Reads the response body as a UTF-8 string.
    pub async fn text(&self) -> Result<String, HttpError> {
        let bytes = self.body.read_all().await?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// Reads and parses the response body as external HTTP `application/json` directly into `T`.
    pub async fn json<T: DeserializeOwned>(&self) -> Result<T, HttpError> {
        let bytes = self.body.read_all().await?;
        decode_json_bytes(&bytes)
    }

    /// Reads and validates the response body as external HTTP `application/json` bytes
    /// without allocating a DOM tree.
    pub async fn json_bytes(&self) -> Result<Bytes, HttpError> {
        let bytes = self.body.read_all().await?;
        validate_json_bytes(&bytes)?;
        Ok(bytes)
    }

    /// Consumes the response body as a raw byte stream.
    pub fn stream(&self) -> BoxByteStream {
        self.body.into_stream()
    }

    /// Consumes the response body as a [`BoxChunkStream`], preserving native `ntex::util::Bytes`
    /// chunks without copying.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn chunk_stream(&self) -> BoxChunkStream {
        self.body.into_chunk_stream()
    }

    /// Consumes the response body as a parsed WHATWG Server-Sent Events stream.
    pub fn event_stream(&self) -> EventStream {
        parse_event_stream_with_limit(self.body.into_stream(), self.max_sse_event_bytes)
    }

    /// Cancels any unread response body stream.
    pub fn cancel(&self) {
        self.body.cancel();
    }
}

pub(crate) fn parse_content_length_header(headers: &HttpHeaders) -> Option<u64> {
    let raw = headers.get("content-length")?.trim();
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    raw.parse::<u64>().ok()
}

/// Decoded response value produced by shorthand methods when using default or built-in decoders.
pub enum DecodedValue {
    /// Validated raw `application/json` bytes (decoded lazily into typed structs without DOM allocation).
    Json(Bytes),
    Text(String),
    Bytes(Bytes),
    Headers(HttpHeaders),
    Stream(BoxByteStream),
    EventStream(EventStream),
}

impl fmt::Debug for DecodedValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Json(b) => f.debug_tuple("DecodedValue::Json").field(&b.len()).finish(),
            Self::Text(s) => f.debug_tuple("DecodedValue::Text").field(s).finish(),
            Self::Bytes(b) => f
                .debug_tuple("DecodedValue::Bytes")
                .field(&b.len())
                .finish(),
            Self::Headers(h) => f.debug_tuple("DecodedValue::Headers").field(h).finish(),
            Self::Stream(_) => f.write_str("DecodedValue::Stream(..)"),
            Self::EventStream(_) => f.write_str("DecodedValue::EventStream(..)"),
        }
    }
}

impl DecodedValue {
    /// Serializes a typed value into [`DecodedValue::Json`] bytes without DOM allocation.
    pub fn from_json<T: Serialize + ?Sized>(value: &T) -> Result<Self, HttpError> {
        Ok(Self::Json(encode_json_bytes(value)?))
    }

    /// Extracts the decoded text string, if `Self::Text`.
    pub fn into_text(self) -> Result<String, HttpError> {
        match self {
            Self::Text(s) => Ok(s),
            other => Err(HttpError::decode_error(format!(
                "expected text response, got {other:?}"
            ))),
        }
    }

    /// Deserializes the decoded JSON payload directly into `T`, if `Self::Json`.
    pub fn into_json<T: DeserializeOwned>(self) -> Result<T, HttpError> {
        match self {
            Self::Json(bytes) => decode_json_bytes(&bytes),
            other => Err(HttpError::decode_error(format!(
                "expected JSON response, got {other:?}"
            ))),
        }
    }

    /// Extracts the raw validated JSON bytes, if `Self::Json`.
    pub fn into_json_bytes(self) -> Result<Bytes, HttpError> {
        match self {
            Self::Json(bytes) => Ok(bytes),
            other => Err(HttpError::decode_error(format!(
                "expected JSON response, got {other:?}"
            ))),
        }
    }

    /// Extracts the decoded raw bytes, if `Self::Bytes`.
    pub fn into_bytes(self) -> Result<Bytes, HttpError> {
        match self {
            Self::Bytes(b) => Ok(b),
            other => Err(HttpError::decode_error(format!(
                "expected bytes response, got {other:?}"
            ))),
        }
    }

    /// Extracts the response headers, if `Self::Headers`.
    pub fn into_headers(self) -> Result<HttpHeaders, HttpError> {
        match self {
            Self::Headers(h) => Ok(h),
            other => Err(HttpError::decode_error(format!(
                "expected headers response, got {other:?}"
            ))),
        }
    }

    /// Extracts the byte stream, if `Self::Stream`.
    pub fn into_stream(self) -> Result<BoxByteStream, HttpError> {
        match self {
            Self::Stream(s) => Ok(s),
            other => Err(HttpError::decode_error(format!(
                "expected stream response, got {other:?}"
            ))),
        }
    }

    /// Extracts the Server-Sent Events stream, if `Self::EventStream`.
    pub fn into_event_stream(self) -> Result<EventStream, HttpError> {
        match self {
            Self::EventStream(s) => Ok(s),
            other => Err(HttpError::decode_error(format!(
                "expected event-stream response, got {other:?}"
            ))),
        }
    }
}

#[derive(Debug)]
struct FormSerError(String);

impl fmt::Display for FormSerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for FormSerError {}

impl serde::ser::Error for FormSerError {
    fn custom<T: fmt::Display>(msg: T) -> Self {
        Self(msg.to_string())
    }
}

/// Encodes a `serde::Serialize` struct, map, or sequence of `(key, value)` pairs into
/// `application/x-www-form-urlencoded` bytes using `url::form_urlencoded`.
fn encode_form_urlencoded<T: Serialize + ?Sized>(value: &T) -> Result<String, HttpError> {
    let mut ser = url::form_urlencoded::Serializer::new(String::new());
    value
        .serialize(FormTopLevelSerializer { ser: &mut ser })
        .map_err(|e| HttpError::config_error(format!("form encode failed: {e}")))?;
    Ok(ser.finish())
}

struct FormTopLevelSerializer<'a> {
    ser: &'a mut url::form_urlencoded::Serializer<'static, String>,
}

impl<'a> serde::Serializer for FormTopLevelSerializer<'a> {
    type Ok = ();
    type Error = FormSerError;
    type SerializeSeq = FormSeqSerializer<'a>;
    type SerializeTuple = FormSeqSerializer<'a>;
    type SerializeTupleStruct = serde::ser::Impossible<(), FormSerError>;
    type SerializeTupleVariant = serde::ser::Impossible<(), FormSerError>;
    type SerializeMap = FormMapSerializer<'a>;
    type SerializeStruct = FormStructSerializer<'a>;
    type SerializeStructVariant = serde::ser::Impossible<(), FormSerError>;

    fn serialize_bool(self, _: bool) -> Result<(), Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_i8(self, _: i8) -> Result<(), Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_i16(self, _: i16) -> Result<(), Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_i32(self, _: i32) -> Result<(), Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_i64(self, _: i64) -> Result<(), Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_u8(self, _: u8) -> Result<(), Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_u16(self, _: u16) -> Result<(), Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_u32(self, _: u32) -> Result<(), Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_u64(self, _: u64) -> Result<(), Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_f32(self, _: f32) -> Result<(), Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_f64(self, _: f64) -> Result<(), Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_char(self, _: char) -> Result<(), Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_str(self, _: &str) -> Result<(), Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_bytes(self, _: &[u8]) -> Result<(), Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_none(self) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<(), Self::Error> {
        value.serialize(self)
    }
    fn serialize_unit(self) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_unit_struct(self, _: &'static str) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_unit_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
    ) -> Result<(), Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        value.serialize(self)
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: &T,
    ) -> Result<(), Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
        Ok(FormSeqSerializer { ser: self.ser })
    }
    fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, Self::Error> {
        Ok(FormSeqSerializer { ser: self.ser })
    }
    fn serialize_tuple_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
    fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
        Ok(FormMapSerializer {
            ser: self.ser,
            pending_key: None,
        })
    }
    fn serialize_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        Ok(FormStructSerializer { ser: self.ser })
    }
    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        Err(FormSerError(
            "top-level form value must be a struct, map, or pair sequence".into(),
        ))
    }
}

struct FormStructSerializer<'a> {
    ser: &'a mut url::form_urlencoded::Serializer<'static, String>,
}

impl serde::ser::SerializeStruct for FormStructSerializer<'_> {
    type Ok = ();
    type Error = FormSerError;

    fn serialize_field<T: ?Sized + Serialize>(
        &mut self,
        key: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        if let Some(val) = value.serialize(FormScalarSerializer)? {
            self.ser.append_pair(key, &val);
        }
        Ok(())
    }

    fn end(self) -> Result<(), Self::Error> {
        Ok(())
    }
}

struct FormMapSerializer<'a> {
    ser: &'a mut url::form_urlencoded::Serializer<'static, String>,
    pending_key: Option<String>,
}

impl serde::ser::SerializeMap for FormMapSerializer<'_> {
    type Ok = ();
    type Error = FormSerError;

    fn serialize_key<T: ?Sized + Serialize>(&mut self, key: &T) -> Result<(), Self::Error> {
        self.pending_key = key.serialize(FormScalarSerializer)?;
        Ok(())
    }

    fn serialize_value<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        let Some(key) = self.pending_key.take() else {
            return Err(FormSerError("missing form map key".into()));
        };
        if let Some(val) = value.serialize(FormScalarSerializer)? {
            self.ser.append_pair(&key, &val);
        }
        Ok(())
    }

    fn end(self) -> Result<(), Self::Error> {
        Ok(())
    }
}

struct FormSeqSerializer<'a> {
    ser: &'a mut url::form_urlencoded::Serializer<'static, String>,
}

impl serde::ser::SerializeSeq for FormSeqSerializer<'_> {
    type Ok = ();
    type Error = FormSerError;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        value.serialize(FormPairSerializer { ser: self.ser })
    }

    fn end(self) -> Result<(), Self::Error> {
        Ok(())
    }
}

impl serde::ser::SerializeTuple for FormSeqSerializer<'_> {
    type Ok = ();
    type Error = FormSerError;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        value.serialize(FormPairSerializer { ser: self.ser })
    }

    fn end(self) -> Result<(), Self::Error> {
        Ok(())
    }
}

struct FormPairSerializer<'a> {
    ser: &'a mut url::form_urlencoded::Serializer<'static, String>,
}

impl<'a> serde::Serializer for FormPairSerializer<'a> {
    type Ok = ();
    type Error = FormSerError;
    type SerializeSeq = serde::ser::Impossible<(), FormSerError>;
    type SerializeTuple = FormTuplePairSerializer<'a>;
    type SerializeTupleStruct = serde::ser::Impossible<(), FormSerError>;
    type SerializeTupleVariant = serde::ser::Impossible<(), FormSerError>;
    type SerializeMap = serde::ser::Impossible<(), FormSerError>;
    type SerializeStruct = serde::ser::Impossible<(), FormSerError>;
    type SerializeStructVariant = serde::ser::Impossible<(), FormSerError>;

    fn serialize_bool(self, _: bool) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_i8(self, _: i8) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_i16(self, _: i16) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_i32(self, _: i32) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_i64(self, _: i64) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_u8(self, _: u8) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_u16(self, _: u16) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_u32(self, _: u32) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_u64(self, _: u64) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_f32(self, _: f32) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_f64(self, _: f64) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_char(self, _: char) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_str(self, _: &str) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_bytes(self, _: &[u8]) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_none(self) -> Result<(), Self::Error> {
        Ok(())
    }
    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<(), Self::Error> {
        value.serialize(self)
    }
    fn serialize_unit(self) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_unit_struct(self, _: &'static str) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_unit_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
    ) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        value: &T,
    ) -> Result<(), Self::Error> {
        value.serialize(self)
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: &T,
    ) -> Result<(), Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_tuple(self, len: usize) -> Result<Self::SerializeTuple, Self::Error> {
        if len != 2 {
            return Err(FormSerError(
                "form sequence elements must be 2-element (key, value) tuples".into(),
            ));
        }
        Ok(FormTuplePairSerializer {
            ser: self.ser,
            key: None,
            value: None,
            index: 0,
        })
    }
    fn serialize_tuple_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        Err(FormSerError(
            "form sequence elements must be (key, value) pairs".into(),
        ))
    }
}

struct FormTuplePairSerializer<'a> {
    ser: &'a mut url::form_urlencoded::Serializer<'static, String>,
    key: Option<String>,
    value: Option<String>,
    index: usize,
}

impl serde::ser::SerializeTuple for FormTuplePairSerializer<'_> {
    type Ok = ();
    type Error = FormSerError;

    fn serialize_element<T: ?Sized + Serialize>(&mut self, value: &T) -> Result<(), Self::Error> {
        match self.index {
            0 => self.key = value.serialize(FormScalarSerializer)?,
            1 => self.value = value.serialize(FormScalarSerializer)?,
            _ => {
                return Err(FormSerError(
                    "form sequence tuple must have exactly 2 elements".into(),
                ));
            }
        }
        self.index += 1;
        Ok(())
    }

    fn end(self) -> Result<(), Self::Error> {
        if let (Some(k), Some(v)) = (self.key, self.value) {
            self.ser.append_pair(&k, &v);
        }
        Ok(())
    }
}

struct FormScalarSerializer;

impl serde::Serializer for FormScalarSerializer {
    type Ok = Option<String>;
    type Error = FormSerError;
    type SerializeSeq = serde::ser::Impossible<Self::Ok, FormSerError>;
    type SerializeTuple = serde::ser::Impossible<Self::Ok, FormSerError>;
    type SerializeTupleStruct = serde::ser::Impossible<Self::Ok, FormSerError>;
    type SerializeTupleVariant = serde::ser::Impossible<Self::Ok, FormSerError>;
    type SerializeMap = serde::ser::Impossible<Self::Ok, FormSerError>;
    type SerializeStruct = serde::ser::Impossible<Self::Ok, FormSerError>;
    type SerializeStructVariant = serde::ser::Impossible<Self::Ok, FormSerError>;

    fn serialize_bool(self, v: bool) -> Result<Self::Ok, Self::Error> {
        Ok(Some(if v { "true" } else { "false" }.to_owned()))
    }
    fn serialize_i8(self, v: i8) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_string()))
    }
    fn serialize_i16(self, v: i16) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_string()))
    }
    fn serialize_i32(self, v: i32) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_string()))
    }
    fn serialize_i64(self, v: i64) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_string()))
    }
    fn serialize_u8(self, v: u8) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_string()))
    }
    fn serialize_u16(self, v: u16) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_string()))
    }
    fn serialize_u32(self, v: u32) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_string()))
    }
    fn serialize_u64(self, v: u64) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_string()))
    }
    fn serialize_f32(self, v: f32) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_string()))
    }
    fn serialize_f64(self, v: f64) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_string()))
    }
    fn serialize_char(self, v: char) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_string()))
    }
    fn serialize_str(self, v: &str) -> Result<Self::Ok, Self::Error> {
        Ok(Some(v.to_owned()))
    }
    fn serialize_bytes(self, v: &[u8]) -> Result<Self::Ok, Self::Error> {
        let s = std::str::from_utf8(v)
            .map_err(|_| FormSerError("form field bytes must be valid UTF-8".into()))?;
        Ok(Some(s.to_owned()))
    }
    fn serialize_none(self) -> Result<Self::Ok, Self::Error> {
        Ok(None)
    }
    fn serialize_some<T: ?Sized + Serialize>(self, value: &T) -> Result<Self::Ok, Self::Error> {
        value.serialize(self)
    }
    fn serialize_unit(self) -> Result<Self::Ok, Self::Error> {
        Ok(None)
    }
    fn serialize_unit_struct(self, _: &'static str) -> Result<Self::Ok, Self::Error> {
        Ok(None)
    }
    fn serialize_unit_variant(
        self,
        _: &'static str,
        _: u32,
        variant: &'static str,
    ) -> Result<Self::Ok, Self::Error> {
        Ok(Some(variant.to_owned()))
    }
    fn serialize_newtype_struct<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        value: &T,
    ) -> Result<Self::Ok, Self::Error> {
        value.serialize(self)
    }
    fn serialize_newtype_variant<T: ?Sized + Serialize>(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: &T,
    ) -> Result<Self::Ok, Self::Error> {
        Err(FormSerError(
            "nested variant values are not supported in form-urlencoded".into(),
        ))
    }
    fn serialize_seq(self, _: Option<usize>) -> Result<Self::SerializeSeq, Self::Error> {
        Err(FormSerError(
            "nested sequences are not supported in form-urlencoded".into(),
        ))
    }
    fn serialize_tuple(self, _: usize) -> Result<Self::SerializeTuple, Self::Error> {
        Err(FormSerError(
            "nested tuples are not supported in form-urlencoded".into(),
        ))
    }
    fn serialize_tuple_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleStruct, Self::Error> {
        Err(FormSerError(
            "nested tuple structs are not supported in form-urlencoded".into(),
        ))
    }
    fn serialize_tuple_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeTupleVariant, Self::Error> {
        Err(FormSerError(
            "nested tuple variants are not supported in form-urlencoded".into(),
        ))
    }
    fn serialize_map(self, _: Option<usize>) -> Result<Self::SerializeMap, Self::Error> {
        Err(FormSerError(
            "nested maps are not supported in form-urlencoded".into(),
        ))
    }
    fn serialize_struct(
        self,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStruct, Self::Error> {
        Err(FormSerError(
            "nested structs are not supported in form-urlencoded".into(),
        ))
    }
    fn serialize_struct_variant(
        self,
        _: &'static str,
        _: u32,
        _: &'static str,
        _: usize,
    ) -> Result<Self::SerializeStructVariant, Self::Error> {
        Err(FormSerError(
            "nested struct variants are not supported in form-urlencoded".into(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use serde::{Deserialize, Serialize, Serializer};

    use super::*;
    use crate::error::HttpErrorCode;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct SamplePayload {
        id: u64,
        name: String,
        active: bool,
    }

    struct CountingPayload<'a> {
        inner: &'a SamplePayload,
        serialize_calls: &'a AtomicUsize,
    }

    impl Serialize for CountingPayload<'_> {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            self.serialize_calls.fetch_add(1, Ordering::SeqCst);
            self.inner.serialize(serializer)
        }
    }

    struct FailingSerialize;

    impl Serialize for FailingSerialize {
        fn serialize<S: Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
            Err(serde::ser::Error::custom("intentional serialize failure"))
        }
    }

    #[test]
    fn request_body_json_serializes_once_and_encodes_buffered_in_o1() {
        let payload = SamplePayload {
            id: 42,
            name: "cordis".to_owned(),
            active: true,
        };
        let calls = AtomicUsize::new(0);
        let counting = CountingPayload {
            inner: &payload,
            serialize_calls: &calls,
        };

        let body = RequestBody::json(&counting).unwrap();
        assert_eq!(
            calls.load(Ordering::SeqCst),
            1,
            "RequestBody::json must serialize the payload in a single pass"
        );
        assert_eq!(body.default_content_type(), Some("application/json"));

        // Repeated encode_buffered calls (e.g. across HTTP retries) must not re-serialize
        // and must share the same underlying Bytes buffer in O(1) time.
        let (ct1, bytes1) = body.encode_buffered().unwrap();
        let (ct2, bytes2) = body.encode_buffered().unwrap();
        let cloned = body.clone();
        let (ct3, bytes3) = cloned.encode_buffered().unwrap();

        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(ct1, Some("application/json"));
        assert_eq!(ct2, Some("application/json"));
        assert_eq!(ct3, Some("application/json"));
        assert_eq!(bytes1, bytes2);
        assert_eq!(bytes1, bytes3);
        assert_eq!(bytes1.as_ptr(), bytes2.as_ptr());
        assert_eq!(bytes1.as_ptr(), bytes3.as_ptr());

        let decoded: SamplePayload = decode_json_bytes(&bytes1).unwrap();
        assert_eq!(decoded, payload);
    }

    #[test]
    fn request_body_json_propagates_serialize_error_as_config_error() {
        let err = RequestBody::json(&FailingSerialize).unwrap_err();
        assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
        assert!(
            err.to_string().contains("JSON encode failed"),
            "unexpected error message: {err}"
        );
    }

    #[test]
    fn decoded_value_json_round_trip_and_invalid_payloads() {
        let payload = SamplePayload {
            id: 7,
            name: "fast-json".to_owned(),
            active: false,
        };

        let encoded = DecodedValue::from_json(&payload).unwrap();
        let raw_bytes = encoded.into_json_bytes().unwrap();
        let decoded: SamplePayload = DecodedValue::Json(raw_bytes).into_json().unwrap();
        assert_eq!(decoded, payload);

        let syntax_err = DecodedValue::Json(Bytes::from_static(b"{invalid"))
            .into_json::<SamplePayload>()
            .unwrap_err();
        assert_eq!(syntax_err.code(), Some(HttpErrorCode::DecodeError));

        let utf8_err = DecodedValue::Json(Bytes::from_static(&[0xff, 0xfe, 0xfd]))
            .into_json::<SamplePayload>()
            .unwrap_err();
        assert_eq!(utf8_err.code(), Some(HttpErrorCode::DecodeError));

        let wrong_variant = DecodedValue::Text("hello".to_owned())
            .into_json::<SamplePayload>()
            .unwrap_err();
        assert_eq!(wrong_variant.code(), Some(HttpErrorCode::DecodeError));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn http_response_json_and_json_bytes_decode_and_reject_invalid_inputs() {
        let payload = SamplePayload {
            id: 99,
            name: "sonic".to_owned(),
            active: true,
        };
        let encoded = encode_json_bytes(&payload).unwrap();

        let ok_resp = HttpResponse::new(200, "OK", encoded.clone());
        let decoded: SamplePayload = ok_resp.json().await.unwrap();
        assert_eq!(decoded, payload);

        let ok_bytes_resp = HttpResponse::new(200, "OK", encoded.clone());
        let validated = ok_bytes_resp.json_bytes().await.unwrap();
        assert_eq!(validated, encoded);

        let invalid_json_resp = HttpResponse::new(200, "OK", Bytes::from_static(b"{\"id\":}"));
        let err = invalid_json_resp.json::<SamplePayload>().await.unwrap_err();
        assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

        let invalid_utf8_resp =
            HttpResponse::new(200, "OK", Bytes::from_static(&[b'"', 0xff, 0xfe, b'"']));
        let err = invalid_utf8_resp.json::<SamplePayload>().await.unwrap_err();
        assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

        let invalid_json_bytes_resp = HttpResponse::new(200, "OK", Bytes::from_static(b"[1, 2,"));
        let err = invalid_json_bytes_resp.json_bytes().await.unwrap_err();
        assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

        let invalid_utf8_bytes_resp =
            HttpResponse::new(200, "OK", Bytes::from_static(&[0x80, 0x81]));
        let err = invalid_utf8_bytes_resp.json_bytes().await.unwrap_err();
        assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn body_chunk_and_request_body_preserve_native_ntex_ownership_and_fallback_foreign_bytes()
    {
        // Native ntex::util::Bytes passthrough preserves exact heap backing pointer (zero-copy).
        // Use a payload larger than ntex-bytes inline small-buffer storage so it is heap-backed.
        let native_payload = vec![b'z'; 256];
        let native_buf = ntex::util::Bytes::copy_from_slice(&native_payload);
        let native_ptr = native_buf.as_ptr();

        let chunk = BodyChunk::Ntex(native_buf.clone());
        let via_to_ntex = chunk.to_ntex();
        assert_eq!(via_to_ntex.as_ptr(), native_ptr);
        let via_into_ntex = chunk.into_ntex();
        assert_eq!(via_into_ntex.as_ptr(), native_ptr);

        // Buffered RequestBody::ntex_bytes avoids copy_from_slice.
        let req_native = RequestBody::ntex_bytes(native_buf.clone());
        let (_, encoded_ntex) = req_native.encode_buffered_ntex().unwrap();
        assert_eq!(encoded_ntex.as_ptr(), native_ptr);
        assert_eq!(encoded_ntex.as_ref(), native_payload.as_slice());

        // Foreign bytes::Bytes falls back to single-copy copy_from_slice.
        let foreign = Bytes::from(vec![b'f', b'o', b'r', b'e', b'i', b'g', b'n']);
        let foreign_ptr = foreign.as_ptr();
        let foreign_chunk = BodyChunk::Bytes(foreign.clone());
        let converted = foreign_chunk.into_ntex();
        assert_eq!(converted.as_ref(), b"foreign");
        assert_ne!(converted.as_ptr(), foreign_ptr);

        let req_foreign = RequestBody::bytes(foreign.clone());
        let (_, encoded_foreign) = req_foreign.encode_buffered_ntex().unwrap();
        assert_eq!(encoded_foreign.as_ref(), b"foreign");
        assert_ne!(encoded_foreign.as_ptr(), foreign_ptr);

        // Streaming RequestBody::ntex_stream preserves native pointer and falls back for foreign chunks.
        let ntex_stream = RequestBody::ntex_stream(stream::iter(vec![
            Ok(BodyChunk::Ntex(native_buf.clone())),
            Ok(BodyChunk::Bytes(foreign.clone())),
        ]));
        assert!(ntex_stream.is_stream());
        let mut taken = ntex_stream.take_ntex_stream().unwrap();
        let c1 = taken.next().await.unwrap().unwrap();
        assert_eq!(c1.as_ptr(), native_ptr);
        let c2 = taken.next().await.unwrap().unwrap();
        assert_eq!(c2.as_ref(), b"foreign");
        assert_ne!(c2.as_ptr(), foreign_ptr);
        assert!(taken.next().await.is_none());

        // ResponseBody::from_ntex_bytes preserves native pointer via into_chunk_stream.
        let resp = HttpResponse::from_ntex_bytes(200, "OK", native_buf.clone());
        let mut resp_chunks = resp.chunk_stream();
        match resp_chunks.next().await.unwrap().unwrap() {
            BodyChunk::Ntex(b) => assert_eq!(b.as_ptr(), native_ptr),
            other => panic!("expected BodyChunk::Ntex, got {other:?}"),
        }
    }
}
