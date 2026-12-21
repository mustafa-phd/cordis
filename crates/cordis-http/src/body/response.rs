use std::fmt;
use std::pin::Pin;
use std::sync::Mutex;

use bytes::Bytes;
use cordis_core::lock::lock;
use futures_util::{Stream, StreamExt, stream};
use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::config::{DEFAULT_MAX_BODY_BYTES, DEFAULT_MAX_SSE_EVENT_BYTES, HttpHeaders};
use crate::error::HttpError;
use crate::event_stream::{EventStream, parse_unpin_event_stream_with_limit};
use crate::events::AbortSubscription;

#[cfg(not(target_arch = "wasm32"))]
use super::request::{BodyChunk, BoxChunkStream};
use super::request::{
    BoxByteStream, HttpRequestMeta, decode_json_bytes, encode_json_bytes, validate_json_bytes,
};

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

enum ResponseStream {
    Empty,
    Single(Option<Bytes>),
    Bytes(BoxByteStream),
    #[cfg(not(target_arch = "wasm32"))]
    Ntex(BoxChunkStream),
}

impl Stream for ResponseStream {
    type Item = Result<Bytes, HttpError>;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        match &mut *self {
            Self::Empty => std::task::Poll::Ready(None),
            Self::Single(bytes) => std::task::Poll::Ready(bytes.take().map(Ok)),
            Self::Bytes(stream) => stream.as_mut().poll_next(cx),
            #[cfg(not(target_arch = "wasm32"))]
            Self::Ntex(stream) => stream
                .as_mut()
                .poll_next(cx)
                .map(|opt| opt.map(|item| item.map(BodyChunk::into_bytes))),
        }
    }
}

#[inline]
fn multi_chunk_capacity(
    declared_content_length: Option<u64>,
    max_body_bytes: Option<usize>,
    initial_len: usize,
) -> usize {
    let declared = declared_content_length
        .and_then(|n| usize::try_from(n).ok())
        .map(|n| match max_body_bytes {
            Some(limit) => n.min(limit),
            None => n,
        });
    declared.unwrap_or(initial_len).max(initial_len)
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

    /// Takes the body as an internal `Unpin` stream without double-boxing `NtexStream` or buffered bodies.
    fn take_response_stream(&self) -> ResponseStream {
        let mut guard = lock(&self.inner);
        match &mut *guard {
            ResponseBodyInner::Buffered(b) => match b.take() {
                Some(bytes) if !bytes.is_empty() => ResponseStream::Single(Some(bytes)),
                _ => ResponseStream::Empty,
            },
            ResponseBodyInner::Stream(s) => match s.take() {
                Some(stream) => ResponseStream::Bytes(stream),
                None => ResponseStream::Empty,
            },
            #[cfg(not(target_arch = "wasm32"))]
            ResponseBodyInner::NtexBuffered(b) => match b.take() {
                Some(bytes) if !bytes.is_empty() => {
                    ResponseStream::Single(Some(Bytes::from_owner(bytes)))
                }
                _ => ResponseStream::Empty,
            },
            #[cfg(not(target_arch = "wasm32"))]
            ResponseBodyInner::NtexStream(s) => match s.take() {
                Some(stream) => ResponseStream::Ntex(stream),
                None => ResponseStream::Empty,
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
                ResponseBodyInner::Stream(s) => s.take().map(ResponseStream::Bytes),
                #[cfg(not(target_arch = "wasm32"))]
                ResponseBodyInner::NtexStream(s) => s.take().map(ResponseStream::Ntex),
            }
        };
        let Some(mut stream) = taken else {
            return Ok(Bytes::new());
        };
        let mut first: Option<Bytes> = None;
        let mut out: Option<Vec<u8>> = None;
        while let Some(chunk) = stream.next().await {
            let bytes = chunk?;
            if bytes.is_empty() {
                continue;
            }
            if let Some(vec) = &mut out {
                if let Some(limit) = self.max_body_bytes
                    && vec.len().saturating_add(bytes.len()) > limit
                {
                    drop(stream);
                    return Err(HttpError::decode_error(format!(
                        "response body exceeds maximum size of {limit} bytes"
                    )));
                }
                vec.extend_from_slice(&bytes);
            } else if let Some(first_bytes) = first.take() {
                let total = first_bytes.len().saturating_add(bytes.len());
                if let Some(limit) = self.max_body_bytes
                    && total > limit
                {
                    drop(stream);
                    return Err(HttpError::decode_error(format!(
                        "response body exceeds maximum size of {limit} bytes"
                    )));
                }
                let capacity =
                    multi_chunk_capacity(self.declared_content_length, self.max_body_bytes, total);
                let mut vec = Vec::with_capacity(capacity);
                vec.extend_from_slice(&first_bytes);
                vec.extend_from_slice(&bytes);
                out = Some(vec);
            } else {
                if let Some(limit) = self.max_body_bytes
                    && bytes.len() > limit
                {
                    drop(stream);
                    return Err(HttpError::decode_error(format!(
                        "response body exceeds maximum size of {limit} bytes"
                    )));
                }
                first = Some(bytes);
            }
        }
        if let Some(vec) = out {
            Ok(Bytes::from(vec))
        } else {
            Ok(first.unwrap_or_default())
        }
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

    /// Returns `true` if the response status code is in the `2xx` (`200..300`) success range.
    #[inline]
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    /// Turns a response with a client (`4xx`) or server (`5xx`) error status into an
    /// [`HttpError`] (`HttpErrorCode::StatusError`), preserving request metadata and
    /// attaching the response to the error.
    ///
    /// Informational (`1xx`), successful (`2xx`), and redirection (`3xx`) responses are
    /// returned unchanged as `Ok(self)`.
    pub fn error_for_status(self) -> Result<Self, HttpError> {
        if (400..600).contains(&self.status) {
            let (method, url) = match &self.meta {
                Some(meta) => (Some(meta.method.clone()), Some(meta.url.clone())),
                None => (None, None),
            };
            Err(HttpError::status_error(method, url, self))
        } else {
            Ok(self)
        }
    }

    /// Validates that the response status is not a client (`4xx`) or server (`5xx`) error
    /// without consuming the response or its body.
    ///
    /// Informational (`1xx`), successful (`2xx`), and redirection (`3xx`) responses return
    /// `Ok(self)`. On `4xx`/`5xx`, returns an [`HttpError`] (`HttpErrorCode::StatusError`)
    /// carrying the status code and any recorded request method and sanitized URL.
    pub fn error_for_status_ref(&self) -> Result<&Self, HttpError> {
        if (400..600).contains(&self.status) {
            let (method, url) = match &self.meta {
                Some(meta) => (Some(meta.method.as_str()), Some(meta.url.as_str())),
                None => (None, None),
            };
            Err(HttpError::status_error_ref(method, url, self))
        } else {
            Ok(self)
        }
    }

    /// Reads the response body as raw bytes.
    pub async fn bytes(&self) -> Result<Bytes, HttpError> {
        self.body.read_all().await
    }

    /// Reads the response body as a UTF-8 string.
    pub async fn text(&self) -> Result<String, HttpError> {
        let bytes = self.body.read_all().await?;
        match String::from_utf8(Vec::from(bytes)) {
            Ok(text) => Ok(text),
            Err(err) => Ok(String::from_utf8_lossy(err.as_bytes()).into_owned()),
        }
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
        parse_unpin_event_stream_with_limit(
            self.body.take_response_stream(),
            self.max_sse_event_bytes,
        )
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::HttpErrorCode;

    #[test]
    fn multi_chunk_capacity_respects_declared_content_length_and_limit() {
        assert_eq!(multi_chunk_capacity(Some(1024), Some(2048), 100), 1024);
        assert_eq!(multi_chunk_capacity(Some(4096), Some(2048), 100), 2048);
        assert_eq!(multi_chunk_capacity(Some(50), Some(2048), 100), 100);
        assert_eq!(multi_chunk_capacity(None, Some(2048), 100), 100);
        assert_eq!(multi_chunk_capacity(Some(1024), None, 100), 1024);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn single_chunk_read_all_is_zero_copy_and_skips_empty_chunks() {
        let payload = Bytes::from(vec![b'x'; 128]);
        let orig_ptr = payload.as_ptr();
        let body = ResponseBody::from_stream(stream::iter(vec![
            Ok(Bytes::new()),
            Ok(payload),
            Ok(Bytes::new()),
        ]));

        let read = body.read_all().await.unwrap();
        assert_eq!(read.len(), 128);
        assert_eq!(read.as_ptr(), orig_ptr);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn single_chunk_ntex_stream_read_all_is_zero_copy() {
        let payload = Bytes::from(vec![b'n'; 64]);
        let orig_ptr = payload.as_ptr();
        let body = ResponseBody::from_ntex_stream(stream::iter(vec![
            Ok(BodyChunk::Bytes(Bytes::new())),
            Ok(BodyChunk::Bytes(payload)),
        ]));

        let read = body.read_all().await.unwrap();
        assert_eq!(read.len(), 64);
        assert_eq!(read.as_ptr(), orig_ptr);

        let ntex_bytes = ntex::util::Bytes::from_static(b"hello-ntex");
        let ntex_ptr = ntex_bytes.as_ptr();
        let body =
            ResponseBody::from_ntex_stream(stream::iter(vec![Ok(BodyChunk::Ntex(ntex_bytes))]));
        let read = body.read_all().await.unwrap();
        assert_eq!(read.as_ref(), b"hello-ntex");
        assert_eq!(read.as_ptr(), ntex_ptr);
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn read_all_enforces_max_body_bytes_on_single_and_multi_chunk_streams() {
        let single_over =
            ResponseBody::from_stream(stream::iter(vec![Ok(Bytes::from_static(b"123456"))]))
                .with_max_body_bytes(Some(5));
        let err = single_over.read_all().await.unwrap_err();
        assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

        let second_over = ResponseBody::from_stream(stream::iter(vec![
            Ok(Bytes::from_static(b"123")),
            Ok(Bytes::from_static(b"456")),
        ]))
        .with_max_body_bytes(Some(5));
        let err = second_over.read_all().await.unwrap_err();
        assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

        let third_over = ResponseBody::from_stream(stream::iter(vec![
            Ok(Bytes::from_static(b"12")),
            Ok(Bytes::from_static(b"34")),
            Ok(Bytes::from_static(b"56")),
        ]))
        .with_max_body_bytes(Some(5));
        let err = third_over.read_all().await.unwrap_err();
        assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn multi_chunk_read_all_concatenates_with_declared_content_length() {
        let mut body = ResponseBody::from_stream(stream::iter(vec![
            Ok(Bytes::from_static(b"hello ")),
            Ok(Bytes::from_static(b"multi ")),
            Ok(Bytes::from_static(b"chunk")),
        ]))
        .with_max_body_bytes(Some(64));
        body.set_declared_content_length(Some(17));
        let read = body.read_all().await.unwrap();
        assert_eq!(read.as_ref(), b"hello multi chunk");
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn http_response_text_handles_valid_and_invalid_utf8() {
        // Uniquely owned valid UTF-8 buffer converts in place without copying.
        let owned_vec = b"hello zero-copy utf8".to_vec();
        let orig_ptr = owned_vec.as_ptr();
        let resp = HttpResponse::new(200, "OK", owned_vec);
        let text = resp.text().await.unwrap();
        assert_eq!(text, "hello zero-copy utf8");
        assert_eq!(text.as_ptr(), orig_ptr);

        // Multi-chunk valid UTF-8 stream
        let resp = HttpResponse::streaming(
            200,
            "OK",
            HttpHeaders::new(),
            stream::iter(vec![
                Ok(Bytes::from_static("hello ".as_bytes())),
                Ok(Bytes::from_static("世界".as_bytes())),
            ]),
        );
        assert_eq!(resp.text().await.unwrap(), "hello 世界");

        // Invalid UTF-8 falls back to lossy U+FFFD replacement
        let resp = HttpResponse::new(200, "OK", b"bad \xFF\xFE bytes".to_vec());
        assert_eq!(resp.text().await.unwrap(), "bad \u{FFFD}\u{FFFD} bytes");
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn http_response_event_stream_handles_buffered_and_streaming_bodies() {
        let buffered = HttpResponse::new(200, "OK", "event: ping\ndata: buffered\n\n");
        let events: Vec<_> = buffered.event_stream().collect().await;
        assert_eq!(events.len(), 1);
        let ev = events[0].as_ref().unwrap();
        assert_eq!(ev.event, "ping");
        assert_eq!(ev.data, "buffered");

        let streaming = HttpResponse::streaming(
            200,
            "OK",
            HttpHeaders::new(),
            stream::iter(vec![
                Ok(Bytes::from_static(b"data: part1\r")),
                Ok(Bytes::from_static(b"\ndata: part2\n\n")),
            ]),
        );
        let events: Vec<_> = streaming.event_stream().collect().await;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].as_ref().unwrap().data, "part1\npart2");

        let ntex_streaming = HttpResponse::streaming_ntex(
            200,
            "OK",
            HttpHeaders::new(),
            stream::iter(vec![Ok(BodyChunk::Ntex(ntex::util::Bytes::from_static(
                b"data: from-ntex\n\n",
            )))]),
        );
        let events: Vec<_> = ntex_streaming.event_stream().collect().await;
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].as_ref().unwrap().data, "from-ntex");
    }
}
