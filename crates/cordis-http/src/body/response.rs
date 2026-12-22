use std::fmt;
use std::pin::Pin;
use std::sync::Mutex;
use std::task::{Context, Poll};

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
use super::{BodyChunk, BoxChunkStream};
use super::{
    BoxByteStream, HttpRequestMeta, decode_json_bytes, encode_json_bytes, validate_json_bytes,
};

// ---------------------------------------------------------------------------
// Response body, HttpResponse, and DecodedValue
// ---------------------------------------------------------------------------

struct AbortGuardedStream<S> {
    inner: S,
    guard: Option<AbortSubscription>,
}
impl<S: Stream + Unpin> Stream for AbortGuardedStream<S> {
    type Item = S::Item;
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let poll = Pin::new(&mut self.inner).poll_next(cx);
        if matches!(poll, Poll::Ready(None)) {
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
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        match &mut *self {
            Self::Empty => Poll::Ready(None),
            Self::Single(b) => Poll::Ready(b.take().map(Ok)),
            Self::Bytes(s) => s.as_mut().poll_next(cx),
            #[cfg(not(target_arch = "wasm32"))]
            Self::Ntex(s) => s
                .as_mut()
                .poll_next(cx)
                .map(|o| o.map(|i| i.map(BodyChunk::into_bytes))),
        }
    }
}

const MAX_BODY_PREALLOC_BYTES: usize = 1024 * 1024;

#[doc(hidden)]
#[inline]
pub fn multi_chunk_capacity(
    declared_content_length: Option<u64>,
    max_body_bytes: Option<usize>,
    initial_len: usize,
) -> usize {
    let cap = max_body_bytes.map_or(MAX_BODY_PREALLOC_BYTES, |l| l.min(MAX_BODY_PREALLOC_BYTES));
    declared_content_length
        .map(|n| n.min(cap as u64) as usize)
        .unwrap_or(initial_len)
        .max(initial_len)
}

fn body_limit_err(limit: usize) -> HttpError {
    HttpError::decode_error(format!(
        "response body exceeds maximum size of {limit} bytes"
    ))
}

/// HTTP response body supporting both buffered bytes and live streaming chunks.
pub struct ResponseBody {
    inner: Mutex<ResponseBodyInner>,
    max_body_bytes: Option<usize>,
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
    fn with_inner(inner: ResponseBodyInner, declared_content_length: Option<u64>) -> Self {
        Self {
            inner: Mutex::new(inner),
            max_body_bytes: Some(DEFAULT_MAX_BODY_BYTES),
            declared_content_length,
        }
    }

    pub fn empty() -> Self {
        Self::with_inner(ResponseBodyInner::Buffered(Some(Bytes::new())), Some(0))
    }

    pub fn from_bytes(bytes: impl Into<Bytes>) -> Self {
        let bytes = bytes.into();
        let len = bytes.len() as u64;
        Self::with_inner(ResponseBodyInner::Buffered(Some(bytes)), Some(len))
    }

    pub fn from_stream<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(
        stream: S,
    ) -> Self {
        Self::with_inner(ResponseBodyInner::Stream(Some(Box::pin(stream))), None)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn from_ntex_bytes(bytes: ntex::util::Bytes) -> Self {
        let len = bytes.len() as u64;
        Self::with_inner(ResponseBodyInner::NtexBuffered(Some(bytes)), Some(len))
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn from_ntex_stream<S: Stream<Item = Result<BodyChunk, HttpError>> + Send + 'static>(
        stream: S,
    ) -> Self {
        Self::with_inner(ResponseBodyInner::NtexStream(Some(Box::pin(stream))), None)
    }

    pub fn with_max_body_bytes(mut self, max_body_bytes: Option<usize>) -> Self {
        self.set_max_body_bytes(max_body_bytes);
        self
    }

    pub fn set_max_body_bytes(&mut self, max_body_bytes: Option<usize>) {
        self.max_body_bytes = max_body_bytes.filter(|&n| n > 0);
    }

    #[doc(hidden)]
    pub fn set_declared_content_length(&mut self, content_length: Option<u64>) {
        self.declared_content_length = content_length;
    }

    pub fn max_body_bytes(&self) -> Option<usize> {
        self.max_body_bytes
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn is_known_empty(&self) -> bool {
        match &*lock(&self.inner) {
            ResponseBodyInner::Buffered(b) => b.as_ref().is_none_or(Bytes::is_empty),
            ResponseBodyInner::NtexBuffered(b) => b.as_ref().is_none_or(|v| v.is_empty()),
            ResponseBodyInner::Stream(s) => s.is_none(),
            ResponseBodyInner::NtexStream(s) => s.is_none(),
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn replace_with_stream(
        &mut self,
        stream: BoxByteStream,
        max_body_bytes: Option<usize>,
    ) {
        *lock(&self.inner) = ResponseBodyInner::Stream(Some(stream));
        self.set_max_body_bytes(max_body_bytes);
        self.declared_content_length = None;
    }

    pub(crate) fn attach_abort_guard(&mut self, guard: AbortSubscription) {
        match &mut *lock(&self.inner) {
            ResponseBodyInner::Stream(slot) => {
                if let Some(s) = slot.take() {
                    *slot = Some(Box::pin(AbortGuardedStream {
                        inner: s,
                        guard: Some(guard),
                    }));
                }
            }
            #[cfg(not(target_arch = "wasm32"))]
            ResponseBodyInner::NtexStream(slot) => {
                if let Some(s) = slot.take() {
                    *slot = Some(Box::pin(AbortGuardedStream {
                        inner: s,
                        guard: Some(guard),
                    }));
                }
            }
            _ => {}
        }
    }

    pub fn cancel(&self) {
        match &mut *lock(&self.inner) {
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

    pub fn into_stream(&self) -> BoxByteStream {
        match &mut *lock(&self.inner) {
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
                Some(st) => Box::pin(st.map(|i| i.map(BodyChunk::into_bytes))),
                None => Box::pin(stream::empty()),
            },
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn into_chunk_stream(&self) -> BoxChunkStream {
        match &mut *lock(&self.inner) {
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
                Some(st) => Box::pin(st.map(|i| i.map(BodyChunk::Bytes))),
                None => Box::pin(stream::empty()),
            },
        }
    }

    fn take_response_stream(&self) -> ResponseStream {
        match &mut *lock(&self.inner) {
            ResponseBodyInner::Buffered(b) => match b.take() {
                Some(bytes) if !bytes.is_empty() => ResponseStream::Single(Some(bytes)),
                _ => ResponseStream::Empty,
            },
            ResponseBodyInner::Stream(s) => s
                .take()
                .map_or(ResponseStream::Empty, ResponseStream::Bytes),
            #[cfg(not(target_arch = "wasm32"))]
            ResponseBodyInner::NtexBuffered(b) => match b.take() {
                Some(bytes) if !bytes.is_empty() => {
                    ResponseStream::Single(Some(Bytes::from_owner(bytes)))
                }
                _ => ResponseStream::Empty,
            },
            #[cfg(not(target_arch = "wasm32"))]
            ResponseBodyInner::NtexStream(s) => {
                s.take().map_or(ResponseStream::Empty, ResponseStream::Ntex)
            }
        }
    }

    pub async fn read_all(&self) -> Result<Bytes, HttpError> {
        if let (Some(limit), Some(declared)) = (self.max_body_bytes, self.declared_content_length)
            && declared > limit as u64
        {
            self.cancel();
            return Err(body_limit_err(limit));
        }
        let taken = match &mut *lock(&self.inner) {
            ResponseBodyInner::Buffered(b) => {
                let bytes = b.take().unwrap_or_default();
                return match self.max_body_bytes {
                    Some(limit) if bytes.len() > limit => Err(body_limit_err(limit)),
                    _ => Ok(bytes),
                };
            }
            #[cfg(not(target_arch = "wasm32"))]
            ResponseBodyInner::NtexBuffered(b) => {
                let bytes = b.take().map(Bytes::from_owner).unwrap_or_default();
                return match self.max_body_bytes {
                    Some(limit) if bytes.len() > limit => Err(body_limit_err(limit)),
                    _ => Ok(bytes),
                };
            }
            ResponseBodyInner::Stream(s) => s.take().map(ResponseStream::Bytes),
            #[cfg(not(target_arch = "wasm32"))]
            ResponseBodyInner::NtexStream(s) => s.take().map(ResponseStream::Ntex),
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
            let total = out
                .as_ref()
                .map_or_else(|| first.as_ref().map_or(0, Bytes::len), Vec::len)
                .saturating_add(bytes.len());
            if let Some(limit) = self.max_body_bytes
                && total > limit
            {
                drop(stream);
                return Err(body_limit_err(limit));
            }
            if let Some(vec) = &mut out {
                vec.extend_from_slice(&bytes);
            } else if let Some(first_bytes) = first.take() {
                let mut vec = Vec::with_capacity(multi_chunk_capacity(
                    self.declared_content_length,
                    self.max_body_bytes,
                    total,
                ));
                vec.extend_from_slice(&first_bytes);
                vec.extend_from_slice(&bytes);
                out = Some(vec);
            } else {
                first = Some(bytes);
            }
        }
        Ok(out.map_or_else(|| first.unwrap_or_default(), Bytes::from))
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
    fn build(
        status: u16,
        status_text: impl Into<String>,
        headers: HttpHeaders,
        body: ResponseBody,
    ) -> Self {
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

    pub fn new(status: u16, status_text: impl Into<String>, body: impl Into<Bytes>) -> Self {
        Self::build(
            status,
            status_text,
            HttpHeaders::new(),
            ResponseBody::from_bytes(body),
        )
    }

    pub fn empty(status: u16, status_text: impl Into<String>) -> Self {
        Self::build(
            status,
            status_text,
            HttpHeaders::new(),
            ResponseBody::empty(),
        )
    }

    pub fn streaming<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(
        status: u16,
        status_text: impl Into<String>,
        headers: HttpHeaders,
        stream: S,
    ) -> Self {
        let mut body = ResponseBody::from_stream(stream);
        body.set_declared_content_length(parse_content_length_header(&headers));
        Self::build(status, status_text, headers, body)
    }

    #[doc(hidden)]
    #[cfg(not(target_arch = "wasm32"))]
    pub fn from_ntex_bytes(
        status: u16,
        status_text: impl Into<String>,
        bytes: ntex::util::Bytes,
    ) -> Self {
        Self::build(
            status,
            status_text,
            HttpHeaders::new(),
            ResponseBody::from_ntex_bytes(bytes),
        )
    }

    #[doc(hidden)]
    #[cfg(not(target_arch = "wasm32"))]
    pub fn streaming_ntex<S: Stream<Item = Result<BodyChunk, HttpError>> + Send + 'static>(
        status: u16,
        status_text: impl Into<String>,
        headers: HttpHeaders,
        stream: S,
    ) -> Self {
        let mut body = ResponseBody::from_ntex_stream(stream);
        body.set_declared_content_length(parse_content_length_header(&headers));
        Self::build(status, status_text, headers, body)
    }

    pub fn with_url(mut self, url: impl Into<String>) -> Self {
        self.url = url.into();
        self
    }
    #[doc(hidden)]
    pub fn with_meta(mut self, meta: HttpRequestMeta) -> Self {
        self.meta = Some(meta);
        self
    }
    #[doc(hidden)]
    pub fn has_meta(&self) -> bool {
        self.meta.is_some()
    }

    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.set(name, value);
        if let Some(cl) = parse_content_length_header(&self.headers) {
            self.body.set_declared_content_length(Some(cl));
        }
        self
    }

    pub fn with_headers(mut self, headers: HttpHeaders) -> Self {
        self.headers = headers;
        if let Some(cl) = parse_content_length_header(&self.headers) {
            self.body.set_declared_content_length(Some(cl));
        }
        self
    }

    pub fn with_max_body_bytes(mut self, max_body_bytes: Option<usize>) -> Self {
        self.body.set_max_body_bytes(max_body_bytes);
        self
    }

    pub fn with_max_sse_event_bytes(mut self, max_sse_event_bytes: Option<usize>) -> Self {
        self.max_sse_event_bytes = max_sse_event_bytes.filter(|&n| n > 0);
        self
    }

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

    #[inline]
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }

    pub fn error_for_status(self) -> Result<Self, HttpError> {
        if (400..600).contains(&self.status) {
            let (method, url) = self.meta.as_ref().map_or((None, None), |m| {
                (Some(m.method.clone()), Some(m.url.clone()))
            });
            Err(HttpError::status_error(method, url, self))
        } else {
            Ok(self)
        }
    }

    pub fn error_for_status_ref(&self) -> Result<&Self, HttpError> {
        if (400..600).contains(&self.status) {
            let (method, url) = self.meta.as_ref().map_or((None, None), |m| {
                (Some(m.method.as_str()), Some(m.url.as_str()))
            });
            Err(HttpError::status_error_ref(method, url, self))
        } else {
            Ok(self)
        }
    }

    pub async fn bytes(&self) -> Result<Bytes, HttpError> {
        self.body.read_all().await
    }

    pub async fn text(&self) -> Result<String, HttpError> {
        let bytes = self.body.read_all().await?;
        Ok(match String::from_utf8(Vec::from(bytes)) {
            Ok(text) => text,
            Err(err) => String::from_utf8_lossy(err.as_bytes()).into_owned(),
        })
    }

    pub async fn json<T: DeserializeOwned>(&self) -> Result<T, HttpError> {
        decode_json_bytes(&self.body.read_all().await?)
    }

    pub async fn postcard<T: DeserializeOwned>(&self) -> Result<T, HttpError> {
        let bytes = self.body.read_all().await?;
        cordis_core::decode_postcard(&bytes).map_err(|e| {
            HttpError::decode_error(format!("failed to decode postcard response: {e}"))
                .with_cause(e)
        })
    }

    pub async fn json_bytes(&self) -> Result<Bytes, HttpError> {
        let bytes = self.body.read_all().await?;
        validate_json_bytes(&bytes)?;
        Ok(bytes)
    }

    pub fn stream(&self) -> BoxByteStream {
        self.body.into_stream()
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn chunk_stream(&self) -> BoxChunkStream {
        self.body.into_chunk_stream()
    }

    pub fn event_stream(&self) -> EventStream {
        parse_unpin_event_stream_with_limit(
            self.body.take_response_stream(),
            self.max_sse_event_bytes,
        )
    }

    pub fn cancel(&self) {
        self.body.cancel();
    }
}

pub(crate) fn parse_content_length_header(headers: &HttpHeaders) -> Option<u64> {
    let raw = headers.get("content-length")?.trim();
    (!raw.is_empty() && raw.bytes().all(|b| b.is_ascii_digit()))
        .then(|| raw.parse::<u64>().ok())
        .flatten()
}

/// Decoded response value produced by shorthand methods when using default or built-in decoders.
pub enum DecodedValue {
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
    pub fn from_json<T: Serialize + ?Sized>(value: &T) -> Result<Self, HttpError> {
        Ok(Self::Json(encode_json_bytes(value)?))
    }

    pub fn into_text(self) -> Result<String, HttpError> {
        match self {
            Self::Text(s) => Ok(s),
            other => Err(HttpError::decode_error(format!(
                "expected text response, got {other:?}"
            ))),
        }
    }

    pub fn into_json<T: DeserializeOwned>(self) -> Result<T, HttpError> {
        match self {
            Self::Json(bytes) => decode_json_bytes(&bytes),
            other => Err(HttpError::decode_error(format!(
                "expected JSON response, got {other:?}"
            ))),
        }
    }

    pub fn into_json_bytes(self) -> Result<Bytes, HttpError> {
        match self {
            Self::Json(bytes) => Ok(bytes),
            other => Err(HttpError::decode_error(format!(
                "expected JSON response, got {other:?}"
            ))),
        }
    }

    pub fn into_bytes(self) -> Result<Bytes, HttpError> {
        match self {
            Self::Bytes(b) => Ok(b),
            other => Err(HttpError::decode_error(format!(
                "expected bytes response, got {other:?}"
            ))),
        }
    }

    pub fn into_headers(self) -> Result<HttpHeaders, HttpError> {
        match self {
            Self::Headers(h) => Ok(h),
            other => Err(HttpError::decode_error(format!(
                "expected headers response, got {other:?}"
            ))),
        }
    }

    pub fn into_stream(self) -> Result<BoxByteStream, HttpError> {
        match self {
            Self::Stream(s) => Ok(s),
            other => Err(HttpError::decode_error(format!(
                "expected stream response, got {other:?}"
            ))),
        }
    }

    pub fn into_event_stream(self) -> Result<EventStream, HttpError> {
        match self {
            Self::EventStream(s) => Ok(s),
            other => Err(HttpError::decode_error(format!(
                "expected event-stream response, got {other:?}"
            ))),
        }
    }
}
