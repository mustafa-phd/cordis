//! Request/response bodies, streaming abstractions, and decoded HTTP responses.

use std::fmt;
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures_util::{stream, Stream, StreamExt};
use serde::de::DeserializeOwned;
use serde::Serialize;

use crate::config::HttpHeaders;
use crate::error::HttpError;
use crate::event_stream::{parse_event_stream, EventStream};

/// Boxed `Send` byte stream for streaming request/response bodies.
pub type BoxByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, HttpError>> + Send>>;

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
    /// Single-use streaming body (never retried automatically).
    Stream(Arc<Mutex<Option<BoxByteStream>>>),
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
            Self::Stream(s) => Self::Stream(Arc::clone(s)),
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
            Self::Stream(_) => f.write_str("RequestBody::Stream(..)"),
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

    /// Creates a single-use streaming body.
    pub fn stream<S>(stream: S) -> Self
    where
        S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static,
    {
        Self::Stream(Arc::new(Mutex::new(Some(Box::pin(stream)))))
    }

    /// Returns true if this body is a single-use stream.
    pub fn is_stream(&self) -> bool {
        matches!(self, Self::Stream(_))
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
            Self::Stream(_) => Err(HttpError::config_error(
                "cannot buffer a streaming RequestBody; consume via take_stream()",
            )),
        }
    }

    /// Returns the explicit content-type hint for this body, if any.
    pub fn default_content_type(&self) -> Option<&str> {
        match self {
            Self::Bytes { content_type, .. } => content_type.as_deref(),
            Self::Json(_) => Some("application/json"),
            _ => None,
        }
    }

    /// Takes the inner stream if this is a [`RequestBody::Stream`].
    pub fn take_stream(&self) -> Option<BoxByteStream> {
        match self {
            Self::Stream(cell) => cell.lock().unwrap().take(),
            _ => None,
        }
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

enum ResponseBodyInner {
    Buffered(Option<Bytes>),
    Stream(Option<BoxByteStream>),
}

/// HTTP response body supporting both buffered bytes and live streaming chunks.
pub struct ResponseBody {
    inner: Mutex<ResponseBodyInner>,
}

impl fmt::Debug for ResponseBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ResponseBody(..)")
    }
}

impl ResponseBody {
    /// Creates an empty response body.
    pub fn empty() -> Self {
        Self {
            inner: Mutex::new(ResponseBodyInner::Buffered(Some(Bytes::new()))),
        }
    }

    /// Creates a buffered response body from bytes.
    pub fn from_bytes(bytes: impl Into<Bytes>) -> Self {
        Self {
            inner: Mutex::new(ResponseBodyInner::Buffered(Some(bytes.into()))),
        }
    }

    /// Creates a streaming response body.
    pub fn from_stream<S>(stream: S) -> Self
    where
        S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static,
    {
        Self {
            inner: Mutex::new(ResponseBodyInner::Stream(Some(Box::pin(stream)))),
        }
    }

    /// Cancels and drops any unread stream or buffer.
    pub fn cancel(&self) {
        let mut guard = self.inner.lock().unwrap();
        match &mut *guard {
            ResponseBodyInner::Buffered(b) => {
                b.take();
            }
            ResponseBodyInner::Stream(s) => {
                s.take();
            }
        }
    }

    /// Takes the body as a [`BoxByteStream`].
    pub fn into_stream(&self) -> BoxByteStream {
        let mut guard = self.inner.lock().unwrap();
        match &mut *guard {
            ResponseBodyInner::Buffered(b) => match b.take() {
                Some(bytes) if !bytes.is_empty() => {
                    Box::pin(stream::once(async move { Ok(bytes) }))
                }
                _ => Box::pin(stream::empty()),
            },
            ResponseBodyInner::Stream(s) => s.take().unwrap_or_else(|| Box::pin(stream::empty())),
        }
    }

    /// Reads the entire response body into memory.
    pub async fn read_all(&self) -> Result<Bytes, HttpError> {
        let taken = {
            let mut guard = self.inner.lock().unwrap();
            match &mut *guard {
                ResponseBodyInner::Buffered(b) => {
                    return Ok(b.take().unwrap_or_default());
                }
                ResponseBodyInner::Stream(s) => s.take(),
            }
        };
        let Some(mut stream) = taken else {
            return Ok(Bytes::new());
        };
        let mut out = Vec::new();
        while let Some(chunk) = stream.next().await {
            let bytes = chunk?;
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
}

impl fmt::Debug for HttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HttpResponse")
            .field("url", &self.url)
            .field("status", &self.status)
            .field("status_text", &self.status_text)
            .field("headers", &self.headers)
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
        Self {
            url: String::new(),
            status,
            status_text: status_text.into(),
            headers,
            body: ResponseBody::from_stream(stream),
            meta: None,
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
        self
    }

    /// Sets the full response header map.
    pub fn with_headers(mut self, headers: HttpHeaders) -> Self {
        self.headers = headers;
        self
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

    /// Consumes the response body as a parsed WHATWG Server-Sent Events stream.
    pub fn event_stream(&self) -> EventStream {
        parse_event_stream(self.body.into_stream())
    }

    /// Cancels any unread response body stream.
    pub fn cancel(&self) {
        self.body.cancel();
    }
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
}
