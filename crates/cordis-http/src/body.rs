//! `RequestBody`, `MultipartForm`, `ResponseBody`, `HttpResponse`, `DecodedValue`, SSE, and decompression.

use std::any::Any;
use std::collections::VecDeque;
use std::fmt;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures_util::stream::{self, Stream, StreamExt};
use serde::{Deserialize, Serialize, de::DeserializeOwned};

use crate::config::HttpHeaders;
use crate::types::HttpError;

pub type BoxByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, HttpError>> + Send>>;

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone)]
pub enum BodyChunk {
    Ntex(ntex::util::Bytes),
    Bytes(Bytes),
}
#[cfg(not(target_arch = "wasm32"))]
impl BodyChunk {
    pub fn len(&self) -> usize {
        self.as_slice().len()
    }
    pub fn is_empty(&self) -> bool {
        self.as_slice().is_empty()
    }
    pub fn as_slice(&self) -> &[u8] {
        match self {
            Self::Ntex(b) => b.as_ref(),
            Self::Bytes(b) => b.as_ref(),
        }
    }
    pub fn into_bytes(self) -> Bytes {
        match self {
            Self::Ntex(b) => Bytes::copy_from_slice(b.as_ref()),
            Self::Bytes(b) => b,
        }
    }
    pub fn into_ntex_bytes(self) -> ntex::util::Bytes {
        match self {
            Self::Ntex(b) => b,
            Self::Bytes(b) => ntex::util::Bytes::copy_from_slice(b.as_ref()),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub type BoxChunkStream = Pin<Box<dyn Stream<Item = Result<BodyChunk, HttpError>> + Send>>;
#[cfg(target_arch = "wasm32")]
type BoxChunkStream = BoxByteStream;
#[cfg(not(target_arch = "wasm32"))]
type BufferedChunk = BodyChunk;
#[cfg(target_arch = "wasm32")]
type BufferedChunk = Bytes;

fn wrap_byte_stream<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(
    s: S,
) -> BoxChunkStream {
    #[cfg(not(target_arch = "wasm32"))]
    return Box::pin(s.map(|r| r.map(BodyChunk::Bytes)));
    #[cfg(target_arch = "wasm32")]
    return Box::pin(s);
}
fn chunk_to_bytes_stream(s: BoxChunkStream) -> BoxByteStream {
    #[cfg(not(target_arch = "wasm32"))]
    return Box::pin(s.map(|r| r.map(BodyChunk::into_bytes)));
    #[cfg(target_arch = "wasm32")]
    return s;
}
fn json_to_vec<T: Serialize + ?Sized>(v: &T) -> Result<Vec<u8>, HttpError> {
    serde_json::to_vec(v).map_err(|e| HttpError::decode_error(format!("JSON encode: {e}")))
}
pub(crate) fn decode_json_bytes<T: DeserializeOwned>(b: &[u8]) -> Result<T, HttpError> {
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
    Stream {
        stream: Arc<Mutex<Option<BoxChunkStream>>>,
        content_type: Option<String>,
    },
}
impl fmt::Debug for RequestBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Empty => f.write_str("RequestBody::Empty"),
            Self::Bytes { data, content_type } => write!(
                f,
                "RequestBody::Bytes({}B, ct={content_type:?})",
                data.len()
            ),
            Self::Stream { content_type, .. } => {
                write!(f, "RequestBody::Stream(ct={content_type:?})")
            }
        }
    }
}
macro_rules! body_from { ($($ty:ty => $f:ident),*) => { $(impl From<$ty> for RequestBody { fn from(v: $ty) -> Self { Self::$f(v) } })* }; }
body_from!(&str => text, String => text, Bytes => bytes, Vec<u8> => bytes);

impl RequestBody {
    pub fn empty() -> Self {
        Self::Empty
    }
    pub fn text(s: impl Into<String>) -> Self {
        Self::bytes_with_content_type(Bytes::from(s.into()), "text/plain; charset=utf-8")
    }
    pub fn bytes(data: impl Into<Bytes>) -> Self {
        Self::Bytes {
            data: data.into(),
            content_type: None,
        }
    }
    pub fn bytes_with_content_type(data: impl Into<Bytes>, ct: impl Into<String>) -> Self {
        Self::Bytes {
            data: data.into(),
            content_type: Some(ct.into()),
        }
    }
    pub fn json<T: Serialize + ?Sized>(v: &T) -> Result<Self, HttpError> {
        Ok(Self::bytes_with_content_type(
            Bytes::from(json_to_vec(v).map_err(|e| HttpError::config_error(e.message()))?),
            "application/json",
        ))
    }
    pub fn postcard<T: Serialize + ?Sized>(v: &T) -> Result<Self, HttpError> {
        Ok(Self::bytes_with_content_type(
            Bytes::from(
                crate::config::to_postcard_bytes(v)
                    .map_err(|e| HttpError::config_error(e.message()))?,
            ),
            "application/x-postcard",
        ))
    }
    pub fn form<T: Serialize + ?Sized>(v: &T) -> Result<Self, HttpError> {
        let s = serde_urlencoded::to_string(v)
            .map_err(|e| HttpError::config_error(format!("form encode: {e}")))?;
        Ok(Self::bytes_with_content_type(
            Bytes::from(s),
            "application/x-www-form-urlencoded",
        ))
    }
    pub fn form_pairs<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(
        pairs: I,
    ) -> Self {
        let mut ser = url::form_urlencoded::Serializer::new(String::new());
        for (k, v) in pairs {
            ser.append_pair(k.as_ref(), v.as_ref());
        }
        Self::bytes_with_content_type(
            Bytes::from(ser.finish()),
            "application/x-www-form-urlencoded",
        )
    }
    pub fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }
    pub fn is_replayable(&self) -> bool {
        matches!(self, Self::Empty | Self::Bytes { .. })
    }
    pub fn try_clone_replayable(&self) -> Option<Self> {
        self.is_replayable().then(|| self.clone())
    }
    pub fn default_content_type(&self) -> Option<&str> {
        match self {
            Self::Empty => None,
            Self::Bytes { content_type, .. } | Self::Stream { content_type, .. } => {
                content_type.as_deref()
            }
        }
    }
    pub fn stream<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(
        s: S,
        content_type: Option<String>,
    ) -> Self {
        Self::Stream {
            stream: Arc::new(Mutex::new(Some(wrap_byte_stream(s)))),
            content_type,
        }
    }
    pub fn take_stream(&self) -> Option<BoxByteStream> {
        match self {
            Self::Stream { stream, .. } => stream
                .lock()
                .ok()
                .and_then(|mut g| g.take())
                .map(chunk_to_bytes_stream),
            _ => None,
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn ntex_stream<S: Stream<Item = Result<BodyChunk, HttpError>> + Send + 'static>(
        s: S,
    ) -> Self {
        Self::Stream {
            stream: Arc::new(Mutex::new(Some(Box::pin(s)))),
            content_type: None,
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn take_chunk_stream(&self) -> Option<BoxChunkStream> {
        match self {
            Self::Stream { stream, .. } => stream.lock().ok().and_then(|mut g| g.take()),
            _ => None,
        }
    }
}

enum MultipartSource {
    Bytes(Bytes),
    Stream(BoxByteStream),
}
pub struct MultipartPart {
    name: String,
    filename: Option<String>,
    content_type: Option<String>,
    source: MultipartSource,
}
impl MultipartPart {
    fn new(name: impl Into<String>, ct: Option<&str>, source: MultipartSource) -> Self {
        Self {
            name: name.into(),
            filename: None,
            content_type: ct.map(str::to_owned),
            source,
        }
    }
    pub fn text(name: impl Into<String>, v: impl Into<String>) -> Self {
        Self::new(
            name,
            None,
            MultipartSource::Bytes(Bytes::from(
                v.into().replace("\r\n", "\n").replace('\n', "\r\n"),
            )),
        )
    }
    pub fn bytes(name: impl Into<String>, d: impl Into<Bytes>) -> Self {
        Self::new(
            name,
            Some("application/octet-stream"),
            MultipartSource::Bytes(d.into()),
        )
    }
    pub fn stream<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(
        name: impl Into<String>,
        s: S,
    ) -> Self {
        Self::new(
            name,
            Some("application/octet-stream"),
            MultipartSource::Stream(Box::pin(s)),
        )
    }
    pub fn with_filename(mut self, f: impl Into<String>) -> Self {
        self.filename = Some(f.into());
        self
    }
    pub fn with_content_type(mut self, ct: impl Into<String>) -> Self {
        self.content_type = Some(ct.into());
        self
    }
    fn header_bytes(&self, boundary: &str) -> Bytes {
        let esc = |s: &str| {
            s.replace('\r', "%0D")
                .replace('\n', "%0A")
                .replace('"', "%22")
        };
        let mut h = format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"{}\"",
            esc(&self.name)
        );
        if let Some(f) = &self.filename {
            h.push_str(&format!("; filename=\"{}\"", esc(f)));
        }
        h.push_str("\r\n");
        if let Some(ct) = &self.content_type {
            let safe = if crate::config::is_valid_http_field_value(ct) {
                ct.as_str()
            } else {
                "application/octet-stream"
            };
            h.push_str(&format!("Content-Type: {safe}\r\n"));
        }
        h.push_str("\r\n");
        Bytes::from(h)
    }
}

pub struct MultipartForm {
    boundary: String,
    parts: Vec<MultipartPart>,
}
impl Default for MultipartForm {
    fn default() -> Self {
        Self::new()
    }
}
impl MultipartForm {
    pub fn new() -> Self {
        use fmt::Write as _;
        let boundary = crate::next_entropy_bytes().iter().fold(
            String::from("----cordis-formdata-"),
            |mut s, b| {
                let _ = write!(s, "{b:02x}");
                s
            },
        );
        Self {
            boundary,
            parts: Vec::new(),
        }
    }
    pub fn with_boundary(b: impl Into<String>) -> Result<Self, HttpError> {
        let b = b.into();
        (!b.is_empty() && b.len() <= 70 && b.bytes().all(|c| (0x21..=0x7E).contains(&c)))
            .then_some(Self {
                boundary: b,
                parts: Vec::new(),
            })
            .ok_or_else(|| HttpError::config_error("invalid multipart boundary"))
    }
    pub fn boundary(&self) -> &str {
        &self.boundary
    }
    pub fn content_type(&self) -> String {
        format!("multipart/form-data; boundary={}", self.boundary)
    }
    pub fn text(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.parts.push(MultipartPart::text(k, v));
        self
    }
    pub fn file(
        mut self,
        name: impl Into<String>,
        filename: impl Into<String>,
        data: impl Into<Bytes>,
        ct: Option<&str>,
    ) -> Self {
        let mut p = MultipartPart::bytes(name, data).with_filename(filename);
        if let Some(c) = ct {
            p = p.with_content_type(c);
        }
        self.parts.push(p);
        self
    }
    pub fn part(mut self, p: MultipartPart) -> Self {
        self.parts.push(p);
        self
    }
    pub fn into_body(self) -> RequestBody {
        let ct = self.content_type();
        if self
            .parts
            .iter()
            .all(|p| matches!(p.source, MultipartSource::Bytes(_)))
        {
            let mut out = Vec::new();
            for p in &self.parts {
                out.extend_from_slice(&p.header_bytes(&self.boundary));
                if let MultipartSource::Bytes(b) = &p.source {
                    out.extend_from_slice(b);
                }
                out.extend_from_slice(b"\r\n");
            }
            out.extend_from_slice(format!("--{}--\r\n", self.boundary).as_bytes());
            return RequestBody::bytes_with_content_type(Bytes::from(out), ct);
        }
        let st = (
            self.boundary,
            VecDeque::from(self.parts),
            None::<BoxByteStream>,
            false,
        );
        RequestBody::stream(
            stream::unfold(st, |(b, mut parts, mut cur, mut done)| async move {
                if let Some(s) = cur.as_mut() {
                    return match s.next().await {
                        Some(item) => Some((item, (b, parts, cur, done))),
                        None => Some((Ok(Bytes::from_static(b"\r\n")), (b, parts, None, done))),
                    };
                }
                if let Some(p) = parts.pop_front() {
                    let hdr = p.header_bytes(&b);
                    return match p.source {
                        MultipartSource::Bytes(d) => Some((
                            Ok(Bytes::from([hdr.as_ref(), d.as_ref(), b"\r\n"].concat())),
                            (b, parts, None, done),
                        )),
                        MultipartSource::Stream(s) => Some((Ok(hdr), (b, parts, Some(s), done))),
                    };
                }
                (!done).then(|| {
                    done = true;
                    (
                        Ok(Bytes::from(format!("--{b}--\r\n"))),
                        (b, parts, None, done),
                    )
                })
            }),
            Some(ct),
        )
    }
}

#[derive(Debug, Clone, Default)]
pub struct HttpRequestMeta {
    pub method: String,
    pub url: String,
}

enum BodyInner {
    Empty,
    Buffered(BufferedChunk),
    Stream(BoxChunkStream),
}
type AbortGuard = Arc<dyn Any + Send + Sync>;

#[derive(Clone)]
pub struct ResponseBody {
    inner: Arc<Mutex<Option<BodyInner>>>,
    guard: Arc<Mutex<Option<AbortGuard>>>,
    cancelled: Arc<AtomicBool>,
    max_body_bytes: Option<usize>,
    declared_len: Option<u64>,
}
impl fmt::Debug for ResponseBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResponseBody")
            .field("max_body_bytes", &self.max_body_bytes)
            .finish()
    }
}
impl Default for ResponseBody {
    fn default() -> Self {
        Self::empty()
    }
}
impl ResponseBody {
    fn wrap(inner: BodyInner) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Some(inner))),
            guard: Arc::new(Mutex::new(None)),
            cancelled: Arc::new(AtomicBool::new(false)),
            max_body_bytes: None,
            declared_len: None,
        }
    }
    pub fn empty() -> Self {
        Self::wrap(BodyInner::Empty)
    }
    pub fn from_stream<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(s: S) -> Self {
        Self::wrap(BodyInner::Stream(wrap_byte_stream(s)))
    }
    pub fn with_max_body_bytes(mut self, max: Option<usize>) -> Self {
        self.max_body_bytes = max;
        self
    }
    pub fn set_max_body_bytes(&mut self, max: Option<usize>) {
        self.max_body_bytes = max;
    }
    pub fn set_declared_content_length(&mut self, len: Option<u64>) {
        self.declared_len = len;
    }
    pub fn max_body_bytes(&self) -> Option<usize> {
        self.max_body_bytes
    }
    pub(crate) fn set_abort_guard(&self, g: AbortGuard) {
        if let Ok(mut slot) = self.guard.lock() {
            *slot = Some(g);
        }
    }
    pub(crate) fn take_abort_guard(&self) -> Option<AbortGuard> {
        self.guard.lock().ok().and_then(|mut g| g.take())
    }
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        if let Ok(mut g) = self.inner.lock() {
            *g = None;
        }
        if let Ok(mut g) = self.guard.lock() {
            *g = None;
        }
    }
    pub fn into_stream(&self) -> BoxByteStream {
        chunk_to_bytes_stream(self.take_inner_stream())
    }
    pub fn from_bytes(bytes: impl Into<Bytes>) -> Self {
        let b = bytes.into();
        if b.is_empty() {
            return Self::empty();
        }
        #[cfg(not(target_arch = "wasm32"))]
        return Self::wrap(BodyInner::Buffered(BodyChunk::Bytes(b)));
        #[cfg(target_arch = "wasm32")]
        return Self::wrap(BodyInner::Buffered(b));
    }
    fn take_inner_stream(&self) -> BoxChunkStream {
        let (max, cancelled, guard) = (
            self.max_body_bytes,
            Arc::clone(&self.cancelled),
            self.take_abort_guard(),
        );
        match self.inner.lock().ok().and_then(|mut g| g.take()) {
            None | Some(BodyInner::Empty) => Box::pin(stream::empty()),
            Some(BodyInner::Buffered(c)) => Box::pin(stream::once(async move {
                if max.is_some_and(|m| c.len() > m) {
                    Err(HttpError::decode_error(
                        "response body exceeded max_body_bytes",
                    ))
                } else {
                    Ok(c)
                }
            })),
            Some(BodyInner::Stream(inner)) => Box::pin(stream::unfold(
                (inner, cancelled, guard, 0usize),
                move |(mut s, c, g, mut seen)| async move {
                    if c.load(Ordering::Acquire) {
                        return None;
                    }
                    match s.next().await? {
                        Ok(chunk) => {
                            seen = seen.saturating_add(chunk.len());
                            let res = if max.is_some_and(|m| seen > m) {
                                Err(HttpError::decode_error(
                                    "response body exceeded max_body_bytes",
                                ))
                            } else {
                                Ok(chunk)
                            };
                            Some((res, (s, c, g, seen)))
                        }
                        Err(e) => Some((Err(e), (s, c, g, seen))),
                    }
                },
            )),
        }
    }
    pub async fn bytes(&self) -> Result<Bytes, HttpError> {
        if let (Some(max), Some(decl)) = (self.max_body_bytes, self.declared_len)
            && decl > max as u64
        {
            self.cancel();
            return Err(HttpError::decode_error(format!(
                "response Content-Length ({decl}) exceeds max_body_bytes ({max})"
            )));
        }
        let (mut s, mut buf) = (self.into_stream(), Vec::new());
        while let Some(c) = s.next().await {
            buf.extend_from_slice(&c?);
        }
        Ok(Bytes::from(buf))
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn from_ntex_stream<S: Stream<Item = Result<BodyChunk, HttpError>> + Send + 'static>(
        s: S,
    ) -> Self {
        Self::wrap(BodyInner::Stream(Box::pin(s)))
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn into_chunk_stream(&self) -> BoxChunkStream {
        self.take_inner_stream()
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
    max_sse_event_bytes: Option<usize>,
}
impl HttpResponse {
    fn with_body(status: u16, status_text: impl Into<String>, body: ResponseBody) -> Self {
        Self {
            status,
            status_text: status_text.into(),
            headers: HttpHeaders::new(),
            url: String::new(),
            body,
            meta: None,
            max_sse_event_bytes: None,
        }
    }
    pub fn new(s: u16, t: impl Into<String>, b: impl Into<Bytes>) -> Self {
        Self::with_body(s, t, ResponseBody::from_bytes(b))
    }
    pub fn empty(s: u16, t: impl Into<String>) -> Self {
        Self::with_body(s, t, ResponseBody::empty())
    }
    pub fn streaming<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(
        s: u16,
        t: impl Into<String>,
        st: S,
    ) -> Self {
        Self::with_body(s, t, ResponseBody::from_stream(st))
    }
    pub fn with_max_body_bytes(mut self, m: Option<usize>) -> Self {
        self.body.set_max_body_bytes(m);
        self
    }
    pub fn with_header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
        self.headers.append(k, v);
        self
    }
    pub fn with_url(mut self, u: impl Into<String>) -> Self {
        self.url = u.into();
        self
    }
    pub fn with_meta(mut self, m: HttpRequestMeta) -> Self {
        self.meta = Some(m);
        self
    }
    pub fn with_headers(mut self, h: HttpHeaders) -> Self {
        self.headers = h;
        self
    }
    pub fn with_max_sse_event_bytes(mut self, m: Option<usize>) -> Self {
        self.max_sse_event_bytes = m;
        self
    }
    pub fn has_meta(&self) -> bool {
        self.meta.is_some()
    }
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
    pub fn stream(&self) -> BoxByteStream {
        self.body.into_stream()
    }
    pub fn event_stream(&self) -> EventStream {
        parse_event_stream_with_limit(self.stream(), self.max_sse_event_bytes)
    }
    pub fn cancel(&self) {
        self.body.cancel()
    }
    fn err_meta(&self) -> (&str, &str) {
        (
            self.meta.as_ref().map_or("GET", |x| x.method.as_str()),
            self.meta
                .as_ref()
                .map_or(self.url.as_str(), |x| x.url.as_str()),
        )
    }
    pub fn error_for_status(self) -> Result<Self, HttpError> {
        if self.is_success() {
            return Ok(self);
        }
        let (m, u) = (self.err_meta().0.to_owned(), self.err_meta().1.to_owned());
        let (st, txt) = (self.status, self.status_text.clone());
        Err(HttpError::status_error(m, &u, st, &txt, Some(self)))
    }
    pub fn error_for_status_ref(&self) -> Result<&Self, HttpError> {
        if self.is_success() {
            return Ok(self);
        }
        let (m, u) = self.err_meta();
        Err(HttpError::status_error(
            m,
            u,
            self.status,
            &self.status_text,
            None,
        ))
    }
    pub async fn bytes(&self) -> Result<Bytes, HttpError> {
        self.body.bytes().await
    }
    pub async fn text(&self) -> Result<String, HttpError> {
        Ok(String::from_utf8_lossy(&self.bytes().await?).into_owned())
    }
    pub async fn json<T: DeserializeOwned>(&self) -> Result<T, HttpError> {
        decode_json_bytes(&self.bytes().await?)
    }
    pub async fn postcard<T: DeserializeOwned>(&self) -> Result<T, HttpError> {
        crate::config::from_postcard_bytes(&self.bytes().await?)
    }
    pub async fn json_bytes(&self) -> Result<Bytes, HttpError> {
        let b = self.bytes().await?;
        let _: serde_json::Value = decode_json_bytes(&b)?;
        Ok(b)
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn streaming_ntex<S: Stream<Item = Result<BodyChunk, HttpError>> + Send + 'static>(
        s: u16,
        t: impl Into<String>,
        st: S,
    ) -> Self {
        Self::with_body(s, t, ResponseBody::from_ntex_stream(st))
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn chunk_stream(&self) -> BoxChunkStream {
        self.body.into_chunk_stream()
    }
}

pub enum DecodedValue {
    Text(String),
    JsonBytes(Bytes),
    Bytes(Bytes),
    Headers(HttpHeaders),
    Stream(BoxByteStream),
    EventStream(EventStream),
}
impl fmt::Debug for DecodedValue {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Text(s) => write!(f, "DecodedValue::Text({s:?})"),
            Self::JsonBytes(b) => write!(f, "DecodedValue::JsonBytes({}B)", b.len()),
            Self::Bytes(b) => write!(f, "DecodedValue::Bytes({}B)", b.len()),
            Self::Headers(h) => write!(f, "DecodedValue::Headers({h:?})"),
            Self::Stream(_) => f.write_str("DecodedValue::Stream(..)"),
            Self::EventStream(_) => f.write_str("DecodedValue::EventStream(..)"),
        }
    }
}
macro_rules! decoded_into {
    ($($f:ident => $v:ident ($t:ty),)*) => {
        $(pub fn $f(self) -> Result<$t, HttpError> {
            match self { Self::$v(x) => Ok(x), _ => Err(HttpError::decode_error(concat!("expected ", stringify!($v)))) }
        })*
    };
}
impl DecodedValue {
    pub fn from_json<T: Serialize + ?Sized>(v: &T) -> Result<Self, HttpError> {
        Ok(Self::JsonBytes(Bytes::from(json_to_vec(v)?)))
    }
    pub fn into_json<T: DeserializeOwned>(self) -> Result<T, HttpError> {
        decode_json_bytes(&self.into_json_bytes()?)
    }
    decoded_into!(into_text => Text(String), into_json_bytes => JsonBytes(Bytes), into_bytes => Bytes(Bytes),
                  into_headers => Headers(HttpHeaders), into_stream => Stream(BoxByteStream), into_event_stream => EventStream(EventStream),);
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ServerSentEvent {
    pub event: String,
    pub data: String,
    pub id: String,
    pub retry: Option<u64>,
}
pub type EventStream = Pin<Box<dyn Stream<Item = Result<ServerSentEvent, HttpError>> + Send>>;

#[derive(Default)]
struct SseParser {
    line: Vec<u8>,
    event: String,
    data: Vec<String>,
    last_id: String,
    retry: Option<u64>,
    saw_cr: bool,
    bom_done: bool,
    bytes: usize,
    limit: Option<usize>,
    ready: VecDeque<ServerSentEvent>,
}
impl SseParser {
    fn feed(&mut self, mut chunk: &[u8]) -> Result<(), HttpError> {
        if chunk.is_empty() {
            return Ok(());
        }
        if !self.bom_done {
            self.bom_done = true;
            chunk = chunk.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(chunk);
            if chunk.is_empty() {
                return Ok(());
            }
        }
        if self.saw_cr {
            self.saw_cr = false;
            if let Some(rest) = chunk.strip_prefix(b"\n") {
                chunk = rest;
            }
        }
        while !chunk.is_empty() {
            match memchr::memchr2(b'\r', b'\n', chunk) {
                Some(pos) => {
                    if pos > 0 {
                        if self.limit.is_some_and(|m| {
                            self.bytes
                                .saturating_add(self.line.len())
                                .saturating_add(pos)
                                > m
                        }) {
                            return Err(HttpError::decode_error(
                                "SSE event exceeded max_sse_event_bytes",
                            ));
                        }
                        self.line.extend_from_slice(&chunk[..pos]);
                    }
                    let delim = chunk[pos];
                    chunk = &chunk[pos + 1..];
                    if delim == b'\r' {
                        if let Some(rest) = chunk.strip_prefix(b"\n") {
                            chunk = rest;
                        } else if chunk.is_empty() {
                            self.saw_cr = true;
                        }
                    }
                    self.finish_line()?;
                }
                None => {
                    if self.limit.is_some_and(|m| {
                        self.bytes
                            .saturating_add(self.line.len())
                            .saturating_add(chunk.len())
                            > m
                    }) {
                        return Err(HttpError::decode_error(
                            "SSE event exceeded max_sse_event_bytes",
                        ));
                    }
                    self.line.extend_from_slice(chunk);
                    break;
                }
            }
        }
        Ok(())
    }
    fn finish_line(&mut self) -> Result<(), HttpError> {
        let raw = std::mem::take(&mut self.line);
        if raw.is_empty() {
            if !self.data.is_empty() {
                let ev = std::mem::take(&mut self.event);
                self.ready.push_back(ServerSentEvent {
                    event: if ev.is_empty() { "message".into() } else { ev },
                    data: std::mem::take(&mut self.data).join("\n"),
                    id: self.last_id.clone(),
                    retry: self.retry.take(),
                });
            } else {
                self.event.clear();
                self.retry = None;
            }
            self.bytes = 0;
            return Ok(());
        }
        let line = String::from_utf8_lossy(&raw);
        if line.starts_with(':') {
            return Ok(());
        }
        let (field, val) = line.split_once(':').map_or((line.as_ref(), ""), |(f, r)| {
            (f, r.strip_prefix(' ').unwrap_or(r))
        });
        match field {
            "event" => self.event = val.to_owned(),
            "data" => {
                self.bytes = self.bytes.saturating_add(val.len() + 1);
                if self.limit.is_some_and(|m| self.bytes > m) {
                    return Err(HttpError::decode_error(
                        "SSE event exceeded max_sse_event_bytes",
                    ));
                }
                self.data.push(val.to_owned());
            }
            "id" if !val.contains('\0') => self.last_id = val.to_owned(),
            "retry" if !val.is_empty() && val.bytes().all(|b| b.is_ascii_digit()) => {
                self.retry = val.parse().ok().or(self.retry)
            }
            _ => {}
        }
        Ok(())
    }
}
pub fn parse_event_stream<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(
    s: S,
) -> EventStream {
    parse_event_stream_with_limit(s, None)
}
pub fn parse_event_stream_with_limit<
    S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static,
>(
    s: S,
    limit: Option<usize>,
) -> EventStream {
    Box::pin(stream::unfold(
        (
            Box::pin(s),
            SseParser {
                limit,
                ..Default::default()
            },
            false,
            None::<HttpError>,
        ),
        |(mut s, mut p, mut eof, mut err)| async move {
            loop {
                if let Some(ev) = p.ready.pop_front() {
                    return Some((Ok(ev), (s, p, eof, err)));
                }
                if let Some(e) = err.take() {
                    return Some((Err(e), (s, p, true, None)));
                }
                if eof {
                    return None;
                }
                match s.next().await {
                    Some(Ok(c)) => {
                        if let Err(e) = p.feed(&c) {
                            (err, eof) = (Some(e), true);
                        }
                    }
                    Some(Err(e)) => (err, eof) = (Some(e), true),
                    None => eof = true,
                }
            }
        },
    ))
}

#[cfg(feature = "compression")]
pub(crate) const AUTO_ACCEPT_ENCODING: &str = "gzip, deflate, br";
#[cfg(not(feature = "compression"))]
pub(crate) const AUTO_ACCEPT_ENCODING: &str = "identity";

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
#[derive(Clone, Copy)]
struct DecBudget {
    remaining: Option<usize>,
    reason: &'static str,
}
#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
impl DecBudget {
    fn compute(
        max_body: Option<usize>,
        max_ratio: Option<usize>,
        comp_in: usize,
        dec_out: usize,
    ) -> Result<Self, HttpError> {
        let ratio_cap = max_ratio.map(|r| comp_in.max(1).saturating_mul(r).max(64 * 1024));
        let (cap, reason) = match (max_body, ratio_cap) {
            (Some(m), Some(rc)) if m <= rc => {
                (Some(m), "decompressed body exceeded max_body_bytes")
            }
            (Some(_), Some(rc)) => (Some(rc), "decompressed body exceeded safety ratio"),
            (Some(m), None) => (Some(m), "decompressed body exceeded max_body_bytes"),
            (None, Some(rc)) => (Some(rc), "decompressed body exceeded safety ratio"),
            (None, None) => (None, ""),
        };
        let remaining = match cap {
            Some(c) if dec_out > c => return Err(HttpError::decode_error(reason)),
            Some(c) => Some(c - dec_out),
            None => None,
        };
        Ok(Self { remaining, reason })
    }

    fn consume(self, n: usize) -> Result<Self, HttpError> {
        match self.remaining {
            Some(rem) if n > rem => Err(HttpError::decode_error(self.reason)),
            Some(rem) => Ok(Self {
                remaining: Some(rem - n),
                reason: self.reason,
            }),
            None => Ok(self),
        }
    }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
#[derive(Default)]
struct LimitedVecWriter {
    buf: Vec<u8>,
    remaining: Option<usize>,
    reason: &'static str,
    exceeded_reason: Option<&'static str>,
}
#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
impl LimitedVecWriter {
    fn with_budget(budget: DecBudget) -> Self {
        let mut w = Self::default();
        w.set_budget(budget);
        w
    }

    fn set_budget(&mut self, budget: DecBudget) {
        self.remaining = budget.remaining;
        self.reason = budget.reason;
        self.exceeded_reason = None;
    }

    fn take_buf(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.buf)
    }

    fn into_buf(self) -> Vec<u8> {
        self.buf
    }

    fn map_err(&self, e: std::io::Error) -> HttpError {
        if let Some(reason) = self.exceeded_reason {
            HttpError::decode_error(reason)
        } else {
            LayerDec::map_e(e)
        }
    }
}
#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
impl std::io::Write for LimitedVecWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if let Some(rem) = self.remaining {
            if data.len() > rem {
                self.exceeded_reason = Some(self.reason);
                return Err(std::io::Error::other(self.reason));
            }
            self.remaining = Some(rem - data.len());
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
enum LayerDec {
    Gz(flate2::write::GzDecoder<LimitedVecWriter>),
    DeflateInit,
    Zlib(flate2::write::ZlibDecoder<LimitedVecWriter>),
    DeflateRaw(flate2::write::DeflateDecoder<LimitedVecWriter>),
    Br(Box<brotli::DecompressorWriter<LimitedVecWriter>>),
}
#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
impl LayerDec {
    fn new(enc: &str) -> Self {
        match enc {
            "gzip" | "x-gzip" => {
                Self::Gz(flate2::write::GzDecoder::new(LimitedVecWriter::default()))
            }
            "deflate" => Self::DeflateInit,
            "br" => Self::Br(Box::new(brotli::DecompressorWriter::new(
                LimitedVecWriter::default(),
                4096,
            ))),
            _ => unreachable!(),
        }
    }
    fn map_e(e: std::io::Error) -> HttpError {
        HttpError::decode_error(format!("decompress: {e}"))
    }
    fn map_finish_e(e: std::io::Error, budget: DecBudget) -> HttpError {
        if e.kind() == std::io::ErrorKind::Other
            && !budget.reason.is_empty()
            && e.to_string() == budget.reason
        {
            HttpError::decode_error(budget.reason)
        } else {
            Self::map_e(e)
        }
    }
    fn write_flush<W: std::io::Write>(
        w: &mut W,
        input: &[u8],
        budget: DecBudget,
        get_mut: fn(&mut W) -> &mut LimitedVecWriter,
    ) -> Result<Vec<u8>, HttpError> {
        get_mut(w).set_budget(budget);
        if let Err(e) = w.write_all(input) {
            return Err(get_mut(w).map_err(e));
        }
        if let Err(e) = w.flush() {
            return Err(get_mut(w).map_err(e));
        }
        Ok(get_mut(w).take_buf())
    }
    fn push(&mut self, mut input: &[u8], budget: DecBudget) -> Result<Vec<u8>, HttpError> {
        use std::io::Write as _;
        if input.is_empty() {
            return Ok(Vec::new());
        }
        match self {
            Self::Gz(d) => {
                d.get_mut().set_budget(budget);
                while !input.is_empty() {
                    let n = d.write(input).map_err(|e| d.get_ref().map_err(e))?;
                    if n == 0 {
                        let w = std::mem::replace(
                            d,
                            flate2::write::GzDecoder::new(LimitedVecWriter::default()),
                        )
                        .finish()
                        .map_err(|e| Self::map_finish_e(e, budget))?;
                        *d = flate2::write::GzDecoder::new(w);
                        let n2 = d.write(input).map_err(|e| d.get_ref().map_err(e))?;
                        if n2 == 0 {
                            return Err(HttpError::decode_error("decompress: stalled gzip stream"));
                        }
                        input = &input[n2..];
                    } else {
                        input = &input[n..];
                    }
                }
                d.flush().map_err(|e| d.get_ref().map_err(e))?;
                Ok(d.get_mut().take_buf())
            }
            Self::DeflateInit => {
                let mut z = flate2::write::ZlibDecoder::new(LimitedVecWriter::with_budget(budget));
                if z.write_all(input).is_ok() && z.flush().is_ok() {
                    let out = z.get_mut().take_buf();
                    *self = Self::Zlib(z);
                    Ok(out)
                } else if let Some(reason) = z.get_ref().exceeded_reason {
                    Err(HttpError::decode_error(reason))
                } else {
                    let mut r = flate2::write::DeflateDecoder::new(LimitedVecWriter::default());
                    let out = Self::write_flush(
                        &mut r,
                        input,
                        budget,
                        flate2::write::DeflateDecoder::get_mut,
                    )?;
                    *self = Self::DeflateRaw(r);
                    Ok(out)
                }
            }
            Self::Zlib(d) => {
                Self::write_flush(d, input, budget, flate2::write::ZlibDecoder::get_mut)
            }
            Self::DeflateRaw(d) => {
                Self::write_flush(d, input, budget, flate2::write::DeflateDecoder::get_mut)
            }
            Self::Br(d) => Self::write_flush(
                d.as_mut(),
                input,
                budget,
                brotli::DecompressorWriter::get_mut,
            ),
        }
    }
    fn finish(self, budget: DecBudget) -> Result<Vec<u8>, HttpError> {
        match self {
            Self::Gz(mut d) => {
                d.get_mut().set_budget(budget);
                d.finish()
                    .map(LimitedVecWriter::into_buf)
                    .map_err(|e| Self::map_finish_e(e, budget))
            }
            Self::DeflateInit => Ok(Vec::new()),
            Self::Zlib(mut d) => {
                d.get_mut().set_budget(budget);
                d.finish()
                    .map(LimitedVecWriter::into_buf)
                    .map_err(|e| Self::map_finish_e(e, budget))
            }
            Self::DeflateRaw(mut d) => {
                d.get_mut().set_budget(budget);
                d.finish()
                    .map(LimitedVecWriter::into_buf)
                    .map_err(|e| Self::map_finish_e(e, budget))
            }
            Self::Br(mut d) => {
                d.get_mut().set_budget(budget);
                match d.into_inner() {
                    Ok(w) => Ok(w.into_buf()),
                    Err(w) => Err(HttpError::decode_error(
                        w.exceeded_reason.unwrap_or("decompress: brotli truncated"),
                    )),
                }
            }
        }
    }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
const DECOMPRESS_INLINE_THRESHOLD: usize = 8 * 1024;

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
fn decompress_chunk(
    layers: &mut [LayerDec],
    input: &[u8],
    budget: DecBudget,
) -> Result<Vec<u8>, HttpError> {
    let Some((first, rest)) = layers.split_first_mut() else {
        return Ok(input.to_vec());
    };
    let mut cur = first.push(input, budget)?;
    for dec in rest {
        cur = dec.push(&cur, budget)?;
    }
    Ok(cur)
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
fn finish_layers(finished: Vec<LayerDec>, budget: DecBudget) -> Result<Vec<u8>, HttpError> {
    let mut cur = Vec::new();
    for mut dec in finished {
        let mut next = if cur.is_empty() {
            Vec::new()
        } else {
            dec.push(&cur, budget)?
        };
        let rem_budget = budget.consume(next.len())?;
        next.extend_from_slice(&dec.finish(rem_budget)?);
        cur = next;
    }
    Ok(cur)
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
pub(crate) fn maybe_decompress_response(
    mut resp: HttpResponse,
    max_body: Option<usize>,
    max_ratio: Option<usize>,
) -> Result<HttpResponse, HttpError> {
    if matches!(resp.status, 100..=199 | 204 | 304)
        || resp
            .meta
            .as_ref()
            .is_some_and(|m| m.method.eq_ignore_ascii_case("HEAD"))
        || resp
            .headers
            .get("content-length")
            .is_some_and(|v| v.trim() == "0")
    {
        return Ok(resp);
    }
    let Some(ce) = resp.headers.get("content-encoding") else {
        return Ok(resp);
    };
    let encs: Vec<String> = ce
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "identity")
        .collect();
    if encs.is_empty()
        || !encs
            .iter()
            .all(|e| matches!(e.as_str(), "gzip" | "x-gzip" | "deflate" | "br"))
    {
        return Ok(resp);
    }
    if encs.len() > 4 {
        return Err(HttpError::decode_error(
            "too many stacked content-encoding layers",
        ));
    }
    let (guard, raw) = (resp.body.take_abort_guard(), resp.body.into_stream());
    let layers: Vec<LayerDec> = encs.iter().rev().map(|e| LayerDec::new(e)).collect();
    let decoded = stream::unfold(
        (raw, Some(layers), 0usize, 0usize, false),
        move |(mut raw, mut layers_opt, mut comp_in, mut dec_out, mut seen_any)| async move {
            let check = |c_in: usize, d_out: usize| -> Result<(), HttpError> {
                if max_body.is_some_and(|m| d_out > m) {
                    Err(HttpError::decode_error(
                        "decompressed body exceeded max_body_bytes",
                    ))
                } else if max_ratio
                    .is_some_and(|r| d_out > c_in.max(1).saturating_mul(r).max(64 * 1024))
                {
                    Err(HttpError::decode_error(
                        "decompressed body exceeded safety ratio",
                    ))
                } else {
                    Ok(())
                }
            };
            layers_opt.as_ref()?;
            let step: Result<Option<Bytes>, HttpError> = async {
                loop {
                    match raw.next().await {
                        Some(Ok(chunk)) if chunk.is_empty() => continue,
                        Some(Ok(chunk)) => {
                            seen_any = true;
                            comp_in = comp_in.saturating_add(chunk.len());
                            if max_body.is_some_and(|m| comp_in > m) {
                                return Err(HttpError::decode_error(
                                    "compressed body exceeded max_body_bytes",
                                ));
                            }
                            let budget = DecBudget::compute(max_body, max_ratio, comp_in, dec_out)?;
                            let cur = if chunk.len() > DECOMPRESS_INLINE_THRESHOLD
                                && tokio::runtime::Handle::try_current().is_ok()
                            {
                                let mut layers = layers_opt.take().expect("present");
                                let (layers_back, res) = tokio::task::spawn_blocking(move || {
                                    let res = decompress_chunk(&mut layers, &chunk[..], budget);
                                    (layers, res)
                                })
                                .await
                                .map_err(|e| {
                                    HttpError::decode_error(format!("decompress task failed: {e}"))
                                })?;
                                layers_opt = Some(layers_back);
                                res?
                            } else {
                                decompress_chunk(
                                    layers_opt.as_mut().expect("present"),
                                    &chunk[..],
                                    budget,
                                )?
                            };
                            if !cur.is_empty() {
                                dec_out = dec_out.saturating_add(cur.len());
                                check(comp_in, dec_out)?;
                                return Ok(Some(Bytes::from(cur)));
                            }
                        }
                        Some(Err(e)) => return Err(e),
                        None => {
                            let finished = layers_opt.take().unwrap_or_default();
                            if !seen_any {
                                return Ok(None);
                            }
                            let budget = DecBudget::compute(max_body, max_ratio, comp_in, dec_out)?;
                            let cur = if comp_in > DECOMPRESS_INLINE_THRESHOLD
                                && tokio::runtime::Handle::try_current().is_ok()
                            {
                                tokio::task::spawn_blocking(move || finish_layers(finished, budget))
                                    .await
                                    .map_err(|e| {
                                        HttpError::decode_error(format!(
                                            "decompress finish task failed: {e}"
                                        ))
                                    })??
                            } else {
                                finish_layers(finished, budget)?
                            };
                            if cur.is_empty() {
                                return Ok(None);
                            }
                            dec_out = dec_out.saturating_add(cur.len());
                            check(comp_in, dec_out)?;
                            return Ok(Some(Bytes::from(cur)));
                        }
                    }
                }
            }
            .await;
            match step {
                Ok(Some(b)) => Some((Ok(b), (raw, layers_opt, comp_in, dec_out, seen_any))),
                Ok(None) => None,
                Err(e) => Some((Err(e), (raw, None, comp_in, dec_out, seen_any))),
            }
        },
    );
    resp.headers.remove("content-encoding");
    resp.headers.remove("content-length");
    resp.body = ResponseBody::from_stream(decoded).with_max_body_bytes(max_body);
    if let Some(g) = guard {
        resp.body.set_abort_guard(g);
    }
    Ok(resp)
}
#[cfg(all(not(target_arch = "wasm32"), not(feature = "compression")))]
pub(crate) fn maybe_decompress_response(
    resp: HttpResponse,
    _max_body: Option<usize>,
    _max_ratio: Option<usize>,
) -> Result<HttpResponse, HttpError> {
    if matches!(resp.status, 100..=199 | 204 | 304)
        || resp
            .meta
            .as_ref()
            .is_some_and(|m| m.method.eq_ignore_ascii_case("HEAD"))
        || resp
            .headers
            .get("content-length")
            .is_some_and(|v| v.trim() == "0")
    {
        return Ok(resp);
    }
    let Some(ce) = resp.headers.get("content-encoding") else {
        return Ok(resp);
    };
    let encs: Vec<String> = ce
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "identity")
        .collect();
    if encs.is_empty()
        || !encs
            .iter()
            .all(|e| matches!(e.as_str(), "gzip" | "x-gzip" | "deflate" | "br"))
    {
        return Ok(resp);
    }
    let ce_owned = ce.to_owned();
    resp.cancel();
    Err(HttpError::decode_error(format!(
        "compressed response ('{ce_owned}') requires the `compression` feature"
    )))
}
#[cfg(target_arch = "wasm32")]
pub(crate) fn maybe_decompress_response(
    resp: HttpResponse,
    _: Option<usize>,
    _: Option<usize>,
) -> Result<HttpResponse, HttpError> {
    Ok(resp)
}
