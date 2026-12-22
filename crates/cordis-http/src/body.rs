//! Unified `RequestBody`, streaming `MultipartForm`, `ResponseBody`, `HttpResponse`, `DecodedValue`, and decompression.

use std::any::Any;
use std::collections::VecDeque;
use std::fmt;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures_util::stream::{self, Stream, StreamExt};
use serde::{Serialize, de::DeserializeOwned};

use crate::config::HttpHeaders;
use crate::event_stream::{EventStream, parse_event_stream_with_limit};
use crate::types::HttpError;

pub type BoxByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, HttpError>> + Send>>;

macro_rules! fns { ($($it:item)*) => { $($it)* }; }

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone)]
pub enum BodyChunk {
    Ntex(ntex::util::Bytes),
    Bytes(Bytes),
}
#[cfg(not(target_arch = "wasm32"))]
impl BodyChunk {
    fns! {
        pub fn len(&self) -> usize { self.as_slice().len() }
        pub fn is_empty(&self) -> bool { self.as_slice().is_empty() }
        pub fn as_slice(&self) -> &[u8] { match self { Self::Ntex(b) => b.as_ref(), Self::Bytes(b) => b.as_ref() } }
        pub fn into_bytes(self) -> Bytes { match self { Self::Ntex(b) => Bytes::copy_from_slice(b.as_ref()), Self::Bytes(b) => b } }
        pub fn into_ntex_bytes(self) -> ntex::util::Bytes { match self { Self::Ntex(b) => b, Self::Bytes(b) => ntex::util::Bytes::copy_from_slice(b.as_ref()) } }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub type BoxChunkStream = Pin<Box<dyn Stream<Item = Result<BodyChunk, HttpError>> + Send>>;
#[cfg(target_arch = "wasm32")]
type BoxChunkStream = BoxByteStream;

fn json_to_vec<T: Serialize + ?Sized>(v: &T) -> Result<Vec<u8>, HttpError> {
    #[cfg(not(target_arch = "wasm32"))]
    return sonic_rs::to_vec(v).map_err(|e| HttpError::decode_error(format!("JSON encode: {e}")));
    #[cfg(target_arch = "wasm32")]
    return serde_json::to_vec(v).map_err(|e| HttpError::decode_error(format!("JSON encode: {e}")));
}
pub(crate) fn decode_json_bytes<T: DeserializeOwned>(b: &[u8]) -> Result<T, HttpError> {
    #[cfg(not(target_arch = "wasm32"))]
    return sonic_rs::from_slice(b)
        .map_err(|e| HttpError::decode_error(format!("JSON decode: {e}")));
    #[cfg(target_arch = "wasm32")]
    return serde_json::from_slice(b)
        .map_err(|e| HttpError::decode_error(format!("JSON decode: {e}")));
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
    fns! {
        pub fn empty() -> Self { Self::Empty }
        pub fn text(s: impl Into<String>) -> Self { Self::bytes_with_content_type(Bytes::from(s.into()), "text/plain; charset=utf-8") }
        pub fn bytes(data: impl Into<Bytes>) -> Self { Self::Bytes { data: data.into(), content_type: None } }
        pub fn bytes_with_content_type(data: impl Into<Bytes>, ct: impl Into<String>) -> Self { Self::Bytes { data: data.into(), content_type: Some(ct.into()) } }
        pub fn json<T: Serialize + ?Sized>(v: &T) -> Result<Self, HttpError> { Ok(Self::bytes_with_content_type(Bytes::from(json_to_vec(v).map_err(|e| HttpError::config_error(e.message()))?), "application/json")) }
        pub fn postcard<T: Serialize + ?Sized>(v: &T) -> Result<Self, HttpError> { Ok(Self::bytes_with_content_type(Bytes::from(crate::config::to_postcard_bytes(v).map_err(|e| HttpError::config_error(e.message()))?), "application/x-postcard")) }
        pub fn form<T: Serialize + ?Sized>(v: &T) -> Result<Self, HttpError> { let s = serde_urlencoded::to_string(v).map_err(|e| HttpError::config_error(format!("form encode: {e}")))?; Ok(Self::bytes_with_content_type(Bytes::from(s), "application/x-www-form-urlencoded")) }
        pub fn form_pairs<I: IntoIterator<Item = (K, V)>, K: AsRef<str>, V: AsRef<str>>(pairs: I) -> Self { let mut ser = url::form_urlencoded::Serializer::new(String::new()); for (k, v) in pairs { ser.append_pair(k.as_ref(), v.as_ref()); } Self::bytes_with_content_type(Bytes::from(ser.finish()), "application/x-www-form-urlencoded") }
        pub fn is_empty(&self) -> bool { matches!(self, Self::Empty) }
        pub fn is_replayable(&self) -> bool { matches!(self, Self::Empty | Self::Bytes { .. }) }
        pub fn try_clone_replayable(&self) -> Option<Self> { self.is_replayable().then(|| self.clone()) }
        pub fn default_content_type(&self) -> Option<&str> { match self { Self::Empty => None, Self::Bytes { content_type, .. } | Self::Stream { content_type, .. } => content_type.as_deref() } }
    }
    pub fn stream<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(
        s: S,
        content_type: Option<String>,
    ) -> Self {
        #[cfg(not(target_arch = "wasm32"))]
        let boxed: BoxChunkStream = Box::pin(s.map(|r| r.map(BodyChunk::Bytes)));
        #[cfg(target_arch = "wasm32")]
        let boxed: BoxChunkStream = Box::pin(s);
        Self::Stream {
            stream: Arc::new(Mutex::new(Some(boxed))),
            content_type,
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
    pub fn take_stream(&self) -> Option<BoxByteStream> {
        let s = match self {
            Self::Stream { stream, .. } => stream.lock().ok().and_then(|mut g| g.take())?,
            _ => return None,
        };
        #[cfg(not(target_arch = "wasm32"))]
        return Some(Box::pin(s.map(|r| r.map(BodyChunk::into_bytes))));
        #[cfg(target_arch = "wasm32")]
        return Some(s);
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
    fns! {
        fn new(name: impl Into<String>, ct: Option<&str>, source: MultipartSource) -> Self { Self { name: name.into(), filename: None, content_type: ct.map(str::to_owned), source } }
        pub fn text(name: impl Into<String>, v: impl Into<String>) -> Self { Self::new(name, None, MultipartSource::Bytes(Bytes::from(v.into().replace("\r\n", "\n").replace('\n', "\r\n")))) }
        pub fn bytes(name: impl Into<String>, d: impl Into<Bytes>) -> Self { Self::new(name, Some("application/octet-stream"), MultipartSource::Bytes(d.into())) }
        pub fn stream<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(name: impl Into<String>, s: S) -> Self { Self::new(name, Some("application/octet-stream"), MultipartSource::Stream(Box::pin(s))) }
        pub fn with_filename(mut self, f: impl Into<String>) -> Self { self.filename = Some(f.into()); self }
        pub fn with_content_type(mut self, ct: impl Into<String>) -> Self { self.content_type = Some(ct.into()); self }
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
        let mut raw = [0u8; 16];
        #[cfg(any(not(target_arch = "wasm32"), target_os = "wasi"))]
        let _ = getrandom::fill(&mut raw);
        #[cfg(all(target_arch = "wasm32", not(target_os = "wasi")))]
        {
            static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
            let a = SEQ
                .fetch_add(1, Ordering::Relaxed)
                .wrapping_mul(0x9e37_79b9_7f4a_7c15);
            raw[..8].copy_from_slice(&a.to_le_bytes());
            raw[8..].copy_from_slice(&a.wrapping_mul(0xbf58_476d_1ce4_e5b9).to_le_bytes());
        }
        let boundary = raw
            .iter()
            .fold(String::from("----cordis-formdata-"), |mut s, b| {
                use fmt::Write as _;
                let _ = write!(s, "{b:02x}");
                s
            });
        Self {
            boundary,
            parts: Vec::new(),
        }
    }
    fns! {
        pub fn with_boundary(b: impl Into<String>) -> Result<Self, HttpError> { let b = b.into(); (!b.is_empty() && b.len() <= 70 && b.bytes().all(|c| (0x21..=0x7E).contains(&c))).then_some(Self { boundary: b, parts: Vec::new() }).ok_or_else(|| HttpError::config_error("invalid multipart boundary")) }
        pub fn boundary(&self) -> &str { &self.boundary }
        pub fn content_type(&self) -> String { format!("multipart/form-data; boundary={}", self.boundary) }
        pub fn text(mut self, k: impl Into<String>, v: impl Into<String>) -> Self { self.parts.push(MultipartPart::text(k, v)); self }
        pub fn file(mut self, name: impl Into<String>, filename: impl Into<String>, data: impl Into<Bytes>, ct: Option<&str>) -> Self { let mut p = MultipartPart::bytes(name, data).with_filename(filename); if let Some(c) = ct { p = p.with_content_type(c); } self.parts.push(p); self }
        pub fn part(mut self, p: MultipartPart) -> Self { self.parts.push(p); self }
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
        let stream = stream::unfold(st, |(b, mut parts, mut cur, mut done)| async move {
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
        });
        RequestBody::stream(stream, Some(ct))
    }
}

#[derive(Debug, Clone, Default)]
pub struct HttpRequestMeta {
    pub method: String,
    pub url: String,
}

#[cfg(not(target_arch = "wasm32"))]
type BufferedChunk = BodyChunk;
#[cfg(target_arch = "wasm32")]
type BufferedChunk = Bytes;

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
    fns! {
        fn wrap(inner: BodyInner) -> Self { Self { inner: Arc::new(Mutex::new(Some(inner))), guard: Arc::new(Mutex::new(None)), cancelled: Arc::new(AtomicBool::new(false)), max_body_bytes: None, declared_len: None } }
        pub fn empty() -> Self { Self::wrap(BodyInner::Empty) }
        pub fn with_max_body_bytes(mut self, max: Option<usize>) -> Self { self.max_body_bytes = max; self }
        pub fn set_max_body_bytes(&mut self, max: Option<usize>) { self.max_body_bytes = max; }
        pub fn set_declared_content_length(&mut self, len: Option<u64>) { self.declared_len = len; }
        pub fn max_body_bytes(&self) -> Option<usize> { self.max_body_bytes }
        pub(crate) fn set_abort_guard(&self, g: AbortGuard) { if let Ok(mut slot) = self.guard.lock() { *slot = Some(g); } }
        pub(crate) fn take_abort_guard(&self) -> Option<AbortGuard> { self.guard.lock().ok().and_then(|mut g| g.take()) }
        pub fn cancel(&self) {
            self.cancelled.store(true, Ordering::Release);
            if let Ok(mut g) = self.inner.lock() { *g = None; }
            if let Ok(mut g) = self.guard.lock() { *g = None; }
        }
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
    pub fn from_stream<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(s: S) -> Self {
        #[cfg(not(target_arch = "wasm32"))]
        return Self::wrap(BodyInner::Stream(Box::pin(
            s.map(|r| r.map(BodyChunk::Bytes)),
        )));
        #[cfg(target_arch = "wasm32")]
        return Self::wrap(BodyInner::Stream(Box::pin(s)));
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn from_ntex_stream<S: Stream<Item = Result<BodyChunk, HttpError>> + Send + 'static>(
        s: S,
    ) -> Self {
        Self::wrap(BodyInner::Stream(Box::pin(s)))
    }
    fn take_inner_stream(&self) -> BoxChunkStream {
        let (max, cancelled, guard) = (
            self.max_body_bytes,
            Arc::clone(&self.cancelled),
            self.take_abort_guard(),
        );
        match self.inner.lock().ok().and_then(|mut g| g.take()) {
            None | Some(BodyInner::Empty) => {
                drop(guard);
                Box::pin(stream::empty())
            }
            Some(BodyInner::Buffered(c)) => {
                drop(guard);
                Box::pin(stream::once(async move {
                    if max.is_some_and(|m| c.len() > m) {
                        Err(HttpError::decode_error(
                            "response body exceeded max_body_bytes",
                        ))
                    } else {
                        Ok(c)
                    }
                }))
            }
            Some(BodyInner::Stream(inner)) => Box::pin(stream::unfold(
                (inner, cancelled, guard, 0usize),
                move |(mut s, c, g, mut seen)| async move {
                    if c.load(Ordering::Acquire) {
                        drop(g);
                        return None;
                    }
                    match s.next().await {
                        Some(Ok(chunk)) => {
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
                        Some(Err(e)) => Some((Err(e), (s, c, g, seen))),
                        None => {
                            drop(g);
                            None
                        }
                    }
                },
            )),
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn into_chunk_stream(&self) -> BoxChunkStream {
        self.take_inner_stream()
    }
    pub fn into_stream(&self) -> BoxByteStream {
        #[cfg(not(target_arch = "wasm32"))]
        return Box::pin(
            self.take_inner_stream()
                .map(|r| r.map(BodyChunk::into_bytes)),
        );
        #[cfg(target_arch = "wasm32")]
        return self.take_inner_stream();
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
    fns! {
        fn with_body(status: u16, status_text: impl Into<String>, body: ResponseBody) -> Self { Self { status, status_text: status_text.into(), headers: HttpHeaders::new(), url: String::new(), body, meta: None, max_sse_event_bytes: None } }
        pub fn new(s: u16, t: impl Into<String>, b: impl Into<Bytes>) -> Self { Self::with_body(s, t, ResponseBody::from_bytes(b)) }
        pub fn empty(s: u16, t: impl Into<String>) -> Self { Self::with_body(s, t, ResponseBody::empty()) }
        pub fn streaming<S: Stream<Item = Result<Bytes, HttpError>> + Send + 'static>(s: u16, t: impl Into<String>, st: S) -> Self { Self::with_body(s, t, ResponseBody::from_stream(st)) }
        pub fn with_max_body_bytes(mut self, m: Option<usize>) -> Self { self.body.set_max_body_bytes(m); self }
        pub fn with_header(mut self, k: impl Into<String>, v: impl Into<String>) -> Self { self.headers.append(k, v); self }
        pub fn with_url(mut self, u: impl Into<String>) -> Self { self.url = u.into(); self }
        pub fn with_meta(mut self, m: HttpRequestMeta) -> Self { self.meta = Some(m); self }
        pub fn with_headers(mut self, h: HttpHeaders) -> Self { self.headers = h; self }
        pub fn with_max_sse_event_bytes(mut self, m: Option<usize>) -> Self { self.max_sse_event_bytes = m; self }
        pub fn has_meta(&self) -> bool { self.meta.is_some() }
        pub fn is_success(&self) -> bool { (200..300).contains(&self.status) }
        pub fn stream(&self) -> BoxByteStream { self.body.into_stream() }
        pub fn event_stream(&self) -> EventStream { parse_event_stream_with_limit(self.stream(), self.max_sse_event_bytes) }
        pub fn cancel(&self) { self.body.cancel() }
        fn err_meta(&self) -> (&str, &str) { (self.meta.as_ref().map_or("GET", |x| x.method.as_str()), self.meta.as_ref().map_or(self.url.as_str(), |x| x.url.as_str())) }
        pub fn error_for_status(self) -> Result<Self, HttpError> { if self.is_success() { return Ok(self); } let (m, u) = (self.err_meta().0.to_owned(), self.err_meta().1.to_owned()); let (st, txt) = (self.status, self.status_text.clone()); Err(HttpError::status_error(m, &u, st, &txt, Some(self))) }
        pub fn error_for_status_ref(&self) -> Result<&Self, HttpError> { if self.is_success() { return Ok(self); } let (m, u) = self.err_meta(); Err(HttpError::status_error(m, u, self.status, &self.status_text, None)) }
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
    fns! {
        pub async fn bytes(&self) -> Result<Bytes, HttpError> { self.body.bytes().await }
        pub async fn text(&self) -> Result<String, HttpError> { Ok(String::from_utf8_lossy(&self.bytes().await?).into_owned()) }
        pub async fn json<T: DeserializeOwned>(&self) -> Result<T, HttpError> { decode_json_bytes(&self.bytes().await?) }
        pub async fn postcard<T: DeserializeOwned>(&self) -> Result<T, HttpError> { crate::config::from_postcard_bytes(&self.bytes().await?) }
    }
    pub async fn json_bytes(&self) -> Result<Bytes, HttpError> {
        let b = self.bytes().await?;
        #[cfg(not(target_arch = "wasm32"))]
        let _: sonic_rs::Value = decode_json_bytes(&b)?;
        #[cfg(target_arch = "wasm32")]
        let _: serde_json::Value = decode_json_bytes(&b)?;
        Ok(b)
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
    fns! {
        pub fn from_json<T: Serialize + ?Sized>(v: &T) -> Result<Self, HttpError> { Ok(Self::JsonBytes(Bytes::from(json_to_vec(v)?))) }
        pub fn into_json<T: DeserializeOwned>(self) -> Result<T, HttpError> { decode_json_bytes(&self.into_json_bytes()?) }
    }
    decoded_into!(into_text => Text(String), into_json_bytes => JsonBytes(Bytes), into_bytes => Bytes(Bytes),
                  into_headers => Headers(HttpHeaders), into_stream => Stream(BoxByteStream), into_event_stream => EventStream(EventStream),);
}

pub(crate) const AUTO_ACCEPT_ENCODING: &str = "gzip, deflate, br";

#[cfg(not(target_arch = "wasm32"))]
enum LayerDec {
    Gz(flate2::write::GzDecoder<Vec<u8>>),
    DeflateInit,
    Zlib(flate2::write::ZlibDecoder<Vec<u8>>),
    DeflateRaw(flate2::write::DeflateDecoder<Vec<u8>>),
    Br(Box<brotli::DecompressorWriter<Vec<u8>>>),
}
#[cfg(not(target_arch = "wasm32"))]
impl LayerDec {
    fn new(enc: &str) -> Self {
        match enc {
            "gzip" | "x-gzip" => Self::Gz(flate2::write::GzDecoder::new(Vec::new())),
            "deflate" => Self::DeflateInit,
            "br" => Self::Br(Box::new(brotli::DecompressorWriter::new(Vec::new(), 4096))),
            _ => unreachable!(),
        }
    }
    fn push(&mut self, mut input: &[u8]) -> Result<Vec<u8>, HttpError> {
        use std::io::Write as _;
        if input.is_empty() {
            return Ok(Vec::new());
        }
        let map_e = |e: std::io::Error| HttpError::decode_error(format!("decompress: {e}"));
        match self {
            Self::Gz(d) => {
                while !input.is_empty() {
                    let n = d.write(input).map_err(map_e)?;
                    if n == 0 {
                        let prev = std::mem::replace(d, flate2::write::GzDecoder::new(Vec::new()));
                        let buf = prev.finish().map_err(map_e)?;
                        *d = flate2::write::GzDecoder::new(buf);
                        let n2 = d.write(input).map_err(map_e)?;
                        if n2 == 0 {
                            return Err(HttpError::decode_error("decompress: stalled gzip stream"));
                        }
                        input = &input[n2..];
                    } else {
                        input = &input[n..];
                    }
                }
                d.flush().map_err(map_e)?;
                Ok(std::mem::take(d.get_mut()))
            }
            Self::DeflateInit => {
                let mut z = flate2::write::ZlibDecoder::new(Vec::new());
                if z.write_all(input).is_ok() && z.flush().is_ok() {
                    let out = std::mem::take(z.get_mut());
                    *self = Self::Zlib(z);
                    Ok(out)
                } else {
                    let mut r = flate2::write::DeflateDecoder::new(Vec::new());
                    r.write_all(input).map_err(map_e)?;
                    r.flush().map_err(map_e)?;
                    let out = std::mem::take(r.get_mut());
                    *self = Self::DeflateRaw(r);
                    Ok(out)
                }
            }
            Self::Zlib(d) => {
                d.write_all(input).map_err(map_e)?;
                d.flush().map_err(map_e)?;
                Ok(std::mem::take(d.get_mut()))
            }
            Self::DeflateRaw(d) => {
                d.write_all(input).map_err(map_e)?;
                d.flush().map_err(map_e)?;
                Ok(std::mem::take(d.get_mut()))
            }
            Self::Br(d) => {
                d.write_all(input).map_err(map_e)?;
                d.flush().map_err(map_e)?;
                Ok(std::mem::take(d.get_mut()))
            }
        }
    }
    fn finish(self) -> Result<Vec<u8>, HttpError> {
        let map_e = |e: std::io::Error| HttpError::decode_error(format!("decompress: {e}"));
        match self {
            Self::Gz(d) => d.finish().map_err(map_e),
            Self::DeflateInit => Ok(Vec::new()),
            Self::Zlib(d) => d.finish().map_err(map_e),
            Self::DeflateRaw(d) => d.finish().map_err(map_e),
            Self::Br(d) => d
                .into_inner()
                .map_err(|_| HttpError::decode_error("decompress: brotli truncated")),
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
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
    let Some(ce) = resp.headers.get("content-encoding").map(str::to_owned) else {
        return Ok(resp);
    };
    let encs: Vec<String> = ce
        .split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "identity")
        .collect();
    if encs.is_empty() {
        return Ok(resp);
    }
    if encs.len() > 4 {
        return Err(HttpError::decode_error(
            "too many stacked content-encoding layers",
        ));
    }
    if !encs
        .iter()
        .all(|e| matches!(e.as_str(), "gzip" | "x-gzip" | "deflate" | "br"))
    {
        return Ok(resp);
    }
    let guard = resp.body.take_abort_guard();
    let raw = resp.body.into_stream();
    let layers: Vec<LayerDec> = encs.iter().rev().map(|e| LayerDec::new(e)).collect();
    let decoded = stream::unfold(
        (raw, Some(layers), 0usize, 0usize, false),
        move |(mut raw, mut layers_opt, mut comp_in, mut dec_out, mut seen_any)| async move {
            let layers = layers_opt.as_mut()?;
            let check_limits = |c_in: usize, d_out: usize| -> Result<(), HttpError> {
                if max_body.is_some_and(|m| d_out > m) {
                    return Err(HttpError::decode_error(
                        "decompressed body exceeded max_body_bytes",
                    ));
                }
                if max_ratio.is_some_and(|r| d_out > c_in.max(1).saturating_mul(r).max(64 * 1024)) {
                    return Err(HttpError::decode_error(
                        "decompressed body exceeded safety ratio",
                    ));
                }
                Ok(())
            };
            loop {
                match raw.next().await {
                    Some(Ok(chunk)) => {
                        if chunk.is_empty() {
                            continue;
                        }
                        seen_any = true;
                        comp_in = comp_in.saturating_add(chunk.len());
                        if max_body.is_some_and(|m| comp_in > m) {
                            return Some((
                                Err(HttpError::decode_error(
                                    "compressed body exceeded max_body_bytes",
                                )),
                                (raw, None, comp_in, dec_out, seen_any),
                            ));
                        }
                        let mut cur = chunk.to_vec();
                        for dec in layers.iter_mut() {
                            match dec.push(&cur) {
                                Ok(next) => cur = next,
                                Err(e) => {
                                    return Some((Err(e), (raw, None, comp_in, dec_out, seen_any)));
                                }
                            }
                        }
                        if !cur.is_empty() {
                            dec_out = dec_out.saturating_add(cur.len());
                            if let Err(e) = check_limits(comp_in, dec_out) {
                                return Some((Err(e), (raw, None, comp_in, dec_out, seen_any)));
                            }
                            return Some((
                                Ok(Bytes::from(cur)),
                                (raw, layers_opt, comp_in, dec_out, seen_any),
                            ));
                        }
                    }
                    Some(Err(e)) => {
                        return Some((Err(e), (raw, None, comp_in, dec_out, seen_any)));
                    }
                    None => {
                        let finished = layers_opt.take().unwrap_or_default();
                        if !seen_any {
                            return None;
                        }
                        let mut cur = Vec::new();
                        for mut dec in finished {
                            if !cur.is_empty() {
                                match dec.push(&cur) {
                                    Ok(mut next) => match dec.finish() {
                                        Ok(tail) => {
                                            next.extend_from_slice(&tail);
                                            cur = next;
                                        }
                                        Err(e) => {
                                            return Some((
                                                Err(e),
                                                (raw, None, comp_in, dec_out, seen_any),
                                            ));
                                        }
                                    },
                                    Err(e) => {
                                        return Some((
                                            Err(e),
                                            (raw, None, comp_in, dec_out, seen_any),
                                        ));
                                    }
                                }
                            } else {
                                match dec.finish() {
                                    Ok(tail) => cur = tail,
                                    Err(e) => {
                                        return Some((
                                            Err(e),
                                            (raw, None, comp_in, dec_out, seen_any),
                                        ));
                                    }
                                }
                            }
                        }
                        if cur.is_empty() {
                            return None;
                        }
                        dec_out = dec_out.saturating_add(cur.len());
                        if let Err(e) = check_limits(comp_in, dec_out) {
                            return Some((Err(e), (raw, None, comp_in, dec_out, seen_any)));
                        }
                        return Some((
                            Ok(Bytes::from(cur)),
                            (raw, None, comp_in, dec_out, seen_any),
                        ));
                    }
                }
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
#[cfg(target_arch = "wasm32")]
pub(crate) fn maybe_decompress_response(
    resp: HttpResponse,
    _: Option<usize>,
    _: Option<usize>,
) -> Result<HttpResponse, HttpError> {
    Ok(resp)
}
