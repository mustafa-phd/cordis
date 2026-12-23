//! HTTP utilities, `body`, `accept`, `cookie`, `sse`, and `compression`.

use crate::protocol::{BodyLimit, HttpError, ServerError};
use crate::route::RouteParams;
use bytes::Bytes;
use cordis_core::lock::lock;
use futures_util::{Stream, StreamExt, stream};
#[cfg(not(target_arch = "wasm32"))]
use ntex::http::header::{HeaderMap, HeaderName, HeaderValue};
use serde::{Serialize, de::DeserializeOwned};
#[cfg(not(target_arch = "wasm32"))]
use sse::{SSE_CONTENT_TYPE, SseEvent};
use std::{
    borrow::Cow,
    collections::HashMap,
    pin::Pin,
    sync::{Arc, Mutex, OnceLock},
};

type Res<T> = Result<T, ServerError>;
pub type JsonValue = serde_json::Value;
pub type BoxByteStream = Pin<Box<dyn Stream<Item = Res<Bytes>> + Send>>;

pub mod body {
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) use super::IncomingBody;
    pub use super::{
        BoxByteStream, FinalizedBody, FormData, Headers, HttpResponseData, MultipartLimits,
        Request, Response, UploadedFile, parse_form_data,
    };
}

fn herr(s: u16, m: &str) -> ServerError {
    HttpError::new(s, Some(m)).into()
}

pub fn sanitize_header_value(v: &str) -> Cow<'_, str> {
    if !v.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
        return Cow::Borrowed(v);
    }
    Cow::Owned(
        v.chars()
            .filter(|&c| !matches!(c, '\x00'..='\x08' | '\x0A'..='\x1F' | '\x7F'))
            .collect(),
    )
}

fn is_http_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

pub fn decode_percent_lenient(s: &str) -> String {
    if !s.contains('%') {
        return s.to_owned();
    }
    let esc = s
        .replace('+', "%2B")
        .replace('&', "%26")
        .replace('=', "%3D");
    url::form_urlencoded::parse(esc.as_bytes())
        .next()
        .map_or_else(|| s.to_owned(), |(k, _)| k.into_owned())
}

pub fn format_http_date(s: u64) -> Option<String> {
    const MAX_HTTP_DATE_SECS: u64 = 253_402_300_799; // 9999-12-31T23:59:59Z
    if s > MAX_HTTP_DATE_SECS {
        return None;
    }
    let time = std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs(s))?;
    Some(httpdate::fmt_http_date(time))
}

pub fn is_fresh(h: &Headers, etag: Option<&str>, mtime_ms: Option<i64>) -> bool {
    fn strip(s: &str) -> &str {
        s.trim().strip_prefix("W/").unwrap_or(s.trim())
    }
    if let Some(inm) = h.get("if-none-match") {
        let t = inm.trim();
        return t == "*" || etag.is_some_and(|e| t.split(',').any(|x| strip(x) == strip(e)));
    }
    let Some(ims) = h.get("if-modified-since") else {
        return false;
    };
    let Some(res_time) = mtime_ms.filter(|&m| m >= 0).and_then(|m| {
        std::time::UNIX_EPOCH.checked_add(std::time::Duration::from_secs((m / 1000) as u64))
    }) else {
        return false;
    };
    httpdate::parse_http_date(ims.trim()).is_ok_and(|ims_time| res_time <= ims_time)
}

pub fn to_json_vec<T: Serialize>(v: &T) -> Result<Vec<u8>, String> {
    serde_json::to_vec(v).map_err(|e| e.to_string())
}
pub fn from_json_slice<T: DeserializeOwned>(b: &[u8]) -> Result<T, String> {
    serde_json::from_slice(b).map_err(|e| e.to_string())
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Headers {
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) inner: HeaderMap,
    #[cfg(target_arch = "wasm32")]
    inner: HashMap<String, Vec<String>>,
}
#[cfg(not(target_arch = "wasm32"))]
impl Headers {
    fn parse_pair(k: &str, v: &str) -> Option<(HeaderName, HeaderValue)> {
        Some((
            HeaderName::from_bytes(k.as_bytes()).ok()?,
            HeaderValue::from_str(&sanitize_header_value(v)).ok()?,
        ))
    }
    pub fn set(&mut self, k: impl AsRef<str>, v: impl Into<String>) {
        if let Some((n, val)) = Self::parse_pair(k.as_ref(), &v.into()) {
            self.inner.insert(n, val);
        }
    }
    pub fn append(&mut self, k: impl AsRef<str>, v: impl Into<String>) {
        if let Some((n, val)) = Self::parse_pair(k.as_ref(), &v.into()) {
            self.inner.append(n, val);
        }
    }
    pub fn delete(&mut self, k: &str) {
        self.inner.remove(k);
    }
    pub fn get_all(&self, k: &str) -> Vec<&str> {
        self.inner
            .get_all(k)
            .filter_map(|v| v.to_str().ok())
            .collect()
    }
    pub fn has(&self, k: &str) -> bool {
        self.inner.contains_key(k)
    }
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.inner
            .iter()
            .filter_map(|(k, v)| Some((k.as_str(), v.to_str().ok()?)))
    }
}
#[cfg(target_arch = "wasm32")]
impl Headers {
    pub fn set(&mut self, k: impl AsRef<str>, v: impl Into<String>) {
        if is_http_token(k.as_ref()) {
            let val = sanitize_header_value(&v.into()).into_owned();
            self.inner
                .insert(k.as_ref().to_ascii_lowercase(), vec![val]);
        }
    }
    pub fn append(&mut self, k: impl AsRef<str>, v: impl Into<String>) {
        if is_http_token(k.as_ref()) {
            let val = sanitize_header_value(&v.into()).into_owned();
            self.inner
                .entry(k.as_ref().to_ascii_lowercase())
                .or_default()
                .push(val);
        }
    }
    pub fn delete(&mut self, k: &str) {
        self.inner.remove(&k.to_ascii_lowercase());
    }
    pub fn get_all(&self, k: &str) -> Vec<&str> {
        self.inner
            .get(&k.to_ascii_lowercase())
            .map(|v| v.iter().map(String::as_str).collect())
            .unwrap_or_default()
    }
    pub fn has(&self, k: &str) -> bool {
        self.inner.contains_key(&k.to_ascii_lowercase())
    }
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.inner
            .iter()
            .flat_map(|(k, vs)| vs.iter().map(move |v| (k.as_str(), v.as_str())))
    }
}
impl Headers {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn get(&self, k: &str) -> Option<String> {
        let v = self.get_all(k);
        (!v.is_empty()).then(|| v.join(", "))
    }
}

pub(crate) enum IncomingBody {
    Empty,
    Buffered(Bytes),
    #[cfg(not(target_arch = "wasm32"))]
    Lazy(Box<dyn FnOnce() -> BoxByteStream + Send + 'static>),
    Consumed,
}

pub enum FinalizedBody {
    Empty,
    Head {
        content_length: Option<u64>,
    },
    Bytes(Bytes),
    Stream {
        stream: Mutex<BoxByteStream>,
        content_length: Option<u64>,
    },
}
impl FinalizedBody {
    fn from_bytes(b: Bytes) -> Self {
        if b.is_empty() {
            Self::Empty
        } else {
            Self::Bytes(b)
        }
    }
}

pub struct HttpResponseData {
    pub status: u16,
    pub status_text: Option<String>,
    pub headers: Headers,
    pub body: FinalizedBody,
    pub force_close: bool,
}
impl HttpResponseData {
    pub fn new(status: u16, body: impl Into<Bytes>) -> Self {
        let body = FinalizedBody::from_bytes(body.into());
        Self {
            status,
            status_text: None,
            headers: Headers::new(),
            body,
            force_close: false,
        }
    }
    pub fn text(status: u16, text: impl Into<String>) -> Self {
        Self::new(status, text.into().into_bytes())
            .with_header("content-type", "text/plain; charset=utf-8")
    }
    pub fn with_header(mut self, k: impl AsRef<str>, v: impl Into<String>) -> Self {
        self.headers.set(k, v);
        self
    }
}

struct RequestInner {
    method: String,
    url: String,
    path: String,
    query: Vec<(String, String)>,
    headers: Headers,
    body: Mutex<IncomingBody>,
    body_limit: Mutex<BodyLimit>,
    remote_addr: Option<String>,
    cookies: OnceLock<HashMap<String, String>>,
}

#[derive(Clone)]
pub struct Request {
    inner: Arc<RequestInner>,
    params: Arc<RouteParams>,
}
impl Request {
    pub fn new(
        m: impl Into<String>,
        u: impl Into<String>,
        h: Headers,
        b: Option<Vec<u8>>,
        lim: BodyLimit,
    ) -> Self {
        let inc = b
            .filter(|x| !x.is_empty())
            .map_or(IncomingBody::Empty, |x| IncomingBody::Buffered(x.into()));
        Self::from_incoming(m, u, h, inc, lim)
    }
    pub(crate) fn from_incoming(
        m: impl Into<String>,
        u: impl Into<String>,
        h: Headers,
        body: IncomingBody,
        lim: BodyLimit,
    ) -> Self {
        let url = u.into();
        let (path, query) = match url.split_once('?') {
            Some((p, q)) => (
                p.to_owned(),
                url::form_urlencoded::parse(q.as_bytes())
                    .into_owned()
                    .collect(),
            ),
            None => (url.clone(), Vec::new()),
        };
        let inner = RequestInner {
            method: m.into().to_ascii_uppercase(),
            url,
            path,
            query,
            headers: h,
            body: Mutex::new(body),
            body_limit: Mutex::new(lim),
            remote_addr: None,
            cookies: OnceLock::new(),
        };
        Self {
            inner: Arc::new(inner),
            params: Arc::default(),
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn with_remote_addr(mut self, addr: String) -> Self {
        if let Some(i) = Arc::get_mut(&mut self.inner) {
            i.remote_addr = Some(addr);
        }
        self
    }
    pub fn method(&self) -> &str {
        &self.inner.method
    }
    pub fn url(&self) -> &str {
        &self.inner.url
    }
    pub fn path(&self) -> &str {
        &self.inner.path
    }
    pub fn query(&self) -> &[(String, String)] {
        &self.inner.query
    }
    pub fn remote_addr(&self) -> Option<&str> {
        self.inner.remote_addr.as_deref()
    }
    pub fn headers(&self) -> &Headers {
        &self.inner.headers
    }
    pub fn header(&self, k: &str) -> Option<String> {
        self.inner.headers.get(k)
    }
    pub fn params(&self) -> &RouteParams {
        &self.params
    }
    pub fn param(&self, k: &str) -> Option<String> {
        self.params.get(k).map(str::to_owned)
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn with_params(&self, p: RouteParams) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            params: Arc::new(p),
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn set_body_limit(&self, lim: BodyLimit) {
        *lock(&self.inner.body_limit) = lim;
    }
    pub fn cookies(&self) -> &HashMap<String, String> {
        self.inner.cookies.get_or_init(|| {
            let mut m = HashMap::new();
            for v in self.inner.headers.get_all("cookie") {
                cookie::parse_cookie_header_into(v, &mut m);
            }
            m
        })
    }
    pub async fn stream(&self) -> Res<BoxByteStream> {
        let lim = match *lock(&self.inner.body_limit) {
            BodyLimit::Bytes(n) if n > 0 => Some(n),
            _ => None,
        };
        let big = || {
            HttpError::new(413, Some("Payload Too Large"))
                .with_code("PAYLOAD_TOO_LARGE")
                .into()
        };
        match std::mem::replace(&mut *lock(&self.inner.body), IncomingBody::Consumed) {
            IncomingBody::Empty => Ok(Box::pin(stream::empty())),
            IncomingBody::Buffered(b) if lim.is_some_and(|m| b.len() > m) => Err(big()),
            IncomingBody::Buffered(b) => Ok(Box::pin(stream::once(async move { Ok(b) }))),
            #[cfg(not(target_arch = "wasm32"))]
            IncomingBody::Lazy(f) => {
                let s = f();
                let Some(max) = lim else { return Ok(s) };
                Ok(Box::pin(stream::unfold(
                    (Some(s), 0usize),
                    move |(s, mut seen)| async move {
                        let mut s = s?;
                        match s.next().await? {
                            Ok(c) if seen.saturating_add(c.len()) > max => {
                                Some((Err(big()), (None, seen)))
                            }
                            Ok(c) => {
                                seen += c.len();
                                Some((Ok(c), (Some(s), seen)))
                            }
                            Err(e) => Some((Err(e), (None, seen))),
                        }
                    },
                )))
            }
            IncomingBody::Consumed => Err(ServerError::internal("request body already consumed")),
        }
    }
    pub async fn bytes(&self) -> Res<Vec<u8>> {
        let (mut s, mut out) = (self.stream().await?, Vec::new());
        while let Some(c) = s.next().await {
            out.extend_from_slice(&c?);
        }
        Ok(out)
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) async fn buffer_body(&self) -> Res<Bytes> {
        let bytes = Bytes::from(self.bytes().await?);
        *lock(&self.inner.body) = IncomingBody::Buffered(bytes.clone());
        Ok(bytes)
    }
    pub async fn text(&self) -> Res<String> {
        String::from_utf8(self.bytes().await?)
            .map_err(|e| herr(400, &format!("invalid UTF-8: {e}")))
    }
    pub async fn json<T: DeserializeOwned>(&self) -> Res<T> {
        from_json_slice(&self.bytes().await?).map_err(|e| {
            HttpError::new(400, Some(e))
                .with_code("INVALID_JSON")
                .into()
        })
    }
    pub async fn form(&self) -> Res<Vec<(String, String)>> {
        let ct = self.header("content-type").unwrap_or_default();
        let m = ct.split(';').next().unwrap_or("").trim();
        if !m.is_empty() && !m.eq_ignore_ascii_case("application/x-www-form-urlencoded") {
            return Err(herr(415, "Unsupported Media Type"));
        }
        Ok(url::form_urlencoded::parse(&self.bytes().await?)
            .into_owned()
            .collect())
    }
    pub async fn multipart(&self, limits: MultipartLimits) -> Res<FormData> {
        let ct = self
            .header("content-type")
            .ok_or_else(|| herr(415, "Unsupported Media Type"))?;
        let mut parts = ct.split(';');
        let ok = parts
            .next()
            .is_some_and(|p| p.trim().eq_ignore_ascii_case("multipart/form-data"));
        let b = ok
            .then(|| {
                parts.find_map(|p| {
                    let (k, v) = p.split_once('=')?;
                    let v = v.trim().trim_matches('"');
                    (k.trim().eq_ignore_ascii_case("boundary") && !v.is_empty() && v.len() <= 70)
                        .then_some(v)
                })
            })
            .flatten()
            .ok_or_else(|| herr(415, "Unsupported Media Type"))?;
        let mut s = self.stream().await?;
        let mut buf = Vec::new();
        while let Some(c) = s.next().await {
            let chunk = c?;
            if buf.len().saturating_add(chunk.len()) > limits.max_total_size {
                return Err(herr(413, "Payload Too Large"));
            }
            buf.extend_from_slice(&chunk);
        }
        parse_form_data(&buf, b, &limits)
    }
}

#[derive(Clone)]
pub struct Response {
    inner: Arc<Mutex<(HttpResponseData, bool)>>,
}
impl Default for Response {
    fn default() -> Self {
        Self::new()
    }
}
impl Response {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new((
                HttpResponseData::new(200, Bytes::new()),
                false,
            ))),
        }
    }
    pub fn status(&self, s: u16) -> &Self {
        lock(&self.inner).0.status = s;
        self
    }
    pub fn status_text(&self) -> String {
        let g = lock(&self.inner);
        g.0.status_text
            .clone()
            .unwrap_or_else(|| crate::protocol::default_status_message(g.0.status).to_owned())
    }
    pub fn set_header(&self, n: impl AsRef<str>, v: impl Into<String>) -> &Self {
        lock(&self.inner).0.headers.set(n, v);
        self
    }
    pub fn append_header(&self, n: impl AsRef<str>, v: impl Into<String>) -> &Self {
        lock(&self.inner).0.headers.append(n, v);
        self
    }
    pub fn is_finalized(&self) -> bool {
        lock(&self.inner).1
    }
    fn set_defaults(&self, pairs: &[(&str, &str)]) {
        let mut g = lock(&self.inner);
        for &(k, v) in pairs {
            if !g.0.headers.has(k) {
                g.0.headers.set(k, v);
            }
        }
    }
    fn finish(&self, body: FinalizedBody) -> &Self {
        let mut g = lock(&self.inner);
        (g.0.body, g.1) = (body, true);
        self
    }
    pub fn bytes(&self, d: impl Into<Bytes>) -> &Self {
        self.finish(FinalizedBody::from_bytes(d.into()))
    }
    pub fn text(&self, text: impl Into<String>) -> &Self {
        self.set_defaults(&[("content-type", "text/plain; charset=utf-8")]);
        self.bytes(text.into().into_bytes())
    }
    pub fn json<T: Serialize>(&self, v: &T) -> Res<&Self> {
        let b = to_json_vec(v).map_err(ServerError::internal)?;
        self.set_header("content-type", "application/json").bytes(b);
        Ok(self)
    }
    pub fn stream(&self, s: BoxByteStream) -> &Self {
        self.finish(FinalizedBody::Stream {
            stream: Mutex::new(s),
            content_length: None,
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub fn sse<
        S: Stream<Item = Result<SseEvent, E>> + Send + 'static,
        E: Into<ServerError> + 'static,
    >(
        &self,
        events: S,
    ) -> &Self {
        let s = Box::pin(events.map(|r| r.map(SseEvent::into_bytes).map_err(Into::into)));
        self.set_header("content-type", SSE_CONTENT_TYPE)
            .set_header("cache-control", "no-cache")
            .stream(s)
    }
    fn html_headers(&self) {
        self.set_defaults(&[
            ("content-type", "text/html; charset=utf-8"),
            ("x-content-type-options", "nosniff"),
            ("cache-control", "no-store"),
        ]);
    }
    pub fn set_html(&self, html: impl Into<String>) -> &Self {
        self.html_headers();
        self.bytes(html.into().into_bytes())
    }
    #[cfg(feature = "ssr")]
    pub fn set_html_stream_with_options(
        &self,
        html: cordis_ssr::Html,
        opts: cordis_ssr::RenderOptions,
    ) -> &Self {
        self.html_headers();
        self.stream(cordis_ssr::into_box_byte_stream(html, opts, |e| {
            ServerError::internal(e.to_string())
        }))
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn apply_data(&self, d: HttpResponseData) {
        let mut g = lock(&self.inner);
        g.0.status = d.status;
        g.0.status_text = d.status_text.or_else(|| g.0.status_text.take());
        for (k, v) in &d.headers.inner {
            g.0.headers.inner.append(k.clone(), v.clone());
        }
        (g.0.body, g.1) = (d.body, true);
    }
    pub fn finalize(&self) -> HttpResponseData {
        let mut g = lock(&self.inner);
        g.1 = true;
        let st = g.0.status;
        std::mem::replace(&mut g.0, HttpResponseData::new(st, Bytes::new()))
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MultipartLimits {
    pub max_fields: usize,
    pub max_field_size: usize,
    pub max_file_size: usize,
    pub max_total_size: usize,
}
impl Default for MultipartLimits {
    fn default() -> Self {
        Self {
            max_fields: 1_000,
            max_field_size: 1_048_576,
            max_file_size: 10 * 1_048_576,
            max_total_size: 20 * 1_048_576,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadedFile {
    pub filename: String,
    pub content_type: Option<String>,
    pub bytes: Vec<u8>,
}
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FormData {
    pub fields: Vec<(String, String)>,
    pub files: Vec<(String, UploadedFile)>,
}

fn parse_disposition_params(header_value: &str) -> (Option<String>, Option<String>) {
    let Some((_, rest)) = header_value.split_once(';') else {
        return (None, None);
    };
    let bytes = rest.as_bytes();
    let mut i = 0usize;
    let (mut name, mut fname) = (None, None);
    while i < bytes.len() {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b';') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let k_start = i;
        while i < bytes.len() && bytes[i] != b'=' && bytes[i] != b';' {
            i += 1;
        }
        let key = rest[k_start..i].trim();
        if i >= bytes.len() || bytes[i] == b';' {
            i += 1;
            continue;
        }
        i += 1; // skip '='
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let val = if i < bytes.len() && bytes[i] == b'"' {
            i += 1;
            let mut out = String::new();
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    if let Some(ch) = rest[i + 1..].chars().next() {
                        out.push(ch);
                        i += 1 + ch.len_utf8();
                    } else {
                        break;
                    }
                } else if bytes[i] == b'"' {
                    i += 1;
                    break;
                } else if let Some(ch) = rest[i..].chars().next() {
                    out.push(ch);
                    i += ch.len_utf8();
                } else {
                    break;
                }
            }
            while i < bytes.len() && bytes[i] != b';' {
                i += 1;
            }
            out
        } else {
            let v_start = i;
            while i < bytes.len() && bytes[i] != b';' {
                i += 1;
            }
            rest[v_start..i].trim().to_owned()
        };
        if key.eq_ignore_ascii_case("name") {
            name = Some(val);
        } else if key.eq_ignore_ascii_case("filename") {
            fname = Some(val);
        }
    }
    (name, fname)
}

pub fn parse_form_data(body: &[u8], boundary: &str, lim: &MultipartLimits) -> Res<FormData> {
    if body.len() > lim.max_total_size {
        return Err(herr(413, "Payload Too Large"));
    }
    let delim = format!("--{boundary}");
    let db = delim.as_bytes();
    let pos: Vec<_> = memchr::memmem::find_iter(body, db)
        .filter(|&i| {
            let before_ok = i == 0 || body[i - 1] == b'\n';
            let after = &body[i + db.len()..];
            let after_ok =
                after.starts_with(b"\r\n") || after.starts_with(b"\n") || after.starts_with(b"--");
            before_ok && after_ok
        })
        .collect();
    if pos.len() < 2 {
        return Err(herr(400, "malformed multipart body"));
    }
    let (mut form, mut count) = (FormData::default(), 0usize);
    for w in pos.windows(2) {
        let p = &body[w[0] + db.len()..w[1]];
        if p.starts_with(b"--") {
            break;
        }
        let p = p
            .strip_prefix(b"\r\n")
            .or_else(|| p.strip_prefix(b"\n"))
            .unwrap_or(p);
        let p = p
            .strip_suffix(b"\r\n")
            .or_else(|| p.strip_suffix(b"\n"))
            .unwrap_or(p);
        let (i, n) = memchr::memmem::find(p, b"\r\n\r\n")
            .map(|i| (i, 4))
            .or_else(|| memchr::memmem::find(p, b"\n\n").map(|i| (i, 2)))
            .ok_or_else(|| herr(400, "malformed multipart headers"))?;
        let (hdr, data) = (&p[..i], &p[i + n..]);
        count += 1;
        if count > lim.max_fields {
            return Err(herr(413, "Payload Too Large"));
        }
        let (mut name, mut fname, mut ct) = (None, None, None);
        for (k, v) in std::str::from_utf8(hdr)
            .unwrap_or("")
            .lines()
            .filter_map(|l| l.split_once(':'))
        {
            if k.trim().eq_ignore_ascii_case("content-disposition") {
                let (n, f) = parse_disposition_params(v);
                if n.is_some() {
                    name = n;
                }
                if f.is_some() {
                    fname = f;
                }
            } else if k.trim().eq_ignore_ascii_case("content-type") {
                ct = Some(v.trim().to_owned());
            }
        }
        let Some(field) = name else { continue };
        if data.len()
            > fname
                .as_ref()
                .map_or(lim.max_field_size, |_| lim.max_file_size)
        {
            return Err(herr(413, "Payload Too Large"));
        }
        if let Some(filename) = fname {
            let file = UploadedFile {
                filename,
                content_type: ct,
                bytes: data.to_vec(),
            };
            form.files.push((field, file));
        } else {
            let s = std::str::from_utf8(data).map_err(|_| herr(400, "non-UTF-8 field"))?;
            form.fields.push((field, s.to_owned()));
        }
    }
    Ok(form)
}

pub mod accept {
    fn parse_items(h: &str) -> Vec<(&str, f32)> {
        h.split(',')
            .filter_map(|item| {
                let (k, r) = item.split_once(';').unwrap_or((item, ""));
                let k = k.trim();
                if k.is_empty() {
                    return None;
                }
                let q = match r.split(';').find_map(|p| {
                    let (pk, pv) = p.trim().split_once('=')?;
                    pk.trim().eq_ignore_ascii_case("q").then(|| {
                        pv.trim()
                            .parse::<f32>()
                            .ok()
                            .filter(|v| v.is_finite() && (0.0..=1.0).contains(v))
                    })
                }) {
                    Some(v) => v?,
                    None => 1.0,
                };
                Some((k, q))
            })
            .collect()
    }
    pub fn negotiate_accept<'a>(header: Option<&str>, types: &'a [&'a str]) -> Option<&'a str> {
        let first = *types.first()?;
        let Some(h) = header.map(str::trim).filter(|s| !s.is_empty()) else {
            return Some(first);
        };
        let specs: Vec<_> = parse_items(h)
            .into_iter()
            .filter_map(|(m, q)| m.split_once('/').map(|(t, s)| (t.trim(), s.trim(), q)))
            .collect();
        let mut best: Option<(f32, u8, &'a str)> = None;
        for &c in types {
            let Some((ct, cs)) = c.split_once('/') else {
                continue;
            };
            let m = specs
                .iter()
                .filter(|&&(t, s, _)| {
                    (t == "*" || t.eq_ignore_ascii_case(ct))
                        && (s == "*" || s.eq_ignore_ascii_case(cs))
                })
                .map(|&(t, s, q)| (q, (u8::from(t != "*") << 1) | u8::from(s != "*")))
                .max_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.total_cmp(&b.0)));
            if let Some((q, sp)) = m
                && q > 0.0
                && best.is_none_or(|b| q > b.0 || (q == b.0 && sp > b.1))
            {
                best = Some((q, sp, c));
            }
        }
        best.map(|x| x.2)
    }
    pub fn negotiate_encodings<'a>(
        header: Option<&str>,
        encodings: &'a [&'a str],
    ) -> Option<&'a str> {
        fn norm(s: &str) -> &str {
            if s.eq_ignore_ascii_case("x-gzip") {
                "gzip"
            } else {
                s
            }
        }
        let specs = parse_items(header?);
        let wc = specs
            .iter()
            .filter_map(|&(c, q)| (c == "*").then_some(q))
            .reduce(f32::max)
            .unwrap_or(0.0);
        encodings
            .iter()
            .copied()
            .filter_map(|c| {
                let q = specs
                    .iter()
                    .filter_map(|&(k, q)| norm(k).eq_ignore_ascii_case(norm(c)).then_some(q))
                    .reduce(f32::max)
                    .unwrap_or(wc);
                (q > 0.0).then_some((c, q))
            })
            .reduce(|a, b| if b.1 > a.1 { b } else { a })
            .map(|x| x.0)
    }
}

pub mod cookie {
    use super::Res;
    use crate::protocol::ServerError;
    use cordis_core::codec::{decode_hex_array, encode_hex_lower};
    use serde::{Deserialize, Serialize};
    use std::{collections::HashMap, fmt::Write};

    #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
    pub enum SameSite {
        Strict,
        Lax,
        None,
    }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct CookieOptions {
        pub path: Option<String>,
        pub domain: Option<String>,
        pub max_age: Option<i64>,
        pub http_only: bool,
        pub secure: bool,
        pub same_site: Option<SameSite>,
    }
    impl Default for CookieOptions {
        fn default() -> Self {
            Self {
                path: Some("/".into()),
                domain: None,
                max_age: None,
                http_only: true,
                secure: false,
                same_site: Some(SameSite::Lax),
            }
        }
    }
    impl CookieOptions {
        pub fn new() -> Self {
            Self::default()
        }
        pub fn with_path(mut self, p: impl Into<String>) -> Self {
            self.path = Some(p.into());
            self
        }
        pub fn with_same_site(mut self, ss: SameSite) -> Self {
            self.same_site = Some(ss);
            self
        }
    }
    pub fn parse_cookie_header_into(header: &str, out: &mut HashMap<String, String>) {
        for (k, v) in header.split(';').filter_map(|p| p.split_once('=')) {
            let n = k.trim();
            if !n.is_empty() && !out.contains_key(n) {
                out.insert(n.to_owned(), v.trim().trim_matches('"').to_owned());
            }
        }
    }
    pub fn format_set_cookie(name: &str, value: &str, opt: &CookieOptions) -> Res<String> {
        let inner = value
            .strip_prefix('"')
            .and_then(|s| s.strip_suffix('"'))
            .unwrap_or(value);
        let ok_n = super::is_http_token(name);
        let ok_v = inner
            .bytes()
            .all(|b| matches!(b, 0x21 | 0x23..=0x2B | 0x2D..=0x3A | 0x3C..=0x5B | 0x5D..=0x7E));
        if !ok_n || !ok_v || (opt.same_site == Some(SameSite::None) && !opt.secure) {
            return Err(ServerError::internal("invalid cookie"));
        }
        let mut out = format!("{name}={value}");
        if let Some(ma) = opt.max_age {
            let _ = write!(out, "; Max-Age={ma}");
        }
        for (l, val) in [("Domain", &opt.domain), ("Path", &opt.path)] {
            if let Some(v) = val {
                if v.is_empty() || !v.bytes().all(|b| (0x20..=0x7E).contains(&b) && b != b';') {
                    return Err(ServerError::internal("invalid cookie attribute"));
                }
                let _ = write!(out, "; {l}={v}");
            }
        }
        if opt.http_only {
            out.push_str("; HttpOnly");
        }
        if opt.secure {
            out.push_str("; Secure");
        }
        if let Some(ss) = opt.same_site {
            let _ = write!(out, "; SameSite={ss:?}");
        }
        Ok(out)
    }
    #[derive(Clone)]
    pub struct CookieSigner {
        keys: Vec<[u8; 32]>,
    }
    impl CookieSigner {
        pub fn new(secrets: &[&[u8]]) -> Res<Self> {
            let keys: Vec<_> = secrets
                .iter()
                .filter(|s| !s.is_empty())
                .map(|s| blake3::derive_key("cordis-server cookie-signer v1", s))
                .collect();
            if keys.is_empty() {
                return Err(ServerError::internal("empty cookie secret"));
            }
            Ok(Self { keys })
        }
        pub fn sign(&self, v: &str) -> String {
            format!(
                "{v}.{}",
                encode_hex_lower(blake3::keyed_hash(&self.keys[0], v.as_bytes()).as_bytes())
            )
        }
        pub fn unsign<'a>(&self, signed: &'a str) -> Option<&'a str> {
            let (val, hex) = signed.rsplit_once('.')?;
            let exp = blake3::Hash::from(decode_hex_array::<32>(hex).ok()?);
            self.keys
                .iter()
                .any(|k| blake3::keyed_hash(k, val.as_bytes()) == exp)
                .then_some(val)
        }
    }
}

pub mod sse {
    use super::Res;
    use crate::protocol::ServerError;
    use bytes::{BufMut, Bytes, BytesMut};
    pub const SSE_CONTENT_TYPE: &str = "text/event-stream";
    #[derive(Debug, Clone, Default, PartialEq, Eq)]
    pub struct SseEvent {
        buf: BytesMut,
    }
    impl SseEvent {
        pub fn new() -> Self {
            Self::default()
        }
        fn field(mut self, pfx: &[u8], val: &str, nul: bool) -> Res<Self> {
            let b = val.as_bytes();
            let bad = if nul {
                memchr::memchr3(b'\r', b'\n', b'\0', b)
            } else {
                memchr::memchr2(b'\r', b'\n', b)
            };
            if bad.is_some() {
                return Err(ServerError::internal("invalid SSE field"));
            }
            self.buf.put_slice(pfx);
            self.buf.put_slice(b);
            self.buf.put_u8(b'\n');
            Ok(self)
        }
        pub fn event(self, name: impl AsRef<str>) -> Res<Self> {
            self.field(b"event: ", name.as_ref(), false)
        }
        pub fn id(self, id: impl AsRef<str>) -> Res<Self> {
            self.field(b"id: ", id.as_ref(), true)
        }
        pub fn data(mut self, data: impl AsRef<str>) -> Self {
            for l in data.as_ref().split('\n') {
                self.buf.put_slice(b"data: ");
                self.buf
                    .put_slice(l.strip_suffix('\r').unwrap_or(l).as_bytes());
                self.buf.put_u8(b'\n');
            }
            self
        }
        pub fn into_bytes(mut self) -> Bytes {
            self.buf.put_u8(b'\n');
            self.buf.freeze()
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub mod compression {
    use super::{BoxByteStream, Headers};
    use crate::protocol::{CompressionConfig, CompressionEncoding, ServerError};
    use bytes::Bytes;
    use flate2::write::{GzEncoder, ZlibEncoder};
    use futures_util::{StreamExt, stream};
    use std::io::Write;
    use tokio::runtime::Handle;

    enum Enc {
        Gzip(GzEncoder<Vec<u8>>),
        Deflate(ZlibEncoder<Vec<u8>>),
        Br(Box<brotli::CompressorWriter<Vec<u8>>>),
    }
    impl Enc {
        fn new(e: CompressionEncoding) -> Self {
            match e {
                CompressionEncoding::Gzip => Self::Gzip(GzEncoder::new(vec![], Default::default())),
                CompressionEncoding::Deflate => {
                    Self::Deflate(ZlibEncoder::new(vec![], Default::default()))
                }
                CompressionEncoding::Br => {
                    Self::Br(Box::new(brotli::CompressorWriter::new(vec![], 4096, 4, 18)))
                }
            }
        }
        fn push(&mut self, d: &[u8]) -> std::io::Result<Vec<u8>> {
            macro_rules! w {
                ($x:expr) => {{
                    $x.write_all(d)?;
                    Ok(std::mem::take($x.get_mut()))
                }};
            }
            match self {
                Self::Gzip(x) => w!(x),
                Self::Deflate(x) => w!(x),
                Self::Br(x) => w!(x),
            }
        }
        fn finish(self) -> std::io::Result<Vec<u8>> {
            match self {
                Self::Gzip(x) => x.finish(),
                Self::Deflate(x) => x.finish(),
                Self::Br(x) => Ok(x.into_inner()),
            }
        }
    }

    pub fn select_compression(
        cfg: &CompressionConfig,
        status: u16,
        ae: Option<&str>,
        h: &Headers,
        len: Option<u64>,
    ) -> Option<CompressionEncoding> {
        let ce = h
            .get("content-encoding")
            .is_some_and(|v| !v.trim().is_empty());
        let nt = h
            .get("cache-control")
            .is_some_and(|c| c.to_ascii_lowercase().contains("no-transform"));
        if !cfg.enabled
            || cfg.encodings.is_empty()
            || status < 200
            || matches!(status, 204 | 206 | 304)
            || ce
            || nt
            || len.is_some_and(|l| l < cfg.threshold as u64)
        {
            return None;
        }
        let m = h
            .get("content-type")?
            .split(';')
            .next()?
            .trim()
            .to_ascii_lowercase();
        let def_ok = m.starts_with("text/")
            || m.ends_with("+json")
            || m.ends_with("+xml")
            || matches!(
                m.as_str(),
                "application/json"
                    | "application/javascript"
                    | "application/xml"
                    | "application/wasm"
            );
        let ok = !m.is_empty()
            && m != "text/event-stream"
            && cfg.mime_types.as_ref().map_or(def_ok, |r| {
                r.iter()
                    .any(|x| x == "*" || x == "*/*" || m.eq_ignore_ascii_case(x))
            });
        if !ok {
            return None;
        }
        let names: Vec<_> = cfg.encodings.iter().map(|e| e.as_str()).collect();
        super::accept::negotiate_encodings(ae, &names).and_then(CompressionEncoding::parse)
    }

    pub fn apply_compression_headers(h: &mut Headers, enc: CompressionEncoding) {
        h.delete("content-length");
        h.set("content-encoding", enc.as_str());
        if let Some(e) = h.get("etag").filter(|e| e.trim().starts_with('"')) {
            h.set("etag", format!("W/{}", e.trim()));
        }
        let v = h.get("vary").unwrap_or_default();
        if !v
            .split(',')
            .any(|p| p.trim() == "*" || p.trim().eq_ignore_ascii_case("accept-encoding"))
        {
            h.append("vary", "Accept-Encoding");
        }
    }

    pub const BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD: usize = 16 * 1024;

    pub fn compress_bytes(enc: CompressionEncoding, input: &[u8]) -> std::io::Result<Vec<u8>> {
        let mut e = Enc::new(enc);
        let mut out = e.push(input)?;
        out.extend_from_slice(&e.finish()?);
        Ok(out)
    }

    pub async fn compress_bytes_async(
        enc: CompressionEncoding,
        input: Bytes,
    ) -> std::io::Result<Bytes> {
        if input.len() < BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD {
            return compress_bytes(enc, &input).map(Bytes::from);
        }
        match Handle::try_current() {
            Ok(handle) => handle
                .spawn_blocking(move || compress_bytes(enc, &input))
                .await
                .map_err(std::io::Error::other)?
                .map(Bytes::from),
            Err(_) => compress_bytes(enc, &input).map(Bytes::from),
        }
    }

    pub fn compress_stream(enc: CompressionEncoding, inp: BoxByteStream) -> BoxByteStream {
        let e = Enc::new(enc);
        Box::pin(stream::unfold(Some((inp, e)), |st| async move {
            let (mut inp, mut e) = st?;
            loop {
                match inp.next().await {
                    Some(Ok(c)) if c.is_empty() => continue,
                    Some(Ok(c)) => {
                        let res = if c.len() >= BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD
                            && let Ok(handle) = Handle::try_current()
                        {
                            match handle
                                .spawn_blocking(move || {
                                    let r = e.push(&c);
                                    (e, r)
                                })
                                .await
                            {
                                Ok((enc_back, r)) => {
                                    e = enc_back;
                                    r
                                }
                                Err(err) => {
                                    return Some((
                                        Err(ServerError::internal(err.to_string())),
                                        None,
                                    ));
                                }
                            }
                        } else {
                            e.push(&c)
                        };
                        match res {
                            Ok(v) if !v.is_empty() => {
                                return Some((Ok(Bytes::from(v)), Some((inp, e))));
                            }
                            Ok(_) => continue,
                            Err(err) => {
                                return Some((Err(ServerError::internal(err.to_string())), None));
                            }
                        }
                    }
                    Some(Err(err)) => return Some((Err(err), None)),
                    None => {
                        return match e.finish() {
                            Ok(v) if !v.is_empty() => Some((Ok(Bytes::from(v)), None)),
                            Ok(_) => None,
                            Err(err) => Some((Err(ServerError::internal(err.to_string())), None)),
                        };
                    }
                }
            }
        }))
    }
}
