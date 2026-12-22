//! HTTP `Headers`, `Request`, `Response`, body streaming, and `FormData` multipart parsing.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::{Arc, Mutex, OnceLock};

use bytes::Bytes;
use cordis_core::lock::lock;
use futures_util::{Stream, StreamExt, stream};
use serde::{Serialize, de::DeserializeOwned};

use crate::http::cookie::parse_cookie_header_into;
#[cfg(not(target_arch = "wasm32"))]
use crate::http::sse::{SSE_CONTENT_TYPE, SseEvent};
use crate::http::{from_json_slice, to_json_vec};
use crate::protocol::{BodyLimit, HttpError, ServerError};
use crate::route::RouteParams;

pub type BoxByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, ServerError>> + Send>>;

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Headers {
    entries: Vec<(String, String)>,
}

impl Headers {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn set(&mut self, name: impl AsRef<str>, value: impl Into<String>) {
        let key = name.as_ref().to_ascii_lowercase();
        self.delete(&key);
        self.entries.push((key, value.into()));
    }
    pub fn append(&mut self, name: impl AsRef<str>, value: impl Into<String>) {
        self.entries
            .push((name.as_ref().to_ascii_lowercase(), value.into()));
    }
    pub fn delete(&mut self, name: &str) {
        self.entries.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
    }
    pub fn get(&self, name: &str) -> Option<String> {
        match self.get_all(name).as_slice() {
            [] => None,
            [one] => Some((*one).to_owned()),
            many => Some(many.join(", ")),
        }
    }
    pub fn get_all(&self, name: &str) -> Vec<&str> {
        self.entries
            .iter()
            .filter(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
            .collect()
    }
    pub fn has(&self, name: &str) -> bool {
        self.entries
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case(name))
    }
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries.iter().map(|(k, v)| (k.as_str(), v.as_str()))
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
        Self {
            status,
            status_text: None,
            headers: Headers::new(),
            body: FinalizedBody::from_bytes(body.into()),
            force_close: false,
        }
    }
    pub fn text(status: u16, text: impl Into<String>) -> Self {
        Self::new(status, text.into().into_bytes())
            .with_header("content-type", "text/plain; charset=utf-8")
    }
    pub fn with_header(mut self, name: impl AsRef<str>, value: impl Into<String>) -> Self {
        self.headers.set(name, value);
        self
    }
}

struct RequestInner {
    method: String,
    url: String,
    path: String,
    query: Vec<(String, String)>,
    headers: Mutex<Headers>,
    params: Mutex<RouteParams>,
    body: Mutex<IncomingBody>,
    body_limit: Mutex<BodyLimit>,
    remote_addr: Option<String>,
    cookies: OnceLock<HashMap<String, String>>,
}

macro_rules! req_getters {
    ($($f:ident -> $r:ty : $field:ident),* $(,)?) => { $(pub fn $f(&self) -> $r { &self.inner.$field })* };
}

#[derive(Clone)]
pub struct Request {
    inner: Arc<RequestInner>,
}

impl Request {
    pub fn new(
        method: impl Into<String>,
        url: impl Into<String>,
        headers: Headers,
        body: Option<Vec<u8>>,
        body_limit: BodyLimit,
    ) -> Self {
        let inc = body
            .filter(|b| !b.is_empty())
            .map_or(IncomingBody::Empty, |b| {
                IncomingBody::Buffered(Bytes::from(b))
            });
        Self::from_incoming(method, url, headers, inc, body_limit)
    }
    pub(crate) fn from_incoming(
        method: impl Into<String>,
        url: impl Into<String>,
        headers: Headers,
        body: IncomingBody,
        body_limit: BodyLimit,
    ) -> Self {
        let url_str = url.into();
        let (path, query) = match url_str.split_once('?') {
            Some((p, q)) => (
                p.to_owned(),
                url::form_urlencoded::parse(q.as_bytes())
                    .into_owned()
                    .collect(),
            ),
            None => (url_str.clone(), Vec::new()),
        };
        Self {
            inner: Arc::new(RequestInner {
                method: method.into().to_ascii_uppercase(),
                url: url_str,
                path,
                query,
                headers: Mutex::new(headers),
                params: Mutex::new(RouteParams::default()),
                body: Mutex::new(body),
                body_limit: Mutex::new(body_limit),
                remote_addr: None,
                cookies: OnceLock::new(),
            }),
        }
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn with_remote_addr(mut self, addr: String) -> Self {
        if let Some(i) = Arc::get_mut(&mut self.inner) {
            i.remote_addr = Some(addr);
        }
        self
    }
    req_getters!(method -> &str : method, url -> &str : url, path -> &str : path, query -> &[(String, String)] : query);
    pub fn remote_addr(&self) -> Option<&str> {
        self.inner.remote_addr.as_deref()
    }
    pub fn headers(&self) -> Headers {
        lock(&self.inner.headers).clone()
    }
    pub fn header(&self, name: &str) -> Option<String> {
        lock(&self.inner.headers).get(name)
    }
    pub fn params(&self) -> RouteParams {
        lock(&self.inner.params).clone()
    }
    pub fn param(&self, name: &str) -> Option<String> {
        lock(&self.inner.params).named.get(name).cloned()
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn set_params(&self, params: RouteParams) {
        *lock(&self.inner.params) = params;
    }
    pub fn cookies(&self) -> &HashMap<String, String> {
        self.inner.cookies.get_or_init(|| {
            let mut map = HashMap::new();
            for val in lock(&self.inner.headers).get_all("cookie") {
                parse_cookie_header_into(val, &mut map);
            }
            map
        })
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn set_body_limit(&self, limit: BodyLimit) {
        *lock(&self.inner.body_limit) = limit;
    }
    pub async fn stream(&self) -> Result<BoxByteStream, ServerError> {
        let limit = match *lock(&self.inner.body_limit) {
            BodyLimit::Bytes(n) if n > 0 => Some(n),
            _ => None,
        };
        let too_large = || {
            HttpError::new(413, Some("Payload Too Large"))
                .with_code("PAYLOAD_TOO_LARGE")
                .into()
        };
        match std::mem::replace(&mut *lock(&self.inner.body), IncomingBody::Consumed) {
            IncomingBody::Empty => Ok(Box::pin(stream::empty())),
            IncomingBody::Buffered(b) => {
                if limit.is_some_and(|max| b.len() > max) {
                    return Err(too_large());
                }
                Ok(Box::pin(stream::once(async move { Ok(b) })))
            }
            #[cfg(not(target_arch = "wasm32"))]
            IncomingBody::Lazy(f) => {
                let inner = f();
                let Some(max) = limit else { return Ok(inner) };
                Ok(Box::pin(stream::unfold(
                    (inner, 0usize, false),
                    move |(mut s, mut seen, done)| async move {
                        if done {
                            return None;
                        }
                        let (item, stop) = match s.next().await? {
                            Ok(c) if seen.saturating_add(c.len()) > max => (Err(too_large()), true),
                            Ok(c) => {
                                seen += c.len();
                                (Ok(c), false)
                            }
                            Err(e) => (Err(e), true),
                        };
                        Some((item, (s, seen, stop)))
                    },
                )))
            }
            IncomingBody::Consumed => Err(ServerError::internal("request body already consumed")),
        }
    }
    pub async fn bytes(&self) -> Result<Vec<u8>, ServerError> {
        let mut s = self.stream().await?;
        let mut out = Vec::new();
        while let Some(c) = s.next().await {
            out.extend_from_slice(&c?);
        }
        Ok(out)
    }
    pub async fn text(&self) -> Result<String, ServerError> {
        String::from_utf8(self.bytes().await?)
            .map_err(|e| HttpError::new(400, Some(format!("invalid UTF-8: {e}"))).into())
    }
    pub async fn json<T: DeserializeOwned>(&self) -> Result<T, ServerError> {
        from_json_slice(&self.bytes().await?).map_err(|e| {
            HttpError::new(400, Some(e))
                .with_code("INVALID_JSON")
                .into()
        })
    }
    pub async fn form(&self) -> Result<Vec<(String, String)>, ServerError> {
        let ct = self.header("content-type").unwrap_or_default();
        let m = ct.split(';').next().unwrap_or("").trim();
        if !m.is_empty() && !m.eq_ignore_ascii_case("application/x-www-form-urlencoded") {
            return Err(HttpError::new(415, Some("Unsupported Media Type")).into());
        }
        Ok(url::form_urlencoded::parse(&self.bytes().await?)
            .into_owned()
            .collect())
    }
    pub async fn multipart(&self, limits: MultipartLimits) -> Result<FormData, ServerError> {
        let unsupported = || HttpError::new(415, Some("Unsupported Media Type"));
        let ct = self.header("content-type").ok_or_else(unsupported)?;
        let mut parts = ct.split(';');
        if !parts
            .next()
            .is_some_and(|p| p.trim().eq_ignore_ascii_case("multipart/form-data"))
        {
            return Err(unsupported().into());
        }
        let boundary = parts
            .find_map(|p| {
                let (k, v) = p.split_once('=')?;
                let v = v.trim().trim_matches('"');
                (k.trim().eq_ignore_ascii_case("boundary") && !v.is_empty() && v.len() <= 70)
                    .then(|| v.to_owned())
            })
            .ok_or_else(unsupported)?;
        parse_form_data(&self.bytes().await?, &boundary, &limits)
    }
}

struct ResponseInner {
    status: u16,
    status_text: Option<String>,
    headers: Headers,
    body: FinalizedBody,
    finalized: bool,
}

#[derive(Clone)]
pub struct Response {
    inner: Arc<Mutex<ResponseInner>>,
}
impl Default for Response {
    fn default() -> Self {
        Self::new()
    }
}

impl Response {
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(ResponseInner {
                status: 200,
                status_text: None,
                headers: Headers::new(),
                body: FinalizedBody::Empty,
                finalized: false,
            })),
        }
    }
    pub fn status(&self, status: u16) -> &Self {
        lock(&self.inner).status = status;
        self
    }
    pub fn status_text(&self) -> String {
        let g = lock(&self.inner);
        g.status_text
            .clone()
            .unwrap_or_else(|| crate::protocol::default_status_message(g.status).to_owned())
    }
    pub fn set_header(&self, name: impl AsRef<str>, value: impl Into<String>) -> &Self {
        lock(&self.inner).headers.set(name, value);
        self
    }
    pub fn append_header(&self, name: impl AsRef<str>, value: impl Into<String>) -> &Self {
        lock(&self.inner).headers.append(name, value);
        self
    }
    pub fn is_finalized(&self) -> bool {
        lock(&self.inner).finalized
    }
    fn finish_body(&self, body: FinalizedBody) -> &Self {
        let mut g = lock(&self.inner);
        g.body = body;
        g.finalized = true;
        self
    }
    pub fn bytes(&self, data: impl Into<Bytes>) -> &Self {
        self.finish_body(FinalizedBody::from_bytes(data.into()))
    }
    pub fn text(&self, text: impl Into<String>) -> &Self {
        let mut g = lock(&self.inner);
        if g.headers.get("content-type").is_none() {
            g.headers.set("content-type", "text/plain; charset=utf-8");
        }
        drop(g);
        self.bytes(text.into().into_bytes())
    }
    pub fn json<T: Serialize>(&self, value: &T) -> Result<&Self, ServerError> {
        self.set_header("content-type", "application/json")
            .bytes(to_json_vec(value).map_err(ServerError::internal)?);
        Ok(self)
    }
    pub fn stream(&self, stream: BoxByteStream) -> &Self {
        self.finish_body(FinalizedBody::Stream {
            stream: Mutex::new(stream),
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
        self.set_header("content-type", SSE_CONTENT_TYPE)
            .set_header("cache-control", "no-cache")
            .stream(Box::pin(
                events.map(|r| r.map(SseEvent::into_bytes).map_err(Into::into)),
            ))
    }
    fn set_html_headers(&self) {
        let mut g = lock(&self.inner);
        for (k, v) in [
            ("content-type", "text/html; charset=utf-8"),
            ("x-content-type-options", "nosniff"),
            ("cache-control", "no-store"),
        ] {
            if !g.headers.has(k) {
                g.headers.set(k, v);
            }
        }
    }
    pub fn set_html(&self, html: impl Into<String>) -> &Self {
        self.set_html_headers();
        self.bytes(html.into().into_bytes())
    }
    #[cfg(feature = "ssr")]
    pub fn set_html_stream_with_options(
        &self,
        html: cordis_ssr::Html,
        opts: cordis_ssr::RenderOptions,
    ) -> &Self {
        self.set_html_headers();
        self.stream(cordis_ssr::into_box_byte_stream(html, opts, |e| {
            ServerError::internal(e.to_string())
        }))
    }
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn apply_data(&self, data: HttpResponseData) {
        let mut g = lock(&self.inner);
        g.status = data.status;
        if data.status_text.is_some() {
            g.status_text = data.status_text;
        }
        for (k, v) in data.headers.iter() {
            g.headers.append(k, v);
        }
        g.body = data.body;
        g.finalized = true;
    }
    pub fn finalize(&self) -> HttpResponseData {
        let mut g = lock(&self.inner);
        g.finalized = true;
        HttpResponseData {
            status: g.status,
            status_text: g.status_text.clone(),
            headers: g.headers.clone(),
            body: std::mem::replace(&mut g.body, FinalizedBody::Empty),
            force_close: false,
        }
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

pub fn parse_form_data(
    body: &[u8],
    boundary: &str,
    limits: &MultipartLimits,
) -> Result<FormData, ServerError> {
    let too_large = || HttpError::new(413, Some("Payload Too Large")).into();
    if body.len() > limits.max_total_size {
        return Err(too_large());
    }
    let delim = format!("--{boundary}");
    let pos: Vec<usize> = memchr::memmem::find_iter(body, delim.as_bytes()).collect();
    if pos.len() < 2 {
        return Err(HttpError::new(400, Some("malformed multipart body")).into());
    }
    let (mut form, mut count) = (FormData::default(), 0usize);
    for win in pos.windows(2) {
        let p = &body[win[0] + delim.len()..win[1]];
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
        let (hdr, data) = memchr::memmem::find(p, b"\r\n\r\n")
            .map(|i| (&p[..i], &p[i + 4..]))
            .or_else(|| memchr::memmem::find(p, b"\n\n").map(|i| (&p[..i], &p[i + 2..])))
            .ok_or_else(|| HttpError::new(400, Some("malformed multipart headers")))?;
        count += 1;
        if count > limits.max_fields {
            return Err(too_large());
        }
        let (mut name, mut fname, mut ct) = (None, None, None);
        for (k, v) in std::str::from_utf8(hdr)
            .unwrap_or("")
            .lines()
            .filter_map(|l| l.split_once(':'))
        {
            if k.trim().eq_ignore_ascii_case("content-disposition") {
                for (pk, pv) in v.split(';').filter_map(|s| s.trim().split_once('=')) {
                    let val = pv.trim().trim_matches('"').to_owned();
                    match pk.trim().to_ascii_lowercase().as_str() {
                        "name" => name = Some(val),
                        "filename" => fname = Some(val),
                        _ => {}
                    }
                }
            } else if k.trim().eq_ignore_ascii_case("content-type") {
                ct = Some(v.trim().to_owned());
            }
        }
        let Some(field) = name else { continue };
        let max = if fname.is_some() {
            limits.max_file_size
        } else {
            limits.max_field_size
        };
        if data.len() > max {
            return Err(too_large());
        }
        if let Some(filename) = fname {
            form.files.push((
                field,
                UploadedFile {
                    filename,
                    content_type: ct,
                    bytes: data.to_vec(),
                },
            ));
        } else {
            let s = String::from_utf8(data.to_vec())
                .map_err(|_| HttpError::new(400, Some("non-UTF-8 field")))?;
            form.fields.push((field, s));
        }
    }
    Ok(form)
}
