//! HTTP `Headers`, `FormData`, streaming `BodyStream` with `bodyLimit` enforcement,
//! `Request`, `Response`, and `HttpResponseData` matching `packages/server/core/src/body.ts`.

use cordis_core::lock::{lock, read, write};
use std::borrow::Cow;
use std::collections::HashMap;
use std::pin::Pin;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use bytes::Bytes;
use futures_util::future::BoxFuture;
use futures_util::stream::{Stream, StreamExt};
use serde::Serialize;
use serde::de::DeserializeOwned;

use cordis_core::ValidationError;

use crate::accept::{
    negotiate_accept, negotiate_accept_all, negotiate_encodings, negotiate_encodings_all,
};
use crate::cookie::{
    CookieError, CookieOptions, CookieSigner, format_clear_cookie, format_set_cookie,
    parse_cookie_header_into,
};
use crate::error::{HttpError, ServerError};
use crate::protocol::{BodyLimit, CompressionOptions, ProblemDetails, RouteDescriptor};
use crate::route::RouteParams;

static NEXT_BOUNDARY_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

/// Generates a unique monotonic request ID without external dependencies.
pub fn generate_request_id() -> String {
    let seq = NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
    format!("req-{seq:016x}")
}

const STACK_HEADER_KEY_LEN: usize = 64;

#[inline]
fn with_lower_header_key<R>(name: &str, f: impl FnOnce(&str) -> R) -> R {
    if !name.bytes().any(|b| b.is_ascii_uppercase()) {
        return f(name);
    }
    let bytes = name.as_bytes();
    if bytes.len() <= STACK_HEADER_KEY_LEN {
        let mut buf = [0u8; STACK_HEADER_KEY_LEN];
        for (dst, &src) in buf[..bytes.len()].iter_mut().zip(bytes) {
            *dst = src.to_ascii_lowercase();
        }
        let lower =
            std::str::from_utf8(&buf[..bytes.len()]).expect("ASCII lowercasing preserves UTF-8");
        f(lower)
    } else {
        let lower = name.to_ascii_lowercase();
        f(&lower)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum HeaderValues {
    One(String),
    Many(Vec<String>),
}

impl HeaderValues {
    fn push(&mut self, value: String) {
        match self {
            Self::One(first) => {
                let first = std::mem::take(first);
                *self = Self::Many(vec![first, value]);
            }
            Self::Many(values) => values.push(value),
        }
    }

    fn as_slice(&self) -> &[String] {
        match self {
            Self::One(v) => std::slice::from_ref(v),
            Self::Many(vs) => vs.as_slice(),
        }
    }
}

/// Case-insensitive HTTP header map preserving multiple values (such as `set-cookie`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Headers {
    entries: HashMap<String, HeaderValues>,
}

impl Headers {
    /// Creates an empty [`Headers`] map.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a [`Headers`] map from an iterator of `(name, value)` pairs.
    pub fn from_pairs<I, K, V>(iter: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        let mut h = Self::new();
        for (k, v) in iter {
            h.append(k, v);
        }
        h
    }

    /// Sets `name` to `value`, replacing any existing values for `name`.
    pub fn set(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let mut lower = name.into();
        lower.make_ascii_lowercase();
        self.entries.insert(lower, HeaderValues::One(value.into()));
    }

    /// Appends a `(name, value)` entry without removing existing values for `name`.
    pub fn append(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let mut lower = name.into();
        lower.make_ascii_lowercase();
        let value = value.into();
        match self.entries.get_mut(&lower) {
            Some(existing) => existing.push(value),
            None => {
                self.entries.insert(lower, HeaderValues::One(value));
            }
        }
    }

    /// Deletes all values for `name`.
    pub fn delete(&mut self, name: &str) {
        with_lower_header_key(name, |lower| {
            self.entries.remove(lower);
        });
    }

    /// Returns whether any value is present for `name`.
    pub fn has(&self, name: &str) -> bool {
        with_lower_header_key(name, |lower| self.entries.contains_key(lower))
    }

    /// Returns a borrowed or comma-joined value for `name` without allocating for single-value headers.
    pub fn get_cow(&self, name: &str) -> Option<Cow<'_, str>> {
        with_lower_header_key(name, |lower| {
            self.entries.get(lower).map(|vals| match vals {
                HeaderValues::One(v) => Cow::Borrowed(v.as_str()),
                HeaderValues::Many(vs) => Cow::Owned(vs.join(", ")),
            })
        })
    }

    /// Returns the combined value for `name` (comma-joined for multiple values, matching Fetch `Headers.get`).
    pub fn get(&self, name: &str) -> Option<String> {
        self.get_cow(name).map(Cow::into_owned)
    }

    /// Returns all `set-cookie` header values in insertion order.
    pub fn get_set_cookie(&self) -> Vec<String> {
        match self.entries.get("set-cookie") {
            Some(HeaderValues::One(v)) => vec![v.clone()],
            Some(HeaderValues::Many(vs)) => vs.clone(),
            None => Vec::new(),
        }
    }

    pub(crate) fn get_all_slice(&self, name: &str) -> &[String] {
        with_lower_header_key(name, |lower| match self.entries.get(lower) {
            Some(vals) => vals.as_slice(),
            None => &[],
        })
    }

    /// Returns an iterator over all `(lowercase_name, value)` pairs.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries.iter().flat_map(|(k, vals)| {
            vals.as_slice()
                .iter()
                .map(move |v| (k.as_str(), v.as_str()))
        })
    }

    /// Returns all entries as a cloned vector of `(name, value)` pairs.
    pub fn to_vec(&self) -> Vec<(String, String)> {
        let mut out = Vec::with_capacity(self.entries.len());
        for (k, v) in self.iter() {
            out.push((k.to_owned(), v.to_owned()));
        }
        out
    }
}

/// Entry stored inside a [`FormData`] payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FormEntry {
    /// UTF-8 text field.
    Text(String),
    /// Binary file entry (preserving empty filenames).
    File {
        filename: String,
        content_type: String,
        bytes: Vec<u8>,
    },
}

/// Multipart form-data container matching Fetch `FormData`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FormData {
    fields: Vec<(String, FormEntry)>,
}

impl FormData {
    /// Creates an empty [`FormData`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a text field.
    pub fn append_text(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.fields
            .push((name.into(), FormEntry::Text(value.into())));
    }

    /// Appends a file field (filename may be empty).
    pub fn append_file(
        &mut self,
        name: impl Into<String>,
        filename: impl Into<String>,
        content_type: impl Into<String>,
        bytes: Vec<u8>,
    ) {
        let raw_ct = content_type.into();
        let sanitized = sanitize_content_type(&raw_ct);
        let ct = if sanitized == raw_ct {
            raw_ct
        } else {
            sanitized.to_owned()
        };
        self.fields.push((
            name.into(),
            FormEntry::File {
                filename: filename.into(),
                content_type: ct,
                bytes,
            },
        ));
    }

    /// Returns the first entry matching `name`.
    pub fn get(&self, name: &str) -> Option<&FormEntry> {
        self.fields.iter().find(|(k, _)| k == name).map(|(_, v)| v)
    }

    /// Returns all entries.
    pub fn entries(&self) -> &[(String, FormEntry)] {
        &self.fields
    }
}

fn sanitize_content_type(content_type: &str) -> &str {
    let trimmed = content_type.trim();
    if trimmed.is_empty() || content_type.bytes().any(|b| b < 0x20 || b == 0x7f) {
        "application/octet-stream"
    } else {
        trimmed
    }
}

fn escape_form_data(value: &str) -> String {
    value
        .replace('\n', "%0A")
        .replace('\r', "%0D")
        .replace('"', "%22")
}

fn normalize_linefeeds(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let bytes = value.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\r' {
            out.push_str("\r\n");
            if i + 1 < bytes.len() && bytes[i + 1] == b'\n' {
                i += 2;
            } else {
                i += 1;
            }
        } else if bytes[i] == b'\n' {
            out.push_str("\r\n");
            i += 1;
        } else {
            let ch = value[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

/// Encodes [`FormData`] as `multipart/form-data`, returning `(content_type, body_bytes)`.
pub fn encode_form_data(data: &FormData) -> (String, Vec<u8>) {
    let id = NEXT_BOUNDARY_ID.fetch_add(1, Ordering::Relaxed);
    let boundary = format!("----formdata-cordis-{id:016x}");
    let mut body = Vec::new();
    for (name, entry) in data.entries() {
        let escaped_name = escape_form_data(&normalize_linefeeds(name));
        body.extend_from_slice(
            format!("--{boundary}\r\nContent-Disposition: form-data; name=\"{escaped_name}\"")
                .as_bytes(),
        );
        match entry {
            FormEntry::Text(value) => {
                let normalized = normalize_linefeeds(value);
                body.extend_from_slice(format!("\r\n\r\n{normalized}\r\n").as_bytes());
            }
            FormEntry::File {
                filename,
                content_type,
                bytes,
            } => {
                let escaped_filename = escape_form_data(filename);
                let ct = sanitize_content_type(content_type);
                body.extend_from_slice(
                    format!("; filename=\"{escaped_filename}\"\r\nContent-Type: {ct}\r\n\r\n")
                        .as_bytes(),
                );
                body.extend_from_slice(bytes);
                body.extend_from_slice(b"\r\n");
            }
        }
    }
    body.extend_from_slice(format!("--{boundary}--\r\n").as_bytes());
    (format!("multipart/form-data; boundary={boundary}"), body)
}

/// Parses a `multipart/form-data` body given its `Content-Type` header.
pub fn parse_form_data(content_type: &str, body: &[u8]) -> Result<FormData, ServerError> {
    let boundary = extract_boundary(content_type)
        .ok_or_else(|| HttpError::new(400, Some("Missing multipart boundary")))?;
    let delimiter = format!("--{boundary}").into_bytes();
    let delim_finder = memchr::memmem::Finder::new(&delimiter);
    let mut form = FormData::new();

    let mut pos = match delim_finder.find(body) {
        Some(idx) => idx + delimiter.len(),
        None => return Ok(form),
    };

    while pos < body.len() {
        if body[pos..].starts_with(b"--") {
            break;
        }
        if body[pos..].starts_with(b"\r\n") {
            pos += 2;
        } else if body[pos..].starts_with(b"\n") {
            pos += 1;
        }

        let header_end = match find_subsequence(&body[pos..], b"\r\n\r\n") {
            Some(off) => pos + off,
            None => break,
        };
        let header_str = String::from_utf8_lossy(&body[pos..header_end]);
        let content_start = header_end + 4;

        let next_delim_rel = match delim_finder.find(&body[content_start..]) {
            Some(off) => off,
            None => break,
        };
        let mut content_end = content_start + next_delim_rel;
        if content_end >= 2 && &body[content_end - 2..content_end] == b"\r\n" {
            content_end -= 2;
        } else if content_end >= 1 && body[content_end - 1] == b'\n' {
            content_end -= 1;
        }

        let part_bytes = &body[content_start..content_end];
        let mut name = None;
        let mut filename = None;
        let mut part_ct = "application/octet-stream".to_owned();

        for line in header_str.lines() {
            if let Some((k, v)) = line.split_once(':') {
                if k.trim().eq_ignore_ascii_case("content-disposition") {
                    name = extract_quoted_param(v, "name");
                    filename = extract_quoted_param(v, "filename");
                } else if k.trim().eq_ignore_ascii_case("content-type") {
                    part_ct = v.trim().to_owned();
                }
            }
        }

        if let Some(field_name) = name {
            if let Some(fname) = filename {
                form.append_file(field_name, fname, part_ct, part_bytes.to_vec());
            } else {
                form.append_text(field_name, String::from_utf8_lossy(part_bytes).into_owned());
            }
        }

        pos = content_start + next_delim_rel + delimiter.len();
    }

    Ok(form)
}

fn extract_boundary(content_type: &str) -> Option<String> {
    for part in content_type.split(';').skip(1) {
        let trimmed = part.trim();
        if let Some(val) = trimmed
            .strip_prefix("boundary=")
            .or_else(|| trimmed.strip_prefix("BOUNDARY="))
        {
            let unquoted = val
                .strip_prefix('"')
                .and_then(|s| s.strip_suffix('"'))
                .unwrap_or(val);
            if !unquoted.is_empty() {
                return Some(unquoted.to_owned());
            }
        }
    }
    None
}

fn extract_quoted_param(header_val: &str, key: &str) -> Option<String> {
    let prefix = format!("{key}=");
    for part in header_val.split(';') {
        let trimmed = part.trim();
        if let Some(rest) = trimmed.strip_prefix(&prefix) {
            if let Some(inner) = rest.strip_prefix('"').and_then(|s| s.strip_suffix('"')) {
                return Some(inner.to_owned());
            }
            return Some(rest.to_owned());
        }
    }
    None
}

fn find_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    memchr::memmem::find(haystack, needle)
}

/// Boxed async byte stream used for streaming request and response bodies.
pub type BoxByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, ServerError>> + Send>>;

/// Dual-buffer byte chunk on native targets carrying either a native `ntex::util::Bytes`
/// buffer (zero-copy handoff) or a foreign `bytes::Bytes` buffer (single-copy fallback
/// when converting to `ntex::util::Bytes`).
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BodyChunk {
    /// Native `ntex` buffer — zero-copy move / O(1) `clone()` when handed back to `ntex`.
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

/// Boxed async dual-buffer chunk stream preserving native `ntex::util::Bytes` ownership.
#[cfg(not(target_arch = "wasm32"))]
pub type BoxChunkStream = Pin<Box<dyn Stream<Item = Result<BodyChunk, ServerError>> + Send>>;

/// Internal incoming body representation preserving native `ntex::util::Bytes` chunks on native targets.
#[cfg(all(not(target_arch = "wasm32"), feature = "proxy"))]
pub(crate) enum NativeIncomingBody {
    Empty,
    Buffered(Vec<u8>),
    Stream(BoxChunkStream),
}

/// Consumed incoming request body ready for zero-copy streaming or direct forwarding,
/// after `Content-Length` pre-checks and with incremental [`BodyLimit`] enforcement on streams.
pub enum IncomingBody {
    /// Empty or already-consumed request body.
    Empty,
    /// In-memory buffered request body (validated against [`BodyLimit`]).
    Buffered(Vec<u8>),
    /// Live byte stream enforcing [`BodyLimit`] incrementally on every chunk.
    Stream(BoxByteStream),
}

struct LimitedByteStream {
    inner: Option<BoxByteStream>,
    limit: Option<usize>,
    received: usize,
}

impl Stream for LimitedByteStream {
    type Item = Result<Bytes, ServerError>;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        let Some(inner) = self.inner.as_mut() else {
            return std::task::Poll::Ready(None);
        };
        match inner.as_mut().poll_next(cx) {
            std::task::Poll::Pending => std::task::Poll::Pending,
            std::task::Poll::Ready(None) => {
                self.inner = None;
                std::task::Poll::Ready(None)
            }
            std::task::Poll::Ready(Some(Err(err))) => {
                self.inner = None;
                std::task::Poll::Ready(Some(Err(err)))
            }
            std::task::Poll::Ready(Some(Ok(chunk))) => {
                if let Some(max_bytes) = self.limit {
                    let next = self.received.saturating_add(chunk.len());
                    if next > max_bytes {
                        // Drop inner stream immediately to cancel remaining pulls.
                        self.inner = None;
                        return std::task::Poll::Ready(Some(Err(
                            HttpError::payload_too_large().into()
                        )));
                    }
                    self.received = next;
                }
                std::task::Poll::Ready(Some(Ok(chunk)))
            }
        }
    }
}

fn limit_byte_stream(stream: BoxByteStream, limit: Option<usize>) -> BoxByteStream {
    Box::pin(LimitedByteStream {
        inner: Some(stream),
        limit,
        received: 0,
    })
}

#[cfg(not(target_arch = "wasm32"))]
struct LimitedChunkStream {
    inner: Option<BoxChunkStream>,
    limit: Option<usize>,
    received: usize,
}

#[cfg(not(target_arch = "wasm32"))]
impl Stream for LimitedChunkStream {
    type Item = Result<BodyChunk, ServerError>;

    fn poll_next(
        mut self: Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Self::Item>> {
        let Some(inner) = self.inner.as_mut() else {
            return std::task::Poll::Ready(None);
        };
        match inner.as_mut().poll_next(cx) {
            std::task::Poll::Pending => std::task::Poll::Pending,
            std::task::Poll::Ready(None) => {
                self.inner = None;
                std::task::Poll::Ready(None)
            }
            std::task::Poll::Ready(Some(Err(err))) => {
                self.inner = None;
                std::task::Poll::Ready(Some(Err(err)))
            }
            std::task::Poll::Ready(Some(Ok(chunk))) => {
                if let Some(max_bytes) = self.limit {
                    let next = self.received.saturating_add(chunk.len());
                    if next > max_bytes {
                        self.inner = None;
                        return std::task::Poll::Ready(Some(Err(
                            HttpError::payload_too_large().into()
                        )));
                    }
                    self.received = next;
                }
                std::task::Poll::Ready(Some(Ok(chunk)))
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn limit_chunk_stream(stream: BoxChunkStream, limit: Option<usize>) -> BoxChunkStream {
    Box::pin(LimitedChunkStream {
        inner: Some(stream),
        limit,
        received: 0,
    })
}

enum RequestBodyState {
    Empty,
    Buffered(Bytes),
    Stream(BoxByteStream),
    Lazy(Box<dyn FnOnce() -> BoxByteStream + Send>),
    #[cfg(not(target_arch = "wasm32"))]
    NativeLazy(Box<dyn FnOnce() -> BoxChunkStream + Send>),
    Consumed,
}

struct RequestInner {
    id: String,
    remote_addr: Option<String>,
    url: String,
    method: String,
    path: String,
    query: Vec<(String, String)>,
    headers: RwLock<Headers>,
    cookies: RwLock<Option<Option<HashMap<String, String>>>>,
    body: futures_util::lock::Mutex<RequestBodyState>,
    body_limit: Mutex<BodyLimit>,
    #[cfg(not(target_arch = "wasm32"))]
    http_dispatch_cache: OnceLock<(u64, u64, Arc<crate::server::HttpDispatchCandidates>)>,
}

/// Incoming HTTP request wrapper exposing URL metadata, headers, content negotiation,
/// route parameters, and streaming body readers with `bodyLimit` enforcement.
#[derive(Clone)]
pub struct Request {
    inner: Arc<RequestInner>,
    params: RouteParams,
    override_body_limit: Option<BodyLimit>,
}

impl Request {
    /// Creates a new [`Request`] with an optional in-memory body.
    pub fn new(
        method: impl Into<String>,
        url: impl Into<String>,
        headers: Headers,
        body: Option<Vec<u8>>,
        body_limit: BodyLimit,
    ) -> Self {
        let state = match body {
            Some(bytes) => RequestBodyState::Buffered(Bytes::from(bytes)),
            None => RequestBodyState::Empty,
        };
        Self::from_body_state(method, url, headers, state, body_limit)
    }

    /// Creates a new [`Request`] backed by a streaming [`BoxByteStream`].
    pub fn from_stream(
        method: impl Into<String>,
        url: impl Into<String>,
        headers: Headers,
        stream: BoxByteStream,
        body_limit: BodyLimit,
    ) -> Self {
        Self::from_body_state(
            method,
            url,
            headers,
            RequestBodyState::Stream(stream),
            body_limit,
        )
    }

    /// Creates a new [`Request`] backed by a lazily initialized [`BoxByteStream`].
    ///
    /// The `init` closure is only invoked if a handler actually reads the request body
    /// (and after `Content-Length` `BodyLimit` pre-checks pass).
    pub fn from_lazy_stream<F>(
        method: impl Into<String>,
        url: impl Into<String>,
        headers: Headers,
        init: F,
        body_limit: BodyLimit,
    ) -> Self
    where
        F: FnOnce() -> BoxByteStream + Send + 'static,
    {
        Self::from_body_state(
            method,
            url,
            headers,
            RequestBodyState::Lazy(Box::new(init)),
            body_limit,
        )
    }

    /// Creates a new [`Request`] backed by a lazily initialized native [`BoxChunkStream`].
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn from_lazy_chunk_stream<F>(
        method: impl Into<String>,
        url: impl Into<String>,
        headers: Headers,
        init: F,
        body_limit: BodyLimit,
    ) -> Self
    where
        F: FnOnce() -> BoxChunkStream + Send + 'static,
    {
        Self::from_body_state(
            method,
            url,
            headers,
            RequestBodyState::NativeLazy(Box::new(init)),
            body_limit,
        )
    }

    fn from_body_state(
        method: impl Into<String>,
        url: impl Into<String>,
        headers: Headers,
        body_state: RequestBodyState,
        body_limit: BodyLimit,
    ) -> Self {
        let url = url.into();
        let (path, raw_query) = match url.split_once('?') {
            Some((p, q)) => (p.to_owned(), q),
            None => (url.clone(), ""),
        };
        let query = parse_query_string(raw_query);
        Self {
            inner: Arc::new(RequestInner {
                id: generate_request_id(),
                remote_addr: None,
                url,
                method: method.into().to_ascii_uppercase(),
                path,
                query,
                headers: RwLock::new(headers),
                cookies: RwLock::new(None),
                body: futures_util::lock::Mutex::new(body_state),
                body_limit: Mutex::new(body_limit),
                #[cfg(not(target_arch = "wasm32"))]
                http_dispatch_cache: OnceLock::new(),
            }),
            params: RouteParams::default(),
            override_body_limit: None,
        }
    }

    /// Replaces the request ID on a freshly constructed [`Request`].
    pub fn with_id(mut self, id: impl Into<String>) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.id = id.into();
        }
        self
    }

    /// Attaches the peer socket remote address to a freshly constructed [`Request`].
    pub fn with_remote_addr(mut self, addr: impl Into<String>) -> Self {
        if let Some(inner) = Arc::get_mut(&mut self.inner) {
            inner.remote_addr = Some(addr.into());
        }
        self
    }

    /// Returns the peer socket remote address, if known.
    pub fn remote_addr(&self) -> Option<&str> {
        self.inner.remote_addr.as_deref()
    }

    /// Returns the unique request identifier (propagated from the configured request ID header
    /// or generated automatically).
    pub fn id(&self) -> &str {
        &self.inner.id
    }

    /// Returns a derived request handle with matched [`RouteParams`] and optional per-route [`BodyLimit`].
    pub fn with_match(&self, params: RouteParams, body_limit: Option<BodyLimit>) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
            params,
            override_body_limit: body_limit.or(self.override_body_limit),
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[inline]
    pub(crate) fn http_dispatch_cache(
        &self,
    ) -> &OnceLock<(u64, u64, Arc<crate::server::HttpDispatchCandidates>)> {
        &self.inner.http_dispatch_cache
    }

    /// Sets the default body limit on the underlying request.
    pub fn set_body_limit(&self, limit: BodyLimit) {
        *lock(&self.inner.body_limit) = limit;
    }

    /// Returns the effective [`BodyLimit`] for this request.
    pub fn body_limit(&self) -> BodyLimit {
        self.override_body_limit
            .unwrap_or_else(|| *lock(&self.inner.body_limit))
    }

    /// Raw request target URL (path + optional query string).
    pub fn url(&self) -> &str {
        &self.inner.url
    }

    /// Uppercase HTTP request method (e.g. `"GET"`, `"POST"`).
    pub fn method(&self) -> &str {
        &self.inner.method
    }

    /// Request pathname without query string.
    pub fn path(&self) -> &str {
        &self.inner.path
    }

    /// Parsed query parameters.
    pub fn query(&self) -> &[(String, String)] {
        &self.inner.query
    }

    /// Looks up the first query parameter value matching `key`.
    pub fn query_get(&self, key: &str) -> Option<&str> {
        self.inner
            .query
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// Returns a snapshot of the request [`Headers`].
    pub fn headers(&self) -> Headers {
        read(&self.inner.headers).clone()
    }

    /// Borrows the request [`Headers`] for read-only inspection without cloning.
    pub fn with_headers<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&Headers) -> R,
    {
        let guard = read(&self.inner.headers);
        f(&guard)
    }

    /// Gets a single request header value (case-insensitive).
    pub fn header(&self, name: &str) -> Option<String> {
        read(&self.inner.headers).get(name)
    }

    /// Mutates the request headers (for example removing `Accept` in middleware/handlers).
    pub fn with_headers_mut<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut Headers) -> R,
    {
        let mut guard = write(&self.inner.headers);
        let result = f(&mut guard);
        // Invalidate lazy cookie cache if headers were mutated.
        *write(&self.inner.cookies) = None;
        result
    }

    fn ensure_cookies_parsed(&self) {
        if read(&self.inner.cookies).is_some() {
            return;
        }
        let mut cache = write(&self.inner.cookies);
        if cache.is_some() {
            return;
        }
        let headers = read(&self.inner.headers);
        let raw_cookies = headers.get_all_slice("cookie");
        if raw_cookies.is_empty() {
            // Zero heap allocations on cookieless requests.
            *cache = Some(None);
            return;
        }
        let mut parsed = HashMap::new();
        for raw in raw_cookies {
            parse_cookie_header_into(raw, &mut parsed);
        }
        if parsed.is_empty() {
            *cache = Some(None);
        } else {
            *cache = Some(Some(parsed));
        }
    }

    /// Looks up a single parsed RFC 6265 request cookie by `name` in O(1) time after first parse.
    ///
    /// Cookieless requests incur zero heap allocations.
    pub fn cookie(&self, name: &str) -> Option<String> {
        self.ensure_cookies_parsed();
        let cache = read(&self.inner.cookies);
        cache
            .as_ref()
            .and_then(|opt| opt.as_ref())
            .and_then(|map| map.get(name))
            .cloned()
    }

    /// Returns a snapshot of all parsed RFC 6265 request cookies.
    ///
    /// Cookieless requests incur zero heap allocations.
    pub fn cookies(&self) -> HashMap<String, String> {
        self.ensure_cookies_parsed();
        let cache = read(&self.inner.cookies);
        match cache.as_ref().and_then(|opt| opt.as_ref()) {
            Some(map) => map.clone(),
            None => HashMap::new(),
        }
    }

    /// Looks up and verifies a BLAKE3-signed request cookie using `signer`.
    ///
    /// Returns `Some(payload)` if the cookie exists and its signature verifies in constant time
    /// against any configured secret in `signer`.
    pub fn signed_cookie(&self, name: &str, signer: &CookieSigner) -> Option<String> {
        self.ensure_cookies_parsed();
        let cache = read(&self.inner.cookies);
        let raw = cache
            .as_ref()
            .and_then(|opt| opt.as_ref())
            .and_then(|map| map.get(name))?;
        signer.unsign(raw).map(str::to_owned)
    }

    /// Matched route parameters for this request.
    pub fn params(&self) -> &RouteParams {
        &self.params
    }

    /// Returns all media types accepted by the `Accept` header, ordered by preference.
    pub fn accepts_all(&self) -> Vec<String> {
        self.with_headers(|h| {
            let accept = h.get_cow("accept");
            negotiate_accept_all(accept.as_deref())
        })
    }

    /// Returns the best matching media type from `types` against the `Accept` header, or `None`.
    pub fn accepts<'a>(&self, types: &'a [&'a str]) -> Option<&'a str> {
        self.with_headers(|h| {
            let accept = h.get_cow("accept");
            negotiate_accept(accept.as_deref(), types)
        })
    }

    /// Returns all content codings accepted by the `Accept-Encoding` header, ordered by preference.
    pub fn accepts_encodings_all(&self) -> Vec<String> {
        self.with_headers(|h| {
            let accept_encoding = h.get_cow("accept-encoding");
            negotiate_encodings_all(accept_encoding.as_deref())
        })
    }

    /// Returns the best matching encoding from `encodings` against the `Accept-Encoding` header,
    /// or `None` if none of the candidates are acceptable.
    pub fn accepts_encodings<'a>(&self, encodings: &'a [&'a str]) -> Option<&'a str> {
        self.with_headers(|h| {
            let accept_encoding = h.get_cow("accept-encoding");
            negotiate_encodings(accept_encoding.as_deref(), encodings)
        })
    }

    /// Validates the `Content-Length` header against the effective [`BodyLimit`],
    /// returning `413 Payload Too Large` immediately when exceeded.
    pub fn check_content_length(&self) -> Result<(), ServerError> {
        if let Some(max_bytes) = self.body_limit().effective_bytes() {
            let exceeds = self.with_headers(|h| {
                h.get_cow("content-length")
                    .and_then(|cl_header| cl_header.trim().parse::<usize>().ok())
                    .is_some_and(|cl| cl > max_bytes)
            });
            if exceeds {
                return Err(HttpError::payload_too_large().into());
            }
        }
        Ok(())
    }

    /// Takes ownership of the incoming request body as an [`IncomingBody`] without buffering
    /// streamed payloads into memory.
    ///
    /// Runs [`Self::check_content_length`] up front (cancelling any underlying stream on failure)
    /// and wraps live streams to enforce [`BodyLimit`] incrementally on every chunk.
    pub async fn take_body(&self) -> Result<IncomingBody, ServerError> {
        let limit = self.body_limit().effective_bytes();

        if let Err(err) = self.check_content_length() {
            let mut guard = self.inner.body.lock().await;
            *guard = RequestBodyState::Consumed;
            return Err(err);
        }

        let state = {
            let mut guard = self.inner.body.lock().await;
            std::mem::replace(&mut *guard, RequestBodyState::Consumed)
        };

        match state {
            RequestBodyState::Empty | RequestBodyState::Consumed => Ok(IncomingBody::Empty),
            RequestBodyState::Buffered(bytes) => {
                if let Some(max_bytes) = limit
                    && bytes.len() > max_bytes
                {
                    return Err(HttpError::payload_too_large().into());
                }
                if bytes.is_empty() {
                    Ok(IncomingBody::Empty)
                } else {
                    Ok(IncomingBody::Buffered(Vec::from(bytes)))
                }
            }
            RequestBodyState::Stream(stream) => {
                Ok(IncomingBody::Stream(limit_byte_stream(stream, limit)))
            }
            RequestBodyState::Lazy(init) => {
                let stream = init();
                Ok(IncomingBody::Stream(limit_byte_stream(stream, limit)))
            }
            #[cfg(not(target_arch = "wasm32"))]
            RequestBodyState::NativeLazy(init) => {
                let stream =
                    Box::pin(init().map(|item| item.map(BodyChunk::into_bytes))) as BoxByteStream;
                Ok(IncomingBody::Stream(limit_byte_stream(stream, limit)))
            }
        }
    }

    /// Takes ownership of the incoming request body preserving native `ntex::util::Bytes`
    /// chunks where available, enforcing [`BodyLimit`] identically to [`Self::take_body`].
    #[cfg(all(not(target_arch = "wasm32"), feature = "proxy"))]
    pub(crate) async fn take_native_body(&self) -> Result<NativeIncomingBody, ServerError> {
        let limit = self.body_limit().effective_bytes();

        if let Err(err) = self.check_content_length() {
            let mut guard = self.inner.body.lock().await;
            *guard = RequestBodyState::Consumed;
            return Err(err);
        }

        let state = {
            let mut guard = self.inner.body.lock().await;
            std::mem::replace(&mut *guard, RequestBodyState::Consumed)
        };

        match state {
            RequestBodyState::Empty | RequestBodyState::Consumed => Ok(NativeIncomingBody::Empty),
            RequestBodyState::Buffered(bytes) => {
                if let Some(max_bytes) = limit
                    && bytes.len() > max_bytes
                {
                    return Err(HttpError::payload_too_large().into());
                }
                if bytes.is_empty() {
                    Ok(NativeIncomingBody::Empty)
                } else {
                    Ok(NativeIncomingBody::Buffered(Vec::from(bytes)))
                }
            }
            RequestBodyState::Stream(stream) => {
                let chunks = Box::pin(stream.map(|item| item.map(BodyChunk::Bytes)));
                Ok(NativeIncomingBody::Stream(limit_chunk_stream(
                    chunks, limit,
                )))
            }
            RequestBodyState::Lazy(init) => {
                let chunks = Box::pin(init().map(|item| item.map(BodyChunk::Bytes)));
                Ok(NativeIncomingBody::Stream(limit_chunk_stream(
                    chunks, limit,
                )))
            }
            RequestBodyState::NativeLazy(init) => Ok(NativeIncomingBody::Stream(
                limit_chunk_stream(init(), limit),
            )),
        }
    }

    /// Consumes the incoming request body as a [`BodyLimit`]-enforcing [`BoxByteStream`].
    ///
    /// Runs [`Self::check_content_length`] up front and counts streamed bytes incrementally,
    /// yielding `413 Payload Too Large` and cancelling the underlying stream if exceeded.
    pub async fn body_stream(&self) -> Result<BoxByteStream, ServerError> {
        match self.take_body().await? {
            IncomingBody::Empty => Ok(Box::pin(futures_util::stream::empty())),
            IncomingBody::Buffered(bytes) => Ok(Box::pin(futures_util::stream::once(async move {
                Ok(Bytes::from(bytes))
            }))),
            IncomingBody::Stream(stream) => Ok(stream),
        }
    }

    /// Reads the entire request body as raw bytes while enforcing [`BodyLimit`] via both
    /// `Content-Length` pre-check and streaming byte counting.
    pub async fn bytes(&self) -> Result<Vec<u8>, ServerError> {
        match self.take_body().await? {
            IncomingBody::Empty => Ok(Vec::new()),
            IncomingBody::Buffered(bytes) => Ok(bytes),
            IncomingBody::Stream(mut stream) => {
                let mut out = Vec::new();
                while let Some(chunk_res) = stream.next().await {
                    let chunk = chunk_res?;
                    out.extend_from_slice(&chunk);
                }
                Ok(out)
            }
        }
    }

    /// Consumes the incoming request body as shared [`Bytes`], avoiding buffer copies when
    /// the body is already cached in memory.
    async fn take_bytes_shared(&self) -> Result<Bytes, ServerError> {
        let limit = self.body_limit().effective_bytes();

        if let Err(err) = self.check_content_length() {
            let mut guard = self.inner.body.lock().await;
            *guard = RequestBodyState::Consumed;
            return Err(err);
        }

        let state = {
            let mut guard = self.inner.body.lock().await;
            std::mem::replace(&mut *guard, RequestBodyState::Consumed)
        };

        match state {
            RequestBodyState::Empty | RequestBodyState::Consumed => Ok(Bytes::new()),
            RequestBodyState::Buffered(bytes) => {
                if let Some(max_bytes) = limit
                    && bytes.len() > max_bytes
                {
                    return Err(HttpError::payload_too_large().into());
                }
                Ok(bytes)
            }
            RequestBodyState::Stream(stream) => {
                let mut limited = limit_byte_stream(stream, limit);
                let mut out = Vec::new();
                while let Some(chunk_res) = limited.next().await {
                    let chunk = chunk_res?;
                    out.extend_from_slice(&chunk);
                }
                Ok(Bytes::from(out))
            }
            RequestBodyState::Lazy(init) => {
                let mut limited = limit_byte_stream(init(), limit);
                let mut out = Vec::new();
                while let Some(chunk_res) = limited.next().await {
                    let chunk = chunk_res?;
                    out.extend_from_slice(&chunk);
                }
                Ok(Bytes::from(out))
            }
            #[cfg(not(target_arch = "wasm32"))]
            RequestBodyState::NativeLazy(init) => {
                let mut limited = limit_chunk_stream(init(), limit);
                let mut out = Vec::new();
                while let Some(chunk_res) = limited.next().await {
                    let chunk = chunk_res?;
                    out.extend_from_slice(chunk.as_slice());
                }
                Ok(Bytes::from(out))
            }
        }
    }

    /// Reads the entire request body (enforcing [`BodyLimit`]) and caches the shared [`Bytes`]
    /// buffer back onto this [`Request`] in O(1) without cloning payload bytes, so subsequent
    /// handler calls to [`Self::json`], [`Self::json_value`], [`Self::bytes`], or [`Self::text`]
    /// succeed without re-reading the underlying network stream.
    pub async fn read_and_cache_bytes(&self) -> Result<Bytes, ServerError> {
        let bytes = self.take_bytes_shared().await?;
        let mut guard = self.inner.body.lock().await;
        *guard = if bytes.is_empty() {
            RequestBodyState::Empty
        } else {
            RequestBodyState::Buffered(bytes.clone())
        };
        Ok(bytes)
    }

    /// Reads the request body as UTF-8 text, enforcing [`BodyLimit`].
    pub async fn text(&self) -> Result<String, ServerError> {
        let bytes = self.take_bytes_shared().await?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// Reads and parses the request body as JSON ([`crate::http_util::JsonValue`]), enforcing
    /// [`BodyLimit`] and returning `400 INVALID_JSON` on malformed, empty, or non-UTF-8 JSON.
    pub async fn json_value(&self) -> Result<crate::http_util::JsonValue, ServerError> {
        let bytes = self.take_bytes_shared().await?;
        crate::http_util::from_json_slice(&bytes).map_err(|_| HttpError::invalid_json().into())
    }

    /// Reads and deserializes the request body as JSON into `T`, returning `400 INVALID_JSON` on failure.
    pub async fn json<T: DeserializeOwned>(&self) -> Result<T, ServerError> {
        let bytes = self.take_bytes_shared().await?;
        crate::http_util::from_json_slice(&bytes).map_err(|_| HttpError::invalid_json().into())
    }

    /// Parses the request body as JSON (`400 INVALID_JSON` on syntax error) and validates it
    /// with an async validator, returning `ValidationError` (`422`) on validation failure.
    pub async fn json_validated<T, F>(&self, validator: F) -> Result<T, ServerError>
    where
        F: FnOnce(crate::http_util::JsonValue) -> BoxFuture<'static, Result<T, ValidationError>>,
    {
        let value = self.json_value().await?;
        validator(value).await.map_err(ServerError::Validation)
    }

    /// Validates the request body bytes against a compiled [`crate::schema::CompiledRouteSchema`]
    /// using streaming `DeserializeSeed` validation (zero JSON DOM allocation) and deserializes
    /// directly into `T`, returning `400 INVALID_JSON` on syntax errors or `422` on schema errors.
    pub async fn json_validated_schema<T: DeserializeOwned>(
        &self,
        schema: &crate::schema::CompiledRouteSchema,
    ) -> Result<T, ServerError> {
        let bytes = self.take_bytes_shared().await?;
        schema.validate_body_bytes(&bytes)?;
        crate::http_util::from_json_slice(&bytes).map_err(|_| HttpError::invalid_json().into())
    }

    /// Parses the request body as `multipart/form-data`, enforcing [`BodyLimit`].
    pub async fn form_data(&self) -> Result<FormData, ServerError> {
        let bytes = self.bytes().await?;
        let ct = self.header("content-type").unwrap_or_default();
        parse_form_data(&ct, &bytes)
    }
}

fn parse_query_string(raw: &str) -> Vec<(String, String)> {
    if raw.is_empty() {
        return Vec::new();
    }
    raw.split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| match pair.split_once('=') {
            Some((k, v)) => (
                crate::http_util::decode_query_component(k),
                crate::http_util::decode_query_component(v),
            ),
            None => (
                crate::http_util::decode_query_component(pair),
                String::new(),
            ),
        })
        .collect()
}

/// Shared replayable stream buffer so concurrent reads (`res.text()`, `res.bytes()`, `res.body_stream()`)
/// and the final HTTP flush all observe the exact same stream bytes (matching Web `ReadableStream.tee()`).
#[derive(Clone)]
pub struct TeeBodyStream {
    state: Arc<futures_util::lock::Mutex<TeeStreamState>>,
}

enum TeeStreamSource {
    Bytes(BoxByteStream),
    #[cfg(not(target_arch = "wasm32"))]
    Chunks(BoxChunkStream),
}

struct TeeStreamState {
    source: Option<TeeStreamSource>,
    buffer: Vec<u8>,
    done: bool,
}

impl TeeBodyStream {
    /// Creates a replayable tee stream wrapping `stream`.
    pub fn new(stream: BoxByteStream) -> Self {
        Self {
            state: Arc::new(futures_util::lock::Mutex::new(TeeStreamState {
                source: Some(TeeStreamSource::Bytes(stream)),
                buffer: Vec::new(),
                done: false,
            })),
        }
    }

    /// Creates a replayable tee stream wrapping a dual-buffer [`BoxChunkStream`].
    #[cfg(not(target_arch = "wasm32"))]
    pub fn new_chunks(stream: BoxChunkStream) -> Self {
        Self {
            state: Arc::new(futures_util::lock::Mutex::new(TeeStreamState {
                source: Some(TeeStreamSource::Chunks(stream)),
                buffer: Vec::new(),
                done: false,
            })),
        }
    }

    /// Reads the complete stream bytes, caching them so concurrent or subsequent readers get identical bytes.
    pub async fn read_all(&self) -> Result<Vec<u8>, ServerError> {
        let mut guard = self.state.lock().await;
        if !guard.done {
            if let Some(source) = guard.source.take() {
                match source {
                    TeeStreamSource::Bytes(mut stream) => {
                        while let Some(chunk) = stream.next().await {
                            let bytes = chunk?;
                            guard.buffer.extend_from_slice(&bytes);
                        }
                    }
                    #[cfg(not(target_arch = "wasm32"))]
                    TeeStreamSource::Chunks(mut stream) => {
                        while let Some(chunk) = stream.next().await {
                            let bytes = chunk?;
                            guard.buffer.extend_from_slice(bytes.as_slice());
                        }
                    }
                }
            }
            guard.done = true;
        }
        Ok(guard.buffer.clone())
    }

    /// Consumes this [`TeeBodyStream`] into a [`FinalizedBody`] without buffering an
    /// uninspected stream and without cloning an already-buffered payload.
    pub async fn into_body(self) -> FinalizedBody {
        let mut guard = self.state.lock().await;
        if !guard.done
            && guard.buffer.is_empty()
            && let Some(source) = guard.source.take()
        {
            guard.done = true;
            #[cfg(not(target_arch = "wasm32"))]
            let stream = match source {
                TeeStreamSource::Bytes(s) => s,
                TeeStreamSource::Chunks(s) => {
                    Box::pin(s.map(|item| item.map(BodyChunk::into_bytes)))
                }
            };
            #[cfg(target_arch = "wasm32")]
            let TeeStreamSource::Bytes(stream) = source;
            return FinalizedBody::Stream(stream);
        }
        let buf = std::mem::take(&mut guard.buffer);
        if buf.is_empty() {
            FinalizedBody::Empty
        } else {
            FinalizedBody::Bytes(buf)
        }
    }

    /// Consumes this [`TeeBodyStream`] into a [`NativeFinalizedBody`], preserving native
    /// `ntex::util::Bytes` chunks for zero-copy handoff into `ntex` responses.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) async fn into_native_body(self) -> NativeFinalizedBody {
        let mut guard = self.state.lock().await;
        if !guard.done
            && guard.buffer.is_empty()
            && let Some(source) = guard.source.take()
        {
            guard.done = true;
            let stream = match source {
                TeeStreamSource::Chunks(s) => s,
                TeeStreamSource::Bytes(s) => Box::pin(s.map(|item| item.map(BodyChunk::Bytes))),
            };
            return NativeFinalizedBody::Stream(stream);
        }
        let buf = std::mem::take(&mut guard.buffer);
        if buf.is_empty() {
            NativeFinalizedBody::Empty
        } else {
            NativeFinalizedBody::Bytes(buf)
        }
    }
}

/// Internal finalized response body preserving native `ntex::util::Bytes` chunks on native targets.
#[cfg(not(target_arch = "wasm32"))]
pub(crate) enum NativeFinalizedBody {
    Empty,
    Bytes(Vec<u8>),
    Stream(BoxChunkStream),
}

/// Ownership-transferred response body ready for HTTP transmission.
pub enum FinalizedBody {
    /// Empty response body.
    Empty,
    /// Complete in-memory response bytes (transferred without cloning).
    Bytes(Vec<u8>),
    /// Live uninspected response byte stream (transferred without buffering).
    Stream(BoxByteStream),
}

pub(crate) enum ResponseBody {
    Empty,
    Bytes(Vec<u8>),
    Stream(TeeBodyStream),
}

struct ResponseInner {
    status: u16,
    status_text: String,
    headers: Headers,
    body: ResponseBody,
    claimed: bool,
    form_type: Option<String>,
    compression: Option<CompressionOptions>,
    matched_route: Option<Arc<RouteDescriptor>>,
    #[cfg(not(target_arch = "wasm32"))]
    matched_hooks: Option<Arc<crate::server::CompiledHooks>>,
}

/// Standalone HTTP response value that can be returned from route handlers,
/// `server/route-request`, or `server/upgrade` listeners (matching Fetch `Response`).
#[derive(Debug, Clone)]
pub struct HttpResponseData {
    pub status: u16,
    pub status_text: String,
    pub headers: Headers,
    pub body: Vec<u8>,
}

impl HttpResponseData {
    /// Creates a new [`HttpResponseData`] with `status` and raw `body`.
    pub fn new(status: u16, body: impl Into<Vec<u8>>) -> Self {
        Self {
            status,
            status_text: String::new(),
            headers: Headers::new(),
            body: body.into(),
        }
    }

    /// Creates an empty [`HttpResponseData`] with `status`.
    pub fn empty(status: u16) -> Self {
        Self::new(status, Vec::new())
    }

    /// Creates a UTF-8 text [`HttpResponseData`] with `status`.
    pub fn text(status: u16, body: impl Into<String>) -> Self {
        let mut headers = Headers::new();
        headers.set("content-type", "text/plain;charset=UTF-8");
        Self {
            status,
            status_text: String::new(),
            headers,
            body: body.into().into_bytes(),
        }
    }

    /// Creates a JSON [`HttpResponseData`] with `status` and `content-type: application/json`.
    pub fn json<T: Serialize>(status: u16, value: &T) -> Result<Self, ServerError> {
        let body = crate::http_util::to_json_vec(value)
            .map_err(|err| ServerError::internal(format!("json encode failed: {err}")))?;
        let mut headers = Headers::new();
        headers.set("content-type", "application/json");
        Ok(Self {
            status,
            status_text: String::new(),
            headers,
            body,
        })
    }

    /// Creates an RFC 9457 Problem Details [`HttpResponseData`] with `problem.status`
    /// and `content-type: application/problem+json`.
    pub fn problem_json(problem: &ProblemDetails) -> Result<Self, ServerError> {
        let body = problem
            .to_json_bytes()
            .map_err(|err| ServerError::internal(format!("problem json encode failed: {err}")))?;
        let mut headers = Headers::new();
        headers.set("content-type", "application/problem+json");
        Ok(Self {
            status: problem.status,
            status_text: String::new(),
            headers,
            body,
        })
    }

    /// Appends a response header.
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.append(name, value);
        self
    }

    /// Sets custom HTTP reason phrase.
    pub fn with_status_text(mut self, status_text: impl Into<String>) -> Self {
        self.status_text = status_text.into();
        self
    }
}

/// Outgoing HTTP response builder with status, headers, body helpers, and concurrent stream reads.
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
    /// Creates a new unclaimed `200 OK` response builder.
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(ResponseInner {
                status: 200,
                status_text: String::new(),
                headers: Headers::new(),
                body: ResponseBody::Empty,
                claimed: false,
                form_type: None,
                compression: None,
                matched_route: None,
                #[cfg(not(target_arch = "wasm32"))]
                matched_hooks: None,
            })),
        }
    }

    /// Records the matched [`RouteDescriptor`] for this response.
    pub fn set_matched_route(&self, route: Arc<RouteDescriptor>) {
        lock(&self.inner).matched_route = Some(route);
    }

    /// Returns the last matched [`RouteDescriptor`] for this response, if any.
    pub fn matched_route(&self) -> Option<Arc<RouteDescriptor>> {
        lock(&self.inner).matched_route.clone()
    }

    /// Records the matched route's precompiled lifecycle hooks (if any).
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn set_matched_hooks(&self, hooks: Option<Arc<crate::server::CompiledHooks>>) {
        lock(&self.inner).matched_hooks = hooks;
    }

    /// Returns the matched route's precompiled lifecycle hooks (if any).
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn matched_hooks(&self) -> Option<Arc<crate::server::CompiledHooks>> {
        lock(&self.inner).matched_hooks.clone()
    }

    /// Merges a per-route [`CompressionOptions`] override onto this response.
    pub fn apply_compression_override(&self, overrides: &CompressionOptions) {
        let mut guard = lock(&self.inner);
        match &mut guard.compression {
            Some(existing) => existing.merge_overrides(overrides),
            None => guard.compression = Some(overrides.clone()),
        }
    }

    /// Returns the current HTTP status code.
    pub fn status(&self) -> u16 {
        lock(&self.inner).status
    }

    /// Sets the HTTP status code and marks the response as claimed.
    pub fn set_status(&self, status: u16) -> &Self {
        let mut guard = lock(&self.inner);
        guard.status = status;
        guard.claimed = true;
        self
    }

    /// Returns the custom HTTP status reason phrase.
    pub fn status_text(&self) -> String {
        lock(&self.inner).status_text.clone()
    }

    /// Sets the HTTP status reason phrase.
    pub fn set_status_text(&self, text: impl Into<String>) -> &Self {
        lock(&self.inner).status_text = text.into();
        self
    }

    /// Returns whether the status code is in the 2xx range (`200..300`).
    pub fn ok(&self) -> bool {
        (200..300).contains(&self.status())
    }

    /// Returns whether the status code is in the 3xx range (`300..400`).
    pub fn redirected(&self) -> bool {
        (300..400).contains(&self.status())
    }

    /// Returns whether a handler has set `status`, `body`, or written via a body helper.
    pub fn claimed(&self) -> bool {
        lock(&self.inner).claimed
    }

    /// Resets status, body, headers, and claimed state so an error handler can cleanly
    /// populate an error response (e.g. after a request timeout or post-handler middleware error).
    pub fn reset(&self) {
        let mut guard = lock(&self.inner);
        guard.status = 200;
        guard.status_text.clear();
        guard.headers = Headers::new();
        guard.body = ResponseBody::Empty;
        guard.claimed = false;
        guard.form_type = None;
    }

    /// Returns a snapshot of the response headers.
    pub fn headers(&self) -> Headers {
        lock(&self.inner).headers.clone()
    }

    /// Borrows the response headers for read-only inspection without cloning.
    pub fn with_headers<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&Headers) -> R,
    {
        let guard = lock(&self.inner);
        f(&guard.headers)
    }

    /// Mutates the response headers.
    pub fn with_headers_mut<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut Headers) -> R,
    {
        let mut guard = lock(&self.inner);
        f(&mut guard.headers)
    }

    /// Sets a response header, replacing existing values for `name`.
    pub fn set_header(&self, name: impl Into<String>, value: impl Into<String>) -> &Self {
        lock(&self.inner).headers.set(name, value);
        self
    }

    /// Appends a response header, preserving multiple values (e.g. `set-cookie`).
    pub fn append_header(&self, name: impl Into<String>, value: impl Into<String>) -> &Self {
        lock(&self.inner).headers.append(name, value);
        self
    }

    /// Validates and appends a `Set-Cookie` header using typed [`CookieOptions`].
    pub fn set_cookie(
        &self,
        name: &str,
        value: &str,
        options: &CookieOptions,
    ) -> Result<&Self, CookieError> {
        let header = format_set_cookie(name, value, options)?;
        self.append_header("set-cookie", header);
        Ok(self)
    }

    /// Signs `value` with `signer`, validates attributes, and appends a `Set-Cookie` header.
    pub fn set_signed_cookie(
        &self,
        name: &str,
        value: &str,
        options: &CookieOptions,
        signer: &CookieSigner,
    ) -> Result<&Self, CookieError> {
        let signed = signer.sign(value);
        self.set_cookie(name, &signed, options)
    }

    /// Appends a `Set-Cookie` header clearing `name` (`Max-Age=0` and Unix epoch `Expires`)
    /// while preserving matching scope attributes from `options`.
    pub fn clear_cookie(&self, name: &str, options: &CookieOptions) -> Result<&Self, CookieError> {
        let header = format_clear_cookie(name, options)?;
        self.append_header("set-cookie", header);
        Ok(self)
    }

    /// Sets the response body to UTF-8 text, defaulting `content-type` to `text/plain;charset=UTF-8`
    /// if not already set, and marks the response as claimed.
    pub fn text(&self, data: impl Into<String>) -> &Self {
        let mut guard = lock(&self.inner);
        if !guard.headers.has("content-type") {
            guard
                .headers
                .set("content-type", "text/plain;charset=UTF-8");
        }
        guard.body = ResponseBody::Bytes(data.into().into_bytes());
        guard.claimed = true;
        self
    }

    /// Sets the response body to raw bytes (without overwriting existing `content-type`)
    /// and marks the response as claimed.
    pub fn bytes(&self, data: impl Into<Vec<u8>>) -> &Self {
        let mut guard = lock(&self.inner);
        guard.body = ResponseBody::Bytes(data.into());
        guard.claimed = true;
        self
    }

    /// Serializes `data` as JSON, defaulting `content-type` to `application/json`,
    /// sets the response body, and marks the response as claimed.
    pub fn json<T: Serialize>(&self, data: &T) -> Result<&Self, ServerError> {
        let encoded = crate::http_util::to_json_vec(data)
            .map_err(|err| ServerError::internal(format!("json encode failed: {err}")))?;
        let mut guard = lock(&self.inner);
        if !guard.headers.has("content-type") {
            guard.headers.set("content-type", "application/json");
        }
        guard.body = ResponseBody::Bytes(encoded);
        guard.claimed = true;
        Ok(self)
    }

    /// Serializes `problem` as RFC 9457 Problem Details (`application/problem+json`),
    /// sets the HTTP status to `problem.status`, sets the response body, and marks
    /// the response as claimed.
    pub fn problem_json(&self, problem: &ProblemDetails) -> Result<&Self, ServerError> {
        let encoded = problem
            .to_json_bytes()
            .map_err(|err| ServerError::internal(format!("problem json encode failed: {err}")))?;
        let mut guard = lock(&self.inner);
        guard.status = problem.status;
        if !guard.headers.has("content-type") {
            guard
                .headers
                .set("content-type", "application/problem+json");
        }
        guard.body = ResponseBody::Bytes(encoded);
        guard.claimed = true;
        Ok(self)
    }

    /// Encodes `FormData` as `multipart/form-data`, updates the boundary `content-type`
    /// (replacing a previous form-data content-type if unchanged), and marks the response as claimed.
    pub fn form_data(&self, data: &FormData) -> &Self {
        let (ct, encoded) = encode_form_data(data);
        let mut guard = lock(&self.inner);
        if let Some(prev) = &guard.form_type
            && guard.headers.get("content-type").as_deref() == Some(prev.as_str())
        {
            guard.headers.delete("content-type");
        }
        if !guard.headers.has("content-type") {
            guard.headers.set("content-type", ct.clone());
        }
        guard.form_type = Some(ct);
        guard.body = ResponseBody::Bytes(encoded);
        guard.claimed = true;
        self
    }

    /// Sets the response body to a replayable/teeable async stream and marks the response as claimed.
    pub fn set_body_stream(&self, stream: BoxByteStream) -> &Self {
        let mut guard = lock(&self.inner);
        guard.body = ResponseBody::Stream(TeeBodyStream::new(stream));
        guard.claimed = true;
        self
    }

    /// Sets the response body to a replayable/teeable [`BoxChunkStream`] preserving native
    /// `ntex::util::Bytes` ownership, and marks the response as claimed.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn set_body_chunk_stream(&self, stream: BoxChunkStream) -> &Self {
        let mut guard = lock(&self.inner);
        guard.body = ResponseBody::Stream(TeeBodyStream::new_chunks(stream));
        guard.claimed = true;
        self
    }

    /// Sets a buffered UTF-8 HTML response body, defaulting `content-type` to
    /// `text/html; charset=utf-8` when absent (preserving any caller-set `content-type`),
    /// and marks the response as claimed.
    pub fn set_html(&self, html: &str) -> &Self {
        let mut guard = lock(&self.inner);
        if !guard.headers.has("content-type") {
            guard
                .headers
                .set("content-type", "text/html; charset=utf-8");
        }
        guard.body = ResponseBody::Bytes(html.as_bytes().to_vec());
        guard.claimed = true;
        self
    }

    /// Streams a `cordis_ssr::Html` document directly as zero-copy `bytes::Bytes` chunks
    /// using default [`cordis_ssr::RenderOptions`], defaulting `content-type` to
    /// `text/html; charset=utf-8` if not already set, and marks the response as claimed.
    pub fn set_html_stream(&self, html: cordis_ssr::Html) -> &Self {
        self.set_html_stream_with_options(html, cordis_ssr::RenderOptions::default())
    }

    /// Streams a `cordis_ssr::Html` document directly as zero-copy `bytes::Bytes` chunks
    /// using custom [`cordis_ssr::RenderOptions`], defaulting `content-type` to
    /// `text/html; charset=utf-8`, `x-content-type-options` to `nosniff`, and `cache-control`
    /// to `no-store` if not already set, and marks the response as claimed.
    pub fn set_html_stream_with_options(
        &self,
        html: cordis_ssr::Html,
        options: cordis_ssr::RenderOptions,
    ) -> &Self {
        {
            let mut guard = lock(&self.inner);
            if !guard.headers.has("content-type") {
                guard
                    .headers
                    .set("content-type", "text/html; charset=utf-8");
            }
            if !guard.headers.has("x-content-type-options") {
                guard.headers.set("x-content-type-options", "nosniff");
            }
            if !guard.headers.has("cache-control") {
                guard.headers.set("cache-control", "no-store");
            }
        }
        self.set_body_stream(cordis_ssr::into_box_byte_stream(html, options, |err| {
            ServerError::internal(err.to_string())
        }))
    }

    /// Applies an owned [`HttpResponseData`] onto this response builder.
    pub fn apply(&self, data: HttpResponseData) {
        let mut guard = lock(&self.inner);
        guard.status = data.status;
        guard.status_text = data.status_text;
        for (k, vals) in data.headers.entries {
            if k == "set-cookie" {
                match guard.headers.entries.get_mut("set-cookie") {
                    Some(existing) => match vals {
                        HeaderValues::One(v) => existing.push(v),
                        HeaderValues::Many(vs) => {
                            for v in vs {
                                existing.push(v);
                            }
                        }
                    },
                    None => {
                        guard.headers.entries.insert(k, vals);
                    }
                }
            } else {
                guard.headers.entries.insert(k, vals);
            }
        }
        guard.body = if data.body.is_empty() {
            ResponseBody::Empty
        } else {
            ResponseBody::Bytes(data.body)
        };
        guard.claimed = true;
    }

    /// Reads the current response body as raw bytes (teeing if backed by a stream).
    pub async fn read_bytes(&self) -> Result<Vec<u8>, ServerError> {
        let stream = {
            let guard = lock(&self.inner);
            match &guard.body {
                ResponseBody::Empty => return Ok(Vec::new()),
                ResponseBody::Bytes(b) => return Ok(b.clone()),
                ResponseBody::Stream(s) => s.clone(),
            }
        };
        stream.read_all().await
    }

    /// Reads the current response body as UTF-8 text (teeing if backed by a stream).
    pub async fn read_text(&self) -> Result<String, ServerError> {
        let bytes = self.read_bytes().await?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// Finalizes this response into `(status, status_text, headers, body_bytes)`.
    pub async fn into_parts(&self) -> Result<(u16, String, Headers, Vec<u8>), ServerError> {
        let body = self.read_bytes().await?;
        let guard = lock(&self.inner);
        Ok((
            guard.status,
            guard.status_text.clone(),
            guard.headers.clone(),
            body,
        ))
    }

    /// Transfers ownership of the response metadata and body without buffering uninspected streams
    /// and without cloning in-memory byte buffers.
    pub async fn into_finalized_parts(
        &self,
    ) -> (
        u16,
        String,
        Headers,
        FinalizedBody,
        Option<CompressionOptions>,
    ) {
        let (status, status_text, headers, raw_body, compression) = self.take_raw_parts();
        let body = match raw_body {
            ResponseBody::Empty => FinalizedBody::Empty,
            ResponseBody::Bytes(b) if b.is_empty() => FinalizedBody::Empty,
            ResponseBody::Bytes(b) => FinalizedBody::Bytes(b),
            ResponseBody::Stream(tee) => tee.into_body().await,
        };
        (status, status_text, headers, body, compression)
    }

    /// Atomically extracts the raw response parts (status, status_text, headers, raw body,
    /// and compression override) without awaiting or polling any underlying stream.
    pub(crate) fn take_raw_parts(
        &self,
    ) -> (
        u16,
        String,
        Headers,
        ResponseBody,
        Option<CompressionOptions>,
    ) {
        let mut guard = lock(&self.inner);
        let status = guard.status;
        let status_text = std::mem::take(&mut guard.status_text);
        let headers = std::mem::take(&mut guard.headers);
        let body = std::mem::replace(&mut guard.body, ResponseBody::Empty);
        let compression = guard.compression.take();
        (status, status_text, headers, body, compression)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::borrow::Cow;

    #[test]
    fn headers_o1_case_insensitive_multi_value_and_long_names() {
        let mut h = Headers::new();
        h.set("Content-Type", "application/json");
        assert!(h.has("content-type"));
        assert!(h.has("CONTENT-TYPE"));
        assert_eq!(
            h.get_cow("Content-Type"),
            Some(Cow::Borrowed("application/json"))
        );
        assert_eq!(h.get("content-type").as_deref(), Some("application/json"));

        // Multi-value preservation and comma joining
        h.append("X-Multi", "first");
        h.append("x-multi", "second");
        h.append("X-MULTI", "third");
        assert_eq!(
            h.get_cow("x-multi"),
            Some(Cow::Owned("first, second, third".to_owned()))
        );
        assert_eq!(h.get("X-Multi").as_deref(), Some("first, second, third"));

        // set replaces all previous values
        h.set("X-Multi", "replaced");
        assert_eq!(h.get_cow("x-multi"), Some(Cow::Borrowed("replaced")));

        // set-cookie preserves exact insertion order
        h.append("Set-Cookie", "a=1; Path=/");
        h.append("set-cookie", "b=2; HttpOnly");
        h.append("SET-COOKIE", "c=3; Secure");
        assert_eq!(
            h.get_set_cookie(),
            vec![
                "a=1; Path=/".to_owned(),
                "b=2; HttpOnly".to_owned(),
                "c=3; Secure".to_owned(),
            ]
        );

        // Long header names (> 64 bytes) fall back to heap lowercasing cleanly
        let long_upper = format!("X-{}", "A".repeat(80));
        let long_lower = long_upper.to_ascii_lowercase();
        h.set(long_upper.clone(), "long-val");
        assert!(h.has(&long_upper));
        assert!(h.has(&long_lower));
        assert_eq!(h.get_cow(&long_upper), Some(Cow::Borrowed("long-val")));
        assert_eq!(h.get_cow(&long_lower), Some(Cow::Borrowed("long-val")));
        h.delete(&long_upper);
        assert!(!h.has(&long_lower));

        // Non-ASCII bytes in header names do not panic
        h.set("X-Café-Header", "espresso");
        assert!(h.has("x-café-header"));
        assert_eq!(h.get("X-CAFé-HEADER").as_deref(), Some("espresso"));
    }

    #[test]
    fn request_and_response_with_headers_borrow_without_cloning() {
        let mut hdrs = Headers::new();
        hdrs.set("X-Trace", "abc-123");
        let req = Request::new("GET", "/test", hdrs, None, BodyLimit::default());
        let trace = req.with_headers(|h| h.get_cow("x-trace").map(|v| v.into_owned()));
        assert_eq!(trace.as_deref(), Some("abc-123"));

        let res = Response::new();
        res.set_header("X-Resp", "ok");
        let resp_val = res.with_headers(|h| h.get_cow("x-resp").map(|v| v.into_owned()));
        assert_eq!(resp_val.as_deref(), Some("ok"));
    }

    #[test]
    fn sanitize_content_type_rejects_control_bytes_and_preserves_valid_types() {
        assert_eq!(
            sanitize_content_type("text/plain; charset=utf-8"),
            "text/plain; charset=utf-8"
        );
        assert_eq!(
            sanitize_content_type("application/octet-stream"),
            "application/octet-stream"
        );
        assert_eq!(sanitize_content_type(""), "application/octet-stream");
        assert_eq!(sanitize_content_type("   "), "application/octet-stream");
        assert_eq!(
            sanitize_content_type("text/plain\r\nX-Injected: yes"),
            "application/octet-stream"
        );
        assert_eq!(
            sanitize_content_type("text/plain\rbar"),
            "application/octet-stream"
        );
        assert_eq!(
            sanitize_content_type("text/plain\nbar"),
            "application/octet-stream"
        );
        assert_eq!(
            sanitize_content_type("text/plain\0bar"),
            "application/octet-stream"
        );
        assert_eq!(
            sanitize_content_type("text/plain\x7fbar"),
            "application/octet-stream"
        );
    }

    #[test]
    fn response_set_html_sets_default_content_type_preserves_override_and_marks_claimed() {
        use futures_util::FutureExt;

        let res = Response::new();
        assert!(!res.claimed());
        res.set_html("<!doctype html><h1>Hello, Cordis — 世界</h1>");
        assert!(res.claimed());
        assert_eq!(
            res.headers().get("content-type").as_deref(),
            Some("text/html; charset=utf-8")
        );
        let body = res
            .read_text()
            .now_or_never()
            .expect("buffered html resolves immediately")
            .expect("buffered html read ok");
        assert_eq!(body, "<!doctype html><h1>Hello, Cordis — 世界</h1>");

        // Preserves explicitly configured content-type header.
        let custom = Response::new();
        custom.set_header("content-type", "application/xhtml+xml; charset=utf-8");
        custom.set_html("<html xmlns=\"http://www.w3.org/1999/xhtml\"/>");
        assert!(custom.claimed());
        assert_eq!(
            custom.headers().get("content-type").as_deref(),
            Some("application/xhtml+xml; charset=utf-8")
        );
        let custom_body = custom
            .read_text()
            .now_or_never()
            .expect("custom buffered html resolves immediately")
            .expect("custom buffered html read ok");
        assert_eq!(
            custom_body,
            "<html xmlns=\"http://www.w3.org/1999/xhtml\"/>"
        );

        // Empty HTML still claims the response and sets default content-type.
        let empty = Response::new();
        empty.set_html("");
        assert!(empty.claimed());
        assert_eq!(
            empty.headers().get("content-type").as_deref(),
            Some("text/html; charset=utf-8")
        );
    }

    #[test]
    fn response_set_html_stream_sets_content_type_and_preserves_override() {
        use futures_util::FutureExt;

        let res = Response::new();
        res.set_html_stream(cordis_ssr::h("p").text("hello <world>"));
        assert!(res.claimed());
        assert_eq!(
            res.headers().get("content-type").as_deref(),
            Some("text/html; charset=utf-8")
        );
        assert_eq!(
            res.headers().get("x-content-type-options").as_deref(),
            Some("nosniff")
        );
        assert_eq!(
            res.headers().get("cache-control").as_deref(),
            Some("no-store")
        );
        let rendered = res
            .read_text()
            .now_or_never()
            .expect("static html stream resolves immediately")
            .expect("html stream read ok");
        assert_eq!(rendered, "<p>hello &lt;world&gt;</p>");

        // Preserves explicitly configured content-type, x-content-type-options, and cache-control headers.
        let custom = Response::new();
        custom.set_header("content-type", "application/xhtml+xml; charset=utf-8");
        custom.set_header("x-content-type-options", "custom");
        custom.set_header("cache-control", "public, max-age=60");
        custom.set_html_stream_with_options(
            cordis_ssr::h("div").text("xhtml"),
            cordis_ssr::RenderOptions::new(),
        );
        assert_eq!(
            custom.headers().get("content-type").as_deref(),
            Some("application/xhtml+xml; charset=utf-8")
        );
        assert_eq!(
            custom.headers().get("x-content-type-options").as_deref(),
            Some("custom")
        );
        assert_eq!(
            custom.headers().get("cache-control").as_deref(),
            Some("public, max-age=60")
        );
    }

    #[tokio::test]
    async fn request_json_decodes_valid_and_rejects_invalid_utf8_bytes() {
        #[derive(Debug, PartialEq, Eq, serde::Deserialize)]
        struct Payload {
            name: String,
            count: u32,
        }

        let req = Request::new(
            "POST",
            "/json",
            Headers::new(),
            Some(br#"{"name":"cordis","count":7}"#.to_vec()),
            BodyLimit::default(),
        );
        let decoded: Payload = req.json().await.expect("valid typed json");
        assert_eq!(
            decoded,
            Payload {
                name: "cordis".to_owned(),
                count: 7,
            }
        );

        let req_val = Request::new(
            "POST",
            "/json-val",
            Headers::new(),
            Some(br#"{"ok":true,"items":[1,2,3]}"#.to_vec()),
            BodyLimit::default(),
        );
        let value = req_val.json_value().await.expect("valid json value");
        let encoded = crate::http_util::to_json_vec(&value).expect("re-encode json value");
        let parsed: serde_json::Value = serde_json::from_slice(&encoded).expect("valid json");
        assert_eq!(parsed["ok"], serde_json::json!(true));
        assert_eq!(parsed["items"][2], serde_json::json!(3));

        // Invalid UTF-8 bytes must fail strictly with 400 INVALID_JSON.
        let bad_utf8 = Request::new(
            "POST",
            "/bad-utf8",
            Headers::new(),
            Some(vec![b'"', 0xff, 0xfe, b'"']),
            BodyLimit::default(),
        );
        let err = bad_utf8.json::<String>().await.unwrap_err();
        match err {
            ServerError::Http(http_err) => {
                assert_eq!(http_err.status, 400);
                assert_eq!(http_err.code.as_deref(), Some("INVALID_JSON"));
            }
            other => panic!("expected 400 INVALID_JSON, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn request_body_stream_enforces_incremental_body_limit() {
        let chunks = vec![
            Ok(Bytes::from_static(b"1234")),
            Ok(Bytes::from_static(b"5678")),
            Ok(Bytes::from_static(b"9")),
        ];
        let stream: BoxByteStream = Box::pin(futures_util::stream::iter(chunks));
        let req = Request::from_stream(
            "POST",
            "/upload",
            Headers::new(),
            stream,
            BodyLimit::Bytes(6),
        );
        let mut limited = req.body_stream().await.expect("initial stream ok");
        let first = limited.next().await.expect("first chunk").expect("ok");
        assert_eq!(first, Bytes::from_static(b"1234"));
        let second = limited.next().await.expect("second chunk");
        match second {
            Err(ServerError::Http(http_err)) => assert_eq!(http_err.status, 413),
            other => panic!("expected 413 Payload Too Large, got {other:?}"),
        }
        // Subsequent polls terminate cleanly after dropping inner stream.
        assert!(limited.next().await.is_none());
    }

    #[test]
    fn response_apply_replaces_non_set_cookie_and_appends_set_cookie() {
        let res = Response::new();
        res.set_header("Content-Type", "text/plain");
        res.set_header("X-Override", "from-middleware");
        res.set_header("X-Untouched", "keep-me");
        res.append_header("Set-Cookie", "mw=1; Path=/");

        let mut data = HttpResponseData::text(201, "created");
        data.headers.set("Content-Type", "application/json");
        data.headers.append("X-Override", "first-from-handler");
        data.headers.append("X-Override", "second-from-handler");
        data.headers.append("Set-Cookie", "h1=a; HttpOnly");
        data.headers.append("Set-Cookie", "h2=b; Secure");

        res.apply(data);

        assert_eq!(res.status(), 201);
        let headers = res.headers();
        assert_eq!(
            headers.get("content-type").as_deref(),
            Some("application/json")
        );
        assert_eq!(
            headers.get("x-override").as_deref(),
            Some("first-from-handler, second-from-handler")
        );
        assert_eq!(headers.get("x-untouched").as_deref(), Some("keep-me"));
        assert_eq!(
            headers.get_set_cookie(),
            vec![
                "mw=1; Path=/".to_owned(),
                "h1=a; HttpOnly".to_owned(),
                "h2=b; Secure".to_owned(),
            ]
        );
    }

    #[test]
    fn find_subsequence_edge_cases() {
        assert_eq!(find_subsequence(b"hello", b""), Some(0));
        assert_eq!(find_subsequence(b"", b""), Some(0));
        assert_eq!(find_subsequence(b"", b"a"), None);
        assert_eq!(find_subsequence(b"ab", b"abc"), None);
        assert_eq!(find_subsequence(b"abc", b"a"), Some(0));
        assert_eq!(find_subsequence(b"abc", b"bc"), Some(1));
        assert_eq!(find_subsequence(b"abc", b"d"), None);
    }

    #[test]
    fn parse_form_data_round_trip_edge_cases_and_adversarial_repeated_prefix() {
        // Round-trip text + binary file + empty filename.
        let mut src = FormData::new();
        src.append_text("greeting", "hello world");
        src.append_file(
            "upload",
            "data.bin",
            "application/octet-stream",
            vec![0, 1, 2, 255],
        );
        src.append_file("empty_name", "", "text/plain", b"abc".to_vec());
        let (ct, encoded) = encode_form_data(&src);
        let parsed = parse_form_data(&ct, &encoded).expect("round-trip multipart parse");
        assert_eq!(parsed, src);

        // Quoted boundary and LF-only line endings.
        let lf_body =
            b"--quoted-b\nContent-Disposition: form-data; name=\"k\"\r\n\r\nv\n--quoted-b--\n";
        let parsed_lf = parse_form_data("multipart/form-data; boundary=\"quoted-b\"", lf_body)
            .expect("quoted boundary parse");
        assert_eq!(parsed_lf.get("k"), Some(&FormEntry::Text("v".to_owned())));

        // Missing boundary returns 400.
        let err = parse_form_data("multipart/form-data", b"").unwrap_err();
        assert!(matches!(err, ServerError::Http(ref h) if h.status == 400));

        // Body without delimiter returns empty FormData.
        let empty = parse_form_data("multipart/form-data; boundary=missing", b"no boundary here")
            .expect("missing delimiter returns empty");
        assert!(empty.entries().is_empty());

        // Adversarial repeated-prefix payload: long boundary where the body repeats
        // almost the entire delimiter prefix thousands of times (quadratic under naive scan,
        // linear with memchr::memmem).
        let boundary = format!("{}Z", "A".repeat(256));
        let false_prefix = format!("--{}", "A".repeat(256));
        let mut payload_bytes = Vec::with_capacity(false_prefix.len() * 512);
        for _ in 0..512 {
            payload_bytes.extend_from_slice(false_prefix.as_bytes());
        }
        let mut body = Vec::new();
        body.extend_from_slice(
            format!("--{boundary}\r\nContent-Disposition: form-data; name=\"blob\"; filename=\"a.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n")
                .as_bytes(),
        );
        body.extend_from_slice(&payload_bytes);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

        let parsed_adv =
            parse_form_data(&format!("multipart/form-data; boundary={boundary}"), &body)
                .expect("adversarial multipart parse");
        assert_eq!(
            parsed_adv.get("blob"),
            Some(&FormEntry::File {
                filename: "a.bin".to_owned(),
                content_type: "application/octet-stream".to_owned(),
                bytes: payload_bytes,
            })
        );
    }

    #[test]
    fn request_json_validated_schema_and_shared_bytes_caching() {
        use futures_util::FutureExt;

        #[derive(Debug, PartialEq, serde::Deserialize)]
        struct Payload {
            name: String,
            count: i64,
        }

        let schema = crate::schema::RouteSchema::new()
            .with_body(
                crate::schema::SchemaType::object()
                    .required_property(
                        "name",
                        crate::schema::SchemaType::string().with_min_length(2),
                    )
                    .required_property(
                        "count",
                        crate::schema::SchemaType::integer().with_min_int(1),
                    ),
            )
            .compile();

        // Shared Bytes caching returns O(1) clone pointing to the same allocation.
        let req = Request::new(
            "POST",
            "/items",
            Headers::new(),
            Some(br#"{"name":"widget","count":3}"#.to_vec()),
            BodyLimit::default(),
        );
        let first = req
            .read_and_cache_bytes()
            .now_or_never()
            .unwrap()
            .expect("first read");
        let second = req
            .read_and_cache_bytes()
            .now_or_never()
            .unwrap()
            .expect("second read");
        assert_eq!(first.as_ptr(), second.as_ptr());

        let decoded: Payload = req
            .json_validated_schema(&schema)
            .now_or_never()
            .unwrap()
            .expect("valid schema payload");
        assert_eq!(
            decoded,
            Payload {
                name: "widget".to_owned(),
                count: 3,
            }
        );

        // Schema violation -> 422 Validation error.
        let bad_schema_req = Request::new(
            "POST",
            "/items",
            Headers::new(),
            Some(br#"{"name":"x","count":0}"#.to_vec()),
            BodyLimit::default(),
        );
        let err = bad_schema_req
            .json_validated_schema::<Payload>(&schema)
            .now_or_never()
            .unwrap()
            .unwrap_err();
        assert!(matches!(err, ServerError::Validation(ref v) if v.issues.len() == 2));

        // Syntax error -> 400 INVALID_JSON.
        let bad_json_req = Request::new(
            "POST",
            "/items",
            Headers::new(),
            Some(b"{broken".to_vec()),
            BodyLimit::default(),
        );
        let err = bad_json_req
            .json_validated_schema::<Payload>(&schema)
            .now_or_never()
            .unwrap()
            .unwrap_err();
        assert!(
            matches!(err, ServerError::Http(ref h) if h.status == 400 && h.code.as_deref() == Some("INVALID_JSON"))
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    #[tokio::test]
    async fn server_body_chunk_passthrough_and_foreign_bytes_fallback() {
        let native_buf = ntex::util::Bytes::copy_from_slice(&vec![b'n'; 256]);
        let native_ptr = native_buf.as_ptr();
        let foreign = Bytes::from(vec![b'f', b'o', b'r', b'e', b'i', b'g', b'n']);
        let foreign_ptr = foreign.as_ptr();

        assert_eq!(
            BodyChunk::Ntex(native_buf.clone()).into_ntex().as_ptr(),
            native_ptr
        );
        let converted = BodyChunk::Bytes(foreign.clone()).into_ntex();
        assert_eq!(converted.as_ref(), b"foreign");
        assert_ne!(converted.as_ptr(), foreign_ptr);

        // TeeBodyStream::new_chunks preserves native ntex::util::Bytes through into_native_body.
        let tee = TeeBodyStream::new_chunks(Box::pin(futures_util::stream::iter(vec![
            Ok(BodyChunk::Ntex(native_buf.clone())),
            Ok(BodyChunk::Bytes(foreign.clone())),
        ])));
        match tee.into_native_body().await {
            NativeFinalizedBody::Stream(mut stream) => {
                let first = stream.next().await.unwrap().unwrap().into_ntex();
                assert_eq!(first.as_ptr(), native_ptr);
                let second = stream.next().await.unwrap().unwrap().into_ntex();
                assert_eq!(second.as_ref(), b"foreign");
                assert_ne!(second.as_ptr(), foreign_ptr);
                assert!(stream.next().await.is_none());
            }
            _ => panic!("expected NativeFinalizedBody::Stream"),
        }
    }
}
