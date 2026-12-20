//! HTTP `Headers`, `FormData`, streaming `BodyStream` with `bodyLimit` enforcement,
//! `Request`, `Response`, and `HttpResponseData` matching `packages/server/core/src/body.ts`.

use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use futures_util::future::BoxFuture;
use futures_util::stream::{Stream, StreamExt};
use serde::de::DeserializeOwned;
use serde::Serialize;

use cordis_core::ValidationError;

use crate::accept::{
    negotiate_accept, negotiate_accept_all, negotiate_encodings, negotiate_encodings_all,
};
use crate::error::{HttpError, ServerError};
use crate::protocol::{BodyLimit, CompressionOptions};
use crate::route::RouteParams;

static NEXT_BOUNDARY_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

/// Generates a unique monotonic request ID without external dependencies.
pub fn generate_request_id() -> String {
    let seq = NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed);
    format!("req-{seq:016x}")
}

/// Case-insensitive HTTP header map preserving multiple values (such as `set-cookie`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Headers {
    entries: Vec<(String, String)>,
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
        let lower = name.into().to_ascii_lowercase();
        self.entries.retain(|(k, _)| k != &lower);
        self.entries.push((lower, value.into()));
    }

    /// Appends a `(name, value)` entry without removing existing values for `name`.
    pub fn append(&mut self, name: impl Into<String>, value: impl Into<String>) {
        let lower = name.into().to_ascii_lowercase();
        self.entries.push((lower, value.into()));
    }

    /// Deletes all values for `name`.
    pub fn delete(&mut self, name: &str) {
        let lower = name.to_ascii_lowercase();
        self.entries.retain(|(k, _)| k != &lower);
    }

    /// Returns whether any value is present for `name`.
    pub fn has(&self, name: &str) -> bool {
        let lower = name.to_ascii_lowercase();
        self.entries.iter().any(|(k, _)| k == &lower)
    }

    /// Returns the combined value for `name` (comma-joined for multiple values, matching Fetch `Headers.get`).
    pub fn get(&self, name: &str) -> Option<String> {
        let lower = name.to_ascii_lowercase();
        let vals: Vec<&str> = self
            .entries
            .iter()
            .filter(|(k, _)| k == &lower)
            .map(|(_, v)| v.as_str())
            .collect();
        if vals.is_empty() {
            None
        } else {
            Some(vals.join(", "))
        }
    }

    /// Returns all `set-cookie` header values in insertion order.
    pub fn get_set_cookie(&self) -> Vec<String> {
        self.entries
            .iter()
            .filter(|(k, _)| k == "set-cookie")
            .map(|(_, v)| v.clone())
            .collect()
    }

    /// Returns an iterator over all `(lowercase_name, value)` pairs.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.entries.iter().map(|(k, v)| (k.as_str(), v.as_str()))
    }

    /// Returns all entries as a cloned vector of `(name, value)` pairs.
    pub fn to_vec(&self) -> Vec<(String, String)> {
        self.entries.clone()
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
        let ct = content_type.into();
        let ct = if ct.is_empty() {
            "application/octet-stream".to_owned()
        } else {
            ct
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
                let ct = if content_type.is_empty() {
                    "application/octet-stream"
                } else {
                    content_type.as_str()
                };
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
    let mut form = FormData::new();

    let mut pos = match find_subsequence(body, &delimiter) {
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

        let next_delim_rel = match find_subsequence(&body[content_start..], &delimiter) {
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
    if needle.is_empty() {
        return Some(0);
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

/// Boxed async byte stream used for streaming request and response bodies.
pub type BoxByteStream = Pin<Box<dyn Stream<Item = Result<Bytes, ServerError>> + Send>>;

enum RequestBodyState {
    Empty,
    Buffered(Vec<u8>),
    Stream(BoxByteStream),
    Lazy(Box<dyn FnOnce() -> BoxByteStream + Send>),
    Consumed,
}

struct RequestInner {
    id: String,
    url: String,
    method: String,
    path: String,
    query: Vec<(String, String)>,
    headers: Mutex<Headers>,
    body: futures_util::lock::Mutex<RequestBodyState>,
    body_limit: Mutex<BodyLimit>,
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
            Some(bytes) => RequestBodyState::Buffered(bytes),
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
                url,
                method: method.into().to_ascii_uppercase(),
                path,
                query,
                headers: Mutex::new(headers),
                body: futures_util::lock::Mutex::new(body_state),
                body_limit: Mutex::new(body_limit),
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

    /// Sets the default body limit on the underlying request.
    pub fn set_body_limit(&self, limit: BodyLimit) {
        *self.inner.body_limit.lock().unwrap() = limit;
    }

    /// Returns the effective [`BodyLimit`] for this request.
    pub fn body_limit(&self) -> BodyLimit {
        self.override_body_limit
            .unwrap_or_else(|| *self.inner.body_limit.lock().unwrap())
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
        self.inner.headers.lock().unwrap().clone()
    }

    /// Gets a single request header value (case-insensitive).
    pub fn header(&self, name: &str) -> Option<String> {
        self.inner.headers.lock().unwrap().get(name)
    }

    /// Mutates the request headers (for example removing `Accept` in middleware/handlers).
    pub fn with_headers_mut<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut Headers) -> R,
    {
        let mut guard = self.inner.headers.lock().unwrap();
        f(&mut guard)
    }

    /// Matched route parameters for this request.
    pub fn params(&self) -> &RouteParams {
        &self.params
    }

    /// Returns all media types accepted by the `Accept` header, ordered by preference.
    pub fn accepts_all(&self) -> Vec<String> {
        let accept = self.header("accept");
        negotiate_accept_all(accept.as_deref())
    }

    /// Returns the best matching media type from `types` against the `Accept` header, or `None`.
    pub fn accepts<'a>(&self, types: &'a [&'a str]) -> Option<&'a str> {
        let accept = self.header("accept");
        negotiate_accept(accept.as_deref(), types)
    }

    /// Returns all content codings accepted by the `Accept-Encoding` header, ordered by preference.
    pub fn accepts_encodings_all(&self) -> Vec<String> {
        let accept_encoding = self.header("accept-encoding");
        negotiate_encodings_all(accept_encoding.as_deref())
    }

    /// Returns the best matching encoding from `encodings` against the `Accept-Encoding` header,
    /// or `None` if none of the candidates are acceptable.
    pub fn accepts_encodings<'a>(&self, encodings: &'a [&'a str]) -> Option<&'a str> {
        let accept_encoding = self.header("accept-encoding");
        negotiate_encodings(accept_encoding.as_deref(), encodings)
    }

    /// Validates the `Content-Length` header against the effective [`BodyLimit`],
    /// returning `413 Payload Too Large` immediately when exceeded.
    pub fn check_content_length(&self) -> Result<(), ServerError> {
        if let Some(max_bytes) = self.body_limit().effective_bytes() {
            if let Some(cl_header) = self.header("content-length") {
                if let Ok(cl) = cl_header.trim().parse::<usize>() {
                    if cl > max_bytes {
                        return Err(HttpError::payload_too_large().into());
                    }
                }
            }
        }
        Ok(())
    }

    /// Reads the entire request body as raw bytes while enforcing [`BodyLimit`] via both
    /// `Content-Length` pre-check and streaming byte counting.
    pub async fn bytes(&self) -> Result<Vec<u8>, ServerError> {
        let limit = self.body_limit().effective_bytes();

        if let Err(err) = self.check_content_length() {
            // Drop/cancel any underlying stream immediately.
            let mut guard = self.inner.body.lock().await;
            *guard = RequestBodyState::Consumed;
            return Err(err);
        }

        let state = {
            let mut guard = self.inner.body.lock().await;
            std::mem::replace(&mut *guard, RequestBodyState::Consumed)
        };

        match state {
            RequestBodyState::Empty | RequestBodyState::Consumed => Ok(Vec::new()),
            RequestBodyState::Buffered(bytes) => {
                if let Some(max_bytes) = limit {
                    if bytes.len() > max_bytes {
                        return Err(HttpError::payload_too_large().into());
                    }
                }
                Ok(bytes)
            }
            RequestBodyState::Stream(stream) => Self::read_stream_limited(stream, limit).await,
            RequestBodyState::Lazy(init) => {
                let stream = init();
                Self::read_stream_limited(stream, limit).await
            }
        }
    }

    async fn read_stream_limited(
        mut stream: BoxByteStream,
        limit: Option<usize>,
    ) -> Result<Vec<u8>, ServerError> {
        let mut out = Vec::new();
        while let Some(chunk_res) = stream.next().await {
            let chunk = chunk_res?;
            if let Some(max_bytes) = limit {
                if out.len().saturating_add(chunk.len()) > max_bytes {
                    // Dropping `stream` cancels remaining pulls on the underlying source.
                    drop(stream);
                    return Err(HttpError::payload_too_large().into());
                }
            }
            out.extend_from_slice(&chunk);
        }
        Ok(out)
    }

    /// Reads the request body as UTF-8 text, enforcing [`BodyLimit`].
    pub async fn text(&self) -> Result<String, ServerError> {
        let bytes = self.bytes().await?;
        Ok(String::from_utf8_lossy(&bytes).into_owned())
    }

    /// Reads and parses the request body as JSON (`serde_json::Value`), enforcing [`BodyLimit`]
    /// and returning `400 INVALID_JSON` on malformed or empty JSON.
    pub async fn json_value(&self) -> Result<serde_json::Value, ServerError> {
        let text = self.text().await?;
        serde_json::from_str(&text).map_err(|_| HttpError::invalid_json().into())
    }

    /// Reads and deserializes the request body as JSON into `T`, returning `400 INVALID_JSON` on failure.
    pub async fn json<T: DeserializeOwned>(&self) -> Result<T, ServerError> {
        let text = self.text().await?;
        serde_json::from_str(&text).map_err(|_| HttpError::invalid_json().into())
    }

    /// Parses the request body as JSON (`400 INVALID_JSON` on syntax error) and validates it
    /// with an async validator, returning `ValidationError` (`422`) on validation failure.
    pub async fn json_validated<T, F>(&self, validator: F) -> Result<T, ServerError>
    where
        F: FnOnce(serde_json::Value) -> BoxFuture<'static, Result<T, ValidationError>>,
    {
        let value = self.json_value().await?;
        validator(value).await.map_err(ServerError::Validation)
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
            Some((k, v)) => (decode_query_component(k), decode_query_component(v)),
            None => (decode_query_component(pair), String::new()),
        })
        .collect()
}

fn decode_query_component(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
        } else if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2])) {
                out.push((hi << 4) | lo);
                i += 3;
                continue;
            }
            out.push(bytes[i]);
            i += 1;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// Shared replayable stream buffer so concurrent reads (`res.text()`, `res.bytes()`, `res.body_stream()`)
/// and the final HTTP flush all observe the exact same stream bytes (matching Web `ReadableStream.tee()`).
#[derive(Clone)]
pub struct TeeBodyStream {
    state: Arc<futures_util::lock::Mutex<TeeStreamState>>,
}

struct TeeStreamState {
    source: Option<BoxByteStream>,
    buffer: Vec<u8>,
    done: bool,
}

impl TeeBodyStream {
    /// Creates a replayable tee stream wrapping `stream`.
    pub fn new(stream: BoxByteStream) -> Self {
        Self {
            state: Arc::new(futures_util::lock::Mutex::new(TeeStreamState {
                source: Some(stream),
                buffer: Vec::new(),
                done: false,
            })),
        }
    }

    /// Reads the complete stream bytes, caching them so concurrent or subsequent readers get identical bytes.
    pub async fn read_all(&self) -> Result<Vec<u8>, ServerError> {
        let mut guard = self.state.lock().await;
        if !guard.done {
            if let Some(mut stream) = guard.source.take() {
                while let Some(chunk) = stream.next().await {
                    let bytes = chunk?;
                    guard.buffer.extend_from_slice(&bytes);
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
        if !guard.done && guard.buffer.is_empty() {
            if let Some(stream) = guard.source.take() {
                guard.done = true;
                return FinalizedBody::Stream(stream);
            }
        }
        let buf = std::mem::take(&mut guard.buffer);
        if buf.is_empty() {
            FinalizedBody::Empty
        } else {
            FinalizedBody::Bytes(buf)
        }
    }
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
        let body = serde_json::to_vec(value)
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
            })),
        }
    }

    /// Merges a per-route [`CompressionOptions`] override onto this response.
    pub fn apply_compression_override(&self, overrides: &CompressionOptions) {
        let mut guard = self.inner.lock().unwrap();
        match &mut guard.compression {
            Some(existing) => existing.merge_overrides(overrides),
            None => guard.compression = Some(overrides.clone()),
        }
    }

    /// Returns the current HTTP status code.
    pub fn status(&self) -> u16 {
        self.inner.lock().unwrap().status
    }

    /// Sets the HTTP status code and marks the response as claimed.
    pub fn set_status(&self, status: u16) -> &Self {
        let mut guard = self.inner.lock().unwrap();
        guard.status = status;
        guard.claimed = true;
        self
    }

    /// Returns the custom HTTP status reason phrase.
    pub fn status_text(&self) -> String {
        self.inner.lock().unwrap().status_text.clone()
    }

    /// Sets the HTTP status reason phrase.
    pub fn set_status_text(&self, text: impl Into<String>) -> &Self {
        self.inner.lock().unwrap().status_text = text.into();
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
        self.inner.lock().unwrap().claimed
    }

    /// Returns a snapshot of the response headers.
    pub fn headers(&self) -> Headers {
        self.inner.lock().unwrap().headers.clone()
    }

    /// Mutates the response headers.
    pub fn with_headers_mut<F, R>(&self, f: F) -> R
    where
        F: FnOnce(&mut Headers) -> R,
    {
        let mut guard = self.inner.lock().unwrap();
        f(&mut guard.headers)
    }

    /// Sets a response header, replacing existing values for `name`.
    pub fn set_header(&self, name: impl Into<String>, value: impl Into<String>) -> &Self {
        self.inner.lock().unwrap().headers.set(name, value);
        self
    }

    /// Appends a response header, preserving multiple values (e.g. `set-cookie`).
    pub fn append_header(&self, name: impl Into<String>, value: impl Into<String>) -> &Self {
        self.inner.lock().unwrap().headers.append(name, value);
        self
    }

    /// Sets the response body to UTF-8 text, defaulting `content-type` to `text/plain;charset=UTF-8`
    /// if not already set, and marks the response as claimed.
    pub fn text(&self, data: impl Into<String>) -> &Self {
        let mut guard = self.inner.lock().unwrap();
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
        let mut guard = self.inner.lock().unwrap();
        guard.body = ResponseBody::Bytes(data.into());
        guard.claimed = true;
        self
    }

    /// Serializes `data` as JSON, defaulting `content-type` to `application/json`,
    /// sets the response body, and marks the response as claimed.
    pub fn json<T: Serialize>(&self, data: &T) -> Result<&Self, ServerError> {
        let encoded = serde_json::to_vec(data)
            .map_err(|err| ServerError::internal(format!("json encode failed: {err}")))?;
        let mut guard = self.inner.lock().unwrap();
        if !guard.headers.has("content-type") {
            guard.headers.set("content-type", "application/json");
        }
        guard.body = ResponseBody::Bytes(encoded);
        guard.claimed = true;
        Ok(self)
    }

    /// Encodes `FormData` as `multipart/form-data`, updates the boundary `content-type`
    /// (replacing a previous form-data content-type if unchanged), and marks the response as claimed.
    pub fn form_data(&self, data: &FormData) -> &Self {
        let (ct, encoded) = encode_form_data(data);
        let mut guard = self.inner.lock().unwrap();
        if let Some(prev) = &guard.form_type {
            if guard.headers.get("content-type").as_deref() == Some(prev.as_str()) {
                guard.headers.delete("content-type");
            }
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
        let mut guard = self.inner.lock().unwrap();
        guard.body = ResponseBody::Stream(TeeBodyStream::new(stream));
        guard.claimed = true;
        self
    }

    /// Applies an owned [`HttpResponseData`] onto this response builder.
    pub fn apply(&self, data: HttpResponseData) {
        let mut guard = self.inner.lock().unwrap();
        guard.status = data.status;
        guard.status_text = data.status_text;
        for (k, v) in data.headers.iter() {
            guard.headers.append(k, v);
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
            let guard = self.inner.lock().unwrap();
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
        let guard = self.inner.lock().unwrap();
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
        let mut guard = self.inner.lock().unwrap();
        let status = guard.status;
        let status_text = std::mem::take(&mut guard.status_text);
        let headers = std::mem::take(&mut guard.headers);
        let body = std::mem::replace(&mut guard.body, ResponseBody::Empty);
        let compression = guard.compression.take();
        (status, status_text, headers, body, compression)
    }
}
