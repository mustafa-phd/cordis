use cordis_core::lock::lock;
use std::sync::{Arc, Mutex};

use futures_util::stream::{Stream, StreamExt};
use serde::Serialize;

use crate::cookie::{
    CookieError, CookieOptions, CookieSigner, format_clear_cookie, format_set_cookie,
};
use crate::error::ServerError;
use crate::multipart::{FormData, encode_form_data};
use crate::protocol::{CompressionOptions, ProblemDetails, RouteDescriptor};
use crate::sse::{SSE_CONTENT_TYPE, SseEvent};
#[cfg(not(target_arch = "wasm32"))]
use crate::sse::{SseKeepAlive, SseStream};

use super::headers::{HeaderValues, Headers};
use super::request::Request;
#[cfg(not(target_arch = "wasm32"))]
use super::stream::BoxChunkStream;
use super::stream::{BoxByteStream, TeeBodyStream};

/// Internal finalized response body preserving native `ntex::util::Bytes` chunks on native targets.
#[cfg(not(target_arch = "wasm32"))]
#[doc(hidden)]
pub enum NativeFinalizedBody {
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
    #[cfg(not(target_arch = "wasm32"))]
    matched_request: Option<Request>,
}

fn validate_redirect_target(status: u16, location: &str) -> Result<(), ServerError> {
    if !(300..400).contains(&status) {
        return Err(ServerError::internal(format!(
            "invalid redirect status {status}: must be in 300..400"
        )));
    }
    if location.is_empty() || !crate::http_util::is_valid_header_value(location) {
        return Err(ServerError::internal("invalid redirect location header"));
    }
    Ok(())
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

    /// Creates a validated 3xx redirect [`HttpResponseData`] with `status`, empty body,
    /// and `location` header.
    pub fn redirect(status: u16, location: impl Into<String>) -> Result<Self, ServerError> {
        let location = location.into();
        validate_redirect_target(status, &location)?;
        let mut headers = Headers::new();
        headers.set("location", location);
        Ok(Self {
            status,
            status_text: String::new(),
            headers,
            body: Vec::new(),
        })
    }

    /// Creates a `302 Found` redirect [`HttpResponseData`].
    pub fn redirect_found(location: impl Into<String>) -> Result<Self, ServerError> {
        Self::redirect(302, location)
    }

    /// Creates a `303 See Other` redirect [`HttpResponseData`].
    pub fn redirect_see_other(location: impl Into<String>) -> Result<Self, ServerError> {
        Self::redirect(303, location)
    }

    /// Creates a `307 Temporary Redirect` [`HttpResponseData`].
    pub fn redirect_temporary(location: impl Into<String>) -> Result<Self, ServerError> {
        Self::redirect(307, location)
    }

    /// Creates a `308 Permanent Redirect` [`HttpResponseData`].
    pub fn redirect_permanent(location: impl Into<String>) -> Result<Self, ServerError> {
        Self::redirect(308, location)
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
                #[cfg(not(target_arch = "wasm32"))]
                matched_request: None,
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

    /// Records the last matched [`Request`] handle (with route parameters and per-route body limit).
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn set_matched_request(&self, req: Request) {
        lock(&self.inner).matched_request = Some(req);
    }

    /// Takes and clears the last matched [`Request`] handle, if any.
    #[cfg(not(target_arch = "wasm32"))]
    pub(crate) fn take_matched_request(&self) -> Option<Request> {
        lock(&self.inner).matched_request.take()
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

    /// Validates `status` (3xx) and `location` (non-empty RFC 9110 field value), then configures
    /// this response as a redirect with an empty body and marks it as claimed.
    ///
    /// Preserves existing non-`location` headers (such as `set-cookie`) and leaves the response
    /// untouched if validation fails.
    pub fn redirect(&self, status: u16, location: impl Into<String>) -> Result<&Self, ServerError> {
        let location = location.into();
        validate_redirect_target(status, &location)?;
        let mut guard = lock(&self.inner);
        guard.status = status;
        guard.headers.set("location", location);
        guard.body = ResponseBody::Empty;
        guard.claimed = true;
        Ok(self)
    }

    /// Configures a `302 Found` redirect response.
    pub fn redirect_found(&self, location: impl Into<String>) -> Result<&Self, ServerError> {
        self.redirect(302, location)
    }

    /// Configures a `303 See Other` redirect response.
    pub fn redirect_see_other(&self, location: impl Into<String>) -> Result<&Self, ServerError> {
        self.redirect(303, location)
    }

    /// Configures a `307 Temporary Redirect` redirect response.
    pub fn redirect_temporary(&self, location: impl Into<String>) -> Result<&Self, ServerError> {
        self.redirect(307, location)
    }

    /// Configures a `308 Permanent Redirect` redirect response.
    pub fn redirect_permanent(&self, location: impl Into<String>) -> Result<&Self, ServerError> {
        self.redirect(308, location)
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

    /// Sets the `ETag` response header, preserving any `W/` weak validator prefix.
    pub fn etag(&self, tag: impl Into<String>) -> &Self {
        self.set_header("etag", tag)
    }

    /// Computes a BLAKE3 `ETag` from `bytes` (strong `"..."` when `strong` is `true`,
    /// weak `W/"..."` when `false`) and sets the `ETag` response header.
    pub fn etag_from_bytes(&self, bytes: &[u8], strong: bool) -> &Self {
        let tag = crate::http_util::compute_etag_bytes(bytes, strong);
        self.etag(tag)
    }

    /// Formats `mtime_ms` (milliseconds since Unix epoch) as an RFC 9110 IMF-fixdate
    /// and sets the `Last-Modified` response header.
    ///
    /// Negative or out-of-range timestamps are ignored without modifying headers.
    pub fn last_modified(&self, mtime_ms: i64) -> &Self {
        if mtime_ms >= 0
            && let Some(formatted) = crate::http_util::format_http_date((mtime_ms as u64) / 1000)
        {
            self.set_header("last-modified", formatted);
        }
        self
    }

    /// Configures this response as `304 Not Modified`, clearing any buffered or streamed body
    /// and removing `Content-Length` while preserving cache headers (`ETag`, `Last-Modified`,
    /// `Cache-Control`, `Vary`).
    pub fn not_modified(&self) -> &Self {
        let mut guard = lock(&self.inner);
        guard.status = 304;
        guard.status_text = "Not Modified".to_owned();
        guard.headers.delete("content-length");
        guard.body = ResponseBody::Empty;
        guard.claimed = true;
        self
    }

    /// Sets any provided validator headers (`ETag` and `Last-Modified`) and checks whether
    /// `req` is conditionally fresh per RFC 9110 Sections 13.1.2-13.1.3.
    ///
    /// When fresh (for `GET` and `HEAD`), switches this response to `304 Not Modified`
    /// via [`Self::not_modified`] and returns `true`; otherwise returns `false`.
    pub fn check_fresh(
        &self,
        req: &Request,
        etag: Option<&str>,
        last_modified_ms: Option<i64>,
    ) -> bool {
        if let Some(tag) = etag {
            self.etag(tag);
        }
        if let Some(mtime_ms) = last_modified_ms {
            self.last_modified(mtime_ms);
        }
        if req.is_fresh(etag, last_modified_ms) {
            self.not_modified();
            true
        } else {
            false
        }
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

    fn set_sse_default_headers(&self) {
        let mut guard = lock(&self.inner);
        if !guard.headers.has("content-type") {
            guard.headers.set("content-type", SSE_CONTENT_TYPE);
        }
        if !guard.headers.has("cache-control") {
            guard.headers.set("cache-control", "no-cache");
        }
        if !guard.headers.has("x-accel-buffering") {
            guard.headers.set("x-accel-buffering", "no");
        }
    }

    /// Streams Server-Sent Events (`text/event-stream`) from `stream`, defaulting
    /// `content-type` to `text/event-stream`, `cache-control` to `no-cache`, and
    /// `x-accel-buffering` to `no` without overwriting caller-supplied headers,
    /// then delegates to [`Self::set_body_stream`].
    pub fn sse<S, E>(&self, stream: S) -> &Self
    where
        S: Stream<Item = Result<SseEvent, E>> + Send + 'static,
        E: Into<ServerError> + 'static,
    {
        self.set_sse_default_headers();
        let byte_stream: BoxByteStream = Box::pin(stream.map(|item| match item {
            Ok(event) => Ok(event.into_bytes()),
            Err(err) => Err(err.into()),
        }));
        self.set_body_stream(byte_stream)
    }

    /// Streams Server-Sent Events (`text/event-stream`) from `stream` with periodic
    /// keep-alive comment heartbeats configured by `keep_alive`, defaulting
    /// `content-type` to `text/event-stream`, `cache-control` to `no-cache`, and
    /// `x-accel-buffering` to `no` without overwriting caller-supplied headers,
    /// then delegates to [`Self::set_body_stream`].
    #[cfg(not(target_arch = "wasm32"))]
    pub fn sse_with_keep_alive<S, E>(&self, stream: S, keep_alive: SseKeepAlive) -> &Self
    where
        S: Stream<Item = Result<SseEvent, E>> + Send + 'static,
        E: Into<ServerError> + 'static,
    {
        self.set_sse_default_headers();
        let sse_stream = SseStream::new(stream, keep_alive);
        let byte_stream: BoxByteStream = Box::pin(sse_stream.map(|item| item.map_err(Into::into)));
        self.set_body_stream(byte_stream)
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
    #[cfg(feature = "ssr")]
    pub fn set_html_stream(&self, html: cordis_ssr::Html) -> &Self {
        self.set_html_stream_with_options(html, cordis_ssr::RenderOptions::default())
    }

    /// Streams a `cordis_ssr::Html` document directly as zero-copy `bytes::Bytes` chunks
    /// using custom [`cordis_ssr::RenderOptions`], defaulting `content-type` to
    /// `text/html; charset=utf-8`, `x-content-type-options` to `nosniff`, and `cache-control`
    /// to `no-store` if not already set, and marks the response as claimed.
    #[cfg(feature = "ssr")]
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
        Ok(super::request::bytes_to_utf8_lossy_owned(bytes))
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
        #[cfg(not(target_arch = "wasm32"))]
        {
            guard.matched_request = None;
        }
        (status, status_text, headers, body, compression)
    }
}
