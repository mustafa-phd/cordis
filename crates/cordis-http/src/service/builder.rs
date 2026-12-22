use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;

use serde::Serialize;

use crate::body::{DecodedValue, HttpResponse, RequestBody};
use crate::config::{HeaderPatch, RedirectMode, RequestConfig, ResponseType, RetryConfig};
use crate::cookie::CookieStore;
use crate::error::HttpError;
use crate::events::AbortSignal;
use crate::multipart::MultipartForm;

use super::client::Http;

/// Fluent HTTP request builder returned by [`Http::get`], [`Http::post`], [`Http::put`],
/// [`Http::patch`], [`Http::delete`], [`Http::head`], and [`Http::request_builder`].
///
/// Fallible configuration steps (such as [`Self::bearer_auth`], [`Self::basic_auth`],
/// [`Self::query`], [`Self::json`], [`Self::postcard`], and [`Self::form`]) store the first
/// encountered [`HttpError`] without interrupting method chaining and surface it cleanly from
/// [`Self::send`] or [`Self::send_decoded`] without issuing a network request.
#[must_use = "RequestBuilder does nothing until `.send().await` or `.send_decoded().await` is called"]
pub struct RequestBuilder<'a> {
    client: &'a Http,
    url: String,
    config: RequestConfig,
    error: Option<HttpError>,
}

impl fmt::Debug for RequestBuilder<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RequestBuilder")
            .field("method", &self.config.method)
            .field("url", &self.url)
            .field("has_error", &self.error.is_some())
            .finish()
    }
}

impl<'a> RequestBuilder<'a> {
    pub(super) fn new(client: &'a Http, method: String, url: String) -> Self {
        Self {
            client,
            url,
            config: RequestConfig::new().method(method),
            error: None,
        }
    }

    fn try_update_config(
        mut self,
        f: impl FnOnce(RequestConfig) -> Result<RequestConfig, HttpError>,
    ) -> Self {
        if self.error.is_none() {
            let config = std::mem::take(&mut self.config);
            match f(config) {
                Ok(updated) => self.config = updated,
                Err(err) => self.error = Some(err),
            }
        }
        self
    }

    /// Sets or replaces a single request header (case-insensitive).
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.config = self.config.header(name, value);
        self
    }

    /// Appends a request header value without replacing earlier values for the same header name.
    pub fn append_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.config = self.config.append_header(name, value);
        self
    }

    /// Omits an inherited default header on this request.
    pub fn omit_header(mut self, name: impl Into<String>) -> Self {
        self.config = self.config.omit_header(name);
        self
    }

    /// Replaces this request's header patch with `patch`.
    pub fn headers(mut self, patch: HeaderPatch) -> Self {
        self.config = self.config.headers(patch);
        self
    }

    /// Sets an `Authorization: Bearer <token>` header on this request.
    ///
    /// Rejects tokens containing CR, LF, NUL, or disallowed control bytes (deferred until send).
    pub fn bearer_auth(self, token: impl AsRef<str>) -> Self {
        self.try_update_config(|cfg| cfg.bearer_auth(token))
    }

    /// Sets an `Authorization: Basic <base64>` header on this request per RFC 7617.
    ///
    /// Rejects `:` in usernames or disallowed control bytes (deferred until send).
    pub fn basic_auth<U, P>(self, username: U, password: Option<P>) -> Self
    where
        U: AsRef<str>,
        P: AsRef<str>,
    {
        self.try_update_config(|cfg| cfg.basic_auth(username, password))
    }

    /// Appends a single query parameter `(key, value)` to the request URL.
    pub fn param(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.config = self.config.param(key, value);
        self
    }

    /// Appends an iterator of `(key, value)` query parameters to the request URL.
    pub fn params<I, K, V>(mut self, pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        self.config = self.config.params(pairs);
        self
    }

    /// Serializes a `serde::Serialize` struct, map, or sequence of `(key, value)` pairs
    /// and appends the resulting query parameters to the request URL (errors deferred until send).
    pub fn query<T: Serialize + ?Sized>(self, value: &T) -> Self {
        self.try_update_config(|cfg| cfg.query(value))
    }

    /// Sets the outgoing request body.
    pub fn body(mut self, body: impl Into<RequestBody>) -> Self {
        self.config = self.config.body(body.into());
        self
    }

    /// Serializes `value` as `application/json` (using `sonic-rs` on native targets and
    /// `serde_json` on `wasm32`; errors deferred until send).
    pub fn json<T: Serialize + ?Sized>(self, value: &T) -> Self {
        self.try_update_config(|cfg| cfg.json(value))
    }

    /// Serializes `value` as binary `postcard` (`application/x-postcard`; errors deferred until send).
    pub fn postcard<T: Serialize + ?Sized>(mut self, value: &T) -> Self {
        if self.error.is_none() {
            match RequestBody::postcard(value) {
                Ok(body) => self.config.body = body,
                Err(err) => self.error = Some(err),
            }
        }
        self
    }

    /// Serializes `value` as `application/x-www-form-urlencoded` (errors deferred until send).
    pub fn form<T: Serialize + ?Sized>(self, value: &T) -> Self {
        self.try_update_config(|cfg| cfg.form(value))
    }

    /// Encodes `(key, value)` pairs as `application/x-www-form-urlencoded`.
    pub fn form_pairs<I, K, V>(mut self, pairs: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        self.config = self.config.form_pairs(pairs);
        self
    }

    /// Sets the request body to a streaming [`MultipartForm`].
    pub fn multipart(mut self, form: MultipartForm) -> Self {
        self.config = self.config.multipart(form);
        self
    }

    /// Sets the overall per-attempt request timeout in milliseconds.
    pub fn timeout(mut self, timeout_ms: u64) -> Self {
        self.config = self.config.timeout(timeout_ms);
        self
    }

    /// Sets the TCP/TLS connect timeout in milliseconds.
    pub fn connect_timeout(mut self, timeout_ms: u64) -> Self {
        self.config = self.config.connect_timeout(timeout_ms);
        self
    }

    /// Sets the response headers timeout in milliseconds.
    pub fn headers_timeout(mut self, timeout_ms: u64) -> Self {
        self.config = self.config.headers_timeout(timeout_ms);
        self
    }

    /// Sets the response body timeout in milliseconds.
    pub fn body_timeout(mut self, timeout_ms: u64) -> Self {
        self.config = self.config.body_timeout(timeout_ms);
        self
    }

    /// Configures redirect handling mode for this request.
    pub fn redirect(mut self, mode: RedirectMode) -> Self {
        self.config = self.config.redirect(mode);
        self
    }

    /// Configures the maximum number of redirects to follow.
    pub fn max_redirects(mut self, max_redirects: usize) -> Self {
        self.config = self.config.max_redirects(max_redirects);
        self
    }

    /// Configures the maximum buffered response body size in bytes (`0` disables the limit).
    pub fn max_body_bytes(mut self, max_bytes: usize) -> Self {
        self.config = self.config.max_body_bytes(max_bytes);
        self
    }

    /// Configures the maximum SSE event/line buffer size in bytes (`0` disables the limit).
    pub fn max_sse_event_bytes(mut self, max_bytes: usize) -> Self {
        self.config = self.config.max_sse_event_bytes(max_bytes);
        self
    }

    /// Enables or disables automatic response decompression for this request.
    pub fn auto_decompress(mut self, enabled: bool) -> Self {
        self.config = self.config.auto_decompress(enabled);
        self
    }

    /// Configures the maximum allowed decompression ratio for this request.
    pub fn max_decompression_ratio(mut self, ratio: usize) -> Self {
        self.config = self.config.max_decompression_ratio(ratio);
        self
    }

    /// Sets a per-request RFC 6265 [`CookieStore`].
    pub fn cookie_store(mut self, store: Arc<dyn CookieStore>) -> Self {
        self.config = self.config.cookie_store(store);
        self
    }

    /// Overrides the proxy URL (`proxyAgent`) for this request.
    pub fn proxy_agent(mut self, proxy: impl Into<String>) -> Self {
        self.config = self.config.proxy_agent(proxy);
        self
    }

    /// Overrides the `noProxy` bypass rules for this request.
    pub fn no_proxy(mut self, entries: Vec<String>) -> Self {
        self.config = self.config.no_proxy(entries);
        self
    }

    /// Overrides the retry policy for this request.
    pub fn retry(mut self, retry: RetryConfig) -> Self {
        self.config = self.config.retry(retry);
        self
    }

    /// Attaches an [`AbortSignal`] to cancel this request or its retry backoff.
    pub fn signal(mut self, signal: AbortSignal) -> Self {
        self.config = self.config.signal(signal);
        self
    }

    /// Pins pre-resolved target socket addresses for this request.
    pub fn pinned_addrs(mut self, addrs: Vec<SocketAddr>) -> Self {
        self.config = self.config.pinned_addrs(addrs);
        self
    }

    /// Enables or disables SSRF private-IP blocking for this request.
    pub fn block_private_ips(mut self, block: bool) -> Self {
        self.config = self.config.block_private_ips(block);
        self
    }

    /// Permits loopback targets alongside [`Self::block_private_ips`].
    pub fn allow_loopback(mut self, allow: bool) -> Self {
        self.config = self.config.allow_loopback(allow);
        self
    }

    /// Selects the response decoder used by [`Self::send_decoded`].
    pub fn response_type(mut self, response_type: ResponseType) -> Self {
        self.config = self.config.response_type(response_type);
        self
    }

    /// Sets a custom status validator predicate used by [`Self::send_decoded`].
    pub fn validate_status<F>(mut self, f: F) -> Self
    where
        F: Fn(u16) -> bool + Send + Sync + 'static,
    {
        self.config = self.config.validate_status(f);
        self
    }

    /// Sends the configured HTTP request via [`Http::request`] and returns the raw [`HttpResponse`].
    ///
    /// Returns any deferred builder error immediately without sending a network request.
    pub async fn send(self) -> Result<HttpResponse, HttpError> {
        if let Some(err) = self.error {
            return Err(err);
        }
        self.client.request(&self.url, self.config).await
    }

    /// Sends the configured HTTP request and decodes the response using [`Http::decode_response`].
    ///
    /// Applies default (`status < 400`) or custom status validation and [`ResponseType`] / custom
    /// [`Http::decoder`] selection. For `HEAD` requests without an explicit [`Self::response_type`],
    /// defaults to [`ResponseType::Headers`].
    ///
    /// Returns any deferred builder error immediately without sending a network request.
    pub async fn send_decoded(mut self) -> Result<DecodedValue, HttpError> {
        if let Some(err) = self.error {
            return Err(err);
        }
        let is_head = self
            .config
            .method
            .as_deref()
            .is_some_and(|m| m.eq_ignore_ascii_case("HEAD"));
        let validate_status = self.config.validate_status.take();
        let response_type = self
            .config
            .response_type
            .take()
            .or_else(|| is_head.then_some(ResponseType::Headers));
        let resp = self.client.request(&self.url, self.config).await?;
        self.client
            .decode_response(resp, validate_status, response_type)
            .await
    }
}
