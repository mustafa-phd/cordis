//! In-memory HTTP request/response types for socketless [`crate::Server::inject`] testing.

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::body::Headers;
use crate::protocol::POSTCARD_CONTENT_TYPE;

/// In-memory HTTP request dispatched directly through [`crate::Server::inject`] without TCP sockets.
#[derive(Debug, Clone)]
pub struct InjectRequest {
    method: String,
    url: String,
    headers: Headers,
    body: Option<Vec<u8>>,
}

impl InjectRequest {
    /// Creates a new [`InjectRequest`] with the given HTTP method and path/URL (including optional query string).
    pub fn new(method: impl Into<String>, url: impl Into<String>) -> Self {
        let mut url = url.into();
        if !url.starts_with('/') {
            url.insert(0, '/');
        }
        Self {
            method: method.into().to_ascii_uppercase(),
            url,
            headers: Headers::new(),
            body: None,
        }
    }

    /// Creates a `GET` [`InjectRequest`] for `url`.
    pub fn get(url: impl Into<String>) -> Self {
        Self::new("GET", url)
    }

    /// Creates a `POST` [`InjectRequest`] for `url`.
    pub fn post(url: impl Into<String>) -> Self {
        Self::new("POST", url)
    }

    /// Creates a `PUT` [`InjectRequest`] for `url`.
    pub fn put(url: impl Into<String>) -> Self {
        Self::new("PUT", url)
    }

    /// Creates a `PATCH` [`InjectRequest`] for `url`.
    pub fn patch(url: impl Into<String>) -> Self {
        Self::new("PATCH", url)
    }

    /// Creates a `DELETE` [`InjectRequest`] for `url`.
    pub fn delete(url: impl Into<String>) -> Self {
        Self::new("DELETE", url)
    }

    /// Creates a `HEAD` [`InjectRequest`] for `url`.
    pub fn head(url: impl Into<String>) -> Self {
        Self::new("HEAD", url)
    }

    /// Creates an `OPTIONS` [`InjectRequest`] for `url`.
    pub fn options(url: impl Into<String>) -> Self {
        Self::new("OPTIONS", url)
    }

    /// Overrides the HTTP method (uppercased).
    pub fn method(mut self, method: impl Into<String>) -> Self {
        self.method = method.into().to_ascii_uppercase();
        self
    }

    /// Appends a request header.
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.append(name, value);
        self
    }

    /// Sets the raw request body bytes.
    pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = Some(body.into());
        self
    }

    /// Serializes `value` as JSON and sets `content-type: application/json` if unset.
    pub fn json<T: Serialize>(mut self, value: &T) -> Result<Self, String> {
        let bytes = crate::http_util::to_json_vec(value)?;
        if !self.headers.has("content-type") {
            self.headers.set("content-type", "application/json");
        }
        self.body = Some(bytes);
        Ok(self)
    }

    /// Serializes `value` as binary `postcard` and sets `content-type: application/x-postcard` if unset.
    pub fn postcard<T: Serialize>(mut self, value: &T) -> Result<Self, postcard::Error> {
        let bytes = cordis_core::encode_postcard(value)?;
        if !self.headers.has("content-type") {
            self.headers.set("content-type", POSTCARD_CONTENT_TYPE);
        }
        self.body = Some(bytes);
        Ok(self)
    }

    /// Returns the uppercase HTTP method.
    pub fn method_str(&self) -> &str {
        &self.method
    }

    /// Returns the request URL (path + optional query string).
    pub fn url(&self) -> &str {
        &self.url
    }

    /// Returns a reference to the request headers.
    pub fn headers(&self) -> &Headers {
        &self.headers
    }

    /// Consumes this request into `(method, url, headers, body)`.
    pub(crate) fn into_parts(self) -> (String, String, Headers, Option<Vec<u8>>) {
        (self.method, self.url, self.headers, self.body)
    }
}

/// Finalized HTTP response returned by [`crate::Server::inject`].
#[derive(Debug, Clone)]
pub struct InjectResponse {
    status: u16,
    status_text: String,
    headers: Headers,
    body: Vec<u8>,
}

impl InjectResponse {
    pub(crate) fn new(status: u16, status_text: String, headers: Headers, body: Vec<u8>) -> Self {
        Self {
            status,
            status_text,
            headers,
            body,
        }
    }

    /// Returns the HTTP status code.
    pub fn status(&self) -> u16 {
        self.status
    }

    /// Returns the HTTP status reason phrase.
    pub fn status_text(&self) -> &str {
        &self.status_text
    }

    /// Returns all response headers.
    pub fn headers(&self) -> &Headers {
        &self.headers
    }

    /// Returns a case-insensitive response header value (joining multi-value headers with `", "`).
    pub fn header(&self, name: &str) -> Option<String> {
        self.headers.get(name)
    }

    /// Returns the raw response body bytes.
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// Decodes the response body as UTF-8 text (lossy).
    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// Deserializes the response body from binary `postcard` format.
    pub fn postcard<T: DeserializeOwned>(&self) -> Result<T, postcard::Error> {
        cordis_core::decode_postcard(&self.body)
    }
}
