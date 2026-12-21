//! Typed `postcard` client for the `http` host service.

use alloc::string::String;
#[cfg(feature = "runtime")]
use alloc::string::ToString;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

#[cfg(feature = "runtime")]
use super::SERVICE_HTTP;
#[cfg(feature = "runtime")]
use crate::codec::GuestError;
#[cfg(feature = "runtime")]
use crate::runtime::call_service;

/// Outbound HTTP request envelope sent over `cordis:plugin/service` (`http::request`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRequest {
    /// HTTP method (e.g. `"GET"`, `"POST"`).
    pub method: String,
    /// Target URL.
    pub url: String,
    /// Request headers as `(name, value)` pairs.
    pub headers: Vec<(String, String)>,
    /// Raw request body bytes.
    pub body: Vec<u8>,
    /// Optional request timeout in milliseconds.
    pub timeout_ms: Option<u64>,
}

/// Outbound HTTP response envelope returned by `http::request`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpResponse {
    /// HTTP status code.
    pub status: u16,
    /// Response headers as `(name, value)` pairs.
    pub headers: Vec<(String, String)>,
    /// Raw response body bytes.
    pub body: Vec<u8>,
}

/// Sends an outbound HTTP request through the host `http` RPC bridge.
#[cfg(feature = "runtime")]
pub fn request(req: &HttpRequest) -> Result<HttpResponse, GuestError> {
    call_service(SERVICE_HTTP, "request", req)
}

/// Convenience helper for sending an HTTP `GET` request.
#[cfg(feature = "runtime")]
pub fn get(url: &str) -> Result<HttpResponse, GuestError> {
    request(&HttpRequest {
        method: "GET".to_string(),
        url: url.to_string(),
        headers: Vec::new(),
        body: Vec::new(),
        timeout_ms: None,
    })
}

/// Convenience helper for sending an HTTP `POST` request with raw body bytes.
#[cfg(feature = "runtime")]
pub fn post(url: &str, body: Vec<u8>) -> Result<HttpResponse, GuestError> {
    request(&HttpRequest {
        method: "POST".to_string(),
        url: url.to_string(),
        headers: Vec::new(),
        body,
        timeout_ms: None,
    })
}
