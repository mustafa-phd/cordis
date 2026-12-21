//! Typed `postcard` client for the `http` host service.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::str::Utf8Error;
use serde::{Deserialize, Serialize, de::DeserializeOwned};

#[cfg(feature = "runtime")]
use super::SERVICE_HTTP;
use super::server::POSTCARD_CONTENT_TYPE;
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

impl HttpRequest {
    /// Creates an outbound HTTP request with the given `method` and `url`.
    pub fn new(method: impl Into<String>, url: impl Into<String>) -> Self {
        Self {
            method: method.into(),
            url: url.into(),
            headers: Vec::new(),
            body: Vec::new(),
            timeout_ms: None,
        }
    }

    /// Creates an outbound HTTP `GET` request.
    pub fn get(url: impl Into<String>) -> Self {
        Self::new("GET", url)
    }

    /// Creates an outbound HTTP `POST` request.
    pub fn post(url: impl Into<String>) -> Self {
        Self::new("POST", url)
    }

    /// Creates an outbound HTTP `PUT` request.
    pub fn put(url: impl Into<String>) -> Self {
        Self::new("PUT", url)
    }

    /// Creates an outbound HTTP `PATCH` request.
    pub fn patch(url: impl Into<String>) -> Self {
        Self::new("PATCH", url)
    }

    /// Creates an outbound HTTP `DELETE` request.
    pub fn delete(url: impl Into<String>) -> Self {
        Self::new("DELETE", url)
    }

    /// Creates an outbound HTTP `HEAD` request.
    pub fn head(url: impl Into<String>) -> Self {
        Self::new("HEAD", url)
    }

    /// Appends a single `(name, value)` header pair to this request.
    pub fn header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.push((name.into(), value.into()));
        self
    }

    /// Appends multiple `(name, value)` header pairs to this request.
    pub fn headers<I, K, V>(mut self, headers: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<String>,
    {
        self.headers
            .extend(headers.into_iter().map(|(k, v)| (k.into(), v.into())));
        self
    }

    /// Sets the raw request body bytes.
    pub fn body(mut self, body: impl Into<Vec<u8>>) -> Self {
        self.body = body.into();
        self
    }

    /// Sets the request body from a UTF-8 string.
    pub fn body_text(mut self, body: impl Into<String>) -> Self {
        self.body = body.into().into_bytes();
        self
    }

    /// Encodes `value` with bounded `postcard` framing as the request body and sets
    /// `content-type: application/x-postcard` if no `content-type` header is already present.
    pub fn body_postcard<T: Serialize + ?Sized>(mut self, value: &T) -> Result<Self, GuestError> {
        self.body = crate::codec::encode(value)?;
        if !self
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("content-type"))
        {
            self.headers.push((
                "content-type".to_string(),
                POSTCARD_CONTENT_TYPE.to_string(),
            ));
        }
        Ok(self)
    }

    /// Sets the request timeout in milliseconds.
    pub fn timeout_ms(mut self, timeout_ms: u64) -> Self {
        self.timeout_ms = Some(timeout_ms);
        self
    }

    /// Sends this request through the host `http` RPC bridge.
    #[cfg(feature = "runtime")]
    pub fn send(&self) -> Result<HttpResponse, GuestError> {
        request(self)
    }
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

impl HttpResponse {
    /// Returns `true` if the HTTP status code is in the `2xx` success range (`200..300`).
    pub const fn is_success(&self) -> bool {
        self.status >= 200 && self.status < 300
    }

    /// Returns `true` if the HTTP status code is in the `4xx` client error range (`400..500`).
    pub const fn is_client_error(&self) -> bool {
        self.status >= 400 && self.status < 500
    }

    /// Returns `true` if the HTTP status code is in the `5xx` server error range (`500..600`).
    pub const fn is_server_error(&self) -> bool {
        self.status >= 500 && self.status < 600
    }

    /// Looks up the first response header matching `name` using ASCII case-insensitive comparison.
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Decodes the response body bytes as a UTF-8 string slice without allocating.
    pub fn text(&self) -> Result<&str, Utf8Error> {
        core::str::from_utf8(&self.body)
    }

    /// Decodes the response body as a bounded `postcard` binary value, rejecting trailing bytes.
    pub fn postcard<T: DeserializeOwned>(&self) -> Result<T, GuestError> {
        crate::codec::decode(&self.body)
    }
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

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct SamplePayload {
        id: u32,
        name: String,
    }

    #[test]
    fn http_request_builders_construct_and_chain() {
        assert_eq!(
            HttpRequest::new("OPTIONS", "https://a.test").method,
            "OPTIONS"
        );
        assert_eq!(HttpRequest::get("https://a.test").method, "GET");
        assert_eq!(HttpRequest::post("https://a.test").method, "POST");
        assert_eq!(HttpRequest::put("https://a.test").method, "PUT");
        assert_eq!(HttpRequest::patch("https://a.test").method, "PATCH");
        assert_eq!(HttpRequest::delete("https://a.test").method, "DELETE");
        assert_eq!(HttpRequest::head("https://a.test").method, "HEAD");

        let req = HttpRequest::post("https://api.example.com/items")
            .header("authorization", "Bearer secret")
            .headers([("x-trace-id", "abc"), ("accept", "application/x-postcard")])
            .body_text("hello world")
            .timeout_ms(3000);

        assert_eq!(req.method, "POST");
        assert_eq!(req.url, "https://api.example.com/items");
        assert_eq!(
            req.headers,
            vec![
                ("authorization".to_string(), "Bearer secret".to_string()),
                ("x-trace-id".to_string(), "abc".to_string()),
                ("accept".to_string(), "application/x-postcard".to_string()),
            ]
        );
        assert_eq!(req.body, b"hello world");
        assert_eq!(req.timeout_ms, Some(3000));

        let raw_req = HttpRequest::put("https://api.example.com/raw").body(vec![1u8, 2, 3]);
        assert_eq!(raw_req.body, vec![1, 2, 3]);
    }

    #[test]
    fn http_request_body_postcard_encodes_and_respects_existing_content_type() {
        let payload = SamplePayload {
            id: 7,
            name: "cordis".to_string(),
        };
        let req = HttpRequest::post("https://api.example.com/rpc")
            .body_postcard(&payload)
            .unwrap();
        assert_eq!(req.body, crate::codec::encode(&payload).unwrap());
        assert_eq!(
            req.headers,
            vec![(
                "content-type".to_string(),
                POSTCARD_CONTENT_TYPE.to_string(),
            )]
        );

        // Pre-existing Content-Type header (case-insensitive) is preserved without duplication.
        let custom = HttpRequest::post("https://api.example.com/rpc")
            .header("Content-Type", "application/octet-stream")
            .body_postcard(&payload)
            .unwrap();
        assert_eq!(
            custom.headers,
            vec![(
                "Content-Type".to_string(),
                "application/octet-stream".to_string(),
            )]
        );
    }

    #[test]
    fn http_response_status_header_text_and_postcard_helpers() {
        let payload = SamplePayload {
            id: 42,
            name: "ok".to_string(),
        };
        let encoded = crate::codec::encode(&payload).unwrap();

        let ok_resp = HttpResponse {
            status: 201,
            headers: vec![
                (
                    "Content-Type".to_string(),
                    POSTCARD_CONTENT_TYPE.to_string(),
                ),
                ("X-Request-Id".to_string(), "req-1".to_string()),
            ],
            body: encoded.clone(),
        };
        assert!(ok_resp.is_success());
        assert!(!ok_resp.is_client_error());
        assert!(!ok_resp.is_server_error());
        assert_eq!(ok_resp.header("content-type"), Some(POSTCARD_CONTENT_TYPE));
        assert_eq!(ok_resp.header("CONTENT-TYPE"), Some(POSTCARD_CONTENT_TYPE));
        assert_eq!(ok_resp.header("x-request-id"), Some("req-1"));
        assert_eq!(ok_resp.header("x-missing"), None);
        assert_eq!(ok_resp.postcard::<SamplePayload>().unwrap(), payload);

        let text_resp = HttpResponse {
            status: 404,
            headers: Vec::new(),
            body: b"not found".to_vec(),
        };
        assert!(!text_resp.is_success());
        assert!(text_resp.is_client_error());
        assert!(!text_resp.is_server_error());
        assert_eq!(text_resp.text().unwrap(), "not found");

        let invalid_utf8 = HttpResponse {
            status: 503,
            headers: Vec::new(),
            body: vec![0xFF, 0xFE],
        };
        assert!(!invalid_utf8.is_success());
        assert!(!invalid_utf8.is_client_error());
        assert!(invalid_utf8.is_server_error());
        assert!(invalid_utf8.text().is_err());

        // Trailing bytes are rejected by bounded postcard decoding.
        let mut with_trailing = encoded;
        with_trailing.push(0x99);
        let trailing_resp = HttpResponse {
            status: 200,
            headers: Vec::new(),
            body: with_trailing,
        };
        assert!(matches!(
            trailing_resp.postcard::<SamplePayload>(),
            Err(GuestError::TrailingBytes { remaining: 1 })
        ));
    }

    #[cfg(all(feature = "runtime", not(target_arch = "wasm32")))]
    #[test]
    fn http_request_send_round_trips_through_test_harness() {
        let harness = crate::testing::TestHarness::new();
        let outgoing = SamplePayload {
            id: 9,
            name: "ping".to_string(),
        };

        harness.mock_service_typed::<HttpRequest, HttpResponse, _>(
            SERVICE_HTTP,
            "request",
            |req| {
                assert_eq!(req.method, "POST");
                assert_eq!(req.url, "https://api.example.com/echo");
                assert_eq!(req.timeout_ms, Some(1500));
                assert!(
                    req.headers
                        .iter()
                        .any(|(k, v)| k == "authorization" && v == "Bearer tok")
                );
                let decoded: SamplePayload = crate::codec::decode(&req.body).unwrap();
                Ok(HttpResponse {
                    status: 200,
                    headers: vec![(
                        "Content-Type".to_string(),
                        POSTCARD_CONTENT_TYPE.to_string(),
                    )],
                    body: crate::codec::encode(&SamplePayload {
                        id: decoded.id + 1,
                        name: "pong".to_string(),
                    })
                    .unwrap(),
                })
            },
        );

        let resp = HttpRequest::post("https://api.example.com/echo")
            .header("authorization", "Bearer tok")
            .body_postcard(&outgoing)
            .unwrap()
            .timeout_ms(1500)
            .send()
            .unwrap();

        assert!(resp.is_success());
        assert_eq!(resp.header("content-type"), Some(POSTCARD_CONTENT_TYPE));
        assert_eq!(
            resp.postcard::<SamplePayload>().unwrap(),
            SamplePayload {
                id: 10,
                name: "pong".to_string(),
            }
        );
    }
}
