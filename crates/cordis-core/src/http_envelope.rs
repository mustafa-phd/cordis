//! Canonical `postcard`-serialized HTTP request and response envelopes shared
//! across `cordis-core`, `cordis-server`, `cordis-wasm-host`, and `wasm32-unknown-unknown` targets.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Canonical MIME content type for `postcard`-encoded binary envelopes.
pub const POSTCARD_CONTENT_TYPE: &str = "application/x-postcard";

/// Canonical `postcard`-encoded HTTP request envelope exchanged between
/// `cordis-server` and sandboxed WASM plugin route handlers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRequestEnvelope {
    /// HTTP method (e.g. `"GET"`, `"POST"`).
    pub method: String,
    /// Full request target URL (path + optional `?query`).
    pub url: String,
    /// Request path (e.g. `"/api/v1/echo"`).
    pub path: String,
    /// Parsed query string `(key, value)` pairs.
    pub query: Vec<(String, String)>,
    /// Request headers as `(name, value)` pairs.
    pub headers: Vec<(String, String)>,
    /// Named route parameters extracted by the router.
    pub params: BTreeMap<String, String>,
    /// Raw or `postcard`-encoded request body bytes.
    pub body: Vec<u8>,
}

impl HttpRequestEnvelope {
    /// Serializes this request envelope to binary `postcard` bytes.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    /// Deserializes an [`HttpRequestEnvelope`] from binary `postcard` bytes,
    /// rejecting any trailing unconsumed bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        let (value, trailing) = postcard::take_from_bytes(bytes)?;
        if !trailing.is_empty() {
            return Err(postcard::Error::DeserializeBadEncoding);
        }
        Ok(value)
    }
}

/// Canonical `postcard`-encoded HTTP response envelope returned by sandboxed
/// WASM plugin route handlers to `cordis-server`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpResponseEnvelope {
    /// HTTP status code (e.g. `200`, `404`, `500`).
    pub status: u16,
    /// Optional HTTP reason phrase (empty string uses the default reason phrase).
    pub status_text: String,
    /// Response headers as `(name, value)` pairs.
    pub headers: Vec<(String, String)>,
    /// Raw or `postcard`-encoded response body bytes.
    pub body: Vec<u8>,
}

impl HttpResponseEnvelope {
    /// Constructs a response with an explicit status code, `application/x-postcard`
    /// content type, and raw body bytes.
    pub fn new(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            status_text: String::new(),
            headers: vec![("content-type".to_owned(), POSTCARD_CONTENT_TYPE.to_owned())],
            body,
        }
    }

    /// Constructs a `200 OK` response carrying a `postcard`-encoded value.
    pub fn ok_postcard<T: Serialize + ?Sized>(value: &T) -> Result<Self, postcard::Error> {
        Ok(Self {
            status: 200,
            status_text: String::new(),
            headers: vec![("content-type".to_owned(), POSTCARD_CONTENT_TYPE.to_owned())],
            body: postcard::to_allocvec(value)?,
        })
    }

    /// Creates a `200 OK` UTF-8 text response envelope.
    pub fn text(body: impl Into<String>) -> Self {
        Self {
            status: 200,
            status_text: String::new(),
            headers: vec![(
                "content-type".to_owned(),
                "text/plain;charset=UTF-8".to_owned(),
            )],
            body: body.into().into_bytes(),
        }
    }

    /// Creates a response envelope with the given status and raw body bytes (without default headers).
    pub fn with_status(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            status_text: String::new(),
            headers: Vec::new(),
            body,
        }
    }

    /// Sets the HTTP status reason phrase on this response envelope.
    pub fn with_status_text(mut self, status_text: impl Into<String>) -> Self {
        self.status_text = status_text.into();
        self
    }

    /// Serializes this response envelope to binary `postcard` bytes.
    pub fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
        postcard::to_allocvec(self)
    }

    /// Deserializes an [`HttpResponseEnvelope`] from binary `postcard` bytes,
    /// rejecting any trailing unconsumed bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
        let (value, trailing) = postcard::take_from_bytes(bytes)?;
        if !trailing.is_empty() {
            return Err(postcard::Error::DeserializeBadEncoding);
        }
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_envelope_postcard_round_trip_and_rejects_trailing_bytes() {
        let req = HttpRequestEnvelope {
            method: "POST".to_owned(),
            url: "/users/42?role=admin&active=1".to_owned(),
            path: "/users/42".to_owned(),
            query: vec![
                ("role".to_owned(), "admin".to_owned()),
                ("active".to_owned(), "1".to_owned()),
            ],
            headers: vec![("content-type".to_owned(), POSTCARD_CONTENT_TYPE.to_owned())],
            params: BTreeMap::from([("id".to_owned(), "42".to_owned())]),
            body: b"payload".to_vec(),
        };

        let bytes = req.to_postcard().unwrap();
        assert_eq!(HttpRequestEnvelope::from_postcard(&bytes).unwrap(), req);

        let mut with_trailing = bytes;
        with_trailing.push(0xFF);
        assert_eq!(
            HttpRequestEnvelope::from_postcard(&with_trailing),
            Err(postcard::Error::DeserializeBadEncoding)
        );
    }

    #[test]
    fn response_envelope_postcard_round_trip_and_constructors() {
        let res = HttpResponseEnvelope::ok_postcard(&42u32)
            .unwrap()
            .with_status_text("Custom OK");
        assert_eq!(res.status, 200);
        assert_eq!(res.status_text, "Custom OK");
        assert_eq!(
            res.headers,
            vec![("content-type".to_owned(), POSTCARD_CONTENT_TYPE.to_owned())]
        );

        let bytes = res.to_postcard().unwrap();
        assert_eq!(HttpResponseEnvelope::from_postcard(&bytes).unwrap(), res);

        let mut with_trailing = bytes;
        with_trailing.push(0x01);
        assert_eq!(
            HttpResponseEnvelope::from_postcard(&with_trailing),
            Err(postcard::Error::DeserializeBadEncoding)
        );

        let text = HttpResponseEnvelope::text("hello");
        assert_eq!(text.status, 200);
        assert_eq!(text.body, b"hello");

        let raw = HttpResponseEnvelope::with_status(204, Vec::new());
        assert_eq!(raw.status, 204);
        assert!(raw.headers.is_empty());
    }
}
