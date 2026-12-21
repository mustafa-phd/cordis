//! Typed `postcard` client for the `server` host service.

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

#[cfg(feature = "runtime")]
use super::SERVICE_SERVER;
#[cfg(feature = "runtime")]
use crate::codec::GuestError;
#[cfg(feature = "runtime")]
use crate::runtime::call_service;

/// Request to register an HTTP route routed to a guest event name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterRouteRequest {
    /// HTTP method (e.g. `"GET"`, `"POST"`).
    pub method: String,
    /// Route path (e.g. `"/api/v1/hello"`).
    pub path: String,
    /// Event name delivered to `lifecycle.on-event` when the route matches.
    pub event_name: String,
}

/// Response returned after registering an HTTP route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisterRouteResponse {
    /// Host-assigned route ID.
    pub route_id: u64,
}

/// Request to unregister a previously registered HTTP route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnregisterRouteRequest {
    /// Route ID returned by [`register_route`].
    pub route_id: u64,
}

/// Response returned after unregistering a route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnregisterRouteResponse {
    /// `true` if the route existed and was removed.
    pub removed: bool,
}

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
    pub params: alloc::collections::BTreeMap<String, String>,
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
            headers: alloc::vec![(
                "content-type".to_string(),
                POSTCARD_CONTENT_TYPE.to_string(),
            )],
            body,
        }
    }

    /// Constructs a `200 OK` response carrying a `postcard`-encoded value.
    pub fn ok_postcard<T: Serialize + ?Sized>(value: &T) -> Result<Self, postcard::Error> {
        Ok(Self {
            status: 200,
            status_text: String::new(),
            headers: alloc::vec![(
                "content-type".to_string(),
                POSTCARD_CONTENT_TYPE.to_string(),
            )],
            body: postcard::to_allocvec(value)?,
        })
    }

    /// Creates a `200 OK` UTF-8 text response envelope.
    pub fn text(body: impl Into<String>) -> Self {
        Self {
            status: 200,
            status_text: String::new(),
            headers: alloc::vec![(
                "content-type".to_string(),
                "text/plain;charset=UTF-8".to_string(),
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

/// Backwards-compatible alias for [`HttpRequestEnvelope`].
pub type ServerRequest = HttpRequestEnvelope;

/// Backwards-compatible alias for [`HttpResponseEnvelope`].
pub type ServerResponse = HttpResponseEnvelope;

#[cfg(feature = "runtime")]
#[derive(Serialize)]
struct RegisterRouteRequestRef<'a> {
    method: &'a str,
    path: &'a str,
    event_name: &'a str,
}

/// Registers an HTTP route on the host `server` service.
#[cfg(feature = "runtime")]
pub fn register_route(method: &str, path: &str, event_name: &str) -> Result<u64, GuestError> {
    let resp: RegisterRouteResponse = call_service(
        SERVICE_SERVER,
        "register_route",
        &RegisterRouteRequestRef {
            method,
            path,
            event_name,
        },
    )?;
    Ok(resp.route_id)
}

/// Unregisters a previously registered HTTP route by ID.
#[cfg(feature = "runtime")]
pub fn unregister_route(route_id: u64) -> Result<bool, GuestError> {
    let resp: UnregisterRouteResponse = call_service(
        SERVICE_SERVER,
        "unregister_route",
        &UnregisterRouteRequest { route_id },
    )?;
    Ok(resp.removed)
}

#[cfg(all(test, feature = "runtime"))]
mod tests {
    use super::*;
    use crate::codec::encode;

    #[test]
    fn borrowed_server_requests_match_owned_postcard_bytes() {
        assert_eq!(
            encode(&RegisterRouteRequest {
                method: "POST".to_string(),
                path: "/api/v1/items".to_string(),
                event_name: "route:items:create".to_string(),
            })
            .unwrap(),
            encode(&RegisterRouteRequestRef {
                method: "POST",
                path: "/api/v1/items",
                event_name: "route:items:create",
            })
            .unwrap(),
        );
    }
}
