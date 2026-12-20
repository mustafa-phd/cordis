use crate::error::WasmHostError;
use serde::{de::DeserializeOwned, Deserialize, Serialize};

/// Canonical MIME content type for `postcard`-encoded binary envelopes.
pub const POSTCARD_CONTENT_TYPE: &str = "application/x-postcard";

/// Encodes any `Serialize` value into a `postcard` binary frame.
pub fn encode_postcard<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, WasmHostError> {
    postcard::to_allocvec(value).map_err(WasmHostError::from)
}

/// Decodes a `postcard` binary frame into a typed `DeserializeOwned` value,
/// rejecting any trailing unconsumed bytes.
pub fn decode_postcard<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, WasmHostError> {
    let (value, trailing) = postcard::take_from_bytes(bytes).map_err(WasmHostError::from)?;
    if !trailing.is_empty() {
        return Err(WasmHostError::Postcard(
            postcard::Error::DeserializeBadEncoding,
        ));
    }
    Ok(value)
}

/// Configuration payload passed to a WASM plugin component via
/// [`cordis_core::ComponentRegistry::use_component_with`].
///
/// Always stores pre-encoded `postcard` binary bytes — zero JSON on the plugin boundary.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmPluginConfig {
    bytes: Vec<u8>,
}

impl WasmPluginConfig {
    /// Creates an empty configuration payload.
    pub fn empty() -> Self {
        Self { bytes: Vec::new() }
    }

    /// Wraps raw `postcard`-encoded configuration bytes.
    pub fn from_raw(bytes: Vec<u8>) -> Self {
        Self { bytes }
    }

    /// Serializes a typed configuration struct into a `postcard` payload.
    pub fn from_value<T: Serialize + ?Sized>(value: &T) -> Result<Self, WasmHostError> {
        Ok(Self {
            bytes: encode_postcard(value)?,
        })
    }

    /// Returns the raw `postcard`-encoded bytes.
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Consumes the config and returns the raw `postcard`-encoded bytes.
    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    /// Decodes the stored `postcard` bytes into a typed value.
    pub fn decode<T: DeserializeOwned>(&self) -> Result<T, WasmHostError> {
        decode_postcard(&self.bytes)
    }
}

/// Binary event envelope dispatched across the WASM plugin boundary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WasmEventEnvelope {
    /// Logical event name.
    pub event_name: String,
    /// `postcard`-encoded binary payload.
    pub payload: Vec<u8>,
    /// Number of host/guest hops this event has already traversed.
    #[serde(default)]
    pub hops: u8,
}

/// Binary HTTP request envelope exchanged between `ntex` and WASM route handlers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpRequestEnvelope {
    /// HTTP method (e.g. `"GET"`, `"POST"`).
    pub method: String,
    /// Request path (e.g. `"/api/v1/echo"`).
    pub path: String,
    /// Request query string, if any.
    pub query: String,
    /// Request headers as `(name, value)` pairs.
    pub headers: Vec<(String, String)>,
    /// Raw or `postcard`-encoded request body bytes.
    pub body: Vec<u8>,
}

/// Binary HTTP response envelope returned by WASM route handlers to `ntex`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpResponseEnvelope {
    /// HTTP status code (e.g. `200`, `404`, `500`).
    pub status: u16,
    /// Response headers as `(name, value)` pairs.
    pub headers: Vec<(String, String)>,
    /// Raw or `postcard`-encoded response body bytes.
    pub body: Vec<u8>,
}

impl HttpResponseEnvelope {
    /// Constructs a `200 OK` response carrying a `postcard`-encoded value.
    pub fn ok_postcard<T: Serialize + ?Sized>(value: &T) -> Result<Self, WasmHostError> {
        Ok(Self {
            status: 200,
            headers: vec![("content-type".to_owned(), POSTCARD_CONTENT_TYPE.to_owned())],
            body: encode_postcard(value)?,
        })
    }

    /// Constructs a response with an explicit status code and raw body bytes.
    pub fn new(status: u16, body: Vec<u8>) -> Self {
        Self {
            status,
            headers: vec![("content-type".to_owned(), POSTCARD_CONTENT_TYPE.to_owned())],
            body,
        }
    }
}

/// Sanitized binary HTTP error envelope returned in HTTP 500 responses when a
/// WASM route handler fails.
///
/// Never carries raw Wasmtime backtraces, internal host paths, or unredacted guest trap strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HttpErrorEnvelope {
    /// Machine-readable error code (e.g. `"wasm_plugin_error"`).
    pub code: String,
    /// Safe plain-language message suitable for external HTTP callers.
    pub message: String,
    /// Correlation ID matching the host-side error callback report.
    pub correlation_id: String,
}

impl HttpErrorEnvelope {
    /// Constructs a sanitized internal server error envelope with the given correlation ID.
    pub fn internal_error(correlation_id: impl Into<String>) -> Self {
        Self {
            code: "wasm_plugin_error".to_owned(),
            message: "internal plugin error".to_owned(),
            correlation_id: correlation_id.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_postcard_accepts_exact_and_unit_payloads_and_rejects_trailing_bytes() {
        let encoded = encode_postcard(&42u32).unwrap();
        assert_eq!(decode_postcard::<u32>(&encoded).unwrap(), 42);

        let mut with_trailing = encoded.clone();
        with_trailing.push(0x99);
        assert!(
            matches!(
                decode_postcard::<u32>(&with_trailing),
                Err(WasmHostError::Postcard(
                    postcard::Error::DeserializeBadEncoding
                ))
            ),
            "expected trailing bytes to be rejected"
        );

        // Empty payload decodes unit `()` cleanly with zero remaining bytes.
        let unit_bytes = encode_postcard(&()).unwrap();
        assert!(unit_bytes.is_empty());
        decode_postcard::<()>(&unit_bytes).unwrap();
        assert!(
            decode_postcard::<()>(&[0x01]).is_err(),
            "expected trailing byte after unit payload to be rejected"
        );
    }
}
