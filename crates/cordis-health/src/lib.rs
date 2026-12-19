use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

/// Structured health payload serialized via `serde` across the JS<->WASM boundary
/// (`serde-wasm-bindgen`) and as compact binary bytes (`postcard`), avoiding JSON strings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthStatus {
    pub status: String,
    pub version: String,
}

/// Builds the current [`HealthStatus`] payload.
pub fn current_health_status() -> HealthStatus {
    HealthStatus {
        status: health_check(),
        version: version(),
    }
}

/// Encodes a [`HealthStatus`] using the workspace binary `postcard` wire format.
pub fn encode_health_status(status: &HealthStatus) -> Result<Vec<u8>, postcard::Error> {
    postcard::to_allocvec(status)
}

/// Decodes a [`HealthStatus`] from `postcard` binary bytes.
pub fn decode_health_status(bytes: &[u8]) -> Result<HealthStatus, postcard::Error> {
    postcard::from_bytes(bytes)
}

/// Returns `"ok"` to verify that the Cordis WebAssembly pipeline is healthy.
#[wasm_bindgen]
pub fn health_check() -> String {
    "ok".to_string()
}

/// Returns the crate version string.
#[wasm_bindgen]
pub fn version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// Returns a structured JS health object via `serde-wasm-bindgen` (no JSON stringification).
#[wasm_bindgen]
pub fn health_status() -> Result<JsValue, JsValue> {
    serde_wasm_bindgen::to_value(&current_health_status())
        .map_err(|err| JsValue::from_str(&err.to_string()))
}

/// Returns the current [`HealthStatus`] encoded as compact `postcard` binary bytes.
#[wasm_bindgen]
pub fn health_status_bytes() -> Result<Vec<u8>, JsValue> {
    encode_health_status(&current_health_status())
        .map_err(|err| JsValue::from_str(&err.to_string()))
}

/// Decodes `postcard` binary bytes into a structured JS health object via `serde-wasm-bindgen`.
#[wasm_bindgen]
pub fn decode_health_status_bytes(bytes: &[u8]) -> Result<JsValue, JsValue> {
    let status = decode_health_status(bytes).map_err(|err| JsValue::from_str(&err.to_string()))?;
    serde_wasm_bindgen::to_value(&status).map_err(|err| JsValue::from_str(&err.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_check_returns_ok() {
        assert_eq!(health_check(), "ok");
    }

    #[test]
    fn version_is_non_empty() {
        assert_eq!(version(), env!("CARGO_PKG_VERSION"));
        assert!(!version().is_empty());
    }

    #[test]
    fn health_status_round_trips_via_postcard() {
        let expected = current_health_status();
        assert_eq!(expected.status, "ok");
        assert_eq!(expected.version, env!("CARGO_PKG_VERSION"));

        let bytes = encode_health_status(&expected).expect("postcard encode should succeed");
        assert!(!bytes.is_empty());

        let decoded = decode_health_status(&bytes).expect("postcard decode should succeed");
        assert_eq!(decoded, expected);
    }

    #[test]
    fn decode_health_status_rejects_truncated_bytes() {
        let err = decode_health_status(&[]).expect_err("empty bytes should fail to decode");
        assert!(!err.to_string().is_empty());
    }
}
