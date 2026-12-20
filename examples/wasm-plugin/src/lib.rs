#![forbid(unsafe_code)]

//! Minimal WASM-only Cordis plugin example using `serde`, `postcard`, `wasm-bindgen`,
//! and `serde-wasm-bindgen` with zero JSON wire serialization and zero `regex`.

use serde::{Deserialize, Serialize};

/// Typed plugin request payload exchanged over binary `postcard` or `serde-wasm-bindgen`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginRequest {
    pub name: String,
    pub count: u32,
}

/// Typed plugin response payload returned over binary `postcard` or `serde-wasm-bindgen`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PluginResponse {
    pub greeting: String,
    pub count: u32,
    pub plugin: String,
}

/// Pure Rust request handler runnable on both native and `wasm32-unknown-unknown` targets.
pub fn handle_request(req: &PluginRequest) -> PluginResponse {
    let target = req.name.trim();
    let name = if target.is_empty() { "world" } else { target };
    PluginResponse {
        greeting: format!("Hello, {name}!"),
        count: req.count.saturating_add(1),
        plugin: "cordis-example-wasm-plugin".to_string(),
    }
}

/// Binary `postcard` round-trip handler (zero JSON wire strings).
pub fn handle_request_bytes(input: &[u8]) -> Result<Vec<u8>, postcard::Error> {
    let req: PluginRequest = postcard::from_bytes(input)?;
    let res = handle_request(&req);
    postcard::to_allocvec(&res)
}

#[cfg(target_arch = "wasm32")]
mod wasm {
    use serde::Serialize;
    use wasm_bindgen::prelude::*;

    use crate::{handle_request, handle_request_bytes, PluginRequest, PluginResponse};

    fn js_type_error(op: &str, err: impl std::fmt::Display) -> JsValue {
        js_sys::TypeError::new(&format!("{op}: {err}")).into()
    }

    fn js_error(op: &str, err: impl std::fmt::Display) -> JsValue {
        js_sys::Error::new(&format!("{op}: {err}")).into()
    }

    /// Direct `serde-wasm-bindgen` request/response round-trip.
    #[wasm_bindgen]
    pub fn handle_request_wasm(request: JsValue) -> Result<JsValue, JsValue> {
        let req: PluginRequest = serde_wasm_bindgen::from_value(request)
            .map_err(|err| js_type_error("handle_request_wasm", err))?;
        let res = handle_request(&req);
        let serializer = serde_wasm_bindgen::Serializer::new().serialize_maps_as_objects(true);
        res.serialize(&serializer)
            .map_err(|err| js_error("handle_request_wasm", err))
    }

    /// Binary `postcard` request/response round-trip across the WASM boundary.
    #[wasm_bindgen]
    pub fn handle_request_bytes_wasm(input: &[u8]) -> Result<Vec<u8>, JsValue> {
        handle_request_bytes(input).map_err(|err| js_type_error("handle_request_bytes_wasm", err))
    }

    /// Encode a JS request object into compact `postcard` bytes for binary transport.
    #[wasm_bindgen]
    pub fn encode_request_bytes_wasm(request: JsValue) -> Result<Vec<u8>, JsValue> {
        let req: PluginRequest = serde_wasm_bindgen::from_value(request)
            .map_err(|err| js_type_error("encode_request_bytes_wasm", err))?;
        postcard::to_allocvec(&req).map_err(|err| js_error("encode_request_bytes_wasm", err))
    }

    /// Decode compact `postcard` response bytes into a JS object.
    #[wasm_bindgen]
    pub fn decode_response_bytes_wasm(bytes: &[u8]) -> Result<JsValue, JsValue> {
        let res: PluginResponse = postcard::from_bytes(bytes)
            .map_err(|err| js_type_error("decode_response_bytes_wasm", err))?;
        let serializer = serde_wasm_bindgen::Serializer::new().serialize_maps_as_objects(true);
        res.serialize(&serializer)
            .map_err(|err| js_error("decode_response_bytes_wasm", err))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn handles_request_and_increments_count() {
        let req = PluginRequest {
            name: "  Cordis  ".to_string(),
            count: 41,
        };
        let res = handle_request(&req);
        assert_eq!(res.greeting, "Hello, Cordis!");
        assert_eq!(res.count, 42);
        assert_eq!(res.plugin, "cordis-example-wasm-plugin");
    }

    #[test]
    fn handles_blank_name_with_default() {
        let req = PluginRequest {
            name: "   ".to_string(),
            count: 0,
        };
        let res = handle_request(&req);
        assert_eq!(res.greeting, "Hello, world!");
        assert_eq!(res.count, 1);
    }

    #[test]
    fn postcard_binary_round_trip() {
        let req = PluginRequest {
            name: "wasm".to_string(),
            count: 7,
        };
        let encoded = postcard::to_allocvec(&req).expect("encode request");
        let output_bytes = handle_request_bytes(&encoded).expect("handle postcard bytes");
        let decoded: PluginResponse = postcard::from_bytes(&output_bytes).expect("decode response");
        assert_eq!(
            decoded,
            PluginResponse {
                greeting: "Hello, wasm!".to_string(),
                count: 8,
                plugin: "cordis-example-wasm-plugin".to_string(),
            }
        );
    }

    #[test]
    fn postcard_rejects_empty_payload() {
        assert!(handle_request_bytes(&[]).is_err());
    }
}
