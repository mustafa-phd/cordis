#![forbid(unsafe_code)]

//! Shared WebAssembly host boundary error and serialization helpers for Cordis Rust crates.
//!
//! Converts `serde-wasm-bindgen`, binary `postcard`, and domain errors into proper JavaScript
//! `Error` and `TypeError` instances with operation context and stack traces under `wasm32`,
//! and defines the canonical `postcard` HTTP request/response envelopes shared between
//! `cordis-server`, `cordis-wasm-host`, and `wasm32-unknown-unknown` plugins.

use std::fmt::Display;

pub mod http;

pub use http::{HttpRequestEnvelope, HttpResponseEnvelope, POSTCARD_CONTENT_TYPE};

/// Format an error message with its WASM operation context.
#[inline]
pub fn format_op_error(op: &str, err: impl Display) -> String {
    format!("{op}: {err}")
}

#[cfg(target_arch = "wasm32")]
mod wasm {
    use std::fmt::Display;

    use serde::{Deserialize, Serialize};
    use wasm_bindgen::JsValue;

    use crate::format_op_error;

    /// Construct a JavaScript `Error` instance with operation context.
    #[inline]
    pub fn js_error(op: &str, err: impl Display) -> JsValue {
        js_sys::Error::new(&format_op_error(op, err)).into()
    }

    /// Construct a JavaScript `TypeError` instance with operation context.
    #[inline]
    pub fn js_type_error(op: &str, err: impl Display) -> JsValue {
        js_sys::TypeError::new(&format_op_error(op, err)).into()
    }

    /// Convert a binary `postcard` wire error into a JavaScript `TypeError` with operation context.
    #[inline]
    pub fn postcard_error(op: &str, err: postcard::Error) -> JsValue {
        js_type_error(op, err)
    }

    /// Deserialize a `JsValue` via `serde-wasm-bindgen`, mapping failures to a JS `TypeError`.
    #[inline]
    pub fn from_js<T: for<'de> Deserialize<'de>>(op: &str, value: JsValue) -> Result<T, JsValue> {
        serde_wasm_bindgen::from_value(value).map_err(|err| js_type_error(op, err))
    }

    /// Serialize a Rust value to JS with maps as plain objects, mapping failures to a JS `Error`.
    #[inline]
    pub fn to_js<T: Serialize>(op: &str, value: &T) -> Result<JsValue, JsValue> {
        let serializer = serde_wasm_bindgen::Serializer::new().serialize_maps_as_objects(true);
        value
            .serialize(&serializer)
            .map_err(|err| js_error(op, err))
    }

    /// Serialize a Rust value to JS with maps as plain objects and missing/`None` values as `null`,
    /// mapping failures to a JS `Error`.
    #[inline]
    pub fn to_js_with_nulls<T: Serialize>(op: &str, value: &T) -> Result<JsValue, JsValue> {
        let serializer = serde_wasm_bindgen::Serializer::new()
            .serialize_maps_as_objects(true)
            .serialize_missing_as_null(true);
        value
            .serialize(&serializer)
            .map_err(|err| js_error(op, err))
    }
}

#[cfg(target_arch = "wasm32")]
pub use wasm::{from_js, js_error, js_type_error, postcard_error, to_js, to_js_with_nulls};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn formats_operation_context_prefix() {
        assert_eq!(
            format_op_error("diff_group_bytes", "unexpected end of input"),
            "diff_group_bytes: unexpected end of input"
        );
    }

    #[test]
    fn formats_postcard_errors_with_context() {
        let err = postcard::from_bytes::<u32>(&[]).unwrap_err();
        let formatted = format_op_error("plan_isolate_bytes", err);
        assert!(formatted.starts_with("plan_isolate_bytes: "));
    }
}
