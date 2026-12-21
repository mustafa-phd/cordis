#![forbid(unsafe_code)]

//! Shared WebAssembly host boundary error and serialization helpers for Cordis Rust crates.
//!
//! Converts binary `postcard` and domain errors into proper JavaScript `Error` and `TypeError`
//! instances with operation context and stack traces under `wasm32`, and defines the canonical
//! `postcard` HTTP request/response envelopes shared between `cordis-server`, `cordis-wasm-host`,
//! and `wasm32-unknown-unknown` plugins.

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
}

#[cfg(target_arch = "wasm32")]
pub use wasm::{js_error, js_type_error, postcard_error};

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
