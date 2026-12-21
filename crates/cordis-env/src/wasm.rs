use cordis_core::wasm_bridge::postcard_error;
use wasm_bindgen::prelude::*;

use crate::wire;

/// Parse `.env` text into ordered `(key, value)` pairs over binary `postcard`.
#[wasm_bindgen]
pub fn parse_dotenv_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::parse_dotenv_bytes(bytes).map_err(|err| postcard_error("parse_dotenv_bytes", err))
}

/// Parse `.env` text into entries with line numbers and structured diagnostics over binary `postcard`.
#[wasm_bindgen]
pub fn parse_dotenv_with_diagnostics_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::parse_dotenv_with_diagnostics_bytes(bytes)
        .map_err(|err| postcard_error("parse_dotenv_with_diagnostics_bytes", err))
}

/// Resolve ordered candidate `.env` file paths over binary `postcard`.
#[wasm_bindgen]
pub fn resolve_env_files_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::resolve_env_files_bytes(bytes)
        .map_err(|err| postcard_error("resolve_env_files_bytes", err))
}

/// Expand `.env` variable references against `process_env` over binary `postcard`.
#[wasm_bindgen]
pub fn expand_env_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::expand_env_bytes(bytes).map_err(|err| postcard_error("expand_env_bytes", err))
}

/// Validate and coerce environment variables against an `EnvSchema` over binary `postcard`.
#[wasm_bindgen]
pub fn validate_env_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::validate_env_bytes(bytes).map_err(|err| postcard_error("validate_env_bytes", err))
}

/// Run full `.env` cascade parsing, expansion, and schema validation over binary `postcard`.
#[wasm_bindgen]
pub fn load_env_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::load_env_bytes(bytes).map_err(|err| postcard_error("load_env_bytes", err))
}

/// Returns the crate version string for bridge diagnostics.
#[wasm_bindgen]
pub fn env_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}
