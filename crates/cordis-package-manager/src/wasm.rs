//! WebAssembly (`wasm-bindgen` + binary `postcard`) host boundary for `@cordisjs/package-manager`.

use cordis_core::wasm_bridge::{js_error, js_type_error, postcard_error};
use wasm_bindgen::prelude::*;

use crate::pnpm_path::{dep_path_to_filename, may_be_file_directory, ref_to_relative};
use crate::state::name_of;
use crate::version::{compare_versions, is_in_range};
use crate::wire::{self, WireError};

fn map_type_wire_error(op: &str, err: WireError) -> JsValue {
    match err {
        WireError::Postcard(e) => postcard_error(op, e),
        WireError::Domain(msg) => js_type_error(op, msg),
    }
}

fn map_wire_error(op: &str, err: WireError) -> JsValue {
    match err {
        WireError::Postcard(e) => postcard_error(op, e),
        WireError::Domain(msg) => js_error(op, msg),
    }
}

/// Returns the crate version string for bridge diagnostics.
#[wasm_bindgen]
pub fn package_manager_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// Compare two versions of the form `major.minor.patch`, ignoring prerelease/build suffixes.
#[wasm_bindgen]
pub fn compare_versions_wasm(a: &str, b: &str) -> f64 {
    compare_versions(a, b)
}

/// Whether a version is in the half-open range `[min, max)`.
#[wasm_bindgen]
pub fn is_in_range_wasm(version: &str, min: &str, max: &str) -> bool {
    is_in_range(version, min, max)
}

/// Validate and normalize dependency change tuples over binary `postcard`.
#[wasm_bindgen]
pub fn normalize_changes_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::normalize_changes_bytes(bytes)
        .map_err(|err| map_type_wire_error("normalize_changes_bytes", err))
}

/// Apply dependency changes to a typed manifest over binary `postcard`.
#[wasm_bindgen]
pub fn apply_changes_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::apply_changes_bytes(bytes).map_err(|err| postcard_error("apply_changes_bytes", err))
}

/// Serialize a typed manifest preserving indentation, EOL, and trailing newline over binary `postcard`.
#[wasm_bindgen]
pub fn stringify_manifest_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::stringify_manifest_bytes(bytes)
        .map_err(|err| map_wire_error("stringify_manifest_bytes", err))
}

/// Compute the pnpm dependency path of a lockfile reference.
#[wasm_bindgen]
pub fn ref_to_relative_wasm(reference: &str, alias: &str) -> String {
    ref_to_relative(reference, alias)
}

/// Parse a pnpm dependency path over binary `postcard`.
#[wasm_bindgen]
pub fn parse_dep_path_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::parse_dep_path_bytes(bytes).map_err(|err| postcard_error("parse_dep_path_bytes", err))
}

/// Parse a batch of pnpm dependency paths over binary `postcard`.
#[wasm_bindgen]
pub fn parse_dep_path_batch_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::parse_dep_path_batch_bytes(bytes)
        .map_err(|err| postcard_error("parse_dep_path_batch_bytes", err))
}

/// Compute pnpm's virtual store directory name for a dependency path.
#[wasm_bindgen]
pub fn dep_path_to_filename_wasm(version: &str, dep_path: &str, max_length: usize) -> String {
    dep_path_to_filename(version, dep_path, max_length)
}

/// Whether a pnpm store entry directory name may belong to a `file:` dependency.
#[wasm_bindgen]
pub fn may_be_file_directory_wasm(directory: &str, max_length: usize) -> bool {
    may_be_file_directory(directory, max_length)
}

/// Split a specifier `<name>@<rest>` over binary `postcard`.
#[wasm_bindgen]
pub fn split_name_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::split_name_bytes(bytes).map_err(|err| postcard_error("split_name_bytes", err))
}

/// Extract the dependency name of a location below its last `node_modules/` folder.
#[wasm_bindgen]
pub fn name_of_wasm(location: &str) -> String {
    name_of(location)
}

/// Compute the deterministic diff between two install states over binary `postcard`.
#[wasm_bindgen]
pub fn diff_state_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::diff_state_bytes(bytes).map_err(|err| postcard_error("diff_state_bytes", err))
}

/// Parse a Yarn Classic `yarn.lock` into pattern -> version entries over binary `postcard`.
#[wasm_bindgen]
pub fn parse_lock_versions_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::parse_lock_versions_bytes(bytes)
        .map_err(|err| postcard_error("parse_lock_versions_bytes", err))
}
