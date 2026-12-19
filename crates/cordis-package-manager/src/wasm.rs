//! WebAssembly (`wasm-bindgen` + `serde-wasm-bindgen`) host boundary for `@cordisjs/package-manager`.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use wasm_bindgen::prelude::*;

use crate::manifest::{
    apply_changes, normalize_changes, normalize_json_numbers, stringify_manifest,
};
use crate::pnpm_path::{
    dep_path_to_filename, may_be_file_directory, parse_dep_path, ref_to_relative,
};
use crate::state::{diff_state, name_of, split_name, PackageState};
use crate::version::{compare_versions, is_in_range};
use crate::yarn_classic::parse_lock_versions;

fn to_js<T: Serialize>(value: &T) -> Result<JsValue, JsValue> {
    let serializer = serde_wasm_bindgen::Serializer::new().serialize_maps_as_objects(true);
    value
        .serialize(&serializer)
        .map_err(|err| JsValue::from_str(&err.to_string()))
}

fn to_js_with_nulls<T: Serialize>(value: &T) -> Result<JsValue, JsValue> {
    let serializer = serde_wasm_bindgen::Serializer::new()
        .serialize_maps_as_objects(true)
        .serialize_missing_as_null(true);
    value
        .serialize(&serializer)
        .map_err(|err| JsValue::from_str(&err.to_string()))
}

fn from_js<T: for<'de> Deserialize<'de>>(value: JsValue) -> Result<T, JsValue> {
    serde_wasm_bindgen::from_value(value).map_err(|err| JsValue::from_str(&err.to_string()))
}

#[derive(Debug, Deserialize)]
struct DiffStateRequest {
    before: Vec<(String, PackageState)>,
    after: Vec<(String, PackageState)>,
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

/// Validate and normalize dependency change tuples over `serde-wasm-bindgen`.
#[wasm_bindgen]
pub fn normalize_changes_wasm(entries: JsValue) -> Result<JsValue, JsValue> {
    let entries: Vec<(String, Option<String>)> = from_js(entries)?;
    let normalized = normalize_changes(entries).map_err(|err| JsValue::from_str(&err))?;
    to_js_with_nulls(&normalized)
}

/// Apply dependency changes to a manifest object over `serde-wasm-bindgen`.
#[wasm_bindgen]
pub fn apply_changes_wasm(manifest: JsValue, changes: JsValue) -> Result<JsValue, JsValue> {
    let mut manifest: Value = from_js(manifest)?;
    normalize_json_numbers(&mut manifest);
    let changes: Vec<(String, Option<String>)> = from_js(changes)?;
    apply_changes(&mut manifest, &changes);
    to_js(&manifest)
}

/// Serialize a manifest object preserving indentation, EOL, and trailing newline of `original`.
#[wasm_bindgen]
pub fn stringify_manifest_wasm(manifest: JsValue, original: &str) -> Result<String, JsValue> {
    let mut manifest: Value = from_js(manifest)?;
    normalize_json_numbers(&mut manifest);
    Ok(stringify_manifest(&manifest, original))
}

/// Compute the pnpm dependency path of a lockfile reference.
#[wasm_bindgen]
pub fn ref_to_relative_wasm(reference: &str, alias: &str) -> String {
    ref_to_relative(reference, alias)
}

/// Parse a pnpm dependency path into `{ name, version?, local }`.
#[wasm_bindgen]
pub fn parse_dep_path_wasm(dep_path: &str) -> Result<JsValue, JsValue> {
    let parsed = parse_dep_path(dep_path);
    to_js(&parsed)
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

/// Split a specifier `<name>@<rest>`, whose name may be scoped.
#[wasm_bindgen]
pub fn split_name_wasm(spec: &str) -> Result<JsValue, JsValue> {
    let pair = split_name(spec);
    to_js(&pair)
}

/// Extract the dependency name of a location below its last `node_modules/` folder.
#[wasm_bindgen]
pub fn name_of_wasm(location: &str) -> String {
    name_of(location)
}

/// Compute the deterministic diff between two install states over `serde-wasm-bindgen`.
#[wasm_bindgen]
pub fn diff_state_wasm(request: JsValue) -> Result<JsValue, JsValue> {
    let req: DiffStateRequest = from_js(request)?;
    let diff = diff_state(req.before, req.after);
    to_js(&diff)
}

/// Parse a Yarn Classic `yarn.lock` into a pattern -> version object.
#[wasm_bindgen]
pub fn parse_lock_versions_wasm(text: &str) -> Result<JsValue, JsValue> {
    let versions = parse_lock_versions(text);
    to_js(&versions)
}
