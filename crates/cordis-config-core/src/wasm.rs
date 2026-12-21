use cordis_core::wasm_bridge::postcard_error;
use wasm_bindgen::prelude::*;

use crate::wire::{self, ParsedYamlDocument};

/// Keyed group reconciliation over compact binary `postcard` wire format.
#[wasm_bindgen]
pub fn diff_group_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::diff_group_bytes(bytes).map_err(|err| postcard_error("diff_group_bytes", err))
}

/// Isolation map diffing & realm transfer planner over binary `postcard`.
#[wasm_bindgen]
pub fn plan_isolate_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::plan_isolate_bytes(bytes).map_err(|err| postcard_error("plan_isolate_bytes", err))
}

/// Overlay a journal onto config data in Rust over binary `postcard`.
#[wasm_bindgen]
pub fn apply_journal_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::apply_journal_bytes(bytes).map_err(|err| postcard_error("apply_journal_bytes", err))
}

/// Three-way journal reconciliation over binary `postcard`.
#[wasm_bindgen]
pub fn reconcile_journal_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::reconcile_journal_bytes(bytes)
        .map_err(|err| postcard_error("reconcile_journal_bytes", err))
}

/// Patch overlay & ownership index construction over binary `postcard`.
#[wasm_bindgen]
pub fn apply_patches_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::apply_patches_bytes(bytes).map_err(|err| postcard_error("apply_patches_bytes", err))
}

/// Journal ownership routing across file data and patches over binary `postcard`.
#[wasm_bindgen]
pub fn route_journal_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::route_journal_bytes(bytes).map_err(|err| postcard_error("route_journal_bytes", err))
}

/// Parse YAML/JSON with `!!js` and `!!raw` tags and source ranges over binary `postcard`.
#[wasm_bindgen]
pub fn parse_yaml_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::parse_yaml_bytes(bytes).map_err(|err| postcard_error("parse_yaml_bytes", err))
}

/// Dump a `ConfigValue` to YAML with `!!js` and `!!raw` tags over binary `postcard`.
#[wasm_bindgen]
pub fn dump_yaml_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::dump_yaml_bytes(bytes).map_err(|err| postcard_error("dump_yaml_bytes", err))
}

/// Locate a path's UTF-16 range in YAML/JSON content over binary `postcard`.
#[wasm_bindgen]
pub fn seek_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::seek_bytes(bytes).map_err(|err| postcard_error("seek_bytes", err))
}

/// Locate a UTF-16 offset inside a `!!js` expression in YAML/JSON content over binary `postcard`.
#[wasm_bindgen]
pub fn seek_expr_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::seek_expr_bytes(bytes).map_err(|err| postcard_error("seek_expr_bytes", err))
}

/// Stateful WASM handle that parses YAML/JSON once into a `ParsedDocument` and serves
/// repeated `seek` and `seek_expr` lookups over binary `postcard` without reparsing.
#[wasm_bindgen]
pub struct ParsedYamlHandle {
    inner: ParsedYamlDocument,
}

#[wasm_bindgen]
impl ParsedYamlHandle {
    #[wasm_bindgen(constructor)]
    pub fn new(content: String) -> Self {
        Self {
            inner: ParsedYamlDocument::new(content),
        }
    }

    pub fn seek_bytes(&self, bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
        self.inner
            .seek_bytes(bytes)
            .map_err(|err| postcard_error("ParsedYamlHandle.seek_bytes", err))
    }

    pub fn seek_expr_bytes(&self, bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
        self.inner
            .seek_expr_bytes(bytes)
            .map_err(|err| postcard_error("ParsedYamlHandle.seek_expr_bytes", err))
    }

    pub fn seek_expr_batch_bytes(&self, bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
        self.inner
            .seek_expr_batch_bytes(bytes)
            .map_err(|err| postcard_error("ParsedYamlHandle.seek_expr_batch_bytes", err))
    }
}

/// Declarative `${VAR}` interpolation over binary `postcard`.
#[wasm_bindgen]
pub fn interpolate_env_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::interpolate_env_bytes(bytes).map_err(|err| postcard_error("interpolate_env_bytes", err))
}

/// Returns the crate version string for bridge diagnostics.
#[wasm_bindgen]
pub fn config_core_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}
