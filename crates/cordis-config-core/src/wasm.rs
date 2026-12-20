use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

use crate::group::{diff_group, GroupAction};
use crate::isolate::{plan_isolate, IsolatePlan, IsolateSnapshot};
use crate::journal::{apply_journal, flatten, reconcile};
use crate::patch::{apply_patches, route_journal, PatchResult, RouteResult};
use crate::value::ConfigValue;
use crate::wire::{
    self, ApplyJournalRequest, ApplyJournalResponse, ApplyPatchesRequest, DiffGroupRequest,
    ParsedYamlDocument, ReconcileRequest, ReconcileResponse, RouteJournalRequest, SeekExprRequest,
    SeekRequest,
};
use crate::yaml::{dump_yaml, parse_yaml, seek, seek_expr, ParsedDocument, Utf16Range};

fn to_js<T: Serialize>(value: &T) -> Result<JsValue, JsValue> {
    let serializer = serde_wasm_bindgen::Serializer::new().serialize_maps_as_objects(true);
    value
        .serialize(&serializer)
        .map_err(|err| JsValue::from_str(&err.to_string()))
}

fn from_js<T: for<'de> Deserialize<'de>>(value: JsValue) -> Result<T, JsValue> {
    serde_wasm_bindgen::from_value(value).map_err(|err| JsValue::from_str(&err.to_string()))
}

fn map_wire_err(err: postcard::Error) -> JsValue {
    JsValue::from_str(&err.to_string())
}

/// Keyed group reconciliation over `serde-wasm-bindgen` (no JSON strings).
#[wasm_bindgen]
pub fn diff_group_wasm(request: JsValue) -> Result<JsValue, JsValue> {
    let req: DiffGroupRequest = from_js(request)?;
    let actions: Vec<GroupAction> = diff_group(&req.prev, &req.next);
    to_js(&actions)
}

/// Keyed group reconciliation over compact binary `postcard` wire format.
#[wasm_bindgen]
pub fn diff_group_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::diff_group_bytes(bytes).map_err(map_wire_err)
}

/// Isolation map diffing & realm transfer planner over `serde-wasm-bindgen`.
#[wasm_bindgen]
pub fn plan_isolate_wasm(request: JsValue) -> Result<JsValue, JsValue> {
    let snapshot: IsolateSnapshot = from_js(request)?;
    let plan: IsolatePlan = plan_isolate(&snapshot);
    to_js(&plan)
}

/// Isolation map diffing & realm transfer planner over binary `postcard`.
#[wasm_bindgen]
pub fn plan_isolate_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::plan_isolate_bytes(bytes).map_err(map_wire_err)
}

/// Overlay a journal onto config data in Rust over `serde-wasm-bindgen`.
#[wasm_bindgen]
pub fn apply_journal_wasm(request: JsValue) -> Result<JsValue, JsValue> {
    let mut req: ApplyJournalRequest = from_js(request)?;
    let warnings = if req.file_owned_only {
        if let Some(ref index) = req.patch_index {
            apply_journal(&mut req.data, &req.journal, |id, key| {
                index.file_owned(id, key)
            })
        } else {
            apply_journal(&mut req.data, &req.journal, |_, _| true)
        }
    } else {
        apply_journal(&mut req.data, &req.journal, |_, _| true)
    };
    to_js(&ApplyJournalResponse {
        data: req.data,
        warnings,
    })
}

/// Overlay a journal onto config data in Rust over binary `postcard`.
#[wasm_bindgen]
pub fn apply_journal_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::apply_journal_bytes(bytes).map_err(map_wire_err)
}

/// Three-way journal reconciliation over `serde-wasm-bindgen`.
#[wasm_bindgen]
pub fn reconcile_journal_wasm(request: JsValue) -> Result<JsValue, JsValue> {
    let mut req: ReconcileRequest = from_js(request)?;
    let base_flat = flatten(&req.base);
    let theirs_flat = flatten(&req.theirs);
    let conflicts = reconcile(&mut req.journal, &base_flat, &theirs_flat, |id, key| {
        req.patch_index.file_owned(id, key)
    });
    to_js(&ReconcileResponse {
        journal: req.journal,
        conflicts,
    })
}

/// Three-way journal reconciliation over binary `postcard`.
#[wasm_bindgen]
pub fn reconcile_journal_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::reconcile_journal_bytes(bytes).map_err(map_wire_err)
}

/// Patch overlay & ownership index construction over `serde-wasm-bindgen`.
#[wasm_bindgen]
pub fn apply_patches_wasm(request: JsValue) -> Result<JsValue, JsValue> {
    let req: ApplyPatchesRequest = from_js(request)?;
    let result: PatchResult = apply_patches(&req.data, &req.patches);
    to_js(&result)
}

/// Patch overlay & ownership index construction over binary `postcard`.
#[wasm_bindgen]
pub fn apply_patches_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::apply_patches_bytes(bytes).map_err(map_wire_err)
}

/// Journal ownership routing across file data and patches over `serde-wasm-bindgen`.
#[wasm_bindgen]
pub fn route_journal_wasm(request: JsValue) -> Result<JsValue, JsValue> {
    let req: RouteJournalRequest = from_js(request)?;
    let result: RouteResult = route_journal(&req.journal, &req.data, &req.patches);
    to_js(&result)
}

/// Journal ownership routing across file data and patches over binary `postcard`.
#[wasm_bindgen]
pub fn route_journal_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::route_journal_bytes(bytes).map_err(map_wire_err)
}

/// Parse YAML/JSON with `!!js` and `!!raw` tags and source ranges over `serde-wasm-bindgen`.
#[wasm_bindgen]
pub fn parse_yaml_wasm(content: &str) -> Result<JsValue, JsValue> {
    let doc: ParsedDocument = parse_yaml(content);
    to_js(&doc)
}

/// Parse YAML/JSON with `!!js` and `!!raw` tags and source ranges over binary `postcard`.
#[wasm_bindgen]
pub fn parse_yaml_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::parse_yaml_bytes(bytes).map_err(map_wire_err)
}

/// Dump a `ConfigValue` to YAML with `!!js` and `!!raw` tags.
#[wasm_bindgen]
pub fn dump_yaml_wasm(value: JsValue) -> Result<String, JsValue> {
    let val: ConfigValue = from_js(value)?;
    Ok(dump_yaml(&val))
}

/// Dump a `ConfigValue` to YAML with `!!js` and `!!raw` tags over binary `postcard`.
#[wasm_bindgen]
pub fn dump_yaml_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::dump_yaml_bytes(bytes).map_err(map_wire_err)
}

/// Locate a path's UTF-16 range in YAML/JSON content.
#[wasm_bindgen]
pub fn seek_wasm(request: JsValue) -> Result<JsValue, JsValue> {
    let req: SeekRequest = from_js(request)?;
    let doc = parse_yaml(&req.content);
    let range: Option<Utf16Range> = seek(&doc, &req.path);
    to_js(&range)
}

/// Locate a path's UTF-16 range in YAML/JSON content over binary `postcard`.
#[wasm_bindgen]
pub fn seek_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::seek_bytes(bytes).map_err(map_wire_err)
}

/// Locate a UTF-16 offset inside a `!!js` expression in YAML/JSON content.
#[wasm_bindgen]
pub fn seek_expr_wasm(request: JsValue) -> Result<JsValue, JsValue> {
    let req: SeekExprRequest = from_js(request)?;
    let doc = parse_yaml(&req.content);
    let pos: Option<usize> = seek_expr(&req.content, &doc, &req.path, &req.expr, req.offset);
    to_js(&pos)
}

/// Locate a UTF-16 offset inside a `!!js` expression in YAML/JSON content over binary `postcard`.
#[wasm_bindgen]
pub fn seek_expr_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::seek_expr_bytes(bytes).map_err(map_wire_err)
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
        self.inner.seek_bytes(bytes).map_err(map_wire_err)
    }

    pub fn seek_expr_bytes(&self, bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
        self.inner.seek_expr_bytes(bytes).map_err(map_wire_err)
    }

    pub fn seek_expr_batch_bytes(&self, bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
        self.inner
            .seek_expr_batch_bytes(bytes)
            .map_err(map_wire_err)
    }
}

/// Returns the crate version string for bridge diagnostics.
#[wasm_bindgen]
pub fn config_core_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}
