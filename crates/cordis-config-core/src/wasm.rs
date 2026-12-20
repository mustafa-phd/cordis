use cordis_wasm_bridge::{from_js, postcard_error, to_js};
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

/// Keyed group reconciliation over `serde-wasm-bindgen` (no JSON strings).
#[wasm_bindgen]
pub fn diff_group_wasm(request: JsValue) -> Result<JsValue, JsValue> {
    let req: DiffGroupRequest = from_js("diff_group_wasm", request)?;
    let actions: Vec<GroupAction> = diff_group(&req.prev, &req.next);
    to_js("diff_group_wasm", &actions)
}

/// Keyed group reconciliation over compact binary `postcard` wire format.
#[wasm_bindgen]
pub fn diff_group_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::diff_group_bytes(bytes).map_err(|err| postcard_error("diff_group_bytes", err))
}

/// Isolation map diffing & realm transfer planner over `serde-wasm-bindgen`.
#[wasm_bindgen]
pub fn plan_isolate_wasm(request: JsValue) -> Result<JsValue, JsValue> {
    let snapshot: IsolateSnapshot = from_js("plan_isolate_wasm", request)?;
    let plan: IsolatePlan = plan_isolate(&snapshot);
    to_js("plan_isolate_wasm", &plan)
}

/// Isolation map diffing & realm transfer planner over binary `postcard`.
#[wasm_bindgen]
pub fn plan_isolate_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::plan_isolate_bytes(bytes).map_err(|err| postcard_error("plan_isolate_bytes", err))
}

/// Overlay a journal onto config data in Rust over `serde-wasm-bindgen`.
#[wasm_bindgen]
pub fn apply_journal_wasm(request: JsValue) -> Result<JsValue, JsValue> {
    let mut req: ApplyJournalRequest = from_js("apply_journal_wasm", request)?;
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
    to_js(
        "apply_journal_wasm",
        &ApplyJournalResponse {
            data: req.data,
            warnings,
        },
    )
}

/// Overlay a journal onto config data in Rust over binary `postcard`.
#[wasm_bindgen]
pub fn apply_journal_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::apply_journal_bytes(bytes).map_err(|err| postcard_error("apply_journal_bytes", err))
}

/// Three-way journal reconciliation over `serde-wasm-bindgen`.
#[wasm_bindgen]
pub fn reconcile_journal_wasm(request: JsValue) -> Result<JsValue, JsValue> {
    let mut req: ReconcileRequest = from_js("reconcile_journal_wasm", request)?;
    let base_flat = flatten(&req.base);
    let theirs_flat = flatten(&req.theirs);
    let conflicts = reconcile(&mut req.journal, &base_flat, &theirs_flat, |id, key| {
        req.patch_index.file_owned(id, key)
    });
    to_js(
        "reconcile_journal_wasm",
        &ReconcileResponse {
            journal: req.journal,
            conflicts,
        },
    )
}

/// Three-way journal reconciliation over binary `postcard`.
#[wasm_bindgen]
pub fn reconcile_journal_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::reconcile_journal_bytes(bytes)
        .map_err(|err| postcard_error("reconcile_journal_bytes", err))
}

/// Patch overlay & ownership index construction over `serde-wasm-bindgen`.
#[wasm_bindgen]
pub fn apply_patches_wasm(request: JsValue) -> Result<JsValue, JsValue> {
    let req: ApplyPatchesRequest = from_js("apply_patches_wasm", request)?;
    let result: PatchResult = apply_patches(&req.data, &req.patches);
    to_js("apply_patches_wasm", &result)
}

/// Patch overlay & ownership index construction over binary `postcard`.
#[wasm_bindgen]
pub fn apply_patches_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::apply_patches_bytes(bytes).map_err(|err| postcard_error("apply_patches_bytes", err))
}

/// Journal ownership routing across file data and patches over `serde-wasm-bindgen`.
#[wasm_bindgen]
pub fn route_journal_wasm(request: JsValue) -> Result<JsValue, JsValue> {
    let req: RouteJournalRequest = from_js("route_journal_wasm", request)?;
    let result: RouteResult = route_journal(&req.journal, &req.data, &req.patches);
    to_js("route_journal_wasm", &result)
}

/// Journal ownership routing across file data and patches over binary `postcard`.
#[wasm_bindgen]
pub fn route_journal_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::route_journal_bytes(bytes).map_err(|err| postcard_error("route_journal_bytes", err))
}

/// Parse YAML/JSON with `!!js` and `!!raw` tags and source ranges over `serde-wasm-bindgen`.
#[wasm_bindgen]
pub fn parse_yaml_wasm(content: &str) -> Result<JsValue, JsValue> {
    let doc: ParsedDocument = parse_yaml(content);
    to_js("parse_yaml_wasm", &doc)
}

/// Parse YAML/JSON with `!!js` and `!!raw` tags and source ranges over binary `postcard`.
#[wasm_bindgen]
pub fn parse_yaml_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::parse_yaml_bytes(bytes).map_err(|err| postcard_error("parse_yaml_bytes", err))
}

/// Dump a `ConfigValue` to YAML with `!!js` and `!!raw` tags.
#[wasm_bindgen]
pub fn dump_yaml_wasm(value: JsValue) -> Result<String, JsValue> {
    let val: ConfigValue = from_js("dump_yaml_wasm", value)?;
    Ok(dump_yaml(&val))
}

/// Dump a `ConfigValue` to YAML with `!!js` and `!!raw` tags over binary `postcard`.
#[wasm_bindgen]
pub fn dump_yaml_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::dump_yaml_bytes(bytes).map_err(|err| postcard_error("dump_yaml_bytes", err))
}

/// Locate a path's UTF-16 range in YAML/JSON content.
#[wasm_bindgen]
pub fn seek_wasm(request: JsValue) -> Result<JsValue, JsValue> {
    let req: SeekRequest = from_js("seek_wasm", request)?;
    let doc = parse_yaml(&req.content);
    let range: Option<Utf16Range> = seek(&doc, &req.path);
    to_js("seek_wasm", &range)
}

/// Locate a path's UTF-16 range in YAML/JSON content over binary `postcard`.
#[wasm_bindgen]
pub fn seek_bytes(bytes: &[u8]) -> Result<Vec<u8>, JsValue> {
    wire::seek_bytes(bytes).map_err(|err| postcard_error("seek_bytes", err))
}

/// Locate a UTF-16 offset inside a `!!js` expression in YAML/JSON content.
#[wasm_bindgen]
pub fn seek_expr_wasm(request: JsValue) -> Result<JsValue, JsValue> {
    let req: SeekExprRequest = from_js("seek_expr_wasm", request)?;
    let doc = parse_yaml(&req.content);
    let pos: Option<usize> = seek_expr(&req.content, &doc, &req.path, &req.expr, req.offset);
    to_js("seek_expr_wasm", &pos)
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
