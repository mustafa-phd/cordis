use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use crate::{HostError, SourceLocation};
use cordis_core::lock::lock;
use cordis_core::{Component, Fiber, RealmId};
use cordis_spec::{ConfigValue, PathSegment};

pub type ActiveIsolateMap = Arc<Mutex<BTreeMap<String, RealmId>>>;

#[doc(hidden)]
pub type GlobalRealmMap = Arc<Mutex<HashMap<(String, String), RealmId>>>;

pub(crate) const SPEC_INNER_FIBER_META_KEY: &str = "cordis.spec.inner_fiber";
pub(crate) type SpecInnerSlot = Arc<Mutex<Option<Fiber>>>;

pub(crate) fn resolve_inner_fiber(fiber: &Fiber) -> Option<Fiber> {
    let slot = fiber
        .ctx()
        .meta::<SpecInnerSlot>(SPEC_INNER_FIBER_META_KEY)?;
    lock(&slot).clone()
}

pub type WasmExprEvaluator = Arc<
    dyn Fn(&str, &[PathSegment], Option<&SourceLocation>) -> Result<ConfigValue, HostError>
        + Send
        + Sync,
>;

#[derive(Clone, Default)]
pub struct ComponentMap {
    entries: Arc<Mutex<HashMap<String, Component>>>,
}

impl ComponentMap {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn register(&self, specifier: impl Into<String>, component: Component) {
        lock(&self.entries).insert(specifier.into(), component);
    }
    pub fn get(&self, specifier: &str) -> Option<Component> {
        lock(&self.entries).get(specifier).cloned()
    }
    pub fn contains(&self, specifier: &str) -> bool {
        lock(&self.entries).contains_key(specifier)
    }
}

const FORBIDDEN_NATIVE_EXTENSIONS: &[&str] = &[".node", ".so", ".dylib", ".dll", ".pyd", ".sl"];

#[inline]
pub(super) fn strip_query_and_fragment(path: &str) -> &str {
    let no_frag = path.split('#').next().unwrap_or(path);
    no_frag.split('?').next().unwrap_or(no_frag).trim()
}

#[inline]
fn ends_with_ignore_ascii_case(haystack: &str, suffix: &str) -> bool {
    let (h, s) = (haystack.as_bytes(), suffix.as_bytes());
    h.len() >= s.len() && h[h.len() - s.len()..].eq_ignore_ascii_case(s)
}

pub fn is_native_dynamic_library(specifier: &str) -> bool {
    let clean = strip_query_and_fragment(specifier);
    FORBIDDEN_NATIVE_EXTENSIONS
        .iter()
        .any(|ext| ends_with_ignore_ascii_case(clean, ext))
}

pub fn is_wasm_specifier(specifier: &str) -> bool {
    ends_with_ignore_ascii_case(strip_query_and_fragment(specifier), ".wasm")
}

pub(super) fn unwrap_raw(value: &ConfigValue) -> &ConfigValue {
    match value {
        ConfigValue::RawValue(inner) => unwrap_raw(inner),
        other => other,
    }
}

pub(super) fn is_decl_disabled(decl: &ConfigValue) -> bool {
    matches!(
        decl.get("disabled").map(unwrap_raw),
        Some(ConfigValue::Bool(true))
    )
}

pub(super) fn decl_name(decl: &ConfigValue) -> String {
    decl.get("name")
        .and_then(|v| unwrap_raw(v).as_str())
        .unwrap_or_default()
        .to_owned()
}

pub(super) fn extract_group_items_slice(decl: &ConfigValue) -> &[ConfigValue] {
    match decl.get("config").map(unwrap_raw) {
        Some(ConfigValue::Array(items)) => items.as_slice(),
        _ => &[],
    }
}

pub(super) fn extract_group_items(decl: &ConfigValue) -> Vec<ConfigValue> {
    extract_group_items_slice(decl).to_vec()
}
