use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};

use cordis_core::lock::lock;
use cordis_core::{Component, Fiber, RealmId};
use cordis_spec::{ConfigValue, HostError, PathSegment, SourceLocation};

/// Shared map of active service isolation realms enforced by [`super::NativeSpecHost`] and [`crate::group::SpecSpawner`].
pub type ActiveIsolateMap = Arc<Mutex<BTreeMap<String, RealmId>>>;

/// Shared O(1) registry of named global isolation realms keyed by `(service_name, label)`.
#[doc(hidden)]
pub type GlobalRealmMap = Arc<Mutex<HashMap<(String, String), RealmId>>>;

/// Context metadata key storing the active inner [`Fiber`] slot for a spec controller fiber.
pub(crate) const SPEC_INNER_FIBER_META_KEY: &str = "cordis.spec.inner_fiber";

/// Shared slot holding the currently active inner [`Fiber`] managed by a spec controller.
pub(crate) type SpecInnerSlot = Arc<Mutex<Option<Fiber>>>;

/// Resolves the active inner [`Fiber`] managed by a spec controller fiber in O(1) time.
pub(crate) fn resolve_inner_fiber(fiber: &Fiber) -> Option<Fiber> {
    let slot = fiber
        .ctx()
        .meta::<SpecInnerSlot>(SPEC_INNER_FIBER_META_KEY)?;
    lock(&slot).clone()
}

/// Optional pluggable WASM expression evaluator for `!!js` nodes.
pub type WasmExprEvaluator = Arc<
    dyn Fn(&str, &[PathSegment], Option<&SourceLocation>) -> Result<ConfigValue, HostError>
        + Send
        + Sync,
>;

/// Registry mapping component specifiers (e.g. `"./my-component"` or `"plugin.wasm"`)
/// to native Rust [`Component`] definitions.
#[derive(Clone, Default)]
pub struct ComponentMap {
    entries: Arc<Mutex<HashMap<String, Component>>>,
}

impl ComponentMap {
    /// Create an empty [`ComponentMap`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a [`Component`] under `specifier`.
    pub fn register(&self, specifier: impl Into<String>, component: Component) {
        lock(&self.entries).insert(specifier.into(), component);
    }

    /// Look up a registered [`Component`] by `specifier`.
    pub fn get(&self, specifier: &str) -> Option<Component> {
        lock(&self.entries).get(specifier).cloned()
    }

    /// Returns whether `specifier` is registered.
    pub fn contains(&self, specifier: &str) -> bool {
        lock(&self.entries).contains_key(specifier)
    }
}

const FORBIDDEN_NATIVE_EXTENSIONS: &[&str] = &[".node", ".so", ".dylib", ".dll", ".pyd", ".sl"];

#[inline]
fn strip_query_and_fragment(path: &str) -> &str {
    let without_frag = path.split('#').next().unwrap_or(path);
    without_frag.split('?').next().unwrap_or(without_frag)
}

#[inline]
fn ends_with_ignore_ascii_case(haystack: &str, suffix: &str) -> bool {
    let hay = haystack.as_bytes();
    let suf = suffix.as_bytes();
    hay.len() >= suf.len() && hay[hay.len() - suf.len()..].eq_ignore_ascii_case(suf)
}

/// Returns whether `specifier` refers to a disallowed native dynamic library.
pub fn is_native_dynamic_library(specifier: &str) -> bool {
    let clean = strip_query_and_fragment(specifier).trim();
    FORBIDDEN_NATIVE_EXTENSIONS
        .iter()
        .any(|ext| ends_with_ignore_ascii_case(clean, ext))
}

/// Returns whether `specifier` refers to a WebAssembly module.
pub fn is_wasm_specifier(specifier: &str) -> bool {
    let clean = strip_query_and_fragment(specifier).trim();
    ends_with_ignore_ascii_case(clean, ".wasm")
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

pub(super) fn extract_group_items(decl: &ConfigValue) -> Vec<ConfigValue> {
    match decl.get("config") {
        Some(ConfigValue::RawValue(inner)) => match inner.as_ref() {
            ConfigValue::Array(items) => items.clone(),
            _ => Vec::new(),
        },
        Some(ConfigValue::Array(items)) => items.clone(),
        _ => Vec::new(),
    }
}
