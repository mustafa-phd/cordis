use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use cordis_config_core::{
    ConfigValue, DiagnosticWarning, GroupAction, HostError, IsolatePlan, ModuleHandle, PathSegment,
    SourceLocation, SpecHostBoundary, GROUP_NAME,
};
use cordis_core::{Component, Context, CoreError, EffectOutput, Fiber, FiberOptions};
use cordis_group::{CommitHook, Group, SpecSpawner};

/// Native dynamic library extensions rejected by the WASM-only plugin policy.
const DISALLOWED_NATIVE_EXTENSIONS: &[&str] = &[".node", ".so", ".dylib", ".dll", ".pyd", ".sl"];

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
        self.entries
            .lock()
            .unwrap()
            .insert(specifier.into(), component);
    }

    /// Look up a registered [`Component`] by `specifier`.
    pub fn get(&self, specifier: &str) -> Option<Component> {
        self.entries.lock().unwrap().get(specifier).cloned()
    }

    /// Returns whether `specifier` is registered.
    pub fn contains(&self, specifier: &str) -> bool {
        self.entries.lock().unwrap().contains_key(specifier)
    }
}

/// Returns whether `specifier` refers to a disallowed native dynamic library.
pub fn is_native_dynamic_library(specifier: &str) -> bool {
    // Strip optional query/fragment without regexes.
    let without_frag = specifier.split('#').next().unwrap_or(specifier);
    let path = without_frag.split('?').next().unwrap_or(without_frag);
    let lower = path.to_ascii_lowercase();
    DISALLOWED_NATIVE_EXTENSIONS
        .iter()
        .any(|ext| lower.ends_with(ext))
}

/// Returns whether `specifier` refers to a WebAssembly module.
pub fn is_wasm_specifier(specifier: &str) -> bool {
    let without_frag = specifier.split('#').next().unwrap_or(specifier);
    let path = without_frag.split('?').next().unwrap_or(without_frag);
    path.to_ascii_lowercase().ends_with(".wasm")
}

/// Native Rust implementation of [`SpecHostBoundary`] bridging `cordis-config-core`
/// to `cordis-core` and `cordis-group`.
///
/// Enforces WASM-only plugin loading in [`SpecHostBoundary::import_module`] and returns
/// a structured [`HostError`] from [`SpecHostBoundary::evaluate_expr`] when a `!!js`
/// expression is encountered without a configured WASM evaluator.
pub struct NativeSpecHost {
    group: Group,
    components: ComponentMap,
    expr_evaluator: Option<WasmExprEvaluator>,
    warnings: Vec<DiagnosticWarning>,
    applied_isolates: Vec<IsolatePlan>,
}

impl NativeSpecHost {
    /// Creates a new [`NativeSpecHost`] managing child fibers through `group`.
    pub fn new(group: Group, components: ComponentMap) -> Self {
        Self {
            group,
            components,
            expr_evaluator: None,
            warnings: Vec::new(),
            applied_isolates: Vec::new(),
        }
    }

    /// Attach an optional WASM-backed evaluator for `!!js` expressions.
    pub fn with_expr_evaluator(mut self, evaluator: WasmExprEvaluator) -> Self {
        self.expr_evaluator = Some(evaluator);
        self
    }

    /// Returns the managed [`Group`].
    pub fn group(&self) -> &Group {
        &self.group
    }

    /// Returns the registered [`ComponentMap`].
    pub fn components(&self) -> &ComponentMap {
        &self.components
    }

    /// Returns all warnings reported through [`SpecHostBoundary::report_warning`].
    pub fn warnings(&self) -> &[DiagnosticWarning] {
        &self.warnings
    }

    /// Drain and return all accumulated warnings.
    pub fn take_warnings(&mut self) -> Vec<DiagnosticWarning> {
        std::mem::take(&mut self.warnings)
    }

    /// Returns all isolate plans applied through [`SpecHostBoundary::apply_isolate_plan`].
    pub fn applied_isolates(&self) -> &[IsolatePlan] {
        &self.applied_isolates
    }
}

impl SpecHostBoundary for NativeSpecHost {
    fn evaluate_expr(
        &mut self,
        expr: &str,
        path: &[PathSegment],
        location: Option<&SourceLocation>,
    ) -> Result<ConfigValue, HostError> {
        if let Some(ref evaluator) = self.expr_evaluator {
            return evaluator(expr, path, location);
        }
        let mut err = HostError::new(
            "UNSUPPORTED_JS_EXPR",
            format!(
                "dynamic !!js expression `{expr}` requires a WASM evaluator in native Rust mode"
            ),
        );
        if let Some(loc) = location {
            err = err.with_location(loc.clone());
        }
        Err(err)
    }

    fn import_module(
        &mut self,
        specifier: &str,
        base_url: Option<&str>,
    ) -> Result<ModuleHandle, HostError> {
        if specifier.trim().is_empty() {
            return Err(HostError::new(
                "INVALID_SPECIFIER",
                "module specifier must not be empty",
            ));
        }

        if is_native_dynamic_library(specifier) {
            return Err(HostError::new(
                "NATIVE_MODULE_REJECTED",
                format!(
                    "native dynamic library `{specifier}` is forbidden; only WASM or statically registered components are allowed"
                ),
            ));
        }

        if specifier == GROUP_NAME
            || self.components.contains(specifier)
            || is_wasm_specifier(specifier)
        {
            let resolved_specifier = match base_url {
                Some(base) if specifier.starts_with("./") || specifier.starts_with("../") => {
                    format!("{base}{specifier}")
                }
                _ => specifier.to_owned(),
            };
            return Ok(ModuleHandle {
                id: specifier.to_owned(),
                resolved_specifier,
            });
        }

        Err(HostError::new(
            "MODULE_NOT_FOUND",
            format!(
                "component `{specifier}` is not registered and is not a .wasm module specifier"
            ),
        ))
    }

    fn apply_group_actions(&mut self, actions: &[GroupAction]) -> Result<(), HostError> {
        self.group
            .apply_actions(actions)
            .map_err(|err| HostError::new("GROUP_APPLY_FAILED", err.to_string()))
    }

    fn apply_isolate_plan(&mut self, plan: &IsolatePlan) -> Result<(), HostError> {
        self.applied_isolates.push(plan.clone());
        Ok(())
    }

    fn report_warning(&mut self, warning: &DiagnosticWarning) {
        self.warnings.push(warning.clone());
    }
}

/// Build a [`SpecSpawner`] that resolves declarative entries against `components`,
/// supports nested `@cordisjs/group` declarations, enforces WASM-only specifiers,
/// and respects `disabled: true`.
pub fn build_spec_spawner(components: ComponentMap) -> SpecSpawner {
    Arc::new(
        move |parent_ctx: &Context, decl: ConfigValue, _commit: CommitHook| {
            spawn_decl_fiber(parent_ctx, decl, &components)
        },
    )
}

fn spawn_decl_fiber(
    parent_ctx: &Context,
    decl: ConfigValue,
    components: &ComponentMap,
) -> Result<Fiber, CoreError> {
    let name = decl
        .get("name")
        .and_then(ConfigValue::as_str)
        .unwrap_or_default()
        .to_owned();

    if is_native_dynamic_library(&name) {
        return Err(CoreError::custom(format!(
            "NATIVE_MODULE_REJECTED: native dynamic library `{name}` is forbidden"
        )));
    }

    let disabled = matches!(decl.get("disabled"), Some(ConfigValue::Bool(true)));

    if disabled {
        let noop = Component::with_config::<ConfigValue, _>(|_ctx, _cfg| Ok(EffectOutput::None))
            .with_name(name);
        return parent_ctx.use_component_with(noop, Arc::new(decl), FiberOptions::default());
    }

    if name == GROUP_NAME {
        let nested_items = match decl.get("config") {
            Some(ConfigValue::RawValue(inner)) => match inner.as_ref() {
                ConfigValue::Array(items) => items.clone(),
                _ => Vec::new(),
            },
            Some(ConfigValue::Array(items)) => items.clone(),
            _ => Vec::new(),
        };
        let spawner = build_spec_spawner(components.clone());
        let group_comp = Group::component(spawner);
        return parent_ctx.use_component_with(
            group_comp,
            Arc::new(nested_items),
            FiberOptions::default(),
        );
    }

    let component = components.get(&name).ok_or_else(|| {
        CoreError::custom(format!(
            "MODULE_NOT_FOUND: component `{name}` not registered"
        ))
    })?;

    parent_ctx.use_component_with(component, Arc::new(decl), FiberOptions::default())
}
