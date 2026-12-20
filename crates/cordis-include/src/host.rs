use std::collections::HashMap;
#[cfg(not(target_arch = "wasm32"))]
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use cordis_config_core::{
    ConfigValue, DiagnosticWarning, GroupAction, HostError, IsolatePlan, ModuleHandle, PathSegment,
    SourceLocation, SpecHostBoundary, GROUP_NAME,
};
#[cfg(not(target_arch = "wasm32"))]
use cordis_core::Inject;
use cordis_core::{Component, Context, CoreError, EffectOutput, Fiber, FiberOptions};
use cordis_group::{CommitHook, Group, SpecSpawner};
#[cfg(not(target_arch = "wasm32"))]
use cordis_wasm_host::{WasmPluginConfig, WasmPluginLoader, WasmPluginObserver};
#[cfg(not(target_arch = "wasm32"))]
use url::Url;

/// Native dynamic library extensions rejected by the WASM-only plugin policy.
const DISALLOWED_NATIVE_EXTENSIONS: &[&str] = &[".node", ".so", ".dylib", ".dll", ".pyd", ".sl"];

/// Optional pluggable WASM expression evaluator for `!!js` nodes.
pub type WasmExprEvaluator = Arc<
    dyn Fn(&str, &[PathSegment], Option<&SourceLocation>) -> Result<ConfigValue, HostError>
        + Send
        + Sync,
>;

/// Metadata for an active declarative `.wasm` plugin spawned by [`NativeSpecHost`].
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone)]
pub struct ActiveWasmPlugin {
    /// Canonical filesystem path of the compiled `.wasm` artifact.
    pub path: PathBuf,
    /// Original declarative module specifier from the config file.
    pub specifier: String,
    /// Live `cordis-core` [`Component`] backing the spawned fiber.
    pub component: Component,
    /// Observer exposing the live `WasmPluginHandle` and `StoreDropTracker`.
    pub observer: WasmPluginObserver,
}

/// Thread-safe table mapping canonical `.wasm` file paths to active declarative plugins.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Default)]
pub struct WasmPluginTable {
    entries: Arc<Mutex<HashMap<PathBuf, ActiveWasmPlugin>>>,
}

#[cfg(not(target_arch = "wasm32"))]
impl WasmPluginTable {
    /// Creates an empty [`WasmPluginTable`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Records or updates an active `.wasm` plugin keyed by its canonical path.
    pub fn record(&self, plugin: ActiveWasmPlugin) {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(plugin.path.clone(), plugin);
    }

    /// Looks up an active `.wasm` plugin by canonical or raw path.
    pub fn get(&self, path: &Path) -> Option<ActiveWasmPlugin> {
        let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.get(&canonical).or_else(|| guard.get(path)).cloned()
    }

    /// Returns all recorded canonical `.wasm` paths in sorted order.
    pub fn paths(&self) -> Vec<PathBuf> {
        let mut paths: Vec<PathBuf> = self
            .entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect();
        paths.sort();
        paths
    }

    /// Returns a snapshot of all recorded [`ActiveWasmPlugin`] entries.
    pub fn all(&self) -> Vec<ActiveWasmPlugin> {
        self.entries
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect()
    }

    /// Returns the number of recorded active `.wasm` plugins.
    pub fn len(&self) -> usize {
        self.entries.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    /// Returns `true` if no `.wasm` plugins are currently recorded.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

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
    #[cfg(not(target_arch = "wasm32"))]
    wasm_loader: Option<WasmPluginLoader>,
    #[cfg(not(target_arch = "wasm32"))]
    wasm_plugins: WasmPluginTable,
    #[cfg(not(target_arch = "wasm32"))]
    base_dir: Option<PathBuf>,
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
            #[cfg(not(target_arch = "wasm32"))]
            wasm_loader: None,
            #[cfg(not(target_arch = "wasm32"))]
            wasm_plugins: WasmPluginTable::new(),
            #[cfg(not(target_arch = "wasm32"))]
            base_dir: None,
            warnings: Vec::new(),
            applied_isolates: Vec::new(),
        }
    }

    /// Attach an optional WASM-backed evaluator for `!!js` expressions.
    pub fn with_expr_evaluator(mut self, evaluator: WasmExprEvaluator) -> Self {
        self.expr_evaluator = Some(evaluator);
        self
    }

    /// Attach a [`WasmPluginLoader`] for compiling and running declarative `.wasm` plugins.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn with_wasm_loader(mut self, loader: WasmPluginLoader) -> Self {
        self.wasm_loader = Some(loader);
        self
    }

    /// Attach a shared [`WasmPluginTable`] recording canonical paths of active `.wasm` plugins.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn with_wasm_plugins(mut self, table: WasmPluginTable) -> Self {
        self.wasm_plugins = table;
        self
    }

    /// Attach a base directory for resolving relative `.wasm` specifiers.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn with_base_dir(mut self, base_dir: impl Into<PathBuf>) -> Self {
        self.base_dir = Some(base_dir.into());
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

    /// Returns the configured [`WasmPluginLoader`], if any.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn wasm_loader(&self) -> Option<&WasmPluginLoader> {
        self.wasm_loader.as_ref()
    }

    /// Returns the active [`WasmPluginTable`] recording spawned `.wasm` plugins.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn wasm_plugins(&self) -> &WasmPluginTable {
        &self.wasm_plugins
    }

    /// Returns the configured base directory for relative `.wasm` specifiers, if any.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn base_dir(&self) -> Option<&Path> {
        self.base_dir.as_deref()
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

#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone)]
struct WasmSpawnerState {
    loader: Arc<Mutex<Option<WasmPluginLoader>>>,
    plugins: WasmPluginTable,
    base_dir: Option<PathBuf>,
}

#[cfg(not(target_arch = "wasm32"))]
impl WasmSpawnerState {
    fn get_or_init_loader(&self) -> Result<WasmPluginLoader, CoreError> {
        let mut guard = self.loader.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(loader) = guard.as_ref() {
            return Ok(loader.clone());
        }
        let loader = WasmPluginLoader::with_defaults()
            .map_err(|err| CoreError::custom(format!("WASM_LOADER_INIT_FAILED: {err}")))?;
        *guard = Some(loader.clone());
        Ok(loader)
    }

    fn resolve_wasm_path(&self, specifier: &str) -> Result<PathBuf, CoreError> {
        let without_frag = specifier.split('#').next().unwrap_or(specifier);
        let clean = without_frag.split('?').next().unwrap_or(without_frag);
        if clean.starts_with("file://") {
            let parsed = Url::parse(clean).map_err(|err| {
                CoreError::custom(format!("INVALID_WASM_URL: `{specifier}`: {err}"))
            })?;
            return parsed.to_file_path().map_err(|()| {
                CoreError::custom(format!(
                    "INVALID_WASM_URL: `{specifier}` is not a valid local file path"
                ))
            });
        }
        let path = Path::new(clean);
        if path.is_absolute() {
            Ok(path.to_path_buf())
        } else if let Some(ref base) = self.base_dir {
            Ok(base.join(path))
        } else {
            Ok(path.to_path_buf())
        }
    }
}

/// Build a [`SpecSpawner`] that resolves declarative entries against `components`,
/// supports nested `@cordisjs/group` declarations, enforces WASM-only specifiers,
/// and respects `disabled: true`.
pub fn build_spec_spawner(components: ComponentMap) -> SpecSpawner {
    #[cfg(not(target_arch = "wasm32"))]
    {
        build_spec_spawner_with_wasm(components, None, WasmPluginTable::new(), None)
    }
    #[cfg(target_arch = "wasm32")]
    {
        Arc::new(
            move |parent_ctx: &Context, decl: ConfigValue, _commit: CommitHook| {
                spawn_decl_fiber(parent_ctx, decl, &components)
            },
        )
    }
}

/// Build a [`SpecSpawner`] wired with an optional [`WasmPluginLoader`], active
/// [`WasmPluginTable`], and optional `base_dir` for resolving declarative `.wasm` plugins.
#[cfg(not(target_arch = "wasm32"))]
pub fn build_spec_spawner_with_wasm(
    components: ComponentMap,
    wasm_loader: Option<WasmPluginLoader>,
    wasm_plugins: WasmPluginTable,
    base_dir: Option<PathBuf>,
) -> SpecSpawner {
    let wasm = WasmSpawnerState {
        loader: Arc::new(Mutex::new(wasm_loader)),
        plugins: wasm_plugins,
        base_dir,
    };
    build_spec_spawner_internal(components, wasm)
}

#[cfg(not(target_arch = "wasm32"))]
fn build_spec_spawner_internal(components: ComponentMap, wasm: WasmSpawnerState) -> SpecSpawner {
    Arc::new(
        move |parent_ctx: &Context, decl: ConfigValue, _commit: CommitHook| {
            spawn_decl_fiber(parent_ctx, decl, &components, &wasm)
        },
    )
}

fn spawn_decl_fiber(
    parent_ctx: &Context,
    decl: ConfigValue,
    components: &ComponentMap,
    #[cfg(not(target_arch = "wasm32"))] wasm: &WasmSpawnerState,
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
        #[cfg(not(target_arch = "wasm32"))]
        let spawner = build_spec_spawner_internal(components.clone(), wasm.clone());
        #[cfg(target_arch = "wasm32")]
        let spawner = build_spec_spawner(components.clone());
        let group_comp = Group::component(spawner);
        return parent_ctx.use_component_with(
            group_comp,
            Arc::new(nested_items),
            FiberOptions::default(),
        );
    }

    if let Some(component) = components.get(&name) {
        return parent_ctx.use_component_with(component, Arc::new(decl), FiberOptions::default());
    }

    #[cfg(not(target_arch = "wasm32"))]
    if is_wasm_specifier(&name) {
        let resolved_path = wasm.resolve_wasm_path(&name)?;
        let loader = wasm.get_or_init_loader()?;
        let compiled = loader
            .compile_file(&resolved_path)
            .map_err(|err| CoreError::custom(format!("WASM_COMPILE_FAILED: {err}")))?;

        let wasm_config = match decl.get("config") {
            Some(cfg_val) => {
                let bytes = postcard::to_allocvec(cfg_val).map_err(|err| {
                    CoreError::custom(format!("WASM_CONFIG_ENCODE_FAILED: {err}"))
                })?;
                WasmPluginConfig::from_raw(bytes)
            }
            None => WasmPluginConfig::empty(),
        };

        let observer = WasmPluginObserver::new();
        let component =
            loader.into_component_with_observer(compiled, Inject::empty(), Some(observer.clone()));
        let canonical_path =
            std::fs::canonicalize(&resolved_path).unwrap_or_else(|_| resolved_path.clone());

        wasm.plugins.record(ActiveWasmPlugin {
            path: canonical_path,
            specifier: name,
            component: component.clone(),
            observer,
        });

        return parent_ctx.use_component_with(
            component,
            Arc::new(wasm_config),
            FiberOptions::default(),
        );
    }

    Err(CoreError::custom(format!(
        "MODULE_NOT_FOUND: component `{name}` not registered"
    )))
}
