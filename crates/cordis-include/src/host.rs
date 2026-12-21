use std::collections::{BTreeMap, HashMap};
#[cfg(not(target_arch = "wasm32"))]
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use cordis_config_core::{
    ConfigValue, DiagnosticWarning, GroupAction, HostError, IsolatePlan, ModuleHandle, PathSegment,
    SourceLocation, SpecHostBoundary, GROUP_NAME,
};
use cordis_core::{Component, Context, CoreError, EffectOutput, Fiber, FiberOptions, RealmId};
#[cfg(not(target_arch = "wasm32"))]
use cordis_core::{FiberSnapshot, Inject};
use cordis_group::{CommitHook, Group, SpecSpawner};
#[cfg(not(target_arch = "wasm32"))]
use cordis_wasm_host::{WasmPluginConfig, WasmPluginLoader, WasmPluginObserver};
#[cfg(not(target_arch = "wasm32"))]
use url::Url;

/// Shared map of active service isolation realms enforced by [`NativeSpecHost`] and [`SpecSpawner`].
pub type ActiveIsolateMap = Arc<Mutex<BTreeMap<String, RealmId>>>;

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

#[cfg(not(target_arch = "wasm32"))]
struct WasmPluginSlot {
    plugin: ActiveWasmPlugin,
    ref_count: usize,
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Default)]
struct WasmPluginTableInner {
    by_path: HashMap<PathBuf, WasmPluginSlot>,
    by_fiber: HashMap<u64, PathBuf>,
}

/// Thread-safe table mapping canonical `.wasm` file paths to active declarative plugins
/// with O(1) fiber-keyed and reference-counted removal.
#[cfg(not(target_arch = "wasm32"))]
#[derive(Clone, Default)]
pub struct WasmPluginTable {
    inner: Arc<Mutex<WasmPluginTableInner>>,
}

#[cfg(not(target_arch = "wasm32"))]
impl WasmPluginTable {
    /// Creates an empty [`WasmPluginTable`].
    pub fn new() -> Self {
        Self::default()
    }

    /// Records or updates an active `.wasm` plugin keyed by its canonical path.
    pub fn record(&self, plugin: ActiveWasmPlugin) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let path = plugin.path.clone();
        match inner.by_path.get_mut(&path) {
            Some(slot) => {
                slot.plugin = plugin;
                slot.ref_count = slot.ref_count.max(1);
            }
            None => {
                inner.by_path.insert(
                    path,
                    WasmPluginSlot {
                        plugin,
                        ref_count: 1,
                    },
                );
            }
        }
    }

    /// Records an active `.wasm` plugin associated with `fiber_id` in O(1) time,
    /// incrementing the reference count for its canonical path.
    pub fn record_for_fiber(&self, fiber_id: u64, plugin: ActiveWasmPlugin) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let path = plugin.path.clone();

        if let Some(prev_path) = inner.by_fiber.insert(fiber_id, path.clone()) {
            if prev_path == path {
                if let Some(slot) = inner.by_path.get_mut(&path) {
                    slot.plugin = plugin;
                    return;
                }
            } else {
                decrement_path_slot(&mut inner.by_path, &prev_path);
            }
        }

        match inner.by_path.get_mut(&path) {
            Some(slot) => {
                slot.plugin = plugin;
                slot.ref_count += 1;
            }
            None => {
                inner.by_path.insert(
                    path,
                    WasmPluginSlot {
                        plugin,
                        ref_count: 1,
                    },
                );
            }
        }
    }

    /// Removes the association for `fiber_id` in O(1) time, decrementing its path's
    /// reference count and evicting the [`ActiveWasmPlugin`] entry when the count reaches zero.
    pub fn remove_by_fiber(&self, fiber_id: u64) -> Option<ActiveWasmPlugin> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let path = inner.by_fiber.remove(&fiber_id)?;
        decrement_path_slot(&mut inner.by_path, &path)
    }

    /// Decrements the reference count for `path` in O(1) time and evicts the entry
    /// when its reference count reaches zero.
    pub fn remove(&self, path: &Path) -> Option<ActiveWasmPlugin> {
        let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner.by_path.contains_key(&canonical) {
            decrement_path_slot(&mut inner.by_path, &canonical)
        } else {
            decrement_path_slot(&mut inner.by_path, path)
        }
    }

    /// Looks up an active `.wasm` plugin by canonical or raw path in O(1) time.
    pub fn get(&self, path: &Path) -> Option<ActiveWasmPlugin> {
        let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner
            .by_path
            .get(&canonical)
            .or_else(|| inner.by_path.get(path))
            .map(|slot| slot.plugin.clone())
    }

    /// Looks up an active `.wasm` plugin by its owning `fiber_id` in O(1) time.
    pub fn get_by_fiber(&self, fiber_id: u64) -> Option<ActiveWasmPlugin> {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let path = inner.by_fiber.get(&fiber_id)?;
        inner.by_path.get(path).map(|slot| slot.plugin.clone())
    }

    /// Returns all recorded canonical `.wasm` paths in sorted order.
    pub fn paths(&self) -> Vec<PathBuf> {
        let mut paths: Vec<PathBuf> = self
            .inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .by_path
            .keys()
            .cloned()
            .collect();
        paths.sort();
        paths
    }

    /// Returns a snapshot of all recorded [`ActiveWasmPlugin`] entries.
    pub fn all(&self) -> Vec<ActiveWasmPlugin> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .by_path
            .values()
            .map(|slot| slot.plugin.clone())
            .collect()
    }

    /// Returns the number of recorded active `.wasm` plugins.
    pub fn len(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .by_path
            .len()
    }

    /// Returns `true` if no `.wasm` plugins are currently recorded.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn decrement_path_slot(
    by_path: &mut HashMap<PathBuf, WasmPluginSlot>,
    path: &Path,
) -> Option<ActiveWasmPlugin> {
    if let Some(slot) = by_path.get_mut(path) {
        if slot.ref_count > 1 {
            slot.ref_count -= 1;
            return None;
        }
    }
    by_path.remove(path).map(|slot| slot.plugin)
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
    cordis_core::is_forbidden_native_extension(specifier)
}

/// Returns whether `specifier` refers to a WebAssembly module.
pub fn is_wasm_specifier(specifier: &str) -> bool {
    cordis_core::is_wasm_path(specifier)
}

/// Native Rust implementation of [`SpecHostBoundary`] bridging `cordis-config-core`
/// to `cordis-core` and `cordis-group`.
///
/// Enforces WASM-only plugin loading in [`SpecHostBoundary::import_module`] and returns
/// a structured [`HostError`] from [`SpecHostBoundary::evaluate_expr`] when a `!!js`
/// expression is encountered without a configured WASM evaluator.
pub struct NativeSpecHost {
    group: Group,
    base_ctx: Context,
    effective_ctx: Context,
    active_isolates: ActiveIsolateMap,
    local_realms: HashMap<cordis_config_core::RealmId, RealmId>,
    global_realms: HashMap<(String, String), RealmId>,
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
        let base_ctx = group.ctx().clone();
        let effective_ctx = base_ctx.clone();
        Self {
            group,
            base_ctx,
            effective_ctx,
            active_isolates: Arc::new(Mutex::new(BTreeMap::new())),
            local_realms: HashMap::new(),
            global_realms: HashMap::new(),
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

    /// Attach a shared [`ActiveIsolateMap`] synchronized with the group's [`SpecSpawner`].
    pub fn with_active_isolates(mut self, isolates: ActiveIsolateMap) -> Self {
        self.active_isolates = isolates;
        self
    }

    /// Returns the effective [`Context`] with all applied [`IsolatePlan`] realms enforced.
    pub fn effective_ctx(&self) -> &Context {
        &self.effective_ctx
    }

    /// Returns the enforced [`RealmId`] for `service`, if isolated by an applied [`IsolatePlan`].
    pub fn isolated_realm(&self, service: &str) -> Option<RealmId> {
        self.active_isolates
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(service)
            .copied()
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
        for local in &plan.new_local_realms {
            self.local_realms.entry(local.realm_id).or_default();
        }
        for global in &plan.new_global_realms {
            let core_realm = *self
                .global_realms
                .entry((global.name.clone(), global.label.clone()))
                .or_default();
            self.local_realms.insert(global.realm_id, core_realm);
        }

        let mut next_isolates = BTreeMap::new();
        let mut next_ctx = self.base_ctx.clone();
        for (service, plan_realm_id) in &plan.new_own_entries {
            let core_realm = *self.local_realms.entry(*plan_realm_id).or_default();
            next_ctx = next_ctx.isolate_named(service.clone(), Some(core_realm));
            next_isolates.insert(service.clone(), core_realm);
        }

        self.effective_ctx = next_ctx;
        *self
            .active_isolates
            .lock()
            .unwrap_or_else(|e| e.into_inner()) = next_isolates;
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
    build_spec_spawner_with_isolates(components, Arc::new(Mutex::new(BTreeMap::new())))
}

pub(crate) fn build_spec_spawner_with_isolates(
    components: ComponentMap,
    active_isolates: ActiveIsolateMap,
) -> SpecSpawner {
    #[cfg(not(target_arch = "wasm32"))]
    {
        build_spec_spawner_with_wasm_and_isolates(
            components,
            None,
            WasmPluginTable::new(),
            None,
            active_isolates,
        )
    }
    #[cfg(target_arch = "wasm32")]
    {
        Arc::new(
            move |parent_ctx: &Context, decl: ConfigValue, _commit: CommitHook| {
                spawn_decl_fiber(parent_ctx, decl, &components, &active_isolates)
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
    build_spec_spawner_with_wasm_and_isolates(
        components,
        wasm_loader,
        wasm_plugins,
        base_dir,
        Arc::new(Mutex::new(BTreeMap::new())),
    )
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn build_spec_spawner_with_wasm_and_isolates(
    components: ComponentMap,
    wasm_loader: Option<WasmPluginLoader>,
    wasm_plugins: WasmPluginTable,
    base_dir: Option<PathBuf>,
    active_isolates: ActiveIsolateMap,
) -> SpecSpawner {
    let wasm = WasmSpawnerState {
        loader: Arc::new(Mutex::new(wasm_loader)),
        plugins: wasm_plugins,
        base_dir,
    };
    build_spec_spawner_internal(components, wasm, active_isolates)
}

#[cfg(not(target_arch = "wasm32"))]
fn build_spec_spawner_internal(
    components: ComponentMap,
    wasm: WasmSpawnerState,
    active_isolates: ActiveIsolateMap,
) -> SpecSpawner {
    Arc::new(
        move |parent_ctx: &Context, decl: ConfigValue, _commit: CommitHook| {
            spawn_decl_fiber(parent_ctx, decl, &components, &active_isolates, &wasm)
        },
    )
}

fn apply_active_isolates(parent_ctx: &Context, active_isolates: &ActiveIsolateMap) -> Context {
    let guard = active_isolates.lock().unwrap_or_else(|e| e.into_inner());
    let mut ctx = parent_ctx.clone();
    for (service, realm) in guard.iter() {
        ctx = ctx.isolate_named(service.clone(), Some(*realm));
    }
    ctx
}

#[cfg(not(target_arch = "wasm32"))]
fn parse_decl_inject(decl: &ConfigValue) -> Inject {
    let Some(raw) = decl.get("inject") else {
        return Inject::empty();
    };
    let value = match raw {
        ConfigValue::RawValue(inner) => inner.as_ref(),
        other => other,
    };
    let mut inject = Inject::empty();
    match value {
        ConfigValue::String(name) if !name.is_empty() => {
            inject = inject.with_name(name.clone());
        }
        ConfigValue::Array(items) => {
            for item in items {
                if let Some(name) = item.as_str() {
                    if !name.is_empty() {
                        inject = inject.with_name(name.to_owned());
                    }
                }
            }
        }
        ConfigValue::Object(entries) => {
            for (service, spec) in entries {
                if service.is_empty() {
                    continue;
                }
                match spec {
                    ConfigValue::Bool(false) | ConfigValue::Null => {}
                    ConfigValue::Bool(true) => {
                        inject = inject.with_name(service.clone());
                    }
                    ConfigValue::Object(_) => {
                        if matches!(spec.get("required"), Some(ConfigValue::Bool(false))) {
                            continue;
                        }
                        inject = inject.with_named_meta(service.clone(), spec.clone());
                    }
                    other => {
                        inject = inject.with_named_meta(service.clone(), other.clone());
                    }
                }
            }
        }
        _ => {}
    }
    inject
}

fn extract_group_items(decl: &ConfigValue) -> Vec<ConfigValue> {
    match decl.get("config") {
        Some(ConfigValue::RawValue(inner)) => match inner.as_ref() {
            ConfigValue::Array(items) => items.clone(),
            _ => Vec::new(),
        },
        Some(ConfigValue::Array(items)) => items.clone(),
        _ => Vec::new(),
    }
}

fn spawn_decl_fiber(
    parent_ctx: &Context,
    decl: ConfigValue,
    components: &ComponentMap,
    active_isolates: &ActiveIsolateMap,
    #[cfg(not(target_arch = "wasm32"))] wasm: &WasmSpawnerState,
) -> Result<Fiber, CoreError> {
    let effective_parent = apply_active_isolates(parent_ctx, active_isolates);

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
        return effective_parent.use_component_with(noop, Arc::new(decl), FiberOptions::default());
    }

    if name == GROUP_NAME {
        #[cfg(not(target_arch = "wasm32"))]
        let spawner = build_spec_spawner_internal(
            components.clone(),
            wasm.clone(),
            Arc::clone(active_isolates),
        );
        #[cfg(target_arch = "wasm32")]
        let spawner =
            build_spec_spawner_with_isolates(components.clone(), Arc::clone(active_isolates));
        let group_comp = Component::with_config::<ConfigValue, _>(move |ctx, cfg| {
            let group = Group::new(ctx.clone(), Arc::clone(&spawner));
            group.reconcile(extract_group_items(&cfg))?;
            let update_group = group.clone();
            let _update_sub = ctx.fiber().on_update(move |next_cfg, _next| {
                let update_group = update_group.clone();
                Box::pin(async move {
                    let next_decl = next_cfg
                        .downcast::<ConfigValue>()
                        .map_err(|_| CoreError::custom("group update config type mismatch"))?;
                    update_group.reconcile(extract_group_items(&next_decl))?;
                    Ok(())
                })
            })?;
            let teardown_group = group.clone();
            Ok(EffectOutput::async_disposer(move || {
                Box::pin(async move {
                    teardown_group.dispose().await;
                    Ok(())
                })
            }))
        })
        .with_name(GROUP_NAME);
        return effective_parent.use_component_with(
            group_comp,
            Arc::new(decl),
            FiberOptions::default(),
        );
    }

    if let Some(component) = components.get(&name) {
        return effective_parent.use_component_with(
            component,
            Arc::new(decl),
            FiberOptions::default(),
        );
    }

    #[cfg(not(target_arch = "wasm32"))]
    if is_wasm_specifier(&name) {
        let resolved_path = wasm.resolve_wasm_path(&name)?;
        let loader = wasm.get_or_init_loader()?;
        let inject = parse_decl_inject(&decl);
        let plugins_table = wasm.plugins.clone();
        let specifier = name.clone();
        let inject_for_exec = inject.clone();

        let wrapper = Component::from_executor(Arc::new(move |ctx, raw_config| {
            let resolved_path = resolved_path.clone();
            let loader = loader.clone();
            let plugins_table = plugins_table.clone();
            let specifier = specifier.clone();
            let inject_for_exec = inject_for_exec.clone();

            Box::pin(async move {
                let current_decl = raw_config
                    .downcast::<ConfigValue>()
                    .map_err(|_| CoreError::custom("wasm declaration config type mismatch"))?;

                if matches!(current_decl.get("disabled"), Some(ConfigValue::Bool(true))) {
                    return Ok(EffectOutput::None);
                }

                let current_inject = if current_decl.get("inject").is_some() {
                    parse_decl_inject(&current_decl)
                } else {
                    inject_for_exec
                };

                // Compile asynchronously via `tokio::fs` + `spawn_blocking` so we never block
                // the async executor thread.
                let compiled = loader
                    .compile_file_async(&resolved_path)
                    .await
                    .map_err(|err| CoreError::custom(format!("WASM_COMPILE_FAILED: {err}")))?;

                let wasm_config = match current_decl.get("config") {
                    Some(cfg_val) => {
                        let bytes = postcard::to_allocvec(cfg_val).map_err(|err| {
                            CoreError::custom(format!("WASM_CONFIG_ENCODE_FAILED: {err}"))
                        })?;
                        WasmPluginConfig::from_raw(bytes)
                    }
                    None => WasmPluginConfig::empty(),
                };

                let observer = WasmPluginObserver::new();
                let inner_component = loader.into_component_with_observer(
                    compiled,
                    current_inject,
                    Some(observer.clone()),
                );
                let canonical_path = tokio::fs::canonicalize(&resolved_path)
                    .await
                    .unwrap_or_else(|_| resolved_path.clone());

                let outer_fiber_id = ctx.fiber().id();
                let child_fiber = ctx.use_component_with(
                    inner_component.clone(),
                    Arc::new(wasm_config),
                    FiberOptions::default(),
                )?;

                match child_fiber.settle().await {
                    FiberSnapshot::Active => {
                        plugins_table.record_for_fiber(
                            outer_fiber_id,
                            ActiveWasmPlugin {
                                path: canonical_path,
                                specifier,
                                component: inner_component,
                                observer,
                            },
                        );
                    }
                    FiberSnapshot::Failed { reason } => {
                        let _ = child_fiber.dispose().await;
                        return Err(CoreError::custom(reason));
                    }
                    other => {
                        let _ = child_fiber.dispose().await;
                        return Err(CoreError::custom(format!(
                            "wasm plugin `{specifier}` failed to activate: {other:?}"
                        )));
                    }
                }

                Ok(EffectOutput::async_disposer(move || {
                    let plugins_table = plugins_table.clone();
                    let child_fiber = child_fiber.clone();
                    Box::pin(async move {
                        plugins_table.remove_by_fiber(outer_fiber_id);
                        let _ = child_fiber.dispose().await;
                        Ok(())
                    })
                }))
            })
        }))
        .with_name(name)
        .with_inject(inject);

        return effective_parent.use_component_with(
            wrapper,
            Arc::new(decl),
            FiberOptions::default(),
        );
    }

    Err(CoreError::custom(format!(
        "MODULE_NOT_FOUND: component `{name}` not registered"
    )))
}
