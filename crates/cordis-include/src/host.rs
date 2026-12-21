use cordis_core::lock::lock;
use std::any::Any;
use std::collections::{BTreeMap, HashMap, HashSet};
#[cfg(not(target_arch = "wasm32"))]
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use cordis_config_core::{
    ConfigValue, DiagnosticWarning, GROUP_NAME, GroupAction, HostError, IsolatePlan,
    IsolateSnapshot, IsolateTarget, ModuleHandle, PathSegment, SourceLocation, SpecHostBoundary,
    plan_isolate,
};
#[cfg(not(target_arch = "wasm32"))]
use cordis_core::integrity::{Blake3Hash, IntegrityError, IntegrityLedger};
use cordis_core::{
    Component, Context, CoreError, EffectOutput, Fiber, FiberOptions, FiberSnapshot, FiberState,
    Inject, RealmId, Service,
};
use cordis_fs::{Fs, FsIntercept, FsPermissionSet, PathInput, resolve_path};
use cordis_group::{CommitHook, Group, GroupCommitCallback, SpecSpawner};
#[cfg(not(target_arch = "wasm32"))]
use cordis_wasm_host::{
    WasmConfigFieldSchema, WasmConfigFieldType, WasmConfigSchema, WasmManifestLimits,
    WasmManifestSignature, WasmPluginConfig, WasmPluginLoader, WasmPluginManifest,
    WasmPluginObserver, WasmResourceLimits, decode_hex_bytes,
};
use url::Url;

/// Shared map of active service isolation realms enforced by [`NativeSpecHost`] and [`SpecSpawner`].
pub type ActiveIsolateMap = Arc<Mutex<BTreeMap<String, RealmId>>>;

/// Shared O(1) registry of named global isolation realms keyed by `(service_name, label)`.
pub(crate) type GlobalRealmMap = Arc<Mutex<HashMap<(String, String), RealmId>>>;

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
    /// Per-plugin [`WasmPluginManifest`] enforced on load and preserved across hot reloads.
    pub manifest: Arc<WasmPluginManifest>,
    /// Observer exposing the live `WasmPluginHandle` and `StoreDropTracker`.
    pub observer: WasmPluginObserver,
    /// BLAKE3 digest of the compiled `.wasm` bytes.
    pub digest: Blake3Hash,
    /// BLAKE3 key ID of the verified ML-DSA-65 signer, if signed.
    pub signer_key_id: Option<Blake3Hash>,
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
    ledger: IntegrityLedger,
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
        let path_str = path.to_string_lossy().into_owned();
        let digest = plugin.digest;
        let signer_key_id = plugin.signer_key_id;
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
        let _ = inner
            .ledger
            .append_postcard("include.wasm.load", &(path_str, digest, signer_key_id));
    }

    /// Records an active `.wasm` plugin associated with `fiber_id` in O(1) time,
    /// incrementing the reference count for its canonical path.
    pub fn record_for_fiber(&self, fiber_id: u64, plugin: ActiveWasmPlugin) {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let path = plugin.path.clone();
        let path_str = path.to_string_lossy().into_owned();
        let digest = plugin.digest;
        let signer_key_id = plugin.signer_key_id;

        if let Some(prev_path) = inner.by_fiber.insert(fiber_id, path.clone()) {
            if prev_path == path {
                if let Some(slot) = inner.by_path.get_mut(&path) {
                    slot.plugin = plugin;
                    let _ = inner
                        .ledger
                        .append_postcard("include.wasm.load", &(path_str, digest, signer_key_id));
                    return;
                }
            } else if let Some(evicted) = decrement_path_slot(&mut inner.by_path, &prev_path) {
                let evicted_path = evicted.path.to_string_lossy().into_owned();
                let _ = inner
                    .ledger
                    .append_postcard("include.wasm.unload", &(evicted_path, evicted.digest));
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
        let _ = inner
            .ledger
            .append_postcard("include.wasm.load", &(path_str, digest, signer_key_id));
    }

    /// Removes the association for `fiber_id` in O(1) time, decrementing its path's
    /// reference count and evicting the [`ActiveWasmPlugin`] entry when the count reaches zero.
    pub fn remove_by_fiber(&self, fiber_id: u64) -> Option<ActiveWasmPlugin> {
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let path = inner.by_fiber.remove(&fiber_id)?;
        let evicted = decrement_path_slot(&mut inner.by_path, &path);
        if let Some(ref plugin) = evicted {
            let evicted_path = plugin.path.to_string_lossy().into_owned();
            let _ = inner
                .ledger
                .append_postcard("include.wasm.unload", &(evicted_path, plugin.digest));
        }
        evicted
    }

    /// Decrements the reference count for `path` in O(1) time and evicts the entry
    /// when its reference count reaches zero.
    pub fn remove(&self, path: &Path) -> Option<ActiveWasmPlugin> {
        let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let evicted = if inner.by_path.contains_key(&canonical) {
            decrement_path_slot(&mut inner.by_path, &canonical)
        } else {
            decrement_path_slot(&mut inner.by_path, path)
        };
        if let Some(ref plugin) = evicted {
            let evicted_path = plugin.path.to_string_lossy().into_owned();
            let _ = inner
                .ledger
                .append_postcard("include.wasm.unload", &(evicted_path, plugin.digest));
        }
        evicted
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

    /// Returns a cloned snapshot of the plugin lifecycle [`IntegrityLedger`].
    pub fn ledger_snapshot(&self) -> IntegrityLedger {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .ledger
            .clone()
    }

    /// Returns the current head hash of the plugin lifecycle [`IntegrityLedger`] in O(1) time.
    pub fn ledger_head(&self) -> Blake3Hash {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .ledger
            .head()
    }

    /// Verifies the hash chain of the plugin lifecycle [`IntegrityLedger`].
    pub fn verify_ledger(&self) -> Result<(), IntegrityError> {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .ledger
            .verify()
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn decrement_path_slot(
    by_path: &mut HashMap<PathBuf, WasmPluginSlot>,
    path: &Path,
) -> Option<ActiveWasmPlugin> {
    if let Some(slot) = by_path.get_mut(path)
        && slot.ref_count > 1
    {
        slot.ref_count -= 1;
        return None;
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

    /// Validates all declarative `.wasm` manifest entries and their typed configs across
    /// `actions` (including nested `@cordisjs/group` declarations) BEFORE spawning the first plugin.
    #[cfg(not(target_arch = "wasm32"))]
    fn validate_wasm_group_actions(&self, actions: &[GroupAction]) -> Result<(), HostError> {
        for action in actions {
            match action {
                GroupAction::Create { config, .. } | GroupAction::Update { config, .. } => {
                    self.validate_decl_tree(config)?;
                }
                GroupAction::Remove { .. } => {}
            }
        }
        Ok(())
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn validate_decl_tree(&self, decl: &ConfigValue) -> Result<(), HostError> {
        let decl = unwrap_raw(decl);
        let name = decl
            .get("name")
            .and_then(ConfigValue::as_str)
            .unwrap_or_default();

        if matches!(decl.get("disabled"), Some(ConfigValue::Bool(true))) {
            return Ok(());
        }

        if name == GROUP_NAME {
            for item in extract_group_items(decl) {
                self.validate_decl_tree(&item)?;
            }
            return Ok(());
        }

        if !is_wasm_specifier(name) {
            return Ok(());
        }

        let manifest = parse_decl_wasm_manifest(decl)
            .map_err(|err| HostError::new("INVALID_WASM_MANIFEST", err.to_string()))?;

        if let Some(ref schema) = manifest.config_schema {
            validate_decl_wasm_config(name, decl.get("config"), schema)
                .map_err(|err| HostError::new("INVALID_WASM_CONFIG", err.to_string()))?;
        }

        if let Some(ref loader) = self.wasm_loader {
            loader
                .resolve_manifest_limits(&manifest)
                .map_err(|err| HostError::new("INVALID_WASM_MANIFEST", err.to_string()))?;
            loader
                .resolve_manifest_fs_scope(&manifest)
                .map_err(|err| HostError::new("INVALID_WASM_MANIFEST", err.to_string()))?;
        } else if let Some(ref overrides) = manifest.limits {
            WasmResourceLimits::default()
                .apply_manifest_limits(overrides)
                .map_err(|err| HostError::new("INVALID_WASM_MANIFEST", err.to_string()))?;
        }

        Ok(())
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
        #[cfg(not(target_arch = "wasm32"))]
        self.validate_wasm_group_actions(actions)?;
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
/// and applies full declarative spec semantics (`isolate`, `intercept`, `inject`,
/// live `disabled`, and `CommitHook` write-back).
pub fn build_spec_spawner(components: ComponentMap) -> SpecSpawner {
    build_spec_spawner_with_isolates(
        components,
        Arc::new(Mutex::new(BTreeMap::new())),
        Arc::new(Mutex::new(HashMap::new())),
        None,
    )
}

pub(crate) fn build_spec_spawner_with_isolates(
    components: ComponentMap,
    active_isolates: ActiveIsolateMap,
    global_realms: GlobalRealmMap,
    on_commit: Option<GroupCommitCallback>,
) -> SpecSpawner {
    #[cfg(not(target_arch = "wasm32"))]
    {
        build_spec_spawner_with_wasm_and_isolates(
            components,
            None,
            WasmPluginTable::new(),
            None,
            active_isolates,
            global_realms,
            on_commit,
        )
    }
    #[cfg(target_arch = "wasm32")]
    {
        Arc::new(
            move |parent_ctx: &Context, decl: ConfigValue, commit: CommitHook| {
                spawn_decl_fiber(
                    parent_ctx,
                    decl,
                    commit,
                    &components,
                    &active_isolates,
                    &global_realms,
                    &on_commit,
                )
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
        Arc::new(Mutex::new(HashMap::new())),
        None,
    )
}

#[cfg(not(target_arch = "wasm32"))]
pub(crate) fn build_spec_spawner_with_wasm_and_isolates(
    components: ComponentMap,
    wasm_loader: Option<WasmPluginLoader>,
    wasm_plugins: WasmPluginTable,
    base_dir: Option<PathBuf>,
    active_isolates: ActiveIsolateMap,
    global_realms: GlobalRealmMap,
    on_commit: Option<GroupCommitCallback>,
) -> SpecSpawner {
    let wasm = WasmSpawnerState {
        loader: Arc::new(Mutex::new(wasm_loader)),
        plugins: wasm_plugins,
        base_dir,
    };
    build_spec_spawner_internal(components, wasm, active_isolates, global_realms, on_commit)
}

#[cfg(not(target_arch = "wasm32"))]
fn build_spec_spawner_internal(
    components: ComponentMap,
    wasm: WasmSpawnerState,
    active_isolates: ActiveIsolateMap,
    global_realms: GlobalRealmMap,
    on_commit: Option<GroupCommitCallback>,
) -> SpecSpawner {
    Arc::new(
        move |parent_ctx: &Context, decl: ConfigValue, commit: CommitHook| {
            spawn_decl_fiber(
                parent_ctx,
                decl,
                commit,
                &components,
                &active_isolates,
                &global_realms,
                &on_commit,
                &wasm,
            )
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

fn unwrap_raw(value: &ConfigValue) -> &ConfigValue {
    match value {
        ConfigValue::RawValue(inner) => unwrap_raw(inner),
        other => other,
    }
}

/// Parses a declarative `.wasm` config entry into a validated [`WasmPluginManifest`].
///
/// Recognizes `inject`, `events` (or `allowed_events`), `fs_root` (or `fsRoot`),
/// `limits`, `config_schema` (or `configSchema`), `sha256` (or `expected_sha256`),
/// and `signature`.
#[cfg(not(target_arch = "wasm32"))]
pub fn parse_decl_wasm_manifest(decl: &ConfigValue) -> Result<WasmPluginManifest, CoreError> {
    let decl = unwrap_raw(decl);
    let specifier = decl
        .get("name")
        .and_then(ConfigValue::as_str)
        .unwrap_or_default();
    let logical_name = decl
        .get("id")
        .and_then(ConfigValue::as_str)
        .filter(|s| !s.trim().is_empty())
        .unwrap_or(specifier);

    let inject = parse_decl_inject(decl);
    let mut manifest = WasmPluginManifest::new(logical_name).with_inject(inject.names());

    if let Some(events_raw) = decl.get("events").or_else(|| decl.get("allowed_events")) {
        let events_val = unwrap_raw(events_raw);
        match events_val {
            ConfigValue::Null => {}
            ConfigValue::String(topic) => {
                let trimmed = topic.trim();
                if trimmed.is_empty() {
                    return Err(CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `events` topic cannot be empty"
                    )));
                }
                manifest.allowed_events.insert(trimmed.to_owned());
            }
            ConfigValue::Array(items) => {
                for item in items {
                    let Some(topic) = unwrap_raw(item).as_str() else {
                        return Err(CoreError::custom(format!(
                            "wasm plugin `{specifier}`: `events` entries must be non-empty strings"
                        )));
                    };
                    let trimmed = topic.trim();
                    if trimmed.is_empty() {
                        return Err(CoreError::custom(format!(
                            "wasm plugin `{specifier}`: `events` entries must be non-empty strings"
                        )));
                    }
                    manifest.allowed_events.insert(trimmed.to_owned());
                }
            }
            _ => {
                return Err(CoreError::custom(format!(
                    "wasm plugin `{specifier}`: `events` must be a string or list of event topic strings"
                )));
            }
        }
    }

    if let Some(fs_root_raw) = decl.get("fs_root").or_else(|| decl.get("fsRoot")) {
        let fs_root_val = unwrap_raw(fs_root_raw);
        match fs_root_val {
            ConfigValue::Null => {}
            ConfigValue::String(root) => {
                let trimmed = root.trim();
                if trimmed.is_empty() {
                    return Err(CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `fs_root` cannot be empty"
                    )));
                }
                manifest.fs_root = Some(trimmed.to_owned());
            }
            _ => {
                return Err(CoreError::custom(format!(
                    "wasm plugin `{specifier}`: `fs_root` must be a string path"
                )));
            }
        }
    }

    if let Some(limits_raw) = decl.get("limits") {
        let limits_val = unwrap_raw(limits_raw);
        match limits_val {
            ConfigValue::Null => {}
            ConfigValue::Object(entries) => {
                manifest.limits = Some(parse_decl_manifest_limits(specifier, entries.as_slice())?);
            }
            _ => {
                return Err(CoreError::custom(format!(
                    "wasm plugin `{specifier}`: `limits` must be an object"
                )));
            }
        }
    }

    if let Some(schema_raw) = decl
        .get("config_schema")
        .or_else(|| decl.get("configSchema"))
    {
        let schema_val = unwrap_raw(schema_raw);
        match schema_val {
            ConfigValue::Null => {}
            ConfigValue::Object(entries) => {
                manifest.config_schema =
                    Some(parse_decl_config_schema(specifier, entries.as_slice())?);
            }
            _ => {
                return Err(CoreError::custom(format!(
                    "wasm plugin `{specifier}`: `config_schema` must be an object"
                )));
            }
        }
    }

    if let Some(blake3_raw) = decl.get("blake3").or_else(|| decl.get("expected_blake3")) {
        let blake3_val = unwrap_raw(blake3_raw);
        match blake3_val {
            ConfigValue::Null => {}
            ConfigValue::String(hex) => {
                manifest.expected_blake3 = Some(hex.trim().to_ascii_lowercase());
            }
            _ => {
                return Err(CoreError::custom(format!(
                    "wasm plugin `{specifier}`: `blake3` must be a 64-character hex string"
                )));
            }
        }
    }

    if let Some(sha_raw) = decl.get("sha256").or_else(|| decl.get("expected_sha256")) {
        let sha_val = unwrap_raw(sha_raw);
        match sha_val {
            ConfigValue::Null => {}
            ConfigValue::String(hex) => {
                manifest.expected_sha256 = Some(hex.trim().to_ascii_lowercase());
            }
            _ => {
                return Err(CoreError::custom(format!(
                    "wasm plugin `{specifier}`: `sha256` must be a 64-character hex string"
                )));
            }
        }
    }

    if let Some(sig_raw) = decl.get("signature") {
        let sig_val = unwrap_raw(sig_raw);
        match sig_val {
            ConfigValue::Null => {}
            ConfigValue::Object(_) => {
                let algorithm = sig_val
                    .get("algorithm")
                    .and_then(|v| unwrap_raw(v).as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| {
                        CoreError::custom(format!(
                            "wasm plugin `{specifier}`: `signature.algorithm` must be a non-empty string"
                        ))
                    })?
                    .to_owned();
                let public_key_hex = sig_val
                    .get("public_key")
                    .or_else(|| sig_val.get("publicKey"))
                    .and_then(|v| unwrap_raw(v).as_str())
                    .ok_or_else(|| {
                        CoreError::custom(format!(
                            "wasm plugin `{specifier}`: `signature.public_key` must be a hex string"
                        ))
                    })?;
                let signature_hex = sig_val
                    .get("signature")
                    .and_then(|v| unwrap_raw(v).as_str())
                    .ok_or_else(|| {
                        CoreError::custom(format!(
                            "wasm plugin `{specifier}`: `signature.signature` must be a hex string"
                        ))
                    })?;
                let public_key = decode_hex_bytes(public_key_hex).map_err(|err| {
                    CoreError::custom(format!(
                        "wasm plugin `{specifier}`: invalid `signature.public_key`: {err}"
                    ))
                })?;
                let signature = decode_hex_bytes(signature_hex).map_err(|err| {
                    CoreError::custom(format!(
                        "wasm plugin `{specifier}`: invalid `signature.signature`: {err}"
                    ))
                })?;
                manifest.signature = Some(WasmManifestSignature {
                    algorithm,
                    public_key,
                    signature,
                });
            }
            _ => {
                return Err(CoreError::custom(format!(
                    "wasm plugin `{specifier}`: `signature` must be an object"
                )));
            }
        }
    }

    manifest
        .validate()
        .map_err(|err| CoreError::custom(format!("wasm plugin `{specifier}`: {err}")))?;
    Ok(manifest)
}

#[cfg(not(target_arch = "wasm32"))]
fn parse_non_negative_u64(specifier: &str, key: &str, val: &ConfigValue) -> Result<u64, CoreError> {
    match unwrap_raw(val) {
        ConfigValue::Int(n) if *n >= 0 => Ok(*n as u64),
        ConfigValue::Int(n) => Err(CoreError::custom(format!(
            "wasm plugin `{specifier}`: `limits.{key}` must be non-negative, got {n}"
        ))),
        other => Err(CoreError::custom(format!(
            "wasm plugin `{specifier}`: `limits.{key}` must be an integer, got {}",
            other.kind()
        ))),
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn parse_decl_manifest_limits(
    specifier: &str,
    entries: &[(String, ConfigValue)],
) -> Result<WasmManifestLimits, CoreError> {
    let mut limits = WasmManifestLimits::default();
    for (key, val) in entries {
        if matches!(unwrap_raw(val), ConfigValue::Null) {
            continue;
        }
        let n = parse_non_negative_u64(specifier, key, val)?;
        match key.as_str() {
            "max_memory_bytes" => {
                limits.max_memory_bytes = Some(usize::try_from(n).map_err(|_| {
                    CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `limits.max_memory_bytes` out of range"
                    ))
                })?);
            }
            "max_payload_bytes" => {
                limits.max_payload_bytes = Some(usize::try_from(n).map_err(|_| {
                    CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `limits.max_payload_bytes` out of range"
                    ))
                })?);
            }
            "max_subscriptions" => {
                limits.max_subscriptions = Some(usize::try_from(n).map_err(|_| {
                    CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `limits.max_subscriptions` out of range"
                    ))
                })?);
            }
            "max_event_hops" => {
                limits.max_event_hops = Some(u8::try_from(n).map_err(|_| {
                    CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `limits.max_event_hops` out of range (max 255)"
                    ))
                })?);
            }
            "max_routes_per_plugin" => {
                limits.max_routes_per_plugin = Some(usize::try_from(n).map_err(|_| {
                    CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `limits.max_routes_per_plugin` out of range"
                    ))
                })?);
            }
            "max_active_timers" => {
                limits.max_active_timers = Some(usize::try_from(n).map_err(|_| {
                    CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `limits.max_active_timers` out of range"
                    ))
                })?);
            }
            "min_timer_interval_ms" => {
                limits.min_timer_interval_ms = Some(n);
            }
            "event_queue_capacity" => {
                limits.event_queue_capacity = Some(usize::try_from(n).map_err(|_| {
                    CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `limits.event_queue_capacity` out of range"
                    ))
                })?);
            }
            "max_concurrent_instances" => {
                limits.max_concurrent_instances = Some(usize::try_from(n).map_err(|_| {
                    CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `limits.max_concurrent_instances` out of range"
                    ))
                })?);
            }
            "max_table_elements" => {
                limits.max_table_elements = Some(u32::try_from(n).map_err(|_| {
                    CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `limits.max_table_elements` out of range"
                    ))
                })?);
            }
            "max_instances" => {
                limits.max_instances = Some(usize::try_from(n).map_err(|_| {
                    CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `limits.max_instances` out of range"
                    ))
                })?);
            }
            "max_tables" => {
                limits.max_tables = Some(usize::try_from(n).map_err(|_| {
                    CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `limits.max_tables` out of range"
                    ))
                })?);
            }
            "max_memories" => {
                limits.max_memories = Some(usize::try_from(n).map_err(|_| {
                    CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `limits.max_memories` out of range"
                    ))
                })?);
            }
            "initial_fuel" => {
                limits.initial_fuel = Some(n);
            }
            "dispose_fuel" => {
                limits.dispose_fuel = Some(n);
            }
            "epoch_deadline" => {
                limits.epoch_deadline = Some(n);
            }
            unknown => {
                return Err(CoreError::custom(format!(
                    "wasm plugin `{specifier}`: unknown limit field `limits.{unknown}`"
                )));
            }
        }
    }
    limits
        .validate()
        .map_err(|err| CoreError::custom(format!("wasm plugin `{specifier}`: {err}")))?;
    Ok(limits)
}

#[cfg(not(target_arch = "wasm32"))]
fn parse_decl_field_schema(
    specifier: &str,
    field_name: &str,
    val: &ConfigValue,
) -> Result<WasmConfigFieldSchema, CoreError> {
    match unwrap_raw(val) {
        ConfigValue::String(ty) => {
            let field_type = WasmConfigFieldType::parse(ty).ok_or_else(|| {
                CoreError::custom(format!(
                    "wasm plugin `{specifier}`: unknown config_schema type {ty:?} for field `{field_name}`"
                ))
            })?;
            Ok(WasmConfigFieldSchema::optional(field_type))
        }
        ConfigValue::Object(_) => {
            let ty_str = val
                .get("type")
                .and_then(|v| unwrap_raw(v).as_str())
                .ok_or_else(|| {
                    CoreError::custom(format!(
                        "wasm plugin `{specifier}`: config_schema field `{field_name}` requires a `type` string"
                    ))
                })?;
            let field_type = WasmConfigFieldType::parse(ty_str).ok_or_else(|| {
                CoreError::custom(format!(
                    "wasm plugin `{specifier}`: unknown config_schema type {ty_str:?} for field `{field_name}`"
                ))
            })?;
            let required = match val.get("required").map(unwrap_raw) {
                None | Some(ConfigValue::Null) => false,
                Some(ConfigValue::Bool(b)) => *b,
                Some(other) => {
                    return Err(CoreError::custom(format!(
                        "wasm plugin `{specifier}`: config_schema field `{field_name}.required` must be a boolean, got {}",
                        other.kind()
                    )));
                }
            };
            Ok(WasmConfigFieldSchema {
                field_type,
                required,
            })
        }
        other => Err(CoreError::custom(format!(
            "wasm plugin `{specifier}`: config_schema field `{field_name}` must be a type string or object, got {}",
            other.kind()
        ))),
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn parse_decl_config_schema(
    specifier: &str,
    entries: &[(String, ConfigValue)],
) -> Result<WasmConfigSchema, CoreError> {
    let mut schema = WasmConfigSchema::new();
    let has_fields_key = entries.iter().any(|(k, _)| k == "fields");

    for (key, val) in entries {
        if key == "strict" {
            match unwrap_raw(val) {
                ConfigValue::Bool(b) => schema.strict = *b,
                ConfigValue::Null => {}
                other => {
                    return Err(CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `config_schema.strict` must be a boolean, got {}",
                        other.kind()
                    )));
                }
            }
            continue;
        }
        if has_fields_key {
            if key == "fields" {
                let ConfigValue::Object(field_entries) = unwrap_raw(val) else {
                    return Err(CoreError::custom(format!(
                        "wasm plugin `{specifier}`: `config_schema.fields` must be an object"
                    )));
                };
                for (field_name, field_spec) in field_entries.as_slice() {
                    let parsed = parse_decl_field_schema(specifier, field_name, field_spec)?;
                    schema.fields.insert(field_name.clone(), parsed);
                }
            } else {
                return Err(CoreError::custom(format!(
                    "wasm plugin `{specifier}`: unknown key `config_schema.{key}`"
                )));
            }
        } else {
            let parsed = parse_decl_field_schema(specifier, key, val)?;
            schema.fields.insert(key.clone(), parsed);
        }
    }

    schema
        .validate()
        .map_err(|err| CoreError::custom(format!("wasm plugin `{specifier}`: {err}")))?;
    Ok(schema)
}

/// Validates a declarative `.wasm` plugin's `config` value against its [`WasmConfigSchema`]
/// BEFORE `postcard::to_allocvec` encoding and before plugin instantiation.
#[cfg(not(target_arch = "wasm32"))]
pub fn validate_decl_wasm_config(
    specifier: &str,
    config: Option<&ConfigValue>,
    schema: &WasmConfigSchema,
) -> Result<(), CoreError> {
    let unwrapped = config.map(unwrap_raw);
    match unwrapped {
        None | Some(ConfigValue::Null) => {
            for (field, spec) in &schema.fields {
                if spec.required {
                    return Err(CoreError::custom(format!(
                        "wasm plugin `{specifier}`: missing required config field `{field}` (expected {})",
                        spec.field_type.as_str()
                    )));
                }
            }
            Ok(())
        }
        Some(ConfigValue::Object(entries)) => {
            // Check required fields in O(1) via ConfigObject::get / slice lookup.
            for (field, spec) in &schema.fields {
                if spec.required {
                    match entries.get(field) {
                        None | Some(ConfigValue::Null) => {
                            return Err(CoreError::custom(format!(
                                "wasm plugin `{specifier}`: missing required config field `{field}` (expected {})",
                                spec.field_type.as_str()
                            )));
                        }
                        Some(_) => {}
                    }
                }
            }
            for (key, val) in entries.as_slice() {
                let val = unwrap_raw(val);
                if let Some(spec) = schema.fields.get(key) {
                    if matches!(val, ConfigValue::Null) {
                        if spec.required {
                            return Err(CoreError::custom(format!(
                                "wasm plugin `{specifier}`: required config field `{key}` cannot be null"
                            )));
                        }
                        continue;
                    }
                    if !matches_field_type(val, spec.field_type) {
                        return Err(CoreError::custom(format!(
                            "wasm plugin `{specifier}`: config field `{key}` expected {}, got {}",
                            spec.field_type.as_str(),
                            val.kind()
                        )));
                    }
                } else if schema.strict {
                    return Err(CoreError::custom(format!(
                        "wasm plugin `{specifier}`: unknown config field `{key}` rejected by strict config_schema"
                    )));
                }
            }
            Ok(())
        }
        Some(other) => Err(CoreError::custom(format!(
            "wasm plugin `{specifier}`: config must be an object when `config_schema` is declared, got {}",
            other.kind()
        ))),
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn matches_field_type(value: &ConfigValue, expected: WasmConfigFieldType) -> bool {
    match expected {
        WasmConfigFieldType::String => matches!(value, ConfigValue::String(_)),
        WasmConfigFieldType::Int => matches!(value, ConfigValue::Int(_)),
        WasmConfigFieldType::Float => {
            matches!(value, ConfigValue::Float(_) | ConfigValue::Int(_))
        }
        WasmConfigFieldType::Number => {
            matches!(value, ConfigValue::Int(_) | ConfigValue::Float(_))
        }
        WasmConfigFieldType::Bool => matches!(value, ConfigValue::Bool(_)),
        WasmConfigFieldType::Array => matches!(value, ConfigValue::Array(_)),
        WasmConfigFieldType::Object => matches!(value, ConfigValue::Object(_)),
        WasmConfigFieldType::Any => true,
    }
}

fn parse_decl_inject(decl: &ConfigValue) -> Inject {
    let Some(raw) = decl.get("inject") else {
        return Inject::empty();
    };
    let value = unwrap_raw(raw);
    let mut inject = Inject::empty();
    match value {
        ConfigValue::String(name) if !name.is_empty() => {
            inject = inject.with_name(name.clone());
        }
        ConfigValue::Array(items) => {
            for item in items {
                if let Some(name) = unwrap_raw(item).as_str()
                    && !name.is_empty()
                {
                    inject = inject.with_name(name.to_owned());
                }
            }
        }
        ConfigValue::Object(entries) => {
            for (service, raw_spec) in entries {
                if service.is_empty() {
                    continue;
                }
                let spec = unwrap_raw(raw_spec);
                match spec {
                    ConfigValue::Bool(false) | ConfigValue::Null => {}
                    ConfigValue::Bool(true) => {
                        inject = inject.with_name(service.clone());
                    }
                    ConfigValue::Object(_) => {
                        if matches!(
                            spec.get("required").map(unwrap_raw),
                            Some(ConfigValue::Bool(false))
                        ) {
                            continue;
                        }
                        if service == Fs::NAME
                            && let Ok(fs_intercept) = parse_fs_intercept(spec)
                        {
                            inject = inject.with_named_meta(service.clone(), fs_intercept);
                        } else {
                            inject = inject.with_named_meta(service.clone(), spec.clone());
                        }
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

fn merge_component_inject(component_inject: &Inject, decl_inject: Inject) -> Inject {
    let decl_names = decl_inject.names();
    if decl_names.is_empty() {
        return component_inject.clone();
    }
    let mut merged = decl_inject;
    for name in component_inject.names() {
        if !merged.contains(&name) {
            merged = merged.with_name(name);
        }
    }
    merged
}

fn is_decl_disabled(decl: &ConfigValue) -> bool {
    matches!(
        decl.get("disabled").map(unwrap_raw),
        Some(ConfigValue::Bool(true))
    )
}

fn decl_name(decl: &ConfigValue) -> String {
    decl.get("name")
        .and_then(|v| unwrap_raw(v).as_str())
        .unwrap_or_default()
        .to_owned()
}

fn parse_decl_isolate(decl: &ConfigValue) -> Result<BTreeMap<String, IsolateTarget>, CoreError> {
    let mut out = BTreeMap::new();
    let Some(raw) = decl.get("isolate") else {
        return Ok(out);
    };
    match unwrap_raw(raw) {
        ConfigValue::Null => Ok(out),
        ConfigValue::Object(entries) => {
            for (service, raw_target) in entries {
                if service.is_empty() {
                    continue;
                }
                match unwrap_raw(raw_target) {
                    ConfigValue::Null | ConfigValue::Bool(false) => {}
                    ConfigValue::Bool(true) => {
                        out.insert(service.clone(), IsolateTarget::Local);
                    }
                    ConfigValue::String(label) if !label.trim().is_empty() => {
                        out.insert(service.clone(), IsolateTarget::Global(label.clone()));
                    }
                    ConfigValue::String(_) => {
                        return Err(CoreError::custom(format!(
                            "isolate.{service} label must not be empty"
                        )));
                    }
                    other => {
                        return Err(CoreError::custom(format!(
                            "isolate.{service} must be a boolean or non-empty string, got {}",
                            other.kind()
                        )));
                    }
                }
            }
            Ok(out)
        }
        other => Err(CoreError::custom(format!(
            "isolate must be an object, got {}",
            other.kind()
        ))),
    }
}

struct SpecIsolateState {
    global_realms: GlobalRealmMap,
    local_plan_ids: BTreeMap<String, cordis_config_core::RealmId>,
    global_plan_ids: BTreeMap<(String, String), cordis_config_core::RealmId>,
    plan_to_core: HashMap<cordis_config_core::RealmId, RealmId>,
    current_own_entries: BTreeMap<String, cordis_config_core::RealmId>,
    spec_plan_realm_id: cordis_config_core::RealmId,
    next_plan_realm_id: cordis_config_core::RealmId,
}

impl SpecIsolateState {
    fn new(global_realms: GlobalRealmMap) -> Self {
        let mut plan_to_core = HashMap::new();
        plan_to_core.insert(1, RealmId::new());
        Self {
            global_realms,
            local_plan_ids: BTreeMap::new(),
            global_plan_ids: BTreeMap::new(),
            plan_to_core,
            current_own_entries: BTreeMap::new(),
            spec_plan_realm_id: 1,
            next_plan_realm_id: 2,
        }
    }

    fn apply(&mut self, base_ctx: &Context, decl: &ConfigValue) -> Result<Context, CoreError> {
        let spec_isolate = parse_decl_isolate(decl)?;
        let snapshot = IsolateSnapshot {
            parent_map: BTreeMap::new(),
            old_map: self.current_own_entries.clone(),
            spec_isolate,
            existing_local_realms: self.local_plan_ids.clone(),
            existing_global_realms: self.global_plan_ids.clone(),
            spec_realm: self.spec_plan_realm_id,
            next_realm_id: self.next_plan_realm_id,
            providers: BTreeMap::new(),
        };
        let plan = plan_isolate(&snapshot);

        for local in &plan.new_local_realms {
            self.next_plan_realm_id = self.next_plan_realm_id.max(local.realm_id + 1);
            self.local_plan_ids
                .insert(local.name.clone(), local.realm_id);
            self.plan_to_core.entry(local.realm_id).or_default();
        }
        for global in &plan.new_global_realms {
            self.next_plan_realm_id = self.next_plan_realm_id.max(global.realm_id + 1);
            let core_realm = *lock(&self.global_realms)
                .entry((global.name.clone(), global.label.clone()))
                .or_default();
            self.global_plan_ids
                .insert((global.name.clone(), global.label.clone()), global.realm_id);
            self.plan_to_core.insert(global.realm_id, core_realm);
        }

        let mut next_ctx = base_ctx.clone();
        for (service, plan_realm_id) in &plan.new_own_entries {
            let core_realm = *self.plan_to_core.entry(*plan_realm_id).or_default();
            next_ctx = next_ctx.isolate_named(service.clone(), Some(core_realm));
        }
        self.current_own_entries = plan.new_own_entries;
        Ok(next_ctx)
    }
}

fn parse_fs_permission_token(token: &str) -> Result<FsPermissionSet, CoreError> {
    match token.trim().to_ascii_lowercase().as_str() {
        "read" | "r" => Ok(FsPermissionSet::READ),
        "write" | "w" => Ok(FsPermissionSet::WRITE),
        "watch" => Ok(FsPermissionSet::WATCH),
        "read_watch" | "read-watch" => Ok(FsPermissionSet::READ_WATCH),
        "rw" | "read_write" | "read-write" => Ok(FsPermissionSet::READ | FsPermissionSet::WRITE),
        "all" | "*" => Ok(FsPermissionSet::ALL),
        "none" => Ok(FsPermissionSet::NONE),
        other => Err(CoreError::custom(format!(
            "intercept.std:fs: unknown permission `{other}`"
        ))),
    }
}

fn parse_fs_permissions(val: &ConfigValue) -> Result<FsPermissionSet, CoreError> {
    match unwrap_raw(val) {
        ConfigValue::Null => Ok(FsPermissionSet::ALL),
        ConfigValue::String(s) => parse_fs_permission_token(s),
        ConfigValue::Array(items) => {
            let mut perms = FsPermissionSet::NONE;
            for item in items {
                let Some(token) = unwrap_raw(item).as_str() else {
                    return Err(CoreError::custom(
                        "intercept.std:fs: `permissions` entries must be strings",
                    ));
                };
                perms |= parse_fs_permission_token(token)?;
            }
            Ok(perms)
        }
        other => Err(CoreError::custom(format!(
            "intercept.std:fs: `permissions` must be a string or array, got {}",
            other.kind()
        ))),
    }
}

fn normalize_fs_dir_url(raw: &str) -> Result<Url, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err(CoreError::custom(
            "intercept.std:fs: path/URL cannot be empty",
        ));
    }
    let mut url = resolve_path(PathInput::from(trimmed), None).map_err(|err| {
        CoreError::custom(format!("intercept.std:fs: invalid path `{trimmed}`: {err}"))
    })?;
    url.set_query(None);
    url.set_fragment(None);
    if !url.path().ends_with('/') {
        let mut path = url.path().to_owned();
        path.push('/');
        url.set_path(&path);
    }
    Ok(url)
}

fn normalize_fs_rule_prefix(raw: &str) -> Result<String, CoreError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || cordis_core::is_scheme_only(trimmed) || trimmed.contains("://") {
        return Ok(trimmed.to_owned());
    }
    let url = normalize_fs_dir_url(trimmed)?;
    Ok(url.as_str().to_owned())
}

fn parse_fs_intercept(spec: &ConfigValue) -> Result<FsIntercept, CoreError> {
    let spec = unwrap_raw(spec);
    match spec {
        ConfigValue::Null => Ok(FsIntercept::unrestricted()),
        ConfigValue::String(root) => {
            let url = normalize_fs_dir_url(root)?;
            Ok(FsIntercept::allow(url.as_str(), FsPermissionSet::ALL).with_base_url(url))
        }
        ConfigValue::Object(_) => {
            if matches!(
                spec.get("deny_all")
                    .or_else(|| spec.get("denyAll"))
                    .map(unwrap_raw),
                Some(ConfigValue::Bool(true))
            ) {
                return Ok(FsIntercept::deny_all());
            }

            let readonly = matches!(
                spec.get("readonly")
                    .or_else(|| spec.get("readOnly"))
                    .map(unwrap_raw),
                Some(ConfigValue::Bool(true))
            );
            let default_perms = match spec.get("permissions") {
                Some(val) => parse_fs_permissions(val)?,
                None if readonly => FsPermissionSet::READ_WATCH,
                None => FsPermissionSet::ALL,
            };

            let mut intercept = FsIntercept::unrestricted();
            let mut explicit_base_url = false;

            if let Some(base_raw) = spec.get("base_url").or_else(|| spec.get("baseUrl")) {
                match unwrap_raw(base_raw) {
                    ConfigValue::Null => {}
                    ConfigValue::String(s) => {
                        intercept = intercept.with_base_url(normalize_fs_dir_url(s)?);
                        explicit_base_url = true;
                    }
                    other => {
                        return Err(CoreError::custom(format!(
                            "intercept.std:fs: `base_url` must be a string, got {}",
                            other.kind()
                        )));
                    }
                }
            }

            if let Some(root_raw) = spec.get("root") {
                match unwrap_raw(root_raw) {
                    ConfigValue::Null => {}
                    ConfigValue::String(s) => {
                        let url = normalize_fs_dir_url(s)?;
                        intercept = intercept.with_rule(url.as_str(), default_perms);
                        if !explicit_base_url {
                            intercept = intercept.with_base_url(url);
                        }
                    }
                    other => {
                        return Err(CoreError::custom(format!(
                            "intercept.std:fs: `root` must be a string, got {}",
                            other.kind()
                        )));
                    }
                }
            }

            if let Some(prefix_raw) = spec.get("prefix") {
                match unwrap_raw(prefix_raw) {
                    ConfigValue::Null => {}
                    ConfigValue::String(s) => {
                        let prefix = normalize_fs_rule_prefix(s)?;
                        intercept = intercept.with_rule(prefix, default_perms);
                    }
                    other => {
                        return Err(CoreError::custom(format!(
                            "intercept.std:fs: `prefix` must be a string, got {}",
                            other.kind()
                        )));
                    }
                }
            }

            if let Some(scheme_raw) = spec.get("scheme") {
                match unwrap_raw(scheme_raw) {
                    ConfigValue::Null => {}
                    ConfigValue::String(s) if !s.trim().is_empty() => {
                        intercept = intercept.with_scheme(s.trim(), default_perms);
                    }
                    other => {
                        return Err(CoreError::custom(format!(
                            "intercept.std:fs: `scheme` must be a non-empty string, got {}",
                            other.kind()
                        )));
                    }
                }
            }

            if let Some(rules_raw) = spec.get("rules") {
                match unwrap_raw(rules_raw) {
                    ConfigValue::Null => {}
                    ConfigValue::Array(items) => {
                        for item in items {
                            let item = unwrap_raw(item);
                            if item.as_object().is_none() {
                                return Err(CoreError::custom(
                                    "intercept.std:fs: each entry in `rules` must be an object",
                                ));
                            }
                            let prefix_str = item
                                .get("prefix")
                                .and_then(|v| unwrap_raw(v).as_str())
                                .ok_or_else(|| {
                                    CoreError::custom(
                                        "intercept.std:fs: rule requires a `prefix` string",
                                    )
                                })?;
                            let prefix = normalize_fs_rule_prefix(prefix_str)?;
                            let perms = match item.get("permissions") {
                                Some(p) => parse_fs_permissions(p)?,
                                None => default_perms,
                            };
                            intercept = intercept.with_rule(prefix, perms);
                        }
                    }
                    other => {
                        return Err(CoreError::custom(format!(
                            "intercept.std:fs: `rules` must be an array, got {}",
                            other.kind()
                        )));
                    }
                }
            }

            Ok(intercept)
        }
        other => Err(CoreError::custom(format!(
            "intercept.std:fs must be an object or root path string, got {}",
            other.kind()
        ))),
    }
}

fn apply_decl_intercepts(ctx: &Context, decl: &ConfigValue) -> Result<Context, CoreError> {
    let Some(raw) = decl.get("intercept") else {
        return Ok(ctx.clone());
    };
    match unwrap_raw(raw) {
        ConfigValue::Null => Ok(ctx.clone()),
        ConfigValue::Object(entries) => {
            let mut next_ctx = ctx.clone();
            for (service, raw_meta) in entries {
                if service.is_empty() {
                    continue;
                }
                let meta = unwrap_raw(raw_meta);
                if matches!(meta, ConfigValue::Null) {
                    continue;
                }
                if service == Fs::NAME {
                    let fs_intercept = parse_fs_intercept(meta)?;
                    next_ctx = next_ctx.intercept_named(Fs::NAME, fs_intercept);
                } else {
                    next_ctx = next_ctx.intercept_named(service.clone(), meta.clone());
                    next_ctx = next_ctx.intercept_named(service.clone(), Some(meta.clone()));
                }
            }
            Ok(next_ctx)
        }
        other => Err(CoreError::custom(format!(
            "intercept must be an object, got {}",
            other.kind()
        ))),
    }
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

#[derive(Clone)]
struct SpecRuntimeEnv {
    components: ComponentMap,
    active_isolates: ActiveIsolateMap,
    global_realms: GlobalRealmMap,
    on_commit: Option<GroupCommitCallback>,
    #[cfg(not(target_arch = "wasm32"))]
    wasm: WasmSpawnerState,
}

struct SpecControllerState {
    current_decl: ConfigValue,
    isolate_state: SpecIsolateState,
    effective_isolate_ctx: Context,
    inner_fiber: Option<Fiber>,
    detached_fibers: HashSet<u64>,
    pending_update_ptrs: HashSet<usize>,
    disposed: bool,
}

fn build_committed_decl(
    current_decl: &ConfigValue,
    committed_raw: &Arc<dyn Any + Send + Sync>,
) -> Option<ConfigValue> {
    let val = committed_raw.downcast_ref::<ConfigValue>()?;
    let val_unwrapped = unwrap_raw(val);
    if val_unwrapped.as_object().is_some()
        && val_unwrapped.get("id") == current_decl.get("id")
        && val_unwrapped.get("name").is_some()
    {
        return Some(val_unwrapped.clone());
    }
    let mut next_decl = current_decl.clone();
    next_decl.set_field("config".to_owned(), val.clone());
    Some(next_decl)
}

fn make_inner_fiber_options(
    controller_state: Arc<Mutex<SpecControllerState>>,
    inner_slot: SpecInnerSlot,
    outer_fiber: Fiber,
    commit_hook: CommitHook,
) -> FiberOptions {
    let commit_state = Arc::clone(&controller_state);
    let commit_outer = outer_fiber.clone();
    let commit_cb = Arc::clone(&commit_hook);

    let dispose_state = controller_state;
    let dispose_slot = inner_slot;
    let dispose_outer = outer_fiber;
    let dispose_cb = commit_hook;

    FiberOptions {
        commit: Some(Arc::new(
            move |inner: &Fiber, committed_raw: &Arc<dyn Any + Send + Sync>| {
                let ptr = Arc::as_ptr(committed_raw) as *const () as usize;
                let next_decl = {
                    let mut state = lock(&commit_state);
                    if state.pending_update_ptrs.remove(&ptr) {
                        return;
                    }
                    if state.disposed
                        || matches!(
                            commit_outer.state(),
                            FiberState::Disposed | FiberState::Unloading
                        )
                    {
                        return;
                    }
                    if state.inner_fiber.as_ref().map(Fiber::id) != Some(inner.id()) {
                        return;
                    }
                    let Some(next) = build_committed_decl(&state.current_decl, committed_raw)
                    else {
                        return;
                    };
                    if next == state.current_decl {
                        return;
                    }
                    state.current_decl = next.clone();
                    next
                };
                commit_cb(&commit_outer, next_decl);
            },
        )),
        dispose: Some(Arc::new(move |inner: &Fiber| {
            let next_decl = {
                let mut state = lock(&dispose_state);
                if state.detached_fibers.remove(&inner.id()) {
                    return;
                }
                if state.disposed
                    || matches!(
                        dispose_outer.state(),
                        FiberState::Disposed | FiberState::Unloading
                    )
                {
                    return;
                }
                if state.inner_fiber.as_ref().map(Fiber::id) != Some(inner.id()) {
                    return;
                }
                state.inner_fiber = None;
                *lock(&dispose_slot) = None;
                let mut next = state.current_decl.clone();
                next.set_field("disabled".to_owned(), ConfigValue::Bool(true));
                if next == state.current_decl {
                    return;
                }
                state.current_decl = next.clone();
                next
            };
            dispose_cb(&dispose_outer, next_decl);
        })),
        ..FiberOptions::default()
    }
}

fn spawn_inner_fiber(
    isolated_ctx: &Context,
    decl: &ConfigValue,
    env: &SpecRuntimeEnv,
    options: FiberOptions,
) -> Result<Fiber, CoreError> {
    let name = decl_name(decl);
    if is_native_dynamic_library(&name) {
        return Err(CoreError::custom(format!(
            "NATIVE_MODULE_REJECTED: native dynamic library `{name}` is forbidden"
        )));
    }

    let inner_ctx = apply_decl_intercepts(isolated_ctx, decl)?;
    let decl_inject = parse_decl_inject(decl);

    if name == GROUP_NAME {
        #[cfg(not(target_arch = "wasm32"))]
        let spawner = build_spec_spawner_internal(
            env.components.clone(),
            env.wasm.clone(),
            Arc::clone(&env.active_isolates),
            Arc::clone(&env.global_realms),
            env.on_commit.clone(),
        );
        #[cfg(target_arch = "wasm32")]
        let spawner = build_spec_spawner_with_isolates(
            env.components.clone(),
            Arc::clone(&env.active_isolates),
            Arc::clone(&env.global_realms),
            env.on_commit.clone(),
        );
        let on_commit = env.on_commit.clone();
        let group_comp = Component::with_config::<ConfigValue, _>(move |ctx, cfg| {
            let mut group = Group::new(ctx.clone(), Arc::clone(&spawner));
            if let Some(ref cb) = on_commit {
                group = group.with_on_commit(Arc::clone(cb));
            }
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
        .with_name(GROUP_NAME)
        .with_inject(decl_inject);

        return inner_ctx.use_component_with(group_comp, Arc::new(decl.clone()), options);
    }

    if let Some(component) = env.components.get(&name) {
        let component = if decl_inject.names().is_empty() {
            component
        } else {
            let merged = merge_component_inject(component.inject_deps(), decl_inject);
            component.with_inject(merged)
        };
        return inner_ctx.use_component_with(component, Arc::new(decl.clone()), options);
    }

    #[cfg(not(target_arch = "wasm32"))]
    if is_wasm_specifier(&name) {
        let resolved_path = env.wasm.resolve_wasm_path(&name)?;
        let loader = env.wasm.get_or_init_loader()?;
        let initial_manifest = parse_decl_wasm_manifest(decl)?;
        if let Some(ref schema) = initial_manifest.config_schema {
            validate_decl_wasm_config(&name, decl.get("config"), schema)?;
        }
        loader
            .resolve_manifest_limits(&initial_manifest)
            .map_err(|err| CoreError::custom(format!("INVALID_WASM_MANIFEST: {err}")))?;
        loader
            .resolve_manifest_fs_scope(&initial_manifest)
            .map_err(|err| CoreError::custom(format!("INVALID_WASM_MANIFEST: {err}")))?;

        let inject = initial_manifest.to_inject();
        let plugins_table = env.wasm.plugins.clone();
        let specifier = name.clone();

        let wrapper = Component::from_executor(Arc::new(move |ctx, raw_config| {
            let resolved_path = resolved_path.clone();
            let loader = loader.clone();
            let plugins_table = plugins_table.clone();
            let specifier = specifier.clone();

            Box::pin(async move {
                let current_decl = raw_config
                    .downcast::<ConfigValue>()
                    .map_err(|_| CoreError::custom("wasm declaration config type mismatch"))?;

                if is_decl_disabled(&current_decl) {
                    return Ok(EffectOutput::None);
                }

                let manifest = Arc::new(parse_decl_wasm_manifest(&current_decl)?);
                if let Some(ref schema) = manifest.config_schema {
                    validate_decl_wasm_config(&specifier, current_decl.get("config"), schema)?;
                }

                // Verify integrity pins and compile asynchronously via `tokio::fs` + `spawn_blocking`
                // so we never block the async executor thread.
                let compiled = loader
                    .compile_file_with_manifest_async(&resolved_path, &manifest)
                    .await
                    .map_err(|err| CoreError::custom(format!("WASM_COMPILE_FAILED: {err}")))?;
                let digest = compiled.digest();
                let signer_key_id = compiled.signer_key_id();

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
                let inner_component = loader
                    .into_component_with_manifest(compiled, &manifest, Some(observer.clone()))
                    .map_err(|err| CoreError::custom(format!("INVALID_WASM_MANIFEST: {err}")))?;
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
                                manifest,
                                observer,
                                digest,
                                signer_key_id,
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

        return inner_ctx.use_component_with(wrapper, Arc::new(decl.clone()), options);
    }

    Err(CoreError::custom(format!(
        "MODULE_NOT_FOUND: component `{name}` not registered"
    )))
}

async fn settle_inner_fiber(fiber: &Fiber) -> Result<(), CoreError> {
    match fiber.settle().await {
        FiberSnapshot::Failed { reason } => Err(CoreError::custom(reason)),
        _ => Ok(()),
    }
}

async fn detach_and_dispose_inner(
    controller_state: &Arc<Mutex<SpecControllerState>>,
    inner_slot: &SpecInnerSlot,
) {
    let old_fiber = {
        let mut state = lock(controller_state);
        let fiber = state.inner_fiber.take();
        if let Some(ref f) = fiber {
            state.detached_fibers.insert(f.id());
        }
        *lock(inner_slot) = None;
        fiber
    };
    if let Some(fiber) = old_fiber {
        let _ = fiber.dispose().await;
        lock(controller_state).detached_fibers.remove(&fiber.id());
    }
}

#[allow(clippy::too_many_arguments)]
fn spawn_decl_fiber(
    parent_ctx: &Context,
    decl: ConfigValue,
    commit: CommitHook,
    components: &ComponentMap,
    active_isolates: &ActiveIsolateMap,
    global_realms: &GlobalRealmMap,
    on_commit: &Option<GroupCommitCallback>,
    #[cfg(not(target_arch = "wasm32"))] wasm: &WasmSpawnerState,
) -> Result<Fiber, CoreError> {
    let name = decl_name(&decl);

    if is_native_dynamic_library(&name) {
        return Err(CoreError::custom(format!(
            "NATIVE_MODULE_REJECTED: native dynamic library `{name}` is forbidden"
        )));
    }

    let disabled = is_decl_disabled(&decl);
    if !disabled {
        let known = name == GROUP_NAME || components.contains(&name) || {
            #[cfg(not(target_arch = "wasm32"))]
            {
                is_wasm_specifier(&name)
            }
            #[cfg(target_arch = "wasm32")]
            {
                false
            }
        };
        if !known {
            return Err(CoreError::custom(format!(
                "MODULE_NOT_FOUND: component `{name}` not registered"
            )));
        }
    }

    let effective_parent = apply_active_isolates(parent_ctx, active_isolates);
    let inner_slot: SpecInnerSlot = Arc::new(Mutex::new(None));
    let spec_parent =
        effective_parent.extend_with(SPEC_INNER_FIBER_META_KEY, Arc::clone(&inner_slot));

    let env = SpecRuntimeEnv {
        components: components.clone(),
        active_isolates: Arc::clone(active_isolates),
        global_realms: Arc::clone(global_realms),
        on_commit: on_commit.clone(),
        #[cfg(not(target_arch = "wasm32"))]
        wasm: wasm.clone(),
    };

    let controller = Component::with_config_async::<ConfigValue, _>(move |ctx, initial_cfg| {
        let env = env.clone();
        let commit = Arc::clone(&commit);
        let inner_slot = Arc::clone(&inner_slot);

        Box::pin(async move {
            let initial_decl = (*initial_cfg).clone();
            let base_ctx = ctx.clone();
            let outer_fiber = ctx.fiber().clone();

            let mut isolate_state = SpecIsolateState::new(Arc::clone(&env.global_realms));
            let isolated_ctx = isolate_state.apply(&base_ctx, &initial_decl)?;

            let controller_state = Arc::new(Mutex::new(SpecControllerState {
                current_decl: initial_decl.clone(),
                isolate_state,
                effective_isolate_ctx: isolated_ctx.clone(),
                inner_fiber: None,
                detached_fibers: HashSet::new(),
                pending_update_ptrs: HashSet::new(),
                disposed: false,
            }));

            if !is_decl_disabled(&initial_decl) {
                let options = make_inner_fiber_options(
                    Arc::clone(&controller_state),
                    Arc::clone(&inner_slot),
                    outer_fiber.clone(),
                    Arc::clone(&commit),
                );
                let inner = spawn_inner_fiber(&isolated_ctx, &initial_decl, &env, options)?;
                {
                    let mut state = lock(&controller_state);
                    state.inner_fiber = Some(inner.clone());
                    *lock(&inner_slot) = Some(inner.clone());
                }
                settle_inner_fiber(&inner).await?;
            }

            let update_state = Arc::clone(&controller_state);
            let update_slot = Arc::clone(&inner_slot);
            let update_env = env.clone();
            let update_base_ctx = base_ctx.clone();
            let update_outer_fiber = outer_fiber.clone();
            let update_commit = Arc::clone(&commit);

            let _update_sub = ctx.fiber().on_update(move |next_cfg, _restart| {
                let update_state = Arc::clone(&update_state);
                let update_slot = Arc::clone(&update_slot);
                let update_env = update_env.clone();
                let update_base_ctx = update_base_ctx.clone();
                let update_outer_fiber = update_outer_fiber.clone();
                let update_commit = Arc::clone(&update_commit);

                Box::pin(async move {
                    let next_decl = next_cfg
                        .downcast::<ConfigValue>()
                        .map_err(|_| CoreError::custom("spec update config type mismatch"))?;
                    let next_decl = (*next_decl).clone();

                    let (
                        prev_decl,
                        isolate_changed,
                        intercept_changed,
                        name_changed,
                        inject_changed,
                        has_inner,
                    ) = {
                        let state = lock(&update_state);
                        if state.disposed || state.current_decl == next_decl {
                            return Ok(());
                        }
                        let prev = state.current_decl.clone();
                        let iso = prev.get("isolate") != next_decl.get("isolate");
                        let icpt = prev.get("intercept") != next_decl.get("intercept");
                        let nm = decl_name(&prev) != decl_name(&next_decl);
                        let inj = prev.get("inject") != next_decl.get("inject");
                        let has = state.inner_fiber.is_some();
                        (prev, iso, icpt, nm, inj, has)
                    };

                    // Step 1: update per-spec isolate boundary first.
                    let isolated_ctx = if isolate_changed {
                        let mut state = lock(&update_state);
                        let next_iso = state.isolate_state.apply(&update_base_ctx, &next_decl)?;
                        state.effective_isolate_ctx = next_iso.clone();
                        next_iso
                    } else {
                        lock(&update_state).effective_isolate_ctx.clone()
                    };

                    // Step 2: handle disabled: true -> detach & dispose active inner fiber.
                    if is_decl_disabled(&next_decl) {
                        lock(&update_state).current_decl = next_decl;
                        detach_and_dispose_inner(&update_state, &update_slot).await;
                        return Ok(());
                    }

                    // Step 3: if no inner fiber, or isolate/intercept/name changed, respawn inner fiber.
                    if !has_inner || isolate_changed || intercept_changed || name_changed {
                        lock(&update_state).current_decl = next_decl.clone();
                        detach_and_dispose_inner(&update_state, &update_slot).await;

                        let options = make_inner_fiber_options(
                            Arc::clone(&update_state),
                            Arc::clone(&update_slot),
                            update_outer_fiber.clone(),
                            Arc::clone(&update_commit),
                        );
                        let inner =
                            spawn_inner_fiber(&isolated_ctx, &next_decl, &update_env, options)?;
                        {
                            let mut state = lock(&update_state);
                            state.inner_fiber = Some(inner.clone());
                            *lock(&update_slot) = Some(inner.clone());
                        }
                        return settle_inner_fiber(&inner).await;
                    }

                    // Step 4: live in-place update of existing inner fiber.
                    let inner = {
                        let mut state = lock(&update_state);
                        state.current_decl = next_decl.clone();
                        state.inner_fiber.clone()
                    };
                    let Some(inner) = inner else {
                        return Ok(());
                    };

                    if inject_changed {
                        let name = decl_name(&next_decl);
                        let decl_inject = parse_decl_inject(&next_decl);
                        let effective_inject = if let Some(comp) = update_env.components.get(&name)
                        {
                            merge_component_inject(comp.inject_deps(), decl_inject)
                        } else {
                            decl_inject
                        };
                        let _ = inner.set_inject(effective_inject);
                    }

                    if next_decl != prev_decl {
                        let boxed: Arc<dyn Any + Send + Sync> = Arc::new(next_decl);
                        let ptr = Arc::as_ptr(&boxed) as *const () as usize;
                        lock(&update_state).pending_update_ptrs.insert(ptr);
                        let update_res = inner.update(boxed).await;
                        lock(&update_state).pending_update_ptrs.remove(&ptr);
                        if let Err(err) = update_res
                            && !matches!(err, CoreError::UpdateSuperseded(_))
                        {
                            return Err(err);
                        }
                    }

                    Ok(())
                })
            })?;

            let teardown_state = Arc::clone(&controller_state);
            let teardown_slot = Arc::clone(&inner_slot);
            Ok(EffectOutput::async_disposer(move || {
                Box::pin(async move {
                    lock(&teardown_state).disposed = true;
                    detach_and_dispose_inner(&teardown_state, &teardown_slot).await;
                    Ok(())
                })
            }))
        })
    })
    .with_name(name);

    spec_parent.use_component_with(controller, Arc::new(decl), FiberOptions::default())
}
