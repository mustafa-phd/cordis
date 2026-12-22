use std::collections::{BTreeMap, HashMap};
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::group::Group;
use cordis_core::{Context, RealmId};
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
use cordis_package_wasm::{WasmPluginLoader, WasmResourceProfile};
use cordis_spec::{
    ConfigValue, DiagnosticWarning, GROUP_NAME, GroupAction, HostError, IsolatePlan, ModuleHandle,
    PathSegment, SourceLocation, SpecHostBoundary,
};

use super::types::{
    ActiveIsolateMap, ComponentMap, WasmExprEvaluator, decl_name, is_decl_disabled,
    is_native_dynamic_library, is_wasm_specifier, unwrap_raw,
};
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
use super::wasm_path::resolve_confined_wasm_path;
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
use super::wasm_table::WasmPluginTable;
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
use super::wasm_validation::{
    SharedValidatedWasmBatch, ValidatedWasmBatch, new_shared_validated_wasm_batch,
    publish_shared_validated_wasm, validate_wasm_actions_sync_with_profile,
};

/// Native Rust implementation of [`SpecHostBoundary`] bridging `cordis-spec`
/// to `cordis-core` and `crate::group`.
///
/// Enforces WASM-only plugin loading in [`SpecHostBoundary::import_module`] and returns
/// a structured [`HostError`] from [`SpecHostBoundary::evaluate_expr`] when a `!!js`
/// expression is encountered without a configured WASM evaluator.
pub struct NativeSpecHost {
    group: Group,
    base_ctx: Context,
    effective_ctx: Context,
    active_isolates: ActiveIsolateMap,
    local_realms: HashMap<cordis_spec::RealmId, RealmId>,
    global_realms: HashMap<(String, String), RealmId>,
    components: ComponentMap,
    expr_evaluator: Option<WasmExprEvaluator>,
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    wasm_loader: Option<WasmPluginLoader>,
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    wasm_profile: WasmResourceProfile,
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    wasm_plugins: WasmPluginTable,
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    base_dir: Option<PathBuf>,
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    shared_validated_wasm: SharedValidatedWasmBatch,
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    prevalidated_wasm: Option<ValidatedWasmBatch>,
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
            #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
            wasm_loader: None,
            #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
            wasm_profile: WasmResourceProfile::Minimal,
            #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
            wasm_plugins: WasmPluginTable::new(),
            #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
            base_dir: None,
            #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
            shared_validated_wasm: new_shared_validated_wasm_batch(),
            #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
            prevalidated_wasm: None,
            warnings: Vec::new(),
            applied_isolates: Vec::new(),
        }
    }

    /// Attach a shared [`ActiveIsolateMap`] synchronized with the group's [`crate::group::SpecSpawner`].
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
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    pub fn with_wasm_loader(mut self, loader: WasmPluginLoader) -> Self {
        self.wasm_loader = Some(loader);
        self
    }

    /// Configure the host [`WasmResourceProfile`] used as the validation ceiling when no
    /// explicit [`WasmPluginLoader`] is attached.
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    pub fn with_wasm_profile(mut self, profile: WasmResourceProfile) -> Self {
        self.wasm_profile = profile;
        self
    }

    /// Attach a shared [`WasmPluginTable`] recording canonical paths of active `.wasm` plugins.
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    pub fn with_wasm_plugins(mut self, table: WasmPluginTable) -> Self {
        self.wasm_plugins = table;
        self
    }

    /// Attach a base directory for resolving relative `.wasm` specifiers.
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    pub fn with_base_dir(mut self, base_dir: impl Into<PathBuf>) -> Self {
        self.base_dir = Some(base_dir.into());
        self
    }

    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    pub(crate) fn with_shared_validated_wasm(mut self, batch: SharedValidatedWasmBatch) -> Self {
        self.shared_validated_wasm = batch;
        self
    }

    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    pub(crate) fn set_prevalidated_wasm_batch(&mut self, batch: ValidatedWasmBatch) {
        self.prevalidated_wasm = Some(batch);
    }

    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    pub(crate) fn clear_prevalidated_wasm_batch(&mut self) {
        self.prevalidated_wasm = None;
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
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    pub fn wasm_loader(&self) -> Option<&WasmPluginLoader> {
        self.wasm_loader.as_ref()
    }

    /// Returns the configured host [`WasmResourceProfile`].
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    pub fn wasm_profile(&self) -> WasmResourceProfile {
        self.wasm_profile
    }

    /// Returns the active [`WasmPluginTable`] recording spawned `.wasm` plugins.
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    pub fn wasm_plugins(&self) -> &WasmPluginTable {
        &self.wasm_plugins
    }

    /// Returns the configured base directory for relative `.wasm` specifiers, if any.
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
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
    ///
    /// Reuses any off-lock pre-validated batch attached via [`Self::set_prevalidated_wasm_batch`];
    /// falls back to single-canonicalize-base synchronous validation for direct callers and
    /// publishes the resulting batch to the shared handoff slot so `spawn_inner_fiber` and initial
    /// async activation avoid redundant passes.
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    fn validate_wasm_group_actions(&mut self, actions: &[GroupAction]) -> Result<(), HostError> {
        let prevalidated = self.prevalidated_wasm.take();
        let batch = validate_wasm_actions_sync_with_profile(
            actions,
            self.base_dir.as_deref(),
            self.wasm_loader.as_ref(),
            self.wasm_profile,
            &self.components,
            prevalidated,
        )?;
        if !batch.is_empty() {
            publish_shared_validated_wasm(&self.shared_validated_wasm, batch);
        }
        Ok(())
    }

    /// Validates all non-WASM declaration targets across `actions` (including nested
    /// `@cordisjs/group` declarations) synchronously before mutating [`Group`].
    fn validate_group_action_targets(&self, actions: &[GroupAction]) -> Result<(), HostError> {
        for action in actions {
            match action {
                GroupAction::Create { config, .. } | GroupAction::Update { config, .. } => {
                    validate_decl_target(config, &self.components, false)?;
                }
                GroupAction::Remove { .. } => {}
            }
        }
        Ok(())
    }

    #[cfg(not(all(feature = "wasm-host", not(target_arch = "wasm32"))))]
    fn reject_disabled_wasm_group_actions(&self, actions: &[GroupAction]) -> Result<(), HostError> {
        for action in actions {
            match action {
                GroupAction::Create { config, .. } | GroupAction::Update { config, .. } => {
                    reject_disabled_wasm_decl(config, &self.components)?;
                }
                GroupAction::Remove { .. } => {}
            }
        }
        Ok(())
    }
}

fn validate_decl_target(
    decl: &ConfigValue,
    components: &ComponentMap,
    ancestor_disabled: bool,
) -> Result<(), HostError> {
    let decl = unwrap_raw(decl);
    let name = decl_name(decl);
    if is_native_dynamic_library(&name) {
        return Err(HostError::new(
            "NATIVE_MODULE_REJECTED",
            format!(
                "native dynamic library `{name}` is forbidden; only WASM or statically registered components are allowed"
            ),
        ));
    }
    let disabled = ancestor_disabled || is_decl_disabled(decl);
    if name == GROUP_NAME {
        if let Some(ConfigValue::Array(items)) = decl.get("config").map(unwrap_raw) {
            for item in items {
                validate_decl_target(item, components, disabled)?;
            }
        }
        return Ok(());
    }
    if disabled {
        return Ok(());
    }
    if components.contains(&name) || is_wasm_specifier(&name) {
        return Ok(());
    }
    Err(HostError::new(
        "MODULE_NOT_FOUND",
        format!("component `{name}` is not registered and is not a .wasm module specifier"),
    ))
}

#[cfg(not(all(feature = "wasm-host", not(target_arch = "wasm32"))))]
fn reject_disabled_wasm_decl(
    decl: &ConfigValue,
    components: &ComponentMap,
) -> Result<(), HostError> {
    let decl = unwrap_raw(decl);
    if is_decl_disabled(decl) {
        return Ok(());
    }
    let name = decl_name(decl);
    if name == GROUP_NAME {
        if let Some(ConfigValue::Array(items)) = decl.get("config").map(unwrap_raw) {
            for item in items {
                reject_disabled_wasm_decl(item, components)?;
            }
        }
        return Ok(());
    }
    if is_wasm_specifier(&name) && !components.contains(&name) {
        return Err(HostError::new(
            "WASM_HOST_DISABLED",
            format!(
                "WASM module `{name}` cannot be loaded because the `wasm-host` feature is disabled on this target"
            ),
        ));
    }
    Ok(())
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

        if specifier == GROUP_NAME || self.components.contains(specifier) {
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

        if is_wasm_specifier(specifier) {
            #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
            {
                if let Some(ref base_dir) = self.base_dir {
                    let canonical = resolve_confined_wasm_path(specifier, Some(base_dir))
                        .map_err(|err| HostError::new("WASM_PATH_OUTSIDE_BASE_DIR", err))?;
                    return Ok(ModuleHandle {
                        id: specifier.to_owned(),
                        resolved_specifier: canonical.to_string_lossy().into_owned(),
                    });
                }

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

            #[cfg(not(all(feature = "wasm-host", not(target_arch = "wasm32"))))]
            return Err(HostError::new(
                "WASM_HOST_DISABLED",
                format!(
                    "WASM module `{specifier}` cannot be loaded because the `wasm-host` feature is disabled on this target"
                ),
            ));
        }

        Err(HostError::new(
            "MODULE_NOT_FOUND",
            format!(
                "component `{specifier}` is not registered and is not a .wasm module specifier"
            ),
        ))
    }

    fn apply_group_actions(&mut self, actions: &[GroupAction]) -> Result<(), HostError> {
        self.validate_group_action_targets(actions)?;
        #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
        self.validate_wasm_group_actions(actions)?;
        #[cfg(not(all(feature = "wasm-host", not(target_arch = "wasm32"))))]
        self.reject_disabled_wasm_group_actions(actions)?;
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
        for (service, plan_realm_id) in &plan.new_own_entries {
            let core_realm = *self.local_realms.entry(*plan_realm_id).or_default();
            next_isolates.insert(service.clone(), core_realm);
        }
        let next_ctx = self.base_ctx.isolate_named_batch(
            next_isolates
                .iter()
                .map(|(service, core_realm)| (service.clone(), Some(*core_realm))),
        );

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
