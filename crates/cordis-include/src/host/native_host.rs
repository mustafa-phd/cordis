use std::collections::{BTreeMap, HashMap};
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::group::Group;
use crate::{
    DiagnosticWarning, GroupAction, HostError, IsolatePlan, ModuleHandle, SourceLocation,
    SpecHostBoundary,
};
use cordis_core::lock::lock;
use cordis_core::{Context, RealmId};
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
use cordis_package_wasm::{WasmPluginLoader, WasmResourceProfile};
use cordis_spec::{ConfigValue, GROUP_NAME, PathSegment};

use super::types::{
    ActiveIsolateMap, ComponentMap, WasmExprEvaluator, decl_name, extract_group_items_slice,
    is_decl_disabled, is_native_dynamic_library, is_wasm_specifier, unwrap_raw,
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

pub struct NativeSpecHost {
    group: Group,
    base_ctx: Context,
    effective_ctx: Context,
    active_isolates: ActiveIsolateMap,
    local_realms: HashMap<crate::RealmId, RealmId>,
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
    pub fn new(group: Group, components: ComponentMap) -> Self {
        let base_ctx = group.ctx().clone();
        Self {
            group,
            effective_ctx: base_ctx.clone(),
            base_ctx,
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

    pub fn with_active_isolates(mut self, isolates: ActiveIsolateMap) -> Self {
        self.active_isolates = isolates;
        self
    }
    pub fn effective_ctx(&self) -> &Context {
        &self.effective_ctx
    }
    pub fn isolated_realm(&self, service: &str) -> Option<RealmId> {
        lock(&self.active_isolates).get(service).copied()
    }
    pub fn with_expr_evaluator(mut self, evaluator: WasmExprEvaluator) -> Self {
        self.expr_evaluator = Some(evaluator);
        self
    }
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    pub fn with_wasm_loader(mut self, loader: WasmPluginLoader) -> Self {
        self.wasm_loader = Some(loader);
        self
    }
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    pub fn with_wasm_profile(mut self, profile: WasmResourceProfile) -> Self {
        self.wasm_profile = profile;
        self
    }
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    pub fn with_wasm_plugins(mut self, table: WasmPluginTable) -> Self {
        self.wasm_plugins = table;
        self
    }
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
    pub fn group(&self) -> &Group {
        &self.group
    }
    pub fn components(&self) -> &ComponentMap {
        &self.components
    }
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    pub fn wasm_loader(&self) -> Option<&WasmPluginLoader> {
        self.wasm_loader.as_ref()
    }
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    pub fn wasm_profile(&self) -> WasmResourceProfile {
        self.wasm_profile
    }
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    pub fn wasm_plugins(&self) -> &WasmPluginTable {
        &self.wasm_plugins
    }
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    pub fn base_dir(&self) -> Option<&Path> {
        self.base_dir.as_deref()
    }
    pub fn warnings(&self) -> &[DiagnosticWarning] {
        &self.warnings
    }
    pub fn take_warnings(&mut self) -> Vec<DiagnosticWarning> {
        std::mem::take(&mut self.warnings)
    }
    pub fn applied_isolates(&self) -> &[IsolatePlan] {
        &self.applied_isolates
    }

    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    fn validate_wasm_group_actions(&mut self, actions: &[GroupAction]) -> Result<(), HostError> {
        let batch = validate_wasm_actions_sync_with_profile(
            actions,
            self.base_dir.as_deref(),
            self.wasm_loader.as_ref(),
            self.wasm_profile,
            &self.components,
            self.prevalidated_wasm.take(),
        )?;
        if !batch.is_empty() {
            publish_shared_validated_wasm(&self.shared_validated_wasm, batch);
        }
        Ok(())
    }

    fn validate_group_action_targets(&self, actions: &[GroupAction]) -> Result<(), HostError> {
        for action in actions {
            if let GroupAction::Create { config, .. } | GroupAction::Update { config, .. } = action
            {
                validate_decl_target(config, &self.components, false)?;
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
        for item in extract_group_items_slice(decl) {
            validate_decl_target(item, components, disabled)?;
        }
        return Ok(());
    }
    if disabled || components.contains(&name) {
        return Ok(());
    }
    if is_wasm_specifier(&name) {
        #[cfg(not(all(feature = "wasm-host", not(target_arch = "wasm32"))))]
        return Err(HostError::new(
            "WASM_HOST_DISABLED",
            format!(
                "WASM module `{name}` cannot be loaded because the `wasm-host` feature is disabled on this target"
            ),
        ));
        #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
        return Ok(());
    }
    Err(HostError::new(
        "MODULE_NOT_FOUND",
        format!("component `{name}` is not registered and is not a .wasm module specifier"),
    ))
}

fn resolve_rel_specifier(specifier: &str, base_url: Option<&str>) -> String {
    match base_url {
        Some(base) if specifier.starts_with("./") || specifier.starts_with("../") => {
            format!("{base}{specifier}")
        }
        _ => specifier.to_owned(),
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
        if specifier == GROUP_NAME || self.components.contains(specifier) {
            return Ok(ModuleHandle {
                id: specifier.to_owned(),
                resolved_specifier: resolve_rel_specifier(specifier, base_url),
            });
        }
        if is_wasm_specifier(specifier) {
            #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
            {
                let resolved_specifier = if let Some(ref base_dir) = self.base_dir {
                    resolve_confined_wasm_path(specifier, Some(base_dir))
                        .map_err(|err| HostError::new("WASM_PATH_OUTSIDE_BASE_DIR", err))?
                        .to_string_lossy()
                        .into_owned()
                } else {
                    resolve_rel_specifier(specifier, base_url)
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
        let next_isolates: BTreeMap<_, _> = plan
            .new_own_entries
            .iter()
            .map(|(service, id)| (service.clone(), *self.local_realms.entry(*id).or_default()))
            .collect();
        self.effective_ctx = self.base_ctx.isolate_named_batch(
            next_isolates
                .iter()
                .map(|(service, realm)| (service.clone(), Some(*realm))),
        );
        *lock(&self.active_isolates) = next_isolates;
        self.applied_isolates.push(plan.clone());
        Ok(())
    }

    fn report_warning(&mut self, warning: &DiagnosticWarning) {
        self.warnings.push(warning.clone());
    }
}
