use std::any::Any;
use std::collections::{BTreeMap, HashMap, HashSet};
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
use std::path::PathBuf;
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use crate::group::{CommitHook, Group, GroupCommitCallback, SpecSpawner};
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
use cordis_core::Inject;
use cordis_core::lock::lock;
use cordis_core::{
    Component, Context, CoreError, EffectOutput, Fiber, FiberOptions, FiberSnapshot, FiberState,
};
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
use cordis_package_wasm::manifest::{
    DEFAULT_MAX_SIDECAR_MANIFEST_BYTES, load_wasm_sidecar_manifest_confined,
};
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
use cordis_package_wasm::{
    WasmConfigEntry, WasmConfigField, WasmConfigValue, WasmPluginAbiVersion, WasmPluginConfig,
    WasmPluginLoader, WasmPluginObserver, WasmResourceProfile,
};
use cordis_spec::{ConfigValue, GROUP_NAME};

use super::decl::{
    SpecIsolateState, apply_decl_intercepts, merge_component_inject, parse_decl_inject,
};
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
use super::manifest::{resolve_decl_wasm_manifest_with_sidecar, validate_decl_wasm_config};
use super::types::{
    ActiveIsolateMap, ComponentMap, GlobalRealmMap, SPEC_INNER_FIBER_META_KEY, SpecInnerSlot,
    decl_name, extract_group_items, is_decl_disabled, is_native_dynamic_library, is_wasm_specifier,
    unwrap_raw,
};
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
use super::wasm_path::{resolve_confined_wasm_path, resolve_confined_wasm_path_async};
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
use super::wasm_table::{ActiveWasmPlugin, WasmPluginTable};
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
use super::wasm_validation::{
    SharedValidatedWasmBatch, decl_validation_key, lookup_shared_validated_wasm,
    new_shared_validated_wasm_batch,
};

#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
#[derive(Clone)]
struct WasmSpawnerState {
    loader: Arc<Mutex<Option<WasmPluginLoader>>>,
    wasm_profile: WasmResourceProfile,
    plugins: WasmPluginTable,
    base_dir: Option<PathBuf>,
    validated_batch: SharedValidatedWasmBatch,
}

#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
impl WasmSpawnerState {
    fn get_or_init_loader(&self) -> Result<WasmPluginLoader, CoreError> {
        let mut guard = self.loader.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(loader) = guard.as_ref() {
            return Ok(loader.clone());
        }
        let mut loader = WasmPluginLoader::with_profile(self.wasm_profile)
            .map_err(|err| CoreError::custom(format!("WASM_LOADER_INIT_FAILED: {err}")))?;
        if let Some(ref base_dir) = self.base_dir {
            loader = loader.with_module_root(base_dir.clone());
        }
        *guard = Some(loader.clone());
        Ok(loader)
    }

    fn resolve_wasm_path(&self, specifier: &str) -> Result<PathBuf, CoreError> {
        resolve_confined_wasm_path(specifier, self.base_dir.as_deref()).map_err(|err| {
            if err.starts_with("INVALID_WASM_URL:") {
                CoreError::custom(err)
            } else {
                CoreError::custom(format!("WASM_PATH_OUTSIDE_BASE_DIR: {err}"))
            }
        })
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
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    {
        build_spec_spawner_with_wasm_and_isolates(
            components,
            None,
            WasmResourceProfile::Minimal,
            WasmPluginTable::new(),
            None,
            new_shared_validated_wasm_batch(),
            active_isolates,
            global_realms,
            on_commit,
        )
    }
    #[cfg(not(all(feature = "wasm-host", not(target_arch = "wasm32"))))]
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
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
pub fn build_spec_spawner_with_wasm(
    components: ComponentMap,
    wasm_loader: Option<WasmPluginLoader>,
    wasm_plugins: WasmPluginTable,
    base_dir: Option<PathBuf>,
) -> SpecSpawner {
    build_spec_spawner_with_wasm_profile(
        components,
        wasm_loader,
        WasmResourceProfile::Minimal,
        wasm_plugins,
        base_dir,
    )
}

/// Build a [`SpecSpawner`] wired with an optional [`WasmPluginLoader`], host
/// [`WasmResourceProfile`] used when lazily initializing a loader, active
/// [`WasmPluginTable`], and optional `base_dir` for resolving declarative `.wasm` plugins.
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
pub fn build_spec_spawner_with_wasm_profile(
    components: ComponentMap,
    wasm_loader: Option<WasmPluginLoader>,
    wasm_profile: WasmResourceProfile,
    wasm_plugins: WasmPluginTable,
    base_dir: Option<PathBuf>,
) -> SpecSpawner {
    build_spec_spawner_with_wasm_and_isolates(
        components,
        wasm_loader,
        wasm_profile,
        wasm_plugins,
        base_dir,
        new_shared_validated_wasm_batch(),
        Arc::new(Mutex::new(BTreeMap::new())),
        Arc::new(Mutex::new(HashMap::new())),
        None,
    )
}

#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
#[allow(clippy::too_many_arguments)]
pub(crate) fn build_spec_spawner_with_wasm_and_isolates(
    components: ComponentMap,
    wasm_loader: Option<WasmPluginLoader>,
    wasm_profile: WasmResourceProfile,
    wasm_plugins: WasmPluginTable,
    base_dir: Option<PathBuf>,
    validated_batch: SharedValidatedWasmBatch,
    active_isolates: ActiveIsolateMap,
    global_realms: GlobalRealmMap,
    on_commit: Option<GroupCommitCallback>,
) -> SpecSpawner {
    let wasm_loader = match (wasm_loader, base_dir.as_ref()) {
        (Some(loader), Some(dir)) if loader.module_root().is_none() => {
            Some(loader.with_module_root(dir.clone()))
        }
        (loader, _) => loader,
    };
    let wasm = WasmSpawnerState {
        loader: Arc::new(Mutex::new(wasm_loader)),
        wasm_profile,
        plugins: wasm_plugins,
        base_dir,
        validated_batch,
    };
    build_spec_spawner_internal(components, wasm, active_isolates, global_realms, on_commit)
}

#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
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
    let entries: Vec<_> = {
        let guard = active_isolates.lock().unwrap_or_else(|e| e.into_inner());
        if guard.is_empty() {
            return parent_ctx.clone();
        }
        guard
            .iter()
            .map(|(service, realm)| (service.clone(), Some(*realm)))
            .collect()
    };
    parent_ctx.isolate_named_batch(entries)
}

#[derive(Clone)]
struct SpecRuntimeEnv {
    components: ComponentMap,
    active_isolates: ActiveIsolateMap,
    global_realms: GlobalRealmMap,
    on_commit: Option<GroupCommitCallback>,
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    wasm: WasmSpawnerState,
}

struct SpecControllerState {
    current_decl: ConfigValue,
    isolate_state: SpecIsolateState,
    effective_isolate_ctx: Context,
    inner_fiber: Option<Fiber>,
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    wasm_manifest_inject: Option<Inject>,
    detached_fibers: HashSet<u64>,
    pending_update_ptrs: HashSet<usize>,
    disposed: bool,
}

struct SpawnedInnerFiber {
    fiber: Fiber,
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    wasm_manifest_inject: Option<Inject>,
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
                #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
                {
                    state.wasm_manifest_inject = None;
                }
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
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))] controller_state: &Arc<
        Mutex<SpecControllerState>,
    >,
) -> Result<SpawnedInnerFiber, CoreError> {
    let name = decl_name(decl);
    if is_native_dynamic_library(&name) {
        return Err(CoreError::custom(format!(
            "NATIVE_MODULE_REJECTED: native dynamic library `{name}` is forbidden"
        )));
    }

    let inner_ctx = apply_decl_intercepts(isolated_ctx, decl)?;
    let decl_inject = parse_decl_inject(decl);

    if name == GROUP_NAME {
        #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
        let spawner = build_spec_spawner_internal(
            env.components.clone(),
            env.wasm.clone(),
            Arc::clone(&env.active_isolates),
            Arc::clone(&env.global_realms),
            env.on_commit.clone(),
        );
        #[cfg(not(all(feature = "wasm-host", not(target_arch = "wasm32"))))]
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

        let fiber = inner_ctx.use_component_with(group_comp, Arc::new(decl.clone()), options)?;
        return Ok(SpawnedInnerFiber {
            fiber,
            #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
            wasm_manifest_inject: None,
        });
    }

    if let Some(component) = env.components.get(&name) {
        let component = if decl_inject.names().is_empty() {
            component
        } else {
            let merged = merge_component_inject(component.inject_deps(), decl_inject);
            component.with_inject(merged)
        };
        let fiber = inner_ctx.use_component_with(component, Arc::new(decl.clone()), options)?;
        return Ok(SpawnedInnerFiber {
            fiber,
            #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
            wasm_manifest_inject: None,
        });
    }

    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    if is_wasm_specifier(&name) {
        let loader = env.wasm.get_or_init_loader()?;
        let decl_key = decl_validation_key(decl);
        let (resolved_path, initial_manifest, sidecar_manifest_inject) = if let Some(entry) =
            lookup_shared_validated_wasm(&env.wasm.validated_batch, &decl_key)
        {
            if !entry.checked_with_loader {
                loader
                    .resolve_manifest_limits(&entry.manifest)
                    .map_err(|err| CoreError::custom(format!("INVALID_WASM_MANIFEST: {err}")))?;
                loader
                    .resolve_manifest_wasi_policy(&entry.manifest)
                    .map_err(|err| CoreError::custom(format!("INVALID_WASM_MANIFEST: {err}")))?;
                loader
                    .resolve_manifest_fs_scope(&entry.manifest)
                    .map_err(|err| CoreError::custom(format!("INVALID_WASM_MANIFEST: {err}")))?;
            }
            let sidecar_inject = if decl_inject.names().is_empty() {
                entry.manifest.to_inject()
            } else {
                load_wasm_sidecar_manifest_confined(
                    &entry.path,
                    env.wasm.base_dir.as_deref(),
                    DEFAULT_MAX_SIDECAR_MANIFEST_BYTES,
                )
                .map_err(|err| CoreError::custom(format!("INVALID_WASM_MANIFEST: {err}")))?
                .map(|(_, sidecar)| sidecar.to_inject())
                .unwrap_or_else(Inject::empty)
            };
            (entry.path, entry.manifest, sidecar_inject)
        } else {
            let resolved_path = env.wasm.resolve_wasm_path(&name)?;
            let sidecar = load_wasm_sidecar_manifest_confined(
                &resolved_path,
                env.wasm.base_dir.as_deref(),
                DEFAULT_MAX_SIDECAR_MANIFEST_BYTES,
            )
            .map_err(|err| CoreError::custom(format!("INVALID_WASM_MANIFEST: {err}")))?;
            let sidecar_inject = sidecar
                .as_ref()
                .map(|(_, m)| m.to_inject())
                .unwrap_or_else(Inject::empty);
            let manifest = Arc::new(
                resolve_decl_wasm_manifest_with_sidecar(decl, sidecar)
                    .map_err(|err| CoreError::custom(format!("INVALID_WASM_MANIFEST: {err}")))?,
            );
            if let Some(ref schema) = manifest.config_schema {
                validate_decl_wasm_config(&name, decl.get("config"), schema)?;
            }
            loader
                .resolve_manifest_limits(&manifest)
                .map_err(|err| CoreError::custom(format!("INVALID_WASM_MANIFEST: {err}")))?;
            loader
                .resolve_manifest_wasi_policy(&manifest)
                .map_err(|err| CoreError::custom(format!("INVALID_WASM_MANIFEST: {err}")))?;
            loader
                .resolve_manifest_fs_scope(&manifest)
                .map_err(|err| CoreError::custom(format!("INVALID_WASM_MANIFEST: {err}")))?;
            (resolved_path, manifest, sidecar_inject)
        };

        let manifest_inject =
            merge_component_inject(&sidecar_manifest_inject, initial_manifest.to_inject());
        let inject = merge_component_inject(&manifest_inject, decl_inject);
        let plugins_table = env.wasm.plugins.clone();
        let base_dir = env.wasm.base_dir.clone();
        let specifier = name.clone();
        let initial_decl = decl.clone();
        let initial_activation = Arc::new(AtomicBool::new(true));
        let manifest_state = Arc::clone(controller_state);

        let wrapper = Component::from_executor(Arc::new(move |ctx, raw_config| {
            let resolved_path = resolved_path.clone();
            let initial_manifest = Arc::clone(&initial_manifest);
            let initial_decl = initial_decl.clone();
            let initial_activation = Arc::clone(&initial_activation);
            let base_dir = base_dir.clone();
            let loader = loader.clone();
            let plugins_table = plugins_table.clone();
            let specifier = specifier.clone();
            let manifest_state = Arc::clone(&manifest_state);

            Box::pin(async move {
                let current_decl = raw_config
                    .downcast::<ConfigValue>()
                    .map_err(|_| CoreError::custom("wasm declaration config type mismatch"))?;

                if is_decl_disabled(&current_decl) {
                    return Ok(EffectOutput::None);
                }

                let is_initial = initial_activation.swap(false, Ordering::AcqRel)
                    && *current_decl == initial_decl;

                let (manifest, compile_path) = if is_initial {
                    (initial_manifest, resolved_path)
                } else {
                    let compile_path = if base_dir.is_some() {
                        resolve_confined_wasm_path_async(&specifier, base_dir.as_deref())
                            .await
                            .map_err(|err| {
                                CoreError::custom(format!("WASM_PATH_OUTSIDE_BASE_DIR: {err}"))
                            })?
                    } else {
                        resolved_path
                    };
                    let path_for_sidecar = compile_path.clone();
                    let base_for_sidecar = base_dir.clone();
                    let sidecar = tokio::task::spawn_blocking(move || {
                        load_wasm_sidecar_manifest_confined(
                            &path_for_sidecar,
                            base_for_sidecar.as_deref(),
                            DEFAULT_MAX_SIDECAR_MANIFEST_BYTES,
                        )
                    })
                    .await
                    .map_err(|err| {
                        CoreError::custom(format!(
                            "INVALID_WASM_MANIFEST: failed to join sidecar manifest loader task: {err}"
                        ))
                    })?
                    .map_err(|err| CoreError::custom(format!("INVALID_WASM_MANIFEST: {err}")))?;
                    let refreshed_sidecar_inject = sidecar
                        .as_ref()
                        .map(|(_, m)| m.to_inject())
                        .unwrap_or_else(Inject::empty);
                    let manifest = Arc::new(
                        resolve_decl_wasm_manifest_with_sidecar(&current_decl, sidecar).map_err(
                            |err| CoreError::custom(format!("INVALID_WASM_MANIFEST: {err}")),
                        )?,
                    );
                    if let Some(ref schema) = manifest.config_schema {
                        validate_decl_wasm_config(&specifier, current_decl.get("config"), schema)?;
                    }
                    {
                        let mut state = lock(&manifest_state);
                        if state.inner_fiber.as_ref().map(Fiber::id) == Some(ctx.fiber().id()) {
                            state.wasm_manifest_inject = Some(refreshed_sidecar_inject);
                        }
                    }
                    (manifest, compile_path)
                };

                // Verify integrity pins and compile asynchronously via `tokio::fs` + `spawn_blocking`
                // so we never block the async executor thread.
                let compiled = loader
                    .compile_file_with_manifest_async(&compile_path, &manifest)
                    .await
                    .map_err(|err| CoreError::custom(format!("WASM_COMPILE_FAILED: {err}")))?;
                let digest = compiled.digest();
                let signer_key_id = compiled.signer_key_id();

                let wasm_config = match (compiled.abi_version(), current_decl.get("config")) {
                    (WasmPluginAbiVersion::V0_2_0, Some(cfg_val)) => {
                        WasmPluginConfig::from_entries(lower_config_value_to_entries(cfg_val)?)
                    }
                    (WasmPluginAbiVersion::V0_2_0, None) => WasmPluginConfig::empty(),
                    (WasmPluginAbiVersion::V0_1_0, Some(cfg_val)) => {
                        let bytes = postcard::to_allocvec(cfg_val).map_err(|err| {
                            CoreError::custom(format!("WASM_CONFIG_ENCODE_FAILED: {err}"))
                        })?;
                        WasmPluginConfig::from_raw(bytes)
                    }
                    (WasmPluginAbiVersion::V0_1_0, None) => WasmPluginConfig::empty(),
                };

                let observer = WasmPluginObserver::new();
                let inner_component = loader
                    .into_component_with_manifest(compiled, &manifest, Some(observer.clone()))
                    .map_err(|err| CoreError::custom(format!("INVALID_WASM_MANIFEST: {err}")))?;
                let canonical_path = if base_dir.is_some() {
                    compile_path
                } else {
                    tokio::fs::canonicalize(&compile_path)
                        .await
                        .unwrap_or(compile_path)
                };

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

        let fiber = inner_ctx.use_component_with(wrapper, Arc::new(decl.clone()), options)?;
        return Ok(SpawnedInnerFiber {
            fiber,
            wasm_manifest_inject: Some(sidecar_manifest_inject),
        });
    }

    #[cfg(not(all(feature = "wasm-host", not(target_arch = "wasm32"))))]
    if is_wasm_specifier(&name) {
        return Err(CoreError::custom(format!(
            "WASM_HOST_DISABLED: WASM module `{name}` cannot be loaded because the `wasm-host` feature is disabled on this target"
        )));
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
        #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
        {
            state.wasm_manifest_inject = None;
        }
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
    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))] wasm: &WasmSpawnerState,
) -> Result<Fiber, CoreError> {
    let name = decl_name(&decl);

    if is_native_dynamic_library(&name) {
        return Err(CoreError::custom(format!(
            "NATIVE_MODULE_REJECTED: native dynamic library `{name}` is forbidden"
        )));
    }

    let disabled = is_decl_disabled(&decl);
    if !disabled && name != GROUP_NAME && !components.contains(&name) {
        #[cfg(not(all(feature = "wasm-host", not(target_arch = "wasm32"))))]
        if is_wasm_specifier(&name) {
            return Err(CoreError::custom(format!(
                "WASM_HOST_DISABLED: WASM module `{name}` cannot be loaded because the `wasm-host` feature is disabled on this target"
            )));
        }
        #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
        let is_known_wasm = is_wasm_specifier(&name);
        #[cfg(not(all(feature = "wasm-host", not(target_arch = "wasm32"))))]
        let is_known_wasm = false;
        if !is_known_wasm {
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
        #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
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
                #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
                wasm_manifest_inject: None,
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
                let spawned = spawn_inner_fiber(
                    &isolated_ctx,
                    &initial_decl,
                    &env,
                    options,
                    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
                    &controller_state,
                )?;
                let inner = spawned.fiber;
                {
                    let mut state = lock(&controller_state);
                    state.inner_fiber = Some(inner.clone());
                    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
                    {
                        state.wasm_manifest_inject = spawned.wasm_manifest_inject;
                    }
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
                        let spawned = spawn_inner_fiber(
                            &isolated_ctx,
                            &next_decl,
                            &update_env,
                            options,
                            #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
                            &update_state,
                        )?;
                        let inner = spawned.fiber;
                        {
                            let mut state = lock(&update_state);
                            state.inner_fiber = Some(inner.clone());
                            #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
                            {
                                state.wasm_manifest_inject = spawned.wasm_manifest_inject;
                            }
                            *lock(&update_slot) = Some(inner.clone());
                        }
                        return settle_inner_fiber(&inner).await;
                    }

                    // Step 4: live in-place update of existing inner fiber.
                    let (inner, wasm_manifest_inject) = {
                        let mut state = lock(&update_state);
                        state.current_decl = next_decl.clone();
                        #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
                        let manifest_inject = state.wasm_manifest_inject.clone();
                        #[cfg(not(all(feature = "wasm-host", not(target_arch = "wasm32"))))]
                        let manifest_inject: Option<()> = None;
                        (state.inner_fiber.clone(), manifest_inject)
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
                            #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
                            if let Some(ref manifest_inject) = wasm_manifest_inject {
                                merge_component_inject(manifest_inject, decl_inject)
                            } else {
                                decl_inject
                            }
                            #[cfg(not(all(feature = "wasm-host", not(target_arch = "wasm32"))))]
                            {
                                let _ = wasm_manifest_inject;
                                decl_inject
                            }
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

#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
const MAX_CONFIG_LOWER_DEPTH: usize = 64;

#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
fn lower_config_value_node(
    value: &ConfigValue,
    nodes: &mut Vec<WasmConfigValue>,
    depth: usize,
) -> Result<WasmConfigValue, CoreError> {
    if depth > MAX_CONFIG_LOWER_DEPTH {
        return Err(CoreError::custom(format!(
            "WASM_CONFIG_ENCODE_FAILED: declarative config nesting exceeds maximum depth {MAX_CONFIG_LOWER_DEPTH}"
        )));
    }
    match value {
        ConfigValue::Null => Ok(WasmConfigValue::Null),
        ConfigValue::Bool(b) => Ok(WasmConfigValue::Bool(*b)),
        ConfigValue::Int(i) => Ok(WasmConfigValue::Int(*i)),
        ConfigValue::Float(f) => Ok(WasmConfigValue::Float(*f)),
        ConfigValue::String(s) => Ok(WasmConfigValue::String(s.clone())),
        ConfigValue::Array(items) => {
            let mut indices = Vec::with_capacity(items.len());
            for item in items {
                let lowered = lower_config_value_node(item, nodes, depth + 1)?;
                let idx = u32::try_from(nodes.len()).map_err(|_| {
                    CoreError::custom(
                        "WASM_CONFIG_ENCODE_FAILED: declarative config node table exceeds u32::MAX",
                    )
                })?;
                nodes.push(lowered);
                indices.push(idx);
            }
            Ok(WasmConfigValue::Array(indices))
        }
        ConfigValue::Object(map) => {
            let mut fields = Vec::with_capacity(map.len());
            for (k, v) in map {
                let lowered = lower_config_value_node(v, nodes, depth + 1)?;
                let idx = u32::try_from(nodes.len()).map_err(|_| {
                    CoreError::custom(
                        "WASM_CONFIG_ENCODE_FAILED: declarative config node table exceeds u32::MAX",
                    )
                })?;
                nodes.push(lowered);
                fields.push(WasmConfigField {
                    key: k.clone(),
                    node: idx,
                });
            }
            Ok(WasmConfigValue::Object(fields))
        }
        ConfigValue::RawValue(inner) => lower_config_value_node(inner, nodes, depth + 1),
        ConfigValue::JsExpr(expr) => Ok(WasmConfigValue::String(expr.clone())),
        ConfigValue::Opaque(_) => Err(CoreError::custom(
            "WASM_CONFIG_ENCODE_FAILED: opaque host values cannot be lowered to WASM 0.2.0 config",
        )),
    }
}

/// Lowers a declarative [`ConfigValue`] into typed `cordis:plugin@0.2.0` [`WasmConfigEntry`] items
/// without using `postcard` serialization.
#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
#[doc(hidden)]
pub fn lower_config_value_to_entries(
    cfg_val: &ConfigValue,
) -> Result<Vec<WasmConfigEntry>, CoreError> {
    match unwrap_raw(cfg_val) {
        ConfigValue::Object(map) => {
            let mut entries = Vec::with_capacity(map.len());
            for (key, value) in map {
                let mut nodes = Vec::new();
                let lowered = lower_config_value_node(value, &mut nodes, 0)?;
                entries.push(WasmConfigEntry {
                    key: key.clone(),
                    value: lowered,
                    nodes,
                });
            }
            Ok(entries)
        }
        other => {
            let mut nodes = Vec::new();
            let lowered = lower_config_value_node(other, &mut nodes, 0)?;
            Ok(vec![WasmConfigEntry {
                key: String::new(),
                value: lowered,
                nodes,
            }])
        }
    }
}
