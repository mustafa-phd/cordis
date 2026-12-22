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
    WasmPluginLoader, WasmPluginManifest, WasmPluginObserver, WasmResourceProfile,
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
        let mut guard = lock(&self.loader);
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

#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
fn validate_manifest_with_loader(
    loader: &WasmPluginLoader,
    manifest: &WasmPluginManifest,
) -> Result<(), CoreError> {
    let map_err = |err| CoreError::custom(format!("INVALID_WASM_MANIFEST: {err}"));
    loader.resolve_manifest_limits(manifest).map_err(map_err)?;
    loader
        .resolve_manifest_wasi_policy(manifest)
        .map_err(map_err)?;
    loader
        .resolve_manifest_fs_scope(manifest)
        .map_err(map_err)?;
    Ok(())
}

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
        let env = SpecRuntimeEnv {
            components,
            active_isolates,
            global_realms,
            on_commit,
        };
        build_spec_spawner_from_env(env)
    }
}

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
    build_spec_spawner_from_env(SpecRuntimeEnv {
        components,
        active_isolates,
        global_realms,
        on_commit,
        wasm: WasmSpawnerState {
            loader: Arc::new(Mutex::new(wasm_loader)),
            wasm_profile,
            plugins: wasm_plugins,
            base_dir,
            validated_batch,
        },
    })
}

fn build_spec_spawner_from_env(env: SpecRuntimeEnv) -> SpecSpawner {
    Arc::new(move |parent_ctx, decl, commit| spawn_decl_fiber(parent_ctx, decl, commit, &env))
}

fn apply_active_isolates(parent_ctx: &Context, active_isolates: &ActiveIsolateMap) -> Context {
    let entries: Vec<_> = {
        let guard = lock(active_isolates);
        if guard.is_empty() {
            return parent_ctx.clone();
        }
        guard.iter().map(|(s, r)| (s.clone(), Some(*r))).collect()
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
    let unwrapped = unwrap_raw(val);
    if unwrapped.as_object().is_some()
        && unwrapped.get("id") == current_decl.get("id")
        && unwrapped.get("name").is_some()
    {
        return Some(unwrapped.clone());
    }
    let mut next = current_decl.clone();
    next.set_field("config".to_owned(), val.clone());
    Some(next)
}

fn is_outer_stale(state: &SpecControllerState, outer: &Fiber, inner: &Fiber) -> bool {
    state.disposed
        || matches!(outer.state(), FiberState::Disposed | FiberState::Unloading)
        || state.inner_fiber.as_ref().map(Fiber::id) != Some(inner.id())
}

fn make_inner_fiber_options(
    controller_state: Arc<Mutex<SpecControllerState>>,
    inner_slot: SpecInnerSlot,
    outer_fiber: Fiber,
    commit_hook: CommitHook,
) -> FiberOptions {
    let (c_state, c_outer, c_cb) = (
        Arc::clone(&controller_state),
        outer_fiber.clone(),
        Arc::clone(&commit_hook),
    );
    FiberOptions {
        commit: Some(Arc::new(move |inner, committed_raw| {
            let ptr = Arc::as_ptr(committed_raw) as *const () as usize;
            let next_decl = {
                let mut state = lock(&c_state);
                if state.pending_update_ptrs.remove(&ptr) || is_outer_stale(&state, &c_outer, inner)
                {
                    return;
                }
                let Some(next) = build_committed_decl(&state.current_decl, committed_raw) else {
                    return;
                };
                if next == state.current_decl {
                    return;
                }
                state.current_decl = next.clone();
                next
            };
            c_cb(&c_outer, next_decl);
        })),
        dispose: Some(Arc::new(move |inner| {
            let next_decl = {
                let mut state = lock(&controller_state);
                if state.detached_fibers.remove(&inner.id())
                    || is_outer_stale(&state, &outer_fiber, inner)
                {
                    return;
                }
                state.inner_fiber = None;
                #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
                {
                    state.wasm_manifest_inject = None;
                }
                *lock(&inner_slot) = None;
                let mut next = state.current_decl.clone();
                next.set_field("disabled".to_owned(), ConfigValue::Bool(true));
                if next == state.current_decl {
                    return;
                }
                state.current_decl = next.clone();
                next
            };
            commit_hook(&outer_fiber, next_decl);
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
        let spawner = build_spec_spawner_from_env(env.clone());
        let on_commit = env.on_commit.clone();
        let group_comp = Component::with_config::<ConfigValue, _>(move |ctx, cfg| {
            let mut group = Group::new(ctx.clone(), Arc::clone(&spawner));
            if let Some(ref cb) = on_commit {
                group = group.with_on_commit(Arc::clone(cb));
            }
            group.reconcile(extract_group_items(&cfg))?;
            let ug = group.clone();
            let _sub = ctx.fiber().on_update(move |next_cfg, _| {
                let ug = ug.clone();
                Box::pin(async move {
                    let next_decl = next_cfg
                        .downcast::<ConfigValue>()
                        .map_err(|_| CoreError::custom("group update config type mismatch"))?;
                    ug.reconcile(extract_group_items(&next_decl))?;
                    Ok(())
                })
            })?;
            Ok(EffectOutput::async_disposer(move || {
                Box::pin(async move {
                    group.dispose().await;
                    Ok(())
                })
            }))
        })
        .with_name(GROUP_NAME)
        .with_inject(decl_inject);

        return Ok(SpawnedInnerFiber {
            fiber: inner_ctx.use_component_with(group_comp, Arc::new(decl.clone()), options)?,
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
        return Ok(SpawnedInnerFiber {
            fiber: inner_ctx.use_component_with(component, Arc::new(decl.clone()), options)?,
            #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
            wasm_manifest_inject: None,
        });
    }

    #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
    if is_wasm_specifier(&name) {
        return spawn_wasm_inner_fiber(
            &inner_ctx,
            decl,
            &name,
            decl_inject,
            env,
            options,
            controller_state,
        );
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

#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
fn spawn_wasm_inner_fiber(
    inner_ctx: &Context,
    decl: &ConfigValue,
    name: &str,
    decl_inject: Inject,
    env: &SpecRuntimeEnv,
    options: FiberOptions,
    controller_state: &Arc<Mutex<SpecControllerState>>,
) -> Result<SpawnedInnerFiber, CoreError> {
    let loader = env.wasm.get_or_init_loader()?;
    let decl_key = decl_validation_key(decl);
    let (resolved_path, initial_manifest, sidecar_manifest_inject) =
        if let Some(entry) = lookup_shared_validated_wasm(&env.wasm.validated_batch, &decl_key) {
            if !entry.checked_with_loader {
                validate_manifest_with_loader(&loader, &entry.manifest)?;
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
                .map(|(_, s)| s.to_inject())
                .unwrap_or_else(Inject::empty)
            };
            (entry.path, entry.manifest, sidecar_inject)
        } else {
            let resolved_path = env.wasm.resolve_wasm_path(name)?;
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
                validate_decl_wasm_config(name, decl.get("config"), schema)?;
            }
            validate_manifest_with_loader(&loader, &manifest)?;
            (resolved_path, manifest, sidecar_inject)
        };

    let manifest_inject =
        merge_component_inject(&sidecar_manifest_inject, initial_manifest.to_inject());
    let inject = merge_component_inject(&manifest_inject, decl_inject);
    let plugins_table = env.wasm.plugins.clone();
    let base_dir = env.wasm.base_dir.clone();
    let specifier = name.to_owned();
    let initial_decl = decl.clone();
    let initial_activation = Arc::new(AtomicBool::new(true));
    let manifest_state = Arc::clone(controller_state);

    let wrapper = Component::from_executor(Arc::new(move |ctx, raw_config| {
        let (resolved_path, initial_manifest, initial_decl, initial_activation) = (
            resolved_path.clone(),
            Arc::clone(&initial_manifest),
            initial_decl.clone(),
            Arc::clone(&initial_activation),
        );
        let (base_dir, loader, plugins_table, specifier, manifest_state) = (
            base_dir.clone(),
            loader.clone(),
            plugins_table.clone(),
            specifier.clone(),
            Arc::clone(&manifest_state),
        );

        Box::pin(async move {
            let current_decl = raw_config
                .downcast::<ConfigValue>()
                .map_err(|_| CoreError::custom("wasm declaration config type mismatch"))?;
            if is_decl_disabled(&current_decl) {
                return Ok(EffectOutput::None);
            }

            let is_initial =
                initial_activation.swap(false, Ordering::AcqRel) && *current_decl == initial_decl;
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
                let (p, b) = (compile_path.clone(), base_dir.clone());
                let sidecar = tokio::task::spawn_blocking(move || {
                    load_wasm_sidecar_manifest_confined(
                        &p,
                        b.as_deref(),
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
                let refreshed_inject = sidecar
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
                        state.wasm_manifest_inject = Some(refreshed_inject);
                    }
                }
                (manifest, compile_path)
            };

            let compiled = loader
                .compile_file_with_manifest_async(&compile_path, &manifest)
                .await
                .map_err(|err| CoreError::custom(format!("WASM_COMPILE_FAILED: {err}")))?;
            let (digest, signer_key_id) = (compiled.digest(), compiled.signer_key_id());

            let wasm_config = match (compiled.abi_version(), current_decl.get("config")) {
                (WasmPluginAbiVersion::V0_2_0, Some(v)) => {
                    WasmPluginConfig::from_entries(lower_config_value_to_entries(v)?)
                }
                (WasmPluginAbiVersion::V0_1_0, Some(v)) => {
                    WasmPluginConfig::from_raw(postcard::to_allocvec(v).map_err(|err| {
                        CoreError::custom(format!("WASM_CONFIG_ENCODE_FAILED: {err}"))
                    })?)
                }
                (_, None) => WasmPluginConfig::empty(),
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
                FiberSnapshot::Active => plugins_table.record_for_fiber(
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
                ),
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
                let (plugins_table, child_fiber) = (plugins_table.clone(), child_fiber.clone());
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

    Ok(SpawnedInnerFiber {
        fiber: inner_ctx.use_component_with(wrapper, Arc::new(decl.clone()), options)?,
        wasm_manifest_inject: Some(sidecar_manifest_inject),
    })
}

async fn spawn_and_settle_inner(
    isolated_ctx: &Context,
    decl: &ConfigValue,
    env: &SpecRuntimeEnv,
    controller_state: &Arc<Mutex<SpecControllerState>>,
    inner_slot: &SpecInnerSlot,
    outer_fiber: &Fiber,
    commit: &CommitHook,
) -> Result<(), CoreError> {
    let options = make_inner_fiber_options(
        Arc::clone(controller_state),
        Arc::clone(inner_slot),
        outer_fiber.clone(),
        Arc::clone(commit),
    );
    let spawned = spawn_inner_fiber(
        isolated_ctx,
        decl,
        env,
        options,
        #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
        controller_state,
    )?;
    let inner = spawned.fiber;
    {
        let mut state = lock(controller_state);
        state.inner_fiber = Some(inner.clone());
        #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
        {
            state.wasm_manifest_inject = spawned.wasm_manifest_inject;
        }
        *lock(inner_slot) = Some(inner.clone());
    }
    match inner.settle().await {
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

fn spawn_decl_fiber(
    parent_ctx: &Context,
    decl: ConfigValue,
    commit: CommitHook,
    env: &SpecRuntimeEnv,
) -> Result<Fiber, CoreError> {
    let name = decl_name(&decl);
    if is_native_dynamic_library(&name) {
        return Err(CoreError::custom(format!(
            "NATIVE_MODULE_REJECTED: native dynamic library `{name}` is forbidden"
        )));
    }
    if !is_decl_disabled(&decl) && name != GROUP_NAME && !env.components.contains(&name) {
        if is_wasm_specifier(&name) {
            #[cfg(not(all(feature = "wasm-host", not(target_arch = "wasm32"))))]
            return Err(CoreError::custom(format!(
                "WASM_HOST_DISABLED: WASM module `{name}` cannot be loaded because the `wasm-host` feature is disabled on this target"
            )));
        } else {
            return Err(CoreError::custom(format!(
                "MODULE_NOT_FOUND: component `{name}` not registered"
            )));
        }
    }

    let inner_slot: SpecInnerSlot = Arc::new(Mutex::new(None));
    let spec_parent = apply_active_isolates(parent_ctx, &env.active_isolates)
        .extend_with(SPEC_INNER_FIBER_META_KEY, Arc::clone(&inner_slot));
    let env = env.clone();

    let controller = Component::with_config_async::<ConfigValue, _>(move |ctx, initial_cfg| {
        let (env, commit, inner_slot) = (env.clone(), Arc::clone(&commit), Arc::clone(&inner_slot));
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
                spawn_and_settle_inner(
                    &isolated_ctx,
                    &initial_decl,
                    &env,
                    &controller_state,
                    &inner_slot,
                    &outer_fiber,
                    &commit,
                )
                .await?;
            }

            let (u_state, u_slot, u_env, u_ctx, u_outer, u_commit) = (
                Arc::clone(&controller_state),
                Arc::clone(&inner_slot),
                env,
                base_ctx,
                outer_fiber,
                commit,
            );
            let _update_sub = ctx.fiber().on_update(move |next_cfg, _| {
                let (u_state, u_slot, u_env, u_ctx, u_outer, u_commit) = (
                    Arc::clone(&u_state),
                    Arc::clone(&u_slot),
                    u_env.clone(),
                    u_ctx.clone(),
                    u_outer.clone(),
                    Arc::clone(&u_commit),
                );
                Box::pin(async move {
                    let next_decl = (*next_cfg
                        .downcast::<ConfigValue>()
                        .map_err(|_| CoreError::custom("spec update config type mismatch"))?)
                    .clone();

                    let (prev, iso_chg, icpt_chg, nm_chg, inj_chg, has_inner) = {
                        let s = lock(&u_state);
                        if s.disposed || s.current_decl == next_decl {
                            return Ok(());
                        }
                        let p = s.current_decl.clone();
                        (
                            p.clone(),
                            p.get("isolate") != next_decl.get("isolate"),
                            p.get("intercept") != next_decl.get("intercept"),
                            decl_name(&p) != decl_name(&next_decl),
                            p.get("inject") != next_decl.get("inject"),
                            s.inner_fiber.is_some(),
                        )
                    };

                    let isolated_ctx = if iso_chg {
                        let mut s = lock(&u_state);
                        let next_iso = s.isolate_state.apply(&u_ctx, &next_decl)?;
                        s.effective_isolate_ctx = next_iso.clone();
                        next_iso
                    } else {
                        lock(&u_state).effective_isolate_ctx.clone()
                    };

                    if is_decl_disabled(&next_decl) {
                        lock(&u_state).current_decl = next_decl;
                        detach_and_dispose_inner(&u_state, &u_slot).await;
                        return Ok(());
                    }

                    if !has_inner || iso_chg || icpt_chg || nm_chg {
                        lock(&u_state).current_decl = next_decl.clone();
                        detach_and_dispose_inner(&u_state, &u_slot).await;
                        return spawn_and_settle_inner(
                            &isolated_ctx,
                            &next_decl,
                            &u_env,
                            &u_state,
                            &u_slot,
                            &u_outer,
                            &u_commit,
                        )
                        .await;
                    }

                    let (inner, wasm_manifest_inject) = {
                        let mut s = lock(&u_state);
                        s.current_decl = next_decl.clone();
                        #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
                        let mi = s.wasm_manifest_inject.clone();
                        #[cfg(not(all(feature = "wasm-host", not(target_arch = "wasm32"))))]
                        let mi: Option<()> = None;
                        (s.inner_fiber.clone(), mi)
                    };
                    let Some(inner) = inner else {
                        return Ok(());
                    };

                    if inj_chg {
                        let name = decl_name(&next_decl);
                        let decl_inject = parse_decl_inject(&next_decl);
                        let effective = if let Some(comp) = u_env.components.get(&name) {
                            merge_component_inject(comp.inject_deps(), decl_inject)
                        } else {
                            #[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
                            if let Some(ref mi) = wasm_manifest_inject {
                                merge_component_inject(mi, decl_inject)
                            } else {
                                decl_inject
                            }
                            #[cfg(not(all(feature = "wasm-host", not(target_arch = "wasm32"))))]
                            {
                                let _ = wasm_manifest_inject;
                                decl_inject
                            }
                        };
                        let _ = inner.set_inject(effective);
                    }

                    if next_decl != prev {
                        let boxed: Arc<dyn Any + Send + Sync> = Arc::new(next_decl);
                        let ptr = Arc::as_ptr(&boxed) as *const () as usize;
                        lock(&u_state).pending_update_ptrs.insert(ptr);
                        let res = inner.update(boxed).await;
                        lock(&u_state).pending_update_ptrs.remove(&ptr);
                        if let Err(err) = res
                            && !matches!(
                                err.kind(),
                                cordis_core::CoreErrorKind::UpdateSuperseded(_)
                            )
                        {
                            return Err(err);
                        }
                    }
                    Ok(())
                })
            })?;

            Ok(EffectOutput::async_disposer(move || {
                Box::pin(async move {
                    lock(&controller_state).disposed = true;
                    detach_and_dispose_inner(&controller_state, &inner_slot).await;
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
fn push_lowered_node(
    value: &ConfigValue,
    nodes: &mut Vec<WasmConfigValue>,
    depth: usize,
) -> Result<u32, CoreError> {
    let lowered = lower_config_value_node(value, nodes, depth + 1)?;
    let idx = u32::try_from(nodes.len()).map_err(|_| {
        CoreError::custom(
            "WASM_CONFIG_ENCODE_FAILED: declarative config node table exceeds u32::MAX",
        )
    })?;
    nodes.push(lowered);
    Ok(idx)
}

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
        ConfigValue::String(s) | ConfigValue::JsExpr(s) => Ok(WasmConfigValue::String(s.clone())),
        ConfigValue::Array(items) => Ok(WasmConfigValue::Array(
            items
                .iter()
                .map(|item| push_lowered_node(item, nodes, depth))
                .collect::<Result<Vec<_>, _>>()?,
        )),
        ConfigValue::Object(map) => Ok(WasmConfigValue::Object(
            map.iter()
                .map(|(k, v)| {
                    Ok::<_, CoreError>(WasmConfigField {
                        key: k.clone(),
                        node: push_lowered_node(v, nodes, depth)?,
                    })
                })
                .collect::<Result<Vec<_>, _>>()?,
        )),
        ConfigValue::RawValue(inner) => lower_config_value_node(inner, nodes, depth + 1),
        ConfigValue::Opaque(_) => Err(CoreError::custom(
            "WASM_CONFIG_ENCODE_FAILED: opaque host values cannot be lowered to WASM 0.2.0 config",
        )),
    }
}

#[cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]
#[doc(hidden)]
pub fn lower_config_value_to_entries(
    cfg_val: &ConfigValue,
) -> Result<Vec<WasmConfigEntry>, CoreError> {
    match unwrap_raw(cfg_val) {
        ConfigValue::Object(map) => map
            .iter()
            .map(|(key, value)| {
                let mut nodes = Vec::new();
                let lowered = lower_config_value_node(value, &mut nodes, 0)?;
                Ok(WasmConfigEntry {
                    key: key.clone(),
                    value: lowered,
                    nodes,
                })
            })
            .collect(),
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
