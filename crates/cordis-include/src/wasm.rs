#![cfg(all(feature = "wasm-host", not(target_arch = "wasm32")))]

use std::collections::HashMap;
use std::path::{Component as PathComponent, Path, PathBuf};
use std::sync::{Arc, Mutex};

use cordis_core::integrity::{Blake3Hash, IntegrityError, IntegrityLedger};
use cordis_core::lock::lock;
use cordis_core::{Component, Context, CoreError, EffectOutput, Fiber, FiberOptions, Inject};
use cordis_package_wasm::{
    WasmPluginAbiVersion, WasmPluginConfig, WasmPluginLoader, WasmPluginManifest,
    WasmPluginObserver, WasmResourceProfile, find_wasm_sidecar_manifest,
    load_wasm_sidecar_manifest,
};
use cordis_spec::{ConfigValue, GROUP_NAME, GroupAction, HostError};
use url::Url;

use crate::host::{
    ComponentMap, decl_name, extract_group_items_slice, is_decl_disabled, is_wasm_specifier,
    merge_component_inject, strip_query_and_fragment, unwrap_raw,
};
use crate::wasm_manifest::{
    lower_config_value_to_entries, resolve_decl_wasm_manifest_with_sidecar,
    validate_decl_wasm_config,
};

fn cerr(m: impl std::fmt::Display) -> CoreError {
    CoreError::custom(m.to_string())
}
fn herr(c: &str, m: impl std::fmt::Display) -> HostError {
    HostError::new(c, m.to_string())
}

#[derive(Clone)]
pub struct ActiveWasmPlugin {
    pub path: PathBuf,
    pub specifier: String,
    pub component: Component,
    pub manifest: Arc<WasmPluginManifest>,
    pub observer: WasmPluginObserver,
    pub digest: Blake3Hash,
    pub signer_key_id: Option<Blake3Hash>,
}

#[derive(Default)]
struct TableInner {
    by_path: HashMap<PathBuf, (ActiveWasmPlugin, usize)>,
    by_fiber: HashMap<u64, PathBuf>,
    ledger: IntegrityLedger,
}

impl TableInner {
    fn evict(&mut self, path: &Path) -> Option<ActiveWasmPlugin> {
        if let Some((_, refs)) = self.by_path.get_mut(path)
            && *refs > 1
        {
            *refs -= 1;
            return None;
        }
        let (p, _) = self.by_path.remove(path)?;
        let _ = self.ledger.append_postcard(
            "include.wasm.unload",
            &(p.path.to_string_lossy().into_owned(), p.digest),
        );
        Some(p)
    }
}

#[derive(Clone, Default)]
pub struct WasmPluginTable {
    inner: Arc<Mutex<TableInner>>,
}

impl WasmPluginTable {
    pub fn verify_ledger(&self) -> Result<(), IntegrityError> {
        lock(&self.inner).ledger.verify()
    }
    pub fn all(&self) -> Vec<ActiveWasmPlugin> {
        lock(&self.inner)
            .by_path
            .values()
            .map(|(p, _)| p.clone())
            .collect()
    }
    pub fn get(&self, path: &Path) -> Option<ActiveWasmPlugin> {
        let st = lock(&self.inner);
        st.by_path
            .get(path)
            .or_else(|| {
                std::fs::canonicalize(path)
                    .ok()
                    .and_then(|c| st.by_path.get(&c))
            })
            .map(|(p, _)| p.clone())
    }
    pub fn remove_by_fiber(&self, fiber_id: u64) -> Option<ActiveWasmPlugin> {
        let mut st = lock(&self.inner);
        let p = st.by_fiber.remove(&fiber_id)?;
        st.evict(&p)
    }
    pub fn record_for_fiber(&self, fiber_id: u64, plugin: ActiveWasmPlugin) {
        let mut st = lock(&self.inner);
        let path = plugin.path.clone();
        let _ = st.ledger.append_postcard(
            "include.wasm.load",
            &(
                path.to_string_lossy().into_owned(),
                plugin.digest,
                plugin.signer_key_id,
            ),
        );
        if let Some(prev) = st.by_fiber.insert(fiber_id, path.clone()) {
            if prev == path
                && let Some((slot, _)) = st.by_path.get_mut(&path)
            {
                *slot = plugin;
                return;
            }
            st.evict(&prev);
        }
        if let Some((slot, refs)) = st.by_path.get_mut(&path) {
            *slot = plugin;
            *refs += 1;
        } else {
            st.by_path.insert(path, (plugin, 1));
        }
    }
}

fn ensure_confined(path: &Path, base: &Path, label: &str) -> Result<PathBuf, String> {
    let cb =
        std::fs::canonicalize(base).map_err(|e| format!("canonicalize {}: {e}", base.display()))?;
    let ct = std::fs::canonicalize(path).map_err(|e| format!("canonicalize `{label}`: {e}"))?;
    if !ct.starts_with(&cb) || ct == cb {
        return Err(format!("`{label}` escapes {}", cb.display()));
    }
    Ok(ct)
}

pub(crate) fn resolve_confined_wasm_path(
    spec: &str,
    base_dir: Option<&Path>,
) -> Result<PathBuf, String> {
    let clean = strip_query_and_fragment(spec);
    let Some(base) = base_dir else {
        return if clean.starts_with("file://") {
            Url::parse(clean)
                .map_err(|e| format!("INVALID_WASM_URL: `{spec}`: {e}"))?
                .to_file_path()
                .map_err(|()| format!("INVALID_WASM_URL: `{spec}`"))
        } else {
            Ok(PathBuf::from(clean))
        };
    };
    if clean.is_empty()
        || clean.contains('\0')
        || (clean.len() >= 5 && clean[..5].eq_ignore_ascii_case("file:"))
        || Path::new(clean).is_absolute()
    {
        return Err(format!(
            "wasm specifier `{spec}` must be relative to {}",
            base.display()
        ));
    }
    let mut has_normal = false;
    for c in Path::new(clean).components() {
        match c {
            PathComponent::CurDir => {}
            PathComponent::Normal(_) => has_normal = true,
            _ => {
                return Err(format!(
                    "wasm specifier `{spec}` escapes {}",
                    base.display()
                ));
            }
        }
    }
    if !has_normal {
        return Err(format!("wasm specifier `{spec}` has no file component"));
    }
    ensure_confined(&base.join(clean), base, spec)
}

fn load_confined_sidecar(
    wasm_path: &Path,
    base_dir: Option<&Path>,
) -> Result<Option<(PathBuf, WasmPluginManifest)>, String> {
    let Some(sp) = find_wasm_sidecar_manifest(wasm_path) else {
        return Ok(None);
    };
    if let Some(base) = base_dir {
        ensure_confined(&sp, base, &sp.display().to_string())?;
    }
    load_wasm_sidecar_manifest(wasm_path).map_err(|e| e.to_string())
}

#[derive(Clone)]
pub(crate) struct WasmSpawnerState {
    pub(crate) loader: Arc<Mutex<Option<WasmPluginLoader>>>,
    pub(crate) profile: WasmResourceProfile,
    pub(crate) plugins: WasmPluginTable,
    pub(crate) base_dir: Option<PathBuf>,
}

impl WasmSpawnerState {
    fn loader(&self) -> Result<WasmPluginLoader, CoreError> {
        let mut g = lock(&self.loader);
        if let Some(ref l) = *g {
            return Ok(l.clone());
        }
        let l = WasmPluginLoader::with_profile(self.profile)
            .map_err(|e| cerr(format!("WASM_LOADER_INIT_FAILED: {e}")))?;
        *g = Some(l.clone());
        Ok(l)
    }
}

fn prepare_wasm_decl(
    decl: &ConfigValue,
    name: &str,
    base_dir: Option<&Path>,
    loader: Option<&WasmPluginLoader>,
) -> Result<(PathBuf, WasmPluginManifest), HostError> {
    let path = resolve_confined_wasm_path(name, base_dir)
        .map_err(|e| herr("WASM_PATH_OUTSIDE_BASE_DIR", e))?;
    let sidecar =
        load_confined_sidecar(&path, base_dir).map_err(|e| herr("INVALID_WASM_MANIFEST", e))?;
    let manifest = resolve_decl_wasm_manifest_with_sidecar(decl, sidecar)
        .map_err(|e| herr("INVALID_WASM_MANIFEST", e))?;
    if let Some(ref s) = manifest.config_schema {
        validate_decl_wasm_config(name, decl.get("config"), s)
            .map_err(|e| herr("INVALID_WASM_CONFIG", e))?;
    }
    if let Some(l) = loader {
        let _ = l
            .resolve_manifest_limits(&manifest)
            .map_err(|e| herr("WASM_POLICY_DENIED", e))?;
        let _ = l
            .resolve_manifest_wasi_policy(&manifest)
            .map_err(|e| herr("WASM_POLICY_DENIED", e))?;
        let _ = l
            .resolve_manifest_fs_scope(&manifest)
            .map_err(|e| herr("WASM_POLICY_DENIED", e))?;
    }
    Ok((path, manifest))
}

pub(crate) fn validate_wasm_actions_sync(
    actions: &[GroupAction],
    base_dir: Option<&Path>,
    loader: Option<&WasmPluginLoader>,
    components: &ComponentMap,
) -> Result<(), HostError> {
    fn walk(
        decl: &ConfigValue,
        base: Option<&Path>,
        loader: Option<&WasmPluginLoader>,
        comps: &ComponentMap,
        anc_dis: bool,
    ) -> Result<(), HostError> {
        let decl = unwrap_raw(decl);
        let dis = anc_dis || is_decl_disabled(decl);
        let name = decl_name(decl);
        if name == GROUP_NAME {
            for item in extract_group_items_slice(decl) {
                walk(item, base, loader, comps, dis)?;
            }
        } else if !dis && !comps.contains(&name) && is_wasm_specifier(&name) {
            let _ = prepare_wasm_decl(decl, &name, base, loader)?;
        }
        Ok(())
    }
    for a in actions {
        if let GroupAction::Create { config, .. } | GroupAction::Update { config, .. } = a {
            walk(config, base_dir, loader, components, false)?;
        }
    }
    Ok(())
}

pub(crate) fn spawn_wasm_inner_fiber(
    inner_ctx: &Context,
    decl: &ConfigValue,
    name: &str,
    decl_inject: Inject,
    wasm: &WasmSpawnerState,
) -> Result<Fiber, CoreError> {
    let loader = wasm.loader()?;
    let (path, manifest) = prepare_wasm_decl(decl, name, wasm.base_dir.as_deref(), Some(&loader))
        .map_err(|e| cerr(format!("{}: {}", e.code, e.message)))?;
    let manifest = Arc::new(manifest);
    let inject = merge_component_inject(&manifest.to_inject(), decl_inject);
    let (table, spec, m_exec) = (wasm.plugins.clone(), name.to_owned(), Arc::clone(&manifest));
    let wrapper = Component::from_executor(Arc::new(move |ctx, raw_cfg| {
        let (path, manifest, loader, table, spec) = (
            path.clone(),
            Arc::clone(&m_exec),
            loader.clone(),
            table.clone(),
            spec.clone(),
        );
        Box::pin(async move {
            let cur = raw_cfg
                .downcast::<ConfigValue>()
                .map_err(|_| cerr("wasm config type mismatch"))?;
            if is_decl_disabled(&cur) {
                return Ok(EffectOutput::None);
            }
            let compiled = loader
                .compile_file_with_manifest_async(&path, &manifest)
                .await
                .map_err(|e| cerr(format!("WASM_COMPILE_FAILED: {e}")))?;
            let (digest, signer_key_id) = (compiled.digest(), compiled.signer_key_id());
            let wasm_cfg = match (compiled.abi_version(), cur.get("config")) {
                (WasmPluginAbiVersion::V0_2_0, Some(v)) => {
                    WasmPluginConfig::from_entries(lower_config_value_to_entries(v)?)
                }
                (WasmPluginAbiVersion::V0_1_0, Some(v)) => WasmPluginConfig::from_raw(
                    postcard::to_allocvec(v)
                        .map_err(|e| cerr(format!("WASM_CONFIG_ENCODE_FAILED: {e}")))?,
                ),
                _ => WasmPluginConfig::empty(),
            };
            let observer = WasmPluginObserver::new();
            let comp = loader
                .into_component_with_manifest(compiled, &manifest, Some(observer.clone()))
                .map_err(|e| cerr(format!("WASM_POLICY_DENIED: {e}")))?;
            let child =
                ctx.use_component_with(comp.clone(), Arc::new(wasm_cfg), FiberOptions::default())?;
            child.await_active().await?;
            let fid = ctx.fiber().id();
            table.record_for_fiber(
                fid,
                ActiveWasmPlugin {
                    path,
                    specifier: spec,
                    component: comp,
                    manifest,
                    observer,
                    digest,
                    signer_key_id,
                },
            );
            Ok(EffectOutput::async_disposer(move || {
                Box::pin(async move {
                    let _ = child.dispose().await;
                    let _ = table.remove_by_fiber(fid);
                    Ok(())
                })
            }))
        })
    }))
    .with_name(format!("wasm:{name}"))
    .with_inject(inject);
    inner_ctx.use_component_with(wrapper, Arc::new(decl.clone()), FiberOptions::default())
}
