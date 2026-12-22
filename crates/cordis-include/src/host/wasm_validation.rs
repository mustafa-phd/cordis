use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::{GroupAction, HostError};
use cordis_core::integrity::{Blake3Hash, Blake3Hasher};
use cordis_core::lock::lock;
use cordis_package_wasm::manifest::{
    DEFAULT_MAX_SIDECAR_MANIFEST_BYTES, load_wasm_sidecar_manifest_confined,
};
use cordis_package_wasm::{
    WasmPluginLoader, WasmPluginManifest, WasmResourceLimits, WasmResourceProfile,
};
use cordis_spec::{ConfigValue, GROUP_NAME};

use super::manifest::{
    resolve_decl_wasm_manifest, resolve_decl_wasm_manifest_with_sidecar, validate_decl_wasm_config,
};
use super::types::{
    ComponentMap, decl_name, extract_group_items_slice, is_decl_disabled, is_wasm_specifier,
    unwrap_raw,
};
use super::wasm_path::{
    canonicalize_base_dir, canonicalize_base_dir_async,
    resolve_confined_wasm_path_with_canonical_base,
    resolve_confined_wasm_path_with_canonical_base_async,
};

#[doc(hidden)]
#[derive(Clone)]
pub struct ValidatedWasmEntry {
    #[doc(hidden)]
    pub path: PathBuf,
    pub(crate) manifest: Arc<WasmPluginManifest>,
    pub(crate) checked_with_loader: bool,
}

#[doc(hidden)]
#[derive(Clone, Default)]
pub struct ValidatedWasmBatch {
    entries: HashMap<Blake3Hash, ValidatedWasmEntry>,
}

impl ValidatedWasmBatch {
    pub(crate) fn new() -> Self {
        Self::default()
    }
    #[doc(hidden)]
    pub fn get(&self, key: &Blake3Hash) -> Option<&ValidatedWasmEntry> {
        self.entries.get(key)
    }
    pub(crate) fn insert(&mut self, key: Blake3Hash, entry: ValidatedWasmEntry) {
        self.entries.insert(key, entry);
    }
    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

pub(crate) type SharedValidatedWasmBatch = Arc<Mutex<ValidatedWasmBatch>>;

pub(crate) fn new_shared_validated_wasm_batch() -> SharedValidatedWasmBatch {
    Arc::new(Mutex::new(ValidatedWasmBatch::new()))
}

pub(crate) fn lookup_shared_validated_wasm(
    shared: &SharedValidatedWasmBatch,
    key: &Blake3Hash,
) -> Option<ValidatedWasmEntry> {
    lock(shared).get(key).cloned()
}

pub(crate) fn publish_shared_validated_wasm(
    shared: &SharedValidatedWasmBatch,
    batch: ValidatedWasmBatch,
) {
    *lock(shared) = batch;
}

#[doc(hidden)]
pub fn decl_validation_key(decl: &ConfigValue) -> Blake3Hash {
    let mut hasher = Blake3Hasher::new();
    hash_config_value(&mut hasher, unwrap_raw(decl));
    hasher.finalize()
}

fn hash_config_value(h: &mut Blake3Hasher, value: &ConfigValue) {
    match unwrap_raw(value) {
        ConfigValue::Null => {
            h.update(&[0u8]);
        }
        ConfigValue::Bool(b) => {
            h.update(&[1u8, u8::from(*b)]);
        }
        ConfigValue::Int(n) => {
            h.update(&[2u8]);
            h.update(&n.to_le_bytes());
        }
        ConfigValue::Float(f) => {
            h.update(&[3u8]);
            h.update(&f.to_bits().to_le_bytes());
        }
        ConfigValue::String(s) => {
            h.update(&[4u8]);
            h.update_len_prefixed(s.as_bytes());
        }
        ConfigValue::JsExpr(expr) => {
            h.update(&[5u8]);
            h.update_len_prefixed(expr.as_bytes());
        }
        ConfigValue::Array(items) => {
            h.update(&[6u8]);
            h.update(&(items.len() as u64).to_le_bytes());
            for item in items {
                hash_config_value(h, item);
            }
        }
        ConfigValue::Object(entries) => {
            h.update(&[7u8]);
            h.update(&(entries.len() as u64).to_le_bytes());
            for (k, v) in entries.as_slice() {
                h.update_len_prefixed(k.as_bytes());
                hash_config_value(h, v);
            }
        }
        ConfigValue::Opaque(id) => {
            h.update(&[8u8]);
            h.update(&id.to_le_bytes());
        }
        ConfigValue::RawValue(_) => unreachable!("unwrap_raw removes RawValue"),
    }
}

fn map_wasm_path_err(err: String) -> HostError {
    let code = if err.starts_with("INVALID_WASM_URL:") {
        "INVALID_WASM_URL"
    } else {
        "WASM_PATH_OUTSIDE_BASE_DIR"
    };
    HostError::new(code, err)
}

fn validate_resolved_manifest_and_config(
    decl: &ConfigValue,
    name: &str,
    manifest: WasmPluginManifest,
    wasm_loader: Option<&WasmPluginLoader>,
    wasm_profile: WasmResourceProfile,
) -> Result<(Arc<WasmPluginManifest>, bool), HostError> {
    if let Some(ref schema) = manifest.config_schema {
        validate_decl_wasm_config(name, decl.get("config"), schema)
            .map_err(|err| HostError::new("INVALID_WASM_CONFIG", err.to_string()))?;
    }
    let checked_with_loader = if let Some(loader) = wasm_loader {
        let map_err = |err: cordis_package_wasm::WasmHostError| {
            HostError::new("INVALID_WASM_MANIFEST", err.to_string())
        };
        loader.resolve_manifest_limits(&manifest).map_err(map_err)?;
        loader
            .resolve_manifest_wasi_policy(&manifest)
            .map_err(map_err)?;
        loader
            .resolve_manifest_fs_scope(&manifest)
            .map_err(map_err)?;
        true
    } else {
        WasmResourceLimits::from_profile(wasm_profile)
            .apply_manifest_profile_and_limits(manifest.profile, manifest.limits.as_ref())
            .map_err(|err| HostError::new("INVALID_WASM_MANIFEST", err.to_string()))?;
        false
    };
    Ok((Arc::new(manifest), checked_with_loader))
}

fn collect_enabled_wasm_decls<'a>(
    decl: &'a ConfigValue,
    components: &ComponentMap,
    out: &mut Vec<(String, &'a ConfigValue)>,
) {
    let decl = unwrap_raw(decl);
    if is_decl_disabled(decl) {
        return;
    }
    let name = decl_name(decl);
    if name == GROUP_NAME {
        for item in extract_group_items_slice(decl) {
            collect_enabled_wasm_decls(item, components, out);
        }
    } else if is_wasm_specifier(&name) && !components.contains(&name) {
        out.push((name, decl));
    }
}

fn collect_action_wasm_decls<'a>(
    actions: &'a [GroupAction],
    components: &ComponentMap,
) -> Vec<(String, &'a ConfigValue)> {
    let mut decls = Vec::new();
    for action in actions {
        if let GroupAction::Create { config, .. } | GroupAction::Update { config, .. } = action {
            collect_enabled_wasm_decls(config, components, &mut decls);
        }
    }
    decls
}

#[doc(hidden)]
pub async fn prevalidate_wasm_actions_async(
    actions: &[GroupAction],
    base_dir: Option<&Path>,
    wasm_loader: Option<&WasmPluginLoader>,
    components: &ComponentMap,
) -> Result<ValidatedWasmBatch, HostError> {
    prevalidate_wasm_actions_async_with_profile(
        actions,
        base_dir,
        wasm_loader,
        WasmResourceProfile::Minimal,
        components,
    )
    .await
}

#[doc(hidden)]
pub async fn prevalidate_wasm_actions_async_with_profile(
    actions: &[GroupAction],
    base_dir: Option<&Path>,
    wasm_loader: Option<&WasmPluginLoader>,
    wasm_profile: WasmResourceProfile,
    components: &ComponentMap,
) -> Result<ValidatedWasmBatch, HostError> {
    let decls = collect_action_wasm_decls(actions, components);
    if decls.is_empty() {
        return Ok(ValidatedWasmBatch::new());
    }
    let canonical_base = match base_dir {
        Some(dir) => Some(
            canonicalize_base_dir_async(dir)
                .await
                .map_err(|err| HostError::new("WASM_PATH_OUTSIDE_BASE_DIR", err))?,
        ),
        None => None,
    };

    let mut batch = ValidatedWasmBatch::new();
    for (name, decl) in decls {
        let key = decl_validation_key(decl);
        if batch.get(&key).is_some() {
            continue;
        }
        let path =
            resolve_confined_wasm_path_with_canonical_base_async(&name, canonical_base.as_deref())
                .await
                .map_err(map_wasm_path_err)?;
        let (p, b) = (path.clone(), canonical_base.clone());
        let sidecar = tokio::task::spawn_blocking(move || {
            load_wasm_sidecar_manifest_confined(
                &p,
                b.as_deref(),
                DEFAULT_MAX_SIDECAR_MANIFEST_BYTES,
            )
        })
        .await
        .map_err(|err| {
            HostError::new(
                "INVALID_WASM_MANIFEST",
                format!("failed to join sidecar manifest loader task: {err}"),
            )
        })?
        .map_err(|err| HostError::new("INVALID_WASM_MANIFEST", err.to_string()))?;
        let manifest = resolve_decl_wasm_manifest_with_sidecar(decl, sidecar)
            .map_err(|err| HostError::new("INVALID_WASM_MANIFEST", err.to_string()))?;
        let (manifest, checked_with_loader) = validate_resolved_manifest_and_config(
            decl,
            &name,
            manifest,
            wasm_loader,
            wasm_profile,
        )?;
        batch.insert(
            key,
            ValidatedWasmEntry {
                path,
                manifest,
                checked_with_loader,
            },
        );
    }
    Ok(batch)
}

#[doc(hidden)]
pub fn validate_wasm_actions_sync(
    actions: &[GroupAction],
    base_dir: Option<&Path>,
    wasm_loader: Option<&WasmPluginLoader>,
    components: &ComponentMap,
    prevalidated: Option<ValidatedWasmBatch>,
) -> Result<ValidatedWasmBatch, HostError> {
    validate_wasm_actions_sync_with_profile(
        actions,
        base_dir,
        wasm_loader,
        WasmResourceProfile::Minimal,
        components,
        prevalidated,
    )
}

#[doc(hidden)]
pub fn validate_wasm_actions_sync_with_profile(
    actions: &[GroupAction],
    base_dir: Option<&Path>,
    wasm_loader: Option<&WasmPluginLoader>,
    wasm_profile: WasmResourceProfile,
    components: &ComponentMap,
    prevalidated: Option<ValidatedWasmBatch>,
) -> Result<ValidatedWasmBatch, HostError> {
    let mut batch = prevalidated.unwrap_or_default();
    let mut canonical_base: Option<PathBuf> = None;

    for (name, decl) in collect_action_wasm_decls(actions, components) {
        let key = decl_validation_key(decl);
        if batch.get(&key).is_some() {
            continue;
        }
        let resolved_base = match base_dir {
            Some(dir) => {
                if canonical_base.is_none() {
                    canonical_base = Some(
                        canonicalize_base_dir(dir)
                            .map_err(|err| HostError::new("WASM_PATH_OUTSIDE_BASE_DIR", err))?,
                    );
                }
                canonical_base.as_deref()
            }
            None => None,
        };
        let path = resolve_confined_wasm_path_with_canonical_base(&name, resolved_base)
            .map_err(map_wasm_path_err)?;
        let manifest = resolve_decl_wasm_manifest(decl, &path, resolved_base)
            .map_err(|err| HostError::new("INVALID_WASM_MANIFEST", err.to_string()))?;
        let (manifest, checked_with_loader) = validate_resolved_manifest_and_config(
            decl,
            &name,
            manifest,
            wasm_loader,
            wasm_profile,
        )?;
        batch.insert(
            key,
            ValidatedWasmEntry {
                path,
                manifest,
                checked_with_loader,
            },
        );
    }
    Ok(batch)
}
