use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use cordis_core::integrity::{Blake3Hash, Blake3Hasher};
use cordis_core::lock::lock;
use cordis_spec::{ConfigValue, GROUP_NAME, GroupAction, HostError};
use cordis_wasm_host::{WasmPluginLoader, WasmPluginManifest, WasmResourceLimits};

use super::manifest::{parse_decl_wasm_manifest, validate_decl_wasm_config};
use super::types::{
    ComponentMap, decl_name, extract_group_items, is_decl_disabled, is_wasm_specifier, unwrap_raw,
};
use super::wasm_path::{
    canonicalize_base_dir, canonicalize_base_dir_async,
    resolve_confined_wasm_path_with_canonical_base,
    resolve_confined_wasm_path_with_canonical_base_async,
};

/// Single pre-validated declarative `.wasm` entry handed off from off-lock pre-validation
/// (or synchronous batch fallback) to [`super::NativeSpecHost`] and [`super::spawner`].
#[derive(Clone)]
pub(crate) struct ValidatedWasmEntry {
    pub(crate) path: PathBuf,
    pub(crate) manifest: Arc<WasmPluginManifest>,
    pub(crate) checked_with_loader: bool,
}

/// Batch of pre-validated declarative `.wasm` entries keyed by deterministic BLAKE3 digest
/// of each unwrapped declaration [`ConfigValue`].
#[derive(Clone, Default)]
pub(crate) struct ValidatedWasmBatch {
    entries: HashMap<Blake3Hash, ValidatedWasmEntry>,
}

impl ValidatedWasmBatch {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn get(&self, key: &Blake3Hash) -> Option<&ValidatedWasmEntry> {
        self.entries.get(key)
    }

    pub(crate) fn insert(&mut self, key: Blake3Hash, entry: ValidatedWasmEntry) {
        self.entries.insert(key, entry);
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Shared handoff slot connecting [`super::NativeSpecHost`] and [`super::spawner`] so
/// `spawn_inner_fiber` and initial async activation reuse pre-validated entries in O(1) time.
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

/// Computes a deterministic, zero-allocation BLAKE3 key for an unwrapped declarative
/// [`ConfigValue`] entry so `ValidatedWasmBatch` lookups are O(1) and collision-free.
pub(crate) fn decl_validation_key(decl: &ConfigValue) -> Blake3Hash {
    let mut hasher = Blake3Hasher::new();
    hash_config_value(&mut hasher, unwrap_raw(decl));
    hasher.finalize()
}

fn hash_config_value(hasher: &mut Blake3Hasher, value: &ConfigValue) {
    match unwrap_raw(value) {
        ConfigValue::Null => {
            hasher.update(&[0u8]);
        }
        ConfigValue::Bool(b) => {
            hasher.update(&[1u8, u8::from(*b)]);
        }
        ConfigValue::Int(n) => {
            hasher.update(&[2u8]);
            hasher.update(&n.to_le_bytes());
        }
        ConfigValue::Float(f) => {
            hasher.update(&[3u8]);
            hasher.update(&f.to_bits().to_le_bytes());
        }
        ConfigValue::String(s) => {
            hasher.update(&[4u8]);
            hasher.update_len_prefixed(s.as_bytes());
        }
        ConfigValue::JsExpr(expr) => {
            hasher.update(&[5u8]);
            hasher.update_len_prefixed(expr.as_bytes());
        }
        ConfigValue::Array(items) => {
            hasher.update(&[6u8]);
            hasher.update(&(items.len() as u64).to_le_bytes());
            for item in items {
                hash_config_value(hasher, item);
            }
        }
        ConfigValue::Object(entries) => {
            hasher.update(&[7u8]);
            hasher.update(&(entries.len() as u64).to_le_bytes());
            for (k, v) in entries.as_slice() {
                hasher.update_len_prefixed(k.as_bytes());
                hash_config_value(hasher, v);
            }
        }
        ConfigValue::Opaque(id) => {
            hasher.update(&[8u8]);
            hasher.update(&id.to_le_bytes());
        }
        ConfigValue::RawValue(_) => unreachable!("unwrap_raw removes RawValue"),
    }
}

fn validate_manifest_and_config(
    decl: &ConfigValue,
    name: &str,
    wasm_loader: Option<&WasmPluginLoader>,
) -> Result<(Arc<WasmPluginManifest>, bool), HostError> {
    let manifest = parse_decl_wasm_manifest(decl)
        .map_err(|err| HostError::new("INVALID_WASM_MANIFEST", err.to_string()))?;

    if let Some(ref schema) = manifest.config_schema {
        validate_decl_wasm_config(name, decl.get("config"), schema)
            .map_err(|err| HostError::new("INVALID_WASM_CONFIG", err.to_string()))?;
    }

    let checked_with_loader = if let Some(loader) = wasm_loader {
        loader
            .resolve_manifest_limits(&manifest)
            .map_err(|err| HostError::new("INVALID_WASM_MANIFEST", err.to_string()))?;
        loader
            .resolve_manifest_fs_scope(&manifest)
            .map_err(|err| HostError::new("INVALID_WASM_MANIFEST", err.to_string()))?;
        true
    } else {
        if let Some(ref overrides) = manifest.limits {
            WasmResourceLimits::default()
                .apply_manifest_limits(overrides)
                .map_err(|err| HostError::new("INVALID_WASM_MANIFEST", err.to_string()))?;
        }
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
        return;
    }
    if is_wasm_specifier(&name) && !components.contains(&name) {
        out.push((name, decl));
    }
}

fn extract_group_items_slice(decl: &ConfigValue) -> &[ConfigValue] {
    match decl.get("config").map(unwrap_raw) {
        Some(ConfigValue::Array(items)) => items.as_slice(),
        _ => &[],
    }
}

/// Async off-lock pre-validation stage for all enabled declarative `.wasm` entries in `actions`
/// (including nested `@cordisjs/group` declarations).
///
/// Canonicalizes `base_dir` at most once per call using `tokio::fs::canonicalize` and validates
/// every entry before `Mutex<IncludeInner>` is acquired.
pub(crate) async fn prevalidate_wasm_actions_async(
    actions: &[GroupAction],
    base_dir: Option<&Path>,
    wasm_loader: Option<&WasmPluginLoader>,
    components: &ComponentMap,
) -> Result<ValidatedWasmBatch, HostError> {
    let mut decls = Vec::new();
    for action in actions {
        match action {
            GroupAction::Create { config, .. } | GroupAction::Update { config, .. } => {
                collect_enabled_wasm_decls(config, components, &mut decls);
            }
            GroupAction::Remove { .. } => {}
        }
    }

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
                .map_err(|err| {
                    if err.starts_with("INVALID_WASM_URL:") {
                        HostError::new("INVALID_WASM_URL", err)
                    } else {
                        HostError::new("WASM_PATH_OUTSIDE_BASE_DIR", err)
                    }
                })?;
        let (manifest, checked_with_loader) =
            validate_manifest_and_config(decl, &name, wasm_loader)?;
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

/// Synchronous validation fallback for [`super::NativeSpecHost::apply_group_actions`].
///
/// Reuses any entries already present in `prevalidated` with zero syscalls; for direct callers
/// or entries missing from `prevalidated`, canonicalizes `base_dir` at most once per call and
/// populates the returned [`ValidatedWasmBatch`] so `spawn_inner_fiber` and initial activation
/// still avoid redundant passes.
pub(crate) fn validate_wasm_actions_sync(
    actions: &[GroupAction],
    base_dir: Option<&Path>,
    wasm_loader: Option<&WasmPluginLoader>,
    components: &ComponentMap,
    prevalidated: Option<ValidatedWasmBatch>,
) -> Result<ValidatedWasmBatch, HostError> {
    let mut batch = prevalidated.unwrap_or_default();
    let mut canonical_base: Option<PathBuf> = None;

    for action in actions {
        match action {
            GroupAction::Create { config, .. } | GroupAction::Update { config, .. } => {
                validate_decl_tree_sync(
                    config,
                    base_dir,
                    &mut canonical_base,
                    wasm_loader,
                    components,
                    &mut batch,
                )?;
            }
            GroupAction::Remove { .. } => {}
        }
    }

    Ok(batch)
}

fn validate_decl_tree_sync(
    decl: &ConfigValue,
    base_dir: Option<&Path>,
    canonical_base: &mut Option<PathBuf>,
    wasm_loader: Option<&WasmPluginLoader>,
    components: &ComponentMap,
    batch: &mut ValidatedWasmBatch,
) -> Result<(), HostError> {
    let decl = unwrap_raw(decl);
    if is_decl_disabled(decl) {
        return Ok(());
    }

    let name = decl_name(decl);
    if name == GROUP_NAME {
        for item in extract_group_items(decl) {
            validate_decl_tree_sync(
                &item,
                base_dir,
                canonical_base,
                wasm_loader,
                components,
                batch,
            )?;
        }
        return Ok(());
    }

    if !is_wasm_specifier(&name) || components.contains(&name) {
        return Ok(());
    }

    let key = decl_validation_key(decl);
    if batch.get(&key).is_some() {
        return Ok(());
    }

    let resolved_base = match base_dir {
        Some(dir) => {
            if canonical_base.is_none() {
                *canonical_base = Some(
                    canonicalize_base_dir(dir)
                        .map_err(|err| HostError::new("WASM_PATH_OUTSIDE_BASE_DIR", err))?,
                );
            }
            canonical_base.as_deref()
        }
        None => None,
    };

    let path =
        resolve_confined_wasm_path_with_canonical_base(&name, resolved_base).map_err(|err| {
            if err.starts_with("INVALID_WASM_URL:") {
                HostError::new("INVALID_WASM_URL", err)
            } else {
                HostError::new("WASM_PATH_OUTSIDE_BASE_DIR", err)
            }
        })?;

    let (manifest, checked_with_loader) = validate_manifest_and_config(decl, &name, wasm_loader)?;
    batch.insert(
        key,
        ValidatedWasmEntry {
            path,
            manifest,
            checked_with_loader,
        },
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static COUNTER: AtomicUsize = AtomicUsize::new(0);

    fn make_temp_dir(prefix: &str) -> PathBuf {
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cordis-wasm-val-{prefix}-{}-{id}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[tokio::test]
    async fn prevalidate_async_hands_off_single_pass_batch_without_sync_revalidation() {
        let dir = make_temp_dir("handoff");
        let plugin_a = dir.join("a.wasm");
        let plugin_b = dir.join("nested").join("b.wasm");
        std::fs::create_dir_all(plugin_b.parent().unwrap()).unwrap();
        std::fs::write(&plugin_a, b"\0asm\x01\0\0\0").unwrap();
        std::fs::write(&plugin_b, b"\0asm\x01\0\0\0").unwrap();
        let canonical_a = std::fs::canonicalize(&plugin_a).unwrap();
        let canonical_b = std::fs::canonicalize(&plugin_b).unwrap();

        let decl_a = ConfigValue::object(vec![
            ("id".to_owned(), ConfigValue::String("a".to_owned())),
            (
                "name".to_owned(),
                ConfigValue::String("./a.wasm".to_owned()),
            ),
        ]);
        let decl_b = ConfigValue::object(vec![
            ("id".to_owned(), ConfigValue::String("b".to_owned())),
            (
                "name".to_owned(),
                ConfigValue::String("./nested/b.wasm".to_owned()),
            ),
        ]);
        let decl_disabled = ConfigValue::object(vec![
            ("id".to_owned(), ConfigValue::String("disabled".to_owned())),
            (
                "name".to_owned(),
                ConfigValue::String("../outside/never.wasm".to_owned()),
            ),
            ("disabled".to_owned(), ConfigValue::Bool(true)),
        ]);
        let group_decl = ConfigValue::object(vec![
            ("id".to_owned(), ConfigValue::String("grp".to_owned())),
            (
                "name".to_owned(),
                ConfigValue::String(GROUP_NAME.to_owned()),
            ),
            (
                "config".to_owned(),
                ConfigValue::Array(vec![decl_b.clone(), decl_disabled]),
            ),
        ]);

        let actions = vec![
            GroupAction::Create {
                id: "a".to_owned(),
                config: decl_a.clone(),
            },
            GroupAction::Create {
                id: "grp".to_owned(),
                config: group_decl,
            },
        ];

        let components = ComponentMap::new();
        let batch = prevalidate_wasm_actions_async(&actions, Some(&dir), None, &components)
            .await
            .expect("off-lock async pre-validation must succeed");

        let entry_a = batch
            .get(&decl_validation_key(&decl_a))
            .expect("top-level plugin must be in batch");
        assert_eq!(entry_a.path, canonical_a);
        let entry_b = batch
            .get(&decl_validation_key(&decl_b))
            .expect("nested group plugin must be in batch");
        assert_eq!(entry_b.path, canonical_b);

        // Remove the directory completely: sync validation with the pre-validated batch must
        // succeed with ZERO filesystem syscalls because every entry hits the batch in O(1).
        std::fs::remove_dir_all(&dir).unwrap();
        let reused =
            validate_wasm_actions_sync(&actions, Some(&dir), None, &components, Some(batch))
                .expect("sync handoff must reuse pre-validated batch with zero syscalls");
        assert_eq!(
            reused.get(&decl_validation_key(&decl_a)).unwrap().path,
            canonical_a
        );
        assert_eq!(
            reused.get(&decl_validation_key(&decl_b)).unwrap().path,
            canonical_b
        );

        // Without a pre-validated batch, sync fallback must fail closed on the missing directory.
        let err = validate_wasm_actions_sync(&actions, Some(&dir), None, &components, None)
            .err()
            .expect("direct sync fallback without batch must fail closed when base_dir is missing");
        assert_eq!(err.code, "WASM_PATH_OUTSIDE_BASE_DIR");
    }
}
