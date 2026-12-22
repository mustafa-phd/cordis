use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use cordis_core::Component;
use cordis_core::integrity::{Blake3Hash, IntegrityError, IntegrityLedger};
use cordis_package_wasm::{WasmPluginManifest, WasmPluginObserver};

use crate::protocol::{HmrError, HmrStatusResponse, validate_wasm_path};

use super::types::{WasmHmr, WatchedPlugin, canonicalize_best_effort};

impl WasmHmr {
    /// Registers a live `.wasm` plugin path, its active [`Component`], and its mandatory
    /// [`WasmPluginManifest`] for automatic hot reload.
    ///
    /// Validates the path (rejecting forbidden native addon extensions and non-`.wasm` paths)
    /// and validates the manifest via `manifest.validate()`, `loader.resolve_manifest_limits`,
    /// and `loader.resolve_manifest_fs_scope`.
    pub fn register(
        &self,
        path: impl AsRef<Path>,
        component: Component,
        manifest: WasmPluginManifest,
        observer: Option<WasmPluginObserver>,
    ) -> Result<PathBuf, HmrError> {
        self.register_with_digest(path, component, manifest, observer, Blake3Hash::ZERO)
    }

    /// Registers a live `.wasm` plugin path with its mandatory [`WasmPluginManifest`] and
    /// initial BLAKE3 digest for automatic hot reload.
    pub fn register_with_digest(
        &self,
        path: impl AsRef<Path>,
        component: Component,
        manifest: WasmPluginManifest,
        observer: Option<WasmPluginObserver>,
        digest: Blake3Hash,
    ) -> Result<PathBuf, HmrError> {
        let path = path.as_ref();
        validate_wasm_path(path)?;
        self.validate_manifest(&manifest)?;
        let inject = manifest.to_inject();
        let manifest_arc = Arc::new(manifest);
        {
            let mut plugins = self.inner.plugins.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(slot) = plugins.get_mut(path) {
                let canonical = slot.path.clone();
                slot.component = component;
                slot.inject = inject;
                slot.manifest = manifest_arc;
                slot.observer = observer;
                slot.digest = digest;
                return Ok(canonical);
            }
        }
        let canonical = canonicalize_best_effort(path);
        let entry = WatchedPlugin {
            path: canonical.clone(),
            component,
            inject,
            manifest: manifest_arc,
            observer,
            digest,
        };
        self.inner
            .plugins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(canonical.clone(), entry);
        Ok(canonical)
    }

    fn validate_manifest(&self, manifest: &WasmPluginManifest) -> Result<(), HmrError> {
        manifest.validate()?;
        self.inner.loader.resolve_manifest_limits(manifest)?;
        self.inner.loader.resolve_manifest_fs_scope(manifest)?;
        Ok(())
    }

    /// Returns the stored [`WasmPluginManifest`] for `path` in O(1) time, if registered.
    pub fn get_manifest(&self, path: impl AsRef<Path>) -> Option<Arc<WasmPluginManifest>> {
        let path = path.as_ref();
        {
            let plugins = self.inner.plugins.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = plugins.get(path) {
                return Some(Arc::clone(&entry.manifest));
            }
        }
        let canonical = canonicalize_best_effort(path);
        self.inner
            .plugins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&canonical)
            .map(|entry| Arc::clone(&entry.manifest))
    }

    /// Validates and atomically replaces the [`WasmPluginManifest`] for a registered plugin path
    /// in O(1) time.
    pub fn update_manifest(
        &self,
        path: impl AsRef<Path>,
        manifest: WasmPluginManifest,
    ) -> Result<Arc<WasmPluginManifest>, HmrError> {
        self.validate_manifest(&manifest)?;
        let inject = manifest.to_inject();
        let manifest_arc = Arc::new(manifest);
        let path = path.as_ref();
        {
            let mut plugins = self.inner.plugins.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(slot) = plugins.get_mut(path) {
                slot.manifest = Arc::clone(&manifest_arc);
                slot.inject = inject;
                return Ok(manifest_arc);
            }
        }
        let canonical = canonicalize_best_effort(path);
        let mut plugins = self.inner.plugins.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(slot) = plugins.get_mut(&canonical) {
            slot.manifest = Arc::clone(&manifest_arc);
            slot.inject = inject;
            Ok(manifest_arc)
        } else {
            Err(HmrError::NotRegistered(path.to_path_buf()))
        }
    }

    /// Unregisters a previously watched `.wasm` plugin path and disposes any matching
    /// single-file watcher and debounce task in O(1) time.
    pub fn unregister(&self, path: impl AsRef<Path>) -> bool {
        let path = path.as_ref();
        let (removed_plugin, canonical_key) = {
            let mut plugins = self.inner.plugins.lock().unwrap_or_else(|e| e.into_inner());
            if plugins.remove(path).is_some() {
                (true, Some(path.to_path_buf()))
            } else {
                drop(plugins);
                let canonical = canonicalize_best_effort(path);
                let mut plugins = self.inner.plugins.lock().unwrap_or_else(|e| e.into_inner());
                let removed = plugins.remove(&canonical).is_some();
                (removed, Some(canonical))
            }
        };

        let removed_local = self.unwatch_local_file(path, canonical_key.as_deref());

        let mut binding = {
            let mut file_watches = self
                .inner
                .file_watches
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            file_watches.remove(path).or_else(|| {
                canonical_key
                    .as_ref()
                    .and_then(|canon| file_watches.remove(canon))
            })
        };
        if let Some(ref mut b) = binding {
            b.dispose();
        }

        {
            let mut state = self
                .inner
                .event_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let raw_str = path.to_string_lossy();
            state.remove_active_error(raw_str.as_ref());
            if let Some(ref canon) = canonical_key {
                let canon_str = canon.to_string_lossy();
                state.remove_active_error(canon_str.as_ref());
            }
        }

        removed_plugin || removed_local || binding.is_some()
    }

    /// Returns the sorted canonical paths of all currently registered `.wasm` plugins.
    pub fn watched_paths(&self) -> Vec<PathBuf> {
        let mut paths: Vec<PathBuf> = self
            .inner
            .plugins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .cloned()
            .collect();
        paths.sort();
        paths
    }

    /// Returns the number of currently registered `.wasm` plugins in O(1) time.
    pub fn watched_plugin_count(&self) -> usize {
        self.inner
            .plugins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len()
    }

    /// Returns the total number of successful hot reloads since creation in O(1) time.
    pub fn reloaded_count(&self) -> u64 {
        self.inner.reloaded_count.load(Ordering::Relaxed)
    }

    /// Returns the number of active single-file watchers tracked by this [`WasmHmr`] instance.
    pub fn watched_file_count(&self) -> usize {
        let local_count = self
            .inner
            .shared_file_watches
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .file_parents
            .len();
        let virtual_count = self
            .inner
            .file_watches
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len();
        local_count + virtual_count
    }

    /// Returns the currently active [`Component`] for `path`, if registered.
    pub fn get_component(&self, path: impl AsRef<Path>) -> Option<Component> {
        let path = path.as_ref();
        {
            let plugins = self.inner.plugins.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = plugins.get(path) {
                return Some(entry.component.clone());
            }
        }
        let canonical = canonicalize_best_effort(path);
        self.inner
            .plugins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&canonical)
            .map(|entry| entry.component.clone())
    }

    /// Returns the latest [`WasmPluginObserver`] for `path`, if registered with observation enabled.
    pub fn latest_observer(&self, path: impl AsRef<Path>) -> Option<WasmPluginObserver> {
        let path = path.as_ref();
        {
            let plugins = self.inner.plugins.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(entry) = plugins.get(path) {
                return entry.observer.clone();
            }
        }
        let canonical = canonicalize_best_effort(path);
        self.inner
            .plugins
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&canonical)
            .and_then(|entry| entry.observer.clone())
    }

    /// Returns a cloned snapshot of the HMR transition [`IntegrityLedger`].
    pub fn ledger_snapshot(&self) -> IntegrityLedger {
        self.inner
            .ledger
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Returns the current head hash of the HMR transition [`IntegrityLedger`] in O(1) time.
    pub fn ledger_head(&self) -> Blake3Hash {
        self.inner
            .ledger
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .head()
    }

    /// Verifies the hash chain of the HMR transition [`IntegrityLedger`].
    pub fn verify_ledger(&self) -> Result<(), IntegrityError> {
        self.inner
            .ledger
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .verify()
    }

    /// Returns a `postcard`-serializable snapshot of HMR status and counters.
    pub fn status(&self) -> HmrStatusResponse {
        let watched_plugins = self
            .watched_paths()
            .into_iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect();
        let (ledger_head, ledger_len) = {
            let ledger = self.inner.ledger.lock().unwrap_or_else(|e| e.into_inner());
            (ledger.head(), ledger.len() as u64)
        };
        let (latest_seq, last_error) = {
            let state = self
                .inner
                .event_state
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            (state.next_seq, state.last_active_error())
        };
        HmrStatusResponse {
            watched_plugins,
            reloaded_count: self.inner.reloaded_count.load(Ordering::Relaxed),
            failed_count: self.inner.failed_count.load(Ordering::Relaxed),
            skipped_count: self.inner.skipped_count.load(Ordering::Relaxed),
            ledger_head,
            ledger_len,
            latest_seq,
            last_error,
        }
    }
}
