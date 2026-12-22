use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use cordis_core::Component;
use cordis_core::integrity::{Blake3Hash, IntegrityError, IntegrityLedger};
use cordis_package_wasm::{WasmPluginManifest, WasmPluginObserver};

/// Metadata for an active declarative `.wasm` plugin spawned by [`super::NativeSpecHost`].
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

struct WasmPluginSlot {
    plugin: ActiveWasmPlugin,
    ref_count: usize,
}

#[derive(Default)]
struct WasmPluginTableInner {
    by_path: HashMap<PathBuf, WasmPluginSlot>,
    by_fiber: HashMap<u64, PathBuf>,
    ledger: IntegrityLedger,
}

/// Thread-safe table mapping canonical `.wasm` file paths to active declarative plugins
/// with O(1) fiber-keyed and reference-counted removal.
#[derive(Clone, Default)]
pub struct WasmPluginTable {
    inner: Arc<Mutex<WasmPluginTableInner>>,
}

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
    ///
    /// Checks `by_path` directly under the lock first (zero syscalls for canonical paths or
    /// empty tables) and only falls back to `std::fs::canonicalize` on a miss.
    pub fn remove(&self, path: &Path) -> Option<ActiveWasmPlugin> {
        {
            let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if inner.by_path.contains_key(path) {
                let evicted = decrement_path_slot(&mut inner.by_path, path);
                if let Some(ref plugin) = evicted {
                    let evicted_path = plugin.path.to_string_lossy().into_owned();
                    let _ = inner
                        .ledger
                        .append_postcard("include.wasm.unload", &(evicted_path, plugin.digest));
                }
                return evicted;
            }
            if inner.by_path.is_empty() {
                return None;
            }
        }

        let canonical = std::fs::canonicalize(path).ok()?;
        if canonical == path {
            return None;
        }

        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let evicted = decrement_path_slot(&mut inner.by_path, &canonical);
        if let Some(ref plugin) = evicted {
            let evicted_path = plugin.path.to_string_lossy().into_owned();
            let _ = inner
                .ledger
                .append_postcard("include.wasm.unload", &(evicted_path, plugin.digest));
        }
        evicted
    }

    /// Looks up an active `.wasm` plugin by canonical or raw path in O(1) time.
    ///
    /// Queries `by_path` directly under the lock first (zero syscalls for canonical paths or
    /// empty tables) and only falls back to `std::fs::canonicalize` on a miss.
    pub fn get(&self, path: &Path) -> Option<ActiveWasmPlugin> {
        {
            let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(slot) = inner.by_path.get(path) {
                return Some(slot.plugin.clone());
            }
            if inner.by_path.is_empty() {
                return None;
            }
        }

        let canonical = std::fs::canonicalize(path).ok()?;
        if canonical == path {
            return None;
        }

        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner
            .by_path
            .get(&canonical)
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
