use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use cordis_core::Component;
use cordis_core::integrity::{Blake3Hash, IntegrityError, IntegrityLedger};
use cordis_core::lock::lock;
use cordis_package_wasm::{WasmPluginManifest, WasmPluginObserver};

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

impl WasmPluginTableInner {
    fn log_load(&mut self, plugin: &ActiveWasmPlugin) {
        let path_str = plugin.path.to_string_lossy().into_owned();
        let _ = self.ledger.append_postcard(
            "include.wasm.load",
            &(path_str, plugin.digest, plugin.signer_key_id),
        );
    }

    fn evict_path(&mut self, path: &Path) -> Option<ActiveWasmPlugin> {
        if let Some(slot) = self.by_path.get_mut(path)
            && slot.ref_count > 1
        {
            slot.ref_count -= 1;
            return None;
        }
        let evicted = self.by_path.remove(path).map(|s| s.plugin)?;
        let path_str = evicted.path.to_string_lossy().into_owned();
        let _ = self
            .ledger
            .append_postcard("include.wasm.unload", &(path_str, evicted.digest));
        Some(evicted)
    }

    fn insert_or_bump(&mut self, plugin: ActiveWasmPlugin, bump_ref: bool) {
        self.log_load(&plugin);
        let path = plugin.path.clone();
        match self.by_path.get_mut(&path) {
            Some(slot) => {
                slot.plugin = plugin;
                slot.ref_count = if bump_ref {
                    slot.ref_count + 1
                } else {
                    slot.ref_count.max(1)
                };
            }
            None => {
                self.by_path.insert(
                    path,
                    WasmPluginSlot {
                        plugin,
                        ref_count: 1,
                    },
                );
            }
        }
    }
}

#[derive(Clone, Default)]
pub struct WasmPluginTable {
    inner: Arc<Mutex<WasmPluginTableInner>>,
}

impl WasmPluginTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn record(&self, plugin: ActiveWasmPlugin) {
        lock(&self.inner).insert_or_bump(plugin, false);
    }

    pub fn record_for_fiber(&self, fiber_id: u64, plugin: ActiveWasmPlugin) {
        let mut inner = lock(&self.inner);
        let path = plugin.path.clone();
        if let Some(prev_path) = inner.by_fiber.insert(fiber_id, path.clone()) {
            if prev_path == path {
                inner.log_load(&plugin);
                if let Some(slot) = inner.by_path.get_mut(&path) {
                    slot.plugin = plugin;
                    return;
                }
            } else {
                inner.evict_path(&prev_path);
            }
        }
        inner.insert_or_bump(plugin, true);
    }

    pub fn remove_by_fiber(&self, fiber_id: u64) -> Option<ActiveWasmPlugin> {
        let mut inner = lock(&self.inner);
        let path = inner.by_fiber.remove(&fiber_id)?;
        inner.evict_path(&path)
    }

    pub fn remove(&self, path: &Path) -> Option<ActiveWasmPlugin> {
        {
            let mut inner = lock(&self.inner);
            if inner.by_path.contains_key(path) {
                return inner.evict_path(path);
            }
            if inner.by_path.is_empty() {
                return None;
            }
        }
        let canonical = std::fs::canonicalize(path).ok()?;
        (canonical != path).then(|| lock(&self.inner).evict_path(&canonical))?
    }

    pub fn get(&self, path: &Path) -> Option<ActiveWasmPlugin> {
        {
            let inner = lock(&self.inner);
            if let Some(slot) = inner.by_path.get(path) {
                return Some(slot.plugin.clone());
            }
            if inner.by_path.is_empty() {
                return None;
            }
        }
        let canonical = std::fs::canonicalize(path).ok()?;
        (canonical != path).then(|| {
            lock(&self.inner)
                .by_path
                .get(&canonical)
                .map(|s| s.plugin.clone())
        })?
    }

    pub fn get_by_fiber(&self, fiber_id: u64) -> Option<ActiveWasmPlugin> {
        let inner = lock(&self.inner);
        let path = inner.by_fiber.get(&fiber_id)?;
        inner.by_path.get(path).map(|s| s.plugin.clone())
    }

    pub fn paths(&self) -> Vec<PathBuf> {
        let mut paths: Vec<PathBuf> = lock(&self.inner).by_path.keys().cloned().collect();
        paths.sort();
        paths
    }

    pub fn all(&self) -> Vec<ActiveWasmPlugin> {
        lock(&self.inner)
            .by_path
            .values()
            .map(|s| s.plugin.clone())
            .collect()
    }

    pub fn len(&self) -> usize {
        lock(&self.inner).by_path.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn ledger_snapshot(&self) -> IntegrityLedger {
        lock(&self.inner).ledger.clone()
    }

    pub fn ledger_head(&self) -> Blake3Hash {
        lock(&self.inner).ledger.head()
    }

    pub fn verify_ledger(&self) -> Result<(), IntegrityError> {
        lock(&self.inner).ledger.verify()
    }
}
