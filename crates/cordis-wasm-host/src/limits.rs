use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use wasmtime::{StoreLimits, StoreLimitsBuilder};

/// Default bounded capacity for per-plugin asynchronous event delivery queues.
pub(crate) const DEFAULT_EVENT_QUEUE_CAPACITY: usize = 256;

/// Per-store resource budget enforced on every sandboxed WASM plugin instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmResourceLimits {
    /// Maximum linear memory bytes per store (default: 16 MiB).
    pub max_memory_bytes: usize,
    /// Maximum table elements per store (default: 10,000).
    pub max_table_elements: u32,
    /// Maximum concurrent instances per store (default: 10).
    pub max_instances: usize,
    /// Maximum tables per store (default: 10).
    pub max_tables: usize,
    /// Maximum linear memories per store (default: 2).
    pub max_memories: usize,
    /// Initial fuel budget per store execution (default: `Some(10_000_000)`).
    pub initial_fuel: Option<u64>,
    /// Fuel budget allocated specifically for `lifecycle.dispose()` cleanup (default: `Some(1_000_000)`).
    pub dispose_fuel: Option<u64>,
    /// Initial epoch deadline ticks before trapping (default: `Some(1)`).
    pub epoch_deadline: Option<u64>,
    /// Optional automatic epoch ticker interval. When `Some`, `WasmPluginLoader::new`
    /// spawns a weak-referenced background ticker that advances engine epochs.
    pub epoch_tick_interval: Option<Duration>,
}

impl Default for WasmResourceLimits {
    fn default() -> Self {
        Self {
            max_memory_bytes: 16 * 1024 * 1024,
            max_table_elements: 10_000,
            max_instances: 10,
            max_tables: 10,
            max_memories: 2,
            initial_fuel: Some(10_000_000),
            dispose_fuel: Some(1_000_000),
            epoch_deadline: Some(1),
            epoch_tick_interval: None,
        }
    }
}

impl WasmResourceLimits {
    /// Builds a [`wasmtime::StoreLimits`] instance enforcing memory, table, and instance caps.
    pub fn build_store_limits(&self) -> StoreLimits {
        StoreLimitsBuilder::new()
            .memory_size(self.max_memory_bytes)
            .table_elements(self.max_table_elements as usize)
            .instances(self.max_instances)
            .tables(self.max_tables)
            .memories(self.max_memories)
            .trap_on_grow_failure(true)
            .build()
    }
}

/// Tracks the lifetime of a Wasmtime `Store` so callers and tests can observe
/// deterministic teardown and store drops during fiber disposal or hot reload.
#[derive(Debug, Default)]
pub struct StoreDropTracker {
    active: AtomicUsize,
    dropped: AtomicUsize,
    last_dropped: AtomicBool,
}

impl StoreDropTracker {
    /// Creates a new [`StoreDropTracker`].
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Number of currently live stores attached to this tracker.
    pub fn active_count(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }

    /// Total number of stores that have been dropped.
    pub fn dropped_count(&self) -> usize {
        self.dropped.load(Ordering::SeqCst)
    }

    /// Returns `true` if at least one store has been dropped and none remain active.
    pub fn all_dropped(&self) -> bool {
        self.dropped_count() > 0 && self.active_count() == 0
    }

    pub(crate) fn guard(self: &Arc<Self>) -> StoreDropGuard {
        self.active.fetch_add(1, Ordering::SeqCst);
        self.last_dropped.store(false, Ordering::SeqCst);
        StoreDropGuard {
            tracker: Arc::clone(self),
        }
    }
}

pub(crate) struct StoreDropGuard {
    tracker: Arc<StoreDropTracker>,
}

impl Drop for StoreDropGuard {
    fn drop(&mut self) {
        self.tracker.active.fetch_sub(1, Ordering::SeqCst);
        self.tracker.dropped.fetch_add(1, Ordering::SeqCst);
        self.tracker.last_dropped.store(true, Ordering::SeqCst);
    }
}
