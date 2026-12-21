use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use wasmtime::{StoreLimits, StoreLimitsBuilder};

/// Default bounded capacity for per-plugin asynchronous event delivery queues.
pub const DEFAULT_EVENT_QUEUE_CAPACITY: usize = 256;

/// Default maximum WASM execution stack size in bytes (512 KiB).
pub const DEFAULT_MAX_WASM_STACK_BYTES: usize = 512 * 1024;
/// Default maximum hostcall payload size in bytes (1 MiB).
pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 1024 * 1024;
/// Default maximum active event subscriptions per plugin store.
pub const DEFAULT_MAX_SUBSCRIPTIONS: usize = 256;
/// Default maximum event propagation hop depth before rejecting re-emits.
pub const DEFAULT_MAX_EVENT_HOPS: u8 = 8;
/// Default maximum HTTP routes a single WASM plugin may register concurrently.
pub const DEFAULT_MAX_ROUTES_PER_PLUGIN: usize = 64;
/// Default global maximum HTTP routes across all plugins in a [`crate::ServerRouteRegistry`].
pub const DEFAULT_MAX_GLOBAL_ROUTES: usize = 1024;
/// Default maximum active timers a single WASM plugin may hold concurrently.
pub const DEFAULT_MAX_ACTIVE_TIMERS: usize = 64;
/// Default global maximum active timers across all plugins in a `timer` RPC bridge.
pub const DEFAULT_MAX_GLOBAL_ACTIVE_TIMERS: usize = 1024;
/// Default minimum repeating timer interval in milliseconds (prevents 0ms interval DoS).
pub const DEFAULT_MIN_TIMER_INTERVAL_MS: u64 = 10;
/// Default maximum compiled `PluginPre` entries retained in the content-addressed LRU cache.
pub const DEFAULT_MAX_CACHED_COMPONENTS: usize = 64;
/// Default maximum concurrent live instances per mounted plugin handle.
///
/// Defaults to `1` so stateful plugins keep single-instance isolation semantics unless they
/// opt into stateless concurrent execution.
pub const DEFAULT_MAX_CONCURRENT_INSTANCES: usize = 1;
/// Default total component instance slots reserved by the Wasmtime pooling allocator.
pub const DEFAULT_POOL_TOTAL_COMPONENT_INSTANCES: u32 = 128;
/// Default total linear memory slots reserved by the Wasmtime pooling allocator.
pub const DEFAULT_POOL_TOTAL_MEMORIES: u32 = 256;
/// Default total table slots reserved by the Wasmtime pooling allocator.
pub const DEFAULT_POOL_TOTAL_TABLES: u32 = 256;

/// Per-store resource budget enforced on every sandboxed WASM plugin instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmResourceLimits {
    /// Maximum linear memory bytes per store (default: 16 MiB).
    pub max_memory_bytes: usize,
    /// Maximum WASM execution stack bytes configured on the Wasmtime `Engine` (default: 512 KiB).
    pub max_wasm_stack_bytes: usize,
    /// Maximum byte length accepted by hostcall payloads (`service::call`, `events::emit`,
    /// `fs::read_file`, `fs::write_file`) (default: 1 MiB).
    pub max_payload_bytes: usize,
    /// Maximum concurrent event subscriptions per plugin store (default: 256).
    pub max_subscriptions: usize,
    /// Maximum event hop depth before `events::emit` rejects re-entrant/bouncing emits (default: 8).
    pub max_event_hops: u8,
    /// Maximum concurrent HTTP routes a single plugin may register via the `server` RPC bridge (default: 64).
    pub max_routes_per_plugin: usize,
    /// Maximum concurrent active timers a single plugin may hold via the `timer` RPC bridge (default: 64).
    pub max_active_timers: usize,
    /// Minimum repeating timer interval in milliseconds permitted via the `timer` RPC bridge (default: 10).
    pub min_timer_interval_ms: u64,
    /// Bounded capacity for each plugin's asynchronous event delivery queue (default: 256).
    pub event_queue_capacity: usize,
    /// Maximum compiled `PluginPre` entries kept in the loader's O(1) LRU cache (default: 64).
    pub max_cached_components: usize,
    /// Maximum concurrent live instances pooled per mounted plugin handle (default: 1).
    pub max_concurrent_instances: usize,
    /// Whether to configure Wasmtime's `InstanceAllocationStrategy::Pooling` on the engine
    /// (default: `true`).
    pub enable_pooling_allocator: bool,
    /// Total component instance slots reserved by the Wasmtime pooling allocator (default: 128).
    pub pool_total_component_instances: u32,
    /// Total linear memory slots reserved by the Wasmtime pooling allocator (default: 256).
    pub pool_total_memories: u32,
    /// Total table slots reserved by the Wasmtime pooling allocator (default: 256).
    pub pool_total_tables: u32,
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
            max_wasm_stack_bytes: DEFAULT_MAX_WASM_STACK_BYTES,
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
            max_subscriptions: DEFAULT_MAX_SUBSCRIPTIONS,
            max_event_hops: DEFAULT_MAX_EVENT_HOPS,
            max_routes_per_plugin: DEFAULT_MAX_ROUTES_PER_PLUGIN,
            max_active_timers: DEFAULT_MAX_ACTIVE_TIMERS,
            min_timer_interval_ms: DEFAULT_MIN_TIMER_INTERVAL_MS,
            event_queue_capacity: DEFAULT_EVENT_QUEUE_CAPACITY,
            max_cached_components: DEFAULT_MAX_CACHED_COMPONENTS,
            max_concurrent_instances: DEFAULT_MAX_CONCURRENT_INSTANCES,
            enable_pooling_allocator: true,
            pool_total_component_instances: DEFAULT_POOL_TOTAL_COMPONENT_INSTANCES,
            pool_total_memories: DEFAULT_POOL_TOTAL_MEMORIES,
            pool_total_tables: DEFAULT_POOL_TOTAL_TABLES,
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
