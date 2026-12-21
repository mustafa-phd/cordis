use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use wasmtime::{StoreLimits, StoreLimitsBuilder};

/// Default bounded capacity for per-plugin asynchronous event delivery queues.
pub const DEFAULT_EVENT_QUEUE_CAPACITY: usize = 256;

/// Default maximum WASM execution stack size in bytes (512 KiB).
pub const DEFAULT_MAX_WASM_STACK_BYTES: usize = 512 * 1024;
/// Default maximum `.wasm` module file size in bytes accepted by the loader (32 MiB).
pub const DEFAULT_MAX_WASM_MODULE_BYTES: usize = 32 * 1024 * 1024;
/// Default maximum detached `.wasm.sig` signature sidecar size in bytes (64 KiB).
pub const DEFAULT_MAX_SIGNATURE_BYTES: usize = 64 * 1024;
/// Default maximum hostcall payload size in bytes (1 MiB).
pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 1024 * 1024;
/// Default maximum WASI stdout/stderr capture buffer size in bytes per stream per store (16 KiB).
pub const DEFAULT_MAX_STDIO_BYTES: usize = 16 * 1024;
/// Default maximum WASI stdout/stderr single-line byte length before UTF-8-safe truncation (4 KiB).
pub const DEFAULT_MAX_STDIO_LINE_BYTES: usize = 4 * 1024;
/// Default maximum WASI stdout/stderr total buffer size in bytes per stream per store (16 KiB).
pub const DEFAULT_MAX_STDIO_BUFFER_BYTES: usize = DEFAULT_MAX_STDIO_BYTES;
/// Default maximum number of explicit WASI environment entries permitted per plugin store.
pub const DEFAULT_MAX_WASI_ENV_ENTRIES: usize = 64;
/// Default maximum number of explicit WASI CLI arguments permitted per plugin store.
pub const DEFAULT_MAX_WASI_ARGS: usize = 64;
/// Default maximum active event subscriptions per plugin store.
pub const DEFAULT_MAX_SUBSCRIPTIONS: usize = 256;
/// Default maximum event propagation hop depth before rejecting re-emits.
pub const DEFAULT_MAX_EVENT_HOPS: u8 = 8;
/// Default maximum HTTP routes a single WASM plugin may register concurrently.
pub const DEFAULT_MAX_ROUTES_PER_PLUGIN: usize = 64;
/// Default global maximum HTTP routes across all plugins in a [`crate::ServerRouteRegistry`].
pub const DEFAULT_MAX_GLOBAL_ROUTES: usize = 1024;
/// Default maximum SSR `<head>` hooks a single WASM plugin may register concurrently.
pub const DEFAULT_MAX_HEAD_HOOKS_PER_PLUGIN: usize = 64;
/// Default global maximum SSR `<head>` hooks across all plugins in an [`crate::SsrBridge`].
pub const DEFAULT_MAX_GLOBAL_HEAD_HOOKS: usize = 1024;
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
/// Default wall-clock interval between automatic Wasmtime engine epoch ticks (50 ms).
pub const DEFAULT_EPOCH_TICK_INTERVAL: Duration = Duration::from_millis(50);
/// Default epoch deadline in ticks before interrupting a runaway plugin (100 ticks = 5 s at 50 ms/tick).
pub const DEFAULT_EPOCH_DEADLINE: u64 = 100;
/// Default fuel consumption interval between cooperative async yields when fuel-based yielding is active.
pub const DEFAULT_FUEL_ASYNC_YIELD_INTERVAL: u64 = 20_000;

/// Per-store resource budget enforced on every sandboxed WASM plugin instance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmResourceLimits {
    /// Maximum linear memory bytes per store (default: 16 MiB).
    pub max_memory_bytes: usize,
    /// Maximum WASM execution stack bytes configured on the Wasmtime `Engine` (default: 512 KiB).
    pub max_wasm_stack_bytes: usize,
    /// Maximum `.wasm` module file size in bytes read from disk by [`crate::WasmPluginLoader`]
    /// (default: 32 MiB).
    pub max_wasm_module_bytes: usize,
    /// Maximum detached `.wasm.sig` sidecar size in bytes read from disk by
    /// [`crate::WasmPluginLoader`] (default: 64 KiB).
    pub max_signature_bytes: usize,
    /// Maximum byte length accepted by hostcall payloads (`service::call`, `events::emit`,
    /// `fs::read_file`, `fs::write_file`, `fs::read_dir`) (default: 1 MiB).
    pub max_payload_bytes: usize,
    /// Maximum byte length captured per WASI stdout/stderr stream per store (default: 16 KiB).
    ///
    /// Kept in alignment with [`Self::max_stdio_buffer_bytes`]; the tighter of the two is enforced.
    pub max_stdio_bytes: usize,
    /// Maximum byte length emitted per WASI stdout/stderr line before UTF-8-safe truncation (default: 4 KiB).
    pub max_stdio_line_bytes: usize,
    /// Maximum total buffer bytes retained per WASI stdout/stderr stream per store (default: 16 KiB).
    pub max_stdio_buffer_bytes: usize,
    /// Maximum number of explicit WASI environment entries permitted per plugin (default: 64).
    pub max_wasi_env_entries: usize,
    /// Maximum number of explicit WASI CLI arguments permitted per plugin (default: 64).
    pub max_wasi_args: usize,
    /// Host ceiling permitting plugins to capture/forward WASI stdout (default: `true`).
    pub wasi_allow_stdout: bool,
    /// Host ceiling permitting plugins to capture/forward WASI stderr (default: `true`).
    pub wasi_allow_stderr: bool,
    /// Host ceiling permitting plugins to receive explicit WASI environment entries (default: `true`).
    pub wasi_allow_env: bool,
    /// Host ceiling permitting plugins to receive explicit WASI CLI arguments (default: `true`).
    pub wasi_allow_args: bool,
    /// Host ceiling permitting plugins to access the host WASI wall clock (default: `true`).
    pub wasi_allow_wall_clock: bool,
    /// Host ceiling permitting plugins to access the host WASI monotonic clock (default: `true`).
    pub wasi_allow_monotonic_clock: bool,
    /// Maximum concurrent event subscriptions per plugin store (default: 256).
    pub max_subscriptions: usize,
    /// Maximum event hop depth before `events::emit` rejects re-entrant/bouncing emits (default: 8).
    pub max_event_hops: u8,
    /// Maximum concurrent HTTP routes a single plugin may register via the `server` RPC bridge (default: 64).
    pub max_routes_per_plugin: usize,
    /// Maximum concurrent SSR `<head>` hooks a single plugin may register via the `ssr` RPC bridge (default: 64).
    pub max_head_hooks_per_plugin: usize,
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
    /// Initial epoch deadline ticks before trapping (default: `Some(DEFAULT_EPOCH_DEADLINE)`).
    pub epoch_deadline: Option<u64>,
    /// Optional automatic epoch ticker interval (default: `Some(DEFAULT_EPOCH_TICK_INTERVAL)`).
    /// When `Some`, `WasmPluginLoader::new` spawns a weak-referenced background ticker that
    /// advances engine epochs. Set to `None` to opt out for manual epoch control.
    pub epoch_tick_interval: Option<Duration>,
    /// Optional fuel consumption interval between cooperative async yields to the Tokio scheduler
    /// (default: `None`). When `Some`, Wasmtime yields every `N` fuel units (`Some(0)` is normalized
    /// to `Some(1)`). When `None` and `epoch_tick_interval` is also `None`, the loader falls back to
    /// `Some(DEFAULT_FUEL_ASYNC_YIELD_INTERVAL)`.
    pub fuel_async_yield_interval: Option<u64>,
}

impl Default for WasmResourceLimits {
    fn default() -> Self {
        Self {
            max_memory_bytes: 16 * 1024 * 1024,
            max_wasm_stack_bytes: DEFAULT_MAX_WASM_STACK_BYTES,
            max_wasm_module_bytes: DEFAULT_MAX_WASM_MODULE_BYTES,
            max_signature_bytes: DEFAULT_MAX_SIGNATURE_BYTES,
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
            max_stdio_bytes: DEFAULT_MAX_STDIO_BYTES,
            max_stdio_line_bytes: DEFAULT_MAX_STDIO_LINE_BYTES,
            max_stdio_buffer_bytes: DEFAULT_MAX_STDIO_BUFFER_BYTES,
            max_wasi_env_entries: DEFAULT_MAX_WASI_ENV_ENTRIES,
            max_wasi_args: DEFAULT_MAX_WASI_ARGS,
            wasi_allow_stdout: true,
            wasi_allow_stderr: true,
            wasi_allow_env: true,
            wasi_allow_args: true,
            wasi_allow_wall_clock: true,
            wasi_allow_monotonic_clock: true,
            max_subscriptions: DEFAULT_MAX_SUBSCRIPTIONS,
            max_event_hops: DEFAULT_MAX_EVENT_HOPS,
            max_routes_per_plugin: DEFAULT_MAX_ROUTES_PER_PLUGIN,
            max_head_hooks_per_plugin: DEFAULT_MAX_HEAD_HOOKS_PER_PLUGIN,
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
            epoch_deadline: Some(DEFAULT_EPOCH_DEADLINE),
            epoch_tick_interval: Some(DEFAULT_EPOCH_TICK_INTERVAL),
            fuel_async_yield_interval: None,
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

    /// Effective maximum WASI stdio buffer size in bytes per stream, taking the tighter of
    /// `max_stdio_bytes` and `max_stdio_buffer_bytes`.
    pub fn effective_max_stdio_buffer_bytes(&self) -> usize {
        self.max_stdio_bytes.min(self.max_stdio_buffer_bytes)
    }

    /// Effective maximum WASI stdio line length in bytes, never exceeding
    /// [`Self::effective_max_stdio_buffer_bytes`].
    pub fn effective_max_stdio_line_bytes(&self) -> usize {
        self.max_stdio_line_bytes
            .min(self.effective_max_stdio_buffer_bytes())
    }

    /// Clamps every per-plugin resource limit in `self` against the host `ceiling` so a
    /// plugin manifest can tighten limits but can never exceed host maximums.
    ///
    /// Engine-wide and loader-wide settings (`max_wasm_stack_bytes`, `max_wasm_module_bytes`,
    /// `max_signature_bytes`, `max_cached_components`, `enable_pooling_allocator`, `pool_total_*`,
    /// `epoch_tick_interval`) are inherited directly from `ceiling`.
    pub fn clamp_to(&self, ceiling: &Self) -> Self {
        Self {
            max_memory_bytes: self.max_memory_bytes.min(ceiling.max_memory_bytes),
            max_wasm_stack_bytes: ceiling.max_wasm_stack_bytes,
            max_wasm_module_bytes: ceiling.max_wasm_module_bytes,
            max_signature_bytes: ceiling.max_signature_bytes,
            max_payload_bytes: self.max_payload_bytes.min(ceiling.max_payload_bytes),
            max_stdio_bytes: self.max_stdio_bytes.min(ceiling.max_stdio_bytes),
            max_stdio_line_bytes: self.max_stdio_line_bytes.min(ceiling.max_stdio_line_bytes),
            max_stdio_buffer_bytes: self
                .max_stdio_buffer_bytes
                .min(ceiling.max_stdio_buffer_bytes),
            max_wasi_env_entries: self.max_wasi_env_entries.min(ceiling.max_wasi_env_entries),
            max_wasi_args: self.max_wasi_args.min(ceiling.max_wasi_args),
            wasi_allow_stdout: self.wasi_allow_stdout && ceiling.wasi_allow_stdout,
            wasi_allow_stderr: self.wasi_allow_stderr && ceiling.wasi_allow_stderr,
            wasi_allow_env: self.wasi_allow_env && ceiling.wasi_allow_env,
            wasi_allow_args: self.wasi_allow_args && ceiling.wasi_allow_args,
            wasi_allow_wall_clock: self.wasi_allow_wall_clock && ceiling.wasi_allow_wall_clock,
            wasi_allow_monotonic_clock: self.wasi_allow_monotonic_clock
                && ceiling.wasi_allow_monotonic_clock,
            max_subscriptions: self.max_subscriptions.min(ceiling.max_subscriptions),
            max_event_hops: self.max_event_hops.min(ceiling.max_event_hops),
            max_routes_per_plugin: self
                .max_routes_per_plugin
                .min(ceiling.max_routes_per_plugin),
            max_head_hooks_per_plugin: self
                .max_head_hooks_per_plugin
                .min(ceiling.max_head_hooks_per_plugin),
            max_active_timers: self.max_active_timers.min(ceiling.max_active_timers),
            min_timer_interval_ms: self
                .min_timer_interval_ms
                .max(ceiling.min_timer_interval_ms),
            event_queue_capacity: self.event_queue_capacity.min(ceiling.event_queue_capacity),
            max_cached_components: ceiling.max_cached_components,
            max_concurrent_instances: self
                .max_concurrent_instances
                .min(ceiling.max_concurrent_instances),
            enable_pooling_allocator: ceiling.enable_pooling_allocator,
            pool_total_component_instances: ceiling.pool_total_component_instances,
            pool_total_memories: ceiling.pool_total_memories,
            pool_total_tables: ceiling.pool_total_tables,
            max_table_elements: self.max_table_elements.min(ceiling.max_table_elements),
            max_instances: self.max_instances.min(ceiling.max_instances),
            max_tables: self.max_tables.min(ceiling.max_tables),
            max_memories: self.max_memories.min(ceiling.max_memories),
            initial_fuel: clamp_optional_budget(self.initial_fuel, ceiling.initial_fuel),
            dispose_fuel: clamp_optional_budget(self.dispose_fuel, ceiling.dispose_fuel),
            epoch_deadline: clamp_optional_budget(self.epoch_deadline, ceiling.epoch_deadline),
            epoch_tick_interval: ceiling.epoch_tick_interval,
            fuel_async_yield_interval: clamp_optional_budget(
                self.fuel_async_yield_interval,
                ceiling.fuel_async_yield_interval,
            ),
        }
    }

    /// Validates per-plugin [`crate::WasmManifestLimits`] overrides, overlays them onto
    /// `self`, and clamps the result against `self` as the host ceiling.
    pub fn apply_manifest_limits(
        &self,
        overrides: &crate::manifest::WasmManifestLimits,
    ) -> Result<Self, crate::error::WasmHostError> {
        overrides.validate()?;
        let mut merged = self.clone();
        if let Some(v) = overrides.max_memory_bytes {
            merged.max_memory_bytes = v;
        }
        if let Some(v) = overrides.max_payload_bytes {
            merged.max_payload_bytes = v;
        }
        if let Some(v) = overrides.max_stdio_line_bytes {
            merged.max_stdio_line_bytes = v;
        }
        if let Some(v) = overrides.max_stdio_buffer_bytes {
            merged.max_stdio_buffer_bytes = v;
            merged.max_stdio_bytes = merged.max_stdio_bytes.min(v);
        }
        if let Some(v) = overrides.max_subscriptions {
            merged.max_subscriptions = v;
        }
        if let Some(v) = overrides.max_event_hops {
            merged.max_event_hops = v;
        }
        if let Some(v) = overrides.max_routes_per_plugin {
            merged.max_routes_per_plugin = v;
        }
        if let Some(v) = overrides.max_head_hooks_per_plugin {
            merged.max_head_hooks_per_plugin = v;
        }
        if let Some(v) = overrides.max_active_timers {
            merged.max_active_timers = v;
        }
        if let Some(v) = overrides.min_timer_interval_ms {
            merged.min_timer_interval_ms = v;
        }
        if let Some(v) = overrides.event_queue_capacity {
            merged.event_queue_capacity = v;
        }
        if let Some(v) = overrides.max_concurrent_instances {
            merged.max_concurrent_instances = v;
        }
        if let Some(v) = overrides.max_table_elements {
            merged.max_table_elements = v;
        }
        if let Some(v) = overrides.max_instances {
            merged.max_instances = v;
        }
        if let Some(v) = overrides.max_tables {
            merged.max_tables = v;
        }
        if let Some(v) = overrides.max_memories {
            merged.max_memories = v;
        }
        if let Some(v) = overrides.initial_fuel {
            merged.initial_fuel = Some(v);
        }
        if let Some(v) = overrides.dispose_fuel {
            merged.dispose_fuel = Some(v);
        }
        if let Some(v) = overrides.epoch_deadline {
            merged.epoch_deadline = Some(v);
        }
        Ok(merged.clamp_to(self))
    }
}

fn clamp_optional_budget(requested: Option<u64>, ceiling: Option<u64>) -> Option<u64> {
    match (requested, ceiling) {
        (Some(req), Some(max)) => Some(req.min(max)),
        (None, Some(max)) => Some(max),
        (Some(req), None) => Some(req),
        (None, None) => None,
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
