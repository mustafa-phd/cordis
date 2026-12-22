use std::fmt;
#[cfg(not(target_arch = "wasm32"))]
use std::path::PathBuf;
use std::str::FromStr;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::Arc;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
#[cfg(not(target_arch = "wasm32"))]
use std::time::Duration;

use serde::{Deserialize, Serialize};
#[cfg(not(target_arch = "wasm32"))]
use wasmtime::{StoreLimits, StoreLimitsBuilder};

use crate::error::WasmHostError;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WasmResourceProfile {
    #[default]
    Minimal,
    Standard,
    Polyglot,
}

impl WasmResourceProfile {
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("minimal") {
            Some(Self::Minimal)
        } else if trimmed.eq_ignore_ascii_case("standard") {
            Some(Self::Standard)
        } else if trimmed.eq_ignore_ascii_case("polyglot") {
            Some(Self::Polyglot)
        } else {
            None
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Minimal => "minimal",
            Self::Standard => "standard",
            Self::Polyglot => "polyglot",
        }
    }
}

impl fmt::Display for WasmResourceProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for WasmResourceProfile {
    type Err = WasmHostError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| {
            WasmHostError::InvalidManifest(format!(
                "unknown wasm resource profile {:?} (expected one of: minimal, standard, polyglot)",
                s.trim()
            ))
        })
    }
}

#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_EVENT_QUEUE_CAPACITY: usize = 256;
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_WASM_STACK_BYTES: usize = 512 * 1024;
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_WASM_MODULE_BYTES: usize = 32 * 1024 * 1024;
#[cfg(not(target_arch = "wasm32"))]
pub const POLYGLOT_MAX_WASM_MODULE_BYTES: usize = 64 * 1024 * 1024;
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_SIGNATURE_BYTES: usize = 64 * 1024;
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 1024 * 1024;
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_STDIO_BYTES: usize = 16 * 1024;
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_STDIO_LINE_BYTES: usize = 4 * 1024;
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_STDIO_BUFFER_BYTES: usize = DEFAULT_MAX_STDIO_BYTES;
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_WASI_ENV_ENTRIES: usize = 64;
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_WASI_ARGS: usize = 64;
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_SUBSCRIPTIONS: usize = 256;
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_EVENT_HOPS: u8 = 8;
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_ROUTES_PER_PLUGIN: usize = 64;
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_GLOBAL_ROUTES: usize = 1024;
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_HEAD_HOOKS_PER_PLUGIN: usize = 64;
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_GLOBAL_HEAD_HOOKS: usize = 1024;
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_ACTIVE_TIMERS: usize = 64;
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_GLOBAL_ACTIVE_TIMERS: usize = 1024;
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MIN_TIMER_INTERVAL_MS: u64 = 10;
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_CACHED_COMPONENTS: usize = 64;
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_CONCURRENT_INSTANCES: usize = 1;
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_POOL_TOTAL_COMPONENT_INSTANCES: u32 = 128;
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_POOL_TOTAL_MEMORIES: u32 = 256;
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_POOL_TOTAL_TABLES: u32 = 256;
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_EPOCH_TICK_INTERVAL: Duration = Duration::from_millis(50);
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_EPOCH_DEADLINE: u64 = 100;
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_FUEL_ASYNC_YIELD_INTERVAL: u64 = 20_000;
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_DISK_CACHE_CLEANUP_INTERVAL: Duration = Duration::from_secs(60 * 60);
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_DISK_CACHE_FILES_TOTAL_SIZE_SOFT_LIMIT: u64 = 512 * 1024 * 1024;

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmDiskCacheConfig {
    pub enabled: bool,
    pub directory: Option<PathBuf>,
    pub cleanup_interval: Option<Duration>,
    pub files_total_size_soft_limit: Option<u64>,
    pub fallback_to_memory: bool,
}

#[cfg(not(target_arch = "wasm32"))]
impl Default for WasmDiskCacheConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            directory: None,
            cleanup_interval: Some(DEFAULT_DISK_CACHE_CLEANUP_INTERVAL),
            files_total_size_soft_limit: Some(DEFAULT_DISK_CACHE_FILES_TOTAL_SIZE_SOFT_LIMIT),
            fallback_to_memory: true,
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl WasmDiskCacheConfig {
    pub fn new() -> Self {
        Self::default()
    }
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ..Self::default()
        }
    }
    pub fn with_directory(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: Some(directory.into()),
            ..Self::default()
        }
    }
    pub fn directory(mut self, directory: impl Into<PathBuf>) -> Self {
        self.directory = Some(directory.into());
        self
    }
    pub fn cleanup_interval(mut self, interval: Duration) -> Self {
        self.cleanup_interval = Some(interval);
        self
    }
    pub fn files_total_size_soft_limit(mut self, bytes: u64) -> Self {
        self.files_total_size_soft_limit = Some(bytes);
        self
    }
    pub fn fallback_to_memory(mut self, fallback: bool) -> Self {
        self.fallback_to_memory = fallback;
        self
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmResourceLimits {
    pub max_memory_bytes: usize,
    pub max_wasm_stack_bytes: usize,
    pub max_wasm_module_bytes: usize,
    pub max_signature_bytes: usize,
    pub max_payload_bytes: usize,
    pub max_stdio_bytes: usize,
    pub max_stdio_line_bytes: usize,
    pub max_stdio_buffer_bytes: usize,
    pub max_wasi_env_entries: usize,
    pub max_wasi_args: usize,
    pub wasi_allow_stdout: bool,
    pub wasi_allow_stderr: bool,
    pub wasi_allow_env: bool,
    pub wasi_allow_args: bool,
    pub wasi_allow_wall_clock: bool,
    pub wasi_allow_monotonic_clock: bool,
    pub max_subscriptions: usize,
    pub max_event_hops: u8,
    pub max_routes_per_plugin: usize,
    pub max_head_hooks_per_plugin: usize,
    pub max_active_timers: usize,
    pub min_timer_interval_ms: u64,
    pub event_queue_capacity: usize,
    pub max_cached_components: usize,
    pub max_concurrent_instances: usize,
    pub enable_pooling_allocator: bool,
    pub pool_total_component_instances: u32,
    pub pool_total_memories: u32,
    pub pool_total_tables: u32,
    pub max_table_elements: u32,
    pub max_instances: usize,
    pub max_tables: usize,
    pub max_memories: usize,
    pub init_fuel: Option<u64>,
    pub initial_fuel: Option<u64>,
    pub dispose_fuel: Option<u64>,
    pub epoch_deadline: Option<u64>,
    pub epoch_tick_interval: Option<Duration>,
    pub fuel_async_yield_interval: Option<u64>,
    pub disk_cache: Option<WasmDiskCacheConfig>,
}

#[cfg(not(target_arch = "wasm32"))]
impl Default for WasmResourceLimits {
    fn default() -> Self {
        Self::from_profile(WasmResourceProfile::Minimal)
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl WasmResourceLimits {
    pub fn from_profile(profile: WasmResourceProfile) -> Self {
        let (
            max_memory_bytes,
            max_wasm_stack_bytes,
            max_wasm_module_bytes,
            max_table_elements,
            max_instances,
            max_tables,
            max_memories,
            init_fuel,
            initial_fuel,
        ) = match profile {
            WasmResourceProfile::Minimal => (
                16 * 1024 * 1024,
                DEFAULT_MAX_WASM_STACK_BYTES,
                DEFAULT_MAX_WASM_MODULE_BYTES,
                10_000,
                10,
                10,
                2,
                Some(10_000_000),
                Some(10_000_000),
            ),
            WasmResourceProfile::Standard => (
                64 * 1024 * 1024,
                1024 * 1024,
                DEFAULT_MAX_WASM_MODULE_BYTES,
                50_000,
                32,
                32,
                4,
                Some(100_000_000),
                Some(10_000_000),
            ),
            WasmResourceProfile::Polyglot => (
                256 * 1024 * 1024,
                2 * 1024 * 1024,
                POLYGLOT_MAX_WASM_MODULE_BYTES,
                200_000,
                64,
                64,
                8,
                Some(500_000_000),
                Some(25_000_000),
            ),
        };
        Self {
            max_memory_bytes,
            max_wasm_stack_bytes,
            max_wasm_module_bytes,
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
            max_table_elements,
            max_instances,
            max_tables,
            max_memories,
            init_fuel,
            initial_fuel,
            dispose_fuel: Some(1_000_000),
            epoch_deadline: Some(DEFAULT_EPOCH_DEADLINE),
            epoch_tick_interval: Some(DEFAULT_EPOCH_TICK_INTERVAL),
            fuel_async_yield_interval: None,
            disk_cache: None,
        }
    }

    pub const fn effective_init_fuel(&self) -> Option<u64> {
        match self.init_fuel {
            Some(fuel) => Some(fuel),
            None => self.initial_fuel,
        }
    }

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

    pub fn effective_max_stdio_buffer_bytes(&self) -> usize {
        self.max_stdio_bytes.min(self.max_stdio_buffer_bytes)
    }

    pub fn effective_max_stdio_line_bytes(&self) -> usize {
        self.max_stdio_line_bytes
            .min(self.effective_max_stdio_buffer_bytes())
    }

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
            init_fuel: clamp_opt(self.effective_init_fuel(), ceiling.effective_init_fuel()),
            initial_fuel: clamp_opt(self.initial_fuel, ceiling.initial_fuel),
            dispose_fuel: clamp_opt(self.dispose_fuel, ceiling.dispose_fuel),
            epoch_deadline: clamp_opt(self.epoch_deadline, ceiling.epoch_deadline),
            epoch_tick_interval: ceiling.epoch_tick_interval,
            fuel_async_yield_interval: clamp_opt(
                self.fuel_async_yield_interval,
                ceiling.fuel_async_yield_interval,
            ),
            disk_cache: ceiling.disk_cache.clone(),
        }
    }

    pub fn apply_manifest_limits(
        &self,
        overrides: &crate::manifest::WasmManifestLimits,
    ) -> Result<Self, WasmHostError> {
        self.apply_manifest_profile_and_limits(None, Some(overrides))
    }

    pub fn apply_manifest_profile_and_limits(
        &self,
        profile: Option<WasmResourceProfile>,
        overrides: Option<&crate::manifest::WasmManifestLimits>,
    ) -> Result<Self, WasmHostError> {
        let mut m = profile.map_or_else(|| self.clone(), Self::from_profile);
        if let Some(o) = overrides {
            o.validate()?;
            macro_rules! set {
                ($f:ident) => {
                    if let Some(v) = o.$f {
                        m.$f = v;
                    }
                };
                (opt $f:ident) => {
                    if let Some(v) = o.$f {
                        m.$f = Some(v);
                    }
                };
            }
            set!(max_memory_bytes);
            set!(max_payload_bytes);
            set!(max_stdio_line_bytes);
            if let Some(v) = o.max_stdio_buffer_bytes {
                m.max_stdio_buffer_bytes = v;
                m.max_stdio_bytes = m.max_stdio_bytes.min(v);
            }
            set!(max_subscriptions);
            set!(max_event_hops);
            set!(max_routes_per_plugin);
            set!(max_head_hooks_per_plugin);
            set!(max_active_timers);
            set!(min_timer_interval_ms);
            set!(event_queue_capacity);
            set!(max_concurrent_instances);
            set!(max_table_elements);
            set!(max_instances);
            set!(max_tables);
            set!(max_memories);
            set!(opt init_fuel);
            set!(opt initial_fuel);
            set!(opt dispose_fuel);
            set!(opt epoch_deadline);
        }
        Ok(m.clamp_to(self))
    }
}

#[cfg(not(target_arch = "wasm32"))]
fn clamp_opt(requested: Option<u64>, ceiling: Option<u64>) -> Option<u64> {
    match (requested, ceiling) {
        (Some(req), Some(max)) => Some(req.min(max)),
        (None, Some(max)) => Some(max),
        (Some(req), None) => Some(req),
        (None, None) => None,
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Default)]
pub struct StoreDropTracker {
    active: AtomicUsize,
    dropped: AtomicUsize,
    last_dropped: AtomicBool,
}

#[cfg(not(target_arch = "wasm32"))]
impl StoreDropTracker {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }
    pub fn active_count(&self) -> usize {
        self.active.load(Ordering::SeqCst)
    }
    pub fn dropped_count(&self) -> usize {
        self.dropped.load(Ordering::SeqCst)
    }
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

#[cfg(not(target_arch = "wasm32"))]
pub(crate) struct StoreDropGuard {
    tracker: Arc<StoreDropTracker>,
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for StoreDropGuard {
    fn drop(&mut self) {
        self.tracker.active.fetch_sub(1, Ordering::SeqCst);
        self.tracker.dropped.fetch_add(1, Ordering::SeqCst);
        self.tracker.last_dropped.store(true, Ordering::SeqCst);
    }
}
