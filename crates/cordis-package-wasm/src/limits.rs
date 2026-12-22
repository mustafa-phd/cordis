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

/// Named host and manifest resource profile presets for WebAssembly Component Model plugins.
///
/// Lookup, parsing, and cap mapping are strictly O(1) via enum matching with zero regex.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WasmResourceProfile {
    /// Tight defaults suited for Rust components (16 MiB memory, 512 KiB stack, 10M init/call fuel).
    #[default]
    Minimal,
    /// Medium ceilings suited for TinyGo and C/C++ components (64 MiB memory, 1 MiB stack, 100M init / 10M call fuel).
    Standard,
    /// Large ceilings suited for CPython and SpiderMonkey components (256 MiB memory, 2 MiB stack, 500M init / 25M call fuel).
    Polyglot,
}

impl WasmResourceProfile {
    /// Parses a resource profile name (`minimal`, `standard`, `polyglot`) in O(1) time
    /// without allocations or regular expressions.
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

    /// Returns the canonical lowercase profile name.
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

/// Default bounded capacity for per-plugin asynchronous event delivery queues.
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_EVENT_QUEUE_CAPACITY: usize = 256;

/// Default maximum WASM execution stack size in bytes (512 KiB).
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_WASM_STACK_BYTES: usize = 512 * 1024;
/// Default maximum `.wasm` module file size in bytes accepted by the loader (32 MiB).
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_WASM_MODULE_BYTES: usize = 32 * 1024 * 1024;
/// Maximum `.wasm` module file size in bytes for [`WasmResourceProfile::Polyglot`] (64 MiB),
/// accommodating larger CPython and SpiderMonkey WebAssembly components.
#[cfg(not(target_arch = "wasm32"))]
pub const POLYGLOT_MAX_WASM_MODULE_BYTES: usize = 64 * 1024 * 1024;
/// Default maximum detached `.wasm.sig` signature sidecar size in bytes (64 KiB).
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_SIGNATURE_BYTES: usize = 64 * 1024;
/// Default maximum hostcall payload size in bytes (1 MiB).
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 1024 * 1024;
/// Default maximum WASI stdout/stderr capture buffer size in bytes per stream per store (16 KiB).
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_STDIO_BYTES: usize = 16 * 1024;
/// Default maximum WASI stdout/stderr single-line byte length before UTF-8-safe truncation (4 KiB).
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_STDIO_LINE_BYTES: usize = 4 * 1024;
/// Default maximum WASI stdout/stderr total buffer size in bytes per stream per store (16 KiB).
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_STDIO_BUFFER_BYTES: usize = DEFAULT_MAX_STDIO_BYTES;
/// Default maximum number of explicit WASI environment entries permitted per plugin store.
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_WASI_ENV_ENTRIES: usize = 64;
/// Default maximum number of explicit WASI CLI arguments permitted per plugin store.
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_WASI_ARGS: usize = 64;
/// Default maximum active event subscriptions per plugin store.
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_SUBSCRIPTIONS: usize = 256;
/// Default maximum event propagation hop depth before rejecting re-emits.
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_EVENT_HOPS: u8 = 8;
/// Default maximum HTTP routes a single WASM plugin may register concurrently.
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_ROUTES_PER_PLUGIN: usize = 64;
/// Default global maximum HTTP routes across all plugins in a [`crate::ServerRouteRegistry`].
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_GLOBAL_ROUTES: usize = 1024;
/// Default maximum SSR `<head>` hooks a single WASM plugin may register concurrently.
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_HEAD_HOOKS_PER_PLUGIN: usize = 64;
/// Default global maximum SSR `<head>` hooks across all plugins in an [`crate::SsrBridge`].
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_GLOBAL_HEAD_HOOKS: usize = 1024;
/// Default maximum active timers a single WASM plugin may hold concurrently.
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_ACTIVE_TIMERS: usize = 64;
/// Default global maximum active timers across all plugins in a `timer` RPC bridge.
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_GLOBAL_ACTIVE_TIMERS: usize = 1024;
/// Default minimum repeating timer interval in milliseconds (prevents 0ms interval DoS).
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MIN_TIMER_INTERVAL_MS: u64 = 10;
/// Default maximum compiled `PluginPre` entries retained in the content-addressed LRU cache.
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_CACHED_COMPONENTS: usize = 64;
/// Default maximum concurrent live instances per mounted plugin handle.
///
/// Defaults to `1` so stateful plugins keep single-instance isolation semantics unless they
/// opt into stateless concurrent execution.
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_MAX_CONCURRENT_INSTANCES: usize = 1;
/// Default total component instance slots reserved by the Wasmtime pooling allocator.
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_POOL_TOTAL_COMPONENT_INSTANCES: u32 = 128;
/// Default total linear memory slots reserved by the Wasmtime pooling allocator.
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_POOL_TOTAL_MEMORIES: u32 = 256;
/// Default total table slots reserved by the Wasmtime pooling allocator.
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_POOL_TOTAL_TABLES: u32 = 256;
/// Default wall-clock interval between automatic Wasmtime engine epoch ticks (50 ms).
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_EPOCH_TICK_INTERVAL: Duration = Duration::from_millis(50);
/// Default epoch deadline in ticks before interrupting a runaway plugin (100 ticks = 5 s at 50 ms/tick).
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_EPOCH_DEADLINE: u64 = 100;
/// Default fuel consumption interval between cooperative async yields when fuel-based yielding is active.
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_FUEL_ASYNC_YIELD_INTERVAL: u64 = 20_000;
/// Default cleanup interval for Wasmtime's persistent disk cache (1 hour).
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_DISK_CACHE_CLEANUP_INTERVAL: Duration = Duration::from_secs(60 * 60);
/// Default total file size soft limit for Wasmtime's persistent disk cache (512 MiB).
#[cfg(not(target_arch = "wasm32"))]
pub const DEFAULT_DISK_CACHE_FILES_TOTAL_SIZE_SOFT_LIMIT: u64 = 512 * 1024 * 1024;

/// Configuration for Wasmtime's built-in safe persistent disk cache.
///
/// Controls on-disk reuse of Cranelift-compiled native artifacts across process restarts
/// without requiring `unsafe` code or manual `.cwasm` deserialization.
///
/// # Directory Security & Writability Constraints
///
/// Because Wasmtime deserializes cached native machine code from this directory into
/// executable memory, initialization hardens and validates the effective cache directory
/// before constructing `wasmtime::Cache`:
/// - Missing directories are created with private `0o700` permissions on Unix.
/// - The resolved target path is inspected with `symlink_metadata`; symlinks,
///   non-directories, and Unix directories with group-writable or world-writable bits
///   (`mode & 0o022 != 0`) are rejected.
/// - An atomic temporary probe file (`create_new`, mode `0o600` on Unix) is created and
///   immediately removed inside the directory to verify write access and (on Unix) ensure
///   the directory is owned by the current process UID.
/// - Any validation, ownership, or writability probe failure follows [`Self::fallback_to_memory`].
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WasmDiskCacheConfig {
    /// Whether persistent disk caching is enabled (default: `true`).
    pub enabled: bool,
    /// Optional absolute directory path for cached compilation artifacts.
    /// When `None`, the platform default cache directory is resolved from standard
    /// environment variables (`XDG_CACHE_HOME`/`HOME` on Unix, `HOME/Library/Caches` on
    /// macOS, `LOCALAPPDATA` on Windows) and validated with the same security checks.
    pub directory: Option<PathBuf>,
    /// Optional interval between background cache cleanup passes
    /// (default: `Some(DEFAULT_DISK_CACHE_CLEANUP_INTERVAL)`).
    pub cleanup_interval: Option<Duration>,
    /// Optional soft limit in bytes on the total size of cached artifact files
    /// (default: `Some(DEFAULT_DISK_CACHE_FILES_TOTAL_SIZE_SOFT_LIMIT)`).
    pub files_total_size_soft_limit: Option<u64>,
    /// When `true` (default), cache directory initialization, security validation, or
    /// writability probe failures (e.g., symlink, group/world-writable mode, wrong owner,
    /// or read-only directory) log a structured `wasm.disk_cache` warning via
    /// [`cordis_logger::LoggerService`] and fall back gracefully to in-memory caching
    /// instead of failing loader creation. When `false`, initialization fails with
    /// [`WasmHostError::Wasmtime`].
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
    /// Creates an enabled [`WasmDiskCacheConfig`] with default cleanup and size limits.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a disabled [`WasmDiskCacheConfig`].
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            ..Self::default()
        }
    }

    /// Creates an enabled [`WasmDiskCacheConfig`] pointing at the given absolute cache directory.
    pub fn with_directory(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: Some(directory.into()),
            ..Self::default()
        }
    }

    /// Overrides the cache directory path.
    pub fn directory(mut self, directory: impl Into<PathBuf>) -> Self {
        self.directory = Some(directory.into());
        self
    }

    /// Overrides the background cleanup interval.
    pub fn cleanup_interval(mut self, interval: Duration) -> Self {
        self.cleanup_interval = Some(interval);
        self
    }

    /// Overrides the soft limit in bytes on total cached file size.
    pub fn files_total_size_soft_limit(mut self, bytes: u64) -> Self {
        self.files_total_size_soft_limit = Some(bytes);
        self
    }

    /// Controls whether cache initialization failures fall back to memory-only caching.
    pub fn fallback_to_memory(mut self, fallback: bool) -> Self {
        self.fallback_to_memory = fallback;
        self
    }
}

/// Per-store resource budget enforced on every sandboxed WASM plugin instance.
#[cfg(not(target_arch = "wasm32"))]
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
    /// Dedicated fuel budget for instantiation and `lifecycle.init()` (default: `Some(10_000_000)`).
    /// When `None`, instantiation and `lifecycle.init()` fall back to [`Self::initial_fuel`].
    pub init_fuel: Option<u64>,
    /// Per-call fuel budget refilled before each event/HTTP/watch invocation (default: `Some(10_000_000)`).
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
    /// Optional Wasmtime persistent disk cache configuration (default: `None`).
    /// When `Some(cfg)` with `cfg.enabled == true`, [`crate::WasmPluginLoader`] configures
    /// Wasmtime's safe content-hashed disk cache on the engine.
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
    /// Returns the exact O(1) resource ceilings for the given [`WasmResourceProfile`].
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

    /// Returns the effective fuel budget for instantiation and `lifecycle.init()`,
    /// falling back to [`Self::initial_fuel`] when [`Self::init_fuel`] is `None`.
    pub const fn effective_init_fuel(&self) -> Option<u64> {
        match self.init_fuel {
            Some(fuel) => Some(fuel),
            None => self.initial_fuel,
        }
    }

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
            init_fuel: clamp_optional_budget(
                self.effective_init_fuel(),
                ceiling.effective_init_fuel(),
            ),
            initial_fuel: clamp_optional_budget(self.initial_fuel, ceiling.initial_fuel),
            dispose_fuel: clamp_optional_budget(self.dispose_fuel, ceiling.dispose_fuel),
            epoch_deadline: clamp_optional_budget(self.epoch_deadline, ceiling.epoch_deadline),
            epoch_tick_interval: ceiling.epoch_tick_interval,
            fuel_async_yield_interval: clamp_optional_budget(
                self.fuel_async_yield_interval,
                ceiling.fuel_async_yield_interval,
            ),
            disk_cache: ceiling.disk_cache.clone(),
        }
    }

    /// Validates per-plugin [`crate::WasmManifestLimits`] overrides, overlays them onto
    /// `self`, and clamps the result against `self` as the host ceiling.
    pub fn apply_manifest_limits(
        &self,
        overrides: &crate::manifest::WasmManifestLimits,
    ) -> Result<Self, WasmHostError> {
        self.apply_manifest_profile_and_limits(None, Some(overrides))
    }

    /// Selects an optional [`WasmResourceProfile`] baseline, validates and overlays any
    /// explicit [`crate::WasmManifestLimits`] overrides, and clamps every limit downward
    /// against `self` as the active host ceiling so no manifest can raise any limit above
    /// the host maximums.
    pub fn apply_manifest_profile_and_limits(
        &self,
        profile: Option<WasmResourceProfile>,
        overrides: Option<&crate::manifest::WasmManifestLimits>,
    ) -> Result<Self, WasmHostError> {
        let mut merged = match profile {
            Some(preset) => Self::from_profile(preset),
            None => self.clone(),
        };
        if let Some(overrides) = overrides {
            overrides.validate()?;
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
            if let Some(v) = overrides.init_fuel {
                merged.init_fuel = Some(v);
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
        }
        Ok(merged.clamp_to(self))
    }
}

#[cfg(not(target_arch = "wasm32"))]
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
#[cfg(not(target_arch = "wasm32"))]
#[derive(Debug, Default)]
pub struct StoreDropTracker {
    active: AtomicUsize,
    dropped: AtomicUsize,
    last_dropped: AtomicBool,
}

#[cfg(not(target_arch = "wasm32"))]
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
