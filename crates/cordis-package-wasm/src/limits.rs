use crate::error::WasmHostError;
use serde::{Deserialize, Serialize};
use std::str::FromStr;
macro_rules! define_str_enum {
  (
    $(#[$meta:meta])*
    pub enum $name:ident ($label:literal, $expected:literal) {
      $($(#[$vmeta:meta])* $variant:ident => $str:literal,)+
    }
  ) => {
    $(#[$meta])*
    #[serde(rename_all = "lowercase")]
    pub enum $name {
      $($(#[$vmeta])* $variant,)+
    }
    impl $name {
      pub fn parse(raw: &str) -> Option<Self> {
        let t = raw.trim();
        $(if t.eq_ignore_ascii_case($str) { return Some(Self::$variant); })+
        None
      }
      pub const fn as_str(self) -> &'static str {
        match self { $(Self::$variant => $str,)+ }
      }
    }
    impl std::fmt::Display for $name {
      fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
      }
    }
    impl FromStr for $name {
      type Err = WasmHostError;
      fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s).ok_or_else(|| WasmHostError::InvalidManifest(format!("unknown {} {:?} (expected one of: {})", $label, s.trim(), $expected)))
      }
    }
  };
}
define_str_enum! {
  #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
  pub enum WasmResourceProfile ("wasm resource profile", "minimal, standard, polyglot") {
    #[default]
    Minimal => "minimal",
    Standard => "standard",
    Polyglot => "polyglot",
  }
}
define_str_enum! {
  #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
  pub enum WasmBacktraceMode ("wasm backtrace mode", "disable, environment, enable") {
    Disable => "disable",
    #[default]
    Environment => "environment",
    Enable => "enable",
  }
}
#[cfg(not(target_arch = "wasm32"))]
mod native {
  use super::{WasmBacktraceMode, WasmResourceProfile};
  use crate::error::WasmHostError;
  use std::time::Duration;
  use wasmtime::{StoreLimits, StoreLimitsBuilder};
  macro_rules! pub_consts { ($($name:ident : $ty:ty = $val:expr;)*) => { $(pub const $name: $ty = $val;)* }; }
  pub_consts! {
    DEFAULT_EVENT_QUEUE_CAPACITY: usize = 256; DEFAULT_MAX_WASM_STACK_BYTES: usize = 512 * 1024; DEFAULT_MAX_WASM_MODULE_BYTES: usize = 32 * 1024 * 1024;
    POLYGLOT_MAX_WASM_MODULE_BYTES: usize = 64 * 1024 * 1024; DEFAULT_MAX_SIGNATURE_BYTES: usize = 64 * 1024; DEFAULT_MAX_PAYLOAD_BYTES: usize = 1024 * 1024;
    DEFAULT_MAX_STDIO_BYTES: usize = 16 * 1024; DEFAULT_MAX_STDIO_LINE_BYTES: usize = 4 * 1024; DEFAULT_MAX_WASI_ENV_ENTRIES: usize = 64; DEFAULT_MAX_WASI_ARGS: usize = 64;
    DEFAULT_MAX_WASI_SOCKET_ADDRS: usize = 64;
    DEFAULT_MAX_SUBSCRIPTIONS: usize = 256; DEFAULT_MAX_PROVIDED_SERVICES: usize = 16; DEFAULT_MAX_EVENT_HOPS: u8 = 8; DEFAULT_MAX_ROUTES_PER_PLUGIN: usize = 64;
    DEFAULT_MAX_GLOBAL_ROUTES: usize = 1024; DEFAULT_MAX_HEAD_HOOKS_PER_PLUGIN: usize = 64; DEFAULT_MAX_SLOT_PROVIDERS_PER_PLUGIN: usize = 64; DEFAULT_MAX_TEMPLATE_HELPERS_PER_PLUGIN: usize = 64;
    DEFAULT_MAX_ACTIVE_TIMERS: usize = 64; DEFAULT_MIN_TIMER_INTERVAL_MS: u64 = 10;
    DEFAULT_MAX_OUTBOUND_HTTP_TIMEOUT_MS: u64 = 60_000; DEFAULT_MAX_OPEN_HTTP_STREAMS: usize = 16; DEFAULT_MAX_INBOUND_STREAM_BYTES: usize = 64 * 1024 * 1024;
    DEFAULT_MAX_WASI_RESOURCES: usize = 1024; DEFAULT_MAX_WASI_HTTP_RESOURCES: usize = 256; DEFAULT_WASI_HTTP_MAX_CONCURRENT_INSTANCES: usize = 8; DEFAULT_MAX_CACHED_COMPONENTS: usize = 64;
    DEFAULT_MAX_COMPOSED_DEPENDENCIES: usize = 16;
    DEFAULT_POOL_TOTAL_COMPONENT_INSTANCES: u32 = 128; DEFAULT_POOL_TOTAL_MEMORIES: u32 = 256; DEFAULT_POOL_TOTAL_TABLES: u32 = 256;
    DEFAULT_EPOCH_TICK_INTERVAL: Duration = Duration::from_millis(50); DEFAULT_EPOCH_DEADLINE: u64 = 100; DEFAULT_MAX_CALL_DURATION: Duration = Duration::from_secs(30);
    DEFAULT_FUEL_ASYNC_YIELD_INTERVAL: u64 = 20_000; DEFAULT_MINIMAL_MAX_WASI_HTTP_HOST_BYTES: usize = 4 * 1024 * 1024; DEFAULT_STANDARD_MAX_WASI_HTTP_HOST_BYTES: usize = 16 * 1024 * 1024;
    DEFAULT_POLYGLOT_MAX_WASI_HTTP_HOST_BYTES: usize = 32 * 1024 * 1024; DEFAULT_MINIMAL_MAX_HOST_CALLS: u32 = 256; DEFAULT_STANDARD_MAX_HOST_CALLS: u32 = 1_024;
    DEFAULT_POLYGLOT_MAX_HOST_CALLS: u32 = 4_096; DEFAULT_HOST_CALL_FUEL_COST: u64 = 1_000; DEFAULT_BACKTRACE_MAX_FRAMES: usize = 32;
    DEFAULT_MAX_GUEST_SPANS_PER_INVOCATION: u32 = 64; DEFAULT_MAX_GUEST_METRICS_PER_INVOCATION: u32 = 64; DEFAULT_MAX_GUEST_LOGS_PER_INVOCATION: u32 = 64;
    DEFAULT_MAX_SPAN_ATTRIBUTES: usize = 32; DEFAULT_MAX_SPAN_EVENTS: usize = 16; DEFAULT_MAX_METRIC_DATA_POINTS: usize = 16; DEFAULT_MAX_SPAN_STRING_BYTES: usize = 1_024;
  }
  #[cfg(feature = "wasi-messaging")]
  const DEFAULT_MESSAGING_TIMEOUT_CAP_MS: u32 = crate::stores::DEFAULT_MAX_MESSAGING_REQUEST_TIMEOUT_MS;
  #[cfg(not(feature = "wasi-messaging"))]
  const DEFAULT_MESSAGING_TIMEOUT_CAP_MS: u32 = 30_000;
  struct ProfileTier {
    max_memory_bytes: usize,
    max_wasm_stack_bytes: usize,
    max_wasm_module_bytes: usize,
    max_table_elements: u32,
    max_instances: usize,
    max_tables: usize,
    max_memories: usize,
    init_fuel: Option<u64>,
    initial_fuel: Option<u64>,
    max_host_calls: Option<u32>,
    max_wasi_http_host_bytes: usize,
  }
  const fn profile_tier(profile: WasmResourceProfile) -> ProfileTier {
    match profile {
      WasmResourceProfile::Minimal => ProfileTier {
        max_memory_bytes: 16 << 20,
        max_wasm_stack_bytes: DEFAULT_MAX_WASM_STACK_BYTES,
        max_wasm_module_bytes: DEFAULT_MAX_WASM_MODULE_BYTES,
        max_table_elements: 10_000,
        max_instances: 10,
        max_tables: 10,
        max_memories: 2,
        init_fuel: Some(10_000_000),
        initial_fuel: Some(10_000_000),
        max_host_calls: Some(DEFAULT_MINIMAL_MAX_HOST_CALLS),
        max_wasi_http_host_bytes: DEFAULT_MINIMAL_MAX_WASI_HTTP_HOST_BYTES,
      },
      WasmResourceProfile::Standard => ProfileTier {
        max_memory_bytes: 64 << 20,
        max_wasm_stack_bytes: 1 << 20,
        max_wasm_module_bytes: DEFAULT_MAX_WASM_MODULE_BYTES,
        max_table_elements: 50_000,
        max_instances: 32,
        max_tables: 32,
        max_memories: 4,
        init_fuel: Some(100_000_000),
        initial_fuel: Some(10_000_000),
        max_host_calls: Some(DEFAULT_STANDARD_MAX_HOST_CALLS),
        max_wasi_http_host_bytes: DEFAULT_STANDARD_MAX_WASI_HTTP_HOST_BYTES,
      },
      WasmResourceProfile::Polyglot => ProfileTier {
        max_memory_bytes: 256 << 20,
        max_wasm_stack_bytes: 2 << 20,
        max_wasm_module_bytes: POLYGLOT_MAX_WASM_MODULE_BYTES,
        max_table_elements: 200_000,
        max_instances: 64,
        max_tables: 64,
        max_memories: 8,
        init_fuel: Some(500_000_000),
        initial_fuel: Some(25_000_000),
        max_host_calls: Some(DEFAULT_POLYGLOT_MAX_HOST_CALLS),
        max_wasi_http_host_bytes: DEFAULT_POLYGLOT_MAX_WASI_HTTP_HOST_BYTES,
      },
    }
  }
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
    pub max_wasi_socket_addrs: usize,
    pub wasi_allow_stdin: bool,
    pub wasi_allow_stdout: bool,
    pub wasi_allow_stderr: bool,
    pub wasi_allow_env: bool,
    pub wasi_allow_args: bool,
    pub wasi_allow_wall_clock: bool,
    pub wasi_allow_monotonic_clock: bool,
    pub wasi_allow_random: bool,
    pub wasi_allow_tcp: bool,
    pub wasi_allow_udp: bool,
    pub wasi_allow_ip_name_lookup: bool,
    pub max_subscriptions: usize,
    pub max_provided_services: usize,
    pub max_event_hops: u8,
    pub max_routes_per_plugin: usize,
    pub max_head_hooks_per_plugin: usize,
    pub max_slot_providers_per_plugin: usize,
    pub max_template_helpers_per_plugin: usize,
    pub max_active_timers: usize,
    pub min_timer_interval_ms: u64,
    pub max_outbound_http_timeout_ms: u64,
    pub max_messaging_request_timeout_ms: u32,
    pub max_open_http_streams: usize,
    pub max_inbound_stream_bytes: usize,
    pub max_wasi_http_host_bytes: usize,
    pub max_wasi_http_resources: usize,
    pub max_wasi_resources: usize,
    pub event_queue_capacity: usize,
    pub max_cached_components: usize,
    pub max_composed_dependencies: usize,
    pub max_concurrent_instances: Option<usize>,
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
    pub max_call_duration: Option<Duration>,
    pub fuel_async_yield_interval: Option<u64>,
    pub max_host_calls: Option<u32>,
    pub host_call_fuel_cost: Option<u64>,
    pub max_guest_spans_per_invocation: u32,
    pub max_guest_metrics_per_invocation: u32,
    pub max_guest_logs_per_invocation: u32,
    pub max_span_attributes: usize,
    pub max_span_events: usize,
    pub max_metric_data_points: usize,
    pub max_span_string_bytes: usize,
    pub max_invocations_per_instance: Option<u64>,
    pub max_idle_memory_bytes: Option<usize>,
    pub idle_ttl: Option<Duration>,
    pub enable_compilation_cache: bool,
    pub compilation_cache_dir: Option<std::path::PathBuf>,
    pub backtrace_mode: WasmBacktraceMode,
    pub backtrace_max_frames: Option<usize>,
    #[cfg(feature = "debug-symbols")]
    pub debug_info: bool,
    #[cfg(feature = "debug-symbols")]
    pub coredump_on_trap: bool,
  }
  impl Default for WasmResourceLimits {
    fn default() -> Self {
      Self::from_profile(WasmResourceProfile::Minimal)
    }
  }
  impl WasmResourceLimits {
    fn apply_profile_tier(&mut self, profile: WasmResourceProfile) {
      let t = profile_tier(profile);
      self.max_memory_bytes = t.max_memory_bytes;
      self.max_wasm_stack_bytes = t.max_wasm_stack_bytes;
      self.max_wasm_module_bytes = t.max_wasm_module_bytes;
      self.max_table_elements = t.max_table_elements;
      self.max_instances = t.max_instances;
      self.max_tables = t.max_tables;
      self.max_memories = t.max_memories;
      self.init_fuel = t.init_fuel;
      self.initial_fuel = t.initial_fuel;
      self.max_host_calls = t.max_host_calls;
      self.max_wasi_http_host_bytes = t.max_wasi_http_host_bytes;
    }
    pub fn from_profile(profile: WasmResourceProfile) -> Self {
      let t = profile_tier(profile);
      Self {
        max_memory_bytes: t.max_memory_bytes,
        max_wasm_stack_bytes: t.max_wasm_stack_bytes,
        max_wasm_module_bytes: t.max_wasm_module_bytes,
        max_signature_bytes: DEFAULT_MAX_SIGNATURE_BYTES,
        max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
        max_stdio_bytes: DEFAULT_MAX_STDIO_BYTES,
        max_stdio_line_bytes: DEFAULT_MAX_STDIO_LINE_BYTES,
        max_stdio_buffer_bytes: DEFAULT_MAX_STDIO_BYTES,
        max_wasi_env_entries: DEFAULT_MAX_WASI_ENV_ENTRIES,
        max_wasi_args: DEFAULT_MAX_WASI_ARGS,
        max_wasi_socket_addrs: DEFAULT_MAX_WASI_SOCKET_ADDRS,
        wasi_allow_stdin: false,
        wasi_allow_stdout: false,
        wasi_allow_stderr: false,
        wasi_allow_env: false,
        wasi_allow_args: false,
        wasi_allow_wall_clock: false,
        wasi_allow_monotonic_clock: false,
        wasi_allow_random: true,
        wasi_allow_tcp: false,
        wasi_allow_udp: false,
        wasi_allow_ip_name_lookup: false,
        max_subscriptions: DEFAULT_MAX_SUBSCRIPTIONS,
        max_provided_services: DEFAULT_MAX_PROVIDED_SERVICES,
        max_event_hops: DEFAULT_MAX_EVENT_HOPS,
        max_routes_per_plugin: DEFAULT_MAX_ROUTES_PER_PLUGIN,
        max_head_hooks_per_plugin: DEFAULT_MAX_HEAD_HOOKS_PER_PLUGIN,
        max_slot_providers_per_plugin: DEFAULT_MAX_SLOT_PROVIDERS_PER_PLUGIN,
        max_template_helpers_per_plugin: DEFAULT_MAX_TEMPLATE_HELPERS_PER_PLUGIN,
        max_active_timers: DEFAULT_MAX_ACTIVE_TIMERS,
        min_timer_interval_ms: DEFAULT_MIN_TIMER_INTERVAL_MS,
        max_outbound_http_timeout_ms: DEFAULT_MAX_OUTBOUND_HTTP_TIMEOUT_MS,
        max_messaging_request_timeout_ms: DEFAULT_MESSAGING_TIMEOUT_CAP_MS,
        max_open_http_streams: DEFAULT_MAX_OPEN_HTTP_STREAMS,
        max_inbound_stream_bytes: DEFAULT_MAX_INBOUND_STREAM_BYTES,
        max_wasi_http_host_bytes: t.max_wasi_http_host_bytes,
        max_wasi_http_resources: DEFAULT_MAX_WASI_HTTP_RESOURCES,
        max_wasi_resources: DEFAULT_MAX_WASI_RESOURCES,
        event_queue_capacity: DEFAULT_EVENT_QUEUE_CAPACITY,
        max_cached_components: DEFAULT_MAX_CACHED_COMPONENTS,
        max_composed_dependencies: DEFAULT_MAX_COMPOSED_DEPENDENCIES,
        max_concurrent_instances: None,
        enable_pooling_allocator: true,
        pool_total_component_instances: DEFAULT_POOL_TOTAL_COMPONENT_INSTANCES,
        pool_total_memories: DEFAULT_POOL_TOTAL_MEMORIES,
        pool_total_tables: DEFAULT_POOL_TOTAL_TABLES,
        max_table_elements: t.max_table_elements,
        max_instances: t.max_instances,
        max_tables: t.max_tables,
        max_memories: t.max_memories,
        init_fuel: t.init_fuel,
        initial_fuel: t.initial_fuel,
        dispose_fuel: Some(1_000_000),
        epoch_deadline: Some(DEFAULT_EPOCH_DEADLINE),
        epoch_tick_interval: Some(DEFAULT_EPOCH_TICK_INTERVAL),
        max_call_duration: Some(DEFAULT_MAX_CALL_DURATION),
        fuel_async_yield_interval: None,
        max_host_calls: t.max_host_calls,
        host_call_fuel_cost: Some(DEFAULT_HOST_CALL_FUEL_COST),
        max_guest_spans_per_invocation: DEFAULT_MAX_GUEST_SPANS_PER_INVOCATION,
        max_guest_metrics_per_invocation: DEFAULT_MAX_GUEST_METRICS_PER_INVOCATION,
        max_guest_logs_per_invocation: DEFAULT_MAX_GUEST_LOGS_PER_INVOCATION,
        max_span_attributes: DEFAULT_MAX_SPAN_ATTRIBUTES,
        max_span_events: DEFAULT_MAX_SPAN_EVENTS,
        max_metric_data_points: DEFAULT_MAX_METRIC_DATA_POINTS,
        max_span_string_bytes: DEFAULT_MAX_SPAN_STRING_BYTES,
        max_invocations_per_instance: None,
        max_idle_memory_bytes: None,
        idle_ttl: None,
        enable_compilation_cache: true,
        compilation_cache_dir: None,
        backtrace_mode: WasmBacktraceMode::Environment,
        backtrace_max_frames: Some(DEFAULT_BACKTRACE_MAX_FRAMES),
        #[cfg(feature = "debug-symbols")]
        debug_info: false,
        #[cfg(feature = "debug-symbols")]
        coredump_on_trap: false,
      }
    }
    pub const fn effective_backtrace_max_frames(&self) -> usize {
      match self.backtrace_max_frames {
        Some(n) => n,
        None => DEFAULT_BACKTRACE_MAX_FRAMES,
      }
    }
    pub const fn effective_init_fuel(&self) -> Option<u64> {
      match self.init_fuel {
        Some(f) => Some(f),
        None => self.initial_fuel,
      }
    }
    pub fn validate(&self) -> Result<(), WasmHostError> {
      for (bad, name) in [
        (self.max_concurrent_instances == Some(0), "max_concurrent_instances"),
        (self.epoch_tick_interval == Some(Duration::ZERO), "epoch_tick_interval"),
        (self.max_invocations_per_instance == Some(0), "max_invocations_per_instance"),
        (self.max_idle_memory_bytes == Some(0), "max_idle_memory_bytes"),
        (self.idle_ttl == Some(Duration::ZERO), "idle_ttl"),
        (self.max_wasi_http_host_bytes == 0, "max_wasi_http_host_bytes"),
        (self.max_wasi_http_resources == 0, "max_wasi_http_resources"),
      ] {
        if bad {
          return Err(WasmHostError::InvalidManifest(format!("{name} must be greater than zero")));
        }
      }
      Ok(())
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
      self.max_stdio_line_bytes.min(self.effective_max_stdio_buffer_bytes())
    }
    pub fn apply_manifest_limits(&self, o: &crate::manifest::WasmManifestLimits) -> Result<Self, WasmHostError> {
      self.apply_manifest_profile_and_limits(None, Some(o))
    }
    pub fn clamp_to(&self, c: &Self) -> Self {
      let mut o = c.clone();
      macro_rules! cf {
        (min $($f:ident),+ $(,)?) => { $(o.$f = self.$f.min(c.$f);)+ };
        (and $($f:ident),+ $(,)?) => { $(o.$f = self.$f && c.$f;)+ };
        (opt_min $($f:ident),+ $(,)?) => { $(o.$f = clamp_opt(self.$f, c.$f, Ord::min);)+ };
      }
      cf!(
        min
        max_memory_bytes, max_wasm_stack_bytes, max_wasm_module_bytes, max_payload_bytes, max_stdio_bytes, max_stdio_line_bytes, max_stdio_buffer_bytes, max_wasi_env_entries, max_wasi_args,
        max_wasi_socket_addrs, max_subscriptions, max_provided_services, max_event_hops, max_routes_per_plugin, max_head_hooks_per_plugin, max_slot_providers_per_plugin,
        max_template_helpers_per_plugin, max_active_timers, max_outbound_http_timeout_ms, max_messaging_request_timeout_ms,
        max_open_http_streams, max_inbound_stream_bytes, max_wasi_http_host_bytes, max_wasi_http_resources, max_wasi_resources, event_queue_capacity, max_composed_dependencies, max_table_elements, max_instances, max_tables,
        max_memories, max_guest_spans_per_invocation, max_guest_metrics_per_invocation, max_guest_logs_per_invocation, max_span_attributes, max_span_events, max_metric_data_points,
        max_span_string_bytes
      );
      cf!(
        and
        wasi_allow_stdin, wasi_allow_stdout, wasi_allow_stderr, wasi_allow_env, wasi_allow_args, wasi_allow_wall_clock, wasi_allow_monotonic_clock, wasi_allow_random, wasi_allow_tcp, wasi_allow_udp,
        wasi_allow_ip_name_lookup,
        enable_compilation_cache
      );
      o.min_timer_interval_ms = self.min_timer_interval_ms.max(c.min_timer_interval_ms);
      o.init_fuel = clamp_opt(self.effective_init_fuel(), c.effective_init_fuel(), Ord::min);
      cf!(
        opt_min max_concurrent_instances, initial_fuel, dispose_fuel, epoch_deadline, max_call_duration, fuel_async_yield_interval, max_host_calls, max_invocations_per_instance, max_idle_memory_bytes,
        idle_ttl
      );
      o.host_call_fuel_cost = clamp_opt(self.host_call_fuel_cost, c.host_call_fuel_cost, Ord::max);
      o.backtrace_mode = self.backtrace_mode.min(c.backtrace_mode);
      o.backtrace_max_frames = match (self.backtrace_max_frames, c.backtrace_max_frames) {
        (None, None) => None,
        _ => Some(self.effective_backtrace_max_frames().min(c.effective_backtrace_max_frames())),
      };
      #[cfg(feature = "debug-symbols")]
      cf!(and debug_info, coredump_on_trap);
      o
    }
    pub fn apply_manifest_profile_and_limits(&self, profile: Option<WasmResourceProfile>, overrides: Option<&crate::manifest::WasmManifestLimits>) -> Result<Self, WasmHostError> {
      let mut m = self.clone();
      if let Some(p) = profile {
        m.apply_profile_tier(p);
      }
      if let Some(o) = overrides {
        o.validate()?;
        macro_rules! set {
          ($($f:ident),+ $(,)?) => { $(if let Some(v) = o.$f { m.$f = v; })+ };
          (opt $($f:ident),+ $(,)?) => { $(if let Some(v) = o.$f { m.$f = Some(v); })+ };
        }
        set!(
          max_memory_bytes, max_payload_bytes, max_stdio_line_bytes, max_subscriptions, max_provided_services, max_event_hops, max_routes_per_plugin, max_head_hooks_per_plugin,
          max_slot_providers_per_plugin, max_template_helpers_per_plugin, max_active_timers, min_timer_interval_ms, event_queue_capacity, max_table_elements, max_instances, max_tables, max_memories
        );
        if let Some(v) = o.max_stdio_buffer_bytes {
          m.max_stdio_buffer_bytes = v;
          m.max_stdio_bytes = m.max_stdio_bytes.min(v);
        }
        set!(opt init_fuel, initial_fuel, dispose_fuel, epoch_deadline, max_invocations_per_instance, max_idle_memory_bytes);
        if let Some(ms) = o.idle_ttl_ms {
          m.idle_ttl = Some(Duration::from_millis(ms));
        }
      }
      Ok(m.clamp_to(self))
    }
  }
  fn clamp_opt<T: Ord>(a: Option<T>, b: Option<T>, f: fn(T, T) -> T) -> Option<T> {
    match (a, b) {
      (Some(x), Some(y)) => Some(f(x, y)),
      (x, y) => x.or(y),
    }
  }
}
#[cfg(not(target_arch = "wasm32"))]
pub use native::*;
