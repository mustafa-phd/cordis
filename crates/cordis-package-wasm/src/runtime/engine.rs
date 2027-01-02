use super::handle::{
  ActivePluginStack, LiveBindings, MAX_GUEST_ERROR_BYTES, PluginPre, WasmPluginHandle, WasmPluginHandleSlot, WasmPluginObserver, run_with_timeout, truncate_guest_error, with_active_plugin_fiber,
  with_inherited_plugin_stack,
};
#[cfg(feature = "wasi-cloud")]
use super::wasi_cloud;
#[cfg(feature = "wasi-messaging")]
use super::wasi_cloud_messaging;
#[cfg(feature = "wasi-http")]
use super::wasi_http;
use super::wire::SharedWasmEvent;
use super::{
  bindings,
  capability::{CapabilitySource, MAX_HOST_IDENT_BYTES, WasmCapabilitySet},
};
use super::{
  rpc::PluginResourceRegistry,
  store::{CompiledWasiPolicy, WasmStoreState, add_host_to_linker},
};
use crate::{
  abi::{WasmLogSink, WasmPluginConfig, decode_postcard},
  error::{WasmBacktraceFrame, WasmErrorContext, WasmHostError, WasmLifecycleStage, WasmTrapKind},
  limits::{DEFAULT_FUEL_ASYNC_YIELD_INTERVAL, WasmBacktraceMode, WasmResourceLimits},
  manifest::{WasmConfigSchema, WasmPluginManifest},
  wasm_policy::FORBIDDEN_NATIVE_EXTENSIONS,
};
use cordis_core::{
  lock::lock,
  {Context, CoreError, Inject},
};
use cordis_integrity::{Blake3Hash, Blake3Hasher, IntegrityLedger};
use cordis_spec::ConfigValue;
use std::{
  any::Any,
  cmp::Reverse,
  collections::{BinaryHeap, HashMap},
  num::NonZeroUsize,
  path::Path,
  sync::atomic::{AtomicBool, AtomicU64, Ordering},
  sync::{Arc, Condvar, LazyLock, Mutex, OnceLock},
  time::{Duration, Instant},
};
use tokio::sync::{mpsc, watch};
use wasmtime::{
  component::{Component as WasmComponent, Linker},
  {Cache, CacheConfig, Config, Engine, EngineWeak, InstanceAllocationStrategy, PoolingAllocationConfig, Store, Trap, UpdateDeadline},
};
const WASM_MAGIC: &[u8] = b"\0asm";
const WASM_CORE_MODULE_VERSION: &[u8] = b"\x01\x00\x00\x00";
const WASM_COMPONENT_MODEL_VERSION: &[u8] = b"\x0d\x00\x01\x00";
const WASM_LEDGER_PAYLOAD_DOMAIN: &[u8] = b"cordis:wasm:ledger:v1\0";
const MAX_BACKTRACE_SYMBOL_BYTES: usize = 256;
pub(super) fn validate_wasm_file_path(path: &Path) -> Result<(), WasmHostError> {
  if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
    if FORBIDDEN_NATIVE_EXTENSIONS.iter().any(|f| f.strip_prefix('.').is_some_and(|stem| ext.eq_ignore_ascii_case(stem))) {
      return Err(WasmHostError::NativeAddonForbidden { path: path.to_path_buf() });
    }
    if ext.eq_ignore_ascii_case("wasm") {
      return Ok(());
    }
  }
  Err(WasmHostError::InvalidArtifact { message: format!("expected a .wasm component file, got {}", path.display()) })
}
pub fn validate_wasm_component_header(path: Option<&Path>, bytes: &[u8]) -> Result<(), WasmHostError> {
  let label = path.map_or_else(|| "binary".to_owned(), |p| format!("file {}", p.display()));
  if !bytes.starts_with(WASM_MAGIC) {
    return Err(WasmHostError::InvalidArtifact { message: format!("{label} does not start with WebAssembly magic header") });
  }
  if bytes.len() < 8 {
    return Err(WasmHostError::InvalidArtifact { message: format!("{label} is truncated ({} bytes; expected at least 8-byte WebAssembly header)", bytes.len()) });
  }
  match &bytes[4..8] {
    WASM_COMPONENT_MODEL_VERSION => Ok(()),
    WASM_CORE_MODULE_VERSION => Err(WasmHostError::UnsupportedCoreModule { path: path.map(Path::to_path_buf) }),
    v => Err(WasmHostError::InvalidArtifact { message: format!("{label} has unsupported WebAssembly header version {v:02x?}; expected Component Model header {WASM_COMPONENT_MODEL_VERSION:02x?}") }),
  }
}
pub(crate) fn validate_fs_root_str(sub_root: &str) -> Result<&str, WasmHostError> {
  let t = sub_root.trim();
  if t.is_empty() {
    return Err(WasmHostError::InvalidManifest("manifest fs_root cannot be empty".into()));
  }
  if t.contains("://") {
    return Err(WasmHostError::CapabilityDenied(format!("fs_root {sub_root:?} cannot specify a URL scheme; must be relative to workspace root")));
  }
  let bytes = t.as_bytes();
  if bytes[0] == b'/' || bytes[0] == b'\\' {
    return Err(WasmHostError::CapabilityDenied(format!("fs_root {sub_root:?} cannot be an absolute path; must be relative to workspace root")));
  }
  let traversal_err = || WasmHostError::CapabilityDenied(format!("fs_root {sub_root:?} contains forbidden path traversal, prefix, or NUL byte"));
  if bytes.contains(&0) || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':') {
    return Err(traversal_err());
  }
  let mut has_real_seg = false;
  for seg in t.split(['/', '\\']) {
    if seg == ".." {
      return Err(traversal_err());
    }
    has_real_seg |= !seg.is_empty() && seg != ".";
  }
  if !has_real_seg {
    return Err(WasmHostError::CapabilityDenied(format!("fs_root {sub_root:?} cannot be unconfined workspace root `.`; specify a confined subdirectory")));
  }
  Ok(t)
}
pub fn validate_fs_root(sub_root: &str) -> Result<String, WasmHostError> {
  validate_fs_root_str(sub_root).map(str::to_owned)
}
pub(super) fn default_plugin_name_from_path(path: &Path) -> String {
  path.file_stem().and_then(|s| s.to_str()).unwrap_or("wasm-plugin").to_owned()
}
pub(super) fn resolve_manifest_plugin_name(m: &WasmPluginManifest, path: Option<&Path>) -> String {
  if m.name.trim().is_empty() { path.map_or_else(|| "wasm-plugin".to_owned(), default_plugin_name_from_path) } else { m.name.clone() }
}
pub(super) fn has_wasm_sig_suffix(path: &Path) -> bool {
  path.file_name().and_then(|n| n.to_str()).is_some_and(|n| crate::wasm_policy::ends_with_ascii_ci(n, ".wasm.sig"))
}
pub(super) fn has_wasm_provenance_suffix(path: &Path) -> bool {
  path.file_name().and_then(|n| n.to_str()).is_some_and(|n| crate::wasm_policy::ends_with_ascii_ci(n, ".wasm.intoto.json"))
}
pub(super) fn record_wasm_ledger_event(ledger: &Mutex<IntegrityLedger>, kind: &str, plugin: &str, digest: Blake3Hash, signer: Option<Blake3Hash>) {
  let mut h = Blake3Hasher::new();
  h.update(WASM_LEDGER_PAYLOAD_DOMAIN).update_len_prefixed(kind.as_bytes()).update_len_prefixed(plugin.as_bytes()).update(digest.as_bytes());
  if let Some(k) = signer {
    h.update(&[1u8]).update(k.as_bytes());
  } else {
    h.update(&[0u8]);
  }
  let _ = lock(ledger).append(kind, h.finalize());
}
fn report_delivery_error(ctx: &Context, err: &WasmHostError) {
  ctx.report_error(CoreError::custom(err.to_string()));
}
fn call_timeout_err(plugin: &str, stage: WasmLifecycleStage, timeout: Duration) -> WasmHostError {
  WasmHostError::CallTimedOut { timeout }.with_context(WasmErrorContext::new(plugin, stage).with_trap(WasmTrapKind::CallTimedOut { timeout }))
}
fn truncate_symbol(s: &str) -> String {
  if s.len() <= MAX_BACKTRACE_SYMBOL_BYTES {
    return s.to_owned();
  }
  let end = s.floor_char_boundary(MAX_BACKTRACE_SYMBOL_BYTES);
  let mut out = String::with_capacity(end + 3);
  out.push_str(&s[..end]);
  out.push_str("...");
  out
}
fn extract_wasm_backtrace(err: &wasmtime::Error, limits: &WasmResourceLimits) -> Vec<WasmBacktraceFrame> {
  if matches!(limits.backtrace_mode, WasmBacktraceMode::Disable) {
    return Vec::new();
  }
  let max_frames = limits.effective_backtrace_max_frames();
  if max_frames == 0 {
    return Vec::new();
  }
  let Some(bt) = err.downcast_ref::<wasmtime::WasmBacktrace>() else {
    return Vec::new();
  };
  bt.frames()
    .iter()
    .take(max_frames)
    .map(|frame| {
      let sym = frame.symbols().first();
      let func_name = sym.and_then(|s| s.name()).or_else(|| frame.func_name()).map(truncate_symbol);
      WasmBacktraceFrame {
        module_name: frame.module().name().map(truncate_symbol),
        func_name,
        func_index: frame.func_index(),
        module_offset: frame.module_offset(),
        source_file: sym.and_then(|s| s.file()).map(truncate_symbol),
        source_line: sym.and_then(wasmtime::FrameSymbol::line),
      }
    })
    .collect()
}
pub(super) fn contextualize_wasmtime_error(plugin: &str, stage: WasmLifecycleStage, event: Option<&str>, limits: &WasmResourceLimits, err: wasmtime::Error, stderr: Option<String>) -> WasmHostError {
  let backtrace = extract_wasm_backtrace(&err, limits);
  let mut ctx = WasmErrorContext::new(plugin, stage).with_trap(classify_wasmtime_error(&err, limits, stage));
  if let Some(ev) = event {
    ctx = ctx.with_event(ev);
  }
  if let Some(ex) = stderr {
    ctx = ctx.with_stderr_excerpt(ex);
  }
  if !backtrace.is_empty() {
    ctx = ctx.with_backtrace(backtrace);
  }
  WasmHostError::Wasmtime(err).with_context(ctx)
}
pub(super) fn extract_config_bytes(raw: &Arc<dyn Any + Send + Sync>, max_bytes: usize) -> Result<Vec<u8>, CoreError> {
  let bytes = if let Some(cfg) = raw.downcast_ref::<WasmPluginConfig>() {
    cfg.as_bytes().to_vec()
  } else if let Some(raw_bytes) = raw.downcast_ref::<Vec<u8>>() {
    raw_bytes.clone()
  } else if raw.downcast_ref::<()>().is_some() {
    Vec::new()
  } else {
    return Err(CoreError::custom("WASM 1.0.0 plugin config must be WasmPluginConfig, Vec<u8>, or ()"));
  };
  if bytes.len() > max_bytes {
    return Err(CoreError::custom(format!("config payload size {} exceeds maximum allowed {max_bytes} bytes", bytes.len())));
  }
  Ok(bytes)
}
pub(super) fn validate_manifest_config_bytes(schema: &WasmConfigSchema, plugin_name: &str, config_bytes: &[u8]) -> Result<(), WasmHostError> {
  if config_bytes.is_empty() {
    schema.validate_config_value(plugin_name, None)
  } else if let Ok(val) = decode_postcard::<ConfigValue>(config_bytes) {
    schema.validate_config_value(plugin_name, Some(&val))
  } else {
    Err(
      WasmHostError::InvalidManifest(format!("wasm plugin `{plugin_name}`: config payload could not be decoded as WireConfigValue for config_schema validation"))
        .with_context(WasmErrorContext::new(plugin_name, WasmLifecycleStage::Init)),
    )
  }
}
fn handle_delivery_err(alive: bool, obs: &Option<WasmPluginObserver>, ctx: &Context, err: &WasmHostError) -> bool {
  if !alive {
    return false;
  }
  if let Some(o) = obs {
    o.record_error(err);
  }
  report_delivery_error(ctx, err);
  true
}
fn classify_wasmtime_error(err: &wasmtime::Error, limits: &WasmResourceLimits, stage: WasmLifecycleStage) -> WasmTrapKind {
  if let Some(trap) = err.downcast_ref::<Trap>().copied().or_else(|| err.chain().find_map(|c| c.downcast_ref::<Trap>().copied())) {
    return match trap {
      Trap::OutOfFuel => WasmTrapKind::OutOfFuel {
        budget: match stage {
          WasmLifecycleStage::Instantiate | WasmLifecycleStage::Init => limits.effective_init_fuel(),
          WasmLifecycleStage::Dispose => limits.dispose_fuel,
          _ => limits.initial_fuel,
        },
      },
      Trap::Interrupt => WasmTrapKind::EpochInterrupted { deadline_ticks: limits.epoch_deadline },
      Trap::UnreachableCodeReached => WasmTrapKind::Unreachable,
      other => WasmTrapKind::Other { detail: other.to_string() },
    };
  }
  for cause in err.chain() {
    let msg = cause.to_string();
    if ["growing memory", "memory growth", "memory minimum size", "memory limit", "maximum memory size", "exceeds the maximum"].iter().any(|k| msg.contains(k)) {
      return WasmTrapKind::MemoryLimitExceeded { max_memory_bytes: limits.max_memory_bytes };
    }
  }
  WasmTrapKind::Other { detail: err.root_cause().to_string() }
}
struct EpochTickerEntry {
  engine: EngineWeak,
  tick_epoch: Arc<AtomicU64>,
  interval: Duration,
}
struct EpochTickerRegistry {
  entries: HashMap<u64, EpochTickerEntry>,
  heap: BinaryHeap<Reverse<(Instant, u64)>>,
  next_id: u64,
  generation: u64,
}
struct SharedEpochTicker {
  registry: Mutex<EpochTickerRegistry>,
  notify: Condvar,
}
pub(super) struct BuiltEngineComponents {
  pub(super) engine: Engine,
  pub(super) linker: Arc<Linker<WasmStoreState>>,
  pub(super) tick_epoch: Arc<AtomicU64>,
  pub(super) compilation_cache: Option<Cache>,
}
pub(super) struct LivePluginInstance {
  pub(super) store: Store<WasmStoreState>,
  pub(super) bindings: LiveBindings,
  pub(super) limits: Arc<WasmResourceLimits>,
  pub(super) tick_epoch: Arc<AtomicU64>,
  pub(super) invocations: u64,
  pub(super) last_used_at: Option<tokio::time::Instant>,
  pub(super) disposed: bool,
  pub(super) unwound: bool,
  ephemeral: bool,
}
static SHARED_EPOCH_TICKER: LazyLock<Arc<SharedEpochTicker>> = LazyLock::new(|| {
  let state = Arc::new(SharedEpochTicker { registry: Mutex::new(EpochTickerRegistry { entries: HashMap::new(), heap: BinaryHeap::new(), next_id: 0, generation: 0 }), notify: Condvar::new() });
  let worker_state = Arc::clone(&state);
  let _ = std::thread::Builder::new().name("cordis-wasm-epoch-ticker".to_owned()).spawn(move || {
    let mut to_tick: Vec<(Engine, Arc<AtomicU64>)> = Vec::new();
    loop {
      let (gen_before, earliest) = {
        let mut guard = lock(&worker_state.registry);
        let now = Instant::now();
        while let Some(&Reverse((deadline, _))) = guard.heap.peek() {
          if deadline > now {
            break;
          }
          let Some(Reverse((_, id))) = guard.heap.pop() else {
            break;
          };
          if let Some((engine, tick_epoch, interval)) = guard.entries.get(&id).and_then(|e| e.engine.upgrade().map(|eng| (eng, Arc::clone(&e.tick_epoch), e.interval))) {
            to_tick.push((engine, tick_epoch));
            guard.heap.push(Reverse((now + interval, id)));
          } else {
            guard.entries.remove(&id);
          }
        }
        let earliest = guard.heap.peek().map(|&Reverse((deadline, _))| deadline);
        (guard.generation, earliest)
      };
      for (engine, tick_epoch) in to_tick.drain(..) {
        tick_epoch.fetch_add(1, Ordering::Release);
        engine.increment_epoch();
      }
      let guard = lock(&worker_state.registry);
      if guard.generation != gen_before {
        continue;
      }
      match earliest {
        None => drop(worker_state.notify.wait(guard)),
        Some(deadline) => {
          let now = Instant::now();
          if deadline > now {
            drop(worker_state.notify.wait_timeout(guard, deadline.saturating_duration_since(now)));
          }
        }
      }
    }
  });
  state
});
fn register_epoch_ticker(engine: &Engine, tick_epoch: Arc<AtomicU64>, interval: Duration) -> Duration {
  let (interval, ticker) = (interval.max(Duration::from_millis(1)), &*SHARED_EPOCH_TICKER);
  let mut guard = lock(&ticker.registry);
  let id = guard.next_id;
  guard.next_id = guard.next_id.wrapping_add(1);
  let next_tick = Instant::now() + interval;
  guard.entries.insert(id, EpochTickerEntry { engine: engine.weak(), tick_epoch, interval });
  guard.heap.push(Reverse((next_tick, id)));
  guard.generation = guard.generation.wrapping_add(1);
  ticker.notify.notify_one();
  interval
}
fn add_selective_wasi_to_linker_async(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  super::wasi_meter::add_metered_wasi_p2_to_linker_async(linker)?;
  #[cfg(feature = "wasi-http")]
  wasi_http::add_to_linker(linker)?;
  #[cfg(feature = "wasi-cloud")]
  wasi_cloud::add_to_linker(linker)?;
  Ok(())
}
fn configure_compilation_cache(cfg: &mut Config, limits: &WasmResourceLimits) -> Result<Option<Cache>, WasmHostError> {
  if !limits.enable_compilation_cache {
    return Ok(None);
  }
  let mut cache_cfg = CacheConfig::new();
  if let Some(ref dir) = limits.compilation_cache_dir {
    let _pinned = crate::safe_open::create_dir_all_nofollow_temp(dir, true).map_err(|source| WasmHostError::Io { path: dir.clone(), source })?;
    cache_cfg.with_directory(dir);
    let cache = Cache::new(cache_cfg).map_err(|e| WasmHostError::Wasmtime(wasmtime::Error::msg(format!("failed to initialize wasmtime compilation cache at `{}`: {e}", dir.display()))))?;
    cfg.cache(Some(cache.clone()));
    return Ok(Some(cache));
  }
  Ok(Cache::new(cache_cfg).ok().inspect(|c| {
    cfg.cache(Some(c.clone()));
  }))
}
pub(super) fn instantiate_plugin_pre(linker: &Linker<WasmStoreState>, component: &WasmComponent) -> Result<PluginPre, wasmtime::Error> {
  let has_cordis = component.get_export_index(None, "cordis:plugin/guest@1.0.0").is_some();
  #[cfg(feature = "wasi-http")]
  let http_export = wasi_http::find_incoming_handler_export(linker.engine(), component);
  #[cfg(feature = "wasi-messaging")]
  let messaging_export = wasi_cloud_messaging::find_incoming_handler_export(linker.engine(), component);
  let has_cli = component.component_type().exports(linker.engine()).any(|(name, _)| super::inspect::is_wasi_cli_run(name));

  let mut exported_worlds = Vec::new();
  if has_cordis {
    exported_worlds.push(super::WasmComponentWorld::CordisPlugin);
  }
  #[cfg(feature = "wasi-http")]
  if http_export.is_some() {
    exported_worlds.push(super::WasmComponentWorld::WasiHttpProxy);
  }
  #[cfg(feature = "wasi-messaging")]
  if messaging_export.is_some() {
    exported_worlds.push(super::WasmComponentWorld::WasiMessagingHandler);
  }
  if has_cli {
    exported_worlds.push(super::WasmComponentWorld::WasiCliCommand);
  }
  let Some(&primary_world) = exported_worlds.first() else {
    return Err(wasmtime::Error::msg(
      "ABI mismatch: component must export `cordis:plugin/guest@1.0.0`, `wasi:http/incoming-handler@0.2.x`, `wasi:messaging/incoming-handler@0.2.0-draft`, or `wasi:cli/run@0.2.x`",
    ));
  };

  let primary_label = match primary_world {
    super::WasmComponentWorld::CordisPlugin => "cordis:plugin@1.0.0",
    #[cfg(feature = "wasi-http")]
    super::WasmComponentWorld::WasiHttpProxy => http_export.as_ref().map_or("wasi:http/incoming-handler", |(iface, _)| iface.as_str()),
    #[cfg(feature = "wasi-messaging")]
    super::WasmComponentWorld::WasiMessagingHandler => messaging_export.as_ref().map_or("wasi:messaging/incoming-handler", |(iface, _)| iface.as_str()),
    super::WasmComponentWorld::WasiCliCommand => "wasi:cli/command",
  };
  let instance_pre = linker.instantiate_pre(component).map_err(|err| wasmtime::Error::msg(format!("ABI mismatch: {primary_label} component failed to link against host imports: {err}")))?;

  let cordis_plugin_indices = if has_cordis { Some(bindings::PluginIndices::new(&instance_pre)?) } else { None };
  let wasi_cli_command_indices = if has_cli { Some(wasmtime_wasi::p2::bindings::CommandIndices::new(&instance_pre)?) } else { None };

  Ok(PluginPre::Single(super::handle::SinglePluginPre {
    instance_pre,
    primary_world,
    exported_worlds: exported_worlds.into_boxed_slice(),
    cordis_plugin_indices,
    #[cfg(feature = "wasi-http")]
    wasi_http_handle_index: http_export.map(|(_, idx)| idx),
    #[cfg(feature = "wasi-messaging")]
    wasi_messaging_handle_index: messaging_export.map(|(_, idx)| idx),
    wasi_cli_command_indices,
  }))
}
static INSPECTION_ENGINE: OnceLock<Engine> = OnceLock::new();
static INSPECTION_LINKER: OnceLock<Linker<WasmStoreState>> = OnceLock::new();

pub(super) fn build_inspection_engine_and_linker(with_linker: bool) -> Result<(&'static Engine, Option<&'static Linker<WasmStoreState>>), WasmHostError> {
  let engine = match INSPECTION_ENGINE.get() {
    Some(e) => e,
    None => {
      let mut cfg = Config::new();
      cfg.wasm_component_model(true);
      if let Ok(cache) = Cache::new(CacheConfig::new()) {
        cfg.cache(Some(cache));
      }
      let built = Engine::new(&cfg)?;
      INSPECTION_ENGINE.get_or_init(|| built)
    }
  };
  let linker = if with_linker {
    Some(match INSPECTION_LINKER.get() {
      Some(l) => l,
      None => {
        let mut built = Linker::<WasmStoreState>::new(engine);
        add_selective_wasi_to_linker_async(&mut built)?;
        add_host_to_linker(&mut built)?;
        INSPECTION_LINKER.get_or_init(|| built)
      }
    })
  } else {
    None
  };
  Ok((engine, linker))
}
pub(super) fn build_engine_components(limits: &WasmResourceLimits) -> Result<BuiltEngineComponents, WasmHostError> {
  limits.validate()?;
  let mut cfg = Config::new();
  let (bt_details, bt_max_frames) = match limits.backtrace_mode {
    WasmBacktraceMode::Disable => (wasmtime::WasmBacktraceDetails::Disable, None),
    WasmBacktraceMode::Environment => {
      let enabled = std::env::var("WASMTIME_BACKTRACE_DETAILS").is_ok_and(|v| v == "1");
      (wasmtime::WasmBacktraceDetails::Environment, enabled.then(|| limits.effective_backtrace_max_frames()).and_then(NonZeroUsize::new))
    }
    WasmBacktraceMode::Enable => (wasmtime::WasmBacktraceDetails::Enable, NonZeroUsize::new(limits.effective_backtrace_max_frames())),
  };
  cfg
    .wasm_component_model(true)
    .consume_fuel(true)
    .epoch_interruption(true)
    .wasm_backtrace_details(bt_details)
    .wasm_backtrace_max_frames(bt_max_frames)
    .max_wasm_stack(limits.max_wasm_stack_bytes)
    .async_stack_size(limits.max_wasm_stack_bytes.saturating_add(1024 * 1024).max(2 * 1024 * 1024));
  #[cfg(feature = "debug-symbols")]
  {
    if limits.debug_info {
      cfg.debug_info(true);
    }
    if limits.coredump_on_trap {
      cfg.coredump_on_trap(true);
    }
  }
  let compilation_cache = configure_compilation_cache(&mut cfg, limits)?;
  if limits.enable_pooling_allocator {
    let mut p = PoolingAllocationConfig::default();
    let (tc, mi) = (limits.pool_total_component_instances.max(1), u32::try_from(limits.max_instances.max(1)).unwrap_or(u32::MAX));
    let (mm, mt) = (u32::try_from(limits.max_memories.max(1)).unwrap_or(u32::MAX), u32::try_from(limits.max_tables.max(1)).unwrap_or(u32::MAX));
    p.total_component_instances(tc)
      .total_core_instances(tc.saturating_mul(mi).max(tc))
      .total_memories(limits.pool_total_memories.max(1))
      .total_tables(limits.pool_total_tables.max(1))
      .max_memories_per_component(mm)
      .max_memories_per_module(mm)
      .max_tables_per_component(mt)
      .max_tables_per_module(mt)
      .max_core_instances_per_component(mi)
      .max_memory_size(limits.max_memory_bytes)
      .table_elements(limits.max_table_elements as usize)
      .linear_memory_keep_resident(limits.max_memory_bytes.min(256 * 1024))
      .table_keep_resident(64 * 1024)
      .async_stack_keep_resident(64 * 1024);
    cfg.memory_reservation(limits.max_memory_bytes.max(64 * 1024) as u64).allocation_strategy(InstanceAllocationStrategy::Pooling(p));
  }
  let engine = Engine::new(&cfg)?;
  let mut linker = Linker::<WasmStoreState>::new(&engine);
  add_selective_wasi_to_linker_async(&mut linker)?;
  add_host_to_linker(&mut linker)?;
  let tick_epoch = Arc::new(AtomicU64::new(0));
  if let Some(interval) = limits.epoch_tick_interval {
    let _ = register_epoch_ticker(&engine, Arc::clone(&tick_epoch), interval);
  }
  Ok(BuiltEngineComponents { engine, linker: Arc::new(linker), tick_epoch, compilation_cache })
}
impl LivePluginInstance {
  pub(super) fn should_recycle_on_checkin(&self) -> bool {
    if self.bindings.is_pure_wasi_cli_command() || self.ephemeral || self.unwound {
      return true;
    }
    let d = self.store.data();
    if self.limits.max_invocations_per_instance.is_some_and(|m| self.invocations >= m) || self.limits.max_idle_memory_bytes.is_some_and(|m| d.current_memory_bytes() > m) {
      return true;
    }
    #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
    if d.host_heap_used_bytes() >= (self.limits.max_wasi_http_host_bytes / 2).max(1) {
      return true;
    }
    #[cfg(feature = "wasi-cloud")]
    if self.bindings.is_stateless_incoming_handler() && d.live_wasi_cloud_handles() > 0 {
      return true;
    }
    d.live_wasi_handles() >= (self.limits.max_wasi_resources / 2).max(1)
  }
  pub(super) fn is_idle_expired(&self, now: tokio::time::Instant) -> bool {
    self.limits.idle_ttl.is_some_and(|ttl| self.last_used_at.is_some_and(|t| now.saturating_duration_since(t) >= ttl))
  }
  #[inline]
  fn arm_store(store: &mut Store<WasmStoreState>, limits: &WasmResourceLimits, tick_epoch: &AtomicU64, fuel_budget: Option<u64>, hops: u8) -> wasmtime::Result<u64> {
    let fuel = fuel_budget.unwrap_or(u64::MAX);
    store.set_fuel(fuel)?;
    let next = limits.epoch_deadline.map_or(u64::MAX, |t| tick_epoch.load(Ordering::Acquire).saturating_add(t));
    store.set_epoch_deadline(1);
    let data = store.data_mut();
    data.deadline_tick = next;
    if hops != 0 {
      data.set_active_event_hops(hops);
    }
    data.reset_host_call_budget(fuel_budget);
    Ok(fuel)
  }
  #[inline]
  pub(super) fn arm_invocation(&mut self, fuel_budget: Option<u64>, hops: u8) -> wasmtime::Result<u64> {
    Self::arm_store(&mut self.store, &self.limits, &self.tick_epoch, fuel_budget, hops)
  }
  pub(super) async fn dispose(&mut self, plugin_name: &str, clear_abort_callback: bool, deadline: Option<(Duration, tokio::time::Instant)>) -> Result<(), WasmHostError> {
    if self.disposed {
      return Ok(());
    }
    self.disposed = true;
    self.store.data_mut().reset_transient_wasi_state();
    if clear_abort_callback {
      self.store.data_mut().ignore_abort = true;
    }
    if self.unwound {
      return Ok(());
    }
    let Some(plugin_bindings) = &self.bindings.cordis_plugin else {
      return Ok(());
    };
    Self::arm_store(&mut self.store, &self.limits, &self.tick_epoch, self.limits.dispose_fuel, 0)
      .map_err(|e| contextualize_wasmtime_error(plugin_name, WasmLifecycleStage::Dispose, None, &self.limits, e, None))?;
    let fiber_id = self.store.data().resources.fiber_id();
    let dispose_fut = with_active_plugin_fiber(fiber_id, plugin_bindings.cordis_plugin_guest().call_dispose(&mut self.store));
    let outcome = match deadline {
      Some((dur, instant)) => tokio::time::timeout_at(instant, dispose_fut).await.map_err(|_| dur),
      None => run_with_timeout(self.limits.max_call_duration, dispose_fut).await,
    };
    self.store.data_mut().reset_transient_wasi_state();
    match outcome {
      Ok(Ok(())) => {
        self.store.data_mut().flush_stdio();
        Ok(())
      }
      Ok(Err(e)) => {
        let ex = self.store.data_mut().flush_stdio_and_take_stderr_excerpt();
        Err(contextualize_wasmtime_error(plugin_name, WasmLifecycleStage::Dispose, None, &self.limits, e, ex))
      }
      Err(timeout) => Err(call_timeout_err(plugin_name, WasmLifecycleStage::Dispose, timeout)),
    }
  }
}
fn configure_store(engine: &Engine, state: WasmStoreState, plugin: &str, limits: &WasmResourceLimits) -> Result<Store<WasmStoreState>, WasmHostError> {
  let mut store = Store::new(engine, state);
  store.limiter(|s| &mut s.limits);
  #[inline]
  fn check_pending_wasi_fuel(store: &wasmtime::StoreHookState<'_, WasmStoreState>) -> wasmtime::Result<()> {
    use wasmtime::AsContext;
    let data = store.data();
    let pending = data.pending_wasi_fuel.load(Ordering::Relaxed);
    if pending > 0 && data.invocation_fuel_budget.is_some() && store.as_context().get_fuel().is_ok_and(|rem| rem < pending) {
      return Err(wasmtime::Error::from(Trap::OutOfFuel));
    }
    Ok(())
  }
  store.call_hook(|store, _| check_pending_wasi_fuel(&store));
  store.set_hostcall_fuel(limits.max_payload_bytes.saturating_add(2 * MAX_HOST_IDENT_BYTES).saturating_add(MAX_GUEST_ERROR_BYTES));
  let map_inst = |e| contextualize_wasmtime_error(plugin, WasmLifecycleStage::Instantiate, None, limits, e, None);
  store.set_fuel(limits.effective_init_fuel().unwrap_or(u64::MAX)).map_err(map_inst)?;
  let yield_iv = match limits.fuel_async_yield_interval {
    Some(0) => Some(1),
    Some(i) => Some(i),
    None if limits.epoch_tick_interval.is_none() => Some(DEFAULT_FUEL_ASYNC_YIELD_INTERVAL),
    None => None,
  };
  store.fuel_async_yield_interval(yield_iv).map_err(map_inst)?;
  store.epoch_deadline_callback(|s| {
    check_pending_wasi_fuel(&s)?;
    let d = s.data();
    if !d.ignore_abort && d.aborted.as_ref().is_some_and(|a| a.load(Ordering::Acquire)) {
      return Ok(UpdateDeadline::Interrupt);
    }
    if d.deadline_tick != u64::MAX && d.tick_epoch.load(Ordering::Acquire) >= d.deadline_tick {
      return Ok(UpdateDeadline::Interrupt);
    }
    Ok(UpdateDeadline::Yield(1))
  });
  store.data_mut().deadline_tick = limits.epoch_deadline.map_or(u64::MAX, |t| store.data().tick_epoch.load(Ordering::Acquire).saturating_add(t));
  store.set_epoch_deadline(1);
  Ok(store)
}
enum LazyEventDeliveryState {
  Pending {
    capacity: usize,
    channel: Option<(mpsc::Sender<SharedWasmEvent>, mpsc::Receiver<SharedWasmEvent>)>,
    ctx: Context,
    observer: Option<WasmPluginObserver>,
    handle_slot: WasmPluginHandleSlot,
    delivery_stack: Option<ActivePluginStack>,
    ready: bool,
    requested: bool,
  },
  Started(tokio::task::JoinHandle<()>, mpsc::Sender<SharedWasmEvent>),
  Closed,
}
pub(super) struct LazyEventDelivery {
  active_or_closed: AtomicBool,
  state: Mutex<LazyEventDeliveryState>,
}
pub(super) struct DepCapabilitySpec {
  pub(super) name: Arc<str>,
  pub(super) inject: Inject,
  pub(super) wasi_policy: Arc<CompiledWasiPolicy>,
  pub(super) fs_root: Option<Arc<str>>,
  pub(super) capabilities: Arc<WasmCapabilitySet>,
  pub(super) trusted: bool,
}
pub(super) struct ComponentSpec {
  pub(super) engine: Engine,
  pub(super) plugin_pre: Arc<PluginPre>,
  pub(super) plugin_name: Arc<str>,
  pub(super) inject: Inject,
  pub(super) limits: Arc<WasmResourceLimits>,
  pub(super) wasi_policy: Arc<CompiledWasiPolicy>,
  #[cfg(feature = "wasi-http")]
  pub(super) wasi_http: wasi_http::WasiHttpHostState,
  #[cfg(feature = "wasi-cloud")]
  pub(super) kv_store: Option<crate::stores::KvStore>,
  #[cfg(feature = "wasi-cloud")]
  pub(super) variables_store: Option<crate::stores::VariablesStore>,
  #[cfg(feature = "wasi-cloud")]
  pub(super) blob_store: Option<crate::stores::BlobStore>,
  #[cfg(feature = "wasi-messaging")]
  pub(super) messaging_broker: Option<crate::stores::MessagingBroker>,
  #[cfg(feature = "wasi-cloud")]
  pub(super) sql_store: Option<crate::stores::SqlStore>,
  #[cfg(feature = "wasi-cloud")]
  pub(super) secrets_store: Option<crate::stores::SecretsStore>,
  pub(super) fs_root: Option<Arc<str>>,
  pub(super) log_sink: Option<WasmLogSink>,
  pub(super) capabilities: Arc<WasmCapabilitySet>,
  pub(super) capability_source: CapabilitySource,
  pub(super) manifest_schema: Option<Arc<WasmConfigSchema>>,
  pub(super) observer: Option<WasmPluginObserver>,
  pub(super) tick_epoch: Arc<AtomicU64>,
  pub(super) ledger: Arc<Mutex<IntegrityLedger>>,
  pub(super) digest: Blake3Hash,
  pub(super) signer: Option<Blake3Hash>,
  pub(super) dependency_ledger_entries: Vec<(String, Blake3Hash, Option<Blake3Hash>)>,
  pub(super) dep_specs: Vec<DepCapabilitySpec>,
}
pub(super) struct InstanceFactory {
  pub(super) spec: Arc<ComponentSpec>,
  pub(super) ctx: Context,
  pub(super) root_ctx: Context,
  pub(super) wire: Option<Arc<super::wire::Wire>>,
  pub(super) event_delivery: Arc<LazyEventDelivery>,
  pub(super) handle_slot: WasmPluginHandleSlot,
  pub(super) resources: Arc<PluginResourceRegistry>,
  pub(super) aborted: Arc<AtomicBool>,
  pub(super) config_bytes: Arc<[u8]>,
}
pub(super) struct PluginInstanceHost {
  pub(super) permits: Arc<tokio::sync::Semaphore>,
  pub(super) max_concurrent: usize,
  pub(super) idle: Mutex<std::collections::VecDeque<LivePluginInstance>>,
  pub(super) disposing: AtomicBool,
  pub(super) disposed: AtomicBool,
  pub(super) dispose_tx: watch::Sender<bool>,
  pub(super) resources: Arc<PluginResourceRegistry>,
  pub(super) factory: InstanceFactory,
}
impl LazyEventDelivery {
  pub(super) fn new(capacity: usize, ctx: Context, observer: Option<WasmPluginObserver>, handle_slot: WasmPluginHandleSlot, delivery_stack: Option<ActivePluginStack>) -> Arc<Self> {
    Arc::new(Self {
      active_or_closed: AtomicBool::new(false),
      state: Mutex::new(LazyEventDeliveryState::Pending { capacity: capacity.max(1), channel: None, ctx, observer, handle_slot, delivery_stack, ready: false, requested: false }),
    })
  }
  pub(super) fn mark_ready(&self) {
    if self.active_or_closed.load(Ordering::Acquire) {
      return;
    }
    let mut g = lock(&self.state);
    let should_spawn = match &mut *g {
      LazyEventDeliveryState::Pending { ready, requested, .. } => {
        *ready = true;
        *requested
      }
      _ => false,
    };
    if should_spawn {
      self.spawn_locked(&mut g);
    }
  }
  pub(super) fn ensure_started(&self) -> Result<mpsc::Sender<SharedWasmEvent>, String> {
    let mut g = lock(&self.state);
    match &mut *g {
      LazyEventDeliveryState::Pending { capacity, channel, ready, requested, .. } => {
        *requested = true;
        let tx = channel.get_or_insert_with(|| mpsc::channel(*capacity)).0.clone();
        if *ready {
          self.spawn_locked(&mut g);
        }
        Ok(tx)
      }
      LazyEventDeliveryState::Started(_, tx) => Ok(tx.clone()),
      LazyEventDeliveryState::Closed => Err("plugin resource registry is closed".into()),
    }
  }
  fn spawn_locked(&self, g: &mut LazyEventDeliveryState) {
    let LazyEventDeliveryState::Pending { capacity, channel, ctx, observer, handle_slot, delivery_stack, .. } = std::mem::replace(g, LazyEventDeliveryState::Closed) else {
      return;
    };
    let (event_tx, mut event_rx) = channel.unwrap_or_else(|| mpsc::channel(capacity));
    let task = tokio::spawn(with_inherited_plugin_stack(delivery_stack, async move {
      let mut handle_cache: Option<WasmPluginHandle> = None;
      loop {
        let Some(env) = event_rx.recv().await else {
          break;
        };
        let dh = if let Some(h) = handle_cache.as_ref() {
          h
        } else {
          let Some(h) = handle_slot.get() else {
            break;
          };
          handle_cache.insert(h)
        };
        if !dh.is_alive().await {
          break;
        }
        let res = futures_util::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(dh.call_event_with_hops(&env.topic, &env.payload, env.hops))).await;
        match res {
          Ok(Ok(())) => {}
          Ok(Err(err)) => {
            if !handle_delivery_err(dh.is_alive().await, &observer, &ctx, &err) {
              break;
            }
          }
          Err(payload) => {
            let msg = payload.downcast_ref::<&str>().copied().or_else(|| payload.downcast_ref::<String>().map(String::as_str)).unwrap_or("event delivery task panicked");
            let err = WasmHostError::TaskJoin(format!("task panicked: {msg}")).with_context(WasmErrorContext::new(dh.name(), WasmLifecycleStage::Event));
            let _ = handle_delivery_err(true, &observer, &ctx, &err);
          }
        }
      }
    }));
    *g = LazyEventDeliveryState::Started(task, event_tx);
    self.active_or_closed.store(true, Ordering::Release);
  }
  pub(super) async fn shutdown(&self) {
    self.active_or_closed.store(true, Ordering::Release);
    let prev = std::mem::replace(&mut *lock(&self.state), LazyEventDeliveryState::Closed);
    if let LazyEventDeliveryState::Started(handle, _) = prev {
      handle.abort();
      let _ = handle.await;
    }
  }
}
impl InstanceFactory {
  fn store_instance_context(&self, wasi_overrides: Option<super::handle::WasiCommandInput>) -> super::store::StoreInstanceContext {
    super::store::StoreInstanceContext {
      ctx: self.ctx.clone(),
      root_ctx: self.root_ctx.clone(),
      wire: self.wire.clone(),
      event_delivery: Arc::clone(&self.event_delivery),
      handle_slot: Some(self.handle_slot.clone()),
      resources: Arc::clone(&self.resources),
      aborted: Some(Arc::clone(&self.aborted)),
      wasi_overrides,
    }
  }
  pub(super) async fn instantiate_and_apply(&self, is_reapply: bool) -> Result<LivePluginInstance, WasmHostError> {
    self.instantiate_and_apply_with(is_reapply, None).await
  }
  pub(super) async fn instantiate_and_apply_with(&self, is_reapply: bool, wasi_overrides: Option<super::handle::WasiCommandInput>) -> Result<LivePluginInstance, WasmHostError> {
    let ephemeral = wasi_overrides.is_some();
    let spec = &self.spec;
    let inst = self.store_instance_context(wasi_overrides);
    let has_preopens = !spec.wasi_policy.policy.preopened_dirs.is_empty() || spec.dep_specs.iter().any(|d| !d.wasi_policy.policy.preopened_dirs.is_empty());
    let state = if has_preopens {
      let spec = Arc::clone(spec);
      tokio::task::spawn_blocking(move || WasmStoreState::new(&spec, inst))
        .await
        .map_err(|e| WasmHostError::from(e).with_context(WasmErrorContext::new(&*self.spec.plugin_name, WasmLifecycleStage::Instantiate)))??
    } else {
      WasmStoreState::new(spec, inst)?
    };
    let (mut store, init_started) = (configure_store(&spec.engine, state, &spec.plugin_name, &spec.limits)?, spec.limits.max_call_duration.map(|_| Instant::now()));
    let check_hw = |stage, what, used: usize, max: usize, limit_name| -> Result<(), WasmHostError> {
      let hw = (max / 2).max(1);
      if used >= hw {
        return Err(WasmHostError::GuestError(format!("{what} retained {used} {limit_name}, reaching high-water mark ({hw} of {max})")).with_context(WasmErrorContext::new(&*spec.plugin_name, stage)));
      }
      Ok(())
    };
    let bindings = match run_with_timeout(spec.limits.max_call_duration, spec.plugin_pre.instantiate_async(&mut store)).await {
      Ok(Ok(bindings)) => bindings,
      Ok(Err(e)) => {
        let ex = store.data_mut().flush_stdio_and_take_stderr_excerpt();
        return Err(contextualize_wasmtime_error(&spec.plugin_name, WasmLifecycleStage::Instantiate, None, &spec.limits, e, ex));
      }
      Err(timeout) => return Err(call_timeout_err(&spec.plugin_name, WasmLifecycleStage::Instantiate, timeout)),
    };
    store.data_mut().reset_host_call_budget(spec.limits.effective_init_fuel());
    if let Some(ref plugin_bindings) = bindings.cordis_plugin {
      store.data_mut().set_reapply(is_reapply);
      let apply_outcome = {
        let call = with_active_plugin_fiber(self.resources.fiber_id(), plugin_bindings.cordis_plugin_guest().call_apply(&mut store, &self.config_bytes));
        match (spec.limits.max_call_duration, init_started) {
          (Some(total), Some(started)) => match total.saturating_sub(started.elapsed()) {
            rem if rem.is_zero() => Err(total),
            rem => run_with_timeout(Some(rem), call).await.map_err(|_| total),
          },
          _ => run_with_timeout(None, call).await,
        }
      };
      let d = store.data_mut();
      match apply_outcome {
        Ok(Ok(Ok(()))) => {
          d.set_reapply(false);
          d.flush_stdio();
          d.reset_transient_wasi_state();
          #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
          check_hw(WasmLifecycleStage::Init, "plugin apply()", store.data().host_heap_used_bytes(), spec.limits.max_wasi_http_host_bytes, "bytes of host heap (max_wasi_http_host_bytes)")?;
          #[cfg(feature = "wasi-cloud")]
          check_hw(WasmLifecycleStage::Init, "plugin apply()", store.data().live_wasi_cloud_handles(), spec.limits.max_wasi_resources, "live WASI Cloud handles (max_wasi_resources)")?;
          check_hw(WasmLifecycleStage::Init, "plugin apply()", store.data().live_wasi_handles(), spec.limits.max_wasi_resources, "live WASI handles (max_wasi_resources)")?;
        }
        Ok(Ok(Err(msg))) => {
          d.flush_stdio();
          d.reset_transient_wasi_state();
          return Err(WasmHostError::GuestError(truncate_guest_error(msg)).with_context(WasmErrorContext::new(&*spec.plugin_name, WasmLifecycleStage::Init)));
        }
        Ok(Err(e)) => {
          let ex = d.flush_stdio_and_take_stderr_excerpt();
          d.reset_transient_wasi_state();
          return Err(contextualize_wasmtime_error(&spec.plugin_name, WasmLifecycleStage::Init, None, &spec.limits, e, ex));
        }
        Err(timeout) => return Err(call_timeout_err(&spec.plugin_name, WasmLifecycleStage::Init, timeout)),
      }
    } else {
      let label = match spec.plugin_pre.world() {
        #[cfg(feature = "wasi-http")]
        super::WasmComponentWorld::WasiHttpProxy => "WASI HTTP proxy instantiation",
        #[cfg(feature = "wasi-messaging")]
        super::WasmComponentWorld::WasiMessagingHandler => "WASI messaging handler instantiation",
        _ => "WASI CLI command instantiation",
      };
      let d = store.data_mut();
      d.flush_stdio();
      d.reset_transient_wasi_state();
      check_hw(WasmLifecycleStage::Instantiate, label, store.data().live_wasi_handles(), spec.limits.max_wasi_resources, "live WASI handles (max_wasi_resources)")?;
    }
    Ok(LivePluginInstance {
      store,
      bindings,
      limits: Arc::clone(&spec.limits),
      tick_epoch: Arc::clone(&spec.tick_epoch),
      invocations: 0,
      last_used_at: spec.limits.idle_ttl.map(|_| tokio::time::Instant::now()),
      disposed: false,
      unwound: false,
      ephemeral,
    })
  }
}
