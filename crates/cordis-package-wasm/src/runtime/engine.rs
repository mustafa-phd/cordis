use super::handle::{
  ActivePluginStack, LiveBindings, MAX_GUEST_ERROR_BYTES, PluginPre, WasmPluginHandle, WasmPluginHandleSlot, WasmPluginObserver, run_with_timeout, truncate_guest_error, with_active_plugin_fiber,
  with_inherited_plugin_stack,
};
#[cfg(feature = "wasi-cloud")]
use super::wasi_cloud;
#[cfg(feature = "wasi-http")]
use super::wasi_http;
use super::wire::SharedWasmEvent;
use super::{
  bindings,
  capability::{CapabilitySource, MAX_HOST_IDENT_BYTES, WasmCapabilitySet},
};
use super::{
  rpc::PluginResourceRegistry,
  store::{WasmStoreState, add_host_to_linker},
};
use crate::{
  abi::{WasmLogSink, WasmPluginConfig, decode_postcard},
  error::{WasmErrorContext, WasmHostError, WasmLifecycleStage, WasmTrapKind},
  limits::{DEFAULT_FUEL_ASYNC_YIELD_INTERVAL, WasmResourceLimits},
  manifest::{WasmConfigSchema, WasmPluginManifest, WasmWasiPolicy},
  wasm_policy::FORBIDDEN_NATIVE_EXTENSIONS,
};
use cordis_core::{
  lock::lock,
  {Context, CoreError, ErrorEvent, EventKey, FiberErrorReport, Inject},
};
use cordis_integrity::{Blake3Hash, Blake3Hasher, IntegrityLedger};
use cordis_spec::ConfigValue;
use std::{
  any::Any,
  cmp::Reverse,
  collections::{BinaryHeap, HashMap},
  path::Path,
  sync::atomic::{AtomicBool, AtomicU64, Ordering},
  sync::{Arc, Condvar, LazyLock, Mutex},
  time::{Duration, Instant},
};
use tokio::sync::{mpsc, watch};
use wasmtime::{
  component::{Component as WasmComponent, Linker},
  {Cache, CacheConfig, Config, Engine, EngineWeak, InstanceAllocationStrategy, PoolingAllocationConfig, Store, Trap, UpdateDeadline},
};
consts! {
  const WASM_MAGIC: &[u8] = b"\0asm"; const WASM_CORE_MODULE_VERSION: &[u8] = b"\x01\x00\x00\x00"; const WASM_COMPONENT_MODEL_VERSION: &[u8] = b"\x0d\x00\x01\x00";
  const WASM_LEDGER_PAYLOAD_DOMAIN: &[u8] = b"cordis:wasm:ledger:v1\0";
}
pub(super) fn validate_wasm_file_path(path: &Path) -> Result<(), WasmHostError> {
  if let Some(ext) = path.extension().and_then(|e| e.to_str()) {
    bail_if!(FORBIDDEN_NATIVE_EXTENSIONS.iter().any(|f| f.strip_prefix('.').is_some_and(|stem| ext.eq_ignore_ascii_case(stem))), Err(WasmHostError::NativeAddonForbidden { path: path.to_path_buf() }));
    bail_if!(ext.eq_ignore_ascii_case("wasm"), Ok(()));
  }
  Err(WasmHostError::InvalidArtifact { message: format!("expected a .wasm component file, got {}", path.display()) })
}
pub fn validate_wasm_component_header(path: Option<&Path>, bytes: &[u8]) -> Result<(), WasmHostError> {
  let label = path.map_or_else(|| "binary".to_owned(), |p| format!("file {}", p.display()));
  bail_if!(!bytes.starts_with(WASM_MAGIC), Err(WasmHostError::InvalidArtifact { message: format!("{label} does not start with WebAssembly magic header") }));
  bail_if!(bytes.len() < 8, Err(WasmHostError::InvalidArtifact { message: format!("{label} is truncated ({} bytes; expected at least 8-byte WebAssembly header)", bytes.len()) }));
  match &bytes[4..8] {
    WASM_COMPONENT_MODEL_VERSION => Ok(()),
    WASM_CORE_MODULE_VERSION => Err(WasmHostError::UnsupportedCoreModule { path: path.map(Path::to_path_buf) }),
    v => Err(WasmHostError::InvalidArtifact { message: format!("{label} has unsupported WebAssembly header version {v:02x?}; expected Component Model header {WASM_COMPONENT_MODEL_VERSION:02x?}") }),
  }
}
pub fn validate_fs_root(sub_root: &str) -> Result<String, WasmHostError> {
  let t = sub_root.trim();
  bail_if!(t.is_empty(), Err(WasmHostError::InvalidManifest("manifest fs_root cannot be empty".into())));
  bail_if!(t.contains("://"), Err(WasmHostError::CapabilityDenied(format!("fs_root {sub_root:?} cannot specify a URL scheme; must be relative to workspace root"))));
  let bytes = t.as_bytes();
  bail_if!(bytes[0] == b'/' || bytes[0] == b'\\', Err(WasmHostError::CapabilityDenied(format!("fs_root {sub_root:?} cannot be an absolute path; must be relative to workspace root"))));
  let traversal_err = || WasmHostError::CapabilityDenied(format!("fs_root {sub_root:?} contains forbidden path traversal, prefix, or NUL byte"));
  bail_if!(bytes.contains(&0) || (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':'), Err(traversal_err()));
  let mut has_real_seg = false;
  for seg in t.split(['/', '\\']) {
    bail_if!(seg == "..", Err(traversal_err()));
    has_real_seg |= !seg.is_empty() && seg != ".";
  }
  bail_if!(!has_real_seg, Err(WasmHostError::CapabilityDenied(format!("fs_root {sub_root:?} cannot be unconfined workspace root `.`; specify a confined subdirectory"))));
  Ok(t.to_owned())
}
methods! { pub(super) fn default_plugin_name_from_path(path: &Path) -> String => path.file_stem().and_then(|s| s.to_str()).unwrap_or("wasm-plugin").to_owned(); }
pub(super) fn resolve_manifest_plugin_name(m: &WasmPluginManifest, path: Option<&Path>) -> String {
  if m.name.trim().is_empty() { path.map_or_else(|| "wasm-plugin".to_owned(), default_plugin_name_from_path) } else { m.name.clone() }
}
pub(super) fn has_wasm_sig_suffix(path: &Path) -> bool {
  path.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
    let b = n.as_bytes();
    b.len() >= 9 && b[b.len() - 9..].eq_ignore_ascii_case(b".wasm.sig")
  })
}
pub(super) fn record_wasm_ledger_event(ledger: &Mutex<IntegrityLedger>, kind: &str, plugin: &str, digest: Blake3Hash, signer: Option<Blake3Hash>) {
  let mut h = Blake3Hasher::new();
  h.update(WASM_LEDGER_PAYLOAD_DOMAIN).update_len_prefixed(kind.as_bytes()).update_len_prefixed(plugin.as_bytes()).update(digest.as_bytes());
  match signer {
    Some(k) => {
      h.update(&[1u8]).update(k.as_bytes());
    }
    None => {
      h.update(&[0u8]);
    }
  }
  let _ = lock(ledger).append(kind, h.finalize());
}
pub(super) fn report_delivery_error(ctx: &Context, err: &WasmHostError) {
  let report = FiberErrorReport { fiber: ctx.fiber().clone(), error: CoreError::custom(err.to_string()) };
  if !ctx.has_hooks(ErrorEvent::NAME) {
    eprintln!("[cordis-package-wasm] unhandled event delivery error on fiber #{}: {err}", ctx.fiber().id());
  } else if let Err(le) = ctx.emit::<ErrorEvent>(&report) {
    eprintln!("[cordis-package-wasm] error listener failed while reporting fiber #{} error ({err}): {le}", ctx.fiber().id());
  }
}
pub(super) fn classify_wasmtime_error(err: &wasmtime::Error, limits: &WasmResourceLimits, stage: WasmLifecycleStage) -> WasmTrapKind {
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
    bail_if!(
      ["growing memory", "memory growth", "memory minimum size", "memory limit", "maximum memory size", "exceeds the maximum"].iter().any(|k| msg.contains(k)),
      WasmTrapKind::MemoryLimitExceeded { max_memory_bytes: limits.max_memory_bytes }
    );
  }
  WasmTrapKind::Other { detail: err.root_cause().to_string() }
}
pub(super) fn contextualize_wasmtime_error(plugin: &str, stage: WasmLifecycleStage, event: Option<&str>, limits: &WasmResourceLimits, err: wasmtime::Error, stderr: Option<String>) -> WasmHostError {
  let mut ctx = WasmErrorContext::new(plugin, stage).with_trap(classify_wasmtime_error(&err, limits, stage));
  when!(let Some(ev) = event => ctx = ctx.with_event(ev));
  when!(let Some(ex) = stderr => ctx = ctx.with_stderr_excerpt(ex));
  WasmHostError::Wasmtime(err).with_context(ctx)
}
def_struct! { pub(super) struct EpochTickerEntry { pub(super) engine: EngineWeak, pub(super) tick_epoch: Arc<AtomicU64>, pub(super) interval: Duration, } }
def_struct! {
  pub(super) struct EpochTickerRegistry {
    pub(super) entries: HashMap<u64, EpochTickerEntry>, pub(super) heap: BinaryHeap<Reverse<(Instant, u64)>>, pub(super) next_id: u64, pub(super) generation: u64,
  }
}
pub(super) struct SharedEpochTicker {
  pub(super) registry: Mutex<EpochTickerRegistry>,
  pub(super) notify: Condvar,
}
pub(super) static SHARED_EPOCH_TICKER: LazyLock<Arc<SharedEpochTicker>> = LazyLock::new(|| {
  let state = Arc::new(SharedEpochTicker { registry: Mutex::new(EpochTickerRegistry { entries: HashMap::new(), heap: BinaryHeap::new(), next_id: 0, generation: 0 }), notify: Condvar::new() });
  let worker_state = Arc::clone(&state);
  let _ = std::thread::Builder::new().name("cordis-wasm-epoch-ticker".to_owned()).spawn(move || {
    let mut to_tick: Vec<(Engine, Arc<AtomicU64>)> = Vec::new();
    loop {
      let (gen_before, earliest) = {
        let mut guard = lock(&worker_state.registry);
        let now = Instant::now();
        while let Some(&Reverse((deadline, _))) = guard.heap.peek() {
          when!(deadline > now => break);
          let_or!(Some(Reverse((_, id))) = guard.heap.pop() => break);
          let upgraded = guard.entries.get(&id).and_then(|entry| entry.engine.upgrade().map(|e| (e, Arc::clone(&entry.tick_epoch), entry.interval)));
          match upgraded {
            Some((engine, tick_epoch, interval)) => {
              to_tick.push((engine, tick_epoch));
              guard.heap.push(Reverse((now + interval, id)));
            }
            None => {
              guard.entries.remove(&id);
            }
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
      when!(guard.generation != gen_before => continue);
      match earliest {
        None => drop(worker_state.notify.wait(guard)),
        Some(deadline) => {
          let now = Instant::now();
          when!(deadline > now => drop(worker_state.notify.wait_timeout(guard, deadline.saturating_duration_since(now))));
        }
      }
    }
  });
  state
});
pub(super) fn register_epoch_ticker(engine: &Engine, tick_epoch: Arc<AtomicU64>, interval: Duration) -> Duration {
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
  bail_if!(bytes.len() > max_bytes, Err(CoreError::custom(format!("config payload size {} exceeds maximum allowed {max_bytes} bytes", bytes.len()))));
  Ok(bytes)
}
pub(super) fn add_selective_wasi_to_linker_async(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  super::wasi_meter::add_metered_wasi_p2_to_linker_async(linker)?;
  #[cfg(feature = "wasi-http")]
  wasi_http::add_to_linker(linker)?;
  #[cfg(feature = "wasi-cloud")]
  wasi_cloud::add_to_linker(linker)?;
  Ok(())
}
def_struct! {
  pub(super) struct BuiltEngineComponents {
    pub(super) engine: Engine, pub(super) linker: Arc<Linker<WasmStoreState>>, pub(super) tick_epoch: Arc<AtomicU64>, pub(super) epoch_tick_interval: Option<Duration>,
    pub(super) compilation_cache: Option<Cache>,
  }
}
fn configure_compilation_cache(cfg: &mut Config, limits: &WasmResourceLimits) -> Result<Option<Cache>, WasmHostError> {
  bail_if!(!limits.enable_compilation_cache, Ok(None));
  let mut cache_cfg = CacheConfig::new();
  if let Some(ref dir) = limits.compilation_cache_dir {
    std::fs::create_dir_all(dir).map_err(|source| WasmHostError::Io { path: dir.clone(), source })?;
    cache_cfg.with_directory(dir);
    let cache = Cache::new(cache_cfg).map_err(|e| WasmHostError::Wasmtime(wasmtime::Error::msg(format!("failed to initialize wasmtime compilation cache at `{}`: {e}", dir.display()))))?;
    cfg.cache(Some(cache.clone()));
    return Ok(Some(cache));
  }
  Ok(Cache::new(cache_cfg).ok().inspect(|c| {
    cfg.cache(Some(c.clone()));
  }))
}
pub(super) fn build_engine_components(limits: &WasmResourceLimits) -> Result<BuiltEngineComponents, WasmHostError> {
  limits.validate()?;
  let mut cfg = Config::new();
  cfg
    .wasm_component_model(true)
    .consume_fuel(true)
    .epoch_interruption(true)
    .wasm_backtrace_details(wasmtime::WasmBacktraceDetails::Disable)
    .max_wasm_stack(limits.max_wasm_stack_bytes)
    .async_stack_size(limits.max_wasm_stack_bytes.saturating_add(1024 * 1024).max(2 * 1024 * 1024));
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
    cfg.memory_reservation(limits.max_memory_bytes.max(64 * 1024) as u64);
    cfg.allocation_strategy(InstanceAllocationStrategy::Pooling(p));
  }
  let engine = Engine::new(&cfg)?;
  let mut linker = Linker::<WasmStoreState>::new(&engine);
  add_selective_wasi_to_linker_async(&mut linker)?;
  add_host_to_linker(&mut linker)?;
  let tick_epoch = Arc::new(AtomicU64::new(0));
  let epoch_tick_interval = limits.epoch_tick_interval.map(|interval| register_epoch_ticker(&engine, Arc::clone(&tick_epoch), interval));
  Ok(BuiltEngineComponents { engine, linker: Arc::new(linker), tick_epoch, epoch_tick_interval, compilation_cache })
}
pub(super) fn instantiate_plugin_pre(linker: &Linker<WasmStoreState>, component: &WasmComponent) -> Result<PluginPre, wasmtime::Error> {
  if component.get_export_index(None, "cordis:plugin/guest@1.0.0").is_some() {
    let instance_pre =
      linker.instantiate_pre(component).map_err(|err| wasmtime::Error::msg(format!("ABI mismatch: cordis:plugin@1.0.0 component failed to link against 1.0.0 host imports: {err}")))?;
    return Ok(PluginPre::CordisPlugin(bindings::PluginPre::new(instance_pre)?));
  }
  #[cfg(feature = "wasi-http")]
  if let Some((iface, handle_idx)) = wasi_http::find_incoming_handler_export(component) {
    let instance_pre = linker.instantiate_pre(component).map_err(|err| wasmtime::Error::msg(format!("ABI mismatch: {iface} component failed to link against host imports: {err}")))?;
    return Ok(PluginPre::WasiHttpProxy(wasi_http::WasiHttpProxyPre::new(instance_pre, handle_idx)));
  }
  Err(wasmtime::Error::msg("ABI mismatch: component must export `cordis:plugin/guest@1.0.0` or `wasi:http/incoming-handler@0.2.x`"))
}
def_struct! {
  pub(super) struct LivePluginInstance {
    pub(super) store: Store<WasmStoreState>, pub(super) bindings: LiveBindings, pub(super) limits: Arc<WasmResourceLimits>, pub(super) tick_epoch: Arc<AtomicU64>, pub(super) invocations: u64,
    pub(super) last_used_at: Option<tokio::time::Instant>, pub(super) disposed: bool,
  }
}
impl LivePluginInstance {
  pub(super) fn should_recycle_on_checkin(&self) -> bool {
    let basic =
      self.limits.max_invocations_per_instance.is_some_and(|max| self.invocations >= max) || self.limits.max_idle_memory_bytes.is_some_and(|max| self.store.data().current_memory_bytes() > max);
    bail_if!(basic, true);
    #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
    {
      let heap_high_water = (self.limits.max_wasi_http_host_bytes / 2).max(1);
      bail_if!(self.store.data().host_heap_used_bytes() >= heap_high_water, true);
    }
    let live_wasi = self.store.data().live_wasi_handles();
    let high_water = (self.limits.max_wasi_resources / 2).max(1);
    #[cfg(all(feature = "wasi-http", feature = "wasi-cloud"))]
    if matches!(self.bindings, LiveBindings::WasiHttpProxy(_)) && self.store.data().live_wasi_cloud_handles() > 0 {
      return true;
    }
    live_wasi >= high_water
  }
  pub(super) fn is_idle_expired(&self, now: tokio::time::Instant) -> bool {
    self.limits.idle_ttl.is_some_and(|ttl| self.last_used_at.is_some_and(|t| now.saturating_duration_since(t) >= ttl))
  }
  #[inline]
  pub(super) fn arm_invocation(&mut self, fuel_budget: Option<u64>, hops: u8) -> wasmtime::Result<u64> {
    let fuel = fuel_budget.unwrap_or(u64::MAX);
    self.store.set_fuel(fuel)?;
    let next = self.limits.epoch_deadline.map_or(u64::MAX, |t| self.tick_epoch.load(Ordering::Acquire).saturating_add(t));
    self.store.set_epoch_deadline(1);
    let data = self.store.data_mut();
    data.deadline_tick = next;
    when!(hops != 0 => data.set_active_event_hops(hops));
    data.reset_host_call_budget(fuel_budget);
    Ok(fuel)
  }
  pub(super) async fn dispose(&mut self, plugin_name: &str, clear_abort_callback: bool, deadline: Option<(Duration, tokio::time::Instant)>) -> Result<(), WasmHostError> {
    bail_if!(self.disposed, Ok(()));
    self.disposed = true;
    self.store.data_mut().reset_transient_wasi_state();
    when!(clear_abort_callback => self.store.data_mut().ignore_abort = true);
    #[cfg(feature = "wasi-http")]
    bail_if!(!matches!(self.bindings, LiveBindings::CordisPlugin(_)), Ok(()));
    self.arm_invocation(self.limits.dispose_fuel, 0).map_err(|e| contextualize_wasmtime_error(plugin_name, WasmLifecycleStage::Dispose, None, &self.limits, e, None))?;
    let fiber_id = self.store.data().resources.fiber_id();
    #[allow(irrefutable_let_patterns)]
    let LiveBindings::CordisPlugin(plugin_bindings) = &self.bindings else {
      return Ok(());
    };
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
      Err(timeout) => Err(WasmHostError::CallTimedOut { timeout }.with_context(WasmErrorContext::new(plugin_name, WasmLifecycleStage::Dispose).with_trap(WasmTrapKind::CallTimedOut { timeout }))),
    }
  }
}
pub(super) fn configure_store(engine: &Engine, state: WasmStoreState, plugin: &str, limits: &WasmResourceLimits) -> Result<Store<WasmStoreState>, WasmHostError> {
  let mut store = Store::new(engine, state);
  store.limiter(|s| &mut s.limits);
  #[inline]
  fn check_pending_wasi_fuel(store: &wasmtime::StoreHookState<'_, WasmStoreState>) -> wasmtime::Result<()> {
    use wasmtime::AsContext;
    let data = store.data();
    let pending = data.pending_wasi_fuel.load(Ordering::Relaxed);
    if pending > 0
      && data.invocation_fuel_budget.is_some()
      && let Ok(remaining) = store.as_context().get_fuel()
      && remaining < pending
    {
      return Err(wasmtime::Error::from(wasmtime::Trap::OutOfFuel));
    }
    Ok(())
  }
  store.call_hook(|store, _hook| check_pending_wasi_fuel(&store));
  let hostcall_fuel_cap = limits.max_payload_bytes.saturating_add(2 * MAX_HOST_IDENT_BYTES).saturating_add(MAX_GUEST_ERROR_BYTES);
  store.set_hostcall_fuel(hostcall_fuel_cap);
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
    let data = s.data();
    bail_if!(!data.ignore_abort && data.aborted.as_ref().is_some_and(|a| a.load(Ordering::Acquire)), Ok(UpdateDeadline::Interrupt));
    let d = data.deadline_tick;
    bail_if!(d != u64::MAX && data.tick_epoch.load(Ordering::Acquire) >= d, Ok(UpdateDeadline::Interrupt));
    Ok(UpdateDeadline::Yield(1))
  });
  let next = limits.epoch_deadline.map_or(u64::MAX, |t| store.data().tick_epoch.load(Ordering::Acquire).saturating_add(t));
  store.data_mut().deadline_tick = next;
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
impl LazyEventDelivery {
  pub(super) fn new(capacity: usize, ctx: Context, observer: Option<WasmPluginObserver>, handle_slot: WasmPluginHandleSlot, delivery_stack: Option<ActivePluginStack>) -> Arc<Self> {
    Arc::new(Self {
      active_or_closed: AtomicBool::new(false),
      state: Mutex::new(LazyEventDeliveryState::Pending { capacity: capacity.max(1), channel: None, ctx, observer, handle_slot, delivery_stack, ready: false, requested: false }),
    })
  }
  fn spawn_locked(&self, g: &mut LazyEventDeliveryState) {
    let_or!(LazyEventDeliveryState::Pending { capacity, channel, ctx, observer, handle_slot, delivery_stack, .. } = std::mem::replace(g, LazyEventDeliveryState::Closed) => return);
    let (event_tx, mut event_rx) = channel.unwrap_or_else(|| mpsc::channel(capacity));
    let task = tokio::spawn(with_inherited_plugin_stack(delivery_stack, async move {
      let mut handle_cache: Option<WasmPluginHandle> = None;
      loop {
        let_or!(Some(env) = event_rx.recv().await => break);
        let dh = match handle_cache.as_ref() {
          Some(h) => h,
          None => {
            let_or!(Some(h) = handle_slot.get() => break);
            handle_cache.insert(h)
          }
        };
        when!(!dh.is_alive().await => break);
        let res = futures_util::FutureExt::catch_unwind(std::panic::AssertUnwindSafe(dh.call_event_with_hops(&env.topic, &env.payload, env.hops))).await;
        match res {
          Ok(Ok(())) => {}
          Ok(Err(err)) => {
            when!(!handle_delivery_err(dh.is_alive().await, &observer, &ctx, &err) => break);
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
  pub(super) fn mark_ready(&self) {
    bail_if!(self.active_or_closed.load(Ordering::Acquire));
    let mut g = lock(&self.state);
    let should_spawn = match &mut *g {
      LazyEventDeliveryState::Pending { ready, requested, .. } => {
        *ready = true;
        *requested
      }
      _ => false,
    };
    when!(should_spawn => self.spawn_locked(&mut g));
  }
  pub(super) fn ensure_started(&self) -> Result<mpsc::Sender<SharedWasmEvent>, String> {
    let mut g = lock(&self.state);
    match &mut *g {
      LazyEventDeliveryState::Pending { capacity, channel, ready, requested, .. } => {
        *requested = true;
        let tx = channel.get_or_insert_with(|| mpsc::channel(*capacity)).0.clone();
        when!(*ready => self.spawn_locked(&mut g));
        Ok(tx)
      }
      LazyEventDeliveryState::Started(_, tx) => Ok(tx.clone()),
      LazyEventDeliveryState::Closed => Err("plugin resource registry is closed".into()),
    }
  }
  pub(super) async fn shutdown(&self) {
    self.active_or_closed.store(true, Ordering::Release);
    let task = {
      let mut g = lock(&self.state);
      match std::mem::replace(&mut *g, LazyEventDeliveryState::Closed) {
        LazyEventDeliveryState::Started(handle, _) => Some(handle),
        LazyEventDeliveryState::Pending { .. } | LazyEventDeliveryState::Closed => None,
      }
    };
    if let Some(handle) = task {
      handle.abort();
      let _ = handle.await;
    }
  }
}
def_struct! {
  pub(super) struct ComponentSpec {
    pub(super) engine: Engine, pub(super) plugin_pre: Arc<PluginPre>, pub(super) plugin_name: Arc<str>, pub(super) inject: Inject, pub(super) limits: Arc<WasmResourceLimits>,
    pub(super) wasi_policy: WasmWasiPolicy, #[cfg(feature = "wasi-http")] pub(super) wasi_http: wasi_http::WasiHttpHostState,
    #[cfg(feature = "wasi-cloud")] pub(super) kv_store: Option<crate::stores::KvStore>, #[cfg(feature = "wasi-cloud")] pub(super) variables_store: Option<crate::stores::VariablesStore>, pub(super) fs_root: Option<Arc<str>>, pub(super) log_sink: Option<WasmLogSink>, pub(super) capabilities: Arc<WasmCapabilitySet>, pub(super) capability_source: CapabilitySource,
    pub(super) manifest_schema: Option<Arc<WasmConfigSchema>>, pub(super) observer: Option<WasmPluginObserver>, pub(super) tick_epoch: Arc<AtomicU64>,
    pub(super) ledger: Arc<Mutex<IntegrityLedger>>, pub(super) digest: Blake3Hash, pub(super) signer: Option<Blake3Hash>,
  }
}
def_struct! {
  pub(super) struct InstanceFactory {
    pub(super) spec: Arc<ComponentSpec>, pub(super) ctx: Context, pub(super) root_ctx: Context, pub(super) wire: Option<Arc<super::wire::Wire>>,
    pub(super) event_delivery: Arc<LazyEventDelivery>, pub(super) handle_slot: WasmPluginHandleSlot, pub(super) resources: Arc<PluginResourceRegistry>, pub(super) aborted: Arc<AtomicBool>,
    pub(super) config_bytes: Arc<[u8]>,
  }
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
impl InstanceFactory {
  fn store_instance_context(&self) -> super::store::StoreInstanceContext {
    super::store::StoreInstanceContext {
      ctx: self.ctx.clone(),
      root_ctx: self.root_ctx.clone(),
      wire: self.wire.clone(),
      event_delivery: Arc::clone(&self.event_delivery),
      handle_slot: Some(self.handle_slot.clone()),
      resources: Arc::clone(&self.resources),
      aborted: Some(Arc::clone(&self.aborted)),
    }
  }
  pub(super) async fn instantiate_and_apply(&self, is_reapply: bool) -> Result<LivePluginInstance, WasmHostError> {
    let spec = &self.spec;
    let inst = self.store_instance_context();
    let state = if !spec.wasi_policy.preopened_dirs.is_empty() {
      let spec = Arc::clone(spec);
      tokio::task::spawn_blocking(move || WasmStoreState::new(&spec, inst))
        .await
        .map_err(|e| WasmHostError::from(e).with_context(WasmErrorContext::new(&*self.spec.plugin_name, WasmLifecycleStage::Instantiate)))??
    } else {
      WasmStoreState::new(spec, inst)?
    };
    let mut store = configure_store(&spec.engine, state, &spec.plugin_name, &spec.limits)?;
    let init_started = spec.limits.max_call_duration.map(|_| Instant::now());
    let bindings = match run_with_timeout(spec.limits.max_call_duration, spec.plugin_pre.instantiate_async(&mut store)).await {
      Ok(Ok(bindings)) => bindings,
      Ok(Err(e)) => {
        let ex = store.data_mut().flush_stdio_and_take_stderr_excerpt();
        return Err(contextualize_wasmtime_error(&spec.plugin_name, WasmLifecycleStage::Instantiate, None, &spec.limits, e, ex));
      }
      Err(timeout) => {
        drop(store);
        return Err(WasmHostError::CallTimedOut { timeout }.with_context(WasmErrorContext::new(&*spec.plugin_name, WasmLifecycleStage::Instantiate).with_trap(WasmTrapKind::CallTimedOut { timeout })));
      }
    };
    store.data_mut().reset_host_call_budget(spec.limits.effective_init_fuel());
    match bindings {
      LiveBindings::CordisPlugin(ref plugin_bindings) => {
        store.data_mut().set_reapply(is_reapply);
        let apply_outcome = match (spec.limits.max_call_duration, init_started) {
          (Some(total), Some(started)) => {
            let remaining = total.saturating_sub(started.elapsed());
            if remaining.is_zero() {
              Err(total)
            } else {
              run_with_timeout(Some(remaining), with_active_plugin_fiber(self.resources.fiber_id(), plugin_bindings.cordis_plugin_guest().call_apply(&mut store, &self.config_bytes)))
                .await
                .map_err(|_| total)
            }
          }
          _ => run_with_timeout(None, with_active_plugin_fiber(self.resources.fiber_id(), plugin_bindings.cordis_plugin_guest().call_apply(&mut store, &self.config_bytes))).await,
        };
        match apply_outcome {
          Ok(Ok(Ok(()))) => {
            store.data_mut().set_reapply(false);
            store.data_mut().flush_stdio();
            store.data_mut().reset_transient_wasi_state();
            #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
            {
              let (heap_used, heap_high_water) = (store.data().host_heap_used_bytes(), (spec.limits.max_wasi_http_host_bytes / 2).max(1));
              if heap_used >= heap_high_water {
                return Err(
                  WasmHostError::GuestError(format!(
                    "plugin apply() retained {heap_used} bytes of host heap, reaching high-water mark ({heap_high_water} of {} max_wasi_http_host_bytes)",
                    spec.limits.max_wasi_http_host_bytes
                  ))
                  .with_context(WasmErrorContext::new(&*spec.plugin_name, WasmLifecycleStage::Init)),
                );
              }
            }
            #[cfg(feature = "wasi-cloud")]
            {
              let (live, high_water) = (store.data().live_wasi_cloud_handles(), (spec.limits.max_wasi_resources / 2).max(1));
              if live >= high_water {
                return Err(
                  WasmHostError::GuestError(format!(
                    "plugin apply() retained {live} live WASI Cloud handles, reaching high-water mark ({high_water} of {} max_wasi_resources)",
                    spec.limits.max_wasi_resources
                  ))
                  .with_context(WasmErrorContext::new(&*spec.plugin_name, WasmLifecycleStage::Init)),
                );
              }
            }
            {
              let (live, high_water) = (store.data().live_wasi_handles(), (spec.limits.max_wasi_resources / 2).max(1));
              if live >= high_water {
                return Err(
                  WasmHostError::GuestError(format!(
                    "plugin apply() retained {live} live WASI handles, reaching high-water mark ({high_water} of {} max_wasi_resources)",
                    spec.limits.max_wasi_resources
                  ))
                  .with_context(WasmErrorContext::new(&*spec.plugin_name, WasmLifecycleStage::Init)),
                );
              }
            }
          }
          Ok(Ok(Err(msg))) => {
            store.data_mut().flush_stdio();
            store.data_mut().reset_transient_wasi_state();
            return Err(WasmHostError::GuestError(truncate_guest_error(msg)).with_context(WasmErrorContext::new(&*spec.plugin_name, WasmLifecycleStage::Init)));
          }
          Ok(Err(e)) => {
            let ex = store.data_mut().flush_stdio_and_take_stderr_excerpt();
            store.data_mut().reset_transient_wasi_state();
            return Err(contextualize_wasmtime_error(&spec.plugin_name, WasmLifecycleStage::Init, None, &spec.limits, e, ex));
          }
          Err(timeout) => {
            drop(store);
            return Err(WasmHostError::CallTimedOut { timeout }.with_context(WasmErrorContext::new(&*spec.plugin_name, WasmLifecycleStage::Init).with_trap(WasmTrapKind::CallTimedOut { timeout })));
          }
        }
      }
      #[cfg(feature = "wasi-http")]
      LiveBindings::WasiHttpProxy(_) => {
        store.data_mut().flush_stdio();
        store.data_mut().reset_transient_wasi_state();
        let (live, high_water) = (store.data().live_wasi_handles(), (spec.limits.max_wasi_resources / 2).max(1));
        if live >= high_water {
          return Err(
            WasmHostError::GuestError(format!(
              "WASI HTTP proxy instantiation retained {live} live WASI handles, reaching high-water mark ({high_water} of {} max_wasi_resources)",
              spec.limits.max_wasi_resources
            ))
            .with_context(WasmErrorContext::new(&*spec.plugin_name, WasmLifecycleStage::Instantiate)),
          );
        }
      }
    }
    Ok(LivePluginInstance {
      store,
      bindings,
      limits: Arc::clone(&spec.limits),
      tick_epoch: Arc::clone(&spec.tick_epoch),
      invocations: 0,
      last_used_at: spec.limits.idle_ttl.map(|_| tokio::time::Instant::now()),
      disposed: false,
    })
  }
}
def_struct! {
  pub(super) struct PluginInstanceHost {
    pub(super) permits: Arc<tokio::sync::Semaphore>, pub(super) max_concurrent: usize, pub(super) idle: Mutex<std::collections::VecDeque<LivePluginInstance>>, pub(super) disposing: AtomicBool,
    pub(super) disposed: AtomicBool, pub(super) dispose_tx: watch::Sender<bool>, pub(super) resources: Arc<PluginResourceRegistry>, pub(super) factory: InstanceFactory,
    #[cfg(feature = "wasi-http")] pub(super) wasi_http_peak_tracked: std::sync::atomic::AtomicUsize,
  }
}
pub(super) fn handle_delivery_err(alive: bool, obs: &Option<WasmPluginObserver>, ctx: &Context, err: &WasmHostError) -> bool {
  bail_if!(!alive, false);
  when!(let Some(o) = obs => o.record_error(err));
  report_delivery_error(ctx, err);
  true
}
