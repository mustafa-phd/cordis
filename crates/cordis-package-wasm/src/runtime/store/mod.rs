mod limits;
mod policy;
#[cfg(feature = "wasi-cloud")]
use super::wasi_cloud;
#[cfg(feature = "wasi-http")]
use super::wasi_http;
use super::wire::Wire;
use super::{
  bindings,
  capability::{CapabilitySource, MAX_HOST_IDENT_BYTES},
  handle::{WasmPluginHandleSlot, WasmPluginObserver, active_plugin_fiber_depth, clear_active_reentrant_call, with_active_plugin_fiber},
  rpc::{PluginResourceRegistry, UNCACHED_SERVICE_EPOCH, WasmRpcCallerContext, WasmRpcOutput, WasmRpcService},
};
use crate::{
  abi::{WasmLogLevel, WasmLogSink},
  error::WasmHostError,
  manifest::WasmWasiPreopenMode,
};
use cordis_core::{
  lock::lock,
  {Context, Inject},
};
use cordis_integrity::fxhash::{FxHashMap, FxHashSet};
pub(super) use limits::{BoundedStdioStream, STDIO_WRITE_BUDGET, TrackingStoreLimits};
use limits::{DeniedMonotonicClock, DeniedWallClock};
#[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
pub(super) use limits::{HostHeapBudget, HostHeapReservation};
pub(super) use policy::{CompiledWasiPolicy, TransientKind, WasiDnsPolicy, WasiTransientResourceTracker};
#[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
use std::sync::atomic::AtomicUsize;
use std::{
  borrow::Cow,
  io,
  net::{IpAddr, SocketAddr},
  pin::Pin,
  sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering},
  sync::{Arc, Mutex},
  task::{Context as TaskContext, Poll},
  time::Duration,
};
use tokio::io::AsyncWrite;
use wasmtime::{
  component::{Linker, WasmList, WasmStr},
  {ResourceLimiter, StoreContextMut, StoreLimits, Trap},
};
use wasmtime_wasi::{
  FsPerms,
  cli::{IsTerminal, StdoutStream},
  clocks::{HostMonotonicClock, HostWallClock},
  p2::OutputStream,
  p2::pipe::{AsyncWriteStream, SinkOutputStream},
  sockets::SocketAddrUse,
};
struct WasiScopeBuilt {
  wasi_ctx: Box<wasmtime_wasi::WasiCtx>,
  wasi_dns_policy: Arc<WasiDnsPolicy>,
  has_bind_addrs: bool,
  allow_outbound_tcp: bool,
  allow_outbound_udp: bool,
  allow_monotonic_clock: bool,
  allow_random: bool,
  stdout_stream: BoundedStdioStream,
  stderr_stream: BoundedStdioStream,
}

fn build_wasi_scope(
  compiled: &CompiledWasiPolicy, limits: &crate::limits::WasmResourceLimits, capabilities: &crate::runtime::WasmCapabilitySet, capability_source: CapabilitySource, plugin_name: &str,
  wasi_overrides: Option<super::handle::WasiCommandInput>, shared_stdio: Option<(BoundedStdioStream, BoundedStdioStream)>,
) -> Result<WasiScopeBuilt, WasmHostError> {
  let wp = &compiled.policy;
  let (max_buf, max_line) = (compiled.max_stdio_buffer_bytes, compiled.max_stdio_line_bytes);
  let mut wb = wasmtime_wasi::WasiCtxBuilder::new();
  let (stdout_stream, stderr_stream) = if let Some((out, err)) = shared_stdio {
    if compiled.allow_stdout {
      wb.stdout(out.clone());
    }
    if compiled.allow_stderr {
      wb.stderr(err.clone());
    }
    (out, err)
  } else {
    let mut make_stdio = |allow: bool, attach: fn(&mut wasmtime_wasi::WasiCtxBuilder, BoundedStdioStream) -> &mut wasmtime_wasi::WasiCtxBuilder| {
      if !allow {
        return BoundedStdioStream::disabled();
      }
      let s = BoundedStdioStream::new(max_line, max_buf);
      attach(&mut wb, s.clone());
      s
    };
    (make_stdio(compiled.allow_stdout, |b, s| b.stdout(s)), make_stdio(compiled.allow_stderr, |b, s| b.stderr(s)))
  };
  let (ov_stdin, ov_args, ov_env) = match wasi_overrides {
    Some(o) => (o.stdin, o.args, o.env),
    None => (None, None, None),
  };
  if let Some(stdin_bytes) = ov_stdin {
    wb.stdin(wasmtime_wasi::p2::pipe::MemoryInputPipe::new(stdin_bytes));
  }
  let effective_args = ov_args.as_deref().unwrap_or(&wp.args);
  if !effective_args.is_empty() {
    wb.args(effective_args);
  }
  let mut merged_env;
  let effective_env = if let Some(ov_env) = ov_env {
    merged_env = wp.env.clone();
    merged_env.extend(ov_env);
    &merged_env
  } else {
    &wp.env
  };
  if !effective_env.is_empty() {
    let allowed_env = capabilities.allowed_env();
    for k in effective_env.keys() {
      if !allowed_env.contains(k.as_str()) {
        return Err(WasmHostError::CapabilityDenied(crate::runtime::capability::format_capability_denial_with_source(Some(plugin_name), "env key", k, "allowed_env", capability_source)));
      }
    }
    let env: Vec<(&str, &str)> = effective_env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    wb.envs(&env);
  }
  if !wp.allow_wall_clock {
    wb.wall_clock(DeniedWallClock);
  }
  if !wp.allow_monotonic_clock {
    wb.monotonic_clock(DeniedMonotonicClock);
  }
  wb.max_random_size(limits.max_payload_bytes as u64);
  if !wp.allow_random {
    wb.secure_random(wasmtime_wasi::random::Deterministic::new(vec![0u8; 32])).insecure_random(wasmtime_wasi::random::Deterministic::new(vec![0u8; 32])).insecure_random_seed(0);
  } else if let Some(seed) = wp.deterministic_random_seed {
    let mut sec_in = [0u8; 16];
    sec_in[..8].copy_from_slice(b"wasi-sec");
    sec_in[8..].copy_from_slice(&seed.to_le_bytes());
    let sec_hash = cordis_integrity::blake3_hash(&sec_in);
    let mut insec_in = [0u8; 16];
    insec_in[..8].copy_from_slice(b"wasi-ins");
    insec_in[8..].copy_from_slice(&seed.to_le_bytes());
    let insec_hash = cordis_integrity::blake3_hash(&insec_in);
    let seed_128 = u128::from_le_bytes(insec_hash.as_bytes()[..16].try_into().unwrap_or([0u8; 16]));
    wb.secure_random(wasmtime_wasi::random::Deterministic::new(sec_hash.as_bytes().to_vec()))
      .insecure_random(wasmtime_wasi::random::Deterministic::new(insec_hash.as_bytes().to_vec()))
      .insecure_random_seed(seed_128);
  }
  for mount in &wp.preopened_dirs {
    let pinned_dir = crate::safe_open::open_dir_nofollow(std::path::Path::new(&mount.host_path))
      .map_err(|e| WasmHostError::CapabilityDenied(format!("failed to open WASI preopened host directory {:?}: {e}", mount.host_path)))?;
    let perms = match mount.mode {
      WasmWasiPreopenMode::ReadOnly => FsPerms::ReadOnly,
      WasmWasiPreopenMode::ReadWrite => FsPerms::ReadWrite,
    };
    #[cfg(target_os = "linux")]
    let preopen_path = std::path::PathBuf::from(format!("/proc/self/fd/{}", std::os::fd::AsRawFd::as_raw_fd(&pinned_dir)));
    #[cfg(not(target_os = "linux"))]
    let preopen_path = std::path::Path::new(&mount.host_path);
    wb.preopened_dir(&preopen_path, &mount.guest_path, perms)
      .map_err(|e| WasmHostError::CapabilityDenied(format!("failed to configure WASI preopened directory {:?} -> {:?}: {e}", mount.host_path, mount.guest_path)))?;
    drop(pinned_dir);
  }
  wb.allow_tcp(wp.allow_tcp).allow_udp(wp.allow_udp).allow_ip_name_lookup(wp.allow_ip_name_lookup);
  let (has_bind_addrs, allow_outbound_tcp, allow_outbound_udp) = if let Some(sp) = &compiled.socket_policy {
    let sp_check = Arc::clone(sp);
    wb.socket_addr_check(move |addr, reason| Box::pin(std::future::ready(sp_check.check(addr, reason))));
    (sp.has_bind_addrs, sp.allow_outbound_tcp, sp.allow_outbound_udp)
  } else {
    wb.socket_addr_check(|_, _| Box::pin(std::future::ready(false)));
    (false, false, false)
  };
  Ok(WasiScopeBuilt {
    wasi_ctx: Box::new(wb.build()),
    wasi_dns_policy: Arc::clone(&compiled.dns_policy),
    has_bind_addrs,
    allow_outbound_tcp,
    allow_outbound_udp,
    allow_monotonic_clock: wp.allow_monotonic_clock,
    allow_random: wp.allow_random,
    stdout_stream,
    stderr_stream,
  })
}

pub(super) struct DepCapabilityScope {
  wasi_ctx: Box<wasmtime_wasi::WasiCtx>,
  wasi_dns_policy: Arc<WasiDnsPolicy>,
  has_bind_addrs: bool,
  allow_outbound_tcp: bool,
  allow_outbound_udp: bool,
  allow_monotonic_clock: bool,
  allow_random: bool,
  inject: Inject,
  caller_context: Arc<WasmRpcCallerContext>,
  service_cache: FxHashMap<String, Arc<WasmRpcService>>,
  service_cache_epoch: (u64, u64),
}

pub(super) enum DepScopeToken {
  Noop,
  Entered { slot: usize, prev_slot: Option<usize> },
  SwappedFromStack { stack_idx: usize, prev_slot: Option<usize>, orig_owner: Option<usize> },
}

pub struct WasmStoreState {
  pub(super) limits: TrackingStoreLimits,
  wasi_ctx: Box<wasmtime_wasi::WasiCtx>,
  pub(super) wasi_table: wasmtime_wasi::ResourceTable,
  pub(super) wasi_dns_policy: Arc<WasiDnsPolicy>,
  pub(super) has_bind_addrs: bool,
  pub(super) allow_outbound_tcp: bool,
  pub(super) allow_outbound_udp: bool,
  pub(super) allow_monotonic_clock: bool,
  pub(super) allow_random: bool,
  pub(super) confined_clock_pollable_parents: [Option<u32>; 2],
  pub(super) wasi_transient_resources: WasiTransientResourceTracker,
  pub(super) dep_instances: Vec<wasmtime::component::Instance>,
  dep_scopes: Vec<Option<DepCapabilityScope>>,
  saved_dep_scopes: Vec<(Option<usize>, DepCapabilityScope)>,
  active_dep_slot: Option<usize>,
  #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
  pub(super) host_heap_budget: HostHeapBudget,
  #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
  lowering_reservations: Vec<HostHeapReservation>,
  #[cfg(feature = "wasi-http")]
  pub(super) wasi_http: wasi_http::WasiHttpHostState,
  #[cfg(feature = "wasi-http")]
  pub(super) wasi_http_tasks: wasi_http::WasiHttpTaskTracker,
  #[cfg(feature = "wasi-cloud")]
  pub(super) wasi_cloud_resources: wasi_cloud::WasiCloudResourceTracker,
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
  #[cfg(feature = "wasi-cloud")]
  pub(super) guest_spans_emitted: u32,
  #[cfg(feature = "wasi-cloud")]
  pub(super) guest_metrics_emitted: u32,
  #[cfg(feature = "wasi-cloud")]
  pub(super) guest_logs_emitted: u32,
  #[cfg(feature = "wasi-cloud")]
  pub(super) max_guest_spans_per_invocation: u32,
  #[cfg(feature = "wasi-cloud")]
  pub(super) max_guest_metrics_per_invocation: u32,
  #[cfg(feature = "wasi-cloud")]
  pub(super) max_guest_logs_per_invocation: u32,
  #[cfg(feature = "wasi-cloud")]
  pub(super) max_span_attributes: usize,
  #[cfg(feature = "wasi-cloud")]
  pub(super) max_span_events: usize,
  #[cfg(feature = "wasi-cloud")]
  pub(super) max_metric_data_points: usize,
  #[cfg(feature = "wasi-cloud")]
  pub(super) max_span_string_bytes: usize,
  stdout_stream: BoundedStdioStream,
  stderr_stream: BoundedStdioStream,
  pub(super) stdio_enabled: bool,
  pub(super) max_stdio_line_bytes: usize,
  pub(super) max_stdio_buffer_bytes: usize,
  pub(super) max_payload_bytes: usize,
  pub(super) max_host_calls: Option<u32>,
  pub(super) host_call_fuel_cost: u64,
  pub(super) log_sink: Option<WasmLogSink>,
  pub(super) ctx: Context,
  pub(super) root_ctx: Context,
  pub(super) wire: Option<Arc<Wire>>,
  pub(super) inject: Inject,
  pub(super) caller_context: Arc<WasmRpcCallerContext>,
  pub(super) event_delivery: Arc<super::engine::LazyEventDelivery>,
  pub(super) observer: Option<WasmPluginObserver>,
  pub(super) slot_id: u64,
  pub(super) resources: Arc<PluginResourceRegistry>,
  service_cache: FxHashMap<String, Arc<WasmRpcService>>,
  service_cache_epoch: (u64, u64),
  host_calls_used: Arc<AtomicU32>,
  pub(super) pending_wasi_fuel: AtomicU64,
  pub(super) invocation_fuel_budget: Option<u64>,
  pub(super) tick_epoch: Arc<AtomicU64>,
  pub(super) deadline_tick: u64,
  pub(super) aborted: Option<Arc<AtomicBool>>,
  pub(super) ignore_abort: bool,
}
impl wasmtime_wasi::WasiView for WasmStoreState {
  fn ctx(&mut self) -> wasmtime_wasi::WasiCtxView<'_> {
    wasmtime_wasi::WasiCtxView { ctx: &mut self.wasi_ctx, table: &mut self.wasi_table }
  }
}
impl Drop for WasmStoreState {
  fn drop(&mut self) {
    self.flush_stdio()
  }
}
pub(super) struct StoreInstanceContext {
  pub(super) ctx: Context,
  pub(super) root_ctx: Context,
  pub(super) wire: Option<Arc<Wire>>,
  pub(super) event_delivery: Arc<super::engine::LazyEventDelivery>,
  pub(super) handle_slot: Option<WasmPluginHandleSlot>,
  pub(super) resources: Arc<PluginResourceRegistry>,
  pub(super) aborted: Option<Arc<AtomicBool>>,
  pub(super) wasi_overrides: Option<super::handle::WasiCommandInput>,
}
impl WasmStoreState {
  pub(super) fn current_memory_bytes(&self) -> usize {
    self.limits.current_memory_bytes
  }
  pub(super) fn new(spec: &super::engine::ComponentSpec, inst: StoreInstanceContext) -> Result<Self, WasmHostError> {
    let (compiled, limits, slot_id) = (&spec.wasi_policy, &spec.limits, inst.resources.alloc_slot_id());
    let (max_buf, max_line, stdio_enabled) = (compiled.max_stdio_buffer_bytes, compiled.max_stdio_line_bytes, compiled.stdio_enabled);
    let root_wasi = build_wasi_scope(compiled, limits, &spec.capabilities, spec.capability_source, &spec.plugin_name, inst.wasi_overrides, None)?;
    let mut wasi_table = wasmtime_wasi::ResourceTable::new();
    wasi_table.set_max_capacity(limits.max_wasi_resources.max(1));
    let call_flags = Arc::new(AtomicU16::new(0));
    let caller_context = Arc::new(WasmRpcCallerContext {
      owner_id: Some(inst.ctx.fiber().id()),
      plugin_name: Some(Arc::clone(&spec.plugin_name)),
      ctx: Some(inst.ctx.clone()),
      plugin_handle: inst.handle_slot.clone(),
      capability_source: spec.capability_source,
      fs_root: spec.fs_root.clone(),
      capabilities: Some(Arc::clone(&spec.capabilities)),
      limits: Arc::clone(&spec.limits),
      trusted: spec.signer.is_some(),
      call_flags: Arc::clone(&call_flags),
    });
    let service_cache_epoch = (inst.resources.service_epoch(), inst.wire.as_ref().map_or(0, |w| w.service_epoch()));
    let dep_indices = spec.plugin_pre.composed_dep_indices();
    let mut dep_scopes = Vec::with_capacity(dep_indices.len());
    for &dep_idx in dep_indices {
      let dep_spec = spec.dep_specs.get(dep_idx).ok_or_else(|| WasmHostError::InvalidArtifact { message: format!("composed dependency slot index {dep_idx} out of bounds") })?;
      let dep_wasi = build_wasi_scope(
        &dep_spec.wasi_policy,
        limits,
        &dep_spec.capabilities,
        CapabilitySource::Loader,
        &dep_spec.name,
        None,
        Some((root_wasi.stdout_stream.clone(), root_wasi.stderr_stream.clone())),
      )?;
      let dep_caller_context = Arc::new(WasmRpcCallerContext {
        owner_id: Some(inst.ctx.fiber().id()),
        plugin_name: Some(Arc::clone(&dep_spec.name)),
        ctx: Some(inst.ctx.clone()),
        plugin_handle: inst.handle_slot.clone(),
        capability_source: CapabilitySource::Loader,
        fs_root: dep_spec.fs_root.clone(),
        capabilities: Some(Arc::clone(&dep_spec.capabilities)),
        limits: Arc::clone(&spec.limits),
        trusted: dep_spec.trusted,
        call_flags: Arc::clone(&call_flags),
      });
      dep_scopes.push(Some(DepCapabilityScope {
        wasi_ctx: dep_wasi.wasi_ctx,
        wasi_dns_policy: dep_wasi.wasi_dns_policy,
        has_bind_addrs: dep_wasi.has_bind_addrs,
        allow_outbound_tcp: dep_wasi.allow_outbound_tcp,
        allow_outbound_udp: dep_wasi.allow_outbound_udp,
        allow_monotonic_clock: dep_wasi.allow_monotonic_clock,
        allow_random: dep_wasi.allow_random,
        inject: dep_spec.inject.clone(),
        caller_context: dep_caller_context,
        service_cache: FxHashMap::default(),
        service_cache_epoch,
      }));
    }
    #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
    let host_heap_budget = HostHeapBudget::new(limits.max_wasi_http_host_bytes);
    Ok(Self {
      limits: TrackingStoreLimits::new(limits.build_store_limits()),
      wasi_ctx: root_wasi.wasi_ctx,
      wasi_table,
      wasi_dns_policy: root_wasi.wasi_dns_policy,
      has_bind_addrs: root_wasi.has_bind_addrs,
      allow_outbound_tcp: root_wasi.allow_outbound_tcp,
      allow_outbound_udp: root_wasi.allow_outbound_udp,
      allow_monotonic_clock: root_wasi.allow_monotonic_clock,
      allow_random: root_wasi.allow_random,
      confined_clock_pollable_parents: [None, None],
      wasi_transient_resources: WasiTransientResourceTracker::default(),
      dep_instances: Vec::new(),
      dep_scopes,
      saved_dep_scopes: Vec::new(),
      active_dep_slot: None,
      #[cfg(feature = "wasi-http")]
      wasi_http: spec.wasi_http.clone(),
      #[cfg(feature = "wasi-http")]
      wasi_http_tasks: wasi_http::WasiHttpTaskTracker::new(host_heap_budget.clone(), limits.max_wasi_http_resources.clamp(1, limits.max_wasi_resources.max(1))),
      #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
      host_heap_budget,
      #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
      lowering_reservations: Vec::new(),
      #[cfg(feature = "wasi-cloud")]
      wasi_cloud_resources: wasi_cloud::WasiCloudResourceTracker::default(),
      #[cfg(feature = "wasi-cloud")]
      kv_store: spec.kv_store.clone(),
      #[cfg(feature = "wasi-cloud")]
      variables_store: spec.variables_store.clone(),
      #[cfg(feature = "wasi-cloud")]
      blob_store: spec.blob_store.clone(),
      #[cfg(feature = "wasi-messaging")]
      messaging_broker: spec.messaging_broker.clone(),
      #[cfg(feature = "wasi-cloud")]
      sql_store: spec.sql_store.clone(),
      #[cfg(feature = "wasi-cloud")]
      secrets_store: spec.secrets_store.clone(),
      #[cfg(feature = "wasi-cloud")]
      guest_spans_emitted: 0,
      #[cfg(feature = "wasi-cloud")]
      guest_metrics_emitted: 0,
      #[cfg(feature = "wasi-cloud")]
      guest_logs_emitted: 0,
      #[cfg(feature = "wasi-cloud")]
      max_guest_spans_per_invocation: limits.max_guest_spans_per_invocation,
      #[cfg(feature = "wasi-cloud")]
      max_guest_metrics_per_invocation: limits.max_guest_metrics_per_invocation,
      #[cfg(feature = "wasi-cloud")]
      max_guest_logs_per_invocation: limits.max_guest_logs_per_invocation,
      #[cfg(feature = "wasi-cloud")]
      max_span_attributes: limits.max_span_attributes,
      #[cfg(feature = "wasi-cloud")]
      max_span_events: limits.max_span_events,
      #[cfg(feature = "wasi-cloud")]
      max_metric_data_points: limits.max_metric_data_points,
      #[cfg(feature = "wasi-cloud")]
      max_span_string_bytes: limits.max_span_string_bytes,
      stdout_stream: root_wasi.stdout_stream,
      stderr_stream: root_wasi.stderr_stream,
      stdio_enabled,
      max_stdio_line_bytes: max_line,
      max_stdio_buffer_bytes: max_buf,
      max_payload_bytes: limits.max_payload_bytes,
      max_host_calls: limits.max_host_calls,
      host_call_fuel_cost: limits.host_call_fuel_cost.unwrap_or(0),
      log_sink: spec.log_sink.clone(),
      ctx: inst.ctx,
      root_ctx: inst.root_ctx,
      wire: inst.wire,
      inject: spec.inject.clone(),
      caller_context,
      event_delivery: inst.event_delivery,
      observer: spec.observer.clone(),
      slot_id,
      service_cache_epoch,
      service_cache: FxHashMap::default(),
      resources: inst.resources,
      host_calls_used: Arc::new(AtomicU32::new(0)),
      pending_wasi_fuel: AtomicU64::new(0),
      invocation_fuel_budget: limits.effective_init_fuel(),
      tick_epoch: Arc::clone(&spec.tick_epoch),
      deadline_tick: u64::MAX,
      aborted: inst.aborted,
      ignore_abort: false,
    })
  }
  fn swap_active_scope(&mut self, scope: &mut DepCapabilityScope) {
    std::mem::swap(&mut self.wasi_ctx, &mut scope.wasi_ctx);
    std::mem::swap(&mut self.wasi_dns_policy, &mut scope.wasi_dns_policy);
    std::mem::swap(&mut self.has_bind_addrs, &mut scope.has_bind_addrs);
    std::mem::swap(&mut self.allow_outbound_tcp, &mut scope.allow_outbound_tcp);
    std::mem::swap(&mut self.allow_outbound_udp, &mut scope.allow_outbound_udp);
    std::mem::swap(&mut self.allow_monotonic_clock, &mut scope.allow_monotonic_clock);
    std::mem::swap(&mut self.allow_random, &mut scope.allow_random);
    std::mem::swap(&mut self.inject, &mut scope.inject);
    std::mem::swap(&mut self.caller_context, &mut scope.caller_context);
    std::mem::swap(&mut self.service_cache, &mut scope.service_cache);
    std::mem::swap(&mut self.service_cache_epoch, &mut scope.service_cache_epoch);
  }
  pub(super) fn enter_dep_scope(&mut self, slot: usize) -> wasmtime::Result<DepScopeToken> {
    let prev_slot = self.active_dep_slot;
    if prev_slot == Some(slot) {
      return Ok(DepScopeToken::Noop);
    }
    let Some(mut next_scope) = self.dep_scopes.get_mut(slot).and_then(Option::take) else {
      return Err(wasmtime::Error::msg(format!("composed dependency capability scope for slot {slot} is unavailable or re-entrant")));
    };
    self.swap_active_scope(&mut next_scope);
    self.saved_dep_scopes.push((prev_slot, next_scope));
    self.active_dep_slot = Some(slot);
    #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
    self.push_lowering_scope();
    Ok(DepScopeToken::Entered { slot, prev_slot })
  }
  pub(super) fn enter_dep_scope_for_drop(&mut self, slot: usize) -> wasmtime::Result<DepScopeToken> {
    let prev_slot = self.active_dep_slot;
    if prev_slot == Some(slot) {
      return Ok(DepScopeToken::Noop);
    }
    if let Some(mut next_scope) = self.dep_scopes.get_mut(slot).and_then(Option::take) {
      self.swap_active_scope(&mut next_scope);
      self.saved_dep_scopes.push((prev_slot, next_scope));
      self.active_dep_slot = Some(slot);
      #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
      self.push_lowering_scope();
      return Ok(DepScopeToken::Entered { slot, prev_slot });
    }
    if let Some(stack_idx) = self.saved_dep_scopes.iter().rposition(|(owner, _)| *owner == Some(slot)) {
      let mut temp = self.saved_dep_scopes.swap_remove(stack_idx);
      let orig_owner = temp.0;
      self.swap_active_scope(&mut temp.1);
      temp.0 = prev_slot;
      if stack_idx == self.saved_dep_scopes.len() {
        self.saved_dep_scopes.push(temp);
      } else {
        self.saved_dep_scopes.push(temp);
        let last = self.saved_dep_scopes.len() - 1;
        self.saved_dep_scopes.swap(stack_idx, last);
      }
      self.active_dep_slot = Some(slot);
      #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
      self.push_lowering_scope();
      return Ok(DepScopeToken::SwappedFromStack { stack_idx, prev_slot, orig_owner });
    }
    Err(wasmtime::Error::msg(format!("composed dependency capability scope for slot {slot} is unavailable")))
  }
  pub(super) fn exit_dep_scope(&mut self, token: DepScopeToken) {
    match token {
      DepScopeToken::Noop => {}
      DepScopeToken::Entered { slot, prev_slot } => {
        #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
        self.pop_lowering_scope();
        if let Some((_, mut saved)) = self.saved_dep_scopes.pop() {
          self.swap_active_scope(&mut saved);
          self.active_dep_slot = prev_slot;
          if let Some(slot_entry) = self.dep_scopes.get_mut(slot) {
            *slot_entry = Some(saved);
          }
        }
      }
      DepScopeToken::SwappedFromStack { stack_idx, prev_slot, orig_owner } => {
        #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
        self.pop_lowering_scope();
        if stack_idx < self.saved_dep_scopes.len() {
          let mut temp = self.saved_dep_scopes.swap_remove(stack_idx);
          self.swap_active_scope(&mut temp.1);
          temp.0 = orig_owner;
          if stack_idx == self.saved_dep_scopes.len() {
            self.saved_dep_scopes.push(temp);
          } else {
            self.saved_dep_scopes.push(temp);
            let last = self.saved_dep_scopes.len() - 1;
            self.saved_dep_scopes.swap(stack_idx, last);
          }
          self.active_dep_slot = prev_slot;
        }
      }
    }
  }
  pub fn plugin_name(&self) -> &str {
    self.caller_context.plugin_name().unwrap_or("")
  }
  pub fn caller_context(&self) -> &WasmRpcCallerContext {
    &self.caller_context
  }
  pub(super) fn set_active_event_hops(&self, h: u8) {
    self.caller_context.set_active_event_hops(h)
  }
  pub(super) fn set_reapply(&self, reapply: bool) {
    self.caller_context.set_reapply(reapply)
  }
  pub(super) fn reset_host_call_budget(&mut self, fuel_budget: Option<u64>) {
    self.host_calls_used.store(0, Ordering::Relaxed);
    self.pending_wasi_fuel.store(0, Ordering::Relaxed);
    self.invocation_fuel_budget = fuel_budget;
    #[cfg(feature = "wasi-cloud")]
    {
      self.guest_spans_emitted = 0;
      self.guest_metrics_emitted = 0;
      self.guest_logs_emitted = 0;
    }
  }
  #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
  #[inline]
  pub(super) fn host_heap_used_bytes(&self) -> usize {
    self.host_heap_budget.used()
  }
  #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
  #[inline]
  fn push_lowering_scope(&mut self) {
    if self.lowering_reservations.is_empty() {
      self.lowering_reservations.push(self.host_heap_budget.empty_reservation());
    }
    self.lowering_reservations.push(self.host_heap_budget.empty_reservation());
  }
  #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
  #[inline]
  fn pop_lowering_scope(&mut self) {
    if self.lowering_reservations.len() > 1 {
      self.lowering_reservations.pop();
    }
  }
  #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
  #[inline]
  fn clear_top_lowering_reservation(&mut self) {
    if let Some(top) = self.lowering_reservations.last_mut() {
      top.release_all();
    }
  }
  #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
  #[inline]
  pub(super) fn retain_lowering_reservation(&mut self, reservation: HostHeapReservation) {
    if reservation.bytes() == 0 {
      return;
    }
    if let Some(top) = self.lowering_reservations.last_mut() {
      top.absorb(reservation);
    } else {
      self.lowering_reservations.push(reservation);
    }
  }
  #[cfg(feature = "wasi-http")]
  #[inline]
  fn reset_wasi_http_state(&mut self) {
    if self.wasi_http_tasks.is_active() {
      self.wasi_http_tasks.reset(&mut self.wasi_table);
    }
  }
  #[cfg(feature = "wasi-cloud")]
  #[inline]
  pub(super) fn live_wasi_cloud_handles(&self) -> usize {
    self.wasi_cloud_resources.live_handles()
  }
  #[inline]
  pub(super) fn live_wasi_handles(&self) -> usize {
    let cached_parents = self.confined_clock_pollable_parents.iter().filter(|p| p.is_some()).count();
    self.wasi_table.len().saturating_sub(cached_parents)
  }
  pub fn ctx(&self) -> &Context {
    &self.ctx
  }
  pub fn inject(&self) -> &Inject {
    &self.inject
  }
  pub(super) fn flush_stdio(&self) {
    let _ = self.flush_stdio_inner(false);
  }
  pub(super) fn flush_stdio_and_take_stderr_excerpt(&self) -> Option<String> {
    self.flush_stdio_inner(true)
  }
  #[inline]
  pub(super) fn check_payload_size(&self, len: usize) -> Result<(), String> {
    (len <= self.max_payload_bytes).then_some(()).ok_or_else(|| format!("payload size {len} exceeds maximum allowed {} bytes", self.max_payload_bytes))
  }
  #[inline]
  fn check_ident_len(&self, kind: &str, value: &str) -> Result<(), String> {
    let max = MAX_HOST_IDENT_BYTES.min(self.max_payload_bytes);
    (value.len() <= max).then_some(()).ok_or_else(|| format!("{kind} length {} exceeds maximum allowed {max} bytes", value.len()))
  }
  fn cached_wire_ref(&mut self) -> Option<&Wire> {
    if self.wire.is_none() {
      self.wire = Wire::for_context(&self.root_ctx).ok();
    }
    self.wire.as_deref()
  }
  fn warn_sink(&self, msg: &str) {
    if let Some(sink) = &self.log_sink {
      sink(self.plugin_name(), WasmLogLevel::Warn, msg);
    }
  }
  fn validate_host_subscribe(&self, topic: &str) -> Result<(), String> {
    self.check_ident_len("event topic", topic)?;
    self.caller_context.check_event_capability(topic)
  }
  fn check_service_capability(&self, service: &str) -> Result<(), String> {
    let field = match self.caller_context.capability_source() {
      CapabilitySource::Manifest => "inject",
      CapabilitySource::Loader => "allowed_inject",
    };
    self.caller_context.check_set("service", service, field, |c| &c.allowed_inject)?;
    if !self.inject.contains(service) {
      return Err(self.caller_context.deny("service", service, "inject"));
    }
    Ok(())
  }
  #[inline]
  fn lookup_cached_service(&self, service: &str) -> Option<&Arc<WasmRpcService>> {
    self.service_cache.get(service)
  }
  fn host_subscribe_validated(&self, topic: String) -> Result<(), String> {
    let tx = self.event_delivery.ensure_started()?;
    self.resources.subscribe(self.slot_id, &self.root_ctx, topic, tx, self.observer.clone())
  }
  fn validate_host_emit(&self, topic: &str, payload_len: usize) -> Result<u8, String> {
    self
      .check_ident_len("event topic", topic)
      .and_then(|()| self.caller_context.check_event_capability(topic))
      .and_then(|()| self.check_payload_size(payload_len))
      .and_then(|()| self.caller_context.next_event_hops(topic))
      .inspect_err(|err| self.warn_sink(err))
  }
  fn validate_host_provide(&self, service: &str) -> Result<(), String> {
    self.check_ident_len("service name", service)?;
    if service.trim().is_empty() {
      return Err("service name cannot be empty".into());
    }
    self.caller_context.check_provide_capability(service)?;
    if self.caller_context.plugin_handle().is_none() {
      return Err("cannot provide a service outside a running plugin fiber".into());
    }
    Ok(())
  }
  fn validate_host_call(&self, service: &str, method: &str, payload_len: usize) -> Result<(), String> {
    self.check_ident_len("service name", service)?;
    self.check_ident_len("rpc method name", method)?;
    self.check_service_capability(service)?;
    self.check_payload_size(payload_len)
  }
  #[inline]
  pub(super) fn charge_wasi_host_call(&self, import_name: &str) -> wasmtime::Result<()> {
    if let Some(limit) = self.max_host_calls
      && self.host_calls_used.fetch_add(1, Ordering::Relaxed) >= limit
    {
      return Err(wasmtime::Error::msg(format!("WASM host call limit exceeded ({limit}) in {import_name}")));
    }
    if self.host_call_fuel_cost > 0 {
      let prev = self.pending_wasi_fuel.fetch_add(self.host_call_fuel_cost, Ordering::Relaxed);
      if self.invocation_fuel_budget.is_some_and(|b| prev.saturating_add(self.host_call_fuel_cost) > b) {
        return Err(wasmtime::Error::from(Trap::OutOfFuel));
      }
    }
    Ok(())
  }
  pub(super) fn reset_transient_wasi_state(&mut self) {
    #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
    {
      self.lowering_reservations.clear();
    }
    let active = self.wasi_transient_resources.is_active();
    if active {
      self.wasi_transient_resources.reset_pollables(&mut self.wasi_table);
    }
    #[cfg(feature = "wasi-http")]
    self.reset_wasi_http_state();
    if active {
      self.wasi_transient_resources.reset_remaining(&mut self.wasi_table);
    }
  }
  fn emit_stdio_lines(sink: &WasmLogSink, plugin: &str, level: WasmLogLevel, bytes: &[u8], max_line: usize) {
    if bytes.is_empty() || max_line == 0 {
      return;
    }
    let mut start = 0usize;
    while start < bytes.len() {
      let (end, next) = bytes[start..].iter().position(|&b| b == b'\n').map_or((bytes.len(), bytes.len()), |r| (start + r, start + r + 1));
      let lossy = String::from_utf8_lossy(bytes[start..end].strip_suffix(b"\r").unwrap_or(&bytes[start..end]));
      sink(plugin, level, &lossy[..lossy.floor_char_boundary(max_line)]);
      start = next;
    }
  }
  pub(super) fn take_stdio_and_emit(&self) -> (Vec<u8>, Vec<u8>) {
    if !self.stdio_enabled || (!self.stdout_stream.is_non_empty() && !self.stderr_stream.is_non_empty()) {
      return (Vec::new(), Vec::new());
    }
    let (out, err) = (self.stdout_stream.drain_bytes(), self.stderr_stream.drain_bytes());
    if let Some(sink) = &self.log_sink {
      let name = self.plugin_name();
      Self::emit_stdio_lines(sink, name, WasmLogLevel::Info, &out, self.max_stdio_line_bytes);
      Self::emit_stdio_lines(sink, name, WasmLogLevel::Error, &err, self.max_stdio_line_bytes);
    }
    (out, err)
  }
  #[inline]
  fn flush_stdio_inner(&self, take_excerpt: bool) -> Option<String> {
    let (_, err) = self.take_stdio_and_emit();
    (take_excerpt && !err.is_empty() && self.max_stdio_buffer_bytes > 0)
      .then(|| {
        let l = String::from_utf8_lossy(&err);
        let t = l.trim();
        let b = t[..t.floor_char_boundary(self.max_stdio_buffer_bytes)].trim_end();
        (!b.is_empty()).then(|| b.to_owned())
      })
      .flatten()
  }
  #[inline]
  fn sync_service_cache_epoch(&mut self) -> bool {
    let ctx_epoch = self.resources.service_epoch();
    if ctx_epoch == UNCACHED_SERVICE_EPOCH {
      if !self.service_cache.is_empty() {
        self.service_cache.clear();
      }
      self.service_cache_epoch = (ctx_epoch, 0);
      return false;
    }
    let cur = (ctx_epoch, self.cached_wire_ref().map_or(0, Wire::service_epoch));
    if self.service_cache_epoch != cur {
      self.service_cache.clear();
      self.service_cache_epoch = cur;
    }
    true
  }
  fn resolve_rpc_service(&mut self, service: &str) -> Result<Arc<WasmRpcService>, String> {
    self.resources.ensure_service_listener(&self.ctx);
    let cacheable = self.sync_service_cache_epoch();
    if cacheable && let Some(svc) = self.lookup_cached_service(service).cloned() {
      return Ok(svc);
    }
    let resolved = self.ctx.get_named::<WasmRpcService>(service).map(cordis_core::Scoped::into_inner).or_else(|| self.cached_wire_ref().and_then(|wire| wire.get_service(service)));
    let Some(svc) = resolved else {
      return Err(format!("service \"{service}\" is not registered"));
    };
    if cacheable {
      self.service_cache.insert(service.to_owned(), Arc::clone(&svc));
    }
    Ok(svc)
  }
  #[inline]
  fn dispatch_rpc_sync_or_future(&self, svc: &WasmRpcService, method: &str, payload: &[u8]) -> WasmRpcOutput {
    let out = svc.dispatch_borrowed_with_context(&self.caller_context, method, payload).unwrap_or_else(|| svc.dispatch_with_context(&self.caller_context, method, payload.to_vec()));
    match out {
      WasmRpcOutput::Ready(res) => WasmRpcOutput::Ready(res.and_then(|r| self.check_payload_size(r.len()).map(|()| r))),
      fut => fut,
    }
  }
  fn host_log_str(&self, level: bindings::cordis::plugin::host::Level, message: &str) {
    use bindings::cordis::plugin::host::Level as L;
    let Some(sink) = &self.log_sink else {
      return;
    };
    let mapped = match level {
      L::Trace => WasmLogLevel::Trace,
      L::Debug => WasmLogLevel::Debug,
      L::Info => WasmLogLevel::Info,
      L::Warn => WasmLogLevel::Warn,
      L::Error => WasmLogLevel::Error,
    };
    let max_bytes = self.max_stdio_line_bytes.min(self.caller_context.max_payload_bytes());
    sink(self.plugin_name(), mapped, &message[..message.floor_char_boundary(max_bytes)]);
  }
  fn host_emit_slice(&self, wire: Option<&Wire>, topic: &str, payload: &[u8], next_hops: u8) -> Result<u32, String> {
    let Some(wire) = wire else {
      let err = "event wire is unavailable for this plugin context".to_owned();
      self.warn_sink(&err);
      return Err(err);
    };
    wire.publish_slice(&self.root_ctx, topic, payload, next_hops).inspect_err(|err| self.warn_sink(err))
  }
  fn host_provide_validated(&self, service: String) -> Result<(), String> {
    let Some(handle_slot) = self.caller_context.plugin_handle().cloned() else {
      return Err("cannot provide a service outside a running plugin fiber".into());
    };
    let service_name: Arc<str> = Arc::from(service.as_str());
    let rpc = Arc::new(WasmRpcService::new(service.clone(), move |method, payload| {
      let (slot, svc, m) = (handle_slot.clone(), Arc::clone(&service_name), method.to_owned());
      Box::pin(async move {
        let Some(handle) = slot.get() else {
          return Err(format!("plugin providing service \"{svc}\" is not ready or has been disposed"));
        };
        handle.call_service(&svc, &m, payload).await.map_err(|e| e.to_string())
      })
    }));
    self.resources.provide(&self.ctx, service, rpc)
  }
  fn host_call_future(
    &self, fut: futures_util::future::BoxFuture<'static, Result<Vec<u8>, String>>, service: String, method: String,
  ) -> impl Future<Output = Result<Vec<u8>, String>> + Send + 'static {
    clear_active_reentrant_call();
    let fiber_id = self.resources.fiber_id();
    let max_call_duration = self.caller_context.limits.max_call_duration;
    let max_payload_bytes = self.max_payload_bytes;
    let in_active_call = active_plugin_fiber_depth(fiber_id) > 0;
    async move {
      let call_fut = async { if in_active_call { fut.await } else { with_active_plugin_fiber(fiber_id, fut).await } };
      let response = match max_call_duration {
        Some(dur) => tokio::time::timeout(if in_active_call { dur.saturating_add(Duration::from_millis(10)) } else { dur }, call_fut)
          .await
          .map_err(|_| format!("rpc call \"{service}.{method}\" timed out after {}ms", dur.as_millis()))??,
        None => call_fut.await?,
      };
      if response.len() > max_payload_bytes {
        return Err(format!("payload size {} exceeds maximum allowed {max_payload_bytes} bytes", response.len()));
      }
      Ok(response)
    }
  }
}
#[inline]
fn deduct_fuel(store: &mut StoreContextMut<'_, WasmStoreState>, cost: u64) -> wasmtime::Result<()> {
  if let Ok(remaining) = store.get_fuel() {
    if store.data().invocation_fuel_budget.is_some() {
      if remaining < cost {
        let _ = store.set_fuel(0);
        return Err(wasmtime::Error::from(Trap::OutOfFuel));
      }
      store.set_fuel(remaining - cost)?;
    } else {
      let _ = store.set_fuel(remaining.saturating_sub(cost));
    }
  }
  Ok(())
}
#[inline]
pub(super) fn reconcile_wasi_fuel(store: &mut StoreContextMut<'_, WasmStoreState>) -> wasmtime::Result<()> {
  if store.data().pending_wasi_fuel.load(Ordering::Relaxed) == 0 {
    return Ok(());
  }
  let pending = store.data().pending_wasi_fuel.swap(0, Ordering::Relaxed);
  if pending == 0 {
    return Ok(());
  }
  deduct_fuel(store, pending)
}
#[inline]
pub(super) fn charge_host_call(store: &mut StoreContextMut<'_, WasmStoreState>, import_name: &str) -> wasmtime::Result<Result<(), String>> {
  #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
  {
    store.data_mut().clear_top_lowering_reservation();
  }
  reconcile_wasi_fuel(store)?;
  let state = store.data();
  let next_calls = state.host_calls_used.load(Ordering::Relaxed).saturating_add(1);
  if state.max_host_calls.is_some_and(|m| next_calls > m) {
    return Ok(Err(format!("host call limit exceeded on `{import_name}`: max {} host calls per invocation", state.max_host_calls.unwrap_or(0))));
  }
  let fuel_cost = state.host_call_fuel_cost;
  if fuel_cost > 0 {
    deduct_fuel(store, fuel_cost)?;
  }
  store.data().host_calls_used.store(next_calls, Ordering::Relaxed);
  Ok(Ok(()))
}
pub(super) fn add_host_to_linker(linker: &mut Linker<WasmStoreState>) -> wasmtime::Result<()> {
  let mut inst = linker.instance("cordis:plugin/host@1.0.0")?;
  inst.func_wrap("log", |mut store, (level, message): (bindings::cordis::plugin::host::Level, WasmStr)| {
    if charge_host_call(&mut store, "log")?.is_ok() && store.data().log_sink.is_some() {
      let msg = message.to_str(&store)?;
      store.data().host_log_str(level, &msg);
    }
    Ok(())
  })?;
  macro_rules! wrap_str_op {
    ($name:literal, $validate:ident, $exec:ident) => {
      inst.func_wrap($name, |mut store, (arg,): (WasmStr,)| {
        if let Err(err) = charge_host_call(&mut store, $name)? {
          return Ok((Err(err),));
        }
        let owned = {
          let s = arg.to_str(&store)?;
          if let Err(err) = store.data().$validate(&s) {
            return Ok((Err(err),));
          }
          s.into_owned()
        };
        Ok((store.data_mut().$exec(owned),))
      })?;
    };
  }
  wrap_str_op!("subscribe", validate_host_subscribe, host_subscribe_validated);
  wrap_str_op!("provide", validate_host_provide, host_provide_validated);
  inst.func_wrap("emit", |mut store, (topic, payload): (WasmStr, WasmList<u8>)| {
    if let Err(err) = charge_host_call(&mut store, "emit")? {
      store.data().warn_sink(&err);
      return Ok((Err(err),));
    }
    if let Err(err) = store.data().check_payload_size(payload.len()) {
      store.data().warn_sink(&err);
      return Ok((Err(err),));
    }
    let _ = store.data_mut().cached_wire_ref();
    let (topic_str, payload_slice, state) = (topic.to_str(&store)?, payload.as_le_slice(&store), store.data());
    let next_hops = match state.validate_host_emit(&topic_str, payload_slice.len()) {
      Ok(h) => h,
      Err(err) => return Ok((Err(err),)),
    };
    Ok((state.host_emit_slice(state.wire.as_deref(), &topic_str, payload_slice, next_hops),))
  })?;
  inst.func_wrap_async("call", |mut store, (service, method, payload): (WasmStr, WasmStr, WasmList<u8>)| {
    match charge_host_call(&mut store, "call") {
      Ok(Ok(())) => {}
      Ok(Err(err)) => ready_ret!(Ok((Err(err),))),
      Err(err) => ready_ret!(Err(err)),
    }
    if let Err(err) = store.data().check_payload_size(payload.len()) {
      ready_ret!(Ok((Err(err),)));
    }
    let cacheable = store.data_mut().sync_service_cache_epoch();
    let pending = {
      let svc_str = match service.to_str(&store) {
        Ok(s) => s,
        Err(err) => ready_ret!(Err(err)),
      };
      let meth_str = match method.to_str(&store) {
        Ok(s) => s,
        Err(err) => ready_ret!(Err(err)),
      };
      let (payload_slice, state) = (payload.as_le_slice(&store), store.data());
      if let Some(svc) = cacheable.then(|| state.lookup_cached_service(&svc_str)).flatten() {
        // Services only enter `service_cache` after passing `validate_host_call` (ident len + capability).
        if let Err(err) = state.check_ident_len("rpc method name", &meth_str).and_then(|()| state.check_payload_size(payload_slice.len())) {
          ready_ret!(Ok((Err(err),)));
        }
        match state.dispatch_rpc_sync_or_future(svc, &meth_str, payload_slice) {
          WasmRpcOutput::Ready(res) => ready_ret!(Ok((res,))),
          WasmRpcOutput::Future(fut) => (Some(fut), svc_str.into_owned(), meth_str.into_owned()),
        }
      } else {
        if let Err(err) = state.validate_host_call(&svc_str, &meth_str, payload_slice.len()) {
          ready_ret!(Ok((Err(err),)));
        }
        (None, svc_str.into_owned(), meth_str.into_owned())
      }
    };
    let (fut_opt, service_owned, method_owned) = pending;
    let fut = if let Some(fut) = fut_opt {
      fut
    } else {
      let svc = match store.data_mut().resolve_rpc_service(&service_owned) {
        Ok(svc) => svc,
        Err(err) => ready_ret!(Ok((Err(err),))),
      };
      let (payload_slice, state) = (payload.as_le_slice(&store), store.data());
      match state.dispatch_rpc_sync_or_future(&svc, &method_owned, payload_slice) {
        WasmRpcOutput::Ready(res) => ready_ret!(Ok((res,))),
        WasmRpcOutput::Future(fut) => fut,
      }
    };
    let call_fut = store.data().host_call_future(fut, service_owned, method_owned);
    Box::new(async move { Ok((call_fut.await,)) })
  })?;
  Ok(())
}
