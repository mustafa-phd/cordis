use super::bindings;
use super::capability::{CapabilitySource, MAX_HOST_IDENT_BYTES};
use super::handle::{WasmPluginHandleSlot, WasmPluginObserver, active_plugin_fiber_depth, with_active_plugin_fiber};
use super::rpc::{PluginResourceRegistry, UNCACHED_SERVICE_EPOCH, WasmRpcCallerContext, WasmRpcOutput, WasmRpcService};
#[cfg(feature = "wasi-cloud")]
use super::wasi_cloud;
#[cfg(feature = "wasi-http")]
use super::wasi_http;
use super::wire::Wire;
use crate::abi::{WasmLogLevel, WasmLogSink};
use crate::error::WasmHostError;
use crate::manifest::WasmWasiPreopenMode;
use cordis_core::lock::lock;
use cordis_core::{Context, Inject};
use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context as TaskContext, Poll};
use std::time::Duration;
use tokio::io::AsyncWrite;
use wasmtime::component::{Linker, WasmList, WasmStr};
use wasmtime::{ResourceLimiter, StoreContextMut, StoreLimits, Trap};
use wasmtime_wasi::FsPerms;
use wasmtime_wasi::cli::{IsTerminal, StdoutStream};
use wasmtime_wasi::clocks::{HostMonotonicClock, HostWallClock};
use wasmtime_wasi::p2::OutputStream;
use wasmtime_wasi::p2::pipe::{AsyncWriteStream, SinkOutputStream};

pub(super) const STDIO_WRITE_BUDGET: usize = 64 * 1024;

pub(super) struct DeniedWallClock;
impl HostWallClock for DeniedWallClock {
  fn resolution(&self) -> Duration {
    Duration::from_secs(1)
  }
  fn now(&self) -> Duration {
    Duration::ZERO
  }
}

pub(super) struct DeniedMonotonicClock;
impl HostMonotonicClock for DeniedMonotonicClock {
  fn resolution(&self) -> u64 {
    1_000_000_000
  }
  fn now(&self) -> u64 {
    0
  }
}

#[derive(Default)]
pub(super) struct BoundedStdioBuffer {
  pub(super) bytes: Vec<u8>,
  pub(super) current_line_len: usize,
}

#[derive(Clone)]
pub(super) struct BoundedStdioStream {
  pub(super) buffer: Option<Arc<Mutex<BoundedStdioBuffer>>>,
  pub(super) max_line_bytes: usize,
  pub(super) max_buffer_bytes: usize,
  pub(super) non_empty: Option<Arc<AtomicBool>>,
}

impl BoundedStdioStream {
  pub(super) fn new(max_line_bytes: usize, max_buffer_bytes: usize) -> Self {
    let max_line_bytes = max_line_bytes.min(max_buffer_bytes);
    if max_buffer_bytes == 0 || max_line_bytes == 0 {
      return Self::disabled();
    }
    Self { buffer: Some(Arc::new(Mutex::new(BoundedStdioBuffer::default()))), max_line_bytes, max_buffer_bytes, non_empty: Some(Arc::new(AtomicBool::new(false))) }
  }
  pub(super) fn disabled() -> Self {
    Self { buffer: None, max_line_bytes: 0, max_buffer_bytes: 0, non_empty: None }
  }
  #[inline]
  pub(super) fn is_non_empty(&self) -> bool {
    self.non_empty.as_ref().is_some_and(|b| b.load(Ordering::Acquire))
  }
  pub(super) fn write_bytes(&self, bytes: &[u8]) {
    let (Some(buffer), Some(non_empty)) = (&self.buffer, &self.non_empty) else {
      return;
    };
    if bytes.is_empty() {
      return;
    }
    let mut g = lock(buffer);
    let mut cursor = bytes;
    while !cursor.is_empty() && g.bytes.len() < self.max_buffer_bytes {
      let (seg, nl, rest) = match cursor.iter().position(|&b| b == b'\n') {
        Some(p) => (&cursor[..p], true, &cursor[p + 1..]),
        None => (cursor, false, &[][..]),
      };
      if !seg.is_empty() {
        let take = seg.len().min(self.max_line_bytes.saturating_sub(g.current_line_len)).min(self.max_buffer_bytes.saturating_sub(g.bytes.len()));
        if take > 0 {
          g.bytes.extend_from_slice(&seg[..take]);
          g.current_line_len = g.current_line_len.saturating_add(take);
          non_empty.store(true, Ordering::Release);
        }
      }
      if nl {
        if g.bytes.len() < self.max_buffer_bytes {
          g.bytes.push(b'\n');
          non_empty.store(true, Ordering::Release);
        }
        g.current_line_len = 0;
      }
      cursor = rest;
    }
  }
  pub(super) fn drain_bytes(&self) -> Vec<u8> {
    let (Some(buffer), Some(non_empty)) = (&self.buffer, &self.non_empty) else {
      return Vec::new();
    };
    if !non_empty.load(Ordering::Acquire) {
      return Vec::new();
    }
    let mut g = lock(buffer);
    non_empty.store(false, Ordering::Release);
    g.current_line_len = 0;
    std::mem::take(&mut g.bytes)
  }
}

impl IsTerminal for BoundedStdioStream {
  fn is_terminal(&self) -> bool {
    false
  }
}

impl AsyncWrite for BoundedStdioStream {
  fn poll_write(self: Pin<&mut Self>, _: &mut TaskContext<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
    self.write_bytes(buf);
    Poll::Ready(Ok(buf.len()))
  }
  fn poll_flush(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
    Poll::Ready(Ok(()))
  }
  fn poll_shutdown(self: Pin<&mut Self>, _: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
    Poll::Ready(Ok(()))
  }
}

impl StdoutStream for BoundedStdioStream {
  fn async_stream(&self) -> Box<dyn AsyncWrite + Send + Sync> {
    Box::new(self.clone())
  }
  fn p2_stream(&self) -> Box<dyn OutputStream> {
    if self.max_buffer_bytes == 0 || self.max_line_bytes == 0 { Box::new(SinkOutputStream) } else { Box::new(AsyncWriteStream::new(STDIO_WRITE_BUDGET, Pin::from(self.async_stream()))) }
  }
}

pub(super) struct TrackingStoreLimits {
  pub(super) inner: StoreLimits,
  pub(super) current_memory_bytes: usize,
}

impl TrackingStoreLimits {
  pub(super) const fn new(inner: StoreLimits) -> Self {
    Self { inner, current_memory_bytes: 0 }
  }
}

impl ResourceLimiter for TrackingStoreLimits {
  fn memory_growing(&mut self, current: usize, desired: usize, maximum: Option<usize>) -> wasmtime::Result<bool> {
    let allowed = self.inner.memory_growing(current, desired, maximum)?;
    if allowed {
      self.current_memory_bytes = self.current_memory_bytes.saturating_sub(current).saturating_add(desired);
    }
    Ok(allowed)
  }

  fn table_growing(&mut self, current: usize, desired: usize, maximum: Option<usize>) -> wasmtime::Result<bool> {
    self.inner.table_growing(current, desired, maximum)
  }

  fn memory_grow_failed(&mut self, error: wasmtime::Error) -> wasmtime::Result<()> {
    self.inner.memory_grow_failed(error)
  }

  fn table_grow_failed(&mut self, error: wasmtime::Error) -> wasmtime::Result<()> {
    self.inner.table_grow_failed(error)
  }

  fn instances(&self) -> usize {
    self.inner.instances()
  }

  fn tables(&self) -> usize {
    self.inner.tables()
  }

  fn memories(&self) -> usize {
    self.inner.memories()
  }
}

pub struct WasmStoreState {
  pub(super) limits: TrackingStoreLimits,
  pub(super) wasi_ctx: wasmtime_wasi::WasiCtx,
  pub(super) wasi_table: wasmtime_wasi::ResourceTable,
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
  pub(super) stdout_stream: BoundedStdioStream,
  pub(super) stderr_stream: BoundedStdioStream,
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
  pub(super) last_service: Option<(Arc<str>, Arc<WasmRpcService>)>,
  pub(super) service_cache: HashMap<String, Arc<WasmRpcService>>,
  pub(super) service_cache_epoch: (u64, u64),
  pub(super) host_calls_used: Arc<AtomicU32>,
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
    self.flush_stdio();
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
}

impl WasmStoreState {
  pub(super) fn current_memory_bytes(&self) -> usize {
    self.limits.current_memory_bytes
  }

  pub(super) fn new(spec: &super::engine::ComponentSpec, inst: StoreInstanceContext) -> Result<Self, WasmHostError> {
    let wp = &spec.wasi_policy;
    let limits = &spec.limits;
    let slot_id = inst.resources.alloc_slot_id();
    let max_buf = wp.max_stdio_buffer_bytes.unwrap_or(limits.effective_max_stdio_buffer_bytes()).min(limits.effective_max_stdio_buffer_bytes());
    let max_line = wp.max_stdio_line_bytes.unwrap_or(limits.effective_max_stdio_line_bytes()).min(limits.effective_max_stdio_line_bytes()).min(max_buf);
    let allow_out = wp.effective_allow_stdout() && max_buf > 0 && max_line > 0;
    let allow_err = wp.effective_allow_stderr() && max_buf > 0 && max_line > 0;
    let stdio_enabled = allow_out || allow_err;
    let mut wb = wasmtime_wasi::WasiCtxBuilder::new();
    let mut make_stdio = |allow: bool, attach: fn(&mut wasmtime_wasi::WasiCtxBuilder, BoundedStdioStream) -> &mut wasmtime_wasi::WasiCtxBuilder| {
      if allow {
        let s = BoundedStdioStream::new(max_line, max_buf);
        attach(&mut wb, s.clone());
        s
      } else {
        BoundedStdioStream::disabled()
      }
    };
    let stdout_stream = make_stdio(allow_out, |b, s| b.stdout(s));
    let stderr_stream = make_stdio(allow_err, |b, s| b.stderr(s));
    if !wp.args.is_empty() {
      wb.args(&wp.args);
    }
    if !wp.env.is_empty() {
      let env: Vec<(&str, &str)> = wp.env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
      wb.envs(&env);
    }
    if !wp.allow_wall_clock {
      wb.wall_clock(DeniedWallClock);
    }
    if !wp.allow_monotonic_clock {
      wb.monotonic_clock(DeniedMonotonicClock);
    }
    for mount in &wp.preopened_dirs {
      let canon_host =
        std::fs::canonicalize(&mount.host_path).map_err(|e| WasmHostError::CapabilityDenied(format!("failed to canonicalize WASI preopened host directory {:?}: {e}", mount.host_path)))?;
      if !canon_host.is_dir() {
        return Err(WasmHostError::CapabilityDenied(format!("WASI preopened host path {:?} is not a directory", mount.host_path)));
      }
      let perms = match mount.mode {
        WasmWasiPreopenMode::ReadOnly => FsPerms::ReadOnly,
        WasmWasiPreopenMode::ReadWrite => FsPerms::ReadWrite,
      };
      wb.preopened_dir(&canon_host, &mount.guest_path, perms)
        .map_err(|e| WasmHostError::CapabilityDenied(format!("failed to configure WASI preopened directory {:?} -> {:?}: {e}", mount.host_path, mount.guest_path)))?;
    }
    let store_limits = TrackingStoreLimits::new(limits.build_store_limits());
    let invocation_fuel_budget = limits.effective_init_fuel();
    let max_wasi_resources = limits.max_wasi_resources.max(1);
    let max_payload_bytes = limits.max_payload_bytes;
    let max_host_calls = limits.max_host_calls;
    let host_call_fuel_cost = limits.host_call_fuel_cost.unwrap_or(0);
    let mut wasi_table = wasmtime_wasi::ResourceTable::new();
    wasi_table.set_max_capacity(max_wasi_resources);
    let caller_context = Arc::new(WasmRpcCallerContext {
      owner_id: Some(inst.ctx.fiber().id()),
      plugin_name: Some(Arc::clone(&spec.plugin_name)),
      ctx: Some(inst.ctx.clone()),
      plugin_handle: inst.handle_slot,
      capability_source: spec.capability_source,
      fs_root: spec.fs_root.clone(),
      capabilities: Some(Arc::clone(&spec.capabilities)),
      limits: Arc::clone(&spec.limits),
      trusted: spec.signer.is_some(),
      call_flags: Arc::new(AtomicU16::new(0)),
    });
    let service_cache_epoch = (inst.resources.service_epoch(), inst.wire.as_ref().map_or(0, |w| w.service_epoch()));
    Ok(Self {
      limits: store_limits,
      wasi_ctx: wb.build(),
      wasi_table,
      #[cfg(feature = "wasi-http")]
      wasi_http: spec.wasi_http.clone(),
      #[cfg(feature = "wasi-http")]
      wasi_http_tasks: wasi_http::WasiHttpTaskTracker::new(limits.max_wasi_http_host_bytes),
      #[cfg(feature = "wasi-cloud")]
      wasi_cloud_resources: wasi_cloud::WasiCloudResourceTracker::default(),
      #[cfg(feature = "wasi-cloud")]
      kv_store: spec.kv_store.clone(),
      #[cfg(feature = "wasi-cloud")]
      variables_store: spec.variables_store.clone(),
      stdout_stream,
      stderr_stream,
      stdio_enabled,
      max_stdio_line_bytes: max_line,
      max_stdio_buffer_bytes: max_buf,
      max_payload_bytes,
      max_host_calls,
      host_call_fuel_cost,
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
      last_service: None,
      service_cache: HashMap::new(),
      resources: inst.resources,
      host_calls_used: Arc::new(AtomicU32::new(0)),
      invocation_fuel_budget,
      tick_epoch: Arc::clone(&spec.tick_epoch),
      deadline_tick: u64::MAX,
      aborted: inst.aborted,
      ignore_abort: false,
    })
  }

  pub(super) fn plugin_name(&self) -> &str {
    self.caller_context.plugin_name().unwrap_or("")
  }

  pub(super) fn set_active_event_hops(&mut self, h: u8) {
    self.caller_context.set_active_event_hops(h);
  }

  pub(super) fn set_reapply(&mut self, reapply: bool) {
    self.caller_context.set_reapply(reapply);
  }

  pub(super) fn reset_host_call_budget(&mut self, fuel_budget: Option<u64>) {
    self.host_calls_used.store(0, Ordering::Relaxed);
    self.invocation_fuel_budget = fuel_budget;
  }

  #[cfg(feature = "wasi-http")]
  #[inline]
  pub(super) fn reset_wasi_http_state(&mut self) {
    if self.wasi_http_tasks.is_active() {
      self.wasi_http_tasks.reset(&mut self.wasi_table);
    }
  }

  #[cfg(feature = "wasi-cloud")]
  #[inline]
  pub(super) fn live_wasi_cloud_handles(&self) -> usize {
    self.wasi_cloud_resources.live_handles()
  }

  pub(super) fn reset_transient_wasi_state(&mut self) {
    #[cfg(feature = "wasi-http")]
    self.reset_wasi_http_state();
  }

  pub fn ctx(&self) -> &Context {
    &self.ctx
  }

  pub fn inject(&self) -> &Inject {
    &self.inject
  }

  pub(super) fn emit_stdio_lines(sink: &WasmLogSink, plugin: &str, level: WasmLogLevel, bytes: &[u8], max_line: usize) {
    if bytes.is_empty() || max_line == 0 {
      return;
    }
    let mut start = 0usize;
    while start < bytes.len() {
      let (end, next) = match bytes[start..].iter().position(|&b| b == b'\n') {
        Some(r) => (start + r, start + r + 1),
        None => (bytes.len(), bytes.len()),
      };
      let slice = bytes[start..end].strip_suffix(b"\r").unwrap_or(&bytes[start..end]);
      let lossy = String::from_utf8_lossy(slice);
      sink(plugin, level, &lossy[..lossy.floor_char_boundary(max_line)]);
      start = next;
    }
  }

  #[inline]
  pub(super) fn flush_stdio_inner(&mut self, take_excerpt: bool) -> Option<String> {
    if !self.stdio_enabled || (!self.stdout_stream.is_non_empty() && !self.stderr_stream.is_non_empty()) {
      return None;
    }
    let (out, err) = (self.stdout_stream.drain_bytes(), self.stderr_stream.drain_bytes());
    let excerpt = (take_excerpt && !err.is_empty() && self.max_stdio_buffer_bytes > 0)
      .then(|| {
        let lossy = String::from_utf8_lossy(&err);
        let trimmed = lossy.trim();
        let bounded = trimmed[..trimmed.floor_char_boundary(self.max_stdio_buffer_bytes)].trim_end();
        (!bounded.is_empty()).then(|| bounded.to_owned())
      })
      .flatten();
    if let Some(sink) = &self.log_sink {
      let name = self.plugin_name();
      Self::emit_stdio_lines(sink, name, WasmLogLevel::Info, &out, self.max_stdio_line_bytes);
      Self::emit_stdio_lines(sink, name, WasmLogLevel::Error, &err, self.max_stdio_line_bytes);
    }
    excerpt
  }

  pub(super) fn flush_stdio(&mut self) {
    let _ = self.flush_stdio_inner(false);
  }

  pub(super) fn flush_stdio_and_take_stderr_excerpt(&mut self) -> Option<String> {
    self.flush_stdio_inner(true)
  }

  #[inline]
  pub(super) fn check_payload_size(&self, len: usize) -> Result<(), String> {
    let max = self.max_payload_bytes;
    (len <= max).then_some(()).ok_or_else(|| format!("payload size {len} exceeds maximum allowed {max} bytes"))
  }

  #[inline]
  pub(super) fn check_ident_len(&self, kind: &str, value: &str) -> Result<(), String> {
    let max = MAX_HOST_IDENT_BYTES.min(self.max_payload_bytes);
    (value.len() <= max).then_some(()).ok_or_else(|| format!("{kind} length {} exceeds maximum allowed {max} bytes", value.len()))
  }

  pub(super) fn check_service_capability(&self, service: &str) -> Result<(), String> {
    if !self.inject.contains(service) {
      return Err(self.caller_context.deny("service", service, "inject"));
    }
    if self.caller_context.capability_source() == CapabilitySource::Manifest {
      self.caller_context.check_set("service", service, "inject", |c| &c.allowed_inject)?;
    }
    Ok(())
  }

  pub(super) fn cached_wire_ref(&mut self) -> Option<&Wire> {
    if self.wire.is_none() {
      self.wire = Wire::for_context(&self.root_ctx).ok();
    }
    self.wire.as_deref()
  }

  #[inline]
  pub(super) fn sync_service_cache_epoch(&mut self) -> bool {
    let ctx_epoch = self.resources.service_epoch();
    if ctx_epoch == UNCACHED_SERVICE_EPOCH {
      if self.last_service.is_some() || !self.service_cache.is_empty() {
        self.last_service = None;
        self.service_cache.clear();
      }
      self.service_cache_epoch = (ctx_epoch, 0);
      return false;
    }
    let wire_epoch = self.cached_wire_ref().map_or(0, |w| w.service_epoch());
    let cur = (ctx_epoch, wire_epoch);
    if self.service_cache_epoch != cur {
      self.last_service = None;
      self.service_cache.clear();
      self.service_cache_epoch = cur;
    }
    true
  }

  pub(super) fn resolve_rpc_service(&mut self, service: &str) -> Result<Arc<WasmRpcService>, String> {
    self.resources.ensure_service_listener(&self.ctx);
    let cacheable = self.sync_service_cache_epoch();
    if cacheable {
      if let Some((k, svc)) = &self.last_service
        && k.as_ref() == service
      {
        return Ok(Arc::clone(svc));
      }
      if let Some(cached) = self.service_cache.get(service) {
        let svc = Arc::clone(cached);
        self.last_service = Some((Arc::from(service), Arc::clone(&svc)));
        return Ok(svc);
      }
    }
    let resolved = self.ctx.get_named::<WasmRpcService>(service).map(|svc| svc.into_inner()).or_else(|| self.cached_wire_ref().and_then(|wire| wire.get_service(service)));
    if let Some(svc) = resolved {
      if cacheable {
        self.last_service = Some((Arc::from(service), Arc::clone(&svc)));
        self.service_cache.insert(service.to_owned(), Arc::clone(&svc));
      }
      return Ok(svc);
    }
    Err(format!("service \"{service}\" is not registered"))
  }
  pub(super) fn host_log_str(&self, level: bindings::cordis::plugin::host::Level, message: &str) {
    use bindings::cordis::plugin::host::Level as L;
    let mapped = match level {
      L::Trace => WasmLogLevel::Trace,
      L::Debug => WasmLogLevel::Debug,
      L::Info => WasmLogLevel::Info,
      L::Warn => WasmLogLevel::Warn,
      L::Error => WasmLogLevel::Error,
    };
    if let Some(sink) = &self.log_sink {
      let max_bytes = self.max_stdio_line_bytes.min(self.caller_context.max_payload_bytes());
      let bounded = &message[..message.floor_char_boundary(max_bytes)];
      sink(self.plugin_name(), mapped, bounded);
    }
  }

  pub(super) fn validate_host_subscribe(&self, topic: &str) -> Result<(), String> {
    self.check_ident_len("event topic", topic)?;
    self.caller_context.check_event_capability(topic)
  }

  pub(super) fn host_subscribe_validated(&mut self, topic: String) -> Result<(), String> {
    let event_tx = self.event_delivery.ensure_started()?;
    self.resources.subscribe(self.slot_id, &self.root_ctx, topic, event_tx, self.observer.clone())
  }

  pub(super) fn validate_host_emit(&self, topic: &str, payload_len: usize) -> Result<u8, String> {
    let check = self
      .check_ident_len("event topic", topic)
      .and_then(|()| self.caller_context.check_event_capability(topic))
      .and_then(|()| self.check_payload_size(payload_len))
      .and_then(|()| self.caller_context.next_event_hops(topic));
    if let Err(ref err) = check
      && let Some(sink) = &self.log_sink
    {
      sink(self.plugin_name(), WasmLogLevel::Warn, err);
    }
    check
  }

  pub(super) fn ensure_wire_init(&mut self) {
    if self.wire.is_none() {
      self.wire = Wire::for_context(&self.root_ctx).ok();
    }
  }

  pub(super) fn host_emit_slice(&self, wire: Option<&Wire>, topic: &str, payload: &[u8], next_hops: u8) -> Result<u32, String> {
    let Some(wire) = wire else {
      let err = "event wire is unavailable for this plugin context".to_owned();
      if let Some(sink) = &self.log_sink {
        sink(self.plugin_name(), WasmLogLevel::Warn, &err);
      }
      return Err(err);
    };
    wire.publish_slice(&self.root_ctx, topic, payload, next_hops).inspect_err(|err| {
      if let Some(sink) = &self.log_sink {
        sink(self.plugin_name(), WasmLogLevel::Warn, err);
      }
    })
  }

  pub(super) fn validate_host_provide(&self, service: &str) -> Result<(), String> {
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

  pub(super) fn host_provide_validated(&mut self, service: String) -> Result<(), String> {
    let Some(handle_slot) = self.caller_context.plugin_handle().cloned() else {
      return Err("cannot provide a service outside a running plugin fiber".into());
    };
    let service_name: Arc<str> = Arc::from(service.as_str());
    let rpc = Arc::new(WasmRpcService::new(service.clone(), move |method, payload| {
      let slot = handle_slot.clone();
      let svc = Arc::clone(&service_name);
      let m = method.to_owned();
      Box::pin(async move {
        let Some(handle) = slot.get() else {
          return Err(format!("plugin providing service \"{svc}\" is not ready or has been disposed"));
        };
        handle.call_service(&svc, &m, payload).await.map_err(|e| e.to_string())
      })
    }));
    self.resources.provide(&self.ctx, service, rpc)
  }

  pub(super) fn validate_host_call(&self, service: &str, method: &str, payload_len: usize) -> Result<(), String> {
    self.check_ident_len("service name", service)?;
    self.check_ident_len("rpc method name", method)?;
    self.check_service_capability(service)?;
    self.check_payload_size(payload_len)
  }

  pub(super) async fn host_call_future(&mut self, fut: futures_util::future::BoxFuture<'static, Result<Vec<u8>, String>>, service: &str, method: &str) -> Result<Vec<u8>, String> {
    let fiber_id = self.resources.fiber_id();
    let in_active_call = active_plugin_fiber_depth(fiber_id) > 0;
    let call_fut = async { if in_active_call { fut.await } else { with_active_plugin_fiber(fiber_id, fut).await } };
    let response = match self.caller_context.limits.max_call_duration {
      Some(dur) => {
        let budget = if in_active_call { dur.saturating_add(Duration::from_millis(10)) } else { dur };
        tokio::time::timeout(budget, call_fut).await.map_err(|_| format!("rpc call \"{service}.{method}\" timed out after {}ms", dur.as_millis()))??
      }
      None => call_fut.await?,
    };
    self.check_payload_size(response.len())?;
    Ok(response)
  }
}

#[inline]
pub(super) fn charge_host_call(store: &mut StoreContextMut<'_, WasmStoreState>, import_name: &str) -> wasmtime::Result<Result<(), String>> {
  let state = store.data();
  let next_calls = state.host_calls_used.load(Ordering::Relaxed).saturating_add(1);
  if let Some(max_calls) = state.max_host_calls
    && next_calls > max_calls
  {
    return Ok(Err(format!("host call limit exceeded on `{import_name}`: max {max_calls} host calls per invocation")));
  }
  let fuel_cost = state.host_call_fuel_cost;
  if fuel_cost > 0 {
    let has_budget = state.invocation_fuel_budget.is_some();
    if let Ok(remaining) = store.get_fuel() {
      if has_budget {
        if remaining < fuel_cost {
          let _ = store.set_fuel(0);
          return Err(wasmtime::Error::from(Trap::OutOfFuel));
        }
        store.set_fuel(remaining - fuel_cost)?;
      } else {
        let _ = store.set_fuel(remaining.saturating_sub(fuel_cost));
      }
    }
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
  inst.func_wrap("subscribe", |mut store, (topic,): (WasmStr,)| {
    if let Err(err) = charge_host_call(&mut store, "subscribe")? {
      return Ok((Err(err),));
    }
    let topic_owned = {
      let topic_str = topic.to_str(&store)?;
      if let Err(err) = store.data().validate_host_subscribe(&topic_str) {
        return Ok((Err(err),));
      }
      topic_str.into_owned()
    };
    Ok((store.data_mut().host_subscribe_validated(topic_owned),))
  })?;
  inst.func_wrap("provide", |mut store, (service,): (WasmStr,)| {
    if let Err(err) = charge_host_call(&mut store, "provide")? {
      return Ok((Err(err),));
    }
    let service_owned = {
      let service_str = service.to_str(&store)?;
      if let Err(err) = store.data().validate_host_provide(&service_str) {
        return Ok((Err(err),));
      }
      service_str.into_owned()
    };
    Ok((store.data_mut().host_provide_validated(service_owned),))
  })?;
  inst.func_wrap("emit", |mut store, (topic, payload): (WasmStr, WasmList<u8>)| {
    if let Err(err) = charge_host_call(&mut store, "emit")? {
      let state = store.data();
      if let Some(sink) = &state.log_sink {
        sink(state.plugin_name(), WasmLogLevel::Warn, &err);
      }
      return Ok((Err(err),));
    }
    store.data_mut().ensure_wire_init();
    let topic_str = topic.to_str(&store)?;
    let payload_slice = payload.as_le_slice(&store);
    let state = store.data();
    let next_hops = match state.validate_host_emit(&topic_str, payload_slice.len()) {
      Ok(h) => h,
      Err(err) => return Ok((Err(err),)),
    };
    Ok((state.host_emit_slice(state.wire.as_deref(), &topic_str, payload_slice, next_hops),))
  })?;
  inst.func_wrap_async("call", |mut store, (service, method, payload): (WasmStr, WasmStr, WasmList<u8>)| {
    macro_rules! ready_ret {
      ($val:expr) => {
        return Box::new(std::future::ready($val))
      };
    }
    match charge_host_call(&mut store, "call") {
      Ok(Ok(())) => {}
      Ok(Err(err)) => ready_ret!(Ok((Err(err),))),
      Err(err) => ready_ret!(Err(err)),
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
      let payload_slice = payload.as_le_slice(&store);
      let state = store.data();
      let cached_ref = if cacheable {
        if let Some((k, svc)) = &state.last_service
          && k.as_ref() == svc_str.as_ref()
        {
          Some(svc)
        } else {
          state.service_cache.get(svc_str.as_ref())
        }
      } else {
        None
      };
      if let Some(svc) = cached_ref {
        // Services only enter `service_cache` after passing `validate_host_call` (ident len + capability).
        if let Err(err) = state.check_ident_len("rpc method name", &meth_str).and_then(|()| state.check_payload_size(payload_slice.len())) {
          ready_ret!(Ok((Err(err),)));
        }
        if let Some(res) = svc.dispatch_sync_borrowed(&state.caller_context, &meth_str, payload_slice) {
          ready_ret!(Ok((res.and_then(|resp| state.check_payload_size(resp.len()).map(|()| resp)),)));
        }
        match svc.dispatch_with_context(&state.caller_context, &meth_str, payload_slice.to_vec()) {
          WasmRpcOutput::Ready(res) => ready_ret!(Ok((res.and_then(|resp| state.check_payload_size(resp.len()).map(|()| resp)),))),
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
    let fut = match fut_opt {
      Some(fut) => fut,
      None => {
        let svc = match store.data_mut().resolve_rpc_service(&service_owned) {
          Ok(svc) => svc,
          Err(err) => ready_ret!(Ok((Err(err),))),
        };
        let payload_slice = payload.as_le_slice(&store);
        let state = store.data();
        if let Some(res) = svc.dispatch_sync_borrowed(&state.caller_context, &method_owned, payload_slice) {
          ready_ret!(Ok((res.and_then(|resp| state.check_payload_size(resp.len()).map(|()| resp)),)));
        }
        match svc.dispatch_with_context(&state.caller_context, &method_owned, payload_slice.to_vec()) {
          WasmRpcOutput::Ready(res) => ready_ret!(Ok((res.and_then(|resp| state.check_payload_size(resp.len()).map(|()| resp)),))),
          WasmRpcOutput::Future(fut) => fut,
        }
      }
    };
    Box::new(async move { Ok((store.data_mut().host_call_future(fut, &service_owned, &method_owned).await,)) })
  })?;
  Ok(())
}
