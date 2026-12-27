#[cfg(feature = "wasi-cloud")]
use super::wasi_cloud;
#[cfg(feature = "wasi-http")]
use super::wasi_http;
use super::wire::Wire;
use super::{
  bindings,
  capability::{CapabilitySource, MAX_HOST_IDENT_BYTES},
  handle::{WasmPluginHandleSlot, WasmPluginObserver, active_plugin_fiber_depth, with_active_plugin_fiber},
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
#[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
use std::sync::atomic::AtomicUsize;
use std::{
  collections::{HashMap, HashSet},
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
pub(super) const STDIO_WRITE_BUDGET: usize = 64 * 1024;
pub(super) struct DeniedWallClock;
impl HostWallClock for DeniedWallClock {
  methods! {
    fn resolution(&self) -> Duration => Duration::from_secs(1);
    fn now(&self) -> Duration => Duration::ZERO;
  }
}
pub(super) struct DeniedMonotonicClock;
impl HostMonotonicClock for DeniedMonotonicClock {
  methods! {
    fn resolution(&self) -> u64 => 1_000_000_000;
    fn now(&self) -> u64 => 0;
  }
}
#[derive(Default)]
pub(super) struct BoundedStdioBuffer {
  pub(super) bytes: Vec<u8>,
  pub(super) current_line_len: usize,
}
def_struct! {
  #[derive(Clone)] pub(super) struct BoundedStdioStream {
    pub(super) buffer: Option<Arc<Mutex<BoundedStdioBuffer>>>, pub(super) max_line_bytes: usize, pub(super) max_buffer_bytes: usize, pub(super) non_empty: Option<Arc<AtomicBool>>,
  }
}
impl BoundedStdioStream {
  pub(super) fn new(max_line_bytes: usize, max_buffer_bytes: usize) -> Self {
    let max_line_bytes = max_line_bytes.min(max_buffer_bytes);
    bail_if!(max_buffer_bytes == 0 || max_line_bytes == 0, Self::disabled());
    Self { buffer: Some(Arc::new(Mutex::new(BoundedStdioBuffer::default()))), max_line_bytes, max_buffer_bytes, non_empty: Some(Arc::new(AtomicBool::new(false))) }
  }
  methods! { pub(super) fn disabled() -> Self => Self { buffer: None, max_line_bytes: 0, max_buffer_bytes: 0, non_empty: None }; }
  #[inline]
  pub(super) fn is_non_empty(&self) -> bool {
    self.non_empty.as_ref().is_some_and(|b| b.load(Ordering::Acquire))
  }
  pub(super) fn write_bytes(&self, bytes: &[u8]) {
    let_or!((Some(buffer), Some(non_empty)) = (&self.buffer, &self.non_empty) => return);
    bail_if!(bytes.is_empty());
    let mut g = lock(buffer);
    let mut cursor = bytes;
    while !cursor.is_empty() && g.bytes.len() < self.max_buffer_bytes {
      let (seg, nl, rest) = match cursor.iter().position(|&b| b == b'\n') {
        Some(p) => (&cursor[..p], true, &cursor[p + 1..]),
        None => (cursor, false, &[][..]),
      };
      if !seg.is_empty() {
        let take = seg.len().min(self.max_line_bytes.saturating_sub(g.current_line_len)).min(self.max_buffer_bytes.saturating_sub(g.bytes.len()));
        when!(take > 0 => { g.bytes.extend_from_slice(&seg[..take]); g.current_line_len = g.current_line_len.saturating_add(take); non_empty.store(true, Ordering::Release); });
      }
      if nl {
        when!(g.bytes.len() < self.max_buffer_bytes => { g.bytes.push(b'\n'); non_empty.store(true, Ordering::Release); });
        g.current_line_len = 0;
      }
      cursor = rest;
    }
  }
  pub(super) fn drain_bytes(&self) -> Vec<u8> {
    let_or!((Some(buffer), Some(non_empty)) = (&self.buffer, &self.non_empty) => return Vec::new());
    bail_if!(!non_empty.load(Ordering::Acquire), Vec::new());
    let mut g = lock(buffer);
    non_empty.store(false, Ordering::Release);
    g.current_line_len = 0;
    std::mem::take(&mut g.bytes)
  }
}
impl IsTerminal for BoundedStdioStream {
  methods! { fn is_terminal(&self) -> bool => false; }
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
  methods! {
    fn async_stream(&self) -> Box<dyn AsyncWrite + Send + Sync> => Box::new(self.clone());
    fn p2_stream(&self) -> Box<dyn OutputStream> => if self.max_buffer_bytes == 0 || self.max_line_bytes == 0 { Box::new(SinkOutputStream) } else { Box::new(AsyncWriteStream::new(STDIO_WRITE_BUDGET, Pin::from(self.async_stream()))) };
  }
}
pub(super) struct TrackingStoreLimits {
  pub(super) inner: StoreLimits,
  pub(super) current_memory_bytes: usize,
}
impl TrackingStoreLimits {
  methods! { pub(super) const fn new(inner: StoreLimits) -> Self => Self { inner, current_memory_bytes: 0 }; }
}
macro_rules! fwd_limiter {
  (mut: $($fn:ident($($a:ident: $t:ty),*) -> $r:ty),+ $(,)?; ref: $($rfn:ident() -> $rr:ty),+ $(,)?) => {
    $(fn $fn(&mut self $(, $a: $t)*) -> $r { self.inner.$fn($($a),*) })+
    $(fn $rfn(&self) -> $rr { self.inner.$rfn() })+
  };
}
impl ResourceLimiter for TrackingStoreLimits {
  fn memory_growing(&mut self, current: usize, desired: usize, maximum: Option<usize>) -> wasmtime::Result<bool> {
    let allowed = self.inner.memory_growing(current, desired, maximum)?;
    when!(allowed => self.current_memory_bytes = self.current_memory_bytes.saturating_sub(current).saturating_add(desired));
    Ok(allowed)
  }
  fwd_limiter!(
    mut: table_growing(current: usize, desired: usize, maximum: Option<usize>) -> wasmtime::Result<bool>,
         memory_grow_failed(error: wasmtime::Error) -> wasmtime::Result<()>,
         table_grow_failed(error: wasmtime::Error) -> wasmtime::Result<()>;
    ref: instances() -> usize, tables() -> usize, memories() -> usize
  );
}
#[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
#[derive(Clone)]
pub(super) struct HostHeapBudget {
  used: Arc<AtomicUsize>,
  limit: usize,
}
#[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
impl HostHeapBudget {
  methods! { pub(super) fn new(limit: usize) -> Self => Self { used: Arc::new(AtomicUsize::new(0)), limit: limit.max(1) }; }
  #[inline]
  pub(super) fn used(&self) -> usize {
    self.used.load(Ordering::Acquire)
  }
  fn try_reserve_raw(&self, bytes: usize) -> bool {
    bytes == 0 || self.used.try_update(Ordering::AcqRel, Ordering::Acquire, |cur| cur.checked_add(bytes).filter(|&n| n <= self.limit)).is_ok()
  }
  methods! { fn release_raw(&self, bytes: usize) => if bytes > 0 { self.used.fetch_sub(bytes, Ordering::Release); }; }
  methods! {
    pub(super) fn try_reserve(&self, bytes: usize) -> Option<HostHeapReservation> => self.try_reserve_raw(bytes).then(|| HostHeapReservation { budget: self.clone(), bytes });
  }
  #[cfg(feature = "wasi-http")]
  methods! {
    pub(super) fn empty_reservation(&self) -> HostHeapReservation => HostHeapReservation { budget: self.clone(), bytes: 0 };
  }
}
#[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
pub(super) struct HostHeapReservation {
  budget: HostHeapBudget,
  bytes: usize,
}
#[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
impl HostHeapReservation {
  #[cfg(feature = "wasi-http")]
  #[inline]
  pub(super) fn budget(&self) -> &HostHeapBudget {
    &self.budget
  }
  #[cfg(feature = "wasi-http")]
  #[inline]
  pub(super) fn bytes(&self) -> usize {
    self.bytes
  }
  #[cfg(feature = "wasi-http")]
  pub(super) fn try_grow(&mut self, add: usize) -> bool {
    bail_if!(add == 0, true);
    let ok = self.budget.try_reserve_raw(add);
    when!(ok => self.bytes = self.bytes.saturating_add(add));
    ok
  }
  #[cfg(feature = "wasi-http")]
  pub(super) fn shrink(&mut self, sub: usize) {
    let actual = sub.min(self.bytes);
    when!(actual > 0 => { self.bytes -= actual; self.budget.release_raw(actual); });
  }
  #[cfg(feature = "wasi-http")]
  pub(super) fn try_resize(&mut self, next: usize) -> bool {
    if next > self.bytes {
      self.try_grow(next - self.bytes)
    } else {
      self.shrink(self.bytes - next);
      true
    }
  }
  #[cfg(feature = "wasi-http")]
  methods! {
    pub(super) fn take(&mut self) -> Self => Self { budget: self.budget.clone(), bytes: std::mem::take(&mut self.bytes) };
  }
  methods! {
    pub(super) fn release_all(&mut self) => { let bytes = std::mem::take(&mut self.bytes); self.budget.release_raw(bytes); };
  }
  #[cfg(feature = "wasi-http")]
  pub(super) fn absorb(&mut self, mut other: Self) {
    debug_assert!(Arc::ptr_eq(&self.budget.used, &other.budget.used));
    let bytes = std::mem::take(&mut other.bytes);
    self.bytes = self.bytes.saturating_add(bytes);
  }
}
#[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
impl Drop for HostHeapReservation {
  fn drop(&mut self) {
    self.release_all();
  }
}
#[cfg(any(feature = "wasi-http", feature = "bridge-http"))]
#[inline]
pub(super) fn is_blocked_ip_for_wasi_policy(ip: IpAddr, allow_loopback: bool, block_private_ips: bool) -> bool {
  cordis_http::is_blocked_ip_for_policy(ip, allow_loopback, block_private_ips)
}
#[cfg(not(any(feature = "wasi-http", feature = "bridge-http")))]
pub(super) fn is_blocked_ip_for_wasi_policy(ip: IpAddr, allow_loopback: bool, block_private_ips: bool) -> bool {
  match ip {
    IpAddr::V4(v4) => {
      if v4.is_loopback() {
        return !allow_loopback;
      }
      if v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast() || v4.is_link_local() {
        return true;
      }
      if block_private_ips {
        let [a, b, _, _] = v4.octets();
        return v4.is_private() || (a == 100 && (64..=127).contains(&b)) || a == 0;
      }
      false
    }
    IpAddr::V6(v6) => {
      if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_blocked_ip_for_wasi_policy(IpAddr::V4(mapped), allow_loopback, block_private_ips);
      }
      if v6.is_loopback() {
        return !allow_loopback;
      }
      if v6.is_unspecified() || v6.is_multicast() || ((v6.segments()[0] & 0xffc0) == 0xfe80) {
        return true;
      }
      block_private_ips && ((v6.segments()[0] & 0xfe00) == 0xfc00)
    }
  }
}
#[cfg(any(feature = "wasi-http", feature = "bridge-http"))]
#[inline]
pub(super) fn is_blocked_hostname_for_wasi_policy(host: &str, allow_loopback: bool, block_private_ips: bool) -> bool {
  cordis_http::is_blocked_hostname_for_policy(host, allow_loopback, block_private_ips)
}
#[cfg(not(any(feature = "wasi-http", feature = "bridge-http")))]
pub(super) fn is_blocked_hostname_for_wasi_policy(host: &str, allow_loopback: bool, block_private_ips: bool) -> bool {
  let trimmed = host.trim().trim_end_matches('.');
  bail_if!(trimmed.is_empty(), true);
  if trimmed.eq_ignore_ascii_case("localhost") || trimmed.ends_with(".localhost") || trimmed.ends_with(".LOCALHOST") {
    return !allow_loopback;
  }
  block_private_ips && (trimmed.ends_with(".local") || trimmed.ends_with(".internal") || trimmed.eq_ignore_ascii_case("metadata.google.internal") || trimmed.eq_ignore_ascii_case("metadata"))
}
pub(super) struct WasiDnsPolicy {
  pub(super) allow_ip_name_lookup: bool,
  pub(super) allowed_dns_hosts: HashSet<String>,
  pub(super) allow_loopback: bool,
  pub(super) block_private_ips: bool,
}
impl WasiDnsPolicy {
  pub(super) fn is_host_allowed(&self, host: &str) -> bool {
    bail_if!(!self.allow_ip_name_lookup || self.allowed_dns_hosts.is_empty(), false);
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']').trim_end_matches('.');
    bail_if!(trimmed.is_empty(), false);
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
      bail_if!(is_blocked_ip_for_wasi_policy(ip, self.allow_loopback, self.block_private_ips), false);
    } else {
      bail_if!(is_blocked_hostname_for_wasi_policy(trimmed, self.allow_loopback, self.block_private_ips), false);
    }
    if trimmed.bytes().all(|b| !b.is_ascii_uppercase()) { self.allowed_dns_hosts.contains(trimmed) } else { self.allowed_dns_hosts.contains(&trimmed.to_ascii_lowercase()) }
  }
  #[inline]
  pub(super) fn is_resolved_ip_allowed(&self, ip: IpAddr) -> bool {
    !is_blocked_ip_for_wasi_policy(ip, self.allow_loopback, self.block_private_ips)
  }
}
#[derive(Default)]
pub(super) struct WasiResourceTracker {
  pollables: HashSet<u32>,
  io_errors: HashSet<u32>,
  dir_entry_streams: HashSet<u32>,
  transient_in_streams: HashSet<u32>,
  transient_out_streams: HashSet<u32>,
  udp_in_streams: HashSet<u32>,
  udp_out_streams: HashSet<u32>,
  dns_streams: HashSet<u32>,
  tcp_sockets: HashSet<u32>,
  udp_sockets: HashSet<u32>,
  output_write_budgets: HashMap<u32, usize>,
  retained_handles: HashSet<u32>,
  active: bool,
}
impl WasiResourceTracker {
  #[inline]
  pub(super) fn is_active(&self) -> bool {
    self.active
  }
  #[inline]
  pub(super) fn retained_count(&self) -> usize {
    self.retained_handles.len()
  }
  #[inline]
  pub(super) fn track_retained(&mut self, rep: u32) {
    self.retained_handles.insert(rep);
  }
  #[inline]
  pub(super) fn untrack_retained(&mut self, rep: u32) {
    when!(!self.retained_handles.is_empty() => { self.retained_handles.remove(&rep); });
  }
  #[inline]
  pub(super) fn track_pollable(&mut self, rep: u32) {
    self.pollables.insert(rep);
    self.active = true;
  }
  #[inline]
  pub(super) fn untrack_pollable(&mut self, rep: u32) {
    when!(!self.pollables.is_empty() => { self.pollables.remove(&rep); });
    self.untrack_retained(rep);
  }
  #[inline]
  pub(super) fn track_io_error(&mut self, rep: u32) {
    self.io_errors.insert(rep);
    self.active = true;
  }
  #[inline]
  pub(super) fn untrack_io_error(&mut self, rep: u32) {
    when!(!self.io_errors.is_empty() => { self.io_errors.remove(&rep); });
  }
  #[inline]
  pub(super) fn track_dir_entry_stream(&mut self, rep: u32) {
    self.dir_entry_streams.insert(rep);
    self.active = true;
  }
  #[inline]
  pub(super) fn untrack_dir_entry_stream(&mut self, rep: u32) {
    when!(!self.dir_entry_streams.is_empty() => { self.dir_entry_streams.remove(&rep); });
  }
  #[inline]
  pub(super) fn track_tcp(&mut self, rep: u32) {
    self.tcp_sockets.insert(rep);
    self.active = true;
  }
  #[inline]
  pub(super) fn untrack_tcp(&mut self, rep: u32) {
    self.tcp_sockets.remove(&rep);
  }
  #[inline]
  pub(super) fn track_transient_in(&mut self, rep: u32) {
    self.transient_in_streams.insert(rep);
    self.active = true;
  }
  #[inline]
  pub(super) fn track_transient_out(&mut self, rep: u32) {
    self.transient_out_streams.insert(rep);
    self.active = true;
  }
  #[inline]
  pub(super) fn track_tcp_streams(&mut self, in_rep: u32, out_rep: u32) {
    self.transient_in_streams.insert(in_rep);
    self.transient_out_streams.insert(out_rep);
    self.active = true;
  }
  #[inline]
  pub(super) fn untrack_input_stream(&mut self, rep: u32) {
    if !self.transient_in_streams.is_empty() && self.transient_in_streams.remove(&rep) {
      return;
    }
    self.untrack_retained(rep);
  }
  #[inline]
  pub(super) fn untrack_output_stream(&mut self, rep: u32) {
    when!(!self.output_write_budgets.is_empty() => { self.output_write_budgets.remove(&rep); });
    if !self.transient_out_streams.is_empty() && self.transient_out_streams.remove(&rep) {
      return;
    }
    self.untrack_retained(rep);
  }
  #[inline]
  pub(super) fn set_output_write_budget(&mut self, rep: u32, budget: usize) {
    self.output_write_budgets.insert(rep, budget);
    self.active = true;
  }
  #[inline]
  pub(super) fn output_write_budget(&self, rep: u32) -> Option<usize> {
    if self.output_write_budgets.is_empty() { None } else { self.output_write_budgets.get(&rep).copied() }
  }
  #[inline]
  pub(super) fn consume_output_write_budget(&mut self, rep: u32, written: usize) {
    when!(!self.output_write_budgets.is_empty() => {
      if let Some(rem) = self.output_write_budgets.get_mut(&rep) {
        *rem = rem.saturating_sub(written);
      }
    });
  }
  #[inline]
  pub(super) fn clear_output_write_budget(&mut self, rep: u32) {
    when!(!self.output_write_budgets.is_empty() => { self.output_write_budgets.remove(&rep); });
  }
  #[inline]
  pub(super) fn track_udp(&mut self, rep: u32) {
    self.udp_sockets.insert(rep);
    self.active = true;
  }
  #[inline]
  pub(super) fn untrack_udp(&mut self, rep: u32) {
    self.udp_sockets.remove(&rep);
  }
  #[inline]
  pub(super) fn track_udp_streams(&mut self, in_rep: u32, out_rep: u32) {
    self.udp_in_streams.insert(in_rep);
    self.udp_out_streams.insert(out_rep);
    self.active = true;
  }
  #[inline]
  pub(super) fn untrack_udp_in(&mut self, rep: u32) {
    self.udp_in_streams.remove(&rep);
  }
  #[inline]
  pub(super) fn untrack_udp_out(&mut self, rep: u32) {
    self.udp_out_streams.remove(&rep);
  }
  #[inline]
  pub(super) fn track_dns(&mut self, rep: u32) {
    self.dns_streams.insert(rep);
    self.active = true;
  }
  #[inline]
  pub(super) fn untrack_dns(&mut self, rep: u32) {
    self.dns_streams.remove(&rep);
  }
  pub(super) fn reset_pollables(&mut self, table: &mut wasmtime_wasi::ResourceTable) {
    use wasmtime::component::Resource;
    use wasmtime_wasi::p2::bindings::io;
    for rep in self.pollables.drain() {
      let res = table.delete(Resource::<io::poll::Pollable>::new_own(rep));
      debug_assert!(!matches!(res, Err(wasmtime_wasi::ResourceTableError::HasChildren)), "WASI pollable {rep} still had active children during reset");
    }
  }
  pub(super) fn reset(&mut self, table: &mut wasmtime_wasi::ResourceTable) {
    use wasmtime::component::Resource;
    use wasmtime_wasi::p2::bindings::{filesystem, io, sockets};
    macro_rules! drain_delete {
      ($set:expr, $ty:ty) => {
        for rep in $set.drain() {
          let res = table.delete(Resource::<$ty>::new_own(rep));
          debug_assert!(!matches!(res, Err(wasmtime_wasi::ResourceTableError::HasChildren)), "WASI transient resource {rep} still had active children during reset");
        }
      };
    }
    // Tear down in strict child-before-parent topological order:
    // 1. Pollables subscribed to streams, clocks, sockets, or DNS resolve streams.
    self.reset_pollables(table);
    // 2. Leaf transient resources (stream errors and directory entry streams).
    drain_delete!(self.io_errors, io::error::Error);
    drain_delete!(self.dir_entry_streams, filesystem::types::DirectoryEntryStream);
    // 3. Child streams derived from TCP/UDP sockets, filesystem descriptors, and DNS lookups.
    drain_delete!(self.transient_in_streams, io::streams::InputStream);
    drain_delete!(self.transient_out_streams, io::streams::OutputStream);
    drain_delete!(self.udp_in_streams, sockets::udp::IncomingDatagramStream);
    drain_delete!(self.udp_out_streams, sockets::udp::OutgoingDatagramStream);
    drain_delete!(self.dns_streams, sockets::ip_name_lookup::ResolveAddressStream);
    // 4. Parent sockets. (Cacheable `Network`, stdio, terminal, and `Descriptor` handles are
    //    tracked in `retained_handles` and preserved across pooled invocations until high-water mark.)
    drain_delete!(self.tcp_sockets, sockets::tcp::TcpSocket);
    drain_delete!(self.udp_sockets, sockets::udp::UdpSocket);
    self.output_write_budgets.clear();
    self.active = false;
  }
}
def_struct! {
  pub struct WasmStoreState {
    pub(super) limits: TrackingStoreLimits, pub(super) wasi_ctx: wasmtime_wasi::WasiCtx, pub(super) wasi_table: wasmtime_wasi::ResourceTable,
    pub(super) wasi_dns_policy: WasiDnsPolicy, pub(super) has_bind_addrs: bool, pub(super) allow_outbound_udp: bool, pub(super) wasi_resources: WasiResourceTracker, pub(super) max_wasi_resources: usize,
    #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))] pub(super) host_heap_budget: HostHeapBudget,
    #[cfg(feature = "wasi-http")] pub(super) wasi_http: wasi_http::WasiHttpHostState, #[cfg(feature = "wasi-http")] pub(super) wasi_http_tasks: wasi_http::WasiHttpTaskTracker, #[cfg(feature = "wasi-cloud")] pub(super) wasi_cloud_resources: wasi_cloud::WasiCloudResourceTracker, #[cfg(feature = "wasi-cloud")] pub(super) kv_store: Option<crate::stores::KvStore>, #[cfg(feature = "wasi-cloud")] pub(super) variables_store: Option<crate::stores::VariablesStore>, pub(super) stdout_stream: BoundedStdioStream, pub(super) stderr_stream: BoundedStdioStream, pub(super) stdio_enabled: bool, pub(super) max_stdio_line_bytes: usize, pub(super) max_stdio_buffer_bytes: usize,
    pub(super) max_payload_bytes: usize, pub(super) max_host_calls: Option<u32>, pub(super) host_call_fuel_cost: u64, pub(super) log_sink: Option<WasmLogSink>, pub(super) ctx: Context,
    pub(super) root_ctx: Context, pub(super) wire: Option<Arc<Wire>>, pub(super) inject: Inject, pub(super) caller_context: Arc<WasmRpcCallerContext>,
    pub(super) event_delivery: Arc<super::engine::LazyEventDelivery>, pub(super) observer: Option<WasmPluginObserver>, pub(super) slot_id: u64,
    pub(super) resources: Arc<PluginResourceRegistry>, pub(super) last_service: Option<(Arc<str>, Arc<WasmRpcService>)>, pub(super) service_cache: HashMap<String, Arc<WasmRpcService>>,
    pub(super) service_cache_epoch: (u64, u64), pub(super) host_calls_used: Arc<AtomicU32>, pub(super) pending_wasi_fuel: AtomicU64, pub(super) invocation_fuel_budget: Option<u64>, pub(super) tick_epoch: Arc<AtomicU64>,
    pub(super) deadline_tick: u64, pub(super) aborted: Option<Arc<AtomicBool>>, pub(super) ignore_abort: bool,
  }
}
impl wasmtime_wasi::WasiView for WasmStoreState {
  methods! { fn ctx(&mut self) -> wasmtime_wasi::WasiCtxView<'_> => wasmtime_wasi::WasiCtxView { ctx: &mut self.wasi_ctx, table: &mut self.wasi_table }; }
}
impl Drop for WasmStoreState {
  fn drop(&mut self) {
    self.flush_stdio();
  }
}
def_struct! {
  pub(super) struct StoreInstanceContext {
    pub(super) ctx: Context, pub(super) root_ctx: Context, pub(super) wire: Option<Arc<Wire>>, pub(super) event_delivery: Arc<super::engine::LazyEventDelivery>,
    pub(super) handle_slot: Option<WasmPluginHandleSlot>, pub(super) resources: Arc<PluginResourceRegistry>, pub(super) aborted: Option<Arc<AtomicBool>>,
  }
}
impl WasmStoreState {
  methods! { pub(super) fn current_memory_bytes(&self) -> usize => self.limits.current_memory_bytes; }
  pub(super) fn new(spec: &super::engine::ComponentSpec, inst: StoreInstanceContext) -> Result<Self, WasmHostError> {
    let (wp, limits, slot_id) = (&spec.wasi_policy, &spec.limits, inst.resources.alloc_slot_id());
    let max_buf = wp.max_stdio_buffer_bytes.unwrap_or(limits.effective_max_stdio_buffer_bytes()).min(limits.effective_max_stdio_buffer_bytes());
    let max_line = wp.max_stdio_line_bytes.unwrap_or(limits.effective_max_stdio_line_bytes()).min(limits.effective_max_stdio_line_bytes()).min(max_buf);
    let (allow_out, allow_err) = (wp.effective_allow_stdout() && max_buf > 0 && max_line > 0, wp.effective_allow_stderr() && max_buf > 0 && max_line > 0);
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
    let (stdout_stream, stderr_stream) = (make_stdio(allow_out, |b, s| b.stdout(s)), make_stdio(allow_err, |b, s| b.stderr(s)));
    when!(!wp.args.is_empty() => wb.args(&wp.args));
    if !wp.env.is_empty() {
      let env: Vec<(&str, &str)> = wp.env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
      wb.envs(&env);
    }
    when!(!wp.allow_wall_clock => wb.wall_clock(DeniedWallClock));
    when!(!wp.allow_monotonic_clock => wb.monotonic_clock(DeniedMonotonicClock));
    for mount in &wp.preopened_dirs {
      let canon_host =
        std::fs::canonicalize(&mount.host_path).map_err(|e| WasmHostError::CapabilityDenied(format!("failed to canonicalize WASI preopened host directory {:?}: {e}", mount.host_path)))?;
      bail_if!(!canon_host.is_dir(), Err(WasmHostError::CapabilityDenied(format!("WASI preopened host path {:?} is not a directory", mount.host_path))));
      let perms = match mount.mode {
        WasmWasiPreopenMode::ReadOnly => FsPerms::ReadOnly,
        WasmWasiPreopenMode::ReadWrite => FsPerms::ReadWrite,
      };
      wb.preopened_dir(&canon_host, &mount.guest_path, perms)
        .map_err(|e| WasmHostError::CapabilityDenied(format!("failed to configure WASI preopened directory {:?} -> {:?}: {e}", mount.host_path, mount.guest_path)))?;
    }
    let allowed_socket_addrs: Arc<HashSet<SocketAddr>> = Arc::new(wp.allowed_socket_addrs.iter().filter_map(|s| s.parse::<SocketAddr>().ok()).collect());
    let allowed_bind_addrs: Arc<HashSet<SocketAddr>> = Arc::new(wp.allowed_bind_addrs.iter().filter_map(|s| s.parse::<SocketAddr>().ok()).collect());
    let has_bind_addrs = !allowed_bind_addrs.is_empty();
    let allow_outbound_udp = wp.allow_udp && !allowed_socket_addrs.is_empty();
    let (allow_tcp, allow_udp, allow_loopback, block_private_ips) = (wp.allow_tcp, wp.allow_udp, wp.allow_loopback, wp.block_private_ips);
    wb.allow_tcp(allow_tcp).allow_udp(allow_udp).allow_ip_name_lookup(wp.allow_ip_name_lookup).socket_addr_check(move |addr, reason| {
      let (outbound, bind) = (Arc::clone(&allowed_socket_addrs), Arc::clone(&allowed_bind_addrs));
      Box::pin(async move {
        let is_implicit_bind = addr.ip().is_unspecified() && addr.port() == 0;
        let matches_bind = || !bind.is_empty() && (bind.contains(&addr) || bind.contains(&SocketAddr::new(addr.ip(), 0)));
        let matches_outbound = || !outbound.is_empty() && outbound.contains(&addr);
        match reason {
          SocketAddrUse::TcpConnect => allow_tcp && !is_blocked_ip_for_wasi_policy(addr.ip(), allow_loopback, block_private_ips) && matches_outbound(),
          SocketAddrUse::TcpBind => {
            if is_implicit_bind {
              allow_tcp && (!outbound.is_empty() || matches_bind())
            } else {
              allow_tcp && !is_blocked_ip_for_wasi_policy(addr.ip(), allow_loopback, block_private_ips) && matches_bind()
            }
          }
          SocketAddrUse::TcpListen | SocketAddrUse::TcpAccept => allow_tcp && (is_implicit_bind || !is_blocked_ip_for_wasi_policy(addr.ip(), allow_loopback, block_private_ips)) && matches_bind(),
          SocketAddrUse::UdpSend | SocketAddrUse::UdpReceive => allow_udp && !is_blocked_ip_for_wasi_policy(addr.ip(), allow_loopback, block_private_ips) && matches_outbound(),
          SocketAddrUse::UdpBind => {
            if is_implicit_bind {
              allow_udp && (!outbound.is_empty() || matches_bind())
            } else {
              allow_udp && !is_blocked_ip_for_wasi_policy(addr.ip(), allow_loopback, block_private_ips) && matches_bind()
            }
          }
        }
      })
    });
    let wasi_dns_policy = WasiDnsPolicy {
      allow_ip_name_lookup: wp.allow_ip_name_lookup,
      allowed_dns_hosts: wp.allowed_dns_hosts.iter().map(|h| h.trim().trim_end_matches('.').to_ascii_lowercase()).collect(),
      allow_loopback,
      block_private_ips,
    };
    let (store_limits, invocation_fuel_budget, max_wasi_resources) = (TrackingStoreLimits::new(limits.build_store_limits()), limits.effective_init_fuel(), limits.max_wasi_resources.max(1));
    let (max_payload_bytes, max_host_calls, host_call_fuel_cost) = (limits.max_payload_bytes, limits.max_host_calls, limits.host_call_fuel_cost.unwrap_or(0));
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
    #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
    let host_heap_budget = HostHeapBudget::new(limits.max_wasi_http_host_bytes);
    Ok(Self {
      limits: store_limits,
      wasi_ctx: wb.build(),
      wasi_table,
      wasi_dns_policy,
      has_bind_addrs,
      allow_outbound_udp,
      wasi_resources: WasiResourceTracker::default(),
      max_wasi_resources,
      #[cfg(feature = "wasi-http")]
      wasi_http: spec.wasi_http.clone(),
      #[cfg(feature = "wasi-http")]
      wasi_http_tasks: wasi_http::WasiHttpTaskTracker::new(host_heap_budget.clone()),
      #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
      host_heap_budget,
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
      pending_wasi_fuel: AtomicU64::new(0),
      invocation_fuel_budget,
      tick_epoch: Arc::clone(&spec.tick_epoch),
      deadline_tick: u64::MAX,
      aborted: inst.aborted,
      ignore_abort: false,
    })
  }
  methods! { pub(super) fn plugin_name(&self) -> &str => self.caller_context.plugin_name().unwrap_or(""); }
  pub(super) fn set_active_event_hops(&mut self, h: u8) {
    self.caller_context.set_active_event_hops(h);
  }
  pub(super) fn set_reapply(&mut self, reapply: bool) {
    self.caller_context.set_reapply(reapply);
  }
  methods! { pub(super) fn reset_host_call_budget(&mut self, fuel_budget: Option<u64>) => { self.host_calls_used.store(0, Ordering::Relaxed); self.pending_wasi_fuel.store(0, Ordering::Relaxed); self.invocation_fuel_budget = fuel_budget; }; }
  #[inline]
  pub(super) fn charge_wasi_host_call(&self, import_name: &str) -> wasmtime::Result<()> {
    if let Some(limit) = self.max_host_calls {
      let prev = self.host_calls_used.fetch_add(1, Ordering::Relaxed);
      bail_if!(prev >= limit, Err(wasmtime::Error::msg(format!("WASM host call limit exceeded ({limit}) in {import_name}"))));
    }
    if self.host_call_fuel_cost > 0 {
      let prev = self.pending_wasi_fuel.fetch_add(self.host_call_fuel_cost, Ordering::Relaxed);
      if let Some(budget) = self.invocation_fuel_budget
        && prev.saturating_add(self.host_call_fuel_cost) > budget
      {
        return Err(wasmtime::Error::from(Trap::OutOfFuel));
      }
    }
    Ok(())
  }
  #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
  #[inline]
  pub(super) fn host_heap_used_bytes(&self) -> usize {
    self.host_heap_budget.used()
  }
  #[cfg(feature = "wasi-http")]
  #[inline]
  pub(super) fn reset_wasi_http_state(&mut self) {
    when!(self.wasi_http_tasks.is_active() => self.wasi_http_tasks.reset(&mut self.wasi_table));
  }
  #[cfg(feature = "wasi-cloud")]
  #[inline]
  pub(super) fn live_wasi_cloud_handles(&self) -> usize {
    self.wasi_cloud_resources.live_handles()
  }
  #[inline]
  pub(super) fn total_retained_wasi_handles(&self) -> usize {
    let base = self.wasi_resources.retained_count().max(self.wasi_table.len());
    #[cfg(feature = "wasi-cloud")]
    {
      base.max(self.wasi_cloud_resources.live_handles())
    }
    #[cfg(not(feature = "wasi-cloud"))]
    {
      base
    }
  }
  pub(super) fn reset_transient_wasi_state(&mut self) {
    // Delete tracked pollables first so any pollable subscribed to a WASI HTTP stream
    // is removed before `reset_wasi_http_state` deletes its parent stream.
    when!(self.wasi_resources.is_active() => self.wasi_resources.reset_pollables(&mut self.wasi_table));
    #[cfg(feature = "wasi-http")]
    self.reset_wasi_http_state();
    when!(self.wasi_resources.is_active() => self.wasi_resources.reset(&mut self.wasi_table));
  }
  methods! {
    pub fn ctx(&self) -> &Context => &self.ctx;
    pub fn inject(&self) -> &Inject => &self.inject;
  }
  pub(super) fn emit_stdio_lines(sink: &WasmLogSink, plugin: &str, level: WasmLogLevel, bytes: &[u8], max_line: usize) {
    bail_if!(bytes.is_empty() || max_line == 0);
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
    bail_if!(!self.stdio_enabled || (!self.stdout_stream.is_non_empty() && !self.stderr_stream.is_non_empty()), None);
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
  methods! { pub(super) fn flush_stdio_and_take_stderr_excerpt(&mut self) -> Option<String> => self.flush_stdio_inner(true); }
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
    bail_if!(!self.inject.contains(service), Err(self.caller_context.deny("service", service, "inject")));
    when!(self.caller_context.capability_source() == CapabilitySource::Manifest => self.caller_context.check_set("service", service, "inject", |c| &c.allowed_inject)?);
    Ok(())
  }
  methods! { pub(super) fn cached_wire_ref(&mut self) -> Option<&Wire> => { when!(self.wire.is_none() => self.wire = Wire::for_context(&self.root_ctx).ok()); self.wire.as_deref() }; }
  #[inline]
  pub(super) fn sync_service_cache_epoch(&mut self) -> bool {
    let ctx_epoch = self.resources.service_epoch();
    if ctx_epoch == UNCACHED_SERVICE_EPOCH {
      when!(self.last_service.is_some() || !self.service_cache.is_empty() => { self.last_service = None; self.service_cache.clear(); });
      self.service_cache_epoch = (ctx_epoch, 0);
      return false;
    }
    let wire_epoch = self.cached_wire_ref().map_or(0, |w| w.service_epoch());
    let cur = (ctx_epoch, wire_epoch);
    when!(self.service_cache_epoch != cur => { self.last_service = None; self.service_cache.clear(); self.service_cache_epoch = cur; });
    true
  }
  pub(super) fn resolve_rpc_service(&mut self, service: &str) -> Result<Arc<WasmRpcService>, String> {
    self.resources.ensure_service_listener(&self.ctx);
    let cacheable = self.sync_service_cache_epoch();
    if cacheable && let Some(svc) = self.lookup_cached_service(service).cloned() {
      if self.last_service.as_ref().is_none_or(|(k, _)| k.as_ref() != service) {
        self.last_service = Some((Arc::from(service), Arc::clone(&svc)));
      }
      return Ok(svc);
    }
    let resolved = self.ctx.get_named::<WasmRpcService>(service).map(|svc| svc.into_inner()).or_else(|| self.cached_wire_ref().and_then(|wire| wire.get_service(service)));
    if let Some(svc) = resolved {
      when!(cacheable => { self.last_service = Some((Arc::from(service), Arc::clone(&svc))); self.service_cache.insert(service.to_owned(), Arc::clone(&svc)); });
      return Ok(svc);
    }
    Err(format!("service \"{service}\" is not registered"))
  }
  #[inline]
  fn lookup_cached_service(&self, service: &str) -> Option<&Arc<WasmRpcService>> {
    if let Some((k, svc)) = &self.last_service
      && k.as_ref() == service
    {
      Some(svc)
    } else {
      self.service_cache.get(service)
    }
  }
  #[inline]
  fn dispatch_rpc_sync_or_future(&self, svc: &WasmRpcService, method: &str, payload: &[u8]) -> WasmRpcOutput {
    if let Some(res) = svc.dispatch_sync_borrowed(&self.caller_context, method, payload) {
      return WasmRpcOutput::Ready(res.and_then(|resp| self.check_payload_size(resp.len()).map(|()| resp)));
    }
    match svc.dispatch_with_context(&self.caller_context, method, payload.to_vec()) {
      WasmRpcOutput::Ready(res) => WasmRpcOutput::Ready(res.and_then(|resp| self.check_payload_size(resp.len()).map(|()| resp))),
      WasmRpcOutput::Future(fut) => WasmRpcOutput::Future(fut),
    }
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
  pub(super) fn warn_sink(&self, msg: &str) {
    when!(let Some(sink) = &self.log_sink => sink(self.plugin_name(), WasmLogLevel::Warn, msg));
  }
  methods! { pub(super) fn validate_host_subscribe(&self, topic: &str) -> Result<(), String> => { self.check_ident_len("event topic", topic)?; self.caller_context.check_event_capability(topic) }; }
  pub(super) fn host_subscribe_validated(&mut self, topic: String) -> Result<(), String> {
    let event_tx = self.event_delivery.ensure_started()?;
    self.resources.subscribe(self.slot_id, &self.root_ctx, topic, event_tx, self.observer.clone())
  }
  pub(super) fn validate_host_emit(&self, topic: &str, payload_len: usize) -> Result<u8, String> {
    self
      .check_ident_len("event topic", topic)
      .and_then(|()| self.caller_context.check_event_capability(topic))
      .and_then(|()| self.check_payload_size(payload_len))
      .and_then(|()| self.caller_context.next_event_hops(topic))
      .inspect_err(|err| self.warn_sink(err))
  }
  pub(super) fn ensure_wire_init(&mut self) {
    when!(self.wire.is_none() => self.wire = Wire::for_context(&self.root_ctx).ok());
  }
  pub(super) fn host_emit_slice(&self, wire: Option<&Wire>, topic: &str, payload: &[u8], next_hops: u8) -> Result<u32, String> {
    let Some(wire) = wire else {
      let err = "event wire is unavailable for this plugin context".to_owned();
      self.warn_sink(&err);
      return Err(err);
    };
    wire.publish_slice(&self.root_ctx, topic, payload, next_hops).inspect_err(|err| self.warn_sink(err))
  }
  pub(super) fn validate_host_provide(&self, service: &str) -> Result<(), String> {
    self.check_ident_len("service name", service)?;
    bail_if!(service.trim().is_empty(), Err("service name cannot be empty".into()));
    self.caller_context.check_provide_capability(service)?;
    bail_if!(self.caller_context.plugin_handle().is_none(), Err("cannot provide a service outside a running plugin fiber".into()));
    Ok(())
  }
  pub(super) fn host_provide_validated(&mut self, service: String) -> Result<(), String> {
    let_or!(Some(handle_slot) = self.caller_context.plugin_handle().cloned() => return Err("cannot provide a service outside a running plugin fiber".into()));
    let service_name: Arc<str> = Arc::from(service.as_str());
    let rpc = Arc::new(WasmRpcService::new(service.clone(), move |method, payload| {
      let (slot, svc, m) = (handle_slot.clone(), Arc::clone(&service_name), method.to_owned());
      Box::pin(async move {
        let_or!(Some(handle) = slot.get() => return Err(format!("plugin providing service \"{svc}\" is not ready or has been disposed")));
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
pub(super) fn reconcile_wasi_fuel(store: &mut StoreContextMut<'_, WasmStoreState>) -> wasmtime::Result<()> {
  let state = store.data();
  bail_if!(state.pending_wasi_fuel.load(Ordering::Relaxed) == 0, Ok(()));
  let pending = state.pending_wasi_fuel.swap(0, Ordering::Relaxed);
  bail_if!(pending == 0, Ok(()));
  let has_budget = state.invocation_fuel_budget.is_some();
  if let Ok(remaining) = store.get_fuel() {
    if has_budget {
      if remaining < pending {
        let _ = store.set_fuel(0);
        return Err(wasmtime::Error::from(Trap::OutOfFuel));
      }
      store.set_fuel(remaining - pending)?;
    } else {
      let _ = store.set_fuel(remaining.saturating_sub(pending));
    }
  }
  Ok(())
}
#[inline]
pub(super) fn charge_host_call(store: &mut StoreContextMut<'_, WasmStoreState>, import_name: &str) -> wasmtime::Result<Result<(), String>> {
  reconcile_wasi_fuel(store)?;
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
  macro_rules! wrap_str_op {
    ($name:literal, $validate:ident, $exec:ident) => {
      inst.func_wrap($name, |mut store, (arg,): (WasmStr,)| {
        when!(let Err(err) = charge_host_call(&mut store, $name)? => return Ok((Err(err),)));
        let owned = {
          let s = arg.to_str(&store)?;
          when!(let Err(err) = store.data().$validate(&s) => return Ok((Err(err),)));
          s.into_owned()
        };
        Ok((store.data_mut().$exec(owned),))
      })?;
    };
  }
  wrap_str_op!("subscribe", validate_host_subscribe, host_subscribe_validated);
  wrap_str_op!("provide", validate_host_provide, host_provide_validated);
  inst.func_wrap("emit", |mut store, (topic, payload): (WasmStr, WasmList<u8>)| {
    when!(let Err(err) = charge_host_call(&mut store, "emit")? => { store.data().warn_sink(&err); return Ok((Err(err),)); });
    store.data_mut().ensure_wire_init();
    let (topic_str, payload_slice, state) = (topic.to_str(&store)?, payload.as_le_slice(&store), store.data());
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
      let (payload_slice, state) = (payload.as_le_slice(&store), store.data());
      if let Some(svc) = cacheable.then(|| state.lookup_cached_service(&svc_str)).flatten() {
        // Services only enter `service_cache` after passing `validate_host_call` (ident len + capability).
        when!(let Err(err) = state.check_ident_len("rpc method name", &meth_str).and_then(|()| state.check_payload_size(payload_slice.len())) => ready_ret!(Ok((Err(err),))));
        match state.dispatch_rpc_sync_or_future(svc, &meth_str, payload_slice) {
          WasmRpcOutput::Ready(res) => ready_ret!(Ok((res,))),
          WasmRpcOutput::Future(fut) => (Some(fut), svc_str.into_owned(), meth_str.into_owned()),
        }
      } else {
        when!(let Err(err) = state.validate_host_call(&svc_str, &meth_str, payload_slice.len()) => ready_ret!(Ok((Err(err),))));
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
        let (payload_slice, state) = (payload.as_le_slice(&store), store.data());
        match state.dispatch_rpc_sync_or_future(&svc, &method_owned, payload_slice) {
          WasmRpcOutput::Ready(res) => ready_ret!(Ok((res,))),
          WasmRpcOutput::Future(fut) => fut,
        }
      }
    };
    Box::new(async move { Ok((store.data_mut().host_call_future(fut, &service_owned, &method_owned).await,)) })
  })?;
  Ok(())
}
