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
use cordis_integrity::fxhash::{FxHashMap, FxHashSet};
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
  pub(super) fn write_bytes(&self, bytes: &[u8]) {
    let (Some(buffer), Some(non_empty)) = (&self.buffer, &self.non_empty) else {
      return;
    };
    if bytes.is_empty() {
      return;
    }
    let (mut g, mut cursor) = (lock(buffer), bytes);
    while !cursor.is_empty() && g.bytes.len() < self.max_buffer_bytes {
      let (seg, nl, rest) = cursor.iter().position(|&b| b == b'\n').map_or((cursor, false, &[][..]), |p| (&cursor[..p], true, &cursor[p + 1..]));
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
macro_rules! fwd_limiter {
  (mut: $($fn:ident($($a:ident: $t:ty),*) -> $r:ty),+ $(,)?; ref: $($rfn:ident() -> $rr:ty),+ $(,)?) => {
    $(fn $fn(&mut self $(, $a: $t)*) -> $r { self.inner.$fn($($a),*) })+
    $(fn $rfn(&self) -> $rr { self.inner.$rfn() })+
  };
}
impl ResourceLimiter for TrackingStoreLimits {
  fn memory_growing(&mut self, current: usize, desired: usize, maximum: Option<usize>) -> wasmtime::Result<bool> {
    let allowed = self.inner.memory_growing(current, desired, maximum)?;
    if allowed {
      self.current_memory_bytes = self.current_memory_bytes.saturating_sub(current).saturating_add(desired);
    }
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
pub(super) struct HostHeapReservation {
  budget: HostHeapBudget,
  bytes: usize,
}
#[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
impl HostHeapBudget {
  pub(super) fn new(limit: usize) -> Self {
    Self { used: Arc::new(AtomicUsize::new(0)), limit: limit.max(1) }
  }
  #[inline]
  pub(super) fn used(&self) -> usize {
    self.used.load(Ordering::Acquire)
  }
  fn try_reserve_raw(&self, bytes: usize) -> bool {
    bytes == 0 || self.used.try_update(Ordering::AcqRel, Ordering::Acquire, |cur| cur.checked_add(bytes).filter(|&n| n <= self.limit)).is_ok()
  }
  fn release_raw(&self, bytes: usize) {
    if bytes > 0 {
      self.used.fetch_sub(bytes, Ordering::Release);
    }
  }
  pub(super) fn try_reserve(&self, bytes: usize) -> Option<HostHeapReservation> {
    self.try_reserve_raw(bytes).then(|| HostHeapReservation { budget: self.clone(), bytes })
  }
  #[cfg(feature = "wasi-http")]
  pub(super) fn empty_reservation(&self) -> HostHeapReservation {
    HostHeapReservation { budget: self.clone(), bytes: 0 }
  }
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
  pub(super) fn take(&mut self) -> Self {
    Self { budget: self.budget.clone(), bytes: std::mem::take(&mut self.bytes) }
  }
  pub(super) fn release_all(&mut self) {
    let bytes = std::mem::take(&mut self.bytes);
    self.budget.release_raw(bytes);
  }
  #[cfg(feature = "wasi-http")]
  pub(super) fn shrink(&mut self, sub: usize) {
    let actual = sub.min(self.bytes);
    if actual > 0 {
      self.bytes -= actual;
      self.budget.release_raw(actual);
    }
  }
  #[cfg(feature = "wasi-http")]
  pub(super) fn try_grow(&mut self, add: usize) -> bool {
    if add == 0 {
      return true;
    }
    let ok = self.budget.try_reserve_raw(add);
    if ok {
      self.bytes = self.bytes.saturating_add(add);
    }
    ok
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
  pub(super) fn absorb(&mut self, other: Self) {
    let mut other = other;
    debug_assert!(Arc::ptr_eq(&self.budget.used, &other.budget.used));
    self.bytes = self.bytes.saturating_add(std::mem::take(&mut other.bytes));
  }
}
#[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
impl Drop for HostHeapReservation {
  fn drop(&mut self) {
    self.release_all()
  }
}
pub(super) fn is_blocked_ip_for_wasi_policy(ip: IpAddr, allow_loopback: bool, block_private_ips: bool) -> bool {
  #[cfg(any(feature = "wasi-http", feature = "bridge-http"))]
  {
    cordis_http::is_blocked_ip_for_policy(ip, allow_loopback, block_private_ips)
  }
  #[cfg(not(any(feature = "wasi-http", feature = "bridge-http")))]
  match ip {
    IpAddr::V4(v4) => {
      if v4.is_loopback() {
        return !allow_loopback;
      }
      let [a, b, _, _] = v4.octets();
      v4.is_unspecified() || v4.is_broadcast() || v4.is_multicast() || v4.is_link_local() || (block_private_ips && (v4.is_private() || (a == 100 && (64..=127).contains(&b)) || a == 0))
    }
    IpAddr::V6(v6) => {
      if let Some(mapped) = v6.to_ipv4_mapped() {
        return is_blocked_ip_for_wasi_policy(IpAddr::V4(mapped), allow_loopback, block_private_ips);
      }
      if v6.is_loopback() {
        return !allow_loopback;
      }
      let seg0 = v6.segments()[0];
      v6.is_unspecified() || v6.is_multicast() || (seg0 & 0xffc0) == 0xfe80 || (block_private_ips && (seg0 & 0xfe00) == 0xfc00)
    }
  }
}
pub(super) fn is_blocked_hostname_for_wasi_policy(host: &str, allow_loopback: bool, block_private_ips: bool) -> bool {
  #[cfg(any(feature = "wasi-http", feature = "bridge-http"))]
  {
    cordis_http::is_blocked_hostname_for_policy(host, allow_loopback, block_private_ips)
  }
  #[cfg(not(any(feature = "wasi-http", feature = "bridge-http")))]
  {
    let trimmed = host.trim().trim_end_matches('.');
    if trimmed.is_empty() {
      return true;
    }
    if trimmed.eq_ignore_ascii_case("localhost") || crate::wasm_policy::ends_with_ascii_ci(trimmed, ".localhost") {
      return !allow_loopback;
    }
    block_private_ips
      && (crate::wasm_policy::ends_with_ascii_ci(trimmed, ".local")
        || crate::wasm_policy::ends_with_ascii_ci(trimmed, ".internal")
        || trimmed.eq_ignore_ascii_case("metadata.google.internal")
        || trimmed.eq_ignore_ascii_case("metadata"))
  }
}
pub(super) struct WasiDnsPolicy {
  pub(super) allow_ip_name_lookup: bool,
  pub(super) exact_dns_hosts: FxHashSet<String>,
  pub(super) wildcard_dns_suffixes: FxHashSet<String>,
  pub(super) allow_loopback: bool,
  pub(super) block_private_ips: bool,
}
struct WasiSocketRuleSet {
  exact: FxHashSet<SocketAddr>,
  rules: Vec<crate::manifest::SocketAddrRule>,
}
impl WasiSocketRuleSet {
  fn from_entries<'a>(entries: impl IntoIterator<Item = &'a String>) -> Self {
    let mut exact = FxHashSet::default();
    let mut rules = Vec::new();
    for raw in entries {
      if let Some(rule) = crate::manifest::SocketAddrRule::parse(raw) {
        if let Some(addr) = rule.exact_addr() {
          exact.insert(addr);
        } else if !rules.contains(&rule) {
          rules.push(rule);
        }
      }
    }
    Self { exact, rules }
  }
  #[inline]
  fn is_empty(&self) -> bool {
    self.exact.is_empty() && self.rules.is_empty()
  }
  #[inline]
  fn matches(&self, addr: SocketAddr) -> bool {
    self.exact.contains(&addr) || self.rules.iter().any(|r| r.matches(addr))
  }
}
pub(super) struct WasiSocketPolicy {
  allowed_socket_addrs: WasiSocketRuleSet,
  allowed_bind_addrs: WasiSocketRuleSet,
  allow_tcp: bool,
  allow_udp: bool,
  allow_loopback: bool,
  block_private_ips: bool,
  has_bind_addrs: bool,
  allow_outbound_tcp: bool,
  allow_outbound_udp: bool,
}
impl WasiSocketPolicy {
  #[inline]
  fn check(&self, addr: SocketAddr, reason: SocketAddrUse) -> bool {
    let (proto_ok, outbound_only, bind_only) = match reason {
      SocketAddrUse::TcpConnect => (self.allow_tcp, true, false),
      SocketAddrUse::TcpBind => (self.allow_tcp, false, false),
      SocketAddrUse::TcpListen | SocketAddrUse::TcpAccept => (self.allow_tcp, false, true),
      SocketAddrUse::UdpSend | SocketAddrUse::UdpReceive => (self.allow_udp, true, false),
      SocketAddrUse::UdpBind => (self.allow_udp, false, false),
    };
    if !proto_ok {
      return false;
    }
    let matches_bind = || !self.allowed_bind_addrs.is_empty() && (self.allowed_bind_addrs.matches(addr) || self.allowed_bind_addrs.matches(SocketAddr::new(addr.ip(), 0)));
    if outbound_only {
      !is_blocked_ip_for_wasi_policy(addr.ip(), self.allow_loopback, self.block_private_ips) && !self.allowed_socket_addrs.is_empty() && self.allowed_socket_addrs.matches(addr)
    } else if !bind_only && addr.ip().is_unspecified() && addr.port() == 0 {
      !self.allowed_socket_addrs.is_empty() || matches_bind()
    } else {
      (addr.ip().is_unspecified() || !is_blocked_ip_for_wasi_policy(addr.ip(), self.allow_loopback, self.block_private_ips)) && matches_bind()
    }
  }
}
pub(super) struct CompiledWasiPolicy {
  pub(super) policy: crate::manifest::WasmWasiPolicy,
  max_stdio_line_bytes: usize,
  max_stdio_buffer_bytes: usize,
  allow_stdout: bool,
  allow_stderr: bool,
  stdio_enabled: bool,
  socket_policy: Option<Arc<WasiSocketPolicy>>,
  dns_policy: Arc<WasiDnsPolicy>,
}
impl CompiledWasiPolicy {
  pub(super) fn new(policy: crate::manifest::WasmWasiPolicy, limits: &crate::limits::WasmResourceLimits) -> Self {
    let max_stdio_buffer_bytes = policy.max_stdio_buffer_bytes.unwrap_or(limits.effective_max_stdio_buffer_bytes()).min(limits.effective_max_stdio_buffer_bytes());
    let max_stdio_line_bytes = policy.max_stdio_line_bytes.unwrap_or(limits.effective_max_stdio_line_bytes()).min(limits.effective_max_stdio_line_bytes()).min(max_stdio_buffer_bytes);
    let (allow_stdout, allow_stderr) =
      (policy.effective_allow_stdout() && max_stdio_buffer_bytes > 0 && max_stdio_line_bytes > 0, policy.effective_allow_stderr() && max_stdio_buffer_bytes > 0 && max_stdio_line_bytes > 0);
    let socket_policy = (policy.allow_tcp || policy.allow_udp).then(|| {
      let allowed_socket_addrs = WasiSocketRuleSet::from_entries(&policy.allowed_socket_addrs);
      let allowed_bind_addrs = WasiSocketRuleSet::from_entries(&policy.allowed_bind_addrs);
      let has_bind_addrs = !allowed_bind_addrs.is_empty();
      let allow_outbound_tcp = policy.allow_tcp && !allowed_socket_addrs.is_empty();
      let allow_outbound_udp = policy.allow_udp && !allowed_socket_addrs.is_empty();
      Arc::new(WasiSocketPolicy {
        allowed_socket_addrs,
        allowed_bind_addrs,
        allow_tcp: policy.allow_tcp,
        allow_udp: policy.allow_udp,
        allow_loopback: policy.allow_loopback,
        block_private_ips: policy.block_private_ips,
        has_bind_addrs,
        allow_outbound_tcp,
        allow_outbound_udp,
      })
    });
    let (mut exact_dns_hosts, mut wildcard_dns_suffixes) = (FxHashSet::default(), FxHashSet::default());
    for h in &policy.allowed_dns_hosts {
      if let Some(norm) = crate::manifest::normalize_dns_host_entry(h) {
        if let Some(suffix) = norm.strip_prefix("*.") {
          wildcard_dns_suffixes.insert(suffix.to_owned());
        } else {
          exact_dns_hosts.insert(norm);
        }
      }
    }
    let dns_policy = Arc::new(WasiDnsPolicy {
      allow_ip_name_lookup: policy.allow_ip_name_lookup,
      exact_dns_hosts,
      wildcard_dns_suffixes,
      allow_loopback: policy.allow_loopback,
      block_private_ips: policy.block_private_ips,
    });
    Self { policy, max_stdio_line_bytes, max_stdio_buffer_bytes, allow_stdout, allow_stderr, stdio_enabled: allow_stdout || allow_stderr, socket_policy, dns_policy }
  }
}
#[derive(Default)]
pub(super) struct WasiTransientResourceTracker {
  sets: [FxHashSet<u32>; 11],
  active: bool,
}
impl WasiDnsPolicy {
  pub(super) fn is_host_allowed(&self, host: &str) -> bool {
    if !self.allow_ip_name_lookup || (self.exact_dns_hosts.is_empty() && self.wildcard_dns_suffixes.is_empty()) {
      return false;
    }
    let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']').trim_end_matches('.');
    if trimmed.is_empty() {
      return false;
    }
    let normalized: Cow<'_, str> = if trimmed.bytes().any(|b| b.is_ascii_uppercase()) { Cow::Owned(trimmed.to_ascii_lowercase()) } else { Cow::Borrowed(trimmed) };
    let blocked = match normalized.parse::<IpAddr>() {
      Ok(ip) => is_blocked_ip_for_wasi_policy(ip, self.allow_loopback, self.block_private_ips),
      Err(_) => is_blocked_hostname_for_wasi_policy(&normalized, self.allow_loopback, self.block_private_ips),
    };
    !blocked
      && (self.exact_dns_hosts.contains(normalized.as_ref())
        || (!self.wildcard_dns_suffixes.is_empty() && super::capability::dot_suffixes(normalized.as_ref()).any(|suffix| self.wildcard_dns_suffixes.contains(suffix))))
  }
  #[inline]
  pub(super) fn is_resolved_ip_allowed(&self, ip: IpAddr) -> bool {
    !is_blocked_ip_for_wasi_policy(ip, self.allow_loopback, self.block_private_ips)
  }
}
#[derive(Clone, Copy)]
#[repr(usize)]
pub(super) enum TransientKind {
  Pollable = 0,
  IoError = 1,
  DirStream = 2,
  InputStream = 3,
  OutputStream = 4,
  Descriptor = 5,
  UdpIn = 6,
  UdpOut = 7,
  Dns = 8,
  Tcp = 9,
  Udp = 10,
}
impl WasiTransientResourceTracker {
  #[inline]
  pub(super) fn is_active(&self) -> bool {
    self.active
  }
  #[inline]
  pub(super) fn track(&mut self, kind: TransientKind, rep: u32) {
    self.sets[kind as usize].insert(rep);
    self.active = true;
  }
  #[inline]
  pub(super) fn untrack(&mut self, kind: TransientKind, rep: u32) {
    self.sets[kind as usize].remove(&rep);
  }
  pub(super) fn reset_pollables(&mut self, table: &mut wasmtime_wasi::ResourceTable) {
    self.drain_kind::<wasmtime_wasi::p2::bindings::io::poll::Pollable>(TransientKind::Pollable, table)
  }
  fn drain_kind<T: 'static>(&mut self, kind: TransientKind, table: &mut wasmtime_wasi::ResourceTable) {
    for rep in self.sets[kind as usize].drain() {
      let res = table.delete(wasmtime::component::Resource::<T>::new_own(rep));
      debug_assert!(!matches!(res, Err(wasmtime_wasi::ResourceTableError::HasChildren)), "WASI transient resource {rep} still had active children during reset");
    }
  }
  pub(super) fn reset_remaining(&mut self, table: &mut wasmtime_wasi::ResourceTable) {
    use wasmtime_wasi::p2::bindings::{filesystem, io, sockets};
    // Strict child-before-parent topological order (pollables already reset before WASI HTTP reset):
    macro_rules! drain { ($($t:ty => $k:ident),+ $(,)?) => { $(self.drain_kind::<$t>(TransientKind::$k, table);)+ }; }
    drain!(
      io::error::Error => IoError,
      filesystem::types::DirectoryEntryStream => DirStream,
      io::streams::InputStream => InputStream,
      io::streams::OutputStream => OutputStream,
      filesystem::types::Descriptor => Descriptor,
      sockets::udp::IncomingDatagramStream => UdpIn,
      sockets::udp::OutgoingDatagramStream => UdpOut,
      sockets::ip_name_lookup::ResolveAddressStream => Dns,
      sockets::tcp::TcpSocket => Tcp,
      sockets::udp::UdpSocket => Udp,
    );
    self.active = false;
  }
}
pub struct WasmStoreState {
  pub(super) limits: TrackingStoreLimits,
  pub(super) wasi_ctx: wasmtime_wasi::WasiCtx,
  pub(super) wasi_table: wasmtime_wasi::ResourceTable,
  pub(super) wasi_dns_policy: Arc<WasiDnsPolicy>,
  pub(super) has_bind_addrs: bool,
  pub(super) allow_outbound_tcp: bool,
  pub(super) allow_outbound_udp: bool,
  pub(super) wasi_transient_resources: WasiTransientResourceTracker,
  #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
  pub(super) host_heap_budget: HostHeapBudget,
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
  pub(super) service_cache: FxHashMap<String, Arc<WasmRpcService>>,
  pub(super) service_cache_epoch: (u64, u64),
  pub(super) host_calls_used: Arc<AtomicU32>,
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
    let wp = &compiled.policy;
    let (max_buf, max_line, stdio_enabled) = (compiled.max_stdio_buffer_bytes, compiled.max_stdio_line_bytes, compiled.stdio_enabled);
    let mut wb = wasmtime_wasi::WasiCtxBuilder::new();
    let mut make_stdio = |allow: bool, attach: fn(&mut wasmtime_wasi::WasiCtxBuilder, BoundedStdioStream) -> &mut wasmtime_wasi::WasiCtxBuilder| {
      if !allow {
        return BoundedStdioStream::disabled();
      }
      let s = BoundedStdioStream::new(max_line, max_buf);
      attach(&mut wb, s.clone());
      s
    };
    let (stdout_stream, stderr_stream) = (make_stdio(compiled.allow_stdout, |b, s| b.stdout(s)), make_stdio(compiled.allow_stderr, |b, s| b.stderr(s)));
    let (ov_stdin, ov_args, ov_env) = match inst.wasi_overrides {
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
    if let Some(ov_env) = ov_env {
      let mut merged = wp.env.clone();
      merged.extend(ov_env);
      if !merged.is_empty() {
        let env: Vec<(&str, &str)> = merged.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
        wb.envs(&env);
      }
    } else if !wp.env.is_empty() {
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
    wb.allow_tcp(wp.allow_tcp).allow_udp(wp.allow_udp).allow_ip_name_lookup(wp.allow_ip_name_lookup);
    let (has_bind_addrs, allow_outbound_tcp, allow_outbound_udp) = match &compiled.socket_policy {
      Some(sp) => {
        let sp_check = Arc::clone(sp);
        wb.socket_addr_check(move |addr, reason| Box::pin(std::future::ready(sp_check.check(addr, reason))));
        (sp.has_bind_addrs, sp.allow_outbound_tcp, sp.allow_outbound_udp)
      }
      None => {
        wb.socket_addr_check(|_, _| Box::pin(std::future::ready(false)));
        (false, false, false)
      }
    };
    let wasi_dns_policy = Arc::clone(&compiled.dns_policy);
    let mut wasi_table = wasmtime_wasi::ResourceTable::new();
    wasi_table.set_max_capacity(limits.max_wasi_resources.max(1));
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
      limits: TrackingStoreLimits::new(limits.build_store_limits()),
      wasi_ctx: wb.build(),
      wasi_table,
      wasi_dns_policy,
      has_bind_addrs,
      allow_outbound_tcp,
      allow_outbound_udp,
      wasi_transient_resources: WasiTransientResourceTracker::default(),
      #[cfg(feature = "wasi-http")]
      wasi_http: spec.wasi_http.clone(),
      #[cfg(feature = "wasi-http")]
      wasi_http_tasks: wasi_http::WasiHttpTaskTracker::new(host_heap_budget.clone(), limits.max_wasi_http_resources.clamp(1, limits.max_wasi_resources.max(1))),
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
  pub(super) fn plugin_name(&self) -> &str {
    self.caller_context.plugin_name().unwrap_or("")
  }
  pub(super) fn set_active_event_hops(&mut self, h: u8) {
    self.caller_context.set_active_event_hops(h)
  }
  pub(super) fn set_reapply(&mut self, reapply: bool) {
    self.caller_context.set_reapply(reapply)
  }
  pub(super) fn reset_host_call_budget(&mut self, fuel_budget: Option<u64>) {
    self.host_calls_used.store(0, Ordering::Relaxed);
    self.pending_wasi_fuel.store(0, Ordering::Relaxed);
    self.invocation_fuel_budget = fuel_budget;
  }
  #[cfg(any(feature = "wasi-http", feature = "wasi-cloud"))]
  #[inline]
  pub(super) fn host_heap_used_bytes(&self) -> usize {
    self.host_heap_budget.used()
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
  #[inline]
  pub(super) fn live_wasi_handles(&self) -> usize {
    self.wasi_table.len()
  }
  pub fn ctx(&self) -> &Context {
    &self.ctx
  }
  pub fn inject(&self) -> &Inject {
    &self.inject
  }
  pub(super) fn flush_stdio(&mut self) {
    let _ = self.flush_stdio_inner(false);
  }
  pub(super) fn flush_stdio_and_take_stderr_excerpt(&mut self) -> Option<String> {
    self.flush_stdio_inner(true)
  }
  #[inline]
  pub(super) fn check_payload_size(&self, len: usize) -> Result<(), String> {
    (len <= self.max_payload_bytes).then_some(()).ok_or_else(|| format!("payload size {len} exceeds maximum allowed {} bytes", self.max_payload_bytes))
  }
  #[inline]
  pub(super) fn check_ident_len(&self, kind: &str, value: &str) -> Result<(), String> {
    let max = MAX_HOST_IDENT_BYTES.min(self.max_payload_bytes);
    (value.len() <= max).then_some(()).ok_or_else(|| format!("{kind} length {} exceeds maximum allowed {max} bytes", value.len()))
  }
  pub(super) fn cached_wire_ref(&mut self) -> Option<&Wire> {
    if self.wire.is_none() {
      self.wire = Wire::for_context(&self.root_ctx).ok();
    }
    self.wire.as_deref()
  }
  pub(super) fn warn_sink(&self, msg: &str) {
    if let Some(sink) = &self.log_sink {
      sink(self.plugin_name(), WasmLogLevel::Warn, msg);
    }
  }
  pub(super) fn validate_host_subscribe(&self, topic: &str) -> Result<(), String> {
    self.check_ident_len("event topic", topic)?;
    self.caller_context.check_event_capability(topic)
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
  #[inline]
  fn lookup_cached_service(&self, service: &str) -> Option<&Arc<WasmRpcService>> {
    self.service_cache.get(service)
  }
  pub(super) fn host_subscribe_validated(&mut self, topic: String) -> Result<(), String> {
    let tx = self.event_delivery.ensure_started()?;
    self.resources.subscribe(self.slot_id, &self.root_ctx, topic, tx, self.observer.clone())
  }
  pub(super) fn validate_host_emit(&self, topic: &str, payload_len: usize) -> Result<u8, String> {
    self
      .check_ident_len("event topic", topic)
      .and_then(|()| self.caller_context.check_event_capability(topic))
      .and_then(|()| self.check_payload_size(payload_len))
      .and_then(|()| self.caller_context.next_event_hops(topic))
      .inspect_err(|err| self.warn_sink(err))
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
  pub(super) fn validate_host_call(&self, service: &str, method: &str, payload_len: usize) -> Result<(), String> {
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
  pub(super) fn emit_stdio_lines(sink: &WasmLogSink, plugin: &str, level: WasmLogLevel, bytes: &[u8], max_line: usize) {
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
  pub(super) fn take_stdio_and_emit(&mut self) -> (Vec<u8>, Vec<u8>) {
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
  pub(super) fn flush_stdio_inner(&mut self, take_excerpt: bool) -> Option<String> {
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
  pub(super) fn sync_service_cache_epoch(&mut self) -> bool {
    let ctx_epoch = self.resources.service_epoch();
    if ctx_epoch == UNCACHED_SERVICE_EPOCH {
      if !self.service_cache.is_empty() {
        self.service_cache.clear();
      }
      self.service_cache_epoch = (ctx_epoch, 0);
      return false;
    }
    let cur = (ctx_epoch, self.cached_wire_ref().map_or(0, |w| w.service_epoch()));
    if self.service_cache_epoch != cur {
      self.service_cache.clear();
      self.service_cache_epoch = cur;
    }
    true
  }
  pub(super) fn resolve_rpc_service(&mut self, service: &str) -> Result<Arc<WasmRpcService>, String> {
    self.resources.ensure_service_listener(&self.ctx);
    let cacheable = self.sync_service_cache_epoch();
    if cacheable && let Some(svc) = self.lookup_cached_service(service).cloned() {
      return Ok(svc);
    }
    let resolved = self.ctx.get_named::<WasmRpcService>(service).map(|svc| svc.into_inner()).or_else(|| self.cached_wire_ref().and_then(|wire| wire.get_service(service)));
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
    if let Some(res) = svc.dispatch_sync_borrowed(&self.caller_context, method, payload) {
      return WasmRpcOutput::Ready(res.and_then(|r| self.check_payload_size(r.len()).map(|()| r)));
    }
    match svc.dispatch_with_context(&self.caller_context, method, payload.to_vec()) {
      WasmRpcOutput::Ready(res) => WasmRpcOutput::Ready(res.and_then(|r| self.check_payload_size(r.len()).map(|()| r))),
      fut => fut,
    }
  }
  pub(super) fn host_log_str(&self, level: bindings::cordis::plugin::host::Level, message: &str) {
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
  pub(super) fn host_emit_slice(&self, wire: Option<&Wire>, topic: &str, payload: &[u8], next_hops: u8) -> Result<u32, String> {
    let Some(wire) = wire else {
      let err = "event wire is unavailable for this plugin context".to_owned();
      self.warn_sink(&err);
      return Err(err);
    };
    wire.publish_slice(&self.root_ctx, topic, payload, next_hops).inspect_err(|err| self.warn_sink(err))
  }
  pub(super) fn host_provide_validated(&mut self, service: String) -> Result<(), String> {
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
  pub(super) async fn host_call_future(&mut self, fut: futures_util::future::BoxFuture<'static, Result<Vec<u8>, String>>, service: &str, method: &str) -> Result<Vec<u8>, String> {
    let fiber_id = self.resources.fiber_id();
    let in_active_call = active_plugin_fiber_depth(fiber_id) > 0;
    let call_fut = async { if in_active_call { fut.await } else { with_active_plugin_fiber(fiber_id, fut).await } };
    let response = match self.caller_context.limits.max_call_duration {
      Some(dur) => tokio::time::timeout(if in_active_call { dur.saturating_add(Duration::from_millis(10)) } else { dur }, call_fut)
        .await
        .map_err(|_| format!("rpc call \"{service}.{method}\" timed out after {}ms", dur.as_millis()))??,
      None => call_fut.await?,
    };
    self.check_payload_size(response.len())?;
    Ok(response)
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
