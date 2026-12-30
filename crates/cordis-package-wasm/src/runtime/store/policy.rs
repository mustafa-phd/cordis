use super::*;
fn is_blocked_ip_for_wasi_policy(ip: IpAddr, allow_loopback: bool, block_private_ips: bool) -> bool {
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
fn is_blocked_hostname_for_wasi_policy(host: &str, allow_loopback: bool, block_private_ips: bool) -> bool {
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
pub(in crate::runtime) struct WasiDnsPolicy {
  pub(in crate::runtime) allow_ip_name_lookup: bool,
  pub(in crate::runtime) exact_dns_hosts: FxHashSet<String>,
  pub(in crate::runtime) wildcard_dns_suffixes: FxHashSet<String>,
  pub(in crate::runtime) allow_loopback: bool,
  pub(in crate::runtime) block_private_ips: bool,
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
  pub(super) has_bind_addrs: bool,
  pub(super) allow_outbound_tcp: bool,
  pub(super) allow_outbound_udp: bool,
}
impl WasiSocketPolicy {
  #[inline]
  pub(super) fn check(&self, addr: SocketAddr, reason: SocketAddrUse) -> bool {
    let (proto_ok, outbound_only, bind_only) = match reason {
      SocketAddrUse::TcpAccept => {
        return self.allow_tcp && !self.allowed_bind_addrs.is_empty() && !is_blocked_ip_for_wasi_policy(addr.ip(), self.allow_loopback, self.block_private_ips);
      }
      SocketAddrUse::TcpConnect => (self.allow_tcp, true, false),
      SocketAddrUse::TcpBind => (self.allow_tcp, false, false),
      SocketAddrUse::TcpListen => (self.allow_tcp, false, true),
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
pub(in crate::runtime) struct CompiledWasiPolicy {
  pub(in crate::runtime) policy: crate::manifest::WasmWasiPolicy,
  pub(super) max_stdio_line_bytes: usize,
  pub(super) max_stdio_buffer_bytes: usize,
  pub(super) allow_stdout: bool,
  pub(super) allow_stderr: bool,
  pub(super) stdio_enabled: bool,
  pub(super) socket_policy: Option<Arc<WasiSocketPolicy>>,
  pub(super) dns_policy: Arc<WasiDnsPolicy>,
}
impl CompiledWasiPolicy {
  pub(in crate::runtime) fn new(policy: crate::manifest::WasmWasiPolicy, limits: &crate::limits::WasmResourceLimits) -> Self {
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
pub(in crate::runtime) struct WasiTransientResourceTracker {
  sets: [FxHashSet<u32>; 11],
  active: bool,
}
impl WasiDnsPolicy {
  pub(in crate::runtime) fn is_host_allowed(&self, host: &str) -> bool {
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
        || (!self.wildcard_dns_suffixes.is_empty() && crate::runtime::capability::dot_suffixes(normalized.as_ref()).any(|suffix| self.wildcard_dns_suffixes.contains(suffix))))
  }
  #[inline]
  pub(in crate::runtime) fn is_resolved_ip_allowed(&self, ip: IpAddr) -> bool {
    !is_blocked_ip_for_wasi_policy(ip, self.allow_loopback, self.block_private_ips)
  }
}
#[derive(Clone, Copy)]
#[repr(usize)]
pub(in crate::runtime) enum TransientKind {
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
  pub(in crate::runtime) fn is_active(&self) -> bool {
    self.active
  }
  #[inline]
  pub(in crate::runtime) fn track(&mut self, kind: TransientKind, rep: u32) {
    self.sets[kind as usize].insert(rep);
    self.active = true;
  }
  #[inline]
  pub(in crate::runtime) fn untrack(&mut self, kind: TransientKind, rep: u32) {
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
