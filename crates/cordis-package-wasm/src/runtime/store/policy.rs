use super::*;
#[cfg(not(any(feature = "wasi-http", feature = "bridge-http")))]
mod fallback_ssrf {
  use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
  #[derive(Clone, Copy)]
  enum IpClass {
    Public,
    Loopback,
    Unspecified,
    NonPublic,
  }
  const IPV4_FIRST_OCTET: [u8; 256] = {
    let (mut t, mut i) = ([0u8; 256], 224usize);
    (t[0], t[10], t[127], t[100], t[169], t[172], t[192], t[198], t[203]) = (1, 3, 2, 4, 5, 6, 7, 8, 9);
    while i <= 255 {
      t[i] = 3;
      i += 1;
    }
    t
  };
  #[inline]
  const fn classify_ipv4(ip: Ipv4Addr) -> IpClass {
    let o = ip.octets();
    match IPV4_FIRST_OCTET[o[0] as usize] {
      0 => IpClass::Public,
      1 => IpClass::Unspecified,
      2 => IpClass::Loopback,
      3 => IpClass::NonPublic,
      4 if (o[1] & 0xC0) == 64 => IpClass::NonPublic,
      5 if o[1] == 254 => IpClass::NonPublic,
      6 if (o[1] & 0xF0) == 16 => IpClass::NonPublic,
      7 => match (o[1], o[2]) {
        (168, _) | (0, 0) | (0, 2) => IpClass::NonPublic,
        _ => IpClass::Public,
      },
      8 if (o[1] & 0xFE) == 18 || (o[1] == 51 && o[2] == 100) => IpClass::NonPublic,
      9 if o[1] == 0 && o[2] == 113 => IpClass::NonPublic,
      _ => IpClass::Public,
    }
  }
  #[inline]
  const fn classify_embedded_ipv4(v4_bits: u32) -> IpClass {
    match classify_ipv4(Ipv4Addr::from_bits(v4_bits)) {
      IpClass::Public => IpClass::NonPublic,
      other => other,
    }
  }
  #[inline]
  const fn classify_ipv6(ip: Ipv6Addr) -> IpClass {
    let octets = ip.octets();
    let s0 = u16::from_be_bytes([octets[0], octets[1]]);
    if s0 >= 0x2003 && s0 < 0xfc00 {
      return IpClass::Public;
    }
    if s0 >= 0xfc00 {
      return if (s0 & 0xff00) == 0xff00 || (s0 & 0xffc0) == 0xfe80 || (s0 & 0xfe00) == 0xfc00 || (s0 & 0xffc0) == 0xfec0 { IpClass::NonPublic } else { IpClass::Public };
    }
    let bits = ip.to_bits();
    match s0 {
      0 => {
        if (bits >> 64) != 0 {
          return IpClass::Public;
        }
        let lo64 = bits as u64;
        if lo64 == 0 {
          return IpClass::Unspecified;
        }
        if lo64 == 1 {
          return IpClass::Loopback;
        }
        match (lo64 >> 32) as u32 {
          0xffff | 0 => classify_ipv4(Ipv4Addr::from_bits(lo64 as u32)),
          0xffff_0000 => IpClass::NonPublic,
          _ => IpClass::Public,
        }
      }
      0x0100 if (bits >> 64) == 0x0100_0000_0000_0000 => IpClass::NonPublic,
      0x0064 if ((bits >> 96) & 0xffff) == 0xff9b => match ((bits >> 80) & 0xffff) as u16 {
        0 if ((bits >> 32) & 0xffff_ffff_ffff) == 0 => classify_embedded_ipv4(bits as u32),
        1 => IpClass::NonPublic,
        _ => IpClass::Public,
      },
      0x2001 => match ((bits >> 96) & 0xffff) as u16 {
        0x0db8 => IpClass::NonPublic,
        0 => classify_embedded_ipv4(!(bits as u32)),
        _ => IpClass::Public,
      },
      0x2002 => classify_embedded_ipv4(((bits >> 80) & 0xffff_ffff) as u32),
      _ => IpClass::Public,
    }
  }
  #[inline]
  const fn blocked_for_class(c: IpClass, allow_loopback: bool, block_private_ips: bool, embedded_loopback: bool) -> bool {
    match c {
      IpClass::Public => false,
      IpClass::Unspecified => true,
      IpClass::Loopback => !allow_loopback || (embedded_loopback && block_private_ips),
      IpClass::NonPublic => block_private_ips,
    }
  }
  #[inline]
  pub(super) const fn is_blocked_ip_for_policy(ip: IpAddr, allow_loopback: bool, block_private_ips: bool) -> bool {
    match ip {
      IpAddr::V4(v4) => blocked_for_class(classify_ipv4(v4), allow_loopback, block_private_ips, false),
      IpAddr::V6(v6) => {
        let o = v6.octets();
        let s0 = u16::from_be_bytes([o[0], o[1]]);
        if s0 >= 0x2003 && s0 < 0xfc00 {
          return false;
        }
        if s0 >= 0xfc00 {
          return block_private_ips && ((s0 & 0xff00) == 0xff00 || (s0 & 0xffc0) == 0xfe80 || (s0 & 0xfe00) == 0xfc00 || (s0 & 0xffc0) == 0xfec0);
        }
        let bits = v6.to_bits();
        if bits == 1 {
          return !allow_loopback;
        }
        if (bits >> 32) == 0xffff {
          return blocked_for_class(classify_ipv4(Ipv4Addr::from_bits(bits as u32)), allow_loopback, block_private_ips, false);
        }
        blocked_for_class(classify_ipv6(v6), allow_loopback, block_private_ips, true)
      }
    }
  }
}
fn is_blocked_ip_for_wasi_policy(ip: IpAddr, allow_loopback: bool, block_private_ips: bool) -> bool {
  #[cfg(any(feature = "wasi-http", feature = "bridge-http"))]
  {
    cordis_http::is_blocked_ip_for_policy(ip, allow_loopback, block_private_ips)
  }
  #[cfg(not(any(feature = "wasi-http", feature = "bridge-http")))]
  {
    fallback_ssrf::is_blocked_ip_for_policy(ip, allow_loopback, block_private_ips)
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
