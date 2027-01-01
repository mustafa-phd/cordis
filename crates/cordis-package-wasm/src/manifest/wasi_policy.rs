use super::inv;
use crate::error::WasmHostError;
use serde::{Deserialize, Serialize};
#[cfg(not(target_arch = "wasm32"))]
use std::net::{IpAddr, SocketAddr};
use std::{
  collections::{BTreeMap, BTreeSet, HashSet},
  net::{Ipv4Addr, Ipv6Addr},
};

fn normalize_guest_preopen_path(path: &str) -> String {
  let parts: Vec<&str> = path.split(['/', '\\']).filter(|seg| !seg.is_empty() && *seg != ".").collect();
  if parts.is_empty() { "/".to_owned() } else { parts.join("/") }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WasmWasiStdioMode {
  #[default]
  Drop,
  BoundedLogger,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WasmWasiPreopenMode {
  #[default]
  ReadOnly,
  ReadWrite,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WasmWasiPreopenDir {
  pub host_path: String,
  pub guest_path: String,
  #[serde(default)]
  pub mode: WasmWasiPreopenMode,
}

impl WasmWasiPreopenDir {
  pub fn read_only(host_path: impl Into<String>, guest_path: impl Into<String>) -> Self {
    Self { host_path: host_path.into(), guest_path: guest_path.into(), mode: WasmWasiPreopenMode::ReadOnly }
  }
  pub fn read_write(host_path: impl Into<String>, guest_path: impl Into<String>) -> Self {
    Self { host_path: host_path.into(), guest_path: guest_path.into(), mode: WasmWasiPreopenMode::ReadWrite }
  }
}

fn preopen_host_paths_match(a: &str, b: &str) -> bool {
  #[cfg(not(target_arch = "wasm32"))]
  {
    a == b || matches!((std::fs::canonicalize(a), std::fs::canonicalize(b)), (Ok(ca), Ok(cb)) if ca == cb)
  }
  #[cfg(target_arch = "wasm32")]
  {
    a == b
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WasmWasiPolicy {
  pub stdio_mode: WasmWasiStdioMode,
  pub allow_stdin: bool,
  pub allow_stdout: bool,
  pub allow_stderr: bool,
  pub env: BTreeMap<String, String>,
  pub args: Vec<String>,
  pub allow_wall_clock: bool,
  pub allow_monotonic_clock: bool,
  pub allow_random: bool,
  pub deterministic_random_seed: Option<u64>,
  pub max_stdio_line_bytes: Option<usize>,
  pub max_stdio_buffer_bytes: Option<usize>,
  pub preopened_dirs: Vec<WasmWasiPreopenDir>,
  pub allow_tcp: bool,
  pub allow_udp: bool,
  pub allow_ip_name_lookup: bool,
  pub allowed_socket_addrs: BTreeSet<String>,
  pub allowed_bind_addrs: BTreeSet<String>,
  pub allowed_dns_hosts: BTreeSet<String>,
  pub block_private_ips: bool,
  pub allow_loopback: bool,
}

impl Default for WasmWasiPolicy {
  fn default() -> Self {
    Self {
      stdio_mode: WasmWasiStdioMode::default(),
      allow_stdin: false,
      allow_stdout: false,
      allow_stderr: false,
      env: BTreeMap::new(),
      args: Vec::new(),
      allow_wall_clock: false,
      allow_monotonic_clock: false,
      allow_random: true,
      deterministic_random_seed: None,
      max_stdio_line_bytes: None,
      max_stdio_buffer_bytes: None,
      preopened_dirs: Vec::new(),
      allow_tcp: false,
      allow_udp: false,
      allow_ip_name_lookup: false,
      allowed_socket_addrs: BTreeSet::new(),
      allowed_bind_addrs: BTreeSet::new(),
      allowed_dns_hosts: BTreeSet::new(),
      block_private_ips: true,
      allow_loopback: false,
    }
  }
}

#[inline]
fn v4_prefix_mask(prefix: u8) -> u32 {
  if prefix == 0 { 0 } else { !0u32 << (32 - prefix) }
}
#[inline]
fn v6_prefix_mask(prefix: u8) -> u128 {
  if prefix == 0 { 0 } else { !0u128 << (128 - prefix) }
}
fn parse_ascii_u16(s: &str) -> Option<u16> {
  if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
    return None;
  }
  s.parse::<u16>().ok()
}
fn parse_ascii_prefix(s: &str, max: u8) -> Option<u8> {
  if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
    return None;
  }
  s.parse::<u8>().ok().filter(|&p| p <= max)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum IpNet {
  V4 { network: u32, prefix: u8 },
  V6 { network: u128, prefix: u8 },
}

impl IpNet {
  #[inline]
  fn v4(addr: Ipv4Addr, prefix: u8) -> Self {
    Self::V4 { network: u32::from(addr) & v4_prefix_mask(prefix), prefix }
  }
  #[inline]
  fn v6(addr: Ipv6Addr, prefix: u8) -> Self {
    Self::V6 { network: u128::from(addr) & v6_prefix_mask(prefix), prefix }
  }
  #[cfg(not(target_arch = "wasm32"))]
  #[inline]
  fn exact_ip(&self) -> Option<IpAddr> {
    match *self {
      Self::V4 { network, prefix: 32 } => Some(IpAddr::V4(Ipv4Addr::from(network))),
      Self::V6 { network, prefix: 128 } => Some(IpAddr::V6(Ipv6Addr::from(network))),
      _ => None,
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  #[inline]
  pub(crate) fn contains(&self, ip: IpAddr) -> bool {
    match (*self, ip) {
      (Self::V4 { network, prefix }, IpAddr::V4(v4)) => (u32::from(v4) & v4_prefix_mask(prefix)) == network,
      (Self::V6 { network, prefix }, IpAddr::V6(v6)) => (u128::from(v6) & v6_prefix_mask(prefix)) == network,
      _ => false,
    }
  }
  fn intersect(self, other: Self) -> Option<Self> {
    match (self, other) {
      (Self::V4 { network: n1, prefix: p1 }, Self::V4 { network: n2, prefix: p2 }) => {
        let mask = v4_prefix_mask(p1.min(p2));
        ((n1 & mask) == (n2 & mask)).then_some(if p1 >= p2 { Self::V4 { network: n1, prefix: p1 } } else { Self::V4 { network: n2, prefix: p2 } })
      }
      (Self::V6 { network: n1, prefix: p1 }, Self::V6 { network: n2, prefix: p2 }) => {
        let mask = v6_prefix_mask(p1.min(p2));
        ((n1 & mask) == (n2 & mask)).then_some(if p1 >= p2 { Self::V6 { network: n1, prefix: p1 } } else { Self::V6 { network: n2, prefix: p2 } })
      }
      _ => None,
    }
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct PortRange {
  start: u16,
  end: u16,
}

impl PortRange {
  fn parse(s: &str) -> Option<Self> {
    if s == "*" {
      return Some(Self { start: 0, end: u16::MAX });
    }
    if let Some((a, b)) = s.split_once('-') {
      let (start, end) = (parse_ascii_u16(a)?, parse_ascii_u16(b)?);
      return (start <= end).then_some(Self { start, end });
    }
    let port = parse_ascii_u16(s)?;
    Some(Self { start: port, end: port })
  }
  #[cfg(not(target_arch = "wasm32"))]
  #[inline]
  fn exact_port(self) -> Option<u16> {
    (self.start == self.end).then_some(self.start)
  }
  #[cfg(not(target_arch = "wasm32"))]
  #[inline]
  pub(crate) fn contains(self, port: u16) -> bool {
    port >= self.start && port <= self.end
  }
  fn intersect(self, other: Self) -> Option<Self> {
    let (start, end) = (self.start.max(other.start), self.end.min(other.end));
    (start <= end).then_some(Self { start, end })
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct SocketAddrRule {
  net: IpNet,
  ports: PortRange,
}

impl SocketAddrRule {
  pub(crate) fn parse(s: &str) -> Option<Self> {
    if s.is_empty() || s.trim() != s || s.bytes().any(|b| b == 0 || b.is_ascii_whitespace() || b.is_ascii_control()) {
      return None;
    }
    if let Some(rest) = s.strip_prefix('[') {
      let (inside, after) = rest.split_once(']')?;
      let (ip_str, prefix, port_str) = if let Some(port_str) = after.strip_prefix(':') {
        if let Some((ip, pfx)) = inside.split_once('/') { (ip, parse_ascii_prefix(pfx, 128)?, port_str) } else { (inside, 128, port_str) }
      } else {
        let pfx_port = after.strip_prefix('/')?;
        if inside.contains('/') {
          return None;
        }
        let (pfx, port_str) = pfx_port.split_once(':')?;
        (inside, parse_ascii_prefix(pfx, 128)?, port_str)
      };
      let v6 = ip_str.parse::<Ipv6Addr>().ok()?;
      let ports = PortRange::parse(port_str)?;
      return Some(Self { net: IpNet::v6(v6, prefix), ports });
    }
    let (host_part, port_str) = s.split_once(':')?;
    let (ip_str, prefix) = if let Some((ip, pfx)) = host_part.split_once('/') { (ip, parse_ascii_prefix(pfx, 32)?) } else { (host_part, 32) };
    let v4 = ip_str.parse::<Ipv4Addr>().ok()?;
    let ports = PortRange::parse(port_str)?;
    Some(Self { net: IpNet::v4(v4, prefix), ports })
  }
  #[cfg(not(target_arch = "wasm32"))]
  #[inline]
  pub(crate) fn exact_addr(&self) -> Option<SocketAddr> {
    Some(SocketAddr::new(self.net.exact_ip()?, self.ports.exact_port()?))
  }
  #[cfg(not(target_arch = "wasm32"))]
  #[inline]
  pub(crate) fn matches(&self, addr: SocketAddr) -> bool {
    self.net.contains(addr.ip()) && self.ports.contains(addr.port())
  }
  fn intersect(self, other: Self) -> Option<Self> {
    Some(Self { net: self.net.intersect(other.net)?, ports: self.ports.intersect(other.ports)? })
  }
  fn to_canonical_string(self) -> String {
    let host = match self.net {
      IpNet::V4 { network, prefix: 32 } => Ipv4Addr::from(network).to_string(),
      IpNet::V4 { network, prefix } => format!("{}/{prefix}", Ipv4Addr::from(network)),
      IpNet::V6 { network, prefix: 128 } => format!("[{}]", Ipv6Addr::from(network)),
      IpNet::V6 { network, prefix } => format!("[{}/{prefix}]", Ipv6Addr::from(network)),
    };
    match (self.ports.start, self.ports.end) {
      (0, u16::MAX) => format!("{host}:*"),
      (s, e) if s == e => format!("{host}:{s}"),
      (s, e) => format!("{host}:{s}-{e}"),
    }
  }
}

fn validate_socket_addr_set(addrs: &BTreeSet<String>, field: &str) -> Result<(), WasmHostError> {
  for addr in addrs {
    if addr.trim().is_empty() {
      return Err(inv(format!("wasi.{field} entry cannot be empty")));
    }
    if addr.as_bytes().contains(&0) {
      return Err(inv(format!("wasi.{field} entry cannot contain NUL")));
    }
    if SocketAddrRule::parse(addr).is_none() {
      return Err(inv(format!("wasi.{field} entry {addr:?} is not a valid IP/CIDR:port socket rule")));
    }
  }
  Ok(())
}

pub(crate) fn normalize_dns_host_entry(host: &str) -> Option<String> {
  let trimmed = host.trim_end_matches('.');
  if trimmed.is_empty() || host.trim() != host || host.as_bytes().contains(&0) || host.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '?' | '#' | '\\' | '@' | ':')) {
    return None;
  }
  if let Some(suffix) = trimmed.strip_prefix("*.") {
    if suffix.is_empty() || suffix.contains('*') || suffix.split('.').any(str::is_empty) {
      return None;
    }
    return Some(format!("*.{}", suffix.to_ascii_lowercase()));
  }
  if trimmed.contains('*') || trimmed.split('.').any(str::is_empty) {
    return None;
  }
  Some(trimmed.to_ascii_lowercase())
}

fn clamp_socket_addr_rules(req: &BTreeSet<String>, ceiling: &BTreeSet<String>, max: usize) -> BTreeSet<String> {
  let mut out = BTreeSet::new();
  if max == 0 || req.is_empty() || ceiling.is_empty() {
    return out;
  }
  let ceiling_rules: Vec<SocketAddrRule> = ceiling.iter().filter_map(|s| SocketAddrRule::parse(s)).collect();
  for item in req {
    if out.len() >= max {
      break;
    }
    let Some(req_rule) = SocketAddrRule::parse(item) else {
      continue;
    };
    for c_rule in &ceiling_rules {
      if out.len() >= max {
        break;
      }
      if let Some(inter) = req_rule.intersect(*c_rule) {
        out.insert(inter.to_canonical_string());
      }
    }
  }
  out
}

fn clamp_dns_hosts(req: &BTreeSet<String>, ceiling: &BTreeSet<String>, max: usize) -> BTreeSet<String> {
  let mut out = BTreeSet::new();
  if max == 0 || req.is_empty() || ceiling.is_empty() {
    return out;
  }
  let (mut ceiling_exact, mut ceiling_wild) = (BTreeSet::new(), BTreeSet::new());
  for item in ceiling {
    let Some(norm) = normalize_dns_host_entry(item) else {
      continue;
    };
    if let Some(suffix) = norm.strip_prefix("*.") {
      ceiling_wild.insert(suffix.to_owned());
    } else {
      ceiling_exact.insert(norm);
    }
  }
  for item in req {
    if out.len() >= max {
      break;
    }
    let Some(norm) = normalize_dns_host_entry(item) else {
      continue;
    };
    if let Some(req_suffix) = norm.strip_prefix("*.") {
      if ceiling_wild.contains(req_suffix) || crate::dot_suffixes(req_suffix).any(|s| ceiling_wild.contains(s)) {
        out.insert(norm);
      } else {
        for c_wild in &ceiling_wild {
          if out.len() >= max {
            break;
          }
          if crate::dot_suffixes(c_wild).any(|s| s == req_suffix) {
            out.insert(format!("*.{c_wild}"));
          }
        }
        for c_exact in &ceiling_exact {
          if out.len() >= max {
            break;
          }
          if crate::dot_suffixes(c_exact).any(|s| s == req_suffix) {
            out.insert(c_exact.clone());
          }
        }
      }
    } else if ceiling_exact.contains(&norm) || crate::dot_suffixes(&norm).any(|s| ceiling_wild.contains(s)) {
      out.insert(norm);
    }
  }
  out
}

impl WasmWasiPolicy {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn bounded_logger() -> Self {
    Self { stdio_mode: WasmWasiStdioMode::BoundedLogger, allow_stdout: true, allow_stderr: true, ..Self::default() }
  }
  set_builders!(insert with_allowed_socket_addr(addr) => allowed_socket_addrs, with_allowed_bind_addr(addr) => allowed_bind_addrs, with_allowed_dns_host(host) => allowed_dns_hosts);
  set_builders!(push with_arg(a: impl Into<String>) => args(a.into()), with_preopened_dir(dir: WasmWasiPreopenDir) => preopened_dirs(dir));
  pub fn with_env(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
    self.env.insert(k.into(), v.into());
    self
  }
  pub fn with_read_only_dir(self, host_path: impl Into<String>, guest_path: impl Into<String>) -> Self {
    self.with_preopened_dir(WasmWasiPreopenDir::read_only(host_path, guest_path))
  }
  pub fn with_read_write_dir(self, host_path: impl Into<String>, guest_path: impl Into<String>) -> Self {
    self.with_preopened_dir(WasmWasiPreopenDir::read_write(host_path, guest_path))
  }
  pub const fn effective_allow_stdout(&self) -> bool {
    matches!(self.stdio_mode, WasmWasiStdioMode::BoundedLogger) && self.allow_stdout
  }
  pub const fn effective_allow_stderr(&self) -> bool {
    matches!(self.stdio_mode, WasmWasiStdioMode::BoundedLogger) && self.allow_stderr
  }
  set_builders!(
    with_allowed_socket_addrs => allowed_socket_addrs,
    with_allowed_bind_addrs => allowed_bind_addrs,
    with_allowed_dns_hosts => allowed_dns_hosts,
    with_args => args,
  );
  opt_builders! {
    with_stdio_mode(m: WasmWasiStdioMode) => stdio_mode = m;
    with_stdin(a: bool) => allow_stdin = a;
    with_stdout(a: bool) => allow_stdout = a;
    with_stderr(a: bool) => allow_stderr = a;
    with_wall_clock(a: bool) => allow_wall_clock = a;
    with_monotonic_clock(a: bool) => allow_monotonic_clock = a;
    with_random(a: bool) => allow_random = a;
    with_deterministic_random_seed(seed: u64) => deterministic_random_seed = Some(seed);
    with_tcp(a: bool) => allow_tcp = a;
    with_udp(a: bool) => allow_udp = a;
    with_ip_name_lookup(a: bool) => allow_ip_name_lookup = a;
    with_block_private_ips(b: bool) => block_private_ips = b;
    with_allow_loopback(a: bool) => allow_loopback = a;
    with_max_stdio_line_bytes(b: usize) => max_stdio_line_bytes = Some(b);
    with_max_stdio_buffer_bytes(b: usize) => max_stdio_buffer_bytes = Some(b);
  }
  pub fn validate(&self) -> Result<(), WasmHostError> {
    if self.max_stdio_line_bytes == Some(0) {
      return Err(inv("wasi.max_stdio_line_bytes must be greater than 0"));
    }
    if self.max_stdio_buffer_bytes == Some(0) {
      return Err(inv("wasi.max_stdio_buffer_bytes must be greater than 0"));
    }
    if let (Some(l), Some(b)) = (self.max_stdio_line_bytes, self.max_stdio_buffer_bytes)
      && l > b
    {
      return Err(inv("wasi.max_stdio_line_bytes cannot exceed wasi.max_stdio_buffer_bytes"));
    }
    for (k, v) in &self.env {
      if k.trim().is_empty() {
        return Err(inv("wasi.env key cannot be empty"));
      }
      if k.as_bytes().iter().any(|&b| b == b'=' || b == 0) {
        return Err(inv(format!("wasi.env key {k:?} cannot contain '=' or NUL")));
      }
      if v.as_bytes().contains(&0) {
        return Err(inv(format!("wasi.env value for key {k:?} cannot contain NUL")));
      }
    }
    if self.args.iter().any(|a| a.as_bytes().contains(&0)) {
      return Err(inv("wasi.args entry cannot contain NUL"));
    }
    if !self.preopened_dirs.is_empty() {
      let mut seen_guests = HashSet::with_capacity(self.preopened_dirs.len());
      for dir in &self.preopened_dirs {
        for (label, path) in [("host_path", &dir.host_path), ("guest_path", &dir.guest_path)] {
          if path.trim().is_empty() {
            return Err(inv(format!("wasi.preopened_dirs {label} cannot be empty")));
          }
          if path.contains('\0') {
            return Err(inv("wasi.preopened_dirs path cannot contain NUL"));
          }
          if path.split(['/', '\\']).any(|seg| seg == "..") {
            return Err(inv(format!("wasi.preopened_dirs {label} {path:?} cannot contain '..' segments")));
          }
        }
        let norm_guest = normalize_guest_preopen_path(&dir.guest_path);
        if !seen_guests.insert(norm_guest) {
          return Err(inv(format!("wasi.preopened_dirs contains duplicate guest_path {:?}", dir.guest_path)));
        }
      }
    }
    validate_socket_addr_set(&self.allowed_socket_addrs, "allowed_socket_addrs")?;
    validate_socket_addr_set(&self.allowed_bind_addrs, "allowed_bind_addrs")?;
    for host in &self.allowed_dns_hosts {
      if normalize_dns_host_entry(host).is_none() {
        return Err(inv(format!("wasi.allowed_dns_hosts entry {host:?} is not a valid DNS hostname")));
      }
    }
    Ok(())
  }
  pub fn clamp_to(&self, ceiling: &Self, limits: WasmWasiClampLimits) -> Self {
    const MAX_ITEM: usize = 4 * 1024;
    const MAX_TOTAL: usize = 64 * 1024;
    let clamp = |opt: Option<usize>, cap: usize| opt.map_or(cap, |v| v.min(cap));
    let is_log = matches!((ceiling.stdio_mode, self.stdio_mode), (WasmWasiStdioMode::BoundedLogger, WasmWasiStdioMode::BoundedLogger));
    let res_buf = clamp(self.max_stdio_buffer_bytes, clamp(ceiling.max_stdio_buffer_bytes, limits.max_stdio_buffer_bytes));
    let res_line = clamp(self.max_stdio_line_bytes, clamp(ceiling.max_stdio_line_bytes, limits.max_stdio_line_bytes).min(res_buf));
    let mut env = BTreeMap::new();
    if limits.allow_env && limits.max_env_entries > 0 && !ceiling.env.is_empty() {
      let mut tot = 0usize;
      for k in self.env.keys() {
        if env.len() >= limits.max_env_entries {
          break;
        }
        let Some(host_val) = ceiling.env.get(k) else {
          continue;
        };
        let n = k.len().saturating_add(host_val.len());
        if n <= MAX_ITEM && tot.saturating_add(n) <= MAX_TOTAL {
          tot += n;
          env.insert(k.clone(), host_val.clone());
        }
      }
    }
    let mut args = Vec::new();
    if limits.allow_args && limits.max_args > 0 && !ceiling.args.is_empty() {
      let allowed: HashSet<&str> = ceiling.args.iter().map(String::as_str).collect();
      let mut tot = 0usize;
      for a in self.args.iter().filter(|a| allowed.contains(a.as_str()) && a.len() <= MAX_ITEM) {
        if args.len() >= limits.max_args {
          break;
        }
        if tot.saturating_add(a.len()) <= MAX_TOTAL {
          tot += a.len();
          args.push(a.clone());
        }
      }
    }
    let mut preopened_dirs = Vec::new();
    if !self.preopened_dirs.is_empty() && !ceiling.preopened_dirs.is_empty() {
      let mut seen_guests = HashSet::new();
      for req in &self.preopened_dirs {
        let norm_guest = normalize_guest_preopen_path(&req.guest_path);
        if let Some(allowed) = ceiling.preopened_dirs.iter().find(|c| normalize_guest_preopen_path(&c.guest_path) == norm_guest && preopen_host_paths_match(&c.host_path, &req.host_path))
          && seen_guests.insert(norm_guest)
        {
          let mode = match (req.mode, allowed.mode) {
            (WasmWasiPreopenMode::ReadWrite, WasmWasiPreopenMode::ReadWrite) => WasmWasiPreopenMode::ReadWrite,
            _ => WasmWasiPreopenMode::ReadOnly,
          };
          preopened_dirs.push(WasmWasiPreopenDir { host_path: allowed.host_path.clone(), guest_path: req.guest_path.clone(), mode });
        }
      }
    }
    let allow_tcp = self.allow_tcp && ceiling.allow_tcp && limits.allow_tcp;
    let allow_udp = self.allow_udp && ceiling.allow_udp && limits.allow_udp;
    let allow_ip_name_lookup = self.allow_ip_name_lookup && ceiling.allow_ip_name_lookup && limits.allow_ip_name_lookup;
    let allowed_socket_addrs = if allow_tcp || allow_udp { clamp_socket_addr_rules(&self.allowed_socket_addrs, &ceiling.allowed_socket_addrs, limits.max_socket_addrs) } else { BTreeSet::new() };
    let allowed_bind_addrs = if allow_tcp || allow_udp { clamp_socket_addr_rules(&self.allowed_bind_addrs, &ceiling.allowed_bind_addrs, limits.max_socket_addrs) } else { BTreeSet::new() };
    let allowed_dns_hosts = if allow_ip_name_lookup { clamp_dns_hosts(&self.allowed_dns_hosts, &ceiling.allowed_dns_hosts, limits.max_socket_addrs) } else { BTreeSet::new() };
    Self {
      stdio_mode: if is_log { WasmWasiStdioMode::BoundedLogger } else { WasmWasiStdioMode::Drop },
      allow_stdin: self.allow_stdin && ceiling.allow_stdin && limits.allow_stdin,
      allow_stdout: is_log && self.allow_stdout && ceiling.allow_stdout && limits.allow_stdout,
      allow_stderr: is_log && self.allow_stderr && ceiling.allow_stderr && limits.allow_stderr,
      env,
      args,
      allow_wall_clock: self.allow_wall_clock && ceiling.allow_wall_clock && limits.allow_wall_clock,
      allow_monotonic_clock: self.allow_monotonic_clock && ceiling.allow_monotonic_clock && limits.allow_monotonic_clock,
      allow_random: self.allow_random && ceiling.allow_random && limits.allow_random,
      deterministic_random_seed: ceiling.deterministic_random_seed.or(self.deterministic_random_seed),
      max_stdio_line_bytes: Some(res_line),
      max_stdio_buffer_bytes: Some(res_buf),
      preopened_dirs,
      allow_tcp,
      allow_udp,
      allow_ip_name_lookup,
      allowed_socket_addrs,
      allowed_bind_addrs,
      allowed_dns_hosts,
      block_private_ips: self.block_private_ips || ceiling.block_private_ips,
      allow_loopback: self.allow_loopback && ceiling.allow_loopback,
    }
  }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WasmWasiClampLimits {
  pub allow_stdin: bool,
  pub allow_stdout: bool,
  pub allow_stderr: bool,
  pub allow_env: bool,
  pub allow_args: bool,
  pub allow_wall_clock: bool,
  pub allow_monotonic_clock: bool,
  pub allow_random: bool,
  pub allow_tcp: bool,
  pub allow_udp: bool,
  pub allow_ip_name_lookup: bool,
  pub max_env_entries: usize,
  pub max_args: usize,
  pub max_socket_addrs: usize,
  pub max_stdio_line_bytes: usize,
  pub max_stdio_buffer_bytes: usize,
}
