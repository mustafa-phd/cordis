use crate::{abi::is_reserved_service_name, error::WasmHostError, limits::WasmResourceProfile};
pub use cordis_integrity::constant_time_eq_32;
use cordis_spec::ConfigValue;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};
pub const WASM_MANIFEST_SIDECAR_EXT: &str = "postcard";
pub const DEFAULT_MAX_SIDECAR_MANIFEST_BYTES: usize = 64 * 1024;
macro_rules! set_builders {
  ($($fn:ident => $f:ident),+ $(,)?) => {
    $(pub fn $fn(mut self, items: impl IntoIterator<Item = impl Into<String>>) -> Self { self.$f.extend(items.into_iter().map(Into::into)); self })+
  };
}
fn inv(msg: impl Into<String>) -> WasmHostError {
  WasmHostError::InvalidManifest(msg.into())
}
#[inline]
fn is_blank(s: &str) -> bool {
  s.is_empty() || (!s.as_bytes()[0].is_ascii_graphic() && s.trim().is_empty())
}
pub use crate::wire::config::ConfigFieldType as WasmConfigFieldType;
pub type WasmConfigFieldSchema = crate::wire::config::ConfigFieldSchema<ConfigValue>;
pub type WasmConfigSchema = crate::wire::config::ConfigSchema<ConfigValue>;
impl WasmConfigFieldSchema {
  methods! { fn has_non_null_default(&self) -> bool => self.default.as_ref().is_some_and(|v| !matches!(v, ConfigValue::Null)); }
}
impl WasmConfigSchema {
  pub fn validate(&self) -> Result<(), WasmHostError> {
    for (field, spec) in &self.fields {
      bail_if!(is_blank(field), Err(inv("config_schema field name cannot be empty")));
      if let Some(ref d) = spec.default
        && !matches_cv(d, spec.field_type)
      {
        return Err(inv(format!("config_schema field `{field}` default value expected {}, got {}", spec.field_type.as_str(), d.kind())));
      }
    }
    Ok(())
  }
  pub fn validate_config_value(&self, plugin: &str, config: Option<&ConfigValue>) -> Result<(), WasmHostError> {
    let entries = match config {
      None | Some(ConfigValue::Null) => None,
      Some(ConfigValue::Object(es)) => Some(es),
      Some(o) => return Err(inv(format!("wasm plugin `{plugin}`: config must be an object when `config_schema` is declared, got {}", o.kind()))),
    };
    for (f, s) in &self.fields {
      if s.required && !s.has_non_null_default() && entries.is_none_or(|es| matches!(es.get(f), None | Some(ConfigValue::Null))) {
        return Err(inv(format!("wasm plugin `{plugin}`: missing required config field `{f}` (expected {})", s.field_type.as_str())));
      }
    }
    if let Some(es) = entries {
      for (k, v) in es.as_slice() {
        if let Some(s) = self.fields.get(k) {
          if matches!(v, ConfigValue::Null) {
            bail_if!(s.required && !s.has_non_null_default(), Err(inv(format!("wasm plugin `{plugin}`: required config field `{k}` cannot be null"))));
          } else if !matches_cv(v, s.field_type) {
            return Err(inv(format!("wasm plugin `{plugin}`: config field `{k}` expected {}, got {}", s.field_type.as_str(), v.kind())));
          }
        } else if self.strict {
          return Err(inv(format!("wasm plugin `{plugin}`: unknown config field `{k}` rejected by strict config_schema")));
        }
      }
    }
    Ok(())
  }
}
fn matches_cv(v: &ConfigValue, t: WasmConfigFieldType) -> bool {
  match t {
    WasmConfigFieldType::String => matches!(v, ConfigValue::String(_)),
    WasmConfigFieldType::Int => matches!(v, ConfigValue::Int(_)),
    WasmConfigFieldType::Float | WasmConfigFieldType::Number => matches!(v, ConfigValue::Int(_) | ConfigValue::Float(_)),
    WasmConfigFieldType::Bool => matches!(v, ConfigValue::Bool(_)),
    WasmConfigFieldType::Array => matches!(v, ConfigValue::Array(_)),
    WasmConfigFieldType::Object => matches!(v, ConfigValue::Object(_)),
    WasmConfigFieldType::Any => true,
  }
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
def_struct! {
  #[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)] #[serde(deny_unknown_fields)] pub struct WasmWasiPreopenDir {
    pub host_path: String, pub guest_path: String, #[serde(default)] pub mode: WasmWasiPreopenMode,
  }
}
impl WasmWasiPreopenDir {
  pub fn read_only(host_path: impl Into<String>, guest_path: impl Into<String>) -> Self {
    Self { host_path: host_path.into(), guest_path: guest_path.into(), mode: WasmWasiPreopenMode::ReadOnly }
  }
  pub fn read_write(host_path: impl Into<String>, guest_path: impl Into<String>) -> Self {
    Self { host_path: host_path.into(), guest_path: guest_path.into(), mode: WasmWasiPreopenMode::ReadWrite }
  }
}
fn normalize_guest_preopen_path(path: &str) -> String {
  let mut parts = Vec::new();
  for seg in path.split(['/', '\\']) {
    when!(seg.is_empty() || seg == "." => continue);
    parts.push(seg);
  }
  if parts.is_empty() { "/".to_owned() } else { parts.join("/") }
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
def_struct! {
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)] #[serde(default, deny_unknown_fields)] pub struct WasmWasiPolicy {
    pub stdio_mode: WasmWasiStdioMode, pub allow_stdout: bool, pub allow_stderr: bool, pub env: BTreeMap<String, String>, pub args: Vec<String>, pub allow_wall_clock: bool,
    pub allow_monotonic_clock: bool, pub max_stdio_line_bytes: Option<usize>, pub max_stdio_buffer_bytes: Option<usize>, pub preopened_dirs: Vec<WasmWasiPreopenDir>,
    pub allow_tcp: bool, pub allow_udp: bool, pub allow_ip_name_lookup: bool, pub allowed_socket_addrs: BTreeSet<String>, pub allowed_bind_addrs: BTreeSet<String>,
    pub allowed_dns_hosts: BTreeSet<String>, pub block_private_ips: bool, pub allow_loopback: bool,
  }
}
impl Default for WasmWasiPolicy {
  fn default() -> Self {
    Self {
      stdio_mode: WasmWasiStdioMode::default(),
      allow_stdout: false,
      allow_stderr: false,
      env: BTreeMap::new(),
      args: Vec::new(),
      allow_wall_clock: false,
      allow_monotonic_clock: false,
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
fn validate_socket_addr_set(addrs: &BTreeSet<String>, field: &str) -> Result<(), WasmHostError> {
  for addr in addrs {
    bail_if!(addr.trim().is_empty(), Err(inv(format!("wasi.{field} entry cannot be empty"))));
    bail_if!(addr.as_bytes().contains(&0), Err(inv(format!("wasi.{field} entry cannot contain NUL"))));
    bail_if!(addr.trim() != addr || addr.parse::<std::net::SocketAddr>().is_err(), Err(inv(format!("wasi.{field} entry {addr:?} is not a valid IP:port socket address"))));
  }
  Ok(())
}
fn normalize_dns_host_entry(host: &str) -> Option<String> {
  let trimmed = host.trim_end_matches('.');
  bail_if!(
    trimmed.is_empty() || host.trim() != host || host.as_bytes().contains(&0) || host.chars().any(|c| c.is_whitespace() || c.is_control() || matches!(c, '/' | '?' | '#' | '\\' | '@' | ':')),
    None
  );
  bail_if!(trimmed.split('.').any(str::is_empty), None);
  Some(trimmed.to_ascii_lowercase())
}
fn clamp_socket_addr_set(req: &BTreeSet<String>, ceiling: &BTreeSet<String>, max: usize) -> BTreeSet<String> {
  let mut out = BTreeSet::new();
  bail_if!(max == 0 || req.is_empty() || ceiling.is_empty(), out);
  let ceiling_addrs: HashSet<std::net::SocketAddr> = ceiling.iter().filter_map(|s| s.parse::<std::net::SocketAddr>().ok()).collect();
  for addr in req {
    when!(out.len() >= max => break);
    if addr.trim() == addr
      && let Ok(parsed) = addr.parse::<std::net::SocketAddr>()
      && ceiling_addrs.contains(&parsed)
    {
      out.insert(addr.clone());
    }
  }
  out
}
impl WasmWasiPolicy {
  methods! { pub fn new() -> Self => Self::default(); }
  methods! { pub fn bounded_logger() -> Self => Self { stdio_mode: WasmWasiStdioMode::BoundedLogger, allow_stdout: true, allow_stderr: true, ..Self::default() }; }
  opt_builders! {
    with_stdio_mode(m: WasmWasiStdioMode) => stdio_mode = m;
    with_stdout(a: bool) => allow_stdout = a;
    with_stderr(a: bool) => allow_stderr = a;
    with_wall_clock(a: bool) => allow_wall_clock = a;
    with_monotonic_clock(a: bool) => allow_monotonic_clock = a;
    with_tcp(a: bool) => allow_tcp = a;
    with_udp(a: bool) => allow_udp = a;
    with_ip_name_lookup(a: bool) => allow_ip_name_lookup = a;
    with_block_private_ips(b: bool) => block_private_ips = b;
    with_allow_loopback(a: bool) => allow_loopback = a;
    with_max_stdio_line_bytes(b: usize) => max_stdio_line_bytes = Some(b);
    with_max_stdio_buffer_bytes(b: usize) => max_stdio_buffer_bytes = Some(b);
  }
  pub fn with_allowed_socket_addr(mut self, addr: impl Into<String>) -> Self {
    self.allowed_socket_addrs.insert(addr.into());
    self
  }
  pub fn with_allowed_socket_addrs(mut self, addrs: impl IntoIterator<Item = impl Into<String>>) -> Self {
    self.allowed_socket_addrs.extend(addrs.into_iter().map(Into::into));
    self
  }
  pub fn with_allowed_bind_addr(mut self, addr: impl Into<String>) -> Self {
    self.allowed_bind_addrs.insert(addr.into());
    self
  }
  pub fn with_allowed_bind_addrs(mut self, addrs: impl IntoIterator<Item = impl Into<String>>) -> Self {
    self.allowed_bind_addrs.extend(addrs.into_iter().map(Into::into));
    self
  }
  pub fn with_allowed_dns_host(mut self, host: impl Into<String>) -> Self {
    self.allowed_dns_hosts.insert(host.into());
    self
  }
  pub fn with_allowed_dns_hosts(mut self, hosts: impl IntoIterator<Item = impl Into<String>>) -> Self {
    self.allowed_dns_hosts.extend(hosts.into_iter().map(Into::into));
    self
  }
  pub fn with_env(mut self, k: impl Into<String>, v: impl Into<String>) -> Self {
    self.env.insert(k.into(), v.into());
    self
  }
  pub fn with_arg(mut self, a: impl Into<String>) -> Self {
    self.args.push(a.into());
    self
  }
  pub fn with_args(mut self, a: impl IntoIterator<Item = impl Into<String>>) -> Self {
    self.args.extend(a.into_iter().map(Into::into));
    self
  }
  methods! { pub fn with_preopened_dir(mut self, dir: WasmWasiPreopenDir) -> Self => { self.preopened_dirs.push(dir); self }; }
  pub fn with_read_only_dir(self, host_path: impl Into<String>, guest_path: impl Into<String>) -> Self {
    self.with_preopened_dir(WasmWasiPreopenDir::read_only(host_path, guest_path))
  }
  pub fn with_read_write_dir(self, host_path: impl Into<String>, guest_path: impl Into<String>) -> Self {
    self.with_preopened_dir(WasmWasiPreopenDir::read_write(host_path, guest_path))
  }
  methods! {
    pub const fn effective_allow_stdout(&self) -> bool => matches!(self.stdio_mode, WasmWasiStdioMode::BoundedLogger) && self.allow_stdout;
    pub const fn effective_allow_stderr(&self) -> bool => matches!(self.stdio_mode, WasmWasiStdioMode::BoundedLogger) && self.allow_stderr;
  }
  pub fn validate(&self) -> Result<(), WasmHostError> {
    bail_if!(self.max_stdio_line_bytes == Some(0), Err(inv("wasi.max_stdio_line_bytes must be greater than 0")));
    bail_if!(self.max_stdio_buffer_bytes == Some(0), Err(inv("wasi.max_stdio_buffer_bytes must be greater than 0")));
    if let (Some(l), Some(b)) = (self.max_stdio_line_bytes, self.max_stdio_buffer_bytes)
      && l > b
    {
      return Err(inv("wasi.max_stdio_line_bytes cannot exceed wasi.max_stdio_buffer_bytes"));
    }
    for (k, v) in &self.env {
      bail_if!(k.trim().is_empty(), Err(inv("wasi.env key cannot be empty")));
      bail_if!(k.as_bytes().iter().any(|&b| b == b'=' || b == 0), Err(inv(format!("wasi.env key {k:?} cannot contain '=' or NUL"))));
      bail_if!(v.as_bytes().contains(&0), Err(inv(format!("wasi.env value for key {k:?} cannot contain NUL"))));
    }
    bail_if!(self.args.iter().any(|a| a.as_bytes().contains(&0)), Err(inv("wasi.args entry cannot contain NUL")));
    if !self.preopened_dirs.is_empty() {
      let mut seen_guests = HashSet::with_capacity(self.preopened_dirs.len());
      for dir in &self.preopened_dirs {
        for (label, path) in [("host_path", &dir.host_path), ("guest_path", &dir.guest_path)] {
          bail_if!(path.trim().is_empty(), Err(inv(format!("wasi.preopened_dirs {label} cannot be empty"))));
          bail_if!(path.contains('\0'), Err(inv("wasi.preopened_dirs path cannot contain NUL")));
          bail_if!(path.split(['/', '\\']).any(|seg| seg == ".."), Err(inv(format!("wasi.preopened_dirs {label} {path:?} cannot contain '..' segments"))));
        }
        let norm_guest = normalize_guest_preopen_path(&dir.guest_path);
        bail_if!(!seen_guests.insert(norm_guest), Err(inv(format!("wasi.preopened_dirs contains duplicate guest_path {:?}", dir.guest_path))));
      }
    }
    validate_socket_addr_set(&self.allowed_socket_addrs, "allowed_socket_addrs")?;
    validate_socket_addr_set(&self.allowed_bind_addrs, "allowed_bind_addrs")?;
    for host in &self.allowed_dns_hosts {
      bail_if!(normalize_dns_host_entry(host).is_none(), Err(inv(format!("wasi.allowed_dns_hosts entry {host:?} is not a valid DNS hostname"))));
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
        when!(env.len() >= limits.max_env_entries => break);
        let_or!(Some(host_val) = ceiling.env.get(k) => continue);
        let n = k.len().saturating_add(host_val.len());
        when!(n <= MAX_ITEM && tot.saturating_add(n) <= MAX_TOTAL => {
          tot += n;
          env.insert(k.clone(), host_val.clone());
        });
      }
    }
    let mut args = Vec::new();
    if limits.allow_args && limits.max_args > 0 && !ceiling.args.is_empty() {
      let allowed: HashSet<&str> = ceiling.args.iter().map(String::as_str).collect();
      let mut tot = 0usize;
      for a in self.args.iter().filter(|a| allowed.contains(a.as_str()) && a.len() <= MAX_ITEM) {
        when!(args.len() >= limits.max_args => break);
        when!(tot.saturating_add(a.len()) <= MAX_TOTAL => { tot += a.len(); args.push(a.clone()); });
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
    let allowed_socket_addrs = if allow_tcp || allow_udp { clamp_socket_addr_set(&self.allowed_socket_addrs, &ceiling.allowed_socket_addrs, limits.max_socket_addrs) } else { BTreeSet::new() };
    let allowed_bind_addrs = if allow_tcp || allow_udp { clamp_socket_addr_set(&self.allowed_bind_addrs, &ceiling.allowed_bind_addrs, limits.max_socket_addrs) } else { BTreeSet::new() };
    let mut allowed_dns_hosts = BTreeSet::new();
    if allow_ip_name_lookup && limits.max_socket_addrs > 0 && !self.allowed_dns_hosts.is_empty() && !ceiling.allowed_dns_hosts.is_empty() {
      let ceiling_hosts: HashSet<String> = ceiling.allowed_dns_hosts.iter().filter_map(|h| normalize_dns_host_entry(h)).collect();
      for host in &self.allowed_dns_hosts {
        when!(allowed_dns_hosts.len() >= limits.max_socket_addrs => break);
        if let Some(norm) = normalize_dns_host_entry(host)
          && ceiling_hosts.contains(&norm)
        {
          allowed_dns_hosts.insert(norm);
        }
      }
    }
    Self {
      stdio_mode: if is_log { WasmWasiStdioMode::BoundedLogger } else { WasmWasiStdioMode::Drop },
      allow_stdout: is_log && self.allow_stdout && ceiling.allow_stdout && limits.allow_stdout,
      allow_stderr: is_log && self.allow_stderr && ceiling.allow_stderr && limits.allow_stderr,
      env,
      args,
      allow_wall_clock: self.allow_wall_clock && ceiling.allow_wall_clock && limits.allow_wall_clock,
      allow_monotonic_clock: self.allow_monotonic_clock && ceiling.allow_monotonic_clock && limits.allow_monotonic_clock,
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
def_struct! {
  #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)] pub struct WasmWasiClampLimits {
    pub allow_stdout: bool, pub allow_stderr: bool, pub allow_env: bool, pub allow_args: bool, pub allow_wall_clock: bool, pub allow_monotonic_clock: bool, pub allow_tcp: bool,
    pub allow_udp: bool, pub allow_ip_name_lookup: bool, pub max_env_entries: usize, pub max_args: usize, pub max_socket_addrs: usize, pub max_stdio_line_bytes: usize,
    pub max_stdio_buffer_bytes: usize,
  }
}
def_struct! {
  #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)] #[serde(default, deny_unknown_fields)] pub struct WasmManifestLimits {
    pub max_memory_bytes: Option<usize>, pub max_payload_bytes: Option<usize>, pub max_stdio_line_bytes: Option<usize>, pub max_stdio_buffer_bytes: Option<usize>,
    pub max_subscriptions: Option<usize>, pub max_provided_services: Option<usize>, pub max_event_hops: Option<u8>, pub max_routes_per_plugin: Option<usize>,
    pub max_head_hooks_per_plugin: Option<usize>, pub max_active_timers: Option<usize>, pub min_timer_interval_ms: Option<u64>, pub event_queue_capacity: Option<usize>,
    pub max_table_elements: Option<u32>, pub max_instances: Option<usize>, pub max_tables: Option<usize>, pub max_memories: Option<usize>, pub init_fuel: Option<u64>,
    pub initial_fuel: Option<u64>, pub dispose_fuel: Option<u64>, pub epoch_deadline: Option<u64>, pub max_invocations_per_instance: Option<u64>, pub max_idle_memory_bytes: Option<usize>,
    pub idle_ttl_ms: Option<u64>,
  }
}
impl WasmManifestLimits {
  pub fn validate(&self) -> Result<(), WasmHostError> {
    macro_rules! nz {
      ($($f:ident),+ $(,)?) => { $(if self.$f == Some(0) { return Err(inv(concat!("limits.", stringify!($f), " must be greater than 0"))); })+ };
    }
    nz!(
      max_memory_bytes, max_payload_bytes, max_stdio_line_bytes, max_stdio_buffer_bytes, max_head_hooks_per_plugin, event_queue_capacity, max_table_elements, max_instances, max_tables, max_memories,
      init_fuel, initial_fuel, dispose_fuel, epoch_deadline, max_invocations_per_instance, max_idle_memory_bytes, idle_ttl_ms
    );
    if let (Some(a), Some(b)) = (self.max_stdio_line_bytes, self.max_stdio_buffer_bytes)
      && a > b
    {
      return Err(inv("limits.max_stdio_line_bytes cannot exceed limits.max_stdio_buffer_bytes"));
    }
    Ok(())
  }
}
def_struct! {
  #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)] #[serde(default, deny_unknown_fields)] pub struct WasmPluginManifest {
    pub name: String, pub inject: HashSet<String>, pub allowed_events: HashSet<String>, pub allowed_outbound_hosts: HashSet<String>, pub allowed_env: HashSet<String>,
    pub allowed_kv_stores: HashSet<String>, pub allowed_variables: HashSet<String>, pub allowed_provides: HashSet<String>, pub fs_root: Option<String>,
    pub profile: Option<WasmResourceProfile>, pub limits: Option<WasmManifestLimits>, pub wasi: Option<WasmWasiPolicy>, pub config_schema: Option<WasmConfigSchema>,
    pub expected_blake3: Option<String>, pub signature: Option<signature::WasmSignedEnvelope>,
  }
}
impl WasmPluginManifest {
  pub fn new(name: impl Into<String>) -> Self {
    Self { name: name.into(), ..Self::default() }
  }
  set_builders!(
    with_inject => inject,
    with_allowed_events => allowed_events,
    with_allowed_outbound_hosts => allowed_outbound_hosts,
    with_allowed_env => allowed_env,
    with_allowed_kv_stores => allowed_kv_stores,
    with_allowed_variables => allowed_variables,
    with_allowed_provides => allowed_provides,
  );
  opt_builders! {
    with_fs_root(r: impl Into<String>) => fs_root = Some(r.into());
    with_profile(p: WasmResourceProfile) => profile = Some(p);
    with_limits(l: WasmManifestLimits) => limits = Some(l);
    with_wasi(w: WasmWasiPolicy) => wasi = Some(w);
    with_config_schema(s: WasmConfigSchema) => config_schema = Some(s);
    with_expected_blake3(s: impl Into<String>) => expected_blake3 = Some(s.into());
    with_signature(s: signature::WasmSignedEnvelope) => signature = Some(s);
  }
  pub fn has_policy_overrides(&self) -> bool {
    !self.inject.is_empty()
      || !self.allowed_events.is_empty()
      || !self.allowed_outbound_hosts.is_empty()
      || !self.allowed_env.is_empty()
      || !self.allowed_kv_stores.is_empty()
      || !self.allowed_variables.is_empty()
      || !self.allowed_provides.is_empty()
      || self.fs_root.is_some()
      || self.profile.is_some()
      || self.limits.is_some()
      || self.wasi.is_some()
      || self.config_schema.is_some()
  }
  pub fn validate(&self) -> Result<(), WasmHostError> {
    for (set, msg) in [
      (&self.inject, "manifest inject service name cannot be empty"),
      (&self.allowed_events, "manifest allowed_events topic cannot be empty"),
      (&self.allowed_outbound_hosts, "manifest allowed_outbound_hosts entry cannot be empty"),
      (&self.allowed_env, "manifest allowed_env key cannot be empty"),
      (&self.allowed_kv_stores, "manifest allowed_kv_stores name cannot be empty"),
      (&self.allowed_variables, "manifest allowed_variables key cannot be empty"),
      (&self.allowed_provides, "manifest allowed_provides service name cannot be empty"),
    ] {
      bail_if!(set.iter().any(|s| is_blank(s)), Err(inv(msg)));
    }
    for svc in &self.allowed_provides {
      bail_if!(is_reserved_service_name(svc), Err(inv(format!("manifest allowed_provides cannot include reserved host service {svc:?}"))));
    }
    bail_if!(self.fs_root.as_deref().is_some_and(is_blank), Err(inv("manifest fs_root cannot be empty")));
    when!(let Some(ref l) = self.limits => l.validate()?);
    when!(let Some(ref w) = self.wasi => w.validate()?);
    when!(let Some(ref s) = self.config_schema => s.validate()?);
    when!(let Some(ref h) = self.expected_blake3 => parse_blake3_hex(h)?);
    if let Some(ref s) = self.signature
      && s.version != signature::WASM_SIGNATURE_ENVELOPE_VERSION
    {
      return Err(inv(format!("unsupported signature envelope version {} (expected {})", s.version, signature::WASM_SIGNATURE_ENVELOPE_VERSION)));
    }
    Ok(())
  }
}
pub fn parse_blake3_hex(hex: &str) -> Result<cordis_integrity::Blake3Hash, WasmHostError> {
  let t = hex.trim();
  cordis_integrity::Blake3Hash::from_hex(t.strip_prefix("blake3:").unwrap_or(t)).map_err(|e| inv(format!("invalid expected_blake3: {e}")))
}
/// Static, target-independent [`cordis_spec::SchemaType`] for declarative `.wasm` manifest fields.
pub fn decl_wasm_manifest_schema() -> &'static cordis_spec::SchemaType {
  use cordis_spec::{ObjectBuilder, SchemaType};
  static SCHEMA: std::sync::LazyLock<SchemaType> = std::sync::LazyLock::new(|| {
    let s = || SchemaType::String { min_len: None, max_len: None, one_of: None, format: None };
    let sa = || SchemaType::Array { items: Box::new(s()), max_items: None, min_items: None, unique_items: false };
    let str_or_arr = || SchemaType::Union { variants: vec![s(), sa()] };
    let u = || SchemaType::Number { min: Some(0.0), max: None, integer: true, exclusive_min: None, exclusive_max: None, multiple_of: None };
    let opt = |t| SchemaType::Optional { inner: Box::new(t) };
    let add_opt = |mut b: ObjectBuilder, keys: &str, ty: &dyn Fn() -> SchemaType| -> ObjectBuilder {
      for k in keys.split_whitespace() {
        b = b.field(k, opt(ty()), false);
      }
      b
    };
    let u8_num = || SchemaType::Number { min: Some(0.0), max: Some(255.0), integer: true, exclusive_min: None, exclusive_max: None, multiple_of: None };
    let u16_num = || SchemaType::Number { min: Some(0.0), max: Some(65535.0), integer: true, exclusive_min: None, exclusive_max: None, multiple_of: None };
    let fixed_bytes = |len: usize| SchemaType::Array { items: Box::new(u8_num()), max_items: Some(len), min_items: Some(len), unique_items: false };
    let limits = add_opt(
      SchemaType::object().field("max_event_hops", opt(u8_num()), false),
      concat!(
        "max_memory_bytes max_payload_bytes max_stdio_line_bytes max_stdio_buffer_bytes max_subscriptions ",
        "max_provided_services maxProvidedServices max_routes_per_plugin max_head_hooks_per_plugin max_active_timers ", "min_timer_interval_ms event_queue_capacity max_table_elements max_instances ",
        "max_tables max_memories init_fuel initial_fuel dispose_fuel epoch_deadline ", "max_invocations_per_instance max_idle_memory_bytes idle_ttl_ms"
      ),
      &u,
    )
    .build();
    let preopen_dir = SchemaType::object()
      .field("host_path", s(), true)
      .field("guest_path", s(), true)
      .field("mode", opt(SchemaType::String { min_len: None, max_len: None, one_of: Some(vec!["read_only".into(), "read_write".into()]), format: None }), false)
      .build();
    let wasi = add_opt(
      add_opt(
        SchemaType::object()
          .field("stdio_mode", opt(SchemaType::String { min_len: None, max_len: None, one_of: Some(vec!["drop".into(), "bounded_logger".into()]), format: None }), false)
          .field("env", opt(SchemaType::Map { values: Box::new(s()), min_properties: None, max_properties: None }), false)
          .field("args", opt(sa()), false)
          .field("preopened_dirs", opt(SchemaType::Array { items: Box::new(preopen_dir), max_items: None, min_items: None, unique_items: false }), false)
          .field("allowed_socket_addrs", opt(sa()), false)
          .field("allowed_bind_addrs", opt(sa()), false)
          .field("allowed_dns_hosts", opt(sa()), false),
        "allow_stdout allow_stderr allow_wall_clock allow_monotonic_clock allow_tcp allow_udp allow_ip_name_lookup block_private_ips allow_loopback",
        &|| SchemaType::Boolean,
      ),
      "max_stdio_line_bytes max_stdio_buffer_bytes",
      &u,
    )
    .build();
    let sig_body = SchemaType::object()
      .field("artifact_digest", fixed_bytes(cordis_integrity::BLAKE3_HASH_LEN), true)
      .field("plugin_name", opt(s()), false)
      .field("manifest_digest", opt(fixed_bytes(cordis_integrity::BLAKE3_HASH_LEN)), false)
      .field("not_before", opt(u()), false)
      .field("expires_at", opt(u()), false)
      .build();
    let sig = SchemaType::object()
      .field("version", u16_num(), true)
      .field("key_id", fixed_bytes(cordis_integrity::BLAKE3_HASH_LEN), true)
      .field("body", sig_body, true)
      .field("signature", fixed_bytes(cordis_integrity::ML_DSA_65_SIGNATURE_LEN), true)
      .build();
    let inject = SchemaType::Union { variants: vec![s(), sa(), SchemaType::object().lenient().build()] };
    let b = SchemaType::object().field("inject", opt(inject), false).field("limits", opt(limits), false).field("wasi", opt(wasi), false).field("signature", opt(sig), false);
    let b = add_opt(
      b,
      "events allowed_events allowedEvents allowed_outbound_hosts allowedOutboundHosts allowed_env allowedEnv allowed_kv_stores allowedKvStores allowed_variables allowedVariables allowed_provides allowedProvides",
      &str_or_arr,
    );
    let b = add_opt(b, "max_provided_services maxProvidedServices", &u);
    let b = add_opt(b, "name fs_root fsRoot profile blake3 expected_blake3", &s);
    let route_obj = SchemaType::object().field("method", opt(s()), false).field("path", s(), true).field("max_body_bytes", opt(u()), false).field("maxBodyBytes", opt(u()), false).build();
    let route_item = SchemaType::Union { variants: vec![s(), route_obj] };
    let route_field = SchemaType::Union { variants: vec![route_item.clone(), SchemaType::Array { items: Box::new(route_item), max_items: None, min_items: None, unique_items: false }] };
    let b = add_opt(b, "routes http_routes httpRoutes", &|| route_field.clone());
    add_opt(b, "config_schema configSchema", &|| SchemaType::object().lenient().build()).build()
  });
  &SCHEMA
}
#[cfg(not(target_arch = "wasm32"))]
mod sidecar_io;
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
pub use sidecar_io::{ConfinedWasmBundle, ConfinedWasmSidecars, read_confined_wasm_bundle, read_confined_wasm_bundle_if_signed, read_confined_wasm_sidecars};
#[cfg(not(target_arch = "wasm32"))]
pub use sidecar_io::{
  decode_and_validate_sidecar, find_wasm_sidecar_manifest, load_wasm_sidecar_manifest, load_wasm_sidecar_manifest_confined, read_regular_file_bounded_io, read_regular_file_relative_bounded_io,
};
pub mod signature;
