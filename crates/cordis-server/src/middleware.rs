//! Feature-gated server middlewares: `acl`, `cors`, `forwarded`, `rate_limit`, `static_files`.

#[cfg(any(feature = "acl", feature = "forwarded"))]
mod net_match {
  use std::net::{IpAddr, Ipv6Addr};

  pub(super) fn parse_bracketed_v6(s: &str) -> Option<Ipv6Addr> {
    let rest = s.strip_prefix('[')?;
    let (inner, after) = rest.split_once(']')?;
    if !after.is_empty() {
      let port = after.strip_prefix(':')?;
      if !port.bytes().all(|b| b.is_ascii_digit()) {
        return None;
      }
      port.parse::<u16>().ok()?;
    }
    inner.parse::<Ipv6Addr>().ok()
  }

  pub(super) fn strip_port_v4_or_host(s: &str) -> Option<&str> {
    match s.rsplit_once(':') {
      Some((h, p)) if !h.contains(':') && p.parse::<u16>().is_ok() => Some(h),
      Some(_) => None,
      None => Some(s),
    }
  }

  pub(super) fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
      IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
      v4 => v4,
    }
  }

  #[cfg(feature = "forwarded")]
  pub(super) trait IpBits: Copy + Eq + std::hash::Hash {
    const MAX_PREFIX: u8;
    fn mask(prefix: u8) -> Self;
    fn masked(self, mask: Self) -> Self;
  }

  #[cfg(feature = "forwarded")]
  impl IpBits for u32 {
    const MAX_PREFIX: u8 = 32;
    #[inline]
    fn mask(prefix: u8) -> Self {
      u32::MAX.checked_shl(32 - u32::from(prefix)).unwrap_or(0)
    }
    #[inline]
    fn masked(self, mask: Self) -> Self {
      self & mask
    }
  }

  #[cfg(feature = "forwarded")]
  impl IpBits for u128 {
    const MAX_PREFIX: u8 = 128;
    #[inline]
    fn mask(prefix: u8) -> Self {
      u128::MAX.checked_shl(128 - u32::from(prefix)).unwrap_or(0)
    }
    #[inline]
    fn masked(self, mask: Self) -> Self {
      self & mask
    }
  }

  #[cfg(feature = "forwarded")]
  #[derive(Debug, Clone, Default, PartialEq, Eq)]
  pub(super) struct CidrTable<T: IpBits> {
    any: bool,
    buckets: Vec<(T, std::collections::HashSet<T>)>,
  }

  #[cfg(feature = "forwarded")]
  impl<T: IpBits> CidrTable<T> {
    pub(super) fn from_entries(entries: impl IntoIterator<Item = (T, u8)>) -> Self {
      let mut any = false;
      let mut map: std::collections::BTreeMap<u8, std::collections::HashSet<T>> = std::collections::BTreeMap::new();
      for (bits, prefix) in entries {
        if prefix == 0 {
          any = true;
        } else if prefix <= T::MAX_PREFIX {
          let m = T::mask(prefix);
          map.entry(prefix).or_default().insert(bits.masked(m));
        }
      }
      let buckets = if any { Vec::new() } else { map.into_iter().rev().map(|(pfx, set)| (T::mask(pfx), set)).collect() };
      Self { any, buckets }
    }

    pub(super) fn contains(&self, bits: T) -> bool {
      self.any || self.buckets.iter().any(|&(mask, ref nets)| nets.contains(&bits.masked(mask)))
    }
  }
}

#[cfg(feature = "acl")]
pub mod acl {
  use super::net_match::{normalize_ip, parse_bracketed_v6, strip_port_v4_or_host};
  use serde::{Deserialize, Serialize};
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(rename_all = "snake_case")]
  pub enum AllowedHosts {
    Any,
    List(Vec<String>),
  }
  #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(default)]
  pub struct AclConfig {
    pub allowed_hosts: Option<AllowedHosts>,
    pub deny_hosts: Vec<String>,
  }
  fn norm(raw: &str) -> Option<String> {
    let s = raw.trim().to_ascii_lowercase();
    if s.is_empty() {
      return None;
    }
    if s.starts_with('[') {
      return parse_bracketed_v6(&s).map(|ip| normalize_ip(std::net::IpAddr::V6(ip)).to_string());
    }
    if let Ok(ip) = s.parse::<std::net::Ipv6Addr>() {
      return Some(normalize_ip(std::net::IpAddr::V6(ip)).to_string());
    }
    let host = strip_port_v4_or_host(&s)?.trim_end_matches('.');
    (!host.is_empty()).then(|| host.to_owned())
  }
  #[derive(Debug, Clone, Default)]
  struct CompiledHostSet {
    any: bool,
    exact: std::collections::HashSet<String>,
    suffixes: std::collections::HashSet<String>,
  }
  impl CompiledHostSet {
    fn from_patterns(patterns: &[String]) -> Self {
      let mut out = Self::default();
      for pat in patterns {
        let Some(p) = norm(pat) else { continue };
        if p == "*" {
          out.any = true;
        } else if let Some(s) = p.strip_prefix("*.") {
          if !s.is_empty() {
            out.suffixes.insert(s.to_owned());
          }
        } else {
          out.exact.insert(p);
        }
      }
      out
    }
    fn matches(&self, normalized_host: &str) -> bool {
      if self.any || self.exact.contains(normalized_host) {
        return true;
      }
      if self.suffixes.is_empty() {
        return false;
      }
      let mut rest = normalized_host;
      while let Some((_, suffix)) = rest.split_once('.') {
        if self.suffixes.contains(suffix) {
          return true;
        }
        rest = suffix;
      }
      false
    }
  }
  #[derive(Debug, Clone)]
  pub struct AclMatcher {
    allow_all: bool,
    allow: CompiledHostSet,
    deny: CompiledHostSet,
  }
  impl AclMatcher {
    pub fn new(cfg: &AclConfig) -> Self {
      let (allow_all, allow) = match &cfg.allowed_hosts {
        None | Some(AllowedHosts::Any) => (true, CompiledHostSet::default()),
        Some(AllowedHosts::List(l)) => (false, CompiledHostSet::from_patterns(l)),
      };
      Self { allow_all, allow, deny: CompiledHostSet::from_patterns(&cfg.deny_hosts) }
    }
    pub fn allows_host(&self, raw: &str) -> bool {
      let Some(h) = norm(raw) else { return false };
      (self.allow_all || self.allow.matches(&h)) && !self.deny.matches(&h)
    }
  }
  impl AclConfig {
    pub fn compile(&self) -> AclMatcher {
      AclMatcher::new(self)
    }
    pub fn allows_host(&self, raw: &str) -> bool {
      self.compile().allows_host(raw)
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn register(ctx: &cordis_core::Context, cfg: AclConfig) -> Result<cordis_core::Disposable, cordis_core::CoreError> {
    let matcher = std::sync::Arc::new(cfg.compile());
    ctx.events().on_cascade_async::<crate::ServerRequestEvent, _>(
      move |p, next| {
        let matcher = std::sync::Arc::clone(&matcher);
        Box::pin(async move {
          let host = p.req.headers().get_cow("host");
          if !matcher.allows_host(host.as_deref().unwrap_or("")) {
            return Ok(Err(crate::HttpError::new(404, Some("Not Found")).into()));
          }
          next().await
        })
      },
      Default::default(),
    )
  }
}

#[cfg(feature = "cors")]
pub mod cors {
  use serde::{Deserialize, Serialize};
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(rename_all = "snake_case")]
  pub enum OriginPolicy {
    Any,
    Reflect,
    Exact(String),
    List(Vec<String>),
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(default)]
  pub struct CorsConfig {
    pub origin: OriginPolicy,
    pub methods: Vec<String>,
    pub allowed_headers: Option<Vec<String>>,
    pub exposed_headers: Vec<String>,
    pub credentials: bool,
    pub max_age: Option<u32>,
    pub preflight_continue: bool,
    pub options_success_status: u16,
  }
  impl Default for CorsConfig {
    fn default() -> Self {
      let methods = ["GET", "HEAD", "PUT", "PATCH", "POST", "DELETE"].map(Into::into).to_vec();
      Self { origin: OriginPolicy::Any, methods, allowed_headers: None, exposed_headers: vec![], credentials: false, max_age: None, preflight_continue: false, options_success_status: 204 }
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  enum CompiledOrigin {
    Any,
    Reflect,
    Exact(String),
    Set(std::collections::HashSet<String>),
  }
  #[cfg(not(target_arch = "wasm32"))]
  struct CompiledCors {
    origin: CompiledOrigin,
    methods: String,
    allowed_headers: Option<String>,
    exposed_headers: Option<String>,
    credentials: bool,
    max_age: Option<String>,
    preflight_continue: bool,
    options_success_status: u16,
  }
  #[cfg(not(target_arch = "wasm32"))]
  impl CompiledCors {
    fn new(cfg: CorsConfig) -> Self {
      let origin = match cfg.origin {
        OriginPolicy::Any => CompiledOrigin::Any,
        OriginPolicy::Reflect => CompiledOrigin::Reflect,
        OriginPolicy::Exact(e) => CompiledOrigin::Exact(e),
        OriginPolicy::List(l) => CompiledOrigin::Set(l.into_iter().collect()),
      };
      let methods = cfg.methods.join(", ");
      let allowed_headers = cfg.allowed_headers.map(|a| a.join(", "));
      let exposed_headers = (!cfg.exposed_headers.is_empty()).then(|| cfg.exposed_headers.join(", "));
      let max_age = cfg.max_age.map(|m| m.to_string());
      Self { origin, methods, allowed_headers, exposed_headers, credentials: cfg.credentials, max_age, preflight_continue: cfg.preflight_continue, options_success_status: cfg.options_success_status }
    }
    fn varies_by_origin(&self) -> bool {
      !matches!(self.origin, CompiledOrigin::Any)
    }
    fn match_origin<'a>(&self, origin: &'a str) -> Option<&'a str> {
      match &self.origin {
        CompiledOrigin::Any => Some("*"),
        CompiledOrigin::Reflect => Some(origin),
        CompiledOrigin::Exact(e) => (e == origin).then_some(origin),
        CompiledOrigin::Set(s) => s.contains(origin).then_some(origin),
      }
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn is_valid_cors_header_value(v: &str) -> bool {
    v.bytes().all(|b| (0x20..0x7f).contains(&b))
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn register(ctx: &cordis_core::Context, cfg: CorsConfig) -> Result<cordis_core::Disposable, crate::ServerError> {
    if cfg.credentials && matches!(cfg.origin, OriginPolicy::Any) {
      return Err(crate::ServerError::internal("CORS credentials cannot be combined with wildcard origin '*'"));
    }
    let cfg = std::sync::Arc::new(CompiledCors::new(cfg));
    ctx
      .events()
      .on_cascade_async::<crate::ServerRequestEvent, _>(
        move |p, next| {
          let cfg = std::sync::Arc::clone(&cfg);
          Box::pin(async move {
            if cfg.varies_by_origin() {
              p.res.append_header("vary", "Origin");
            }
            let origin = p.req.headers().get_cow("origin");
            let Some(o) = origin.as_deref().and_then(|o| cfg.match_origin(o)) else {
              return next().await;
            };
            p.res.set_header_str("access-control-allow-origin", o);
            if cfg.credentials {
              p.res.set_header_str("access-control-allow-credentials", "true");
            }
            if let Some(ref exposed) = cfg.exposed_headers {
              p.res.set_header_str("access-control-expose-headers", exposed.as_str());
            }
            if p.req.method() == "OPTIONS" && p.req.headers().get_first("access-control-request-method").is_some() {
              p.res.set_header_str("access-control-allow-methods", cfg.methods.as_str());
              if let Some(ref ah) = cfg.allowed_headers {
                p.res.set_header_str("access-control-allow-headers", ah.as_str());
              } else {
                p.res.append_header("vary", "Access-Control-Request-Headers");
                if let Some(h) = p.req.headers().get_cow("access-control-request-headers") {
                  if !is_valid_cors_header_value(&h) {
                    return Ok(Err(crate::HttpError::new(400, Some("Invalid Access-Control-Request-Headers")).into()));
                  }
                  p.res.set_header_str("access-control-allow-headers", &h);
                }
              }
              if let Some(ref ma) = cfg.max_age {
                p.res.set_header_str("access-control-max-age", ma.as_str());
              }
              if !cfg.preflight_continue {
                p.res.status(cfg.options_success_status).bytes(Vec::new());
                return Ok(Ok(()));
              }
            }
            next().await
          })
        },
        Default::default(),
      )
      .map_err(Into::into)
  }
}

#[cfg(feature = "forwarded")]
pub mod forwarded {
  use super::net_match::{CidrTable, IpBits, normalize_ip as norm_ip, parse_bracketed_v6, strip_port_v4_or_host};
  use serde::{Deserialize, Serialize};
  use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub struct IpRange(IpAddr, u8);
  impl IpRange {
    pub fn parse(cidr: &str) -> Option<Self> {
      let t = cidr.trim();
      let (s, pfx) = t.split_once('/').map_or((t, None), |(i, p)| (i, Some(p)));
      let ip = s.parse::<IpAddr>().ok()?;
      let max = if ip.is_ipv4() { u32::MAX_PREFIX } else { u128::MAX_PREFIX };
      let p = match pfx {
        Some(v) => v.parse::<u8>().ok()?,
        None => max,
      };
      if p > max {
        return None;
      }
      if let IpAddr::V6(v6) = ip
        && let Some(v4) = v6.to_ipv4_mapped()
      {
        return if p >= 96 { Some(Self(IpAddr::V4(v4), p - 96)) } else { Some(Self(IpAddr::V6(Ipv6Addr::from(u128::from(v6) & u128::mask(p))), p)) };
      }
      Some(Self(ip, p))
    }
    pub fn contains(self, ip: IpAddr) -> bool {
      match (self.0, normalize_ip(ip)) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
          let m = u32::mask(self.1);
          u32::from(a).masked(m) == u32::from(b).masked(m)
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => {
          let m = u128::mask(self.1);
          u128::from(a).masked(m) == u128::from(b).masked(m)
        }
        _ => false,
      }
    }
  }
  pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    norm_ip(ip)
  }
  pub fn parse_ip(raw: &str) -> Option<IpAddr> {
    let s = raw.trim().trim_matches('"');
    if s.starts_with('[') {
      return parse_bracketed_v6(s).map(|v| normalize_ip(IpAddr::V6(v)));
    }
    if let Ok(ip) = s.parse::<IpAddr>() {
      return Some(normalize_ip(ip));
    }
    strip_port_v4_or_host(s)?.parse::<Ipv4Addr>().ok().map(IpAddr::V4)
  }
  #[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(rename_all = "snake_case")]
  pub enum TrustProxyConfig {
    #[default]
    None,
    All(bool),
    Hops(usize),
    Ranges(Vec<String>),
  }
  #[derive(Debug, Clone, Default, PartialEq, Eq)]
  struct CompiledRanges {
    v4: CidrTable<u32>,
    v6: CidrTable<u128>,
  }
  impl CompiledRanges {
    fn from_ranges(ranges: impl IntoIterator<Item = IpRange>) -> Self {
      let (mut v4, mut v6) = (Vec::new(), Vec::new());
      for range in ranges {
        match range.0 {
          IpAddr::V4(ip) => v4.push((u32::from(ip), range.1)),
          IpAddr::V6(ip) => v6.push((u128::from(ip), range.1)),
        }
      }
      Self { v4: CidrTable::from_entries(v4), v6: CidrTable::from_entries(v6) }
    }
    fn contains(&self, ip: IpAddr) -> bool {
      match normalize_ip(ip) {
        IpAddr::V4(v4) => self.v4.contains(u32::from(v4)),
        IpAddr::V6(v6) => self.v6.contains(u128::from(v6)),
      }
    }
  }
  #[derive(Debug, Clone, PartialEq, Eq)]
  enum CompiledTrustProxy {
    None,
    All,
    Hops(usize),
    Ranges(CompiledRanges),
  }
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct TrustProxyMatcher(CompiledTrustProxy);
  impl TrustProxyMatcher {
    pub fn new(cfg: &TrustProxyConfig) -> Self {
      let inner = match cfg {
        TrustProxyConfig::None | TrustProxyConfig::All(false) => CompiledTrustProxy::None,
        TrustProxyConfig::All(true) => CompiledTrustProxy::All,
        TrustProxyConfig::Hops(n) => CompiledTrustProxy::Hops(*n),
        TrustProxyConfig::Ranges(list) => {
          let mut ranges = Vec::with_capacity(list.len());
          for e in list {
            let t = e.trim();
            if t.eq_ignore_ascii_case("loopback") {
              ranges.extend([IpRange(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 0)), 8), IpRange(IpAddr::V6(Ipv6Addr::LOCALHOST), 128)]);
            } else if t.eq_ignore_ascii_case("linklocal") {
              ranges.extend([IpRange(IpAddr::V4(Ipv4Addr::new(169, 254, 0, 0)), 16), IpRange(IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0)), 10)]);
            } else if t.eq_ignore_ascii_case("uniquelocal") {
              ranges.extend([
                IpRange(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 0)), 8),
                IpRange(IpAddr::V4(Ipv4Addr::new(172, 16, 0, 0)), 12),
                IpRange(IpAddr::V4(Ipv4Addr::new(192, 168, 0, 0)), 16),
                IpRange(IpAddr::V6(Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 0)), 7),
              ]);
            } else if let Some(r) = IpRange::parse(t) {
              ranges.push(r);
            }
          }
          CompiledTrustProxy::Ranges(CompiledRanges::from_ranges(ranges))
        }
      };
      Self(inner)
    }
    fn is_trusted(&self, ip: IpAddr, hop: usize) -> bool {
      match &self.0 {
        CompiledTrustProxy::None => false,
        CompiledTrustProxy::All => true,
        CompiledTrustProxy::Hops(n) => hop < *n,
        CompiledTrustProxy::Ranges(ranges) => ranges.contains(ip),
      }
    }
    pub fn resolve_client_ip(&self, peer_ip: IpAddr, xff: Option<&str>) -> IpAddr {
      let mut client = normalize_ip(peer_ip);
      if self.is_trusted(client, 0)
        && let Some(xff) = xff
      {
        for (i, token) in xff.rsplit(',').enumerate() {
          let Some(ip) = parse_ip(token) else {
            break;
          };
          client = ip;
          if !self.is_trusted(ip, i + 1) {
            break;
          }
        }
      }
      client
    }
  }
  impl TrustProxyConfig {
    pub fn compile(&self) -> TrustProxyMatcher {
      TrustProxyMatcher::new(self)
    }
    pub fn resolve_client_ip(&self, peer_ip: IpAddr, xff: Option<&str>) -> IpAddr {
      self.compile().resolve_client_ip(peer_ip, xff)
    }
  }
}

#[cfg(feature = "rate-limit")]
pub mod rate_limit {
  use super::forwarded::TrustProxyConfig;
  use cordis_core::lock::lock;
  use serde::{Deserialize, Serialize};
  use std::collections::{HashMap, VecDeque, hash_map::RandomState};
  use std::{
    hash::BuildHasher,
    sync::Mutex,
    time::{Duration, Instant},
  };

  const SHARDS: usize = 16;
  struct Shard {
    cap: usize,
    seq: u64,
    map: HashMap<String, (u64, Instant, u64)>,
    order: VecDeque<(String, u64)>,
  }
  impl Shard {
    fn check(&mut self, key: &str, now: Instant, max: u64, win: Duration) -> RateLimitResult {
      while let Some((old, g)) = self.order.front() {
        match self.map.get(old) {
          Some(x) if x.2 == *g && now < x.1 => break,
          Some(x) if x.2 == *g => {
            let (old, _) = self.order.pop_front().expect("front");
            self.map.remove(&old);
          }
          _ => {
            self.order.pop_front();
          }
        }
      }
      let expired = self.map.get(key).is_some_and(|e| now >= e.1);
      if expired || !self.map.contains_key(key) {
        while !expired
          && self.map.len() >= self.cap
          && let Some((old, g)) = self.order.pop_front()
        {
          if self.map.get(&old).is_some_and(|x| x.2 == g) {
            self.map.remove(&old);
          }
        }
        self.seq += 1;
        self.order.push_back((key.to_owned(), self.seq));
        self.map.insert(key.to_owned(), (0, now + win, self.seq));
      }
      let (cnt, exp, _) = self.map.get_mut(key).expect("present");
      let allowed = *cnt < max;
      *cnt += u64::from(allowed);
      let reset_secs = exp.saturating_duration_since(now).as_secs().max(1);
      RateLimitResult { allowed, limit: max, remaining: max.saturating_sub(*cnt), reset_secs }
    }
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(default)]
  pub struct RateLimitConfig {
    pub max: u64,
    pub window_ms: u64,
    pub max_keys: usize,
    pub add_headers: bool,
    pub error_message: String,
    pub trust_proxy: TrustProxyConfig,
  }
  impl Default for RateLimitConfig {
    fn default() -> Self {
      Self { max: 100, window_ms: 60_000, max_keys: 10_000, add_headers: true, error_message: "Too Many Requests".into(), trust_proxy: TrustProxyConfig::None }
    }
  }
  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub struct RateLimitResult {
    pub allowed: bool,
    pub limit: u64,
    pub remaining: u64,
    pub reset_secs: u64,
  }
  pub struct RateLimitStore {
    max: u64,
    window: Duration,
    hasher: RandomState,
    shards: [Mutex<Shard>; SHARDS],
  }
  impl RateLimitStore {
    pub fn new(cfg: &RateLimitConfig) -> Self {
      let t = cfg.max_keys.max(1);
      let shards = std::array::from_fn(|i| Mutex::new(Shard { cap: (t / SHARDS + usize::from(i < t % SHARDS)).max(1), seq: 0, map: HashMap::new(), order: VecDeque::new() }));
      Self { max: cfg.max, window: Duration::from_millis(cfg.window_ms.max(1)), hasher: RandomState::new(), shards }
    }
    pub fn check_at(&self, key: &str, now: Instant) -> RateLimitResult {
      let i = (self.hasher.hash_one(key) as usize) & (SHARDS - 1);
      lock(&self.shards[i]).check(key, now, self.max, self.window)
    }
    pub fn check(&self, key: &str) -> RateLimitResult {
      self.check_at(key, Instant::now())
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn register(ctx: &cordis_core::Context, cfg: RateLimitConfig) -> Result<cordis_core::Disposable, crate::ServerError> {
    let trust_proxy = cfg.trust_proxy.compile();
    let st = std::sync::Arc::new((RateLimitStore::new(&cfg), trust_proxy, cfg));
    ctx
      .events()
      .on_cascade_async::<crate::ServerRequestEvent, _>(
        move |p, next| {
          let st = std::sync::Arc::clone(&st);
          Box::pin(async move {
            if st.2.max == 0 {
              return next().await;
            }
            let xff = p.req.headers().get_cow("x-forwarded-for");
            let key = p.req.remote_ip().map_or_else(|| "unknown".into(), |ip| st.1.resolve_client_ip(ip, xff.as_deref()).to_string());
            let r = st.0.check(&key);
            if r.allowed {
              if st.2.add_headers {
                p.res.set_header("x-ratelimit-limit", r.limit.to_string()).set_header("x-ratelimit-remaining", r.remaining.to_string()).set_header("x-ratelimit-reset", r.reset_secs.to_string());
              }
              return next().await;
            }
            let mut err = crate::HttpError::new(429, Some(st.2.error_message.clone())).with_code("RATE_LIMITED");
            if st.2.add_headers {
              err.headers.extend([("x-ratelimit-limit".into(), r.limit.to_string()), ("x-ratelimit-remaining".into(), "0".into()), ("retry-after".into(), r.reset_secs.to_string())]);
            }
            Ok(Err(err.into()))
          })
        },
        Default::default(),
      )
      .map_err(Into::into)
  }
}

#[cfg(feature = "static-files")]
pub mod static_files {
  use serde::{Deserialize, Serialize};
  use std::collections::BTreeMap;
  #[cfg(not(target_arch = "wasm32"))]
  use {
    crate::http::{format_http_date, is_fresh},
    crate::{HttpResponseData, HttpRoute, Request, Response, RouteNext, RouteOptions, RoutePath, Server, ServerError},
    bytes::Bytes,
    cordis_core::Context,
    cordis_fs::{EntryType, Fs, FsError, FsErrorCode, FsIntercept, FsPermissionSet, ResolveAndStatResult, StatOptions, Stats, glob::GlobMatcher},
    futures_util::StreamExt,
    std::sync::Arc,
    tokio::sync::OnceCell,
    url::Url,
  };
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
  #[serde(rename_all = "lowercase")]
  pub enum DotfilesPolicy {
    #[default]
    Ignore,
    Deny,
    Allow,
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  #[serde(default)]
  pub struct StaticConfig {
    pub root: String,
    pub index: Vec<String>,
    pub extensions: Vec<String>,
    pub dotfiles: DotfilesPolicy,
    pub etag: bool,
    pub last_modified: bool,
    pub max_age: u64,
    pub immutable: bool,
    pub cache_control: bool,
    pub redirect: bool,
    pub precompressed: bool,
    pub fallthrough: bool,
    pub accept_ranges: bool,
    pub spa_fallback: Option<String>,
    pub exclude: Vec<String>,
    pub headers: BTreeMap<String, String>,
  }
  impl Default for StaticConfig {
    fn default() -> Self {
      Self {
        root: String::new(),
        index: vec!["index.html".into()],
        extensions: vec![],
        dotfiles: DotfilesPolicy::Ignore,
        etag: true,
        last_modified: true,
        max_age: 0,
        immutable: false,
        cache_control: true,
        redirect: true,
        precompressed: false,
        fallthrough: true,
        accept_ranges: true,
        spa_fallback: None,
        exclude: vec![],
        headers: BTreeMap::new(),
      }
    }
  }
  impl StaticConfig {
    pub fn new(root: impl Into<String>) -> Self {
      Self { root: root.into(), ..Self::default() }
    }
  }
  pub fn mime_type_for_path(path: &str) -> &'static str {
    const M: &str = "html=text/html; charset=utf-8|htm=text/html; charset=utf-8|css=text/css; charset=utf-8|js=text/javascript; charset=utf-8|mjs=text/javascript; charset=utf-8|json=application/json; charset=utf-8|txt=text/plain; charset=utf-8|md=text/plain; charset=utf-8|xml=application/xml; charset=utf-8|svg=image/svg+xml|png=image/png|jpg=image/jpeg|jpeg=image/jpeg|gif=image/gif|webp=image/webp|ico=image/x-icon|woff2=font/woff2|wasm=application/wasm|pdf=application/pdf";
    let ext = path.rsplit('.').next().unwrap_or("");
    M.split('|').find_map(|p| p.split_once('=').filter(|(k, _)| k.eq_ignore_ascii_case(ext)).map(|x| x.1)).unwrap_or("application/octet-stream")
  }
  pub fn parse_single_byte_range(hdr: &str, total: u64) -> Result<Option<(u64, u64)>, &'static str> {
    let Some(spec) = hdr.trim().strip_prefix("bytes=") else {
      return Ok(None);
    };
    let (s, e) = spec.split_once('-').filter(|_| !spec.contains(',') && total > 0).ok_or("range")?;
    let (s, e) = (s.trim(), e.trim());
    let (a, b) = if s.is_empty() {
      (total.saturating_sub(e.parse::<u64>().ok().filter(|&n| n > 0).ok_or("range")?), total - 1)
    } else {
      let a = s.parse::<u64>().map_err(|_| "range")?;
      let b = if e.is_empty() { total - 1 } else { e.parse::<u64>().map_err(|_| "range")?.min(total - 1) };
      (a, b)
    };
    (a < total && b >= a).then_some(Some((a, b))).ok_or("range")
  }
  #[cfg(not(target_arch = "wasm32"))]
  struct CachedRoot {
    root: Url,
    confined_fs: Fs,
  }
  #[cfg(not(target_arch = "wasm32"))]
  struct State {
    fs: Fs,
    root: Url,
    cached_root: OnceCell<CachedRoot>,
    prefix: String,
    cfg: StaticConfig,
    excludes: GlobMatcher,
  }
  #[cfg(not(target_arch = "wasm32"))]
  pub fn register(ctx: &Context, cfg: StaticConfig) -> Result<Arc<HttpRoute>, ServerError> {
    let srv = ctx.get_named::<Server>("std:server").ok_or_else(|| ServerError::internal("std:server not registered"))?;
    let fs = ctx.get_named::<Fs>("std:fs").ok_or_else(|| ServerError::internal("std:fs not registered"))?;
    let fs = fs.with_intercept(fs.resolve_intercept()).map_err(|e| ServerError::internal(e.to_string()))?;
    let raw = if cfg.root.contains("://") {
      Url::parse(&cfg.root).map_err(|e| ServerError::internal(e.to_string()))?
    } else {
      let p = std::path::PathBuf::from(&cfg.root);
      let abs = if p.is_absolute() { p } else { std::env::current_dir().unwrap_or_default().join(p) };
      Url::from_directory_path(&abs).map_err(|_| ServerError::internal(format!("invalid root: {}", cfg.root)))?
    };
    let root = Url::parse(&format!("{}/", raw.as_str().trim_end_matches('/'))).map_err(|e| ServerError::internal(e.to_string()))?;
    let prefix = srv
      .resolve_intercept()
      .path
      .map(|p| {
        let rp = RoutePath::new(p);
        if rp.as_str() == "/" { String::new() } else { rp.as_str().to_owned() }
      })
      .unwrap_or_default();
    let st = Arc::new(State { fs, root, cached_root: OnceCell::new(), prefix, excludes: GlobMatcher::new(&cfg.exclude), cfg });
    srv.all(
      ctx,
      "/*path",
      Arc::new(move |req, res, next| {
        let st = Arc::clone(&st);
        Box::pin(async move { serve(&st, req, res, next).await })
      }),
      RouteOptions::new(),
    )
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn push_segments(base: &Url, segs: &[&str]) -> Result<Url, FsError> {
    let mut u = base.clone();
    if !segs.is_empty() {
      let mut ps = u.path_segments_mut().map_err(|()| FsError::new(FsErrorCode::InvalidPath, None, "cannot modify URL path"))?;
      ps.pop_if_empty();
      for &seg in segs {
        if !seg.is_empty() {
          ps.push(seg);
        }
      }
    }
    Ok(u)
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn append_ext(url: &Url, ext: &str) -> Option<Url> {
    let mut u = url.clone();
    let last = u.path_segments()?.next_back()?.to_owned();
    if last.is_empty() {
      return None;
    }
    let dec = cordis_fs::decode_percent_strict(&last)?;
    let mut ps = u.path_segments_mut().ok()?;
    ps.pop();
    ps.push(&format!("{dec}{ext}"));
    drop(ps);
    Some(u)
  }
  #[cfg(not(target_arch = "wasm32"))]
  async fn cached_root(st: &State) -> Result<&CachedRoot, FsError> {
    st.cached_root
      .get_or_try_init(|| async {
        let croot = st.fs.realpath(st.root.clone()).await?;
        let croot_trimmed = croot.as_str().trim_end_matches('/');
        let pfx = format!("{croot_trimmed}/");
        let root = Url::parse(&pfx).map_err(|e| FsError::new(FsErrorCode::InvalidPath, None, e.to_string()))?;
        let confined_fs = st.fs.with_intercept(FsIntercept::allow(pfx.as_str(), FsPermissionSet::READ))?;
        Ok(CachedRoot { root, confined_fs })
      })
      .await
  }
  #[cfg(not(target_arch = "wasm32"))]
  struct ResolvedFile {
    logical: Url,
    canonical: Url,
    stats: Stats,
    precompressed: Option<&'static str>,
  }
  #[cfg(not(target_arch = "wasm32"))]
  enum ResolveOutcome {
    File(Box<ResolvedFile>),
    RedirectDir,
  }
  #[cfg(not(target_arch = "wasm32"))]
  async fn serve(st: &State, req: Request, res: Response, next: RouteNext) -> Result<Option<HttpResponseData>, ServerError> {
    if !matches!(req.method(), "GET" | "HEAD") {
      return next().await;
    }
    let empty = |s| Ok(Some(HttpResponseData::new(s, Bytes::new())));
    let reject = |s, next: RouteNext| async move { if st.cfg.fallthrough { next().await } else { empty(s) } };
    let raw_path = req.path();
    let sub_path = if st.prefix.is_empty() {
      raw_path
    } else if raw_path == st.prefix {
      ""
    } else if let Some(rest) = raw_path.strip_prefix(&st.prefix)
      && rest.starts_with('/')
    {
      rest
    } else {
      return next().await;
    };
    let Some(dec) = cordis_fs::decode_percent_strict(sub_path) else {
      return reject(400, next).await;
    };
    let rel = dec.trim_start_matches('/');
    if rel.split('/').any(|s| s == ".." || s.contains('\\') || s.contains('\0')) {
      return reject(400, next).await;
    }
    let segs: Vec<&str> = rel.split('/').filter(|s| !s.is_empty() && *s != ".").collect();
    if let Err(e) = check_segments_access(&segs, &st.excludes, st.cfg.dotfiles) {
      return if e.code == FsErrorCode::PermissionDenied { empty(403) } else { reject(404, next).await };
    }
    let Ok(cached) = cached_root(st).await else {
      return empty(500);
    };
    let pre_encs: &[(&'static str, &'static str)] = if st.cfg.precompressed
      && let Some(ae) = req.headers().get_cow("accept-encoding")
    {
      match crate::http::accept::negotiate_encodings(Some(&ae), &["br", "gzip"]) {
        Some("br") => {
          if crate::http::accept::negotiate_encodings(Some(&ae), &["gzip"]).is_some() {
            &[("br", ".br"), ("gzip", ".gz")]
          } else {
            &[("br", ".br")]
          }
        }
        Some("gzip") => {
          if crate::http::accept::negotiate_encodings(Some(&ae), &["br"]).is_some() {
            &[("gzip", ".gz"), ("br", ".br")]
          } else {
            &[("gzip", ".gz")]
          }
        }
        _ => &[],
      }
    } else {
      &[]
    };
    let mut attempt = 0u8;
    let (logical, s, pre, etag, last_mod, range, opened) = loop {
      let target = resolve(&cached.confined_fs, &cached.root, &st.excludes, &segs, &st.cfg, raw_path.ends_with('/'), st.cfg.redirect && !raw_path.ends_with('/'), pre_encs).await;
      let (logical, url, s, pre) = match target {
        Ok(ResolveOutcome::RedirectDir) => {
          let trimmed = raw_path.trim_start_matches('/');
          let mut loc = format!("/{trimmed}/");
          if let Some((_, q)) = req.url().split_once('?') {
            loc.push('?');
            loc.push_str(q);
          }
          res.status(301).set_header("location", loc).bytes(Vec::new());
          return Ok(None);
        }
        Ok(ResolveOutcome::File(f)) => (f.logical, f.canonical, f.stats, f.precompressed),
        Err(e) if matches!(e.code, FsErrorCode::Unknown | FsErrorCode::Busy) && attempt < 4 => {
          attempt += 1;
          continue;
        }
        Err(e) => {
          return match e.code {
            FsErrorCode::NotFound => reject(404, next).await,
            FsErrorCode::PermissionDenied | FsErrorCode::InterceptDenied | FsErrorCode::NotSupported | FsErrorCode::CrossesDevices => empty(403),
            FsErrorCode::InvalidPath => empty(400),
            _ => empty(500),
          };
        }
      };
      let etag = st.cfg.etag.then(|| format!("W/\"{:x}-{:x}\"", s.size, s.mtime_ms.max(0) as u64));
      let last_mod = (st.cfg.last_modified && s.mtime_ms >= 0).then(|| format_http_date((s.mtime_ms / 1000) as u64)).flatten();
      if is_fresh(req.headers(), etag.as_deref(), Some(s.mtime_ms)) {
        if let Some(ref e) = etag {
          res.set_header("etag", e.clone());
        }
        if let Some(d) = last_mod {
          res.set_header("last-modified", d);
        }
        if st.cfg.cache_control {
          let imm = if st.cfg.immutable { ", immutable" } else { "" };
          res.set_header("cache-control", format!("public, max-age={}{imm}", st.cfg.max_age));
        }
        for (k, v) in &st.cfg.headers {
          res.set_header(k, v.clone());
        }
        res.status(304).bytes(Vec::new());
        return Ok(None);
      }
      let total = s.size;
      let range = match (st.cfg.accept_ranges, req.headers().get_cow("range")) {
        (true, Some(rh)) => match parse_single_byte_range(&rh, total) {
          Ok(r) => r,
          Err(_) => {
            res.status(416).set_header("content-range", format!("bytes */{total}")).bytes(Vec::new());
            return Ok(None);
          }
        },
        _ => None,
      };
      let open_res = if req.method() == "HEAD" {
        Ok(None)
      } else {
        match cached.confined_fs.file(url).and_then(|mut file| {
          if let Some((a, b)) = range {
            file = file.slice(Some(a as i64), Some((b + 1) as i64));
          }
          file.stream(None)
        }) {
          Ok(mut strm) => match strm.next().await {
            Some(Ok(first)) => Ok(Some((ntex::util::Bytes::from(first), strm))),
            Some(Err(e)) => Err(e),
            None => Ok(None),
          },
          Err(e) => Err(e),
        }
      };
      match open_res {
        Ok(opened) => break (logical, s, pre, etag, last_mod, range, opened),
        Err(e) if matches!(e.code, FsErrorCode::Unknown | FsErrorCode::Busy) && attempt < 4 => {
          attempt += 1;
          continue;
        }
        Err(e) => {
          return match e.code {
            FsErrorCode::NotFound => reject(404, next).await,
            FsErrorCode::PermissionDenied | FsErrorCode::InterceptDenied | FsErrorCode::NotSupported | FsErrorCode::CrossesDevices => empty(403),
            FsErrorCode::InvalidPath => empty(400),
            _ => empty(500),
          };
        }
      }
    };
    let total = s.size;
    if let Some(ref e) = etag {
      res.set_header("etag", e.clone());
    }
    if let Some(d) = last_mod {
      res.set_header("last-modified", d);
    }
    if st.cfg.cache_control {
      let imm = if st.cfg.immutable { ", immutable" } else { "" };
      res.set_header("cache-control", format!("public, max-age={}{imm}", st.cfg.max_age));
    }
    res.set_header("content-type", mime_type_for_path(logical.path()));
    if let Some(enc) = pre {
      res.set_header("content-encoding", enc).append_header("vary", "Accept-Encoding");
    }
    if st.cfg.accept_ranges {
      res.set_header("accept-ranges", "bytes");
    }
    for (k, v) in &st.cfg.headers {
      res.set_header(k, v.clone());
    }
    if let Some((a, b)) = range {
      res.status(206).set_header("content-range", format!("bytes {a}-{b}/{total}")).set_header("content-length", (b - a + 1).to_string());
    } else {
      res.set_header("content-length", total.to_string());
    }
    if let Some((first, rest)) = opened {
      let rest = rest.map(|r| r.map(ntex::util::Bytes::from).map_err(|e| ServerError::internal(e.to_string())));
      res.native_stream(Box::pin(futures_util::stream::once(async move { Ok(first) }).chain(rest)));
    } else {
      res.bytes(Vec::new());
    }
    Ok(None)
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn into_file_outcome(logical: Url, r: ResolveAndStatResult, precompressed: Option<&'static str>) -> ResolveOutcome {
    ResolveOutcome::File(Box::new(ResolvedFile { logical, canonical: r.url, stats: r.stats, precompressed }))
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn is_security_err(e: &FsError) -> bool {
    matches!(e.code, FsErrorCode::PermissionDenied | FsErrorCode::InterceptDenied | FsErrorCode::NotSupported)
  }
  #[cfg(not(target_arch = "wasm32"))]
  struct FileCandidate {
    idx: usize,
    logical: Url,
    precompressed: Option<&'static str>,
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn push_candidate(urls: &mut Vec<Url>, url: Url, logical: Url, precompressed: Option<&'static str>) -> FileCandidate {
    let idx = urls.len();
    urls.push(url);
    FileCandidate { idx, logical, precompressed }
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn push_file_variants(urls: &mut Vec<Url>, out: &mut Vec<FileCandidate>, logical: Url, pre_encs: &[(&'static str, &'static str)]) {
    for &(enc, ext) in pre_encs {
      if let Some(pu) = append_ext(&logical, ext) {
        out.push(push_candidate(urls, pu, logical.clone(), Some(enc)));
      }
    }
    out.push(push_candidate(urls, logical.clone(), logical, None));
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn url_rel_segments(root: &Url, url: &Url) -> Option<Vec<String>> {
    let root_str = root.as_str();
    let url_str = url.as_str();
    let Some(encoded_rel) = url_str.strip_prefix(root_str) else {
      return (url_str == root_str.trim_end_matches('/')).then(Vec::new);
    };
    let decoded = cordis_fs::decode_percent_strict(encoded_rel)?;
    Some(decoded.split('/').filter(|s| !s.is_empty() && *s != ".").map(str::to_owned).collect())
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn check_segments_access<S: AsRef<str>>(segs: &[S], excludes: &GlobMatcher, dotfiles: DotfilesPolicy) -> Result<(), FsError> {
    if segs.iter().any(|s| s.as_ref().starts_with('.')) {
      match dotfiles {
        DotfilesPolicy::Deny => return Err(FsError::new(FsErrorCode::PermissionDenied, None, "dotfile denied")),
        DotfilesPolicy::Ignore => return Err(FsError::new(FsErrorCode::NotFound, None, "dotfile ignored")),
        DotfilesPolicy::Allow => {}
      }
    }
    let joined: Vec<&str> = segs.iter().map(AsRef::as_ref).collect();
    if excludes.is_match(&joined.join("/")) {
      return Err(FsError::new(FsErrorCode::NotFound, None, "excluded"));
    }
    Ok(())
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn check_single_url_access(root: &Url, url: &Url, excludes: &GlobMatcher, dotfiles: DotfilesPolicy) -> Result<(), FsError> {
    let Some(segs) = url_rel_segments(root, url) else {
      return Err(FsError::new(FsErrorCode::NotFound, None, "excluded"));
    };
    check_segments_access(&segs, excludes, dotfiles)
  }
  #[cfg(not(target_arch = "wasm32"))]
  fn check_url_access(root: &Url, logical: &Url, canonical: &Url, excludes: &GlobMatcher, dotfiles: DotfilesPolicy) -> Result<(), FsError> {
    check_single_url_access(root, logical, excludes, dotfiles)?;
    check_single_url_access(root, canonical, excludes, dotfiles)
  }
  #[cfg(not(target_arch = "wasm32"))]
  async fn eval_file_list(
    fs: &Fs, root: &Url, excludes: &GlobMatcher, dotfiles: DotfilesPolicy, urls: &[Url], results: &[Result<ResolveAndStatResult, FsError>], list: &[FileCandidate],
  ) -> Result<Option<ResolveOutcome>, FsError> {
    let mut extra: Option<(usize, Vec<Result<ResolveAndStatResult, FsError>>)> = None;
    for (pos, cand) in list.iter().enumerate() {
      let res = if cand.idx < results.len() {
        results.get(cand.idx)
      } else {
        if extra.is_none() {
          let rem_urls: Vec<Url> = list[pos..].iter().map(|c| urls[c.idx].clone()).collect();
          extra = Some((pos, fs.resolve_and_stat_batch(&rem_urls, StatOptions::default()).await?));
        }
        let (base, fb) = extra.as_ref().unwrap();
        fb.get(pos - base)
      };
      match res {
        Some(Ok(r)) if r.stats.entry_type == EntryType::File => match check_url_access(root, &cand.logical, &r.url, excludes, dotfiles) {
          Ok(()) => return Ok(Some(into_file_outcome(cand.logical.clone(), r.clone(), cand.precompressed))),
          Err(e) if e.code == FsErrorCode::PermissionDenied => return Err(e),
          Err(_) => continue,
        },
        Some(Err(e)) if cand.precompressed.is_none() && is_security_err(e) => return Err(e.clone()),
        _ => {}
      }
    }
    Ok(None)
  }
  #[cfg(not(target_arch = "wasm32"))]
  async fn probe_file_list(fs: &Fs, root: &Url, excludes: &GlobMatcher, dotfiles: DotfilesPolicy, urls: &[Url], list: &[FileCandidate]) -> Result<Option<ResolveOutcome>, FsError> {
    if list.is_empty() {
      return Ok(None);
    }
    let results = fs.resolve_and_stat_batch(urls, StatOptions::default()).await?;
    eval_file_list(fs, root, excludes, dotfiles, urls, &results, list).await
  }
  #[cfg(not(target_arch = "wasm32"))]
  #[allow(clippy::too_many_arguments)]
  async fn resolve_phase(
    fs: &Fs, root: &Url, excludes: &GlobMatcher, segs: &[&str], cfg: &StaticConfig, ends_with_slash: bool, allow_redirect: bool, probe_index: bool, probe_extensions: bool,
    pre_encs: &[(&'static str, &'static str)],
  ) -> Result<ResolveOutcome, FsError> {
    let t = push_segments(root, segs)?;
    let mut urls = Vec::with_capacity(pre_encs.len() + 1);
    let mut precompressed = Vec::new();
    if !segs.is_empty() && !ends_with_slash {
      for &(enc, ext) in pre_encs {
        if let Some(pu) = append_ext(&t, ext) {
          precompressed.push(push_candidate(&mut urls, pu, t.clone(), Some(enc)));
        }
      }
    }
    let direct = push_candidate(&mut urls, t.clone(), t.clone(), None);
    let results = fs.resolve_and_stat_batch(&urls, StatOptions::default()).await?;
    if let Some(found) = eval_file_list(fs, root, excludes, cfg.dotfiles, &urls, &results, &precompressed).await? {
      return Ok(found);
    }
    let direct_res = match results.get(direct.idx) {
      Some(r) => r.clone(),
      None => {
        let mut batch = fs.resolve_and_stat_batch(std::slice::from_ref(&urls[direct.idx]), StatOptions::default()).await?;
        batch.pop().unwrap_or_else(|| Err(FsError::new(FsErrorCode::NotFound, None, "not found")))
      }
    };
    match direct_res {
      Ok(r) if r.stats.entry_type == EntryType::File => {
        check_url_access(root, &direct.logical, &r.url, excludes, cfg.dotfiles)?;
        Ok(into_file_outcome(direct.logical, r, None))
      }
      Ok(r) if r.stats.entry_type == EntryType::Directory => {
        check_url_access(root, &direct.logical, &r.url, excludes, cfg.dotfiles)?;
        if allow_redirect {
          return Ok(ResolveOutcome::RedirectDir);
        }
        if probe_index && !cfg.index.is_empty() {
          let mut idx_urls = Vec::new();
          let mut index = Vec::new();
          for i in &cfg.index {
            let idx_segs: Vec<&str> = i.split('/').filter(|s| !s.is_empty()).collect();
            if let Ok(u) = push_segments(&t, &idx_segs) {
              push_file_variants(&mut idx_urls, &mut index, u, pre_encs);
            }
          }
          if let Some(found) = probe_file_list(fs, root, excludes, cfg.dotfiles, &idx_urls, &index).await? {
            return Ok(found);
          }
        }
        Err(FsError::new(FsErrorCode::NotFound, None, "index not found"))
      }
      Err(e) => {
        if e.code == FsErrorCode::NotFound
          && probe_extensions
          && !cfg.extensions.is_empty()
          && let Some((last, init)) = segs.split_last()
        {
          let mut ext_urls = Vec::new();
          let mut extensions = Vec::new();
          for x in &cfg.extensions {
            let with_ext = format!("{last}.{}", x.trim_start_matches('.'));
            let mut ext_segs = init.to_vec();
            ext_segs.push(&with_ext);
            if let Ok(u) = push_segments(root, &ext_segs) {
              push_file_variants(&mut ext_urls, &mut extensions, u, pre_encs);
            }
          }
          if let Some(found) = probe_file_list(fs, root, excludes, cfg.dotfiles, &ext_urls, &extensions).await? {
            return Ok(found);
          }
        }
        Err(e)
      }
      Ok(_) => Err(FsError::new(FsErrorCode::NotFound, None, "not a file")),
    }
  }
  #[cfg(not(target_arch = "wasm32"))]
  #[allow(clippy::too_many_arguments)]
  async fn resolve(
    fs: &Fs, root: &Url, excludes: &GlobMatcher, segs: &[&str], cfg: &StaticConfig, ends_with_slash: bool, allow_redirect: bool, pre_encs: &[(&'static str, &'static str)],
  ) -> Result<ResolveOutcome, FsError> {
    match resolve_phase(fs, root, excludes, segs, cfg, ends_with_slash, allow_redirect, !allow_redirect, true, pre_encs).await {
      Err(e) if e.code == FsErrorCode::NotFound => {
        if let Some(ref fallback) = cfg.spa_fallback {
          let spa_segs: Vec<&str> = fallback.trim_start_matches('/').split('/').filter(|s| !s.is_empty() && *s != ".").collect();
          let spa_is_dir = fallback.ends_with('/');
          resolve_phase(fs, root, excludes, &spa_segs, cfg, spa_is_dir, false, true, false, pre_encs).await
        } else {
          Err(e)
        }
      }
      other => other,
    }
  }
}
