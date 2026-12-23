//! SSRF IP/hostname filtering, DNS pinning cache, and rustls TLS configuration.

use std::borrow::Cow;
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, OnceLock};

use serde::{Deserialize, Serialize};

pub const SSRF_BLOCKED_PREFIX: &str = "SSRF blocked:";
pub const DEFAULT_TLS_SESSION_CACHE_CAPACITY: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SsrfError {
  InvalidUrl,
  BlockedHostname { host: String },
  BlockedIp { host: String, ip: IpAddr },
  DnsResolutionFailed { host: String, reason: String },
}
impl fmt::Display for SsrfError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::InvalidUrl => write!(f, "{SSRF_BLOCKED_PREFIX} invalid URL"),
      Self::BlockedHostname { host } => write!(f, "{SSRF_BLOCKED_PREFIX} hostname '{host}'"),
      Self::BlockedIp { host, ip } => {
        write!(f, "{SSRF_BLOCKED_PREFIX} host '{host}' resolved to {ip}")
      }
      Self::DnsResolutionFailed { host, reason } => {
        write!(f, "DNS resolution failed for '{host}': {reason}")
      }
    }
  }
}
impl std::error::Error for SsrfError {}
impl SsrfError {
  pub fn sanitized_reason(&self) -> String {
    match self {
      Self::InvalidUrl => "invalid target URL".into(),
      Self::BlockedHostname { .. } => "target hostname is not allowed".into(),
      Self::BlockedIp { .. } => "target IP address is not allowed".into(),
      Self::DnsResolutionFailed { reason, .. } => format!("DNS resolution failed: {reason}"),
    }
  }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpClass {
  Public,
  Loopback,
  Private,
  LinkLocal,
  Unspecified,
  Multicast,
  Broadcast,
  Discard,
  Documentation,
  CarrierGradeNat,
  Benchmarking,
  Reserved,
}
impl IpClass {
  pub const fn is_public(self) -> bool {
    matches!(self, Self::Public)
  }
  pub const fn is_always_forbidden(self, allow_loopback: bool) -> bool {
    match self {
      Self::Unspecified | Self::Multicast | Self::Broadcast | Self::Discard => true,
      Self::Loopback => !allow_loopback,
      _ => false,
    }
  }
  pub const fn reason(self) -> &'static str {
    match self {
      Self::Public => "public",
      Self::Loopback => "loopback",
      Self::Private => "private",
      Self::LinkLocal => "link-local",
      Self::Unspecified => "unspecified",
      Self::Multicast => "multicast",
      Self::Broadcast => "broadcast",
      Self::Discard => "discard",
      Self::Documentation => "documentation",
      Self::CarrierGradeNat => "cgnat",
      Self::Benchmarking => "benchmarking",
      Self::Reserved => "reserved",
    }
  }
}
const fn ipv4_from_u16_pair(hi: u16, lo: u16) -> Ipv4Addr {
  Ipv4Addr::new((hi >> 8) as u8, hi as u8, (lo >> 8) as u8, lo as u8)
}
pub const fn classify_ipv4(ip: Ipv4Addr) -> IpClass {
  let [a, b, c, d] = ip.octets();
  match (a, b, c, d) {
    (0, _, _, _) => IpClass::Unspecified,
    (10, _, _, _) | (172, 16..=31, _, _) | (192, 168, _, _) => IpClass::Private,
    (100, 64..=127, _, _) => IpClass::CarrierGradeNat,
    (127, _, _, _) => IpClass::Loopback,
    (169, 254, _, _) => IpClass::LinkLocal,
    (192, 0, 2, _) | (198, 51, 100, _) | (203, 0, 113, _) => IpClass::Documentation,
    (198, 18 | 19, _, _) => IpClass::Benchmarking,
    (224..=239, _, _, _) => IpClass::Multicast,
    (255, 255, 255, 255) => IpClass::Broadcast,
    (192, 0, 0, _) | (240..=255, _, _, _) => IpClass::Reserved,
    _ => IpClass::Public,
  }
}
pub const fn classify_ipv6(ip: Ipv6Addr) -> IpClass {
  if let Some(v4) = ip.to_ipv4_mapped() {
    return classify_ipv4(v4);
  }
  let s = ip.segments();
  match s {
    [0, 0, 0, 0, 0, 0, 0, 0] => IpClass::Unspecified,
    [0, 0, 0, 0, 0, 0, 0, 1] => IpClass::Loopback,
    [0, 0, 0, 0, 0, 0, hi, lo] => classify_ipv4(ipv4_from_u16_pair(hi, lo)),
    [0x0100, 0, 0, 0, _, _, _, _] => IpClass::Discard,
    [0x2001, 0x0db8, _, _, _, _, _, _] => IpClass::Documentation,
    [0x0064, 0xff9b, 0, 0, 0, 0, hi, lo] => match classify_ipv4(ipv4_from_u16_pair(hi, lo)) {
      IpClass::Public => IpClass::Reserved,
      other => other,
    },
    [0x2002, hi, lo, _, _, _, _, _] => match classify_ipv4(ipv4_from_u16_pair(hi, lo)) {
      IpClass::Public => IpClass::Reserved,
      other => other,
    },
    [0x2001, 0, _, _, _, _, hi, lo] => match classify_ipv4(ipv4_from_u16_pair(!hi, !lo)) {
      IpClass::Public => IpClass::Reserved,
      other => other,
    },
    [0, 0, 0, 0, 0xffff, 0, _, _] => IpClass::Reserved,
    [0x0064, 0xff9b, 1, _, _, _, _, _] => IpClass::Private,
    _ if (s[0] & 0xfe00) == 0xfc00 || (s[0] & 0xffc0) == 0xfec0 => IpClass::Private,
    _ if (s[0] & 0xffc0) == 0xfe80 => IpClass::LinkLocal,
    _ if (s[0] & 0xff00) == 0xff00 => IpClass::Multicast,
    _ => IpClass::Public,
  }
}
pub const fn classify_ip(ip: IpAddr) -> IpClass {
  match ip {
    IpAddr::V4(v4) => classify_ipv4(v4),
    IpAddr::V6(v6) => classify_ipv6(v6),
  }
}
pub const fn is_private_ip(ip: IpAddr) -> bool {
  !classify_ip(ip).is_public()
}
pub const fn is_loopback_ip(ip: IpAddr) -> bool {
  ip.is_loopback()
}
pub const fn is_blocked_ip(ip: IpAddr, allow_loopback: bool) -> bool {
  !(allow_loopback && is_loopback_ip(ip)) && is_private_ip(ip)
}
pub const fn is_private_ipv4(ip: Ipv4Addr) -> bool {
  !classify_ipv4(ip).is_public()
}
pub const fn is_private_ipv6(ip: Ipv6Addr) -> bool {
  !classify_ipv6(ip).is_public()
}
pub(crate) fn normalize_hostname_cow(host: &str) -> Cow<'_, str> {
  let trimmed = host.trim().trim_matches(|c| c == '[' || c == ']').trim_end_matches('.');
  if trimmed.bytes().any(|b| b.is_ascii_uppercase()) { Cow::Owned(trimmed.to_ascii_lowercase()) } else { Cow::Borrowed(trimmed) }
}
pub fn normalize_hostname(host: &str) -> String {
  normalize_hostname_cow(host).into_owned()
}
fn is_blocked_hostname_normalized(h: &str) -> bool {
  if h.is_empty() {
    return true;
  }
  if let Ok(ip) = h.parse::<IpAddr>() {
    return is_private_ip(ip);
  }
  matches!(h, "localhost" | "metadata.google.internal") || [".localhost", ".internal", ".local"].iter().any(|s| h.strip_suffix(s).is_some_and(|p| !p.is_empty()))
}
pub fn is_blocked_hostname(domain: &str) -> bool {
  let h = normalize_hostname_cow(domain);
  is_blocked_hostname_normalized(&h)
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ClientIdentity {
  Pem { cert_chain_pem: Vec<u8>, private_key_pem: Vec<u8> },
  PemBundle(Vec<u8>),
  Der { cert_chain_der: Vec<Vec<u8>>, private_key_der: Vec<u8> },
}
impl fmt::Debug for ClientIdentity {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::Pem { cert_chain_pem: c, .. } => write!(f, "ClientIdentity::Pem({}B, [REDACTED])", c.len()),
      Self::PemBundle(b) => write!(f, "ClientIdentity::PemBundle({}B, [REDACTED])", b.len()),
      Self::Der { cert_chain_der: c, .. } => write!(f, "ClientIdentity::Der({} certs, [REDACTED])", c.len()),
    }
  }
}
impl ClientIdentity {
  pub fn from_pem(c: impl Into<Vec<u8>>, k: impl Into<Vec<u8>>) -> Self {
    Self::Pem { cert_chain_pem: c.into(), private_key_pem: k.into() }
  }
  pub fn from_pem_bundle(p: impl Into<Vec<u8>>) -> Self {
    Self::PemBundle(p.into())
  }
  pub fn from_der(c: Vec<Vec<u8>>, k: impl Into<Vec<u8>>) -> Self {
    Self::Der { cert_chain_der: c, private_key_der: k.into() }
  }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct HttpTlsConfig {
  require_pq_kex: bool,
  custom_ca_certs_pem: Vec<Vec<u8>>,
  custom_ca_certs_der: Vec<Vec<u8>>,
  use_webpki_roots: bool,
  session_cache_capacity: usize,
  client_identity: Option<ClientIdentity>,
  #[serde(skip)]
  digest_cache: Arc<OnceLock<[u8; 32]>>,
}
impl PartialEq for HttpTlsConfig {
  fn eq(&self, other: &Self) -> bool {
    self.require_pq_kex == other.require_pq_kex
      && self.custom_ca_certs_pem == other.custom_ca_certs_pem
      && self.custom_ca_certs_der == other.custom_ca_certs_der
      && self.use_webpki_roots == other.use_webpki_roots
      && self.session_cache_capacity == other.session_cache_capacity
      && self.client_identity == other.client_identity
  }
}
impl Eq for HttpTlsConfig {}
impl fmt::Debug for HttpTlsConfig {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("HttpTlsConfig")
      .field("require_pq_kex", &self.require_pq_kex)
      .field("custom_ca_certs_pem", &self.custom_ca_certs_pem)
      .field("custom_ca_certs_der", &self.custom_ca_certs_der)
      .field("use_webpki_roots", &self.use_webpki_roots)
      .field("session_cache_capacity", &self.session_cache_capacity)
      .field("client_identity", &self.client_identity)
      .finish()
  }
}
impl Default for HttpTlsConfig {
  fn default() -> Self {
    Self {
      require_pq_kex: false,
      custom_ca_certs_pem: Vec::new(),
      custom_ca_certs_der: Vec::new(),
      use_webpki_roots: true,
      session_cache_capacity: DEFAULT_TLS_SESSION_CACHE_CAPACITY,
      client_identity: None,
      digest_cache: Arc::new(OnceLock::new()),
    }
  }
}
macro_rules! tls_fns {
    (set: [$($f:ident : $fld:ident : $t:ty),*]; push: [$($pf:ident : $pfld:ident),*]; id: [$($ifn:ident ($($ia:ident : $it:ty),*) => $ib:expr),*]) => {
        $(pub fn $f(mut self, v: $t) -> Self { self.$fld = v; self.digest_cache = Arc::new(OnceLock::new()); self })*
        $(pub fn $pf(mut self, v: impl Into<Vec<u8>>) -> Self { self.$pfld.push(v.into()); self.digest_cache = Arc::new(OnceLock::new()); self })*
        $(pub fn $ifn(mut self, $($ia: $it),*) -> Self { self.client_identity = Some($ib); self.digest_cache = Arc::new(OnceLock::new()); self })*
    };
}
impl HttpTlsConfig {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn require_pq_kex(&self) -> bool {
    self.require_pq_kex
  }
  pub fn custom_ca_certs_pem(&self) -> &[Vec<u8>] {
    &self.custom_ca_certs_pem
  }
  pub fn custom_ca_certs_der(&self) -> &[Vec<u8>] {
    &self.custom_ca_certs_der
  }
  pub fn use_webpki_roots(&self) -> bool {
    self.use_webpki_roots
  }
  pub fn session_cache_capacity(&self) -> usize {
    self.session_cache_capacity
  }
  pub fn client_identity(&self) -> Option<&ClientIdentity> {
    self.client_identity.as_ref()
  }
  pub fn digest(&self) -> [u8; 32] {
    *self.digest_cache.get_or_init(|| cordis_core::codec::encode_postcard(self).map(|b| *blake3::hash(&b).as_bytes()).unwrap_or_else(|_| *blake3::hash(&[]).as_bytes()))
  }
  tls_fns!(
      set: [with_require_pq_kex: require_pq_kex: bool, with_webpki_roots: use_webpki_roots: bool, with_session_cache_capacity: session_cache_capacity: usize];
      push: [with_custom_ca_pem: custom_ca_certs_pem, with_custom_ca_der: custom_ca_certs_der];
      id: [
          with_client_identity(id: ClientIdentity) => id,
          with_client_identity_pem(c: impl Into<Vec<u8>>, k: impl Into<Vec<u8>>) => ClientIdentity::from_pem(c, k),
          with_client_identity_pem_bundle(p: impl Into<Vec<u8>>) => ClientIdentity::from_pem_bundle(p),
          with_client_identity_der(c: Vec<Vec<u8>>, k: impl Into<Vec<u8>>) => ClientIdentity::from_der(c, k)
      ]
  );
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
  use std::collections::HashMap;
  use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
  #[cfg(feature = "tls")]
  use std::sync::OnceLock;
  #[cfg(feature = "tls")]
  use std::sync::atomic::{AtomicU64, Ordering};
  use std::sync::{Arc, Mutex};
  use std::time::{Duration, Instant};

  #[cfg(feature = "tls")]
  use rustls::client::{ClientConfig as RustlsClientConfig, ClientSessionMemoryCache};
  #[cfg(feature = "tls")]
  use rustls::crypto::CryptoProvider;
  #[cfg(feature = "tls")]
  use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
  #[cfg(feature = "tls")]
  use rustls::{ClientConfig, RootCertStore};
  use tokio::sync::watch;

  #[cfg(feature = "tls")]
  use super::{ClientIdentity, HttpTlsConfig};
  use super::{SsrfError, is_blocked_hostname_normalized, is_blocked_ip, normalize_hostname_cow};
  use crate::LruCache;
  #[cfg(feature = "tls")]
  use crate::service::HttpError;

  pub const DEFAULT_DNS_CACHE_CAPACITY: usize = 512;
  pub const DEFAULT_DNS_CACHE_TTL_MS: u64 = 30_000;

  #[derive(Debug, Clone, Copy)]
  pub struct DnsCacheConfig {
    pub capacity: usize,
    pub ttl: Duration,
  }
  impl Default for DnsCacheConfig {
    fn default() -> Self {
      Self { capacity: DEFAULT_DNS_CACHE_CAPACITY, ttl: Duration::from_millis(DEFAULT_DNS_CACHE_TTL_MS) }
    }
  }

  type DnsLookupResult = Result<Arc<[IpAddr]>, String>;
  type DnsInFlightRx = watch::Receiver<Option<DnsLookupResult>>;
  type DnsCacheMap = LruCache<String, (Arc<[IpAddr]>, Instant)>;
  pub type DnsResolverFn = Arc<dyn Fn(&str, u16) -> Result<Vec<IpAddr>, String> + Send + Sync>;

  struct DnsCacheState {
    cache: DnsCacheMap,
    in_flight: HashMap<String, DnsInFlightRx>,
  }

  struct InFlightCleanupGuard {
    state: Arc<Mutex<DnsCacheState>>,
    key: String,
    active: bool,
  }
  impl Drop for InFlightCleanupGuard {
    fn drop(&mut self) {
      if self.active
        && let Ok(mut g) = self.state.lock()
      {
        g.in_flight.remove(&self.key);
      }
    }
  }

  #[derive(Clone)]
  pub struct SsrfDnsCache {
    state: Arc<Mutex<DnsCacheState>>,
    ttl: Duration,
    resolver: Option<DnsResolverFn>,
  }
  impl Default for SsrfDnsCache {
    fn default() -> Self {
      Self::new()
    }
  }
  impl SsrfDnsCache {
    pub fn new() -> Self {
      Self::with_config(DnsCacheConfig::default())
    }
    pub fn with_config(cfg: DnsCacheConfig) -> Self {
      Self { state: Arc::new(Mutex::new(DnsCacheState { cache: LruCache::with_capacity(cfg.capacity), in_flight: HashMap::new() })), ttl: cfg.ttl, resolver: None }
    }
    pub fn with_config_and_resolver<F>(cfg: DnsCacheConfig, resolver: F) -> Self
    where
      F: Fn(&str, u16) -> Result<Vec<IpAddr>, String> + Send + Sync + 'static,
    {
      Self { state: Arc::new(Mutex::new(DnsCacheState { cache: LruCache::with_capacity(cfg.capacity), in_flight: HashMap::new() })), ttl: cfg.ttl, resolver: Some(Arc::new(resolver)) }
    }
    pub fn len(&self) -> usize {
      self.state.lock().map_or(0, |g| g.cache.len())
    }
    pub fn is_empty(&self) -> bool {
      self.len() == 0
    }
    pub fn clear(&self) {
      if let Ok(mut g) = self.state.lock() {
        g.cache.clear();
      }
    }
    pub async fn resolve_url(&self, url: &url::Url) -> Result<Vec<SocketAddr>, SsrfError> {
      self.resolve_url_with_loopback(url, false).await
    }
    pub async fn resolve_url_with_loopback(&self, url: &url::Url, lb: bool) -> Result<Vec<SocketAddr>, SsrfError> {
      self.resolve_and_validate(url.host_str().ok_or(SsrfError::InvalidUrl)?, url.port_or_known_default().ok_or(SsrfError::InvalidUrl)?, lb).await
    }
    pub async fn resolve_host_port_with_loopback(&self, host: &str, port: u16, lb: bool) -> Result<Vec<SocketAddr>, SsrfError> {
      self.resolve_and_validate(host, port, lb).await
    }
    pub async fn resolve_and_validate(&self, host: &str, port: u16, lb: bool) -> Result<Vec<SocketAddr>, SsrfError> {
      let norm = normalize_hostname_cow(host);
      let check = |ips: &[IpAddr]| {
        if let Some(&ip) = ips.iter().find(|&&ip| is_blocked_ip(ip, lb)) {
          return Err(SsrfError::BlockedIp { host: norm.as_ref().to_owned(), ip });
        }
        Ok(ips.iter().map(|&ip| SocketAddr::new(ip, port)).collect())
      };
      if let Ok(ip) = norm.parse::<IpAddr>() {
        return check(&[ip]);
      }
      if !lb && is_blocked_hostname_normalized(&norm) {
        return Err(SsrfError::BlockedHostname { host: norm.into_owned() });
      }

      enum LookupAction {
        Hit(Arc<[IpAddr]>),
        Wait(DnsInFlightRx),
        Lead(watch::Sender<Option<DnsLookupResult>>, DnsInFlightRx),
      }

      let action = {
        let mut g = self.state.lock().map_err(|_| SsrfError::DnsResolutionFailed { host: norm.as_ref().to_owned(), reason: "DNS cache lock poisoned".into() })?;
        if let Some((addrs, exp)) = g.cache.get(norm.as_ref())
          && *exp > Instant::now()
        {
          LookupAction::Hit(Arc::clone(addrs))
        } else if let Some(rx) = g.in_flight.get(norm.as_ref()) {
          LookupAction::Wait(rx.clone())
        } else {
          let (tx, rx) = watch::channel(None);
          g.in_flight.insert(norm.as_ref().to_owned(), rx.clone());
          LookupAction::Lead(tx, rx)
        }
      };

      let mut rx = match action {
        LookupAction::Hit(addrs) => return check(&addrs),
        LookupAction::Wait(rx) => rx,
        LookupAction::Lead(tx, rx) => {
          let key = norm.as_ref().to_owned();
          let state = Arc::clone(&self.state);
          let custom = self.resolver.clone();
          let ttl = self.ttl;
          drop(tokio::task::spawn_blocking(move || {
            let mut guard = InFlightCleanupGuard { state: Arc::clone(&state), key: key.clone(), active: true };
            let raw = match custom {
              Some(res) => res(key.as_str(), port),
              None => (key.as_str(), port).to_socket_addrs().map(|it| it.map(|sa| sa.ip()).collect::<Vec<_>>()).map_err(|e| e.to_string()),
            };
            let result: DnsLookupResult = raw.and_then(|ips| if ips.is_empty() { Err("no addresses returned".into()) } else { Ok(Arc::<[IpAddr]>::from(ips)) });
            if let Ok(mut g) = state.lock() {
              g.in_flight.remove(&key);
              guard.active = false;
              if let Ok(addrs) = &result
                && !addrs.iter().any(|&ip| is_blocked_ip(ip, lb))
              {
                g.cache.insert(key, (Arc::clone(addrs), Instant::now() + ttl));
              }
            }
            let _ = tx.send(Some(result));
          }));
          rx
        }
      };

      let resolved = rx
        .wait_for(Option::is_some)
        .await
        .map_err(|e| SsrfError::DnsResolutionFailed { host: norm.as_ref().to_owned(), reason: e.to_string() })?
        .as_ref()
        .cloned()
        .ok_or_else(|| SsrfError::DnsResolutionFailed { host: norm.as_ref().to_owned(), reason: "DNS lookup cancelled".into() })?
        .map_err(|reason| SsrfError::DnsResolutionFailed { host: norm.as_ref().to_owned(), reason })?;
      check(&resolved)
    }
  }

  #[cfg(feature = "tls")]
  pub const DEFAULT_VALIDATED_TLS_CACHE_CAPACITY: usize = 64;

  #[cfg(feature = "tls")]
  static VALIDATED_TLS_CACHE_BUILDS: AtomicU64 = AtomicU64::new(0);
  #[cfg(feature = "tls")]
  static VALIDATED_TLS_CACHE_HITS: AtomicU64 = AtomicU64::new(0);

  #[cfg(feature = "tls")]
  fn validated_tls_cache() -> &'static Mutex<LruCache<[u8; 32], Arc<RustlsClientConfig>>> {
    static CACHE: OnceLock<Mutex<LruCache<[u8; 32], Arc<RustlsClientConfig>>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(LruCache::with_capacity(DEFAULT_VALIDATED_TLS_CACHE_CAPACITY)))
  }

  #[cfg(feature = "tls")]
  pub fn validated_tls_cache_builds() -> u64 {
    VALIDATED_TLS_CACHE_BUILDS.load(Ordering::Relaxed)
  }

  #[cfg(feature = "tls")]
  pub fn validated_tls_cache_hits() -> u64 {
    VALIDATED_TLS_CACHE_HITS.load(Ordering::Relaxed)
  }

  #[cfg(feature = "tls")]
  pub fn validated_tls_cache_len() -> usize {
    validated_tls_cache().lock().map_or(0, |g| g.len())
  }

  #[cfg(feature = "tls")]
  fn webpki_root_store() -> &'static Arc<RootCertStore> {
    static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    ROOTS.get_or_init(|| {
      let mut roots = RootCertStore::empty();
      roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
      Arc::new(roots)
    })
  }

  #[cfg(feature = "tls")]
  pub fn pq_crypto_provider(require_pq_kex: bool) -> Arc<CryptoProvider> {
    static DEFAULT_PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    static PQ_ONLY_PROVIDER: OnceLock<Arc<CryptoProvider>> = OnceLock::new();
    if require_pq_kex {
      Arc::clone(PQ_ONLY_PROVIDER.get_or_init(|| {
        let mut p = rustls::crypto::aws_lc_rs::default_provider();
        p.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
        Arc::new(p)
      }))
    } else {
      Arc::clone(DEFAULT_PROVIDER.get_or_init(|| Arc::new(rustls::crypto::aws_lc_rs::default_provider())))
    }
  }

  #[cfg(feature = "tls")]
  pub fn cached_http_rustls_client_config(tls: &HttpTlsConfig) -> Result<Arc<RustlsClientConfig>, HttpError> {
    let digest = tls.digest();
    if let Ok(mut guard) = validated_tls_cache().lock()
      && let Some(hit) = guard.get(&digest)
    {
      VALIDATED_TLS_CACHE_HITS.fetch_add(1, Ordering::Relaxed);
      return Ok(Arc::clone(hit));
    }
    let built = build_rustls_client_config(tls, vec![b"h2".to_vec(), b"http/1.1".to_vec()])?;
    VALIDATED_TLS_CACHE_BUILDS.fetch_add(1, Ordering::Relaxed);
    if let Ok(mut guard) = validated_tls_cache().lock() {
      if let Some(existing) = guard.get(&digest) {
        return Ok(Arc::clone(existing));
      }
      guard.insert(digest, Arc::clone(&built));
    }
    Ok(built)
  }

  #[cfg(feature = "tls")]
  pub fn build_rustls_client_config(tls: &HttpTlsConfig, alpn: Vec<Vec<u8>>) -> Result<Arc<RustlsClientConfig>, HttpError> {
    let ce = |m: &str, e: &dyn std::fmt::Display| HttpError::config_error(format!("{m}: {e}"));
    let has_custom_ca = !tls.custom_ca_certs_pem.is_empty() || !tls.custom_ca_certs_der.is_empty();
    let roots: Arc<RootCertStore> = if tls.use_webpki_roots && !has_custom_ca {
      Arc::clone(webpki_root_store())
    } else {
      let mut roots = if tls.use_webpki_roots { (**webpki_root_store()).clone() } else { RootCertStore::empty() };
      for pem in &tls.custom_ca_certs_pem {
        for c in parse_pem_certs(pem)? {
          roots.add(c).map_err(|e| ce("invalid CA cert", &e))?;
        }
      }
      for der in &tls.custom_ca_certs_der {
        roots.add(CertificateDer::from(der.clone())).map_err(|e| ce("invalid CA DER", &e))?;
      }
      Arc::new(roots)
    };
    let b = ClientConfig::builder_with_provider(pq_crypto_provider(tls.require_pq_kex)).with_safe_default_protocol_versions().map_err(|e| ce("TLS protocol error", &e))?.with_root_certificates(roots);
    let mut cfg = match &tls.client_identity {
      Some(id) => {
        let (c, k) = parse_client_identity(id)?;
        b.with_client_auth_cert(c, k).map_err(|e| ce("invalid client identity", &e))?
      }
      None => b.with_no_client_auth(),
    };
    cfg.alpn_protocols = alpn;
    cfg.resumption = rustls::client::Resumption::store(Arc::new(ClientSessionMemoryCache::new(tls.session_cache_capacity)));
    Ok(Arc::new(cfg))
  }
  #[cfg(feature = "tls")]
  fn parse_client_identity(id: &ClientIdentity) -> Result<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>), HttpError> {
    let pem_k = |b: &[u8]| PrivateKeyDer::from_pem_slice(b).map_err(|e| HttpError::config_error(format!("invalid client key PEM: {e}")));
    match id {
      ClientIdentity::Pem { cert_chain_pem: c, private_key_pem: k } => Ok((parse_pem_certs(c)?, pem_k(k)?)),
      ClientIdentity::PemBundle(p) => Ok((parse_pem_certs(p)?, pem_k(p)?)),
      ClientIdentity::Der { cert_chain_der: cs, private_key_der: k } => {
        let certs: Vec<_> = cs.iter().cloned().map(CertificateDer::from).collect();
        if certs.is_empty() {
          return Err(HttpError::config_error("client identity DER cert chain is empty"));
        }
        Ok((certs, PrivateKeyDer::try_from(k.clone()).map_err(|e| HttpError::config_error(format!("invalid client key DER: {e}")))?))
      }
    }
  }
  #[cfg(feature = "tls")]
  fn parse_pem_certs(mut pem: &[u8]) -> Result<Vec<CertificateDer<'static>>, HttpError> {
    let certs: Vec<_> = CertificateDer::pem_reader_iter(&mut pem).collect::<Result<_, _>>().map_err(|e| HttpError::config_error(format!("invalid cert PEM: {e}")))?;
    (!certs.is_empty()).then_some(certs).ok_or_else(|| HttpError::config_error("PEM contained no certificates"))
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub use native::{DEFAULT_DNS_CACHE_CAPACITY, DEFAULT_DNS_CACHE_TTL_MS, DnsCacheConfig, DnsResolverFn, SsrfDnsCache};
#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
pub use native::{
  DEFAULT_VALIDATED_TLS_CACHE_CAPACITY, build_rustls_client_config, cached_http_rustls_client_config, pq_crypto_provider, validated_tls_cache_builds, validated_tls_cache_hits, validated_tls_cache_len,
};
