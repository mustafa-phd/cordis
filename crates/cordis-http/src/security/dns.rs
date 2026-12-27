use super::ssrf::{SsrfError, is_blocked_hostname_norm, is_blocked_ip, normalize_hostname_cow};
use cordis_core::LruCache;
use std::collections::{HashMap, hash_map::RandomState};
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::{hash::BuildHasher, time::Duration, time::Instant};
use tokio::sync::{Semaphore, watch};
pub const DEFAULT_DNS_CACHE_CAPACITY: usize = 512;
pub const DEFAULT_DNS_CACHE_TTL_MS: u64 = 30_000;
pub const DEFAULT_DNS_LOOKUP_TIMEOUT_MS: u64 = 5_000;
pub const DEFAULT_DNS_MAX_CONCURRENT_LOOKUPS: usize = 32;
const DNS_SHARDS: usize = 16;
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
type DnsResult = Result<Arc<[IpAddr]>, String>;
pub type DnsResolverFn = Arc<dyn Fn(&str, u16) -> Result<Vec<IpAddr>, String> + Send + Sync>;
type DnsClockFn = Arc<dyn Fn() -> Instant + Send + Sync>;
struct DnsState {
  cache: LruCache<Arc<str>, (Arc<[IpAddr]>, Instant)>,
  in_flight: HashMap<Arc<str>, watch::Receiver<Option<DnsResult>>>,
}
struct CleanupGuard(Arc<[Mutex<DnsState>; DNS_SHARDS]>, usize, Arc<str>, bool);
impl Drop for CleanupGuard {
  fn drop(&mut self) {
    self.3.then(|| self.0[self.1].lock().ok().and_then(|mut g| g.in_flight.remove(self.2.as_ref())));
  }
}
#[derive(Clone)]
pub struct SsrfDnsCache {
  shards: Arc<[Mutex<DnsState>; DNS_SHARDS]>,
  hasher: RandomState,
  generation: Arc<AtomicU64>,
  ttl: Duration,
  lookup_timeout: Duration,
  semaphore: Arc<Semaphore>,
  resolver: Option<DnsResolverFn>,
  clock: Option<DnsClockFn>,
}
impl Default for SsrfDnsCache {
  fn default() -> Self {
    Self::new()
  }
}
macro_rules! dns_accessors {
  (get: [$($(#[$m:meta])* $gf:ident(&$gs:ident $(, $ga:ident: $gt:ty)*) -> $gr:ty : $gb:expr),*]; set: [$($sf:ident(mut $ss:ident, $sa:ident: $st:ty) => $sb:expr),*]) => {
    $($(#[$m])* pub fn $gf(&$gs $(, $ga: $gt)*) -> $gr { $gb })*
    $(pub fn $sf(mut $ss, $sa: $st) -> Self { $sb; $ss })*
    pub fn new() -> Self { Self::build(DnsCacheConfig::default(), None) }
    pub fn with_config(cfg: DnsCacheConfig) -> Self { Self::build(cfg, None) }
    pub fn with_config_and_resolver(cfg: DnsCacheConfig, r: impl Fn(&str, u16) -> Result<Vec<IpAddr>, String> + Send + Sync + 'static) -> Self { Self::build(cfg, Some(Arc::new(r))) }
    pub async fn resolve_url(&self, url: &url::Url) -> Result<Vec<SocketAddr>, SsrfError> { self.resolve_url_with_loopback(url, false).await }
    pub async fn resolve_url_with_loopback(&self, url: &url::Url, lb: bool) -> Result<Vec<SocketAddr>, SsrfError> {
      self.resolve_and_validate(url.host_str().ok_or(SsrfError::InvalidUrl)?, url.port_or_known_default().ok_or(SsrfError::InvalidUrl)?, lb).await
    }
    pub async fn resolve_host_port_with_loopback(&self, host: &str, port: u16, lb: bool) -> Result<Vec<SocketAddr>, SsrfError> { self.resolve_and_validate(host, port, lb).await }
  };
}
impl SsrfDnsCache {
  fn build(cfg: DnsCacheConfig, resolver: Option<DnsResolverFn>) -> Self {
    let cap = cfg.capacity.max(1);
    let shards = Arc::new(std::array::from_fn(|i| Mutex::new(DnsState { cache: LruCache::with_capacity((cap / DNS_SHARDS + usize::from(i < cap % DNS_SHARDS)).max(1)), in_flight: HashMap::new() })));
    let (lookup_timeout, semaphore) = (Duration::from_millis(DEFAULT_DNS_LOOKUP_TIMEOUT_MS), Arc::new(Semaphore::new(DEFAULT_DNS_MAX_CONCURRENT_LOOKUPS)));
    Self { shards, hasher: RandomState::new(), generation: Arc::new(AtomicU64::new(0)), ttl: cfg.ttl, lookup_timeout, semaphore, resolver, clock: None }
  }
  dns_accessors!(
    get: [
      ttl(&self) -> Duration : self.ttl,
      generation(&self) -> u64 : self.generation.load(Ordering::Acquire),
      len(&self) -> usize : self.shards.iter().map(|s| s.lock().map_or(0, |g| g.cache.len())).sum(),
      is_empty(&self) -> bool : self.shards.iter().all(|s| s.lock().is_ok_and(|g| g.cache.is_empty())),
      #[doc(hidden)] shard_index_for(&self, host: &str) -> usize : (self.hasher.hash_one(host) as usize) & (DNS_SHARDS - 1)
    ];
    set: [
      with_clock(mut self, clock: impl Fn() -> Instant + Send + Sync + 'static) => self.clock = Some(Arc::new(clock)),
      with_lookup_timeout(mut self, timeout: Duration) => self.lookup_timeout = timeout.max(Duration::from_millis(1)),
      with_max_concurrent_lookups(mut self, max: usize) => self.semaphore = Arc::new(Semaphore::new(max.max(1)))
    ]
  );
  pub fn clear(&self) {
    self.shards.iter().filter_map(|s| s.lock().ok()).for_each(|mut g| g.cache.clear());
    self.generation.fetch_add(1, Ordering::AcqRel);
  }
  pub async fn resolve_and_validate(&self, host: &str, port: u16, lb: bool) -> Result<Vec<SocketAddr>, SsrfError> {
    let norm = normalize_hostname_cow(host);
    let dns_err = |r: String| SsrfError::DnsResolutionFailed { host: norm.as_ref().to_owned(), reason: r };
    let check = |ips: &[IpAddr]| {
      ips
        .iter()
        .find(|&&ip| is_blocked_ip(ip, lb))
        .map_or_else(|| Ok(ips.iter().map(|&ip| SocketAddr::new(ip, port)).collect()), |&ip| Err(SsrfError::BlockedIp { host: norm.as_ref().to_owned(), ip }))
    };
    let bytes = norm.as_bytes();
    if !bytes.is_empty()
      && (bytes[0].is_ascii_digit() || memchr::memchr(b':', bytes).is_some())
      && let Ok(ip) = norm.parse::<IpAddr>()
    {
      return check(&[ip]);
    }
    ensure!(!is_blocked_hostname_norm(&norm, lb, true), SsrfError::BlockedHostname { host: norm.into_owned() });
    let sidx = self.shard_index_for(norm.as_ref());
    let (mut rx, lead) = {
      let mut g = self.shards[sidx].lock().map_err(|_| dns_err("DNS cache lock poisoned".into()))?;
      if let Some((addrs, _)) = g.cache.get(norm.as_ref()).filter(|(_, exp)| *exp > self.clock.as_ref().map_or_else(Instant::now, |c| c())) {
        return check(&Arc::clone(addrs));
      }
      if let Some(rx) = g.in_flight.get(norm.as_ref()) {
        (rx.clone(), None)
      } else {
        let (key, (tx, rx)) = (Arc::<str>::from(norm.as_ref()), watch::channel(None));
        (g.in_flight.insert(Arc::clone(&key), rx.clone()), (rx, Some((key, tx)))).1
      }
    };
    if let Some((key, tx)) = lead {
      let (shards, custom, clock, ttl, sem, lookup_to) = (Arc::clone(&self.shards), self.resolver.clone(), self.clock.clone(), self.ttl, Arc::clone(&self.semaphore), self.lookup_timeout);
      drop(tokio::spawn(async move {
        let mut guard = CleanupGuard(Arc::clone(&shards), sidx, Arc::clone(&key), true);
        let deadline = tokio::time::Instant::now() + lookup_to;
        let permit = match tokio::time::timeout_at(deadline, sem.acquire_owned()).await {
          Ok(Ok(p)) => p,
          r => return (drop(guard), drop(tx.send(Some(Err(if r.is_err() { "DNS lookup timed out waiting for concurrency limit" } else { "DNS lookup cancelled" }.into()))))).0,
        };
        let key_bg = Arc::clone(&key);
        let blocking = tokio::task::spawn_blocking(move || {
          let _permit = permit;
          let raw = custom.map_or_else(|| (key_bg.as_ref(), port).to_socket_addrs().map(|it| it.map(|sa| sa.ip()).collect::<Vec<_>>()).map_err(|e| e.to_string()), |res| res(&key_bg, port));
          raw.and_then(|ips| if ips.is_empty() { Err("no addresses returned".into()) } else { Ok(Arc::<[IpAddr]>::from(ips)) })
        });
        let result: DnsResult = match tokio::time::timeout_at(deadline, blocking).await {
          Ok(Ok(res)) => res,
          Ok(Err(e)) => Err(format!("DNS lookup task failed: {e}")),
          Err(_) => Err("DNS lookup timed out".into()),
        };
        if let Ok(mut g) = shards[sidx].lock() {
          g.in_flight.remove(key.as_ref());
          guard.3 = false;
          if let Ok(a) = result.as_ref()
            && !a.iter().any(|&ip| is_blocked_ip(ip, lb))
          {
            g.cache.insert(Arc::clone(&key), (Arc::clone(a), clock.as_ref().map_or_else(Instant::now, |c| c()) + ttl));
          }
        }
        let _ = tx.send(Some(result));
      }));
    }
    let wait = tokio::time::timeout(self.lookup_timeout, rx.wait_for(Option::is_some)).await.map_err(|_| dns_err("DNS lookup timed out".into()))?.map_err(|e| dns_err(e.to_string()))?;
    check(&wait.as_ref().cloned().ok_or_else(|| dns_err("DNS lookup cancelled".into()))?.map_err(dns_err)?)
  }
}
