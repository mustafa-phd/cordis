use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use cordis_core::LruCache;
use tokio::sync::{Semaphore, watch};

use super::ssrf::{SsrfError, is_blocked_hostname_norm, is_blocked_ip, normalize_hostname_cow};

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
    if self.3
      && let Ok(mut g) = self.0[self.1].lock()
    {
      g.in_flight.remove(self.2.as_ref());
    }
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
impl SsrfDnsCache {
  fn build(cfg: DnsCacheConfig, resolver: Option<DnsResolverFn>) -> Self {
    let cap = cfg.capacity.max(1);
    let shards = Arc::new(std::array::from_fn(|i| {
      let shard_cap = (cap / DNS_SHARDS + usize::from(i < cap % DNS_SHARDS)).max(1);
      Mutex::new(DnsState { cache: LruCache::with_capacity(shard_cap), in_flight: HashMap::new() })
    }));
    Self {
      shards,
      hasher: RandomState::new(),
      generation: Arc::new(AtomicU64::new(0)),
      ttl: cfg.ttl,
      lookup_timeout: Duration::from_millis(DEFAULT_DNS_LOOKUP_TIMEOUT_MS),
      semaphore: Arc::new(Semaphore::new(DEFAULT_DNS_MAX_CONCURRENT_LOOKUPS)),
      resolver,
      clock: None,
    }
  }
  crate::fwd_methods! {
    pub fn with_lookup_timeout(mut self, timeout: Duration) -> Self => { self.lookup_timeout = timeout.max(Duration::from_millis(1)); self };
    pub fn with_max_concurrent_lookups(mut self, max: usize) -> Self => { self.semaphore = Arc::new(Semaphore::new(max.max(1))); self };
    fn shard_idx(&self, host: &str) -> usize => (self.hasher.hash_one(host) as usize) & (DNS_SHARDS - 1);
    #[doc(hidden)]
    pub fn shard_index_for(&self, host: &str) -> usize => self.shard_idx(host);
    pub fn new() -> Self => Self::with_config(DnsCacheConfig::default());
    pub fn with_config(cfg: DnsCacheConfig) -> Self => Self::build(cfg, None);
    pub fn ttl(&self) -> Duration => self.ttl;
    pub fn generation(&self) -> u64 => self.generation.load(Ordering::Acquire);
    pub fn len(&self) -> usize => self.shards.iter().map(|s| s.lock().map_or(0, |g| g.cache.len())).sum();
    pub fn is_empty(&self) -> bool => self.shards.iter().all(|s| s.lock().is_ok_and(|g| g.cache.is_empty()));
    pub fn clear(&self) -> () => { for s in self.shards.iter() { if let Ok(mut g) = s.lock() { g.cache.clear(); } } self.generation.fetch_add(1, Ordering::AcqRel); };
  }
  pub fn with_config_and_resolver<F: Fn(&str, u16) -> Result<Vec<IpAddr>, String> + Send + Sync + 'static>(cfg: DnsCacheConfig, r: F) -> Self {
    Self::build(cfg, Some(Arc::new(r)))
  }
  pub fn with_clock<F: Fn() -> Instant + Send + Sync + 'static>(mut self, clock: F) -> Self {
    self.clock = Some(Arc::new(clock));
    self
  }
  fn now(&self) -> Instant {
    self.clock.as_ref().map_or_else(Instant::now, |c| c())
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
    let dns_err = |r: String| SsrfError::DnsResolutionFailed { host: norm.as_ref().to_owned(), reason: r };
    let check = |ips: &[IpAddr]| {
      if let Some(&ip) = ips.iter().find(|&&ip| is_blocked_ip(ip, lb)) {
        return Err(SsrfError::BlockedIp { host: norm.as_ref().to_owned(), ip });
      }
      Ok(ips.iter().map(|&ip| SocketAddr::new(ip, port)).collect())
    };
    let bytes = norm.as_bytes();
    if !bytes.is_empty()
      && (bytes[0].is_ascii_digit() || memchr::memchr(b':', bytes).is_some())
      && let Ok(ip) = norm.parse::<IpAddr>()
    {
      return check(&[ip]);
    }
    if is_blocked_hostname_norm(&norm, lb, true) {
      return Err(SsrfError::BlockedHostname { host: norm.into_owned() });
    }
    let sidx = self.shard_idx(norm.as_ref());
    let (cached, rx_and_lead) = {
      let mut g = self.shards[sidx].lock().map_err(|_| dns_err("DNS cache lock poisoned".into()))?;
      if let Some((addrs, exp)) = g.cache.get(norm.as_ref())
        && *exp > self.now()
      {
        (Some(Arc::clone(addrs)), None)
      } else if let Some(rx) = g.in_flight.get(norm.as_ref()) {
        (None, Some((rx.clone(), None)))
      } else {
        let key: Arc<str> = Arc::from(norm.as_ref());
        let (tx, rx) = watch::channel(None);
        g.in_flight.insert(Arc::clone(&key), rx.clone());
        (None, Some((rx, Some((key, tx)))))
      }
    };
    if let Some(addrs) = cached {
      return check(&addrs);
    }
    let Some((mut rx, lead)) = rx_and_lead else {
      return Err(dns_err("DNS lookup state missing".into()));
    };
    if let Some((key, tx)) = lead {
      let (shards, custom, clock, ttl, sem, lookup_to) =
        (Arc::clone(&self.shards), self.resolver.as_ref().map(Arc::clone), self.clock.as_ref().map(Arc::clone), self.ttl, Arc::clone(&self.semaphore), self.lookup_timeout);
      drop(tokio::spawn(async move {
        let mut guard = CleanupGuard(Arc::clone(&shards), sidx, Arc::clone(&key), true);
        let deadline = tokio::time::Instant::now() + lookup_to;
        let permit = match tokio::time::timeout_at(deadline, sem.acquire_owned()).await {
          Ok(Ok(p)) => p,
          r => {
            drop(guard);
            let _ = tx.send(Some(Err(if r.is_err() { "DNS lookup timed out waiting for concurrency limit" } else { "DNS lookup cancelled" }.into())));
            return;
          }
        };
        let key_bg = Arc::clone(&key);
        let blocking = tokio::task::spawn_blocking(move || {
          let _permit = permit;
          let raw = match custom {
            Some(res) => res(&key_bg, port),
            None => (key_bg.as_ref(), port).to_socket_addrs().map(|it| it.map(|sa| sa.ip()).collect::<Vec<_>>()).map_err(|e| e.to_string()),
          };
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
          if let Ok(addrs) = &result
            && !addrs.iter().any(|&ip| is_blocked_ip(ip, lb))
          {
            let now = clock.as_ref().map_or_else(Instant::now, |c| c());
            g.cache.insert(Arc::clone(&key), (Arc::clone(addrs), now + ttl));
          }
        }
        let _ = tx.send(Some(result));
      }));
    }
    let resolved = tokio::time::timeout(self.lookup_timeout, rx.wait_for(Option::is_some))
      .await
      .map_err(|_| dns_err("DNS lookup timed out".into()))?
      .map_err(|e| dns_err(e.to_string()))?
      .as_ref()
      .cloned()
      .ok_or_else(|| dns_err("DNS lookup cancelled".into()))?
      .map_err(dns_err)?;
    check(&resolved)
  }
}
