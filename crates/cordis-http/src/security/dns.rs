use crate::error::HttpError;
use std::{fmt, future::Future, net::SocketAddr, ops::Deref, pin::Pin, sync::Arc};

pub type DnsResolveFuture = Pin<Box<dyn Future<Output = Result<Vec<SocketAddr>, HttpError>> + Send>>;

pub trait DnsResolver: Send + Sync + 'static {
  fn resolve(&self, host: &str, port: u16) -> DnsResolveFuture;
}

#[derive(Clone)]
pub struct SharedDnsResolver(Arc<dyn DnsResolver>);

impl SharedDnsResolver {
  pub fn new(resolver: Arc<dyn DnsResolver>) -> Self {
    Self(resolver)
  }
  pub fn as_arc(&self) -> &Arc<dyn DnsResolver> {
    &self.0
  }
  pub fn into_arc(self) -> Arc<dyn DnsResolver> {
    self.0
  }
  #[cfg(not(target_arch = "wasm32"))]
  #[inline]
  pub(crate) fn ptr_id(&self) -> usize {
    Arc::as_ptr(&self.0) as *const () as usize
  }
}

impl Deref for SharedDnsResolver {
  type Target = dyn DnsResolver;
  fn deref(&self) -> &Self::Target {
    &*self.0
  }
}

impl From<Arc<dyn DnsResolver>> for SharedDnsResolver {
  fn from(resolver: Arc<dyn DnsResolver>) -> Self {
    Self(resolver)
  }
}

impl PartialEq for SharedDnsResolver {
  fn eq(&self, other: &Self) -> bool {
    Arc::ptr_eq(&self.0, &other.0)
  }
}

impl Eq for SharedDnsResolver {}

impl fmt::Debug for SharedDnsResolver {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_tuple("SharedDnsResolver").field(&"..").finish()
  }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
  use super::DnsResolver;
  use crate::error::{HttpError, HttpErrorCode};
  use crate::security::ssrf::{SsrfError, is_blocked_hostname_norm, is_blocked_ip, normalize_hostname_cow};
  use cordis_core::CachePadded;
  use std::collections::{HashMap, hash_map::RandomState};
  use std::hash::{BuildHasher, Hash, Hasher};
  use std::sync::{Arc, Mutex, RwLock, atomic::AtomicU64, atomic::Ordering};
  use std::{net::IpAddr, net::SocketAddr, net::ToSocketAddrs, time::Duration, time::Instant};
  use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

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

  pub type DnsResolverFn = Arc<dyn Fn(&str, u16) -> Result<Vec<IpAddr>, String> + Send + Sync>;
  type DnsClockFn = Arc<dyn Fn() -> Instant + Send + Sync>;
  type DnsResult = Result<Arc<[SocketAddr]>, HttpError>;

  #[derive(Default)]
  struct IdentityHasher(u64);
  impl Hasher for IdentityHasher {
    #[inline(always)]
    fn finish(&self) -> u64 {
      self.0
    }
    #[inline(always)]
    fn write(&mut self, bytes: &[u8]) {
      for &b in bytes {
        self.0 = self.0.wrapping_mul(0x100000001b3) ^ u64::from(b);
      }
    }
    #[inline(always)]
    fn write_u64(&mut self, i: u64) {
      self.0 = i;
    }
  }
  #[derive(Clone, Default)]
  struct IdentityBuildHasher;
  impl BuildHasher for IdentityBuildHasher {
    type Hasher = IdentityHasher;
    #[inline(always)]
    fn build_hasher(&self) -> IdentityHasher {
      IdentityHasher(0)
    }
  }

  #[derive(Debug, Clone)]
  struct DnsKey {
    hash: u64,
    host: Arc<str>,
    port: u16,
  }
  #[derive(Debug, Clone, Copy)]
  struct DnsKeyRef<'a> {
    hash: u64,
    host: &'a str,
    port: u16,
  }
  impl PartialEq for DnsKeyRef<'_> {
    #[inline(always)]
    fn eq(&self, other: &Self) -> bool {
      self.hash == other.hash && self.port == other.port && self.host == other.host
    }
  }
  impl Eq for DnsKeyRef<'_> {}
  impl Hash for DnsKeyRef<'_> {
    #[inline(always)]
    fn hash<H: Hasher>(&self, state: &mut H) {
      state.write_u64(self.hash);
    }
  }
  impl DnsKey {
    #[inline(always)]
    fn as_ref(&self) -> DnsKeyRef<'_> {
      DnsKeyRef { hash: self.hash, host: &self.host, port: self.port }
    }
  }
  impl_key_lookup!(DnsKeyLookup, as_dns_key_ref, DnsKey, DnsKeyRef<'_>);

  #[derive(Clone)]
  enum DnsBackend {
    System,
    Sync(DnsResolverFn),
    Async(Arc<dyn DnsResolver>),
  }

  struct CacheEntry {
    addrs: Arc<[SocketAddr]>,
    expires_at: Instant,
    seq: u64,
  }
  struct DnsShardCache {
    entries: HashMap<DnsKey, CacheEntry, IdentityBuildHasher>,
    cap: usize,
    seq: u64,
  }
  impl DnsShardCache {
    fn with_capacity(cap: usize) -> Self {
      Self { entries: HashMap::with_capacity_and_hasher(cap, IdentityBuildHasher), cap: cap.max(1), seq: 0 }
    }
    fn insert(&mut self, key: DnsKey, addrs: Arc<[SocketAddr]>, expires_at: Instant, now: Instant) {
      self.seq = self.seq.wrapping_add(1);
      let entry = CacheEntry { addrs, expires_at, seq: self.seq };
      if !self.entries.contains_key(&key.as_ref() as &dyn DnsKeyLookup) && self.entries.len() >= self.cap {
        self.entries.retain(|_, v| v.expires_at > now);
        if self.entries.len() >= self.cap
          && let Some(evict_key) = self.entries.iter().min_by_key(|(_, v)| (v.expires_at, v.seq)).map(|(k, _)| k.clone())
        {
          self.entries.remove(&evict_key.as_ref() as &dyn DnsKeyLookup);
        }
      }
      self.entries.insert(key, entry);
    }
  }
  struct DnsShard {
    cache: RwLock<DnsShardCache>,
    in_flight: Mutex<HashMap<DnsKey, watch::Receiver<Option<DnsResult>>, IdentityBuildHasher>>,
  }
  struct CleanupGuard {
    shards: Arc<[CachePadded<DnsShard>; DNS_SHARDS]>,
    shard_idx: usize,
    key: DnsKey,
    armed: bool,
  }
  impl Drop for CleanupGuard {
    fn drop(&mut self) {
      self.armed.then(|| self.shards[self.shard_idx].in_flight.lock().ok().and_then(|mut g| g.remove(&self.key.as_ref() as &dyn DnsKeyLookup)));
    }
  }

  #[inline]
  fn apply_default_port(addrs: &[SocketAddr], port: u16) -> Vec<SocketAddr> {
    addrs.iter().map(|&sa| if sa.port() == 0 { SocketAddr::new(sa.ip(), port) } else { sa }).collect()
  }

  #[inline]
  fn dns_simple_err(msg: impl Into<String>) -> HttpError {
    HttpError::new(msg, Some(HttpErrorCode::DnsError), None, None, None, None, None)
  }

  async fn run_blocking_dns(permit: OwnedSemaphorePermit, deadline: tokio::time::Instant, f: impl FnOnce() -> Result<Vec<SocketAddr>, HttpError> + Send + 'static) -> DnsResult {
    let blocking = tokio::task::spawn_blocking(move || {
      let _permit = permit;
      f().and_then(|addrs| if addrs.is_empty() { Err(dns_simple_err("no addresses returned")) } else { Ok(Arc::<[SocketAddr]>::from(addrs)) })
    });
    match tokio::time::timeout_at(deadline, blocking).await {
      Ok(Ok(res)) => res,
      Ok(Err(e)) => Err(dns_simple_err(format!("DNS lookup task failed: {e}"))),
      Err(_) => Err(dns_simple_err("DNS lookup timed out")),
    }
  }

  #[derive(Clone)]
  pub struct SsrfDnsCache {
    shards: Arc<[CachePadded<DnsShard>; DNS_SHARDS]>,
    hasher: RandomState,
    generation: Arc<AtomicU64>,
    ttl: Duration,
    lookup_timeout: Duration,
    semaphore: Arc<Semaphore>,
    backend: DnsBackend,
    clock: Option<DnsClockFn>,
  }
  impl Default for SsrfDnsCache {
    fn default() -> Self {
      Self::new()
    }
  }
  impl SsrfDnsCache {
    fn build(cfg: DnsCacheConfig, backend: DnsBackend) -> Self {
      let cap = cfg.capacity.max(1);
      let shards = Arc::new(std::array::from_fn(|i| {
        CachePadded::new(DnsShard {
          cache: RwLock::new(DnsShardCache::with_capacity((cap / DNS_SHARDS + usize::from(i < cap % DNS_SHARDS)).max(1))),
          in_flight: Mutex::new(HashMap::with_hasher(IdentityBuildHasher)),
        })
      }));
      let (lookup_timeout, semaphore) = (Duration::from_millis(DEFAULT_DNS_LOOKUP_TIMEOUT_MS), Arc::new(Semaphore::new(DEFAULT_DNS_MAX_CONCURRENT_LOOKUPS)));
      Self { shards, hasher: RandomState::new(), generation: Arc::new(AtomicU64::new(0)), ttl: cfg.ttl, lookup_timeout, semaphore, backend, clock: None }
    }
    pub fn new() -> Self {
      Self::build(DnsCacheConfig::default(), DnsBackend::System)
    }
    pub fn with_config(cfg: DnsCacheConfig) -> Self {
      Self::build(cfg, DnsBackend::System)
    }
    pub fn with_resolver(resolver: Arc<dyn DnsResolver>) -> Self {
      Self::build(DnsCacheConfig::default(), DnsBackend::Async(resolver))
    }
    pub fn with_config_and_async_resolver(cfg: DnsCacheConfig, resolver: Arc<dyn DnsResolver>) -> Self {
      Self::build(cfg, DnsBackend::Async(resolver))
    }
    pub fn with_config_and_resolver(cfg: DnsCacheConfig, r: impl Fn(&str, u16) -> Result<Vec<IpAddr>, String> + Send + Sync + 'static) -> Self {
      Self::build(cfg, DnsBackend::Sync(Arc::new(r)))
    }
    pub(crate) fn uses_resolver(&self, resolver: &Arc<dyn DnsResolver>) -> bool {
      matches!(&self.backend, DnsBackend::Async(existing) if Arc::ptr_eq(existing, resolver))
    }
    pub fn ttl(&self) -> Duration {
      self.ttl
    }
    pub fn generation(&self) -> u64 {
      self.generation.load(Ordering::Acquire)
    }
    pub fn len(&self) -> usize {
      self.shards.iter().map(|s| s.cache.read().map_or(0, |g| g.entries.len())).sum()
    }
    pub fn is_empty(&self) -> bool {
      self.shards.iter().all(|s| s.cache.read().is_ok_and(|g| g.entries.is_empty()))
    }
    #[inline(always)]
    fn hash_key(&self, host: &str, port: u16) -> (u64, usize) {
      let hash = self.hasher.hash_one((host, port));
      (hash, ((hash >> 32) as usize) & (DNS_SHARDS - 1))
    }
    #[inline(always)]
    fn now(&self) -> Instant {
      self.clock.as_ref().map_or_else(Instant::now, |c| c())
    }
    pub fn with_clock(mut self, clock: impl Fn() -> Instant + Send + Sync + 'static) -> Self {
      (self.clock = Some(Arc::new(clock)), self).1
    }
    pub fn with_lookup_timeout(mut self, timeout: Duration) -> Self {
      (self.lookup_timeout = timeout.max(Duration::from_millis(1)), self).1
    }
    pub fn with_max_concurrent_lookups(mut self, max: usize) -> Self {
      (self.semaphore = Arc::new(Semaphore::new(max.max(1))), self).1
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
    pub fn clear(&self) {
      self.shards.iter().filter_map(|s| s.cache.write().ok()).for_each(|mut g| g.entries.clear());
      self.generation.fetch_add(1, Ordering::AcqRel);
    }
    async fn resolve_cached(&self, norm: &str, port: u16, ssrf_lb: Option<bool>) -> Result<Arc<[SocketAddr]>, HttpError> {
      let key_port = if matches!(self.backend, DnsBackend::Async(_)) { port } else { 0 };
      let (hash, sidx) = self.hash_key(norm, key_port);
      let key_ref = DnsKeyRef { hash, host: norm, port: key_port };
      {
        let g = self.shards[sidx].cache.read().map_err(|_| dns_simple_err("DNS cache lock poisoned"))?;
        if let Some(entry) = g.entries.get(&key_ref as &dyn DnsKeyLookup)
          && entry.expires_at > self.now()
        {
          return Ok(Arc::clone(&entry.addrs));
        }
      }
      let (mut rx, lead) = {
        let mut inflight = self.shards[sidx].in_flight.lock().map_err(|_| dns_simple_err("DNS cache lock poisoned"))?;
        if let Ok(g) = self.shards[sidx].cache.read()
          && let Some(entry) = g.entries.get(&key_ref as &dyn DnsKeyLookup)
          && entry.expires_at > self.now()
        {
          return Ok(Arc::clone(&entry.addrs));
        }
        if let Some(rx) = inflight.get(&key_ref as &dyn DnsKeyLookup) {
          (rx.clone(), None)
        } else {
          let (key, (tx, rx)) = (DnsKey { hash, host: Arc::<str>::from(norm), port: key_port }, watch::channel(None));
          (inflight.insert(key.clone(), rx.clone()), (rx, Some((key, tx)))).1
        }
      };
      if let Some((key, tx)) = lead {
        let (shards, backend, clock, ttl, sem, lookup_to) = (Arc::clone(&self.shards), self.backend.clone(), self.clock.clone(), self.ttl, Arc::clone(&self.semaphore), self.lookup_timeout);
        drop(tokio::spawn(async move {
          let mut guard = CleanupGuard { shards: Arc::clone(&shards), shard_idx: sidx, key: key.clone(), armed: true };
          let deadline = tokio::time::Instant::now() + lookup_to;
          let permit = match tokio::time::timeout_at(deadline, sem.acquire_owned()).await {
            Ok(Ok(p)) => p,
            r => return (drop(guard), drop(tx.send(Some(Err(dns_simple_err(if r.is_err() { "DNS lookup timed out waiting for concurrency limit" } else { "DNS lookup cancelled" })))))).0,
          };
          let result: DnsResult = match backend {
            DnsBackend::Async(resolver) => {
              let _permit = permit;
              match tokio::time::timeout_at(deadline, resolver.resolve(key.host.as_ref(), port)).await {
                Ok(Ok(addrs)) if addrs.is_empty() => Err(dns_simple_err("no addresses returned")),
                Ok(Ok(addrs)) => Ok(Arc::<[SocketAddr]>::from(addrs)),
                Ok(Err(e)) => Err(e),
                Err(_) => Err(dns_simple_err("DNS lookup timed out")),
              }
            }
            DnsBackend::Sync(sync_fn) => {
              let host_bg = Arc::clone(&key.host);
              run_blocking_dns(permit, deadline, move || sync_fn(host_bg.as_ref(), port).map(|ips| ips.into_iter().map(|ip| SocketAddr::new(ip, 0)).collect()).map_err(dns_simple_err)).await
            }
            DnsBackend::System => {
              let host_bg = Arc::clone(&key.host);
              run_blocking_dns(permit, deadline, move || {
                (host_bg.as_ref(), port).to_socket_addrs().map(|it| it.map(|sa| SocketAddr::new(sa.ip(), 0)).collect()).map_err(|e| dns_simple_err(e.to_string()))
              })
              .await
            }
          };
          if let Ok(mut inflight) = shards[sidx].in_flight.lock() {
            if let Ok(a) = result.as_ref()
              && ssrf_lb.is_none_or(|lb| !a.iter().any(|sa| is_blocked_ip(sa.ip(), lb)))
              && let Ok(mut cache) = shards[sidx].cache.write()
            {
              let now = clock.as_ref().map_or_else(Instant::now, |c| c());
              cache.insert(key.clone(), Arc::clone(a), now + ttl, now);
            }
            inflight.remove(&key.as_ref() as &dyn DnsKeyLookup);
            guard.armed = false;
          }
          let _ = tx.send(Some(result));
        }));
      }
      let wait = tokio::time::timeout(self.lookup_timeout, rx.wait_for(Option::is_some)).await.map_err(|_| dns_simple_err("DNS lookup timed out"))?.map_err(|e| dns_simple_err(e.to_string()))?;
      wait.as_ref().cloned().ok_or_else(|| dns_simple_err("DNS lookup cancelled"))?
    }
    pub async fn resolve_host_port(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, HttpError> {
      let norm = normalize_hostname_cow(host);
      ensure!(!norm.is_empty(), dns_simple_err("empty hostname"));
      let bytes = norm.as_bytes();
      if (bytes.first().is_some_and(u8::is_ascii_digit) || memchr::memchr(b':', bytes).is_some())
        && let Ok(ip) = norm.parse::<IpAddr>()
      {
        return Ok(vec![SocketAddr::new(ip, port)]);
      }
      let addrs = self.resolve_cached(norm.as_ref(), port, None).await?;
      Ok(apply_default_port(&addrs, port))
    }
    pub async fn resolve_and_validate(&self, host: &str, port: u16, lb: bool) -> Result<Vec<SocketAddr>, SsrfError> {
      let norm = normalize_hostname_cow(host);
      let dns_err = |r: String| SsrfError::DnsResolutionFailed { host: norm.as_ref().to_owned(), reason: r };
      let check = |addrs: &[SocketAddr]| {
        addrs.iter().find(|sa| is_blocked_ip(sa.ip(), lb)).map_or_else(|| Ok(apply_default_port(addrs, port)), |sa| Err(SsrfError::BlockedIp { host: norm.as_ref().to_owned(), ip: sa.ip() }))
      };
      let bytes = norm.as_bytes();
      if (bytes.first().is_some_and(u8::is_ascii_digit) || memchr::memchr(b':', bytes).is_some())
        && let Ok(ip) = norm.parse::<IpAddr>()
      {
        return check(&[SocketAddr::new(ip, port)]);
      }
      ensure!(!is_blocked_hostname_norm(&norm, lb, true), SsrfError::BlockedHostname { host: norm.into_owned() });
      let addrs = self.resolve_cached(norm.as_ref(), port, Some(lb)).await.map_err(|e| dns_err(e.message().to_owned()))?;
      check(&addrs)
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub use native::{DEFAULT_DNS_CACHE_CAPACITY, DEFAULT_DNS_CACHE_TTL_MS, DEFAULT_DNS_LOOKUP_TIMEOUT_MS, DEFAULT_DNS_MAX_CONCURRENT_LOOKUPS, DnsCacheConfig, DnsResolverFn, SsrfDnsCache};
