use super::super::FetchInit;
use super::super::proxy_wire::{HttpProxyConnector, ProxyBase, ProxyConnectConnector, SocksProxyConnector, TlsArg};
use super::super::trailer_wire::{PendingReqTrailers, TrailerRegistry};
#[cfg(unix)]
use super::connect::UnixSocketConnector;
use super::connect::{HappyEyeballsConnector, PreconnectMap, build_ntex_client};
use crate::AsciiStr;
use crate::proxy::ProxyScheme;
use crate::security::{DnsCacheConfig, SharedDnsResolver, SsrfDnsCache};
use crate::settings::{HttpVersionPolicy, TcpKeepaliveConfig};
use cordis_core::LruCache;
use ntex::client::{Client, ClientConfig};
use ntex::io::IoConfig;
use ntex::{SharedCfg, time::Millis, time::Seconds};
use std::{
  cell::Cell, cell::RefCell, collections::HashMap, net::IpAddr, net::SocketAddr, rc::Rc, sync::Arc, sync::Mutex, sync::atomic::AtomicU64, sync::atomic::Ordering, time::Duration, time::Instant,
};

const AUTHORITY_TARGET_CAP: usize = 4096;

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub(in crate::transport) struct TcpSocketOptions {
  pub(in crate::transport) local_address: Option<IpAddr>,
  pub(super) tcp_nodelay: Option<bool>,
  pub(super) tcp_keepalive: Option<TcpKeepaliveConfig>,
}
impl TcpSocketOptions {
  #[inline]
  pub(super) fn is_default(self) -> bool {
    self.local_address.is_none() && self.tcp_nodelay.is_none() && self.tcp_keepalive.is_none()
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct PoolKeyBase(
  pub(super) Option<[u8; 32]>,
  pub(super) HttpVersionPolicy,
  pub(super) bool,
  pub(super) u16,
  pub(super) usize,
  pub(super) bool,
  pub(super) bool,
  pub(super) Option<u64>,
  pub(super) u64,
  pub(super) u64,
  pub(super) TcpSocketOptions,
);
pub(super) type PoolTarget<S, A> = Option<(bool, ProxyScheme, S, u16, Option<A>, Option<[u8; 32]>)>;
pub(super) type PoolIsolation = Option<Option<SocketAddr>>;
#[derive(Debug, Clone)]
pub(super) struct ClientPoolKey(PoolKeyBase, PoolTarget<String, Box<[SocketAddr]>>, PoolIsolation, Option<String>);
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct ClientPoolKeyRef<'a>(pub(super) PoolKeyBase, pub(super) PoolTarget<AsciiStr<'a>, &'a [SocketAddr]>, pub(super) PoolIsolation, pub(super) Option<&'a str>);
impl ClientPoolKeyRef<'_> {
  fn to_owned(self) -> ClientPoolKey {
    ClientPoolKey(self.0, self.1.map(|(a, b, h, p, pa, au)| (a, b, h.0.to_ascii_lowercase(), p, pa.map(|s| s.to_vec().into_boxed_slice()), au)), self.2, self.3.map(str::to_owned))
  }
}
impl ClientPoolKey {
  fn as_ref(&self) -> ClientPoolKeyRef<'_> {
    ClientPoolKeyRef(self.0, self.1.as_ref().map(|(a, b, h, p, pa, au)| (*a, *b, AsciiStr(h.as_str()), *p, pa.as_deref(), *au)), self.2, self.3.as_deref())
  }
}
impl_key_lookup!(ClientPoolLookup, as_pool_ref, ClientPoolKey, ClientPoolKeyRef<'_>);
#[derive(Debug, Clone)]
struct AuthorityKey(ClientPoolKey, bool, String, u16);
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct AuthorityKeyRef<'a>(pub(super) ClientPoolKeyRef<'a>, pub(super) bool, pub(super) AsciiStr<'a>, pub(super) u16);
impl AuthorityKeyRef<'_> {
  fn to_owned(self) -> AuthorityKey {
    AuthorityKey(self.0.to_owned(), self.1, self.2.0.to_ascii_lowercase(), self.3)
  }
}
impl AuthorityKey {
  fn as_ref(&self) -> AuthorityKeyRef<'_> {
    AuthorityKeyRef(self.0.as_ref(), self.1, AsciiStr(self.2.as_str()), self.3)
  }
}
impl_key_lookup!(AuthorityLookup, as_auth_ref, AuthorityKey, AuthorityKeyRef<'_>);
#[derive(Clone, PartialEq, Eq, Hash)]
struct SharedAuthorityKey(Arc<AuthorityKey>);
impl<'a> std::borrow::Borrow<dyn AuthorityLookup + 'a> for SharedAuthorityKey {
  fn borrow(&self) -> &(dyn AuthorityLookup + 'a) {
    &*self.0
  }
}
struct AuthoritySlot {
  key: SharedAuthorityKey,
  addr: Option<SocketAddr>,
  exp: Instant,
  heap_pos: u32,
}
pub(super) struct AuthorityTargets {
  cap: usize,
  index: HashMap<SharedAuthorityKey, u32>,
  slots: Vec<AuthoritySlot>,
  heap: Vec<u32>,
}
impl Default for AuthorityTargets {
  fn default() -> Self {
    Self::with_capacity(AUTHORITY_TARGET_CAP)
  }
}
impl AuthorityTargets {
  fn with_capacity(cap: usize) -> Self {
    Self { cap: cap.max(1), index: HashMap::new(), slots: Vec::new(), heap: Vec::new() }
  }
  #[inline]
  fn swap_heap(&mut self, a: usize, b: usize) {
    self.heap.swap(a, b);
    let sa = self.heap[a] as usize;
    let sb = self.heap[b] as usize;
    self.slots[sa].heap_pos = a as u32;
    self.slots[sb].heap_pos = b as u32;
  }
  fn sift_up(&mut self, mut pos: usize) {
    while pos > 0 {
      let parent = (pos - 1) >> 1;
      if self.slots[self.heap[pos] as usize].exp < self.slots[self.heap[parent] as usize].exp {
        self.swap_heap(pos, parent);
        pos = parent;
      } else {
        break;
      }
    }
  }
  fn sift_down(&mut self, mut pos: usize) {
    let len = self.heap.len();
    loop {
      let left = (pos << 1) + 1;
      if left >= len {
        break;
      }
      let right = left + 1;
      let smallest = if right < len && self.slots[self.heap[right] as usize].exp < self.slots[self.heap[left] as usize].exp { right } else { left };
      if self.slots[self.heap[smallest] as usize].exp < self.slots[self.heap[pos] as usize].exp {
        self.swap_heap(pos, smallest);
        pos = smallest;
      } else {
        break;
      }
    }
  }
  fn evict_min(&mut self) {
    let slot_idx = self.heap[0] as usize;
    let last_heap = self.heap.len() - 1;
    if last_heap > 0 {
      self.swap_heap(0, last_heap);
      self.heap.pop();
      self.sift_down(0);
    } else {
      self.heap.pop();
    }
    let removed = self.slots.swap_remove(slot_idx);
    self.index.remove(&removed.key);
    if slot_idx < self.slots.len() {
      let moved_pos = self.slots[slot_idx].heap_pos as usize;
      self.heap[moved_pos] = slot_idx as u32;
      if let Some(idx_ref) = self.index.get_mut(&self.slots[slot_idx].key) {
        *idx_ref = slot_idx as u32;
      }
    }
  }
  pub(super) fn warm_addr(&self, key: AuthorityKeyRef<'_>, candidates: &[SocketAddr]) -> Option<SocketAddr> {
    let now = Instant::now();
    self
      .index
      .get(&key as &dyn AuthorityLookup)
      .and_then(|&idx| {
        let s = &self.slots[idx as usize];
        (s.exp > now).then_some(s.addr).flatten()
      })
      .filter(|a| candidates.contains(a))
  }
  pub(super) fn resolve(&mut self, key: AuthorityKeyRef<'_>, addr: Option<SocketAddr>, lifetime: Duration) -> PoolIsolation {
    self.resolve_at(key, addr, lifetime, Instant::now())
  }
  fn resolve_at(&mut self, key: AuthorityKeyRef<'_>, addr: Option<SocketAddr>, lifetime: Duration, now: Instant) -> PoolIsolation {
    let new_exp = now + lifetime;
    if let Some(&slot_idx) = self.index.get(&key as &dyn AuthorityLookup) {
      let slot = &mut self.slots[slot_idx as usize];
      bail_if!(slot.addr != addr && slot.exp > now, Some(addr));
      let (old_exp, pos) = (slot.exp, slot.heap_pos as usize);
      slot.addr = addr;
      slot.exp = new_exp;
      if new_exp > old_exp {
        self.sift_down(pos);
      } else if new_exp < old_exp {
        self.sift_up(pos);
      }
      return None;
    }
    if self.slots.len() >= self.cap {
      while let Some(&top) = self.heap.first() {
        if self.slots[top as usize].exp <= now {
          self.evict_min();
          if self.slots.len() < self.cap {
            break;
          }
        } else {
          break;
        }
      }
      bail_if!(self.slots.len() >= self.cap, Some(addr));
    }
    let shared = SharedAuthorityKey(Arc::new(key.to_owned()));
    let slot_idx = self.slots.len() as u32;
    let heap_pos = self.heap.len();
    self.slots.push(AuthoritySlot { key: shared.clone(), addr, exp: new_exp, heap_pos: heap_pos as u32 });
    self.heap.push(slot_idx);
    self.index.insert(shared, slot_idx);
    self.sift_up(heap_pos);
    None
  }
}
pub(super) type CustomDnsCacheMap = Arc<Mutex<LruCache<usize, (u64, SsrfDnsCache)>>>;
#[derive(Clone)]
pub(super) struct WorkerEnv {
  pub(super) pool: Rc<RefCell<LruCache<ClientPoolKey, Client>>>,
  pub(super) authority_targets: Rc<RefCell<AuthorityTargets>>,
  pub(super) preconnected: PreconnectMap,
  pub(super) next_ticket: Rc<Cell<u64>>,
  pub(super) race_io_cfg: SharedCfg,
  pub(super) dns: SsrfDnsCache,
  pub(super) custom_dns_caches: CustomDnsCacheMap,
  pub(super) next_custom_dns_id: Arc<AtomicU64>,
  pub(super) pin_ttl: Duration,
  pub(super) pool_idle_timeout: Duration,
  pub(super) pool_max_idle_per_host: usize,
  pub(super) tcp_opts: TcpSocketOptions,
  pub(super) trailer_registry: TrailerRegistry,
}
impl WorkerEnv {
  pub(super) fn active_dns(&self, custom: Option<&SharedDnsResolver>) -> (u64, SsrfDnsCache) {
    let Some(resolver) = custom else { return (0, self.dns.clone()) };
    let key = resolver.ptr_id();
    if let Ok(mut guard) = self.custom_dns_caches.lock() {
      if let Some((id, cache)) = guard.get(&key)
        && cache.uses_resolver(resolver.as_arc())
      {
        return (*id, cache.clone());
      }
      let id = self.next_custom_dns_id.fetch_add(1, Ordering::Relaxed);
      let cache = SsrfDnsCache::with_config_and_async_resolver(DnsCacheConfig { ttl: self.pin_ttl, ..DnsCacheConfig::default() }, Arc::clone(resolver.as_arc()));
      guard.insert(key, (id, cache.clone()));
      return (id, cache);
    }
    let id = self.next_custom_dns_id.fetch_add(1, Ordering::Relaxed);
    (id, SsrfDnsCache::with_config_and_async_resolver(DnsCacheConfig { ttl: self.pin_ttl, ..DnsCacheConfig::default() }, Arc::clone(resolver.as_arc())))
  }
}
fn build_client_for_key(env: &WorkerEnv, init: &FetchInit, key: ClientPoolKeyRef<'_>, tls: &TlsArg, req_trailers: Option<PendingReqTrailers>) -> Client {
  let PoolKeyBase(_, http_version, no_ka, idle_secs, max_idle_per_host, bp, lb, connect_to, _, _, tcp_opts) = key.0;
  let lt = (bp && !no_ka && !env.pin_ttl.is_zero()).then(|| env.pin_ttl.as_secs().clamp(1, u16::MAX as u64) as u16);
  let cfg = |a, b| {
    let ka = if no_ka { 0 } else { lt.map_or(idle_secs, |l| idle_secs.min(l)) };
    let mut c = ClientConfig::new().set_response_timeout(Millis::ZERO).set_h1_keepalive(Seconds(ka)).set_h2_keepalive(Seconds(ka));
    if !no_ka {
      c = lt.into_iter().fold(c.set_h1_connection_limit(max_idle_per_host).set_h2_connection_limit(max_idle_per_host), |c, l| c.set_h1_lifetime(Seconds(l)).set_h2_lifetime(Seconds(l)));
    }
    SharedCfg::new(if no_ka { a } else { b }).add(c).add(IoConfig::new().set_connect_timeout(Millis::ZERO)).build()
  };
  let pbase = |p: &crate::proxy::ResolvedProxy, ph, pa: Option<&[SocketAddr]>| ProxyBase::new(p.host.clone(), pa.map(Arc::from), bp, ph, tls, tcp_opts);
  let trailers = (env.trailer_registry.clone(), req_trailers);
  match (key.3, key.1, &init.proxy) {
    #[cfg(unix)]
    (Some(uds_path), _, _) => build_ntex_client(UnixSocketConnector { path: uds_path.to_owned() }, tls, cfg("cordis-http-uds-noka", "cordis-http-uds"), connect_to, true, http_version, trailers),
    (_, Some((_, scheme, _, _, pa, _)), Some(p)) if scheme.is_socks() => {
      let conn = SocksProxyConnector { base: pbase(p, false, pa), scheme, auth: p.socks_auth_zeroizing(), sanitized: p.sanitized_url.clone(), allow_loopback: lb };
      build_ntex_client(conn, tls, cfg("cordis-http-proxy-socks-noka", "cordis-http-proxy-socks"), connect_to, true, http_version, trailers)
    }
    (_, Some((true, scheme, _, _, pa, _)), Some(p)) => {
      let conn = ProxyConnectConnector { base: pbase(p, scheme.is_https(), pa), auth: p.authorization.clone().map(zeroize::Zeroizing::new), sanitized: p.sanitized_url.clone() };
      build_ntex_client(conn, tls, cfg("cordis-http-proxy-connect-noka", "cordis-http-proxy-connect"), connect_to, true, http_version, trailers)
    }
    (_, Some((false, scheme, _, _, pa, _)), Some(p)) => {
      build_ntex_client(HttpProxyConnector(pbase(p, scheme.is_https(), pa)), tls, cfg("cordis-http-proxy-http-noka", "cordis-http-proxy-http"), connect_to, false, http_version, trailers)
    }
    _ => build_ntex_client(
      HappyEyeballsConnector { block_private_ips: bp, allow_loopback: lb, preconnected: Rc::clone(&env.preconnected), tcp_opts },
      tls,
      if bp { cfg("cordis-http-direct-ssrf-noka", "cordis-http-direct-ssrf") } else { cfg("cordis-http-direct-noka", "cordis-http-direct") },
      connect_to,
      true,
      http_version,
      trailers,
    ),
  }
}
pub(super) fn build_dedicated_client(env: &WorkerEnv, init: &FetchInit, key: ClientPoolKeyRef<'_>, tls: &TlsArg, req_trailers: PendingReqTrailers) -> Client {
  build_client_for_key(env, init, key, tls, Some(req_trailers))
}
pub(super) fn get_or_build_client(env: &WorkerEnv, init: &FetchInit, key: ClientPoolKeyRef<'_>, tls: &TlsArg) -> Client {
  let mut pool = env.pool.borrow_mut();
  pool.get(&key as &dyn ClientPoolLookup).cloned().unwrap_or_else(|| {
    let client = build_client_for_key(env, init, key, tls, None);
    (pool.insert(key.to_owned(), client.clone()), client).1
  })
}
