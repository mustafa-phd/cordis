use super::super::FetchInit;
use super::super::proxy_wire::{HttpProxyConnector, ProxyBase, ProxyConnectConnector, SocksProxyConnector, TlsArg};
use super::super::trailer_wire::{ExpectContinueGate, InfoHookDispatch, PendingReqTrailers, TrailerRegistry, UpgradeIoSlot};
#[cfg(unix)]
use super::connect::UnixSocketConnector;
use super::connect::{ClientTrailerHooks, ConnectTimingMap, ConnectTimingStore, HappyEyeballsConnector, PreconnectMap, TlsInfoStore, build_ntex_client};
use crate::AsciiStr;
use crate::proxy::ProxyScheme;
use crate::security::{DnsCacheConfig, SharedDnsResolver, SsrfDnsCache};
use crate::settings::{HttpVersionPolicy, TcpKeepaliveConfig};
use cordis_core::{FastBuildHasher, FastMap, LruCache};
use ntex::client::{Client, ClientConfig};
use ntex::io::IoConfig;
use ntex::{SharedCfg, time::Millis, time::Seconds};
use std::{
  cell::Cell, cell::RefCell, hash::BuildHasher, hash::Hash, hash::Hasher, net::IpAddr, net::SocketAddr, ops::Deref, rc::Rc, sync::Arc, sync::Mutex, sync::atomic::AtomicU64, sync::atomic::Ordering,
  time::Duration, time::Instant,
};

const AUTHORITY_TARGET_CAP: usize = 4096;
#[cfg(feature = "tls")]
const TLS_INFO_CACHE_CAP: usize = 256;
#[derive(Clone)]
pub(super) struct PooledClient {
  pub(super) client: Client,
  pub(super) tls_store: Option<TlsInfoStore>,
  pub(super) timing_store: Option<ConnectTimingStore>,
  pub(super) info_dispatch: Option<InfoHookDispatch>,
}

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

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub(super) struct H2TransportOptions {
  pub(super) initial_stream_window_size: Option<u32>,
  pub(super) initial_connection_window_size: Option<u32>,
  pub(super) max_frame_size: Option<u32>,
  pub(super) keep_alive_interval_secs: Option<u16>,
}
impl H2TransportOptions {
  #[inline]
  pub(super) fn is_default(self) -> bool {
    self.initial_stream_window_size.is_none() && self.initial_connection_window_size.is_none() && self.max_frame_size.is_none() && self.keep_alive_interval_secs.is_none()
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct PoolKeyBase {
  pub(super) tls_digest: Option<[u8; 32]>,
  pub(super) capture_tls_info: bool,
  pub(super) http_version: HttpVersionPolicy,
  pub(super) h2_opts: H2TransportOptions,
  pub(super) no_keep_alive: bool,
  pub(super) capture_trailers: bool,
  pub(super) capture_timing: bool,
  pub(super) has_on_informational: bool,
  pub(super) idle_secs: u16,
  pub(super) max_idle_per_host: usize,
  pub(super) block_private_ips: bool,
  pub(super) allow_loopback: bool,
  pub(super) connect_timeout: Option<u64>,
  pub(super) dns_generation: u64,
  pub(super) dns_resolver_id: u64,
  pub(super) tcp_opts: TcpSocketOptions,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct PoolTarget<S, A> {
  pub(super) is_https: bool,
  pub(super) scheme: ProxyScheme,
  pub(super) host: S,
  pub(super) port: u16,
  pub(super) addrs: Option<A>,
  pub(super) auth_digest: Option<[u8; 32]>,
}
pub(super) type PoolIsolation = Option<Option<SocketAddr>>;
#[derive(Debug, Clone)]
pub(super) struct ClientPoolKey {
  hash: u64,
  base: PoolKeyBase,
  target: Option<PoolTarget<String, Box<[SocketAddr]>>>,
  isolation: PoolIsolation,
  unix_socket: Option<String>,
}
#[derive(Debug, Clone, Copy)]
pub(super) struct ClientPoolKeyRef<'a> {
  hash: u64,
  pub(super) base: PoolKeyBase,
  pub(super) target: Option<PoolTarget<AsciiStr<'a>, &'a [SocketAddr]>>,
  pub(super) isolation: PoolIsolation,
  pub(super) unix_socket: Option<&'a str>,
}
impl PartialEq for ClientPoolKeyRef<'_> {
  #[inline]
  fn eq(&self, other: &Self) -> bool {
    self.hash == other.hash && self.base == other.base && self.target == other.target && self.isolation == other.isolation && self.unix_socket == other.unix_socket
  }
}
impl Eq for ClientPoolKeyRef<'_> {}
impl Hash for ClientPoolKeyRef<'_> {
  #[inline]
  fn hash<H: Hasher>(&self, state: &mut H) {
    state.write_u64(self.hash);
  }
}
impl<'a> ClientPoolKeyRef<'a> {
  #[inline]
  fn compute_hash(&self) -> u64 {
    let mut h = FastBuildHasher::default().build_hasher();
    self.base.hash(&mut h);
    self.target.hash(&mut h);
    self.isolation.hash(&mut h);
    self.unix_socket.hash(&mut h);
    h.finish()
  }
  #[inline]
  pub(super) fn new(base: PoolKeyBase, target: Option<PoolTarget<AsciiStr<'a>, &'a [SocketAddr]>>, isolation: PoolIsolation, unix_socket: Option<&'a str>) -> Self {
    let mut key = Self { hash: 0, base, target, isolation, unix_socket };
    key.hash = key.compute_hash();
    key
  }
  #[inline]
  pub(super) fn with_isolation(mut self, isolation: PoolIsolation) -> Self {
    if self.isolation != isolation {
      self.isolation = isolation;
      self.hash = self.compute_hash();
    }
    self
  }
  fn to_owned(self) -> ClientPoolKey {
    ClientPoolKey {
      hash: self.hash,
      base: self.base,
      target: self.target.map(|t| PoolTarget {
        is_https: t.is_https,
        scheme: t.scheme,
        host: t.host.0.to_ascii_lowercase(),
        port: t.port,
        addrs: t.addrs.map(|s| s.to_vec().into_boxed_slice()),
        auth_digest: t.auth_digest,
      }),
      isolation: self.isolation,
      unix_socket: self.unix_socket.map(str::to_owned),
    }
  }
}
impl ClientPoolKey {
  fn as_ref(&self) -> ClientPoolKeyRef<'_> {
    ClientPoolKeyRef {
      hash: self.hash,
      base: self.base,
      target: self.target.as_ref().map(|t| PoolTarget { is_https: t.is_https, scheme: t.scheme, host: AsciiStr(t.host.as_str()), port: t.port, addrs: t.addrs.as_deref(), auth_digest: t.auth_digest }),
      isolation: self.isolation,
      unix_socket: self.unix_socket.as_deref(),
    }
  }
}
impl_key_lookup!(ClientPoolLookup, as_pool_ref, ClientPoolKey, ClientPoolKeyRef<'_>);
#[derive(Debug, Clone)]
struct AuthorityKey {
  pool: ClientPoolKey,
  is_https: bool,
  host: String,
  port: u16,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) struct AuthorityKeyRef<'a> {
  pub(super) pool: ClientPoolKeyRef<'a>,
  pub(super) is_https: bool,
  pub(super) host: AsciiStr<'a>,
  pub(super) port: u16,
}
impl AuthorityKeyRef<'_> {
  fn to_owned(self) -> AuthorityKey {
    AuthorityKey { pool: self.pool.to_owned(), is_https: self.is_https, host: self.host.0.to_ascii_lowercase(), port: self.port }
  }
}
impl AuthorityKey {
  fn as_ref(&self) -> AuthorityKeyRef<'_> {
    AuthorityKeyRef { pool: self.pool.as_ref(), is_https: self.is_https, host: AsciiStr(self.host.as_str()), port: self.port }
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
  index: FastMap<SharedAuthorityKey, u32>,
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
    Self { cap: cap.max(1), index: FastMap::default(), slots: Vec::new(), heap: Vec::new() }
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
  pub(super) fn warm_addr(&self, key: &AuthorityKeyRef<'_>, candidates: &[SocketAddr]) -> Option<SocketAddr> {
    let now = Instant::now();
    self
      .index
      .get(key as &dyn AuthorityLookup)
      .and_then(|&idx| {
        let s = &self.slots[idx as usize];
        (s.exp > now).then_some(s.addr).flatten()
      })
      .filter(|a| candidates.contains(a))
  }
  pub(super) fn resolve(&mut self, key: &AuthorityKeyRef<'_>, addr: Option<SocketAddr>, lifetime: Duration) -> PoolIsolation {
    self.resolve_at(key, addr, lifetime, Instant::now())
  }
  fn resolve_at(&mut self, key: &AuthorityKeyRef<'_>, addr: Option<SocketAddr>, lifetime: Duration, now: Instant) -> PoolIsolation {
    let new_exp = now + lifetime;
    if let Some(&slot_idx) = self.index.get(key as &dyn AuthorityLookup) {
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
    let shared = SharedAuthorityKey(Arc::new((*key).to_owned()));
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
pub(super) enum ActiveDns<'a> {
  Default(&'a SsrfDnsCache),
  Custom(SsrfDnsCache),
}
impl Deref for ActiveDns<'_> {
  type Target = SsrfDnsCache;
  #[inline]
  fn deref(&self) -> &SsrfDnsCache {
    match self {
      Self::Default(d) => d,
      Self::Custom(c) => c,
    }
  }
}
pub(super) struct WorkerEnv {
  pub(super) pool: Rc<RefCell<LruCache<ClientPoolKey, PooledClient>>>,
  pub(super) authority_targets: Rc<RefCell<AuthorityTargets>>,
  pub(super) preconnected: PreconnectMap,
  pub(super) next_ticket: Rc<Cell<u64>>,
  pub(super) race_io_cfg: SharedCfg,
  pub(super) dns: SsrfDnsCache,
  pub(super) local_custom_dns_caches: Rc<RefCell<LruCache<usize, (u64, SsrfDnsCache)>>>,
  pub(super) custom_dns_caches: CustomDnsCacheMap,
  pub(super) next_custom_dns_id: Arc<AtomicU64>,
  pub(super) pin_ttl: Duration,
  pub(super) pool_idle_timeout: Duration,
  pub(super) pool_max_idle_per_host: usize,
  pub(super) tcp_opts: TcpSocketOptions,
  pub(super) trailer_registry: TrailerRegistry,
}
impl WorkerEnv {
  pub(super) fn active_dns(&self, custom: Option<&SharedDnsResolver>) -> (u64, ActiveDns<'_>) {
    let Some(resolver) = custom else { return (0, ActiveDns::Default(&self.dns)) };
    let key = resolver.ptr_id();
    if let Some((id, cache)) = self.local_custom_dns_caches.borrow_mut().get(&key)
      && cache.uses_resolver(resolver.as_arc())
    {
      return (*id, ActiveDns::Custom(cache.clone()));
    }
    let make_cache = || {
      let id = self.next_custom_dns_id.fetch_add(1, Ordering::Relaxed);
      (id, SsrfDnsCache::with_config_and_async_resolver(DnsCacheConfig { ttl: self.pin_ttl, ..DnsCacheConfig::default() }, Arc::clone(resolver.as_arc())))
    };
    let pair = if let Ok(mut guard) = self.custom_dns_caches.lock() {
      if let Some((id, cache)) = guard.get(&key)
        && cache.uses_resolver(resolver.as_arc())
      {
        (*id, cache.clone())
      } else {
        let pair = make_cache();
        guard.insert(key, pair.clone());
        pair
      }
    } else {
      make_cache()
    };
    self.local_custom_dns_caches.borrow_mut().insert(key, pair.clone());
    (pair.0, ActiveDns::Custom(pair.1))
  }
}
#[allow(clippy::too_many_arguments)]
fn build_client_for_key(
  env: &WorkerEnv, init: &FetchInit, key: &ClientPoolKeyRef<'_>, tls: &TlsArg, req_trailers: Option<PendingReqTrailers>, info_dispatch: Option<InfoHookDispatch>,
  expect_gate: Option<ExpectContinueGate>, upgrade_io: Option<UpgradeIoSlot>,
) -> PooledClient {
  let PoolKeyBase {
    capture_tls_info,
    http_version,
    h2_opts,
    no_keep_alive: no_ka,
    capture_trailers,
    capture_timing,
    idle_secs,
    max_idle_per_host,
    block_private_ips: bp,
    allow_loopback: lb,
    connect_timeout: connect_to,
    tcp_opts,
    ..
  } = key.base;
  #[cfg(not(feature = "tls"))]
  let _ = capture_tls_info;
  let lt = (bp && !no_ka && !env.pin_ttl.is_zero()).then(|| env.pin_ttl.as_secs().clamp(1, u16::MAX as u64) as u16);
  let cfg = |a, b| {
    let ka = if no_ka { 0 } else { lt.map_or(idle_secs, |l| idle_secs.min(l)) };
    let mut c = ClientConfig::new().set_response_timeout(Millis::ZERO).set_h1_keepalive(Seconds(ka)).set_h2_keepalive(Seconds(ka));
    if !no_ka {
      c = lt.into_iter().fold(c.set_h1_connection_limit(max_idle_per_host).set_h2_connection_limit(max_idle_per_host), |c, l| c.set_h1_lifetime(Seconds(l)).set_h2_lifetime(Seconds(l)));
    }
    let mut sc = SharedCfg::new(if no_ka { a } else { b }).add(c).add(IoConfig::new().set_connect_timeout(Millis::ZERO));
    if !h2_opts.is_default() {
      let mut h2 = ntex::http::h2::Http2ServiceConfig::default();
      if let Some(w) = h2_opts.initial_stream_window_size {
        h2 = h2.set_initial_window_size(w as i32);
      }
      if let Some(w) = h2_opts.initial_connection_window_size {
        h2 = h2.set_initial_connection_window_size(w as i32);
      }
      if let Some(f) = h2_opts.max_frame_size {
        h2 = h2.set_max_frame_size(f);
      }
      if let Some(secs) = h2_opts.keep_alive_interval_secs {
        h2 = h2.set_ping_timeout(Seconds(secs));
      }
      sc = sc.add(h2);
    }
    sc.build()
  };
  let pbase = |p: &crate::proxy::ResolvedProxy, ph, pa: Option<&[SocketAddr]>| ProxyBase::new(p.host().to_owned(), pa.map(Arc::from), bp, lb, ph, tls, tcp_opts);
  let trailers = ClientTrailerHooks { registry: env.trailer_registry.clone(), req_trailers, info_dispatch: info_dispatch.clone(), expect_gate, upgrade_io, capture_trailers };
  let new_tls_store = || -> Option<TlsInfoStore> {
    #[cfg(feature = "tls")]
    {
      capture_tls_info.then(|| Rc::new(RefCell::new(LruCache::with_capacity(TLS_INFO_CACHE_CAP))))
    }
    #[cfg(not(feature = "tls"))]
    {
      None
    }
  };
  let new_timing_store = || -> Option<ConnectTimingStore> { capture_timing.then(|| Rc::new(RefCell::new(ConnectTimingMap::default()))) };
  match (key.unix_socket, key.target, &init.proxy) {
    #[cfg(unix)]
    (Some(uds_path), _, _) => {
      let (store, tstore) = (new_tls_store(), new_timing_store());
      PooledClient {
        client: build_ntex_client(
          UnixSocketConnector { path: uds_path.to_owned() },
          tls,
          cfg("cordis-http-uds-noka", "cordis-http-uds"),
          connect_to,
          true,
          http_version,
          trailers,
          store.clone(),
          tstore.clone(),
        ),
        tls_store: store,
        timing_store: tstore,
        info_dispatch,
      }
    }
    (_, Some(PoolTarget { scheme, addrs: pa, .. }), Some(p)) if scheme.is_socks() => {
      let conn = SocksProxyConnector { base: pbase(p, false, pa), proxy: p.clone() };
      let (store, tstore) = (new_tls_store(), new_timing_store());
      PooledClient {
        client: build_ntex_client(conn, tls, cfg("cordis-http-proxy-socks-noka", "cordis-http-proxy-socks"), connect_to, true, http_version, trailers, store.clone(), tstore.clone()),
        tls_store: store,
        timing_store: tstore,
        info_dispatch,
      }
    }
    (_, Some(PoolTarget { is_https: true, scheme, addrs: pa, .. }), Some(p)) => {
      let conn = ProxyConnectConnector { base: pbase(p, scheme.is_https(), pa), proxy: p.clone() };
      let (store, tstore) = (new_tls_store(), new_timing_store());
      PooledClient {
        client: build_ntex_client(conn, tls, cfg("cordis-http-proxy-connect-noka", "cordis-http-proxy-connect"), connect_to, true, http_version, trailers, store.clone(), tstore.clone()),
        tls_store: store,
        timing_store: tstore,
        info_dispatch,
      }
    }
    (_, Some(PoolTarget { is_https: false, scheme, addrs: pa, .. }), Some(p)) => {
      let tstore = new_timing_store();
      PooledClient {
        client: build_ntex_client(
          HttpProxyConnector(pbase(p, scheme.is_https(), pa)),
          tls,
          cfg("cordis-http-proxy-http-noka", "cordis-http-proxy-http"),
          connect_to,
          false,
          http_version,
          trailers,
          None,
          tstore.clone(),
        ),
        tls_store: None,
        timing_store: tstore,
        info_dispatch,
      }
    }
    _ => {
      let (store, tstore) = (new_tls_store(), new_timing_store());
      PooledClient {
        client: build_ntex_client(
          HappyEyeballsConnector { block_private_ips: bp, allow_loopback: lb, preconnected: Rc::clone(&env.preconnected), tcp_opts },
          tls,
          if bp { cfg("cordis-http-direct-ssrf-noka", "cordis-http-direct-ssrf") } else { cfg("cordis-http-direct-noka", "cordis-http-direct") },
          connect_to,
          true,
          http_version,
          trailers,
          store.clone(),
          tstore.clone(),
        ),
        tls_store: store,
        timing_store: tstore,
        info_dispatch,
      }
    }
  }
}
#[allow(clippy::too_many_arguments)]
pub(super) fn build_dedicated_client(
  env: &WorkerEnv, init: &FetchInit, key: &ClientPoolKeyRef<'_>, tls: &TlsArg, req_trailers: Option<PendingReqTrailers>, info_dispatch: Option<InfoHookDispatch>,
  expect_gate: Option<ExpectContinueGate>, upgrade_io: Option<UpgradeIoSlot>,
) -> PooledClient {
  build_client_for_key(env, init, key, tls, req_trailers, info_dispatch, expect_gate, upgrade_io)
}
pub(super) fn get_or_build_client(env: &WorkerEnv, init: &FetchInit, key: &ClientPoolKeyRef<'_>, tls: &TlsArg) -> PooledClient {
  let mut pool = env.pool.borrow_mut();
  pool.get(key as &dyn ClientPoolLookup).cloned().unwrap_or_else(|| {
    let info_dispatch = key.base.has_on_informational.then(InfoHookDispatch::default);
    let client = build_client_for_key(env, init, key, tls, None, info_dispatch, None, None);
    (pool.insert((*key).to_owned(), client.clone()), client).1
  })
}
