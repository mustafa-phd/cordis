use super::super::FetchInit;
use super::super::proxy_wire::{HttpProxyConnector, ProxyBase, ProxyConnectConnector, TlsArg};
use super::super::trailer_wire::{PendingReqTrailers, TrailerRegistry};
#[cfg(unix)]
use super::connect::UnixSocketConnector;
use super::connect::{HappyEyeballsConnector, PreconnectMap, build_ntex_client};
use crate::AsciiStr;
use crate::lru::LruCache;
use crate::security::SsrfDnsCache;
use crate::settings::{HttpVersionPolicy, TcpKeepaliveConfig};
use ntex::client::{Client, ClientConfig};
use ntex::io::IoConfig;
use ntex::{SharedCfg, time::Millis, time::Seconds};
use std::{cell::Cell, cell::RefCell, collections::BinaryHeap, collections::HashMap, net::IpAddr, net::SocketAddr, rc::Rc, sync::Arc, time::Duration, time::Instant};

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
  pub(super) TcpSocketOptions,
);
pub(super) type PoolTarget<S, A> = Option<(bool, bool, S, u16, Option<A>, Option<[u8; 32]>)>;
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
struct ExpiryEntry(std::cmp::Reverse<(Instant, u64)>, SharedAuthorityKey);
impl PartialEq for ExpiryEntry {
  fn eq(&self, other: &Self) -> bool {
    self.0 == other.0
  }
}
impl Eq for ExpiryEntry {}
impl PartialOrd for ExpiryEntry {
  fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
    Some(self.cmp(other))
  }
}
impl Ord for ExpiryEntry {
  fn cmp(&self, other: &Self) -> std::cmp::Ordering {
    self.0.cmp(&other.0)
  }
}
pub(super) struct AuthorityTargets {
  cap: usize,
  seq: u64,
  entries: HashMap<SharedAuthorityKey, (Option<SocketAddr>, Instant, u64, SharedAuthorityKey)>,
  expiries: BinaryHeap<ExpiryEntry>,
}
impl Default for AuthorityTargets {
  fn default() -> Self {
    Self::with_capacity(AUTHORITY_TARGET_CAP)
  }
}
impl AuthorityTargets {
  fn with_capacity(cap: usize) -> Self {
    Self { cap: cap.max(1), seq: 0, entries: HashMap::new(), expiries: BinaryHeap::new() }
  }
  fn compact_if_needed(&mut self) {
    if self.expiries.len() > self.cap.saturating_mul(2) {
      self.expiries.retain(|e| self.entries.get(&e.1).is_some_and(|cur| cur.2 == (e.0).0.1));
    }
  }
  pub(super) fn warm_addr(&self, key: AuthorityKeyRef<'_>, candidates: &[SocketAddr]) -> Option<SocketAddr> {
    let now = Instant::now();
    self.entries.get(&key as &dyn AuthorityLookup).and_then(|(e_addr, exp, _, _)| (*exp > now).then_some(*e_addr).flatten()).filter(|a| candidates.contains(a))
  }
  pub(super) fn resolve(&mut self, key: AuthorityKeyRef<'_>, addr: Option<SocketAddr>, lifetime: Duration) -> PoolIsolation {
    self.resolve_at(key, addr, lifetime, Instant::now())
  }
  fn resolve_at(&mut self, key: AuthorityKeyRef<'_>, addr: Option<SocketAddr>, lifetime: Duration, now: Instant) -> PoolIsolation {
    let new_exp = now + lifetime;
    if let Some((e_addr, exp, entry_seq, shared)) = self.entries.get_mut(&key as &dyn AuthorityLookup) {
      bail_if!(*e_addr != addr && *exp > now, Some(addr));
      self.seq = self.seq.wrapping_add(1);
      let seq = self.seq;
      (*e_addr, *exp, *entry_seq) = (addr, new_exp, seq);
      let cloned = shared.clone();
      self.expiries.push(ExpiryEntry(std::cmp::Reverse((new_exp, seq)), cloned));
      self.compact_if_needed();
      return None;
    }
    if self.entries.len() >= self.cap {
      while let Some(top) = self.expiries.peek() {
        match self.entries.get(&top.1) {
          Some(cur) if cur.2 != (top.0).0.1 => {
            self.expiries.pop();
          }
          None => {
            self.expiries.pop();
          }
          Some(cur) if cur.1 <= now => {
            if let Some(evicted) = self.expiries.pop() {
              self.entries.remove(&evicted.1);
            }
            if self.entries.len() < self.cap {
              break;
            }
          }
          Some(_) => break,
        }
      }
      bail_if!(self.entries.len() >= self.cap, Some(addr));
    }
    self.seq = self.seq.wrapping_add(1);
    let seq = self.seq;
    let shared = SharedAuthorityKey(Arc::new(key.to_owned()));
    self.expiries.push(ExpiryEntry(std::cmp::Reverse((new_exp, seq)), shared.clone()));
    self.entries.insert(shared.clone(), (addr, new_exp, seq, shared));
    self.compact_if_needed();
    None
  }
}
#[derive(Clone)]
pub(super) struct WorkerEnv {
  pub(super) pool: Rc<RefCell<LruCache<ClientPoolKey, Client>>>,
  pub(super) authority_targets: Rc<RefCell<AuthorityTargets>>,
  pub(super) preconnected: PreconnectMap,
  pub(super) next_ticket: Rc<Cell<u64>>,
  pub(super) race_io_cfg: SharedCfg,
  pub(super) dns: SsrfDnsCache,
  pub(super) pin_ttl: Duration,
  pub(super) pool_idle_timeout: Duration,
  pub(super) pool_max_idle_per_host: usize,
  pub(super) tcp_opts: TcpSocketOptions,
  pub(super) trailer_registry: TrailerRegistry,
}
fn build_client_for_key(env: &WorkerEnv, init: &FetchInit, key: ClientPoolKeyRef<'_>, tls: &TlsArg, req_trailers: Option<PendingReqTrailers>) -> Client {
  let PoolKeyBase(_, http_version, no_ka, idle_secs, max_idle_per_host, bp, lb, connect_to, _, tcp_opts) = key.0;
  let lt = (bp && !no_ka && !env.pin_ttl.is_zero()).then(|| env.pin_ttl.as_secs().clamp(1, u16::MAX as u64) as u16);
  let cfg = |a, b| {
    let ka = if no_ka { 0 } else { lt.map_or(idle_secs, |l| idle_secs.min(l)) };
    let mut c = ClientConfig::new().set_response_timeout(Millis::ZERO).set_h1_keepalive(Seconds(ka)).set_h2_keepalive(Seconds(ka));
    if !no_ka {
      c = lt.into_iter().fold(c.set_h1_connection_limit(max_idle_per_host).set_h2_connection_limit(max_idle_per_host), |c, l| c.set_h1_lifetime(Seconds(l)).set_h2_lifetime(Seconds(l)));
    }
    SharedCfg::new(if no_ka { a } else { b }).add(c).add(IoConfig::new().set_connect_timeout(Millis::ZERO)).build()
  };
  let pbase = |p: &crate::proxy::ResolvedProxy, ph, pa: Option<&[SocketAddr]>| ProxyBase::new(p.host.clone(), p.port, pa.map(Arc::from), bp, ph, tls, tcp_opts);
  let trailers = (env.trailer_registry.clone(), req_trailers);
  match (key.3, key.1, &init.proxy) {
    #[cfg(unix)]
    (Some(uds_path), _, _) => build_ntex_client(UnixSocketConnector { path: uds_path.to_owned() }, tls, cfg("cordis-http-uds-noka", "cordis-http-uds"), connect_to, true, http_version, trailers),
    (_, Some((true, ph, _, _, pa, _)), Some(p)) => {
      let conn = ProxyConnectConnector { base: pbase(p, ph, pa), auth: p.authorization.clone().map(zeroize::Zeroizing::new), sanitized: p.sanitized_url.clone() };
      build_ntex_client(conn, tls, cfg("cordis-http-proxy-connect-noka", "cordis-http-proxy-connect"), connect_to, true, http_version, trailers)
    }
    (_, Some((false, ph, _, _, pa, _)), Some(p)) => {
      build_ntex_client(HttpProxyConnector(pbase(p, ph, pa)), tls, cfg("cordis-http-proxy-http-noka", "cordis-http-proxy-http"), connect_to, false, http_version, trailers)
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
