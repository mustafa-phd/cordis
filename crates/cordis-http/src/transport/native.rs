use std::cell::RefCell;
use std::cmp::Reverse;
use std::collections::hash_map::RandomState;
use std::collections::{BinaryHeap, HashMap};
use std::future::Future;
use std::hash::{BuildHasher, Hash, Hasher};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use cordis_core::chain::{Chain, Key as ChainKey};
use cordis_core::{AbortSignal, LruCache};
use futures_util::{FutureExt, StreamExt, future, stream};
use ntex::client::{Client, ClientConfig, error::ClientError};
use ntex::connect::{Connect, ConnectError, Connector as TcpConnector};
use ntex::http::Method;
use ntex::http::header::{CONNECTION, CONTENT_LENGTH, HOST, HeaderValue, PROXY_AUTHORIZATION, TRANSFER_ENCODING};
use ntex::io::{Base, Filter, Io, IoConfig};
use ntex::service::{Ctx, Service};
use ntex::time::{Millis, Seconds, timeout};
#[cfg(feature = "tls")]
use ntex::tls::rustls::TlsConnector;
use ntex::util::Bytes as NtexBytes;
use ntex::{Error as NtexError, SharedCfg};
#[cfg(feature = "tls")]
use rustls::ClientConfig as RustlsClientConfig;
use tokio::sync::{mpsc, oneshot};
use url::Url;

use super::proxy_wire::{HttpProxyConnector, ProxyBase, ProxyConnectConnector, TlsArg, conn_err};
use super::{FetchFuture, FetchInit, HttpTransport};
use crate::body::{HttpResponse, HttpVersion, RequestBody, bytes_to_native, native_to_bytes};
use crate::error::HttpError;
use crate::headers::HttpHeaders;
use crate::security::{DEFAULT_DNS_CACHE_TTL_MS, DnsCacheConfig, HttpTlsConfig, SSRF_BLOCKED_PREFIX, SsrfDnsCache, is_blocked_ip};
#[cfg(feature = "tls")]
use crate::security::{cached_http_rustls_client_config, cached_http_rustls_client_config_with_digest, validated_tls_cache_builds, validated_tls_cache_hits, validated_tls_cache_len};
use crate::settings::{DEFAULT_POOL_IDLE_TIMEOUT_MS, DEFAULT_POOL_MAX_IDLE_PER_HOST, duration_to_ms};
use crate::url::sanitize_parsed_url;

const INLINE_BODY_LIMIT: usize = 64 * 1024;
const AUTHORITY_TARGET_CAP: usize = 4096;
const CONNECT_DEADLINE_COMPACT_MIN: usize = 64;

fwd_methods! {
  fn map_http_version(v: ntex::http::Version) -> Option<HttpVersion> => match v {
    ntex::http::Version::HTTP_09 => Some(HttpVersion::Http09), ntex::http::Version::HTTP_10 => Some(HttpVersion::Http10),
    ntex::http::Version::HTTP_11 => Some(HttpVersion::Http11), ntex::http::Version::HTTP_2 => Some(HttpVersion::Http2),
    ntex::http::Version::HTTP_3 => Some(HttpVersion::Http3), _ => None,
  };
  fn net_err(m: &str, u: &str, r: impl Into<String>) -> HttpError => HttpError::network(m, u, r, None);
  fn join_handles(hs: Vec<JoinHandle<()>>) => for h in hs { let _ = h.join(); };
  fn client_shared_cfg(tag: &'static str, no_ka: bool, idle_secs: u16, max_idle_per_host: usize, lifetime_secs: Option<u16>) -> SharedCfg => {
    let cfg = ClientConfig::new().set_response_timeout(Millis::ZERO);
    let cfg = if no_ka {
      cfg.set_h1_keepalive(Seconds::ZERO).set_h2_keepalive(Seconds::ZERO)
    } else {
      let ka = lifetime_secs.map_or(idle_secs, |lt| idle_secs.min(lt));
      let c = cfg.set_h1_keepalive(Seconds(ka)).set_h2_keepalive(Seconds(ka)).set_h1_connection_limit(max_idle_per_host).set_h2_connection_limit(max_idle_per_host);
      if let Some(lt) = lifetime_secs { c.set_h1_lifetime(Seconds(lt)).set_h2_lifetime(Seconds(lt)) } else { c }
    };
    SharedCfg::new(tag).add(cfg).add(IoConfig::new().set_connect_timeout(Millis::ZERO)).build()
  };
  fn is_stale_disconnect(e: &ClientError) -> bool => match e {
    ClientError::Connect(ntex::client::error::ConnectError::Disconnected(None)) => true,
    ClientError::Connect(ntex::client::error::ConnectError::Disconnected(Some(io_e))) | ClientError::Send(io_e) => {
      matches!(io_e.kind(), io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionAborted)
    }
    _ => false,
  };
}

type ConnectDeadline = (Instant, u64);
type ConnectDeadlineQueue = BinaryHeap<Reverse<(Instant, u64, u64)>>;

#[doc(hidden)]
#[derive(Default)]
pub struct ConnectDeadlines {
  next_id: u64,
  entries: HashMap<String, Vec<(Option<SocketAddr>, ConnectDeadlineQueue)>>,
  live: HashMap<u64, oneshot::Receiver<()>>,
  queued: usize,
}
impl ConnectDeadlines {
  fwd_methods! {
    pub fn pop(&mut self, uri: &str, addr: Option<SocketAddr>) -> Option<ConnectDeadline> => self.pop_with_cancel(uri, addr).map(|(dl, _)| dl);
    pub fn live_len(&self) -> usize => self.live.len();
    pub fn queued_len(&self) -> usize => self.queued;
    pub fn register(deadlines: &Rc<RefCell<Self>>, uri: &str, addr: Option<SocketAddr>, deadline: ConnectDeadline) -> ConnectDeadlineGuard => {
      let mut t = deadlines.borrow_mut();
      let id = t.next_id;
      t.next_id = id.wrapping_add(1);
      let item = Reverse((deadline.0, id, deadline.1));
      let buckets = t.entries.entry(uri.to_owned()).or_default();
      if let Some((_, q)) = buckets.iter_mut().find(|(a, _)| *a == addr) { q.push(item); } else { buckets.push((addr, BinaryHeap::from([item]))); }
      let (cancel_tx, cancel_rx) = oneshot::channel();
      t.live.insert(id, cancel_rx);
      t.queued += 1;
      ConnectDeadlineGuard { deadlines: Rc::clone(deadlines), id, _cancel: cancel_tx }
    };
    fn pop_with_cancel(&mut self, uri: &str, addr: Option<SocketAddr>) -> Option<(ConnectDeadline, oneshot::Receiver<()>)> => {
      bail_if!(self.live.is_empty(), None);
      let buckets = self.entries.get_mut(uri)?;
      let pos = buckets.iter().position(|(a, _)| *a == addr)?;
      let mut found = None;
      while let Some(Reverse((dl, id, ms))) = buckets[pos].1.pop() {
        self.queued -= 1;
        if let Some(cancel_rx) = self.live.remove(&id) { found = Some(((dl, ms), cancel_rx)); break; }
      }
      if buckets[pos].1.is_empty() { buckets.swap_remove(pos); }
      if buckets.is_empty() { self.entries.remove(uri); }
      found
    };
    fn compact(&mut self) => {
      self.entries.retain(|_, buckets| { buckets.retain_mut(|(_, q)| { q.retain(|Reverse((_, id, _))| self.live.contains_key(id)); !q.is_empty() }); !buckets.is_empty() });
      self.queued = self.live.len();
    };
  }
}

#[doc(hidden)]
pub struct ConnectDeadlineGuard {
  deadlines: Rc<RefCell<ConnectDeadlines>>,
  id: u64,
  _cancel: oneshot::Sender<()>,
}
impl Drop for ConnectDeadlineGuard {
  fwd_methods! {
    fn drop(&mut self) => {
      let mut t = self.deadlines.borrow_mut();
      bail_if!(t.live.remove(&self.id).is_none());
      if t.live.is_empty() { t.entries.clear(); t.queued = 0; } else if t.queued.saturating_sub(t.live.len()) >= CONNECT_DEADLINE_COMPACT_MIN.max(t.live.len()) { t.compact(); }
    };
  }
}

#[derive(Clone)]
struct PooledClient {
  client: Client,
  deadlines: Option<Rc<RefCell<ConnectDeadlines>>>,
}

#[derive(Clone)]
struct TimeoutConnector<S> {
  inner: S,
  deadlines: Rc<RefCell<ConnectDeadlines>>,
}
impl<S> Service<SharedCfg, Connect<ntex::url::Url>> for TimeoutConnector<S>
where
  S: Service<SharedCfg, Connect<ntex::url::Url>, Error = NtexError<ConnectError>>,
{
  type Res = S::Res;
  type Error = NtexError<ConnectError>;

  fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> impl Future<Output = Result<Self::Res, Self::Error>> {
    let entry = self.deadlines.borrow_mut().pop_with_cancel(req.get_ref().as_str(), req.addrs().next());
    async move {
      let fut = ctx.call(&self.inner, req);
      let Some(((dl, ms), cancel_rx)) = entry else { return fut.await };
      let rem = dl.saturating_duration_since(Instant::now());
      ensure!(!rem.is_zero(), conn_err(io::ErrorKind::TimedOut, format!("connect timeout after {ms}ms")));
      match select_until(timeout(rem, fut), cancel_rx).await {
        Some(Ok(res)) => res,
        Some(Err(_)) => Err(conn_err(io::ErrorKind::TimedOut, format!("connect timeout after {ms}ms"))),
        None => Err(conn_err(io::ErrorKind::ConnectionAborted, "connect aborted")),
      }
    }
  }
}

#[derive(Clone)]
struct SsrfDirectConnector {
  tcp: TcpConnector<ntex::url::Url>,
  lb: bool,
}
impl Service<SharedCfg, Connect<ntex::url::Url>> for SsrfDirectConnector {
  type Res = Io<Base>;
  type Error = NtexError<ConnectError>;

  async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
    let mut saw_addr = false;
    for addr in req.addrs() {
      saw_addr = true;
      ensure!(!is_blocked_ip(addr.ip(), self.lb), conn_err(io::ErrorKind::PermissionDenied, format!("{SSRF_BLOCKED_PREFIX} target resolves to a blocked IP address")));
    }
    ensure!(saw_addr, conn_err(io::ErrorKind::PermissionDenied, format!("{SSRF_BLOCKED_PREFIX} missing pinned address for SSRF direct request")));
    ctx.call(&self.tcp, req).await
  }
}

fn build_ntex_client<F: Filter, C: Service<SharedCfg, Connect<ntex::url::Url>, Res = Io<F>, Error = NtexError<ConnectError>> + Clone + 'static>(
  conn: C, tls: &TlsArg, cfg: SharedCfg, deadlines: Option<Rc<RefCell<ConnectDeadlines>>>,
) -> Client {
  #[cfg(not(feature = "tls"))]
  let _ = tls;
  macro_rules! finish {
    ($c:expr, $t:expr) => {{
      let b = Client::builder().connector($c);
      #[cfg(feature = "tls")]
      let b = b.tls_connector($t);
      b.build(cfg)
    }};
  }
  if let Some(deadlines) = deadlines {
    finish!(TimeoutConnector { inner: conn.clone(), deadlines: Rc::clone(&deadlines) }, TimeoutConnector { inner: TlsConnector::from(Arc::clone(tls)).connector(conn), deadlines })
  } else {
    finish!(conn.clone(), TlsConnector::from(Arc::clone(tls)).connector(conn))
  }
}

enum WorkerCmd {
  Fetch { url: Url, init: Box<FetchInit>, tls: TlsArg, tls_digest: Option<[u8; 32]>, reply: oneshot::Sender<Result<HttpResponse, HttpError>> },
  Shutdown,
}

#[derive(Clone)]
pub struct NtexTransportConfig {
  pub workers: usize,
  pub pool_limit: usize,
  pub pool_idle_timeout: Duration,
  pub pool_max_idle_per_host: usize,
  pub tls: Option<HttpTlsConfig>,
  pub dns_cache: Option<SsrfDnsCache>,
  pub pin_ttl: Duration,
}
impl Default for NtexTransportConfig {
  fn default() -> Self {
    Self {
      workers: 2,
      pool_limit: 64,
      pool_idle_timeout: Duration::from_millis(DEFAULT_POOL_IDLE_TIMEOUT_MS),
      pool_max_idle_per_host: DEFAULT_POOL_MAX_IDLE_PER_HOST,
      tls: None,
      dns_cache: None,
      pin_ttl: Duration::from_millis(DEFAULT_DNS_CACHE_TTL_MS),
    }
  }
}
impl NtexTransportConfig {
  fwd_methods! {
    pub fn new() -> Self => Self::default();
    pub fn workers(mut self, v: usize) -> Self => { self.workers = v; self };
    pub fn pool_limit(mut self, v: usize) -> Self => { self.pool_limit = v; self };
    pub fn pool_idle_timeout(mut self, v: Duration) -> Self => { self.pool_idle_timeout = v; self };
    pub fn pool_max_idle_per_host(mut self, v: usize) -> Self => { self.pool_max_idle_per_host = v; self };
    pub fn pin_ttl(mut self, v: Duration) -> Self => { self.pin_ttl = v; self };
  }
  crate::option_setters!(tls: HttpTlsConfig, dns_cache: SsrfDnsCache);
}

pub struct NtexHttpTransport {
  worker_count: usize,
  workers: OnceLock<Vec<mpsc::UnboundedSender<WorkerCmd>>>,
  handles: Mutex<Vec<JoinHandle<()>>>,
  next_worker: AtomicUsize,
  worker_hasher: RandomState,
  closed: Arc<AtomicBool>,
  dns: SsrfDnsCache,
  pin_ttl: Duration,
  pool_limit: usize,
  pool_idle_timeout: Duration,
  pool_max_idle_per_host: usize,
  #[cfg(feature = "tls")]
  default_tls: Option<Arc<RustlsClientConfig>>,
}
impl Default for NtexHttpTransport {
  fn default() -> Self {
    Self::new()
  }
}
macro_rules! tls_stat {
  ($($m:ident => $f:ident : $t:ty),*) => {
    $(#[cfg(feature = "tls")] pub fn $m(&self) -> $t { $f() } #[cfg(not(feature = "tls"))] pub fn $m(&self) -> $t { 0 })*
  };
}
impl NtexHttpTransport {
  fwd_methods! {
    pub fn thread_count(&self) -> usize => self.workers.get().map_or(0, Vec::len);
    pub fn is_closed(&self) -> bool => self.closed.load(Ordering::Acquire);
    #[doc(hidden)]
    pub fn local_pool_count() -> usize => 0;
  }
  fn from_parts(worker_count: usize, closed: bool, dns: SsrfDnsCache, pin_ttl: Duration, cfg: &NtexTransportConfig, #[cfg(feature = "tls")] default_tls: Option<Arc<RustlsClientConfig>>) -> Self {
    Self {
      worker_count,
      workers: OnceLock::new(),
      handles: Mutex::new(Vec::new()),
      next_worker: AtomicUsize::new(0),
      worker_hasher: RandomState::new(),
      closed: Arc::new(AtomicBool::new(closed)),
      dns,
      pin_ttl,
      pool_limit: cfg.pool_limit,
      pool_idle_timeout: cfg.pool_idle_timeout,
      pool_max_idle_per_host: cfg.pool_max_idle_per_host,
      #[cfg(feature = "tls")]
      default_tls,
    }
  }
  pub fn new() -> Self {
    let d = NtexTransportConfig::default();
    Self::with_config(d.clone()).unwrap_or_else(|_| {
      Self::from_parts(
        0,
        true,
        SsrfDnsCache::new(),
        d.pin_ttl,
        &d,
        #[cfg(feature = "tls")]
        None,
      )
    })
  }
  tls_stat!(tls_cache_len => validated_tls_cache_len: usize, tls_cache_builds => validated_tls_cache_builds: u64, tls_cache_hits => validated_tls_cache_hits: u64);

  pub fn with_config(cfg: NtexTransportConfig) -> Result<Self, HttpError> {
    #[cfg(not(feature = "tls"))]
    ensure!(cfg.tls.is_none(), HttpError::config_error("TLS support is disabled; enable the `tls` feature"));
    #[cfg(feature = "tls")]
    let default_tls = Some(cached_http_rustls_client_config(&cfg.tls.clone().unwrap_or_default())?);
    let (dns, pin_ttl) = match cfg.dns_cache.clone() {
      Some(dns) => (dns.clone(), cfg.pin_ttl.min(dns.ttl())),
      None => (SsrfDnsCache::with_config(DnsCacheConfig { ttl: cfg.pin_ttl, ..DnsCacheConfig::default() }), cfg.pin_ttl),
    };
    Ok(Self::from_parts(
      cfg.workers.max(1),
      false,
      dns,
      pin_ttl,
      &cfg,
      #[cfg(feature = "tls")]
      default_tls,
    ))
  }
  fn ensure_workers(&self) -> Result<&[mpsc::UnboundedSender<WorkerCmd>], String> {
    if let Some(ws) = self.workers.get() {
      return Ok(ws.as_slice());
    }
    let mut handles = self.handles.lock().map_err(|_| "worker lock poisoned".to_owned())?;
    if let Some(ws) = self.workers.get() {
      return Ok(ws.as_slice());
    }
    ensure!(!(self.is_closed() || self.worker_count == 0), "transport closed".to_owned());
    let mut senders = Vec::with_capacity(self.worker_count);
    for i in 0..self.worker_count {
      let (tx, rx) = mpsc::unbounded_channel();
      let (wdns, max_pool, pin_ttl, idle, max_idle) = (self.dns.clone(), self.pool_limit, self.pin_ttl, self.pool_idle_timeout, self.pool_max_idle_per_host);
      let handle = match std::thread::Builder::new().name(format!("cordis-http-{i}")).spawn(move || run_worker(rx, max_pool, wdns, pin_ttl, idle, max_idle)) {
        Ok(h) => h,
        Err(e) => {
          senders.iter().for_each(|s: &mpsc::UnboundedSender<WorkerCmd>| {
            let _ = s.send(WorkerCmd::Shutdown);
          });
          join_handles(std::mem::take(&mut *handles));
          return Err(format!("spawn worker: {e}"));
        }
      };
      handles.push(handle);
      senders.push(tx);
    }
    let _ = self.workers.set(senders);
    Ok(self.workers.get().map_or(&[], Vec::as_slice))
  }
  fwd_methods! {
    fn worker_slot_for(&self, n: usize, url: &Url, init: &FetchInit) -> usize => {
      bail_if!(n <= 1, 0);
      bail_if!(init.proxy.is_none() && url.host_str().is_none(), self.next_worker.fetch_add(1, Ordering::Relaxed) % n);
      let mut h = self.worker_hasher.build_hasher();
      if let Some(p) = &init.proxy { (p.is_https, p.port).hash(&mut h); crate::hash_ascii_lower(&p.host, &mut h); }
      crate::hash_ascii_lower(url.scheme(), &mut h);
      if let Some(host) = url.host_str() { crate::hash_ascii_lower(host, &mut h); }
      url.port_or_known_default().unwrap_or(0).hash(&mut h);
      (h.finish() as usize) % n
    };
    fn initiate_shutdown(&self) -> Vec<JoinHandle<()>> => {
      let mut handles = self.handles.lock().ok();
      if !self.closed.swap(true, Ordering::AcqRel) && let Some(ws) = self.workers.get() { ws.iter().for_each(|tx| { let _ = tx.send(WorkerCmd::Shutdown); }); }
      handles.as_mut().map_or_default(|g| std::mem::take(&mut **g))
    };
  }
}
impl Drop for NtexHttpTransport {
  fwd_methods! {
    fn drop(&mut self) => {
      let hs = self.initiate_shutdown();
      bail_if!(hs.is_empty());
      if let Ok(rt) = tokio::runtime::Handle::try_current() { rt.spawn_blocking(move || join_handles(hs)); } else { join_handles(hs); }
    };
  }
}
impl HttpTransport for NtexHttpTransport {
  fn fetch(&self, url: Url, init: FetchInit) -> FetchFuture {
    let err_fut = |e: HttpError| Box::pin(async move { Err(e) }) as FetchFuture;
    bail_if!(self.is_closed() || self.worker_count == 0, err_fut(net_err(&init.method, url.as_str(), "transport closed")));
    if let Some(sig) = &init.signal
      && sig.is_aborted()
    {
      return err_fut(HttpError::aborted(sig.reason().unwrap_or_else(|| "request aborted".into())));
    }
    #[cfg(feature = "tls")]
    let (tls, tls_digest): (TlsArg, Option<[u8; 32]>) = match init.tls.as_deref() {
      None => match self.default_tls.as_ref() {
        Some(t) => (Arc::clone(t), None),
        None => return err_fut(net_err(&init.method, url.as_str(), "transport closed")),
      },
      Some(cfg) => match cached_http_rustls_client_config_with_digest(cfg) {
        Ok((built, dig)) => (built, Some(dig)),
        Err(e) => return err_fut(e),
      },
    };
    #[cfg(not(feature = "tls"))]
    let (tls, tls_digest): (TlsArg, Option<[u8; 32]>) = {
      bail_if!(url.scheme().eq_ignore_ascii_case("https"), err_fut(HttpError::config_error("HTTPS requests require the `tls` feature")));
      bail_if!(init.proxy.as_ref().is_some_and(|p| p.is_https), err_fut(HttpError::config_error("HTTPS proxies require the `tls` feature")));
      bail_if!(init.tls.is_some(), err_fut(HttpError::config_error("custom TLS configuration requires the `tls` feature")));
      ((), None)
    };
    let workers = match self.ensure_workers() {
      Ok(ws) if !ws.is_empty() => ws,
      Ok(_) => return err_fut(net_err(&init.method, url.as_str(), "worker unavailable")),
      Err(reason) => return err_fut(net_err(&init.method, url.as_str(), reason)),
    };
    let (tx, rx) = oneshot::channel();
    let slot = self.worker_slot_for(workers.len(), &url, &init);
    if let Err(mpsc::error::SendError(WorkerCmd::Fetch { url, init, .. })) = workers[slot].send(WorkerCmd::Fetch { url, init: Box::new(init), tls, tls_digest, reply: tx }) {
      return err_fut(net_err(&init.method, url.as_str(), "worker unavailable"));
    }
    Box::pin(async move { rx.await.unwrap_or_else(|_| Err(net_err("GET", "", "worker dropped reply"))) })
  }
  fwd_methods! {
    fn close(&self) => join_handles(self.initiate_shutdown());
    fn close_async(&self) -> Pin<Box<dyn Future<Output = ()> + Send>> => { let hs = self.initiate_shutdown(); Box::pin(async move { let _ = tokio::task::spawn_blocking(move || join_handles(hs)).await; }) };
  }
}

use crate::AsciiStr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct PoolKeyBase {
  tls: Option<[u8; 32]>,
  no_ka: bool,
  idle_secs: u16,
  max_idle_per_host: usize,
  bp: bool,
  lb: bool,
  has_connect_timeout: bool,
  dns_gen: u64,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum PoolTargetIsolation {
  Shared,
  Isolated(Option<SocketAddr>),
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum PoolKeyTarget<S = String> {
  Direct,
  Proxy { is_https: bool, proxy_https: bool, host: S, port: u16, proxy_addr: Option<SocketAddr>, auth: Option<[u8; 32]> },
}
impl PoolKeyTarget<AsciiStr<'_>> {
  fwd_methods! { fn to_owned(self) -> PoolKeyTarget<String> => match self { Self::Direct => PoolKeyTarget::Direct, Self::Proxy { is_https, proxy_https, host, port, proxy_addr, auth } => PoolKeyTarget::Proxy { is_https, proxy_https, host: host.0.to_ascii_lowercase(), port, proxy_addr, auth } }; }
}
impl PoolKeyTarget<String> {
  fwd_methods! { fn as_ref(&self) -> PoolKeyTarget<AsciiStr<'_>> => match self { Self::Direct => PoolKeyTarget::Direct, Self::Proxy { is_https, proxy_https, host, port, proxy_addr, auth } => PoolKeyTarget::Proxy { is_https: *is_https, proxy_https: *proxy_https, host: AsciiStr(host.as_str()), port: *port, proxy_addr: *proxy_addr, auth: *auth } }; }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct ClientPoolKeyRef<'a> {
  base: PoolKeyBase,
  target: PoolKeyTarget<AsciiStr<'a>>,
  isolation: PoolTargetIsolation,
}
#[derive(Debug, Clone)]
struct ClientPoolKey {
  base: PoolKeyBase,
  target: PoolKeyTarget<String>,
  isolation: PoolTargetIsolation,
}
impl ClientPoolKeyRef<'_> {
  fwd_methods! { fn to_owned(self) -> ClientPoolKey => ClientPoolKey { base: self.base, target: self.target.to_owned(), isolation: self.isolation }; }
}
impl ClientPoolKey {
  fwd_methods! { fn as_ref(&self) -> ClientPoolKeyRef<'_> => ClientPoolKeyRef { base: self.base, target: self.target.as_ref(), isolation: self.isolation }; }
}
crate::impl_key_lookup!(ClientPoolLookup, as_pool_ref, ClientPoolKey, ClientPoolKeyRef<'_>);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct AuthorityKeyRef<'a> {
  pool: ClientPoolKeyRef<'a>,
  is_https: bool,
  host: AsciiStr<'a>,
  port: u16,
}
#[derive(Debug, Clone)]
struct AuthorityKey {
  pool: ClientPoolKey,
  is_https: bool,
  host: String,
  port: u16,
}
impl AuthorityKeyRef<'_> {
  fwd_methods! { fn to_owned(self) -> AuthorityKey => AuthorityKey { pool: self.pool.to_owned(), is_https: self.is_https, host: self.host.0.to_ascii_lowercase(), port: self.port }; }
}
impl AuthorityKey {
  fwd_methods! { fn as_ref(&self) -> AuthorityKeyRef<'_> => AuthorityKeyRef { pool: self.pool.as_ref(), is_https: self.is_https, host: AsciiStr(self.host.as_str()), port: self.port }; }
}
crate::impl_key_lookup!(AuthorityLookup, as_auth_ref, AuthorityKey, AuthorityKeyRef<'_>);

struct AuthorityEntry {
  addr: Option<SocketAddr>,
  expires_at: Instant,
  node: ChainKey,
}

struct AuthorityTargets {
  entries: HashMap<AuthorityKey, AuthorityEntry>,
  chains: [Chain<AuthorityKey>; 2],
  cap: usize,
}
impl AuthorityTargets {
  fwd_methods! {
    fn with_capacity(cap: usize) -> Self => Self { entries: HashMap::new(), chains: [Chain::new(), Chain::new()], cap };
    fn clear(&mut self) => { self.entries.clear(); self.chains = [Chain::new(), Chain::new()]; };
    fn resolve(&mut self, key: AuthorityKeyRef<'_>, addr: Option<SocketAddr>, lifetime: Duration) -> PoolTargetIsolation => {
      let (now, lane) = (Instant::now(), usize::from(key.pool.base.bp));
      if let Some(entry) = self.entries.get_mut(&key as &dyn AuthorityLookup) {
        if entry.addr == addr || entry.expires_at <= now {
          (entry.addr, entry.expires_at) = (addr, now + lifetime);
          self.chains[lane].move_to_back(entry.node);
          return PoolTargetIsolation::Shared;
        }
        return PoolTargetIsolation::Isolated(addr);
      }
      while self.entries.len() >= self.cap {
        let mut evicted = false;
        for chain in &mut self.chains {
          if chain.iter().next().is_some_and(|(_, k)| self.entries.get(k).is_none_or(|e| e.expires_at <= now)) {
            if let Some(k) = chain.pop_front() { self.entries.remove(&k); }
            evicted = true;
            if self.entries.len() < self.cap { break; }
          }
        }
        bail_if!(!evicted, PoolTargetIsolation::Isolated(addr));
      }
      let owned = key.to_owned();
      let node = self.chains[lane].push_back(owned.clone());
      self.entries.insert(owned, AuthorityEntry { addr, expires_at: now + lifetime, node });
      PoolTargetIsolation::Shared
    };
  }
}

#[derive(Clone)]
struct WorkerEnv {
  pool: Rc<RefCell<LruCache<ClientPoolKey, PooledClient>>>,
  authority_targets: Rc<RefCell<AuthorityTargets>>,
  dns: SsrfDnsCache,
  pin_ttl: Duration,
  pool_idle_timeout: Duration,
  pool_max_idle_per_host: usize,
}

fn run_worker(mut rx: mpsc::UnboundedReceiver<WorkerCmd>, max_pool: usize, dns: SsrfDnsCache, pin_ttl: Duration, pool_idle_timeout: Duration, pool_max_idle_per_host: usize) {
  ntex::rt::System::new("cordis-http", ntex::rt::DefaultRuntime).block_on(async move {
    let env = WorkerEnv {
      pool: Rc::new(RefCell::new(LruCache::with_capacity(max_pool.max(1)))),
      authority_targets: Rc::new(RefCell::new(AuthorityTargets::with_capacity(AUTHORITY_TARGET_CAP))),
      dns,
      pin_ttl,
      pool_idle_timeout,
      pool_max_idle_per_host,
    };
    while let Some(cmd) = rx.recv().await {
      match cmd {
        WorkerCmd::Fetch { url, init, tls, tls_digest, reply } => {
          let env = env.clone();
          ntex::rt::spawn(async move { execute_fetch(env, url, *init, tls, tls_digest, reply).await });
        }
        WorkerCmd::Shutdown => {
          env.pool.borrow_mut().drain_all();
          env.authority_targets.borrow_mut().clear();
          break;
        }
      }
    }
  });
}

fwd_methods! {
  fn validate_request_headers(headers: &HttpHeaders) -> Result<(), HttpError> => {
    bail_if!(headers.is_empty(), Ok(()));
    let map = headers.as_ntex();
    ensure!(!map.get_all(&HOST).any(|v| v.is_empty() || v.as_bytes().iter().any(|&b| b <= 0x20 || matches!(b, b'/' | b'?' | b'#' | b'@'))), HttpError::config_error("invalid HTTP header 'host'"));
    let (mut te_count, mut cl_count) = (0usize, 0usize);
    for v in map.get_all(&TRANSFER_ENCODING) {
      let s = v.to_str().map_err(|_| HttpError::config_error("invalid Transfer-Encoding request header"))?;
      ensure!(te_count == 0 && s.trim().eq_ignore_ascii_case("chunked"), HttpError::config_error("unsupported Transfer-Encoding request header"));
      te_count += 1;
    }
    for v in map.get_all(&CONTENT_LENGTH) {
      let s = v.to_str().map_err(|_| HttpError::config_error("invalid Content-Length request header"))?;
      ensure!(cl_count == 0 && !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) && s.parse::<u64>().is_ok(), HttpError::config_error(if cl_count > 0 { "duplicate Content-Length request header" } else { "invalid Content-Length request header" }));
      cl_count += 1;
    }
    ensure!(!(te_count > 0 && cl_count > 0), HttpError::config_error("conflicting Transfer-Encoding and Content-Length request headers"));
    Ok(())
  };
  async fn validate_ssrf_target(dns: &SsrfDnsCache, url: &Url, pinned: Option<Vec<SocketAddr>>, bp: bool, lb: bool) -> Result<Option<Vec<SocketAddr>>, HttpError> => {
    bail_if!(!bp, Ok(pinned));
    let ssrf_err = |m: &str| HttpError::config_error(format!("{SSRF_BLOCKED_PREFIX} {m}"));
    ensure!(matches!(url.scheme(), "http" | "https"), ssrf_err("disallowed target scheme"));
    if let Some(addrs) = pinned {
      ensure!(!addrs.is_empty(), ssrf_err("empty pinned address list"));
      ensure!(!addrs.iter().any(|sa| is_blocked_ip(sa.ip(), lb)), ssrf_err("target resolves to a blocked IP address"));
      return Ok(Some(addrs));
    }
    let host = url.host_str().ok_or_else(|| ssrf_err("missing target host"))?;
    dns.resolve_host_port_with_loopback(host, url.port_or_known_default().unwrap_or(80), lb).await.map(Some).map_err(|e| ssrf_err(&e.sanitized_reason()))
  };
  fn map_client_err(e: &ClientError, init: &FetchInit, url_str: &str, req_to: Option<u64>, connect_to: Option<u64>) -> HttpError => match e {
    ClientError::Timeout => HttpError::timeout(&init.method, url_str, req_to.unwrap_or(0)),
    ClientError::Connect(ntex::client::error::ConnectError::Disconnected(Some(io_e)) | ntex::client::error::ConnectError::Resolver(io_e)) => {
      if io_e.kind() == io::ErrorKind::TimedOut { HttpError::timeout(&init.method, url_str, connect_to.unwrap_or(0)) }
      else if io_e.to_string().starts_with(SSRF_BLOCKED_PREFIX) { HttpError::config_error(io_e.to_string()) }
      else { net_err(&init.method, url_str, io_e.to_string()) }
    }
    other if format!("{other:?}").contains("TimedOut") => HttpError::timeout(&init.method, url_str, connect_to.unwrap_or(0)),
    other => net_err(&init.method, url_str, other.to_string()),
  };
  async fn select_until[T, U](fut: impl Future<Output = T>, cancel: impl Future<Output = U>) -> Option<T> => {
    futures_util::pin_mut!(fut, cancel);
    match future::select(fut, cancel).await { future::Either::Left((v, _)) => Some(v), future::Either::Right(_) => None }
  };
  async fn race_body_cancel[T](fut: impl Future<Output = T>, abort_fut: &mut Option<Pin<Box<dyn Future<Output = String> + Send>>>, body_sleep: &mut Option<Pin<Box<tokio::time::Sleep>>>, bt: Option<u64>, method: &str, url: &str) -> Result<T, HttpError> => {
    futures_util::pin_mut!(fut);
    future::poll_fn(|cx| {
      if let Some(ab) = abort_fut.as_mut() && let std::task::Poll::Ready(reason) = ab.as_mut().poll(cx) { return std::task::Poll::Ready(Err(HttpError::aborted(reason))); }
      if let Some(sl) = body_sleep.as_mut() && sl.as_mut().poll(cx).is_ready() { return std::task::Poll::Ready(Err(HttpError::timeout(method, url, bt.unwrap_or(0)))); }
      fut.as_mut().poll(cx).map(Ok)
    }).await
  };
  async fn run_with_timeout_and_abort[F: Future<Output = T>, T](fut: F, to_spec: Option<(Duration, u64)>, sig: Option<&AbortSignal>, m: &str, u: &str) -> Result<T, HttpError> => {
    let timed = async { match to_spec { Some((dur, ms)) => timeout(dur, fut).await.map_err(|_| HttpError::timeout(m, u, ms)), None => Ok(fut.await) } };
    let Some(s) = sig else { return timed.await };
    let ab = s.aborted_with_reason();
    futures_util::pin_mut!(timed, ab);
    match future::select(timed, ab).await { future::Either::Left((res, _)) => res, future::Either::Right((r, _)) => Err(HttpError::aborted(r)) }
  };
}

fn get_or_build_client(env: &WorkerEnv, init: &FetchInit, key: ClientPoolKeyRef<'_>, tls: &TlsArg) -> PooledClient {
  let mut pool = env.pool.borrow_mut();
  if let Some(pooled) = pool.get(&key as &dyn ClientPoolLookup) {
    return pooled.clone();
  }
  let PoolKeyBase { no_ka, idle_secs, max_idle_per_host, bp, lb, has_connect_timeout, .. } = key.base;
  let lifetime_secs = (bp && !no_ka && !env.pin_ttl.is_zero()).then(|| env.pin_ttl.as_secs().clamp(1, u16::MAX as u64) as u16);
  let deadlines = has_connect_timeout.then(|| Rc::new(RefCell::new(ConnectDeadlines::default())));
  let make_cfg = |tag| client_shared_cfg(tag, no_ka, idle_secs, max_idle_per_host, lifetime_secs);
  let dl_clone = deadlines.as_ref().map(Rc::clone);
  let client = match (key.target, &init.proxy) {
    (PoolKeyTarget::Proxy { is_https: true, proxy_https, proxy_addr, .. }, Some(proxy)) => build_ntex_client(
      ProxyConnectConnector { base: ProxyBase::new(proxy.host.clone(), proxy.port, proxy_addr, bp, proxy_https, tls), auth: proxy.authorization.clone(), sanitized: proxy.sanitized_url.clone() },
      tls,
      make_cfg(if no_ka { "cordis-http-proxy-connect-noka" } else { "cordis-http-proxy-connect" }),
      dl_clone,
    ),
    (PoolKeyTarget::Proxy { is_https: false, proxy_https, proxy_addr, .. }, Some(proxy)) => {
      let inner = HttpProxyConnector(ProxyBase::new(proxy.host.clone(), proxy.port, proxy_addr, bp, proxy_https, tls));
      let cfg = make_cfg(if no_ka { "cordis-http-proxy-http-noka" } else { "cordis-http-proxy-http" });
      if let Some(dl) = dl_clone { Client::builder().connector(TimeoutConnector { inner, deadlines: dl }).build(cfg) } else { Client::builder().connector(inner).build(cfg) }
    }
    _ if bp => build_ntex_client(SsrfDirectConnector { tcp: TcpConnector::new(), lb }, tls, make_cfg(if no_ka { "cordis-http-direct-ssrf-noka" } else { "cordis-http-direct-ssrf" }), dl_clone),
    _ => build_ntex_client(TcpConnector::new(), tls, make_cfg(if no_ka { "cordis-http-direct-noka" } else { "cordis-http-direct" }), dl_clone),
  };
  let pooled = PooledClient { client, deadlines };
  pool.insert(key.to_owned(), pooled.clone());
  pooled
}

async fn execute_fetch(env: WorkerEnv, url: Url, mut init: FetchInit, tls: TlsArg, tls_digest: Option<[u8; 32]>, mut reply: oneshot::Sender<Result<HttpResponse, HttpError>>) {
  let url_str = sanitize_parsed_url(&url);
  let head_fut = async {
    if let Some(sig) = &init.signal
      && sig.is_aborted()
    {
      return Err(HttpError::aborted(sig.reason().unwrap_or_else(|| "request aborted".into())));
    }
    ensure!(
      matches!(url.scheme(), "http" | "https"),
      HttpError::config_error(if init.block_private_ips { format!("{SSRF_BLOCKED_PREFIX} disallowed target scheme") } else { format!("unsupported URL scheme '{}'", url.scheme()) })
    );
    let resolved_pinned = validate_ssrf_target(&env.dns, &url, init.pinned_addrs.take(), init.block_private_ips, init.allow_loopback).await?;
    ensure!(!resolved_pinned.as_ref().is_some_and(Vec::is_empty), net_err(&init.method, &url_str, "no addresses"));
    let resolved_proxy_addr = if init.block_private_ips
      && let Some(proxy) = &init.proxy
    {
      env
        .dns
        .resolve_host_port_with_loopback(&proxy.host, proxy.port, init.allow_loopback)
        .await
        .map_err(|e| HttpError::config_error(format!("{SSRF_BLOCKED_PREFIX} proxy {}", e.sanitized_reason())))?
        .into_iter()
        .next()
    } else {
      None
    };
    validate_request_headers(&init.headers)?;
    let method = Method::from_bytes(init.method.as_bytes()).map_err(|_| HttpError::config_error(format!("invalid HTTP method: {}", init.method)))?;
    let wants_close = init.keep_alive == Some(false) || init.headers.get_all_iter("connection").any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")));
    let is_https = url.scheme().eq_ignore_ascii_case("https");
    let zero_pin_ttl = init.block_private_ips && env.pin_ttl.is_zero();
    let eff_idle_ms = init.pool_idle_timeout.unwrap_or_else(|| duration_to_ms(env.pool_idle_timeout));
    let eff_max_idle = init.pool_max_idle_per_host.unwrap_or(env.pool_max_idle_per_host);
    let disable_idle = eff_idle_ms == 0 || eff_max_idle == 0;
    let no_ka = wants_close || zero_pin_ttl || disable_idle || (init.proxy.is_some() && !is_https && !init.body.is_replayable());
    let idle_secs = if no_ka { 0 } else { eff_idle_ms.div_ceil(1000).clamp(1, u16::MAX as u64) as u16 };
    let max_idle_per_host = if no_ka { 0 } else { eff_max_idle };
    let connect_timeout = init.connect_timeout.filter(|&ms| ms > 0).or_else(|| init.headers_timeout.filter(|&ms| ms > 0));
    let base = PoolKeyBase {
      tls: if init.proxy.is_some() && !is_https && !init.proxy.as_ref().is_some_and(|p| p.is_https) { None } else { tls_digest },
      no_ka,
      idle_secs,
      max_idle_per_host,
      bp: init.block_private_ips,
      lb: init.allow_loopback,
      has_connect_timeout: connect_timeout.is_some(),
      dns_gen: if init.block_private_ips { env.dns.generation() } else { 0 },
    };
    let shared_pool_key = ClientPoolKeyRef {
      base,
      target: match &init.proxy {
        Some(p) => PoolKeyTarget::Proxy { is_https, proxy_https: p.is_https, host: AsciiStr(p.host.as_str()), port: p.port, proxy_addr: resolved_proxy_addr, auth: p.auth_digest() },
        None => PoolKeyTarget::Direct,
      },
      isolation: PoolTargetIsolation::Shared,
    };
    let proxy_auth = init.proxy.as_ref().filter(|_| !is_https && !init.headers.as_ntex().contains_key(&PROXY_AUTHORIZATION)).and_then(|p| p.authorization.as_deref());
    let req_timeout = init.headers_timeout.filter(|&ms| ms > 0);
    let can_retry_stale = matches!(method, Method::GET | Method::HEAD | Method::PUT | Method::DELETE | Method::OPTIONS | Method::TRACE) && init.body.is_replayable() && !wants_close && !is_https;
    let add_close = init.keep_alive == Some(false) && !init.headers.as_ntex().contains_key(&CONNECTION);
    let (target_host, target_port) = (url.host_str().unwrap_or(""), url.port_or_known_default().unwrap_or(if is_https { 443 } else { 80 }));
    let ka_lifetime =
      Duration::from_secs(if init.block_private_ips && !no_ka && !env.pin_ttl.is_zero() { env.pin_ttl.as_secs().clamp(1, u16::MAX as u64).min(u64::from(idle_secs)) } else { u64::from(idle_secs) });

    let send_once = |pooled: &PooledClient, body: RequestBody, addr: Option<SocketAddr>| {
      let mut req = pooled.client.request(method.clone(), url.as_str());
      if zero_pin_ttl || disable_idle {
        req = req.force_close();
      }
      if let Some(a) = addr {
        req = req.address(a);
      }
      init.headers.write_to_ntex(req.headers_mut());
      if let Some(auth) = proxy_auth
        && let Ok(hv) = HeaderValue::from_bytes(auth.as_bytes())
      {
        req.headers_mut().append(PROXY_AUTHORIZATION, hv);
      }
      if add_close {
        req.headers_mut().append(CONNECTION, HeaderValue::from_static("close"));
      }
      let deadline_guard = pooled
        .deadlines
        .as_ref()
        .and_then(|dls| connect_timeout.and_then(|ms| Instant::now().checked_add(Duration::from_millis(ms)).map(|dl| (dls, dl, ms))))
        .map(|(dls, dl, ms)| ConnectDeadlines::register(dls, req.get_uri().as_str(), addr, (dl, ms)));
      async move {
        let _deadline_guard = deadline_guard;
        match body {
          RequestBody::Empty => req.send().await,
          RequestBody::Bytes { data, .. } => req.send_body(bytes_to_native(data)).await,
          RequestBody::NativeBytes { data, .. } => req.send_body(data).await,
          RequestBody::Stream { .. } => {
            let s = body.take_stream().ok_or(ClientError::Timeout)?;
            req.send_stream(s.map(|r| r.map(bytes_to_native).map_err(|e| io::Error::other(e.to_string())))).await
          }
          RequestBody::NativeStream { .. } => {
            let s = body.take_native_stream().ok_or(ClientError::Timeout)?;
            req.send_stream(s.map(|r| r.map_err(|e| io::Error::other(e.to_string())))).await
          }
        }
      }
    };

    let addr_count = resolved_pinned.as_ref().map_or(1, Vec::len);
    let headers_dl = req_timeout.and_then(|ms| Instant::now().checked_add(Duration::from_millis(ms)));
    let remaining_to = || -> Result<Option<(Duration, u64)>, HttpError> {
      match (headers_dl, req_timeout) {
        (Some(dl), Some(ms)) => dl.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()).map(|rem| Some((rem, ms))).ok_or_else(|| HttpError::timeout(&init.method, &url_str, ms)),
        _ => Ok(None),
      }
    };
    let (mut last_res, mut winning_addr) = (None, None);
    for idx in 0..addr_count {
      let attempt_to = remaining_to()?;
      let addr = resolved_pinned.as_ref().map(|v| v[idx]);
      winning_addr = addr;
      let isolation = if no_ka {
        PoolTargetIsolation::Shared
      } else {
        env.authority_targets.borrow_mut().resolve(AuthorityKeyRef { pool: shared_pool_key, is_https, host: AsciiStr(target_host), port: target_port }, addr, ka_lifetime)
      };
      let client = get_or_build_client(&env, &init, ClientPoolKeyRef { isolation, ..shared_pool_key }, &tls);
      let is_last = idx + 1 == addr_count;
      let attempt_body = if !is_last || can_retry_stale { init.body.try_clone_replayable().unwrap_or_else(|| std::mem::take(&mut init.body)) } else { std::mem::take(&mut init.body) };
      let res = match run_with_timeout_and_abort(send_once(&client, attempt_body, addr), attempt_to, init.signal.as_ref(), &init.method, &url_str).await {
        Ok(Err(e)) if can_retry_stale && is_stale_disconnect(&e) => {
          let retry_body = init.body.try_clone_replayable().unwrap_or_else(|| std::mem::take(&mut init.body));
          run_with_timeout_and_abort(send_once(&client, retry_body, addr), remaining_to()?, init.signal.as_ref(), &init.method, &url_str).await
        }
        other => other,
      };
      let try_next = !is_last && init.body.is_replayable() && matches!(&res, Ok(Err(e)) if matches!(&**e, ClientError::Connect(_)));
      last_res = Some(res);
      if !try_next {
        break;
      }
    }
    let mut resp = last_res.ok_or_else(|| net_err(&init.method, &url_str, "no target addresses attempted"))??.map_err(|e| map_client_err(&e, &init, &url_str, req_timeout, connect_timeout))?;
    ensure!(
      !resp.headers().get_all(&TRANSFER_ENCODING).any(|v| !v.to_str().is_ok_and(|s| s.trim().eq_ignore_ascii_case("chunked"))),
      net_err(&init.method, &url_str, "unsupported Transfer-Encoding header")
    );
    let http_version = map_http_version(resp.version());
    let remote_addr =
      winning_addr.or(resolved_proxy_addr).or_else(|| init.proxy.as_ref().and_then(|p| p.host.parse::<std::net::IpAddr>().ok().map(|ip| SocketAddr::new(ip, p.port)))).or_else(|| match url.host() {
        Some(url::Host::Ipv4(ip)) => Some(SocketAddr::new(std::net::IpAddr::V4(ip), target_port)),
        Some(url::Host::Ipv6(ip)) => Some(SocketAddr::new(std::net::IpAddr::V6(ip), target_port)),
        _ => None,
      });
    let (status, status_text) = (resp.status().as_u16(), resp.status().canonical_reason().unwrap_or("").to_owned());
    let resp_headers = HttpHeaders::from_ntex_owned(std::mem::take(resp.headers_mut()));
    let is_upgrade = status == 101 || resp_headers.as_ntex().get_all(&CONNECTION).any(|v| v.to_str().is_ok_and(|s| s.split(',').any(|t| t.trim().eq_ignore_ascii_case("upgrade"))));
    let decl_len = resp_headers.get_ntex_first(&CONTENT_LENGTH).and_then(|v| v.trim().parse::<u64>().ok());
    let is_empty = method == Method::HEAD || matches!(status, 204 | 304) || (decl_len == Some(0) && !resp_headers.contains_ntex(&TRANSFER_ENCODING));
    Ok((resp, status, status_text, resp_headers, decl_len, is_empty, is_upgrade, http_version, remote_addr))
  };
  let Some(head_res) = select_until(head_fut, reply.closed()).await else { return };
  let (mut resp, status, status_text, resp_headers, decl_len, is_empty, is_upgrade, http_version, remote_addr) = match head_res {
    Ok(v) => v,
    Err(e) => return drop(reply.send(Err(e))),
  };
  let finish_resp = |mut out: HttpResponse, u: String| {
    out = out.with_url(u).with_headers(resp_headers);
    if let Some(v) = http_version {
      out = out.with_version(v);
    }
    if let Some(addr) = remote_addr {
      out = out.with_remote_addr(addr);
    }
    out.body.set_declared_content_length(decl_len);
    out
  };
  bail_if!(is_empty, drop(reply.send(Ok(finish_resp(HttpResponse::empty(status, status_text), url_str)))));
  let inline_cap = init.max_body_bytes.map_or(INLINE_BODY_LIMIT, |m| m.min(INLINE_BODY_LIMIT));
  let (mut chunks, mut buffered_len, mut eof, mut immediate_err) = (Vec::<NtexBytes>::new(), 0usize, false, None);
  while let Some(next) = resp.next().now_or_never() {
    match next {
      None => {
        eof = true;
        break;
      }
      Some(Ok(c)) if !c.is_empty() => {
        buffered_len = buffered_len.saturating_add(c.len());
        chunks.push(c);
        if is_upgrade && decl_len.is_some_and(|n| buffered_len as u64 >= n) {
          eof = true;
          break;
        }
        if buffered_len > inline_cap {
          break;
        }
      }
      Some(Ok(_)) => {}
      Some(Err(e)) => {
        immediate_err = Some(net_err(&init.method, &url_str, e.to_string()));
        break;
      }
    }
  }
  if eof && immediate_err.is_none() {
    let out = match chunks.len() {
      0 => HttpResponse::empty(status, status_text),
      1 => HttpResponse::new(status, status_text, native_to_bytes(chunks.pop().unwrap_or_default())),
      _ => {
        let mut flat = bytes::BytesMut::with_capacity(buffered_len);
        chunks.into_iter().for_each(|c| flat.extend_from_slice(&c));
        HttpResponse::new(status, status_text, flat.freeze())
      }
    };
    return drop(reply.send(Ok(finish_resp(out, url_str))));
  }
  let buf_stream = |cs: Vec<NtexBytes>| stream::iter(cs.into_iter().map(|b| Ok(native_to_bytes(b))));
  if let Some(err) = immediate_err {
    return drop(reply.send(Ok(finish_resp(HttpResponse::streaming(status, status_text, buf_stream(chunks).chain(stream::once(async move { Err(err) }))), url_str))));
  }
  let (tx, rx) = mpsc::channel::<Result<NtexBytes, HttpError>>(16);
  let terminal_err: Arc<Mutex<Option<HttpError>>> = Arc::new(Mutex::new(None));
  let rx_stream = stream::unfold((rx, Some(Arc::clone(&terminal_err))), |(mut rx, err_slot)| async move {
    match rx.recv().await {
      Some(item) => Some((item.map(native_to_bytes), (rx, err_slot))),
      None => err_slot.and_then(|s| s.lock().ok().and_then(|mut g| g.take())).map(|e| (Err(e), (rx, None))),
    }
  });
  let out = if chunks.is_empty() { HttpResponse::streaming(status, status_text, rx_stream) } else { HttpResponse::streaming(status, status_text, buf_stream(chunks).chain(rx_stream)) };
  bail_if!(reply.send(Ok(finish_resp(out, url_str.clone()))).is_err());
  let bt = init.body_timeout.filter(|&ms| ms > 0);
  let mut body_sleep = bt.map(|ms| Box::pin(tokio::time::sleep(Duration::from_millis(ms))));
  let mut abort_fut: Option<Pin<Box<dyn Future<Output = String> + Send>>> = init.signal.as_ref().map(|s| {
    let s = s.clone();
    Box::pin(async move { s.aborted_with_reason().await }) as Pin<Box<dyn Future<Output = String> + Send>>
  });
  let mut sent_len = buffered_len as u64;
  loop {
    let permit = match race_body_cancel(tx.reserve(), &mut abort_fut, &mut body_sleep, bt, &init.method, &url_str).await {
      Ok(Ok(p)) => p,
      Ok(Err(_)) => break,
      Err(err) => {
        if let Err(mpsc::error::TrySendError::Full(Err(e))) = tx.try_send(Err(err))
          && let Ok(mut g) = terminal_err.lock()
        {
          *g = Some(e);
        }
        break;
      }
    };
    match race_body_cancel(select_until(resp.next(), tx.closed()), &mut abort_fut, &mut body_sleep, bt, &init.method, &url_str).await {
      Ok(None | Some(None)) => break,
      Ok(Some(Some(Ok(b)))) if !b.is_empty() => {
        sent_len = sent_len.saturating_add(b.len() as u64);
        permit.send(Ok(b));
        if is_upgrade && decl_len.is_some_and(|n| sent_len >= n) {
          break;
        }
      }
      Ok(Some(Some(Ok(_)))) => {}
      Ok(Some(Some(Err(e)))) => return permit.send(Err(net_err(&init.method, &url_str, e.to_string()))),
      Err(e) => return permit.send(Err(e)),
    }
  }
}
