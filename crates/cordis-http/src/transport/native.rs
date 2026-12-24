use std::cell::RefCell;
use std::collections::hash_map::DefaultHasher;
use std::future::Future;
use std::hash::{Hash, Hasher};
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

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
use crate::body::{HttpResponse, RequestBody, bytes_to_native, native_to_bytes};
use crate::error::{HttpError, abort_reason_to_error};
use crate::headers::HttpHeaders;
use crate::security::{DEFAULT_DNS_CACHE_TTL_MS, DnsCacheConfig, HttpTlsConfig, SSRF_BLOCKED_PREFIX, SsrfDnsCache, is_blocked_ip};
#[cfg(feature = "tls")]
use crate::security::{cached_http_rustls_client_config, cached_http_rustls_client_config_with_digest, validated_tls_cache_builds, validated_tls_cache_hits, validated_tls_cache_len};
use crate::settings::RedirectMode;
use crate::url::{check_redirect_scheme, sanitize_parsed_url};

const H1_KEEP_ALIVE_SECS: u64 = 60;
const INLINE_BODY_LIMIT: usize = 64 * 1024;

fn net_err(m: &str, u: &str, r: impl Into<String>) -> HttpError {
  HttpError::network(m, u, r, None)
}

fn join_handles(hs: Vec<JoinHandle<()>>) {
  for h in hs {
    let _ = h.join();
  }
}

fn hash_ascii_lower(s: &str, h: &mut impl Hasher) {
  for b in s.bytes() {
    b.to_ascii_lowercase().hash(h);
  }
}

#[derive(Clone)]
struct TimeoutConnector<S> {
  inner: S,
  timeout_ms: Option<u64>,
}
impl<S> Service<SharedCfg, Connect<ntex::url::Url>> for TimeoutConnector<S>
where
  S: Service<SharedCfg, Connect<ntex::url::Url>, Error = NtexError<ConnectError>>,
{
  type Res = S::Res;
  type Error = NtexError<ConnectError>;

  async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
    let fut = ctx.call(&self.inner, req);
    match self.timeout_ms {
      Some(ms) if ms > 0 => timeout(Duration::from_millis(ms), fut).await.map_err(|_| conn_err(io::ErrorKind::TimedOut, format!("connect timeout after {ms}ms")))?,
      _ => fut.await,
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
      if is_blocked_ip(addr.ip(), self.lb) {
        return Err(conn_err(io::ErrorKind::PermissionDenied, format!("{SSRF_BLOCKED_PREFIX} target resolves to a blocked IP address")));
      }
    }
    if !saw_addr {
      return Err(conn_err(io::ErrorKind::PermissionDenied, format!("{SSRF_BLOCKED_PREFIX} missing pinned address for SSRF direct request")));
    }
    ctx.call(&self.tcp, req).await
  }
}

fn client_shared_cfg(tag: &'static str, no_ka: bool, lifetime_secs: Option<u16>) -> SharedCfg {
  let mut cfg = ClientConfig::new().set_response_timeout(Millis::ZERO);
  if no_ka {
    cfg = cfg.set_h1_keepalive(Seconds::ZERO);
  } else if let Some(lt) = lifetime_secs {
    cfg = cfg.set_h1_keepalive(Seconds((H1_KEEP_ALIVE_SECS as u16).min(lt))).set_h1_lifetime(Seconds(lt)).set_h2_lifetime(Seconds(lt));
  } else {
    cfg = cfg.set_h1_keepalive(Seconds(H1_KEEP_ALIVE_SECS as u16));
  }
  SharedCfg::new(tag).add(cfg).add(IoConfig::new().set_connect_timeout(Millis::ZERO)).build()
}

fn build_ntex_client<F: Filter, C: Service<SharedCfg, Connect<ntex::url::Url>, Res = Io<F>, Error = NtexError<ConnectError>> + Clone + 'static>(
  conn: C, tls: &TlsArg, tag: &'static str, no_ka: bool, lifetime_secs: Option<u16>, timeout_ms: Option<u64>,
) -> Client {
  let b = Client::builder().connector(TimeoutConnector { inner: conn.clone(), timeout_ms });
  #[cfg(feature = "tls")]
  let b = b.tls_connector(TimeoutConnector { inner: TlsConnector::from(Arc::clone(tls)).connector(conn), timeout_ms });
  #[cfg(not(feature = "tls"))]
  let _ = tls;
  b.build(client_shared_cfg(tag, no_ka, lifetime_secs))
}

enum WorkerCmd {
  Fetch { url: Url, init: Box<FetchInit>, tls: TlsArg, tls_digest: Option<[u8; 32]>, reply: oneshot::Sender<Result<HttpResponse, HttpError>> },
  Shutdown,
}

#[derive(Clone)]
pub struct NtexTransportConfig {
  pub workers: usize,
  pub pool_limit: usize,
  pub tls: Option<HttpTlsConfig>,
  pub dns_cache: Option<SsrfDnsCache>,
  pub pin_ttl: Duration,
}
impl Default for NtexTransportConfig {
  fn default() -> Self {
    Self { workers: 2, pool_limit: 64, tls: None, dns_cache: None, pin_ttl: Duration::from_millis(DEFAULT_DNS_CACHE_TTL_MS) }
  }
}
macro_rules! ntex_cfg_setters {
  (val: [$($vf:ident: $vt:ty),*]; opt: [$($of:ident: $ot:ty),*]) => {
    $(pub fn $vf(mut self, v: $vt) -> Self { self.$vf = v; self })*
    $(pub fn $of(mut self, v: $ot) -> Self { self.$of = Some(v); self })*
  };
}
impl NtexTransportConfig {
  pub fn new() -> Self {
    Self::default()
  }
  ntex_cfg_setters!(val: [workers: usize, pool_limit: usize, pin_ttl: Duration]; opt: [tls: HttpTlsConfig, dns_cache: SsrfDnsCache]);
}

type ClientPool = Rc<RefCell<LruCache<ClientPoolKey, Client>>>;
static NEXT_TRANSPORT_ID: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
const LOCAL_CLIENT_POOLS_CAP: usize = 16;

thread_local! {
  static LOCAL_CLIENT_POOLS: RefCell<Vec<(u64, ClientPool, Arc<AtomicBool>)>> = RefCell::new(Vec::with_capacity(LOCAL_CLIENT_POOLS_CAP));
}

fn drain_pool(pool: ClientPool) {
  if let Ok(mut g) = pool.try_borrow_mut() {
    g.drain_all();
  }
}

fn retain_live(list: &mut Vec<(u64, ClientPool, Arc<AtomicBool>)>, drop_id: Option<u64>) {
  let mut i = 0;
  while i < list.len() {
    if drop_id == Some(list[i].0) || list[i].2.load(Ordering::Acquire) {
      drain_pool(list.remove(i).1);
    } else {
      i += 1;
    }
  }
}

fn evict_local_pool(id: u64) {
  let _ = LOCAL_CLIENT_POOLS.try_with(|cell| {
    if let Ok(mut list) = cell.try_borrow_mut() {
      retain_live(&mut list, Some(id));
    }
  });
}

fn local_worker_env(id: u64, max_pool: usize, closed: &Arc<AtomicBool>, dns: SsrfDnsCache, pin_ttl: Duration) -> WorkerEnv {
  let pool = LOCAL_CLIENT_POOLS.with(|cell| {
    let mut list = cell.borrow_mut();
    retain_live(&mut list, None);
    if let Some(pos) = list.iter().position(|(eid, _, _)| *eid == id) {
      let entry = list.remove(pos);
      let p = Rc::clone(&entry.1);
      list.push(entry);
      return p;
    }
    if list.len() >= LOCAL_CLIENT_POOLS_CAP {
      drain_pool(list.remove(0).1);
    }
    let p = Rc::new(RefCell::new(LruCache::with_capacity(max_pool.max(1))));
    list.push((id, Rc::clone(&p), Arc::clone(closed)));
    p
  });
  WorkerEnv { pool, dns, pin_ttl }
}

pub struct NtexHttpTransport {
  id: u64,
  worker_count: usize,
  workers: OnceLock<Vec<mpsc::UnboundedSender<WorkerCmd>>>,
  handles: Mutex<Vec<JoinHandle<()>>>,
  next_worker: AtomicUsize,
  closed: Arc<AtomicBool>,
  dns: SsrfDnsCache,
  pin_ttl: Duration,
  pool_limit: usize,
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
    $(
      #[cfg(feature = "tls")]
      pub fn $m(&self) -> $t { $f() }
      #[cfg(not(feature = "tls"))]
      pub fn $m(&self) -> $t { 0 }
    )*
  };
}
impl NtexHttpTransport {
  pub fn new() -> Self {
    Self::with_config(NtexTransportConfig::default()).unwrap_or_else(|_| Self {
      id: NEXT_TRANSPORT_ID.fetch_add(1, Ordering::Relaxed),
      worker_count: 0,
      workers: OnceLock::new(),
      handles: Mutex::new(Vec::new()),
      next_worker: AtomicUsize::new(0),
      closed: Arc::new(AtomicBool::new(true)),
      dns: SsrfDnsCache::new(),
      pin_ttl: Duration::from_millis(DEFAULT_DNS_CACHE_TTL_MS),
      pool_limit: 64,
      #[cfg(feature = "tls")]
      default_tls: None,
    })
  }
  pub fn thread_count(&self) -> usize {
    self.workers.get().map_or(0, Vec::len)
  }
  pub fn is_closed(&self) -> bool {
    self.closed.load(Ordering::Acquire)
  }
  #[doc(hidden)]
  pub fn local_pool_count() -> usize {
    LOCAL_CLIENT_POOLS.try_with(|cell| cell.borrow().len()).unwrap_or(0)
  }
  fn next_worker_slot(&self, n: usize) -> usize {
    if n == 0 { 0 } else { self.next_worker.fetch_add(1, Ordering::Relaxed) % n }
  }
  tls_stat!(tls_cache_len => validated_tls_cache_len: usize, tls_cache_builds => validated_tls_cache_builds: u64, tls_cache_hits => validated_tls_cache_hits: u64);

  pub fn with_config(cfg: NtexTransportConfig) -> Result<Self, HttpError> {
    #[cfg(not(feature = "tls"))]
    if cfg.tls.is_some() {
      return Err(HttpError::config_error("TLS support is disabled; enable the `tls` feature"));
    }
    #[cfg(feature = "tls")]
    let default_tls = Some(cached_http_rustls_client_config(&cfg.tls.unwrap_or_default())?);
    let (dns, pin_ttl) = match cfg.dns_cache {
      Some(dns) => {
        let effective_pin_ttl = cfg.pin_ttl.min(dns.ttl());
        (dns, effective_pin_ttl)
      }
      None => {
        let dns = SsrfDnsCache::with_config(DnsCacheConfig { ttl: cfg.pin_ttl, ..DnsCacheConfig::default() });
        (dns, cfg.pin_ttl)
      }
    };
    Ok(Self {
      id: NEXT_TRANSPORT_ID.fetch_add(1, Ordering::Relaxed),
      worker_count: cfg.workers.max(1),
      workers: OnceLock::new(),
      handles: Mutex::new(Vec::new()),
      next_worker: AtomicUsize::new(0),
      closed: Arc::new(AtomicBool::new(false)),
      dns,
      pin_ttl,
      pool_limit: cfg.pool_limit,
      #[cfg(feature = "tls")]
      default_tls,
    })
  }
  fn ensure_workers(&self) -> Result<&[mpsc::UnboundedSender<WorkerCmd>], String> {
    if let Some(ws) = self.workers.get() {
      return Ok(ws.as_slice());
    }
    let mut handles = self.handles.lock().map_err(|_| "worker lock poisoned".to_owned())?;
    if let Some(ws) = self.workers.get() {
      return Ok(ws.as_slice());
    }
    if self.is_closed() || self.worker_count == 0 {
      return Err("transport closed".to_owned());
    }
    let mut senders: Vec<mpsc::UnboundedSender<WorkerCmd>> = Vec::with_capacity(self.worker_count);
    for i in 0..self.worker_count {
      let (tx, rx) = mpsc::unbounded_channel();
      let (wdns, max_pool, pin_ttl) = (self.dns.clone(), self.pool_limit, self.pin_ttl);
      let handle = match std::thread::Builder::new().name(format!("cordis-http-{i}")).spawn(move || run_worker(rx, max_pool, wdns, pin_ttl)) {
        Ok(h) => h,
        Err(e) => {
          for s in &senders {
            let _ = s.send(WorkerCmd::Shutdown);
          }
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
  fn worker_slot_for(&self, n: usize, url: &Url, init: &FetchInit) -> usize {
    if n <= 1 {
      return 0;
    }
    if init.proxy.is_none() && url.host_str().is_none() {
      return self.next_worker_slot(n);
    }
    let mut h = DefaultHasher::new();
    if let Some(p) = &init.proxy {
      p.is_https.hash(&mut h);
      hash_ascii_lower(&p.host, &mut h);
      p.port.hash(&mut h);
    }
    hash_ascii_lower(url.scheme(), &mut h);
    if let Some(host) = url.host_str() {
      hash_ascii_lower(host, &mut h);
    }
    url.port_or_known_default().unwrap_or(0).hash(&mut h);
    (h.finish() as usize) % n
  }
  fn initiate_shutdown(&self) -> Vec<JoinHandle<()>> {
    let mut handles = self.handles.lock().ok();
    if !self.closed.swap(true, Ordering::AcqRel)
      && let Some(ws) = self.workers.get()
    {
      for tx in ws {
        let _ = tx.send(WorkerCmd::Shutdown);
      }
    }
    evict_local_pool(self.id);
    handles.as_mut().map_or_default(|g| std::mem::take(&mut **g))
  }
}
impl Drop for NtexHttpTransport {
  fn drop(&mut self) {
    let hs = self.initiate_shutdown();
    if hs.is_empty() {
      return;
    }
    if let Ok(rt) = tokio::runtime::Handle::try_current() {
      rt.spawn_blocking(move || join_handles(hs));
    } else {
      join_handles(hs);
    }
  }
}
impl HttpTransport for NtexHttpTransport {
  fn fetch(&self, url: Url, init: FetchInit) -> FetchFuture {
    if self.is_closed() || self.worker_count == 0 {
      return Box::pin(async move { Err(net_err(&init.method, url.as_str(), "transport closed")) });
    }
    if let Some(sig) = &init.signal
      && sig.is_aborted()
    {
      let err = abort_reason_to_error(sig.reason().unwrap_or_else(|| "request aborted".into()), &init.method, url.as_str());
      return Box::pin(async move { Err(err) });
    }
    #[cfg(feature = "tls")]
    let (tls, tls_digest): (TlsArg, Option<[u8; 32]>) = match init.tls.as_deref() {
      None => match self.default_tls.as_ref() {
        Some(t) => (Arc::clone(t), None),
        None => return Box::pin(async move { Err(net_err(&init.method, url.as_str(), "transport closed")) }),
      },
      Some(cfg) => match cached_http_rustls_client_config_with_digest(cfg) {
        Ok((built, dig)) => (built, Some(dig)),
        Err(e) => return Box::pin(async move { Err(e) }),
      },
    };
    #[cfg(not(feature = "tls"))]
    let (tls, tls_digest): (TlsArg, Option<[u8; 32]>) = {
      if url.scheme().eq_ignore_ascii_case("https") {
        return Box::pin(async move { Err(HttpError::config_error("HTTPS requests require the `tls` feature")) });
      }
      if init.proxy.as_ref().is_some_and(|p| p.is_https) {
        return Box::pin(async move { Err(HttpError::config_error("HTTPS proxies require the `tls` feature")) });
      }
      if init.tls.is_some() {
        return Box::pin(async move { Err(HttpError::config_error("custom TLS configuration requires the `tls` feature")) });
      }
      ((), None)
    };
    let (tx, rx) = oneshot::channel();
    if ntex::rt::System::try_current().is_some() {
      let env = local_worker_env(self.id, self.pool_limit, &self.closed, self.dns.clone(), self.pin_ttl);
      ntex::rt::spawn(async move { execute_fetch(env, url, init, tls, tls_digest, tx).await });
    } else {
      let workers = match self.ensure_workers() {
        Ok(ws) if !ws.is_empty() => ws,
        Ok(_) => return Box::pin(async move { Err(net_err(&init.method, url.as_str(), "worker unavailable")) }),
        Err(reason) => return Box::pin(async move { Err(net_err(&init.method, url.as_str(), reason)) }),
      };
      let slot = self.worker_slot_for(workers.len(), &url, &init);
      if let Err(mpsc::error::SendError(WorkerCmd::Fetch { url, init, .. })) = workers[slot].send(WorkerCmd::Fetch { url, init: Box::new(init), tls, tls_digest, reply: tx }) {
        return Box::pin(async move { Err(net_err(&init.method, url.as_str(), "worker unavailable")) });
      }
    }
    Box::pin(async move { rx.await.unwrap_or_else(|_| Err(net_err("GET", "", "worker dropped reply"))) })
  }
  fn close(&self) {
    join_handles(self.initiate_shutdown());
  }
  fn close_async(&self) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    let hs = self.initiate_shutdown();
    Box::pin(async move {
      let _ = tokio::task::spawn_blocking(move || join_handles(hs)).await;
    })
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct PoolKeyBase {
  tls: Option<[u8; 32]>,
  no_ka: bool,
  connect_to: Option<u64>,
  bp: bool,
  lb: bool,
  dns_gen: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum PoolKeyTarget {
  Direct { target_addr: Option<SocketAddr> },
  Proxy { is_https: bool, proxy_https: bool, host: String, port: u16, proxy_addr: Option<SocketAddr>, target_addr: Option<SocketAddr>, auth: Option<[u8; 32]> },
}
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ClientPoolKey {
  base: PoolKeyBase,
  target: PoolKeyTarget,
}

#[derive(Clone)]
struct WorkerEnv {
  pool: Rc<RefCell<LruCache<ClientPoolKey, Client>>>,
  dns: SsrfDnsCache,
  pin_ttl: Duration,
}

fn run_worker(mut rx: mpsc::UnboundedReceiver<WorkerCmd>, max_pool: usize, dns: SsrfDnsCache, pin_ttl: Duration) {
  ntex::rt::System::new("cordis-http", ntex::rt::DefaultRuntime).block_on(async move {
    let env = WorkerEnv { pool: Rc::new(RefCell::new(LruCache::with_capacity(max_pool.max(1)))), dns, pin_ttl };
    while let Some(cmd) = rx.recv().await {
      match cmd {
        WorkerCmd::Fetch { url, init, tls, tls_digest, reply } => {
          let env = env.clone();
          ntex::rt::spawn(async move { execute_fetch(env, url, *init, tls, tls_digest, reply).await });
        }
        WorkerCmd::Shutdown => {
          env.pool.borrow_mut().drain_all();
          break;
        }
      }
    }
  });
}

fn validate_request_headers(headers: &HttpHeaders) -> Result<(), HttpError> {
  let map = headers.as_ntex();
  if map.get_all(&HOST).any(|v| v.is_empty() || v.as_bytes().iter().any(|&b| b <= 0x20 || b"/?#@".contains(&b))) {
    return Err(HttpError::config_error("invalid HTTP header 'host'"));
  }
  let (mut te_count, mut cl_count) = (0usize, 0usize);
  for v in map.get_all(&TRANSFER_ENCODING) {
    let s = v.to_str().map_err(|_| HttpError::config_error("invalid Transfer-Encoding request header"))?;
    let toks: Vec<&str> = s.split(',').map(str::trim).collect();
    if te_count > 0 || toks != ["chunked"] && !toks.iter().all(|t| t.eq_ignore_ascii_case("chunked")) || toks.len() != 1 {
      return Err(HttpError::config_error("unsupported Transfer-Encoding request header"));
    }
    te_count += 1;
  }
  for v in map.get_all(&CONTENT_LENGTH) {
    if cl_count > 0 {
      return Err(HttpError::config_error("duplicate Content-Length request header"));
    }
    let s = v.to_str().map_err(|_| HttpError::config_error("invalid Content-Length request header"))?;
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || s.parse::<u64>().is_err() {
      return Err(HttpError::config_error("invalid Content-Length request header"));
    }
    cl_count += 1;
  }
  if te_count > 0 && cl_count > 0 {
    return Err(HttpError::config_error("conflicting Transfer-Encoding and Content-Length request headers"));
  }
  Ok(())
}

async fn validate_ssrf_target(dns: &SsrfDnsCache, url: &Url, pinned: Option<Vec<SocketAddr>>, bp: bool, lb: bool) -> Result<Option<Vec<SocketAddr>>, HttpError> {
  let ssrf_err = |m: &str| HttpError::config_error(format!("{SSRF_BLOCKED_PREFIX} {m}"));
  if !bp {
    return Ok(pinned);
  }
  if !matches!(url.scheme(), "http" | "https") {
    return Err(ssrf_err("disallowed target scheme"));
  }
  if let Some(addrs) = pinned {
    if addrs.is_empty() {
      return Err(ssrf_err("empty pinned address list"));
    }
    if addrs.iter().any(|sa| is_blocked_ip(sa.ip(), lb)) {
      return Err(ssrf_err("target resolves to a blocked IP address"));
    }
    return Ok(Some(addrs));
  }
  let host = url.host_str().ok_or_else(|| ssrf_err("missing target host"))?;
  dns.resolve_host_port_with_loopback(host, url.port_or_known_default().unwrap_or(80), lb).await.map(Some).map_err(|e| ssrf_err(&e.sanitized_reason()))
}

fn map_client_err(e: &ClientError, init: &FetchInit, url_str: &str, req_to: Option<u64>, connect_to: Option<u64>) -> HttpError {
  match e {
    ClientError::Timeout => HttpError::timeout(&init.method, url_str, req_to.unwrap_or(0)),
    ClientError::Connect(ntex::client::error::ConnectError::Disconnected(Some(io_e)) | ntex::client::error::ConnectError::Resolver(io_e)) => {
      if io_e.kind() == io::ErrorKind::TimedOut {
        HttpError::timeout(&init.method, url_str, connect_to.unwrap_or(0))
      } else if io_e.to_string().starts_with(SSRF_BLOCKED_PREFIX) {
        HttpError::config_error(io_e.to_string())
      } else {
        net_err(&init.method, url_str, io_e.to_string())
      }
    }
    other if format!("{other:?}").contains("TimedOut") => HttpError::timeout(&init.method, url_str, connect_to.unwrap_or(0)),
    other => net_err(&init.method, url_str, other.to_string()),
  }
}

fn is_stale_disconnect(e: &ClientError) -> bool {
  match e {
    ClientError::Connect(ntex::client::error::ConnectError::Disconnected(None)) => true,
    ClientError::Connect(ntex::client::error::ConnectError::Disconnected(Some(io_e))) | ClientError::Send(io_e) => {
      matches!(io_e.kind(), io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionAborted)
    }
    _ => false,
  }
}

fn get_or_build_client(env: &WorkerEnv, init: &FetchInit, key: &ClientPoolKey, tls: &TlsArg) -> Client {
  let mut pool = env.pool.borrow_mut();
  if let Some(client) = pool.get(key) {
    return client.clone();
  }
  let PoolKeyBase { no_ka, connect_to, bp, lb, .. } = key.base;
  let lifetime_secs = (bp && !no_ka && !env.pin_ttl.is_zero()).then(|| env.pin_ttl.as_secs().clamp(1, u16::MAX as u64) as u16);
  let client = match (&key.target, &init.proxy) {
    (PoolKeyTarget::Proxy { is_https: true, proxy_https, proxy_addr, .. }, Some(proxy)) => build_ntex_client(
      ProxyConnectConnector { base: ProxyBase::new(proxy.host.clone(), proxy.port, *proxy_addr, bp, *proxy_https, tls), auth: proxy.authorization.clone(), sanitized: proxy.sanitized_url.clone() },
      tls,
      if no_ka { "cordis-http-proxy-connect-noka" } else { "cordis-http-proxy-connect" },
      no_ka,
      lifetime_secs,
      connect_to,
    ),
    (PoolKeyTarget::Proxy { is_https: false, proxy_https, proxy_addr, .. }, Some(proxy)) => Client::builder()
      .connector(TimeoutConnector { inner: HttpProxyConnector(ProxyBase::new(proxy.host.clone(), proxy.port, *proxy_addr, bp, *proxy_https, tls)), timeout_ms: connect_to })
      .build(client_shared_cfg(if no_ka { "cordis-http-proxy-http-noka" } else { "cordis-http-proxy-http" }, no_ka, lifetime_secs)),
    _ if bp => {
      build_ntex_client(SsrfDirectConnector { tcp: TcpConnector::new(), lb }, tls, if no_ka { "cordis-http-direct-ssrf-noka" } else { "cordis-http-direct-ssrf" }, no_ka, lifetime_secs, connect_to)
    }
    _ => build_ntex_client(TcpConnector::new(), tls, if no_ka { "cordis-http-direct-noka" } else { "cordis-http-direct" }, no_ka, lifetime_secs, connect_to),
  };
  pool.insert(key.clone(), client.clone());
  client
}

async fn execute_fetch(env: WorkerEnv, url: Url, mut init: FetchInit, tls: TlsArg, tls_digest: Option<[u8; 32]>, mut reply: oneshot::Sender<Result<HttpResponse, HttpError>>) {
  let url_str = sanitize_parsed_url(&url);
  let head_fut = async {
    if let Some(sig) = &init.signal
      && sig.is_aborted()
    {
      return Err(abort_reason_to_error(sig.reason().unwrap_or_else(|| "request aborted".into()), &init.method, &url_str));
    }
    let resolved_pinned = validate_ssrf_target(&env.dns, &url, init.pinned_addrs.take(), init.block_private_ips, init.allow_loopback).await?;
    if !matches!(url.scheme(), "http" | "https") {
      return Err(HttpError::config_error(format!("unsupported URL scheme '{}'", url.scheme())));
    }
    if resolved_pinned.as_ref().is_some_and(Vec::is_empty) {
      return Err(net_err(&init.method, &url_str, "no addresses"));
    }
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
    let no_ka = wants_close || zero_pin_ttl || (init.proxy.is_some() && !is_https && !init.body.is_replayable());
    let connect_timeout = init.connect_timeout.filter(|&ms| ms > 0).or_else(|| init.headers_timeout.filter(|&ms| ms > 0));
    let proxy_is_https = init.proxy.as_ref().is_some_and(|p| p.is_https);
    let dns_gen = if init.block_private_ips { env.dns.generation() } else { 0 };
    let base_key = PoolKeyBase {
      tls: if init.proxy.is_some() && !is_https && !proxy_is_https { None } else { tls_digest },
      no_ka,
      connect_to: connect_timeout,
      bp: init.block_private_ips,
      lb: init.allow_loopback,
      dns_gen,
    };
    let proxy_auth_digest = init.proxy.as_ref().and_then(|p| p.auth_digest());
    let make_pool_key = |target_addr: Option<SocketAddr>| ClientPoolKey {
      base: base_key,
      target: match &init.proxy {
        Some(proxy) => {
          PoolKeyTarget::Proxy { is_https, proxy_https: proxy.is_https, host: proxy.host.to_ascii_lowercase(), port: proxy.port, proxy_addr: resolved_proxy_addr, target_addr, auth: proxy_auth_digest }
        }
        None => PoolKeyTarget::Direct { target_addr },
      },
    };
    let proxy_auth = init.proxy.as_ref().filter(|_| !is_https && !init.headers.as_ntex().contains_key(&PROXY_AUTHORIZATION)).and_then(|p| p.authorization.as_deref());
    let req_timeout = init.headers_timeout.filter(|&ms| ms > 0);
    let can_retry_stale = matches!(method, Method::GET | Method::HEAD | Method::PUT | Method::DELETE | Method::OPTIONS | Method::TRACE) && init.body.is_replayable() && !wants_close && !is_https;
    let add_close = init.keep_alive == Some(false) && !init.headers.as_ntex().contains_key(&CONNECTION);

    let send_once = |client: &Client, body: RequestBody, addr: Option<SocketAddr>| {
      let mut req = client.request(method.clone(), url.as_str());
      if zero_pin_ttl {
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
      async move {
        match body {
          RequestBody::Empty => req.send().await,
          RequestBody::Bytes { data, .. } => req.send_body(bytes_to_native(data)).await,
          RequestBody::NativeBytes { data, .. } => req.send_body(data).await,
          RequestBody::Stream { .. } => {
            let s = body.take_stream().ok_or(ClientError::Timeout)?;
            req.send_stream(s.map(|r| r.map(bytes_to_native).map_err(|e| io::Error::other(e.to_string())))).await
          }
        }
      }
    };

    if matches!(init.body, RequestBody::Bytes { .. })
      && let RequestBody::Bytes { data, content_type } = std::mem::take(&mut init.body)
    {
      init.body = RequestBody::NativeBytes { data: bytes_to_native(data), content_type };
    }
    let addr_count = resolved_pinned.as_ref().map_or(1, Vec::len);
    let headers_dl = req_timeout.and_then(|ms| Instant::now().checked_add(Duration::from_millis(ms)));
    let remaining_to = || -> Result<Option<(Duration, u64)>, HttpError> {
      match (headers_dl, req_timeout) {
        (Some(dl), Some(ms)) => match dl.checked_duration_since(Instant::now()) {
          Some(rem) if !rem.is_zero() => Ok(Some((rem, ms))),
          _ => Err(HttpError::timeout(&init.method, &url_str, ms)),
        },
        _ => Ok(None),
      }
    };
    let mut last_res = None;
    let mut used_pool_key = None;
    for idx in 0..addr_count {
      let attempt_to = remaining_to()?;
      let addr = resolved_pinned.as_ref().map(|v| v[idx]);
      let pool_key = make_pool_key(addr);
      let client = get_or_build_client(&env, &init, &pool_key, &tls);
      used_pool_key = Some(pool_key);
      let is_last = idx + 1 == addr_count;
      let attempt_body = if !is_last || can_retry_stale { init.body.try_clone_replayable().unwrap_or_else(|| std::mem::take(&mut init.body)) } else { std::mem::take(&mut init.body) };
      let res = match run_with_timeout_and_abort(send_once(&client, attempt_body, addr), attempt_to, init.signal.as_ref(), &init.method, &url_str).await {
        Ok(Err(e)) if can_retry_stale && is_stale_disconnect(&e) => {
          let retry_to = remaining_to()?;
          let retry_body = init.body.try_clone_replayable().unwrap_or_else(|| std::mem::take(&mut init.body));
          run_with_timeout_and_abort(send_once(&client, retry_body, addr), retry_to, init.signal.as_ref(), &init.method, &url_str).await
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

    if resp.headers().get_all(&TRANSFER_ENCODING).any(|v| !v.to_str().is_ok_and(|s| s.trim().eq_ignore_ascii_case("chunked"))) {
      return Err(net_err(&init.method, &url_str, "unsupported Transfer-Encoding header"));
    }
    let (status, status_text) = (resp.status().as_u16(), resp.status().canonical_reason().unwrap_or("").to_owned());
    let resp_headers = HttpHeaders::from_ntex_owned(std::mem::take(resp.headers_mut()));
    if (status == 101 || resp_headers.get_all_iter("connection").any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("upgrade"))))
      && let Some(ref pk) = used_pool_key
    {
      env.pool.borrow_mut().remove(pk);
    }
    if init.redirect == RedirectMode::Follow
      && matches!(status, 301 | 302 | 303 | 307 | 308)
      && let Some(loc) = resp_headers.get("location")
      && let Ok(next_url) = url.join(loc)
    {
      check_redirect_scheme(&init.method, &url_str, &next_url)?;
    }
    let decl_len = resp_headers.get("content-length").and_then(|v| v.trim().parse::<u64>().ok());
    let is_empty = method == Method::HEAD || matches!(status, 204 | 304) || (decl_len == Some(0) && !resp_headers.contains("transfer-encoding"));
    Ok((resp, status, status_text, resp_headers, decl_len, is_empty))
  };
  let head_res: Result<_, HttpError> = {
    let closed = reply.closed();
    futures_util::pin_mut!(head_fut, closed);
    match future::select(head_fut, closed).await {
      future::Either::Left((res, _)) => res,
      future::Either::Right(_) => return,
    }
  };

  let (mut resp, status, status_text, resp_headers, decl_len, is_empty) = match head_res {
    Ok(v) => v,
    Err(e) => {
      let _ = reply.send(Err(e));
      return;
    }
  };
  let finish_resp = |mut out: HttpResponse, u: String| {
    out = out.with_url(u).with_headers(resp_headers);
    out.body.set_declared_content_length(decl_len);
    out
  };
  if is_empty {
    let _ = reply.send(Ok(finish_resp(HttpResponse::empty(status, status_text), url_str)));
    return;
  }
  let inline_cap = init.max_body_bytes.map_or(INLINE_BODY_LIMIT, |m| m.min(INLINE_BODY_LIMIT));
  let (mut chunks, mut buffered_len, mut eof, mut immediate_err) = (Vec::<NtexBytes>::new(), 0usize, false, None);
  loop {
    match resp.next().now_or_never() {
      None => break,
      Some(None) => {
        eof = true;
        break;
      }
      Some(Some(Ok(c))) if !c.is_empty() => {
        buffered_len = buffered_len.saturating_add(c.len());
        chunks.push(c);
        if buffered_len > inline_cap {
          break;
        }
      }
      Some(Some(Ok(_))) => {}
      Some(Some(Err(e))) => {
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
    let _ = reply.send(Ok(finish_resp(out, url_str)));
    return;
  }
  let buf_stream = |cs: Vec<NtexBytes>| stream::iter(cs.into_iter().map(|b| Ok(native_to_bytes(b))));
  if let Some(err) = immediate_err {
    let _ = reply.send(Ok(finish_resp(HttpResponse::streaming(status, status_text, buf_stream(chunks).chain(stream::once(async move { Err(err) }))), url_str)));
    return;
  }
  let (tx, rx) = mpsc::channel::<Result<NtexBytes, HttpError>>(16);
  let terminal_err: Arc<Mutex<Option<HttpError>>> = Arc::new(Mutex::new(None));
  let rx_err = Arc::clone(&terminal_err);
  let rx_stream = stream::unfold((rx, Some(rx_err)), |(mut rx, err_slot)| async move {
    match rx.recv().await {
      Some(item) => Some((item.map(native_to_bytes), (rx, err_slot))),
      None => err_slot.and_then(|s| s.lock().ok().and_then(|mut g| g.take())).map(|e| (Err(e), (rx, None))),
    }
  });
  let out = if chunks.is_empty() { HttpResponse::streaming(status, status_text, rx_stream) } else { HttpResponse::streaming(status, status_text, buf_stream(chunks).chain(rx_stream)) };
  if reply.send(Ok(finish_resp(out, url_str.clone()))).is_err() {
    return;
  }
  let bt = init.body_timeout.filter(|&ms| ms > 0);
  let mut body_sleep = bt.map(|ms| Box::pin(tokio::time::sleep(Duration::from_millis(ms))));
  let mut abort_fut = init.signal.as_ref().map(|s| Box::pin(s.aborted_with_reason()));
  let deliver_err = |err: HttpError| {
    if let Err(mpsc::error::TrySendError::Full(Err(e))) = tx.try_send(Err(err))
      && let Ok(mut g) = terminal_err.lock()
    {
      *g = Some(e);
    }
  };
  loop {
    let permit = {
      let reserve = tx.reserve();
      futures_util::pin_mut!(reserve);
      future::poll_fn(|cx| {
        if let Some(ab) = abort_fut.as_mut()
          && let std::task::Poll::Ready(reason) = ab.as_mut().poll(cx)
        {
          return std::task::Poll::Ready(Err(Some(abort_reason_to_error(reason, &init.method, &url_str))));
        }
        if let Some(sl) = body_sleep.as_mut()
          && sl.as_mut().poll(cx).is_ready()
        {
          return std::task::Poll::Ready(Err(Some(HttpError::timeout(&init.method, &url_str, bt.unwrap_or(0)))));
        }
        match reserve.as_mut().poll(cx) {
          std::task::Poll::Ready(Ok(p)) => std::task::Poll::Ready(Ok(p)),
          std::task::Poll::Ready(Err(_)) => std::task::Poll::Ready(Err(None)),
          std::task::Poll::Pending => std::task::Poll::Pending,
        }
      })
      .await
    };
    let permit = match permit {
      Ok(p) => p,
      Err(Some(e)) => {
        deliver_err(e);
        break;
      }
      Err(None) => break,
    };
    let closed = tx.closed();
    futures_util::pin_mut!(closed);
    let chunk_res = future::poll_fn(|cx| {
      if closed.as_mut().poll(cx).is_ready() {
        return std::task::Poll::Ready(None);
      }
      if let Some(ab) = abort_fut.as_mut()
        && let std::task::Poll::Ready(reason) = ab.as_mut().poll(cx)
      {
        return std::task::Poll::Ready(Some(Err(abort_reason_to_error(reason, &init.method, &url_str))));
      }
      if let Some(sl) = body_sleep.as_mut()
        && sl.as_mut().poll(cx).is_ready()
      {
        return std::task::Poll::Ready(Some(Err(HttpError::timeout(&init.method, &url_str, bt.unwrap_or(0)))));
      }
      match futures_util::Stream::poll_next(Pin::new(&mut resp), cx) {
        std::task::Poll::Ready(item) => std::task::Poll::Ready(Some(Ok(item))),
        std::task::Poll::Pending => std::task::Poll::Pending,
      }
    })
    .await;
    let Some(chunk_res) = chunk_res else { break };
    match chunk_res {
      Ok(Some(Ok(b))) if !b.is_empty() => permit.send(Ok(b)),
      Ok(Some(Ok(_))) => {}
      Ok(Some(Err(e))) => {
        permit.send(Err(net_err(&init.method, &url_str, e.to_string())));
        break;
      }
      Err(e) => {
        permit.send(Err(e));
        break;
      }
      Ok(None) => break,
    }
  }
}

async fn run_with_timeout_and_abort<F: Future<Output = T>, T>(fut: F, to_spec: Option<(Duration, u64)>, sig: Option<&AbortSignal>, m: &str, u: &str) -> Result<T, HttpError> {
  let timed = async {
    match to_spec {
      Some((dur, ms)) => timeout(dur, fut).await.map_err(|_| HttpError::timeout(m, u, ms)),
      None => Ok(fut.await),
    }
  };
  if let Some(s) = sig {
    let ab = s.aborted_with_reason();
    futures_util::pin_mut!(timed, ab);
    match future::select(timed, ab).await {
      future::Either::Left((res, _)) => res,
      future::Either::Right((r, _)) => Err(abort_reason_to_error(r, m, u)),
    }
  } else {
    timed.await
  }
}
