use std::cell::{Cell, RefCell};
use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, VecDeque};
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
use ntex::io::{Base, Filter, FilterBuf, FilterLayer, Io, IoConfig, Layer};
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
use crate::error::HttpError;
use crate::headers::HttpHeaders;
use crate::security::{DEFAULT_DNS_CACHE_TTL_MS, DnsCacheConfig, HttpTlsConfig, SSRF_BLOCKED_PREFIX, SsrfDnsCache, is_blocked_ip};
#[cfg(feature = "tls")]
use crate::security::{cached_http_rustls_client_config, cached_http_rustls_client_config_with_digest, validated_tls_cache_builds, validated_tls_cache_hits, validated_tls_cache_len};
use crate::settings::RedirectMode;
use crate::url::{check_redirect_scheme, sanitize_parsed_url};

const H1_KEEP_ALIVE_SECS: u64 = 60;
const INLINE_BODY_LIMIT: usize = 64 * 1024;
const AUTHORITY_TARGET_LIMIT: usize = 4096;

crate::fwd_methods! {
  fn net_err(m: &str, u: &str, r: impl Into<String>) -> HttpError { HttpError::network(m, u, r, None) }
  fn join_handles(hs: Vec<JoinHandle<()>>) { for h in hs { let _ = h.join(); } }
  fn hash_ascii_lower(s: &str, h: &mut impl Hasher) { for b in s.bytes() { b.to_ascii_lowercase().hash(h); } }
  fn client_shared_cfg(tag: &'static str, no_ka: bool, lifetime_secs: Option<u16>) -> SharedCfg { let mut cfg = ClientConfig::new().set_response_timeout(Millis::ZERO); cfg = if no_ka { cfg.set_h1_keepalive(Seconds::ZERO) } else if let Some(lt) = lifetime_secs { cfg.set_h1_keepalive(Seconds((H1_KEEP_ALIVE_SECS as u16).min(lt))).set_h1_lifetime(Seconds(lt)).set_h2_lifetime(Seconds(lt)) } else { cfg.set_h1_keepalive(Seconds(H1_KEEP_ALIVE_SECS as u16)) }; SharedCfg::new(tag).add(cfg).add(IoConfig::new().set_connect_timeout(Millis::ZERO)).build() }
  fn is_stale_disconnect(e: &ClientError) -> bool { match e { ClientError::Connect(ntex::client::error::ConnectError::Disconnected(None)) => true, ClientError::Connect(ntex::client::error::ConnectError::Disconnected(Some(io_e))) | ClientError::Send(io_e) => matches!(io_e.kind(), io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionAborted), _ => false } }
}

type ConnectDeadlineSlot = Rc<Cell<Option<(Instant, u64)>>>;
type PendingConnectDeadlines = Rc<RefCell<VecDeque<Option<(Instant, u64)>>>>;

#[derive(Clone, Default)]
struct ConnectDeadlineState {
  active: ConnectDeadlineSlot,
  pending: PendingConnectDeadlines,
  write_epoch: Rc<Cell<u64>>,
}

#[derive(Debug)]
struct ConnWriteTracker(Rc<Cell<u64>>);

impl FilterLayer for ConnWriteTracker {
  fn process_read_buf(&self, buf: &FilterBuf<'_>) -> io::Result<()> {
    buf.with_read_buffers(|src, dst| {
      if let Some(b) = src.take()
        && !b.is_empty()
      {
        if dst.is_empty() {
          *dst = b;
        } else {
          dst.extend_from_slice(&b);
        }
      }
    });
    Ok(())
  }

  fn process_write_buf(&self, buf: &FilterBuf<'_>) -> io::Result<()> {
    self.0.set(self.0.get().wrapping_add(1));
    buf.with_write_buffers(|src, dst| {
      if !src.is_empty() {
        src.move_to(dst);
      }
    });
    Ok(())
  }
}

struct RestoreConnectDeadline<'a> {
  slot: &'a Cell<Option<(Instant, u64)>>,
  prev: Option<(Instant, u64)>,
}

impl Drop for RestoreConnectDeadline<'_> {
  fn drop(&mut self) {
    self.slot.set(self.prev);
  }
}

async fn with_connect_deadline<F, T>(state: ConnectDeadlineState, deadline: Option<(Instant, u64)>, fut: F) -> Result<T, NtexError<ClientError>>
where
  F: Future<Output = Result<T, NtexError<ClientError>>>,
{
  futures_util::pin_mut!(fut);
  let mut connected = false;
  let mut pushed_pending = false;
  let mut connect_sleep: Option<Pin<Box<tokio::time::Sleep>>> = None;
  future::poll_fn(|cx| {
    let prev = state.active.replace(deadline);
    let _restore = RestoreConnectDeadline { slot: &state.active, prev };
    let w0 = state.write_epoch.get();
    if let std::task::Poll::Ready(res) = fut.as_mut().poll(cx) {
      return std::task::Poll::Ready(res);
    }
    if !connected {
      if state.write_epoch.get() != w0 {
        connected = true;
        connect_sleep = None;
      } else {
        if !pushed_pending {
          pushed_pending = true;
          let mut q = state.pending.borrow_mut();
          if q.len() >= 256 {
            q.pop_front();
          }
          q.push_back(deadline);
        }
        if let Some((dl, ms)) = deadline {
          let rem = dl.saturating_duration_since(Instant::now());
          if rem.is_zero() {
            return std::task::Poll::Ready(Err(NtexError::from(ClientError::Connect(ntex::client::error::ConnectError::Disconnected(Some(io::Error::new(
              io::ErrorKind::TimedOut,
              format!("connect timeout after {ms}ms"),
            )))))));
          }
          let sl = connect_sleep.get_or_insert_with(|| Box::pin(tokio::time::sleep(rem)));
          if sl.as_mut().poll(cx).is_ready() {
            return std::task::Poll::Ready(Err(NtexError::from(ClientError::Connect(ntex::client::error::ConnectError::Disconnected(Some(io::Error::new(
              io::ErrorKind::TimedOut,
              format!("connect timeout after {ms}ms"),
            )))))));
          }
        }
      }
    }
    std::task::Poll::Pending
  })
  .await
}

#[derive(Clone)]
struct TimeoutConnector<S> {
  inner: S,
  deadlines: ConnectDeadlineState,
}
impl<F, S> Service<SharedCfg, Connect<ntex::url::Url>> for TimeoutConnector<S>
where
  F: Filter,
  S: Service<SharedCfg, Connect<ntex::url::Url>, Res = Io<F>, Error = NtexError<ConnectError>>,
{
  type Res = Io<Layer<ConnWriteTracker, F>>;
  type Error = NtexError<ConnectError>;

  fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> impl Future<Output = Result<Self::Res, Self::Error>> {
    let deadline = self.deadlines.active.get().or_else(|| self.deadlines.pending.borrow_mut().pop_front().flatten());
    let write_epoch = Rc::clone(&self.deadlines.write_epoch);
    async move {
      let fut = ctx.call(&self.inner, req);
      let io = match deadline {
        Some((dl, ms)) => {
          let rem = dl.saturating_duration_since(Instant::now());
          if rem.is_zero() {
            return Err(conn_err(io::ErrorKind::TimedOut, format!("connect timeout after {ms}ms")));
          }
          timeout(rem, fut).await.map_err(|_| conn_err(io::ErrorKind::TimedOut, format!("connect timeout after {ms}ms")))??
        }
        None => fut.await?,
      };
      Ok(io.add_filter(ConnWriteTracker(write_epoch)))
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

fn build_ntex_client<F: Filter, C: Service<SharedCfg, Connect<ntex::url::Url>, Res = Io<F>, Error = NtexError<ConnectError>> + Clone + 'static>(
  conn: C, tls: &TlsArg, tag: &'static str, no_ka: bool, lifetime_secs: Option<u16>, deadlines: ConnectDeadlineState,
) -> Client {
  let b = Client::builder().connector(TimeoutConnector { inner: conn.clone(), deadlines: deadlines.clone() });
  #[cfg(feature = "tls")]
  let b = b.tls_connector(TimeoutConnector { inner: TlsConnector::from(Arc::clone(tls)).connector(conn), deadlines });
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

pub struct NtexHttpTransport {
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
  crate::fwd_methods! {
    pub fn thread_count(&self) -> usize => self.workers.get().map_or(0, Vec::len);
    pub fn is_closed(&self) -> bool => self.closed.load(Ordering::Acquire);
    #[doc(hidden)]
    pub fn local_pool_count() -> usize => 0;
  }
  pub fn new() -> Self {
    Self::with_config(NtexTransportConfig::default()).unwrap_or_else(|_| Self {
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
      None => (SsrfDnsCache::with_config(DnsCacheConfig { ttl: cfg.pin_ttl, ..DnsCacheConfig::default() }), cfg.pin_ttl),
    };
    Ok(Self {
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
    let mut senders = Vec::with_capacity(self.worker_count);
    for i in 0..self.worker_count {
      let (tx, rx) = mpsc::unbounded_channel();
      let (wdns, max_pool, pin_ttl) = (self.dns.clone(), self.pool_limit, self.pin_ttl);
      let handle = match std::thread::Builder::new().name(format!("cordis-http-{i}")).spawn(move || run_worker(rx, max_pool, wdns, pin_ttl)) {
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
  fn worker_slot_for(&self, n: usize, url: &Url, init: &FetchInit) -> usize {
    if n <= 1 {
      return 0;
    }
    if init.proxy.is_none() && url.host_str().is_none() {
      return self.next_worker.fetch_add(1, Ordering::Relaxed) % n;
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
      let err = HttpError::aborted(sig.reason().unwrap_or_else(|| "request aborted".into()));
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
    let workers = match self.ensure_workers() {
      Ok(ws) if !ws.is_empty() => ws,
      Ok(_) => return Box::pin(async move { Err(net_err(&init.method, url.as_str(), "worker unavailable")) }),
      Err(reason) => return Box::pin(async move { Err(net_err(&init.method, url.as_str(), reason)) }),
    };
    let (tx, rx) = oneshot::channel();
    let slot = self.worker_slot_for(workers.len(), &url, &init);
    if let Err(mpsc::error::SendError(WorkerCmd::Fetch { url, init, .. })) = workers[slot].send(WorkerCmd::Fetch { url, init: Box::new(init), tls, tls_digest, reply: tx }) {
      return Box::pin(async move { Err(net_err(&init.method, url.as_str(), "worker unavailable")) });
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
  bp: bool,
  lb: bool,
  dns_gen: u64,
}
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum PoolKeyTarget {
  Direct,
  Proxy { is_https: bool, proxy_https: bool, host: String, port: u16, proxy_addr: Option<SocketAddr>, auth: Option<[u8; 32]> },
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum PoolTargetIsolation {
  Shared,
  Isolated(Option<SocketAddr>),
}
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct ClientPoolKey {
  base: PoolKeyBase,
  target: PoolKeyTarget,
  isolation: PoolTargetIsolation,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct AuthorityTargetKey {
  pool: ClientPoolKey,
  is_https: bool,
  host: String,
  port: u16,
}

struct AuthorityTargetRegistry {
  entries: HashMap<AuthorityTargetKey, (Option<SocketAddr>, Instant)>,
  order: VecDeque<AuthorityTargetKey>,
  cap: usize,
}

impl AuthorityTargetRegistry {
  fn with_capacity(cap: usize) -> Self {
    Self { entries: HashMap::with_capacity(cap.min(64)), order: VecDeque::new(), cap }
  }

  fn clear(&mut self) {
    self.entries.clear();
    self.order.clear();
  }

  fn resolve(&mut self, key: AuthorityTargetKey, target: Option<SocketAddr>, ttl: Duration) -> PoolTargetIsolation {
    let now = Instant::now();
    let exp = now.checked_add(ttl).unwrap_or(now);
    if let Some((bound, bound_exp)) = self.entries.get_mut(&key) {
      if *bound == target {
        *bound_exp = exp;
        return PoolTargetIsolation::Shared;
      }
      if *bound_exp <= now {
        *bound = target;
        *bound_exp = exp;
        return PoolTargetIsolation::Shared;
      }
      return PoolTargetIsolation::Isolated(target);
    }
    if self.entries.len() >= self.cap {
      let mut checked = 0usize;
      while self.entries.len() >= self.cap && checked < 4 {
        let Some(oldest) = self.order.pop_front() else {
          break;
        };
        checked += 1;
        if self.entries.get(&oldest).is_some_and(|(_, e)| *e <= now) {
          self.entries.remove(&oldest);
        } else if self.entries.contains_key(&oldest) {
          self.order.push_back(oldest);
        }
      }
      if self.entries.len() >= self.cap {
        return PoolTargetIsolation::Isolated(target);
      }
    }
    self.entries.insert(key.clone(), (target, exp));
    self.order.push_back(key);
    PoolTargetIsolation::Shared
  }
}

#[derive(Clone)]
struct WorkerEnv {
  pool: Rc<RefCell<LruCache<ClientPoolKey, Client>>>,
  authority_targets: Rc<RefCell<AuthorityTargetRegistry>>,
  deadlines: ConnectDeadlineState,
  dns: SsrfDnsCache,
  pin_ttl: Duration,
}

fn run_worker(mut rx: mpsc::UnboundedReceiver<WorkerCmd>, max_pool: usize, dns: SsrfDnsCache, pin_ttl: Duration) {
  ntex::rt::System::new("cordis-http", ntex::rt::DefaultRuntime).block_on(async move {
    let env = WorkerEnv {
      pool: Rc::new(RefCell::new(LruCache::with_capacity(max_pool.max(1)))),
      authority_targets: Rc::new(RefCell::new(AuthorityTargetRegistry::with_capacity(AUTHORITY_TARGET_LIMIT))),
      deadlines: ConnectDeadlineState::default(),
      dns,
      pin_ttl,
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
          env.deadlines.pending.borrow_mut().clear();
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
    if te_count > 0 || !s.trim().eq_ignore_ascii_case("chunked") {
      return Err(HttpError::config_error("unsupported Transfer-Encoding request header"));
    }
    te_count += 1;
  }
  for v in map.get_all(&CONTENT_LENGTH) {
    let s = v.to_str().map_err(|_| HttpError::config_error("invalid Content-Length request header"))?;
    if cl_count > 0 || s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) || s.parse::<u64>().is_err() {
      return Err(HttpError::config_error(if cl_count > 0 { "duplicate Content-Length request header" } else { "invalid Content-Length request header" }));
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

fn keep_alive_ttl(bp: bool, no_ka: bool, pin_ttl: Duration) -> (Option<u16>, Duration) {
  if no_ka {
    (None, Duration::ZERO)
  } else if bp && !pin_ttl.is_zero() {
    let lt = pin_ttl.as_secs().clamp(1, u16::MAX as u64) as u16;
    (Some(lt), Duration::from_secs(u64::from(lt).saturating_add(1)))
  } else {
    (None, Duration::from_secs(H1_KEEP_ALIVE_SECS + 1))
  }
}

fn get_or_build_client(env: &WorkerEnv, init: &FetchInit, key: &ClientPoolKey, tls: &TlsArg) -> Client {
  let mut pool = env.pool.borrow_mut();
  if let Some(client) = pool.get(key) {
    return client.clone();
  }
  let PoolKeyBase { no_ka, bp, lb, .. } = key.base;
  let (lifetime_secs, _) = keep_alive_ttl(bp, no_ka, env.pin_ttl);
  let deadlines = env.deadlines.clone();
  let client = match (&key.target, &init.proxy) {
    (PoolKeyTarget::Proxy { is_https: true, proxy_https, proxy_addr, .. }, Some(proxy)) => build_ntex_client(
      ProxyConnectConnector { base: ProxyBase::new(proxy.host.clone(), proxy.port, *proxy_addr, bp, *proxy_https, tls), auth: proxy.authorization.clone(), sanitized: proxy.sanitized_url.clone() },
      tls,
      if no_ka { "cordis-http-proxy-connect-noka" } else { "cordis-http-proxy-connect" },
      no_ka,
      lifetime_secs,
      deadlines,
    ),
    (PoolKeyTarget::Proxy { is_https: false, proxy_https, proxy_addr, .. }, Some(proxy)) => Client::builder()
      .connector(TimeoutConnector { inner: HttpProxyConnector(ProxyBase::new(proxy.host.clone(), proxy.port, *proxy_addr, bp, *proxy_https, tls)), deadlines })
      .build(client_shared_cfg(if no_ka { "cordis-http-proxy-http-noka" } else { "cordis-http-proxy-http" }, no_ka, lifetime_secs)),
    _ if bp => {
      build_ntex_client(SsrfDirectConnector { tcp: TcpConnector::new(), lb }, tls, if no_ka { "cordis-http-direct-ssrf-noka" } else { "cordis-http-direct-ssrf" }, no_ka, lifetime_secs, deadlines)
    }
    _ => build_ntex_client(TcpConnector::new(), tls, if no_ka { "cordis-http-direct-noka" } else { "cordis-http-direct" }, no_ka, lifetime_secs, deadlines),
  };
  pool.insert(key.clone(), client.clone());
  client
}

async fn race_body_cancel<T>(
  fut: impl Future<Output = T>, abort_fut: &mut Option<Pin<Box<dyn Future<Output = String> + Send>>>, body_sleep: &mut Option<Pin<Box<tokio::time::Sleep>>>, bt: Option<u64>, method: &str, url: &str,
) -> Result<T, HttpError> {
  futures_util::pin_mut!(fut);
  future::poll_fn(|cx| {
    if let Some(ab) = abort_fut.as_mut()
      && let std::task::Poll::Ready(reason) = ab.as_mut().poll(cx)
    {
      return std::task::Poll::Ready(Err(HttpError::aborted(reason)));
    }
    if let Some(sl) = body_sleep.as_mut()
      && sl.as_mut().poll(cx).is_ready()
    {
      return std::task::Poll::Ready(Err(HttpError::timeout(method, url, bt.unwrap_or(0))));
    }
    fut.as_mut().poll(cx).map(Ok)
  })
  .await
}

async fn select_until<T, U>(fut: impl Future<Output = T>, cancel: impl Future<Output = U>) -> Option<T> {
  futures_util::pin_mut!(fut, cancel);
  match future::select(fut, cancel).await {
    future::Either::Left((v, _)) => Some(v),
    future::Either::Right(_) => None,
  }
}

async fn execute_fetch(env: WorkerEnv, url: Url, mut init: FetchInit, tls: TlsArg, tls_digest: Option<[u8; 32]>, mut reply: oneshot::Sender<Result<HttpResponse, HttpError>>) {
  let url_str = sanitize_parsed_url(&url);
  let head_fut = async {
    if let Some(sig) = &init.signal
      && sig.is_aborted()
    {
      return Err(HttpError::aborted(sig.reason().unwrap_or_else(|| "request aborted".into())));
    }
    if !matches!(url.scheme(), "http" | "https") {
      return Err(HttpError::config_error(if init.block_private_ips { format!("{SSRF_BLOCKED_PREFIX} disallowed target scheme") } else { format!("unsupported URL scheme '{}'", url.scheme()) }));
    }
    let resolved_pinned = validate_ssrf_target(&env.dns, &url, init.pinned_addrs.take(), init.block_private_ips, init.allow_loopback).await?;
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
    let base_key = PoolKeyBase {
      tls: if init.proxy.is_some() && !is_https && !init.proxy.as_ref().is_some_and(|p| p.is_https) { None } else { tls_digest },
      no_ka,
      bp: init.block_private_ips,
      lb: init.allow_loopback,
      dns_gen: if init.block_private_ips { env.dns.generation() } else { 0 },
    };
    let proxy_auth_digest = init.proxy.as_ref().and_then(|p| p.auth_digest());
    let shared_pool_key = ClientPoolKey {
      base: base_key,
      target: match &init.proxy {
        Some(proxy) => {
          PoolKeyTarget::Proxy { is_https, proxy_https: proxy.is_https, host: proxy.host.to_ascii_lowercase(), port: proxy.port, proxy_addr: resolved_proxy_addr, auth: proxy_auth_digest }
        }
        None => PoolKeyTarget::Direct,
      },
      isolation: PoolTargetIsolation::Shared,
    };
    let (_, authority_ttl) = keep_alive_ttl(init.block_private_ips, no_ka, env.pin_ttl);
    let authority_key = AuthorityTargetKey {
      pool: shared_pool_key.clone(),
      is_https,
      host: url.host_str().unwrap_or("").to_ascii_lowercase(),
      port: url.port_or_known_default().unwrap_or(if is_https { 443 } else { 80 }),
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
      let deadline = connect_timeout.and_then(|ms| Instant::now().checked_add(Duration::from_millis(ms)).map(|dl| (dl, ms)));
      with_connect_deadline(env.deadlines.clone(), deadline, async move {
        match body {
          RequestBody::Empty => req.send().await,
          RequestBody::Bytes { data, .. } => req.send_body(bytes_to_native(data)).await,
          RequestBody::Stream { .. } => {
            let s = body.take_stream().ok_or(ClientError::Timeout)?;
            req.send_stream(s.map(|r| r.map(bytes_to_native).map_err(|e| io::Error::other(e.to_string())))).await
          }
        }
      })
    };

    let addr_count = resolved_pinned.as_ref().map_or(1, Vec::len);
    let headers_dl = req_timeout.and_then(|ms| Instant::now().checked_add(Duration::from_millis(ms)));
    let remaining_to = || -> Result<Option<(Duration, u64)>, HttpError> {
      match (headers_dl, req_timeout) {
        (Some(dl), Some(ms)) => dl.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()).map(|rem| Some((rem, ms))).ok_or_else(|| HttpError::timeout(&init.method, &url_str, ms)),
        _ => Ok(None),
      }
    };
    let mut last_res = None;
    for idx in 0..addr_count {
      let attempt_to = remaining_to()?;
      let addr = resolved_pinned.as_ref().map(|v| v[idx]);
      let isolation = if no_ka { PoolTargetIsolation::Shared } else { env.authority_targets.borrow_mut().resolve(authority_key.clone(), addr, authority_ttl) };
      let attempt_pool_key = if isolation == PoolTargetIsolation::Shared { shared_pool_key.clone() } else { ClientPoolKey { isolation, ..shared_pool_key.clone() } };
      let client = get_or_build_client(&env, &init, &attempt_pool_key, &tls);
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

    if resp.headers().get_all(&TRANSFER_ENCODING).any(|v| !v.to_str().is_ok_and(|s| s.trim().eq_ignore_ascii_case("chunked"))) {
      return Err(net_err(&init.method, &url_str, "unsupported Transfer-Encoding header"));
    }
    let (status, status_text) = (resp.status().as_u16(), resp.status().canonical_reason().unwrap_or("").to_owned());
    let resp_headers = HttpHeaders::from_ntex_owned(std::mem::take(resp.headers_mut()));
    let is_upgrade = status == 101 || resp_headers.get_all_iter("connection").any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("upgrade")));
    if init.redirect == RedirectMode::Follow
      && matches!(status, 301 | 302 | 303 | 307 | 308)
      && let Some(loc) = resp_headers.get("location")
      && let Ok(next_url) = url.join(loc)
    {
      check_redirect_scheme(&init.method, &url_str, &next_url)?;
    }
    let decl_len = resp_headers.get("content-length").and_then(|v| v.trim().parse::<u64>().ok());
    let is_empty = method == Method::HEAD || matches!(status, 204 | 304) || (decl_len == Some(0) && !resp_headers.contains("transfer-encoding"));
    Ok((resp, status, status_text, resp_headers, decl_len, is_empty, is_upgrade))
  };
  let Some(head_res) = select_until(head_fut, reply.closed()).await else {
    return;
  };
  let (mut resp, status, status_text, resp_headers, decl_len, is_empty, is_upgrade) = match head_res {
    Ok(v) => v,
    Err(e) => {
      let _ = reply.send(Err(e));
      return;
    }
  };
  let finish_resp = |out: HttpResponse, u: String| {
    let mut out = out.with_url(u).with_headers(resp_headers);
    out.body.set_declared_content_length(decl_len);
    out
  };
  if is_empty {
    let _ = reply.send(Ok(finish_resp(HttpResponse::empty(status, status_text), url_str)));
    return;
  }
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
  let rx_stream = stream::unfold((rx, Some(Arc::clone(&terminal_err))), |(mut rx, err_slot)| async move {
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
      Ok(Some(Some(Err(e)))) => {
        permit.send(Err(net_err(&init.method, &url_str, e.to_string())));
        break;
      }
      Err(e) => {
        permit.send(Err(e));
        break;
      }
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
      future::Either::Right((r, _)) => Err(HttpError::aborted(r)),
    }
  } else {
    timed.await
  }
}
