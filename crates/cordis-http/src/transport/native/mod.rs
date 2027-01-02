mod connect;
mod errors;
mod fetch;
mod pool;

pub use connect::{HAPPY_EYEBALLS_DELAY, happy_eyeballs_race, interleave_addrs};
pub(super) use connect::{connect_tcp_addrs, filter_addrs_for_local_address};
use errors::net_err;
use fetch::execute_fetch;
pub(super) use pool::TcpSocketOptions;
use pool::{AuthorityTargets, CustomDnsCacheMap, WorkerEnv};

use super::proxy_wire::TlsArg;
use super::trailer_wire::TrailerRegistry;
use super::{FetchFuture, FetchInit, HttpTransport};
use crate::body::HttpResponse;
use crate::security::{DEFAULT_DNS_CACHE_TTL_MS, DnsCacheConfig, DnsResolver, HttpTlsConfig, SharedDnsResolver, SsrfDnsCache};
#[cfg(feature = "tls")]
use crate::security::{cached_http_rustls_client_config, cached_http_rustls_client_config_for_version, validated_tls_cache_builds, validated_tls_cache_hits, validated_tls_cache_len};
use crate::settings::HttpVersionPolicy;
use crate::settings::{DEFAULT_POOL_IDLE_TIMEOUT_MS, DEFAULT_POOL_MAX_IDLE_PER_HOST, TcpKeepaliveConfig, validate_tcp_keepalive};
use crate::{error::HttpError, headers::HeaderReplay, url::sanitize_parsed_url};
use cordis_core::{AbortSignal, FastBuildHasher, FastMap, LruCache};
use ntex::io::IoConfig;
use ntex::{SharedCfg, time::Millis};
#[cfg(feature = "tls")]
use rustls::ClientConfig as RustlsClientConfig;
use std::{
  cell::Cell, cell::RefCell, future::Future, hash::BuildHasher, hash::Hash, hash::Hasher, net::IpAddr, pin::Pin, rc::Rc, sync::Arc, sync::Mutex, sync::OnceLock, sync::atomic::AtomicBool,
  sync::atomic::AtomicU64, sync::atomic::AtomicUsize, sync::atomic::Ordering, task::Poll, task::Waker, thread::JoinHandle, time::Duration, time::Instant,
};
use tokio::sync::{Notify, mpsc, oneshot};
use url::Url;

const DEFAULT_WORKER_QUEUE_CAPACITY: usize = 1024;
const DEFAULT_MAX_IN_FLIGHT_PER_WORKER: usize = 256;
const CUSTOM_DNS_CACHE_CAPACITY: usize = 64;

fn join_handles(hs: Vec<JoinHandle<()>>) {
  hs.into_iter().for_each(|h| drop(h.join()))
}

struct LocalPermits {
  available: Cell<usize>,
  waiter: Cell<Option<Waker>>,
}

struct LocalPermit(Rc<LocalPermits>);

impl Drop for LocalPermit {
  fn drop(&mut self) {
    self.0.available.set(self.0.available.get() + 1);
    if let Some(waker) = self.0.waiter.take() {
      waker.wake();
    }
  }
}

impl LocalPermits {
  fn new(max_in_flight: usize) -> Rc<Self> {
    Rc::new(Self { available: Cell::new(max_in_flight), waiter: Cell::new(None) })
  }
  #[inline]
  fn try_acquire(self: &Rc<Self>) -> Option<LocalPermit> {
    let avail = self.available.get();
    if avail > 0 {
      self.available.set(avail - 1);
      Some(LocalPermit(Rc::clone(self)))
    } else {
      None
    }
  }
  async fn acquire(self: &Rc<Self>) -> LocalPermit {
    struct WaiterGuard<'a>(&'a LocalPermits);
    impl Drop for WaiterGuard<'_> {
      fn drop(&mut self) {
        self.0.waiter.set(None);
      }
    }
    let _guard = WaiterGuard(self);
    futures_util::future::poll_fn(|cx| {
      if let Some(permit) = self.try_acquire() {
        return Poll::Ready(permit);
      }
      self.waiter.set(Some(cx.waker().clone()));
      Poll::Pending
    })
    .await
  }
}

#[allow(clippy::large_enum_variant)]
enum WorkerCmd {
  Fetch { url: Url, init: FetchInit, header_replay: Option<HeaderReplay>, tls: TlsArg, tls_digest: Option<[u8; 32]>, capture_tls_info: bool, reply: oneshot::Sender<Result<HttpResponse, HttpError>> },
  Shutdown,
}

#[derive(Clone)]
pub struct NtexTransportConfig {
  pub workers: usize,
  pub worker_queue_capacity: usize,
  pub max_in_flight_per_worker: usize,
  pub pool_limit: usize,
  pub pool_idle_timeout: Duration,
  pub pool_max_idle_per_host: usize,
  pub tls: Option<HttpTlsConfig>,
  pub dns_cache: Option<SsrfDnsCache>,
  pub dns_resolver: Option<SharedDnsResolver>,
  pub pin_ttl: Duration,
  pub local_address: Option<IpAddr>,
  pub tcp_nodelay: Option<bool>,
  pub tcp_keepalive: Option<TcpKeepaliveConfig>,
}

impl Default for NtexTransportConfig {
  fn default() -> Self {
    let (pool_idle_timeout, pin_ttl) = (Duration::from_millis(DEFAULT_POOL_IDLE_TIMEOUT_MS), Duration::from_millis(DEFAULT_DNS_CACHE_TTL_MS));
    Self {
      workers: 2,
      worker_queue_capacity: DEFAULT_WORKER_QUEUE_CAPACITY,
      max_in_flight_per_worker: DEFAULT_MAX_IN_FLIGHT_PER_WORKER,
      pool_limit: 64,
      pool_idle_timeout,
      pool_max_idle_per_host: DEFAULT_POOL_MAX_IDLE_PER_HOST,
      tls: None,
      dns_cache: None,
      dns_resolver: None,
      pin_ttl,
      local_address: None,
      tcp_nodelay: None,
      tcp_keepalive: None,
    }
  }
}

impl NtexTransportConfig {
  default_new!();
  value_setters!(workers: usize, worker_queue_capacity: usize, max_in_flight_per_worker: usize, pool_limit: usize, pool_idle_timeout: Duration, pool_max_idle_per_host: usize, pin_ttl: Duration);
  option_setters!(tls: HttpTlsConfig, dns_cache: SsrfDnsCache, local_address: IpAddr, tcp_nodelay: bool, tcp_keepalive: TcpKeepaliveConfig);
  pub fn dns_resolver(mut self, resolver: Arc<dyn DnsResolver>) -> Self {
    (self.dns_resolver = Some(SharedDnsResolver::new(resolver)), self).1
  }
}

pub struct NtexHttpTransport {
  cfg: NtexTransportConfig,
  worker_count: usize,
  workers: OnceLock<Vec<mpsc::Sender<WorkerCmd>>>,
  handles: Mutex<Vec<JoinHandle<()>>>,
  next_worker: AtomicUsize,
  worker_hasher: FastBuildHasher,
  closed: Arc<AtomicBool>,
  shutdown_notify: Arc<Notify>,
  dns: SsrfDnsCache,
  custom_dns_caches: CustomDnsCacheMap,
  next_custom_dns_id: Arc<AtomicU64>,
  pin_ttl: Duration,
  pending_trailers: Arc<AtomicUsize>,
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
  pub fn thread_count(&self) -> usize {
    self.workers.get().map_or(0, Vec::len)
  }
  pub fn is_closed(&self) -> bool {
    self.closed.load(Ordering::Acquire)
  }
  pub fn pending_trailers_len(&self) -> usize {
    self.pending_trailers.load(Ordering::Relaxed)
  }
  tls_stat!(tls_cache_len => validated_tls_cache_len: usize, tls_cache_builds => validated_tls_cache_builds: u64, tls_cache_hits => validated_tls_cache_hits: u64);
  pub fn new() -> Self {
    let cfg = NtexTransportConfig::default();
    Self::with_config(cfg.clone()).unwrap_or_else(|_| Self::make(cfg, 0, true, SsrfDnsCache::new(), Duration::from_millis(DEFAULT_DNS_CACHE_TTL_MS), None))
  }
  fn make(cfg: NtexTransportConfig, worker_count: usize, closed: bool, dns: SsrfDnsCache, pin_ttl: Duration, default_tls: Option<TlsArg>) -> Self {
    #[cfg(not(feature = "tls"))]
    let _ = default_tls;
    let (workers, handles, next_worker, worker_hasher, closed, shutdown_notify, pending_trailers) =
      (OnceLock::new(), Mutex::new(Vec::new()), AtomicUsize::new(0), FastBuildHasher::new(), Arc::new(AtomicBool::new(closed)), Arc::new(Notify::new()), Arc::new(AtomicUsize::new(0)));
    let (custom_dns_caches, next_custom_dns_id) = (Arc::new(Mutex::new(LruCache::with_capacity(CUSTOM_DNS_CACHE_CAPACITY))), Arc::new(AtomicU64::new(1)));
    #[cfg(feature = "tls")]
    return Self { cfg, worker_count, workers, handles, next_worker, worker_hasher, closed, shutdown_notify, dns, custom_dns_caches, next_custom_dns_id, pin_ttl, pending_trailers, default_tls };
    #[cfg(not(feature = "tls"))]
    Self { cfg, worker_count, workers, handles, next_worker, worker_hasher, closed, shutdown_notify, dns, custom_dns_caches, next_custom_dns_id, pin_ttl, pending_trailers }
  }
  pub fn with_config(cfg: NtexTransportConfig) -> Result<Self, HttpError> {
    if let Some(ka) = &cfg.tcp_keepalive {
      validate_tcp_keepalive(ka).map_err(|(_, msg)| HttpError::config_error(msg))?;
    }
    #[cfg(not(feature = "tls"))]
    let default_tls = (ensure!(cfg.tls.is_none(), HttpError::config_error("TLS support is disabled; enable the `tls` feature")), None).1;
    #[cfg(feature = "tls")]
    let default_tls = Some(cached_http_rustls_client_config(&cfg.tls.clone().unwrap_or_default())?);
    let (dns, pin_ttl) = match (&cfg.dns_cache, &cfg.dns_resolver) {
      (Some(d), _) => (d.clone(), cfg.pin_ttl.min(d.ttl())),
      (None, Some(r)) => (SsrfDnsCache::with_config_and_async_resolver(DnsCacheConfig { ttl: cfg.pin_ttl, ..DnsCacheConfig::default() }, Arc::clone(r.as_arc())), cfg.pin_ttl),
      (None, None) => (SsrfDnsCache::with_config(DnsCacheConfig { ttl: cfg.pin_ttl, ..DnsCacheConfig::default() }), cfg.pin_ttl),
    };
    let wc = cfg.workers.max(1);
    Ok(Self::make(cfg, wc, false, dns, pin_ttl, default_tls))
  }
  fn ensure_workers(&self) -> Result<&[mpsc::Sender<WorkerCmd>], String> {
    if let Some(ws) = self.workers.get() {
      return Ok(ws);
    }
    let mut handles = self.handles.lock().map_err(|_| "worker lock poisoned".to_owned())?;
    if let Some(ws) = self.workers.get() {
      return Ok(ws);
    }
    ensure!(!self.is_closed() && self.worker_count > 0, "transport closed".to_owned());
    let (queue_cap, max_in_flight) = (self.cfg.worker_queue_capacity.max(1), self.cfg.max_in_flight_per_worker.max(1));
    let mut senders = Vec::with_capacity(self.worker_count);
    for i in 0..self.worker_count {
      let (tx, mut rx) = mpsc::channel::<WorkerCmd>(queue_cap);
      let (dns, custom_dns_caches, next_custom_dns_id, max_pool, pin_ttl, pool_idle_timeout, pool_max_idle_per_host) =
        (self.dns.clone(), Arc::clone(&self.custom_dns_caches), Arc::clone(&self.next_custom_dns_id), self.cfg.pool_limit, self.pin_ttl, self.cfg.pool_idle_timeout, self.cfg.pool_max_idle_per_host);
      let tcp_opts = TcpSocketOptions { local_address: self.cfg.local_address, tcp_nodelay: self.cfg.tcp_nodelay, tcp_keepalive: self.cfg.tcp_keepalive };
      let (closed, shutdown_notify, pending_trailers) = (Arc::clone(&self.closed), Arc::clone(&self.shutdown_notify), Arc::clone(&self.pending_trailers));
      let h = std::thread::Builder::new()
        .name(format!("cordis-http-{i}"))
        .spawn(move || {
          ntex::rt::System::new("cordis-http", ntex::rt::DefaultRuntime).block_on(async move {
            let (pool, authority_targets) = (Rc::new(RefCell::new(LruCache::with_capacity(max_pool.max(1)))), Rc::new(RefCell::new(AuthorityTargets::default())));
            let (preconnected, next_ticket) = (Rc::new(RefCell::new(FastMap::default())), Rc::new(Cell::new(0u64)));
            let race_io_cfg = SharedCfg::new("cordis-http-race").add(IoConfig::new().set_connect_timeout(Millis::ZERO)).build();
            let trailer_registry = TrailerRegistry::with_counter(pending_trailers);
            let local_custom_dns_caches = Rc::new(RefCell::new(LruCache::with_capacity(CUSTOM_DNS_CACHE_CAPACITY)));
            let env = Rc::new(WorkerEnv {
              pool,
              authority_targets,
              preconnected,
              next_ticket,
              race_io_cfg,
              dns,
              local_custom_dns_caches,
              custom_dns_caches,
              next_custom_dns_id,
              pin_ttl,
              pool_idle_timeout,
              pool_max_idle_per_host,
              tcp_opts,
              trailer_registry,
            });
            let permits = LocalPermits::new(max_in_flight);
            let shut = shutdown_notify.notified();
            tokio::pin!(shut);
            shut.as_mut().enable();
            loop {
              if closed.load(Ordering::Acquire) {
                break;
              }
              let permit = match permits.try_acquire() {
                Some(p) => p,
                None => match crate::select_either(permits.acquire(), shut.as_mut()).await {
                  Ok(p) => p,
                  Err(()) => break,
                },
              };
              if closed.load(Ordering::Acquire) {
                drop(permit);
                break;
              }
              let Ok(Some(cmd)) = crate::select_either(rx.recv(), shut.as_mut()).await else {
                drop(permit);
                break;
              };
              match cmd {
                WorkerCmd::Fetch { url, init, header_replay, tls, tls_digest, capture_tls_info, reply } => {
                  if !reply.is_closed() {
                    let env_cl = Rc::clone(&env);
                    drop(ntex::rt::spawn(async move {
                      let _permit = permit;
                      execute_fetch(env_cl, url, init, header_replay, tls, tls_digest, capture_tls_info, reply).await;
                    }));
                  }
                }
                WorkerCmd::Shutdown => break,
              }
            }
            env.pool.borrow_mut().drain_all();
            *env.authority_targets.borrow_mut() = AuthorityTargets::default();
            env.preconnected.borrow_mut().clear();
            env.local_custom_dns_caches.borrow_mut().clear();
          });
        })
        .map_err(|e| {
          self.closed.store(true, Ordering::Release);
          self.shutdown_notify.notify_waiters();
          senders.iter().for_each(|s: &mpsc::Sender<WorkerCmd>| drop(s.try_send(WorkerCmd::Shutdown)));
          join_handles(std::mem::take(&mut *handles));
          format!("spawn worker: {e}")
        })?;
      handles.push(h);
      senders.push(tx);
    }
    let _ = self.workers.set(senders);
    Ok(self.workers.get().map_or(&[], Vec::as_slice))
  }
  fn initiate_shutdown(&self) -> Vec<JoinHandle<()>> {
    let mut handles = self.handles.lock().ok();
    if !self.closed.swap(true, Ordering::AcqRel) {
      self.shutdown_notify.notify_waiters();
      if let Some(ws) = self.workers.get() {
        ws.iter().for_each(|tx| drop(tx.try_send(WorkerCmd::Shutdown)));
      }
    }
    handles.as_mut().map_or_default(|g| std::mem::take(&mut **g))
  }
}

impl Drop for NtexHttpTransport {
  fn drop(&mut self) {
    let hs = self.initiate_shutdown();
    bail_if!(hs.is_empty());
    if let Ok(rt) = tokio::runtime::Handle::try_current() { drop(rt.spawn_blocking(move || join_handles(hs))) } else { join_handles(hs) }
  }
}

pub(super) fn request_wants_upgrade(headers: &crate::headers::HttpHeaders) -> bool {
  headers.get("upgrade").is_some_and(|v| !v.trim().is_empty())
}

fn request_has_h2_upgrade_headers(headers: &crate::headers::HttpHeaders) -> bool {
  headers.contains("upgrade") || headers.get_all_iter("connection").any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("upgrade")))
}

impl NtexHttpTransport {
  pub(crate) fn fetch_with_replay(&self, url: Url, init: FetchInit, header_replay: Option<HeaderReplay>) -> FetchFuture {
    type PrepOk<'a> = (&'a [mpsc::Sender<WorkerCmd>], TlsArg, Option<[u8; 32]>, bool);
    let prep = (|| -> Result<PrepOk<'_>, HttpError> {
      ensure!(!self.is_closed() && self.worker_count > 0, net_err(&init.method, url.as_str(), "transport closed"));
      crate::client::check_abort(init.signal.as_ref())?;
      ensure!(
        !(matches!(init.http_version, HttpVersionPolicy::Http2Only | HttpVersionPolicy::Http2PriorKnowledge) && request_has_h2_upgrade_headers(&init.headers)),
        HttpError::config_error("HTTP/2 does not support protocol upgrades via Upgrade/Connection headers (RFC 9113 section 8.6)")
      );
      #[cfg(feature = "tls")]
      let (tls, tls_digest, capture_tls_info) = {
        let capture = init.tls.as_deref().or(self.cfg.tls.as_ref()).is_some_and(HttpTlsConfig::tls_info);
        let eff_ver = if init.http_version == HttpVersionPolicy::Auto && request_wants_upgrade(&init.headers) { HttpVersionPolicy::Http1Only } else { init.http_version };
        let (tls, dig) = match (init.tls.as_deref(), eff_ver) {
          (None, HttpVersionPolicy::Auto) => (Arc::clone(self.default_tls.as_ref().ok_or_else(|| net_err(&init.method, url.as_str(), "transport closed"))?), None),
          (None, ver) => {
            static DEFAULT_TLS_CFG: OnceLock<HttpTlsConfig> = OnceLock::new();
            let cfg = self.cfg.tls.as_ref().unwrap_or_else(|| DEFAULT_TLS_CFG.get_or_init(HttpTlsConfig::default));
            cached_http_rustls_client_config_for_version(cfg, ver).map(|(b, _)| (b, None))?
          }
          (Some(cfg), ver) => cached_http_rustls_client_config_for_version(cfg, ver).map(|(b, d)| (b, Some(d)))?,
        };
        (tls, dig, capture)
      };
      #[cfg(not(feature = "tls"))]
      let (tls, tls_digest, capture_tls_info) = {
        ensure!(!url.scheme().eq_ignore_ascii_case("https"), HttpError::config_error("HTTPS requests require the `tls` feature"));
        ensure!(!init.proxy.as_ref().is_some_and(|p| p.is_https()), HttpError::config_error("HTTPS proxies require the `tls` feature"));
        ensure!(init.tls.is_none(), HttpError::config_error("custom TLS configuration requires the `tls` feature"));
        ((), None, false)
      };
      let ws = self.ensure_workers().map_err(|r| net_err(&init.method, url.as_str(), r))?;
      (ensure!(!ws.is_empty(), net_err(&init.method, url.as_str(), "worker unavailable")), Ok((ws, tls, tls_digest, capture_tls_info))).1
    })();
    let (workers, tls, tls_digest, capture_tls_info) = match prep {
      Ok(v) => v,
      Err(e) => return Box::pin(async move { Err(e) }),
    };
    let ((tx, rx), n) = (oneshot::channel(), workers.len());
    let slot = if n <= 1 {
      0
    } else if init.proxy.is_none() && init.unix_socket.is_none() && url.host_str().is_none() {
      self.next_worker.fetch_add(1, Ordering::Relaxed) % n
    } else {
      let mut h = self.worker_hasher.build_hasher();
      init.unix_socket.as_deref().into_iter().for_each(|p| p.hash(&mut h));
      init.proxy.as_ref().into_iter().for_each(|p| ((p.scheme(), p.port()).hash(&mut h), crate::hash_ascii_lower(p.host(), &mut h)).1);
      init.dns_resolver.as_ref().into_iter().for_each(|r| r.ptr_id().hash(&mut h));
      crate::hash_ascii_lower(url.scheme(), &mut h);
      url.host_str().into_iter().for_each(|host| crate::hash_ascii_lower(host, &mut h));
      url.port_or_known_default().unwrap_or(0).hash(&mut h);
      (h.finish() as usize) % n
    };
    let signal = init.signal.clone();
    let req_timeout = init.headers_timeout.filter(|&ms| ms > 0);
    let method_for_err = (signal.is_some() || req_timeout.is_some()).then(|| init.method.clone());
    let url_for_err = req_timeout.map(|_| sanitize_parsed_url(&url));
    match workers[slot].try_send(WorkerCmd::Fetch { url, init, header_replay, tls, tls_digest, capture_tls_info, reply: tx }) {
      Ok(()) => {
        if signal.is_none() && req_timeout.is_none() {
          Box::pin(async move { rx.await.unwrap_or_else(|_| Err(net_err("GET", "", "worker dropped reply"))) })
        } else {
          let to_spec = req_timeout.map(|ms| (Duration::from_millis(ms), ms));
          Box::pin(async move {
            let m = method_for_err.as_deref().unwrap_or("GET");
            let u = url_for_err.as_deref().unwrap_or("");
            race_timeout_and_abort(rx, to_spec, signal.as_ref(), m, u, tokio::time::timeout).await?.unwrap_or_else(|_| Err(net_err(m, u, "worker dropped reply")))
          })
        }
      }
      Err(mpsc::error::TrySendError::Closed(WorkerCmd::Fetch { url, init, .. })) => Box::pin(async move { Err(net_err(&init.method, url.as_str(), "worker unavailable")) }),
      Err(mpsc::error::TrySendError::Full(cmd)) => {
        let worker_tx = workers[slot].clone();
        let headers_dl = req_timeout.and_then(|ms| Instant::now().checked_add(Duration::from_millis(ms)));
        let m_owned = method_for_err.unwrap_or_else(|| match &cmd {
          WorkerCmd::Fetch { init, .. } => init.method.clone(),
          WorkerCmd::Shutdown => std::borrow::Cow::Borrowed("GET"),
        });
        let u_owned = url_for_err.unwrap_or_else(|| match &cmd {
          WorkerCmd::Fetch { url, .. } => sanitize_parsed_url(url),
          WorkerCmd::Shutdown => String::new(),
        });
        Box::pin(async move {
          let rem_to = || remaining_deadline_timeout(headers_dl, req_timeout, &m_owned, || std::borrow::Cow::Borrowed(u_owned.as_str()));
          race_timeout_and_abort(worker_tx.send(cmd), rem_to()?, signal.as_ref(), &m_owned, &u_owned, tokio::time::timeout).await?.map_err(|_| net_err(&m_owned, &u_owned, "worker unavailable"))?;
          race_timeout_and_abort(rx, rem_to()?, signal.as_ref(), &m_owned, &u_owned, tokio::time::timeout).await?.unwrap_or_else(|_| Err(net_err(&m_owned, &u_owned, "worker dropped reply")))
        })
      }
      Err(mpsc::error::TrySendError::Closed(WorkerCmd::Shutdown)) => Box::pin(async move { Err(net_err("GET", "", "worker unavailable")) }),
    }
  }
}

pub(super) fn remaining_deadline_timeout<'a>(
  dl: Option<Instant>, req_timeout: Option<u64>, method: &str, url: impl FnOnce() -> std::borrow::Cow<'a, str>,
) -> Result<Option<(Duration, u64)>, HttpError> {
  let Some((dl, ms)) = dl.zip(req_timeout) else { return Ok(None) };
  dl.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()).map(|rem| Some((rem, ms))).ok_or_else(|| HttpError::timeout(method, &url(), ms))
}

pub(super) async fn race_timeout_and_abort<F: Future<Output = T>, T, TF: Future<Output = Result<T, E>>, E>(
  fut: F, to_spec: Option<(Duration, u64)>, sig: Option<&AbortSignal>, m: &str, u: &str, timeout_fn: impl FnOnce(Duration, F) -> TF,
) -> Result<T, HttpError> {
  let timed = async { if let Some((dur, ms)) = to_spec { timeout_fn(dur, fut).await.map_err(|_| HttpError::timeout(m, u, ms)) } else { Ok(fut.await) } };
  let Some(s) = sig else { return timed.await };
  crate::select_either(timed, s.aborted_with_reason()).await.unwrap_or_else(|r| Err(HttpError::aborted(r)))
}

impl HttpTransport for NtexHttpTransport {
  fn fetch(&self, url: Url, init: FetchInit) -> FetchFuture {
    self.fetch_with_replay(url, init, None)
  }
  fn close(&self) {
    join_handles(self.initiate_shutdown())
  }
  fn close_async(&self) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    let hs = self.initiate_shutdown();
    Box::pin(async move { drop(tokio::task::spawn_blocking(move || join_handles(hs)).await) })
  }
  fn as_any(&self) -> Option<&dyn std::any::Any> {
    Some(self)
  }
}
