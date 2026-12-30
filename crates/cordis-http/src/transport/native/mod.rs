mod connect;
mod errors;
mod pool;

use connect::PreconnectGuard;
pub use connect::{HAPPY_EYEBALLS_DELAY, happy_eyeballs_race, interleave_addrs};
pub(super) use connect::{connect_tcp_with_options, filter_addrs_for_local_address};
use errors::{classify_client_error, classify_io_error, classify_payload_error, classify_ssrf_error, net_err};
pub(super) use pool::TcpSocketOptions;
use pool::{AuthorityKeyRef, AuthorityTargets, ClientPoolKeyRef, PoolKeyBase, WorkerEnv, build_dedicated_client, get_or_build_client};

use super::proxy_wire::TlsArg;
use super::trailer_wire::{INTERNAL_TRAILER_ID_HEADER, PendingReqTrailers, TrailerRegistry, TrailersRx, parse_trailer_id};
use super::{FetchFuture, FetchInit, HttpTransport};
use crate::body::{HttpResponse, HttpVersion, RequestBody, ResponseBody, TrailersFuture, bytes_to_native, native_to_bytes, ready_trailers};
use crate::lru::LruCache;
use crate::security::{DEFAULT_DNS_CACHE_TTL_MS, DnsCacheConfig, HttpTlsConfig, SSRF_BLOCKED_PREFIX, SsrfDnsCache, is_blocked_ip};
#[cfg(feature = "tls")]
use crate::security::{cached_http_rustls_client_config, cached_http_rustls_client_config_for_version, validated_tls_cache_builds, validated_tls_cache_hits, validated_tls_cache_len};
use crate::settings::{DEFAULT_POOL_IDLE_TIMEOUT_MS, DEFAULT_POOL_MAX_IDLE_PER_HOST, HttpVersionPolicy, TcpKeepaliveConfig, duration_to_ms, validate_tcp_keepalive};
use crate::{AsciiStr, error::HttpError, error::HttpErrorCode, headers::HttpHeaders, url::sanitize_parsed_url, url::sanitize_parsed_url_owned};
use cordis_core::AbortSignal;
use futures_util::{FutureExt, StreamExt, future, stream};
use ntex::client::{Client, error::ClientError};
use ntex::http::{Method, header::CONNECTION, header::CONTENT_LENGTH, header::HOST, header::HeaderValue, header::PROXY_AUTHORIZATION, header::TRANSFER_ENCODING};
use ntex::io::IoConfig;
use ntex::{SharedCfg, time::Millis, time::timeout, util::Bytes as NtexBytes};
#[cfg(feature = "tls")]
use rustls::ClientConfig as RustlsClientConfig;
use std::{
  cell::Cell, cell::RefCell, collections::HashMap, collections::hash_map::RandomState, future::Future, hash::BuildHasher, hash::Hash, hash::Hasher, io, net::IpAddr, net::SocketAddr, pin::Pin, rc::Rc,
  sync::Arc, sync::Mutex, sync::OnceLock, sync::atomic::AtomicBool, sync::atomic::AtomicUsize, sync::atomic::Ordering, thread::JoinHandle, time::Duration, time::Instant,
};
use tokio::sync::{Notify, Semaphore, mpsc, oneshot};
use url::Url;
const INLINE_BODY_LIMIT: usize = 64 * 1024;
const DEFAULT_WORKER_QUEUE_CAPACITY: usize = 1024;
const DEFAULT_MAX_IN_FLIGHT_PER_WORKER: usize = 256;
fn join_handles(hs: Vec<JoinHandle<()>>) {
  hs.into_iter().for_each(|h| drop(h.join()))
}
#[allow(clippy::large_enum_variant)]
enum WorkerCmd {
  Fetch { url: Url, init: FetchInit, tls: TlsArg, tls_digest: Option<[u8; 32]>, reply: oneshot::Sender<Result<HttpResponse, HttpError>> },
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
}
pub struct NtexHttpTransport {
  cfg: NtexTransportConfig,
  worker_count: usize,
  workers: OnceLock<Vec<mpsc::Sender<WorkerCmd>>>,
  handles: Mutex<Vec<JoinHandle<()>>>,
  next_worker: AtomicUsize,
  worker_hasher: RandomState,
  closed: Arc<AtomicBool>,
  shutdown_notify: Arc<Notify>,
  dns: SsrfDnsCache,
  pin_ttl: Duration,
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
  tls_stat!(tls_cache_len => validated_tls_cache_len: usize, tls_cache_builds => validated_tls_cache_builds: u64, tls_cache_hits => validated_tls_cache_hits: u64);
  pub fn new() -> Self {
    let cfg = NtexTransportConfig::default();
    Self::with_config(cfg.clone()).unwrap_or_else(|_| Self::make(cfg, 0, true, SsrfDnsCache::new(), Duration::from_millis(DEFAULT_DNS_CACHE_TTL_MS), None))
  }
  fn make(cfg: NtexTransportConfig, worker_count: usize, closed: bool, dns: SsrfDnsCache, pin_ttl: Duration, default_tls: Option<TlsArg>) -> Self {
    #[cfg(not(feature = "tls"))]
    let _ = default_tls;
    let (workers, handles, next_worker, worker_hasher, closed, shutdown_notify) =
      (OnceLock::new(), Mutex::new(Vec::new()), AtomicUsize::new(0), RandomState::new(), Arc::new(AtomicBool::new(closed)), Arc::new(Notify::new()));
    #[cfg(feature = "tls")]
    return Self { cfg, worker_count, workers, handles, next_worker, worker_hasher, closed, shutdown_notify, dns, pin_ttl, default_tls };
    #[cfg(not(feature = "tls"))]
    Self { cfg, worker_count, workers, handles, next_worker, worker_hasher, closed, shutdown_notify, dns, pin_ttl }
  }
  pub fn with_config(cfg: NtexTransportConfig) -> Result<Self, HttpError> {
    if let Some(ka) = &cfg.tcp_keepalive {
      validate_tcp_keepalive(ka).map_err(|(_, msg)| HttpError::config_error(msg))?;
    }
    #[cfg(not(feature = "tls"))]
    let default_tls = (ensure!(cfg.tls.is_none(), HttpError::config_error("TLS support is disabled; enable the `tls` feature")), None).1;
    #[cfg(feature = "tls")]
    let default_tls = Some(cached_http_rustls_client_config(&cfg.tls.clone().unwrap_or_default())?);
    let (dns, pin_ttl) = match &cfg.dns_cache {
      Some(d) => (d.clone(), cfg.pin_ttl.min(d.ttl())),
      None => (SsrfDnsCache::with_config(DnsCacheConfig { ttl: cfg.pin_ttl, ..DnsCacheConfig::default() }), cfg.pin_ttl),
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
      let (dns, max_pool, pin_ttl, pool_idle_timeout, pool_max_idle_per_host) = (self.dns.clone(), self.cfg.pool_limit, self.pin_ttl, self.cfg.pool_idle_timeout, self.cfg.pool_max_idle_per_host);
      let tcp_opts = TcpSocketOptions { local_address: self.cfg.local_address, tcp_nodelay: self.cfg.tcp_nodelay, tcp_keepalive: self.cfg.tcp_keepalive };
      let (closed, shutdown_notify) = (Arc::clone(&self.closed), Arc::clone(&self.shutdown_notify));
      let h = std::thread::Builder::new()
        .name(format!("cordis-http-{i}"))
        .spawn(move || {
          ntex::rt::System::new("cordis-http", ntex::rt::DefaultRuntime).block_on(async move {
            let (pool, authority_targets) = (Rc::new(RefCell::new(LruCache::with_capacity(max_pool.max(1)))), Rc::new(RefCell::new(AuthorityTargets::default())));
            let (preconnected, next_ticket) = (Rc::new(RefCell::new(HashMap::new())), Rc::new(Cell::new(0u64)));
            let race_io_cfg = SharedCfg::new("cordis-http-race").add(IoConfig::new().set_connect_timeout(Millis::ZERO)).build();
            let trailer_registry = TrailerRegistry::default();
            let env = WorkerEnv { pool, authority_targets, preconnected, next_ticket, race_io_cfg, dns, pin_ttl, pool_idle_timeout, pool_max_idle_per_host, tcp_opts, trailer_registry };
            let sem = Arc::new(Semaphore::new(max_in_flight));
            loop {
              let shut = shutdown_notify.notified();
              tokio::pin!(shut);
              shut.as_mut().enable();
              if closed.load(Ordering::Acquire) {
                break;
              }
              let permit = match crate::select_either(Arc::clone(&sem).acquire_owned(), shut.as_mut()).await {
                Ok(Ok(p)) => p,
                _ => break,
              };
              let shut2 = shutdown_notify.notified();
              tokio::pin!(shut2);
              shut2.as_mut().enable();
              if closed.load(Ordering::Acquire) {
                drop(permit);
                break;
              }
              let cmd = match crate::select_either(rx.recv(), shut2.as_mut()).await {
                Ok(Some(cmd)) => cmd,
                _ => {
                  drop(permit);
                  break;
                }
              };
              match cmd {
                WorkerCmd::Fetch { url, init, tls, tls_digest, reply } => {
                  if !reply.is_closed() {
                    let env_cl = env.clone();
                    drop(ntex::rt::spawn(async move {
                      let _permit = permit;
                      execute_fetch(env_cl, url, init, tls, tls_digest, reply).await;
                    }));
                  }
                }
                WorkerCmd::Shutdown => break,
              }
            }
            env.pool.borrow_mut().drain_all();
            *env.authority_targets.borrow_mut() = AuthorityTargets::default();
            env.preconnected.borrow_mut().clear();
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
impl HttpTransport for NtexHttpTransport {
  fn fetch(&self, url: Url, init: FetchInit) -> FetchFuture {
    type PrepOk<'a> = (&'a [mpsc::Sender<WorkerCmd>], TlsArg, Option<[u8; 32]>);
    let prep = (|| -> Result<PrepOk<'_>, HttpError> {
      ensure!(!self.is_closed() && self.worker_count > 0, net_err(&init.method, url.as_str(), "transport closed"));
      crate::client::check_abort(init.signal.as_ref())?;
      #[cfg(feature = "tls")]
      let (tls, tls_digest) = match (init.tls.as_deref(), init.http_version) {
        (None, HttpVersionPolicy::Auto) => (Arc::clone(self.default_tls.as_ref().ok_or_else(|| net_err(&init.method, url.as_str(), "transport closed"))?), None),
        (None, ver) => {
          static DEFAULT_TLS_CFG: OnceLock<HttpTlsConfig> = OnceLock::new();
          let cfg = self.cfg.tls.as_ref().unwrap_or_else(|| DEFAULT_TLS_CFG.get_or_init(HttpTlsConfig::default));
          cached_http_rustls_client_config_for_version(cfg, ver).map(|(b, _)| (b, None))?
        }
        (Some(cfg), ver) => cached_http_rustls_client_config_for_version(cfg, ver).map(|(b, d)| (b, Some(d)))?,
      };
      #[cfg(not(feature = "tls"))]
      let (tls, tls_digest) = {
        ensure!(!url.scheme().eq_ignore_ascii_case("https"), HttpError::config_error("HTTPS requests require the `tls` feature"));
        ensure!(!init.proxy.as_ref().is_some_and(|p| p.is_https), HttpError::config_error("HTTPS proxies require the `tls` feature"));
        ensure!(init.tls.is_none(), HttpError::config_error("custom TLS configuration requires the `tls` feature"));
        ((), None)
      };
      let ws = self.ensure_workers().map_err(|r| net_err(&init.method, url.as_str(), r))?;
      (ensure!(!ws.is_empty(), net_err(&init.method, url.as_str(), "worker unavailable")), Ok((ws, tls, tls_digest))).1
    })();
    let (workers, tls, tls_digest) = match prep {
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
      init.proxy.as_ref().into_iter().for_each(|p| ((p.is_https, p.port).hash(&mut h), crate::hash_ascii_lower(&p.host, &mut h)).1);
      crate::hash_ascii_lower(url.scheme(), &mut h);
      url.host_str().into_iter().for_each(|host| crate::hash_ascii_lower(host, &mut h));
      url.port_or_known_default().unwrap_or(0).hash(&mut h);
      (h.finish() as usize) % n
    };
    let signal = init.signal.clone();
    let req_timeout = init.headers_timeout.filter(|&ms| ms > 0);
    let method_for_err = (signal.is_some() || req_timeout.is_some()).then(|| init.method.clone());
    let url_for_err = req_timeout.map(|_| sanitize_parsed_url(&url));
    let worker_tx = workers[slot].clone();
    async fn race_caller<F: Future<Output = T>, T>(fut: F, to_spec: Option<(Duration, u64)>, sig: Option<&AbortSignal>, m: &str, u: &str) -> Result<T, HttpError> {
      let timed = async { if let Some((dur, ms)) = to_spec { tokio::time::timeout(dur, fut).await.map_err(|_| HttpError::timeout(m, u, ms)) } else { Ok(fut.await) } };
      let Some(s) = sig else { return timed.await };
      crate::select_either(timed, s.aborted_with_reason()).await.unwrap_or_else(|r| Err(HttpError::aborted(r)))
    }
    match worker_tx.try_send(WorkerCmd::Fetch { url, init, tls, tls_digest, reply: tx }) {
      Ok(()) => {
        if signal.is_none() && req_timeout.is_none() {
          Box::pin(async move { rx.await.unwrap_or_else(|_| Err(net_err("GET", "", "worker dropped reply"))) })
        } else {
          let to_spec = req_timeout.map(|ms| (Duration::from_millis(ms), ms));
          Box::pin(async move {
            let m = method_for_err.as_deref().unwrap_or("GET");
            let u = url_for_err.as_deref().unwrap_or("");
            race_caller(rx, to_spec, signal.as_ref(), m, u).await?.unwrap_or_else(|_| Err(net_err(m, u, "worker dropped reply")))
          })
        }
      }
      Err(mpsc::error::TrySendError::Closed(WorkerCmd::Fetch { url, init, .. })) => Box::pin(async move { Err(net_err(&init.method, url.as_str(), "worker unavailable")) }),
      Err(mpsc::error::TrySendError::Full(cmd)) => {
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
          let rem_to = || -> Result<Option<(Duration, u64)>, HttpError> {
            let Some((dl, ms)) = headers_dl.zip(req_timeout) else { return Ok(None) };
            dl.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()).map(|rem| Some((rem, ms))).ok_or_else(|| HttpError::timeout(m_owned.as_ref(), &u_owned, ms))
          };
          race_caller(worker_tx.send(cmd), rem_to()?, signal.as_ref(), &m_owned, &u_owned).await?.map_err(|_| net_err(&m_owned, &u_owned, "worker unavailable"))?;
          race_caller(rx, rem_to()?, signal.as_ref(), &m_owned, &u_owned).await?.unwrap_or_else(|_| Err(net_err(&m_owned, &u_owned, "worker dropped reply")))
        })
      }
      Err(mpsc::error::TrySendError::Closed(WorkerCmd::Shutdown)) => Box::pin(async move { Err(net_err("GET", "", "worker unavailable")) }),
    }
  }
  fn close(&self) {
    join_handles(self.initiate_shutdown())
  }
  fn close_async(&self) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    let hs = self.initiate_shutdown();
    Box::pin(async move { drop(tokio::task::spawn_blocking(move || join_handles(hs)).await) })
  }
}
async fn race_body_cancel<T>(
  fut: impl Future<Output = T>, abort_fut: &mut Option<Pin<Box<dyn Future<Output = String> + Send>>>, body_sleep: &mut Option<Pin<Box<tokio::time::Sleep>>>, bt: Option<u64>, method: &str, url: &str,
) -> Result<T, HttpError> {
  futures_util::pin_mut!(fut);
  future::poll_fn(|cx| match (abort_fut.as_mut().map(|ab| ab.as_mut().poll(cx)), body_sleep.as_mut().is_some_and(|sl| sl.as_mut().poll(cx).is_ready())) {
    (Some(std::task::Poll::Ready(r)), _) => std::task::Poll::Ready(Err(HttpError::aborted(r))),
    (_, true) => std::task::Poll::Ready(Err(HttpError::timeout(method, url, bt.unwrap_or(0)))),
    _ => fut.as_mut().poll(cx).map(Ok),
  })
  .await
}
async fn run_with_timeout_and_abort<F: Future<Output = T>, T>(fut: F, to_spec: Option<(Duration, u64)>, sig: Option<&AbortSignal>, m: &str, u: &str) -> Result<T, HttpError> {
  let timed = async { if let Some((dur, ms)) = to_spec { timeout(dur, fut).await.map_err(|_| HttpError::timeout(m, u, ms)) } else { Ok(fut.await) } };
  let Some(s) = sig else { return timed.await };
  crate::select_either(timed, s.aborted_with_reason()).await.unwrap_or_else(|r| Err(HttpError::aborted(r)))
}
async fn execute_fetch(env: WorkerEnv, url: Url, mut init: FetchInit, tls: TlsArg, tls_digest: Option<[u8; 32]>, mut reply: oneshot::Sender<Result<HttpResponse, HttpError>>) {
  let head_fut = async {
    crate::client::check_abort(init.signal.as_ref())?;
    ensure!(
      matches!(url.scheme(), "http" | "https"),
      if init.block_private_ips {
        HttpError::policy_denied(format!("{SSRF_BLOCKED_PREFIX} disallowed target scheme"))
      } else {
        HttpError::config_error(format!("unsupported URL scheme '{}'", url.scheme()))
      }
    );
    let is_https = url.scheme().eq_ignore_ascii_case("https");
    ensure!(!(init.http_version == HttpVersionPolicy::Http2Only && !is_https), HttpError::config_error("http2_only requires an https:// URL; use http2_prior_knowledge for cleartext h2c"));
    ensure!(
      !(init.http_version == HttpVersionPolicy::Http2PriorKnowledge && init.proxy.is_some() && !is_https),
      HttpError::config_error("http2_prior_knowledge is not supported through non-CONNECT HTTP proxies")
    );
    let tcp_opts = TcpSocketOptions {
      local_address: init.local_address.or(env.tcp_opts.local_address),
      tcp_nodelay: init.tcp_nodelay.or(env.tcp_opts.tcp_nodelay),
      tcp_keepalive: init.tcp_keepalive.or(env.tcp_opts.tcp_keepalive),
    };
    if let Some(ka) = &tcp_opts.tcp_keepalive {
      validate_tcp_keepalive(ka).map_err(|(_, msg)| HttpError::config_error(msg))?;
    }
    if let Some(uds) = &init.unix_socket {
      crate::settings::validate_unix_socket_path(uds, init.proxy.is_some(), tcp_opts.local_address.is_some()).map_err(HttpError::config_error)?;
      ensure!(
        !(init.block_private_ips && !init.allow_loopback),
        HttpError::policy_denied(format!("{SSRF_BLOCKED_PREFIX} unix_socket is blocked when block_private_ips is enabled without allow_loopback"))
      );
    }
    let ssrf_err = |m: &str| HttpError::policy_denied(format!("{SSRF_BLOCKED_PREFIX} {m}"));
    let resolved_pinned = if init.unix_socket.is_some() {
      None
    } else if !init.block_private_ips {
      init.pinned_addrs.take()
    } else if let Some(addrs) = init.pinned_addrs.take() {
      ensure!(!addrs.is_empty(), ssrf_err("empty pinned address list"));
      (ensure!(!addrs.iter().any(|sa| is_blocked_ip(sa.ip(), init.allow_loopback)), ssrf_err("target resolves to a blocked IP address")), Some(addrs)).1
    } else {
      let host = url.host_str().ok_or_else(|| ssrf_err("missing target host"))?;
      Some(
        env
          .dns
          .resolve_host_port_with_loopback(host, url.port_or_known_default().unwrap_or(80), init.allow_loopback)
          .await
          .map_err(|e| classify_ssrf_error(&e, &init.method, &sanitize_parsed_url(&url), false))?,
      )
    };
    ensure!(!resolved_pinned.as_ref().is_some_and(Vec::is_empty), HttpError::with_code(HttpErrorCode::DnsError, init.method.as_ref(), &sanitize_parsed_url(&url), "no addresses", None));
    let resolved_proxy_addr = match (&init.proxy, init.block_private_ips) {
      (Some(p), true) => {
        env.dns.resolve_host_port_with_loopback(&p.host, p.port, init.allow_loopback).await.map_err(|e| classify_ssrf_error(&e, &init.method, &sanitize_parsed_url(&url), true))?.into_iter().next()
      }
      _ => None,
    };
    if !init.headers.is_empty() {
      let map = init.headers.as_ntex();
      cordis_integrity::validate_authority_and_host(None, map.get_all(&HOST).map(|v| v.as_bytes())).map_err(|msg| HttpError::config_error(format!("invalid HTTP header 'host': {msg}")))?;
      let te = map.get_all(&TRANSFER_ENCODING).try_fold(0usize, |n, v| {
        let s = v.to_str().map_err(|_| HttpError::config_error("invalid Transfer-Encoding request header"))?;
        (ensure!(n == 0 && s.trim().eq_ignore_ascii_case("chunked"), HttpError::config_error("unsupported Transfer-Encoding request header")), Ok(n + 1)).1
      })?;
      let cl = map.get_all(&CONTENT_LENGTH).try_fold(0usize, |n, v| {
        let ok = v.to_str().is_ok_and(|s| cordis_integrity::parse_ascii_u64(s.as_bytes()).is_some());
        (ensure!(n == 0 && ok, HttpError::config_error(if n > 0 { "duplicate Content-Length request header" } else { "invalid Content-Length request header" })), Ok(n + 1)).1
      })?;
      ensure!(!(te > 0 && cl > 0), HttpError::config_error("conflicting Transfer-Encoding and Content-Length request headers"));
    }
    let method = Method::from_bytes(init.method.as_bytes()).map_err(|_| HttpError::config_error(format!("invalid HTTP method: {}", init.method)))?;
    let has_req_trailers = init.body.has_trailers();
    if has_req_trailers {
      init.headers.remove_ntex(&CONTENT_LENGTH);
    }
    let pending_req_trailers: Option<PendingReqTrailers> = has_req_trailers.then(|| Rc::new(RefCell::new(None)));
    let wants_close = init.keep_alive == Some(false) || init.headers.get_all_iter("connection").any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")));
    let (eff_idle_ms, eff_max_idle) = (init.pool_idle_timeout.unwrap_or_else(|| duration_to_ms(env.pool_idle_timeout)), init.pool_max_idle_per_host.unwrap_or(env.pool_max_idle_per_host));
    let force_close = has_req_trailers || (init.block_private_ips && env.pin_ttl.is_zero()) || eff_idle_ms == 0 || eff_max_idle == 0;
    let no_ka = has_req_trailers || wants_close || force_close || (init.proxy.is_some() && !is_https && !init.body.is_replayable());
    let (idle_secs, max_idle_per_host) = if no_ka { (0, 0) } else { (eff_idle_ms.div_ceil(1000).clamp(1, u16::MAX as u64) as u16, eff_max_idle) };
    let connect_timeout = init.connect_timeout.filter(|&ms| ms > 0).or_else(|| init.headers_timeout.filter(|&ms| ms > 0));
    let key_tls = if init.proxy.as_ref().is_some_and(|p| !is_https && !p.is_https) { None } else { tls_digest };
    let base = PoolKeyBase(
      key_tls,
      init.http_version,
      no_ka,
      idle_secs,
      max_idle_per_host,
      init.block_private_ips,
      init.allow_loopback,
      connect_timeout,
      if init.block_private_ips { env.dns.generation() } else { 0 },
      tcp_opts,
    );
    let key_target = init.proxy.as_ref().map(|p| (is_https, p.is_https, AsciiStr(p.host.as_str()), p.port, resolved_proxy_addr, p.auth_digest()));
    let shared_pool_key = ClientPoolKeyRef(base, key_target, None, init.unix_socket.as_deref());
    let proxy_auth = init.proxy.as_ref().filter(|_| !is_https && !init.headers.as_ntex().contains_key(&PROXY_AUTHORIZATION)).and_then(|p| p.authorization.as_deref());
    let req_timeout = init.headers_timeout.filter(|&ms| ms > 0);
    let can_retry_stale = matches!(method, Method::GET | Method::HEAD | Method::PUT | Method::DELETE | Method::OPTIONS | Method::TRACE) && init.body.is_replayable() && !wants_close && !is_https;
    let (target_host, target_port) = (url.host_str().unwrap_or(""), url.port_or_known_default().unwrap_or(if is_https { 443 } else { 80 }));
    let ka_lifetime =
      Duration::from_secs(if init.block_private_ips && !no_ka && !env.pin_ttl.is_zero() { env.pin_ttl.as_secs().clamp(1, u16::MAX as u64).min(u64::from(idle_secs)) } else { u64::from(idle_secs) });
    let send_once = |client: &Client, body: RequestBody, addr: Option<SocketAddr>, headers: Option<HttpHeaders>, fallback_headers: &HttpHeaders| {
      enum PreparedBody {
        Empty,
        Bytes(ntex::util::Bytes),
        Stream(crate::body::BoxByteStream, Option<TrailersFuture>),
        NativeStream(crate::body::BoxNativeByteStream, Option<TrailersFuture>),
      }
      let consumed_err = || {
        ClientError::Error(Rc::new(HttpError::new(
          "request stream body already consumed",
          Some(HttpErrorCode::ConfigError),
          None,
          Some(method.as_str().to_owned()),
          Some(sanitize_parsed_url(&url)),
          None,
          None,
        )))
      };
      let prepared = match body {
        RequestBody::Empty => Ok(PreparedBody::Empty),
        RequestBody::Bytes { data, .. } => Ok(PreparedBody::Bytes(bytes_to_native(data))),
        RequestBody::NativeBytes { data, .. } => Ok(PreparedBody::Bytes(data)),
        RequestBody::Stream { .. } => {
          let tr = body.take_trailers();
          body.take_stream().map(|s| PreparedBody::Stream(s, tr)).ok_or_else(consumed_err)
        }
        RequestBody::NativeStream { .. } => {
          let tr = body.take_trailers();
          body.take_native_stream().map(|s| PreparedBody::NativeStream(s, tr)).ok_or_else(consumed_err)
        }
      };
      let req_tr_slot = pending_req_trailers.clone();
      let req = client.request(method.clone(), url.as_str());
      let req = if force_close { req.force_close() } else { req };
      let mut req = if let Some(a) = addr { req.address(a) } else { req };
      if let Some(h) = headers {
        h.write_owned_to_ntex(req.headers_mut());
      } else {
        fallback_headers.write_to_ntex(req.headers_mut());
      }
      proxy_auth.and_then(|a| HeaderValue::from_bytes(a.as_bytes()).ok()).into_iter().for_each(|hv| req.headers_mut().append(PROXY_AUTHORIZATION, hv));
      (init.keep_alive == Some(false) && !req.headers().contains_key(&CONNECTION)).then(|| req.headers_mut().append(CONNECTION, HeaderValue::from_static("close")));
      async move {
        let with_trailers = |st: Pin<Box<dyn futures_util::Stream<Item = Result<NtexBytes, io::Error>>>>, tr_fut: TrailersFuture, slot: Option<PendingReqTrailers>| {
          Box::pin(stream::unfold(Some((st, Some(tr_fut), slot)), |state| async move {
            let (mut s, tr_opt, slot) = state?;
            match s.next().await {
              Some(item) => Some((item, Some((s, tr_opt, slot)))),
              None => {
                if let Some(fut) = tr_opt {
                  match fut.await {
                    Ok(Some(hdrs)) if !hdrs.is_empty() => {
                      if let Some(slot) = slot {
                        *slot.borrow_mut() = Some(hdrs);
                      }
                      None
                    }
                    Ok(_) => None,
                    Err(e) => Some((Err(io::Error::other(e)), None)),
                  }
                } else {
                  None
                }
              }
            }
          }))
        };
        match prepared? {
          PreparedBody::Empty => req.send().await,
          PreparedBody::Bytes(data) => req.send_body(data).await,
          PreparedBody::Stream(stream, None) => req.send_stream(stream.map(|r| r.map(bytes_to_native).map_err(io::Error::other))).await,
          PreparedBody::Stream(stream, Some(tr)) => req.send_stream(with_trailers(Box::pin(stream.map(|r| r.map(bytes_to_native).map_err(io::Error::other))), tr, req_tr_slot)).await,
          PreparedBody::NativeStream(stream, None) => req.send_stream(stream.map(|r| r.map_err(io::Error::other))).await,
          PreparedBody::NativeStream(stream, Some(tr)) => req.send_stream(with_trailers(Box::pin(stream.map(|r| r.map_err(io::Error::other))), tr, req_tr_slot)).await,
        }
      }
    };
    let mut resolved_pinned = resolved_pinned.map(interleave_addrs);
    if init.proxy.is_none()
      && let Some(addrs) = resolved_pinned.as_mut()
    {
      filter_addrs_for_local_address(addrs, tcp_opts.local_address).map_err(|msg| net_err(&init.method, &sanitize_parsed_url(&url), msg))?;
    }
    let headers_dl = req_timeout.and_then(|ms| Instant::now().checked_add(Duration::from_millis(ms)));
    let remaining_to = || {
      let Some((dl, ms)) = headers_dl.zip(req_timeout) else { return Ok(None) };
      dl.checked_duration_since(Instant::now()).filter(|d| !d.is_zero()).map(|rem| Some((rem, ms))).ok_or_else(|| HttpError::timeout(init.method.as_ref(), &sanitize_parsed_url(&url), ms))
    };
    let mut _preconnect_guard = None;
    let auth_key = AuthorityKeyRef(shared_pool_key, is_https, AsciiStr(target_host), target_port);
    if init.proxy.is_none()
      && let Some(addrs) = resolved_pinned.as_ref().filter(|v| v.len() > 1)
    {
      let warm = (!no_ka && init.body.is_replayable()).then(|| env.authority_targets.borrow().warm_addr(auth_key, addrs)).flatten();
      if let Some(warm_addr) = warm {
        let mut reordered = Vec::with_capacity(addrs.len());
        reordered.push(warm_addr);
        reordered.extend(addrs.iter().copied().filter(|&a| a != warm_addr));
        resolved_pinned = Some(reordered);
      } else {
        let race_to = match (connect_timeout, remaining_to()?) {
          (Some(cms), Some((rem, hms))) => {
            let cd = Duration::from_millis(cms);
            Some(if cd <= rem { (cd, cms) } else { (rem, hms) })
          }
          (Some(cms), None) => Some((Duration::from_millis(cms), cms)),
          (None, rem) => rem,
        };
        let io_cfg = env.race_io_cfg.clone();
        let (win_addr, io) = run_with_timeout_and_abort(
          happy_eyeballs_race(addrs, HAPPY_EYEBALLS_DELAY, |a| connect_tcp_with_options(a, io_cfg.clone(), tcp_opts), || io::Error::other("no addresses")),
          race_to,
          init.signal.as_ref(),
          &init.method,
          &sanitize_parsed_url(&url),
        )
        .await?
        .map_err(|e| classify_io_error(&e, &init.method, &sanitize_parsed_url(&url), connect_timeout))?;
        let ticket = env.next_ticket.get().wrapping_add(1);
        env.next_ticket.set(ticket);
        let pre_key = (win_addr, tcp_opts);
        env.preconnected.borrow_mut().entry(pre_key).or_default().push((ticket, io));
        _preconnect_guard = Some(PreconnectGuard(Rc::clone(&env.preconnected), pre_key, ticket));
        resolved_pinned = Some(vec![win_addr]);
      }
    }
    if matches!(init.body, RequestBody::Bytes { .. })
      && let RequestBody::Bytes { data, content_type } = std::mem::take(&mut init.body)
    {
      init.body = RequestBody::NativeBytes { data: bytes_to_native(data), content_type };
    }
    let addr_count = resolved_pinned.as_ref().map_or(1, Vec::len);
    let (mut last_res, mut winning_addr) = (None, None);
    for idx in 0..addr_count {
      let (attempt_to, addr, is_last) = (remaining_to()?, resolved_pinned.as_ref().map(|v| v[idx]), idx + 1 == addr_count);
      winning_addr = addr;
      let isolation = if no_ka { None } else { env.authority_targets.borrow_mut().resolve(AuthorityKeyRef(shared_pool_key, is_https, AsciiStr(target_host), target_port), addr, ka_lifetime) };
      let pool_key = ClientPoolKeyRef(shared_pool_key.0, shared_pool_key.1, isolation, shared_pool_key.3);
      let client = match &pending_req_trailers {
        Some(slot) => build_dedicated_client(&env, &init, pool_key, &tls, Rc::clone(slot)),
        None => get_or_build_client(&env, &init, pool_key, &tls),
      };
      let take_body = |b: &mut RequestBody, clone: bool| if clone { b.try_clone_replayable().unwrap_or_else(|| std::mem::take(b)) } else { std::mem::take(b) };
      let move_hdrs = is_last && !can_retry_stale;
      let owned_hdrs = move_hdrs.then(|| std::mem::take(&mut init.headers));
      let send_fut = send_once(&client, take_body(&mut init.body, !is_last || can_retry_stale), addr, owned_hdrs, &init.headers);
      let is_stale_err = |e: &ClientError| {
        matches!(e, ClientError::Connect(ntex::client::error::ConnectError::Disconnected(None)))
          || matches!(
            e,
            ClientError::Connect(ntex::client::error::ConnectError::Disconnected(Some(io_e))) | ClientError::Send(io_e)
              if matches!(io_e.kind(), io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionAborted)
          )
      };
      let res = match run_with_timeout_and_abort(send_fut, attempt_to, init.signal.as_ref(), &init.method, url.as_str()).await {
        Ok(Err(e)) if can_retry_stale && is_stale_err(&e) => {
          let retry_hdrs = is_last.then(|| std::mem::take(&mut init.headers));
          let retry_fut = send_once(&client, take_body(&mut init.body, !is_last), addr, retry_hdrs, &init.headers);
          run_with_timeout_and_abort(retry_fut, remaining_to()?, init.signal.as_ref(), &init.method, url.as_str()).await
        }
        other => other,
      };
      let try_next = !is_last && init.body.is_replayable() && matches!(&res, Ok(Err(e)) if matches!(&**e, ClientError::Connect(_)));
      last_res = Some(res);
      if !try_next {
        break;
      }
    }
    let mut resp = last_res
      .ok_or_else(|| net_err(&init.method, &sanitize_parsed_url(&url), "no target addresses attempted"))??
      .map_err(|e| classify_client_error(&e, &init.method, &sanitize_parsed_url(&url), req_timeout, connect_timeout))?;
    ensure!(
      !resp.headers().get_all(&TRANSFER_ENCODING).any(|v| !v.to_str().is_ok_and(|s| s.trim().eq_ignore_ascii_case("chunked"))),
      HttpError::with_code(HttpErrorCode::ProtocolError, init.method.as_ref(), &sanitize_parsed_url(&url), "unsupported Transfer-Encoding header", None)
    );
    use ntex::http::Version as V;
    let http_version = [(V::HTTP_09, HttpVersion::Http09), (V::HTTP_10, HttpVersion::Http10), (V::HTTP_11, HttpVersion::Http11), (V::HTTP_2, HttpVersion::Http2), (V::HTTP_3, HttpVersion::Http3)]
      .into_iter()
      .find_map(|(v, h)| (v == resp.version()).then_some(h));
    let remote_addr = if init.unix_socket.is_some() {
      None
    } else {
      winning_addr.or(resolved_proxy_addr).or_else(|| init.proxy.as_ref().and_then(|p| p.host.parse().ok().map(|ip| SocketAddr::new(ip, p.port)))).or_else(|| match url.host() {
        Some(url::Host::Ipv4(ip)) => Some(SocketAddr::new(ip.into(), target_port)),
        Some(url::Host::Ipv6(ip)) => Some(SocketAddr::new(ip.into(), target_port)),
        _ => None,
      })
    };
    let (status, status_text) = (resp.status().as_u16(), resp.status().canonical_reason().unwrap_or(""));
    let mut resp_headers = HttpHeaders::from_ntex_owned(std::mem::take(resp.headers_mut()));
    let is_upgrade = status == 101 || resp_headers.as_ntex().get_all(&CONNECTION).any(|v| v.to_str().is_ok_and(|s| s.split(',').any(|t| t.trim().eq_ignore_ascii_case("upgrade"))));
    let decl_len = resp_headers.get_ntex_first(&CONTENT_LENGTH).and_then(|v| v.trim().parse::<u64>().ok());
    let has_te = resp_headers.contains_ntex(&TRANSFER_ENCODING);
    let is_empty = method == Method::HEAD || matches!(status, 204 | 304) || (decl_len == Some(0) && !has_te);
    let h1_trailers_rx: Option<TrailersRx> = (http_version == Some(HttpVersion::Http11) && has_te && !is_empty)
      .then(|| resp_headers.remove(INTERNAL_TRAILER_ID_HEADER).and_then(|vals| vals.first().and_then(|s| parse_trailer_id(s))).and_then(|id| env.trailer_registry.take(id)))
      .flatten();
    let mut out = remote_addr.into_iter().fold(
      http_version.into_iter().fold(HttpResponse::empty(status, status_text).with_url(sanitize_parsed_url_owned(url)).with_headers(resp_headers), HttpResponse::with_version),
      HttpResponse::with_remote_addr,
    );
    out.body.set_declared_content_length(decl_len);
    let payload = resp.take_payload();
    Ok((payload, out, is_empty, is_upgrade, decl_len, h1_trailers_rx))
  };
  let Ok(head_res) = crate::select_either(head_fut, reply.closed()).await else { return };
  let (mut payload, mut out, is_empty, is_upgrade, decl_len, h1_trailers_rx) = match head_res {
    Ok(v) => v,
    Err(e) => return drop(reply.send(Err(e))),
  };
  let rx_to_trailers_fut = |rx: TrailersRx| -> TrailersFuture { Box::pin(async move { rx.await.unwrap_or(Ok(None)) }) };
  bail_if!(is_empty, drop(reply.send(Ok(out))));
  let upgrade_done = |len: u64| is_upgrade && decl_len.is_some_and(|n| len >= n);
  let inline_cap = init.max_body_bytes.map_or(INLINE_BODY_LIMIT, |m| m.min(INLINE_BODY_LIMIT));
  let (mut chunks, mut buffered_len, mut eof, mut immediate_err) = (Vec::<NtexBytes>::new(), 0usize, false, None);
  loop {
    match payload.next().now_or_never() {
      None => break,
      Some(None) => break eof = true,
      Some(Some(Ok(c))) if !c.is_empty() => {
        buffered_len = buffered_len.saturating_add(c.len());
        chunks.push(c);
        let done = upgrade_done(buffered_len as u64);
        if done || buffered_len > inline_cap {
          break eof = done;
        }
      }
      Some(Some(Ok(_))) => {}
      Some(Some(Err(e))) => break immediate_err = Some(classify_payload_error(&e, &init.method, &out.url, init.body_timeout)),
    }
  }
  let set_body = |out: &mut HttpResponse, mut b: ResponseBody| (b.set_declared_content_length(decl_len), out.body = b).1;
  if eof && immediate_err.is_none() {
    match chunks.len() {
      0 => {}
      1 => set_body(&mut out, ResponseBody::from_bytes(native_to_bytes(chunks.pop().unwrap_or_default()))),
      _ => set_body(&mut out, ResponseBody::from_bytes(chunks.into_iter().fold(bytes::BytesMut::with_capacity(buffered_len), |mut f, c| (f.extend_from_slice(&c), f).1).freeze())),
    }
    if let Some(rx) = h1_trailers_rx {
      out.body.set_trailers(rx_to_trailers_fut(rx));
    } else if let Some(h2_tr) = payload.take_trailers().filter(|m| !m.is_empty()) {
      out.body.set_trailers(ready_trailers(Some(HttpHeaders::from_ntex_owned(h2_tr))));
    }
    return drop(reply.send(Ok(out)));
  }
  let buf_stream = |cs: Vec<NtexBytes>| stream::iter(cs.into_iter().map(|b| Ok(native_to_bytes(b))));
  if let Some(err) = immediate_err {
    return (set_body(&mut out, ResponseBody::from_stream(buf_stream(chunks).chain(stream::once(async move { Err(err) })))), drop(reply.send(Ok(out)))).1;
  }
  let (tx, rx) = mpsc::channel::<Result<NtexBytes, HttpError>>(16);
  let terminal_err: Arc<Mutex<Option<HttpError>>> = Arc::new(Mutex::new(None));
  let rx_stream = stream::unfold((rx, Some(Arc::clone(&terminal_err))), |(mut rx, err_slot)| async move {
    match rx.recv().await {
      Some(item) => Some((item.map(native_to_bytes), (rx, err_slot))),
      None => err_slot.and_then(|s| s.lock().ok().and_then(|mut g| g.take())).map(|e| (Err(e), (rx, None))),
    }
  });
  set_body(&mut out, if chunks.is_empty() { ResponseBody::from_stream(rx_stream) } else { ResponseBody::from_stream(buf_stream(chunks).chain(rx_stream)) });
  let mut h2_trailers_tx = None;
  if let Some(rx) = h1_trailers_rx {
    out.body.set_trailers(rx_to_trailers_fut(rx));
  } else if matches!(payload, ntex::http::Payload::H2(_)) {
    let (ttx, trx) = oneshot::channel();
    out.body.set_trailers(rx_to_trailers_fut(trx));
    h2_trailers_tx = Some(ttx);
  }
  let url_str = out.url.clone();
  bail_if!(reply.send(Ok(out)).is_err());
  struct StreamFinishGuard {
    terminal_err: Arc<Mutex<Option<HttpError>>>,
    method: std::borrow::Cow<'static, str>,
    url: String,
    finished: bool,
  }
  impl Drop for StreamFinishGuard {
    fn drop(&mut self) {
      if !self.finished
        && let Ok(mut g) = self.terminal_err.lock()
        && g.is_none()
      {
        *g = Some(net_err(&self.method, &self.url, "transport closed"));
      }
    }
  }
  let mut finish_guard = StreamFinishGuard { terminal_err: Arc::clone(&terminal_err), method: init.method, url: url_str, finished: false };
  let bt = init.body_timeout.filter(|&ms| ms > 0);
  let mut body_sleep = bt.map(|ms| Box::pin(tokio::time::sleep(Duration::from_millis(ms))));
  let mut abort_fut = init.signal.map(|s| Box::pin(async move { s.aborted_with_reason().await }) as Pin<Box<dyn Future<Output = String> + Send>>);
  let mut sent_len = buffered_len as u64;
  loop {
    let permit = match race_body_cancel(tx.reserve(), &mut abort_fut, &mut body_sleep, bt, &finish_guard.method, &finish_guard.url).await {
      Ok(Ok(p)) => p,
      Ok(Err(_)) => {
        finish_guard.finished = true;
        break;
      }
      Err(err) => {
        finish_guard.finished = true;
        if let Some(ttx) = h2_trailers_tx.take() {
          let _ = ttx.send(Err(err.clone()));
        }
        if let Err(mpsc::error::TrySendError::Full(Err(e))) = tx.try_send(Err(err)) {
          let _ = terminal_err.lock().map(|mut g| *g = Some(e));
        }
        return;
      }
    };
    match race_body_cancel(async { crate::select_either(payload.next(), tx.closed()).await.ok() }, &mut abort_fut, &mut body_sleep, bt, &finish_guard.method, &finish_guard.url).await {
      Ok(None | Some(None)) => {
        finish_guard.finished = true;
        if let Some(ttx) = h2_trailers_tx.take() {
          let tr = payload.take_trailers().filter(|m| !m.is_empty()).map(HttpHeaders::from_ntex_owned);
          let _ = ttx.send(Ok(tr));
        }
        break;
      }
      Ok(Some(Some(Ok(b)))) if !b.is_empty() => {
        sent_len = sent_len.saturating_add(b.len() as u64);
        permit.send(Ok(b));
        if upgrade_done(sent_len) {
          finish_guard.finished = true;
          break;
        }
      }
      Ok(Some(Some(Ok(_)))) => {}
      Ok(Some(Some(Err(e)))) => {
        finish_guard.finished = true;
        let http_err = classify_payload_error(&e, &finish_guard.method, &finish_guard.url, bt);
        if let Some(ttx) = h2_trailers_tx.take() {
          let _ = ttx.send(Err(http_err.clone()));
        }
        return permit.send(Err(http_err));
      }
      Err(e) => {
        finish_guard.finished = true;
        if let Some(ttx) = h2_trailers_tx.take() {
          let _ = ttx.send(Err(e.clone()));
        }
        return permit.send(Err(e));
      }
    }
  }
}
