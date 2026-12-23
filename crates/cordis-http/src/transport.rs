//! `HttpTransport` trait, `WasmStubTransport`, and native `NtexHttpTransport` (HTTP/HTTPS).

use std::future::Future;
use std::pin::Pin;
use url::Url;

use crate::body::HttpResponse;
use crate::types::{FetchInit, HttpError};

pub type FetchFuture = Pin<Box<dyn Future<Output = Result<HttpResponse, HttpError>> + Send>>;

pub trait HttpTransport: Send + Sync + 'static {
  fn fetch(&self, url: Url, init: FetchInit) -> FetchFuture;
  fn close(&self) {}
  fn close_async(&self) -> Pin<Box<dyn Future<Output = ()> + Send>> {
    self.close();
    Box::pin(std::future::ready(()))
  }
}

#[derive(Debug, Default, Clone, Copy)]
pub struct WasmStubTransport;
impl HttpTransport for WasmStubTransport {
  fn fetch(&self, url: Url, init: FetchInit) -> FetchFuture {
    Box::pin(async move { Err(HttpError::network(init.method, url.as_str(), "unavailable on wasm32", None)) })
  }
}

#[cfg(not(target_arch = "wasm32"))]
mod native {
  use std::cell::RefCell;
  use std::future::Future;
  use std::io;
  use std::net::{IpAddr, SocketAddr, ToSocketAddrs};
  use std::pin::Pin;
  use std::rc::Rc;
  #[cfg(feature = "tls")]
  use std::sync::Arc;
  use std::sync::Mutex;
  use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
  use std::thread::JoinHandle;
  use std::time::{Duration, Instant};

  use bytes::Bytes;
  use futures_util::{StreamExt, future};
  use ntex::client::{Client, ClientConfig, error::ClientError};
  use ntex::connect::{Connect, ConnectError};
  use ntex::http::Method;
  use ntex::io::{Base, Io, IoConfig};
  use ntex::service::{Ctx, Service};
  use ntex::time::{Millis, timeout};
  #[cfg(feature = "tls")]
  use ntex::tls::rustls::TlsConnector;
  use ntex::util::Bytes as NtexBytes;
  use ntex::{Error as NtexError, SharedCfg};
  #[cfg(feature = "tls")]
  use rustls::ClientConfig as RustlsClientConfig;
  use tokio::sync::{mpsc, oneshot};
  use url::Url;

  use super::{FetchFuture, HttpTransport};
  use crate::LruCache;
  use crate::body::{HttpResponse, RequestBody};
  use crate::config::{HttpHeaders, RedirectMode, is_valid_http_field_value, is_valid_http_token, sanitize_parsed_url};
  use crate::ssrf::{HttpTlsConfig, SSRF_BLOCKED_PREFIX, SsrfDnsCache, is_blocked_ip};
  #[cfg(feature = "tls")]
  use crate::ssrf::{cached_http_rustls_client_config, validated_tls_cache_builds, validated_tls_cache_hits, validated_tls_cache_len};
  use crate::types::{FetchInit, HttpError, abort_reason_to_error};

  const DEFAULT_CLIENT_POOL_LIMIT: usize = 64;
  const DEFAULT_WORKERS: usize = 2;

  #[cfg(feature = "tls")]
  type TlsArg = Arc<RustlsClientConfig>;
  #[cfg(not(feature = "tls"))]
  type TlsArg = ();

  fn net_err(m: &str, u: &str, r: impl Into<String>) -> HttpError {
    HttpError::network(m, u, r, None)
  }

  async fn resolve_addrs(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
      return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let h = host.to_owned();
    ntex::rt::spawn_blocking(move || (h.as_str(), port).to_socket_addrs().map(Iterator::collect)).await.map_err(|e| io::Error::other(e.to_string()))?
  }

  fn build_ntex_client<C: Service<SharedCfg, Connect<ntex::url::Url>, Res = Io<Base>, Error = NtexError<ConnectError>> + Clone + 'static>(
    conn: C, #[allow(unused_variables)] tls: &TlsArg, tag: &'static str,
  ) -> Client {
    let cfg = SharedCfg::new(tag).add(ClientConfig::new().set_response_timeout(Millis::ZERO)).add(IoConfig::new().set_connect_timeout(Millis::ZERO)).build();
    let builder = Client::builder().connector(conn.clone());
    #[cfg(feature = "tls")]
    let builder = builder.tls_connector(TlsConnector::from(Arc::clone(tls)).connector(conn));
    builder.build(cfg)
  }

  fn validate_request_headers(headers: &HttpHeaders) -> Result<Vec<(String, String)>, HttpError> {
    headers
      .iter()
      .map(|(k, v)| {
        (is_valid_http_token(k) && is_valid_http_field_value(v) && (!k.eq_ignore_ascii_case("host") || (!v.is_empty() && !v.bytes().any(|b| b <= 0x20 || b"/?#@".contains(&b)))))
          .then(|| (k.to_owned(), v.to_owned()))
          .ok_or_else(|| HttpError::config_error(format!("invalid HTTP header '{k}'")))
      })
      .collect()
  }

  fn collect_ntex_headers(map: &ntex::http::HeaderMap) -> HttpHeaders {
    let mut h = HttpHeaders::new();
    for (k, v) in map.iter() {
      if let Ok(val) = v.to_str() {
        h.append(k.as_str().to_owned(), val.to_owned());
      }
    }
    h
  }

  #[derive(Clone)]
  struct DirectConnector {
    dns_cache: SsrfDnsCache,
    pinned: Option<Vec<SocketAddr>>,
    block_private: bool,
    allow_loopback: bool,
  }
  impl Service<SharedCfg, Connect<ntex::url::Url>> for DirectConnector {
    type Res = Io<Base>;
    type Error = NtexError<ConnectError>;
    async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
      let io_e = |e: io::Error| NtexError::from(ConnectError::Io(e));
      let addrs = if let Some(p) = &self.pinned {
        p.clone()
      } else if self.block_private {
        self
          .dns_cache
          .resolve_host_port_with_loopback(req.host(), req.port(), self.allow_loopback)
          .await
          .map_err(|e| io_e(io::Error::new(io::ErrorKind::PermissionDenied, format!("{SSRF_BLOCKED_PREFIX} {}", e.sanitized_reason()))))?
      } else {
        resolve_addrs(req.host(), req.port()).await.map_err(io_e)?
      };
      let mut last = None;
      for addr in addrs {
        match ntex::rt::tcp_connect(addr, ctx.st().clone()).await {
          Ok(io) => return Ok(io),
          Err(e) => last = Some(e),
        }
      }
      Err(io_e(last.unwrap_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no addresses"))))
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
    pub tls: Option<HttpTlsConfig>,
    pub dns_cache: Option<SsrfDnsCache>,
  }
  impl Default for NtexTransportConfig {
    fn default() -> Self {
      Self { workers: DEFAULT_WORKERS, pool_limit: DEFAULT_CLIENT_POOL_LIMIT, tls: None, dns_cache: None }
    }
  }
  impl NtexTransportConfig {
    pub fn new() -> Self {
      Self::default()
    }
    pub fn workers(mut self, w: usize) -> Self {
      self.workers = w;
      self
    }
    pub fn pool_limit(mut self, max: usize) -> Self {
      self.pool_limit = max;
      self
    }
    pub fn tls(mut self, tls: HttpTlsConfig) -> Self {
      self.tls = Some(tls);
      self
    }
    pub fn dns_cache(mut self, dns_cache: SsrfDnsCache) -> Self {
      self.dns_cache = Some(dns_cache);
      self
    }
  }

  pub struct NtexHttpTransport {
    workers: Vec<mpsc::UnboundedSender<WorkerCmd>>,
    handles: Mutex<Vec<JoinHandle<()>>>,
    next_worker: AtomicUsize,
    closed: AtomicBool,
    #[cfg(feature = "tls")]
    default_tls: Arc<RustlsClientConfig>,
    #[cfg(feature = "tls")]
    default_tls_digest: [u8; 32],
  }
  impl Default for NtexHttpTransport {
    fn default() -> Self {
      Self::new()
    }
  }
  impl NtexHttpTransport {
    pub fn new() -> Self {
      Self::with_config(NtexTransportConfig::default()).expect("default NtexHttpTransport")
    }
    pub fn with_config(cfg: NtexTransportConfig) -> Result<Self, HttpError> {
      #[cfg(not(feature = "tls"))]
      if cfg.tls.is_some() {
        return Err(HttpError::config_error("TLS support is disabled; enable the `tls` feature"));
      }
      #[cfg(feature = "tls")]
      let (default_tls, default_tls_digest) = {
        let tls_cfg = cfg.tls.unwrap_or_default();
        (cached_http_rustls_client_config(&tls_cfg)?, tls_cfg.digest())
      };
      let (dns_cache, count, max_pool) = (cfg.dns_cache.unwrap_or_default(), cfg.workers.max(1), cfg.pool_limit);
      let (mut workers, mut handles) = (Vec::with_capacity(count), Vec::with_capacity(count));
      for i in 0..count {
        let (tx, rx) = mpsc::unbounded_channel();
        let wdns = dns_cache.clone();
        #[cfg(feature = "tls")]
        let wtls: TlsArg = Arc::clone(&default_tls);
        #[cfg(not(feature = "tls"))]
        let wtls: TlsArg = ();
        handles
          .push(std::thread::Builder::new().name(format!("cordis-http-{i}")).spawn(move || run_worker(rx, max_pool, wtls, wdns)).map_err(|e| HttpError::config_error(format!("spawn worker: {e}")))?);
        workers.push(tx);
      }
      Ok(Self {
        workers,
        handles: Mutex::new(handles),
        next_worker: AtomicUsize::new(0),
        closed: AtomicBool::new(false),
        #[cfg(feature = "tls")]
        default_tls,
        #[cfg(feature = "tls")]
        default_tls_digest,
      })
    }
    pub fn worker_count(&self) -> usize {
      self.workers.len()
    }
    pub fn thread_count(&self) -> usize {
      self.workers.len()
    }
    pub fn is_closed(&self) -> bool {
      self.closed.load(Ordering::Acquire)
    }
    pub fn next_worker_slot(&self) -> usize {
      self.next_worker.fetch_add(1, Ordering::Relaxed) % self.workers.len()
    }
    #[cfg(feature = "tls")]
    pub fn tls_client_config(&self) -> &Arc<RustlsClientConfig> {
      &self.default_tls
    }
    pub fn tls_cache_len(&self) -> usize {
      #[cfg(feature = "tls")]
      return validated_tls_cache_len();
      #[cfg(not(feature = "tls"))]
      return 0;
    }
    pub fn tls_cache_builds(&self) -> u64 {
      #[cfg(feature = "tls")]
      return validated_tls_cache_builds();
      #[cfg(not(feature = "tls"))]
      return 0;
    }
    pub fn tls_cache_hits(&self) -> u64 {
      #[cfg(feature = "tls")]
      return validated_tls_cache_hits();
      #[cfg(not(feature = "tls"))]
      return 0;
    }
    fn initiate_shutdown(&self) -> Vec<JoinHandle<()>> {
      if !self.closed.swap(true, Ordering::AcqRel) {
        for tx in &self.workers {
          let _ = tx.send(WorkerCmd::Shutdown);
        }
      }
      self.handles.lock().map_or_default(|mut g| std::mem::take(&mut *g))
    }
    #[cfg(feature = "tls")]
    fn resolve_tls(&self, cfg: Option<&HttpTlsConfig>) -> Result<(Arc<RustlsClientConfig>, Option<[u8; 32]>), HttpError> {
      let Some(cfg) = cfg else {
        return Ok((Arc::clone(&self.default_tls), None));
      };
      let dig = cfg.digest();
      if dig == self.default_tls_digest {
        return Ok((Arc::clone(&self.default_tls), None));
      }
      Ok((cached_http_rustls_client_config(cfg)?, Some(dig)))
    }
  }
  impl Drop for NtexHttpTransport {
    fn drop(&mut self) {
      let hs = self.initiate_shutdown();
      if hs.is_empty() {
        return;
      }
      if let Ok(rt) = tokio::runtime::Handle::try_current() {
        rt.spawn_blocking(move || {
          for h in hs {
            let _ = h.join();
          }
        });
      } else {
        for h in hs {
          let _ = h.join();
        }
      }
    }
  }
  impl HttpTransport for NtexHttpTransport {
    fn fetch(&self, url: Url, init: FetchInit) -> FetchFuture {
      if self.is_closed() {
        return Box::pin(async move { Err(net_err(&init.method, url.as_str(), "transport closed")) });
      }
      #[cfg(feature = "tls")]
      let (tls, tls_digest): (TlsArg, Option<[u8; 32]>) = match self.resolve_tls(init.tls.as_deref()) {
        Ok(v) => v,
        Err(e) => return Box::pin(async move { Err(e) }),
      };
      #[cfg(not(feature = "tls"))]
      let (tls, tls_digest): (TlsArg, Option<[u8; 32]>) = {
        if url.scheme().eq_ignore_ascii_case("https") {
          return Box::pin(async move { Err(HttpError::config_error("HTTPS requests require the `tls` feature")) });
        }
        if init.tls.is_some() {
          return Box::pin(async move { Err(HttpError::config_error("custom TLS configuration requires the `tls` feature")) });
        }
        ((), None)
      };
      let (tx, rx) = oneshot::channel();
      let ok = self.workers[self.next_worker_slot()].send(WorkerCmd::Fetch { url: url.clone(), init: Box::new(init), tls, tls_digest, reply: tx }).is_ok();
      Box::pin(async move {
        if !ok {
          return Err(net_err("GET", url.as_str(), "worker unavailable"));
        }
        rx.await.unwrap_or_else(|_| Err(net_err("GET", url.as_str(), "worker dropped reply")))
      })
    }
    fn close(&self) {
      for h in self.initiate_shutdown() {
        let _ = h.join();
      }
    }
    fn close_async(&self) -> Pin<Box<dyn Future<Output = ()> + Send>> {
      let handles = self.initiate_shutdown();
      Box::pin(async move {
        let _ = tokio::task::spawn_blocking(move || {
          for h in handles {
            let _ = h.join();
          }
        })
        .await;
      })
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq, Hash)]
  enum ClientPoolKey {
    TlsOnly([u8; 32]),
    Pinned { host: String, port: u16, addrs: Vec<SocketAddr>, block_private: bool, allow_loopback: bool, tls_digest: Option<[u8; 32]> },
  }

  fn run_worker(mut rx: mpsc::UnboundedReceiver<WorkerCmd>, max_pool: usize, default_tls: TlsArg, dns: SsrfDnsCache) {
    ntex::rt::System::new("cordis-http", ntex::rt::DefaultRuntime).block_on(async move {
      let direct = build_ntex_client(DirectConnector { dns_cache: dns.clone(), pinned: None, block_private: false, allow_loopback: false }, &default_tls, "cordis-http-direct");
      let pool = Rc::new(RefCell::new(LruCache::<ClientPoolKey, Client>::with_capacity(max_pool.max(1))));
      while let Some(cmd) = rx.recv().await {
        match cmd {
          WorkerCmd::Fetch { url, init, tls, tls_digest, reply } => {
            let (d, p, dns) = (direct.clone(), Rc::clone(&pool), dns.clone());
            ntex::rt::spawn(async move {
              let _ = reply.send(execute_fetch(d, p, dns, url, *init, tls, tls_digest).await);
            });
          }
          WorkerCmd::Shutdown => {
            pool.borrow_mut().drain_all();
            break;
          }
        }
      }
    });
  }

  async fn validate_ssrf_target(dns: &SsrfDnsCache, url: &Url, pinned: Option<&[SocketAddr]>, block_private: bool, allow_loopback: bool) -> Result<Option<Vec<SocketAddr>>, HttpError> {
    let ssrf_err = |m: &str| HttpError::config_error(format!("{SSRF_BLOCKED_PREFIX} {m}"));
    if !block_private {
      return Ok(pinned.map(<[SocketAddr]>::to_vec));
    }
    if !matches!(url.scheme(), "http" | "https") {
      return Err(ssrf_err("disallowed target scheme"));
    }
    if let Some(addrs) = pinned {
      if addrs.is_empty() {
        return Err(ssrf_err("empty pinned address list"));
      }
      if addrs.iter().any(|sa| is_blocked_ip(sa.ip(), allow_loopback)) {
        return Err(ssrf_err("target resolves to a blocked IP address"));
      }
      return Ok(Some(addrs.to_vec()));
    }
    let host = url.host_str().ok_or_else(|| ssrf_err("missing target host"))?;
    dns.resolve_host_port_with_loopback(host, url.port_or_known_default().unwrap_or(80), allow_loopback).await.map(Some).map_err(|e| ssrf_err(&e.sanitized_reason()))
  }

  async fn execute_fetch(
    direct: Client, pool: Rc<RefCell<LruCache<ClientPoolKey, Client>>>, dns: SsrfDnsCache, url: Url, init: FetchInit, tls: TlsArg, tls_digest: Option<[u8; 32]>,
  ) -> Result<HttpResponse, HttpError> {
    let url_str = sanitize_parsed_url(&url);
    if let Some(sig) = &init.signal
      && sig.is_aborted()
    {
      return Err(HttpError::aborted(sig.reason().unwrap_or_else(|| "request aborted".into())));
    }
    let resolved_pinned = validate_ssrf_target(&dns, &url, init.pinned_addrs.as_deref(), init.block_private_ips, init.allow_loopback).await?;
    let validated = validate_request_headers(&init.headers)?;
    let method = Method::from_bytes(init.method.as_bytes()).map_err(|_| HttpError::config_error(format!("invalid HTTP method: {}", init.method)))?;
    let client = select_client(&direct, &pool, &dns, &url, &init, resolved_pinned.as_deref(), &tls, tls_digest);
    let mut req = client.request(method, url.as_str());
    for (k, v) in &validated {
      req = req.header(k.as_str(), v.as_str());
    }
    if init.keep_alive == Some(false) && !validated.iter().any(|(k, _)| k.eq_ignore_ascii_case("connection")) {
      req = req.header("connection", "close");
    }
    let req_timeout = init.headers_timeout.or(init.connect_timeout).filter(|&ms| ms > 0);
    let send_fut = async {
      match &init.body {
        RequestBody::Empty => req.send().await,
        RequestBody::Bytes { data, .. } => req.send_body(NtexBytes::copy_from_slice(data)).await,
        RequestBody::Stream { .. } => {
          let s = init.body.take_stream().ok_or(ClientError::Timeout)?;
          req.send_stream(s.map(|r| r.map(|b| NtexBytes::copy_from_slice(&b)).map_err(|e| io::Error::other(e.to_string())))).await
        }
      }
    };
    let mut resp = run_with_timeout_and_abort(send_fut, req_timeout.map(|ms| (Duration::from_millis(ms), ms)), init.signal.as_ref(), &init.method, &url_str).await?.map_err(|e| match &*e {
      ClientError::Timeout => HttpError::timeout(&init.method, &url_str, req_timeout.unwrap_or(0)),
      other if format!("{other:?}").contains("TimedOut") => HttpError::timeout(&init.method, &url_str, init.connect_timeout.unwrap_or(0)),
      other => net_err(&init.method, &url_str, other.to_string()),
    })?;
    let (status, status_text, resp_headers) = (resp.status().as_u16(), resp.status().canonical_reason().unwrap_or("").to_owned(), collect_ntex_headers(resp.headers()));
    if init.redirect == RedirectMode::Follow
      && matches!(status, 301 | 302 | 303 | 307 | 308)
      && let Some(loc) = resp_headers.get("location")
      && let Ok(next_url) = url.join(loc)
      && !matches!(next_url.scheme(), "http" | "https")
    {
      return Err(HttpError::redirect_error(&init.method, &url_str, format!("unsupported redirect scheme '{}'", next_url.scheme())));
    }
    let decl_len = resp_headers.get("content-length").and_then(|v| v.trim().parse::<u64>().ok());
    let ((tx, rx), bt, sig, m_o, u_o) = (mpsc::channel::<Result<Bytes, HttpError>>(32), init.body_timeout.filter(|&ms| ms > 0), init.signal.clone(), init.method.clone(), url_str.clone());
    let body_deadline = bt.and_then(|ms| Instant::now().checked_add(Duration::from_millis(ms)));
    ntex::rt::spawn(async move {
      loop {
        let timeout_spec = match body_deadline {
          Some(deadline) => match deadline.checked_duration_since(Instant::now()) {
            Some(rem) if !rem.is_zero() => Some((rem, bt.unwrap_or(0))),
            _ => {
              let _ = tx.send(Err(HttpError::timeout(&m_o, &u_o, bt.unwrap_or(0)))).await;
              break;
            }
          },
          None => None,
        };
        match run_with_timeout_and_abort(resp.next(), timeout_spec, sig.as_ref(), &m_o, &u_o).await {
          Ok(Some(Ok(b))) => {
            if !b.is_empty() && tx.send(Ok(Bytes::copy_from_slice(&b))).await.is_err() {
              break;
            }
          }
          Ok(Some(Err(e))) => {
            let _ = tx.send(Err(net_err(&m_o, &u_o, e.to_string()))).await;
            break;
          }
          Ok(None) => break,
          Err(e) => {
            let _ = tx.send(Err(e)).await;
            break;
          }
        }
      }
    });
    let stream = futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|i| (i, rx)) });
    let mut out = HttpResponse::streaming(status, status_text, stream).with_url(url_str).with_headers(resp_headers);
    out.body.set_declared_content_length(decl_len);
    Ok(out)
  }

  #[allow(clippy::too_many_arguments)]
  fn select_client(
    direct: &Client, pool: &Rc<RefCell<LruCache<ClientPoolKey, Client>>>, dns: &SsrfDnsCache, url: &Url, init: &FetchInit, resolved_pinned: Option<&[SocketAddr]>, tls: &TlsArg,
    tls_digest: Option<[u8; 32]>,
  ) -> Client {
    let mk_direct = |pinned: Option<Vec<SocketAddr>>, block_private: bool, tag: &'static str| {
      build_ntex_client(DirectConnector { dns_cache: dns.clone(), pinned, block_private, allow_loopback: init.allow_loopback }, tls, tag)
    };
    if resolved_pinned.is_none() && !init.block_private_ips {
      let Some(digest) = tls_digest else {
        return direct.clone();
      };
      let key = ClientPoolKey::TlsOnly(digest);
      let mut p = pool.borrow_mut();
      if let Some(c) = p.get(&key) {
        return c.clone();
      }
      let client = mk_direct(None, false, "cordis-http-direct-tls");
      p.insert(key, client.clone());
      return client;
    }
    let pinned_vec = resolved_pinned.map(<[SocketAddr]>::to_vec);
    if init.keep_alive == Some(false) {
      return mk_direct(pinned_vec, init.block_private_ips, "cordis-http-direct-once");
    }
    let mut norm_addrs = pinned_vec.clone().unwrap_or_default();
    norm_addrs.sort_unstable();
    norm_addrs.dedup();
    let key = ClientPoolKey::Pinned {
      host: url.host_str().unwrap_or("").to_ascii_lowercase(),
      port: url.port_or_known_default().unwrap_or(80),
      addrs: norm_addrs,
      block_private: init.block_private_ips,
      allow_loopback: init.allow_loopback,
      tls_digest,
    };
    let mut p = pool.borrow_mut();
    if let Some(c) = p.get(&key) {
      return c.clone();
    }
    let client = mk_direct(pinned_vec, init.block_private_ips, "cordis-http-direct-pinned");
    p.insert(key, client.clone());
    client
  }

  async fn run_with_timeout_and_abort<F: Future<Output = T>, T>(fut: F, timeout_spec: Option<(Duration, u64)>, sig: Option<&crate::types::AbortSignal>, m: &str, u: &str) -> Result<T, HttpError> {
    let timed = async {
      match timeout_spec {
        Some((dur, reported_ms)) => timeout(dur, fut).await.map_err(|_| HttpError::timeout(m, u, reported_ms)),
        None => Ok(fut.await),
      }
    };
    if let Some(s) = sig {
      let ab = s.cancelled();
      futures_util::pin_mut!(timed, ab);
      match future::select(timed, ab).await {
        future::Either::Left((res, _)) => res,
        future::Either::Right((r, _)) => Err(abort_reason_to_error(r, m, u)),
      }
    } else {
      timed.await
    }
  }
}

#[cfg(not(target_arch = "wasm32"))]
pub use native::{NtexHttpTransport, NtexTransportConfig};
