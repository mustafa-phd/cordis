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
  use ntex::util::{Bytes as NtexBytes, BytesMut as NtexBytesMut};
  use ntex::{Error as NtexError, SharedCfg};
  #[cfg(feature = "tls")]
  use rustls::ClientConfig as RustlsClientConfig;
  use tokio::sync::{mpsc, oneshot};
  use url::Url;

  use super::{FetchFuture, HttpTransport};
  use crate::LruCache;
  use crate::body::{HttpResponse, RequestBody};
  use crate::config::{HttpHeaders, RedirectMode, ResolvedProxy, is_valid_http_field_value, is_valid_http_token, sanitize_parsed_url};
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

  fn bytes_to_ntex(data: &Bytes) -> NtexBytes {
    if data.is_empty() { NtexBytes::new() } else { NtexBytes::copy_from_slice(data) }
  }

  async fn resolve_addrs(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    if let Ok(ip) = host.parse::<IpAddr>() {
      return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let h = host.to_owned();
    ntex::rt::spawn_blocking(move || (h.as_str(), port).to_socket_addrs().map(Iterator::collect)).await.map_err(|e| io::Error::other(e.to_string()))?
  }

  fn build_ntex_client<C: Service<SharedCfg, Connect<ntex::url::Url>, Res = Io<Base>, Error = NtexError<ConnectError>> + Clone + 'static>(conn: C, tls: &TlsArg, tag: &'static str) -> Client {
    let cfg = SharedCfg::new(tag).add(ClientConfig::new().set_response_timeout(Millis::ZERO)).add(IoConfig::new().set_connect_timeout(Millis::ZERO)).build();
    let builder = Client::builder().connector(conn.clone());
    #[cfg(feature = "tls")]
    let builder = builder.tls_connector(TlsConnector::from(Arc::clone(tls)).connector(conn));
    #[cfg(not(feature = "tls"))]
    let _ = tls;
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

  #[derive(Clone)]
  struct ProxyConnectConnector {
    proxy_host: String,
    proxy_port: u16,
    proxy_auth: Option<String>,
    sanitized_proxy: String,
    last_err: Rc<RefCell<Option<String>>>,
  }
  impl Service<SharedCfg, Connect<ntex::url::Url>> for ProxyConnectConnector {
    type Res = Io<Base>;
    type Error = NtexError<ConnectError>;
    async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
      *self.last_err.borrow_mut() = None;
      let io_e = |e: io::Error| NtexError::from(ConnectError::Io(e));
      let io = connect_tcp_addrs(&self.proxy_host, self.proxy_port, ctx.st().clone()).await.map_err(io_e)?;
      let authority = format_authority(req.host(), req.port());
      let mut wire = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
      if let Some(auth) = &self.proxy_auth {
        wire.push_str("Proxy-Authorization: ");
        wire.push_str(auth);
        wire.push_str("\r\n");
      }
      wire.push_str("\r\n");
      io.encode_slice(wire.as_bytes()).map_err(io_e)?;
      io.flush(true).await.map_err(io_e)?;
      let head = read_http_head(&io, 16 * 1024).await.map_err(io_e)?;
      let head_str = std::str::from_utf8(&head).map_err(|_| io_e(io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in proxy CONNECT response")))?;
      let status_line = head_str.split("\r\n").next().unwrap_or("");
      let (status, reason) = parse_status_line(status_line).map_err(io_e)?;
      if status != 200 {
        let msg = format!("proxy CONNECT to {authority} via {} failed with HTTP {status} {reason}", self.sanitized_proxy);
        *self.last_err.borrow_mut() = Some(msg.clone());
        return Err(io_e(io::Error::other(msg)));
      }
      Ok(io)
    }
  }

  async fn connect_tcp_addrs(host: &str, port: u16, cfg: SharedCfg) -> io::Result<Io<Base>> {
    let addrs = resolve_addrs(host, port).await?;
    let mut last = None;
    for addr in addrs {
      match ntex::rt::tcp_connect(addr, cfg.clone()).await {
        Ok(io) => return Ok(io),
        Err(e) => last = Some(e),
      }
    }
    Err(last.unwrap_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no addresses")))
  }

  fn format_authority(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') { format!("[{host}]:{port}") } else { format!("{host}:{port}") }
  }

  async fn read_http_head(io: &Io<Base>, max_bytes: usize) -> io::Result<Vec<u8>> {
    loop {
      let found = io.with_read_dst(|src| {
        if let Some(pos) = src.windows(4).position(|w| w == b"\r\n\r\n") {
          let end = pos + 4;
          let head = src[..end].to_vec();
          src.advance_to(end);
          return Ok(Some(head));
        }
        if src.len() > max_bytes {
          return Err(io::Error::new(io::ErrorKind::InvalidData, "HTTP response header too large"));
        }
        Ok(None)
      })?;
      if let Some(head) = found {
        return Ok(head);
      }
      if io.read_more().await?.is_none() {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF while reading HTTP response headers"));
      }
    }
  }

  async fn read_io_chunk(io: &Io<Base>, max_bytes: usize) -> io::Result<Option<NtexBytes>> {
    loop {
      let chunk = io.with_read_dst(|src| {
        if src.is_empty() {
          return None;
        }
        let n = src.len().min(max_bytes);
        Some(src.split_to(n))
      });
      if let Some(c) = chunk {
        return Ok(Some(c));
      }
      if io.read_more().await?.is_none() {
        return Ok(None);
      }
    }
  }

  async fn read_io_line(io: &Io<Base>, max_bytes: usize) -> io::Result<String> {
    loop {
      let found = io.with_read_dst(|src| {
        if let Some(pos) = src.windows(2).position(|w| w == b"\r\n") {
          let line = std::str::from_utf8(&src[..pos]).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in chunked framing"))?.to_owned();
          src.advance_to(pos + 2);
          return Ok(Some(line));
        }
        if src.len() > max_bytes {
          return Err(io::Error::new(io::ErrorKind::InvalidData, "chunk header line too large"));
        }
        Ok(None)
      })?;
      if let Some(line) = found {
        return Ok(line);
      }
      if io.read_more().await?.is_none() {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF in chunked body"));
      }
    }
  }

  async fn read_io_exact(io: &Io<Base>, mut len: usize) -> io::Result<NtexBytes> {
    if len == 0 {
      return Ok(NtexBytes::new());
    }
    let Some(first) = read_io_chunk(io, len).await? else {
      return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF in response body"));
    };
    if first.len() == len {
      return Ok(first);
    }
    let mut out = NtexBytesMut::with_capacity(len.min(64 * 1024));
    out.extend_from_slice(&first);
    len -= first.len();
    while len > 0 {
      let Some(chunk) = read_io_chunk(io, len).await? else {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF in response body"));
      };
      len -= chunk.len();
      out.extend_from_slice(&chunk);
    }
    Ok(out.freeze())
  }

  fn parse_status_line(line: &str) -> io::Result<(u16, String)> {
    let Some((ver, rest)) = line.split_once(' ') else {
      return Err(io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP status line"));
    };
    if !ver.starts_with("HTTP/") {
      return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP version in status line"));
    }
    let rest = rest.trim_start();
    let (code_str, reason) = rest.split_once(' ').unwrap_or((rest, ""));
    let code = code_str.parse::<u16>().map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP status code"))?;
    Ok((code, reason.trim().to_owned()))
  }

  fn parse_http_head(raw: &[u8]) -> io::Result<(u16, String, HttpHeaders)> {
    let text = std::str::from_utf8(raw).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in HTTP response headers"))?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let (status, reason) = parse_status_line(status_line)?;
    let mut headers = HttpHeaders::new();
    for line in lines {
      if line.is_empty() {
        break;
      }
      if let Some((k, v)) = line.split_once(':') {
        headers.append(k.trim().to_owned(), v.trim().to_owned());
      }
    }
    Ok((status, reason, headers))
  }

  fn absolute_form_target(url: &Url) -> String {
    let mut clean = url.clone();
    let _ = (clean.set_username(""), clean.set_password(None));
    clean.set_fragment(None);
    clean.into()
  }

  fn default_host_header(url: &Url) -> String {
    let host = url.host_str().unwrap_or("");
    match url.port() {
      Some(p) if Some(p) != crate::config::default_port(url.scheme()) => format!("{host}:{p}"),
      _ => host.to_owned(),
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
    Proxy { proxy_host: String, proxy_port: u16, auth_digest: Option<[u8; 32]>, block_private: bool, allow_loopback: bool, tls_digest: Option<[u8; 32]> },
  }

  #[derive(Clone)]
  struct PooledClient {
    client: Client,
    last_proxy_err: Option<Rc<RefCell<Option<String>>>>,
  }

  fn run_worker(mut rx: mpsc::UnboundedReceiver<WorkerCmd>, max_pool: usize, default_tls: TlsArg, dns: SsrfDnsCache) {
    ntex::rt::System::new("cordis-http", ntex::rt::DefaultRuntime).block_on(async move {
      let direct = build_ntex_client(DirectConnector { dns_cache: dns.clone(), pinned: None, block_private: false, allow_loopback: false }, &default_tls, "cordis-http-direct");
      let pool = Rc::new(RefCell::new(LruCache::<ClientPoolKey, PooledClient>::with_capacity(max_pool.max(1))));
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
    direct: Client, pool: Rc<RefCell<LruCache<ClientPoolKey, PooledClient>>>, dns: SsrfDnsCache, url: Url, init: FetchInit, tls: TlsArg, tls_digest: Option<[u8; 32]>,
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
    if let Some(proxy) = &init.proxy
      && url.scheme().eq_ignore_ascii_case("http")
    {
      return execute_http_proxy_fetch(&url, &url_str, &init, &validated, proxy).await;
    }
    let pooled = select_client(&direct, &pool, &dns, &url, &init, resolved_pinned.as_deref(), &tls, tls_digest);
    let mut req = pooled.client.request(method, url.as_str());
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
        RequestBody::Bytes { data, .. } => req.send_body(bytes_to_ntex(data)).await,
        RequestBody::Stream { .. } => {
          let s = init.body.take_stream().ok_or(ClientError::Timeout)?;
          req.send_stream(s.map(|r| r.map(|b| bytes_to_ntex(&b)).map_err(|e| io::Error::other(e.to_string())))).await
        }
      }
    };
    let mut resp = run_with_timeout_and_abort(send_fut, req_timeout.map(|ms| (Duration::from_millis(ms), ms)), init.signal.as_ref(), &init.method, &url_str).await?.map_err(|e| {
      if let Some(reason) = pooled.last_proxy_err.as_ref().and_then(|cell| cell.borrow_mut().take()) {
        return net_err(&init.method, &url_str, reason);
      }
      match &*e {
        ClientError::Timeout => HttpError::timeout(&init.method, &url_str, req_timeout.unwrap_or(0)),
        other if format!("{other:?}").contains("TimedOut") => HttpError::timeout(&init.method, &url_str, init.connect_timeout.unwrap_or(0)),
        other => net_err(&init.method, &url_str, other.to_string()),
      }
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
    let ((tx, rx), bt, sig, m_o, u_o) = (mpsc::channel::<Result<NtexBytes, HttpError>>(32), init.body_timeout.filter(|&ms| ms > 0), init.signal.clone(), init.method.clone(), url_str.clone());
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
        let next_chunk = run_with_timeout_and_abort(resp.next(), timeout_spec, sig.as_ref(), &m_o, &u_o);
        let closed = tx.closed();
        futures_util::pin_mut!(next_chunk, closed);
        let chunk_res = match future::select(next_chunk, closed).await {
          future::Either::Left((res, _)) => res,
          future::Either::Right(_) => break,
        };
        match chunk_res {
          Ok(Some(Ok(b))) => {
            if !b.is_empty() && tx.send(Ok(b)).await.is_err() {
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
    let mut out = HttpResponse::streaming_ntex(status, status_text, stream).with_url(url_str).with_headers(resp_headers);
    out.body.set_declared_content_length(decl_len);
    Ok(out)
  }

  async fn execute_http_proxy_fetch(url: &Url, url_str: &str, init: &FetchInit, validated: &[(String, String)], proxy: &ResolvedProxy) -> Result<HttpResponse, HttpError> {
    let req_timeout = init.headers_timeout.or(init.connect_timeout).filter(|&ms| ms > 0);
    let io_cfg = SharedCfg::new("cordis-http-proxy").add(IoConfig::new().set_connect_timeout(Millis::ZERO)).build();
    let connect_and_head = async {
      let io = connect_tcp_addrs(&proxy.host, proxy.port, io_cfg).await.map_err(|e| net_err(&init.method, url_str, format!("proxy {} connect failed: {e}", proxy.sanitized_url)))?;
      let abs_target = absolute_form_target(url);
      let mut head = format!("{} {abs_target} HTTP/1.1\r\n", init.method);
      let has_hdr = |name: &str| validated.iter().any(|(k, _)| k.eq_ignore_ascii_case(name));
      if !has_hdr("host") {
        head.push_str("host: ");
        head.push_str(&default_host_header(url));
        head.push_str("\r\n");
      }
      if let Some(auth) = &proxy.authorization
        && !has_hdr("proxy-authorization")
      {
        head.push_str("proxy-authorization: ");
        head.push_str(auth);
        head.push_str("\r\n");
      }
      for (k, v) in validated {
        head.push_str(k);
        head.push_str(": ");
        head.push_str(v);
        head.push_str("\r\n");
      }
      if !has_hdr("connection") {
        head.push_str("connection: close\r\n");
      }
      let send_chunked = match &init.body {
        RequestBody::Empty => {
          if matches!(init.method.as_str(), "POST" | "PUT" | "PATCH") && !has_hdr("content-length") && !has_hdr("transfer-encoding") {
            head.push_str("content-length: 0\r\n");
          }
          false
        }
        RequestBody::Bytes { data, .. } => {
          if !has_hdr("content-length") && !has_hdr("transfer-encoding") {
            head.push_str(&format!("content-length: {}\r\n", data.len()));
          }
          false
        }
        RequestBody::Stream { .. } => {
          if !has_hdr("content-length") && !has_hdr("transfer-encoding") {
            head.push_str("transfer-encoding: chunked\r\n");
            true
          } else {
            false
          }
        }
      };
      head.push_str("\r\n");
      io.encode_slice(head.as_bytes()).map_err(|e| net_err(&init.method, url_str, format!("proxy {} write failed: {e}", proxy.sanitized_url)))?;
      match &init.body {
        RequestBody::Empty => {}
        RequestBody::Bytes { data, .. } => {
          if !data.is_empty() {
            io.encode_slice(data).map_err(|e| net_err(&init.method, url_str, format!("proxy {} write body failed: {e}", proxy.sanitized_url)))?;
          }
        }
        RequestBody::Stream { .. } => {
          let mut s = init.body.take_stream().ok_or_else(|| net_err(&init.method, url_str, "request body stream already consumed"))?;
          while let Some(item) = s.next().await {
            let chunk = item?;
            if chunk.is_empty() {
              continue;
            }
            if send_chunked {
              io.encode_slice(format!("{:x}\r\n", chunk.len()).as_bytes()).map_err(|e| net_err(&init.method, url_str, e.to_string()))?;
              io.encode_slice(&chunk).map_err(|e| net_err(&init.method, url_str, e.to_string()))?;
              io.encode_slice(b"\r\n").map_err(|e| net_err(&init.method, url_str, e.to_string()))?;
            } else {
              io.encode_slice(&chunk).map_err(|e| net_err(&init.method, url_str, e.to_string()))?;
            }
          }
          if send_chunked {
            io.encode_slice(b"0\r\n\r\n").map_err(|e| net_err(&init.method, url_str, e.to_string()))?;
          }
        }
      }
      io.flush(true).await.map_err(|e| net_err(&init.method, url_str, format!("proxy {} flush failed: {e}", proxy.sanitized_url)))?;
      loop {
        let raw_head = read_http_head(&io, 64 * 1024).await.map_err(|e| net_err(&init.method, url_str, format!("proxy {} read failed: {e}", proxy.sanitized_url)))?;
        let (status, status_text, resp_headers) = parse_http_head(&raw_head).map_err(|e| net_err(&init.method, url_str, e.to_string()))?;
        if (100..200).contains(&status) && status != 101 {
          continue;
        }
        return Ok((io, status, status_text, resp_headers));
      }
    };
    let (io, status, status_text, resp_headers) =
      run_with_timeout_and_abort(connect_and_head, req_timeout.map(|ms| (Duration::from_millis(ms), ms)), init.signal.as_ref(), &init.method, url_str).await??;
    if init.redirect == RedirectMode::Follow
      && matches!(status, 301 | 302 | 303 | 307 | 308)
      && let Some(loc) = resp_headers.get("location")
      && let Ok(next_url) = url.join(loc)
      && !matches!(next_url.scheme(), "http" | "https")
    {
      return Err(HttpError::redirect_error(&init.method, url_str, format!("unsupported redirect scheme '{}'", next_url.scheme())));
    }
    let is_chunked = resp_headers.get_all("transfer-encoding").iter().any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("chunked")));
    let decl_len = if is_chunked { None } else { resp_headers.get("content-length").and_then(|v| v.trim().parse::<u64>().ok()) };
    let no_body = init.method.eq_ignore_ascii_case("HEAD") || matches!(status, 100..=199 | 204 | 304) || decl_len == Some(0);
    let ((tx, rx), bt, sig, m_o, u_o) = (mpsc::channel::<Result<NtexBytes, HttpError>>(32), init.body_timeout.filter(|&ms| ms > 0), init.signal.clone(), init.method.clone(), url_str.to_owned());
    let body_deadline = bt.and_then(|ms| Instant::now().checked_add(Duration::from_millis(ms)));
    if !no_body {
      ntex::rt::spawn(async move {
        let mut remaining = decl_len;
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
          let rem_snapshot = remaining;
          let step = async {
            if is_chunked {
              let line = read_io_line(&io, 4096).await?;
              let hex_part = line.split(';').next().unwrap_or("").trim();
              let size = usize::from_str_radix(hex_part, 16).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
              if size == 0 {
                let _ = read_io_line(&io, 4096).await;
                return Ok(None);
              }
              let data = read_io_exact(&io, size).await?;
              let _ = read_io_exact(&io, 2).await?;
              Ok(Some(data))
            } else if let Some(rem) = rem_snapshot {
              if rem == 0 {
                return Ok(None);
              }
              let cap = (rem as usize).min(64 * 1024);
              let Some(c) = read_io_chunk(&io, cap).await? else {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated response body"));
              };
              Ok(Some(c))
            } else {
              read_io_chunk(&io, 64 * 1024).await
            }
          };
          let next_chunk = run_with_timeout_and_abort(step, timeout_spec, sig.as_ref(), &m_o, &u_o);
          let closed = tx.closed();
          futures_util::pin_mut!(next_chunk, closed);
          let chunk_res = match future::select(next_chunk, closed).await {
            future::Either::Left((res, _)) => res,
            future::Either::Right(_) => break,
          };
          match chunk_res {
            Ok(Ok(Some(b))) => {
              if let Some(rem) = remaining.as_mut() {
                *rem = rem.saturating_sub(b.len() as u64);
              }
              if !b.is_empty() && tx.send(Ok(b)).await.is_err() {
                break;
              }
            }
            Ok(Ok(None)) => break,
            Ok(Err(e)) => {
              let _ = tx.send(Err(net_err(&m_o, &u_o, e.to_string()))).await;
              break;
            }
            Err(e) => {
              let _ = tx.send(Err(e)).await;
              break;
            }
          }
        }
      });
    } else {
      drop(tx);
    }
    let stream = futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|i| (i, rx)) });
    let mut out = HttpResponse::streaming_ntex(status, status_text, stream).with_url(url_str).with_headers(resp_headers);
    out.body.set_declared_content_length(decl_len);
    Ok(out)
  }

  #[allow(clippy::too_many_arguments)]
  fn select_client(
    direct: &Client, pool: &Rc<RefCell<LruCache<ClientPoolKey, PooledClient>>>, dns: &SsrfDnsCache, url: &Url, init: &FetchInit, resolved_pinned: Option<&[SocketAddr]>, tls: &TlsArg,
    tls_digest: Option<[u8; 32]>,
  ) -> PooledClient {
    if let Some(proxy) = &init.proxy {
      let mk_proxy = |tag: &'static str| {
        let last_err = Rc::new(RefCell::new(None));
        let client = build_ntex_client(
          ProxyConnectConnector {
            proxy_host: proxy.host.clone(),
            proxy_port: proxy.port,
            proxy_auth: proxy.authorization.clone(),
            sanitized_proxy: proxy.sanitized_url.clone(),
            last_err: Rc::clone(&last_err),
          },
          tls,
          tag,
        );
        PooledClient { client, last_proxy_err: Some(last_err) }
      };
      if init.keep_alive == Some(false) {
        return mk_proxy("cordis-http-proxy-once");
      }
      let key = ClientPoolKey::Proxy {
        proxy_host: proxy.host.to_ascii_lowercase(),
        proxy_port: proxy.port,
        auth_digest: proxy.auth_digest(),
        block_private: init.block_private_ips,
        allow_loopback: init.allow_loopback,
        tls_digest,
      };
      let mut p = pool.borrow_mut();
      if let Some(c) = p.get(&key) {
        return c.clone();
      }
      let entry = mk_proxy("cordis-http-proxy-connect");
      p.insert(key, entry.clone());
      return entry;
    }
    let mk_direct = |pinned: Option<Vec<SocketAddr>>, block_private: bool, tag: &'static str| PooledClient {
      client: build_ntex_client(DirectConnector { dns_cache: dns.clone(), pinned, block_private, allow_loopback: init.allow_loopback }, tls, tag),
      last_proxy_err: None,
    };
    if resolved_pinned.is_none() && !init.block_private_ips {
      let Some(digest) = tls_digest else {
        return PooledClient { client: direct.clone(), last_proxy_err: None };
      };
      let key = ClientPoolKey::TlsOnly(digest);
      let mut p = pool.borrow_mut();
      if let Some(c) = p.get(&key) {
        return c.clone();
      }
      let entry = mk_direct(None, false, "cordis-http-direct-tls");
      p.insert(key, entry.clone());
      return entry;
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
    let entry = mk_direct(pinned_vec, init.block_private_ips, "cordis-http-direct-pinned");
    p.insert(key, entry.clone());
    entry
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
