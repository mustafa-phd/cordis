//! `HttpTransport` trait, `WasmStubTransport`, and native `NtexHttpTransport`.

use std::future::Future;
use std::pin::Pin;
use url::Url;

use crate::{FetchInit, HttpError, HttpResponse};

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
  use std::cell::{Cell, RefCell};
  use std::collections::HashMap;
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
  use ntex::codec::Decoder;
  use ntex::connect::{Connect, ConnectError};
  use ntex::http::header::{HeaderName, HeaderValue, TRANSFER_ENCODING};
  use ntex::http::{Method, StatusCode};
  use ntex::io::{Base, FilterBuf, FilterLayer, Io, IoConfig, Layer};
  use ntex::service::{Ctx, Service};
  use ntex::time::{Millis, Seconds, timeout};
  #[cfg(feature = "tls")]
  use ntex::tls::rustls::TlsConnector;
  use ntex::util::{Bytes as NtexBytes, BytesMut as NtexBytesMut};
  use ntex::{Error as NtexError, SharedCfg};
  #[cfg(feature = "tls")]
  use rustls::ClientConfig as RustlsClientConfig;
  use tokio::sync::{mpsc, oneshot};
  use url::Url;

  use super::{FetchFuture, HttpTransport};
  use crate::security::{HttpTlsConfig, SSRF_BLOCKED_PREFIX, SsrfDnsCache, is_blocked_ip};
  #[cfg(feature = "tls")]
  use crate::security::{cached_http_rustls_client_config, validated_tls_cache_builds, validated_tls_cache_hits, validated_tls_cache_len};
  use crate::{
    AbortSignal, FetchInit, HttpError, HttpHeaders, HttpResponse, LruCache, RedirectMode, RequestBody, abort_reason_to_error, is_valid_http_field_value, is_valid_http_token, sanitize_parsed_url,
  };

  #[cfg(feature = "tls")]
  type TlsArg = Arc<RustlsClientConfig>;
  #[cfg(not(feature = "tls"))]
  type TlsArg = ();

  fn net_err(m: &str, u: &str, r: impl Into<String>) -> HttpError {
    HttpError::network(m, u, r, None)
  }
  fn bytes_to_ntex(data: Bytes) -> NtexBytes {
    if data.is_empty() { NtexBytes::new() } else { NtexBytes::from(Vec::from(data)) }
  }
  fn ntex_bytes_to_bytes(b: NtexBytes) -> Bytes {
    if b.is_empty() { Bytes::new() } else { Bytes::from_owner(b) }
  }
  fn io_err(e: io::Error) -> NtexError<ConnectError> {
    NtexError::from(ConnectError::Io(e))
  }

  #[derive(Debug, Clone, PartialEq, Eq, Hash)]
  struct PinKey(String, u16, bool, bool, bool);
  impl PinKey {
    fn new(host: &str, port: u16, bp: bool, lb: bool, is_proxy: bool) -> Self {
      Self(host.trim().trim_matches(|c| c == '[' || c == ']').trim_end_matches('.').to_ascii_lowercase(), port, bp, bp && lb, is_proxy)
    }
  }
  #[derive(Clone, PartialEq, Eq)]
  enum PinBinding {
    Unpinned,
    Pinned(Vec<SocketAddr>),
  }
  struct PinEntry {
    addrs: Option<Vec<SocketAddr>>,
    binding: PinBinding,
    active: usize,
  }
  #[derive(Clone)]
  struct WorkerPinTable {
    active: Rc<RefCell<HashMap<PinKey, PinEntry>>>,
    bound: Rc<RefCell<LruCache<PinKey, PinBinding>>>,
  }
  struct PinGuard(Rc<RefCell<HashMap<PinKey, PinEntry>>>, PinKey);
  impl Drop for PinGuard {
    fn drop(&mut self) {
      let mut m = self.0.borrow_mut();
      if let Some(e) = m.get_mut(&self.1) {
        e.active = e.active.saturating_sub(1);
        if e.active == 0 {
          m.remove(&self.1);
        }
      }
    }
  }
  impl WorkerPinTable {
    fn new() -> Self {
      Self { active: Rc::new(RefCell::new(HashMap::new())), bound: Rc::new(RefCell::new(LruCache::with_capacity(4096))) }
    }
    fn acquire_binding(&self, key: PinKey, binding: PinBinding, addrs: Option<Vec<SocketAddr>>, track_ka: bool) -> Option<PinGuard> {
      if self.active.borrow().get(&key).is_some_and(|e| e.binding != binding) {
        return None;
      }
      if track_ka {
        let mut b = self.bound.borrow_mut();
        if let Some(prev) = b.get(&key) {
          if *prev != binding {
            return None;
          }
        } else {
          let record = match &binding {
            PinBinding::Unpinned => true,
            PinBinding::Pinned(norm) => !norm.is_empty(),
          };
          if record {
            b.insert(key.clone(), binding.clone());
          }
        }
      }
      self.active.borrow_mut().entry(key.clone()).and_modify(|e| e.active += 1).or_insert(PinEntry { addrs, binding, active: 1 });
      Some(PinGuard(Rc::clone(&self.active), key))
    }
    fn acquire(&self, key: PinKey, addrs: Vec<SocketAddr>, track_ka: bool) -> Option<PinGuard> {
      let mut norm = addrs.clone();
      norm.sort_unstable();
      norm.dedup();
      self.acquire_binding(key, PinBinding::Pinned(norm), Some(addrs), track_ka)
    }
    fn acquire_unpinned(&self, key: PinKey, track_ka: bool) -> Option<PinGuard> {
      self.acquire_binding(key, PinBinding::Unpinned, None, track_ka)
    }
    fn lookup(&self, host: &str, port: u16, bp: bool, lb: bool, is_proxy: bool) -> Option<Vec<SocketAddr>> {
      self.active.borrow().get(&PinKey::new(host, port, bp, lb, is_proxy)).and_then(|e| e.addrs.clone())
    }
    fn clear(&self) {
      self.active.borrow_mut().clear();
      self.bound.borrow_mut().drain_all();
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq, Hash)]
  struct TimeoutKey(String, u16);
  impl TimeoutKey {
    fn new(host: &str, port: u16) -> Self {
      Self(host.trim().trim_matches(|c| c == '[' || c == ']').trim_end_matches('.').to_ascii_lowercase(), port)
    }
  }
  struct TimeoutEntry {
    ms: Option<u64>,
    active: usize,
  }
  #[derive(Clone)]
  struct WorkerTimeoutTable(Rc<RefCell<HashMap<TimeoutKey, TimeoutEntry>>>);
  struct TimeoutGuard(Rc<RefCell<HashMap<TimeoutKey, TimeoutEntry>>>, TimeoutKey);
  impl Drop for TimeoutGuard {
    fn drop(&mut self) {
      let mut m = self.0.borrow_mut();
      if let Some(e) = m.get_mut(&self.1) {
        e.active = e.active.saturating_sub(1);
        if e.active == 0 {
          m.remove(&self.1);
        }
      }
    }
  }
  impl WorkerTimeoutTable {
    fn new() -> Self {
      Self(Rc::new(RefCell::new(HashMap::new())))
    }
    fn acquire(&self, key: TimeoutKey, ms: Option<u64>) -> Option<TimeoutGuard> {
      let mut m = self.0.borrow_mut();
      if m.get(&key).is_some_and(|e| e.ms != ms) {
        return None;
      }
      m.entry(key.clone()).and_modify(|e| e.active += 1).or_insert(TimeoutEntry { ms, active: 1 });
      Some(TimeoutGuard(Rc::clone(&self.0), key))
    }
    fn lookup(&self, host: &str, port: u16) -> Option<u64> {
      self.0.borrow().get(&TimeoutKey::new(host, port)).and_then(|e| e.ms)
    }
    fn clear(&self) {
      self.0.borrow_mut().clear();
    }
  }

  #[derive(Clone)]
  struct TimeoutConnector<S> {
    inner: S,
    fixed_ms: Option<u64>,
    timeouts: Option<WorkerTimeoutTable>,
  }
  impl<S> Service<SharedCfg, Connect<ntex::url::Url>> for TimeoutConnector<S>
  where
    S: Service<SharedCfg, Connect<ntex::url::Url>, Error = NtexError<ConnectError>>,
  {
    type Res = S::Res;
    type Error = NtexError<ConnectError>;

    async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
      let to_ms = self.fixed_ms.or_else(|| self.timeouts.as_ref().and_then(|t| t.lookup(req.host(), req.port())));
      let fut = ctx.call(&self.inner, req);
      match to_ms {
        Some(ms) if ms > 0 => timeout(Duration::from_millis(ms), fut).await.map_err(|_| io_err(io::Error::new(io::ErrorKind::TimedOut, format!("connect timeout after {ms}ms"))))?,
        _ => fut.await,
      }
    }
  }

  #[derive(Clone)]
  struct PinCtx {
    pins: Option<WorkerPinTable>,
    pinned: Option<Vec<SocketAddr>>,
    proxy_pinned: Option<Vec<SocketAddr>>,
    bp: bool,
    lb: bool,
  }
  impl PinCtx {
    fn first_addr(&self, host: &str, port: u16, ctx_msg: &str) -> Result<SocketAddr, NtexError<ConnectError>> {
      self
        .pinned
        .as_deref()
        .and_then(|a| a.first().copied())
        .or_else(|| self.pins.as_ref().and_then(|t| t.lookup(host, port, self.bp, self.lb, false)).and_then(|a| a.into_iter().next()))
        .ok_or_else(|| io_err(io::Error::new(io::ErrorKind::PermissionDenied, format!("{SSRF_BLOCKED_PREFIX} {ctx_msg}"))))
    }
    async fn resolve_proxy(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, NtexError<ConnectError>> {
      if let Some(p) = &self.proxy_pinned {
        return Ok(p.clone());
      }
      if let Some(p) = self.pins.as_ref().and_then(|t| t.lookup(host, port, self.bp, self.lb, true)) {
        return Ok(p);
      }
      if self.bp {
        return Err(io_err(io::Error::new(io::ErrorKind::PermissionDenied, format!("{SSRF_BLOCKED_PREFIX} missing validated address for proxy"))));
      }
      resolve_addrs(host, port).await.map_err(io_err)
    }
  }

  async fn resolve_addrs(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    if let Ok(ip) = host.parse::<IpAddr>() {
      return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let h = host.to_owned();
    ntex::rt::spawn_blocking(move || (h.as_str(), port).to_socket_addrs().map(Iterator::collect)).await.map_err(|e| io::Error::other(e.to_string()))?
  }
  async fn connect_any(addrs: Vec<SocketAddr>, cfg: SharedCfg) -> io::Result<Io<Base>> {
    let mut last = None;
    for addr in addrs {
      match ntex::rt::tcp_connect(addr, cfg.clone()).await {
        Ok(io) => return Ok(io),
        Err(e) => last = Some(e),
      }
    }
    Err(last.unwrap_or_else(|| io::Error::new(io::ErrorKind::AddrNotAvailable, "no addresses")))
  }
  fn client_shared_cfg(tag: &'static str, no_ka: bool) -> SharedCfg {
    SharedCfg::new(tag)
      .add(ClientConfig::new().set_response_timeout(Millis::ZERO).set_h1_keepalive(if no_ka { Seconds::ZERO } else { Seconds(60) }))
      .add(IoConfig::new().set_connect_timeout(Millis::ZERO))
      .build()
  }
  fn build_ntex_client<C: Service<SharedCfg, Connect<ntex::url::Url>, Res = Io<Base>, Error = NtexError<ConnectError>> + Clone + 'static>(
    conn: C, tls: &TlsArg, tag: &'static str, no_ka: bool, fixed_to: Option<u64>, timeouts: Option<WorkerTimeoutTable>,
  ) -> Client {
    let b = Client::builder().connector(TimeoutConnector { inner: conn.clone(), fixed_ms: fixed_to, timeouts: timeouts.clone() });
    #[cfg(feature = "tls")]
    let b = b.tls_connector(TimeoutConnector { inner: TlsConnector::from(Arc::clone(tls)).connector(conn), fixed_ms: fixed_to, timeouts });
    #[cfg(not(feature = "tls"))]
    let _ = (tls, fixed_to, timeouts);
    b.build(client_shared_cfg(tag, no_ka))
  }

  #[derive(Clone)]
  struct DirectConnector(PinCtx);
  impl Service<SharedCfg, Connect<ntex::url::Url>> for DirectConnector {
    type Res = Io<Base>;
    type Error = NtexError<ConnectError>;
    async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
      let c = &self.0;
      let addrs = if let Some(p) = &c.pinned {
        p.clone()
      } else if let Some(p) = c.pins.as_ref().and_then(|t| t.lookup(req.host(), req.port(), c.bp, c.lb, false)) {
        p
      } else if c.bp {
        return Err(io_err(io::Error::new(io::ErrorKind::PermissionDenied, format!("{SSRF_BLOCKED_PREFIX} missing validated address for direct request"))));
      } else {
        resolve_addrs(req.host(), req.port()).await.map_err(io_err)?
      };
      connect_any(addrs, ctx.st().clone()).await.map_err(io_err)
    }
  }

  /// Minimal forward-proxy filter that prefixes `origin` onto ntex's origin-form request line
  /// once per request-response cycle without parsing HTTP headers or bodies.
  #[derive(Debug)]
  struct ProxyOriginPrefix {
    origin: String,
    at_req_line: Cell<bool>,
  }
  impl FilterLayer for ProxyOriginPrefix {
    fn process_read_buf(&self, buf: &FilterBuf<'_>) -> io::Result<()> {
      buf.with_read_buffers(|src, dst| {
        if let Some(b) = src.take()
          && !b.is_empty()
        {
          self.at_req_line.set(true);
          dst.extend_from_slice(&b);
        }
      });
      Ok(())
    }
    fn process_write_buf(&self, buf: &FilterBuf<'_>) -> io::Result<()> {
      buf.with_write_buffers(|src, dst| {
        if src.is_empty() {
          return;
        }
        let bytes = src.freeze();
        let data = bytes.as_ref();
        if self.at_req_line.get()
          && let Some(eol) = memchr::memchr(b'\n', data)
          && let line = &data[..=eol]
          && let Some(sp) = memchr::memchr(b' ', line)
          && line.get(sp + 1) == Some(&b'/')
          && (line.ends_with(b" HTTP/1.1\r\n") || line.ends_with(b" HTTP/1.0\r\n"))
          && std::str::from_utf8(&line[..sp]).is_ok_and(is_valid_http_token)
        {
          self.at_req_line.set(false);
          dst.put_slices(&[&line[..=sp], self.origin.as_bytes(), &data[sp + 1..]]);
          return;
        }
        dst.extend_from_slice(data);
      });
      Ok(())
    }
  }

  struct ConnectCodec;
  impl Decoder for ConnectCodec {
    type Item = (u16, String);
    type Error = io::Error;
    fn decode(&self, src: &mut NtexBytesMut) -> Result<Option<Self::Item>, Self::Error> {
      let inv = |m: &'static str| io::Error::new(io::ErrorKind::InvalidData, m);
      let Some(pos) = src.windows(4).position(|w| w == b"\r\n\r\n") else {
        return if src.len() > 16 * 1024 { Err(inv("proxy CONNECT response header too large")) } else { Ok(None) };
      };
      if pos + 4 > 16 * 1024 {
        return Err(inv("proxy CONNECT response header too large"));
      }
      let head = src.split_to(pos + 4);
      let mut lines = std::str::from_utf8(&head[..pos]).map_err(|_| inv("invalid UTF-8 in proxy CONNECT response"))?.split("\r\n");
      let (ver, rest) = lines.next().unwrap_or("").split_once(' ').ok_or_else(|| inv("malformed proxy CONNECT status line"))?;
      if ver != "HTTP/1.1" && ver != "HTTP/1.0" {
        return Err(inv("invalid HTTP version in proxy CONNECT response"));
      }
      let (code_s, reason) = rest.split_once(' ').unwrap_or((rest, ""));
      let status = StatusCode::from_bytes(code_s.as_bytes()).map_err(|_| inv("invalid HTTP status code in proxy CONNECT response"))?;
      for line in lines {
        let (k, v) = line.split_once(':').ok_or_else(|| inv("malformed header line in proxy CONNECT response"))?;
        HeaderName::from_bytes(k.as_bytes()).map_err(|_| inv("invalid header in proxy CONNECT response"))?;
        HeaderValue::from_str(v.trim()).map_err(|_| inv("invalid header in proxy CONNECT response"))?;
      }
      Ok(Some((status.as_u16(), reason.trim().to_owned())))
    }
  }

  fn fmt_host(host: &str) -> String {
    if host.contains(':') && !host.starts_with('[') { format!("[{host}]") } else { host.to_owned() }
  }

  #[derive(Clone)]
  struct HttpProxyConnector(String, u16, PinCtx);
  impl Service<SharedCfg, Connect<ntex::url::Url>> for HttpProxyConnector {
    type Res = Io<Layer<ProxyOriginPrefix, Base>>;
    type Error = NtexError<ConnectError>;
    async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
      let (h, p) = if self.2.bp {
        let a = self.2.first_addr(req.host(), req.port(), "missing pinned address for proxied request")?;
        (a.ip().to_string(), a.port())
      } else {
        (req.host().to_owned(), req.port())
      };
      let origin = if p == 80 { format!("http://{}", fmt_host(&h)) } else { format!("http://{}:{p}", fmt_host(&h)) };
      let io = connect_any(self.2.resolve_proxy(&self.0, self.1).await?, ctx.st().clone()).await.map_err(io_err)?;
      Ok(io.add_filter(ProxyOriginPrefix { origin, at_req_line: Cell::new(true) }))
    }
  }

  #[derive(Clone)]
  struct ProxyConnectConnector(String, u16, Option<String>, String, PinCtx);
  impl Service<SharedCfg, Connect<ntex::url::Url>> for ProxyConnectConnector {
    type Res = Io<Base>;
    type Error = NtexError<ConnectError>;
    async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
      let authority = if self.4.bp {
        let a = self.4.first_addr(req.host(), req.port(), "missing pinned address for proxied CONNECT")?;
        format!("{}:{}", fmt_host(&a.ip().to_string()), a.port())
      } else {
        format!("{}:{}", fmt_host(req.host()), req.port())
      };
      let io = connect_any(self.4.resolve_proxy(&self.0, self.1).await?, ctx.st().clone()).await.map_err(io_err)?;
      let auth_hdr = self.2.as_deref().map_or(String::new(), |a| format!("Proxy-Authorization: {a}\r\n"));
      let wire = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n{auth_hdr}\r\n");
      io.encode_slice(wire.as_bytes()).map_err(io_err)?;
      io.flush(true).await.map_err(io_err)?;
      let (status, reason) = io
        .recv(&ConnectCodec)
        .await
        .map_err(|e| io_err(io::Error::new(io::ErrorKind::InvalidData, e.to_string())))?
        .ok_or_else(|| io_err(io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF reading proxy CONNECT response")))?;
      if status != 200 {
        return Err(io_err(io::Error::other(format!("proxy CONNECT to {authority} via {} failed with HTTP {status} {reason}", self.3))));
      }
      Ok(io)
    }
  }

  fn hash_lower(h: &mut blake3::Hasher, s: &str) {
    let mut buf = [0u8; 64];
    for c in s.as_bytes().chunks(buf.len()) {
      for (d, &b) in buf.iter_mut().zip(c) {
        *d = b.to_ascii_lowercase();
      }
      h.update(&buf[..c.len()]);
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
      Self { workers: 2, pool_limit: 64, tls: None, dns_cache: None }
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
    pub fn thread_count(&self) -> usize {
      self.workers.len()
    }
    pub fn is_closed(&self) -> bool {
      self.closed.load(Ordering::Acquire)
    }
    pub fn next_worker_slot(&self) -> usize {
      self.next_worker.fetch_add(1, Ordering::Relaxed) % self.workers.len()
    }
    pub fn tls_cache_len(&self) -> usize {
      #[cfg(feature = "tls")]
      return validated_tls_cache_len();
      #[cfg(not(feature = "tls"))]
      0
    }
    pub fn tls_cache_builds(&self) -> u64 {
      #[cfg(feature = "tls")]
      return validated_tls_cache_builds();
      #[cfg(not(feature = "tls"))]
      0
    }
    pub fn tls_cache_hits(&self) -> u64 {
      #[cfg(feature = "tls")]
      return validated_tls_cache_hits();
      #[cfg(not(feature = "tls"))]
      0
    }

    pub fn with_config(cfg: NtexTransportConfig) -> Result<Self, HttpError> {
      #[cfg(not(feature = "tls"))]
      if cfg.tls.is_some() {
        return Err(HttpError::config_error("TLS support is disabled; enable the `tls` feature"));
      }
      #[cfg(feature = "tls")]
      let (default_tls, default_tls_digest) = {
        let tc = cfg.tls.unwrap_or_default();
        (cached_http_rustls_client_config(&tc)?, tc.digest())
      };
      let (dns, count, max_pool) = (cfg.dns_cache.unwrap_or_default(), cfg.workers.max(1), cfg.pool_limit);
      let (mut workers, mut handles) = (Vec::with_capacity(count), Vec::with_capacity(count));
      for i in 0..count {
        let (tx, rx) = mpsc::unbounded_channel();
        let wdns = dns.clone();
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
    fn worker_slot_for(&self, url: &Url, init: &FetchInit) -> usize {
      let n = self.workers.len();
      if n <= 1 {
        return 0;
      }
      let mut h = blake3::Hasher::new();
      if let Some(p) = &init.proxy {
        h.update(b"proxy\xff");
        hash_lower(&mut h, &p.host);
        h.update(&p.port.to_le_bytes());
      } else if url.host_str().is_none() {
        return self.next_worker_slot();
      }
      hash_lower(&mut h, url.scheme());
      h.update(&[0xff]);
      if let Some(host) = url.host_str() {
        hash_lower(&mut h, host);
      }
      h.update(&url.port_or_known_default().unwrap_or(0).to_le_bytes());
      (u64::from_le_bytes(h.finalize().as_bytes()[..8].try_into().unwrap_or([0; 8])) as usize) % n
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
    fn resolve_tls(&self, cfg: Option<&HttpTlsConfig>, pre: Option<&([u8; 32], Arc<RustlsClientConfig>)>) -> Result<(Arc<RustlsClientConfig>, Option<[u8; 32]>), HttpError> {
      let Some(cfg) = cfg else {
        return Ok((Arc::clone(&self.default_tls), None));
      };
      let dig = cfg.digest();
      if dig == self.default_tls_digest {
        return Ok((Arc::clone(&self.default_tls), None));
      }
      if let Some((pd, pc)) = pre
        && *pd == dig
      {
        return Ok((Arc::clone(pc), Some(dig)));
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
      let join = move || {
        for h in hs {
          let _ = h.join();
        }
      };
      if let Ok(rt) = tokio::runtime::Handle::try_current() {
        rt.spawn_blocking(join);
      } else {
        join();
      }
    }
  }
  impl HttpTransport for NtexHttpTransport {
    fn fetch(&self, url: Url, init: FetchInit) -> FetchFuture {
      if self.is_closed() {
        return Box::pin(async move { Err(net_err(&init.method, url.as_str(), "transport closed")) });
      }
      if let Some(sig) = &init.signal
        && sig.is_aborted()
      {
        let err = abort_reason_to_error(sig.reason().unwrap_or_else(|| "request aborted".into()), &init.method, url.as_str());
        return Box::pin(async move { Err(err) });
      }
      #[cfg(feature = "tls")]
      let (tls, tls_digest): (TlsArg, Option<[u8; 32]>) = match self.resolve_tls(init.tls.as_deref(), init.resolved_tls.as_ref()) {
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
      let ok = self.workers[self.worker_slot_for(&url, &init)].send(WorkerCmd::Fetch { url: url.clone(), init: Box::new(init), tls, tls_digest, reply: tx }).is_ok();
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
      let hs = self.initiate_shutdown();
      Box::pin(async move {
        let _ = tokio::task::spawn_blocking(move || {
          for h in hs {
            let _ = h.join();
          }
        })
        .await;
      })
    }
  }

  #[derive(Debug, Clone, PartialEq, Eq, Hash)]
  enum ClientPoolKey {
    DirectTls([u8; 32], bool, bool, bool),
    Proxy(bool, String, u16, Option<[u8; 32]>, bool, bool, bool, Option<[u8; 32]>),
  }

  fn run_worker(mut rx: mpsc::UnboundedReceiver<WorkerCmd>, max_pool: usize, default_tls: TlsArg, dns: SsrfDnsCache) {
    ntex::rt::System::new("cordis-http", ntex::rt::DefaultRuntime).block_on(async move {
      let pins = WorkerPinTable::new();
      let timeouts = WorkerTimeoutTable::new();
      let mk =
        |bp, lb, no_ka, tag| build_ntex_client(DirectConnector(PinCtx { pins: Some(pins.clone()), pinned: None, proxy_pinned: None, bp, lb }), &default_tls, tag, no_ka, None, Some(timeouts.clone()));
      let direct: [Client; 6] = [
        mk(false, false, false, "cordis-http-direct"),
        mk(false, false, true, "cordis-http-direct-noka"),
        mk(true, false, false, "cordis-http-direct-ssrf"),
        mk(true, false, true, "cordis-http-direct-ssrf-noka"),
        mk(true, true, false, "cordis-http-direct-ssrf-lb"),
        mk(true, true, true, "cordis-http-direct-ssrf-lb-noka"),
      ];
      let pool = Rc::new(RefCell::new(LruCache::<ClientPoolKey, Client>::with_capacity(max_pool.max(1))));
      while let Some(cmd) = rx.recv().await {
        match cmd {
          WorkerCmd::Fetch { url, init, tls, tls_digest, reply } => {
            let (d, p, pins, timeouts, dns) = (direct.clone(), Rc::clone(&pool), pins.clone(), timeouts.clone(), dns.clone());
            ntex::rt::spawn(async move {
              execute_fetch(d, p, pins, timeouts, dns, url, *init, tls, tls_digest, reply).await;
            });
          }
          WorkerCmd::Shutdown => {
            pool.borrow_mut().drain_all();
            pins.clear();
            timeouts.clear();
            break;
          }
        }
      }
    });
  }

  fn validate_request_headers(headers: &HttpHeaders) -> Result<(), HttpError> {
    let (mut saw_te, mut saw_cl) = (false, false);
    for (k, v) in headers.iter() {
      if !is_valid_http_token(k) || !is_valid_http_field_value(v) || (k == "host" && (v.is_empty() || v.bytes().any(|b| b <= 0x20 || b"/?#@".contains(&b)))) {
        return Err(HttpError::config_error(format!("invalid HTTP header '{k}'")));
      }
      if k == "transfer-encoding" {
        let mut chunked = false;
        for tok in v.split(',').map(str::trim) {
          if tok.eq_ignore_ascii_case("chunked") && !chunked && !saw_te {
            chunked = true;
          } else {
            return Err(HttpError::config_error("unsupported Transfer-Encoding request header"));
          }
        }
        if !chunked {
          return Err(HttpError::config_error("invalid Transfer-Encoding request header"));
        }
        saw_te = true;
      } else if k == "content-length" {
        saw_cl = true;
      }
    }
    if saw_te && saw_cl {
      return Err(HttpError::config_error("conflicting Transfer-Encoding and Content-Length request headers"));
    }
    Ok(())
  }

  async fn validate_ssrf_target(dns: &SsrfDnsCache, url: &Url, pinned: Option<&[SocketAddr]>, bp: bool, lb: bool) -> Result<Option<Vec<SocketAddr>>, HttpError> {
    let ssrf_err = |m: &str| HttpError::config_error(format!("{SSRF_BLOCKED_PREFIX} {m}"));
    if !bp {
      return Ok(pinned.map(<[SocketAddr]>::to_vec));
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
      return Ok(Some(addrs.to_vec()));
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

  #[allow(clippy::too_many_arguments)]
  async fn execute_fetch(
    direct: [Client; 6], pool: Rc<RefCell<LruCache<ClientPoolKey, Client>>>, pins: WorkerPinTable, timeouts: WorkerTimeoutTable, dns: SsrfDnsCache, url: Url, mut init: FetchInit, tls: TlsArg,
    tls_digest: Option<[u8; 32]>, reply: oneshot::Sender<Result<HttpResponse, HttpError>>,
  ) {
    let url_str = sanitize_parsed_url(&url);
    let prep = async {
      if let Some(sig) = &init.signal
        && sig.is_aborted()
      {
        return Err(abort_reason_to_error(sig.reason().unwrap_or_else(|| "request aborted".into()), &init.method, &url_str));
      }
      let resolved_pinned = validate_ssrf_target(&dns, &url, init.pinned_addrs.as_deref(), init.block_private_ips, init.allow_loopback).await?;
      let resolved_proxy_pinned = if init.block_private_ips
        && let Some(proxy) = &init.proxy
      {
        Some(
          dns
            .resolve_host_port_with_loopback(&proxy.host, proxy.port, init.allow_loopback)
            .await
            .map_err(|e| HttpError::config_error(format!("{SSRF_BLOCKED_PREFIX} proxy {}", e.sanitized_reason())))?,
        )
      } else {
        None
      };
      validate_request_headers(&init.headers)?;
      let method = Method::from_bytes(init.method.as_bytes()).map_err(|_| HttpError::config_error(format!("invalid HTTP method: {}", init.method)))?;
      Ok((resolved_pinned, resolved_proxy_pinned, method))
    }
    .await;
    let (resolved_pinned, resolved_proxy_pinned, method) = match prep {
      Ok(v) => v,
      Err(e) => {
        let _ = reply.send(Err(e));
        return;
      }
    };
    let wants_close = init.keep_alive == Some(false) || init.headers.get_all("connection").iter().any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")));
    let is_https = url.scheme().eq_ignore_ascii_case("https");
    let no_ka = wants_close || (init.proxy.is_some() && !is_https && !init.body.is_replayable());
    let target_port = url.port_or_known_default().unwrap_or(if is_https { 443 } else { 80 });
    let (_pin_guard, pin_conflict) = if (init.proxy.is_none() || init.block_private_ips)
      && let Some(host) = url.host_str()
    {
      let key = PinKey::new(host, target_port, init.block_private_ips, init.allow_loopback, false);
      match resolved_pinned.as_ref() {
        Some(addrs) => pins.acquire(key, addrs.clone(), !no_ka).map_or((None, true), |g| (Some(g), false)),
        None => pins.acquire_unpinned(key, !no_ka).map_or((None, true), |g| (Some(g), false)),
      }
    } else {
      (None, false)
    };
    let (_proxy_pin_guard, proxy_pin_conflict) = if let (Some(proxy), Some(addrs)) = (init.proxy.as_ref(), resolved_proxy_pinned.as_ref()) {
      let key = PinKey::new(&proxy.host, proxy.port, init.block_private_ips, init.allow_loopback, true);
      pins.acquire(key, addrs.clone(), !no_ka).map_or((None, true), |g| (Some(g), false))
    } else {
      (None, false)
    };
    let connect_timeout = init.connect_timeout.filter(|&ms| ms > 0).or_else(|| init.headers_timeout.filter(|&ms| ms > 0));
    let (timeout_guard, timeout_conflict) =
      if let Some(host) = url.host_str() { timeouts.acquire(TimeoutKey::new(host, target_port), connect_timeout).map_or((None, true), |g| (Some(g), false)) } else { (None, false) };
    let (client, pool_key) = select_client(
      &direct,
      &pool,
      &pins,
      &timeouts,
      &url,
      &init,
      no_ka,
      pin_conflict || proxy_pin_conflict,
      timeout_conflict,
      connect_timeout,
      resolved_pinned.as_deref(),
      resolved_proxy_pinned.as_deref(),
      &tls,
      tls_digest,
    );
    let proxy_auth = init.proxy.as_ref().filter(|_| !is_https && !init.headers.contains("proxy-authorization")).and_then(|p| p.authorization.clone());
    let req_timeout = init.headers_timeout.filter(|&ms| ms > 0);
    let can_retry_stale = matches!(method, Method::GET | Method::HEAD | Method::PUT | Method::DELETE | Method::OPTIONS | Method::TRACE) && init.body.is_replayable() && !wants_close && !is_https;
    let add_close = init.keep_alive == Some(false) && !init.headers.contains("connection");

    let send_once = |body: RequestBody| {
      let mut req = client.request(method.clone(), url.as_str());
      for (k, v) in init.headers.iter() {
        req = req.header(k, v);
      }
      if let Some(auth) = &proxy_auth {
        req = req.header("proxy-authorization", auth.as_str());
      }
      if add_close {
        req = req.header("connection", "close");
      }
      async move {
        match body {
          RequestBody::Empty => req.send().await,
          RequestBody::Bytes { data, .. } => req.send_body(bytes_to_ntex(data)).await,
          RequestBody::Stream { .. } => {
            let s = body.take_stream().ok_or(ClientError::Timeout)?;
            req.send_stream(s.map(|r| r.map(bytes_to_ntex).map_err(|e| io::Error::other(e.to_string())))).await
          }
        }
      }
    };

    let first_body = if can_retry_stale { init.body.clone() } else { std::mem::take(&mut init.body) };
    let to_spec = req_timeout.map(|ms| (Duration::from_millis(ms), ms));
    let mut resp = match run_with_timeout_and_abort(send_once(first_body), to_spec, init.signal.as_ref(), &init.method, &url_str).await {
      Ok(Ok(r)) => r,
      Ok(Err(e)) if can_retry_stale && is_stale_disconnect(&e) => {
        match run_with_timeout_and_abort(send_once(std::mem::take(&mut init.body)), to_spec, init.signal.as_ref(), &init.method, &url_str).await {
          Ok(Ok(r)) => r,
          Ok(Err(e2)) => {
            let _ = reply.send(Err(map_client_err(&e2, &init, &url_str, req_timeout, connect_timeout)));
            return;
          }
          Err(e2) => {
            let _ = reply.send(Err(e2));
            return;
          }
        }
      }
      Ok(Err(e)) => {
        let _ = reply.send(Err(map_client_err(&e, &init, &url_str, req_timeout, connect_timeout)));
        return;
      }
      Err(e) => {
        let _ = reply.send(Err(e));
        return;
      }
    };
    drop(timeout_guard);

    if resp.headers().get_all(TRANSFER_ENCODING).any(|v| !v.to_str().is_ok_and(|s| s.trim().eq_ignore_ascii_case("chunked"))) {
      let _ = reply.send(Err(net_err(&init.method, &url_str, "unsupported Transfer-Encoding header")));
      return;
    }
    let mut resp_headers = HttpHeaders::new();
    for (k, v) in resp.headers().iter() {
      if let Ok(val) = v.to_str() {
        resp_headers.append_lower(k.as_str(), val);
      }
    }
    let (status, status_text) = (resp.status().as_u16(), resp.status().canonical_reason().unwrap_or("").to_owned());
    if (status == 101 || resp_headers.get_all("connection").iter().any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("upgrade"))))
      && let Some(key) = pool_key
    {
      pool.borrow_mut().remove(&key);
    }
    if init.redirect == RedirectMode::Follow
      && matches!(status, 301 | 302 | 303 | 307 | 308)
      && let Some(loc) = resp_headers.get("location")
      && let Ok(next_url) = url.join(loc)
      && !matches!(next_url.scheme(), "http" | "https")
    {
      let _ = reply.send(Err(HttpError::redirect_error(&init.method, &url_str, format!("unsupported redirect scheme '{}'", next_url.scheme()))));
      return;
    }
    let decl_len = resp_headers.get("content-length").and_then(|v| v.trim().parse::<u64>().ok());
    if method == Method::HEAD || matches!(status, 204 | 304) || (decl_len == Some(0) && !resp_headers.contains("transfer-encoding")) {
      let mut out = HttpResponse::empty(status, status_text).with_url(url_str).with_headers(resp_headers);
      out.body.set_declared_content_length(decl_len);
      let _ = reply.send(Ok(out));
      return;
    }
    let (tx, rx) = mpsc::channel::<Result<NtexBytes, HttpError>>(16);
    let stream = futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|item| (item.map(ntex_bytes_to_bytes), rx)) });
    let mut out = HttpResponse::streaming(status, status_text, stream).with_url(url_str.clone()).with_headers(resp_headers);
    out.body.set_declared_content_length(decl_len);
    if reply.send(Ok(out)).is_err() {
      return;
    }
    let bt = init.body_timeout.filter(|&ms| ms > 0);
    let body_dl = bt.and_then(|ms| Instant::now().checked_add(Duration::from_millis(ms)));
    loop {
      let to = match body_dl {
        Some(d) => match d.checked_duration_since(Instant::now()) {
          Some(rem) if !rem.is_zero() => Some((rem, bt.unwrap_or(0))),
          _ => {
            let _ = tx.send(Err(HttpError::timeout(&init.method, &url_str, bt.unwrap_or(0)))).await;
            break;
          }
        },
        None => None,
      };
      let next_chunk = run_with_timeout_and_abort(resp.next(), to, init.signal.as_ref(), &init.method, &url_str);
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
          let _ = tx.send(Err(net_err(&init.method, &url_str, e.to_string()))).await;
          break;
        }
        Err(e) => {
          let _ = tx.send(Err(e)).await;
          break;
        }
        _ => break,
      }
    }
  }

  #[allow(clippy::too_many_arguments)]
  fn select_client(
    direct: &[Client; 6], pool: &Rc<RefCell<LruCache<ClientPoolKey, Client>>>, pins: &WorkerPinTable, timeouts: &WorkerTimeoutTable, url: &Url, init: &FetchInit, no_ka: bool, pin_conflict: bool,
    timeout_conflict: bool, connect_timeout: Option<u64>, resolved_pinned: Option<&[SocketAddr]>, resolved_proxy_pinned: Option<&[SocketAddr]>, tls: &TlsArg, tls_digest: Option<[u8; 32]>,
  ) -> (Client, Option<ClientPoolKey>) {
    let (bp, lb) = (init.block_private_ips, init.block_private_ips && init.allow_loopback);
    let pool_get = |key: ClientPoolKey, build: &mut dyn FnMut() -> Client| -> (Client, Option<ClientPoolKey>) {
      let mut p = pool.borrow_mut();
      if let Some(c) = p.get(&key) {
        return (c.clone(), Some(key));
      }
      let c = build();
      p.insert(key.clone(), c.clone());
      (c, Some(key))
    };
    if let Some(proxy) = &init.proxy {
      let is_https = url.scheme().eq_ignore_ascii_case("https");
      let mk = |table, pinned, proxy_pinned, tag, fixed_to, to_table: Option<WorkerTimeoutTable>| {
        let pctx = PinCtx { pins: table, pinned, proxy_pinned, bp, lb };
        if is_https {
          build_ntex_client(ProxyConnectConnector(proxy.host.clone(), proxy.port, proxy.authorization.clone(), proxy.sanitized_url.clone(), pctx), tls, tag, no_ka, fixed_to, to_table)
        } else {
          Client::builder().connector(TimeoutConnector { inner: HttpProxyConnector(proxy.host.clone(), proxy.port, pctx), fixed_ms: fixed_to, timeouts: to_table }).build(client_shared_cfg(tag, no_ka))
        }
      };
      if (pin_conflict && bp) || timeout_conflict {
        return (mk(None, resolved_pinned.map(<[SocketAddr]>::to_vec), resolved_proxy_pinned.map(<[SocketAddr]>::to_vec), "cordis-http-proxy-conflict", connect_timeout, None), None);
      }
      let key = ClientPoolKey::Proxy(is_https, proxy.host.to_ascii_lowercase(), proxy.port, proxy.auth_digest(), bp, lb, no_ka, is_https.then_some(tls_digest).flatten());
      let tag = match (is_https, no_ka) {
        (true, false) => "cordis-http-proxy-connect",
        (true, true) => "cordis-http-proxy-connect-noka",
        (false, false) => "cordis-http-proxy-http",
        (false, true) => "cordis-http-proxy-http-noka",
      };
      return pool_get(key, &mut || mk(Some(pins.clone()), None, None, tag, None, Some(timeouts.clone())));
    }
    if pin_conflict || timeout_conflict {
      return (
        build_ntex_client(
          DirectConnector(PinCtx { pins: None, pinned: resolved_pinned.map(<[SocketAddr]>::to_vec), proxy_pinned: None, bp, lb }),
          tls,
          "cordis-http-direct-conflict",
          no_ka,
          connect_timeout,
          None,
        ),
        None,
      );
    }
    let Some(digest) = tls_digest else {
      let idx = if !bp { no_ka as usize } else { 2 + (lb as usize) * 2 + no_ka as usize };
      return (direct[idx].clone(), None);
    };
    let tag = if no_ka { "cordis-http-direct-tls-noka" } else { "cordis-http-direct-tls" };
    pool_get(ClientPoolKey::DirectTls(digest, bp, lb, no_ka), &mut || {
      build_ntex_client(DirectConnector(PinCtx { pins: Some(pins.clone()), pinned: None, proxy_pinned: None, bp, lb }), tls, tag, no_ka, None, Some(timeouts.clone()))
    })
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
}

#[cfg(not(target_arch = "wasm32"))]
pub use native::{NtexHttpTransport, NtexTransportConfig};
