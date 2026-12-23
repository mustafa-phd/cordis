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
  use std::collections::VecDeque;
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
  const PROXY_POOL_MAX_IDLE_PER_KEY: usize = 8;
  const PROXY_POOL_IDLE_TTL: Duration = Duration::from_secs(60);
  const STREAM_SLICE_BYTES: usize = 64 * 1024;
  const MAX_INFO_RESPONSES: usize = 8;
  const MAX_INFO_HEAD_BYTES: usize = 64 * 1024;
  const MAX_CHUNK_TRAILER_LINES: usize = 64;
  const MAX_CHUNK_TRAILER_BYTES: usize = 16 * 1024;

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
    pinned: Option<Vec<SocketAddr>>,
    block_private: bool,
  }
  impl Service<SharedCfg, Connect<ntex::url::Url>> for ProxyConnectConnector {
    type Res = Io<Base>;
    type Error = NtexError<ConnectError>;
    async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
      let io_e = |e: io::Error| NtexError::from(ConnectError::Io(e));
      let authority = if self.block_private {
        let Some(addr) = self.pinned.as_deref().and_then(|addrs| addrs.first().copied()) else {
          let msg = format!("{SSRF_BLOCKED_PREFIX} missing pinned address for proxied CONNECT");
          return Err(io_e(io::Error::new(io::ErrorKind::PermissionDenied, msg)));
        };
        format_authority(&addr.ip().to_string(), addr.port())
      } else {
        format_authority(req.host(), req.port())
      };
      let io = connect_tcp_addrs(&self.proxy_host, self.proxy_port, ctx.st().clone()).await.map_err(io_e)?;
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
      let (_, status, reason) = parse_status_line(status_line).map_err(io_e)?;
      if status != 200 {
        let msg = format!("proxy CONNECT to {authority} via {} failed with HTTP {status} {reason}", self.sanitized_proxy);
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
    let mut scanned = 0usize;
    loop {
      let found = io.with_read_dst(|src| {
        let mut pos = scanned.saturating_sub(3);
        while let Some(rel) = memchr::memchr(b'\r', &src[pos..]) {
          let idx = pos + rel;
          if idx + 4 <= src.len() && &src[idx..idx + 4] == b"\r\n\r\n" {
            let end = idx + 4;
            if end > max_bytes {
              return Err(io::Error::new(io::ErrorKind::InvalidData, "HTTP response header too large"));
            }
            let head = src[..end].to_vec();
            src.advance_to(end);
            return Ok(Some(head));
          }
          pos = idx + 1;
        }
        scanned = src.len();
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
    let mut scanned = 0usize;
    loop {
      let found = io.with_read_dst(|src| {
        let mut pos = scanned.saturating_sub(1);
        while let Some(rel) = memchr::memchr(b'\r', &src[pos..]) {
          let idx = pos + rel;
          if idx + 2 <= src.len() && src[idx + 1] == b'\n' {
            if idx > max_bytes {
              return Err(io::Error::new(io::ErrorKind::InvalidData, "chunk header line too large"));
            }
            let raw = &src[..idx];
            if raw.iter().any(|&b| b == b'\r' || b == b'\n') {
              return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid bare CR/LF in chunked framing"));
            }
            let line = std::str::from_utf8(raw).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in chunked framing"))?.to_owned();
            src.advance_to(idx + 2);
            return Ok(Some(line));
          }
          pos = idx + 1;
        }
        scanned = src.len();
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

  async fn read_io_exact(io: &Io<Base>, len: usize) -> io::Result<NtexBytes> {
    if len == 0 {
      return Ok(NtexBytes::new());
    }
    if let Some(exact) = io.with_read_dst(|src| (src.len() >= len).then(|| src.split_to(len))) {
      return Ok(exact);
    }
    let mut out = NtexBytesMut::with_capacity(len.min(STREAM_SLICE_BYTES));
    let mut rem = len;
    while rem > 0 {
      let took = io.with_read_dst(|src| {
        if src.is_empty() {
          return 0;
        }
        let n = src.len().min(rem);
        out.extend_from_slice(&src[..n]);
        src.advance_to(n);
        n
      });
      if took > 0 {
        rem -= took;
        continue;
      }
      if io.read_more().await?.is_none() {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF in response body"));
      }
    }
    Ok(out.freeze())
  }

  fn parse_status_line(line: &str) -> io::Result<(bool, u16, String)> {
    let Some((ver, rest)) = line.split_once(' ') else {
      return Err(io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP status line"));
    };
    if !ver.starts_with("HTTP/") {
      return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP version in status line"));
    }
    let is_http_11 = ver == "HTTP/1.1";
    let rest = rest.trim_start();
    let (code_str, reason) = rest.split_once(' ').unwrap_or((rest, ""));
    let code = code_str.parse::<u16>().map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP status code"))?;
    Ok((is_http_11, code, reason.trim().to_owned()))
  }

  fn parse_http_head(raw: &[u8]) -> io::Result<(bool, u16, String, HttpHeaders)> {
    let text = std::str::from_utf8(raw).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in HTTP response headers"))?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let (is_http_11, status, reason) = parse_status_line(status_line)?;
    let mut headers = HttpHeaders::new();
    for line in lines {
      if line.is_empty() {
        break;
      }
      if let Some((k, v)) = line.split_once(':') {
        headers.append(k.trim().to_owned(), v.trim().to_owned());
      }
    }
    Ok((is_http_11, status, reason, headers))
  }

  fn header_has_token(headers: &HttpHeaders, name: &str, token: &str) -> bool {
    headers.get_all(name).iter().any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
  }

  fn parse_transfer_encoding<'a>(values: impl IntoIterator<Item = &'a str>) -> Result<bool, &'static str> {
    let mut saw_header = false;
    let mut saw_chunked = false;
    for raw in values {
      saw_header = true;
      for part in raw.split(',') {
        let token = part.trim();
        if token.is_empty() {
          return Err("invalid Transfer-Encoding header");
        }
        if token.eq_ignore_ascii_case("chunked") {
          if saw_chunked {
            return Err("duplicate chunked Transfer-Encoding header");
          }
          saw_chunked = true;
        } else {
          return Err("unsupported Transfer-Encoding header");
        }
      }
    }
    if saw_header && !saw_chunked {
      return Err("Transfer-Encoding must end with chunked");
    }
    Ok(saw_chunked)
  }

  fn parse_content_length(headers: &HttpHeaders) -> Result<Option<u64>, &'static str> {
    let mut resolved: Option<u64> = None;
    for raw in headers.get_all("content-length") {
      for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
          return Err("invalid Content-Length header");
        }
        let n = trimmed.parse::<u64>().map_err(|_| "invalid Content-Length header")?;
        if let Some(prev) = resolved
          && prev != n
        {
          return Err("conflicting Content-Length headers");
        }
        resolved = Some(n);
      }
    }
    Ok(resolved)
  }

  fn absolute_form_target(url: &Url, pinned: Option<SocketAddr>) -> Result<String, HttpError> {
    let mut clean = url.clone();
    let _ = (clean.set_username(""), clean.set_password(None));
    clean.set_fragment(None);
    if let Some(addr) = pinned {
      clean.set_ip_host(addr.ip()).map_err(|()| HttpError::config_error(format!("{SSRF_BLOCKED_PREFIX} failed to pin proxy target IP")))?;
      let port_opt = (Some(addr.port()) != crate::config::default_port(clean.scheme())).then_some(addr.port());
      clean.set_port(port_opt).map_err(|()| HttpError::config_error(format!("{SSRF_BLOCKED_PREFIX} failed to pin proxy target port")))?;
    }
    Ok(clean.into())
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
    Pinned {
      host: String,
      port: u16,
      addrs: Vec<SocketAddr>,
      block_private: bool,
      allow_loopback: bool,
      tls_digest: Option<[u8; 32]>,
    },
    Proxy {
      proxy_host: String,
      proxy_port: u16,
      auth_digest: Option<[u8; 32]>,
      target_host: Option<String>,
      target_port: Option<u16>,
      addrs: Vec<SocketAddr>,
      block_private: bool,
      allow_loopback: bool,
      tls_digest: Option<[u8; 32]>,
    },
  }

  #[derive(Debug, Clone, PartialEq, Eq, Hash)]
  struct HttpProxyPoolKey {
    proxy_host: String,
    proxy_port: u16,
    auth_digest: Option<[u8; 32]>,
  }

  struct IdleProxyConn {
    io: Io<Base>,
    last_used: Instant,
  }

  type HttpProxyPool = Rc<RefCell<LruCache<HttpProxyPoolKey, VecDeque<IdleProxyConn>>>>;

  fn checkout_proxy_conn(pool: &HttpProxyPool, key: &HttpProxyPoolKey) -> Option<Io<Base>> {
    let mut p = pool.borrow_mut();
    let queue = p.get_mut(key)?;
    let now = Instant::now();
    while let Some(conn) = queue.pop_back() {
      if !conn.io.is_closed() && now.saturating_duration_since(conn.last_used) <= PROXY_POOL_IDLE_TTL {
        return Some(conn.io);
      }
      conn.io.close();
    }
    None
  }

  fn checkin_proxy_conn(pool: &HttpProxyPool, key: HttpProxyPoolKey, io: Io<Base>) {
    if io.is_closed() || !io.with_read_dst(|src| src.is_empty()) {
      io.close();
      return;
    }
    let mut p = pool.borrow_mut();
    if let Some(queue) = p.get_mut(&key) {
      while queue.len() >= PROXY_POOL_MAX_IDLE_PER_KEY {
        if let Some(old) = queue.pop_front() {
          old.io.close();
        }
      }
      queue.push_back(IdleProxyConn { io, last_used: Instant::now() });
    } else {
      let mut queue = VecDeque::with_capacity(PROXY_POOL_MAX_IDLE_PER_KEY);
      queue.push_back(IdleProxyConn { io, last_used: Instant::now() });
      if let Some(mut evicted) = p.insert(key, queue) {
        while let Some(old) = evicted.pop_front() {
          old.io.close();
        }
      }
    }
  }

  fn run_worker(mut rx: mpsc::UnboundedReceiver<WorkerCmd>, max_pool: usize, default_tls: TlsArg, dns: SsrfDnsCache) {
    ntex::rt::System::new("cordis-http", ntex::rt::DefaultRuntime).block_on(async move {
      let direct = build_ntex_client(DirectConnector { dns_cache: dns.clone(), pinned: None, block_private: false, allow_loopback: false }, &default_tls, "cordis-http-direct");
      let pool = Rc::new(RefCell::new(LruCache::<ClientPoolKey, Client>::with_capacity(max_pool.max(1))));
      let proxy_pool: HttpProxyPool = Rc::new(RefCell::new(LruCache::with_capacity(max_pool.max(1))));
      let proxy_io_cfg = SharedCfg::new("cordis-http-proxy").add(IoConfig::new().set_connect_timeout(Millis::ZERO)).build();
      while let Some(cmd) = rx.recv().await {
        match cmd {
          WorkerCmd::Fetch { url, init, tls, tls_digest, reply } => {
            let (d, p, pp, pcfg, dns) = (direct.clone(), Rc::clone(&pool), Rc::clone(&proxy_pool), proxy_io_cfg.clone(), dns.clone());
            ntex::rt::spawn(async move {
              let _ = reply.send(execute_fetch(d, p, pp, pcfg, dns, url, *init, tls, tls_digest).await);
            });
          }
          WorkerCmd::Shutdown => {
            pool.borrow_mut().drain_all();
            for mut q in proxy_pool.borrow_mut().drain_all() {
              while let Some(conn) = q.pop_front() {
                conn.io.close();
              }
            }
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

  #[allow(clippy::too_many_arguments)]
  async fn execute_fetch(
    direct: Client, pool: Rc<RefCell<LruCache<ClientPoolKey, Client>>>, proxy_pool: HttpProxyPool, proxy_io_cfg: SharedCfg, dns: SsrfDnsCache, url: Url, init: FetchInit, tls: TlsArg,
    tls_digest: Option<[u8; 32]>,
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
      return execute_http_proxy_fetch(proxy_pool, proxy_io_cfg, &url, &url_str, &init, &validated, proxy, resolved_pinned.as_deref()).await;
    }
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
        RequestBody::Bytes { data, .. } => req.send_body(bytes_to_ntex(data)).await,
        RequestBody::Stream { .. } => {
          let s = init.body.take_stream().ok_or(ClientError::Timeout)?;
          req.send_stream(s.map(|r| r.map(|b| bytes_to_ntex(&b)).map_err(|e| io::Error::other(e.to_string())))).await
        }
      }
    };
    let mut resp = run_with_timeout_and_abort(send_fut, req_timeout.map(|ms| (Duration::from_millis(ms), ms)), init.signal.as_ref(), &init.method, &url_str).await?.map_err(|e| match &*e {
      ClientError::Timeout => HttpError::timeout(&init.method, &url_str, req_timeout.unwrap_or(0)),
      ClientError::Connect(ntex::client::error::ConnectError::Disconnected(Some(io_err)) | ntex::client::error::ConnectError::Resolver(io_err)) => {
        if io_err.kind() == io::ErrorKind::TimedOut {
          HttpError::timeout(&init.method, &url_str, init.connect_timeout.unwrap_or(0))
        } else {
          let msg = io_err.to_string();
          if msg.starts_with(SSRF_BLOCKED_PREFIX) { HttpError::config_error(msg) } else { net_err(&init.method, &url_str, msg) }
        }
      }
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

  enum ProxyReadErr {
    Io(io::Error),
    Http(HttpError),
  }
  impl From<io::Error> for ProxyReadErr {
    fn from(e: io::Error) -> Self {
      Self::Io(e)
    }
  }

  #[allow(clippy::too_many_arguments)]
  async fn execute_http_proxy_fetch(
    proxy_pool: HttpProxyPool, proxy_io_cfg: SharedCfg, url: &Url, url_str: &str, init: &FetchInit, validated: &[(String, String)], proxy: &ResolvedProxy, resolved_pinned: Option<&[SocketAddr]>,
  ) -> Result<HttpResponse, HttpError> {
    let pinned_target = if init.block_private_ips {
      let Some(addr) = resolved_pinned.and_then(|addrs| addrs.first().copied()) else {
        return Err(HttpError::config_error(format!("{SSRF_BLOCKED_PREFIX} missing pinned address for proxied request")));
      };
      Some(addr)
    } else {
      None
    };
    let abs_target = absolute_form_target(url, pinned_target)?;
    let has_hdr = |name: &str| validated.iter().any(|(k, _)| k.eq_ignore_ascii_case(name));
    let req_close = init.keep_alive == Some(false)
      || validated.iter().any(|(k, v)| (k.eq_ignore_ascii_case("connection") || k.eq_ignore_ascii_case("proxy-connection")) && v.split(',').any(|t| t.trim().eq_ignore_ascii_case("close")));
    let want_keep_alive = !req_close;

    let mut head = format!("{} {abs_target} HTTP/1.1\r\n", init.method);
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
    if !has_hdr("connection") && init.keep_alive == Some(false) {
      head.push_str("connection: close\r\n");
    }
    let caller_chunked = parse_transfer_encoding(validated.iter().filter(|(k, _)| k.eq_ignore_ascii_case("transfer-encoding")).map(|(_, v)| v.as_str())).map_err(HttpError::config_error)?;
    if caller_chunked && has_hdr("content-length") {
      return Err(HttpError::config_error("conflicting Transfer-Encoding and Content-Length request headers"));
    }
    let send_chunked = if caller_chunked {
      true
    } else {
      match &init.body {
        RequestBody::Empty => {
          if matches!(init.method.as_str(), "POST" | "PUT" | "PATCH") && !has_hdr("content-length") {
            head.push_str("content-length: 0\r\n");
          }
          false
        }
        RequestBody::Bytes { data, .. } => {
          if !has_hdr("content-length") {
            head.push_str(&format!("content-length: {}\r\n", data.len()));
          }
          false
        }
        RequestBody::Stream { .. } => {
          if !has_hdr("content-length") {
            head.push_str("transfer-encoding: chunked\r\n");
            true
          } else {
            false
          }
        }
      }
    };
    head.push_str("\r\n");

    let pool_key = HttpProxyPoolKey { proxy_host: proxy.host.to_ascii_lowercase(), proxy_port: proxy.port, auth_digest: proxy.auth_digest() };
    let req_timeout = init.headers_timeout.or(init.connect_timeout).filter(|&ms| ms > 0);
    let connect_and_head = async {
      let mut attempt = 0u8;
      loop {
        let (io, reused) = if attempt == 0 && want_keep_alive {
          if let Some(pooled_io) = checkout_proxy_conn(&proxy_pool, &pool_key) {
            (pooled_io, true)
          } else {
            let io =
              connect_tcp_addrs(&proxy.host, proxy.port, proxy_io_cfg.clone()).await.map_err(|e| net_err(&init.method, url_str, format!("proxy {} connect failed: {e}", proxy.sanitized_url)))?;
            (io, false)
          }
        } else {
          let io = connect_tcp_addrs(&proxy.host, proxy.port, proxy_io_cfg.clone()).await.map_err(|e| net_err(&init.method, url_str, format!("proxy {} connect failed: {e}", proxy.sanitized_url)))?;
          (io, false)
        };
        let send_and_read = async {
          io.encode_slice(head.as_bytes()).map_err(|e| net_err(&init.method, url_str, format!("proxy {} write failed: {e}", proxy.sanitized_url)))?;
          match &init.body {
            RequestBody::Empty => {
              if send_chunked {
                io.encode_slice(b"0\r\n\r\n").map_err(|e| net_err(&init.method, url_str, e.to_string()))?;
              }
              io.flush(true).await.map_err(|e| net_err(&init.method, url_str, format!("proxy {} flush failed: {e}", proxy.sanitized_url)))?;
            }
            RequestBody::Bytes { data, .. } => {
              if send_chunked {
                if !data.is_empty() {
                  io.encode_slice(format!("{:x}\r\n", data.len()).as_bytes()).map_err(|e| net_err(&init.method, url_str, e.to_string()))?;
                  io.encode_slice(data).map_err(|e| net_err(&init.method, url_str, format!("proxy {} write body failed: {e}", proxy.sanitized_url)))?;
                  io.encode_slice(b"\r\n").map_err(|e| net_err(&init.method, url_str, e.to_string()))?;
                }
                io.encode_slice(b"0\r\n\r\n").map_err(|e| net_err(&init.method, url_str, e.to_string()))?;
              } else if !data.is_empty() {
                io.encode_slice(data).map_err(|e| net_err(&init.method, url_str, format!("proxy {} write body failed: {e}", proxy.sanitized_url)))?;
              }
              io.flush(true).await.map_err(|e| net_err(&init.method, url_str, format!("proxy {} flush failed: {e}", proxy.sanitized_url)))?;
            }
            RequestBody::Stream { .. } => {
              io.flush(true).await.map_err(|e| net_err(&init.method, url_str, format!("proxy {} flush failed: {e}", proxy.sanitized_url)))?;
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
                io.flush(true).await.map_err(|e| net_err(&init.method, url_str, format!("proxy {} flush failed: {e}", proxy.sanitized_url)))?;
              }
              if send_chunked {
                io.encode_slice(b"0\r\n\r\n").map_err(|e| net_err(&init.method, url_str, e.to_string()))?;
                io.flush(true).await.map_err(|e| net_err(&init.method, url_str, format!("proxy {} flush failed: {e}", proxy.sanitized_url)))?;
              }
            }
          }
          let (mut info_count, mut info_bytes) = (0usize, 0usize);
          loop {
            let raw_head = read_http_head(&io, 64 * 1024).await.map_err(|e| net_err(&init.method, url_str, format!("proxy {} read failed: {e}", proxy.sanitized_url)))?;
            let (is_http_11, status, status_text, resp_headers) = parse_http_head(&raw_head).map_err(|e| net_err(&init.method, url_str, e.to_string()))?;
            if (100..200).contains(&status) && status != 101 {
              info_count += 1;
              info_bytes = info_bytes.saturating_add(raw_head.len());
              if info_count > MAX_INFO_RESPONSES || info_bytes > MAX_INFO_HEAD_BYTES {
                return Err(net_err(&init.method, url_str, "too many informational HTTP responses"));
              }
              continue;
            }
            return Ok((is_http_11, status, status_text, resp_headers));
          }
        };
        match send_and_read.await {
          Ok((is_http_11, status, status_text, resp_headers)) => return Ok((io, is_http_11, status, status_text, resp_headers)),
          Err(err) => {
            io.close();
            if reused && attempt == 0 && init.body.is_replayable() {
              attempt = 1;
              continue;
            }
            return Err(err);
          }
        }
      }
    };
    let (io, is_http_11, status, status_text, resp_headers) =
      run_with_timeout_and_abort(connect_and_head, req_timeout.map(|ms| (Duration::from_millis(ms), ms)), init.signal.as_ref(), &init.method, url_str).await??;
    if init.redirect == RedirectMode::Follow
      && matches!(status, 301 | 302 | 303 | 307 | 308)
      && let Some(loc) = resp_headers.get("location")
      && let Ok(next_url) = url.join(loc)
      && !matches!(next_url.scheme(), "http" | "https")
    {
      io.close();
      return Err(HttpError::redirect_error(&init.method, url_str, format!("unsupported redirect scheme '{}'", next_url.scheme())));
    }
    let is_chunked = match parse_transfer_encoding(resp_headers.get_all("transfer-encoding").iter().map(String::as_str)) {
      Ok(chunked) => chunked,
      Err(msg) => {
        io.close();
        return Err(net_err(&init.method, url_str, msg));
      }
    };
    let parsed_cl = match parse_content_length(&resp_headers) {
      Ok(len) => len,
      Err(msg) => {
        io.close();
        return Err(net_err(&init.method, url_str, msg));
      }
    };
    if is_chunked && parsed_cl.is_some() {
      io.close();
      return Err(net_err(&init.method, url_str, "conflicting Transfer-Encoding and Content-Length headers"));
    }
    let decl_len = if is_chunked { None } else { parsed_cl };
    let no_body = init.method.eq_ignore_ascii_case("HEAD") || matches!(status, 100..=199 | 204 | 304) || decl_len == Some(0);
    let resp_close = header_has_token(&resp_headers, "connection", "close") || header_has_token(&resp_headers, "proxy-connection", "close");
    let resp_upgrade = status == 101 || header_has_token(&resp_headers, "connection", "upgrade") || header_has_token(&resp_headers, "proxy-connection", "upgrade");
    let resp_keep_alive = is_http_11 || header_has_token(&resp_headers, "connection", "keep-alive") || header_has_token(&resp_headers, "proxy-connection", "keep-alive");
    let can_reuse = want_keep_alive && !resp_close && !resp_upgrade && resp_keep_alive && (no_body || is_chunked || decl_len.is_some());
    let ((tx, rx), bt, sig, m_o, u_o) = (mpsc::channel::<Result<NtexBytes, HttpError>>(32), init.body_timeout.filter(|&ms| ms > 0), init.signal.clone(), init.method.clone(), url_str.to_owned());
    let body_deadline = bt.and_then(|ms| Instant::now().checked_add(Duration::from_millis(ms)));
    let max_body_bytes = init.max_body_bytes;
    if !no_body {
      ntex::rt::spawn(async move {
        let mut remaining = decl_len;
        let mut chunk_remaining = 0usize;
        let mut body_bytes_read = 0usize;
        let mut clean_eof = false;
        if let (Some(limit), Some(decl)) = (max_body_bytes, decl_len)
          && decl > limit as u64
        {
          let _ = tx.send(Err(HttpError::decode_error("response body exceeded max_body_bytes"))).await;
          io.close();
          return;
        }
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
              if chunk_remaining == 0 {
                let line = read_io_line(&io, 4096).await?;
                let hex_part = match line.split_once(';') {
                  Some((sz, _)) => sz.trim_end_matches([' ', '\t']),
                  None => line.as_str(),
                };
                if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
                  return Err(ProxyReadErr::Io(io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size")));
                }
                let size = usize::from_str_radix(hex_part, 16).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
                if size == 0 {
                  let (mut trailer_lines, mut trailer_bytes) = (0usize, 0usize);
                  loop {
                    let trailer = read_io_line(&io, 4096).await?;
                    if trailer.is_empty() {
                      break;
                    }
                    trailer_lines += 1;
                    trailer_bytes = trailer_bytes.saturating_add(trailer.len() + 2);
                    if trailer_lines > MAX_CHUNK_TRAILER_LINES || trailer_bytes > MAX_CHUNK_TRAILER_BYTES {
                      return Err(ProxyReadErr::Io(io::Error::new(io::ErrorKind::InvalidData, "chunked trailers exceeded limit")));
                    }
                  }
                  return Ok::<_, ProxyReadErr>(None);
                }
                if let Some(limit) = max_body_bytes
                  && body_bytes_read.saturating_add(size) > limit
                {
                  return Err(ProxyReadErr::Http(HttpError::decode_error("response body exceeded max_body_bytes")));
                }
                chunk_remaining = size;
              }
              let cap = chunk_remaining.min(STREAM_SLICE_BYTES);
              let Some(slice) = read_io_chunk(&io, cap).await? else {
                return Err(ProxyReadErr::Io(io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF in chunked body")));
              };
              chunk_remaining -= slice.len();
              body_bytes_read = body_bytes_read.saturating_add(slice.len());
              if chunk_remaining == 0 {
                let crlf = read_io_exact(&io, 2).await?;
                if &crlf[..] != b"\r\n" {
                  return Err(ProxyReadErr::Io(io::Error::new(io::ErrorKind::InvalidData, "missing CRLF after chunk data")));
                }
              }
              Ok(Some(slice))
            } else if let Some(rem) = rem_snapshot {
              if rem == 0 {
                return Ok(None);
              }
              let cap = (rem as usize).min(STREAM_SLICE_BYTES);
              let Some(c) = read_io_chunk(&io, cap).await? else {
                return Err(ProxyReadErr::Io(io::Error::new(io::ErrorKind::UnexpectedEof, "truncated response body")));
              };
              body_bytes_read = body_bytes_read.saturating_add(c.len());
              if let Some(limit) = max_body_bytes
                && body_bytes_read > limit
              {
                return Err(ProxyReadErr::Http(HttpError::decode_error("response body exceeded max_body_bytes")));
              }
              Ok(Some(c))
            } else {
              let Some(c) = read_io_chunk(&io, STREAM_SLICE_BYTES).await? else {
                return Ok(None);
              };
              body_bytes_read = body_bytes_read.saturating_add(c.len());
              if let Some(limit) = max_body_bytes
                && body_bytes_read > limit
              {
                return Err(ProxyReadErr::Http(HttpError::decode_error("response body exceeded max_body_bytes")));
              }
              Ok(Some(c))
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
            Ok(Ok(None)) => {
              clean_eof = true;
              break;
            }
            Ok(Err(ProxyReadErr::Io(e))) => {
              let _ = tx.send(Err(net_err(&m_o, &u_o, e.to_string()))).await;
              break;
            }
            Ok(Err(ProxyReadErr::Http(e))) => {
              let _ = tx.send(Err(e)).await;
              break;
            }
            Err(e) => {
              let _ = tx.send(Err(e)).await;
              break;
            }
          }
        }
        if clean_eof && can_reuse {
          checkin_proxy_conn(&proxy_pool, pool_key, io);
        } else {
          io.close();
        }
      });
    } else {
      if can_reuse {
        checkin_proxy_conn(&proxy_pool, pool_key, io);
      } else {
        io.close();
      }
      drop(tx);
    }
    let stream = futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|i| (i, rx)) });
    let mut out = HttpResponse::streaming_ntex(status, status_text, stream).with_url(url_str).with_headers(resp_headers);
    out.body.set_declared_content_length(decl_len);
    Ok(out)
  }

  #[allow(clippy::too_many_arguments)]
  fn select_client(
    direct: &Client, pool: &Rc<RefCell<LruCache<ClientPoolKey, Client>>>, dns: &SsrfDnsCache, url: &Url, init: &FetchInit, resolved_pinned: Option<&[SocketAddr]>, tls: &TlsArg,
    tls_digest: Option<[u8; 32]>,
  ) -> Client {
    if let Some(proxy) = &init.proxy {
      let pinned_vec = if init.block_private_ips { resolved_pinned.map(<[SocketAddr]>::to_vec) } else { None };
      let mk_proxy = |pinned: Option<Vec<SocketAddr>>, tag: &'static str| {
        build_ntex_client(
          ProxyConnectConnector {
            proxy_host: proxy.host.clone(),
            proxy_port: proxy.port,
            proxy_auth: proxy.authorization.clone(),
            sanitized_proxy: proxy.sanitized_url.clone(),
            pinned,
            block_private: init.block_private_ips,
          },
          tls,
          tag,
        )
      };
      if init.keep_alive == Some(false) {
        return mk_proxy(pinned_vec, "cordis-http-proxy-once");
      }
      let (target_host, target_port, norm_addrs) = if init.block_private_ips {
        let mut addrs = pinned_vec.clone().unwrap_or_default();
        addrs.sort_unstable();
        addrs.dedup();
        (Some(url.host_str().unwrap_or("").to_ascii_lowercase()), Some(url.port_or_known_default().unwrap_or(443)), addrs)
      } else {
        (None, None, Vec::new())
      };
      let key = ClientPoolKey::Proxy {
        proxy_host: proxy.host.to_ascii_lowercase(),
        proxy_port: proxy.port,
        auth_digest: proxy.auth_digest(),
        target_host,
        target_port,
        addrs: norm_addrs,
        block_private: init.block_private_ips,
        allow_loopback: init.allow_loopback,
        tls_digest,
      };
      let mut p = pool.borrow_mut();
      if let Some(c) = p.get(&key) {
        return c.clone();
      }
      let entry = mk_proxy(pinned_vec, "cordis-http-proxy-connect");
      p.insert(key, entry.clone());
      return entry;
    }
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
