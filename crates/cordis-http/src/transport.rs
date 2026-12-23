//! `HttpTransport` trait, `WasmStubTransport`, and native `NtexHttpTransport` (HTTP/HTTPS).

use std::future::Future;
use std::pin::Pin;
use url::Url;

use crate::body::HttpResponse;
use crate::service::{FetchInit, HttpError};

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
  use ntex::connect::{Connect, ConnectError};
  use ntex::http::{Method, header::TRANSFER_ENCODING};
  use ntex::io::{Base, FilterBuf, FilterLayer, Io, IoBoxed, IoConfig, Layer};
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

  use super::{FetchFuture, HttpTransport};
  use crate::LruCache;
  use crate::body::{HttpResponse, RequestBody};
  use crate::config::{HttpHeaders, RedirectMode, is_valid_http_field_value, is_valid_http_token, sanitize_parsed_url};
  use crate::service::{AbortSignal, FetchInit, HttpError, abort_reason_to_error};
  use crate::ssrf::{HttpTlsConfig, SSRF_BLOCKED_PREFIX, SsrfDnsCache, is_blocked_ip};
  #[cfg(feature = "tls")]
  use crate::ssrf::{cached_http_rustls_client_config, validated_tls_cache_builds, validated_tls_cache_hits, validated_tls_cache_len};

  const DEFAULT_CLIENT_POOL_LIMIT: usize = 64;
  const DEFAULT_BOUND_PIN_CACHE_LIMIT: usize = 4096;
  const DEFAULT_WORKERS: usize = 2;
  const MAX_CONNECT_HEAD_BYTES: usize = 16 * 1024;

  fn normalize_pin_host(host: &str) -> String {
    host.trim_matches(|c| c == '[' || c == ']').to_ascii_lowercase()
  }

  fn normalize_pin_addrs(addrs: &[SocketAddr]) -> Vec<SocketAddr> {
    let mut norm = addrs.to_vec();
    norm.sort_unstable();
    norm.dedup();
    norm
  }

  #[derive(Debug, Clone, PartialEq, Eq, Hash)]
  struct PinKey {
    host: String,
    port: u16,
    block_private: bool,
    allow_loopback: bool,
  }
  impl PinKey {
    fn new(host: &str, port: u16, block_private: bool, allow_loopback: bool) -> Self {
      Self { host: normalize_pin_host(host), port, block_private, allow_loopback: block_private && allow_loopback }
    }
  }

  struct PinEntry {
    addrs: Vec<SocketAddr>,
    norm_addrs: Vec<SocketAddr>,
    active: usize,
  }

  #[derive(Clone)]
  struct WorkerPinTable {
    active: Rc<RefCell<HashMap<PinKey, PinEntry>>>,
    bound: Rc<RefCell<LruCache<PinKey, Vec<SocketAddr>>>>,
  }

  struct PinGuard {
    active: Rc<RefCell<HashMap<PinKey, PinEntry>>>,
    key: PinKey,
  }
  impl Drop for PinGuard {
    fn drop(&mut self) {
      let mut map = self.active.borrow_mut();
      if let Some(entry) = map.get_mut(&self.key) {
        entry.active = entry.active.saturating_sub(1);
        if entry.active == 0 {
          map.remove(&self.key);
        }
      }
    }
  }

  enum PinLease {
    Pooled(PinGuard),
    Conflict,
  }

  impl WorkerPinTable {
    fn new() -> Self {
      Self { active: Rc::new(RefCell::new(HashMap::new())), bound: Rc::new(RefCell::new(LruCache::with_capacity(DEFAULT_BOUND_PIN_CACHE_LIMIT))) }
    }

    fn acquire(&self, key: PinKey, addrs: Vec<SocketAddr>, track_keepalive: bool) -> PinLease {
      let norm_addrs = normalize_pin_addrs(&addrs);
      {
        let active = self.active.borrow();
        if let Some(entry) = active.get(&key)
          && entry.norm_addrs != norm_addrs
        {
          return PinLease::Conflict;
        }
      }
      if track_keepalive {
        let mut bound = self.bound.borrow_mut();
        if let Some(prev) = bound.get(&key) {
          if *prev != norm_addrs {
            return PinLease::Conflict;
          }
        } else if !norm_addrs.is_empty() {
          bound.insert(key.clone(), norm_addrs.clone());
        }
      }
      let mut active = self.active.borrow_mut();
      active
        .entry(key.clone())
        .and_modify(|e| {
          e.active += 1;
        })
        .or_insert(PinEntry { addrs, norm_addrs, active: 1 });
      PinLease::Pooled(PinGuard { active: Rc::clone(&self.active), key })
    }

    fn has_unpinned_conflict(&self, key: &PinKey, track_keepalive: bool) -> bool {
      if self.active.borrow().contains_key(key) {
        return true;
      }
      track_keepalive && self.bound.borrow_mut().get(key).is_some()
    }

    fn lookup(&self, host: &str, port: u16, block_private: bool, allow_loopback: bool) -> Option<Vec<SocketAddr>> {
      let key = PinKey::new(host, port, block_private, allow_loopback);
      self.active.borrow().get(&key).map(|e| e.addrs.clone())
    }

    fn lookup_first(&self, host: &str, port: u16, block_private: bool, allow_loopback: bool) -> Option<SocketAddr> {
      let key = PinKey::new(host, port, block_private, allow_loopback);
      self.active.borrow().get(&key).and_then(|e| e.addrs.first().copied())
    }

    fn clear(&self) {
      self.active.borrow_mut().clear();
      self.bound.borrow_mut().drain_all();
    }
  }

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

  fn ntex_bytes_to_bytes(b: NtexBytes) -> Bytes {
    if b.is_empty() { Bytes::new() } else { Bytes::from_owner(b) }
  }

  async fn resolve_addrs(host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    if let Ok(ip) = host.parse::<IpAddr>() {
      return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let h = host.to_owned();
    ntex::rt::spawn_blocking(move || (h.as_str(), port).to_socket_addrs().map(Iterator::collect)).await.map_err(|e| io::Error::other(e.to_string()))?
  }

  fn client_shared_cfg(tag: &'static str, no_keepalive: bool) -> SharedCfg {
    let keepalive = if no_keepalive { Seconds::ZERO } else { Seconds(60) };
    SharedCfg::new(tag).add(ClientConfig::new().set_response_timeout(Millis::ZERO).set_h1_keepalive(keepalive)).add(IoConfig::new().set_connect_timeout(Millis::ZERO)).build()
  }

  fn build_ntex_client<C: Service<SharedCfg, Connect<ntex::url::Url>, Res = Io<Base>, Error = NtexError<ConnectError>> + Clone + 'static>(
    conn: C, tls: &TlsArg, tag: &'static str, no_keepalive: bool,
  ) -> Client {
    let builder = Client::builder().connector(conn.clone());
    #[cfg(feature = "tls")]
    let builder = builder.tls_connector(TlsConnector::from(Arc::clone(tls)).connector(conn));
    #[cfg(not(feature = "tls"))]
    let _ = tls;
    builder.build(client_shared_cfg(tag, no_keepalive))
  }

  fn build_plain_ntex_client<C>(conn: C, tag: &'static str, no_keepalive: bool) -> Client
  where
    C: Service<SharedCfg, Connect<ntex::url::Url>, Error = NtexError<ConnectError>> + 'static,
    IoBoxed: From<C::Res>,
  {
    Client::builder().connector(conn).build(client_shared_cfg(tag, no_keepalive))
  }

  fn validate_request_headers(headers: &HttpHeaders) -> Result<Vec<(String, String)>, HttpError> {
    let mut out = Vec::new();
    let (mut saw_te, mut saw_cl) = (false, false);
    for (k, v) in headers.iter() {
      let ok = is_valid_http_token(k) && is_valid_http_field_value(v) && (!k.eq_ignore_ascii_case("host") || (!v.is_empty() && !v.bytes().any(|b| b <= 0x20 || b"/?#@".contains(&b))));
      if !ok {
        return Err(HttpError::config_error(format!("invalid HTTP header '{k}'")));
      }
      if k.eq_ignore_ascii_case("transfer-encoding") {
        let mut saw_chunked = false;
        for part in v.split(',') {
          let tok = part.trim();
          if tok.eq_ignore_ascii_case("chunked") && !saw_chunked && !saw_te {
            saw_chunked = true;
          } else {
            return Err(HttpError::config_error("unsupported Transfer-Encoding request header"));
          }
        }
        if !saw_chunked {
          return Err(HttpError::config_error("invalid Transfer-Encoding request header"));
        }
        saw_te = true;
      } else if k.eq_ignore_ascii_case("content-length") {
        saw_cl = true;
      }
      out.push((k.to_owned(), v.to_owned()));
    }
    if saw_te && saw_cl {
      return Err(HttpError::config_error("conflicting Transfer-Encoding and Content-Length request headers"));
    }
    Ok(out)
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
    pins: Option<WorkerPinTable>,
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
      } else if let Some(p) = self.pins.as_ref().and_then(|table| table.lookup(req.host(), req.port(), self.block_private, self.allow_loopback)) {
        p
      } else if self.block_private {
        return Err(io_e(io::Error::new(io::ErrorKind::PermissionDenied, format!("{SSRF_BLOCKED_PREFIX} missing validated address for direct request"))));
      } else {
        resolve_addrs(req.host(), req.port()).await.map_err(io_e)?
      };
      connect_any(addrs, ctx.st().clone()).await.map_err(io_e)
    }
  }

  fn trim_crlf(line: &[u8]) -> &[u8] {
    let line = line.strip_suffix(b"\n").unwrap_or(line);
    line.strip_suffix(b"\r").unwrap_or(line)
  }

  #[derive(Debug)]
  enum ProxyWriteState {
    RequestLine { buf: Vec<u8> },
    Headers { line: Vec<u8>, content_length: Option<u64>, chunked: bool },
    FixedBody { remaining: u64 },
    ChunkSize { line: Vec<u8> },
    ChunkData { remaining: u64 },
    ChunkDataCrlf { remaining: u8 },
    ChunkTrailers { line: Vec<u8> },
  }

  /// Rewrites ntex's origin-form HTTP/1.1 request line (`METHOD /path HTTP/1.1`)
  /// into absolute-form (`METHOD http://origin/path HTTP/1.1`) for forward HTTP proxies.
  #[derive(Debug)]
  struct ProxyRequestLineFilter {
    origin: String,
    state: RefCell<ProxyWriteState>,
  }
  impl ProxyRequestLineFilter {
    fn new(origin: String) -> Self {
      Self { origin, state: RefCell::new(ProxyWriteState::RequestLine { buf: Vec::new() }) }
    }
  }
  impl FilterLayer for ProxyRequestLineFilter {
    fn process_read_buf(&self, buf: &FilterBuf<'_>) -> io::Result<()> {
      buf.with_read_buffers(|src, dst| {
        if let Some(b) = src.take()
          && !b.is_empty()
        {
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
        let mut data = bytes.as_ref();
        let mut state = self.state.borrow_mut();
        while !data.is_empty() {
          match &mut *state {
            ProxyWriteState::RequestLine { buf: line } => {
              let Some(pos) = memchr::memchr(b'\n', data) else {
                line.extend_from_slice(data);
                break;
              };
              line.extend_from_slice(&data[..=pos]);
              data = &data[pos + 1..];
              let rewrite_sp = memchr::memchr(b' ', line).filter(|&sp| {
                line.get(sp + 1) == Some(&b'/') && std::str::from_utf8(&line[..sp]).is_ok_and(is_valid_http_token) && (line.ends_with(b" HTTP/1.1\r\n") || line.ends_with(b" HTTP/1.0\r\n"))
              });
              if let Some(sp) = rewrite_sp {
                dst.put_slices(&[&line[..=sp], self.origin.as_bytes(), &line[sp + 1..]]);
              } else {
                dst.extend_from_slice(line);
              }
              *state = ProxyWriteState::Headers { line: Vec::new(), content_length: None, chunked: false };
            }
            ProxyWriteState::Headers { line, content_length, chunked } => {
              let Some(pos) = memchr::memchr(b'\n', data) else {
                dst.extend_from_slice(data);
                line.extend_from_slice(data);
                break;
              };
              let seg = &data[..=pos];
              dst.extend_from_slice(seg);
              line.extend_from_slice(seg);
              data = &data[pos + 1..];
              let trimmed = trim_crlf(line);
              if trimmed.is_empty() {
                *state = if *chunked {
                  ProxyWriteState::ChunkSize { line: Vec::new() }
                } else if let Some(len) = (*content_length).filter(|&n| n > 0) {
                  ProxyWriteState::FixedBody { remaining: len }
                } else {
                  ProxyWriteState::RequestLine { buf: Vec::new() }
                };
              } else {
                if let Ok(text) = std::str::from_utf8(trimmed)
                  && let Some((name, val)) = text.split_once(':')
                {
                  let name = name.trim();
                  if name.eq_ignore_ascii_case("transfer-encoding") && val.split(',').any(|t| t.trim().eq_ignore_ascii_case("chunked")) {
                    *chunked = true;
                  } else if name.eq_ignore_ascii_case("content-length")
                    && let Ok(n) = val.trim().parse::<u64>()
                  {
                    *content_length = Some(n);
                  }
                }
                line.clear();
              }
            }
            ProxyWriteState::FixedBody { remaining } => {
              let take = (data.len() as u64).min(*remaining) as usize;
              dst.extend_from_slice(&data[..take]);
              data = &data[take..];
              *remaining -= take as u64;
              if *remaining == 0 {
                *state = ProxyWriteState::RequestLine { buf: Vec::new() };
              }
            }
            ProxyWriteState::ChunkSize { line } => {
              let Some(pos) = memchr::memchr(b'\n', data) else {
                dst.extend_from_slice(data);
                line.extend_from_slice(data);
                break;
              };
              let seg = &data[..=pos];
              dst.extend_from_slice(seg);
              line.extend_from_slice(seg);
              data = &data[pos + 1..];
              let size = std::str::from_utf8(trim_crlf(line)).ok().and_then(|s| s.split(';').next()).and_then(|s| u64::from_str_radix(s.trim(), 16).ok()).unwrap_or(0);
              *state = if size == 0 { ProxyWriteState::ChunkTrailers { line: Vec::new() } } else { ProxyWriteState::ChunkData { remaining: size } };
            }
            ProxyWriteState::ChunkData { remaining } => {
              let take = (data.len() as u64).min(*remaining) as usize;
              dst.extend_from_slice(&data[..take]);
              data = &data[take..];
              *remaining -= take as u64;
              if *remaining == 0 {
                *state = ProxyWriteState::ChunkDataCrlf { remaining: 2 };
              }
            }
            ProxyWriteState::ChunkDataCrlf { remaining } => {
              let take = data.len().min(*remaining as usize);
              dst.extend_from_slice(&data[..take]);
              data = &data[take..];
              *remaining -= take as u8;
              if *remaining == 0 {
                *state = ProxyWriteState::ChunkSize { line: Vec::new() };
              }
            }
            ProxyWriteState::ChunkTrailers { line } => {
              let Some(pos) = memchr::memchr(b'\n', data) else {
                dst.extend_from_slice(data);
                line.extend_from_slice(data);
                break;
              };
              let seg = &data[..=pos];
              dst.extend_from_slice(seg);
              line.extend_from_slice(seg);
              data = &data[pos + 1..];
              if trim_crlf(line).is_empty() {
                *state = ProxyWriteState::RequestLine { buf: Vec::new() };
              } else {
                line.clear();
              }
            }
          }
        }
      });
      Ok(())
    }
  }

  #[derive(Clone)]
  struct HttpProxyConnector {
    proxy_host: String,
    proxy_port: u16,
    pins: Option<WorkerPinTable>,
    pinned: Option<Vec<SocketAddr>>,
    block_private: bool,
    allow_loopback: bool,
  }
  impl Service<SharedCfg, Connect<ntex::url::Url>> for HttpProxyConnector {
    type Res = Io<Layer<ProxyRequestLineFilter, Base>>;
    type Error = NtexError<ConnectError>;
    async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
      let io_e = |e: io::Error| NtexError::from(ConnectError::Io(e));
      let origin = if self.block_private {
        let addr = self
          .pinned
          .as_deref()
          .and_then(|addrs| addrs.first().copied())
          .or_else(|| self.pins.as_ref().and_then(|table| table.lookup_first(req.host(), req.port(), self.block_private, self.allow_loopback)));
        let Some(addr) = addr else {
          return Err(io_e(io::Error::new(io::ErrorKind::PermissionDenied, format!("{SSRF_BLOCKED_PREFIX} missing pinned address for proxied request"))));
        };
        format_http_origin(&addr.ip().to_string(), addr.port())
      } else {
        format_http_origin(req.host(), req.port())
      };
      let io = connect_tcp_addrs(&self.proxy_host, self.proxy_port, ctx.st().clone()).await.map_err(io_e)?;
      Ok(io.add_filter(ProxyRequestLineFilter::new(origin)))
    }
  }

  #[derive(Clone)]
  struct ProxyConnectConnector {
    proxy_host: String,
    proxy_port: u16,
    proxy_auth: Option<String>,
    sanitized_proxy: String,
    pins: Option<WorkerPinTable>,
    pinned: Option<Vec<SocketAddr>>,
    block_private: bool,
    allow_loopback: bool,
  }
  impl Service<SharedCfg, Connect<ntex::url::Url>> for ProxyConnectConnector {
    type Res = Io<Base>;
    type Error = NtexError<ConnectError>;
    async fn call(&self, req: Connect<ntex::url::Url>, ctx: Ctx<'_, Self, SharedCfg>) -> Result<Self::Res, Self::Error> {
      let io_e = |e: io::Error| NtexError::from(ConnectError::Io(e));
      let authority = if self.block_private {
        let addr = self
          .pinned
          .as_deref()
          .and_then(|addrs| addrs.first().copied())
          .or_else(|| self.pins.as_ref().and_then(|table| table.lookup_first(req.host(), req.port(), self.block_private, self.allow_loopback)));
        let Some(addr) = addr else {
          return Err(io_e(io::Error::new(io::ErrorKind::PermissionDenied, format!("{SSRF_BLOCKED_PREFIX} missing pinned address for proxied CONNECT"))));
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
      let (status, reason) = read_connect_status(&io).await.map_err(io_e)?;
      if status != 200 {
        return Err(io_e(io::Error::other(format!("proxy CONNECT to {authority} via {} failed with HTTP {status} {reason}", self.sanitized_proxy))));
      }
      Ok(io)
    }
  }

  /// Reads and strictly validates the HTTP/1.x status line and headers of a `CONNECT` tunnel response.
  async fn read_connect_status(io: &Io<Base>) -> io::Result<(u16, String)> {
    let head = loop {
      let found = io.with_read_dst(|src| {
        if let Some(pos) = src.windows(4).position(|w| w == b"\r\n\r\n") {
          let end = pos + 4;
          if end > MAX_CONNECT_HEAD_BYTES {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "proxy CONNECT response header too large"));
          }
          let out = src[..pos].to_vec();
          src.advance_to(end);
          return Ok(Some(out));
        }
        if src.len() > MAX_CONNECT_HEAD_BYTES {
          return Err(io::Error::new(io::ErrorKind::InvalidData, "proxy CONNECT response header too large"));
        }
        Ok(None)
      })?;
      if let Some(out) = found {
        break out;
      }
      if io.read_more().await?.is_none() {
        return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "unexpected EOF reading proxy CONNECT response"));
      }
    };
    let text = std::str::from_utf8(&head).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid UTF-8 in proxy CONNECT response"))?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next().unwrap_or("");
    let (ver, rest) = status_line.split_once(' ').ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed proxy CONNECT status line"))?;
    if ver != "HTTP/1.1" && ver != "HTTP/1.0" {
      return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP version in proxy CONNECT response"));
    }
    let (code_str, reason) = rest.split_once(' ').unwrap_or((rest, ""));
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
      return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP status code in proxy CONNECT response"));
    }
    let code = code_str.parse::<u16>().map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP status code in proxy CONNECT response"))?;
    for line in lines {
      let Some((name, val)) = line.split_once(':') else {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "malformed header line in proxy CONNECT response"));
      };
      if !is_valid_http_token(name) || !is_valid_http_field_value(val) {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid header in proxy CONNECT response"));
      }
    }
    Ok((code, reason.trim().to_owned()))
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

  async fn connect_tcp_addrs(host: &str, port: u16, cfg: SharedCfg) -> io::Result<Io<Base>> {
    connect_any(resolve_addrs(host, port).await?, cfg).await
  }

  fn format_authority(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') { format!("[{host}]:{port}") } else { format!("{host}:{port}") }
  }

  fn format_http_origin(host: &str, port: u16) -> String {
    let host_part = if host.contains(':') && !host.starts_with('[') { format!("[{host}]") } else { host.to_owned() };
    if port == 80 { format!("http://{host_part}") } else { format!("http://{host_part}:{port}") }
  }

  const FNV1A_OFFSET_BASIS: u64 = 0xcbf2_9ce4_8422_2325;
  const FNV1A_PRIME: u64 = 0x0000_0100_0000_01b3;

  fn fnv1a_update(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
      hash ^= u64::from(b);
      hash = hash.wrapping_mul(FNV1A_PRIME);
    }
    hash
  }

  fn fnv1a_update_lower(mut hash: u64, bytes: &[u8]) -> u64 {
    for &b in bytes {
      hash ^= u64::from(b.to_ascii_lowercase());
      hash = hash.wrapping_mul(FNV1A_PRIME);
    }
    hash
  }

  fn avalanche64(mut hash: u64) -> u64 {
    hash ^= hash >> 33;
    hash = hash.wrapping_mul(0xff51_afd7_ed55_8ccd);
    hash ^= hash >> 33;
    hash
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
    fn worker_slot_for(&self, url: &Url, init: &FetchInit) -> usize {
      let n = self.workers.len();
      if n <= 1 {
        return 0;
      }
      let hash = if let Some(proxy) = &init.proxy {
        let h = fnv1a_update(FNV1A_OFFSET_BASIS, b"proxy\xff");
        let h = fnv1a_update_lower(h, proxy.host.as_bytes());
        let h = fnv1a_update(h, &[0xff]);
        let h = fnv1a_update(h, &proxy.port.to_le_bytes());
        let h = fnv1a_update(h, &[0xff]);
        let h = fnv1a_update_lower(h, url.scheme().as_bytes());
        let h = fnv1a_update(h, &[0xff]);
        let h = if let Some(host) = url.host_str() { fnv1a_update_lower(h, host.as_bytes()) } else { h };
        let h = fnv1a_update(h, &[0xff]);
        fnv1a_update(h, &url.port_or_known_default().unwrap_or(0).to_le_bytes())
      } else if let Some(host) = url.host_str() {
        let h = fnv1a_update_lower(FNV1A_OFFSET_BASIS, url.scheme().as_bytes());
        let h = fnv1a_update(h, &[0xff]);
        let h = fnv1a_update_lower(h, host.as_bytes());
        let h = fnv1a_update(h, &[0xff]);
        fnv1a_update(h, &url.port_or_known_default().unwrap_or(0).to_le_bytes())
      } else {
        return self.next_worker_slot();
      };
      (avalanche64(hash) as usize) % n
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
    fn resolve_tls(&self, cfg: Option<&HttpTlsConfig>, pre_resolved: Option<&([u8; 32], Arc<RustlsClientConfig>)>) -> Result<(Arc<RustlsClientConfig>, Option<[u8; 32]>), HttpError> {
      let Some(cfg) = cfg else {
        return Ok((Arc::clone(&self.default_tls), None));
      };
      let dig = cfg.digest();
      if dig == self.default_tls_digest {
        return Ok((Arc::clone(&self.default_tls), None));
      }
      if let Some((pre_dig, pre_cfg)) = pre_resolved
        && *pre_dig == dig
      {
        return Ok((Arc::clone(pre_cfg), Some(dig)));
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
      let slot = self.worker_slot_for(&url, &init);
      let ok = self.workers[slot].send(WorkerCmd::Fetch { url: url.clone(), init: Box::new(init), tls, tls_digest, reply: tx }).is_ok();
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
    DirectTls { digest: [u8; 32], block_private: bool, allow_loopback: bool, no_keepalive: bool },
    Proxy { is_https: bool, proxy_host: String, proxy_port: u16, auth_digest: Option<[u8; 32]>, block_private: bool, allow_loopback: bool, no_keepalive: bool, tls_digest: Option<[u8; 32]> },
  }

  #[derive(Clone)]
  struct DirectClients {
    plain: Client,
    plain_no_keepalive: Client,
    ssrf: Client,
    ssrf_no_keepalive: Client,
    ssrf_loopback: Client,
    ssrf_loopback_no_keepalive: Client,
  }
  impl DirectClients {
    fn get(&self, block_private: bool, allow_loopback: bool, no_keepalive: bool) -> &Client {
      match (block_private, allow_loopback, no_keepalive) {
        (false, _, false) => &self.plain,
        (false, _, true) => &self.plain_no_keepalive,
        (true, false, false) => &self.ssrf,
        (true, false, true) => &self.ssrf_no_keepalive,
        (true, true, false) => &self.ssrf_loopback,
        (true, true, true) => &self.ssrf_loopback_no_keepalive,
      }
    }
  }

  fn run_worker(mut rx: mpsc::UnboundedReceiver<WorkerCmd>, max_pool: usize, default_tls: TlsArg, dns: SsrfDnsCache) {
    ntex::rt::System::new("cordis-http", ntex::rt::DefaultRuntime).block_on(async move {
      let pins = WorkerPinTable::new();
      let mk_direct = |block_private: bool, allow_loopback: bool, no_keepalive: bool, tag: &'static str| {
        build_ntex_client(DirectConnector { pins: Some(pins.clone()), pinned: None, block_private, allow_loopback }, &default_tls, tag, no_keepalive)
      };
      let direct = DirectClients {
        plain: mk_direct(false, false, false, "cordis-http-direct"),
        plain_no_keepalive: mk_direct(false, false, true, "cordis-http-direct-noka"),
        ssrf: mk_direct(true, false, false, "cordis-http-direct-ssrf"),
        ssrf_no_keepalive: mk_direct(true, false, true, "cordis-http-direct-ssrf-noka"),
        ssrf_loopback: mk_direct(true, true, false, "cordis-http-direct-ssrf-lb"),
        ssrf_loopback_no_keepalive: mk_direct(true, true, true, "cordis-http-direct-ssrf-lb-noka"),
      };
      let pool = Rc::new(RefCell::new(LruCache::<ClientPoolKey, Client>::with_capacity(max_pool.max(1))));
      while let Some(cmd) = rx.recv().await {
        match cmd {
          WorkerCmd::Fetch { url, init, tls, tls_digest, reply } => {
            let (d, p, pins, dns) = (direct.clone(), Rc::clone(&pool), pins.clone(), dns.clone());
            ntex::rt::spawn(async move {
              let _ = reply.send(execute_fetch(d, p, pins, dns, url, *init, tls, tls_digest).await);
            });
          }
          WorkerCmd::Shutdown => {
            pool.borrow_mut().drain_all();
            pins.clear();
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

  fn check_redirect_scheme(init: &FetchInit, url: &Url, url_str: &str, status: u16, headers: &HttpHeaders) -> Result<(), HttpError> {
    if init.redirect == RedirectMode::Follow
      && matches!(status, 301 | 302 | 303 | 307 | 308)
      && let Some(loc) = headers.get("location")
      && let Ok(next_url) = url.join(loc)
      && !matches!(next_url.scheme(), "http" | "https")
    {
      return Err(HttpError::redirect_error(&init.method, url_str, format!("unsupported redirect scheme '{}'", next_url.scheme())));
    }
    Ok(())
  }

  fn remaining_deadline(deadline: Option<Instant>, bt: Option<u64>, method: &str, url_str: &str) -> Result<Option<(Duration, u64)>, HttpError> {
    match deadline {
      Some(dl) => match dl.checked_duration_since(Instant::now()) {
        Some(rem) if !rem.is_zero() => Ok(Some((rem, bt.unwrap_or(0)))),
        _ => Err(HttpError::timeout(method, url_str, bt.unwrap_or(0))),
      },
      None => Ok(None),
    }
  }

  fn response_from_rx(status: u16, status_text: String, url_str: String, headers: HttpHeaders, decl_len: Option<u64>, rx: mpsc::Receiver<Result<NtexBytes, HttpError>>) -> HttpResponse {
    let stream = futures_util::stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|item| (item.map(ntex_bytes_to_bytes), rx)) });
    let mut out = HttpResponse::streaming(status, status_text, stream).with_url(url_str).with_headers(headers);
    out.body.set_declared_content_length(decl_len);
    out
  }

  fn pool_get_or_insert<F: FnOnce() -> Client>(pool: &Rc<RefCell<LruCache<ClientPoolKey, Client>>>, key: ClientPoolKey, build: F) -> Client {
    let mut p = pool.borrow_mut();
    if let Some(c) = p.get(&key) {
      return c.clone();
    }
    let entry = build();
    p.insert(key, entry.clone());
    entry
  }

  fn map_client_err(e: &ClientError, init: &FetchInit, url_str: &str, req_timeout: Option<u64>) -> HttpError {
    match e {
      ClientError::Timeout => HttpError::timeout(&init.method, url_str, req_timeout.unwrap_or(0)),
      ClientError::Connect(ntex::client::error::ConnectError::Disconnected(Some(io_err)) | ntex::client::error::ConnectError::Resolver(io_err)) => {
        if io_err.kind() == io::ErrorKind::TimedOut {
          HttpError::timeout(&init.method, url_str, init.connect_timeout.unwrap_or(0))
        } else {
          let msg = io_err.to_string();
          if msg.starts_with(SSRF_BLOCKED_PREFIX) { HttpError::config_error(msg) } else { net_err(&init.method, url_str, msg) }
        }
      }
      other if format!("{other:?}").contains("TimedOut") => HttpError::timeout(&init.method, url_str, init.connect_timeout.unwrap_or(0)),
      other => net_err(&init.method, url_str, other.to_string()),
    }
  }

  fn has_connection_token(headers: &[(String, String)], token: &str) -> bool {
    headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("connection") && v.split(',').any(|t| t.trim().eq_ignore_ascii_case(token)))
  }

  fn is_stale_disconnect(e: &ClientError) -> bool {
    match e {
      ClientError::Connect(ntex::client::error::ConnectError::Disconnected(None)) => true,
      ClientError::Connect(ntex::client::error::ConnectError::Disconnected(Some(io_e))) => {
        matches!(io_e.kind(), io::ErrorKind::UnexpectedEof | io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe | io::ErrorKind::ConnectionAborted)
      }
      _ => false,
    }
  }

  #[allow(clippy::too_many_arguments)]
  async fn execute_fetch(
    direct: DirectClients, pool: Rc<RefCell<LruCache<ClientPoolKey, Client>>>, pins: WorkerPinTable, dns: SsrfDnsCache, url: Url, init: FetchInit, tls: TlsArg, tls_digest: Option<[u8; 32]>,
  ) -> Result<HttpResponse, HttpError> {
    let url_str = sanitize_parsed_url(&url);
    if let Some(sig) = &init.signal
      && sig.is_aborted()
    {
      return Err(HttpError::aborted(sig.reason().unwrap_or_else(|| "request aborted".into())));
    }
    let resolved_pinned = validate_ssrf_target(&dns, &url, init.pinned_addrs.as_deref(), init.block_private_ips, init.allow_loopback).await?;
    let validated = validate_request_headers(&init.headers)?;
    let wants_close = init.keep_alive == Some(false) || has_connection_token(&validated, "close");
    let method = Method::from_bytes(init.method.as_bytes()).map_err(|_| HttpError::config_error(format!("invalid HTTP method: {}", init.method)))?;
    let is_https = url.scheme().eq_ignore_ascii_case("https");
    let no_keepalive = wants_close || (init.proxy.is_some() && !is_https && !init.body.is_replayable());
    let needs_pin_entry = init.proxy.is_none() || init.block_private_ips;
    let (_pin_guard, pin_conflict) = if needs_pin_entry && let Some(host) = url.host_str() {
      let port = url.port_or_known_default().unwrap_or(if is_https { 443 } else { 80 });
      let key = PinKey::new(host, port, init.block_private_ips, init.allow_loopback);
      if let Some(addrs) = resolved_pinned.as_ref() {
        match pins.acquire(key, addrs.clone(), !no_keepalive) {
          PinLease::Pooled(guard) => (Some(guard), false),
          PinLease::Conflict => (None, true),
        }
      } else {
        (None, pins.has_unpinned_conflict(&key, !no_keepalive))
      }
    } else {
      (None, false)
    };
    let (client, pool_key) = select_client(&direct, &pool, &pins, &url, &init, no_keepalive, pin_conflict, resolved_pinned.as_deref(), &tls, tls_digest);
    let proxy_auth = init
      .proxy
      .as_ref()
      .filter(|_| url.scheme().eq_ignore_ascii_case("http") && !validated.iter().any(|(k, _)| k.eq_ignore_ascii_case("proxy-authorization")))
      .and_then(|p| p.authorization.as_deref());
    let req_timeout = init.headers_timeout.or(init.connect_timeout).filter(|&ms| ms > 0);
    let can_retry_stale = init.body.is_replayable() && !wants_close && !url.scheme().eq_ignore_ascii_case("https");

    let send_once = async || {
      let mut req = client.request(method.clone(), url.as_str());
      for (k, v) in &validated {
        req = req.header(k.as_str(), v.as_str());
      }
      if let Some(auth) = proxy_auth {
        req = req.header("proxy-authorization", auth);
      }
      if init.keep_alive == Some(false) && !validated.iter().any(|(k, _)| k.eq_ignore_ascii_case("connection")) {
        req = req.header("connection", "close");
      }
      match &init.body {
        RequestBody::Empty => req.send().await,
        RequestBody::Bytes { data, .. } => req.send_body(bytes_to_ntex(data)).await,
        RequestBody::Stream { .. } => {
          let s = init.body.take_stream().ok_or(ClientError::Timeout)?;
          req.send_stream(s.map(|r| r.map(|b| bytes_to_ntex(&b)).map_err(|e| io::Error::other(e.to_string())))).await
        }
      }
    };

    let mut resp = match run_with_timeout_and_abort(send_once(), req_timeout.map(|ms| (Duration::from_millis(ms), ms)), init.signal.as_ref(), &init.method, &url_str).await? {
      Ok(r) => r,
      Err(e) if can_retry_stale && is_stale_disconnect(&e) => {
        run_with_timeout_and_abort(send_once(), req_timeout.map(|ms| (Duration::from_millis(ms), ms)), init.signal.as_ref(), &init.method, &url_str)
          .await?
          .map_err(|e2| map_client_err(&e2, &init, &url_str, req_timeout))?
      }
      Err(e) => return Err(map_client_err(&e, &init, &url_str, req_timeout)),
    };

    // Strict RFC 9112 §6.1: reject unsupported non-chunked Transfer-Encoding on responses.
    if resp.headers().get_all(TRANSFER_ENCODING).any(|v| !v.to_str().is_ok_and(|s| s.trim().eq_ignore_ascii_case("chunked"))) {
      drop(resp);
      return Err(net_err(&init.method, &url_str, "unsupported Transfer-Encoding header"));
    }

    let (status, status_text, resp_headers) = (resp.status().as_u16(), resp.status().canonical_reason().unwrap_or("").to_owned(), collect_ntex_headers(resp.headers()));
    if (status == 101 || resp_headers.get_all("connection").iter().any(|v| v.split(',').any(|t| t.trim().eq_ignore_ascii_case("upgrade"))))
      && let Some(key) = pool_key
    {
      pool.borrow_mut().remove(&key);
    }
    check_redirect_scheme(&init, &url, &url_str, status, &resp_headers)?;
    let decl_len = resp_headers.get("content-length").and_then(|v| v.trim().parse::<u64>().ok());
    let ((tx, rx), bt, sig, m_o, u_o) = (mpsc::channel::<Result<NtexBytes, HttpError>>(32), init.body_timeout.filter(|&ms| ms > 0), init.signal.clone(), init.method.clone(), url_str.clone());
    let body_deadline = bt.and_then(|ms| Instant::now().checked_add(Duration::from_millis(ms)));
    ntex::rt::spawn(async move {
      loop {
        let timeout_spec = match remaining_deadline(body_deadline, bt, &m_o, &u_o) {
          Ok(spec) => spec,
          Err(err) => {
            let _ = tx.send(Err(err)).await;
            break;
          }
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
    Ok(response_from_rx(status, status_text, url_str, resp_headers, decl_len, rx))
  }

  #[allow(clippy::too_many_arguments)]
  fn select_client(
    direct: &DirectClients, pool: &Rc<RefCell<LruCache<ClientPoolKey, Client>>>, pins: &WorkerPinTable, url: &Url, init: &FetchInit, no_keepalive: bool, pin_conflict: bool,
    resolved_pinned: Option<&[SocketAddr]>, tls: &TlsArg, tls_digest: Option<[u8; 32]>,
  ) -> (Client, Option<ClientPoolKey>) {
    let block_private = init.block_private_ips;
    let allow_loopback = block_private && init.allow_loopback;
    if let Some(proxy) = &init.proxy {
      let is_https = url.scheme().eq_ignore_ascii_case("https");
      let mk_proxy = |table: Option<WorkerPinTable>, pinned: Option<Vec<SocketAddr>>, tag: &'static str| {
        if is_https {
          build_ntex_client(
            ProxyConnectConnector {
              proxy_host: proxy.host.clone(),
              proxy_port: proxy.port,
              proxy_auth: proxy.authorization.clone(),
              sanitized_proxy: proxy.sanitized_url.clone(),
              pins: table,
              pinned,
              block_private,
              allow_loopback,
            },
            tls,
            tag,
            no_keepalive,
          )
        } else {
          build_plain_ntex_client(HttpProxyConnector { proxy_host: proxy.host.clone(), proxy_port: proxy.port, pins: table, pinned, block_private, allow_loopback }, tag, no_keepalive)
        }
      };
      if pin_conflict && block_private {
        return (mk_proxy(None, resolved_pinned.map(<[SocketAddr]>::to_vec), "cordis-http-proxy-conflict"), None);
      }
      let key = ClientPoolKey::Proxy {
        is_https,
        proxy_host: proxy.host.to_ascii_lowercase(),
        proxy_port: proxy.port,
        auth_digest: proxy.auth_digest(),
        block_private,
        allow_loopback,
        no_keepalive,
        tls_digest: is_https.then_some(tls_digest).flatten(),
      };
      let tag = match (is_https, no_keepalive) {
        (true, false) => "cordis-http-proxy-connect",
        (true, true) => "cordis-http-proxy-connect-noka",
        (false, false) => "cordis-http-proxy-http",
        (false, true) => "cordis-http-proxy-http-noka",
      };
      let c = pool_get_or_insert(pool, key.clone(), || mk_proxy(Some(pins.clone()), None, tag));
      return (c, Some(key));
    }
    if pin_conflict {
      let c = build_ntex_client(DirectConnector { pins: None, pinned: resolved_pinned.map(<[SocketAddr]>::to_vec), block_private, allow_loopback }, tls, "cordis-http-direct-conflict", no_keepalive);
      return (c, None);
    }
    let Some(digest) = tls_digest else {
      return (direct.get(block_private, allow_loopback, no_keepalive).clone(), None);
    };
    let key = ClientPoolKey::DirectTls { digest, block_private, allow_loopback, no_keepalive };
    let tag = if no_keepalive { "cordis-http-direct-tls-noka" } else { "cordis-http-direct-tls" };
    let c = pool_get_or_insert(pool, key.clone(), || build_ntex_client(DirectConnector { pins: Some(pins.clone()), pinned: None, block_private, allow_loopback }, tls, tag, no_keepalive));
    (c, Some(key))
  }

  async fn run_with_timeout_and_abort<F: Future<Output = T>, T>(fut: F, timeout_spec: Option<(Duration, u64)>, sig: Option<&AbortSignal>, m: &str, u: &str) -> Result<T, HttpError> {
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
