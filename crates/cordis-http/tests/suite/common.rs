use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use cordis_core::Context;
use cordis_http::{FetchInit, Http, HttpConfig, HttpError, HttpErrorCode, HttpTransport, NtexHttpTransport, NtexTransportConfig, ProxyConfig, RedirectMode, RequestConfig, SSRF_BLOCKED_PREFIX};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use url::Url;

pub(crate) use crate::common_temp_dir::TempDir;

#[derive(Clone, Copy)]
pub(crate) struct SplitMix64(pub(crate) u64);

impl SplitMix64 {
  pub(crate) fn next_u64(&mut self) -> u64 {
    self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = self.0;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
  }
  pub(crate) fn next_range(&mut self, upper: usize) -> usize {
    (self.next_u64() as usize) % upper
  }
}

pub(crate) fn http_client(cfg: HttpConfig) -> (Context, Http) {
  let ctx = Context::new();
  let http = Http::register(&ctx, cfg).unwrap();
  (ctx, http)
}

pub(crate) fn http_default() -> (Context, Http) {
  http_client(HttpConfig::default())
}

pub(crate) fn http_with_base(base_url: String) -> (Context, Http) {
  http_client(HttpConfig { base_url: Some(base_url), ..HttpConfig::default() })
}

pub(crate) fn single_worker_transport() -> NtexHttpTransport {
  NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap()
}

pub(crate) fn http_with_transport(cfg: HttpConfig, transport: Arc<dyn HttpTransport>) -> (Context, Http) {
  let ctx = Context::new();
  let http = Http::register_with_transport(&ctx, cfg, transport).unwrap();
  (ctx, http)
}

pub(crate) fn http_with_ntex(cfg: HttpConfig, tcfg: NtexTransportConfig) -> (Context, Http) {
  http_with_transport(cfg, Arc::new(NtexHttpTransport::with_config(tcfg).unwrap()))
}

pub(crate) fn single_worker_http(cfg: HttpConfig) -> (Context, Http) {
  http_with_transport(cfg, Arc::new(single_worker_transport()))
}

pub(crate) fn single_worker_proxy_http(proxy_port: u16) -> (Context, Http) {
  single_worker_http(HttpConfig::default().proxy(ProxyConfig::http(format!("http://127.0.0.1:{proxy_port}"))))
}

pub(crate) fn req() -> RequestConfig {
  RequestConfig::new()
}

pub(crate) async fn get_text(http: &Http, url: &str) -> String {
  http.get(url).send().await.unwrap().text().await.unwrap()
}

pub(crate) async fn req_text(http: &Http, url: &str, cfg: RequestConfig) -> String {
  http.request(url, cfg).await.unwrap().text().await.unwrap()
}

pub(crate) async fn req_bytes(http: &Http, url: &str, cfg: RequestConfig) -> bytes::Bytes {
  http.request(url, cfg).await.unwrap().bytes().await.unwrap()
}

pub(crate) async fn fetch_text(transport: &NtexHttpTransport, url: Url, init: FetchInit) -> String {
  transport.fetch(url, init).await.unwrap().text().await.unwrap()
}

pub(crate) fn http_chunked_response(chunks: &[&[u8]]) -> Vec<u8> {
  encode_chunked_wire("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n", chunks)
}

#[cfg(feature = "compression")]
pub(crate) fn http_chunked_encoded(encoding: &str, chunks: &[&[u8]]) -> Vec<u8> {
  encode_chunked_wire(&format!("HTTP/1.1 200 OK\r\nContent-Encoding: {encoding}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"), chunks)
}

pub(crate) async fn spawn_redirect_server(status: u16, location: String) -> TestServer {
  spawn_raw_once_server(http_redirect_response(status, &location, &[])).await
}

pub(crate) fn make_fetch_init(configure: impl FnOnce(&mut FetchInit)) -> FetchInit {
  let mut init = FetchInit::default();
  configure(&mut init);
  init
}

pub(crate) fn assert_err_code(err: &HttpError, expected: HttpErrorCode) {
  assert_eq!(err.code(), Some(expected), "expected {expected:?}, got: {err}");
}

pub(crate) fn assert_err_code_msg(err: &HttpError, expected: HttpErrorCode, needle: &str) {
  assert_err_code(err, expected);
  assert!(err.message().contains(needle), "expected message containing {needle:?}, got: {}", err.message());
}

pub(crate) fn assert_timeout(err: &HttpError, expected_ms: u64) {
  assert_err_code(err, HttpErrorCode::Timeout);
  assert_eq!(err.timeout_ms(), Some(expected_ms), "expected timeout_ms={expected_ms}, got: {err}");
}

#[cfg(feature = "tls")]
pub(crate) fn assert_status_err(err: &HttpError, expected_status: u16) {
  assert_err_code(err, HttpErrorCode::StatusError);
  assert_eq!(err.status(), Some(expected_status), "expected status={expected_status}, got: {err}");
}

pub(crate) fn expect_err_code<T: std::fmt::Debug>(res: Result<T, HttpError>, expected: HttpErrorCode) -> HttpError {
  let err = res.expect_err("expected HttpError");
  assert_err_code(&err, expected);
  err
}

pub(crate) fn assert_ssrf_blocked(err: &HttpError) {
  assert_err_code_msg(err, HttpErrorCode::PolicyDenied, SSRF_BLOCKED_PREFIX);
}

pub(crate) struct ReservedClosedPort {
  _socket: socket2::Socket,
  port: u16,
}

impl ReservedClosedPort {
  pub(crate) fn port(&self) -> u16 {
    self.port
  }
}

pub(crate) fn closed_ephemeral_port() -> ReservedClosedPort {
  let socket = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, Some(socket2::Protocol::TCP)).unwrap();
  socket.bind(&socket2::SockAddr::from(SocketAddr::from(([127, 0, 0, 1], 0)))).unwrap();
  let port = socket.local_addr().unwrap().as_socket_ipv4().unwrap().port();
  ReservedClosedPort { _socket: socket, port }
}

pub(crate) fn http_ok_response(body: &[u8], keep_alive: bool) -> Vec<u8> {
  http_status_response(200, body, keep_alive)
}

pub(crate) fn http_ok_plain(body: &[u8]) -> Vec<u8> {
  http_raw_response(200, &[("Content-Length", &body.len().to_string())], body)
}

pub(crate) async fn write_http_ok(sock: &mut TcpStream, body: &[u8], keep_alive: bool) -> io::Result<()> {
  sock.write_all(&http_ok_response(body, keep_alive)).await
}

pub(crate) async fn write_http_ok_plain(sock: &mut TcpStream, body: &[u8]) -> io::Result<()> {
  sock.write_all(&http_ok_plain(body)).await
}

pub(crate) fn request_path(head: &str) -> &str {
  head.lines().next().and_then(|l| l.split_whitespace().nth(1)).unwrap_or("/")
}

pub(crate) fn ok_text(body: impl Into<Vec<u8>>) -> HttpReply {
  (200, vec![("Content-Type".into(), "text/plain".into())], body.into())
}

#[cfg(feature = "json")]
pub(crate) fn ok_json<T: serde::Serialize>(val: &T) -> HttpReply {
  (200, vec![("Content-Type".into(), "application/json".into())], serde_json::to_vec(val).unwrap())
}

pub(crate) fn status_resp(status: u16, body: impl Into<Vec<u8>>) -> HttpReply {
  (status, vec![], body.into())
}

pub(crate) fn redirect_resp(status: u16, location: impl Into<String>) -> HttpReply {
  (status, vec![("Location".into(), location.into())], vec![])
}

pub(crate) async fn spawn_ok_server(body: &'static [u8]) -> TestServer {
  spawn_raw_once_server(http_ok_response(body, false)).await
}

pub(crate) async fn spawn_accept_stall_server() -> TestServer {
  spawn_accept_stall_notify_server(None).await
}

#[cfg(feature = "tls")]
pub(crate) fn bind_std_loopback() -> std::net::TcpListener {
  std::net::TcpListener::bind("127.0.0.1:0").expect("bind 127.0.0.1:0")
}

pub(crate) async fn high_fd_test_guard() -> tokio::sync::MutexGuard<'static, ()> {
  HIGH_FD_TEST_LOCK.lock().await
}

#[cfg(feature = "tls")]
pub(crate) async fn tls_cache_read_guard() -> tokio::sync::RwLockReadGuard<'static, ()> {
  TLS_CACHE_LOCK.read().await
}

#[cfg(feature = "tls")]
pub(crate) fn tls_cache_read_guard_blocking() -> tokio::sync::RwLockReadGuard<'static, ()> {
  TLS_CACHE_LOCK.blocking_read()
}

#[cfg(feature = "tls")]
pub(crate) fn tls_cache_exclusive_guard() -> tokio::sync::RwLockWriteGuard<'static, ()> {
  TLS_CACHE_LOCK.blocking_write()
}

#[cfg(feature = "tls")]
pub(crate) async fn tls_cache_write_guard() -> tokio::sync::RwLockWriteGuard<'static, ()> {
  TLS_CACHE_LOCK.write().await
}

#[cfg(not(feature = "tls"))]
pub(crate) async fn tls_cache_read_guard() -> TlsCacheGuard {
  TlsCacheGuard
}

#[cfg(not(feature = "tls"))]
pub(crate) fn tls_cache_read_guard_blocking() -> TlsCacheGuard {
  TlsCacheGuard
}

pub(crate) fn direct_fetch_init(pinned_addrs: Option<Vec<SocketAddr>>, block_private_ips: bool, allow_loopback: bool, keep_alive: Option<bool>) -> FetchInit {
  make_fetch_init(|i| {
    (i.method, i.keep_alive, i.redirect, i.connect_timeout, i.headers_timeout) = ("GET".into(), keep_alive, RedirectMode::Manual, Some(2_000), Some(2_000));
    (i.pinned_addrs, i.block_private_ips, i.allow_loopback) = (pinned_addrs, block_private_ips, allow_loopback);
  })
}

fn encode_chunked_wire(head: &str, chunks: &[&[u8]]) -> Vec<u8> {
  let mut wire = head.as_bytes().to_vec();
  for c in chunks {
    wire.extend_from_slice(format!("{:x}\r\n", c.len()).as_bytes());
    wire.extend_from_slice(c);
    wire.extend_from_slice(b"\r\n");
  }
  wire.extend_from_slice(b"0\r\n\r\n");
  wire
}

#[cfg(feature = "json")]
crate::common_cfg_val::define_json_helpers!();

pub(crate) struct ForwardProxy {
  pub server: TestServer,
  pub hits: Arc<AtomicUsize>,
  pub req_lines: Arc<std::sync::Mutex<Vec<String>>>,
  pub auths: Arc<std::sync::Mutex<Vec<Option<String>>>>,
}

pub(crate) async fn spawn_forward_proxy(keep_alive: bool) -> ForwardProxy {
  let (hits, req_lines, auths) = (Arc::new(AtomicUsize::new(0)), Arc::new(std::sync::Mutex::new(Vec::new())), Arc::new(std::sync::Mutex::new(Vec::new())));
  let (hits_s, lines_s, auths_s) = (Arc::clone(&hits), Arc::clone(&req_lines), Arc::clone(&auths));
  let server = spawn_raw_server(move |mut sock| {
    let (hits, lines, auths) = (Arc::clone(&hits_s), Arc::clone(&lines_s), Arc::clone(&auths_s));
    async move {
      let mut leftover = Vec::new();
      while let Some((req_line, headers, body)) = read_http_request(&mut sock, &mut leftover).await {
        hits.fetch_add(1, Ordering::SeqCst);
        lines.lock().unwrap().push(req_line.clone());
        auths.lock().unwrap().push(headers.iter().find(|(k, _)| k == "proxy-authorization").map(|(_, v)| v.clone()));
        let mut parts = req_line.split_whitespace();
        let (method, target) = (parts.next().unwrap_or("GET"), parts.next().unwrap_or("/"));
        let Ok(url) = Url::parse(target) else {
          let _ = sock.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
          return;
        };
        let addr = format!("{}:{}", url.host_str().unwrap(), url.port_or_known_default().unwrap());
        let mut upstream = TcpStream::connect(&addr).await.expect("proxy connect upstream");
        let pq = url.query().map_or_else(|| url.path().to_owned(), |q| format!("{}?{q}", url.path()));
        let cl = if body.is_empty() { String::new() } else { format!("Content-Length: {}\r\n", body.len()) };
        upstream.write_all(format!("{method} {pq} HTTP/1.1\r\nHost: {addr}\r\n{cl}Connection: close\r\n\r\n").as_bytes()).await.unwrap();
        if !body.is_empty() {
          upstream.write_all(&body).await.unwrap();
        }
        let mut raw = Vec::new();
        upstream.read_to_end(&mut raw).await.unwrap();
        if keep_alive {
          let body_start = raw.windows(4).position(|w| w == b"\r\n\r\n").map_or(raw.len(), |p| p + 4);
          if write_http_ok(&mut sock, &raw[body_start..], true).await.is_err() {
            break;
          }
        } else {
          let _ = sock.write_all(&raw).await;
          break;
        }
      }
    }
  })
  .await;
  ForwardProxy { server, hits, req_lines, auths }
}

#[cfg(feature = "tls")]
pub(crate) async fn spawn_connect_proxy(expected_auth: Option<String>) -> (TestServer, Arc<std::sync::Mutex<Vec<String>>>) {
  let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
  let seen_s = Arc::clone(&seen);
  let server = spawn_raw_server(move |mut sock| {
    let (exp_auth, seen) = (expected_auth.clone(), Arc::clone(&seen_s));
    async move {
      let mut leftover = Vec::new();
      let Some((req_line, headers, _)) = read_http_request(&mut sock, &mut leftover).await else { return };
      let mut parts = req_line.split_whitespace();
      let (method, authority) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
      if method != "CONNECT" {
        let _ = sock.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n").await;
        return;
      }
      if exp_auth.as_deref().is_some_and(|exp| headers.iter().find(|(k, _)| k == "proxy-authorization").map(|(_, v)| v.as_str()) != Some(exp)) {
        let _ = sock.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n").await;
        return;
      }
      let Ok(mut upstream) = TcpStream::connect(authority).await else {
        let _ = sock.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n").await;
        return;
      };
      seen.lock().unwrap().push(req_line);
      let _ = sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await;
      let _ = tokio::io::copy_bidirectional(&mut sock, &mut upstream).await;
    }
  })
  .await;
  (server, seen)
}

pub(crate) async fn spawn_minimal_socks5_relay() -> TestServer {
  spawn_raw_server(|mut client| async move {
    let mut hdr = [0u8; 2];
    if client.read_exact(&mut hdr).await.is_err() || hdr[0] != 0x05 {
      return;
    }
    let mut methods = vec![0u8; usize::from(hdr[1])];
    if client.read_exact(&mut methods).await.is_err() || client.write_all(&[0x05, 0x00]).await.is_err() {
      return;
    }
    let mut req = [0u8; 4];
    if client.read_exact(&mut req).await.is_err() || req[0] != 0x05 || req[1] != 0x01 {
      return;
    }
    let target: SocketAddr = match req[3] {
      0x01 => {
        let mut b = [0u8; 6];
        if client.read_exact(&mut b).await.is_err() {
          return;
        }
        SocketAddr::from((std::net::Ipv4Addr::new(b[0], b[1], b[2], b[3]), u16::from_be_bytes([b[4], b[5]])))
      }
      0x04 => {
        let mut b = [0u8; 18];
        if client.read_exact(&mut b).await.is_err() {
          return;
        }
        let ip: [u8; 16] = b[..16].try_into().unwrap();
        SocketAddr::from((std::net::Ipv6Addr::from(ip), u16::from_be_bytes([b[16], b[17]])))
      }
      _ => return,
    };
    let Ok(mut upstream) = TcpStream::connect(target).await else { return };
    if client.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]).await.is_err() {
      return;
    }
    let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
  })
  .await
}

macro_rules! http_test {
  ($(#[$meta:meta])* $name:ident, $body:block) => {
    $(#[$meta])* #[tokio::test] async fn $name() { let _tls_guard = crate::common::tls_cache_read_guard().await; $body }
  };
  ($(#[$meta:meta])* high_fd $name:ident, $body:block) => {
    $(#[$meta])* #[tokio::test] async fn $name() { let _fd_guard = crate::common::high_fd_test_guard().await; let _tls_guard = crate::common::tls_cache_read_guard().await; $body }
  };
  ($(#[$meta:meta])* current_thread $name:ident, $body:block) => {
    $(#[$meta])* #[tokio::test(flavor = "current_thread")] async fn $name() { let _tls_guard = crate::common::tls_cache_read_guard().await; $body }
  };
}

macro_rules! drive_until {
  ($fut:ident, $notify:expr, $label:expr) => {
    tokio::pin!($fut);
    tokio::select! { res = &mut $fut => panic!("{} finished early: {res:?}", $label), () = timed($notify.notified(), $label) => {} }
  };
}

#[path = "../../../../tests/common_async.rs"]
mod common_async;
pub(crate) use common_async::timed;

pub(crate) struct TestRequest {
  pub method: String,
  pub path: String,
  pub headers: HashMap<String, Vec<String>>,
  pub body: Vec<u8>,
}
impl TestRequest {
  pub(crate) fn header(&self, name: &str) -> Option<&str> {
    self.headers.get(&name.to_ascii_lowercase()).and_then(|v| v.first()).map(String::as_str)
  }

  #[cfg(feature = "json")]
  pub(crate) fn headers_all(&self, name: &str) -> &[String] {
    self.headers.get(&name.to_ascii_lowercase()).map_or(&[], Vec::as_slice)
  }
}

pub(crate) struct TestServer {
  addr: SocketAddr,
  accepted_conns: Arc<AtomicUsize>,
  handle: tokio::task::JoinHandle<()>,
}
impl TestServer {
  pub(crate) fn addr(&self) -> SocketAddr {
    self.addr
  }

  pub(crate) fn port(&self) -> u16 {
    self.addr.port()
  }

  pub(crate) fn url(&self) -> String {
    match self.addr {
      SocketAddr::V4(_) => format!("http://127.0.0.1:{}", self.addr.port()),
      SocketAddr::V6(_) => format!("http://[::1]:{}", self.addr.port()),
    }
  }

  pub(crate) fn url_for(&self, path: &str) -> String {
    format!("{}{path}", self.url())
  }

  pub(crate) fn accepted_conns(&self) -> usize {
    self.accepted_conns.load(Ordering::SeqCst)
  }
}
impl Drop for TestServer {
  fn drop(&mut self) {
    self.handle.abort();
  }
}

pub(crate) fn http_reason(status: u16) -> &'static str {
  match status {
    200 => "OK",
    201 => "Created",
    204 => "No Content",
    301 => "Moved Permanently",
    302 => "Found",
    303 => "See Other",
    304 => "Not Modified",
    307 => "Temporary Redirect",
    308 => "Permanent Redirect",
    400 => "Bad Request",
    404 => "Not Found",
    405 => "Method Not Allowed",
    407 => "Proxy Authentication Required",
    418 => "I'm a teapot",
    429 => "Too Many Requests",
    500 => "Internal Server Error",
    502 => "Bad Gateway",
    503 => "Service Unavailable",
    _ => "Status",
  }
}

pub(crate) fn http_status_response(status: u16, body: &[u8], keep_alive: bool) -> Vec<u8> {
  http_raw_response(status, &[("Content-Length", &body.len().to_string()), ("Connection", if keep_alive { "keep-alive" } else { "close" })], body)
}

pub(crate) fn http_chunked_typed(content_type: &str, chunks: &[&[u8]], keep_alive: bool) -> Vec<u8> {
  encode_chunked_wire(&format!("HTTP/1.1 200 OK\r\nContent-Type: {content_type}\r\nTransfer-Encoding: chunked\r\nConnection: {}\r\n\r\n", if keep_alive { "keep-alive" } else { "close" }), chunks)
}

pub(crate) fn http_ok_typed(content_type: &str, body: &[u8], keep_alive: bool) -> Vec<u8> {
  http_raw_response(200, &[("Content-Type", content_type), ("Content-Length", &body.len().to_string()), ("Connection", if keep_alive { "keep-alive" } else { "close" })], body)
}

pub(crate) async fn spawn_raw_once_server(response: Vec<u8>) -> TestServer {
  let r = Arc::new(response);
  spawn_raw_reply_server(move |_, _, _| (*r).clone()).await
}

pub(crate) async fn spawn_raw_reply_server<F: Fn(String, Vec<(String, String)>, Vec<u8>) -> Vec<u8> + Send + Sync + 'static>(responder: F) -> TestServer {
  spawn_raw_loop_server(move |r, h, b| Some((responder(r, h, b), false))).await
}

pub(crate) async fn spawn_raw_route_server(routes: &'static [(&'static str, &'static [u8])], default_resp: &'static [u8]) -> TestServer {
  spawn_raw_loop_server(move |req_line, _, _| Some((routes.iter().find(|(n, _)| req_line.contains(n)).map_or(default_resp, |(_, w)| *w).to_vec(), true))).await
}

pub(crate) async fn spawn_http_sync<F: Fn(TestRequest) -> HttpReply + Send + Sync + 'static>(handler: F) -> TestServer {
  let h = Arc::new(handler);
  spawn_http_server(move |req| {
    let h = Arc::clone(&h);
    async move { h(req) }
  })
  .await
}

pub(crate) async fn read_http_request_head(socket: &mut TcpStream) -> Option<String> {
  let mut buf = Vec::new();
  read_until_delim(socket, &mut buf, b"\r\n\r\n").await?;
  Some(String::from_utf8_lossy(&buf).into_owned())
}

pub(crate) fn http_raw_response(status: u16, headers: &[(&str, &str)], body: &[u8]) -> Vec<u8> {
  let mut out = format!("HTTP/1.1 {status} {}\r\n", http_reason(status));
  for (k, v) in headers {
    out.push_str(&format!("{k}: {v}\r\n"));
  }
  out.push_str("\r\n");
  let mut bytes = out.into_bytes();
  bytes.extend_from_slice(body);
  bytes
}

pub(crate) fn http_redirect_response(status: u16, location: &str, extra_headers: &[(&str, &str)]) -> Vec<u8> {
  let mut headers = Vec::with_capacity(extra_headers.len() + 3);
  headers.extend_from_slice(extra_headers);
  headers.extend_from_slice(&[("Location", location), ("Content-Length", "0"), ("Connection", "close")]);
  http_raw_response(status, &headers, b"")
}

#[cfg(feature = "tls")]
pub(crate) fn parse_header_map(raw_head: &str) -> (String, HashMap<String, String>) {
  let mut lines = raw_head.split("\r\n");
  let req_line = lines.next().unwrap_or("").to_owned();
  let headers = lines.take_while(|l| !l.is_empty()).filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned())).collect();
  (req_line, headers)
}

pub(crate) type HttpReply = (u16, Vec<(String, String)>, Vec<u8>);

#[cfg(feature = "compression")]
pub(crate) fn prng_bytes(mut state: u64, len: usize, mask: u8) -> Vec<u8> {
  (0..len)
    .map(|_| {
      state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
      ((state >> 33) as u8) & mask
    })
    .collect()
}

pub(crate) async fn spawn_raw_loop_server<F: Fn(String, Vec<(String, String)>, Vec<u8>) -> Option<(Vec<u8>, bool)> + Send + Sync + 'static>(responder: F) -> TestServer {
  let responder = Arc::new(responder);
  spawn_raw_server(move |mut sock| {
    let responder = Arc::clone(&responder);
    async move {
      let mut leftover = Vec::new();
      while let Some((req_line, headers, body)) = read_http_request(&mut sock, &mut leftover).await {
        let Some((resp, keep_open)) = responder(req_line, headers, body) else { break };
        if sock.write_all(&resp).await.is_err() || sock.flush().await.is_err() || !keep_open {
          break;
        }
      }
    }
  })
  .await
}

pub(crate) struct RawReq {
  pub method: String,
  pub path: String,
  pub req_line: String,
  pub headers: Vec<(String, String)>,
  pub body: Vec<u8>,
  pub hit: usize,
}
impl RawReq {
  pub(crate) fn header(&self, name: &str) -> Option<&str> {
    self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
  }

  pub(crate) fn has_header(&self, name: &str, value: &str) -> bool {
    self.headers.iter().any(|(k, v)| k.eq_ignore_ascii_case(name) && v.eq_ignore_ascii_case(value))
  }
}

pub(crate) enum RouteAction {
  Send { bytes: Vec<u8>, keep_alive: bool },
  SendParts { parts: Vec<Vec<u8>>, keep_alive: bool },
  SendAndDrain(Vec<u8>),
  Gated { prefix: Vec<u8>, on_enter: Option<Arc<Notify>>, wait: Option<Arc<Notify>>, reply: Vec<u8>, keep_alive: bool },
  Stall { prefix: Vec<u8>, notify: Option<Arc<Notify>> },
  WaitClose { prefix: Vec<u8>, notify: Arc<Notify> },
  Close,
}
impl RouteAction {
  pub(crate) fn raw(bytes: impl Into<Vec<u8>>, keep_alive: bool) -> Self {
    Self::Send { bytes: bytes.into(), keep_alive }
  }

  pub(crate) fn ok(body: impl AsRef<[u8]>) -> Self {
    Self::raw(http_ok_response(body.as_ref(), true), true)
  }

  pub(crate) fn ok_close(body: impl AsRef<[u8]>) -> Self {
    Self::raw(http_ok_response(body.as_ref(), false), false)
  }

  pub(crate) fn ok_typed(ct: &str, body: impl AsRef<[u8]>, keep_alive: bool) -> Self {
    Self::raw(http_ok_typed(ct, body.as_ref(), keep_alive), keep_alive)
  }

  pub(crate) fn status(status: u16, body: impl AsRef<[u8]>, keep_alive: bool) -> Self {
    Self::raw(http_status_response(status, body.as_ref(), keep_alive), keep_alive)
  }

  pub(crate) fn redirect(status: u16, location: &str) -> Self {
    Self::raw(http_redirect_response(status, location, &[]), false)
  }

  pub(crate) fn chunked(ct: &str, chunks: &[&[u8]], keep_alive: bool) -> Self {
    Self::raw(http_chunked_typed(ct, chunks, keep_alive), keep_alive)
  }

  pub(crate) fn parts(parts: Vec<Vec<u8>>, keep_alive: bool) -> Self {
    Self::SendParts { parts, keep_alive }
  }

  pub(crate) fn send_and_drain(bytes: impl Into<Vec<u8>>) -> Self {
    Self::SendAndDrain(bytes.into())
  }

  pub(crate) fn gated(prefix: impl Into<Vec<u8>>, on_enter: Option<Arc<Notify>>, wait: Option<Arc<Notify>>, reply: impl Into<Vec<u8>>, keep_alive: bool) -> Self {
    Self::Gated { prefix: prefix.into(), on_enter, wait, reply: reply.into(), keep_alive }
  }

  pub(crate) fn stall(prefix: impl Into<Vec<u8>>, notify: Option<Arc<Notify>>) -> Self {
    Self::Stall { prefix: prefix.into(), notify }
  }

  pub(crate) fn wait_close(prefix: impl Into<Vec<u8>>, notify: Arc<Notify>) -> Self {
    Self::WaitClose { prefix: prefix.into(), notify }
  }

  pub(crate) fn close() -> Self {
    Self::Close
  }
}

type RouteFn = Arc<dyn Fn(&RawReq) -> RouteAction + Send + Sync>;

pub(crate) struct RouteServer {
  routes: Vec<(Option<&'static str>, &'static str, RouteFn)>,
  fallback: RouteFn,
}
impl RouteServer {
  pub(crate) fn new() -> Self {
    Self { routes: Vec::new(), fallback: Arc::new(|_| RouteAction::status(404, b"", false)) }
  }

  pub(crate) fn route(mut self, path: &'static str, f: impl Fn(&RawReq) -> RouteAction + Send + Sync + 'static) -> Self {
    self.routes.push((None, path, Arc::new(f)));
    self
  }

  pub(crate) fn on(mut self, method: &'static str, path: &'static str, f: impl Fn(&RawReq) -> RouteAction + Send + Sync + 'static) -> Self {
    self.routes.push((Some(method), path, Arc::new(f)));
    self
  }

  pub(crate) fn ok(self, path: &'static str, body: &'static [u8]) -> Self {
    self.route(path, move |_| RouteAction::ok(body))
  }

  pub(crate) fn reply(self, path: &'static str, bytes: Vec<u8>, keep_alive: bool) -> Self {
    self.route(path, move |_| RouteAction::raw(bytes.clone(), keep_alive))
  }

  pub(crate) fn fallback(mut self, f: impl Fn(&RawReq) -> RouteAction + Send + Sync + 'static) -> Self {
    self.fallback = Arc::new(f);
    self
  }

  pub(crate) async fn spawn(self) -> TestServer {
    self.spawn_at("127.0.0.1:0").await.expect("bind 127.0.0.1:0")
  }
  pub(crate) async fn spawn_at(self, bind_addr: &str) -> io::Result<TestServer> {
    let (routes, fallback, hits) = (Arc::new(self.routes), self.fallback, Arc::new(AtomicUsize::new(0)));
    spawn_raw_server_at(bind_addr, move |mut sock| {
      let (routes, fallback, hits) = (Arc::clone(&routes), Arc::clone(&fallback), Arc::clone(&hits));
      async move {
        let mut leftover = Vec::new();
        while let Some((req_line, headers, body)) = read_http_request(&mut sock, &mut leftover).await {
          let mut parts = req_line.split_whitespace();
          let (method, path) = (parts.next().unwrap_or("GET").to_owned(), parts.next().unwrap_or("/").to_owned());
          let req = RawReq { method, path, req_line, headers, body, hit: hits.fetch_add(1, Ordering::SeqCst) };
          let handler = routes.iter().find(|(m, p, _)| m.is_none_or(|m| m.eq_ignore_ascii_case(&req.method)) && req.path == *p).map_or(&fallback, |(_, _, h)| h);
          match handler(&req) {
            RouteAction::Send { bytes, keep_alive } => {
              if sock.write_all(&bytes).await.is_err() || sock.flush().await.is_err() || !keep_alive {
                break;
              }
            }
            RouteAction::SendParts { parts, keep_alive } => {
              for part in parts {
                if sock.write_all(&part).await.is_err() || sock.flush().await.is_err() {
                  return;
                }
              }
              if !keep_alive {
                break;
              }
            }
            RouteAction::SendAndDrain(bytes) => {
              let _ = (sock.write_all(&bytes).await, sock.flush().await, sock.read(&mut [0u8; 64]).await);
              break;
            }
            RouteAction::Gated { prefix, on_enter, wait, reply, keep_alive } => {
              if !prefix.is_empty() {
                let _ = (sock.write_all(&prefix).await, sock.flush().await);
              }
              if let Some(n) = on_enter {
                n.notify_one();
              }
              if let Some(w) = wait {
                timed(w.notified(), "gated RouteServer action timed out waiting for release").await;
              }
              if (!reply.is_empty() && (sock.write_all(&reply).await.is_err() || sock.flush().await.is_err())) || !keep_alive {
                break;
              }
            }
            RouteAction::Stall { prefix, notify } => {
              if !prefix.is_empty() {
                let _ = (sock.write_all(&prefix).await, sock.flush().await);
              }
              if let Some(n) = notify {
                n.notify_one();
              }
              std::future::pending::<()>().await;
            }
            RouteAction::WaitClose { prefix, notify } => {
              if !prefix.is_empty() {
                let _ = (sock.write_all(&prefix).await, sock.flush().await);
              }
              let mut buf = [0u8; 64];
              loop {
                match tokio::time::timeout(std::time::Duration::from_secs(3), sock.read(&mut buf)).await {
                  Ok(Ok(0)) | Ok(Err(_)) => {
                    notify.notify_one();
                    break;
                  }
                  Ok(Ok(_)) => {}
                  Err(_) => break,
                }
              }
              break;
            }
            RouteAction::Close => break,
          }
        }
      }
    })
    .await
  }
}

pub(crate) async fn spawn_accept_stall_notify_server(notify: Option<Arc<Notify>>) -> TestServer {
  spawn_raw_server(move |sock| {
    let notify = notify.clone();
    async move {
      if let Some(n) = notify {
        n.notify_one();
      }
      let _keep = sock;
      std::future::pending::<()>().await;
    }
  })
  .await
}

pub(crate) async fn spawn_stalling_server(prefix: Vec<u8>, notify: Option<Arc<Notify>>) -> TestServer {
  let prefix = Arc::new(prefix);
  spawn_raw_server(move |mut sock| {
    let (prefix, notify) = (Arc::clone(&prefix), notify.clone());
    async move {
      if read_http_request_head(&mut sock).await.is_none() {
        return;
      }
      if !prefix.is_empty() {
        let _ = (sock.write_all(&prefix).await, sock.flush().await);
      }
      if let Some(n) = notify {
        n.notify_one();
      }
      std::future::pending::<()>().await;
    }
  })
  .await
}

pub(crate) async fn spawn_http_server<F, Fut>(handler: F) -> TestServer
where
  F: Fn(TestRequest) -> Fut + Send + Sync + 'static,
  Fut: Future<Output = HttpReply> + Send + 'static,
{
  let handler = Arc::new(handler);
  spawn_raw_server(move |mut socket| {
    let handler = Arc::clone(&handler);
    async move {
      let Some(req) = read_test_request(&mut socket).await else { return };
      let method = req.method.clone();
      let (status, resp_headers, resp_body) = handler(req).await;
      let mut out = format!("HTTP/1.1 {status} {}\r\n", http_reason(status));
      let has_len = resp_headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-length") || k.eq_ignore_ascii_case("transfer-encoding"));
      for (k, v) in &resp_headers {
        out.push_str(&format!("{k}: {v}\r\n"));
      }
      let bodyless = matches!(status, 204 | 304) || method.eq_ignore_ascii_case("HEAD");
      if !has_len && !bodyless {
        out.push_str(&format!("Content-Length: {}\r\n", resp_body.len()));
      }
      out.push_str("Connection: close\r\n\r\n");
      let _ = socket.write_all(out.as_bytes()).await;
      if !bodyless && !resp_body.is_empty() {
        let _ = socket.write_all(&resp_body).await;
      }
      let _ = socket.shutdown().await;
    }
  })
  .await
}

pub(crate) async fn spawn_raw_server<F, Fut>(handler: F) -> TestServer
where
  F: Fn(TcpStream) -> Fut + Send + Sync + 'static,
  Fut: Future<Output = ()> + Send + 'static,
{
  spawn_raw_server_at("127.0.0.1:0", handler).await.expect("bind 127.0.0.1:0")
}

fn is_transient_accept_error(err: &io::Error) -> bool {
  matches!(err.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted) || {
    #[cfg(unix)]
    {
      matches!(err.raw_os_error(), Some(23 | 24))
    }
    #[cfg(windows)]
    {
      matches!(err.raw_os_error(), Some(10024))
    }
    #[cfg(not(any(unix, windows)))]
    {
      false
    }
  }
}

pub(crate) async fn spawn_raw_server_at<F, Fut>(bind_addr: &str, handler: F) -> io::Result<TestServer>
where
  F: Fn(TcpStream) -> Fut + Send + Sync + 'static,
  Fut: Future<Output = ()> + Send + 'static,
{
  let listener = TcpListener::bind(bind_addr).await?;
  let (addr, accepted_conns) = (listener.local_addr()?, Arc::new(AtomicUsize::new(0)));
  let (conns_srv, handler) = (Arc::clone(&accepted_conns), Arc::new(handler));
  let handle = tokio::spawn(async move {
    let mut transient = 0usize;
    loop {
      let (socket, _) = match listener.accept().await {
        Ok(conn) => {
          transient = 0;
          conn
        }
        Err(err) if is_transient_accept_error(&err) && transient < 64 => {
          transient += 1;
          tokio::task::yield_now().await;
          continue;
        }
        Err(_) => break,
      };
      conns_srv.fetch_add(1, Ordering::SeqCst);
      let handler = Arc::clone(&handler);
      tokio::spawn(async move { handler(socket).await });
    }
  });
  Ok(TestServer { addr, accepted_conns, handle })
}

pub(crate) struct KeepAliveServer {
  pub server: TestServer,
  pub total_reqs: Arc<AtomicUsize>,
  pub close_headers_seen: Arc<AtomicUsize>,
  eof_rx: tokio::sync::watch::Receiver<usize>,
}
impl KeepAliveServer {
  pub(crate) fn addr(&self) -> SocketAddr {
    self.server.addr()
  }

  pub(crate) fn url_for(&self, path: &str) -> String {
    self.server.url_for(path)
  }

  pub(crate) fn accepted_conns(&self) -> usize {
    self.server.accepted_conns()
  }

  pub(crate) fn eof_count(&self) -> usize {
    *self.eof_rx.borrow()
  }

  pub(crate) async fn wait_for_eof(&self, min_eofs: usize) {
    let mut rx = self.eof_rx.clone();
    timed(rx.wait_for(|&c| c >= min_eofs), "keep-alive server must observe EOF").await.expect("keep-alive EOF watch channel closed unexpectedly");
  }
}

pub(crate) async fn spawn_keep_alive_server(tag: &'static str) -> KeepAliveServer {
  let (total_reqs, close_headers_seen) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (eof_tx, eof_rx) = tokio::sync::watch::channel(0usize);
  let (reqs_srv, close_srv, eof_srv) = (Arc::clone(&total_reqs), Arc::clone(&close_headers_seen), Arc::new(eof_tx));
  let server = spawn_raw_server(move |mut sock| {
    let (reqs_c, close_c, eof_c) = (Arc::clone(&reqs_srv), Arc::clone(&close_srv), Arc::clone(&eof_srv));
    async move {
      let mut buf = [0u8; 4096];
      loop {
        let Ok(n @ 1..) = sock.read(&mut buf).await else {
          eof_c.send_modify(|c| *c += 1);
          break;
        };
        reqs_c.fetch_add(1, Ordering::SeqCst);
        let req = String::from_utf8_lossy(&buf[..n]);
        let wants_close = req.lines().any(|l| l.split_once(':').is_some_and(|(k, v)| k.eq_ignore_ascii_case("connection") && v.trim().eq_ignore_ascii_case("close")));
        if wants_close {
          close_c.fetch_add(1, Ordering::SeqCst);
        }
        if write_http_ok(&mut sock, tag.as_bytes(), !wants_close).await.is_err() {
          break;
        }
        if wants_close {
          let _ = sock.shutdown().await;
          break;
        }
      }
    }
  })
  .await;
  KeepAliveServer { server, total_reqs, close_headers_seen, eof_rx }
}

#[cfg(feature = "tls")]
pub(crate) fn read_sync_http_head(stream: &mut impl io::Read, buf: &mut Vec<u8>) -> Option<(String, HashMap<String, String>)> {
  let mut tmp = [0u8; 4096];
  let head_end = loop {
    if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
      break pos;
    }
    let Ok(n @ 1..) = stream.read(&mut tmp) else { return None };
    buf.extend_from_slice(&tmp[..n]);
  };
  let parsed = parse_header_map(&String::from_utf8_lossy(&buf[..head_end]));
  buf.drain(..head_end + 4);
  Some(parsed)
}

async fn read_until_delim(sock: &mut TcpStream, buf: &mut Vec<u8>, delim: &[u8]) -> Option<usize> {
  let mut tmp = [0u8; 4096];
  loop {
    if let Some(pos) = buf.windows(delim.len()).position(|w| w == delim) {
      return Some(pos);
    }
    let n = sock.read(&mut tmp).await.ok()?;
    if n == 0 {
      return None;
    }
    buf.extend_from_slice(&tmp[..n]);
  }
}

pub(crate) async fn read_http_head(sock: &mut TcpStream, leftover: &mut Vec<u8>) -> Option<(String, Vec<(String, String)>)> {
  let header_end = read_until_delim(sock, leftover, b"\r\n\r\n").await? + 4;
  let head_text = String::from_utf8_lossy(&leftover[..header_end]).into_owned();
  let mut lines = head_text.split("\r\n");
  let req_line = lines.next()?.to_owned();
  let headers = lines.take_while(|l| !l.is_empty()).filter_map(|l| l.split_once(':')).map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_owned())).collect();
  leftover.drain(..header_end);
  Some((req_line, headers))
}

async fn read_at_least(sock: &mut TcpStream, leftover: &mut Vec<u8>, need: usize, strict: bool) -> Option<()> {
  let mut tmp = [0u8; 4096];
  while leftover.len() < need {
    match sock.read(&mut tmp).await {
      Ok(0) => return (!strict).then_some(()),
      Err(_) => return if strict { None } else { Some(()) },
      Ok(n) => leftover.extend_from_slice(&tmp[..n]),
    }
  }
  Some(())
}

pub(crate) async fn read_http_request(sock: &mut TcpStream, leftover: &mut Vec<u8>) -> Option<(String, Vec<(String, String)>, Vec<u8>)> {
  let (req_line, headers) = read_http_head(sock, leftover).await?;
  let content_len: usize = headers.iter().find(|(k, _)| k == "content-length").and_then(|(_, v)| v.parse().ok()).unwrap_or(0);
  read_at_least(sock, leftover, content_len, false).await?;
  let body: Vec<u8> = leftover.drain(..content_len.min(leftover.len())).collect();
  Some((req_line, headers, body))
}

pub(crate) async fn read_chunked_wire_step(sock: &mut TcpStream, leftover: &mut Vec<u8>) -> Option<Option<Vec<u8>>> {
  let line_end = read_until_delim(sock, leftover, b"\r\n").await?;
  let size_str = std::str::from_utf8(&leftover[..line_end]).ok()?.split(';').next()?.trim().to_owned();
  leftover.drain(..line_end + 2);
  let size = usize::from_str_radix(&size_str, 16).ok()?;
  read_at_least(sock, leftover, size + 2, true).await?;
  let data: Vec<u8> = leftover.drain(..size).collect();
  assert_eq!(&leftover[..2], b"\r\n");
  leftover.drain(..2);
  Some((size != 0).then_some(data))
}

async fn read_test_request(socket: &mut TcpStream) -> Option<TestRequest> {
  let mut leftover = Vec::new();
  let (req_line, raw_headers) = read_http_head(socket, &mut leftover).await?;
  let mut parts = req_line.split_whitespace();
  let (method, path) = (parts.next().unwrap_or("GET").to_owned(), parts.next().unwrap_or("/").to_owned());
  let (mut headers, mut content_length, mut is_chunked) = (HashMap::<String, Vec<String>>::new(), 0usize, false);
  for (k, v) in raw_headers {
    if k == "content-length" {
      content_length = v.parse().unwrap_or(0);
    } else if k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked") {
      is_chunked = true;
    }
    headers.entry(k).or_default().push(v);
  }
  let body = if is_chunked {
    let mut decoded = Vec::new();
    while let Some(Some(part)) = read_chunked_wire_step(socket, &mut leftover).await {
      decoded.extend_from_slice(&part);
    }
    decoded
  } else {
    let _ = read_at_least(socket, &mut leftover, content_length, false).await;
    leftover.truncate(content_length);
    leftover
  };
  Some(TestRequest { method, path, headers, body })
}

pub(crate) async fn read_h1_request_full(sock: &mut TcpStream) -> Option<(String, Vec<u8>, Vec<(String, String)>)> {
  let mut raw = Vec::new();
  let mut buf = [0u8; 8192];
  let mut scanned = 0usize;
  let head_end = loop {
    let search_from = scanned.saturating_sub(3);
    if let Some(rel) = raw[search_from..].windows(4).position(|w| w == b"\r\n\r\n") {
      break search_from + rel + 4;
    }
    scanned = raw.len();
    let n = sock.read(&mut buf).await.ok()?;
    if n == 0 {
      return None;
    }
    raw.extend_from_slice(&buf[..n]);
  };
  let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
  let mut rest = raw[head_end..].to_vec();
  let mut body = Vec::new();
  let mut trailers = Vec::new();
  let mut is_chunked = false;
  let mut content_length: Option<usize> = None;
  for line in head.lines().skip(1) {
    if let Some((k, v)) = line.split_once(':') {
      if k.eq_ignore_ascii_case("transfer-encoding") && v.trim().eq_ignore_ascii_case("chunked") {
        is_chunked = true;
      } else if k.eq_ignore_ascii_case("content-length") {
        content_length = v.trim().parse::<usize>().ok();
      }
    }
  }
  if is_chunked {
    loop {
      let line_end = loop {
        if let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
          break pos;
        }
        let n = sock.read(&mut buf).await.expect("read chunk size");
        assert!(n > 0, "eof before chunk size");
        rest.extend_from_slice(&buf[..n]);
      };
      let sz_str = std::str::from_utf8(&rest[..line_end]).expect("utf8 chunk size").split(';').next().unwrap().trim();
      let sz = usize::from_str_radix(sz_str, 16).expect("hex chunk size");
      rest.drain(..line_end + 2);
      if sz == 0 {
        break;
      }
      while rest.len() < sz + 2 {
        let n = sock.read(&mut buf).await.expect("read chunk data");
        assert!(n > 0, "eof in chunk data");
        rest.extend_from_slice(&buf[..n]);
      }
      body.extend_from_slice(&rest[..sz]);
      assert_eq!(&rest[sz..sz + 2], b"\r\n");
      rest.drain(..sz + 2);
    }
    loop {
      let line_end = loop {
        if let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
          break pos;
        }
        let n = sock.read(&mut buf).await.expect("read trailer line");
        assert!(n > 0, "eof before trailer terminator");
        rest.extend_from_slice(&buf[..n]);
      };
      if line_end == 0 {
        rest.drain(..2);
        break;
      }
      let line = std::str::from_utf8(&rest[..line_end]).expect("utf8 trailer line").to_owned();
      rest.drain(..line_end + 2);
      if let Some((k, v)) = line.split_once(':') {
        trailers.push((k.trim().to_ascii_lowercase(), v.trim().to_owned()));
      }
    }
  } else if let Some(cl) = content_length {
    while rest.len() < cl {
      let n = sock.read(&mut buf).await.expect("read fixed body");
      assert!(n > 0, "eof in fixed body");
      rest.extend_from_slice(&buf[..n]);
    }
    body.extend_from_slice(&rest[..cl]);
  }
  Some((head, body, trailers))
}

pub(crate) async fn read_h1_request_with_trailers(sock: &mut TcpStream) -> (String, Vec<u8>, Vec<(String, String)>) {
  read_h1_request_full(sock).await.expect("eof before headers")
}

fn h2_encode_int(dst: &mut Vec<u8>, prefix_bits: u8, prefix_mask: u8, value: usize) {
  let max_prefix = (1usize << prefix_bits) - 1;
  if value < max_prefix {
    dst.push(prefix_mask | (value as u8));
  } else {
    dst.push(prefix_mask | (max_prefix as u8));
    let mut rem = value - max_prefix;
    while rem >= 128 {
      dst.push(((rem & 0x7F) as u8) | 0x80);
      rem >>= 7;
    }
    dst.push(rem as u8);
  }
}

pub(crate) fn h2_encode_literal_headers(headers: &[(&str, &str)]) -> Vec<u8> {
  let mut out = Vec::new();
  for (k, v) in headers {
    out.push(0x00);
    h2_encode_int(&mut out, 7, 0x00, k.len());
    out.extend_from_slice(k.as_bytes());
    h2_encode_int(&mut out, 7, 0x00, v.len());
    out.extend_from_slice(v.as_bytes());
  }
  out
}

fn h2_decode_int(buf: &[u8], pos: &mut usize, prefix_bits: u8) -> usize {
  let max_prefix = (1usize << prefix_bits) - 1;
  let first = (buf[*pos] as usize) & max_prefix;
  *pos += 1;
  if first < max_prefix {
    return first;
  }
  let mut m = 0u32;
  let mut val = first;
  loop {
    let b = buf[*pos] as usize;
    *pos += 1;
    val += (b & 0x7F) << m;
    if (b & 0x80) == 0 {
      break;
    }
    m += 7;
  }
  val
}

pub(crate) fn h2_decode_literal_block(block: &[u8]) -> Vec<(String, String)> {
  let mut out = Vec::new();
  let mut pos = 0usize;
  while pos < block.len() {
    assert_eq!(block[pos], 0x00, "expected literal without indexing new name");
    pos += 1;
    assert_eq!(block[pos] & 0x80, 0, "expected non-huffman name");
    let nlen = h2_decode_int(block, &mut pos, 7);
    let name = std::str::from_utf8(&block[pos..pos + nlen]).unwrap().to_owned();
    pos += nlen;
    assert_eq!(block[pos] & 0x80, 0, "expected non-huffman value");
    let vlen = h2_decode_int(block, &mut pos, 7);
    let val = std::str::from_utf8(&block[pos..pos + vlen]).unwrap().to_owned();
    pos += vlen;
    out.push((name, val));
  }
  out
}

pub(crate) async fn write_h2_frame(sock: &mut TcpStream, ftype: u8, flags: u8, stream_id: u32, payload: &[u8]) {
  let len = payload.len();
  let hdr = [
    ((len >> 16) & 0xFF) as u8,
    ((len >> 8) & 0xFF) as u8,
    (len & 0xFF) as u8,
    ftype,
    flags,
    ((stream_id >> 24) & 0x7F) as u8,
    ((stream_id >> 16) & 0xFF) as u8,
    ((stream_id >> 8) & 0xFF) as u8,
    (stream_id & 0xFF) as u8,
  ];
  sock.write_all(&hdr).await.unwrap();
  if !payload.is_empty() {
    sock.write_all(payload).await.unwrap();
  }
}

pub(crate) async fn read_h2_frame(sock: &mut TcpStream) -> (u8, u8, u32, Vec<u8>) {
  let mut hdr = [0u8; 9];
  sock.read_exact(&mut hdr).await.unwrap();
  let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
  let ftype = hdr[3];
  let flags = hdr[4];
  let stream_id = u32::from_be_bytes([hdr[5] & 0x7F, hdr[6], hdr[7], hdr[8]]);
  let mut payload = vec![0u8; len];
  if len > 0 {
    sock.read_exact(&mut payload).await.unwrap();
  }
  (ftype, flags, stream_id, payload)
}

pub(crate) async fn accept_h2_get_stream(sock: &mut TcpStream) -> Option<u32> {
  let mut preface = [0u8; 24];
  if sock.read_exact(&mut preface).await.is_err() {
    return None;
  }
  write_h2_frame(sock, 0x04, 0x00, 0, &[]).await;
  loop {
    let (ftype, flags, sid, _) = read_h2_frame(sock).await;
    if ftype == 0x04 && (flags & 0x01) == 0 {
      write_h2_frame(sock, 0x04, 0x01, 0, &[]).await;
    } else if ftype == 0x01 {
      return Some(sid);
    }
  }
}

#[cfg(feature = "compression")]
pub(crate) mod compression {
  use flate2::Compression;
  use flate2::write::{DeflateEncoder, GzEncoder, ZlibEncoder};
  use std::io::Write;

  fn flate<W: Write>(mut enc: W, data: &[u8], finish: impl FnOnce(W) -> std::io::Result<Vec<u8>>) -> Vec<u8> {
    enc.write_all(data).unwrap();
    finish(enc).unwrap()
  }
  pub(crate) fn gzip_bytes(data: &[u8]) -> Vec<u8> {
    flate(GzEncoder::new(Vec::new(), Compression::default()), data, GzEncoder::finish)
  }

  pub(crate) fn zlib_bytes(data: &[u8]) -> Vec<u8> {
    flate(ZlibEncoder::new(Vec::new(), Compression::default()), data, ZlibEncoder::finish)
  }

  pub(crate) fn raw_deflate_bytes(data: &[u8]) -> Vec<u8> {
    flate(DeflateEncoder::new(Vec::new(), Compression::default()), data, DeflateEncoder::finish)
  }

  pub(crate) fn brotli_bytes(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    brotli::CompressorWriter::new(&mut out, 4096, 4, 22).write_all(data).unwrap();
    out
  }

  pub(crate) fn zstd_bytes(data: &[u8]) -> Vec<u8> {
    cordis_http::codec::compress_bytes(cordis_http::CompressionEncoding::Zstd, data).unwrap()
  }
}

#[cfg(feature = "tls")]
pub(crate) mod tls_pki {
  use std::io::Cursor;
  use std::sync::Arc;
  use std::time::Duration;

  use cordis_http::pq_crypto_provider;
  use rustls::ServerConfig;
  use rustls::pki_types::pem::PemObject;
  use rustls::pki_types::{CertificateDer, PrivateKeyDer};

  use super::{TestServer, spawn_raw_server};

  // ECDSA P-256 test PKI (valid 2020-01-01 to 2120-01-01; SAN: localhost, 127.0.0.1)
  pub(crate) const TEST_CA_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBkTCCATegAwIBAgICEAAwCgYIKoZIzj0EAwIwHjEcMBoGA1UEAwwTQ29yZGlz
IFRlc3QgUm9vdCBDQTAgFw0yMDAxMDEwMDAwMDBaGA8yMTIwMDEwMTAwMDAwMFow
HjEcMBoGA1UEAwwTQ29yZGlzIFRlc3QgUm9vdCBDQTBZMBMGByqGSM49AgEGCCqG
SM49AwEHA0IABFdmQXCTd3l16drTeHdSRKE24rBTmO6psqyxTIskyTIU8zR98eO/
vaZkIqt/Q4zVRmJsqsWlZ+tOm46vCu5/ZEOjYzBhMA8GA1UdEwEB/wQFMAMBAf8w
DgYDVR0PAQH/BAQDAgEGMB0GA1UdDgQWBBSSPp0vDhRAtmTOz/Dkx0Ea0sPDsjAf
BgNVHSMEGDAWgBSSPp0vDhRAtmTOz/Dkx0Ea0sPDsjAKBggqhkjOPQQDAgNIADBF
AiANIIBnlwLeBl7hsKDYR3KJvDLR8cgtqOhPpuzldFDJ3AIhANLWOKl9UrNIPKYK
wL/EuADw1qAxPMgGn8+QO60Kwsnu
-----END CERTIFICATE-----
";

  pub(crate) const TEST_SERVER_CERT_PEM: &str = "\
-----BEGIN CERTIFICATE-----
MIIBtTCCAVqgAwIBAgICEAEwCgYIKoZIzj0EAwIwHjEcMBoGA1UEAwwTQ29yZGlz
IFRlc3QgUm9vdCBDQTAgFw0yMDAxMDEwMDAwMDBaGA8yMTIwMDEwMTAwMDAwMFow
FDESMBAGA1UEAwwJbG9jYWxob3N0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE
gr6T+CCV/Uaz6nGSZZGY5NuZ1pezXWRhslpRj6qt4bkWqPhi6eFfKBkJ3AnV802g
zO6sBTk8CB340ZuCrSg/t6OBjzCBjDAJBgNVHRMEAjAAMA4GA1UdDwEB/wQEAwIH
gDATBgNVHSUEDDAKBggrBgEFBQcDATAaBgNVHREEEzARgglsb2NhbGhvc3SHBH8A
AAEwHQYDVR0OBBYEFP8xKw7EfjD+enx6KXwqVx8/eBlLMB8GA1UdIwQYMBaAFJI+
nS8OFEC2ZM7P8OTHQRrSw8OyMAoGCCqGSM49BAMCA0kAMEYCIQDV2rfOxhZdx9wS
tdqLaM6DnHrJUnHda0Hy5+VNE4OfyQIhAN5+ckcdIlOT9cAlRyCkgkT7TdOlFs+1
vMEhMH/hWubw
-----END CERTIFICATE-----
";

  pub(crate) const TEST_SERVER_KEY_PEM: &str = "\
-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgGCb3MLXVALgGgvfO
54QBfHWwe1/V27lR6Y74AN5AiyihRANCAASCvpP4IJX9RrPqcZJlkZjk25nWl7Nd
ZGGyWlGPqq3huRao+GLp4V8oGQncCdXzTaDM7qwFOTwIHfjRm4KtKD+3
-----END PRIVATE KEY-----
";

  pub(crate) fn pem_certs(pem: &str) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_reader_iter(&mut Cursor::new(pem.as_bytes())).map(Result::unwrap).collect()
  }

  pub(crate) fn pem_key(pem: &str) -> PrivateKeyDer<'static> {
    PrivateKeyDer::from_pem_reader(&mut Cursor::new(pem.as_bytes())).unwrap()
  }

  pub(crate) fn test_tls_config() -> cordis_http::HttpTlsConfig {
    cordis_http::HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes())
  }

  pub(crate) fn build_default_tls_server_config() -> Arc<ServerConfig> {
    let mut cfg = ServerConfig::builder_with_provider(pq_crypto_provider(false))
      .with_safe_default_protocol_versions()
      .unwrap()
      .with_no_client_auth()
      .with_single_cert(pem_certs(TEST_SERVER_CERT_PEM), pem_key(TEST_SERVER_KEY_PEM))
      .unwrap();
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    Arc::new(cfg)
  }

  pub(crate) async fn probe_tls_handshake(port: u16, rustls_cfg: Arc<rustls::ClientConfig>) -> (Option<rustls::ProtocolVersion>, Option<rustls::NamedGroup>, Option<Vec<u8>>) {
    tokio::task::spawn_blocking(move || {
      let mut conn = rustls::ClientConnection::new(rustls_cfg, rustls::pki_types::ServerName::try_from("localhost").unwrap()).unwrap();
      let mut tcp = std::net::TcpStream::connect(("127.0.0.1", port)).unwrap();
      let _ = (tcp.set_read_timeout(Some(Duration::from_secs(5))), tcp.set_write_timeout(Some(Duration::from_secs(5))));
      conn.complete_io(&mut tcp).expect("TLS handshake");
      (conn.protocol_version(), conn.negotiated_key_exchange_group().map(|g| g.name()), conn.alpn_protocol().map(|p| p.to_vec()))
    })
    .await
    .unwrap()
  }

  pub(crate) fn forward_sync_http_get(req_line: &str) -> Vec<u8> {
    use std::io::{Read, Write};
    let url = url::Url::parse(req_line.split_whitespace().nth(1).unwrap_or("")).unwrap();
    let mut up = std::net::TcpStream::connect((url.host_str().unwrap(), url.port_or_known_default().unwrap())).unwrap();
    up.write_all(format!("GET {} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", url.path()).as_bytes()).unwrap();
    let mut raw = Vec::new();
    up.read_to_end(&mut raw).unwrap();
    raw
  }

  pub(crate) async fn serve_tls_tcp<F: FnOnce(&mut rustls::Stream<'_, rustls::ServerConnection, &std::net::TcpStream>, &std::net::TcpStream) + Send + 'static>(
    tcp: tokio::net::TcpStream, server_cfg: Arc<ServerConfig>, handler: F,
  ) {
    let _ = tokio::task::spawn_blocking(move || {
      let Ok(std_tcp) = tcp.into_std() else { return };
      let _ = (std_tcp.set_nonblocking(false), std_tcp.set_read_timeout(Some(Duration::from_secs(5))), std_tcp.set_write_timeout(Some(Duration::from_secs(5))));
      let Ok(mut conn) = rustls::ServerConnection::new(server_cfg) else { return };
      let mut tcp_ref = &std_tcp;
      handler(&mut rustls::Stream::new(&mut conn, &mut tcp_ref), &std_tcp);
    })
    .await;
  }

  pub(crate) async fn spawn_tls_keep_alive_server(tag: &'static str) -> TestServer {
    use std::io::Write;
    spawn_tls_raw_server(build_default_tls_server_config(), move |stream| {
      let mut buf = Vec::new();
      while let Some((_, headers)) = super::read_sync_http_head(stream, &mut buf) {
        let wants_close = headers.get("connection").is_some_and(|v| v.eq_ignore_ascii_case("close"));
        if stream.write_all(&super::http_ok_response(tag.as_bytes(), !wants_close)).is_err() || stream.flush().is_err() || wants_close {
          return;
        }
      }
    })
    .await
  }

  pub(crate) async fn spawn_tls_raw_server<F: Fn(&mut rustls::Stream<'_, rustls::ServerConnection, &std::net::TcpStream>) + Send + Sync + 'static>(
    server_cfg: Arc<ServerConfig>, handler: F,
  ) -> TestServer {
    let handler = Arc::new(handler);
    spawn_raw_server(move |tcp| {
      let (cfg, handler) = (Arc::clone(&server_cfg), Arc::clone(&handler));
      async move { serve_tls_tcp(tcp, cfg, move |stream, _| handler(stream)).await }
    })
    .await
  }
}

static HIGH_FD_TEST_LOCK: std::sync::LazyLock<tokio::sync::Mutex<()>> = std::sync::LazyLock::new(|| tokio::sync::Mutex::new(()));
#[cfg(feature = "tls")]
static TLS_CACHE_LOCK: std::sync::LazyLock<tokio::sync::RwLock<()>> = std::sync::LazyLock::new(|| tokio::sync::RwLock::new(()));
#[cfg(not(feature = "tls"))]
pub(crate) struct TlsCacheGuard;
