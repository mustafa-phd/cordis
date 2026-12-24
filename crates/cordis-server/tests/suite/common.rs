#![allow(dead_code)]

use cordis_core::Context;
#[cfg(feature = "static-files")]
use cordis_fs::{
  BoxFuture, Capabilities, Fs, FsError, FsErrorCode, FsProvider, FsResult, LocalFs, OpContext, ReadOptions, ReadResult, RealpathResult, ResolveAndStatResult, StatOptions, Stats, SupportedOps,
};
#[cfg(feature = "tls")]
use cordis_http::{HttpTlsConfig, build_rustls_client_config};
#[cfg(feature = "compression")]
use cordis_server::CompressionEncoding;
#[cfg(feature = "static-files")]
use cordis_server::static_files::{self, StaticConfig};
use cordis_server::{BodyLimit, BoxByteStream, FinalizedBody, Headers, Request, Server, ServerConfig};
use futures_util::StreamExt;
#[cfg(feature = "tls")]
use ntex::{SharedCfg, client::Client, tls::rustls::TlsConnector};
use std::path::{Path, PathBuf};
#[cfg(feature = "static-files")]
use std::sync::atomic::AtomicBool;
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(feature = "static-files")]
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
#[cfg(feature = "static-files")]
use url::Url;

/// Configurable [`FsProvider`] wrapper over [`LocalFs`] for static-files tests.
///
/// Tracks `read`, root `realpath`, `resolve_and_stat`, and `resolve_and_stat_batch` calls,
/// and supports injecting one-shot root `realpath` failures or fail-closed non-root `realpath` errors.
#[cfg(feature = "static-files")]
pub struct HookedLocalFs {
  inner: LocalFs,
  root_url: Option<String>,
  read_calls: Arc<AtomicUsize>,
  root_realpath_calls: Arc<AtomicUsize>,
  resolve_and_stat_calls: Arc<AtomicUsize>,
  resolve_batches: Arc<Mutex<Vec<Vec<String>>>>,
  fail_first_root_realpath: Arc<AtomicBool>,
  fail_non_root_realpath: bool,
}

#[cfg(feature = "static-files")]
impl HookedLocalFs {
  pub fn new() -> Self {
    Self {
      inner: LocalFs::new(),
      root_url: None,
      read_calls: Arc::new(AtomicUsize::new(0)),
      root_realpath_calls: Arc::new(AtomicUsize::new(0)),
      resolve_and_stat_calls: Arc::new(AtomicUsize::new(0)),
      resolve_batches: Arc::new(Mutex::new(Vec::new())),
      fail_first_root_realpath: Arc::new(AtomicBool::new(false)),
      fail_non_root_realpath: false,
    }
  }

  pub fn with_root_dir(mut self, root: &Path) -> Self {
    self.root_url = Some(Url::from_directory_path(root).expect("valid root directory path").as_str().trim_end_matches('/').to_owned());
    self
  }

  pub fn fail_first_root_realpath(self) -> Self {
    self.fail_first_root_realpath.store(true, Ordering::SeqCst);
    self
  }

  pub fn fail_non_root_realpath(mut self) -> Self {
    self.fail_non_root_realpath = true;
    self
  }

  pub fn read_calls(&self) -> usize {
    self.read_calls.load(Ordering::SeqCst)
  }

  pub fn root_realpath_calls(&self) -> usize {
    self.root_realpath_calls.load(Ordering::Relaxed)
  }

  pub fn resolve_and_stat_calls(&self) -> usize {
    self.resolve_and_stat_calls.load(Ordering::Relaxed)
  }

  pub fn resolve_batches(&self) -> Vec<Vec<String>> {
    self.resolve_batches.lock().unwrap().clone()
  }

  pub fn clear_batches(&self) {
    self.resolve_batches.lock().unwrap().clear();
  }

  fn is_root(&self, url: &Url) -> bool {
    self.root_url.as_deref().is_some_and(|root| url.as_str().trim_end_matches('/') == root)
  }
}

#[cfg(feature = "static-files")]
impl FsProvider for HookedLocalFs {
  fn capabilities(&self) -> Capabilities {
    self.inner.capabilities()
  }

  fn supported_ops(&self) -> SupportedOps {
    self.inner.supported_ops()
  }

  fn read(&self, url: Url, opts: ReadOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<ReadResult>> {
    self.read_calls.fetch_add(1, Ordering::SeqCst);
    self.inner.read(url, opts, ctx)
  }

  fn stat(&self, url: Url, follow: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
    self.inner.stat(url, follow, ctx)
  }

  fn realpath(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<RealpathResult>> {
    if self.is_root(&url) {
      self.root_realpath_calls.fetch_add(1, Ordering::Relaxed);
      if self.fail_first_root_realpath.swap(false, Ordering::SeqCst) {
        return Box::pin(async move { Err(FsError::new(FsErrorCode::NotFound, Some(url), "transient root realpath failure")) });
      }
      return self.inner.realpath(url, ctx);
    }
    if self.fail_non_root_realpath {
      return Box::pin(async move { Err(FsError::not_supported(Some(url), "no realpath")) });
    }
    self.inner.realpath(url, ctx)
  }

  fn resolve_and_stat(&self, url: Url, follow: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<ResolveAndStatResult>> {
    self.resolve_and_stat_calls.fetch_add(1, Ordering::Relaxed);
    if self.fail_non_root_realpath && !self.is_root(&url) {
      return Box::pin(async move { Err(FsError::not_supported(Some(url), "no realpath")) });
    }
    self.inner.resolve_and_stat(url, follow, ctx)
  }

  fn resolve_and_stat_batch(&self, urls: &[Url], opts: StatOptions, ctx: &OpContext) -> BoxFuture<'_, Vec<FsResult<ResolveAndStatResult>>> {
    self.resolve_batches.lock().unwrap().push(urls.iter().map(|u| u.as_str().to_owned()).collect());
    if self.fail_non_root_realpath {
      let (owned, ctx): (Vec<Url>, OpContext) = (urls.to_vec(), ctx.clone());
      return Box::pin(async move {
        let mut out = Vec::with_capacity(owned.len());
        for url in owned {
          if self.is_root(&url) {
            out.push(self.inner.resolve_and_stat(url, opts.follow, &ctx).await);
          } else {
            out.push(Err(FsError::not_supported(Some(url), "no realpath")));
          }
        }
        out
      });
    }
    self.inner.resolve_and_stat_batch(urls, opts, ctx)
  }
}

#[cfg(feature = "compression")]
pub fn decompress_all(enc: CompressionEncoding, data: &[u8]) -> Vec<u8> {
  cordis_http::codec::decompress_bytes(enc, data, None, None).unwrap()
}

pub struct TempDirGuard(PathBuf);

impl TempDirGuard {
  pub fn new(prefix: &str) -> Self {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let pid = std::process::id();
    let path = std::env::temp_dir().join(format!("{prefix}-{pid}-{nanos}-{n}"));
    std::fs::create_dir_all(&path).expect("create temp dir");
    Self(path)
  }

  pub fn path(&self) -> &Path {
    &self.0
  }
}

impl Drop for TempDirGuard {
  fn drop(&mut self) {
    let _ = std::fs::remove_dir_all(&self.0);
  }
}

#[derive(Debug, Clone)]
pub struct TestRequest {
  pub method: String,
  pub url: String,
  pub headers: Vec<(String, String)>,
  pub body: Option<Vec<u8>>,
}

impl TestRequest {
  pub fn new(m: impl Into<String>, url: impl Into<String>) -> Self {
    Self { method: m.into().to_ascii_uppercase(), url: url.into(), headers: Vec::new(), body: None }
  }
  pub fn get(url: impl Into<String>) -> Self {
    Self::new("GET", url)
  }
  pub fn head(url: impl Into<String>) -> Self {
    Self::new("HEAD", url)
  }
  pub fn post(url: impl Into<String>) -> Self {
    Self::new("POST", url)
  }
  pub fn put(url: impl Into<String>) -> Self {
    Self::new("PUT", url)
  }
  pub fn delete(url: impl Into<String>) -> Self {
    Self::new("DELETE", url)
  }
  pub fn options(url: impl Into<String>) -> Self {
    Self::new("OPTIONS", url)
  }
  pub fn header(mut self, k: impl AsRef<str>, v: impl Into<String>) -> Self {
    self.headers.push((k.as_ref().to_owned(), v.into()));
    self
  }
  pub fn body(mut self, b: impl Into<Vec<u8>>) -> Self {
    self.body = Some(b.into());
    self
  }
}

#[derive(Debug, Clone)]
pub struct TestResponse {
  pub status: u16,
  pub status_text: String,
  pub headers: Headers,
  pub body: Vec<u8>,
}

impl TestResponse {
  pub fn status(&self) -> u16 {
    self.status
  }
  pub fn body(&self) -> &[u8] {
    &self.body
  }
  pub fn text(&self) -> String {
    String::from_utf8_lossy(&self.body).into_owned()
  }
  pub fn headers(&self) -> &Headers {
    &self.headers
  }
  pub fn header(&self, name: &str) -> Option<String> {
    self.headers.get(name)
  }
  pub fn json<T: serde::de::DeserializeOwned>(&self) -> T {
    serde_json::from_slice(&self.body).expect("valid JSON response body")
  }
}

async fn body_bytes(body: FinalizedBody) -> Vec<u8> {
  match body {
    FinalizedBody::Empty | FinalizedBody::Head { .. } => Vec::new(),
    FinalizedBody::Bytes(b) => b.to_vec(),
    FinalizedBody::Stream { stream, .. } => collect_stream(stream.into_inner().unwrap()).await,
  }
}

pub async fn inject_req(server: &Server, method: &str, url: &str, headers: &[(&str, &str)], body: &[u8]) -> (u16, Headers, Vec<u8>) {
  let mut hdrs = Headers::new();
  for &(k, v) in headers {
    hdrs.append(k, v);
  }
  let req = Request::new(method, url, hdrs, (!body.is_empty()).then(|| body.to_vec()), BodyLimit::default());
  let res = server.inject(req).await;
  let bytes = body_bytes(res.body).await;
  (res.status, res.headers, bytes)
}

pub async fn inject_get(server: &Server, url: &str) -> (u16, Headers, Vec<u8>) {
  inject_req(server, "GET", url, &[], b"").await
}

pub async fn collect_stream(mut stream: BoxByteStream) -> Vec<u8> {
  let mut out = Vec::new();
  while let Some(item) = stream.next().await {
    out.extend_from_slice(&item.expect("stream chunk"));
  }
  out
}

pub fn write_files(root: &Path, files: &[(&str, &[u8])]) {
  for &(rel, data) in files {
    let p = root.join(rel);
    if let Some(parent) = p.parent() {
      std::fs::create_dir_all(parent).expect("create parent dir");
    }
    std::fs::write(&p, data).expect("write fixture file");
  }
}

#[cfg(feature = "static-files")]
pub struct StaticApp {
  pub dir: TempDirGuard,
  pub ctx: Context,
  pub server: Server,
  _mount: cordis_fs::MountGuard,
}

#[cfg(feature = "static-files")]
pub async fn mount_static(root: &Path, provider: Arc<dyn FsProvider>, srv_cfg: ServerConfig, cfg_fn: impl FnOnce(&mut StaticConfig)) -> (Context, Server, cordis_fs::MountGuard) {
  let ctx = Context::new();
  let fs = Fs::new();
  let mount = fs.mount("file:///", provider).unwrap();
  ctx.provide(Arc::new(fs)).unwrap();
  let server = start_server(&ctx, srv_cfg).await;
  let mut cfg = StaticConfig::new(root.to_string_lossy().into_owned());
  cfg_fn(&mut cfg);
  static_files::register(&ctx, cfg).unwrap();
  (ctx, server, mount)
}

#[cfg(feature = "static-files")]
impl StaticApp {
  pub async fn new(prefix: &str, files: &[(&str, &[u8])], cfg_fn: impl FnOnce(&mut StaticConfig)) -> Self {
    Self::with_opts(prefix, files, Arc::new(LocalFs::new()), ServerConfig::default(), cfg_fn).await
  }

  pub async fn with_opts(prefix: &str, files: &[(&str, &[u8])], provider: Arc<dyn FsProvider>, srv_cfg: ServerConfig, cfg_fn: impl FnOnce(&mut StaticConfig)) -> Self {
    let dir = TempDirGuard::new(prefix);
    write_files(dir.path(), files);
    let (ctx, server, _mount) = mount_static(dir.path(), provider, srv_cfg, cfg_fn).await;
    Self { dir, ctx, server, _mount }
  }

  pub async fn dispose(self) {
    self.ctx.fiber().dispose().await.unwrap();
  }
}

#[cfg(feature = "tls")]
pub async fn run_tls_client<F, Fut, T>(tls_cfg: HttpTlsConfig, alpn: Vec<Vec<u8>>, name: &'static str, f: F) -> Result<T, String>
where
  F: FnOnce(Client) -> Fut + Send + 'static,
  Fut: std::future::Future<Output = T>,
  T: Send + 'static,
{
  let rustls_cfg = build_rustls_client_config(&tls_cfg, alpn).map_err(|e| e.to_string())?;
  tokio::task::spawn_blocking(move || {
    let sys = ntex::rt::System::new(name, ntex::rt::DefaultRuntime);
    sys.block_on(async move {
      let client = Client::builder().tls_connector(TlsConnector::from(rustls_cfg)).build(SharedCfg::new(name));
      f(client).await
    })
  })
  .await
  .map_err(|e| e.to_string())
}

pub async fn start_server(ctx: &Context, mut cfg: ServerConfig) -> Server {
  cfg.host = "127.0.0.1".into();
  cfg.port = 0;
  cfg.max_port = None;
  Server::start(ctx, cfg).await.expect("start loopback test server")
}

pub fn text_route(server: &Server, ctx: &Context, method: &str, path: &str, body: &'static str) {
  server
    .on(ctx, method, path, move |_, res| async move {
      res.text(body);
      Ok(())
    })
    .unwrap();
}

pub fn ok_route(server: &Server, ctx: &Context, path: &str) {
  text_route(server, ctx, "GET", path, "ok");
}

pub async fn connect_loopback(port: u16) -> TcpStream {
  TcpStream::connect(("127.0.0.1", port)).await.expect("connect to loopback server")
}

pub async fn open_raw(server: &Server, wire: &[u8]) -> TcpStream {
  let mut stream = connect_loopback(server.port()).await;
  stream.write_all(wire).await.expect("write raw request");
  stream.flush().await.expect("flush raw request");
  stream
}

pub async fn open_raw_get(server: &Server, path: &str) -> TcpStream {
  let port = server.port();
  let wire = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
  open_raw(server, wire.as_bytes()).await
}

pub async fn send_raw(server: &Server, wire: &[u8]) -> Vec<u8> {
  let mut stream = connect_loopback(server.port()).await;
  stream.write_all(wire).await.unwrap_or_else(|e| panic!("send_raw write failed ({} bytes): {e}", wire.len()));
  stream.flush().await.unwrap_or_else(|e| panic!("send_raw flush failed: {e}"));

  let mut raw = Vec::new();
  let mut buf = [0u8; 8192];
  loop {
    match stream.read(&mut buf).await {
      Ok(0) => break,
      Ok(n) => raw.extend_from_slice(&buf[..n]),
      Err(e) => panic!("send_raw read failed after {} bytes: {e}", raw.len()),
    }
  }
  raw
}

pub async fn send_raw_chunked<C: AsRef<[u8]>>(server: &Server, head: &[u8], chunks: &[C]) -> Vec<u8> {
  let mut stream = connect_loopback(server.port()).await;
  stream.write_all(head).await.expect("write chunked request head");
  for piece in chunks {
    let bytes = piece.as_ref();
    let frame = format!("{:x}\r\n", bytes.len());
    stream.write_all(frame.as_bytes()).await.expect("write chunk size");
    stream.write_all(bytes).await.expect("write chunk body");
    stream.write_all(b"\r\n").await.expect("write chunk trailer");
    stream.flush().await.expect("flush chunk");
  }
  stream.write_all(b"0\r\n\r\n").await.expect("write terminal chunk");
  stream.flush().await.expect("flush terminal chunk");

  let mut raw = Vec::new();
  stream.read_to_end(&mut raw).await.expect("read chunked response");
  raw
}

pub async fn send(server: &Server, req: TestRequest) -> TestResponse {
  let port = server.port();

  let has_host = req.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("host"));
  let has_conn = req.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("connection"));
  let has_cl = req.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case("content-length"));

  let mut wire = format!("{} {} HTTP/1.1\r\n", req.method, req.url).into_bytes();
  if !has_host {
    wire.extend_from_slice(format!("Host: 127.0.0.1:{port}\r\n").as_bytes());
  }
  if !has_conn {
    wire.extend_from_slice(b"Connection: close\r\n");
  }
  if let Some(ref b) = req.body
    && !has_cl
  {
    wire.extend_from_slice(format!("Content-Length: {}\r\n", b.len()).as_bytes());
  }
  for (k, v) in &req.headers {
    wire.extend_from_slice(format!("{k}: {v}\r\n").as_bytes());
  }
  wire.extend_from_slice(b"\r\n");
  if let Some(ref b) = req.body {
    wire.extend_from_slice(b);
  }

  let raw = send_raw(server, &wire).await;
  parse_http_response(&raw, req.method.eq_ignore_ascii_case("HEAD"))
}

fn parse_http_response(raw: &[u8], is_head: bool) -> TestResponse {
  let Some(head_end) = raw.windows(4).position(|w| w == b"\r\n\r\n") else {
    panic!("malformed HTTP response (no CRLFCRLF): {:?}", String::from_utf8_lossy(raw));
  };
  let head = std::str::from_utf8(&raw[..head_end]).expect("UTF-8 response head");
  let mut lines = head.split("\r\n");
  let status_line = lines.next().expect("status line");
  let mut sp = status_line.splitn(3, ' ');
  let _ver = sp.next();
  let status: u16 = sp.next().expect("status code").parse().expect("u16 status");
  let status_text = sp.next().unwrap_or("").to_owned();

  let mut headers = Headers::new();
  let mut chunked = false;
  for line in lines {
    if let Some((k, v)) = line.split_once(':') {
      let k = k.trim();
      let v = v.trim();
      if k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked") {
        chunked = true;
      }
      headers.append(k, v);
    }
  }

  let body_raw = &raw[head_end + 4..];
  let body = if is_head {
    Vec::new()
  } else if chunked {
    decode_chunked(body_raw)
  } else {
    body_raw.to_vec()
  };

  TestResponse { status, status_text, headers, body }
}

fn decode_chunked(mut data: &[u8]) -> Vec<u8> {
  let mut out = Vec::new();
  loop {
    let Some(pos) = data.windows(2).position(|w| w == b"\r\n") else {
      panic!("malformed chunked body: missing CRLF after chunk size (remaining: {:?})", String::from_utf8_lossy(data));
    };
    let size_header = std::str::from_utf8(&data[..pos]).unwrap_or_else(|e| panic!("malformed chunked body: non-UTF-8 chunk size line: {e}"));
    let size_line = size_header.split(';').next().unwrap_or("").trim();
    let size = usize::from_str_radix(size_line, 16).unwrap_or_else(|e| panic!("malformed chunked body: invalid hex chunk size {size_line:?}: {e}"));
    data = &data[pos + 2..];
    if size == 0 {
      if !data.starts_with(b"\r\n") && !data.windows(4).any(|w| w == b"\r\n\r\n") {
        panic!("malformed chunked body: missing terminal CRLF after 0-length chunk (remaining: {:?})", String::from_utf8_lossy(data));
      }
      return out;
    }
    if data.len() < size + 2 {
      panic!("malformed chunked body: truncated chunk (expected {size} bytes + CRLF, got {} bytes)", data.len());
    }
    out.extend_from_slice(&data[..size]);
    if &data[size..size + 2] != b"\r\n" {
      panic!("malformed chunked body: missing CRLF after {size}-byte chunk");
    }
    data = &data[size + 2..];
  }
}
