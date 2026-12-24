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
#[cfg(feature = "tls")]
use cordis_server::ServerTlsConfig;
#[cfg(feature = "static-files")]
use cordis_server::static_files::{self, StaticConfig};
use cordis_server::{BodyLimit, BoxByteStream, CompressionConfig, FinalizedBody, Headers, Request, Server, ServerConfig};
use futures_util::StreamExt;
#[cfg(feature = "tls")]
use ntex::{SharedCfg, client::Client, tls::rustls::TlsConnector};
#[cfg(feature = "tls")]
use rcgen::{BasicConstraints, CertificateParams, CertifiedKey, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, generate_simple_self_signed};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
#[cfg(feature = "static-files")]
use std::sync::{Arc, Mutex, atomic::AtomicBool};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
#[cfg(feature = "static-files")]
use url::Url;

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
      let (owned, ctx) = (urls.to_vec(), ctx.clone());
      return Box::pin(async move {
        let mut out = Vec::with_capacity(owned.len());
        for url in owned {
          out.push(if self.is_root(&url) { self.inner.resolve_and_stat(url, opts.follow, &ctx).await } else { Err(FsError::not_supported(Some(url), "no realpath")) });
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
    let path = std::env::temp_dir().join(format!("{prefix}-{}-{}-{}", std::process::id(), SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos(), COUNTER.fetch_add(1, Ordering::Relaxed)));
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

pub fn hdrs(pairs: &[(&str, &str)]) -> Headers {
  let mut h = Headers::new();
  for &(k, v) in pairs {
    h.append(k, v);
  }
  h
}

#[derive(Debug, Clone)]
pub struct TestRequest {
  pub method: String,
  pub url: String,
  pub headers: Vec<(String, String)>,
  pub body: Option<Vec<u8>>,
}

macro_rules! req_verbs {
  ($($f:ident => $m:literal),* $(,)?) => {
    $(pub fn $f(url: impl Into<String>) -> Self { Self::new($m, url) })*
  };
}
impl TestRequest {
  pub fn new(m: impl Into<String>, url: impl Into<String>) -> Self {
    Self { method: m.into().to_ascii_uppercase(), url: url.into(), headers: Vec::new(), body: None }
  }
  req_verbs!(get => "GET", head => "HEAD", post => "POST", put => "PUT", delete => "DELETE", options => "OPTIONS");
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
  let req = Request::new(method, url, hdrs(headers), (!body.is_empty()).then(|| body.to_vec()), BodyLimit::default());
  let res = server.inject(req).await;
  (res.status, res.headers, body_bytes(res.body).await)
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
pub struct CertBundle {
  pub cert_pem: Vec<u8>,
  pub cert_der: Vec<u8>,
  pub key_pem: Vec<u8>,
  pub key_der: Vec<u8>,
}

#[cfg(feature = "tls")]
pub fn generate_ca(cn: &str) -> (CertBundle, Issuer<'static, KeyPair>) {
  let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
  params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
  params.distinguished_name.push(DnType::CommonName, cn);
  let key = KeyPair::generate().unwrap();
  let cert = params.self_signed(&key).unwrap();
  let bundle = CertBundle { cert_pem: cert.pem().into_bytes(), cert_der: cert.der().to_vec(), key_pem: key.serialize_pem().into_bytes(), key_der: key.serialize_der() };
  (bundle, Issuer::new(params, key))
}

#[cfg(feature = "tls")]
pub fn generate_leaf(sans: Vec<String>, cn: &str, eku: ExtendedKeyUsagePurpose, issuer: &Issuer<'static, KeyPair>) -> CertBundle {
  let mut params = CertificateParams::new(sans).unwrap();
  params.distinguished_name.push(DnType::CommonName, cn);
  params.extended_key_usages = vec![eku];
  let key = KeyPair::generate().unwrap();
  let cert = params.signed_by(&key, issuer).unwrap();
  CertBundle { cert_pem: cert.pem().into_bytes(), cert_der: cert.der().to_vec(), key_pem: key.serialize_pem().into_bytes(), key_der: key.serialize_der() }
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
    ntex::rt::System::new(name, ntex::rt::DefaultRuntime).block_on(async move {
      let client = Client::builder().tls_connector(TlsConnector::from(rustls_cfg)).build(SharedCfg::new(name));
      f(client).await
    })
  })
  .await
  .map_err(|e| e.to_string())
}

#[cfg(feature = "tls")]
pub async fn start_h2_server(cfg_fn: impl FnOnce(&mut ServerConfig)) -> (Context, Server, Vec<u8>) {
  let CertifiedKey { cert, signing_key } = generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
  let cert_pem = cert.pem().into_bytes();
  let mut cfg = ServerConfig::new(0).with_tls(ServerTlsConfig::from_pem(cert_pem.clone(), signing_key.serialize_pem().into_bytes()));
  cfg_fn(&mut cfg);
  let ctx = Context::new();
  let srv = start_server(&ctx, cfg).await;
  (ctx, srv, cert_pem)
}

#[cfg(feature = "tls")]
pub async fn run_h2_client<F, Fut, T>(cert_pem: Vec<u8>, f: F) -> T
where
  F: FnOnce(Client) -> Fut + Send + 'static,
  Fut: std::future::Future<Output = T>,
  T: Send + 'static,
{
  run_tls_client(HttpTlsConfig::new().with_custom_ca_pem(cert_pem), vec![b"h2".to_vec()], "h2-test-client", f).await.unwrap()
}

pub fn no_comp_cfg() -> ServerConfig {
  ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }
}

pub struct TestServer {
  pub ctx: Context,
  pub server: Server,
}

impl TestServer {
  pub async fn start(cfg: ServerConfig) -> Self {
    let ctx = Context::new();
    let server = start_server(&ctx, cfg).await;
    Self { ctx, server }
  }
  pub async fn default() -> Self {
    Self::start(ServerConfig::default()).await
  }
  pub async fn with_cfg(f: impl FnOnce(&mut ServerConfig)) -> Self {
    let mut cfg = ServerConfig::default();
    f(&mut cfg);
    Self::start(cfg).await
  }
  pub async fn no_compression() -> Self {
    Self::start(no_comp_cfg()).await
  }
  pub fn in_memory(cfg: ServerConfig) -> Self {
    let (ctx, server) = in_mem(cfg);
    Self { ctx, server }
  }
  pub fn in_memory_default() -> Self {
    Self::in_memory(ServerConfig::default())
  }
  pub fn in_memory_with_cfg(f: impl FnOnce(&mut ServerConfig)) -> Self {
    let mut cfg = ServerConfig::default();
    f(&mut cfg);
    Self::in_memory(cfg)
  }
  pub fn text_route(&self, method: &str, path: &str, body: &'static str) {
    text_route(&self.server, &self.ctx, method, path, body);
  }
  pub fn ok_route(&self, path: &str) {
    ok_route(&self.server, &self.ctx, path);
  }
  pub async fn send(&self, req: TestRequest) -> TestResponse {
    send(&self.server, req).await
  }
  pub async fn get(&self, url: &str) -> TestResponse {
    send_get(&self.server, url).await
  }
  pub async fn send_raw(&self, wire: &[u8]) -> Vec<u8> {
    send_raw(&self.server, wire).await
  }
  pub async fn open_raw(&self, wire: &[u8]) -> TcpStream {
    open_raw(&self.server, wire).await
  }
  pub async fn open_raw_get(&self, path: &str) -> TcpStream {
    open_raw_get(&self.server, path).await
  }
  pub fn url(&self, path: &str) -> String {
    format!("{}{path}", self.server.public_url())
  }
  pub fn http_client(&self) -> cordis_http::Http {
    cordis_http::Http::register(&self.ctx, Default::default()).unwrap()
  }
  pub async fn dispose(self) {
    self.ctx.fiber().dispose().await.unwrap();
  }
}

pub async fn start_server(ctx: &Context, mut cfg: ServerConfig) -> Server {
  cfg.host = "127.0.0.1".into();
  cfg.port = 0;
  cfg.max_port = None;
  Server::start(ctx, cfg).await.expect("start loopback test server")
}

pub fn in_mem(cfg: ServerConfig) -> (Context, Server) {
  let ctx = Context::new();
  let srv = Server::new_in_memory(&ctx, cfg).unwrap();
  (ctx, srv)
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
  open_raw(server, format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", server.port()).as_bytes()).await
}

pub async fn send_raw(server: &Server, wire: &[u8]) -> Vec<u8> {
  let mut stream = open_raw(server, wire).await;
  let mut raw = Vec::new();
  stream.read_to_end(&mut raw).await.unwrap_or_else(|e| panic!("send_raw read failed after {} bytes: {e}", raw.len()));
  raw
}

pub async fn send_raw_chunked<C: AsRef<[u8]>>(server: &Server, head: &[u8], chunks: &[C]) -> Vec<u8> {
  let mut stream = open_raw(server, head).await;
  for piece in chunks {
    let b = piece.as_ref();
    stream.write_all(format!("{:x}\r\n", b.len()).as_bytes()).await.expect("write chunk size");
    stream.write_all(b).await.expect("write chunk body");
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
  let has = |name: &str| req.headers.iter().any(|(k, _)| k.eq_ignore_ascii_case(name));
  let mut wire = format!("{} {} HTTP/1.1\r\n", req.method, req.url).into_bytes();
  if !has("host") {
    wire.extend_from_slice(format!("Host: 127.0.0.1:{}\r\n", server.port()).as_bytes());
  }
  if !has("connection") {
    wire.extend_from_slice(b"Connection: close\r\n");
  }
  if let Some(ref b) = req.body
    && !has("content-length")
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
  parse_http_response(&send_raw(server, &wire).await, req.method.eq_ignore_ascii_case("HEAD"))
}

pub async fn send_get(server: &Server, url: &str) -> TestResponse {
  send(server, TestRequest::get(url)).await
}

fn parse_http_response(raw: &[u8], is_head: bool) -> TestResponse {
  let head_end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or_else(|| panic!("malformed HTTP response: {:?}", String::from_utf8_lossy(raw)));
  let mut lines = std::str::from_utf8(&raw[..head_end]).expect("UTF-8 response head").split("\r\n");
  let mut sp = lines.next().expect("status line").splitn(3, ' ');
  let _ = sp.next();
  let status: u16 = sp.next().expect("status code").parse().expect("u16 status");
  let status_text = sp.next().unwrap_or("").to_owned();
  let (mut headers, mut chunked) = (Headers::new(), false);
  for (k, v) in lines.filter_map(|l| l.split_once(':')) {
    let (k, v) = (k.trim(), v.trim());
    if k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked") {
      chunked = true;
    }
    headers.append(k, v);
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
    let pos = data.windows(2).position(|w| w == b"\r\n").unwrap_or_else(|| panic!("malformed chunked body: {:?}", String::from_utf8_lossy(data)));
    let size_line = std::str::from_utf8(&data[..pos]).expect("UTF-8 chunk size").split(';').next().unwrap_or("").trim();
    let size = usize::from_str_radix(size_line, 16).unwrap_or_else(|e| panic!("invalid hex chunk size {size_line:?}: {e}"));
    data = &data[pos + 2..];
    if size == 0 {
      assert!(data.starts_with(b"\r\n") || data.windows(4).any(|w| w == b"\r\n\r\n"), "missing terminal CRLF after 0-length chunk");
      return out;
    }
    assert!(data.len() >= size + 2 && &data[size..size + 2] == b"\r\n", "truncated or malformed chunk of {size} bytes");
    out.extend_from_slice(&data[..size]);
    data = &data[size + 2..];
  }
}
