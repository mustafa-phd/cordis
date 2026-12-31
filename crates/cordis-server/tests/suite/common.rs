#[cfg(feature = "static-files")]
use std::collections::VecDeque;
#[cfg(feature = "static-files")]
use std::path::Path;
#[cfg(feature = "static-files")]
use std::path::PathBuf;
#[cfg(feature = "static-files")]
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[cfg(feature = "compression")]
use bytes::Bytes;
use cordis_core::{AsyncCascadeMode, AsyncNext, Context, CoreError, Disposable, EventKey};
#[cfg(feature = "static-files")]
use cordis_fs::{
  BoxFuture, Capabilities, Fs, FsError, FsErrorCode, FsProvider, FsResult, LocalFs, OpContext, OpenedBody, ReadOptions, ReadResult, RealpathResult, ResolveAndOpenResult, ResolveAndStatResult,
  StatOptions, Stats, SupportedOps,
};
#[cfg(feature = "tls")]
use cordis_http::{HttpTlsConfig, build_rustls_client_config};
#[cfg(feature = "compression")]
use cordis_server::BoxByteStream;
#[cfg(feature = "compression")]
use cordis_server::CompressionEncoding;
#[cfg(feature = "tls")]
use cordis_server::ServerTlsConfig;
#[cfg(feature = "static-files")]
use cordis_server::static_files::{self, StaticConfig};
use cordis_server::{
  BodyLimit, CompressionConfig, FallbackHandle, FinalizedBody, Headers, HttpMiddleware, HttpRequestEnvelope, HttpResponseData, HttpResponseEnvelope, HttpRoute, IntoResponse, Request, Response,
  RouteOptions, RoutePath, Server, ServerConfig, ServerError, ServerErrorEvent, ServerRouteCheckEvent, ServerRouteCheckPayload, async_middleware, typed_handler,
};
use futures_util::StreamExt;
#[cfg(any(feature = "compression", feature = "static-files"))]
use futures_util::stream;
#[cfg(feature = "tls")]
use ntex::{SharedCfg, client::Client, tls::rustls::TlsConnector};
#[cfg(feature = "tls")]
use rcgen::{BasicConstraints, CertificateParams, CertifiedKey, DnType, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair, KeyUsagePurpose, generate_simple_self_signed};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
#[cfg(feature = "compression")]
use tokio::sync::mpsc;
#[cfg(feature = "static-files")]
use url::Url;

#[cfg(feature = "static-files")]
#[derive(Clone)]
pub(crate) enum ReadAction {
  Overwrite(Vec<u8>),
  StreamChunks(Vec<Vec<u8>>),
  VersionMismatch,
}

#[cfg(feature = "static-files")]
pub(crate) struct HookedLocalFs {
  inner: LocalFs,
  root_url: Option<String>,
  target: Option<PathBuf>,
  denied_suffix: Option<String>,
  read_calls: Arc<AtomicUsize>,
  root_realpath_calls: Arc<AtomicUsize>,
  resolve_and_stat_calls: Arc<AtomicUsize>,
  stat_batch_calls: Arc<AtomicUsize>,
  open_batch_calls: Arc<AtomicUsize>,
  last_inline_limit: Arc<AtomicUsize>,
  next_inline_override: Arc<Mutex<Option<Vec<u8>>>>,
  resolve_batches: Arc<Mutex<Vec<Vec<String>>>>,
  fail_first_root_realpath: Arc<AtomicBool>,
  fail_non_root_realpath: bool,
  strip_version: Arc<AtomicBool>,
  actions: Arc<Mutex<VecDeque<ReadAction>>>,
  native_open_batch: bool,
}

#[cfg(feature = "static-files")]
impl HookedLocalFs {
  pub(crate) fn new() -> Self {
    Self {
      inner: LocalFs::new(),
      root_url: None,
      target: None,
      denied_suffix: None,
      read_calls: Default::default(),
      root_realpath_calls: Default::default(),
      resolve_and_stat_calls: Default::default(),
      stat_batch_calls: Default::default(),
      open_batch_calls: Default::default(),
      last_inline_limit: Arc::new(AtomicUsize::new(usize::MAX)),
      next_inline_override: Default::default(),
      resolve_batches: Default::default(),
      fail_first_root_realpath: Default::default(),
      fail_non_root_realpath: false,
      strip_version: Default::default(),
      actions: Default::default(),
      native_open_batch: false,
    }
  }

  pub(crate) fn with_root_dir(mut self, root: &Path) -> Self {
    self.root_url = Some(Url::from_directory_path(root).expect("valid root directory path").as_str().trim_end_matches('/').to_owned());
    self
  }

  pub(crate) fn with_target(mut self, target: PathBuf) -> Self {
    self.target = Some(target);
    self
  }

  #[cfg(feature = "compression")]
  pub(crate) fn deny_suffix(mut self, suffix: impl Into<String>) -> Self {
    self.denied_suffix = Some(suffix.into());
    self
  }

  pub(crate) fn native_open_batch(mut self) -> Self {
    self.native_open_batch = true;
    self
  }

  pub(crate) fn fail_first_root_realpath(self) -> Self {
    self.fail_first_root_realpath.store(true, Ordering::SeqCst);
    self
  }

  pub(crate) fn fail_non_root_realpath(mut self) -> Self {
    self.fail_non_root_realpath = true;
    self
  }

  pub(crate) fn set_script(&self, strip_version: bool, actions: Vec<ReadAction>) {
    self.strip_version.store(strip_version, Ordering::SeqCst);
    self.read_calls.store(0, Ordering::SeqCst);
    *self.actions.lock().unwrap() = actions.into();
  }

  pub(crate) fn reset_open_counts(&self) {
    for c in [&self.open_batch_calls, &self.stat_batch_calls, &self.read_calls] {
      c.store(0, Ordering::SeqCst);
    }
    self.last_inline_limit.store(usize::MAX, Ordering::SeqCst);
  }

  pub(crate) fn open_counts(&self) -> (usize, usize, usize) {
    (self.open_batch_calls.load(Ordering::SeqCst), self.stat_batch_calls.load(Ordering::SeqCst), self.read_calls.load(Ordering::SeqCst))
  }

  pub(crate) fn last_inline_limit(&self) -> usize {
    self.last_inline_limit.load(Ordering::SeqCst)
  }

  pub(crate) fn set_next_inline_override(&self, bytes: Vec<u8>) {
    *self.next_inline_override.lock().unwrap() = Some(bytes);
  }

  pub(crate) fn read_calls(&self) -> usize {
    self.read_calls.load(Ordering::SeqCst)
  }

  pub(crate) fn root_realpath_calls(&self) -> usize {
    self.root_realpath_calls.load(Ordering::Relaxed)
  }

  pub(crate) fn resolve_and_stat_calls(&self) -> usize {
    self.resolve_and_stat_calls.load(Ordering::Relaxed)
  }

  pub(crate) fn resolve_batches(&self) -> Vec<Vec<String>> {
    self.resolve_batches.lock().unwrap().clone()
  }

  pub(crate) fn clear_batches(&self) {
    self.resolve_batches.lock().unwrap().clear()
  }

  fn is_root(&self, url: &Url) -> bool {
    self.root_url.as_deref().is_some_and(|root| url.as_str().trim_end_matches('/') == root)
  }

  fn is_denied(&self, url: &Url) -> bool {
    self.denied_suffix.as_deref().is_some_and(|s| url.path().ends_with(s))
  }

  fn maybe_strip(&self, mut s: Stats) -> Stats {
    if self.strip_version.load(Ordering::SeqCst) {
      s.version = None;
    }
    s
  }

  fn map_rs(&self, res: FsResult<ResolveAndStatResult>) -> FsResult<ResolveAndStatResult> {
    res.map(|mut r| {
      r.stats = self.maybe_strip(r.stats);
      r
    })
  }

  fn check_err(&self, url: &Url) -> Option<FsError> {
    if self.is_denied(url) {
      Some(FsError::new(FsErrorCode::PermissionDenied, Some(url.clone()), "denied direct target"))
    } else if self.fail_non_root_realpath && !self.is_root(url) {
      Some(FsError::not_supported(Some(url.clone()), "no realpath"))
    } else {
      None
    }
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
    match self.actions.lock().unwrap().pop_front() {
      Some(ReadAction::VersionMismatch) => Box::pin(async move { Err(FsError::new(FsErrorCode::VersionMismatch, Some(url), "injected version mismatch")) }),
      Some(ReadAction::Overwrite(data)) => {
        if let Some(ref target) = self.target {
          std::fs::write(target, data).expect("mutate fixture file");
        }
        self.inner.read(url, opts, ctx)
      }
      Some(ReadAction::StreamChunks(chunks)) => Box::pin(async move { Ok(ReadResult { stream: Box::pin(stream::iter(chunks.into_iter().map(Ok))), version: None }) }),
      None => self.inner.read(url, opts, ctx),
    }
  }

  fn stat(&self, url: Url, follow: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
    let fut = self.inner.stat(url, follow, ctx);
    Box::pin(async move { fut.await.map(|s| self.maybe_strip(s)) })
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
    if let Some(e) = self.check_err(&url) {
      return Box::pin(async move { Err(e) });
    }
    let fut = self.inner.resolve_and_stat(url, follow, ctx);
    Box::pin(async move { self.map_rs(fut.await) })
  }

  fn resolve_and_stat_batch(&self, urls: &[Url], opts: StatOptions, ctx: &OpContext) -> BoxFuture<'_, Vec<FsResult<ResolveAndStatResult>>> {
    if opts.follow {
      self.stat_batch_calls.fetch_add(1, Ordering::SeqCst);
      self.resolve_batches.lock().unwrap().push(urls.iter().map(|u| u.as_str().to_owned()).collect());
      if self.fail_non_root_realpath || self.denied_suffix.is_some() {
        let owned = urls.to_vec();
        let ctx = ctx.clone();
        return Box::pin(async move {
          let mut out = Vec::with_capacity(owned.len());
          for url in owned {
            out.push(match self.check_err(&url) {
              Some(e) => Err(e),
              None => self.map_rs(self.inner.resolve_and_stat(url, opts.follow, &ctx).await),
            });
          }
          out
        });
      }
    }
    let fut = self.inner.resolve_and_stat_batch(urls, opts, ctx);
    Box::pin(async move { fut.await.into_iter().map(|r| self.map_rs(r)).collect() })
  }

  fn resolve_and_open_batch(&self, urls: &[Url], opts: StatOptions, inline_limit: usize, ctx: &OpContext) -> BoxFuture<'_, Vec<FsResult<ResolveAndOpenResult>>> {
    if !self.native_open_batch {
      let fut = self.resolve_and_stat_batch(urls, opts, ctx);
      return Box::pin(async move { fut.await.into_iter().map(|r| r.map(|rs| ResolveAndOpenResult { url: rs.url, stats: rs.stats, body: OpenedBody::None })).collect() });
    }
    self.open_batch_calls.fetch_add(1, Ordering::SeqCst);
    self.last_inline_limit.store(inline_limit, Ordering::SeqCst);
    let ov = self.next_inline_override.lock().unwrap().take();
    let fut = self.inner.resolve_and_open_batch(urls, opts, inline_limit, ctx);
    Box::pin(async move {
      let mut out = fut.await;
      if let (Some(bytes), Some(Ok(first))) = (ov, out.first_mut()) {
        first.body = OpenedBody::Inline(bytes);
      }
      out
    })
  }
}

#[cfg(feature = "compression")]
pub(crate) const ALL_ENCS: [CompressionEncoding; 4] = [CompressionEncoding::Zstd, CompressionEncoding::Br, CompressionEncoding::Gzip, CompressionEncoding::Deflate];

#[cfg(feature = "compression")]
pub(crate) fn decompress_all(enc: CompressionEncoding, data: &[u8]) -> Vec<u8> {
  cordis_http::codec::decompress_bytes(enc, data, None, None).unwrap()
}

#[cfg(feature = "compression")]
pub(crate) fn make_repeated_chunks(count: usize, chunk_size: usize, line_fn: impl Fn(usize) -> String) -> (Vec<Bytes>, Vec<u8>) {
  let chunks: Vec<Bytes> = (0..count)
    .map(|i| {
      let line = line_fn(i);
      let mut buf = Vec::with_capacity(chunk_size);
      while buf.len() < chunk_size {
        buf.extend_from_slice(line.as_bytes());
      }
      buf.truncate(chunk_size);
      Bytes::from(buf)
    })
    .collect();
  let expected = chunks.iter().flat_map(|c| c.iter().copied()).collect();
  (chunks, expected)
}

#[cfg(feature = "compression")]
pub(crate) fn yielding_stream(chunks: Vec<Bytes>, capacity: usize) -> (BoxByteStream, tokio::task::JoinHandle<()>) {
  let (tx, mut rx) = mpsc::channel::<Result<Bytes, ServerError>>(capacity);
  let producer = tokio::spawn(async move {
    for c in chunks {
      if tx.send(Ok(c)).await.is_err() {
        break;
      }
      tokio::task::yield_now().await;
    }
  });
  (Box::pin(stream::poll_fn(move |cx| rx.poll_recv(cx))), producer)
}

#[cfg(feature = "compression")]
pub(crate) fn comp_in_mem(enc: CompressionEncoding) -> (Context, Server) {
  in_mem(ServerConfig { request_timeout_ms: 0, compression: CompressionConfig { enabled: true, threshold: 0, encodings: vec![enc], mime_types: None }, ..ServerConfig::default() })
}

#[cfg(feature = "compression")]
pub(crate) async fn inject_compressed_bytes(enc: CompressionEncoding, input: Bytes) -> Bytes {
  let (ctx, srv) = comp_in_mem(enc);
  get_sync(&srv, &ctx, "/b", move |_, res| {
    res.set_header("content-type", "text/plain; charset=utf-8").bytes(input.clone());
    Ok(())
  });
  match srv.inject(Request::new("GET", "/b", hdrs(&[("accept-encoding", enc.as_str())]), None, BodyLimit::default())).await.body {
    FinalizedBody::Bytes(b) => cordis_http::native_to_bytes(b),
    _ => panic!("expected compressed FinalizedBody::Bytes"),
  }
}

#[cfg(feature = "compression")]
pub(crate) async fn inject_compressed_stream(enc: CompressionEncoding, input: BoxByteStream) -> cordis_server::BoxNativeByteStream {
  let (ctx, srv) = comp_in_mem(enc);
  let slot = Arc::new(Mutex::new(Some(input)));
  get_sync(&srv, &ctx, "/s", move |_, res| {
    res.set_header("content-type", "text/plain; charset=utf-8").stream(slot.lock().unwrap().take().expect("stream used once"));
    Ok(())
  });
  match srv.inject(Request::new("GET", "/s", hdrs(&[("accept-encoding", enc.as_str())]), None, BodyLimit::default())).await.body {
    FinalizedBody::NativeStream { stream, .. } => stream,
    _ => panic!("expected compressed FinalizedBody::NativeStream"),
  }
}

#[cfg(feature = "compression")]
pub(crate) async fn assert_compressed_get(server: &Server, path: &str, enc: CompressionEncoding, expected: &[u8]) -> TestResponse {
  let resp = send_ae(server, path, enc.as_str()).await;
  assert_eq!((resp.status, resp.header("content-encoding").as_deref()), (200, Some(enc.as_str())), "{path} {enc:?}");
  assert_eq!(decompress_all(enc, &resp.body), expected, "{path} {enc:?}");
  resp
}

#[cfg(feature = "compression")]
pub(crate) async fn assert_stream_roundtrip(enc: CompressionEncoding, input: BoxByteStream, expected: &[u8]) {
  assert_eq!(decompress_all(enc, &collect_stream(inject_compressed_stream(enc, input).await).await), expected, "{enc:?}");
}

pub(crate) use crate::common_temp_dir::TempDir;

#[path = "../../../../tests/common_async.rs"]
mod common_async;
pub(crate) use common_async::timed;

#[derive(Debug, Clone)]
pub(crate) struct TestRequest {
  pub method: String,
  pub url: String,
  pub headers: Vec<(String, String)>,
  pub body: Option<Vec<u8>>,
}
macro_rules! req_verbs { ($($f:ident => $m:literal),* $(,)?) => { $(pub(crate) fn $f(url: impl Into<String>) -> Self { Self::new($m, url) })* }; }
impl TestRequest {
  req_verbs!(get => "GET", head => "HEAD", post => "POST", put => "PUT", delete => "DELETE", options => "OPTIONS");

  pub(crate) fn new(m: impl Into<String>, url: impl Into<String>) -> Self {
    Self { method: m.into().to_ascii_uppercase(), url: url.into(), headers: Vec::new(), body: None }
  }

  pub(crate) fn header(mut self, k: impl AsRef<str>, v: impl Into<String>) -> Self {
    self.headers.push((k.as_ref().to_owned(), v.into()));
    self
  }

  pub(crate) fn body(mut self, b: impl Into<Vec<u8>>) -> Self {
    self.body = Some(b.into());
    self
  }
}

#[derive(Debug, Clone)]
pub(crate) struct TestResponse {
  pub status: u16,
  pub status_text: String,
  pub headers: Headers,
  pub body: Vec<u8>,
}
impl TestResponse {
  pub(crate) fn status(&self) -> u16 {
    self.status
  }

  pub(crate) fn body(&self) -> &[u8] {
    &self.body
  }

  pub(crate) fn text(&self) -> String {
    String::from_utf8_lossy(&self.body).into_owned()
  }

  pub(crate) fn headers(&self) -> &Headers {
    &self.headers
  }

  pub(crate) fn header(&self, name: &str) -> Option<String> {
    self.headers.get_joined(name).map(std::borrow::Cow::into_owned)
  }

  #[cfg(feature = "json")]
  pub(crate) fn json<T: serde::de::DeserializeOwned>(&self) -> T {
    serde_json::from_slice(&self.body).expect("valid JSON response body")
  }

  pub(crate) fn assert_headers(&self, expected: &[(&str, Option<&str>)]) {
    assert_hdrs(&self.headers, expected)
  }

  #[cfg(feature = "cors")]
  pub(crate) fn has_vary(&self, token: &str) -> bool {
    self.headers.get_all("vary").iter().any(|v| v.eq_ignore_ascii_case(token))
  }
}

pub(crate) struct FailingSerialize(pub &'static str);
impl serde::Serialize for FailingSerialize {
  fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
    Err(serde::ser::Error::custom(self.0))
  }
}

#[cfg(feature = "static-files")]
pub(crate) struct StaticApp {
  _dir: TempDir,
  pub ctx: Context,
  pub server: Server,
  _mount: cordis_fs::MountGuard,
}
#[cfg(feature = "static-files")]
impl StaticApp {
  pub(crate) async fn new(prefix: &str, files: &[(&str, &[u8])], cfg_fn: impl FnOnce(&mut StaticConfig)) -> Self {
    Self::with_opts(prefix, files, Arc::new(LocalFs::new()), ServerConfig::default(), cfg_fn).await
  }

  pub(crate) async fn no_comp(prefix: &str, files: &[(&str, &[u8])], cfg_fn: impl FnOnce(&mut StaticConfig)) -> Self {
    Self::with_opts(prefix, files, Arc::new(LocalFs::new()), no_comp_cfg(), cfg_fn).await
  }

  pub(crate) async fn with_opts(prefix: &str, files: &[(&str, &[u8])], provider: Arc<dyn FsProvider>, srv_cfg: ServerConfig, cfg_fn: impl FnOnce(&mut StaticConfig)) -> Self {
    let dir = TempDir::new(prefix);
    write_files(dir.path(), files);
    let (ctx, server, _mount) = mount_static(dir.path(), provider, srv_cfg, cfg_fn).await;
    Self { _dir: dir, ctx, server, _mount }
  }

  pub(crate) async fn dispose(self) {
    self.ctx.fiber().dispose().await.unwrap()
  }
}

#[cfg(feature = "tls")]
pub(crate) struct CertBundle {
  pub cert_pem: Vec<u8>,
  pub cert_der: Vec<u8>,
  pub key_pem: Vec<u8>,
  pub key_der: Vec<u8>,
}

#[cfg(feature = "tls")]
pub(crate) fn generate_ca(cn: &str) -> (CertBundle, Issuer<'static, KeyPair>) {
  let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
  params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
  params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
  params.distinguished_name.push(DnType::CommonName, cn);
  let key = KeyPair::generate().unwrap();
  let cert = params.self_signed(&key).unwrap();
  (CertBundle { cert_pem: cert.pem().into_bytes(), cert_der: cert.der().to_vec(), key_pem: key.serialize_pem().into_bytes(), key_der: key.serialize_der() }, Issuer::new(params, key))
}

#[cfg(feature = "tls")]
pub(crate) fn generate_leaf(sans: Vec<String>, cn: &str, eku: ExtendedKeyUsagePurpose, issuer: &Issuer<'static, KeyPair>) -> CertBundle {
  let mut params = CertificateParams::new(sans).unwrap();
  params.distinguished_name.push(DnType::CommonName, cn);
  params.extended_key_usages = vec![eku];
  let key = KeyPair::generate().unwrap();
  let cert = params.signed_by(&key, issuer).unwrap();
  CertBundle { cert_pem: cert.pem().into_bytes(), cert_der: cert.der().to_vec(), key_pem: key.serialize_pem().into_bytes(), key_der: key.serialize_der() }
}

#[cfg(feature = "tls")]
pub(crate) async fn run_tls_client<F: FnOnce(Client) -> Fut + Send + 'static, Fut: Future<Output = T>, T: Send + 'static>(
  tls_cfg: HttpTlsConfig, alpn: Vec<Vec<u8>>, name: &'static str, f: F,
) -> Result<T, String> {
  let rustls_cfg = build_rustls_client_config(&tls_cfg, alpn).map_err(|e| e.to_string())?;
  tokio::task::spawn_blocking(move || {
    ntex::rt::System::new(name, ntex::rt::DefaultRuntime).block_on(async move { f(Client::builder().tls_connector(TlsConnector::from(rustls_cfg)).build(SharedCfg::new(name))).await })
  })
  .await
  .map_err(|e| e.to_string())
}

#[cfg(feature = "tls")]
pub(crate) async fn start_h2_server(cfg_fn: impl FnOnce(&mut ServerConfig)) -> (Context, Server, Vec<u8>) {
  let CertifiedKey { cert, signing_key } = generate_simple_self_signed(vec!["localhost".into(), "127.0.0.1".into()]).unwrap();
  let cert_pem = cert.pem().into_bytes();
  let mut cfg = ServerConfig::new(0).with_tls(ServerTlsConfig::from_pem(cert_pem.clone(), signing_key.serialize_pem().into_bytes()));
  cfg_fn(&mut cfg);
  let ctx = Context::new();
  let srv = start_server(&ctx, cfg).await;
  (ctx, srv, cert_pem)
}

#[cfg(feature = "tls")]
#[derive(Debug)]
pub(crate) enum TlsProbeErr {
  ConnectIo { kind: std::io::ErrorKind, msg: String },
  SendIo { kind: std::io::ErrorKind, msg: String },
  Unexpected(String),
}

#[cfg(feature = "tls")]
pub(crate) async fn probe_tls_get(port: u16, path: &'static str, tls_cfg: HttpTlsConfig, alpn: Vec<Vec<u8>>, name: &'static str) -> Result<(u16, String), TlsProbeErr> {
  run_tls_client(tls_cfg, alpn, name, move |client| async move {
    let resp = match client.request(ntex::http::Method::GET, format!("https://localhost:{port}{path}")).send().await {
      Ok(r) => r,
      Err(err) => {
        return Err(match &*err {
          ntex::client::error::ClientError::Connect(ntex::client::error::ConnectError::Disconnected(Some(io))) => TlsProbeErr::ConnectIo { kind: io.kind(), msg: io.to_string() },
          ntex::client::error::ClientError::Send(io) => TlsProbeErr::SendIo { kind: io.kind(), msg: io.to_string() },
          other => TlsProbeErr::Unexpected(format!("{other:?}: {other}")),
        });
      }
    };
    let body = resp.body().await.map_err(|e| TlsProbeErr::Unexpected(format!("body error: {e}")))?;
    Ok((resp.status().as_u16(), String::from_utf8_lossy(&body).into_owned()))
  })
  .await
  .expect("tls client task setup")
}

#[cfg(feature = "tls")]
pub(crate) async fn run_h2_client<F: FnOnce(Client) -> Fut + Send + 'static, Fut: Future<Output = T>, T: Send + 'static>(cert_pem: Vec<u8>, f: F) -> T {
  run_tls_client(HttpTlsConfig::new().with_custom_ca_pem(cert_pem), vec![b"h2".to_vec()], "h2-test-client", f).await.unwrap()
}

#[derive(Clone, Default)]
pub(crate) struct TraceLog(Arc<Mutex<Vec<String>>>);
impl TraceLog {
  pub(crate) fn new() -> Self {
    Self::default()
  }

  pub(crate) fn push(&self, entry: impl Into<String>) {
    self.0.lock().unwrap().push(entry.into())
  }

  pub(crate) fn clear(&self) {
    self.0.lock().unwrap().clear()
  }

  pub(crate) fn snapshot(&self) -> Vec<String> {
    self.0.lock().unwrap().clone()
  }
}

pub(crate) fn assert_internal_err<T>(res: Result<T, ServerError>, needle: &str) {
  match res {
    Err(ServerError::Internal(msg)) => assert!(msg.contains(needle), "expected ServerError::Internal containing {needle:?}, got: {msg:?}"),
    Err(other) => panic!("expected Err(ServerError::Internal(_)) containing {needle:?}, got: Err({other:?})"),
    Ok(_) => panic!("expected Err(ServerError::Internal(_)) containing {needle:?}, got Ok"),
  }
}

pub(crate) fn hdrs(pairs: &[(&str, &str)]) -> Headers {
  let mut h = Headers::new();
  for &(k, v) in pairs {
    h.append(k, v);
  }
  h
}

pub(crate) fn assert_hdrs(headers: &Headers, expected: &[(&str, Option<&str>)]) {
  for &(name, val) in expected {
    assert_eq!(headers.get_joined(name).as_deref(), val, "header {name}");
  }
}

async fn body_bytes(body: FinalizedBody) -> Vec<u8> {
  match body {
    FinalizedBody::Empty | FinalizedBody::Head { .. } => Vec::new(),
    FinalizedBody::Bytes(b) => b.to_vec(),
    FinalizedBody::Stream { stream, .. } => collect_stream(stream).await,
    FinalizedBody::NativeStream { stream, .. } => collect_stream(stream).await,
  }
}

pub(crate) async fn inject_req(server: &Server, method: &str, url: &str, headers: &[(&str, &str)], body: &[u8]) -> (u16, Headers, Vec<u8>) {
  let res = server.inject(Request::new(method, url, hdrs(headers), (!body.is_empty()).then(|| body.to_vec()), BodyLimit::default())).await;
  (res.status, res.headers, body_bytes(res.body).await)
}

pub(crate) async fn inject_get(server: &Server, url: &str) -> (u16, Headers, Vec<u8>) {
  inject_req(server, "GET", url, &[], b"").await
}

pub(crate) async fn check_gets(srv: &Server, cases: &[(&str, u16, &str)]) {
  for &(path, status, body) in cases {
    let r = send_get(srv, path).await;
    assert_eq!(r.status, status, "GET {path}");
    if !body.is_empty() {
      assert_eq!(r.text(), body, "GET {path}");
    }
  }
}

pub(crate) async fn check_inject(srv: &Server, req: Request, status: u16, body: &str) {
  let r = srv.inject(req).await;
  assert_eq!(r.status, status);
  if !body.is_empty() {
    assert_eq!(r.into_text().await.unwrap(), body);
  }
}

pub(crate) async fn check_405(srv: &Server, req: TestRequest, allow: &str) {
  let r = send(srv, req).await;
  assert_eq!((r.status, r.header("allow").as_deref()), (405, Some(allow)));
}

#[cfg(feature = "compression")]
pub(crate) fn echo_stream_route(srv: &Server, ctx: &Context, path: &str) {
  srv
    .on(ctx, "POST", path, |req, res| async move {
      let mut st = req.stream().await?;
      let mut out = Vec::new();
      while let Some(c) = st.next().await {
        out.extend_from_slice(&c?);
      }
      res.bytes(out);
      Ok(())
    })
    .unwrap();
}

pub(crate) async fn collect_stream<B: AsRef<[u8]>>(mut stream: impl futures_util::Stream<Item = Result<B, ServerError>> + Unpin) -> Vec<u8> {
  let mut out = Vec::new();
  while let Some(item) = stream.next().await {
    out.extend_from_slice(item.expect("stream chunk").as_ref());
  }
  out
}

#[cfg(any(feature = "compression", feature = "ssr"))]
pub(crate) async fn assert_stream_err<B: AsRef<[u8]>>(mut stream: impl futures_util::Stream<Item = Result<B, ServerError>> + Unpin, needle: &str) {
  let mut saw_err = false;
  while let Some(item) = stream.next().await {
    if let Err(e) = item {
      assert!(e.to_string().contains(needle), "expected error containing {needle:?}, got: {e}");
      saw_err = true;
      break;
    }
  }
  assert!(saw_err && stream.next().await.is_none(), "expected immediate termination after error {needle:?}");
}

#[cfg(feature = "static-files")]
pub(crate) fn write_files(root: &Path, files: &[(&str, &[u8])]) {
  for &(rel, data) in files {
    let p = root.join(rel);
    if let Some(parent) = p.parent() {
      std::fs::create_dir_all(parent).expect("create parent dir");
    }
    std::fs::write(&p, data).expect("write fixture file");
  }
}

#[cfg(feature = "static-files")]
pub(crate) async fn mount_static(root: &Path, provider: Arc<dyn FsProvider>, srv_cfg: ServerConfig, cfg_fn: impl FnOnce(&mut StaticConfig)) -> (Context, Server, cordis_fs::MountGuard) {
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
pub(crate) async fn mount_static_no_comp(root: &Path, provider: Arc<dyn FsProvider>, cfg_fn: impl FnOnce(&mut StaticConfig)) -> (Context, Server, cordis_fs::MountGuard) {
  mount_static(root, provider, no_comp_cfg(), cfg_fn).await
}

pub(crate) fn no_comp_cfg() -> ServerConfig {
  ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }
}

pub(crate) async fn start_server(ctx: &Context, mut cfg: ServerConfig) -> Server {
  cfg.host = "127.0.0.1".into();
  cfg.port = 0;
  cfg.max_port = None;
  Server::start(ctx, cfg).await.expect("start loopback test server")
}

pub(crate) async fn start_with(cfg_fn: impl FnOnce(&mut ServerConfig)) -> (Context, Server) {
  let ctx = Context::new();
  let mut cfg = ServerConfig::default();
  cfg_fn(&mut cfg);
  let srv = start_server(&ctx, cfg).await;
  (ctx, srv)
}

pub(crate) async fn start_default() -> (Context, Server) {
  start_with(|_| {}).await
}

pub(crate) async fn start_no_comp() -> (Context, Server) {
  start_with(|c| c.compression = CompressionConfig::disabled()).await
}

pub(crate) async fn dispose(ctx: &Context) {
  ctx.fiber().dispose().await.unwrap()
}

pub(crate) fn in_mem(cfg: ServerConfig) -> (Context, Server) {
  let ctx = Context::new();
  let srv = Server::new_in_memory(&ctx, cfg).unwrap();
  (ctx, srv)
}

pub(crate) fn on_sync(server: &Server, ctx: &Context, method: &str, path: impl Into<RoutePath>, f: impl Fn(Request, Response) -> Result<(), ServerError> + Send + Sync + 'static) -> Arc<HttpRoute> {
  let f = Arc::new(f);
  server
    .on(ctx, method, path, move |req, res| {
      let f = Arc::clone(&f);
      async move { f(req, res) }
    })
    .unwrap()
}

pub(crate) fn get_sync(s: &Server, c: &Context, p: impl Into<RoutePath>, f: impl Fn(Request, Response) -> Result<(), ServerError> + Send + Sync + 'static) -> Arc<HttpRoute> {
  on_sync(s, c, "GET", p, f)
}

pub(crate) fn get_text(s: &Server, c: &Context, p: impl Into<RoutePath>, f: impl Fn(Request) -> String + Send + Sync + 'static) -> Arc<HttpRoute> {
  get_sync(s, c, p, move |req, res| {
    res.text(f(req));
    Ok(())
  })
}

pub(crate) fn post_sync(s: &Server, c: &Context, p: impl Into<RoutePath>, f: impl Fn(Request, Response) -> Result<(), ServerError> + Send + Sync + 'static) -> Arc<HttpRoute> {
  on_sync(s, c, "POST", p, f)
}

pub(crate) fn head_sync(s: &Server, c: &Context, p: impl Into<RoutePath>, f: impl Fn(Request, Response) -> Result<(), ServerError> + Send + Sync + 'static) -> Arc<HttpRoute> {
  on_sync(s, c, "HEAD", p, f)
}

pub(crate) fn all_sync(s: &Server, c: &Context, p: impl Into<RoutePath>, f: impl Fn(Request, Response) -> Result<(), ServerError> + Send + Sync + 'static) -> Arc<HttpRoute> {
  on_sync(s, c, "ALL", p, f)
}

pub(crate) fn wasm_typed(
  server: &Server, ctx: &Context, method: &str, path: &str, f: impl Fn(HttpRequestEnvelope) -> Result<HttpResponseEnvelope, ServerError> + Send + Sync + 'static,
) -> Arc<HttpRoute> {
  let f = Arc::new(f);
  server
    .register_typed_wasm_route(
      ctx,
      method,
      path,
      Arc::new(move |env| {
        let f = Arc::clone(&f);
        Box::pin(async move { f(env) })
      }),
      RouteOptions::new(),
    )
    .unwrap()
}

pub(crate) fn text_route(server: &Server, ctx: &Context, method: &str, path: &str, body: &'static str) {
  on_sync(server, ctx, method, path, move |_, res| {
    res.text(body);
    Ok(())
  });
}

pub(crate) fn ok_route(server: &Server, ctx: &Context, path: &str) {
  text_route(server, ctx, "GET", path, "ok")
}

pub(crate) fn typed_get<F: Fn(Request) -> Fut + Send + Sync + 'static, Fut: Future<Output = R> + Send + 'static, R: IntoResponse + 'static>(
  server: &Server, ctx: &Context, path: &str, f: F,
) -> Arc<HttpRoute> {
  server.get(ctx, path, typed_handler(f), RouteOptions::new()).unwrap()
}

pub(crate) fn prefix_text_fallback(server: &Server, ctx: &Context, prefix: impl Into<String>, status: u16, body: &'static str) -> Arc<FallbackHandle> {
  server.prefix_fallback(ctx, prefix.into(), Arc::new(move |_, _, _| Box::pin(async move { Ok(Some(HttpResponseData::text(status, body))) })), RouteOptions::new()).unwrap()
}

#[cfg(any(feature = "static-files", feature = "acl"))]
pub(crate) fn root_text_fallback(server: &Server, ctx: &Context, status: u16, body: &'static str) -> Arc<FallbackHandle> {
  server.fallback(ctx, Arc::new(move |_, _, _| Box::pin(async move { Ok(Some(HttpResponseData::text(status, body))) }))).unwrap()
}

pub(crate) fn trace_pre_noop(trace: &TraceLog, label: &'static str) -> impl Fn(Request, Response) -> std::future::Ready<Result<Option<HttpResponseData>, ServerError>> + Send + Sync + 'static {
  let t = trace.clone();
  move |_, _| {
    t.push(label);
    std::future::ready(Ok(None))
  }
}

pub(crate) fn trace_on_send(
  trace: &TraceLog, label: &'static str, hdr: &'static str, val: &'static str,
) -> impl Fn(Request, Response) -> std::future::Ready<Result<(), ServerError>> + Send + Sync + 'static {
  let t = trace.clone();
  move |_, res| {
    res.set_header(hdr, val);
    t.push(label);
    std::future::ready(Ok(()))
  }
}

pub(crate) fn trace_wrap_hdr(trace: &TraceLog, before: &'static str, after: &'static str, hdr: &'static str, val: &'static str) -> HttpMiddleware {
  let t = trace.clone();
  async_middleware(move |_, res, next| {
    let t = t.clone();
    async move {
      t.push(before);
      let out = next.run().await?;
      res.set_header(hdr, val);
      t.push(after);
      Ok(out)
    }
  })
}

pub(crate) fn on_cascade<
  E: EventKey<Mode = AsyncCascadeMode>,
  F: Fn(Arc<E::Payload>, AsyncNext<E::Output>) -> Fut + Send + Sync + 'static,
  Fut: Future<Output = Result<E::Output, CoreError>> + Send + 'static,
>(
  ctx: &Context, f: F,
) -> Disposable {
  ctx.on_cascade_async::<E, _>(move |p, next| Box::pin(f(p, next)), Default::default()).unwrap()
}

pub(crate) fn observe_errors(ctx: &Context) -> (Arc<Mutex<Vec<String>>>, Disposable) {
  let seen = Arc::new(Mutex::new(Vec::new()));
  let obs = Arc::clone(&seen);
  let d = on_cascade::<ServerErrorEvent, _, _>(ctx, move |p, next| {
    let obs = Arc::clone(&obs);
    async move {
      obs.lock().unwrap().push(p.error.to_string());
      next().await
    }
  });
  (seen, d)
}

pub(crate) fn on_route_check(ctx: &Context, f: impl Fn(&ServerRouteCheckPayload) -> Result<Option<bool>, CoreError> + Send + Sync + 'static) -> Disposable {
  ctx.on::<ServerRouteCheckEvent, _>(f, Default::default()).unwrap()
}

pub(crate) async fn inject_raw(server: &Server, method: &str, path: &str, headers: &[(&str, &str)]) -> HttpResponseData {
  server.inject(Request::new(method, path, hdrs(headers), None, BodyLimit::default())).await
}

pub(crate) async fn inject_get_raw(server: &Server, path: &str) -> HttpResponseData {
  inject_raw(server, "GET", path, &[]).await
}

pub(crate) async fn send_get_hdr(server: &Server, url: &str, k: &str, v: &str) -> TestResponse {
  send(server, TestRequest::get(url).header(k, v)).await
}

pub(crate) async fn send_post(server: &Server, url: &str, body: impl Into<Vec<u8>>) -> TestResponse {
  send(server, TestRequest::post(url).body(body.into())).await
}

pub(crate) async fn send_post_ct(server: &Server, url: &str, ct: &str, body: impl Into<Vec<u8>>) -> TestResponse {
  send(server, TestRequest::post(url).header("content-type", ct).body(body.into())).await
}

pub(crate) async fn send_ae(server: &Server, url: &str, ae: &str) -> TestResponse {
  send_get_hdr(server, url, "accept-encoding", ae).await
}

pub(crate) async fn connect_loopback(port: u16) -> TcpStream {
  TcpStream::connect(("127.0.0.1", port)).await.expect("connect to loopback server")
}

pub(crate) async fn open_raw(server: &Server, wire: &[u8]) -> TcpStream {
  let mut stream = connect_loopback(server.port()).await;
  stream.write_all(wire).await.expect("write raw request");
  stream.flush().await.expect("flush raw request");
  stream
}

pub(crate) async fn open_raw_get(server: &Server, path: &str) -> TcpStream {
  open_raw(server, format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", server.port()).as_bytes()).await
}

pub(crate) async fn read_stream_until_eof_paced(server: &Server, path: &str, mut on_chunk: impl FnMut(&str)) -> String {
  let mut stream = open_raw_get(server, path).await;
  let mut raw = Vec::new();
  let mut buf = [0u8; 2048];
  tokio::time::timeout(Duration::from_secs(5), async {
    while let Ok(n) = stream.read(&mut buf).await {
      if n == 0 {
        break;
      }
      raw.extend_from_slice(&buf[..n]);
      on_chunk(&String::from_utf8_lossy(&raw));
    }
  })
  .await
  .expect("stream response timed out");
  String::from_utf8_lossy(&raw).into_owned()
}

pub(crate) async fn read_keep_alive_response(stream: &mut TcpStream) -> (u16, Vec<u8>) {
  let mut raw = Vec::new();
  let mut buf = [0u8; 4096];
  let head_end = tokio::time::timeout(Duration::from_secs(3), async {
    loop {
      let n = stream.read(&mut buf).await.expect("read keep-alive head");
      assert!(n > 0, "unexpected EOF while reading keep-alive response");
      raw.extend_from_slice(&buf[..n]);
      if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
        return pos;
      }
    }
  })
  .await
  .expect("keep-alive response head timed out");
  let head = std::str::from_utf8(&raw[..head_end]).expect("UTF-8 head");
  let status: u16 = head.lines().next().unwrap().split_whitespace().nth(1).unwrap().parse().unwrap();
  let cl: usize = head.lines().skip(1).filter_map(|l| l.split_once(':')).find(|(k, _)| k.trim().eq_ignore_ascii_case("content-length")).map_or(0, |(_, v)| v.trim().parse().unwrap());
  let total = head_end + 4 + cl;
  tokio::time::timeout(Duration::from_secs(3), async {
    while raw.len() < total {
      let n = stream.read(&mut buf).await.expect("read keep-alive body");
      assert!(n > 0, "unexpected EOF while reading keep-alive body");
      raw.extend_from_slice(&buf[..n]);
    }
  })
  .await
  .expect("keep-alive response body timed out");
  (status, raw[head_end + 4..total].to_vec())
}

pub(crate) async fn send_raw(server: &Server, wire: &[u8]) -> Vec<u8> {
  let mut stream = open_raw(server, wire).await;
  let mut raw = Vec::new();
  stream.read_to_end(&mut raw).await.unwrap_or_else(|e| panic!("send_raw read failed after {} bytes: {e}", raw.len()));
  raw
}

#[cfg(feature = "compression")]
pub(crate) async fn send_raw_chunked<C: AsRef<[u8]>>(server: &Server, head: &[u8], chunks: &[C]) -> Vec<u8> {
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

pub(crate) async fn send(server: &Server, req: TestRequest) -> TestResponse {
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

pub(crate) async fn send_get(server: &Server, url: &str) -> TestResponse {
  send(server, TestRequest::get(url)).await
}

fn parse_http_response(raw: &[u8], is_head: bool) -> TestResponse {
  let head_end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or_else(|| panic!("malformed HTTP response: {:?}", String::from_utf8_lossy(raw)));
  let mut lines = std::str::from_utf8(&raw[..head_end]).expect("UTF-8 response head").split("\r\n");
  let mut sp = lines.next().expect("status line").splitn(3, ' ');
  let _ = sp.next();
  let status = sp.next().expect("status code").parse::<u16>().expect("u16 status");
  let status_text = sp.next().unwrap_or("").to_owned();
  let mut headers = Headers::new();
  let mut chunked = false;
  for (k, v) in lines.filter_map(|l| l.split_once(':')) {
    let k = k.trim();
    let v = v.trim();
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

#[cfg(not(feature = "json"))]
#[derive(Debug, PartialEq, Eq, serde::Deserialize)]
pub(crate) struct DecodedLegacyError {
  pub(crate) status: u16,
  pub(crate) message: String,
  pub(crate) code: Option<String>,
}

#[cfg(not(feature = "json"))]
#[derive(Debug, PartialEq, Eq, serde::Deserialize)]
pub(crate) struct DecodedProblemDetailsError {
  pub(crate) kind: String,
  pub(crate) title: String,
  pub(crate) status: u16,
  pub(crate) detail: String,
  pub(crate) code: Option<String>,
}

pub(crate) fn expected_error_ct(format: cordis_server::ErrorFormat) -> &'static str {
  #[cfg(feature = "json")]
  match format {
    cordis_server::ErrorFormat::Legacy => "application/json",
    cordis_server::ErrorFormat::ProblemDetails => "application/problem+json",
  }
  #[cfg(not(feature = "json"))]
  {
    let _ = format;
    cordis_server::POSTCARD_CONTENT_TYPE
  }
}

pub(crate) fn decode_error_fields(format: cordis_server::ErrorFormat, body: &[u8]) -> (u16, String, Option<String>) {
  #[cfg(feature = "json")]
  {
    let v: serde_json::Value = serde_json::from_slice(body).expect("valid JSON error body");
    let status = v["status"].as_u64().expect("status u64") as u16;
    let msg_key = match format {
      cordis_server::ErrorFormat::Legacy => "message",
      cordis_server::ErrorFormat::ProblemDetails => "detail",
    };
    let msg = v[msg_key].as_str().expect("error message/detail string").to_owned();
    let code = v.get("code").and_then(|c| c.as_str()).map(str::to_owned);
    (status, msg, code)
  }
  #[cfg(not(feature = "json"))]
  match format {
    cordis_server::ErrorFormat::Legacy => {
      let e: DecodedLegacyError = cordis_integrity::codec::decode_postcard_bounded(body).expect("valid postcard legacy error");
      (e.status, e.message, e.code)
    }
    cordis_server::ErrorFormat::ProblemDetails => {
      let e: DecodedProblemDetailsError = cordis_integrity::codec::decode_postcard_bounded(body).expect("valid postcard problem details error");
      (e.status, e.detail, e.code)
    }
  }
}
