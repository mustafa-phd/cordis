use crate::common::{TempDirGuard, TestRequest, send, start_server};

use std::sync::Arc;

use cordis_core::Context;
use cordis_server::tls::build_ntex_tls_server_config;
use cordis_server::{HttpResponseData, RouteOptions, Server, ServerConfig, ServerTlsConfig};

#[cfg(feature = "cors")]
#[tokio::test]
async fn cors_preflight_and_origin_policies() {
  use cordis_server::cors::{self, CorsConfig, OriginPolicy};

  let ctx = Context::new();
  // Wildcard + credentials must be rejected
  assert!(cors::register(&ctx, CorsConfig { origin: OriginPolicy::Any, credentials: true, ..CorsConfig::default() }).is_err());

  let server = start_server(&ctx, ServerConfig::default()).await;
  cors::register(
    &ctx,
    CorsConfig { origin: OriginPolicy::Exact("https://app.example".into()), credentials: true, exposed_headers: vec!["x-custom".into()], max_age: Some(600), ..CorsConfig::default() },
  )
  .unwrap();
  server.get(&ctx, "/api", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })), RouteOptions::new()).unwrap();

  // Preflight OPTIONS
  let pre = send(
    &server,
    TestRequest::new("OPTIONS", "/api").header("origin", "https://app.example").header("access-control-request-method", "POST").header("access-control-request-headers", "authorization"),
  )
  .await;
  assert_eq!(pre.status, 204);
  assert_eq!(pre.headers().get("access-control-allow-origin").as_deref(), Some("https://app.example"));
  assert_eq!(pre.headers().get("access-control-allow-credentials").as_deref(), Some("true"));
  assert_eq!(pre.headers().get("access-control-allow-headers").as_deref(), Some("authorization"));
  assert_eq!(pre.headers().get("access-control-max-age").as_deref(), Some("600"));

  // Disallowed origin gets no ACAO header
  let other = send(&server, TestRequest::new("GET", "/api").header("origin", "https://evil.example")).await;
  assert_eq!(other.status, 200);
  assert!(other.headers().get("access-control-allow-origin").is_none());

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "acl")]
#[tokio::test]
async fn acl_host_allow_and_deny() {
  use cordis_server::acl::{self, AclConfig, AllowedHosts};

  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;
  acl::register(&ctx, AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["*.example.com".into()])), deny_hosts: vec!["blocked.example.com".into()] }).unwrap();
  server.get(&ctx, "/secret", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })), RouteOptions::new()).unwrap();

  let ok = send(&server, TestRequest::new("GET", "/secret").header("host", "api.example.com:8080")).await;
  assert_eq!(ok.status, 200);

  let denied = send(&server, TestRequest::new("GET", "/secret").header("host", "blocked.example.com")).await;
  assert_eq!(denied.status, 404);

  let unlisted = send(&server, TestRequest::new("GET", "/secret").header("host", "other.org")).await;
  assert_eq!(unlisted.status, 404);

  // Trailing-dot and bracketed IPv6 bypass regression checks
  let ctx2 = Context::new();
  let server2 = start_server(&ctx2, ServerConfig::default()).await;
  let deny_cfg = AclConfig { allowed_hosts: None, deny_hosts: vec!["admin.internal".into(), "*.restricted.internal".into(), "::1".into()] };
  acl::register(&ctx2, deny_cfg.clone()).unwrap();
  server2.get(&ctx2, "/internal-status", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })), RouteOptions::new()).unwrap();

  for bypass in ["admin.internal", "admin.internal.", "admin.internal..", "admin.internal.:8080", "api.restricted.internal.", "[::1]", "[::1]:8080", "::1", "", ".", "[::1"] {
    assert!(!deny_cfg.allows_host(bypass), "AclConfig::allows_host({bypass:?}) must be false");
    let resp = send(&server2, TestRequest::new("GET", "/internal-status").header("host", bypass)).await;
    assert!(matches!(resp.status, 400 | 404), "host {bypass:?} must be denied, got {}", resp.status);
  }

  let ok2 = send(&server2, TestRequest::new("GET", "/internal-status").header("host", "public.example.com.")).await;
  assert_eq!(ok2.status, 200);

  // AllowedHosts matches normalized trailing-dot and bracketed IPv6 hosts
  let allow_cfg = AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["*.example.com.".into(), "[::1]".into()])), deny_hosts: vec![] };
  assert!(allow_cfg.allows_host("api.example.com."));
  assert!(allow_cfg.allows_host("api.example.com.:8443"));
  assert!(allow_cfg.allows_host("[::1]:8080"));
  assert!(!allow_cfg.allows_host("example.com."));
  assert!(!allow_cfg.allows_host(""));
  assert!(!allow_cfg.allows_host("."));

  ctx2.fiber().dispose().await.unwrap();
  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "forwarded")]
#[test]
fn forwarded_ip_range_and_trust_proxy() {
  use cordis_server::forwarded::{IpRange, TrustProxyConfig};
  use std::net::IpAddr;

  let r = IpRange::parse("10.0.0.0/8").unwrap();
  assert!(r.contains("10.1.2.3".parse::<IpAddr>().unwrap()));
  assert!(!r.contains("192.168.1.1".parse::<IpAddr>().unwrap()));
  assert!(r.contains("::ffff:10.0.0.5".parse::<IpAddr>().unwrap()));

  let cfg = TrustProxyConfig::Ranges(vec!["loopback".into(), "10.0.0.0/8".into()]);
  let resolved = cfg.resolve_client_ip("127.0.0.1".parse().unwrap(), Some("203.0.113.9, 10.0.0.2"));
  assert_eq!(resolved, "203.0.113.9".parse::<IpAddr>().unwrap());

  let untrusted = TrustProxyConfig::None.resolve_client_ip("127.0.0.1".parse().unwrap(), Some("203.0.113.9"));
  assert_eq!(untrusted, "127.0.0.1".parse::<IpAddr>().unwrap());
}

#[cfg(feature = "rate-limit")]
#[tokio::test]
async fn rate_limit_enforces_quota_and_headers() {
  use cordis_server::rate_limit::{self, RateLimitConfig};

  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;
  rate_limit::register(&ctx, RateLimitConfig { max: 2, window_ms: 60_000, ..RateLimitConfig::default() }).unwrap();
  server.get(&ctx, "/rl", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })), RouteOptions::new()).unwrap();

  let r1 = send(&server, TestRequest::new("GET", "/rl")).await;
  assert_eq!(r1.status, 200);
  assert_eq!(r1.headers().get("x-ratelimit-remaining").as_deref(), Some("1"));

  let r2 = send(&server, TestRequest::new("GET", "/rl")).await;
  assert_eq!(r2.status, 200);
  assert_eq!(r2.headers().get("x-ratelimit-remaining").as_deref(), Some("0"));

  let r3 = send(&server, TestRequest::new("GET", "/rl")).await;
  assert_eq!(r3.status, 429);
  assert!(r3.headers().has("retry-after"));

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_etag_range_precompressed_spa_and_security() {
  use cordis_server::static_files::{self, DotfilesPolicy, StaticConfig};

  let tmp = TempDirGuard::new("cordis-static-test");
  let dir = tmp.path();
  std::fs::write(dir.join("index.html"), b"<h1>home</h1>").unwrap();
  std::fs::write(dir.join("hello.txt"), b"0123456789").unwrap();
  std::fs::write(dir.join("hello.txt.gz"), b"fake-gz").unwrap();
  std::fs::write(dir.join(".env"), b"SECRET=1").unwrap();

  let ctx = Context::new();
  let fs = cordis_fs::Fs::new();
  let _mount = fs.mount("file:///", Arc::new(cordis_fs::LocalFs::new())).unwrap();
  ctx.provide(Arc::new(fs)).unwrap();
  let server = start_server(&ctx, ServerConfig::default()).await;
  static_files::register(
    &ctx,
    StaticConfig {
      root: dir.to_string_lossy().into_owned(),
      dotfiles: DotfilesPolicy::Deny,
      precompressed: true,
      spa_fallback: Some("index.html".into()),
      fallthrough: false,
      ..StaticConfig::default()
    },
  )
  .unwrap();

  // Basic serve + ETag -> 304
  let r = send(&server, TestRequest::new("GET", "/hello.txt")).await;
  assert_eq!(r.status, 200);
  assert_eq!(r.body, b"0123456789");
  let etag = r.headers().get("etag").unwrap();
  let r304 = send(&server, TestRequest::new("GET", "/hello.txt").header("if-none-match", etag)).await;
  assert_eq!(r304.status, 304);

  // Byte range 206 & invalid range 416
  let r206 = send(&server, TestRequest::new("GET", "/hello.txt").header("range", "bytes=2-5")).await;
  assert_eq!(r206.status, 206);
  assert_eq!(r206.body, b"2345");
  let r416 = send(&server, TestRequest::new("GET", "/hello.txt").header("range", "bytes=99-100")).await;
  assert_eq!(r416.status, 416);

  // Precompressed .gz
  let rgz = send(&server, TestRequest::new("GET", "/hello.txt").header("accept-encoding", "gzip")).await;
  assert_eq!(rgz.status, 200);
  assert_eq!(rgz.headers().get("content-encoding").as_deref(), Some("gzip"));
  assert_eq!(rgz.body, b"fake-gz");

  // SPA fallback
  let spa = send(&server, TestRequest::new("GET", "/app/route")).await;
  assert_eq!(spa.status, 200);
  assert_eq!(spa.body, b"<h1>home</h1>");

  // Dotfiles denied & path traversal blocked
  let dot = send(&server, TestRequest::new("GET", "/.env")).await;
  assert_eq!(dot.status, 403);
  let trav = send(&server, TestRequest::new("GET", "/../etc/passwd")).await;
  assert_eq!(trav.status, 400);

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_confinement_hardening_and_directory_redirect() {
  use cordis_fs::{Capabilities, FsError, FsProvider, FsResult, ReadOptions, ReadResult, RealpathResult, Stats, SupportedOps};
  use cordis_server::ServerIntercept;
  use cordis_server::static_files::{self, DotfilesPolicy, StaticConfig};
  use futures_util::future::BoxFuture;
  use url::Url;

  let tmp = TempDirGuard::new("cordis-static-hardening");
  let base = tmp.path();
  let root = base.join("root");
  let docs = root.join("docs");
  let outside = base.join("outside.txt");
  std::fs::create_dir_all(&docs).unwrap();
  std::fs::write(&outside, b"OUTSIDE_SECRET").unwrap();
  std::fs::write(root.join("index.html"), b"<h1>root</h1>").unwrap();
  std::fs::write(root.join(".env"), b"DOT_SECRET").unwrap();
  std::fs::write(root.join("secret.txt"), b"EXCLUDED_SECRET").unwrap();
  std::fs::write(root.join("100%25.txt"), b"LITERAL_PERCENT").unwrap();
  std::fs::write(docs.join("index.html"), b"<h1>docs</h1>").unwrap();

  #[cfg(unix)]
  {
    std::os::unix::fs::symlink(&outside, root.join("escape.txt")).unwrap();
    std::os::unix::fs::symlink(&outside, root.join("index.html.gz")).unwrap();
    std::os::unix::fs::symlink(&outside, root.join("index.html.br")).unwrap();
  }

  let ctx = Context::new();
  let fs = cordis_fs::Fs::new();
  let _mount = fs.mount("file:///", Arc::new(cordis_fs::LocalFs::new())).unwrap();
  ctx.provide(Arc::new(fs)).unwrap();
  let server = start_server(&ctx, ServerConfig { compression: cordis_server::CompressionConfig::disabled(), ..ServerConfig::default() }).await;
  static_files::register(
    &ctx,
    StaticConfig {
      root: root.to_string_lossy().into_owned(),
      dotfiles: DotfilesPolicy::Deny,
      exclude: vec!["secret.txt".into()],
      precompressed: true,
      redirect: true,
      fallthrough: false,
      ..StaticConfig::default()
    },
  )
  .unwrap();

  // Double-encoded dotfile and excluded file must NOT bypass checks
  let ddot = send(&server, TestRequest::get("/%252eenv")).await;
  assert!(matches!(ddot.status, 403 | 404));
  assert!(!ddot.text().contains("DOT_SECRET"));

  let dexc = send(&server, TestRequest::get("/%2573ecret.txt")).await;
  assert_eq!(dexc.status, 404);
  assert!(!dexc.text().contains("EXCLUDED_SECRET"));

  // Malformed percent-encoding rejected with 400
  let bad_pct = send(&server, TestRequest::get("/%ZZ")).await;
  assert_eq!(bad_pct.status, 400);

  // Literal filename containing % served accurately with single decode
  let lit = send(&server, TestRequest::get("/100%2525.txt")).await;
  assert_eq!(lit.status, 200);
  assert_eq!(lit.text(), "LITERAL_PERCENT");

  // Primary and precompressed .gz / .br symlink escapes blocked
  #[cfg(unix)]
  {
    let esc = send(&server, TestRequest::get("/escape.txt")).await;
    assert_eq!(esc.status, 403);
    assert!(!esc.text().contains("OUTSIDE_SECRET"));

    for enc in ["gzip", "br"] {
      let pre = send(&server, TestRequest::get("/index.html").header("accept-encoding", enc)).await;
      assert!(!pre.text().contains("OUTSIDE_SECRET"));
      assert_eq!(pre.status, 200);
      assert_eq!(pre.text(), "<h1>root</h1>");
    }
  }

  // Directory redirect (301 with query string & single-leading-slash sanitization)
  let r_dir = send(&server, TestRequest::get("/docs?page=2")).await;
  assert_eq!(r_dir.status, 301);
  assert_eq!(r_dir.headers().get("location").as_deref(), Some("/docs/?page=2"));

  let r_open = send(&server, TestRequest::get("//docs")).await;
  assert_eq!(r_open.status, 301);
  assert_eq!(r_open.headers().get("location").as_deref(), Some("/docs/"));

  let r_slash = send(&server, TestRequest::get("/docs/")).await;
  assert_eq!(r_slash.status, 200);
  assert_eq!(r_slash.text(), "<h1>docs</h1>");

  // redirect: false serves directory index directly with 200
  let ctx_noredir = Context::new();
  let fs2 = cordis_fs::Fs::new();
  let _m2 = fs2.mount("file:///", Arc::new(cordis_fs::LocalFs::new())).unwrap();
  ctx_noredir.provide(Arc::new(fs2)).unwrap();
  let srv_noredir = start_server(&ctx_noredir, ServerConfig::default()).await;
  let scoped_ctx = ctx_noredir.intercept::<Server>(ServerIntercept { path: Some("/assets".into()) });
  static_files::register(&scoped_ctx, StaticConfig { root: root.to_string_lossy().into_owned(), redirect: false, fallthrough: false, ..StaticConfig::default() }).unwrap();
  let r_no_redir = send(&srv_noredir, TestRequest::get("/assets/docs")).await;
  assert_eq!(r_no_redir.status, 200);
  assert_eq!(r_no_redir.text(), "<h1>docs</h1>");
  ctx_noredir.fiber().dispose().await.unwrap();

  // Fail-closed realpath: provider returning Err from realpath on files must return 403
  struct FailingFileRealpath {
    inner: cordis_fs::LocalFs,
    root_url: String,
  }
  impl FsProvider for FailingFileRealpath {
    fn capabilities(&self) -> Capabilities {
      self.inner.capabilities()
    }
    fn supported_ops(&self) -> SupportedOps {
      self.inner.supported_ops()
    }
    fn read(&self, url: Url, o: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> {
      self.inner.read(url, o)
    }
    fn stat(&self, url: Url, f: bool) -> BoxFuture<'_, FsResult<Stats>> {
      self.inner.stat(url, f)
    }
    fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<RealpathResult>> {
      let is_root = url.as_str().trim_end_matches('/') == self.root_url;
      if is_root { self.inner.realpath(url) } else { Box::pin(async move { Err(FsError::not_supported(Some(url), "no realpath")) }) }
    }
  }

  let root_url = Url::from_directory_path(&root).unwrap().as_str().trim_end_matches('/').to_owned();
  let ctx_fc = Context::new();
  let fs_fc = cordis_fs::Fs::new();
  let _m_fc = fs_fc.mount("file:///", Arc::new(FailingFileRealpath { inner: cordis_fs::LocalFs::new(), root_url })).unwrap();
  ctx_fc.provide(Arc::new(fs_fc)).unwrap();
  let srv_fc = start_server(&ctx_fc, ServerConfig::default()).await;
  static_files::register(&ctx_fc, StaticConfig { root: root.to_string_lossy().into_owned(), fallthrough: false, ..StaticConfig::default() }).unwrap();
  let fc_resp = send(&srv_fc, TestRequest::get("/index.html")).await;
  assert_eq!(fc_resp.status, 403);

  ctx_fc.fiber().dispose().await.unwrap();
  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_head_finalizes_without_opening_stream_or_triggering_fallback() {
  use cordis_fs::{Capabilities, FsProvider, FsResult, ReadOptions, ReadResult, RealpathResult, ResolveAndStatResult, Stats, SupportedOps};
  use cordis_server::static_files::{self, StaticConfig};
  use futures_util::future::BoxFuture;
  use std::sync::atomic::{AtomicUsize, Ordering};
  use url::Url;

  struct CountingReadFs {
    inner: cordis_fs::LocalFs,
    reads: Arc<AtomicUsize>,
  }
  impl FsProvider for CountingReadFs {
    fn capabilities(&self) -> Capabilities {
      self.inner.capabilities()
    }
    fn supported_ops(&self) -> SupportedOps {
      self.inner.supported_ops()
    }
    fn read(&self, url: Url, o: ReadOptions) -> BoxFuture<'_, FsResult<ReadResult>> {
      self.reads.fetch_add(1, Ordering::SeqCst);
      self.inner.read(url, o)
    }
    fn stat(&self, url: Url, f: bool) -> BoxFuture<'_, FsResult<Stats>> {
      self.inner.stat(url, f)
    }
    fn realpath(&self, url: Url) -> BoxFuture<'_, FsResult<RealpathResult>> {
      self.inner.realpath(url)
    }
    fn resolve_and_stat(&self, url: Url, f: bool) -> BoxFuture<'_, FsResult<ResolveAndStatResult>> {
      self.inner.resolve_and_stat(url, f)
    }
  }

  let tmp = TempDirGuard::new("cordis-static-head");
  let dir = tmp.path();
  std::fs::write(dir.join("hello.txt"), b"0123456789").unwrap();
  std::fs::write(dir.join("hello.txt.gz"), b"fake-gz").unwrap();

  let reads = Arc::new(AtomicUsize::new(0));
  let ctx = Context::new();
  let fs = cordis_fs::Fs::new();
  let _mount = fs.mount("file:///", Arc::new(CountingReadFs { inner: cordis_fs::LocalFs::new(), reads: Arc::clone(&reads) })).unwrap();
  ctx.provide(Arc::new(fs)).unwrap();
  let server = start_server(&ctx, ServerConfig { compression: cordis_server::CompressionConfig::disabled(), ..ServerConfig::default() }).await;
  static_files::register(&ctx, StaticConfig { root: dir.to_string_lossy().into_owned(), precompressed: true, fallthrough: true, ..StaticConfig::default() }).unwrap();
  let fb = server.fallback(&ctx, Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "FALLBACK_CANARY"))) }))).unwrap();

  // HEAD 200: accurate metadata, empty body, no stream opened, no fallback triggered
  let h200 = send(&server, TestRequest::new("HEAD", "/hello.txt")).await;
  assert_eq!(h200.status, 200);
  assert_eq!(h200.headers().get("content-length").as_deref(), Some("10"));
  assert!(h200.headers().get("etag").is_some());
  assert!(h200.headers().get("content-type").is_some_and(|ct| ct.starts_with("text/plain")));
  assert!(h200.body.is_empty());
  assert_eq!(reads.load(Ordering::SeqCst), 0);

  // HEAD 206: byte range metadata, empty body, no stream opened
  let h206 = send(&server, TestRequest::new("HEAD", "/hello.txt").header("range", "bytes=2-5")).await;
  assert_eq!(h206.status, 206);
  assert_eq!(h206.headers().get("content-range").as_deref(), Some("bytes 2-5/10"));
  assert_eq!(h206.headers().get("content-length").as_deref(), Some("4"));
  assert!(h206.body.is_empty());
  assert_eq!(reads.load(Ordering::SeqCst), 0);

  // HEAD 304: If-None-Match
  let etag = h200.headers().get("etag").unwrap();
  let h304 = send(&server, TestRequest::new("HEAD", "/hello.txt").header("if-none-match", etag)).await;
  assert_eq!(h304.status, 304);
  assert!(h304.body.is_empty());
  assert_eq!(reads.load(Ordering::SeqCst), 0);

  // HEAD precompressed negotiation
  let hgz = send(&server, TestRequest::new("HEAD", "/hello.txt").header("accept-encoding", "gzip")).await;
  assert_eq!(hgz.status, 200);
  assert_eq!(hgz.headers().get("content-encoding").as_deref(), Some("gzip"));
  assert_eq!(hgz.headers().get("content-length").as_deref(), Some("7"));
  assert!(hgz.body.is_empty());
  assert_eq!(reads.load(Ordering::SeqCst), 0);

  // HEAD 404 on missing file when no fallback catches it
  fb.dispose();
  let h404 = send(&server, TestRequest::new("HEAD", "/missing.txt")).await;
  assert_eq!(h404.status, 404);
  assert!(h404.body.is_empty());
  assert_eq!(reads.load(Ordering::SeqCst), 0);

  // Sanity check: GET does open the file stream
  let g200 = send(&server, TestRequest::get("/hello.txt")).await;
  assert_eq!(g200.status, 200);
  assert_eq!(g200.body, b"0123456789");
  assert!(reads.load(Ordering::SeqCst) > 0);

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "acl")]
#[tokio::test]
async fn acl_blocks_disallowed_hosts_on_fallbacks_and_health_routes_and_route_check_applies_to_fallbacks() {
  use cordis_server::acl::{self, AclConfig, AllowedHosts};
  use cordis_server::{RoutePatternDescriptor, ServerRouteCheckEvent};

  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;
  acl::register(&ctx, AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["app.example".into()])), deny_hosts: vec![] }).unwrap();
  server.get(&ctx, "/explicit", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "explicit-ok"))) })), RouteOptions::new()).unwrap();
  server.get(&ctx, "/healthz", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "health-ok"))) })), RouteOptions::new()).unwrap();
  server.get(&ctx, "/readyz", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "internal-db-canary"))) })), RouteOptions::new()).unwrap();
  server.prefix_fallback(&ctx, "/api", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "API_FALLBACK_CANARY"))) })), RouteOptions::new()).unwrap();
  server.fallback(&ctx, Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "FALLBACK_CANARY"))) }))).unwrap();

  // Disallowed host must receive 404 with no Allow header across explicit routes, fallbacks, and health routes
  for (method, path) in [("GET", "/explicit"), ("POST", "/explicit"), ("GET", "/unmatched"), ("GET", "/api/unmatched"), ("GET", "/healthz"), ("GET", "/readyz")] {
    let resp = send(&server, TestRequest::new(method, path).header("host", "evil.example")).await;
    assert_eq!(resp.status, 404, "{method} {path} with disallowed host must return 404");
    assert!(resp.headers().get("allow").is_none(), "{method} {path} must not leak Allow header");
    let body = resp.text();
    assert!(!body.contains("FALLBACK_CANARY"));
    assert!(!body.contains("API_FALLBACK_CANARY"));
    assert!(!body.contains("internal-db-canary"));
  }

  // Allowed host reaches explicit routes, health routes, and fallbacks normally
  assert_eq!(send(&server, TestRequest::get("/explicit").header("host", "app.example")).await.text(), "explicit-ok");
  assert_eq!(send(&server, TestRequest::get("/healthz").header("host", "app.example")).await.text(), "health-ok");
  assert_eq!(send(&server, TestRequest::get("/readyz").header("host", "app.example")).await.text(), "internal-db-canary");
  assert_eq!(send(&server, TestRequest::get("/api/unmatched").header("host", "app.example")).await.text(), "API_FALLBACK_CANARY");
  assert_eq!(send(&server, TestRequest::get("/unmatched").header("host", "app.example")).await.text(), "FALLBACK_CANARY");

  ctx.fiber().dispose().await.unwrap();

  // Custom ServerRouteCheckEvent listener skips rejected fallback candidates
  let ctx2 = Context::new();
  let server2 = start_server(&ctx2, ServerConfig::default()).await;
  ctx2
    .events()
    .on::<ServerRouteCheckEvent, _>(
      |p| {
        let RoutePatternDescriptor::Pattern { ref full_pattern, .. } = p.route.pattern;
        if p.req.header("x-skip-all").is_some() {
          return Ok(Some(true));
        }
        Ok((full_pattern == "/api" && p.req.header("x-skip-api").is_some()).then_some(true))
      },
      Default::default(),
    )
    .unwrap();
  server2.prefix_fallback(&ctx2, "/api", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "api-fb"))) })), RouteOptions::new()).unwrap();
  server2.fallback(&ctx2, Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "root-fb"))) }))).unwrap();

  let normal = send(&server2, TestRequest::get("/api/miss")).await;
  assert_eq!(normal.status, 200);
  assert_eq!(normal.text(), "api-fb");

  let skipped_api = send(&server2, TestRequest::get("/api/miss").header("x-skip-api", "1")).await;
  assert_eq!(skipped_api.status, 200);
  assert_eq!(skipped_api.text(), "root-fb");

  let skipped_all = send(&server2, TestRequest::get("/api/miss").header("x-skip-all", "1")).await;
  assert_eq!(skipped_all.status, 404);
  assert!(!skipped_all.text().contains("fb"));

  ctx2.fiber().dispose().await.unwrap();
}

#[cfg(feature = "rate-limit")]
#[tokio::test]
async fn rate_limit_store_prunes_expired_front_keys_before_eviction() {
  use cordis_server::rate_limit::{RateLimitConfig, RateLimitStore};
  use std::time::{Duration, Instant};

  // 64 max_keys across 16 shards -> capacity 4 per shard
  let t0 = Instant::now();
  let store = RateLimitStore::new(&RateLimitConfig { max: 1, window_ms: 40, max_keys: 64, ..RateLimitConfig::default() });

  // Fill every shard with keys expiring at t0 + 40ms
  for i in 0..128 {
    assert!(store.check_at(&format!("old-{i}"), t0).allowed);
  }

  // At t0 + 25ms, insert an active client that exhausts its quota (expires at t0 + 65ms)
  let t1 = t0 + Duration::from_millis(25);
  assert!(store.check_at("active-client", t1).allowed);
  assert!(!store.check_at("active-client", t1).allowed);

  // At t0 + 50ms, all old-* entries are expired while active-client is still active
  let t2 = t0 + Duration::from_millis(50);
  for i in 0..16 {
    assert!(store.check_at(&format!("new-{i}"), t2).allowed);
  }

  // Expired front entries were pruned instead of evicting active-client
  assert!(!store.check_at("active-client", t2).allowed);

  // After active-client's own window expires (t0 + 65ms), it is allowed again
  let t3 = t0 + Duration::from_millis(65);
  assert!(store.check_at("active-client", t3).allowed);
}

#[cfg(all(feature = "acl", feature = "cors", feature = "forwarded"))]
#[tokio::test]
async fn tagged_serde_roundtrips_json_and_postcard_for_acl_cors_and_trust_proxy() {
  use cordis_server::acl::{AclConfig, AllowedHosts};
  use cordis_server::cors::{self, CorsConfig, OriginPolicy};
  use cordis_server::forwarded::TrustProxyConfig;

  fn assert_roundtrip<T>(val: &T)
  where
    T: serde::Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
  {
    let json = serde_json::to_string(val).unwrap();
    let from_json: T = serde_json::from_str(&json).unwrap();
    assert_eq!(&from_json, val, "JSON round-trip mismatch for {json}");

    let bin = postcard::to_allocvec(val).unwrap();
    let from_bin: T = postcard::from_bytes(&bin).unwrap();
    assert_eq!(&from_bin, val, "postcard round-trip mismatch");
  }

  // AllowedHosts inside AclConfig: None vs Some(Any) vs Some(List)
  let acl_none = AclConfig { allowed_hosts: None, deny_hosts: vec![] };
  let acl_any = AclConfig { allowed_hosts: Some(AllowedHosts::Any), deny_hosts: vec!["bad.example".into()] };
  let acl_list = AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["app.example".into(), "*.svc.example".into()])), deny_hosts: vec![] };
  assert_roundtrip(&acl_none);
  assert_roundtrip(&acl_any);
  assert_roundtrip(&acl_list);
  assert_ne!(serde_json::to_string(&acl_none.allowed_hosts).unwrap(), serde_json::to_string(&acl_any.allowed_hosts).unwrap());

  // OriginPolicy variants
  for origin in [OriginPolicy::Any, OriginPolicy::Reflect, OriginPolicy::Exact("https://app.example".into()), OriginPolicy::List(vec!["https://a.example".into(), "https://b.example".into()])] {
    assert_roundtrip(&origin);
  }

  // TrustProxyConfig variants
  for tp in [TrustProxyConfig::None, TrustProxyConfig::All(true), TrustProxyConfig::All(false), TrustProxyConfig::Hops(2), TrustProxyConfig::Ranges(vec!["loopback".into(), "10.0.0.0/8".into()])] {
    assert_roundtrip(&tp);
  }

  // Round-tripped CorsConfig with OriginPolicy::Reflect + credentials: true registers and reflects origins
  let cors_cfg = CorsConfig { origin: OriginPolicy::Reflect, credentials: true, ..CorsConfig::default() };
  let cors_json = serde_json::to_string(&cors_cfg).unwrap();
  let cors_from_json: CorsConfig = serde_json::from_str(&cors_json).unwrap();
  assert_eq!(cors_from_json, cors_cfg);
  let cors_bin = postcard::to_allocvec(&cors_cfg).unwrap();
  let cors_from_bin: CorsConfig = postcard::from_bytes(&cors_bin).unwrap();
  assert_eq!(cors_from_bin, cors_cfg);

  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig::default()).await;
  cors::register(&ctx, cors_from_bin).unwrap();
  server.get(&ctx, "/reflect", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })), RouteOptions::new()).unwrap();

  let resp = send(&server, TestRequest::get("/reflect").header("origin", "https://browser.example")).await;
  assert_eq!(resp.status, 200);
  assert_eq!(resp.headers().get("access-control-allow-origin").as_deref(), Some("https://browser.example"));
  assert_eq!(resp.headers().get("access-control-allow-credentials").as_deref(), Some("true"));

  ctx.fiber().dispose().await.unwrap();
}

#[test]
fn tls_config_validation() {
  let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
  let cfg = ServerTlsConfig::from_pem(cert.cert.pem().into_bytes(), cert.signing_key.serialize_pem().into_bytes());
  assert!(build_ntex_tls_server_config(&cfg).is_ok());

  // require_client_cert without CA fails
  let mut bad_mtls = cfg.clone();
  bad_mtls.require_client_cert = true;
  assert!(build_ntex_tls_server_config(&bad_mtls).is_err());

  // Empty config fails
  assert!(build_ntex_tls_server_config(&ServerTlsConfig::default()).is_err());
}

#[cfg(feature = "forwarded")]
#[test]
fn trust_proxy_matcher_cidr_edge_prefixes_and_ipv4_mapped_v6() {
  use cordis_server::forwarded::{IpRange, TrustProxyConfig};
  use std::net::IpAddr;

  let ip = |s: &str| s.parse::<IpAddr>().unwrap();

  // Exact /32 and bare IPv4, plus non-zero host bits in CIDR input
  let exact_v4 = TrustProxyConfig::Ranges(vec!["198.51.100.42/32".into(), "203.0.113.7".into(), "10.9.8.7/24".into()]).compile();
  assert_eq!(exact_v4.resolve_client_ip(ip("198.51.100.42"), Some("1.2.3.4")), ip("1.2.3.4"));
  assert_eq!(exact_v4.resolve_client_ip(ip("198.51.100.43"), Some("1.2.3.4")), ip("198.51.100.43"));
  assert_eq!(exact_v4.resolve_client_ip(ip("203.0.113.7"), Some("1.2.3.4")), ip("1.2.3.4"));
  assert_eq!(exact_v4.resolve_client_ip(ip("10.9.8.250"), Some("1.2.3.4")), ip("1.2.3.4"));
  assert_eq!(exact_v4.resolve_client_ip(ip("10.9.9.1"), Some("1.2.3.4")), ip("10.9.9.1"));
  // IPv4-mapped IPv6 peer matches normalized IPv4 CIDR
  assert_eq!(exact_v4.resolve_client_ip(ip("::ffff:198.51.100.42"), Some("1.2.3.4")), ip("1.2.3.4"));

  // Exact /128 and bare IPv6, plus /64 prefix
  let exact_v6 = TrustProxyConfig::Ranges(vec!["2001:db8::1/128".into(), "2001:db8::2".into(), "2001:db8:abcd::ffff/48".into()]).compile();
  assert_eq!(exact_v6.resolve_client_ip(ip("2001:db8::1"), Some("198.51.100.9")), ip("198.51.100.9"));
  assert_eq!(exact_v6.resolve_client_ip(ip("2001:db8::3"), Some("198.51.100.9")), ip("2001:db8::3"));
  assert_eq!(exact_v6.resolve_client_ip(ip("2001:db8::2"), Some("198.51.100.9")), ip("198.51.100.9"));
  assert_eq!(exact_v6.resolve_client_ip(ip("2001:db8:abcd:9999::1"), Some("198.51.100.9")), ip("198.51.100.9"));
  assert_eq!(exact_v6.resolve_client_ip(ip("2001:db8:abce::1"), Some("198.51.100.9")), ip("2001:db8:abce::1"));

  // Edge /0 prefix: 0.0.0.0/0 trusts all IPv4 (including IPv4-mapped IPv6) but NOT native IPv6
  let all_v4 = TrustProxyConfig::Ranges(vec!["0.0.0.0/0".into()]).compile();
  assert_eq!(all_v4.resolve_client_ip(ip("198.51.100.1"), Some("2001:db8::99, 10.0.0.1")), ip("2001:db8::99"));
  assert_eq!(all_v4.resolve_client_ip(ip("::ffff:198.51.100.1"), Some("2001:db8::99")), ip("2001:db8::99"));
  assert_eq!(all_v4.resolve_client_ip(ip("2001:db8::1"), Some("198.51.100.9")), ip("2001:db8::1"));

  // Edge /0 prefix: ::/0 trusts all native IPv6 but NOT IPv4 or IPv4-mapped IPv6
  let all_v6 = TrustProxyConfig::Ranges(vec!["::/0".into()]).compile();
  assert_eq!(all_v6.resolve_client_ip(ip("2001:db8::1"), Some("198.51.100.9, 2001:db8::2")), ip("198.51.100.9"));
  assert_eq!(all_v6.resolve_client_ip(ip("198.51.100.1"), Some("1.2.3.4")), ip("198.51.100.1"));
  assert_eq!(all_v6.resolve_client_ip(ip("::ffff:198.51.100.1"), Some("1.2.3.4")), ip("198.51.100.1"));

  // IPv4-mapped IPv6 CIDR /104 maps to IPv4 /8
  let mapped_104 = IpRange::parse("::ffff:10.0.0.0/104").expect("valid /104 mapped CIDR");
  assert_eq!(mapped_104, IpRange::parse("10.0.0.0/8").unwrap());
  assert!(mapped_104.contains(ip("10.1.2.3")));
  assert!(mapped_104.contains(ip("::ffff:10.1.2.3")));
  assert!(!mapped_104.contains(ip("11.0.0.1")));
  assert!(!mapped_104.contains(ip("2001:db8::1")));
  let mapped_104_matcher = TrustProxyConfig::Ranges(vec!["::ffff:10.0.0.0/104".into()]).compile();
  assert_eq!(mapped_104_matcher.resolve_client_ip(ip("10.1.2.3"), Some("1.2.3.4")), ip("1.2.3.4"));
  assert_eq!(mapped_104_matcher.resolve_client_ip(ip("::ffff:10.1.2.3"), Some("1.2.3.4")), ip("1.2.3.4"));
  assert_eq!(mapped_104_matcher.resolve_client_ip(ip("11.0.0.1"), Some("1.2.3.4")), ip("11.0.0.1"));
  assert_eq!(mapped_104_matcher.resolve_client_ip(ip("2001:db8::1"), Some("1.2.3.4")), ip("2001:db8::1"));

  // IPv4-mapped IPv6 /128 and bare IPv4-mapped address map to IPv4 /32
  let mapped_128 = IpRange::parse("::ffff:127.0.0.1/128").expect("valid /128 mapped CIDR");
  let mapped_bare = IpRange::parse("::ffff:127.0.0.1").expect("valid bare mapped IP");
  assert_eq!(mapped_128, IpRange::parse("127.0.0.1/32").unwrap());
  assert_eq!(mapped_bare, mapped_128);
  for range_str in ["::ffff:127.0.0.1/128", "::ffff:127.0.0.1"] {
    let matcher = TrustProxyConfig::Ranges(vec![range_str.into()]).compile();
    assert_eq!(matcher.resolve_client_ip(ip("127.0.0.1"), Some("1.2.3.4")), ip("1.2.3.4"));
    assert_eq!(matcher.resolve_client_ip(ip("::ffff:127.0.0.1"), Some("1.2.3.4")), ip("1.2.3.4"));
    assert_eq!(matcher.resolve_client_ip(ip("127.0.0.2"), Some("1.2.3.4")), ip("127.0.0.2"));
  }

  // IPv4-mapped IPv6 /96 maps to IPv4 0.0.0.0/0 (all IPv4 and IPv4-mapped, not native IPv6)
  let mapped_96 = IpRange::parse("::ffff:0.0.0.0/96").expect("valid /96 mapped CIDR");
  assert_eq!(mapped_96, IpRange::parse("0.0.0.0/0").unwrap());
  assert!(mapped_96.contains(ip("198.51.100.1")));
  assert!(mapped_96.contains(ip("::ffff:198.51.100.1")));
  assert!(!mapped_96.contains(ip("2001:db8::1")));
  let mapped_96_matcher = TrustProxyConfig::Ranges(vec!["::ffff:0.0.0.0/96".into()]).compile();
  assert_eq!(mapped_96_matcher.resolve_client_ip(ip("198.51.100.1"), Some("2001:db8::99")), ip("2001:db8::99"));
  assert_eq!(mapped_96_matcher.resolve_client_ip(ip("::ffff:198.51.100.1"), Some("2001:db8::99")), ip("2001:db8::99"));
  assert_eq!(mapped_96_matcher.resolve_client_ip(ip("2001:db8::1"), Some("198.51.100.9")), ip("2001:db8::1"));

  // IPv4-mapped IPv6 prefix < /96 masks to non-mapped IPv6 (::/8) and never trusts IPv4
  let mapped_8 = IpRange::parse("::ffff:10.0.0.0/8").expect("valid /8 mapped CIDR");
  assert_eq!(mapped_8, IpRange::parse("::/8").unwrap());
  assert!(!mapped_8.contains(ip("10.0.0.1")));
  assert!(!mapped_8.contains(ip("1.2.3.4")));
  assert!(!mapped_8.contains(ip("::ffff:10.0.0.1")));
  assert!(mapped_8.contains(ip("::1")));
  assert!(mapped_8.contains(ip("00ff::1")));
  assert!(!mapped_8.contains(ip("0100::1")));
  let mapped_8_matcher = TrustProxyConfig::Ranges(vec!["::ffff:10.0.0.0/8".into()]).compile();
  assert_eq!(mapped_8_matcher.resolve_client_ip(ip("10.0.0.1"), Some("198.51.100.9")), ip("10.0.0.1"));
  assert_eq!(mapped_8_matcher.resolve_client_ip(ip("1.2.3.4"), Some("198.51.100.9")), ip("1.2.3.4"));
  assert_eq!(mapped_8_matcher.resolve_client_ip(ip("::ffff:10.0.0.1"), Some("198.51.100.9")), ip("10.0.0.1"));
  assert_eq!(mapped_8_matcher.resolve_client_ip(ip("::1"), Some("198.51.100.9")), ip("198.51.100.9"));
  assert_eq!(mapped_8_matcher.resolve_client_ip(ip("00ff::1"), Some("198.51.100.9")), ip("198.51.100.9"));
  assert_eq!(mapped_8_matcher.resolve_client_ip(ip("0100::1"), Some("198.51.100.9")), ip("0100::1"));

  // Invalid entries are silently ignored and empty range trusts nothing
  assert_eq!(IpRange::parse("::ffff:10.0.0.0/129"), None);
  let invalid = TrustProxyConfig::Ranges(vec!["not-an-ip".into(), "10.0.0.0/33".into(), "::1/129".into(), "::ffff:10.0.0.0/129".into()]).compile();
  assert_eq!(invalid.resolve_client_ip(ip("10.0.0.1"), Some("1.2.3.4")), ip("10.0.0.1"));
}

#[cfg(feature = "forwarded")]
#[test]
fn trust_proxy_matcher_presets_loopback_linklocal_and_uniquelocal() {
  use cordis_server::forwarded::TrustProxyConfig;
  use std::net::IpAddr;

  let ip = |s: &str| s.parse::<IpAddr>().unwrap();

  let loopback = TrustProxyConfig::Ranges(vec!["LoopBack".into()]).compile();
  assert_eq!(loopback.resolve_client_ip(ip("127.0.0.1"), Some("198.51.100.5")), ip("198.51.100.5"));
  assert_eq!(loopback.resolve_client_ip(ip("127.255.255.254"), Some("198.51.100.5")), ip("198.51.100.5"));
  assert_eq!(loopback.resolve_client_ip(ip("::1"), Some("198.51.100.5")), ip("198.51.100.5"));
  assert_eq!(loopback.resolve_client_ip(ip("128.0.0.1"), Some("198.51.100.5")), ip("128.0.0.1"));
  assert_eq!(loopback.resolve_client_ip(ip("::2"), Some("198.51.100.5")), ip("::2"));

  let linklocal = TrustProxyConfig::Ranges(vec!["LINKLOCAL".into()]).compile();
  assert_eq!(linklocal.resolve_client_ip(ip("169.254.0.1"), Some("198.51.100.6")), ip("198.51.100.6"));
  assert_eq!(linklocal.resolve_client_ip(ip("169.254.255.254"), Some("198.51.100.6")), ip("198.51.100.6"));
  assert_eq!(linklocal.resolve_client_ip(ip("169.255.0.1"), Some("198.51.100.6")), ip("169.255.0.1"));
  assert_eq!(linklocal.resolve_client_ip(ip("fe80::1"), Some("198.51.100.6")), ip("198.51.100.6"));
  assert_eq!(linklocal.resolve_client_ip(ip("febf:ffff::1"), Some("198.51.100.6")), ip("198.51.100.6"));
  assert_eq!(linklocal.resolve_client_ip(ip("fec0::1"), Some("198.51.100.6")), ip("fec0::1"));

  let uniquelocal = TrustProxyConfig::Ranges(vec!["UniqueLocal".into()]).compile();
  assert_eq!(uniquelocal.resolve_client_ip(ip("10.0.0.1"), Some("198.51.100.7")), ip("198.51.100.7"));
  assert_eq!(uniquelocal.resolve_client_ip(ip("172.16.0.1"), Some("198.51.100.7")), ip("198.51.100.7"));
  assert_eq!(uniquelocal.resolve_client_ip(ip("172.31.255.254"), Some("198.51.100.7")), ip("198.51.100.7"));
  assert_eq!(uniquelocal.resolve_client_ip(ip("172.32.0.1"), Some("198.51.100.7")), ip("172.32.0.1"));
  assert_eq!(uniquelocal.resolve_client_ip(ip("192.168.1.1"), Some("198.51.100.7")), ip("198.51.100.7"));
  assert_eq!(uniquelocal.resolve_client_ip(ip("192.169.1.1"), Some("198.51.100.7")), ip("192.169.1.1"));
  assert_eq!(uniquelocal.resolve_client_ip(ip("fc00::1"), Some("198.51.100.7")), ip("198.51.100.7"));
  assert_eq!(uniquelocal.resolve_client_ip(ip("fdff::1"), Some("198.51.100.7")), ip("198.51.100.7"));
  assert_eq!(uniquelocal.resolve_client_ip(ip("fe00::1"), Some("198.51.100.7")), ip("fe00::1"));
}

#[cfg(feature = "forwarded")]
#[test]
fn trust_proxy_matcher_large_rule_set_o1_lookup() {
  use cordis_server::forwarded::TrustProxyConfig;
  use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

  let mut rules = Vec::with_capacity(6_000);
  // 4,096 distinct /24 IPv4 subnets: 100.{0..15}.{0..255}.0/24
  for b in 0..16u8 {
    for c in 0..=255u8 {
      rules.push(format!("100.{b}.{c}.0/24"));
    }
  }
  // 1,000 exact /32 IPv4 entries in 198.18.{0..3}.{0..249}
  for i in 0..1_000u32 {
    let c = (i / 250) as u8;
    let d = (i % 250) as u8;
    rules.push(format!("198.18.{c}.{d}/32"));
  }
  // 1,000 /48 IPv6 subnets: 2001:db8:{0..999}::/48
  for i in 0..1_000u16 {
    rules.push(format!("2001:db8:{i:x}::/48"));
  }

  let matcher = TrustProxyConfig::Ranges(rules).compile();
  let client_ip: IpAddr = "203.0.113.200".parse().unwrap();

  // Verify hits and misses across the full rule set
  for b in [0u8, 7, 15] {
    for c in [0u8, 128, 255] {
      let peer = IpAddr::V4(Ipv4Addr::new(100, b, c, 42));
      assert_eq!(matcher.resolve_client_ip(peer, Some("203.0.113.200")), client_ip);
    }
  }
  let miss_v4 = IpAddr::V4(Ipv4Addr::new(100, 16, 0, 1));
  assert_eq!(matcher.resolve_client_ip(miss_v4, Some("203.0.113.200")), miss_v4);

  let exact_hit = IpAddr::V4(Ipv4Addr::new(198, 18, 3, 249));
  let exact_miss = IpAddr::V4(Ipv4Addr::new(198, 18, 3, 250));
  assert_eq!(matcher.resolve_client_ip(exact_hit, Some("203.0.113.200")), client_ip);
  assert_eq!(matcher.resolve_client_ip(exact_miss, Some("203.0.113.200")), exact_miss);

  let v6_hit = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 999, 0x1234, 0, 0, 0, 1));
  let v6_miss = IpAddr::V6(Ipv6Addr::new(0x2001, 0x0db8, 1000, 0, 0, 0, 0, 1));
  assert_eq!(matcher.resolve_client_ip(v6_hit, Some("203.0.113.200")), client_ip);
  assert_eq!(matcher.resolve_client_ip(v6_miss, Some("203.0.113.200")), v6_miss);

  // Multi-hop chain traversing both IPv6 and IPv4 trusted proxies
  assert_eq!(matcher.resolve_client_ip(v6_hit, Some("203.0.113.200, 198.18.0.1, 100.15.255.9")), client_ip);
}

#[cfg(all(feature = "static-files", unix))]
#[tokio::test]
async fn static_files_symlink_dotfile_bypass_blocked_across_policies() {
  use cordis_server::static_files::{self, DotfilesPolicy, StaticConfig};

  let tmp = TempDirGuard::new("cordis-static-symlink-dotfiles");
  let root = tmp.path().join("root");
  let secret_dir = root.join(".secret");
  let sub_dir = root.join("sub");
  std::fs::create_dir_all(&secret_dir).unwrap();
  std::fs::create_dir_all(&sub_dir).unwrap();

  std::fs::write(root.join(".env"), b"ENV_SECRET").unwrap();
  std::fs::write(secret_dir.join("token"), b"TOKEN_SECRET").unwrap();
  std::fs::write(secret_dir.join("index.html"), b"SECRET_INDEX").unwrap();
  std::fs::write(root.join("hello.txt"), b"PLAIN_HELLO").unwrap();
  std::fs::write(root.join(".hidden.gz"), b"HIDDEN_GZ_SECRET").unwrap();

  // In-root symlinks targeting dotfiles and dot-directories:
  // 1. Direct file symlink -> .env
  std::os::unix::fs::symlink(root.join(".env"), root.join("leak-env.txt")).unwrap();
  // 2. Direct file symlink -> .secret/token
  std::os::unix::fs::symlink(secret_dir.join("token"), root.join("leak-token.txt")).unwrap();
  // 3. Directory symlink -> .secret
  std::os::unix::fs::symlink(&secret_dir, root.join("public-secret")).unwrap();
  // 4. Index file symlink -> ../.env
  std::os::unix::fs::symlink(root.join(".env"), sub_dir.join("index.html")).unwrap();
  // 5. Precompressed variant symlink -> .hidden.gz
  std::os::unix::fs::symlink(root.join(".hidden.gz"), root.join("hello.txt.gz")).unwrap();

  async fn run_policy(root: &std::path::Path, policy: DotfilesPolicy, fallthrough: bool) -> (Context, Server, cordis_fs::MountGuard) {
    let ctx = Context::new();
    let fs = cordis_fs::Fs::new();
    let mount = fs.mount("file:///", Arc::new(cordis_fs::LocalFs::new())).unwrap();
    ctx.provide(Arc::new(fs)).unwrap();
    let server = start_server(&ctx, ServerConfig { compression: cordis_server::CompressionConfig::disabled(), ..ServerConfig::default() }).await;
    static_files::register(&ctx, StaticConfig { root: root.to_string_lossy().into_owned(), dotfiles: policy, precompressed: true, redirect: true, fallthrough, ..StaticConfig::default() }).unwrap();
    if fallthrough {
      server
        .all_async(&ctx, "/*path", |_req, res| async move {
          res.status(200).text("fell-through");
          Ok(())
        })
        .unwrap();
    }
    (ctx, server, mount)
  }

  // 1. DotfilesPolicy::Deny -> 403 for all symlink-to-dotfile paths (never leaks content or 301 redirect)
  {
    let (ctx, server, _mount) = run_policy(&root, DotfilesPolicy::Deny, false).await;
    for path in ["/leak-env.txt", "/leak-token.txt", "/public-secret", "/public-secret/", "/public-secret/token", "/sub/"] {
      let r = send(&server, TestRequest::get(path)).await;
      assert_eq!(r.status, 403, "Deny must return 403 for {path}, got {}", r.status);
      let body = r.text();
      assert!(!body.contains("SECRET"), "Deny leaked secret for {path}: {body}");
    }
    let pre = send(&server, TestRequest::get("/hello.txt").header("accept-encoding", "gzip")).await;
    assert_eq!(pre.status, 403, "Deny must return 403 for precompressed symlink to dotfile");
    assert!(!pre.text().contains("SECRET"));
    ctx.fiber().dispose().await.unwrap();
  }

  // 2. DotfilesPolicy::Ignore (fallthrough=false -> 404; precompressed symlink skipped -> serves plain hello.txt)
  {
    let (ctx, server, _mount) = run_policy(&root, DotfilesPolicy::Ignore, false).await;
    for path in ["/leak-env.txt", "/leak-token.txt", "/public-secret", "/public-secret/", "/public-secret/token", "/sub/"] {
      let r = send(&server, TestRequest::get(path)).await;
      assert_eq!(r.status, 404, "Ignore (fallthrough=false) must return 404 for {path}, got {}", r.status);
      assert!(!r.text().contains("SECRET"));
    }
    let pre = send(&server, TestRequest::get("/hello.txt").header("accept-encoding", "gzip")).await;
    assert_eq!(pre.status, 200);
    assert!(pre.headers().get("content-encoding").is_none());
    assert_eq!(pre.body, b"PLAIN_HELLO");
    ctx.fiber().dispose().await.unwrap();
  }

  // 3. DotfilesPolicy::Ignore (fallthrough=true -> falls through to downstream route)
  {
    let (ctx, server, _mount) = run_policy(&root, DotfilesPolicy::Ignore, true).await;
    for path in ["/leak-env.txt", "/leak-token.txt", "/public-secret/token", "/sub/"] {
      let r = send(&server, TestRequest::get(path)).await;
      assert_eq!(r.status, 200);
      assert_eq!(r.text(), "fell-through");
    }
    ctx.fiber().dispose().await.unwrap();
  }

  // 4. DotfilesPolicy::Allow -> serves all dotfile targets normally
  {
    let (ctx, server, _mount) = run_policy(&root, DotfilesPolicy::Allow, false).await;
    let r_env = send(&server, TestRequest::get("/leak-env.txt")).await;
    assert_eq!(r_env.status, 200);
    assert_eq!(r_env.body, b"ENV_SECRET");

    let r_tok = send(&server, TestRequest::get("/leak-token.txt")).await;
    assert_eq!(r_tok.status, 200);
    assert_eq!(r_tok.body, b"TOKEN_SECRET");

    let r_dir = send(&server, TestRequest::get("/public-secret/")).await;
    assert_eq!(r_dir.status, 200);
    assert_eq!(r_dir.body, b"SECRET_INDEX");

    let r_sub = send(&server, TestRequest::get("/sub/")).await;
    assert_eq!(r_sub.status, 200);
    assert_eq!(r_sub.body, b"ENV_SECRET");

    let r_pre = send(&server, TestRequest::get("/hello.txt").header("accept-encoding", "gzip")).await;
    assert_eq!(r_pre.status, 200);
    assert_eq!(r_pre.headers().get("content-encoding").as_deref(), Some("gzip"));
    assert_eq!(r_pre.body, b"HIDDEN_GZ_SECRET");
    ctx.fiber().dispose().await.unwrap();
  }
}
