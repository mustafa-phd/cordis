#![forbid(unsafe_code)]

use std::sync::Arc;

use cordis_core::Context;
use cordis_server::tls::build_ntex_tls_server_config;
use cordis_server::{
    HttpResponseData, InjectRequest, RouteOptions, Server, ServerConfig, ServerTlsConfig,
};

#[cfg(feature = "cors")]
#[tokio::test]
async fn cors_preflight_and_origin_policies() {
    use cordis_server::cors::{self, CorsConfig, OriginPolicy};

    let ctx = Context::new();
    // Wildcard + credentials must be rejected
    assert!(
        cors::register(
            &ctx,
            CorsConfig {
                origin: OriginPolicy::Any,
                credentials: true,
                ..CorsConfig::default()
            }
        )
        .is_err()
    );

    let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
    cors::register(
        &ctx,
        CorsConfig {
            origin: OriginPolicy::Exact("https://app.example".into()),
            credentials: true,
            exposed_headers: vec!["x-custom".into()],
            max_age: Some(600),
            ..CorsConfig::default()
        },
    )
    .unwrap();
    server
        .get(
            &ctx,
            "/api",
            Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })),
            RouteOptions::new(),
        )
        .unwrap();

    // Preflight OPTIONS
    let pre = server
        .inject(
            InjectRequest::new("OPTIONS", "/api")
                .header("origin", "https://app.example")
                .header("access-control-request-method", "POST")
                .header("access-control-request-headers", "authorization"),
        )
        .await;
    assert_eq!(pre.status, 204);
    assert_eq!(
        pre.headers().get("access-control-allow-origin").as_deref(),
        Some("https://app.example")
    );
    assert_eq!(
        pre.headers()
            .get("access-control-allow-credentials")
            .as_deref(),
        Some("true")
    );
    assert_eq!(
        pre.headers().get("access-control-allow-headers").as_deref(),
        Some("authorization")
    );
    assert_eq!(
        pre.headers().get("access-control-max-age").as_deref(),
        Some("600")
    );

    // Disallowed origin gets no ACAO header
    let other = server
        .inject(InjectRequest::new("GET", "/api").header("origin", "https://evil.example"))
        .await;
    assert_eq!(other.status, 200);
    assert!(other.headers().get("access-control-allow-origin").is_none());

    ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "acl")]
#[tokio::test]
async fn acl_host_allow_and_deny() {
    use cordis_server::acl::{self, AclConfig, AllowedHosts};

    let ctx = Context::new();
    let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
    acl::register(
        &ctx,
        AclConfig {
            allowed_hosts: Some(AllowedHosts::List(vec!["*.example.com".into()])),
            deny_hosts: vec!["blocked.example.com".into()],
        },
    )
    .unwrap();
    server
        .get(
            &ctx,
            "/secret",
            Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })),
            RouteOptions::new(),
        )
        .unwrap();

    let ok = server
        .inject(InjectRequest::new("GET", "/secret").header("host", "api.example.com:8080"))
        .await;
    assert_eq!(ok.status, 200);

    let denied = server
        .inject(InjectRequest::new("GET", "/secret").header("host", "blocked.example.com"))
        .await;
    assert_eq!(denied.status, 404);

    let unlisted = server
        .inject(InjectRequest::new("GET", "/secret").header("host", "other.org"))
        .await;
    assert_eq!(unlisted.status, 404);

    // Trailing-dot and bracketed IPv6 bypass regression checks
    let ctx2 = Context::new();
    let server2 = Server::new_in_memory(&ctx2, ServerConfig::default()).unwrap();
    acl::register(
        &ctx2,
        AclConfig {
            allowed_hosts: None,
            deny_hosts: vec![
                "admin.internal".into(),
                "*.restricted.internal".into(),
                "::1".into(),
            ],
        },
    )
    .unwrap();
    server2
        .get(
            &ctx2,
            "/internal-status",
            Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })),
            RouteOptions::new(),
        )
        .unwrap();

    for bypass in [
        "admin.internal",
        "admin.internal.",
        "admin.internal..",
        "admin.internal.:8080",
        "api.restricted.internal.",
        "[::1]",
        "[::1]:8080",
        "::1",
        "",
        ".",
        "[::1",
    ] {
        let resp = server2
            .inject(InjectRequest::new("GET", "/internal-status").header("host", bypass))
            .await;
        assert_eq!(resp.status, 404, "host {bypass:?} must be denied");
    }

    let ok2 = server2
        .inject(InjectRequest::new("GET", "/internal-status").header("host", "public.example.com."))
        .await;
    assert_eq!(ok2.status, 200);

    // AllowedHosts matches normalized trailing-dot and bracketed IPv6 hosts
    let allow_cfg = AclConfig {
        allowed_hosts: Some(AllowedHosts::List(vec![
            "*.example.com.".into(),
            "[::1]".into(),
        ])),
        deny_hosts: vec![],
    };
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
    let resolved =
        cfg.resolve_client_ip("127.0.0.1".parse().unwrap(), Some("203.0.113.9, 10.0.0.2"));
    assert_eq!(resolved, "203.0.113.9".parse::<IpAddr>().unwrap());

    let untrusted =
        TrustProxyConfig::None.resolve_client_ip("127.0.0.1".parse().unwrap(), Some("203.0.113.9"));
    assert_eq!(untrusted, "127.0.0.1".parse::<IpAddr>().unwrap());
}

#[cfg(feature = "rate-limit")]
#[tokio::test]
async fn rate_limit_enforces_quota_and_headers() {
    use cordis_server::rate_limit::{self, RateLimitConfig};

    let ctx = Context::new();
    let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
    rate_limit::register(
        &ctx,
        RateLimitConfig {
            max: 2,
            window_ms: 60_000,
            ..RateLimitConfig::default()
        },
    )
    .unwrap();
    server
        .get(
            &ctx,
            "/rl",
            Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ok"))) })),
            RouteOptions::new(),
        )
        .unwrap();

    let r1 = server.inject(InjectRequest::new("GET", "/rl")).await;
    assert_eq!(r1.status, 200);
    assert_eq!(
        r1.headers().get("x-ratelimit-remaining").as_deref(),
        Some("1")
    );

    let r2 = server.inject(InjectRequest::new("GET", "/rl")).await;
    assert_eq!(r2.status, 200);
    assert_eq!(
        r2.headers().get("x-ratelimit-remaining").as_deref(),
        Some("0")
    );

    let r3 = server.inject(InjectRequest::new("GET", "/rl")).await;
    assert_eq!(r3.status, 429);
    assert!(r3.headers().has("retry-after"));

    ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_etag_range_precompressed_spa_and_security() {
    use cordis_server::static_files::{self, DotfilesPolicy, StaticConfig};

    let dir = std::env::temp_dir().join(format!(
        "cordis-static-test-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("index.html"), b"<h1>home</h1>").unwrap();
    std::fs::write(dir.join("hello.txt"), b"0123456789").unwrap();
    std::fs::write(dir.join("hello.txt.gz"), b"fake-gz").unwrap();
    std::fs::write(dir.join(".env"), b"SECRET=1").unwrap();

    let ctx = Context::new();
    let fs = cordis_fs::Fs::new();
    let _mount = fs
        .mount("file:///", Arc::new(cordis_fs::LocalFs::new()))
        .unwrap();
    ctx.provide(Arc::new(fs)).unwrap();
    let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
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
    let r = server.inject(InjectRequest::new("GET", "/hello.txt")).await;
    assert_eq!(r.status, 200);
    assert_eq!(r.body, b"0123456789");
    let etag = r.headers().get("etag").unwrap();
    let r304 = server
        .inject(InjectRequest::new("GET", "/hello.txt").header("if-none-match", etag))
        .await;
    assert_eq!(r304.status, 304);

    // Byte range 206 & invalid range 416
    let r206 = server
        .inject(InjectRequest::new("GET", "/hello.txt").header("range", "bytes=2-5"))
        .await;
    assert_eq!(r206.status, 206);
    assert_eq!(r206.body, b"2345");
    let r416 = server
        .inject(InjectRequest::new("GET", "/hello.txt").header("range", "bytes=99-100"))
        .await;
    assert_eq!(r416.status, 416);

    // Precompressed .gz
    let rgz = server
        .inject(InjectRequest::new("GET", "/hello.txt").header("accept-encoding", "gzip"))
        .await;
    assert_eq!(rgz.status, 200);
    assert_eq!(
        rgz.headers().get("content-encoding").as_deref(),
        Some("gzip")
    );
    assert_eq!(rgz.body, b"fake-gz");

    // SPA fallback
    let spa = server.inject(InjectRequest::new("GET", "/app/route")).await;
    assert_eq!(spa.status, 200);
    assert_eq!(spa.body, b"<h1>home</h1>");

    // Dotfiles denied & path traversal blocked
    let dot = server.inject(InjectRequest::new("GET", "/.env")).await;
    assert_eq!(dot.status, 403);
    let trav = server
        .inject(InjectRequest::new("GET", "/../etc/passwd"))
        .await;
    assert_eq!(trav.status, 400);

    ctx.fiber().dispose().await.unwrap();
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_confinement_hardening_and_directory_redirect() {
    use cordis_fs::{
        Capabilities, FsError, FsProvider, FsResult, ReadOptions, ReadResult, RealpathResult,
        Stats, SupportedOps,
    };
    use cordis_server::ServerIntercept;
    use cordis_server::static_files::{self, DotfilesPolicy, StaticConfig};
    use futures_util::future::BoxFuture;
    use url::Url;

    let base = std::env::temp_dir().join(format!(
        "cordis-static-hardening-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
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
    let _mount = fs
        .mount("file:///", Arc::new(cordis_fs::LocalFs::new()))
        .unwrap();
    ctx.provide(Arc::new(fs)).unwrap();
    let server = Server::new_in_memory(
        &ctx,
        ServerConfig {
            compression: cordis_server::CompressionConfig::disabled(),
            ..ServerConfig::default()
        },
    )
    .unwrap();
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
    let ddot = server.inject(InjectRequest::get("/%252eenv")).await;
    assert!(matches!(ddot.status, 403 | 404));
    assert!(!ddot.text().contains("DOT_SECRET"));

    let dexc = server.inject(InjectRequest::get("/%2573ecret.txt")).await;
    assert_eq!(dexc.status, 404);
    assert!(!dexc.text().contains("EXCLUDED_SECRET"));

    // Malformed percent-encoding rejected with 400
    let bad_pct = server.inject(InjectRequest::get("/%ZZ")).await;
    assert_eq!(bad_pct.status, 400);

    // Literal filename containing % served accurately with single decode
    let lit = server.inject(InjectRequest::get("/100%2525.txt")).await;
    assert_eq!(lit.status, 200);
    assert_eq!(lit.text(), "LITERAL_PERCENT");

    // Primary and precompressed .gz / .br symlink escapes blocked
    #[cfg(unix)]
    {
        let esc = server.inject(InjectRequest::get("/escape.txt")).await;
        assert_eq!(esc.status, 403);
        assert!(!esc.text().contains("OUTSIDE_SECRET"));

        for enc in ["gzip", "br"] {
            let pre = server
                .inject(InjectRequest::get("/index.html").header("accept-encoding", enc))
                .await;
            assert!(!pre.text().contains("OUTSIDE_SECRET"));
            assert_eq!(pre.status, 200);
            assert_eq!(pre.text(), "<h1>root</h1>");
        }
    }

    // Directory redirect (301 with query string & single-leading-slash sanitization)
    let r_dir = server.inject(InjectRequest::get("/docs?page=2")).await;
    assert_eq!(r_dir.status, 301);
    assert_eq!(
        r_dir.headers().get("location").as_deref(),
        Some("/docs/?page=2")
    );

    let r_open = server.inject(InjectRequest::get("//docs")).await;
    assert_eq!(r_open.status, 301);
    assert_eq!(r_open.headers().get("location").as_deref(), Some("/docs/"));

    let r_slash = server.inject(InjectRequest::get("/docs/")).await;
    assert_eq!(r_slash.status, 200);
    assert_eq!(r_slash.text(), "<h1>docs</h1>");

    // redirect: false serves directory index directly with 200
    let ctx_noredir = Context::new();
    let fs2 = cordis_fs::Fs::new();
    let _m2 = fs2
        .mount("file:///", Arc::new(cordis_fs::LocalFs::new()))
        .unwrap();
    ctx_noredir.provide(Arc::new(fs2)).unwrap();
    let srv_noredir = Server::new_in_memory(&ctx_noredir, ServerConfig::default()).unwrap();
    let scoped_ctx = ctx_noredir.intercept::<Server>(ServerIntercept {
        path: Some("/assets".into()),
    });
    static_files::register(
        &scoped_ctx,
        StaticConfig {
            root: root.to_string_lossy().into_owned(),
            redirect: false,
            fallthrough: false,
            ..StaticConfig::default()
        },
    )
    .unwrap();
    let r_no_redir = srv_noredir.inject(InjectRequest::get("/assets/docs")).await;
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
            if is_root {
                self.inner.realpath(url)
            } else {
                Box::pin(async move { Err(FsError::not_supported(Some(url), "no realpath")) })
            }
        }
    }

    let root_url = Url::from_directory_path(&root)
        .unwrap()
        .as_str()
        .trim_end_matches('/')
        .to_owned();
    let ctx_fc = Context::new();
    let fs_fc = cordis_fs::Fs::new();
    let _m_fc = fs_fc
        .mount(
            "file:///",
            Arc::new(FailingFileRealpath {
                inner: cordis_fs::LocalFs::new(),
                root_url,
            }),
        )
        .unwrap();
    ctx_fc.provide(Arc::new(fs_fc)).unwrap();
    let srv_fc = Server::new_in_memory(&ctx_fc, ServerConfig::default()).unwrap();
    static_files::register(
        &ctx_fc,
        StaticConfig {
            root: root.to_string_lossy().into_owned(),
            fallthrough: false,
            ..StaticConfig::default()
        },
    )
    .unwrap();
    let fc_resp = srv_fc.inject(InjectRequest::get("/index.html")).await;
    assert_eq!(fc_resp.status, 403);

    ctx_fc.fiber().dispose().await.unwrap();
    ctx.fiber().dispose().await.unwrap();
    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn tls_config_validation() {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let cfg = ServerTlsConfig::from_pem(
        cert.cert.pem().into_bytes(),
        cert.signing_key.serialize_pem().into_bytes(),
    );
    assert!(build_ntex_tls_server_config(&cfg).is_ok());

    // require_client_cert without CA fails
    let mut bad_mtls = cfg.clone();
    bad_mtls.require_client_cert = true;
    assert!(build_ntex_tls_server_config(&bad_mtls).is_err());

    // Empty config fails
    assert!(build_ntex_tls_server_config(&ServerTlsConfig::default()).is_err());
}
