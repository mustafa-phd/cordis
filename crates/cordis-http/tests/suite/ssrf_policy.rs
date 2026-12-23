mod allow_loopback {
  use std::net::SocketAddr;

  use cordis_http::{FetchInit, HttpErrorCode, HttpHeaders, HttpTransport, NtexHttpTransport, NtexTransportConfig, RedirectMode, RequestBody, RequestConfig};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;
  use url::Url;

  const SSRF_PREFIX: &str = "SSRF blocked:";

  #[allow(clippy::field_reassign_with_default)]
  fn make_fetch_init(pinned_addrs: Option<Vec<SocketAddr>>, block_private_ips: bool, allow_loopback: bool) -> FetchInit {
    let mut init = FetchInit::default();
    init.method = "GET".to_owned();
    init.headers = HttpHeaders::new();
    init.body = RequestBody::Empty;
    init.keep_alive = Some(true);
    init.redirect = RedirectMode::Manual;
    init.connect_timeout = Some(2_000);
    init.headers_timeout = Some(2_000);
    init.pinned_addrs = pinned_addrs;
    init.block_private_ips = block_private_ips;
    init.allow_loopback = allow_loopback;
    init
  }

  async fn spawn_keep_alive_ok_server() -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
      loop {
        let Ok((mut sock, _)) = listener.accept().await else {
          break;
        };
        tokio::spawn(async move {
          let mut buf = [0u8; 2048];
          loop {
            let n = match sock.read(&mut buf).await {
              Ok(0) | Err(_) => break,
              Ok(n) => n,
            };
            let _ = n;
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
            if sock.write_all(resp.as_bytes()).await.is_err() {
              break;
            }
          }
        });
      }
    });
    (addr, handle)
  }

  #[test]
  fn request_config_allow_loopback_defaults_false_and_builder_sets_true() {
    let default_cfg = RequestConfig::new();
    assert!(!default_cfg.block_private_ips);
    assert!(!default_cfg.allow_loopback);

    let cfg = RequestConfig::new().block_private_ips(true).allow_loopback(true);
    assert!(cfg.block_private_ips);
    assert!(cfg.allow_loopback);
  }

  #[tokio::test]
  async fn direct_allow_loopback_permits_loopback_blocks_private_and_isolates_pools() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let (addr, server_handle) = spawn_keep_alive_ok_server().await;
    let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap();
    let loopback_url = Url::parse(&format!("http://127.0.0.1:{}/probe", addr.port())).unwrap();
    let pinned_url = Url::parse(&format!("http://loopback.cordis.invalid:{}/probe", addr.port())).unwrap();

    // 1. Unpinned block_private_ips=true + allow_loopback=true succeeds on 127.0.0.1.
    let resp = transport.fetch(loopback_url.clone(), make_fetch_init(None, true, true)).await.expect("unpinned allow_loopback=true must permit 127.0.0.1");
    assert_eq!(resp.text().await.unwrap(), "ok");

    // 2. Strict unpinned request (allow_loopback=false) to the exact same URL MUST fail closed
    //    and not reuse any keep-alive socket from step 1.
    let strict_err = transport.fetch(loopback_url.clone(), make_fetch_init(None, true, false)).await.expect_err("strict unpinned request must fail closed on 127.0.0.1");
    assert_eq!(strict_err.code(), Some(HttpErrorCode::ConfigError));
    assert!(strict_err.message().contains(SSRF_PREFIX));

    // 3. Pinned block_private_ips=true + allow_loopback=true succeeds on 127.0.0.1.
    let pinned_resp = transport.fetch(pinned_url.clone(), make_fetch_init(Some(vec![addr]), true, true)).await.expect("pinned allow_loopback=true must permit 127.0.0.1");
    assert_eq!(pinned_resp.text().await.unwrap(), "ok");

    // 4. Strict pinned request (allow_loopback=false) with the exact same URL & pinned_addrs
    //    MUST NOT share the pinned pool entry and must fail closed.
    let strict_pinned_err = transport.fetch(pinned_url.clone(), make_fetch_init(Some(vec![addr]), true, false)).await.expect_err("strict pinned request must fail closed on 127.0.0.1");
    assert_eq!(strict_pinned_err.code(), Some(HttpErrorCode::ConfigError));
    assert!(strict_pinned_err.message().contains(SSRF_PREFIX));

    // 5. Private, metadata, and IPv6 transition targets stay blocked even with allow_loopback=true.
    for blocked_url in ["http://169.254.169.254/latest/meta-data/", "http://10.0.0.1/secret", "http://[::ffff:127.0.0.1]:80/secret", "http://[fec0::1]:80/secret"] {
      let err = transport.fetch(Url::parse(blocked_url).unwrap(), make_fetch_init(None, true, true)).await.expect_err("non-native-loopback private target must fail closed");
      assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
      assert!(err.message().contains(SSRF_PREFIX));
    }

    let pinned_meta: SocketAddr = "169.254.169.254:80".parse().unwrap();
    let pinned_meta_err = transport.fetch(pinned_url, make_fetch_init(Some(vec![pinned_meta]), true, true)).await.expect_err("pinned metadata IP must fail closed even with allow_loopback=true");
    assert_eq!(pinned_meta_err.code(), Some(HttpErrorCode::ConfigError));
    assert!(pinned_meta_err.message().contains(SSRF_PREFIX));

    transport.close();
    server_handle.abort();
  }
}

mod proxy_ssrf {
  use std::sync::Arc;

  use cordis_core::Context;
  use cordis_fs::{Fs, FsProvider, LocalFs};
  use cordis_http::{FetchInit, Http, HttpConfig, HttpErrorCode, RedirectMode, RequestConfig, SSRF_BLOCKED_PREFIX, handle_data_url, handle_file_url};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;
  use url::Url;

  fn write_canary_file(name: &str) -> (crate::common::TempDirGuard, std::path::PathBuf, String) {
    let dir = crate::common::TempDirGuard::new("cordis-http-ssrf");
    let path = dir.path().join(name);
    let secret = "cordis-ssrf-canary-do-not-leak-9f8e7d6c";
    std::fs::write(&path, secret).unwrap();
    (dir, path, secret.to_owned())
  }

  async fn spawn_redirect_server(location: String) -> (String, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
      loop {
        let Ok((mut sock, _)) = listener.accept().await else {
          break;
        };
        let loc = location.clone();
        tokio::spawn(async move {
          let mut buf = [0u8; 2048];
          let _ = sock.read(&mut buf).await;
          let resp = format!("HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
          let _ = sock.write_all(resp.as_bytes()).await;
        });
      }
    });
    (format!("http://127.0.0.1:{}", addr.port()), handle)
  }

  #[tokio::test]
  async fn block_private_ips_rejects_file_data_and_non_http_schemes() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let (_tmp_dir, canary_path, canary_secret) = write_canary_file("canary.txt");
    let file_url = format!("file://{}", canary_path.display());
    let upper_file_url = format!("FILE://{}", canary_path.display());

    let (ctx, fs) = (Context::new(), Fs::new());
    let _mount = fs.mount("file://", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>).unwrap();
    ctx.provide(Arc::new(fs.clone())).unwrap();

    // 1. Per-request block_private_ips(true) rejects file://, uppercase FILE://, data:, and ftp://.
    let http_default = Http::register(&ctx, HttpConfig::default()).unwrap();
    for url in [file_url.as_str(), upper_file_url.as_str(), "data:text/plain,hello", "ftp://example.com/resource.txt"] {
      let err = http_default.get(url).block_private_ips(true).send().await.expect_err(&format!("expected SSRF rejection for {url}"));
      assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
      assert!(err.message().starts_with(SSRF_BLOCKED_PREFIX), "unexpected error for {url}: {}", err.message());
    }

    // 2. Client-level HttpConfig { block_private_ips: Some(true), .. } rejects even when
    //    RequestConfig::block_private_ips is left at its default false.
    let http_strict = http_default.extend(HttpConfig { block_private_ips: Some(true), ..HttpConfig::default() });
    for url in [file_url.as_str(), "data:text/plain;base64,SGVsbG8="] {
      let err = http_strict.request(url, RequestConfig::new()).await.expect_err(&format!("expected config-level SSRF rejection for {url}"));
      assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
      assert!(err.message().starts_with(SSRF_BLOCKED_PREFIX));
    }

    // 3. Defense-in-depth: direct handle_file_url and handle_data_url fail closed.
    #[allow(clippy::field_reassign_with_default)]
    let blocked_init = {
      let mut init = FetchInit::default();
      init.method = "GET".to_owned();
      init.block_private_ips = true;
      init
    };
    let direct_file_err = handle_file_url(&Url::parse(&file_url).unwrap(), &blocked_init, &fs).await.expect_err("direct handle_file_url must reject when block_private_ips=true");
    assert_eq!(direct_file_err.code(), Some(HttpErrorCode::ConfigError));
    assert!(direct_file_err.message().starts_with(SSRF_BLOCKED_PREFIX));

    let direct_data_err = handle_data_url(&Url::parse("data:text/plain,secret").unwrap(), &blocked_init).expect_err("direct handle_data_url must reject when block_private_ips=true");
    assert_eq!(direct_data_err.code(), Some(HttpErrorCode::ConfigError));
    assert!(direct_data_err.message().starts_with(SSRF_BLOCKED_PREFIX));

    // 4. When block_private_ips is false (default), file:// and data: continue to work.
    let file_body = http_default.get(&file_url).send().await.expect("file:// must succeed when block_private_ips=false").text().await.unwrap();
    assert_eq!(file_body, canary_secret);

    let data_body = http_default.get("data:text/plain,allowed").send().await.expect("data: must succeed when block_private_ips=false").text().await.unwrap();
    assert_eq!(data_body, "allowed");
  }

  #[tokio::test]
  async fn block_private_ips_rejects_redirects_to_file_and_data_schemes() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let (_tmp_dir, canary_path, _) = write_canary_file("redirect-canary.txt");
    let file_url = format!("file://{}", canary_path.display());

    let (ctx, fs) = (Context::new(), Fs::new());
    let _mount = fs.mount("file://", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>).unwrap();
    ctx.provide(Arc::new(fs)).unwrap();
    let http = Http::register(&ctx, HttpConfig { block_private_ips: Some(true), allow_loopback: Some(true), ..HttpConfig::default() }).unwrap();

    for target in [file_url.as_str(), "data:text/plain,redirected"] {
      let (base_url, srv) = spawn_redirect_server(target.to_owned()).await;
      let err = http.get(format!("{base_url}/jump")).redirect(RedirectMode::Follow).send().await.expect_err(&format!("redirect to {target} must fail closed"));
      assert_eq!(err.code(), Some(HttpErrorCode::RedirectError));
      srv.abort();
    }
  }
}
