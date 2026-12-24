mod ssrf_and_security {
  use std::net::{IpAddr, Ipv4Addr, SocketAddr};
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::sync::{Arc, Mutex, mpsc};
  use std::time::Duration;

  use cordis_core::Context;
  #[cfg(feature = "file-url")]
  use cordis_fs::{Fs, FsProvider, LocalFs};
  #[cfg(feature = "file-url")]
  use cordis_http::handle_file_url;
  use cordis_http::{
    DnsCacheConfig, FetchInit, Http, HttpConfig, HttpErrorCode, HttpTransport, NtexHttpTransport, NtexTransportConfig, RedirectMode, RequestConfig, SSRF_BLOCKED_PREFIX, SsrfDnsCache, SsrfError,
    handle_data_url,
  };
  use url::Url;

  use crate::common::{TempDirGuard, assert_ssrf_blocked, make_fetch_init, spawn_http_server, spawn_keep_alive_server, tls_cache_read_guard};

  fn direct_fetch_init(pinned_addrs: Option<Vec<SocketAddr>>, block_private_ips: bool, allow_loopback: bool, keep_alive: Option<bool>) -> FetchInit {
    make_fetch_init(|init| {
      init.method = "GET".to_owned();
      init.keep_alive = keep_alive;
      init.redirect = RedirectMode::Manual;
      init.connect_timeout = Some(2_000);
      init.headers_timeout = Some(2_000);
      init.pinned_addrs = pinned_addrs;
      init.block_private_ips = block_private_ips;
      init.allow_loopback = allow_loopback;
    })
  }

  fn single_worker_transport() -> NtexHttpTransport {
    NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap()
  }

  async fn fetch_text(transport: &NtexHttpTransport, url: Url, init: FetchInit) -> String {
    transport.fetch(url, init).await.unwrap().text().await.unwrap()
  }

  fn write_canary_file(name: &str) -> (TempDirGuard, std::path::PathBuf, String) {
    let dir = TempDirGuard::new("cordis-http-ssrf");
    let path = dir.path().join(name);
    let secret = "cordis-ssrf-canary-do-not-leak-9f8e7d6c";
    std::fs::write(&path, secret).unwrap();
    (dir, path, secret.to_owned())
  }

  // ============================================================================
  // Pinned direct connection pooling
  // ============================================================================

  #[tokio::test]
  async fn pinned_direct_requests_reuse_keep_alive_connection() {
    let _tls_guard = tls_cache_read_guard().await;
    let srv = spawn_keep_alive_server("pooled-ok").await;
    let transport = single_worker_transport();

    for i in 0..20 {
      let host = if i % 2 == 0 { "Pinned.Cordis.Invalid" } else { "pinned.cordis.invalid" };
      let url = Url::parse(&format!("http://{host}:{}/req/{i}", srv.addr().port())).unwrap();
      let addrs = if i % 3 == 0 { vec![srv.addr(), srv.addr()] } else { vec![srv.addr()] };
      assert_eq!(fetch_text(&transport, url, direct_fetch_init(Some(addrs), false, false, None)).await, "pooled-ok");
    }

    assert_eq!(srv.total_reqs.load(Ordering::SeqCst), 20);
    assert_eq!(srv.accepted_conns(), 1, "repeated pinned direct requests to the same host/port/IP set must reuse 1 keep-alive connection");
    assert_eq!(srv.close_headers_seen.load(Ordering::SeqCst), 0, "pooled pinned direct requests must not inject Connection: close by default");
    transport.close();
  }

  #[tokio::test]
  async fn pinned_direct_respects_explicit_keep_alive_false() {
    let _tls_guard = tls_cache_read_guard().await;
    let srv = spawn_keep_alive_server("close-ok").await;
    let transport = single_worker_transport();
    let url = Url::parse(&format!("http://close-test.cordis.invalid:{}/probe", srv.addr().port())).unwrap();

    for _ in 0..3 {
      assert_eq!(fetch_text(&transport, url.clone(), direct_fetch_init(Some(vec![srv.addr()]), false, false, Some(false))).await, "close-ok");
    }

    assert_eq!(srv.total_reqs.load(Ordering::SeqCst), 3);
    assert_eq!(srv.close_headers_seen.load(Ordering::SeqCst), 3);
    assert_eq!(srv.accepted_conns(), 3);
    transport.close();
  }

  #[tokio::test]
  async fn pinned_direct_isolates_same_hostname_across_ip_sets_and_fails_closed() {
    let _tls_guard = tls_cache_read_guard().await;
    let (srv_a, srv_b) = (spawn_keep_alive_server("server-a").await, spawn_keep_alive_server("server-b").await);
    let transport = single_worker_transport();
    let url = Url::parse(&format!("http://same-host.cordis.invalid:{}/probe", srv_a.addr().port())).unwrap();

    for _ in 0..3 {
      assert_eq!(fetch_text(&transport, url.clone(), direct_fetch_init(Some(vec![srv_a.addr()]), false, false, None)).await, "server-a");
    }
    for _ in 0..3 {
      assert_eq!(fetch_text(&transport, url.clone(), direct_fetch_init(Some(vec![srv_b.addr()]), false, false, None)).await, "server-b");
    }
    assert_eq!(fetch_text(&transport, url.clone(), direct_fetch_init(Some(vec![srv_a.addr()]), false, false, None)).await, "server-a");

    assert_eq!((srv_a.accepted_conns(), srv_a.total_reqs.load(Ordering::SeqCst)), (1, 4));
    // Native ntex (authority, SocketAddr) pooling isolates srv_b from srv_a while still pooling srv_b's keep-alive socket.
    assert_eq!((srv_b.accepted_conns(), srv_b.total_reqs.load(Ordering::SeqCst)), (1, 3));

    let empty_err = transport.fetch(url.clone(), direct_fetch_init(Some(Vec::new()), false, false, None)).await.expect_err("empty pinned_addrs must fail closed");
    assert_eq!(empty_err.code(), Some(HttpErrorCode::NetworkError));

    let ssrf_err = transport.fetch(url, direct_fetch_init(Some(vec![srv_a.addr()]), true, false, None)).await.expect_err("private pinned_addrs with block_private_ips=true must fail closed");
    assert_ssrf_blocked(&ssrf_err);
    assert_eq!(srv_a.total_reqs.load(Ordering::SeqCst), 4, "blocked request must not dial or reuse server A's socket");
    transport.close();
  }

  #[tokio::test]
  async fn pinned_direct_isolates_distinct_pinned_addrs_and_enforces_pool_limit() {
    let _tls_guard = tls_cache_read_guard().await;
    let (srv_a, srv_b, srv_c) = (spawn_keep_alive_server("srv-a").await, spawn_keep_alive_server("srv-b").await, spawn_keep_alive_server("srv-c").await);
    let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).pool_limit(2)).unwrap();

    let url_a = Url::parse(&format!("http://a.cordis.invalid:{}/", srv_a.addr().port())).unwrap();
    let url_b = Url::parse(&format!("http://b.cordis.invalid:{}/", srv_b.addr().port())).unwrap();
    let url_c = Url::parse(&format!("http://c.cordis.invalid:{}/", srv_c.addr().port())).unwrap();

    assert_eq!(fetch_text(&transport, url_a.clone(), direct_fetch_init(Some(vec![srv_a.addr()]), false, false, None)).await, "srv-a");
    assert_eq!(fetch_text(&transport, url_b.clone(), direct_fetch_init(Some(vec![srv_b.addr()]), false, false, None)).await, "srv-b");
    assert_eq!(fetch_text(&transport, url_c, direct_fetch_init(Some(vec![srv_c.addr()]), false, false, None)).await, "srv-c");
    assert_eq!(fetch_text(&transport, url_b, direct_fetch_init(Some(vec![srv_b.addr()]), false, false, None)).await, "srv-b");
    assert_eq!(srv_b.accepted_conns(), 1);
    assert_eq!(fetch_text(&transport, url_a, direct_fetch_init(Some(vec![srv_a.addr()]), false, false, None)).await, "srv-a");
    assert_eq!(srv_a.accepted_conns(), 1, "distinct pinned target addresses share the worker client pool and reuse keep-alive beyond pool_limit while remaining isolated");
    transport.close();
  }

  #[tokio::test]
  async fn pinned_direct_and_proxy_keep_alive_never_alias_distinct_target_ips() {
    use cordis_http::ProxyConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let _tls_guard = tls_cache_read_guard().await;
    let (srv_a, srv_b) = (spawn_keep_alive_server("backend-a").await, spawn_keep_alive_server("backend-b").await);

    // 1. Direct keep-alive with block_private_ips=false: sequential requests to the same hostname
    //    with different pinned target IPs must route to each distinct backend and reuse each keep-alive socket.
    let direct_transport = single_worker_transport();
    let direct_url = Url::parse(&format!("http://same-host.cordis.invalid:{}/probe", srv_a.addr().port())).unwrap();
    assert_eq!(fetch_text(&direct_transport, direct_url.clone(), direct_fetch_init(Some(vec![srv_a.addr()]), false, false, Some(true))).await, "backend-a");
    assert_eq!(fetch_text(&direct_transport, direct_url.clone(), direct_fetch_init(Some(vec![srv_b.addr()]), false, false, Some(true))).await, "backend-b");
    assert_eq!(fetch_text(&direct_transport, direct_url.clone(), direct_fetch_init(Some(vec![srv_a.addr()]), false, false, Some(true))).await, "backend-a");
    assert_eq!(fetch_text(&direct_transport, direct_url, direct_fetch_init(Some(vec![srv_b.addr()]), false, false, Some(true))).await, "backend-b");
    assert_eq!((srv_a.accepted_conns(), srv_a.total_reqs.load(Ordering::SeqCst)), (1, 2));
    assert_eq!((srv_b.accepted_conns(), srv_b.total_reqs.load(Ordering::SeqCst)), (1, 2));
    direct_transport.close();

    // 2. Proxied keep-alive: a real forwarding HTTP proxy that dials the authority from the
    //    absolute-form request line and responds over keep-alive.
    let seen_req_lines = Arc::new(Mutex::new(Vec::<String>::new()));
    let seen_srv = Arc::clone(&seen_req_lines);
    let proxy = crate::common::spawn_raw_server(move |mut client_sock| {
      let seen = Arc::clone(&seen_srv);
      async move {
        let mut leftover = Vec::new();
        while let Some((req_line, _headers, _body)) = crate::common::read_http_request(&mut client_sock, &mut leftover).await {
          seen.lock().unwrap().push(req_line.clone());
          let target_url = req_line.split_whitespace().nth(1).unwrap_or("");
          let parsed = Url::parse(target_url).expect("proxy must receive absolute-form URL");
          let addr = format!("{}:{}", parsed.host_str().unwrap(), parsed.port_or_known_default().unwrap());
          let mut upstream = tokio::net::TcpStream::connect(&addr).await.expect("proxy connect backend");
          let upstream_req = format!("GET {} HTTP/1.1\r\nHost: {}\r\nConnection: close\r\n\r\n", parsed.path(), addr);
          upstream.write_all(upstream_req.as_bytes()).await.unwrap();
          let mut raw = Vec::new();
          upstream.read_to_end(&mut raw).await.unwrap();
          let body_start = raw.windows(4).position(|w| w == b"\r\n\r\n").map_or(raw.len(), |p| p + 4);
          if crate::common::write_http_ok(&mut client_sock, &raw[body_start..], true).await.is_err() {
            break;
          }
        }
      }
    })
    .await;

    let (srv_pa, srv_pb) = (spawn_keep_alive_server("proxied-a").await, spawn_keep_alive_server("proxied-b").await);
    let proxy_transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap());
    let ctx = Context::new();
    let http = Http::register_with_transport(&ctx, HttpConfig::default().with_proxy(ProxyConfig::http(proxy.url())), proxy_transport).unwrap();
    let proxied_url = "http://same-proxy-host.cordis.invalid/probe";

    assert_eq!(http.get(proxied_url).pinned_addrs(vec![srv_pa.addr()]).send().await.unwrap().text().await.unwrap(), "proxied-a");
    assert_eq!(http.get(proxied_url).pinned_addrs(vec![srv_pb.addr()]).send().await.unwrap().text().await.unwrap(), "proxied-b");
    assert_eq!(http.get(proxied_url).pinned_addrs(vec![srv_pa.addr()]).send().await.unwrap().text().await.unwrap(), "proxied-a");
    assert_eq!(http.get(proxied_url).pinned_addrs(vec![srv_pb.addr()]).send().await.unwrap().text().await.unwrap(), "proxied-b");

    assert_eq!(srv_pa.total_reqs.load(Ordering::SeqCst), 2);
    assert_eq!(srv_pb.total_reqs.load(Ordering::SeqCst), 2);
    assert_eq!(proxy.accepted_conns(), 2, "two distinct pinned target IPs must use two isolated proxy keep-alive connections without aliasing");
    let lines = seen_req_lines.lock().unwrap().clone();
    assert_eq!(
      lines,
      vec![
        format!("GET http://{}/probe HTTP/1.1", srv_pa.addr()),
        format!("GET http://{}/probe HTTP/1.1", srv_pb.addr()),
        format!("GET http://{}/probe HTTP/1.1", srv_pa.addr()),
        format!("GET http://{}/probe HTTP/1.1", srv_pb.addr()),
      ]
    );
    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn pinned_direct_reuses_keep_alive_across_128_hosts_beyond_pool_limit() {
    let _fd_guard = crate::common::high_fd_test_guard().await;
    let _tls_guard = tls_cache_read_guard().await;
    let srv = spawn_keep_alive_server("pinned-128").await;
    let addr = srv.addr();
    let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).pool_limit(4)).unwrap();

    const HOST_COUNT: usize = 128;
    let urls: Vec<Url> = (0..HOST_COUNT).map(|i| Url::parse(&format!("http://pinned-{i}.cordis.invalid:{}/probe", addr.port())).unwrap()).collect();

    for round in 1..=2 {
      for url in &urls {
        assert_eq!(fetch_text(&transport, url.clone(), direct_fetch_init(Some(vec![addr]), false, false, Some(true))).await, "pinned-128");
      }
      assert_eq!(srv.total_reqs.load(Ordering::SeqCst), HOST_COUNT * round);
      assert_eq!(srv.accepted_conns(), HOST_COUNT, "all 128 pinned hosts must reuse keep-alive connections without LRU thrashing");
    }
    transport.close();
  }

  #[tokio::test]
  async fn keep_alive_false_reuses_no_keepalive_client_without_pooling_sockets() {
    let _tls_guard = tls_cache_read_guard().await;
    let srv = spawn_keep_alive_server("noka-ok").await;
    let addr = srv.addr();
    let transport = single_worker_transport();
    let direct_url = Url::parse(&format!("http://127.0.0.1:{}/direct", addr.port())).unwrap();
    let pinned_url = Url::parse(&format!("http://noka-pin.cordis.invalid:{}/pinned", addr.port())).unwrap();

    assert_eq!(fetch_text(&transport, direct_url.clone(), direct_fetch_init(None, false, false, Some(true))).await, "noka-ok");
    assert_eq!(srv.accepted_conns(), 1);

    for _ in 0..5 {
      assert_eq!(fetch_text(&transport, direct_url.clone(), direct_fetch_init(None, false, false, Some(false))).await, "noka-ok");
      assert_eq!(fetch_text(&transport, pinned_url.clone(), direct_fetch_init(Some(vec![addr]), false, false, Some(false))).await, "noka-ok");
    }
    assert_eq!(srv.close_headers_seen.load(Ordering::SeqCst), 10);
    assert_eq!(srv.accepted_conns(), 11);

    assert_eq!(fetch_text(&transport, direct_url, direct_fetch_init(None, false, false, Some(true))).await, "noka-ok");
    assert_eq!(srv.accepted_conns(), 11, "keep_alive=false traffic must not disturb keep-alive pool");
    transport.close();
  }

  #[tokio::test]
  async fn concurrent_conflicting_explicit_pinned_addrs_same_host_port_isolated() {
    use tokio::sync::Notify;

    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let a_entered = Arc::new(Notify::new());
    let b_entered = Arc::new(Notify::new());

    let (a_in, b_in_for_a) = (Arc::clone(&a_entered), Arc::clone(&b_entered));
    let srv_a = crate::common::spawn_raw_server(move |mut sock| {
      let (a_in, b_in) = (Arc::clone(&a_in), Arc::clone(&b_in_for_a));
      async move {
        let mut leftover = Vec::new();
        let Some(_) = crate::common::read_http_request(&mut sock, &mut leftover).await else {
          return;
        };
        a_in.notify_one();
        let _ = tokio::time::timeout(Duration::from_secs(2), b_in.notified()).await;
        let _ = crate::common::write_http_ok(&mut sock, b"server-a", false).await;
      }
    })
    .await;

    let b_in = Arc::clone(&b_entered);
    let srv_b = crate::common::spawn_raw_server(move |mut sock| {
      let b_in = Arc::clone(&b_in);
      async move {
        let mut leftover = Vec::new();
        let Some(_) = crate::common::read_http_request(&mut sock, &mut leftover).await else {
          return;
        };
        b_in.notify_one();
        let _ = crate::common::write_http_ok(&mut sock, b"server-b", false).await;
      }
    })
    .await;

    let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap());
    let url = Url::parse(&format!("http://conflict.cordis.invalid:{}/probe", srv_a.port())).unwrap();

    let t_a = Arc::clone(&transport);
    let u_a = url.clone();
    let addr_a = srv_a.addr();
    let fut_a = tokio::spawn(async move { t_a.fetch(u_a, direct_fetch_init(Some(vec![addr_a]), false, false, None)).await.unwrap().text().await.unwrap() });

    tokio::time::timeout(Duration::from_secs(2), a_entered.notified()).await.expect("request A must reach server A");

    let body_b = transport.fetch(url, direct_fetch_init(Some(vec![srv_b.addr()]), false, false, None)).await.unwrap().text().await.unwrap();
    let body_a = fut_a.await.unwrap();

    assert_eq!(body_a, "server-a", "request A must dial server A");
    assert_eq!(body_b, "server-b", "concurrent conflicting request B must fall back to a dedicated client and dial server B");
    assert_eq!(srv_a.accepted_conns(), 1);
    assert_eq!(srv_b.accepted_conns(), 1);

    transport.close();
  }

  #[tokio::test]
  async fn ssrf_direct_uses_single_dns_lookup_and_fails_closed_without_validated_address() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let srv = spawn_keep_alive_server("single-dns-ok").await;
    let addr = srv.addr();

    let resolve_calls = Arc::new(AtomicUsize::new(0));
    let calls_r = Arc::clone(&resolve_calls);
    let dns_cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 16, ttl: Duration::ZERO }, move |host, _| {
      calls_r.fetch_add(1, Ordering::SeqCst);
      match host {
        "single-dns.cordis.test" => Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        "empty-dns.cordis.test" => Ok(Vec::new()),
        _ => Err(format!("unresolvable host: {host}")),
      }
    });

    let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).dns_cache(dns_cache)).unwrap();

    // With ttl=0, a second lookup inside DirectConnector::call would increment resolve_calls to 2.
    let ok_url = Url::parse(&format!("http://single-dns.cordis.test:{}/check", addr.port())).unwrap();
    let resp = transport.fetch(ok_url, direct_fetch_init(None, true, true, Some(false))).await.unwrap();
    assert_eq!(resp.text().await.unwrap(), "single-dns-ok");
    assert_eq!(resolve_calls.load(Ordering::SeqCst), 1, "unpinned SSRF direct request must resolve DNS exactly once via worker-local pin table");

    let empty_dns_url = Url::parse(&format!("http://empty-dns.cordis.test:{}/check", addr.port())).unwrap();
    assert_ssrf_blocked(&transport.fetch(empty_dns_url, direct_fetch_init(None, true, true, None)).await.expect_err("empty DNS result must fail closed"));

    let empty_pin_url = Url::parse(&format!("http://no-pin.cordis.test:{}/check", addr.port())).unwrap();
    assert_ssrf_blocked(&transport.fetch(empty_pin_url, direct_fetch_init(Some(Vec::new()), true, true, None)).await.expect_err("empty pinned_addrs with block_private_ips=true must fail closed"));
    assert_eq!(srv.total_reqs.load(Ordering::SeqCst), 1, "fail-closed SSRF requests must never dial the server");

    transport.close();
  }

  // ============================================================================
  // SSRF allow_loopback & scheme policy
  // ============================================================================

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
    let _tls_guard = tls_cache_read_guard().await;
    let srv = spawn_keep_alive_server("ok").await;
    let addr = srv.addr();
    let transport = single_worker_transport();
    let loopback_url = Url::parse(&format!("http://127.0.0.1:{}/probe", addr.port())).unwrap();
    let pinned_url = Url::parse(&format!("http://loopback.cordis.invalid:{}/probe", addr.port())).unwrap();

    assert_eq!(fetch_text(&transport, loopback_url.clone(), direct_fetch_init(None, true, true, Some(true))).await, "ok");
    assert_ssrf_blocked(&transport.fetch(loopback_url, direct_fetch_init(None, true, false, Some(true))).await.expect_err("strict unpinned must fail closed on 127.0.0.1"));

    assert_eq!(fetch_text(&transport, pinned_url.clone(), direct_fetch_init(Some(vec![addr]), true, true, Some(true))).await, "ok");
    assert_ssrf_blocked(&transport.fetch(pinned_url.clone(), direct_fetch_init(Some(vec![addr]), true, false, Some(true))).await.expect_err("strict pinned must fail closed on 127.0.0.1"));

    assert_ssrf_blocked(
      &transport.fetch(Url::parse("http://[::ffff:127.0.0.1]:80/secret").unwrap(), direct_fetch_init(None, true, false, Some(true))).await.expect_err("strict must fail closed on ::ffff:127.0.0.1"),
    );

    for blocked_url in [
      "http://169.254.169.254/latest/meta-data/", "http://10.0.0.1/secret", "http://[::ffff:10.0.0.1]:80/secret", "http://[64:ff9b::127.0.0.1]:80/secret", "http://[::127.0.0.1]:80/secret",
      "http://[fec0::1]:80/secret",
    ] {
      assert_ssrf_blocked(&transport.fetch(Url::parse(blocked_url).unwrap(), direct_fetch_init(None, true, true, Some(true))).await.expect_err("non-loopback private target must fail closed"));
    }

    let pinned_meta: SocketAddr = "169.254.169.254:80".parse().unwrap();
    assert_ssrf_blocked(
      &transport.fetch(pinned_url, direct_fetch_init(Some(vec![pinned_meta]), true, true, Some(true))).await.expect_err("pinned metadata IP must fail closed even with allow_loopback=true"),
    );
    transport.close();
  }

  #[tokio::test]
  async fn block_private_ips_rejects_file_data_and_non_http_schemes() {
    let _tls_guard = tls_cache_read_guard().await;
    let (_tmp_dir, canary_path, _canary_secret) = write_canary_file("canary.txt");
    let (file_url, upper_file_url) = (format!("file://{}", canary_path.display()), format!("FILE://{}", canary_path.display()));

    let ctx = Context::new();
    #[cfg(feature = "file-url")]
    let (fs, _mount) = {
      let fs = Fs::new();
      let mount = fs.mount("file://", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>).unwrap();
      ctx.provide(Arc::new(fs.clone())).unwrap();
      (fs, mount)
    };

    let http_default = Http::register(&ctx, HttpConfig::default()).unwrap();
    for url in [file_url.as_str(), upper_file_url.as_str(), "data:text/plain,hello", "ftp://example.com/resource.txt"] {
      assert_ssrf_blocked(&http_default.get(url).block_private_ips(true).send().await.expect_err(&format!("expected SSRF rejection for {url}")));
    }

    let http_strict = http_default.extend(HttpConfig { block_private_ips: Some(true), ..HttpConfig::default() });
    for url in [file_url.as_str(), "data:text/plain;base64,SGVsbG8="] {
      assert_ssrf_blocked(&http_strict.request(url, RequestConfig::new()).await.expect_err(&format!("expected config-level SSRF rejection for {url}")));
    }

    let blocked_init = make_fetch_init(|i| {
      i.method = "GET".to_owned();
      i.block_private_ips = true;
    });
    #[cfg(feature = "file-url")]
    assert_ssrf_blocked(&handle_file_url(&Url::parse(&file_url).unwrap(), &blocked_init, &fs).await.expect_err("direct handle_file_url must reject when block_private_ips=true"));
    assert_ssrf_blocked(&handle_data_url(&Url::parse("data:text/plain,secret").unwrap(), &blocked_init).expect_err("direct handle_data_url must reject when block_private_ips=true"));

    #[cfg(feature = "file-url")]
    assert_eq!(http_default.get(&file_url).send().await.expect("file:// must succeed when block_private_ips=false").text().await.unwrap(), _canary_secret);
    assert_eq!(http_default.get("data:text/plain,allowed").send().await.expect("data: must succeed when block_private_ips=false").text().await.unwrap(), "allowed");
  }

  #[tokio::test]
  async fn block_private_ips_rejects_redirects_to_file_and_data_schemes() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let (_tmp_dir, canary_path, _) = write_canary_file("redirect-canary.txt");
    let file_url = format!("file://{}", canary_path.display());

    let ctx = Context::new();
    #[cfg(feature = "file-url")]
    let _mount = {
      let fs = Fs::new();
      let mount = fs.mount("file://", Arc::new(LocalFs::new()) as Arc<dyn FsProvider>).unwrap();
      ctx.provide(Arc::new(fs)).unwrap();
      mount
    };
    let http = Http::register(&ctx, HttpConfig { block_private_ips: Some(true), allow_loopback: Some(true), ..HttpConfig::default() }).unwrap();

    for target in [file_url.as_str(), "data:text/plain,redirected"] {
      let loc = target.to_owned();
      let srv = spawn_http_server(move |_req| {
        let loc = loc.clone();
        async move { (302, vec![("Location".into(), loc)], Vec::new()) }
      })
      .await;
      let err = http.get(srv.url_for("/jump")).redirect(RedirectMode::Follow).send().await.expect_err(&format!("redirect to {target} must fail closed"));
      assert_eq!(err.code(), Some(HttpErrorCode::RedirectError));
    }
  }

  #[tokio::test]
  async fn allow_loopback_permits_ipv4_mapped_loopback_and_blocks_when_disabled() {
    let _tls_guard = tls_cache_read_guard().await;
    let srv = spawn_keep_alive_server("ok").await;
    let port = srv.addr().port();
    let transport = single_worker_transport();
    let mapped_url = Url::parse(&format!("http://[::ffff:127.0.0.1]:{port}/probe")).unwrap();

    let blocked = transport.fetch(mapped_url.clone(), direct_fetch_init(None, true, false, Some(true))).await.expect_err("allow_loopback=false must fail closed on [::ffff:127.0.0.1]");
    assert_ssrf_blocked(&blocked);
    assert_eq!(srv.accepted_conns(), 0, "blocked [::ffff:127.0.0.1] request must not connect");
    assert_eq!(srv.total_reqs.load(Ordering::SeqCst), 0);

    match transport.fetch(mapped_url, direct_fetch_init(None, true, true, Some(true))).await {
      Ok(resp) => {
        assert_eq!(resp.text().await.unwrap(), "ok");
        assert!(srv.total_reqs.load(Ordering::SeqCst) >= 1, "allowed [::ffff:127.0.0.1] request must reach local loopback listener");
      }
      Err(err) => {
        assert_ne!(err.code(), Some(HttpErrorCode::ConfigError), "allow_loopback=true must not reject [::ffff:127.0.0.1] via SSRF guard: {err}");
        assert!(!err.message().contains(SSRF_BLOCKED_PREFIX), "allow_loopback=true must not trigger SSRF block: {err}");
      }
    }
    transport.close();
  }

  #[tokio::test]
  async fn allow_loopback_false_blocks_redirects_to_ipv4_mapped_loopback_and_private_targets() {
    struct RedirectThenRealTransport {
      location: Mutex<String>,
      inner: NtexHttpTransport,
      real_hops: AtomicUsize,
    }
    impl HttpTransport for RedirectThenRealTransport {
      fn fetch(&self, url: Url, init: FetchInit) -> cordis_http::FetchFuture {
        if url.host_str() == Some("public.cordis.test") {
          let loc = self.location.lock().unwrap().clone();
          let mut headers = cordis_http::HttpHeaders::new();
          headers.set("location", loc);
          return Box::pin(async move {
            let mut resp = cordis_http::HttpResponse::new(302, "Found", Vec::new());
            resp.url = url.to_string();
            resp.headers = headers;
            Ok(resp)
          });
        }
        self.real_hops.fetch_add(1, Ordering::SeqCst);
        self.inner.fetch(url, init)
      }
      fn close(&self) {
        self.inner.close();
      }
    }

    let _tls_guard = tls_cache_read_guard().await;
    let secret_srv = spawn_keep_alive_server("top-secret").await;
    let secret_port = secret_srv.addr().port();

    let transport = Arc::new(RedirectThenRealTransport { location: Mutex::new(String::new()), inner: single_worker_transport(), real_hops: AtomicUsize::new(0) });
    let ctx = Context::new();
    let http = Http::register_with_transport(&ctx, HttpConfig { block_private_ips: Some(true), allow_loopback: Some(false), ..HttpConfig::default() }, transport.clone()).unwrap();

    let mapped_loopback = format!("http://[::ffff:127.0.0.1]:{secret_port}/secret");
    for (idx, target) in [mapped_loopback.as_str(), "http://[::ffff:169.254.169.254]/latest/meta-data/", "http://[::ffff:10.0.0.1]/secret"].into_iter().enumerate() {
      *transport.location.lock().unwrap() = target.to_owned();
      let err = http.get("http://public.cordis.test/jump").redirect(RedirectMode::Follow).send().await.expect_err(&format!("redirect to {target} must fail closed when allow_loopback=false"));
      assert_ssrf_blocked(&err);
      assert_eq!(transport.real_hops.load(Ordering::SeqCst), idx + 1, "redirect hop to {target} must reach real NtexHttpTransport SSRF guard");
    }
    assert_eq!(secret_srv.accepted_conns(), 0, "SSRF guard must reject [::ffff:127.0.0.1] redirect hop before connecting");
    assert_eq!(secret_srv.total_reqs.load(Ordering::SeqCst), 0);
    transport.close();

    // Also verify end-to-end from a real loopback redirector with allow_loopback=true that
    // private/link-local IPv4-mapped IPv6 redirect hops are still rejected before connecting.
    let ctx_lb = Context::new();
    let http_lb = Http::register(&ctx_lb, HttpConfig { block_private_ips: Some(true), allow_loopback: Some(true), ..HttpConfig::default() }).unwrap();
    for target in ["http://[::ffff:169.254.169.254]/latest/meta-data/", "http://[::ffff:10.0.0.1]/secret"] {
      let loc = target.to_owned();
      let redirector = spawn_http_server(move |_req| {
        let loc = loc.clone();
        async move { (302, vec![("Location".into(), loc)], Vec::new()) }
      })
      .await;
      let err = http_lb.get(redirector.url_for("/jump")).redirect(RedirectMode::Follow).send().await.expect_err(&format!("redirect to {target} must fail closed even with allow_loopback=true"));
      assert_ssrf_blocked(&err);
    }
  }

  // ============================================================================
  // SSRF unpinned pooling, multi-worker sharding & DNS singleflight
  // ============================================================================

  #[tokio::test]
  async fn ssrf_unpinned_reuses_keep_alive_across_more_than_64_origins_and_multi_worker_sharding() {
    let _fd_guard = crate::common::high_fd_test_guard().await;
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let srv = spawn_keep_alive_server("ok").await;
    let addr = srv.addr();

    let dns_cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 256, ttl: Duration::from_secs(60) }, |host, _| {
      if host.ends_with(".cordis.test") { Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]) } else { Err(format!("unexpected host: {host}")) }
    });

    let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(4).pool_limit(4).dns_cache(dns_cache)).unwrap();

    const ORIGIN_COUNT: usize = 72;
    let origins: Vec<Url> = (0..ORIGIN_COUNT).map(|i| Url::parse(&format!("http://origin-{i}.cordis.test:{}/ping", addr.port())).unwrap()).collect();

    for url in &origins {
      let resp = transport.fetch(url.clone(), direct_fetch_init(None, true, true, Some(true))).await.expect("round 1 SSRF request must succeed");
      assert_eq!(resp.text().await.unwrap(), "ok");
    }
    assert_eq!(srv.total_reqs.load(Ordering::SeqCst), ORIGIN_COUNT);
    assert_eq!(srv.accepted_conns(), ORIGIN_COUNT);

    for url in &origins {
      let resp = transport.fetch(url.clone(), direct_fetch_init(None, true, true, Some(true))).await.expect("round 2 SSRF request must succeed");
      assert_eq!(resp.text().await.unwrap(), "ok");
    }
    assert_eq!(srv.total_reqs.load(Ordering::SeqCst), ORIGIN_COUNT * 2);
    assert_eq!(srv.accepted_conns(), ORIGIN_COUNT, "all 72 origins must reuse keep-alive connections across >64 origins and 4 workers");

    let before_affinity = srv.accepted_conns();
    for i in 0..16 {
      let host = if i % 2 == 0 { "Affinity.Cordis.Test" } else { "affinity.cordis.test" };
      let url = Url::parse(&format!("http://{host}:{}/hit/{i}", addr.port())).unwrap();
      let resp = transport.fetch(url, direct_fetch_init(None, true, true, Some(true))).await.unwrap();
      assert_eq!(resp.text().await.unwrap(), "ok");
    }
    assert_eq!(srv.accepted_conns() - before_affinity, 1, "repeated requests to the same origin must shard to 1 worker and reuse 1 TCP connection");

    let reqs_before_blocked = srv.total_reqs.load(Ordering::SeqCst);
    let err = transport.fetch(origins[0].clone(), direct_fetch_init(None, true, false, Some(true))).await.expect_err("strict SSRF must still block loopback");
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    assert!(err.message().starts_with(SSRF_BLOCKED_PREFIX), "unexpected error: {}", err.message());
    assert_eq!(srv.total_reqs.load(Ordering::SeqCst), reqs_before_blocked, "blocked SSRF request must not reach server");

    transport.close();
  }

  async fn poll_until_pending<F: std::future::Future>(mut fut: std::pin::Pin<&mut F>) -> Option<F::Output> {
    let mut polled = false;
    std::future::poll_fn(|cx| {
      if polled {
        return std::task::Poll::Ready(None);
      }
      polled = true;
      match fut.as_mut().poll(cx) {
        std::task::Poll::Ready(out) => std::task::Poll::Ready(Some(out)),
        std::task::Poll::Pending => std::task::Poll::Ready(None),
      }
    })
    .await
  }

  async fn run_singleflight_burst(
    cache: &SsrfDnsCache, hosts: impl Fn(usize) -> &'static str, base_port: u16, callers: usize, started_rx: tokio::sync::oneshot::Receiver<()>, release_tx: mpsc::Sender<()>, expected_ip: Ipv4Addr,
  ) {
    let mut handles = Vec::with_capacity(callers);
    let (leader_cache, leader_host) = (cache.clone(), hosts(0));
    handles.push(tokio::spawn(async move { leader_cache.resolve_host_port_with_loopback(leader_host, base_port, false).await }));

    tokio::time::timeout(Duration::from_secs(2), started_rx).await.expect("leader must enter resolver").expect("leader started channel closed");

    let (joined_tx, mut joined_rx) = tokio::sync::mpsc::unbounded_channel::<bool>();
    for i in 1..callers {
      let (c, tx, host, port) = (cache.clone(), joined_tx.clone(), hosts(i), base_port + i as u16);
      handles.push(tokio::spawn(async move {
        let mut fut = std::pin::pin!(c.resolve_host_port_with_loopback(host, port, false));
        if let Some(res) = poll_until_pending(fut.as_mut()).await {
          let _ = tx.send(false);
          return res;
        }
        let _ = tx.send(true);
        fut.await
      }));
    }
    drop(joined_tx);

    for _ in 1..callers {
      let suspended = tokio::time::timeout(Duration::from_secs(2), joined_rx.recv()).await.expect("follower must join singleflight").expect("follower channel closed");
      assert!(suspended, "follower must suspend on in-flight singleflight lookup");
    }
    release_tx.send(()).unwrap();

    for (i, h) in handles.into_iter().enumerate() {
      let addrs = h.await.unwrap().expect("coalesced DNS lookup must succeed");
      assert_eq!(addrs, vec![SocketAddr::new(IpAddr::V4(expected_ip), base_port + i as u16)]);
    }
  }

  #[tokio::test(flavor = "current_thread")]
  async fn ssrf_dns_cache_singleflight_coalesces_concurrent_cold_and_expired_misses() {
    let resolve_calls = Arc::new(AtomicUsize::new(0));
    let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let (calls_r, started_r, release_r) = (Arc::clone(&resolve_calls), Mutex::new(Some(started_tx)), Arc::new(Mutex::new(release_rx)));
    let cold_ip = Ipv4Addr::new(93, 184, 216, 34);

    let cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 16, ttl: Duration::from_secs(60) }, move |host, _| {
      assert_eq!(host, "singleflight.cordis.test");
      calls_r.fetch_add(1, Ordering::SeqCst);
      if let Some(tx) = started_r.lock().unwrap().take() {
        let _ = tx.send(());
      }
      let _ = release_r.lock().unwrap().recv();
      Ok(vec![IpAddr::V4(cold_ip)])
    });

    run_singleflight_burst(&cache, |i| if i % 2 == 0 { "SingleFlight.Cordis.Test." } else { "singleflight.cordis.test" }, 8000, 16, started_rx, release_tx, cold_ip).await;
    assert_eq!(resolve_calls.load(Ordering::SeqCst), 1, "16 concurrent cold misses must coalesce into exactly 1 resolver invocation");
    assert_eq!(cache.resolve_host_port_with_loopback("singleflight.cordis.test", 443, false).await.unwrap(), vec!["93.184.216.34:443".parse().unwrap()]);
    assert_eq!(resolve_calls.load(Ordering::SeqCst), 1);

    let exp_calls = Arc::new(AtomicUsize::new(0));
    let (exp_started_tx, exp_started_rx) = tokio::sync::oneshot::channel::<()>();
    let (exp_release_tx, exp_release_rx) = mpsc::channel::<()>();
    let (exp_calls_r, exp_started_r, exp_release_r) = (Arc::clone(&exp_calls), Mutex::new(Some(exp_started_tx)), Arc::new(Mutex::new(exp_release_rx)));
    let exp_ip = Ipv4Addr::new(93, 184, 216, 35);

    let exp_cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 16, ttl: Duration::ZERO }, move |host, _| {
      assert_eq!(host, "expired.cordis.test");
      if exp_calls_r.fetch_add(1, Ordering::SeqCst) == 1 {
        if let Some(tx) = exp_started_r.lock().unwrap().take() {
          let _ = tx.send(());
        }
        let _ = exp_release_r.lock().unwrap().recv();
      }
      Ok(vec![IpAddr::V4(exp_ip)])
    });

    assert_eq!(exp_cache.resolve_host_port_with_loopback("expired.cordis.test", 80, false).await.unwrap(), vec!["93.184.216.35:80".parse().unwrap()]);
    assert_eq!(exp_calls.load(Ordering::SeqCst), 1);

    run_singleflight_burst(&exp_cache, |_| "expired.cordis.test", 9000, 12, exp_started_rx, exp_release_tx, exp_ip).await;
    assert_eq!(exp_calls.load(Ordering::SeqCst), 2, "12 concurrent expired misses must coalesce into 1 refresh lookup");
  }

  #[tokio::test(flavor = "current_thread")]
  async fn ssrf_dns_cache_singleflight_survives_leader_cancellation() {
    let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
    let (release_tx, release_rx) = mpsc::channel::<()>();
    let started_r = Mutex::new(Some(started_tx));
    let release_r = Arc::new(Mutex::new(release_rx));

    let cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 16, ttl: Duration::from_secs(60) }, move |_, _| {
      if let Some(tx) = started_r.lock().unwrap().take() {
        let _ = tx.send(());
      }
      let _ = release_r.lock().unwrap().recv();
      Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 36))])
    });

    let c1 = cache.clone();
    let c2 = cache.clone();
    let leader = tokio::spawn(async move { c1.resolve_host_port_with_loopback("cancel.cordis.test", 443, false).await });
    tokio::time::timeout(Duration::from_secs(2), started_rx).await.expect("leader must enter resolver").expect("leader started channel closed");

    let (joined_tx, joined_rx) = tokio::sync::oneshot::channel::<bool>();
    let follower = tokio::spawn(async move {
      let fut = c2.resolve_host_port_with_loopback("cancel.cordis.test", 8443, false);
      let mut fut = std::pin::pin!(fut);
      if let Some(res) = poll_until_pending(fut.as_mut()).await {
        let _ = joined_tx.send(false);
        return res;
      }
      let _ = joined_tx.send(true);
      fut.await
    });

    let suspended = tokio::time::timeout(Duration::from_secs(2), joined_rx).await.expect("follower must join singleflight before leader abort").expect("follower arrival channel closed");
    assert!(suspended, "follower must suspend on in-flight singleflight lookup");

    leader.abort();
    let _ = leader.await;

    release_tx.send(()).unwrap();
    let addrs = follower.await.unwrap().expect("follower must still receive resolved addresses after leader abort");
    assert_eq!(addrs, vec!["93.184.216.36:8443".parse().unwrap()]);
  }

  // ============================================================================
  // Two-phase DNS rebinding & HTTPS->HTTP downgrade credential stripping
  // ============================================================================

  #[tokio::test]
  async fn ssrf_dns_cache_two_phase_dns_rebinding_rejects_private_and_loopback_after_ttl() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let url = Url::parse("http://rebind.cordis.test:8080/resource").unwrap();

    let warm_calls = Arc::new(AtomicUsize::new(0));
    let warm_calls_r = Arc::clone(&warm_calls);
    let warm_cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 16, ttl: Duration::from_secs(60) }, move |host, _port| {
      assert_eq!(host, "rebind.cordis.test");
      warm_calls_r.fetch_add(1, Ordering::SeqCst);
      Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))])
    });
    let warm1 = warm_cache.resolve_url(&url).await.expect("warm phase 1 public IP resolution must succeed");
    assert_eq!(warm1, vec!["93.184.216.34:8080".parse().unwrap()]);
    assert_eq!(warm_calls.load(Ordering::SeqCst), 1);
    let warm2 = warm_cache.resolve_url(&url).await.expect("cached phase 1 lookup must succeed");
    assert_eq!(warm2, warm1);
    assert_eq!(warm_calls.load(Ordering::SeqCst), 1);

    let phase = Arc::new(AtomicUsize::new(0));
    let resolve_calls = Arc::new(AtomicUsize::new(0));
    let phase_r = Arc::clone(&phase);
    let calls_r = Arc::clone(&resolve_calls);

    let cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 16, ttl: Duration::ZERO }, move |host, _port| {
      assert_eq!(host, "rebind.cordis.test");
      calls_r.fetch_add(1, Ordering::SeqCst);
      match phase_r.load(Ordering::SeqCst) {
        0 => Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]),
        1 => Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        2 => Ok(vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))]),
        _ => Ok(vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]),
      }
    });

    let addrs1 = cache.resolve_url(&url).await.expect("phase 1 public IP resolution must succeed");
    assert_eq!(addrs1, vec!["93.184.216.34:8080".parse().unwrap()]);
    assert_eq!(cache.len(), 1);
    assert_eq!(resolve_calls.load(Ordering::SeqCst), 1);

    for (next_phase, ip) in [(1, Ipv4Addr::LOCALHOST), (2, Ipv4Addr::new(169, 254, 169, 254)), (3, Ipv4Addr::new(10, 0, 0, 1))] {
      phase.store(next_phase, Ordering::SeqCst);
      let err = cache.resolve_url(&url).await.expect_err("phase 2 rebinding must be rejected");
      assert_eq!(err, SsrfError::BlockedIp { host: "rebind.cordis.test".to_owned(), ip: IpAddr::V4(ip) });
      assert_eq!(resolve_calls.load(Ordering::SeqCst), next_phase + 1);
    }
  }

  #[tokio::test]
  async fn end_to_end_http_fetch_rejects_two_phase_dns_rebinding_to_local_listener() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let srv = spawn_http_server(|_req| async { (200, Vec::new(), b"secret".to_vec()) }).await;
    let local_port = srv.port();

    let phase = Arc::new(AtomicUsize::new(0));
    let phase_r = Arc::clone(&phase);
    let dns_cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 16, ttl: Duration::ZERO }, move |_host, _port| match phase_r.load(Ordering::SeqCst) {
      0 => Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]),
      _ => Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
    });

    let target_url = format!("http://rebind-e2e.cordis.test:{local_port}/internal");
    let parsed_url = Url::parse(&target_url).unwrap();

    let phase1_addrs = dns_cache.resolve_url(&parsed_url).await.expect("phase 1 resolution to public IP must succeed");
    assert_eq!(phase1_addrs, vec![format!("93.184.216.34:{local_port}").parse().unwrap()]);
    assert_eq!(dns_cache.len(), 1);

    let tcfg = NtexTransportConfig::new().workers(1).pool_limit(16).dns_cache(dns_cache);
    #[cfg(feature = "tls")]
    let tcfg = tcfg.tls(cordis_http::HttpTlsConfig::default());
    let transport = Arc::new(NtexHttpTransport::with_config(tcfg).expect("build transport with custom SsrfDnsCache"));
    let ctx = Context::new();
    let http = Http::register_with_transport(&ctx, HttpConfig::default(), transport).unwrap();

    phase.store(1, Ordering::SeqCst);

    let err = http.get(&target_url).block_private_ips(true).send().await.expect_err("phase 2 rebinding fetch to 127.0.0.1 must be blocked");
    assert_ssrf_blocked(&err);
    assert_eq!(srv.accepted_conns(), 0, "local listener must receive zero connections when DNS rebinding is blocked");

    ctx.fiber().dispose().await.unwrap();
  }

  #[cfg(feature = "tls")]
  mod tls_downgrade {
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};

    use cordis_core::Context;
    use cordis_http::{Http, HttpConfig, HttpTlsConfig, NtexHttpTransport, NtexTransportConfig, RedirectMode};

    use crate::common::spawn_http_server;
    use crate::common::tls_pki::{TEST_CA_CERT_PEM, build_default_tls_server_config, spawn_tls_raw_server};

    fn parse_http_headers(raw_head: &str) -> (String, HashMap<String, String>) {
      let mut lines = raw_head.lines();
      let path = lines.next().and_then(|line| line.split_whitespace().nth(1)).unwrap_or("/").to_owned();
      let mut headers = HashMap::new();
      for line in lines {
        if let Some((k, v)) = line.split_once(':') {
          headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_owned());
        }
      }
      (path, headers)
    }

    type CapturedRequests = Arc<Mutex<Vec<(String, HashMap<String, String>)>>>;

    #[tokio::test]
    async fn https_to_http_same_host_downgrade_strips_authorization_and_cookie() {
      let _tls_guard = crate::common::tls_cache_read_guard().await;
      let plain_captured: CapturedRequests = Arc::new(Mutex::new(Vec::new()));
      let plain_cap_srv = Arc::clone(&plain_captured);
      let plain_srv = spawn_http_server(move |req| {
        let cap = Arc::clone(&plain_cap_srv);
        async move {
          let flat: HashMap<String, String> = req.headers.into_iter().filter_map(|(k, v)| v.into_iter().next().map(|first| (k, first))).collect();
          cap.lock().unwrap().push((req.path, flat));
          (200, Vec::new(), b"downgraded-ok".to_vec())
        }
      })
      .await;
      let plain_port = plain_srv.port();

      let tls_captured: CapturedRequests = Arc::new(Mutex::new(Vec::new()));
      let tls_cap_srv = Arc::clone(&tls_captured);
      let tls_srv = spawn_tls_raw_server(build_default_tls_server_config(), move |stream| {
        let (mut buf, mut tmp) = (Vec::new(), [0u8; 4096]);
        let header_end = loop {
          match stream.read(&mut tmp) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
              buf.extend_from_slice(&tmp[..n]);
              if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                break pos;
              }
            }
          }
        };
        let (path, headers) = parse_http_headers(&String::from_utf8_lossy(&buf[..header_end]));
        tls_cap_srv.lock().unwrap().push((path.clone(), headers));
        let location = format!("http://127.0.0.1:{plain_port}/target");
        let extra = if path == "/set-secure-cookie-and-downgrade" { "Set-Cookie: secure_sess=top-secret-jar; Secure; Path=/\r\n" } else { "" };
        let resp = format!("HTTP/1.1 302 Found\r\n{extra}Location: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let _ = (stream.write_all(resp.as_bytes()), stream.flush());
      })
      .await;

      let tls = HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes());
      let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().tls(tls)).expect("build transport"));
      let ctx = Context::new();
      let http = Http::register_with_transport(&ctx, HttpConfig::default(), transport).unwrap();

      let resp = http
        .get(format!("https://127.0.0.1:{}/downgrade", tls_srv.port()))
        .redirect(RedirectMode::Follow)
        .header("authorization", "Bearer super-secret-token")
        .header("cookie", "sid=explicit-secret-cookie")
        .header("x-trace-id", "trace-123")
        .send()
        .await
        .expect("HTTPS->HTTP redirect must complete");
      assert_eq!((resp.status, resp.text().await.unwrap().as_str()), (200, "downgraded-ok"));

      {
        let (tls_reqs, plain_reqs) = (tls_captured.lock().unwrap(), plain_captured.lock().unwrap());
        assert_eq!((tls_reqs.len(), tls_reqs[0].0.as_str()), (1, "/downgrade"));
        for (k, expected) in [("authorization", Some("Bearer super-secret-token")), ("cookie", Some("sid=explicit-secret-cookie")), ("x-trace-id", Some("trace-123"))] {
          assert_eq!(tls_reqs[0].1.get(k).map(String::as_str), expected);
        }
        assert_eq!((plain_reqs.len(), plain_reqs[0].0.as_str()), (1, "/target"));
        for (k, expected) in [("authorization", None), ("cookie", None), ("x-trace-id", Some("trace-123"))] {
          assert_eq!(plain_reqs[0].1.get(k).map(String::as_str), expected);
        }
      }
      ctx.fiber().dispose().await.unwrap();
    }
  }

  #[tokio::test]
  async fn direct_ssrf_pins_validated_socket_addr_without_second_dns_lookup() {
    use crate::common::{read_http_request, spawn_raw_server};
    use std::sync::atomic::{AtomicUsize, Ordering};

    let _tls_guard = tls_cache_read_guard().await;
    let srv = spawn_raw_server(|mut sock| async move {
      let mut leftover = Vec::new();
      if let Some((_req_line, headers, _body)) = read_http_request(&mut sock, &mut leftover).await {
        let host = headers.iter().find(|(k, _)| k == "host").map(|(_, v)| v.as_str()).unwrap_or("");
        assert!(host.starts_with("pinned-direct.nonexistent.invalid:"), "Host header must preserve original hostname, got: {host}");
        let _ = crate::common::write_http_ok(&mut sock, b"direct-pinned-ok", false).await;
      }
    })
    .await;

    let lookups = Arc::new(AtomicUsize::new(0));
    let lookups_dns = Arc::clone(&lookups);
    let dns_cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig::default(), move |host, _| {
      assert_eq!(host, "pinned-direct.nonexistent.invalid");
      lookups_dns.fetch_add(1, Ordering::SeqCst);
      Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
    });

    let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).dns_cache(dns_cache)).unwrap());
    let ctx = Context::new();
    let http_cfg = HttpConfig { block_private_ips: Some(true), allow_loopback: Some(true), ..HttpConfig::default() };
    let http = Http::register_with_transport(&ctx, http_cfg, transport).unwrap();

    let url = format!("http://pinned-direct.nonexistent.invalid:{}/ok", srv.port());
    let body = http.get(url).send().await.unwrap().text().await.unwrap();
    assert_eq!(body, "direct-pinned-ok");
    assert_eq!(srv.accepted_conns(), 1);
    assert_eq!(lookups.load(Ordering::SeqCst), 1, "direct SSRF request must resolve once via SsrfDnsCache and dial the pinned SocketAddr");

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn allow_loopback_permits_loopback_hostnames_but_blocks_metadata_internal_and_local() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let resolve_calls = Arc::new(AtomicUsize::new(0));
    let calls_r = Arc::clone(&resolve_calls);
    let dns_cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 16, ttl: Duration::ZERO }, move |_host, _| {
      calls_r.fetch_add(1, Ordering::SeqCst);
      Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
    });

    // Metadata, *.internal, *.local, and empty hostnames must be rejected BEFORE DNS resolution
    // even when allow_loopback is true.
    for blocked in ["metadata.google.internal", "METADATA.GOOGLE.INTERNAL.", "foo.internal", "bar.baz.INTERNAL.", "printer.local", "PRINTER.LOCAL.", "", "."] {
      let err = dns_cache.resolve_and_validate(blocked, 80, true).await.expect_err(&format!("expected BlockedHostname for {blocked:?} with allow_loopback=true"));
      assert!(matches!(err, SsrfError::BlockedHostname { .. }), "expected BlockedHostname for {blocked:?}, got: {err:?}");
    }
    assert_eq!(resolve_calls.load(Ordering::SeqCst), 0, "blocked metadata/internal/local hostnames must be rejected before DNS resolution");

    // Loopback hostnames are permitted when allow_loopback is true.
    for allowed in ["localhost", "LOCALHOST.", "sub.localhost", "a.b.LOCALHOST."] {
      let addrs = dns_cache.resolve_and_validate(allowed, 80, true).await.unwrap_or_else(|e| panic!("expected {allowed:?} to be permitted with allow_loopback=true, got: {e:?}"));
      assert_eq!(addrs, vec!["127.0.0.1:80".parse().unwrap()]);
    }
    assert_eq!(resolve_calls.load(Ordering::SeqCst), 4);

    // With allow_loopback=false, both loopback and metadata/internal/local hostnames are blocked.
    resolve_calls.store(0, Ordering::SeqCst);
    for blocked in ["localhost", "sub.localhost", "metadata.google.internal", "foo.internal", "printer.local"] {
      let err = dns_cache.resolve_and_validate(blocked, 80, false).await.expect_err(&format!("expected BlockedHostname for {blocked:?} with allow_loopback=false"));
      assert!(matches!(err, SsrfError::BlockedHostname { .. }), "expected BlockedHostname for {blocked:?}, got: {err:?}");
    }
    assert_eq!(resolve_calls.load(Ordering::SeqCst), 0);

    // End-to-end transport check with block_private_ips=true and allow_loopback=true.
    let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).dns_cache(dns_cache)).unwrap();
    for blocked_url in ["http://metadata.google.internal/latest/meta-data/", "http://METADATA.GOOGLE.INTERNAL./", "http://foo.internal/secret", "http://printer.local/status"] {
      assert_ssrf_blocked(&transport.fetch(Url::parse(blocked_url).unwrap(), direct_fetch_init(None, true, true, Some(true))).await.expect_err(&format!("expected SSRF rejection for {blocked_url}")));
    }
    assert_eq!(resolve_calls.load(Ordering::SeqCst), 0, "end-to-end blocked metadata/internal/local requests must not invoke DNS");
    transport.close();
  }

  #[tokio::test]
  async fn unpinned_keep_alive_pool_isolated_from_pinned_addrs_http() {
    let _tls_guard = tls_cache_read_guard().await;
    let (srv_a, srv_b) = (spawn_keep_alive_server("server-a").await, spawn_keep_alive_server("server-b").await);
    let url = Url::parse(&format!("http://127.0.0.1:{}/probe", srv_a.addr().port())).unwrap();

    let transport = single_worker_transport();
    assert_eq!(fetch_text(&transport, url.clone(), direct_fetch_init(None, false, false, Some(true))).await, "server-a");
    assert_eq!((srv_a.accepted_conns(), srv_a.total_reqs.load(Ordering::SeqCst)), (1, 1));

    assert_eq!(fetch_text(&transport, url.clone(), direct_fetch_init(Some(vec![srv_b.addr()]), false, false, Some(true))).await, "server-b");
    assert_eq!((srv_b.accepted_conns(), srv_b.total_reqs.load(Ordering::SeqCst), srv_a.total_reqs.load(Ordering::SeqCst)), (1, 1, 1));

    assert_eq!(fetch_text(&transport, url.clone(), direct_fetch_init(None, false, false, Some(true))).await, "server-a");
    assert_eq!((srv_a.accepted_conns(), srv_a.total_reqs.load(Ordering::SeqCst)), (1, 2));
    transport.close();

    let transport2 = single_worker_transport();
    assert_eq!(fetch_text(&transport2, url.clone(), direct_fetch_init(Some(vec![srv_b.addr()]), false, false, Some(true))).await, "server-b");
    assert_eq!(fetch_text(&transport2, url, direct_fetch_init(None, false, false, Some(true))).await, "server-a");
    transport2.close();
  }

  #[cfg(feature = "tls")]
  #[tokio::test]
  async fn unpinned_keep_alive_pool_isolated_from_pinned_addrs_tls() {
    use std::io::{Read, Write};

    use cordis_http::HttpTlsConfig;

    use crate::common::tls_pki::{TEST_CA_CERT_PEM, build_default_tls_server_config, spawn_tls_raw_server};

    let _tls_guard = tls_cache_read_guard().await;
    let spawn_tls_ka = |tag: &'static str| async move {
      spawn_tls_raw_server(build_default_tls_server_config(), move |stream| {
        let mut buf = [0u8; 4096];
        while let Ok(n @ 1..) = stream.read(&mut buf) {
          let wants_close = String::from_utf8_lossy(&buf[..n]).lines().any(|l| l.split_once(':').is_some_and(|(k, v)| k.eq_ignore_ascii_case("connection") && v.trim().eq_ignore_ascii_case("close")));
          let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: {}\r\n\r\n{tag}", tag.len(), if wants_close { "close" } else { "keep-alive" });
          if stream.write_all(resp.as_bytes()).is_err() || stream.flush().is_err() || wants_close {
            break;
          }
        }
      })
      .await
    };

    let (srv_a, srv_b) = (spawn_tls_ka("tls-server-a").await, spawn_tls_ka("tls-server-b").await);
    let url = Url::parse(&format!("https://127.0.0.1:{}/probe", srv_a.port())).unwrap();
    let tls = HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes());

    let transport_default = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).tls(tls.clone())).unwrap();
    assert_eq!(fetch_text(&transport_default, url.clone(), direct_fetch_init(None, false, false, Some(true))).await, "tls-server-a");
    assert_eq!(fetch_text(&transport_default, url.clone(), direct_fetch_init(Some(vec![srv_b.addr()]), false, false, Some(true))).await, "tls-server-b");
    assert_eq!(fetch_text(&transport_default, url.clone(), direct_fetch_init(None, false, false, Some(true))).await, "tls-server-a");
    transport_default.close();

    let transport_custom = single_worker_transport();
    let init_tls = |pin| {
      let mut init = direct_fetch_init(pin, false, false, Some(true));
      init.tls = Some(Arc::new(tls.clone()));
      init
    };
    assert_eq!(fetch_text(&transport_custom, url.clone(), init_tls(None)).await, "tls-server-a");
    assert_eq!(fetch_text(&transport_custom, url, init_tls(Some(vec![srv_b.addr()]))).await, "tls-server-b");
    transport_custom.close();
  }

  #[tokio::test]
  async fn worker_pin_table_expires_stale_binding_after_ttl_and_respects_active_requests() {
    use tokio::io::AsyncWriteExt;
    use tokio::sync::Notify;

    let _tls_guard = tls_cache_read_guard().await;
    let srv_a_reqs = Arc::new(AtomicUsize::new(0));
    let srv_a_reqs_inner = Arc::clone(&srv_a_reqs);
    let srv_a = crate::common::spawn_raw_server(move |mut sock| {
      let reqs = Arc::clone(&srv_a_reqs_inner);
      async move {
        let mut leftover = Vec::new();
        while crate::common::read_http_request(&mut sock, &mut leftover).await.is_some() {
          let close = reqs.fetch_add(1, Ordering::SeqCst) + 1 >= 2;
          if crate::common::write_http_ok(&mut sock, b"server-a", !close).await.is_err() || sock.flush().await.is_err() || close {
            break;
          }
        }
      }
    })
    .await;
    let srv_b = spawn_keep_alive_server("server-b").await;

    let pin_ttl = Duration::ZERO;
    let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).pin_ttl(pin_ttl)).unwrap();
    let url = Url::parse(&format!("http://rotated.cordis.invalid:{}/probe", srv_a.port())).unwrap();

    for (addr, expected, count) in [(srv_a.addr(), "server-a", 2), (srv_b.addr(), "server-b", 2)] {
      for _ in 0..count {
        assert_eq!(fetch_text(&transport, url.clone(), direct_fetch_init(Some(vec![addr]), false, false, Some(true))).await, expected);
      }
    }
    assert_eq!((srv_a.accepted_conns(), srv_a_reqs.load(Ordering::SeqCst)), (1, 2));
    assert_eq!((srv_b.accepted_conns(), srv_b.total_reqs.load(Ordering::SeqCst)), (1, 2));

    for _ in 0..3 {
      assert_eq!(fetch_text(&transport, url.clone(), direct_fetch_init(Some(vec![srv_b.addr()]), false, false, Some(true))).await, "server-b");
    }
    assert_eq!((srv_b.total_reqs.load(Ordering::SeqCst), srv_b.accepted_conns()), (5, 1));
    transport.close();

    // Active in-flight request on old IP stays isolated while new IP (srv_c) pools independently.
    let (entered, release) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
    let (entered_srv, release_srv) = (Arc::clone(&entered), Arc::clone(&release));
    let srv_slow = crate::common::spawn_raw_server(move |mut sock| {
      let (entered, release) = (Arc::clone(&entered_srv), Arc::clone(&release_srv));
      async move {
        let mut leftover = Vec::new();
        if crate::common::read_http_request(&mut sock, &mut leftover).await.is_some() {
          entered.notify_one();
          let _ = tokio::time::timeout(Duration::from_secs(2), release.notified()).await;
          let _ = crate::common::write_http_ok(&mut sock, b"slow-old", false).await;
        }
      }
    })
    .await;
    let srv_c = spawn_keep_alive_server("server-c").await;

    let transport_active = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).pin_ttl(Duration::ZERO)).unwrap());
    let active_url = Url::parse(&format!("http://active-rot.cordis.invalid:{}/probe", srv_slow.port())).unwrap();
    let (t_bg, u_bg, slow_addr) = (Arc::clone(&transport_active), active_url.clone(), srv_slow.addr());
    let in_flight = tokio::spawn(async move { fetch_text(&t_bg, u_bg, direct_fetch_init(Some(vec![slow_addr]), false, false, Some(true))).await });

    tokio::time::timeout(Duration::from_secs(2), entered.notified()).await.expect("in-flight request must reach old server");
    for _ in 0..2 {
      assert_eq!(fetch_text(&transport_active, active_url.clone(), direct_fetch_init(Some(vec![srv_c.addr()]), false, false, Some(true))).await, "server-c");
    }
    assert_eq!((srv_c.accepted_conns(), srv_c.total_reqs.load(Ordering::SeqCst)), (1, 2));

    release.notify_one();
    assert_eq!(in_flight.await.unwrap(), "slow-old");
    for _ in 0..2 {
      assert_eq!(fetch_text(&transport_active, active_url.clone(), direct_fetch_init(Some(vec![srv_c.addr()]), false, false, Some(true))).await, "server-c");
    }
    assert_eq!((srv_c.total_reqs.load(Ordering::SeqCst), srv_c.accepted_conns()), (4, 1));
    transport_active.close();
  }

  #[test]
  fn ip_range_ipv4_mapped_v6_and_network_parse_negative_boundaries() {
    use cordis_http::{IpRange, split_host_port};

    // IPv4-mapped IPv6 CIDR with prefix < 96 masks into native IPv6 space (::/80) and excludes IPv4 / IPv4-mapped inputs.
    let mapped_v6_80 = IpRange::parse("::ffff:10.0.0.0/80").expect("valid /80 IPv4-mapped IPv6 CIDR");
    assert_eq!(mapped_v6_80, IpRange::parse("::/80").expect("valid /80 native IPv6 CIDR"));
    assert!(mapped_v6_80.contains("::1".parse().unwrap()));
    assert!(mapped_v6_80.contains("0:0:0:0:0:1::1".parse().unwrap()));
    assert!(!mapped_v6_80.contains("::ffff:10.0.0.1".parse().unwrap()));
    assert!(!mapped_v6_80.contains("2001:db8::1".parse().unwrap()));
    assert!(!mapped_v6_80.contains("0:0:0:0:1::1".parse().unwrap()));
    assert!(!mapped_v6_80.contains("10.0.0.1".parse().unwrap()));

    // Canonical CIDR masking strips host bits across IPv4, IPv6, and IPv4-mapped IPv6 branches.
    assert_eq!(IpRange::parse("10.0.0.1/8"), IpRange::parse("10.0.0.0/8"));
    assert_eq!(IpRange::parse("10.0.0.1/0"), IpRange::parse("0.0.0.0/0"));
    assert_eq!(IpRange::parse("::ffff:10.0.0.1/104"), IpRange::parse("10.0.0.0/8"));
    assert_eq!(IpRange::parse("::ffff:10.0.0.1/96"), IpRange::parse("0.0.0.0/0"));
    assert_eq!(IpRange::parse("2001:db8::1/32"), IpRange::parse("2001:db8::/32"));
    assert_eq!(IpRange::parse("::ffff:10.0.0.0/8"), IpRange::parse("::/8"));

    // IPv4-mapped IPv6 CIDRs with prefix 96..=128 normalize to IPv4 and match both IPv4 and IPv4-mapped IPv6 inputs.
    let mapped_v6_96 = IpRange::parse("::ffff:10.0.0.0/96").expect("valid /96 IPv4-mapped IPv6 CIDR");
    assert!(mapped_v6_96.contains("10.0.0.1".parse().unwrap()));
    assert!(mapped_v6_96.contains("::ffff:10.0.0.1".parse().unwrap()));
    assert!(!mapped_v6_96.contains("::1".parse().unwrap()));

    let mapped_v6_104 = IpRange::parse("::ffff:10.0.0.0/104").expect("valid /104 IPv4-mapped IPv6 CIDR");
    assert!(mapped_v6_104.contains("10.0.0.1".parse().unwrap()));
    assert!(mapped_v6_104.contains("::ffff:10.0.0.1".parse().unwrap()));
    assert!(!mapped_v6_104.contains("11.0.0.1".parse().unwrap()));
    assert!(!mapped_v6_104.contains("::ffff:11.0.0.1".parse().unwrap()));

    let mapped_v6_128 = IpRange::parse("::ffff:10.0.0.1/128").expect("valid /128 IPv4-mapped IPv6 CIDR");
    assert!(mapped_v6_128.contains("10.0.0.1".parse().unwrap()));
    assert!(mapped_v6_128.contains("::ffff:10.0.0.1".parse().unwrap()));
    assert!(!mapped_v6_128.contains("10.0.0.2".parse().unwrap()));
    assert!(!mapped_v6_128.contains("::ffff:10.0.0.2".parse().unwrap()));

    // Invalid CIDR prefixes and out-of-range port boundaries return None.
    assert!(IpRange::parse("10.0.0.0/33").is_none());
    assert!(IpRange::parse("::1/129").is_none());
    assert!(split_host_port("host:65536").is_none());
  }
}

mod proxy {
  use std::collections::HashMap;
  use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::sync::{Arc, Mutex};
  use std::time::Duration;

  use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
  use bytes::Bytes;
  use cordis_core::Context;
  use cordis_http::{
    DnsCacheConfig, Http, HttpConfig, HttpError, HttpErrorCode, NtexHttpTransport, NtexTransportConfig, ProxyConfig, RedirectMode, RequestBody, RequestConfig, SsrfDnsCache, validate_http_config,
  };
  use futures_util::stream;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpStream;
  use tokio::sync::{Notify, mpsc};
  use url::Url;

  use crate::common::{
    assert_ssrf_blocked, http_client, http_default, read_chunked_wire_step, read_http_head, read_http_request, single_worker_http, single_worker_proxy_http, spawn_raw_server, spawn_raw_server_at,
    tls_cache_read_guard,
  };

  async fn get_text(http: &Http, url: &str) -> String {
    http.get(url).send().await.unwrap().text().await.unwrap()
  }

  fn assert_no_proxy(cfg: &ProxyConfig, bypassed: &[&str], proxied: &[&str]) {
    for url in bypassed {
      assert!(cfg.resolve_for(&Url::parse(url).unwrap()).unwrap().is_none(), "expected bypass for {url}");
    }
    for url in proxied {
      assert!(cfg.resolve_for(&Url::parse(url).unwrap()).unwrap().is_some(), "expected proxy for {url}");
    }
  }

  // ============================================================================
  // Proxy config, NoProxy matching & validation
  // ============================================================================

  #[test]
  fn validate_http_config_rejects_invalid_proxy() {
    let bad_url = HttpConfig::default().with_proxy(ProxyConfig::http("not a url"));
    let err = validate_http_config(&bad_url).unwrap_err();
    assert_eq!(err.path, "proxy.http_proxy");

    let bad_scheme = HttpConfig::default().with_proxy(ProxyConfig::https("socks5://user:supersecret@127.0.0.1:1080"));
    let err = validate_http_config(&bad_scheme).unwrap_err();
    assert_eq!(err.path, "proxy.https_proxy");
    assert!(!err.message.contains("supersecret"), "password leaked in validation error: {}", err.message);

    let bad_all_scheme = HttpConfig::default().with_proxy(ProxyConfig::all("ftp://127.0.0.1:21"));
    let err = validate_http_config(&bad_all_scheme).unwrap_err();
    assert_eq!(err.path, "proxy.all_proxy");

    let valid = HttpConfig::default().with_proxy(ProxyConfig::http("http://user:pass@127.0.0.1:8080").with_https_proxy("http://127.0.0.1:8443"));
    assert!(validate_http_config(&valid).is_ok());
  }

  #[test]
  fn proxy_config_from_env_and_scheme_precedence_and_redaction() {
    let _ = ProxyConfig::from_env();

    let env_map: HashMap<&str, &str> = HashMap::from([
      ("http_proxy", "http://alice:top-secret-pw@proxy-http.local:8080"),
      ("HTTPS_PROXY", "http://bob:https-secret@proxy-https.local:8443"),
      ("ALL_PROXY", "http://all-user:all-secret@proxy-all.local:9000"),
    ]);
    let cfg = ProxyConfig::from_env_with(|k| env_map.get(k).map(|v| (*v).to_owned()));
    assert_eq!(cfg.http_proxy.as_deref(), Some("http://alice:top-secret-pw@proxy-http.local:8080"));
    assert_eq!(cfg.https_proxy.as_deref(), Some("http://bob:https-secret@proxy-https.local:8443"));
    assert_eq!(cfg.all_proxy.as_deref(), Some("http://all-user:all-secret@proxy-all.local:9000"));

    let dbg = format!("{cfg:?}");
    assert!(!dbg.contains("top-secret-pw"), "http_proxy password leaked in Debug: {dbg}");
    assert!(!dbg.contains("https-secret"), "https_proxy password leaked in Debug: {dbg}");
    assert!(!dbg.contains("all-secret"), "all_proxy password leaked in Debug: {dbg}");

    let p_https = cfg.resolve_for(&Url::parse("https://external.example/").unwrap()).unwrap().unwrap();
    assert_eq!(p_https.host, "proxy-https.local");
    assert_eq!(p_https.port, 8443);
    assert!(!format!("{p_https:?}").contains("https-secret"));

    let p_http = cfg.resolve_for(&Url::parse("http://external.example/").unwrap()).unwrap().unwrap();
    assert_eq!(p_http.host, "proxy-http.local");
    assert_eq!(p_http.port, 8080);

    let fallback_only = ProxyConfig::all("http://proxy-all.local:9000");
    let p_fb = fallback_only.resolve_for(&Url::parse("https://external.example/").unwrap()).unwrap().unwrap();
    assert_eq!(p_fb.host, "proxy-all.local");
    assert_eq!(p_fb.port, 9000);
  }

  #[tokio::test]
  async fn http_config_extend_validation_and_is_empty() {
    let (_ctx, base) = http_default();
    let broken = base.extend(HttpConfig { base_url: Some("ftp://invalid.example".into()), ..HttpConfig::default() });
    let err = broken.request("/path", RequestConfig::new()).await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    assert!(err.message().contains("base_url"));
    let ok_resp = broken.request("data:text/plain,ok", RequestConfig::new().base_url("http://valid.example")).await.unwrap();
    assert_eq!(ok_resp.text().await.unwrap(), "ok");

    assert!(HttpConfig::default().is_empty());
    assert!(!HttpConfig { timeout: Some(100), ..HttpConfig::default() }.is_empty());
  }

  // ============================================================================
  // Forward HTTP proxy, redirects, IPv6 & HTTPS CONNECT tunnels
  // ============================================================================

  #[tokio::test]
  async fn http_proxy_forwards_absolute_form_with_auth_body_and_no_proxy_bypass() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let origin_hits = Arc::new(AtomicUsize::new(0));
    let origin_hits_srv = Arc::clone(&origin_hits);
    let origin_srv = spawn_raw_server(move |mut sock| {
      let hits = Arc::clone(&origin_hits_srv);
      async move {
        let mut leftover = Vec::new();
        let Some((req_line, _headers, body)) = read_http_request(&mut sock, &mut leftover).await else {
          return;
        };
        hits.fetch_add(1, Ordering::SeqCst);
        let payload = format!("origin:{req_line}:{}", String::from_utf8_lossy(&body));
        let frame = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{payload}\r\n0\r\n\r\n", payload.len());
        let _ = sock.write_all(frame.as_bytes()).await;
      }
    })
    .await;

    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let seen_req_lines: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let seen_proxy_auth: Arc<Mutex<Vec<Option<String>>>> = Arc::new(Mutex::new(Vec::new()));
    let (proxy_hits_srv, lines_srv, auth_srv) = (Arc::clone(&proxy_hits), Arc::clone(&seen_req_lines), Arc::clone(&seen_proxy_auth));
    let proxy_srv = spawn_raw_server(move |mut client_sock| {
      let (hits, lines, auths) = (Arc::clone(&proxy_hits_srv), Arc::clone(&lines_srv), Arc::clone(&auth_srv));
      async move {
        let mut leftover = Vec::new();
        let Some((req_line, headers, body)) = read_http_request(&mut client_sock, &mut leftover).await else {
          return;
        };
        hits.fetch_add(1, Ordering::SeqCst);
        lines.lock().unwrap().push(req_line.clone());
        let pauth = headers.iter().find(|(k, _)| k == "proxy-authorization").map(|(_, v)| v.clone());
        auths.lock().unwrap().push(pauth);

        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("GET");
        let target = parts.next().unwrap_or("/");
        let Ok(target_url) = Url::parse(target) else {
          let _ = client_sock.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
          return;
        };
        let upstream_addr = format!("{}:{}", target_url.host_str().unwrap(), target_url.port_or_known_default().unwrap());
        let mut upstream = TcpStream::connect(&upstream_addr).await.unwrap();
        let path_q = match target_url.query() {
          Some(q) => format!("{}?{q}", target_url.path()),
          None => target_url.path().to_owned(),
        };
        let mut out = format!("{method} {path_q} HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n");
        if !body.is_empty() {
          out.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        out.push_str("\r\n");
        upstream.write_all(out.as_bytes()).await.unwrap();
        if !body.is_empty() {
          upstream.write_all(&body).await.unwrap();
        }
        let mut resp_bytes = Vec::new();
        upstream.read_to_end(&mut resp_bytes).await.unwrap();
        let _ = client_sock.write_all(&resp_bytes).await;
      }
    })
    .await;

    let (_ctx, http) = http_client(HttpConfig::default().with_proxy(ProxyConfig::http(format!("http://alice%40corp:p%3Ass@127.0.0.1:{}", proxy_srv.port()))));

    let target_get = origin_srv.url_for("/hello?x=1");
    assert_eq!(get_text(&http, &target_get).await, "origin:GET /hello?x=1 HTTP/1.1:");
    assert_eq!(proxy_hits.load(Ordering::SeqCst), 1);
    assert_eq!(seen_req_lines.lock().unwrap()[0], format!("GET {target_get} HTTP/1.1"));
    let expected_auth = format!("Basic {}", BASE64_STANDARD.encode("alice@corp:p:ss"));
    assert_eq!(seen_proxy_auth.lock().unwrap()[0].as_deref(), Some(expected_auth.as_str()));

    let target_post = origin_srv.url_for("/submit");
    let post_body = http.post(&target_post).body("payload-123").send().await.unwrap().text().await.unwrap();
    assert_eq!(post_body, "origin:POST /submit HTTP/1.1:payload-123");
    assert_eq!(proxy_hits.load(Ordering::SeqCst), 2);
    assert_eq!(origin_hits.load(Ordering::SeqCst), 2);
  }

  #[tokio::test]
  async fn proxy_redirect_strips_auth_and_preserves_ssrf() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let origin_b_seen_pauth = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
    let origin_b_seen_srv = Arc::clone(&origin_b_seen_pauth);
    let origin_b_srv = spawn_raw_server(move |mut sock| {
      let seen = Arc::clone(&origin_b_seen_srv);
      async move {
        let mut leftover = Vec::new();
        let Some((_, headers, _)) = read_http_request(&mut sock, &mut leftover).await else {
          return;
        };
        let pauth = headers.iter().find(|(k, _)| k == "proxy-authorization").map(|(_, v)| v.clone());
        seen.lock().unwrap().push(pauth);
        let _ = crate::common::write_http_ok(&mut sock, b"origin-b", false).await;
      }
    })
    .await;

    let redirect_target = origin_b_srv.url_for("/final");
    let origin_a_srv = spawn_raw_server(move |mut sock| {
      let loc = redirect_target.clone();
      async move {
        let mut leftover = Vec::new();
        let Some(_) = read_http_request(&mut sock, &mut leftover).await else {
          return;
        };
        let resp = format!("HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        let _ = sock.write_all(resp.as_bytes()).await;
      }
    })
    .await;

    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let proxy_hits_srv = Arc::clone(&proxy_hits);
    let proxy_srv = spawn_raw_server(move |mut client_sock| {
      let hits = Arc::clone(&proxy_hits_srv);
      async move {
        let mut leftover = Vec::new();
        let Some((req_line, _, _)) = read_http_request(&mut client_sock, &mut leftover).await else {
          return;
        };
        hits.fetch_add(1, Ordering::SeqCst);
        let target = req_line.split_whitespace().nth(1).unwrap_or("");
        let target_url = Url::parse(target).unwrap();
        let upstream_addr = format!("{}:{}", target_url.host_str().unwrap(), target_url.port_or_known_default().unwrap());
        let mut upstream = TcpStream::connect(&upstream_addr).await.unwrap();
        let out = format!("GET {} HTTP/1.1\r\nHost: {upstream_addr}\r\nConnection: close\r\n\r\n", target_url.path());
        upstream.write_all(out.as_bytes()).await.unwrap();
        let mut resp_bytes = Vec::new();
        upstream.read_to_end(&mut resp_bytes).await.unwrap();
        let _ = client_sock.write_all(&resp_bytes).await;
      }
    })
    .await;

    let proxy_cfg = ProxyConfig::http(format!("http://user:pw@127.0.0.1:{}", proxy_srv.port()));
    let (_ctx, http) = http_client(HttpConfig::default().with_proxy(proxy_cfg.clone()));

    let body = http.get(origin_a_srv.url_for("/start")).header("proxy-authorization", "Basic explicit-header").redirect(RedirectMode::Follow).send().await.unwrap().text().await.unwrap();
    assert_eq!(body, "origin-b");
    assert_eq!(proxy_hits.load(Ordering::SeqCst), 2, "both hops should go through proxy");
    assert_eq!(origin_b_seen_pauth.lock().unwrap().as_slice(), &[None], "proxy-authorization must be stripped on cross-host redirect");

    assert_ssrf_blocked(&http.request(&origin_a_srv.url_for("/start"), RequestConfig::new().block_private_ips(true).proxy(proxy_cfg)).await.unwrap_err());
    assert_eq!(proxy_hits.load(Ordering::SeqCst), 2, "SSRF-blocked request must not touch proxy");
  }

  #[tokio::test]
  async fn ipv6_http_proxy_url_strips_brackets_and_forwards_requests() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let parsed = cordis_http::ResolvedProxy::from_url("http://[::1]:8080").expect("IPv6 proxy URL must parse");
    assert_eq!(parsed.host, "::1", "IPv6 proxy host must strip surrounding brackets");
    assert_eq!(parsed.port, 8080);

    let seen_req_line = Arc::new(Mutex::new(String::new()));
    let seen_srv = Arc::clone(&seen_req_line);
    let proxy_srv = spawn_raw_server_at("[::1]:0", move |mut sock| {
      let seen = Arc::clone(&seen_srv);
      async move {
        let mut leftover = Vec::new();
        let Some((req_line, _headers, _body)) = read_http_request(&mut sock, &mut leftover).await else {
          return;
        };
        *seen.lock().unwrap() = req_line;
        let body = b"via-ipv6-proxy";
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
        let _ = sock.write_all(resp.as_bytes()).await;
        let _ = sock.write_all(body).await;
        let _ = sock.flush().await;
      }
    })
    .await
    .expect("failed to bind IPv6 loopback [::1]:0 for proxy test");
    let proxy_port = proxy_srv.port();
    let proxy_url = format!("http://[::1]:{proxy_port}");

    let resolved = cordis_http::ResolvedProxy::from_url(&proxy_url).expect("IPv6 proxy URL must parse");
    assert_eq!(resolved.host, "::1", "IPv6 proxy host must strip surrounding brackets");
    assert_eq!(resolved.port, proxy_port);

    let ctx = Context::new();
    let http = Http::register(&ctx, HttpConfig::default().with_proxy(ProxyConfig::http(proxy_url))).unwrap();
    let text = http.get("http://example.invalid/ipv6-check").send().await.expect("IPv6 proxy request must succeed").text().await.unwrap();
    assert_eq!(text, "via-ipv6-proxy");
    assert_eq!(*seen_req_line.lock().unwrap(), "GET http://example.invalid/ipv6-check HTTP/1.1");

    ctx.fiber().dispose().await.unwrap();
  }

  #[cfg(feature = "tls")]
  mod https_connect_tests {
    use std::io::{Read, Write};

    use cordis_http::HttpTlsConfig;

    use super::*;
    use crate::common::tls_pki::{TEST_CA_CERT_PEM, build_default_tls_server_config, spawn_tls_raw_server};

    #[tokio::test]
    async fn https_connect_tunnel_over_rustls_and_non_200_error_redaction() {
      let _tls_guard = crate::common::tls_cache_read_guard().await;
      let origin_saw_pauth = Arc::new(AtomicUsize::new(0));
      let origin_saw_srv = Arc::clone(&origin_saw_pauth);

      let origin_srv = spawn_tls_raw_server(build_default_tls_server_config(), move |stream| {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 2048];
        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
          let Ok(n) = stream.read(&mut tmp) else {
            return;
          };
          if n == 0 {
            return;
          }
          buf.extend_from_slice(&tmp[..n]);
        }
        if String::from_utf8_lossy(&buf).to_ascii_lowercase().contains("proxy-authorization") {
          origin_saw_srv.fetch_add(1, Ordering::SeqCst);
        }
        let _ = stream.write_all(&crate::common::http_ok_response(b"tunnel-ok!", false));
        let _ = stream.flush();
      })
      .await;

      let expected_auth = format!("Basic {}", BASE64_STANDARD.encode("proxyuser:very-secret-pass"));
      let connect_count = Arc::new(AtomicUsize::new(0));
      let connect_count_srv = Arc::clone(&connect_count);

      let proxy_srv = spawn_raw_server(move |mut client_sock| {
        let exp_auth = expected_auth.clone();
        let cnt = Arc::clone(&connect_count_srv);
        async move {
          let mut leftover = Vec::new();
          let Some((req_line, headers, _)) = read_http_request(&mut client_sock, &mut leftover).await else {
            return;
          };
          let mut parts = req_line.split_whitespace();
          let method = parts.next().unwrap_or("");
          let authority = parts.next().unwrap_or("");
          if method != "CONNECT" {
            let _ = client_sock.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n").await;
            return;
          }
          let got_auth = headers.iter().find(|(k, _)| k == "proxy-authorization").map(|(_, v)| v.as_str());
          if got_auth != Some(exp_auth.as_str()) {
            let _ = client_sock.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n").await;
            return;
          }
          let Ok(mut upstream) = TcpStream::connect(authority).await else {
            let _ = client_sock.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n").await;
            return;
          };
          cnt.fetch_add(1, Ordering::SeqCst);
          let _ = client_sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await;
          let _ = tokio::io::copy_bidirectional(&mut client_sock, &mut upstream).await;
        }
      })
      .await;

      let tls = HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes());
      let ctx = Context::new();
      let http = Http::register(&ctx, HttpConfig::default().with_tls(tls.clone()).with_proxy(ProxyConfig::https(format!("http://proxyuser:very-secret-pass@127.0.0.1:{}", proxy_srv.port())))).unwrap();

      let text = http.get(format!("https://127.0.0.1:{}/secure", origin_srv.port())).send().await.unwrap().text().await.unwrap();
      assert_eq!(text, "tunnel-ok!");
      assert_eq!(connect_count.load(Ordering::SeqCst), 1);
      assert_eq!(origin_saw_pauth.load(Ordering::SeqCst), 0, "Proxy-Authorization must not be leaked to HTTPS origin");

      let bad_http = http.extend(HttpConfig::default().with_tls(tls).with_proxy(ProxyConfig::https(format!("http://proxyuser:wrong-secret-pass@127.0.0.1:{}", proxy_srv.port()))));
      let err = bad_http.get(format!("https://127.0.0.1:{}/secure", origin_srv.port())).send().await.unwrap_err();
      assert_eq!(err.code(), Some(HttpErrorCode::NetworkError));
      assert!(err.message().contains("407"), "expected 407 in error message: {}", err.message());
      assert!(!err.message().contains("wrong-secret-pass"), "proxy password leaked in CONNECT error: {}", err.message());
    }

    #[tokio::test]
    async fn concurrent_https_proxy_connect_errors_are_isolated_per_request() {
      let _tls_guard = crate::common::tls_cache_read_guard().await;
      let stall_entered = Arc::new(Notify::new());
      let stall_entered_srv = Arc::clone(&stall_entered);

      let proxy_srv = spawn_raw_server(move |mut client_sock| {
        let gate = Arc::clone(&stall_entered_srv);
        async move {
          let mut leftover = Vec::new();
          let Some((req_line, _headers, _)) = read_http_request(&mut client_sock, &mut leftover).await else {
            return;
          };
          let mut parts = req_line.split_whitespace();
          let method = parts.next().unwrap_or("");
          let authority = parts.next().unwrap_or("");
          if method != "CONNECT" {
            let _ = client_sock.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n").await;
            return;
          }
          if authority.starts_with("stall-target.invalid:") {
            gate.notify_one();
            futures_util::future::pending::<()>().await;
          } else {
            gate.notified().await;
            let _ = client_sock.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n").await;
            let _ = client_sock.flush().await;
          }
        }
      })
      .await;

      let (ctx, http) = single_worker_http(HttpConfig::default().with_proxy(ProxyConfig::https(format!("http://proxyuser:secret-concurrent-pass@127.0.0.1:{}", proxy_srv.port()))));

      let stall_req = http.request("https://stall-target.invalid:8443/slow", RequestConfig::new().connect_timeout(120).headers_timeout(120));
      let deny_req = http.request("https://deny-target.invalid:8443/denied", RequestConfig::new().headers_timeout(5_000));
      let (stall_res, deny_res) = tokio::join!(stall_req, deny_req);

      let stall_err = stall_res.expect_err("stalling CONNECT request must time out");
      assert_eq!(stall_err.code(), Some(HttpErrorCode::Timeout), "stalling request must stay Timeout, got: {stall_err:?}");
      assert!(!stall_err.message().contains("407"), "timeout error must not inherit sibling 407 status: {}", stall_err.message());
      assert!(!stall_err.message().contains("deny-target.invalid"), "timeout error must not leak sibling target host: {}", stall_err.message());
      assert!(!stall_err.message().contains("secret-concurrent-pass"), "timeout error must not leak proxy credentials: {}", stall_err.message());

      let deny_err = deny_res.expect_err("407 CONNECT request must fail with NetworkError");
      assert_eq!(deny_err.code(), Some(HttpErrorCode::NetworkError), "407 request must be NetworkError, got: {deny_err:?}");
      assert!(deny_err.message().contains("407"), "expected 407 in CONNECT error: {}", deny_err.message());
      assert!(deny_err.message().contains("deny-target.invalid:8443"), "expected own target authority in 407 error: {}", deny_err.message());
      assert!(!deny_err.message().contains("stall-target.invalid"), "407 error must not leak sibling target host: {}", deny_err.message());
      assert!(!deny_err.message().contains("secret-concurrent-pass"), "407 error must not leak proxy credentials: {}", deny_err.message());

      ctx.fiber().dispose().await.unwrap();
    }
  }

  // ============================================================================
  // Proxy SSRF pinning, chunked streaming & keep-alive pool invariants
  // ============================================================================

  #[tokio::test]
  async fn proxy_ssrf_pins_http_absolute_form_and_https_connect_and_blocks_rebinding() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let observed = Arc::new(Mutex::new(Vec::<(String, Option<String>)>::new()));
    let observed_srv = Arc::clone(&observed);

    let proxy_srv = spawn_raw_server(move |mut sock| {
      let obs = Arc::clone(&observed_srv);
      async move {
        let mut buf = Vec::new();
        let Some((req_line, headers, _)) = read_http_request(&mut sock, &mut buf).await else {
          return;
        };
        let host_hdr = headers.iter().find(|(k, _)| k == "host").map(|(_, v)| v.clone());
        obs.lock().unwrap().push((req_line.clone(), host_hdr));
        if req_line.starts_with("CONNECT ") {
          let _ = sock.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await;
        } else if req_line.contains("rebind.example") {
          let _ = crate::common::write_http_ok(&mut sock, b"INTERNAL_CANARY_TOKEN", false).await;
        } else {
          let _ = crate::common::write_http_ok(&mut sock, b"pinned-ok", false).await;
        }
      }
    })
    .await;

    let dns_cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig::default(), |host, _| match host {
      "rebind.example" => Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]),
      "v6.example" => Ok(vec![IpAddr::V6(Ipv6Addr::new(0x2606, 0x2800, 0x0220, 0x0001, 0, 0, 0, 1))]),
      "other.example" => Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 35))]),
      _ => Err("unknown host".to_owned()),
    });

    let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).dns_cache(dns_cache)).unwrap());
    let ctx = Context::new();
    let http_cfg = HttpConfig { block_private_ips: Some(true), allow_loopback: Some(true), proxy: Some(ProxyConfig::all(proxy_srv.url())), ..HttpConfig::default() };
    let http = Http::register_with_transport(&ctx, http_cfg, transport).unwrap();

    let body = http.request("http://rebind.example/secret", RequestConfig::new().block_private_ips(true)).await.unwrap().text().await.unwrap();
    assert_eq!(body, "pinned-ok");

    let body = http.request("http://rebind.example:8080/secret?k=1", RequestConfig::new().block_private_ips(true)).await.unwrap().text().await.unwrap();
    assert_eq!(body, "pinned-ok");

    let body = http.request("http://v6.example/v6", RequestConfig::new().block_private_ips(true)).await.unwrap().text().await.unwrap();
    assert_eq!(body, "pinned-ok");

    #[cfg(feature = "tls")]
    {
      let err1 = http.request("https://rebind.example/secret", RequestConfig::new().block_private_ips(true)).await.unwrap_err();
      assert_eq!(err1.code(), Some(HttpErrorCode::NetworkError));
      let err2 = http.request("https://v6.example:8443/v6", RequestConfig::new().block_private_ips(true)).await.unwrap_err();
      assert_eq!(err2.code(), Some(HttpErrorCode::NetworkError));
      let err3 = http.request("https://other.example/x", RequestConfig::new().block_private_ips(true)).await.unwrap_err();
      assert_eq!(err3.code(), Some(HttpErrorCode::NetworkError));
    }

    let unpinned_body = http.request("http://rebind.example/open", RequestConfig::new().block_private_ips(false)).await.unwrap().text().await.unwrap();
    assert_eq!(unpinned_body, "INTERNAL_CANARY_TOKEN");

    let obs = observed.lock().unwrap().clone();
    assert_eq!(obs[0], ("GET http://93.184.216.34/secret HTTP/1.1".into(), Some("rebind.example".into())));
    assert_eq!(obs[1], ("GET http://93.184.216.34:8080/secret?k=1 HTTP/1.1".into(), Some("rebind.example:8080".into())));
    assert_eq!(obs[2], ("GET http://[2606:2800:220:1::1]/v6 HTTP/1.1".into(), Some("v6.example".into())));
    #[cfg(feature = "tls")]
    {
      assert_eq!(obs[3], ("CONNECT 93.184.216.34:443 HTTP/1.1".into(), Some("93.184.216.34:443".into())));
      assert_eq!(obs[4], ("CONNECT [2606:2800:220:1::1]:8443 HTTP/1.1".into(), Some("[2606:2800:220:1::1]:8443".into())));
      assert_eq!(obs[5], ("CONNECT 93.184.216.35:443 HTTP/1.1".into(), Some("93.184.216.35:443".into())));
      assert_eq!(obs[6], ("GET http://rebind.example/open HTTP/1.1".into(), Some("rebind.example".into())));
    }
    #[cfg(not(feature = "tls"))]
    {
      assert_eq!(obs[3], ("GET http://rebind.example/open HTTP/1.1".into(), Some("rebind.example".into())));
    }
  }

  #[tokio::test]
  async fn proxy_chunked_streaming_rejects_oversized_chunk_immediately_without_buffering() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let release = Arc::new(Notify::new());
    let release_srv = Arc::clone(&release);

    let proxy_srv = spawn_raw_server(move |mut sock| {
      let release = Arc::clone(&release_srv);
      async move {
        let mut buf = Vec::new();
        let Some(_) = read_http_request(&mut sock, &mut buf).await else {
          return;
        };
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n200000\r\n").await;
        let _ = sock.write_all(&vec![b'a'; 64 * 1024]).await;
        let _ = sock.flush().await;
        release.notified().await;
      }
    })
    .await;

    let ctx = Context::new();
    let mut cfg = HttpConfig::default().with_proxy(ProxyConfig::http(proxy_srv.url()));
    cfg.max_body_bytes = Some(1024);
    let http = Http::register(&ctx, cfg).unwrap();

    let resp = http.get("http://example.test/large-chunk").send().await.unwrap();
    let err = tokio::time::timeout(Duration::from_secs(2), resp.bytes()).await.expect("must reject oversized chunk immediately without waiting for remainder").unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::DecodeError));

    release.notify_one();
  }

  #[tokio::test]
  async fn proxy_chunked_streaming_handles_multi_slice_chunks_over_64kib() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let first_chunk = vec![b'X'; 200 * 1024];
    let second_chunk = vec![b'Y'; 10 * 1024];
    let mut expected = Vec::with_capacity(first_chunk.len() + second_chunk.len());
    expected.extend_from_slice(&first_chunk);
    expected.extend_from_slice(&second_chunk);

    let c1 = Arc::new(first_chunk);
    let c2 = Arc::new(second_chunk);
    let proxy_srv = spawn_raw_server(move |mut sock| {
      let (c1, c2) = (Arc::clone(&c1), Arc::clone(&c2));
      async move {
        let mut buf = Vec::new();
        let Some(_) = read_http_request(&mut sock, &mut buf).await else {
          return;
        };
        let mut wire = Vec::new();
        wire.extend_from_slice(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
        wire.extend_from_slice(format!("{:x}\r\n", c1.len()).as_bytes());
        wire.extend_from_slice(&c1);
        wire.extend_from_slice(b"\r\n");
        wire.extend_from_slice(format!("{:x}\r\n", c2.len()).as_bytes());
        wire.extend_from_slice(&c2);
        wire.extend_from_slice(b"\r\n0\r\n\r\n");
        let _ = sock.write_all(&wire).await;
        let _ = sock.flush().await;
      }
    })
    .await;

    let ctx = Context::new();
    let mut cfg = HttpConfig::default().with_proxy(ProxyConfig::http(proxy_srv.url()));
    cfg.max_body_bytes = Some(256 * 1024);
    let http = Http::register(&ctx, cfg).unwrap();

    let got = http.get("http://example.test/multi-slice").send().await.unwrap().bytes().await.unwrap();
    assert_eq!(got.len(), expected.len());
    assert_eq!(got.as_ref(), expected.as_slice());
  }

  #[tokio::test]
  async fn proxy_http_keep_alive_reuses_connections_across_200_requests() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let total_reqs = Arc::new(AtomicUsize::new(0));
    let close_headers = Arc::new(AtomicUsize::new(0));
    let (r_srv, cl_srv) = (Arc::clone(&total_reqs), Arc::clone(&close_headers));

    let proxy_srv = spawn_raw_server(move |mut sock| {
      let (reqs, closes) = (Arc::clone(&r_srv), Arc::clone(&cl_srv));
      async move {
        let mut leftover = Vec::new();
        while let Some((_req_line, headers, _body)) = read_http_request(&mut sock, &mut leftover).await {
          reqs.fetch_add(1, Ordering::SeqCst);
          let has_close = headers.iter().any(|(k, v)| k == "connection" && v.eq_ignore_ascii_case("close"));
          if has_close {
            closes.fetch_add(1, Ordering::SeqCst);
            let _ = crate::common::write_http_ok(&mut sock, b"ok", false).await;
            break;
          }
          let _ = crate::common::write_http_ok_plain(&mut sock, b"ok").await;
        }
      }
    })
    .await;

    let ctx = Context::new();
    let mut cfg = HttpConfig::default().with_proxy(ProxyConfig::http(proxy_srv.url()));
    cfg.keep_alive = Some(true);
    let http = Http::register(&ctx, cfg).unwrap();

    for i in 0..200 {
      let body = http.get(format!("http://example.test/ka/{i}")).send().await.unwrap().text().await.unwrap();
      assert_eq!(body, "ok");
    }
    assert_eq!(total_reqs.load(Ordering::SeqCst), 200);
    assert!(proxy_srv.accepted_conns() <= 2, "expected <= 2 TCP connections (DEFAULT_WORKERS), got {}", proxy_srv.accepted_conns());
    assert_eq!(close_headers.load(Ordering::SeqCst), 0, "expected zero connection: close headers with keep_alive=true");

    let before_conns = proxy_srv.accepted_conns();
    let no_ka_http = http.extend(HttpConfig { keep_alive: Some(false), ..HttpConfig::default() });
    for i in 0..4 {
      let body = no_ka_http.get(format!("http://example.test/noka/{i}")).send().await.unwrap().text().await.unwrap();
      assert_eq!(body, "ok");
    }
    assert_eq!(proxy_srv.accepted_conns() - before_conns, 4);
    assert_eq!(close_headers.load(Ordering::SeqCst), 4);

    let before_explicit = proxy_srv.accepted_conns();
    for i in 0..3 {
      let body = http.get(format!("http://example.test/explicit-close/{i}")).header("connection", "close").send().await.unwrap().text().await.unwrap();
      assert_eq!(body, "ok");
    }
    assert_eq!(proxy_srv.accepted_conns() - before_explicit, 3);
    assert_eq!(close_headers.load(Ordering::SeqCst), 7);
  }

  #[tokio::test]
  async fn proxy_http_stale_pooled_socket_retries_idempotent_only() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let conn_num = Arc::new(AtomicUsize::new(0));
    let conn_num_srv = Arc::clone(&conn_num);

    let proxy_srv = spawn_raw_server(move |mut sock| {
      let n = conn_num_srv.fetch_add(1, Ordering::SeqCst) + 1;
      async move {
        let mut leftover = Vec::new();
        let Some((req_line, _headers, body)) = read_http_request(&mut sock, &mut leftover).await else {
          return;
        };
        let payload = format!("conn{n}:{req_line}:{}", String::from_utf8_lossy(&body));
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{payload}", payload.len());
        let _ = sock.write_all(resp.as_bytes()).await;
        let _ = sock.flush().await;
        // Keep the pooled keep-alive socket open until the client actually starts reusing it,
        // then drop it immediately without a response to trigger a deterministic stale-socket disconnect.
        let mut peek = [0u8; 1];
        let _ = sock.read(&mut peek).await;
      }
    })
    .await;

    let (_ctx, http) = single_worker_proxy_http(proxy_srv.port());

    // 1. Seed the pool with a keep-alive connection.
    let b1 = http.get("http://example.test/one").send().await.unwrap().text().await.unwrap();
    assert!(b1.starts_with("conn1:GET http://example.test/one HTTP/1.1:"));

    // 2. Idempotent GET hits the stale pooled socket on conn1, retries once, and succeeds on conn2.
    let b2 = http.get("http://example.test/two").send().await.unwrap().text().await.unwrap();
    assert!(b2.starts_with("conn2:GET http://example.test/two HTTP/1.1:"));

    // 3. Non-idempotent POST hits the stale pooled socket on conn2 and must fail immediately without replaying.
    let err = http.post("http://example.test/three").body("payload-xyz").send().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::NetworkError));
    assert_eq!(conn_num.load(Ordering::SeqCst), 2, "POST must not open a third connection to replay on stale disconnect");
  }

  #[tokio::test]
  async fn direct_http_stale_socket_does_not_retry_non_idempotent_methods() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);

    let srv = spawn_raw_server(move |mut sock| {
      let hits = Arc::clone(&hits_srv);
      async move {
        let mut leftover = Vec::new();
        let Some((req_line, _headers, _body)) = read_http_request(&mut sock, &mut leftover).await else {
          return;
        };
        hits.fetch_add(1, Ordering::SeqCst);
        if req_line.starts_with("GET ") {
          // Respond with keep-alive and wait for the client to reuse the socket before dropping it.
          let _ = crate::common::write_http_ok_plain(&mut sock, b"ok").await;
          let _ = sock.flush().await;
          let mut peek = [0u8; 1];
          let _ = sock.read(&mut peek).await;
        } else {
          // If a non-idempotent request ever reaches a fresh connection, respond 200 so the test catches replay.
          let _ = crate::common::write_http_ok(&mut sock, b"replayed", false).await;
        }
      }
    })
    .await;

    for method in ["POST", "PATCH"] {
      hits.store(0, Ordering::SeqCst);
      let (_ctx, http) = single_worker_http(HttpConfig::default());

      assert_eq!(get_text(&http, &srv.url_for("/seed")).await, "ok");
      assert_eq!(hits.load(Ordering::SeqCst), 1);

      let err = http.request_builder(method, srv.url_for("/mutate")).body("side-effect").send().await.unwrap_err();
      assert_eq!(err.code(), Some(HttpErrorCode::NetworkError), "{method} must fail with NetworkError on stale disconnect");
      assert_eq!(hits.load(Ordering::SeqCst), 1, "{method} must not replay onto a fresh connection");
    }
  }

  #[tokio::test]
  async fn direct_http_stale_socket_retries_all_rfc9110_idempotent_methods() {
    let _tls_guard = tls_cache_read_guard().await;
    let srv = spawn_raw_server(move |mut sock| async move {
      let mut leftover = Vec::new();
      let Some((req_line, _headers, _body)) = read_http_request(&mut sock, &mut leftover).await else {
        return;
      };
      let resp = if req_line.starts_with("HEAD ") { "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n" } else { "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok" };
      let _ = sock.write_all(resp.as_bytes()).await;
      let _ = sock.flush().await;
      let mut peek = [0u8; 1];
      let _ = sock.read(&mut peek).await;
    })
    .await;

    let (_ctx, http) = single_worker_http(HttpConfig::default());

    // Seed pool.
    assert_eq!(http.get(srv.url_for("/seed")).send().await.unwrap().status, 200);

    // Every RFC 9110 idempotent method retries once on stale pooled socket and succeeds.
    for method in ["GET", "HEAD", "PUT", "DELETE", "OPTIONS", "TRACE"] {
      let mut builder = http.request_builder(method, srv.url_for("/idem"));
      if method == "PUT" {
        builder = builder.body("idempotent-body");
      }
      let resp = builder.send().await.unwrap_or_else(|e| panic!("{method} should retry stale socket: {e}"));
      assert_eq!(resp.status, 200, "unexpected status for {method}");
    }
  }

  #[tokio::test]
  async fn proxy_http_stream_body_never_reuses_stale_pooled_socket() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let conn_num = Arc::new(AtomicUsize::new(0));
    let conn_num_srv = Arc::clone(&conn_num);
    let conn1_closed = Arc::new(Notify::new());
    let conn1_closed_srv = Arc::clone(&conn1_closed);

    let proxy_srv = spawn_raw_server(move |mut sock| {
      let n = conn_num_srv.fetch_add(1, Ordering::SeqCst) + 1;
      let conn1_closed = Arc::clone(&conn1_closed_srv);
      async move {
        let mut leftover = Vec::new();
        let Some((req_line, headers, mut body)) = read_http_request(&mut sock, &mut leftover).await else {
          return;
        };
        let is_chunked = headers.iter().any(|(k, v)| k == "transfer-encoding" && v.eq_ignore_ascii_case("chunked"));
        if is_chunked {
          while let Some(Some(part)) = read_chunked_wire_step(&mut sock, &mut leftover).await {
            body.extend_from_slice(&part);
          }
        }
        let payload = format!("conn{n}:{req_line}:{}", String::from_utf8_lossy(&body));
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{payload}", payload.len());
        let _ = sock.write_all(resp.as_bytes()).await;
        let _ = sock.flush().await;
        let _ = sock.shutdown().await;
        drop(sock);
        if n == 1 {
          conn1_closed.notify_one();
        }
      }
    })
    .await;

    let (_ctx, http) = single_worker_proxy_http(proxy_srv.port());

    let b1 = http.get("http://example.test/prime").send().await.unwrap().text().await.unwrap();
    assert_eq!(b1, "conn1:GET http://example.test/prime HTTP/1.1:");

    tokio::time::timeout(Duration::from_secs(2), conn1_closed.notified()).await.expect("connection 1 should close promptly");

    let chunks = vec![Ok::<Bytes, HttpError>(Bytes::from_static(b"stream-")), Ok(Bytes::from_static(b"payload-ok"))];
    let b2 = http.post("http://example.test/upload").body(RequestBody::stream(stream::iter(chunks), Some("text/plain".into()))).send().await.unwrap().text().await.unwrap();
    assert_eq!(b2, "conn2:POST http://example.test/upload HTTP/1.1:stream-payload-ok");
  }

  #[tokio::test]
  async fn proxy_http_chunked_trailers_and_eof_and_dropped_stream_pool_invariants() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let proxy_srv = spawn_raw_server(|mut sock| async move {
      let mut leftover = Vec::new();
      while let Some((req_line, _headers, _body)) = read_http_request(&mut sock, &mut leftover).await {
        if req_line.contains("/trailers") {
          let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\nX-Checksum: abc123\r\nX-Trailer-Two: ok\r\n\r\n";
          if sock.write_all(wire).await.is_err() {
            break;
          }
        } else if req_line.contains("/after-trailers") {
          if crate::common::write_http_ok_plain(&mut sock, b"clean").await.is_err() {
            break;
          }
        } else if req_line.contains("/eof-body") {
          let _ = sock.write_all(b"HTTP/1.1 200 OK\r\n\r\neof-data").await;
          let _ = sock.shutdown().await;
          break;
        } else if req_line.contains("/dropped-stream") {
          let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\npart\r\n").await;
          let mut drain = [0u8; 64];
          let _ = sock.read(&mut drain).await;
          break;
        } else if crate::common::write_http_ok_plain(&mut sock, b"fresh").await.is_err() {
          break;
        }
      }
    })
    .await;

    let (_ctx, http) = single_worker_proxy_http(proxy_srv.port());

    let r1 = http.get("http://example.test/trailers").send().await.unwrap().text().await.unwrap();
    assert_eq!(r1, "hello world");
    let r2 = http.get("http://example.test/after-trailers").send().await.unwrap().text().await.unwrap();
    assert_eq!(r2, "clean");
    assert_eq!(proxy_srv.accepted_conns(), 1, "chunked response with trailers must drain cleanly and reuse socket");

    let r3 = http.get("http://example.test/eof-body").send().await.unwrap().text().await.unwrap();
    assert_eq!(r3, "eof-data");
    let conns_after_eof = proxy_srv.accepted_conns();
    let r4 = http.get("http://example.test/fresh-after-eof").send().await.unwrap().text().await.unwrap();
    assert_eq!(r4, "fresh");
    assert_eq!(proxy_srv.accepted_conns(), conns_after_eof + 1, "EOF-delimited socket must not be pooled");

    let conns_before_drop = proxy_srv.accepted_conns();
    let resp_dropped = http.get("http://example.test/dropped-stream").send().await.unwrap();
    drop(resp_dropped);
    let r5 = http.get("http://example.test/fresh-after-drop").send().await.unwrap().text().await.unwrap();
    assert_eq!(r5, "fresh");
    assert!(proxy_srv.accepted_conns() > conns_before_drop, "dropped streaming response must not return socket to pool");
  }

  #[tokio::test]
  async fn proxy_http_pool_never_reuses_101_or_connection_upgrade_sockets() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let proxy_srv = spawn_raw_server(|mut sock| async move {
      let mut leftover = Vec::new();
      while let Some((req_line, _headers, _body)) = read_http_request(&mut sock, &mut leftover).await {
        if req_line.contains("/ws") {
          let _ = sock.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n").await;
          let _ = sock.flush().await;
          let mut drain = [0u8; 64];
          let _ = sock.read(&mut drain).await;
          break;
        } else if req_line.contains("/after-101") {
          let _ = crate::common::write_http_ok_plain(&mut sock, b"after-101").await;
          let _ = sock.flush().await;
        } else if req_line.contains("/upgrade-200") {
          let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nConnection: keep-alive, upgrade\r\nUpgrade: h2c\r\nContent-Length: 2\r\n\r\nok").await;
          let _ = sock.flush().await;
        } else {
          let _ = crate::common::write_http_ok_plain(&mut sock, b"fresh").await;
          let _ = sock.flush().await;
        }
      }
    })
    .await;

    let (_ctx, http) = single_worker_proxy_http(proxy_srv.port());

    let r1 = http.get("http://example.test/ws").send().await.unwrap();
    assert_eq!(r1.status, 101);
    assert_eq!(proxy_srv.accepted_conns(), 1);

    let r2 = http.get("http://example.test/after-101").send().await.unwrap().text().await.unwrap();
    assert_eq!(r2, "after-101");
    assert_eq!(proxy_srv.accepted_conns(), 2, "101 Switching Protocols socket must never be pooled");

    let r3 = http.get("http://example.test/upgrade-200").send().await.unwrap().text().await.unwrap();
    assert_eq!(r3, "ok");
    assert_eq!(proxy_srv.accepted_conns(), 2);

    let r4 = http.get("http://example.test/after-upgrade").send().await.unwrap().text().await.unwrap();
    assert_eq!(r4, "fresh");
    assert_eq!(proxy_srv.accepted_conns(), 3, "Connection: upgrade socket must never be pooled");
  }

  #[tokio::test]
  async fn proxy_http_pool_rejects_conflicting_and_invalid_content_length_without_poisoning() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let proxy_srv = spawn_raw_server(|mut sock| async move {
      let mut leftover = Vec::new();
      while let Some((req_line, _headers, _body)) = read_http_request(&mut sock, &mut leftover).await {
        let resp: &[u8] = if req_line.contains("/conflict-dup") {
          b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 10\r\n\r\nPOISONDATA"
        } else if req_line.contains("/conflict-comma") {
          b"HTTP/1.1 200 OK\r\nContent-Length: 2, 5\r\n\r\n12345"
        } else if req_line.contains("/invalid-alpha") {
          b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\nhello"
        } else if req_line.contains("/invalid-plus") {
          b"HTTP/1.1 200 OK\r\nContent-Length: +2\r\n\r\nok"
        } else if req_line.contains("/same-dup") {
          b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nok"
        } else if req_line.contains("/after-dup") {
          b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nreused-ok"
        } else {
          b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nclean-ok"
        };
        if sock.write_all(resp).await.is_err() {
          break;
        }
        let _ = sock.flush().await;
      }
    })
    .await;

    let (_ctx, http) = single_worker_proxy_http(proxy_srv.port());

    let err1 = http.get("http://example.test/conflict-dup").send().await.unwrap_err();
    assert_eq!(err1.code(), Some(HttpErrorCode::NetworkError), "unexpected error: {err1}");
    let c1 = proxy_srv.accepted_conns();

    let clean = http.get("http://example.test/clean").send().await.unwrap().text().await.unwrap();
    assert_eq!(clean, "clean-ok");
    assert!(proxy_srv.accepted_conns() > c1, "conflicting Content-Length socket must be closed, not pooled");

    for path in ["/conflict-comma", "/invalid-alpha", "/invalid-plus", "/same-dup"] {
      let err = http.get(format!("http://example.test{path}")).send().await.unwrap_err();
      assert_eq!(err.code(), Some(HttpErrorCode::NetworkError), "unexpected error for {path}: {err}");
    }

    let clean2 = http.get("http://example.test/clean").send().await.unwrap().text().await.unwrap();
    assert_eq!(clean2, "clean-ok");
    let c_before_reuse = proxy_srv.accepted_conns();
    let reused = http.get("http://example.test/after-dup").send().await.unwrap().text().await.unwrap();
    assert_eq!(reused, "reused-ok");
    assert_eq!(proxy_srv.accepted_conns(), c_before_reuse, "valid Content-Length response should reuse pooled connection");
  }

  // ============================================================================
  // Proxy framing security
  // ============================================================================

  #[tokio::test]
  async fn proxy_http_rejects_te_cl_invalid_transfer_encoding_and_malformed_chunks() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let srv = spawn_raw_server(|mut sock| async move {
      let mut leftover = Vec::new();
      while let Some((req_line, _)) = read_http_head(&mut sock, &mut leftover).await {
        let resp: &[u8] = if req_line.contains("/te-cl") {
          b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
        } else if req_line.contains("/te-not-final") {
          b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
        } else if req_line.contains("/te-unknown") {
          b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nhello"
        } else if req_line.contains("/te-dup-chunked") {
          b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
        } else if req_line.contains("/bad-chunk-plus") {
          b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+5\r\nhello\r\n0\r\n\r\n"
        } else if req_line.contains("/bad-chunk-crlf") {
          b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX0\r\n\r\n"
        } else {
          b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nclean-ok"
        };
        if sock.write_all(resp).await.is_err() {
          break;
        }
        let _ = sock.flush().await;
      }
    })
    .await;

    let (_ctx, http) = single_worker_proxy_http(srv.port());

    for path in ["/te-cl", "/te-not-final", "/te-unknown", "/te-dup-chunked"] {
      let err = http.get(format!("http://example.test{path}")).send().await.unwrap_err();
      assert_eq!(err.code(), Some(HttpErrorCode::NetworkError), "path={path}, got: {err}");
      let conns_after_err = srv.accepted_conns();
      let clean = http.get("http://example.test/clean").send().await.unwrap().text().await.unwrap();
      assert_eq!(clean, "clean-ok");
      assert!(srv.accepted_conns() > conns_after_err, "path={path} socket must not be pooled");
    }

    for path in ["/bad-chunk-plus", "/bad-chunk-crlf"] {
      let resp = http.get(format!("http://example.test{path}")).send().await.unwrap();
      let err = resp.bytes().await.unwrap_err();
      assert_eq!(err.code(), Some(HttpErrorCode::NetworkError), "path={path}, got: {err}");
      let conns_after_err = srv.accepted_conns();
      let clean = http.get("http://example.test/clean").send().await.unwrap().text().await.unwrap();
      assert_eq!(clean, "clean-ok");
      assert!(srv.accepted_conns() > conns_after_err, "path={path} socket must not be pooled");
    }
  }

  #[tokio::test]
  async fn proxy_http_rejects_unbounded_1xx_informational_response_flood() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let srv = spawn_raw_server(|mut sock| async move {
      let mut leftover = Vec::new();
      while let Some((req_line, _)) = read_http_head(&mut sock, &mut leftover).await {
        if req_line.contains("/info-ok") {
          let wire = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
          if sock.write_all(wire).await.is_err() {
            break;
          }
        } else if req_line.contains("/info-flood") {
          for _ in 0..256 {
            if sock.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.is_err() {
              break;
            }
          }
          break;
        } else if crate::common::write_http_ok_plain(&mut sock, b"clean-ok").await.is_err() {
          break;
        }
        let _ = sock.flush().await;
      }
    })
    .await;

    let (_ctx, http) = single_worker_proxy_http(srv.port());

    let ok = http.get("http://example.test/info-ok").send().await.unwrap().text().await.unwrap();
    assert_eq!(ok, "ok");

    let err = tokio::time::timeout(Duration::from_secs(2), http.get("http://example.test/info-flood").send()).await.expect("1xx flood must be rejected promptly").unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::NetworkError), "unexpected error: {err}");

    let conns_after_flood = srv.accepted_conns();
    let clean = http.get("http://example.test/clean").send().await.unwrap().text().await.unwrap();
    assert_eq!(clean, "clean-ok");
    assert!(srv.accepted_conns() > conns_after_flood, "1xx-flooded socket must be closed, not pooled");
  }

  #[tokio::test]
  async fn proxy_http_rejects_unbounded_chunked_trailer_flood() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let srv = spawn_raw_server(|mut sock| async move {
      let mut leftover = Vec::new();
      while let Some((req_line, _)) = read_http_head(&mut sock, &mut leftover).await {
        if req_line.contains("/trailer-flood") {
          if sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n").await.is_err() {
            break;
          }
          for i in 0..512 {
            let line = format!("X-Flood-{i}: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n");
            if sock.write_all(line.as_bytes()).await.is_err() {
              break;
            }
          }
          break;
        } else if crate::common::write_http_ok_plain(&mut sock, b"clean-ok").await.is_err() {
          break;
        }
        let _ = sock.flush().await;
      }
    })
    .await;

    let (_ctx, http) = single_worker_proxy_http(srv.port());

    let resp = http.get("http://example.test/trailer-flood").send().await.unwrap();
    let err = tokio::time::timeout(Duration::from_secs(2), resp.bytes()).await.expect("trailer flood must be rejected promptly").unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::NetworkError), "unexpected error: {err}");

    let conns_after_flood = srv.accepted_conns();
    let clean = http.get("http://example.test/clean").send().await.unwrap().text().await.unwrap();
    assert_eq!(clean, "clean-ok");
    assert!(srv.accepted_conns() > conns_after_flood, "trailer-flooded socket must be closed, not pooled");
  }

  #[tokio::test]
  async fn proxy_http_stream_upload_caller_chunked_and_incremental_flushing() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let chunk1_seen = Arc::new(Notify::new());
    let chunk1_seen_srv = Arc::clone(&chunk1_seen);

    let srv = spawn_raw_server(move |mut sock| {
      let notify = Arc::clone(&chunk1_seen_srv);
      async move {
        let mut leftover = Vec::new();
        let Some((_req_line, headers)) = read_http_head(&mut sock, &mut leftover).await else {
          return;
        };
        let te_headers: Vec<&str> = headers.iter().filter(|(k, _)| k == "transfer-encoding").map(|(_, v)| v.as_str()).collect();
        assert_eq!(te_headers, vec!["chunked"], "expected single Transfer-Encoding: chunked header");

        let first = read_chunked_wire_step(&mut sock, &mut leftover).await.expect("expected chunk 1").expect("chunk 1 must be non-empty");
        assert_eq!(first, b"hello");
        notify.notify_one();

        let mut full = first;
        while let Some(part) = read_chunked_wire_step(&mut sock, &mut leftover).await.expect("valid chunked frame") {
          full.extend_from_slice(&part);
        }
        let body = format!("rx:{}", String::from_utf8_lossy(&full));
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
        let _ = sock.write_all(resp.as_bytes()).await;
        let _ = sock.flush().await;
      }
    })
    .await;

    let (_ctx, http) = single_worker_proxy_http(srv.port());

    for with_caller_te in [true, false] {
      let (tx, rx) = mpsc::unbounded_channel::<Result<Bytes, HttpError>>();
      let body_stream = stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|item| (item, rx)) });
      let http_client = http.clone();

      let send_task = tokio::spawn(async move {
        let mut req = http_client.post("http://example.test/stream-upload").body(RequestBody::stream(body_stream, Some("text/plain".into())));
        if with_caller_te {
          req = req.header("transfer-encoding", "chunked");
        }
        req.send().await.unwrap().text().await.unwrap()
      });

      tx.send(Ok(Bytes::from_static(b"hello"))).unwrap();
      tokio::time::timeout(Duration::from_secs(2), chunk1_seen.notified()).await.expect("proxy must receive chunk 1 incrementally before stream EOF");
      tx.send(Ok(Bytes::from_static(b" world"))).unwrap();
      drop(tx);

      let reply = tokio::time::timeout(Duration::from_secs(2), send_task).await.expect("upload response").unwrap();
      assert_eq!(reply, "rx:hello world");
    }

    let err_bad_te = http.post("http://example.test/bad-te").header("transfer-encoding", "gzip").body(RequestBody::stream(stream::empty(), None)).send().await.unwrap_err();
    assert_eq!(err_bad_te.code(), Some(HttpErrorCode::ConfigError));

    let err_te_cl =
      http.post("http://example.test/bad-te-cl").header("transfer-encoding", "chunked").header("content-length", "5").body(RequestBody::stream(stream::empty(), None)).send().await.unwrap_err();
    assert_eq!(err_te_cl.code(), Some(HttpErrorCode::ConfigError));

    let err_te_order = http.post("http://example.test/bad-te-order").header("transfer-encoding", "chunked, gzip").body(RequestBody::stream(stream::empty(), None)).send().await.unwrap_err();
    assert_eq!(err_te_order.code(), Some(HttpErrorCode::ConfigError));
  }

  #[tokio::test]
  async fn direct_and_proxy_http_strictly_reject_malformed_headers_and_framing() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let srv = spawn_raw_server(|mut sock| async move {
      let mut leftover = Vec::new();
      while let Some((req_line, _)) = read_http_head(&mut sock, &mut leftover).await {
        let resp: &[u8] = if req_line.contains("/missing-colon") {
          b"HTTP/1.1 200 OK\r\nBadHeaderWithoutColon\r\nContent-Length: 2\r\n\r\nok"
        } else if req_line.contains("/obs-fold-sp") {
          b"HTTP/1.1 200 OK\r\nX-Test: a\r\n folded\r\nContent-Length: 2\r\n\r\nok"
        } else if req_line.contains("/obs-fold-tab") {
          b"HTTP/1.1 200 OK\r\nX-Test: a\r\n\tfolded\r\nContent-Length: 2\r\n\r\nok"
        } else if req_line.contains("/te-cl-conflict") {
          b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\n"
        } else if req_line.contains("/cl-dup-conflict") {
          b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 5\r\n\r\nhello"
        } else {
          b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nclean-ok"
        };
        if sock.write_all(resp).await.is_err() {
          break;
        }
        let _ = sock.flush().await;
      }
    })
    .await;

    let (_direct_ctx, direct_http) = single_worker_http(HttpConfig::default());
    let (_proxy_ctx, proxy_http) = single_worker_proxy_http(srv.port());

    for (mode, http, base) in [("direct", &direct_http, srv.url()), ("proxy", &proxy_http, "http://example.test".to_owned())] {
      for path in ["/missing-colon", "/obs-fold-sp", "/obs-fold-tab", "/te-cl-conflict", "/cl-dup-conflict"] {
        let err = http.get(format!("{base}{path}")).send().await.unwrap_err();
        assert_eq!(err.code(), Some(HttpErrorCode::NetworkError), "mode={mode} path={path}, got: {err}");
        let conns_after_err = srv.accepted_conns();
        let clean = http.get(format!("{base}/clean")).send().await.unwrap().text().await.unwrap();
        assert_eq!(clean, "clean-ok");
        assert!(srv.accepted_conns() > conns_after_err, "mode={mode} path={path} socket must not be pooled");
      }
    }
  }

  #[tokio::test]
  async fn proxy_http_interim_100_continue_does_not_corrupt_body_containing_space_slash() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let (interim_sent, seen_req_lines) = (Arc::new(Notify::new()), Arc::new(Mutex::new(Vec::<String>::new())));
    let (interim_sent_srv, seen_req_lines_srv) = (Arc::clone(&interim_sent), Arc::clone(&seen_req_lines));
    let (chunk1, chunk2) = (b"part1 ", b"payload /not-a-path HTTP/1.1 /more");
    let expected_body: Vec<u8> = [chunk1.as_slice(), chunk2.as_slice()].concat();
    let expected_len = expected_body.len();

    let srv = spawn_raw_server(move |mut sock| {
      let (interim_sent_conn, seen_conn) = (Arc::clone(&interim_sent_srv), Arc::clone(&seen_req_lines_srv));
      async move {
        let mut leftover = Vec::new();
        while let Some((req_line, headers)) = read_http_head(&mut sock, &mut leftover).await {
          seen_conn.lock().unwrap().push(req_line.clone());
          if req_line.starts_with("POST ") {
            let cl: usize = headers.iter().find(|(k, _)| k == "content-length").and_then(|(_, v)| v.parse().ok()).expect("Content-Length header must be present");
            assert_eq!(cl, expected_len);
            let mut tmp = [0u8; 4096];
            while leftover.len() < chunk1.len() {
              let n = sock.read(&mut tmp).await.unwrap();
              assert!(n > 0, "unexpected EOF before chunk 1");
              leftover.extend_from_slice(&tmp[..n]);
            }
            sock.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.unwrap();
            sock.flush().await.unwrap();
            interim_sent_conn.notify_one();
            while leftover.len() < cl {
              let n = sock.read(&mut tmp).await.unwrap();
              assert!(n > 0, "unexpected EOF reading fixed body");
              leftover.extend_from_slice(&tmp[..n]);
            }
            let body1: Vec<u8> = leftover.drain(..cl).collect();
            crate::common::write_http_ok_plain(&mut sock, &body1).await.unwrap();
            sock.flush().await.unwrap();
          } else {
            crate::common::write_http_ok(&mut sock, b"next-ok", false).await.unwrap();
            sock.flush().await.unwrap();
            break;
          }
        }
      }
    })
    .await;

    let (_ctx, http) = single_worker_proxy_http(srv.port());
    let (tx, rx) = mpsc::unbounded_channel::<Result<Bytes, HttpError>>();
    let body_stream = stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|item| (item, rx)) });
    let http_client = http.clone();
    let send_task = tokio::spawn(async move {
      http_client
        .post("http://example.test/upload")
        .header("content-length", expected_len.to_string())
        .body(RequestBody::stream(body_stream, Some("text/plain".into())))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap()
    });

    tx.send(Ok(Bytes::from_static(chunk1))).unwrap();
    tokio::time::timeout(Duration::from_secs(2), interim_sent.notified()).await.expect("proxy must send 100 Continue");
    tx.send(Ok(Bytes::from_static(chunk2))).unwrap();
    drop(tx);

    let echoed = tokio::time::timeout(Duration::from_secs(2), send_task).await.expect("POST response").unwrap();
    assert_eq!(echoed.as_ref(), expected_body.as_slice(), "body containing \" /\" must arrive intact without origin injection");
    assert_eq!(http.get("http://example.test/after").send().await.unwrap().text().await.unwrap(), "next-ok");
    assert_eq!(*seen_req_lines.lock().unwrap(), vec!["POST http://example.test/upload HTTP/1.1", "GET http://example.test/after HTTP/1.1"]);
  }

  #[tokio::test]
  async fn proxy_http_interim_100_continue_does_not_corrupt_request_line_like_body() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let (interim_sent, seen_req_lines) = (Arc::new(Notify::new()), Arc::new(Mutex::new(Vec::<String>::new())));
    let (interim_sent_srv, seen_req_lines_srv) = (Arc::clone(&interim_sent), Arc::clone(&seen_req_lines));
    let chunk1 = b"prefix\r\n";
    let chunk2 = b"GET /injected HTTP/1.1\r\nHost: evil.test\r\n\r\n";
    let expected_body: Vec<u8> = [chunk1.as_slice(), chunk2.as_slice()].concat();
    let expected_len = expected_body.len();

    let srv = spawn_raw_server(move |mut sock| {
      let (interim_sent_conn, seen_conn) = (Arc::clone(&interim_sent_srv), Arc::clone(&seen_req_lines_srv));
      async move {
        let mut leftover = Vec::new();
        while let Some((req_line, headers)) = read_http_head(&mut sock, &mut leftover).await {
          seen_conn.lock().unwrap().push(req_line.clone());
          if req_line.starts_with("POST ") {
            let cl: usize = headers.iter().find(|(k, _)| k == "content-length").and_then(|(_, v)| v.parse().ok()).expect("Content-Length header must be present");
            assert_eq!(cl, expected_len);
            let mut tmp = [0u8; 4096];
            while leftover.len() < chunk1.len() {
              let n = sock.read(&mut tmp).await.unwrap();
              assert!(n > 0, "unexpected EOF before chunk 1");
              leftover.extend_from_slice(&tmp[..n]);
            }
            // Send 100 Continue while the POST body is still in flight.
            sock.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.unwrap();
            sock.flush().await.unwrap();
            interim_sent_conn.notify_one();
            while leftover.len() < cl {
              let n = sock.read(&mut tmp).await.unwrap();
              assert!(n > 0, "unexpected EOF reading fixed body");
              leftover.extend_from_slice(&tmp[..n]);
            }
            let body1: Vec<u8> = leftover.drain(..cl).collect();
            crate::common::write_http_ok(&mut sock, &body1, true).await.unwrap();
            sock.flush().await.unwrap();
          } else {
            crate::common::write_http_ok(&mut sock, b"next-ok", true).await.unwrap();
            sock.flush().await.unwrap();
          }
        }
      }
    })
    .await;

    let (_ctx, http) = single_worker_proxy_http(srv.port());
    let (tx, rx) = mpsc::unbounded_channel::<Result<Bytes, HttpError>>();
    let body_stream = stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|item| (item, rx)) });
    let http_client = http.clone();
    let send_task = tokio::spawn(async move {
      http_client
        .post("http://example.test/upload")
        .header("content-length", expected_len.to_string())
        .body(RequestBody::stream(body_stream, Some("text/plain".into())))
        .send()
        .await
        .unwrap()
        .bytes()
        .await
        .unwrap()
    });

    tx.send(Ok(Bytes::from_static(chunk1))).unwrap();
    tokio::time::timeout(Duration::from_secs(2), interim_sent.notified()).await.expect("proxy must send 100 Continue");
    tokio::task::yield_now().await;
    tx.send(Ok(Bytes::from_static(chunk2))).unwrap();
    drop(tx);

    let echoed = tokio::time::timeout(Duration::from_secs(2), send_task).await.expect("POST response").unwrap();
    assert_eq!(echoed.as_ref(), expected_body.as_slice(), "100 Continue mid-body must not cause ProxyOriginPrefix to rewrite GET /injected HTTP/1.1 inside body");

    // Also verify keep-alive reuse after a buffered POST whose body contains a request-line-like payload.
    let conns_before = srv.accepted_conns();
    let buffered_echo = http.post("http://example.test/upload-ka").body(expected_body.clone()).send().await.unwrap().bytes().await.unwrap();
    assert_eq!(buffered_echo.as_ref(), expected_body.as_slice());
    assert_eq!(http.get("http://example.test/after").send().await.unwrap().text().await.unwrap(), "next-ok");
    assert_eq!(srv.accepted_conns(), conns_before + 1, "buffered POST and follow-up GET must share 1 keep-alive proxy connection");
    assert_eq!(*seen_req_lines.lock().unwrap(), vec!["POST http://example.test/upload HTTP/1.1", "POST http://example.test/upload-ka HTTP/1.1", "GET http://example.test/after HTTP/1.1"]);
  }

  #[tokio::test]
  async fn proxy_http_chunked_stream_upload_early_100_continue_preserves_request_line_body() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let (interim_sent, seen_req_lines) = (Arc::new(Notify::new()), Arc::new(Mutex::new(Vec::<String>::new())));
    let (interim_sent_srv, seen_req_lines_srv) = (Arc::clone(&interim_sent), Arc::clone(&seen_req_lines));
    let chunk1 = b"chunk-one\r\n";
    let chunk2 = b"GET / HTTP/1.1\r\nHost: evil.test\r\n\r\n";
    let expected_body: Vec<u8> = [chunk1.as_slice(), chunk2.as_slice()].concat();

    let srv = spawn_raw_server(move |mut sock| {
      let (interim_sent_conn, seen_conn) = (Arc::clone(&interim_sent_srv), Arc::clone(&seen_req_lines_srv));
      async move {
        let mut leftover = Vec::new();
        let Some((req_line, headers)) = read_http_head(&mut sock, &mut leftover).await else {
          return;
        };
        seen_conn.lock().unwrap().push(req_line);
        let is_chunked = headers.iter().any(|(k, v)| k == "transfer-encoding" && v.to_ascii_lowercase().contains("chunked"));
        assert!(is_chunked, "streaming upload without Content-Length must use chunked transfer encoding");

        let mut received = Vec::new();
        let first = crate::common::read_chunked_wire_step(&mut sock, &mut leftover).await.expect("first chunk must arrive").expect("first chunk must be non-EOF");
        received.extend_from_slice(&first);

        // Send early 100 Continue while the chunked request body is still streaming.
        sock.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.unwrap();
        sock.flush().await.unwrap();
        interim_sent_conn.notify_one();

        while let Some(step) = crate::common::read_chunked_wire_step(&mut sock, &mut leftover).await {
          match step {
            Some(data) => received.extend_from_slice(&data),
            None => break,
          }
        }
        crate::common::write_http_ok(&mut sock, &received, false).await.unwrap();
        sock.flush().await.unwrap();
      }
    })
    .await;

    let (_ctx, http) = single_worker_proxy_http(srv.port());
    let (tx, rx) = mpsc::unbounded_channel::<Result<Bytes, HttpError>>();
    let body_stream = stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|item| (item, rx)) });
    let http_client = http.clone();
    let send_task =
      tokio::spawn(
        async move { http_client.post("http://example.test/chunked-upload").body(RequestBody::stream(body_stream, Some("text/plain".into()))).send().await.unwrap().bytes().await.unwrap() },
      );

    tx.send(Ok(Bytes::from_static(chunk1))).unwrap();
    tokio::time::timeout(Duration::from_secs(2), interim_sent.notified()).await.expect("proxy must send early 100 Continue");
    tokio::task::yield_now().await;
    tx.send(Ok(Bytes::from_static(chunk2))).unwrap();
    drop(tx);

    let echoed = tokio::time::timeout(Duration::from_secs(2), send_task).await.expect("POST response").unwrap();
    assert_eq!(echoed.as_ref(), expected_body.as_slice(), "early 100 Continue during chunked streaming upload must not corrupt 'GET / HTTP/1.1\\r\\n' in body");
    assert_eq!(*seen_req_lines.lock().unwrap(), vec!["POST http://example.test/chunked-upload HTTP/1.1"]);
  }

  #[tokio::test]
  async fn proxy_ssrf_reuses_keep_alive_across_128_hosts_beyond_pool_limit() {
    let _fd_guard = crate::common::high_fd_test_guard().await;
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let total_reqs = Arc::new(AtomicUsize::new(0));
    let total_reqs_srv = Arc::clone(&total_reqs);

    let proxy_srv = spawn_raw_server(move |mut sock| {
      let reqs = Arc::clone(&total_reqs_srv);
      async move {
        let mut leftover = Vec::new();
        while let Some((req_line, _headers, _body)) = read_http_request(&mut sock, &mut leftover).await {
          reqs.fetch_add(1, Ordering::SeqCst);
          assert!(req_line.contains("http://93.184.216.34/"), "SSRF proxy must rewrite request line to validated IP, got: {req_line}");
          if crate::common::write_http_ok_plain(&mut sock, b"ok").await.is_err() {
            break;
          }
        }
      }
    })
    .await;

    let dns_cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 256, ttl: Duration::from_secs(60) }, |host, _| {
      if host.ends_with(".proxy-128.test") { Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]) } else { Err(format!("unexpected host: {host}")) }
    });

    let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).pool_limit(4).dns_cache(dns_cache)).unwrap());
    let ctx = Context::new();
    let http_cfg = HttpConfig { block_private_ips: Some(true), allow_loopback: Some(true), keep_alive: Some(true), proxy: Some(ProxyConfig::http(proxy_srv.url())), ..HttpConfig::default() };
    let http = Http::register_with_transport(&ctx, http_cfg, transport).unwrap();

    const HOST_COUNT: usize = 128;
    let urls: Vec<String> = (0..HOST_COUNT).map(|i| format!("http://host-{i}.proxy-128.test/ping")).collect();

    for url in &urls {
      let body = http.get(url).send().await.unwrap().text().await.unwrap();
      assert_eq!(body, "ok");
    }
    assert_eq!(total_reqs.load(Ordering::SeqCst), HOST_COUNT);
    assert_eq!(proxy_srv.accepted_conns(), HOST_COUNT);

    for url in &urls {
      let body = http.get(url).send().await.unwrap().text().await.unwrap();
      assert_eq!(body, "ok");
    }
    assert_eq!(total_reqs.load(Ordering::SeqCst), HOST_COUNT * 2);
    assert_eq!(proxy_srv.accepted_conns(), HOST_COUNT, "all 128 SSRF proxied hosts must reuse pooled client and keep-alive connections without LRU thrashing");

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn proxy_shards_distinct_origins_across_workers_and_keeps_same_origin_affine() {
    use std::collections::HashSet;

    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let proxy_srv = spawn_raw_server(|mut sock| async move {
      let mut leftover = Vec::new();
      while let Some((_req_line, _headers, _body)) = read_http_request(&mut sock, &mut leftover).await {
        if crate::common::write_http_ok_plain(&mut sock, b"ok").await.is_err() {
          break;
        }
      }
    })
    .await;

    let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(4)).unwrap());
    let ctx = Context::new();
    let http = Http::register_with_transport(&ctx, HttpConfig::default().with_proxy(ProxyConfig::http(proxy_srv.url())), transport).unwrap();

    // Distinct origins through the same proxy must fan out across multiple worker threads.
    let seen_workers = Arc::new(Mutex::new(HashSet::<String>::new()));
    for i in 0..32 {
      let workers = Arc::clone(&seen_workers);
      let body_stream = stream::once(async move {
        if let Some(name) = std::thread::current().name() {
          workers.lock().unwrap().insert(name.to_owned());
        }
        Ok::<Bytes, HttpError>(Bytes::from_static(b"x"))
      });
      let text = http.post(format!("http://shard-{i}.proxy-shard.test/hit")).body(RequestBody::stream(body_stream, None)).send().await.unwrap().text().await.unwrap();
      assert_eq!(text, "ok");
    }
    let distinct_count = seen_workers.lock().unwrap().len();
    assert!(distinct_count >= 3, "expected 32 distinct proxied origins to spread across 4 workers, saw only {distinct_count} worker(s): {:?}", *seen_workers.lock().unwrap());

    // Same origin (case-insensitive) through the same proxy must stay affine to 1 worker and 1 TCP connection.
    let affine_workers = Arc::new(Mutex::new(HashSet::<String>::new()));
    let before_conns = proxy_srv.accepted_conns();
    for i in 0..16 {
      let host = if i % 2 == 0 { "Affine.Proxy-Shard.Test" } else { "affine.proxy-shard.test" };
      let text = http.get(format!("http://{host}/ka/{i}")).send().await.unwrap().text().await.unwrap();
      assert_eq!(text, "ok");
    }
    assert_eq!(proxy_srv.accepted_conns() - before_conns, 1, "same-origin proxied GETs must share 1 worker and 1 keep-alive connection");

    for i in 0..8 {
      let host = if i % 2 == 0 { "Affine.Proxy-Shard.Test" } else { "affine.proxy-shard.test" };
      let workers = Arc::clone(&affine_workers);
      let body_stream = stream::once(async move {
        if let Some(name) = std::thread::current().name() {
          workers.lock().unwrap().insert(name.to_owned());
        }
        Ok::<Bytes, HttpError>(Bytes::from_static(b"y"))
      });
      let text = http.post(format!("http://{host}/stream/{i}")).body(RequestBody::stream(body_stream, None)).send().await.unwrap().text().await.unwrap();
      assert_eq!(text, "ok");
    }
    assert_eq!(affine_workers.lock().unwrap().len(), 1, "same-origin proxied requests must always route to the same worker thread");

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn proxy_pool_lru_eviction_closes_idle_socket_deterministically() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let proxy_a = crate::common::spawn_keep_alive_server("proxy-a").await;
    let proxy_b = crate::common::spawn_keep_alive_server("proxy-b").await;
    let proxy_c = crate::common::spawn_keep_alive_server("proxy-c").await;

    let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).pool_limit(2)).unwrap());
    let ctx = Context::new();
    let http = Http::register_with_transport(&ctx, HttpConfig::default(), transport).unwrap();

    let pa = ProxyConfig::http(proxy_a.server.url());
    let pb = ProxyConfig::http(proxy_b.server.url());
    let pc = ProxyConfig::http(proxy_c.server.url());

    assert_eq!(http.request("http://evict.test/a", RequestConfig::new().proxy(pa.clone())).await.unwrap().text().await.unwrap(), "proxy-a");
    assert_eq!(http.request("http://evict.test/b", RequestConfig::new().proxy(pb.clone())).await.unwrap().text().await.unwrap(), "proxy-b");

    let mut eof_a = std::pin::pin!(proxy_a.eof_notify.notified());
    eof_a.as_mut().enable();
    assert_eq!(http.request("http://evict.test/c", RequestConfig::new().proxy(pc)).await.unwrap().text().await.unwrap(), "proxy-c");
    tokio::time::timeout(Duration::from_secs(2), eof_a).await.expect("evicting pooled proxy client A must close its idle keep-alive socket");

    assert_eq!(http.request("http://evict.test/b2", RequestConfig::new().proxy(pb)).await.unwrap().text().await.unwrap(), "proxy-b");
    assert_eq!(proxy_b.accepted_conns(), 1);

    assert_eq!(http.request("http://evict.test/a2", RequestConfig::new().proxy(pa)).await.unwrap().text().await.unwrap(), "proxy-a");
    assert_eq!(proxy_a.accepted_conns(), 2);

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn proxy_ssrf_blocks_loopback_private_and_blocked_proxy_hosts() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let proxy_srv = spawn_raw_server(|mut sock| async move {
      let mut leftover = Vec::new();
      if read_http_request(&mut sock, &mut leftover).await.is_some() {
        let _ = crate::common::write_http_ok(&mut sock, b"ok", false).await;
      }
    })
    .await;

    let dns_cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig::default(), |host, _| match host {
      "target.example" => Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]),
      "private-proxy.example" => Ok(vec![IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]),
      _ => Err(format!("unexpected host: {host}")),
    });
    let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).dns_cache(dns_cache)).unwrap());
    let ctx = Context::new();
    let http_cfg = HttpConfig { block_private_ips: Some(true), allow_loopback: Some(false), ..HttpConfig::default() };
    let http = Http::register_with_transport(&ctx, http_cfg, transport).unwrap();

    for proxy_url in [proxy_srv.url(), "http://10.0.0.1:8080".to_owned(), "http://localhost:8080".to_owned(), "http://private-proxy.example:8080".to_owned()] {
      assert_ssrf_blocked(
        &http
          .request("http://target.example/check", RequestConfig::new().block_private_ips(true).proxy(ProxyConfig::all(proxy_url.clone())))
          .await
          .expect_err(&format!("HTTP request via blocked proxy {proxy_url} must fail")),
      );
    }

    #[cfg(feature = "tls")]
    assert_ssrf_blocked(
      &http
        .request("https://target.example/check", RequestConfig::new().block_private_ips(true).proxy(ProxyConfig::all(proxy_srv.url())))
        .await
        .expect_err("HTTPS CONNECT request via loopback proxy must fail when allow_loopback is false"),
    );

    assert_eq!(proxy_srv.accepted_conns(), 0, "blocked proxy must never be dialed");
    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn proxy_ssrf_pins_proxy_hostname_via_dns_cache_without_second_lookup() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let proxy_srv = spawn_raw_server(|mut sock| async move {
      let mut leftover = Vec::new();
      if let Some((req_line, _headers, _body)) = read_http_request(&mut sock, &mut leftover).await {
        assert!(req_line.contains("http://93.184.216.34/hello"), "unexpected proxy request line: {req_line}");
        let _ = crate::common::write_http_ok(&mut sock, b"proxy-pinned-ok", false).await;
      }
    })
    .await;

    let proxy_lookups = Arc::new(AtomicUsize::new(0));
    let proxy_lookups_dns = Arc::clone(&proxy_lookups);
    let dns_cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig::default(), move |host, _| match host {
      "corp-proxy.nonexistent.invalid" => {
        proxy_lookups_dns.fetch_add(1, Ordering::SeqCst);
        Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
      }
      "target.nonexistent.invalid" => Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]),
      _ => Err(format!("unexpected host: {host}")),
    });

    let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).dns_cache(dns_cache)).unwrap());
    let ctx = Context::new();
    let proxy_url = format!("http://corp-proxy.nonexistent.invalid:{}", proxy_srv.port());
    let http_cfg = HttpConfig { block_private_ips: Some(true), allow_loopback: Some(true), proxy: Some(ProxyConfig::all(proxy_url)), ..HttpConfig::default() };
    let http = Http::register_with_transport(&ctx, http_cfg, transport).unwrap();

    let body = http.get("http://target.nonexistent.invalid/hello").send().await.unwrap().text().await.unwrap();
    assert_eq!(body, "proxy-pinned-ok");
    assert_eq!(proxy_srv.accepted_conns(), 1);
    assert_eq!(proxy_lookups.load(Ordering::SeqCst), 1, "proxy hostname must be resolved once via SsrfDnsCache and dialed via pinned SocketAddr");

    ctx.fiber().dispose().await.unwrap();
  }

  #[test]
  fn proxy_no_proxy_env_loading_debug_and_serde_defaults() {
    let upper_and_lower: HashMap<&str, &str> = HashMap::from([("HTTP_PROXY", "http://proxy.local:8080"), ("NO_PROXY", " internal.local , 10.0.0.0/8 "), ("no_proxy", "ignored.local")]);
    let cfg = ProxyConfig::from_env_with(|k| upper_and_lower.get(k).map(|v| (*v).to_owned()));
    assert_eq!(cfg.no_proxy.as_deref(), Some("internal.local , 10.0.0.0/8"));
    assert!(format!("{cfg:?}").contains("internal.local"), "Debug should include no_proxy: {cfg:?}");

    let lower_only: HashMap<&str, &str> = HashMap::from([("no_proxy", "localhost, .corp.example")]);
    let cfg_low = ProxyConfig::from_env_with(|k| lower_only.get(k).map(|v| (*v).to_owned()));
    assert_eq!(cfg_low.no_proxy.as_deref(), Some("localhost, .corp.example"));

    // Backward compatibility: serde JSON without `no_proxy` defaults to None.
    let legacy: ProxyConfig = serde_json::from_str(r#"{"http_proxy":"http://proxy.local:8080","https_proxy":null,"all_proxy":null}"#).unwrap();
    assert_eq!(legacy.no_proxy, None);
    assert_eq!(legacy.http_proxy.as_deref(), Some("http://proxy.local:8080"));
  }

  #[test]
  fn proxy_no_proxy_matching_rules_and_validation() {
    let base = ProxyConfig::all("http://proxy.local:8080");

    assert_no_proxy(&base.clone().with_no_proxy("*"), &["http://anything.example/", "https://1.2.3.4:8443/"], &[]);

    let dom = base.clone().with_no_proxy(" , example.com , .corp.test , api.port.test:8443 , exact.local:80 , ");
    assert_no_proxy(
      &dom,
      &["http://example.com/", "https://API.EXAMPLE.COM/v1", "http://a.b.corp.test/", "http://corp.test/", "https://api.port.test:8443/", "https://sub.api.port.test:8443/", "http://exact.local/"],
      &["http://badexample.com/", "http://notcorp.test/", "https://api.port.test:443/", "http://exact.local:8080/"],
    );

    let net = base.clone().with_no_proxy("127.0.0.1, 192.168.1.5:9000, 10.0.0.0/8, ::1, [2001:db8::1]:8443, fe80::/10");
    assert_no_proxy(
      &net,
      &["http://127.0.0.1:1234/", "http://192.168.1.5:9000/", "http://10.25.30.40/", "http://[::1]:8080/", "https://[2001:db8::1]:8443/", "http://[fe80::1234]/"],
      &["http://192.168.1.5:9001/", "http://11.0.0.1/", "https://[2001:db8::1]:443/", "http://[2001:4860:4860::8888]/"],
    );

    assert_no_proxy(&base.clone().with_no_proxy("0.0.0.0/0"), &["http://93.184.216.34/"], &["http://[::1]/"]);

    assert!(validate_http_config(&HttpConfig::default().with_proxy(net)).is_ok());
    assert!(validate_http_config(&HttpConfig::default().with_proxy(base.clone().with_no_proxy(" , , "))).is_ok());
    for bad in ["10.0.0.0/33", "::1/129", "10.0.0.0/abc", "notanip/24", "example.com:0", "example.com:99999", "example.com:abc", "[::1", "[::1]:0", ":8080", "."] {
      let err = validate_http_config(&HttpConfig::default().with_proxy(base.clone().with_no_proxy(bad))).expect_err(&format!("expected validation error for no_proxy='{bad}'"));
      assert_eq!(err.path, "proxy.no_proxy", "wrong path for '{bad}': {err}");
    }
  }

  #[test]
  fn proxy_no_proxy_normalizes_ipv4_mapped_ipv6_and_cidr_boundaries() {
    let base = ProxyConfig::all("http://proxy.local:8080");

    assert_no_proxy(
      &base.clone().with_no_proxy("127.0.0.1, 10.0.0.0/8, 192.168.1.5:9000"),
      &["http://[::ffff:127.0.0.1]:8080/", "http://[::ffff:10.1.2.3]/", "http://[::ffff:192.168.1.5]:9000/"],
      &["http://[::ffff:11.0.0.1]/", "http://[::ffff:192.168.1.5]:9001/"],
    );
    assert_no_proxy(
      &base.clone().with_no_proxy("::ffff:10.0.0.0/104, [::ffff:192.168.1.5]:9000"),
      &["http://10.42.0.1/", "http://[::ffff:10.42.0.1]/", "http://192.168.1.5:9000/"],
      &["http://11.0.0.1/", "http://192.168.1.5:9001/"],
    );
    assert_no_proxy(
      &base.clone().with_no_proxy("10.0.0.1/32, 2001:db8::1/128"),
      &["http://10.0.0.1/", "http://[::ffff:10.0.0.1]/", "http://[2001:db8::1]/"],
      &["http://10.0.0.2/", "http://[2001:db8::2]/"],
    );
    assert_no_proxy(&base.clone().with_no_proxy("0.0.0.0/0"), &["http://[::ffff:93.184.216.34]/"], &["http://[::1]/"]);
    assert_no_proxy(&base.clone().with_no_proxy("::/0"), &["http://[::1]/"], &["http://10.0.0.1/", "http://[::ffff:10.0.0.1]/"]);

    // Verify exact parity between IpRange::contains and no_proxy CIDR evaluation across dual-stack inputs.
    let cidrs = ["0.0.0.0/0", "::/0", "10.0.0.1/8", "::ffff:10.0.0.1/104", "::ffff:10.0.0.1/96", "::ffff:10.0.0.0/80", "::ffff:10.0.0.0/8", "::/8", "2001:db8::1/32", "::ffff:127.0.0.1/128"];
    let ips = ["10.0.0.1", "11.0.0.1", "127.0.0.1", "::ffff:10.0.0.1", "::ffff:11.0.0.1", "::ffff:127.0.0.1", "::1", "00ff::1", "0100::1", "2001:db8::42"];
    for cidr in cidrs {
      let range = cordis_http::IpRange::parse(cidr).expect("valid CIDR");
      let cfg = base.clone().with_no_proxy(cidr);
      for ip_str in ips {
        let addr: IpAddr = ip_str.parse().unwrap();
        let url_str = if addr.is_ipv6() { format!("http://[{ip_str}]/") } else { format!("http://{ip_str}/") };
        let url = Url::parse(&url_str).unwrap();
        let bypassed = cfg.resolve_for(&url).unwrap().is_none();
        assert_eq!(range.contains(addr), bypassed, "parity mismatch between IpRange::contains and no_proxy for cidr={cidr} ip={ip_str}");
      }
    }
  }

  #[tokio::test]
  async fn proxy_no_proxy_bypasses_initial_request_and_redirect_hop() {
    let _tls_guard = crate::common::tls_cache_read_guard().await;
    let origin_hits = Arc::new(AtomicUsize::new(0));
    let origin_hits_srv = Arc::clone(&origin_hits);
    let origin_srv = spawn_raw_server(move |mut sock| {
      let hits = Arc::clone(&origin_hits_srv);
      async move {
        let mut leftover = Vec::new();
        if read_http_request(&mut sock, &mut leftover).await.is_some() {
          hits.fetch_add(1, Ordering::SeqCst);
          let _ = crate::common::write_http_ok(&mut sock, b"direct-ok", false).await;
        }
      }
    })
    .await;

    let redirect_target = origin_srv.url_for("/bypassed");
    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let proxy_hits_srv = Arc::clone(&proxy_hits);
    let proxy_srv = spawn_raw_server(move |mut sock| {
      let hits = Arc::clone(&proxy_hits_srv);
      let loc = redirect_target.clone();
      async move {
        let mut leftover = Vec::new();
        if read_http_request(&mut sock, &mut leftover).await.is_some() {
          hits.fetch_add(1, Ordering::SeqCst);
          let resp = format!("HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
          let _ = sock.write_all(resp.as_bytes()).await;
        }
      }
    })
    .await;

    let ctx = Context::new();
    let proxy_cfg = ProxyConfig::http(proxy_srv.url()).with_no_proxy(format!("127.0.0.1:{}", origin_srv.port()));
    let http = Http::register(&ctx, HttpConfig::default().with_proxy(proxy_cfg)).unwrap();

    // 1. Initial request to external.example goes through proxy, which redirects to bypassed 127.0.0.1:<origin_port>.
    let body = http.get("http://external.example/start").redirect(RedirectMode::Follow).send().await.unwrap().text().await.unwrap();
    assert_eq!(body, "direct-ok");
    assert_eq!(proxy_hits.load(Ordering::SeqCst), 1, "only initial hop should hit proxy");
    assert_eq!(origin_hits.load(Ordering::SeqCst), 1, "redirect hop must bypass proxy and hit origin directly");

    // 2. Direct initial request to bypassed host skips proxy completely.
    let body2 = http.get(origin_srv.url_for("/direct")).send().await.unwrap().text().await.unwrap();
    assert_eq!(body2, "direct-ok");
    assert_eq!(proxy_hits.load(Ordering::SeqCst), 1, "bypassed initial request must not hit proxy");
    assert_eq!(origin_hits.load(Ordering::SeqCst), 2);

    ctx.fiber().dispose().await.unwrap();
  }

  #[test]
  fn proxy_no_proxy_propagates_parse_errors_and_supports_wildcard_prefixes() {
    let base = ProxyConfig::all("http://proxy.local:8080");

    // Leading `*.` wildcard prefix bypasses subdomains (and apex) without matching unrelated hosts.
    let wildcard_dom = base.clone().with_no_proxy("*.example.com, *.port.test:8443, *.trailing.org.");
    assert_no_proxy(
      &wildcard_dom,
      &["http://sub.example.com/", "https://a.b.example.com/v1", "http://EXAMPLE.COM/", "https://api.port.test:8443/", "https://deep.api.port.test:8443/", "http://app.trailing.org/"],
      &["http://badexample.com/", "http://example.org/", "http://not-example.com/", "https://api.port.test:443/", "https://badport.test:8443/", "http://nottrailing.org/"],
    );

    // Standalone `*` remains a global wildcard.
    assert_no_proxy(&base.clone().with_no_proxy("*"), &["http://anything.example/", "https://93.184.216.34/"], &[]);

    // Malformed NO_PROXY entries must fail closed in resolve_for() and validate_http_config().
    let probe = Url::parse("http://internal.example.com/").unwrap();
    for bad in ["a*b.example.com", "*.", "*..", "*.*.example.com", "foo*.example.com", "*:8080", "valid.example.com, a*b.example.com", "*, a*b.example.com", "10.0.0.0/33", "example.com:0"] {
      let cfg = base.clone().with_no_proxy(bad);
      let err = cfg.resolve_for(&probe).expect_err(&format!("resolve_for must reject malformed no_proxy '{bad}'"));
      assert_eq!(err.code(), Some(HttpErrorCode::ConfigError), "expected ConfigError for '{bad}': {err}");

      let verr = validate_http_config(&HttpConfig::default().with_proxy(cfg)).expect_err(&format!("validate_http_config must reject malformed no_proxy '{bad}'"));
      assert_eq!(verr.path, "proxy.no_proxy", "wrong path for '{bad}': {verr}");
    }
  }

  #[test]
  fn proxy_no_proxy_indexed_port_merging_and_large_ruleset() {
    let base = ProxyConfig::all("http://proxy.local:8080");

    // Duplicate domain/IP entries merge distinct ports, and an any-port entry widens port-specific entries in either order.
    let multi_port =
      base.clone().with_no_proxy("svc.internal:8080, svc.internal:8443, svc.internal:8080, 10.1.2.3:8080, 10.1.2.3:9090, widen-a.test:8080, widen-a.test, widen-b.test, widen-b.test:8080");
    assert_no_proxy(
      &multi_port,
      &["http://svc.internal:8080/", "https://api.svc.internal:8443/", "http://10.1.2.3:8080/", "http://[::ffff:10.1.2.3]:9090/", "http://widen-a.test:9999/", "http://sub.widen-b.test:9999/"],
      &["http://svc.internal/", "http://svc.internal:9000/", "http://10.1.2.3/", "http://10.1.2.3:7070/"],
    );

    // Large ruleset with 512 domains, exact IPs, and CIDRs resolves accurately across repeated calls.
    let mut entries: Vec<String> = (0..512).map(|i| format!(".svc-{i}.corp.internal")).collect();
    entries.push("198.51.100.42:8443".into());
    entries.push("192.0.2.0/24".into());
    let large_cfg = base.with_no_proxy(entries.join(", "));
    for _ in 0..3 {
      assert_no_proxy(
        &large_cfg,
        &["https://api.v2.svc-0.corp.internal/health", "http://SVC-511.CORP.INTERNAL./", "https://198.51.100.42:8443/", "http://192.0.2.99/"],
        &["https://svc-512.corp.internal/", "https://badsvc-0.corp.internal/", "https://198.51.100.42:443/", "http://198.51.100.43/"],
      );
    }
  }

  #[tokio::test]
  async fn ssrf_direct_pool_isolates_policies_and_expires_after_pin_ttl() {
    let _tls_guard = tls_cache_read_guard().await;
    let srv_reqs = Arc::new(AtomicUsize::new(0));
    let srv_reqs_c = Arc::clone(&srv_reqs);
    let srv = crate::common::spawn_raw_server(move |mut sock| {
      let reqs = Arc::clone(&srv_reqs_c);
      async move {
        let mut leftover = Vec::new();
        while read_http_request(&mut sock, &mut leftover).await.is_some() {
          reqs.fetch_add(1, Ordering::SeqCst);
          if crate::common::write_http_ok(&mut sock, b"ok", true).await.is_err() || sock.flush().await.is_err() {
            break;
          }
        }
      }
    })
    .await;

    let pin_ttl = Duration::from_secs(60);
    let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).pin_ttl(pin_ttl)).unwrap());
    let ctx = Context::new();
    let http = Http::register_with_transport(&ctx, HttpConfig::default(), transport).unwrap();
    let url = srv.url_for("/pool-iso");

    // 1. Permissive request opens connection #1.
    assert_eq!(http.get(&url).block_private_ips(false).allow_loopback(false).send().await.unwrap().text().await.unwrap(), "ok");
    assert_eq!(srv.accepted_conns(), 1);

    // 2. SSRF-enforced request (block_private_ips=true, allow_loopback=true) MUST NOT reuse permissive connection #1.
    assert_eq!(http.get(&url).block_private_ips(true).allow_loopback(true).send().await.unwrap().text().await.unwrap(), "ok");
    assert_eq!(srv.accepted_conns(), 2, "block_private_ips=true must not reuse permissive keep-alive socket");

    // 3. Second SSRF-enforced request within pin_ttl reuses connection #2.
    assert_eq!(http.get(&url).block_private_ips(true).allow_loopback(true).send().await.unwrap().text().await.unwrap(), "ok");
    assert_eq!(srv.accepted_conns(), 2, "pinned SSRF connection should be reused before pin_ttl elapses");

    // 4. With an immediately expiring pin_ttl (Duration::ZERO), pinned pool entries expire in O(1) and dial fresh sockets (#3, #4).
    let ctx_exp = Context::new();
    let transport_exp = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).pin_ttl(Duration::ZERO)).unwrap());
    let http_exp = Http::register_with_transport(&ctx_exp, HttpConfig::default(), transport_exp).unwrap();
    assert_eq!(http_exp.get(&url).block_private_ips(true).allow_loopback(true).send().await.unwrap().text().await.unwrap(), "ok");
    assert_eq!(srv.accepted_conns(), 3);
    assert_eq!(http_exp.get(&url).block_private_ips(true).allow_loopback(true).send().await.unwrap().text().await.unwrap(), "ok");
    assert_eq!(srv.accepted_conns(), 4, "expired pinned pool entry must not reuse stale keep-alive socket");

    // 5. block_private_ips=true with allow_loopback=false is blocked and never touches the socket.
    let err = http.get(&url).block_private_ips(true).allow_loopback(false).send().await.unwrap_err();
    assert_ssrf_blocked(&err);
    assert_eq!(srv.accepted_conns(), 4);
    assert_eq!(srv_reqs.load(Ordering::SeqCst), 5);

    ctx_exp.fiber().dispose().await.unwrap();
    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn request_rejects_duplicate_and_invalid_content_length_before_network() {
    let _tls_guard = tls_cache_read_guard().await;
    let srv = crate::common::spawn_ok_server(b"should-not-connect").await;
    let (ctx, http) = crate::common::single_worker_http(HttpConfig::default());
    let url = srv.url_for("/cl-check");

    // Duplicate Content-Length headers must fail closed with ConfigError.
    let dup_err = http.post(&url).append_header("Content-Length", "4").append_header("Content-Length", "4").body("test").send().await.unwrap_err();
    assert_eq!(dup_err.code(), Some(HttpErrorCode::ConfigError));
    assert!(dup_err.message().contains("duplicate Content-Length"), "unexpected error: {dup_err}");

    // Empty, non-ASCII-digit, whitespace-padded, signed, comma-separated, and overflowing Content-Length values must fail closed.
    for bad in ["", "abc", "12a", "+5", "-5", " 5", "5 ", "4, 4", "99999999999999999999999999999"] {
      let err = http.post(&url).header("Content-Length", bad).body("test").send().await.unwrap_err();
      assert_eq!(err.code(), Some(HttpErrorCode::ConfigError), "expected ConfigError for Content-Length={bad:?}, got: {err}");
      assert!(err.message().contains("Content-Length"), "unexpected error for {bad:?}: {err}");
    }

    assert_eq!(srv.accepted_conns(), 0, "invalid Content-Length must be rejected before any network call");
    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn redirect_proxy_resolution_failure_fails_closed_without_direct_fallback() {
    let _tls_guard = tls_cache_read_guard().await;
    let origin_hits = Arc::new(AtomicUsize::new(0));
    let origin_hits_c = Arc::clone(&origin_hits);
    let origin = crate::common::spawn_raw_server(move |mut sock| {
      let hits = Arc::clone(&origin_hits_c);
      async move {
        let mut leftover = Vec::new();
        if read_http_request(&mut sock, &mut leftover).await.is_some() {
          hits.fetch_add(1, Ordering::SeqCst);
          let _ = crate::common::write_http_ok(&mut sock, b"direct-leak", false).await;
        }
      }
    })
    .await;

    let origin_https_url = format!("https://127.0.0.1:{}/secret", origin.port());
    let redirector = crate::common::spawn_raw_server(move |mut sock| {
      let loc = origin_https_url.clone();
      async move {
        let mut leftover = Vec::new();
        if read_http_request(&mut sock, &mut leftover).await.is_some() {
          let resp = format!("HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
          let _ = sock.write_all(resp.as_bytes()).await;
        }
      }
    })
    .await;

    // Invalid https_proxy scheme must fail closed with ConfigError (never falling back to direct).
    let bad_proxy = ProxyConfig { http_proxy: Some(redirector.url()), https_proxy: Some("socks5://127.0.0.1:1080".into()), ..ProxyConfig::default() };
    let (ctx, http) = crate::common::single_worker_http(HttpConfig::default());
    let err = http.get(redirector.url_for("/start")).proxy(bad_proxy).redirect(RedirectMode::Follow).send().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    assert_eq!(origin_hits.load(Ordering::SeqCst), 0, "must never silently fall back to direct connection on proxy resolution error");

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn ssrf_direct_reuses_keep_alive_across_72_distinct_endpoints_beyond_pool_limit() {
    use cordis_http::{FetchInit, HttpTransport, SSRF_BLOCKED_PREFIX};
    let _fd_guard = crate::common::high_fd_test_guard().await;
    let _tls_guard = tls_cache_read_guard().await;

    const ENDPOINT_COUNT: usize = 72;
    let mut servers = Vec::with_capacity(ENDPOINT_COUNT);
    for i in 0..ENDPOINT_COUNT {
      let body: &'static str = Box::leak(format!("ep-{i}").into_boxed_str());
      servers.push(crate::common::spawn_keep_alive_server(body).await);
    }

    let dns_cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 256, ttl: Duration::from_secs(60) }, |host, _| {
      if host.ends_with(".cordis.test") { Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]) } else { Err(format!("unexpected host: {host}")) }
    });
    let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).pool_limit(4).dns_cache(dns_cache)).unwrap();

    for round in 1..=2 {
      for (i, srv) in servers.iter().enumerate() {
        let url = Url::parse(&format!("http://ep-{i}.cordis.test:{}/ping", srv.addr().port())).unwrap();
        let resp = transport
          .fetch(url, FetchInit { method: "GET".into(), keep_alive: Some(true), block_private_ips: true, allow_loopback: true, ..FetchInit::default() })
          .await
          .expect("SSRF request to distinct endpoint must succeed");
        assert_eq!(resp.text().await.unwrap(), format!("ep-{i}"));
        assert_eq!(srv.total_reqs.load(Ordering::SeqCst), round, "endpoint {i} request count mismatch in round {round}");
      }
    }

    for (i, srv) in servers.iter().enumerate() {
      assert_eq!(srv.accepted_conns(), 1, "endpoint {i} must reuse its keep-alive connection across >64 distinct SSRF SocketAddrs without LRU eviction");
    }

    // Strict SSRF (allow_loopback=false) must still fail closed without touching any server.
    let blocked_url = Url::parse(&format!("http://ep-0.cordis.test:{}/blocked", servers[0].addr().port())).unwrap();
    let err = transport
      .fetch(blocked_url, FetchInit { method: "GET".into(), keep_alive: Some(true), block_private_ips: true, allow_loopback: false, ..FetchInit::default() })
      .await
      .expect_err("strict SSRF must block loopback");
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    assert!(err.message().starts_with(SSRF_BLOCKED_PREFIX), "unexpected error: {}", err.message());
    assert_eq!(servers[0].total_reqs.load(Ordering::SeqCst), 2, "blocked SSRF request must not reach server");

    transport.close();
  }

  #[tokio::test]
  async fn pinned_direct_ssrf_and_https_connect_proxy_isolate_target_ip_changes() {
    use cordis_http::{FetchInit, HttpTransport, ProxyConfig};
    let _tls_guard = tls_cache_read_guard().await;

    // 1. Direct with block_private_ips=true (allow_loopback=true): explicit pinned_addrs changes
    //    on the same hostname must isolate pooled connections while reusing keep-alive per IP.
    let (srv_a, srv_b) = (crate::common::spawn_keep_alive_server("ssrf-a").await, crate::common::spawn_keep_alive_server("ssrf-b").await);
    let direct_transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap();
    let direct_url = Url::parse(&format!("http://ssrf-pin.cordis.test:{}/probe", srv_a.addr().port())).unwrap();
    let fetch_ssrf = |addr: std::net::SocketAddr| {
      let t = &direct_transport;
      let u = direct_url.clone();
      async move {
        t.fetch(u, FetchInit { method: "GET".into(), keep_alive: Some(true), block_private_ips: true, allow_loopback: true, pinned_addrs: Some(vec![addr]), ..FetchInit::default() })
          .await
          .unwrap()
          .text()
          .await
          .unwrap()
      }
    };
    assert_eq!(fetch_ssrf(srv_a.addr()).await, "ssrf-a");
    assert_eq!(fetch_ssrf(srv_b.addr()).await, "ssrf-b");
    assert_eq!(fetch_ssrf(srv_a.addr()).await, "ssrf-a");
    assert_eq!(fetch_ssrf(srv_b.addr()).await, "ssrf-b");
    assert_eq!((srv_a.accepted_conns(), srv_a.total_reqs.load(Ordering::SeqCst)), (1, 2));
    assert_eq!((srv_b.accepted_conns(), srv_b.total_reqs.load(Ordering::SeqCst)), (1, 2));
    direct_transport.close();

    // 2. Proxied HTTPS CONNECT tunnels: distinct pinned target IPs on the same HTTPS hostname
    //    must open separate CONNECT tunnels and never alias across IP changes, for both
    //    block_private_ips=false and block_private_ips=true (allow_loopback=true).
    #[cfg(feature = "tls")]
    {
      use crate::common::tls_pki::{TEST_CA_CERT_PEM, build_default_tls_server_config, spawn_tls_raw_server};
      use cordis_http::HttpTlsConfig;
      use std::io::{Read as _, Write as _};
      use tokio::io::AsyncWriteExt;

      let spawn_tls_ka = |tag: &'static str| async move {
        spawn_tls_raw_server(build_default_tls_server_config(), move |stream| {
          let mut buf = Vec::new();
          let mut tmp = [0u8; 2048];
          loop {
            while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
              match stream.read(&mut tmp) {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&tmp[..n]),
              }
            }
            let head_end = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
            buf.drain(..head_end);
            if stream.write_all(&crate::common::http_ok_response(tag.as_bytes(), true)).is_err() || stream.flush().is_err() {
              return;
            }
          }
        })
        .await
      };
      let (tls_a, tls_b) = (spawn_tls_ka("connect-tls-a").await, spawn_tls_ka("connect-tls-b").await);

      for block_private_ips in [false, true] {
        let seen_connects = Arc::new(Mutex::new(Vec::<String>::new()));
        let seen_srv = Arc::clone(&seen_connects);
        let proxy = crate::common::spawn_raw_server(move |mut client_sock| {
          let seen = Arc::clone(&seen_srv);
          async move {
            let mut leftover = Vec::new();
            let Some((req_line, _headers, _)) = crate::common::read_http_request(&mut client_sock, &mut leftover).await else {
              return;
            };
            seen.lock().unwrap().push(req_line.clone());
            let authority = req_line.split_whitespace().nth(1).unwrap_or("");
            let Ok(mut upstream) = tokio::net::TcpStream::connect(authority).await else {
              let _ = client_sock.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n").await;
              return;
            };
            let _ = client_sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await;
            let _ = tokio::io::copy_bidirectional(&mut client_sock, &mut upstream).await;
          }
        })
        .await;

        let tls_cfg = HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes());
        let mut cfg = HttpConfig::default().with_tls(tls_cfg).with_proxy(ProxyConfig::https(proxy.url()));
        cfg.keep_alive = Some(true);
        if block_private_ips {
          cfg.block_private_ips = Some(true);
          cfg.allow_loopback = Some(true);
        }
        let (ctx, http) = crate::common::single_worker_http(cfg);
        let https_url = format!("https://localhost:{}/probe", tls_a.port());

        assert_eq!(http.get(&https_url).pinned_addrs(vec![tls_a.addr()]).send().await.unwrap().text().await.unwrap(), "connect-tls-a");
        assert_eq!(http.get(&https_url).pinned_addrs(vec![tls_b.addr()]).send().await.unwrap().text().await.unwrap(), "connect-tls-b");
        assert_eq!(http.get(&https_url).pinned_addrs(vec![tls_a.addr()]).send().await.unwrap().text().await.unwrap(), "connect-tls-a");
        assert_eq!(http.get(&https_url).pinned_addrs(vec![tls_b.addr()]).send().await.unwrap().text().await.unwrap(), "connect-tls-b");

        let connects = seen_connects.lock().unwrap().clone();
        assert_eq!(
          connects,
          vec![format!("CONNECT {} HTTP/1.1", tls_a.addr()), format!("CONNECT {} HTTP/1.1", tls_b.addr())],
          "block_private_ips={block_private_ips}: distinct pinned target IPs must establish 2 isolated CONNECT tunnels and reuse each without aliasing"
        );
        ctx.fiber().dispose().await.unwrap();
      }
    }
  }

  #[tokio::test]
  async fn request_header_validators_reject_crlf_hop_by_hop_and_forbidden_headers_before_network() {
    let _tls_guard = tls_cache_read_guard().await;
    let srv = crate::common::spawn_ok_server(b"should-not-connect").await;
    let (ctx, http) = crate::common::single_worker_http(HttpConfig::default());
    let url = srv.url_for("/hdr-sec");

    // 1. CRLF injection, NUL, C0 controls, and DEL in header values must fail closed before dialing.
    for bad_val in ["ok\r\nX-Injected: 1", "ok\nX-Injected: 1", "ok\rX-Injected: 1", "nul\0byte", "ctrl\x1fbyte", "del\x7fbyte"] {
      let err = http.get(&url).header("X-Test", bad_val).send().await.unwrap_err();
      assert_eq!(err.code(), Some(HttpErrorCode::ConfigError), "expected ConfigError for header value {bad_val:?}, got: {err}");
    }

    // 2. Invalid header names (spaces, colons, separators, CRLF, empty) must fail closed before dialing.
    for bad_name in ["", "Bad Name", "X:Colon", "X-Bad\r\n", "X/Slash", "X(Paren)"] {
      let err = http.get(&url).header(bad_name, "ok").send().await.unwrap_err();
      assert_eq!(err.code(), Some(HttpErrorCode::ConfigError), "expected ConfigError for header name {bad_name:?}, got: {err}");
    }

    // 3. Forbidden / malformed Host header values must fail closed before dialing.
    for bad_host in ["", "evil.test/path", "evil.test?q=1", "evil.test#frag", "user@evil.test", "evil.test extra"] {
      let err = http.get(&url).header("Host", bad_host).send().await.unwrap_err();
      assert_eq!(err.code(), Some(HttpErrorCode::ConfigError), "expected ConfigError for Host={bad_host:?}, got: {err}");
    }

    // 4. Hop-by-hop / request-smuggling Transfer-Encoding & conflicting Content-Length must fail closed.
    for bad_te in ["gzip", "identity", "chunked, chunked", "gzip, chunked", ""] {
      let err = http.post(&url).header("Transfer-Encoding", bad_te).body("abc").send().await.unwrap_err();
      assert_eq!(err.code(), Some(HttpErrorCode::ConfigError), "expected ConfigError for Transfer-Encoding={bad_te:?}, got: {err}");
    }
    let conflict_err = http.post(&url).header("Transfer-Encoding", "chunked").header("Content-Length", "3").body("abc").send().await.unwrap_err();
    assert_eq!(conflict_err.code(), Some(HttpErrorCode::ConfigError));
    assert!(conflict_err.message().contains("conflicting Transfer-Encoding and Content-Length"), "unexpected error: {conflict_err}");

    assert_eq!(srv.accepted_conns(), 0, "all invalid/smuggled header requests must be rejected before dialing");
    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn request_header_validators_reject_crlf_null_host_override_and_hop_by_hop_smuggling() {
    let _tls_guard = tls_cache_read_guard().await;
    let srv = crate::common::spawn_http_server(|_req| async { (200, Vec::new(), b"should-not-reach".to_vec()) }).await;
    let (ctx, http) = crate::common::single_worker_http(HttpConfig::default());

    // 1. CRLF injection, null bytes, C0 controls, DEL, and invalid header names fail closed before dialing.
    for (name, val) in [
      ("X-Test", "ok\r\nX-Injected: evil"),
      ("X-Test", "ok\nX-Injected: evil"),
      ("X-Test", "ok\rX-Injected: evil"),
      ("X-Test", "bad\0null"),
      ("X-Test", "bad\x7fdel"),
      ("X-Test", "bad\x0bvt"),
      ("Bad Name", "val"),
      ("Bad:Name", "val"),
      ("Bad\r\nName", "val"),
      ("Bad\0Name", "val"),
      ("", "val"),
    ] {
      let err = http.get(srv.url_for("/hdr")).header(name, val).send().await.expect_err(&format!("must reject header ({name:?}, {val:?})"));
      assert_eq!(err.code(), Some(HttpErrorCode::ConfigError), "expected ConfigError for ({name:?}, {val:?})");
    }

    // 2. Malicious Host override headers (empty, whitespace, path/query/fragment/userinfo injection) fail closed.
    for bad_host in ["", "evil.com/path", "evil.com?q=1", "evil.com#frag", "user@evil.com", "evil.com host2", "evil.com\r\nX-Smuggled: 1"] {
      let err = http.get(srv.url_for("/host")).header("Host", bad_host).send().await.expect_err(&format!("must reject Host override {bad_host:?}"));
      assert_eq!(err.code(), Some(HttpErrorCode::ConfigError), "expected ConfigError for Host: {bad_host:?}");
    }

    // 3. Forbidden / unsupported hop-by-hop Transfer-Encoding values and CL+TE request smuggling fail closed.
    for bad_te in ["", "gzip", "identity", "chunked, chunked", "gzip, chunked", "chunked, deflate"] {
      let err = http.post(srv.url_for("/te")).header("Transfer-Encoding", bad_te).body("abc").send().await.expect_err(&format!("must reject Transfer-Encoding: {bad_te:?}"));
      assert_eq!(err.code(), Some(HttpErrorCode::ConfigError), "expected ConfigError for Transfer-Encoding: {bad_te:?}");
    }
    let dup_te = http
      .post(srv.url_for("/dup-te"))
      .header("Transfer-Encoding", "chunked")
      .append_header("Transfer-Encoding", "chunked")
      .body("abc")
      .send()
      .await
      .expect_err("must reject duplicate Transfer-Encoding");
    assert_eq!(dup_te.code(), Some(HttpErrorCode::ConfigError));

    let smuggle = http
      .post(srv.url_for("/smuggle"))
      .header("Transfer-Encoding", "chunked")
      .header("Content-Length", "3")
      .body("abc")
      .send()
      .await
      .expect_err("must reject conflicting Transfer-Encoding + Content-Length");
    assert_eq!(smuggle.code(), Some(HttpErrorCode::ConfigError));

    assert_eq!(srv.accepted_conns(), 0, "all rejected header cases must fail before dialing upstream");
    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn pinned_ip_pool_isolates_distinct_targets_and_dns_clear_invalidates_direct_pool() {
    use std::net::SocketAddr;
    use std::sync::atomic::{AtomicUsize, Ordering};

    let _tls_guard = tls_cache_read_guard().await;

    let spawn_tagged = |tag: &'static [u8]| async move {
      crate::common::spawn_raw_server(move |mut sock| async move {
        let mut leftover = Vec::new();
        while read_http_request(&mut sock, &mut leftover).await.is_some() {
          if crate::common::write_http_ok(&mut sock, tag, true).await.is_err() || sock.flush().await.is_err() {
            break;
          }
        }
      })
      .await
    };

    let srv_a = spawn_tagged(b"from-a").await;
    let srv_b = spawn_tagged(b"from-b").await;
    let addr_a = SocketAddr::from(([127, 0, 0, 1], srv_a.port()));
    let addr_b = SocketAddr::from(([127, 0, 0, 1], srv_b.port()));

    // 1. Pinned-IP pool isolation: identical hostname+port with different pinned_addrs must not share a pooled socket.
    let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).pin_ttl(Duration::from_secs(60))).unwrap());
    let ctx = Context::new();
    let http = Http::register_with_transport(&ctx, HttpConfig::default(), transport).unwrap();
    let shared_url = "http://pin-iso.cordis.test:8080/check";

    assert_eq!(http.get(shared_url).pinned_addrs(vec![addr_a]).send().await.unwrap().text().await.unwrap(), "from-a");
    assert_eq!((srv_a.accepted_conns(), srv_b.accepted_conns()), (1, 0));

    assert_eq!(http.get(shared_url).pinned_addrs(vec![addr_b]).send().await.unwrap().text().await.unwrap(), "from-b");
    assert_eq!((srv_a.accepted_conns(), srv_b.accepted_conns()), (1, 1), "distinct pinned_addrs must dial separate pooled sockets");

    // Re-requesting addr_a reuses srv_a's pooled socket rather than srv_b's.
    assert_eq!(http.get(shared_url).pinned_addrs(vec![addr_a]).send().await.unwrap().text().await.unwrap(), "from-a");
    assert_eq!((srv_a.accepted_conns(), srv_b.accepted_conns()), (1, 1));
    ctx.fiber().dispose().await.unwrap();

    // 2. SsrfDnsCache::clear() immediately invalidates pooled SSRF direct connections.
    let lookups = Arc::new(AtomicUsize::new(0));
    let lookups_dns = Arc::clone(&lookups);
    let dns_cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 16, ttl: Duration::from_secs(60) }, move |_host, _| {
      lookups_dns.fetch_add(1, Ordering::SeqCst);
      Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
    });
    assert_eq!(dns_cache.generation(), 0);
    let transport_dns = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).pin_ttl(Duration::from_secs(60)).dns_cache(dns_cache.clone())).unwrap());
    let ctx_dns = Context::new();
    let http_dns = Http::register_with_transport(&ctx_dns, HttpConfig::default(), transport_dns).unwrap();
    let dns_url = format!("http://clear-inval.cordis.test:{}/item", srv_a.port());

    let conns_before = srv_a.accepted_conns();
    assert_eq!(http_dns.get(&dns_url).block_private_ips(true).allow_loopback(true).send().await.unwrap().text().await.unwrap(), "from-a");
    assert_eq!(srv_a.accepted_conns(), conns_before + 1);
    assert_eq!(http_dns.get(&dns_url).block_private_ips(true).allow_loopback(true).send().await.unwrap().text().await.unwrap(), "from-a");
    assert_eq!(srv_a.accepted_conns(), conns_before + 1, "second request within DNS TTL reuses pooled SSRF socket");

    dns_cache.clear();
    assert_eq!(dns_cache.generation(), 1);
    assert_eq!(http_dns.get(&dns_url).block_private_ips(true).allow_loopback(true).send().await.unwrap().text().await.unwrap(), "from-a");
    assert_eq!(srv_a.accepted_conns(), conns_before + 2, "SsrfDnsCache::clear() must immediately invalidate pooled direct connections");
    assert_eq!(lookups.load(Ordering::SeqCst), 2);
    ctx_dns.fiber().dispose().await.unwrap();

    // 3. Default pin_ttl aligns with DEFAULT_DNS_CACHE_TTL_MS and is capped by custom SsrfDnsCache TTL.
    assert_eq!(NtexTransportConfig::default().pin_ttl, Duration::from_millis(cordis_http::DEFAULT_DNS_CACHE_TTL_MS));
    let zero_ttl_dns = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 16, ttl: Duration::ZERO }, |_host, _| Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]));
    let transport_cap = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).pin_ttl(Duration::from_secs(60)).dns_cache(zero_ttl_dns)).unwrap());
    let ctx_cap = Context::new();
    let http_cap = Http::register_with_transport(&ctx_cap, HttpConfig::default(), transport_cap).unwrap();
    let cap_before = srv_a.accepted_conns();
    assert_eq!(http_cap.get(&dns_url).block_private_ips(true).allow_loopback(true).send().await.unwrap().text().await.unwrap(), "from-a");
    assert_eq!(http_cap.get(&dns_url).block_private_ips(true).allow_loopback(true).send().await.unwrap().text().await.unwrap(), "from-a");
    assert_eq!(srv_a.accepted_conns(), cap_before + 2, "pin_ttl must be capped to SsrfDnsCache TTL=0 so keep-alive sockets are not reused");
    ctx_cap.fiber().dispose().await.unwrap();
  }

  #[test]
  fn proxy_http_malformed_chunk_size_fails_closed_without_desync() {
    let valid = cordis_http::proxy_origin_prefix_rewrite(
      "http://example.test",
      &[b"POST /upload HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\nGET /next HTTP/1.1\r\nHost: example.test\r\n\r\n"],
    )
    .expect("valid chunked request and follow-up keep-alive request must succeed");
    let valid_str = String::from_utf8(valid).unwrap();
    assert!(valid_str.starts_with("POST http://example.test/upload HTTP/1.1\r\n"));
    assert!(valid_str.contains("\r\n0\r\n\r\nGET http://example.test/next HTTP/1.1\r\n"));

    for bad_chunk_size in [b"ZZZ\r\nhello\r\n0\r\n\r\n".as_slice(), b"+5\r\nhello\r\n0\r\n\r\n".as_slice(), b"\r\nhello\r\n0\r\n\r\n".as_slice(), b"ffffffffffffffff\r\nhello\r\n0\r\n\r\n".as_slice()]
    {
      let err = cordis_http::proxy_origin_prefix_rewrite("http://example.test", &[b"POST /bad HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n", bad_chunk_size])
        .expect_err("malformed proxy chunk-size must fail closed");
      assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }
  }

  #[test]
  fn proxy_http_bounded_line_length_and_strict_chunk_crlf() {
    // 1. Oversized line (> 8 KiB) in single chunk or split across chunks without LF fails closed.
    let huge_header = vec![b'a'; 8 * 1024 + 16];
    let err_single = cordis_http::proxy_origin_prefix_rewrite("http://example.test", &[b"GET / HTTP/1.1\r\nX-Big: ", &huge_header, b"\r\n\r\n"]).expect_err("oversized proxy header line must fail");
    assert_eq!(err_single.kind(), std::io::ErrorKind::InvalidData);

    let half = vec![b'b'; 4 * 1024 + 8];
    let err_split = cordis_http::proxy_origin_prefix_rewrite("http://example.test", &[b"GET / HTTP/1.1\r\n", &half, &half]).expect_err("split oversized proxy line without LF must fail");
    assert_eq!(err_split.kind(), std::io::ErrorKind::InvalidData);

    // 2. Valid chunked framing with split CRLF and trailers succeeds.
    let ok = cordis_http::proxy_origin_prefix_rewrite(
      "http://example.test",
      &[b"POST /up HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r", b"\n0\r\nX-Trailer: 1\r\n\r\nGET /after HTTP/1.1\r\nHost: example.test\r\n\r\n"],
    )
    .expect("valid split CRLF chunk terminator must succeed");
    let ok_str = String::from_utf8(ok).unwrap();
    assert!(ok_str.contains("GET http://example.test/after HTTP/1.1\r\n"));

    // 3. Invalid chunked terminators (wrong bytes, bare LF, or > 2 non-LF bytes) fail closed immediately.
    for bad_term in [b"XX\r\n0\r\n\r\n".as_slice(), b"\n0\r\n\r\n".as_slice(), b"abc".as_slice()] {
      let err = cordis_http::proxy_origin_prefix_rewrite("http://example.test", &[b"POST /up HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello", bad_term])
        .expect_err("invalid chunk terminator must fail closed");
      assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
    }
  }

  #[tokio::test]
  async fn ssrf_dns_cache_concurrent_distinct_hosts_not_serialized() {
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let b = Arc::clone(&barrier);
    let cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 32, ttl: Duration::from_secs(60) }, move |host, _port| {
      b.wait();
      match host {
        "alpha.cordis.test" => Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 10))]),
        "beta.cordis.test" => Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 11))]),
        other => Err(format!("unexpected host: {other}")),
      }
    });

    let (r1, r2) = tokio::time::timeout(Duration::from_secs(5), async {
      tokio::join!(cache.resolve_host_port_with_loopback("alpha.cordis.test", 443, false), cache.resolve_host_port_with_loopback("beta.cordis.test", 443, false))
    })
    .await
    .expect("concurrent distinct-host DNS lookups must not serialize on a global mutex");

    assert_eq!(r1.unwrap(), vec!["93.184.216.10:443".parse().unwrap()]);
    assert_eq!(r2.unwrap(), vec!["93.184.216.11:443".parse().unwrap()]);
  }
}
