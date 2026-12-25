mod ssrf_and_security {
  use crate::common::*;
  use std::net::{IpAddr, Ipv4Addr, SocketAddr};
  use std::sync::atomic::{AtomicUsize, Ordering};
  use std::sync::{Arc, Mutex, mpsc};
  use std::time::Duration;

  use cordis_core::Context;
  use cordis_http::{
    DnsCacheConfig, FetchInit, Http, HttpConfig, HttpErrorCode, HttpTransport, NtexHttpTransport, NtexTransportConfig, RedirectMode, RequestConfig, SSRF_BLOCKED_PREFIX, SsrfDnsCache, SsrfError,
  };
  use url::Url;

  fn write_canary_file(name: &str) -> (TempDirGuard, std::path::PathBuf, String) {
    let dir = TempDirGuard::new("cordis-http-ssrf");
    let path = dir.path().join(name);
    let secret = "cordis-ssrf-canary-do-not-leak-9f8e7d6c";
    std::fs::write(&path, secret).unwrap();
    (dir, path, secret.to_owned())
  }
  // Pinned direct connection pooling
  http_test!(pinned_direct_requests_reuse_keep_alive_connection, {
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
  });

  http_test!(pinned_direct_respects_explicit_keep_alive_false, {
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
  });

  http_test!(pinned_direct_isolates_same_hostname_across_ip_sets_and_fails_closed, {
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
    assert_err_code(&empty_err, HttpErrorCode::NetworkError);
    let ssrf_err = transport.fetch(url, direct_fetch_init(Some(vec![srv_a.addr()]), true, false, None)).await.expect_err("private pinned_addrs with block_private_ips=true must fail closed");
    assert_ssrf_blocked(&ssrf_err);
    assert_eq!(srv_a.total_reqs.load(Ordering::SeqCst), 4, "blocked request must not dial or reuse server A's socket");
    transport.close();
  });

  http_test!(pinned_direct_isolates_distinct_pinned_addrs_and_enforces_pool_limit, {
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
    assert_eq!(srv_a.accepted_conns(), 1, "distinct pinned (ip, port) targets share one pooled Client and reuse keep-alive connections without LRU thrashing");
    transport.close();
  });

  http_test!(high_fd ssrf_pinned_128_distinct_listeners_reuse_keep_alive_with_default_pool_limit, {
    const HOST_COUNT: usize = 128;
    let mut servers = Vec::with_capacity(HOST_COUNT);
    for i in 0..HOST_COUNT {
      let body: &'static str = Box::leak(format!("ssrf128-{i}").into_boxed_str());
      servers.push(spawn_keep_alive_server(body).await);
    }
    let dns_cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 256, ttl: Duration::from_secs(60) }, |host, _| {
      if host.ends_with(".ssrf128.cordis.test") { Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]) } else { Err(format!("unexpected host: {host}")) }
    });
    // Default pool_limit is 64 (< 128 listeners); all 128 SSRF-pinned hosts must share one pooled Client.
    let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).dns_cache(dns_cache)).unwrap();
    for round in 1..=2 {
      for (i, srv) in servers.iter().enumerate() {
        let url = Url::parse(&format!("http://host-{i}.ssrf128.cordis.test:{}/ping", srv.addr().port())).unwrap();
        let body = fetch_text(&transport, url, direct_fetch_init(None, true, true, Some(true))).await;
        assert_eq!(body, format!("ssrf128-{i}"));
        assert_eq!(srv.total_reqs.load(Ordering::SeqCst), round);
      }
    }
    let total_accepts: usize = servers.iter().map(KeepAliveServer::accepted_conns).sum();
    assert_eq!(total_accepts, HOST_COUNT, "128 SSRF-pinned listeners with default pool_limit=64 must reuse connections across rounds without pool thrashing");
    transport.close();
  });

  http_test!(pinned_vs_unpinned_isolation_same_host_and_port, {
    let srv_a = spawn_raw_server_at("127.0.0.1:0", |mut sock| async move {
      let mut leftover = Vec::new();
      while read_http_request(&mut sock, &mut leftover).await.is_some() {
        if write_http_ok(&mut sock, b"unpinned-a", true).await.is_err() {
          break;
        }
      }
    })
    .await
    .unwrap();
    let port = srv_a.port();
    let srv_b = spawn_raw_server_at(&format!("127.0.0.2:{port}"), |mut sock| async move {
      let mut leftover = Vec::new();
      while read_http_request(&mut sock, &mut leftover).await.is_some() {
        if write_http_ok(&mut sock, b"pinned-b", true).await.is_err() {
          break;
        }
      }
    })
    .await
    .unwrap();
    let url = Url::parse(&format!("http://127.0.0.1:{port}/probe")).unwrap();

    // Direction 1: unpinned first, then pinned to 127.0.0.2, then unpinned again.
    let t1 = single_worker_transport();
    assert_eq!(fetch_text(&t1, url.clone(), direct_fetch_init(None, false, false, Some(true))).await, "unpinned-a");
    assert_eq!(fetch_text(&t1, url.clone(), direct_fetch_init(Some(vec![srv_b.addr()]), false, false, Some(true))).await, "pinned-b");
    assert_eq!(fetch_text(&t1, url.clone(), direct_fetch_init(None, false, false, Some(true))).await, "unpinned-a");
    assert_eq!(fetch_text(&t1, url.clone(), direct_fetch_init(Some(vec![srv_b.addr()]), false, false, Some(true))).await, "pinned-b");
    assert_eq!((srv_a.accepted_conns(), srv_b.accepted_conns()), (1, 1));
    t1.close();

    // Direction 2: pinned to 127.0.0.2 first, then unpinned (127.0.0.1).
    let t2 = single_worker_transport();
    assert_eq!(fetch_text(&t2, url.clone(), direct_fetch_init(Some(vec![srv_b.addr()]), false, false, Some(true))).await, "pinned-b");
    assert_eq!(fetch_text(&t2, url.clone(), direct_fetch_init(None, false, false, Some(true))).await, "unpinned-a");
    assert_eq!(fetch_text(&t2, url, direct_fetch_init(Some(vec![srv_b.addr()]), false, false, Some(true))).await, "pinned-b");
    assert_eq!((srv_a.accepted_conns(), srv_b.accepted_conns()), (2, 2));
    t2.close();
  });

  #[cfg(feature = "tls")]
  http_test!(pinned_https_direct_isolates_same_host_and_port, {
    use crate::common::tls_pki::{spawn_tls_keep_alive_server, test_tls_config};
    let (srv_a, srv_b) = (spawn_tls_keep_alive_server("https-pin-a").await, spawn_tls_keep_alive_server("https-pin-b").await);
    let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).tls(test_tls_config())).unwrap();
    let url = Url::parse(&format!("https://localhost:{}/probe", srv_a.port())).unwrap();
    for _ in 0..2 {
      assert_eq!(fetch_text(&transport, url.clone(), direct_fetch_init(Some(vec![srv_a.addr()]), false, false, Some(true))).await, "https-pin-a");
    }
    for _ in 0..2 {
      assert_eq!(fetch_text(&transport, url.clone(), direct_fetch_init(Some(vec![srv_b.addr()]), false, false, Some(true))).await, "https-pin-b");
    }
    assert_eq!(fetch_text(&transport, url, direct_fetch_init(Some(vec![srv_a.addr()]), false, false, Some(true))).await, "https-pin-a");
    assert_eq!((srv_a.accepted_conns(), srv_b.accepted_conns()), (1, 1));
    transport.close();
  });

  http_test!(pinned_forward_http_proxy_isolates_proxy_origin_prefix, {
    use cordis_http::ProxyConfig;
    let proxy = spawn_forward_proxy(true).await;
    let (srv_a, srv_b) = (spawn_keep_alive_server("proxy-pin-a").await, spawn_keep_alive_server("proxy-pin-b").await);
    let transport = single_worker_transport();
    let url = Url::parse(&format!("http://same-proxy-host.cordis.invalid:{}/probe", srv_a.addr().port())).unwrap();
    let proxy_cfg = ProxyConfig::http(format!("http://127.0.0.1:{}", proxy.server.port())).resolve_for(&url).unwrap().unwrap();
    let mk = |addr: SocketAddr| {
      let mut init = direct_fetch_init(Some(vec![addr]), false, false, Some(true));
      init.proxy = Some(proxy_cfg.clone());
      init
    };
    assert_eq!(fetch_text(&transport, url.clone(), mk(srv_a.addr())).await, "proxy-pin-a");
    assert_eq!(fetch_text(&transport, url.clone(), mk(srv_a.addr())).await, "proxy-pin-a");
    assert_eq!(fetch_text(&transport, url.clone(), mk(srv_b.addr())).await, "proxy-pin-b");
    assert_eq!(fetch_text(&transport, url.clone(), mk(srv_b.addr())).await, "proxy-pin-b");
    assert_eq!(fetch_text(&transport, url, mk(srv_a.addr())).await, "proxy-pin-a");
    let lines = proxy.req_lines.lock().unwrap().clone();
    assert_eq!(lines.len(), 5);
    assert!(lines[0].contains(&srv_a.addr().to_string()) && lines[1].contains(&srv_a.addr().to_string()));
    assert!(lines[2].contains(&srv_b.addr().to_string()) && lines[3].contains(&srv_b.addr().to_string()));
    assert!(lines[4].contains(&srv_a.addr().to_string()));
    transport.close();
  });

  #[cfg(feature = "tls")]
  http_test!(pinned_https_connect_proxy_isolates_same_host_and_port, {
    use crate::common::tls_pki::{spawn_tls_keep_alive_server, test_tls_config};
    use cordis_http::ProxyConfig;
    let (proxy_srv, seen_connects) = spawn_connect_proxy(None).await;
    let (tls_a, tls_b) = (spawn_tls_keep_alive_server("connect-pin-a").await, spawn_tls_keep_alive_server("connect-pin-b").await);
    let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).tls(test_tls_config())).unwrap();
    let url = Url::parse(&format!("https://localhost:{}/probe", tls_a.port())).unwrap();
    let proxy_cfg = ProxyConfig::all(format!("http://127.0.0.1:{}", proxy_srv.port())).resolve_for(&url).unwrap().unwrap();
    let mk = |addr: SocketAddr| {
      let mut init = direct_fetch_init(Some(vec![addr]), false, false, Some(true));
      init.proxy = Some(proxy_cfg.clone());
      init
    };
    assert_eq!(fetch_text(&transport, url.clone(), mk(tls_a.addr())).await, "connect-pin-a");
    assert_eq!(fetch_text(&transport, url.clone(), mk(tls_a.addr())).await, "connect-pin-a");
    assert_eq!(fetch_text(&transport, url.clone(), mk(tls_b.addr())).await, "connect-pin-b");
    assert_eq!(fetch_text(&transport, url.clone(), mk(tls_b.addr())).await, "connect-pin-b");
    assert_eq!(fetch_text(&transport, url, mk(tls_a.addr())).await, "connect-pin-a");
    assert_eq!((tls_a.accepted_conns(), tls_b.accepted_conns()), (1, 1));
    let connects = seen_connects.lock().unwrap().clone();
    assert_eq!(connects.len(), 2, "expected distinct CONNECT tunnels for tls_a and tls_b: {connects:?}");
    assert!(connects.iter().any(|l| l.contains(&tls_a.addr().to_string())));
    assert!(connects.iter().any(|l| l.contains(&tls_b.addr().to_string())));
    transport.close();
  });

  http_test!(ssrf_dns_ttl_rotation_failover_isolates_new_ip_immediately, {
    use std::sync::atomic::AtomicBool;
    use std::time::Instant;
    let hits_a = Arc::new(AtomicUsize::new(0));
    let hits_b = Arc::new(AtomicUsize::new(0));
    let (ha, hb) = (Arc::clone(&hits_a), Arc::clone(&hits_b));
    let srv_a = spawn_raw_server_at("127.0.0.1:0", move |mut sock| {
      let ha = Arc::clone(&ha);
      async move {
        let mut leftover = Vec::new();
        while read_http_request(&mut sock, &mut leftover).await.is_some() {
          ha.fetch_add(1, Ordering::SeqCst);
          if write_http_ok(&mut sock, b"ssrf-rot-a", true).await.is_err() {
            break;
          }
        }
      }
    })
    .await
    .unwrap();
    let port = srv_a.port();
    let srv_b = spawn_raw_server_at(&format!("127.0.0.2:{port}"), move |mut sock| {
      let hb = Arc::clone(&hb);
      async move {
        let mut leftover = Vec::new();
        while read_http_request(&mut sock, &mut leftover).await.is_some() {
          hb.fetch_add(1, Ordering::SeqCst);
          if write_http_ok(&mut sock, b"ssrf-rot-b", true).await.is_err() {
            break;
          }
        }
      }
    })
    .await
    .unwrap();
    let use_b = Arc::new(AtomicBool::new(false));
    let use_b_r = Arc::clone(&use_b);
    let dns_cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 16, ttl: Duration::from_millis(2) }, move |host, _| {
      if host == "rotate.cordis.test" {
        Ok(vec![if use_b_r.load(Ordering::SeqCst) { IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2)) } else { IpAddr::V4(Ipv4Addr::LOCALHOST) }])
      } else {
        Err(format!("unexpected host: {host}"))
      }
    });
    let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).dns_cache(dns_cache)).unwrap();
    let url = Url::parse(&format!("http://rotate.cordis.test:{port}/ping")).unwrap();
    assert_eq!(fetch_text(&transport, url.clone(), direct_fetch_init(None, true, true, Some(true))).await, "ssrf-rot-a");
    assert_eq!(fetch_text(&transport, url.clone(), direct_fetch_init(None, true, true, Some(true))).await, "ssrf-rot-a");
    assert_eq!((srv_a.accepted_conns(), hits_a.load(Ordering::SeqCst)), (1, 2));

    use_b.store(true, Ordering::SeqCst);
    let wait_until = Instant::now() + Duration::from_millis(10);
    while Instant::now() < wait_until {
      tokio::task::yield_now().await;
    }

    assert_eq!(fetch_text(&transport, url.clone(), direct_fetch_init(None, true, true, Some(true))).await, "ssrf-rot-b");
    assert_eq!(fetch_text(&transport, url, direct_fetch_init(None, true, true, Some(true))).await, "ssrf-rot-b");
    assert_eq!((srv_a.accepted_conns(), hits_a.load(Ordering::SeqCst)), (1, 2), "warm socket on IP A must not be reused after DNS TTL rotation");
    assert_eq!((srv_b.accepted_conns(), hits_b.load(Ordering::SeqCst)), (1, 2), "rotated IP B must dial immediately and reuse its isolated keep-alive socket");
    transport.close();
  });

  http_test!(upgrade_101_and_connection_upgrade_do_not_evict_other_hosts_in_shared_pool, {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let healthy_srv = spawn_keep_alive_server("healthy-ok").await;
    let upgrade_srv = spawn_raw_server(|mut sock| async move {
      let mut leftover = Vec::new();
      while let Some((req_line, _headers, _body)) = read_http_request(&mut sock, &mut leftover).await {
        if req_line.contains("/ws") {
          let _ = sock.write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n").await;
          let _ = sock.flush().await;
          let mut drain = [0u8; 64];
          let _ = sock.read(&mut drain).await;
          break;
        } else if req_line.contains("/upgrade-200") {
          let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nConnection: keep-alive, upgrade\r\nUpgrade: h2c\r\nContent-Length: 2\r\n\r\nok").await;
          let _ = sock.flush().await;
        } else {
          let _ = write_http_ok(&mut sock, b"after-upgrade", true).await;
          let _ = sock.flush().await;
        }
      }
    })
    .await;
    let (ctx, http) = single_worker_http(HttpConfig::default());
    // 1. Warm a keep-alive connection to healthy_srv.
    assert_eq!(get_text(&http, &healthy_srv.url_for("/warm")).await, "healthy-ok");
    assert_eq!(healthy_srv.accepted_conns(), 1);
    // 2. Receive 101 Switching Protocols on upgrade_srv; its socket must not be reused,
    //    and healthy_srv's warm socket in the shared Client must NOT be evicted.
    let r101 = http.get(upgrade_srv.url_for("/ws")).send().await.unwrap();
    assert_eq!(r101.status, 101);
    drop(r101);
    assert_eq!(upgrade_srv.accepted_conns(), 1);
    assert_eq!(get_text(&http, &upgrade_srv.url_for("/after")).await, "after-upgrade");
    assert_eq!(upgrade_srv.accepted_conns(), 2, "101 Switching Protocols socket must never be pooled");
    assert_eq!(get_text(&http, &healthy_srv.url_for("/still-warm-1")).await, "healthy-ok");
    assert_eq!(healthy_srv.accepted_conns(), 1, "101 upgrade on one host must not evict healthy pooled connections for other hosts");
    // 3. Receive 200 OK with Connection: keep-alive, upgrade on upgrade_srv; its socket must not be reused,
    //    and healthy_srv's warm socket must STILL remain intact.
    assert_eq!(get_text(&http, &upgrade_srv.url_for("/upgrade-200")).await, "ok");
    assert_eq!(upgrade_srv.accepted_conns(), 2);
    assert_eq!(get_text(&http, &upgrade_srv.url_for("/after")).await, "after-upgrade");
    assert_eq!(upgrade_srv.accepted_conns(), 3, "Connection: upgrade socket must never be pooled");
    assert_eq!(get_text(&http, &healthy_srv.url_for("/still-warm-2")).await, "healthy-ok");
    assert_eq!(healthy_srv.accepted_conns(), 1, "Connection: upgrade on one host must not evict healthy pooled connections for other hosts");
    ctx.fiber().dispose().await.unwrap();
  });

  http_test!(colocated_backends_same_ip_different_ports_never_cross_route_or_leak, {
    type SeenLog = Arc<Mutex<Vec<(String, Option<String>)>>>;
    let seen_a: SeenLog = Arc::new(Mutex::new(Vec::new()));
    let seen_b: SeenLog = Arc::new(Mutex::new(Vec::new()));
    let make_backend = |tag: &'static str, log: SeenLog| async move {
      spawn_raw_loop_server(move |req_line, headers, _| {
        let tenant = headers.iter().find(|(k, _)| k == "x-tenant").map(|(_, v)| v.clone());
        let path = req_line.split_whitespace().nth(1).unwrap_or("/").to_owned();
        log.lock().unwrap().push((path.clone(), tenant.clone()));
        let body = format!("{tag}:{path}:{}", tenant.as_deref().unwrap_or("none"));
        Some((http_ok_response(body.as_bytes(), true), true))
      })
      .await
    };
    let srv_a = make_backend("backend-a", Arc::clone(&seen_a)).await;
    let srv_b = make_backend("backend-b", Arc::clone(&seen_b)).await;
    assert_eq!(srv_a.addr().ip(), srv_b.addr().ip());
    assert_ne!(srv_a.addr().port(), srv_b.addr().port());
    let (ctx, http) = single_worker_http(HttpConfig::default());
    // Both requests use the exact same URL/Host/port but pin to different ports on 127.0.0.1.
    let shared_url = format!("http://colocated.cordis.invalid:{}/api", srv_a.addr().port());
    for i in 0..4 {
      let resp_a = http.get(&shared_url).header("x-tenant", format!("tenant-a-{i}")).pinned_addrs(vec![srv_a.addr()]).send().await.unwrap().text().await.unwrap();
      let resp_b = http.get(&shared_url).header("x-tenant", format!("tenant-b-{i}")).pinned_addrs(vec![srv_b.addr()]).send().await.unwrap().text().await.unwrap();
      assert_eq!(resp_a, format!("backend-a:/api:tenant-a-{i}"));
      assert_eq!(resp_b, format!("backend-b:/api:tenant-b-{i}"));
    }
    assert_eq!(srv_a.accepted_conns(), 1, "backend A must reuse its own keep-alive socket");
    assert_eq!(srv_b.accepted_conns(), 1, "backend B must reuse its own keep-alive socket");
    assert!(seen_a.lock().unwrap().iter().all(|(_, t)| t.as_deref().is_some_and(|v| v.starts_with("tenant-a-"))));
    assert!(seen_b.lock().unwrap().iter().all(|(_, t)| t.as_deref().is_some_and(|v| v.starts_with("tenant-b-"))));
    ctx.fiber().dispose().await.unwrap();
  });

  http_test!(pinned_direct_and_proxy_keep_alive_never_alias_distinct_target_ips, {
    use cordis_http::ProxyConfig;
    let (srv_a, srv_b) = (spawn_keep_alive_server("backend-a").await, spawn_keep_alive_server("backend-b").await);
    let direct_transport = single_worker_transport();
    let direct_url = Url::parse(&format!("http://same-host.cordis.invalid:{}/probe", srv_a.addr().port())).unwrap();
    for (addr, expected) in [(srv_a.addr(), "backend-a"), (srv_b.addr(), "backend-b"), (srv_a.addr(), "backend-a"), (srv_b.addr(), "backend-b")] {
      assert_eq!(fetch_text(&direct_transport, direct_url.clone(), direct_fetch_init(Some(vec![addr]), false, false, Some(true))).await, expected);
    }
    assert_eq!((srv_a.accepted_conns(), srv_a.total_reqs.load(Ordering::SeqCst)), (1, 2));
    assert_eq!((srv_b.accepted_conns(), srv_b.total_reqs.load(Ordering::SeqCst)), (1, 2));
    direct_transport.close();
    let proxy = spawn_forward_proxy(true).await;
    let (srv_pa, srv_pb) = (spawn_keep_alive_server("proxied-a").await, spawn_keep_alive_server("proxied-b").await);
    let (ctx, http) = http_with_ntex(HttpConfig::default().with_proxy(ProxyConfig::http(proxy.server.url())), NtexTransportConfig::new().workers(1));
    let proxied_url = "http://same-proxy-host.cordis.invalid/probe";
    for (addr, expected) in [(srv_pa.addr(), "proxied-a"), (srv_pb.addr(), "proxied-b"), (srv_pa.addr(), "proxied-a"), (srv_pb.addr(), "proxied-b")] {
      assert_eq!(http.get(proxied_url).pinned_addrs(vec![addr]).send().await.unwrap().text().await.unwrap(), expected);
    }
    assert_eq!((srv_pa.total_reqs.load(Ordering::SeqCst), srv_pb.total_reqs.load(Ordering::SeqCst)), (2, 2));
    assert_eq!(proxy.server.accepted_conns(), 2, "two distinct pinned target IPs must use two isolated proxy keep-alive connections without aliasing");
    assert_eq!(
      *proxy.req_lines.lock().unwrap(),
      vec![
        format!("GET http://{}/probe HTTP/1.1", srv_pa.addr()),
        format!("GET http://{}/probe HTTP/1.1", srv_pb.addr()),
        format!("GET http://{}/probe HTTP/1.1", srv_pa.addr()),
        format!("GET http://{}/probe HTTP/1.1", srv_pb.addr()),
      ]
    );
    ctx.fiber().dispose().await.unwrap();
  });

  http_test!(high_fd pinned_direct_reuses_keep_alive_across_128_hosts_beyond_pool_limit, {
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
  });

  http_test!(keep_alive_false_reuses_no_keepalive_client_without_pooling_sockets, {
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
  });

  http_test!(concurrent_conflicting_explicit_pinned_addrs_same_host_port_isolated, {
    use tokio::sync::Notify;
    let a_entered = Arc::new(Notify::new());
    let b_entered = Arc::new(Notify::new());
    let (a_in, b_in_for_a) = (Arc::clone(&a_entered), Arc::clone(&b_entered));
    let srv_a = spawn_raw_server(move |mut sock| {
      let (a_in, b_in) = (Arc::clone(&a_in), Arc::clone(&b_in_for_a));
      async move {
        let mut leftover = Vec::new();
        let Some(_) = read_http_request(&mut sock, &mut leftover).await else {
          return;
        };
        a_in.notify_one();
        let _ = tokio::time::timeout(Duration::from_secs(2), b_in.notified()).await;
        let _ = write_http_ok(&mut sock, b"server-a", false).await;
      }
    })
    .await;
    let b_in = Arc::clone(&b_entered);
    let srv_b = spawn_raw_server(move |mut sock| {
      let b_in = Arc::clone(&b_in);
      async move {
        let mut leftover = Vec::new();
        let Some(_) = read_http_request(&mut sock, &mut leftover).await else {
          return;
        };
        b_in.notify_one();
        let _ = write_http_ok(&mut sock, b"server-b", false).await;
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
  });

  http_test!(ssrf_direct_uses_single_dns_lookup_and_fails_closed_without_validated_address, {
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
  });
  // SSRF allow_loopback & scheme policy
  #[test]
  fn request_config_allow_loopback_defaults_false_and_builder_sets_true() {
    let default_cfg = RequestConfig::new();
    assert!(!default_cfg.block_private_ips);
    assert!(!default_cfg.allow_loopback);
    let cfg = RequestConfig::new().block_private_ips(true).allow_loopback(true);
    assert!(cfg.block_private_ips);
    assert!(cfg.allow_loopback);
  }

  http_test!(direct_allow_loopback_permits_loopback_blocks_private_and_isolates_pools, {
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
  });

  http_test!(block_private_ips_rejects_file_data_and_non_http_schemes, {
    let (_tmp_dir, canary_path, _canary_secret) = write_canary_file("canary.txt");
    let (file_url, upper_file_url) = (format!("file://{}", canary_path.display()), format!("FILE://{}", canary_path.display()));
    let (_ctx, http_default) = http_client(HttpConfig::default());
    for url in [file_url.as_str(), upper_file_url.as_str(), "data:text/plain,hello", "ftp://example.com/resource.txt"] {
      assert_ssrf_blocked(&http_default.get(url).block_private_ips(true).send().await.expect_err(&format!("expected SSRF rejection for {url}")));
    }
    let http_strict = http_default.extend(HttpConfig { block_private_ips: Some(true), ..HttpConfig::default() });
    for url in [file_url.as_str(), "data:text/plain;base64,SGVsbG8="] {
      assert_ssrf_blocked(&http_strict.request(url, RequestConfig::new()).await.expect_err(&format!("expected config-level SSRF rejection for {url}")));
    }
    for url in [file_url.as_str(), "data:text/plain,allowed"] {
      let err = http_default.get(url).send().await.expect_err(&format!("{url} must be rejected even when block_private_ips=false"));
      assert_err_code(&err, HttpErrorCode::ConfigError);
      assert!(err.message().contains("unsupported URL scheme"), "expected unsupported scheme error, got: {}", err.message());
    }
  });

  http_test!(block_private_ips_rejects_redirects_to_file_and_data_schemes, {
    let (_tmp_dir, canary_path, _) = write_canary_file("redirect-canary.txt");
    let file_url = format!("file://{}", canary_path.display());
    let (_ctx, http) = http_client(HttpConfig { block_private_ips: Some(true), allow_loopback: Some(true), ..HttpConfig::default() });
    for target in [file_url.as_str(), "data:text/plain,redirected"] {
      let srv = spawn_redirect_server(302, target.to_owned()).await;
      let err = http.get(srv.url_for("/jump")).redirect(RedirectMode::Follow).send().await.expect_err(&format!("redirect to {target} must fail closed"));
      assert_err_code(&err, HttpErrorCode::RedirectError);
    }
  });

  http_test!(allow_loopback_permits_ipv4_mapped_loopback_and_blocks_when_disabled, {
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
  });

  http_test!(allow_loopback_false_blocks_redirects_to_ipv4_mapped_loopback_and_private_targets, {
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
    let secret_srv = spawn_keep_alive_server("top-secret").await;
    let secret_port = secret_srv.addr().port();
    let transport = Arc::new(RedirectThenRealTransport { location: Mutex::new(String::new()), inner: single_worker_transport(), real_hops: AtomicUsize::new(0) });
    let (_ctx, http) = http_with_transport(HttpConfig { block_private_ips: Some(true), allow_loopback: Some(false), ..HttpConfig::default() }, transport.clone());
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
    let (_ctx_lb, http_lb) = http_client(HttpConfig { block_private_ips: Some(true), allow_loopback: Some(true), ..HttpConfig::default() });
    for target in ["http://[::ffff:169.254.169.254]/latest/meta-data/", "http://[::ffff:10.0.0.1]/secret"] {
      let redirector = spawn_redirect_server(302, target.to_owned()).await;
      let err = http_lb.get(redirector.url_for("/jump")).redirect(RedirectMode::Follow).send().await.expect_err(&format!("redirect to {target} must fail closed even with allow_loopback=true"));
      assert_ssrf_blocked(&err);
    }
  });
  // SSRF unpinned pooling, multi-worker sharding & DNS singleflight
  http_test!(high_fd ssrf_unpinned_reuses_keep_alive_across_more_than_64_origins_and_multi_worker_sharding, {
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
    assert_err_code(&err, HttpErrorCode::ConfigError);
    assert!(err.message().starts_with(SSRF_BLOCKED_PREFIX), "unexpected error: {}", err.message());
    assert_eq!(srv.total_reqs.load(Ordering::SeqCst), reqs_before_blocked, "blocked SSRF request must not reach server");
    transport.close();
  });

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
  // Two-phase DNS rebinding & HTTPS->HTTP downgrade credential stripping
  http_test!(ssrf_dns_cache_two_phase_dns_rebinding_rejects_private_and_loopback_after_ttl, {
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
  });

  http_test!(end_to_end_http_fetch_rejects_two_phase_dns_rebinding_to_local_listener, {
    let srv = spawn_http_server(|_req| async { status_resp(200, b"secret".to_vec()) }).await;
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
    let (ctx, http) = http_with_transport(HttpConfig::default(), transport);
    phase.store(1, Ordering::SeqCst);
    let err = http.get(&target_url).block_private_ips(true).send().await.expect_err("phase 2 rebinding fetch to 127.0.0.1 must be blocked");
    assert_ssrf_blocked(&err);
    assert_eq!(srv.accepted_conns(), 0, "local listener must receive zero connections when DNS rebinding is blocked");
    ctx.fiber().dispose().await.unwrap();
  });

  #[cfg(feature = "tls")]
  mod tls_downgrade {
    use crate::common::*;
    use std::collections::HashMap;
    use std::io::{Read, Write};
    use std::sync::{Arc, Mutex};

    use crate::common::tls_pki::{TEST_CA_CERT_PEM, build_default_tls_server_config, spawn_tls_raw_server};
    use cordis_http::{HttpConfig, HttpTlsConfig, NtexTransportConfig, RedirectMode};

    type CapturedRequests = Arc<Mutex<Vec<(String, HashMap<String, String>)>>>;

    http_test!(https_to_http_same_host_downgrade_strips_authorization_and_cookie, {
      let plain_captured: CapturedRequests = Arc::new(Mutex::new(Vec::new()));
      let plain_cap_srv = Arc::clone(&plain_captured);
      let plain_srv = spawn_http_sync(move |req| {
        let flat: HashMap<String, String> = req.headers.into_iter().filter_map(|(k, v)| v.into_iter().next().map(|first| (k, first))).collect();
        plain_cap_srv.lock().unwrap().push((req.path, flat));
        status_resp(200, b"downgraded-ok".to_vec())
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
        let (req_line, headers) = parse_header_map(&String::from_utf8_lossy(&buf[..header_end]));
        let path = request_path(&req_line).to_owned();
        tls_cap_srv.lock().unwrap().push((path.clone(), headers));
        let location = format!("http://127.0.0.1:{plain_port}/target");
        let extra: &[(&str, &str)] = if path == "/set-secure-cookie-and-downgrade" { &[("Set-Cookie", "secure_sess=top-secret-jar; Secure; Path=/")] } else { &[] };
        let resp = http_redirect_response(302, &location, extra);
        let _ = (stream.write_all(&resp), stream.flush());
      })
      .await;
      let tls = HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes());
      let (ctx, http) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().tls(tls));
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
    });
  }

  http_test!(direct_ssrf_pins_validated_socket_addr_without_second_dns_lookup, {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let srv = spawn_raw_server(|mut sock| async move {
      let mut leftover = Vec::new();
      if let Some((_req_line, headers, _body)) = read_http_request(&mut sock, &mut leftover).await {
        let host = headers.iter().find(|(k, _)| k == "host").map(|(_, v)| v.as_str()).unwrap_or("");
        assert!(host.starts_with("pinned-direct.nonexistent.invalid:"), "Host header must preserve original hostname, got: {host}");
        let _ = write_http_ok(&mut sock, b"direct-pinned-ok", false).await;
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
    assert_eq!(get_text(&http, &url).await, "direct-pinned-ok");
    assert_eq!(srv.accepted_conns(), 1);
    assert_eq!(lookups.load(Ordering::SeqCst), 1, "direct SSRF request must resolve once via SsrfDnsCache and dial the pinned SocketAddr");
    ctx.fiber().dispose().await.unwrap();
  });

  http_test!(allow_loopback_permits_loopback_hostnames_but_blocks_metadata_internal_and_local, {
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
  });

  http_test!(unpinned_keep_alive_pool_isolated_from_pinned_addrs_http, {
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
  });

  http_test!(
    #[cfg(feature = "tls")]
    unpinned_keep_alive_pool_isolated_from_pinned_addrs_tls,
    {
      use crate::common::tls_pki::{spawn_tls_keep_alive_server, test_tls_config};

      let (srv_a, srv_b) = (spawn_tls_keep_alive_server("tls-server-a").await, spawn_tls_keep_alive_server("tls-server-b").await);
      let url = Url::parse(&format!("https://127.0.0.1:{}/probe", srv_a.port())).unwrap();
      let tls = test_tls_config();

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
  );

  http_test!(worker_pin_table_expires_stale_binding_after_ttl_and_respects_active_requests, {
    use tokio::io::AsyncWriteExt;
    use tokio::sync::Notify;
    let srv_a_reqs = Arc::new(AtomicUsize::new(0));
    let srv_a_reqs_inner = Arc::clone(&srv_a_reqs);
    let srv_a = spawn_raw_server(move |mut sock| {
      let reqs = Arc::clone(&srv_a_reqs_inner);
      async move {
        let mut leftover = Vec::new();
        while read_http_request(&mut sock, &mut leftover).await.is_some() {
          let close = reqs.fetch_add(1, Ordering::SeqCst) + 1 >= 2;
          if write_http_ok(&mut sock, b"server-a", !close).await.is_err() || sock.flush().await.is_err() || close {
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
    let srv_slow = spawn_raw_server(move |mut sock| {
      let (entered, release) = (Arc::clone(&entered_srv), Arc::clone(&release_srv));
      async move {
        let mut leftover = Vec::new();
        if read_http_request(&mut sock, &mut leftover).await.is_some() {
          entered.notify_one();
          let _ = tokio::time::timeout(Duration::from_secs(2), release.notified()).await;
          let _ = write_http_ok(&mut sock, b"slow-old", false).await;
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
  });

  #[test]
  fn ip_range_ipv4_mapped_v6_and_network_parse_negative_boundaries() {
    use cordis_http::{IpRange, split_host_port};
    for (a, b) in [
      ("::ffff:10.0.0.0/80", "::/80"),
      ("10.0.0.1/8", "10.0.0.0/8"),
      ("10.0.0.1/0", "0.0.0.0/0"),
      ("::ffff:10.0.0.1/104", "10.0.0.0/8"),
      ("::ffff:10.0.0.1/96", "0.0.0.0/0"),
      ("2001:db8::1/32", "2001:db8::/32"),
      ("::ffff:10.0.0.0/8", "::/8"),
    ] {
      assert_eq!(IpRange::parse(a), IpRange::parse(b), "{a} vs {b}");
    }
    for (cidr, yes, no) in [
      ("::ffff:10.0.0.0/80", &["::1", "0:0:0:0:0:1::1"][..], &["::ffff:10.0.0.1", "2001:db8::1", "0:0:0:0:1::1", "10.0.0.1"][..]),
      ("::ffff:10.0.0.0/96", &["10.0.0.1", "::ffff:10.0.0.1"], &["::1"]),
      ("::ffff:10.0.0.0/104", &["10.0.0.1", "::ffff:10.0.0.1"], &["11.0.0.1", "::ffff:11.0.0.1"]),
      ("::ffff:10.0.0.1/128", &["10.0.0.1", "::ffff:10.0.0.1"], &["10.0.0.2", "::ffff:10.0.0.2"]),
    ] {
      let r = IpRange::parse(cidr).unwrap();
      for ip in yes {
        assert!(r.contains(ip.parse().unwrap()), "{cidr} should contain {ip}");
      }
      for ip in no {
        assert!(!r.contains(ip.parse().unwrap()), "{cidr} should not contain {ip}");
      }
    }
    assert!(IpRange::parse("10.0.0.0/33").is_none());
    assert!(IpRange::parse("::1/129").is_none());
    assert!(split_host_port("host:65536").is_none());
  }
}

mod proxy {
  use crate::common::*;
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
  use tokio::sync::{Notify, mpsc};
  use url::Url;

  fn assert_no_proxy(cfg: &ProxyConfig, bypassed: &[&str], proxied: &[&str]) {
    for url in bypassed {
      assert!(cfg.resolve_for(&Url::parse(url).unwrap()).unwrap().is_none(), "expected bypass for {url}");
    }
    for url in proxied {
      assert!(cfg.resolve_for(&Url::parse(url).unwrap()).unwrap().is_some(), "expected proxy for {url}");
    }
  }
  // Proxy config, NoProxy matching & validation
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
    let err = expect_err_code(broken.request("/path", RequestConfig::new()).await, HttpErrorCode::ConfigError);
    assert!(err.message().contains("base_url"));
    let srv = spawn_raw_server(|mut sock| async move {
      let _ = read_http_request_head(&mut sock).await;
      let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
    })
    .await;
    let ok_resp = broken.request("/ok", RequestConfig::new().base_url(srv.url())).await.unwrap();
    assert_eq!(ok_resp.text().await.unwrap(), "ok");
    assert!(HttpConfig::default().is_empty());
    assert!(!HttpConfig { timeout: Some(100), ..HttpConfig::default() }.is_empty());
  }
  // Forward HTTP proxy, redirects, IPv6 & HTTPS CONNECT tunnels
  http_test!(http_proxy_forwards_absolute_form_with_auth_body_and_no_proxy_bypass, {
    let origin_hits = Arc::new(AtomicUsize::new(0));
    let origin_hits_srv = Arc::clone(&origin_hits);
    let origin_srv = spawn_raw_server(move |mut sock| {
      let hits = Arc::clone(&origin_hits_srv);
      async move {
        let mut leftover = Vec::new();
        let Some((req_line, _headers, body)) = read_http_request(&mut sock, &mut leftover).await else { return };
        hits.fetch_add(1, Ordering::SeqCst);
        let payload = format!("origin:{req_line}:{}", String::from_utf8_lossy(&body));
        let _ = sock.write_all(&http_chunked_response(&[payload.as_bytes()])).await;
      }
    })
    .await;
    let proxy = spawn_forward_proxy(false).await;
    let (_ctx, http) = http_client(HttpConfig::default().with_proxy(ProxyConfig::http(format!("http://alice%40corp:p%3Ass@127.0.0.1:{}", proxy.server.port()))));
    let target_get = origin_srv.url_for("/hello?x=1");
    assert_eq!(get_text(&http, &target_get).await, "origin:GET /hello?x=1 HTTP/1.1:");
    assert_eq!(proxy.hits.load(Ordering::SeqCst), 1);
    assert_eq!(proxy.req_lines.lock().unwrap()[0], format!("GET {target_get} HTTP/1.1"));
    let expected_auth = format!("Basic {}", BASE64_STANDARD.encode("alice@corp:p:ss"));
    assert_eq!(proxy.auths.lock().unwrap()[0].as_deref(), Some(expected_auth.as_str()));
    let target_post = origin_srv.url_for("/submit");
    let post_body = http.post(&target_post).body("payload-123").send().await.unwrap().text().await.unwrap();
    assert_eq!(post_body, "origin:POST /submit HTTP/1.1:payload-123");
    assert_eq!((proxy.hits.load(Ordering::SeqCst), origin_hits.load(Ordering::SeqCst)), (2, 2));
  });

  http_test!(proxy_redirect_strips_auth_and_preserves_ssrf, {
    let origin_b_seen_pauth = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
    let origin_b_seen_srv = Arc::clone(&origin_b_seen_pauth);
    let origin_b_srv = spawn_raw_server(move |mut sock| {
      let seen = Arc::clone(&origin_b_seen_srv);
      async move {
        let mut leftover = Vec::new();
        let Some((_, headers, _)) = read_http_request(&mut sock, &mut leftover).await else { return };
        seen.lock().unwrap().push(headers.iter().find(|(k, _)| k == "proxy-authorization").map(|(_, v)| v.clone()));
        let _ = write_http_ok(&mut sock, b"origin-b", false).await;
      }
    })
    .await;
    let origin_a_srv = spawn_redirect_server(302, origin_b_srv.url_for("/final")).await;
    let proxy = spawn_forward_proxy(false).await;
    let proxy_cfg = ProxyConfig::http(format!("http://user:pw@127.0.0.1:{}", proxy.server.port()));
    let (_ctx, http) = http_client(HttpConfig::default().with_proxy(proxy_cfg.clone()));
    let body = http.get(origin_a_srv.url_for("/start")).header("proxy-authorization", "Basic explicit-header").redirect(RedirectMode::Follow).send().await.unwrap().text().await.unwrap();
    assert_eq!(body, "origin-b");
    assert_eq!(proxy.hits.load(Ordering::SeqCst), 2, "both hops should go through proxy");
    assert_eq!(origin_b_seen_pauth.lock().unwrap().as_slice(), &[None], "proxy-authorization must be stripped on cross-host redirect");
    assert_ssrf_blocked(&http.request(&origin_a_srv.url_for("/start"), RequestConfig::new().block_private_ips(true).proxy(proxy_cfg)).await.unwrap_err());
    assert_eq!(proxy.hits.load(Ordering::SeqCst), 2, "SSRF-blocked request must not touch proxy");
  });

  http_test!(ipv6_http_proxy_url_strips_brackets_and_forwards_requests, {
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
    let (ctx, http) = http_client(HttpConfig::default().with_proxy(ProxyConfig::http(proxy_url)));
    let text = http.get("http://example.invalid/ipv6-check").send().await.expect("IPv6 proxy request must succeed").text().await.unwrap();
    assert_eq!(text, "via-ipv6-proxy");
    assert_eq!(*seen_req_line.lock().unwrap(), "GET http://example.invalid/ipv6-check HTTP/1.1");
    ctx.fiber().dispose().await.unwrap();
  });

  #[cfg(feature = "tls")]
  mod https_connect_tests {
    use std::io::{Read, Write};

    use super::*;
    use crate::common::tls_pki::{build_default_tls_server_config, spawn_tls_raw_server};

    http_test!(https_connect_tunnel_over_rustls_and_non_200_error_redaction, {
      let origin_saw_pauth = Arc::new(AtomicUsize::new(0));
      let origin_saw_srv = Arc::clone(&origin_saw_pauth);
      let origin_srv = spawn_tls_raw_server(build_default_tls_server_config(), move |stream| {
        let (mut buf, mut tmp) = (Vec::new(), [0u8; 2048]);
        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
          let Ok(n @ 1..) = stream.read(&mut tmp) else { return };
          buf.extend_from_slice(&tmp[..n]);
        }
        if String::from_utf8_lossy(&buf).to_ascii_lowercase().contains("proxy-authorization") {
          origin_saw_srv.fetch_add(1, Ordering::SeqCst);
        }
        let _ = (stream.write_all(&http_ok_response(b"tunnel-ok!", false)), stream.flush());
      })
      .await;
      let expected_auth = format!("Basic {}", BASE64_STANDARD.encode("proxyuser:very-secret-pass"));
      let (proxy_srv, seen_connects) = spawn_connect_proxy(Some(expected_auth)).await;
      let tls = crate::common::tls_pki::test_tls_config();
      let (_ctx, http) = http_client(HttpConfig::default().with_tls(tls.clone()).with_proxy(ProxyConfig::https(format!("http://proxyuser:very-secret-pass@127.0.0.1:{}", proxy_srv.port()))));
      let text = get_text(&http, &format!("https://127.0.0.1:{}/secure", origin_srv.port())).await;
      assert_eq!(text, "tunnel-ok!");
      assert_eq!(seen_connects.lock().unwrap().len(), 1);
      assert_eq!(origin_saw_pauth.load(Ordering::SeqCst), 0, "Proxy-Authorization must not be leaked to HTTPS origin");
      let bad_http = http.extend(HttpConfig::default().with_tls(tls).with_proxy(ProxyConfig::https(format!("http://proxyuser:wrong-secret-pass@127.0.0.1:{}", proxy_srv.port()))));
      let err = expect_err_code(bad_http.get(format!("https://127.0.0.1:{}/secure", origin_srv.port())).send().await, HttpErrorCode::NetworkError);
      assert!(err.message().contains("407"), "expected 407 in error message: {}", err.message());
      assert!(!err.message().contains("wrong-secret-pass"), "proxy password leaked in CONNECT error: {}", err.message());
    });

    http_test!(concurrent_https_proxy_connect_errors_are_isolated_per_request, {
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
    });
  }
  // Proxy SSRF pinning, chunked streaming & keep-alive pool invariants
  http_test!(proxy_ssrf_pins_http_absolute_form_and_https_connect_and_blocks_rebinding, {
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
          let _ = write_http_ok(&mut sock, b"INTERNAL_CANARY_TOKEN", false).await;
        } else {
          let _ = write_http_ok(&mut sock, b"pinned-ok", false).await;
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
      expect_err_code(http.request("https://rebind.example/secret", RequestConfig::new().block_private_ips(true)).await, HttpErrorCode::NetworkError);
      expect_err_code(http.request("https://v6.example:8443/v6", RequestConfig::new().block_private_ips(true)).await, HttpErrorCode::NetworkError);
      expect_err_code(http.request("https://other.example/x", RequestConfig::new().block_private_ips(true)).await, HttpErrorCode::NetworkError);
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
  });

  http_test!(proxy_chunked_streaming_rejects_oversized_chunk_immediately_without_buffering, {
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
    expect_err_code(tokio::time::timeout(Duration::from_secs(2), resp.bytes()).await.expect("must reject oversized chunk immediately without waiting for remainder"), HttpErrorCode::DecodeError);
    release.notify_one();
  });

  http_test!(proxy_chunked_streaming_handles_multi_slice_chunks_over_64kib, {
    let first_chunk = vec![b'X'; 200 * 1024];
    let second_chunk = vec![b'Y'; 10 * 1024];
    let mut expected = Vec::with_capacity(first_chunk.len() + second_chunk.len());
    expected.extend_from_slice(&first_chunk);
    expected.extend_from_slice(&second_chunk);
    let (c1, c2) = (Arc::new(first_chunk), Arc::new(second_chunk));
    let proxy_srv = spawn_raw_server(move |mut sock| {
      let (c1, c2) = (Arc::clone(&c1), Arc::clone(&c2));
      async move {
        let mut buf = Vec::new();
        if read_http_request(&mut sock, &mut buf).await.is_some() {
          let _ = sock.write_all(&http_chunked_response(&[&c1, &c2])).await;
          let _ = sock.flush().await;
        }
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
  });

  http_test!(proxy_http_keep_alive_reuses_connections_across_200_requests, {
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
            let _ = write_http_ok(&mut sock, b"ok", false).await;
            break;
          }
          let _ = write_http_ok_plain(&mut sock, b"ok").await;
        }
      }
    })
    .await;
    let ctx = Context::new();
    let mut cfg = HttpConfig::default().with_proxy(ProxyConfig::http(proxy_srv.url()));
    cfg.keep_alive = Some(true);
    let http = Http::register(&ctx, cfg).unwrap();
    for i in 0..200 {
      assert_eq!(get_text(&http, &format!("http://example.test/ka/{i}")).await, "ok");
    }
    assert_eq!(total_reqs.load(Ordering::SeqCst), 200);
    assert!(proxy_srv.accepted_conns() <= 2, "expected <= 2 TCP connections (DEFAULT_WORKERS), got {}", proxy_srv.accepted_conns());
    assert_eq!(close_headers.load(Ordering::SeqCst), 0, "expected zero connection: close headers with keep_alive=true");
    let before_conns = proxy_srv.accepted_conns();
    let no_ka_http = http.extend(HttpConfig { keep_alive: Some(false), ..HttpConfig::default() });
    for i in 0..4 {
      assert_eq!(get_text(&no_ka_http, &format!("http://example.test/noka/{i}")).await, "ok");
    }
    assert_eq!(proxy_srv.accepted_conns() - before_conns, 4);
    assert_eq!(close_headers.load(Ordering::SeqCst), 4);
    let before_explicit = proxy_srv.accepted_conns();
    for i in 0..3 {
      let b = http.get(format!("http://example.test/explicit-close/{i}")).header("connection", "close").send().await.unwrap().text().await.unwrap();
      assert_eq!(b, "ok");
    }
    assert_eq!(proxy_srv.accepted_conns() - before_explicit, 3);
    assert_eq!(close_headers.load(Ordering::SeqCst), 7);
  });

  http_test!(proxy_http_stale_pooled_socket_retries_idempotent_only, {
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
    expect_err_code(http.post("http://example.test/three").body("payload-xyz").send().await, HttpErrorCode::NetworkError);
    assert_eq!(conn_num.load(Ordering::SeqCst), 2, "POST must not open a third connection to replay on stale disconnect");
  });

  http_test!(direct_http_stale_socket_does_not_retry_non_idempotent_methods, {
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
          let _ = write_http_ok_plain(&mut sock, b"ok").await;
          let _ = sock.flush().await;
          let mut peek = [0u8; 1];
          let _ = sock.read(&mut peek).await;
        } else {
          // If a non-idempotent request ever reaches a fresh connection, respond 200 so the test catches replay.
          let _ = write_http_ok(&mut sock, b"replayed", false).await;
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
  });

  http_test!(direct_http_stale_socket_retries_all_rfc9110_idempotent_methods, {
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
  });

  http_test!(proxy_http_stream_body_never_reuses_stale_pooled_socket, {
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
    assert_eq!(get_text(&http, "http://example.test/prime").await, "conn1:GET http://example.test/prime HTTP/1.1:");
    tokio::time::timeout(Duration::from_secs(2), conn1_closed.notified()).await.expect("connection 1 should close promptly");
    let chunks = vec![Ok::<Bytes, HttpError>(Bytes::from_static(b"stream-")), Ok(Bytes::from_static(b"payload-ok"))];
    let b2 = http.post("http://example.test/upload").body(RequestBody::stream(stream::iter(chunks), Some("text/plain".into()))).send().await.unwrap().text().await.unwrap();
    assert_eq!(b2, "conn2:POST http://example.test/upload HTTP/1.1:stream-payload-ok");
  });

  http_test!(proxy_http_chunked_trailers_and_eof_and_dropped_stream_pool_invariants, {
    let proxy_srv = spawn_raw_server(|mut sock| async move {
      let mut leftover = Vec::new();
      while let Some((req_line, _headers, _body)) = read_http_request(&mut sock, &mut leftover).await {
        if req_line.contains("/trailers") {
          let wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\nX-Checksum: abc123\r\nX-Trailer-Two: ok\r\n\r\n";
          if sock.write_all(wire).await.is_err() {
            break;
          }
        } else if req_line.contains("/after-trailers") {
          if write_http_ok_plain(&mut sock, b"clean").await.is_err() {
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
        } else if write_http_ok_plain(&mut sock, b"fresh").await.is_err() {
          break;
        }
      }
    })
    .await;
    let (_ctx, http) = single_worker_proxy_http(proxy_srv.port());
    assert_eq!(get_text(&http, "http://example.test/trailers").await, "hello world");
    assert_eq!(get_text(&http, "http://example.test/after-trailers").await, "clean");
    assert_eq!(proxy_srv.accepted_conns(), 1, "chunked response with trailers must drain cleanly and reuse socket");
    assert_eq!(get_text(&http, "http://example.test/eof-body").await, "eof-data");
    let conns_after_eof = proxy_srv.accepted_conns();
    assert_eq!(get_text(&http, "http://example.test/fresh-after-eof").await, "fresh");
    assert_eq!(proxy_srv.accepted_conns(), conns_after_eof + 1, "EOF-delimited socket must not be pooled");
    let conns_before_drop = proxy_srv.accepted_conns();
    let resp_dropped = http.get("http://example.test/dropped-stream").send().await.unwrap();
    drop(resp_dropped);
    assert_eq!(get_text(&http, "http://example.test/fresh-after-drop").await, "fresh");
    assert!(proxy_srv.accepted_conns() > conns_before_drop, "dropped streaming response must not return socket to pool");
  });

  http_test!(proxy_http_pool_never_reuses_101_or_connection_upgrade_sockets, {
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
          let _ = write_http_ok_plain(&mut sock, b"after-101").await;
          let _ = sock.flush().await;
        } else if req_line.contains("/upgrade-200") {
          let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nConnection: keep-alive, upgrade\r\nUpgrade: h2c\r\nContent-Length: 2\r\n\r\nok").await;
          let _ = sock.flush().await;
        } else {
          let _ = write_http_ok_plain(&mut sock, b"fresh").await;
          let _ = sock.flush().await;
        }
      }
    })
    .await;
    let (_ctx, http) = single_worker_proxy_http(proxy_srv.port());
    let r1 = http.get("http://example.test/ws").send().await.unwrap();
    assert_eq!(r1.status, 101);
    assert_eq!(proxy_srv.accepted_conns(), 1);
    assert_eq!(get_text(&http, "http://example.test/after-101").await, "after-101");
    assert_eq!(proxy_srv.accepted_conns(), 2, "101 Switching Protocols socket must never be pooled");
    assert_eq!(get_text(&http, "http://example.test/upgrade-200").await, "ok");
    assert_eq!(proxy_srv.accepted_conns(), 2);
    assert_eq!(get_text(&http, "http://example.test/after-upgrade").await, "fresh");
    assert_eq!(proxy_srv.accepted_conns(), 3, "Connection: upgrade socket must never be pooled");
  });

  http_test!(proxy_http_pool_rejects_conflicting_and_invalid_content_length_without_poisoning, {
    let proxy_srv = spawn_raw_route_server(
      &[
        ("/conflict-dup", b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 10\r\n\r\nPOISONDATA"),
        ("/conflict-comma", b"HTTP/1.1 200 OK\r\nContent-Length: 2, 5\r\n\r\n12345"),
        ("/invalid-alpha", b"HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\nhello"),
        ("/invalid-plus", b"HTTP/1.1 200 OK\r\nContent-Length: +2\r\n\r\nok"),
        ("/same-dup", b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 2\r\n\r\nok"),
        ("/after-dup", b"HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nreused-ok"),
      ],
      b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nclean-ok",
    )
    .await;
    let (_ctx, http) = single_worker_proxy_http(proxy_srv.port());
    expect_err_code(http.get("http://example.test/conflict-dup").send().await, HttpErrorCode::NetworkError);
    let c1 = proxy_srv.accepted_conns();
    assert_eq!(get_text(&http, "http://example.test/clean").await, "clean-ok");
    assert!(proxy_srv.accepted_conns() > c1, "conflicting Content-Length socket must be closed, not pooled");
    for path in ["/conflict-comma", "/invalid-alpha", "/invalid-plus", "/same-dup"] {
      expect_err_code(http.get(format!("http://example.test{path}")).send().await, HttpErrorCode::NetworkError);
    }
    assert_eq!(get_text(&http, "http://example.test/clean").await, "clean-ok");
    let c_before_reuse = proxy_srv.accepted_conns();
    assert_eq!(get_text(&http, "http://example.test/after-dup").await, "reused-ok");
    assert_eq!(proxy_srv.accepted_conns(), c_before_reuse, "valid Content-Length response should reuse pooled connection");
  });

  http_test!(proxy_http_rejects_te_cl_invalid_transfer_encoding_and_malformed_chunks, {
    let srv = spawn_raw_route_server(
      &[
        ("/te-cl", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\n"),
        ("/te-not-final", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, gzip\r\n\r\n5\r\nhello\r\n0\r\n\r\n"),
        ("/te-unknown", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: gzip\r\n\r\nhello"),
        ("/te-dup-chunked", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked, chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n"),
        ("/bad-chunk-plus", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n+5\r\nhello\r\n0\r\n\r\n"),
        ("/bad-chunk-crlf", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhelloXX0\r\n\r\n"),
      ],
      b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nclean-ok",
    )
    .await;
    let (_ctx, http) = single_worker_proxy_http(srv.port());
    for path in ["/te-cl", "/te-not-final", "/te-unknown", "/te-dup-chunked"] {
      expect_err_code(http.get(format!("http://example.test{path}")).send().await, HttpErrorCode::NetworkError);
      let c = srv.accepted_conns();
      assert_eq!(get_text(&http, "http://example.test/clean").await, "clean-ok");
      assert!(srv.accepted_conns() > c, "path={path} socket must not be pooled");
    }
    for path in ["/bad-chunk-plus", "/bad-chunk-crlf"] {
      let resp = http.get(format!("http://example.test{path}")).send().await.unwrap();
      expect_err_code(resp.bytes().await, HttpErrorCode::NetworkError);
      let c = srv.accepted_conns();
      assert_eq!(get_text(&http, "http://example.test/clean").await, "clean-ok");
      assert!(srv.accepted_conns() > c, "path={path} socket must not be pooled");
    }
  });

  http_test!(proxy_http_rejects_unbounded_1xx_informational_response_flood, {
    let srv = spawn_raw_loop_server(|req_line, _, _| {
      if req_line.contains("/info-ok") {
        Some((b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(), true))
      } else if req_line.contains("/info-flood") {
        Some((b"HTTP/1.1 100 Continue\r\n\r\n".repeat(256), false))
      } else {
        Some((http_ok_plain(b"clean-ok"), true))
      }
    })
    .await;
    let (_ctx, http) = single_worker_proxy_http(srv.port());
    assert_eq!(get_text(&http, "http://example.test/info-ok").await, "ok");
    let res = tokio::time::timeout(Duration::from_secs(2), http.get("http://example.test/info-flood").send()).await.expect("1xx flood must be rejected promptly");
    expect_err_code(res, HttpErrorCode::NetworkError);
    let c = srv.accepted_conns();
    assert_eq!(get_text(&http, "http://example.test/clean").await, "clean-ok");
    assert!(srv.accepted_conns() > c, "1xx-flooded socket must be closed, not pooled");
  });

  http_test!(proxy_http_rejects_unbounded_chunked_trailer_flood, {
    let srv = spawn_raw_loop_server(|req_line, _, _| {
      if req_line.contains("/trailer-flood") {
        let mut wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\n".to_vec();
        for i in 0..512 {
          wire.extend_from_slice(format!("X-Flood-{i}: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n").as_bytes());
        }
        Some((wire, false))
      } else {
        Some((http_ok_plain(b"clean-ok"), true))
      }
    })
    .await;
    let (_ctx, http) = single_worker_proxy_http(srv.port());
    let resp = http.get("http://example.test/trailer-flood").send().await.unwrap();
    let res = tokio::time::timeout(Duration::from_secs(2), resp.bytes()).await.expect("trailer flood must be rejected promptly");
    expect_err_code(res, HttpErrorCode::NetworkError);
    let c = srv.accepted_conns();
    assert_eq!(get_text(&http, "http://example.test/clean").await, "clean-ok");
    assert!(srv.accepted_conns() > c, "trailer-flooded socket must be closed, not pooled");
  });

  http_test!(proxy_http_stream_upload_caller_chunked_and_incremental_flushing, {
    let chunk1_seen = Arc::new(Notify::new());
    let chunk1_seen_srv = Arc::clone(&chunk1_seen);
    let srv = spawn_raw_server(move |mut sock| {
      let notify = Arc::clone(&chunk1_seen_srv);
      async move {
        let mut leftover = Vec::new();
        let Some((_req_line, headers)) = read_http_head(&mut sock, &mut leftover).await else { return };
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
        let _ = (write_http_ok(&mut sock, body.as_bytes(), false).await, sock.flush().await);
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
      assert_eq!(tokio::time::timeout(Duration::from_secs(2), send_task).await.expect("upload response").unwrap(), "rx:hello world");
    }
    for (path, hdrs) in [
      ("/bad-te", vec![("transfer-encoding", "gzip")]),
      ("/bad-te-cl", vec![("transfer-encoding", "chunked"), ("content-length", "5")]),
      ("/bad-te-order", vec![("transfer-encoding", "chunked, gzip")]),
    ] {
      let mut req = http.post(format!("http://example.test{path}")).body(RequestBody::stream(stream::empty(), None));
      for (k, v) in hdrs {
        req = req.header(k, v);
      }
      expect_err_code(req.send().await, HttpErrorCode::ConfigError);
    }
  });

  http_test!(direct_and_proxy_http_strictly_reject_malformed_headers_and_framing, {
    let srv = spawn_raw_route_server(
      &[
        ("/missing-colon", b"HTTP/1.1 200 OK\r\nBadHeaderWithoutColon\r\nContent-Length: 2\r\n\r\nok"),
        ("/obs-fold-sp", b"HTTP/1.1 200 OK\r\nX-Test: a\r\n folded\r\nContent-Length: 2\r\n\r\nok"),
        ("/obs-fold-tab", b"HTTP/1.1 200 OK\r\nX-Test: a\r\n\tfolded\r\nContent-Length: 2\r\n\r\nok"),
        ("/te-cl-conflict", b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 5\r\n\r\n5\r\nhello\r\n0\r\n\r\n"),
        ("/cl-dup-conflict", b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 5\r\n\r\nhello"),
      ],
      b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\n\r\nclean-ok",
    )
    .await;
    let (_direct_ctx, direct_http) = single_worker_http(HttpConfig::default());
    let (_proxy_ctx, proxy_http) = single_worker_proxy_http(srv.port());
    for (mode, http, base) in [("direct", &direct_http, srv.url()), ("proxy", &proxy_http, "http://example.test".to_owned())] {
      for path in ["/missing-colon", "/obs-fold-sp", "/obs-fold-tab", "/te-cl-conflict", "/cl-dup-conflict"] {
        expect_err_code(http.get(format!("{base}{path}")).send().await, HttpErrorCode::NetworkError);
        let c = srv.accepted_conns();
        assert_eq!(get_text(http, &format!("{base}/clean")).await, "clean-ok");
        assert!(srv.accepted_conns() > c, "mode={mode} path={path} socket must not be pooled");
      }
    }
  });

  async fn run_100_continue_fixed_body_case(chunk1: &'static [u8], chunk2: &'static [u8], keep_alive_reply: bool) -> (TestServer, cordis_core::Context, Http, Arc<Mutex<Vec<String>>>, Vec<u8>) {
    let (interim_sent, seen_req_lines) = (Arc::new(Notify::new()), Arc::new(Mutex::new(Vec::<String>::new())));
    let (interim_sent_srv, seen_req_lines_srv) = (Arc::clone(&interim_sent), Arc::clone(&seen_req_lines));
    let expected_body: Vec<u8> = [chunk1, chunk2].concat();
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
            if keep_alive_reply {
              write_http_ok(&mut sock, &body1, true).await.unwrap();
            } else {
              write_http_ok_plain(&mut sock, &body1).await.unwrap();
            }
            sock.flush().await.unwrap();
          } else {
            write_http_ok(&mut sock, b"next-ok", keep_alive_reply).await.unwrap();
            sock.flush().await.unwrap();
            if !keep_alive_reply {
              break;
            }
          }
        }
      }
    })
    .await;
    let (ctx, http) = single_worker_proxy_http(srv.port());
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
    assert_eq!(echoed.as_ref(), expected_body.as_slice(), "100 Continue mid-body must not corrupt streamed body");
    (srv, ctx, http, seen_req_lines, expected_body)
  }

  http_test!(proxy_http_interim_100_continue_preserves_space_slash_and_request_line_bodies, {
    let (_srv1, _ctx1, http1, seen1, _) = run_100_continue_fixed_body_case(b"part1 ", b"payload /not-a-path HTTP/1.1 /more", false).await;
    assert_eq!(get_text(&http1, "http://example.test/after").await, "next-ok");
    assert_eq!(*seen1.lock().unwrap(), vec!["POST http://example.test/upload HTTP/1.1", "GET http://example.test/after HTTP/1.1"]);
    let (srv2, _ctx2, http2, seen2, expected_body) = run_100_continue_fixed_body_case(b"prefix\r\n", b"GET /injected HTTP/1.1\r\nHost: evil.test\r\n\r\n", true).await;
    let conns_before = srv2.accepted_conns();
    let buffered_echo = http2.post("http://example.test/upload-ka").body(expected_body.clone()).send().await.unwrap().bytes().await.unwrap();
    assert_eq!(buffered_echo.as_ref(), expected_body.as_slice());
    assert_eq!(get_text(&http2, "http://example.test/after").await, "next-ok");
    assert_eq!(srv2.accepted_conns(), conns_before + 1, "buffered POST and follow-up GET must share 1 keep-alive proxy connection");
    assert_eq!(*seen2.lock().unwrap(), vec!["POST http://example.test/upload HTTP/1.1", "POST http://example.test/upload-ka HTTP/1.1", "GET http://example.test/after HTTP/1.1"]);
  });

  http_test!(proxy_http_chunked_stream_upload_early_100_continue_preserves_request_line_body, {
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
        let first = read_chunked_wire_step(&mut sock, &mut leftover).await.expect("first chunk must arrive").expect("first chunk must be non-EOF");
        received.extend_from_slice(&first);
        // Send early 100 Continue while the chunked request body is still streaming.
        sock.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await.unwrap();
        sock.flush().await.unwrap();
        interim_sent_conn.notify_one();
        while let Some(step) = read_chunked_wire_step(&mut sock, &mut leftover).await {
          match step {
            Some(data) => received.extend_from_slice(&data),
            None => break,
          }
        }
        write_http_ok(&mut sock, &received, false).await.unwrap();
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
    tx.send(Ok(Bytes::from_static(chunk2))).unwrap();
    drop(tx);
    let echoed = tokio::time::timeout(Duration::from_secs(2), send_task).await.expect("POST response").unwrap();
    assert_eq!(echoed.as_ref(), expected_body.as_slice(), "early 100 Continue during chunked streaming upload must not corrupt 'GET / HTTP/1.1\\r\\n' in body");
    assert_eq!(*seen_req_lines.lock().unwrap(), vec!["POST http://example.test/chunked-upload HTTP/1.1"]);
  });

  http_test!(high_fd proxy_ssrf_reuses_keep_alive_across_128_hosts_beyond_pool_limit, {
    let total_reqs = Arc::new(AtomicUsize::new(0));
    let total_reqs_srv = Arc::clone(&total_reqs);
    let proxy_srv = spawn_raw_server(move |mut sock| {
      let reqs = Arc::clone(&total_reqs_srv);
      async move {
        let mut leftover = Vec::new();
        while let Some((req_line, _headers, _body)) = read_http_request(&mut sock, &mut leftover).await {
          reqs.fetch_add(1, Ordering::SeqCst);
          assert!(req_line.contains("http://93.184.216.34/"), "SSRF proxy must rewrite request line to validated IP, got: {req_line}");
          if write_http_ok_plain(&mut sock, b"ok").await.is_err() {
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
      assert_eq!(get_text(&http, url).await, "ok");
    }
    assert_eq!(total_reqs.load(Ordering::SeqCst), HOST_COUNT);
    assert_eq!(proxy_srv.accepted_conns(), HOST_COUNT);
    for url in &urls {
      assert_eq!(get_text(&http, url).await, "ok");
    }
    assert_eq!(total_reqs.load(Ordering::SeqCst), HOST_COUNT * 2);
    assert_eq!(proxy_srv.accepted_conns(), HOST_COUNT, "all 128 SSRF proxied hosts must reuse pooled client and keep-alive connections without LRU thrashing");
    ctx.fiber().dispose().await.unwrap();
  });

  http_test!(proxy_shards_distinct_origins_across_workers_and_keeps_same_origin_affine, {
    use std::collections::HashSet;
    let proxy_srv = spawn_raw_server(|mut sock| async move {
      let mut leftover = Vec::new();
      while let Some((_req_line, _headers, _body)) = read_http_request(&mut sock, &mut leftover).await {
        if write_http_ok_plain(&mut sock, b"ok").await.is_err() {
          break;
        }
      }
    })
    .await;
    let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(4)).unwrap());
    let (ctx, http) = http_with_transport(HttpConfig::default().with_proxy(ProxyConfig::http(proxy_srv.url())), transport);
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
      assert_eq!(get_text(&http, &format!("http://{host}/ka/{i}")).await, "ok");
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
  });

  http_test!(proxy_pool_lru_eviction_closes_idle_socket_deterministically, {
    let proxy_a = spawn_keep_alive_server("proxy-a").await;
    let proxy_b = spawn_keep_alive_server("proxy-b").await;
    let proxy_c = spawn_keep_alive_server("proxy-c").await;
    let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).pool_limit(2)).unwrap());
    let (ctx, http) = http_with_transport(HttpConfig::default(), transport);
    let pa = ProxyConfig::http(proxy_a.server.url());
    let pb = ProxyConfig::http(proxy_b.server.url());
    let pc = ProxyConfig::http(proxy_c.server.url());
    assert_eq!(http.request("http://evict.test/a", RequestConfig::new().proxy(pa.clone())).await.unwrap().text().await.unwrap(), "proxy-a");
    assert_eq!(http.request("http://evict.test/b", RequestConfig::new().proxy(pb.clone())).await.unwrap().text().await.unwrap(), "proxy-b");
    assert_eq!(proxy_a.eof_count(), 0);
    assert_eq!(http.request("http://evict.test/c", RequestConfig::new().proxy(pc)).await.unwrap().text().await.unwrap(), "proxy-c");
    timed(proxy_a.wait_for_eof(1), "evicting pooled proxy client A must close its idle keep-alive socket").await;
    assert_eq!(proxy_a.eof_count(), 1);
    assert_eq!(http.request("http://evict.test/b2", RequestConfig::new().proxy(pb)).await.unwrap().text().await.unwrap(), "proxy-b");
    assert_eq!(proxy_b.accepted_conns(), 1);
    assert_eq!(http.request("http://evict.test/a2", RequestConfig::new().proxy(pa)).await.unwrap().text().await.unwrap(), "proxy-a");
    assert_eq!(proxy_a.accepted_conns(), 2);
    ctx.fiber().dispose().await.unwrap();
  });

  http_test!(proxy_ssrf_blocks_loopback_private_and_blocked_proxy_hosts, {
    let proxy_srv = spawn_raw_server(|mut sock| async move {
      let mut leftover = Vec::new();
      if read_http_request(&mut sock, &mut leftover).await.is_some() {
        let _ = write_http_ok(&mut sock, b"ok", false).await;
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
  });

  http_test!(proxy_ssrf_pins_proxy_hostname_via_dns_cache_without_second_lookup, {
    let proxy_srv = spawn_raw_server(|mut sock| async move {
      let mut leftover = Vec::new();
      if let Some((req_line, _headers, _body)) = read_http_request(&mut sock, &mut leftover).await {
        assert!(req_line.contains("http://93.184.216.34/hello"), "unexpected proxy request line: {req_line}");
        let _ = write_http_ok(&mut sock, b"proxy-pinned-ok", false).await;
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
    assert_eq!(get_text(&http, "http://target.nonexistent.invalid/hello").await, "proxy-pinned-ok");
    assert_eq!(proxy_srv.accepted_conns(), 1);
    assert_eq!(proxy_lookups.load(Ordering::SeqCst), 1, "proxy hostname must be resolved once via SsrfDnsCache and dialed via pinned SocketAddr");
    ctx.fiber().dispose().await.unwrap();
  });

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

  http_test!(proxy_no_proxy_bypasses_initial_request_and_redirect_hop, {
    let origin_srv = spawn_keep_alive_server("direct-ok").await;
    let redirect_target = origin_srv.url_for("/bypassed");
    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let proxy_hits_srv = Arc::clone(&proxy_hits);
    let proxy_srv = spawn_raw_reply_server(move |_, _, _| {
      proxy_hits_srv.fetch_add(1, Ordering::SeqCst);
      http_redirect_response(302, &redirect_target, &[])
    })
    .await;
    let proxy_cfg = ProxyConfig::http(proxy_srv.url()).with_no_proxy(format!("127.0.0.1:{}", origin_srv.addr().port()));
    let (ctx, http) = http_client(HttpConfig::default().with_proxy(proxy_cfg));
    let body = http.get("http://external.example/start").redirect(RedirectMode::Follow).send().await.unwrap().text().await.unwrap();
    assert_eq!(body, "direct-ok");
    assert_eq!(proxy_hits.load(Ordering::SeqCst), 1, "only initial hop should hit proxy");
    assert_eq!(origin_srv.total_reqs.load(Ordering::SeqCst), 1, "redirect hop must bypass proxy and hit origin directly");
    assert_eq!(get_text(&http, &origin_srv.server.url_for("/direct")).await, "direct-ok");
    assert_eq!((proxy_hits.load(Ordering::SeqCst), origin_srv.total_reqs.load(Ordering::SeqCst)), (1, 2));
    ctx.fiber().dispose().await.unwrap();
  });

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

  http_test!(ssrf_direct_pool_isolates_policies_and_expires_after_pin_ttl, {
    let srv = spawn_keep_alive_server("ok").await;
    let (ctx, http) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().workers(1).pin_ttl(Duration::from_secs(60)));
    let url = srv.server.url_for("/pool-iso");
    assert_eq!(http.get(&url).block_private_ips(false).allow_loopback(false).send().await.unwrap().text().await.unwrap(), "ok");
    assert_eq!(srv.accepted_conns(), 1);
    assert_eq!(http.get(&url).block_private_ips(true).allow_loopback(true).send().await.unwrap().text().await.unwrap(), "ok");
    assert_eq!(srv.accepted_conns(), 2, "block_private_ips=true must not reuse permissive keep-alive socket");
    assert_eq!(http.get(&url).block_private_ips(true).allow_loopback(true).send().await.unwrap().text().await.unwrap(), "ok");
    assert_eq!(srv.accepted_conns(), 2, "pinned SSRF connection should be reused before pin_ttl elapses");
    let (ctx_exp, http_exp) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().workers(1).pin_ttl(Duration::ZERO));
    assert_eq!(http_exp.get(&url).block_private_ips(true).allow_loopback(true).send().await.unwrap().text().await.unwrap(), "ok");
    assert_eq!(srv.accepted_conns(), 3);
    assert_eq!(http_exp.get(&url).block_private_ips(true).allow_loopback(true).send().await.unwrap().text().await.unwrap(), "ok");
    assert_eq!(srv.accepted_conns(), 4, "expired pinned pool entry must not reuse stale keep-alive socket");
    assert_ssrf_blocked(&http.get(&url).block_private_ips(true).allow_loopback(false).send().await.unwrap_err());
    assert_eq!((srv.accepted_conns(), srv.total_reqs.load(Ordering::SeqCst)), (4, 5));
    ctx_exp.fiber().dispose().await.unwrap();
    ctx.fiber().dispose().await.unwrap();
  });

  http_test!(request_rejects_duplicate_and_invalid_content_length_before_network, {
    let srv = spawn_ok_server(b"should-not-connect").await;
    let (ctx, http) = single_worker_http(HttpConfig::default());
    let url = srv.url_for("/cl-check");
    let dup_err = expect_err_code(http.post(&url).append_header("Content-Length", "4").append_header("Content-Length", "4").body("test").send().await, HttpErrorCode::ConfigError);
    assert!(dup_err.message().contains("duplicate Content-Length"), "unexpected error: {dup_err}");
    for bad in ["", "abc", "12a", "+5", "-5", " 5", "5 ", "4, 4", "99999999999999999999999999999"] {
      let err = expect_err_code(http.post(&url).header("Content-Length", bad).body("test").send().await, HttpErrorCode::ConfigError);
      assert!(err.message().contains("Content-Length"), "unexpected error for {bad:?}: {err}");
    }
    assert_eq!(srv.accepted_conns(), 0, "invalid Content-Length must be rejected before any network call");
    ctx.fiber().dispose().await.unwrap();
  });

  http_test!(redirect_proxy_resolution_failure_fails_closed_without_direct_fallback, {
    let origin = spawn_keep_alive_server("direct-leak").await;
    let redirector = spawn_redirect_server(302, format!("https://127.0.0.1:{}/secret", origin.addr().port())).await;
    let bad_proxy = ProxyConfig { http_proxy: Some(redirector.url()), https_proxy: Some("socks5://127.0.0.1:1080".into()), ..ProxyConfig::default() };
    let (ctx, http) = single_worker_http(HttpConfig::default());
    expect_err_code(http.get(redirector.url_for("/start")).proxy(bad_proxy).redirect(RedirectMode::Follow).send().await, HttpErrorCode::ConfigError);
    assert_eq!(origin.total_reqs.load(Ordering::SeqCst), 0, "must never silently fall back to direct connection on proxy resolution error");
    ctx.fiber().dispose().await.unwrap();
  });

  http_test!(high_fd ssrf_direct_reuses_keep_alive_across_72_distinct_endpoints_beyond_pool_limit, {
    use cordis_http::{FetchInit, HttpTransport, SSRF_BLOCKED_PREFIX};
    const ENDPOINT_COUNT: usize = 72;
    let mut servers = Vec::with_capacity(ENDPOINT_COUNT);
    for i in 0..ENDPOINT_COUNT {
      let body: &'static str = Box::leak(format!("ep-{i}").into_boxed_str());
      servers.push(spawn_keep_alive_server(body).await);
    }
    let dns_cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 256, ttl: Duration::from_secs(60) }, |host, _| {
      if host.ends_with(".cordis.test") { Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]) } else { Err(format!("unexpected host: {host}")) }
    });
    let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).pool_limit(ENDPOINT_COUNT).dns_cache(dns_cache)).unwrap();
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
      assert_eq!(srv.accepted_conns(), 1, "endpoint {i} must reuse its keep-alive connection within pool_limit");
    }
    // Strict SSRF (allow_loopback=false) must still fail closed without touching any server.
    let blocked_url = Url::parse(&format!("http://ep-0.cordis.test:{}/blocked", servers[0].addr().port())).unwrap();
    let err = transport
      .fetch(blocked_url, FetchInit { method: "GET".into(), keep_alive: Some(true), block_private_ips: true, allow_loopback: false, ..FetchInit::default() })
      .await
      .expect_err("strict SSRF must block loopback");
    assert_err_code(&err, HttpErrorCode::ConfigError);
    assert!(err.message().starts_with(SSRF_BLOCKED_PREFIX), "unexpected error: {}", err.message());
    assert_eq!(servers[0].total_reqs.load(Ordering::SeqCst), 2, "blocked SSRF request must not reach server");
    transport.close();
  });

  http_test!(pinned_direct_ssrf_and_https_connect_proxy_isolate_target_ip_changes, {
    #[cfg(feature = "tls")]
    use cordis_http::ProxyConfig;
    use cordis_http::{FetchInit, HttpTransport};
    // 1. Direct with block_private_ips=true (allow_loopback=true): explicit pinned_addrs changes
    //    on the same hostname must isolate pooled connections while reusing keep-alive per IP.
    let (srv_a, srv_b) = (spawn_keep_alive_server("ssrf-a").await, spawn_keep_alive_server("ssrf-b").await);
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
      use crate::common::tls_pki::{spawn_tls_keep_alive_server, test_tls_config};
      let (tls_a, tls_b) = (spawn_tls_keep_alive_server("connect-tls-a").await, spawn_tls_keep_alive_server("connect-tls-b").await);
      for block_private_ips in [false, true] {
        let (proxy, seen_connects) = spawn_connect_proxy(None).await;
        let mut cfg = HttpConfig::default().with_tls(test_tls_config()).with_proxy(ProxyConfig::https(proxy.url()));
        cfg.keep_alive = Some(true);
        if block_private_ips {
          cfg.block_private_ips = Some(true);
          cfg.allow_loopback = Some(true);
        }
        let (ctx, http) = single_worker_http(cfg);
        let https_url = format!("https://localhost:{}/probe", tls_a.port());
        for (addr, expected) in [(tls_a.addr(), "connect-tls-a"), (tls_b.addr(), "connect-tls-b"), (tls_a.addr(), "connect-tls-a"), (tls_b.addr(), "connect-tls-b")] {
          assert_eq!(http.get(&https_url).pinned_addrs(vec![addr]).send().await.unwrap().text().await.unwrap(), expected);
        }
        assert_eq!(
          *seen_connects.lock().unwrap(),
          vec![format!("CONNECT {} HTTP/1.1", tls_a.addr()), format!("CONNECT {} HTTP/1.1", tls_b.addr())],
          "block_private_ips={block_private_ips}: distinct pinned target IPs must establish 2 isolated CONNECT tunnels and reuse each without aliasing"
        );
        ctx.fiber().dispose().await.unwrap();
      }
    }
  });

  http_test!(request_header_validators_reject_crlf_null_host_override_and_hop_by_hop_smuggling, {
    let srv = spawn_ok_server(b"should-not-connect").await;
    let (ctx, http) = single_worker_http(HttpConfig::default());
    let url = srv.url_for("/hdr-sec");
    for (name, val) in [
      ("X-Test", "ok\r\nX-Injected: evil"),
      ("X-Test", "ok\nX-Injected: evil"),
      ("X-Test", "ok\rX-Injected: evil"),
      ("X-Test", "bad\0null"),
      ("X-Test", "ctrl\x1fbyte"),
      ("X-Test", "bad\x7fdel"),
      ("X-Test", "bad\x0bvt"),
      ("", "val"),
      ("Bad Name", "val"),
      ("Bad:Name", "val"),
      ("Bad\r\nName", "val"),
      ("Bad\0Name", "val"),
      ("X/Slash", "val"),
      ("X(Paren)", "val"),
    ] {
      let err = http.get(&url).header(name, val).send().await.expect_err(&format!("must reject header ({name:?}, {val:?})"));
      assert_eq!(err.code(), Some(HttpErrorCode::ConfigError), "expected ConfigError for ({name:?}, {val:?})");
    }
    for bad_host in ["", "evil.com/path", "evil.com?q=1", "evil.com#frag", "user@evil.com", "evil.com host2", "evil.com\r\nX-Smuggled: 1"] {
      let err = http.get(&url).header("Host", bad_host).send().await.expect_err(&format!("must reject Host={bad_host:?}"));
      assert_eq!(err.code(), Some(HttpErrorCode::ConfigError), "expected ConfigError for Host={bad_host:?}");
    }
    for bad_te in ["", "gzip", "identity", "chunked, chunked", "gzip, chunked", "chunked, deflate"] {
      let err = http.post(&url).header("Transfer-Encoding", bad_te).body("abc").send().await.expect_err(&format!("must reject Transfer-Encoding={bad_te:?}"));
      assert_eq!(err.code(), Some(HttpErrorCode::ConfigError), "expected ConfigError for Transfer-Encoding={bad_te:?}");
    }
    let dup_te = http.post(&url).header("Transfer-Encoding", "chunked").append_header("Transfer-Encoding", "chunked").body("abc").send().await.expect_err("must reject duplicate Transfer-Encoding");
    assert_err_code(&dup_te, HttpErrorCode::ConfigError);
    let conflict_err = expect_err_code(http.post(&url).header("Transfer-Encoding", "chunked").header("Content-Length", "3").body("abc").send().await, HttpErrorCode::ConfigError);
    assert!(conflict_err.message().contains("conflicting Transfer-Encoding and Content-Length"), "unexpected error: {conflict_err}");
    assert_eq!(srv.accepted_conns(), 0, "all rejected header cases must fail before dialing upstream");
    ctx.fiber().dispose().await.unwrap();
  });

  http_test!(pinned_ip_pool_isolates_distinct_targets_and_dns_clear_invalidates_direct_pool, {
    let (srv_a, srv_b) = (spawn_keep_alive_server("from-a").await, spawn_keep_alive_server("from-b").await);
    let (addr_a, addr_b) = (srv_a.addr(), srv_b.addr());
    let (ctx, http) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().workers(1).pin_ttl(Duration::from_secs(60)));
    let shared_url = "http://pin-iso.cordis.test:8080/check";
    assert_eq!(http.get(shared_url).pinned_addrs(vec![addr_a]).send().await.unwrap().text().await.unwrap(), "from-a");
    assert_eq!((srv_a.accepted_conns(), srv_b.accepted_conns()), (1, 0));
    assert_eq!(http.get(shared_url).pinned_addrs(vec![addr_b]).send().await.unwrap().text().await.unwrap(), "from-b");
    assert_eq!((srv_a.accepted_conns(), srv_b.accepted_conns()), (1, 1), "distinct pinned_addrs must dial separate pooled sockets");
    assert_eq!(http.get(shared_url).pinned_addrs(vec![addr_a]).send().await.unwrap().text().await.unwrap(), "from-a");
    assert_eq!((srv_a.accepted_conns(), srv_b.accepted_conns()), (1, 1));
    ctx.fiber().dispose().await.unwrap();
    let lookups = Arc::new(AtomicUsize::new(0));
    let lookups_dns = Arc::clone(&lookups);
    let dns_cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 16, ttl: Duration::from_secs(60) }, move |_host, _| {
      lookups_dns.fetch_add(1, Ordering::SeqCst);
      Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])
    });
    assert_eq!(dns_cache.generation(), 0);
    let (ctx_dns, http_dns) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().workers(1).pin_ttl(Duration::from_secs(60)).dns_cache(dns_cache.clone()));
    let dns_url = format!("http://clear-inval.cordis.test:{}/item", srv_a.addr().port());
    let conns_before = srv_a.accepted_conns();
    for _ in 0..2 {
      assert_eq!(http_dns.get(&dns_url).block_private_ips(true).allow_loopback(true).send().await.unwrap().text().await.unwrap(), "from-a");
    }
    assert_eq!(srv_a.accepted_conns(), conns_before + 1, "second request within DNS TTL reuses pooled SSRF socket");
    dns_cache.clear();
    assert_eq!(dns_cache.generation(), 1);
    assert_eq!(http_dns.get(&dns_url).block_private_ips(true).allow_loopback(true).send().await.unwrap().text().await.unwrap(), "from-a");
    assert_eq!(srv_a.accepted_conns(), conns_before + 2, "SsrfDnsCache::clear() must immediately invalidate pooled direct connections");
    assert_eq!(lookups.load(Ordering::SeqCst), 2);
    ctx_dns.fiber().dispose().await.unwrap();
    assert_eq!(NtexTransportConfig::default().pin_ttl, Duration::from_millis(cordis_http::DEFAULT_DNS_CACHE_TTL_MS));
    let zero_ttl_dns = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 16, ttl: Duration::ZERO }, |_host, _| Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]));
    let (ctx_cap, http_cap) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().workers(1).pin_ttl(Duration::from_secs(60)).dns_cache(zero_ttl_dns));
    let cap_before = srv_a.accepted_conns();
    for _ in 0..2 {
      assert_eq!(http_cap.get(&dns_url).block_private_ips(true).allow_loopback(true).send().await.unwrap().text().await.unwrap(), "from-a");
    }
    assert_eq!(srv_a.accepted_conns(), cap_before + 2, "pin_ttl must be capped to SsrfDnsCache TTL=0 so keep-alive sockets are not reused");
    ctx_cap.fiber().dispose().await.unwrap();
  });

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

  #[cfg(feature = "tls")]
  http_test!(proxy_connect_response_rejects_duplicate_content_length_and_bare_lf, {
    use tokio::io::AsyncWriteExt;
    for raw_resp in [
      b"HTTP/1.1 200 Connection Established\n\n".as_slice(),
      b"HTTP/1.1 200 Connection Established\r\nX-Foo: bar\n\r\n".as_slice(),
      b"HTTP/1.1 200 Connection Established\r\nX-Foo: bar\nX-Baz: qux\r\n\r\n".as_slice(),
      b"HTTP/1.1 200 Connection Established\r\nContent-Length: 0\r\nContent-Length: 5\r\n\r\n".as_slice(),
    ] {
      let wire = raw_resp.to_vec();
      let bad_proxy = spawn_raw_server(move |mut sock| {
        let wire = wire.clone();
        async move {
          let mut leftover = Vec::new();
          if read_http_request(&mut sock, &mut leftover).await.is_some() {
            let _ = sock.write_all(&wire).await;
            let _ = sock.flush().await;
            std::future::pending::<()>().await;
          }
        }
      })
      .await;
      let (ctx, http) = single_worker_http(HttpConfig::default().with_proxy(ProxyConfig::https(bad_proxy.url())));
      let err = timed(http.get("https://localhost:443/probe").connect_timeout(2_000).send(), "malformed CONNECT response must fail promptly").await.expect_err("malformed CONNECT response must fail");
      assert_err_code(&err, HttpErrorCode::NetworkError);
      ctx.fiber().dispose().await.unwrap();
    }
  });

  #[cfg(feature = "tls")]
  http_test!(proxy_connect_allows_lf_in_error_bodies_and_coalesced_tunnel_payload, {
    use tokio::io::AsyncWriteExt;
    let large_lf_body = format!("<html>\n<body>\n{}\n</body>\n</html>\n", "proxy-error-line\n".repeat(1_200));
    assert!(large_lf_body.len() > 16 * 1024, "large error body must exceed MAX_HEAD_BYTES");
    let cases: [(&str, &str, &str); 4] = [
      ("407 Proxy Authentication Required", "<html>\n<body>Auth required</body>\n</html>\n", "HTTP 407 Proxy Authentication Required"),
      ("403 Forbidden", "access denied\npolicy blocked\n", "HTTP 403 Forbidden"),
      ("502 Bad Gateway", "upstream failed\nplease retry\n", "HTTP 502 Bad Gateway"),
      ("502 Bad Gateway", &large_lf_body, "HTTP 502 Bad Gateway"),
    ];
    for (status_line, body, expected_msg) in cases {
      let wire = format!("HTTP/1.1 {status_line}\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n{body}", body.len()).into_bytes();
      let err_proxy = spawn_raw_server(move |mut sock| {
        let wire = wire.clone();
        async move {
          let mut leftover = Vec::new();
          if read_http_request(&mut sock, &mut leftover).await.is_some() {
            let _ = sock.write_all(&wire).await;
            let _ = sock.flush().await;
          }
        }
      })
      .await;
      let (ctx, http) = single_worker_http(HttpConfig::default().with_proxy(ProxyConfig::https(err_proxy.url())));
      let err = timed(http.get("https://localhost:443/probe").connect_timeout(2_000).send(), "CONNECT error response with LF body must report HTTP status")
        .await
        .expect_err("non-200 CONNECT response must fail");
      assert_err_code_msg(&err, HttpErrorCode::NetworkError, expected_msg);
      assert!(!err.message().contains("bare LF"), "LF bytes in CONNECT error body must not trigger bare-LF framing error: {}", err.message());
      ctx.fiber().dispose().await.unwrap();
    }

    // Coalesced 200 CONNECT response + tunnel bytes containing 0x0A (TLS 1.2 fatal unexpected_message alert: 0x15 0x03 0x03 0x00 0x02 0x02 0x0a).
    let mut coalesced = b"HTTP/1.1 200 Connection Established\r\n\r\n".to_vec();
    coalesced.extend_from_slice(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x0a]);
    let coalesced_proxy = spawn_raw_server(move |mut sock| {
      let wire = coalesced.clone();
      async move {
        let mut leftover = Vec::new();
        if read_http_request(&mut sock, &mut leftover).await.is_some() {
          let _ = sock.write_all(&wire).await;
          let _ = sock.flush().await;
          std::future::pending::<()>().await;
        }
      }
    })
    .await;
    let (ctx, http) = single_worker_http(HttpConfig::default().with_proxy(ProxyConfig::https(coalesced_proxy.url())));
    let err =
      timed(http.get("https://localhost:443/probe").connect_timeout(2_000).send(), "coalesced 200 CONNECT + TLS alert must reach TLS layer").await.expect_err("TLS fatal alert must fail handshake");
    assert_err_code(&err, HttpErrorCode::NetworkError);
    assert!(!err.message().contains("bare LF"), "0x0A in coalesced tunnel payload must not trigger bare-LF error: {}", err.message());
    assert!(!err.message().contains("CONNECT"), "200 CONNECT response must decode cleanly before TLS alert: {}", err.message());
    ctx.fiber().dispose().await.unwrap();
  });

  #[tokio::test]
  async fn ssrf_dns_cache_bounds_timeout_and_concurrency() {
    use cordis_http::SsrfError;
    let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
    let release_rx = Arc::new(std::sync::Mutex::new(release_rx));
    let timeout_cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 16, ttl: Duration::from_secs(60) }, move |_, _| {
      let _ = release_rx.lock().unwrap().recv();
      Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))])
    })
    .with_lookup_timeout(Duration::from_millis(40));
    let err = timed(timeout_cache.resolve_host_port_with_loopback("slow.cordis.test", 443, false), "DNS timeout must fire promptly").await.expect_err("slow DNS lookup must time out");
    assert!(matches!(err, SsrfError::DnsResolutionFailed { ref reason, .. } if reason.contains("timed out")), "unexpected err: {err:?}");
    let _ = release_tx.send(());

    let (started_tx, mut started_rx) = tokio::sync::mpsc::unbounded_channel::<String>();
    let (rel_a_tx, rel_a_rx) = std::sync::mpsc::channel::<()>();
    let (rel_b_tx, rel_b_rx) = std::sync::mpsc::channel::<()>();
    let (rel_a_rx, rel_b_rx) = (Arc::new(std::sync::Mutex::new(rel_a_rx)), Arc::new(std::sync::Mutex::new(rel_b_rx)));
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_r = Arc::clone(&calls);
    let bounded_cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 16, ttl: Duration::from_secs(60) }, move |host, _| {
      calls_r.fetch_add(1, Ordering::SeqCst);
      let _ = started_tx.send(host.to_owned());
      match host {
        "slot1.cordis.test" => {
          let _ = rel_a_rx.lock().unwrap().recv();
          Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 1))])
        }
        "slot2.cordis.test" => {
          let _ = rel_b_rx.lock().unwrap().recv();
          Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 2))])
        }
        _ => Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 3))]),
      }
    })
    .with_max_concurrent_lookups(2)
    .with_lookup_timeout(Duration::from_millis(80));
    let (c1, c2) = (bounded_cache.clone(), bounded_cache.clone());
    let h1 = tokio::spawn(async move { c1.resolve_host_port_with_loopback("slot1.cordis.test", 443, false).await });
    let h2 = tokio::spawn(async move { c2.resolve_host_port_with_loopback("slot2.cordis.test", 443, false).await });
    for _ in 0..2 {
      timed(started_rx.recv(), "blocked DNS slot must start").await.unwrap();
    }
    let third_err = timed(bounded_cache.resolve_host_port_with_loopback("slot3.cordis.test", 443, false), "3rd lookup must fail on concurrency cap")
      .await
      .expect_err("3rd concurrent DNS lookup must fail while 2 slots are occupied");
    assert!(matches!(third_err, SsrfError::DnsResolutionFailed { ref reason, .. } if reason.contains("timed out")), "unexpected err: {third_err:?}");
    assert_eq!(calls.load(Ordering::SeqCst), 2, "concurrency semaphore must cap simultaneous blocking lookups to 2");
    let _ = rel_a_tx.send(());
    let _ = rel_b_tx.send(());
    let _ = (h1.await, h2.await);
  }

  #[test]
  fn https_proxy_url_parsing_and_default_ports() {
    let https_def = cordis_http::ResolvedProxy::from_url("https://proxy.example").unwrap();
    assert!((https_def.is_https, https_def.host.as_str(), https_def.port) == (true, "proxy.example", 443));
    let https_auth = cordis_http::ResolvedProxy::from_url("https://alice:secret@proxy.example:8443").unwrap();
    assert!((https_auth.is_https, https_auth.host.as_str(), https_auth.port) == (true, "proxy.example", 8443));
    assert!(https_auth.authorization.is_some());
    assert!(!https_auth.sanitized_url.contains("secret"));
    assert!(!format!("{https_auth:?}").contains("secret"));
    let http_def = cordis_http::ResolvedProxy::from_url("http://proxy.example").unwrap();
    assert!((http_def.is_https, http_def.port) == (false, 80));
    let bad = cordis_http::ResolvedProxy::from_url("socks5://proxy.example:1080").unwrap_err();
    assert_err_code(&bad, HttpErrorCode::ConfigError);
  }

  #[cfg(feature = "tls")]
  http_test!(https_egress_proxy_and_request_builder_tls_override, {
    use crate::common::tls_pki::{build_default_tls_server_config, spawn_tls_keep_alive_server, spawn_tls_raw_server, test_tls_config};
    use std::io::{Read, Write};

    // 1. Per-request RequestBuilder::tls(...) override against custom-CA TLS origin.
    let tls_origin = spawn_tls_keep_alive_server("per-req-tls-ok").await;
    let (ctx, http) = single_worker_http(HttpConfig::default());
    let tls_url = format!("https://localhost:{}/hello", tls_origin.port());
    let untrusted_err = http.get(&tls_url).send().await.expect_err("default webpki roots must reject test CA");
    assert_err_code(&untrusted_err, HttpErrorCode::NetworkError);
    let ok_body = http.get(&tls_url).tls(test_tls_config()).send().await.expect("RequestBuilder::tls must trust custom CA").text().await.unwrap();
    assert_eq!(ok_body, "per-req-tls-ok");

    // 2. HTTPS forward proxy for http:// target (encrypts request + Proxy-Authorization to proxy).
    let plain_origin = spawn_ok_server(b"via-https-forward-proxy").await;
    let seen_fwd_auth = Arc::new(std::sync::Mutex::new(None::<String>));
    let seen_fwd_auth_srv = Arc::clone(&seen_fwd_auth);
    let tls_fwd_proxy = spawn_tls_raw_server(build_default_tls_server_config(), move |stream| {
      let (mut buf, mut tmp) = (Vec::new(), [0u8; 4096]);
      while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        match stream.read(&mut tmp) {
          Ok(0) | Err(_) => return,
          Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
      }
      let head_end = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
      let (req_line, headers) = parse_header_map(&String::from_utf8_lossy(&buf[..head_end]));
      *seen_fwd_auth_srv.lock().unwrap() = headers.get("proxy-authorization").cloned();
      let target = req_line.split_whitespace().nth(1).unwrap_or("");
      let url = Url::parse(target).unwrap();
      let mut up = std::net::TcpStream::connect((url.host_str().unwrap(), url.port_or_known_default().unwrap())).unwrap();
      let req = format!("GET {} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", url.path());
      up.write_all(req.as_bytes()).unwrap();
      let mut raw = Vec::new();
      up.read_to_end(&mut raw).unwrap();
      let _ = (stream.write_all(&raw), stream.flush());
    })
    .await;
    let fwd_proxy_url = format!("https://alice:secret@localhost:{}", tls_fwd_proxy.port());
    let fwd_body =
      http.get(plain_origin.url_for("/items")).proxy(ProxyConfig::http(&fwd_proxy_url)).tls(test_tls_config()).send().await.expect("HTTPS forward proxy request must succeed").text().await.unwrap();
    assert_eq!(fwd_body, "via-https-forward-proxy");
    assert!(seen_fwd_auth.lock().unwrap().as_deref().is_some_and(|v| v.starts_with("Basic ")));
    // Without trusting the proxy CA, HTTPS proxy must fail closed.
    let bad_proxy_tls = http.get(plain_origin.url_for("/items")).proxy(ProxyConfig::http(&fwd_proxy_url)).send().await.expect_err("untrusted HTTPS proxy CA must fail");
    assert_err_code(&bad_proxy_tls, HttpErrorCode::NetworkError);

    // 3. HTTPS CONNECT tunnel proxy for https:// target (TLS-in-TLS).
    let seen_connect = Arc::new(std::sync::Mutex::new(Vec::<(String, Option<String>)>::new()));
    let seen_connect_srv = Arc::clone(&seen_connect);
    let tls_connect_proxy = spawn_raw_server(move |tcp| {
      let seen = Arc::clone(&seen_connect_srv);
      async move {
        let _ = tokio::task::spawn_blocking(move || {
          let Ok(std_tcp) = tcp.into_std() else { return };
          let _ = (std_tcp.set_nonblocking(false), std_tcp.set_read_timeout(Some(Duration::from_secs(5))), std_tcp.set_write_timeout(Some(Duration::from_secs(5))));
          let Ok(mut conn) = rustls::ServerConnection::new(build_default_tls_server_config()) else { return };
          let mut tcp_ref = &std_tcp;
          let mut stream = rustls::Stream::new(&mut conn, &mut tcp_ref);
          let (mut buf, mut tmp) = (Vec::new(), [0u8; 4096]);
          while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
            match stream.read(&mut tmp) {
              Ok(0) | Err(_) => return,
              Ok(n) => buf.extend_from_slice(&tmp[..n]),
            }
          }
          let head_end = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
          let (req_line, headers) = parse_header_map(&String::from_utf8_lossy(&buf[..head_end]));
          let authority = req_line.split_whitespace().nth(1).unwrap_or("").to_owned();
          seen.lock().unwrap().push((req_line, headers.get("proxy-authorization").cloned()));
          let Ok(mut up) = std::net::TcpStream::connect(&authority) else { return };
          let _ = (up.set_read_timeout(Some(Duration::from_millis(50))), up.set_write_timeout(Some(Duration::from_secs(5))));
          let _ = (stream.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n"), stream.flush());
          let _ = std_tcp.set_read_timeout(Some(Duration::from_millis(50)));
          let leftover = &buf[head_end + 4..];
          if !leftover.is_empty() {
            let _ = up.write_all(leftover);
          }
          let mut c2u = [0u8; 4096];
          let mut u2c = [0u8; 4096];
          loop {
            let mut progressed = false;
            match stream.read(&mut c2u) {
              Ok(0) => break,
              Ok(n) => {
                if up.write_all(&c2u[..n]).is_err() {
                  break;
                }
                progressed = true;
              }
              Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
              Err(_) => break,
            }
            match up.read(&mut u2c) {
              Ok(0) => break,
              Ok(n) => {
                if stream.write_all(&u2c[..n]).is_err() || stream.flush().is_err() {
                  break;
                }
                progressed = true;
              }
              Err(e) if matches!(e.kind(), std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut) => {}
              Err(_) => break,
            }
            if !progressed {
              std::thread::yield_now();
            }
          }
        })
        .await;
      }
    })
    .await;
    let connect_proxy_url = format!("https://bob:topsecret@localhost:{}", tls_connect_proxy.port());
    let tunnel_body =
      http.get(&tls_url).proxy(ProxyConfig::https(&connect_proxy_url)).tls(test_tls_config()).send().await.expect("HTTPS CONNECT tunnel through HTTPS proxy must succeed").text().await.unwrap();
    assert_eq!(tunnel_body, "per-req-tls-ok");
    {
      let captured = seen_connect.lock().unwrap();
      assert_eq!(captured.len(), 1);
      assert!(captured[0].0.starts_with(&format!("CONNECT localhost:{} HTTP/1.1", tls_origin.port())));
      assert!(captured[0].1.as_deref().is_some_and(|v| v.starts_with("Basic ")));
    }
    ctx.fiber().dispose().await.unwrap();
  });

  #[test]
  fn resolved_proxy_precomputes_auth_digest_consistently() {
    let no_auth = cordis_http::ResolvedProxy::from_url("http://proxy.example:8080").unwrap();
    assert_eq!(no_auth.auth_digest(), None);
    let auth_a1 = cordis_http::ResolvedProxy::from_url("https://alice:secret@proxy.example:8443").unwrap();
    let auth_a2 = cordis_http::ResolvedProxy::from_url("https://alice:secret@proxy.example:8443").unwrap();
    let auth_b = cordis_http::ResolvedProxy::from_url("https://bob:secret@proxy.example:8443").unwrap();
    let d_a1 = auth_a1.auth_digest().expect("authenticated proxy must have precomputed auth_digest");
    assert_eq!(Some(d_a1), auth_a1.auth_digest(), "repeated auth_digest() calls must return identical precomputed digest");
    assert_eq!(Some(d_a1), auth_a2.auth_digest(), "identical credentials must produce identical auth_digest");
    assert_ne!(Some(d_a1), auth_b.auth_digest(), "distinct credentials must produce distinct auth_digest");
  }

  #[cfg(feature = "tls")]
  http_test!(https_proxy_reuses_prebuilt_http11_tls_config_across_repeated_connects, {
    use crate::common::tls_pki::{build_default_tls_server_config, spawn_tls_raw_server, test_tls_config};
    use std::io::{Read, Write};

    let plain_origin = spawn_keep_alive_server("via-prebuilt-tls").await;
    let alpn_seen = Arc::new(std::sync::Mutex::new(Vec::<Option<Vec<u8>>>::new()));
    let alpn_seen_srv = Arc::clone(&alpn_seen);
    let mut srv_cfg = (*build_default_tls_server_config()).clone();
    srv_cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let tls_fwd_proxy = spawn_tls_raw_server(Arc::new(srv_cfg), move |stream| {
      let (mut buf, mut tmp) = (Vec::new(), [0u8; 4096]);
      while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
        match stream.read(&mut tmp) {
          Ok(0) | Err(_) => return,
          Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
      }
      alpn_seen_srv.lock().unwrap().push(stream.conn.alpn_protocol().map(<[u8]>::to_vec));
      let head_end = buf.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
      let (req_line, headers) = parse_header_map(&String::from_utf8_lossy(&buf[..head_end]));
      assert!(headers.get("proxy-authorization").is_some_and(|v| v.starts_with("Basic ")));
      let target = req_line.split_whitespace().nth(1).unwrap_or("");
      let url = Url::parse(target).unwrap();
      let mut up = std::net::TcpStream::connect((url.host_str().unwrap(), url.port_or_known_default().unwrap())).unwrap();
      let req = format!("GET {} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n", url.path());
      up.write_all(req.as_bytes()).unwrap();
      let mut raw = Vec::new();
      up.read_to_end(&mut raw).unwrap();
      let _ = (stream.write_all(&raw), stream.flush());
    })
    .await;
    let proxy_url = format!("https://alice:secret@localhost:{}", tls_fwd_proxy.port());
    let (ctx, http) = single_worker_http(HttpConfig { keep_alive: Some(false), ..HttpConfig::default() }.with_proxy(ProxyConfig::http(&proxy_url)));
    // Issue multiple keep_alive=false requests so ProxyBase::wrap_io executes multiple fresh TLS handshakes
    // against the shared prebuilt HTTP/1.1 TLS config.
    for i in 0..4 {
      let body = http.get(plain_origin.url_for(&format!("/req/{i}"))).tls(test_tls_config()).send().await.expect("HTTPS proxy request must succeed").text().await.unwrap();
      assert_eq!(body, "via-prebuilt-tls");
    }
    {
      let negotiated = alpn_seen.lock().unwrap();
      assert_eq!(negotiated.len(), 4);
      assert!(negotiated.iter().all(|p| p.as_deref() == Some(b"http/1.1".as_slice())), "HTTPS proxy must negotiate http/1.1 ALPN on every connect: {negotiated:?}");
    }
    ctx.fiber().dispose().await.unwrap();
  });
}
