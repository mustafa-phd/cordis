use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use cordis_core::Context;
use cordis_fs::{Fs, FsProvider, LocalFs};
use cordis_http::{
  DnsCacheConfig, FetchInit, Http, HttpConfig, HttpErrorCode, HttpHeaders, HttpTransport, NtexHttpTransport, NtexTransportConfig, RedirectMode, RequestBody, RequestConfig, SSRF_BLOCKED_PREFIX,
  SsrfDnsCache, SsrfError, handle_data_url, handle_file_url,
};
use url::Url;

use crate::common::{TempDirGuard, spawn_http_server, spawn_keep_alive_server};

#[allow(clippy::field_reassign_with_default)]
fn direct_fetch_init(pinned_addrs: Option<Vec<SocketAddr>>, block_private_ips: bool, allow_loopback: bool, keep_alive: Option<bool>) -> FetchInit {
  let mut init = FetchInit::default();
  init.method = "GET".to_owned();
  init.headers = HttpHeaders::new();
  init.body = RequestBody::Empty;
  init.keep_alive = keep_alive;
  init.redirect = RedirectMode::Manual;
  init.connect_timeout = Some(2_000);
  init.headers_timeout = Some(2_000);
  init.pinned_addrs = pinned_addrs;
  init.block_private_ips = block_private_ips;
  init.allow_loopback = allow_loopback;
  init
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
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let srv = spawn_keep_alive_server("pooled-ok").await;
  let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap();

  for i in 0..20 {
    let host = if i % 2 == 0 { "Pinned.Cordis.Invalid" } else { "pinned.cordis.invalid" };
    let url = Url::parse(&format!("http://{host}:{}/req/{i}", srv.addr().port())).unwrap();
    let addrs = if i % 3 == 0 { vec![srv.addr(), srv.addr()] } else { vec![srv.addr()] };
    let resp = transport.fetch(url, direct_fetch_init(Some(addrs), false, false, None)).await.expect("pinned direct request must succeed");
    assert_eq!(resp.text().await.unwrap(), "pooled-ok");
  }

  assert_eq!(srv.total_reqs.load(Ordering::SeqCst), 20);
  assert_eq!(srv.accepted_conns(), 1, "repeated pinned direct requests to the same host/port/IP set must reuse 1 keep-alive connection");
  assert_eq!(srv.close_headers_seen.load(Ordering::SeqCst), 0, "pooled pinned direct requests must not inject Connection: close by default");

  transport.close();
}

#[tokio::test]
async fn pinned_direct_respects_explicit_keep_alive_false() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let srv = spawn_keep_alive_server("close-ok").await;
  let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap();
  let url = Url::parse(&format!("http://close-test.cordis.invalid:{}/probe", srv.addr().port())).unwrap();

  for _ in 0..3 {
    let resp = transport.fetch(url.clone(), direct_fetch_init(Some(vec![srv.addr()]), false, false, Some(false))).await.expect("pinned direct request with keep_alive=false must succeed");
    assert_eq!(resp.text().await.unwrap(), "close-ok");
  }

  assert_eq!(srv.total_reqs.load(Ordering::SeqCst), 3);
  assert_eq!(srv.close_headers_seen.load(Ordering::SeqCst), 3);
  assert_eq!(srv.accepted_conns(), 3);

  transport.close();
}

#[tokio::test]
async fn pinned_direct_isolates_same_hostname_across_ip_sets_and_fails_closed() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let srv_a = spawn_keep_alive_server("server-a").await;
  let srv_b = spawn_keep_alive_server("server-b").await;
  let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap();
  let url = Url::parse(&format!("http://same-host.cordis.invalid:{}/probe", srv_a.addr().port())).unwrap();

  for _ in 0..3 {
    let resp = transport.fetch(url.clone(), direct_fetch_init(Some(vec![srv_a.addr()]), false, false, None)).await.unwrap();
    assert_eq!(resp.text().await.unwrap(), "server-a");
  }

  for _ in 0..3 {
    let resp = transport.fetch(url.clone(), direct_fetch_init(Some(vec![srv_b.addr()]), false, false, None)).await.unwrap();
    assert_eq!(resp.text().await.unwrap(), "server-b");
  }

  let resp = transport.fetch(url.clone(), direct_fetch_init(Some(vec![srv_a.addr()]), false, false, None)).await.unwrap();
  assert_eq!(resp.text().await.unwrap(), "server-a");

  assert_eq!(srv_a.accepted_conns(), 1);
  assert_eq!(srv_a.total_reqs.load(Ordering::SeqCst), 4);
  assert_eq!(srv_b.accepted_conns(), 3);
  assert_eq!(srv_b.total_reqs.load(Ordering::SeqCst), 3);

  let empty_err = transport.fetch(url.clone(), direct_fetch_init(Some(Vec::new()), false, false, None)).await.expect_err("empty pinned_addrs must fail closed");
  assert_eq!(empty_err.code(), Some(HttpErrorCode::NetworkError));

  let ssrf_err = transport.fetch(url.clone(), direct_fetch_init(Some(vec![srv_a.addr()]), true, false, None)).await.expect_err("private pinned_addrs with block_private_ips=true must fail closed");
  assert_eq!(ssrf_err.code(), Some(HttpErrorCode::ConfigError));
  assert!(ssrf_err.message().contains(SSRF_BLOCKED_PREFIX), "expected SSRF blocked message, got: {}", ssrf_err.message());
  assert_eq!(srv_a.total_reqs.load(Ordering::SeqCst), 4, "blocked request must not dial or reuse server A's socket");

  transport.close();
}

#[tokio::test]
async fn pinned_direct_shares_worker_client_without_evicting_at_small_pool_limit() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let srv_a = spawn_keep_alive_server("srv-a").await;
  let srv_b = spawn_keep_alive_server("srv-b").await;
  let srv_c = spawn_keep_alive_server("srv-c").await;

  let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).pool_limit(2)).unwrap();

  let url_a = Url::parse(&format!("http://a.cordis.invalid:{}/", srv_a.addr().port())).unwrap();
  let url_b = Url::parse(&format!("http://b.cordis.invalid:{}/", srv_b.addr().port())).unwrap();
  let url_c = Url::parse(&format!("http://c.cordis.invalid:{}/", srv_c.addr().port())).unwrap();

  let r_a = transport.fetch(url_a.clone(), direct_fetch_init(Some(vec![srv_a.addr()]), false, false, None)).await.unwrap();
  assert_eq!(r_a.text().await.unwrap(), "srv-a");

  let r_b = transport.fetch(url_b.clone(), direct_fetch_init(Some(vec![srv_b.addr()]), false, false, None)).await.unwrap();
  assert_eq!(r_b.text().await.unwrap(), "srv-b");

  let r_c = transport.fetch(url_c.clone(), direct_fetch_init(Some(vec![srv_c.addr()]), false, false, None)).await.unwrap();
  assert_eq!(r_c.text().await.unwrap(), "srv-c");

  let r_b2 = transport.fetch(url_b, direct_fetch_init(Some(vec![srv_b.addr()]), false, false, None)).await.unwrap();
  assert_eq!(r_b2.text().await.unwrap(), "srv-b");
  assert_eq!(srv_b.accepted_conns(), 1);

  let r_a2 = transport.fetch(url_a, direct_fetch_init(Some(vec![srv_a.addr()]), false, false, None)).await.unwrap();
  assert_eq!(r_a2.text().await.unwrap(), "srv-a");
  assert_eq!(srv_a.accepted_conns(), 1, "pinned direct hosts share the worker direct client and must not be evicted by pool_limit");

  transport.close();
}

#[tokio::test]
async fn pinned_direct_reuses_keep_alive_across_128_hosts_beyond_pool_limit() {
  let _fd_guard = crate::common::high_fd_test_guard().await;
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let srv = spawn_keep_alive_server("pinned-128").await;
  let addr = srv.addr();
  let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).pool_limit(4)).unwrap();

  const HOST_COUNT: usize = 128;
  let urls: Vec<Url> = (0..HOST_COUNT).map(|i| Url::parse(&format!("http://pinned-{i}.cordis.invalid:{}/probe", addr.port())).unwrap()).collect();

  for url in &urls {
    let resp = transport.fetch(url.clone(), direct_fetch_init(Some(vec![addr]), false, false, Some(true))).await.unwrap();
    assert_eq!(resp.text().await.unwrap(), "pinned-128");
  }
  assert_eq!(srv.total_reqs.load(Ordering::SeqCst), HOST_COUNT);
  assert_eq!(srv.accepted_conns(), HOST_COUNT);

  for url in &urls {
    let resp = transport.fetch(url.clone(), direct_fetch_init(Some(vec![addr]), false, false, Some(true))).await.unwrap();
    assert_eq!(resp.text().await.unwrap(), "pinned-128");
  }
  assert_eq!(srv.total_reqs.load(Ordering::SeqCst), HOST_COUNT * 2);
  assert_eq!(srv.accepted_conns(), HOST_COUNT, "all 128 pinned hosts must reuse keep-alive connections without LRU thrashing");

  transport.close();
}

#[tokio::test]
async fn keep_alive_false_reuses_no_keepalive_client_without_pooling_sockets() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let srv = spawn_keep_alive_server("noka-ok").await;
  let addr = srv.addr();
  let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap();
  let direct_url = Url::parse(&format!("http://127.0.0.1:{}/direct", addr.port())).unwrap();
  let pinned_url = Url::parse(&format!("http://noka-pin.cordis.invalid:{}/pinned", addr.port())).unwrap();

  // Warm keep-alive connection first.
  let r0 = transport.fetch(direct_url.clone(), direct_fetch_init(None, false, false, Some(true))).await.unwrap();
  assert_eq!(r0.text().await.unwrap(), "noka-ok");
  assert_eq!(srv.accepted_conns(), 1);

  // Repeated keep_alive=false direct and pinned requests must each open a fresh connection
  // while reusing the cached no-keepalive worker client.
  for _ in 0..5 {
    let r = transport.fetch(direct_url.clone(), direct_fetch_init(None, false, false, Some(false))).await.unwrap();
    assert_eq!(r.text().await.unwrap(), "noka-ok");
  }
  for _ in 0..5 {
    let r = transport.fetch(pinned_url.clone(), direct_fetch_init(Some(vec![addr]), false, false, Some(false))).await.unwrap();
    assert_eq!(r.text().await.unwrap(), "noka-ok");
  }
  assert_eq!(srv.close_headers_seen.load(Ordering::SeqCst), 10);
  assert_eq!(srv.accepted_conns(), 11);

  // Follow-up keep_alive=true direct request must still reuse the original pooled connection.
  let r_after = transport.fetch(direct_url, direct_fetch_init(None, false, false, Some(true))).await.unwrap();
  assert_eq!(r_after.text().await.unwrap(), "noka-ok");
  assert_eq!(srv.accepted_conns(), 11, "keep_alive=false traffic must not disturb keep-alive pool");

  transport.close();
}

#[tokio::test]
async fn concurrent_conflicting_explicit_pinned_addrs_same_host_port_isolated() {
  use tokio::io::AsyncWriteExt;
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
      let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nserver-a").await;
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
      let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nserver-b").await;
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

  // Empty DNS result with block_private_ips=true must fail closed with SSRF_BLOCKED_PREFIX.
  let empty_dns_url = Url::parse(&format!("http://empty-dns.cordis.test:{}/check", addr.port())).unwrap();
  let empty_dns_err = transport.fetch(empty_dns_url, direct_fetch_init(None, true, true, None)).await.expect_err("empty DNS result must fail closed");
  assert_eq!(empty_dns_err.code(), Some(HttpErrorCode::ConfigError));
  assert!(empty_dns_err.message().starts_with(SSRF_BLOCKED_PREFIX), "unexpected error: {}", empty_dns_err.message());

  // Empty explicit pinned_addrs with block_private_ips=true must fail closed with SSRF_BLOCKED_PREFIX.
  let empty_pin_url = Url::parse(&format!("http://no-pin.cordis.test:{}/check", addr.port())).unwrap();
  let empty_pin_err = transport.fetch(empty_pin_url, direct_fetch_init(Some(Vec::new()), true, true, None)).await.expect_err("empty pinned_addrs with block_private_ips=true must fail closed");
  assert_eq!(empty_pin_err.code(), Some(HttpErrorCode::ConfigError));
  assert!(empty_pin_err.message().starts_with(SSRF_BLOCKED_PREFIX), "unexpected error: {}", empty_pin_err.message());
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
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let srv = spawn_keep_alive_server("ok").await;
  let addr = srv.addr();
  let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap();
  let loopback_url = Url::parse(&format!("http://127.0.0.1:{}/probe", addr.port())).unwrap();
  let pinned_url = Url::parse(&format!("http://loopback.cordis.invalid:{}/probe", addr.port())).unwrap();

  let resp = transport.fetch(loopback_url.clone(), direct_fetch_init(None, true, true, Some(true))).await.expect("unpinned allow_loopback=true must permit 127.0.0.1");
  assert_eq!(resp.text().await.unwrap(), "ok");

  let strict_err = transport.fetch(loopback_url.clone(), direct_fetch_init(None, true, false, Some(true))).await.expect_err("strict unpinned request must fail closed on 127.0.0.1");
  assert_eq!(strict_err.code(), Some(HttpErrorCode::ConfigError));
  assert!(strict_err.message().contains(SSRF_BLOCKED_PREFIX));

  let pinned_resp = transport.fetch(pinned_url.clone(), direct_fetch_init(Some(vec![addr]), true, true, Some(true))).await.expect("pinned allow_loopback=true must permit 127.0.0.1");
  assert_eq!(pinned_resp.text().await.unwrap(), "ok");

  let strict_pinned_err = transport.fetch(pinned_url.clone(), direct_fetch_init(Some(vec![addr]), true, false, Some(true))).await.expect_err("strict pinned request must fail closed on 127.0.0.1");
  assert_eq!(strict_pinned_err.code(), Some(HttpErrorCode::ConfigError));
  assert!(strict_pinned_err.message().contains(SSRF_BLOCKED_PREFIX));

  for blocked_url in ["http://169.254.169.254/latest/meta-data/", "http://10.0.0.1/secret", "http://[::ffff:127.0.0.1]:80/secret", "http://[fec0::1]:80/secret"] {
    let err = transport.fetch(Url::parse(blocked_url).unwrap(), direct_fetch_init(None, true, true, Some(true))).await.expect_err("non-native-loopback private target must fail closed");
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    assert!(err.message().contains(SSRF_BLOCKED_PREFIX));
  }

  let pinned_meta: SocketAddr = "169.254.169.254:80".parse().unwrap();
  let pinned_meta_err =
    transport.fetch(pinned_url, direct_fetch_init(Some(vec![pinned_meta]), true, true, Some(true))).await.expect_err("pinned metadata IP must fail closed even with allow_loopback=true");
  assert_eq!(pinned_meta_err.code(), Some(HttpErrorCode::ConfigError));
  assert!(pinned_meta_err.message().contains(SSRF_BLOCKED_PREFIX));

  transport.close();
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

  let http_default = Http::register(&ctx, HttpConfig::default()).unwrap();
  for url in [file_url.as_str(), upper_file_url.as_str(), "data:text/plain,hello", "ftp://example.com/resource.txt"] {
    let err = http_default.get(url).block_private_ips(true).send().await.expect_err(&format!("expected SSRF rejection for {url}"));
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    assert!(err.message().starts_with(SSRF_BLOCKED_PREFIX), "unexpected error for {url}: {}", err.message());
  }

  let http_strict = http_default.extend(HttpConfig { block_private_ips: Some(true), ..HttpConfig::default() });
  for url in [file_url.as_str(), "data:text/plain;base64,SGVsbG8="] {
    let err = http_strict.request(url, RequestConfig::new()).await.expect_err(&format!("expected config-level SSRF rejection for {url}"));
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    assert!(err.message().starts_with(SSRF_BLOCKED_PREFIX));
  }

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

#[tokio::test(flavor = "current_thread")]
async fn ssrf_dns_cache_singleflight_coalesces_concurrent_cold_and_expired_misses() {
  let resolve_calls = Arc::new(AtomicUsize::new(0));
  let (started_tx, started_rx) = tokio::sync::oneshot::channel::<()>();
  let (release_tx, release_rx) = mpsc::channel::<()>();
  let release_rx = Arc::new(Mutex::new(release_rx));

  let calls_r = Arc::clone(&resolve_calls);
  let started_r = Mutex::new(Some(started_tx));
  let release_r = Arc::clone(&release_rx);

  let cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 16, ttl: Duration::from_secs(60) }, move |host, _| {
    assert_eq!(host, "singleflight.cordis.test");
    calls_r.fetch_add(1, Ordering::SeqCst);
    if let Some(tx) = started_r.lock().unwrap().take() {
      let _ = tx.send(());
    }
    let _ = release_r.lock().unwrap().recv();
    Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))])
  });

  const CALLERS: usize = 16;
  let mut handles = Vec::with_capacity(CALLERS);
  let leader_cache = cache.clone();
  handles.push(tokio::spawn(async move { leader_cache.resolve_host_port_with_loopback("SingleFlight.Cordis.Test.", 8000, false).await }));

  tokio::time::timeout(Duration::from_secs(2), started_rx).await.expect("leader must enter resolver").expect("leader started channel closed");

  let (joined_tx, mut joined_rx) = tokio::sync::mpsc::unbounded_channel::<bool>();
  for i in 1..CALLERS {
    let c = cache.clone();
    let tx = joined_tx.clone();
    let host = if i % 2 == 0 { "SingleFlight.Cordis.Test." } else { "singleflight.cordis.test" };
    let port = 8000 + i as u16;
    handles.push(tokio::spawn(async move {
      let fut = c.resolve_host_port_with_loopback(host, port, false);
      let mut fut = std::pin::pin!(fut);
      if let Some(res) = poll_until_pending(fut.as_mut()).await {
        let _ = tx.send(false);
        return res;
      }
      let _ = tx.send(true);
      fut.await
    }));
  }
  drop(joined_tx);

  for _ in 1..CALLERS {
    let suspended = tokio::time::timeout(Duration::from_secs(2), joined_rx.recv()).await.expect("follower must join singleflight").expect("follower arrival channel closed");
    assert!(suspended, "follower must suspend on in-flight singleflight lookup");
  }
  release_tx.send(()).unwrap();

  for (i, h) in handles.into_iter().enumerate() {
    let addrs = h.await.unwrap().expect("coalesced DNS lookup must succeed");
    assert_eq!(addrs, vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 8000 + i as u16)]);
  }
  assert_eq!(resolve_calls.load(Ordering::SeqCst), 1, "16 concurrent cold misses must coalesce into exactly 1 resolver invocation");

  let warm = cache.resolve_host_port_with_loopback("singleflight.cordis.test", 443, false).await.unwrap();
  assert_eq!(warm, vec!["93.184.216.34:443".parse().unwrap()]);
  assert_eq!(resolve_calls.load(Ordering::SeqCst), 1);

  let exp_calls = Arc::new(AtomicUsize::new(0));
  let (exp_started_tx, exp_started_rx) = tokio::sync::oneshot::channel::<()>();
  let (exp_release_tx, exp_release_rx) = mpsc::channel::<()>();
  let exp_release_rx = Arc::new(Mutex::new(exp_release_rx));

  let exp_calls_r = Arc::clone(&exp_calls);
  let exp_started_r = Mutex::new(Some(exp_started_tx));
  let exp_release_r = Arc::clone(&exp_release_rx);

  let exp_cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 16, ttl: Duration::ZERO }, move |host, _| {
    assert_eq!(host, "expired.cordis.test");
    let n = exp_calls_r.fetch_add(1, Ordering::SeqCst);
    if n == 1 {
      if let Some(tx) = exp_started_r.lock().unwrap().take() {
        let _ = tx.send(());
      }
      let _ = exp_release_r.lock().unwrap().recv();
    }
    Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 35))])
  });

  let primed = exp_cache.resolve_host_port_with_loopback("expired.cordis.test", 80, false).await.unwrap();
  assert_eq!(primed, vec!["93.184.216.35:80".parse().unwrap()]);
  assert_eq!(exp_calls.load(Ordering::SeqCst), 1);

  const EXP_CALLERS: usize = 12;
  let mut exp_handles = Vec::with_capacity(EXP_CALLERS);
  let exp_leader_cache = exp_cache.clone();
  exp_handles.push(tokio::spawn(async move { exp_leader_cache.resolve_host_port_with_loopback("expired.cordis.test", 9000, false).await }));

  tokio::time::timeout(Duration::from_secs(2), exp_started_rx).await.expect("expired-miss leader must enter resolver").expect("expired-miss started channel closed");

  let (exp_joined_tx, mut exp_joined_rx) = tokio::sync::mpsc::unbounded_channel::<bool>();
  for i in 1..EXP_CALLERS {
    let c = exp_cache.clone();
    let tx = exp_joined_tx.clone();
    let port = 9000 + i as u16;
    exp_handles.push(tokio::spawn(async move {
      let fut = c.resolve_host_port_with_loopback("expired.cordis.test", port, false);
      let mut fut = std::pin::pin!(fut);
      if let Some(res) = poll_until_pending(fut.as_mut()).await {
        let _ = tx.send(false);
        return res;
      }
      let _ = tx.send(true);
      fut.await
    }));
  }
  drop(exp_joined_tx);

  for _ in 1..EXP_CALLERS {
    let suspended =
      tokio::time::timeout(Duration::from_secs(2), exp_joined_rx.recv()).await.expect("expired-miss follower must join singleflight").expect("expired-miss follower arrival channel closed");
    assert!(suspended, "expired-miss follower must suspend on in-flight singleflight lookup");
  }
  exp_release_tx.send(()).unwrap();

  for (i, h) in exp_handles.into_iter().enumerate() {
    let addrs = h.await.unwrap().expect("coalesced expired lookup must succeed");
    assert_eq!(addrs, vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 35)), 9000 + i as u16)]);
  }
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

  phase.store(1, Ordering::SeqCst);
  let err_lb = cache.resolve_url(&url).await.expect_err("phase 2 rebinding to 127.0.0.1 must be rejected");
  assert_eq!(err_lb, SsrfError::BlockedIp { host: "rebind.cordis.test".to_owned(), ip: IpAddr::V4(Ipv4Addr::LOCALHOST) });
  assert_eq!(resolve_calls.load(Ordering::SeqCst), 2);

  phase.store(2, Ordering::SeqCst);
  let err_meta = cache.resolve_url(&url).await.expect_err("phase 2 rebinding to metadata IP must be rejected");
  assert_eq!(err_meta, SsrfError::BlockedIp { host: "rebind.cordis.test".to_owned(), ip: IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)) });
  assert_eq!(resolve_calls.load(Ordering::SeqCst), 3);

  phase.store(3, Ordering::SeqCst);
  let err_priv = cache.resolve_url(&url).await.expect_err("phase 2 rebinding to 10.0.0.1 must be rejected");
  assert_eq!(err_priv, SsrfError::BlockedIp { host: "rebind.cordis.test".to_owned(), ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)) });
  assert_eq!(resolve_calls.load(Ordering::SeqCst), 4);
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
  let http = Http::register_with(&ctx, HttpConfig::default(), Arc::new(Fs::new()), transport).unwrap();

  phase.store(1, Ordering::SeqCst);

  let err = http.get(&target_url).block_private_ips(true).send().await.expect_err("phase 2 rebinding fetch to 127.0.0.1 must be blocked");
  assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
  assert!(err.message().starts_with(SSRF_BLOCKED_PREFIX), "expected SSRF blocked prefix, got: {}", err.message());
  assert_eq!(srv.accepted_conns(), 0, "local listener must receive zero connections when DNS rebinding is blocked");

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "tls")]
mod tls_downgrade {
  use std::collections::HashMap;
  use std::io::{Read, Write};
  use std::sync::{Arc, Mutex};

  use cordis_core::Context;
  use cordis_fs::Fs;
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
      let mut buf = Vec::new();
      let mut tmp = [0u8; 4096];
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
      let head = String::from_utf8_lossy(&buf[..header_end]);
      let (path, headers) = parse_http_headers(&head);
      tls_cap_srv.lock().unwrap().push((path.clone(), headers));

      let location = format!("http://127.0.0.1:{plain_port}/target");
      let resp = if path == "/set-secure-cookie-and-downgrade" {
        format!("HTTP/1.1 302 Found\r\nSet-Cookie: secure_sess=top-secret-jar; Secure; Path=/\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
      } else {
        format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
      };
      let _ = stream.write_all(resp.as_bytes());
      let _ = stream.flush();
    })
    .await;
    let tls_port = tls_srv.port();

    let tls = HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes());
    let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().tls(tls)).expect("build transport"));
    let ctx = Context::new();
    let http = Http::register_with(&ctx, HttpConfig::default(), Arc::new(Fs::new()), transport).unwrap();

    let resp = http
      .get(format!("https://127.0.0.1:{tls_port}/downgrade"))
      .redirect(RedirectMode::Follow)
      .header("authorization", "Bearer super-secret-token")
      .header("cookie", "sid=explicit-secret-cookie")
      .header("x-trace-id", "trace-123")
      .send()
      .await
      .expect("HTTPS->HTTP redirect must complete");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text().await.unwrap(), "downgraded-ok");

    {
      let tls_reqs = tls_captured.lock().unwrap();
      assert_eq!(tls_reqs.len(), 1);
      assert_eq!(tls_reqs[0].0, "/downgrade");
      assert_eq!(tls_reqs[0].1.get("authorization").map(String::as_str), Some("Bearer super-secret-token"), "TLS hop must receive Authorization");
      assert_eq!(tls_reqs[0].1.get("cookie").map(String::as_str), Some("sid=explicit-secret-cookie"), "TLS hop must receive Cookie");
      assert_eq!(tls_reqs[0].1.get("x-trace-id").map(String::as_str), Some("trace-123"));
    }

    {
      let plain_reqs = plain_captured.lock().unwrap();
      assert_eq!(plain_reqs.len(), 1);
      assert_eq!(plain_reqs[0].0, "/target");
      assert!(!plain_reqs[0].1.contains_key("authorization"), "Authorization header MUST be stripped on HTTPS->HTTP same-host downgrade");
      assert!(!plain_reqs[0].1.contains_key("cookie"), "Cookie header MUST be stripped on HTTPS->HTTP same-host downgrade");
      assert_eq!(plain_reqs[0].1.get("x-trace-id").map(String::as_str), Some("trace-123"), "non-sensitive headers should remain intact");
    }

    ctx.fiber().dispose().await.unwrap();
  }
}

#[tokio::test]
async fn direct_ssrf_pins_validated_socket_addr_without_second_dns_lookup() {
  use crate::common::{read_http_request, spawn_raw_server};
  use std::sync::atomic::{AtomicUsize, Ordering};
  use tokio::io::AsyncWriteExt;

  let srv = spawn_raw_server(|mut sock| async move {
    let mut leftover = Vec::new();
    if let Some((_req_line, headers, _body)) = read_http_request(&mut sock, &mut leftover).await {
      let host = headers.iter().find(|(k, _)| k == "host").map(|(_, v)| v.as_str()).unwrap_or("");
      assert!(host.starts_with("pinned-direct.nonexistent.invalid:"), "Host header must preserve original hostname, got: {host}");
      let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 16\r\nConnection: close\r\n\r\ndirect-pinned-ok").await;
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
  let http = Http::register_with(&ctx, http_cfg, Arc::new(Fs::new()), transport).unwrap();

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
    let err = transport.fetch(Url::parse(blocked_url).unwrap(), direct_fetch_init(None, true, true, Some(true))).await.expect_err(&format!("expected SSRF rejection for {blocked_url}"));
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    assert!(err.message().starts_with(SSRF_BLOCKED_PREFIX), "unexpected error for {blocked_url}: {}", err.message());
  }
  assert_eq!(resolve_calls.load(Ordering::SeqCst), 0, "end-to-end blocked metadata/internal/local requests must not invoke DNS");

  transport.close();
}

#[tokio::test]
async fn unpinned_keep_alive_pool_isolated_from_pinned_addrs_http() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let srv_a = spawn_keep_alive_server("server-a").await;
  let srv_b = spawn_keep_alive_server("server-b").await;
  let url = Url::parse(&format!("http://127.0.0.1:{}/probe", srv_a.addr().port())).unwrap();

  // Order 1: unpinned keep-alive request to server A, then pinned request for same URL to server B.
  let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap();
  let r1 = transport.fetch(url.clone(), direct_fetch_init(None, false, false, Some(true))).await.unwrap();
  assert_eq!(r1.text().await.unwrap(), "server-a");
  assert_eq!(srv_a.accepted_conns(), 1);
  assert_eq!(srv_a.total_reqs.load(Ordering::SeqCst), 1);

  let r2 = transport.fetch(url.clone(), direct_fetch_init(Some(vec![srv_b.addr()]), false, false, Some(true))).await.unwrap();
  assert_eq!(r2.text().await.unwrap(), "server-b", "pinned request must not reuse idle unpinned keep-alive socket to server A");
  assert_eq!(srv_b.accepted_conns(), 1);
  assert_eq!(srv_b.total_reqs.load(Ordering::SeqCst), 1);
  assert_eq!(srv_a.total_reqs.load(Ordering::SeqCst), 1);

  // Follow-up unpinned request still reuses server A's keep-alive connection.
  let r3 = transport.fetch(url.clone(), direct_fetch_init(None, false, false, Some(true))).await.unwrap();
  assert_eq!(r3.text().await.unwrap(), "server-a");
  assert_eq!(srv_a.accepted_conns(), 1, "unpinned keep-alive requests must continue sharing their socket");
  assert_eq!(srv_a.total_reqs.load(Ordering::SeqCst), 2);
  transport.close();

  // Order 2 (reverse): pinned keep-alive request to server B first, then unpinned request to server A.
  let transport2 = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap();
  let r_pin = transport2.fetch(url.clone(), direct_fetch_init(Some(vec![srv_b.addr()]), false, false, Some(true))).await.unwrap();
  assert_eq!(r_pin.text().await.unwrap(), "server-b");

  let r_unpin = transport2.fetch(url, direct_fetch_init(None, false, false, Some(true))).await.unwrap();
  assert_eq!(r_unpin.text().await.unwrap(), "server-a", "unpinned request must not reuse idle pinned keep-alive socket to server B");
  transport2.close();
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn unpinned_keep_alive_pool_isolated_from_pinned_addrs_tls() {
  use std::io::{Read, Write};

  use cordis_http::HttpTlsConfig;

  use crate::common::tls_pki::{TEST_CA_CERT_PEM, build_default_tls_server_config, spawn_tls_raw_server};

  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let spawn_tls_ka = |tag: &'static str| async move {
    spawn_tls_raw_server(build_default_tls_server_config(), move |stream| {
      let mut buf = [0u8; 4096];
      loop {
        let n = match stream.read(&mut buf) {
          Ok(0) | Err(_) => break,
          Ok(n) => n,
        };
        let req = String::from_utf8_lossy(&buf[..n]);
        let wants_close = req.lines().any(|line| line.split_once(':').is_some_and(|(k, v)| k.eq_ignore_ascii_case("connection") && v.trim().eq_ignore_ascii_case("close")));
        let conn_hdr = if wants_close { "close" } else { "keep-alive" };
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: {conn_hdr}\r\n\r\n{tag}", tag.len());
        if stream.write_all(resp.as_bytes()).is_err() || stream.flush().is_err() || wants_close {
          break;
        }
      }
    })
    .await
  };

  let srv_a = spawn_tls_ka("tls-server-a").await;
  let srv_b = spawn_tls_ka("tls-server-b").await;
  let url = Url::parse(&format!("https://127.0.0.1:{}/probe", srv_a.port())).unwrap();
  let tls = HttpTlsConfig::new().with_webpki_roots(false).with_custom_ca_pem(TEST_CA_CERT_PEM.as_bytes());

  // 1. Default transport TLS pool (`direct[0]`): unpinned -> pinned -> unpinned.
  let transport_default = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).tls(tls.clone())).unwrap();
  let d1 = transport_default.fetch(url.clone(), direct_fetch_init(None, false, false, Some(true))).await.unwrap();
  assert_eq!(d1.text().await.unwrap(), "tls-server-a");
  let d2 = transport_default.fetch(url.clone(), direct_fetch_init(Some(vec![srv_b.addr()]), false, false, Some(true))).await.unwrap();
  assert_eq!(d2.text().await.unwrap(), "tls-server-b", "pinned TLS request must not reuse idle unpinned keep-alive socket");
  let d3 = transport_default.fetch(url.clone(), direct_fetch_init(None, false, false, Some(true))).await.unwrap();
  assert_eq!(d3.text().await.unwrap(), "tls-server-a");
  transport_default.close();

  // 2. Per-request custom TLS pool (`ClientPoolKey::DirectTls`): unpinned -> pinned.
  let transport_custom = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap();
  let mut init_unpin = direct_fetch_init(None, false, false, Some(true));
  init_unpin.tls = Some(Arc::new(tls.clone()));
  let c1 = transport_custom.fetch(url.clone(), init_unpin).await.unwrap();
  assert_eq!(c1.text().await.unwrap(), "tls-server-a");

  let mut init_pin = direct_fetch_init(Some(vec![srv_b.addr()]), false, false, Some(true));
  init_pin.tls = Some(Arc::new(tls));
  let c2 = transport_custom.fetch(url, init_pin).await.unwrap();
  assert_eq!(c2.text().await.unwrap(), "tls-server-b", "pinned custom-TLS request must not reuse idle unpinned DirectTls socket");
  transport_custom.close();
}
