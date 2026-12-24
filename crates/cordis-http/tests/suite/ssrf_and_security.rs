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
async fn pinned_direct_shares_worker_client_without_evicting_at_small_pool_limit() {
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
  assert_eq!(srv_a.accepted_conns(), 1, "pinned direct hosts share the worker direct client and must not be evicted by pool_limit");
  transport.close();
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

  for blocked_url in ["http://169.254.169.254/latest/meta-data/", "http://10.0.0.1/secret", "http://[::ffff:127.0.0.1]:80/secret", "http://[fec0::1]:80/secret"] {
    assert_ssrf_blocked(&transport.fetch(Url::parse(blocked_url).unwrap(), direct_fetch_init(None, true, true, Some(true))).await.expect_err("non-native-loopback private target must fail closed"));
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
    let http = Http::register_with_transport(&ctx, HttpConfig::default(), transport).unwrap();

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

  let _tls_guard = tls_cache_read_guard().await;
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

  // Server A serves 2 requests on a single keep-alive connection and closes after the 2nd
  // so no stale TCP socket remains open when simulating DNS rotation to Server B.
  let srv_a_reqs = Arc::new(AtomicUsize::new(0));
  let srv_a_reqs_inner = Arc::clone(&srv_a_reqs);
  let srv_a = crate::common::spawn_raw_server(move |mut sock| {
    let reqs = Arc::clone(&srv_a_reqs_inner);
    async move {
      let mut leftover = Vec::new();
      while crate::common::read_http_request(&mut sock, &mut leftover).await.is_some() {
        let n = reqs.fetch_add(1, Ordering::SeqCst) + 1;
        let close = n >= 2;
        let conn = if close { "close" } else { "keep-alive" };
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: {conn}\r\n\r\nserver-a");
        if sock.write_all(resp.as_bytes()).await.is_err() || sock.flush().await.is_err() || close {
          break;
        }
      }
    }
  })
  .await;
  let srv_b = spawn_keep_alive_server("server-b").await;

  let pin_ttl = Duration::from_millis(120);
  let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).pin_ttl(pin_ttl)).unwrap();
  let url = Url::parse(&format!("http://rotated.cordis.invalid:{}/probe", srv_a.port())).unwrap();

  // 1. Initial requests to server A pool on 1 keep-alive connection.
  for _ in 0..2 {
    assert_eq!(fetch_text(&transport, url.clone(), direct_fetch_init(Some(vec![srv_a.addr()]), false, false, Some(true))).await, "server-a");
  }
  assert_eq!((srv_a.accepted_conns(), srv_a_reqs.load(Ordering::SeqCst)), (1, 2));

  // 2. With native ntex (authority, SocketAddr) pooling, rotated IP (server B) immediately
  //    pools on its own isolated keep-alive connection without conflicting with server A.
  for _ in 0..2 {
    assert_eq!(fetch_text(&transport, url.clone(), direct_fetch_init(Some(vec![srv_b.addr()]), false, false, Some(true))).await, "server-b");
  }
  assert_eq!((srv_b.accepted_conns(), srv_b.total_reqs.load(Ordering::SeqCst)), (1, 2));

  // 3. After TTL elapses, server B continues reusing its pooled keep-alive connection.
  tokio::time::sleep(pin_ttl + Duration::from_millis(40)).await;
  for _ in 0..3 {
    assert_eq!(fetch_text(&transport, url.clone(), direct_fetch_init(Some(vec![srv_b.addr()]), false, false, Some(true))).await, "server-b");
  }
  assert_eq!(srv_b.total_reqs.load(Ordering::SeqCst), 5);
  assert_eq!(srv_b.accepted_conns(), 1, "rotated IP must reuse shared keep-alive pooling");
  transport.close();

  // 4. Active in-flight request on old IP stays isolated while new IP (srv_c) pools independently.
  let entered = Arc::new(Notify::new());
  let release = Arc::new(Notify::new());
  let (entered_srv, release_srv) = (Arc::clone(&entered), Arc::clone(&release));
  let srv_slow = crate::common::spawn_raw_server(move |mut sock| {
    let (entered, release) = (Arc::clone(&entered_srv), Arc::clone(&release_srv));
    async move {
      let mut leftover = Vec::new();
      if crate::common::read_http_request(&mut sock, &mut leftover).await.is_some() {
        entered.notify_one();
        let _ = tokio::time::timeout(Duration::from_secs(2), release.notified()).await;
        let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nslow-old").await;
      }
    }
  })
  .await;
  let srv_c = spawn_keep_alive_server("server-c").await;

  let short_ttl = Duration::from_millis(60);
  let transport_active = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).pin_ttl(short_ttl)).unwrap());
  let active_url = Url::parse(&format!("http://active-rot.cordis.invalid:{}/probe", srv_slow.port())).unwrap();

  let t_bg = Arc::clone(&transport_active);
  let u_bg = active_url.clone();
  let slow_addr = srv_slow.addr();
  let in_flight = tokio::spawn(async move { fetch_text(&t_bg, u_bg, direct_fetch_init(Some(vec![slow_addr]), false, false, Some(true))).await });

  tokio::time::timeout(Duration::from_secs(2), entered.notified()).await.expect("in-flight request must reach old server");
  tokio::time::sleep(short_ttl + Duration::from_millis(30)).await;

  // srv_c routes to its own (authority, addr) pool entry concurrently with srv_slow.
  for _ in 0..2 {
    assert_eq!(fetch_text(&transport_active, active_url.clone(), direct_fetch_init(Some(vec![srv_c.addr()]), false, false, Some(true))).await, "server-c");
  }
  assert_eq!((srv_c.accepted_conns(), srv_c.total_reqs.load(Ordering::SeqCst)), (1, 2));

  release.notify_one();
  assert_eq!(in_flight.await.unwrap(), "slow-old");

  // Subsequent requests to srv_c continue reusing its pooled keep-alive connection.
  for _ in 0..2 {
    assert_eq!(fetch_text(&transport_active, active_url.clone(), direct_fetch_init(Some(vec![srv_c.addr()]), false, false, Some(true))).await, "server-c");
  }
  assert_eq!(srv_c.total_reqs.load(Ordering::SeqCst), 4);
  assert_eq!(srv_c.accepted_conns(), 1, "shared pooling must keep reusing srv_c connection");
  transport_active.close();
}

#[test]
fn ip_range_ipv4_mapped_v6_and_network_parse_negative_boundaries() {
  use cordis_http::{IpRange, split_host_port};

  // IPv4-mapped IPv6 CIDR with prefix < 96 stays in IPv6 space and must match IPv4-mapped IPv6 inputs.
  let mapped_v6_80 = IpRange::parse("::ffff:10.0.0.0/80").expect("valid /80 IPv4-mapped IPv6 CIDR");
  assert!(mapped_v6_80.contains("::ffff:10.0.0.1".parse().unwrap()));
  assert!(!mapped_v6_80.contains("2001:db8::1".parse().unwrap()));
  assert!(!mapped_v6_80.contains("0:0:0:0:1::1".parse().unwrap()));
  assert!(!mapped_v6_80.contains("10.0.0.1".parse().unwrap()));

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
