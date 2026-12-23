use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use cordis_http::{DnsCacheConfig, FetchInit, HttpErrorCode, HttpHeaders, HttpTransport, NtexHttpTransport, NtexTransportConfig, RedirectMode, RequestBody, SSRF_BLOCKED_PREFIX, SsrfDnsCache};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use url::Url;

#[allow(clippy::field_reassign_with_default)]
fn ssrf_fetch_init(block_private_ips: bool, allow_loopback: bool) -> FetchInit {
  let mut init = FetchInit::default();
  init.method = "GET".to_owned();
  init.headers = HttpHeaders::new();
  init.body = RequestBody::Empty;
  init.keep_alive = Some(true);
  init.redirect = RedirectMode::Manual;
  init.connect_timeout = Some(2_000);
  init.headers_timeout = Some(2_000);
  init.block_private_ips = block_private_ips;
  init.allow_loopback = allow_loopback;
  init
}

async fn spawn_keep_alive_counter_server() -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let accepted_conns = Arc::new(AtomicUsize::new(0));
  let total_reqs = Arc::new(AtomicUsize::new(0));

  let conns_srv = Arc::clone(&accepted_conns);
  let reqs_srv = Arc::clone(&total_reqs);

  let handle = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = listener.accept().await else {
        break;
      };
      conns_srv.fetch_add(1, Ordering::SeqCst);
      let reqs_c = Arc::clone(&reqs_srv);
      tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
          let n = match sock.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
          };
          let _ = n;
          reqs_c.fetch_add(1, Ordering::SeqCst);
          let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok";
          if sock.write_all(resp).await.is_err() {
            break;
          }
        }
      });
    }
  });

  (addr, accepted_conns, total_reqs, handle)
}

#[tokio::test]
async fn ssrf_unpinned_reuses_keep_alive_across_more_than_64_origins_and_multi_worker_sharding() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let (addr, accepted_conns, total_reqs, srv) = spawn_keep_alive_counter_server().await;

  let dns_cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 256, ttl: Duration::from_secs(60) }, |host, _| {
    if host.ends_with(".cordis.test") { Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]) } else { Err(format!("unexpected host: {host}")) }
  });

  // Intentionally use 4 workers and a tiny pool_limit(4) << 72 origins to prove:
  // 1) Non-pinned SSRF requests share the worker's pooled SSRF direct client instead of thrashing the LRU.
  // 2) Origin-affinity routing sends repeated requests for each origin to the same worker thread.
  let transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(4).pool_limit(4).dns_cache(dns_cache)).unwrap();

  const ORIGIN_COUNT: usize = 72;
  let origins: Vec<Url> = (0..ORIGIN_COUNT).map(|i| Url::parse(&format!("http://origin-{i}.cordis.test:{}/ping", addr.port())).unwrap()).collect();

  // Round 1: cold requests across 72 distinct origins with SSRF enabled (allow_loopback=true).
  for url in &origins {
    let resp = transport.fetch(url.clone(), ssrf_fetch_init(true, true)).await.expect("round 1 SSRF request must succeed");
    assert_eq!(resp.text().await.unwrap(), "ok");
  }
  assert_eq!(total_reqs.load(Ordering::SeqCst), ORIGIN_COUNT);
  assert_eq!(accepted_conns.load(Ordering::SeqCst), ORIGIN_COUNT);

  // Round 2: repeating all 72 origins must reuse all 72 warm keep-alive sockets (0 new TCP connections).
  for url in &origins {
    let resp = transport.fetch(url.clone(), ssrf_fetch_init(true, true)).await.expect("round 2 SSRF request must succeed");
    assert_eq!(resp.text().await.unwrap(), "ok");
  }
  assert_eq!(total_reqs.load(Ordering::SeqCst), ORIGIN_COUNT * 2);
  assert_eq!(accepted_conns.load(Ordering::SeqCst), ORIGIN_COUNT, "all 72 origins must reuse keep-alive connections across >64 origins and 4 workers");

  // Single origin hammered 16 times across 4 workers must open exactly 1 connection (origin affinity).
  let before_affinity = accepted_conns.load(Ordering::SeqCst);
  for i in 0..16 {
    let host = if i % 2 == 0 { "Affinity.Cordis.Test" } else { "affinity.cordis.test" };
    let url = Url::parse(&format!("http://{host}:{}/hit/{i}", addr.port())).unwrap();
    let resp = transport.fetch(url, ssrf_fetch_init(true, true)).await.unwrap();
    assert_eq!(resp.text().await.unwrap(), "ok");
  }
  assert_eq!(accepted_conns.load(Ordering::SeqCst) - before_affinity, 1, "repeated requests to the same origin must shard to 1 worker and reuse 1 TCP connection");

  // Strict SSRF (allow_loopback=false) on the same origin must still fail closed and never reuse the loopback pool.
  let reqs_before_blocked = total_reqs.load(Ordering::SeqCst);
  let err = transport.fetch(origins[0].clone(), ssrf_fetch_init(true, false)).await.expect_err("strict SSRF must still block loopback");
  assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
  assert!(err.message().starts_with(SSRF_BLOCKED_PREFIX), "unexpected error: {}", err.message());
  assert_eq!(total_reqs.load(Ordering::SeqCst), reqs_before_blocked, "blocked SSRF request must not reach server");

  transport.close();
  srv.abort();
}

#[tokio::test(flavor = "current_thread")]
async fn ssrf_dns_cache_singleflight_coalesces_concurrent_cold_and_expired_misses() {
  let resolve_calls = Arc::new(AtomicUsize::new(0));
  let (started_tx, started_rx) = mpsc::channel::<()>();
  let (release_tx, release_rx) = mpsc::channel::<()>();
  let release_rx = Arc::new(Mutex::new(release_rx));

  let calls_r = Arc::clone(&resolve_calls);
  let started_r = Mutex::new(started_tx);
  let release_r = Arc::clone(&release_rx);

  let cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 16, ttl: Duration::from_secs(60) }, move |host, _| {
    assert_eq!(host, "singleflight.cordis.test");
    calls_r.fetch_add(1, Ordering::SeqCst);
    let _ = started_r.lock().unwrap().send(());
    let _ = release_r.lock().unwrap().recv();
    Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))])
  });

  const CALLERS: usize = 16;
  let mut handles = Vec::with_capacity(CALLERS);
  for i in 0..CALLERS {
    let c = cache.clone();
    let host = if i % 2 == 0 { "SingleFlight.Cordis.Test." } else { "singleflight.cordis.test" };
    let port = 8000 + i as u16;
    handles.push(tokio::spawn(async move { c.resolve_host_port_with_loopback(host, port, false).await }));
  }

  // Poll all spawned tasks so leader registers in_flight and all followers attach to the same watch channel.
  for _ in 0..32 {
    tokio::task::yield_now().await;
  }
  started_rx.recv_timeout(Duration::from_secs(2)).expect("leader must enter resolver");
  for _ in 0..32 {
    tokio::task::yield_now().await;
  }
  release_tx.send(()).unwrap();

  for (i, h) in handles.into_iter().enumerate() {
    let addrs = h.await.unwrap().expect("coalesced DNS lookup must succeed");
    assert_eq!(addrs, vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 8000 + i as u16)]);
  }
  assert_eq!(resolve_calls.load(Ordering::SeqCst), 1, "16 concurrent cold misses must coalesce into exactly 1 resolver invocation");

  // Warm cache hit must not invoke resolver again.
  let warm = cache.resolve_host_port_with_loopback("singleflight.cordis.test", 443, false).await.unwrap();
  assert_eq!(warm, vec!["93.184.216.34:443".parse().unwrap()]);
  assert_eq!(resolve_calls.load(Ordering::SeqCst), 1);

  // Expired cache misses (ttl = Duration::ZERO) also coalesce concurrently without any wall-clock sleep.
  let exp_calls = Arc::new(AtomicUsize::new(0));
  let (exp_started_tx, exp_started_rx) = mpsc::channel::<()>();
  let (exp_release_tx, exp_release_rx) = mpsc::channel::<()>();
  let exp_release_rx = Arc::new(Mutex::new(exp_release_rx));

  let exp_calls_r = Arc::clone(&exp_calls);
  let exp_started_r = Mutex::new(exp_started_tx);
  let exp_release_r = Arc::clone(&exp_release_rx);

  let exp_cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 16, ttl: Duration::ZERO }, move |host, _| {
    assert_eq!(host, "expired.cordis.test");
    let n = exp_calls_r.fetch_add(1, Ordering::SeqCst);
    if n == 1 {
      let _ = exp_started_r.lock().unwrap().send(());
      let _ = exp_release_r.lock().unwrap().recv();
    }
    Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 35))])
  });

  // Prime cache with an immediately-expired entry (call #0).
  let primed = exp_cache.resolve_host_port_with_loopback("expired.cordis.test", 80, false).await.unwrap();
  assert_eq!(primed, vec!["93.184.216.35:80".parse().unwrap()]);
  assert_eq!(exp_calls.load(Ordering::SeqCst), 1);

  // Now fire 12 concurrent callers against the expired entry -> must coalesce into 1 new lookup (call #1).
  let mut exp_handles = Vec::with_capacity(12);
  for i in 0..12 {
    let c = exp_cache.clone();
    exp_handles.push(tokio::spawn(async move { c.resolve_host_port_with_loopback("expired.cordis.test", 9000 + i as u16, false).await }));
  }
  for _ in 0..32 {
    tokio::task::yield_now().await;
  }
  exp_started_rx.recv_timeout(Duration::from_secs(2)).expect("expired-miss leader must enter resolver");
  for _ in 0..32 {
    tokio::task::yield_now().await;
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
  let (started_tx, started_rx) = mpsc::channel::<()>();
  let (release_tx, release_rx) = mpsc::channel::<()>();
  let started_r = Mutex::new(started_tx);
  let release_r = Arc::new(Mutex::new(release_rx));

  let cache = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig { capacity: 16, ttl: Duration::from_secs(60) }, move |_, _| {
    let _ = started_r.lock().unwrap().send(());
    let _ = release_r.lock().unwrap().recv();
    Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 36))])
  });

  let c1 = cache.clone();
  let c2 = cache.clone();
  let leader = tokio::spawn(async move { c1.resolve_host_port_with_loopback("cancel.cordis.test", 443, false).await });
  let follower = tokio::spawn(async move { c2.resolve_host_port_with_loopback("cancel.cordis.test", 8443, false).await });

  for _ in 0..16 {
    tokio::task::yield_now().await;
  }
  started_rx.recv_timeout(Duration::from_secs(2)).unwrap();
  for _ in 0..16 {
    tokio::task::yield_now().await;
  }

  // Cancel the leader while the blocking DNS lookup is still in flight.
  leader.abort();
  let _ = leader.await;

  // Release the blocking lookup; the follower must still complete cleanly.
  release_tx.send(()).unwrap();
  let addrs = follower.await.unwrap().expect("follower must still receive resolved addresses after leader abort");
  assert_eq!(addrs, vec!["93.184.216.36:8443".parse().unwrap()]);
}
