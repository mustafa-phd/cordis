#[cfg(not(target_arch = "wasm32"))]
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use cordis_http::{HeaderPatch, HttpHeaders, ResolvedProxy};
use url::Url;

#[test]
fn header_patch_preserves_duplicate_values_on_fast_and_slow_paths() {
  // Fast path: target.len() < prebaked.len(), no Append ops, write_count >= 2.
  let mut target = HttpHeaders::new();
  target.append("cookie", "a=1");
  target.append("cookie", "b=2");
  target.append("set-cookie", "s1=1");
  target.append("set-cookie", "s2=2");
  target.append("x-replace", "old1");
  target.append("x-replace", "old2");
  target.append("x-drop", "d1");
  target.append("x-drop", "d2");

  let patch = HeaderPatch::new().set("x-1", "1").set("x-2", "2").set("x-3", "3").set("x-4", "4").set("x-5", "5").set("x-6", "6").set("x-7", "7").set("x-8", "8").set("x-replace", "new").omit("x-drop");

  for _ in 0..2 {
    let mut h = target.clone();
    patch.apply_to(&mut h);
    assert_eq!(h.get_all("cookie"), vec!["a=1", "b=2"]);
    assert_eq!(h.get_all("set-cookie"), vec!["s1=1", "s2=2"]);
    assert_eq!(h.get_all("x-replace"), vec!["new"]);
    assert!(h.get_all("x-drop").is_empty());
    assert_eq!(h.get("x-1"), Some("1"));
    assert_eq!(h.get("x-8"), Some("8"));
  }

  // Slow path with Append ops preserves both base and appended duplicate values.
  let mut slow_target = HttpHeaders::new();
  slow_target.append("link", "<a>; rel=next");
  slow_target.append("link", "<b>; rel=prev");
  let append_patch = HeaderPatch::new().append("link", "<c>; rel=last").set("x-only", "yes");
  append_patch.apply_to(&mut slow_target);
  assert_eq!(slow_target.get_all("link"), vec!["<a>; rel=next", "<b>; rel=prev", "<c>; rel=last"]);
  assert_eq!(slow_target.get("x-only"), Some("yes"));
}

#[test]
fn proxy_url_fast_path_matches_url_parse_strictly() {
  let cases = [
    // Canonical fast-path URLs
    "http://proxy.example.com:8080", "http://proxy.example.com:8080/", "https://proxy.example.com/", "http://proxy.example.com:80", "https://user:pass@proxy.example.com:443",
    "http://123.example.com:3128", // Backslash parser-differential attacks
    r"http://evil.com\@proxy.example.com:8080", r"http://proxy.example.com\path", r"http://user:pass@evil.com\@proxy.example.com", // Empty host labels
    "http://a..b:8080", "http://.example.com:8080", "http://example.com.:8080", "http://..:8080", // Leading-zero and edge ports
    "http://proxy.example.com:08080", "http://proxy.example.com:0080", "http://proxy.example.com:0", "http://proxy.example.com:",
    // Numeric final labels (WHATWG IPv4 parser trigger)
    "http://a.1:8080", "http://a.0x1:8080", "http://127.0.0.1:8080", "http://0x7f000001:8080", // Punycode / IDNA
    "http://xn--invalid---:8080", "http://xn--nxasmq6b.com:8080", // Control chars / whitespace / special chars in userinfo
    "http://user\tname:pass@proxy.example.com:8080", "http://user\nname:pass@proxy.example.com:8080", "http://user name:pass@proxy.example.com:8080", "http://user:p@ss@proxy.example.com:8080",
  ];

  for raw in cases {
    let actual = ResolvedProxy::from_url(raw);
    let trimmed = raw.trim();
    let expected_url = Url::parse(trimmed);
    match (actual, expected_url) {
      (Ok(rp), Ok(u)) => {
        let exp_https = u.scheme().eq_ignore_ascii_case("https");
        let exp_host = cordis_http::normalize_hostname(u.host_str().expect("host"));
        let exp_port = u.port_or_known_default().unwrap_or(if exp_https { 443 } else { 80 });
        let exp_sanitized = cordis_http::sanitize_parsed_url(&u);
        assert_eq!(rp.is_https, exp_https, "scheme mismatch for {raw:?}");
        assert_eq!(rp.host, exp_host, "host mismatch for {raw:?}");
        assert_eq!(rp.port, exp_port, "port mismatch for {raw:?}");
        assert_eq!(rp.sanitized_url, exp_sanitized, "sanitized_url mismatch for {raw:?}");
        if raw.contains('\\') && raw.contains('@') {
          assert_eq!(rp.host, "evil.com", "backslash must delimit host before @ for {raw:?}");
          if !raw.contains("user:pass@") {
            assert!(rp.authorization.is_none(), "backslash path must not become auth for {raw:?}");
          }
        }
      }
      (Err(_), Err(_)) => {}
      (Ok(rp), Err(e)) => panic!("fast/slow differential: from_url({raw:?}) returned Ok({rp:?}) while Url::parse returned Err({e})"),
      (Err(e), Ok(u)) => {
        // Only acceptable if Url::parse succeeded with non-http(s), empty host, or invalid percent-encoding in auth.
        let valid_scheme = u.scheme().eq_ignore_ascii_case("http") || u.scheme().eq_ignore_ascii_case("https");
        let has_host = u.host_str().is_some_and(|h| !h.is_empty());
        assert!(!valid_scheme || !has_host || e.message().contains("encoding"), "unexpected Err({e}) for valid Url::parse({raw:?}) -> {u}");
      }
    }
  }
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
#[tokio::test]
async fn deflate_init_enforces_inline_cap_and_bomb_limits() {
  use bytes::Bytes;
  use cordis_http::{CompressionEncoding, HttpError, HttpErrorCode, codec};
  use futures_util::{StreamExt, stream};

  const INLINE_CAP: usize = 64 * 1024;
  let payload = vec![0u8; 256 * 1024];
  let zlib_comp = codec::compress_bytes(CompressionEncoding::Deflate, &payload).unwrap();
  assert!(zlib_comp.len() < 8 * 1024, "test payload must be smaller than offload threshold");
  // Raw deflate: strip 2-byte zlib header and 4-byte adler32 trailer.
  let raw_comp = zlib_comp[2..zlib_comp.len() - 4].to_vec();

  for (label, comp, split_first) in
    [("zlib-single", zlib_comp.clone(), false), ("zlib-1byte-first", zlib_comp.clone(), true), ("raw-single", raw_comp.clone(), false), ("raw-1byte-first", raw_comp.clone(), true)]
  {
    let chunks: Vec<Result<Bytes, HttpError>> = if split_first { vec![Ok(Bytes::copy_from_slice(&comp[..1])), Ok(Bytes::copy_from_slice(&comp[1..]))] } else { vec![Ok(Bytes::from(comp))] };
    let mut dec_stream = codec::decompress_stream(stream::iter(chunks), &[CompressionEncoding::Deflate], None, None, std::convert::identity).unwrap();
    let first = dec_stream.next().await.expect("first chunk").expect("ok first chunk");
    assert!(first.len() <= INLINE_CAP, "{label}: first inline chunk {} exceeded inline cap {INLINE_CAP}", first.len());
    let mut out = first.to_vec();
    while let Some(item) = dec_stream.next().await {
      out.extend_from_slice(&item.expect("ok subsequent chunk"));
    }
    assert_eq!(out.len(), payload.len(), "{label}: total decompressed size mismatch");
    assert!(out.iter().all(|&b| b == 0), "{label}: decompressed content corrupted");
  }

  // Deflate bomb exceeding max_body fails cleanly without inflating past the limit.
  let mut bomb_stream = codec::decompress_stream(stream::iter(vec![Ok(Bytes::from(zlib_comp))]), &[CompressionEncoding::Deflate], Some(32 * 1024), None, std::convert::identity).unwrap();
  let mut saw_err = None;
  while let Some(item) = bomb_stream.next().await {
    if let Err(e) = item {
      saw_err = Some(e);
      break;
    }
  }
  let err = saw_err.expect("deflate bomb must fail max_body_bytes");
  assert_eq!(err.code(), Some(HttpErrorCode::ResponseBodyTooLarge));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn authority_target_cache_evicts_expired_entries_behind_long_ttl_head() {
  use cordis_http::AuthorityTargetCache;
  use std::time::{Duration, Instant};

  let mut cache = AuthorityTargetCache::with_capacity(4);
  let t0 = Instant::now();
  let long_ip: SocketAddr = "198.51.100.1:80".parse().unwrap();
  let other_ip: SocketAddr = "198.51.100.99:80".parse().unwrap();

  // Insert one long-TTL entry at the head and fill remaining capacity with short-TTL entries.
  assert_eq!(cache.resolve_at("long.example", 80, Some(long_ip), Duration::from_secs(3600), t0), None);
  for i in 1..4u8 {
    let ip = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, i + 1)), 80);
    assert_eq!(cache.resolve_at(&format!("short{i}.example"), 80, Some(ip), Duration::from_secs(5), t0), None);
  }
  assert_eq!(cache.len(), 4);

  // Before any entry expires, capacity is full and new authorities isolate without evicting live entries.
  let overflow_ip: SocketAddr = "198.51.100.50:80".parse().unwrap();
  assert_eq!(cache.resolve_at("overflow.example", 80, Some(overflow_ip), Duration::from_secs(30), t0 + Duration::from_secs(1)), Some(Some(overflow_ip)));
  assert_eq!(cache.len(), 4);

  // After short TTLs expire (while long-TTL head is still valid), fresh entries evict expired entries and cache normally.
  let t1 = t0 + Duration::from_secs(10);
  for i in 1..=3u8 {
    let ip = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 10 + i)), 80);
    assert_eq!(cache.resolve_at(&format!("fresh{i}.example"), 80, Some(ip), Duration::from_secs(30), t1), None);
  }
  assert_eq!(cache.len(), 4);

  // Long-TTL entry must still be intact and isolate conflicting IPs.
  assert_eq!(cache.resolve_at("long.example", 80, Some(other_ip), Duration::from_secs(3600), t1), Some(Some(other_ip)));
  assert_eq!(cache.resolve_at("long.example", 80, Some(long_ip), Duration::from_secs(3600), t1), None);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn happy_eyeballs_interleaves_ipv6_and_ipv4_and_deduplicates() {
  use cordis_http::interleave_addrs;

  let v4_a = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 80);
  let v4_b = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 80);
  let v6_a = SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)), 80);
  let v6_b = SocketAddr::new(IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2)), 80);

  let ordered = interleave_addrs(vec![v4_a, v4_b, v4_a, v6_a, v6_b, v6_a]);
  assert_eq!(ordered, vec![v6_a, v4_a, v6_b, v4_b]);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn happy_eyeballs_race_staggers_concurrent_attempts_and_cancels_losers() {
  use cordis_http::{HAPPY_EYEBALLS_DELAY, happy_eyeballs_race};
  use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
  };
  use std::time::{Duration, Instant};
  use tokio::sync::Notify;

  struct CancelFlag(Arc<AtomicBool>);
  impl Drop for CancelFlag {
    fn drop(&mut self) {
      self.0.store(true, Ordering::SeqCst);
    }
  }

  assert_eq!(HAPPY_EYEBALLS_DELAY, Duration::from_millis(250));
  let v6: SocketAddr = "[2001:db8::1]:443".parse().unwrap();
  let v4: SocketAddr = "192.0.2.1:443".parse().unwrap();

  // Case 1: IPv6 stalls, IPv4 starts after stagger delay, wins immediately, and cancels IPv6.
  let stagger = Duration::from_millis(15);
  let v6_cancelled = Arc::new(AtomicBool::new(false));
  let started = Arc::new(Mutex::new(Vec::<(SocketAddr, Instant)>::new()));
  let t0 = Instant::now();
  let (winner, val) = happy_eyeballs_race(
    &[v6, v4],
    stagger,
    |addr| {
      let started = Arc::clone(&started);
      let v6_cancelled = Arc::clone(&v6_cancelled);
      async move {
        started.lock().unwrap().push((addr, Instant::now()));
        if addr == v6 {
          let _guard = CancelFlag(v6_cancelled);
          std::future::pending::<Result<&'static str, &'static str>>().await
        } else {
          Ok("v4-ok")
        }
      }
    },
    || "empty",
  )
  .await
  .unwrap();
  assert_eq!((winner, val), (v4, "v4-ok"));
  assert!(v6_cancelled.load(Ordering::SeqCst), "losing IPv6 attempt must be cancelled on winner");
  {
    let log = started.lock().unwrap();
    assert_eq!(log.len(), 2);
    assert_eq!(log[0].0, v6);
    assert_eq!(log[1].0, v4);
    assert!(log[1].1.duration_since(t0) >= stagger);
  }

  // Case 2: IPv6 fails immediately -> IPv4 starts immediately without waiting for a long stagger delay.
  let t1 = Instant::now();
  let (winner2, val2) = happy_eyeballs_race(&[v6, v4], Duration::from_secs(60), |addr| async move { if addr == v6 { Err("refused") } else { Ok("fast-v4") } }, || "empty").await.unwrap();
  assert_eq!((winner2, val2), (v4, "fast-v4"));
  assert!(t1.elapsed() < Duration::from_secs(1), "immediate failure should not wait for stagger delay");

  // Case 3: Both IPv6 and IPv4 run concurrently; IPv6 wins after IPv4 starts and cancels IPv4.
  let v4_started = Arc::new(Notify::new());
  let v4_cancelled = Arc::new(AtomicBool::new(false));
  let (winner3, val3) = happy_eyeballs_race(
    &[v6, v4],
    Duration::from_millis(1),
    |addr| {
      let v4_started = Arc::clone(&v4_started);
      let v4_cancelled = Arc::clone(&v4_cancelled);
      async move {
        if addr == v6 {
          v4_started.notified().await;
          Ok("v6-won")
        } else {
          let _guard = CancelFlag(v4_cancelled);
          v4_started.notify_one();
          std::future::pending::<Result<&'static str, &'static str>>().await
        }
      }
    },
    || "empty",
  )
  .await
  .unwrap();
  assert_eq!((winner3, val3), (v6, "v6-won"));
  assert!(v4_cancelled.load(Ordering::SeqCst), "losing IPv4 attempt must be cancelled when IPv6 wins");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn non_replayable_request_stream_fails_over_across_connect_attempts() {
  use bytes::Bytes;
  use cordis_http::{HttpError, HttpTransport, RequestBody};
  use futures_util::stream;
  use tokio::io::AsyncWriteExt;

  let closed_port = crate::common::closed_ephemeral_port().await;
  let closed_addr: SocketAddr = format!("127.0.0.1:{closed_port}").parse().unwrap();

  let srv = crate::common::spawn_raw_server(|mut sock| async move {
    let mut leftover = Vec::new();
    if let Some((_, _, body)) = crate::common::read_http_request(&mut sock, &mut leftover).await {
      let _ = sock.write_all(&crate::common::http_ok_response(&body, false)).await;
    }
  })
  .await;

  let transport = crate::common::single_worker_transport();
  let url = Url::parse(&format!("http://stream-failover.cordis.invalid:{}/upload", srv.addr().port())).unwrap();
  let chunks: Vec<Result<Bytes, HttpError>> = vec![Ok(Bytes::from_static(b"hello-")), Ok(Bytes::from_static(b"stream-")), Ok(Bytes::from_static(b"failover"))];
  let mut init = crate::common::direct_fetch_init(Some(vec![closed_addr, srv.addr()]), false, false, Some(false));
  init.method = "POST".into();
  init.headers.set("content-length", "21");
  init.body = RequestBody::stream_with_length(stream::iter(chunks), Some("text/plain".into()), Some(21));

  let resp = transport.fetch(url, init).await.expect("stream request must fail over from closed addr to live addr");
  assert_eq!(resp.status, 200);
  assert_eq!(resp.remote_addr(), Some(srv.addr()));
  assert_eq!(resp.text().await.unwrap(), "hello-stream-failover");
  transport.close();
}
