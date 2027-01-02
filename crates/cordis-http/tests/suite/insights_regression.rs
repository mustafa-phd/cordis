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
        assert_eq!(rp.is_https(), exp_https, "scheme mismatch for {raw:?}");
        assert_eq!(rp.host(), exp_host, "host mismatch for {raw:?}");
        assert_eq!(rp.port(), exp_port, "port mismatch for {raw:?}");
        assert_eq!(rp.sanitized_url(), exp_sanitized, "sanitized_url mismatch for {raw:?}");
        if raw.contains('\\') && raw.contains('@') {
          assert_eq!(rp.host(), "evil.com", "backslash must delimit host before @ for {raw:?}");
          if !raw.contains("user:pass@") {
            assert!(rp.authorization().is_none(), "backslash path must not become auth for {raw:?}");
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
  let _tls_guard = crate::common::tls_cache_read_guard().await;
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
#[tokio::test(start_paused = true)]
async fn happy_eyeballs_race_staggers_concurrent_attempts_and_cancels_losers() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use cordis_http::{HAPPY_EYEBALLS_DELAY, happy_eyeballs_race};
  use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
  };
  use std::time::Duration;
  use tokio::sync::Notify;
  use tokio::time::Instant;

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
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use bytes::Bytes;
  use cordis_http::{HttpError, HttpTransport, RequestBody};
  use futures_util::stream;
  use tokio::io::AsyncWriteExt;

  let closed_port = crate::common::closed_ephemeral_port();
  let closed_addr = SocketAddr::from(([127, 0, 0, 1], closed_port.port()));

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

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
#[tokio::test]
async fn pooled_streaming_codecs_roundtrip_empty_single_multi_and_early_drop() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use bytes::Bytes;
  use cordis_http::{CompressionEncoding, HttpError, HttpErrorCode, codec};
  use futures_util::{StreamExt, stream};

  let all_encs = [CompressionEncoding::Gzip, CompressionEncoding::Deflate, CompressionEncoding::Zstd, CompressionEncoding::Br];
  let payload_a: Vec<u8> = (0..320).flat_map(|i| format!("alpha-record-{i:04}:payload-data;").into_bytes()).collect();
  let payload_b: Vec<u8> = (0..180).flat_map(|i| format!("beta-stream-{i:04}:distinct-content!").into_bytes()).collect();

  let collect_stream = |enc: CompressionEncoding, chunks: Vec<Bytes>, yield_between: bool| async move {
    let inp = stream::unfold((0usize, chunks), move |(idx, chunks)| async move {
      if idx >= chunks.len() {
        return None;
      }
      if yield_between {
        tokio::task::yield_now().await;
      }
      let c = chunks[idx].clone();
      Some((Ok::<Bytes, std::io::Error>(c), (idx + 1, chunks)))
    });
    let mut cs = codec::compress_stream_native(enc, Box::pin(inp), 16 * 1024, std::convert::identity);
    let mut out = Vec::new();
    while let Some(part) = cs.next().await {
      out.extend_from_slice(&part.unwrap());
    }
    out
  };

  for enc in all_encs {
    // 1. Empty stream (single-batch fast path with 0 bytes)
    let empty_comp = collect_stream(enc, Vec::new(), false).await;
    assert!(!empty_comp.is_empty(), "{enc:?}: empty stream should emit valid framing");
    if enc == CompressionEncoding::Gzip {
      assert_eq!(&empty_comp[..10], &[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255]);
      assert_eq!(&empty_comp[empty_comp.len() - 8..], &[0u8; 8]);
    }
    assert!(codec::decompress_bytes(enc, &empty_comp, Some(1024), Some(100)).unwrap().is_empty());

    // 2. Single-chunk stream (single-batch fast path)
    let single_comp = collect_stream(enc, vec![Bytes::copy_from_slice(&payload_a)], false).await;
    assert_eq!(codec::decompress_bytes(enc, &single_comp, Some(1024 * 1024), Some(100)).unwrap(), payload_a);

    // 3. Multi-chunk stream across .await points (pooled streaming encoder)
    let parts_a: Vec<Bytes> = payload_a.chunks(1024).map(Bytes::copy_from_slice).collect();
    let multi_comp = collect_stream(enc, parts_a, true).await;
    if enc == CompressionEncoding::Gzip {
      assert_eq!(&multi_comp[..10], &[0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 255]);
      let isize_val = u32::from_le_bytes(multi_comp[multi_comp.len() - 4..].try_into().unwrap());
      assert_eq!(isize_val, payload_a.len() as u32);
    }
    assert_eq!(codec::decompress_bytes(enc, &multi_comp, Some(1024 * 1024), Some(100)).unwrap(), payload_a);

    // 4. Early stream drop must reset pooled encoder with zero data leakage into next stream
    {
      let prefix = b"SECRET-PREFIX-MUST-NOT-LEAK-INTO-NEXT-STREAM:";
      let inp = stream::unfold(0usize, move |idx| async move {
        tokio::task::yield_now().await;
        if idx >= 64 {
          return std::future::pending().await;
        }
        let mut buf = Vec::with_capacity(32 * 1024);
        buf.extend_from_slice(prefix);
        let mut x = (idx as u64).wrapping_add(1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        while buf.len() < 32 * 1024 {
          x ^= x << 13;
          x ^= x >> 7;
          x ^= x << 17;
          buf.extend_from_slice(&x.to_le_bytes());
        }
        buf.truncate(32 * 1024);
        Some((Ok::<Bytes, std::io::Error>(Bytes::from(buf)), idx + 1))
      });
      let mut cs = codec::compress_stream_native(enc, Box::pin(inp), 16 * 1024, std::convert::identity);
      let first_chunk = cs.next().await.expect("stream encoder must emit a chunk before EOF").expect("ok compressed chunk");
      assert!(!first_chunk.is_empty(), "{enc:?}: emitted chunk before early drop must be non-empty");
      drop(cs);
    }
    let parts_b: Vec<Bytes> = payload_b.chunks(512).map(Bytes::copy_from_slice).collect();
    let after_drop = collect_stream(enc, parts_b, true).await;
    assert_eq!(codec::decompress_bytes(enc, &after_drop, Some(1024 * 1024), Some(100)).unwrap(), payload_b);
  }

  // 5. Pooled Deflate decoder handles alternating zlib, raw deflate, gzip, and ratio rejection
  let zlib_comp = codec::compress_bytes(CompressionEncoding::Deflate, &payload_a).unwrap();
  let raw_comp = zlib_comp[2..zlib_comp.len() - 4].to_vec();
  let gz_comp = codec::compress_bytes(CompressionEncoding::Gzip, &payload_b).unwrap();
  for (enc, data, exp) in [
    (CompressionEncoding::Deflate, zlib_comp.as_slice(), payload_a.as_slice()),
    (CompressionEncoding::Deflate, raw_comp.as_slice(), payload_a.as_slice()),
    (CompressionEncoding::Gzip, gz_comp.as_slice(), payload_b.as_slice()),
  ] {
    let mid = data.len() / 2;
    let chunks: Vec<Result<Bytes, HttpError>> = vec![Ok(Bytes::copy_from_slice(&data[..mid])), Ok(Bytes::copy_from_slice(&data[mid..]))];
    let mut ds = codec::decompress_stream(stream::iter(chunks), &[enc], Some(1024 * 1024), Some(100), std::convert::identity).unwrap();
    let mut out = Vec::new();
    while let Some(c) = ds.next().await {
      out.extend_from_slice(&c.unwrap());
    }
    assert_eq!(out.as_slice(), exp);
  }

  // Ratio rejection on streaming deflate
  let zeros = vec![0u8; 256 * 1024];
  let bomb = codec::compress_bytes(CompressionEncoding::Deflate, &zeros).unwrap();
  let mut ds = codec::decompress_stream(stream::iter(vec![Ok::<Bytes, HttpError>(Bytes::from(bomb))]), &[CompressionEncoding::Deflate], None, Some(10), std::convert::identity).unwrap();
  let mut err = None;
  while let Some(item) = ds.next().await {
    if let Err(e) = item {
      err = Some(e);
      break;
    }
  }
  assert_eq!(err.expect("ratio bomb must fail").code(), Some(HttpErrorCode::DecodeError));
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
#[tokio::test]
async fn streaming_codecs_offload_threshold_boundary_roundtrip() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use bytes::Bytes;
  use cordis_http::{CompressionEncoding, HttpError, codec};
  use futures_util::{StreamExt, stream};

  const OFFLOAD_THRESHOLD: usize = 16 * 1024;
  let all_encs = [CompressionEncoding::Gzip, CompressionEncoding::Deflate, CompressionEncoding::Zstd, CompressionEncoding::Br];

  // Deterministic high-entropy payload above the 16 KiB offload threshold so both
  // compression (>= 16 KiB) and decompression (>= 8 KiB) cross their offload paths.
  let mut payload = Vec::with_capacity(40 * 1024);
  let mut state = 0x1234_5678_9abc_def0u64;
  while payload.len() < 40 * 1024 {
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    payload.extend_from_slice(&state.to_le_bytes());
  }
  payload.truncate(40 * 1024);

  let roundtrip = |enc: CompressionEncoding, chunks: Vec<Bytes>, yield_between: bool| async move {
    let inp = stream::unfold((0usize, chunks), move |(idx, chunks)| async move {
      if idx >= chunks.len() {
        return None;
      }
      if yield_between {
        tokio::task::yield_now().await;
      }
      let c = chunks[idx].clone();
      Some((Ok::<Bytes, HttpError>(c), (idx + 1, chunks)))
    });
    let mut cs = codec::compress_stream(enc, Box::pin(inp), OFFLOAD_THRESHOLD, |e| HttpError::decode_error(e.to_string()));
    let mut comp_chunks = Vec::new();
    let mut total_comp = 0usize;
    while let Some(part) = cs.next().await {
      let bytes = part.unwrap();
      total_comp += bytes.len();
      comp_chunks.push(Ok::<Bytes, HttpError>(bytes));
    }
    assert!(total_comp > 8 * 1024, "{enc:?}: expected compressed output > 8 KiB to exercise decompress offload, got {total_comp}");
    let mut ds = codec::decompress_stream(stream::iter(comp_chunks), &[enc], Some(1024 * 1024), Some(100), std::convert::identity).unwrap();
    let mut out = Vec::new();
    while let Some(part) = ds.next().await {
      out.extend_from_slice(&part.unwrap());
    }
    out
  };

  for enc in all_encs {
    // 1. Single chunk above 16 KiB offload_threshold (single-batch offload path).
    let single = roundtrip(enc, vec![Bytes::copy_from_slice(&payload)], false).await;
    assert_eq!(single, payload, "{enc:?}: single-chunk offload roundtrip mismatch");

    // 2. Multi-chunk stream with each chunk > 16 KiB across .await points (per-chunk + EOF offload).
    let large_chunks: Vec<Bytes> = payload.chunks(20 * 1024).map(Bytes::copy_from_slice).collect();
    assert!(large_chunks.iter().all(|c| c.len() > OFFLOAD_THRESHOLD));
    let multi_large = roundtrip(enc, large_chunks, true).await;
    assert_eq!(multi_large, payload, "{enc:?}: multi-chunk (>16 KiB) offload roundtrip mismatch");

    // 3. Multi-chunk stream with small chunks summing > 16 KiB (inline chunks + EOF offload).
    let small_chunks: Vec<Bytes> = payload[..24 * 1024].chunks(4 * 1024).map(Bytes::copy_from_slice).collect();
    let multi_small = roundtrip(enc, small_chunks, true).await;
    assert_eq!(multi_small.as_slice(), &payload[..24 * 1024], "{enc:?}: multi-chunk (total >16 KiB) offload roundtrip mismatch");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn owned_headers_transfer_and_redirect_replay_preserve_semantics() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use cordis_http::{HttpConfig, RedirectMode};
  use std::sync::{Arc, Mutex};

  // 1. write_owned_to_ntex works for both shared (strong_count > 1) and unique (strong_count == 1)
  //    HttpHeaders into both empty and pre-populated HeaderMaps.
  let make_headers = || {
    let mut h = HttpHeaders::new();
    for i in 0..8 {
      h.set(format!("x-custom-{i}"), format!("val-{i}"));
    }
    h
  };
  let make_populated = || {
    let mut dst = ntex::http::HeaderMap::new();
    dst.insert(ntex::http::header::HeaderName::from_static("x-existing"), ntex::http::header::HeaderValue::from_static("keep"));
    dst.insert(ntex::http::header::HeaderName::from_static("x-custom-0"), ntex::http::header::HeaderValue::from_static("pre-0"));
    dst
  };
  let assert_populated = |dst: &ntex::http::HeaderMap, label: &str| {
    assert_eq!(dst.len(), 9, "{label}: expected 1 distinct pre-existing + 8 transferred header keys");
    assert_eq!(dst.iter().count(), 10, "{label}: expected 2 pre-existing + 8 transferred header entries");
    assert_eq!(dst.get("x-existing").and_then(|v| v.to_str().ok()), Some("keep"), "{label}: existing header must remain intact");
    let custom0: Vec<&str> = dst.get_all("x-custom-0").map(|v| v.to_str().unwrap()).collect();
    assert_eq!(custom0, vec!["pre-0", "val-0"], "{label}: overlapping header must preserve existing and append transferred value");
    for i in 1..8 {
      assert_eq!(dst.get(format!("x-custom-{i}")).and_then(|v| v.to_str().ok()), Some(format!("val-{i}")).as_deref(), "{label}: missing x-custom-{i}");
    }
  };

  let hdrs = make_headers();
  // Shared -> empty
  let mut dst_shared_empty = ntex::http::HeaderMap::new();
  hdrs.clone().write_owned_to_ntex(&mut dst_shared_empty);
  assert_eq!(dst_shared_empty.len(), 8);
  assert_eq!(dst_shared_empty.get("x-custom-0").and_then(|v| v.to_str().ok()), Some("val-0"));
  assert_eq!(dst_shared_empty.get("x-custom-7").and_then(|v| v.to_str().ok()), Some("val-7"));

  // Shared -> pre-populated
  let mut dst_shared_populated = make_populated();
  hdrs.clone().write_owned_to_ntex(&mut dst_shared_populated);
  assert_populated(&dst_shared_populated, "shared->populated");

  // Unique -> empty
  let mut dst_unique_empty = ntex::http::HeaderMap::new();
  hdrs.write_owned_to_ntex(&mut dst_unique_empty);
  assert_eq!(dst_unique_empty.len(), 8);
  assert_eq!(dst_unique_empty.get("x-custom-0").and_then(|v| v.to_str().ok()), Some("val-0"));
  assert_eq!(dst_unique_empty.get("x-custom-7").and_then(|v| v.to_str().ok()), Some("val-7"));

  // Unique -> pre-populated
  let mut dst_unique_populated = make_populated();
  make_headers().write_owned_to_ntex(&mut dst_unique_populated);
  assert_populated(&dst_unique_populated, "unique->populated");

  // 2. Shared base headers with static default content-type + 307 replay + 303 downgrade
  let seen = Arc::new(Mutex::new(Vec::<(String, String, Option<String>, Vec<u8>)>::new()));
  let seen_c = Arc::clone(&seen);
  let srv = crate::common::RouteServer::new()
    .route("/redir-307", |_| crate::common::RouteAction::redirect(307, "/target"))
    .route("/redir-303", |_| crate::common::RouteAction::redirect(303, "/target"))
    .route("/target", move |r| {
      seen_c.lock().unwrap().push((r.method.clone(), r.path.clone(), r.header("content-type").map(str::to_owned), r.body.clone()));
      crate::common::RouteAction::ok(b"done")
    })
    .spawn()
    .await;

  let mut cfg = HttpConfig::new().base_url(srv.url());
  for i in 0..8 {
    cfg = cfg.header(format!("x-base-{i}"), format!("b-{i}"));
  }
  let (_ctx, http) = crate::common::http_client(cfg);
  let r307 = http.post("/redir-307").body("payload-307").send().await.unwrap();
  assert_eq!((r307.status, r307.status_text.as_ref(), r307.text().await.unwrap().as_str()), (200, "OK", "done"));
  let r303 = http.post("/redir-303").body("payload-303").send().await.unwrap();
  assert_eq!((r303.status, r303.status_text.as_ref(), r303.text().await.unwrap().as_str()), (200, "OK", "done"));
  let rman = http.post("/redir-307").redirect(RedirectMode::Manual).body("no-follow").send().await.unwrap();
  assert_eq!(rman.status, 307);

  let log = seen.lock().unwrap();
  assert_eq!(log.len(), 2);
  assert_eq!((log[0].0.as_str(), log[0].2.as_deref(), log[0].3.as_slice()), ("POST", Some("text/plain; charset=utf-8"), b"payload-307".as_slice()));
  assert_eq!((log[1].0.as_str(), log[1].2.as_deref(), log[1].3.as_slice()), ("GET", None, b"".as_slice()));
}

#[test]
fn tls_config_digest_varies_across_every_field_and_shares_secret_arc() {
  use cordis_http::{ClientIdentity, HttpConfig, HttpTlsConfig, SecretBytes, TlsVersion, from_postcard_bytes, to_postcard_bytes};
  use std::collections::HashSet;
  use zeroize::Zeroize;

  let variants = vec![
    HttpTlsConfig::new(),
    HttpTlsConfig::new().with_require_pq_kex(true),
    HttpTlsConfig::new().with_webpki_roots(false),
    HttpTlsConfig::new().with_session_cache_capacity(128),
    HttpTlsConfig::new().with_min_tls_version(TlsVersion::Tls12),
    HttpTlsConfig::new().with_min_tls_version(TlsVersion::Tls13),
    HttpTlsConfig::new().with_max_tls_version(TlsVersion::Tls12),
    HttpTlsConfig::new().with_max_tls_version(TlsVersion::Tls13),
    HttpTlsConfig::new().with_custom_ca_pem(b"ab".to_vec()).with_custom_ca_pem(b"c".to_vec()),
    HttpTlsConfig::new().with_custom_ca_pem(b"a".to_vec()).with_custom_ca_pem(b"bc".to_vec()),
    HttpTlsConfig::new().with_custom_ca_der(b"ab".to_vec()).with_custom_ca_der(b"c".to_vec()),
    HttpTlsConfig::new().with_custom_ca_der(b"a".to_vec()).with_custom_ca_der(b"bc".to_vec()),
    HttpTlsConfig::new().with_client_identity_pem(b"ab".to_vec(), b"c".to_vec()),
    HttpTlsConfig::new().with_client_identity_pem(b"a".to_vec(), b"bc".to_vec()),
    HttpTlsConfig::new().with_client_identity_pem_bundle(b"abc".to_vec()),
    HttpTlsConfig::new().with_client_identity_der(vec![b"ab".to_vec()], b"c".to_vec()),
    HttpTlsConfig::new().with_client_identity_der(vec![b"a".to_vec()], b"bc".to_vec()),
  ];
  let digests: HashSet<[u8; 32]> = variants.iter().map(HttpTlsConfig::digest).collect();
  assert_eq!(digests.len(), variants.len(), "every HttpTlsConfig field variation must produce a distinct digest");

  // Cloning ClientIdentity / HttpTlsConfig / HttpConfig::merge_all shares SecretBytes Arc without copying key bytes.
  let id = ClientIdentity::from_pem(b"cert-pem".to_vec(), b"super-secret-key".to_vec());
  assert!(format!("{id:?}").contains("[REDACTED]"));
  assert!(!format!("{id:?}").contains("super-secret-key"));
  let secret = SecretBytes::new(b"raw-key-bytes".to_vec());
  assert_eq!(format!("{secret:?}"), "[REDACTED]");
  assert!(secret.ptr_eq(&secret.clone()));

  let cfg_a = HttpConfig::new().tls(HttpTlsConfig::new().with_client_identity(id.clone()));
  let merged = HttpConfig::merge_all([&cfg_a, &HttpConfig::new().timeout(1_000)]);
  let (Some(ClientIdentity::Pem { private_key_pem: orig_k, .. }), Some(ClientIdentity::Pem { private_key_pem: merged_k, .. })) =
    (cfg_a.tls.as_ref().and_then(HttpTlsConfig::client_identity), merged.tls.as_ref().and_then(HttpTlsConfig::client_identity))
  else {
    panic!("expected Pem client identity");
  };
  assert!(orig_k.ptr_eq(merged_k), "merge_all must share Arc-backed private key without duplicating bytes");

  // Postcard serde round-trip compatibility for ClientIdentity / HttpTlsConfig.
  let wire = to_postcard_bytes(&variants[12]).unwrap();
  let decoded: HttpTlsConfig = from_postcard_bytes(&wire).unwrap();
  assert_eq!(decoded, variants[12]);
  assert_eq!(decoded.digest(), variants[12].digest());

  // ResolvedProxy zeroization and overflow (>256B) credential scrubbing path.
  let long_user = "u".repeat(160);
  let long_pass = "p".repeat(160);
  let mut proxy = ResolvedProxy::from_url(&format!("http://{long_user}:{long_pass}@proxy.example:8080")).unwrap();
  assert!(proxy.authorization().is_some_and(|a| a.starts_with("Basic ")));
  assert!(!format!("{proxy:?}").contains(&long_pass));
  proxy.zeroize();
  assert!(proxy.authorization().is_none());
}

#[test]
fn secret_bytes_partial_eq_and_hash_semantics() {
  use cordis_http::{ClientIdentity, SecretBytes};
  use std::collections::hash_map::DefaultHasher;
  use std::hash::{Hash, Hasher};

  let hash_of = |s: &SecretBytes| {
    let mut h = DefaultHasher::new();
    s.hash(&mut h);
    h.finish()
  };

  let empty_a = SecretBytes::new(Vec::new());
  let empty_b = SecretBytes::new(Vec::new());
  assert_eq!(empty_a, empty_b);
  assert_eq!(hash_of(&empty_a), hash_of(&empty_b));

  let a = SecretBytes::new(b"pem-private-key-material-0123456789".to_vec());
  let a_same_alloc = a.clone();
  let a_distinct_alloc = SecretBytes::new(b"pem-private-key-material-0123456789".to_vec());
  assert!(!a.ptr_eq(&a_distinct_alloc));
  assert_eq!(a, a_same_alloc);
  assert_eq!(a, a_distinct_alloc);
  assert_eq!(hash_of(&a), hash_of(&a_distinct_alloc));

  let mut diff_first = a.as_slice().to_vec();
  diff_first[0] ^= 1;
  assert_ne!(a, SecretBytes::new(diff_first));

  let mut diff_last = a.as_slice().to_vec();
  *diff_last.last_mut().unwrap() ^= 1;
  assert_ne!(a, SecretBytes::new(diff_last));

  let mut longer = a.as_slice().to_vec();
  longer.push(0);
  assert_ne!(a, SecretBytes::new(longer));
  assert_ne!(a, empty_a);

  let id_a = ClientIdentity::from_pem(b"cert".to_vec(), b"key-A".to_vec());
  let id_a2 = ClientIdentity::from_pem(b"cert".to_vec(), b"key-A".to_vec());
  let id_b = ClientIdentity::from_pem(b"cert".to_vec(), b"key-B".to_vec());
  assert_eq!(id_a, id_a2);
  assert_ne!(id_a, id_b);
}

#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
#[test]
fn tls_cache_isolates_distinct_configs() {
  use cordis_http::{HttpTlsConfig, TlsVersion, cached_http_rustls_client_config_with_digest};
  use std::sync::Arc;

  let _tls_guard = crate::common::tls_cache_read_guard_blocking();
  let cfg_a = HttpTlsConfig::new().with_min_tls_version(TlsVersion::Tls13).with_session_cache_capacity(64);
  let cfg_b = HttpTlsConfig::new().with_min_tls_version(TlsVersion::Tls12).with_session_cache_capacity(64);
  let (rustls_a1, dig_a1) = cached_http_rustls_client_config_with_digest(&cfg_a).unwrap();
  let (rustls_a2, dig_a2) = cached_http_rustls_client_config_with_digest(&cfg_a).unwrap();
  let (rustls_b, dig_b) = cached_http_rustls_client_config_with_digest(&cfg_b).unwrap();
  assert_eq!(dig_a1, dig_a2);
  assert!(Arc::ptr_eq(&rustls_a1, &rustls_a2));
  assert_ne!(dig_a1, dig_b);
  assert!(!Arc::ptr_eq(&rustls_a1, &rustls_b));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn consumed_stream_body_returns_non_retryable_config_error() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use bytes::Bytes;
  use cordis_http::{HttpConfig, HttpError, HttpErrorCode, RequestBody};
  use futures_util::stream;

  let srv = crate::common::spawn_http_server(|req| async move { crate::common::ok_text(req.body) }).await;
  let (_ctx, http) = crate::common::http_client(HttpConfig::new().base_url(srv.url()));

  // RequestBody::Stream reused twice
  let stream_body = RequestBody::stream(stream::iter(vec![Ok::<Bytes, HttpError>(Bytes::from_static(b"hello-stream"))]), Some("text/plain".into()));
  let stream_clone = stream_body.clone();
  let ok_resp = http.post("/echo").body(stream_body).send().await.unwrap();
  assert_eq!((ok_resp.status, ok_resp.text().await.unwrap().as_str()), (200, "hello-stream"));

  let err = http.post("/echo").body(stream_clone).send().await.unwrap_err();
  assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
  assert!(!err.is_retryable());
  assert!(!err.is_timeout());
  assert!(err.message().contains("already consumed"));
  assert_eq!(err.method(), Some("POST"));
  assert!(err.url().is_some_and(|u| u.ends_with("/echo")));

  // RequestBody::NativeStream reused twice
  let native_body = RequestBody::native_stream(stream::iter(vec![Ok::<ntex::util::Bytes, HttpError>(ntex::util::Bytes::from_static(b"hello-native"))]), Some("text/plain".into()));
  let native_clone = native_body.clone();
  let ok_native = http.post("/echo").body(native_body).send().await.unwrap();
  assert_eq!((ok_native.status, ok_native.text().await.unwrap().as_str()), (200, "hello-native"));

  let native_err = http.post("/echo").body(native_clone).send().await.unwrap_err();
  assert_eq!(native_err.code(), Some(HttpErrorCode::ConfigError));
  assert!(!native_err.is_retryable());
  assert!(!native_err.is_timeout());
  assert!(native_err.message().contains("already consumed"));
  assert_eq!(native_err.method(), Some("POST"));
  assert!(native_err.url().is_some_and(|u| u.ends_with("/echo")));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn multipart_form_buffered_streaming_redirect_and_escaping() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use bytes::Bytes;
  use cordis_http::{Form, HttpConfig, HttpError, HttpErrorCode, Part, RequestBody, RequestConfig};
  use futures_util::stream;
  use std::sync::{Arc, Mutex};

  // Unpredictable 128-bit hex boundaries
  let f1 = Form::new();
  let f2 = Form::new();
  assert_eq!(f1.boundary().len(), 32);
  assert!(f1.boundary().bytes().all(|b| b.is_ascii_hexdigit()));
  assert_ne!(f1.boundary(), f2.boundary());

  // Validation rejects invalid boundaries, MIME types, and custom headers
  for bad in ["", &"a".repeat(71), "trailing ", "bad\r\nboundary", "bad\"quote"] {
    assert_eq!(Form::with_boundary(bad).unwrap_err().code(), Some(HttpErrorCode::ConfigError));
  }
  assert_eq!(Part::text("x").mime_str("").unwrap_err().code(), Some(HttpErrorCode::ConfigError));
  assert_eq!(Part::text("x").mime_str("text/plain\r\nX-Inject: 1").unwrap_err().code(), Some(HttpErrorCode::ConfigError));
  assert_eq!(Part::text("x").header("Bad Name", "val").unwrap_err().code(), Some(HttpErrorCode::ConfigError));
  assert_eq!(Part::text("x").header("X-Test", "val\r\nEvil: 1").unwrap_err().code(), Some(HttpErrorCode::ConfigError));

  let captured = Arc::new(Mutex::new(Vec::<(Option<String>, Option<String>, Vec<u8>)>::new()));
  let cap_s = Arc::clone(&captured);
  let srv = crate::common::spawn_http_server(move |r| {
    let cap = Arc::clone(&cap_s);
    async move {
      if r.path == "/redir" {
        return (307, vec![("Location".into(), "/upload".into())], Vec::new());
      }
      let ct = r.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-type")).and_then(|(_, v)| v.first().cloned());
      let cl = r.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-length")).and_then(|(_, v)| v.first().cloned());
      cap.lock().unwrap().push((ct, cl, r.body));
      crate::common::ok_text(b"uploaded")
    }
  })
  .await;
  let (_ctx, http) = crate::common::http_client(HttpConfig::new().base_url(srv.url()));

  // 1. Buffered fast-path with text, file (inferred MIME), custom MIME, custom header, and CRLF/quote escaping
  let buffered_form = Form::with_boundary("cordis-test-boundary-1")
    .unwrap()
    .text("meta\"line\r\nname", "hello")
    .part("avatar", Part::bytes(vec![0x89, b'P', b'N', b'G']).file_name("my\"pic\r\n.png").header("X-Part-Id", "42").unwrap())
    .part("payload", Part::text(r#"{"ok":true}"#).mime_str("application/json").unwrap());
  let buffered_body = RequestBody::multipart(buffered_form);
  assert!(buffered_body.is_replayable());
  let expected_len = buffered_body.content_length().expect("buffered multipart has exact content_length");
  let resp1 = http.post("/upload").body(buffered_body).send().await.unwrap();
  assert_eq!((resp1.status, resp1.text().await.unwrap().as_str()), (200, "uploaded"));

  // 2. Buffered multipart via RequestConfig across 307 redirect (replayable)
  let redir_form = Form::with_boundary("redir-b").unwrap().text("k", "v");
  let resp2 = http.request("/redir", RequestConfig::new().method("POST").multipart(redir_form)).await.unwrap();
  assert_eq!((resp2.status, resp2.text().await.unwrap().as_str()), (200, "uploaded"));

  // 3. Streaming multipart with known lengths -> exact Content-Length
  let s1 = stream::iter(vec![Ok::<Bytes, HttpError>(Bytes::from_static(b"chunk-1-")), Ok(Bytes::from_static(b"chunk-2"))]);
  let s2 = stream::iter(vec![Ok::<ntex::util::Bytes, HttpError>(ntex::util::Bytes::from_static(b"native-bytes"))]);
  let known_stream_form = Form::with_boundary("stream-known-b")
    .unwrap()
    .text("note", "attached")
    .part("file1", Part::stream_with_length(s1, 15).file_name("report.txt"))
    .part("file2", Part::native_stream_with_length(s2, 12).mime_str("application/octet-stream").unwrap());
  let known_body = RequestBody::multipart(known_stream_form);
  assert!(!known_body.is_replayable());
  let known_len = known_body.content_length().expect("all streaming parts have known length");
  let resp3 = http.post("/upload").body(known_body).send().await.unwrap();
  assert_eq!((resp3.status, resp3.text().await.unwrap().as_str()), (200, "uploaded"));

  // 4. Streaming multipart with unknown length -> chunked encoding
  let unknown_stream = stream::iter(vec![Ok::<Bytes, HttpError>(Bytes::from_static(b"part-a-")), Ok(Bytes::from_static(b"part-b"))]);
  let unknown_form = Form::with_boundary("stream-unknown-b").unwrap().part("blob", Part::stream(unknown_stream));
  let resp4 = http.post("/upload").multipart(unknown_form).send().await.unwrap();
  assert_eq!((resp4.status, resp4.text().await.unwrap().as_str()), (200, "uploaded"));

  let log = captured.lock().unwrap();
  assert_eq!(log.len(), 4);

  // Verify buffered payload & escaping
  assert_eq!(log[0].0.as_deref(), Some("multipart/form-data; boundary=cordis-test-boundary-1"));
  assert_eq!(log[0].1.as_deref(), Some(expected_len.to_string().as_str()));
  let expected_buf = concat!(
    "--cordis-test-boundary-1\r\n", "Content-Disposition: form-data; name=\"meta%22line%0D%0Aname\"\r\n\r\n", "hello\r\n", "--cordis-test-boundary-1\r\n",
    "Content-Disposition: form-data; name=\"avatar\"; filename=\"my%22pic%0D%0A.png\"\r\n", "Content-Type: image/png\r\n", "X-Part-Id: 42\r\n\r\n",
  );
  assert!(log[0].2.starts_with(expected_buf.as_bytes()));
  assert!(
    log[0].2.ends_with(b"\r\n--cordis-test-boundary-1\r\nContent-Disposition: form-data; name=\"payload\"\r\nContent-Type: application/json\r\n\r\n{\"ok\":true}\r\n--cordis-test-boundary-1--\r\n")
  );

  // Verify 307 redirect replay
  assert_eq!(log[1].0.as_deref(), Some("multipart/form-data; boundary=redir-b"));
  assert_eq!(log[1].2.as_slice(), b"--redir-b\r\nContent-Disposition: form-data; name=\"k\"\r\n\r\nv\r\n--redir-b--\r\n");

  // Verify known-length streaming payload
  assert_eq!(log[2].0.as_deref(), Some("multipart/form-data; boundary=stream-known-b"));
  assert_eq!(log[2].1.as_deref(), Some(known_len.to_string().as_str()));
  assert_eq!(log[2].2.len() as u64, known_len);
  let body2 = std::str::from_utf8(&log[2].2).unwrap();
  assert!(body2.contains("Content-Disposition: form-data; name=\"file1\"; filename=\"report.txt\"\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nchunk-1-chunk-2"));
  assert!(body2.contains("Content-Disposition: form-data; name=\"file2\"\r\nContent-Type: application/octet-stream\r\n\r\nnative-bytes\r\n--stream-known-b--\r\n"));

  // Verify unknown-length chunked streaming payload
  assert_eq!(log[3].0.as_deref(), Some("multipart/form-data; boundary=stream-unknown-b"));
  assert_eq!(log[3].2.as_slice(), b"--stream-unknown-b\r\nContent-Disposition: form-data; name=\"blob\"\r\n\r\npart-a-part-b\r\n--stream-unknown-b--\r\n");
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn multipart_file_helpers_disk_upload_mime_length_empty_and_errors() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use cordis_http::{Form, HttpConfig, Part, RequestBody};
  use std::io::ErrorKind;
  use std::sync::{Arc, Mutex};

  let tmp = crate::common::TempDir::new("multipart-file-helpers");
  let txt_path = tmp.path().join("notes.txt");
  let png_path = tmp.path().join("pixel.png");
  let large_path = tmp.path().join("payload.bin");
  let empty_path = tmp.path().join("empty.json");
  let missing_path = tmp.path().join("does-not-exist.txt");

  let png_bytes = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
  let large_bytes: Vec<u8> = (0..(140 * 1024)).map(|i| (i % 251) as u8).collect();
  std::fs::write(&txt_path, b"hello from disk").unwrap();
  std::fs::write(&png_path, &png_bytes).unwrap();
  std::fs::write(&large_path, &large_bytes).unwrap();
  std::fs::write(&empty_path, b"").unwrap();

  // Missing paths propagate std::io::ErrorKind::NotFound for both Part::file and Form::file
  let part_missing_err = Part::file(&missing_path).await.unwrap_err();
  assert_eq!(part_missing_err.kind(), ErrorKind::NotFound);
  let form_missing_err = Form::new().file("missing", &missing_path).await.unwrap_err();
  assert_eq!(form_missing_err.kind(), ErrorKind::NotFound);

  let captured = Arc::new(Mutex::new(Vec::<(Option<String>, Option<String>, Vec<u8>)>::new()));
  let cap_s = Arc::clone(&captured);
  let srv = crate::common::spawn_http_server(move |r| {
    let cap = Arc::clone(&cap_s);
    async move {
      let ct = r.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-type")).and_then(|(_, v)| v.first().cloned());
      let cl = r.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case("content-length")).and_then(|(_, v)| v.first().cloned());
      cap.lock().unwrap().push((ct, cl, r.body));
      crate::common::ok_text(b"ok")
    }
  })
  .await;
  let (_ctx, http) = crate::common::http_client(HttpConfig::new().base_url(srv.url()));

  // 1. Multi-file upload via Form::file and Part::file (multi-chunk, inferred MIME, custom header, exact Content-Length)
  let custom_png_part = Part::file(&png_path).await.unwrap().header("X-Source", "disk").unwrap();
  let form = Form::with_boundary("disk-upload-b").unwrap().text("meta", "v1").file("notes", &txt_path).await.unwrap().part("image", custom_png_part).file("blob", &large_path).await.unwrap();
  let body = RequestBody::multipart(form);
  assert!(!body.is_replayable());
  let expected_len = body.content_length().expect("regular files compute exact Content-Length");
  let resp = http.post("/upload").body(body).send().await.unwrap();
  assert_eq!((resp.status, resp.text().await.unwrap().as_str()), (200, "ok"));

  // 2. Empty file upload computes exact Content-Length and infers MIME type
  let empty_form = Form::with_boundary("empty-file-b").unwrap().file("empty", &empty_path).await.unwrap();
  let empty_body = RequestBody::multipart(empty_form);
  let empty_len = empty_body.content_length().expect("empty regular file has exact Content-Length");
  let empty_resp = http.post("/upload").body(empty_body).send().await.unwrap();
  assert_eq!((empty_resp.status, empty_resp.text().await.unwrap().as_str()), (200, "ok"));

  {
    let log = captured.lock().unwrap();
    assert_eq!(log.len(), 2);

    // Verify multi-file upload framing, inferred MIME types, exact Content-Length, and binary contents
    assert_eq!(log[0].0.as_deref(), Some("multipart/form-data; boundary=disk-upload-b"));
    assert_eq!(log[0].1.as_deref(), Some(expected_len.to_string().as_str()));
    assert_eq!(log[0].2.len() as u64, expected_len);
    let mut expected_payload = Vec::new();
    expected_payload.extend_from_slice(
      concat!(
        "--disk-upload-b\r\n", "Content-Disposition: form-data; name=\"meta\"\r\n\r\n", "v1\r\n", "--disk-upload-b\r\n", "Content-Disposition: form-data; name=\"notes\"; filename=\"notes.txt\"\r\n",
        "Content-Type: text/plain; charset=utf-8\r\n\r\n", "hello from disk\r\n", "--disk-upload-b\r\n", "Content-Disposition: form-data; name=\"image\"; filename=\"pixel.png\"\r\n",
        "Content-Type: image/png\r\n", "X-Source: disk\r\n\r\n",
      )
      .as_bytes(),
    );
    expected_payload.extend_from_slice(&png_bytes);
    expected_payload.extend_from_slice(
      concat!("\r\n--disk-upload-b\r\n", "Content-Disposition: form-data; name=\"blob\"; filename=\"payload.bin\"\r\n", "Content-Type: application/octet-stream\r\n\r\n",).as_bytes(),
    );
    expected_payload.extend_from_slice(&large_bytes);
    expected_payload.extend_from_slice(b"\r\n--disk-upload-b--\r\n");
    assert_eq!(log[0].2, expected_payload);

    // Verify empty file framing and exact Content-Length
    let expected_empty = concat!(
      "--empty-file-b\r\n", "Content-Disposition: form-data; name=\"empty\"; filename=\"empty.json\"\r\n", "Content-Type: application/json; charset=utf-8\r\n\r\n", "\r\n--empty-file-b--\r\n",
    );
    assert_eq!(log[1].0.as_deref(), Some("multipart/form-data; boundary=empty-file-b"));
    assert_eq!(log[1].1.as_deref(), Some(empty_len.to_string().as_str()));
    assert_eq!(log[1].2.len() as u64, empty_len);
    assert_eq!(log[1].2.as_slice(), expected_empty.as_bytes());
  }

  // 3. Directories are rejected immediately with std::io::ErrorKind::IsADirectory
  #[cfg(unix)]
  {
    let part_dir_err = Part::file(tmp.path()).await.unwrap_err();
    assert_eq!(part_dir_err.kind(), ErrorKind::IsADirectory);
    let form_dir_err = Form::with_boundary("dir-b").unwrap().file("dir", tmp.path()).await.unwrap_err();
    assert_eq!(form_dir_err.kind(), ErrorKind::IsADirectory);
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn bytes_to_native_handles_unique_sliced_and_shared_bytes() {
  use bytes::Bytes;
  use cordis_http::{RequestBody, bytes_to_native, native_to_bytes};

  let owned = Bytes::from(vec![7u8; 64 * 1024]);
  let native = bytes_to_native(owned);
  assert_eq!(native.len(), 64 * 1024);
  assert!(native.iter().all(|&b| b == 7));

  let native_ptr = native.as_ptr();
  let back = native_to_bytes(native);
  assert_eq!(back.as_ptr(), native_ptr);

  let tail = Bytes::from(vec![5u8; 4096]).slice(..1024);
  let tail_native = bytes_to_native(tail);
  assert_eq!(tail_native.len(), 1024);
  assert!(tail_native.iter().all(|&b| b == 5));

  let nb = ntex::util::Bytes::from(vec![3u8; 2048]);
  let nb_ptr = nb.as_ptr();
  match RequestBody::native_bytes(nb) {
    RequestBody::Bytes { data, .. } => assert_eq!(data.as_ptr(), nb_ptr),
    other => panic!("expected RequestBody::Bytes, got {other:?}"),
  }
  let replay_vec = RequestBody::from(vec![4u8; 2048]);
  let replay_ptr = replay_vec.as_bytes().unwrap().as_ptr();
  match replay_vec.clone() {
    RequestBody::Bytes { data, .. } => assert_eq!(data.as_ptr(), replay_ptr),
    other => panic!("expected RequestBody::Bytes for Vec<u8>, got {other:?}"),
  }

  let shared_a = Bytes::from(vec![9u8; 1024]);
  let shared_b = shared_a.clone();
  let copied = bytes_to_native(shared_a);
  assert_eq!(copied.as_ref(), shared_b.as_ref());
  assert_ne!(copied.as_ptr(), shared_b.as_ptr());
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
#[tokio::test]
async fn concurrent_streaming_codecs_use_thread_local_pools() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use bytes::Bytes;
  use cordis_http::{CompressionEncoding, HttpError, codec};
  use futures_util::{StreamExt, stream};

  let encodings = [CompressionEncoding::Gzip, CompressionEncoding::Deflate, CompressionEncoding::Zstd];
  let mut handles = Vec::new();
  for idx in 0..12usize {
    let enc = encodings[idx % encodings.len()];
    handles.push(tokio::spawn(async move {
      let payload: Vec<u8> = (0..24 * 1024).map(|i| ((i + idx) % 251) as u8).collect();
      let chunks: Vec<Result<Bytes, HttpError>> = payload.chunks(1024).map(|c| Ok(Bytes::copy_from_slice(c))).collect();
      let mut comp_stream = codec::compress_stream(enc, stream::iter(chunks), 4 * 1024, |e| HttpError::decode_error(e.to_string()));
      let mut comp_chunks = Vec::new();
      while let Some(item) = comp_stream.next().await {
        comp_chunks.push(Ok::<Bytes, HttpError>(item.unwrap()));
      }
      let mut dec_stream = codec::decompress_stream(stream::iter(comp_chunks), &[enc], None, None, std::convert::identity).unwrap();
      let mut out = Vec::new();
      while let Some(item) = dec_stream.next().await {
        out.extend_from_slice(&item.unwrap());
      }
      assert_eq!(out, payload, "round-trip mismatch for {enc:?} task {idx}");
    }));
  }
  for h in handles {
    h.await.unwrap();
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn multipart_streaming_fault_empty_yield_chunk_and_quoted_boundaries() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use bytes::Bytes;
  use cordis_http::{Form, HttpError, HttpErrorCode, Part, RequestBody};
  use futures_util::{StreamExt, stream};

  // 1. Empty form (buffered)
  let empty = Form::with_boundary("empty-b").unwrap().into_body();
  assert_eq!(empty.default_content_type(), Some("multipart/form-data; boundary=empty-b"));
  assert_eq!(empty.as_bytes(), Some(b"--empty-b--\r\n".as_slice()));
  assert_eq!(empty.content_length(), Some(13));

  // 2. Quoted vs. unquoted boundary (buffered)
  let non_token = "part 1/2:a=b(c),d?e";
  let buf_quoted = Form::with_boundary(non_token).unwrap().text("k", "v").into_body();
  assert_eq!(buf_quoted.default_content_type(), Some("multipart/form-data; boundary=\"part 1/2:a=b(c),d?e\""));
  let buf_bytes = buf_quoted.as_bytes().unwrap();
  assert!(buf_bytes.starts_with(b"--part 1/2:a=b(c),d?e\r\n"));
  assert!(buf_bytes.ends_with(b"\r\n--part 1/2:a=b(c),d?e--\r\n"));

  // 3. Streaming form with quoted boundary + buffered part > INLINE_BUFFERED_PART_MAX (YieldChunk) + streaming part
  let large_part = vec![b'X'; 5_000];
  let tail_stream = stream::iter(vec![Ok::<Bytes, HttpError>(Bytes::new()), Ok(Bytes::from_static(b"tail-data"))]);
  let stream_form = Form::with_boundary(non_token).unwrap().part("big", Part::bytes(large_part.clone())).part("tail", Part::stream_with_length(tail_stream, 9));
  let stream_body = RequestBody::multipart(stream_form);
  assert_eq!(stream_body.default_content_type(), Some("multipart/form-data; boundary=\"part 1/2:a=b(c),d?e\""));
  let expected_len = stream_body.content_length().expect("streaming form with known lengths has content_length");
  let mut st = stream_body.take_stream().expect("native multipart stream");
  let mut chunks = Vec::new();
  while let Some(item) = st.next().await {
    chunks.push(item.unwrap());
  }
  // YieldChunk produces the 5000-byte part as its own chunk (not inlined into the header chunk)
  assert!(chunks.iter().any(|c| c.len() == 5_000 && c.as_ref() == large_part.as_slice()));
  let joined: Vec<u8> = chunks.into_iter().flat_map(|c| c.to_vec()).collect();
  assert_eq!(joined.len() as u64, expected_len);
  assert!(joined.starts_with(b"--part 1/2:a=b(c),d?e\r\n"));
  assert!(joined.ends_with(b"tail-data\r\n--part 1/2:a=b(c),d?e--\r\n"));

  // 4. Stream error termination: error propagates and subsequent polls return None
  let failing =
    stream::iter(vec![Ok::<Bytes, HttpError>(Bytes::from_static(b"ok-prefix")), Err(HttpError::network("POST", "http://example.test", "stream boom", None)), Ok(Bytes::from_static(b"never-emitted"))]);
  let err_body = RequestBody::multipart(Form::with_boundary("err-b").unwrap().part("f", Part::stream(failing)));
  let mut err_st = err_body.take_stream().unwrap();
  let first = err_st.next().await.unwrap().unwrap();
  assert!(first.starts_with(b"--err-b\r\n"));
  let second = err_st.next().await.unwrap().unwrap();
  assert_eq!(second.as_ref(), b"ok-prefix");
  let third = err_st.next().await.unwrap().unwrap_err();
  assert_eq!(third.code(), Some(HttpErrorCode::NetworkError));
  assert!(err_st.next().await.is_none());
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn tls_der_parse_error_proxy_zeroize_bounds_and_connect_auth_handshake() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use cordis_http::{ProxyConfig, ResolvedProxy};
  use url::Url;
  use zeroize::{Zeroize, ZeroizeOnDrop};

  const fn assert_zeroize_on_drop<T: Zeroize + ZeroizeOnDrop>() {}
  assert_zeroize_on_drop::<ProxyConfig>();
  assert_zeroize_on_drop::<ResolvedProxy>();

  let mut pcfg = ProxyConfig::http("http://u:s1@proxy.local:8080").with_https_proxy("http://u:s2@proxy.local:8443").with_no_proxy("localhost");
  pcfg.all_proxy = Some("http://u:s3@proxy.local:9000".into());
  pcfg.zeroize();
  assert!(pcfg.http_proxy.is_none() && pcfg.https_proxy.is_none() && pcfg.all_proxy.is_none());
  assert_eq!(pcfg.no_proxy.as_deref(), Some("localhost"));

  // Credentialed proxy resolution bypasses TLS_PROXY while returning accurate Basic auth
  let target_http = Url::parse("http://example.com/resource").unwrap();
  let p1 = ProxyConfig::http("http://alice:secret1@proxy.local:8080").resolve_for(&target_http).unwrap().unwrap();
  let p2 = ProxyConfig::http("http://bob:secret2@proxy.local:8080").resolve_for(&target_http).unwrap().unwrap();
  assert_ne!(p1.authorization(), p2.authorization());
  assert!(p1.authorization().is_some_and(|a| a.starts_with("Basic ")));
  assert!(p2.authorization().is_some_and(|a| a.starts_with("Basic ")));
  let p_plain = ProxyConfig::http("http://proxy.local:8080").resolve_for(&target_http).unwrap().unwrap();
  assert!(p_plain.authorization().is_none());

  // TLS DER parse-error handling
  #[cfg(feature = "tls")]
  {
    use cordis_http::{ClientIdentity, HttpErrorCode, HttpTlsConfig, build_rustls_client_config};
    let bad_der_tls = HttpTlsConfig::new().with_client_identity(ClientIdentity::from_der(vec![vec![0x30, 0x82, 0x01, 0x01]], vec![0xDE, 0xAD, 0xBE, 0xEF]));
    let err = build_rustls_client_config(&bad_der_tls, vec![b"http/1.1".to_vec()]).unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    assert!(err.message().contains("invalid client key DER"));
  }

  // Authenticated CONNECT proxy handshake (verifying Zeroizing wire request buffer sends Proxy-Authorization)
  #[cfg(feature = "tls")]
  {
    use cordis_http::{HttpConfig, HttpErrorCode};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let seen_req = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let seen_bg = std::sync::Arc::clone(&seen_req);
    let srv_task = tokio::spawn(async move {
      let (mut sock, _) = listener.accept().await.unwrap();
      let mut buf = vec![0u8; 4096];
      let mut total = 0usize;
      while total < buf.len() {
        let n = sock.read(&mut buf[total..]).await.unwrap();
        if n == 0 {
          break;
        }
        total += n;
        if buf[..total].windows(4).any(|w| w == b"\r\n\r\n") {
          break;
        }
      }
      *seen_bg.lock().unwrap() = String::from_utf8_lossy(&buf[..total]).into_owned();
      let _ = sock.write_all(b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n").await;
    });
    let (ctx, http) = crate::common::single_worker_http(HttpConfig::new().proxy(ProxyConfig::https(format!("http://alice:topsecret@127.0.0.1:{}", proxy_addr.port()))));
    let err = http.get("https://target.example:443/hello").timeout(3_000).send().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::NetworkError));
    assert!(err.message().contains("407"));
    srv_task.await.unwrap();
    let wire = seen_req.lock().unwrap().clone();
    assert!(wire.starts_with("CONNECT target.example:443 HTTP/1.1\r\n"));
    assert!(wire.contains("Proxy-Authorization: Basic YWxpY2U6dG9wc2VjcmV0\r\n"));
    ctx.fiber().dispose().await.unwrap();
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn request_body_take_stream_adapts_native_stream_and_multipart() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use bytes::Bytes;
  use cordis_http::{FetchFuture, FetchInit, Form, Http, HttpConfig, HttpError, HttpResponse, HttpTransport, Part, RequestBody};
  use futures_util::{StreamExt, stream};
  use std::sync::{Arc, Mutex};

  // 1. Direct RequestBody::native_stream is consumable via portable take_stream() once.
  let native_body = RequestBody::native_stream(
    stream::iter(vec![Ok::<ntex::util::Bytes, HttpError>(ntex::util::Bytes::from_static(b"alpha-")), Ok(ntex::util::Bytes::from_static(b"beta"))]),
    Some("application/octet-stream".into()),
  );
  let mut portable = native_body.take_stream().expect("take_stream must adapt NativeStream");
  let mut collected = Vec::new();
  while let Some(chunk) = portable.next().await {
    collected.extend_from_slice(&chunk.unwrap());
  }
  assert_eq!(collected, b"alpha-beta");
  assert!(native_body.take_stream().is_none(), "second take_stream must return None");

  // 2. Streaming Form::into_body() (which constructs NativeStream on native) is consumable via take_stream().
  let part_stream = stream::iter(vec![Ok::<Bytes, HttpError>(Bytes::from_static(b"hello ")), Ok(Bytes::from_static(b"multipart"))]);
  let form_body = Form::with_boundary("wave43a").unwrap().text("meta", "v1").part("file", Part::stream_with_length(part_stream, 15).file_name("note.txt")).into_body();
  let expected_len = form_body.content_length().expect("known content length");
  let mut form_stream = form_body.take_stream().expect("take_stream must yield multipart NativeStream");
  let mut form_bytes = Vec::new();
  while let Some(chunk) = form_stream.next().await {
    form_bytes.extend_from_slice(&chunk.unwrap());
  }
  assert_eq!(form_bytes.len() as u64, expected_len);
  let form_text = String::from_utf8(form_bytes).unwrap();
  assert!(form_text.contains("name=\"meta\"\r\n\r\nv1\r\n"));
  assert!(form_text.contains("name=\"file\"; filename=\"note.txt\""));
  assert!(form_text.contains("hello multipart\r\n--wave43a--\r\n"));
  assert!(form_body.take_stream().is_none());

  // 3. Custom portable HttpTransport calling only init.body.take_stream() receives streaming multipart body.
  struct PortableCaptureTransport {
    captured: Arc<Mutex<Vec<u8>>>,
  }
  impl HttpTransport for PortableCaptureTransport {
    fn fetch(&self, _url: Url, init: FetchInit) -> FetchFuture {
      let captured = Arc::clone(&self.captured);
      Box::pin(async move {
        let mut s = init.body.take_stream().expect("portable transport must receive multipart stream via take_stream");
        let mut out = Vec::new();
        while let Some(chunk) = s.next().await {
          out.extend_from_slice(&chunk?);
        }
        *captured.lock().unwrap() = out;
        Ok(HttpResponse::new(200, "OK", "captured"))
      })
    }
  }
  let captured = Arc::new(Mutex::new(Vec::new()));
  let transport = Arc::new(PortableCaptureTransport { captured: Arc::clone(&captured) });
  let ctx = cordis_core::Context::new();
  let http = Http::register_with_transport(&ctx, HttpConfig::new().block_private_ips(false), transport).unwrap();
  let form = Form::with_boundary("custom-t").unwrap().part("upload", Part::stream(stream::iter(vec![Ok::<Bytes, HttpError>(Bytes::from_static(b"streamed-payload"))])));
  let resp = http.post("http://example.test/upload").multipart(form).send().await.unwrap();
  assert_eq!(resp.status, 200);
  let wire = String::from_utf8(captured.lock().unwrap().clone()).unwrap();
  assert!(wire.contains("streamed-payload"));
  assert!(wire.ends_with("--custom-t--\r\n"));
  ctx.fiber().dispose().await.unwrap();
}

#[test]
fn resolve_url_without_base_redacts_embedded_credentials() {
  use cordis_http::{HttpErrorCode, resolve_url};

  let cases = [
    ("https://alice:s3cr3t@bad host:99999/path", &["alice", "s3cr3t"][..], "bad host:99999/path"),
    ("http://user:p@ssword@exa[mple.com/secret", &["user", "p@ssword"][..], "exa[mple.com/secret"),
    ("https://token123@:invalid", &["token123"][..], ":invalid"),
    ("http://bob:hunter2@[::1", &["bob", "hunter2"][..], "[::1"),
  ];
  for (raw, secrets, expected_fragment) in cases {
    let err = resolve_url(raw, None, &[]).expect_err(&format!("expected invalid URL error for {raw:?}"));
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    let msg = err.message();
    for secret in secrets {
      assert!(!msg.contains(secret), "error message leaked credential {secret:?} for {raw:?}: {msg}");
    }
    assert!(msg.contains(expected_fragment), "error message lost sanitized URL context {expected_fragment:?}: {msg}");
  }
}

#[tokio::test]
async fn final_retry_attempt_preserves_all_request_headers_without_fetch_hooks() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use cordis_http::{FetchFuture, FetchInit, Http, HttpConfig, HttpResponse, HttpTransport, RetryConfig};
  use std::sync::{Arc, Mutex};
  use url::Url;

  type CapturedAttempts = Arc<Mutex<Vec<Vec<(String, String)>>>>;

  struct RetryHeaderCapture {
    fail_before_ok: usize,
    attempts: CapturedAttempts,
  }
  impl HttpTransport for RetryHeaderCapture {
    fn fetch(&self, _url: Url, init: FetchInit) -> FetchFuture {
      let mut guard = self.attempts.lock().unwrap();
      let idx = guard.len();
      let mut hdrs: Vec<(String, String)> = init.headers.iter().map(|(k, v)| (k.to_ascii_lowercase(), v.to_owned())).collect();
      hdrs.sort();
      guard.push(hdrs);
      let status = if idx < self.fail_before_ok { 503 } else { 200 };
      Box::pin(async move { Ok(HttpResponse::new(status, if status == 200 { "OK" } else { "Service Unavailable" }, "done")) })
    }
  }

  for max_retries in [1u32, 2u32] {
    let attempts = Arc::new(Mutex::new(Vec::new()));
    let transport = Arc::new(RetryHeaderCapture { fail_before_ok: max_retries as usize, attempts: Arc::clone(&attempts) });
    let ctx = cordis_core::Context::new();
    let cfg = HttpConfig::new()
      .base_url("https://api.example.test")
      .header("x-base", "base-val")
      .header("authorization", "Bearer tok-xyz")
      .retry(RetryConfig::new().max_retries(max_retries).delay(0).max_delay(0).jitter(false));
    let http = Http::register_with_transport(&ctx, cfg, transport).unwrap();
    let resp = http.get("/retry-check").header("x-req", "req-val").send().await.unwrap();
    assert_eq!(resp.status, 200);
    {
      let recorded = attempts.lock().unwrap();
      assert_eq!(recorded.len(), (max_retries as usize) + 1, "expected initial attempt plus {max_retries} retries");
      for (idx, hdrs) in recorded.iter().enumerate() {
        assert!(hdrs.iter().any(|(k, v)| k == "x-base" && v == "base-val"), "attempt {idx} (max_retries={max_retries}) missing x-base: {hdrs:?}");
        assert!(hdrs.iter().any(|(k, v)| k == "authorization" && v == "Bearer tok-xyz"), "attempt {idx} (max_retries={max_retries}) missing authorization: {hdrs:?}");
        assert!(hdrs.iter().any(|(k, v)| k == "x-req" && v == "req-val"), "attempt {idx} (max_retries={max_retries}) missing x-req: {hdrs:?}");
      }
    }
    ctx.fiber().dispose().await.unwrap();
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn native_fetch_strict_framing_rejects_non_ascii_ows_and_signed_content_length() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use cordis_http::{HttpConfig, HttpErrorCode};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;

  let (_ctx, http) = crate::common::single_worker_http(HttpConfig::default());

  // 1. Request-side Transfer-Encoding with non-ASCII whitespace (U+00A0) must fail before dialing.
  for bad_te in ["\u{00A0}chunked", "chunked\u{00A0}"] {
    let err = http.post("http://127.0.0.1:1/never").header("transfer-encoding", bad_te).body("abc").send().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError), "expected ConfigError for TE={bad_te:?}, got {err:?}");
  }

  // 2. Response-side signed Content-Length ("+5") must be rejected with ProtocolError.
  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = listener.local_addr().unwrap().port();
  let srv = tokio::spawn(async move {
    let Ok((mut sock, _)) = listener.accept().await else { return };
    let mut buf = [0u8; 1024];
    let _ = sock.read(&mut buf).await;
    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: +5\r\nConnection: close\r\n\r\nhello").await;
    let _ = sock.shutdown().await;
  });

  let err = http.get(format!("http://127.0.0.1:{port}/signed-cl")).send().await.unwrap_err();
  assert_eq!(err.code(), Some(HttpErrorCode::ProtocolError), "expected ProtocolError for signed response Content-Length, got {err:?}");
  srv.abort();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn socks4_dual_stack_streaming_request_filters_ipv4_before_connecting() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use bytes::Bytes;
  use cordis_http::{HttpConfig, HttpError, HttpErrorCode, ProxyConfig, RequestBody};
  use futures_util::stream;
  use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
  use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
  };
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::{TcpListener, TcpStream};

  let origin = crate::common::spawn_http_sync(|req| crate::common::ok_text(format!("echo:{}", String::from_utf8_lossy(&req.body)))).await;
  let proxy_accepts = Arc::new(AtomicUsize::new(0));
  let accepts_c = Arc::clone(&proxy_accepts);
  let proxy_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let proxy_addr = proxy_listener.local_addr().unwrap();
  let proxy_srv = tokio::spawn(async move {
    while let Ok((mut client, _)) = proxy_listener.accept().await {
      accepts_c.fetch_add(1, Ordering::SeqCst);
      tokio::spawn(async move {
        let mut hdr = [0u8; 8];
        if client.read_exact(&mut hdr).await.is_err() || hdr[0] != 0x04 || hdr[1] != 0x01 {
          return;
        }
        let port = u16::from_be_bytes([hdr[2], hdr[3]]);
        let ip = Ipv4Addr::new(hdr[4], hdr[5], hdr[6], hdr[7]);
        let mut b = [0u8; 1];
        while client.read_exact(&mut b).await.is_ok() && b[0] != 0 {}
        let Ok(mut upstream) = TcpStream::connect(SocketAddr::from((ip, port))).await else {
          let _ = client.write_all(&[0x00, 0x5B, 0, 0, 0, 0, 0, 0]).await;
          return;
        };
        let _ = client.write_all(&[0x00, 0x5A, 0, 0, 0, 0, 0, 0]).await;
        let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
      });
    }
  });

  let dual_stack = vec![SocketAddr::from((Ipv6Addr::LOCALHOST, origin.addr().port())), origin.addr()];
  for scheme in ["socks4", "socks4a"] {
    proxy_accepts.store(0, Ordering::SeqCst);
    let (ctx, http) = crate::common::single_worker_http(HttpConfig::new().block_private_ips(false).proxy(ProxyConfig::all(format!("{scheme}://{proxy_addr}"))));
    let body_stream = stream::iter(vec![Ok::<Bytes, HttpError>(Bytes::from_static(b"stream-")), Ok(Bytes::from_static(b"payload"))]);
    let resp = http
      .post(format!("http://dual-stack.example.test:{}/upload", origin.addr().port()))
      .pinned_addrs(dual_stack.clone())
      .body(RequestBody::stream(Box::pin(body_stream), None))
      .send()
      .await
      .unwrap_or_else(|e| panic!("{scheme} dual-stack streaming request failed: {e}"));
    assert_eq!(resp.text().await.unwrap(), "echo:stream-payload");
    assert_eq!(proxy_accepts.load(Ordering::SeqCst), 1, "{scheme} must not waste a proxy connection on IPv6 before IPv4");

    // IPv6-only pinned address list must fail immediately with ConfigError and 0 proxy connections.
    proxy_accepts.store(0, Ordering::SeqCst);
    let v6_only = vec![SocketAddr::from((Ipv6Addr::LOCALHOST, origin.addr().port()))];
    let err = http.get("http://v6-only.example.test/").pinned_addrs(v6_only).send().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
    assert_eq!(proxy_accepts.load(Ordering::SeqCst), 0, "{scheme} must not connect to proxy for IPv6-only target");
    ctx.fiber().dispose().await.unwrap();
  }
  proxy_srv.abort();
}

#[test]
fn http_tls_config_native_roots_accessor_digest_serde_and_builder() {
  use cordis_http::{HttpTlsConfig, from_postcard_bytes, to_postcard_bytes};

  let def = HttpTlsConfig::new();
  assert!(!def.use_native_roots());
  let native = def.clone().with_native_roots(true);
  assert!(native.use_native_roots());
  assert_ne!(def.digest(), native.digest(), "use_native_roots must affect TLS config digest");

  let wire = to_postcard_bytes(&native).unwrap();
  let decoded: HttpTlsConfig = from_postcard_bytes(&wire).unwrap();
  assert_eq!(decoded, native);
  assert_eq!(decoded.digest(), native.digest());

  #[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
  {
    let cfg = cordis_http::build_rustls_client_config(&native, vec![b"h2".to_vec(), b"http/1.1".to_vec()]).expect("build_rustls_client_config with native roots");
    assert_eq!(cfg.alpn_protocols, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
  }
}

#[test]
fn ipv6_special_purpose_ranges_classification_and_policy_boundaries() {
  use cordis_http::{IpClass, classify_ip, classify_ipv6, is_blocked_hostname, is_blocked_hostname_for_policy, is_blocked_ip, is_blocked_ip_for_policy, is_private_ip, is_private_ipv6};
  use std::net::{IpAddr, Ipv6Addr};

  let blocked_cases: &[(&str, IpClass)] = &[
    // fe00::/9 (reserved adjacent to link-local/site-local)
    ("fe00::", IpClass::Reserved),
    ("fe00::1", IpClass::Reserved),
    ("fe7f::1", IpClass::Reserved),
    ("fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff", IpClass::Reserved),
    // 3fff::/20 (RFC 9637 documentation)
    ("3fff::", IpClass::Documentation),
    ("3fff::1", IpClass::Documentation),
    ("3fff:fff::1", IpClass::Documentation),
    ("3fff:0fff:ffff:ffff:ffff:ffff:ffff:ffff", IpClass::Documentation),
    // 5f00::/16 (RFC 9602 SRv6 SIDs)
    ("5f00::", IpClass::Reserved),
    ("5f00::1", IpClass::Reserved),
    ("5f00:ffff:ffff:ffff:ffff:ffff:ffff:ffff", IpClass::Reserved),
    // 2001:2::/48 (RFC 5180 benchmarking)
    ("2001:2::", IpClass::Benchmarking),
    ("2001:2::1", IpClass::Benchmarking),
    ("2001:2:0:ffff:ffff:ffff:ffff:ffff", IpClass::Benchmarking),
    // 2001:10::/28 (RFC 4843 deprecated ORCHID)
    ("2001:10::", IpClass::Reserved),
    ("2001:10::1", IpClass::Reserved),
    ("2001:1f:ffff:ffff:ffff:ffff:ffff:ffff", IpClass::Reserved),
    // 2001:20::/28 (RFC 7343 ORCHIDv2)
    ("2001:20::", IpClass::Reserved),
    ("2001:20::1", IpClass::Reserved),
    ("2001:2f:ffff:ffff:ffff:ffff:ffff:ffff", IpClass::Reserved),
    // 2001:30::/28 (RFC 9374 DRIP Entity Tags)
    ("2001:30::", IpClass::Reserved),
    ("2001:30::1", IpClass::Reserved),
    ("2001:3f:ffff:ffff:ffff:ffff:ffff:ffff", IpClass::Reserved),
  ];

  for &(raw, expected_class) in blocked_cases {
    let v6: Ipv6Addr = raw.parse().unwrap();
    let ip = IpAddr::V6(v6);
    assert_eq!(classify_ipv6(v6), expected_class, "classify_ipv6({raw})");
    assert_eq!(classify_ip(ip), expected_class, "classify_ip({raw})");
    assert!(is_private_ipv6(v6) && is_private_ip(ip), "expected private/non-global for {raw}");
    assert!(is_blocked_ip(ip, false) && is_blocked_ip(ip, true), "expected is_blocked_ip=true for {raw}");
    assert_eq!(
      [is_blocked_ip_for_policy(ip, false, false), is_blocked_ip_for_policy(ip, false, true), is_blocked_ip_for_policy(ip, true, false), is_blocked_ip_for_policy(ip, true, true)],
      [false, true, false, true],
      "policy matrix mismatch for {raw}"
    );
    let bracketed = format!("[{raw}]");
    assert!(is_blocked_hostname(raw) && is_blocked_hostname(&bracketed), "expected blocked hostname for {raw}");
    assert_eq!(
      [
        is_blocked_hostname_for_policy(&bracketed, false, false),
        is_blocked_hostname_for_policy(&bracketed, false, true),
        is_blocked_hostname_for_policy(&bracketed, true, false),
        is_blocked_hostname_for_policy(&bracketed, true, true),
      ],
      [false, true, false, true],
      "hostname policy matrix mismatch for {bracketed}"
    );
  }

  let public_boundaries = [
    // Immediately outside fe00::/9 (below fc00::/7)
    "fbff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", // Immediately outside 3fff::/20
    "3ffe:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "3fff:1000::", "3fff:1000::1", "3fff:ffff::1", // Immediately outside 5f00::/16
    "5eff:ffff:ffff:ffff:ffff:ffff:ffff:ffff", "5f01::", "5f01::1", // Immediately outside 2001:2::/48
    "2001:1:ffff:ffff:ffff:ffff:ffff:ffff", "2001:2:1::", "2001:2:1::1", "2001:3::1", // Immediately outside 2001:10::/28..2001:30::/28
    "2001:f:ffff:ffff:ffff:ffff:ffff:ffff", "2001:40::", "2001:40::1",
  ];

  for raw in public_boundaries {
    let v6: Ipv6Addr = raw.parse().unwrap();
    let ip = IpAddr::V6(v6);
    assert_eq!(classify_ipv6(v6), IpClass::Public, "expected Public for boundary {raw}");
    assert!(!is_private_ipv6(v6) && !is_private_ip(ip), "expected non-private for boundary {raw}");
    assert_eq!(
      [is_blocked_ip_for_policy(ip, false, false), is_blocked_ip_for_policy(ip, false, true), is_blocked_ip_for_policy(ip, true, false), is_blocked_ip_for_policy(ip, true, true)],
      [false; 4],
      "expected unblocked policy matrix for boundary {raw}"
    );
    let bracketed = format!("[{raw}]");
    assert!(!is_blocked_hostname(raw) && !is_blocked_hostname(&bracketed), "expected unblocked hostname for boundary {raw}");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn ipv6_special_purpose_ranges_blocked_in_outbound_requests_dns_and_redirects() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use cordis_http::{DnsCacheConfig, HttpConfig, NtexTransportConfig, SsrfDnsCache};
  use std::collections::HashMap;
  use std::sync::Arc;

  let targets: &[(&str, &str)] = &[
    ("fe00-special.test", "fe00::1"),
    ("fe7f-special.test", "fe7f::1"),
    ("rfc9637-doc.test", "3fff:fff::1"),
    ("rfc9602-srv6.test", "5f00::1"),
    ("rfc5180-bench.test", "2001:2::1"),
    ("rfc4843-orchid.test", "2001:10::1"),
    ("rfc7343-orchidv2.test", "2001:20::1"),
    ("rfc9374-drip.test", "2001:30::1"),
  ];

  let map: Arc<HashMap<String, IpAddr>> = Arc::new(targets.iter().map(|&(h, ip)| (h.to_owned(), ip.parse().unwrap())).collect());
  let dns = SsrfDnsCache::with_config_and_resolver(DnsCacheConfig::default(), move |host, _port| map.get(host).copied().map(|ip| vec![ip]).ok_or_else(|| format!("unmapped test host: {host}")));

  // Redirect server on loopback that redirects /lit/<idx> or /dns/<idx> to the corresponding target URL.
  let redir_srv = crate::common::RouteServer::new()
    .fallback(move |req| {
      let loc = if let Some(idx) = req.path.strip_prefix("/lit/").and_then(|s| s.parse::<usize>().ok()) {
        format!("http://[{}]:80/probe", targets[idx].1)
      } else if let Some(idx) = req.path.strip_prefix("/dns/").and_then(|s| s.parse::<usize>().ok()) {
        format!("http://{}:80/probe", targets[idx].0)
      } else {
        "http://[fe00::1]:80/probe".to_owned()
      };
      crate::common::RouteAction::raw(format!("HTTP/1.1 302 Found\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").into_bytes(), false)
    })
    .spawn()
    .await;

  let (ctx, http) = crate::common::http_with_ntex(HttpConfig::new().block_private_ips(true).allow_loopback(true), NtexTransportConfig::new().workers(1).dns_cache(dns));

  for (idx, &(host, raw_ip)) in targets.iter().enumerate() {
    // 1. Literal IPv6 URL blocked (both allow_loopback=false and allow_loopback=true).
    let literal_url = format!("http://[{raw_ip}]:80/probe");
    crate::common::assert_ssrf_blocked(&http.get(&literal_url).block_private_ips(true).allow_loopback(false).send().await.unwrap_err());
    crate::common::assert_ssrf_blocked(&http.get(&literal_url).block_private_ips(true).allow_loopback(true).send().await.unwrap_err());

    // 2. Hostname resolving via DNS to the special-purpose IPv6 address blocked.
    let dns_url = format!("http://{host}:80/probe");
    crate::common::assert_ssrf_blocked(&http.get(&dns_url).block_private_ips(true).allow_loopback(true).send().await.unwrap_err());

    // 3. HTTP redirect from allowed loopback origin to literal IPv6 or DNS hostname blocked.
    crate::common::assert_ssrf_blocked(&http.get(redir_srv.url_for(&format!("/lit/{idx}"))).send().await.unwrap_err());
    crate::common::assert_ssrf_blocked(&http.get(redir_srv.url_for(&format!("/dns/{idx}"))).send().await.unwrap_err());
  }

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
#[test]
fn tls_cache_concurrent_lock_free_hits_and_cached_native_roots() {
  use cordis_http::{
    HttpTlsConfig, HttpVersionPolicy, build_rustls_client_config, cached_http_rustls_client_config_for_version, validated_tls_cache_builds, validated_tls_cache_hits, validated_tls_cache_len,
  };
  use std::sync::{Arc, Barrier};
  use std::thread;

  let _tls_guard = crate::common::tls_cache_exclusive_guard();

  // 1. 8-thread concurrent hits on shared and distinct configs preserve Arc::ptr_eq and exact hit accounting.
  let shared_cfg = HttpTlsConfig::new().with_session_cache_capacity(9_100);
  let (expected_shared, shared_dig) = cached_http_rustls_client_config_for_version(&shared_cfg, HttpVersionPolicy::Auto).unwrap();
  let distinct_cfgs: Vec<_> = (0..8usize).map(|i| HttpTlsConfig::new().with_session_cache_capacity(9_101 + i)).collect();
  let expected_distinct: Vec<_> = distinct_cfgs.iter().map(|c| cached_http_rustls_client_config_for_version(c, HttpVersionPolicy::Http1Only).unwrap()).collect();

  let builds_before = validated_tls_cache_builds();
  let hits_before = validated_tls_cache_hits();
  let per_thread = 512u64;
  let barrier = Arc::new(Barrier::new(8));
  thread::scope(|s| {
    for tid in 0..8usize {
      let b = Arc::clone(&barrier);
      let sc = shared_cfg.clone();
      let dc = distinct_cfgs[tid].clone();
      let exp_s = Arc::clone(&expected_shared);
      let (exp_d, exp_d_dig) = (Arc::clone(&expected_distinct[tid].0), expected_distinct[tid].1);
      s.spawn(move || {
        b.wait();
        for _ in 0..per_thread {
          let (got_s, got_s_dig) = cached_http_rustls_client_config_for_version(&sc, HttpVersionPolicy::Auto).unwrap();
          assert_eq!(got_s_dig, shared_dig);
          assert!(Arc::ptr_eq(&got_s, &exp_s));

          let (got_d, got_d_dig) = cached_http_rustls_client_config_for_version(&dc, HttpVersionPolicy::Http1Only).unwrap();
          assert_eq!(got_d_dig, exp_d_dig);
          assert!(Arc::ptr_eq(&got_d, &exp_d));
        }
      });
    }
  });
  assert_eq!(validated_tls_cache_builds(), builds_before, "warm concurrent lookups must not trigger rebuilds");
  assert!(validated_tls_cache_hits() >= hits_before + 8 * per_thread * 2, "striped hit counter must record every concurrent hit");
  assert!(validated_tls_cache_len() >= 9);

  // 2. Native OS root certificates are cached across repeated non-default TLS config misses and combinations.
  let native_and_webpki = HttpTlsConfig::new().with_native_roots(true).with_webpki_roots(true).with_session_cache_capacity(9_200);
  let native_and_webpki_2 = HttpTlsConfig::new().with_native_roots(true).with_webpki_roots(true).with_session_cache_capacity(9_201);
  let (c1, d1) = cached_http_rustls_client_config_for_version(&native_and_webpki, HttpVersionPolicy::Auto).unwrap();
  let (c2, d2) = cached_http_rustls_client_config_for_version(&native_and_webpki_2, HttpVersionPolicy::Auto).unwrap();
  assert_ne!(d1, d2);
  assert!(!Arc::ptr_eq(&c1, &c2));
  assert_eq!(c1.alpn_protocols, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);
  assert_eq!(c2.alpn_protocols, vec![b"h2".to_vec(), b"http/1.1".to_vec()]);

  // Native roots combined with custom CA PEM cert succeeds without re-loading OS roots.
  let native_with_custom = HttpTlsConfig::new().with_native_roots(true).with_webpki_roots(false).with_custom_ca_pem(crate::common::tls_pki::TEST_CA_CERT_PEM.as_bytes().to_vec());
  let custom_cfg = build_rustls_client_config(&native_with_custom, vec![b"http/1.1".to_vec()]).unwrap();
  assert_eq!(custom_cfg.alpn_protocols, vec![b"http/1.1".to_vec()]);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn retry_budget_sharded_concurrent_hosts_isolation_and_case_folding() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use cordis_core::Context;
  use cordis_http::{FetchFuture, FetchInit, Http, HttpConfig, HttpResponse, HttpTransport, RetryBudgetConfig, RetryConfig};
  use std::sync::{
    Arc, Barrier,
    atomic::{AtomicUsize, Ordering},
  };
  use std::thread;

  struct StatusByPathTransport {
    calls: Arc<AtomicUsize>,
  }
  impl HttpTransport for StatusByPathTransport {
    fn fetch(&self, url: Url, _init: FetchInit) -> FetchFuture {
      self.calls.fetch_add(1, Ordering::Relaxed);
      let status = if url.path().starts_with("/fail") { 503 } else { 200 };
      Box::pin(async move { Ok(HttpResponse::new(status, if status == 200 { "OK" } else { "Service Unavailable" }, "")) })
    }
  }

  let calls = Arc::new(AtomicUsize::new(0));
  let ctx = Context::new();
  // Reserve = min_retries_per_sec(1) * ttl_ms(1_000) / 1000 = 1 retry token per host, zero deposit ratio.
  let budget = RetryBudgetConfig::new().ttl_ms(1_000).min_retries_per_sec(1).retry_ratio(0.0);
  let retry = RetryConfig::new().max_retries(2).delay(0).max_delay(0).jitter(false).budget(budget);
  let http = Http::register_with_transport(&ctx, HttpConfig::new().retry(retry), Arc::new(StatusByPathTransport { calls: Arc::clone(&calls) })).unwrap();

  // 1. Case-insensitive host folding: uppercase and lowercase hostnames must share the exact same shard and bucket.
  let c0 = calls.load(Ordering::Relaxed);
  let r1 = http.get("https://BUDGET-CASE.example.com/fail").send().await.unwrap();
  assert_eq!(r1.status, 503);
  // 1 initial attempt + 1 allowed retry (budget reserve = 1) = 2 calls.
  assert_eq!(calls.load(Ordering::Relaxed) - c0, 2);

  let c1 = calls.load(Ordering::Relaxed);
  let r2 = http.get("https://budget-case.example.com/fail").send().await.unwrap();
  assert_eq!(r2.status, 503);
  // Same host (lowercase) sees the exhausted budget -> 1 initial attempt + 0 retries = 1 call.
  assert_eq!(calls.load(Ordering::Relaxed) - c1, 1);

  // 2. Host isolation: a distinct host still has its own full reserve budget.
  let c2 = calls.load(Ordering::Relaxed);
  let r3 = http.get("https://other-host.example.com/fail").send().await.unwrap();
  assert_eq!(r3.status, 503);
  assert_eq!(calls.load(Ordering::Relaxed) - c2, 2);

  // 3. 8-thread concurrent access across 24 distinct hosts (exceeding 16 shards).
  let conc_calls = Arc::new(AtomicUsize::new(0));
  let ctx_c = Context::new();
  let http_c = Http::register_with_transport(
    &ctx_c,
    HttpConfig::new().retry(RetryConfig::new().max_retries(1).delay(0).max_delay(0).jitter(false).budget(RetryBudgetConfig::new().ttl_ms(10_000).min_retries_per_sec(1).retry_ratio(0.2))),
    Arc::new(StatusByPathTransport { calls: Arc::clone(&conc_calls) }),
  )
  .unwrap();

  let barrier = Arc::new(Barrier::new(8));
  thread::scope(|s| {
    for tid in 0..8usize {
      let b = Arc::clone(&barrier);
      let client = http_c.clone();
      s.spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        b.wait();
        rt.block_on(async {
          for h in 0..3usize {
            let host_id = tid * 3 + h;
            let ok_url = format!("https://shard-host-{host_id}.example.com/ok");
            let fail_url = format!("https://shard-host-{host_id}.example.com/fail");
            for _ in 0..10 {
              assert_eq!(client.get(&ok_url).send().await.unwrap().status, 200);
            }
            assert_eq!(client.get(&fail_url).send().await.unwrap().status, 503);
          }
        });
      });
    }
  });
  // 24 hosts * (10 ok calls + 2 fail calls with 1 retry each) = 288 calls total.
  assert_eq!(conc_calls.load(Ordering::Relaxed), 24 * 12);

  ctx.fiber().dispose().await.unwrap();
  ctx_c.fiber().dispose().await.unwrap();
}

#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
#[test]
fn tls_cache_concurrent_eviction_refreshes_tl_cache_and_snap_epoch() {
  use cordis_http::{DEFAULT_VALIDATED_TLS_CACHE_CAPACITY, HttpTlsConfig, HttpVersionPolicy, cached_http_rustls_client_config_for_version, validated_tls_cache_builds, validated_tls_cache_len};
  use std::sync::{Arc, Barrier};
  use std::thread;

  let _guard = crate::common::tls_cache_exclusive_guard();
  let cap = DEFAULT_VALIDATED_TLS_CACHE_CAPACITY;
  assert_eq!(cap, 64);

  const THREADS: usize = 8;
  const PER_THREAD: usize = 12; // 8 * 12 = 96 > 64 distinct configs

  let probe_cfg = HttpTlsConfig::new().with_session_cache_capacity(299_999);
  let (probe_arc, probe_dig) = cached_http_rustls_client_config_for_version(&probe_cfg, HttpVersionPolicy::Auto).unwrap();
  let builds_before = validated_tls_cache_builds();

  let barrier = Arc::new(Barrier::new(THREADS));
  thread::scope(|s| {
    for tid in 0..THREADS {
      let b = Arc::clone(&barrier);
      let probe = probe_cfg.clone();
      let probe_orig = Arc::clone(&probe_arc);
      s.spawn(move || {
        // Phase 1: populate this thread's TL_CACHE with the pre-churn snapshot & SNAP_EPOCH.
        let (warm, warm_dig) = cached_http_rustls_client_config_for_version(&probe, HttpVersionPolicy::Auto).unwrap();
        assert_eq!(warm_dig, probe_dig);
        assert!(Arc::ptr_eq(&warm, &probe_orig));
        b.wait();

        // Phase 2: concurrently churn 96 (> 64) distinct TLS configs to force LRU eviction & SNAP_EPOCH bumps.
        for k in 0..PER_THREAD {
          let cfg = HttpTlsConfig::new().with_session_cache_capacity(300_000 + tid * PER_THREAD + k);
          let (built, dig) = cached_http_rustls_client_config_for_version(&cfg, HttpVersionPolicy::Auto).unwrap();
          assert_eq!(dig, cfg.digest());
          assert_eq!(built.alpn_protocols.len(), 2);
          assert!(validated_tls_cache_len() <= cap);
        }
        b.wait();

        // Phase 3: verify TL_CACHE observed the bumped SNAP_EPOCH and does not return the stale evicted probe.
        let (after, after_dig) = cached_http_rustls_client_config_for_version(&probe, HttpVersionPolicy::Auto).unwrap();
        assert_eq!(after_dig, probe_dig);
        assert!(!Arc::ptr_eq(&after, &probe_orig), "TL_CACHE must refresh on SNAP_EPOCH and not serve evicted config");
      });
    }
  });

  assert_eq!(validated_tls_cache_len(), cap);
  assert!(validated_tls_cache_builds() >= builds_before + (THREADS * PER_THREAD) as u64);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn retry_budget_shard_overflow_eviction_and_port_isolation() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use cordis_core::Context;
  use cordis_http::{FetchFuture, FetchInit, Http, HttpConfig, HttpResponse, HttpTransport, RetryBudgetConfig, RetryConfig};
  use std::sync::{
    Arc, Barrier,
    atomic::{AtomicUsize, Ordering},
  };
  use std::thread;

  struct Fail503Transport {
    calls: Arc<AtomicUsize>,
  }
  impl HttpTransport for Fail503Transport {
    fn fetch(&self, _url: Url, _init: FetchInit) -> FetchFuture {
      self.calls.fetch_add(1, Ordering::Relaxed);
      Box::pin(async { Ok(HttpResponse::new(503, "Service Unavailable", "")) })
    }
  }

  let calls = Arc::new(AtomicUsize::new(0));
  let ctx = Context::new();
  // Reserve = min_retries_per_sec(1) * ttl_ms(60_000) / 1000 = 60 retry tokens per (host, port), zero deposit ratio.
  // Fresh (or evicted) bucket -> 1 initial + 60 retries = 61 calls; cached exhausted bucket -> 1 call.
  let budget = RetryBudgetConfig::new().ttl_ms(60_000).min_retries_per_sec(1).retry_ratio(0.0);
  let retry = RetryConfig::new().max_retries(61).delay(0).max_delay(0).jitter(false).budget(budget);
  let http = Http::register_with_transport(&ctx, HttpConfig::new().retry(retry), Arc::new(Fail503Transport { calls: Arc::clone(&calls) })).unwrap();

  async fn probe(client: &Http, calls: &AtomicUsize, url: &str) -> usize {
    let before = calls.load(Ordering::Relaxed);
    let resp = client.get(url).send().await.unwrap();
    assert_eq!(resp.status, 503);
    calls.load(Ordering::Relaxed) - before
  }

  // 1. (host, port) isolation: different ports on the same host maintain independent retry budgets,
  //    while explicit :443 and implicit https:// share the same (host, Some(443)) bucket.
  assert_eq!(probe(&http, &calls, "https://port-iso.example.com:8443/fail").await, 61);
  assert_eq!(probe(&http, &calls, "https://port-iso.example.com:8443/fail").await, 1);
  assert_eq!(probe(&http, &calls, "https://port-iso.example.com:8444/fail").await, 61);
  assert_eq!(probe(&http, &calls, "https://port-iso.example.com:8444/fail").await, 1);
  assert_eq!(probe(&http, &calls, "https://port-iso.example.com:443/fail").await, 61);
  assert_eq!(probe(&http, &calls, "https://port-iso.example.com/fail").await, 1);
  assert_eq!(probe(&http, &calls, "http://port-iso.example.com/fail").await, 61);

  // 2. Concurrent shard overflow: 8 threads x 40 distinct hosts = 320 hosts > 16 shards x 16/shard (256 total),
  //    forcing per-shard (> 16) LRU eviction by the pigeonhole principle.
  const THREADS: usize = 8;
  const PER_THREAD: usize = 40;
  const TOTAL_HOSTS: usize = THREADS * PER_THREAD;
  let barrier = Arc::new(Barrier::new(THREADS));
  thread::scope(|s| {
    for tid in 0..THREADS {
      let b = Arc::clone(&barrier);
      let client = http.clone();
      s.spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        b.wait();
        rt.block_on(async {
          for i in 0..PER_THREAD {
            let id = tid * PER_THREAD + i;
            let resp = client.get(format!("https://overflow-{id}.example.com/fail")).send().await.unwrap();
            assert_eq!(resp.status, 503);
          }
        });
      });
    }
  });

  // A freshly exhausted MRU host remains cached in its shard (1 call on immediate re-probe).
  assert_eq!(probe(&http, &calls, "https://overflow-mru.example.com/fail").await, 61);
  assert_eq!(probe(&http, &calls, "https://overflow-mru.example.com/fail").await, 1);

  // Re-probing all 320 hosts must observe at least 320 - 256 = 64 shard evictions (fresh 61-call budgets).
  let mut evicted = 0usize;
  for id in 0..TOTAL_HOSTS {
    let delta = probe(&http, &calls, &format!("https://overflow-{id}.example.com/fail")).await;
    assert!(delta == 1 || delta == 61, "unexpected call count {delta} for overflow-{id}");
    if delta == 61 {
      evicted += 1;
    }
  }
  assert!(evicted >= TOTAL_HOSTS - 256, "expected at least {} per-shard evictions, got {evicted}", TOTAL_HOSTS - 256);

  ctx.fiber().dispose().await.unwrap();
}

#[test]
fn debug_redacts_credentials_in_config_redirect_hop_headers_and_patches() {
  use cordis_http::{HeaderPatch, HeaderPatchOp, HttpConfig, HttpHeaders, RedirectHop, ResolvedProxy, sanitize_url};
  use url::Url;
  use zeroize::Zeroize;

  // 1. HttpConfig::fmt sanitizes base_url (userinfo + sensitive query params)
  let cfg = HttpConfig::new().base_url("https://alice:top-secret-pw@api.example.com:8443/v1?api_key=sk_live_999&token=tok_abc&page=2#sec");
  let cfg_dbg = format!("{cfg:?}");
  for secret in ["alice", "top-secret-pw", "sk_live_999", "tok_abc"] {
    assert!(!cfg_dbg.contains(secret), "HttpConfig Debug leaked {secret:?}: {cfg_dbg}");
  }
  assert!(cfg_dbg.contains("https://api.example.com:8443/v1?api_key=[REDACTED]&token=[REDACTED]&page=2#sec"), "unexpected HttpConfig Debug: {cfg_dbg}");
  assert_eq!(sanitize_url("https://api.example.com/v1?API_KEY=sec123&safe=ok"), "https://api.example.com/v1?API_KEY=[REDACTED]&safe=ok");

  // 2. HttpHeaders manual Debug redacts sensitive headers while preserving non-sensitive ones
  let mut headers = HttpHeaders::new();
  headers.set("Authorization", "Bearer hdr-bearer-secret");
  headers.set("Proxy-Authorization", "Basic cHJveHktc2VjcmV0");
  headers.set("Cookie", "sid=cookie-secret-val");
  headers.set("Set-Cookie", "sid=set-cookie-secret; HttpOnly");
  headers.set("X-Api-Key", "x-api-key-secret");
  headers.set("X-Auth-Token", "x-auth-token-secret");
  headers.set("Content-Type", "application/json");
  headers.set("X-Request-Id", "req-42");
  let hdr_dbg = format!("{headers:?}");
  for secret in ["hdr-bearer-secret", "cHJveHktc2VjcmV0", "cookie-secret-val", "set-cookie-secret", "x-api-key-secret", "x-auth-token-secret"] {
    assert!(!hdr_dbg.contains(secret), "HttpHeaders Debug leaked {secret:?}: {hdr_dbg}");
  }
  assert!(hdr_dbg.contains("[REDACTED]"), "HttpHeaders Debug missing [REDACTED]: {hdr_dbg}");
  assert!(hdr_dbg.contains("application/json") && hdr_dbg.contains("req-42"), "HttpHeaders Debug dropped non-sensitive values: {hdr_dbg}");

  // 3. RedirectHop manual Debug sanitizes from/to/previous URLs and redacts headers
  let hop = RedirectHop {
    status: 302,
    hop: 1,
    from: Url::parse("https://u1:p1@a.example.com/start?password=hop-from-secret&safe=1").unwrap(),
    to: Url::parse("https://u2:p2@b.example.com/next?access_token=hop-to-secret&page=3").unwrap(),
    previous: vec![Url::parse("https://u0:p0@init.example.com/?client_secret=hop-prev-secret&ok=yes").unwrap()],
    headers: headers.clone(),
  };
  let hop_dbg = format!("{hop:?}");
  for secret in ["u1", "p1", "hop-from-secret", "u2", "p2", "hop-to-secret", "u0", "p0", "hop-prev-secret", "hdr-bearer-secret", "cookie-secret-val", "x-api-key-secret"] {
    assert!(!hop_dbg.contains(secret), "RedirectHop Debug leaked {secret:?}: {hop_dbg}");
  }
  assert!(hop_dbg.contains("safe=1") && hop_dbg.contains("page=3") && hop_dbg.contains("ok=yes") && hop_dbg.contains("application/json"), "RedirectHop Debug dropped non-sensitive fields: {hop_dbg}");

  // 4. HeaderPatchOp manual Debug redacts Set/Append values and preserves Omit
  let op_set = HeaderPatchOp::Set("Bearer standalone-op-secret".into());
  let op_app = HeaderPatchOp::Append("sid=standalone-append-secret".into());
  let op_omit = HeaderPatchOp::Omit;
  let (set_dbg, app_dbg, omit_dbg) = (format!("{op_set:?}"), format!("{op_app:?}"), format!("{op_omit:?}"));
  assert!(!set_dbg.contains("standalone-op-secret") && set_dbg.contains("[REDACTED]"), "HeaderPatchOp::Set leaked: {set_dbg}");
  assert!(!app_dbg.contains("standalone-append-secret") && app_dbg.contains("[REDACTED]"), "HeaderPatchOp::Append leaked: {app_dbg}");
  assert_eq!(omit_dbg, "Omit");

  // 5. HeaderPatch manual Debug redacts sensitive header values and preserves non-sensitive ones
  let patch = HeaderPatch::new()
    .set("Authorization", "Bearer patch-auth-secret")
    .append("Cookie", "sid=patch-cookie-secret")
    .set("Proxy-Authorization", "Basic cGF0Y2gtcHJveHk=")
    .set("Set-Cookie", "sid=patch-set-cookie")
    .set("X-Api-Key", "patch-api-key-secret")
    .set("Accept", "text/plain")
    .append("X-Multi", "multi-ok")
    .omit("X-Removed");
  let patch_dbg = format!("{patch:?}");
  for secret in ["patch-auth-secret", "patch-cookie-secret", "cGF0Y2gtcHJveHk=", "patch-set-cookie", "patch-api-key-secret"] {
    assert!(!patch_dbg.contains(secret), "HeaderPatch Debug leaked {secret:?}: {patch_dbg}");
  }
  assert!(patch_dbg.contains("[REDACTED]") && patch_dbg.contains("text/plain") && patch_dbg.contains("multi-ok") && patch_dbg.contains("Omit"), "HeaderPatch Debug unexpected output: {patch_dbg}");

  // 6. ResolvedProxy wraps authorization in Zeroizing<String> and redacts HTTP & SOCKS credentials in Debug
  let mut http_proxy = ResolvedProxy::from_url("http://proxyuser:proxypass@proxy.example:8080").unwrap();
  assert!(http_proxy.authorization().is_some_and(|a| a.starts_with("Basic ")));
  let http_proxy_dbg = format!("{http_proxy:?}");
  assert!(!http_proxy_dbg.contains("proxyuser") && !http_proxy_dbg.contains("proxypass") && !http_proxy_dbg.contains("Basic ") && http_proxy_dbg.contains("[REDACTED]"));
  http_proxy.zeroize();
  assert!(http_proxy.authorization().is_none() && http_proxy.auth_digest().is_none());

  let mut socks_proxy = ResolvedProxy::from_url("socks5h://socksuser:sockspass@proxy.example:1080").unwrap();
  assert!(socks_proxy.authorization().is_none() && socks_proxy.auth_digest().is_some());
  let socks_proxy_dbg = format!("{socks_proxy:?}");
  assert!(!socks_proxy_dbg.contains("socksuser") && !socks_proxy_dbg.contains("sockspass") && socks_proxy_dbg.contains("[REDACTED]"));
  socks_proxy.zeroize();
  assert!(socks_proxy.auth_digest().is_none());
}

#[cfg(all(not(target_arch = "wasm32"), feature = "tls"))]
#[test]
fn tls_native_root_load_error_propagates_across_all_root_combinations() {
  use cordis_http::{HttpErrorCode, HttpTlsConfig, build_rustls_client_config};

  if std::env::var_os("CORDIS_TEST_NATIVE_ROOTS_CHILD").is_some() {
    let custom_pem = crate::common::tls_pki::TEST_CA_CERT_PEM.as_bytes().to_vec();
    let cases = [
      ("native-only", HttpTlsConfig::new().with_webpki_roots(false).with_native_roots(true)),
      ("native+webpki", HttpTlsConfig::new().with_webpki_roots(true).with_native_roots(true)),
      ("native+custom-ca", HttpTlsConfig::new().with_webpki_roots(false).with_native_roots(true).with_custom_ca_pem(custom_pem.clone())),
      ("native+webpki+custom-ca", HttpTlsConfig::new().with_webpki_roots(true).with_native_roots(true).with_custom_ca_pem(custom_pem)),
    ];
    for (label, cfg) in cases {
      let err = build_rustls_client_config(&cfg, vec![b"http/1.1".to_vec()]).expect_err(&format!("{label} must fail when native roots cannot be loaded"));
      assert_eq!(err.code(), Some(HttpErrorCode::ConfigError), "{label} wrong error code: {err}");
      assert!(err.message().contains("failed to load native root certificates"), "{label} unexpected error message: {}", err.message());
    }
    // Webpki-only must still succeed even when native root store is broken.
    let webpki_only = HttpTlsConfig::new().with_webpki_roots(true).with_native_roots(false);
    build_rustls_client_config(&webpki_only, vec![b"http/1.1".to_vec()]).expect("webpki-only must not fail when native roots are unavailable");
    return;
  }

  let exe = std::env::current_exe().expect("current_exe");
  let output = std::process::Command::new(exe)
    .arg("--exact")
    .arg("insights_regression::tls_native_root_load_error_propagates_across_all_root_combinations")
    .arg("--nocapture")
    .env("CORDIS_TEST_NATIVE_ROOTS_CHILD", "1")
    .env("SSL_CERT_FILE", "/nonexistent/cordis-missing-native-ca.pem")
    .env("SSL_CERT_DIR", "/nonexistent/cordis-missing-native-ca-dir")
    .output()
    .expect("spawn child test process");
  assert!(
    output.status.success(),
    "native roots child test failed (status {:?})\nstdout:\n{}\nstderr:\n{}",
    output.status,
    String::from_utf8_lossy(&output.stdout),
    String::from_utf8_lossy(&output.stderr)
  );
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn sensitive_query_redirect_preserves_unredacted_url_and_redacts_response_and_errors() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use cordis_http::{HttpConfig, HttpErrorCode, RedirectAction, RedirectMode};
  use std::sync::{
    Arc, Mutex,
    atomic::{AtomicUsize, Ordering},
  };

  let seen_paths = Arc::new(Mutex::new(Vec::<String>::new()));
  let seen_c = Arc::clone(&seen_paths);
  let frag_hits = Arc::new(AtomicUsize::new(0));
  let frag_c = Arc::clone(&frag_hits);
  let empty_hits = Arc::new(AtomicUsize::new(0));
  let empty_c = Arc::clone(&empty_hits);
  let multi2_hits = Arc::new(AtomicUsize::new(0));
  let multi2_c = Arc::clone(&multi2_hits);

  let srv = crate::common::spawn_http_server(move |r| {
    let seen = Arc::clone(&seen_c);
    let frag_hits = Arc::clone(&frag_c);
    let empty_hits = Arc::clone(&empty_c);
    let multi2_hits = Arc::clone(&multi2_c);
    async move {
      seen.lock().unwrap().push(r.path.clone());
      let route = r.path.split('?').next().unwrap_or(r.path.as_str());
      match route {
        "/frag" if frag_hits.fetch_add(1, Ordering::SeqCst) == 0 => (302, vec![("Location".into(), "#section".into())], Vec::new()),
        "/empty" if empty_hits.fetch_add(1, Ordering::SeqCst) == 0 => (302, vec![("Location".into(), String::new())], Vec::new()),
        "/multi-1" => (302, vec![("Location".into(), "/multi-2?api_key=hop2-secret&step=2".into())], Vec::new()),
        "/multi-2" if multi2_hits.fetch_add(1, Ordering::SeqCst) == 0 => (307, vec![("Location".into(), "#done".into())], Vec::new()),
        "/stop" => (302, vec![("Location".into(), "#stopped".into())], Vec::new()),
        "/err" => (302, vec![("Location".into(), "/next?api_key=loc-secret".into())], Vec::new()),
        _ => crate::common::ok_text(r.path.into_bytes()),
      }
    }
  })
  .await;

  let (_ctx, http) = crate::common::http_client(HttpConfig::new().base_url(srv.url()));

  // 1. Fragment-only Location preserves unredacted sensitive query on the wire; HttpResponse.url is redacted.
  let r_frag = http.get("/frag?token=frag-secret&keep=1").send().await.unwrap();
  assert_eq!(r_frag.status, 200);
  assert!(r_frag.url.contains("token=[REDACTED]") && r_frag.url.contains("keep=1") && !r_frag.url.contains("frag-secret"), "expected redacted resp.url, got: {}", r_frag.url);
  assert_eq!(r_frag.text().await.unwrap(), "/frag?token=frag-secret&keep=1");

  // 2. Empty Location preserves unredacted sensitive query on the wire; HttpResponse.url is redacted.
  let r_empty = http.get("/empty?api_key=empty-secret&mode=2").send().await.unwrap();
  assert_eq!(r_empty.status, 200);
  assert!(r_empty.url.contains("api_key=[REDACTED]") && r_empty.url.contains("mode=2") && !r_empty.url.contains("empty-secret"), "expected redacted resp.url, got: {}", r_empty.url);
  assert_eq!(r_empty.text().await.unwrap(), "/empty?api_key=empty-secret&mode=2");

  // 3. Multi-hop redirects + on_redirect hook see unredacted URLs across hops; final HttpResponse.url is redacted.
  let hook_log = Arc::new(Mutex::new(Vec::<(usize, String, String, Vec<String>)>::new()));
  let hook_c = Arc::clone(&hook_log);
  let r_multi = http
    .get("/multi-1?token=hop1-secret&step=1")
    .on_redirect(Arc::new(move |hop| {
      let log = Arc::clone(&hook_c);
      Box::pin(async move {
        log.lock().unwrap().push((hop.hop, hop.from.to_string(), hop.to.to_string(), hop.previous.iter().map(Url::to_string).collect()));
        Ok(RedirectAction::follow())
      })
    }))
    .send()
    .await
    .unwrap();
  assert_eq!(r_multi.status, 200);
  assert!(
    r_multi.url.contains("api_key=[REDACTED]") && r_multi.url.contains("step=2") && !r_multi.url.contains("hop2-secret") && !r_multi.url.contains("hop1-secret"),
    "expected redacted multi-hop resp.url, got: {}",
    r_multi.url
  );
  assert_eq!(r_multi.text().await.unwrap(), "/multi-2?api_key=hop2-secret&step=2");
  {
    let log = hook_log.lock().unwrap();
    assert_eq!(log.len(), 2);
    assert_eq!(log[0].0, 1);
    assert!(log[0].1.ends_with("/multi-1?token=hop1-secret&step=1"), "hop 1 from: {}", log[0].1);
    assert!(log[0].2.ends_with("/multi-2?api_key=hop2-secret&step=2"), "hop 1 to: {}", log[0].2);
    assert_eq!(log[0].3.len(), 1);
    assert!(log[0].3[0].ends_with("/multi-1?token=hop1-secret&step=1"));
    assert_eq!(log[1].0, 2);
    assert!(log[1].1.ends_with("/multi-2?api_key=hop2-secret&step=2"), "hop 2 from: {}", log[1].1);
    assert!(log[1].2.ends_with("/multi-2?api_key=hop2-secret&step=2#done"), "hop 2 to: {}", log[1].2);
    assert_eq!(log[1].3.len(), 2);
    assert!(log[1].3[0].ends_with("/multi-1?token=hop1-secret&step=1"));
    assert!(log[1].3[1].ends_with("/multi-2?api_key=hop2-secret&step=2"));
  }

  // 4. on_redirect stop() sees unredacted URLs while returning redacted HttpResponse.url.
  let stop_seen = Arc::new(Mutex::new(None::<(String, String)>));
  let stop_c = Arc::clone(&stop_seen);
  let r_stop = http
    .get("/stop?secret=stop-secret&keep=ok")
    .on_redirect(Arc::new(move |hop| {
      let seen = Arc::clone(&stop_c);
      Box::pin(async move {
        *seen.lock().unwrap() = Some((hop.from.to_string(), hop.to.to_string()));
        Ok(RedirectAction::stop())
      })
    }))
    .send()
    .await
    .unwrap();
  assert_eq!(r_stop.status, 302);
  assert!(r_stop.url.contains("secret=[REDACTED]") && r_stop.url.contains("keep=ok") && !r_stop.url.contains("stop-secret"), "expected redacted stopped resp.url, got: {}", r_stop.url);
  let (stop_from, stop_to) = stop_seen.lock().unwrap().clone().expect("on_redirect stop must run");
  assert!(stop_from.ends_with("/stop?secret=stop-secret&keep=ok") && stop_to.ends_with("/stop?secret=stop-secret&keep=ok#stopped"));

  // 5. Redirect errors (RedirectMode::Error and max_redirects(0)) redact sensitive query params in url() and message().
  let err_mode = http.get("/err?password=err-secret&keep=1").redirect(RedirectMode::Error).send().await.unwrap_err();
  assert_eq!(err_mode.code(), Some(HttpErrorCode::RedirectError));
  assert!(err_mode.url().is_some_and(|u| u.contains("password=[REDACTED]") && u.contains("keep=1") && !u.contains("err-secret")), "err.url leaked: {:?}", err_mode.url());
  assert!(
    err_mode.message().contains("password=[REDACTED]") && err_mode.message().contains("api_key=[REDACTED]") && !err_mode.message().contains("err-secret") && !err_mode.message().contains("loc-secret"),
    "err.message leaked: {}",
    err_mode.message()
  );

  let err_max = http.get("/err?password=max-secret&keep=2").max_redirects(0).send().await.unwrap_err();
  assert_eq!(err_max.code(), Some(HttpErrorCode::RedirectError));
  assert!(err_max.url().is_some_and(|u| u.contains("password=[REDACTED]") && u.contains("keep=2") && !u.contains("max-secret")), "err_max.url leaked: {:?}", err_max.url());
  assert!(err_max.message().contains("password=[REDACTED]") && !err_max.message().contains("max-secret"), "err_max.message leaked: {}", err_max.message());

  // Confirm no request on the wire ever received [REDACTED].
  let paths = seen_paths.lock().unwrap();
  assert!(paths.iter().all(|p| !p.contains("REDACTED")), "server observed redacted query on wire: {paths:?}");
}

#[test]
fn wave1_ipv6_supernets_match_ipv4_mapped_in_ip_range_host_pattern_set_and_no_proxy() {
  use cordis_http::{HostPatternSet, IpRange, ProxyConfig};
  use std::net::IpAddr;

  let mapped_a: IpAddr = "::ffff:10.0.0.1".parse().unwrap();
  let mapped_b: IpAddr = "::ffff:192.168.1.255".parse().unwrap();
  let plain_v4: IpAddr = "10.0.0.1".parse().unwrap();
  let native_v6: IpAddr = "2001:db8::1".parse().unwrap();

  for cidr in ["::/0", "::/64", "::/80", "::ffff:192.168.1.255/80"] {
    let range = IpRange::parse(cidr).unwrap();
    assert!(range.contains(mapped_a), "{cidr} must match {mapped_a}");
    assert!(range.contains(mapped_b), "{cidr} must match {mapped_b}");
    assert!(!range.contains(plain_v4), "{cidr} must not match plain IPv4 {plain_v4}");

    let set = HostPatternSet::from_ip_ranges([range]);
    assert!(set.matches_cidr_ip(mapped_a), "HostPatternSet({cidr}) must match_cidr_ip {mapped_a}");
    assert!(set.matches_ip_addr(mapped_a), "HostPatternSet({cidr}) must match_ip_addr {mapped_a}");
    assert!(set.matches_host("[::ffff:10.0.0.1]"), "HostPatternSet({cidr}) must match_host [::ffff:10.0.0.1]");
    assert!(set.matches_url(&Url::parse("http://[::ffff:10.0.0.1]/").unwrap()), "HostPatternSet({cidr}) must match_url");
    assert!(!set.matches_cidr_ip(plain_v4), "HostPatternSet({cidr}) must not match plain IPv4");

    let proxy = ProxyConfig::http("http://proxy.example.test:8080").with_no_proxy(cidr);
    assert!(proxy.resolve_for(&Url::parse("http://[::ffff:10.0.0.1]/").unwrap()).unwrap().is_none(), "no_proxy={cidr} must bypass mapped IPv6");
    assert!(proxy.resolve_for(&Url::parse("http://10.0.0.1/").unwrap()).unwrap().is_some(), "no_proxy={cidr} must still proxy plain IPv4");
  }

  let any_v6 = IpRange::parse("::/0").unwrap();
  assert!(any_v6.contains(native_v6));
}

#[tokio::test]
async fn wave1_trailer_wire_filter_pooled_body_head_and_single_read_chunked_limits() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use std::sync::Arc;

  use crate::common::single_worker_http;
  use cordis_http::HttpConfig;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;
  use tokio::sync::Notify;

  async fn read_req(sock: &mut tokio::net::TcpStream, acc: &mut Vec<u8>) -> String {
    let mut tmp = [0u8; 4096];
    let head_end = loop {
      if let Some(pos) = acc.windows(4).position(|w| w == b"\r\n\r\n") {
        break pos + 4;
      }
      let n = sock.read(&mut tmp).await.unwrap();
      assert!(n > 0, "unexpected EOF reading request head");
      acc.extend_from_slice(&tmp[..n]);
    };
    let head = std::str::from_utf8(&acc[..head_end]).unwrap().to_owned();
    let cl: usize = head.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case("content-length")).and_then(|(_, v)| v.trim().parse().ok())).unwrap_or(0);
    while acc.len() < head_end + cl {
      let n = sock.read(&mut tmp).await.unwrap();
      assert!(n > 0, "unexpected EOF reading request body");
      acc.extend_from_slice(&tmp[..n]);
    }
    acc.drain(..head_end + cl);
    head
  }

  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let done = Arc::new(Notify::new());
  let done_srv = Arc::clone(&done);
  let srv = tokio::spawn(async move {
    let (mut sock, _) = listener.accept().await.unwrap();
    let mut acc = Vec::with_capacity(8192);
    // 1. POST with body starting with "HEAD " -> normal 200 keep-alive
    let h1 = read_req(&mut sock, &mut acc).await;
    assert!(h1.starts_with("POST /first "), "unexpected h1: {h1}");
    sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok").await.unwrap();

    // 2. HEAD request -> 200 with Content-Length: 999 and NO body on wire
    let h2 = read_req(&mut sock, &mut acc).await;
    assert!(h2.starts_with("HEAD /check "), "unexpected h2: {h2}");
    sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 999\r\nConnection: keep-alive\r\n\r\n").await.unwrap();

    // 3. GET chunked response with trailers in a single TCP write
    let h3 = read_req(&mut sock, &mut acc).await;
    assert!(h3.starts_with("GET /trailers "), "unexpected h3: {h3}");
    sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n5\r\nhello\r\n0\r\nX-After: synced\r\n\r\n").await.unwrap();

    // 4. GET chunked response with > MAX_TRAILER_HEADERS (256) trailer headers (capped cleanly)
    let h4 = read_req(&mut sock, &mut acc).await;
    assert!(h4.starts_with("GET /many-trailers "), "unexpected h4: {h4}");
    let mut big = Vec::from(&b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n2\r\nhi\r\n0\r\n"[..]);
    for i in 0..270 {
      big.extend_from_slice(format!("X-T{i}: 1\r\n").as_bytes());
    }
    big.extend_from_slice(b"\r\n");
    sock.write_all(&big).await.unwrap();
    done_srv.notified().await;
  });

  let (_ctx, http) = single_worker_http(HttpConfig::new().base_url(format!("http://{addr}")).keep_alive(true));
  let r1 = http.post("/first").body(b"HEAD /not-a-request HTTP/1.1\r\n\r\n".to_vec()).send().await.unwrap();
  assert_eq!((r1.status, r1.text().await.unwrap().as_str()), (200, "ok"));

  let r2 = http.head("/check").send().await.unwrap();
  assert_eq!(r2.status, 200);
  assert_eq!(r2.bytes().await.unwrap().len(), 0);

  let r3 = http.get("/trailers").send().await.unwrap();
  assert_eq!(r3.status, 200);
  let tr3_fut = r3.take_trailers_receiver().expect("expected trailers receiver on pooled connection after HEAD");
  assert_eq!(r3.text().await.unwrap(), "hello");
  let tr3 = tr3_fut.await.unwrap().expect("expected trailers on pooled connection after HEAD");
  assert_eq!(tr3.get("x-after"), Some("synced"));

  let r4 = http.get("/many-trailers").send().await.unwrap();
  assert_eq!(r4.status, 200);
  let tr4_fut = r4.take_trailers_receiver().expect("expected trailers receiver for capped trailers");
  assert_eq!(r4.text().await.unwrap(), "hi");
  let tr4 = tr4_fut.await.unwrap().expect("expected capped trailers");
  assert_eq!(tr4.len(), 256, "trailer header count must be capped at 256, got {}", tr4.len());
  assert_eq!(tr4.get("x-t0"), Some("1"));

  done.notify_one();
  srv.await.unwrap();
}

#[tokio::test]
async fn wave1_streaming_request_reuses_warm_pooled_connection_without_extra_tcp_connect() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};

  use crate::common::single_worker_http;
  use bytes::Bytes;
  use cordis_http::{HttpConfig, RequestBody};
  use futures_util::stream;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;

  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let unused_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let unused_addr = unused_listener.local_addr().unwrap();

  let accepts = Arc::new(AtomicUsize::new(0));
  let accepts_c = Arc::clone(&accepts);
  let srv = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = listener.accept().await else { break };
      accepts_c.fetch_add(1, Ordering::AcqRel);
      tokio::spawn(async move {
        let mut buf = Vec::with_capacity(4096);
        let mut tmp = [0u8; 4096];
        loop {
          let header_end = loop {
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
              break pos + 4;
            }
            let Ok(n) = sock.read(&mut tmp).await else { return };
            if n == 0 {
              return;
            }
            buf.extend_from_slice(&tmp[..n]);
          };
          let is_chunked = std::str::from_utf8(&buf[..header_end]).is_ok_and(|h| h.to_ascii_lowercase().contains("transfer-encoding: chunked"));
          buf.drain(..header_end);
          if is_chunked {
            let body_end = loop {
              if let Some(pos) = buf.windows(5).position(|w| w == b"0\r\n\r\n") {
                break pos + 5;
              }
              let Ok(n) = sock.read(&mut tmp).await else { return };
              if n == 0 {
                return;
              }
              buf.extend_from_slice(&tmp[..n]);
            };
            buf.drain(..body_end);
          }
          if sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok").await.is_err() {
            return;
          }
        }
      });
    }
  });

  let (_ctx, http) = single_worker_http(HttpConfig::new().keep_alive(true));
  let url = format!("http://{addr}/stream");
  // 1. Warm up pool with two pinned addresses (triggers warm_addr path)
  let r0 = http.get(&url).pinned_addrs(vec![addr, unused_addr]).send().await.unwrap();
  assert_eq!((r0.status, r0.text().await.unwrap().as_str()), (200, "ok"));
  assert_eq!(accepts.load(Ordering::Acquire), 1);

  // 2. Subsequent streaming POST requests must reuse the warm pooled connection without opening extra TCP sockets
  for _ in 0..2 {
    let body = RequestBody::stream(Box::pin(stream::iter(vec![Ok(Bytes::from_static(b"chunk-a")), Ok(Bytes::from_static(b"chunk-b"))])), Some("application/octet-stream".into()));
    let r = http.post(&url).pinned_addrs(vec![addr, unused_addr]).body(body).send().await.unwrap();
    assert_eq!((r.status, r.text().await.unwrap().as_str()), (200, "ok"));
  }
  assert_eq!(accepts.load(Ordering::Acquire), 1, "streaming requests must reuse warm pooled connection without opening unused TCP sockets");
  srv.abort();
}

#[tokio::test]
async fn wave1_per_read_idle_timeout_resets_on_chunks_and_fails_on_stall() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use std::sync::Arc;
  use std::time::Duration;

  use crate::common::single_worker_http;
  use cordis_http::{HttpConfig, HttpErrorCode};
  use futures_util::StreamExt;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;
  use tokio::sync::Notify;

  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let addr = listener.local_addr().unwrap();
  let next_chunk = Arc::new(Notify::new());
  let next_chunk_s = Arc::clone(&next_chunk);
  let release_stall = Arc::new(Notify::new());
  let release_stall_s = Arc::clone(&release_stall);

  let srv = tokio::spawn(async move {
    // Connection 1: drip 3 chunks gated by client receipt
    let (mut s1, _) = listener.accept().await.unwrap();
    let mut b = [0u8; 1024];
    let _ = s1.read(&mut b).await.unwrap();
    s1.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nc1\r\n").await.unwrap();
    next_chunk_s.notified().await;
    s1.write_all(b"2\r\nc2\r\n").await.unwrap();
    next_chunk_s.notified().await;
    s1.write_all(b"2\r\nc3\r\n0\r\n\r\n").await.unwrap();

    // Connection 2: send first chunk then stall until notified
    let (mut s2, _) = listener.accept().await.unwrap();
    let _ = s2.read(&mut b).await.unwrap();
    s2.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nhi\r\n").await.unwrap();
    release_stall_s.notified().await;
  });

  let (_ctx, http) = single_worker_http(HttpConfig::new().base_url(format!("http://{addr}")).keep_alive(false));

  // Steady chunks with read_timeout succeed
  let resp = http.get("/drip").read_timeout_duration(Duration::from_millis(2_000)).send().await.unwrap();
  let mut strm = resp.stream();
  let mut got = Vec::new();
  while let Some(chunk) = strm.next().await {
    got.extend_from_slice(&chunk.unwrap());
    next_chunk.notify_one();
  }
  assert_eq!(got, b"c1c2c3");

  // Idle stall exceeding read_timeout fails with Timeout
  let stalled = http.get("/stall").read_timeout(60).send().await.unwrap();
  let err = stalled.bytes().await.unwrap_err();
  assert_eq!(err.code(), Some(HttpErrorCode::Timeout), "expected Timeout on per-read idle stall, got: {err:?}");
  release_stall.notify_one();
  srv.await.unwrap();
}

#[tokio::test]
async fn wave1_worker_dns_cache_enforces_ssrf_with_custom_resolver() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use std::net::{IpAddr, Ipv4Addr};
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};

  use crate::common::single_worker_http;
  use cordis_http::{DnsResolveFuture, DnsResolver, HttpConfig, HttpErrorCode};

  struct StaticResolver {
    calls: Arc<AtomicUsize>,
    ip: IpAddr,
  }
  impl DnsResolver for StaticResolver {
    fn resolve(&self, _host: &str, port: u16) -> DnsResolveFuture {
      self.calls.fetch_add(1, Ordering::AcqRel);
      let ip = self.ip;
      Box::pin(async move { Ok(vec![SocketAddr::new(ip, port)]) })
    }
  }

  let calls = Arc::new(AtomicUsize::new(0));
  let resolver: Arc<dyn DnsResolver> = Arc::new(StaticResolver { calls: Arc::clone(&calls), ip: IpAddr::V6(Ipv4Addr::new(10, 0, 0, 1).to_ipv6_mapped()) });
  let (_ctx, http) = single_worker_http(HttpConfig::new().block_private_ips(true).dns_resolver(resolver));

  for _ in 0..2 {
    let err = http.get("http://ssrf-worker-dns.example.test/").send().await.unwrap_err();
    assert_eq!(err.code(), Some(HttpErrorCode::PolicyDenied), "custom resolver returning ::ffff:10.0.0.1 must be blocked by SSRF policy");
  }
  assert!(calls.load(Ordering::Acquire) >= 1);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn native_worker_local_permits_and_full_queue_backpressure() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};

  use crate::common::{http_ok_response, http_with_ntex, timed};
  use cordis_http::{HttpConfig, NtexTransportConfig};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;
  use tokio::sync::{Notify, mpsc};

  let active = Arc::new(AtomicUsize::new(0));
  let peak = Arc::new(AtomicUsize::new(0));
  let (entered_tx, mut entered_rx) = mpsc::unbounded_channel::<()>();
  let release = Arc::new(Notify::new());

  let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let port = listener.local_addr().unwrap().port();
  let (active_s, peak_s, release_s) = (Arc::clone(&active), Arc::clone(&peak), Arc::clone(&release));
  let srv = tokio::spawn(async move {
    for _ in 0..5 {
      let Ok((mut tcp, _)) = listener.accept().await else { break };
      let (active, peak, tx, rel) = (Arc::clone(&active_s), Arc::clone(&peak_s), entered_tx.clone(), Arc::clone(&release_s));
      tokio::spawn(async move {
        let mut buf = [0u8; 1024];
        let _ = tcp.read(&mut buf).await;
        let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
        peak.fetch_max(cur, Ordering::SeqCst);
        let _ = tx.send(());
        rel.notified().await;
        active.fetch_sub(1, Ordering::SeqCst);
        let _ = tcp.write_all(&http_ok_response(b"ok", false)).await;
      });
    }
  });

  // max_in_flight_per_worker=2, worker_queue_capacity=1: 5 concurrent requests exercise
  // local permit saturation + TrySendError::Full lazy Sender cloning.
  let (ctx, http) = http_with_ntex(HttpConfig::new().keep_alive(false), NtexTransportConfig::new().workers(1).worker_queue_capacity(1).max_in_flight_per_worker(2));
  let url = format!("http://127.0.0.1:{port}/permits");

  let mut handles = Vec::with_capacity(5);
  for _ in 0..5 {
    let h = http.clone();
    let u = url.clone();
    handles.push(tokio::spawn(async move { h.get(&u).send().await.unwrap().text().await.unwrap() }));
  }

  // First 2 requests saturate max_in_flight_per_worker = 2.
  for _ in 0..2 {
    timed(entered_rx.recv(), "initial 2 in-flight").await.unwrap();
  }
  assert_eq!(peak.load(Ordering::SeqCst), 2, "local permit counter must cap in-flight at 2");

  // Release requests wave by wave so all queued and backpressured requests drain cleanly.
  let mut remaining = 3usize;
  while remaining > 0 {
    release.notify_waiters();
    timed(entered_rx.recv(), "next queued request").await.unwrap();
    remaining -= 1;
    assert!(peak.load(Ordering::SeqCst) <= 2, "peak in-flight exceeded 2: {}", peak.load(Ordering::SeqCst));
  }
  release.notify_waiters();

  for h in handles {
    assert_eq!(timed(h, "request completion").await.unwrap(), "ok");
  }
  assert!(peak.load(Ordering::SeqCst) <= 2, "peak in-flight must stay <= 2, got {}", peak.load(Ordering::SeqCst));
  ctx.fiber().dispose().await.unwrap();
  srv.abort();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn native_worker_graceful_shutdown_while_idle_and_saturated() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use std::sync::Arc;

  use crate::common::{direct_fetch_init, http_ok_response, timed};
  use cordis_http::{HttpErrorCode, HttpTransport, NtexHttpTransport, NtexTransportConfig};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;
  use tokio::sync::{Notify, oneshot};

  // Part 1: Graceful shutdown while workers are idle.
  let ok_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let ok_port = ok_listener.local_addr().unwrap().port();
  let ok_srv = tokio::spawn(async move {
    if let Ok((mut tcp, _)) = ok_listener.accept().await {
      let mut buf = [0u8; 1024];
      let _ = tcp.read(&mut buf).await;
      let _ = tcp.write_all(&http_ok_response(b"idle-ok", false)).await;
    }
  });
  let idle_transport = NtexHttpTransport::with_config(NtexTransportConfig::new().workers(2)).unwrap();
  let ok_url = Url::parse(&format!("http://127.0.0.1:{ok_port}/idle")).unwrap();
  let resp = timed(idle_transport.fetch(ok_url.clone(), direct_fetch_init(None, false, false, Some(false))), "idle warmup").await.unwrap();
  assert_eq!(resp.text().await.unwrap(), "idle-ok");
  assert_eq!(idle_transport.thread_count(), 2);
  timed(idle_transport.close_async(), "close_async while idle").await;
  assert!(idle_transport.is_closed());
  let post_err = idle_transport.fetch(ok_url, direct_fetch_init(None, false, false, Some(false))).await.unwrap_err();
  assert_eq!(post_err.code(), Some(HttpErrorCode::NetworkError));
  ok_srv.abort();

  // Part 2: Graceful shutdown while worker is saturated at max_in_flight_per_worker = 1.
  let stall_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
  let stall_port = stall_listener.local_addr().unwrap().port();
  let (entered_tx, entered_rx) = oneshot::channel::<()>();
  let release = Arc::new(Notify::new());
  let release_s = Arc::clone(&release);
  let stall_srv = tokio::spawn(async move {
    if let Ok((mut tcp, _)) = stall_listener.accept().await {
      let mut buf = [0u8; 1024];
      let _ = tcp.read(&mut buf).await;
      let _ = entered_tx.send(());
      release_s.notified().await;
      let _ = tcp.write_all(&http_ok_response(b"late", false)).await;
    }
  });
  let sat_transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).max_in_flight_per_worker(1)).unwrap());
  let stall_url = Url::parse(&format!("http://127.0.0.1:{stall_port}/sat")).unwrap();
  let t_cl = Arc::clone(&sat_transport);
  let in_flight = tokio::spawn(async move { t_cl.fetch(stall_url, direct_fetch_init(None, false, false, Some(false))).await });
  timed(entered_rx, "saturated request reached server").await.unwrap();

  // Worker is now waiting on LocalPermits::acquire(); pinned shutdown waiter must wake it immediately.
  timed(sat_transport.close_async(), "close_async while saturated").await;
  assert!(sat_transport.is_closed());
  let sat_err = timed(in_flight, "stalled request resolves on shutdown").await.unwrap().unwrap_err();
  assert_eq!(sat_err.code(), Some(HttpErrorCode::NetworkError));
  release.notify_waiters();
  stall_srv.abort();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn native_fast_hash_keepalive_reuse_and_custom_dns_isolation() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use std::sync::Arc;

  use crate::common::{http_with_ntex, spawn_keep_alive_server, timed};
  use cordis_http::{DnsResolveFuture, DnsResolver, HttpConfig, NtexTransportConfig};

  struct FixedPortResolver(u16);
  impl DnsResolver for FixedPortResolver {
    fn resolve(&self, _host: &str, _port: u16) -> DnsResolveFuture {
      let port = self.0;
      Box::pin(async move { Ok(vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)]) })
    }
  }

  let srv_a = spawn_keep_alive_server("alpha").await;
  let srv_b = spawn_keep_alive_server("beta").await;

  let (ctx, http) = http_with_ntex(HttpConfig::new().keep_alive(true), NtexTransportConfig::new().workers(2));

  // 1. Default DNS keep-alive reuse (borrowed ActiveDns::Default + precomputed ClientPoolKeyRef hash)
  let direct_url = srv_a.url_for("/ka");
  for _ in 0..4 {
    assert_eq!(timed(http.get(&direct_url).send(), "direct ka").await.unwrap().text().await.unwrap(), "alpha");
  }
  assert_eq!(srv_a.accepted_conns(), 1, "default-DNS keep-alive requests must reuse a single connection");

  // 2. Two distinct custom DNS resolvers for the same logical hostname stay isolated and each reuses keep-alive
  let res_a: Arc<dyn DnsResolver> = Arc::new(FixedPortResolver(srv_a.server.port()));
  let res_b: Arc<dyn DnsResolver> = Arc::new(FixedPortResolver(srv_b.server.port()));
  let iso_url = "http://isolated.fast-hash.test:8080/check";
  for _ in 0..4 {
    let body_a = timed(http.get(iso_url).dns_resolver(Arc::clone(&res_a)).send(), "custom res_a").await.unwrap().text().await.unwrap();
    let body_b = timed(http.get(iso_url).dns_resolver(Arc::clone(&res_b)).send(), "custom res_b").await.unwrap().text().await.unwrap();
    assert_eq!(body_a, "alpha");
    assert_eq!(body_b, "beta");
  }
  assert_eq!(srv_a.accepted_conns(), 2, "res_a must open 1 dedicated pooled connection and reuse it across 4 requests");
  assert_eq!(srv_b.accepted_conns(), 1, "res_b must open 1 isolated pooled connection and reuse it across 4 requests");

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn multipart_stream_enforces_declared_part_lengths() {
  use bytes::Bytes;
  use cordis_http::{Form, HttpError, Part, RequestBody};
  use futures_util::{StreamExt, stream};

  async fn drain_multipart(body: RequestBody) -> (Vec<u8>, Option<HttpError>, bool) {
    let mut emitted = Vec::new();
    let mut first_err = None;
    let mut ended_after_err = true;
    match body {
      RequestBody::Stream { stream, .. } => {
        let mut s = stream.lock().unwrap().take().unwrap();
        while let Some(item) = s.next().await {
          match item {
            Ok(chunk) => emitted.extend_from_slice(&chunk),
            Err(err) => {
              first_err = Some(err);
              ended_after_err = s.next().await.is_none();
              break;
            }
          }
        }
      }
      other => panic!("expected streaming RequestBody, got {other:?}"),
    }
    (emitted, first_err, ended_after_err)
  }

  // 1. Under-emitting stream fails with ProtocolError on early EOF
  let under_part = Part::stream_with_length(stream::iter([Ok(Bytes::from_static(b"abcd"))]), 10);
  let under_body = Form::with_boundary("b-under").unwrap().part("f", under_part).into_body();
  assert!(under_body.content_length().is_some());
  let (emitted, err, ended) = drain_multipart(under_body).await;
  assert!(emitted.ends_with(b"abcd"));
  let err = err.expect("under-emitting stream must fail");
  assert!(err.is_protocol(), "expected ProtocolError, got {err:?}");
  assert!(!err.is_retryable());
  assert!(ended, "stream must transition to Done after ProtocolError");

  // 2. Over-emitting stream fails with ProtocolError before emitting extra bytes
  let over_part = Part::stream_with_length(stream::iter([Ok(Bytes::from_static(b"abc")), Ok(Bytes::from_static(b"defg"))]), 5);
  let over_body = Form::with_boundary("b-over").unwrap().part("f", over_part).into_body();
  let (emitted, err, ended) = drain_multipart(over_body).await;
  assert!(emitted.ends_with(b"abc"), "oversized chunk must not be emitted");
  let err = err.expect("over-emitting stream must fail");
  assert!(err.is_protocol(), "expected ProtocolError, got {err:?}");
  assert!(ended);

  // 3. Trailing non-empty chunk after remaining reaches 0 fails before emitting extra bytes
  let trailing_part = Part::stream_with_length(stream::iter([Ok(Bytes::from_static(b"hello")), Ok(Bytes::from_static(b"!"))]), 5);
  let trailing_body = Form::with_boundary("b-trail").unwrap().part("f", trailing_part).into_body();
  let (emitted, err, ended) = drain_multipart(trailing_body).await;
  assert!(emitted.ends_with(b"hello"));
  assert!(err.expect("trailing chunk must fail").is_protocol());
  assert!(ended);

  // 4. Exact-length stream with interleaved empty chunks succeeds
  let exact_chunks = [Ok(Bytes::new()), Ok(Bytes::from_static(b"abc")), Ok(Bytes::new()), Ok(Bytes::from_static(b"def")), Ok(Bytes::new())];
  let exact_body = Form::with_boundary("b-exact").unwrap().part("f", Part::stream_with_length(stream::iter(exact_chunks), 6)).into_body();
  let declared_len = exact_body.content_length().expect("exact stream has Content-Length");
  let (emitted, err, _) = drain_multipart(exact_body).await;
  assert!(err.is_none(), "exact-length stream with empty chunks must succeed: {err:?}");
  assert_eq!(emitted.len() as u64, declared_len);
  assert_eq!(emitted, b"--b-exact\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nabcdef\r\n--b-exact--\r\n");

  // 5. Zero-byte declared stream: empty succeeds, non-empty chunk fails before emitting bytes
  let zero_ok_body = Form::with_boundary("b-z0").unwrap().part("f", Part::stream_with_length(stream::iter([Ok(Bytes::new())]), 0)).into_body();
  let zero_ok_len = zero_ok_body.content_length().unwrap();
  let (emitted, err, _) = drain_multipart(zero_ok_body).await;
  assert!(err.is_none());
  assert_eq!(emitted.len() as u64, zero_ok_len);

  let zero_bad_body = Form::with_boundary("b-z1").unwrap().part("f", Part::stream_with_length(stream::iter([Ok(Bytes::from_static(b"x"))]), 0)).into_body();
  let (emitted, err, ended) = drain_multipart(zero_bad_body).await;
  assert!(!emitted.ends_with(b"x"));
  assert!(err.expect("non-empty chunk on zero-length part must fail").is_protocol());
  assert!(ended);

  // 6. Unsized stream succeeds with arbitrary bytes
  let unsized_body = Form::with_boundary("b-unsized").unwrap().part("f", Part::stream(stream::iter([Ok(Bytes::from_static(b"one")), Ok(Bytes::from_static(b"two"))]))).into_body();
  assert_eq!(unsized_body.content_length(), None);
  let (emitted, err, _) = drain_multipart(unsized_body).await;
  assert!(err.is_none());
  assert_eq!(emitted, b"--b-unsized\r\nContent-Disposition: form-data; name=\"f\"\r\n\r\nonetwo\r\n--b-unsized--\r\n");

  // 7. File truncated, grown, and zero-byte file grown after Part::file
  let tmp = crate::common::TempDir::new("multipart-bounds");

  let trunc_path = tmp.path().join("trunc.bin");
  std::fs::write(&trunc_path, b"0123456789abcdef").unwrap();
  let trunc_part = Part::file(&trunc_path).await.unwrap();
  std::fs::OpenOptions::new().write(true).open(&trunc_path).unwrap().set_len(4).unwrap();
  let (_, err, ended) = drain_multipart(Form::with_boundary("b-trunc").unwrap().part("f", trunc_part).into_body()).await;
  assert!(err.expect("truncated file must fail").is_protocol());
  assert!(ended);

  let grow_path = tmp.path().join("grow.bin");
  std::fs::write(&grow_path, b"1234").unwrap();
  let grow_part = Part::file(&grow_path).await.unwrap();
  std::fs::write(&grow_path, b"123456789012").unwrap();
  let (_, err, ended) = drain_multipart(Form::with_boundary("b-grow").unwrap().part("f", grow_part).into_body()).await;
  assert!(err.expect("grown file must fail").is_protocol());
  assert!(ended);

  let empty_path = tmp.path().join("empty.bin");
  std::fs::write(&empty_path, b"").unwrap();
  let empty_ok_part = Part::file(&empty_path).await.unwrap();
  let (_, err, _) = drain_multipart(Form::with_boundary("b-e0").unwrap().part("f", empty_ok_part).into_body()).await;
  assert!(err.is_none(), "unchanged empty file must succeed");

  let empty_grow_part = Part::file(&empty_path).await.unwrap();
  std::fs::write(&empty_path, b"late").unwrap();
  let (emitted, err, ended) = drain_multipart(Form::with_boundary("b-e1").unwrap().part("f", empty_grow_part).into_body()).await;
  assert!(!emitted.ends_with(b"late"));
  assert!(err.expect("grown empty file must fail").is_protocol());
  assert!(ended);
}

#[tokio::test]
async fn retry_budget_fast_hash_case_insensitivity_port_isolation_and_lru_eviction() {
  use cordis_core::Context;
  use cordis_http::{FetchFuture, FetchInit, Http, HttpConfig, HttpResponse, HttpTransport, RetryBudgetConfig, RetryConfig};
  use std::sync::{Arc, atomic::AtomicUsize, atomic::Ordering};
  use url::Url;

  struct Counting503Transport(Arc<AtomicUsize>);
  impl HttpTransport for Counting503Transport {
    fn fetch(&self, _url: Url, _init: FetchInit) -> FetchFuture {
      self.0.fetch_add(1, Ordering::SeqCst);
      Box::pin(async { Ok(HttpResponse::new(503, "Service Unavailable", "busy")) })
    }
  }

  let calls = Arc::new(AtomicUsize::new(0));
  let ctx = Context::new();
  // ttl_ms=1000, min_retries_per_sec=1, retry_ratio=0.0 => exactly 1 retry token per (host, port)
  let budget = RetryBudgetConfig::new().ttl_ms(1_000).min_retries_per_sec(1).retry_ratio(0.0);
  let http = Http::register_with_transport(
    &ctx,
    HttpConfig::new().retry(RetryConfig::new().max_retries(1).delay(0).max_delay(0).jitter(false).budget(budget)),
    Arc::new(Counting503Transport(Arc::clone(&calls))),
  )
  .unwrap();

  // 1. Mixed-case host shares the same retry budget bucket
  calls.store(0, Ordering::SeqCst);
  let r1 = http.get("http://CaseHost.Example.TEST:8080/a").send().await.unwrap();
  assert_eq!(r1.status, 503);
  assert_eq!(calls.load(Ordering::SeqCst), 2, "first request consumes the 1 retry token");

  calls.store(0, Ordering::SeqCst);
  let r2 = http.get("http://casehost.example.test:8080/b").send().await.unwrap();
  assert_eq!(r2.status, 503);
  assert_eq!(calls.load(Ordering::SeqCst), 1, "lowercase host with same port must share exhausted budget");

  // 2. Same host with a different port gets its own retry budget bucket
  calls.store(0, Ordering::SeqCst);
  let r3 = http.get("http://CASEHOST.EXAMPLE.TEST:8081/c").send().await.unwrap();
  assert_eq!(r3.status, 503);
  assert_eq!(calls.load(Ordering::SeqCst), 2, "distinct port must have an independent budget");

  // 3. LRU eviction across shards: evict a target host by flooding >256 distinct hosts
  calls.store(0, Ordering::SeqCst);
  let _ = http.get("http://evict-target.example.test:8080/").send().await.unwrap();
  assert_eq!(calls.load(Ordering::SeqCst), 2);
  calls.store(0, Ordering::SeqCst);
  let _ = http.get("http://evict-target.example.test:8080/").send().await.unwrap();
  assert_eq!(calls.load(Ordering::SeqCst), 1, "target host budget is exhausted before eviction");

  for i in 0..1024usize {
    let url = format!("http://evict-fill-{i}.example.test:8080/");
    let _ = http.get(&url).send().await.unwrap();
  }

  calls.store(0, Ordering::SeqCst);
  let _ = http.get("http://EVICT-TARGET.example.test:8080/").send().await.unwrap();
  assert_eq!(calls.load(Ordering::SeqCst), 2, "evicted host must receive a fresh retry budget");

  ctx.fiber().dispose().await.unwrap();
}

#[test]
fn host_pattern_set_large_fastmap_promotion_exact_suffix_ip_and_acl() {
  use cordis_http::{HostPatternSet, ProxyConfig};
  use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
  use url::Url;

  // Build >8 exact domains, >8 suffix domains, and >8 IPs to force PortTable::Large promotion on all 3 tables
  let mut allow_patterns: Vec<String> = Vec::new();
  for i in 0..12 {
    allow_patterns.push(format!("exact-{i:02}.prod.internal"));
    allow_patterns.push(format!("*.suffix-{i:02}.cluster.local"));
    allow_patterns.push(format!("10.30.0.{}", i + 1));
  }
  allow_patterns.push("2001:db8::1".into());
  let allow = HostPatternSet::from_acl_patterns(&allow_patterns);

  // Equal HostPatternSet built in reverse order must compare equal despite different FastBuildHasher seeds
  let mut reversed = allow_patterns.clone();
  reversed.reverse();
  let allow_rev = HostPatternSet::from_acl_patterns(&reversed);
  assert_eq!(allow, allow_rev);

  // Verify exact, suffix, and IP matches in PortTable::Large
  for i in 0..12 {
    assert!(allow.matches_host(&format!("exact-{i:02}.prod.internal")));
    assert!(allow.matches_host(&format!("EXACT-{i:02}.PROD.INTERNAL")));
    assert!(allow.matches_host(&format!("app.suffix-{i:02}.cluster.local")));
    assert!(!allow.matches_host(&format!("suffix-{i:02}.cluster.local")));
    assert!(allow.matches_ip_addr(IpAddr::V4(Ipv4Addr::new(10, 30, 0, (i + 1) as u8))));
  }
  assert!(allow.matches_ip_addr(IpAddr::V6("2001:db8::1".parse::<Ipv6Addr>().unwrap())));
  assert!(allow.matches_ip_addr(IpAddr::V6("::ffff:10.30.0.12".parse::<Ipv6Addr>().unwrap())));
  assert!(!allow.matches_host("exact-99.prod.internal"));
  assert!(!allow.matches_host("app.suffix-99.cluster.local"));
  assert!(!allow.matches_ip_addr(IpAddr::V4(Ipv4Addr::new(10, 30, 0, 99))));

  // Server ACL allows_host with both allow and deny promoted to PortTable::Large
  let deny_patterns: Vec<String> = (0..10).map(|i| format!("blocked-{i:02}.suffix-05.cluster.local")).chain(["exact-03.prod.internal".to_owned()]).collect();
  let deny = HostPatternSet::from_acl_patterns(&deny_patterns);
  assert!(HostPatternSet::allows_host(&allow, Some(&deny), "exact-04.prod.internal"));
  assert!(!HostPatternSet::allows_host(&allow, Some(&deny), "exact-03.prod.internal"));
  assert!(HostPatternSet::allows_host(&allow, Some(&deny), "ok.suffix-05.cluster.local"));
  assert!(!HostPatternSet::allows_host(&allow, Some(&deny), "blocked-09.suffix-05.cluster.local"));

  // ProxyConfig no_proxy promotion beyond 8 entries with port-scoped rules
  let mut no_proxy_entries: Vec<String> = Vec::new();
  for i in 0..10 {
    no_proxy_entries.push(format!("svc-{i:02}.corp.local:8443"));
    no_proxy_entries.push(format!("192.168.50.{}:9000", i + 1));
  }
  let proxy_cfg = ProxyConfig::http("http://proxy.corp.local:3128").with_https_proxy("http://proxy.corp.local:3128").with_no_proxy(no_proxy_entries.join(","));
  assert!(proxy_cfg.resolve_for(&Url::parse("https://svc-09.corp.local:8443/v1").unwrap()).unwrap().is_none());
  assert!(proxy_cfg.resolve_for(&Url::parse("https://sub.svc-09.corp.local:8443/v1").unwrap()).unwrap().is_none());
  assert!(proxy_cfg.resolve_for(&Url::parse("https://svc-09.corp.local:9443/v1").unwrap()).unwrap().is_some());
  assert!(proxy_cfg.resolve_for(&Url::parse("http://192.168.50.10:9000/v1").unwrap()).unwrap().is_none());
  assert!(proxy_cfg.resolve_for(&Url::parse("http://192.168.50.10:9001/v1").unwrap()).unwrap().is_some());
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn multipart_part_file_zero_copy_streaming_and_edge_cases() {
  use cordis_http::{Form, Part, RequestBody};
  use futures_util::StreamExt;

  async fn collect_chunks(body: RequestBody) -> Vec<ntex::util::Bytes> {
    let mut stream = match body {
      RequestBody::Stream { stream, .. } => stream.lock().unwrap().take().unwrap(),
      other => panic!("expected streaming RequestBody, got {other:?}"),
    };
    let mut chunks = Vec::new();
    while let Some(item) = stream.next().await {
      chunks.push(item.unwrap());
    }
    chunks
  }

  let tmp = crate::common::TempDir::new("part-file-zero-copy");

  // 1. Empty file (0 bytes)
  let empty_path = tmp.path().join("empty.txt");
  std::fs::write(&empty_path, b"").unwrap();
  let empty_body = Form::with_boundary("b-empty").unwrap().part("f", Part::file(&empty_path).await.unwrap()).into_body();
  let empty_cl = empty_body.content_length().expect("empty regular file must have exact Content-Length");
  let empty_chunks = collect_chunks(empty_body).await;
  let empty_wire: Vec<u8> = empty_chunks.iter().flat_map(|c| c.iter().copied()).collect();
  assert_eq!(empty_wire.len() as u64, empty_cl);
  assert_eq!(empty_chunks.len(), 2, "empty file should emit only header and closing boundary chunks");
  assert_eq!(empty_wire, b"--b-empty\r\nContent-Disposition: form-data; name=\"f\"; filename=\"empty.txt\"\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n\r\n--b-empty--\r\n");

  // 2. Small file (< 64 KiB)
  let small_path = tmp.path().join("small.bin");
  let small_data: Vec<u8> = (0..1337).map(|i| (i % 251) as u8).collect();
  std::fs::write(&small_path, &small_data).unwrap();
  let small_body = Form::with_boundary("b-small").unwrap().part("f", Part::file(&small_path).await.unwrap()).into_body();
  let small_cl = small_body.content_length().expect("small regular file must have exact Content-Length");
  let small_chunks = collect_chunks(small_body).await;
  let small_wire: Vec<u8> = small_chunks.iter().flat_map(|c| c.iter().copied()).collect();
  assert_eq!(small_wire.len() as u64, small_cl);
  let mut expected_small = b"--b-small\r\nContent-Disposition: form-data; name=\"f\"; filename=\"small.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n".to_vec();
  expected_small.extend_from_slice(&small_data);
  expected_small.extend_from_slice(b"\r\n--b-small--\r\n");
  assert_eq!(small_wire, expected_small);

  // 3. Multi-chunk file (> 64 KiB, non-aligned tail)
  let large_path = tmp.path().join("large.bin");
  let large_data: Vec<u8> = (0..(200 * 1024 + 37)).map(|i| ((i * 31) % 251) as u8).collect();
  std::fs::write(&large_path, &large_data).unwrap();
  let large_body = Form::with_boundary("b-large").unwrap().part("f", Part::file(&large_path).await.unwrap()).into_body();
  let large_cl = large_body.content_length().expect("multi-chunk regular file must have exact Content-Length");
  let large_chunks = collect_chunks(large_body).await;
  let large_wire: Vec<u8> = large_chunks.iter().flat_map(|c| c.iter().copied()).collect();
  assert_eq!(large_wire.len() as u64, large_cl);
  // Header + at least 4 file chunks (200 KiB + 37 B across 64 KiB chunks) + closing boundary
  assert!(large_chunks.len() >= 6, "expected multiple file chunks, got {} total chunks", large_chunks.len());
  let mut expected_large = b"--b-large\r\nContent-Disposition: form-data; name=\"f\"; filename=\"large.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n".to_vec();
  expected_large.extend_from_slice(&large_data);
  expected_large.extend_from_slice(b"\r\n--b-large--\r\n");
  assert_eq!(large_wire, expected_large);

  // 4. Partial reads from a non-regular file (Unix FIFO / named pipe)
  #[cfg(unix)]
  {
    let fifo_path = tmp.path().join("stream.fifo");
    let status = std::process::Command::new("mkfifo").arg(&fifo_path).status().expect("mkfifo should be available on Unix");
    assert!(status.success(), "mkfifo failed");

    let fifo_writer_path = fifo_path.clone();
    let (ack_tx, ack_rx) = std::sync::mpsc::channel::<()>();
    let writer = std::thread::spawn(move || {
      use std::io::Write;
      let mut f = std::fs::OpenOptions::new().write(true).open(&fifo_writer_path).unwrap();
      f.write_all(b"partial-chunk-1|").unwrap();
      f.flush().unwrap();
      ack_rx.recv().unwrap();
      f.write_all(b"partial-chunk-2|").unwrap();
      f.flush().unwrap();
      ack_rx.recv().unwrap();
      f.write_all(b"partial-chunk-3").unwrap();
      f.flush().unwrap();
    });

    let fifo_part = Part::file(&fifo_path).await.unwrap();
    let fifo_body = Form::with_boundary("b-fifo").unwrap().part("pipe", fifo_part).into_body();
    assert_eq!(fifo_body.content_length(), None, "FIFO non-regular file must not set Content-Length");

    let mut stream = match fifo_body {
      RequestBody::Stream { stream, .. } => stream.lock().unwrap().take().unwrap(),
      other => panic!("expected streaming RequestBody, got {other:?}"),
    };
    let mut fifo_chunks = Vec::new();
    let mut chunk_idx = 0usize;
    while let Some(item) = stream.next().await {
      let chunk = item.unwrap();
      fifo_chunks.push(chunk);
      if chunk_idx >= 1 {
        let _ = ack_tx.send(());
      }
      chunk_idx += 1;
    }
    writer.join().unwrap();

    // Header + 3 partial data chunks + closing boundary
    assert!(fifo_chunks.len() >= 5, "expected separate partial reads from FIFO, got {} chunks", fifo_chunks.len());
    let fifo_wire: Vec<u8> = fifo_chunks.iter().flat_map(|c| c.iter().copied()).collect();
    assert_eq!(
      fifo_wire,
      b"--b-fifo\r\nContent-Disposition: form-data; name=\"pipe\"; filename=\"stream.fifo\"\r\nContent-Type: application/octet-stream\r\n\r\npartial-chunk-1|partial-chunk-2|partial-chunk-3\r\n--b-fifo--\r\n"
    );
  }

  // 5. Directory rejection
  #[cfg(unix)]
  {
    let err = Part::file(tmp.path()).await.unwrap_err();
    assert_eq!(err.kind(), std::io::ErrorKind::IsADirectory);
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn part_file_read_error_is_non_retryable_io_error() {
  use cordis_http::{Form, HttpError, HttpErrorCode, Part, RequestBody, RetryConfig, resolve_retry_policy};
  use futures_util::StreamExt;
  use std::error::Error;

  let policy = resolve_retry_policy(&RetryConfig::new().max_retries(3));

  let err = HttpError::io_error("disk read failed");
  assert_eq!(err.code(), Some(HttpErrorCode::IoError));
  assert!(err.is_io());
  assert!(!err.is_network());
  assert!(!err.is_retryable());
  assert!(!policy.should_retry(&Err(err)));

  // On Linux, reading `/proc/self/mem` at offset 0 fails with EIO, exercising the live `Part::file` stream error path.
  #[cfg(target_os = "linux")]
  {
    let part = Part::file("/proc/self/mem").await.expect("opening /proc/self/mem must succeed on Linux");
    let body = Form::with_boundary("b-io-err").unwrap().part("mem", part).into_body();
    let mut stream = match body {
      RequestBody::Stream { stream, .. } => stream.lock().unwrap().take().unwrap(),
      other => panic!("expected streaming RequestBody, got {other:?}"),
    };
    let mut read_err = None;
    while let Some(item) = stream.next().await {
      if let Err(e) = item {
        read_err = Some(e);
        break;
      }
    }
    let io_err = read_err.expect("reading /proc/self/mem must produce an I/O error");
    assert_eq!(io_err.code(), Some(HttpErrorCode::IoError));
    assert!(io_err.is_io());
    assert!(!io_err.is_network());
    assert!(!io_err.is_retryable());
    assert!(io_err.source().is_some(), "Part::file read error must preserve underlying io::Error source");
    assert!(!policy.should_retry(&Err(io_err)));
  }
}

#[cfg(unix)]
#[test]
fn file_url_fifo_rejected_without_blocking_tokio_pool() {
  use crate::common::{TempDir, assert_err_code_msg, http_client};
  use cordis_http::{HttpConfig, HttpErrorCode};
  use std::time::Duration;

  let root = TempDir::new("http-file-fifo");
  let ok_file = root.write_file("ok.txt", "regular-ok");
  let fifo_path = root.path().join("trap.fifo");
  let status = std::process::Command::new("mkfifo").arg(&fifo_path).status().expect("mkfifo should be available on Unix");
  assert!(status.success(), "mkfifo failed with {status}");
  let fifo_link = root.path().join("trap_link.fifo");
  std::os::unix::fs::symlink(&fifo_path, &fifo_link).unwrap();

  let fifo_url = Url::from_file_path(&fifo_path).unwrap();
  let link_url = Url::from_file_path(&fifo_link).unwrap();
  let ok_url = Url::from_file_path(&ok_file).unwrap();

  // Single blocking thread ensures any wedged open() on the FIFO immediately stalls the follow-up regular file read.
  let rt = tokio::runtime::Builder::new_current_thread().max_blocking_threads(1).enable_all().build().unwrap();
  rt.block_on(async {
    let (ctx, http) = http_client(HttpConfig::new().file_root(root.path().to_str().unwrap()));

    let get_fifo = tokio::time::timeout(Duration::from_secs(5), http.get(fifo_url.as_str()).send()).await.expect("GET on FIFO must not hang");
    assert_err_code_msg(&get_fifo.unwrap_err(), HttpErrorCode::PolicyDenied, "regular file");

    let head_fifo = tokio::time::timeout(Duration::from_secs(5), http.head(fifo_url.as_str()).send()).await.expect("HEAD on FIFO must not hang");
    assert_err_code_msg(&head_fifo.unwrap_err(), HttpErrorCode::PolicyDenied, "regular file");

    let get_link = tokio::time::timeout(Duration::from_secs(5), http.get(link_url.as_str()).send()).await.expect("GET on symlink-to-FIFO must not hang");
    assert_err_code_msg(&get_link.unwrap_err(), HttpErrorCode::PolicyDenied, "regular file");

    let ok_resp = tokio::time::timeout(Duration::from_secs(5), http.get(ok_url.as_str()).send()).await.expect("regular file read must not be wedged by prior FIFO attempts").unwrap();
    assert_eq!(ok_resp.status, 200);
    assert_eq!(ok_resp.text().await.unwrap(), "regular-ok");

    ctx.fiber().dispose().await.unwrap();
  });
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn dynamic_http_intercept_set_inject_lifecycle_and_fetch_hook() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use cordis_core::{Component, EffectOutput, EventOptions, Inject};
  use cordis_http::{Http, HttpConfig, HttpErrorCode, HttpFetchEvent};
  use std::sync::{Arc, Mutex};

  let srv = crate::common::spawn_http_sync(|req| {
    let body = format!("ic={}|ov={}|base={}", req.header("x-intercept").unwrap_or(""), req.header("x-ov").unwrap_or(""), req.header("x-base").unwrap_or(""));
    crate::common::ok_text(body.into_bytes())
  })
  .await;

  let (ctx, root_http) = crate::common::http_client(HttpConfig::new().base_url(srv.url()).header("x-base", "root"));
  assert_eq!(ctx.intercept_epoch::<Http>(), (0, 0));
  assert_eq!(crate::common::get_text(&root_http, "/root").await, "ic=|ov=|base=root");

  let fiber = ctx.use_component(Component::new(|_| Ok(EffectOutput::None))).unwrap();
  fiber.await_active().await.unwrap();
  let fiber_ctx = ctx.fiber_context(&fiber).unwrap();
  let http = root_http.for_context(&fiber_ctx);

  // Unchanged fast path
  let ep0 = fiber_ctx.intercept_epoch::<Http>();
  assert_eq!(crate::common::get_text(&http, "/init").await, "ic=|ov=|base=root");
  assert_eq!(fiber_ctx.intercept_epoch::<Http>(), ep0);

  // Add intercept dynamically on existing Http handle
  fiber.set_inject(Inject::empty().require_meta::<Http>(HttpConfig::new().header("x-intercept", "v1"))).unwrap();
  fiber.await_active().await.unwrap();
  let ep1 = fiber_ctx.intercept_epoch::<Http>();
  assert_ne!(ep1, ep0);
  let mut resolved_h = HttpHeaders::new();
  http.resolve_config(None).headers.apply_to(&mut resolved_h);
  assert_eq!(resolved_h.get("x-intercept"), Some("v1"));
  assert_eq!(crate::common::get_text(&http, "/v1-fast").await, "ic=v1|ov=|base=root");
  assert_eq!(http.get("/v1-overlay").header("x-ov", "1").send().await.unwrap().text().await.unwrap(), "ic=v1|ov=1|base=root");
  assert_eq!(fiber_ctx.intercept_epoch::<Http>(), ep1);

  // Update intercept dynamically
  fiber.set_inject(Inject::empty().require_meta::<Http>(HttpConfig::new().header("x-intercept", "v2"))).unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(crate::common::get_text(&http, "/v2").await, "ic=v2|ov=|base=root");

  // Invalid intercept surfaces ConfigError on existing Http handle
  fiber.set_inject(Inject::empty().require_meta::<Http>(HttpConfig::new().base_url("not-a-valid-url"))).unwrap();
  fiber.await_active().await.unwrap();
  crate::common::assert_err_code(&http.get("/bad").send().await.unwrap_err(), HttpErrorCode::ConfigError);
  crate::common::assert_err_code(&http.get("/bad-ov").header("x-ov", "2").send().await.unwrap_err(), HttpErrorCode::ConfigError);

  // Clear intercept and recover
  fiber.set_inject(Inject::empty()).unwrap();
  fiber.await_active().await.unwrap();
  assert_eq!(crate::common::get_text(&http, "/cleared").await, "ic=|ov=|base=root");

  // HttpFetchEvent hook path observes dynamically updated intercept
  fiber.set_inject(Inject::empty().require_meta::<Http>(HttpConfig::new().header("x-intercept", "hook-v3"))).unwrap();
  fiber.await_active().await.unwrap();
  let seen_hook = Arc::new(Mutex::new(Vec::<Option<String>>::new()));
  let seen_hook_c = Arc::clone(&seen_hook);
  let _hook = ctx
    .fiber_context(&fiber)
    .unwrap()
    .on_cascade_async::<HttpFetchEvent, _>(
      move |payload, next| {
        let seen = Arc::clone(&seen_hook_c);
        Box::pin(async move {
          seen.lock().unwrap().push(payload.init().headers.get("x-intercept").map(str::to_owned));
          next().await
        })
      },
      EventOptions::default(),
    )
    .unwrap();
  assert_eq!(crate::common::get_text(&http, "/hook").await, "ic=hook-v3|ov=|base=root");
  assert_eq!(seen_hook.lock().unwrap().as_slice(), &[Some("hook-v3".to_owned())]);

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn dynamic_http_intercept_ancestor_and_cache_store_preservation() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use cordis_core::{Component, EffectOutput, Inject, Service};
  use cordis_http::{CacheConfig, Http, HttpConfig};
  use std::sync::Arc;
  use std::sync::atomic::{AtomicUsize, Ordering};

  let hits = Arc::new(AtomicUsize::new(0));
  let hits_srv = Arc::clone(&hits);
  let srv = crate::common::spawn_http_sync(move |req| {
    let n = hits_srv.fetch_add(1, Ordering::SeqCst) + 1;
    let body = format!("hit={n}|ic={}", req.header("x-intercept").unwrap_or(""));
    (200, vec![("Content-Type".into(), "text/plain".into()), ("Cache-Control".into(), "public, max-age=60".into())], body.into_bytes())
  })
  .await;

  let (ctx, root_http) = crate::common::http_client(HttpConfig::new().base_url(srv.url()).cache(CacheConfig::new()));
  let parent = ctx.use_component(Component::new(|_| Ok(EffectOutput::None))).unwrap();
  parent.await_active().await.unwrap();
  let child_ctx = ctx.fiber_context(&parent).unwrap().extend();
  let http = root_http.for_context(&child_ctx);

  // Prime cache and verify unchanged fast-path hit
  assert_eq!(crate::common::get_text(&http, "/cached").await, "hit=1|ic=");
  assert_eq!(crate::common::get_text(&http, "/cached").await, "hit=1|ic=");
  assert_eq!(hits.load(Ordering::SeqCst), 1);

  // Unrelated fiber inject + dispose bumps adm_struct_epoch without dropping cache_store
  let ep_before = child_ctx.intercept_epoch::<Http>();
  let other = ctx.use_component(Component::new(|_| Ok(EffectOutput::None)).with_inject([Http::NAME])).unwrap();
  other.await_active().await.unwrap();
  let ep_after_add = child_ctx.intercept_epoch::<Http>();
  assert!(ep_after_add.0 > ep_before.0);
  assert_eq!(crate::common::get_text(&http, "/cached").await, "hit=1|ic=");
  assert_eq!(hits.load(Ordering::SeqCst), 1);

  other.dispose().await.unwrap();
  let ep_after_dispose = child_ctx.intercept_epoch::<Http>();
  assert!(ep_after_dispose.0 > ep_after_add.0);
  assert_eq!(crate::common::get_text(&http, "/cached").await, "hit=1|ic=");
  assert_eq!(hits.load(Ordering::SeqCst), 1);

  // Ancestor intercept update takes effect on child_ctx handle while preserving cache_store
  parent.set_inject(Inject::empty().require_meta::<Http>(HttpConfig::new().header("x-intercept", "anc-v1"))).unwrap();
  parent.await_active().await.unwrap();
  assert_eq!(crate::common::get_text(&http, "/cached").await, "hit=1|ic=");
  assert_eq!(crate::common::get_text(&http, "/fresh").await, "hit=2|ic=anc-v1");
  assert_eq!(hits.load(Ordering::SeqCst), 2);

  // Ancestor fiber disposal clears its intercept on the existing handle
  parent.dispose().await.unwrap();
  assert_eq!(crate::common::get_text(&http, "/after-dispose").await, "hit=3|ic=");
  assert_eq!(hits.load(Ordering::SeqCst), 3);

  ctx.fiber().dispose().await.unwrap();
}
