#![forbid(unsafe_code)]

#[path = "../../../tests/common_bench.rs"]
mod common_bench;

use std::hint::black_box;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use common_bench::bench;
use cordis_core::Context;
#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
use cordis_http::CompressionEncoding;
use cordis_http::{
  FetchFuture, FetchInit, HeaderPatch, HostPatternSet, Http, HttpConfig, HttpHeaders, HttpResponse, HttpTransport, ProxyConfig, ResolvedProxy, RetryBudgetConfig, RetryConfig, classify_ipv4,
  classify_ipv6, compute_backoff_delay, decode_percent_lenient, is_blocked_hostname, is_blocked_ip_for_policy, mime_type_for_path, parse_retry_after_at, resolve_retry_policy, resolve_url,
  sanitize_header_value, sanitize_url,
};
use url::Url;

struct InstantTransport;
impl HttpTransport for InstantTransport {
  fn fetch(&self, _url: Url, _init: FetchInit) -> FetchFuture {
    Box::pin(async { Ok(HttpResponse::new(200, "OK", "ok")) })
  }
}

#[test]
#[ignore = "release performance benchmark harness"]
fn perf_bench_all() {
  println!("=== cordis-http Round 3 Performance Benchmarks ===");

  // 1. URL & Endpoint Resolution
  let params = vec![("page".to_owned(), "2".to_owned()), ("limit".to_owned(), "50".to_owned())];
  bench("url_resolve_relative", 50_000, || {
    let u = resolve_url(black_box("/v1/users/42/profile"), black_box(Some("https://api.example.com")), black_box(&params));
    black_box(u).ok();
  });
  bench("url_sanitize_credentials", 200_000, || {
    let s = sanitize_url(black_box("https://alice:s3cr3t@api.example.com:8443/v1/items/list?page=1&sort=asc"));
    black_box(s);
  });
  let paths = ["/assets/bundle/app.v2.woff2", "/static/index.HTML", "/api/data.json", "/img/logo.png", "/bin/archive.tar.gz"];
  bench("url_mime_type_for_path", 500_000, || {
    for p in &paths {
      black_box(mime_type_for_path(black_box(p)));
    }
  });
  bench("url_decode_percent_lenient", 200_000, || {
    let s = decode_percent_lenient(black_box("hello%20world%2Ffoo%3Dbar%26baz%3D1"));
    black_box(s);
  });

  // 2. Header & Config Merging
  let patch_one = HeaderPatch::new().set("authorization", "Bearer tok_1234567890abcdef");
  let patch_many = HeaderPatch::new()
    .set("authorization", "Bearer tok_1234567890abcdef")
    .set("x-request-id", "req-0192837465")
    .set("x-tenant-id", "tenant-prod-01")
    .set("accept", "application/json")
    .set("user-agent", "cordis-http/1.0")
    .omit("x-debug-trace");
  let base_hdrs = HttpHeaders::new().with("accept", "*/*").with("x-base", "1");
  bench("headers_patch_apply_one", 200_000, || {
    let mut h = base_hdrs.clone();
    patch_one.apply_to(black_box(&mut h));
    black_box(h);
  });
  bench("headers_patch_apply_many", 100_000, || {
    let mut h = base_hdrs.clone();
    patch_many.apply_to(black_box(&mut h));
    black_box(h);
  });
  bench("headers_sanitize_dirty", 200_000, || {
    let s = sanitize_header_value(black_box("application/json; charset=utf-8\r\nX-Injected: evil-value-padding-1234567890"));
    black_box(s);
  });
  let cfg_a = HttpConfig::new().base_url("https://api.example.com").timeout(5000).header("user-agent", "cordis/1.0");
  let cfg_b = HttpConfig::new().connect_timeout(1000).header("x-tenant", "acme");
  let cfg_c = HttpConfig::new().headers_timeout(2000).header("x-req", "42");
  bench("config_merge_all_3", 100_000, || {
    let m = HttpConfig::merge_all([black_box(&cfg_a), black_box(&cfg_b), black_box(&cfg_c)]);
    black_box(m);
  });

  // 3. SSRF / Host / IP Filtering
  let v4_mix = [
    Ipv4Addr::new(1, 1, 1, 1),
    Ipv4Addr::new(8, 8, 8, 8),
    Ipv4Addr::new(93, 184, 216, 34),
    Ipv4Addr::new(151, 101, 1, 69),
    Ipv4Addr::new(10, 0, 0, 1),
    Ipv4Addr::new(127, 0, 0, 1),
    Ipv4Addr::new(172, 16, 5, 4),
    Ipv4Addr::new(192, 168, 1, 1),
    Ipv4Addr::new(100, 64, 0, 1),
    Ipv4Addr::new(169, 254, 169, 254),
  ];
  bench("ssrf_classify_ipv4_mix", 500_000, || {
    for &ip in &v4_mix {
      black_box(classify_ipv4(black_box(ip)));
    }
  });
  let v6_mix = [
    "2606:4700:4700::1111".parse::<Ipv6Addr>().unwrap(),
    "2a00:1450:4001:81b::200e".parse::<Ipv6Addr>().unwrap(),
    "2404:6800:4005:80a::200e".parse::<Ipv6Addr>().unwrap(),
    "2001:4860:4860::8888".parse::<Ipv6Addr>().unwrap(),
    "::1".parse::<Ipv6Addr>().unwrap(),
    "fc00::1".parse::<Ipv6Addr>().unwrap(),
    "fe80::1".parse::<Ipv6Addr>().unwrap(),
    "::ffff:10.0.0.1".parse::<Ipv6Addr>().unwrap(),
  ];
  bench("ssrf_classify_ipv6_mix", 500_000, || {
    for &ip in &v6_mix {
      black_box(classify_ipv6(black_box(ip)));
    }
  });
  let ip_mix: Vec<IpAddr> = v4_mix.iter().copied().map(IpAddr::V4).chain(v6_mix.iter().copied().map(IpAddr::V6)).collect();
  bench("ssrf_is_blocked_ip_policy", 300_000, || {
    for &ip in &ip_mix {
      black_box(is_blocked_ip_for_policy(black_box(ip), false, true));
    }
  });
  let host_mix = ["api.github.com", "cdn.cloudflare.net", "storage.googleapis.com", "metadata.google.internal", "printer.local", "sub.localhost", "93.184.216.34", "127.0.0.1"];
  bench("ssrf_is_blocked_hostname", 200_000, || {
    for &h in &host_mix {
      black_box(is_blocked_hostname(black_box(h)));
    }
  });

  // 4. Proxy / HostPatternSet / no_proxy
  let proxy_cfg = ProxyConfig::http("http://proxy.corp.example:8080")
    .with_https_proxy("http://proxy.corp.example:8443")
    .with_no_proxy("localhost,127.0.0.1,::1,.corp.internal,.svc.cluster.local,.example.org,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,metrics.internal:9090,api.staging.dev,cache.private");
  let acl_set = HostPatternSet::from_acl_patterns(&[
    "localhost".into(),
    "*.corp.internal".into(),
    "*.svc.cluster.local".into(),
    "*.example.org".into(),
    "api.staging.dev".into(),
    "cache.private".into(),
    "db.internal".into(),
    "queue.internal".into(),
    "search.internal".into(),
    "auth.internal".into(),
  ]);
  let url_miss = Url::parse("https://api.github.com/repos/rust-lang/rust").unwrap();
  let url_hit = Url::parse("https://payments.svc.cluster.local:8443/v1/charge").unwrap();
  bench("proxy_host_pattern_miss", 500_000, || {
    black_box(acl_set.matches_url(black_box(&url_miss)));
  });
  bench("proxy_host_pattern_hit", 500_000, || {
    black_box(acl_set.matches_url(black_box(&url_hit)));
  });
  bench("proxy_config_resolve_for", 100_000, || {
    black_box(proxy_cfg.resolve_for(black_box(&url_miss))).ok();
    black_box(proxy_cfg.resolve_for(black_box(&url_hit))).ok();
  });
  bench("proxy_from_url_with_auth", 50_000, || {
    black_box(ResolvedProxy::from_url(black_box("http://alice:p%40ssw0rd@proxy.corp.example:8080"))).ok();
  });
  let auth_proxy = ResolvedProxy::from_url("http://alice:p%40ssw0rd@proxy.corp.example:8080").unwrap().with_headers([("Proxy-Region", "us-east"), ("X-Proxy-Tenant", "acme")]).unwrap();
  bench("proxy_auth_digest_cached", 500_000, || {
    black_box(black_box(&auth_proxy).auth_digest());
  });
  bench("proxy_arc_clone_and_pool_key", 500_000, || {
    let cloned = black_box(&auth_proxy).clone();
    black_box((cloned.scheme(), cloned.host(), cloned.port(), cloned.auth_digest(), cloned.has_custom_proxy_auth()));
  });

  // 5. Retry / Backoff / Retry-After
  let retry_cfg = RetryConfig::new().max_retries(3).delay(200).max_delay(10_000);
  let retry_policy = resolve_retry_policy(&retry_cfg);
  bench("retry_resolve_and_check", 50_000, || {
    let p = resolve_retry_policy(black_box(&retry_cfg));
    black_box(p.allows_method("GET"));
    black_box(p.allows_status(503));
    black_box(compute_backoff_delay(&p, 2));
  });
  bench("retry_policy_checks", 500_000, || {
    black_box(retry_policy.allows_method(black_box("GET")));
    black_box(retry_policy.allows_method(black_box("POST")));
    black_box(retry_policy.allows_status(black_box(503)));
    black_box(retry_policy.allows_status(black_box(200)));
    black_box(compute_backoff_delay(&retry_policy, black_box(2)));
  });
  let now = UNIX_EPOCH + Duration::from_secs(1_445_412_400);
  bench("retry_parse_after_secs_and_date", 100_000, || {
    black_box(parse_retry_after_at(black_box(" 120 "), now));
    black_box(parse_retry_after_at(black_box("Wed, 21 Oct 2015 07:28:00 GMT"), now));
  });

  // 6. Compression / Decompression Pipeline
  #[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
  {
    let mut payload = Vec::with_capacity(4096);
    for i in 0..64 {
      payload.extend_from_slice(format!("{{\"id\":{i},\"name\":\"service-node-{i:02}\",\"active\":true,\"region\":\"us-west-2\"}},").as_bytes());
    }
    let gz_bytes = cordis_http::codec::compress_bytes(CompressionEncoding::Gzip, &payload).unwrap();
    let br_bytes = cordis_http::codec::compress_bytes(CompressionEncoding::Br, &payload).unwrap();
    let zstd_bytes = cordis_http::codec::compress_bytes(CompressionEncoding::Zstd, &payload).unwrap();
    let zstd_stream_frame = {
      let mut enc = zstd::stream::write::Encoder::new(Vec::new(), zstd::DEFAULT_COMPRESSION_LEVEL).unwrap();
      std::io::Write::write_all(&mut enc, &payload).unwrap();
      enc.finish().unwrap()
    };
    let zstd_multi_frame = {
      let mut out = Vec::with_capacity(zstd_bytes.len() * 2);
      out.extend_from_slice(&zstd_bytes);
      out.extend_from_slice(&zstd_bytes);
      out
    };
    bench("codec_decompress_gzip_4k", 20_000, || {
      let out = cordis_http::codec::decompress_bytes(CompressionEncoding::Gzip, black_box(&gz_bytes), Some(1024 * 1024), Some(100));
      black_box(out).ok();
    });
    bench("codec_decompress_brotli_4k", 10_000, || {
      let out = cordis_http::codec::decompress_bytes(CompressionEncoding::Br, black_box(&br_bytes), Some(1024 * 1024), Some(100));
      black_box(out).ok();
    });
    bench("codec_decompress_zstd_4k", 20_000, || {
      let out = cordis_http::codec::decompress_bytes(CompressionEncoding::Zstd, black_box(&zstd_bytes), Some(1024 * 1024), Some(100));
      black_box(out).ok();
    });
    bench("codec_decompress_zstd_unsized_4k", 10_000, || {
      let out = cordis_http::codec::decompress_bytes(CompressionEncoding::Zstd, black_box(&zstd_stream_frame), Some(1024 * 1024), Some(100));
      black_box(out).ok();
    });
    bench("codec_decompress_zstd_multiframe_8k", 10_000, || {
      let out = cordis_http::codec::decompress_bytes(CompressionEncoding::Zstd, black_box(&zstd_multi_frame), Some(1024 * 1024), Some(100));
      black_box(out).ok();
    });
    bench("codec_compress_gzip_4k", 5_000, || {
      let out = cordis_http::codec::compress_bytes_native(CompressionEncoding::Gzip, black_box(&payload));
      black_box(out).ok();
    });
    bench("codec_compress_brotli_4k", 2_000, || {
      let out = cordis_http::codec::compress_bytes_native(CompressionEncoding::Br, black_box(&payload));
      black_box(out).ok();
    });
    bench("codec_compress_zstd_4k", 10_000, || {
      let out = cordis_http::codec::compress_bytes_native(CompressionEncoding::Zstd, black_box(&payload));
      black_box(out).ok();
    });

    struct CompressedTransport {
      encoding: &'static str,
      body: bytes::Bytes,
      streaming: bool,
    }
    impl HttpTransport for CompressedTransport {
      fn fetch(&self, _url: Url, _init: FetchInit) -> FetchFuture {
        let encoding = self.encoding;
        let body = self.body.clone();
        let streaming = self.streaming;
        Box::pin(async move {
          let resp = if streaming { HttpResponse::streaming(200, "OK", futures_util::stream::once(async move { Ok(body) })) } else { HttpResponse::new(200, "OK", body) };
          Ok(resp.with_header("content-encoding", encoding))
        })
      }
    }
    let rt_c = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    let (ctx_1, ctx_2, ctx_3, ctx_4, ctx_5, ctx_6) = (Context::new(), Context::new(), Context::new(), Context::new(), Context::new(), Context::new());
    let http_gz_buf = Http::register_with_transport(
      &ctx_1,
      HttpConfig::new().base_url("https://api.example.com"),
      Arc::new(CompressedTransport { encoding: "gzip", body: bytes::Bytes::from(gz_bytes.clone()), streaming: false }),
    )
    .unwrap();
    let http_br_buf = Http::register_with_transport(
      &ctx_5,
      HttpConfig::new().base_url("https://api.example.com"),
      Arc::new(CompressedTransport { encoding: "br", body: bytes::Bytes::from(br_bytes.clone()), streaming: false }),
    )
    .unwrap();
    let http_zstd_buf = Http::register_with_transport(
      &ctx_2,
      HttpConfig::new().base_url("https://api.example.com"),
      Arc::new(CompressedTransport { encoding: "zstd", body: bytes::Bytes::from(zstd_bytes.clone()), streaming: false }),
    )
    .unwrap();
    let http_gz_stream = Http::register_with_transport(
      &ctx_3,
      HttpConfig::new().base_url("https://api.example.com"),
      Arc::new(CompressedTransport { encoding: "gzip", body: bytes::Bytes::from(gz_bytes), streaming: true }),
    )
    .unwrap();
    let http_br_stream = Http::register_with_transport(
      &ctx_6,
      HttpConfig::new().base_url("https://api.example.com"),
      Arc::new(CompressedTransport { encoding: "br", body: bytes::Bytes::from(br_bytes), streaming: true }),
    )
    .unwrap();
    let http_zstd_stream = Http::register_with_transport(
      &ctx_4,
      HttpConfig::new().base_url("https://api.example.com"),
      Arc::new(CompressedTransport { encoding: "zstd", body: bytes::Bytes::from(zstd_bytes), streaming: true }),
    )
    .unwrap();
    bench("http_compressed_gzip_buffered_4k", 5_000, || {
      let body = rt_c.block_on(async { http_gz_buf.get("/v1/data").send().await.unwrap().bytes().await.unwrap() });
      black_box(body);
    });
    bench("http_compressed_brotli_buffered_4k", 2_000, || {
      let body = rt_c.block_on(async { http_br_buf.get("/v1/data").send().await.unwrap().bytes().await.unwrap() });
      black_box(body);
    });
    bench("http_compressed_zstd_buffered_4k", 5_000, || {
      let body = rt_c.block_on(async { http_zstd_buf.get("/v1/data").send().await.unwrap().bytes().await.unwrap() });
      black_box(body);
    });
    bench("http_compressed_gzip_stream_4k", 5_000, || {
      let body = rt_c.block_on(async { http_gz_stream.get("/v1/data").send().await.unwrap().bytes().await.unwrap() });
      black_box(body);
    });
    bench("http_compressed_brotli_stream_4k", 2_000, || {
      let body = rt_c.block_on(async { http_br_stream.get("/v1/data").send().await.unwrap().bytes().await.unwrap() });
      black_box(body);
    });
    bench("http_compressed_zstd_stream_4k", 5_000, || {
      let body = rt_c.block_on(async { http_zstd_stream.get("/v1/data").send().await.unwrap().bytes().await.unwrap() });
      black_box(body);
    });
  }

  // 7. End-to-End Http::request Dispatch Pipeline
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
  let ctx = Context::new();
  let http_fast = Http::register_with_transport(&ctx, HttpConfig::new().base_url("https://api.example.com").header("user-agent", "cordis-bench/1.0"), Arc::new(InstantTransport)).unwrap();
  let http_budget = http_fast.extend(HttpConfig::new().retry(RetryConfig::new().max_retries(2).budget(RetryBudgetConfig::default())));

  bench("client_request_get_fast", 20_000, || {
    let resp = rt.block_on(http_fast.get("/v1/items").send());
    black_box(resp).ok();
  });
  bench("client_request_overlay_headers", 20_000, || {
    let resp = rt.block_on(http_fast.get("/v1/items").header("x-request-id", "req-12345").header("x-trace-id", "trace-67890").send());
    black_box(resp).ok();
  });
  bench("client_request_with_retry_budget", 20_000, || {
    let resp = rt.block_on(http_budget.get("/v1/items").send());
    black_box(resp).ok();
  });
  let _ = SystemTime::now();
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
#[ignore = "release performance benchmark harness"]
fn perf_bench_bytes_bridge() {
  use bytes::Bytes;
  use cordis_http::{RequestBody, bytes_to_native, native_to_bytes};

  println!("=== cordis-http Bytes Bridge Benchmarks (64 KiB / 1 MiB / 4 MiB) ===");
  let sizes: &[(&str, usize, u32)] = &[("64kib", 64 * 1024, 20_000), ("1mib", 1024 * 1024, 2_000), ("4mib", 4 * 1024 * 1024, 500)];

  for &(label, size, iters) in sizes {
    let src_bytes = Bytes::from(vec![b'a'; size]);
    let src_native = bytes_to_native(src_bytes.clone());
    let src_str = "a".repeat(size);
    let replay_text = RequestBody::text(src_str.clone());
    let replay_vec = RequestBody::from(vec![b'b'; size]);

    bench(&format!("bytes_to_native_{label}"), iters, || {
      let nb = bytes_to_native(black_box(src_bytes.clone()));
      black_box(nb);
    });
    bench(&format!("native_to_bytes_{label}"), iters * 50, || {
      let b = native_to_bytes(black_box(src_native.clone()));
      black_box(b);
    });
    bench(&format!("req_body_from_str_handoff_{label}"), iters, || {
      let body = RequestBody::from(black_box(src_str.as_str()));
      let RequestBody::Bytes { data: nb, .. } = body else { unreachable!() };
      black_box(nb);
    });
    bench(&format!("req_body_text_replay_handoff_{label}"), iters, || {
      let body = black_box(&replay_text).clone();
      let RequestBody::Bytes { data: nb, .. } = body else { unreachable!() };
      black_box(nb);
    });
    bench(&format!("req_body_vec_replay_handoff_{label}"), iters, || {
      let body = black_box(&replay_vec).clone();
      let RequestBody::Bytes { data: nb, .. } = body else { unreachable!() };
      black_box(nb);
    });
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
#[ignore = "release performance benchmark harness"]
fn perf_bench_h1_wire() {
  use cordis_http::{NtexHttpTransport, NtexTransportConfig, RequestBody};
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;

  println!("=== cordis-http HTTP/1.1 Wire Filter Benchmarks ===");
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();

  // Build a 64 KiB payload of 1-byte chunks: "1\r\na\r\n" * 65536 (393,216 bytes on wire).
  const TINY_CHUNKS: usize = 64 * 1024;
  let mut tiny_chunked_resp = Vec::with_capacity(64 + TINY_CHUNKS * 6 + 5);
  tiny_chunked_resp.extend_from_slice(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
  for _ in 0..TINY_CHUNKS {
    tiny_chunked_resp.extend_from_slice(b"1\r\na\r\n");
  }
  tiny_chunked_resp.extend_from_slice(b"0\r\n\r\n");
  let tiny_chunked_resp = Arc::new(tiny_chunked_resp);

  // Build a 64 KiB non-chunked HTTP/1.1 keep-alive response.
  let fixed_body = vec![b'x'; 64 * 1024];
  let mut fixed_resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", fixed_body.len()).into_bytes();
  fixed_resp.extend_from_slice(&fixed_body);
  let fixed_resp = Arc::new(fixed_resp);

  let (tiny_port, fixed_port, proxy_port) = rt.block_on(async {
    // 1. 1-byte chunked server
    let l1 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p1 = l1.local_addr().unwrap().port();
    let r1 = Arc::clone(&tiny_chunked_resp);
    tokio::spawn(async move {
      while let Ok((mut sock, _)) = l1.accept().await {
        let r1 = Arc::clone(&r1);
        tokio::spawn(async move {
          let mut buf = [0u8; 4096];
          while let Ok(n) = sock.read(&mut buf).await {
            if n == 0 || sock.write_all(&r1).await.is_err() {
              break;
            }
          }
        });
      }
    });

    // 2. Non-chunked keep-alive server
    let l2 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p2 = l2.local_addr().unwrap().port();
    let r2 = Arc::clone(&fixed_resp);
    tokio::spawn(async move {
      while let Ok((mut sock, _)) = l2.accept().await {
        let r2 = Arc::clone(&r2);
        tokio::spawn(async move {
          let mut buf = [0u8; 4096];
          while let Ok(n) = sock.read(&mut buf).await {
            if n == 0 || sock.write_all(&r2).await.is_err() {
              break;
            }
          }
        });
      }
    });

    // 3. HTTP forward proxy server that drains chunked request bodies and replies 200 OK
    let l3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p3 = l3.local_addr().unwrap().port();
    tokio::spawn(async move {
      while let Ok((mut sock, _)) = l3.accept().await {
        tokio::spawn(async move {
          let mut raw = Vec::new();
          let mut tmp = [0u8; 16384];
          while let Ok(n) = sock.read(&mut tmp).await {
            if n == 0 {
              break;
            }
            raw.extend_from_slice(&tmp[..n]);
            if raw.windows(5).any(|w| w == b"0\r\n\r\n") {
              raw.clear();
              if sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await.is_err() {
                break;
              }
            }
          }
        });
      }
    });

    (p1, p2, p3)
  });

  let ctx = Context::new();
  let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap());
  let http = Http::register_with_transport(&ctx, HttpConfig::default(), transport).unwrap();

  let tiny_url = format!("http://127.0.0.1:{tiny_port}/tiny");
  let fixed_url = format!("http://127.0.0.1:{fixed_port}/fixed");

  // Warm up connections
  rt.block_on(async {
    assert_eq!(http.get(&tiny_url).send().await.unwrap().bytes().await.unwrap().len(), TINY_CHUNKS);
    assert_eq!(http.get(&fixed_url).send().await.unwrap().bytes().await.unwrap().len(), 64 * 1024);
  });

  bench("h1_wire_64kib_1byte_chunks_read", 10, || {
    let body = rt.block_on(async { http.get(&tiny_url).send().await.unwrap().bytes().await.unwrap() });
    assert_eq!(body.len(), TINY_CHUNKS);
    black_box(body);
  });

  bench("h1_wire_64kib_fixed_keepalive", 500, || {
    let body = rt.block_on(async { http.get(&fixed_url).send().await.unwrap().bytes().await.unwrap() });
    assert_eq!(body.len(), 64 * 1024);
    black_box(body);
  });

  let ctx_no_tr = Context::new();
  let t_no_tr = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap());
  let http_no_tr = Http::register_with_transport(&ctx_no_tr, HttpConfig::new().capture_trailers(false), t_no_tr).unwrap();
  rt.block_on(async {
    assert_eq!(http_no_tr.get(&tiny_url).send().await.unwrap().bytes().await.unwrap().len(), TINY_CHUNKS);
    assert_eq!(http_no_tr.get(&fixed_url).send().await.unwrap().bytes().await.unwrap().len(), 64 * 1024);
  });
  bench("h1_wire_64kib_1byte_chunks_bypass", 10, || {
    let body = rt.block_on(async { http_no_tr.get(&tiny_url).send().await.unwrap().bytes().await.unwrap() });
    assert_eq!(body.len(), TINY_CHUNKS);
    black_box(body);
  });
  bench("h1_wire_64kib_fixed_keepalive_bypass", 500, || {
    let body = rt.block_on(async { http_no_tr.get(&fixed_url).send().await.unwrap().bytes().await.unwrap() });
    assert_eq!(body.len(), 64 * 1024);
    black_box(body);
  });

  let ctx_p = Context::new();
  let p_transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap());
  let http_p = Http::register_with_transport(&ctx_p, HttpConfig::new().proxy(ProxyConfig::http(format!("http://127.0.0.1:{proxy_port}"))), p_transport).unwrap();
  let proxy_target = "http://origin.example.test/upload";

  bench("h1_wire_proxy_chunked_1byte_write", 10, || {
    let body = rt.block_on(async {
      let chunks = (0..4096).map(|_| Ok::<_, cordis_http::HttpError>(bytes::Bytes::from_static(b"a")));
      http_p.post(proxy_target).body(RequestBody::stream(Box::pin(futures_util::stream::iter(chunks)), None)).send().await.unwrap().text().await.unwrap()
    });
    assert_eq!(body, "ok");
    black_box(body);
  });

  // 32-header RedirectMode::Follow keep-alive request
  let mut req_32_cfg = HttpConfig::new();
  for i in 0..16 {
    req_32_cfg = req_32_cfg.header(format!("x-base-{i:02}"), format!("base-value-{i:02}"));
  }
  let ctx_32 = Context::new();
  let t32 = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1)).unwrap());
  let http_32 = Http::register_with_transport(&ctx_32, req_32_cfg, t32).unwrap();
  rt.block_on(async {
    assert_eq!(http_32.get(&fixed_url).send().await.unwrap().bytes().await.unwrap().len(), 64 * 1024);
  });
  bench("client_request_32_headers_follow", 300, || {
    let body = rt.block_on(async {
      let mut rb = http_32.get(&fixed_url).redirect(cordis_http::RedirectMode::Follow);
      for i in 0..16 {
        rb = rb.header(format!("x-req-{i:02}"), format!("req-value-{i:02}"));
      }
      rb.send().await.unwrap().bytes().await.unwrap()
    });
    black_box(body);
  });
}

#[cfg(all(not(target_arch = "wasm32"), feature = "compression"))]
#[test]
#[ignore = "release performance benchmark harness"]
fn perf_bench_decompress_multi_chunk() {
  use bytes::Bytes;
  use cordis_http::{CompressionEncoding, HttpError, codec};
  use futures_util::{StreamExt, stream};

  println!("=== cordis-http Multi-Chunk & Multi-Layer Decompression Benchmarks ===");
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();

  let pattern = b"{\"event\":\"telemetry\",\"region\":\"us-west-2\",\"status\":\"ok\",\"seq\":123456,\"payload\":\"abcdefghijklmnopqrstuvwxyz0123456789\"}\n";
  for &(label, size, iters) in &[("256kib", 256 * 1024usize, 50u32), ("1mib", 1024 * 1024usize, 15u32)] {
    let mut raw = Vec::with_capacity(size);
    while raw.len() < size {
      let take = (size - raw.len()).min(pattern.len());
      raw.extend_from_slice(&pattern[..take]);
    }
    for (enc_name, enc) in [("gzip", CompressionEncoding::Gzip), ("zstd", CompressionEncoding::Zstd), ("brotli", CompressionEncoding::Br)] {
      let comp = codec::compress_bytes(enc, &raw).unwrap();
      let chunks: Vec<Bytes> = comp.chunks(4096).map(Bytes::copy_from_slice).collect();
      bench(&format!("decompress_stream_{enc_name}_{label}_4k_chunks"), iters, || {
        let iter_chunks = chunks.clone();
        let total = rt.block_on(async move {
          let s = stream::iter(iter_chunks.into_iter().map(Ok::<_, HttpError>));
          let mut ds = codec::decompress_stream(s, &[enc], None, None, std::convert::identity).unwrap();
          let mut n = 0usize;
          while let Some(item) = ds.next().await {
            n += item.unwrap().len();
          }
          n
        });
        assert_eq!(total, raw.len());
        black_box(total);
      });
    }
  }

  // Tiny 512 B two-layer (gzip, zstd) inline decompression
  let tiny: Vec<u8> = pattern.iter().copied().cycle().take(512).collect();
  let gz = codec::compress_bytes(CompressionEncoding::Gzip, &tiny).unwrap();
  let gz_zstd = Bytes::from(codec::compress_bytes(CompressionEncoding::Zstd, &gz).unwrap());
  let layers = vec![CompressionEncoding::Gzip, CompressionEncoding::Zstd];
  bench("decompress_bytes_layers_512b_gzip_zstd", 5_000, || {
    let out = rt.block_on(codec::decompress_bytes_layers(gz_zstd.clone(), layers.clone(), None, None)).unwrap();
    assert_eq!(out.len(), 512);
    black_box(out);
  });
}

#[test]
#[ignore = "release performance benchmark harness"]
fn perf_bench_sse() {
  use bytes::Bytes;
  use cordis_http::{HttpError, SseStream};
  use futures_util::stream;

  println!("=== cordis-http SSE Framing Benchmarks ===");
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();

  let single_line = Bytes::from("data: {\"token\":\"hello\"}\n\n".repeat(1000));
  let four_line_id = Bytes::from(format!("id: persist-12345678\n{}", "data: line1\ndata: line2\ndata: line3\ndata: line4\n\n".repeat(500)));
  let comment_custom = Bytes::from(": heartbeat keepalive comment\nevent: delta\ndata: chunk-payload\n\n".repeat(1000));

  for (name, buf, expected) in
    [("sse_1000_single_line_default", single_line, 1000usize), ("sse_500_4line_persistent_id", four_line_id, 500usize), ("sse_1000_comment_custom_event", comment_custom, 1000usize)]
  {
    let chunks: Vec<Bytes> = buf.chunks(1024).map(Bytes::copy_from_slice).collect();
    bench(name, 200, || {
      let iter_chunks = chunks.clone();
      let count = rt.block_on(async move {
        let mut sse = SseStream::new(Box::pin(stream::iter(iter_chunks.into_iter().map(Ok::<_, HttpError>))));
        let mut n = 0usize;
        while let Some(ev) = sse.next_event().await {
          black_box(ev.unwrap());
          n += 1;
        }
        n
      });
      assert_eq!(count, expected);
      black_box(count);
    });
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
#[ignore = "release performance benchmark harness"]
fn perf_bench_tls_and_retry_contention() {
  use std::sync::Barrier;
  use std::thread;
  use std::time::Instant;

  println!("=== cordis-http TLS Cache & RetryBudgetMap Contention Benchmarks ===");

  #[cfg(feature = "tls")]
  {
    use cordis_http::{HttpTlsConfig, HttpVersionPolicy, cached_http_rustls_client_config_for_version};

    // 1. Single-thread TLS config lookup (warm hit)
    let warm_tls = HttpTlsConfig::new().with_session_cache_capacity(777);
    let _ = cached_http_rustls_client_config_for_version(&warm_tls, HttpVersionPolicy::Auto).unwrap();
    let st_iters = 500_000u32;
    let t0 = Instant::now();
    for _ in 0..st_iters {
      let c = cached_http_rustls_client_config_for_version(black_box(&warm_tls), HttpVersionPolicy::Auto).unwrap();
      black_box(c);
    }
    let st_el = t0.elapsed();
    let st_mops = (f64::from(st_iters) / st_el.as_secs_f64()) / 1e6;
    println!("  tls_cache_hit_1t: {:>7.2} ns/op ({:>6.2} Mops/s)", st_el.as_nanos() as f64 / f64::from(st_iters), st_mops);

    // 2. 8-thread concurrent TLS config lookup (warm hit)
    let threads = 8usize;
    let per_thread = 500_000u32;
    let barrier = Arc::new(Barrier::new(threads));
    let t1 = Instant::now();
    thread::scope(|s| {
      for _ in 0..threads {
        let b = Arc::clone(&barrier);
        let cfg = warm_tls.clone();
        s.spawn(move || {
          b.wait();
          for _ in 0..per_thread {
            let c = cached_http_rustls_client_config_for_version(black_box(&cfg), HttpVersionPolicy::Auto).unwrap();
            black_box(c);
          }
        });
      }
    });
    let mt_el = t1.elapsed();
    let total_ops = (threads as f64) * f64::from(per_thread);
    let mt_mops = (total_ops / mt_el.as_secs_f64()) / 1e6;
    println!("  tls_cache_hit_8t_same: {:>7.2} ns/op ({:>6.2} Mops/s aggregate)", mt_el.as_nanos() as f64 / total_ops, mt_mops);

    // 2b. 8-thread concurrent TLS config lookup across 8 distinct warm configs
    let distinct_cfgs: Vec<HttpTlsConfig> = (0..threads).map(|i| HttpTlsConfig::new().with_session_cache_capacity(800 + i)).collect();
    for cfg in &distinct_cfgs {
      let _ = cached_http_rustls_client_config_for_version(cfg, HttpVersionPolicy::Auto).unwrap();
    }
    let barrier_d = Arc::new(Barrier::new(threads));
    let t1d = Instant::now();
    thread::scope(|s| {
      for cfg in &distinct_cfgs {
        let b = Arc::clone(&barrier_d);
        let cfg = cfg.clone();
        s.spawn(move || {
          b.wait();
          for _ in 0..per_thread {
            let c = cached_http_rustls_client_config_for_version(black_box(&cfg), HttpVersionPolicy::Auto).unwrap();
            black_box(c);
          }
        });
      }
    });
    let mtd_el = t1d.elapsed();
    let mtd_mops = (total_ops / mtd_el.as_secs_f64()) / 1e6;
    println!("  tls_cache_hit_8t_distinct: {:>7.2} ns/op ({:>6.2} Mops/s aggregate)", mtd_el.as_nanos() as f64 / total_ops, mtd_mops);

    // 3. TLS config miss latency with use_native_roots(true)
    // Prime once so OS page cache is warm, then measure repeated distinct misses.
    let _ = cached_http_rustls_client_config_for_version(&HttpTlsConfig::new().with_native_roots(true).with_session_cache_capacity(10_000), HttpVersionPolicy::Auto).unwrap();
    let miss_iters = 20u32;
    let t2 = Instant::now();
    for i in 0..miss_iters {
      let cfg = HttpTlsConfig::new().with_native_roots(true).with_session_cache_capacity(10_001 + i as usize);
      let c = cached_http_rustls_client_config_for_version(black_box(&cfg), HttpVersionPolicy::Auto).unwrap();
      black_box(c);
    }
    let miss_el = t2.elapsed();
    println!("  tls_miss_native_roots: {:>7.3} ms/op ({miss_iters} misses)", (miss_el.as_secs_f64() * 1e3) / f64::from(miss_iters));
  }

  // 4. 8-thread concurrent RetryBudgetMap throughput across distinct hosts
  let ctx = Context::new();
  let http_budget = Http::register_with_transport(&ctx, HttpConfig::new().retry(RetryConfig::new().max_retries(2).budget(RetryBudgetConfig::default())), Arc::new(InstantTransport)).unwrap();
  let threads = 8usize;
  let per_thread = 10_000u32;
  let barrier = Arc::new(Barrier::new(threads));
  let t3 = Instant::now();
  thread::scope(|s| {
    for tid in 0..threads {
      let b = Arc::clone(&barrier);
      let client = http_budget.clone();
      let url_a = format!("https://host-{tid}-a.example.com/v1/items");
      let url_b = format!("https://host-{tid}-b.example.com/v1/items");
      s.spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        b.wait();
        rt.block_on(async {
          for i in 0..per_thread {
            let u = if i & 1 == 0 { &url_a } else { &url_b };
            let resp = client.get(u).send().await;
            black_box(resp).ok();
          }
        });
      });
    }
  });
  let rb_el = t3.elapsed();
  let rb_total = (threads as f64) * f64::from(per_thread);
  let rb_kops = (rb_total / rb_el.as_secs_f64()) / 1e3;
  println!("  retry_budget_8t_multi_host: {:>7.2} ns/op ({:>6.2} kops/s aggregate)", rb_el.as_nanos() as f64 / rb_total, rb_kops);
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
#[ignore = "release performance benchmark harness"]
fn perf_bench_chunked_and_custom_dns() {
  use cordis_http::{DnsResolveFuture, DnsResolver, NtexHttpTransport, NtexTransportConfig};
  use std::net::SocketAddr;
  use std::sync::Barrier;
  use std::thread;
  use std::time::Instant;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;

  println!("=== cordis-http Chunked HTTP/1.1 & Multi-Worker Custom DNS Benchmarks ===");
  let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();

  let json_payload = r#"{"status":"ok","items":[1,2,3,4,5],"service":"cordis-http-bench"}"#;
  let single_no_tr: Arc<Vec<u8>> =
    Arc::new(format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n{:x}\r\n{json_payload}\r\n0\r\n\r\n", json_payload.len()).into_bytes());
  let single_with_tr: Arc<Vec<u8>> =
    Arc::new(format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n{:x}\r\n{json_payload}\r\n0\r\nX-Trailer: ok\r\n\r\n", json_payload.len()).into_bytes());
  let multi_part1: Arc<Vec<u8>> =
    Arc::new(format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n{:x}\r\n{json_payload}\r\n", json_payload.len()).into_bytes());
  let multi_part2: Arc<Vec<u8>> = Arc::new(b"4\r\ndone\r\n0\r\nX-Stream-Trailer: ok\r\n\r\n".to_vec());
  let fixed_ok: Arc<Vec<u8>> = Arc::new(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec());

  let (p_no_tr, p_with_tr, p_multi, p_fixed) = rt.block_on(async {
    let spawn_single = |resp: Arc<Vec<u8>>| async move {
      let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
      let port = l.local_addr().unwrap().port();
      tokio::spawn(async move {
        while let Ok((mut sock, _)) = l.accept().await {
          let _ = sock.set_nodelay(true);
          let resp = Arc::clone(&resp);
          tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok(n) = sock.read(&mut buf).await {
              if n == 0 || sock.write_all(&resp).await.is_err() {
                break;
              }
            }
          });
        }
      });
      port
    };
    let p1 = spawn_single(Arc::clone(&single_no_tr)).await;
    let p2 = spawn_single(Arc::clone(&single_with_tr)).await;
    let p4 = spawn_single(Arc::clone(&fixed_ok)).await;

    let l3 = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p3 = l3.local_addr().unwrap().port();
    let mp1 = Arc::clone(&multi_part1);
    let mp2 = Arc::clone(&multi_part2);
    tokio::spawn(async move {
      while let Ok((mut sock, _)) = l3.accept().await {
        let _ = sock.set_nodelay(true);
        let mp1 = Arc::clone(&mp1);
        let mp2 = Arc::clone(&mp2);
        tokio::spawn(async move {
          let mut buf = [0u8; 4096];
          while let Ok(n) = sock.read(&mut buf).await {
            if n == 0 || sock.write_all(&mp1).await.is_err() || sock.flush().await.is_err() {
              break;
            }
            tokio::task::yield_now().await;
            if sock.write_all(&mp2).await.is_err() || sock.flush().await.is_err() {
              break;
            }
          }
        });
      }
    });
    (p1, p2, p3, p4)
  });

  let ctx = Context::new();
  let transport = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).tcp_nodelay(true)).unwrap());
  let http = Http::register_with_transport(&ctx, HttpConfig::default(), transport).unwrap();

  let url_no_tr = format!("http://127.0.0.1:{p_no_tr}/no-tr");
  let url_with_tr = format!("http://127.0.0.1:{p_with_tr}/with-tr");
  let url_multi = format!("http://127.0.0.1:{p_multi}/multi");

  // Warm up keep-alive connections
  rt.block_on(async {
    for _ in 0..20 {
      assert_eq!(http.get(&url_no_tr).send().await.unwrap().bytes().await.unwrap().len(), json_payload.len());
      let r = http.get(&url_with_tr).send().await.unwrap();
      let tr = r.take_trailers_receiver().unwrap();
      assert_eq!(r.bytes().await.unwrap().len(), json_payload.len());
      assert_eq!(tr.await.unwrap().unwrap().get("x-trailer"), Some("ok"));
      let r2 = http.get(&url_multi).send().await.unwrap();
      let tr2 = r2.take_trailers_receiver().unwrap();
      assert_eq!(r2.bytes().await.unwrap().len(), json_payload.len() + 4);
      assert_eq!(tr2.await.unwrap().unwrap().get("x-stream-trailer"), Some("ok"));
    }
  });

  let run_latency_bench = |name: &str, iters: usize, f: &dyn Fn()| {
    let mut samples = Vec::with_capacity(iters);
    let t_all = Instant::now();
    for _ in 0..iters {
      let t0 = Instant::now();
      f();
      samples.push(t0.elapsed().as_nanos() as u64);
    }
    let total = t_all.elapsed();
    samples.sort_unstable();
    let p50 = samples[iters / 2];
    let p99 = samples[(iters * 99) / 100];
    let rps = (iters as f64) / total.as_secs_f64();
    println!("  {name:<40} p50={:>6.1}us  p99={:>6.1}us  {:>8.1} req/s", p50 as f64 / 1e3, p99 as f64 / 1e3, rps);
  };

  run_latency_bench("h1_chunked_single_read_no_trailers", 3_000, &|| {
    let b = rt.block_on(async { http.get(&url_no_tr).send().await.unwrap().bytes().await.unwrap() });
    black_box(b);
  });
  run_latency_bench("h1_chunked_single_read_with_trailers", 3_000, &|| {
    let b = rt.block_on(async {
      let r = http.get(&url_with_tr).send().await.unwrap();
      let tr = r.take_trailers_receiver().unwrap();
      let b = r.bytes().await.unwrap();
      black_box(tr.await.unwrap());
      b
    });
    black_box(b);
  });
  run_latency_bench("h1_chunked_multi_read_stream", 1_500, &|| {
    let b = rt.block_on(async {
      let r = http.get(&url_multi).send().await.unwrap();
      let tr = r.take_trailers_receiver().unwrap();
      let b = r.bytes().await.unwrap();
      black_box(tr.await.unwrap());
      b
    });
    black_box(b);
  });

  // 4. Multi-worker concurrent custom DNS resolver benchmark (4 workers, 8 client tasks)
  struct LocalBenchResolver;
  impl DnsResolver for LocalBenchResolver {
    fn resolve(&self, _host: &str, port: u16) -> DnsResolveFuture {
      Box::pin(async move { Ok(vec![SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)]) })
    }
  }
  let resolver: Arc<dyn DnsResolver> = Arc::new(LocalBenchResolver);
  let ctx_dns = Context::new();
  let t_dns = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(4).tcp_nodelay(true)).unwrap());
  let http_dns = Http::register_with_transport(&ctx_dns, HttpConfig::new().dns_resolver(Arc::clone(&resolver)), t_dns).unwrap();

  let threads = 8usize;
  let per_thread = 1_000usize;
  // Warm up DNS cache & connections for all hostnames
  rt.block_on(async {
    for tid in 0..threads {
      for h in 0..4 {
        let u = format!("http://host-{tid}-{h}.bench.test:{p_fixed}/ok");
        assert_eq!(http_dns.get(&u).send().await.unwrap().bytes().await.unwrap().as_ref(), b"ok");
      }
    }
  });

  let barrier = Arc::new(Barrier::new(threads));
  let t_start = Instant::now();
  thread::scope(|s| {
    for tid in 0..threads {
      let b = Arc::clone(&barrier);
      let client = http_dns.clone();
      let urls: Vec<String> = (0..4).map(|h| format!("http://host-{tid}-{h}.bench.test:{p_fixed}/ok")).collect();
      s.spawn(move || {
        let local_rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        b.wait();
        local_rt.block_on(async {
          for i in 0..per_thread {
            let body = client.get(&urls[i & 3]).send().await.unwrap().bytes().await.unwrap();
            black_box(body);
          }
        });
      });
    }
  });
  let el = t_start.elapsed();
  let total_reqs = (threads * per_thread) as f64;
  println!("  custom_dns_4workers_8t_multi_host        {:>7.2} us/op  {:>8.1} req/s aggregate", (el.as_secs_f64() * 1e6) / total_reqs, total_reqs / el.as_secs_f64());
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
#[ignore = "release performance benchmark harness"]
fn perf_bench_native_dispatch() {
  use cordis_http::{NtexHttpTransport, NtexTransportConfig};
  use std::sync::Barrier;
  use std::thread;
  use std::time::Instant;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};
  use tokio::net::TcpListener;

  println!("=== cordis-http Native Transport Dispatch Benchmarks (Keep-Alive & Multi-Worker Routing) ===");
  let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
  let fixed_ok: Arc<Vec<u8>> = Arc::new(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec());

  let ports: Vec<u16> = rt.block_on(async {
    let mut out = Vec::with_capacity(4);
    for _ in 0..4 {
      let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
      let port = l.local_addr().unwrap().port();
      let resp = Arc::clone(&fixed_ok);
      tokio::spawn(async move {
        while let Ok((mut sock, _)) = l.accept().await {
          let _ = sock.set_nodelay(true);
          let resp = Arc::clone(&resp);
          tokio::spawn(async move {
            let mut buf = [0u8; 4096];
            while let Ok(n) = sock.read(&mut buf).await {
              if n == 0 || sock.write_all(&resp).await.is_err() {
                break;
              }
            }
          });
        }
      });
      out.push(port);
    }
    out
  });

  // 1. Single-worker default-DNS keep-alive hits (sequential)
  let ctx1 = Context::new();
  let t1 = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(1).tcp_nodelay(true)).unwrap());
  let http1 = Http::register_with_transport(&ctx1, HttpConfig::new().capture_trailers(false), t1).unwrap();
  let url1 = format!("http://127.0.0.1:{}/ok", ports[0]);
  rt.block_on(async {
    for _ in 0..50 {
      assert_eq!(http1.get(&url1).send().await.unwrap().bytes().await.unwrap().as_ref(), b"ok");
    }
  });
  let iters_seq = 5_000usize;
  let mut samples = Vec::with_capacity(iters_seq);
  let t_all = Instant::now();
  for _ in 0..iters_seq {
    let t0 = Instant::now();
    let b = rt.block_on(async { http1.get(&url1).send().await.unwrap().bytes().await.unwrap() });
    samples.push(t0.elapsed().as_nanos() as u64);
    black_box(b);
  }
  let el1 = t_all.elapsed();
  samples.sort_unstable();
  println!(
    "  keepalive_1w_default_dns                 p50={:>6.1}us  p99={:>6.1}us  {:>8.1} req/s",
    samples[iters_seq / 2] as f64 / 1e3,
    samples[(iters_seq * 99) / 100] as f64 / 1e3,
    (iters_seq as f64) / el1.as_secs_f64()
  );

  // 2. Default multi-worker (workers=2) routing & keep-alive hits across 4 ports, 4 caller threads
  let ctx2 = Context::new();
  let t2 = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(2).tcp_nodelay(true)).unwrap());
  let http2 = Http::register_with_transport(&ctx2, HttpConfig::new().capture_trailers(false), t2).unwrap();
  let urls: Vec<String> = ports.iter().map(|p| format!("http://127.0.0.1:{p}/ok")).collect();
  rt.block_on(async {
    for u in &urls {
      for _ in 0..10 {
        assert_eq!(http2.get(u).send().await.unwrap().bytes().await.unwrap().as_ref(), b"ok");
      }
    }
  });
  let threads = 4usize;
  let per_thread = 2_000usize;
  let barrier = Arc::new(Barrier::new(threads));
  let t_start = Instant::now();
  thread::scope(|s| {
    for _ in 0..threads {
      let b = Arc::clone(&barrier);
      let client = http2.clone();
      let urls = urls.clone();
      s.spawn(move || {
        let local_rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        b.wait();
        local_rt.block_on(async {
          for i in 0..per_thread {
            let body = client.get(&urls[i & 3]).send().await.unwrap().bytes().await.unwrap();
            black_box(body);
          }
        });
      });
    }
  });
  let el2 = t_start.elapsed();
  let total2 = (threads * per_thread) as f64;
  println!("  keepalive_2w_4t_multi_port_routing       {:>7.2} us/op  {:>8.1} req/s aggregate", (el2.as_secs_f64() * 1e6) / total2, total2 / el2.as_secs_f64());

  // 3. High-concurrency multi-worker (workers=4) routing & keep-alive hits, 8 caller threads
  let ctx4 = Context::new();
  let t4 = Arc::new(NtexHttpTransport::with_config(NtexTransportConfig::new().workers(4).tcp_nodelay(true)).unwrap());
  let http4 = Http::register_with_transport(&ctx4, HttpConfig::new().capture_trailers(false), t4).unwrap();
  rt.block_on(async {
    for u in &urls {
      for _ in 0..10 {
        assert_eq!(http4.get(u).send().await.unwrap().bytes().await.unwrap().as_ref(), b"ok");
      }
    }
  });
  let threads4 = 8usize;
  let per_thread4 = 2_000usize;
  let barrier4 = Arc::new(Barrier::new(threads4));
  let t_start4 = Instant::now();
  thread::scope(|s| {
    for _ in 0..threads4 {
      let b = Arc::clone(&barrier4);
      let client = http4.clone();
      let urls = urls.clone();
      s.spawn(move || {
        let local_rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        b.wait();
        local_rt.block_on(async {
          for i in 0..per_thread4 {
            let body = client.get(&urls[i & 3]).send().await.unwrap().bytes().await.unwrap();
            black_box(body);
          }
        });
      });
    }
  });
  let el4 = t_start4.elapsed();
  let total4 = (threads4 * per_thread4) as f64;
  println!("  keepalive_4w_8t_multi_port_routing       {:>7.2} us/op  {:>8.1} req/s aggregate", (el4.as_secs_f64() * 1e6) / total4, total4 / el4.as_secs_f64());
}

#[test]
#[ignore = "release performance benchmark harness"]
fn perf_bench_fastmap_and_retry_budget() {
  println!("=== cordis-http FastMap PortTable::Large & RetryBudgetMap Benchmarks ===");

  // HostPatternSet with >8 exact domains, >8 suffix domains, and >8 IPs (all promoted to PortTable::Large)
  let mut patterns: Vec<String> = Vec::with_capacity(48);
  for i in 0..16 {
    patterns.push(format!("svc-{i:02}.prod.internal"));
    patterns.push(format!("*.region-{i:02}.cluster.local"));
    patterns.push(format!("10.20.0.{}", i + 1));
  }
  let large_acl = HostPatternSet::from_acl_patterns(&patterns);
  let url_exact_hit = Url::parse("https://svc-12.prod.internal:8443/v1/items").unwrap();
  let url_suffix_hit = Url::parse("https://payments.region-11.cluster.local:8443/v1/charge").unwrap();
  let url_ip_hit = Url::parse("http://10.20.0.13:8080/health").unwrap();
  let url_miss = Url::parse("https://api.github.com/repos/rust-lang/rust").unwrap();

  bench("host_pattern_large_exact_hit", 1_000_000, || {
    black_box(large_acl.matches_url(black_box(&url_exact_hit)));
  });
  bench("host_pattern_large_suffix_hit", 1_000_000, || {
    black_box(large_acl.matches_url(black_box(&url_suffix_hit)));
  });
  bench("host_pattern_large_ip_hit", 1_000_000, || {
    black_box(large_acl.matches_url(black_box(&url_ip_hit)));
  });
  bench("host_pattern_large_miss", 1_000_000, || {
    black_box(large_acl.matches_url(black_box(&url_miss)));
  });
  bench("host_pattern_large_allows_host", 1_000_000, || {
    black_box(HostPatternSet::allows_host(black_box(&large_acl), None, black_box("svc-12.prod.internal")));
    black_box(HostPatternSet::allows_host(black_box(&large_acl), None, black_box("payments.region-11.cluster.local")));
  });

  // RetryBudgetMap::record exercised via Http::get().send() across warm hosts (including mixed-case)
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
  let ctx = Context::new();
  let http_budget = Http::register_with_transport(&ctx, HttpConfig::new().retry(RetryConfig::new().max_retries(2).budget(RetryBudgetConfig::default())), Arc::new(InstantTransport)).unwrap();
  let hosts: Vec<String> = (0..16).map(|i| format!("https://API-Service-{i:02}.Example.COM/v1/items")).collect();
  // Warm up shards
  rt.block_on(async {
    for u in &hosts {
      let _ = http_budget.get(u).send().await;
    }
  });
  let mut idx = 0usize;
  bench("retry_budget_record_16_hosts", 50_000, || {
    let u = &hosts[idx & 15];
    idx = idx.wrapping_add(1);
    let resp = rt.block_on(http_budget.get(black_box(u)).send());
    black_box(resp).ok();
  });
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
#[ignore = "release performance benchmark harness"]
fn perf_bench_multipart_file() {
  use cordis_http::{Form, Part, RequestBody};
  use futures_util::StreamExt;

  println!("=== cordis-http Multipart Part::file Streaming Benchmarks ===");
  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
  struct TempDirGuard(std::path::PathBuf);
  impl Drop for TempDirGuard {
    fn drop(&mut self) {
      let _ = std::fs::remove_dir_all(&self.0);
    }
  }
  let dir = TempDirGuard(std::env::temp_dir().join(format!("cordis-http-multipart-bench-{}", std::process::id())));
  let _ = std::fs::create_dir_all(&dir.0);

  let cases: &[(&str, usize, u32)] = &[("4kib", 4 * 1024, 2_000), ("64kib", 64 * 1024, 1_000), ("1mib", 1024 * 1024, 200)];
  for &(label, size, iters) in cases {
    let path = dir.0.join(format!("payload-{label}.bin"));
    let data: Vec<u8> = (0..size).map(|i| (i % 251) as u8).collect();
    std::fs::write(&path, &data).unwrap();

    bench(&format!("multipart_part_file_stream_{label}"), iters, || {
      let total = rt.block_on(async {
        let part = Part::file(&path).await.unwrap();
        let body = Form::with_boundary("bench-boundary").unwrap().part("file", part).into_body();
        let expected = body.content_length().unwrap();
        let mut stream = match body {
          RequestBody::Stream { stream, .. } => stream.lock().unwrap().take().unwrap(),
          _ => unreachable!(),
        };
        let mut n = 0u64;
        while let Some(chunk) = stream.next().await {
          n += chunk.unwrap().len() as u64;
        }
        assert_eq!(n, expected);
        n
      });
      black_box(total);
    });
    let _ = std::fs::remove_file(&path);
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
#[ignore = "release performance benchmark harness"]
fn perf_bench_cache() {
  use cordis_http::{CacheConfig, CacheMode, MemoryCacheStore};
  use std::sync::Barrier;
  use std::thread;
  use std::time::Instant;

  println!("=== cordis-http Cache Pipeline Benchmarks ===");

  struct CacheableTransport;
  impl HttpTransport for CacheableTransport {
    fn fetch(&self, url: Url, _init: FetchInit) -> FetchFuture {
      Box::pin(async move {
        Ok(
          HttpResponse::new(200, "OK", "cached-response-payload-0123456789abcdef")
            .with_header("cache-control", "public, max-age=3600")
            .with_header("etag", "\"v1-bench\"")
            .with_header("vary", "Accept-Encoding")
            .with_url(url.as_str()),
        )
      })
    }
  }

  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
  let ctx = Context::new();
  let store = Arc::new(MemoryCacheStore::new());
  let cfg = HttpConfig::new().base_url("https://cache.example.com").header("accept-encoding", "gzip").header("x-tenant", "bench").cache(CacheConfig::new().max_entries(4096)).cache_store(store);
  let http = Http::register_with_transport(&ctx, cfg, Arc::new(CacheableTransport)).unwrap();

  // Warm 64 distinct URLs
  let urls: Vec<String> = (0..64).map(|i| format!("/v1/items/{i:02}")).collect();
  rt.block_on(async {
    for u in &urls {
      let r = http.get(u).send().await.unwrap();
      assert_eq!(r.status, 200);
    }
  });

  // 1. Single-threaded fresh cache hit
  let mut idx = 0usize;
  bench("cache_hit_1t", 50_000, || {
    let u = &urls[idx & 63];
    idx = idx.wrapping_add(1);
    let resp = rt.block_on(http.get(black_box(u)).send()).unwrap();
    black_box(resp.status);
  });

  // 2. 8-thread concurrent fresh cache hits across 64 distinct URLs
  let threads = 8usize;
  let per_thread = 25_000usize;
  let barrier = Arc::new(Barrier::new(threads));
  let t0 = Instant::now();
  thread::scope(|s| {
    for tid in 0..threads {
      let b = Arc::clone(&barrier);
      let client = http.clone();
      let urls = urls.clone();
      s.spawn(move || {
        let local_rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        b.wait();
        local_rt.block_on(async {
          for i in 0..per_thread {
            let u = &urls[(tid * 8 + i) & 63];
            let resp = client.get(black_box(u)).send().await.unwrap();
            black_box(resp.status);
          }
        });
      });
    }
  });
  let mt_el = t0.elapsed();
  let mt_total = (threads * per_thread) as f64;
  println!("  cache_hit_8t_64_urls                     {:>7.1} ns/op ({:>6.2} Mops/s aggregate)", mt_el.as_nanos() as f64 / mt_total, (mt_total / mt_el.as_secs_f64()) / 1e6);

  // 3. Single-threaded cache miss (OnlyIfCached -> 504)
  bench("cache_miss_only_if_cached", 50_000, || {
    let resp = rt.block_on(http.get(black_box("/v1/missing")).cache_mode(CacheMode::OnlyIfCached).send());
    black_box(resp).ok();
  });

  // 4. Single-threaded cache insert (Reload -> store.put)
  let mut ins_idx = 0usize;
  bench("cache_insert_reload", 20_000, || {
    let u = &urls[ins_idx & 63];
    ins_idx = ins_idx.wrapping_add(1);
    let resp = rt.block_on(http.get(black_box(u)).cache_mode(CacheMode::Reload).send()).unwrap();
    black_box(resp.status);
  });
}
