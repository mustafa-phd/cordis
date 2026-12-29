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
      let nb = match body {
        RequestBody::Bytes { data, .. } => bytes_to_native(data),
        RequestBody::NativeBytes { data, .. } => data,
        _ => unreachable!(),
      };
      black_box(nb);
    });
    bench(&format!("req_body_text_replay_handoff_{label}"), iters, || {
      let body = black_box(&replay_text).clone();
      let nb = match body {
        RequestBody::Bytes { data, .. } => bytes_to_native(data),
        RequestBody::NativeBytes { data, .. } => data,
        _ => unreachable!(),
      };
      black_box(nb);
    });
    bench(&format!("req_body_vec_replay_handoff_{label}"), iters, || {
      let body = black_box(&replay_vec).clone();
      let nb = match body {
        RequestBody::Bytes { data, .. } => bytes_to_native(data),
        RequestBody::NativeBytes { data, .. } => data,
        _ => unreachable!(),
      };
      black_box(nb);
    });
  }
}
