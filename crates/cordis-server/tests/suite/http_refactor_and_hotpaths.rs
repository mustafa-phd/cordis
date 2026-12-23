use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::common::{TempDirGuard, TestRequest, decompress_all, send, start_server};
use bytes::Bytes;
use cordis_core::Context;
use cordis_server::compression::{BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD, compress_stream};
use cordis_server::http::{format_http_date, is_fresh};
use cordis_server::{CompressionConfig, CompressionEncoding, Headers, ServerConfig, ServerError};
use futures_util::{StreamExt, stream};

#[test]
fn concurrent_compressed_streams_do_not_stall_small_blocking_pool() {
  let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).max_blocking_threads(2).enable_all().build().unwrap();

  rt.block_on(async {
    let encodings = [CompressionEncoding::Gzip, CompressionEncoding::Deflate, CompressionEncoding::Br, CompressionEncoding::Gzip, CompressionEncoding::Deflate, CompressionEncoding::Br];
    // 6 concurrent streams > max_blocking_threads(2)
    let mut senders = Vec::with_capacity(encodings.len());
    let mut tasks = Vec::with_capacity(encodings.len());

    for (idx, enc) in encodings.into_iter().enumerate() {
      let (tx, mut rx) = tokio::sync::mpsc::channel::<Result<Bytes, ServerError>>(4);
      let input_stream = Box::pin(stream::poll_fn(move |cx| rx.poll_recv(cx)));
      let mut compressed = compress_stream(enc, input_stream);
      let task = tokio::spawn(async move {
        let mut out = Vec::new();
        while let Some(chunk) = compressed.next().await {
          out.extend_from_slice(&chunk.unwrap());
        }
        (idx, enc, out)
      });
      senders.push(tx);
      tasks.push(task);
    }

    // Yield so all 6 stream tasks are actively awaiting their upstream channels.
    tokio::task::yield_now().await;

    // While all 6 compressed streams are open and idle, unrelated spawn_blocking tasks
    // must complete promptly without stalling.
    let blocking_check = tokio::time::timeout(Duration::from_secs(2), async {
      let mut handles = Vec::new();
      for i in 0..4usize {
        handles.push(tokio::task::spawn_blocking(move || i * 2 + 1));
      }
      let mut sum = 0usize;
      for h in handles {
        sum += h.await.unwrap();
      }
      sum
    })
    .await
    .expect("spawn_blocking stalled while compressed streams were awaiting upstream");
    assert_eq!(blocking_check, 1 + 3 + 5 + 7);

    // Send both a small inline chunk and a large offloaded chunk (>= 16 KiB) to every stream.
    let small = Bytes::from("small-chunk-payload\n".repeat(16));
    assert!(small.len() < BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD);
    let large = Bytes::from("large-chunk-payload-for-offload\n".repeat(1024));
    assert!(large.len() >= BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD);

    let mut expected = Vec::with_capacity(small.len() + large.len());
    expected.extend_from_slice(&small);
    expected.extend_from_slice(&large);

    for tx in &senders {
      tx.send(Ok(small.clone())).await.unwrap();
      tx.send(Ok(large.clone())).await.unwrap();
    }
    drop(senders);

    for task in tasks {
      let (idx, enc, out) = tokio::time::timeout(Duration::from_secs(5), task).await.expect("compressed stream task timed out").unwrap();
      assert_eq!(decompress_all(enc, &out), expected, "stream {idx} ({enc:?}) roundtrip mismatch");
    }
  });
}

#[test]
fn http_date_formatting_and_rfc9110_is_fresh() {
  assert_eq!(format_http_date(0).as_deref(), Some("Thu, 01 Jan 1970 00:00:00 GMT"));
  assert_eq!(format_http_date(1_700_000_000).as_deref(), Some("Tue, 14 Nov 2023 22:13:20 GMT"));
  assert_eq!(format_http_date(253_402_300_799).as_deref(), Some("Fri, 31 Dec 9999 23:59:59 GMT"));
  assert!(format_http_date(253_402_300_800).is_none());

  let mtime_secs: i64 = 1_700_000_000;
  let mtime_ms = mtime_secs * 1000 + 750; // sub-second component must truncate to whole seconds

  // Equal date -> fresh (304)
  let mut h_eq = Headers::new();
  h_eq.set("if-modified-since", "Tue, 14 Nov 2023 22:13:20 GMT");
  assert!(is_fresh(&h_eq, None, Some(mtime_ms)));

  // Newer If-Modified-Since date -> fresh (304)
  let mut h_newer = Headers::new();
  h_newer.set("if-modified-since", "Wed, 15 Nov 2023 00:00:00 GMT");
  assert!(is_fresh(&h_newer, None, Some(mtime_ms)));

  // Older If-Modified-Since date -> stale (200)
  let mut h_older = Headers::new();
  h_older.set("if-modified-since", "Tue, 14 Nov 2023 22:13:19 GMT");
  assert!(!is_fresh(&h_older, None, Some(mtime_ms)));

  // Malformed If-Modified-Since -> stale (200)
  let mut h_bad = Headers::new();
  h_bad.set("if-modified-since", "not-a-valid-http-date");
  assert!(!is_fresh(&h_bad, None, Some(mtime_ms)));

  // RFC 850 / asctime format supported by httpdate -> fresh
  let mut h_asctime = Headers::new();
  h_asctime.set("if-modified-since", "Tue Nov 14 22:13:20 2023");
  assert!(is_fresh(&h_asctime, None, Some(mtime_ms)));

  // If-None-Match takes precedence over If-Modified-Since per RFC 9110
  let mut h_inm = Headers::new();
  h_inm.set("if-none-match", "\"different\"");
  h_inm.set("if-modified-since", "Wed, 15 Nov 2023 00:00:00 GMT");
  assert!(!is_fresh(&h_inm, Some("\"actual\""), Some(mtime_ms)));
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_precompressed_respects_q_values_and_q_zero() {
  use cordis_server::static_files::{self, StaticConfig};

  let tmp = TempDirGuard::new("cordis-static-qval");
  let base = tmp.path();
  std::fs::write(base.join("app.js"), b"RAW_JS").unwrap();
  std::fs::write(base.join("app.js.br"), b"BR_JS").unwrap();
  std::fs::write(base.join("app.js.gz"), b"GZ_JS").unwrap();
  std::fs::write(base.join("only_br.js"), b"RAW_ONLY_BR").unwrap();
  std::fs::write(base.join("only_br.js.br"), b"BR_ONLY").unwrap();

  let ctx = Context::new();
  let fs = cordis_fs::Fs::new();
  let _mount = fs.mount("file:///", Arc::new(cordis_fs::LocalFs::new())).unwrap();
  ctx.provide(Arc::new(fs)).unwrap();

  let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;
  static_files::register(&ctx, StaticConfig { root: base.to_string_lossy().into_owned(), precompressed: true, fallthrough: false, ..StaticConfig::default() }).unwrap();

  // br;q=0, gzip;q=1 -> must serve .gz, NOT .br
  let r_gz = send(&server, TestRequest::get("/app.js").header("accept-encoding", "br;q=0, gzip;q=1")).await;
  assert_eq!(r_gz.status, 200);
  assert_eq!(r_gz.body(), b"GZ_JS");
  assert_eq!(r_gz.headers().get("content-encoding").as_deref(), Some("gzip"));

  // br;q=0, gzip;q=0 -> must serve uncompressed
  let r_raw = send(&server, TestRequest::get("/app.js").header("accept-encoding", "br;q=0, gzip;q=0")).await;
  assert_eq!(r_raw.status, 200);
  assert_eq!(r_raw.body(), b"RAW_JS");
  assert!(r_raw.headers().get("content-encoding").is_none());

  // br;q=0.5, gzip;q=1 -> prefers .gz when both exist
  let r_pref_gz = send(&server, TestRequest::get("/app.js").header("accept-encoding", "br;q=0.5, gzip;q=1")).await;
  assert_eq!(r_pref_gz.status, 200);
  assert_eq!(r_pref_gz.body(), b"GZ_JS");
  assert_eq!(r_pref_gz.headers().get("content-encoding").as_deref(), Some("gzip"));

  // br;q=0.5, gzip;q=1 on file with only .br -> falls back to .br
  let r_fallback_br = send(&server, TestRequest::get("/only_br.js").header("accept-encoding", "br;q=0.5, gzip;q=1")).await;
  assert_eq!(r_fallback_br.status, 200);
  assert_eq!(r_fallback_br.body(), b"BR_ONLY");
  assert_eq!(r_fallback_br.headers().get("content-encoding").as_deref(), Some("br"));

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(all(feature = "acl", feature = "forwarded"))]
#[test]
fn precompiled_acl_and_trust_proxy_matchers_and_serde_schemas() {
  use cordis_server::acl::{AclConfig, AllowedHosts};
  use cordis_server::forwarded::TrustProxyConfig;

  // AclConfig serde roundtrip + compiled matcher
  let acl_cfg = AclConfig {
    allowed_hosts: Some(AllowedHosts::List(vec!["api.example.com".into(), "*.svc.example.com.".into(), "[2001:0db8::1]:8443".into(), "127.0.0.1:3000".into()])),
    deny_hosts: vec!["admin.svc.example.com".into(), "*.blocked.svc.example.com".into()],
  };
  let acl_json = serde_json::to_string(&acl_cfg).unwrap();
  let acl_roundtrip: AclConfig = serde_json::from_str(&acl_json).unwrap();
  assert_eq!(acl_roundtrip, acl_cfg);

  let acl_matcher = acl_cfg.compile();
  assert!(acl_matcher.allows_host("API.EXAMPLE.COM:443"));
  assert!(acl_matcher.allows_host("api.example.com."));
  assert!(acl_matcher.allows_host("v1.svc.example.com"));
  assert!(acl_matcher.allows_host("[2001:db8::1]:443"));
  assert!(acl_matcher.allows_host("2001:db8::1"));
  assert!(acl_matcher.allows_host("127.0.0.1:8080"));
  assert!(!acl_matcher.allows_host("svc.example.com"));
  assert!(!acl_matcher.allows_host("admin.svc.example.com"));
  assert!(!acl_matcher.allows_host("x.blocked.svc.example.com"));
  assert!(!acl_matcher.allows_host("unlisted.example.com"));

  // TrustProxyConfig serde roundtrip + compiled matcher (loopback, linklocal, uniquelocal, IPv4/IPv6 CIDR)
  let tp_cfg = TrustProxyConfig::Ranges(vec!["LoopBack".into(), "linklocal".into(), "uniquelocal".into(), "2001:db8:abcd::/48".into()]);
  let tp_json = serde_json::to_string(&tp_cfg).unwrap();
  let tp_roundtrip: TrustProxyConfig = serde_json::from_str(&tp_json).unwrap();
  assert_eq!(tp_roundtrip, tp_cfg);

  let tp_matcher = tp_cfg.compile();
  // IPv4 loopback -> uniquelocal -> public client
  assert_eq!(tp_matcher.resolve_client_ip("127.0.0.1".parse().unwrap(), Some("198.51.100.7, 10.2.3.4, 172.16.0.9, 192.168.1.5"),), "198.51.100.7".parse::<IpAddr>().unwrap());
  // IPv6 loopback -> linklocal -> uniquelocal -> custom IPv6 CIDR -> public IPv6 client
  assert_eq!(tp_matcher.resolve_client_ip("::1".parse().unwrap(), Some("2606:2800:220:1::1, 2001:db8:abcd::5, fd12:3456::1, fe80::1"),), "2606:2800:220:1::1".parse::<IpAddr>().unwrap());
  // IPv4 linklocal proxy
  assert_eq!(tp_matcher.resolve_client_ip("169.254.10.20".parse().unwrap(), Some("203.0.113.42")), "203.0.113.42".parse::<IpAddr>().unwrap());
  // Untrusted peer ignores X-Forwarded-For
  assert_eq!(tp_matcher.resolve_client_ip("203.0.113.5".parse().unwrap(), Some("198.51.100.99")), "203.0.113.5".parse::<IpAddr>().unwrap());
}

#[tokio::test]
async fn live_payload_fast_path_and_route_matching_edge_cases() {
  use cordis_server::{BodyLimit, RouteOptions};

  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;

  server
    .get_async(&ctx, "/static/ping", |req, res| async move {
      let body = req.bytes().await?;
      assert!(body.is_empty());
      res.text("pong");
      Ok(())
    })
    .unwrap();

  server
    .post_async(&ctx, "/echo", |req, res| async move {
      let body = req.bytes().await?;
      res.bytes(body);
      Ok(())
    })
    .unwrap();

  server
    .on_with_options(&ctx, "POST", "/limited", RouteOptions::new().with_body_limit(BodyLimit::Bytes(8)), |req, res| async move {
      let body = req.bytes().await?;
      res.bytes(body);
      Ok(())
    })
    .unwrap();

  server
    .get_async(&ctx, "/users/:id/files/*path", |req, res| async move {
      let id = req.param("id").unwrap_or_default();
      let path = req.param("path").unwrap_or_default();
      let wc = req.params().wildcard.clone().unwrap_or_default();
      assert_eq!(path, wc);
      res.text(format!("{id}|{path}"));
      Ok(())
    })
    .unwrap();

  // Empty GET
  let r = send(&server, TestRequest::get("/static/ping")).await;
  assert_eq!(r.status, 200);
  assert_eq!(r.body(), b"pong");

  // Empty POST
  let r = send(&server, TestRequest::post("/echo").body(b"".as_slice())).await;
  assert_eq!(r.status, 200);
  assert!(r.body().is_empty());

  // Small single-chunk POST (buffered fast-path)
  let r = send(&server, TestRequest::post("/echo").body(b"hello-fast-path".as_slice())).await;
  assert_eq!(r.status, 200);
  assert_eq!(r.body(), b"hello-fast-path");

  // Body limit enforcement on buffered fast-path
  let r = send(&server, TestRequest::post("/limited").body(b"123456789".as_slice())).await;
  assert_eq!(r.status, 413);

  // Route matching with percent-encoded param and consecutive slashes in wildcard
  let r = send(&server, TestRequest::get("/users/alice%20smith/files/a//b%20c/d.txt")).await;
  assert_eq!(r.status, 200);
  assert_eq!(r.body(), b"alice smith|a/b c/d.txt");

  ctx.fiber().dispose().await.unwrap();
}
