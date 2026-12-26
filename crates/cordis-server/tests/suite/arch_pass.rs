#[cfg(feature = "compression")]
use std::time::Duration;

use cordis_server::http::cookie::CookieOptions;
#[cfg(all(feature = "tls", feature = "acl"))]
use cordis_server::middleware::acl::{self, AclConfig, AllowedHosts};
use cordis_server::{BodyLimit, CookieKey, CookieKeyRing, Headers, Request, RouteOptions, ServerConfig, VerifiedCookie, async_middleware};
#[cfg(feature = "compression")]
use cordis_server::{CompressionEncoding, RequestDecompressionConfig};
#[cfg(feature = "compression")]
use futures_util::StreamExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::common::{TestRequest, dispose, get_sync, in_mem, on_route_check, send, start_no_comp, start_with, timed};
#[cfg(all(feature = "tls", feature = "acl"))]
use crate::common::{run_h2_client, start_h2_server};

// ============================================================================
// 1. [P1] HTTP/2 :authority preservation for host ACL & Request host accessors
// ============================================================================

#[cfg(all(feature = "tls", feature = "acl"))]
#[tokio::test]
async fn h2_authority_preserved_for_host_acl_and_request_host_accessors() {
  let (ctx, server, cert_pem) = start_h2_server(|_| {}).await;
  let port = server.port();

  acl::register(&ctx, AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["localhost".into()])), deny_hosts: vec![] }).unwrap();

  get_sync(&server, &ctx, "/whoami", |req, res| {
    let host = req.header("host").unwrap_or_default().into_owned();
    let hdr_host = req.headers().get("host").unwrap_or("<missing>").to_owned();
    res.text(format!("{host}|{hdr_host}"));
    Ok(())
  });

  let (ok_status, ok_body, blocked_status) = run_h2_client(cert_pem, move |client| async move {
    let allowed = client.get(format!("https://localhost:{port}/whoami")).send().await.expect("h2 allowed request");
    let ok_status = allowed.status().as_u16();
    let ok_body = String::from_utf8(allowed.body().await.expect("h2 allowed body").to_vec()).unwrap();

    let blocked = client.get(format!("https://127.0.0.1:{port}/whoami")).send().await.expect("h2 blocked request");
    let blocked_status = blocked.status().as_u16();

    (ok_status, ok_body, blocked_status)
  })
  .await;

  assert_eq!(ok_status, 200);
  assert_eq!(ok_body, format!("localhost:{port}|localhost:{port}"));
  assert_eq!(blocked_status, 404, "disallowed :authority must be rejected by host ACL over HTTP/2");

  dispose(&ctx).await;
}

// ============================================================================
// 2. [P2] Bailed route override isolation (fallback & chained routes)
// ============================================================================

#[tokio::test]
async fn bailed_route_does_not_leak_body_limit_or_decompression_to_fallback_or_chain() {
  // Part A: Fallback isolation
  {
    let (ctx, srv) = start_with(|cfg| {
      cfg.compression = cordis_server::CompressionConfig::disabled();
      cfg.body_limit = BodyLimit::Bytes(48);
      #[cfg(feature = "compression")]
      {
        cfg.request_decompression = RequestDecompressionConfig { enabled: true, ..RequestDecompressionConfig::default() };
      }
    })
    .await;

    srv
      .on_with_options(&ctx, "POST", "/bail-to-fallback", RouteOptions::new().with_body_limit(BodyLimit::Bytes(1024)).with_request_decompression(false), |_req, res| async move {
        res.text("should-not-run");
        Ok(())
      })
      .unwrap();

    let _bail_guard = on_route_check(&ctx, |payload| {
      if payload.route.options.body_limit == Some(BodyLimit::Bytes(1024)) {
        return Ok(Some(true));
      }
      Ok(None)
    });

    srv
      .fallback(
        &ctx,
        async_middleware(|req, res, _next| async move {
          let body = req.body_bytes().await?;
          res.status(200).text(String::from_utf8_lossy(&body).into_owned());
          Ok(None)
        }),
      )
      .unwrap();

    // 128-byte payload must hit the server's 48-byte limit (413), NOT the bailed route's 1024-byte limit.
    let too_big = send(&srv, TestRequest::post("/bail-to-fallback").body(vec![b'x'; 128])).await;
    assert_eq!(too_big.status, 413, "bailed route body_limit must not leak to fallback");

    // 8-byte payload succeeds in fallback.
    let small = send(&srv, TestRequest::post("/bail-to-fallback").body(b"ok-small".to_vec())).await;
    assert_eq!((small.status, small.text().as_str()), (200, "ok-small"));

    // Request decompression override (false) on bailed route must not disable server's default (true) for fallback.
    #[cfg(feature = "compression")]
    {
      let gz = cordis_http::codec::compress_bytes(CompressionEncoding::Gzip, b"hello").unwrap();
      let decomp = send(&srv, TestRequest::post("/bail-to-fallback").header("content-encoding", "gzip").body(gz)).await;
      assert_eq!((decomp.status, decomp.text().as_str()), (200, "hello"));
    }

    dispose(&ctx).await;
  }

  // Part B: Chained routes isolation (first matching route bails, second matching route executes)
  {
    let (ctx, srv) = start_with(|cfg| {
      cfg.compression = cordis_server::CompressionConfig::disabled();
      cfg.body_limit = BodyLimit::Bytes(48);
      #[cfg(feature = "compression")]
      {
        cfg.request_decompression = RequestDecompressionConfig { enabled: true, ..RequestDecompressionConfig::default() };
      }
    })
    .await;

    srv
      .on_with_options(&ctx, "POST", "/chain", RouteOptions::new().with_body_limit(BodyLimit::Bytes(1024)).with_request_decompression(false), |_req, res| async move {
        res.text("first-should-bail");
        Ok(())
      })
      .unwrap();

    srv
      .on(&ctx, "POST", "/:seg", |req, res| async move {
        let body = req.body_bytes().await?;
        res.status(200).text(format!("second:{}", String::from_utf8_lossy(&body)));
        Ok(())
      })
      .unwrap();

    let _bail_guard = on_route_check(&ctx, |payload| {
      if payload.route.options.body_limit == Some(BodyLimit::Bytes(1024)) {
        return Ok(Some(true));
      }
      Ok(None)
    });

    // 128-byte payload must hit the server's 48-byte limit in the second route (413).
    let too_big = send(&srv, TestRequest::post("/chain").body(vec![b'y'; 128])).await;
    assert_eq!(too_big.status, 413, "bailed first route body_limit must not leak to next chained route");

    // 5-byte payload succeeds in the second route.
    let small = send(&srv, TestRequest::post("/chain").body(b"hello".to_vec())).await;
    assert_eq!((small.status, small.text().as_str()), (200, "second:hello"));

    // Request decompression override (false) on bailed first route must not leak to second route.
    #[cfg(feature = "compression")]
    {
      let gz = cordis_http::codec::compress_bytes(CompressionEncoding::Gzip, b"world").unwrap();
      let decomp = send(&srv, TestRequest::post("/chain").header("content-encoding", "gzip").body(gz)).await;
      assert_eq!((decomp.status, decomp.text().as_str()), (200, "second:world"));
    }

    dispose(&ctx).await;
  }

  // Part C: Chained route calling next() restores body_limit and request_decompression when inner route returns Ok(None).
  {
    let (ctx, srv) = start_with(|cfg| {
      cfg.compression = cordis_server::CompressionConfig::disabled();
      cfg.body_limit = BodyLimit::Bytes(48);
      #[cfg(feature = "compression")]
      {
        cfg.request_decompression = RequestDecompressionConfig { enabled: true, ..RequestDecompressionConfig::default() };
      }
    })
    .await;

    srv
      .post(
        &ctx,
        "/chain-restore",
        async_middleware(|req, res, next| async move {
          let _ = next().await?;
          if !res.is_finalized() {
            let body = req.body_bytes().await?;
            res.status(200).text(format!("outer:{}", String::from_utf8_lossy(&body)));
          }
          Ok(None)
        }),
        RouteOptions::new().with_body_limit(BodyLimit::Bytes(256)).with_request_decompression(true),
      )
      .unwrap();

    srv.post(&ctx, "/:seg", async_middleware(|_req, _res, _next| async move { Ok(None) }), RouteOptions::new().with_body_limit(BodyLimit::Bytes(8)).with_request_decompression(false)).unwrap();

    // 128-byte payload succeeds in outer route (256-byte limit), proving inner route's 8-byte limit did not leak back.
    let ok_big = send(&srv, TestRequest::post("/chain-restore").body(vec![b'z'; 128])).await;
    assert_eq!(ok_big.status, 200, "inner route body_limit must restore to outer route after next() returns");
    assert_eq!(ok_big.text().len(), "outer:".len() + 128);

    // Gzip payload decompresses in outer route (request_decompression=true), proving inner route's false did not leak back.
    #[cfg(feature = "compression")]
    {
      let gz = cordis_http::codec::compress_bytes(CompressionEncoding::Gzip, b"restored").unwrap();
      let decomp = send(&srv, TestRequest::post("/chain-restore").header("content-encoding", "gzip").body(gz)).await;
      assert_eq!((decomp.status, decomp.text().as_str()), (200, "outer:restored"));
    }

    dispose(&ctx).await;
  }
}

// ============================================================================
// 3. [P2] RFC 9110 multi-token Connection header parsing
// ============================================================================

#[tokio::test]
async fn multi_token_connection_close_closes_tcp_connection() {
  let (ctx, srv) = start_no_comp().await;
  let port = srv.port();

  get_sync(&srv, &ctx, "/close-second", |_req, res| {
    res.set_header("connection", "foo, close");
    res.text("bye1");
    Ok(())
  });
  get_sync(&srv, &ctx, "/close-first", |_req, res| {
    res.set_header("connection", "Close, keep-alive");
    res.text("bye2");
    Ok(())
  });
  get_sync(&srv, &ctx, "/keep", |_req, res| {
    res.set_header("connection", "foo, bar");
    res.text("stay");
    Ok(())
  });

  for (path, expected_body) in [("/close-second", "bye1"), ("/close-first", "bye2")] {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).await.expect("connect tcp");
    let raw_req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    stream.write_all(raw_req.as_bytes()).await.unwrap();

    let mut buf = Vec::new();
    timed(stream.read_to_end(&mut buf), &format!("server must close TCP connection for {path}")).await.unwrap();
    let resp = String::from_utf8_lossy(&buf);
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "unexpected response for {path}: {resp}");
    assert!(resp.ends_with(expected_body), "unexpected body for {path}: {resp}");
  }

  // Non-close multi-token Connection header keeps the HTTP/1.1 connection open for reuse.
  let mut stream = TcpStream::connect(("127.0.0.1", port)).await.expect("connect keep-alive tcp");
  for _ in 0..2 {
    let raw_req = format!("GET /keep HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n");
    stream.write_all(raw_req.as_bytes()).await.unwrap();
    let mut buf = Vec::new();
    let mut tmp = [0u8; 512];
    timed(
      async {
        loop {
          let n = stream.read(&mut tmp).await.unwrap();
          assert!(n > 0, "keep-alive connection closed unexpectedly");
          buf.extend_from_slice(&tmp[..n]);
          if buf.ends_with(b"stay") {
            break;
          }
        }
      },
      "read keep-alive response",
    )
    .await;
    let resp = String::from_utf8_lossy(&buf);
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "unexpected keep-alive response: {resp}");
  }

  dispose(&ctx).await;
}

// ============================================================================
// 4. [P2] Built-in signed cookies with multi-key rotation
// ============================================================================

#[tokio::test]
async fn signed_cookies_roundtrip_tamper_resistance_and_key_rotation() {
  let k1 = CookieKey::from_secret(b"signing-key-v1-super-secret");
  let k2 = CookieKey::from_bytes([0xA5u8; 32]);
  let k3 = CookieKey::from_secret(b"signing-key-v3-unrelated");

  // Debug output must redact key material.
  let k1_dbg = format!("{k1:?}");
  assert!(k1_dbg.contains("[REDACTED]"), "CookieKey Debug must be redacted: {k1_dbg}");
  let ring_dbg = format!("{:?}", CookieKeyRing::new(k2.clone()).with_fallback(k1.clone()));
  assert!(ring_dbg.contains("[REDACTED]"), "CookieKeyRing Debug must be redacted: {ring_dbg}");

  let ring_v1 = CookieKeyRing::new(k1.clone());
  let ring_v2_rot = CookieKeyRing::new(k2.clone()).with_fallback(k1.clone());
  let ring_v3_only = CookieKeyRing::new(k3);

  let (ctx, srv) = start_no_comp().await;
  let ring_issue = ring_v1.clone();
  get_sync(&srv, &ctx, "/issue", move |_req, res| {
    res.set_signed_cookie("sid", "user.42.admin", &CookieOptions { http_only: true, ..CookieOptions::default() }, &ring_issue)?;
    res.text("issued");
    Ok(())
  });

  let r_v1 = ring_v1.clone();
  let r_rot = ring_v2_rot.clone();
  let r_v3 = ring_v3_only.clone();
  get_sync(&srv, &ctx, "/verify", move |req, res| {
    let s1 = req.signed_cookie("sid", &r_v1).map(str::to_owned);
    let v1 = req.signed_cookie_verified("sid", &r_v1).map(|v| (v.value.to_owned(), v.rotated));
    let v2 = req.signed_cookie_verified("sid", &r_rot).map(|v| (v.value.to_owned(), v.rotated));
    let v3 = req.signed_cookie_verified("sid", &r_v3).map(|v| (v.value.to_owned(), v.rotated));
    let other = req.signed_cookie("other", &r_v1).map(str::to_owned);
    res.text(format!("{s1:?}|{v1:?}|{v2:?}|{v3:?}|{other:?}"));
    Ok(())
  });

  let issued = send(&srv, TestRequest::get("/issue")).await;
  assert_eq!(issued.status, 200);
  let set_cookie = issued.header("set-cookie").expect("set-cookie header");
  let raw_pair = set_cookie.split(';').next().unwrap();
  let signed_val = raw_pair.strip_prefix("sid=").expect("sid= prefix");
  assert!(signed_val.starts_with("user.42.admin."), "signed cookie must preserve value with dots: {signed_val}");

  // Valid cookie: verified by v1 (rotated=false), verified by v2+v1 fallback (rotated=true), rejected by v3.
  let ok = send(&srv, TestRequest::get("/verify").header("cookie", raw_pair)).await;
  assert_eq!(ok.text(), r#"Some("user.42.admin")|Some(("user.42.admin", false))|Some(("user.42.admin", true))|None|None"#);

  // Cross-cookie name substitution: same signed token under a different cookie name MUST fail.
  let swapped = send(&srv, TestRequest::get("/verify").header("cookie", format!("other={signed_val}"))).await;
  assert_eq!(swapped.text(), "None|None|None|None|None");

  // Tampered value: flip one byte in the payload.
  let tampered_val = signed_val.replacen("42", "43", 1);
  let bad_val = send(&srv, TestRequest::get("/verify").header("cookie", format!("sid={tampered_val}"))).await;
  assert_eq!(bad_val.text(), "None|None|None|None|None");

  // Tampered tag: flip the last hex char.
  let mut tampered_tag = signed_val.to_owned();
  let last = tampered_tag.pop().unwrap();
  tampered_tag.push(if last == '0' { '1' } else { '0' });
  let bad_tag = send(&srv, TestRequest::get("/verify").header("cookie", format!("sid={tampered_tag}"))).await;
  assert_eq!(bad_tag.text(), "None|None|None|None|None");

  // Malformed values: no separator, short tag, non-hex tag.
  for malformed in ["nodot", "val.abcd", &format!("val.{}", "z".repeat(64))] {
    let bad = send(&srv, TestRequest::get("/verify").header("cookie", format!("sid={malformed}"))).await;
    assert_eq!(bad.text(), "None|None|None|None|None", "malformed={malformed}");
  }

  // Re-signed with primary k2 -> rotated == false on ring_v2_rot.
  let signed_v2 = cordis_server::http::cookie::sign_cookie_value("sid", "user.42.admin", &ring_v2_rot);
  assert_eq!(cordis_server::http::cookie::verify_cookie_value("sid", &signed_v2, &ring_v2_rot), Some(VerifiedCookie { value: "user.42.admin", rotated: false }));

  dispose(&ctx).await;
}

// ============================================================================
// 5. [P2] Output-budget decompression offloading & streaming Request::stream()
// ============================================================================

#[cfg(feature = "compression")]
#[tokio::test]
async fn request_stream_decompresses_incrementally_before_eof_and_enforces_limits() {
  // Part A: Real chunked HTTP/1.1 POST over TCP with two concatenated gzip members.
  // The handler notifies us as soon as it receives the first decompressed chunk BEFORE
  // the client sends the second gzip member or terminating 0-length chunk!
  let (ctx, srv) = start_with(|c| {
    c.compression = cordis_server::CompressionConfig::disabled();
    c.request_decompression = RequestDecompressionConfig { enabled: true, ..RequestDecompressionConfig::default() };
  })
  .await;
  let port = srv.port();

  let (first_seen_tx, first_seen_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
  let first_seen_tx = std::sync::Arc::new(std::sync::Mutex::new(Some(first_seen_tx)));
  let part1 = b"first-incremental-gzip-member-before-eof!";
  let part2 = b"second-incremental-gzip-member-at-eof!";
  let part1_len = part1.len();

  srv
    .on(&ctx, "POST", "/inc-stream", move |req, res| {
      let tx_slot = std::sync::Arc::clone(&first_seen_tx);
      async move {
        let mut st = req.stream().await?;
        let mut all = Vec::new();
        while let Some(chunk) = st.next().await {
          all.extend_from_slice(&chunk?);
          if all.len() >= part1_len
            && let Some(tx) = tx_slot.lock().unwrap().take()
          {
            let _ = tx.send(all.clone());
          }
        }
        res.bytes(all);
        Ok(())
      }
    })
    .unwrap();

  let gz1 = cordis_http::codec::compress_bytes(CompressionEncoding::Gzip, part1).unwrap();
  let gz2 = cordis_http::codec::compress_bytes(CompressionEncoding::Gzip, part2).unwrap();

  let mut tcp = TcpStream::connect(("127.0.0.1", port)).await.expect("connect tcp");
  let head = format!("POST /inc-stream HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
  tcp.write_all(head.as_bytes()).await.unwrap();
  let chunk1 = format!("{:x}\r\n", gz1.len());
  tcp.write_all(chunk1.as_bytes()).await.unwrap();
  tcp.write_all(&gz1).await.unwrap();
  tcp.write_all(b"\r\n").await.unwrap();
  tcp.flush().await.unwrap();

  // Handler MUST yield part1 from req.stream() BEFORE chunk2 or EOF is sent!
  let got_before_eof = timed(first_seen_rx, "streaming decompression must yield chunks before EOF").await.unwrap();
  assert_eq!(got_before_eof.as_slice(), part1);

  // Now send the second gzip member and terminating chunk.
  let chunk2 = format!("{:x}\r\n", gz2.len());
  tcp.write_all(chunk2.as_bytes()).await.unwrap();
  tcp.write_all(&gz2).await.unwrap();
  tcp.write_all(b"\r\n0\r\n\r\n").await.unwrap();
  tcp.flush().await.unwrap();

  let mut resp = Vec::new();
  timed(tcp.read_to_end(&mut resp), "read final streaming response").await.unwrap();
  let split = resp.windows(4).position(|w| w == b"\r\n\r\n").expect("http header separator") + 4;
  let mut expected = part1.to_vec();
  expected.extend_from_slice(part2);
  assert_eq!(&resp[split..], expected.as_slice());

  dispose(&ctx).await;

  // Part B: BodyLimit enforced on streaming decompression.
  let (ctx_lim, srv_lim) = start_with(|c| {
    c.compression = cordis_server::CompressionConfig::disabled();
    c.body_limit = BodyLimit::Bytes(1024);
    c.request_decompression = RequestDecompressionConfig { enabled: true, ..RequestDecompressionConfig::default() };
  })
  .await;
  srv_lim
    .on(&ctx_lim, "POST", "/lim", |req, res| async move {
      let mut st = req.stream().await?;
      let mut out = Vec::new();
      while let Some(c) = st.next().await {
        out.extend_from_slice(&c?);
      }
      res.bytes(out);
      Ok(())
    })
    .unwrap();
  let big_gz = cordis_http::codec::compress_bytes(CompressionEncoding::Gzip, &vec![b'A'; 8192]).unwrap();
  let lim_resp = send(&srv_lim, TestRequest::post("/lim").header("content-encoding", "gzip").body(big_gz)).await;
  assert_eq!(lim_resp.status, 413, "stream decompression must enforce BodyLimit");
  dispose(&ctx_lim).await;

  // Part C: Max decompression ratio enforced on streaming decompression.
  let (ctx_rat, srv_rat) = start_with(|c| {
    c.compression = cordis_server::CompressionConfig::disabled();
    c.body_limit = BodyLimit::Unlimited;
    c.request_decompression = RequestDecompressionConfig { enabled: true, max_decompression_ratio: 5, ..RequestDecompressionConfig::default() };
  })
  .await;
  srv_rat
    .on(&ctx_rat, "POST", "/ratio", |req, res| async move {
      let mut st = req.stream().await?;
      let mut out = Vec::new();
      while let Some(c) = st.next().await {
        out.extend_from_slice(&c?);
      }
      res.bytes(out);
      Ok(())
    })
    .unwrap();
  let bomb_gz = cordis_http::codec::compress_bytes(CompressionEncoding::Gzip, &vec![0u8; 128 * 1024]).unwrap();
  assert!(bomb_gz.len() < 4096, "bomb wire size should be tiny: {}", bomb_gz.len());
  let ratio_resp = send(&srv_rat, TestRequest::post("/ratio").header("content-encoding", "gzip").body(bomb_gz)).await;
  assert_eq!(ratio_resp.status, 413, "stream decompression must enforce max_decompression_ratio");
  dispose(&ctx_rat).await;
}

#[cfg(feature = "compression")]
#[test]
fn small_wire_high_ratio_decompression_offloads_to_blocking_pool_via_output_budget() {
  let rt = tokio::runtime::Builder::new_current_thread().max_blocking_threads(1).enable_all().build().unwrap();
  rt.block_on(async {
    let (ctx, srv) = in_mem(ServerConfig {
      body_limit: BodyLimit::Unlimited,
      request_decompression: RequestDecompressionConfig { enabled: true, max_decompression_ratio: 0, ..RequestDecompressionConfig::default() },
      ..ServerConfig::default()
    });
    srv
      .on(&ctx, "POST", "/offload", |req, res| async move {
        let body = req.body_bytes().await?;
        res.bytes(body);
        Ok(())
      })
      .unwrap();

    // 256 KiB of zeros compresses to < 1 KiB (well below 8 KiB wire threshold)
    // but exceeds the 64 KiB inline output budget, so it MUST offload to spawn_blocking.
    let payload = vec![0u8; 256 * 1024];
    for enc in [CompressionEncoding::Gzip, CompressionEncoding::Zstd, CompressionEncoding::Br] {
      let compressed = cordis_http::codec::compress_bytes(enc, &payload).unwrap();
      assert!(compressed.len() < 8 * 1024, "{enc:?} wire size {} must be < 8 KiB", compressed.len());

      let mut hdrs = Headers::new();
      hdrs.set("content-encoding", enc.as_str());
      let req = Request::new("POST", "/offload", hdrs, Some(compressed), BodyLimit::Unlimited);

      // Occupy the single blocking thread.
      let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
      let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
      let blocker = tokio::task::spawn_blocking(move || {
        entered_tx.send(()).expect("notify blocking pool entry");
        release_rx.recv_timeout(Duration::from_secs(5)).expect("blocking pool release signal");
      });
      timed(entered_rx, "blocking pool occupier did not start").await.unwrap();

      let mut fut = Box::pin(srv.inject(req));
      let first_poll = futures_util::future::poll_fn(|cx| std::task::Poll::Ready(fut.as_mut().poll(cx))).await;
      assert!(first_poll.is_pending(), "{enc:?} small-wire >64 KiB output must offload to spawn_blocking");

      release_tx.send(()).unwrap();
      timed(blocker, "blocking pool occupier did not finish").await.unwrap();
      let resp = timed(fut, "offloaded decompression did not finish").await;
      assert_eq!(resp.status, 200);
      let body = resp.body_bytes().expect("decompressed response body");
      assert_eq!(body.len(), payload.len());
      assert_eq!(body, payload.as_slice());
    }

    dispose(&ctx).await;
  });
}

// ============================================================================
// 7. [P2] ISO 29119 boundary tests for InlineMap and Headers spill thresholds
// ============================================================================

#[test]
fn iso_29119_inline_map_and_headers_spill_boundary_matrix() {
  // Part A: cordis_integrity::InlineMap<String, String, 8> across 0, 1, 7, 8 (inline), 9 (spill), removals.
  let mut map: cordis_integrity::InlineMap<String, String, 8> = cordis_integrity::InlineMap::new();
  assert!(map.is_empty());
  assert_eq!(map.len(), 0);
  assert!(!map.is_spilled());
  assert_eq!(map.get("k0"), None);
  assert_eq!(map.remove("k0"), None);
  assert_eq!(map.iter().count(), 0);

  // Fill up to exact inline capacity N = 8.
  for i in 0..8 {
    assert_eq!(map.insert(format!("k{i}"), format!("v{i}")), None);
    assert_eq!(map.len(), i + 1);
    assert!(!map.is_spilled(), "InlineMap must remain inline at len={}", i + 1);
  }
  // Updating an existing key at exact capacity N = 8 must NOT spill.
  assert_eq!(map.insert("k7".into(), "v7-updated".into()), Some("v7".into()));
  assert_eq!(map.len(), 8);
  assert!(!map.is_spilled(), "updating existing key at N=8 must not spill");
  assert_eq!(map.get("k7").map(String::as_str), Some("v7-updated"));
  assert_eq!(map.iter().count(), 8);

  // Inserting the (N + 1)th distinct key triggers heap spill.
  assert_eq!(map.insert("k8".into(), "v8".into()), None);
  assert_eq!(map.len(), 9);
  assert!(map.is_spilled(), "InlineMap must spill at N+1=9");
  for i in 0..9 {
    let expected = if i == 7 { "v7-updated".to_owned() } else { format!("v{i}") };
    assert_eq!(map.get(&format!("k{i}")).map(String::as_str), Some(expected.as_str()));
  }
  assert_eq!(map.iter().count(), 9);

  // Update and remove across the boundary back to empty.
  assert_eq!(map.insert("k8".into(), "v8-updated".into()), Some("v8".into()));
  assert_eq!(map.get("k8").map(String::as_str), Some("v8-updated"));
  for i in 0..9 {
    assert!(map.remove(&format!("k{i}")).is_some());
    assert_eq!(map.get(&format!("k{i}")), None);
    assert_eq!(map.len(), 8 - i);
  }
  assert!(map.is_empty());
  assert_eq!(map.iter().count(), 0);

  // Part B: cordis_server::Headers across 0, 1, 7, 8, 9, 16, 17, 24 headers.
  let mut headers = Headers::new();
  assert!(headers.is_empty());
  assert_eq!(headers.len(), 0);
  assert_eq!(headers.get("x-missing"), None);

  let checkpoints = [1usize, 7, 8, 9, 16, 17, 24];
  let mut inserted = 0usize;
  for &target in &checkpoints {
    while inserted < target {
      headers.set(format!("X-Boundary-{inserted}"), format!("val-{inserted}"));
      inserted += 1;
    }
    assert_eq!(headers.len(), target);
    assert_eq!(headers.iter().count(), target);
    for i in 0..target {
      let lower = format!("x-boundary-{i}");
      let upper = format!("X-BOUNDARY-{i}");
      assert!(headers.has(&lower));
      assert_eq!(headers.get(&lower), Some(format!("val-{i}").as_str()));
      assert_eq!(headers.get(&upper), Some(format!("val-{i}").as_str()));
    }
  }

  // Multi-value append & overwrite & removal at spilled size.
  headers.append("x-boundary-8", "extra-8");
  assert_eq!(headers.get_all("x-boundary-8"), vec!["val-8", "extra-8"]);
  headers.set("x-boundary-8", "replaced-8");
  assert_eq!(headers.get("x-boundary-8"), Some("replaced-8"));
  assert_eq!(headers.get_all("x-boundary-8").len(), 1);

  for i in 0..24 {
    headers.remove(&format!("x-boundary-{i}"));
    assert!(!headers.has(&format!("x-boundary-{i}")));
  }
  assert!(headers.is_empty());
  assert_eq!(headers.len(), 0);
}
