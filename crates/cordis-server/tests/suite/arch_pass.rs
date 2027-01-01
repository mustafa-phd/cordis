#[cfg(feature = "compression")]
use std::time::Duration;

use cordis_server::http::cookie::CookieOptions;
#[cfg(all(feature = "tls", feature = "acl"))]
use cordis_server::middleware::acl::{self, AclConfig, AllowedHosts};
use cordis_server::{BodyLimit, CookieKey, CookieKeyRing, Headers, RouteOptions, ServerConfig, VerifiedCookie, async_middleware};
#[cfg(feature = "compression")]
use cordis_server::{CompressionEncoding, Request, RequestDecompressionConfig};
#[cfg(feature = "compression")]
use futures_util::StreamExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::common::{TestRequest, dispose, get_sync, on_route_check, open_raw, read_keep_alive_response, send, start_no_comp, start_with, timed};
#[cfg(feature = "compression")]
use crate::common::{echo_stream_route, in_mem};
#[cfg(all(feature = "tls", feature = "acl"))]
use crate::common::{run_h2_client, start_h2_server};

#[cfg(all(feature = "tls", feature = "acl"))]
#[tokio::test]
async fn h2_authority_preserved_for_host_acl_and_request_host_accessors() {
  let (ctx, server, cert_pem) = start_h2_server(|_| {}).await;
  let port = server.port();
  acl::register(&ctx, AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["localhost".into()])), deny_hosts: vec!["127.0.0.1".into()] }).unwrap();
  get_sync(&server, &ctx, "/whoami", |req, res| {
    res.text(format!("{}|{}", req.header("host").unwrap_or_default(), req.headers().get("host").unwrap_or("<missing>")));
    Ok(())
  });
  let (ok_status, ok_body, blocked_status) = run_h2_client(cert_pem, move |client| async move {
    let allowed = client.get(format!("https://localhost:{port}/whoami")).send().await.expect("h2 allowed request");
    let blocked = client.get(format!("https://127.0.0.1:{port}/whoami")).send().await.expect("h2 blocked request");
    (allowed.status().as_u16(), String::from_utf8(allowed.body().await.expect("h2 allowed body").to_vec()).unwrap(), blocked.status().as_u16())
  })
  .await;
  assert_eq!((ok_status, ok_body.as_str(), blocked_status), (200, format!("localhost:{port}|localhost:{port}").as_str(), 404));
  dispose(&ctx).await;
}

#[tokio::test]
async fn http1_and_http2_authority_and_host_validation_rejects_conflicts_and_duplicates() {
  let (ctx, server) = start_no_comp().await;
  let port = server.port();
  get_sync(&server, &ctx, "/ok", |req, res| {
    res.text(req.header("host").unwrap_or_default().into_owned());
    Ok(())
  });

  // HTTP/1.1: absolute-form URI authority differing from Host -> 400 Bad Request.
  for wire in [
    format!("GET http://evil.example:{port}/ok HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n"),
    format!("GET /ok HTTP/1.1\r\nHost: localhost:{port}\r\nHost: evil.example:{port}\r\nConnection: close\r\n\r\n"),
    format!("GET /ok HTTP/1.1\r\nHost: localhost:{port}\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n"),
    "GET /ok HTTP/1.1\r\nHost: user@localhost\r\nConnection: close\r\n\r\n".to_owned(),
    "GET /ok HTTP/1.1\r\nHost: bad/host\r\nConnection: close\r\n\r\n".to_owned(),
  ] {
    let mut sock = open_raw(&server, wire.as_bytes()).await;
    let mut raw = Vec::new();
    sock.read_to_end(&mut raw).await.unwrap();
    let head = String::from_utf8_lossy(&raw);
    assert!(head.starts_with("HTTP/1.1 400 "), "expected 400 for wire={wire:?}, got: {head:?}");
  }

  // HTTP/1.1: matching absolute-form URI authority and Host (differing ASCII case) -> 200 OK.
  let matching = format!("GET http://LOCALHOST:{port}/ok HTTP/1.1\r\nHost: localhost:{port}\r\nConnection: close\r\n\r\n");
  let mut sock = open_raw(&server, matching.as_bytes()).await;
  let mut raw = Vec::new();
  sock.read_to_end(&mut raw).await.unwrap();
  let text = String::from_utf8_lossy(&raw);
  assert!(text.starts_with("HTTP/1.1 200 "), "expected 200 for case-insensitive match, got: {text:?}");
  dispose(&ctx).await;

  // HTTP/2: conflicting :authority vs Host, duplicate Host, userinfo in :authority, and case-insensitive match with ACL.
  #[cfg(all(feature = "tls", feature = "acl"))]
  {
    let (ctx, server, cert_pem) = start_h2_server(|_| {}).await;
    let port = server.port();
    acl::register(&ctx, AclConfig { allowed_hosts: Some(AllowedHosts::List(vec!["localhost".into()])), deny_hosts: vec![] }).unwrap();
    get_sync(&server, &ctx, "/check", |req, res| {
      res.text(req.header("host").unwrap_or_default().into_owned());
      Ok(())
    });
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::spawn(move || {
      ntex::rt::System::new("h2-raw-auth-test", ntex::rt::DefaultRuntime).block_on(async move {
        let rcfg = cordis_http::build_rustls_client_config(&cordis_http::HttpTlsConfig::new().with_custom_ca_pem(cert_pem), vec![b"h2".to_vec()]).unwrap();
        let connector = ntex::service::Pipeline::new(ntex::SharedCfg::new("h2-raw").build(), ntex::tls::rustls::TlsConnector::from(rcfg));
        let send_h2 = |authority: String, extra_headers: Vec<(&'static str, String)>| {
          let connector = &connector;
          async move {
            let io = connector.call(ntex::connect::Connect::new(format!("localhost:{port}"))).await.expect("tls connect");
            let mut hpack = Vec::new();
            let push_hdr = |buf: &mut Vec<u8>, name: &[u8], val: &[u8]| {
              buf.push(0x00); // Literal Header Field without Indexing - New Name
              buf.push(name.len() as u8);
              buf.extend_from_slice(name);
              buf.push(val.len() as u8);
              buf.extend_from_slice(val);
            };
            push_hdr(&mut hpack, b":method", b"GET");
            push_hdr(&mut hpack, b":scheme", b"https");
            push_hdr(&mut hpack, b":path", b"/check");
            push_hdr(&mut hpack, b":authority", authority.as_bytes());
            for (k, v) in &extra_headers {
              push_hdr(&mut hpack, k.as_bytes(), v.as_bytes());
            }
            let mut wire = Vec::with_capacity(24 + 9 + 9 + hpack.len());
            wire.extend_from_slice(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
            wire.extend_from_slice(&[0, 0, 0, 0x04, 0x00, 0, 0, 0, 0]); // empty SETTINGS
            let len = hpack.len() as u32;
            wire.extend_from_slice(&[(len >> 16) as u8, (len >> 8) as u8, len as u8, 0x01, 0x05, 0, 0, 0, 1]); // HEADERS END_STREAM|END_HEADERS stream=1
            wire.extend_from_slice(&hpack);
            io.send(ntex::util::Bytes::from(wire), &ntex::codec::BytesCodec).await.expect("send h2 frames");
            let mut buf = Vec::new();
            while let Ok(Some(chunk)) = io.recv(&ntex::codec::BytesCodec).await {
              buf.extend_from_slice(&chunk);
              let mut pos = 0usize;
              while pos + 9 <= buf.len() {
                let flen = ((buf[pos] as usize) << 16) | ((buf[pos + 1] as usize) << 8) | (buf[pos + 2] as usize);
                if pos + 9 + flen > buf.len() {
                  break;
                }
                let ftype = buf[pos + 3];
                let sid = u32::from_be_bytes([buf[pos + 5] & 0x7f, buf[pos + 6], buf[pos + 7], buf[pos + 8]]);
                let payload = &buf[pos + 9..pos + 9 + flen];
                if ftype == 0x01 && sid == 1 && !payload.is_empty() {
                  return match payload[0] {
                    0x88 => 200,
                    0x8c => 400,
                    0x8d => 404,
                    0x8e => 500,
                    other => panic!("unexpected hpack status byte: {other:#x} (payload={payload:?})"),
                  };
                }
                pos += 9 + flen;
              }
              buf.drain(..pos);
            }
            0u16
          }
        };

        let mismatch = send_h2(format!("localhost:{port}"), vec![("host", format!("evil.example:{port}"))]).await;
        let dup = send_h2(format!("localhost:{port}"), vec![("host", format!("localhost:{port}")), ("host", format!("localhost:{port}"))]).await;
        let userinfo = send_h2(format!("user@localhost:{port}"), vec![]).await;
        let case_ok = send_h2(format!("localhost:{port}"), vec![("host", format!("LOCALHOST:{port}"))]).await;
        let _ = tx.send((mismatch, dup, userinfo, case_ok));
      });
    });
    let (mismatch_status, dup_status, userinfo_status, case_ok_status) = rx.await.expect("h2 raw test result");
    assert_eq!((mismatch_status, dup_status, userinfo_status, case_ok_status), (400, 400, 400, 200));
    dispose(&ctx).await;
  }
}

#[tokio::test]
async fn bailed_route_does_not_leak_body_limit_or_decompression_to_fallback_or_chain() {
  let cfg_base = |cfg: &mut ServerConfig| {
    cfg.compression = cordis_server::CompressionConfig::disabled();
    cfg.body_limit = BodyLimit::Bytes(48);
    #[cfg(feature = "compression")]
    {
      cfg.request_decompression = RequestDecompressionConfig { enabled: true, ..RequestDecompressionConfig::default() };
    }
  };
  let bail_1024 = |ctx: &cordis_core::Context| on_route_check(ctx, |p| Ok((p.route.options.body_limit == Some(BodyLimit::Bytes(1024))).then_some(true)));

  // Part A (fallback) & Part B (chained route): bailed route's overrides must not leak.
  for (is_fallback, path, pfx) in [(true, "/bail-to-fallback", ""), (false, "/chain", "second:")] {
    let (ctx, srv) = start_with(cfg_base).await;
    srv
      .on_with_options(&ctx, "POST", path, RouteOptions::new().with_body_limit(BodyLimit::Bytes(1024)).with_request_decompression(false), |_, res| async move {
        res.text("should-not-run");
        Ok(())
      })
      .unwrap();
    let _g = bail_1024(&ctx);
    if is_fallback {
      srv
        .fallback(
          &ctx,
          async_middleware(|req, res, _| async move {
            res.status(200).text(String::from_utf8_lossy(&req.body_bytes().await?).into_owned());
            Ok(None)
          }),
        )
        .unwrap();
    } else {
      srv
        .on(&ctx, "POST", "/:seg", |req, res| async move {
          res.status(200).text(format!("second:{}", String::from_utf8_lossy(&req.body_bytes().await?)));
          Ok(())
        })
        .unwrap();
    }
    assert_eq!(send(&srv, TestRequest::post(path).body(vec![b'x'; 128])).await.status, 413);
    let small = send(&srv, TestRequest::post(path).body(b"hello".to_vec())).await;
    assert_eq!((small.status, small.text()), (200, format!("{pfx}hello")));
    #[cfg(feature = "compression")]
    {
      let gz = cordis_http::codec::compress_bytes(CompressionEncoding::Gzip, b"world").unwrap();
      let decomp = send(&srv, TestRequest::post(path).header("content-encoding", "gzip").body(gz)).await;
      assert_eq!((decomp.status, decomp.text()), (200, format!("{pfx}world")));
    }
    dispose(&ctx).await;
  }

  // Part C: inner route calling next() restores outer route's body_limit & decompression.
  let (ctx, srv) = start_with(cfg_base).await;
  srv
    .post(
      &ctx,
      "/chain-restore",
      async_middleware(|req, res, next| async move {
        let _ = next.run().await?;
        if !res.is_finalized() {
          res.status(200).text(format!("outer:{}", String::from_utf8_lossy(&req.body_bytes().await?)));
        }
        Ok(None)
      }),
      RouteOptions::new().with_body_limit(BodyLimit::Bytes(256)).with_request_decompression(true),
    )
    .unwrap();
  srv.post(&ctx, "/:seg", async_middleware(|_, _, _| async move { Ok(None) }), RouteOptions::new().with_body_limit(BodyLimit::Bytes(8)).with_request_decompression(false)).unwrap();
  let ok_big = send(&srv, TestRequest::post("/chain-restore").body(vec![b'z'; 128])).await;
  assert_eq!((ok_big.status, ok_big.text().len()), (200, "outer:".len() + 128));
  #[cfg(feature = "compression")]
  {
    let gz = cordis_http::codec::compress_bytes(CompressionEncoding::Gzip, b"restored").unwrap();
    let decomp = send(&srv, TestRequest::post("/chain-restore").header("content-encoding", "gzip").body(gz)).await;
    assert_eq!((decomp.status, decomp.text().as_str()), (200, "outer:restored"));
  }
  dispose(&ctx).await;
}

#[tokio::test]
async fn multi_token_connection_close_closes_tcp_connection() {
  let (ctx, srv) = start_no_comp().await;
  let port = srv.port();
  for (path, conn, body) in [("/close-second", "foo, close", "bye1"), ("/close-first", "Close, keep-alive", "bye2"), ("/keep", "foo, bar", "stay")] {
    get_sync(&srv, &ctx, path, move |_, res| {
      res.set_header("connection", conn).text(body);
      Ok(())
    });
  }
  for (path, expected_body) in [("/close-second", "bye1"), ("/close-first", "bye2")] {
    let mut stream = open_raw(&srv, format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes()).await;
    let mut buf = Vec::new();
    timed(stream.read_to_end(&mut buf), &format!("server must close TCP for {path}")).await.unwrap();
    let resp = String::from_utf8_lossy(&buf);
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n") && resp.ends_with(expected_body), "{path}: {resp}");
  }
  let mut stream = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
  for _ in 0..2 {
    stream.write_all(format!("GET /keep HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n").as_bytes()).await.unwrap();
    assert_eq!(read_keep_alive_response(&mut stream).await, (200, b"stay".to_vec()));
  }
  dispose(&ctx).await;
}

#[tokio::test]
async fn signed_cookies_roundtrip_tamper_resistance_and_key_rotation() {
  let (k1, k2, k3) = (CookieKey::from_secret(b"signing-key-v1-super-secret"), CookieKey::from_bytes([0xA5u8; 32]), CookieKey::from_secret(b"signing-key-v3-unrelated"));
  assert!(format!("{k1:?}").contains("[REDACTED]"));
  assert!(format!("{:?}", CookieKeyRing::new(k2.clone()).with_fallback(k1.clone())).contains("[REDACTED]"));

  let (ring_v1, ring_v2_rot, ring_v3_only) = (CookieKeyRing::new(k1.clone()), CookieKeyRing::new(k2.clone()).with_fallback(k1.clone()), CookieKeyRing::new(k3));
  let (ctx, srv) = start_no_comp().await;
  let r_issue = ring_v1.clone();
  get_sync(&srv, &ctx, "/issue", move |_, res| {
    res.set_signed_cookie("sid", "user.42.admin", &CookieOptions { http_only: true, ..CookieOptions::default() }, &r_issue)?;
    res.text("issued");
    Ok(())
  });
  let (r1, r2, r3) = (ring_v1.clone(), ring_v2_rot.clone(), ring_v3_only.clone());
  get_sync(&srv, &ctx, "/verify", move |req, res| {
    let s1 = req.signed_cookie("sid", &r1).map(str::to_owned);
    let v1 = req.signed_cookie_verified("sid", &r1).map(|v| (v.value.to_owned(), v.rotated));
    let v2 = req.signed_cookie_verified("sid", &r2).map(|v| (v.value.to_owned(), v.rotated));
    let v3 = req.signed_cookie_verified("sid", &r3).map(|v| (v.value.to_owned(), v.rotated));
    let other = req.signed_cookie("other", &r1).map(str::to_owned);
    res.text(format!("{s1:?}|{v1:?}|{v2:?}|{v3:?}|{other:?}"));
    Ok(())
  });

  let issued = send(&srv, TestRequest::get("/issue")).await;
  assert_eq!(issued.status, 200);
  let raw_pair = issued.header("set-cookie").unwrap();
  let raw_pair = raw_pair.split(';').next().unwrap();
  let signed_val = raw_pair.strip_prefix("sid=").unwrap();
  assert!(signed_val.starts_with("user.42.admin."));
  assert_eq!(send(&srv, TestRequest::get("/verify").header("cookie", raw_pair)).await.text(), r#"Some("user.42.admin")|Some(("user.42.admin", false))|Some(("user.42.admin", true))|None|None"#);

  let mut tampered_tag = signed_val.to_owned();
  let last = tampered_tag.pop().unwrap();
  tampered_tag.push(if last == '0' { '1' } else { '0' });
  let bad_cookies = [
    format!("other={signed_val}"),
    format!("sid={}", signed_val.replacen("42", "43", 1)),
    format!("sid={tampered_tag}"),
    "sid=nodot".into(),
    "sid=val.abcd".into(),
    format!("sid=val.{}", "z".repeat(64)),
  ];
  for c in bad_cookies {
    assert_eq!(send(&srv, TestRequest::get("/verify").header("cookie", c.clone())).await.text(), "None|None|None|None|None", "cookie={c}");
  }
  let signed_v2 = cordis_server::http::cookie::sign_cookie_value("sid", "user.42.admin", &ring_v2_rot);
  assert_eq!(cordis_server::http::cookie::verify_cookie_value("sid", &signed_v2, &ring_v2_rot), Some(VerifiedCookie { value: "user.42.admin", rotated: false }));

  // Verify CookieKey implements Zeroize + ZeroizeOnDrop and zeroize() wipes key material.
  fn assert_zeroize_on_drop<T: zeroize::Zeroize + zeroize::ZeroizeOnDrop>() {}
  assert_zeroize_on_drop::<CookieKey>();
  let mut wiped = CookieKey::from_bytes([0xCCu8; 32]);
  let orig_ring = CookieKeyRing::new(wiped.clone());
  let orig_signed = cordis_server::http::cookie::sign_cookie_value("sid", "secret", &orig_ring);
  assert!(cordis_server::http::cookie::verify_cookie_value("sid", &orig_signed, &orig_ring).is_some());
  zeroize::Zeroize::zeroize(&mut wiped);
  assert_eq!(wiped, CookieKey::from_bytes([0u8; 32]));
  assert!(cordis_server::http::cookie::verify_cookie_value("sid", &orig_signed, &CookieKeyRing::new(wiped)).is_none());

  dispose(&ctx).await;
}

#[cfg(feature = "compression")]
#[tokio::test]
async fn request_stream_decompresses_incrementally_before_eof_and_enforces_limits() {
  let (ctx, srv) = start_with(|c| {
    c.compression = cordis_server::CompressionConfig::disabled();
    c.request_decompression = RequestDecompressionConfig { enabled: true, ..RequestDecompressionConfig::default() };
  })
  .await;
  let (first_seen_tx, first_seen_rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
  let first_seen_tx = std::sync::Arc::new(std::sync::Mutex::new(Some(first_seen_tx)));
  let (part1, part2) = (b"first-incremental-gzip-member-before-eof!", b"second-incremental-gzip-member-at-eof!");
  srv
    .on(&ctx, "POST", "/inc-stream", move |req, res| {
      let tx_slot = std::sync::Arc::clone(&first_seen_tx);
      async move {
        let (mut st, mut all) = (req.stream().await?, Vec::new());
        while let Some(chunk) = st.next().await {
          all.extend_from_slice(&chunk?);
          if all.len() >= part1.len()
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
  let mut tcp =
    open_raw(&srv, format!("POST /inc-stream HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n", srv.port()).as_bytes()).await;
  tcp.write_all(&[format!("{:x}\r\n", gz1.len()).as_bytes(), &gz1, b"\r\n"].concat()).await.unwrap();
  tcp.flush().await.unwrap();
  assert_eq!(timed(first_seen_rx, "yield chunks before EOF").await.unwrap().as_slice(), part1);
  tcp.write_all(&[format!("{:x}\r\n", gz2.len()).as_bytes(), &gz2, b"\r\n0\r\n\r\n"].concat()).await.unwrap();
  tcp.flush().await.unwrap();
  let mut resp = Vec::new();
  timed(tcp.read_to_end(&mut resp), "read final streaming response").await.unwrap();
  let split = resp.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
  assert_eq!(&resp[split..], [part1.as_slice(), part2.as_slice()].concat().as_slice());
  dispose(&ctx).await;

  // BodyLimit & max_decompression_ratio enforced on streaming decompression.
  for (limit, ratio, raw_body) in [(BodyLimit::Bytes(1024), 100, vec![b'A'; 8192]), (BodyLimit::Unlimited, 5, vec![0u8; 128 * 1024])] {
    let (ctx, srv) = start_with(move |c| {
      c.compression = cordis_server::CompressionConfig::disabled();
      c.body_limit = limit;
      c.request_decompression = RequestDecompressionConfig { enabled: true, max_decompression_ratio: ratio, ..RequestDecompressionConfig::default() };
    })
    .await;
    echo_stream_route(&srv, &ctx, "/s");
    let gz = cordis_http::codec::compress_bytes(CompressionEncoding::Gzip, &raw_body).unwrap();
    if ratio == 5 {
      assert!(gz.len() < 4096);
    }
    assert_eq!(send(&srv, TestRequest::post("/s").header("content-encoding", "gzip").body(gz)).await.status, 413);
    dispose(&ctx).await;
  }
}

#[cfg(feature = "compression")]
#[test]
fn small_wire_high_ratio_decompression_offloads_to_blocking_pool_via_output_budget() {
  tokio::runtime::Builder::new_current_thread().max_blocking_threads(1).enable_all().build().unwrap().block_on(async {
    let (ctx, srv) = in_mem(ServerConfig {
      body_limit: BodyLimit::Unlimited,
      request_decompression: RequestDecompressionConfig { enabled: true, max_decompression_ratio: 0, ..RequestDecompressionConfig::default() },
      ..ServerConfig::default()
    });
    srv
      .on(&ctx, "POST", "/offload", |req, res| async move {
        res.bytes(req.body_bytes().await?);
        Ok(())
      })
      .unwrap();
    let payload = vec![0u8; 256 * 1024];
    for enc in [CompressionEncoding::Gzip, CompressionEncoding::Zstd, CompressionEncoding::Br] {
      let compressed = cordis_http::codec::compress_bytes(enc, &payload).unwrap();
      assert!(compressed.len() < 8 * 1024);
      let mut h = Headers::new();
      h.set("content-encoding", enc.as_str());
      let req = Request::new("POST", "/offload", h, Some(compressed), BodyLimit::Unlimited);
      let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
      let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
      let blocker = tokio::task::spawn_blocking(move || {
        entered_tx.send(()).unwrap();
        release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
      });
      timed(entered_rx, "blocking pool occupier").await.unwrap();
      let mut fut = Box::pin(srv.inject(req));
      assert!(futures_util::future::poll_fn(|cx| std::task::Poll::Ready(fut.as_mut().poll(cx))).await.is_pending());
      release_tx.send(()).unwrap();
      timed(blocker, "blocking pool release").await.unwrap();
      let resp = timed(fut, "offloaded decompression").await;
      assert_eq!((resp.status, resp.body_bytes().unwrap()), (200, payload.as_slice()));
    }
    dispose(&ctx).await;
  });
}

#[test]
fn iso_29119_inline_map_and_headers_spill_boundary_matrix() {
  let mut map: cordis_integrity::InlineMap<String, String, 8> = cordis_integrity::InlineMap::new();
  assert!(map.is_empty() && !map.is_spilled() && map.get("k0").is_none() && map.remove("k0").is_none() && map.iter().count() == 0);
  for i in 0..8 {
    assert_eq!(map.insert(format!("k{i}"), format!("v{i}")), None);
    assert!((map.len() == i + 1) && !map.is_spilled());
  }
  assert_eq!(map.insert("k7".into(), "v7-updated".into()), Some("v7".into()));
  assert!(!map.is_spilled() && map.len() == 8 && map.get("k7").map(String::as_str) == Some("v7-updated") && map.iter().count() == 8);
  assert_eq!(map.insert("k8".into(), "v8".into()), None);
  assert!(map.is_spilled() && map.len() == 9 && map.iter().count() == 9);
  for i in 0..9 {
    let exp = if i == 7 { "v7-updated".to_owned() } else { format!("v{i}") };
    assert_eq!(map.get(&format!("k{i}")).map(String::as_str), Some(exp.as_str()));
  }
  assert_eq!(map.insert("k8".into(), "v8-updated".into()), Some("v8".into()));
  assert_eq!(map.get("k8").map(String::as_str), Some("v8-updated"));
  for i in 0..9 {
    assert!(map.remove(&format!("k{i}")).is_some() && map.get(&format!("k{i}")).is_none() && map.len() == 8 - i);
  }
  assert!(map.is_empty() && map.iter().count() == 0);

  let mut headers = Headers::new();
  assert!(headers.is_empty() && headers.get("x-missing").is_none());
  let mut inserted = 0usize;
  for target in [1, 7, 8, 9, 16, 17, 24] {
    while inserted < target {
      headers.set(format!("X-Boundary-{inserted}"), format!("val-{inserted}"));
      inserted += 1;
    }
    assert_eq!((headers.len(), headers.iter().count()), (target, target));
    for i in 0..target {
      let (lo, up, val) = (format!("x-boundary-{i}"), format!("X-BOUNDARY-{i}"), format!("val-{i}"));
      assert!(headers.contains(&lo) && headers.get(&lo) == Some(val.as_str()) && headers.get(&up) == Some(val.as_str()));
    }
  }
  headers.append("x-boundary-8", "extra-8");
  assert_eq!(headers.get_all("x-boundary-8"), vec!["val-8", "extra-8"]);
  headers.set("x-boundary-8", "replaced-8");
  assert_eq!((headers.get("x-boundary-8"), headers.get_all("x-boundary-8").len()), (Some("replaced-8"), 1));
  for i in 0..24 {
    headers.remove(&format!("x-boundary-{i}"));
    assert!(!headers.contains(&format!("x-boundary-{i}")));
  }
  assert!(headers.is_empty());
}

#[test]
fn cookie_key_and_server_tls_config_partial_eq_semantics() {
  use cordis_server::{ServerTlsConfig, TlsVersion};

  // CookieKey and CookieKeyRing equality across identical keys and single-bit flips.
  let raw = [0x3Cu8; 32];
  let k_a = CookieKey::from_bytes(raw);
  let k_a2 = CookieKey::from_bytes(raw);
  assert_eq!(k_a, k_a2);
  for idx in [0usize, 15, 31] {
    let mut flipped = raw;
    flipped[idx] ^= 1;
    assert_ne!(k_a, CookieKey::from_bytes(flipped), "CookieKey flip at byte {idx} must be unequal");
  }
  assert_eq!(CookieKey::from_secret(b"session-secret"), CookieKey::from_secret(b"session-secret"));
  assert_ne!(CookieKey::from_secret(b"session-secret"), CookieKey::from_secret(b"session-secreu"));
  assert_eq!(CookieKeyRing::new(k_a.clone()).with_fallback(k_a2.clone()), CookieKeyRing::new(k_a.clone()).with_fallback(k_a.clone()));
  assert_ne!(CookieKeyRing::new(k_a.clone()).with_fallback(CookieKey::from_bytes([0x11u8; 32])), CookieKeyRing::new(k_a.clone()).with_fallback(CookieKey::from_bytes([0x12u8; 32])));
  // CookieKey / CookieKeyRing delegate directly to cordis_integrity's shared SymmetricKey / SymmetricKeyRing.
  let shared_key = cordis_integrity::SymmetricKey::from_bytes(raw);
  let shared_ring = cordis_integrity::SymmetricKeyRing::new(shared_key.clone()).with_fallbacks([CookieKey::from_bytes([0x11u8; 32]), CookieKey::from_bytes([0x22u8; 32])]);
  assert_eq!(shared_ring.primary(), &k_a);
  assert_eq!(shared_ring.fallbacks().len(), 2);
  let signed_shared = cordis_server::http::cookie::sign_cookie_value("sid", "shared", &shared_ring);
  assert_eq!(cordis_server::http::cookie::verify_cookie_value("sid", &signed_shared, &shared_ring), Some(VerifiedCookie { value: "shared", rotated: false }));

  // ServerTlsConfig equality across private_key_pem, private_key_der, and every non-secret field.
  let mut base = ServerTlsConfig::from_pem(b"cert-pem".to_vec(), b"secret-pem-key".to_vec());
  base.cert_chain_der = vec![b"cert-der".to_vec()];
  base.private_key_der = Some(b"secret-der-key".to_vec());
  base.client_ca_pem = vec![b"ca-pem".to_vec()];
  base.client_ca_der = vec![b"ca-der".to_vec()];
  base.require_client_cert = true;
  base.alpn_protocols = vec![b"h2".to_vec()];
  base.require_pq_kex = true;
  base.min_tls_version = Some(TlsVersion::Tls13);
  base.max_tls_version = Some(TlsVersion::Tls13);

  assert_eq!(base, base.clone());
  assert_eq!(ServerTlsConfig::default(), ServerTlsConfig::default());

  // Secret key differences: single-bit flip, length mismatch, and Some vs None.
  let mut diff_pem_bit = base.clone();
  diff_pem_bit.private_key_pem.as_mut().unwrap()[0] ^= 1;
  assert_ne!(base, diff_pem_bit);

  let mut diff_pem_len = base.clone();
  diff_pem_len.private_key_pem.as_mut().unwrap().push(b'x');
  assert_ne!(base, diff_pem_len);

  let mut diff_pem_none = base.clone();
  diff_pem_none.private_key_pem = None;
  assert_ne!(base, diff_pem_none);
  assert_eq!(diff_pem_none, diff_pem_none.clone());

  let mut diff_der_bit = base.clone();
  *diff_der_bit.private_key_der.as_mut().unwrap().last_mut().unwrap() ^= 1;
  assert_ne!(base, diff_der_bit);

  let mut diff_der_len = base.clone();
  diff_der_len.private_key_der.as_mut().unwrap().pop();
  assert_ne!(base, diff_der_len);

  let mut diff_der_none = base.clone();
  diff_der_none.private_key_der = None;
  assert_ne!(base, diff_der_none);
  assert_eq!(diff_der_none, diff_der_none.clone());

  // Every non-secret field mutation must also yield inequality.
  let mutations: [fn(&mut ServerTlsConfig); 9] = [
    |c| c.cert_chain_pem = Some(b"other-cert".to_vec()),
    |c| c.cert_chain_der = vec![b"other-der".to_vec()],
    |c| c.client_ca_pem = vec![b"other-ca-pem".to_vec()],
    |c| c.client_ca_der = vec![b"other-ca-der".to_vec()],
    |c| c.require_client_cert = false,
    |c| c.alpn_protocols = vec![b"http/1.1".to_vec()],
    |c| c.require_pq_kex = false,
    |c| c.min_tls_version = Some(TlsVersion::Tls12),
    |c| c.max_tls_version = None,
  ];
  for (idx, mutate) in mutations.iter().enumerate() {
    let mut mutated = base.clone();
    mutate(&mut mutated);
    assert_ne!(base, mutated, "ServerTlsConfig mutation #{idx} must compare unequal");
  }
}
