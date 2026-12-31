use crate::common::*;
use cordis_server::cookie::CookieOptions;
use cordis_server::{IntoResponse, Redirect, ServerConfig};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn parse_status_line(raw: &[u8]) -> Option<u16> {
  let line_end = raw.windows(2).position(|w| w == b"\r\n")?;
  let line = std::str::from_utf8(&raw[..line_end]).ok()?;
  line.split_whitespace().nth(1)?.parse::<u16>().ok()
}

async fn send_raw_timed(server: &cordis_server::Server, wire: &[u8]) -> Vec<u8> {
  let mut stream = open_raw(server, wire).await;
  let mut raw = Vec::new();
  let _ = tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut raw)).await;
  raw
}

// ============================================================================
// RFC 9112 HTTP/1.1 Request-Smuggling Conformance Tests
// ============================================================================

#[tokio::test]
async fn rfc9112_http11_request_smuggling_and_framing_conformance() {
  let (ctx, server) = start_with(|cfg: &mut ServerConfig| {
    cfg.compression = cordis_server::CompressionConfig::disabled();
  })
  .await;
  let port = server.port();
  let smuggled_hits = Arc::new(AtomicUsize::new(0));
  let hits = Arc::clone(&smuggled_hits);

  server
    .on(&ctx, "POST", "/echo", |req, res| async move {
      let body = req.bytes().await?;
      res.bytes(body);
      Ok(())
    })
    .unwrap();
  get_sync(&server, &ctx, "/ok", |_, res| {
    res.text("ok");
    Ok(())
  });
  get_sync(&server, &ctx, "/smuggled", move |_, res| {
    hits.fetch_add(1, Ordering::SeqCst);
    res.text("SMUGGLED");
    Ok(())
  });

  // 1. CL.TE: both Content-Length and Transfer-Encoding: chunked present (RFC 9112 §6.3)
  let cl_te = format!(
    "POST /echo HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
  );
  let raw = send_raw_timed(&server, cl_te.as_bytes()).await;
  assert_ne!(parse_status_line(&raw), Some(200), "CL.TE must not succeed: {:?}", String::from_utf8_lossy(&raw));
  assert!(!raw.windows(8).any(|w| w == b"SMUGGLED"), "CL.TE smuggled response leaked");

  // 2. TE.CL: Transfer-Encoding: chunked before Content-Length
  let te_cl = format!(
    "POST /echo HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\nConnection: close\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
  );
  let raw = send_raw_timed(&server, te_cl.as_bytes()).await;
  assert_ne!(parse_status_line(&raw), Some(200), "TE.CL must not succeed: {:?}", String::from_utf8_lossy(&raw));
  assert!(!raw.windows(8).any(|w| w == b"SMUGGLED"), "TE.CL smuggled response leaked");

  // 3. Duplicate conflicting Content-Length headers (RFC 9112 §6.3)
  let dup_cl = format!("POST /echo HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 5\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhello12345");
  let raw = send_raw_timed(&server, dup_cl.as_bytes()).await;
  assert_eq!(parse_status_line(&raw), Some(400), "conflicting duplicate Content-Length must return 400: {:?}", String::from_utf8_lossy(&raw));

  // 4. Obfuscated Transfer-Encoding variants
  for (label, te_header) in [
    ("space before colon", "Transfer-Encoding : chunked"),
    ("tab before colon", "Transfer-Encoding\t: chunked"),
    ("unknown coding", "Transfer-Encoding: x-chunked"),
    ("chunked not final", "Transfer-Encoding: chunked, identity"),
  ] {
    let req = format!("POST /echo HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{te_header}\r\nConnection: close\r\n\r\n0\r\n\r\n");
    let raw = send_raw_timed(&server, req.as_bytes()).await;
    let status = parse_status_line(&raw);
    assert!(matches!(status, Some(400 | 501) | None), "obfuscated TE ({label}) must be rejected, got {status:?}: {:?}", String::from_utf8_lossy(&raw));
  }

  // 5. obs-fold (obsolete header line folding, RFC 9112 §5.2)
  for (label, fold) in [("SP obs-fold", "X-Fold: a\r\n b"), ("HTAB obs-fold", "X-Fold: a\r\n\tb")] {
    let req = format!("GET /ok HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{fold}\r\nConnection: close\r\n\r\n");
    let raw = send_raw_timed(&server, req.as_bytes()).await;
    assert_eq!(parse_status_line(&raw), Some(400), "{label} must return 400: {:?}", String::from_utf8_lossy(&raw));
  }

  // 6. Bare CR without LF (RFC 9112 §2.2 forbidden) and bare LF smuggling attempt
  for (label, wire) in [
    ("bare CR in request line", format!("GET /ok HTTP/1.1\rHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n")),
    ("bare CR in header value", format!("GET /ok HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Test: a\rb\r\nConnection: close\r\n\r\n")),
    (
      "bare LF smuggled header",
      format!(
        "GET /ok HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 4\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
      ),
    ),
  ] {
    let raw = send_raw_timed(&server, wire.as_bytes()).await;
    assert_ne!(parse_status_line(&raw), Some(200), "{label} must not return 200: {:?}", String::from_utf8_lossy(&raw));
    assert!(!raw.windows(8).any(|w| w == b"SMUGGLED"), "{label} leaked smuggled response");
  }

  // 7. Malformed chunked framing (invalid hex size, negative size, missing chunk CRLF)
  for (label, body) in [("invalid hex size", "ZZ\r\nab\r\n0\r\n\r\n"), ("negative chunk size", "-1\r\na\r\n0\r\n\r\n"), ("missing chunk CRLF", "5\r\nhello0\r\n\r\n")] {
    let req = format!("POST /echo HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{body}");
    let raw = send_raw_timed(&server, req.as_bytes()).await;
    assert_ne!(parse_status_line(&raw), Some(200), "malformed chunked ({label}) must not return 200: {:?}", String::from_utf8_lossy(&raw));
  }

  // 8. Pipelined desync attempt over keep-alive connection: smuggled GET /smuggled must never execute
  let pipeline = format!(
    "POST /echo HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
  );
  let mut stream = open_raw(&server, pipeline.as_bytes()).await;
  let _ = stream.shutdown().await;
  let mut raw = Vec::new();
  let _ = tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut raw)).await;
  assert_ne!(parse_status_line(&raw), Some(200), "pipelined desync must not return 200");
  assert!(!raw.windows(8).any(|w| w == b"SMUGGLED"), "pipelined desync leaked smuggled body");

  // Confirm /smuggled handler was never invoked by any smuggling payload, and valid traffic still works
  assert_eq!(smuggled_hits.load(Ordering::SeqCst), 0, "smuggled route must never be reached");
  let ok = send_get(&server, "/ok").await;
  assert_eq!((ok.status, ok.text().as_str()), (200, "ok"));

  dispose(&ctx).await;
}

// ============================================================================
// Live Wire-Level CRLF / NUL Response Header Injection Conformance Tests
// ============================================================================

#[tokio::test]
async fn live_wire_crlf_and_nul_response_header_injection_prevented() {
  let (ctx, server) = start_with(|cfg: &mut ServerConfig| {
    cfg.compression = cordis_server::CompressionConfig::disabled();
  })
  .await;

  get_sync(&server, &ctx, "/set-crlf", |_, res| {
    res.set_header("x-test", "ok\r\nX-Injected: 1");
    res.set_header("x-nul", "ok\0evil");
    res.set_header("x-bad\r\nX-Injected: 2", "val");
    res.text("set");
    Ok(())
  });
  get_sync(&server, &ctx, "/append-crlf", |_, res| {
    res.append_header("x-test", "first");
    res.append_header("x-test", "second\r\nX-Injected: 1");
    res.append_header("x-test", "third\0evil");
    res.text("append");
    Ok(())
  });
  get_sync(&server, &ctx, "/redirect-crlf", |_, res| Redirect::temporary("/safe\r\nX-Injected: 1").into_response(&res));
  get_sync(&server, &ctx, "/redirect-nul", |_, res| Redirect::temporary("/safe\0evil").into_response(&res));
  get_sync(&server, &ctx, "/cookie-val-crlf", |_, res| {
    res.set_cookie("sid", "abc\r\nX-Injected: 1", &CookieOptions::default())?;
    res.text("cookie");
    Ok(())
  });
  get_sync(&server, &ctx, "/cookie-name-crlf", |_, res| {
    res.set_cookie("sid\r\nX-Injected: 1", "abc", &CookieOptions::default())?;
    res.text("cookie");
    Ok(())
  });
  get_sync(&server, &ctx, "/cookie-nul", |_, res| {
    res.set_cookie("sid", "abc\0evil", &CookieOptions::default())?;
    res.text("cookie");
    Ok(())
  });

  let port = server.port();
  for path in ["/set-crlf", "/append-crlf", "/redirect-crlf", "/redirect-nul", "/cookie-val-crlf", "/cookie-name-crlf", "/cookie-nul"] {
    let wire = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    let raw = send_raw(&server, wire.as_bytes()).await;
    let head_end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap_or(raw.len());
    let head = &raw[..head_end];
    let head_str = String::from_utf8_lossy(head);
    assert!(!head.contains(&0), "NUL byte leaked in response headers on {path}: {head:?}");
    for line in head_str.split("\r\n").skip(1) {
      assert!(!line.contains('\r') && !line.contains('\n'), "bare CR/LF leaked in header line on {path}: {line:?}");
      let name = line.split_once(':').map_or(line, |(k, _)| k).trim().to_ascii_lowercase();
      assert_ne!(name, "x-injected", "CRLF header injection created X-Injected header on {path}: {head_str:?}");
      assert!(!name.starts_with("x-bad"), "invalid header name with CRLF was emitted on {path}: {head_str:?}");
    }
  }

  // Redirect and Set-Cookie must explicitly reject CRLF/NUL with 4xx/5xx (never 200/3xx)
  for path in ["/redirect-crlf", "/redirect-nul", "/cookie-val-crlf", "/cookie-name-crlf", "/cookie-nul"] {
    let resp = send_get(&server, path).await;
    assert!(resp.status >= 400, "{path} must reject CRLF/NUL with error status, got {}", resp.status);
  }

  dispose(&ctx).await;
}

// ============================================================================
// RFC 9113 HTTP/2 Protocol-Error Conformance Tests
// ============================================================================

#[cfg(feature = "tls")]
#[tokio::test]
async fn rfc9113_http2_protocol_error_conformance() {
  let (ctx, srv, cert_pem) = start_h2_server(|cfg| {
    cfg.compression = cordis_server::CompressionConfig::disabled();
  })
  .await;
  get_sync(&srv, &ctx, "/check", |_, res| {
    res.text("h2-ok");
    Ok(())
  });

  let port = srv.port();
  let tls_cfg = cordis_http::HttpTlsConfig::new().with_custom_ca_pem(cert_pem);
  let rustls_cfg = cordis_http::build_rustls_client_config(&tls_cfg, vec![b"h2".to_vec()]).unwrap();
  let (tx, rx) = tokio::sync::oneshot::channel();

  std::thread::spawn(move || {
    ntex::rt::System::new("h2-rfc9113-conformance", ntex::rt::DefaultRuntime).block_on(async move {
      let connector = ntex::service::Pipeline::new(ntex::SharedCfg::new("h2-rfc9113").build(), ntex::tls::rustls::TlsConnector::from(rustls_cfg));

      // Returns Some(status) if a HEADERS frame with an indexed status was received on stream 1,
      // or None if the server closed / sent GOAWAY / RST_STREAM (protocol error).
      let send_raw_h2_headers = |headers: Vec<(&'static str, String)>| {
        let connector = &connector;
        async move {
          let io = connector.call(ntex::connect::Connect::new(format!("localhost:{port}"))).await.expect("tls connect");
          let mut hpack = Vec::new();
          for (name, val) in &headers {
            hpack.push(0x00); // Literal Header Field without Indexing - New Name
            hpack.push(name.len() as u8);
            hpack.extend_from_slice(name.as_bytes());
            hpack.push(val.len() as u8);
            hpack.extend_from_slice(val.as_bytes());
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
              if ftype == 0x03 && sid == 1 {
                // RST_STREAM on stream 1 -> protocol error
                return None;
              }
              if ftype == 0x07 {
                // GOAWAY -> connection protocol error
                return None;
              }
              if ftype == 0x01 && sid == 1 && !payload.is_empty() {
                return Some(match payload[0] {
                  0x88 => 200u16,
                  0x8c => 400,
                  0x8d => 404,
                  0x8e => 500,
                  _ => 400,
                });
              }
              pos += 9 + flen;
            }
            buf.drain(..pos);
          }
          None
        }
      };

      let auth = format!("localhost:{port}");
      // Baseline valid request
      let valid = send_raw_h2_headers(vec![(":method", "GET".into()), (":scheme", "https".into()), (":path", "/check".into()), (":authority", auth.clone())]).await;

      // 1. Uppercase header name (RFC 9113 §8.2.1)
      let uppercase = send_raw_h2_headers(vec![(":method", "GET".into()), (":scheme", "https".into()), (":path", "/check".into()), (":authority", auth.clone()), ("X-Upper", "1".into())]).await;

      // 2. Forbidden connection-specific header: connection (RFC 9113 §8.2.2)
      let conn_hdr =
        send_raw_h2_headers(vec![(":method", "GET".into()), (":scheme", "https".into()), (":path", "/check".into()), (":authority", auth.clone()), ("connection", "keep-alive".into())]).await;

      // 3. Forbidden TE header value other than "trailers" (RFC 9113 §8.2.2)
      let bad_te = send_raw_h2_headers(vec![(":method", "GET".into()), (":scheme", "https".into()), (":path", "/check".into()), (":authority", auth.clone()), ("te", "gzip".into())]).await;

      // 4. Forbidden transfer-encoding header (RFC 9113 §8.2.2)
      let bad_transfer_enc =
        send_raw_h2_headers(vec![(":method", "GET".into()), (":scheme", "https".into()), (":path", "/check".into()), (":authority", auth.clone()), ("transfer-encoding", "chunked".into())]).await;

      // 5. Missing required :path pseudo-header (RFC 9113 §8.3.1)
      let missing_path = send_raw_h2_headers(vec![(":method", "GET".into()), (":scheme", "https".into()), (":authority", auth.clone())]).await;

      // 6. Pseudo-header after regular header (RFC 9113 §8.3)
      let misordered_pseudo =
        send_raw_h2_headers(vec![(":method", "GET".into()), ("x-regular", "1".into()), (":scheme", "https".into()), (":path", "/check".into()), (":authority", auth.clone())]).await;

      // 7. Unknown pseudo-header (RFC 9113 §8.3)
      let unknown_pseudo = send_raw_h2_headers(vec![(":method", "GET".into()), (":scheme", "https".into()), (":path", "/check".into()), (":authority", auth.clone()), (":bogus", "1".into())]).await;

      // 8. Duplicate :method pseudo-header (RFC 9113 §8.3.1)
      let dup_method = send_raw_h2_headers(vec![(":method", "GET".into()), (":method", "POST".into()), (":scheme", "https".into()), (":path", "/check".into()), (":authority", auth)]).await;

      let _ = tx.send((valid, uppercase, conn_hdr, bad_te, bad_transfer_enc, missing_path, misordered_pseudo, unknown_pseudo, dup_method));
    });
  });

  let (valid, uppercase, conn_hdr, bad_te, bad_transfer_enc, missing_path, misordered_pseudo, unknown_pseudo, dup_method) = rx.await.expect("h2 conformance results");
  assert_eq!(valid, Some(200), "baseline valid HTTP/2 request must return 200");
  for (label, res) in [
    ("uppercase header name", uppercase),
    ("connection header", conn_hdr),
    ("te: gzip", bad_te),
    ("transfer-encoding", bad_transfer_enc),
    ("missing :path", missing_path),
    ("pseudo-header after regular header", misordered_pseudo),
    ("unknown pseudo-header", unknown_pseudo),
    ("duplicate :method", dup_method),
  ] {
    assert_ne!(res, Some(200), "RFC 9113 violation ({label}) must not succeed, got {res:?}");
  }

  dispose(&ctx).await;
}
