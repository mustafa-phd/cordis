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

#[derive(Debug)]
enum RawHttpOutcome {
  Response { status: u16, raw: Vec<u8> },
  MalformedResponse(Vec<u8>),
  ClosedCleanly,
  Reset(std::io::ErrorKind),
  TimedOut(Vec<u8>),
}

async fn read_raw_outcome(stream: &mut tokio::net::TcpStream, limit: Duration) -> RawHttpOutcome {
  let mut raw = Vec::new();
  match tokio::time::timeout(limit, stream.read_to_end(&mut raw)).await {
    Err(_) => RawHttpOutcome::TimedOut(raw),
    Ok(Err(e)) => {
      if let Some(status) = parse_status_line(&raw) {
        RawHttpOutcome::Response { status, raw }
      } else {
        RawHttpOutcome::Reset(e.kind())
      }
    }
    Ok(Ok(_)) if raw.is_empty() => RawHttpOutcome::ClosedCleanly,
    Ok(Ok(_)) => match parse_status_line(&raw) {
      Some(status) => RawHttpOutcome::Response { status, raw },
      None => RawHttpOutcome::MalformedResponse(raw),
    },
  }
}

async fn send_raw_outcome(server: &cordis_server::Server, wire: &[u8]) -> RawHttpOutcome {
  let mut stream = open_raw(server, wire).await;
  read_raw_outcome(&mut stream, Duration::from_secs(2)).await
}

fn assert_no_smuggled(raw: &[u8], label: &str) {
  assert!(!raw.windows(8).any(|w| w == b"SMUGGLED"), "{label} leaked smuggled response: {:?}", String::from_utf8_lossy(raw));
}

fn assert_h1_status(outcome: &RawHttpOutcome, expected: u16, label: &str) {
  match outcome {
    RawHttpOutcome::Response { status, raw } => {
      assert_eq!(*status, expected, "{label} must return {expected}, got {status}: {:?}", String::from_utf8_lossy(raw));
      assert_no_smuggled(raw, label);
    }
    RawHttpOutcome::TimedOut(partial) => panic!("{label} timed out instead of returning {expected}; partial={:?}", String::from_utf8_lossy(partial)),
    other => panic!("{label} must return HTTP {expected}, got {other:?}"),
  }
}

fn assert_h1_rejected(outcome: &RawHttpOutcome, label: &str) {
  match outcome {
    RawHttpOutcome::Response { status, raw } => {
      assert!((400..=499).contains(status) || *status == 501, "{label} must be rejected with 4xx/501, got {status}: {:?}", String::from_utf8_lossy(raw));
      assert_no_smuggled(raw, label);
    }
    RawHttpOutcome::ClosedCleanly => {}
    RawHttpOutcome::Reset(kind) => assert!(
      matches!(kind, std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::UnexpectedEof),
      "{label} failed with unexpected I/O error kind: {kind:?}"
    ),
    RawHttpOutcome::TimedOut(partial) => panic!("{label} timed out (hung) instead of rejecting; partial={:?}", String::from_utf8_lossy(partial)),
    RawHttpOutcome::MalformedResponse(raw) => panic!("{label} returned malformed HTTP bytes: {:?}", String::from_utf8_lossy(raw)),
  }
}

// ============================================================================
// RFC 9112 HTTP/1.1 Request-Smuggling Conformance Tests
// ============================================================================

#[tokio::test]
async fn raw_http_outcome_fails_on_simulated_server_stall() {
  let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("bind stalling peer");
  let port = listener.local_addr().unwrap().port();
  let release = Arc::new(tokio::sync::Notify::new());
  let release_srv = Arc::clone(&release);
  let srv = tokio::spawn(async move {
    let Ok((mut sock, _)) = listener.accept().await else { return };
    let mut buf = [0u8; 256];
    let _ = sock.read(&mut buf).await;
    release_srv.notified().await;
  });

  let mut stream = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.expect("connect stalling peer");
  stream.write_all(b"GET /stall HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n").await.expect("write");
  stream.flush().await.expect("flush");
  let outcome = read_raw_outcome(&mut stream, Duration::from_millis(100)).await;
  assert!(matches!(outcome, RawHttpOutcome::TimedOut(_)), "stalling peer must yield TimedOut, got {outcome:?}");
  assert!(std::panic::catch_unwind(|| assert_h1_rejected(&outcome, "simulated stall")).is_err(), "assert_h1_rejected must panic on TimedOut");
  assert!(std::panic::catch_unwind(|| assert_h1_status(&outcome, 400, "simulated stall")).is_err(), "assert_h1_status must panic on TimedOut");

  release.notify_one();
  let _ = srv.await;
}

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
  let outcome = send_raw_outcome(&server, cl_te.as_bytes()).await;
  assert_h1_rejected(&outcome, "CL.TE");

  // 2. TE.CL: Transfer-Encoding: chunked before Content-Length
  let te_cl = format!(
    "POST /echo HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\nConnection: close\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
  );
  let outcome = send_raw_outcome(&server, te_cl.as_bytes()).await;
  assert_h1_rejected(&outcome, "TE.CL");

  // 3. Duplicate conflicting Content-Length headers (RFC 9112 §6.3)
  let dup_cl = format!("POST /echo HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 5\r\nContent-Length: 10\r\nConnection: close\r\n\r\nhello12345");
  let outcome = send_raw_outcome(&server, dup_cl.as_bytes()).await;
  assert_h1_status(&outcome, 400, "conflicting duplicate Content-Length");

  // 4. Obfuscated Transfer-Encoding variants
  for (label, te_header) in [
    ("space before colon", "Transfer-Encoding : chunked"),
    ("tab before colon", "Transfer-Encoding\t: chunked"),
    ("unknown coding", "Transfer-Encoding: x-chunked"),
    ("chunked not final", "Transfer-Encoding: chunked, identity"),
  ] {
    let req = format!("POST /echo HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{te_header}\r\nConnection: close\r\n\r\n0\r\n\r\n");
    let outcome = send_raw_outcome(&server, req.as_bytes()).await;
    assert_h1_rejected(&outcome, &format!("obfuscated TE ({label})"));
  }

  // 4b. TE.TE obfuscation: duplicate/obfuscated Transfer-Encoding header pairs (RFC 9112 §6.3)
  for (label, te_headers) in [
    ("chunked then unknown", "Transfer-Encoding: chunked\r\nTransfer-Encoding: x-chunked"),
    ("unknown then chunked", "Transfer-Encoding: x-chunked\r\nTransfer-Encoding: chunked"),
    ("duplicate chunked", "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked"),
    ("chunked then identity", "Transfer-Encoding: chunked\r\nTransfer-Encoding: identity"),
    ("vtab prefix", "Transfer-Encoding: \x0bchunked"),
    ("mixed-case duplicate", "Transfer-Encoding: chunked\r\nTransfer-encoding: cow"),
  ] {
    let req =
      format!("POST /echo HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{te_headers}\r\nConnection: close\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
    let outcome = send_raw_outcome(&server, req.as_bytes()).await;
    assert_h1_rejected(&outcome, &format!("TE.TE ({label})"));
  }

  // 4c. Missing Host and duplicate Host headers in HTTP/1.1 (RFC 9112 §3.2)
  let missing_host = "GET /ok HTTP/1.1\r\nConnection: close\r\n\r\n";
  let outcome = send_raw_outcome(&server, missing_host.as_bytes()).await;
  assert_h1_status(&outcome, 400, "HTTP/1.1 missing Host header");

  for (label, hosts) in
    [("duplicate conflicting Host", format!("Host: 127.0.0.1:{port}\r\nHost: evil.example")), ("duplicate identical Host", format!("Host: 127.0.0.1:{port}\r\nHost: 127.0.0.1:{port}"))]
  {
    let req = format!("GET /ok HTTP/1.1\r\n{hosts}\r\nConnection: close\r\n\r\n");
    let outcome = send_raw_outcome(&server, req.as_bytes()).await;
    assert_h1_status(&outcome, 400, label);
  }

  // 5. obs-fold (obsolete header line folding, RFC 9112 §5.2)
  for (label, fold) in [("SP obs-fold", "X-Fold: a\r\n b"), ("HTAB obs-fold", "X-Fold: a\r\n\tb")] {
    let req = format!("GET /ok HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n{fold}\r\nConnection: close\r\n\r\n");
    let outcome = send_raw_outcome(&server, req.as_bytes()).await;
    assert_h1_status(&outcome, 400, label);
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
    let outcome = send_raw_outcome(&server, wire.as_bytes()).await;
    assert_h1_rejected(&outcome, label);
  }

  // 7. Malformed chunked framing (invalid hex size, negative size, missing chunk CRLF)
  for (label, body) in [("invalid hex size", "ZZ\r\nab\r\n0\r\n\r\n"), ("negative chunk size", "-1\r\na\r\n0\r\n\r\n"), ("missing chunk CRLF", "5\r\nhello0\r\n\r\n")] {
    let req = format!("POST /echo HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{body}");
    let outcome = send_raw_outcome(&server, req.as_bytes()).await;
    assert_h1_rejected(&outcome, &format!("malformed chunked ({label})"));
  }

  // 8. Pipelined desync attempt over keep-alive connection: smuggled GET /smuggled must never execute
  let pipeline = format!(
    "POST /echo HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n0\r\n\r\nGET /smuggled HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n"
  );
  let mut stream = open_raw(&server, pipeline.as_bytes()).await;
  let _ = stream.shutdown().await;
  let outcome = read_raw_outcome(&mut stream, Duration::from_secs(2)).await;
  assert_h1_rejected(&outcome, "pipelined desync");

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
const H2_ERR_PROTOCOL_ERROR: u32 = 0x1;
#[cfg(feature = "tls")]
const H2_ERR_FLOW_CONTROL_ERROR: u32 = 0x3;
#[cfg(feature = "tls")]
const H2_ERR_FRAME_SIZE_ERROR: u32 = 0x6;
#[cfg(feature = "tls")]
const H2_ERR_COMPRESSION_ERROR: u32 = 0x9;

#[cfg(feature = "tls")]
fn h2_setting(id: u16, value: u32) -> [u8; 6] {
  let mut out = [0u8; 6];
  out[0..2].copy_from_slice(&id.to_be_bytes());
  out[2..6].copy_from_slice(&value.to_be_bytes());
  out
}

#[cfg(feature = "tls")]
#[derive(Debug, PartialEq, Eq)]
enum H2WireOutcome {
  Headers { status: u16 },
  RstStream { stream_id: u32, error_code: u32 },
  GoAway { last_stream_id: u32, error_code: u32 },
  Eof,
  TimedOut,
}

#[cfg(feature = "tls")]
fn h2_encode_literal(headers: &[(&str, String)]) -> Vec<u8> {
  let mut hpack = Vec::new();
  for (name, val) in headers {
    hpack.push(0x00); // Literal Header Field without Indexing - New Name
    hpack.push(name.len() as u8);
    hpack.extend_from_slice(name.as_bytes());
    hpack.push(val.len() as u8);
    hpack.extend_from_slice(val.as_bytes());
  }
  hpack
}

#[cfg(feature = "tls")]
fn h2_frame(ftype: u8, flags: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
  let len = payload.len();
  let mut out = Vec::with_capacity(9 + len);
  out.extend_from_slice(&[
    ((len >> 16) & 0xFF) as u8,
    ((len >> 8) & 0xFF) as u8,
    (len & 0xFF) as u8,
    ftype,
    flags,
    ((stream_id >> 24) & 0x7F) as u8,
    ((stream_id >> 16) & 0xFF) as u8,
    ((stream_id >> 8) & 0xFF) as u8,
    (stream_id & 0xFF) as u8,
  ]);
  out.extend_from_slice(payload);
  out
}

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
  srv
    .on(&ctx, "POST", "/echo", |req, res| async move {
      let body = req.bytes().await?;
      res.bytes(body);
      Ok(())
    })
    .unwrap();

  let port = srv.port();
  let tls_cfg = cordis_http::HttpTlsConfig::new().with_custom_ca_pem(cert_pem);
  let rustls_cfg = cordis_http::build_rustls_client_config(&tls_cfg, vec![b"h2".to_vec()]).unwrap();
  let (tx, rx) = tokio::sync::oneshot::channel();

  std::thread::spawn(move || {
    ntex::rt::System::new("h2-rfc9113-conformance", ntex::rt::DefaultRuntime).block_on(async move {
      let connector = ntex::service::Pipeline::new(ntex::SharedCfg::new("h2-rfc9113").build(), ntex::tls::rustls::TlsConnector::from(rustls_cfg));

      let send_raw_h2_frames = |frames: Vec<Vec<u8>>| {
        let connector = &connector;
        async move {
          let io = connector.call(ntex::connect::Connect::new(format!("localhost:{port}"))).await.expect("tls connect");
          let extra: usize = frames.iter().map(Vec::len).sum();
          let mut wire = Vec::with_capacity(24 + 9 + extra);
          wire.extend_from_slice(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
          wire.extend_from_slice(&[0, 0, 0, 0x04, 0x00, 0, 0, 0, 0]); // empty SETTINGS
          for frame in &frames {
            wire.extend_from_slice(frame);
          }
          io.send(ntex::util::Bytes::from(wire), &ntex::codec::BytesCodec).await.expect("send h2 frames");

          let mut buf = Vec::new();
          loop {
            let chunk = match ntex::time::timeout(ntex::time::Millis(2_000), io.recv(&ntex::codec::BytesCodec)).await {
              Err(_) => return H2WireOutcome::TimedOut,
              Ok(Ok(Some(chunk))) => chunk,
              Ok(Ok(None) | Err(_)) => return H2WireOutcome::Eof,
            };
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
              if ftype == 0x03 && sid == 1 && payload.len() >= 4 {
                let error_code = u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]);
                return H2WireOutcome::RstStream { stream_id: sid, error_code };
              }
              if ftype == 0x07 && payload.len() >= 8 {
                let last_stream_id = u32::from_be_bytes([payload[0] & 0x7f, payload[1], payload[2], payload[3]]);
                let error_code = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]);
                return H2WireOutcome::GoAway { last_stream_id, error_code };
              }
              if ftype == 0x01 && sid == 1 && !payload.is_empty() {
                let status = match payload[0] {
                  0x88 => 200u16,
                  0x8c => 400,
                  0x8d => 404,
                  0x8e => 500,
                  _ => 400,
                };
                return H2WireOutcome::Headers { status };
              }
              pos += 9 + flen;
            }
            buf.drain(..pos);
          }
        }
      };

      let send_raw_h2_headers = |headers: Vec<(&'static str, String)>| {
        let hpack = h2_encode_literal(&headers);
        send_raw_h2_frames(vec![h2_frame(0x01, 0x05, 1, &hpack)])
      };

      let auth = format!("localhost:{port}");
      let valid = send_raw_h2_headers(vec![(":method", "GET".into()), (":scheme", "https".into()), (":path", "/check".into()), (":authority", auth.clone())]).await;

      // 1-8. Header and pseudo-header validation (RFC 9113 §8.2 / §8.3)
      let header_cases: Vec<(&'static str, H2WireOutcome)> = vec![
        (
          "uppercase header name",
          send_raw_h2_headers(vec![(":method", "GET".into()), (":scheme", "https".into()), (":path", "/check".into()), (":authority", auth.clone()), ("X-Upper", "1".into())]).await,
        ),
        (
          "connection header",
          send_raw_h2_headers(vec![(":method", "GET".into()), (":scheme", "https".into()), (":path", "/check".into()), (":authority", auth.clone()), ("connection", "keep-alive".into())]).await,
        ),
        ("te: gzip", send_raw_h2_headers(vec![(":method", "GET".into()), (":scheme", "https".into()), (":path", "/check".into()), (":authority", auth.clone()), ("te", "gzip".into())]).await),
        (
          "transfer-encoding",
          send_raw_h2_headers(vec![(":method", "GET".into()), (":scheme", "https".into()), (":path", "/check".into()), (":authority", auth.clone()), ("transfer-encoding", "chunked".into())]).await,
        ),
        ("missing :path", send_raw_h2_headers(vec![(":method", "GET".into()), (":scheme", "https".into()), (":authority", auth.clone())]).await),
        (
          "pseudo-header after regular header",
          send_raw_h2_headers(vec![(":method", "GET".into()), ("x-regular", "1".into()), (":scheme", "https".into()), (":path", "/check".into()), (":authority", auth.clone())]).await,
        ),
        (
          "unknown pseudo-header",
          send_raw_h2_headers(vec![(":method", "GET".into()), (":scheme", "https".into()), (":path", "/check".into()), (":authority", auth.clone()), (":bogus", "1".into())]).await,
        ),
        (
          "duplicate :method",
          send_raw_h2_headers(vec![(":method", "GET".into()), (":method", "POST".into()), (":scheme", "https".into()), (":path", "/check".into()), (":authority", auth.clone())]).await,
        ),
      ];

      // 9. HPACK COMPRESSION_ERROR (RFC 9113 §4.3 / RFC 7541 §6.1: indexed header field with index 0)
      let hpack_err = send_raw_h2_frames(vec![h2_frame(0x01, 0x05, 1, &[0x80])]).await;

      // 10. Invalid CONTINUATION framing (RFC 9113 §6.10): unsolicited CONTINUATION & interleaved PING
      let valid_block = h2_encode_literal(&[(":method", "GET".into()), (":scheme", "https".into()), (":path", "/check".into()), (":authority", auth.clone())]);
      let unsolicited_cont = send_raw_h2_frames(vec![h2_frame(0x09, 0x04, 1, &valid_block)]).await;
      let interleaved_cont = send_raw_h2_frames(vec![
        h2_frame(0x01, 0x00, 1, &valid_block), // HEADERS without END_HEADERS
        h2_frame(0x06, 0x00, 0, &[0u8; 8]),    // interleaved PING
        h2_frame(0x09, 0x05, 1, &[]),          // CONTINUATION
      ])
      .await;

      // 11. WINDOW_UPDATE with zero increment (RFC 9113 §6.9): connection-level (sid=0) and stream-level (sid=1)
      let conn_wu_zero = send_raw_h2_frames(vec![h2_frame(0x08, 0x00, 0, &0u32.to_be_bytes())]).await;
      let post_block = h2_encode_literal(&[(":method", "POST".into()), (":scheme", "https".into()), (":path", "/echo".into()), (":authority", auth.clone())]);
      let stream_wu_zero = send_raw_h2_frames(vec![
        h2_frame(0x01, 0x04, 1, &post_block), // HEADERS with END_HEADERS (stream 1 open awaiting body)
        h2_frame(0x08, 0x00, 1, &0u32.to_be_bytes()),
      ])
      .await;

      // 12. Content-Length vs DATA mismatch (RFC 9113 §8.1.1): overflow and underflow
      let cl_overflow_hdrs = h2_encode_literal(&[(":method", "POST".into()), (":scheme", "https".into()), (":path", "/echo".into()), (":authority", auth.clone()), ("content-length", "3".into())]);
      let cl_overflow = send_raw_h2_frames(vec![h2_frame(0x01, 0x04, 1, &cl_overflow_hdrs), h2_frame(0x00, 0x01, 1, b"abcdef")]).await;

      let cl_underflow_hdrs = h2_encode_literal(&[(":method", "POST".into()), (":scheme", "https".into()), (":path", "/echo".into()), (":authority", auth), ("content-length", "10".into())]);
      let cl_underflow = send_raw_h2_frames(vec![h2_frame(0x01, 0x04, 1, &cl_underflow_hdrs), h2_frame(0x00, 0x01, 1, b"abc")]).await;

      // 13. Out-of-range SETTINGS (RFC 9113 §6.5.2): ENABLE_PUSH, INITIAL_WINDOW_SIZE, MAX_FRAME_SIZE
      let settings_cases: Vec<(&'static str, u32, H2WireOutcome)> = vec![
        ("SETTINGS ENABLE_PUSH=2", H2_ERR_PROTOCOL_ERROR, send_raw_h2_frames(vec![h2_frame(0x04, 0x00, 0, &h2_setting(0x0002, 2))]).await),
        ("SETTINGS INITIAL_WINDOW_SIZE > 2^31-1", H2_ERR_FLOW_CONTROL_ERROR, send_raw_h2_frames(vec![h2_frame(0x04, 0x00, 0, &h2_setting(0x0004, 0x8000_0000))]).await),
        ("SETTINGS MAX_FRAME_SIZE < 16384", H2_ERR_PROTOCOL_ERROR, send_raw_h2_frames(vec![h2_frame(0x04, 0x00, 0, &h2_setting(0x0005, 16_383))]).await),
        ("SETTINGS MAX_FRAME_SIZE > 16777215", H2_ERR_PROTOCOL_ERROR, send_raw_h2_frames(vec![h2_frame(0x04, 0x00, 0, &h2_setting(0x0005, 16_777_216))]).await),
      ];

      // 14. WINDOW_UPDATE overflow above 2^31 - 1 (RFC 9113 §6.9.1): connection-level (sid=0) and stream-level (sid=1)
      let conn_wu_overflow = send_raw_h2_frames(vec![h2_frame(0x08, 0x00, 0, &0x7FFF_FFFFu32.to_be_bytes())]).await;
      let stream_wu_overflow = send_raw_h2_frames(vec![h2_frame(0x01, 0x04, 1, &post_block), h2_frame(0x08, 0x00, 1, &0x7FFF_FFFFu32.to_be_bytes())]).await;

      // 15. Invalid PING (RFC 9113 §6.7): non-zero stream (PROTOCOL_ERROR) and payload length != 8 (FRAME_SIZE_ERROR)
      let ping_nonzero_sid = send_raw_h2_frames(vec![h2_frame(0x06, 0x00, 1, &[0u8; 8])]).await;
      let ping_bad_len = send_raw_h2_frames(vec![h2_frame(0x06, 0x00, 0, &[0u8; 4])]).await;

      // 16. DATA and RST_STREAM on stream 0 (RFC 9113 §6.1 / §6.4 -> GOAWAY(PROTOCOL_ERROR))
      let data_sid0 = send_raw_h2_frames(vec![h2_frame(0x00, 0x00, 0, b"bad")]).await;
      let rst_sid0 = send_raw_h2_frames(vec![h2_frame(0x03, 0x00, 0, &0u32.to_be_bytes())]).await;

      let _ = tx.send((
        valid, header_cases, hpack_err, unsolicited_cont, interleaved_cont, conn_wu_zero, stream_wu_zero, cl_overflow, cl_underflow, settings_cases, conn_wu_overflow, stream_wu_overflow,
        ping_nonzero_sid, ping_bad_len, data_sid0, rst_sid0,
      ));
    });
  });

  let (
    valid,
    header_cases,
    hpack_err,
    unsolicited_cont,
    interleaved_cont,
    conn_wu_zero,
    stream_wu_zero,
    cl_overflow,
    cl_underflow,
    settings_cases,
    conn_wu_overflow,
    stream_wu_overflow,
    ping_nonzero_sid,
    ping_bad_len,
    data_sid0,
    rst_sid0,
  ) = rx.await.expect("h2 conformance results");
  assert_eq!(valid, H2WireOutcome::Headers { status: 200 }, "baseline valid HTTP/2 request must return 200");

  for (label, res) in header_cases {
    assert!(
      matches!(res, H2WireOutcome::RstStream { stream_id: 1, error_code: H2_ERR_PROTOCOL_ERROR } | H2WireOutcome::GoAway { error_code: H2_ERR_PROTOCOL_ERROR, .. }),
      "RFC 9113 violation ({label}) must emit RST_STREAM or GOAWAY with PROTOCOL_ERROR, got {res:?}"
    );
  }

  assert!(matches!(hpack_err, H2WireOutcome::GoAway { error_code: H2_ERR_COMPRESSION_ERROR, .. }), "HPACK invalid block must emit GOAWAY(COMPRESSION_ERROR), got {hpack_err:?}");
  assert!(matches!(unsolicited_cont, H2WireOutcome::GoAway { error_code: H2_ERR_PROTOCOL_ERROR, .. }), "unsolicited CONTINUATION must emit GOAWAY(PROTOCOL_ERROR), got {unsolicited_cont:?}");
  assert!(
    matches!(interleaved_cont, H2WireOutcome::GoAway { error_code: H2_ERR_PROTOCOL_ERROR, .. }),
    "interleaved frame before CONTINUATION must emit GOAWAY(PROTOCOL_ERROR), got {interleaved_cont:?}"
  );
  assert!(matches!(conn_wu_zero, H2WireOutcome::GoAway { error_code: H2_ERR_PROTOCOL_ERROR, .. }), "connection WINDOW_UPDATE(0) must emit GOAWAY(PROTOCOL_ERROR), got {conn_wu_zero:?}");
  assert!(
    matches!(stream_wu_zero, H2WireOutcome::RstStream { stream_id: 1, error_code: H2_ERR_PROTOCOL_ERROR } | H2WireOutcome::GoAway { error_code: H2_ERR_PROTOCOL_ERROR, .. }),
    "stream WINDOW_UPDATE(0) must emit RST_STREAM/GOAWAY(PROTOCOL_ERROR), got {stream_wu_zero:?}"
  );
  for (label, res) in [("Content-Length overflow", cl_overflow), ("Content-Length underflow", cl_underflow)] {
    assert!(
      matches!(res, H2WireOutcome::RstStream { stream_id: 1, error_code: H2_ERR_PROTOCOL_ERROR } | H2WireOutcome::GoAway { error_code: H2_ERR_PROTOCOL_ERROR, .. }),
      "{label} must emit RST_STREAM/GOAWAY(PROTOCOL_ERROR), got {res:?}"
    );
  }
  for (label, expected_err, res) in settings_cases {
    assert!(matches!(res, H2WireOutcome::GoAway { error_code, .. } if error_code == expected_err), "{label} must emit GOAWAY({expected_err:#x}), got {res:?}");
  }
  assert!(
    matches!(conn_wu_overflow, H2WireOutcome::GoAway { error_code: H2_ERR_FLOW_CONTROL_ERROR, .. }),
    "connection WINDOW_UPDATE overflow must emit GOAWAY(FLOW_CONTROL_ERROR), got {conn_wu_overflow:?}"
  );
  assert!(
    matches!(stream_wu_overflow, H2WireOutcome::RstStream { stream_id: 1, error_code: H2_ERR_FLOW_CONTROL_ERROR } | H2WireOutcome::GoAway { error_code: H2_ERR_FLOW_CONTROL_ERROR, .. }),
    "stream WINDOW_UPDATE overflow must emit RST_STREAM/GOAWAY(FLOW_CONTROL_ERROR), got {stream_wu_overflow:?}"
  );
  assert!(matches!(ping_nonzero_sid, H2WireOutcome::GoAway { error_code: H2_ERR_PROTOCOL_ERROR, .. }), "PING on non-zero stream must emit GOAWAY(PROTOCOL_ERROR), got {ping_nonzero_sid:?}");
  assert!(matches!(ping_bad_len, H2WireOutcome::GoAway { error_code: H2_ERR_FRAME_SIZE_ERROR, .. }), "PING with length != 8 must emit GOAWAY(FRAME_SIZE_ERROR), got {ping_bad_len:?}");
  assert!(matches!(data_sid0, H2WireOutcome::GoAway { error_code: H2_ERR_PROTOCOL_ERROR, .. }), "DATA on stream 0 must emit GOAWAY(PROTOCOL_ERROR), got {data_sid0:?}");
  assert!(matches!(rst_sid0, H2WireOutcome::GoAway { error_code: H2_ERR_PROTOCOL_ERROR, .. }), "RST_STREAM on stream 0 must emit GOAWAY(PROTOCOL_ERROR), got {rst_sid0:?}");

  dispose(&ctx).await;
}

// ============================================================================
// RFC 9110 §13.2.2 Preconditions, RFC 6265bis Cookie Prefixes,
// Credentialed CORS Invariants, and RFC 7239 Forwarded Precedence
// ============================================================================

#[cfg(feature = "static-files")]
#[tokio::test]
async fn rfc9110_preconditions_strong_etag_and_412_over_live_http() {
  use cordis_server::http::{PreconditionOutcome, evaluate_preconditions};

  let fx = StaticApp::no_comp("precond-rfc9110", &[("doc.txt", &b"hello preconditions"[..])], |c| {
    c.etag = true;
    c.last_modified = true;
  })
  .await;

  let base = send(&fx.server, TestRequest::get("/doc.txt")).await;
  assert_eq!(base.status, 200);
  assert_eq!(base.text(), "hello preconditions");
  let weak_etag = base.header("etag").expect("weak etag");
  assert!(weak_etag.starts_with("W/\"") && weak_etag.ends_with('"'), "etag={weak_etag}");
  let strong_form = weak_etag.trim_start_matches("W/").to_owned();
  let last_mod = base.header("last-modified").expect("last-modified");

  // 1. Live HTTP If-Match: '*' succeeds; weak server ETag fails strong comparison (412 with empty body)
  assert_eq!(send(&fx.server, TestRequest::get("/doc.txt").header("if-match", "*")).await.status, 200);

  for bad_if_match in ["\"nope\"", weak_etag.as_str(), strong_form.as_str()] {
    let r = send(&fx.server, TestRequest::get("/doc.txt").header("if-match", bad_if_match)).await;
    assert_eq!(r.status, 412, "If-Match: {bad_if_match} must fail strong comparison against weak ETag");
    assert!(r.body.is_empty());
  }

  // 2. Live HTTP If-Unmodified-Since: stale returns 412; equal/future succeeds
  let r_stale = send(&fx.server, TestRequest::get("/doc.txt").header("if-unmodified-since", "Thu, 01 Jan 1970 00:00:00 GMT")).await;
  assert_eq!(r_stale.status, 412);
  assert!(r_stale.body.is_empty());
  assert_eq!(send(&fx.server, TestRequest::get("/doc.txt").header("if-unmodified-since", &last_mod)).await.status, 200);

  // 3. Precedence (RFC 9110 §13.2.2): If-Match present ignores stale If-Unmodified-Since
  let r_im_wins = send(&fx.server, TestRequest::get("/doc.txt").header("if-match", "*").header("if-unmodified-since", "Thu, 01 Jan 1970 00:00:00 GMT")).await;
  assert_eq!(r_im_wins.status, 200);

  // 4. Precedence: If-Match succeeds, then If-None-Match (weak comparison) returns 304 Not Modified
  let r_im_inm = send(&fx.server, TestRequest::get("/doc.txt").header("if-match", "*").header("if-none-match", &strong_form)).await;
  assert_eq!(r_im_inm.status, 304);
  assert!(r_im_inm.body.is_empty());

  // 5. Direct helper checks for strong ETag matching, weak rejection on If-Match, and non-GET/HEAD 412
  let mut hdrs = cordis_server::Headers::new();
  hdrs.set("if-match", "\"strong-1\"");
  assert_eq!(evaluate_preconditions(&hdrs, Some("\"strong-1\""), None, true), PreconditionOutcome::Proceed);
  hdrs.set("if-match", "\"other\", \"strong-1\"");
  assert_eq!(evaluate_preconditions(&hdrs, Some("\"strong-1\""), None, true), PreconditionOutcome::Proceed);
  hdrs.set("if-match", "W/\"strong-1\"");
  assert_eq!(evaluate_preconditions(&hdrs, Some("\"strong-1\""), None, true), PreconditionOutcome::PreconditionFailed);

  let mut inm_hdrs = cordis_server::Headers::new();
  inm_hdrs.set("if-none-match", "W/\"strong-1\"");
  assert_eq!(evaluate_preconditions(&inm_hdrs, Some("\"strong-1\""), None, true), PreconditionOutcome::NotModified);
  assert_eq!(evaluate_preconditions(&inm_hdrs, Some("\"strong-1\""), None, false), PreconditionOutcome::PreconditionFailed);

  fx.dispose().await;
}

#[tokio::test]
async fn rfc6265bis_secure_and_host_cookie_prefixes_enforced_over_live_http() {
  use cordis_server::cookie::{CookieJar, format_set_cookie};

  // __Secure- (case-insensitive) requires Secure
  for name in ["__Secure-sid", "__secure-sid", "__SeCuRe-sid"] {
    assert!(format_set_cookie(name, "v", &CookieOptions::new().with_secure(false)).is_err(), "{name} without Secure must fail");
    assert!(format_set_cookie(name, "v", &CookieOptions::new().with_secure(true)).is_ok(), "{name} with Secure must succeed");
  }

  // __Host- (case-insensitive) requires Secure, no Domain, and Path=/
  for name in ["__Host-sid", "__host-sid", "__HoSt-sid"] {
    assert!(format_set_cookie(name, "v", &CookieOptions::new().with_secure(false)).is_err(), "{name} without Secure must fail");
    assert!(format_set_cookie(name, "v", &CookieOptions::new().with_secure(true).with_domain("example.com")).is_err(), "{name} with Domain must fail");
    assert!(format_set_cookie(name, "v", &CookieOptions::new().with_secure(true).with_path("/api")).is_err(), "{name} with non-root Path must fail");
    let mut no_path = CookieOptions::new().with_secure(true);
    no_path.path = None;
    assert!(format_set_cookie(name, "v", &no_path).is_err(), "{name} without Path=/ must fail");
    assert!(format_set_cookie(name, "v", &CookieOptions::new().with_secure(true)).is_ok(), "{name} with Secure + Path=/ + no Domain must succeed");
  }

  // Live HTTP verification via CookieJar and Response::set_cookie
  let (ctx, srv) = start_no_comp().await;
  srv
    .handle(&ctx, "GET", "/bad-host-jar", || async {
      let jar = CookieJar::new().add("__Host-bad", "1", CookieOptions::new().with_secure(true).with_path("/sub"));
      (jar, "nope")
    })
    .unwrap();
  srv
    .handle(&ctx, "GET", "/good-host-jar", || async {
      let jar = CookieJar::new().add("__Host-ok", "1", CookieOptions::new().with_secure(true)).add("__Secure-ok", "2", CookieOptions::new().with_secure(true).with_path("/app"));
      (jar, "ok")
    })
    .unwrap();

  let r_bad = send_get(&srv, "/bad-host-jar").await;
  assert_eq!(r_bad.status, 500);
  assert!(r_bad.headers().get_all("set-cookie").is_empty());

  let r_good = send_get(&srv, "/good-host-jar").await;
  assert_eq!((r_good.status, r_good.text().as_str()), (200, "ok"));
  assert_eq!(r_good.headers().get_all("set-cookie").len(), 2);

  dispose(&ctx).await;
}

#[cfg(feature = "cors")]
#[tokio::test]
async fn credentialed_cors_rejects_reflect_and_wildcards_over_live_http() {
  use cordis_server::cors::{self, CorsConfig, OriginPolicy};

  let (ctx, srv) = start_no_comp().await;

  // Reject Reflect and Any with credentials: true
  let err = cors::register(&ctx, CorsConfig { origin: OriginPolicy::Reflect, credentials: true, ..CorsConfig::default() }).unwrap_err();
  assert!(err.to_string().contains("credentials"), "unexpected error: {err}");
  let err = cors::register(&ctx, CorsConfig { origin: OriginPolicy::Any, credentials: true, ..CorsConfig::default() }).unwrap_err();
  assert!(err.to_string().contains("credentials"), "unexpected error: {err}");

  // Reject wildcard '*' in methods, allowed_headers, and exposed_headers when credentials: true
  let base_exact = CorsConfig { origin: OriginPolicy::Exact("https://app.example".into()), credentials: true, ..CorsConfig::default() };
  let err = cors::register(&ctx, CorsConfig { methods: vec!["GET".into(), " * ".into()], ..base_exact.clone() }).unwrap_err();
  assert!(err.to_string().contains("wildcard") || err.to_string().contains("credentials"), "unexpected error: {err}");
  let err = cors::register(&ctx, CorsConfig { allowed_headers: Some(vec!["*".into()]), ..base_exact.clone() }).unwrap_err();
  assert!(err.to_string().contains("wildcard") || err.to_string().contains("credentials"), "unexpected error: {err}");
  let err = cors::register(&ctx, CorsConfig { exposed_headers: vec![" * ".into()], ..base_exact.clone() }).unwrap_err();
  assert!(err.to_string().contains("wildcard") || err.to_string().contains("credentials"), "unexpected error: {err}");
  let err = cors::register_with_origin(&ctx, CorsConfig { allowed_headers: Some(vec!["*".into()]), credentials: true, ..CorsConfig::default() }, |_, _| true).unwrap_err();
  assert!(err.to_string().contains("wildcard") || err.to_string().contains("credentials"), "unexpected error: {err}");

  // Explicit origin + non-wildcard headers with credentials: true succeeds over live HTTP
  cors::register(
    &ctx,
    CorsConfig {
      origin: OriginPolicy::Exact("https://app.example".into()),
      credentials: true,
      allowed_headers: Some(vec!["x-token".into()]),
      exposed_headers: vec!["x-request-id".into()],
      ..CorsConfig::default()
    },
  )
  .unwrap();
  get_sync(&srv, &ctx, "/data", |_, res| {
    res.text("secret");
    Ok(())
  });

  let ok = send(&srv, TestRequest::get("/data").header("origin", "https://app.example")).await;
  assert_eq!(ok.status, 200);
  assert_eq!(ok.header("access-control-allow-origin").as_deref(), Some("https://app.example"));
  assert_eq!(ok.header("access-control-allow-credentials").as_deref(), Some("true"));
  assert_eq!(ok.header("access-control-expose-headers").as_deref(), Some("x-request-id"));

  let denied = send(&srv, TestRequest::get("/data").header("origin", "https://evil.example")).await;
  assert_eq!(denied.status, 200);
  assert!(denied.header("access-control-allow-origin").is_none());
  assert!(denied.header("access-control-allow-credentials").is_none());

  dispose(&ctx).await;
}

#[cfg(feature = "forwarded")]
#[tokio::test]
async fn rfc7239_forwarded_precedes_x_forwarded_headers_over_live_http() {
  use cordis_server::forwarded::TrustProxyConfig;

  let (ctx, srv) = start_with(|cfg: &mut ServerConfig| {
    cfg.compression = cordis_server::CompressionConfig::disabled();
    cfg.trust_proxy = TrustProxyConfig::Hops(1);
  })
  .await;

  get_sync(&srv, &ctx, "/who", |req, res| {
    let ip = req.client_ip().map(|ip| ip.to_string()).unwrap_or_default();
    let scheme = req.scheme();
    let host = req.host().unwrap_or("");
    res.text(format!("{ip}|{scheme}|{host}"));
    Ok(())
  });

  // Dual-header spoofing: Forwarded must win over spoofed X-Forwarded-* for IP, scheme, and host
  let dual = send(
    &srv,
    TestRequest::get("/who")
      .header("x-forwarded-for", "203.0.113.99")
      .header("x-forwarded-proto", "http")
      .header("x-forwarded-host", "spoofed.evil")
      .header("forwarded", "for=198.51.100.42;proto=https;host=real.example"),
  )
  .await;
  assert_eq!((dual.status, dual.text().as_str()), (200, "198.51.100.42|https|real.example"));

  // When Forwarded is present without proto/host, do not fall back to spoofed X-Forwarded-Proto/Host
  let partial = send(&srv, TestRequest::get("/who").header("x-forwarded-proto", "https").header("x-forwarded-host", "spoofed.evil").header("forwarded", "for=198.51.100.7")).await;
  assert_eq!(partial.status, 200);
  assert!(partial.text().starts_with("198.51.100.7|http|127.0.0.1:"), "got {}", partial.text());

  // When Forwarded is absent, X-Forwarded-* fallback still works
  let xff = send(&srv, TestRequest::get("/who").header("x-forwarded-for", "203.0.113.5").header("x-forwarded-proto", "https").header("x-forwarded-host", "legacy.example")).await;
  assert_eq!((xff.status, xff.text().as_str()), (200, "203.0.113.5|https|legacy.example"));

  dispose(&ctx).await;
}
