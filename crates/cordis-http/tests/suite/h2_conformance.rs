use std::io::{self, Read, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use cordis_http::{HttpConfig, HttpErrorCode, HttpVersion, pq_crypto_provider};
use futures_util::StreamExt;
use rustls::ServerConfig;
use tokio::sync::oneshot;

use crate::common::tls_pki::{TEST_SERVER_CERT_PEM, TEST_SERVER_KEY_PEM, pem_certs, pem_key, spawn_tls_raw_server, test_tls_config};
use crate::common::{TestServer, h2_encode_literal_headers, single_worker_http, timed, tls_cache_read_guard};

const H2_PREFACE: &[u8; 24] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";

const FRAME_DATA: u8 = 0x00;
const FRAME_HEADERS: u8 = 0x01;
const FRAME_RST_STREAM: u8 = 0x03;
const FRAME_SETTINGS: u8 = 0x04;
const FRAME_PUSH_PROMISE: u8 = 0x05;
const FRAME_PING: u8 = 0x06;
const FRAME_GOAWAY: u8 = 0x07;
const FRAME_WINDOW_UPDATE: u8 = 0x08;
const FRAME_CONTINUATION: u8 = 0x09;

const FLAG_END_STREAM: u8 = 0x01;
const FLAG_ACK: u8 = 0x01;
const FLAG_END_HEADERS: u8 = 0x04;

fn build_h2_tls_server_config() -> Arc<ServerConfig> {
  let mut cfg = ServerConfig::builder_with_provider(pq_crypto_provider(false))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(pem_certs(TEST_SERVER_CERT_PEM), pem_key(TEST_SERVER_KEY_PEM))
    .unwrap();
  cfg.alpn_protocols = vec![b"h2".to_vec()];
  Arc::new(cfg)
}

fn write_h2_frame_sync(stream: &mut impl Write, ftype: u8, flags: u8, stream_id: u32, payload: &[u8]) -> io::Result<()> {
  let len = payload.len();
  let hdr = [
    ((len >> 16) & 0xFF) as u8,
    ((len >> 8) & 0xFF) as u8,
    (len & 0xFF) as u8,
    ftype,
    flags,
    ((stream_id >> 24) & 0x7F) as u8,
    ((stream_id >> 16) & 0xFF) as u8,
    ((stream_id >> 8) & 0xFF) as u8,
    (stream_id & 0xFF) as u8,
  ];
  stream.write_all(&hdr)?;
  if !payload.is_empty() {
    stream.write_all(payload)?;
  }
  stream.flush()
}

fn read_h2_frame_sync(stream: &mut impl Read) -> io::Result<(u8, u8, u32, Vec<u8>)> {
  let mut hdr = [0u8; 9];
  stream.read_exact(&mut hdr)?;
  let len = ((hdr[0] as usize) << 16) | ((hdr[1] as usize) << 8) | (hdr[2] as usize);
  let ftype = hdr[3];
  let flags = hdr[4];
  let stream_id = u32::from_be_bytes([hdr[5] & 0x7F, hdr[6], hdr[7], hdr[8]]);
  let mut payload = vec![0u8; len];
  if len > 0 {
    stream.read_exact(&mut payload)?;
  }
  Ok((ftype, flags, stream_id, payload))
}

/// Performs the HTTP/2 server-side handshake over TLS, ACKs client SETTINGS, and returns the first
/// request stream ID once its HEADERS block is complete.
fn accept_h2_stream_sync(stream: &mut (impl Read + Write)) -> io::Result<u32> {
  let mut preface = [0u8; 24];
  stream.read_exact(&mut preface)?;
  if &preface != H2_PREFACE {
    return Err(io::Error::new(io::ErrorKind::InvalidData, "invalid HTTP/2 connection preface"));
  }
  // Send empty server SETTINGS.
  write_h2_frame_sync(stream, FRAME_SETTINGS, 0x00, 0, &[])?;

  loop {
    let (ftype, flags, sid, payload) = read_h2_frame_sync(stream)?;
    match ftype {
      FRAME_SETTINGS if (flags & FLAG_ACK) == 0 => {
        write_h2_frame_sync(stream, FRAME_SETTINGS, FLAG_ACK, 0, &[])?;
      }
      FRAME_PING if (flags & FLAG_ACK) == 0 && payload.len() == 8 => {
        write_h2_frame_sync(stream, FRAME_PING, FLAG_ACK, 0, &payload)?;
      }
      FRAME_HEADERS => {
        let mut end_headers = (flags & FLAG_END_HEADERS) != 0;
        while !end_headers {
          let (cf_type, cf_flags, _, _) = read_h2_frame_sync(stream)?;
          if cf_type != FRAME_CONTINUATION {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "expected CONTINUATION"));
          }
          end_headers = (cf_flags & FLAG_END_HEADERS) != 0;
        }
        return Ok(sid);
      }
      _ => {}
    }
  }
}

fn drain_until_close(stream: &mut impl Read) {
  let mut buf = [0u8; 256];
  while let Ok(n) = stream.read(&mut buf) {
    if n == 0 {
      break;
    }
  }
}

async fn spawn_h2_peer<F>(handler: F) -> TestServer
where
  F: Fn(&mut rustls::Stream<'_, rustls::ServerConnection, &std::net::TcpStream>, u32) + Send + Sync + 'static,
{
  let handler = Arc::new(handler);
  spawn_tls_raw_server(build_h2_tls_server_config(), move |stream| {
    let Ok(sid) = accept_h2_stream_sync(stream) else {
      return;
    };
    handler(stream, sid);
  })
  .await
}

const H2_ERR_NO_ERROR: u32 = 0x0;
const H2_ERR_PROTOCOL_ERROR: u32 = 0x1;
const H2_ERR_FLOW_CONTROL_ERROR: u32 = 0x3;
const H2_ERR_FRAME_SIZE_ERROR: u32 = 0x6;
const H2_ERR_COMPRESSION_ERROR: u32 = 0x9;

fn h2_setting(id: u16, value: u32) -> [u8; 6] {
  let mut out = [0u8; 6];
  out[0..2].copy_from_slice(&id.to_be_bytes());
  out[2..6].copy_from_slice(&value.to_be_bytes());
  out
}

fn assert_h2_protocol_rejection(err: &cordis_http::HttpError, label: &str) {
  let is_protocol = err.code() == Some(HttpErrorCode::ProtocolError);
  let is_ntex_stream_eof_err = err.code() == Some(HttpErrorCode::NetworkError) && err.message().contains("Unexpected h2 message");
  assert!(is_protocol || is_ntex_stream_eof_err, "{label}: expected HTTP/2 protocol error rejection, got: {err:?}");
}

/// Reads client frames until it observes a `RST_STREAM` or `GOAWAY` error frame (or EOF).
fn read_client_h2_error_code(stream: &mut impl Read, expected_sid: u32) -> Option<(u8, u32)> {
  while let Ok((ftype, _, sid, payload)) = read_h2_frame_sync(stream) {
    if ftype == FRAME_RST_STREAM && sid == expected_sid && payload.len() >= 4 {
      return Some((ftype, u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]])));
    }
    if ftype == FRAME_GOAWAY && payload.len() >= 8 {
      return Some((ftype, u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]])));
    }
  }
  None
}

fn h2_client() -> (cordis_core::Context, cordis_http::Http) {
  single_worker_http(HttpConfig::default().tls(test_tls_config()).http2_only())
}

#[tokio::test]
async fn rfc9113_h2_client_rejects_uppercase_forbidden_and_malformed_status_headers() {
  let _guard = tls_cache_read_guard().await;

  // 0. Baseline valid TLS h2 response proves the raw mock peer works cleanly.
  let ok_srv = spawn_h2_peer(|stream, sid| {
    let block = h2_encode_literal_headers(&[(":status", "200"), ("content-type", "text/plain")]);
    if write_h2_frame_sync(stream, FRAME_HEADERS, FLAG_END_HEADERS, sid, &block).is_ok() {
      let _ = write_h2_frame_sync(stream, FRAME_DATA, FLAG_END_STREAM, sid, b"h2-conformance-ok");
      drain_until_close(stream);
    }
  })
  .await;
  let (_ctx, http) = h2_client();
  let ok_resp = timed(http.get(format!("https://127.0.0.1:{}/ok", ok_srv.port())).send(), "baseline h2 get").await.expect("baseline TLS h2 request must succeed");
  assert_eq!((ok_resp.status, ok_resp.version()), (200, Some(HttpVersion::Http2)));
  assert_eq!(ok_resp.text().await.expect("baseline body"), "h2-conformance-ok");

  // 1. Uppercase header names (RFC 9113 §8.2.1).
  let uppercase_cases: &[(&str, &[(&str, &str)])] =
    &[("uppercase custom header", &[(":status", "200"), ("X-Upper", "1")]), ("all-caps header name", &[(":status", "200"), ("CONTENT-TYPE", "text/plain")])];
  for (label, headers) in uppercase_cases {
    let block = h2_encode_literal_headers(headers);
    let (wire_tx, wire_rx) = oneshot::channel::<Option<(u8, u32)>>();
    let wire_tx = Arc::new(std::sync::Mutex::new(Some(wire_tx)));
    let srv = spawn_h2_peer(move |stream, sid| {
      let _ = write_h2_frame_sync(stream, FRAME_HEADERS, FLAG_END_HEADERS | FLAG_END_STREAM, sid, &block);
      let obs = read_client_h2_error_code(stream, sid);
      if let Some(tx) = wire_tx.lock().unwrap().take() {
        let _ = tx.send(obs);
      }
    })
    .await;
    let (_ctx, client) = h2_client();
    let err = timed(client.get(format!("https://127.0.0.1:{}/upper", srv.port())).send(), label).await.expect_err(&format!("{label} must be rejected"));
    assert_h2_protocol_rejection(&err, label);
    let wire = timed(wire_rx, "wire error frame").await.expect("wire channel");
    assert!(matches!(wire, Some((FRAME_RST_STREAM | FRAME_GOAWAY, H2_ERR_PROTOCOL_ERROR))), "{label}: expected RST_STREAM/GOAWAY PROTOCOL_ERROR on wire, got: {wire:?}");
  }

  // 2. Forbidden connection-specific headers (RFC 9113 §8.2.2).
  let forbidden_cases: &[(&str, &str, &str)] = &[
    ("connection", "connection", "keep-alive"),
    ("keep-alive", "keep-alive", "timeout=5"),
    ("proxy-connection", "proxy-connection", "keep-alive"),
    ("transfer-encoding", "transfer-encoding", "chunked"),
    ("upgrade", "upgrade", "websocket"),
  ];
  for (label, name, value) in forbidden_cases {
    let block = h2_encode_literal_headers(&[(":status", "200"), (name, value)]);
    let (wire_tx, wire_rx) = oneshot::channel::<Option<(u8, u32)>>();
    let wire_tx = Arc::new(std::sync::Mutex::new(Some(wire_tx)));
    let srv = spawn_h2_peer(move |stream, sid| {
      let _ = write_h2_frame_sync(stream, FRAME_HEADERS, FLAG_END_HEADERS | FLAG_END_STREAM, sid, &block);
      let obs = read_client_h2_error_code(stream, sid);
      if let Some(tx) = wire_tx.lock().unwrap().take() {
        let _ = tx.send(obs);
      }
    })
    .await;
    let (_ctx, client) = h2_client();
    let err = timed(client.get(format!("https://127.0.0.1:{}/forbidden", srv.port())).send(), label).await.expect_err(&format!("forbidden header {label} must be rejected"));
    assert_h2_protocol_rejection(&err, label);
    let wire = timed(wire_rx, "wire error frame").await.expect("wire channel");
    assert!(matches!(wire, Some((FRAME_RST_STREAM | FRAME_GOAWAY, H2_ERR_PROTOCOL_ERROR))), "forbidden header {label}: expected RST_STREAM/GOAWAY PROTOCOL_ERROR on wire, got: {wire:?}");
  }

  // 3. Missing, duplicate, and misordered :status pseudo-headers (RFC 9113 §8.3 / §8.3.2).
  let pseudo_cases: &[(&str, &[(&str, &str)])] = &[
    ("missing :status", &[("content-type", "text/plain")]),
    ("duplicate :status (same)", &[(":status", "200"), (":status", "200")]),
    ("duplicate :status (different)", &[(":status", "200"), (":status", "404")]),
    ("misordered :status after regular header", &[("x-regular", "1"), (":status", "200")]),
  ];
  for (label, headers) in pseudo_cases {
    let block = h2_encode_literal_headers(headers);
    let (wire_tx, wire_rx) = oneshot::channel::<Option<(u8, u32)>>();
    let wire_tx = Arc::new(std::sync::Mutex::new(Some(wire_tx)));
    let srv = spawn_h2_peer(move |stream, sid| {
      let _ = write_h2_frame_sync(stream, FRAME_HEADERS, FLAG_END_HEADERS | FLAG_END_STREAM, sid, &block);
      let obs = read_client_h2_error_code(stream, sid);
      if let Some(tx) = wire_tx.lock().unwrap().take() {
        let _ = tx.send(obs);
      }
    })
    .await;
    let err = {
      let (_ctx, client) = h2_client();
      timed(client.get(format!("https://127.0.0.1:{}/pseudo", srv.port())).send(), label).await.expect_err(&format!("{label} must be rejected"))
    };
    assert_h2_protocol_rejection(&err, label);
    let wire = timed(wire_rx, "wire error frame").await.expect("wire channel");
    assert!(
      wire.is_none() || matches!(wire, Some((FRAME_RST_STREAM | FRAME_GOAWAY, H2_ERR_PROTOCOL_ERROR))),
      "{label}: expected RST_STREAM/GOAWAY PROTOCOL_ERROR or clean close on wire, got: {wire:?}"
    );
  }
}

#[tokio::test]
async fn rfc9113_h2_client_rejects_excessive_continuation_and_oversized_header_block() {
  let _guard = tls_cache_read_guard().await;

  // 1. Oversized HPACK header block spread across HEADERS + CONTINUATION frames.
  let frames_sent_oversized = Arc::new(AtomicUsize::new(0));
  let sent_ref = Arc::clone(&frames_sent_oversized);
  let oversized_srv = spawn_h2_peer(move |stream, sid| {
    let head = h2_encode_literal_headers(&[(":status", "200")]);
    if write_h2_frame_sync(stream, FRAME_HEADERS, 0x00, sid, &head).is_err() {
      return;
    }
    let val = "a".repeat(2048);
    let single_hdr = h2_encode_literal_headers(&[("x-oversized", &val)]);
    let _ = stream.sock.set_read_timeout(Some(std::time::Duration::from_millis(10)));
    // Cap at 128 CONTINUATION frames (~256 KiB total) so even an unbounded test peer stays bounded.
    for idx in 0..128usize {
      let flags = if idx == 127 { FLAG_END_HEADERS } else { 0x00 };
      if write_h2_frame_sync(stream, FRAME_CONTINUATION, flags, sid, &single_hdr).is_err() {
        break;
      }
      sent_ref.fetch_add(1, Ordering::Relaxed);
      match read_h2_frame_sync(stream) {
        Ok((FRAME_GOAWAY | FRAME_RST_STREAM, _, _, _)) => break,
        Ok(_) => {}
        Err(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => {}
        Err(_) => break,
      }
    }
    let _ = stream.sock.set_read_timeout(None);
    drain_until_close(stream);
  })
  .await;

  let (_ctx1, client1) = h2_client();
  let err_oversized =
    timed(client1.get(format!("https://127.0.0.1:{}/oversized-headers", oversized_srv.port())).send(), "oversized header block").await.expect_err("oversized HPACK header block must be rejected");
  assert!(
    matches!(err_oversized.code(), Some(HttpErrorCode::HeaderSectionTooLarge | HttpErrorCode::ProtocolError)),
    "expected HeaderSectionTooLarge or ProtocolError for oversized header block, got: {err_oversized:?}"
  );
  let sent_oversized = frames_sent_oversized.load(Ordering::Relaxed);
  assert!(sent_oversized < 128, "client must abort oversized header block before peer sends all 128 CONTINUATION frames, sent={sent_oversized}");

  // 2. Excessive CONTINUATION frames (many small frames without END_HEADERS).
  let cont_srv = spawn_h2_peer(move |stream, sid| {
    let head = h2_encode_literal_headers(&[(":status", "200")]);
    if write_h2_frame_sync(stream, FRAME_HEADERS, 0x00, sid, &head).is_err() {
      return;
    }
    let small_hdr = h2_encode_literal_headers(&[("x-cont", "v")]);
    for idx in 0..2048usize {
      let flags = if idx == 2047 { FLAG_END_HEADERS } else { 0x00 };
      if write_h2_frame_sync(stream, FRAME_CONTINUATION, flags, sid, &small_hdr).is_err() {
        break;
      }
    }
    drain_until_close(stream);
  })
  .await;

  let (_ctx2, client2) = h2_client();
  let err_cont = timed(client2.get(format!("https://127.0.0.1:{}/excessive-continuation", cont_srv.port())).send(), "excessive CONTINUATION frames")
    .await
    .expect_err("excessive CONTINUATION frames must be rejected");
  assert!(
    matches!(err_cont.code(), Some(HttpErrorCode::HeaderSectionTooLarge | HttpErrorCode::ProtocolError)),
    "expected HeaderSectionTooLarge or ProtocolError for excessive CONTINUATION frames, got: {err_cont:?}"
  );
}

#[tokio::test]
async fn rfc9113_h2_client_handles_graceful_goaway_and_drains_connection() {
  let _guard = tls_cache_read_guard().await;

  let conn_seq = Arc::new(AtomicUsize::new(0));
  let reused_drained = Arc::new(AtomicBool::new(false));
  let (chunk1_seen_tx, chunk1_seen_rx) = oneshot::channel::<()>();
  let chunk1_seen_rx = Arc::new(std::sync::Mutex::new(Some(chunk1_seen_rx)));

  let conn_seq_s = Arc::clone(&conn_seq);
  let reused_s = Arc::clone(&reused_drained);
  let rx_s = Arc::clone(&chunk1_seen_rx);

  let srv = spawn_tls_raw_server(build_h2_tls_server_config(), move |stream| {
    let conn_idx = conn_seq_s.fetch_add(1, Ordering::SeqCst);
    let Ok(sid) = accept_h2_stream_sync(stream) else {
      return;
    };

    if conn_idx == 0 {
      // Connection 1: start response for active stream 1, pause until client reads chunk 1,
      // then send graceful GOAWAY (NO_ERROR, last_stream_id = sid) before finishing stream 1.
      let head = h2_encode_literal_headers(&[(":status", "200"), ("content-type", "text/plain")]);
      if write_h2_frame_sync(stream, FRAME_HEADERS, FLAG_END_HEADERS, sid, &head).is_err() {
        return;
      }
      if write_h2_frame_sync(stream, FRAME_DATA, 0x00, sid, b"part1-").is_err() {
        return;
      }

      if let Some(rx) = rx_s.lock().unwrap().take() {
        let _ = rx.blocking_recv();
      }

      // Send GOAWAY with last_stream_id = sid and error_code = 0 (NO_ERROR).
      let mut goaway = [0u8; 8];
      goaway[0..4].copy_from_slice(&(sid & 0x7FFF_FFFF).to_be_bytes());
      goaway[4..8].copy_from_slice(&H2_ERR_NO_ERROR.to_be_bytes());
      if write_h2_frame_sync(stream, FRAME_GOAWAY, 0x00, 0, &goaway).is_err() {
        return;
      }

      // Finish the in-flight stream cleanly after GOAWAY.
      if write_h2_frame_sync(stream, FRAME_DATA, FLAG_END_STREAM, sid, b"part2").is_err() {
        return;
      }

      // Keep reading until EOF to confirm the client never opens another stream on this drained connection.
      while let Ok((ftype, _, next_sid, _)) = read_h2_frame_sync(stream) {
        if ftype == FRAME_HEADERS && next_sid > sid {
          reused_s.store(true, Ordering::SeqCst);
          let _ = write_h2_frame_sync(stream, FRAME_RST_STREAM, 0x00, next_sid, &7u32.to_be_bytes());
          break;
        }
      }
    } else {
      // Connection 2: fresh connection established for subsequent request after GOAWAY.
      let head = h2_encode_literal_headers(&[(":status", "200"), ("content-type", "text/plain")]);
      if write_h2_frame_sync(stream, FRAME_HEADERS, FLAG_END_HEADERS, sid, &head).is_ok() {
        let _ = write_h2_frame_sync(stream, FRAME_DATA, FLAG_END_STREAM, sid, b"fresh-conn-ok");
        drain_until_close(stream);
      }
    }
  })
  .await;

  let (_ctx, http) = h2_client();
  let url1 = format!("https://127.0.0.1:{}/in-flight", srv.port());
  let resp1 = timed(http.get(&url1).send(), "in-flight h2 response headers").await.expect("in-flight stream headers must succeed");
  assert_eq!((resp1.status, resp1.version()), (200, Some(HttpVersion::Http2)));

  let mut body_stream = resp1.stream();
  let first_chunk = timed(body_stream.next(), "first DATA chunk").await.expect("expected first chunk").expect("first chunk ok");
  assert_eq!(first_chunk.as_ref(), b"part1-");

  // Signal server to send GOAWAY(NO_ERROR) followed by the rest of stream 1.
  let _ = chunk1_seen_tx.send(());

  let mut collected = first_chunk.to_vec();
  while let Some(chunk) = timed(body_stream.next(), "remaining DATA chunks after GOAWAY").await {
    collected.extend_from_slice(&chunk.expect("in-flight stream must complete cleanly after graceful GOAWAY"));
  }
  assert_eq!(collected, b"part1-part2");

  // Subsequent request must establish a fresh connection and not reuse the drained connection.
  let url2 = format!("https://127.0.0.1:{}/after-goaway", srv.port());
  let resp2 = timed(http.get(&url2).send(), "post-GOAWAY request").await.expect("post-GOAWAY request must succeed on a fresh connection");
  assert_eq!((resp2.status, resp2.version()), (200, Some(HttpVersion::Http2)));
  assert_eq!(resp2.text().await.expect("post-GOAWAY body"), "fresh-conn-ok");

  assert!(!reused_drained.load(Ordering::SeqCst), "client must not reuse a connection that sent GOAWAY");
  assert_eq!(conn_seq.load(Ordering::SeqCst), 2, "client must open a fresh TLS/h2 connection after GOAWAY");
}

#[tokio::test]
async fn rfc9113_h2_client_rejects_hpack_continuation_window_update_and_cl_mismatch() {
  let _guard = tls_cache_read_guard().await;

  // 1. HPACK COMPRESSION_ERROR (RFC 9113 §4.3 / RFC 7541 §6.1: indexed header field with index 0).
  {
    let (wire_tx, wire_rx) = oneshot::channel::<Option<(u8, u32)>>();
    let wire_tx = Arc::new(std::sync::Mutex::new(Some(wire_tx)));
    let srv = spawn_h2_peer(move |stream, sid| {
      let _ = write_h2_frame_sync(stream, FRAME_HEADERS, FLAG_END_HEADERS | FLAG_END_STREAM, sid, &[0x80]);
      let obs = read_client_h2_error_code(stream, sid);
      if let Some(tx) = wire_tx.lock().unwrap().take() {
        let _ = tx.send(obs);
      }
    })
    .await;
    let (_ctx, client) = h2_client();
    let err = timed(client.get(format!("https://127.0.0.1:{}/hpack-err", srv.port())).send(), "HPACK COMPRESSION_ERROR").await.expect_err("invalid HPACK block must be rejected");
    assert_h2_protocol_rejection(&err, "HPACK COMPRESSION_ERROR");
    let wire = timed(wire_rx, "HPACK wire error frame").await.expect("wire channel");
    assert_eq!(wire, Some((FRAME_GOAWAY, H2_ERR_COMPRESSION_ERROR)), "HPACK error must emit GOAWAY(COMPRESSION_ERROR), got: {wire:?}");
  }

  // 2. Invalid CONTINUATION framing (RFC 9113 §6.10):
  //    (a) unsolicited CONTINUATION without preceding HEADERS
  //    (b) interleaved PING between HEADERS (without END_HEADERS) and CONTINUATION
  for (label, interleaved) in [("unsolicited CONTINUATION", false), ("interleaved PING before CONTINUATION", true)] {
    let (wire_tx, wire_rx) = oneshot::channel::<Option<(u8, u32)>>();
    let wire_tx = Arc::new(std::sync::Mutex::new(Some(wire_tx)));
    let srv = spawn_h2_peer(move |stream, sid| {
      let head = h2_encode_literal_headers(&[(":status", "200")]);
      if interleaved {
        if write_h2_frame_sync(stream, FRAME_HEADERS, 0x00, sid, &head).is_ok() {
          let _ = write_h2_frame_sync(stream, FRAME_PING, 0x00, 0, &[0u8; 8]);
          let _ = write_h2_frame_sync(stream, FRAME_CONTINUATION, FLAG_END_HEADERS | FLAG_END_STREAM, sid, &[]);
        }
      } else {
        let _ = write_h2_frame_sync(stream, FRAME_CONTINUATION, FLAG_END_HEADERS, sid, &head);
      }
      let obs = read_client_h2_error_code(stream, sid);
      if let Some(tx) = wire_tx.lock().unwrap().take() {
        let _ = tx.send(obs);
      }
    })
    .await;
    let (_ctx, client) = h2_client();
    let err = timed(client.get(format!("https://127.0.0.1:{}/bad-cont", srv.port())).send(), label).await.expect_err(&format!("{label} must be rejected"));
    assert_h2_protocol_rejection(&err, label);
    let wire = timed(wire_rx, "CONTINUATION wire error frame").await.expect("wire channel");
    assert_eq!(wire, Some((FRAME_GOAWAY, H2_ERR_PROTOCOL_ERROR)), "{label} must emit GOAWAY(PROTOCOL_ERROR), got: {wire:?}");
  }

  // 3. WINDOW_UPDATE with zero increment (RFC 9113 §6.9): connection-level (sid=0) and stream-level (sid=stream).
  for (label, conn_level) in [("connection WINDOW_UPDATE(0)", true), ("stream WINDOW_UPDATE(0)", false)] {
    let (wire_tx, wire_rx) = oneshot::channel::<Option<(u8, u32)>>();
    let wire_tx = Arc::new(std::sync::Mutex::new(Some(wire_tx)));
    let srv = spawn_h2_peer(move |stream, sid| {
      let target_sid = if conn_level { 0 } else { sid };
      let _ = write_h2_frame_sync(stream, FRAME_WINDOW_UPDATE, 0x00, target_sid, &0u32.to_be_bytes());
      let obs = read_client_h2_error_code(stream, sid);
      if let Some(tx) = wire_tx.lock().unwrap().take() {
        let _ = tx.send(obs);
      }
    })
    .await;
    let (_ctx, client) = h2_client();
    let err = timed(client.get(format!("https://127.0.0.1:{}/wu-zero", srv.port())).send(), label).await.expect_err(&format!("{label} must be rejected"));
    assert_h2_protocol_rejection(&err, label);
    let wire = timed(wire_rx, "WINDOW_UPDATE(0) wire error frame").await.expect("wire channel");
    if conn_level {
      assert_eq!(wire, Some((FRAME_GOAWAY, H2_ERR_PROTOCOL_ERROR)), "{label} must emit GOAWAY(PROTOCOL_ERROR), got: {wire:?}");
    } else {
      assert!(matches!(wire, Some((FRAME_RST_STREAM | FRAME_GOAWAY, H2_ERR_PROTOCOL_ERROR))), "{label} must emit RST_STREAM/GOAWAY(PROTOCOL_ERROR), got: {wire:?}");
    }
  }

  // 4. Content-Length vs DATA mismatch (RFC 9113 §8.1.1): both overflow and underflow.
  for (label, declared_cl, body) in [("Content-Length overflow", "3", b"abcdef".as_slice()), ("Content-Length underflow", "10", b"abc".as_slice())] {
    let block = h2_encode_literal_headers(&[(":status", "200"), ("content-length", declared_cl)]);
    let body = body.to_vec();
    let (wire_tx, wire_rx) = oneshot::channel::<Option<(u8, u32)>>();
    let wire_tx = Arc::new(std::sync::Mutex::new(Some(wire_tx)));
    let srv = spawn_h2_peer(move |stream, sid| {
      if write_h2_frame_sync(stream, FRAME_HEADERS, FLAG_END_HEADERS, sid, &block).is_ok() {
        let _ = write_h2_frame_sync(stream, FRAME_DATA, FLAG_END_STREAM, sid, &body);
      }
      let obs = read_client_h2_error_code(stream, sid);
      if let Some(tx) = wire_tx.lock().unwrap().take() {
        let _ = tx.send(obs);
      }
    })
    .await;
    let (_ctx, client) = h2_client();
    let outcome = match timed(client.get(format!("https://127.0.0.1:{}/cl-mismatch", srv.port())).send(), label).await {
      Err(err) => Err(err),
      Ok(resp) => timed(resp.bytes(), label).await,
    };
    let err = outcome.expect_err(&format!("{label} must be rejected"));
    assert_h2_protocol_rejection(&err, label);
    let wire = timed(wire_rx, "Content-Length mismatch wire error frame").await.expect("wire channel");
    assert!(matches!(wire, Some((FRAME_RST_STREAM | FRAME_GOAWAY, H2_ERR_PROTOCOL_ERROR))), "{label} must emit RST_STREAM/GOAWAY(PROTOCOL_ERROR), got: {wire:?}");
  }
}

#[tokio::test]
async fn rfc9113_h2_client_rejects_malformed_settings_window_overflow_ping_stream0_and_push_promise() {
  let _guard = tls_cache_read_guard().await;

  // 1. Out-of-range peer SETTINGS (RFC 9113 §6.5.2):
  //    ENABLE_PUSH (0x2) > 1 -> PROTOCOL_ERROR
  //    INITIAL_WINDOW_SIZE (0x4) > 2^31-1 -> FLOW_CONTROL_ERROR
  //    MAX_FRAME_SIZE (0x5) < 16384 or > 16777215 -> PROTOCOL_ERROR
  let settings_cases: &[(&str, [u8; 6], u32)] = &[
    ("SETTINGS ENABLE_PUSH=2", h2_setting(0x0002, 2), H2_ERR_PROTOCOL_ERROR),
    ("SETTINGS INITIAL_WINDOW_SIZE > 2^31-1", h2_setting(0x0004, 0x8000_0000), H2_ERR_FLOW_CONTROL_ERROR),
    ("SETTINGS MAX_FRAME_SIZE < 16384", h2_setting(0x0005, 16_383), H2_ERR_PROTOCOL_ERROR),
    ("SETTINGS MAX_FRAME_SIZE > 16777215", h2_setting(0x0005, 16_777_216), H2_ERR_PROTOCOL_ERROR),
  ];
  for &(label, payload, expected_err) in settings_cases {
    let (wire_tx, wire_rx) = oneshot::channel::<Option<(u8, u32)>>();
    let wire_tx = Arc::new(std::sync::Mutex::new(Some(wire_tx)));
    let srv = spawn_h2_peer(move |stream, sid| {
      let _ = write_h2_frame_sync(stream, FRAME_SETTINGS, 0x00, 0, &payload);
      let obs = read_client_h2_error_code(stream, sid);
      if let Some(tx) = wire_tx.lock().unwrap().take() {
        let _ = tx.send(obs);
      }
    })
    .await;
    let (_ctx, client) = h2_client();
    let err = timed(client.get(format!("https://127.0.0.1:{}/bad-settings", srv.port())).send(), label).await.expect_err(&format!("{label} must be rejected"));
    assert_h2_protocol_rejection(&err, label);
    let wire = timed(wire_rx, "SETTINGS wire error frame").await.expect("wire channel");
    assert_eq!(wire, Some((FRAME_GOAWAY, expected_err)), "{label}: expected GOAWAY({expected_err:#x}), got: {wire:?}");
  }

  // 2. Peer WINDOW_UPDATE overflow above 2^31 - 1 (RFC 9113 §6.9.1): connection-level and stream-level.
  for (label, conn_level) in [("connection WINDOW_UPDATE overflow", true), ("stream WINDOW_UPDATE overflow", false)] {
    let (wire_tx, wire_rx) = oneshot::channel::<Option<(u8, u32)>>();
    let wire_tx = Arc::new(std::sync::Mutex::new(Some(wire_tx)));
    let srv = spawn_h2_peer(move |stream, sid| {
      let target_sid = if conn_level { 0 } else { sid };
      let _ = write_h2_frame_sync(stream, FRAME_WINDOW_UPDATE, 0x00, target_sid, &0x7FFF_FFFFu32.to_be_bytes());
      let obs = read_client_h2_error_code(stream, sid);
      if let Some(tx) = wire_tx.lock().unwrap().take() {
        let _ = tx.send(obs);
      }
    })
    .await;
    let (_ctx, client) = h2_client();
    let err = timed(client.get(format!("https://127.0.0.1:{}/wu-overflow", srv.port())).send(), label).await.expect_err(&format!("{label} must be rejected"));
    assert_h2_protocol_rejection(&err, label);
    let wire = timed(wire_rx, "WINDOW_UPDATE overflow wire error frame").await.expect("wire channel");
    if conn_level {
      assert_eq!(wire, Some((FRAME_GOAWAY, H2_ERR_FLOW_CONTROL_ERROR)), "{label} must emit GOAWAY(FLOW_CONTROL_ERROR), got: {wire:?}");
    } else {
      assert!(matches!(wire, Some((FRAME_RST_STREAM | FRAME_GOAWAY, H2_ERR_FLOW_CONTROL_ERROR))), "{label} must emit RST_STREAM/GOAWAY(FLOW_CONTROL_ERROR), got: {wire:?}");
    }
  }

  // 3. Invalid peer PING (RFC 9113 §6.7): non-zero stream (PROTOCOL_ERROR) and payload length != 8 (FRAME_SIZE_ERROR).
  let ping_cases: &[(&str, bool, &[u8], u32)] = &[("PING on non-zero stream", true, &[0u8; 8], H2_ERR_PROTOCOL_ERROR), ("PING with payload length 4", false, &[0u8; 4], H2_ERR_FRAME_SIZE_ERROR)];
  for &(label, use_stream_id, payload, expected_err) in ping_cases {
    let payload = payload.to_vec();
    let (wire_tx, wire_rx) = oneshot::channel::<Option<(u8, u32)>>();
    let wire_tx = Arc::new(std::sync::Mutex::new(Some(wire_tx)));
    let srv = spawn_h2_peer(move |stream, sid| {
      let target_sid = if use_stream_id { sid } else { 0 };
      let _ = write_h2_frame_sync(stream, FRAME_PING, 0x00, target_sid, &payload);
      let obs = read_client_h2_error_code(stream, sid);
      if let Some(tx) = wire_tx.lock().unwrap().take() {
        let _ = tx.send(obs);
      }
    })
    .await;
    let (_ctx, client) = h2_client();
    let err = timed(client.get(format!("https://127.0.0.1:{}/bad-ping", srv.port())).send(), label).await.expect_err(&format!("{label} must be rejected"));
    assert_h2_protocol_rejection(&err, label);
    let wire = timed(wire_rx, "PING wire error frame").await.expect("wire channel");
    assert_eq!(wire, Some((FRAME_GOAWAY, expected_err)), "{label}: expected GOAWAY({expected_err:#x}), got: {wire:?}");
  }

  // 4. Peer DATA and RST_STREAM on stream 0 (RFC 9113 §6.1 / §6.4 -> GOAWAY(PROTOCOL_ERROR)).
  let stream0_cases: &[(&str, u8, &[u8])] = &[("DATA on stream 0", FRAME_DATA, b"bad"), ("RST_STREAM on stream 0", FRAME_RST_STREAM, &[0, 0, 0, 0])];
  for &(label, ftype, payload) in stream0_cases {
    let payload = payload.to_vec();
    let (wire_tx, wire_rx) = oneshot::channel::<Option<(u8, u32)>>();
    let wire_tx = Arc::new(std::sync::Mutex::new(Some(wire_tx)));
    let srv = spawn_h2_peer(move |stream, sid| {
      let _ = write_h2_frame_sync(stream, ftype, 0x00, 0, &payload);
      let obs = read_client_h2_error_code(stream, sid);
      if let Some(tx) = wire_tx.lock().unwrap().take() {
        let _ = tx.send(obs);
      }
    })
    .await;
    let (_ctx, client) = h2_client();
    let err = timed(client.get(format!("https://127.0.0.1:{}/stream0", srv.port())).send(), label).await.expect_err(&format!("{label} must be rejected"));
    assert_h2_protocol_rejection(&err, label);
    let wire = timed(wire_rx, "stream-0 wire error frame").await.expect("wire channel");
    assert_eq!(wire, Some((FRAME_GOAWAY, H2_ERR_PROTOCOL_ERROR)), "{label} must emit GOAWAY(PROTOCOL_ERROR), got: {wire:?}");
  }

  // 5. Peer PUSH_PROMISE rejection when client advertises SETTINGS_ENABLE_PUSH=0 (RFC 9113 §6.6 / §8.4).
  {
    let (wire_tx, wire_rx) = oneshot::channel::<Option<(u8, u32)>>();
    let wire_tx = Arc::new(std::sync::Mutex::new(Some(wire_tx)));
    let srv = spawn_h2_peer(move |stream, sid| {
      let promised_hdrs = h2_encode_literal_headers(&[(":method", "GET"), (":scheme", "https"), (":path", "/pushed"), (":authority", "127.0.0.1")]);
      let mut push_payload = Vec::with_capacity(4 + promised_hdrs.len());
      push_payload.extend_from_slice(&2u32.to_be_bytes());
      push_payload.extend_from_slice(&promised_hdrs);
      let _ = write_h2_frame_sync(stream, FRAME_PUSH_PROMISE, FLAG_END_HEADERS, sid, &push_payload);
      let obs = read_client_h2_error_code(stream, sid);
      if let Some(tx) = wire_tx.lock().unwrap().take() {
        let _ = tx.send(obs);
      }
    })
    .await;
    let (_ctx, client) = h2_client();
    let err = timed(client.get(format!("https://127.0.0.1:{}/push-promise", srv.port())).send(), "PUSH_PROMISE when ENABLE_PUSH=0")
      .await
      .expect_err("PUSH_PROMISE must be rejected when SETTINGS_ENABLE_PUSH=0");
    assert_h2_protocol_rejection(&err, "PUSH_PROMISE when ENABLE_PUSH=0");
    let wire = timed(wire_rx, "PUSH_PROMISE wire error frame").await.expect("wire channel");
    assert_eq!(wire, Some((FRAME_GOAWAY, H2_ERR_PROTOCOL_ERROR)), "PUSH_PROMISE when ENABLE_PUSH=0 must emit GOAWAY(PROTOCOL_ERROR), got: {wire:?}");
  }
}

#[tokio::test]
async fn http2_transport_tuning_validation_and_wire_settings() {
  let _guard = tls_cache_read_guard().await;

  // 1. Config validation rejects out-of-range HTTP/2 flow-control & frame sizes.
  assert_eq!(cordis_http::validate_http_config(&HttpConfig::new().http2_initial_stream_window_size(cordis_http::HTTP2_MAX_WINDOW_SIZE + 1)).unwrap_err().path, "http2_initial_stream_window_size");
  assert_eq!(cordis_http::validate_http_config(&HttpConfig::new().http2_initial_connection_window_size(65_534)).unwrap_err().path, "http2_initial_connection_window_size");
  assert_eq!(
    cordis_http::validate_http_config(&HttpConfig::new().http2_initial_connection_window_size(cordis_http::HTTP2_MAX_WINDOW_SIZE + 1)).unwrap_err().path,
    "http2_initial_connection_window_size"
  );
  assert_eq!(cordis_http::validate_http_config(&HttpConfig::new().http2_max_frame_size(16_383)).unwrap_err().path, "http2_max_frame_size");
  assert_eq!(cordis_http::validate_http_config(&HttpConfig::new().http2_max_frame_size(16_777_216)).unwrap_err().path, "http2_max_frame_size");

  // Valid boundary values pass validation.
  cordis_http::validate_http_config(
    &HttpConfig::new().http2_initial_stream_window_size(131_072).http2_initial_connection_window_size(262_144).http2_max_frame_size(32_768).http2_keep_alive_interval(5_000),
  )
  .unwrap();

  // 2. Wire verification: client transmits configured SETTINGS_INITIAL_WINDOW_SIZE,
  // SETTINGS_MAX_FRAME_SIZE, and connection WINDOW_UPDATE over HTTP/2.
  let (obs_tx, obs_rx) = oneshot::channel::<(Vec<(u16, u32)>, Option<u32>)>();
  let obs_tx = Arc::new(std::sync::Mutex::new(Some(obs_tx)));
  let srv = spawn_tls_raw_server(build_h2_tls_server_config(), move |mut stream| {
    let mut preface = [0u8; 24];
    if stream.read_exact(&mut preface).is_err() || &preface != H2_PREFACE {
      return;
    }
    if write_h2_frame_sync(&mut stream, FRAME_SETTINGS, 0x00, 0, &[]).is_err() {
      return;
    }
    let mut settings_pairs = Vec::new();
    let mut conn_window_update = None;
    let req_sid = loop {
      let Ok((ftype, flags, sid, payload)) = read_h2_frame_sync(&mut stream) else { return };
      match ftype {
        FRAME_SETTINGS if (flags & FLAG_ACK) == 0 => {
          for chunk in payload.as_chunks::<6>().0 {
            let id = u16::from_be_bytes([chunk[0], chunk[1]]);
            let val = u32::from_be_bytes([chunk[2], chunk[3], chunk[4], chunk[5]]);
            settings_pairs.push((id, val));
          }
          let _ = write_h2_frame_sync(&mut stream, FRAME_SETTINGS, FLAG_ACK, 0, &[]);
        }
        FRAME_WINDOW_UPDATE if sid == 0 && payload.len() == 4 => {
          conn_window_update = Some(u32::from_be_bytes([payload[0], payload[1], payload[2], payload[3]]) & 0x7FFF_FFFF);
        }
        FRAME_HEADERS if (flags & FLAG_END_HEADERS) != 0 => break sid,
        _ => {}
      }
    };
    if let Some(tx) = obs_tx.lock().unwrap().take() {
      let _ = tx.send((settings_pairs, conn_window_update));
    }
    let hdrs = h2_encode_literal_headers(&[(":status", "200"), ("content-type", "text/plain")]);
    let _ = write_h2_frame_sync(&mut stream, FRAME_HEADERS, FLAG_END_HEADERS, req_sid, &hdrs);
    let _ = write_h2_frame_sync(&mut stream, FRAME_DATA, FLAG_END_STREAM, req_sid, b"h2-tuned-ok");
  })
  .await;

  let (_ctx, client) = single_worker_http(
    HttpConfig::new()
      .tls(test_tls_config())
      .http2_only()
      .http2_initial_stream_window_size(131_072)
      .http2_initial_connection_window_size(262_144)
      .http2_max_frame_size(32_768)
      .http2_keep_alive_interval_duration(std::time::Duration::from_secs(5))
      .timeout(5_000),
  );
  let resp = timed(client.get(format!("https://127.0.0.1:{}/tuned", srv.port())).send(), "h2 tuned request").await.unwrap();
  assert_eq!(resp.status, 200);
  assert_eq!(resp.version(), Some(HttpVersion::Http2));
  assert_eq!(resp.text().await.unwrap(), "h2-tuned-ok");

  let (settings, conn_wu) = timed(obs_rx, "h2 wire settings").await.unwrap();
  // RFC 9113 §6.5.2: SETTINGS_INITIAL_WINDOW_SIZE = 0x4, SETTINGS_MAX_FRAME_SIZE = 0x5.
  assert!(settings.contains(&(0x4, 131_072)), "expected SETTINGS_INITIAL_WINDOW_SIZE=131072, got: {settings:?}");
  assert!(settings.contains(&(0x5, 32_768)), "expected SETTINGS_MAX_FRAME_SIZE=32768, got: {settings:?}");
  assert_eq!(conn_wu, Some(262_144 - 65_535), "expected connection WINDOW_UPDATE increment for 262144 window, got: {conn_wu:?}");

  // 3. Per-request override with invalid max_frame_size fails with ConfigError.
  let err = client.get(format!("https://127.0.0.1:{}/bad", srv.port())).http2_max_frame_size(1024).send().await.unwrap_err();
  assert_eq!(err.code(), Some(HttpErrorCode::ConfigError));
}

#[tokio::test]
async fn rfc9113_h2_client_rejects_status_101_and_upgrade_requests() {
  let _guard = tls_cache_read_guard().await;

  // 1. Server returning :status: 101 over HTTP/2 is rejected as a protocol error (RFC 9113 §8.6).
  for (label, flags) in [(":status 101 without END_STREAM", FLAG_END_HEADERS), (":status 101 with END_STREAM", FLAG_END_HEADERS | FLAG_END_STREAM)] {
    let block = h2_encode_literal_headers(&[(":status", "101")]);
    let (wire_tx, wire_rx) = oneshot::channel::<Option<(u8, u32)>>();
    let wire_tx = Arc::new(std::sync::Mutex::new(Some(wire_tx)));
    let srv = spawn_h2_peer(move |stream, sid| {
      let _ = write_h2_frame_sync(stream, FRAME_HEADERS, flags, sid, &block);
      let obs = read_client_h2_error_code(stream, sid);
      if let Some(tx) = wire_tx.lock().unwrap().take() {
        let _ = tx.send(obs);
      }
    })
    .await;
    let err = {
      let (_ctx, client) = h2_client();
      timed(client.get(format!("https://127.0.0.1:{}/status-101", srv.port())).send(), label).await.expect_err(&format!("{label} must be rejected"))
    };
    assert_h2_protocol_rejection(&err, label);
    let wire = timed(wire_rx, "status-101 wire error frame").await.expect("wire channel");
    assert!(
      wire.is_none() || matches!(wire, Some((FRAME_RST_STREAM | FRAME_GOAWAY, H2_ERR_PROTOCOL_ERROR))),
      "{label}: expected RST_STREAM/GOAWAY PROTOCOL_ERROR or clean close on wire, got: {wire:?}"
    );
  }

  // 2. Client requests with Upgrade or Connection: Upgrade under Http2Only / Http2PriorKnowledge
  //    are rejected before connecting (RFC 9113 §8.6).
  let hits = Arc::new(AtomicUsize::new(0));
  let hits_srv = Arc::clone(&hits);
  let srv = spawn_h2_peer(move |_stream, _sid| {
    hits_srv.fetch_add(1, Ordering::SeqCst);
  })
  .await;

  let (_ctx_h2, h2_only) = h2_client();
  let https_url = format!("https://127.0.0.1:{}/h2-upgrade", srv.port());
  for (label, hdrs) in [
    ("Http2Only + Upgrade", vec![("Upgrade", "websocket")]),
    ("Http2Only + Connection: Upgrade", vec![("Connection", "Upgrade")]),
    ("Http2Only + Connection: keep-alive, upgrade", vec![("Connection", "keep-alive, upgrade")]),
    ("Http2Only + Upgrade + Connection", vec![("Connection", "Upgrade"), ("Upgrade", "echo-proto")]),
  ] {
    let mut rb = h2_only.get(&https_url);
    for (k, v) in hdrs {
      rb = rb.header(k, v);
    }
    let err = rb.send().await.expect_err(&format!("{label} must be rejected"));
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError), "{label}: expected ConfigError, got: {err:?}");
  }

  let (_ctx_h2c, h2c) = single_worker_http(HttpConfig::default().http2_prior_knowledge());
  let http_url = format!("http://127.0.0.1:{}/h2c-upgrade", srv.port());
  for (label, hdrs) in [
    ("Http2PriorKnowledge + Upgrade", vec![("Upgrade", "h2c")]),
    ("Http2PriorKnowledge + Connection: Upgrade", vec![("Connection", "Upgrade")]),
    ("Http2PriorKnowledge + Upgrade + Connection", vec![("Connection", "Upgrade"), ("Upgrade", "websocket")]),
  ] {
    let mut rb = h2c.get(&http_url);
    for (k, v) in hdrs {
      rb = rb.header(k, v);
    }
    let err = rb.send().await.expect_err(&format!("{label} must be rejected"));
    assert_eq!(err.code(), Some(HttpErrorCode::ConfigError), "{label}: expected ConfigError, got: {err:?}");
  }

  assert_eq!(hits.load(Ordering::SeqCst), 0, "forbidden HTTP/2 upgrade requests must fail before connecting");
}
