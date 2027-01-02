use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use bytes::Bytes;
use cordis_http::{HttpConfig, HttpError, HttpErrorCode, HttpHeaders, RequestBody, RequestConfig, ready_trailers};
use futures_util::stream;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

use crate::common::{
  accept_h2_get_stream, h2_decode_literal_block, h2_encode_literal_headers, http_with_transport, read_h1_request_full, read_h1_request_with_trailers, read_h2_frame, request_path, single_worker_http,
  single_worker_transport, write_h2_frame,
};

#[tokio::test]
async fn http1_chunked_request_and_response_trailers_roundtrip() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind h1 trailer server");
  let port = listener.local_addr().unwrap().port();
  let (req_tx, req_rx) = tokio::sync::mpsc::unbounded_channel::<(Vec<u8>, Vec<(String, String)>)>();
  let server_task = tokio::spawn(async move {
    for idx in 0..3usize {
      let (mut sock, _) = listener.accept().await.expect("accept");
      let (head, body, trailers) = read_h1_request_with_trailers(&mut sock).await;
      assert!(head.to_ascii_lowercase().contains("transfer-encoding: chunked"), "expected chunked request: {head}");
      req_tx.send((body, trailers)).unwrap();
      let payload = format!("reply-{idx}");
      let resp =
        format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n{payload}\r\n0\r\nX-Resp-Idx: {idx}\r\nX-Multi: first\r\nX-Multi: second\r\n\r\n", payload.len());
      sock.write_all(resp.as_bytes()).await.expect("write h1 chunked response");
    }
  });

  let (_ctx, http) = single_worker_http(HttpConfig::default());
  let url = format!("http://127.0.0.1:{port}/trailers");

  // 1. Streaming body + async trailers resolved after chunks complete.
  let (tr_tx, tr_rx) = oneshot::channel::<Result<Option<HttpHeaders>, HttpError>>();
  let body_stream = stream::unfold((0u8, Some(tr_tx)), |(step, mut tx)| async move {
    match step {
      0 => Some((Ok(Bytes::from_static(b"chunk-one-")), (1, tx))),
      1 => {
        if let Some(sender) = tx.take() {
          let mut h = HttpHeaders::new();
          h.append("x-req-stream", "stream-val");
          h.append("x-digest", "sha256=abc123");
          let _ = sender.send(Ok(Some(h)));
        }
        Some((Ok(Bytes::from_static(b"chunk-two")), (2, None)))
      }
      _ => None,
    }
  });
  let cfg = RequestConfig::new().method("POST").body(RequestBody::stream_with_trailers(Box::pin(body_stream), None, Box::pin(async move { tr_rx.await.unwrap() })));
  let resp = http.request(&url, cfg).await.expect("streaming trailer request");
  assert_eq!(resp.status, 200);
  assert!(resp.headers.get("x-cordis-internal-trailer-id").is_none(), "internal correlation header must not leak");
  let resp_tr_fut = resp.take_trailers_receiver().expect("h1 chunked response should expose trailers receiver");
  assert_eq!(resp.text().await.expect("read body"), "reply-0");
  let resp_tr = resp_tr_fut.await.expect("trailers ok").expect("some trailers");
  assert_eq!(resp_tr.get("x-resp-idx"), Some("0"));
  assert_eq!(resp_tr.get_all("x-multi"), vec!["first", "second"]);

  // 2. Buffered body + ready trailers.
  let mut buf_tr = HttpHeaders::new();
  buf_tr.append("x-req-buf", "buffered-ok");
  let cfg = RequestConfig::new().method("POST").body(RequestBody::bytes(b"buffered-payload".to_vec()).with_trailers(ready_trailers(Some(buf_tr))));
  let resp = http.request(&url, cfg).await.expect("buffered trailer request");
  let resp_tr_fut = resp.take_trailers_receiver().expect("trailers receiver");
  assert_eq!(resp.text().await.expect("read body"), "reply-1");
  let resp_tr = resp_tr_fut.await.expect("trailers ok").expect("some trailers");
  assert_eq!(resp_tr.get("x-resp-idx"), Some("1"));

  // 3. Empty body + ready trailers.
  let mut empty_tr = HttpHeaders::new();
  empty_tr.append("x-empty-req", "only-trailer");
  let cfg = RequestConfig::new().method("POST").body(RequestBody::Empty.with_trailers(ready_trailers(Some(empty_tr))));
  let resp = http.request(&url, cfg).await.expect("empty body trailer request");
  let resp_tr_fut = resp.take_trailers_receiver().expect("trailers receiver");
  assert_eq!(resp.text().await.expect("read body"), "reply-2");
  let resp_tr = resp_tr_fut.await.expect("trailers ok").expect("some trailers");
  assert_eq!(resp_tr.get("x-resp-idx"), Some("2"));

  server_task.await.expect("server task");
  let mut rx = req_rx;
  let (b0, mut t0) = rx.recv().await.unwrap();
  t0.sort();
  assert_eq!((b0, t0), (b"chunk-one-chunk-two".to_vec(), vec![("x-digest".into(), "sha256=abc123".into()), ("x-req-stream".into(), "stream-val".into())]));
  assert_eq!(rx.recv().await.unwrap(), (b"buffered-payload".to_vec(), vec![("x-req-buf".into(), "buffered-ok".into())]));
  assert_eq!(rx.recv().await.unwrap(), (Vec::new(), vec![("x-empty-req".into(), "only-trailer".into())]));
}

#[tokio::test]
async fn http1_keepalive_chunked_response_trailers_no_cross_request_leak() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind keepalive server");
  let port = listener.local_addr().unwrap().port();
  let accepts = Arc::new(AtomicUsize::new(0));
  let accepts_srv = Arc::clone(&accepts);
  let server_task = tokio::spawn(async move {
    let (mut sock, _) = listener.accept().await.expect("accept");
    accepts_srv.fetch_add(1, Ordering::Relaxed);
    for idx in 0..2usize {
      let _ = read_h1_request_with_trailers(&mut sock).await;
      let body = format!("ka-{idx}");
      let resp = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{body}\r\n0\r\nX-Seq: {idx}\r\n\r\n", body.len());
      sock.write_all(resp.as_bytes()).await.expect("write ka resp");
    }
  });

  let (_ctx, http) = single_worker_http(HttpConfig::default());
  let url = format!("http://127.0.0.1:{port}/ka");
  for idx in 0..2usize {
    let resp = http.get(&url).send().await.expect("ka get");
    let tr_fut = resp.take_trailers_receiver().expect("ka trailers receiver");
    assert_eq!(resp.text().await.expect("ka body"), format!("ka-{idx}"));
    let tr = tr_fut.await.expect("ka tr ok").expect("ka tr some");
    assert_eq!(tr.get("x-seq"), Some(idx.to_string().as_str()));
  }
  assert_eq!(accepts.load(Ordering::Relaxed), 1, "expected pooled keep-alive reuse");
  server_task.await.expect("server task");
}

#[cfg(feature = "compression")]
#[tokio::test]
async fn http1_gzip_chunked_response_preserves_trailers_across_decompression() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let gz = crate::common::compression::gzip_bytes(b"compressed-payload-with-trailers");

  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gz server");
  let port = listener.local_addr().unwrap().port();
  let server_task = tokio::spawn(async move {
    let (mut sock, _) = listener.accept().await.expect("accept");
    let _ = read_h1_request_with_trailers(&mut sock).await;
    let mut wire = format!("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{:x}\r\n", gz.len()).into_bytes();
    wire.extend_from_slice(&gz);
    wire.extend_from_slice(b"\r\n0\r\nX-Compressed-Trailer: intact\r\n\r\n");
    sock.write_all(&wire).await.expect("write gz resp");
  });

  let (_ctx, http) = single_worker_http(HttpConfig::default());
  let resp = http.get(format!("http://127.0.0.1:{port}/gz")).send().await.expect("gz get");
  let tr_fut = resp.take_trailers_receiver().expect("gz trailers receiver");
  assert_eq!(resp.text().await.expect("decompressed body"), "compressed-payload-with-trailers");
  let tr = tr_fut.await.expect("gz tr ok").expect("gz tr some");
  assert_eq!(tr.get("x-compressed-trailer"), Some("intact"));
  server_task.await.expect("server task");
}

#[tokio::test]
async fn http2_prior_knowledge_request_and_response_trailers_roundtrip() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind h2c server");
  let port = listener.local_addr().unwrap().port();
  let (captured_tx, captured_rx) = oneshot::channel::<(Vec<u8>, Vec<(String, String)>)>();

  let server_task = tokio::spawn(async move {
    let (mut sock, _) = listener.accept().await.expect("accept h2c");
    let mut preface = [0u8; 24];
    sock.read_exact(&mut preface).await.expect("read h2 preface");
    assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    // Send server empty SETTINGS frame.
    write_h2_frame(&mut sock, 0x04, 0x00, 0, &[]).await;

    let mut req_stream_id = 0u32;
    let mut seen_req_headers = false;
    let mut req_body = Vec::new();
    let mut req_trailer_block = Vec::new();
    loop {
      let (ftype, flags, sid, payload) = read_h2_frame(&mut sock).await;
      match ftype {
        0x04 => {
          // SETTINGS: ACK if not already ACK.
          if (flags & 0x01) == 0 {
            write_h2_frame(&mut sock, 0x04, 0x01, 0, &[]).await;
          }
        }
        0x01 => {
          // HEADERS
          req_stream_id = sid;
          if !seen_req_headers {
            seen_req_headers = true;
          } else {
            req_trailer_block.extend_from_slice(&payload);
            if (flags & 0x01) != 0 {
              break;
            }
          }
        }
        0x09 => {
          // CONTINUATION
          req_trailer_block.extend_from_slice(&payload);
          if (flags & 0x04) != 0 {
            break;
          }
        }
        0x00 => {
          // DATA
          req_body.extend_from_slice(&payload);
          assert_eq!(flags & 0x01, 0, "DATA frame must not carry END_STREAM when trailers follow");
        }
        _ => {}
      }
    }

    let req_trailers = h2_decode_literal_block(&req_trailer_block);
    let _ = captured_tx.send((req_body, req_trailers));

    // Send HTTP/2 response: HEADERS (:status 200), DATA ("h2-reply"), trailer HEADERS (END_STREAM|END_HEADERS).
    write_h2_frame(&mut sock, 0x01, 0x04, req_stream_id, &[0x88]).await;
    write_h2_frame(&mut sock, 0x00, 0x00, req_stream_id, b"h2-reply").await;
    let resp_tr_block = h2_encode_literal_headers(&[("x-h2-resp-trailer", "beta"), ("x-h2-verify", "ok")]);
    write_h2_frame(&mut sock, 0x01, 0x05, req_stream_id, &resp_tr_block).await;
    // Wait until client closes cleanly.
    let mut drain = [0u8; 64];
    let _ = sock.read(&mut drain).await;
  });

  let (_ctx, http) = single_worker_http(HttpConfig::new().http2_prior_knowledge());
  let mut req_tr = HttpHeaders::new();
  req_tr.append("x-h2-req-trailer", "alpha");
  req_tr.append("x-h2-digest", "sha256=deadbeef");
  let cfg = RequestConfig::new().method("POST").body(RequestBody::bytes(b"hello-h2-body".to_vec()).with_trailers(ready_trailers(Some(req_tr))));
  let resp = http.request(&format!("http://127.0.0.1:{port}/h2-trailers"), cfg).await.expect("h2c trailer request");
  assert_eq!(resp.status, 200);
  let resp_tr_fut = resp.take_trailers_receiver().expect("h2 response trailers receiver");
  assert_eq!(resp.text().await.expect("h2 resp body"), "h2-reply");
  let resp_tr = resp_tr_fut.await.expect("h2 resp trailers ok").expect("h2 resp trailers some");
  assert_eq!(resp_tr.get("x-h2-resp-trailer"), Some("beta"));
  assert_eq!(resp_tr.get("x-h2-verify"), Some("ok"));

  let (captured_body, mut captured_trailers) = captured_rx.await.expect("captured h2 request");
  captured_trailers.sort();
  assert_eq!(captured_body, b"hello-h2-body");
  assert_eq!(captured_trailers, vec![("x-h2-digest".into(), "sha256=deadbeef".into()), ("x-h2-req-trailer".into(), "alpha".into())]);
  server_task.abort();
}

#[tokio::test]
async fn spoofed_internal_trailer_header_cannot_steal_concurrent_victim_trailers() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use tokio::sync::Notify;

  const SPOOF_IDS: [&str; 3] = ["1", "00000000000000000000000000000001", "00000000000000000000000000000002"];

  // Victim server: sends chunked HTTP/1.1 headers + first chunk, pauses until attackers finish, then sends trailers.
  let victim_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind victim");
  let victim_port = victim_listener.local_addr().unwrap().port();
  let victim_in_flight = Arc::new(Notify::new());
  let release_victim = Arc::new(Notify::new());
  let vif_s = Arc::clone(&victim_in_flight);
  let rel_s = Arc::clone(&release_victim);
  let victim_srv = tokio::spawn(async move {
    let (mut sock, _) = victim_listener.accept().await.expect("accept victim");
    let _ = read_h1_request_with_trailers(&mut sock).await;
    sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n6\r\nvictim\r\n").await.expect("write victim head");
    sock.flush().await.expect("flush victim");
    vif_s.notify_one();
    rel_s.notified().await;
    sock.write_all(b"0\r\nX-Victim-Secret: intact\r\n\r\n").await.expect("write victim trailers");
  });

  // HTTP/1.1 attacker server: serves non-chunked, 204, HEAD, and oversized-head (>64 KiB) passthrough responses with spoofed trailer IDs.
  let h1_att_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind h1 attacker");
  let h1_att_port = h1_att_listener.local_addr().unwrap().port();
  let h1_att_srv = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = h1_att_listener.accept().await else { break };
      tokio::spawn(async move {
        let (head, _, _) = read_h1_request_with_trailers(&mut sock).await;
        let path = request_path(&head);
        let spoof_id = path.rsplit('/').next().unwrap_or("1");
        let resp = if path.starts_with("/non-chunked/") {
          format!("HTTP/1.1 200 OK\r\nContent-Length: 8\r\nX-Cordis-Internal-Trailer-Id: {spoof_id}\r\nConnection: close\r\n\r\nattacker")
        } else if path.starts_with("/no-content/") {
          format!("HTTP/1.1 204 No Content\r\nTransfer-Encoding: chunked\r\nX-Cordis-Internal-Trailer-Id: {spoof_id}\r\nConnection: close\r\n\r\n")
        } else if path.starts_with("/head/") {
          format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-Cordis-Internal-Trailer-Id: {spoof_id}\r\nConnection: close\r\n\r\n")
        } else if path.starts_with("/chunked-spoof/") {
          format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-Cordis-Internal-Trailer-Id: {spoof_id}\r\nConnection: close\r\n\r\n5\r\nspoof\r\n0\r\nX-Attacker-Own: yes\r\n\r\n")
        } else {
          // Close-delimited HTTP/1.1 response (no Content-Length / Transfer-Encoding) triggers ReadPhase::Passthrough.
          format!("HTTP/1.1 200 OK\r\nX-Cordis-Internal-Trailer-Id: {spoof_id}\r\nConnection: close\r\n\r\npass")
        };
        let _ = sock.write_all(resp.as_bytes()).await;
      });
    }
  });

  // HTTP/2 prior-knowledge attacker server: sends spoofed x-cordis-internal-trailer-id in response HEADERS.
  let h2_att_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind h2 attacker");
  let h2_att_port = h2_att_listener.local_addr().unwrap().port();
  let h2_att_srv = tokio::spawn(async move {
    let Ok((mut sock, _)) = h2_att_listener.accept().await else { return };
    let Some(req_sid) = accept_h2_get_stream(&mut sock).await else { return };
    let mut hdr_block = vec![0x88]; // :status 200
    hdr_block.extend_from_slice(&h2_encode_literal_headers(&[("x-cordis-internal-trailer-id", SPOOF_IDS[1])]));
    write_h2_frame(&mut sock, 0x01, 0x04, req_sid, &hdr_block).await;
    write_h2_frame(&mut sock, 0x00, 0x01, req_sid, b"h2-att").await;
    let mut drain = [0u8; 64];
    let _ = sock.read(&mut drain).await;
  });

  // Single worker shared by victim and all attackers.
  let (_ctx, http) = single_worker_http(HttpConfig::default());
  let victim_resp = http.get(format!("http://127.0.0.1:{victim_port}/victim")).send().await.expect("victim head");
  victim_in_flight.notified().await;
  assert!(victim_resp.headers.get("x-cordis-internal-trailer-id").is_none(), "internal header must not leak on victim");
  let victim_tr_fut = victim_resp.take_trailers_receiver().expect("victim trailers receiver");

  for spoof in SPOOF_IDS {
    // 1. Non-chunked HTTP/1.1 response with spoofed header.
    let r = http.get(format!("http://127.0.0.1:{h1_att_port}/non-chunked/{spoof}")).send().await.expect("non-chunked attacker");
    assert!(r.take_trailers_receiver().is_none(), "non-chunked response must not attach H1 trailers");
    assert_eq!(r.text().await.expect("non-chunked body"), "attacker");

    // 2. 204 No Content response with spoofed header.
    let r204 = http.get(format!("http://127.0.0.1:{h1_att_port}/no-content/{spoof}")).send().await.expect("204 attacker");
    assert_eq!(r204.status, 204);
    assert!(r204.take_trailers_receiver().is_none(), "204 response must not attach H1 trailers");

    // 3. HEAD response with Transfer-Encoding: chunked and spoofed header.
    let rhead = http.head(format!("http://127.0.0.1:{h1_att_port}/head/{spoof}")).send().await.expect("HEAD attacker");
    assert_eq!(rhead.status, 200);
    assert!(rhead.take_trailers_receiver().is_none(), "HEAD response must not attach H1 trailers");
  }

  // 4. Close-delimited HTTP/1.1 passthrough response with spoofed header.
  let rpass = http.get(format!("http://127.0.0.1:{h1_att_port}/passthrough/{}", SPOOF_IDS[1])).send().await.expect("passthrough attacker");
  assert!(rpass.take_trailers_receiver().is_none(), "close-delimited passthrough response must not attach H1 trailers");
  assert_eq!(rpass.text().await.expect("passthrough body"), "pass");

  // 5. Chunked HTTP/1.1 response with spoofed header gets stripped and receives only its own trailers.
  let rch = http.get(format!("http://127.0.0.1:{h1_att_port}/chunked-spoof/{}", SPOOF_IDS[1])).send().await.expect("chunked spoof attacker");
  assert!(rch.headers.get("x-cordis-internal-trailer-id").is_none(), "internal header must not leak on chunked response");
  let rch_tr_fut = rch.take_trailers_receiver().expect("chunked response should still get its own trailers");
  assert_eq!(rch.text().await.expect("chunked spoof body"), "spoof");
  let rch_tr = rch_tr_fut.await.expect("chunked spoof trailers ok").expect("chunked spoof trailers some");
  assert_eq!(rch_tr.get("x-attacker-own"), Some("yes"));
  assert!(rch_tr.get("x-victim-secret").is_none(), "chunked attacker must not steal victim trailers");

  // 6. HTTP/2 prior-knowledge response on the same worker with spoofed header.
  let rh2 = http.get(format!("http://127.0.0.1:{h2_att_port}/h2")).http2_prior_knowledge().send().await.expect("h2 attacker");
  if let Some(tr_fut) = rh2.take_trailers_receiver() {
    assert_eq!(rh2.text().await.expect("h2 body"), "h2-att");
    assert!(tr_fut.await.expect("h2 tr ok").is_none(), "h2 attacker must not steal H1 victim trailers");
  } else {
    assert_eq!(rh2.text().await.expect("h2 body"), "h2-att");
  }

  // Release victim trailers and verify victim receives its own intact trailers.
  release_victim.notify_one();
  assert_eq!(victim_resp.text().await.expect("victim body"), "victim");
  let victim_tr = victim_tr_fut.await.expect("victim trailers ok").expect("victim trailers some");
  assert_eq!(victim_tr.get("x-victim-secret"), Some("intact"));

  victim_srv.await.expect("victim server");
  h1_att_srv.abort();
  h2_att_srv.abort();
}

#[tokio::test]
async fn dropped_streaming_trailers_propagate_transport_error_and_clean_eof_returns_none() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use cordis_http::{AbortController, HttpErrorCode};
  use futures_util::StreamExt;
  use tokio::sync::Notify;

  // 1. Mid-stream HTTP/1.1 chunked disconnect -> TrailersFuture returns NetworkError (not Ok(None)).
  let h1_disc_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind h1 disconnect");
  let h1_disc_port = h1_disc_listener.local_addr().unwrap().port();
  let allow_close = Arc::new(Notify::new());
  let allow_close_s = Arc::clone(&allow_close);
  let h1_disc_srv = tokio::spawn(async move {
    let (mut sock, _) = h1_disc_listener.accept().await.expect("accept h1 disc");
    let _ = read_h1_request_with_trailers(&mut sock).await;
    sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n").await.expect("write partial chunked");
    sock.flush().await.unwrap();
    allow_close_s.notified().await;
    drop(sock);
  });

  // 2. Clean HTTP/1.1 chunked response without trailers -> TrailersFuture returns Ok(None).
  let h1_clean_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind h1 clean");
  let h1_clean_port = h1_clean_listener.local_addr().unwrap().port();
  let h1_clean_srv = tokio::spawn(async move {
    let (mut sock, _) = h1_clean_listener.accept().await.expect("accept h1 clean");
    let _ = read_h1_request_with_trailers(&mut sock).await;
    sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nok\r\n0\r\n\r\n").await.expect("write clean chunked");
  });

  // 3. Helper spawning an isolated HTTP/2 prior-knowledge server (either clean EOF or open mid-stream).
  let spawn_h2_case = |clean_eof: bool, release: Arc<Notify>| async move {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind h2 case");
    let port = listener.local_addr().unwrap().port();
    let task = tokio::spawn(async move {
      let Ok((mut sock, _)) = listener.accept().await else { return };
      let Some(sid) = accept_h2_get_stream(&mut sock).await else { return };
      write_h2_frame(&mut sock, 0x01, 0x04, sid, &[0x88]).await;
      if clean_eof {
        write_h2_frame(&mut sock, 0x00, 0x01, sid, b"h2-clean-ok").await;
        let mut drain = [0u8; 64];
        let _ = sock.read(&mut drain).await;
      } else {
        write_h2_frame(&mut sock, 0x00, 0x00, sid, b"h2-part").await;
        release.notified().await;
      }
    });
    (port, task)
  };
  let h2_release = Arc::new(Notify::new());
  let (h2_abort_port, h2_abort_srv) = spawn_h2_case(false, Arc::clone(&h2_release)).await;
  let (h2_drop_port, h2_drop_srv) = spawn_h2_case(false, Arc::clone(&h2_release)).await;
  let (h2_clean_port, h2_clean_srv) = spawn_h2_case(true, Arc::clone(&h2_release)).await;

  let (_ctx, http) = single_worker_http(HttpConfig::default());

  // Verify mid-stream HTTP/1.1 disconnect propagates NetworkError on TrailersFuture.
  let resp = http.get(format!("http://127.0.0.1:{h1_disc_port}/disc")).send().await.expect("h1 disc head");
  let tr_fut = resp.take_trailers_receiver().expect("h1 disc trailers receiver");
  let mut stream = resp.stream();
  let first = stream.next().await.expect("first chunk").expect("first chunk ok");
  assert_eq!(first.as_ref(), b"hello");
  allow_close.notify_one();
  let body_err = stream.next().await.expect("expected body error").expect_err("mid-stream disconnect must fail body");
  assert_eq!(body_err.code(), Some(HttpErrorCode::NetworkError));
  let tr_err = tr_fut.await.expect_err("mid-stream HTTP/1.1 disconnect must fail TrailersFuture");
  assert_eq!(tr_err.code(), Some(HttpErrorCode::NetworkError));

  // Verify clean HTTP/1.1 chunked response without trailers returns Ok(None).
  let resp_clean = http.get(format!("http://127.0.0.1:{h1_clean_port}/clean")).send().await.expect("h1 clean");
  let tr_clean = resp_clean.take_trailers_receiver().expect("h1 clean trailers receiver");
  assert_eq!(resp_clean.text().await.expect("h1 clean body"), "ok");
  assert!(tr_clean.await.expect("h1 clean trailers ok").is_none());

  // Verify aborted HTTP/2 streaming body propagates error on TrailersFuture.
  let ac = AbortController::new();
  let resp_h2_abort = http.get(format!("http://127.0.0.1:{h2_abort_port}/h2-abort")).http2_prior_knowledge().signal(ac.signal()).send().await.expect("h2 abort head");
  let tr_h2_abort = resp_h2_abort.take_trailers_receiver().expect("h2 abort trailers receiver");
  let mut h2_stream = resp_h2_abort.stream();
  let c = h2_stream.next().await.expect("h2 first chunk").expect("h2 chunk ok");
  assert_eq!(c.as_ref(), b"h2-part");
  ac.abort();
  let _ = h2_stream.next().await;
  let tr_err = tr_h2_abort.await.expect_err("aborted HTTP/2 stream must fail TrailersFuture");
  assert_eq!(tr_err.code(), Some(HttpErrorCode::Aborted));

  // Verify dropping HTTP/2 response body early before EOF does NOT send Ok(None) on TrailersFuture.
  let resp_h2_drop = http.get(format!("http://127.0.0.1:{h2_drop_port}/h2-drop")).http2_prior_knowledge().send().await.expect("h2 drop head");
  let tr_h2_drop = resp_h2_drop.take_trailers_receiver().expect("h2 drop trailers receiver");
  drop(resp_h2_drop);
  let tr_drop_err = tr_h2_drop.await.expect_err("early-dropped HTTP/2 body must fail TrailersFuture");
  assert_eq!(tr_drop_err.code(), Some(HttpErrorCode::NetworkError));

  // Verify completed HTTP/2 response without trailers returns Ok(None) (also exercises H2 TrailerWireConnector bypass).
  let resp_h2_clean = http.get(format!("http://127.0.0.1:{h2_clean_port}/h2-clean")).http2_prior_knowledge().send().await.expect("h2 clean");
  let tr_h2_clean = resp_h2_clean.take_trailers_receiver();
  assert_eq!(resp_h2_clean.text().await.expect("h2 clean body"), "h2-clean-ok");
  if let Some(fut) = tr_h2_clean {
    assert!(fut.await.expect("h2 clean trailers ok").is_none());
  }

  h2_release.notify_waiters();
  h1_disc_srv.await.expect("h1 disc srv");
  h1_clean_srv.await.expect("h1 clean srv");
  h2_abort_srv.abort();
  h2_drop_srv.abort();
  h2_clean_srv.abort();
}

#[tokio::test]
async fn http10_gating_and_malformed_or_aborted_chunked_responses_reclaim_trailer_registry() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;

  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind leak test server");
  let port = listener.local_addr().unwrap().port();
  let srv = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = listener.accept().await else { break };
      tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        let Ok(n) = sock.read(&mut buf).await else { return };
        let head = String::from_utf8_lossy(&buf[..n]);
        let path = request_path(&head);
        match path {
          "/http10-chunked" => {
            let _ = sock.write_all(b"HTTP/1.0 200 OK\r\nTransfer-Encoding: chunked\r\nX-Cordis-Internal-Trailer-Id: 00000000000000000000000000000001\r\n\r\n5\r\nhello\r\n0\r\n\r\n").await;
          }
          "/http10-spoof" => {
            let _ = sock.write_all(b"HTTP/1.0 200 OK\r\nContent-Length: 5\r\nX-Cordis-Internal-Trailer-Id: 00000000000000000000000000000001\r\n\r\nhello").await;
          }
          "/bad-chunk-size" => {
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\nZZZ\r\n").await;
          }
          "/bad-chunk-crlf" => {
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhelloXX0\r\n\r\n").await;
          }
          "/oversized-trailer" => {
            let mut wire = Vec::with_capacity(70 * 1024);
            wire.extend_from_slice(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nok\r\n0\r\nX-Huge: ");
            wire.resize(wire.len() + 65 * 1024, b'a');
            let _ = sock.write_all(&wire).await;
          }
          "/small-chunked-drop" => {
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nok\r\n0\r\nX-T: 1\r\n\r\n").await;
          }
          _ => {}
        }
      });
    }
  });

  let transport = Arc::new(single_worker_transport());
  let (_ctx, http) = http_with_transport(HttpConfig::default(), Arc::clone(&transport) as Arc<dyn cordis_http::HttpTransport>);

  // 1a. HTTP/1.0 response with Transfer-Encoding: chunked must never register or leak a TrailerRegistry entry.
  match http.get(format!("http://127.0.0.1:{port}/http10-chunked")).send().await {
    Ok(r10) => {
      assert!(r10.headers.get("x-cordis-internal-trailer-id").is_none(), "HTTP/1.0 response must never expose internal trailer ID");
      assert!(r10.take_trailers_receiver().is_none(), "HTTP/1.0 response must not attach H1.1 trailers receiver");
      let body = r10.bytes().await.expect("HTTP/1.0 chunked response body read");
      assert!(!body.is_empty(), "HTTP/1.0 response body should be readable when accepted");
    }
    Err(err) => {
      assert!(matches!(err.code(), Some(HttpErrorCode::ProtocolError | HttpErrorCode::NetworkError)), "unexpected /http10-chunked error: {err:?}");
    }
  }
  assert_eq!(transport.pending_trailers_len(), 0, "HTTP/1.0 chunked must not leak TrailerRegistry entries");

  // 1b. HTTP/1.0 response with spoofed internal sentinel header must strip it defensively.
  let r10s = http.get(format!("http://127.0.0.1:{port}/http10-spoof")).send().await.expect("http10 spoof");
  assert!(r10s.headers.get("x-cordis-internal-trailer-id").is_none(), "HTTP/1.0 response must strip stray internal trailer ID");
  assert_eq!(r10s.text().await.expect("http10 spoof body"), "hello");
  assert_eq!(transport.pending_trailers_len(), 0, "HTTP/1.0 spoof must not leak TrailerRegistry entries");

  // 2-4. Malformed chunk size, bad chunk CRLF, and oversized trailer section (> 64 KiB) must fail and never leak.
  for (path, label) in [("/bad-chunk-size", "malformed chunk size"), ("/bad-chunk-crlf", "bad chunk CRLF"), ("/oversized-trailer", "oversized trailer")] {
    let outcome = match http.get(format!("http://127.0.0.1:{port}{path}")).send().await {
      Ok(r) => r.bytes().await.map(|_| ()),
      Err(e) => Err(e),
    };
    let err = outcome.expect_err(&format!("{label} ({path}) must return an error, not silently succeed")).to_string();
    let err_lower = err.to_ascii_lowercase();
    assert!(
      err_lower.contains("chunk")
        || err_lower.contains("trailer")
        || err_lower.contains("malformed")
        || err_lower.contains("invalid")
        || err_lower.contains("size")
        || err_lower.contains("limit")
        || err_lower.contains("crlf"),
      "{label} ({path}) returned unexpected error: {err}"
    );
    assert_eq!(transport.pending_trailers_len(), 0, "{label} must not leak TrailerRegistry entries");
  }

  // 5. Small chunked response completed in one read, then immediately dropped without reading trailers.
  let r_small = http.get(format!("http://127.0.0.1:{port}/small-chunked-drop")).send().await.expect("small chunked");
  drop(r_small);
  assert_eq!(transport.pending_trailers_len(), 0, "dropped small chunked response must not leak TrailerRegistry entries");

  srv.abort();
}

#[tokio::test]
async fn h1_wire_64kib_one_byte_chunks_and_1xx_head_and_proxy_origin_rewrite() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use cordis_http::ProxyConfig;

  const PAYLOAD_LEN: usize = 64 * 1024;

  // 1. Server serving:
  //    - /tiny-chunks: 103 Early Hints + 200 OK with 64 KiB of 1-byte chunks + trailer
  //    - /head-then-get: HEAD with Transfer-Encoding: chunked (no body), then GET chunked with trailer on same keep-alive connection
  let srv_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind h1 wire test srv");
  let srv_port = srv_listener.local_addr().unwrap().port();
  let srv = tokio::spawn(async move {
    let mut tiny_wire = Vec::with_capacity(128 + PAYLOAD_LEN * 6 + 32);
    tiny_wire.extend_from_slice(b"HTTP/1.1 103 Early Hints\r\nLink: </style.css>; rel=preload\r\n\r\n");
    tiny_wire.extend_from_slice(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
    for _ in 0..PAYLOAD_LEN {
      tiny_wire.extend_from_slice(b"1\r\nz\r\n");
    }
    tiny_wire.extend_from_slice(b"0\r\nX-Tiny-Done: yes\r\n\r\n");
    let tiny_wire = Arc::new(tiny_wire);

    loop {
      let Ok((mut sock, _)) = srv_listener.accept().await else { break };
      let tiny_wire = Arc::clone(&tiny_wire);
      tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok(n) = sock.read(&mut buf).await {
          if n == 0 {
            break;
          }
          let req = String::from_utf8_lossy(&buf[..n]);
          let first = req.lines().next().unwrap_or("");
          if first.starts_with("GET /tiny-chunks") {
            let _ = sock.write_all(&tiny_wire).await;
            break;
          } else if first.starts_with("HEAD /ka") {
            if sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n").await.is_err() {
              break;
            }
          } else if first.starts_with("GET /ka") && sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nnext\r\n0\r\nX-After-Head: ok\r\n\r\n").await.is_err() {
            break;
          }
        }
      });
    }
  });

  // 2. Proxy server verifying origin-form -> absolute-form rewrite and 64 KiB of 1-byte chunked request body.
  let proxy_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy wire test srv");
  let proxy_port = proxy_listener.local_addr().unwrap().port();
  let (proxy_req_tx, proxy_req_rx) = oneshot::channel::<(String, usize)>();
  let proxy_srv = tokio::spawn(async move {
    let (mut sock, _) = proxy_listener.accept().await.expect("accept proxy");
    let (head, body, _) = read_h1_request_with_trailers(&mut sock).await;
    let first_line = head.lines().next().unwrap_or("").to_owned();
    let _ = proxy_req_tx.send((first_line, body.len()));
    let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 8\r\nConnection: close\r\n\r\nproxy-ok").await;
  });

  let (_ctx, http) = single_worker_http(HttpConfig::default());

  // Stream 64 KiB of 1-byte chunks through TrailerWireFilter (preceded by 103 Early Hints).
  let r_tiny = http.get(format!("http://127.0.0.1:{srv_port}/tiny-chunks")).send().await.expect("tiny chunks");
  assert_eq!(r_tiny.status, 200);
  let tr_tiny = r_tiny.take_trailers_receiver().expect("tiny trailers receiver");
  let body = r_tiny.bytes().await.expect("tiny body");
  assert_eq!(body.len(), PAYLOAD_LEN);
  assert!(body.iter().all(|&b| b == b'z'));
  let tr = tr_tiny.await.expect("tiny trailers ok").expect("tiny trailers some");
  assert_eq!(tr.get("x-tiny-done"), Some("yes"));

  // HEAD with Transfer-Encoding: chunked followed by GET with Transfer-Encoding: chunked on keep-alive.
  let r_head = http.head(format!("http://127.0.0.1:{srv_port}/ka")).send().await.expect("ka head");
  assert_eq!(r_head.status, 200);
  assert!(r_head.take_trailers_receiver().is_none());
  let r_get = http.get(format!("http://127.0.0.1:{srv_port}/ka")).send().await.expect("ka get after head");
  let tr_get = r_get.take_trailers_receiver().expect("ka get trailers receiver");
  assert_eq!(r_get.text().await.expect("ka get body"), "next");
  assert_eq!(tr_get.await.expect("ka get tr ok").expect("ka get tr some").get("x-after-head"), Some("ok"));

  // Stream 64 KiB of 1-byte chunks through ProxyOriginPrefix.
  let (_ctx_p, http_p) = single_worker_http(HttpConfig::new().proxy(ProxyConfig::http(format!("http://127.0.0.1:{proxy_port}"))));
  let chunks = (0..PAYLOAD_LEN).map(|_| Ok::<_, HttpError>(Bytes::from_static(b"p")));
  let r_proxy = http_p.post("http://origin.wire.test/upload").body(RequestBody::stream(Box::pin(stream::iter(chunks)), None)).send().await.expect("proxy 1-byte chunks");
  assert_eq!(r_proxy.text().await.expect("proxy body"), "proxy-ok");
  let (first_line, received_len) = proxy_req_rx.await.expect("proxy captured");
  assert!(first_line.starts_with("POST http://origin.wire.test/upload HTTP/1.1"), "expected rewritten absolute-URI request line, got: {first_line}");
  assert_eq!(received_len, PAYLOAD_LEN);

  proxy_srv.await.expect("proxy srv");
  srv.abort();
}

#[tokio::test]
async fn h2_streaming_request_trailers_and_h1_passthrough_sync() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  // 1. HTTP/2 streaming request with trailers: DATA frames must never carry END_STREAM before trailer HEADERS.
  let h2_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind h2 stream trailer server");
  let h2_port = h2_listener.local_addr().unwrap().port();
  let (cap_tx, cap_rx) = oneshot::channel::<(Vec<u8>, Vec<(String, String)>)>();
  let h2_srv = tokio::spawn(async move {
    let (mut sock, _) = h2_listener.accept().await.expect("accept h2");
    let mut preface = [0u8; 24];
    sock.read_exact(&mut preface).await.unwrap();
    write_h2_frame(&mut sock, 0x04, 0x00, 0, &[]).await;
    let (mut req_sid, mut seen_hdr, mut body, mut tr_block) = (0u32, false, Vec::new(), Vec::new());
    loop {
      let (ftype, flags, sid, payload) = read_h2_frame(&mut sock).await;
      match ftype {
        0x04 if (flags & 0x01) == 0 => write_h2_frame(&mut sock, 0x04, 0x01, 0, &[]).await,
        0x01 => {
          req_sid = sid;
          if !seen_hdr {
            seen_hdr = true;
          } else {
            tr_block.extend_from_slice(&payload);
            if (flags & 0x01) != 0 {
              break;
            }
          }
        }
        0x09 => {
          tr_block.extend_from_slice(&payload);
          if (flags & 0x04) != 0 {
            break;
          }
        }
        0x00 => {
          body.extend_from_slice(&payload);
          assert_eq!(flags & 0x01, 0, "DATA frame must not set END_STREAM when trailers follow");
        }
        _ => {}
      }
    }
    let _ = cap_tx.send((body, h2_decode_literal_block(&tr_block)));
    write_h2_frame(&mut sock, 0x01, 0x04, req_sid, &[0x88]).await;
    write_h2_frame(&mut sock, 0x00, 0x01, req_sid, b"ok").await;
    let mut drain = [0u8; 32];
    let _ = sock.read(&mut drain).await;
  });

  let (_ctx_h2, http_h2) = single_worker_http(HttpConfig::new().http2_prior_knowledge());
  let mut tr = HttpHeaders::new();
  tr.append("x-stream-tr", "preserved");
  let body_stream = stream::iter(vec![Ok::<Bytes, HttpError>(Bytes::from_static(b"part-1-")), Ok(Bytes::from_static(b"part-2"))]);
  let resp = http_h2
    .post(format!("http://127.0.0.1:{h2_port}/stream"))
    .body(RequestBody::stream_with_trailers(Box::pin(body_stream), None, ready_trailers(Some(tr))))
    .send()
    .await
    .expect("h2 streaming trailer request");
  assert_eq!(resp.text().await.unwrap(), "ok");
  let (cap_body, cap_tr) = cap_rx.await.unwrap();
  assert_eq!(cap_body, b"part-1-part-2");
  assert_eq!(cap_tr, vec![("x-stream-tr".into(), "preserved".into())]);
  h2_srv.abort();

  // 2. HTTP/1.1 keep-alive fixed Content-Length requests (no trailers) work cleanly across multiple hops.
  let h1_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind h1 ka server");
  let h1_port = h1_listener.local_addr().unwrap().port();
  let h1_srv = tokio::spawn(async move {
    let (mut sock, _) = h1_listener.accept().await.expect("accept h1");
    for i in 0..3usize {
      let _ = read_h1_request_with_trailers(&mut sock).await;
      let body = format!("fixed-{i}");
      let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len());
      sock.write_all(resp.as_bytes()).await.unwrap();
    }
  });
  let (_ctx_h1, http_h1) = single_worker_http(HttpConfig::default());
  for i in 0..3usize {
    let r = http_h1.get(format!("http://127.0.0.1:{h1_port}/f/{i}")).send().await.unwrap();
    assert!(r.take_trailers_receiver().is_none());
    assert_eq!(r.text().await.unwrap(), format!("fixed-{i}"));
  }
  h1_srv.await.unwrap();
}

#[tokio::test]
async fn single_read_chunked_fast_path_inline_trailers_spoof_and_slab_reuse() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use tokio::sync::Notify;

  // 1. Keep-alive server serving:
  //    - /empty-tr: single-read chunked body with zero trailers
  //    - /inline-tr: single-read chunked body with non-empty trailers
  //    - /spoof-empty: single-read chunked body with zero trailers AND spoofed internal header
  //    - /large-empty: >64 KiB single-read chunked body with zero trailers
  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind single-read server");
  let port = listener.local_addr().unwrap().port();
  let accepts = Arc::new(AtomicUsize::new(0));
  let accepts_s = Arc::clone(&accepts);
  let large_body = vec![b'L'; 80 * 1024];
  let large_wire = Arc::new({
    let mut w = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n", large_body.len()).into_bytes();
    w.extend_from_slice(&large_body);
    w.extend_from_slice(b"\r\n0\r\n\r\n");
    w
  });
  let large_wire_s = Arc::clone(&large_wire);
  let srv = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = listener.accept().await else { break };
      accepts_s.fetch_add(1, Ordering::Relaxed);
      let lw = Arc::clone(&large_wire_s);
      tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        while let Ok(n) = sock.read(&mut buf).await {
          if n == 0 {
            break;
          }
          let req = String::from_utf8_lossy(&buf[..n]);
          let path = request_path(&req);
          let res = if path.starts_with("/empty-tr/") {
            sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n").await
          } else if path.starts_with("/inline-tr/") {
            let idx = path.rsplit('/').next().unwrap_or("0");
            let wire = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\ninline\r\n0\r\nX-Inline-Idx: {idx}\r\n\r\n");
            sock.write_all(wire.as_bytes()).await
          } else if path.starts_with("/spoof-empty/") {
            sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-Cordis-Internal-Trailer-Id: 00000000000000000000000000000001\r\n\r\n5\r\nspoof\r\n0\r\n\r\n").await
          } else if path == "/large-empty" {
            sock.write_all(&lw).await
          } else {
            break;
          };
          if res.is_err() {
            break;
          }
        }
      });
    }
  });

  // Concurrent victim streaming server to verify spoofed single-read chunked response cannot steal victim trailers.
  let victim_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind victim");
  let victim_port = victim_listener.local_addr().unwrap().port();
  let victim_ready = Arc::new(Notify::new());
  let victim_release = Arc::new(Notify::new());
  let vr = Arc::clone(&victim_ready);
  let vrel = Arc::clone(&victim_release);
  let victim_srv = tokio::spawn(async move {
    let (mut sock, _) = victim_listener.accept().await.expect("accept victim");
    let _ = read_h1_request_with_trailers(&mut sock).await;
    sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n6\r\nvictim\r\n").await.unwrap();
    sock.flush().await.unwrap();
    vr.notify_one();
    vrel.notified().await;
    sock.write_all(b"0\r\nX-Victim-Tag: safe\r\n\r\n").await.unwrap();
  });

  let transport = Arc::new(single_worker_transport());
  let (_ctx, http) = http_with_transport(HttpConfig::default(), Arc::clone(&transport) as Arc<dyn cordis_http::HttpTransport>);

  // Start concurrent victim on the same single worker.
  let victim_resp = http.get(format!("http://127.0.0.1:{victim_port}/victim")).send().await.expect("victim head");
  victim_ready.notified().await;
  let victim_tr_fut = victim_resp.take_trailers_receiver().expect("victim trailers receiver");

  // 1a. Single-read empty-trailer fast path: both with and without take_trailers_receiver().
  for i in 0..8usize {
    let resp = http.get(format!("http://127.0.0.1:{port}/empty-tr/{i}")).send().await.expect("empty-tr");
    assert!(resp.headers.get("x-cordis-internal-trailer-id").is_none());
    if i % 2 == 0 {
      let tr_fut = resp.take_trailers_receiver().expect("clean chunked response exposes trailers receiver");
      assert_eq!(resp.text().await.unwrap(), "hello");
      assert!(tr_fut.await.expect("empty trailers ok").is_none());
    } else {
      assert_eq!(resp.text().await.unwrap(), "hello");
    }
  }

  // 1b. Single-read non-empty inline trailers + repeated slab slot reuse.
  for i in 0..32usize {
    let resp = http.get(format!("http://127.0.0.1:{port}/inline-tr/{i}")).send().await.expect("inline-tr");
    assert!(resp.headers.get("x-cordis-internal-trailer-id").is_none());
    if i % 4 == 3 {
      // Drop without reading trailers to verify slab reclamation.
      assert_eq!(resp.text().await.unwrap(), "inline");
    } else {
      let tr_fut = resp.take_trailers_receiver().expect("inline trailers receiver");
      assert_eq!(resp.text().await.unwrap(), "inline");
      let tr = tr_fut.await.expect("inline trailers ok").expect("inline trailers some");
      assert_eq!(tr.get("x-inline-idx"), Some(i.to_string().as_str()));
    }
  }

  // 1c. Spoofed internal header on single-read empty-trailer chunked response.
  let spoof_resp = http.get(format!("http://127.0.0.1:{port}/spoof-empty/1")).send().await.expect("spoof-empty");
  assert!(spoof_resp.headers.get("x-cordis-internal-trailer-id").is_none(), "spoofed header must be stripped");
  let spoof_tr = spoof_resp.take_trailers_receiver().expect("spoof chunked exposes trailers receiver");
  assert_eq!(spoof_resp.text().await.unwrap(), "spoof");
  assert!(spoof_tr.await.expect("spoof trailers ok").is_none(), "spoofed single-read chunked response must not steal victim trailers");

  // 1d. Large (>64 KiB) single-read empty-trailer chunked response.
  let large_resp = http.get(format!("http://127.0.0.1:{port}/large-empty")).send().await.expect("large-empty");
  let large_tr = large_resp.take_trailers_receiver().expect("large chunked exposes trailers receiver");
  assert_eq!(large_resp.bytes().await.unwrap().len(), 80 * 1024);
  assert!(large_tr.await.expect("large trailers ok").is_none());

  assert_eq!(accepts.load(Ordering::Relaxed), 1, "all keep-alive single-read chunked requests should reuse one connection");

  // Release victim and confirm intact trailers and zero leaked slab slots.
  victim_release.notify_one();
  assert_eq!(victim_resp.text().await.unwrap(), "victim");
  let victim_tr = victim_tr_fut.await.expect("victim trailers ok").expect("victim trailers some");
  assert_eq!(victim_tr.get("x-victim-tag"), Some("safe"));
  assert_eq!(transport.pending_trailers_len(), 0, "all slab slots must be reclaimed");

  victim_srv.await.unwrap();
  srv.abort();
}

#[tokio::test]
async fn capture_trailers_false_bypasses_h1_wire_while_preserving_anti_spoof_req_trailers_and_h2() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;

  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind gated h1 server");
  let port = listener.local_addr().unwrap().port();
  let (req_tr_tx, req_tr_rx) = oneshot::channel::<(Vec<u8>, Vec<(String, String)>)>();
  let req_tr_tx = Arc::new(tokio::sync::Mutex::new(Some(req_tr_tx)));
  let srv = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = listener.accept().await else { break };
      let tx_slot = Arc::clone(&req_tr_tx);
      tokio::spawn(async move {
        loop {
          let mut peek = [0u8; 4];
          if sock.peek(&mut peek).await.unwrap_or(0) == 0 {
            break;
          }
          let (head, body, trailers) = read_h1_request_with_trailers(&mut sock).await;
          let path = request_path(&head);
          if path == "/req-tr" {
            if let Some(tx) = tx_slot.lock().await.take() {
              let _ = tx.send((body, trailers));
            }
            let _ = sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nok\r\n0\r\nX-Resp-Tr: ignored\r\n\r\n").await;
            break;
          } else if path == "/spoof" {
            if sock
              .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-Cordis-Internal-Trailer-Id: 00000000000000000000000000000001\r\n\r\n5\r\nhello\r\n0\r\nX-Ignored: 1\r\n\r\n")
              .await
              .is_err()
            {
              break;
            }
          } else if sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nping\r\n0\r\nX-Kept: yes\r\n\r\n").await.is_err() {
            break;
          }
        }
      });
    }
  });

  // H2 prior-knowledge server sending native H2 response trailers.
  let h2_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind h2 server");
  let h2_port = h2_listener.local_addr().unwrap().port();
  let h2_srv = tokio::spawn(async move {
    let Ok((mut sock, _)) = h2_listener.accept().await else { return };
    let Some(sid) = accept_h2_get_stream(&mut sock).await else { return };
    write_h2_frame(&mut sock, 0x01, 0x04, sid, &[0x88]).await;
    write_h2_frame(&mut sock, 0x00, 0x00, sid, b"h2-ok").await;
    let tr_block = h2_encode_literal_headers(&[("x-h2-native", "present")]);
    write_h2_frame(&mut sock, 0x01, 0x05, sid, &tr_block).await;
    let mut drain = [0u8; 32];
    let _ = sock.read(&mut drain).await;
  });

  let transport = Arc::new(single_worker_transport());
  let (_ctx, http) = http_with_transport(HttpConfig::new().capture_trailers(false), Arc::clone(&transport) as Arc<dyn cordis_http::HttpTransport>);

  // 1. Default capture_trailers(false) skips H1 trailer capture and still strips spoofed internal header.
  let r1 = http.get(format!("http://127.0.0.1:{port}/spoof")).send().await.expect("spoof gated");
  assert!(r1.headers.get("x-cordis-internal-trailer-id").is_none(), "spoofed internal header must still be stripped when capture_trailers is false");
  assert!(r1.take_trailers_receiver().is_none(), "capture_trailers(false) must not attach H1 trailers receiver");
  assert_eq!(r1.text().await.unwrap(), "hello");
  assert_eq!(transport.pending_trailers_len(), 0);

  // 2. Per-request override capture_trailers(true) opts back into H1 trailer capture on an isolated pool.
  let r2 = http.get(format!("http://127.0.0.1:{port}/opt-in")).capture_trailers(true).send().await.expect("opt-in");
  let tr2 = r2.take_trailers_receiver().expect("per-request capture_trailers(true) must capture H1 trailers");
  assert_eq!(r2.text().await.unwrap(), "ping");
  assert_eq!(tr2.await.unwrap().unwrap().get("x-kept"), Some("yes"));

  // 3. Request trailers still work when capture_trailers(false), without capturing H1 response trailers.
  let mut req_tr = HttpHeaders::new();
  req_tr.append("x-out-trailer", "sent");
  let r3 = http.post(format!("http://127.0.0.1:{port}/req-tr")).body(RequestBody::bytes(b"payload".to_vec()).with_trailers(ready_trailers(Some(req_tr)))).send().await.expect("req trailers");
  assert!(r3.take_trailers_receiver().is_none());
  assert_eq!(r3.text().await.unwrap(), "ok");
  assert_eq!(req_tr_rx.await.unwrap(), (b"payload".to_vec(), vec![("x-out-trailer".into(), "sent".into())]));

  // 4. HTTP/2 native response trailers still work when capture_trailers(false).
  let rh2 = http.get(format!("http://127.0.0.1:{h2_port}/h2")).http2_prior_knowledge().send().await.expect("h2 native");
  let tr_h2 = rh2.take_trailers_receiver().expect("H2 native trailers work without H1 wire filter");
  assert_eq!(rh2.text().await.unwrap(), "h2-ok");
  assert_eq!(tr_h2.await.unwrap().unwrap().get("x-h2-native"), Some("present"));
  assert_eq!(transport.pending_trailers_len(), 0);

  srv.abort();
  h2_srv.abort();
}

#[tokio::test]
async fn http1_large_request_head_and_many_headers_preserve_keepalive_response_trailers() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;

  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind large head server");
  let port = listener.local_addr().unwrap().port();
  let accepts = Arc::new(AtomicUsize::new(0));
  let accepts_srv = Arc::clone(&accepts);

  let srv = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = listener.accept().await else { break };
      accepts_srv.fetch_add(1, Ordering::Relaxed);
      tokio::spawn(async move {
        let mut seq = 0usize;
        while let Some((head, _body, _trailers)) = read_h1_request_full(&mut sock).await {
          let first_line = head.lines().next().unwrap_or("");
          let is_head = first_line.starts_with("HEAD ");
          let resp = if is_head {
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_owned()
          } else {
            let payload = format!("resp-{seq}-headlen-{}", head.len());
            format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{payload}\r\n0\r\nX-Seq: {seq}\r\nX-Head-Bytes: {}\r\n\r\n", payload.len(), head.len())
          };
          if sock.write_all(resp.as_bytes()).await.is_err() {
            break;
          }
          seq += 1;
        }
      });
    }
  });

  let transport = Arc::new(single_worker_transport());
  let (_ctx, http) = http_with_transport(HttpConfig::default(), Arc::clone(&transport) as Arc<dyn cordis_http::HttpTransport>);
  let base_url = format!("http://127.0.0.1:{port}");

  // 1. GET with >64 KiB request head (~80 KiB across 10 x 8 KiB headers).
  let mut req_large = http.get(format!("{base_url}/large-head"));
  let pad = "a".repeat(8 * 1024);
  for i in 0..10usize {
    req_large = req_large.header(format!("x-pad-{i}"), &pad);
  }
  let r0 = req_large.send().await.expect("large head get");
  let tr0 = r0.take_trailers_receiver().expect("large head response must expose trailers receiver");
  let body0 = r0.text().await.expect("large head body");
  assert!(body0.starts_with("resp-0-headlen-"), "unexpected body0: {body0}");
  let tr0_map = tr0.await.expect("tr0 ok").expect("tr0 some");
  assert_eq!(tr0_map.get("x-seq"), Some("0"));
  assert!(tr0_map.get("x-head-bytes").and_then(|v| v.parse::<usize>().ok()).is_some_and(|n| n > 64 * 1024));

  // 2. Follow-up GET on the same keep-alive connection.
  let r1 = http.get(format!("{base_url}/after-large")).send().await.expect("after-large get");
  let tr1 = r1.take_trailers_receiver().expect("follow-up after large head must capture trailers");
  assert!(r1.text().await.expect("body1").starts_with("resp-1-"));
  assert_eq!(tr1.await.expect("tr1 ok").expect("tr1 some").get("x-seq"), Some("1"));

  // 3. GET with >1024 headers (1100 custom headers).
  let mut req_many = http.get(format!("{base_url}/many-headers"));
  for i in 0..1100usize {
    req_many = req_many.header(format!("x-hdr-{i}"), "v");
  }
  let r2 = req_many.send().await.expect("many headers get");
  let tr2 = r2.take_trailers_receiver().expect("many headers response must expose trailers receiver");
  assert!(r2.text().await.expect("body2").starts_with("resp-2-"));
  assert_eq!(tr2.await.expect("tr2 ok").expect("tr2 some").get("x-seq"), Some("2"));

  // 4. Follow-up GET on the same keep-alive connection.
  let r3 = http.get(format!("{base_url}/after-many")).send().await.expect("after-many get");
  let tr3 = r3.take_trailers_receiver().expect("follow-up after many headers must capture trailers");
  assert!(r3.text().await.expect("body3").starts_with("resp-3-"));
  assert_eq!(tr3.await.expect("tr3 ok").expect("tr3 some").get("x-seq"), Some("3"));

  // 5. HEAD with >64 KiB request head followed by GET on the same keep-alive connection.
  let mut head_large = http.head(format!("{base_url}/head-large"));
  for i in 0..10usize {
    head_large = head_large.header(format!("x-hpad-{i}"), &pad);
  }
  let r4 = head_large.send().await.expect("large head HEAD");
  assert_eq!(r4.status, 200);
  assert!(r4.take_trailers_receiver().is_none(), "HEAD response must not attach trailers receiver");

  let r5 = http.get(format!("{base_url}/after-head-large")).send().await.expect("after head-large get");
  let tr5 = r5.take_trailers_receiver().expect("GET after large HEAD must capture trailers");
  assert!(r5.text().await.expect("body5").starts_with("resp-5-"));
  assert_eq!(tr5.await.expect("tr5 ok").expect("tr5 some").get("x-seq"), Some("5"));

  // 6. HEAD with >1024 headers followed by GET on the same keep-alive connection.
  let mut head_many = http.head(format!("{base_url}/head-many"));
  for i in 0..1100usize {
    head_many = head_many.header(format!("x-hhdr-{i}"), "v");
  }
  let r6 = head_many.send().await.expect("many headers HEAD");
  assert_eq!(r6.status, 200);
  assert!(r6.take_trailers_receiver().is_none(), "many-header HEAD response must not attach trailers receiver");

  let r7 = http.get(format!("{base_url}/after-head-many")).send().await.expect("after head-many get");
  let tr7 = r7.take_trailers_receiver().expect("GET after many-header HEAD must capture trailers");
  assert!(r7.text().await.expect("body7").starts_with("resp-7-"));
  assert_eq!(tr7.await.expect("tr7 ok").expect("tr7 some").get("x-seq"), Some("7"));

  assert_eq!(accepts.load(Ordering::Relaxed), 1, "all requests should reuse one keep-alive connection");
  assert_eq!(transport.pending_trailers_len(), 0, "all trailer slots must be reclaimed");
  srv.abort();
}

#[tokio::test]
async fn http1_large_request_head_with_fixed_and_chunked_bodies_keepalive_and_req_trailers_fallback() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;

  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind large body server");
  let port = listener.local_addr().unwrap().port();
  let accepts = Arc::new(AtomicUsize::new(0));
  let accepts_srv = Arc::clone(&accepts);

  let srv = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = listener.accept().await else { break };
      accepts_srv.fetch_add(1, Ordering::Relaxed);
      tokio::spawn(async move {
        let mut seq = 0usize;
        while let Some((head, body, _trailers)) = read_h1_request_full(&mut sock).await {
          let first_line = head.lines().next().unwrap_or("");
          let is_head = first_line.starts_with("HEAD ");
          let resp = if is_head {
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_owned()
          } else {
            let payload = format!("seq-{seq}-body-{}", body.len());
            format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{payload}\r\n0\r\nX-Body-Len: {}\r\nX-Seq: {seq}\r\n\r\n", payload.len(), body.len())
          };
          if sock.write_all(resp.as_bytes()).await.is_err() {
            break;
          }
          seq += 1;
        }
      });
    }
  });

  let transport = Arc::new(single_worker_transport());
  let (_ctx, http) = http_with_transport(HttpConfig::default(), Arc::clone(&transport) as Arc<dyn cordis_http::HttpTransport>);
  let base_url = format!("http://127.0.0.1:{port}");
  let pad = "b".repeat(8 * 1024);

  // 1. POST with >64 KiB head + Content-Length body on keep-alive connection.
  let fixed_body = vec![b'F'; 20 * 1024];
  let mut req_cl = http.post(format!("{base_url}/large-cl")).body(RequestBody::bytes(fixed_body.clone()));
  for i in 0..10usize {
    req_cl = req_cl.header(format!("x-cl-pad-{i}"), &pad);
  }
  let r0 = req_cl.send().await.expect("large head fixed body post");
  let tr0 = r0.take_trailers_receiver().expect("large-cl response trailers");
  assert_eq!(r0.text().await.expect("r0 body"), format!("seq-0-body-{}", fixed_body.len()));
  let tr0_map = tr0.await.expect("tr0 ok").expect("tr0 some");
  assert_eq!(tr0_map.get("x-body-len"), Some(fixed_body.len().to_string().as_str()));

  // 2. POST with >1024 headers + streaming chunked body (split across multiple write buffers) on the same keep-alive connection.
  let chunks: Vec<Result<Bytes, HttpError>> = (0..64).map(|_| Ok(Bytes::from(vec![b'C'; 256]))).collect();
  let expected_chunked_len = 64 * 256;
  let mut req_ch = http.post(format!("{base_url}/many-chunked")).body(RequestBody::stream(Box::pin(stream::iter(chunks)), None));
  for i in 0..1100usize {
    req_ch = req_ch.header(format!("x-ch-hdr-{i}"), "1");
  }
  let r1 = req_ch.send().await.expect("many headers chunked post");
  let tr1 = r1.take_trailers_receiver().expect("many-chunked response trailers");
  assert_eq!(r1.text().await.expect("r1 body"), format!("seq-1-body-{expected_chunked_len}"));
  let tr1_map = tr1.await.expect("tr1 ok").expect("tr1 some");
  assert_eq!(tr1_map.get("x-body-len"), Some(expected_chunked_len.to_string().as_str()));

  // 3. Follow-up HEAD and GET on the same keep-alive connection verify framing stayed synchronized after both bodies.
  let r2 = http.head(format!("{base_url}/ka-head")).send().await.expect("ka head after bodies");
  assert_eq!(r2.status, 200);
  assert!(r2.take_trailers_receiver().is_none(), "HEAD after bodies must not attach trailers receiver");

  let r3 = http.get(format!("{base_url}/ka-get")).send().await.expect("ka get after head");
  let tr3 = r3.take_trailers_receiver().expect("ka get after head must capture trailers");
  assert_eq!(r3.text().await.expect("r3 body"), "seq-3-body-0");
  assert_eq!(tr3.await.expect("tr3 ok").expect("tr3 some").get("x-seq"), Some("3"));
  assert_eq!(accepts.load(Ordering::Relaxed), 1, "expected keep-alive reuse across fixed/chunked/HEAD/GET");

  // 4. Write-side fallback isolation when req_trailers is Some on a >64 KiB non-HEAD request:
  //    write-side hits MAX_HEAD_BYTES passthrough fallback, but read-side must still capture response trailers.
  let mut req_tr = HttpHeaders::new();
  req_tr.append("x-req-tr", "ignored-on-oversized-head");
  let mut req_fallback = http.post(format!("{base_url}/large-with-req-trailers")).body(RequestBody::bytes(b"fallback-body".to_vec()).with_trailers(ready_trailers(Some(req_tr))));
  for i in 0..10usize {
    req_fallback = req_fallback.header(format!("x-fb-pad-{i}"), &pad);
  }
  let r4 = req_fallback.send().await.expect("large head with req_trailers");
  let tr4 = r4.take_trailers_receiver().expect("non-HEAD write-side fallback must not disable read-side trailer capture");
  assert_eq!(r4.text().await.expect("r4 body"), "seq-0-body-13");
  let tr4_map = tr4.await.expect("tr4 ok").expect("tr4 some");
  assert_eq!(tr4_map.get("x-body-len"), Some("13"));
  assert_eq!(tr4_map.get("x-seq"), Some("0"));

  assert_eq!(transport.pending_trailers_len(), 0, "all trailer slots must be reclaimed");
  srv.abort();
}

#[tokio::test]
async fn http1_keepalive_head_after_write_only_fallback_drains_read_framing() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;

  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind fallback drain server");
  let port = listener.local_addr().unwrap().port();
  let accepts = Arc::new(AtomicUsize::new(0));
  let accepts_srv = Arc::clone(&accepts);

  let srv = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = listener.accept().await else { break };
      accepts_srv.fetch_add(1, Ordering::Relaxed);
      tokio::spawn(async move {
        let mut seq = 0usize;
        while let Some((head, body, _trailers)) = read_h1_request_full(&mut sock).await {
          let first_line = head.lines().next().unwrap_or("");
          let path = request_path(&head);
          let resp = if path == "/trigger-fallback" {
            assert!(head.to_ascii_lowercase().contains("content-length: 0000000000000000000000005"), "expected 25-digit Content-Length on wire to trigger H1HeadScan FallbackWriteOnly, got: {head}");
            assert_eq!(body, b"hello");
            // Send an interim 103 Early Hints before the final chunked response with trailers to ensure
            // 1xx does not decrement passthrough_after_responses prematurely.
            "HTTP/1.1 103 Early Hints\r\nLink: </app.js>; rel=preload\r\n\r\n\
             HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
             8\r\nfallback\r\n0\r\nX-Drained-Trailer: intact\r\n\r\n"
              .to_owned()
          } else if first_line.starts_with("HEAD /head-chunked") {
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_owned()
          } else if first_line.starts_with("HEAD /head-cl") {
            "HTTP/1.1 200 OK\r\nContent-Length: 1234\r\n\r\n".to_owned()
          } else if path == "/after-head" {
            let payload = format!("after-head-{seq}");
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{payload}", payload.len())
          } else {
            break;
          };
          if sock.write_all(resp.as_bytes()).await.is_err() {
            break;
          }
          seq += 1;
        }
      });
    }
  });

  let transport = Arc::new(single_worker_transport());
  let (_ctx, http) = http_with_transport(HttpConfig::default(), Arc::clone(&transport) as Arc<dyn cordis_http::HttpTransport>);
  let base_url = format!("http://127.0.0.1:{port}");

  // 1. Trigger H1HeadScan FallbackWriteOnly on a pooled HTTP/1.1 connection and verify its
  //    in-flight chunked response (preceded by 103 Early Hints) still captures trailers.
  let body_stream = stream::iter(vec![Ok::<Bytes, HttpError>(Bytes::from_static(b"hello"))]);
  let r0 = http
    .post(format!("{base_url}/trigger-fallback"))
    .header("content-length", "0000000000000000000000005")
    .body(RequestBody::stream(Box::pin(body_stream), None))
    .send()
    .await
    .expect("fallback trigger post");
  assert_eq!(r0.status, 200);
  let tr0 = r0.take_trailers_receiver().expect("in-flight chunked response must still capture trailers");
  assert_eq!(r0.text().await.expect("r0 body"), "fallback");
  let tr0_map = tr0.await.expect("tr0 ok").expect("tr0 some");
  assert_eq!(tr0_map.get("x-drained-trailer"), Some("intact"));

  // 2. Subsequent HEAD responses with Transfer-Encoding: chunked and Content-Length on the same
  //    keep-alive connection must not desync read framing.
  let r1 = http.head(format!("{base_url}/head-chunked")).send().await.expect("head chunked after fallback");
  assert_eq!(r1.status, 200);
  assert!(r1.take_trailers_receiver().is_none());

  let r2 = http.head(format!("{base_url}/head-cl")).send().await.expect("head cl after fallback");
  assert_eq!(r2.status, 200);
  assert!(r2.take_trailers_receiver().is_none());

  // 3. Subsequent normal GET on the same keep-alive connection returns cleanly.
  let r3 = http.get(format!("{base_url}/after-head")).send().await.expect("get after head");
  assert_eq!(r3.status, 200);
  assert_eq!(r3.text().await.expect("r3 body"), "after-head-3");

  assert_eq!(accepts.load(Ordering::Relaxed), 1, "all requests must reuse the same pooled HTTP/1.1 keep-alive connection");
  assert_eq!(transport.pending_trailers_len(), 0, "all trailer slots must be reclaimed");
  srv.abort();

  // 4. Same scenario when the in-flight chunked response is split across multiple TCP reads
  //    (exercising H1ReadHooks::on_trailers_end drain transition instead of single-read fast path).
  use futures_util::StreamExt;
  use tokio::sync::Notify;

  let stream_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind streamed fallback server");
  let stream_port = stream_listener.local_addr().unwrap().port();
  let stream_accepts = Arc::new(AtomicUsize::new(0));
  let stream_accepts_srv = Arc::clone(&stream_accepts);
  let release_trailers = Arc::new(Notify::new());
  let release_trailers_srv = Arc::clone(&release_trailers);

  let stream_srv = tokio::spawn(async move {
    loop {
      let Ok((mut sock, _)) = stream_listener.accept().await else { break };
      stream_accepts_srv.fetch_add(1, Ordering::Relaxed);
      let rel = Arc::clone(&release_trailers_srv);
      tokio::spawn(async move {
        let mut seq = 0usize;
        while let Some((head, body, _trailers)) = read_h1_request_full(&mut sock).await {
          let first_line = head.lines().next().unwrap_or("");
          let path = request_path(&head);
          if path == "/trigger-streamed" {
            assert!(head.to_ascii_lowercase().contains("content-length: 0000000000000000000000005"));
            assert_eq!(body, b"hello");
            if sock.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n6\r\npart-1\r\n").await.is_err() || sock.flush().await.is_err() {
              break;
            }
            rel.notified().await;
            if sock.write_all(b"0\r\nX-Streamed-Drained: yes\r\n\r\n").await.is_err() {
              break;
            }
          } else if first_line.starts_with("HEAD /head-cl") {
            if sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\n").await.is_err() {
              break;
            }
          } else if path == "/after-streamed-head" {
            let payload = format!("streamed-after-{seq}");
            let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{payload}", payload.len());
            if sock.write_all(resp.as_bytes()).await.is_err() {
              break;
            }
          } else {
            break;
          }
          seq += 1;
        }
      });
    }
  });

  let stream_base = format!("http://127.0.0.1:{stream_port}");
  let s_body = stream::iter(vec![Ok::<Bytes, HttpError>(Bytes::from_static(b"hello"))]);
  let sr0 = http
    .post(format!("{stream_base}/trigger-streamed"))
    .header("content-length", "0000000000000000000000005")
    .body(RequestBody::stream(Box::pin(s_body), None))
    .send()
    .await
    .expect("streamed fallback trigger post");
  let str0 = sr0.take_trailers_receiver().expect("streamed in-flight chunked response must capture trailers");
  let mut st = sr0.stream();
  let chunk = st.next().await.expect("first chunk").expect("first chunk ok");
  assert_eq!(chunk.as_ref(), b"part-1");
  release_trailers.notify_one();
  assert!(st.next().await.is_none());
  let str0_map = str0.await.expect("str0 ok").expect("str0 some");
  assert_eq!(str0_map.get("x-streamed-drained"), Some("yes"));

  let sr1 = http.head(format!("{stream_base}/head-cl")).send().await.expect("head after streamed fallback");
  assert_eq!(sr1.status, 200);
  assert!(sr1.take_trailers_receiver().is_none());

  let sr2 = http.get(format!("{stream_base}/after-streamed-head")).send().await.expect("get after streamed head");
  assert_eq!(sr2.status, 200);
  assert_eq!(sr2.text().await.expect("sr2 body"), "streamed-after-2");

  assert_eq!(stream_accepts.load(Ordering::Relaxed), 1, "streamed fallback requests must reuse one keep-alive connection");
  assert_eq!(transport.pending_trailers_len(), 0, "all trailer slots must be reclaimed");
  stream_srv.abort();
}

#[tokio::test]
async fn http1_framing_single_read_and_split_read_parity() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;
  use tokio::sync::Notify;

  async fn write_wire(sock: &mut tokio::net::TcpStream, wire: &[u8], split_points: &[usize]) -> bool {
    if split_points.is_empty() {
      return sock.write_all(wire).await.is_ok() && sock.flush().await.is_ok();
    }
    let mut start = 0usize;
    for &end in split_points {
      let end = end.min(wire.len());
      if end > start {
        if sock.write_all(&wire[start..end]).await.is_err() || sock.flush().await.is_err() {
          return false;
        }
        tokio::task::yield_now().await;
        start = end;
      }
    }
    start >= wire.len() || (sock.write_all(&wire[start..]).await.is_ok() && sock.flush().await.is_ok())
  }

  // 1. Keep-alive parity: 1xx + fixed, 1xx + chunked (no trailers), 1xx + chunked (with trailers & spoofed header),
  //    204 No Content, plain fixed body, plain chunked without trailers, plain chunked with trailers.
  for split_mode in [false, true] {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind parity server");
    let port = listener.local_addr().unwrap().port();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_srv = Arc::clone(&accepts);

    let srv = tokio::spawn(async move {
      loop {
        let Ok((mut sock, _)) = listener.accept().await else { break };
        let _ = sock.set_nodelay(true);
        accepts_srv.fetch_add(1, Ordering::Relaxed);
        tokio::spawn(async move {
          while let Some((head, _, _)) = read_h1_request_full(&mut sock).await {
            let path = request_path(&head);
            let (wire, splits): (&[u8], &[usize]) = match path {
              "/1xx-fixed" => (
                b"HTTP/1.1 103 Early Hints\r\nLink: </a.css>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nfixed-body",
                &[12, 35, 57, 72, 95, 100],
              ),
              "/1xx-chunked-no-tr" => (
                b"HTTP/1.1 103 Early Hints\r\nLink: </b.js>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\n",
                &[15, 56, 70, 101, 104, 111, 116],
              ),
              "/1xx-chunked-tr" => (
                b"HTTP/1.1 103 Early Hints\r\nLink: </c.js>; rel=preload\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nX-Cordis-Internal-Trailer-Id: 00000000000000000000000000000001\r\n\r\n4\r\npart\r\n0\r\nX-Parity: yes\r\n\r\n",
                &[20, 56, 90, 165, 173, 185, 198],
              ),
              "/no-body" => (b"HTTP/1.1 204 No Content\r\nX-Empty: 1\r\n\r\n", &[10, 28, 38]),
              "/fixed" => (b"HTTP/1.1 200 OK\r\nContent-Length: 11\r\n\r\nhello-fixed", &[10, 38, 44]),
              "/chunked-no-tr" => (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n", &[20, 48, 52, 57, 63, 66]),
              "/chunked-tr" => (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n0\r\nX-One: 1\r\nX-Two: 2\r\n\r\n", &[22, 49, 53, 59, 68, 79]),
              _ => break,
            };
            if !write_wire(&mut sock, wire, if split_mode { splits } else { &[] }).await {
              break;
            }
          }
        });
      }
    });

    let transport = Arc::new(single_worker_transport());
    let (_ctx, http) = http_with_transport(HttpConfig::default(), Arc::clone(&transport) as Arc<dyn cordis_http::HttpTransport>);
    let base = format!("http://127.0.0.1:{port}");

    let r1 = http.get(format!("{base}/1xx-fixed")).send().await.expect("1xx-fixed");
    assert_eq!(r1.status, 200);
    assert!(r1.take_trailers_receiver().is_none());
    assert_eq!(r1.text().await.unwrap(), "fixed-body");

    let r2 = http.get(format!("{base}/1xx-chunked-no-tr")).send().await.expect("1xx-chunked-no-tr");
    let tr2 = r2.take_trailers_receiver().expect("1xx-chunked-no-tr trailers receiver");
    assert_eq!(r2.text().await.unwrap(), "hello");
    assert!(tr2.await.unwrap().is_none(), "expected no trailers (split={split_mode})");

    let r3 = http.get(format!("{base}/1xx-chunked-tr")).send().await.expect("1xx-chunked-tr");
    assert!(r3.headers.get("x-cordis-internal-trailer-id").is_none());
    let tr3 = r3.take_trailers_receiver().expect("1xx-chunked-tr trailers receiver");
    assert_eq!(r3.text().await.unwrap(), "part");
    assert_eq!(tr3.await.unwrap().unwrap().get("x-parity"), Some("yes"));

    let r4 = http.get(format!("{base}/no-body")).send().await.expect("no-body");
    assert_eq!(r4.status, 204);
    assert!(r4.take_trailers_receiver().is_none());

    let r5 = http.get(format!("{base}/fixed")).send().await.expect("fixed");
    assert!(r5.take_trailers_receiver().is_none());
    assert_eq!(r5.text().await.unwrap(), "hello-fixed");

    let r6 = http.get(format!("{base}/chunked-no-tr")).send().await.expect("chunked-no-tr");
    let tr6 = r6.take_trailers_receiver().expect("chunked-no-tr trailers receiver");
    assert_eq!(r6.text().await.unwrap(), "abcde");
    assert!(tr6.await.unwrap().is_none(), "expected no trailers (split={split_mode})");

    let r7 = http.get(format!("{base}/chunked-tr")).send().await.expect("chunked-tr");
    let tr7 = r7.take_trailers_receiver().expect("chunked-tr trailers receiver");
    assert_eq!(r7.text().await.unwrap(), "hi");
    let t7 = tr7.await.unwrap().unwrap();
    assert_eq!(t7.get("x-one"), Some("1"));
    assert_eq!(t7.get("x-two"), Some("2"));

    assert_eq!(accepts.load(Ordering::Relaxed), 1, "expected keep-alive reuse (split={split_mode})");
    assert_eq!(transport.pending_trailers_len(), 0, "no leaked trailer slots (split={split_mode})");
    srv.abort();
  }

  // 2. Bare LF trailer rejection & oversized trailer section parity (single-read vs split-read).
  for split_mode in [false, true] {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind edge parity server");
    let port = listener.local_addr().unwrap().port();
    let release_split = Arc::new(Notify::new());
    let release_srv = Arc::clone(&release_split);

    let srv = tokio::spawn(async move {
      loop {
        let Ok((mut sock, _)) = listener.accept().await else { break };
        let _ = sock.set_nodelay(true);
        let rel = Arc::clone(&release_srv);
        tokio::spawn(async move {
          let mut buf = [0u8; 4096];
          let Ok(n) = sock.read(&mut buf).await else { return };
          let head = String::from_utf8_lossy(&buf[..n]);
          let path = request_path(&head);
          match path {
            "/bare-lf-trailer" => {
              let part1 = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nok\r\n";
              let part2 = b"0\r\nX-Bad: val\n\r\n";
              if split_mode {
                if sock.write_all(part1).await.is_ok() && sock.flush().await.is_ok() {
                  rel.notified().await;
                  let _ = sock.write_all(part2).await;
                }
              } else {
                let mut all = Vec::with_capacity(part1.len() + part2.len());
                all.extend_from_slice(part1);
                all.extend_from_slice(part2);
                let _ = sock.write_all(&all).await;
              }
            }
            "/oversized-single-line" => {
              let part1 = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nok\r\n";
              let mut part2 = Vec::with_capacity(70 * 1024);
              part2.extend_from_slice(b"0\r\nX-Huge: ");
              part2.resize(part2.len() + 65 * 1024, b'a');
              part2.extend_from_slice(b"\r\n\r\n");
              if split_mode {
                if sock.write_all(part1).await.is_ok() && sock.flush().await.is_ok() {
                  rel.notified().await;
                  let _ = sock.write_all(&part2).await;
                }
              } else {
                let mut all = Vec::with_capacity(part1.len() + part2.len());
                all.extend_from_slice(part1);
                all.extend_from_slice(&part2);
                let _ = sock.write_all(&all).await;
              }
            }
            "/oversized-multi-line" => {
              let part1 = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\nok\r\n";
              let mut part2 = Vec::with_capacity(76 * 1024);
              part2.extend_from_slice(b"0\r\nX-First: ok\r\n");
              let pad = "p".repeat(1000);
              for i in 0..70usize {
                part2.extend_from_slice(format!("X-Pad-{i:02}: {pad}\r\n").as_bytes());
              }
              part2.extend_from_slice(b"X-After-Limit: dropped\r\n\r\n");
              if split_mode {
                if sock.write_all(part1).await.is_ok() && sock.flush().await.is_ok() {
                  rel.notified().await;
                  for chunk in part2.chunks(4096) {
                    if sock.write_all(chunk).await.is_err() || sock.flush().await.is_err() {
                      break;
                    }
                    tokio::task::yield_now().await;
                  }
                }
              } else {
                let mut all = Vec::with_capacity(part1.len() + part2.len());
                all.extend_from_slice(part1);
                all.extend_from_slice(&part2);
                let _ = sock.write_all(&all).await;
              }
            }
            _ => {}
          }
        });
      }
    });

    let transport = Arc::new(single_worker_transport());
    let (_ctx, http) = http_with_transport(HttpConfig::default(), Arc::clone(&transport) as Arc<dyn cordis_http::HttpTransport>);
    let base = format!("http://127.0.0.1:{port}");

    // Bare LF trailer rejection: must never deliver `x-bad` as a valid trailer.
    let r = match http.get(format!("{base}/bare-lf-trailer")).send().await {
      Ok(r) => r,
      Err(e) => panic!("bare-lf-trailer request head should be parsed before trailer error (split={split_mode}): {e:?}"),
    };
    let tr_fut = r.take_trailers_receiver();
    if split_mode {
      release_split.notify_one();
    }
    match r.bytes().await {
      Ok(body) => assert_eq!(body.as_ref(), b"ok", "bare-lf-trailer body mismatch (split={split_mode})"),
      Err(e) => assert!(matches!(e.code(), Some(HttpErrorCode::ProtocolError | HttpErrorCode::NetworkError)), "bare-lf-trailer unexpected body error (split={split_mode}): {e:?}"),
    }
    match (split_mode, tr_fut) {
      (false, None) => {}
      (false, Some(tr_fut)) => match tr_fut.await {
        Ok(None) | Err(_) => {}
        Ok(Some(hdrs)) => panic!("bare LF trailer must not deliver trailers in single-read mode: {hdrs:?}"),
      },
      (true, Some(tr_fut)) => match tr_fut.await {
        Ok(None) | Err(_) => {}
        Ok(Some(hdrs)) => panic!("bare LF trailer must be rejected in split mode, got: {hdrs:?}"),
      },
      (true, None) => panic!("expected pending trailers receiver in split mode for bare-lf-trailer"),
    }
    assert_eq!(transport.pending_trailers_len(), 0, "bare LF must not leak slots (split={split_mode})");

    // Oversized single trailer line (>64 KiB) terminated with CRLF: must trigger TrailerSectionTooLarge and not deliver `x-huge`.
    let r = match http.get(format!("{base}/oversized-single-line")).send().await {
      Ok(r) => r,
      Err(e) => panic!("oversized-single-line request head should be parsed before trailer error (split={split_mode}): {e:?}"),
    };
    let tr_fut = r.take_trailers_receiver();
    if split_mode {
      release_split.notify_one();
    }
    match r.bytes().await {
      Ok(body) => assert_eq!(body.as_ref(), b"ok", "oversized-single-line body mismatch (split={split_mode})"),
      Err(e) => assert!(
        matches!(e.code(), Some(HttpErrorCode::ProtocolError | HttpErrorCode::HeaderSectionTooLarge | HttpErrorCode::NetworkError)),
        "oversized-single-line unexpected body error (split={split_mode}): {e:?}"
      ),
    }
    match (split_mode, tr_fut) {
      (false, None) => {}
      (false, Some(tr_fut)) => match tr_fut.await {
        Ok(None) | Err(_) => {}
        Ok(Some(hdrs)) => panic!("oversized single trailer line must not deliver trailers in single-read mode: {hdrs:?}"),
      },
      (true, Some(tr_fut)) => match tr_fut.await {
        Ok(None) | Err(_) => {}
        Ok(Some(hdrs)) => panic!("oversized single trailer line must be rejected in split mode, got: {hdrs:?}"),
      },
      (true, None) => panic!("expected pending trailers receiver in split mode for oversized-single-line"),
    }
    assert_eq!(transport.pending_trailers_len(), 0, "oversized single line must not leak slots (split={split_mode})");

    // Cumulative multi-line trailer section (>64 KiB): never delivers trailers past MAX_TRAILER_SECTION_BYTES and never leaks slots.
    let r = match http.get(format!("{base}/oversized-multi-line")).send().await {
      Ok(r) => r,
      Err(e) => panic!("oversized-multi-line request head should be parsed (split={split_mode}): {e:?}"),
    };
    let tr_fut = r.take_trailers_receiver();
    if split_mode {
      release_split.notify_one();
    }
    match r.text().await {
      Ok(body) => {
        assert_eq!(body, "ok", "unexpected body on oversized-multi-line (split={split_mode})");
        let Some(tr_fut) = tr_fut else {
          panic!("expected trailers receiver when oversized-multi-line body succeeded (split={split_mode})");
        };
        match tr_fut.await {
          Ok(Some(hdrs)) => {
            assert_eq!(hdrs.get("x-first"), Some("ok"), "first trailer before 64 KiB limit should be parsed (split={split_mode})");
            assert!(hdrs.get("x-after-limit").is_none(), "trailer past 64 KiB section limit must be dropped (split={split_mode})");
          }
          other => panic!("expected truncated trailers with x-first on oversized-multi-line (split={split_mode}), got: {other:?}"),
        }
      }
      Err(e) => {
        assert!(
          matches!(e.code(), Some(HttpErrorCode::ProtocolError | HttpErrorCode::HeaderSectionTooLarge | HttpErrorCode::NetworkError)),
          "oversized-multi-line unexpected body error (split={split_mode}): {e:?}"
        );
        match (split_mode, tr_fut) {
          (false, None) => {}
          (_, Some(tr_fut)) => match tr_fut.await {
            Ok(Some(hdrs)) => {
              assert_eq!(hdrs.get("x-first"), Some("ok"), "first trailer before 64 KiB limit should be parsed (split={split_mode})");
              assert!(hdrs.get("x-after-limit").is_none(), "trailer past 64 KiB section limit must be dropped (split={split_mode})");
            }
            Ok(None) => {}
            Err(e) => assert!(
              matches!(e.code(), Some(HttpErrorCode::ProtocolError | HttpErrorCode::HeaderSectionTooLarge | HttpErrorCode::NetworkError)),
              "oversized-multi-line unexpected trailer error (split={split_mode}): {e:?}"
            ),
          },
          (true, None) => panic!("expected trailers receiver in split mode on oversized-multi-line"),
        }
      }
    }
    assert_eq!(transport.pending_trailers_len(), 0, "oversized multi-line must not leak slots (split={split_mode})");

    srv.abort();
  }
}

#[tokio::test]
async fn http1_chunked_and_trailer_framing_differential_random_splits_match_single_buffer() {
  let _tls_guard = crate::common::tls_cache_read_guard().await;

  struct SplitMix64(u64);
  impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
      self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
      let mut z = self.0;
      z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
      z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
      z ^ (z >> 31)
    }
    fn next_range(&mut self, upper: usize) -> usize {
      (self.next_u64() as usize) % upper
    }
  }

  let seed = std::env::var("CORDIS_DIFF_SEED").ok().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0x7A11_E4D1_FF00_0500);
  let mut rng = SplitMix64(seed);
  const CASES: usize = 512;

  struct CaseSpec {
    wire: Vec<u8>,
    split_sizes: Vec<usize>,
    expected_body: Vec<u8>,
    expected_trailers: Vec<(String, String)>,
  }

  let mut cases = Vec::with_capacity(CASES);
  let trailer_names = ["x-checksum", "x-seq", "x-multi", "x-trace"];
  for idx in 0..CASES {
    let mut wire = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
    let mut expected_body = Vec::new();
    let chunk_count = 1 + rng.next_range(5);
    for c in 0..chunk_count {
      let len = 1 + rng.next_range(64);
      let mut chunk = vec![0u8; len];
      for b in &mut chunk {
        *b = b'a' + (rng.next_range(26) as u8);
      }
      expected_body.extend_from_slice(&chunk);
      let ext = if rng.next_range(3) == 0 { format!(";ext={c}") } else { String::new() };
      let size_line = if rng.next_range(2) == 0 { format!("{len:x}{ext}\r\n") } else { format!("{len:X}{ext}\r\n") };
      wire.extend_from_slice(size_line.as_bytes());
      wire.extend_from_slice(&chunk);
      wire.extend_from_slice(b"\r\n");
    }
    wire.extend_from_slice(b"0\r\n");
    let tr_count = rng.next_range(4);
    let mut expected_trailers = Vec::with_capacity(tr_count);
    for t in 0..tr_count {
      let name = trailer_names[rng.next_range(trailer_names.len())];
      let val = format!("v-{idx}-{t}");
      let ows = if rng.next_range(2) == 0 { " " } else { "  " };
      wire.extend_from_slice(format!("{name}:{ows}{val} \r\n").as_bytes());
      expected_trailers.push((name.to_owned(), val));
    }
    wire.extend_from_slice(b"\r\n");
    expected_trailers.sort();

    let mut split_sizes = Vec::new();
    let mut pos = 0usize;
    while pos < wire.len() {
      let rem = wire.len() - pos;
      let step = if rng.next_range(3) == 0 { 1 + rng.next_range(rem.min(5)) } else { 1 + rng.next_range(rem.min(23)) };
      split_sizes.push(step);
      pos += step;
    }
    cases.push(CaseSpec { wire, split_sizes, expected_body, expected_trailers });
  }

  let server_cases: Vec<(Vec<u8>, Vec<usize>)> = cases.iter().map(|c| (c.wire.clone(), c.split_sizes.clone())).collect();
  let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind diff trailer server");
  let port = listener.local_addr().unwrap().port();
  let server_task = tokio::spawn(async move {
    let mut idx = 0usize;
    while idx < server_cases.len() {
      let (mut sock, _) = listener.accept().await.expect("accept diff client");
      let _ = sock.set_nodelay(true);
      let mut leftover = Vec::new();
      while idx < server_cases.len() {
        let Some((req_line, _, _)) = crate::common::read_http_request(&mut sock, &mut leftover).await else { break };
        let path = request_path(&req_line);
        let (wire, splits) = &server_cases[idx];
        if path.starts_with("/single/") {
          sock.write_all(wire).await.expect("write single-buffer response");
        } else {
          let mut off = 0usize;
          for &step in splits {
            sock.write_all(&wire[off..off + step]).await.expect("write split fragment");
            off += step;
          }
          idx += 1;
        }
      }
    }
  });

  let transport = Arc::new(single_worker_transport());
  let (_ctx, http) = http_with_transport(HttpConfig::default(), Arc::clone(&transport) as Arc<dyn cordis_http::HttpTransport>);
  let collect_trailers = |hdrs: Option<HttpHeaders>| -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let Some(h) = hdrs {
      for (k, v) in h.iter() {
        out.push((k.to_ascii_lowercase(), v.to_owned()));
      }
    }
    out.sort();
    out
  };

  for (idx, spec) in cases.iter().enumerate() {
    let r_single = http.get(format!("http://127.0.0.1:{port}/single/{idx}")).send().await.unwrap_or_else(|e| panic!("seed={seed} case={idx} single send failed: {e}"));
    let tr_single_fut = r_single.take_trailers_receiver().expect("single trailers receiver");
    let body_single = r_single.bytes().await.unwrap_or_else(|e| panic!("seed={seed} case={idx} single body failed: {e}"));
    let tr_single = collect_trailers(tr_single_fut.await.unwrap_or_else(|e| panic!("seed={seed} case={idx} single trailers failed: {e}")));

    let r_split = http.get(format!("http://127.0.0.1:{port}/split/{idx}")).send().await.unwrap_or_else(|e| panic!("seed={seed} case={idx} split send failed: {e}"));
    let tr_split_fut = r_split.take_trailers_receiver().expect("split trailers receiver");
    let body_split = r_split.bytes().await.unwrap_or_else(|e| panic!("seed={seed} case={idx} split body failed: {e}"));
    let tr_split = collect_trailers(tr_split_fut.await.unwrap_or_else(|e| panic!("seed={seed} case={idx} split trailers failed: {e}")));

    assert_eq!(body_single.as_ref(), spec.expected_body.as_slice(), "single body mismatch seed={seed} case={idx}");
    assert_eq!(body_split.as_ref(), body_single.as_ref(), "split vs single body mismatch seed={seed} case={idx}");
    assert_eq!(tr_single, spec.expected_trailers, "single trailers mismatch seed={seed} case={idx}");
    assert_eq!(tr_split, tr_single, "split vs single trailers mismatch seed={seed} case={idx}");
  }

  assert_eq!(transport.pending_trailers_len(), 0, "differential chunked+trailer test must not leak trailer slots");
  server_task.await.expect("diff trailer server task");
}
