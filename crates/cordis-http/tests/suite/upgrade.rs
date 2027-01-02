use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use cordis_http::{HttpConfig, HttpErrorCode, Upgraded};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::oneshot;

use crate::common::*;

fn assert_upgraded_bounds<T: tokio::io::AsyncRead + tokio::io::AsyncWrite + Send + Unpin + 'static>() {}

async fn read_http_head_async(stream: &mut tokio::net::TcpStream) -> Vec<u8> {
  let mut buf = Vec::with_capacity(512);
  let mut tmp = [0u8; 256];
  loop {
    let n = stream.read(&mut tmp).await.expect("read request head");
    assert!(n > 0, "unexpected EOF while reading HTTP request head");
    buf.extend_from_slice(&tmp[..n]);
    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
      return buf;
    }
  }
}

#[tokio::test]
async fn http1_upgrade_tcp_bidirectional_and_buffered_tail() {
  assert_upgraded_bounds::<Upgraded>();

  let (eof_tx, eof_rx) = oneshot::channel::<()>();
  let eof_tx = Arc::new(std::sync::Mutex::new(Some(eof_tx)));
  let eof_tx_srv = Arc::clone(&eof_tx);

  let srv = spawn_raw_server(move |mut stream| {
    let eof_tx_srv = Arc::clone(&eof_tx_srv);
    async move {
      let req = read_http_head_async(&mut stream).await;
      let req_str = String::from_utf8_lossy(&req).to_ascii_lowercase();
      assert!(req_str.contains("upgrade: echo-proto"), "expected Upgrade header, got: {req_str}");

      // Send 101 headers AND initial upgraded protocol bytes in a single write
      // to verify already-buffered bytes after the 101 head are preserved in order.
      let head_and_tail = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo-proto\r\nX-Proto-Version: 2\r\n\r\nHELLO-TAIL\n";
      stream.write_all(head_and_tail).await.unwrap();
      stream.flush().await.unwrap();

      // Step 1: echo a small line-delimited message.
      let mut small = [0u8; 7];
      stream.read_exact(&mut small).await.unwrap();
      assert_eq!(&small, b"ping-1\n");
      stream.write_all(b"ECHO:ping-1\n").await.unwrap();
      stream.flush().await.unwrap();

      // Step 2: echo a 64 KiB payload to verify full-duplex streaming & backpressure.
      let mut remaining = 64 * 1024usize;
      let mut chunk = [0u8; 4096];
      while remaining > 0 {
        let to_read = remaining.min(chunk.len());
        let n = stream.read(&mut chunk[..to_read]).await.unwrap();
        assert!(n > 0, "unexpected EOF during bulk echo");
        stream.write_all(&chunk[..n]).await.unwrap();
        remaining -= n;
      }
      stream.flush().await.unwrap();

      // Wait for client shutdown/EOF.
      let mut drain = [0u8; 16];
      let n = stream.read(&mut drain).await.unwrap_or(0);
      assert_eq!(n, 0, "expected clean EOF after client shutdown");
      if let Some(tx) = eof_tx_srv.lock().unwrap().take() {
        let _ = tx.send(());
      }
    }
  })
  .await;

  let (_ctx, http) = single_worker_http(HttpConfig::default());
  let url = format!("http://127.0.0.1:{}/upgrade", srv.addr().port());
  let resp = http.get(&url).header("Connection", "Upgrade").header("Upgrade", "echo-proto").send().await.unwrap();

  assert_eq!(resp.status, 101);
  assert_eq!(resp.headers.get("upgrade"), Some("echo-proto"));
  assert_eq!(resp.headers.get("x-proto-version"), Some("2"));

  let mut upgraded = resp.upgrade().await.expect("expected upgraded stream");

  // 1. Read buffered tail that arrived in the same segment as the 101 headers.
  let mut tail = [0u8; 11];
  upgraded.read_exact(&mut tail).await.unwrap();
  assert_eq!(&tail, b"HELLO-TAIL\n");

  // 2. Small request/response over the upgraded stream.
  upgraded.write_all(b"ping-1\n").await.unwrap();
  upgraded.flush().await.unwrap();
  let mut reply = [0u8; 12];
  upgraded.read_exact(&mut reply).await.unwrap();
  assert_eq!(&reply, b"ECHO:ping-1\n");

  // 3. Full-duplex concurrent read/write of 64 KiB via tokio::io::split.
  let payload: Vec<u8> = (0..(64 * 1024)).map(|i| (i % 251) as u8).collect();
  let payload_write = payload.clone();
  let (mut rd, mut wr) = tokio::io::split(upgraded);
  let write_task = tokio::spawn(async move {
    wr.write_all(&payload_write).await.unwrap();
    wr.flush().await.unwrap();
    wr
  });
  let mut echoed = vec![0u8; payload.len()];
  rd.read_exact(&mut echoed).await.unwrap();
  assert_eq!(echoed, payload);

  let mut wr = write_task.await.unwrap();
  wr.shutdown().await.unwrap();
  drop(wr);
  drop(rd);

  eof_rx.await.expect("server must observe clean EOF after upgraded stream shutdown");
}

#[tokio::test]
async fn http1_upgrade_without_capture_trailers_and_surprise_101() {
  let srv = spawn_raw_server(|mut stream| async move {
    let _req = read_http_head_async(&mut stream).await;
    stream.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: raw-proto\r\n\r\nINIT").await.unwrap();
    stream.flush().await.unwrap();
    let mut buf = [0u8; 4];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"PING");
    stream.write_all(b"PONG").await.unwrap();
    stream.flush().await.unwrap();
    let mut drain = [0u8; 8];
    let _ = stream.read(&mut drain).await;
  })
  .await;

  let url = format!("http://127.0.0.1:{}/raw", srv.addr().port());

  // Case A: capture_trailers(false) with explicit Upgrade header.
  let (_ctx_a, http_a) = single_worker_http(HttpConfig::default().capture_trailers(false));
  let resp_a = http_a.get(&url).header("Connection", "Upgrade").header("Upgrade", "raw-proto").send().await.unwrap();
  assert_eq!(resp_a.status, 101);
  let mut up_a = resp_a.upgrade().await.unwrap();
  let mut init = [0u8; 4];
  up_a.read_exact(&mut init).await.unwrap();
  assert_eq!(&init, b"INIT");
  up_a.write_all(b"PING").await.unwrap();
  up_a.flush().await.unwrap();
  let mut pong = [0u8; 4];
  up_a.read_exact(&mut pong).await.unwrap();
  assert_eq!(&pong, b"PONG");
  up_a.shutdown().await.unwrap();

  // Case B: server returns 101 even without a client Upgrade header (surprise-101 path).
  let (_ctx_b, http_b) = single_worker_http(HttpConfig::default());
  let resp_b = http_b.get(&url).send().await.unwrap();
  assert_eq!(resp_b.status, 101);
  let mut up_b = resp_b.upgrade().await.unwrap();
  up_b.read_exact(&mut init).await.unwrap();
  assert_eq!(&init, b"INIT");
  up_b.write_all(b"PING").await.unwrap();
  up_b.flush().await.unwrap();
  up_b.read_exact(&mut pong).await.unwrap();
  assert_eq!(&pong, b"PONG");
  up_b.shutdown().await.unwrap();
}

#[tokio::test]
async fn http1_upgrade_error_cases_and_drop_cleanup() {
  // 1. upgrade() on 200 OK returns ProtocolError.
  let ok_srv = spawn_ok_server(b"not-an-upgrade").await;
  let (_ctx, http) = single_worker_http(HttpConfig::default());
  let ok_resp = http.get(format!("http://127.0.0.1:{}/ok", ok_srv.addr().port())).send().await.unwrap();
  assert_eq!(ok_resp.status, 200);
  let err = ok_resp.upgrade().await.unwrap_err();
  assert_eq!(err.code(), Some(HttpErrorCode::ProtocolError), "expected ProtocolError for 200 OK, got: {err:?}");

  // 2. Second upgrade() on a cloned 101 response returns ProtocolError,
  // and dropping an un-upgraded 101 response closes the server socket promptly.
  let (closed_tx, closed_rx) = oneshot::channel::<()>();
  let closed_tx = Arc::new(std::sync::Mutex::new(Some(closed_tx)));
  let closed_tx_srv = Arc::clone(&closed_tx);
  let srv = spawn_raw_server(move |mut stream| {
    let closed_tx_srv = Arc::clone(&closed_tx_srv);
    async move {
      let _req = read_http_head_async(&mut stream).await;
      stream.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: drop-test\r\n\r\n").await.unwrap();
      stream.flush().await.unwrap();
      let mut buf = [0u8; 8];
      let _ = stream.read(&mut buf).await;
      if let Some(tx) = closed_tx_srv.lock().unwrap().take() {
        let _ = tx.send(());
      }
    }
  })
  .await;
  let url = format!("http://127.0.0.1:{}/drop", srv.addr().port());

  // Cloned 101 response: first upgrade succeeds, second returns ProtocolError.
  let r1 = http.get(&url).header("Connection", "Upgrade").header("Upgrade", "drop-test").send().await.unwrap();
  let r1_clone = r1.clone();
  let up = r1.upgrade().await.expect("first upgrade succeeds");
  let err2 = r1_clone.upgrade().await.unwrap_err();
  assert_eq!(err2.code(), Some(HttpErrorCode::ProtocolError), "expected ProtocolError on second upgrade, got: {err2:?}");
  drop(up);
  closed_rx.await.expect("server observes EOF when upgraded stream drops");

  // Un-upgraded 101 response dropped directly closes the server connection promptly.
  let (drop_tx, drop_rx) = oneshot::channel::<()>();
  let drop_tx = Arc::new(std::sync::Mutex::new(Some(drop_tx)));
  let drop_tx_srv = Arc::clone(&drop_tx);
  let srv2 = spawn_raw_server(move |mut stream| {
    let drop_tx_srv = Arc::clone(&drop_tx_srv);
    async move {
      let _req = read_http_head_async(&mut stream).await;
      stream.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: drop-test\r\n\r\n").await.unwrap();
      stream.flush().await.unwrap();
      let mut buf = [0u8; 8];
      let _ = stream.read(&mut buf).await;
      if let Some(tx) = drop_tx_srv.lock().unwrap().take() {
        let _ = tx.send(());
      }
    }
  })
  .await;
  let r2 = http.get(format!("http://127.0.0.1:{}/drop2", srv2.addr().port())).header("Connection", "Upgrade").header("Upgrade", "drop-test").send().await.unwrap();
  assert_eq!(r2.status, 101);
  drop(r2);
  drop_rx.await.expect("server observes EOF when un-upgraded 101 response drops");
}

#[tokio::test]
async fn http1_upgrade_respects_ssrf_block_private_ips() {
  let hits = Arc::new(AtomicUsize::new(0));
  let hits_srv = Arc::clone(&hits);
  let srv = spawn_raw_server(move |_stream| {
    let hits_srv = Arc::clone(&hits_srv);
    async move {
      hits_srv.fetch_add(1, Ordering::Relaxed);
    }
  })
  .await;

  let (_ctx, http) = single_worker_http(HttpConfig::default().block_private_ips(true).allow_loopback(false));
  let url = format!("http://127.0.0.1:{}/ssrf-upgrade", srv.addr().port());
  let err = http.get(&url).header("Connection", "Upgrade").header("Upgrade", "echo-proto").send().await.unwrap_err();
  assert_eq!(err.code(), Some(HttpErrorCode::PolicyDenied), "expected SSRF PolicyDenied, got: {err:?}");
  assert_eq!(hits.load(Ordering::Relaxed), 0, "SSRF guard must block before connecting");
}

#[tokio::test]
async fn http1_upgrade_releases_worker_permit_on_handoff() {
  use cordis_http::NtexTransportConfig;
  use std::time::Duration;

  const MAX_IN_FLIGHT: usize = 2;
  const UPGRADE_COUNT: usize = MAX_IN_FLIGHT + 1;

  let upgrade_srv = spawn_raw_server(|mut stream| async move {
    let _req = read_http_head_async(&mut stream).await;
    stream.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: permit-proto\r\n\r\nREADY").await.unwrap();
    stream.flush().await.unwrap();
    let mut ping = [0u8; 4];
    if stream.read_exact(&mut ping).await.is_ok() {
      let _ = stream.write_all(&ping).await;
      let _ = stream.flush().await;
    }
    let mut drain = [0u8; 8];
    let _ = stream.read(&mut drain).await;
  })
  .await;

  let ok_srv = spawn_ok_server(b"regular-http-ok").await;

  // Single worker with a tight max_in_flight_per_worker limit.
  let (_ctx, http) = http_with_ntex(HttpConfig::default(), NtexTransportConfig::new().workers(1).max_in_flight_per_worker(MAX_IN_FLIGHT));
  let upgrade_url = format!("http://127.0.0.1:{}/upgrade", upgrade_srv.addr().port());
  let ok_url = format!("http://127.0.0.1:{}/regular", ok_srv.addr().port());

  // Open more active upgraded connections than max_in_flight_per_worker and keep them all alive.
  let mut upgraded_conns = Vec::with_capacity(UPGRADE_COUNT);
  for _ in 0..UPGRADE_COUNT {
    let resp = tokio::time::timeout(Duration::from_secs(5), http.get(&upgrade_url).header("Connection", "Upgrade").header("Upgrade", "permit-proto").send())
      .await
      .expect("upgrade handshake must not deadlock on worker permits")
      .unwrap();
    assert_eq!(resp.status, 101);
    let mut up = resp.upgrade().await.expect("expected upgraded stream");
    let mut ready = [0u8; 5];
    up.read_exact(&mut ready).await.unwrap();
    assert_eq!(&ready, b"READY");
    upgraded_conns.push(up);
  }

  // While all upgraded connections remain open (exceeding max_in_flight_per_worker),
  // subsequent regular HTTP requests on the same client/worker must complete promptly.
  for _ in 0..4 {
    let resp = tokio::time::timeout(Duration::from_secs(5), http.get(&ok_url).send()).await.expect("regular HTTP request must not block when upgraded connections exceed max_in_flight").unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.text().await.unwrap(), "regular-http-ok");
  }

  // Verify the upgraded connections are still alive and bidirectionally usable, then shut down cleanly.
  for mut up in upgraded_conns {
    up.write_all(b"PING").await.unwrap();
    up.flush().await.unwrap();
    let mut echo = [0u8; 4];
    up.read_exact(&mut echo).await.unwrap();
    assert_eq!(&echo, b"PING");
    up.shutdown().await.unwrap();
  }
}

#[tokio::test]
async fn http_proxy_fragmented_101_upgrade_switches_to_passthrough() {
  let proxy = spawn_raw_server(|mut stream| async move {
    stream.set_nodelay(true).unwrap();
    let req = read_http_head_async(&mut stream).await;
    let first_line = std::str::from_utf8(&req).unwrap().lines().next().unwrap();
    assert_eq!(first_line, "GET http://127.0.0.1:8080/frag-upgrade HTTP/1.1");

    // Drip the 101 response head byte-by-byte so no single TCP read has a full "HTTP/1.1 101" prefix.
    let head = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: frag-proto\r\n\r\n";
    for b in head {
      stream.write_all(&[*b]).await.unwrap();
      stream.flush().await.unwrap();
      tokio::task::yield_now().await;
    }
    stream.write_all(b"FRAG-TAIL").await.unwrap();
    stream.flush().await.unwrap();

    // Verify raw non-HTTP upgraded writes and bytes starting with "GET /" pass through untouched.
    let mut msg = [0u8; 33];
    stream.read_exact(&mut msg).await.unwrap();
    assert_eq!(&msg, b"RAW-UPGRADED-PAYLOAD\nGET /no-rw!\n");
    stream.write_all(b"ECHO-OK").await.unwrap();
    stream.flush().await.unwrap();
    let mut drain = [0u8; 8];
    let _ = stream.read(&mut drain).await;
  })
  .await;

  let (_ctx, http) = single_worker_proxy_http(proxy.addr().port());
  let resp = http.get("http://127.0.0.1:8080/frag-upgrade").header("Connection", "Upgrade").header("Upgrade", "frag-proto").send().await.unwrap();
  assert_eq!(resp.status, 101);
  assert_eq!(resp.headers.get("upgrade"), Some("frag-proto"));

  let mut upgraded = resp.upgrade().await.expect("fragmented proxy 101 upgrade succeeds");
  let mut tail = [0u8; 9];
  upgraded.read_exact(&mut tail).await.unwrap();
  assert_eq!(&tail, b"FRAG-TAIL");

  upgraded.write_all(b"RAW-UPGRADED-PAYLOAD\nGET /no-rw!\n").await.unwrap();
  upgraded.flush().await.unwrap();
  let mut reply = [0u8; 7];
  upgraded.read_exact(&mut reply).await.unwrap();
  assert_eq!(&reply, b"ECHO-OK");
  upgraded.shutdown().await.unwrap();
}

#[tokio::test]
async fn http_proxy_interim_1xx_before_101_upgrade_switches_to_passthrough() {
  // Case A: 100 Continue + 103 Early Hints + 101 Switching Protocols coalesced in a single write.
  let proxy_coalesced = spawn_raw_server(|mut stream| async move {
    let req = read_http_head_async(&mut stream).await;
    let first_line = std::str::from_utf8(&req).unwrap().lines().next().unwrap();
    assert_eq!(first_line, "GET http://127.0.0.1:8080/info-coalesced HTTP/1.1");

    let wire = concat!(
      "HTTP/1.1 100 Continue\r\n\r\n", "HTTP/1.1 103 Early Hints\r\nLink: </app.js>; rel=preload\r\n\r\n", "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: info-proto\r\n\r\n",
      "INIT-A"
    );
    stream.write_all(wire.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let mut msg = [0u8; 12];
    stream.read_exact(&mut msg).await.unwrap();
    assert_eq!(&msg, b"TUNNEL-DATA!");
    stream.write_all(b"TUNNEL-ACK!").await.unwrap();
    stream.flush().await.unwrap();
    let mut drain = [0u8; 8];
    let _ = stream.read(&mut drain).await;
  })
  .await;

  let seen_a = Arc::new(std::sync::Mutex::new(Vec::new()));
  let seen_a_hook = Arc::clone(&seen_a);
  let (_ctx_a, http_a) = single_worker_proxy_http(proxy_coalesced.addr().port());
  let resp_a = http_a
    .get("http://127.0.0.1:8080/info-coalesced")
    .header("Connection", "Upgrade")
    .header("Upgrade", "info-proto")
    .on_informational(Arc::new(move |info: &cordis_http::InformationalResponse| seen_a_hook.lock().unwrap().push(info.status)))
    .send()
    .await
    .unwrap();
  assert_eq!(resp_a.status, 101);
  assert_eq!(*seen_a.lock().unwrap(), vec![100, 103]);

  let mut up_a = resp_a.upgrade().await.expect("coalesced 1xx + 101 upgrade succeeds");
  let mut init = [0u8; 6];
  up_a.read_exact(&mut init).await.unwrap();
  assert_eq!(&init, b"INIT-A");
  up_a.write_all(b"TUNNEL-DATA!").await.unwrap();
  up_a.flush().await.unwrap();
  let mut ack = [0u8; 11];
  up_a.read_exact(&mut ack).await.unwrap();
  assert_eq!(&ack, b"TUNNEL-ACK!");
  up_a.shutdown().await.unwrap();

  // Case B: Fragmented 103 Early Hints followed by fragmented 101 Switching Protocols.
  let proxy_split = spawn_raw_server(|mut stream| async move {
    stream.set_nodelay(true).unwrap();
    let _req = read_http_head_async(&mut stream).await;
    for chunk in
      [&b"HTTP/1.1 103 Ear"[..], &b"ly Hints\r\nLink: </s.css>; rel=preload\r\n\r\nHTTP/1."[..], &b"1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: split-proto\r\n\r\nINIT-B"[..]]
    {
      stream.write_all(chunk).await.unwrap();
      stream.flush().await.unwrap();
      tokio::task::yield_now().await;
    }
    let mut msg = [0u8; 12];
    stream.read_exact(&mut msg).await.unwrap();
    assert_eq!(&msg, b"TUNNEL-DATA!");
    stream.write_all(b"TUNNEL-ACK!").await.unwrap();
    stream.flush().await.unwrap();
    let mut drain = [0u8; 8];
    let _ = stream.read(&mut drain).await;
  })
  .await;

  let seen_b = Arc::new(std::sync::Mutex::new(Vec::new()));
  let seen_b_hook = Arc::clone(&seen_b);
  let (_ctx_b, http_b) = single_worker_proxy_http(proxy_split.addr().port());
  let resp_b = http_b
    .get("http://127.0.0.1:8080/info-split")
    .header("Connection", "Upgrade")
    .header("Upgrade", "split-proto")
    .on_informational(Arc::new(move |info: &cordis_http::InformationalResponse| seen_b_hook.lock().unwrap().push(info.status)))
    .send()
    .await
    .unwrap();
  assert_eq!(resp_b.status, 101);
  assert_eq!(*seen_b.lock().unwrap(), vec![103]);

  let mut up_b = resp_b.upgrade().await.expect("split 1xx + 101 upgrade succeeds");
  up_b.read_exact(&mut init).await.unwrap();
  assert_eq!(&init, b"INIT-B");
  up_b.write_all(b"TUNNEL-DATA!").await.unwrap();
  up_b.flush().await.unwrap();
  up_b.read_exact(&mut ack).await.unwrap();
  assert_eq!(&ack, b"TUNNEL-ACK!");
  up_b.shutdown().await.unwrap();
}

#[tokio::test]
async fn http_proxy_keep_alive_body_containing_101_preserves_request_rewriting() {
  const FAKE_101_BODY: &[u8] = b"HTTP/1.1 101 Switching Protocols\r\n\r\n";

  let conns = Arc::new(AtomicUsize::new(0));
  let req_lines = Arc::new(std::sync::Mutex::new(Vec::new()));
  let send_body_0 = Arc::new(tokio::sync::Notify::new());
  let send_body_1 = Arc::new(tokio::sync::Notify::new());
  let conns_srv = Arc::clone(&conns);
  let req_lines_srv = Arc::clone(&req_lines);
  let send_body_0_srv = Arc::clone(&send_body_0);
  let send_body_1_srv = Arc::clone(&send_body_1);

  let proxy = spawn_raw_server(move |mut stream| {
    let conns_srv = Arc::clone(&conns_srv);
    let req_lines_srv = Arc::clone(&req_lines_srv);
    let send_body_0_srv = Arc::clone(&send_body_0_srv);
    let send_body_1_srv = Arc::clone(&send_body_1_srv);
    async move {
      stream.set_nodelay(true).unwrap();
      conns_srv.fetch_add(1, Ordering::SeqCst);

      for step in 0..4usize {
        let req = read_http_head_async(&mut stream).await;
        let first_line = std::str::from_utf8(&req).unwrap().lines().next().unwrap().to_owned();
        req_lines_srv.lock().unwrap().push(first_line);

        match step {
          0 => {
            // Wait until the client has received headers so the body deterministically arrives at offset 0 of a fresh read chunk.
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n", FAKE_101_BODY.len());
            stream.write_all(head.as_bytes()).await.unwrap();
            stream.flush().await.unwrap();
            send_body_0_srv.notified().await;
            stream.write_all(FAKE_101_BODY).await.unwrap();
            stream.flush().await.unwrap();
          }
          1 => {
            // Wait until the client has received headers + chunk size so the chunk payload starts a fresh read chunk.
            let head_and_size = format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n{:x}\r\n", FAKE_101_BODY.len());
            stream.write_all(head_and_size.as_bytes()).await.unwrap();
            stream.flush().await.unwrap();
            send_body_1_srv.notified().await;
            stream.write_all(FAKE_101_BODY).await.unwrap();
            stream.write_all(b"\r\n0\r\n\r\n").await.unwrap();
            stream.flush().await.unwrap();
          }
          2 => {
            // HEAD response advertising Content-Length without a body must not desync keep-alive framing.
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1024\r\nConnection: keep-alive\r\n\r\n").await.unwrap();
            stream.flush().await.unwrap();
          }
          3 => {
            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok").await.unwrap();
            stream.flush().await.unwrap();
          }
          _ => unreachable!(),
        }
      }
      let mut drain = [0u8; 8];
      let _ = stream.read(&mut drain).await;
    }
  })
  .await;

  let (_ctx, http) = single_worker_proxy_http(proxy.addr().port());

  let r1 = http.get("http://127.0.0.1:8080/first").send().await.unwrap();
  assert_eq!(r1.status, 200);
  send_body_0.notify_one();
  assert_eq!(r1.bytes().await.unwrap().as_ref(), FAKE_101_BODY);

  let r2 = http.get("http://127.0.0.1:8080/second").send().await.unwrap();
  assert_eq!(r2.status, 200);
  send_body_1.notify_one();
  assert_eq!(r2.bytes().await.unwrap().as_ref(), FAKE_101_BODY);

  let r3 = http.head("http://127.0.0.1:8080/head-check").send().await.unwrap();
  assert_eq!(r3.status, 200);
  assert!(r3.bytes().await.unwrap().is_empty());

  let r4 = http.get("http://127.0.0.1:8080/fourth").send().await.unwrap();
  assert_eq!(r4.status, 200);
  assert_eq!(r4.text().await.unwrap(), "ok");

  assert_eq!(conns.load(Ordering::SeqCst), 1, "all 4 proxied requests must reuse one pooled keep-alive connection");
  assert_eq!(
    *req_lines.lock().unwrap(),
    vec!["GET http://127.0.0.1:8080/first HTTP/1.1", "GET http://127.0.0.1:8080/second HTTP/1.1", "HEAD http://127.0.0.1:8080/head-check HTTP/1.1", "GET http://127.0.0.1:8080/fourth HTTP/1.1",]
  );
}

#[tokio::test]
async fn http1_unsolicited_101_with_capture_trailers_false() {
  let srv = spawn_raw_server(|mut stream| async move {
    loop {
      let mut peek = [0u8; 1];
      if stream.peek(&mut peek).await.unwrap_or(0) == 0 {
        break;
      }
      let req = read_http_head_async(&mut stream).await;
      let first_line = std::str::from_utf8(&req).unwrap().lines().next().unwrap();
      if first_line.contains("/warm") {
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: keep-alive\r\n\r\nok").await.unwrap();
        stream.flush().await.unwrap();
      } else {
        stream.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: surprise\r\n\r\nSURPRISE").await.unwrap();
        stream.flush().await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"PING");
        stream.write_all(b"PONG").await.unwrap();
        stream.flush().await.unwrap();
        let mut drain = [0u8; 8];
        let _ = stream.read(&mut drain).await;
        break;
      }
    }
  })
  .await;

  let base = format!("http://127.0.0.1:{}", srv.addr().port());

  // Case A: Fresh connection with capture_trailers(false) and NO Upgrade request header.
  let (_ctx_a, http_a) = single_worker_http(HttpConfig::default().capture_trailers(false));
  let resp_a = http_a.get(format!("{base}/surprise-fresh")).send().await.unwrap();
  assert_eq!(resp_a.status, 101);
  let mut up_a = resp_a.upgrade().await.expect("unsolicited 101 must succeed when capture_trailers(false)");
  let mut init = [0u8; 8];
  up_a.read_exact(&mut init).await.unwrap();
  assert_eq!(&init, b"SURPRISE");
  up_a.write_all(b"PING").await.unwrap();
  up_a.flush().await.unwrap();
  let mut pong = [0u8; 4];
  up_a.read_exact(&mut pong).await.unwrap();
  assert_eq!(&pong, b"PONG");
  up_a.shutdown().await.unwrap();

  // Case B: Pooled keep-alive connection with capture_trailers(false) after a prior 200 OK.
  let (_ctx_b, http_b) = single_worker_http(HttpConfig::default().capture_trailers(false));
  let warm = http_b.get(format!("{base}/warm")).send().await.unwrap();
  assert_eq!(warm.status, 200);
  assert_eq!(warm.text().await.unwrap(), "ok");

  let resp_b = http_b.get(format!("{base}/surprise-reused")).send().await.unwrap();
  assert_eq!(resp_b.status, 101);
  let mut up_b = resp_b.upgrade().await.expect("unsolicited 101 on reused keep-alive connection must succeed");
  up_b.read_exact(&mut init).await.unwrap();
  assert_eq!(&init, b"SURPRISE");
  up_b.write_all(b"PING").await.unwrap();
  up_b.flush().await.unwrap();
  up_b.read_exact(&mut pong).await.unwrap();
  assert_eq!(&pong, b"PONG");
  up_b.shutdown().await.unwrap();
}

#[tokio::test]
async fn http1_direct_100_and_103_before_101_with_on_informational() {
  let srv = spawn_raw_server(|mut stream| async move {
    let _req = read_http_head_async(&mut stream).await;
    let wire = concat!(
      "HTTP/1.1 100 Continue\r\n\r\n", "HTTP/1.1 103 Early Hints\r\nLink: </early.js>; rel=preload\r\n\r\n", "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: direct-1xx\r\n\r\n",
      "AFTER-1XX"
    );
    stream.write_all(wire.as_bytes()).await.unwrap();
    stream.flush().await.unwrap();

    let mut msg = [0u8; 5];
    stream.read_exact(&mut msg).await.unwrap();
    assert_eq!(&msg, b"HELLO");
    stream.write_all(b"WORLD").await.unwrap();
    stream.flush().await.unwrap();
    let mut drain = [0u8; 8];
    let _ = stream.read(&mut drain).await;
  })
  .await;

  let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
  let seen_cb = Arc::clone(&seen);
  let (_ctx, http) = single_worker_http(HttpConfig::default());
  let resp = http
    .get(format!("http://127.0.0.1:{}/direct-1xx", srv.addr().port()))
    .header("Connection", "Upgrade")
    .header("Upgrade", "direct-1xx")
    .on_informational(Arc::new(move |info: &cordis_http::InformationalResponse| {
      seen_cb.lock().unwrap().push((info.status, info.headers.get("link").map(str::to_owned)));
    }))
    .send()
    .await
    .unwrap();
  assert_eq!(resp.status, 101);
  assert_eq!(*seen.lock().unwrap(), vec![(100, None), (103, Some("</early.js>; rel=preload".to_owned()))]);

  let mut up = resp.upgrade().await.expect("direct 100+103->101 upgrade succeeds");
  let mut tail = [0u8; 9];
  up.read_exact(&mut tail).await.unwrap();
  assert_eq!(&tail, b"AFTER-1XX");
  up.write_all(b"HELLO").await.unwrap();
  up.flush().await.unwrap();
  let mut reply = [0u8; 5];
  up.read_exact(&mut reply).await.unwrap();
  assert_eq!(&reply, b"WORLD");
  up.shutdown().await.unwrap();
}

#[tokio::test]
async fn http1_upgrade_redirects_302_and_307_same_and_cross_origin() {
  // Target server on a second port (distinct origin for cross-origin redirect verification).
  let cross_srv = spawn_raw_server(|mut stream| async move {
    let req = read_http_head_async(&mut stream).await;
    let req_lower = String::from_utf8_lossy(&req).to_ascii_lowercase();
    assert!(!req_lower.contains("\r\nupgrade:"), "cross-origin redirect must strip Upgrade header, got: {req_lower}");
    let has_conn_upgrade = req_lower.lines().any(|l| l.starts_with("connection:") && l.contains("upgrade"));
    assert!(!has_conn_upgrade, "cross-origin redirect must strip Connection: Upgrade header, got: {req_lower}");
    stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\nConnection: close\r\n\r\nno-leak").await.unwrap();
    stream.flush().await.unwrap();
  })
  .await;
  let cross_port = cross_srv.addr().port();

  // Origin server handles same-origin 302/307 -> /upgrade-target and cross-origin 302/307 -> cross_srv.
  let origin_srv = spawn_raw_server(move |mut stream| async move {
    let req = read_http_head_async(&mut stream).await;
    let req_str = String::from_utf8_lossy(&req);
    let first_line = req_str.lines().next().unwrap_or("");
    let path = first_line.split_whitespace().nth(1).unwrap_or("/");
    match path {
      "/same-302" => {
        stream.write_all(b"HTTP/1.1 302 Found\r\nLocation: /upgrade-target\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
      }
      "/same-307" => {
        stream.write_all(b"HTTP/1.1 307 Temporary Redirect\r\nLocation: /upgrade-target\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
      }
      "/cross-302" => {
        let resp = format!("HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{cross_port}/landing\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        stream.write_all(resp.as_bytes()).await.unwrap();
      }
      "/cross-307" => {
        let resp = format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: http://127.0.0.1:{cross_port}/landing\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
        stream.write_all(resp.as_bytes()).await.unwrap();
      }
      "/upgrade-target" => {
        let lower = req_str.to_ascii_lowercase();
        assert!(lower.contains("upgrade: redir-proto"), "same-origin redirect must preserve Upgrade header, got: {lower}");
        stream.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: redir-proto\r\n\r\nOK-101").await.unwrap();
        stream.flush().await.unwrap();
        let mut drain = [0u8; 8];
        let _ = stream.read(&mut drain).await;
      }
      other => panic!("unexpected path: {other}"),
    }
    stream.flush().await.unwrap();
  })
  .await;

  let (_ctx, http) = single_worker_http(HttpConfig::default());
  let base = format!("http://127.0.0.1:{}", origin_srv.addr().port());

  // Same-origin 302 & 307 preserve Upgrade and complete 101.
  for path in ["/same-302", "/same-307"] {
    let resp = http.get(format!("{base}{path}")).header("Connection", "Upgrade").header("Upgrade", "redir-proto").send().await.unwrap();
    assert_eq!(resp.status, 101, "{path} must follow same-origin redirect to 101");
    let mut up = resp.upgrade().await.unwrap();
    let mut tail = [0u8; 6];
    up.read_exact(&mut tail).await.unwrap();
    assert_eq!(&tail, b"OK-101");
    up.shutdown().await.unwrap();
  }

  // Cross-origin 302 & 307 strip Upgrade and Connection headers.
  for path in ["/cross-302", "/cross-307"] {
    let resp = http.get(format!("{base}{path}")).header("Connection", "Upgrade").header("Upgrade", "redir-proto").send().await.unwrap();
    assert_eq!(resp.status, 200, "{path} must complete cross-origin redirect without leaking Upgrade");
    assert_eq!(resp.text().await.unwrap(), "no-leak");
  }
}

#[tokio::test]
async fn http1_upgrade_half_close_broken_pipe_and_peer_rst() {
  // Part 1: Upgraded::poll_shutdown half-close & post-shutdown BrokenPipe.
  let (eof_tx, eof_rx) = oneshot::channel::<()>();
  let eof_tx = Arc::new(std::sync::Mutex::new(Some(eof_tx)));
  let eof_tx_srv = Arc::clone(&eof_tx);
  let hc_srv = spawn_raw_server(move |mut stream| {
    let eof_tx_srv = Arc::clone(&eof_tx_srv);
    async move {
      let _req = read_http_head_async(&mut stream).await;
      stream.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: half-close\r\n\r\n").await.unwrap();
      stream.flush().await.unwrap();

      let mut msg = [0u8; 5];
      stream.read_exact(&mut msg).await.unwrap();
      assert_eq!(&msg, b"hello");

      let mut buf = [0u8; 8];
      let n = stream.read(&mut buf).await.unwrap_or(0);
      assert_eq!(n, 0, "server must observe EOF after client poll_shutdown");
      if let Some(tx) = eof_tx_srv.lock().unwrap().take() {
        let _ = tx.send(());
      }
    }
  })
  .await;

  let (_ctx, http) = single_worker_http(HttpConfig::default());
  let resp = http.get(format!("http://127.0.0.1:{}/hc", hc_srv.addr().port())).header("Connection", "Upgrade").header("Upgrade", "half-close").send().await.unwrap();
  let mut up = resp.upgrade().await.unwrap();
  up.write_all(b"hello").await.unwrap();
  up.flush().await.unwrap();
  up.shutdown().await.unwrap();
  // Second shutdown is idempotent.
  up.shutdown().await.unwrap();
  // Writing after shutdown returns BrokenPipe.
  let post_err = up.write_all(b"after-shutdown").await.expect_err("write after shutdown must fail with BrokenPipe");
  assert_eq!(post_err.kind(), std::io::ErrorKind::BrokenPipe, "expected BrokenPipe, got: {post_err:?}");
  eof_rx.await.expect("server observed EOF after half-close");

  // Part 2: Peer TCP RST write-error propagation.
  let ready_for_rst = Arc::new(tokio::sync::Notify::new());
  let rst_sent = Arc::new(tokio::sync::Notify::new());
  let ready_srv = Arc::clone(&ready_for_rst);
  let rst_srv = Arc::clone(&rst_sent);
  let rst_server = spawn_raw_server(move |mut stream| {
    let ready_srv = Arc::clone(&ready_srv);
    let rst_srv = Arc::clone(&rst_srv);
    async move {
      let _req = read_http_head_async(&mut stream).await;
      stream.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: rst-proto\r\n\r\n").await.unwrap();
      stream.flush().await.unwrap();
      ready_srv.notified().await;
      // Send TCP RST via SO_LINGER(0) on drop.
      socket2::SockRef::from(&stream).set_linger(Some(std::time::Duration::ZERO)).unwrap();
      drop(stream);
      rst_srv.notify_one();
    }
  })
  .await;

  let resp_rst = http.get(format!("http://127.0.0.1:{}/rst", rst_server.addr().port())).header("Connection", "Upgrade").header("Upgrade", "rst-proto").send().await.unwrap();
  let mut up_rst = resp_rst.upgrade().await.unwrap();
  ready_for_rst.notify_one();
  rst_sent.notified().await;

  // Write and flush until the TCP RST propagates back as an io::Error.
  let mut observed_err = None;
  let chunk = vec![b'x'; 4096];
  for _ in 0..128 {
    match up_rst.write_all(&chunk).await {
      Err(e) => {
        observed_err = Some(e);
        break;
      }
      Ok(()) => {
        if let Err(e) = up_rst.flush().await {
          observed_err = Some(e);
          break;
        }
      }
    }
    tokio::task::yield_now().await;
  }
  let err = observed_err.expect("peer TCP RST must propagate a write error on Upgraded");
  assert!(
    matches!(err.kind(), std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionAborted),
    "expected ConnectionReset/BrokenPipe/ConnectionAborted after peer RST, got: {err:?}"
  );
}

#[tokio::test]
async fn http1_upgrade_backpressure_beyond_32_frames() {
  const FRAME_COUNT: usize = 80;
  const FRAME_SIZE: usize = 512;
  const TOTAL_BYTES: usize = FRAME_COUNT * FRAME_SIZE;

  let srv = spawn_raw_server(|mut stream| async move {
    stream.set_nodelay(true).unwrap();
    let _req = read_http_head_async(&mut stream).await;
    stream.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: bp-proto\r\n\r\n").await.unwrap();
    stream.flush().await.unwrap();

    let mut received = vec![0u8; TOTAL_BYTES];
    stream.read_exact(&mut received).await.unwrap();

    // Echo back in FRAME_COUNT (> 32) distinct writes to exercise read-side channel backpressure too.
    for chunk in received.chunks(FRAME_SIZE) {
      stream.write_all(chunk).await.unwrap();
      stream.flush().await.unwrap();
    }
    let mut drain = [0u8; 8];
    let _ = stream.read(&mut drain).await;
  })
  .await;

  let (_ctx, http) = single_worker_http(HttpConfig::default());
  let resp = http.get(format!("http://127.0.0.1:{}/bp", srv.addr().port())).header("Connection", "Upgrade").header("Upgrade", "bp-proto").send().await.unwrap();
  let upgraded = resp.upgrade().await.unwrap();
  let (mut rd, mut wr) = tokio::io::split(upgraded);

  let expected: Vec<u8> = (0..TOTAL_BYTES).map(|i| (i % 251) as u8).collect();
  let to_send = expected.clone();
  let writer = tokio::spawn(async move {
    // Issue FRAME_COUNT (> 32) individual write_all calls without intermediate flush to exceed mpsc::channel(32).
    for chunk in to_send.chunks(FRAME_SIZE) {
      wr.write_all(chunk).await.unwrap();
    }
    wr.flush().await.unwrap();
    wr
  });

  let mut echoed = vec![0u8; TOTAL_BYTES];
  rd.read_exact(&mut echoed).await.unwrap();
  assert_eq!(echoed, expected);

  let mut wr = writer.await.unwrap();
  wr.shutdown().await.unwrap();
}

#[tokio::test]
async fn http1_upgrade_headers_timeout_and_abort_signal() {
  let release = Arc::new(tokio::sync::Notify::new());
  let req_seen = Arc::new(tokio::sync::Notify::new());
  let release_srv = Arc::clone(&release);
  let req_seen_srv = Arc::clone(&req_seen);

  let stall_srv = spawn_raw_server(move |mut stream| {
    let release_srv = Arc::clone(&release_srv);
    let req_seen_srv = Arc::clone(&req_seen_srv);
    async move {
      let _req = read_http_head_async(&mut stream).await;
      req_seen_srv.notify_one();
      release_srv.notified().await;
    }
  })
  .await;

  let (_ctx, http) = single_worker_http(HttpConfig::default());
  let url = format!("http://127.0.0.1:{}/stall-upgrade", stall_srv.addr().port());

  // 1. headers_timeout cancels stalled Upgrade handshake.
  let to_err = http.get(&url).header("Connection", "Upgrade").header("Upgrade", "stall-proto").headers_timeout(50).send().await.expect_err("stalled upgrade must time out");
  assert_eq!(to_err.code(), Some(HttpErrorCode::Timeout), "expected Timeout, got: {to_err:?}");

  // 2. AbortSignal cancels in-flight Upgrade handshake.
  let controller = cordis_core::AbortController::new();
  let signal = controller.signal();
  let req_fut = http.get(&url).header("Connection", "Upgrade").header("Upgrade", "stall-proto").signal(signal).send();
  let abort_task = tokio::spawn(async move {
    req_seen.notified().await;
    controller.abort_with_reason("upgrade aborted");
  });
  let abort_err = req_fut.await.expect_err("aborted upgrade must fail");
  abort_task.await.unwrap();
  assert_eq!(abort_err.code(), Some(HttpErrorCode::Aborted), "expected Aborted, got: {abort_err:?}");

  release.notify_waiters();
}

#[cfg(feature = "tls")]
mod tls_upgrade {
  use std::io::{Read, Write};
  use std::sync::Arc;

  use cordis_http::{HttpConfig, ProxyConfig, TlsVersion, pq_crypto_provider};
  use rustls::ServerConfig;
  use tokio::io::{AsyncReadExt, AsyncWriteExt};

  use crate::common::tls_pki::{TEST_SERVER_CERT_PEM, TEST_SERVER_KEY_PEM, pem_certs, pem_key, spawn_tls_raw_server, test_tls_config};
  use crate::common::*;

  fn build_dual_alpn_tls_server_config() -> Arc<ServerConfig> {
    let certs = pem_certs(TEST_SERVER_CERT_PEM);
    let mut cfg = ServerConfig::builder_with_provider(pq_crypto_provider(false))
      .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
      .unwrap()
      .with_no_client_auth()
      .with_single_cert(certs, pem_key(TEST_SERVER_KEY_PEM))
      .unwrap();
    // Advertise h2 ahead of http/1.1 to verify upgrade requests force HTTP/1.1 ALPN under Auto.
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Arc::new(cfg)
  }

  #[tokio::test]
  async fn https_upgrade_tls_bidirectional_preserves_tls_info_and_dual_alpn() {
    let _guard = tls_cache_read_guard().await;
    let leaf_der = pem_certs(TEST_SERVER_CERT_PEM)[0].as_ref().to_vec();

    let srv = spawn_tls_raw_server(build_dual_alpn_tls_server_config(), |stream| {
      let mut buf = Vec::new();
      if read_sync_http_head(stream, &mut buf).is_some() {
        let head_and_tail = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tls-proto\r\n\r\nTLS-INIT";
        if stream.write_all(head_and_tail).is_err() || stream.flush().is_err() {
          return;
        }
        let mut msg = [0u8; 10];
        if stream.read_exact(&mut msg).is_ok() && &msg == b"TLS-CLIENT" {
          let _ = stream.write_all(b"TLS-SERVER");
          let _ = stream.flush();
          let mut drain = [0u8; 8];
          let _ = stream.read(&mut drain);
          stream.conn.send_close_notify();
          let _ = stream.flush();
        }
      }
    })
    .await;

    let (_ctx, http) = single_worker_http(HttpConfig::default().tls(test_tls_config().with_tls_info(true)));
    let url = format!("https://127.0.0.1:{}/tls-upgrade", srv.addr().port());
    let resp = http.get(&url).header("Connection", "Upgrade").header("Upgrade", "tls-proto").send().await.unwrap();

    assert_eq!(resp.status, 101);
    assert_eq!(resp.headers.get("upgrade"), Some("tls-proto"));
    let info = resp.tls_info().expect("expected TlsInfo on upgraded HTTPS response");
    assert_eq!(info.peer_certificate(), Some(leaf_der.as_slice()));
    assert_eq!(info.version(), Some(TlsVersion::Tls13));
    assert_eq!(info.alpn_protocol(), Some(&b"http/1.1"[..]), "upgrade request must negotiate http/1.1 even on dual-stack h2/http1.1 TLS server");

    let mut upgraded = resp.upgrade().await.expect("HTTPS 101 upgrade succeeds");
    let mut init = [0u8; 8];
    upgraded.read_exact(&mut init).await.unwrap();
    assert_eq!(&init, b"TLS-INIT");

    upgraded.write_all(b"TLS-CLIENT").await.unwrap();
    upgraded.flush().await.unwrap();
    let mut reply = [0u8; 10];
    upgraded.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"TLS-SERVER");
    upgraded.shutdown().await.unwrap();
  }

  #[tokio::test]
  async fn https_upgrade_through_connect_proxy() {
    let _guard = tls_cache_read_guard().await;
    let leaf_der = pem_certs(TEST_SERVER_CERT_PEM)[0].as_ref().to_vec();

    let target_srv = spawn_tls_raw_server(build_dual_alpn_tls_server_config(), |stream| {
      let mut buf = Vec::new();
      if read_sync_http_head(stream, &mut buf).is_some() {
        let head_and_tail = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: proxy-proto\r\n\r\nPROXY-HELLO";
        if stream.write_all(head_and_tail).is_err() || stream.flush().is_err() {
          return;
        }
        let mut msg = [0u8; 6];
        if stream.read_exact(&mut msg).is_ok() && &msg == b"TUNNEL" {
          let _ = stream.write_all(b"OK-101");
          let _ = stream.flush();
          let mut drain = [0u8; 8];
          let _ = stream.read(&mut drain);
          stream.conn.send_close_notify();
          let _ = stream.flush();
        }
      }
    })
    .await;

    let (connect_proxy, targets) = spawn_connect_proxy(None).await;
    let target_url = format!("https://127.0.0.1:{}/proxied-upgrade", target_srv.addr().port());
    let (_ctx, http) = single_worker_http(HttpConfig::default().tls(test_tls_config().with_tls_info(true)).proxy(ProxyConfig::https(format!("http://127.0.0.1:{}", connect_proxy.addr().port()))));

    let resp = http.get(&target_url).header("Connection", "Upgrade").header("Upgrade", "proxy-proto").send().await.unwrap();
    assert_eq!(resp.status, 101);
    let info = resp.tls_info().expect("proxied HTTPS upgrade must preserve TlsInfo");
    assert_eq!(info.peer_certificate(), Some(leaf_der.as_slice()));
    assert_eq!(info.alpn_protocol(), Some(&b"http/1.1"[..]));
    assert!(!targets.lock().unwrap().is_empty(), "CONNECT proxy must have tunneled the upgrade");

    let mut upgraded = resp.upgrade().await.expect("proxied HTTPS upgrade succeeds");
    let mut hello = [0u8; 11];
    upgraded.read_exact(&mut hello).await.unwrap();
    assert_eq!(&hello, b"PROXY-HELLO");

    upgraded.write_all(b"TUNNEL").await.unwrap();
    upgraded.flush().await.unwrap();
    let mut reply = [0u8; 6];
    upgraded.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"OK-101");
    upgraded.shutdown().await.unwrap();
  }
}

#[tokio::test]
async fn http1_upgrade_write_path_passthrough_preserves_http_like_bytes() {
  let http_like_payload = b"POST /not-a-new-http-req HTTP/1.1\r\nHost: fake\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n\x00\xffBINARY-TAIL";
  let expected_len = http_like_payload.len();

  let srv = spawn_raw_server(move |mut stream| async move {
    let _req = read_http_head_async(&mut stream).await;
    stream.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: raw-tunnel\r\n\r\n").await.unwrap();
    stream.flush().await.unwrap();

    let mut received = vec![0u8; expected_len];
    stream.read_exact(&mut received).await.unwrap();
    stream.write_all(&received).await.unwrap();
    stream.flush().await.unwrap();
    let mut drain = [0u8; 8];
    let _ = stream.read(&mut drain).await;
  })
  .await;

  let (_ctx, http) = single_worker_http(HttpConfig::default());
  let resp = http.get(format!("http://127.0.0.1:{}/write-passthrough", srv.addr().port())).header("Connection", "Upgrade").header("Upgrade", "raw-tunnel").send().await.unwrap();
  assert_eq!(resp.status, 101);

  let mut upgraded = resp.upgrade().await.expect("upgrade succeeds");
  upgraded.write_all(http_like_payload).await.unwrap();
  upgraded.flush().await.unwrap();

  let mut echoed = vec![0u8; expected_len];
  upgraded.read_exact(&mut echoed).await.unwrap();
  assert_eq!(echoed.as_slice(), http_like_payload, "101 write path must switch to raw passthrough without HTTP framing interference");
  upgraded.shutdown().await.unwrap();
}
