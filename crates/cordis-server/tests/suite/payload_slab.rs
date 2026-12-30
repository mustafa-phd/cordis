use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use cordis_server::{BodyLimit, CompressionConfig, RouteOptions, ServerError};
use futures_util::StreamExt;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::common::{dispose, start_with};

fn make_pattern(len: usize, seed: u8) -> Vec<u8> {
  (0..len).map(|i| seed.wrapping_add((i % 251) as u8)).collect()
}

fn build_chunked_request(path: &str, body: &[u8], chunk_size: usize) -> Vec<u8> {
  let hdr = format!("POST {path} HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
  let mut out = Vec::with_capacity(hdr.len() + body.len() + 256);
  out.extend_from_slice(hdr.as_bytes());
  for chunk in body.chunks(chunk_size) {
    out.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
    out.extend_from_slice(chunk);
    out.extend_from_slice(b"\r\n");
  }
  out.extend_from_slice(b"0\r\n\r\n");
  out
}

async fn send_raw_http(addr: &str, req: &[u8]) -> (u16, Vec<u8>) {
  let mut stream = TcpStream::connect(addr).await.unwrap();
  stream.set_nodelay(true).unwrap();
  stream.write_all(req).await.unwrap();
  let mut raw = Vec::new();
  stream.read_to_end(&mut raw).await.unwrap();
  let hdr_end = raw.windows(4).position(|w| w == b"\r\n\r\n").expect("HTTP response header boundary");
  let status_line = std::str::from_utf8(&raw[..hdr_end]).unwrap().lines().next().unwrap();
  let status = status_line.split_whitespace().nth(1).unwrap().parse::<u16>().unwrap();
  let body = &raw[hdr_end + 4..];
  let is_chunked =
    std::str::from_utf8(&raw[..hdr_end]).unwrap().lines().any(|l| l.split_once(':').is_some_and(|(k, v)| k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked")));
  if !is_chunked {
    return (status, body.to_vec());
  }
  let mut decoded = Vec::new();
  let mut rest = body;
  loop {
    let crlf = rest.windows(2).position(|w| w == b"\r\n").expect("chunk size CRLF");
    let size = usize::from_str_radix(std::str::from_utf8(&rest[..crlf]).unwrap().trim(), 16).unwrap();
    rest = &rest[crlf + 2..];
    if size == 0 {
      break;
    }
    decoded.extend_from_slice(&rest[..size]);
    rest = &rest[size + 2..];
  }
  (status, decoded)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn payload_slab_same_thread_streaming_and_buffered_reads() {
  let (ctx, server) = start_with(|c| {
    c.workers = Some(1);
    c.compression = CompressionConfig::disabled();
    c.body_limit = BodyLimit::Bytes(2 * 1024 * 1024);
  })
  .await;
  let addr = server.public_url().strip_prefix("http://").unwrap().to_owned();

  server
    .on(&ctx, "POST", "/raw-stream", |req, res| async move {
      let mut s = req.raw_stream().await?;
      let mut out = Vec::new();
      while let Some(chunk) = s.next().await {
        out.extend_from_slice(&chunk?);
      }
      res.bytes(out);
      Ok(())
    })
    .unwrap();
  server
    .on(&ctx, "POST", "/body-bytes", |req, res| async move {
      let b = req.body_bytes().await?;
      res.bytes(b);
      Ok(())
    })
    .unwrap();
  server
    .on(&ctx, "POST", "/passthrough", |req, res| async move {
      let s = req.stream().await?;
      res.stream(s);
      Ok(())
    })
    .unwrap();

  for (size, seed) in [(0usize, 1u8), (4 * 1024, 2), (60 * 1024, 3), (64 * 1024, 4), (256 * 1024, 5)] {
    let payload = make_pattern(size, seed);
    let cl_req = |path: &str| {
      let hdr = format!("POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n");
      [hdr.as_bytes(), &payload].concat()
    };

    let (st, body) = send_raw_http(&addr, &cl_req("/raw-stream")).await;
    assert_eq!(st, 200, "raw-stream size={size}");
    assert_eq!(body, payload, "raw-stream body mismatch size={size}");

    let (st, body) = send_raw_http(&addr, &cl_req("/body-bytes")).await;
    assert_eq!(st, 200, "body-bytes size={size}");
    assert_eq!(body, payload, "body-bytes body mismatch size={size}");

    let (st, body) = send_raw_http(&addr, &cl_req("/passthrough")).await;
    assert_eq!(st, 200, "passthrough size={size}");
    assert_eq!(body, payload, "passthrough body mismatch size={size}");
  }

  let chunked_payload = make_pattern(192 * 1024, 17);
  let (st, body) = send_raw_http(&addr, &build_chunked_request("/raw-stream", &chunked_payload, 16 * 1024)).await;
  assert_eq!(st, 200);
  assert_eq!(body, chunked_payload);

  let (st, body) = send_raw_http(&addr, &build_chunked_request("/body-bytes", &chunked_payload, 16 * 1024)).await;
  assert_eq!(st, 200);
  assert_eq!(body, chunked_payload);

  dispose(&ctx).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn payload_slab_body_limit_and_early_rejection_cleanup() {
  let (ctx, server) = start_with(|c| {
    c.workers = Some(1);
    c.compression = CompressionConfig::disabled();
    c.body_limit = BodyLimit::Bytes(96 * 1024);
  })
  .await;
  let addr = server.public_url().strip_prefix("http://").unwrap().to_owned();

  server
    .on(&ctx, "POST", "/stream-limit", |req, res| async move {
      let mut s = req.raw_stream().await?;
      let mut total = 0usize;
      while let Some(chunk) = s.next().await {
        total += chunk?.len();
      }
      res.text(total.to_string());
      Ok(())
    })
    .unwrap();
  server
    .on(&ctx, "POST", "/body-limit", |req, res| async move {
      let b = req.body_bytes().await?;
      res.text(b.len().to_string());
      Ok(())
    })
    .unwrap();
  server
    .post(
      &ctx,
      "/route-limit-small",
      cordis_server::async_handler(|req, res| async move {
        let mut s = req.raw_stream().await?;
        let mut total = 0usize;
        while let Some(chunk) = s.next().await {
          total += chunk?.len();
        }
        res.text(total.to_string());
        Ok(())
      }),
      RouteOptions::new().with_body_limit(BodyLimit::Bytes(16 * 1024)),
    )
    .unwrap();
  server.on(&ctx, "POST", "/reject-early", |_req, _res| async move { Err(ServerError::unauthorized("denied")) }).unwrap();
  server.on(&ctx, "POST", "/panic-early", |_req, _res| async move { panic!("intentional panic before body read") }).unwrap();

  let over = make_pattern(128 * 1024, 9);
  for path in ["/stream-limit", "/body-limit"] {
    let hdr = format!("POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", over.len());
    let (st, _) = send_raw_http(&addr, &[hdr.as_bytes(), &over].concat()).await;
    assert_eq!(st, 413, "expected 413 for {path} content-length");

    let (st, _) = send_raw_http(&addr, &build_chunked_request(path, &over, 16 * 1024)).await;
    assert_eq!(st, 413, "expected 413 for {path} chunked");
  }

  let over_route = make_pattern(72 * 1024, 11);
  let hdr = format!("POST /route-limit-small HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", over_route.len());
  let (st, _) = send_raw_http(&addr, &[hdr.as_bytes(), &over_route].concat()).await;
  assert_eq!(st, 413);

  // Repeated early rejections (404, 401, 500 panic) with large unread bodies must reclaim slab slots cleanly.
  let big_unread = make_pattern(128 * 1024, 21);
  for (path, expected) in [("/no-such-route", 404u16), ("/reject-early", 401), ("/panic-early", 500)] {
    for _ in 0..8 {
      let hdr = format!("POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", big_unread.len());
      let (st, _) = send_raw_http(&addr, &[hdr.as_bytes(), &big_unread].concat()).await;
      assert_eq!(st, expected, "path={path}");
    }
  }

  // Server remains healthy and serves valid requests after all rejections.
  let ok_payload = make_pattern(80 * 1024, 33);
  let hdr = format!("POST /body-limit HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", ok_payload.len());
  let (st, body) = send_raw_http(&addr, &[hdr.as_bytes(), &ok_payload].concat()).await;
  assert_eq!((st, body), (200, ok_payload.len().to_string().into_bytes()));

  dispose(&ctx).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn payload_slab_off_thread_polling_and_early_drop() {
  let (ctx, server) = start_with(|c| {
    c.workers = Some(1);
    c.compression = CompressionConfig::disabled();
    c.body_limit = BodyLimit::Bytes(2 * 1024 * 1024);
  })
  .await;
  let addr = server.public_url().strip_prefix("http://").unwrap().to_owned();
  let off_rt = tokio::runtime::Handle::current();
  let off_thread_polls = Arc::new(AtomicUsize::new(0));
  let polls_ref = Arc::clone(&off_thread_polls);

  let rt1 = off_rt.clone();
  server
    .on(&ctx, "POST", "/off-thread-stream", move |req, res| {
      let polls_ref = Arc::clone(&polls_ref);
      let rt1 = rt1.clone();
      async move {
        let worker_tid = std::thread::current().id();
        let mut s = req.stream().await?;
        let out = rt1
          .spawn(async move {
            assert_ne!(std::thread::current().id(), worker_tid, "expected off-thread tokio worker");
            polls_ref.fetch_add(1, Ordering::Relaxed);
            let mut buf = Vec::new();
            while let Some(chunk) = s.next().await {
              buf.extend_from_slice(&chunk?);
            }
            Ok::<_, ServerError>(buf)
          })
          .await
          .map_err(|e| ServerError::internal(e.to_string()))??;
        res.bytes(out);
        Ok(())
      }
    })
    .unwrap();

  let rt2 = off_rt.clone();
  server
    .on(&ctx, "POST", "/off-thread-body", move |req, res| {
      let rt2 = rt2.clone();
      async move {
        let worker_tid = std::thread::current().id();
        let out = rt2
          .spawn(async move {
            assert_ne!(std::thread::current().id(), worker_tid);
            req.body_bytes().await
          })
          .await
          .map_err(|e| ServerError::internal(e.to_string()))??;
        res.bytes(out);
        Ok(())
      }
    })
    .unwrap();

  let rt3 = off_rt.clone();
  server
    .on(&ctx, "POST", "/off-thread-drop", move |req, res| {
      let rt3 = rt3.clone();
      async move {
        let mut s = req.stream().await?;
        let first_len = rt3
          .spawn(async move {
            let first = s.next().await.transpose()?.map_or(0, |b| b.len());
            drop(s);
            Ok::<_, ServerError>(first)
          })
          .await
          .map_err(|e| ServerError::internal(e.to_string()))??;
        res.text(first_len.to_string());
        Ok(())
      }
    })
    .unwrap();

  let rt4 = off_rt.clone();
  server
    .on(&ctx, "POST", "/off-thread-drop-unpolled", move |req, res| {
      let rt4 = rt4.clone();
      async move {
        let worker_tid = std::thread::current().id();
        let s = req.stream().await?;
        rt4
          .spawn(async move {
            assert_ne!(std::thread::current().id(), worker_tid);
            drop(s);
          })
          .await
          .map_err(|e| ServerError::internal(e.to_string()))?;
        res.text("dropped");
        Ok(())
      }
    })
    .unwrap();

  let payload = make_pattern(256 * 1024, 42);
  let hdr_stream = format!("POST /off-thread-stream HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", payload.len());
  let (st, body) = send_raw_http(&addr, &[hdr_stream.as_bytes(), &payload].concat()).await;
  assert_eq!(st, 200);
  assert_eq!(body, payload);
  assert!(off_thread_polls.load(Ordering::Relaxed) >= 1);

  let (st, body) = send_raw_http(&addr, &build_chunked_request("/off-thread-stream", &payload, 16 * 1024)).await;
  assert_eq!(st, 200);
  assert_eq!(body, payload);

  let hdr_body = format!("POST /off-thread-body HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", payload.len());
  let (st, body) = send_raw_http(&addr, &[hdr_body.as_bytes(), &payload].concat()).await;
  assert_eq!(st, 200);
  assert_eq!(body, payload);

  // Off-thread early drop (after first chunk and unpolled) must not leak or hang.
  for _ in 0..8 {
    let hdr_drop = format!("POST /off-thread-drop HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", payload.len());
    let (st, body) = send_raw_http(&addr, &[hdr_drop.as_bytes(), &payload].concat()).await;
    assert_eq!(st, 200);
    let n: usize = std::str::from_utf8(&body).unwrap().parse().unwrap();
    assert!(n > 0);

    let hdr_unpolled = format!("POST /off-thread-drop-unpolled HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", payload.len());
    let (st, body) = send_raw_http(&addr, &[hdr_unpolled.as_bytes(), &payload].concat()).await;
    assert_eq!((st, body), (200, b"dropped".to_vec()));
  }

  dispose(&ctx).await;
}

async fn read_keep_alive_response(stream: &mut TcpStream) -> (u16, Vec<u8>) {
  let mut raw = Vec::new();
  let mut buf = [0u8; 1024];
  let hdr_end = loop {
    let n = stream.read(&mut buf).await.unwrap();
    assert!(n > 0, "unexpected EOF reading HTTP response headers");
    raw.extend_from_slice(&buf[..n]);
    if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
      break pos;
    }
  };
  let hdr_str = std::str::from_utf8(&raw[..hdr_end]).unwrap();
  let status = hdr_str.lines().next().unwrap().split_whitespace().nth(1).unwrap().parse::<u16>().unwrap();
  let cl = hdr_str.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case("content-length")).and_then(|(_, v)| v.trim().parse::<usize>().ok())).unwrap_or(0);
  while raw.len() < hdr_end + 4 + cl {
    let n = stream.read(&mut buf).await.unwrap();
    assert!(n > 0, "unexpected EOF reading HTTP response body");
    raw.extend_from_slice(&buf[..n]);
  }
  (status, raw[hdr_end + 4..hdr_end + 4 + cl].to_vec())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn payload_slab_survives_handler_return_for_deferred_and_off_thread_reads() {
  use tokio::sync::{Mutex, oneshot};

  let (ctx, server) = start_with(|c| {
    c.workers = Some(1);
    c.compression = CompressionConfig::disabled();
    c.body_limit = BodyLimit::Bytes(2 * 1024 * 1024);
  })
  .await;
  let addr = server.public_url().strip_prefix("http://").unwrap().to_owned();
  let off_rt = tokio::runtime::Handle::current();

  let (stream_ready_tx, stream_ready_rx) = oneshot::channel::<()>();
  let (stream_gate_tx, stream_gate_rx) = oneshot::channel::<()>();
  let (stream_res_tx, stream_res_rx) = oneshot::channel::<Result<Vec<u8>, ServerError>>();
  let stream_ready = Arc::new(Mutex::new(Some((stream_ready_tx, stream_ready_rx))));
  let stream_gate = Arc::new(Mutex::new(Some(stream_gate_rx)));
  let stream_res = Arc::new(Mutex::new(Some(stream_res_tx)));
  let rt_stream = off_rt.clone();
  server
    .on(&ctx, "POST", "/off-thread-stream-after-return", move |req, res| {
      let rt = rt_stream.clone();
      let ready = Arc::clone(&stream_ready);
      let gate = Arc::clone(&stream_gate);
      let result = Arc::clone(&stream_res);
      async move {
        let worker_tid = std::thread::current().id();
        let (ready_tx, ready_rx) = ready.lock().await.take().expect("stream ready pair");
        let gate_rx = gate.lock().await.take().expect("stream gate rx");
        let res_tx = result.lock().await.take().expect("stream result tx");
        rt.spawn(async move {
          assert_ne!(std::thread::current().id(), worker_tid, "expected off-thread tokio worker");
          let read = async {
            let mut s = req.stream().await?;
            let _ = ready_tx.send(());
            let _ = gate_rx.await;
            let mut out = Vec::new();
            while let Some(chunk) = s.next().await {
              out.extend_from_slice(&chunk?);
            }
            Ok::<_, ServerError>(out)
          }
          .await;
          let _ = res_tx.send(read);
        });
        let _ = ready_rx.await;
        res.text("accepted");
        Ok(())
      }
    })
    .unwrap();

  let (body_gate_tx, body_gate_rx) = oneshot::channel::<()>();
  let (body_res_tx, body_res_rx) = oneshot::channel::<Result<Vec<u8>, ServerError>>();
  let body_gate = Arc::new(Mutex::new(Some(body_gate_rx)));
  let body_res = Arc::new(Mutex::new(Some(body_res_tx)));
  let rt_body = off_rt.clone();
  server
    .on(&ctx, "POST", "/off-thread-body-after-return", move |req, res| {
      let rt = rt_body.clone();
      let gate = Arc::clone(&body_gate);
      let result = Arc::clone(&body_res);
      async move {
        let worker_tid = std::thread::current().id();
        let gate_rx = gate.lock().await.take().expect("body gate rx");
        let res_tx = result.lock().await.take().expect("body result tx");
        rt.spawn(async move {
          assert_ne!(std::thread::current().id(), worker_tid, "expected off-thread tokio worker");
          let _ = gate_rx.await;
          let _ = res_tx.send(req.body_bytes().await.map(|b| b.to_vec()));
        });
        res.text("accepted");
        Ok(())
      }
    })
    .unwrap();

  server
    .on(&ctx, "POST", "/unpolled-read-all-after-return", |req, res| async move {
      // `SlabReadAll` is created and polled only when ntex streams the response after handler return.
      res.stream(Box::pin(futures_util::stream::once(async move { req.body_bytes().await })));
      Ok(())
    })
    .unwrap();

  // 1. Off-thread req.stream() where handler returns before reading finishes.
  let payload_stream = make_pattern(256 * 1024, 51);
  let mut conn = TcpStream::connect(&addr).await.unwrap();
  conn.set_nodelay(true).unwrap();
  let hdr = format!("POST /off-thread-stream-after-return HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n", payload_stream.len());
  conn.write_all(hdr.as_bytes()).await.unwrap();
  conn.write_all(&payload_stream[..32 * 1024]).await.unwrap();
  let (st, resp_body) = read_keep_alive_response(&mut conn).await;
  assert_eq!((st, resp_body), (200, b"accepted".to_vec()));
  let _ = stream_gate_tx.send(());
  conn.write_all(&payload_stream[32 * 1024..]).await.unwrap();
  let read_stream = stream_res_rx.await.unwrap().unwrap();
  assert_eq!(read_stream, payload_stream);
  drop(conn);

  // 2. Off-thread req.body_bytes() where handler returns before reading finishes.
  let payload_body = make_pattern(256 * 1024, 63);
  let mut conn = TcpStream::connect(&addr).await.unwrap();
  conn.set_nodelay(true).unwrap();
  let hdr = format!("POST /off-thread-body-after-return HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n", payload_body.len());
  conn.write_all(hdr.as_bytes()).await.unwrap();
  conn.write_all(&payload_body[..32 * 1024]).await.unwrap();
  let (st, resp_body) = read_keep_alive_response(&mut conn).await;
  assert_eq!((st, resp_body), (200, b"accepted".to_vec()));
  let _ = body_gate_tx.send(());
  conn.write_all(&payload_body[32 * 1024..]).await.unwrap();
  let read_body = body_res_rx.await.unwrap().unwrap();
  assert_eq!(read_body, payload_body);
  drop(conn);

  // 3. Unpolled SlabReadAll future polled only after handler return.
  let payload_deferred = make_pattern(256 * 1024, 89);
  let (st, body) = send_raw_http(&addr, &build_chunked_request("/unpolled-read-all-after-return", &payload_deferred, 16 * 1024)).await;
  assert_eq!(st, 200);
  assert_eq!(body, payload_deferred);

  dispose(&ctx).await;
}

#[cfg(feature = "compression")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn payload_slab_large_request_decompression() {
  use cordis_server::{CompressionEncoding, RequestDecompressionConfig, ServerConfig};

  let (ctx, server) = start_with(|c: &mut ServerConfig| {
    c.workers = Some(1);
    c.compression = CompressionConfig::disabled();
    c.body_limit = BodyLimit::Bytes(2 * 1024 * 1024);
    c.request_decompression = RequestDecompressionConfig { enabled: true, max_decompression_ratio: 0, ..RequestDecompressionConfig::default() };
  })
  .await;
  let addr = server.public_url().strip_prefix("http://").unwrap().to_owned();

  server
    .on(&ctx, "POST", "/decomp-stream", |req, res| async move {
      let mut s = req.stream().await?;
      let mut out = Vec::new();
      while let Some(c) = s.next().await {
        out.extend_from_slice(&c?);
      }
      res.bytes(out);
      Ok(())
    })
    .unwrap();

  let raw = make_pattern(256 * 1024, 77);
  let compressed = cordis_http::codec::compress_bytes(CompressionEncoding::Gzip, &raw).unwrap();
  let hdr = format!("POST /decomp-stream HTTP/1.1\r\nHost: localhost\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", compressed.len());
  let (st, body) = send_raw_http(&addr, &[hdr.as_bytes(), &compressed].concat()).await;
  assert_eq!(st, 200);
  assert_eq!(body, raw);

  dispose(&ctx).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn payload_slab_post_shutdown_promotion_fails_with_worker_unavailable() {
  use tokio::sync::{Mutex, oneshot};

  let (ctx, server) = start_with(|c| {
    c.workers = Some(1);
    c.compression = CompressionConfig::disabled();
    c.body_limit = BodyLimit::Bytes(2 * 1024 * 1024);
  })
  .await;
  let addr = server.public_url().strip_prefix("http://").unwrap().to_owned();
  let off_rt = tokio::runtime::Handle::current();

  let (body_gate_tx, body_gate_rx) = oneshot::channel::<()>();
  let (body_res_tx, body_res_rx) = oneshot::channel::<Result<Vec<u8>, ServerError>>();
  let body_gate = Arc::new(Mutex::new(Some(body_gate_rx)));
  let body_res = Arc::new(Mutex::new(Some(body_res_tx)));
  let rt_body = off_rt.clone();
  server
    .on(&ctx, "POST", "/post-shutdown-body", move |req, res| {
      let rt = rt_body.clone();
      let gate = Arc::clone(&body_gate);
      let result = Arc::clone(&body_res);
      async move {
        let worker_tid = std::thread::current().id();
        let gate_rx = gate.lock().await.take().expect("body gate rx");
        let res_tx = result.lock().await.take().expect("body res tx");
        rt.spawn(async move {
          assert_ne!(std::thread::current().id(), worker_tid);
          let _ = gate_rx.await;
          let _ = res_tx.send(req.body_bytes().await.map(|b| b.to_vec()));
        });
        res.text("accepted");
        Ok(())
      }
    })
    .unwrap();

  let (stream_gate_tx, stream_gate_rx) = oneshot::channel::<()>();
  let (stream_res_tx, stream_res_rx) = oneshot::channel::<Result<Vec<u8>, ServerError>>();
  let stream_gate = Arc::new(Mutex::new(Some(stream_gate_rx)));
  let stream_res = Arc::new(Mutex::new(Some(stream_res_tx)));
  let rt_stream = off_rt.clone();
  server
    .on(&ctx, "POST", "/post-shutdown-stream", move |req, res| {
      let rt = rt_stream.clone();
      let gate = Arc::clone(&stream_gate);
      let result = Arc::clone(&stream_res);
      async move {
        let worker_tid = std::thread::current().id();
        let gate_rx = gate.lock().await.take().expect("stream gate rx");
        let res_tx = result.lock().await.take().expect("stream res tx");
        rt.spawn(async move {
          assert_ne!(std::thread::current().id(), worker_tid);
          let _ = gate_rx.await;
          let out = async {
            let mut s = req.stream().await?;
            let mut buf = Vec::new();
            while let Some(c) = s.next().await {
              buf.extend_from_slice(&c?);
            }
            Ok::<_, ServerError>(buf)
          }
          .await;
          let _ = res_tx.send(out);
        });
        res.text("accepted");
        Ok(())
      }
    })
    .unwrap();

  let partial = make_pattern(32 * 1024, 13);
  let total_len = 256 * 1024;
  let mut conns = Vec::new();
  for path in ["/post-shutdown-body", "/post-shutdown-stream"] {
    let mut conn = TcpStream::connect(&addr).await.unwrap();
    conn.set_nodelay(true).unwrap();
    let hdr = format!("POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {total_len}\r\nConnection: keep-alive\r\n\r\n");
    conn.write_all(hdr.as_bytes()).await.unwrap();
    conn.write_all(&partial).await.unwrap();
    let (st, resp_body) = read_keep_alive_response(&mut conn).await;
    assert_eq!((st, resp_body), (200, b"accepted".to_vec()));
    conns.push(conn);
  }

  drop(conns);
  dispose(&ctx).await;
  let _ = body_gate_tx.send(());
  let _ = stream_gate_tx.send(());

  let body_err = body_res_rx.await.unwrap().expect_err("expected post-shutdown body_bytes error");
  assert!(matches!(body_err, ServerError::Internal(ref m) if m.contains("payload worker unavailable")), "unexpected body_bytes err: {body_err:?}");

  let stream_err = stream_res_rx.await.unwrap().expect_err("expected post-shutdown stream error");
  assert!(matches!(stream_err, ServerError::Internal(ref m) if m.contains("payload worker unavailable")), "unexpected stream err: {stream_err:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn payload_slab_off_thread_body_limits_reject_413_and_preserve_health() {
  let (ctx, server) = start_with(|c| {
    c.workers = Some(1);
    c.compression = CompressionConfig::disabled();
    c.body_limit = BodyLimit::Bytes(96 * 1024);
  })
  .await;
  let addr = server.public_url().strip_prefix("http://").unwrap().to_owned();
  let off_rt = tokio::runtime::Handle::current();

  let rt1 = off_rt.clone();
  server
    .on(&ctx, "POST", "/off-thread-stream-limit", move |req, res| {
      let rt = rt1.clone();
      async move {
        let worker_tid = std::thread::current().id();
        let total = rt
          .spawn(async move {
            assert_ne!(std::thread::current().id(), worker_tid);
            let mut s = req.stream().await?;
            let mut n = 0usize;
            while let Some(c) = s.next().await {
              n += c?.len();
            }
            Ok::<_, ServerError>(n)
          })
          .await
          .map_err(|e| ServerError::internal(e.to_string()))??;
        res.text(total.to_string());
        Ok(())
      }
    })
    .unwrap();

  let rt2 = off_rt.clone();
  server
    .on(&ctx, "POST", "/off-thread-body-limit", move |req, res| {
      let rt = rt2.clone();
      async move {
        let worker_tid = std::thread::current().id();
        let b = rt
          .spawn(async move {
            assert_ne!(std::thread::current().id(), worker_tid);
            req.body_bytes().await
          })
          .await
          .map_err(|e| ServerError::internal(e.to_string()))??;
        res.text(b.len().to_string());
        Ok(())
      }
    })
    .unwrap();

  let over = make_pattern(128 * 1024, 29);
  for path in ["/off-thread-stream-limit", "/off-thread-body-limit"] {
    let hdr = format!("POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", over.len());
    let (st, _) = send_raw_http(&addr, &[hdr.as_bytes(), &over].concat()).await;
    assert_eq!(st, 413, "expected 413 for {path} Content-Length");

    let (st, _) = send_raw_http(&addr, &build_chunked_request(path, &over, 16 * 1024)).await;
    assert_eq!(st, 413, "expected 413 for {path} chunked");
  }

  let ok_payload = make_pattern(80 * 1024, 31);
  let hdr = format!("POST /off-thread-body-limit HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", ok_payload.len());
  let (st, body) = send_raw_http(&addr, &[hdr.as_bytes(), &ok_payload].concat()).await;
  assert_eq!((st, body), (200, ok_payload.len().to_string().into_bytes()));

  dispose(&ctx).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn payload_slab_mid_body_tcp_disconnect_surfaces_payload_read_error_and_recovers() {
  use tokio::sync::{Mutex, oneshot};

  let (ctx, server) = start_with(|c| {
    c.workers = Some(1);
    c.compression = CompressionConfig::disabled();
    c.body_limit = BodyLimit::Bytes(2 * 1024 * 1024);
  })
  .await;
  let addr = server.public_url().strip_prefix("http://").unwrap().to_owned();
  let off_rt = tokio::runtime::Handle::current();

  let (local_started_tx, local_started_rx) = oneshot::channel::<()>();
  let (local_res_tx, local_res_rx) = oneshot::channel::<Result<Vec<u8>, ServerError>>();
  let local_started = Arc::new(Mutex::new(Some(local_started_tx)));
  let local_res = Arc::new(Mutex::new(Some(local_res_tx)));
  server
    .on(&ctx, "POST", "/disconnect-local-body", move |req, res| {
      let started = Arc::clone(&local_started);
      let result = Arc::clone(&local_res);
      async move {
        if let Some(tx) = started.lock().await.take() {
          let _ = tx.send(());
        }
        let r = req.body_bytes().await.map(|b| b.to_vec());
        if let Some(tx) = result.lock().await.take() {
          let _ = tx.send(r);
        }
        res.text("done");
        Ok(())
      }
    })
    .unwrap();

  let (pstream_started_tx, pstream_started_rx) = oneshot::channel::<()>();
  let (pstream_res_tx, pstream_res_rx) = oneshot::channel::<Result<Vec<u8>, ServerError>>();
  let pstream_started = Arc::new(Mutex::new(Some(pstream_started_tx)));
  let pstream_res = Arc::new(Mutex::new(Some(pstream_res_tx)));
  let rt_s = off_rt.clone();
  server
    .on(&ctx, "POST", "/disconnect-promoted-stream", move |req, res| {
      let rt = rt_s.clone();
      let started = Arc::clone(&pstream_started);
      let result = Arc::clone(&pstream_res);
      async move {
        let worker_tid = std::thread::current().id();
        let started_tx = started.lock().await.take().expect("pstream started tx");
        let res_tx = result.lock().await.take().expect("pstream res tx");
        let _ = rt
          .spawn(async move {
            assert_ne!(std::thread::current().id(), worker_tid);
            let out = async {
              let mut s = req.stream().await?;
              let first = s.next().await.transpose()?;
              let _ = started_tx.send(());
              let mut buf = first.map_or_else(Vec::new, |b| b.to_vec());
              while let Some(c) = s.next().await {
                buf.extend_from_slice(&c?);
              }
              Ok::<_, ServerError>(buf)
            }
            .await;
            let _ = res_tx.send(out);
          })
          .await;
        res.text("done");
        Ok(())
      }
    })
    .unwrap();

  let (pbody_started_tx, pbody_started_rx) = oneshot::channel::<()>();
  let (pbody_res_tx, pbody_res_rx) = oneshot::channel::<Result<Vec<u8>, ServerError>>();
  let pbody_started = Arc::new(Mutex::new(Some(pbody_started_tx)));
  let pbody_res = Arc::new(Mutex::new(Some(pbody_res_tx)));
  let rt_b = off_rt.clone();
  server
    .on(&ctx, "POST", "/disconnect-promoted-body", move |req, res| {
      let rt = rt_b.clone();
      let started = Arc::clone(&pbody_started);
      let result = Arc::clone(&pbody_res);
      async move {
        let worker_tid = std::thread::current().id();
        let started_tx = started.lock().await.take().expect("pbody started tx");
        let res_tx = result.lock().await.take().expect("pbody res tx");
        let _ = rt
          .spawn(async move {
            assert_ne!(std::thread::current().id(), worker_tid);
            let _ = started_tx.send(());
            let _ = res_tx.send(req.body_bytes().await.map(|b| b.to_vec()));
          })
          .await;
        res.text("done");
        Ok(())
      }
    })
    .unwrap();

  server
    .on(&ctx, "POST", "/health-echo", |req, res| async move {
      res.bytes(req.body_bytes().await?);
      Ok(())
    })
    .unwrap();

  let partial = make_pattern(32 * 1024, 55);
  let declared_len = 256 * 1024;
  for (path, started_rx, res_rx) in
    [("/disconnect-local-body", local_started_rx, local_res_rx), ("/disconnect-promoted-stream", pstream_started_rx, pstream_res_rx), ("/disconnect-promoted-body", pbody_started_rx, pbody_res_rx)]
  {
    let mut conn = TcpStream::connect(&addr).await.unwrap();
    conn.set_nodelay(true).unwrap();
    let hdr = format!("POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Length: {declared_len}\r\nConnection: close\r\n\r\n");
    conn.write_all(hdr.as_bytes()).await.unwrap();
    conn.write_all(&partial).await.unwrap();
    let _ = started_rx.await;
    drop(conn);
    let err = res_rx.await.unwrap().expect_err(&format!("expected disconnect error for {path}"));
    assert!(matches!(err, ServerError::Internal(ref m) if m.starts_with("payload read:")), "{path}: unexpected err: {err:?}");
  }

  let ok_payload = make_pattern(128 * 1024, 99);
  let hdr = format!("POST /health-echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", ok_payload.len());
  let (st, body) = send_raw_http(&addr, &[hdr.as_bytes(), &ok_payload].concat()).await;
  assert_eq!(st, 200);
  assert_eq!(body, ok_payload);

  dispose(&ctx).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn payload_slab_bounded_promote_backpressure_and_overflow_drop_reclaim() {
  use futures_util::Stream as _;
  use std::sync::Mutex as StdMutex;
  use tokio::sync::Notify;

  let (ctx, server) = start_with(|c| {
    c.workers = Some(1);
    c.max_connections = 512;
    c.compression = CompressionConfig::disabled();
    c.body_limit = BodyLimit::Bytes(2 * 1024 * 1024);
  })
  .await;
  let addr = server.public_url().strip_prefix("http://").unwrap().to_owned();

  let captured = Arc::new(StdMutex::new(Vec::<cordis_server::BoxByteStream>::new()));
  let captured_notify = Arc::new(Notify::new());
  let cap_ref = Arc::clone(&captured);
  let cap_ntf = Arc::clone(&captured_notify);
  server
    .on(&ctx, "POST", "/capture-stream", move |req, res| {
      let cap_ref = Arc::clone(&cap_ref);
      let cap_ntf = Arc::clone(&cap_ntf);
      async move {
        let s = req.raw_stream().await?;
        cap_ref.lock().unwrap().push(s);
        cap_ntf.notify_one();
        res.text("captured");
        Ok(())
      }
    })
    .unwrap();

  let worker_parked = Arc::new(Notify::new());
  let unpark_rx = Arc::new(StdMutex::new(None::<std::sync::mpsc::Receiver<()>>));
  let wp_ref = Arc::clone(&worker_parked);
  let rx_ref = Arc::clone(&unpark_rx);
  server
    .on(&ctx, "GET", "/park-worker", move |_req, res| {
      let wp = Arc::clone(&wp_ref);
      let rx_slot = Arc::clone(&rx_ref);
      async move {
        let rx = rx_slot.lock().unwrap().take().expect("unpark rx");
        wp.notify_one();
        let _ = rx.recv();
        res.text("resumed");
        Ok(())
      }
    })
    .unwrap();

  server
    .on(&ctx, "POST", "/health-echo", |req, res| async move {
      res.bytes(req.body_bytes().await?);
      Ok(())
    })
    .unwrap();

  async fn open_pending_streams(addr: &str, count: usize, captured: &Arc<StdMutex<Vec<cordis_server::BoxByteStream>>>, notify: &Arc<Notify>) -> Vec<TcpStream> {
    let partial_req = b"POST /capture-stream HTTP/1.1\r\nHost: localhost\r\nContent-Length: 262144\r\nConnection: close\r\n\r\nhello";
    let mut conns = Vec::with_capacity(count);
    for _ in 0..count {
      let mut s = TcpStream::connect(addr).await.unwrap();
      s.set_nodelay(true).unwrap();
      s.write_all(partial_req).await.unwrap();
      conns.push(s);
    }
    loop {
      let notified = notify.notified();
      if captured.lock().unwrap().len() >= count {
        break;
      }
      notified.await;
    }
    conns
  }

  // 1. Burst off-thread promotes (> 64 concurrent promotes while worker is stalled) must not emit spurious 503s.
  let conns_promote = open_pending_streams(&addr, 80, &captured, &captured_notify).await;
  let mut streams_promote: Vec<_> = captured.lock().unwrap().drain(..).collect();

  let (unpark_tx, rx) = std::sync::mpsc::channel::<()>();
  *unpark_rx.lock().unwrap() = Some(rx);
  let park_addr = addr.clone();
  let parked_fut = worker_parked.notified();
  let park_task = tokio::spawn(async move {
    let _ = send_raw_http(&park_addr, b"GET /park-worker HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await;
  });
  parked_fut.await;

  let mut backpressure_503 = 0usize;
  let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
  for s in &mut streams_promote {
    if let std::task::Poll::Ready(Some(Err(ServerError::Http(ref e)))) = std::pin::Pin::new(s).poll_next(&mut cx)
      && e.status == 503
    {
      backpressure_503 += 1;
    }
  }
  assert_eq!(backpressure_503, 0, "burst off-thread promotes must not emit spurious 503s, got {backpressure_503}");

  drop(streams_promote);
  let _ = unpark_tx.send(());
  park_task.await.unwrap();
  drop(conns_promote);

  // 2. Non-blocking overflow Drop reclamation (> 256 off-thread drops while worker is stalled)
  let conns_drop = open_pending_streams(&addr, 300, &captured, &captured_notify).await;
  let streams_drop: Vec<_> = captured.lock().unwrap().drain(..).collect();

  let (unpark_tx2, rx2) = std::sync::mpsc::channel::<()>();
  *unpark_rx.lock().unwrap() = Some(rx2);
  let park_addr2 = addr.clone();
  let parked_fut2 = worker_parked.notified();
  let park_task2 = tokio::spawn(async move {
    let _ = send_raw_http(&park_addr2, b"GET /park-worker HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n").await;
  });
  parked_fut2.await;

  // Dropping 300 off-thread handles overflows DROP_QUEUE_CAP (256) without blocking or panicking.
  drop(streams_drop);

  let _ = unpark_tx2.send(());
  park_task2.await.unwrap();
  drop(conns_drop);

  // Server remains healthy and reuses reclaimed slab slots cleanly.
  let ok_payload = make_pattern(128 * 1024, 77);
  let hdr = format!("POST /health-echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", ok_payload.len());
  let (st, body) = send_raw_http(&addr, &[hdr.as_bytes(), &ok_payload].concat()).await;
  assert_eq!(st, 200);
  assert_eq!(body, ok_payload);

  dispose(&ctx).await;
}
