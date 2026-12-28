use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use cordis_server::{BodyLimit, CompressionConfig, RequestDecompressionConfig, RouteOptions, ServerConfig, ServerError};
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

#[cfg(feature = "compression")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn payload_slab_large_request_decompression() {
  use cordis_server::CompressionEncoding;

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
