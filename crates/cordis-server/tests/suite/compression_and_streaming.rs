use std::sync::Arc;
#[cfg(feature = "tls")]
use std::sync::atomic::AtomicUsize;
#[cfg(any(feature = "compression", feature = "tls"))]
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
#[cfg(feature = "compression")]
use std::time::Instant;

use bytes::Bytes;
use cordis_core::Context;
#[cfg(feature = "tls")]
use cordis_http::HttpTlsConfig;
#[cfg(feature = "compression")]
use cordis_server::compression::BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD;
use cordis_server::http::{format_http_date, is_fresh};
#[cfg(feature = "tls")]
use cordis_server::sse::SSE_CONTENT_TYPE;
use cordis_server::sse::{SseEvent, SseKeepAlive};
use cordis_server::{BodyLimit, BoxNativeByteStream, CompressionConfig, ErrorFormat, FinalizedBody, Headers, NativeBytes, Request, Server, ServerConfig, ServerError};
#[cfg(feature = "compression")]
use cordis_server::{BoxByteStream, CompressionEncoding, HttpResponseData, RouteOptions};
#[cfg(feature = "tls")]
use cordis_server::{RouteOptions as TlsRouteOptions, ServerTlsConfig};
#[cfg(feature = "compression")]
use futures_util::Stream;
#[cfg(feature = "tls")]
use futures_util::future::join_all;
use futures_util::{StreamExt, stream};
#[cfg(feature = "tls")]
use ntex::client::Client;
#[cfg(feature = "tls")]
use ntex::http::{Method, Version};
#[cfg(feature = "tls")]
use rcgen::{CertifiedKey, generate_simple_self_signed};
#[cfg(feature = "tls")]
use tokio::sync::Barrier;
use tokio::sync::{Notify, mpsc};

#[cfg(all(feature = "compression", feature = "static-files"))]
use crate::common::StaticApp;
#[cfg(feature = "compression")]
use crate::common::decompress_all;
#[cfg(feature = "tls")]
use crate::common::run_tls_client;
use crate::common::{TestRequest, collect_stream, open_raw_get, send, start_server};

#[cfg(feature = "compression")]
fn make_repeated_chunks(count: usize, chunk_size: usize, line_fn: impl Fn(usize) -> String) -> (Vec<Bytes>, Vec<u8>) {
  let chunks: Vec<Bytes> = (0..count)
    .map(|i| {
      let line = line_fn(i);
      let mut buf = Vec::with_capacity(chunk_size);
      while buf.len() < chunk_size {
        buf.extend_from_slice(line.as_bytes());
      }
      buf.truncate(chunk_size);
      Bytes::from(buf)
    })
    .collect();
  let expected = chunks.iter().flat_map(|c| c.iter().copied()).collect();
  (chunks, expected)
}

#[cfg(feature = "compression")]
fn yielding_stream(chunks: Vec<Bytes>, capacity: usize) -> (BoxByteStream, tokio::task::JoinHandle<()>) {
  let (tx, mut rx) = mpsc::channel::<Result<Bytes, ServerError>>(capacity);
  let producer = tokio::spawn(async move {
    for c in chunks {
      if tx.send(Ok(c)).await.is_err() {
        break;
      }
      tokio::task::yield_now().await;
    }
  });
  (Box::pin(stream::poll_fn(move |cx| rx.poll_recv(cx))), producer)
}

#[cfg(feature = "compression")]
async fn inject_compressed_bytes(enc: CompressionEncoding, input: Bytes) -> Bytes {
  let ctx = Context::new();
  let srv = Server::new_in_memory(
    &ctx,
    ServerConfig { request_timeout_ms: 0, compression: CompressionConfig { enabled: true, threshold: 0, encodings: vec![enc], mime_types: None }, ..ServerConfig::default() },
  )
  .unwrap();
  srv
    .get_async(&ctx, "/b", move |_, res| {
      let data = input.clone();
      async move {
        res.set_header("content-type", "text/plain; charset=utf-8").bytes(data);
        Ok(())
      }
    })
    .unwrap();
  let mut headers = Headers::new();
  headers.set("accept-encoding", enc.as_str());
  match srv.inject(Request::new("GET", "/b", headers, None, BodyLimit::default())).await.body {
    FinalizedBody::Bytes(b) => b,
    _ => panic!("expected compressed FinalizedBody::Bytes"),
  }
}

#[cfg(feature = "compression")]
async fn inject_compressed_stream(enc: CompressionEncoding, input: BoxByteStream) -> BoxByteStream {
  let ctx = Context::new();
  let srv = Server::new_in_memory(
    &ctx,
    ServerConfig { request_timeout_ms: 0, compression: CompressionConfig { enabled: true, threshold: 0, encodings: vec![enc], mime_types: None }, ..ServerConfig::default() },
  )
  .unwrap();
  let slot = Arc::new(std::sync::Mutex::new(Some(input)));
  srv
    .get_async(&ctx, "/s", move |_, res| {
      let stream = slot.lock().unwrap().take().expect("stream used once");
      async move {
        res.set_header("content-type", "text/plain; charset=utf-8").stream(stream);
        Ok(())
      }
    })
    .unwrap();
  let mut headers = Headers::new();
  headers.set("accept-encoding", enc.as_str());
  match srv.inject(Request::new("GET", "/s", headers, None, BodyLimit::default())).await.body {
    FinalizedBody::Stream { stream, .. } => stream.into_inner().unwrap(),
    _ => panic!("expected compressed FinalizedBody::Stream"),
  }
}

#[tokio::test]
async fn compression_sse_etag_security_headers_and_error_formats() {
  let ctx = Context::new();
  let cfg = ServerConfig { error_format: ErrorFormat::ProblemDetails, compression: CompressionConfig { enabled: true, threshold: 32, ..CompressionConfig::default() }, ..ServerConfig::default() };
  let server = start_server(&ctx, cfg).await;

  server
    .get_async(&ctx, "/compress", |_, res| async move {
      res.set_header("etag", "\"abc\"").text("compressible-payload-".repeat(20));
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/events", |_, res| async move {
      let ev1 = SseEvent::new().event("ping")?.id("1")?.data("line1\nline2");
      res.sse(stream::iter(vec![Ok::<_, ServerError>(ev1)]));
      Ok(())
    })
    .unwrap();
  server.get_async(&ctx, "/panic", |_, _| async move { panic!("boom") }).unwrap();

  // Dynamic gzip compression + ETag weakening + Vary + security headers + request id
  let gz = send(&server, TestRequest::get("/compress").header("accept-encoding", "gzip")).await;
  assert_eq!(gz.status, 200);
  #[cfg(feature = "compression")]
  {
    assert_eq!(gz.header("content-encoding").as_deref(), Some("gzip"));
    assert_eq!(gz.header("etag").as_deref(), Some("W/\"abc\""));
    assert!(gz.header("vary").unwrap_or_default().contains("Accept-Encoding"));
  }
  assert_eq!(gz.header("x-content-type-options").as_deref(), Some("nosniff"));
  assert!(gz.headers().has("x-request-id"));

  // SSE stream (must not be compressed)
  let sse = send(&server, TestRequest::get("/events").header("accept-encoding", "gzip")).await;
  assert_eq!(sse.status, 200);
  assert!(sse.header("content-encoding").is_none());
  assert_eq!(sse.text(), "event: ping\nid: 1\ndata: line1\ndata: line2\n\n");
  assert!(SseEvent::new().event("bad\nname").is_err());

  // Panic isolation + RFC 9457 ProblemDetails (must not leak raw panic payload)
  let pan = send(&server, TestRequest::get("/panic")).await;
  assert_eq!(pan.status, 500);
  assert_eq!(pan.header("content-type").as_deref(), Some("application/problem+json"));
  let pan_body = pan.text();
  assert!(pan_body.contains("Internal Server Error") && pan_body.contains("INTERNAL_ERROR"), "unexpected 500 body: {pan_body}");
  assert!(!pan_body.contains("boom"), "raw panic payload leaked into 500 response: {pan_body}");

  // Conditional freshness helper
  let mut hdrs = Headers::new();
  hdrs.set("if-none-match", "W/\"abc\"");
  assert!(is_fresh(&hdrs, Some("\"abc\""), None));
  assert_eq!(format_http_date(0).as_deref(), Some("Thu, 01 Jan 1970 00:00:00 GMT"));

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn sse_retry_comment_and_keepalive_heartbeats() {
  let frame = SseEvent::new().comment("welcome").unwrap().retry(Duration::from_millis(2500)).event("update").unwrap().id("7").unwrap().data("hello").into_bytes();
  assert_eq!(&frame[..], b":welcome\nretry: 2500\nevent: update\nid: 7\ndata: hello\n\n");
  for bad in ["bad\ncomment", "bad\rcomment"] {
    assert!(SseEvent::new().comment(bad).is_err() && SseKeepAlive::new().text(bad).is_err());
  }

  let ctx = Context::new();
  let server = Server::start(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await.unwrap();
  server
    .get_async(&ctx, "/sse-basic", |_, res| async move {
      let ev = SseEvent::new().comment("ignored-comment")?.retry(Duration::from_millis(3000)).event("tick")?.id("1")?.data("payload");
      res.sse(stream::iter([Ok::<_, ServerError>(ev)]));
      Ok(())
    })
    .unwrap();

  let (send_second, next_reset_ev) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
  let (send_second_h, next_reset_ev_h) = (Arc::clone(&send_second), Arc::clone(&next_reset_ev));
  server
    .get_async(&ctx, "/sse-ka", move |_, res| {
      let gate = Arc::clone(&send_second_h);
      async move {
        let (tx, mut rx) = mpsc::channel::<Result<SseEvent, ServerError>>(4);
        tokio::spawn(async move {
          let _ = tx.send(Ok(SseEvent::new().data("first"))).await;
          gate.notified().await;
          let _ = tx.send(Ok(SseEvent::new().data("second"))).await;
        });
        res.sse_with_keepalive(stream::poll_fn(move |cx| rx.poll_recv(cx)), SseKeepAlive::new().interval(Duration::from_millis(25)).text("hb")?);
        Ok(())
      }
    })
    .unwrap();
  server
    .get_async(&ctx, "/sse-reset", move |_, res| {
      let gate = Arc::clone(&next_reset_ev_h);
      async move {
        let (tx, mut rx) = mpsc::channel::<Result<SseEvent, ServerError>>(4);
        tokio::spawn(async move {
          for i in 0..3 {
            gate.notified().await;
            let _ = tx.send(Ok(SseEvent::new().data(format!("e{i}")))).await;
          }
        });
        res.sse_with_keepalive(stream::poll_fn(move |cx| rx.poll_recv(cx)), SseKeepAlive::new().interval(Duration::from_secs(2)).text("should-not-fire")?);
        Ok(())
      }
    })
    .unwrap();
  server
    .get_async(&ctx, "/sse-zero", |_, res| async move {
      res.sse_with_keepalive(stream::iter([Ok::<_, ServerError>(SseEvent::new().data("zero-ok"))]), SseKeepAlive::new().interval(Duration::ZERO).event(SseEvent::new().data("unused")));
      Ok(())
    })
    .unwrap();

  let http = cordis_http::Http::register(&ctx, Default::default()).unwrap();
  let basic = http.get(format!("{}/sse-basic", server.public_url())).send().await.unwrap();
  assert_eq!((basic.status, basic.headers.get("content-type"), basic.headers.get("cache-control")), (200, Some("text/event-stream"), Some("no-cache")));
  assert_eq!(basic.text().await.unwrap(), ":ignored-comment\nretry: 3000\nevent: tick\nid: 1\ndata: payload\n\n");

  async fn read_sse_paced(server: &Server, path: &str, mut on_chunk: impl FnMut(&str)) -> String {
    let mut stream = open_raw_get(server, path).await;
    let (mut raw, mut buf) = (Vec::new(), [0u8; 1024]);
    tokio::time::timeout(Duration::from_secs(5), async {
      while let Ok(n) = tokio::io::AsyncReadExt::read(&mut stream, &mut buf).await {
        if n == 0 {
          break;
        }
        raw.extend_from_slice(&buf[..n]);
        on_chunk(&String::from_utf8_lossy(&raw));
      }
    })
    .await
    .expect("SSE stream timed out");
    String::from_utf8_lossy(&raw).into_owned()
  }

  let mut released = false;
  let ka_text = read_sse_paced(&server, "/sse-ka", |s| {
    if !released && s.contains("data: first\n\n") && s.contains(":hb\n\n") {
      released = true;
      send_second.notify_one();
    }
  })
  .await;
  assert!(ka_text.contains("HTTP/1.1 200") && ka_text.contains("data: first\n\n") && ka_text.contains(":hb\n\n") && ka_text.contains("data: second\n\n"));

  let mut sent_idx = 0usize;
  next_reset_ev.notify_one();
  let reset_text = read_sse_paced(&server, "/sse-reset", |s| {
    while sent_idx < 2 && s.contains(&format!("data: e{sent_idx}\n\n")) {
      sent_idx += 1;
      next_reset_ev.notify_one();
    }
  })
  .await;
  assert!(
    reset_text.contains("HTTP/1.1 200")
      && reset_text.contains("data: e0\n\n")
      && reset_text.contains("data: e1\n\n")
      && reset_text.contains("data: e2\n\n")
      && !reset_text.contains(":should-not-fire")
  );

  let zero_resp = send(&server, TestRequest::get("/sse-zero")).await;
  assert_eq!((zero_resp.status, zero_resp.text()), (200, "data: zero-ok\n\n".to_owned()));
  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn sse_data_splits_all_line_endings_and_blocks_cr_injection() {
  for (input, expected) in [
    ("", b"data: \n\n".as_slice()),
    ("a\rb", b"data: a\ndata: b\n\n".as_slice()),
    ("a\r\rb", b"data: a\ndata: \ndata: b\n\n".as_slice()),
    ("a\r\nb\rc\nd", b"data: a\ndata: b\ndata: c\ndata: d\n\n".as_slice()),
    ("hello\r", b"data: hello\ndata: \n\n".as_slice()),
    ("hello\r\n", b"data: hello\ndata: \n\n".as_slice()),
    ("hello\n", b"data: hello\ndata: \n\n".as_slice()),
    ("\n\r", b"data: \ndata: \ndata: \n\n".as_slice()),
  ] {
    let frame = SseEvent::new().data(input).into_bytes();
    assert!(!frame.contains(&b'\r'), "raw CR leaked for input {input:?}: {frame:?}");
    assert_eq!(&frame[..], expected, "unexpected frame for input {input:?}");
  }

  for bad in ["bad\rval", "bad\nval", "bad\r\nval"] {
    assert!(SseEvent::new().event(bad).is_err());
    assert!(SseEvent::new().id(bad).is_err());
    assert!(SseEvent::new().comment(bad).is_err());
    assert!(SseKeepAlive::new().text(bad).is_err());
  }
  assert!(SseEvent::new().id("bad\0id").is_err());

  let untrusted = "hello\r\revent: injected\rid: spoofed\rretry: 100\rdata: marker";
  assert!(!SseEvent::new().event("message").unwrap().id("1").unwrap().data(untrusted).into_bytes().contains(&b'\r'));

  let ctx = Context::new();
  let server = Server::start(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await.unwrap();
  server
    .get_async(&ctx, "/sse-cr", move |_, res| async move {
      res.sse(stream::iter([Ok::<_, ServerError>(SseEvent::new().event("message")?.id("1")?.data(untrusted))]));
      Ok(())
    })
    .unwrap();

  let http = cordis_http::Http::register(&ctx, Default::default()).unwrap();
  let resp = http.get(format!("{}/sse-cr", server.public_url())).send().await.unwrap();
  assert_eq!(resp.status, 200);
  let events: Vec<_> = resp.sse().collect::<Vec<_>>().await.into_iter().map(Result::unwrap).collect();
  assert_eq!(events.len(), 1, "bare CR must not split into synthetic SSE events: {events:?}");
  assert_eq!((events[0].event.as_str(), events[0].id.as_deref(), events[0].retry), ("message", Some("1"), None));
  assert_eq!(events[0].data, "hello\n\nevent: injected\nid: spoofed\nretry: 100\ndata: marker");

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "compression")]
#[tokio::test]
async fn buffered_compression_large_and_small_headers_and_roundtrip() {
  assert_eq!(BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD, 16 * 1024);

  let ctx = Context::new();
  let server = Server::start(&ctx, ServerConfig { port: 0, workers: Some(1), compression: CompressionConfig::default(), ..ServerConfig::default() }).await.unwrap();

  let small_payload = "cordis-small-inline-compression-payload\n".repeat(64);
  assert!(small_payload.len() >= 1024 && small_payload.len() < BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD);
  let large_payload = format!("{{\"items\":[{}]}}", (0..1024).map(|i| format!("{{\"id\":{i},\"name\":\"cordis-item-{i:04}\"}}")).collect::<Vec<_>>().join(","));
  assert!(large_payload.len() >= BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD);

  for (path, body, ct, etag) in
    [("/small", Bytes::from(small_payload.clone()), "text/plain; charset=utf-8", "\"small-v1\""), ("/large", Bytes::from(large_payload.clone()), "application/json", "\"large-v1\"")]
  {
    server
      .get_async(&ctx, path, move |_, res| {
        let body = body.clone();
        async move {
          res.set_header("content-type", ct).set_header("etag", etag).bytes(body);
          Ok(())
        }
      })
      .unwrap();
  }

  for (path, expected, expected_etag) in [("/small", small_payload.as_bytes(), "W/\"small-v1\""), ("/large", large_payload.as_bytes(), "W/\"large-v1\"")] {
    for enc in [CompressionEncoding::Br, CompressionEncoding::Gzip, CompressionEncoding::Deflate] {
      let resp = send(&server, TestRequest::get(path).header("Accept-Encoding", enc.as_str())).await;
      assert_eq!(resp.status, 200, "{path} {enc:?}");
      assert_eq!(resp.header("content-encoding").as_deref(), Some(enc.as_str()), "{path} {enc:?}");
      assert!(resp.header("vary").is_some_and(|v| v.to_ascii_lowercase().contains("accept-encoding")), "{path} {enc:?} missing Vary: Accept-Encoding");
      assert_eq!(resp.header("etag").as_deref(), Some(expected_etag), "{path} {enc:?} weak ETag");
      let cl: usize = resp.header("content-length").expect("wire response should carry Content-Length").parse().unwrap();
      assert_eq!(cl, resp.body.len(), "{path} {enc:?} Content-Length mismatch");
      assert!(resp.body.len() < expected.len(), "{path} {enc:?} should shrink compressible payload");
      assert_eq!(decompress_all(enc, &resp.body), expected);
    }
  }

  // HEAD responses must remain uncompressed with original Content-Length
  let head = send(&server, TestRequest::head("/large").header("Accept-Encoding", "br")).await;
  assert_eq!(head.status, 200);
  assert!(!head.headers().has("content-encoding"));
  assert_eq!(head.header("content-length").as_deref(), Some(large_payload.len().to_string().as_str()));
  assert!(head.body.is_empty());

  // Calling buffered compression outside a Tokio runtime falls back cleanly to inline compression
  let fallback_input = Bytes::from(large_payload.clone());
  let fallback_out = std::thread::spawn(move || {
    let mut fut = std::pin::pin!(inject_compressed_bytes(CompressionEncoding::Gzip, fallback_input));
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    match std::future::Future::poll(fut.as_mut(), &mut cx) {
      std::task::Poll::Ready(res) => res,
      std::task::Poll::Pending => panic!("inline fallback should resolve immediately"),
    }
  })
  .join()
  .unwrap();
  assert_eq!(decompress_all(CompressionEncoding::Gzip, &fallback_out), large_payload.as_bytes());

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "compression")]
#[tokio::test]
async fn single_worker_ping_responsive_during_concurrent_large_buffered_compression() {
  let ctx = Context::new();
  let server = Server::start(&ctx, ServerConfig { port: 0, workers: Some(1), compression: CompressionConfig::default(), ..ServerConfig::default() }).await.unwrap();

  server
    .get_async(&ctx, "/ping", |_, res| async move {
      res.text("pong");
      Ok(())
    })
    .unwrap();

  let large_json = format!("{{\"records\":[{}]}}", (0..4096).map(|i| format!("{{\"index\":{i},\"label\":\"cordis-buffered-compression-record-{i:05}\"}}")).collect::<Vec<_>>().join(","));
  assert!(large_json.len() >= 256 * 1024);
  let large_bytes = Bytes::from(large_json.clone());
  server
    .get_async(&ctx, "/large-json", move |_, res| {
      let body = large_bytes.clone();
      async move {
        res.set_header("content-type", "application/json").bytes(body);
        Ok(())
      }
    })
    .unwrap();

  let large_tasks: Vec<_> = (0..6)
    .map(|i| {
      let enc = if i % 2 == 0 { CompressionEncoding::Br } else { CompressionEncoding::Gzip };
      let (expected, srv) = (large_json.clone(), server.clone());
      tokio::spawn(async move {
        let resp = send(&srv, TestRequest::get("/large-json").header("Accept-Encoding", enc.as_str())).await;
        assert_eq!((resp.status, resp.header("content-encoding").as_deref()), (200, Some(enc.as_str())));
        assert_eq!(decompress_all(enc, &resp.body), expected.as_bytes());
      })
    })
    .collect();

  let srv_ping = server.clone();
  let ping_task = tokio::spawn(async move {
    let mut max_ping = Duration::ZERO;
    for _ in 0..8 {
      let t0 = Instant::now();
      let resp = send(&srv_ping, TestRequest::get("/ping")).await;
      max_ping = max_ping.max(t0.elapsed());
      assert_eq!((resp.status, resp.body.as_slice()), (200, b"pong".as_slice()));
    }
    max_ping
  });

  let max_ping = ping_task.await.unwrap();
  for task in large_tasks {
    task.await.unwrap();
  }
  assert!(max_ping < Duration::from_secs(2), "single-worker /ping latency unexpectedly high: {max_ping:?}");

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "compression")]
#[tokio::test]
async fn streaming_compression_roundtrip_errors_drop_and_sync_fallback() {
  let small_chunks: Vec<Bytes> = (0..12).map(|i| Bytes::from(format!("chunk-{i:02}-{}", "a".repeat(4086)))).collect();
  let small_expected: Vec<u8> = small_chunks.iter().flat_map(|b| b.iter().copied()).collect();
  let large_chunks: Vec<Bytes> = (0..3).map(|i| Bytes::from(format!("large-{i:02}-{}", "b".repeat(20 * 1024)))).collect();
  let large_expected: Vec<u8> = large_chunks.iter().flat_map(|b| b.iter().copied()).collect();

  for enc in [CompressionEncoding::Br, CompressionEncoding::Gzip, CompressionEncoding::Deflate] {
    // Empty stream
    let empty_out = collect_stream(inject_compressed_stream(enc, Box::pin(stream::empty())).await).await;
    assert_eq!(decompress_all(enc, &empty_out), b"", "empty stream roundtrip failed for {enc:?}");

    // Immediately ready 4 KiB chunks (coalesced up to 16 KiB)
    let ready_out = collect_stream(inject_compressed_stream(enc, Box::pin(stream::iter(small_chunks.clone().into_iter().map(Ok)))).await).await;
    assert_eq!(decompress_all(enc, &ready_out), small_expected, "ready 4 KiB stream roundtrip failed for {enc:?}");

    // Paused 4 KiB chunks (yielded asynchronously across Pending boundaries)
    let (input, producer) = yielding_stream(small_chunks.clone(), 1);
    let delayed_out = collect_stream(inject_compressed_stream(enc, input).await).await;
    producer.await.unwrap();
    assert_eq!(decompress_all(enc, &delayed_out), small_expected, "delayed 4 KiB stream roundtrip failed for {enc:?}");

    // Large chunks (>= 16 KiB)
    let large_out = collect_stream(inject_compressed_stream(enc, Box::pin(stream::iter(large_chunks.clone().into_iter().map(Ok)))).await).await;
    assert_eq!(decompress_all(enc, &large_out), large_expected, "large chunk stream roundtrip failed for {enc:?}");
  }

  // Upstream error propagation (immediate and mid-stream)
  let mut immediate_err = inject_compressed_stream(CompressionEncoding::Br, Box::pin(stream::iter([Err::<Bytes, _>(ServerError::internal("boom-immediate"))]))).await;
  assert!(immediate_err.next().await.expect("expected error item").unwrap_err().to_string().contains("boom-immediate"));

  let mut mid_err = inject_compressed_stream(CompressionEncoding::Gzip, Box::pin(stream::iter([Ok(Bytes::from(vec![b'x'; 4096])), Err(ServerError::internal("boom-mid"))]))).await;
  assert!(mid_err.next().await.expect("expected mid-stream error").unwrap_err().to_string().contains("boom-mid"));

  // Mid-stream consumer drop completes cleanly without leaking tasks
  let (tx, mut rx) = mpsc::channel::<Result<Bytes, ServerError>>(2);
  let producer = tokio::spawn(async move {
    let mut state = 0x1234_5678_9abc_def0u64;
    let mut chunk = vec![0u8; 8192];
    for b in &mut chunk {
      state = state.wrapping_mul(6364136223846793005).wrapping_add(1);
      *b = (state >> 56) as u8;
    }
    let payload = Bytes::from(chunk);
    while tx.send(Ok(payload.clone())).await.is_ok() {}
  });
  let mut drop_stream = inject_compressed_stream(CompressionEncoding::Br, Box::pin(stream::poll_fn(move |cx| rx.poll_recv(cx)))).await;
  assert!(!drop_stream.next().await.expect("first chunk").unwrap().is_empty());
  drop(drop_stream);
  tokio::time::timeout(Duration::from_secs(2), producer).await.expect("producer did not observe drop").unwrap();

  // Synchronous fallback outside a Tokio runtime
  let expected_sync = small_expected.clone();
  let sync_chunks = small_chunks.clone();
  let sync_out = std::thread::spawn(move || {
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    let mut init_fut = std::pin::pin!(inject_compressed_stream(CompressionEncoding::Gzip, Box::pin(stream::iter(sync_chunks.into_iter().map(Ok)))));
    let mut s = match std::future::Future::poll(init_fut.as_mut(), &mut cx) {
      std::task::Poll::Ready(s) => s,
      std::task::Poll::Pending => panic!("sync stream setup outside Tokio must not return Pending"),
    };
    let mut out = Vec::new();
    loop {
      match std::pin::Pin::new(&mut s).poll_next(&mut cx) {
        std::task::Poll::Ready(Some(Ok(b))) => out.extend_from_slice(&b),
        std::task::Poll::Ready(Some(Err(e))) => panic!("unexpected sync fallback error: {e}"),
        std::task::Poll::Ready(None) => break,
        std::task::Poll::Pending => panic!("sync fallback outside Tokio must not return Pending"),
      }
    }
    out
  })
  .join()
  .unwrap();
  assert_eq!(decompress_all(CompressionEncoding::Gzip, &sync_out), expected_sync);
}

#[cfg(feature = "compression")]
#[test]
fn single_thread_runtime_timer_avoids_stalls_during_4kib_streaming_compression() {
  use std::pin::Pin;

  let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
  rt.block_on(async {
    let (chunk_data, expected) = make_repeated_chunks(64, 4096, |i| format!("{{\"seq\":{i},\"msg\":\"cordis-stream-offload-check\"}}\n"));

    let done = Arc::new(AtomicBool::new(false));
    let done_coop = Arc::clone(&done);
    let coop_task = tokio::spawn(async move {
      let mut ticks = 0usize;
      while !done_coop.load(Ordering::Relaxed) {
        ticks += 1;
        tokio::task::yield_now().await;
      }
      ticks
    });

    let stream_tasks: Vec<_> = [CompressionEncoding::Br, CompressionEncoding::Gzip, CompressionEncoding::Br, CompressionEncoding::Gzip]
      .into_iter()
      .map(|enc| {
        let (chunks, expected) = (chunk_data.clone(), expected.clone());
        tokio::spawn(async move {
          let mut s = inject_compressed_stream(enc, Box::pin(stream::iter(chunks.into_iter().map(Ok)))).await;
          let (mut out, mut pending_polls) = (Vec::new(), 0usize);
          while let Some(item) = futures_util::future::poll_fn(|cx| {
            let p = Pin::new(&mut s).poll_next(cx);
            if p.is_pending() {
              pending_polls += 1;
            }
            p
          })
          .await
          {
            out.extend_from_slice(&item.expect("stream compression failed"));
          }
          assert_eq!(decompress_all(enc, &out), expected, "roundtrip mismatch for {enc:?}");
          pending_polls
        })
      })
      .collect();

    let mut total_pending_polls = 0usize;
    for t in stream_tasks {
      total_pending_polls += t.await.unwrap();
    }
    done.store(true, Ordering::Relaxed);
    let ticks = coop_task.await.unwrap();

    assert!(total_pending_polls > 0, "streaming compression must offload via spawn_blocking and yield Poll::Pending");
    assert!(ticks >= 1, "cooperative task should have run concurrently with streaming compression");
  });
}

#[cfg(feature = "compression")]
#[test]
fn concurrent_compressed_streams_do_not_stall_small_blocking_pool() {
  let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).max_blocking_threads(2).enable_all().build().unwrap();

  rt.block_on(async {
    let encodings = [CompressionEncoding::Gzip, CompressionEncoding::Deflate, CompressionEncoding::Br, CompressionEncoding::Gzip, CompressionEncoding::Deflate, CompressionEncoding::Br];
    let (mut senders, mut tasks, mut ready_rxs) = (Vec::with_capacity(encodings.len()), Vec::with_capacity(encodings.len()), Vec::with_capacity(encodings.len()));

    for (idx, enc) in encodings.into_iter().enumerate() {
      let (tx, mut rx) = mpsc::channel::<Result<Bytes, ServerError>>(4);
      let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
      let mut ready_tx = Some(ready_tx);
      let compressed = inject_compressed_stream(
        enc,
        Box::pin(stream::poll_fn(move |cx| {
          let poll = rx.poll_recv(cx);
          if let Some(tx) = ready_tx.take() {
            let _ = tx.send(());
          }
          poll
        })),
      )
      .await;
      tasks.push(tokio::spawn(async move { (idx, enc, collect_stream(compressed).await) }));
      senders.push(tx);
      ready_rxs.push(ready_rx);
    }

    for ready_rx in ready_rxs {
      tokio::time::timeout(Duration::from_secs(2), ready_rx).await.expect("compressed stream did not start polling upstream").unwrap();
    }

    let blocking_check = tokio::time::timeout(Duration::from_secs(2), async {
      let handles: Vec<_> = (0..4usize).map(|i| tokio::task::spawn_blocking(move || i * 2 + 1)).collect();
      let mut sum = 0usize;
      for h in handles {
        sum += h.await.unwrap();
      }
      sum
    })
    .await
    .expect("spawn_blocking stalled while compressed streams were awaiting upstream");
    assert_eq!(blocking_check, 1 + 3 + 5 + 7);

    let small = Bytes::from("small-chunk-payload\n".repeat(16));
    let large = Bytes::from("large-chunk-payload-for-offload\n".repeat(1024));
    assert!(small.len() < BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD && large.len() >= BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD);
    let expected = [small.as_ref(), large.as_ref()].concat();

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

#[cfg(feature = "compression")]
#[tokio::test]
async fn streaming_compression_multichunk_roundtrip_and_cancellation() {
  let (chunks, expected) = make_repeated_chunks(32, 4096, |i| format!("batch-{i:02}: cordis streaming compression payload\n"));
  assert!(expected.len() > 64 * 1024);

  let ctx = Context::new();
  let server = start_server(
    &ctx,
    ServerConfig {
      compression: CompressionConfig { enabled: true, threshold: 64, encodings: vec![CompressionEncoding::Br, CompressionEncoding::Gzip, CompressionEncoding::Deflate], mime_types: None },
      ..ServerConfig::default()
    },
  )
  .await;

  let chunks_arc = Arc::new(chunks.clone());
  server
    .get_async(&ctx, "/stream-large", move |_, res| {
      let chunks = Arc::clone(&chunks_arc);
      async move {
        res.set_header("content-type", "text/plain; charset=utf-8").stream(Box::pin(stream::iter((*chunks).clone().into_iter().map(Ok))));
        Ok(())
      }
    })
    .unwrap();

  for enc in [CompressionEncoding::Gzip, CompressionEncoding::Deflate, CompressionEncoding::Br] {
    let compressed = collect_stream(inject_compressed_stream(enc, Box::pin(stream::iter(chunks.clone().into_iter().map(Ok)))).await).await;
    assert!(compressed.len() < expected.len(), "{enc:?} should compress repetitive payload");
    assert_eq!(decompress_all(enc, &compressed), expected);

    let resp = send(&server, TestRequest::get("/stream-large").header("accept-encoding", enc.as_str())).await;
    assert_eq!((resp.status, resp.header("content-encoding").as_deref()), (200, Some(enc.as_str())));
    assert_eq!(decompress_all(enc, resp.body()), expected);

    let small = Bytes::from_static(b"small inline streaming payload");
    let small_out = collect_stream(inject_compressed_stream(enc, Box::pin(stream::iter([Ok(small.clone())]))).await).await;
    assert_eq!(decompress_all(enc, &small_out), small.as_ref());
  }

  let err_chunks: Vec<Result<Bytes, ServerError>> = (0..12).map(|i| if i == 11 { Err(ServerError::internal("upstream stream failed")) } else { Ok(Bytes::from(vec![b'a'; 4096])) }).collect();
  let mut err_stream = inject_compressed_stream(CompressionEncoding::Gzip, Box::pin(stream::iter(err_chunks))).await;
  let mut saw_err = false;
  while let Some(item) = err_stream.next().await {
    if let Err(e) = item {
      assert!(e.to_string().contains("upstream stream failed"));
      saw_err = true;
      break;
    }
  }
  assert!(saw_err);

  let huge = stream::iter((0..1000).map(|_| Ok::<_, ServerError>(Bytes::from(vec![b'x'; 8192]))));
  let mut cancel_stream = inject_compressed_stream(CompressionEncoding::Gzip, Box::pin(huge)).await;
  assert!(matches!(cancel_stream.next().await, Some(Ok(_))));
  drop(cancel_stream);

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "compression")]
#[tokio::test]
async fn streaming_compression_inline_small_and_offload_large_parity_and_errors() {
  let small_chunks: Vec<Bytes> = (0..6).map(|i| Bytes::from(format!("small-{i:02}-{}", "s".repeat(503)))).collect();
  assert!(small_chunks.iter().all(|c| c.len() == 512 && c.len() < BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD));
  let small_expected: Vec<u8> = small_chunks.iter().flat_map(|c| c.iter().copied()).collect();

  let large_chunks = vec![Bytes::from(vec![b'a'; 24 * 1024]), Bytes::from(vec![b'b'; 96 * 1024]), Bytes::from_static(b"tail-after-shrink")];
  let large_expected: Vec<u8> = large_chunks.iter().flat_map(|c| c.iter().copied()).collect();

  for enc in [CompressionEncoding::Gzip, CompressionEncoding::Deflate, CompressionEncoding::Br] {
    // Small yielding async stream (inline path < 16 KiB) with empty chunk and empty final EOF trailer flush.
    let mut small_with_empty = small_chunks.clone();
    small_with_empty.insert(2, Bytes::new());
    let (input, producer) = yielding_stream(small_with_empty, 1);
    let out = collect_stream(inject_compressed_stream(enc, input).await).await;
    producer.await.unwrap();
    assert_eq!(decompress_all(enc, &out), small_expected, "inline yielding stream mismatch for {enc:?}");

    // Large chunks (> 16 KiB and > 64 KiB scratch shrink threshold) followed by a small tail chunk.
    let (input, producer) = yielding_stream(large_chunks.clone(), 1);
    let out = collect_stream(inject_compressed_stream(enc, input).await).await;
    producer.await.unwrap();
    assert_eq!(decompress_all(enc, &out), large_expected, "offloaded large stream mismatch for {enc:?}");

    // Error propagation on both inline (< 16 KiB) and offloaded (>= 16 KiB) paths terminates immediately.
    for (label, prefix_len) in [("inline-err", 512usize), ("offload-err", 24 * 1024)] {
      let (tx, mut rx) = mpsc::channel::<Result<Bytes, ServerError>>(1);
      let msg = format!("{label}-{enc:?}");
      let err_msg = msg.clone();
      let producer = tokio::spawn(async move {
        let _ = tx.send(Ok(Bytes::from(vec![b'z'; prefix_len]))).await;
        tokio::task::yield_now().await;
        let _ = tx.send(Err(ServerError::internal(err_msg))).await;
      });
      let mut s = inject_compressed_stream(enc, Box::pin(stream::poll_fn(move |cx| rx.poll_recv(cx)))).await;
      let mut saw_err = false;
      while let Some(item) = s.next().await {
        if let Err(e) = item {
          assert!(e.to_string().contains(&msg), "unexpected error: {e}");
          saw_err = true;
          break;
        }
      }
      assert!(saw_err, "expected {label} for {enc:?}");
      assert!(s.next().await.is_none(), "stream must terminate immediately after error for {label} ({enc:?})");
      producer.await.unwrap();
    }
  }
}

#[cfg(feature = "compression")]
#[test]
fn single_thread_reactor_offloads_async_4kib_batches_and_32kib_eof_flush() {
  use std::pin::Pin;
  use std::task::Poll;

  let rt = tokio::runtime::Builder::new_current_thread().max_blocking_threads(1).enable_all().build().unwrap();
  rt.block_on(async {
    // 1. Async 4 KiB chunks yielded across Poll::Pending boundaries must offload once cumulative input >= 16 KiB.
    let (small_chunks, small_expected) = make_repeated_chunks(64, 4096, |i| format!("{{\"seq\":{i},\"payload\":\"cumulative-4k-offload\"}}\n"));

    for enc in [CompressionEncoding::Br, CompressionEncoding::Gzip, CompressionEncoding::Deflate] {
      let (input, producer) = yielding_stream(small_chunks.clone(), 1);
      let out = collect_stream(inject_compressed_stream(enc, input).await).await;
      producer.await.unwrap();
      assert_eq!(decompress_all(enc, &out), small_expected, "async 4 KiB roundtrip mismatch for {enc:?}");
    }

    // 2. 32 KiB chunk followed by delayed EOF must offload Enc::finish() on EOF.
    let block_32k = make_repeated_chunks(1, 32 * 1024, |_| "brotli-eof-offload-verification-line-0123456789\n".to_owned()).0.pop().unwrap();
    for enc in [CompressionEncoding::Br, CompressionEncoding::Gzip, CompressionEncoding::Deflate] {
      let (tx, mut rx) = mpsc::channel::<Result<Bytes, ServerError>>(1);
      let (chunk_taken, waiting_for_eof) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
      let (chunk_taken_s, waiting_for_eof_s) = (Arc::clone(&chunk_taken), Arc::clone(&waiting_for_eof));
      let mut s = inject_compressed_stream(
        enc,
        Box::pin(stream::poll_fn(move |cx| match rx.poll_recv(cx) {
          Poll::Ready(Some(item)) => {
            chunk_taken_s.store(true, Ordering::Release);
            Poll::Ready(Some(item))
          }
          Poll::Ready(None) => Poll::Ready(None),
          Poll::Pending => {
            if chunk_taken_s.load(Ordering::Acquire) {
              waiting_for_eof_s.store(true, Ordering::Release);
            }
            Poll::Pending
          }
        })),
      )
      .await;

      tx.send(Ok(block_32k.clone())).await.unwrap();
      let mut out = Vec::new();
      while let Some(chunk) = futures_util::future::poll_fn(|cx| match Pin::new(&mut s).poll_next(cx) {
        Poll::Ready(Some(item)) => Poll::Ready(Some(item)),
        Poll::Ready(None) => panic!("stream ended unexpectedly before EOF for {enc:?}"),
        Poll::Pending if waiting_for_eof.load(Ordering::Acquire) => Poll::Ready(None),
        Poll::Pending => Poll::Pending,
      })
      .await
      {
        out.extend_from_slice(&chunk.unwrap());
      }

      // Occupy the sole blocking thread before sending EOF.
      let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
      let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
      let blocker = tokio::task::spawn_blocking(move || {
        let _ = entered_tx.send(());
        let _ = release_rx.recv();
      });
      entered_rx.await.unwrap();

      // Send EOF and verify compress_stream yields Poll::Pending while the blocking pool is occupied.
      drop(tx);
      let eof_poll = futures_util::future::poll_fn(|cx| Poll::Ready(Pin::new(&mut s).poll_next(cx))).await;
      assert!(eof_poll.is_pending(), "EOF flush for 32 KiB {enc:?} must yield Poll::Pending while blocking pool is occupied");

      // Release the blocking thread and verify valid compressed EOF output.
      release_tx.send(()).unwrap();
      blocker.await.unwrap();
      out.extend_from_slice(&collect_stream(s).await);
      assert_eq!(decompress_all(enc, &out), block_32k.as_ref(), "32 KiB EOF roundtrip mismatch for {enc:?}");
    }
  });
}

#[cfg(feature = "compression")]
#[tokio::test]
async fn single_worker_server_serves_concurrent_ping_during_4kib_and_32kib_brotli_streams() {
  let ctx = Context::new();
  let cfg = ServerConfig {
    workers: Some(1),
    compression: CompressionConfig { enabled: true, threshold: 64, encodings: vec![CompressionEncoding::Br, CompressionEncoding::Gzip, CompressionEncoding::Deflate], mime_types: None },
    ..ServerConfig::default()
  };
  let server = start_server(&ctx, cfg).await;

  server
    .get_async(&ctx, "/ping", |_, res| async move {
      res.text("pong");
      Ok(())
    })
    .unwrap();

  let (chunks_4k, expected_4k) = make_repeated_chunks(64, 4096, |i| format!("chunk-{i:03}-cordis-brotli-stream-body\n"));
  let (chunks_32k, expected_32k) = make_repeated_chunks(8, 32 * 1024, |i| format!("chunk-{i:03}-cordis-brotli-stream-body\n"));

  for (path, chunks) in [("/stream-4k", chunks_4k), ("/stream-32k", chunks_32k)] {
    let chunks = Arc::new(chunks);
    server
      .get_async(&ctx, path, move |_, res| {
        let chunks = Arc::clone(&chunks);
        async move {
          let (s, _) = yielding_stream((*chunks).clone(), 2);
          res.set_header("content-type", "text/plain; charset=utf-8").stream(s);
          Ok(())
        }
      })
      .unwrap();
  }

  for (path, expected) in [("/stream-4k", &expected_4k), ("/stream-32k", &expected_32k)] {
    let (stream_srv, ping_srv) = (server.clone(), server.clone());
    let stream_task = tokio::spawn(async move { send(&stream_srv, TestRequest::get(path).header("accept-encoding", "br")).await });
    let ping_task = tokio::spawn(async move {
      let mut max_ping = Duration::ZERO;
      for _ in 0..8 {
        let t0 = Instant::now();
        let resp = send(&ping_srv, TestRequest::get("/ping")).await;
        assert_eq!((resp.status, resp.text()), (200, "pong".to_owned()));
        max_ping = max_ping.max(t0.elapsed());
      }
      max_ping
    });

    let stream_resp = stream_task.await.unwrap();
    let max_ping = ping_task.await.unwrap();
    assert_eq!((stream_resp.status, stream_resp.header("content-encoding").as_deref()), (200, Some("br")));
    assert_eq!(decompress_all(CompressionEncoding::Br, stream_resp.body()), *expected);
    assert!(max_ping < Duration::from_secs(2), "concurrent /ping stalled for {max_ping:?} during {path}");
  }

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn native_bytes_and_native_stream_over_loopback_and_inject() {
  let ctx = Context::new();
  let cfg = ServerConfig { compression: CompressionConfig { enabled: true, threshold: 32, ..CompressionConfig::default() }, ..ServerConfig::default() };
  let server = start_server(&ctx, cfg).await;

  let compressible = "native-zero-copy-payload-".repeat(8);
  let compressible_route = compressible.clone();
  server
    .get_async(&ctx, "/native-bytes", move |_, res| {
      let payload = compressible_route.clone();
      async move {
        res.set_header("content-type", "text/plain; charset=utf-8").native_bytes(NativeBytes::from(payload));
        Ok(())
      }
    })
    .unwrap();
  server
    .get_async(&ctx, "/native-empty", |_, res| async move {
      res.native_bytes(NativeBytes::new());
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/native-stream", |_, res| async move {
      let s: BoxNativeByteStream = Box::pin(stream::iter([Ok(NativeBytes::from_static(b"native-chunk-1-")), Ok(NativeBytes::new()), Ok(NativeBytes::from_static(b"native-chunk-2"))]));
      res.set_header("content-type", "text/plain; charset=utf-8").native_stream(s);
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/bytes-stream-empty", |_, res| async move {
      res.set_header("content-type", "text/plain; charset=utf-8").stream(Box::pin(stream::iter([Ok(Bytes::new()), Ok(Bytes::from_static(b"bytes-stream-ok")), Ok(Bytes::new())])));
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/redirect-empty", |_, res| async move {
      res.redirect_with_status(302, "/native-bytes")?;
      Ok(())
    })
    .unwrap();

  // Loopback HTTP verification
  for (path, status, expected_body, expected_loc) in [
    ("/native-bytes", 200, compressible.as_str(), None),
    ("/native-empty", 200, "", None),
    ("/native-stream", 200, "native-chunk-1-native-chunk-2", None),
    ("/bytes-stream-empty", 200, "bytes-stream-ok", None),
    ("/redirect-empty", 302, "", Some("/native-bytes")),
  ] {
    let r = send(&server, TestRequest::get(path)).await;
    assert_eq!((r.status, r.text().as_str(), r.header("location").as_deref()), (status, expected_body, expected_loc));
  }
  #[cfg(feature = "compression")]
  for (path, enc, expected) in [("/native-bytes", CompressionEncoding::Gzip, compressible.as_bytes()), ("/native-stream", CompressionEncoding::Br, b"native-chunk-1-native-chunk-2")] {
    let r = send(&server, TestRequest::get(path).header("accept-encoding", enc.as_str())).await;
    assert_eq!((r.status, r.header("content-encoding").as_deref()), (200, Some(enc.as_str())));
    assert_eq!(decompress_all(enc, &r.body), expected);
  }

  // inject() verification
  let inj_nb = server.inject(Request::new("GET", "/native-bytes", Headers::new(), None, BodyLimit::default())).await;
  assert!(inj_nb.status == 200 && matches!(inj_nb.body, FinalizedBody::Bytes(ref b) if &b[..] == compressible.as_bytes()));
  for (path, status) in [("/native-empty", 200), ("/redirect-empty", 302)] {
    let r = server.inject(Request::new("GET", path, Headers::new(), None, BodyLimit::default())).await;
    assert!(r.status == status && matches!(r.body, FinalizedBody::Empty));
  }
  let inj_ns = server.inject(Request::new("GET", "/native-stream", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(inj_ns.status, 200);
  let FinalizedBody::Stream { stream, .. } = inj_ns.body else { panic!("expected FinalizedBody::Stream") };
  assert_eq!(collect_stream(stream.into_inner().unwrap()).await, b"native-chunk-1-native-chunk-2");
  ctx.fiber().dispose().await.unwrap();
}

// ---------------------------------------------------------------------------
// HTTP/2 streaming, multiplexing, SSE, and cancellation
// ---------------------------------------------------------------------------

#[cfg(feature = "tls")]
async fn start_h2_server(cfg_fn: impl FnOnce(&mut ServerConfig)) -> (Context, Server, Vec<u8>) {
  let CertifiedKey { cert, signing_key } = generate_simple_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()]).expect("generate self-signed cert");
  let (cert_pem, key_pem) = (cert.pem().into_bytes(), signing_key.serialize_pem().into_bytes());
  let ctx = Context::new();
  let mut cfg = ServerConfig::new(0).with_tls(ServerTlsConfig::from_pem(cert_pem.clone(), key_pem));
  cfg_fn(&mut cfg);
  let server = Server::start(&ctx, cfg).await.expect("start TLS server");
  (ctx, server, cert_pem)
}

#[cfg(feature = "tls")]
async fn run_h2_client<F, Fut, T>(cert_pem: Vec<u8>, f: F) -> T
where
  F: FnOnce(Client) -> Fut + Send + 'static,
  Fut: std::future::Future<Output = T>,
  T: Send + 'static,
{
  run_tls_client(HttpTlsConfig::new().with_custom_ca_pem(cert_pem), vec![b"h2".to_vec()], "h2-test-client", f).await.expect("h2 client")
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn h2_streamed_post_and_put_without_content_length_deliver_all_chunks() {
  let (ctx, server, cert_pem) = start_h2_server(|_| {}).await;
  let port = server.port();

  server
    .post_async(&ctx, "/echo-post", |req, res| async move {
      let has_cl = req.headers().has("content-length");
      let body = req.bytes().await?;
      res.set_header("content-type", "application/octet-stream").set_header("x-had-content-length", if has_cl { "1" } else { "0" }).bytes(body);
      Ok(())
    })
    .unwrap();
  server
    .put_async(&ctx, "/echo-put", |req, res| async move {
      let has_cl = req.headers().has("content-length");
      let body = req.text().await?;
      res.set_header("x-had-content-length", if has_cl { "1" } else { "0" }).text(body);
      Ok(())
    })
    .unwrap();

  let (post, put) = run_h2_client(cert_pem, move |client| async move {
    let post_chunks: Vec<Result<ntex::util::Bytes, std::io::Error>> =
      vec![Ok(ntex::util::Bytes::from_static(b"chunk-one-")), Ok(ntex::util::Bytes::from_static(b"chunk-two-")), Ok(ntex::util::Bytes::from_static(b"chunk-three"))];
    let post_resp = client.request(Method::POST, format!("https://localhost:{port}/echo-post")).send_stream(stream::iter(post_chunks)).await.expect("h2 streamed POST");
    let post = (
      post_resp.version(),
      post_resp.status().as_u16(),
      post_resp.headers().get("x-had-content-length").and_then(|v| v.to_str().ok()).unwrap_or("").to_owned(),
      post_resp.body().await.expect("read POST response").to_vec(),
    );

    let put_chunks: Vec<Result<ntex::util::Bytes, std::io::Error>> =
      vec![Ok(ntex::util::Bytes::from_static(b"alpha:")), Ok(ntex::util::Bytes::from_static(b"beta:")), Ok(ntex::util::Bytes::from_static(b"gamma"))];
    let put_resp = client.request(Method::PUT, format!("https://localhost:{port}/echo-put")).send_stream(stream::iter(put_chunks)).await.expect("h2 streamed PUT");
    let put = (
      put_resp.version(),
      put_resp.status().as_u16(),
      put_resp.headers().get("x-had-content-length").and_then(|v| v.to_str().ok()).unwrap_or("").to_owned(),
      put_resp.body().await.expect("read PUT response").to_vec(),
    );
    (post, put)
  })
  .await;

  assert_eq!((post.0, post.1, post.2.as_str(), post.3.as_slice()), (Version::HTTP_2, 200, "0", b"chunk-one-chunk-two-chunk-three".as_slice()));
  assert_eq!((put.0, put.1, put.2.as_str(), put.3.as_slice()), (Version::HTTP_2, 200, "0", b"alpha:beta:gamma".as_slice()));

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn h2_streamed_body_exceeding_body_limit_returns_413_incrementally() {
  let (ctx, server, cert_pem) = start_h2_server(|_| {}).await;
  let port = server.port();

  server
    .on_with_options(&ctx, "POST", "/limited", TlsRouteOptions::new().with_body_limit(BodyLimit::Bytes(1024)), |req, res| async move {
      let body = req.bytes().await?;
      res.text(format!("len={}", body.len()));
      Ok(())
    })
    .unwrap();

  let emitted_chunks = Arc::new(AtomicUsize::new(0));
  let emitted_for_client = Arc::clone(&emitted_chunks);

  let (version, status) = run_h2_client(cert_pem, move |client| async move {
    let body_stream = Box::pin(stream::unfold(0usize, move |idx| {
      let counter = Arc::clone(&emitted_for_client);
      async move {
        if idx >= 64 {
          return None;
        }
        counter.fetch_add(1, Ordering::SeqCst);
        Some((Ok::<_, std::io::Error>(ntex::util::Bytes::from(vec![b'x'; 512])), idx + 1))
      }
    }));
    let resp = client.request(Method::POST, format!("https://localhost:{port}/limited")).send_stream(body_stream).await.expect("h2 oversized streamed POST should return HTTP 413 response");
    (resp.version(), resp.status().as_u16())
  })
  .await;

  assert_eq!((version, status), (Version::HTTP_2, 413));
  assert!(emitted_chunks.load(Ordering::SeqCst) >= 3, "at least 3 chunks (1536 bytes > 1024) must have been sent to trigger 413");

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn h2_bodyless_get_with_end_stream_succeeds_cleanly() {
  let (ctx, server, cert_pem) = start_h2_server(|_| {}).await;
  let port = server.port();

  server
    .get_async(&ctx, "/ping", |req, res| async move {
      assert!(req.bytes().await?.is_empty(), "bodyless H2 GET must have empty body");
      res.text("pong-h2");
      Ok(())
    })
    .unwrap();

  let (version, status, body) = run_h2_client(cert_pem, move |client| async move {
    let resp = client.request(Method::GET, format!("https://localhost:{port}/ping")).send().await.expect("h2 GET");
    (resp.version(), resp.status().as_u16(), resp.body().await.expect("read GET body").to_vec())
  })
  .await;

  assert_eq!((version, status, body.as_slice()), (Version::HTTP_2, 200, b"pong-h2".as_slice()));

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn h2_concurrent_multiplexed_streams_over_single_connection() {
  const STREAM_COUNT: usize = 6;

  let (ctx, server, cert_pem) = start_h2_server(|c| c.max_connections = 1).await;
  let port = server.port();

  server
    .get_async(&ctx, "/warmup", |_, res| async move {
      res.text("ready");
      Ok(())
    })
    .unwrap();

  let (barrier, in_flight, peak_in_flight) = (Arc::new(Barrier::new(STREAM_COUNT)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (b_route, cur_route, peak_route) = (Arc::clone(&barrier), Arc::clone(&in_flight), Arc::clone(&peak_in_flight));

  server
    .get_async(&ctx, "/mux/:id", move |req, res| {
      let (barrier, cur, peak) = (Arc::clone(&b_route), Arc::clone(&cur_route), Arc::clone(&peak_route));
      async move {
        let id = req.param("id").unwrap_or_default();
        let active = cur.fetch_add(1, Ordering::AcqRel) + 1;
        peak.fetch_max(active, Ordering::AcqRel);
        tokio::time::timeout(Duration::from_secs(5), barrier.wait()).await.expect("all multiplexed H2 streams must arrive concurrently");
        cur.fetch_sub(1, Ordering::AcqRel);
        res.text(format!("stream-{id}"));
        Ok(())
      }
    })
    .unwrap();

  let results = run_h2_client(cert_pem, move |client| async move {
    let warm = client.request(Method::GET, format!("https://localhost:{port}/warmup")).send().await.expect("warmup request");
    assert_eq!((warm.version(), warm.status().as_u16()), (Version::HTTP_2, 200));
    let _ = warm.body().await.expect("warmup body");

    join_all((0..STREAM_COUNT).map(|i| {
      let client = client.clone();
      async move {
        let resp = client.request(Method::GET, format!("https://localhost:{port}/mux/{i}")).send().await.expect("multiplexed H2 request");
        (i, resp.version(), resp.status().as_u16(), resp.body().await.expect("read multiplexed body").to_vec())
      }
    }))
    .await
  })
  .await;

  assert_eq!(results.len(), STREAM_COUNT);
  for (i, ver, status, body) in results {
    assert_eq!((ver, status, body), (Version::HTTP_2, 200, format!("stream-{i}").into_bytes()));
  }
  assert_eq!(peak_in_flight.load(Ordering::Acquire), STREAM_COUNT, "all {STREAM_COUNT} streams should have been concurrently active on one H2 connection");

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn h2_sse_streaming_delivers_incremental_events() {
  let (ctx, server, cert_pem) = start_h2_server(|_| {}).await;
  let port = server.port();

  let (tx, rx) = mpsc::channel::<Result<SseEvent, ServerError>>(8);
  let rx_slot = Arc::new(std::sync::Mutex::new(Some(rx)));
  server
    .get_async(&ctx, "/events", move |_, res| {
      let rx = rx_slot.lock().expect("rx slot").take().expect("SSE route called once");
      async move {
        res.sse(stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|ev| (ev, rx)) }));
        Ok(())
      }
    })
    .unwrap();

  let producer = tokio::spawn(async move {
    for i in 1..=3 {
      let ev = SseEvent::new().event("tick").unwrap().id(i.to_string()).unwrap().data(format!("payload-{i}"));
      tx.send(Ok(ev)).await.expect("send SSE event");
    }
  });

  let (version, status, content_type, cache_control, chunks) = run_h2_client(cert_pem, move |client| async move {
    let mut resp = client.request(Method::GET, format!("https://localhost:{port}/events")).send().await.expect("h2 SSE request");
    let (version, status) = (resp.version(), resp.status().as_u16());
    let content_type = resp.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
    let cache_control = resp.headers().get("cache-control").and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
    let mut collected = String::new();
    while let Some(chunk) = resp.next().await {
      collected.push_str(&String::from_utf8_lossy(&chunk.expect("read SSE chunk")));
    }
    (version, status, content_type, cache_control, collected)
  })
  .await;

  producer.await.expect("SSE producer task");

  assert_eq!((version, status, content_type.as_str(), cache_control.as_str()), (Version::HTTP_2, 200, SSE_CONTENT_TYPE, "no-cache"));
  assert_eq!(chunks, "event: tick\nid: 1\ndata: payload-1\n\nevent: tick\nid: 2\ndata: payload-2\n\nevent: tick\nid: 3\ndata: payload-3\n\n");

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "tls")]
struct StreamDropGuard {
  dropped: Arc<AtomicBool>,
  notify: Arc<Notify>,
}

#[cfg(feature = "tls")]
impl Drop for StreamDropGuard {
  fn drop(&mut self) {
    self.dropped.store(true, Ordering::Release);
    self.notify.notify_one();
  }
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn h2_rst_stream_cancellation_cleans_up_without_breaking_siblings() {
  let (ctx, server, cert_pem) = start_h2_server(|_| {}).await;
  let port = server.port();

  let (dropped, drop_notify) = (Arc::new(AtomicBool::new(false)), Arc::new(Notify::new()));
  let (dropped_route, notify_route) = (Arc::clone(&dropped), Arc::clone(&drop_notify));

  server
    .get_async(&ctx, "/stream/cancel", move |_, res| {
      let (dropped, notify) = (Arc::clone(&dropped_route), Arc::clone(&notify_route));
      async move {
        let guard = StreamDropGuard { dropped, notify };
        let s = stream::unfold((0u64, guard), |(seq, guard)| async move {
          if seq > 0 {
            futures_util::future::pending::<()>().await;
          }
          Some((Ok::<Bytes, ServerError>(Bytes::from(format!("chunk-{seq}\n"))), (seq + 1, guard)))
        });
        res.set_header("content-type", "text/plain; charset=utf-8").stream(Box::pin(s));
        Ok(())
      }
    })
    .unwrap();
  server
    .get_async(&ctx, "/stream/sibling/:n", |req, res| async move {
      let n = req.param("n").unwrap_or_default();
      res.text(format!("sibling-ok-{n}"));
      Ok(())
    })
    .unwrap();

  let (first_ver, first_chunk, sibling_results) = run_h2_client(cert_pem, move |client| async move {
    let mut cancel_resp = client.request(Method::GET, format!("https://localhost:{port}/stream/cancel")).send().await.expect("start cancellable H2 stream");
    let first_ver = cancel_resp.version();
    assert_eq!(cancel_resp.status().as_u16(), 200);
    let first_chunk = cancel_resp.next().await.expect("first chunk present").expect("read first chunk").to_vec();
    drop(cancel_resp);

    let siblings = join_all((0..4).map(|i| {
      let client = client.clone();
      async move {
        let resp = client.request(Method::GET, format!("https://localhost:{port}/stream/sibling/{i}")).send().await.expect("sibling H2 request after RST_STREAM");
        (i, resp.version(), resp.status().as_u16(), resp.body().await.expect("read sibling body").to_vec())
      }
    }))
    .await;
    (first_ver, first_chunk, siblings)
  })
  .await;

  assert_eq!((first_ver, first_chunk.as_slice()), (Version::HTTP_2, b"chunk-0\n".as_slice()));
  for (i, ver, status, body) in sibling_results {
    assert_eq!((ver, status, body), (Version::HTTP_2, 200, format!("sibling-ok-{i}").into_bytes()));
  }

  tokio::time::timeout(Duration::from_secs(5), async {
    loop {
      let mut notified = std::pin::pin!(drop_notify.notified());
      notified.as_mut().enable();
      if dropped.load(Ordering::Acquire) {
        break;
      }
      notified.await;
    }
  })
  .await
  .expect("server-side stream must be dropped promptly after RST_STREAM");

  tokio::time::timeout(Duration::from_secs(5), ctx.fiber().dispose()).await.expect("server shutdown must not hang after RST_STREAM cancellation").unwrap();
}

#[tokio::test]
async fn head_and_stream_responses_strip_stale_and_duplicate_content_length() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;

  server
    .get_async(&ctx, "/head/stale", |_, res| async move {
      res.set_header("content-length", "999").text("hello");
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/head/dup", |_, res| async move {
      res.append_header("content-length", "99").append_header("content-length", "100").text("hello");
      Ok(())
    })
    .unwrap();

  server
    .get_async(&ctx, "/native/valid", |_, res| async move {
      res.set_header("content-length", "5").native_stream(Box::pin(stream::iter([Ok(NativeBytes::from_static(b"he")), Ok(NativeBytes::from_static(b"llo"))])));
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/native/invalid", |_, res| async move {
      res.set_header("content-length", "not-a-number").native_stream(Box::pin(stream::iter([Ok(NativeBytes::from_static(b"he")), Ok(NativeBytes::from_static(b"llo"))])));
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/native/dup", |_, res| async move {
      res.append_header("content-length", "5").append_header("content-length", "10").native_stream(Box::pin(stream::iter([Ok(NativeBytes::from_static(b"he")), Ok(NativeBytes::from_static(b"llo"))])));
      Ok(())
    })
    .unwrap();

  server
    .get_async(&ctx, "/stream/valid", |_, res| async move {
      res.set_header("content-length", "5").stream(Box::pin(stream::iter([Ok(Bytes::from_static(b"he")), Ok(Bytes::from_static(b"llo"))])));
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/stream/invalid", |_, res| async move {
      res.set_header("content-length", "bogus").stream(Box::pin(stream::iter([Ok(Bytes::from_static(b"he")), Ok(Bytes::from_static(b"llo"))])));
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/stream/dup", |_, res| async move {
      res.append_header("content-length", "5").append_header("content-length", "10").stream(Box::pin(stream::iter([Ok(Bytes::from_static(b"he")), Ok(Bytes::from_static(b"llo"))])));
      Ok(())
    })
    .unwrap();

  // HEAD with content_length: Some(5) emits one authoritative Content-Length and empty body.
  for path in ["/head/stale", "/head/dup"] {
    let r = send(&server, TestRequest::head(path)).await;
    assert_eq!(r.status, 200, "path={path}");
    assert_eq!(r.headers().get_all("content-length"), vec!["5"], "path={path}");
    assert!(r.headers().get_all("transfer-encoding").is_empty(), "path={path}");
    assert!(r.body().is_empty(), "path={path}");
  }

  // Single valid Content-Length on native and finalized streams emits one Content-Length without chunked encoding.
  for path in ["/native/valid", "/stream/valid"] {
    let r = send(&server, TestRequest::get(path)).await;
    assert_eq!((r.status, r.body()), (200, b"hello".as_slice()), "path={path}");
    assert_eq!(r.headers().get_all("content-length"), vec!["5"], "path={path}");
    assert!(r.headers().get_all("transfer-encoding").is_empty(), "path={path}");
  }

  // Invalid or duplicate Content-Length on streams falls back to chunked framing with zero Content-Length headers.
  for path in ["/native/invalid", "/native/dup", "/stream/invalid", "/stream/dup"] {
    let r = send(&server, TestRequest::get(path)).await;
    assert_eq!((r.status, r.body()), (200, b"hello".as_slice()), "path={path}");
    assert!(r.headers().get_all("content-length").is_empty(), "path={path} leaked content-length: {:?}", r.headers().get_all("content-length"));
    assert_eq!(r.headers().get_all("transfer-encoding"), vec!["chunked"], "path={path}");
  }

  ctx.fiber().dispose().await.unwrap();
}

// ---------------------------------------------------------------------------
// SSR streaming (feature = "ssr")
// ---------------------------------------------------------------------------

#[cfg(feature = "ssr")]
mod ssr {
  use std::sync::Arc;
  use std::sync::atomic::{AtomicBool, Ordering};

  use crate::common::{TestRequest, collect_stream, send, start_server};
  use cordis_core::Context;
  use cordis_server::{BodyLimit, CompressionConfig, FinalizedBody, Headers, Request, Server, ServerConfig};
  use cordis_ssr::{ErrorMode, NoncePolicy, PageInfo, RenderHead, RenderOptions, ResponseMeta, SsrError, document, h, suspense, try_suspense};
  use futures_util::StreamExt;

  #[tokio::test]
  async fn set_html_stream_with_options_defaults_and_streamed_chunks() {
    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;

    server
      .get_async(&ctx, "/stream", |_, res| async move {
        let page = document("en", h("head").child(h("title").text("Stream Page")), h("body").child(h("main").child(suspense(h("p").text("loading"), async { h("p").text("loaded-chunk") }))));
        res.set_html_stream_with_options(page, RenderOptions::default());
        Ok(())
      })
      .unwrap();
    server
      .get_async(&ctx, "/stream-no-nonce", |_, res| async move {
        let page = document("en", h("head").child(h("title").text("No Nonce")), h("body").child(h("main").child(suspense(h("p").text("loading"), async { h("p").text("no-nonce-chunk") }))));
        res.set_html_stream_with_options(page, RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled));
        Ok(())
      })
      .unwrap();
    server
      .get_async(&ctx, "/stream-explicit-nonce", |_, res| async move {
        let page = document("en", h("head").child(h("title").text("Explicit")), h("body").child(h("main").child(suspense(h("p").text("loading"), async { h("p").text("explicit-chunk") }))));
        res.set_html_stream_with_options(page, RenderOptions::default().with_nonce("caller-explicit-nonce"));
        Ok(())
      })
      .unwrap();

    let resp = send(&server, TestRequest::get("/stream")).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.header("content-type").as_deref(), Some("text/html; charset=utf-8"));
    assert_eq!(resp.header("x-content-type-options").as_deref(), Some("nosniff"));
    assert_eq!(resp.header("cache-control").as_deref(), Some("no-store"));
    let csp = resp.header("content-security-policy").expect("default PerRequest policy must emit CSP header");
    let nonce = csp.strip_prefix("script-src 'nonce-").and_then(|s| s.strip_suffix('\'')).expect("CSP nonce directive");
    assert_eq!(nonce.len(), 22, "expected 128-bit base64url nonce: {nonce}");

    let html = resp.text();
    assert!(html.contains("<!doctype html>") && html.contains("loading") && html.contains("loaded-chunk"), "html: {html}");
    let expected_tag = format!("<script nonce=\"{nonce}\">");
    let script_count = html.matches("<script").count();
    assert!(script_count >= 2 && html.matches(&expected_tag).count() == script_count, "all inline scripts must match CSP nonce: {html}");

    let no_nonce = send(&server, TestRequest::get("/stream-no-nonce")).await;
    assert_eq!(no_nonce.status(), 200);
    assert!(no_nonce.header("content-security-policy").is_none(), "NoncePolicy::Disabled must not emit CSP nonce header");
    let no_nonce_html = no_nonce.text();
    assert!(no_nonce_html.contains("no-nonce-chunk") && no_nonce_html.contains("<script>") && !no_nonce_html.contains("nonce="), "html: {no_nonce_html}");

    let explicit = send(&server, TestRequest::get("/stream-explicit-nonce")).await;
    assert_eq!(explicit.status(), 200);
    assert_eq!(explicit.header("content-security-policy").as_deref(), Some("script-src 'nonce-caller-explicit-nonce'"));
    let explicit_html = explicit.text();
    assert!(explicit_html.contains("explicit-chunk") && explicit_html.contains("<script nonce=\"caller-explicit-nonce\">"), "html: {explicit_html}");

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn set_html_stream_with_options_propagates_response_meta_status_headers_and_seals() {
    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;
    let late_write_succeeded = Arc::new(AtomicBool::new(true));
    let late_flag = Arc::clone(&late_write_succeeded);

    server
      .get_async(&ctx, "/not-found", move |_, res| {
        let late_flag = Arc::clone(&late_flag);
        async move {
          let meta = ResponseMeta::new();
          assert!(meta.set_status(404));
          assert!(meta.insert_header("cache-control", "public, max-age=60"));
          assert!(meta.append_header("set-cookie", "a=1; Path=/"));
          assert!(meta.append_header("set-cookie", "b=2; HttpOnly"));
          assert!(!meta.insert_header("x-clean", "ok\r\nX-Injected: evil"));

          let late_meta = meta.clone();
          let page = document(
            "en",
            h("head").child(h("title").text("404")),
            h("body").child(suspense(h("p").text("loading"), async move {
              let wrote = late_meta.set_status(200) || late_meta.insert_header("x-late", "bad");
              late_flag.store(wrote, Ordering::SeqCst);
              h("h1").text("Resource Missing")
            })),
          );
          res.set_html_stream_with_options(page, RenderOptions::new().with_response_meta(meta.clone()));
          assert!(meta.is_sealed());
          Ok(())
        }
      })
      .unwrap();

    server
      .get_async(&ctx, "/protected", |req, res| async move {
        let meta = ResponseMeta::new();
        let opts = RenderOptions::new().with_response_meta(meta.clone());
        let info = PageInfo::new(req.path().to_owned(), "Protected").with_response_meta(meta);
        let mut head = RenderHead::new();
        head.register_async_fn(|page| {
          let response = page.response.clone();
          async move {
            response.redirect(302, "/login");
            vec![h("meta").attr("name", "robots").attr("content", "noindex")]
          }
        });
        let doc = head.document_async_with_options("en", &info, h("body").child(h("p").text("Redirecting")), &opts).await.unwrap();
        res.set_html_stream_with_options(doc, opts);
        Ok(())
      })
      .unwrap();

    let nf = send(&server, TestRequest::get("/not-found")).await;
    assert_eq!(nf.status(), 404);
    assert_eq!(nf.header("cache-control").as_deref(), Some("public, max-age=60"));
    assert_eq!(nf.header("content-type").as_deref(), Some("text/html; charset=utf-8"));
    assert_eq!(nf.header("x-content-type-options").as_deref(), Some("nosniff"));
    assert_eq!(nf.headers().get_all("set-cookie"), vec!["a=1; Path=/", "b=2; HttpOnly"]);
    assert!(nf.header("x-clean").is_none() && nf.header("x-injected").is_none());
    assert!(nf.text().contains("Resource Missing"));
    assert!(!late_write_succeeded.load(Ordering::SeqCst), "late mutation inside Suspense must return false");

    let redir = send(&server, TestRequest::get("/protected")).await;
    assert_eq!((redir.status(), redir.header("location").as_deref()), (302, Some("/login")));
    assert!(redir.text().contains("Redirecting"));

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn set_html_stream_with_options_propagates_strict_and_fallback_errors() {
    let ctx = Context::new();
    let server = Server::new_in_memory(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).unwrap();

    for (path, title, mode) in [("/strict-err", "Strict", ErrorMode::Strict), ("/fallback-err", "Fallback", ErrorMode::Fallback)] {
      server
        .get_async(&ctx, path, move |_, res| async move {
          let page = document(
            "en",
            h("head").child(h("title").text(title)),
            h("body").child(try_suspense(h("p").text("loading"), async { Err::<cordis_ssr::Html, SsrError>(SsrError::Deferred("boom".into())) })),
          );
          res.set_html_stream_with_options(page, RenderOptions::new().with_error_mode(mode));
          Ok(())
        })
        .unwrap();
    }

    let strict_resp = server.inject(Request::new("GET", "/strict-err", Headers::new(), None, BodyLimit::default())).await;
    assert_eq!(strict_resp.status, 200);
    let FinalizedBody::Stream { stream, .. } = strict_resp.body else {
      panic!("expected streaming body");
    };
    let mut s = stream.into_inner().unwrap();
    let mut saw_err = false;
    while let Some(item) = s.next().await {
      if let Err(e) = item {
        assert!(e.to_string().contains("boom"), "unexpected error: {e}");
        saw_err = true;
      }
    }
    assert!(saw_err, "strict mode must propagate SSR error in stream");

    let fb_resp = server.inject(Request::new("GET", "/fallback-err", Headers::new(), None, BodyLimit::default())).await;
    let FinalizedBody::Stream { stream, .. } = fb_resp.body else {
      panic!("expected streaming body");
    };
    let html = String::from_utf8(collect_stream(stream.into_inner().unwrap()).await).unwrap();
    assert!(html.contains("temporarily unavailable"), "html: {html}");

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn set_html_stream_with_options_rotates_csp_nonces_matches_suspense_scripts_and_preserves_custom_csp() {
    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;
    let base_opts = RenderOptions::new();

    let (base_stream, base_meta_csp, base_mw_csp) = (base_opts.clone(), base_opts.clone(), base_opts);
    server
      .get_async(&ctx, "/suspense-csp", move |_, res| {
        let opts = base_stream.for_request();
        async move {
          let page = document("en", h("head").child(h("title").text("CSP")), h("body").child(suspense(h("p").text("loading"), async { h("p").text("resolved") })));
          res.set_html_stream_with_options(page, opts);
          Ok(())
        }
      })
      .unwrap();
    server
      .get_async(&ctx, "/meta-csp", move |_, res| {
        let opts = base_meta_csp.for_request();
        async move {
          opts.response.insert_header("content-security-policy", "default-src 'none'; script-src 'self'");
          res.set_html_stream_with_options(h("p").text("meta-csp"), opts);
          Ok(())
        }
      })
      .unwrap();
    server
      .get_async(&ctx, "/middleware-csp", move |_, res| {
        let opts = base_mw_csp.for_request();
        async move {
          res.set_header("Content-Security-Policy", "default-src 'self'; script-src 'strict-dynamic'");
          res.set_html_with_options("<p>buffered-mw-csp</p>", &opts);
          Ok(())
        }
      })
      .unwrap();

    let mut seen_nonces = Vec::new();
    for _ in 0..2 {
      let resp = send(&server, TestRequest::get("/suspense-csp")).await;
      assert_eq!(resp.status(), 200);
      let csp = resp.header("content-security-policy").expect("CSP header present");
      let nonce = csp.strip_prefix("script-src 'nonce-").and_then(|s| s.strip_suffix('\'')).expect("CSP nonce directive");
      assert_eq!(nonce.len(), 22, "expected 128-bit base64url nonce: {nonce}");

      let html = resp.text();
      let expected_tag = format!("<script nonce=\"{nonce}\">");
      let script_count = html.matches("<script").count();
      assert!(script_count >= 2, "expected Suspense runtime + swap script tags in {html}");
      assert_eq!(html.matches(&expected_tag).count(), script_count, "every inline script tag must match CSP nonce in {html}");
      seen_nonces.push(nonce.to_owned());
    }
    assert_ne!(seen_nonces[0], seen_nonces[1], "consecutive requests must rotate CSP nonces");

    let meta_resp = send(&server, TestRequest::get("/meta-csp")).await;
    assert_eq!((meta_resp.status(), meta_resp.header("content-security-policy").as_deref()), (200, Some("default-src 'none'; script-src 'self'")));

    let mw_resp = send(&server, TestRequest::get("/middleware-csp")).await;
    assert_eq!((mw_resp.status(), mw_resp.header("content-security-policy").as_deref()), (200, Some("default-src 'self'; script-src 'strict-dynamic'")));

    ctx.fiber().dispose().await.unwrap();
  }
}

#[cfg(feature = "compression")]
#[tokio::test]
async fn stream_compression_respects_threshold_for_sized_streams_and_static_files() {
  let ctx = Context::new();
  let cfg = ServerConfig { compression: CompressionConfig { enabled: true, threshold: 64, ..CompressionConfig::default() }, ..ServerConfig::default() };
  let server = start_server(&ctx, cfg).await;
  let (below, at, above) = ("a".repeat(32), "b".repeat(64), "c".repeat(128));

  for (path, payload) in [("/explicit-below", below.clone()), ("/explicit-at", at.clone()), ("/explicit-above", above.clone())] {
    server
      .get(
        &ctx,
        path,
        Arc::new(move |_, _, _| {
          let data = payload.clone();
          Box::pin(async move {
            let len = data.len() as u64;
            let mut headers = Headers::new();
            headers.set("content-type", "text/plain; charset=utf-8");
            let s = Box::pin(stream::iter(vec![Ok::<_, ServerError>(Bytes::from(data))]));
            Ok(Some(HttpResponseData { status: 200, status_text: None, headers, body: FinalizedBody::Stream { stream: std::sync::Mutex::new(s), content_length: Some(len) }, force_close: false }))
          })
        }),
        RouteOptions::new(),
      )
      .unwrap();
  }
  for (path, payload, set_cl) in [("/header-below", below.clone(), true), ("/header-at", at.clone(), true), ("/header-above", above.clone(), true), ("/unknown-len", below.clone(), false)] {
    server
      .get_async(&ctx, path, move |_, res| {
        let data = payload.clone();
        async move {
          res.set_header("content-type", "text/plain; charset=utf-8");
          if set_cl {
            res.set_header("content-length", data.len().to_string());
          }
          res.stream(Box::pin(stream::iter(vec![Ok(Bytes::from(data))])));
          Ok(())
        }
      })
      .unwrap();
  }

  for path in ["/explicit-below", "/header-below"] {
    let r = send(&server, TestRequest::get(path).header("accept-encoding", "gzip")).await;
    assert_eq!((r.status(), r.header("content-encoding"), r.header("content-length").as_deref(), r.text()), (200, None, Some("32"), below.clone()));
  }
  for (path, expected) in [("/explicit-at", &at), ("/explicit-above", &above), ("/header-at", &at), ("/header-above", &above), ("/unknown-len", &below)] {
    let r = send(&server, TestRequest::get(path).header("accept-encoding", "gzip")).await;
    assert_eq!((r.status(), r.header("content-encoding").as_deref()), (200, Some("gzip")), "{path} should be gzip-compressed");
    assert_eq!(String::from_utf8(decompress_all(CompressionEncoding::Gzip, r.body())).unwrap(), *expected);
  }
  ctx.fiber().dispose().await.unwrap();

  #[cfg(feature = "static-files")]
  {
    let (small_body, large_body) = ("x".repeat(100), "y".repeat(2048));
    let app = StaticApp::new("cordis-stream-comp-static", &[("small.txt", small_body.as_bytes()), ("large.txt", large_body.as_bytes())], |c| c.fallthrough = false).await;
    let small_resp = send(&app.server, TestRequest::get("/small.txt").header("accept-encoding", "gzip")).await;
    assert_eq!((small_resp.status(), small_resp.header("content-encoding"), small_resp.header("content-length").as_deref(), small_resp.text()), (200, None, Some("100"), small_body));
    let large_resp = send(&app.server, TestRequest::get("/large.txt").header("accept-encoding", "gzip")).await;
    assert_eq!((large_resp.status(), large_resp.header("content-encoding").as_deref()), (200, Some("gzip")));
    assert_eq!(String::from_utf8(decompress_all(CompressionEncoding::Gzip, large_resp.body())).unwrap(), large_body);
    app.dispose().await;
  }
}

#[tokio::test]
async fn encode_ntex_response_reconciles_content_length_and_transfers_buffers() {
  let ctx = Context::new();
  let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;

  // Stale Content-Length on FinalizedBody::Bytes (owned Vec-backed Bytes) must be overwritten with actual body len.
  server
    .get_async(&ctx, "/stale-bytes", |_, res| async move {
      res.set_header("content-length", "999").bytes(Bytes::from(b"hello".to_vec()));
      Ok(())
    })
    .unwrap();

  // Shared/static Bytes on FinalizedBody::Bytes and FinalizedBody::Stream must also transfer cleanly.
  let shared = Bytes::from(b"shared-payload".to_vec());
  let shared_clone = shared.clone();
  server
    .get_async(&ctx, "/shared-bytes", move |_, res| {
      let b = shared_clone.clone();
      async move {
        res.set_header("content-length", "1").bytes(b);
        Ok(())
      }
    })
    .unwrap();
  server
    .get_async(&ctx, "/stream-mixed", |_, res| async move {
      let owned = Bytes::from(b"owned-".to_vec());
      let static_slice = Bytes::from_static(b"static");
      let s = stream::iter(vec![Ok(owned), Ok(static_slice)]);
      res.stream(Box::pin(s));
      Ok(())
    })
    .unwrap();

  // Non-zero Content-Length on FinalizedBody::Empty must be stripped so the client does not hang waiting for bytes.
  server
    .get_async(&ctx, "/empty-nonzero-cl", |_, res| async move {
      res.set_header("content-length", "42").status(200).bytes(Bytes::new());
      Ok(())
    })
    .unwrap();

  // Explicit zero Content-Length on FinalizedBody::Empty is preserved.
  server
    .get_async(&ctx, "/empty-zero-cl", |_, res| async move {
      res.set_header("content-length", "0").status(200).bytes(Bytes::new());
      Ok(())
    })
    .unwrap();

  // HEAD response preserves declared Content-Length without emitting a body.
  server
    .get_async(&ctx, "/head-declared", |_, res| async move {
      res.set_header("content-length", "1234").status(200).bytes(Bytes::new());
      Ok(())
    })
    .unwrap();

  let r_bytes = send(&server, TestRequest::get("/stale-bytes")).await;
  assert_eq!((r_bytes.status(), r_bytes.header("content-length").as_deref(), r_bytes.body()), (200, Some("5"), &b"hello"[..]));

  let r_shared = send(&server, TestRequest::get("/shared-bytes")).await;
  assert_eq!((r_shared.status(), r_shared.header("content-length").as_deref(), r_shared.body()), (200, Some("14"), shared.as_ref()));

  let r_stream = send(&server, TestRequest::get("/stream-mixed")).await;
  assert_eq!((r_stream.status(), r_stream.body()), (200, &b"owned-static"[..]));

  let r_empty_nz = send(&server, TestRequest::get("/empty-nonzero-cl")).await;
  assert_eq!((r_empty_nz.status(), r_empty_nz.body()), (200, &b""[..]));
  assert_ne!(r_empty_nz.header("content-length").as_deref(), Some("42"));

  let r_empty_z = send(&server, TestRequest::get("/empty-zero-cl")).await;
  assert_eq!((r_empty_z.status(), r_empty_z.header("content-length").as_deref(), r_empty_z.body()), (200, Some("0"), &b""[..]));

  let r_head = send(&server, TestRequest::head("/head-declared")).await;
  assert_eq!((r_head.status(), r_head.header("content-length").as_deref(), r_head.body()), (200, Some("1234"), &b""[..]));

  // HEAD response with duplicate or malformed Content-Length headers strips invalid duplicates.
  server
    .get_async(&ctx, "/head-dup-empty", |_, res| async move {
      res.append_header("content-length", "10").append_header("content-length", "20").status(200).bytes(Bytes::new());
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/head-bad-empty", |_, res| async move {
      res.set_header("content-length", "not-a-number").status(200).bytes(Bytes::new());
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/head-dup-body", |_, res| async move {
      res.append_header("content-length", "100").append_header("content-length", "200").text("hello");
      Ok(())
    })
    .unwrap();

  let r_head_dup_empty = send(&server, TestRequest::head("/head-dup-empty")).await;
  assert_eq!((r_head_dup_empty.status(), r_head_dup_empty.body()), (200, &b""[..]));
  assert!(r_head_dup_empty.headers().get_all("content-length").is_empty());

  let r_head_bad_empty = send(&server, TestRequest::head("/head-bad-empty")).await;
  assert_eq!((r_head_bad_empty.status(), r_head_bad_empty.body()), (200, &b""[..]));
  assert!(r_head_bad_empty.headers().get_all("content-length").is_empty());

  let r_head_dup_body = send(&server, TestRequest::head("/head-dup-body")).await;
  assert_eq!((r_head_dup_body.status(), r_head_dup_body.body()), (200, &b""[..]));
  assert_eq!(r_head_dup_body.headers().get_all("content-length"), vec!["5"]);

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "static-files")]
mod static_files {
  use std::sync::Arc;
  #[cfg(unix)]
  use std::sync::atomic::{AtomicBool, Ordering};

  use crate::common::{HookedLocalFs, StaticApp, TempDirGuard, TestRequest, mount_static, send, start_server, write_files};
  use crate::compression_and_streaming::collect_stream;
  use cordis_core::Context;
  use cordis_fs::{Fs, FsIntercept, FsPermissionSet, LocalFs};
  use cordis_server::http::decode_percent_lenient;
  use cordis_server::static_files::{self, DotfilesPolicy, StaticConfig};
  use cordis_server::{CompressionConfig, HttpResponseData, Server, ServerConfig, ServerIntercept};
  #[cfg(unix)]
  use futures_util::future::join_all;

  fn no_comp() -> ServerConfig {
    ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }
  }

  #[tokio::test]
  async fn static_files_etag_range_precompressed_spa_and_security() {
    let app = StaticApp::new("cordis-static-test", &[("index.html", b"<h1>home</h1>"), ("hello.txt", b"0123456789"), ("hello.txt.gz", b"fake-gz"), (".env", b"SECRET=1")], |c| {
      c.dotfiles = DotfilesPolicy::Deny;
      c.precompressed = true;
      c.spa_fallback = Some("index.html".into());
      c.fallthrough = false;
    })
    .await;

    let r = send(&app.server, TestRequest::get("/hello.txt")).await;
    assert_eq!((r.status, r.body.as_slice()), (200, &b"0123456789"[..]));
    let etag = r.header("etag").unwrap();
    assert_eq!(send(&app.server, TestRequest::get("/hello.txt").header("if-none-match", etag)).await.status, 304);

    let r206 = send(&app.server, TestRequest::get("/hello.txt").header("range", "bytes=2-5")).await;
    assert_eq!((r206.status, r206.body.as_slice()), (206, &b"2345"[..]));
    assert_eq!(send(&app.server, TestRequest::get("/hello.txt").header("range", "bytes=99-100")).await.status, 416);

    let rgz = send(&app.server, TestRequest::get("/hello.txt").header("accept-encoding", "gzip")).await;
    assert_eq!((rgz.status, rgz.header("content-encoding").as_deref(), rgz.body.as_slice()), (200, Some("gzip"), &b"fake-gz"[..]));

    let spa = send(&app.server, TestRequest::get("/app/route")).await;
    assert_eq!((spa.status, spa.body.as_slice()), (200, &b"<h1>home</h1>"[..]));

    assert_eq!(send(&app.server, TestRequest::get("/.env")).await.status, 403);
    assert_eq!(send(&app.server, TestRequest::get("/../etc/passwd")).await.status, 400);

    app.dispose().await;
  }

  #[tokio::test]
  async fn static_files_confinement_hardening_and_directory_redirect() {
    let tmp = TempDirGuard::new("cordis-static-hardening");
    let base = tmp.path();
    let root = base.join("root");
    write_files(
      base,
      &[
        ("outside.txt", b"OUTSIDE_SECRET"),
        ("root/index.html", b"<h1>root</h1>"),
        ("root/.env", b"DOT_SECRET"),
        ("root/secret.txt", b"EXCLUDED_SECRET"),
        ("root/100%25.txt", b"LITERAL_PERCENT"),
        ("root/docs/index.html", b"<h1>docs</h1>"),
      ],
    );
    #[cfg(unix)]
    for link in ["escape.txt", "index.html.gz", "index.html.br"] {
      std::os::unix::fs::symlink(base.join("outside.txt"), root.join(link)).unwrap();
    }

    let (ctx, server, _m) = mount_static(&root, Arc::new(LocalFs::new()), no_comp(), |c| {
      c.dotfiles = DotfilesPolicy::Deny;
      c.exclude = vec!["secret.txt".into()];
      c.precompressed = true;
      c.redirect = true;
      c.fallthrough = false;
    })
    .await;

    let ddot = send(&server, TestRequest::get("/%252eenv")).await;
    assert!(matches!(ddot.status, 403 | 404) && !ddot.text().contains("DOT_SECRET"));
    let dexc = send(&server, TestRequest::get("/%2573ecret.txt")).await;
    assert_eq!(dexc.status, 404);
    assert!(!dexc.text().contains("EXCLUDED_SECRET"));
    assert_eq!(send(&server, TestRequest::get("/%ZZ")).await.status, 400);

    let lit = send(&server, TestRequest::get("/100%2525.txt")).await;
    assert_eq!((lit.status, lit.text().as_str()), (200, "LITERAL_PERCENT"));

    #[cfg(unix)]
    {
      let esc = send(&server, TestRequest::get("/escape.txt")).await;
      assert_eq!(esc.status, 403);
      assert!(!esc.text().contains("OUTSIDE_SECRET"));
      for enc in ["gzip", "br"] {
        let pre = send(&server, TestRequest::get("/index.html").header("accept-encoding", enc)).await;
        assert!(!pre.text().contains("OUTSIDE_SECRET"));
        assert_eq!((pre.status, pre.text().as_str()), (200, "<h1>root</h1>"));
      }
    }

    let r_dir = send(&server, TestRequest::get("/docs?page=2")).await;
    assert_eq!((r_dir.status, r_dir.header("location").as_deref()), (301, Some("/docs/?page=2")));
    let r_open = send(&server, TestRequest::get("//docs")).await;
    assert_eq!((r_open.status, r_open.header("location").as_deref()), (301, Some("/docs/")));
    let r_slash = send(&server, TestRequest::get("/docs/")).await;
    assert_eq!((r_slash.status, r_slash.text().as_str()), (200, "<h1>docs</h1>"));

    // redirect: false under scoped prefix serves directory index directly with 200
    let ctx_noredir = Context::new();
    let fs2 = Fs::new();
    let _m2 = fs2.mount("file:///", Arc::new(LocalFs::new())).unwrap();
    ctx_noredir.provide(Arc::new(fs2)).unwrap();
    let srv_noredir = start_server(&ctx_noredir, ServerConfig::default()).await;
    let scoped_ctx = ctx_noredir.intercept::<Server>(ServerIntercept { path: Some("/assets".into()) });
    static_files::register(&scoped_ctx, StaticConfig { root: root.to_string_lossy().into_owned(), redirect: false, fallthrough: false, ..StaticConfig::default() }).unwrap();
    let r_no_redir = send(&srv_noredir, TestRequest::get("/assets/docs")).await;
    assert_eq!((r_no_redir.status, r_no_redir.text().as_str()), (200, "<h1>docs</h1>"));
    ctx_noredir.fiber().dispose().await.unwrap();

    // Fail-closed realpath: provider returning Err from realpath on files must return 403
    let hooked = Arc::new(HookedLocalFs::new().with_root_dir(&root).fail_non_root_realpath());
    let (ctx_fc, srv_fc, _m_fc) = mount_static(&root, hooked, ServerConfig::default(), |c| c.fallthrough = false).await;
    assert_eq!(send(&srv_fc, TestRequest::get("/index.html")).await.status, 403);

    ctx_fc.fiber().dispose().await.unwrap();
    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn static_files_head_finalizes_without_opening_stream_or_triggering_fallback() {
    let hooked = Arc::new(HookedLocalFs::new());
    let app = StaticApp::with_opts("cordis-static-head", &[("hello.txt", b"0123456789"), ("hello.txt.gz", b"fake-gz")], Arc::clone(&hooked) as Arc<dyn cordis_fs::FsProvider>, no_comp(), |c| {
      c.precompressed = true;
      c.fallthrough = true;
    })
    .await;
    let fb = app.server.fallback(&app.ctx, Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "FALLBACK_CANARY"))) }))).unwrap();

    let h200 = send(&app.server, TestRequest::head("/hello.txt")).await;
    assert_eq!((h200.status, h200.header("content-length").as_deref(), h200.body.is_empty()), (200, Some("10"), true));
    assert!(h200.header("etag").is_some());
    assert!(h200.header("content-type").is_some_and(|ct| ct.starts_with("text/plain")));
    assert_eq!(hooked.read_calls(), 0);

    let h206 = send(&app.server, TestRequest::head("/hello.txt").header("range", "bytes=2-5")).await;
    assert_eq!((h206.status, h206.header("content-range").as_deref(), h206.header("content-length").as_deref(), h206.body.is_empty()), (206, Some("bytes 2-5/10"), Some("4"), true));
    assert_eq!(hooked.read_calls(), 0);

    let etag = h200.header("etag").unwrap();
    let h304 = send(&app.server, TestRequest::head("/hello.txt").header("if-none-match", etag)).await;
    assert_eq!((h304.status, h304.body.is_empty(), hooked.read_calls()), (304, true, 0));

    let hgz = send(&app.server, TestRequest::head("/hello.txt").header("accept-encoding", "gzip")).await;
    assert_eq!((hgz.status, hgz.header("content-encoding").as_deref(), hgz.header("content-length").as_deref(), hgz.body.is_empty(), hooked.read_calls()), (200, Some("gzip"), Some("7"), true, 0));

    fb.dispose();
    let h404 = send(&app.server, TestRequest::head("/missing.txt")).await;
    assert_eq!((h404.status, h404.body.is_empty(), hooked.read_calls()), (404, true, 0));

    let g200 = send(&app.server, TestRequest::get("/hello.txt")).await;
    assert_eq!((g200.status, g200.body.as_slice()), (200, &b"0123456789"[..]));
    assert!(hooked.read_calls() > 0);

    app.dispose().await;
  }

  #[tokio::test]
  async fn static_files_ignores_if_modified_since_when_last_modified_disabled() {
    let app = StaticApp::with_opts("cordis-static-no-lm", &[("hello.txt", b"hello-static")], Arc::new(LocalFs::new()), no_comp(), |c| {
      c.etag = false;
      c.last_modified = false;
    })
    .await;

    let first = send(&app.server, TestRequest::get("/hello.txt")).await;
    assert_eq!((first.status, first.body.as_slice()), (200, &b"hello-static"[..]));
    assert!(first.header("last-modified").is_none());

    // Even with a far-future If-Modified-Since header, last_modified=false must NOT return 304.
    let ims = send(&app.server, TestRequest::get("/hello.txt").header("if-modified-since", "Fri, 31 Dec 2099 23:59:59 GMT")).await;
    assert_eq!((ims.status, ims.body.as_slice()), (200, &b"hello-static"[..]));

    app.dispose().await;
  }

  #[cfg(unix)]
  #[tokio::test]
  async fn static_files_symlink_dotfile_bypass_blocked_across_policies() {
    let tmp = TempDirGuard::new("cordis-static-symlink-dotfiles");
    let root = tmp.path().join("root");
    write_files(&root, &[(".env", b"ENV_SECRET"), (".secret/token", b"TOKEN_SECRET"), (".secret/index.html", b"SECRET_INDEX"), ("hello.txt", b"PLAIN_HELLO"), (".hidden.gz", b"HIDDEN_GZ_SECRET")]);
    std::fs::create_dir_all(root.join("sub")).unwrap();
    for (target, link) in [(".env", "leak-env.txt"), (".secret/token", "leak-token.txt"), (".secret", "public-secret"), (".env", "sub/index.html"), (".hidden.gz", "hello.txt.gz")] {
      std::os::unix::fs::symlink(root.join(target), root.join(link)).unwrap();
    }

    async fn run_policy(root: &std::path::Path, policy: DotfilesPolicy, fallthrough: bool) -> (Context, Server, cordis_fs::MountGuard) {
      let (ctx, server, mount) = mount_static(root, Arc::new(LocalFs::new()), no_comp(), |c| {
        c.dotfiles = policy;
        c.precompressed = true;
        c.redirect = true;
        c.fallthrough = fallthrough;
      })
      .await;
      if fallthrough {
        server
          .all_async(&ctx, "/*path", |_, res| async move {
            res.status(200).text("fell-through");
            Ok(())
          })
          .unwrap();
      }
      (ctx, server, mount)
    }

    // 1. Deny -> 403 for all symlink-to-dotfile paths and precompressed symlink
    {
      let (ctx, server, _m) = run_policy(&root, DotfilesPolicy::Deny, false).await;
      for path in ["/leak-env.txt", "/leak-token.txt", "/public-secret", "/public-secret/", "/public-secret/token", "/sub/"] {
        let r = send(&server, TestRequest::get(path)).await;
        assert_eq!(r.status, 403, "Deny must return 403 for {path}");
        assert!(!r.text().contains("SECRET"));
      }
      let pre = send(&server, TestRequest::get("/hello.txt").header("accept-encoding", "gzip")).await;
      assert_eq!(pre.status, 403);
      assert!(!pre.text().contains("SECRET"));
      ctx.fiber().dispose().await.unwrap();
    }

    // 2. Ignore (fallthrough=false -> 404; precompressed symlink skipped -> serves plain hello.txt)
    {
      let (ctx, server, _m) = run_policy(&root, DotfilesPolicy::Ignore, false).await;
      for path in ["/leak-env.txt", "/leak-token.txt", "/public-secret", "/public-secret/", "/public-secret/token", "/sub/"] {
        let r = send(&server, TestRequest::get(path)).await;
        assert_eq!(r.status, 404, "Ignore must return 404 for {path}");
        assert!(!r.text().contains("SECRET"));
      }
      let pre = send(&server, TestRequest::get("/hello.txt").header("accept-encoding", "gzip")).await;
      assert_eq!((pre.status, pre.header("content-encoding"), pre.body.as_slice()), (200, None, &b"PLAIN_HELLO"[..]));
      ctx.fiber().dispose().await.unwrap();
    }

    // 3. Ignore (fallthrough=true -> falls through to downstream route)
    {
      let (ctx, server, _m) = run_policy(&root, DotfilesPolicy::Ignore, true).await;
      for path in ["/leak-env.txt", "/leak-token.txt", "/public-secret/token", "/sub/"] {
        let r = send(&server, TestRequest::get(path)).await;
        assert_eq!((r.status, r.text().as_str()), (200, "fell-through"));
      }
      ctx.fiber().dispose().await.unwrap();
    }

    // 4. Allow -> serves all dotfile targets normally
    {
      let (ctx, server, _m) = run_policy(&root, DotfilesPolicy::Allow, false).await;
      for (path, expected) in [("/leak-env.txt", &b"ENV_SECRET"[..]), ("/leak-token.txt", b"TOKEN_SECRET"), ("/public-secret/", b"SECRET_INDEX"), ("/sub/", b"ENV_SECRET")] {
        let r = send(&server, TestRequest::get(path)).await;
        assert_eq!((r.status, r.body.as_slice()), (200, expected), "path={path}");
      }
      let pre = send(&server, TestRequest::get("/hello.txt").header("accept-encoding", "gzip")).await;
      assert_eq!((pre.status, pre.header("content-encoding").as_deref(), pre.body.as_slice()), (200, Some("gzip"), &b"HIDDEN_GZ_SECRET"[..]));
      ctx.fiber().dispose().await.unwrap();
    }
  }

  #[tokio::test]
  async fn static_files_cached_root_policy_precompressed_redirects_spa_and_symlinks() {
    let tmp = TempDirGuard::new("cordis-static-cache");
    let base = tmp.path();
    let root = base.join("root");
    write_files(
      base,
      &[
        ("outside.txt", b"OUTSIDE_SECRET"),
        ("outside-dir/index.html", b"OUTSIDE_DIR_INDEX"),
        ("root/index.html", b"<h1>spa-root</h1>"),
        ("root/index.html.br", b"BR_INDEX"),
        ("root/app.js", b"console.log('raw');"),
        ("root/app.js.br", b"BR_APP_JS"),
        ("root/app.js.gz", b"GZ_APP_JS"),
        ("root/hello.txt", b"HELLO_IN_ROOT"),
        ("root/docs/index.html", b"<h1>docs-raw</h1>"),
        ("root/docs/index.html.br", b"BR_DOCS_INDEX"),
      ],
    );
    #[cfg(unix)]
    {
      std::os::unix::fs::symlink(root.join("hello.txt"), root.join("in_root_link.txt")).unwrap();
      std::os::unix::fs::symlink(base.join("outside.txt"), root.join("escape_file.txt")).unwrap();
      std::os::unix::fs::symlink(base.join("outside-dir"), root.join("escape_dir")).unwrap();
    }

    let hooked = Arc::new(HookedLocalFs::new().with_root_dir(&root).fail_first_root_realpath());
    let (ctx, server, _m) = mount_static(&root, Arc::clone(&hooked) as Arc<dyn cordis_fs::FsProvider>, no_comp(), |c| {
      c.precompressed = true;
      c.redirect = true;
      c.spa_fallback = Some("index.html".into());
      c.fallthrough = false;
    })
    .await;

    assert_eq!((send(&server, TestRequest::get("/app.js")).await.status, hooked.root_realpath_calls()), (500, 1));

    let r_raw = send(&server, TestRequest::get("/app.js").header("accept-encoding", "identity")).await;
    assert_eq!((r_raw.status, r_raw.body(), r_raw.header("content-encoding")), (200, &b"console.log('raw');"[..], None));
    let js_ct = r_raw.header("content-type").unwrap();
    assert!(js_ct.contains("javascript"), "expected JS content-type, got {js_ct}");
    assert_eq!(hooked.root_realpath_calls(), 2);

    let r_br = send(&server, TestRequest::get("/app.js").header("accept-encoding", "gzip, br")).await;
    assert_eq!((r_br.status, r_br.body(), r_br.header("content-encoding").as_deref(), r_br.header("content-type").as_deref()), (200, &b"BR_APP_JS"[..], Some("br"), Some(js_ct.as_str())));
    assert!(r_br.header("vary").is_some_and(|v| v.to_ascii_lowercase().contains("accept-encoding")));

    let r_gz = send(&server, TestRequest::get("/app.js").header("accept-encoding", "gzip")).await;
    assert_eq!((r_gz.status, r_gz.body(), r_gz.header("content-encoding").as_deref(), r_gz.header("content-type").as_deref()), (200, &b"GZ_APP_JS"[..], Some("gzip"), Some(js_ct.as_str())));

    let r_dir = send(&server, TestRequest::get("/docs?tab=api")).await;
    assert_eq!((r_dir.status, r_dir.header("location").as_deref()), (301, Some("/docs/?tab=api")));

    for (path, expected_body) in [("/docs/", &b"BR_DOCS_INDEX"[..]), ("/dashboard/settings", b"BR_INDEX")] {
      let r = send(&server, TestRequest::get(path).header("accept-encoding", "br")).await;
      assert_eq!((r.status, r.body(), r.header("content-encoding").as_deref()), (200, expected_body, Some("br")));
      assert!(r.header("content-type").is_some_and(|ct| ct.contains("text/html")));
    }

    #[cfg(unix)]
    {
      let r_in = send(&server, TestRequest::get("/in_root_link.txt")).await;
      assert_eq!((r_in.status, r_in.body()), (200, &b"HELLO_IN_ROOT"[..]));
      let r_esc_file = send(&server, TestRequest::get("/escape_file.txt")).await;
      assert_eq!(r_esc_file.status, 403);
      assert!(!r_esc_file.text().contains("OUTSIDE_SECRET"));
      let r_esc_dir = send(&server, TestRequest::get("/escape_dir")).await;
      assert_eq!((r_esc_dir.status, r_esc_dir.header("location")), (403, None));
    }

    assert_eq!(hooked.root_realpath_calls(), 2, "root realpath should only run once on failed init and once on cached init");
    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn static_files_staged_resolution_bounds_candidates_and_prunes_spa_fallback() {
    let tmp = TempDirGuard::new("cordis-static-batch-count");
    let base = tmp.path();
    let root = base.join("root");
    write_files(
      base,
      &[
        ("outside.txt", b"OUTSIDE"),
        ("root/index.html", b"<h1>spa</h1>"),
        ("root/index.html.br", b"BR_SPA"),
        ("root/app.js", b"console.log('raw');"),
        ("root/app.js.br", b"BR_JS"),
        ("root/about.html", b"<h1>about</h1>"),
        ("root/docs/index.html", b"<h1>docs</h1>"),
        ("root/docs/index.html.br", b"BR_DOCS"),
      ],
    );
    #[cfg(unix)]
    std::os::unix::fs::symlink(base.join("outside.txt"), root.join("escape.txt")).unwrap();

    let hooked = Arc::new(HookedLocalFs::new());
    let (ctx, server, _m) = mount_static(&root, Arc::clone(&hooked) as Arc<dyn cordis_fs::FsProvider>, no_comp(), |c| {
      c.precompressed = true;
      c.redirect = true;
      c.extensions = vec!["html".into()];
      c.spa_fallback = Some("index.html".into());
      c.fallthrough = false;
    })
    .await;

    hooked.clear_batches();
    let resp = send(&server, TestRequest::get("/app.js").header("accept-encoding", "identity")).await;
    assert_eq!((resp.status, resp.body()), (200, &b"console.log('raw');"[..]));
    let rec = hooked.resolve_batches();
    assert_eq!((rec.len(), rec[0].len(), hooked.resolve_and_stat_calls()), (1, 1, 0));

    hooked.clear_batches();
    let resp = send(&server, TestRequest::get("/app.js").header("accept-encoding", "br, gzip")).await;
    assert_eq!((resp.status, resp.body()), (200, &b"BR_JS"[..]));
    let rec = hooked.resolve_batches();
    assert!(rec.len() == 1 && rec[0].len() <= 3 && hooked.resolve_and_stat_calls() == 0);

    hooked.clear_batches();
    assert_eq!(send(&server, TestRequest::get("/docs").header("accept-encoding", "br")).await.status, 301);
    let rec = hooked.resolve_batches();
    assert_eq!((rec.len(), hooked.resolve_and_stat_calls()), (1, 0));
    assert!(rec.iter().flatten().all(|u| !u.contains("index.html") && !u.contains(".html")));

    for (path, ae, body) in [("/docs/", "br", &b"BR_DOCS"[..]), ("/about", "identity", b"<h1>about</h1>")] {
      hooked.clear_batches();
      let r = send(&server, TestRequest::get(path).header("accept-encoding", ae)).await;
      assert_eq!((r.status, r.body(), hooked.resolve_and_stat_calls()), (200, body, 0));
    }

    hooked.clear_batches();
    let resp = send(&server, TestRequest::get("/dashboard/deep/route").header("accept-encoding", "br")).await;
    assert_eq!((resp.status, resp.body(), hooked.resolve_and_stat_calls()), (200, &b"BR_SPA"[..], 0));
    let all_urls: Vec<String> = hooked.resolve_batches().into_iter().flatten().collect();
    assert!(all_urls.iter().any(|u| u.ends_with("/index.html.br") || u.ends_with("/index.html")));
    assert!(all_urls.iter().all(|u| !u.contains("/index.html/index.html") && !u.contains("/index.html.html")));

    #[cfg(unix)]
    {
      hooked.clear_batches();
      assert_eq!(send(&server, TestRequest::get("/escape.txt").header("accept-encoding", "br")).await.status, 403);
      let rec = hooked.resolve_batches();
      assert_eq!((rec.len(), hooked.resolve_and_stat_calls()), (1, 0));
      assert!(rec.iter().flatten().all(|u| !u.contains("index.html") && !u.contains(".html")));
    }

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn static_files_localfs_path_traversal_null_bytes_backslashes_and_double_encoding() {
    let tmp = TempDirGuard::new("cordis-static-traversal");
    let root = tmp.path().join("root");
    write_files(tmp.path(), &[("outside.txt", b"OUTSIDE_SECRET"), ("root/hello.txt", b"HELLO_INSIDE"), ("root/sub/index.html", b"<h1>sub</h1>")]);
    let root_url = url::Url::from_directory_path(&root).unwrap().to_string();

    let ctx = Context::new();
    let fs = Fs::new();
    let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
    ctx.provide(Arc::new(fs)).unwrap();
    let server = start_server(&ctx, ServerConfig::default()).await;
    let confined_ctx = ctx.intercept::<Fs>(FsIntercept::allow(root_url, FsPermissionSet::READ));
    static_files::register(&confined_ctx, StaticConfig { root: root.to_string_lossy().into_owned(), fallthrough: false, ..StaticConfig::default() }).unwrap();

    let ok = send(&server, TestRequest::get("/hello.txt")).await;
    assert_eq!((ok.status, ok.text().as_str()), (200, "HELLO_INSIDE"));

    for path in [
      "/hello.txt%00.html", "/%00", "/sub/%00/index.html", "/..%00/outside.txt", "/hello.txt%00", "/..\\outside.txt", "/sub\\..\\..\\outside.txt", "/..%5coutside.txt", "/..%5Coutside.txt",
      "/%2e%2e%5coutside.txt", "/sub/%2e%2e%5C%2e%2e%5Coutside.txt",
    ] {
      let r = send(&server, TestRequest::get(path)).await;
      assert_eq!(r.status, 400, "path {path:?} must return 400");
      assert!(!r.text().contains("OUTSIDE_SECRET") && !r.text().contains("HELLO_INSIDE"));
    }

    for path in ["/%252e%252e/outside.txt", "/%252e%252e%252foutside.txt", "/sub/%252e%252e/%252e%252e/outside.txt", "/%252e%252e%255coutside.txt"] {
      let r = send(&server, TestRequest::get(path)).await;
      assert!(matches!(r.status, 400 | 403 | 404), "double-encoded {path:?} returned {}", r.status);
      assert!(!r.text().contains("OUTSIDE_SECRET"));
    }

    ctx.fiber().dispose().await.unwrap();
  }

  #[cfg(unix)]
  #[tokio::test]
  async fn static_files_localfs_toctou_symlink_swap_never_leaks_outside_file() {
    let tmp = TempDirGuard::new("cordis-static-toctou");
    let root = tmp.path().join("root");
    let outside = tmp.path().join("outside.txt");
    write_files(tmp.path(), &[("outside.txt", b"OUTSIDE_SECRET_TOCTOU"), ("root/swap.txt", b"INSIDE_SAFE_PAYLOAD"), ("root/.safe-src", b"INSIDE_SAFE_PAYLOAD")]);
    let root_url = url::Url::from_directory_path(&root).unwrap().to_string();

    let ctx = Context::new();
    let fs = Fs::new();
    let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
    ctx.provide(Arc::new(fs)).unwrap();
    let server = start_server(&ctx, ServerConfig::default()).await;
    let confined_ctx = ctx.intercept::<Fs>(FsIntercept::allow(root_url, FsPermissionSet::READ));
    static_files::register(&confined_ctx, StaticConfig { root: root.to_string_lossy().into_owned(), fallthrough: false, ..StaticConfig::default() }).unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_swapper = Arc::clone(&stop);
    let (root_swap, safe_src) = (root.clone(), root.join(".safe-src"));
    let swapper = std::thread::spawn(move || {
      let (tmp_link, tmp_file, dst) = (root_swap.join(".tmp-link"), root_swap.join(".tmp-file"), root_swap.join("swap.txt"));
      let (mut iter, mut swaps) = (0u64, 0u64);
      while !stop_swapper.load(Ordering::Acquire) {
        let ok = if iter.is_multiple_of(2) {
          let _ = std::fs::remove_file(&tmp_link);
          std::os::unix::fs::symlink(&outside, &tmp_link).is_ok() && std::fs::rename(&tmp_link, &dst).is_ok()
        } else {
          let _ = std::fs::remove_file(&tmp_file);
          std::fs::hard_link(&safe_src, &tmp_file).is_ok() && std::fs::rename(&tmp_file, &dst).is_ok()
        };
        swaps += u64::from(ok);
        iter = iter.wrapping_add(1);
      }
      swaps
    });

    let (mut saw_safe, mut saw_rejected) = (0usize, 0usize);
    for _ in 0..8 {
      let responses = join_all((0..120).map(|_| {
        let srv = server.clone();
        async move { send(&srv, TestRequest::get("/swap.txt")).await }
      }))
      .await;
      for resp in responses {
        let body = resp.text();
        assert!(!body.contains("OUTSIDE_SECRET_TOCTOU"), "TOCTOU leak! status={}, body={body:?}", resp.status);
        match resp.status {
          200 => {
            assert_eq!(body, "INSIDE_SAFE_PAYLOAD");
            saw_safe += 1;
          }
          403 | 404 => saw_rejected += 1,
          other => panic!("unexpected status {other} during TOCTOU symlink-swap test"),
        }
      }
      if saw_safe > 0 && saw_rejected > 0 {
        break;
      }
    }

    stop.store(true, Ordering::Release);
    let swaps = swapper.join().expect("swapper thread joined");
    assert!(swaps > 0 && saw_safe > 0 && saw_rejected > 0, "swaps={swaps}, saw_safe={saw_safe}, saw_rejected={saw_rejected}");

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn static_files_exclude_blocks_unnormalized_paths_fallbacks_index_precompressed_and_symlinks() {
    let tmp = TempDirGuard::new("cordis-static-exclude");
    let root = tmp.path().join("root");
    write_files(
      &root,
      &[
        ("secret.txt", b"ROOT_SECRET"),
        ("secret.txt.gz", b"ROOT_SECRET_GZ"),
        ("secret.txt.br", b"ROOT_SECRET_BR"),
        ("nested/hidden.txt", b"NESTED_SECRET"),
        ("docs/index.html", b"EXCLUDED_INDEX"),
        ("docs/index.html.gz", b"EXCLUDED_INDEX_GZ"),
        ("private.html", b"EXCLUDED_EXT_HTML"),
        ("private.html.br", b"EXCLUDED_EXT_HTML_BR"),
        ("public.txt", b"PUBLIC_PLAIN"),
        ("public.txt.gz", b"EXCLUDED_PRECOMP_GZ"),
        ("public.txt.br", b"EXCLUDED_PRECOMP_BR"),
        ("onlycomp.txt.gz", b"ONLYCOMP_GZ_SECRET"),
        ("onlycomp.txt.br", b"ONLYCOMP_BR_SECRET"),
        ("secret_dir/index.html", b"SECRET_DIR_INDEX"),
      ],
    );
    #[cfg(unix)]
    {
      std::os::unix::fs::symlink(root.join("secret.txt"), root.join("alias.txt")).unwrap();
      std::os::unix::fs::symlink(root.join("secret_dir"), root.join("public_dir_link")).unwrap();
    }

    let (ctx, server, _m) = mount_static(&root, Arc::new(LocalFs::new()), no_comp(), |c| {
      c.index = vec!["index.html".into()];
      c.extensions = vec!["html".into()];
      c.precompressed = true;
      c.redirect = false;
      c.fallthrough = false;
      c.exclude = vec!["secret.txt".into(), "nested/hidden.txt".into(), "docs/index.html".into(), "private.html".into(), "*.gz".into(), "*.br".into(), "secret_dir/**".into()];
    })
    .await;

    let ok = send(&server, TestRequest::get("/public.txt")).await;
    assert_eq!((ok.status, ok.text().as_str()), (200, "PUBLIC_PLAIN"));

    for path in ["/secret.txt", "/./secret.txt", "//secret.txt", "/././secret.txt", "/secret.txt/", "/nested//hidden.txt", "/nested/./hidden.txt", "//nested//./hidden.txt"] {
      let r = send(&server, TestRequest::get(path)).await;
      assert_eq!(r.status, 404, "path={path:?}");
      assert!(!r.text().contains("SECRET"));
    }
    for enc in ["gzip", "br", "br, gzip"] {
      for path in ["/secret.txt", "/./secret.txt", "//secret.txt"] {
        let r = send(&server, TestRequest::get(path).header("accept-encoding", enc)).await;
        assert_eq!(r.status, 404, "path={path:?} enc={enc:?}");
        assert!(!r.text().contains("SECRET"));
      }
      let pub_r = send(&server, TestRequest::get("/public.txt").header("accept-encoding", enc)).await;
      assert_eq!((pub_r.status, pub_r.header("content-encoding"), pub_r.text().as_str()), (200, None, "PUBLIC_PLAIN"));
      let only = send(&server, TestRequest::get("/onlycomp.txt").header("accept-encoding", enc)).await;
      assert_eq!(only.status, 404);
      assert!(!only.text().contains("ONLYCOMP"));
    }
    for path in ["/docs", "/docs/", "/./docs/", "//docs/", "/private", "/./private", "//private"] {
      let r = send(&server, TestRequest::get(path).header("accept-encoding", "gzip, br")).await;
      assert_eq!(r.status, 404, "path={path:?}");
      assert!(!r.text().contains("EXCLUDED_"));
    }
    #[cfg(unix)]
    for path in ["/alias.txt", "/public_dir_link/"] {
      let r = send(&server, TestRequest::get(path)).await;
      assert_eq!(r.status, 404, "symlink path={path:?}");
      assert!(!r.text().contains("SECRET"));
    }

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn static_files_rejects_malformed_percent_encoding_and_lenient_decoder_preserves_literals() {
    assert!(matches!(decode_percent_lenient("plain-ascii"), std::borrow::Cow::Borrowed("plain-ascii")));
    assert!(matches!(decode_percent_lenient("bad%"), std::borrow::Cow::Borrowed("bad%")));
    assert!(matches!(decode_percent_lenient("bad%2"), std::borrow::Cow::Borrowed("bad%2")));
    assert!(matches!(decode_percent_lenient("bad%ZZ"), std::borrow::Cow::Borrowed("bad%ZZ")));
    for (input, expected) in [("hello%20world", "hello world"), ("a+b%20c&d=e", "a+b c&d=e"), ("caf%C3%A9%20%f0%9f%9a%80", "café 🚀"), ("bad%2gok%21", "bad%2gok!"), ("raw%FFend", "raw\u{FFFD}end")]
    {
      assert_eq!(decode_percent_lenient(input), expected);
    }

    let tmp = TempDirGuard::new("cordis-percent-test");
    write_files(tmp.path(), &[("hello world.txt", b"valid-percent")]);
    let ctx = Context::new();
    let fs = Fs::new();
    let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
    ctx.provide(Arc::new(fs)).unwrap();
    let server = start_server(&ctx, ServerConfig::default()).await;

    let handle = static_files::register(&ctx, StaticConfig { root: tmp.path().to_string_lossy().into_owned(), fallthrough: false, ..StaticConfig::default() }).unwrap();
    let ok = send(&server, TestRequest::get("/hello%20world.txt")).await;
    assert_eq!((ok.status(), ok.body()), (200, &b"valid-percent"[..]));
    for bad in ["/%2", "/%ZZ", "/hello%2gworld.txt", "/%FF"] {
      assert_eq!(send(&server, TestRequest::get(bad)).await.status(), 400, "bad={bad}");
    }

    handle.dispose();
    static_files::register(&ctx, StaticConfig { root: tmp.path().to_string_lossy().into_owned(), fallthrough: true, ..StaticConfig::default() }).unwrap();
    server
      .get_async(&ctx, "/*rest", |_, res| async move {
        res.text("fell-through");
        Ok(())
      })
      .unwrap();

    let ft = send(&server, TestRequest::get("/%FF")).await;
    assert_eq!((ft.status(), ft.text().as_str()), (200, "fell-through"));
    assert_eq!(send(&server, TestRequest::get("/%ZZ")).await.status(), 400);

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn static_files_precompressed_respects_q_values_and_q_zero() {
    let app = StaticApp::with_opts(
      "cordis-static-qval",
      &[("app.js", b"RAW_JS"), ("app.js.br", b"BR_JS"), ("app.js.gz", b"GZ_JS"), ("only_br.js", b"RAW_ONLY_BR"), ("only_br.js.br", b"BR_ONLY")],
      Arc::new(LocalFs::new()),
      no_comp(),
      |c| {
        c.precompressed = true;
        c.fallthrough = false;
      },
    )
    .await;

    for (path, ae, expected_enc, expected_body) in [
      ("/app.js", "br;q=0, gzip;q=1", Some("gzip"), &b"GZ_JS"[..]),
      ("/app.js", "br;q=0, gzip;q=0", None, b"RAW_JS"),
      ("/app.js", "br;q=0.5, gzip;q=1", Some("gzip"), b"GZ_JS"),
      ("/only_br.js", "br;q=0.5, gzip;q=1", Some("br"), b"BR_ONLY"),
    ] {
      let r = send(&app.server, TestRequest::get(path).header("accept-encoding", ae)).await;
      assert_eq!((r.status, r.header("content-encoding").as_deref(), r.body()), (200, expected_enc, expected_body), "path={path} ae={ae}");
    }

    app.dispose().await;
  }

  #[tokio::test]
  async fn static_files_spa_fallback_probes_index_for_directory_without_trailing_slash() {
    let tmp = TempDirGuard::new("cordis-static-spa-dir");
    write_files(tmp.path(), &[("index.html", b"<h1>root-spa</h1>"), ("app/index.html", b"<h1>app-spa</h1>")]);
    std::fs::create_dir_all(tmp.path().join("empty")).unwrap();

    for (spa, paths, expected_status, expected_body) in
      [("/app", &["/app/missing", "/other/missing"][..], 200, &b"<h1>app-spa</h1>"[..]), ("", &["/app/missing"][..], 200, b"<h1>root-spa</h1>"), ("/empty", &["/app/missing"][..], 404, b"")]
    {
      let (ctx, server, _m) = mount_static(tmp.path(), Arc::new(LocalFs::new()), no_comp(), |c| {
        c.index = vec!["index.html".into()];
        c.spa_fallback = Some(spa.into());
        c.fallthrough = false;
      })
      .await;
      for &path in paths {
        let r = send(&server, TestRequest::get(path)).await;
        assert_eq!(r.status, expected_status, "spa={spa:?} path={path}");
        if expected_status == 200 {
          assert_eq!(r.body(), expected_body);
        }
      }
      ctx.fiber().dispose().await.unwrap();
    }
  }

  #[tokio::test]
  async fn static_files_precompressed_304_emits_vary_and_encoding_scoped_etags() {
    let tmp = TempDirGuard::new("cordis-static-precomp-304");
    let dir = tmp.path();
    write_files(dir, &[("app.js", b"raw-bytes!"), ("app.js.br", b"br--bytes!"), ("app.js.gz", b"gz--bytes!"), ("plain.txt", b"plain-only")]);
    let fixed_mtime = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
    for name in ["app.js", "app.js.br", "app.js.gz"] {
      std::fs::File::options().write(true).open(dir.join(name)).unwrap().set_modified(fixed_mtime).unwrap();
    }

    let (ctx, server, _m) = mount_static(dir, Arc::new(LocalFs::new()), no_comp(), |c| {
      c.precompressed = true;
      c.fallthrough = false;
    })
    .await;

    let br200 = send(&server, TestRequest::get("/app.js").header("accept-encoding", "br")).await;
    assert_eq!((br200.status, br200.body(), br200.header("content-encoding").as_deref(), br200.header("vary").as_deref()), (200, &b"br--bytes!"[..], Some("br"), Some("Accept-Encoding")));
    let br_etag = br200.header("etag").unwrap();
    assert!(br_etag.ends_with("-br\""), "br_etag={br_etag}");

    let br304 = send(&server, TestRequest::get("/app.js").header("accept-encoding", "br").header("if-none-match", &br_etag)).await;
    assert_eq!(
      (br304.status, br304.body().is_empty(), br304.header("content-encoding").as_deref(), br304.header("vary").as_deref(), br304.header("etag").as_deref()),
      (304, true, Some("br"), Some("Accept-Encoding"), Some(br_etag.as_str()))
    );

    let br206 = send(&server, TestRequest::get("/app.js").header("accept-encoding", "br").header("range", "bytes=0-3")).await;
    assert_eq!((br206.status, br206.body(), br206.header("content-encoding").as_deref(), br206.header("vary").as_deref()), (206, &b"br--"[..], Some("br"), Some("Accept-Encoding")));

    let raw200 = send(&server, TestRequest::get("/app.js")).await;
    assert_eq!((raw200.status, raw200.body(), raw200.header("content-encoding"), raw200.header("vary").as_deref()), (200, &b"raw-bytes!"[..], None, Some("Accept-Encoding")));
    let raw_etag = raw200.header("etag").unwrap();
    assert_ne!(raw_etag, br_etag);

    let raw304 = send(&server, TestRequest::get("/app.js").header("if-none-match", &raw_etag)).await;
    assert_eq!((raw304.status, raw304.header("content-encoding"), raw304.header("vary").as_deref()), (304, None, Some("Accept-Encoding")));

    let cross = send(&server, TestRequest::get("/app.js").header("accept-encoding", "br").header("if-none-match", &raw_etag)).await;
    assert_eq!((cross.status, cross.header("content-encoding").as_deref(), cross.body()), (200, Some("br"), &b"br--bytes!"[..]));

    let gz200 = send(&server, TestRequest::get("/app.js").header("accept-encoding", "gzip")).await;
    let gz_etag = gz200.header("etag").unwrap();
    assert!(gz200.status == 200 && gz_etag.ends_with("-gzip\"") && gz_etag != br_etag && gz_etag != raw_etag);

    let plain200 = send(&server, TestRequest::get("/plain.txt")).await;
    assert_eq!((plain200.status, plain200.header("vary").as_deref()), (200, Some("Accept-Encoding")));
    let plain304 = send(&server, TestRequest::get("/plain.txt").header("if-none-match", plain200.header("etag").unwrap())).await;
    assert_eq!((plain304.status, plain304.header("vary").as_deref()), (304, Some("Accept-Encoding")));
    ctx.fiber().dispose().await.unwrap();

    for custom_vary in ["Accept-Encoding", "*"] {
      let (ctx, server, _m) = mount_static(dir, Arc::new(LocalFs::new()), no_comp(), |c| {
        c.precompressed = true;
        c.fallthrough = false;
        c.headers.insert("vary".into(), custom_vary.into());
      })
      .await;
      let r200 = send(&server, TestRequest::get("/app.js").header("accept-encoding", "br")).await;
      assert_eq!((r200.status, r200.header("vary").as_deref()), (200, Some(custom_vary)));
      let r304 = send(&server, TestRequest::get("/app.js").header("accept-encoding", "br").header("if-none-match", r200.header("etag").unwrap())).await;
      assert_eq!((r304.status, r304.header("vary").as_deref()), (304, Some(custom_vary)));
      ctx.fiber().dispose().await.unwrap();
    }
  }

  #[tokio::test]
  async fn static_files_inlines_small_bodies_streams_large_bodies_and_handles_head_range_exclude() {
    use cordis_server::{BodyLimit, FinalizedBody, Headers, Request};

    let small = b"small-static-payload".to_vec();
    let large = vec![b'L'; 300 * 1024];
    let secret = b"excluded-secret".to_vec();
    let app = StaticApp::with_opts("cordis-static-inline-vs-stream", &[("small.txt", &small), ("large.bin", &large), ("private/secret.txt", &secret)], Arc::new(LocalFs::new()), no_comp(), |c| {
      c.exclude = vec!["private/**".into()];
      c.fallthrough = false;
    })
    .await;

    // Small file must be returned inline as FinalizedBody::Bytes (not boxed as a Stream).
    let small_resp = app.server.inject(Request::new("GET", "/small.txt", Headers::new(), None, BodyLimit::default())).await;
    assert_eq!(small_resp.status, 200);
    match small_resp.body {
      FinalizedBody::Bytes(b) => assert_eq!(b.as_ref(), small.as_slice()),
      _ => panic!("expected small static file to be inlined as FinalizedBody::Bytes"),
    }

    // Large file (> 256 KiB LocalFs read chunk) must be streamed as FinalizedBody::Stream with exact content_length.
    let large_resp = app.server.inject(Request::new("GET", "/large.bin", Headers::new(), None, BodyLimit::default())).await;
    assert_eq!(large_resp.status, 200);
    match large_resp.body {
      FinalizedBody::Stream { stream, content_length } => {
        assert_eq!(content_length, Some(large.len() as u64));
        let got = collect_stream(stream.into_inner().unwrap()).await;
        assert_eq!(got, large);
      }
      _ => panic!("expected large static file to use FinalizedBody::Stream"),
    }

    // Small range on large file must also be inlined as FinalizedBody::Bytes.
    let mut range_hdrs = Headers::new();
    range_hdrs.set("range", "bytes=0-15");
    let range_resp = app.server.inject(Request::new("GET", "/large.bin", range_hdrs, None, BodyLimit::default())).await;
    assert_eq!(range_resp.status, 206);
    assert_eq!(range_resp.headers.get("content-range").as_deref(), Some("bytes 0-15/307200"));
    match range_resp.body {
      FinalizedBody::Bytes(b) => assert_eq!(b.as_ref(), &large[..16]),
      _ => panic!("expected small byte range to be inlined as FinalizedBody::Bytes"),
    }

    // HEAD returns FinalizedBody::Head with content_length and empty wire body.
    let head_resp = app.server.inject(Request::new("HEAD", "/large.bin", Headers::new(), None, BodyLimit::default())).await;
    assert_eq!(head_resp.status, 200);
    assert!(matches!(head_resp.body, FinalizedBody::Head { content_length: Some(307_200) }));

    // Excluded path returns 404.
    let excl_resp = app.server.inject(Request::new("GET", "/private/secret.txt", Headers::new(), None, BodyLimit::default())).await;
    assert_eq!(excl_resp.status, 404);

    app.dispose().await;
  }

  #[tokio::test]
  async fn static_files_multi_range_fallback_and_if_range_validation() {
    use cordis_server::Headers;
    use cordis_server::http::{format_http_date, if_range_matches};
    use cordis_server::static_files::parse_single_byte_range;

    // parse_single_byte_range returns Ok(None) for multi-range, Err for malformed/unsatisfiable single ranges.
    assert_eq!(parse_single_byte_range("bytes=0-1, 4-5", 10), Ok(None));
    assert_eq!(parse_single_byte_range("bytes=0-1, 4-5", 0), Ok(None));
    assert_eq!(parse_single_byte_range("bytes=2-5", 10), Ok(Some((2, 5))));
    assert_eq!(parse_single_byte_range("bytes=0-0", 0), Err("range"));
    assert_eq!(parse_single_byte_range("bytes=99-100", 10), Err("range"));
    assert_eq!(parse_single_byte_range("bytes=abc", 10), Err("range"));

    // Direct if_range_matches strong ETag and HTTP-date checks.
    assert!(if_range_matches(&Headers::new(), Some("\"abc\""), Some(1_700_000_000_000)));
    let mut h_strong = Headers::new();
    h_strong.set("if-range", "\"abc\"");
    assert!(if_range_matches(&h_strong, Some("\"abc\""), None));
    assert!(!if_range_matches(&h_strong, Some("\"def\""), None));
    assert!(!if_range_matches(&h_strong, Some("W/\"abc\""), None));

    let mut h_weak = Headers::new();
    h_weak.set("if-range", "W/\"abc\"");
    assert!(!if_range_matches(&h_weak, Some("\"abc\""), None));
    assert!(!if_range_matches(&h_weak, Some("W/\"abc\""), None));

    let ts_secs = 1_700_000_000_u64;
    let ts_date = format_http_date(ts_secs).unwrap();
    let mut h_date = Headers::new();
    h_date.set("if-range", &ts_date);
    assert!(if_range_matches(&h_date, None, Some((ts_secs as i64) * 1000 + 456)));
    assert!(!if_range_matches(&h_date, None, Some(((ts_secs + 5) as i64) * 1000)));

    let mut h_bad = Headers::new();
    h_bad.set("if-range", "not-a-valid-date");
    assert!(!if_range_matches(&h_bad, Some("\"abc\""), Some((ts_secs as i64) * 1000)));

    // End-to-end static file serving checks.
    let app = StaticApp::with_opts("cordis-static-range-if-range", &[("hello.txt", b"0123456789"), ("empty.txt", b"")], Arc::new(LocalFs::new()), no_comp(), |c| {
      c.fallthrough = false;
    })
    .await;

    let full = send(&app.server, TestRequest::get("/hello.txt")).await;
    assert_eq!((full.status, full.body.as_slice()), (200, &b"0123456789"[..]));
    let last_modified = full.header("last-modified").expect("last-modified header");
    let weak_etag = full.header("etag").expect("etag header");
    assert!(weak_etag.starts_with("W/\""));

    // Multi-range falls back to 200 OK full file per RFC 9110.
    let multi = send(&app.server, TestRequest::get("/hello.txt").header("range", "bytes=0-1, 4-5")).await;
    assert_eq!((multi.status, multi.header("content-range"), multi.body.as_slice()), (200, None, &b"0123456789"[..]));

    // Empty file with single range still returns 416.
    let empty_416 = send(&app.server, TestRequest::get("/empty.txt").header("range", "bytes=0-0")).await;
    assert_eq!((empty_416.status, empty_416.header("content-range").as_deref()), (416, Some("bytes */0")));

    // Matching If-Range HTTP-date honors Range -> 206 Partial Content.
    let match_date = send(&app.server, TestRequest::get("/hello.txt").header("range", "bytes=2-5").header("if-range", &last_modified)).await;
    assert_eq!((match_date.status, match_date.header("content-range").as_deref(), match_date.body.as_slice()), (206, Some("bytes 2-5/10"), &b"2345"[..]));

    // Stale If-Range HTTP-date falls back to 200 OK full file.
    let stale_date = send(&app.server, TestRequest::get("/hello.txt").header("range", "bytes=2-5").header("if-range", "Wed, 21 Oct 2015 07:28:00 GMT")).await;
    assert_eq!((stale_date.status, stale_date.header("content-range"), stale_date.body.as_slice()), (200, None, &b"0123456789"[..]));

    // Malformed If-Range falls back to 200 OK full file.
    let malformed_ir = send(&app.server, TestRequest::get("/hello.txt").header("range", "bytes=2-5").header("if-range", "not-a-date")).await;
    assert_eq!((malformed_ir.status, malformed_ir.header("content-range"), malformed_ir.body.as_slice()), (200, None, &b"0123456789"[..]));

    // Weak ETag in If-Range is rejected by strong comparison -> 200 OK full file.
    let weak_ir = send(&app.server, TestRequest::get("/hello.txt").header("range", "bytes=2-5").header("if-range", &weak_etag)).await;
    assert_eq!((weak_ir.status, weak_ir.header("content-range"), weak_ir.body.as_slice()), (200, None, &b"0123456789"[..]));

    // Stripped strong form against server's weak ETag also rejected -> 200 OK full file.
    let stripped = weak_etag.strip_prefix("W/").unwrap();
    let strong_vs_weak_ir = send(&app.server, TestRequest::get("/hello.txt").header("range", "bytes=2-5").header("if-range", stripped)).await;
    assert_eq!((strong_vs_weak_ir.status, strong_vs_weak_ir.header("content-range"), strong_vs_weak_ir.body.as_slice()), (200, None, &b"0123456789"[..]));

    app.dispose().await;
  }

  #[tokio::test]
  async fn static_files_modified_between_stat_and_read_preserves_framing() {
    use cordis_fs::{BoxFuture, Capabilities, FsProvider, FsResult, OpContext, ReadOptions, ReadResult, RealpathResult, ResolveAndStatResult, StatOptions, Stats, SupportedOps};
    use cordis_server::{BodyLimit, FinalizedBody, Headers, Request};
    use futures_util::StreamExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use url::Url;

    enum MutationMode {
      RewriteBeforeRead(Vec<u8>),
      StreamChunks(Vec<Vec<u8>>),
    }
    struct MutatingFs {
      inner: LocalFs,
      target: PathBuf,
      mode: MutationMode,
      fired: Arc<AtomicBool>,
    }
    impl FsProvider for MutatingFs {
      fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
      }
      fn supported_ops(&self) -> SupportedOps {
        self.inner.supported_ops()
      }
      fn read(&self, url: Url, opts: ReadOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<ReadResult>> {
        match &self.mode {
          MutationMode::RewriteBeforeRead(new_bytes) => {
            if !self.fired.swap(true, Ordering::SeqCst) {
              std::fs::write(&self.target, new_bytes).expect("mutate target file");
            }
            self.inner.read(url, opts, ctx)
          }
          MutationMode::StreamChunks(chunks) => {
            let chunks = chunks.clone();
            Box::pin(async move { Ok(ReadResult { stream: Box::pin(futures_util::stream::iter(chunks.into_iter().map(Ok))), version: None }) })
          }
        }
      }
      fn stat(&self, url: Url, follow: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
        self.inner.stat(url, follow, ctx)
      }
      fn realpath(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<RealpathResult>> {
        self.inner.realpath(url, ctx)
      }
      fn resolve_and_stat(&self, url: Url, follow: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<ResolveAndStatResult>> {
        self.inner.resolve_and_stat(url, follow, ctx)
      }
      fn resolve_and_stat_batch(&self, urls: &[Url], opts: StatOptions, ctx: &OpContext) -> BoxFuture<'_, Vec<FsResult<ResolveAndStatResult>>> {
        self.inner.resolve_and_stat_batch(urls, opts, ctx)
      }
    }

    async fn read_one_http_response(stream: &mut tokio::net::TcpStream) -> (u16, usize, Vec<u8>) {
      let mut buf = Vec::new();
      let mut tmp = [0u8; 4096];
      let head_end = loop {
        let n = stream.read(&mut tmp).await.expect("read response head");
        assert!(n > 0, "unexpected EOF reading headers");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
          break pos;
        }
      };
      let head = std::str::from_utf8(&buf[..head_end]).expect("utf8 head");
      let mut lines = head.split("\r\n");
      let status: u16 = lines.next().unwrap().split_whitespace().nth(1).unwrap().parse().unwrap();
      let cl: usize = lines.find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case("content-length")).and_then(|(_, v)| v.trim().parse().ok())).expect("content-length header");
      let mut body = buf[head_end + 4..].to_vec();
      while body.len() < cl {
        let n = stream.read(&mut tmp).await.expect("read response body");
        assert!(n > 0, "unexpected EOF after {} of {cl} bytes", body.len());
        body.extend_from_slice(&tmp[..n]);
      }
      assert_eq!(body.len(), cl, "extra bytes bled past Content-Length");
      (status, cl, body)
    }

    // 1 & 2: Small inline file shrunk or grown between stat and read -> retries and preserves keep-alive framing.
    for (name, initial, mutated) in [("shrunk", b"01234567890123456789".to_vec(), b"short".to_vec()), ("grown", b"small".to_vec(), b"grown-content-much-longer-1234".to_vec())] {
      let dir = crate::common::TempDirGuard::new(&format!("cordis-static-inline-{name}"));
      crate::common::write_files(dir.path(), &[("target.txt", &initial), ("stable.txt", b"keep-alive-ok")]);
      let provider =
        Arc::new(MutatingFs { inner: LocalFs::new(), target: dir.path().join("target.txt"), mode: MutationMode::RewriteBeforeRead(mutated.clone()), fired: Arc::new(AtomicBool::new(false)) });
      let (ctx, server, _m) = crate::common::mount_static(dir.path(), provider, no_comp(), |c| c.fallthrough = false).await;

      let port = server.port();
      let mut tcp = crate::common::connect_loopback(port).await;
      let req1 = format!("GET /target.txt HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: keep-alive\r\n\r\n");
      tcp.write_all(req1.as_bytes()).await.unwrap();
      let (st1, cl1, body1) = read_one_http_response(&mut tcp).await;
      assert_eq!((st1, cl1, body1), (200, mutated.len(), mutated), "inline {name} must match Content-Length");

      let req2 = format!("GET /stable.txt HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n");
      tcp.write_all(req2.as_bytes()).await.unwrap();
      let (st2, cl2, body2) = read_one_http_response(&mut tcp).await;
      assert_eq!((st2, cl2, body2.as_slice()), (200, 13, b"keep-alive-ok".as_slice()), "keep-alive after {name} must remain intact");
      ctx.fiber().dispose().await.unwrap();
    }

    // 3 & 4: Large streamed file (> 64 KiB) shrunk or grown mid-transfer -> stream aborts with error and never leaks mismatched bytes.
    for (name, second_chunk_len) in [("stream-shrunk", 50 * 1024usize), ("stream-grown", 250 * 1024usize)] {
      let initial = vec![b'S'; 300 * 1024];
      let chunks = vec![vec![b'S'; 100 * 1024], vec![b'M'; second_chunk_len]];
      let dir = crate::common::TempDirGuard::new(&format!("cordis-static-{name}"));
      crate::common::write_files(dir.path(), &[("large.bin", &initial)]);
      let provider = Arc::new(MutatingFs { inner: LocalFs::new(), target: dir.path().join("large.bin"), mode: MutationMode::StreamChunks(chunks.clone()), fired: Arc::new(AtomicBool::new(false)) });
      let (ctx, server, _m) = crate::common::mount_static(dir.path(), provider, no_comp(), |c| c.fallthrough = false).await;

      // inject() stream must yield an error and never emit more than declared content_length bytes.
      let resp = server.inject(Request::new("GET", "/large.bin", Headers::new(), None, BodyLimit::default())).await;
      assert_eq!(resp.status, 200);
      let FinalizedBody::Stream { mut stream, content_length } = resp.body else { panic!("expected streamed body for {name}") };
      assert_eq!(content_length, Some(initial.len() as u64));
      let s = stream.get_mut().unwrap();
      let (mut total, mut saw_err) = (0usize, false);
      while let Some(item) = s.next().await {
        match item {
          Ok(chunk) => total += chunk.len(),
          Err(_) => {
            saw_err = true;
            break;
          }
        }
      }
      assert!(saw_err, "{name}: expected stream error on mid-transfer size change");
      assert!(total <= initial.len(), "{name}: emitted {total} > declared {}", initial.len());

      // Verify over real TCP keep-alive that server closes connection rather than emitting extra bytes.
      let port = server.port();
      let mut tcp = crate::common::connect_loopback(port).await;
      let wire = format!("GET /large.bin HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: keep-alive\r\n\r\n");
      tcp.write_all(wire.as_bytes()).await.unwrap();
      let mut raw = Vec::new();
      let _ = tokio::time::timeout(Duration::from_secs(5), tcp.read_to_end(&mut raw)).await.expect("server must abort connection on stream error");
      let head_end = raw.windows(4).position(|w| w == b"\r\n\r\n").expect("response head present");
      let wire_body = &raw[head_end + 4..];
      assert!(wire_body.len() < initial.len(), "{name}: wire body ({}) must be aborted short of declared Content-Length ({})", wire_body.len(), initial.len());

      ctx.fiber().dispose().await.unwrap();
    }
  }

  #[tokio::test]
  async fn static_files_reconciles_concurrent_mutations_version_mismatch_head_and_ranges() {
    use cordis_fs::{BoxFuture, Capabilities, FsError, FsErrorCode, FsProvider, FsResult, OpContext, ReadOptions, ReadResult, RealpathResult, ResolveAndStatResult, StatOptions, Stats, SupportedOps};
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use url::Url;

    #[derive(Clone)]
    enum ReadAction {
      Overwrite(Vec<u8>),
      VersionMismatch,
    }

    struct ScriptedMutatingFs {
      inner: LocalFs,
      target_path: PathBuf,
      strip_version: AtomicBool,
      actions: Mutex<std::collections::VecDeque<ReadAction>>,
      read_calls: AtomicUsize,
    }

    impl ScriptedMutatingFs {
      fn new(target_path: PathBuf) -> Self {
        Self { inner: LocalFs::new(), target_path, strip_version: AtomicBool::new(false), actions: Mutex::new(std::collections::VecDeque::new()), read_calls: AtomicUsize::new(0) }
      }
      fn set_script(&self, strip_version: bool, actions: Vec<ReadAction>) {
        self.strip_version.store(strip_version, Ordering::SeqCst);
        self.read_calls.store(0, Ordering::SeqCst);
        *self.actions.lock().unwrap() = actions.into();
      }
      fn maybe_strip_version(&self, mut s: Stats) -> Stats {
        if self.strip_version.load(Ordering::SeqCst) {
          s.version = None;
        }
        s
      }
    }

    impl FsProvider for ScriptedMutatingFs {
      fn capabilities(&self) -> Capabilities {
        self.inner.capabilities()
      }
      fn supported_ops(&self) -> SupportedOps {
        self.inner.supported_ops()
      }
      fn read(&self, url: Url, opts: ReadOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<ReadResult>> {
        self.read_calls.fetch_add(1, Ordering::SeqCst);
        let action = self.actions.lock().unwrap().pop_front();
        match action {
          Some(ReadAction::VersionMismatch) => Box::pin(async move { Err(FsError::new(FsErrorCode::VersionMismatch, Some(url), "injected version mismatch")) }),
          Some(ReadAction::Overwrite(data)) => {
            std::fs::write(&self.target_path, data).expect("mutate fixture file");
            self.inner.read(url, opts, ctx)
          }
          None => self.inner.read(url, opts, ctx),
        }
      }
      fn stat(&self, url: Url, follow: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
        let fut = self.inner.stat(url, follow, ctx);
        Box::pin(async move { fut.await.map(|s| self.maybe_strip_version(s)) })
      }
      fn realpath(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<RealpathResult>> {
        self.inner.realpath(url, ctx)
      }
      fn resolve_and_stat(&self, url: Url, follow: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<ResolveAndStatResult>> {
        let fut = self.inner.resolve_and_stat(url, follow, ctx);
        Box::pin(async move {
          fut.await.map(|mut r| {
            r.stats = self.maybe_strip_version(r.stats);
            r
          })
        })
      }
      fn resolve_and_stat_batch(&self, urls: &[Url], opts: StatOptions, ctx: &OpContext) -> BoxFuture<'_, Vec<FsResult<ResolveAndStatResult>>> {
        let fut = self.inner.resolve_and_stat_batch(urls, opts, ctx);
        Box::pin(async move {
          fut
            .await
            .into_iter()
            .map(|res| {
              res.map(|mut r| {
                r.stats = self.maybe_strip_version(r.stats);
                r
              })
            })
            .collect()
        })
      }
    }

    let dir = TempDirGuard::new("cordis-static-framing-reconcile");
    let target = dir.path().join("data.txt");
    write_files(dir.path(), &[("data.txt", b"hello")]);
    let provider = Arc::new(ScriptedMutatingFs::new(target.clone()));
    let (ctx, server, _mount) = mount_static(dir.path(), provider.clone(), no_comp(), |c| {
      c.fallthrough = false;
    })
    .await;

    // 1. Concurrent file growth (with version=None to directly exercise read byte-count verification): retries and serves grown file.
    std::fs::write(&target, b"hello").unwrap();
    provider.set_script(true, vec![ReadAction::Overwrite(b"hello-grown-world".to_vec())]);
    let r = send(&server, TestRequest::get("/data.txt")).await;
    assert_eq!((r.status, r.header("content-length").as_deref(), r.body.as_slice()), (200, Some("17"), &b"hello-grown-world"[..]));
    assert!(provider.read_calls.load(Ordering::SeqCst) >= 2);

    // 2. Concurrent file growth with version enabled (if_match triggers VersionMismatch or read-length mismatch): retries and succeeds.
    std::fs::write(&target, b"short").unwrap();
    provider.set_script(false, vec![ReadAction::Overwrite(b"much-longer-content".to_vec())]);
    let r = send(&server, TestRequest::get("/data.txt")).await;
    assert_eq!((r.status, r.header("content-length").as_deref(), r.body.as_slice()), (200, Some("19"), &b"much-longer-content"[..]));

    // 3. Concurrent file shrinkage (version=None): retries and serves shrunk file with exact Content-Length.
    std::fs::write(&target, b"0123456789").unwrap();
    provider.set_script(true, vec![ReadAction::Overwrite(b"0123".to_vec())]);
    let r = send(&server, TestRequest::get("/data.txt")).await;
    assert_eq!((r.status, r.header("content-length").as_deref(), r.body.as_slice()), (200, Some("4"), &b"0123"[..]));

    // 4. Concurrent truncation to zero bytes (version=None): retries and serves empty body with Content-Length: 0.
    std::fs::write(&target, b"nonempty").unwrap();
    provider.set_script(true, vec![ReadAction::Overwrite(Vec::new())]);
    let r = send(&server, TestRequest::get("/data.txt")).await;
    assert_eq!((r.status, r.header("content-length").as_deref(), r.body.as_slice()), (200, Some("0"), &b""[..]));

    // 5. Explicit VersionMismatch retries and recovers within attempt budget.
    std::fs::write(&target, b"stable-body").unwrap();
    provider.set_script(false, vec![ReadAction::VersionMismatch, ReadAction::VersionMismatch]);
    let r = send(&server, TestRequest::get("/data.txt")).await;
    assert_eq!((r.status, r.header("content-length").as_deref(), r.body.as_slice()), (200, Some("11"), &b"stable-body"[..]));
    assert_eq!(provider.read_calls.load(Ordering::SeqCst), 3);

    // 6. Retry exhaustion on persistent VersionMismatch returns 500 internal error.
    provider.set_script(false, vec![ReadAction::VersionMismatch; 6]);
    let r = send(&server, TestRequest::get("/data.txt")).await;
    assert_eq!(r.status, 500);
    assert_eq!(provider.read_calls.load(Ordering::SeqCst), 5);

    // 7. Retry exhaustion on persistent concurrent growth returns 500 (never mismatched framing).
    std::fs::write(&target, b"a").unwrap();
    provider.set_script(
      true,
      vec![
        ReadAction::Overwrite(b"aa".to_vec()),
        ReadAction::Overwrite(b"aaa".to_vec()),
        ReadAction::Overwrite(b"aaaa".to_vec()),
        ReadAction::Overwrite(b"aaaaa".to_vec()),
        ReadAction::Overwrite(b"aaaaaa".to_vec()),
      ],
    );
    let r = send(&server, TestRequest::get("/data.txt")).await;
    assert_eq!(r.status, 500);

    // 8. HEAD request returns declared Content-Length without reading body.
    std::fs::write(&target, b"head-payload-123").unwrap();
    provider.set_script(false, vec![]);
    let r_head = send(&server, TestRequest::head("/data.txt")).await;
    assert_eq!((r_head.status, r_head.header("content-length").as_deref(), r_head.body.as_slice()), (200, Some("16"), &b""[..]));
    assert_eq!(provider.read_calls.load(Ordering::SeqCst), 0);

    // 9. Byte-range request with concurrent growth retries and keeps Content-Range & Content-Length consistent.
    std::fs::write(&target, b"0123456789").unwrap();
    provider.set_script(false, vec![ReadAction::Overwrite(b"ABCDEFGHIJKLMNOP".to_vec())]);
    let r_range = send(&server, TestRequest::get("/data.txt").header("range", "bytes=2-5")).await;
    assert_eq!(
      (r_range.status, r_range.header("content-range").as_deref(), r_range.header("content-length").as_deref(), r_range.body.as_slice()),
      (206, Some("bytes 2-5/16"), Some("4"), &b"CDEF"[..])
    );

    // 10. Byte-range request where file shrinks past range start retries and returns 416 with updated total size.
    std::fs::write(&target, b"0123456789").unwrap();
    provider.set_script(true, vec![ReadAction::Overwrite(b"ABCD".to_vec())]);
    let r_416 = send(&server, TestRequest::get("/data.txt").header("range", "bytes=6-9")).await;
    assert_eq!((r_416.status, r_416.header("content-range").as_deref()), (416, Some("bytes */4")));

    ctx.fiber().dispose().await.unwrap();
  }
}
