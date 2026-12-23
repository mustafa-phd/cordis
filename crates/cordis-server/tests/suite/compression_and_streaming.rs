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
use cordis_http::{HttpTlsConfig, build_rustls_client_config};
#[cfg(feature = "compression")]
use cordis_server::CompressionEncoding;
#[cfg(any(feature = "compression", feature = "tls"))]
use cordis_server::HttpResponseData;
#[cfg(feature = "tls")]
use cordis_server::ServerTlsConfig;
#[cfg(feature = "compression")]
use cordis_server::compression::BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD;
use cordis_server::http::{format_http_date, is_fresh};
#[cfg(feature = "tls")]
use cordis_server::sse::SSE_CONTENT_TYPE;
use cordis_server::sse::{SseEvent, SseKeepAlive};
use cordis_server::{BodyLimit, BoxNativeByteStream, CompressionConfig, ErrorFormat, FinalizedBody, Headers, NativeBytes, Request, RouteOptions, Server, ServerConfig, ServerError};
#[cfg(feature = "compression")]
use futures_util::Stream;
#[cfg(feature = "tls")]
use futures_util::future::join_all;
use futures_util::{StreamExt, stream};
#[cfg(feature = "tls")]
use ntex::SharedCfg;
#[cfg(feature = "tls")]
use ntex::client::Client;
#[cfg(feature = "tls")]
use ntex::http::{Method, Version};
#[cfg(feature = "tls")]
use ntex::tls::rustls::TlsConnector;
#[cfg(feature = "tls")]
use rcgen::{CertifiedKey, generate_simple_self_signed};
#[cfg(feature = "tls")]
use tokio::sync::Barrier;
use tokio::sync::{Notify, mpsc};

#[cfg(feature = "compression")]
use crate::common::decompress_all;
use crate::common::{TestRequest, send, start_server};

#[tokio::test]
async fn compression_sse_etag_security_headers_and_error_formats() {
  let ctx = Context::new();
  let cfg = ServerConfig { error_format: ErrorFormat::ProblemDetails, compression: CompressionConfig { enabled: true, threshold: 32, ..CompressionConfig::default() }, ..ServerConfig::default() };
  let server = start_server(&ctx, cfg).await;

  server
    .get(
      &ctx,
      "/compress",
      Arc::new(|_, res, _| {
        Box::pin(async move {
          res.set_header("etag", "\"abc\"").text("compressible-payload-".repeat(20));
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  server
    .get(
      &ctx,
      "/events",
      Arc::new(|_, res, _| {
        Box::pin(async move {
          let ev1 = SseEvent::new().event("ping")?.id("1")?.data("line1\nline2");
          res.sse(stream::iter(vec![Ok::<_, ServerError>(ev1)]));
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  server
    .get(
      &ctx,
      "/panic",
      Arc::new(|_, _, _| {
        Box::pin(async move {
          panic!("boom");
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  // Dynamic gzip compression + ETag weakening + Vary + security headers + request id
  let gz = send(&server, TestRequest::get("/compress").header("accept-encoding", "gzip")).await;
  assert_eq!(gz.status, 200);
  #[cfg(feature = "compression")]
  {
    assert_eq!(gz.headers().get("content-encoding").as_deref(), Some("gzip"));
    assert_eq!(gz.headers().get("etag").as_deref(), Some("W/\"abc\""));
    assert!(gz.headers().get("vary").unwrap_or_default().contains("Accept-Encoding"));
  }
  assert_eq!(gz.headers().get("x-content-type-options").as_deref(), Some("nosniff"));
  assert!(gz.headers().has("x-request-id"));

  // SSE stream (must not be compressed)
  let sse = send(&server, TestRequest::get("/events").header("accept-encoding", "gzip")).await;
  assert_eq!(sse.status, 200);
  assert!(sse.headers().get("content-encoding").is_none());
  assert_eq!(String::from_utf8_lossy(&sse.body), "event: ping\nid: 1\ndata: line1\ndata: line2\n\n");
  assert!(SseEvent::new().event("bad\nname").is_err());

  // Panic isolation + RFC 9457 ProblemDetails (must not leak raw panic payload)
  let pan = send(&server, TestRequest::get("/panic")).await;
  assert_eq!(pan.status, 500);
  assert_eq!(pan.headers().get("content-type").as_deref(), Some("application/problem+json"));
  let pan_body = String::from_utf8_lossy(&pan.body);
  assert!(pan_body.contains("Internal Server Error") && pan_body.contains("INTERNAL_ERROR"), "unexpected 500 body: {pan_body}");
  assert!(!pan_body.contains("boom"), "raw panic payload leaked into 500 response: {pan_body}");

  // Conditional freshness helper
  let mut hdrs = Headers::new();
  hdrs.set("if-none-match", "W/\"abc\"");
  assert!(is_fresh(&hdrs, Some("\"abc\""), None));
  assert!(format_http_date(0).as_deref() == Some("Thu, 01 Jan 1970 00:00:00 GMT"));

  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn sse_retry_comment_and_keepalive_heartbeats() {
  // Wire encoding for retry and comment
  let frame = SseEvent::new().comment("welcome").unwrap().retry(Duration::from_millis(2500)).event("update").unwrap().id("7").unwrap().data("hello").into_bytes();
  assert_eq!(&frame[..], b":welcome\nretry: 2500\nevent: update\nid: 7\ndata: hello\n\n");

  // Reject \r and \n in SseEvent::comment and SseKeepAlive::text
  assert!(SseEvent::new().comment("bad\ncomment").is_err());
  assert!(SseEvent::new().comment("bad\rcomment").is_err());
  assert!(SseKeepAlive::new().text("bad\nping").is_err());
  assert!(SseKeepAlive::new().text("bad\rping").is_err());

  let ctx = Context::new();
  let server = Server::start(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await.unwrap();

  // Round-trip SSE with retry + comment parsed via cordis-http
  server
    .get(
      &ctx,
      "/sse-basic",
      Arc::new(|_, res, _| {
        Box::pin(async move {
          let ev = SseEvent::new().comment("ignored-comment")?.retry(Duration::from_millis(3000)).event("tick")?.id("1")?.data("payload");
          res.sse(stream::iter([Ok::<_, ServerError>(ev)]));
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  // Keep-alive idle heartbeat emission + clean stream termination (Notify-gated, zero sleep)
  let send_second = Arc::new(Notify::new());
  let send_second_h = Arc::clone(&send_second);
  server
    .get(
      &ctx,
      "/sse-ka",
      Arc::new(move |_, res, _| {
        let gate = Arc::clone(&send_second_h);
        Box::pin(async move {
          let (tx, mut rx) = mpsc::channel::<Result<SseEvent, ServerError>>(4);
          tokio::spawn(async move {
            let _ = tx.send(Ok(SseEvent::new().data("first"))).await;
            gate.notified().await;
            let _ = tx.send(Ok(SseEvent::new().data("second"))).await;
          });
          let ka = SseKeepAlive::new().interval(Duration::from_millis(25)).text("hb")?;
          res.sse_with_keepalive(stream::poll_fn(move |cx| rx.poll_recv(cx)), ka);
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  // Timer reset on real events: Notify-paced events with 2s keep-alive emit zero heartbeats
  let next_reset_ev = Arc::new(Notify::new());
  let next_reset_ev_h = Arc::clone(&next_reset_ev);
  server
    .get(
      &ctx,
      "/sse-reset",
      Arc::new(move |_, res, _| {
        let gate = Arc::clone(&next_reset_ev_h);
        Box::pin(async move {
          let (tx, mut rx) = mpsc::channel::<Result<SseEvent, ServerError>>(4);
          tokio::spawn(async move {
            for i in 0..3 {
              gate.notified().await;
              let _ = tx.send(Ok(SseEvent::new().data(format!("e{i}")))).await;
            }
          });
          let ka = SseKeepAlive::new().interval(Duration::from_secs(2)).text("should-not-fire")?;
          res.sse_with_keepalive(stream::poll_fn(move |cx| rx.poll_recv(cx)), ka);
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  // Duration::ZERO delegates safely to Response::sse without panicking
  server
    .get(
      &ctx,
      "/sse-zero",
      Arc::new(|_, res, _| {
        Box::pin(async move {
          let ka = SseKeepAlive::new().interval(Duration::ZERO).event(SseEvent::new().data("unused"));
          res.sse_with_keepalive(stream::iter([Ok::<_, ServerError>(SseEvent::new().data("zero-ok"))]), ka);
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  // Verify live SSE response headers and wire format (retry, event, id, data, comment)
  let http = cordis_http::Http::register(&ctx, Default::default()).unwrap();
  let basic = http.get(format!("{}/sse-basic", server.public_url())).send().await.unwrap();
  assert_eq!(basic.status, 200);
  assert_eq!(basic.headers.get("content-type"), Some("text/event-stream"));
  assert_eq!(basic.headers.get("cache-control"), Some("no-cache"));
  let basic_text = basic.text().await.unwrap();
  assert_eq!(basic_text, ":ignored-comment\nretry: 3000\nevent: tick\nid: 1\ndata: payload\n\n");

  // Verify idle heartbeat frames appear between first and second events and stream terminates cleanly
  let mut ka_stream = tokio::net::TcpStream::connect(("127.0.0.1", server.port())).await.unwrap();
  tokio::io::AsyncWriteExt::write_all(&mut ka_stream, format!("GET /sse-ka HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", server.port()).as_bytes()).await.unwrap();
  let mut ka_raw = Vec::new();
  let mut ka_buf = [0u8; 1024];
  let mut released = false;
  tokio::time::timeout(Duration::from_secs(5), async {
    loop {
      let n = tokio::io::AsyncReadExt::read(&mut ka_stream, &mut ka_buf).await.unwrap();
      if n == 0 {
        break;
      }
      ka_raw.extend_from_slice(&ka_buf[..n]);
      if !released {
        let s = String::from_utf8_lossy(&ka_raw);
        if s.contains("data: first\n\n") && s.contains(":hb\n\n") {
          released = true;
          send_second.notify_one();
        }
      }
    }
  })
  .await
  .expect("SSE keep-alive stream timed out");
  let ka_text = String::from_utf8_lossy(&ka_raw);
  assert!(ka_text.contains("HTTP/1.1 200"), "unexpected status: {ka_text:?}");
  assert!(ka_text.contains("data: first\n\n"), "missing first event: {ka_text:?}");
  assert!(ka_text.contains(":hb\n\n"), "missing keep-alive heartbeat: {ka_text:?}");
  assert!(ka_text.contains("data: second\n\n"), "missing second event: {ka_text:?}");

  // Verify real events reset the keep-alive timer with Notify-paced delivery
  let mut reset_stream = tokio::net::TcpStream::connect(("127.0.0.1", server.port())).await.unwrap();
  tokio::io::AsyncWriteExt::write_all(&mut reset_stream, format!("GET /sse-reset HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", server.port()).as_bytes()).await.unwrap();
  let mut reset_raw = Vec::new();
  let mut reset_buf = [0u8; 1024];
  let mut sent_idx = 0usize;
  next_reset_ev.notify_one();
  tokio::time::timeout(Duration::from_secs(5), async {
    loop {
      let n = tokio::io::AsyncReadExt::read(&mut reset_stream, &mut reset_buf).await.unwrap();
      if n == 0 {
        break;
      }
      reset_raw.extend_from_slice(&reset_buf[..n]);
      let s = String::from_utf8_lossy(&reset_raw);
      while sent_idx < 2 && s.contains(&format!("data: e{sent_idx}\n\n")) {
        sent_idx += 1;
        next_reset_ev.notify_one();
      }
    }
  })
  .await
  .expect("SSE reset stream timed out");
  let reset_text = String::from_utf8_lossy(&reset_raw);
  assert!(reset_text.contains("HTTP/1.1 200"), "unexpected status: {reset_text:?}");
  assert!(reset_text.contains("data: e0\n\n") && reset_text.contains("data: e1\n\n") && reset_text.contains("data: e2\n\n"));
  assert!(!reset_text.contains(":should-not-fire"), "unexpected keep-alive heartbeat: {reset_text:?}");

  // Verify Duration::ZERO works cleanly
  let zero_resp = send(&server, TestRequest::get("/sse-zero")).await;
  assert_eq!(zero_resp.status, 200);
  assert_eq!(zero_resp.text(), "data: zero-ok\n\n");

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
  let frame = SseEvent::new().event("message").unwrap().id("1").unwrap().data(untrusted).into_bytes();
  assert!(!frame.contains(&b'\r'), "serialized SSE frame must not contain bare CR");

  let ctx = Context::new();
  let server = Server::start(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await.unwrap();
  server
    .get(
      &ctx,
      "/sse-cr",
      Arc::new(move |_, res, _| {
        Box::pin(async move {
          let ev = SseEvent::new().event("message")?.id("1")?.data(untrusted);
          res.sse(stream::iter([Ok::<_, ServerError>(ev)]));
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let http = cordis_http::Http::register(&ctx, Default::default()).unwrap();
  let resp = http.get(format!("{}/sse-cr", server.public_url())).send().await.unwrap();
  assert_eq!(resp.status, 200);
  let events: Vec<_> = resp.sse().collect::<Vec<_>>().await.into_iter().map(Result::unwrap).collect();
  assert_eq!(events.len(), 1, "bare CR must not split into synthetic SSE events: {events:?}");
  assert_eq!(events[0].event, "message");
  assert_eq!(events[0].id.as_deref(), Some("1"));
  assert_eq!(events[0].retry, None);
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
  assert!(small_payload.len() >= 1024);
  assert!(small_payload.len() < BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD);

  let large_payload = format!("{{\"items\":[{}]}}", (0..1024).map(|i| format!("{{\"id\":{i},\"name\":\"cordis-item-{i:04}\"}}")).collect::<Vec<_>>().join(","));
  assert!(large_payload.len() >= BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD);

  let small_bytes = Bytes::from(small_payload.clone());
  server
    .get(
      &ctx,
      "/small",
      Arc::new(move |_, _, _| {
        let body = small_bytes.clone();
        Box::pin(async move {
          let mut resp = HttpResponseData::new(200, body);
          resp.headers.set("content-type", "text/plain; charset=utf-8");
          resp.headers.set("etag", "\"small-v1\"");
          Ok(Some(resp))
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let large_bytes = Bytes::from(large_payload.clone());
  server
    .get(
      &ctx,
      "/large",
      Arc::new(move |_, _, _| {
        let body = large_bytes.clone();
        Box::pin(async move {
          let mut resp = HttpResponseData::new(200, body);
          resp.headers.set("content-type", "application/json");
          resp.headers.set("etag", "\"large-v1\"");
          Ok(Some(resp))
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  for (path, expected, expected_etag) in [("/small", small_payload.as_bytes(), "W/\"small-v1\""), ("/large", large_payload.as_bytes(), "W/\"large-v1\"")] {
    for enc in [CompressionEncoding::Br, CompressionEncoding::Gzip, CompressionEncoding::Deflate] {
      let resp = send(&server, TestRequest::get(path).header("Accept-Encoding", enc.as_str())).await;
      assert_eq!(resp.status, 200, "{path} {enc:?}");
      assert_eq!(resp.headers().get("content-encoding").as_deref(), Some(enc.as_str()), "{path} {enc:?}");
      assert!(resp.headers().get("vary").is_some_and(|v| v.to_ascii_lowercase().contains("accept-encoding")), "{path} {enc:?} missing Vary: Accept-Encoding");
      assert_eq!(resp.headers().get("etag").as_deref(), Some(expected_etag), "{path} {enc:?} weak ETag");
      let cl: usize = resp.headers().get("content-length").expect("wire response should carry Content-Length").parse().unwrap();
      assert_eq!(cl, resp.body.len(), "{path} {enc:?} Content-Length mismatch");
      assert!(resp.body.len() < expected.len(), "{path} {enc:?} should shrink compressible payload");
      assert_eq!(decompress_all(enc, &resp.body), expected);
    }
  }

  // HEAD responses must remain uncompressed with original Content-Length
  let head = send(&server, TestRequest::new("HEAD", "/large").header("Accept-Encoding", "br")).await;
  assert_eq!(head.status, 200);
  assert!(!head.headers().has("content-encoding"));
  assert_eq!(head.headers().get("content-length").as_deref(), Some(large_payload.len().to_string().as_str()));
  assert!(head.body.is_empty());

  // Calling buffered compression outside a Tokio runtime falls back cleanly to inline compression
  let fallback_input = Bytes::from(large_payload.clone());
  let fallback_out = std::thread::spawn(move || {
    let mut fut = std::pin::pin!(inject_compressed_bytes(CompressionEncoding::Gzip, fallback_input));
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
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
async fn inject_compressed_bytes(enc: CompressionEncoding, input: Bytes) -> Bytes {
  let ctx = Context::new();
  let srv = Server::new_in_memory(
    &ctx,
    ServerConfig { request_timeout_ms: 0, compression: CompressionConfig { enabled: true, threshold: 0, encodings: vec![enc], mime_types: None }, ..ServerConfig::default() },
  )
  .unwrap();
  srv
    .get(
      &ctx,
      "/b",
      Arc::new(move |_, res, _| {
        let data = input.clone();
        Box::pin(async move {
          res.set_header("content-type", "text/plain; charset=utf-8").bytes(data);
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();
  let mut headers = Headers::new();
  headers.set("accept-encoding", enc.as_str());
  let resp = srv.inject(Request::new("GET", "/b", headers, None, BodyLimit::default())).await;
  match resp.body {
    FinalizedBody::Bytes(b) => b,
    _ => panic!("expected compressed FinalizedBody::Bytes"),
  }
}

#[cfg(feature = "compression")]
async fn inject_compressed_stream(enc: CompressionEncoding, input: cordis_server::BoxByteStream) -> cordis_server::BoxByteStream {
  let ctx = Context::new();
  let srv = Server::new_in_memory(
    &ctx,
    ServerConfig { request_timeout_ms: 0, compression: CompressionConfig { enabled: true, threshold: 0, encodings: vec![enc], mime_types: None }, ..ServerConfig::default() },
  )
  .unwrap();
  let slot = Arc::new(std::sync::Mutex::new(Some(input)));
  srv
    .get(
      &ctx,
      "/s",
      Arc::new(move |_, res, _| {
        let stream = slot.lock().unwrap().take().expect("stream used once");
        Box::pin(async move {
          res.set_header("content-type", "text/plain; charset=utf-8").stream(stream);
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();
  let mut headers = Headers::new();
  headers.set("accept-encoding", enc.as_str());
  let resp = srv.inject(Request::new("GET", "/s", headers, None, BodyLimit::default())).await;
  match resp.body {
    FinalizedBody::Stream { stream, .. } => stream.into_inner().unwrap(),
    _ => panic!("expected compressed FinalizedBody::Stream"),
  }
}

#[cfg(feature = "compression")]
#[tokio::test]
async fn single_worker_ping_responsive_during_concurrent_large_buffered_compression() {
  let ctx = Context::new();
  let server = Server::start(&ctx, ServerConfig { port: 0, workers: Some(1), compression: CompressionConfig::default(), ..ServerConfig::default() }).await.unwrap();

  server.get(&ctx, "/ping", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "pong"))) })), RouteOptions::new()).unwrap();

  let large_json = format!("{{\"records\":[{}]}}", (0..4096).map(|i| format!("{{\"index\":{i},\"label\":\"cordis-buffered-compression-record-{i:05}\"}}")).collect::<Vec<_>>().join(","));
  assert!(large_json.len() >= 256 * 1024);
  let large_bytes = Bytes::from(large_json.clone());
  server
    .get(
      &ctx,
      "/large-json",
      Arc::new(move |_, _, _| {
        let body = large_bytes.clone();
        Box::pin(async move {
          let mut resp = HttpResponseData::new(200, body);
          resp.headers.set("content-type", "application/json");
          Ok(Some(resp))
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let mut large_tasks = Vec::new();
  for i in 0..6 {
    let enc = if i % 2 == 0 { CompressionEncoding::Br } else { CompressionEncoding::Gzip };
    let expected = large_json.clone();
    let srv = server.clone();
    large_tasks.push(tokio::spawn(async move {
      let resp = send(&srv, TestRequest::get("/large-json").header("Accept-Encoding", enc.as_str())).await;
      assert_eq!(resp.status, 200);
      assert_eq!(resp.headers().get("content-encoding").as_deref(), Some(enc.as_str()));
      assert_eq!(decompress_all(enc, &resp.body), expected.as_bytes());
    }));
  }

  let srv_ping = server.clone();
  let ping_task = tokio::spawn(async move {
    let mut max_ping = Duration::ZERO;
    for _ in 0..8 {
      let t0 = Instant::now();
      let resp = send(&srv_ping, TestRequest::get("/ping")).await;
      let elapsed = t0.elapsed();
      assert_eq!(resp.status, 200);
      assert_eq!(resp.body, b"pong");
      if elapsed > max_ping {
        max_ping = elapsed;
      }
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
    let mut empty_stream = inject_compressed_stream(enc, Box::pin(stream::empty::<Result<Bytes, ServerError>>())).await;
    let mut empty_out = Vec::new();
    while let Some(chunk) = empty_stream.next().await {
      empty_out.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(decompress_all(enc, &empty_out), b"", "empty stream roundtrip failed for {enc:?}");

    // Immediately ready 4 KiB chunks (coalesced up to 16 KiB)
    let ready_input = Box::pin(stream::iter(small_chunks.clone().into_iter().map(Ok::<_, ServerError>)));
    let mut ready_stream = inject_compressed_stream(enc, ready_input).await;
    let mut ready_out = Vec::new();
    while let Some(chunk) = ready_stream.next().await {
      ready_out.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(decompress_all(enc, &ready_out), small_expected, "ready 4 KiB stream roundtrip failed for {enc:?}");

    // Paused 4 KiB chunks (yielded asynchronously across Pending boundaries)
    let (tx, mut rx) = mpsc::channel::<Result<Bytes, ServerError>>(1);
    let producer = tokio::spawn({
      let chunks = small_chunks.clone();
      async move {
        for c in chunks {
          tx.send(Ok(c)).await.unwrap();
          tokio::task::yield_now().await;
        }
      }
    });
    let mut delayed_stream = inject_compressed_stream(enc, Box::pin(stream::poll_fn(move |cx| rx.poll_recv(cx)))).await;
    let mut delayed_out = Vec::new();
    while let Some(chunk) = delayed_stream.next().await {
      delayed_out.extend_from_slice(&chunk.unwrap());
    }
    producer.await.unwrap();
    assert_eq!(decompress_all(enc, &delayed_out), small_expected, "delayed 4 KiB stream roundtrip failed for {enc:?}");

    // Large chunks (>= 16 KiB)
    let large_input = Box::pin(stream::iter(large_chunks.clone().into_iter().map(Ok::<_, ServerError>)));
    let mut large_stream = inject_compressed_stream(enc, large_input).await;
    let mut large_out = Vec::new();
    while let Some(chunk) = large_stream.next().await {
      large_out.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(decompress_all(enc, &large_out), large_expected, "large chunk stream roundtrip failed for {enc:?}");
  }

  // Upstream error propagation (immediate and mid-stream)
  let mut immediate_err = inject_compressed_stream(CompressionEncoding::Br, Box::pin(stream::iter([Err::<Bytes, _>(ServerError::internal("boom-immediate"))]))).await;
  let err = immediate_err.next().await.expect("expected error item").unwrap_err();
  assert!(err.to_string().contains("boom-immediate"), "unexpected error: {err}");

  let mut mid_err = inject_compressed_stream(CompressionEncoding::Gzip, Box::pin(stream::iter([Ok(Bytes::from(vec![b'x'; 4096])), Err(ServerError::internal("boom-mid"))]))).await;
  let err = mid_err.next().await.expect("expected mid-stream error").unwrap_err();
  assert!(err.to_string().contains("boom-mid"), "unexpected error: {err}");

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
  let first = drop_stream.next().await.expect("first chunk").unwrap();
  assert!(!first.is_empty());
  drop(drop_stream);
  tokio::time::timeout(Duration::from_secs(2), producer).await.expect("producer did not observe drop").unwrap();

  // Synchronous fallback outside a Tokio runtime
  let expected_sync = small_expected.clone();
  let sync_chunks = small_chunks.clone();
  let sync_out = std::thread::spawn(move || {
    let waker = std::task::Waker::noop();
    let mut cx = std::task::Context::from_waker(waker);
    let mut init_fut = std::pin::pin!(inject_compressed_stream(CompressionEncoding::Gzip, Box::pin(stream::iter(sync_chunks.into_iter().map(Ok::<_, ServerError>)))));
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
    let chunk_data: Vec<Bytes> = (0..64)
      .map(|i| {
        let mut v = Vec::with_capacity(4096);
        while v.len() < 4096 {
          v.extend_from_slice(format!("{{\"seq\":{i},\"msg\":\"cordis-stream-offload-check\"}}\n").as_bytes());
        }
        v.truncate(4096);
        Bytes::from(v)
      })
      .collect();
    let expected: Vec<u8> = chunk_data.iter().flat_map(|b| b.iter().copied()).collect();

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

    let encodings = [CompressionEncoding::Br, CompressionEncoding::Gzip, CompressionEncoding::Br, CompressionEncoding::Gzip];
    let mut stream_tasks = Vec::with_capacity(encodings.len());
    for enc in encodings {
      let chunks = chunk_data.clone();
      let expected = expected.clone();
      stream_tasks.push(tokio::spawn(async move {
        let mut s = inject_compressed_stream(enc, Box::pin(stream::iter(chunks.into_iter().map(Ok::<_, ServerError>)))).await;
        let mut out = Vec::new();
        let mut pending_polls = 0usize;
        loop {
          let item = futures_util::future::poll_fn(|cx| {
            let p = Pin::new(&mut s).poll_next(cx);
            if p.is_pending() {
              pending_polls += 1;
            }
            p
          })
          .await;
          match item {
            Some(Ok(b)) => out.extend_from_slice(&b),
            Some(Err(e)) => panic!("stream compression failed: {e}"),
            None => break,
          }
        }
        assert_eq!(decompress_all(enc, &out), expected, "roundtrip mismatch for {enc:?}");
        pending_polls
      }));
    }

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
    let mut senders = Vec::with_capacity(encodings.len());
    let mut tasks = Vec::with_capacity(encodings.len());

    for (idx, enc) in encodings.into_iter().enumerate() {
      let (tx, mut rx) = mpsc::channel::<Result<Bytes, ServerError>>(4);
      let input_stream = Box::pin(stream::poll_fn(move |cx| rx.poll_recv(cx)));
      let mut compressed = inject_compressed_stream(enc, input_stream).await;
      let task = tokio::spawn(async move {
        let mut out = Vec::new();
        while let Some(chunk) = compressed.next().await {
          out.extend_from_slice(&chunk.unwrap());
        }
        (idx, enc, out)
      });
      senders.push(tx);
      tasks.push(task);
    }

    tokio::task::yield_now().await;

    let blocking_check = tokio::time::timeout(Duration::from_secs(2), async {
      let mut handles = Vec::new();
      for i in 0..4usize {
        handles.push(tokio::task::spawn_blocking(move || i * 2 + 1));
      }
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
    assert!(small.len() < BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD);
    let large = Bytes::from("large-chunk-payload-for-offload\n".repeat(1024));
    assert!(large.len() >= BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD);

    let mut expected = Vec::with_capacity(small.len() + large.len());
    expected.extend_from_slice(&small);
    expected.extend_from_slice(&large);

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
  let chunks: Vec<Bytes> = (0..32)
    .map(|i| {
      let line = format!("batch-{i:02}: cordis streaming compression payload\n");
      let mut buf = Vec::with_capacity(4096);
      while buf.len() < 4096 {
        buf.extend_from_slice(line.as_bytes());
      }
      buf.truncate(4096);
      Bytes::from(buf)
    })
    .collect();
  let expected: Vec<u8> = chunks.iter().flat_map(|c| c.iter().copied()).collect();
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
    .get(
      &ctx,
      "/stream-large",
      Arc::new(move |_, res, _| {
        let chunks = Arc::clone(&chunks_arc);
        Box::pin(async move {
          let s = stream::iter((*chunks).clone().into_iter().map(Ok::<_, ServerError>));
          res.set_header("content-type", "text/plain; charset=utf-8").stream(Box::pin(s));
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  for enc in [CompressionEncoding::Gzip, CompressionEncoding::Deflate, CompressionEncoding::Br] {
    let input = Box::pin(stream::iter(chunks.clone().into_iter().map(Ok::<_, ServerError>)));
    let mut compressed_stream = inject_compressed_stream(enc, input).await;
    let mut compressed = Vec::new();
    while let Some(item) = compressed_stream.next().await {
      compressed.extend_from_slice(&item.unwrap());
    }
    assert!(compressed.len() < expected.len(), "{enc:?} should compress repetitive payload");
    assert_eq!(decompress_all(enc, &compressed), expected);

    let resp = send(&server, TestRequest::get("/stream-large").header("accept-encoding", enc.as_str())).await;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.headers().get("content-encoding").as_deref(), Some(enc.as_str()));
    assert_eq!(decompress_all(enc, resp.body()), expected);

    let small = Bytes::from_static(b"small inline streaming payload");
    let mut small_stream = inject_compressed_stream(enc, Box::pin(stream::iter([Ok::<_, ServerError>(small.clone())]))).await;
    let mut small_out = Vec::new();
    while let Some(item) = small_stream.next().await {
      small_out.extend_from_slice(&item.unwrap());
    }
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
  let first = cancel_stream.next().await;
  assert!(matches!(first, Some(Ok(_))));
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
    let (tx, mut rx) = mpsc::channel::<Result<Bytes, ServerError>>(1);
    let producer = tokio::spawn({
      let chunks = small_chunks.clone();
      async move {
        for (idx, c) in chunks.into_iter().enumerate() {
          if idx == 2 {
            tx.send(Ok(Bytes::new())).await.unwrap();
            tokio::task::yield_now().await;
          }
          tx.send(Ok(c)).await.unwrap();
          tokio::task::yield_now().await;
        }
        tokio::task::yield_now().await;
      }
    });
    let mut s = inject_compressed_stream(enc, Box::pin(stream::poll_fn(move |cx| rx.poll_recv(cx)))).await;
    let mut out = Vec::new();
    while let Some(item) = s.next().await {
      out.extend_from_slice(&item.unwrap());
    }
    producer.await.unwrap();
    assert_eq!(decompress_all(enc, &out), small_expected, "inline yielding stream mismatch for {enc:?}");

    // Large chunks (> 16 KiB and > 64 KiB scratch shrink threshold) followed by a small tail chunk.
    let (tx, mut rx) = mpsc::channel::<Result<Bytes, ServerError>>(1);
    let producer = tokio::spawn({
      let chunks = large_chunks.clone();
      async move {
        for c in chunks {
          tx.send(Ok(c)).await.unwrap();
          tokio::task::yield_now().await;
        }
      }
    });
    let mut s = inject_compressed_stream(enc, Box::pin(stream::poll_fn(move |cx| rx.poll_recv(cx)))).await;
    let mut out = Vec::new();
    while let Some(item) = s.next().await {
      out.extend_from_slice(&item.unwrap());
    }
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
    let small_chunks: Vec<Bytes> = (0..64)
      .map(|i| {
        let mut v = Vec::with_capacity(4096);
        while v.len() < 4096 {
          v.extend_from_slice(format!("{{\"seq\":{i},\"payload\":\"cumulative-4k-offload\"}}\n").as_bytes());
        }
        v.truncate(4096);
        Bytes::from(v)
      })
      .collect();
    let small_expected: Vec<u8> = small_chunks.iter().flat_map(|b| b.iter().copied()).collect();

    for enc in [CompressionEncoding::Br, CompressionEncoding::Gzip, CompressionEncoding::Deflate] {
      let (tx, mut rx) = mpsc::channel::<Result<Bytes, ServerError>>(1);
      let chunks = small_chunks.clone();
      let producer = tokio::spawn(async move {
        for c in chunks {
          tx.send(Ok(c)).await.unwrap();
          tokio::task::yield_now().await;
        }
      });

      let mut s = inject_compressed_stream(enc, Box::pin(stream::poll_fn(move |cx| rx.poll_recv(cx)))).await;
      let mut out = Vec::new();
      while let Some(item) = s.next().await {
        out.extend_from_slice(&item.unwrap());
      }
      producer.await.unwrap();
      assert_eq!(decompress_all(enc, &out), small_expected, "async 4 KiB roundtrip mismatch for {enc:?}");
    }

    // 2. 32 KiB chunk followed by delayed EOF must offload Enc::finish() on EOF.
    // With max_blocking_threads(1), parking a synchronous barrier on the single blocking thread
    // before sending EOF deterministically proves compress_stream yields Poll::Pending until released.
    let block_32k = Bytes::from({
      let mut v = Vec::with_capacity(32 * 1024);
      while v.len() < 32 * 1024 {
        v.extend_from_slice(b"brotli-eof-offload-verification-line-0123456789\n");
      }
      v.truncate(32 * 1024);
      v
    });
    for enc in [CompressionEncoding::Br, CompressionEncoding::Gzip, CompressionEncoding::Deflate] {
      let (tx, mut rx) = mpsc::channel::<Result<Bytes, ServerError>>(1);
      let chunk_taken = Arc::new(AtomicBool::new(false));
      let waiting_for_eof = Arc::new(AtomicBool::new(false));
      let chunk_taken_s = Arc::clone(&chunk_taken);
      let waiting_for_eof_s = Arc::clone(&waiting_for_eof);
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
      while let Some(item) = s.next().await {
        out.extend_from_slice(&item.unwrap());
      }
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
    .get(
      &ctx,
      "/ping",
      Arc::new(|_, res, _| {
        Box::pin(async move {
          res.text("pong");
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let make_payload = |chunk_size: usize, count: usize| -> (Vec<Bytes>, Vec<u8>) {
    let chunks: Vec<Bytes> = (0..count)
      .map(|i| {
        let mut v = Vec::with_capacity(chunk_size);
        while v.len() < chunk_size {
          v.extend_from_slice(format!("chunk-{i:03}-cordis-brotli-stream-body\n").as_bytes());
        }
        v.truncate(chunk_size);
        Bytes::from(v)
      })
      .collect();
    let expected: Vec<u8> = chunks.iter().flat_map(|c| c.iter().copied()).collect();
    (chunks, expected)
  };

  let (chunks_4k, expected_4k) = make_payload(4096, 64);
  let (chunks_32k, expected_32k) = make_payload(32 * 1024, 8);

  for (path, chunks) in [("/stream-4k", chunks_4k), ("/stream-32k", chunks_32k)] {
    let chunks = Arc::new(chunks);
    server
      .get(
        &ctx,
        path,
        Arc::new(move |_, res, _| {
          let chunks = Arc::clone(&chunks);
          Box::pin(async move {
            let (tx, mut rx) = mpsc::channel::<Result<Bytes, ServerError>>(2);
            tokio::spawn(async move {
              for c in chunks.iter().cloned() {
                if tx.send(Ok(c)).await.is_err() {
                  break;
                }
                tokio::task::yield_now().await;
              }
            });
            res.set_header("content-type", "text/plain; charset=utf-8").stream(Box::pin(stream::poll_fn(move |cx| rx.poll_recv(cx))));
            Ok(None)
          })
        }),
        RouteOptions::new(),
      )
      .unwrap();
  }

  for (path, expected) in [("/stream-4k", &expected_4k), ("/stream-32k", &expected_32k)] {
    let stream_srv = server.clone();
    let ping_srv = server.clone();
    let stream_task = tokio::spawn(async move { send(&stream_srv, TestRequest::get(path).header("accept-encoding", "br")).await });
    let ping_task = tokio::spawn(async move {
      let mut max_ping = Duration::ZERO;
      for _ in 0..8 {
        let t0 = Instant::now();
        let resp = send(&ping_srv, TestRequest::get("/ping")).await;
        assert_eq!(resp.status, 200);
        assert_eq!(resp.text(), "pong");
        max_ping = max_ping.max(t0.elapsed());
      }
      max_ping
    });

    let stream_resp = stream_task.await.unwrap();
    let max_ping = ping_task.await.unwrap();
    assert_eq!(stream_resp.status, 200);
    assert_eq!(stream_resp.headers().get("content-encoding").as_deref(), Some("br"));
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
    .get(
      &ctx,
      "/native-bytes",
      Arc::new(move |_, res, _| {
        let payload = compressible_route.clone();
        Box::pin(async move {
          res.set_header("content-type", "text/plain; charset=utf-8").native_bytes(NativeBytes::from(payload));
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  server
    .get(
      &ctx,
      "/native-empty",
      Arc::new(|_, res, _| {
        Box::pin(async move {
          res.native_bytes(NativeBytes::new());
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  server
    .get(
      &ctx,
      "/native-stream",
      Arc::new(|_, res, _| {
        Box::pin(async move {
          let s: BoxNativeByteStream = Box::pin(stream::iter([Ok(NativeBytes::from_static(b"native-chunk-1-")), Ok(NativeBytes::new()), Ok(NativeBytes::from_static(b"native-chunk-2"))]));
          res.set_header("content-type", "text/plain; charset=utf-8").native_stream(s);
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  server
    .get(
      &ctx,
      "/bytes-stream-empty",
      Arc::new(|_, res, _| {
        Box::pin(async move {
          res.set_header("content-type", "text/plain; charset=utf-8").stream(Box::pin(stream::iter([Ok(Bytes::new()), Ok(Bytes::from_static(b"bytes-stream-ok")), Ok(Bytes::new())])));
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  server
    .get(
      &ctx,
      "/redirect-empty",
      Arc::new(|_, res, _| {
        Box::pin(async move {
          res.redirect_with_status(302, "/native-bytes")?;
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  // Loopback HTTP verification
  let nb = send(&server, TestRequest::get("/native-bytes")).await;
  assert_eq!(nb.status, 200);
  assert_eq!(nb.text(), compressible);

  #[cfg(feature = "compression")]
  {
    let nb_gz = send(&server, TestRequest::get("/native-bytes").header("accept-encoding", "gzip")).await;
    assert_eq!(nb_gz.status, 200);
    assert_eq!(nb_gz.headers().get("content-encoding").as_deref(), Some("gzip"));
    assert_eq!(decompress_all(CompressionEncoding::Gzip, &nb_gz.body), compressible.as_bytes());
  }

  let empty = send(&server, TestRequest::get("/native-empty")).await;
  assert_eq!(empty.status, 200);
  assert!(empty.body.is_empty());

  let ns = send(&server, TestRequest::get("/native-stream")).await;
  assert_eq!(ns.status, 200);
  assert_eq!(ns.text(), "native-chunk-1-native-chunk-2");

  #[cfg(feature = "compression")]
  {
    let ns_br = send(&server, TestRequest::get("/native-stream").header("accept-encoding", "br")).await;
    assert_eq!(ns_br.status, 200);
    assert_eq!(ns_br.headers().get("content-encoding").as_deref(), Some("br"));
    assert_eq!(decompress_all(CompressionEncoding::Br, &ns_br.body), b"native-chunk-1-native-chunk-2");
  }

  let bs = send(&server, TestRequest::get("/bytes-stream-empty")).await;
  assert_eq!(bs.status, 200);
  assert_eq!(bs.text(), "bytes-stream-ok");

  let redir = send(&server, TestRequest::get("/redirect-empty")).await;
  assert_eq!(redir.status, 302);
  assert_eq!(redir.headers().get("location").as_deref(), Some("/native-bytes"));
  assert!(redir.body.is_empty());

  // inject() verification
  let inj_nb = server.inject(Request::new("GET", "/native-bytes", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(inj_nb.status, 200);
  match inj_nb.body {
    FinalizedBody::Bytes(b) => assert_eq!(&b[..], compressible.as_bytes()),
    _ => panic!("expected FinalizedBody::Bytes from inject() for native_bytes"),
  }

  let inj_empty = server.inject(Request::new("GET", "/native-empty", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(inj_empty.status, 200);
  assert!(matches!(inj_empty.body, FinalizedBody::Empty));

  let inj_ns = server.inject(Request::new("GET", "/native-stream", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(inj_ns.status, 200);
  let FinalizedBody::Stream { stream, .. } = inj_ns.body else {
    panic!("expected FinalizedBody::Stream from inject() for native_stream");
  };
  let mut s = stream.into_inner().unwrap();
  let mut collected = Vec::new();
  while let Some(chunk) = s.next().await {
    collected.extend_from_slice(&chunk.unwrap());
  }
  assert_eq!(collected, b"native-chunk-1-native-chunk-2");

  let inj_redir = server.inject(Request::new("GET", "/redirect-empty", Headers::new(), None, BodyLimit::default())).await;
  assert_eq!(inj_redir.status, 302);
  assert!(matches!(inj_redir.body, FinalizedBody::Empty));

  ctx.fiber().dispose().await.unwrap();
}

// ---------------------------------------------------------------------------
// HTTP/2 streaming, multiplexing, SSE, and cancellation
// ---------------------------------------------------------------------------

#[cfg(feature = "tls")]
struct SelfSignedMaterial {
  cert_pem: Vec<u8>,
  key_pem: Vec<u8>,
}

#[cfg(feature = "tls")]
fn generate_localhost_cert() -> SelfSignedMaterial {
  let CertifiedKey { cert, signing_key } = generate_simple_self_signed(vec!["localhost".to_owned(), "127.0.0.1".to_owned()]).expect("generate self-signed cert");
  SelfSignedMaterial { cert_pem: cert.pem().into_bytes(), key_pem: signing_key.serialize_pem().into_bytes() }
}

#[cfg(feature = "tls")]
async fn run_h2_client<F, Fut, T>(cert_pem: Vec<u8>, f: F) -> T
where
  F: FnOnce(Client) -> Fut + Send + 'static,
  Fut: std::future::Future<Output = T>,
  T: Send + 'static,
{
  let tls_cfg = HttpTlsConfig::new().with_custom_ca_pem(cert_pem);
  let rustls_cfg = build_rustls_client_config(&tls_cfg, vec![b"h2".to_vec()]).expect("build h2 client tls");

  tokio::task::spawn_blocking(move || {
    let sys = ntex::rt::System::new("h2-test-client", ntex::rt::DefaultRuntime);
    sys.block_on(async move {
      let client = Client::builder().tls_connector(TlsConnector::from(rustls_cfg)).build(SharedCfg::new("h2-test-client"));
      f(client).await
    })
  })
  .await
  .expect("h2 client task panicked")
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn h2_streamed_post_and_put_without_content_length_deliver_all_chunks() {
  let mat = generate_localhost_cert();
  let ctx = Context::new();
  let tls_cfg = ServerTlsConfig::from_pem(mat.cert_pem.clone(), mat.key_pem.clone());
  let server = Server::start(&ctx, ServerConfig::new(0).with_tls(tls_cfg)).await.expect("start TLS server");
  let port = server.port();

  server
    .post(
      &ctx,
      "/echo-post",
      Arc::new(|req, _res, _next| {
        Box::pin(async move {
          let has_cl = req.headers().has("content-length");
          let body = req.bytes().await?;
          Ok(Some(HttpResponseData::new(200, body).with_header("content-type", "application/octet-stream").with_header("x-had-content-length", if has_cl { "1" } else { "0" })))
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  server
    .put(
      &ctx,
      "/echo-put",
      Arc::new(|req, _res, _next| {
        Box::pin(async move {
          let has_cl = req.headers().has("content-length");
          let body = req.text().await?;
          Ok(Some(HttpResponseData::text(200, body).with_header("x-had-content-length", if has_cl { "1" } else { "0" })))
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let (post_ver, post_status, post_cl, post_body, put_ver, put_status, put_cl, put_body) = run_h2_client(mat.cert_pem.clone(), move |client| async move {
    let post_chunks: Vec<Result<ntex::util::Bytes, std::io::Error>> =
      vec![Ok(ntex::util::Bytes::from_static(b"chunk-one-")), Ok(ntex::util::Bytes::from_static(b"chunk-two-")), Ok(ntex::util::Bytes::from_static(b"chunk-three"))];
    let post_resp = client.request(Method::POST, format!("https://localhost:{port}/echo-post")).send_stream(stream::iter(post_chunks)).await.expect("h2 streamed POST");
    let post_ver = post_resp.version();
    let post_status = post_resp.status().as_u16();
    let post_cl = post_resp.headers().get("x-had-content-length").and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
    let post_body = post_resp.body().await.expect("read POST response").to_vec();

    let put_chunks: Vec<Result<ntex::util::Bytes, std::io::Error>> =
      vec![Ok(ntex::util::Bytes::from_static(b"alpha:")), Ok(ntex::util::Bytes::from_static(b"beta:")), Ok(ntex::util::Bytes::from_static(b"gamma"))];
    let put_resp = client.request(Method::PUT, format!("https://localhost:{port}/echo-put")).send_stream(stream::iter(put_chunks)).await.expect("h2 streamed PUT");
    let put_ver = put_resp.version();
    let put_status = put_resp.status().as_u16();
    let put_cl = put_resp.headers().get("x-had-content-length").and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
    let put_body = put_resp.body().await.expect("read PUT response").to_vec();

    (post_ver, post_status, post_cl, post_body, put_ver, put_status, put_cl, put_body)
  })
  .await;

  assert_eq!(post_ver, Version::HTTP_2);
  assert_eq!(post_status, 200);
  assert_eq!(post_cl, "0", "POST should omit Content-Length");
  assert_eq!(post_body, b"chunk-one-chunk-two-chunk-three");

  assert_eq!(put_ver, Version::HTTP_2);
  assert_eq!(put_status, 200);
  assert_eq!(put_cl, "0", "PUT should omit Content-Length");
  assert_eq!(put_body, b"alpha:beta:gamma");

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn h2_streamed_body_exceeding_body_limit_returns_413_incrementally() {
  let mat = generate_localhost_cert();
  let ctx = Context::new();
  let tls_cfg = ServerTlsConfig::from_pem(mat.cert_pem.clone(), mat.key_pem.clone());
  let server = Server::start(&ctx, ServerConfig::new(0).with_tls(tls_cfg)).await.expect("start TLS server");
  let port = server.port();

  server
    .post(
      &ctx,
      "/limited",
      Arc::new(|req, _res, _next| {
        Box::pin(async move {
          let body = req.bytes().await?;
          Ok(Some(HttpResponseData::text(200, format!("len={}", body.len()))))
        })
      }),
      RouteOptions::new().with_body_limit(BodyLimit::Bytes(1024)),
    )
    .unwrap();

  let emitted_chunks = Arc::new(AtomicUsize::new(0));
  let emitted_for_client = Arc::clone(&emitted_chunks);

  let (version, status) = run_h2_client(mat.cert_pem.clone(), move |client| async move {
    let body_stream = Box::pin(stream::unfold(0usize, move |idx| {
      let counter = Arc::clone(&emitted_for_client);
      async move {
        if idx >= 64 {
          return None;
        }
        counter.fetch_add(1, Ordering::SeqCst);
        let chunk = ntex::util::Bytes::from(vec![b'x'; 512]);
        Some((Ok::<_, std::io::Error>(chunk), idx + 1))
      }
    }));

    let resp = client.request(Method::POST, format!("https://localhost:{port}/limited")).send_stream(body_stream).await.expect("h2 oversized streamed POST should return HTTP 413 response");
    (resp.version(), resp.status().as_u16())
  })
  .await;

  assert_eq!(version, Version::HTTP_2);
  assert_eq!(status, 413);
  assert!(emitted_chunks.load(Ordering::SeqCst) >= 3, "at least 3 chunks (1536 bytes > 1024) must have been sent to trigger 413");

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn h2_bodyless_get_with_end_stream_succeeds_cleanly() {
  let mat = generate_localhost_cert();
  let ctx = Context::new();
  let tls_cfg = ServerTlsConfig::from_pem(mat.cert_pem.clone(), mat.key_pem.clone());
  let server = Server::start(&ctx, ServerConfig::new(0).with_tls(tls_cfg)).await.expect("start TLS server");
  let port = server.port();

  server
    .get(
      &ctx,
      "/ping",
      Arc::new(|req, _res, _next| {
        Box::pin(async move {
          let body = req.bytes().await?;
          assert!(body.is_empty(), "bodyless H2 GET must have empty body");
          Ok(Some(HttpResponseData::text(200, "pong-h2")))
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let (version, status, body) = run_h2_client(mat.cert_pem.clone(), move |client| async move {
    let resp = client.request(Method::GET, format!("https://localhost:{port}/ping")).send().await.expect("h2 GET");
    let ver = resp.version();
    let status = resp.status().as_u16();
    let body = resp.body().await.expect("read GET body").to_vec();
    (ver, status, body)
  })
  .await;

  assert_eq!(version, Version::HTTP_2);
  assert_eq!(status, 200);
  assert_eq!(body, b"pong-h2");

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn h2_concurrent_multiplexed_streams_over_single_connection() {
  const STREAM_COUNT: usize = 6;

  let mat = generate_localhost_cert();
  let ctx = Context::new();
  let tls_cfg = ServerTlsConfig::from_pem(mat.cert_pem.clone(), mat.key_pem.clone());
  let mut cfg = ServerConfig::new(0).with_tls(tls_cfg);
  cfg.max_connections = 1;
  let server = Server::start(&ctx, cfg).await.expect("start TLS server");
  let port = server.port();

  server.get(&ctx, "/warmup", Arc::new(|_, _, _| Box::pin(async { Ok(Some(HttpResponseData::text(200, "ready"))) })), RouteOptions::new()).unwrap();

  let barrier = Arc::new(Barrier::new(STREAM_COUNT));
  let in_flight = Arc::new(AtomicUsize::new(0));
  let peak_in_flight = Arc::new(AtomicUsize::new(0));
  let b_route = Arc::clone(&barrier);
  let cur_route = Arc::clone(&in_flight);
  let peak_route = Arc::clone(&peak_in_flight);

  server
    .get(
      &ctx,
      "/mux/:id",
      Arc::new(move |req, _res, _next| {
        let barrier = Arc::clone(&b_route);
        let cur = Arc::clone(&cur_route);
        let peak = Arc::clone(&peak_route);
        Box::pin(async move {
          let id = req.param("id").unwrap_or_default();
          let active = cur.fetch_add(1, Ordering::AcqRel) + 1;
          peak.fetch_max(active, Ordering::AcqRel);
          tokio::time::timeout(Duration::from_secs(5), barrier.wait()).await.expect("all multiplexed H2 streams must arrive concurrently");
          cur.fetch_sub(1, Ordering::AcqRel);
          Ok(Some(HttpResponseData::text(200, format!("stream-{id}"))))
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let results = run_h2_client(mat.cert_pem.clone(), move |client| async move {
    let warm = client.request(Method::GET, format!("https://localhost:{port}/warmup")).send().await.expect("warmup request");
    assert_eq!(warm.version(), Version::HTTP_2);
    assert_eq!(warm.status().as_u16(), 200);
    let _ = warm.body().await.expect("warmup body");

    let futs = (0..STREAM_COUNT).map(|i| {
      let client = client.clone();
      async move {
        let resp = client.request(Method::GET, format!("https://localhost:{port}/mux/{i}")).send().await.expect("multiplexed H2 request");
        let ver = resp.version();
        let status = resp.status().as_u16();
        let body = resp.body().await.expect("read multiplexed body").to_vec();
        (i, ver, status, body)
      }
    });
    join_all(futs).await
  })
  .await;

  assert_eq!(results.len(), STREAM_COUNT);
  for (i, ver, status, body) in results {
    assert_eq!(ver, Version::HTTP_2);
    assert_eq!(status, 200);
    assert_eq!(body, format!("stream-{i}").into_bytes());
  }
  assert_eq!(peak_in_flight.load(Ordering::Acquire), STREAM_COUNT, "all {STREAM_COUNT} streams should have been concurrently active on one H2 connection");

  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn h2_sse_streaming_delivers_incremental_events() {
  let mat = generate_localhost_cert();
  let ctx = Context::new();
  let tls_cfg = ServerTlsConfig::from_pem(mat.cert_pem.clone(), mat.key_pem.clone());
  let server = Server::start(&ctx, ServerConfig::new(0).with_tls(tls_cfg)).await.expect("start TLS server");
  let port = server.port();

  let (tx, rx) = mpsc::channel::<Result<SseEvent, ServerError>>(8);
  let rx_slot = Arc::new(std::sync::Mutex::new(Some(rx)));

  server
    .get(
      &ctx,
      "/events",
      Arc::new(move |_req, res, _next| {
        let rx = rx_slot.lock().expect("rx slot").take().expect("SSE route called once");
        Box::pin(async move {
          let event_stream = stream::unfold(rx, |mut rx| async move { rx.recv().await.map(|ev| (ev, rx)) });
          res.sse(event_stream);
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let producer = tokio::spawn(async move {
    for i in 1..=3 {
      let ev = SseEvent::new().event("tick").unwrap().id(i.to_string()).unwrap().data(format!("payload-{i}"));
      tx.send(Ok(ev)).await.expect("send SSE event");
    }
  });

  let (version, status, content_type, cache_control, chunks) = run_h2_client(mat.cert_pem.clone(), move |client| async move {
    let mut resp = client.request(Method::GET, format!("https://localhost:{port}/events")).send().await.expect("h2 SSE request");
    let version = resp.version();
    let status = resp.status().as_u16();
    let content_type = resp.headers().get("content-type").and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
    let cache_control = resp.headers().get("cache-control").and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();

    let mut collected = String::new();
    while let Some(chunk) = resp.next().await {
      let bytes = chunk.expect("read SSE chunk");
      collected.push_str(&String::from_utf8_lossy(&bytes));
    }
    (version, status, content_type, cache_control, collected)
  })
  .await;

  producer.await.expect("SSE producer task");

  assert_eq!(version, Version::HTTP_2);
  assert_eq!(status, 200);
  assert_eq!(content_type, SSE_CONTENT_TYPE);
  assert_eq!(cache_control, "no-cache");
  assert_eq!(
    chunks,
    "event: tick\nid: 1\ndata: payload-1\n\n\
         event: tick\nid: 2\ndata: payload-2\n\n\
         event: tick\nid: 3\ndata: payload-3\n\n"
  );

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
    self.notify.notify_waiters();
  }
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn h2_rst_stream_cancellation_cleans_up_without_breaking_siblings() {
  let mat = generate_localhost_cert();
  let ctx = Context::new();
  let tls_cfg = ServerTlsConfig::from_pem(mat.cert_pem.clone(), mat.key_pem.clone());
  let server = Server::start(&ctx, ServerConfig::new(0).with_tls(tls_cfg)).await.expect("start TLS server");
  let port = server.port();

  let dropped = Arc::new(AtomicBool::new(false));
  let drop_notify = Arc::new(Notify::new());
  let dropped_route = Arc::clone(&dropped);
  let notify_route = Arc::clone(&drop_notify);

  server
    .get(
      &ctx,
      "/stream/cancel",
      Arc::new(move |_req, res, _next| {
        let dropped = Arc::clone(&dropped_route);
        let notify = Arc::clone(&notify_route);
        Box::pin(async move {
          let guard = StreamDropGuard { dropped, notify };
          let s = stream::unfold((0u64, guard), |(seq, guard)| async move {
            if seq > 0 {
              futures_util::future::pending::<()>().await;
            }
            let chunk = Bytes::from(format!("chunk-{seq}\n"));
            Some((Ok::<Bytes, ServerError>(chunk), (seq + 1, guard)))
          });
          res.set_header("content-type", "text/plain; charset=utf-8").stream(Box::pin(s));
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  server
    .get(
      &ctx,
      "/stream/sibling/:n",
      Arc::new(|req, _res, _next| {
        Box::pin(async move {
          let n = req.param("n").unwrap_or_default();
          Ok(Some(HttpResponseData::text(200, format!("sibling-ok-{n}"))))
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let (first_ver, first_chunk, sibling_results) = run_h2_client(mat.cert_pem.clone(), move |client| async move {
    let mut cancel_resp = client.request(Method::GET, format!("https://localhost:{port}/stream/cancel")).send().await.expect("start cancellable H2 stream");
    let first_ver = cancel_resp.version();
    assert_eq!(cancel_resp.status().as_u16(), 200);

    let first_chunk = cancel_resp.next().await.expect("first chunk present").expect("read first chunk").to_vec();

    drop(cancel_resp);

    let siblings = join_all((0..4).map(|i| {
      let client = client.clone();
      async move {
        let resp = client.request(Method::GET, format!("https://localhost:{port}/stream/sibling/{i}")).send().await.expect("sibling H2 request after RST_STREAM");
        let ver = resp.version();
        let status = resp.status().as_u16();
        let body = resp.body().await.expect("read sibling body").to_vec();
        (i, ver, status, body)
      }
    }))
    .await;

    (first_ver, first_chunk, siblings)
  })
  .await;

  assert_eq!(first_ver, Version::HTTP_2);
  assert_eq!(first_chunk, b"chunk-0\n");
  for (i, ver, status, body) in sibling_results {
    assert_eq!(ver, Version::HTTP_2);
    assert_eq!(status, 200);
    assert_eq!(body, format!("sibling-ok-{i}").into_bytes());
  }

  tokio::time::timeout(Duration::from_secs(5), async {
    while !dropped.load(Ordering::Acquire) {
      drop_notify.notified().await;
    }
  })
  .await
  .expect("server-side stream must be dropped promptly after RST_STREAM");

  tokio::time::timeout(Duration::from_secs(5), ctx.fiber().dispose()).await.expect("server shutdown must not hang after RST_STREAM cancellation").unwrap();
}

// ---------------------------------------------------------------------------
// SSR streaming (feature = "ssr")
// ---------------------------------------------------------------------------

#[cfg(feature = "ssr")]
mod ssr {
  use std::sync::Arc;
  use std::sync::atomic::{AtomicBool, Ordering};

  use crate::common::{TestRequest, send, start_server};
  use cordis_core::Context;
  use cordis_server::{BodyLimit, CompressionConfig, FinalizedBody, Headers, Request, RouteOptions, Server, ServerConfig};
  use cordis_ssr::{ErrorMode, PageInfo, RenderHead, RenderOptions, ResponseMeta, SsrError, document, h, suspense, try_suspense};
  use futures_util::StreamExt;

  #[tokio::test]
  async fn set_html_stream_with_options_defaults_and_streamed_chunks() {
    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;

    server
      .get(
        &ctx,
        "/stream",
        Arc::new(|_req, res, _| {
          Box::pin(async move {
            let page = document("en", h("head").child(h("title").text("Stream Page")), h("body").child(h("main").child(suspense(h("p").text("loading"), async { h("p").text("loaded-chunk") }))));
            res.set_html_stream_with_options(page, RenderOptions::default());
            Ok(None)
          })
        }),
        RouteOptions::new(),
      )
      .unwrap();

    let resp = send(&server, TestRequest::get("/stream")).await;
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers().get("content-type").as_deref(), Some("text/html; charset=utf-8"));
    assert_eq!(resp.headers().get("x-content-type-options").as_deref(), Some("nosniff"));
    assert_eq!(resp.headers().get("cache-control").as_deref(), Some("no-store"));

    let html = resp.text();
    assert!(html.contains("<!doctype html>"), "html: {html}");
    assert!(html.contains("loading"), "html: {html}");
    assert!(html.contains("loaded-chunk"), "html: {html}");

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn set_html_stream_with_options_propagates_response_meta_status_headers_and_seals() {
    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;
    let late_write_succeeded = Arc::new(AtomicBool::new(true));
    let late_flag = Arc::clone(&late_write_succeeded);

    server
      .get(
        &ctx,
        "/not-found",
        Arc::new(move |_req, res, _| {
          let late_flag = Arc::clone(&late_flag);
          Box::pin(async move {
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
            let opts = RenderOptions::new().with_response_meta(meta.clone());
            res.set_html_stream_with_options(page, opts);
            assert!(meta.is_sealed());
            Ok(None)
          })
        }),
        RouteOptions::new(),
      )
      .unwrap();

    server
      .get(
        &ctx,
        "/protected",
        Arc::new(|req, res, _| {
          Box::pin(async move {
            let meta = ResponseMeta::new();
            let opts = RenderOptions::new().with_response_meta(meta.clone());
            let info = PageInfo::new(req.path().to_owned(), "Protected").with_response_meta(meta.clone());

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
            Ok(None)
          })
        }),
        RouteOptions::new(),
      )
      .unwrap();

    let nf = send(&server, TestRequest::get("/not-found")).await;
    assert_eq!(nf.status(), 404);
    assert_eq!(nf.headers().get("cache-control").as_deref(), Some("public, max-age=60"));
    assert_eq!(nf.headers().get("content-type").as_deref(), Some("text/html; charset=utf-8"));
    assert_eq!(nf.headers().get("x-content-type-options").as_deref(), Some("nosniff"));
    assert_eq!(nf.headers().get_all("set-cookie"), vec!["a=1; Path=/", "b=2; HttpOnly"]);
    assert!(nf.headers().get("x-clean").is_none());
    assert!(nf.headers().get("x-injected").is_none());
    assert!(nf.text().contains("Resource Missing"));
    assert!(!late_write_succeeded.load(Ordering::SeqCst), "late mutation inside Suspense must return false");

    let redir = send(&server, TestRequest::get("/protected")).await;
    assert_eq!(redir.status(), 302);
    assert_eq!(redir.headers().get("location").as_deref(), Some("/login"));
    assert!(redir.text().contains("Redirecting"));

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn set_html_stream_with_options_propagates_strict_and_fallback_errors() {
    let ctx = Context::new();
    let server = Server::new_in_memory(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).unwrap();

    server
      .get(
        &ctx,
        "/strict-err",
        Arc::new(|_req, res, _| {
          Box::pin(async move {
            let page = document(
              "en",
              h("head").child(h("title").text("Strict")),
              h("body").child(try_suspense(h("p").text("loading"), async { Err::<cordis_ssr::Html, SsrError>(SsrError::Deferred("boom".into())) })),
            );
            res.set_html_stream_with_options(page, RenderOptions::new().with_error_mode(ErrorMode::Strict));
            Ok(None)
          })
        }),
        RouteOptions::new(),
      )
      .unwrap();

    server
      .get(
        &ctx,
        "/fallback-err",
        Arc::new(|_req, res, _| {
          Box::pin(async move {
            let page = document(
              "en",
              h("head").child(h("title").text("Fallback")),
              h("body").child(try_suspense(h("p").text("loading"), async { Err::<cordis_ssr::Html, SsrError>(SsrError::Deferred("boom".into())) })),
            );
            res.set_html_stream_with_options(page, RenderOptions::new().with_error_mode(ErrorMode::Fallback));
            Ok(None)
          })
        }),
        RouteOptions::new(),
      )
      .unwrap();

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
    let mut s = stream.into_inner().unwrap();
    let mut body = Vec::new();
    while let Some(item) = s.next().await {
      body.extend_from_slice(&item.expect("fallback mode should not error"));
    }
    let html = String::from_utf8(body).unwrap();
    assert!(html.contains("temporarily unavailable"), "html: {html}");

    ctx.fiber().dispose().await.unwrap();
  }

  #[tokio::test]
  async fn set_html_stream_with_options_rotates_csp_nonces_matches_suspense_scripts_and_preserves_custom_csp() {
    let ctx = Context::new();
    let server = start_server(&ctx, ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() }).await;
    let base_opts = RenderOptions::new();

    let base_stream = base_opts.clone();
    server
      .get(
        &ctx,
        "/suspense-csp",
        Arc::new(move |_req, res, _| {
          let opts = base_stream.for_request();
          Box::pin(async move {
            let page = document("en", h("head").child(h("title").text("CSP")), h("body").child(suspense(h("p").text("loading"), async { h("p").text("resolved") })));
            res.set_html_stream_with_options(page, opts);
            Ok(None)
          })
        }),
        RouteOptions::new(),
      )
      .unwrap();

    let base_meta_csp = base_opts.clone();
    server
      .get(
        &ctx,
        "/meta-csp",
        Arc::new(move |_req, res, _| {
          let opts = base_meta_csp.for_request();
          Box::pin(async move {
            opts.response.insert_header("content-security-policy", "default-src 'none'; script-src 'self'");
            res.set_html_stream_with_options(h("p").text("meta-csp"), opts);
            Ok(None)
          })
        }),
        RouteOptions::new(),
      )
      .unwrap();

    let base_mw_csp = base_opts.clone();
    server
      .get(
        &ctx,
        "/middleware-csp",
        Arc::new(move |_req, res, _| {
          let opts = base_mw_csp.for_request();
          Box::pin(async move {
            res.set_header("Content-Security-Policy", "default-src 'self'; script-src 'strict-dynamic'");
            res.set_html_with_options("<p>buffered-mw-csp</p>", &opts);
            Ok(None)
          })
        }),
        RouteOptions::new(),
      )
      .unwrap();

    let mut seen_nonces = Vec::new();
    for _ in 0..2 {
      let resp = send(&server, TestRequest::get("/suspense-csp")).await;
      assert_eq!(resp.status(), 200);
      let csp = resp.headers().get("content-security-policy").expect("CSP header present");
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
    assert_eq!(meta_resp.status(), 200);
    assert_eq!(meta_resp.headers().get("content-security-policy").as_deref(), Some("default-src 'none'; script-src 'self'"));

    let mw_resp = send(&server, TestRequest::get("/middleware-csp")).await;
    assert_eq!(mw_resp.status(), 200);
    assert_eq!(mw_resp.headers().get("content-security-policy").as_deref(), Some("default-src 'self'; script-src 'strict-dynamic'"));

    ctx.fiber().dispose().await.unwrap();
  }
}

#[cfg(feature = "compression")]
#[tokio::test]
async fn stream_compression_respects_threshold_for_sized_streams_and_static_files() {
  let ctx = Context::new();
  let cfg = ServerConfig { compression: CompressionConfig { enabled: true, threshold: 64, ..CompressionConfig::default() }, ..ServerConfig::default() };
  let server = start_server(&ctx, cfg).await;

  let below = "a".repeat(32);
  let at = "b".repeat(64);
  let above = "c".repeat(128);

  // Explicit FinalizedBody::Stream content_length: below, at, and above threshold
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

  // Header Content-Length with Response::stream: below, at, and above threshold
  for (path, payload) in [("/header-below", below.clone()), ("/header-at", at.clone()), ("/header-above", above.clone())] {
    server
      .get(
        &ctx,
        path,
        Arc::new(move |_, res, _| {
          let data = payload.clone();
          Box::pin(async move {
            res
              .set_header("content-type", "text/plain; charset=utf-8")
              .set_header("content-length", data.len().to_string())
              .stream(Box::pin(stream::iter(vec![Ok::<_, ServerError>(Bytes::from(data))])));
            Ok(None)
          })
        }),
        RouteOptions::new(),
      )
      .unwrap();
  }

  // Unknown-length stream (no explicit content_length and no Content-Length header) still compresses
  let unknown = below.clone();
  server
    .get(
      &ctx,
      "/unknown-len",
      Arc::new(move |_, res, _| {
        let data = unknown.clone();
        Box::pin(async move {
          res.set_header("content-type", "text/plain; charset=utf-8").stream(Box::pin(stream::iter(vec![Ok::<_, ServerError>(Bytes::from(data))])));
          Ok(None)
        })
      }),
      RouteOptions::new(),
    )
    .unwrap();

  for path in ["/explicit-below", "/header-below"] {
    let r = send(&server, TestRequest::get(path).header("accept-encoding", "gzip")).await;
    assert_eq!(r.status(), 200);
    assert!(r.headers().get("content-encoding").is_none(), "{path} below threshold must not be compressed");
    assert_eq!(r.headers().get("content-length").as_deref(), Some("32"), "{path} must preserve Content-Length");
    assert_eq!(r.text(), below);
  }

  for (path, expected) in [("/explicit-at", &at), ("/explicit-above", &above), ("/header-at", &at), ("/header-above", &above), ("/unknown-len", &below)] {
    let r = send(&server, TestRequest::get(path).header("accept-encoding", "gzip")).await;
    assert_eq!(r.status(), 200);
    assert_eq!(r.headers().get("content-encoding").as_deref(), Some("gzip"), "{path} should be gzip-compressed");
    let raw = decompress_all(CompressionEncoding::Gzip, r.body());
    assert_eq!(String::from_utf8(raw).unwrap(), *expected);
  }

  ctx.fiber().dispose().await.unwrap();

  // Small static files under default CompressionConfig (1024-byte threshold) stay uncompressed
  #[cfg(feature = "static-files")]
  {
    use crate::common::TempDirGuard;
    use cordis_fs::{Fs, LocalFs};
    use cordis_server::static_files::{self, StaticConfig};

    let tmp = TempDirGuard::new("cordis-stream-comp-static");
    let small_body = "x".repeat(100);
    let large_body = "y".repeat(2048);
    std::fs::write(tmp.path().join("small.txt"), &small_body).unwrap();
    std::fs::write(tmp.path().join("large.txt"), &large_body).unwrap();

    let ctx = Context::new();
    let fs = Fs::new();
    let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
    ctx.provide(Arc::new(fs)).unwrap();
    let server = start_server(&ctx, ServerConfig::default()).await;
    static_files::register(&ctx, StaticConfig { root: tmp.path().to_string_lossy().into_owned(), fallthrough: false, ..StaticConfig::default() }).unwrap();

    let small_resp = send(&server, TestRequest::get("/small.txt").header("accept-encoding", "gzip")).await;
    assert_eq!(small_resp.status(), 200);
    assert!(small_resp.headers().get("content-encoding").is_none(), "small static file below 1024B threshold must not be compressed");
    assert_eq!(small_resp.headers().get("content-length").as_deref(), Some("100"));
    assert_eq!(small_resp.text(), small_body);

    let large_resp = send(&server, TestRequest::get("/large.txt").header("accept-encoding", "gzip")).await;
    assert_eq!(large_resp.status(), 200);
    assert_eq!(large_resp.headers().get("content-encoding").as_deref(), Some("gzip"));
    let decompressed = decompress_all(CompressionEncoding::Gzip, large_resp.body());
    assert_eq!(String::from_utf8(decompressed).unwrap(), large_body);

    ctx.fiber().dispose().await.unwrap();
  }
}
