#[cfg(feature = "static-files")]
use std::collections::VecDeque;
#[cfg(feature = "static-files")]
use std::path::{Path, PathBuf};
#[cfg(feature = "compression")]
use std::pin::Pin;
use std::sync::Arc;
#[cfg(feature = "static-files")]
use std::sync::Mutex;
#[cfg(any(feature = "tls", feature = "static-files"))]
use std::sync::atomic::AtomicUsize;
#[cfg(any(feature = "compression", feature = "tls", feature = "ssr", feature = "static-files"))]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(feature = "compression")]
use std::task::Poll;
use std::time::Duration;

use bytes::Bytes;
#[cfg(feature = "static-files")]
use cordis_core::Context;
#[cfg(feature = "static-files")]
use cordis_fs::{
  BoxFuture, Capabilities, Fs, FsError, FsErrorCode, FsIntercept, FsPermissionSet, FsProvider, FsResult, LocalFs, OpContext, ReadOptions, ReadResult, RealpathResult, ResolveAndStatResult,
  StatOptions, Stats, SupportedOps,
};
#[cfg(feature = "tls")]
use cordis_server::BodyLimit;
#[cfg(any(feature = "compression", feature = "tls"))]
use cordis_server::RouteOptions;
#[cfg(any(feature = "compression", feature = "static-files"))]
use cordis_server::Server;
#[cfg(feature = "json")]
use cordis_server::Sse;
#[cfg(feature = "compression")]
use cordis_server::compression::BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD;
#[cfg(feature = "static-files")]
use cordis_server::http::{decode_percent_lenient, if_range_matches};
use cordis_server::http::{format_http_date, is_fresh};
#[cfg(feature = "tls")]
use cordis_server::sse::SSE_CONTENT_TYPE;
use cordis_server::sse::{SseEvent, SseKeepAlive};
#[cfg(feature = "static-files")]
use cordis_server::static_files::{self, DotfilesPolicy, StaticConfig, parse_single_byte_range};
use cordis_server::{BoxNativeByteStream, CompressionConfig, ErrorFormat, FinalizedBody, NativeBytes, ServerError};
#[cfg(feature = "compression")]
use cordis_server::{CompressionEncoding, HttpResponseData};
#[cfg(feature = "static-files")]
use cordis_server::{Headers, ServerConfig, ServerIntercept};
#[cfg(feature = "ssr")]
use cordis_ssr::{
  ErrorMode, Html, NoncePolicy, PageInfo, RenderHead, RenderOptions, ResponseMeta, SsrError, blocking, document, fragment, h, prepare_stream_with_options, suspense, try_blocking, try_suspense,
};
#[cfg(feature = "compression")]
use futures_util::Stream;
#[cfg(any(feature = "compression", feature = "ssr", feature = "static-files", feature = "tls"))]
use futures_util::StreamExt;
#[cfg(any(feature = "tls", all(unix, feature = "static-files")))]
use futures_util::future::join_all;
use futures_util::stream;
#[cfg(feature = "tls")]
use ntex::http::{Method, Version};
#[cfg(feature = "static-files")]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(feature = "tls")]
use tokio::sync::Barrier;
use tokio::sync::{Notify, mpsc};
#[cfg(feature = "static-files")]
use url::Url;

#[cfg(feature = "json")]
use crate::common::FailingSerialize;
#[cfg(any(feature = "compression", feature = "ssr"))]
use crate::common::assert_stream_err;
#[cfg(any(feature = "ssr", feature = "static-files"))]
use crate::common::no_comp_cfg;
#[cfg(any(feature = "compression", feature = "tls", feature = "static-files"))]
use crate::common::text_route;
#[cfg(any(feature = "json", feature = "ssr"))]
use crate::common::typed_get;
#[cfg(feature = "compression")]
use crate::common::{ALL_ENCS, assert_compressed_get, assert_stream_roundtrip, decompress_all, inject_compressed_bytes, inject_compressed_stream, make_repeated_chunks, yielding_stream};
#[cfg(feature = "static-files")]
use crate::common::{HookedLocalFs, StaticApp, TempDir, connect_loopback, mount_static, mount_static_no_comp, read_keep_alive_response, root_text_fallback, send_get_hdr, start_server, write_files};
use crate::common::{TestRequest, assert_internal_err, collect_stream, dispose, get_sync, hdrs, inject_raw, read_stream_until_eof_paced, send, send_ae, send_get, start_no_comp, start_with, timed};
#[cfg(feature = "ssr")]
use crate::common::{TestResponse, in_mem};
#[cfg(feature = "tls")]
use crate::common::{run_h2_client, start_h2_server};

#[tokio::test]
async fn compression_sse_etag_security_headers_and_error_formats() {
  let (ctx, server) = start_with(|c| {
    c.error_format = ErrorFormat::ProblemDetails;
    c.compression = CompressionConfig { enabled: true, threshold: 32, ..CompressionConfig::default() };
  })
  .await;

  get_sync(&server, &ctx, "/compress", |_, res| {
    res.set_header("etag", "\"abc\"").text("compressible-payload-".repeat(20));
    Ok(())
  });
  get_sync(&server, &ctx, "/events", |_, res| {
    res.sse(stream::iter(vec![Ok::<_, ServerError>(SseEvent::new().event("ping")?.id("1")?.data("line1\nline2"))]));
    Ok(())
  });
  get_sync(&server, &ctx, "/panic", |_, _| panic!("boom"));

  let gz = send_ae(&server, "/compress", "gzip").await;
  assert_eq!(gz.status, 200);
  #[cfg(feature = "compression")]
  {
    assert_eq!((gz.header("content-encoding").as_deref(), gz.header("etag").as_deref()), (Some("gzip"), Some("W/\"abc\"")));
    assert!(gz.header("vary").unwrap_or_default().contains("Accept-Encoding"));
  }
  assert_eq!(gz.header("x-content-type-options").as_deref(), Some("nosniff"));
  assert!(gz.headers().has("x-request-id"));

  let sse = send_ae(&server, "/events", "gzip").await;
  assert_eq!((sse.status, sse.header("content-encoding"), sse.text()), (200, None, "event: ping\nid: 1\ndata: line1\ndata: line2\n\n".to_owned()));
  assert_internal_err(SseEvent::new().event("bad\nname"), "SSE");

  let pan = send_get(&server, "/panic").await;
  assert_eq!((pan.status, pan.header("content-type").as_deref()), (500, Some("application/problem+json")));
  let pan_body = pan.text();
  assert!(pan_body.contains("Internal Server Error") && pan_body.contains("INTERNAL_ERROR") && !pan_body.contains("boom"), "unexpected 500 body: {pan_body}");

  assert!(is_fresh(&hdrs(&[("if-none-match", "W/\"abc\"")]), Some("\"abc\""), None));
  assert_eq!(format_http_date(0).as_deref(), Some("Thu, 01 Jan 1970 00:00:00 GMT"));

  dispose(&ctx).await;
}

#[tokio::test]
async fn sse_retry_comment_keepalive_and_cr_injection() {
  let frame = SseEvent::new().comment("welcome").unwrap().retry(Duration::from_millis(2500)).event("update").unwrap().id("7").unwrap().data("hello").into_bytes();
  assert_eq!(&frame[..], b":welcome\nretry: 2500\nevent: update\nid: 7\ndata: hello\n\n");

  for (input, expected) in [
    ("", b"data: \n\n".as_slice()),
    ("a\rb", b"data: a\ndata: b\n\n"),
    ("a\r\rb", b"data: a\ndata: \ndata: b\n\n"),
    ("a\r\nb\rc\nd", b"data: a\ndata: b\ndata: c\ndata: d\n\n"),
    ("hello\r", b"data: hello\ndata: \n\n"),
    ("hello\r\n", b"data: hello\ndata: \n\n"),
    ("hello\n", b"data: hello\ndata: \n\n"),
    ("\n\r", b"data: \ndata: \ndata: \n\n"),
  ] {
    let f = SseEvent::new().data(input).into_bytes();
    assert!(!f.contains(&b'\r') && &f[..] == expected, "input={input:?} frame={f:?}");
  }
  for bad in ["bad\rval", "bad\nval", "bad\r\nval"] {
    assert_internal_err(SseEvent::new().event(bad), "SSE");
    assert_internal_err(SseEvent::new().id(bad), "SSE");
    assert_internal_err(SseEvent::new().comment(bad), "SSE");
    assert_internal_err(SseKeepAlive::new().text(bad), "SSE");
  }
  assert_internal_err(SseEvent::new().id("bad\0id"), "SSE");

  let untrusted = "hello\r\revent: injected\rid: spoofed\rretry: 100\rdata: marker";
  assert!(!SseEvent::new().event("message").unwrap().id("1").unwrap().data(untrusted).into_bytes().contains(&b'\r'));

  let (ctx, server) = start_no_comp().await;
  get_sync(&server, &ctx, "/sse-basic", |_, res| {
    res.sse(stream::iter([Ok::<_, ServerError>(SseEvent::new().comment("ignored-comment")?.retry(Duration::from_millis(3000)).event("tick")?.id("1")?.data("payload"))]));
    Ok(())
  });
  get_sync(&server, &ctx, "/sse-cr", move |_, res| {
    res.sse(stream::iter([Ok::<_, ServerError>(SseEvent::new().event("message")?.id("1")?.data(untrusted))]));
    Ok(())
  });
  get_sync(&server, &ctx, "/sse-zero", |_, res| {
    res.sse_with_keepalive(stream::iter([Ok::<_, ServerError>(SseEvent::new().data("zero-ok"))]), SseKeepAlive::new().interval(Duration::ZERO).event(SseEvent::new().data("unused")));
    Ok(())
  });

  let (send_second, next_reset_ev) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
  let (send_second_h, next_reset_ev_h) = (Arc::clone(&send_second), Arc::clone(&next_reset_ev));
  get_sync(&server, &ctx, "/sse-ka", move |_, res| {
    let gate = Arc::clone(&send_second_h);
    let (tx, mut rx) = mpsc::channel::<Result<SseEvent, ServerError>>(4);
    tokio::spawn(async move {
      let _ = tx.send(Ok(SseEvent::new().data("first"))).await;
      timed(gate.notified(), "SSE keepalive test must release second event").await;
      let _ = tx.send(Ok(SseEvent::new().data("second"))).await;
    });
    res.sse_with_keepalive(stream::poll_fn(move |cx| rx.poll_recv(cx)), SseKeepAlive::new().interval(Duration::from_millis(25)).text("hb")?);
    Ok(())
  });
  get_sync(&server, &ctx, "/sse-reset", move |_, res| {
    let gate = Arc::clone(&next_reset_ev_h);
    let (tx, mut rx) = mpsc::channel::<Result<SseEvent, ServerError>>(4);
    tokio::spawn(async move {
      for i in 0..3 {
        timed(gate.notified(), "SSE reset test must release next event").await;
        let _ = tx.send(Ok(SseEvent::new().data(format!("e{i}")))).await;
      }
    });
    res.sse_with_keepalive(stream::poll_fn(move |cx| rx.poll_recv(cx)), SseKeepAlive::new().interval(Duration::from_secs(2)).text("should-not-fire")?);
    Ok(())
  });

  let http = cordis_http::Http::register(&ctx, Default::default()).unwrap();
  let basic = http.get(format!("{}/sse-basic", server.public_url())).send().await.unwrap();
  assert_eq!((basic.status, basic.headers.get("content-type"), basic.headers.get("cache-control")), (200, Some("text/event-stream"), Some("no-cache")));
  assert_eq!(basic.text().await.unwrap(), ":ignored-comment\nretry: 3000\nevent: tick\nid: 1\ndata: payload\n\n");

  let cr_resp = http.get(format!("{}/sse-cr", server.public_url())).send().await.unwrap();
  assert_eq!(cr_resp.status, 200);
  let cr_body = cr_resp.text().await.unwrap();
  assert_eq!(cr_body, "event: message\nid: 1\ndata: hello\ndata: \ndata: event: injected\ndata: id: spoofed\ndata: retry: 100\ndata: data: marker\n\n");

  let mut released = false;
  let ka_text = read_stream_until_eof_paced(&server, "/sse-ka", |s| {
    if !released && s.contains("data: first\n\n") && s.contains(":hb\n\n") {
      released = true;
      send_second.notify_one();
    }
  })
  .await;
  assert!(ka_text.contains("HTTP/1.1 200") && ka_text.contains("data: first\n\n") && ka_text.contains(":hb\n\n") && ka_text.contains("data: second\n\n"));

  let mut sent_idx = 0usize;
  next_reset_ev.notify_one();
  let reset_text = read_stream_until_eof_paced(&server, "/sse-reset", |s| {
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

  let zero_resp = send_get(&server, "/sse-zero").await;
  assert_eq!((zero_resp.status, zero_resp.text()), (200, "data: zero-ok\n\n".to_owned()));
  dispose(&ctx).await;
}

#[cfg(feature = "json")]
#[tokio::test]
async fn sse_wrapper_and_json_data_over_typed_handlers() {
  #[derive(serde::Serialize, serde::Deserialize, Debug, PartialEq)]
  struct Tick {
    seq: u32,
    msg: String,
  }

  // SseEvent::json_data with borrowed and owned payloads plus serialization failure.
  let borrowed = Tick { seq: 1, msg: "hello".into() };
  let b_frame = SseEvent::new().event("tick").unwrap().json_data(&borrowed).unwrap().into_bytes();
  assert_eq!(&b_frame[..], b"event: tick\ndata: {\"seq\":1,\"msg\":\"hello\"}\n\n");
  let o_frame = SseEvent::new().json_data(Tick { seq: 2, msg: "owned".into() }).unwrap().into_bytes();
  assert_eq!(&o_frame[..], b"data: {\"seq\":2,\"msg\":\"owned\"}\n\n");
  assert_internal_err(SseEvent::new().json_data(FailingSerialize("sse json boom")), "sse json boom");

  let (ctx, server) = start_no_comp().await;
  server
    .handle(&ctx, "GET", "/typed-sse", |_: cordis_server::Request| async {
      let ev1 = SseEvent::new().event("tick")?.id("1")?.json_data(Tick { seq: 1, msg: "alpha".into() })?;
      let ev2 = SseEvent::new().event("tick")?.id("2")?.json_data(Tick { seq: 2, msg: "beta".into() })?;
      Ok::<_, ServerError>(Sse::new(stream::iter([Ok::<_, ServerError>(ev1), Ok(ev2)])))
    })
    .unwrap();

  let send_second = Arc::new(Notify::new());
  let send_second_h = Arc::clone(&send_second);
  typed_get(&server, &ctx, "/typed-sse-ka", move |_| {
    let gate = Arc::clone(&send_second_h);
    async move {
      let (tx, mut rx) = mpsc::channel::<Result<SseEvent, ServerError>>(4);
      tokio::spawn(async move {
        let _ = tx.send(SseEvent::new().json_data(Tick { seq: 10, msg: "first".into() })).await;
        timed(gate.notified(), "typed SSE keepalive test must release second event").await;
        let _ = tx.send(SseEvent::new().json_data(Tick { seq: 11, msg: "second".into() })).await;
      });
      let ka = SseKeepAlive::new().interval(Duration::from_millis(25)).text("hb")?;
      Ok::<_, ServerError>(Sse::new(stream::poll_fn(move |cx| rx.poll_recv(cx))).keep_alive(ka))
    }
  });

  let resp = send_get(&server, "/typed-sse").await;
  assert_eq!((resp.status(), resp.text().as_str()), (200, "event: tick\nid: 1\ndata: {\"seq\":1,\"msg\":\"alpha\"}\n\nevent: tick\nid: 2\ndata: {\"seq\":2,\"msg\":\"beta\"}\n\n"));
  resp.assert_headers(&[("content-type", Some("text/event-stream")), ("cache-control", Some("no-cache"))]);

  let mut released = false;
  let ka_text = read_stream_until_eof_paced(&server, "/typed-sse-ka", |s| {
    if !released && s.contains("data: {\"seq\":10,\"msg\":\"first\"}\n\n") && s.contains(":hb\n\n") {
      released = true;
      send_second.notify_one();
    }
  })
  .await;
  assert!(
    ka_text.contains("HTTP/1.1 200") && ka_text.contains("data: {\"seq\":10,\"msg\":\"first\"}\n\n") && ka_text.contains(":hb\n\n") && ka_text.contains("data: {\"seq\":11,\"msg\":\"second\"}\n\n"),
    "unexpected typed SSE keep-alive output: {ka_text}"
  );

  dispose(&ctx).await;
}

#[cfg(feature = "compression")]
#[tokio::test]
async fn buffered_and_streaming_compression_single_worker_roundtrip_and_responsiveness() {
  assert_eq!(BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD, 16 * 1024);

  let (ctx, server) = start_with(|c| {
    c.workers = Some(1);
    c.compression = CompressionConfig::default();
  })
  .await;
  text_route(&server, &ctx, "GET", "/ping", "pong");

  let small_payload = "cordis-small-inline-compression-payload\n".repeat(64);
  assert!(small_payload.len() >= 1024 && small_payload.len() < BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD);
  let large_payload = format!("{{\"items\":[{}]}}", (0..4096).map(|i| format!("{{\"id\":{i},\"name\":\"cordis-item-{i:05}\"}}")).collect::<Vec<_>>().join(","));
  assert!(large_payload.len() >= 128 * 1024);

  let large_entered = Arc::new(Notify::new());
  for (path, body, ct, etag, notify) in [
    ("/small", Bytes::from(small_payload.clone()), "text/plain; charset=utf-8", "\"small-v1\"", None),
    ("/large", Bytes::from(large_payload.clone()), "application/json", "\"large-v1\"", Some(Arc::clone(&large_entered))),
  ] {
    get_sync(&server, &ctx, path, move |_, res| {
      if let Some(ref n) = notify {
        n.notify_waiters();
      }
      res.set_header("content-type", ct).set_header("etag", etag).bytes(body.clone());
      Ok(())
    });
  }

  for (path, expected, expected_etag) in [("/small", small_payload.as_bytes(), "W/\"small-v1\""), ("/large", large_payload.as_bytes(), "W/\"large-v1\"")] {
    for enc in ALL_ENCS {
      let resp = assert_compressed_get(&server, path, enc, expected).await;
      assert_eq!(resp.header("etag").as_deref(), Some(expected_etag), "{path} {enc:?}");
      assert!(resp.header("vary").is_some_and(|v| v.to_ascii_lowercase().contains("accept-encoding")));
      let cl: usize = resp.header("content-length").expect("Content-Length").parse().unwrap();
      assert_eq!(cl, resp.body.len());
      assert!(resp.body.len() < expected.len());
    }
  }

  let head = send(&server, TestRequest::head("/large").header("Accept-Encoding", "br")).await;
  assert_eq!((head.status, head.headers().has("content-encoding"), head.header("content-length").as_deref(), head.body.is_empty()), (200, false, Some(large_payload.len().to_string().as_str()), true));

  // Inline fallback outside a Tokio runtime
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

  // Concurrent /ping responsiveness during large buffered compression
  let ping_loop = |srv: Server| {
    tokio::spawn(async move {
      for _ in 0..8 {
        let resp = send_get(&srv, "/ping").await;
        assert_eq!((resp.status, resp.body.as_slice()), (200, b"pong".as_slice()));
      }
    })
  };

  let large_notified = large_entered.notified();
  tokio::pin!(large_notified);
  large_notified.as_mut().enable();
  let large_tasks: Vec<_> = (0..6)
    .map(|i| {
      let enc = if i % 2 == 0 { CompressionEncoding::Br } else { CompressionEncoding::Gzip };
      let (expected, srv) = (large_payload.clone(), server.clone());
      tokio::spawn(async move {
        let _ = assert_compressed_get(&srv, "/large", enc, expected.as_bytes()).await;
      })
    })
    .collect();
  tokio::time::timeout(Duration::from_secs(5), large_notified).await.expect("/large did not enter single worker");
  tokio::time::timeout(Duration::from_secs(2), ping_loop(server.clone())).await.expect("single-worker /ping stalled during buffered compression").unwrap();
  for t in large_tasks {
    t.await.unwrap();
  }

  // Concurrent /ping responsiveness interleaved mid-stream during 4 KiB and 32 KiB Brotli streams
  let (chunks_4k, expected_4k) = make_repeated_chunks(64, 4096, |i| format!("chunk-{i:03}-cordis-brotli-stream-body\n"));
  let (chunks_32k, expected_32k) = make_repeated_chunks(8, 32 * 1024, |i| format!("chunk-{i:03}-cordis-brotli-stream-body\n"));
  let (mid_4k, rel_4k) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
  let (mid_32k, rel_32k) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
  for (path, chunks, mid, rel) in [("/stream-4k", chunks_4k, Arc::clone(&mid_4k), Arc::clone(&rel_4k)), ("/stream-32k", chunks_32k, Arc::clone(&mid_32k), Arc::clone(&rel_32k))] {
    let chunks = Arc::new(chunks);
    get_sync(&server, &ctx, path, move |_, res| {
      let (chunks, mid, rel) = (Arc::clone(&chunks), Arc::clone(&mid), Arc::clone(&rel));
      let (tx, mut rx) = mpsc::channel::<Result<Bytes, ServerError>>(2);
      tokio::spawn(async move {
        let split = chunks.len() / 2;
        for c in &chunks[..split] {
          if tx.send(Ok(c.clone())).await.is_err() {
            return;
          }
        }
        mid.notify_one();
        timed(rel.notified(), "compression stream test must release second half").await;
        for c in &chunks[split..] {
          if tx.send(Ok(c.clone())).await.is_err() {
            return;
          }
        }
      });
      res.set_header("content-type", "text/plain; charset=utf-8").stream(Box::pin(stream::poll_fn(move |cx| rx.poll_recv(cx))));
      Ok(())
    });
  }
  for (path, expected, mid, rel) in [("/stream-4k", &expected_4k, &mid_4k, &rel_4k), ("/stream-32k", &expected_32k, &mid_32k, &rel_32k)] {
    let stream_srv = server.clone();
    let stream_task = tokio::spawn(async move { send_ae(&stream_srv, path, "br").await });
    tokio::time::timeout(Duration::from_secs(5), mid.notified()).await.expect("stream did not reach midpoint");
    assert!(!stream_task.is_finished(), "{path} finished before interleaved /ping ran");
    tokio::time::timeout(Duration::from_secs(2), ping_loop(server.clone())).await.expect("concurrent /ping stalled during stream").unwrap();
    assert!(!stream_task.is_finished(), "{path} must still be in-flight after interleaved /ping completed");
    rel.notify_one();
    let stream_resp = stream_task.await.unwrap();
    assert_eq!((stream_resp.status, stream_resp.header("content-encoding").as_deref()), (200, Some("br")));
    assert_eq!(decompress_all(CompressionEncoding::Br, stream_resp.body()), *expected);
  }

  dispose(&ctx).await;
}

#[cfg(feature = "compression")]
#[tokio::test]
async fn streaming_compression_roundtrip_parity_errors_drop_and_sync_fallback() {
  let (chunks_4k, expected_4k) = make_repeated_chunks(12, 4096, |i| format!("chunk-{i:02}-payload\n"));
  let (chunks_32, expected_32) = make_repeated_chunks(32, 4096, |i| format!("batch-{i:02}: cordis streaming compression payload\n"));
  let small_512: Vec<Bytes> = (0..6).map(|i| Bytes::from(format!("small-{i:02}-{}", "s".repeat(503)))).collect();
  let small_512_exp: Vec<u8> = small_512.iter().flat_map(|c| c.iter().copied()).collect();
  let large_mixed = vec![Bytes::from(vec![b'a'; 24 * 1024]), Bytes::from(vec![b'b'; 96 * 1024]), Bytes::from_static(b"tail-after-shrink")];
  let large_mixed_exp: Vec<u8> = large_mixed.iter().flat_map(|c| c.iter().copied()).collect();

  let (ctx, server) = start_with(|c| c.compression = CompressionConfig { enabled: true, threshold: 64, encodings: ALL_ENCS.to_vec(), mime_types: None }).await;
  let chunks_arc = Arc::new(chunks_32.clone());
  get_sync(&server, &ctx, "/stream-large", move |_, res| {
    res.set_header("content-type", "text/plain; charset=utf-8").stream(Box::pin(stream::iter((*chunks_arc).clone().into_iter().map(Ok))));
    Ok(())
  });

  for enc in ALL_ENCS {
    // Empty, small inline, ready 4 KiB, yielding 4 KiB, yielding 512 B + empty chunk, large >64 KiB + tail, loopback HTTP
    assert_stream_roundtrip(enc, Box::pin(stream::empty()), b"").await;
    let tiny = Bytes::from_static(b"small inline streaming payload");
    assert_stream_roundtrip(enc, Box::pin(stream::iter([Ok(tiny.clone())])), tiny.as_ref()).await;
    assert_stream_roundtrip(enc, Box::pin(stream::iter(chunks_4k.clone().into_iter().map(Ok))), &expected_4k).await;

    let mut small_with_empty = small_512.clone();
    small_with_empty.insert(2, Bytes::new());
    for (chunks, expected) in [(chunks_4k.clone(), expected_4k.as_slice()), (small_with_empty, small_512_exp.as_slice()), (large_mixed.clone(), large_mixed_exp.as_slice())] {
      let (input, prod) = yielding_stream(chunks, 1);
      assert_stream_roundtrip(enc, input, expected).await;
      timed(prod, "yielding stream producer did not finish").await.unwrap();
    }

    let resp = assert_compressed_get(&server, "/stream-large", enc, &expected_32).await;
    assert!(resp.body().len() < expected_32.len());

    // Inline (<16 KiB) and offloaded (>=16 KiB) upstream error propagation + immediate termination
    for (label, prefix_len) in [("inline-err", 512usize), ("offload-err", 24 * 1024)] {
      let (tx, mut rx) = mpsc::channel::<Result<Bytes, ServerError>>(1);
      let msg = format!("{label}-{enc:?}");
      let err_msg = msg.clone();
      let prod = tokio::spawn(async move {
        let _ = tx.send(Ok(Bytes::from(vec![b'z'; prefix_len]))).await;
        tokio::task::yield_now().await;
        let _ = tx.send(Err(ServerError::internal(err_msg))).await;
      });
      assert_stream_err(inject_compressed_stream(enc, Box::pin(stream::poll_fn(move |cx| rx.poll_recv(cx)))).await, &msg).await;
      timed(prod, "error stream producer did not finish").await.unwrap();
    }
  }

  // Immediate and mid-stream sync-iter error propagation
  let mut imm_err = inject_compressed_stream(CompressionEncoding::Br, Box::pin(stream::iter([Err::<Bytes, _>(ServerError::internal("boom-immediate"))]))).await;
  assert!(imm_err.next().await.unwrap().unwrap_err().to_string().contains("boom-immediate"));
  let mut mid_err = inject_compressed_stream(CompressionEncoding::Gzip, Box::pin(stream::iter([Ok(Bytes::from(vec![b'x'; 4096])), Err(ServerError::internal("boom-mid"))]))).await;
  assert!(mid_err.next().await.unwrap().unwrap_err().to_string().contains("boom-mid"));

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
  assert!(!drop_stream.next().await.unwrap().unwrap().is_empty());
  drop(drop_stream);
  tokio::time::timeout(Duration::from_secs(2), producer).await.expect("producer did not observe drop").unwrap();

  let mut cancel_stream = inject_compressed_stream(CompressionEncoding::Gzip, Box::pin(stream::iter((0..1000).map(|_| Ok::<_, ServerError>(Bytes::from(vec![b'x'; 8192])))))).await;
  assert!(matches!(cancel_stream.next().await, Some(Ok(_))));
  drop(cancel_stream);

  // Synchronous fallback outside a Tokio runtime
  let (sync_chunks, expected_sync) = (chunks_4k, expected_4k);
  let sync_out = std::thread::spawn(move || {
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    let mut init = std::pin::pin!(inject_compressed_stream(CompressionEncoding::Gzip, Box::pin(stream::iter(sync_chunks.into_iter().map(Ok)))));
    let std::task::Poll::Ready(mut s) = std::future::Future::poll(init.as_mut(), &mut cx) else { panic!("sync init must not return Pending") };
    let mut out = Vec::new();
    loop {
      match std::pin::Pin::new(&mut s).poll_next(&mut cx) {
        std::task::Poll::Ready(Some(Ok(b))) => out.extend_from_slice(&b),
        std::task::Poll::Ready(Some(Err(e))) => panic!("unexpected sync fallback error: {e}"),
        std::task::Poll::Ready(None) => return out,
        std::task::Poll::Pending => panic!("sync fallback outside Tokio must not return Pending"),
      }
    }
  })
  .join()
  .unwrap();
  assert_eq!(decompress_all(CompressionEncoding::Gzip, &sync_out), expected_sync);

  dispose(&ctx).await;
}

#[cfg(feature = "compression")]
#[test]
fn single_thread_reactor_offloads_4kib_batches_and_32kib_eof_flush() {
  let rt = tokio::runtime::Builder::new_current_thread().max_blocking_threads(1).enable_all().build().unwrap();
  rt.block_on(async {
    // 1. Cooperative task runs alongside 4 KiB streaming compression via spawn_blocking Poll::Pending yields.
    let (chunk_data, expected) = make_repeated_chunks(64, 4096, |i| format!("{{\"seq\":{i},\"msg\":\"cordis-stream-offload-check\"}}\n"));
    let done = Arc::new(AtomicBool::new(false));
    let done_coop = Arc::clone(&done);
    let coop_task = tokio::spawn(async move {
      let mut ticks = 0usize;
      timed(
        async {
          while !done_coop.load(Ordering::Relaxed) {
            ticks += 1;
            tokio::task::yield_now().await;
          }
        },
        "cooperative yield loop timed out waiting for stream tasks",
      )
      .await;
      ticks
    });

    let stream_tasks: Vec<_> = [CompressionEncoding::Br, CompressionEncoding::Gzip, CompressionEncoding::Zstd, CompressionEncoding::Br, CompressionEncoding::Gzip, CompressionEncoding::Zstd]
      .into_iter()
      .map(|enc| {
        let (chunks, expected) = (chunk_data.clone(), expected.clone());
        tokio::spawn(async move {
          let mut s = inject_compressed_stream(enc, Box::pin(stream::iter(chunks.into_iter().map(Ok)))).await;
          let (mut out, mut pending) = (Vec::new(), 0usize);
          while let Some(item) = futures_util::future::poll_fn(|cx| {
            let p = Pin::new(&mut s).poll_next(cx);
            pending += usize::from(p.is_pending());
            p
          })
          .await
          {
            out.extend_from_slice(&item.unwrap());
          }
          assert_eq!(decompress_all(enc, &out), expected);
          pending
        })
      })
      .collect();
    let mut total_pending = 0usize;
    for t in stream_tasks {
      total_pending += timed(t, "compressed stream task did not finish").await.unwrap();
    }
    done.store(true, Ordering::Relaxed);
    assert!(total_pending > 0 && timed(coop_task, "cooperative task did not finish").await.unwrap() >= 1);

    // 2. Async 4 KiB chunks yielded across Poll::Pending boundaries roundtrip cleanly.
    for enc in ALL_ENCS {
      let (input, prod) = yielding_stream(chunk_data.clone(), 1);
      assert_stream_roundtrip(enc, input, &expected).await;
      timed(prod, "yielding stream producer did not finish").await.unwrap();
    }

    // 3. 32 KiB chunk followed by delayed EOF must offload Enc::finish() on EOF.
    let block_32k = make_repeated_chunks(1, 32 * 1024, |_| "brotli-eof-offload-verification-line-0123456789\n".to_owned()).0.pop().unwrap();
    for enc in ALL_ENCS {
      let (tx, mut rx) = mpsc::channel::<Result<Bytes, ServerError>>(1);
      let (chunk_taken, waiting_for_eof) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
      let (ct_s, w_s) = (Arc::clone(&chunk_taken), Arc::clone(&waiting_for_eof));
      let mut s = inject_compressed_stream(
        enc,
        Box::pin(stream::poll_fn(move |cx| match rx.poll_recv(cx) {
          Poll::Ready(Some(item)) => {
            ct_s.store(true, Ordering::Release);
            Poll::Ready(Some(item))
          }
          Poll::Ready(None) => Poll::Ready(None),
          Poll::Pending => {
            if ct_s.load(Ordering::Acquire) {
              w_s.store(true, Ordering::Release);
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

      let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
      let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
      let blocker = tokio::task::spawn_blocking(move || {
        let _ = entered_tx.send(());
        let _ = release_rx.recv_timeout(Duration::from_secs(5));
      });
      timed(entered_rx, "blocking pool occupier did not start").await.unwrap();

      drop(tx);
      let eof_poll = futures_util::future::poll_fn(|cx| Poll::Ready(Pin::new(&mut s).poll_next(cx))).await;
      assert!(eof_poll.is_pending(), "EOF flush for 32 KiB {enc:?} must yield Poll::Pending while blocking pool is occupied");

      release_tx.send(()).unwrap();
      timed(blocker, "blocking pool occupier did not finish").await.unwrap();
      out.extend_from_slice(&collect_stream(s).await);
      assert_eq!(decompress_all(enc, &out), block_32k.as_ref());
    }
  });
}

#[cfg(feature = "compression")]
#[test]
fn concurrent_compressed_streams_do_not_stall_small_blocking_pool() {
  let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).max_blocking_threads(2).enable_all().build().unwrap();
  rt.block_on(async {
    let encodings = [
      CompressionEncoding::Gzip,
      CompressionEncoding::Deflate,
      CompressionEncoding::Br,
      CompressionEncoding::Zstd,
      CompressionEncoding::Gzip,
      CompressionEncoding::Deflate,
      CompressionEncoding::Br,
      CompressionEncoding::Zstd,
    ];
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
      tokio::time::timeout(Duration::from_secs(2), ready_rx).await.expect("stream did not poll upstream").unwrap();
    }
    let sum = tokio::time::timeout(Duration::from_secs(2), async {
      let mut total = 0usize;
      for h in (0..4usize).map(|i| tokio::task::spawn_blocking(move || i * 2 + 1)).collect::<Vec<_>>() {
        total += h.await.unwrap();
      }
      total
    })
    .await
    .expect("spawn_blocking stalled");
    assert_eq!(sum, 16);

    let (small, large) = (Bytes::from("small-chunk-payload\n".repeat(16)), Bytes::from("large-chunk-payload-for-offload\n".repeat(1024)));
    assert!(small.len() < BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD && large.len() >= BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD);
    let expected = [small.as_ref(), large.as_ref()].concat();
    for tx in &senders {
      tx.send(Ok(small.clone())).await.unwrap();
      tx.send(Ok(large.clone())).await.unwrap();
    }
    drop(senders);
    for task in tasks {
      let (_, enc, out) = tokio::time::timeout(Duration::from_secs(5), task).await.expect("stream task timed out").unwrap();
      assert_eq!(decompress_all(enc, &out), expected);
    }
  });
}

#[tokio::test]
async fn native_bytes_and_native_stream_over_loopback_and_inject() {
  let (ctx, server) = start_with(|c| c.compression = CompressionConfig { enabled: true, threshold: 32, ..CompressionConfig::default() }).await;

  let compressible = "native-zero-copy-payload-".repeat(8);
  let compressible_r = compressible.clone();
  get_sync(&server, &ctx, "/native-bytes", move |_, res| {
    res.set_header("content-type", "text/plain; charset=utf-8").native_bytes(NativeBytes::from(compressible_r.clone()));
    Ok(())
  });
  get_sync(&server, &ctx, "/native-empty", |_, res| {
    res.native_bytes(NativeBytes::new());
    Ok(())
  });
  get_sync(&server, &ctx, "/native-stream", |_, res| {
    let s: BoxNativeByteStream = Box::pin(stream::iter([Ok(NativeBytes::from_static(b"native-chunk-1-")), Ok(NativeBytes::new()), Ok(NativeBytes::from_static(b"native-chunk-2"))]));
    res.set_header("content-type", "text/plain; charset=utf-8").native_stream(s);
    Ok(())
  });
  get_sync(&server, &ctx, "/bytes-stream-empty", |_, res| {
    res.set_header("content-type", "text/plain; charset=utf-8").stream(Box::pin(stream::iter([Ok(Bytes::new()), Ok(Bytes::from_static(b"bytes-stream-ok")), Ok(Bytes::new())])));
    Ok(())
  });
  get_sync(&server, &ctx, "/redirect-empty", |_, res| {
    res.redirect_with_status(302, "/native-bytes")?;
    Ok(())
  });

  for (path, status, body, loc) in [
    ("/native-bytes", 200, compressible.as_str(), None),
    ("/native-empty", 200, "", None),
    ("/native-stream", 200, "native-chunk-1-native-chunk-2", None),
    ("/bytes-stream-empty", 200, "bytes-stream-ok", None),
    ("/redirect-empty", 302, "", Some("/native-bytes")),
  ] {
    let r = send_get(&server, path).await;
    assert_eq!((r.status, r.text().as_str(), r.header("location").as_deref()), (status, body, loc));
  }
  #[cfg(feature = "compression")]
  for (path, enc, expected) in [("/native-bytes", CompressionEncoding::Gzip, compressible.as_bytes()), ("/native-stream", CompressionEncoding::Br, b"native-chunk-1-native-chunk-2")] {
    let _ = assert_compressed_get(&server, path, enc, expected).await;
  }

  let inj_nb = inject_raw(&server, "GET", "/native-bytes", &[]).await;
  assert!(inj_nb.status == 200 && matches!(inj_nb.body, FinalizedBody::Bytes(ref b) if &b[..] == compressible.as_bytes()));
  for (path, status) in [("/native-empty", 200), ("/redirect-empty", 302)] {
    let r = inject_raw(&server, "GET", path, &[]).await;
    assert!(r.status == status && matches!(r.body, FinalizedBody::Empty));
  }
  let FinalizedBody::Stream { stream, .. } = inject_raw(&server, "GET", "/native-stream", &[]).await.body else { panic!("expected stream") };
  assert_eq!(collect_stream(stream.into_inner().unwrap()).await, b"native-chunk-1-native-chunk-2");
  dispose(&ctx).await;
}

// ---------------------------------------------------------------------------
// HTTP/2 streaming, multiplexing, SSE, and cancellation
// ---------------------------------------------------------------------------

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
async fn h2_streaming_body_limit_sse_and_rst_stream_cancellation() {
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
  server
    .on_with_options(&ctx, "POST", "/limited", RouteOptions::new().with_body_limit(BodyLimit::Bytes(1024)), |req, res| async move {
      let body = req.bytes().await?;
      res.text(format!("len={}", body.len()));
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/ping", |req, res| async move {
      assert!(req.bytes().await?.is_empty());
      res.text("pong-h2");
      Ok(())
    })
    .unwrap();

  let (sse_tx, sse_rx) = mpsc::channel::<Result<SseEvent, ServerError>>(8);
  let sse_slot = Arc::new(std::sync::Mutex::new(Some(sse_rx)));
  server
    .get_async(&ctx, "/events", move |_, res| {
      let rx = sse_slot.lock().unwrap().take().expect("SSE route called once");
      async move {
        res.sse(stream::unfold(rx, |mut rx| async move { timed(rx.recv(), "SSE event channel timed out").await.map(|ev| (ev, rx)) }));
        Ok(())
      }
    })
    .unwrap();

  let (dropped, drop_notify) = (Arc::new(AtomicBool::new(false)), Arc::new(Notify::new()));
  let (dropped_r, notify_r) = (Arc::clone(&dropped), Arc::clone(&drop_notify));
  server
    .get_async(&ctx, "/stream/cancel", move |_, res| {
      let (dropped, notify) = (Arc::clone(&dropped_r), Arc::clone(&notify_r));
      async move {
        let s = stream::unfold((0u64, StreamDropGuard { dropped, notify }), |(seq, guard)| async move {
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
      res.text(format!("sibling-ok-{}", req.param("n").unwrap_or_default()));
      Ok(())
    })
    .unwrap();

  let sse_producer = tokio::spawn(async move {
    for i in 1..=3 {
      sse_tx.send(Ok(SseEvent::new().event("tick").unwrap().id(i.to_string()).unwrap().data(format!("payload-{i}")))).await.unwrap();
    }
  });

  let emitted_chunks = Arc::new(AtomicUsize::new(0));
  let emitted_c = Arc::clone(&emitted_chunks);

  let (post, put, limited, ping, sse, cancel) = run_h2_client(cert_pem, move |client| async move {
    let mk = |slices: &[&'static [u8]]| stream::iter(slices.iter().map(|&s| Ok::<_, std::io::Error>(ntex::util::Bytes::from_static(s))).collect::<Vec<_>>());
    let hdr = |r: &ntex::client::ClientResponse, k: &str| r.headers().get(k).and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();

    let pr = client.request(Method::POST, format!("https://localhost:{port}/echo-post")).send_stream(mk(&[b"chunk-one-", b"chunk-two-", b"chunk-three"])).await.unwrap();
    let post = (pr.version(), pr.status().as_u16(), hdr(&pr, "x-had-content-length"), pr.body().await.unwrap().to_vec());

    let ur = client.request(Method::PUT, format!("https://localhost:{port}/echo-put")).send_stream(mk(&[b"alpha:", b"beta:", b"gamma"])).await.unwrap();
    let put = (ur.version(), ur.status().as_u16(), hdr(&ur, "x-had-content-length"), ur.body().await.unwrap().to_vec());

    let big_stream = Box::pin(stream::unfold(0usize, move |idx| {
      let c = Arc::clone(&emitted_c);
      async move {
        if idx >= 64 {
          return None;
        }
        c.fetch_add(1, Ordering::SeqCst);
        Some((Ok::<_, std::io::Error>(ntex::util::Bytes::from(vec![b'x'; 512])), idx + 1))
      }
    }));
    let lr = client.request(Method::POST, format!("https://localhost:{port}/limited")).send_stream(big_stream).await.unwrap();
    let limited = (lr.version(), lr.status().as_u16());

    let gr = client.request(Method::GET, format!("https://localhost:{port}/ping")).send().await.unwrap();
    let ping = (gr.version(), gr.status().as_u16(), gr.body().await.unwrap().to_vec());

    let mut sr = client.request(Method::GET, format!("https://localhost:{port}/events")).send().await.unwrap();
    let (sv, ss, sct, scc) = (sr.version(), sr.status().as_u16(), hdr(&sr, "content-type"), hdr(&sr, "cache-control"));
    let mut scol = String::new();
    while let Some(c) = sr.next().await {
      scol.push_str(&String::from_utf8_lossy(&c.unwrap()));
    }

    let mut cr = client.request(Method::GET, format!("https://localhost:{port}/stream/cancel")).send().await.unwrap();
    let (cv, cs) = (cr.version(), cr.status().as_u16());
    let first_chunk = cr.next().await.unwrap().unwrap().to_vec();
    drop(cr);
    let siblings = join_all((0..4).map(|i| {
      let client = client.clone();
      async move {
        let r = client.request(Method::GET, format!("https://localhost:{port}/stream/sibling/{i}")).send().await.unwrap();
        (i, r.version(), r.status().as_u16(), r.body().await.unwrap().to_vec())
      }
    }))
    .await;

    (post, put, limited, ping, (sv, ss, sct, scc, scol), (cv, cs, first_chunk, siblings))
  })
  .await;

  timed(sse_producer, "SSE producer did not finish").await.unwrap();
  assert_eq!((post.0, post.1, post.2.as_str(), post.3.as_slice()), (Version::HTTP_2, 200, "0", b"chunk-one-chunk-two-chunk-three".as_slice()));
  assert_eq!((put.0, put.1, put.2.as_str(), put.3.as_slice()), (Version::HTTP_2, 200, "0", b"alpha:beta:gamma".as_slice()));
  assert_eq!(limited, (Version::HTTP_2, 413));
  assert!(emitted_chunks.load(Ordering::SeqCst) >= 3);
  assert_eq!((ping.0, ping.1, ping.2.as_slice()), (Version::HTTP_2, 200, b"pong-h2".as_slice()));
  assert_eq!((sse.0, sse.1, sse.2.as_str(), sse.3.as_str()), (Version::HTTP_2, 200, SSE_CONTENT_TYPE, "no-cache"));
  assert_eq!(sse.4, "event: tick\nid: 1\ndata: payload-1\n\nevent: tick\nid: 2\ndata: payload-2\n\nevent: tick\nid: 3\ndata: payload-3\n\n");
  assert_eq!((cancel.0, cancel.1, cancel.2.as_slice()), (Version::HTTP_2, 200, b"chunk-0\n".as_slice()));
  for (i, ver, status, body) in cancel.3 {
    assert_eq!((ver, status, body), (Version::HTTP_2, 200, format!("sibling-ok-{i}").into_bytes()));
  }

  tokio::time::timeout(Duration::from_secs(5), async {
    loop {
      let mut n = std::pin::pin!(drop_notify.notified());
      n.as_mut().enable();
      if dropped.load(Ordering::Acquire) {
        break;
      }
      n.await;
    }
  })
  .await
  .expect("server-side stream must be dropped promptly after RST_STREAM");
  tokio::time::timeout(Duration::from_secs(5), ctx.fiber().dispose()).await.expect("shutdown hung").unwrap();
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn h2_concurrent_multiplexed_streams_over_single_connection() {
  const STREAM_COUNT: usize = 6;
  let (ctx, server, cert_pem) = start_h2_server(|c| c.max_connections = 1).await;
  let port = server.port();
  text_route(&server, &ctx, "GET", "/warmup", "ready");

  let (barrier, in_flight, peak) = (Arc::new(Barrier::new(STREAM_COUNT)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (b_r, cur_r, peak_r) = (Arc::clone(&barrier), Arc::clone(&in_flight), Arc::clone(&peak));
  server
    .get_async(&ctx, "/mux/:id", move |req, res| {
      let (barrier, cur, peak) = (Arc::clone(&b_r), Arc::clone(&cur_r), Arc::clone(&peak_r));
      async move {
        let active = cur.fetch_add(1, Ordering::AcqRel) + 1;
        peak.fetch_max(active, Ordering::AcqRel);
        tokio::time::timeout(Duration::from_secs(5), barrier.wait()).await.expect("multiplexed streams must arrive concurrently");
        cur.fetch_sub(1, Ordering::AcqRel);
        res.text(format!("stream-{}", req.param("id").unwrap_or_default()));
        Ok(())
      }
    })
    .unwrap();

  let results = run_h2_client(cert_pem, move |client| async move {
    let warm = client.request(Method::GET, format!("https://localhost:{port}/warmup")).send().await.unwrap();
    assert_eq!((warm.version(), warm.status().as_u16()), (Version::HTTP_2, 200));
    let _ = warm.body().await.unwrap();
    join_all((0..STREAM_COUNT).map(|i| {
      let client = client.clone();
      async move {
        let r = client.request(Method::GET, format!("https://localhost:{port}/mux/{i}")).send().await.unwrap();
        (i, r.version(), r.status().as_u16(), r.body().await.unwrap().to_vec())
      }
    }))
    .await
  })
  .await;

  assert_eq!((results.len(), peak.load(Ordering::Acquire)), (STREAM_COUNT, STREAM_COUNT));
  for (i, ver, status, body) in results {
    assert_eq!((ver, status, body), (Version::HTTP_2, 200, format!("stream-{i}").into_bytes()));
  }
  ctx.fiber().dispose().await.unwrap();
}

#[tokio::test]
async fn head_stream_and_empty_responses_reconcile_content_length() {
  let (ctx, server) = start_no_comp().await;

  let shared = Bytes::from(b"shared-payload".to_vec());
  let shared_c = shared.clone();
  get_sync(&server, &ctx, "/stale-bytes", |_, res| {
    res.set_header("content-length", "999").bytes(Bytes::from(b"hello".to_vec()));
    Ok(())
  });
  get_sync(&server, &ctx, "/shared-bytes", move |_, res| {
    res.set_header("content-length", "1").bytes(shared_c.clone());
    Ok(())
  });
  get_sync(&server, &ctx, "/head/dup", |_, res| {
    res.append_header("content-length", "99").append_header("content-length", "100").text("hello");
    Ok(())
  });
  for (path, cls) in [("/empty-nz", &["42"][..]), ("/empty-z", &["0"]), ("/head-decl", &["1234"]), ("/head-dup-empty", &["10", "20"]), ("/head-bad-empty", &["not-a-number"])] {
    get_sync(&server, &ctx, path, move |_, res| {
      for &cl in cls {
        res.append_header("content-length", cl);
      }
      res.status(200).bytes(Bytes::new());
      Ok(())
    });
  }
  get_sync(&server, &ctx, "/stream-mixed", |_, res| {
    res.stream(Box::pin(stream::iter(vec![Ok(Bytes::from(b"owned-".to_vec())), Ok(Bytes::from_static(b"static"))])));
    Ok(())
  });

  for (path, native, cls) in [
    ("/native/valid", true, &["5"][..]),
    ("/native/invalid", true, &["not-a-number"][..]),
    ("/native/dup", true, &["5", "10"][..]),
    ("/stream/valid", false, &["5"][..]),
    ("/stream/invalid", false, &["bogus"][..]),
    ("/stream/dup", false, &["5", "10"][..]),
  ] {
    get_sync(&server, &ctx, path, move |_, res| {
      for &cl in cls {
        res.append_header("content-length", cl);
      }
      if native {
        res.native_stream(Box::pin(stream::iter([Ok(NativeBytes::from_static(b"he")), Ok(NativeBytes::from_static(b"llo"))])));
      } else {
        res.stream(Box::pin(stream::iter([Ok(Bytes::from_static(b"he")), Ok(Bytes::from_static(b"llo"))])));
      }
      Ok(())
    });
  }

  for path in ["/stale-bytes", "/head/dup"] {
    let r = send(&server, TestRequest::head(path)).await;
    assert_eq!((r.status, r.headers().get_all("content-length"), r.headers().get_all("transfer-encoding").is_empty(), r.body().is_empty()), (200, vec!["5"], true, true), "path={path}");
  }
  for path in ["/native/valid", "/stream/valid"] {
    let r = send_get(&server, path).await;
    assert_eq!((r.status, r.body(), r.headers().get_all("content-length"), r.headers().get_all("transfer-encoding").is_empty()), (200, b"hello".as_slice(), vec!["5"], true), "path={path}");
  }
  for path in ["/native/invalid", "/native/dup", "/stream/invalid", "/stream/dup"] {
    let r = send_get(&server, path).await;
    assert_eq!((r.status, r.body(), r.headers().get_all("content-length").is_empty(), r.headers().get_all("transfer-encoding")), (200, b"hello".as_slice(), true, vec!["chunked"]), "path={path}");
  }

  for (path, exp_cl, exp_body) in [("/stale-bytes", Some("5"), &b"hello"[..]), ("/shared-bytes", Some("14"), shared.as_ref()), ("/empty-z", Some("0"), b"")] {
    let r = send_get(&server, path).await;
    assert_eq!((r.status(), r.header("content-length").as_deref(), r.body()), (200, exp_cl, exp_body), "path={path}");
  }
  let r = send_get(&server, "/stream-mixed").await;
  assert_eq!((r.status(), r.body()), (200, &b"owned-static"[..]));
  let r = send_get(&server, "/empty-nz").await;
  assert!(r.status() == 200 && r.body().is_empty() && r.header("content-length").as_deref() != Some("42"));
  let r = send(&server, TestRequest::head("/head-decl")).await;
  assert_eq!((r.status(), r.header("content-length").as_deref(), r.body()), (200, Some("1234"), &b""[..]));
  for path in ["/head-dup-empty", "/head-bad-empty"] {
    let r = send(&server, TestRequest::head(path)).await;
    assert_eq!((r.status(), r.body().is_empty(), r.headers().get_all("content-length").is_empty()), (200, true, true));
  }

  dispose(&ctx).await;
}

#[cfg(feature = "compression")]
#[tokio::test]
async fn stream_compression_respects_threshold_for_sized_streams_and_static_files() {
  let (ctx, server) = start_with(|c| c.compression = CompressionConfig { enabled: true, threshold: 64, ..CompressionConfig::default() }).await;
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
            let s = Box::pin(stream::iter(vec![Ok::<_, ServerError>(Bytes::from(data))]));
            Ok(Some(HttpResponseData {
              status: 200,
              status_text: None,
              headers: hdrs(&[("content-type", "text/plain; charset=utf-8")]),
              body: FinalizedBody::Stream { stream: std::sync::Mutex::new(s), content_length: Some(len) },
              force_close: false,
            }))
          })
        }),
        RouteOptions::new(),
      )
      .unwrap();
  }
  for (path, payload, set_cl) in [("/header-below", below.clone(), true), ("/header-at", at.clone(), true), ("/header-above", above.clone(), true), ("/unknown-len", below.clone(), false)] {
    get_sync(&server, &ctx, path, move |_, res| {
      res.set_header("content-type", "text/plain; charset=utf-8");
      if set_cl {
        res.set_header("content-length", payload.len().to_string());
      }
      res.stream(Box::pin(stream::iter(vec![Ok(Bytes::from(payload.clone()))])));
      Ok(())
    });
  }

  for path in ["/explicit-below", "/header-below"] {
    let r = send_ae(&server, path, "gzip").await;
    assert_eq!((r.status(), r.header("content-encoding"), r.header("content-length").as_deref(), r.text()), (200, None, Some("32"), below.clone()));
  }
  for (path, expected) in [("/explicit-at", &at), ("/explicit-above", &above), ("/header-at", &at), ("/header-above", &above), ("/unknown-len", &below)] {
    let _ = assert_compressed_get(&server, path, CompressionEncoding::Gzip, expected.as_bytes()).await;
  }
  dispose(&ctx).await;

  #[cfg(feature = "static-files")]
  {
    let (small_body, large_body) = ("x".repeat(100), "y".repeat(2048));
    let app = StaticApp::new("cordis-stream-comp-static", &[("small.txt", small_body.as_bytes()), ("large.txt", large_body.as_bytes())], |c| c.fallthrough = false).await;
    let s = send_ae(&app.server, "/small.txt", "gzip").await;
    assert_eq!((s.status(), s.header("content-encoding"), s.header("content-length").as_deref(), s.text()), (200, None, Some("100"), small_body));
    let _ = assert_compressed_get(&app.server, "/large.txt", CompressionEncoding::Gzip, large_body.as_bytes()).await;
    app.dispose().await;
  }
}

// ---------------------------------------------------------------------------
// SSR streaming (feature = "ssr")
// ---------------------------------------------------------------------------

#[cfg(feature = "ssr")]
fn assert_csp_nonce(resp: &TestResponse) -> String {
  assert_eq!(resp.status(), 200);
  let csp = resp.header("content-security-policy").expect("CSP header present");
  let nonce = csp.strip_prefix("script-src 'nonce-").and_then(|s| s.strip_suffix("' 'strict-dynamic'")).expect("CSP nonce directive");
  assert_eq!(nonce.len(), 22, "expected 128-bit base64url nonce: {nonce}");
  let html = resp.text();
  let expected_tag = format!("<script nonce=\"{nonce}\">");
  let script_count = html.matches("<script").count();
  assert!(script_count >= 2 && html.matches(&expected_tag).count() == script_count, "all inline scripts must match CSP nonce: {html}");
  nonce.to_owned()
}

#[cfg(feature = "ssr")]
#[tokio::test]
async fn set_html_stream_with_options_defaults_csp_rotation_and_custom_csp() {
  let (ctx, server) = start_no_comp().await;
  let base_opts = RenderOptions::new();

  let mk_page = |title: &'static str, body: &'static str| {
    document("en", h("head").child(h("title").text(title)), h("body").child(h("main").child(suspense(h("p").text("loading"), async move { h("p").text(body) }))))
  };
  get_sync(&server, &ctx, "/stream", move |_, res| {
    res.set_html_stream_with_options(mk_page("Stream Page", "loaded-chunk"), RenderOptions::default());
    Ok(())
  });
  get_sync(&server, &ctx, "/stream-no-nonce", move |_, res| {
    res.set_html_stream_with_options(mk_page("No Nonce", "no-nonce-chunk"), RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled));
    Ok(())
  });
  get_sync(&server, &ctx, "/stream-explicit", move |_, res| {
    res.set_html_stream_with_options(mk_page("Explicit", "explicit-chunk"), RenderOptions::default().with_nonce("caller-explicit-nonce"));
    Ok(())
  });

  let (b1, b2, b3) = (base_opts.clone(), base_opts.clone(), base_opts);
  get_sync(&server, &ctx, "/suspense-csp", move |_, res| {
    res.set_html_stream_with_options(mk_page("CSP", "resolved"), b1.for_request());
    Ok(())
  });
  get_sync(&server, &ctx, "/meta-csp", move |_, res| {
    let o = b2.for_request();
    o.response.insert_header("content-security-policy", "default-src 'none'; script-src 'self'");
    res.set_html_stream_with_options(h("p").text("meta-csp"), o);
    Ok(())
  });
  get_sync(&server, &ctx, "/middleware-csp", move |_, res| {
    res.set_header("Content-Security-Policy", "default-src 'self'; script-src 'strict-dynamic'");
    res.set_html_with_options("<p>buffered-mw-csp</p>", &b3.for_request());
    Ok(())
  });

  let resp = send_get(&server, "/stream").await;
  assert_eq!(
    (resp.header("content-type").as_deref(), resp.header("x-content-type-options").as_deref(), resp.header("cache-control").as_deref()),
    (Some("text/html; charset=utf-8"), Some("nosniff"), Some("no-store"))
  );
  let _ = assert_csp_nonce(&resp);
  let html = resp.text();
  assert!(html.contains("<!doctype html>") && html.contains("loading") && html.contains("loaded-chunk"));

  let no_nonce = send_get(&server, "/stream-no-nonce").await;
  assert!(no_nonce.status() == 200 && no_nonce.header("content-security-policy").is_none());
  let nn_html = no_nonce.text();
  assert!(nn_html.contains("no-nonce-chunk") && nn_html.contains("<script>") && !nn_html.contains("nonce="));

  let explicit = send_get(&server, "/stream-explicit").await;
  assert_eq!((explicit.status(), explicit.header("content-security-policy").as_deref()), (200, Some("script-src 'nonce-caller-explicit-nonce' 'strict-dynamic'")));
  assert!(explicit.text().contains("<script nonce=\"caller-explicit-nonce\">"));

  let n1 = assert_csp_nonce(&send_get(&server, "/suspense-csp").await);
  let n2 = assert_csp_nonce(&send_get(&server, "/suspense-csp").await);
  assert_ne!(n1, n2, "consecutive requests must rotate CSP nonces");

  let m = send_get(&server, "/meta-csp").await;
  assert_eq!((m.status(), m.header("content-security-policy").as_deref()), (200, Some("default-src 'none'; script-src 'self'")));
  let mw = send_get(&server, "/middleware-csp").await;
  assert_eq!((mw.status(), mw.header("content-security-policy").as_deref()), (200, Some("default-src 'self'; script-src 'strict-dynamic'")));

  dispose(&ctx).await;
}

#[cfg(feature = "ssr")]
#[tokio::test]
async fn set_html_stream_with_options_propagates_response_meta_status_headers_and_seals() {
  let (ctx, server) = start_no_comp().await;
  let late_write_succeeded = Arc::new(AtomicBool::new(true));
  let late_flag = Arc::clone(&late_write_succeeded);

  get_sync(&server, &ctx, "/not-found", move |_, res| {
    let late_flag = Arc::clone(&late_flag);
    let meta = ResponseMeta::new();
    assert!(meta.set_status(404) && meta.insert_header("cache-control", "public, max-age=60") && meta.append_header("set-cookie", "a=1; Path=/") && meta.append_header("set-cookie", "b=2; HttpOnly"));
    assert!(!meta.insert_header("x-clean", "ok\r\nX-Injected: evil"));
    let late_meta = meta.clone();
    let page = document(
      "en",
      h("head").child(h("title").text("404")),
      h("body").child(suspense(h("p").text("loading"), async move {
        late_flag.store(late_meta.set_status(200) || late_meta.insert_header("x-late", "bad"), Ordering::SeqCst);
        h("h1").text("Resource Missing")
      })),
    );
    res.set_html_stream_with_options(page, RenderOptions::new().with_response_meta(meta.clone()));
    assert!(meta.is_sealed());
    Ok(())
  });

  server
    .get_async(&ctx, "/protected", |req, res| async move {
      let meta = ResponseMeta::new();
      let opts = RenderOptions::new().with_response_meta(meta.clone());
      let info = PageInfo::new(req.path().to_owned(), "Protected").with_response_meta(meta);
      let mut head = RenderHead::new();
      head.register_async_fn(|page| {
        let r = page.response.clone();
        async move {
          r.redirect(302, "/login");
          vec![h("meta").attr("name", "robots").attr("content", "noindex")]
        }
      });
      let doc = head.document_async_with_options("en", &info, h("body").child(h("p").text("Redirecting")), &opts).await.unwrap();
      res.set_html_stream_with_options(doc, opts);
      Ok(())
    })
    .unwrap();

  let nf = send_get(&server, "/not-found").await;
  assert_eq!(
    (nf.status(), nf.header("cache-control").as_deref(), nf.header("content-type").as_deref(), nf.header("x-content-type-options").as_deref()),
    (404, Some("public, max-age=60"), Some("text/html; charset=utf-8"), Some("nosniff"))
  );
  assert_eq!(nf.headers().get_all("set-cookie"), vec!["a=1; Path=/", "b=2; HttpOnly"]);
  assert!(nf.header("x-clean").is_none() && nf.header("x-injected").is_none() && nf.text().contains("Resource Missing") && !late_write_succeeded.load(Ordering::SeqCst));

  let redir = send_get(&server, "/protected").await;
  assert_eq!((redir.status(), redir.header("location").as_deref()), (302, Some("/login")));
  assert!(redir.text().contains("Redirecting"));
  dispose(&ctx).await;
}

#[cfg(feature = "ssr")]
#[tokio::test]
async fn set_html_stream_with_options_propagates_strict_and_fallback_errors() {
  let (ctx, server) = in_mem(no_comp_cfg());
  for (path, title, mode) in [("/strict-err", "Strict", ErrorMode::Strict), ("/fallback-err", "Fallback", ErrorMode::Fallback)] {
    get_sync(&server, &ctx, path, move |_, res| {
      let page = document("en", h("head").child(h("title").text(title)), h("body").child(try_suspense(h("p").text("loading"), async { Err::<Html, SsrError>(SsrError::Deferred("boom".into())) })));
      res.set_html_stream_with_options(page, RenderOptions::new().with_error_mode(mode));
      Ok(())
    });
  }

  let strict = inject_raw(&server, "GET", "/strict-err", &[]).await;
  assert_eq!(strict.status, 200);
  let FinalizedBody::Stream { stream, .. } = strict.body else { panic!("expected stream") };
  assert_stream_err(stream.into_inner().unwrap(), "boom").await;

  let FinalizedBody::Stream { stream, .. } = inject_raw(&server, "GET", "/fallback-err", &[]).await.body else { panic!("expected stream") };
  assert!(String::from_utf8(collect_stream(stream.into_inner().unwrap()).await).unwrap().contains("temporarily unavailable"));
  dispose(&ctx).await;
}

#[cfg(feature = "ssr")]
#[tokio::test]
async fn prepared_stream_blocking_metadata_link_headers_streaming_suspense_and_strict_errors() {
  let (ctx, server) = start_no_comp().await;
  let suspense_gate = Arc::new(Notify::new());
  let late_write_succeeded = Arc::new(AtomicBool::new(true));

  // 1. set_html_stream_prepared: Html::Blocking commits status, custom headers, synthesized Link headers,
  //    per-request CSP nonce, seals ResponseMeta, and streams non-blocking Html::Suspense incrementally.
  let gate_h = Arc::clone(&suspense_gate);
  let late_h = Arc::clone(&late_write_succeeded);
  server
    .get_async(&ctx, "/prepared-blocking", move |_, res| {
      let gate = Arc::clone(&gate_h);
      let late = Arc::clone(&late_h);
      async move {
        let meta = ResponseMeta::new();
        let blocking_meta = meta.clone();
        let late_meta = meta.clone();
        let page = document(
          "en",
          h("head").child(h("title").text("Prepared")).child(h("link").attr("rel", "stylesheet").attr("href", "/static/base.css")),
          h("body")
            .child(blocking(async move {
              assert!(blocking_meta.set_status(201));
              assert!(blocking_meta.insert_header("x-critical", "resolved"));
              assert!(blocking_meta.append_header("set-cookie", "a=1; Path=/"));
              assert!(blocking_meta.append_header("set-cookie", "b=2; HttpOnly"));
              fragment([
                Html::Head(vec![
                  h("link").attr("rel", "stylesheet").attr("href", "/static/product.css"),
                  h("link").attr("rel", "modulepreload").attr("href", "/static/product.js"),
                  h("link").attr("rel", "preload").attr("href", "/static/font.woff2").attr("as", "font").attr("crossorigin", "anonymous"),
                ]),
                h("main").text("critical-product-data"),
              ])
            }))
            .child(suspense(h("p").text("loading-reviews"), async move {
              timed(gate.notified(), "SSR suspense test must release reviews").await;
              late.store(late_meta.set_status(418) || late_meta.insert_header("x-late", "bad"), Ordering::SeqCst);
              h("section").text("streamed-reviews")
            })),
        );
        let opts = RenderOptions::new().with_response_meta(meta.clone());
        res.set_html_stream_prepared(page, opts).await?;
        assert!(meta.is_sealed());
        Ok(())
      }
    })
    .unwrap();

  // 2. emit_link_headers = false suppresses Link preload headers while still rotating per-request CSP nonces.
  server
    .get_async(&ctx, "/prepared-no-links", |_, res| async move {
      let page = document(
        "en",
        h("head").child(h("title").text("NoLinks")).child(h("link").attr("rel", "stylesheet").attr("href", "/static/only.css")),
        h("body").child(suspense(h("p").text("loading"), async { h("p").text("done") })),
      );
      res.set_html_stream_prepared(page, RenderOptions::new().with_emit_link_headers(false)).await?;
      Ok(())
    })
    .unwrap();

  // 3. Html::Blocking redirect commits 302 + Location before streaming.
  server
    .get_async(&ctx, "/prepared-redirect", |_, res| async move {
      let meta = ResponseMeta::new();
      let blocking_meta = meta.clone();
      let page = document(
        "en",
        h("head").child(h("title").text("Auth")),
        h("body").child(blocking(async move {
          assert!(blocking_meta.redirect(302, "/login"));
          h("p").text("Redirecting")
        })),
      );
      res.set_html_stream_prepared(page, RenderOptions::new().with_response_meta(meta)).await?;
      Ok(())
    })
    .unwrap();

  // 4. ErrorMode::Strict failure inside Html::Blocking aborts BEFORE HTTP 200 commits.
  server
    .get_async(&ctx, "/prepared-strict-err", |_, res| async move {
      let page = document("en", h("head").child(h("title").text("Strict")), h("body").child(try_blocking(async { Err::<Html, SsrError>(SsrError::Deferred("critical-loader-failed".into())) })));
      res.set_html_stream_prepared(page, RenderOptions::new().with_error_mode(ErrorMode::Strict)).await?;
      Ok(())
    })
    .unwrap();

  // 5. Direct Response::set_prepared_stream.
  server
    .get_async(&ctx, "/set-prepared", |_, res| async move {
      let meta = ResponseMeta::new();
      let blocking_meta = meta.clone();
      let page = document(
        "en",
        h("head").child(h("title").text("Direct")).child(h("link").attr("rel", "stylesheet").attr("href", "/static/direct.css")),
        h("body").child(blocking(async move {
          assert!(blocking_meta.set_status(202));
          assert!(blocking_meta.insert_header("x-direct", "ok"));
          h("p").text("direct-prepared-body")
        })),
      );
      let prepared =
        prepare_stream_with_options(page, RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_response_meta(meta)).await.map_err(|e| ServerError::internal(e.to_string()))?;
      res.set_prepared_stream(prepared);
      Ok(())
    })
    .unwrap();

  // 6. IntoResponse for cordis_ssr::PreparedStream via typed_handler.
  typed_get(&server, &ctx, "/into-response-prepared", |_| async {
    let meta = ResponseMeta::new();
    let blocking_meta = meta.clone();
    let page = document(
      "en",
      h("head").child(h("title").text("Typed")).child(h("link").attr("rel", "modulepreload").attr("href", "/static/app.js")),
      h("body")
        .child(blocking(async move {
          assert!(blocking_meta.set_status(201));
          assert!(blocking_meta.insert_header("x-typed-ssr", "yes"));
          h("main").text("typed-blocking-ok")
        }))
        .child(suspense(h("p").text("wait"), async { h("span").text("typed-suspense-ok") })),
    );
    let opts = RenderOptions::new().with_nonce("typed-prepared-nonce").with_response_meta(meta);
    prepare_stream_with_options(page, opts).await.map_err(|e| ServerError::internal(e.to_string()))
  });

  // Verify #1 incrementally over raw HTTP so we prove the shell + headers commit BEFORE suspense resolves.
  let mut released = false;
  let raw_text = read_stream_until_eof_paced(&server, "/prepared-blocking", |so_far| {
    if !released && so_far.contains("critical-product-data") && so_far.contains("loading-reviews") {
      assert!(!so_far.contains("streamed-reviews"), "suspense resolved before gate opened");
      released = true;
      suspense_gate.notify_one();
    }
  })
  .await;
  assert!(released, "initial shell must flush before suspense gate opens");
  let (head_str, body_str) = raw_text.split_once("\r\n\r\n").expect("valid HTTP response");
  assert!(head_str.starts_with("HTTP/1.1 201 "), "expected 201 status: {head_str}");
  let head_lower = head_str.to_ascii_lowercase();
  assert!(head_lower.contains("x-critical: resolved"));
  assert!(head_lower.contains("content-type: text/html; charset=utf-8"));
  assert!(head_lower.contains("x-content-type-options: nosniff"));
  assert!(head_lower.contains("cache-control: no-store"));
  assert!(head_str.contains("a=1; Path=/") && head_str.contains("b=2; HttpOnly"));
  for expected_link in [
    "</static/base.css>; rel=preload; as=style", "</static/product.css>; rel=preload; as=style", "</static/product.js>; rel=modulepreload",
    "</static/font.woff2>; rel=preload; as=font; crossorigin=anonymous",
  ] {
    assert!(head_str.contains(expected_link), "missing Link preload header {expected_link} in:\n{head_str}");
  }
  let csp_line = head_str.lines().find(|l| l.to_ascii_lowercase().starts_with("content-security-policy:")).expect("CSP header present");
  let nonce = csp_line.split_once(':').unwrap().1.trim().strip_prefix("script-src 'nonce-").and_then(|s| s.strip_suffix("' 'strict-dynamic'")).expect("CSP nonce directive");
  assert_eq!(nonce.len(), 22);
  assert!(body_str.contains(&format!("<script nonce=\"{nonce}\">")));
  assert!(body_str.contains("critical-product-data") && body_str.contains("streamed-reviews"));
  assert!(!late_write_succeeded.load(Ordering::SeqCst), "late ResponseMeta writes inside suspense must be rejected");

  // Verify #2: no Link headers when disabled, and per-request CSP nonce rotates.
  let nl1 = send_get(&server, "/prepared-no-links").await;
  let nl2 = send_get(&server, "/prepared-no-links").await;
  assert!(nl1.header("link").is_none() && nl2.header("link").is_none());
  assert_ne!(assert_csp_nonce(&nl1), assert_csp_nonce(&nl2));

  // Verify #3: blocking redirect.
  let redir = send_get(&server, "/prepared-redirect").await;
  assert_eq!((redir.status(), redir.header("location").as_deref()), (302, Some("/login")));
  assert!(redir.text().contains("Redirecting"));

  // Verify #4: strict blocking error returns HTTP 500 (before HTTP 200 commits).
  let strict_err = send_get(&server, "/prepared-strict-err").await;
  assert_eq!(strict_err.status(), 500);
  assert!(!strict_err.text().contains("<!doctype html>"));

  // Verify #5: set_prepared_stream.
  let direct = send_get(&server, "/set-prepared").await;
  assert_eq!(
    (direct.status(), direct.header("x-direct").as_deref(), direct.header("link").as_deref(), direct.header("content-security-policy")),
    (202, Some("ok"), Some("</static/direct.css>; rel=preload; as=style"), None)
  );
  assert!(direct.text().contains("direct-prepared-body"));

  // Verify #6: IntoResponse for PreparedStream.
  let typed = send_get(&server, "/into-response-prepared").await;
  assert_eq!(
    (typed.status(), typed.header("x-typed-ssr").as_deref(), typed.header("link").as_deref(), typed.header("content-security-policy").as_deref()),
    (201, Some("yes"), Some("</static/app.js>; rel=modulepreload"), Some("script-src 'nonce-typed-prepared-nonce' 'strict-dynamic'"))
  );
  let typed_html = typed.text();
  assert!(typed_html.contains("typed-blocking-ok") && typed_html.contains("typed-suspense-ok") && typed_html.contains("<script nonce=\"typed-prepared-nonce\">"));

  dispose(&ctx).await;
}

#[cfg(feature = "ssr")]
#[tokio::test]
async fn nonce_policy_disabled_boundary_behavior() {
  let (ctx, server) = start_no_comp().await;
  let mk_page = |body: &'static str| document("en", h("head").child(h("title").text("NonceBoundary")), h("body").child(suspense(h("p").text("loading"), async move { h("p").text(body) })));

  // 1. NoncePolicy::Disabled + nonce: None across buffered, streaming, and prepared paths.
  get_sync(&server, &ctx, "/disabled-none-buf", |_, res| {
    res.set_html_with_options("<p>buf-none</p>", &RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled));
    Ok(())
  });
  get_sync(&server, &ctx, "/disabled-none-stream", move |_, res| {
    res.set_html_stream_with_options(mk_page("stream-none"), RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled));
    Ok(())
  });
  server
    .get_async(&ctx, "/disabled-none-prepared", move |_, res| async move {
      res.set_html_stream_prepared(mk_page("prepared-none"), RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled)).await?;
      Ok(())
    })
    .unwrap();

  // 2. NoncePolicy::Disabled + valid explicit nonce across buffered, streaming, and prepared paths.
  get_sync(&server, &ctx, "/disabled-valid-buf", |_, res| {
    res.set_html_with_options("<p>buf-valid</p>", &RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_nonce("disabled-explicit-nonce_1"));
    Ok(())
  });
  get_sync(&server, &ctx, "/disabled-valid-stream", move |_, res| {
    res.set_html_stream_with_options(mk_page("stream-valid"), RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_nonce("disabled-explicit-nonce_2"));
    Ok(())
  });
  server
    .get_async(&ctx, "/disabled-valid-prepared", move |_, res| async move {
      res.set_html_stream_prepared(mk_page("prepared-valid"), RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_nonce("disabled-explicit-nonce_3")).await?;
      Ok(())
    })
    .unwrap();

  // 3. NoncePolicy::Disabled + for_request() clears any template-level nonce to None.
  let template_opts = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_nonce("cleared-by-for-request");
  get_sync(&server, &ctx, "/disabled-for-request", move |_, res| {
    let req_opts = template_opts.for_request();
    assert!(req_opts.nonce.is_none());
    res.set_html_stream_with_options(mk_page("for-request-cleared"), req_opts);
    Ok(())
  });

  // 4. NoncePolicy::Disabled + invalid nonce omits CSP on buffered path and fails strict script-nonce validation on prepared path.
  get_sync(&server, &ctx, "/disabled-invalid-buf", |_, res| {
    res.set_html_with_options("<p>invalid-buf</p>", &RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_nonce("bad;nonce"));
    Ok(())
  });
  server
    .get_async(&ctx, "/disabled-invalid-prepared", move |_, res| async move {
      res.set_html_stream_prepared(mk_page("invalid-prepared"), RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_nonce("bad;nonce")).await?;
      Ok(())
    })
    .unwrap();

  for (path, needle, has_script) in [("/disabled-none-buf", "buf-none", false), ("/disabled-none-stream", "stream-none", true), ("/disabled-none-prepared", "prepared-none", true)] {
    let r = send_get(&server, path).await;
    assert_eq!(
      (r.status(), r.header("content-security-policy"), r.header("content-type").as_deref(), r.header("x-content-type-options").as_deref(), r.header("cache-control").as_deref()),
      (200, None, Some("text/html; charset=utf-8"), Some("nosniff"), Some("no-store")),
      "NoncePolicy::Disabled + None failed for {path}"
    );
    let html = r.text();
    assert!(html.contains(needle) && !html.contains("nonce="), "{path}: {html}");
    if has_script {
      assert!(html.contains("<script>"), "{path} must emit un-nonced <script>: {html}");
    }
  }

  for (path, needle, nonce, has_script) in [
    ("/disabled-valid-buf", "buf-valid", "disabled-explicit-nonce_1", false),
    ("/disabled-valid-stream", "stream-valid", "disabled-explicit-nonce_2", true),
    ("/disabled-valid-prepared", "prepared-valid", "disabled-explicit-nonce_3", true),
  ] {
    let r = send_get(&server, path).await;
    let expected_csp = format!("script-src 'nonce-{nonce}' 'strict-dynamic'");
    assert_eq!((r.status(), r.header("content-security-policy").as_deref()), (200, Some(expected_csp.as_str())), "NoncePolicy::Disabled + valid nonce failed for {path}");
    let html = r.text();
    assert!(html.contains(needle), "{path}: {html}");
    if has_script {
      let tag = format!("<script nonce=\"{nonce}\">");
      let count = html.matches("<script").count();
      assert!(count >= 2 && html.matches(&tag).count() == count, "{path}: all scripts must carry explicit nonce: {html}");
    }
  }

  let fr = send_get(&server, "/disabled-for-request").await;
  assert_eq!((fr.status(), fr.header("content-security-policy")), (200, None));
  let fr_html = fr.text();
  assert!(fr_html.contains("for-request-cleared") && fr_html.contains("<script>") && !fr_html.contains("nonce="));

  let inv_buf = send_get(&server, "/disabled-invalid-buf").await;
  assert_eq!((inv_buf.status(), inv_buf.header("content-security-policy")), (200, None));
  assert_eq!(inv_buf.text(), "<p>invalid-buf</p>");

  let inv_prep = send_get(&server, "/disabled-invalid-prepared").await;
  assert_eq!(inv_prep.status(), 500);

  dispose(&ctx).await;
}

#[cfg(feature = "ssr")]
#[tokio::test]
async fn set_prepared_stream_boundary_behavior() {
  let (ctx, server) = start_no_comp().await;

  // 1. Empty prepared stream (empty fragment).
  server
    .get_async(&ctx, "/ps-empty", |_, res| async move {
      let prepared =
        prepare_stream_with_options(fragment(Vec::<Html>::new()), RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled)).await.map_err(|e| ServerError::internal(e.to_string()))?;
      res.set_prepared_stream(prepared);
      Ok(())
    })
    .unwrap();

  // 2. Multi-chunk stream with blocking shell + multiple suspense boundaries.
  server
    .get_async(&ctx, "/ps-multi", |_, res| async move {
      let meta = ResponseMeta::new();
      let bm = meta.clone();
      let page = document(
        "en",
        h("head").child(h("title").text("Multi")),
        h("body")
          .child(blocking(async move {
            assert!(bm.set_status(201));
            assert!(bm.insert_header("x-ps-multi", "yes"));
            h("h1").text("shell-ready")
          }))
          .child(suspense(h("p").text("wait-1"), async { h("p").text("chunk-one") }))
          .child(suspense(h("p").text("wait-2"), async { h("p").text("chunk-two") })),
      );
      let prepared = prepare_stream_with_options(page, RenderOptions::new().with_nonce("multi-nonce").with_response_meta(meta)).await.map_err(|e| ServerError::internal(e.to_string()))?;
      res.set_prepared_stream(prepared);
      Ok(())
    })
    .unwrap();

  // 3. Preserves pre-existing status & headers when ResponseMeta does not override them.
  server
    .get_async(&ctx, "/ps-preserve", |_, res| async move {
      res.status(201).set_header("cache-control", "public, max-age=60").set_header("content-security-policy", "default-src 'self'").set_header("x-pre-existing", "keep");
      let prepared = prepare_stream_with_options(h("p").text("preserved"), RenderOptions::new().with_nonce("ignored-because-csp-exists")).await.map_err(|e| ServerError::internal(e.to_string()))?;
      res.set_prepared_stream(prepared);
      Ok(())
    })
    .unwrap();

  // 4. ResponseMeta status & headers override pre-existing Response values.
  server
    .get_async(&ctx, "/ps-meta-override", |_, res| async move {
      res.status(201).set_header("x-override", "before").set_header("x-kept", "still-here");
      let meta = ResponseMeta::new();
      let bm = meta.clone();
      let page = blocking(async move {
        assert!(bm.set_status(202));
        assert!(bm.insert_header("x-override", "from-meta"));
        h("p").text("overridden")
      });
      let prepared =
        prepare_stream_with_options(page, RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_response_meta(meta)).await.map_err(|e| ServerError::internal(e.to_string()))?;
      res.set_prepared_stream(prepared);
      Ok(())
    })
    .unwrap();

  // 5. Overwrite/replacement: buffered body replaced by prepared stream, and first prepared stream replaced by second.
  server
    .get_async(&ctx, "/ps-replace-buffered", |_, res| async move {
      res.text("stale-buffered-body");
      let prepared =
        prepare_stream_with_options(h("p").text("fresh-prepared"), RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled)).await.map_err(|e| ServerError::internal(e.to_string()))?;
      res.set_prepared_stream(prepared);
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/ps-replace-stream", |_, res| async move {
      let first = prepare_stream_with_options(h("p").text("first-stream"), RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled)).await.map_err(|e| ServerError::internal(e.to_string()))?;
      let second = prepare_stream_with_options(h("p").text("second-stream"), RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled)).await.map_err(|e| ServerError::internal(e.to_string()))?;
      res.set_prepared_stream(first);
      res.set_prepared_stream(second);
      Ok(())
    })
    .unwrap();

  // 6. Error & limit boundaries: suspense fallback error handling and max_output_bytes limit.
  server
    .get_async(&ctx, "/ps-suspense-fallback", |_, res| async move {
      let page =
        document("en", h("head").child(h("title").text("Fallback")), h("body").child(try_suspense(h("p").text("loading"), async { Err::<Html, SsrError>(SsrError::Deferred("boom".into())) })));
      let opts = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_error_mode(ErrorMode::Fallback).with_error_fallback(|e| format!("<div class=\"err\">handled:{e}</div>"));
      let prepared = prepare_stream_with_options(page, opts).await.map_err(|e| ServerError::internal(e.to_string()))?;
      res.set_prepared_stream(prepared);
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/ps-limit-exceeded", |_, res| async move {
      let big = h("p").text("x".repeat(256));
      let opts = RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_max_output_bytes(Some(32));
      let prepared = prepare_stream_with_options(big, opts).await.map_err(|e| ServerError::internal(e.to_string()))?;
      res.set_prepared_stream(prepared);
      Ok(())
    })
    .unwrap();

  let empty = send_get(&server, "/ps-empty").await;
  assert_eq!(
    (empty.status(), empty.body(), empty.header("content-type").as_deref(), empty.header("x-content-type-options").as_deref(), empty.header("cache-control").as_deref()),
    (200, b"".as_slice(), Some("text/html; charset=utf-8"), Some("nosniff"), Some("no-store"))
  );

  let multi = send_get(&server, "/ps-multi").await;
  assert_eq!((multi.status(), multi.header("x-ps-multi").as_deref(), multi.header("content-security-policy").as_deref()), (201, Some("yes"), Some("script-src 'nonce-multi-nonce' 'strict-dynamic'")));
  let multi_html = multi.text();
  assert!(multi_html.contains("shell-ready") && multi_html.contains("chunk-one") && multi_html.contains("chunk-two") && multi_html.contains("<script nonce=\"multi-nonce\">"));

  let pres = send_get(&server, "/ps-preserve").await;
  assert_eq!(
    (pres.status(), pres.header("cache-control").as_deref(), pres.header("content-security-policy").as_deref(), pres.header("x-pre-existing").as_deref()),
    (201, Some("public, max-age=60"), Some("default-src 'self'"), Some("keep"))
  );
  assert_eq!(pres.text(), "<p>preserved</p>");

  let ov = send_get(&server, "/ps-meta-override").await;
  assert_eq!((ov.status(), ov.header("x-override").as_deref(), ov.header("x-kept").as_deref()), (202, Some("from-meta"), Some("still-here")));
  assert_eq!(ov.text(), "<p>overridden</p>");

  let rb = send_get(&server, "/ps-replace-buffered").await;
  assert_eq!((rb.status(), rb.text().as_str()), (200, "<p>fresh-prepared</p>"));

  let rs = send_get(&server, "/ps-replace-stream").await;
  assert_eq!((rs.status(), rs.text().as_str()), (200, "<p>second-stream</p>"));

  let fb = send_get(&server, "/ps-suspense-fallback").await;
  assert_eq!(fb.status(), 200);
  let fb_html = fb.text();
  assert!(fb_html.contains("handled:") && fb_html.contains("boom"), "expected fallback markup: {fb_html}");

  let lim = send_get(&server, "/ps-limit-exceeded").await;
  assert_eq!(lim.status(), 500);

  dispose(&ctx).await;
}

// ---------------------------------------------------------------------------
// Static file serving (feature = "static-files")
// ---------------------------------------------------------------------------

#[cfg(feature = "static-files")]
async fn mount_confined(root: &Path) -> (Context, Server, cordis_fs::MountGuard) {
  let ctx = Context::new();
  let fs = Fs::new();
  let mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  ctx.provide(Arc::new(fs)).unwrap();
  let server = start_server(&ctx, ServerConfig::default()).await;
  let confined = ctx.intercept::<Fs>(FsIntercept::allow(Url::from_directory_path(root).unwrap().to_string(), FsPermissionSet::READ));
  static_files::register(&confined, StaticConfig { root: root.to_string_lossy().into_owned(), fallthrough: false, ..StaticConfig::default() }).unwrap();
  (ctx, server, mount)
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_etag_range_precompressed_qval_spa_security_and_last_modified() {
  let app = StaticApp::no_comp(
    "cordis-static-core",
    &[
      ("index.html", b"<h1>home</h1>"),
      ("hello.txt", b"0123456789"),
      ("hello.txt.gz", b"fake-gz"),
      (".env", b"SECRET=1"),
      ("app.js", b"RAW_JS"),
      ("app.js.zst", b"ZST_JS"),
      ("app.js.br", b"BR_JS"),
      ("app.js.gz", b"GZ_JS"),
      ("only_br.js", b"RAW_ONLY_BR"),
      ("only_br.js.br", b"BR_ONLY"),
    ],
    |c| {
      c.dotfiles = DotfilesPolicy::Deny;
      c.precompressed = true;
      c.spa_fallback = Some("index.html".into());
      c.fallthrough = false;
    },
  )
  .await;

  let r = send_get(&app.server, "/hello.txt").await;
  assert_eq!((r.status, r.body.as_slice()), (200, &b"0123456789"[..]));
  assert_eq!(send_get_hdr(&app.server, "/hello.txt", "if-none-match", &r.header("etag").unwrap()).await.status, 304);

  let r206 = send_get_hdr(&app.server, "/hello.txt", "range", "bytes=2-5").await;
  assert_eq!((r206.status, r206.body.as_slice()), (206, &b"2345"[..]));
  assert_eq!(send_get_hdr(&app.server, "/hello.txt", "range", "bytes=99-100").await.status, 416);

  for (path, ae, enc, body) in [
    ("/hello.txt", "gzip", Some("gzip"), &b"fake-gz"[..]),
    ("/app.js", "zstd, br, gzip", Some("zstd"), b"ZST_JS"),
    ("/app.js", "zstd;q=0.5, br;q=0.9, gzip;q=0.1", Some("br"), b"BR_JS"),
    ("/app.js", "zstd;q=0.9, br;q=0.5", Some("zstd"), b"ZST_JS"),
    ("/app.js", "zstd;q=0, br;q=0, gzip;q=1", Some("gzip"), b"GZ_JS"),
    ("/app.js", "br;q=0, gzip;q=1", Some("gzip"), b"GZ_JS"),
    ("/app.js", "br;q=0, gzip;q=0", None, b"RAW_JS"),
    ("/app.js", "br;q=0.5, gzip;q=1", Some("gzip"), b"GZ_JS"),
    ("/only_br.js", "zstd, br;q=0.5, gzip;q=1", Some("br"), b"BR_ONLY"),
  ] {
    let resp = send_ae(&app.server, path, ae).await;
    assert_eq!((resp.status, resp.header("content-encoding").as_deref(), resp.body()), (200, enc, body), "path={path} ae={ae}");
    assert!(resp.header("vary").unwrap_or_default().to_ascii_lowercase().contains("accept-encoding"));
  }

  let spa = send_get(&app.server, "/app/route").await;
  assert_eq!((spa.status, spa.body.as_slice()), (200, &b"<h1>home</h1>"[..]));
  assert_eq!(send_get(&app.server, "/.env").await.status, 403);
  assert_eq!(send_get(&app.server, "/../etc/passwd").await.status, 400);
  app.dispose().await;

  // last_modified = false must ignore If-Modified-Since
  let no_lm = StaticApp::no_comp("cordis-static-no-lm", &[("hello.txt", b"hello-static")], |c| {
    c.etag = false;
    c.last_modified = false;
  })
  .await;
  let first = send_get(&no_lm.server, "/hello.txt").await;
  assert_eq!((first.status, first.body.as_slice(), first.header("last-modified")), (200, &b"hello-static"[..], None));
  let ims = send_get_hdr(&no_lm.server, "/hello.txt", "if-modified-since", "Fri, 31 Dec 2099 23:59:59 GMT").await;
  assert_eq!((ims.status, ims.body.as_slice()), (200, &b"hello-static"[..]));
  no_lm.dispose().await;
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_confinement_hardening_and_directory_redirect() {
  let tmp = TempDir::new("static-hardening");
  let (base, root) = (tmp.path(), tmp.path().join("root"));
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

  let (ctx, server, _m) = mount_static_no_comp(&root, Arc::new(LocalFs::new()), |c| {
    c.dotfiles = DotfilesPolicy::Deny;
    c.exclude = vec!["secret.txt".into()];
    c.precompressed = true;
    c.redirect = true;
    c.fallthrough = false;
  })
  .await;

  let ddot = send_get(&server, "/%252eenv").await;
  assert!(matches!(ddot.status, 403 | 404) && !ddot.text().contains("DOT_SECRET"));
  let dexc = send_get(&server, "/%2573ecret.txt").await;
  assert!(dexc.status == 404 && !dexc.text().contains("EXCLUDED_SECRET"));
  assert_eq!(send_get(&server, "/%ZZ").await.status, 400);
  let lit = send_get(&server, "/100%2525.txt").await;
  assert_eq!((lit.status, lit.text().as_str()), (200, "LITERAL_PERCENT"));

  #[cfg(unix)]
  {
    let esc = send_get(&server, "/escape.txt").await;
    assert!(esc.status == 403 && !esc.text().contains("OUTSIDE_SECRET"));
    for enc in ["gzip", "br"] {
      let pre = send_ae(&server, "/index.html", enc).await;
      assert_eq!((pre.status, pre.text().as_str()), (200, "<h1>root</h1>"));
    }
  }

  let r_dir = send_get(&server, "/docs?page=2").await;
  assert_eq!((r_dir.status, r_dir.header("location").as_deref()), (301, Some("/docs/?page=2")));
  let r_open = send_get(&server, "//docs").await;
  assert_eq!((r_open.status, r_open.header("location").as_deref()), (301, Some("/docs/")));
  let r_slash = send_get(&server, "/docs/").await;
  assert_eq!((r_slash.status, r_slash.text().as_str()), (200, "<h1>docs</h1>"));

  // redirect: false under scoped prefix serves directory index directly with 200
  let ctx2 = Context::new();
  let fs2 = Fs::new();
  let _m2 = fs2.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  ctx2.provide(Arc::new(fs2)).unwrap();
  let srv2 = start_server(&ctx2, ServerConfig::default()).await;
  let scoped = ctx2.intercept::<Server>(ServerIntercept { path: Some("/assets".into()) });
  static_files::register(&scoped, StaticConfig { root: root.to_string_lossy().into_owned(), redirect: false, fallthrough: false, ..StaticConfig::default() }).unwrap();
  let r2 = send_get(&srv2, "/assets/docs").await;
  assert_eq!((r2.status, r2.text().as_str()), (200, "<h1>docs</h1>"));
  dispose(&ctx2).await;

  // Fail-closed realpath: provider returning Err on files must return 403
  let hooked = Arc::new(HookedLocalFs::new().with_root_dir(&root).fail_non_root_realpath());
  let (ctx_fc, srv_fc, _m_fc) = mount_static(&root, hooked, ServerConfig::default(), |c| c.fallthrough = false).await;
  assert_eq!(send_get(&srv_fc, "/index.html").await.status, 403);

  dispose(&ctx_fc).await;
  dispose(&ctx).await;
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_head_finalizes_without_opening_stream_or_triggering_fallback() {
  let hooked = Arc::new(HookedLocalFs::new());
  let app = StaticApp::with_opts("cordis-static-head", &[("hello.txt", b"0123456789"), ("hello.txt.gz", b"fake-gz")], Arc::clone(&hooked) as Arc<dyn FsProvider>, no_comp_cfg(), |c| {
    c.precompressed = true;
    c.fallthrough = true;
  })
  .await;
  let fb = root_text_fallback(&app.server, &app.ctx, 200, "FALLBACK_CANARY");

  let h200 = send(&app.server, TestRequest::head("/hello.txt")).await;
  assert_eq!((h200.status, h200.header("content-length").as_deref(), h200.body.is_empty(), hooked.read_calls()), (200, Some("10"), true, 0));
  let etag = h200.header("etag").expect("etag present");
  assert!(h200.header("content-type").is_some_and(|ct| ct.starts_with("text/plain")));

  for (req, status, exp_hdrs) in [
    (TestRequest::head("/hello.txt").header("range", "bytes=2-5"), 206, &[("content-range", Some("bytes 2-5/10")), ("content-length", Some("4"))][..]),
    (TestRequest::head("/hello.txt").header("if-none-match", &etag), 304, &[]),
    (TestRequest::head("/hello.txt").header("accept-encoding", "gzip"), 200, &[("content-encoding", Some("gzip")), ("content-length", Some("7"))]),
  ] {
    let r = send(&app.server, req).await;
    assert_eq!((r.status, r.body.is_empty(), hooked.read_calls()), (status, true, 0));
    r.assert_headers(exp_hdrs);
  }

  fb.dispose();
  let h404 = send(&app.server, TestRequest::head("/missing.txt")).await;
  assert_eq!((h404.status, h404.body.is_empty(), hooked.read_calls()), (404, true, 0));

  let g200 = send_get(&app.server, "/hello.txt").await;
  assert_eq!((g200.status, g200.body.as_slice()), (200, &b"0123456789"[..]));
  assert!(hooked.read_calls() > 0);
  app.dispose().await;
}

#[cfg(all(unix, feature = "static-files"))]
#[tokio::test]
async fn static_files_symlink_dotfile_bypass_blocked_across_policies() {
  let tmp = TempDir::new("static-symlink-dotfiles");
  let root = tmp.path().join("root");
  write_files(&root, &[(".env", b"ENV_SECRET"), (".secret/token", b"TOKEN_SECRET"), (".secret/index.html", b"SECRET_INDEX"), ("hello.txt", b"PLAIN_HELLO"), (".hidden.gz", b"HIDDEN_GZ_SECRET")]);
  std::fs::create_dir_all(root.join("sub")).unwrap();
  for (target, link) in [(".env", "leak-env.txt"), (".secret/token", "leak-token.txt"), (".secret", "public-secret"), (".env", "sub/index.html"), (".hidden.gz", "hello.txt.gz")] {
    std::os::unix::fs::symlink(root.join(target), root.join(link)).unwrap();
  }

  async fn run_policy(root: &Path, policy: DotfilesPolicy, fallthrough: bool) -> (Context, Server, cordis_fs::MountGuard) {
    let (ctx, server, mount) = mount_static_no_comp(root, Arc::new(LocalFs::new()), |c| {
      c.dotfiles = policy;
      c.precompressed = true;
      c.redirect = true;
      c.fallthrough = fallthrough;
    })
    .await;
    if fallthrough {
      text_route(&server, &ctx, "ALL", "/*path", "fell-through");
    }
    (ctx, server, mount)
  }

  let leak_paths = ["/leak-env.txt", "/leak-token.txt", "/public-secret", "/public-secret/", "/public-secret/token", "/sub/"];
  for (policy, expected_status) in [(DotfilesPolicy::Deny, 403), (DotfilesPolicy::Ignore, 404)] {
    let (ctx, server, _m) = run_policy(&root, policy, false).await;
    for path in leak_paths {
      let r = send_get(&server, path).await;
      assert!(r.status == expected_status && !r.text().contains("SECRET"), "policy={policy:?} path={path}");
    }
    let pre = send_ae(&server, "/hello.txt", "gzip").await;
    if matches!(policy, DotfilesPolicy::Deny) {
      assert!(pre.status == 403 && !pre.text().contains("SECRET"));
    } else {
      assert_eq!((pre.status, pre.header("content-encoding"), pre.body.as_slice()), (200, None, &b"PLAIN_HELLO"[..]));
    }
    dispose(&ctx).await;
  }

  let (ctx, server, _m) = run_policy(&root, DotfilesPolicy::Ignore, true).await;
  for path in ["/leak-env.txt", "/leak-token.txt", "/public-secret/token", "/sub/"] {
    let r = send_get(&server, path).await;
    assert_eq!((r.status, r.text().as_str()), (200, "fell-through"));
  }
  dispose(&ctx).await;

  let (ctx, server, _m) = run_policy(&root, DotfilesPolicy::Allow, false).await;
  for (path, expected) in [("/leak-env.txt", &b"ENV_SECRET"[..]), ("/leak-token.txt", b"TOKEN_SECRET"), ("/public-secret/", b"SECRET_INDEX"), ("/sub/", b"ENV_SECRET")] {
    let r = send_get(&server, path).await;
    assert_eq!((r.status, r.body.as_slice()), (200, expected));
  }
  let pre = send_ae(&server, "/hello.txt", "gzip").await;
  assert_eq!((pre.status, pre.header("content-encoding").as_deref(), pre.body.as_slice()), (200, Some("gzip"), &b"HIDDEN_GZ_SECRET"[..]));
  dispose(&ctx).await;
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_cached_root_policy_precompressed_redirects_spa_and_symlinks() {
  let tmp = TempDir::new("static-cache");
  let (base, root) = (tmp.path(), tmp.path().join("root"));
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
  let (ctx, server, _m) = mount_static_no_comp(&root, Arc::clone(&hooked) as Arc<dyn FsProvider>, |c| {
    c.precompressed = true;
    c.redirect = true;
    c.spa_fallback = Some("index.html".into());
    c.fallthrough = false;
  })
  .await;

  assert_eq!((send_get(&server, "/app.js").await.status, hooked.root_realpath_calls()), (500, 1));
  let r_raw = send_ae(&server, "/app.js", "identity").await;
  assert_eq!((r_raw.status, r_raw.body(), r_raw.header("content-encoding"), hooked.root_realpath_calls()), (200, &b"console.log('raw');"[..], None, 2));
  let js_ct = r_raw.header("content-type").unwrap();
  assert!(js_ct.contains("javascript"));

  for (ae, enc, body) in [("gzip, br", "br", &b"BR_APP_JS"[..]), ("gzip", "gzip", b"GZ_APP_JS")] {
    let r = send_ae(&server, "/app.js", ae).await;
    assert_eq!((r.status, r.body(), r.header("content-encoding").as_deref(), r.header("content-type").as_deref()), (200, body, Some(enc), Some(js_ct.as_str())));
    assert!(r.header("vary").is_some_and(|v| v.to_ascii_lowercase().contains("accept-encoding")));
  }

  let r_dir = send_get(&server, "/docs?tab=api").await;
  assert_eq!((r_dir.status, r_dir.header("location").as_deref()), (301, Some("/docs/?tab=api")));
  for (path, body) in [("/docs/", &b"BR_DOCS_INDEX"[..]), ("/dashboard/settings", b"BR_INDEX")] {
    let r = send_ae(&server, path, "br").await;
    assert_eq!((r.status, r.body(), r.header("content-encoding").as_deref()), (200, body, Some("br")));
    assert!(r.header("content-type").is_some_and(|ct| ct.contains("text/html")));
  }

  #[cfg(unix)]
  {
    let r_in = send_get(&server, "/in_root_link.txt").await;
    assert_eq!((r_in.status, r_in.body()), (200, &b"HELLO_IN_ROOT"[..]));
    let r_esc = send_get(&server, "/escape_file.txt").await;
    assert!(r_esc.status == 403 && !r_esc.text().contains("OUTSIDE_SECRET"));
    let r_ed = send_get(&server, "/escape_dir").await;
    assert_eq!((r_ed.status, r_ed.header("location")), (403, None));
  }

  assert_eq!(hooked.root_realpath_calls(), 2);
  dispose(&ctx).await;
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_staged_resolution_bounds_candidates_and_prunes_spa_fallback() {
  let tmp = TempDir::new("static-batch-count");
  let (base, root) = (tmp.path(), tmp.path().join("root"));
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
  let (ctx, server, _m) = mount_static_no_comp(&root, Arc::clone(&hooked) as Arc<dyn FsProvider>, |c| {
    c.precompressed = true;
    c.redirect = true;
    c.extensions = vec!["html".into()];
    c.spa_fallback = Some("index.html".into());
    c.fallthrough = false;
  })
  .await;

  hooked.clear_batches();
  let r = send_ae(&server, "/app.js", "identity").await;
  assert_eq!((r.status, r.body(), hooked.resolve_batches().len(), hooked.resolve_batches()[0].len(), hooked.resolve_and_stat_calls()), (200, &b"console.log('raw');"[..], 1, 1, 0));

  hooked.clear_batches();
  let r = send_ae(&server, "/app.js", "br, gzip").await;
  let rec = hooked.resolve_batches();
  assert!(r.status == 200 && r.body() == b"BR_JS" && rec.len() == 1 && rec[0].len() <= 3 && hooked.resolve_and_stat_calls() == 0);

  hooked.clear_batches();
  assert_eq!(send_ae(&server, "/docs", "br").await.status, 301);
  let rec = hooked.resolve_batches();
  assert!(rec.len() == 1 && hooked.resolve_and_stat_calls() == 0 && rec.iter().flatten().all(|u| !u.contains("index.html") && !u.contains(".html")));

  for (path, ae, body) in [("/docs/", "br", &b"BR_DOCS"[..]), ("/about", "identity", b"<h1>about</h1>")] {
    hooked.clear_batches();
    let r = send_ae(&server, path, ae).await;
    assert_eq!((r.status, r.body(), hooked.resolve_and_stat_calls()), (200, body, 0));
  }

  hooked.clear_batches();
  let r = send_ae(&server, "/dashboard/deep/route", "br").await;
  assert_eq!((r.status, r.body(), hooked.resolve_and_stat_calls()), (200, &b"BR_SPA"[..], 0));
  let all_urls: Vec<String> = hooked.resolve_batches().into_iter().flatten().collect();
  assert!(all_urls.iter().any(|u| u.ends_with("/index.html.br") || u.ends_with("/index.html")));
  assert!(all_urls.iter().all(|u| !u.contains("/index.html/index.html") && !u.contains("/index.html.html")));

  #[cfg(unix)]
  {
    hooked.clear_batches();
    assert_eq!(send_ae(&server, "/escape.txt", "br").await.status, 403);
    let rec = hooked.resolve_batches();
    assert!(rec.len() == 1 && hooked.resolve_and_stat_calls() == 0 && rec.iter().flatten().all(|u| !u.contains("index.html") && !u.contains(".html")));
  }
  dispose(&ctx).await;
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_localfs_path_traversal_null_bytes_backslashes_and_double_encoding() {
  let tmp = TempDir::new("static-traversal");
  let root = tmp.path().join("root");
  write_files(tmp.path(), &[("outside.txt", b"OUTSIDE_SECRET"), ("root/hello.txt", b"HELLO_INSIDE"), ("root/sub/index.html", b"<h1>sub</h1>")]);
  let (ctx, server, _m) = mount_confined(&root).await;

  let ok = send_get(&server, "/hello.txt").await;
  assert_eq!((ok.status, ok.text().as_str()), (200, "HELLO_INSIDE"));

  for path in [
    "/hello.txt%00.html", "/%00", "/sub/%00/index.html", "/..%00/outside.txt", "/hello.txt%00", "/..\\outside.txt", "/sub\\..\\..\\outside.txt", "/..%5coutside.txt", "/..%5Coutside.txt",
    "/%2e%2e%5coutside.txt", "/sub/%2e%2e%5C%2e%2e%5Coutside.txt",
  ] {
    let r = send_get(&server, path).await;
    assert!(r.status == 400 && !r.text().contains("OUTSIDE_SECRET") && !r.text().contains("HELLO_INSIDE"), "path={path:?}");
  }
  for path in ["/%252e%252e/outside.txt", "/%252e%252e%252foutside.txt", "/sub/%252e%252e/%252e%252e/outside.txt", "/%252e%252e%255coutside.txt"] {
    let r = send_get(&server, path).await;
    assert!(matches!(r.status, 400 | 403 | 404) && !r.text().contains("OUTSIDE_SECRET"), "path={path:?}");
  }
  ctx.fiber().dispose().await.unwrap();
}

#[cfg(all(unix, feature = "static-files"))]
#[tokio::test]
async fn static_files_localfs_toctou_symlink_swap_never_leaks_outside_file() {
  let tmp = TempDir::new("static-toctou");
  let (root, outside) = (tmp.path().join("root"), tmp.path().join("outside.txt"));
  write_files(tmp.path(), &[("outside.txt", b"OUTSIDE_SECRET_TOCTOU"), ("root/swap.txt", b"INSIDE_SAFE_PAYLOAD"), ("root/.safe-src", b"INSIDE_SAFE_PAYLOAD")]);
  let (ctx, server, _m) = mount_confined(&root).await;

  let stop = Arc::new(AtomicBool::new(false));
  let stop_s = Arc::clone(&stop);
  let (root_swap, safe_src) = (root.clone(), root.join(".safe-src"));
  let swapper = std::thread::spawn(move || {
    let (tmp_link, tmp_file, dst) = (root_swap.join(".tmp-link"), root_swap.join(".tmp-file"), root_swap.join("swap.txt"));
    let (mut iter, mut swaps) = (0u64, 0u64);
    while !stop_s.load(Ordering::Acquire) {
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
      async move { send_get(&srv, "/swap.txt").await }
    }))
    .await;
    for resp in responses {
      let body = resp.text();
      assert!(!body.contains("OUTSIDE_SECRET_TOCTOU"), "TOCTOU leak! status={} body={body:?}", resp.status);
      match resp.status {
        200 => {
          assert_eq!(body, "INSIDE_SAFE_PAYLOAD");
          saw_safe += 1;
        }
        403 | 404 => saw_rejected += 1,
        other => panic!("unexpected status {other}"),
      }
    }
    if saw_safe > 0 && saw_rejected > 0 {
      break;
    }
  }

  stop.store(true, Ordering::Release);
  let swaps = swapper.join().unwrap();
  assert!(swaps > 0 && saw_safe > 0 && saw_rejected > 0, "swaps={swaps} saw_safe={saw_safe} saw_rejected={saw_rejected}");
  ctx.fiber().dispose().await.unwrap();
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_exclude_blocks_unnormalized_paths_fallbacks_index_precompressed_and_symlinks() {
  let tmp = TempDir::new("static-exclude");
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

  let (ctx, server, _m) = mount_static_no_comp(&root, Arc::new(LocalFs::new()), |c| {
    c.index = vec!["index.html".into()];
    c.extensions = vec!["html".into()];
    c.precompressed = true;
    c.redirect = false;
    c.fallthrough = false;
    c.exclude = vec!["secret.txt".into(), "nested/hidden.txt".into(), "docs/index.html".into(), "private.html".into(), "*.gz".into(), "*.br".into(), "secret_dir/**".into()];
  })
  .await;

  let ok = send_get(&server, "/public.txt").await;
  assert_eq!((ok.status, ok.text().as_str()), (200, "PUBLIC_PLAIN"));

  for path in ["/secret.txt", "/./secret.txt", "//secret.txt", "/././secret.txt", "/secret.txt/", "/nested//hidden.txt", "/nested/./hidden.txt", "//nested//./hidden.txt"] {
    let r = send_get(&server, path).await;
    assert!(r.status == 404 && !r.text().contains("SECRET"), "path={path:?}");
  }
  for enc in ["gzip", "br", "br, gzip"] {
    for path in ["/secret.txt", "/./secret.txt", "//secret.txt"] {
      let r = send_ae(&server, path, enc).await;
      assert!(r.status == 404 && !r.text().contains("SECRET"));
    }
    let pub_r = send_ae(&server, "/public.txt", enc).await;
    assert_eq!((pub_r.status, pub_r.header("content-encoding"), pub_r.text().as_str()), (200, None, "PUBLIC_PLAIN"));
    let only = send_ae(&server, "/onlycomp.txt", enc).await;
    assert!(only.status == 404 && !only.text().contains("ONLYCOMP"));
  }
  for path in ["/docs", "/docs/", "/./docs/", "//docs/", "/private", "/./private", "//private"] {
    let r = send_ae(&server, path, "gzip, br").await;
    assert!(r.status == 404 && !r.text().contains("EXCLUDED_"));
  }
  #[cfg(unix)]
  for path in ["/alias.txt", "/public_dir_link/"] {
    let r = send_get(&server, path).await;
    assert!(r.status == 404 && !r.text().contains("SECRET"));
  }
  dispose(&ctx).await;
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_rejects_malformed_percent_encoding_and_lenient_decoder_preserves_literals() {
  for literal in ["plain-ascii", "bad%", "bad%2", "bad%ZZ"] {
    assert!(matches!(decode_percent_lenient(literal), std::borrow::Cow::Borrowed(s) if s == literal));
  }
  for (input, expected) in [("hello%20world", "hello world"), ("a+b%20c&d=e", "a+b c&d=e"), ("caf%C3%A9%20%f0%9f%9a%80", "café 🚀"), ("bad%2gok%21", "bad%2gok!"), ("raw%FFend", "raw\u{FFFD}end")] {
    assert_eq!(decode_percent_lenient(input), expected);
  }

  let tmp = TempDir::new("percent-test");
  write_files(tmp.path(), &[("hello world.txt", b"valid-percent")]);
  let (ctx, server, _m) = mount_static(tmp.path(), Arc::new(LocalFs::new()), ServerConfig::default(), |c| c.fallthrough = false).await;

  let ok = send_get(&server, "/hello%20world.txt").await;
  assert_eq!((ok.status(), ok.body()), (200, &b"valid-percent"[..]));
  for bad in ["/%2", "/%ZZ", "/hello%2gworld.txt", "/%FF"] {
    assert_eq!(send_get(&server, bad).await.status(), 400, "bad={bad}");
  }
  dispose(&ctx).await;

  let (ctx2, server2, _m2) = mount_static(tmp.path(), Arc::new(LocalFs::new()), ServerConfig::default(), |c| c.fallthrough = true).await;
  text_route(&server2, &ctx2, "GET", "/*rest", "fell-through");
  let ft = send_get(&server2, "/%FF").await;
  assert_eq!((ft.status(), ft.text().as_str()), (200, "fell-through"));
  assert_eq!(send_get(&server2, "/%ZZ").await.status(), 400);
  dispose(&ctx2).await;
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_spa_fallback_probes_index_for_directory_without_trailing_slash() {
  let tmp = TempDir::new("static-spa-dir");
  write_files(tmp.path(), &[("index.html", b"<h1>root-spa</h1>"), ("app/index.html", b"<h1>app-spa</h1>")]);
  std::fs::create_dir_all(tmp.path().join("empty")).unwrap();

  for (spa, paths, status, body) in
    [("/app", &["/app/missing", "/other/missing"][..], 200, &b"<h1>app-spa</h1>"[..]), ("", &["/app/missing"][..], 200, b"<h1>root-spa</h1>"), ("/empty", &["/app/missing"][..], 404, b"")]
  {
    let (ctx, server, _m) = mount_static_no_comp(tmp.path(), Arc::new(LocalFs::new()), |c| {
      c.index = vec!["index.html".into()];
      c.spa_fallback = Some(spa.into());
      c.fallthrough = false;
    })
    .await;
    for &path in paths {
      let r = send_get(&server, path).await;
      assert_eq!(r.status, status);
      if status == 200 {
        assert_eq!(r.body(), body);
      }
    }
    dispose(&ctx).await;
  }
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_precompressed_304_emits_vary_and_encoding_scoped_etags() {
  let tmp = TempDir::new("static-precomp-304");
  let dir = tmp.path();
  write_files(dir, &[("app.js", b"raw-bytes!"), ("app.js.br", b"br--bytes!"), ("app.js.gz", b"gz--bytes!"), ("plain.txt", b"plain-only")]);
  let fixed_mtime = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
  for name in ["app.js", "app.js.br", "app.js.gz"] {
    std::fs::File::options().write(true).open(dir.join(name)).unwrap().set_modified(fixed_mtime).unwrap();
  }

  let (ctx, server, _m) = mount_static_no_comp(dir, Arc::new(LocalFs::new()), |c| {
    c.precompressed = true;
    c.fallthrough = false;
  })
  .await;

  let br200 = send_ae(&server, "/app.js", "br").await;
  assert_eq!((br200.status, br200.body(), br200.header("content-encoding").as_deref(), br200.header("vary").as_deref()), (200, &b"br--bytes!"[..], Some("br"), Some("Accept-Encoding")));
  let br_etag = br200.header("etag").unwrap();
  assert!(br_etag.ends_with("-br\""));

  let br304 = send(&server, TestRequest::get("/app.js").header("accept-encoding", "br").header("if-none-match", &br_etag)).await;
  assert_eq!(
    (br304.status, br304.body().is_empty(), br304.header("content-encoding").as_deref(), br304.header("vary").as_deref(), br304.header("etag").as_deref()),
    (304, true, Some("br"), Some("Accept-Encoding"), Some(br_etag.as_str()))
  );

  let br206 = send(&server, TestRequest::get("/app.js").header("accept-encoding", "br").header("range", "bytes=0-3")).await;
  assert_eq!((br206.status, br206.body(), br206.header("content-encoding").as_deref(), br206.header("vary").as_deref()), (206, &b"br--"[..], Some("br"), Some("Accept-Encoding")));

  let raw200 = send_get(&server, "/app.js").await;
  assert_eq!((raw200.status, raw200.body(), raw200.header("content-encoding"), raw200.header("vary").as_deref()), (200, &b"raw-bytes!"[..], None, Some("Accept-Encoding")));
  let raw_etag = raw200.header("etag").unwrap();
  assert_ne!(raw_etag, br_etag);

  let raw304 = send_get_hdr(&server, "/app.js", "if-none-match", &raw_etag).await;
  assert_eq!((raw304.status, raw304.header("content-encoding"), raw304.header("vary").as_deref()), (304, None, Some("Accept-Encoding")));

  let cross = send(&server, TestRequest::get("/app.js").header("accept-encoding", "br").header("if-none-match", &raw_etag)).await;
  assert_eq!((cross.status, cross.header("content-encoding").as_deref(), cross.body()), (200, Some("br"), &b"br--bytes!"[..]));

  let gz200 = send_ae(&server, "/app.js", "gzip").await;
  let gz_etag = gz200.header("etag").unwrap();
  assert!(gz200.status == 200 && gz_etag.ends_with("-gzip\"") && gz_etag != br_etag && gz_etag != raw_etag);

  let plain200 = send_get(&server, "/plain.txt").await;
  assert_eq!((plain200.status, plain200.header("vary").as_deref()), (200, Some("Accept-Encoding")));
  let plain304 = send_get_hdr(&server, "/plain.txt", "if-none-match", &plain200.header("etag").unwrap()).await;
  assert_eq!((plain304.status, plain304.header("vary").as_deref()), (304, Some("Accept-Encoding")));
  dispose(&ctx).await;

  for custom_vary in ["Accept-Encoding", "*"] {
    let (ctx, server, _m) = mount_static_no_comp(dir, Arc::new(LocalFs::new()), |c| {
      c.precompressed = true;
      c.fallthrough = false;
      c.headers.insert("vary".into(), custom_vary.into());
    })
    .await;
    let r200 = send_ae(&server, "/app.js", "br").await;
    assert_eq!((r200.status, r200.header("vary").as_deref()), (200, Some(custom_vary)));
    let r304 = send(&server, TestRequest::get("/app.js").header("accept-encoding", "br").header("if-none-match", r200.header("etag").unwrap())).await;
    assert_eq!((r304.status, r304.header("vary").as_deref()), (304, Some(custom_vary)));
    dispose(&ctx).await;
  }
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_inlines_small_bodies_streams_large_bodies_and_handles_head_range_exclude() {
  let (small, large, secret) = (b"small-static-payload".to_vec(), vec![b'L'; 300 * 1024], b"excluded-secret".to_vec());
  let app = StaticApp::no_comp("cordis-static-inline-vs-stream", &[("small.txt", &small), ("large.bin", &large), ("private/secret.txt", &secret)], |c| {
    c.exclude = vec!["private/**".into()];
    c.fallthrough = false;
  })
  .await;

  let small_r = inject_raw(&app.server, "GET", "/small.txt", &[]).await;
  assert!(small_r.status == 200 && matches!(small_r.body, FinalizedBody::Bytes(ref b) if b.as_ref() == small.as_slice()));

  let large_r = inject_raw(&app.server, "GET", "/large.bin", &[]).await;
  assert_eq!(large_r.status, 200);
  let FinalizedBody::Stream { stream, content_length } = large_r.body else { panic!("expected stream") };
  assert_eq!((content_length, collect_stream(stream.into_inner().unwrap()).await), (Some(large.len() as u64), large.clone()));

  let range_r = inject_raw(&app.server, "GET", "/large.bin", &[("range", "bytes=0-15")]).await;
  assert_eq!((range_r.status, range_r.headers.get("content-range")), (206, Some("bytes 0-15/307200")));
  assert!(matches!(range_r.body, FinalizedBody::Bytes(ref b) if b.as_ref() == &large[..16]));

  let head_r = inject_raw(&app.server, "HEAD", "/large.bin", &[]).await;
  assert!(head_r.status == 200 && matches!(head_r.body, FinalizedBody::Head { content_length: Some(307_200) }));
  assert_eq!(inject_raw(&app.server, "GET", "/private/secret.txt", &[]).await.status, 404);
  app.dispose().await;
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_multi_range_fallback_and_if_range_validation() {
  assert_eq!(parse_single_byte_range("bytes=0-1, 4-5", 10), Ok(None));
  assert_eq!(parse_single_byte_range("bytes=0-1, 4-5", 0), Ok(None));
  assert_eq!(parse_single_byte_range("bytes=2-5", 10), Ok(Some((2, 5))));
  for (r, len) in [("bytes=0-0", 0), ("bytes=99-100", 10), ("bytes=abc", 10)] {
    assert_eq!(parse_single_byte_range(r, len), Err("range"));
  }

  let ts = 1_700_000_000_u64;
  let ts_date = format_http_date(ts).unwrap();
  for (if_range, etag, mtime_ms, expected) in [
    (None, Some("\"abc\""), Some((ts as i64) * 1000), true),
    (Some("\"abc\""), Some("\"abc\""), None, true),
    (Some("\"abc\""), Some("\"def\""), None, false),
    (Some("\"abc\""), Some("W/\"abc\""), None, false),
    (Some("W/\"abc\""), Some("\"abc\""), None, false),
    (Some("W/\"abc\""), Some("W/\"abc\""), None, false),
    (Some(ts_date.as_str()), None, Some((ts as i64) * 1000 + 456), true),
    (Some(ts_date.as_str()), None, Some(((ts + 5) as i64) * 1000), false),
    (Some("not-a-valid-date"), Some("\"abc\""), Some((ts as i64) * 1000), false),
  ] {
    let h = if_range.map_or_else(Headers::new, |v| hdrs(&[("if-range", v)]));
    assert_eq!(if_range_matches(&h, etag, mtime_ms), expected, "if_range={if_range:?} etag={etag:?}");
  }

  let app = StaticApp::no_comp("cordis-static-range-if-range", &[("hello.txt", b"0123456789"), ("empty.txt", b"")], |c| c.fallthrough = false).await;
  let full = send_get(&app.server, "/hello.txt").await;
  assert_eq!((full.status, full.body.as_slice()), (200, &b"0123456789"[..]));
  let (lm, weak_etag) = (full.header("last-modified").unwrap(), full.header("etag").unwrap());
  assert!(weak_etag.starts_with("W/\""));

  let multi = send_get_hdr(&app.server, "/hello.txt", "range", "bytes=0-1, 4-5").await;
  assert_eq!((multi.status, multi.header("content-range"), multi.body.as_slice()), (200, None, &b"0123456789"[..]));

  let empty_416 = send_get_hdr(&app.server, "/empty.txt", "range", "bytes=0-0").await;
  assert_eq!((empty_416.status, empty_416.header("content-range").as_deref()), (416, Some("bytes */0")));

  let match_date = send(&app.server, TestRequest::get("/hello.txt").header("range", "bytes=2-5").header("if-range", &lm)).await;
  assert_eq!((match_date.status, match_date.header("content-range").as_deref(), match_date.body.as_slice()), (206, Some("bytes 2-5/10"), &b"2345"[..]));

  let stripped = weak_etag.strip_prefix("W/").unwrap();
  for ir in ["Wed, 21 Oct 2015 07:28:00 GMT", "not-a-date", weak_etag.as_str(), stripped] {
    let r = send(&app.server, TestRequest::get("/hello.txt").header("range", "bytes=2-5").header("if-range", ir)).await;
    assert_eq!((r.status, r.header("content-range"), r.body.as_slice()), (200, None, &b"0123456789"[..]), "if-range={ir}");
  }
  app.dispose().await;
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_range_unit_is_case_insensitive() {
  for hdr in ["BYTES=0-10", "Bytes=0-10", " \tByTeS=0-10\t "] {
    assert_eq!(parse_single_byte_range(hdr, 16), Ok(Some((0, 10))), "hdr={hdr:?}");
  }
  assert_eq!(parse_single_byte_range("BYTES=99-100", 16), Err("range"));
  assert_eq!(parse_single_byte_range("items=0-10", 16), Ok(None));
  assert_eq!(parse_single_byte_range("\u{00a0}BYTES=0-10", 16), Ok(None));

  let app = StaticApp::no_comp("cordis-static-range-case", &[("sample.txt", b"0123456789abcdef")], |c| c.fallthrough = false).await;
  for range in ["BYTES=0-10", "Bytes=0-10"] {
    let r = send_get_hdr(&app.server, "/sample.txt", "range", range).await;
    assert_eq!(
      (r.status, r.header("content-range").as_deref(), r.header("content-length").as_deref(), r.body.as_slice()),
      (206, Some("bytes 0-10/16"), Some("11"), &b"0123456789a"[..]),
      "range={range:?}"
    );
  }
  app.dispose().await;
}

#[cfg(feature = "static-files")]
#[derive(Clone)]
enum ReadAction {
  Overwrite(Vec<u8>),
  StreamChunks(Vec<Vec<u8>>),
  VersionMismatch,
}

#[cfg(feature = "static-files")]
struct ScriptedFs {
  inner: LocalFs,
  target: PathBuf,
  strip_version: AtomicBool,
  actions: Mutex<VecDeque<ReadAction>>,
  read_calls: AtomicUsize,
}

#[cfg(feature = "static-files")]
impl ScriptedFs {
  fn new(target: PathBuf) -> Self {
    Self { inner: LocalFs::new(), target, strip_version: AtomicBool::new(false), actions: Mutex::new(VecDeque::new()), read_calls: AtomicUsize::new(0) }
  }
  fn set(&self, strip_version: bool, actions: Vec<ReadAction>) {
    self.strip_version.store(strip_version, Ordering::SeqCst);
    self.read_calls.store(0, Ordering::SeqCst);
    *self.actions.lock().unwrap() = actions.into();
  }
  fn maybe_strip(&self, mut s: Stats) -> Stats {
    if self.strip_version.load(Ordering::SeqCst) {
      s.version = None;
    }
    s
  }
}

#[cfg(feature = "static-files")]
impl FsProvider for ScriptedFs {
  fn capabilities(&self) -> Capabilities {
    self.inner.capabilities()
  }
  fn supported_ops(&self) -> SupportedOps {
    self.inner.supported_ops()
  }
  fn read(&self, url: Url, opts: ReadOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<ReadResult>> {
    self.read_calls.fetch_add(1, Ordering::SeqCst);
    match self.actions.lock().unwrap().pop_front() {
      Some(ReadAction::VersionMismatch) => Box::pin(async move { Err(FsError::new(FsErrorCode::VersionMismatch, Some(url), "injected version mismatch")) }),
      Some(ReadAction::Overwrite(data)) => {
        std::fs::write(&self.target, data).expect("mutate fixture file");
        self.inner.read(url, opts, ctx)
      }
      Some(ReadAction::StreamChunks(chunks)) => Box::pin(async move { Ok(ReadResult { stream: Box::pin(futures_util::stream::iter(chunks.into_iter().map(Ok))), version: None }) }),
      None => self.inner.read(url, opts, ctx),
    }
  }
  fn stat(&self, url: Url, follow: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
    let fut = self.inner.stat(url, follow, ctx);
    Box::pin(async move { fut.await.map(|s| self.maybe_strip(s)) })
  }
  fn realpath(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<RealpathResult>> {
    self.inner.realpath(url, ctx)
  }
  fn resolve_and_stat(&self, url: Url, follow: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<ResolveAndStatResult>> {
    let fut = self.inner.resolve_and_stat(url, follow, ctx);
    Box::pin(async move {
      fut.await.map(|mut r| {
        r.stats = self.maybe_strip(r.stats);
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
            r.stats = self.maybe_strip(r.stats);
            r
          })
        })
        .collect()
    })
  }
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_concurrent_mutations_framing_and_version_reconciliation() {
  let dir = TempDir::new("static-mutations");
  let target = dir.path().join("data.txt");
  write_files(dir.path(), &[("data.txt", b"hello"), ("stable.txt", b"keep-alive-ok")]);
  let provider = Arc::new(ScriptedFs::new(target.clone()));
  let (ctx, server, _m) = mount_static_no_comp(dir.path(), provider.clone(), |c| c.fallthrough = false).await;
  let port = server.port();

  // 1. Inline shrunk & grown between stat and read preserve keep-alive framing
  for (initial, mutated) in [(&b"01234567890123456789"[..], &b"short"[..]), (b"small", b"grown-content-much-longer-1234")] {
    std::fs::write(&target, initial).unwrap();
    provider.set(false, vec![ReadAction::Overwrite(mutated.to_vec())]);
    let mut tcp = connect_loopback(port).await;
    tcp.write_all(format!("GET /data.txt HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: keep-alive\r\n\r\n").as_bytes()).await.unwrap();
    assert_eq!(read_keep_alive_response(&mut tcp).await, (200, mutated.to_vec()));
    tcp.write_all(format!("GET /stable.txt HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    assert_eq!(read_keep_alive_response(&mut tcp).await, (200, b"keep-alive-ok".to_vec()));
  }

  // 2. Large streamed file shrunk/grown mid-transfer aborts stream & closes TCP connection
  for second_len in [50 * 1024usize, 250 * 1024usize] {
    let initial = vec![b'S'; 300 * 1024];
    let chunks = vec![vec![b'S'; 100 * 1024], vec![b'M'; second_len]];
    std::fs::write(&target, &initial).unwrap();
    provider.set(false, vec![ReadAction::StreamChunks(chunks.clone()), ReadAction::StreamChunks(chunks)]);

    let resp = inject_raw(&server, "GET", "/data.txt", &[]).await;
    assert_eq!(resp.status, 200);
    let FinalizedBody::Stream { mut stream, content_length } = resp.body else { panic!("expected stream") };
    assert_eq!(content_length, Some(initial.len() as u64));
    let (mut total, mut saw_err) = (0usize, false);
    while let Some(item) = stream.get_mut().unwrap().next().await {
      match item {
        Ok(c) => total += c.len(),
        Err(_) => {
          saw_err = true;
          break;
        }
      }
    }
    assert!(saw_err && total <= initial.len());

    let mut tcp = connect_loopback(port).await;
    tcp.write_all(format!("GET /data.txt HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: keep-alive\r\n\r\n").as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), tcp.read_to_end(&mut raw)).await.expect("connection must abort");
    let head_end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    assert!(raw[head_end + 4..].len() < initial.len());
  }

  // 3. Version-stripped growth/shrink/truncation, versioned growth, VersionMismatch retries & exhaustion, HEAD, and ranges
  for (initial, strip, actions, exp_cl, exp_body, min_reads) in [
    (&b"hello"[..], true, vec![ReadAction::Overwrite(b"hello-grown-world".to_vec())], "17", &b"hello-grown-world"[..], 2usize),
    (b"short", false, vec![ReadAction::Overwrite(b"much-longer-content".to_vec())], "19", b"much-longer-content", 2),
    (b"0123456789", true, vec![ReadAction::Overwrite(b"0123".to_vec())], "4", b"0123", 2),
    (b"nonempty", true, vec![ReadAction::Overwrite(Vec::new())], "0", b"", 1),
    (b"stable-body", false, vec![ReadAction::VersionMismatch, ReadAction::VersionMismatch], "11", b"stable-body", 3),
  ] {
    std::fs::write(&target, initial).unwrap();
    provider.set(strip, actions);
    let r = send_get(&server, "/data.txt").await;
    assert_eq!((r.status, r.header("content-length").as_deref(), r.body.as_slice()), (200, Some(exp_cl), exp_body));
    assert!(provider.read_calls.load(Ordering::SeqCst) >= min_reads);
  }

  provider.set(false, vec![ReadAction::VersionMismatch; 6]);
  assert_eq!((send_get(&server, "/data.txt").await.status, provider.read_calls.load(Ordering::SeqCst)), (500, 5));

  std::fs::write(&target, b"a").unwrap();
  provider.set(true, (2..=6).map(|n| ReadAction::Overwrite(vec![b'a'; n])).collect());
  assert_eq!(send_get(&server, "/data.txt").await.status, 500);

  std::fs::write(&target, b"head-payload-123").unwrap();
  provider.set(false, vec![]);
  let rh = send(&server, TestRequest::head("/data.txt")).await;
  assert_eq!((rh.status, rh.header("content-length").as_deref(), rh.body.is_empty(), provider.read_calls.load(Ordering::SeqCst)), (200, Some("16"), true, 0));

  std::fs::write(&target, b"0123456789").unwrap();
  provider.set(false, vec![ReadAction::Overwrite(b"ABCDEFGHIJKLMNOP".to_vec())]);
  let rr = send_get_hdr(&server, "/data.txt", "range", "bytes=2-5").await;
  assert_eq!((rr.status, rr.header("content-range").as_deref(), rr.header("content-length").as_deref(), rr.body.as_slice()), (206, Some("bytes 2-5/16"), Some("4"), &b"CDEF"[..]));

  std::fs::write(&target, b"0123456789").unwrap();
  provider.set(true, vec![ReadAction::Overwrite(b"ABCD".to_vec())]);
  let r416 = send_get_hdr(&server, "/data.txt", "range", "bytes=6-9").await;
  assert_eq!((r416.status, r416.header("content-range").as_deref()), (416, Some("bytes */4")));

  dispose(&ctx).await;
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_slice_shared_bytes_sse_native_body_and_single_chunk_inline_static_files() {
  let small_exact = b"single-chunk-inline-payload-0123456789".to_vec();
  let medium_inline = vec![b'm'; 16 * 1024];
  let large_stream = vec![b'L'; 96 * 1024];
  let app = StaticApp::no_comp("inline-single-chunk", &[("small.txt", &small_exact), ("medium.bin", &medium_inline), ("empty.txt", b""), ("large.bin", &large_stream)], |_| {}).await;

  // Register typed IntoResponse routes exercising &'static [u8], &'static str, Vec<u8>, shared Bytes, NativeBytes, and SSE NativeBody.
  let shared = Bytes::from_static(b"shared-bytes-refcount-gt-1");
  let shared_clone = shared.clone();
  app.server.handle(&app.ctx, "GET", "/static-bytes", |_: cordis_server::Request| async { &b"static-slice-payload"[..] }).unwrap();
  app.server.handle(&app.ctx, "GET", "/static-bytes-empty", |_: cordis_server::Request| async { &b""[..] }).unwrap();
  app.server.handle(&app.ctx, "GET", "/static-str", |_: cordis_server::Request| async { "static-str-payload" }).unwrap();
  app.server.handle(&app.ctx, "GET", "/static-str-empty", |_: cordis_server::Request| async { "" }).unwrap();
  app
    .server
    .handle(&app.ctx, "GET", "/static-str-custom-ct", |_: cordis_server::Request| async {
      let mut h = Headers::new();
      h.set_str("content-type", "text/csv; charset=utf-8");
      (h, "a,b\n1,2\n")
    })
    .unwrap();
  app.server.handle(&app.ctx, "GET", "/vec-bytes", |_: cordis_server::Request| async { b"vec-owned-payload".to_vec() }).unwrap();
  app.server.handle(&app.ctx, "GET", "/vec-empty", |_: cordis_server::Request| async { Vec::<u8>::new() }).unwrap();
  app
    .server
    .handle(&app.ctx, "GET", "/shared-bytes", move |_: cordis_server::Request| {
      let b = shared_clone.clone();
      async move { b }
    })
    .unwrap();
  get_sync(&app.server, &app.ctx, "/native-sse", |_, res| {
    res.sse(stream::iter([Ok::<_, ServerError>(SseEvent::new().event("msg")?.id("1")?.data("hello")), Ok::<_, ServerError>(SseEvent::new().data("world"))]));
    Ok(())
  });

  // Verify over live ntex TCP
  for (path, exp_ct, exp_cl, exp_body) in [
    ("/static-bytes", None, None, b"static-slice-payload".as_slice()),
    ("/static-bytes-empty", None, None, b""),
    ("/static-str", Some("text/plain; charset=utf-8"), None, b"static-str-payload"),
    ("/static-str-empty", Some("text/plain; charset=utf-8"), None, b""),
    ("/static-str-custom-ct", Some("text/csv; charset=utf-8"), None, b"a,b\n1,2\n"),
    ("/vec-bytes", None, None, b"vec-owned-payload"),
    ("/vec-empty", None, None, b""),
    ("/shared-bytes", None, None, shared.as_ref()),
    ("/small.txt", None, Some("38"), small_exact.as_slice()),
    ("/medium.bin", None, Some("16384"), medium_inline.as_slice()),
    ("/empty.txt", None, Some("0"), b""),
    ("/large.bin", None, Some("98304"), large_stream.as_slice()),
  ] {
    let r = send_get(&app.server, path).await;
    assert_eq!((r.status, r.body.as_slice()), (200, exp_body), "path={path}");
    if let Some(ct) = exp_ct {
      assert_eq!(r.header("content-type").as_deref(), Some(ct), "path={path}");
    }
    if let Some(cl) = exp_cl {
      assert_eq!(r.header("content-length").as_deref(), Some(cl), "path={path}");
    }
  }

  // HEAD preserves exact Content-Length for NativeBody::Bytes
  let r_head = send(&app.server, TestRequest::head("/static-bytes")).await;
  assert_eq!((r_head.status, r_head.header("content-length").as_deref(), r_head.body.is_empty()), (200, Some("20"), true));

  // SSE stream over live ntex and inject
  let r_sse = send_get(&app.server, "/native-sse").await;
  assert_eq!((r_sse.status, r_sse.text().as_str()), (200, "event: msg\nid: 1\ndata: hello\n\ndata: world\n\n"));
  r_sse.assert_headers(&[("content-type", Some("text/event-stream")), ("cache-control", Some("no-cache"))]);
  let inj_sse = inject_raw(&app.server, "GET", "/native-sse", &[]).await;
  assert_eq!((inj_sse.status, inj_sse.into_text().await.unwrap().as_str()), (200, "event: msg\nid: 1\ndata: hello\n\ndata: world\n\n"));

  let inj_small = inject_raw(&app.server, "GET", "/small.txt", &[]).await;
  assert!(inj_small.status == 200 && matches!(inj_small.body, FinalizedBody::Bytes(ref b) if b.as_ref() == small_exact.as_slice()));

  app.dispose().await;
}

#[tokio::test]
async fn native_bytes_into_response_and_native_compression_paths() {
  let (ctx, server) = start_with(|c| {
    c.compression = CompressionConfig { enabled: true, threshold: 32, ..CompressionConfig::default() };
  })
  .await;

  let payload_text = "native-bytes-compression-payload-0123456789abcdef\n".repeat(400);
  let payload_native = NativeBytes::from(payload_text.clone());
  let payload_bytes = Bytes::from(payload_text.clone());

  // 1. Typed handler returning NativeBytes directly (IntoResponse for NativeBytes)
  let pn1 = payload_native.clone();
  server
    .handle(&ctx, "GET", "/into-native", move |_: cordis_server::Request| {
      let b = pn1.clone();
      async move {
        let mut h = cordis_server::Headers::new();
        h.set_str("content-type", "text/plain; charset=utf-8");
        (h, b)
      }
    })
    .unwrap();

  // 2. Empty NativeBytes (200, 204, 304) emits no spurious body chunks
  server.handle(&ctx, "GET", "/into-native-empty", |_: cordis_server::Request| async { NativeBytes::new() }).unwrap();
  server.handle(&ctx, "GET", "/into-native-204", |_: cordis_server::Request| async { (204u16, NativeBytes::new()) }).unwrap();
  server.handle(&ctx, "GET", "/into-native-304", |_: cordis_server::Request| async { (304u16, NativeBytes::new()) }).unwrap();

  // 3. FinalizedBody::Bytes compressed response
  let pb1 = payload_bytes.clone();
  get_sync(&server, &ctx, "/finalized-bytes", move |_, res| {
    res.set_header("content-type", "text/plain; charset=utf-8").bytes(pb1.clone());
    Ok(())
  });

  // 4. NativeBody::Stream compressed response
  let pn_stream = payload_native.clone();
  get_sync(&server, &ctx, "/native-stream", move |_, res| {
    let half = pn_stream.len() / 2;
    let c1 = pn_stream.slice(..half);
    let c2 = pn_stream.slice(half..);
    let s: BoxNativeByteStream = Box::pin(stream::iter([Ok(c1), Ok(c2)]));
    res.set_header("content-type", "text/plain; charset=utf-8").native_stream(s);
    Ok(())
  });

  // 5. FinalizedBody::Stream compressed response
  let pb_stream = payload_bytes.clone();
  get_sync(&server, &ctx, "/finalized-stream", move |_, res| {
    let half = pb_stream.len() / 2;
    let c1 = pb_stream.slice(..half);
    let c2 = pb_stream.slice(half..);
    res.set_header("content-type", "text/plain; charset=utf-8").stream(Box::pin(stream::iter([Ok(c1), Ok(c2)])));
    Ok(())
  });

  // Uncompressed GET and HEAD on IntoResponse for NativeBytes
  let r_plain = send_get(&server, "/into-native").await;
  assert_eq!((r_plain.status, r_plain.body.as_slice()), (200, payload_text.as_bytes()));
  let r_head = send(&server, TestRequest::head("/into-native")).await;
  assert_eq!((r_head.status, r_head.header("content-length").as_deref(), r_head.body.is_empty()), (200, Some(payload_text.len().to_string().as_str()), true));

  // Empty 200, 204, 304 NativeBytes responses
  let r_empty = send_get(&server, "/into-native-empty").await;
  assert_eq!((r_empty.status, r_empty.body.is_empty()), (200, true));
  let r_204 = send_get(&server, "/into-native-204").await;
  assert_eq!((r_204.status, r_204.body.is_empty()), (204, true));
  let r_304 = send_get(&server, "/into-native-304").await;
  assert_eq!((r_304.status, r_304.body.is_empty()), (304, true));

  // Compressed buffered & streaming responses across all encodings
  #[cfg(feature = "compression")]
  for enc in ALL_ENCS {
    let ae = enc.as_str();
    for path in ["/into-native", "/finalized-bytes", "/native-stream", "/finalized-stream"] {
      let r = send_ae(&server, path, ae).await;
      assert_eq!(r.status, 200, "path={path} enc={ae}");
      assert_eq!(r.header("content-encoding").as_deref(), Some(ae), "path={path} enc={ae}");
      let decompressed = decompress_all(enc, &r.body);
      assert_eq!(decompressed.as_slice(), payload_text.as_bytes(), "path={path} enc={ae}");
    }
  }

  dispose(&ctx).await;
}

#[cfg(feature = "static-files")]
struct CountingOpenLocalFs {
  inner: LocalFs,
  open_batch_calls: AtomicUsize,
  stat_batch_calls: AtomicUsize,
  read_calls: AtomicUsize,
  last_inline_limit: AtomicUsize,
  next_inline_override: Mutex<Option<Vec<u8>>>,
}

#[cfg(feature = "static-files")]
impl CountingOpenLocalFs {
  fn new() -> Self {
    Self {
      inner: LocalFs::new(),
      open_batch_calls: AtomicUsize::new(0),
      stat_batch_calls: AtomicUsize::new(0),
      read_calls: AtomicUsize::new(0),
      last_inline_limit: AtomicUsize::new(usize::MAX),
      next_inline_override: Mutex::new(None),
    }
  }
  fn reset(&self) {
    self.open_batch_calls.store(0, Ordering::SeqCst);
    self.stat_batch_calls.store(0, Ordering::SeqCst);
    self.read_calls.store(0, Ordering::SeqCst);
    self.last_inline_limit.store(usize::MAX, Ordering::SeqCst);
  }
  fn counts(&self) -> (usize, usize, usize) {
    (self.open_batch_calls.load(Ordering::SeqCst), self.stat_batch_calls.load(Ordering::SeqCst), self.read_calls.load(Ordering::SeqCst))
  }
}

#[cfg(feature = "static-files")]
impl FsProvider for CountingOpenLocalFs {
  fn capabilities(&self) -> Capabilities {
    self.inner.capabilities()
  }
  fn supported_ops(&self) -> SupportedOps {
    self.inner.supported_ops()
  }
  fn read(&self, url: Url, opts: ReadOptions, ctx: &OpContext) -> BoxFuture<'_, FsResult<ReadResult>> {
    self.read_calls.fetch_add(1, Ordering::SeqCst);
    self.inner.read(url, opts, ctx)
  }
  fn stat(&self, url: Url, follow: bool, ctx: &OpContext) -> BoxFuture<'_, FsResult<Stats>> {
    self.inner.stat(url, follow, ctx)
  }
  fn realpath(&self, url: Url, ctx: &OpContext) -> BoxFuture<'_, FsResult<RealpathResult>> {
    self.inner.realpath(url, ctx)
  }
  fn resolve_and_stat_batch(&self, urls: &[Url], opts: StatOptions, ctx: &OpContext) -> BoxFuture<'_, Vec<FsResult<ResolveAndStatResult>>> {
    self.stat_batch_calls.fetch_add(1, Ordering::SeqCst);
    self.inner.resolve_and_stat_batch(urls, opts, ctx)
  }
  fn resolve_and_open_batch(&self, urls: &[Url], opts: StatOptions, inline_limit: usize, ctx: &OpContext) -> BoxFuture<'_, Vec<FsResult<cordis_fs::ResolveAndOpenResult>>> {
    self.open_batch_calls.fetch_add(1, Ordering::SeqCst);
    self.last_inline_limit.store(inline_limit, Ordering::SeqCst);
    let override_bytes = self.next_inline_override.lock().unwrap().take();
    let fut = self.inner.resolve_and_open_batch(urls, opts, inline_limit, ctx);
    Box::pin(async move {
      let mut out = fut.await;
      if let Some(bytes) = override_bytes
        && let Some(Ok(first)) = out.first_mut()
      {
        first.body = cordis_fs::OpenedBody::Inline(bytes);
      }
      out
    })
  }
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_single_hop_resolve_and_open_batch_semantics() {
  let small_1k = vec![b'a'; 1024];
  let small_32k = vec![b'b'; 32 * 1024];
  let large_300k: Vec<u8> = (0..(300 * 1024)).map(|i| b'A' + (i % 26) as u8).collect();
  let provider = Arc::new(CountingOpenLocalFs::new());
  let tmp = TempDir::new("static-single-hop");
  let (base, root) = (tmp.path(), tmp.path().join("root"));
  write_files(
    base,
    &[
      ("outside.txt", b"OUTSIDE_SECRET"),
      ("root/empty.txt", b""),
      ("root/1k.txt", &small_1k),
      ("root/32k.bin", &small_32k),
      ("root/large.bin", &large_300k),
      ("root/app.js", b"console.log('raw');"),
      ("root/app.js.gz", b"gz-app-bytes"),
      ("root/app.js.br", b"br-app-bytes"),
      ("root/.env", b"DOTFILE_SECRET"),
      ("root/private/secret.txt", b"EXCLUDED_SECRET"),
    ],
  );
  #[cfg(unix)]
  {
    std::os::unix::fs::symlink(base.join("outside.txt"), root.join("escape.txt")).unwrap();
    std::os::unix::fs::symlink(root.join(".env"), root.join("leak-dot.txt")).unwrap();
  }

  let (ctx, server, _m) = mount_static_no_comp(&root, Arc::clone(&provider) as Arc<dyn FsProvider>, |c| {
    c.precompressed = true;
    c.exclude = vec!["private/**".into()];
    c.dotfiles = DotfilesPolicy::Deny;
    c.fallthrough = false;
  })
  .await;

  // 1. Inline GET (empty, 1 KiB, 32 KiB): single resolve_and_open_batch hop, zero stat_batch, zero read()
  for (path, expected) in [("/empty.txt", &b""[..]), ("/1k.txt", small_1k.as_slice()), ("/32k.bin", small_32k.as_slice())] {
    provider.reset();
    let r = inject_raw(&server, "GET", path, &[]).await;
    assert_eq!(r.status, 200, "path={path}");
    assert_eq!(provider.counts(), (1, 0, 0), "path={path} must take exactly 1 open_batch hop and 0 read() hops");
    if expected.is_empty() {
      assert!(matches!(r.body, FinalizedBody::Empty));
    } else {
      assert!(matches!(r.body, FinalizedBody::Bytes(ref b) if b.as_ref() == expected), "path={path}");
    }
  }

  // 2. Large streamed GET (> 256 KiB): single resolve_and_open_batch hop, zero read() hops
  provider.reset();
  let large_r = inject_raw(&server, "GET", "/large.bin", &[]).await;
  assert_eq!(large_r.status, 200);
  assert_eq!(provider.counts(), (1, 0, 0));
  let FinalizedBody::Stream { stream, content_length } = large_r.body else { panic!("expected stream for large.bin") };
  assert_eq!((content_length, collect_stream(stream.into_inner().unwrap()).await), (Some(large_300k.len() as u64), large_300k.clone()));
  assert_eq!(provider.counts(), (1, 0, 0));

  // 3. HEAD: inline_limit == 0, zero read() hops
  provider.reset();
  let h = send(&server, TestRequest::head("/large.bin")).await;
  assert_eq!((h.status, h.header("content-length").as_deref(), h.body.is_empty()), (200, Some("307200"), true));
  assert_eq!(provider.counts(), (1, 0, 0));
  assert_eq!(provider.last_inline_limit.load(Ordering::SeqCst), 0);

  // 4. Conditional 304 (If-None-Match & If-Modified-Since): inline_limit == 0, zero read() hops, identical headers
  let etag = h.header("etag").expect("etag");
  let last_mod = h.header("last-modified").expect("last-modified");
  for (hdr_k, hdr_v) in [("if-none-match", etag.as_str()), ("if-modified-since", last_mod.as_str())] {
    provider.reset();
    let r304 = send_get_hdr(&server, "/large.bin", hdr_k, hdr_v).await;
    assert_eq!((r304.status, r304.body.is_empty(), r304.header("etag").as_deref()), (304, true, Some(etag.as_str())));
    assert_eq!(provider.counts(), (1, 0, 0));
    assert_eq!(provider.last_inline_limit.load(Ordering::SeqCst), 0);
  }
  // Stale conditional GET falls back to read() and returns 200 with full body
  provider.reset();
  let stale = send_get_hdr(&server, "/1k.txt", "if-none-match", "W/\"stale\"").await;
  assert_eq!((stale.status, stale.body.as_slice()), (200, small_1k.as_slice()));
  assert_eq!(provider.counts(), (1, 0, 1));

  // 5. Inline 206 (small file): sliced directly from OpenedBody::Inline in 1 hop, 0 read() hops
  provider.reset();
  let r206_inline = send_get_hdr(&server, "/1k.txt", "range", "bytes=10-25").await;
  assert_eq!(
    (r206_inline.status, r206_inline.header("content-range").as_deref(), r206_inline.header("content-length").as_deref(), r206_inline.body.as_slice()),
    (206, Some("bytes 10-25/1024"), Some("16"), &small_1k[10..=25])
  );
  assert_eq!(provider.counts(), (1, 0, 0));

  // 6. Streamed large 206 (small range -> Bytes, large range -> Stream) + 416
  provider.reset();
  let r206_small_on_large = inject_raw(&server, "GET", "/large.bin", &[("range", "bytes=100-115")]).await;
  assert_eq!((r206_small_on_large.status, r206_small_on_large.headers.get("content-range")), (206, Some("bytes 100-115/307200")));
  assert!(matches!(r206_small_on_large.body, FinalizedBody::Bytes(ref b) if b.as_ref() == &large_300k[100..=115]));

  let r206_large_on_large = inject_raw(&server, "GET", "/large.bin", &[("range", "bytes=1000-299999")]).await;
  assert_eq!((r206_large_on_large.status, r206_large_on_large.headers.get("content-range")), (206, Some("bytes 1000-299999/307200")));
  let FinalizedBody::Stream { stream, content_length } = r206_large_on_large.body else { panic!("expected stream for large 206") };
  assert_eq!((content_length, collect_stream(stream.into_inner().unwrap()).await), (Some(299_000), large_300k[1000..=299_999].to_vec()));

  provider.reset();
  let r416 = send_get_hdr(&server, "/1k.txt", "range", "bytes=2000-2010").await;
  assert_eq!((r416.status, r416.header("content-range").as_deref()), (416, Some("bytes */1024")));
  assert_eq!(provider.counts(), (1, 0, 0));

  // 7. Precompressed ordering (br > gzip > raw) in 1 hop, 0 read() hops
  for (ae, enc, expected) in [("gzip, br", Some("br"), &b"br-app-bytes"[..]), ("gzip", Some("gzip"), b"gz-app-bytes"), ("identity", None, b"console.log('raw');")] {
    provider.reset();
    let r = send_ae(&server, "/app.js", ae).await;
    assert_eq!((r.status, r.header("content-encoding").as_deref(), r.body.as_slice()), (200, enc, expected));
    assert_eq!(provider.counts(), (1, 0, 0), "ae={ae}");
  }

  // 8. Excluded path & symlink confinement / dotfile rejection discard speculative inline bytes
  let excl = send_get(&server, "/private/secret.txt").await;
  assert!(excl.status == 404 && !excl.text().contains("EXCLUDED_SECRET"));
  #[cfg(unix)]
  {
    let esc = send_get(&server, "/escape.txt").await;
    assert!(esc.status == 403 && !esc.text().contains("OUTSIDE_SECRET"));
    let dot = send_get(&server, "/leak-dot.txt").await;
    assert!(dot.status == 403 && !dot.text().contains("DOTFILE_SECRET"));
  }

  // 9. Concurrent inline size mismatch (TOCTOU) triggers retry and reconciles cleanly
  provider.reset();
  *provider.next_inline_override.lock().unwrap() = Some(b"short-stale-snapshot".to_vec());
  let reconciled = send_get(&server, "/1k.txt").await;
  assert_eq!((reconciled.status, reconciled.body.as_slice()), (200, small_1k.as_slice()));
  assert_eq!(provider.counts(), (2, 0, 0));

  dispose(&ctx).await;
}
