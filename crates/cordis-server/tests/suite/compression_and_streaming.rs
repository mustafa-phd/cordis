#[cfg(feature = "static-files")]
use std::path::Path;
#[cfg(feature = "compression")]
use std::pin::Pin;
use std::sync::Arc;
#[cfg(feature = "tls")]
use std::sync::atomic::AtomicUsize;
#[cfg(any(feature = "compression", feature = "tls", feature = "ssr", feature = "static-files"))]
use std::sync::atomic::{AtomicBool, Ordering};
#[cfg(feature = "compression")]
use std::task::Poll;
use std::time::Duration;

use bytes::Bytes;
use cordis_core::Context;
#[cfg(feature = "static-files")]
use cordis_fs::{Fs, FsIntercept, FsPermissionSet, FsProvider, LocalFs};
use cordis_server::BodyLimit;
#[cfg(any(feature = "compression", feature = "tls"))]
use cordis_server::RouteOptions;
#[cfg(feature = "static-files")]
use cordis_server::ServerIntercept;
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
use cordis_server::{BoxNativeByteStream, CompressionConfig, ErrorFormat, FinalizedBody, Headers, NativeBytes, Server, ServerConfig, ServerError};
#[cfg(feature = "compression")]
use cordis_server::{CompressionEncoding, HttpResponseData};
#[cfg(feature = "ssr")]
use cordis_ssr::{
  ErrorMode, Html, NoncePolicy, PageInfo, RenderHead, RenderOptions, ResponseMeta, SsrError, blocking, document, fragment, h, prepare_stream_with_options, suspense, try_blocking, try_suspense,
};
#[cfg(feature = "compression")]
use futures_util::Stream;
#[cfg(any(feature = "compression", feature = "static-files", feature = "tls"))]
use futures_util::StreamExt;
#[cfg(any(feature = "tls", all(unix, feature = "static-files")))]
use futures_util::future::join_all;
use futures_util::stream;
#[cfg(feature = "tls")]
use ntex::http::{Method, Version};
use tokio::io::AsyncReadExt;
#[cfg(any(feature = "compression", feature = "static-files"))]
use tokio::io::AsyncWriteExt;
#[cfg(feature = "tls")]
use tokio::sync::Barrier;
use tokio::sync::{Notify, mpsc};
#[cfg(feature = "static-files")]
use url::Url;

#[cfg(feature = "json")]
use crate::common::FailingSerialize;
#[cfg(feature = "ssr")]
use crate::common::TestResponse;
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
use crate::common::{
  HookedLocalFs, ReadAction, StaticApp, TempDir, connect_loopback, mount_static, mount_static_no_comp, read_keep_alive_response, root_text_fallback, send_get_hdr, start_server, write_files,
};
use crate::common::{
  TestRequest, assert_internal_err, collect_stream, dispose, get_sync, hdrs, in_mem, inject_raw, read_stream_until_eof_paced, send, send_ae, send_get, start_no_comp, start_with, timed,
};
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
    res.sse(stream::iter([Ok::<_, ServerError>(SseEvent::new().event("ping")?.id("1")?.data("line1\nline2"))]));
    Ok(())
  });
  get_sync(&server, &ctx, "/panic", |_, _| panic!("boom"));

  let gz = send_ae(&server, "/compress", "gzip").await;
  assert_eq!((gz.status, gz.header("x-content-type-options").as_deref(), gz.headers().contains("x-request-id")), (200, Some("nosniff"), true));
  #[cfg(feature = "compression")]
  assert!(gz.header("content-encoding").as_deref() == Some("gzip") && gz.header("etag").as_deref() == Some("W/\"abc\"") && gz.header("vary").unwrap_or_default().contains("Accept-Encoding"));

  let sse = send_ae(&server, "/events", "gzip").await;
  assert_eq!((sse.status, sse.header("content-encoding"), sse.text().as_str()), (200, None, "event: ping\nid: 1\ndata: line1\ndata: line2\n\n"));
  assert_internal_err(SseEvent::new().event("bad\nname"), "SSE");

  let pan = send_get(&server, "/panic").await;
  let (_, pan_msg, pan_code) = crate::common::decode_error_fields(ErrorFormat::ProblemDetails, pan.body());
  assert!(
    pan.status == 500
      && pan.header("content-type").as_deref() == Some(crate::common::expected_error_ct(ErrorFormat::ProblemDetails))
      && pan_msg.contains("Internal Server Error")
      && pan_code.as_deref() == Some("INTERNAL_ERROR")
      && !pan_msg.contains("boom")
  );
  assert!(is_fresh(&hdrs(&[("if-none-match", "W/\"abc\"")]), Some("\"abc\""), None));
  assert_eq!(format_http_date(0).as_deref(), Some("Thu, 01 Jan 1970 00:00:00 GMT"));
  dispose(&ctx).await;
}

#[tokio::test]
async fn sse_retry_comment_keepalive_and_cr_injection() {
  assert_eq!(
    &SseEvent::new().comment("welcome").unwrap().retry(Duration::from_millis(2500)).event("update").unwrap().id("7").unwrap().data("hello").into_bytes()[..],
    b":welcome\nretry: 2500\nevent: update\nid: 7\ndata: hello\n\n"
  );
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
    assert!(!f.contains(&b'\r') && &f[..] == expected, "input={input:?}");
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
  let (s2, nr) = (Arc::clone(&send_second), Arc::clone(&next_reset_ev));
  get_sync(&server, &ctx, "/sse-ka", move |_, res| {
    let gate = Arc::clone(&s2);
    let (tx, mut rx) = mpsc::channel::<Result<SseEvent, ServerError>>(4);
    tokio::spawn(async move {
      let _ = tx.send(Ok(SseEvent::new().data("first"))).await;
      timed(gate.notified(), "SSE keepalive release").await;
      let _ = tx.send(Ok(SseEvent::new().data("second"))).await;
    });
    res.sse_with_keepalive(stream::poll_fn(move |cx| rx.poll_recv(cx)), SseKeepAlive::new().interval(Duration::from_millis(25)).text("hb")?);
    Ok(())
  });
  get_sync(&server, &ctx, "/sse-reset", move |_, res| {
    let gate = Arc::clone(&nr);
    let (tx, mut rx) = mpsc::channel::<Result<SseEvent, ServerError>>(4);
    tokio::spawn(async move {
      for i in 0..3 {
        timed(gate.notified(), "SSE reset release").await;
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
  let cr = http.get(format!("{}/sse-cr", server.public_url())).send().await.unwrap();
  assert_eq!((cr.status, cr.text().await.unwrap().as_str()), (200, "event: message\nid: 1\ndata: hello\ndata: \ndata: event: injected\ndata: id: spoofed\ndata: retry: 100\ndata: data: marker\n\n"));

  let mut released = false;
  let ka = read_stream_until_eof_paced(&server, "/sse-ka", |s| {
    if !released && s.contains("data: first\n\n") && s.contains(":hb\n\n") {
      released = true;
      send_second.notify_one();
    }
  })
  .await;
  assert!(ka.contains("HTTP/1.1 200") && ka.contains("data: first\n\n") && ka.contains(":hb\n\n") && ka.contains("data: second\n\n"));

  let mut sent_idx = 0usize;
  next_reset_ev.notify_one();
  let rst = read_stream_until_eof_paced(&server, "/sse-reset", |s| {
    while sent_idx < 2 && s.contains(&format!("data: e{sent_idx}\n\n")) {
      sent_idx += 1;
      next_reset_ev.notify_one();
    }
  })
  .await;
  assert!(rst.contains("HTTP/1.1 200") && rst.contains("data: e0\n\n") && rst.contains("data: e1\n\n") && rst.contains("data: e2\n\n") && !rst.contains(":should-not-fire"));
  let z = send_get(&server, "/sse-zero").await;
  assert_eq!((z.status, z.text().as_str()), (200, "data: zero-ok\n\n"));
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
  let borrowed = Tick { seq: 1, msg: "hello".into() };
  assert_eq!(&SseEvent::new().event("tick").unwrap().json_data(&borrowed).unwrap().into_bytes()[..], b"event: tick\ndata: {\"seq\":1,\"msg\":\"hello\"}\n\n");
  assert_eq!(&SseEvent::new().json_data(Tick { seq: 2, msg: "owned".into() }).unwrap().into_bytes()[..], b"data: {\"seq\":2,\"msg\":\"owned\"}\n\n");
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
  let s2 = Arc::clone(&send_second);
  typed_get(&server, &ctx, "/typed-sse-ka", move |_| {
    let gate = Arc::clone(&s2);
    async move {
      let (tx, mut rx) = mpsc::channel::<Result<SseEvent, ServerError>>(4);
      tokio::spawn(async move {
        let _ = tx.send(SseEvent::new().json_data(Tick { seq: 10, msg: "first".into() })).await;
        timed(gate.notified(), "typed SSE keepalive").await;
        let _ = tx.send(SseEvent::new().json_data(Tick { seq: 11, msg: "second".into() })).await;
      });
      Ok::<_, ServerError>(Sse::new(stream::poll_fn(move |cx| rx.poll_recv(cx))).keep_alive(SseKeepAlive::new().interval(Duration::from_millis(25)).text("hb")?))
    }
  });

  let resp = send_get(&server, "/typed-sse").await;
  assert_eq!((resp.status(), resp.text().as_str()), (200, "event: tick\nid: 1\ndata: {\"seq\":1,\"msg\":\"alpha\"}\n\nevent: tick\nid: 2\ndata: {\"seq\":2,\"msg\":\"beta\"}\n\n"));
  resp.assert_headers(&[("content-type", Some("text/event-stream")), ("cache-control", Some("no-cache"))]);
  let mut released = false;
  let ka = read_stream_until_eof_paced(&server, "/typed-sse-ka", |s| {
    if !released && s.contains("data: {\"seq\":10,\"msg\":\"first\"}\n\n") && s.contains(":hb\n\n") {
      released = true;
      send_second.notify_one();
    }
  })
  .await;
  assert!(ka.contains("HTTP/1.1 200") && ka.contains("data: {\"seq\":10,\"msg\":\"first\"}\n\n") && ka.contains(":hb\n\n") && ka.contains("data: {\"seq\":11,\"msg\":\"second\"}\n\n"));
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
  let large_payload = format!("{{\"items\":[{}]}}", (0..4096).map(|i| format!("{{\"id\":{i},\"name\":\"cordis-item-{i:05}\"}}")).collect::<Vec<_>>().join(","));
  assert!(small_payload.len() >= 1024 && small_payload.len() < BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD && large_payload.len() >= 128 * 1024);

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
      assert_eq!(resp.header("etag").as_deref(), Some(expected_etag));
      assert!(resp.header("vary").is_some_and(|v| v.to_ascii_lowercase().contains("accept-encoding")));
      assert_eq!(resp.header("content-length").unwrap().parse::<usize>().unwrap(), resp.body.len());
      assert!(resp.body.len() < expected.len());
    }
  }
  let get_br = send_ae(&server, "/large", "br").await;
  let head = send(&server, TestRequest::head("/large").header("Accept-Encoding", "br")).await;
  assert_eq!(
    (head.status, head.header("content-encoding").as_deref(), head.header("etag").as_deref(), head.header("content-length").as_deref(), head.body.is_empty()),
    (200, Some("br"), Some("W/\"large-v1\""), Some(get_br.body.len().to_string().as_str()), true)
  );
  assert!(head.header("vary").is_some_and(|v| v.to_ascii_lowercase().contains("accept-encoding")));

  let fb_in = Bytes::from(large_payload.clone());
  let fb_out = std::thread::spawn(move || {
    let mut fut = std::pin::pin!(inject_compressed_bytes(CompressionEncoding::Gzip, fb_in));
    match Future::poll(fut.as_mut(), &mut std::task::Context::from_waker(std::task::Waker::noop())) {
      Poll::Ready(res) => res,
      Poll::Pending => panic!("inline fallback should resolve immediately"),
    }
  })
  .join()
  .unwrap();
  assert_eq!(decompress_all(CompressionEncoding::Gzip, &fb_out), large_payload.as_bytes());

  let ping_loop = |srv: Server| {
    tokio::spawn(async move {
      for _ in 0..8 {
        let r = send_get(&srv, "/ping").await;
        assert_eq!((r.status, r.body.as_slice()), (200, b"pong".as_slice()));
      }
    })
  };
  let large_notified = large_entered.notified();
  tokio::pin!(large_notified);
  large_notified.as_mut().enable();
  let large_tasks: Vec<_> = (0..6)
    .map(|i| {
      let (enc, exp, srv) = (if i % 2 == 0 { CompressionEncoding::Br } else { CompressionEncoding::Gzip }, large_payload.clone(), server.clone());
      tokio::spawn(async move {
        let _ = assert_compressed_get(&srv, "/large", enc, exp.as_bytes()).await;
      })
    })
    .collect();
  timed(large_notified, "/large enter").await;
  timed(ping_loop(server.clone()), "ping during buffered comp").await.unwrap();
  for t in large_tasks {
    t.await.unwrap();
  }

  let (chunks_4k, expected_4k) = make_repeated_chunks(64, 4096, |i| format!("chunk-{i:03}-cordis-brotli-stream-body\n"));
  let (chunks_32k, expected_32k) = make_repeated_chunks(8, 32 * 1024, |i| format!("chunk-{i:03}-cordis-brotli-stream-body\n"));
  let ((mid_4k, rel_4k), (mid_32k, rel_32k)) = ((Arc::new(Notify::new()), Arc::new(Notify::new())), (Arc::new(Notify::new()), Arc::new(Notify::new())));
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
        timed(rel.notified(), "release second half").await;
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
    let srv = server.clone();
    let task = tokio::spawn(async move { send_ae(&srv, path, "br").await });
    timed(mid.notified(), "stream midpoint").await;
    assert!(!task.is_finished());
    timed(ping_loop(server.clone()), "ping during stream").await.unwrap();
    assert!(!task.is_finished());
    rel.notify_one();
    let r = task.await.unwrap();
    assert_eq!((r.status, r.header("content-encoding").as_deref(), decompress_all(CompressionEncoding::Br, r.body())), (200, Some("br"), expected.clone()));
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
  let chunks_arc = Arc::new(chunks_32);
  get_sync(&server, &ctx, "/stream-large", move |_, res| {
    res.set_header("content-type", "text/plain; charset=utf-8").stream(Box::pin(stream::iter((*chunks_arc).clone().into_iter().map(Ok))));
    Ok(())
  });

  for enc in ALL_ENCS {
    assert_stream_roundtrip(enc, Box::pin(stream::empty()), b"").await;
    let tiny = Bytes::from_static(b"small inline streaming payload");
    assert_stream_roundtrip(enc, Box::pin(stream::iter([Ok(tiny.clone())])), tiny.as_ref()).await;
    assert_stream_roundtrip(enc, Box::pin(stream::iter(chunks_4k.clone().into_iter().map(Ok))), &expected_4k).await;
    let mut small_with_empty = small_512.clone();
    small_with_empty.insert(2, Bytes::new());
    for (chunks, expected) in [(chunks_4k.clone(), expected_4k.as_slice()), (small_with_empty, small_512_exp.as_slice()), (large_mixed.clone(), large_mixed_exp.as_slice())] {
      let (input, prod) = yielding_stream(chunks, 1);
      assert_stream_roundtrip(enc, input, expected).await;
      timed(prod, "yielding producer").await.unwrap();
    }
    assert!(assert_compressed_get(&server, "/stream-large", enc, &expected_32).await.body().len() < expected_32.len());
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
      timed(prod, "error producer").await.unwrap();
    }
  }
  assert!(
    inject_compressed_stream(CompressionEncoding::Br, Box::pin(stream::iter([Err::<Bytes, _>(ServerError::internal("boom-immediate"))])))
      .await
      .next()
      .await
      .unwrap()
      .unwrap_err()
      .to_string()
      .contains("boom-immediate")
  );
  assert!(
    inject_compressed_stream(CompressionEncoding::Gzip, Box::pin(stream::iter([Ok(Bytes::from(vec![b'x'; 4096])), Err(ServerError::internal("boom-mid"))])))
      .await
      .next()
      .await
      .unwrap()
      .unwrap_err()
      .to_string()
      .contains("boom-mid")
  );

  let (tx, mut rx) = mpsc::channel::<Result<Bytes, ServerError>>(2);
  let producer = tokio::spawn(async move {
    let (mut state, mut chunk) = (0x1234_5678_9abc_def0u64, vec![0u8; 8192]);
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
  timed(producer, "producer drop").await.unwrap();

  let mut cancel_stream = inject_compressed_stream(CompressionEncoding::Gzip, Box::pin(stream::iter((0..1000).map(|_| Ok::<_, ServerError>(Bytes::from(vec![b'x'; 8192])))))).await;
  assert!(matches!(cancel_stream.next().await, Some(Ok(_))));
  drop(cancel_stream);

  let (sync_chunks, expected_sync) = (chunks_4k, expected_4k);
  let sync_out = std::thread::spawn(move || {
    let mut cx = std::task::Context::from_waker(std::task::Waker::noop());
    let mut init = std::pin::pin!(inject_compressed_stream(CompressionEncoding::Gzip, Box::pin(stream::iter(sync_chunks.into_iter().map(Ok)))));
    let Poll::Ready(mut s) = Future::poll(init.as_mut(), &mut cx) else { panic!("sync init Pending") };
    let mut out = Vec::new();
    loop {
      match Pin::new(&mut s).poll_next(&mut cx) {
        Poll::Ready(Some(Ok(b))) => out.extend_from_slice(&b),
        Poll::Ready(None) => return out,
        other => panic!("unexpected sync fallback poll: {other:?}"),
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
  tokio::runtime::Builder::new_current_thread().max_blocking_threads(1).enable_all().build().unwrap().block_on(async {
    let (chunk_data, expected) = make_repeated_chunks(64, 4096, |i| format!("{{\"seq\":{i},\"msg\":\"cordis-stream-offload-check\"}}\n"));
    let done = Arc::new(AtomicBool::new(false));
    let done_notify = Arc::new(Notify::new());
    let (done_c, notify_c) = (Arc::clone(&done), Arc::clone(&done_notify));
    let coop = tokio::spawn(async move {
      let mut ticks = 0usize;
      timed(
        async {
          if !done_c.load(Ordering::Acquire) {
            ticks += 1;
            tokio::task::yield_now().await;
          }
          while !done_c.load(Ordering::Acquire) {
            notify_c.notified().await;
          }
        },
        "coop yield",
      )
      .await;
      ticks
    });
    let tasks: Vec<_> = [CompressionEncoding::Br, CompressionEncoding::Gzip, CompressionEncoding::Zstd, CompressionEncoding::Br, CompressionEncoding::Gzip, CompressionEncoding::Zstd]
      .into_iter()
      .map(|enc| {
        let (chunks, expected) = (chunk_data.clone(), expected.clone());
        tokio::spawn(async move {
          let (mut s, mut out, mut pending) = (inject_compressed_stream(enc, Box::pin(stream::iter(chunks.into_iter().map(Ok)))).await, Vec::new(), 0usize);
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
    for t in tasks {
      total_pending += timed(t, "stream task").await.unwrap();
    }
    done.store(true, Ordering::Release);
    done_notify.notify_waiters();
    assert!(total_pending > 0 && timed(coop, "coop task").await.unwrap() >= 1);

    for enc in ALL_ENCS {
      let (input, prod) = yielding_stream(chunk_data.clone(), 1);
      assert_stream_roundtrip(enc, input, &expected).await;
      timed(prod, "yielding producer").await.unwrap();
    }

    let block_32k = make_repeated_chunks(1, 32 * 1024, |_| "brotli-eof-offload-verification-line-0123456789\n".to_owned()).0.pop().unwrap();
    for enc in ALL_ENCS {
      let (tx, mut rx) = mpsc::channel::<Result<Bytes, ServerError>>(1);
      let (taken, waiting) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
      let (t_s, w_s) = (Arc::clone(&taken), Arc::clone(&waiting));
      let mut s = inject_compressed_stream(
        enc,
        Box::pin(stream::poll_fn(move |cx| match rx.poll_recv(cx) {
          Poll::Ready(Some(i)) => {
            t_s.store(true, Ordering::Release);
            Poll::Ready(Some(i))
          }
          Poll::Ready(None) => Poll::Ready(None),
          Poll::Pending => {
            if t_s.load(Ordering::Acquire) {
              w_s.store(true, Ordering::Release);
            }
            Poll::Pending
          }
        })),
      )
      .await;
      tx.send(Ok(block_32k.clone())).await.unwrap();
      let mut out = Vec::new();
      while let Some(c) = futures_util::future::poll_fn(|cx| match Pin::new(&mut s).poll_next(cx) {
        Poll::Ready(Some(i)) => Poll::Ready(Some(i)),
        Poll::Ready(None) => panic!("unexpected EOF"),
        Poll::Pending if waiting.load(Ordering::Acquire) => Poll::Ready(None),
        Poll::Pending => Poll::Pending,
      })
      .await
      {
        out.extend_from_slice(&c.unwrap());
      }
      let (entered_tx, entered_rx) = tokio::sync::oneshot::channel::<()>();
      let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
      let blocker = tokio::task::spawn_blocking(move || {
        entered_tx.send(()).unwrap();
        release_rx.recv_timeout(Duration::from_secs(5)).unwrap();
      });
      timed(entered_rx, "blocker start").await.unwrap();
      drop(tx);
      assert!(futures_util::future::poll_fn(|cx| Poll::Ready(Pin::new(&mut s).poll_next(cx))).await.is_pending());
      release_tx.send(()).unwrap();
      timed(blocker, "blocker done").await.unwrap();
      out.extend_from_slice(&collect_stream(s).await);
      assert_eq!(decompress_all(enc, &out), block_32k.as_ref());
    }
  });
}

#[cfg(feature = "compression")]
#[test]
fn concurrent_compressed_streams_do_not_stall_small_blocking_pool() {
  tokio::runtime::Builder::new_multi_thread().worker_threads(2).max_blocking_threads(2).enable_all().build().unwrap().block_on(async {
    let encs = [
      CompressionEncoding::Gzip,
      CompressionEncoding::Deflate,
      CompressionEncoding::Br,
      CompressionEncoding::Zstd,
      CompressionEncoding::Gzip,
      CompressionEncoding::Deflate,
      CompressionEncoding::Br,
      CompressionEncoding::Zstd,
    ];
    let (mut senders, mut tasks, mut ready_rxs) = (Vec::new(), Vec::new(), Vec::new());
    for (idx, enc) in encs.into_iter().enumerate() {
      let (tx, mut rx) = mpsc::channel::<Result<Bytes, ServerError>>(4);
      let (ready_tx, ready_rx) = tokio::sync::oneshot::channel();
      let mut rtx = Some(ready_tx);
      let compressed = inject_compressed_stream(
        enc,
        Box::pin(stream::poll_fn(move |cx| {
          let p = rx.poll_recv(cx);
          if let Some(tx) = rtx.take() {
            let _ = tx.send(());
          }
          p
        })),
      )
      .await;
      tasks.push(tokio::spawn(async move { (idx, enc, collect_stream(compressed).await) }));
      senders.push(tx);
      ready_rxs.push(ready_rx);
    }
    for r in ready_rxs {
      timed(r, "stream poll").await.unwrap();
    }
    let mut sum = 0usize;
    for h in (0..4usize).map(|i| tokio::task::spawn_blocking(move || i * 2 + 1)).collect::<Vec<_>>() {
      sum += timed(h, "spawn_blocking").await.unwrap();
    }
    assert_eq!(sum, 16);
    let (small, large) = (Bytes::from("small-chunk-payload\n".repeat(16)), Bytes::from("large-chunk-payload-for-offload\n".repeat(1024)));
    assert!(small.len() < BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD && large.len() >= BUFFERED_COMPRESSION_OFFLOAD_THRESHOLD);
    let expected = [small.as_ref(), large.as_ref()].concat();
    for tx in &senders {
      tx.send(Ok(small.clone())).await.unwrap();
      tx.send(Ok(large.clone())).await.unwrap();
    }
    drop(senders);
    for t in tasks {
      let (_, enc, out) = timed(t, "stream task").await.unwrap();
      assert_eq!(decompress_all(enc, &out), expected);
    }
  });
}

#[tokio::test]
async fn native_bytes_and_native_stream_over_loopback_and_inject() {
  let (ctx, server) = start_with(|c| c.compression = CompressionConfig { enabled: true, threshold: 32, ..CompressionConfig::default() }).await;
  let compressible = "native-zero-copy-payload-".repeat(8);
  let c_r = compressible.clone();
  get_sync(&server, &ctx, "/native-bytes", move |_, res| {
    res.set_header("content-type", "text/plain; charset=utf-8").native_bytes(NativeBytes::from(c_r.clone()));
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
  for (path, enc, exp) in [("/native-bytes", CompressionEncoding::Gzip, compressible.as_bytes()), ("/native-stream", CompressionEncoding::Br, b"native-chunk-1-native-chunk-2")] {
    let _ = assert_compressed_get(&server, path, enc, exp).await;
  }
  let inj_nb = inject_raw(&server, "GET", "/native-bytes", &[]).await;
  assert!(inj_nb.status == 200 && matches!(inj_nb.body, FinalizedBody::Bytes(ref b) if &b[..] == compressible.as_bytes()));
  for (path, status) in [("/native-empty", 200), ("/redirect-empty", 302)] {
    let r = inject_raw(&server, "GET", path, &[]).await;
    assert!(r.status == status && matches!(r.body, FinalizedBody::Empty));
  }
  let FinalizedBody::NativeStream { stream, .. } = inject_raw(&server, "GET", "/native-stream", &[]).await.body else { panic!("expected native stream") };
  assert_eq!(collect_stream(stream).await, b"native-chunk-1-native-chunk-2");
  dispose(&ctx).await;
}

#[tokio::test]
async fn native_body_overwrites_cloned_response_and_explicit_stream_content_length() {
  use cordis_server::{Response, ResponseTrailers};
  use std::sync::Mutex;

  let (ctx, server) = start_with(|c| {
    c.compression = CompressionConfig::disabled();
    c.error_format = ErrorFormat::ProblemDetails;
  })
  .await;
  let retained_bytes: Arc<Mutex<Option<Response>>> = Arc::new(Mutex::new(None));
  let retained_stream: Arc<Mutex<Option<Response>>> = Arc::new(Mutex::new(None));

  // Overwrite native_bytes / native_stream with bytes(), no_content(), stream(), stream_with_trailers(), and Err(ServerError)
  get_sync(&server, &ctx, "/ow-bytes", |_, res| {
    res.native_bytes(NativeBytes::from_static(b"stale-native"));
    res.set_header("content-type", "text/plain; charset=utf-8").bytes(Bytes::from_static(b"fresh-bytes"));
    Ok(())
  });
  get_sync(&server, &ctx, "/ow-nocontent", |_, res| {
    res.native_stream(Box::pin(stream::iter([Ok(NativeBytes::from_static(b"stale-stream"))])));
    res.no_content();
    Ok(())
  });
  get_sync(&server, &ctx, "/ow-stream", |_, res| {
    res.native_bytes(NativeBytes::from_static(b"stale-native"));
    res.set_header("content-type", "text/plain; charset=utf-8").stream(Box::pin(stream::iter([Ok(Bytes::from_static(b"fresh-")), Ok(Bytes::from_static(b"stream"))])));
    Ok(())
  });
  get_sync(&server, &ctx, "/ow-trailers", |_, res| {
    res.native_bytes(NativeBytes::from_static(b"stale-native"));
    let trailers = ResponseTrailers::new();
    let mut th = Headers::new();
    th.set_str("x-checksum", "ok-123");
    trailers.set(th);
    res.set_header("content-type", "text/plain; charset=utf-8").set_header("trailer", "x-checksum").stream_with_trailers(Box::pin(stream::iter([Ok(Bytes::from_static(b"trailer-body"))])), trailers);
    Ok(())
  });
  get_sync(&server, &ctx, "/ow-err", |_, res| {
    res.native_bytes(NativeBytes::from_static(b"stale-secret"));
    Err(ServerError::bad_request("fresh-error"))
  });

  // Retain cloned Response past handler return for native_bytes and native_stream
  let rb = Arc::clone(&retained_bytes);
  get_sync(&server, &ctx, "/clone-nb", move |_, res| {
    *rb.lock().unwrap() = Some(res.clone());
    res.set_header("content-type", "text/plain; charset=utf-8").native_bytes(NativeBytes::from_static(b"cloned-native-bytes"));
    Ok(())
  });
  let rs = Arc::clone(&retained_stream);
  get_sync(&server, &ctx, "/clone-ns", move |_, res| {
    *rs.lock().unwrap() = Some(res.clone());
    let s: BoxNativeByteStream = Box::pin(stream::iter([Ok(NativeBytes::from_static(b"cloned-")), Ok(NativeBytes::from_static(b"native-stream"))]));
    res.set_header("content-type", "text/plain; charset=utf-8").native_stream(s);
    Ok(())
  });

  // Explicit Content-Length on native_stream with multi-chunk NativeBytes
  get_sync(&server, &ctx, "/ns-cl", |_, res| {
    let s: BoxNativeByteStream = Box::pin(stream::iter([Ok(NativeBytes::from_static(b"hello-")), Ok(NativeBytes::from_static(b"sized-")), Ok(NativeBytes::from_static(b"stream"))]));
    res.set_header("content-type", "text/plain; charset=utf-8").set_header("content-length", "18").native_stream(s);
    Ok(())
  });

  // 1) Verify overwrites over loopback HTTP/1.1 and inject_raw()
  for (path, status, expected) in [("/ow-bytes", 200, "fresh-bytes"), ("/ow-nocontent", 204, ""), ("/ow-stream", 200, "fresh-stream"), ("/ow-trailers", 200, "trailer-body")] {
    let r = send_get(&server, path).await;
    assert_eq!((r.status, r.text().as_str()), (status, expected), "loopback {path}");
    let inj = inject_raw(&server, "GET", path, &[]).await;
    assert_eq!(inj.status, status, "inject status {path}");
    let inj_body = inj.into_text().await.unwrap();
    assert_eq!(inj_body, expected, "inject body {path}");
  }
  let err_lb = send_get(&server, "/ow-err").await;
  assert!(err_lb.status == 400 && err_lb.text().contains("fresh-error") && !err_lb.text().contains("stale-secret"));
  let err_inj = inject_raw(&server, "GET", "/ow-err", &[]).await;
  assert_eq!(err_inj.status, 400);
  let err_inj_bytes = err_inj.bytes().await.unwrap();
  let err_inj_text = String::from_utf8_lossy(&err_inj_bytes);
  assert!(err_inj_text.contains("fresh-error") && !err_inj_text.contains("stale-secret"));

  // 2) Verify retained cloned Response for native_bytes and native_stream
  for (path, expected, slot) in [("/clone-nb", "cloned-native-bytes", &retained_bytes), ("/clone-ns", "cloned-native-stream", &retained_stream)] {
    let lb = send_get(&server, path).await;
    assert_eq!((lb.status, lb.text().as_str()), (200, expected), "loopback {path}");
    assert!(slot.lock().unwrap().as_ref().expect("retained clone").is_finalized());
    *slot.lock().unwrap() = None;

    let inj = inject_raw(&server, "GET", path, &[]).await;
    assert_eq!((inj.status, inj.into_text().await.unwrap().as_str()), (200, expected), "inject {path}");
    assert!(slot.lock().unwrap().as_ref().expect("retained clone").is_finalized());
    *slot.lock().unwrap() = None;
  }

  // 3) Verify explicit Content-Length on native_stream for GET & HEAD across loopback and inject_raw()
  let lb_get = send_get(&server, "/ns-cl").await;
  assert_eq!((lb_get.status, lb_get.header("content-length").as_deref(), lb_get.text().as_str()), (200, Some("18"), "hello-sized-stream"));

  let inj_get = inject_raw(&server, "GET", "/ns-cl", &[]).await;
  assert_eq!(inj_get.status, 200);
  let FinalizedBody::NativeStream { stream, content_length } = inj_get.body else { panic!("expected native stream") };
  assert_eq!(content_length, Some(18));
  assert_eq!(collect_stream(stream).await, b"hello-sized-stream");

  let lb_head = send(&server, TestRequest::head("/ns-cl")).await;
  assert_eq!((lb_head.status, lb_head.header("content-length").as_deref(), lb_head.body.len()), (200, Some("18"), 0));

  let inj_head = inject_raw(&server, "HEAD", "/ns-cl", &[]).await;
  assert_eq!(inj_head.status, 200);
  assert!(matches!(inj_head.body, FinalizedBody::Head { content_length: Some(18) }));

  dispose(&ctx).await;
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
async fn h2_streaming_body_limit_sse_and_rst_stream_cancellation() {
  let (ctx, server, cert_pem) = start_h2_server(|_| {}).await;
  let port = server.port();
  server
    .post_async(&ctx, "/echo-post", |req, res| async move {
      let cl = req.headers().contains("content-length");
      res.set_header("content-type", "application/octet-stream").set_header("x-had-content-length", if cl { "1" } else { "0" }).bytes(req.bytes().await?);
      Ok(())
    })
    .unwrap();
  server
    .put_async(&ctx, "/echo-put", |req, res| async move {
      let cl = req.headers().contains("content-length");
      res.set_header("x-had-content-length", if cl { "1" } else { "0" }).text(req.text().await?);
      Ok(())
    })
    .unwrap();
  server
    .on_with_options(&ctx, "POST", "/limited", RouteOptions::new().with_body_limit(BodyLimit::Bytes(1024)), |req, res| async move {
      res.text(format!("len={}", req.bytes().await?.len()));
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
      let rx = sse_slot.lock().unwrap().take().unwrap();
      async move {
        res.sse(stream::unfold(rx, |mut rx| async move { timed(rx.recv(), "SSE recv").await.map(|ev| (ev, rx)) }));
        Ok(())
      }
    })
    .unwrap();
  let (dropped, drop_notify) = (Arc::new(AtomicBool::new(false)), Arc::new(Notify::new()));
  let (dr, nr) = (Arc::clone(&dropped), Arc::clone(&drop_notify));
  server
    .get_async(&ctx, "/stream/cancel", move |_, res| {
      let (dropped, notify) = (Arc::clone(&dr), Arc::clone(&nr));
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

  let sse_prod = tokio::spawn(async move {
    for i in 1..=3 {
      sse_tx.send(Ok(SseEvent::new().event("tick").unwrap().id(i.to_string()).unwrap().data(format!("payload-{i}")))).await.unwrap();
    }
  });
  let emitted = Arc::new(AtomicUsize::new(0));
  let emitted_c = Arc::clone(&emitted);

  let (post, put, limited, ping, sse, cancel) = run_h2_client(cert_pem, move |client| async move {
    let mk = |slices: &[&'static [u8]]| stream::iter(slices.iter().map(|&s| Ok::<_, std::io::Error>(ntex::util::Bytes::from_static(s))).collect::<Vec<_>>());
    let hdr = |r: &ntex::client::ClientResponse, k: &str| r.headers().get(k).and_then(|v| v.to_str().ok()).unwrap_or("").to_owned();
    let pr = client.request(Method::POST, format!("https://localhost:{port}/echo-post")).send_stream(mk(&[b"chunk-one-", b"chunk-two-", b"chunk-three"])).await.unwrap();
    let post = (pr.version(), pr.status().as_u16(), hdr(&pr, "x-had-content-length"), pr.body().await.unwrap().to_vec());
    let ur = client.request(Method::PUT, format!("https://localhost:{port}/echo-put")).send_stream(mk(&[b"alpha:", b"beta:", b"gamma"])).await.unwrap();
    let put = (ur.version(), ur.status().as_u16(), hdr(&ur, "x-had-content-length"), ur.body().await.unwrap().to_vec());
    let big = Box::pin(stream::unfold(0usize, move |idx| {
      let c = Arc::clone(&emitted_c);
      async move {
        (idx < 64).then(|| {
          c.fetch_add(1, Ordering::SeqCst);
          (Ok::<_, std::io::Error>(ntex::util::Bytes::from(vec![b'x'; 512])), idx + 1)
        })
      }
    }));
    let lr = client.request(Method::POST, format!("https://localhost:{port}/limited")).send_stream(big).await.unwrap();
    let gr = client.request(Method::GET, format!("https://localhost:{port}/ping")).send().await.unwrap();
    let ping = (gr.version(), gr.status().as_u16(), gr.body().await.unwrap().to_vec());
    let mut sr = client.request(Method::GET, format!("https://localhost:{port}/events")).send().await.unwrap();
    let (sv, ss, sct, scc, mut scol) = (sr.version(), sr.status().as_u16(), hdr(&sr, "content-type"), hdr(&sr, "cache-control"), String::new());
    while let Some(c) = sr.next().await {
      scol.push_str(&String::from_utf8_lossy(&c.unwrap()));
    }
    let mut cr = client.request(Method::GET, format!("https://localhost:{port}/stream/cancel")).send().await.unwrap();
    let (cv, cs, first) = (cr.version(), cr.status().as_u16(), cr.next().await.unwrap().unwrap().to_vec());
    drop(cr);
    let siblings = join_all((0..4).map(|i| {
      let c = client.clone();
      async move {
        let r = c.request(Method::GET, format!("https://localhost:{port}/stream/sibling/{i}")).send().await.unwrap();
        (i, r.version(), r.status().as_u16(), r.body().await.unwrap().to_vec())
      }
    }))
    .await;
    (post, put, (lr.version(), lr.status().as_u16()), ping, (sv, ss, sct, scc, scol), (cv, cs, first, siblings))
  })
  .await;

  timed(sse_prod, "SSE prod").await.unwrap();
  assert_eq!((post.0, post.1, post.2.as_str(), post.3.as_slice()), (Version::HTTP_2, 200, "0", b"chunk-one-chunk-two-chunk-three".as_slice()));
  assert_eq!((put.0, put.1, put.2.as_str(), put.3.as_slice()), (Version::HTTP_2, 200, "0", b"alpha:beta:gamma".as_slice()));
  assert!(limited == (Version::HTTP_2, 413) && emitted.load(Ordering::SeqCst) >= 3);
  assert_eq!((ping.0, ping.1, ping.2.as_slice()), (Version::HTTP_2, 200, b"pong-h2".as_slice()));
  assert_eq!(
    (sse.0, sse.1, sse.2.as_str(), sse.3.as_str(), sse.4.as_str()),
    (Version::HTTP_2, 200, SSE_CONTENT_TYPE, "no-cache", "event: tick\nid: 1\ndata: payload-1\n\nevent: tick\nid: 2\ndata: payload-2\n\nevent: tick\nid: 3\ndata: payload-3\n\n")
  );
  assert_eq!((cancel.0, cancel.1, cancel.2.as_slice()), (Version::HTTP_2, 200, b"chunk-0\n".as_slice()));
  for (i, ver, st, body) in cancel.3 {
    assert_eq!((ver, st, body), (Version::HTTP_2, 200, format!("sibling-ok-{i}").into_bytes()));
  }
  timed(
    async {
      loop {
        let mut n = std::pin::pin!(drop_notify.notified());
        n.as_mut().enable();
        if dropped.load(Ordering::Acquire) {
          break;
        }
        n.await;
      }
    },
    "stream drop",
  )
  .await;
  timed(ctx.fiber().dispose(), "dispose").await.unwrap();
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn h2_concurrent_multiplexed_streams_over_single_connection() {
  const N: usize = 6;
  let (ctx, server, cert_pem) = start_h2_server(|c| c.max_connections = 1).await;
  let port = server.port();
  text_route(&server, &ctx, "GET", "/warmup", "ready");
  let (barrier, cur, peak) = (Arc::new(Barrier::new(N)), Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
  let (b_r, c_r, p_r) = (Arc::clone(&barrier), Arc::clone(&cur), Arc::clone(&peak));
  server
    .get_async(&ctx, "/mux/:id", move |req, res| {
      let (b, c, p) = (Arc::clone(&b_r), Arc::clone(&c_r), Arc::clone(&p_r));
      async move {
        p.fetch_max(c.fetch_add(1, Ordering::AcqRel) + 1, Ordering::AcqRel);
        timed(b.wait(), "mux barrier").await;
        c.fetch_sub(1, Ordering::AcqRel);
        res.text(format!("stream-{}", req.param("id").unwrap_or_default()));
        Ok(())
      }
    })
    .unwrap();
  let results = run_h2_client(cert_pem, move |client| async move {
    let warm = client.request(Method::GET, format!("https://localhost:{port}/warmup")).send().await.unwrap();
    assert_eq!((warm.version(), warm.status().as_u16()), (Version::HTTP_2, 200));
    let _ = warm.body().await.unwrap();
    join_all((0..N).map(|i| {
      let c = client.clone();
      async move {
        let r = c.request(Method::GET, format!("https://localhost:{port}/mux/{i}")).send().await.unwrap();
        (i, r.version(), r.status().as_u16(), r.body().await.unwrap().to_vec())
      }
    }))
    .await
  })
  .await;
  assert_eq!((results.len(), peak.load(Ordering::Acquire)), (N, N));
  for (i, ver, st, body) in results {
    assert_eq!((ver, st, body), (Version::HTTP_2, 200, format!("stream-{i}").into_bytes()));
  }
  dispose(&ctx).await;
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
    res.stream(Box::pin(stream::iter([Ok(Bytes::from(b"owned-".to_vec())), Ok(Bytes::from_static(b"static"))])));
    Ok(())
  });
  for (path, native, cls) in [
    ("/native/valid", true, &["5"][..]),
    ("/native/invalid", true, &["not-a-number"]),
    ("/native/dup", true, &["5", "10"]),
    ("/stream/valid", false, &["5"]),
    ("/stream/invalid", false, &["bogus"]),
    ("/stream/dup", false, &["5", "10"]),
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
    assert_eq!((r.status, r.headers().get_all("content-length"), r.headers().get_all("transfer-encoding").is_empty(), r.body().is_empty()), (200, vec!["5"], true, true));
  }
  for path in ["/native/valid", "/stream/valid"] {
    let r = send_get(&server, path).await;
    assert_eq!((r.status, r.body(), r.headers().get_all("content-length"), r.headers().get_all("transfer-encoding").is_empty()), (200, b"hello".as_slice(), vec!["5"], true));
  }
  for path in ["/native/invalid", "/native/dup", "/stream/invalid", "/stream/dup"] {
    let r = send_get(&server, path).await;
    assert_eq!((r.status, r.body(), r.headers().get_all("content-length").is_empty(), r.headers().get_all("transfer-encoding")), (200, b"hello".as_slice(), true, vec!["chunked"]));
  }
  for (path, exp_cl, exp_body) in [("/stale-bytes", Some("5"), &b"hello"[..]), ("/shared-bytes", Some("14"), shared.as_ref()), ("/empty-z", Some("0"), b"")] {
    let r = send_get(&server, path).await;
    assert_eq!((r.status(), r.header("content-length").as_deref(), r.body()), (200, exp_cl, exp_body));
  }
  assert_eq!((send_get(&server, "/stream-mixed").await.body()), &b"owned-static"[..]);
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
            let s = Box::pin(stream::iter([Ok::<_, ServerError>(Bytes::from(data))]));
            Ok(Some(HttpResponseData {
              status: 200,
              status_text: None,
              headers: hdrs(&[("content-type", "text/plain; charset=utf-8")]),
              body: FinalizedBody::Stream { stream: s, content_length: Some(len) },
              force_close: false,
              trailers: None,
              early_hints: Vec::new(),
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
      res.stream(Box::pin(stream::iter([Ok(Bytes::from(payload.clone()))])));
      Ok(())
    });
  }
  for path in ["/explicit-below", "/header-below"] {
    let r = send_ae(&server, path, "gzip").await;
    assert_eq!((r.status(), r.header("content-encoding"), r.header("content-length").as_deref(), r.text()), (200, None, Some("32"), below.clone()));
  }
  for (path, exp) in [("/explicit-at", &at), ("/explicit-above", &above), ("/header-at", &at), ("/header-above", &above), ("/unknown-len", &below)] {
    let _ = assert_compressed_get(&server, path, CompressionEncoding::Gzip, exp.as_bytes()).await;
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

#[cfg(feature = "ssr")]
fn extract_default_csp_nonce(csp: &str) -> Option<&str> {
  let rest = csp.strip_prefix("script-src 'nonce-")?.strip_suffix("' 'self'; object-src 'none'; base-uri 'none'")?;
  let (script_n, style_n) = rest.split_once("' 'strict-dynamic'; style-src 'nonce-")?;
  (script_n == style_n).then_some(script_n)
}
#[cfg(feature = "ssr")]
fn assert_csp_nonce(resp: &TestResponse) -> String {
  assert_eq!(resp.status(), 200);
  let csp = resp.header("content-security-policy").expect("CSP header");
  let nonce = extract_default_csp_nonce(&csp).expect("CSP nonce");
  assert_eq!(nonce.len(), 22);
  let html = resp.text();
  let tag = format!("<script nonce=\"{nonce}\">");
  let count = html.matches("<script").count();
  assert!(count >= 2 && html.matches(&tag).count() == count);
  nonce.to_owned()
}
#[cfg(feature = "ssr")]
fn ssr_suspense_doc(title: &'static str, body: &'static str) -> Html {
  document("en", h("head").child(h("title").text(title)), h("body").child(h("main").child(suspense(h("p").text("loading"), async move { h("p").text(body) }))))
}
#[cfg(feature = "ssr")]
async fn prep_ssr(page: Html, opts: RenderOptions) -> Result<cordis_ssr::PreparedStream, ServerError> {
  prepare_stream_with_options(page, opts).await.map_err(|e| ServerError::internal(e.to_string()))
}

#[cfg(feature = "ssr")]
#[tokio::test]
async fn set_html_stream_with_options_defaults_csp_rotation_and_custom_csp() {
  let (ctx, server) = start_no_comp().await;
  let base_opts = RenderOptions::new();
  get_sync(&server, &ctx, "/stream", |_, res| {
    res.set_html_stream_with_options(ssr_suspense_doc("Stream Page", "loaded-chunk"), RenderOptions::default());
    Ok(())
  });
  get_sync(&server, &ctx, "/stream-no-nonce", |_, res| {
    res.set_html_stream_with_options(ssr_suspense_doc("No Nonce", "no-nonce-chunk"), RenderOptions::default().with_nonce_policy(NoncePolicy::Disabled));
    Ok(())
  });
  get_sync(&server, &ctx, "/stream-explicit", |_, res| {
    res.set_html_stream_with_options(ssr_suspense_doc("Explicit", "explicit-chunk"), RenderOptions::default().with_nonce("caller-explicit-nonce"));
    Ok(())
  });
  let (b1, b2, b3) = (base_opts.clone(), base_opts.clone(), base_opts);
  get_sync(&server, &ctx, "/suspense-csp", move |_, res| {
    res.set_html_stream_with_options(ssr_suspense_doc("CSP", "resolved"), b1.for_request());
    Ok(())
  });
  get_sync(&server, &ctx, "/meta-csp", move |_, res| {
    let o = b2.for_request();
    o.response.insert_header("content-security-policy", "default-src 'none'; script-src 'self'");
    res.set_html_stream_with_options(h("p").text("meta-csp"), o);
    Ok(())
  });
  get_sync(&server, &ctx, "/middleware-csp", move |_, res| {
    res.set_header("Content-Security-Policy", "default-src 'self'; script-src 'strict-dynamic'").set_html_with_options("<p>buffered-mw-csp</p>", &b3.for_request());
    Ok(())
  });

  let resp = send_get(&server, "/stream").await;
  resp.assert_headers(&[("content-type", Some("text/html; charset=utf-8")), ("x-content-type-options", Some("nosniff")), ("cache-control", Some("no-store"))]);
  let _ = assert_csp_nonce(&resp);
  let html = resp.text();
  assert!(html.contains("<!doctype html>") && html.contains("loading") && html.contains("loaded-chunk"));
  let nn = send_get(&server, "/stream-no-nonce").await;
  assert!(nn.status() == 200 && nn.header("content-security-policy").is_none() && nn.text().contains("no-nonce-chunk") && nn.text().contains("<script>") && !nn.text().contains("nonce="));
  let exp = send_get(&server, "/stream-explicit").await;
  assert_eq!(
    (exp.status(), exp.header("content-security-policy").as_deref()),
    (200, Some("script-src 'nonce-caller-explicit-nonce' 'strict-dynamic'; style-src 'nonce-caller-explicit-nonce' 'self'; object-src 'none'; base-uri 'none'"))
  );
  assert!(exp.text().contains("<script nonce=\"caller-explicit-nonce\">"));
  assert_ne!(assert_csp_nonce(&send_get(&server, "/suspense-csp").await), assert_csp_nonce(&send_get(&server, "/suspense-csp").await));
  assert_eq!(send_get(&server, "/meta-csp").await.header("content-security-policy").as_deref(), Some("default-src 'none'; script-src 'self'"));
  assert_eq!(send_get(&server, "/middleware-csp").await.header("content-security-policy").as_deref(), Some("default-src 'self'; script-src 'strict-dynamic'"));
  dispose(&ctx).await;
}

#[cfg(feature = "ssr")]
#[tokio::test]
async fn set_html_stream_with_options_propagates_response_meta_status_headers_and_seals() {
  let (ctx, server) = start_no_comp().await;
  let late_ok = Arc::new(AtomicBool::new(true));
  let lf = Arc::clone(&late_ok);
  get_sync(&server, &ctx, "/not-found", move |_, res| {
    let lf = Arc::clone(&lf);
    let meta = ResponseMeta::new();
    assert!(
      meta.set_status(404)
        && meta.insert_header("cache-control", "public, max-age=60")
        && meta.append_header("set-cookie", "a=1; Path=/")
        && meta.append_header("set-cookie", "b=2; HttpOnly")
        && !meta.insert_header("x-clean", "ok\r\nX-Injected: evil")
    );
    let lm = meta.clone();
    let page = document(
      "en",
      h("head").child(h("title").text("404")),
      h("body").child(suspense(h("p").text("loading"), async move {
        lf.store(lm.set_status(200) || lm.insert_header("x-late", "bad"), Ordering::SeqCst);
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
      res.set_html_stream_with_options(head.document_async_with_options("en", &info, h("body").child(h("p").text("Redirecting")), &opts).await.unwrap(), opts);
      Ok(())
    })
    .unwrap();

  let nf = send_get(&server, "/not-found").await;
  assert_eq!((nf.status(), nf.headers().get_all("set-cookie")), (404, vec!["a=1; Path=/", "b=2; HttpOnly"]));
  nf.assert_headers(&[
    ("cache-control", Some("public, max-age=60")),
    ("content-type", Some("text/html; charset=utf-8")),
    ("x-content-type-options", Some("nosniff")),
    ("x-clean", None),
    ("x-injected", None),
  ]);
  assert!(nf.text().contains("Resource Missing") && !late_ok.load(Ordering::SeqCst));
  let redir = send_get(&server, "/protected").await;
  assert!(redir.status() == 302 && redir.header("location").as_deref() == Some("/login") && redir.text().contains("Redirecting"));
  dispose(&ctx).await;
}

#[cfg(feature = "ssr")]
#[tokio::test]
async fn set_html_stream_with_options_propagates_strict_and_fallback_errors() {
  let (ctx, server) = in_mem(no_comp_cfg());
  for (path, title, mode) in [("/strict-err", "Strict", ErrorMode::Strict), ("/fallback-err", "Fallback", ErrorMode::Fallback)] {
    get_sync(&server, &ctx, path, move |_, res| {
      res.set_html_stream_with_options(
        document("en", h("head").child(h("title").text(title)), h("body").child(try_suspense(h("p").text("loading"), async { Err::<Html, SsrError>(SsrError::Deferred("boom".into())) }))),
        RenderOptions::new().with_error_mode(mode),
      );
      Ok(())
    });
  }
  let strict = inject_raw(&server, "GET", "/strict-err", &[]).await;
  assert_eq!(strict.status, 200);
  let FinalizedBody::Stream { stream, .. } = strict.body else { panic!("expected stream") };
  assert_stream_err(stream, "boom").await;
  let FinalizedBody::Stream { stream, .. } = inject_raw(&server, "GET", "/fallback-err", &[]).await.body else { panic!("expected stream") };
  assert!(String::from_utf8(collect_stream(stream).await).unwrap().contains("temporarily unavailable"));
  dispose(&ctx).await;
}

#[cfg(feature = "ssr")]
#[tokio::test]
async fn prepared_stream_blocking_metadata_link_headers_streaming_suspense_and_strict_errors() {
  let (ctx, server) = start_no_comp().await;
  let (gate, late_ok) = (Arc::new(Notify::new()), Arc::new(AtomicBool::new(true)));
  let (gh, lh) = (Arc::clone(&gate), Arc::clone(&late_ok));
  server
    .get_async(&ctx, "/prepared-blocking", move |_, res| {
      let (gate, late) = (Arc::clone(&gh), Arc::clone(&lh));
      async move {
        let meta = ResponseMeta::new();
        let (bm, lm) = (meta.clone(), meta.clone());
        let page = document(
          "en",
          h("head").child(h("title").text("Prepared")).child(h("link").attr("rel", "stylesheet").attr("href", "/static/base.css")),
          h("body")
            .child(blocking(async move {
              assert!(bm.set_status(201) && bm.insert_header("x-critical", "resolved") && bm.append_header("set-cookie", "a=1; Path=/") && bm.append_header("set-cookie", "b=2; HttpOnly"));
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
              timed(gate.notified(), "SSR suspense").await;
              late.store(lm.set_status(418) || lm.insert_header("x-late", "bad"), Ordering::SeqCst);
              h("section").text("streamed-reviews")
            })),
        );
        res.set_html_stream_prepared(page, RenderOptions::new().with_response_meta(meta.clone())).await?;
        assert!(meta.is_sealed());
        Ok(())
      }
    })
    .unwrap();
  server
    .get_async(&ctx, "/prepared-no-links", |_, res| async move {
      res
        .set_html_stream_prepared(
          document(
            "en",
            h("head").child(h("title").text("NoLinks")).child(h("link").attr("rel", "stylesheet").attr("href", "/static/only.css")),
            h("body").child(suspense(h("p").text("loading"), async { h("p").text("done") })),
          ),
          RenderOptions::new().with_emit_link_headers(false),
        )
        .await?;
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/prepared-redirect", |_, res| async move {
      let meta = ResponseMeta::new();
      let bm = meta.clone();
      res
        .set_html_stream_prepared(
          document(
            "en",
            h("head").child(h("title").text("Auth")),
            h("body").child(blocking(async move {
              assert!(bm.redirect(302, "/login"));
              h("p").text("Redirecting")
            })),
          ),
          RenderOptions::new().with_response_meta(meta),
        )
        .await?;
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/prepared-strict-err", |_, res| async move {
      res
        .set_html_stream_prepared(
          document("en", h("head").child(h("title").text("Strict")), h("body").child(try_blocking(async { Err::<Html, SsrError>(SsrError::Deferred("critical-loader-failed".into())) }))),
          RenderOptions::new().with_error_mode(ErrorMode::Strict),
        )
        .await?;
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/set-prepared", |_, res| async move {
      let meta = ResponseMeta::new();
      let bm = meta.clone();
      let page = document(
        "en",
        h("head").child(h("title").text("Direct")).child(h("link").attr("rel", "stylesheet").attr("href", "/static/direct.css")),
        h("body").child(blocking(async move {
          assert!(bm.set_status(202) && bm.insert_header("x-direct", "ok"));
          h("p").text("direct-prepared-body")
        })),
      );
      res.set_prepared_stream(prep_ssr(page, RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled).with_response_meta(meta)).await?);
      Ok(())
    })
    .unwrap();
  typed_get(&server, &ctx, "/into-response-prepared", |_| async {
    let meta = ResponseMeta::new();
    let bm = meta.clone();
    let page = document(
      "en",
      h("head").child(h("title").text("Typed")).child(h("link").attr("rel", "modulepreload").attr("href", "/static/app.js")),
      h("body")
        .child(blocking(async move {
          assert!(bm.set_status(201) && bm.insert_header("x-typed-ssr", "yes"));
          h("main").text("typed-blocking-ok")
        }))
        .child(suspense(h("p").text("wait"), async { h("span").text("typed-suspense-ok") })),
    );
    prep_ssr(page, RenderOptions::new().with_nonce("typed-prepared-nonce").with_response_meta(meta)).await
  });

  let mut released = false;
  let raw = read_stream_until_eof_paced(&server, "/prepared-blocking", |s| {
    if !released && s.contains("critical-product-data") && s.contains("loading-reviews") {
      assert!(!s.contains("streamed-reviews"));
      released = true;
      gate.notify_one();
    }
  })
  .await;
  assert!(released);
  let (head, body) = raw.split_once("\r\n\r\n").unwrap();
  let hl = head.to_ascii_lowercase();
  assert!(
    head.starts_with("HTTP/1.1 201 ")
      && hl.contains("x-critical: resolved")
      && hl.contains("content-type: text/html; charset=utf-8")
      && hl.contains("x-content-type-options: nosniff")
      && hl.contains("cache-control: no-store")
      && head.contains("a=1; Path=/")
      && head.contains("b=2; HttpOnly")
  );
  for link in [
    "</static/base.css>; rel=preload; as=style", "</static/product.css>; rel=preload; as=style", "</static/product.js>; rel=modulepreload",
    "</static/font.woff2>; rel=preload; as=font; crossorigin=anonymous",
  ] {
    assert!(head.contains(link));
  }
  let csp_line = head.lines().find(|l| l.to_ascii_lowercase().starts_with("content-security-policy:")).unwrap().split_once(':').unwrap().1.trim();
  let nonce = extract_default_csp_nonce(csp_line).unwrap();
  assert!(nonce.len() == 22 && body.contains(&format!("<script nonce=\"{nonce}\">")) && body.contains("critical-product-data") && body.contains("streamed-reviews") && !late_ok.load(Ordering::SeqCst));

  let (nl1, nl2) = (send_get(&server, "/prepared-no-links").await, send_get(&server, "/prepared-no-links").await);
  assert!(nl1.header("link").is_none() && nl2.header("link").is_none() && assert_csp_nonce(&nl1) != assert_csp_nonce(&nl2));
  let redir = send_get(&server, "/prepared-redirect").await;
  assert!(redir.status() == 302 && redir.header("location").as_deref() == Some("/login") && redir.text().contains("Redirecting"));
  let se = send_get(&server, "/prepared-strict-err").await;
  assert!(se.status() == 500 && !se.text().contains("<!doctype html>"));
  let dir = send_get(&server, "/set-prepared").await;
  assert_eq!(
    (dir.status(), dir.header("x-direct").as_deref(), dir.header("link").as_deref(), dir.header("content-security-policy")),
    (202, Some("ok"), Some("</static/direct.css>; rel=preload; as=style"), None)
  );
  assert!(dir.text().contains("direct-prepared-body"));
  let typed = send_get(&server, "/into-response-prepared").await;
  assert_eq!(
    (typed.status(), typed.header("x-typed-ssr").as_deref(), typed.header("link").as_deref(), typed.header("content-security-policy").as_deref()),
    (
      201,
      Some("yes"),
      Some("</static/app.js>; rel=modulepreload"),
      Some("script-src 'nonce-typed-prepared-nonce' 'strict-dynamic'; style-src 'nonce-typed-prepared-nonce' 'self'; object-src 'none'; base-uri 'none'")
    )
  );
  assert!(typed.text().contains("typed-blocking-ok") && typed.text().contains("typed-suspense-ok") && typed.text().contains("<script nonce=\"typed-prepared-nonce\">"));
  dispose(&ctx).await;
}

#[cfg(feature = "ssr")]
#[tokio::test]
async fn nonce_policy_disabled_boundary_behavior() {
  let (ctx, server) = start_no_comp().await;
  let dis = || RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled);
  get_sync(&server, &ctx, "/disabled-none-buf", move |_, res| {
    res.set_html_with_options("<p>buf-none</p>", &dis());
    Ok(())
  });
  get_sync(&server, &ctx, "/disabled-none-stream", move |_, res| {
    res.set_html_stream_with_options(ssr_suspense_doc("NB", "stream-none"), dis());
    Ok(())
  });
  server
    .get_async(&ctx, "/disabled-none-prepared", move |_, res| async move {
      res.set_html_stream_prepared(ssr_suspense_doc("NB", "prepared-none"), dis()).await?;
      Ok(())
    })
    .unwrap();
  get_sync(&server, &ctx, "/disabled-valid-buf", move |_, res| {
    res.set_html_with_options("<p>buf-valid</p>", &dis().with_nonce("disabled-explicit-nonce_1"));
    Ok(())
  });
  get_sync(&server, &ctx, "/disabled-valid-stream", move |_, res| {
    res.set_html_stream_with_options(ssr_suspense_doc("NB", "stream-valid"), dis().with_nonce("disabled-explicit-nonce_2"));
    Ok(())
  });
  server
    .get_async(&ctx, "/disabled-valid-prepared", move |_, res| async move {
      res.set_html_stream_prepared(ssr_suspense_doc("NB", "prepared-valid"), dis().with_nonce("disabled-explicit-nonce_3")).await?;
      Ok(())
    })
    .unwrap();
  let tmpl = dis().with_nonce("cleared-by-for-request");
  get_sync(&server, &ctx, "/disabled-for-request", move |_, res| {
    let o = tmpl.for_request();
    assert!(o.nonce.is_none());
    res.set_html_stream_with_options(ssr_suspense_doc("NB", "for-request-cleared"), o);
    Ok(())
  });
  get_sync(&server, &ctx, "/disabled-invalid-buf", move |_, res| {
    res.set_html_with_options("<p>invalid-buf</p>", &dis().with_nonce("bad;nonce"));
    Ok(())
  });
  server
    .get_async(&ctx, "/disabled-invalid-prepared", move |_, res| async move {
      res.set_html_stream_prepared(ssr_suspense_doc("NB", "invalid-prepared"), dis().with_nonce("bad;nonce")).await?;
      Ok(())
    })
    .unwrap();

  for (path, needle, has_script) in [("/disabled-none-buf", "buf-none", false), ("/disabled-none-stream", "stream-none", true), ("/disabled-none-prepared", "prepared-none", true)] {
    let r = send_get(&server, path).await;
    assert_eq!(r.status(), 200);
    r.assert_headers(&[("content-security-policy", None), ("content-type", Some("text/html; charset=utf-8")), ("x-content-type-options", Some("nosniff")), ("cache-control", Some("no-store"))]);
    let h = r.text();
    assert!(h.contains(needle) && !h.contains("nonce=") && (!has_script || h.contains("<script>")));
  }
  for (path, needle, nonce, has_script) in [
    ("/disabled-valid-buf", "buf-valid", "disabled-explicit-nonce_1", false),
    ("/disabled-valid-stream", "stream-valid", "disabled-explicit-nonce_2", true),
    ("/disabled-valid-prepared", "prepared-valid", "disabled-explicit-nonce_3", true),
  ] {
    let r = send_get(&server, path).await;
    assert_eq!(
      (r.status(), r.header("content-security-policy").as_deref()),
      (200, Some(format!("script-src 'nonce-{nonce}' 'strict-dynamic'; style-src 'nonce-{nonce}' 'self'; object-src 'none'; base-uri 'none'").as_str()))
    );
    let h = r.text();
    assert!(
      h.contains(needle)
        && (!has_script || {
          let t = format!("<script nonce=\"{nonce}\">");
          let c = h.matches("<script").count();
          c >= 2 && h.matches(&t).count() == c
        })
    );
  }
  let fr = send_get(&server, "/disabled-for-request").await;
  assert!(fr.status() == 200 && fr.header("content-security-policy").is_none() && fr.text().contains("for-request-cleared") && fr.text().contains("<script>") && !fr.text().contains("nonce="));
  let ib = send_get(&server, "/disabled-invalid-buf").await;
  assert_eq!((ib.status(), ib.header("content-security-policy"), ib.text().as_str()), (200, None, "<p>invalid-buf</p>"));
  assert_eq!(send_get(&server, "/disabled-invalid-prepared").await.status(), 500);
  dispose(&ctx).await;
}

#[cfg(feature = "ssr")]
#[tokio::test]
async fn set_html_stream_with_options_rejects_invalid_explicit_csp_nonce_fail_closed() {
  let (ctx, server) = start_no_comp().await;
  let bad_nonce = "bad; default-src *\r\nX-Injected: yes";
  for (path, policy) in [("/invalid-nonce-disabled", NoncePolicy::Disabled), ("/invalid-nonce-per-request", NoncePolicy::PerRequest)] {
    get_sync(&server, &ctx, path, move |_, res| {
      let meta = ResponseMeta::new();
      let mut opts = RenderOptions::new().with_nonce_policy(policy).with_response_meta(meta.clone());
      opts.nonce = Some(bad_nonce.into());
      res.set_html_stream_with_options(ssr_suspense_doc("FailClosed", "should-not-stream"), opts);
      assert!(meta.is_sealed(), "ResponseMeta must be sealed on invalid explicit nonce ({path})");
      Ok(())
    });
  }
  for path in ["/invalid-nonce-disabled", "/invalid-nonce-per-request"] {
    let r = send_get(&server, path).await;
    assert_eq!(r.status(), 500, "expected 500 fail-closed for {path}");
    r.assert_headers(&[("content-type", Some("text/plain; charset=utf-8")), ("x-content-type-options", Some("nosniff")), ("content-security-policy", None), ("x-injected", None)]);
    let body = r.text();
    assert_eq!(body, "Internal Server Error", "body mismatch for {path}");
    assert!(!body.contains("should-not-stream") && !body.contains("default-src"));
  }
  dispose(&ctx).await;
}

#[cfg(feature = "ssr")]
#[tokio::test]
async fn set_prepared_stream_boundary_behavior() {
  let (ctx, server) = start_no_comp().await;
  let dis = || RenderOptions::new().with_nonce_policy(NoncePolicy::Disabled);
  server
    .get_async(&ctx, "/ps-empty", move |_, res| async move {
      res.set_prepared_stream(prep_ssr(fragment(Vec::<Html>::new()), dis()).await?);
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/ps-multi", |_, res| async move {
      let meta = ResponseMeta::new();
      let bm = meta.clone();
      let page = document(
        "en",
        h("head").child(h("title").text("Multi")),
        h("body")
          .child(blocking(async move {
            assert!(bm.set_status(201) && bm.insert_header("x-ps-multi", "yes"));
            h("h1").text("shell-ready")
          }))
          .child(suspense(h("p").text("wait-1"), async { h("p").text("chunk-one") }))
          .child(suspense(h("p").text("wait-2"), async { h("p").text("chunk-two") })),
      );
      res.set_prepared_stream(prep_ssr(page, RenderOptions::new().with_nonce("multi-nonce").with_response_meta(meta)).await?);
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/ps-preserve", |_, res| async move {
      res.status(201).set_header("cache-control", "public, max-age=60").set_header("content-security-policy", "default-src 'self'").set_header("x-pre-existing", "keep");
      res.set_prepared_stream(prep_ssr(h("p").text("preserved"), RenderOptions::new().with_nonce("ignored-because-csp-exists")).await?);
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/ps-meta-override", move |_, res| async move {
      res.status(201).set_header("x-override", "before").set_header("x-kept", "still-here");
      let meta = ResponseMeta::new();
      let bm = meta.clone();
      res.set_prepared_stream(
        prep_ssr(
          blocking(async move {
            assert!(bm.set_status(202) && bm.insert_header("x-override", "from-meta"));
            h("p").text("overridden")
          }),
          dis().with_response_meta(meta),
        )
        .await?,
      );
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/ps-replace-buffered", move |_, res| async move {
      res.text("stale-buffered-body");
      res.set_prepared_stream(prep_ssr(h("p").text("fresh-prepared"), dis()).await?);
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/ps-replace-stream", move |_, res| async move {
      res.set_prepared_stream(prep_ssr(h("p").text("first-stream"), dis()).await?);
      res.set_prepared_stream(prep_ssr(h("p").text("second-stream"), dis()).await?);
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/ps-suspense-fallback", move |_, res| async move {
      let page =
        document("en", h("head").child(h("title").text("Fallback")), h("body").child(try_suspense(h("p").text("loading"), async { Err::<Html, SsrError>(SsrError::Deferred("boom".into())) })));
      res.set_prepared_stream(prep_ssr(page, dis().with_error_mode(ErrorMode::Fallback).with_error_fallback(|e| format!("<div class=\"err\">handled:{e}</div>"))).await?);
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/ps-limit-exceeded", move |_, res| async move {
      res.set_prepared_stream(prep_ssr(h("p").text("x".repeat(256)), dis().with_max_output_bytes(Some(32))).await?);
      Ok(())
    })
    .unwrap();

  let e = send_get(&server, "/ps-empty").await;
  assert_eq!((e.status(), e.body()), (200, b"".as_slice()));
  e.assert_headers(&[("content-type", Some("text/html; charset=utf-8")), ("x-content-type-options", Some("nosniff")), ("cache-control", Some("no-store"))]);
  let m = send_get(&server, "/ps-multi").await;
  assert_eq!(
    (m.status(), m.header("x-ps-multi").as_deref(), m.header("content-security-policy").as_deref()),
    (201, Some("yes"), Some("script-src 'nonce-multi-nonce' 'strict-dynamic'; style-src 'nonce-multi-nonce' 'self'; object-src 'none'; base-uri 'none'"))
  );
  assert!(m.text().contains("shell-ready") && m.text().contains("chunk-one") && m.text().contains("chunk-two") && m.text().contains("<script nonce=\"multi-nonce\">"));
  let p = send_get(&server, "/ps-preserve").await;
  assert_eq!((p.status(), p.text().as_str()), (201, "<p>preserved</p>"));
  p.assert_headers(&[("cache-control", Some("public, max-age=60")), ("content-security-policy", Some("default-src 'self'")), ("x-pre-existing", Some("keep"))]);
  let ov = send_get(&server, "/ps-meta-override").await;
  assert_eq!((ov.status(), ov.header("x-override").as_deref(), ov.header("x-kept").as_deref(), ov.text().as_str()), (202, Some("from-meta"), Some("still-here"), "<p>overridden</p>"));
  assert_eq!(send_get(&server, "/ps-replace-buffered").await.text(), "<p>fresh-prepared</p>");
  assert_eq!(send_get(&server, "/ps-replace-stream").await.text(), "<p>second-stream</p>");
  let fb = send_get(&server, "/ps-suspense-fallback").await;
  assert!(fb.status() == 200 && fb.text().contains("handled:") && fb.text().contains("boom"));
  assert_eq!(send_get(&server, "/ps-limit-exceeded").await.status(), 500);
  dispose(&ctx).await;
}

#[cfg(feature = "ssr")]
#[tokio::test]
async fn ssr_nonce_links_and_prepared_stream_with_sanitized_headers() {
  use cordis_server::NativeBytes;
  use cordis_ssr::{NoncePolicy, RenderOptions, ResponseMeta, h};
  use futures_util::StreamExt;

  let (ctx, server) = start_no_comp().await;
  server
    .get_async(&ctx, "/html-nonce-links", |_, res| async move {
      let links = vec!["</app.js>; rel=preload; as=script".to_owned(), "</evil.js>; rel=preload\r\nX-Injected: pwned".to_owned()];
      res.set_html_with_nonce_and_links("<p>ok</p>", Some("valid-nonce_123"), NoncePolicy::PerRequest, &links);
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/html-invalid-nonce", |_, res| async move {
      res.set_html_with_nonce_and_links("<p>fallback</p>", Some("bad;nonce\r\nX-Bad: 1"), NoncePolicy::PerRequest, &[]);
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/html-disabled-preserve", |_, res| async move {
      res.set_header("cache-control", "public, max-age=30").set_header("content-security-policy", "default-src 'self'");
      res.set_html_with_nonce_and_links("<p>keep</p>", None, NoncePolicy::Disabled, &[]);
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/ps-with-bytes", |_, res| async move {
      let meta = ResponseMeta::new();
      assert!(meta.set_status(202));
      assert!(meta.insert_header("x-custom", "wrapped-bytes"));
      let prepared = prep_ssr(h("p").text("stream-bytes"), RenderOptions::new().with_nonce("nonce-bytes-1").with_response_meta(meta)).await?;
      res.set_prepared_stream_with(prepared, |s| Box::pin(s.map(|r| r.map(Bytes::from).map_err(|e| ServerError::internal(e.to_string())))));
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/ps-with-native", |_, res| async move {
      let meta = ResponseMeta::new();
      assert!(meta.set_status(201));
      assert!(meta.insert_header("x-custom", "wrapped-native"));
      let prepared = prep_ssr(h("p").text("stream-native"), RenderOptions::new().with_nonce("nonce-native-1").with_response_meta(meta)).await?;
      res.set_prepared_native_stream_with(prepared, |s| Box::pin(s.map(|r| r.map(|c| NativeBytes::from(c.into_bytes())).map_err(|e| ServerError::internal(e.to_string())))));
      Ok(())
    })
    .unwrap();

  let r1 = send_get(&server, "/html-nonce-links").await;
  assert_eq!((r1.status(), r1.text().as_str()), (200, "<p>ok</p>"));
  r1.assert_headers(&[
    ("content-type", Some("text/html; charset=utf-8")),
    ("x-content-type-options", Some("nosniff")),
    ("cache-control", Some("no-store")),
    ("content-security-policy", Some("script-src 'nonce-valid-nonce_123' 'strict-dynamic'; style-src 'nonce-valid-nonce_123' 'self'; object-src 'none'; base-uri 'none'")),
    ("x-injected", None),
  ]);
  let link = r1.header("link").expect("link header");
  assert!(link.contains("</app.js>; rel=preload; as=script") && !link.contains('\r') && !link.contains('\n'), "link must be sanitized: {link:?}");

  let r2 = send_get(&server, "/html-invalid-nonce").await;
  r2.assert_headers(&[("content-security-policy", Some("script-src 'none'; style-src 'none'; object-src 'none'; base-uri 'none'")), ("x-bad", None)]);

  let r3 = send_get(&server, "/html-disabled-preserve").await;
  r3.assert_headers(&[("cache-control", Some("public, max-age=30")), ("content-security-policy", Some("default-src 'self'")), ("x-content-type-options", Some("nosniff"))]);

  let r4 = send_get(&server, "/ps-with-bytes").await;
  assert_eq!((r4.status(), r4.text().as_str()), (202, "<p>stream-bytes</p>"));
  r4.assert_headers(&[
    ("x-custom", Some("wrapped-bytes")),
    ("content-type", Some("text/html; charset=utf-8")),
    ("x-content-type-options", Some("nosniff")),
    ("cache-control", Some("no-store")),
    ("content-security-policy", Some("script-src 'nonce-nonce-bytes-1' 'strict-dynamic'; style-src 'nonce-nonce-bytes-1' 'self'; object-src 'none'; base-uri 'none'")),
  ]);

  let r5 = send_get(&server, "/ps-with-native").await;
  assert_eq!((r5.status(), r5.text().as_str()), (201, "<p>stream-native</p>"));
  r5.assert_headers(&[
    ("x-custom", Some("wrapped-native")),
    ("content-type", Some("text/html; charset=utf-8")),
    ("x-content-type-options", Some("nosniff")),
    ("cache-control", Some("no-store")),
    ("content-security-policy", Some("script-src 'nonce-nonce-native-1' 'strict-dynamic'; style-src 'nonce-nonce-native-1' 'self'; object-src 'none'; base-uri 'none'")),
  ]);
  dispose(&ctx).await;
}

#[cfg(feature = "static-files")]
async fn mount_confined(root: &Path) -> (Context, Server, cordis_fs::MountGuard) {
  let (ctx, fs) = (Context::new(), Fs::new());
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
    assert_eq!((resp.status, resp.header("content-encoding").as_deref(), resp.body()), (200, enc, body));
    assert!(resp.header("vary").unwrap_or_default().to_ascii_lowercase().contains("accept-encoding"));
  }
  assert_eq!(
    (send_get(&app.server, "/app/route").await.body.as_slice(), send_get(&app.server, "/.env").await.status, send_get(&app.server, "/../etc/passwd").await.status),
    (&b"<h1>home</h1>"[..], 403, 400)
  );
  app.dispose().await;

  let no_lm = StaticApp::no_comp("cordis-static-no-lm", &[("hello.txt", b"hello-static")], |c| {
    c.etag = false;
    c.last_modified = false;
  })
  .await;
  let first = send_get(&no_lm.server, "/hello.txt").await;
  assert_eq!((first.status, first.body.as_slice(), first.header("last-modified")), (200, &b"hello-static"[..], None));
  assert_eq!(send_get_hdr(&no_lm.server, "/hello.txt", "if-modified-since", "Fri, 31 Dec 2099 23:59:59 GMT").await.status, 200);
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
  assert_eq!(send_get(&server, "/100%2525.txt").await.text(), "LITERAL_PERCENT");
  #[cfg(unix)]
  {
    let esc = send_get(&server, "/escape.txt").await;
    assert!(esc.status == 403 && !esc.text().contains("OUTSIDE_SECRET"));
    for enc in ["gzip", "br"] {
      assert_eq!(send_ae(&server, "/index.html", enc).await.text(), "<h1>root</h1>");
    }
  }
  let r_docs = send_get(&server, "/docs?page=2").await;
  assert_eq!((r_docs.status, r_docs.header("location").as_deref()), (301, Some("/docs/?page=2")));
  // Protocol-relative leading `//` targets are rejected at the live request target boundary.
  assert_eq!(send_get(&server, "//docs").await.status, 400);
  assert_eq!(send_get(&server, "/docs/").await.text(), "<h1>docs</h1>");

  let (ctx2, fs2) = (Context::new(), Fs::new());
  let _m2 = fs2.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  ctx2.provide(Arc::new(fs2)).unwrap();
  let srv2 = start_server(&ctx2, ServerConfig::default()).await;
  let scoped = ctx2.intercept::<Server>(ServerIntercept { path: Some("/assets".into()), ..Default::default() });
  static_files::register(&scoped, StaticConfig { root: root.to_string_lossy().into_owned(), redirect: false, fallthrough: false, ..StaticConfig::default() }).unwrap();
  assert_eq!(send_get(&srv2, "/assets/docs").await.text(), "<h1>docs</h1>");
  dispose(&ctx2).await;

  let (ctx_fc, srv_fc, _m_fc) = mount_static(&root, Arc::new(HookedLocalFs::new().with_root_dir(&root).fail_non_root_realpath()), ServerConfig::default(), |c| c.fallthrough = false).await;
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
  let etag = h200.header("etag").unwrap();
  assert!(h200.header("content-type").is_some_and(|ct| ct.starts_with("text/plain")));
  for (req, status, exp_hdrs) in [
    (TestRequest::head("/hello.txt").header("range", "bytes=2-5"), 200, &[("content-range", None), ("content-length", Some("10")), ("accept-ranges", Some("bytes"))][..]),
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
  assert_eq!(send_get(&app.server, "/hello.txt").await.body.as_slice(), b"0123456789");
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
  for (t, l) in [(".env", "leak-env.txt"), (".secret/token", "leak-token.txt"), (".secret", "public-secret"), (".env", "sub/index.html"), (".hidden.gz", "hello.txt.gz")] {
    std::os::unix::fs::symlink(root.join(t), root.join(l)).unwrap();
  }
  let run_policy = |policy: DotfilesPolicy, fallthrough: bool| {
    let root = root.clone();
    async move {
      let (ctx, server, m) = mount_static_no_comp(&root, Arc::new(LocalFs::new()), |c| {
        c.dotfiles = policy;
        c.precompressed = true;
        c.redirect = true;
        c.fallthrough = fallthrough;
      })
      .await;
      if fallthrough {
        text_route(&server, &ctx, "ALL", "/*path", "fell-through");
      }
      (ctx, server, m)
    }
  };
  for (policy, status) in [(DotfilesPolicy::Deny, 403), (DotfilesPolicy::Ignore, 404)] {
    let (ctx, srv, _m) = run_policy(policy, false).await;
    for path in ["/leak-env.txt", "/leak-token.txt", "/public-secret", "/public-secret/", "/public-secret/token", "/sub/"] {
      let r = send_get(&srv, path).await;
      assert!(r.status == status && !r.text().contains("SECRET"));
    }
    let pre = send_ae(&srv, "/hello.txt", "gzip").await;
    if matches!(policy, DotfilesPolicy::Deny) {
      assert!(pre.status == 403 && !pre.text().contains("SECRET"));
    } else {
      assert_eq!((pre.status, pre.header("content-encoding"), pre.body.as_slice()), (200, None, &b"PLAIN_HELLO"[..]));
    }
    dispose(&ctx).await;
  }
  let (ctx, srv, _m) = run_policy(DotfilesPolicy::Ignore, true).await;
  for path in ["/leak-env.txt", "/leak-token.txt", "/public-secret/token", "/sub/"] {
    assert_eq!(send_get(&srv, path).await.text(), "fell-through");
  }
  dispose(&ctx).await;
  let (ctx, srv, _m) = run_policy(DotfilesPolicy::Allow, false).await;
  for (path, exp) in [("/leak-env.txt", &b"ENV_SECRET"[..]), ("/leak-token.txt", b"TOKEN_SECRET"), ("/public-secret/", b"SECRET_INDEX"), ("/sub/", b"ENV_SECRET")] {
    assert_eq!(send_get(&srv, path).await.body.as_slice(), exp);
  }
  let pre = send_ae(&srv, "/hello.txt", "gzip").await;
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
  for (t, l) in [(root.join("hello.txt"), "in_root_link.txt"), (base.join("outside.txt"), "escape_file.txt"), (base.join("outside-dir"), "escape_dir")] {
    std::os::unix::fs::symlink(t, root.join(l)).unwrap();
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
  assert_eq!(send_get(&server, "/docs?tab=api").await.header("location").as_deref(), Some("/docs/?tab=api"));
  for (path, body) in [("/docs/", &b"BR_DOCS_INDEX"[..]), ("/dashboard/settings", b"BR_INDEX")] {
    let r = send_ae(&server, path, "br").await;
    assert!(r.status == 200 && r.body() == body && r.header("content-encoding").as_deref() == Some("br") && r.header("content-type").is_some_and(|ct| ct.contains("text/html")));
  }
  #[cfg(unix)]
  {
    assert_eq!(send_get(&server, "/in_root_link.txt").await.body(), b"HELLO_IN_ROOT");
    let esc = send_get(&server, "/escape_file.txt").await;
    assert!(esc.status == 403 && !esc.text().contains("OUTSIDE_SECRET"));
    let ed = send_get(&server, "/escape_dir").await;
    assert_eq!((ed.status, ed.header("location")), (403, None));
  }
  assert_eq!(hooked.root_realpath_calls(), if cfg!(unix) { 2 } else { 7 });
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
  assert!(hooked.resolve_batches().len() == 1 && hooked.resolve_and_stat_calls() == 0 && hooked.resolve_batches().iter().flatten().all(|u| !u.contains("index.html") && !u.contains(".html")));
  for (path, ae, body) in [("/docs/", "br", &b"BR_DOCS"[..]), ("/about", "identity", b"<h1>about</h1>")] {
    hooked.clear_batches();
    let r = send_ae(&server, path, ae).await;
    assert_eq!((r.status, r.body(), hooked.resolve_and_stat_calls()), (200, body, 0));
  }
  hooked.clear_batches();
  let r = send_ae(&server, "/dashboard/deep/route", "br").await;
  assert_eq!((r.status, r.body(), hooked.resolve_and_stat_calls()), (200, &b"BR_SPA"[..], 0));
  let all: Vec<String> = hooked.resolve_batches().into_iter().flatten().collect();
  assert!(all.iter().any(|u| u.ends_with("/index.html.br") || u.ends_with("/index.html")) && all.iter().all(|u| !u.contains("/index.html/index.html") && !u.contains("/index.html.html")));
  #[cfg(unix)]
  {
    hooked.clear_batches();
    assert_eq!(send_ae(&server, "/escape.txt", "br").await.status, 403);
    assert!(hooked.resolve_batches().len() == 1 && hooked.resolve_and_stat_calls() == 0 && hooked.resolve_batches().iter().flatten().all(|u| !u.contains("index.html") && !u.contains(".html")));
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
  assert_eq!(send_get(&server, "/hello.txt").await.text(), "HELLO_INSIDE");
  for p in [
    "/hello.txt%00.html", "/%00", "/sub/%00/index.html", "/..%00/outside.txt", "/hello.txt%00", "/..\\outside.txt", "/sub\\..\\..\\outside.txt", "/..%5coutside.txt", "/..%5Coutside.txt",
    "/%2e%2e%5coutside.txt", "/sub/%2e%2e%5C%2e%2e%5Coutside.txt",
  ] {
    let r = send_get(&server, p).await;
    assert!(r.status == 400 && !r.text().contains("OUTSIDE_SECRET") && !r.text().contains("HELLO_INSIDE"));
  }
  for p in ["/%252e%252e/outside.txt", "/%252e%252e%252foutside.txt", "/sub/%252e%252e/%252e%252e/outside.txt", "/%252e%252e%255coutside.txt"] {
    let r = send_get(&server, p).await;
    assert!(matches!(r.status, 400 | 403 | 404) && !r.text().contains("OUTSIDE_SECRET"));
  }
  dispose(&ctx).await;
}

#[cfg(all(unix, feature = "static-files"))]
#[tokio::test]
async fn static_files_localfs_toctou_symlink_swap_never_leaks_outside_file() {
  let tmp = TempDir::new("static-toctou");
  let (root, outside) = (tmp.path().join("root"), tmp.path().join("outside.txt"));
  write_files(tmp.path(), &[("outside.txt", b"OUTSIDE_SECRET_TOCTOU"), ("root/swap.txt", b"INSIDE_SAFE_PAYLOAD"), ("root/.safe-src", b"INSIDE_SAFE_PAYLOAD")]);
  let (ctx, server, _m) = mount_confined(&root).await;
  let stop = Arc::new(AtomicBool::new(false));
  let (stop_s, root_swap, safe_src) = (Arc::clone(&stop), root.clone(), root.join(".safe-src"));
  let swapper = std::thread::spawn(move || {
    let (tmp_l, tmp_f, dst, mut iter, mut swaps) = (root_swap.join(".tmp-link"), root_swap.join(".tmp-file"), root_swap.join("swap.txt"), 0u64, 0u64);
    while !stop_s.load(Ordering::Acquire) {
      let ok = if iter.is_multiple_of(2) {
        let _ = std::fs::remove_file(&tmp_l);
        std::os::unix::fs::symlink(&outside, &tmp_l).is_ok() && std::fs::rename(&tmp_l, &dst).is_ok()
      } else {
        let _ = std::fs::remove_file(&tmp_f);
        std::fs::hard_link(&safe_src, &tmp_f).is_ok() && std::fs::rename(&tmp_f, &dst).is_ok()
      };
      swaps += u64::from(ok);
      iter = iter.wrapping_add(1);
    }
    swaps
  });
  let (mut saw_safe, mut saw_rej) = (0usize, 0usize);
  for _ in 0..8 {
    for resp in join_all((0..120).map(|_| {
      let srv = server.clone();
      async move { send_get(&srv, "/swap.txt").await }
    }))
    .await
    {
      let body = resp.text();
      assert!(!body.contains("OUTSIDE_SECRET_TOCTOU"));
      match resp.status {
        200 => {
          assert_eq!(body, "INSIDE_SAFE_PAYLOAD");
          saw_safe += 1;
        }
        403 | 404 => saw_rej += 1,
        s => panic!("status {s}"),
      }
    }
    if saw_safe > 0 && saw_rej > 0 {
      break;
    }
  }
  stop.store(true, Ordering::Release);
  assert!(swapper.join().unwrap() > 0 && saw_safe > 0 && saw_rej > 0);
  dispose(&ctx).await;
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
  for (t, l) in [("secret.txt", "alias.txt"), ("secret_dir", "public_dir_link")] {
    std::os::unix::fs::symlink(root.join(t), root.join(l)).unwrap();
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
  assert_eq!(send_get(&server, "/public.txt").await.text(), "PUBLIC_PLAIN");
  for p in ["/secret.txt", "/./secret.txt", "/././secret.txt", "/secret.txt/", "/nested//hidden.txt", "/nested/./hidden.txt"] {
    let r = send_get(&server, p).await;
    assert!(r.status == 404 && !r.text().contains("SECRET"));
  }
  for p in ["//secret.txt", "//nested//./hidden.txt"] {
    let r = send_get(&server, p).await;
    assert!(r.status == 400 && !r.text().contains("SECRET"));
  }
  for enc in ["gzip", "br", "br, gzip"] {
    for p in ["/secret.txt", "/./secret.txt"] {
      let r = send_ae(&server, p, enc).await;
      assert!(r.status == 404 && !r.text().contains("SECRET"));
    }
    let r_proto = send_ae(&server, "//secret.txt", enc).await;
    assert!(r_proto.status == 400 && !r_proto.text().contains("SECRET"));
    let pub_r = send_ae(&server, "/public.txt", enc).await;
    assert_eq!((pub_r.status, pub_r.header("content-encoding"), pub_r.text().as_str()), (200, None, "PUBLIC_PLAIN"));
    let only = send_ae(&server, "/onlycomp.txt", enc).await;
    assert!(only.status == 404 && !only.text().contains("ONLYCOMP"));
  }
  for p in ["/docs", "/docs/", "/./docs/", "/private", "/./private"] {
    let r = send_ae(&server, p, "gzip, br").await;
    assert!(r.status == 404 && !r.text().contains("EXCLUDED_"));
  }
  for p in ["//docs/", "//private"] {
    let r = send_ae(&server, p, "gzip, br").await;
    assert!(r.status == 400 && !r.text().contains("EXCLUDED_"));
  }
  #[cfg(unix)]
  for p in ["/alias.txt", "/public_dir_link/"] {
    let r = send_get(&server, p).await;
    assert!(r.status == 404 && !r.text().contains("SECRET"));
  }
  dispose(&ctx).await;
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_rejects_malformed_percent_encoding_and_lenient_decoder_preserves_literals() {
  for lit in ["plain-ascii", "bad%", "bad%2", "bad%ZZ"] {
    assert!(matches!(decode_percent_lenient(lit), std::borrow::Cow::Borrowed(s) if s == lit));
  }
  for (i, e) in [("hello%20world", "hello world"), ("a+b%20c&d=e", "a+b c&d=e"), ("caf%C3%A9%20%f0%9f%9a%80", "café 🚀"), ("bad%2gok%21", "bad%2gok!"), ("raw%FFend", "raw\u{FFFD}end")] {
    assert_eq!(decode_percent_lenient(i), e);
  }
  let tmp = TempDir::new("percent-test");
  write_files(tmp.path(), &[("hello world.txt", b"valid-percent")]);
  let (ctx, srv, _m) = mount_static(tmp.path(), Arc::new(LocalFs::new()), ServerConfig::default(), |c| c.fallthrough = false).await;
  assert_eq!(send_get(&srv, "/hello%20world.txt").await.body(), b"valid-percent");
  for bad in ["/%2", "/%ZZ", "/hello%2gworld.txt", "/%FF"] {
    assert_eq!(send_get(&srv, bad).await.status(), 400);
  }
  dispose(&ctx).await;
  let (ctx2, srv2, _m2) = mount_static(tmp.path(), Arc::new(LocalFs::new()), ServerConfig::default(), |c| c.fallthrough = true).await;
  text_route(&srv2, &ctx2, "GET", "/*rest", "fell-through");
  assert_eq!((send_get(&srv2, "/missing.txt").await.text().as_str(), send_get(&srv2, "/%FF").await.status(), send_get(&srv2, "/%ZZ").await.status()), ("fell-through", 400, 400));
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
    let (ctx, srv, _m) = mount_static_no_comp(tmp.path(), Arc::new(LocalFs::new()), |c| {
      c.index = vec!["index.html".into()];
      c.spa_fallback = Some(spa.into());
      c.fallthrough = false;
    })
    .await;
    for &p in paths {
      let r = send_get(&srv, p).await;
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
  let mtime = std::time::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
  for n in ["app.js", "app.js.br", "app.js.gz"] {
    std::fs::File::options().write(true).open(dir.join(n)).unwrap().set_modified(mtime).unwrap();
  }
  let (ctx, srv, _m) = mount_static_no_comp(dir, Arc::new(LocalFs::new()), |c| {
    c.precompressed = true;
    c.fallthrough = false;
  })
  .await;

  let br200 = send_ae(&srv, "/app.js", "br").await;
  let br_etag = br200.header("etag").unwrap();
  assert!(
    br200.status == 200
      && br200.body() == b"br--bytes!"
      && br200.header("content-encoding").as_deref() == Some("br")
      && br200.header("vary").as_deref() == Some("Accept-Encoding")
      && br_etag.ends_with("-br\"")
  );
  let br304 = send(&srv, TestRequest::get("/app.js").header("accept-encoding", "br").header("if-none-match", &br_etag)).await;
  assert_eq!(
    (br304.status, br304.body().is_empty(), br304.header("content-encoding").as_deref(), br304.header("vary").as_deref(), br304.header("etag").as_deref()),
    (304, true, Some("br"), Some("Accept-Encoding"), Some(br_etag.as_str()))
  );
  let br206 = send(&srv, TestRequest::get("/app.js").header("accept-encoding", "br").header("range", "bytes=0-3")).await;
  assert_eq!((br206.status, br206.body(), br206.header("content-encoding").as_deref(), br206.header("vary").as_deref()), (206, &b"br--"[..], Some("br"), Some("Accept-Encoding")));
  let raw200 = send_get(&srv, "/app.js").await;
  let raw_etag = raw200.header("etag").unwrap();
  assert!(raw200.status == 200 && raw200.body() == b"raw-bytes!" && raw200.header("content-encoding").is_none() && raw200.header("vary").as_deref() == Some("Accept-Encoding") && raw_etag != br_etag);
  let raw304 = send_get_hdr(&srv, "/app.js", "if-none-match", &raw_etag).await;
  assert_eq!((raw304.status, raw304.header("content-encoding"), raw304.header("vary").as_deref()), (304, None, Some("Accept-Encoding")));
  let cross = send(&srv, TestRequest::get("/app.js").header("accept-encoding", "br").header("if-none-match", &raw_etag)).await;
  assert_eq!((cross.status, cross.header("content-encoding").as_deref(), cross.body()), (200, Some("br"), &b"br--bytes!"[..]));
  let gz_etag = send_ae(&srv, "/app.js", "gzip").await.header("etag").unwrap();
  assert!(gz_etag.ends_with("-gzip\"") && gz_etag != br_etag && gz_etag != raw_etag);
  let p200 = send_get(&srv, "/plain.txt").await;
  assert_eq!((p200.status, p200.header("vary").as_deref(), send_get_hdr(&srv, "/plain.txt", "if-none-match", &p200.header("etag").unwrap()).await.status), (200, Some("Accept-Encoding"), 304));
  dispose(&ctx).await;

  for cv in ["Accept-Encoding", "*"] {
    let (ctx, srv, _m) = mount_static_no_comp(dir, Arc::new(LocalFs::new()), |c| {
      c.precompressed = true;
      c.fallthrough = false;
      c.headers.insert("vary".into(), cv.into());
    })
    .await;
    let r200 = send_ae(&srv, "/app.js", "br").await;
    let r304 = send(&srv, TestRequest::get("/app.js").header("accept-encoding", "br").header("if-none-match", r200.header("etag").unwrap())).await;
    assert_eq!((r200.status, r200.header("vary").as_deref(), r304.status, r304.header("vary").as_deref()), (200, Some(cv), 304, Some(cv)));
    dispose(&ctx).await;
  }
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_inlines_small_bodies_streams_large_bodies_and_handles_head_range_exclude() {
  let (small, large) = (b"small-static-payload".to_vec(), vec![b'L'; 300 * 1024]);
  let app = StaticApp::no_comp("cordis-static-inline-vs-stream", &[("small.txt", &small), ("large.bin", &large), ("private/secret.txt", b"excluded-secret")], |c| {
    c.exclude = vec!["private/**".into()];
    c.fallthrough = false;
  })
  .await;
  let sr = inject_raw(&app.server, "GET", "/small.txt", &[]).await;
  assert!(sr.status == 200 && matches!(sr.body, FinalizedBody::Bytes(ref b) if b.as_ref() == small.as_slice()));
  let FinalizedBody::NativeStream { stream, content_length } = inject_raw(&app.server, "GET", "/large.bin", &[]).await.body else { panic!("expected native stream") };
  assert_eq!((content_length, collect_stream(stream).await), (Some(large.len() as u64), large.clone()));
  let rr = inject_raw(&app.server, "GET", "/large.bin", &[("range", "bytes=0-15")]).await;
  assert!(rr.status == 206 && rr.headers.get("content-range") == Some("bytes 0-15/307200") && matches!(rr.body, FinalizedBody::Bytes(ref b) if b.as_ref() == &large[..16]));
  let hr = inject_raw(&app.server, "HEAD", "/large.bin", &[]).await;
  assert!(hr.status == 200 && matches!(hr.body, FinalizedBody::Head { content_length: Some(307_200) }));
  assert_eq!(inject_raw(&app.server, "GET", "/private/secret.txt", &[]).await.status, 404);
  app.dispose().await;
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_multi_range_fallback_and_if_range_validation() {
  assert_eq!((parse_single_byte_range("bytes=0-1, 4-5", 10), parse_single_byte_range("bytes=0-1, 4-5", 0), parse_single_byte_range("bytes=2-5", 10)), (Ok(None), Ok(None), Ok(Some((2, 5)))));
  for (r, l) in [("bytes=0-0", 0), ("bytes=99-100", 10), ("bytes=abc", 10)] {
    assert_eq!(parse_single_byte_range(r, l), Err("range"));
  }
  let ts = 1_700_000_000_u64;
  let ts_date = format_http_date(ts).unwrap();
  for (ir, etag, mtime, exp) in [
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
    assert_eq!(if_range_matches(&ir.map_or_else(Headers::new, |v| hdrs(&[("if-range", v)])), etag, mtime), exp);
  }
  let app = StaticApp::no_comp("cordis-static-range-if-range", &[("hello.txt", b"0123456789"), ("empty.txt", b"")], |c| c.fallthrough = false).await;
  let full = send_get(&app.server, "/hello.txt").await;
  let (lm, weak_etag) = (full.header("last-modified").unwrap(), full.header("etag").unwrap());
  assert!(full.status == 200 && full.body == b"0123456789" && weak_etag.starts_with("W/\""));
  // RFC 9110 §14.2 permits ignoring multi-range requests and returning 200 OK with the full
  // representation instead of multipart/byteranges framing (parse_single_byte_range returns Ok(None)).
  let multi = send_get_hdr(&app.server, "/hello.txt", "range", "bytes=0-1, 4-5").await;
  assert_eq!((multi.status, multi.header("content-range"), multi.header("content-length").as_deref(), multi.body.as_slice()), (200, None, Some("10"), &b"0123456789"[..]));
  // Multi-range fallback still returns 200 full body regardless of matching or mismatching If-Range.
  for ir in [lm.as_str(), "Wed, 21 Oct 2015 07:28:00 GMT", weak_etag.as_str()] {
    let r = send(&app.server, TestRequest::get("/hello.txt").header("range", "bytes=0-1, 4-5").header("if-range", ir)).await;
    assert_eq!((r.status, r.header("content-range"), r.header("content-length").as_deref(), r.body.as_slice()), (200, None, Some("10"), &b"0123456789"[..]));
  }
  let e416 = send_get_hdr(&app.server, "/empty.txt", "range", "bytes=0-0").await;
  assert_eq!((e416.status, e416.header("content-range").as_deref()), (416, Some("bytes */0")));
  let md = send(&app.server, TestRequest::get("/hello.txt").header("range", "bytes=2-5").header("if-range", &lm)).await;
  assert_eq!((md.status, md.header("content-range").as_deref(), md.body.as_slice()), (206, Some("bytes 2-5/10"), &b"2345"[..]));
  for ir in ["Wed, 21 Oct 2015 07:28:00 GMT", "not-a-date", weak_etag.as_str(), weak_etag.strip_prefix("W/").unwrap()] {
    let r = send(&app.server, TestRequest::get("/hello.txt").header("range", "bytes=2-5").header("if-range", ir)).await;
    assert_eq!((r.status, r.header("content-range"), r.body.as_slice()), (200, None, &b"0123456789"[..]));
  }
  app.dispose().await;
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_range_unit_is_case_insensitive() {
  for h in ["BYTES=0-10", "Bytes=0-10", " \tByTeS=0-10\t "] {
    assert_eq!(parse_single_byte_range(h, 16), Ok(Some((0, 10))));
  }
  assert_eq!((parse_single_byte_range("BYTES=99-100", 16), parse_single_byte_range("items=0-10", 16), parse_single_byte_range("\u{00a0}BYTES=0-10", 16)), (Err("range"), Ok(None), Ok(None)));
  let app = StaticApp::no_comp("cordis-static-range-case", &[("sample.txt", b"0123456789abcdef")], |c| c.fallthrough = false).await;
  for range in ["BYTES=0-10", "Bytes=0-10"] {
    let r = send_get_hdr(&app.server, "/sample.txt", "range", range).await;
    assert_eq!((r.status, r.header("content-range").as_deref(), r.header("content-length").as_deref(), r.body.as_slice()), (206, Some("bytes 0-10/16"), Some("11"), &b"0123456789a"[..]));
  }
  app.dispose().await;
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn head_and_non_get_file_requests_ignore_range_per_rfc9110() {
  let app = StaticApp::no_comp("cordis-head-range-rfc9110", &[("sample.txt", b"0123456789")], |c| c.fallthrough = false).await;
  let etag = send(&app.server, TestRequest::head("/sample.txt")).await.header("etag").unwrap();

  // Valid and unsatisfiable Range headers on HEAD must be ignored (200 OK, empty body, full Content-Length, no Content-Range).
  for range in ["bytes=2-5", "bytes=99-100"] {
    let r = send(&app.server, TestRequest::head("/sample.txt").header("range", range)).await;
    assert_eq!((r.status, r.body.is_empty(), r.header("content-length").as_deref(), r.header("accept-ranges").as_deref(), r.header("content-range")), (200, true, Some("10"), Some("bytes"), None));
  }

  // HEAD with both If-None-Match and Range still evaluates preconditions and returns 304 Not Modified.
  let r304 = send(&app.server, TestRequest::head("/sample.txt").header("if-none-match", &etag).header("range", "bytes=2-5")).await;
  assert_eq!((r304.status, r304.body.is_empty(), r304.header("content-range")), (304, true, None));

  // GET range negotiation stays unchanged (206 for valid, 416 for unsatisfiable).
  let g206 = send_get_hdr(&app.server, "/sample.txt", "range", "bytes=2-5").await;
  assert_eq!((g206.status, g206.header("content-range").as_deref(), g206.header("content-length").as_deref(), g206.body.as_slice()), (206, Some("bytes 2-5/10"), Some("4"), &b"2345"[..]));
  let g416 = send_get_hdr(&app.server, "/sample.txt", "range", "bytes=99-100").await;
  assert_eq!((g416.status, g416.header("content-range").as_deref()), (416, Some("bytes */10")));

  // Single-file serving via Response::send_file also ignores Range on HEAD and non-GET (POST) methods.
  let tmp = TempDir::new("cordis-head-range-single");
  write_files(tmp.path(), &[("sample.txt", b"0123456789")]);
  let single_ctx = Context::new();
  let single_srv = Server::new_in_memory(&single_ctx, no_comp_cfg()).unwrap();
  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let root_url = Url::from_directory_path(tmp.path()).unwrap().to_string();
  let opts = cordis_server::SendFileOptions::new().with_root(root_url);
  let (fs_h, opts_h) = (fs.clone(), opts.clone());
  single_srv
    .head_async(&single_ctx, "/single", move |req, res| {
      let (fs, opts) = (fs_h.clone(), opts_h.clone());
      async move {
        res.send_file(&req, &fs, "sample.txt", &opts).await?;
        Ok(())
      }
    })
    .unwrap();
  single_srv
    .post_async(&single_ctx, "/single", move |req, res| {
      let (fs, opts) = (fs.clone(), opts.clone());
      async move {
        res.send_file(&req, &fs, "sample.txt", &opts).await?;
        Ok(())
      }
    })
    .unwrap();
  let head_single = inject_raw(&single_srv, "HEAD", "/single", &[("range", "bytes=0-3")]).await;
  assert_eq!(
    (head_single.status, head_single.headers.get("content-length"), head_single.headers.get("accept-ranges"), head_single.headers.get("content-range")),
    (200, Some("10"), Some("bytes"), None)
  );
  let post_single = inject_raw(&single_srv, "POST", "/single", &[("range", "bytes=99-100")]).await;
  assert_eq!((post_single.status, post_single.headers.get("content-length"), post_single.headers.get("content-range"), post_single.body_bytes()), (200, Some("10"), None, Some(&b"0123456789"[..])));

  dispose(&single_ctx).await;
  app.dispose().await;
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_concurrent_mutations_framing_and_version_reconciliation() {
  let dir = TempDir::new("static-mutations");
  let target = dir.path().join("data.txt");
  write_files(dir.path(), &[("data.txt", b"hello"), ("stable.txt", b"keep-alive-ok")]);
  let provider = Arc::new(HookedLocalFs::new().with_target(target.clone()));
  let (ctx, server, _m) = mount_static_no_comp(dir.path(), provider.clone(), |c| c.fallthrough = false).await;
  let port = server.port();

  for (init, mutated) in [(&b"01234567890123456789"[..], &b"short"[..]), (b"small", b"grown-content-much-longer-1234")] {
    std::fs::write(&target, init).unwrap();
    provider.set_script(false, vec![ReadAction::Overwrite(mutated.to_vec())]);
    let mut tcp = connect_loopback(port).await;
    tcp.write_all(format!("GET /data.txt HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: keep-alive\r\n\r\n").as_bytes()).await.unwrap();
    assert_eq!(read_keep_alive_response(&mut tcp).await, (200, mutated.to_vec()));
    tcp.write_all(format!("GET /stable.txt HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
    assert_eq!(read_keep_alive_response(&mut tcp).await, (200, b"keep-alive-ok".to_vec()));
  }
  for second_len in [50 * 1024usize, 250 * 1024usize] {
    let (initial, chunks) = (vec![b'S'; 300 * 1024], vec![vec![b'S'; 100 * 1024], vec![b'M'; second_len]]);
    std::fs::write(&target, &initial).unwrap();
    provider.set_script(false, vec![ReadAction::StreamChunks(chunks.clone()), ReadAction::StreamChunks(chunks)]);
    let FinalizedBody::NativeStream { mut stream, content_length } = inject_raw(&server, "GET", "/data.txt", &[]).await.body else { panic!("expected native stream") };
    assert_eq!(content_length, Some(initial.len() as u64));
    let (mut total, mut saw_err) = (0usize, false);
    while let Some(item) = stream.next().await {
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
    match timed(tcp.read_to_end(&mut raw), "abort").await {
      Ok(_) => {}
      Err(e) if matches!(e.kind(), std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::ConnectionAborted | std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::BrokenPipe) => {}
      Err(e) => panic!("unexpected io error while reading aborted stream: {e}"),
    }
    assert!(raw[raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4..].len() < initial.len());
  }
  for (init, strip, actions, cl, body, min_r) in [
    (&b"hello"[..], true, vec![ReadAction::Overwrite(b"hello-grown-world".to_vec())], "17", &b"hello-grown-world"[..], 2usize),
    (b"short", false, vec![ReadAction::Overwrite(b"much-longer-content".to_vec())], "19", b"much-longer-content", 2),
    (b"0123456789", true, vec![ReadAction::Overwrite(b"0123".to_vec())], "4", b"0123", 2),
    (b"nonempty", true, vec![ReadAction::Overwrite(Vec::new())], "0", b"", 1),
    (b"stable-body", false, vec![ReadAction::VersionMismatch, ReadAction::VersionMismatch], "11", b"stable-body", 3),
  ] {
    std::fs::write(&target, init).unwrap();
    provider.set_script(strip, actions);
    let r = send_get(&server, "/data.txt").await;
    assert!(r.status == 200 && r.header("content-length").as_deref() == Some(cl) && r.body.as_slice() == body && provider.read_calls() >= min_r);
  }
  provider.set_script(false, vec![ReadAction::VersionMismatch; 6]);
  assert_eq!((send_get(&server, "/data.txt").await.status, provider.read_calls()), (500, 5));
  std::fs::write(&target, b"a").unwrap();
  provider.set_script(true, (2..=6).map(|n| ReadAction::Overwrite(vec![b'a'; n])).collect());
  assert_eq!(send_get(&server, "/data.txt").await.status, 500);
  std::fs::write(&target, b"head-payload-123").unwrap();
  provider.set_script(false, vec![]);
  let rh = send(&server, TestRequest::head("/data.txt")).await;
  assert_eq!((rh.status, rh.header("content-length").as_deref(), rh.body.is_empty(), provider.read_calls()), (200, Some("16"), true, 0));
  std::fs::write(&target, b"0123456789").unwrap();
  provider.set_script(false, vec![ReadAction::Overwrite(b"ABCDEFGHIJKLMNOP".to_vec())]);
  let rr = send_get_hdr(&server, "/data.txt", "range", "bytes=2-5").await;
  assert_eq!((rr.status, rr.header("content-range").as_deref(), rr.header("content-length").as_deref(), rr.body.as_slice()), (206, Some("bytes 2-5/16"), Some("4"), &b"CDEF"[..]));
  std::fs::write(&target, b"0123456789").unwrap();
  provider.set_script(true, vec![ReadAction::Overwrite(b"ABCD".to_vec())]);
  let r416 = send_get_hdr(&server, "/data.txt", "range", "bytes=6-9").await;
  assert_eq!((r416.status, r416.header("content-range").as_deref()), (416, Some("bytes */4")));
  dispose(&ctx).await;
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_slice_shared_bytes_sse_native_body_and_single_chunk_inline_static_files() {
  let (small, medium, large) = (b"single-chunk-inline-payload-0123456789".to_vec(), vec![b'm'; 16 * 1024], vec![b'L'; 96 * 1024]);
  let app = StaticApp::no_comp("inline-single-chunk", &[("small.txt", &small), ("medium.bin", &medium), ("empty.txt", b""), ("large.bin", &large)], |_| {}).await;
  let shared = Bytes::from_static(b"shared-bytes-refcount-gt-1");
  let sc = shared.clone();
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
      let b = sc.clone();
      async move { b }
    })
    .unwrap();
  get_sync(&app.server, &app.ctx, "/native-sse", |_, res| {
    res.sse(stream::iter([Ok::<_, ServerError>(SseEvent::new().event("msg")?.id("1")?.data("hello")), Ok(SseEvent::new().data("world"))]));
    Ok(())
  });

  for (path, ct, cl, body) in [
    ("/static-bytes", None, None, b"static-slice-payload".as_slice()),
    ("/static-bytes-empty", None, None, b""),
    ("/static-str", Some("text/plain; charset=utf-8"), None, b"static-str-payload"),
    ("/static-str-empty", Some("text/plain; charset=utf-8"), None, b""),
    ("/static-str-custom-ct", Some("text/csv; charset=utf-8"), None, b"a,b\n1,2\n"),
    ("/vec-bytes", None, None, b"vec-owned-payload"),
    ("/vec-empty", None, None, b""),
    ("/shared-bytes", None, None, shared.as_ref()),
    ("/small.txt", None, Some("38"), small.as_slice()),
    ("/medium.bin", None, Some("16384"), medium.as_slice()),
    ("/empty.txt", None, Some("0"), b""),
    ("/large.bin", None, Some("98304"), large.as_slice()),
  ] {
    let r = send_get(&app.server, path).await;
    assert_eq!((r.status, r.body.as_slice()), (200, body));
    if let Some(ct) = ct {
      assert_eq!(r.header("content-type").as_deref(), Some(ct));
    }
    if let Some(cl) = cl {
      assert_eq!(r.header("content-length").as_deref(), Some(cl));
    }
  }
  let rh = send(&app.server, TestRequest::head("/static-bytes")).await;
  assert_eq!((rh.status, rh.header("content-length").as_deref(), rh.body.is_empty()), (200, Some("20"), true));
  let rs = send_get(&app.server, "/native-sse").await;
  assert_eq!((rs.status, rs.text().as_str()), (200, "event: msg\nid: 1\ndata: hello\n\ndata: world\n\n"));
  rs.assert_headers(&[("content-type", Some("text/event-stream")), ("cache-control", Some("no-cache"))]);
  assert_eq!(inject_raw(&app.server, "GET", "/native-sse", &[]).await.into_text().await.unwrap(), "event: msg\nid: 1\ndata: hello\n\ndata: world\n\n");
  assert!(matches!(inject_raw(&app.server, "GET", "/small.txt", &[]).await.body, FinalizedBody::Bytes(ref b) if b.as_ref() == small.as_slice()));
  app.dispose().await;
}

#[tokio::test]
async fn native_bytes_into_response_and_native_compression_paths() {
  let (ctx, server) = start_with(|c| c.compression = CompressionConfig { enabled: true, threshold: 32, ..CompressionConfig::default() }).await;
  let text = "native-bytes-compression-payload-0123456789abcdef\n".repeat(400);
  let (pn, pb) = (NativeBytes::from(text.clone()), Bytes::from(text.clone()));
  let (pn1, pn2, pb1, pb2) = (pn.clone(), pn, pb.clone(), pb);
  server
    .handle(&ctx, "GET", "/into-native", move |_: cordis_server::Request| {
      let b = pn1.clone();
      async move { (hdrs(&[("content-type", "text/plain; charset=utf-8")]), b) }
    })
    .unwrap();
  server.handle(&ctx, "GET", "/into-native-empty", |_: cordis_server::Request| async { NativeBytes::new() }).unwrap();
  server.handle(&ctx, "GET", "/into-native-204", |_: cordis_server::Request| async { (204u16, NativeBytes::new()) }).unwrap();
  server.handle(&ctx, "GET", "/into-native-304", |_: cordis_server::Request| async { (304u16, NativeBytes::new()) }).unwrap();
  get_sync(&server, &ctx, "/finalized-bytes", move |_, res| {
    res.set_header("content-type", "text/plain; charset=utf-8").bytes(pb1.clone());
    Ok(())
  });
  get_sync(&server, &ctx, "/native-stream", move |_, res| {
    let h = pn2.len() / 2;
    let s: BoxNativeByteStream = Box::pin(stream::iter([Ok(pn2.slice(..h)), Ok(pn2.slice(h..))]));
    res.set_header("content-type", "text/plain; charset=utf-8").native_stream(s);
    Ok(())
  });
  get_sync(&server, &ctx, "/finalized-stream", move |_, res| {
    let h = pb2.len() / 2;
    res.set_header("content-type", "text/plain; charset=utf-8").stream(Box::pin(stream::iter([Ok(pb2.slice(..h)), Ok(pb2.slice(h..))])));
    Ok(())
  });

  assert_eq!(send_get(&server, "/into-native").await.body.as_slice(), text.as_bytes());
  let rh = send(&server, TestRequest::head("/into-native")).await;
  assert_eq!((rh.status, rh.header("content-length").as_deref(), rh.body.is_empty()), (200, Some(text.len().to_string().as_str()), true));
  for (p, st) in [("/into-native-empty", 200), ("/into-native-204", 204), ("/into-native-304", 304)] {
    let r = send_get(&server, p).await;
    assert_eq!((r.status, r.body.is_empty()), (st, true));
  }
  #[cfg(feature = "compression")]
  for enc in ALL_ENCS {
    for p in ["/into-native", "/finalized-bytes", "/native-stream", "/finalized-stream"] {
      let _ = assert_compressed_get(&server, p, enc, text.as_bytes()).await;
    }
  }
  dispose(&ctx).await;
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_files_single_hop_resolve_and_open_batch_semantics() {
  let (s1k, s32k, l300k): (Vec<u8>, Vec<u8>, Vec<u8>) = (vec![b'a'; 1024], vec![b'b'; 32 * 1024], (0..(300 * 1024)).map(|i| b'A' + (i % 26) as u8).collect());
  let provider = Arc::new(HookedLocalFs::new().native_open_batch());
  let tmp = TempDir::new("static-single-hop");
  let (base, root) = (tmp.path(), tmp.path().join("root"));
  write_files(
    base,
    &[
      ("outside.txt", b"OUTSIDE_SECRET"),
      ("root/empty.txt", b""),
      ("root/1k.txt", &s1k),
      ("root/32k.bin", &s32k),
      ("root/large.bin", &l300k),
      ("root/app.js", b"console.log('raw');"),
      ("root/app.js.gz", b"gz-app-bytes"),
      ("root/app.js.br", b"br-app-bytes"),
      ("root/.env", b"DOTFILE_SECRET"),
      ("root/private/secret.txt", b"EXCLUDED_SECRET"),
    ],
  );
  #[cfg(unix)]
  for (t, l) in [(base.join("outside.txt"), "escape.txt"), (root.join(".env"), "leak-dot.txt")] {
    std::os::unix::fs::symlink(t, root.join(l)).unwrap();
  }
  let (ctx, server, _m) = mount_static_no_comp(&root, Arc::clone(&provider) as Arc<dyn FsProvider>, |c| {
    c.precompressed = true;
    c.exclude = vec!["private/**".into()];
    c.dotfiles = DotfilesPolicy::Deny;
    c.fallthrough = false;
  })
  .await;

  for (path, exp) in [("/empty.txt", &b""[..]), ("/1k.txt", s1k.as_slice()), ("/32k.bin", s32k.as_slice())] {
    provider.reset_open_counts();
    let r = inject_raw(&server, "GET", path, &[]).await;
    assert_eq!((r.status, provider.open_counts()), (200, (1, 0, 0)));
    assert!(if exp.is_empty() { matches!(r.body, FinalizedBody::Empty) } else { matches!(r.body, FinalizedBody::Bytes(ref b) if b.as_ref() == exp) });
  }
  provider.reset_open_counts();
  let lr = inject_raw(&server, "GET", "/large.bin", &[]).await;
  let FinalizedBody::NativeStream { stream, content_length } = lr.body else { panic!("expected native stream") };
  assert_eq!((lr.status, content_length, collect_stream(stream).await, provider.open_counts()), (200, Some(l300k.len() as u64), l300k.clone(), (1, 0, 0)));

  provider.reset_open_counts();
  let h = send(&server, TestRequest::head("/large.bin")).await;
  assert_eq!((h.status, h.header("content-length").as_deref(), h.body.is_empty(), provider.open_counts(), provider.last_inline_limit()), (200, Some("307200"), true, (1, 0, 0), 0));
  let (etag, lm) = (h.header("etag").unwrap(), h.header("last-modified").unwrap());
  for (k, v) in [("if-none-match", etag.as_str()), ("if-modified-since", lm.as_str())] {
    provider.reset_open_counts();
    let r = send_get_hdr(&server, "/large.bin", k, v).await;
    assert_eq!((r.status, r.body.is_empty(), r.header("etag").as_deref(), provider.open_counts(), provider.last_inline_limit()), (304, true, Some(etag.as_str()), (1, 0, 0), 0));
  }
  provider.reset_open_counts();
  let stale = send_get_hdr(&server, "/1k.txt", "if-none-match", "W/\"stale\"").await;
  assert_eq!((stale.status, stale.body.as_slice(), provider.open_counts()), (200, s1k.as_slice(), (1, 0, 1)));

  provider.reset_open_counts();
  let r206 = send_get_hdr(&server, "/1k.txt", "range", "bytes=10-25").await;
  assert_eq!(
    (r206.status, r206.header("content-range").as_deref(), r206.header("content-length").as_deref(), r206.body.as_slice(), provider.open_counts()),
    (206, Some("bytes 10-25/1024"), Some("16"), &s1k[10..=25], (1, 0, 0))
  );
  let rs = inject_raw(&server, "GET", "/large.bin", &[("range", "bytes=100-115")]).await;
  assert!(rs.status == 206 && rs.headers.get("content-range") == Some("bytes 100-115/307200") && matches!(rs.body, FinalizedBody::Bytes(ref b) if b.as_ref() == &l300k[100..=115]));
  let rl = inject_raw(&server, "GET", "/large.bin", &[("range", "bytes=1000-299999")]).await;
  assert_eq!((rl.status, rl.headers.get("content-range")), (206, Some("bytes 1000-299999/307200")));
  let FinalizedBody::NativeStream { stream, content_length } = rl.body else { panic!("expected native stream") };
  assert_eq!((content_length, collect_stream(stream).await), (Some(299_000), l300k[1000..=299_999].to_vec()));
  provider.reset_open_counts();
  let r416 = send_get_hdr(&server, "/1k.txt", "range", "bytes=2000-2010").await;
  assert_eq!((r416.status, r416.header("content-range").as_deref(), provider.open_counts()), (416, Some("bytes */1024"), (1, 0, 0)));

  for (ae, enc, exp) in [("gzip, br", Some("br"), &b"br-app-bytes"[..]), ("gzip", Some("gzip"), b"gz-app-bytes"), ("identity", None, b"console.log('raw');")] {
    provider.reset_open_counts();
    let r = send_ae(&server, "/app.js", ae).await;
    assert_eq!((r.status, r.header("content-encoding").as_deref(), r.body.as_slice(), provider.open_counts()), (200, enc, exp, (1, 0, 0)));
  }
  let excl = send_get(&server, "/private/secret.txt").await;
  assert!(excl.status == 404 && !excl.text().contains("EXCLUDED_SECRET"));
  #[cfg(unix)]
  for (p, sec) in [("/escape.txt", "OUTSIDE_SECRET"), ("/leak-dot.txt", "DOTFILE_SECRET")] {
    let r = send_get(&server, p).await;
    assert!(r.status == 403 && !r.text().contains(sec));
  }

  provider.reset_open_counts();
  provider.set_next_inline_override(b"short-stale-snapshot".to_vec());
  let rec = send_get(&server, "/1k.txt").await;
  assert_eq!((rec.status, rec.body.as_slice(), provider.open_counts()), (200, s1k.as_slice(), (2, 0, 0)));
  dispose(&ctx).await;
}

#[cfg(feature = "compression")]
#[tokio::test]
async fn streaming_request_decompression_five_layers_ratio_and_verbatim_upstream_error() {
  use crate::common::{open_raw, send_raw_chunked};
  use cordis_server::RequestDecompressionConfig;

  let layers = [CompressionEncoding::Gzip, CompressionEncoding::Deflate, CompressionEncoding::Zstd, CompressionEncoding::Br, CompressionEncoding::Gzip];
  let ce_header = layers.iter().map(|e| e.as_str()).collect::<Vec<_>>().join(", ");

  // 1. 5-layer compressed stream with max_layers: 6 succeeds within ratio limit.
  let (ctx, server) = start_with(|c| {
    c.compression = CompressionConfig::disabled();
    c.body_limit = BodyLimit::Unlimited;
    c.request_decompression = RequestDecompressionConfig { enabled: true, max_layers: 6, max_decompression_ratio: 100, ..RequestDecompressionConfig::default() };
  })
  .await;
  server
    .on(&ctx, "POST", "/stream-echo", |req, res| async move {
      let mut s = req.stream().await?;
      let mut out = Vec::new();
      while let Some(chunk) = s.next().await {
        out.extend_from_slice(&chunk?);
      }
      res.bytes(out);
      Ok(())
    })
    .unwrap();

  let plain = b"five-layer-server-stream-payload-".repeat(64);
  let mut encoded = plain.clone();
  for &enc in &layers {
    encoded = cordis_http::codec::compress_bytes(enc, &encoded).unwrap();
  }
  let head = format!("POST /stream-echo HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Encoding: {ce_header}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n", server.port());
  let chunks: Vec<&[u8]> = encoded.chunks(19).collect();
  let ok_raw = send_raw_chunked(&server, head.as_bytes(), &chunks).await;
  let split = ok_raw.windows(4).position(|w| w == b"\r\n\r\n").expect("HTTP response head");
  assert!(std::str::from_utf8(&ok_raw[..split]).unwrap().starts_with("HTTP/1.1 200 "));
  assert_eq!(&ok_raw[split + 4..], plain.as_slice());
  dispose(&ctx).await;

  // 2. 5-layer zip-bomb stream exceeds wire-anchored ratio limit -> 413 Payload Too Large.
  let (ctx, server) = start_with(|c| {
    c.compression = CompressionConfig::disabled();
    c.body_limit = BodyLimit::Unlimited;
    c.request_decompression = RequestDecompressionConfig { enabled: true, max_layers: 6, max_decompression_ratio: 2, ..RequestDecompressionConfig::default() };
  })
  .await;
  server
    .on(&ctx, "POST", "/stream-bomb", |req, res| async move {
      let mut s = req.stream().await?;
      while let Some(chunk) = s.next().await {
        let _ = chunk?;
      }
      res.text("should-not-succeed");
      Ok(())
    })
    .unwrap();

  let mut bomb = vec![b'Z'; 256 * 1024];
  for &enc in &layers {
    bomb = cordis_http::codec::compress_bytes(enc, &bomb).unwrap();
  }
  let bomb_head = format!("POST /stream-bomb HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Encoding: {ce_header}\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n", server.port());
  let bomb_chunks: Vec<&[u8]> = bomb.chunks(32).collect();
  let bomb_raw = send_raw_chunked(&server, bomb_head.as_bytes(), &bomb_chunks).await;
  assert!(String::from_utf8_lossy(&bomb_raw).starts_with("HTTP/1.1 413 "), "expected 413, got: {}", String::from_utf8_lossy(&bomb_raw));
  dispose(&ctx).await;

  // 3. Upstream transport ServerError on a compressed stream surfaces verbatim (not mapped to 400 INVALID_CONTENT_ENCODING).
  let (ctx, server) = start_with(|c| {
    c.compression = CompressionConfig::disabled();
    c.request_decompression = RequestDecompressionConfig { enabled: true, max_layers: 6, ..RequestDecompressionConfig::default() };
  })
  .await;
  let seen_err: Arc<std::sync::Mutex<Option<String>>> = Arc::new(std::sync::Mutex::new(None));
  let seen_s = Arc::clone(&seen_err);
  let entered = Arc::new(Notify::new());
  let entered_s = Arc::clone(&entered);
  let err_ready = Arc::new(Notify::new());
  let err_ready_s = Arc::clone(&err_ready);
  server
    .on(&ctx, "POST", "/stream-upstream-err", move |req, res| {
      let (seen, ent, ready) = (Arc::clone(&seen_s), Arc::clone(&entered_s), Arc::clone(&err_ready_s));
      async move {
        let mut s = req.stream().await?;
        ent.notify_one();
        while let Some(item) = s.next().await {
          if let Err(e) = item {
            let tag = match &e {
              ServerError::Internal(m) => format!("internal:{m}"),
              ServerError::Http(h) => format!("http:{}:{}", h.status, h.message),
              ServerError::Core(c) => format!("core:{c}"),
            };
            *seen.lock().unwrap() = Some(tag);
            ready.notify_one();
            return Err(e);
          }
        }
        res.text("unexpected-ok");
        Ok(())
      }
    })
    .unwrap();

  let gz_prefix = cordis_http::codec::compress_bytes(CompressionEncoding::Gzip, b"hello-upstream-error").unwrap();
  let head = format!("POST /stream-upstream-err HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n", server.port());
  let mut sock = open_raw(&server, head.as_bytes()).await;
  timed(entered.notified(), "handler entered").await;
  let mut body = Vec::new();
  body.extend_from_slice(format!("{:x}\r\n", 6).as_bytes());
  body.extend_from_slice(&gz_prefix[..6]);
  body.extend_from_slice(b"\r\n10\r\nabc");
  AsyncWriteExt::write_all(&mut sock, &body).await.unwrap();
  AsyncWriteExt::flush(&mut sock).await.unwrap();
  drop(sock);
  timed(err_ready.notified(), "upstream stream error observed").await;
  let captured = seen_err.lock().unwrap().take().expect("expected upstream ServerError");
  assert!(captured.starts_with("internal:payload read:"), "expected verbatim internal payload read error, got: {captured:?}");
  dispose(&ctx).await;
}

#[tokio::test]
async fn response_stream_with_trailers_populates_finalized_trailers() {
  let ctx = Context::new();
  let server = Server::new_in_memory(&ctx, ServerConfig::default()).unwrap();
  get_sync(&server, &ctx, "/trailers", |_, res| {
    let slot = cordis_server::ResponseTrailers::new();
    let slot_s = slot.clone();
    let body = Box::pin(stream::unfold((Some(Bytes::from_static(b"streamed")), Some(slot_s)), |(mut chunk, mut slot)| async move {
      if let Some(c) = chunk.take() {
        return Some((Ok::<_, ServerError>(c), (None, slot)));
      }
      if let Some(s) = slot.take() {
        let mut h = Headers::new();
        h.append("x-checksum", "sha256=abc123");
        s.set(h);
      }
      None
    }));
    res.status(200).stream_with_trailers(body, slot);
    Ok(())
  });

  let resp = inject_raw(&server, "GET", "/trailers", &[]).await;
  assert_eq!(resp.status, 200);
  let trailers_slot = resp.trailers.clone();
  assert!(resp.trailers().is_none(), "trailers should not be populated before stream EOF");
  let bytes = resp.body.into_bytes().await.unwrap();
  assert_eq!(bytes.as_ref(), b"streamed");
  let trailers = trailers_slot.expect("trailers slot").get().expect("trailers populated after EOF");
  assert_eq!(trailers.get("x-checksum"), Some("sha256=abc123"));
  dispose(&ctx).await;
}

async fn read_raw_response_eof(server: &Server, wire_req: &[u8]) -> (String, Vec<u8>) {
  let mut sock = crate::common::open_raw(server, wire_req).await;
  let mut raw = Vec::new();
  tokio::time::timeout(Duration::from_secs(5), AsyncReadExt::read_to_end(&mut sock, &mut raw)).await.expect("live TCP response timed out").expect("read live TCP response");
  let sep = raw.windows(4).position(|w| w == b"\r\n\r\n").expect("HTTP header separator");
  let head = String::from_utf8(raw[..sep].to_vec()).expect("UTF-8 HTTP response head");
  let body = raw[sep + 4..].to_vec();
  (head, body)
}

#[tokio::test]
async fn live_http11_stream_with_trailers_encodes_chunked_body_and_trailers() {
  let (ctx, server) = start_no_comp().await;
  let large = vec![b'x'; 5000];
  let large_expected = large.clone();
  get_sync(&server, &ctx, "/live-trailers", move |_, res| {
    let slot = cordis_server::ResponseTrailers::new();
    let slot_s = slot.clone();
    let chunks = vec![Bytes::new(), Bytes::from_static(b"hello "), Bytes::from(large.clone())];
    let body = Box::pin(stream::unfold((chunks.into_iter(), Some(slot_s)), |(mut it, mut slot)| async move {
      if let Some(c) = it.next() {
        return Some((Ok::<_, ServerError>(c), (it, slot)));
      }
      if let Some(s) = slot.take() {
        let mut h = Headers::new();
        h.append("x-checksum", "sha256=deadbeef");
        h.append("server-timing", "app;dur=12");
        s.set(h);
      }
      None
    }));
    res.status(200).set_header("content-length", "999").set_header("trailer", "x-checksum, server-timing").stream_with_trailers(body, slot);
    Ok(())
  });

  // Deliberately omit `Connection: close` to verify clean EOF termination under HTTP/1.1 default keep-alive.
  let req = format!("GET /live-trailers HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n", server.port());
  let (head, body) = read_raw_response_eof(&server, req.as_bytes()).await;
  let head_lower = head.to_ascii_lowercase();
  assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "unexpected status line: {head:?}");
  assert_eq!(head_lower.matches("transfer-encoding: chunked").count(), 1, "expected single Transfer-Encoding: chunked header, got: {head:?}");
  assert!(!head_lower.contains("content-length:"), "Content-Length must be stripped on chunked trailer responses: {head:?}");

  let mut expected_prefix = Vec::new();
  expected_prefix.extend_from_slice(b"6\r\nhello \r\n1388\r\n");
  expected_prefix.extend_from_slice(&large_expected);
  expected_prefix.extend_from_slice(b"\r\n0\r\n");
  assert!(body.starts_with(&expected_prefix), "chunked wire framing mismatch: {:?}", String::from_utf8_lossy(&body[..body.len().min(64)]));
  let trailer_wire = std::str::from_utf8(&body[expected_prefix.len()..]).expect("UTF-8 trailers");
  assert!(trailer_wire.ends_with("\r\n\r\n"), "trailer block must end with CRLF CRLF: {trailer_wire:?}");
  let trailer_lines: Vec<&str> = trailer_wire.trim_end_matches("\r\n\r\n").split("\r\n").collect();
  assert_eq!(trailer_lines.len(), 2, "expected 2 trailer lines, got: {trailer_lines:?}");
  assert!(trailer_lines.contains(&"x-checksum: sha256=deadbeef"), "missing x-checksum trailer: {trailer_lines:?}");
  assert!(trailer_lines.contains(&"server-timing: app;dur=12"), "missing server-timing trailer: {trailer_lines:?}");
  dispose(&ctx).await;
}

#[tokio::test]
async fn live_http11_stream_with_empty_trailers_terminates_cleanly() {
  let (ctx, server) = start_no_comp().await;
  get_sync(&server, &ctx, "/empty-never-set", |_, res| {
    let slot = cordis_server::ResponseTrailers::new();
    let body = Box::pin(stream::iter([Ok::<_, ServerError>(Bytes::from_static(b"abc"))]));
    res.status(200).stream_with_trailers(body, slot);
    Ok(())
  });
  get_sync(&server, &ctx, "/empty-explicit", |_, res| {
    let slot = cordis_server::ResponseTrailers::new();
    let slot_s = slot.clone();
    let body = Box::pin(stream::unfold((Some(Bytes::from_static(b"xyz")), Some(slot_s)), |(mut chunk, mut slot)| async move {
      if let Some(c) = chunk.take() {
        return Some((Ok::<_, ServerError>(c), (None, slot)));
      }
      if let Some(s) = slot.take() {
        s.set(Headers::new());
      }
      None
    }));
    res.status(200).stream_with_trailers(body, slot);
    Ok(())
  });

  for (path, expected_body) in [("/empty-never-set", b"3\r\nabc\r\n0\r\n\r\n".as_slice()), ("/empty-explicit", b"3\r\nxyz\r\n0\r\n\r\n".as_slice())] {
    let req = format!("GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", server.port());
    let (head, body) = read_raw_response_eof(&server, req.as_bytes()).await;
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{path}: {head:?}");
    assert!(head.to_ascii_lowercase().contains("transfer-encoding: chunked"), "{path}: {head:?}");
    assert_eq!(body.as_slice(), expected_body, "{path}: unexpected wire body");
  }
  dispose(&ctx).await;
}

#[tokio::test]
async fn stream_with_trailers_filters_forbidden_rfc9110_fields_identically_live_and_inject() {
  let (ctx, server) = start_no_comp().await;
  let forbidden = ["content-length", "transfer-encoding", "host", "authorization", "set-cookie", "cache-control", "trailer", "date", "connection", "content-type"];
  get_sync(&server, &ctx, "/mixed-trailers", move |_, res| {
    let slot = cordis_server::ResponseTrailers::new();
    let slot_s = slot.clone();
    let body = Box::pin(stream::unfold((Some(Bytes::from_static(b"ok")), Some(slot_s)), |(mut chunk, mut slot)| async move {
      if let Some(c) = chunk.take() {
        return Some((Ok::<_, ServerError>(c), (None, slot)));
      }
      if let Some(s) = slot.take() {
        let mut h = Headers::new();
        h.append("x-checksum", "sha256=ok");
        h.append("content-length", "2");
        h.append("transfer-encoding", "chunked");
        h.append("host", "evil.example");
        h.append("authorization", "Bearer secret");
        h.append("set-cookie", "sid=1");
        h.append("cache-control", "no-store");
        h.append("trailer", "x-checksum");
        h.append("date", "Sun, 06 Nov 1994 08:49:37 GMT");
        h.append("connection", "close");
        h.append("content-type", "text/plain");
        s.set(h);
      }
      None
    }));
    res.status(200).stream_with_trailers(body, slot);
    Ok(())
  });
  get_sync(&server, &ctx, "/only-forbidden-trailers", |_, res| {
    let slot = cordis_server::ResponseTrailers::new();
    let slot_s = slot.clone();
    let body = Box::pin(stream::unfold((Some(Bytes::from_static(b"ok")), Some(slot_s)), |(mut chunk, mut slot)| async move {
      if let Some(c) = chunk.take() {
        return Some((Ok::<_, ServerError>(c), (None, slot)));
      }
      if let Some(s) = slot.take() {
        let mut h = Headers::new();
        h.append("content-length", "2");
        h.append("authorization", "Bearer secret");
        s.set(h);
      }
      None
    }));
    res.status(200).stream_with_trailers(body, slot);
    Ok(())
  });

  // 1. Server::inject parity
  let resp = inject_raw(&server, "GET", "/mixed-trailers", &[]).await;
  let slot = resp.trailers.clone().expect("trailers slot");
  assert_eq!(resp.body.into_bytes().await.unwrap().as_ref(), b"ok");
  let injected_trailers = slot.get().expect("valid trailer preserved in inject");
  assert_eq!(injected_trailers.get("x-checksum"), Some("sha256=ok"));
  for name in forbidden {
    assert!(!injected_trailers.contains(name), "forbidden trailer {name} leaked in Server::inject");
  }

  let resp_only_bad = inject_raw(&server, "GET", "/only-forbidden-trailers", &[]).await;
  let slot_bad = resp_only_bad.trailers.clone().expect("trailers slot");
  assert_eq!(resp_only_bad.body.into_bytes().await.unwrap().as_ref(), b"ok");
  assert!(slot_bad.get().is_none(), "all-forbidden trailers must yield None in Server::inject");

  // 2. Live HTTP/1.1 wire parity
  let req_mixed = format!("GET /mixed-trailers HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", server.port());
  let (_, body_mixed) = read_raw_response_eof(&server, req_mixed.as_bytes()).await;
  assert_eq!(body_mixed, b"2\r\nok\r\n0\r\nx-checksum: sha256=ok\r\n\r\n");

  let req_bad = format!("GET /only-forbidden-trailers HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", server.port());
  let (_, body_bad) = read_raw_response_eof(&server, req_bad.as_bytes()).await;
  assert_eq!(body_bad, b"2\r\nok\r\n0\r\n\r\n");

  dispose(&ctx).await;
}

#[tokio::test]
async fn live_http10_stream_with_trailers_returns_501_not_implemented() {
  let (ctx, server) = start_no_comp().await;
  get_sync(&server, &ctx, "/trailers-v10", |_, res| {
    let slot = cordis_server::ResponseTrailers::new();
    let body = Box::pin(stream::iter([Ok::<_, ServerError>(Bytes::from_static(b"data"))]));
    res.status(200).stream_with_trailers(body, slot);
    Ok(())
  });

  let req = format!("GET /trailers-v10 HTTP/1.0\r\nHost: 127.0.0.1:{}\r\n\r\n", server.port());
  let (head, body) = read_raw_response_eof(&server, req.as_bytes()).await;
  assert!(head.starts_with("HTTP/1.1 501 Not Implemented\r\n") || head.starts_with("HTTP/1.0 501 Not Implemented\r\n"), "expected 501 Not Implemented for HTTP/1.0 trailers, got: {head:?}");
  assert!(!head.to_ascii_lowercase().contains("transfer-encoding: chunked"), "501 response must not be chunked: {head:?}");
  assert_eq!(body, b"streaming response trailers require HTTP/1.1");
  dispose(&ctx).await;
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn live_http2_stream_with_trailers_delivers_trailers() {
  let (ctx, server, cert_pem) = start_h2_server(|cfg| cfg.compression = CompressionConfig::disabled()).await;
  get_sync(&server, &ctx, "/trailers-h2", |_, res| {
    let slot = cordis_server::ResponseTrailers::new();
    let slot_s = slot.clone();
    let body = Box::pin(stream::unfold((vec![Bytes::from_static(b"hello-"), Bytes::from_static(b"http2")], Some(slot_s)), |(mut chunks, mut slot)| async move {
      if !chunks.is_empty() {
        let c = chunks.remove(0);
        return Some((Ok::<_, ServerError>(c), (chunks, slot)));
      }
      if let Some(s) = slot.take() {
        let mut h = Headers::new();
        h.append("x-checksum", "sha256=h2ok");
        h.append("x-trace", "t-42");
        h.append("content-length", "999"); // forbidden trailer must be filtered
        s.set(h);
      }
      None
    }));
    res.status(200).set_header("trailer", "x-checksum, x-trace").stream_with_trailers(body, slot);
    Ok(())
  });
  get_sync(&server, &ctx, "/trailers-h2-empty", |_, res| {
    let slot = cordis_server::ResponseTrailers::new();
    let body = Box::pin(stream::iter([Ok::<_, ServerError>(Bytes::from_static(b"no-trailers"))]));
    res.status(200).stream_with_trailers(body, slot);
    Ok(())
  });

  let port = server.port();
  let (s1, b1, t1, s2, b2, t2) = run_h2_client(cert_pem, move |client| async move {
    let url1 = format!("https://127.0.0.1:{port}/trailers-h2");
    let resp1 = client.get(&url1).send().await.expect("send h2 trailers request");
    let status1 = resp1.status().as_u16();
    let mut pl1 = resp1.take_payload();
    let mut body1 = Vec::new();
    while let Some(chunk) = pl1.next().await {
      body1.extend_from_slice(&chunk.expect("read h2 chunk"));
    }
    let trailers1: Vec<(String, String)> = pl1.trailers().map_or_default(|m| m.iter().map(|(k, v)| (k.as_str().to_owned(), v.to_str().unwrap_or("").to_owned())).collect());

    let url2 = format!("https://127.0.0.1:{port}/trailers-h2-empty");
    let resp2 = client.get(&url2).send().await.expect("send h2 empty-trailers request");
    let status2 = resp2.status().as_u16();
    let mut pl2 = resp2.take_payload();
    let mut body2 = Vec::new();
    while let Some(chunk) = pl2.next().await {
      body2.extend_from_slice(&chunk.expect("read h2 chunk"));
    }
    let trailers2 = pl2.trailers().is_some();

    (status1, body1, trailers1, status2, body2, trailers2)
  })
  .await;

  assert_eq!(s1, 200, "expected 200 OK for HTTP/2 trailers");
  assert_eq!(b1, b"hello-http2");
  assert!(t1.iter().any(|(k, v)| k == "x-checksum" && v == "sha256=h2ok"), "missing x-checksum trailer: {t1:?}");
  assert!(t1.iter().any(|(k, v)| k == "x-trace" && v == "t-42"), "missing x-trace trailer: {t1:?}");
  assert!(!t1.iter().any(|(k, _)| k == "content-length"), "forbidden trailer leaked over HTTP/2: {t1:?}");

  assert_eq!(s2, 200);
  assert_eq!(b2, b"no-trailers");
  assert!(!t2, "empty trailer slot should not emit HTTP/2 trailer frame");
  dispose(&ctx).await;
}

#[tokio::test]
async fn live_http11_chunked_trailers_reuses_buffer_across_small_and_large_chunks() {
  let (ctx, server) = start_no_comp().await;
  let small = Bytes::from(vec![b's'; 128]);
  let large = Bytes::from(vec![b'L'; 8192]);
  let expected: Vec<u8> = (0..120).flat_map(|i| if i % 30 == 15 { large.to_vec() } else { small.to_vec() }).collect();
  get_sync(&server, &ctx, "/mixed-chunks", move |_, res| {
    let (s, l) = (small.clone(), large.clone());
    let slot = cordis_server::ResponseTrailers::new();
    let mut h = Headers::new();
    h.append("x-digest", "ok-mixed");
    slot.set(h);
    let body = Box::pin(stream::iter((0..120).map(move |i| Ok::<_, ServerError>(if i % 30 == 15 { l.clone() } else { s.clone() }))));
    res.status(200).stream_with_trailers(body, slot);
    Ok(())
  });

  let req = format!("GET /mixed-chunks HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", server.port());
  let (head, raw_body) = read_raw_response_eof(&server, req.as_bytes()).await;
  assert!(head.starts_with("HTTP/1.1 200 OK\r\n"));
  assert!(head.to_ascii_lowercase().contains("transfer-encoding: chunked"));
  let mut decoded = Vec::new();
  let mut rest = raw_body.as_slice();
  loop {
    let crlf = rest.windows(2).position(|w| w == b"\r\n").expect("chunk size CRLF");
    let size = usize::from_str_radix(std::str::from_utf8(&rest[..crlf]).unwrap().trim(), 16).unwrap();
    rest = &rest[crlf + 2..];
    if size == 0 {
      break;
    }
    decoded.extend_from_slice(&rest[..size]);
    assert_eq!(&rest[size..size + 2], b"\r\n");
    rest = &rest[size + 2..];
  }
  assert_eq!(decoded, expected);
  assert_eq!(rest, b"x-digest: ok-mixed\r\n\r\n");
  dispose(&ctx).await;
}

#[tokio::test]
async fn live_http11_normal_stream_without_trailers_remains_unaffected() {
  let (ctx, server) = start_no_comp().await;
  get_sync(&server, &ctx, "/plain-stream", |_, res| {
    let body = Box::pin(stream::iter([Ok::<_, ServerError>(Bytes::from_static(b"part1-")), Ok::<_, ServerError>(Bytes::from_static(b"part2"))]));
    res.status(200).stream(body);
    Ok(())
  });

  let req = format!("GET /plain-stream HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: close\r\n\r\n", server.port());
  let (head, body) = read_raw_response_eof(&server, req.as_bytes()).await;
  assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "unexpected status line: {head:?}");
  assert!(head.to_ascii_lowercase().contains("transfer-encoding: chunked"), "expected chunked header: {head:?}");
  assert!(body.ends_with(b"0\r\n\r\n"), "expected standard chunked terminator: {:?}", String::from_utf8_lossy(&body));
  let wire_str = String::from_utf8_lossy(&body);
  assert!(wire_str.contains("part1-") && wire_str.contains("part2"), "missing body chunks: {wire_str:?}");
  dispose(&ctx).await;
}

fn attach_stale_trailers(res: &cordis_server::Response) {
  let slot = cordis_server::ResponseTrailers::new();
  let mut h = Headers::new();
  h.append("x-stale-trailer", "should-not-appear");
  slot.set(h);
  let body = Box::pin(stream::iter([Ok::<_, ServerError>(Bytes::from_static(b"stale-stream"))]));
  res.status(200).stream_with_trailers(body, slot);
}

fn register_trailer_edge_routes(server: &Server, ctx: &Context) {
  get_sync(server, ctx, "/trailers-head", |_, res| {
    let slot = cordis_server::ResponseTrailers::new();
    let mut h = Headers::new();
    h.append("x-checksum", "sha256=head");
    slot.set(h);
    let body = Box::pin(stream::iter([Ok::<_, ServerError>(Bytes::from_static(b"head-body"))]));
    res.status(200).set_header("x-route", "trailers-head").stream_with_trailers(body, slot);
    Ok(())
  });
  get_sync(server, ctx, "/trailers-204", |_, res| {
    attach_stale_trailers(&res);
    res.status(204);
    Ok(())
  });
  get_sync(server, ctx, "/trailers-304", |_, res| {
    attach_stale_trailers(&res);
    res.status(304).set_header("etag", "\"v1\"");
    Ok(())
  });
  get_sync(server, ctx, "/override-text", |_, res| {
    attach_stale_trailers(&res);
    res.text("replaced-text");
    Ok(())
  });
  get_sync(server, ctx, "/override-bytes", |_, res| {
    attach_stale_trailers(&res);
    res.bytes(Bytes::from_static(b"replaced-bytes"));
    Ok(())
  });
  get_sync(server, ctx, "/override-native-bytes", |_, res| {
    attach_stale_trailers(&res);
    res.native_bytes(NativeBytes::from_static(b"replaced-native"));
    Ok(())
  });
  #[cfg(feature = "json")]
  get_sync(server, ctx, "/override-json", |_, res| {
    attach_stale_trailers(&res);
    res.json(&serde_json::json!({ "ok": true }))?;
    Ok(())
  });
  get_sync(server, ctx, "/override-stream", |_, res| {
    attach_stale_trailers(&res);
    res.stream(Box::pin(stream::iter([Ok::<_, ServerError>(Bytes::from_static(b"replaced-stream"))])));
    Ok(())
  });
  get_sync(server, ctx, "/override-no-content", |_, res| {
    attach_stale_trailers(&res);
    res.no_content();
    Ok(())
  });
  get_sync(server, ctx, "/override-redirect", |_, res| {
    attach_stale_trailers(&res);
    res.redirect("/target")?;
    Ok(())
  });
}

#[tokio::test]
async fn trailers_head_bodyless_and_body_replacement_work_across_inject_http10_and_http11() {
  let (ctx, server) = start_no_comp().await;
  register_trailer_edge_routes(&server, &ctx);

  // 1. Server::inject assertions: HEAD clears trailers & body, body replacements clear stale trailers.
  let head_inj = inject_raw(&server, "HEAD", "/trailers-head", &[]).await;
  assert_eq!((head_inj.status, head_inj.headers.get("x-route")), (200, Some("trailers-head")));
  assert!(head_inj.trailers.is_none(), "HEAD must clear ResponseTrailers");
  assert!(matches!(head_inj.body, FinalizedBody::Head { .. }));
  assert!(head_inj.body.into_bytes().await.unwrap().is_empty());

  let override_cases: &[(&str, u16, &[u8])] = &[
    ("/override-text", 200, b"replaced-text"),
    ("/override-bytes", 200, b"replaced-bytes"),
    ("/override-native-bytes", 200, b"replaced-native"),
    #[cfg(feature = "json")]
    ("/override-json", 200, br#"{"ok":true}"#),
    ("/override-stream", 200, b"replaced-stream"),
    ("/override-no-content", 204, b""),
    ("/override-redirect", 303, b""),
  ];
  for &(path, exp_status, exp_body) in override_cases {
    let inj = inject_raw(&server, "GET", path, &[]).await;
    assert_eq!(inj.status, exp_status, "inject status for {path}");
    assert!(inj.trailers.is_none(), "stale trailers not cleared for {path}");
    assert_eq!(inj.body.into_bytes().await.unwrap().as_ref(), exp_body, "inject body for {path}");
  }

  // 2. Live HTTP/1.0 and HTTP/1.1 assertions: HEAD, 204, 304, and body replacements never return 501 or emit stale trailers.
  for proto in ["HTTP/1.0", "HTTP/1.1"] {
    let close_hdr = if proto == "HTTP/1.1" { "Connection: close\r\n" } else { "" };

    let req_head = format!("HEAD /trailers-head {proto}\r\nHost: 127.0.0.1:{}\r\n{close_hdr}\r\n", server.port());
    let (head, body) = read_raw_response_eof(&server, req_head.as_bytes()).await;
    assert!(head.contains(" 200 OK\r\n"), "{proto} HEAD expected 200: {head:?}");
    assert!(body.is_empty(), "{proto} HEAD expected empty body, got: {body:?}");

    for (path, status_line) in [("/trailers-204", " 204 No Content\r\n"), ("/trailers-304", " 304 Not Modified\r\n")] {
      let req = format!("GET {path} {proto}\r\nHost: 127.0.0.1:{}\r\n{close_hdr}\r\n", server.port());
      let (head, body) = read_raw_response_eof(&server, req.as_bytes()).await;
      assert!(head.contains(status_line), "{proto} {path} expected {status_line:?}: {head:?}");
      assert!(!head.to_ascii_lowercase().contains("transfer-encoding: chunked"), "{proto} {path} must not be chunked: {head:?}");
      assert!(body.is_empty(), "{proto} {path} expected empty body, got: {body:?}");
    }

    for &(path, exp_status, exp_body) in override_cases {
      let req = format!("GET {path} {proto}\r\nHost: 127.0.0.1:{}\r\n{close_hdr}\r\n", server.port());
      let (head, body) = read_raw_response_eof(&server, req.as_bytes()).await;
      assert!(head.contains(&format!(" {exp_status} ")), "{proto} {path} expected {exp_status}: {head:?}");
      let wire = String::from_utf8_lossy(&body);
      assert!(!wire.contains("x-stale-trailer"), "{proto} {path} leaked stale trailer: {wire:?}");
      if path != "/override-stream" {
        assert!(!head.to_ascii_lowercase().contains("transfer-encoding: chunked"), "{proto} {path} should not use chunked trailer framing: {head:?}");
        assert_eq!(body.as_slice(), exp_body, "{proto} {path} body mismatch");
      } else if proto == "HTTP/1.0" {
        assert_eq!(body.as_slice(), exp_body, "HTTP/1.0 stream body mismatch");
      } else {
        assert!(wire.contains("replaced-stream") && body.ends_with(b"0\r\n\r\n"), "HTTP/1.1 stream body mismatch: {wire:?}");
      }
    }
  }
  dispose(&ctx).await;
}

#[cfg(feature = "tls")]
#[tokio::test]
async fn live_http2_trailers_head_bodyless_and_body_replacement_succeed_without_501() {
  let (ctx, server, cert_pem) = start_h2_server(|cfg| cfg.compression = CompressionConfig::disabled()).await;
  register_trailer_edge_routes(&server, &ctx);

  let port = server.port();
  let cases: Vec<(&'static str, &'static str, u16, &'static [u8])> = vec![
    ("HEAD", "/trailers-head", 200, b""),
    ("GET", "/trailers-204", 204, b""),
    ("GET", "/trailers-304", 304, b""),
    ("GET", "/override-text", 200, b"replaced-text"),
    ("GET", "/override-bytes", 200, b"replaced-bytes"),
    ("GET", "/override-native-bytes", 200, b"replaced-native"),
    #[cfg(feature = "json")]
    ("GET", "/override-json", 200, br#"{"ok":true}"#),
    ("GET", "/override-stream", 200, b"replaced-stream"),
    ("GET", "/override-no-content", 204, b""),
    ("GET", "/override-redirect", 303, b""),
  ];

  let results = run_h2_client(cert_pem, move |client| async move {
    let mut out = Vec::with_capacity(cases.len());
    for (method, path, exp_status, exp_body) in cases {
      let url = format!("https://127.0.0.1:{port}{path}");
      let resp = match method {
        "HEAD" => client.head(&url).send().await.expect("send h2 HEAD"),
        _ => client.get(&url).send().await.expect("send h2 GET"),
      };
      let status = resp.status().as_u16();
      let body = resp.body().await.expect("read h2 body").to_vec();
      out.push((method, path, exp_status, exp_body, status, body));
    }
    out
  })
  .await;

  for (method, path, exp_status, exp_body, got_status, got_body) in results {
    assert_eq!(got_status, exp_status, "HTTP/2 {method} {path} unexpected status");
    assert_eq!(got_body.as_slice(), exp_body, "HTTP/2 {method} {path} unexpected body");
  }
  dispose(&ctx).await;
}

#[tokio::test]
async fn native_stream_zero_copy_pointer_identity_and_body_methods() {
  use futures_util::StreamExt as _;
  let (ctx, server) = start_no_comp().await;
  let c1 = NativeBytes::from(vec![b'a'; 4096]);
  let c2 = NativeBytes::from(vec![b'b'; 8192]);
  let (p1, p2) = (c1.as_ptr() as usize, c2.as_ptr() as usize);
  let (c1h, c2h) = (c1.clone(), c2.clone());
  get_sync(&server, &ctx, "/zc", move |_, res| {
    res.set_header("content-length", (c1h.len() + c2h.len()).to_string());
    res.native_stream(Box::pin(stream::iter([Ok(c1h.clone()), Ok(c2h.clone())])));
    Ok(())
  });

  // Pointer-identity zero-copy pass-through
  let resp = inject_raw(&server, "GET", "/zc", &[]).await;
  assert_eq!(resp.status, 200);
  assert!(resp.body.as_bytes().is_none());
  let FinalizedBody::NativeStream { mut stream, content_length } = resp.body else { panic!("expected FinalizedBody::NativeStream") };
  assert_eq!(content_length, Some(12_288));
  let got1 = stream.next().await.unwrap().unwrap();
  let got2 = stream.next().await.unwrap().unwrap();
  assert!(stream.next().await.is_none());
  assert_eq!((got1.as_ptr() as usize, got2.as_ptr() as usize), (p1, p2));

  // into_bytes_with_limit succeeds within limit and rejects over limit
  let ok_bytes = inject_raw(&server, "GET", "/zc", &[]).await.body.into_bytes_with_limit(BodyLimit::from_bytes(12_288)).await.unwrap();
  assert_eq!(ok_bytes.len(), 12_288);
  let err = inject_raw(&server, "GET", "/zc", &[]).await.body.into_bytes_with_limit(BodyLimit::from_bytes(1024)).await.unwrap_err();
  assert!(err.to_string().contains("exceeds limit"), "unexpected err: {err}");

  // into_native_stream and into_stream helpers
  let ns = inject_raw(&server, "GET", "/zc", &[]).await.body.into_native_stream().expect("native stream");
  assert_eq!(collect_stream(ns).await.len(), 12_288);
  let bs = inject_raw(&server, "GET", "/zc", &[]).await.body.into_stream().expect("byte stream");
  assert_eq!(collect_stream(bs).await.len(), 12_288);

  // HEAD propagates Content-Length from NativeStream
  let head = inject_raw(&server, "HEAD", "/zc", &[]).await;
  assert!(matches!(head.body, FinalizedBody::Head { content_length: Some(12_288) }));
  dispose(&ctx).await;
}

#[cfg(feature = "compression")]
#[tokio::test]
async fn compressed_native_and_portable_streams_emit_native_stream() {
  let payload = b"compressible streaming body payload ".repeat(256);
  for enc in [CompressionEncoding::Zstd, CompressionEncoding::Gzip] {
    let (ctx, srv) = crate::common::comp_in_mem(enc);
    let p_native = NativeBytes::from(payload.clone());
    let p_portable = Bytes::from(payload.clone());
    get_sync(&srv, &ctx, "/native", move |_, res| {
      res.set_header("content-type", "text/plain; charset=utf-8").native_stream(Box::pin(stream::iter([Ok(p_native.clone())])));
      Ok(())
    });
    get_sync(&srv, &ctx, "/portable", move |_, res| {
      res.set_header("content-type", "text/plain; charset=utf-8").stream(Box::pin(stream::iter([Ok(p_portable.clone())])));
      Ok(())
    });
    for path in ["/native", "/portable"] {
      let resp = inject_raw(&srv, "GET", path, &[("accept-encoding", enc.as_str())]).await;
      assert_eq!(resp.headers.get_joined("content-encoding").as_deref(), Some(enc.as_str()));
      let FinalizedBody::NativeStream { stream, content_length } = resp.body else { panic!("expected FinalizedBody::NativeStream for {path} ({enc:?})") };
      assert_eq!(content_length, None);
      let compressed = collect_stream(stream).await;
      assert_eq!(decompress_all(enc, &compressed), payload);
    }
    dispose(&ctx).await;
  }
}

#[tokio::test(start_paused = true)]
async fn sse_keepalive_emits_native_stream_without_copying() {
  use cordis_server::sse::{SseEvent, SseKeepAlive};
  use futures_util::StreamExt as _;
  let (ctx, srv) = in_mem(ServerConfig { request_timeout_ms: 0, compression: CompressionConfig::disabled(), ..ServerConfig::default() });
  let long_comment = "k".repeat(128);
  let ka = SseKeepAlive::new().interval(Duration::from_secs(5)).text(&long_comment).unwrap();
  get_sync(&srv, &ctx, "/sse-ka", move |_, res| {
    res.sse_with_keepalive(stream::pending::<Result<SseEvent, ServerError>>(), ka.clone());
    Ok(())
  });
  let resp = inject_raw(&srv, "GET", "/sse-ka", &[]).await;
  let FinalizedBody::NativeStream { mut stream, content_length } = resp.body else { panic!("expected FinalizedBody::NativeStream for SSE keepalive") };
  assert_eq!(content_length, None);

  tokio::time::advance(Duration::from_secs(5)).await;
  let tick1 = stream.next().await.unwrap().unwrap();
  tokio::time::advance(Duration::from_secs(5)).await;
  let tick2 = stream.next().await.unwrap().unwrap();
  assert_eq!(tick1.as_ref(), format!(":{long_comment}\n\n").as_bytes());
  assert_eq!(tick1.as_ptr(), tick2.as_ptr(), "SSE keepalive clones must share the exact same heap buffer without copying");
  dispose(&ctx).await;
}

#[tokio::test]
async fn exact_length_stream_polls_inner_stream_to_eof() {
  let (ctx, srv) = in_mem(ServerConfig { compression: CompressionConfig::disabled(), ..ServerConfig::default() });
  get_sync(&srv, &ctx, "/overflow-stream", |_, res| {
    res.set_header("content-length", "5").stream(Box::pin(stream::iter([Ok(Bytes::from_static(b"hello")), Ok(Bytes::from_static(b"!"))])));
    Ok(())
  });
  get_sync(&srv, &ctx, "/overflow-native", |_, res| {
    let s: BoxNativeByteStream = Box::pin(stream::iter([Ok(NativeBytes::from_static(b"hello")), Ok(NativeBytes::new()), Ok(NativeBytes::from_static(b"!"))]));
    res.set_header("content-length", "5").native_stream(s);
    Ok(())
  });
  get_sync(&srv, &ctx, "/trailing-err-stream", |_, res| {
    res.set_header("content-length", "5").stream(Box::pin(stream::iter([Ok(Bytes::from_static(b"hello")), Err(ServerError::internal("trailing-boom"))])));
    Ok(())
  });
  get_sync(&srv, &ctx, "/trailing-err-native", |_, res| {
    let s: BoxNativeByteStream = Box::pin(stream::iter([Ok(NativeBytes::from_static(b"hello")), Err(ServerError::internal("trailing-native-boom"))]));
    res.set_header("content-length", "5").native_stream(s);
    Ok(())
  });
  get_sync(&srv, &ctx, "/trailing-empty-stream", |_, res| {
    res.set_header("content-length", "5").stream(Box::pin(stream::iter([Ok(Bytes::from_static(b"hello")), Ok(Bytes::new()), Ok(Bytes::new())])));
    Ok(())
  });
  get_sync(&srv, &ctx, "/trailing-empty-native", |_, res| {
    let s: BoxNativeByteStream = Box::pin(stream::iter([Ok(NativeBytes::from_static(b"hello")), Ok(NativeBytes::new()), Ok(NativeBytes::new())]));
    res.set_header("content-length", "5").native_stream(s);
    Ok(())
  });

  for path in ["/overflow-stream", "/overflow-native"] {
    let err = inject_raw(&srv, "GET", path, &[]).await.body.into_bytes().await.unwrap_err();
    assert!(err.to_string().contains("exceeded content-length"), "{path}: unexpected err: {err}");
  }
  for (path, expected_msg) in [("/trailing-err-stream", "trailing-boom"), ("/trailing-err-native", "trailing-native-boom")] {
    let err = inject_raw(&srv, "GET", path, &[]).await.body.into_bytes().await.unwrap_err();
    assert!(err.to_string().contains(expected_msg), "{path}: unexpected err: {err}");
  }
  for path in ["/trailing-empty-stream", "/trailing-empty-native"] {
    let body = inject_raw(&srv, "GET", path, &[]).await.body.into_bytes().await.unwrap();
    assert_eq!(body.as_ref(), b"hello", "{path}");
  }
  dispose(&ctx).await;
}

#[cfg(feature = "compression")]
#[tokio::test]
async fn head_compression_matches_get_headers_etag_and_length_and_handles_streams() {
  use cordis_server::middleware::etag::{EtagConfig, register as register_etag};

  let (ctx, server) = start_with(|c| {
    c.compression = CompressionConfig { enabled: true, threshold: 64, ..CompressionConfig::default() };
  })
  .await;
  let _etag = register_etag(&ctx, EtagConfig::new().with_weak(false)).unwrap();

  let payload = "cordis-head-compression-payload-".repeat(80);
  let payload_len = payload.len();
  let p_doc = payload.clone();
  get_sync(&server, &ctx, "/doc", move |_, res| {
    res.text(p_doc.clone());
    Ok(())
  });
  get_sync(&server, &ctx, "/small", |_, res| {
    res.text("tiny");
    Ok(())
  });
  get_sync(&server, &ctx, "/empty", |_, res| {
    res.no_content();
    Ok(())
  });

  let stream_polled = Arc::new(AtomicBool::new(false));
  let sp = Arc::clone(&stream_polled);
  get_sync(&server, &ctx, "/stream", move |_, res| {
    let polled = Arc::clone(&sp);
    let s = stream::poll_fn(move |_cx| {
      polled.store(true, Ordering::SeqCst);
      Poll::Ready(None::<Result<Bytes, ServerError>>)
    });
    res.set_header("content-type", "text/plain; charset=utf-8").set_header("content-length", "2048").stream(Box::pin(s));
    Ok(())
  });

  // 1. HEAD 200 and GET 200 with Accept-Encoding: gzip must share identical weak ETag,
  //    Content-Encoding: gzip, Vary: Accept-Encoding, and compressed Content-Length.
  let get_gz = send(&server, TestRequest::new("GET", "/doc").header("accept-encoding", "gzip")).await;
  let head_gz = send(&server, TestRequest::new("HEAD", "/doc").header("accept-encoding", "gzip")).await;
  let weak_etag = get_gz.header("etag").expect("GET must emit ETag");
  assert!(weak_etag.starts_with("W/\""), "compressed ETag must be weak: {weak_etag}");
  assert_eq!(get_gz.status, 200);
  assert_eq!(head_gz.status, 200);
  assert!(head_gz.body().is_empty(), "HEAD must not return a response body");
  assert_eq!(head_gz.header("etag").as_deref(), Some(weak_etag.as_str()));
  assert_eq!(get_gz.header("content-encoding").as_deref(), Some("gzip"));
  assert_eq!(head_gz.header("content-encoding").as_deref(), Some("gzip"));
  assert!(get_gz.header("vary").unwrap_or_default().contains("Accept-Encoding"));
  assert_eq!(head_gz.header("vary"), get_gz.header("vary"));
  let compressed_len = get_gz.body().len();
  assert!(compressed_len < payload_len);
  assert_eq!(head_gz.header("content-length").as_deref(), Some(compressed_len.to_string().as_str()));

  // 2. HEAD without Accept-Encoding and with Accept-Encoding: identity keeps strong ETag and uncompressed Content-Length.
  for ae in [None, Some("identity")] {
    let mut req = TestRequest::new("HEAD", "/doc");
    if let Some(v) = ae {
      req = req.header("accept-encoding", v);
    }
    let resp = send(&server, req).await;
    assert_eq!(resp.status, 200);
    assert!(resp.body().is_empty());
    let etag = resp.header("etag").expect("uncompressed HEAD must emit ETag");
    assert!(etag.starts_with('"') && !etag.starts_with("W/"), "uncompressed HEAD ETag must be strong: {etag}");
    assert_eq!(resp.header("content-encoding"), None);
    assert_eq!(resp.header("content-length").as_deref(), Some(payload_len.to_string().as_str()));
  }

  // 3. HEAD below compression.threshold keeps strong ETag and uncompressed Content-Length.
  let head_small = send(&server, TestRequest::new("HEAD", "/small").header("accept-encoding", "gzip")).await;
  assert_eq!(head_small.status, 200);
  assert!(head_small.body().is_empty());
  assert!(head_small.header("etag").as_deref().is_some_and(|e| e.starts_with('"')));
  assert_eq!(head_small.header("content-encoding"), None);
  assert_eq!(head_small.header("content-length").as_deref(), Some("4"));

  // 4. HEAD 304 Not Modified and empty 204 responses remain untouched by compression.
  let head_304 = send(&server, TestRequest::new("HEAD", "/doc").header("accept-encoding", "gzip").header("if-none-match", &weak_etag)).await;
  assert_eq!(head_304.status, 304);
  assert!(head_304.body().is_empty());
  assert_eq!(head_304.header("content-encoding"), None);
  assert!(head_304.header("vary").unwrap_or_default().contains("Accept-Encoding"));

  let head_204 = send(&server, TestRequest::new("HEAD", "/empty").header("accept-encoding", "gzip")).await;
  assert_eq!(head_204.status, 204);
  assert!(head_204.body().is_empty());
  assert_eq!(head_204.header("content-encoding"), None);

  // 5. Compressed streaming HEAD omits Content-Length, keeps Content-Encoding & Vary, and drops stream without polling.
  let raw_stream_head = inject_raw(&server, "HEAD", "/stream", &[("accept-encoding", "gzip")]).await;
  assert_eq!(raw_stream_head.status, 200);
  assert_eq!(raw_stream_head.headers.get("content-encoding"), Some("gzip"));
  assert!(raw_stream_head.headers.get("vary").unwrap_or_default().contains("Accept-Encoding"));
  assert_eq!(raw_stream_head.headers.get("content-length"), None);
  assert!(matches!(raw_stream_head.body, FinalizedBody::Head { content_length: None }));
  assert!(!stream_polled.load(Ordering::SeqCst), "HEAD on compressed stream must drop stream without polling");

  let wire_stream_head = send(&server, TestRequest::new("HEAD", "/stream").header("accept-encoding", "gzip")).await;
  assert_eq!(wire_stream_head.status, 200);
  assert!(wire_stream_head.body().is_empty());
  assert_eq!(wire_stream_head.header("content-encoding").as_deref(), Some("gzip"));
  assert!(wire_stream_head.header("vary").unwrap_or_default().contains("Accept-Encoding"));
  assert_eq!(wire_stream_head.header("content-length"), None);
  assert!(!stream_polled.load(Ordering::SeqCst), "wire HEAD on compressed stream must not poll stream");

  dispose(&ctx).await;
}

#[cfg(feature = "compression")]
#[tokio::test]
async fn head_compression_etag_parity_uncompressed_and_streaming_behavior() {
  use cordis_server::etag::{self, EtagConfig};

  let (ctx, server) = start_with(|c| {
    c.compression = CompressionConfig { enabled: true, threshold: 64, ..CompressionConfig::default() };
  })
  .await;
  let _etag = etag::register(&ctx, EtagConfig::new().with_weak(false)).unwrap();

  let payload = "head-compression-etag-parity-payload-".repeat(64);
  let small_payload = "short-body";
  let payload_c = payload.clone();
  get_sync(&server, &ctx, "/doc", move |_, res| {
    res.text(payload_c.clone());
    Ok(())
  });
  get_sync(&server, &ctx, "/small", move |_, res| {
    res.text(small_payload);
    Ok(())
  });
  get_sync(&server, &ctx, "/empty", |_, res| {
    res.status(200).set_header("content-type", "text/plain; charset=utf-8").bytes(Bytes::new());
    Ok(())
  });

  // Compressed HEAD 200 matches GET 200 weak ETag, Content-Encoding, Vary, and compressed Content-Length.
  let get_gz = send_ae(&server, "/doc", "gzip").await;
  let head_gz = send(&server, TestRequest::head("/doc").header("Accept-Encoding", "gzip")).await;
  assert_eq!(get_gz.status, 200);
  assert_eq!(head_gz.status, 200);
  assert!(head_gz.body.is_empty());
  assert_eq!(get_gz.header("content-encoding").as_deref(), Some("gzip"));
  assert_eq!(head_gz.header("content-encoding"), get_gz.header("content-encoding"));
  assert_eq!(head_gz.header("vary"), get_gz.header("vary"));
  assert!(head_gz.header("vary").is_some_and(|v| v.to_ascii_lowercase().contains("accept-encoding")));
  let etag_gz = get_gz.header("etag").expect("GET gzip ETag");
  assert!(etag_gz.starts_with("W/\""), "expected weak ETag for compressed GET, got {etag_gz}");
  assert_eq!(head_gz.header("etag").as_deref(), Some(etag_gz.as_str()));
  let compressed_len = get_gz.body.len();
  assert!(compressed_len < payload.len());
  assert_eq!(get_gz.header("content-length").as_deref(), Some(compressed_len.to_string().as_str()));
  assert_eq!(head_gz.header("content-length").as_deref(), Some(compressed_len.to_string().as_str()));
  assert_eq!(decompress_all(CompressionEncoding::Gzip, get_gz.body()), payload.as_bytes());

  // 304 Not Modified on HEAD remains untouched by compression.
  let head_304 = send(&server, TestRequest::head("/doc").header("Accept-Encoding", "gzip").header("If-None-Match", &etag_gz)).await;
  assert_eq!(head_304.status, 304);
  assert!(head_304.body.is_empty());
  assert_eq!(head_304.header("content-encoding"), None);
  assert_eq!(head_304.header("content-length"), None);
  assert!(head_304.header("vary").is_some_and(|v| v.to_ascii_lowercase().contains("accept-encoding")));

  // Uncompressed HEAD (no Accept-Encoding or Accept-Encoding: identity) keeps strong ETag and uncompressed length.
  let get_plain = send_get(&server, "/doc").await;
  let strong_etag = get_plain.header("etag").expect("GET uncompressed ETag");
  assert!(strong_etag.starts_with('"'), "expected strong ETag for uncompressed GET, got {strong_etag}");
  for req in [TestRequest::head("/doc"), TestRequest::head("/doc").header("Accept-Encoding", "identity")] {
    let head_plain = send(&server, req).await;
    assert_eq!(head_plain.status, 200);
    assert!(head_plain.body.is_empty());
    assert_eq!(head_plain.header("etag").as_deref(), Some(strong_etag.as_str()));
    assert_eq!(head_plain.header("content-encoding"), None);
    assert_eq!(head_plain.header("vary"), None);
    assert_eq!(head_plain.header("content-length").as_deref(), Some(payload.len().to_string().as_str()));
  }

  // Below compression threshold keeps strong ETag and uncompressed length even with Accept-Encoding: gzip.
  let head_small = send(&server, TestRequest::head("/small").header("Accept-Encoding", "gzip")).await;
  assert_eq!(head_small.status, 200);
  assert!(head_small.body.is_empty());
  assert!(head_small.header("etag").is_some_and(|e| e.starts_with('"')));
  assert_eq!(head_small.header("content-encoding"), None);
  assert_eq!(head_small.header("vary"), None);
  assert_eq!(head_small.header("content-length").as_deref(), Some(small_payload.len().to_string().as_str()));

  // Empty HEAD remains untouched by compression.
  let head_empty = send(&server, TestRequest::head("/empty").header("Accept-Encoding", "gzip")).await;
  assert_eq!(head_empty.status, 200);
  assert!(head_empty.body.is_empty());
  assert_eq!(head_empty.header("content-encoding"), None);
  assert_eq!(head_empty.header("vary"), None);

  // Streaming HEAD: compressed clears Content-Length to None and drops stream without draining; uncompressed preserves Content-Length.
  let polled_portable = Arc::new(AtomicBool::new(false));
  let polled_native = Arc::new(AtomicBool::new(false));
  let dropped_portable = Arc::new(AtomicBool::new(false));
  let dropped_native = Arc::new(AtomicBool::new(false));

  struct TrackStream<T> {
    polled: Arc<AtomicBool>,
    dropped: Arc<AtomicBool>,
    _marker: std::marker::PhantomData<T>,
  }
  impl<T> Drop for TrackStream<T> {
    fn drop(&mut self) {
      self.dropped.store(true, Ordering::SeqCst);
    }
  }
  impl<T> Stream for TrackStream<T> {
    type Item = Result<T, ServerError>;
    fn poll_next(self: Pin<&mut Self>, _cx: &mut std::task::Context<'_>) -> Poll<Option<Self::Item>> {
      self.polled.store(true, Ordering::SeqCst);
      Poll::Ready(None)
    }
  }

  let (pp, dp) = (Arc::clone(&polled_portable), Arc::clone(&dropped_portable));
  get_sync(&server, &ctx, "/stream-portable", move |_, res| {
    res.set_header("content-type", "text/plain; charset=utf-8").set_header("content-length", "2048").stream(Box::pin(TrackStream::<Bytes> {
      polled: Arc::clone(&pp),
      dropped: Arc::clone(&dp),
      _marker: std::marker::PhantomData,
    }));
    Ok(())
  });
  let (pn, dn) = (Arc::clone(&polled_native), Arc::clone(&dropped_native));
  get_sync(&server, &ctx, "/stream-native", move |_, res| {
    let s: BoxNativeByteStream = Box::pin(TrackStream::<NativeBytes> { polled: Arc::clone(&pn), dropped: Arc::clone(&dn), _marker: std::marker::PhantomData });
    res.set_header("content-type", "text/plain; charset=utf-8").set_header("content-length", "2048").native_stream(s);
    Ok(())
  });

  for (path, polled, dropped) in [("/stream-portable", &polled_portable, &dropped_portable), ("/stream-native", &polled_native, &dropped_native)] {
    let inj = inject_raw(&server, "HEAD", path, &[("accept-encoding", "gzip")]).await;
    assert_eq!(inj.status, 200, "{path}");
    assert_eq!(inj.headers.get_joined("content-encoding").as_deref(), Some("gzip"), "{path}");
    assert!(inj.headers.get_joined("vary").is_some_and(|v| v.to_ascii_lowercase().contains("accept-encoding")), "{path}");
    assert_eq!(inj.headers.get_joined("content-length"), None, "{path}");
    assert!(matches!(inj.body, FinalizedBody::Head { content_length: None }), "{path}: expected FinalizedBody::Head {{ content_length: None }}");
    assert!(dropped.load(Ordering::SeqCst), "{path}: stream should be dropped");
    assert!(!polled.load(Ordering::SeqCst), "{path}: stream must not be drained on HEAD");

    dropped.store(false, Ordering::SeqCst);
    let inj_plain = inject_raw(&server, "HEAD", path, &[]).await;
    assert_eq!(inj_plain.status, 200, "{path} plain");
    assert_eq!(inj_plain.headers.get_joined("content-encoding"), None, "{path} plain");
    assert!(matches!(inj_plain.body, FinalizedBody::Head { content_length: Some(2048) }), "{path} plain");
    assert!(dropped.load(Ordering::SeqCst), "{path} plain: stream should be dropped");
    assert!(!polled.load(Ordering::SeqCst), "{path} plain: stream must not be drained on HEAD");
  }

  dispose(&ctx).await;
}
