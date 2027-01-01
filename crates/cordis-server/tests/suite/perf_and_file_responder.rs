use crate::common::{get_sync, hdrs, in_mem, inject_get_raw, inject_raw, no_comp_cfg, on_route_check};
use cordis_server::sse::{SseEvent, SseKeepAlive};
use cordis_server::{BodyLimit, ContentDisposition, DispositionType, FinalizedBody, HttpResponseData, Request, RouteNext, RouteOptions, RoutePath, ServerError, async_middleware};
use futures_util::StreamExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

#[cfg(feature = "static-files")]
use crate::common::{StaticApp, TestRequest, send, send_get, typed_get};
#[cfg(feature = "static-files")]
use crate::common_temp_dir::TempDir;
#[cfg(feature = "static-files")]
use cordis_fs::{Fs, LocalFs};
#[cfg(feature = "static-files")]
use cordis_server::static_files::DotfilesPolicy;
#[cfg(feature = "static-files")]
use cordis_server::{IntoResponse, NamedFile, Response, SendFileOptions};

async fn read_body_bytes(body: FinalizedBody) -> Vec<u8> {
  match body {
    FinalizedBody::Empty | FinalizedBody::Head { .. } => Vec::new(),
    FinalizedBody::Bytes(b) => b.to_vec(),
    FinalizedBody::NativeStream { mut stream, .. } => {
      let mut out = Vec::new();
      while let Some(chunk) = stream.next().await {
        out.extend_from_slice(&chunk.expect("stream chunk"));
      }
      out
    }
    FinalizedBody::Stream { mut stream, .. } => {
      let mut out = Vec::new();
      while let Some(chunk) = stream.next().await {
        out.extend_from_slice(&chunk.expect("stream chunk"));
      }
      out
    }
  }
}

// ============================================================================
// Assessment 1: Zero-copy SSE buffers & flat ExactLengthStream / NativeStream
// ============================================================================

#[tokio::test]
async fn sse_event_text_multiline_and_json_zero_copy_framing() {
  let ev = SseEvent::new().comment(" ping").expect("comment").event("update").expect("event").id("42").expect("id").retry(Duration::from_millis(1500)).data("line1\nline2\r\nline3");
  let bytes = ev.into_bytes();
  let text = std::str::from_utf8(&bytes).expect("valid utf8");
  assert_eq!(text, ": ping\nevent: update\nid: 42\nretry: 1500\ndata: line1\ndata: line2\ndata: line3\n\n");

  #[cfg(feature = "json")]
  {
    #[derive(serde::Serialize)]
    struct Payload {
      ok: bool,
      count: u32,
    }
    let json_ev = SseEvent::new().event("stats").expect("event").json_data(&Payload { ok: true, count: 7 }).expect("json sse");
    let json_bytes = json_ev.into_bytes();
    assert_eq!(std::str::from_utf8(&json_bytes).expect("utf8"), "event: stats\ndata: {\"ok\":true,\"count\":7}\n\n");
  }
}

#[tokio::test(start_paused = true)]
async fn sse_live_stream_delivers_events_and_keep_alive_frames() {
  let (ctx, server) = in_mem(no_comp_cfg());
  let (tx, rx) = tokio::sync::mpsc::channel::<Result<SseEvent, ServerError>>(8);
  let rx_slot = Arc::new(std::sync::Mutex::new(Some(rx)));
  let rx_slot_route = Arc::clone(&rx_slot);
  let _r = get_sync(&server, &ctx, "/events", move |_req, res| {
    let mut rx = rx_slot_route.lock().unwrap().take().expect("rx");
    let strm = futures_util::stream::poll_fn(move |cx| rx.poll_recv(cx));
    res.sse_with_keepalive(strm, SseKeepAlive::new().interval(Duration::from_secs(5)));
    Ok(())
  });

  tx.send(Ok(SseEvent::new().event("greet").unwrap().data("hello"))).await.unwrap();
  let env = inject_get_raw(&server, "/events").await;
  assert_eq!(env.status, 200);
  let mut stream = match env.body {
    FinalizedBody::NativeStream { stream, .. } => stream,
    _ => panic!("expected NativeStream for SSE"),
  };

  let first = stream.next().await.expect("first frame").expect("ok");
  assert_eq!(std::str::from_utf8(&first).unwrap(), "event: greet\ndata: hello\n\n");

  tokio::time::advance(Duration::from_secs(6)).await;
  let ka = stream.next().await.expect("keep-alive frame").expect("ok");
  assert!(std::str::from_utf8(&ka).unwrap().starts_with(':'), "expected keep-alive comment frame, got {:?}", std::str::from_utf8(&ka));

  tx.send(Ok(SseEvent::new().data("bye"))).await.unwrap();
  drop(tx);
  let bye = stream.next().await.expect("bye frame").expect("ok");
  assert_eq!(std::str::from_utf8(&bye).unwrap(), "data: bye\n\n");
  assert!(stream.next().await.is_none());
}

// ============================================================================
// Assessment 2: Concrete RouteNext cursor & flat chain dispatch
// ============================================================================

#[tokio::test]
async fn concrete_route_next_clone_repeat_short_circuit_and_bailed_skip() {
  let (ctx, server) = in_mem(no_comp_cfg());
  let calls = Arc::new(AtomicUsize::new(0));

  // Verify RouteNext::noop() works and is Clone
  let noop = RouteNext::noop();
  let noop_clone = noop.clone();
  noop.run().await.expect("noop run");
  noop_clone.run().await.expect("noop clone run");

  // Middleware that clones next and short-circuits or runs chain
  let c1 = Arc::clone(&calls);
  let _mw1 = server
    .middleware(
      &ctx,
      async_middleware(move |req, res, next| {
        let c1 = Arc::clone(&c1);
        async move {
          if req.header("x-short-circuit").is_some() {
            res.status(418).text("short");
            return Ok(None);
          }
          let next2 = next.clone();
          c1.fetch_add(1, Ordering::Relaxed);
          let out = next.run().await?;
          if !res.is_finalized() {
            return next2.run().await;
          }
          Ok(out)
        }
      }),
    )
    .unwrap();

  // Group with ONLY middlewares (no pre_handlers, no on_send) exercises bypassed outer Box::pin
  let group = server.group(&ctx, "/chain").middleware(async_middleware(|_req, res, next| async move {
    res.set_header("x-hook-mw", "1");
    next.run().await
  }));

  // First route on /chain/multi bails via ServerRouteCheckEvent
  let first_id = Arc::new(AtomicU64::new(0));
  let first_id_check = Arc::clone(&first_id);
  let _check = on_route_check(&ctx, move |ev| {
    let seen = first_id_check.compare_exchange(0, ev.route.id, Ordering::Relaxed, Ordering::Relaxed);
    Ok(if seen.is_ok() || seen.err() == Some(ev.route.id) { Some(true) } else { None })
  });

  let _r1 = group
    .on_with_options("GET", "/multi", RouteOptions::new().with_body_limit(BodyLimit::Bytes(16)), |_req, res| async move {
      res.text("should-not-run");
      Ok(())
    })
    .unwrap();

  let _r2 = group
    .on_with_options("GET", "/multi", RouteOptions::new(), |_req, res| async move {
      res.text("second-route");
      Ok(())
    })
    .unwrap();

  let short = inject_raw(&server, "GET", "/chain/multi", &[("x-short-circuit", "1")]).await;
  assert_eq!(short.status, 418);
  assert_eq!(read_body_bytes(short.body).await, b"short");

  let ok = inject_get_raw(&server, "/chain/multi").await;
  assert_eq!(ok.status, 200);
  assert_eq!(ok.headers.get("x-hook-mw"), Some("1"));
  assert_eq!(read_body_bytes(ok.body).await, b"second-route");
  assert_eq!(calls.load(Ordering::Relaxed), 1);
}

// ============================================================================
// Assessment 3: Stack-buffered single-pass router, inline/spill params & direct dispatch
// ============================================================================

#[tokio::test]
async fn router_params_0_1_4_5_9_dynamic_405_fallback_and_cloned_request_reuse() {
  let (ctx, server1) = in_mem(no_comp_cfg());
  let (ctx2, server2) = in_mem(no_comp_cfg());

  let _p0 = get_sync(&server1, &ctx, "/p0", |req, res| {
    assert_eq!(req.params().named.len(), 0);
    res.text("zero");
    Ok(())
  });
  let _p1 = get_sync(&server1, &ctx, "/p1/:a", |req, res| {
    res.text(req.param("a").unwrap_or("").to_owned());
    Ok(())
  });
  let _p4 = get_sync(&server1, &ctx, "/p4/:a/:b/:c/:d", |req, res| {
    res.text(format!("{}-{}-{}-{}", req.param("a").unwrap(), req.param("b").unwrap(), req.param("c").unwrap(), req.param("d").unwrap()));
    Ok(())
  });
  let _p5 = get_sync(&server1, &ctx, "/p5/:a/:b/:c/:d/:e", |req, res| {
    res.text(format!("{}-{}-{}-{}-{}", req.param("a").unwrap(), req.param("b").unwrap(), req.param("c").unwrap(), req.param("d").unwrap(), req.param("e").unwrap()));
    Ok(())
  });
  // 9 params spills both ParamVals (>4) and CapBuf (>8)
  let _p9 = get_sync(&server1, &ctx, "/p9/:a/:b/:c/:d/:e/:f/:g/:h/:i", |req, res| {
    res.text(format!("{}:{}", req.params().named.len(), req.param("i").unwrap()));
    Ok(())
  });
  // Single route that intentionally does not finalize -> must fall through to fallback
  let _fall = get_sync(&server1, &ctx, "/fallthrough/:id", |_req, _res| Ok(()));
  let _fb = server1.fallback(&ctx, Arc::new(|req, _, _| Box::pin(async move { Ok(Some(HttpResponseData::text(404, format!("fallback:{}", req.path())))) }))).unwrap();

  // Server 2 has a different route for the same path to test cloned Request isolation
  let _s2 = get_sync(&server2, &ctx2, "/p1/:x", |req, res| {
    res.text(format!("s2:{}", req.param("x").unwrap()));
    Ok(())
  });

  let r0 = inject_get_raw(&server1, "/p0").await;
  assert_eq!(read_body_bytes(r0.body).await, b"zero");

  let r1 = inject_get_raw(&server1, "/p1/one").await;
  assert_eq!(read_body_bytes(r1.body).await, b"one");

  let r4 = inject_get_raw(&server1, "/p4/1/2/3/4").await;
  assert_eq!(read_body_bytes(r4.body).await, b"1-2-3-4");

  let r5 = inject_get_raw(&server1, "/p5/1/2/3/4/5").await;
  assert_eq!(read_body_bytes(r5.body).await, b"1-2-3-4-5");

  let r9 = inject_get_raw(&server1, "/p9/1/2/3/4/5/6/7/8/nine").await;
  assert_eq!(read_body_bytes(r9.body).await, b"9:nine");

  // Single-pass dynamic 405 must still populate Allow header
  let r405 = inject_raw(&server1, "DELETE", "/p4/1/2/3/4", &[]).await;
  assert_eq!(r405.status, 405);
  let allow = r405.headers.get("allow").expect("allow header");
  assert!(allow.contains("GET"), "expected GET in Allow: {allow}");
  assert!(allow.contains("HEAD"), "expected HEAD in Allow: {allow}");

  // Single-route fallthrough invokes fallback cleanly and clears direct route activation
  let rfb = inject_get_raw(&server1, "/fallthrough/abc").await;
  assert_eq!(rfb.status, 404);
  assert_eq!(read_body_bytes(rfb.body).await, b"fallback:/fallthrough/abc");

  // Cloned Request dispatched across two servers maintains independent matched route/params
  let base_req = Request::new("GET", "/p1/shared", hdrs(&[]), None, BodyLimit::default());
  let cloned_req = base_req.clone();
  let res1 = server1.inject(base_req).await;
  let res2 = server2.inject(cloned_req).await;
  assert_eq!(read_body_bytes(res1.body).await, b"shared");
  assert_eq!(read_body_bytes(res2.body).await, b"s2:shared");

  let _ = RoutePath::from("/p0");
}

// ============================================================================
// Assessment 4: Shared File Responder (ContentDisposition, send_file, download, NamedFile)
// ============================================================================

#[test]
fn content_disposition_rfc6266_rfc5987_and_injection_rejection() {
  assert_eq!(ContentDisposition::inline().to_header_value(), "inline");
  assert_eq!(ContentDisposition::attachment().to_header_value(), "attachment");
  assert_eq!(ContentDisposition::inline().kind(), DispositionType::Inline);

  let ascii = ContentDisposition::attachment_filename("report \"2026\".pdf").expect("ascii");
  assert_eq!(ascii.to_header_value(), "attachment; filename=\"report \\\"2026\\\".pdf\"");

  let slash = ContentDisposition::attachment_filename("dir/sub\\file.txt").expect("slash");
  assert_eq!(slash.to_header_value(), "attachment; filename=\"dir_sub_file.txt\"");

  let unicode = ContentDisposition::attachment_filename("résumé 日本語.pdf").expect("unicode");
  let val = unicode.to_header_value();
  assert!(val.starts_with("attachment; filename=\"r_sum_ ___.pdf\"; filename*=UTF-8''"), "got {val}");
  assert!(val.contains("r%C3%A9sum%C3%A9%20%E6%97%A5%E6%9C%AC%E8%AA%9E.pdf"), "got {val}");

  let non_ascii_only = ContentDisposition::attachment_filename("日本語").expect("non-ascii only");
  assert!(non_ascii_only.to_header_value().starts_with("attachment; filename=\"download\"; filename*=UTF-8''"));

  // Non-ASCII filenames with path separators must sanitize '/' and '\' to '_' in both filename= and filename*=
  let leading_slash_unicode = ContentDisposition::attachment_filename("/日本語").expect("leading slash unicode");
  let val = leading_slash_unicode.to_header_value();
  assert!(val.contains("filename*=UTF-8''_%E6%97%A5%E6%9C%AC%E8%AA%9E"), "got {val}");
  assert!(!val.contains("%2F") && !val.contains("%5C"), "path separator leaked in {val}");

  let leading_backslash_unicode = ContentDisposition::attachment_filename("\\日本語").expect("leading backslash unicode");
  let val = leading_backslash_unicode.to_header_value();
  assert!(val.contains("filename*=UTF-8''_%E6%97%A5%E6%9C%AC%E8%AA%9E"), "got {val}");
  assert!(!val.contains("%2F") && !val.contains("%5C"), "path separator leaked in {val}");

  let traversal_unicode = ContentDisposition::attachment_filename("../dir/résumé\\file 1.pdf").expect("traversal unicode");
  let val = traversal_unicode.to_header_value();
  assert_eq!(val, "attachment; filename=\".._dir_r_sum__file 1.pdf\"; filename*=UTF-8''.._dir_r%C3%A9sum%C3%A9_file%201.pdf");
  assert!(!val.contains("%2F") && !val.contains("%5C"), "path separator leaked in {val}");

  // Control characters, CRLF, NUL, DEL, and empty filenames must be rejected
  for bad in ["", "bad\r\nX-Injected: 1", "bad\nfile", "bad\0file", "bad\x7ffile"] {
    match ContentDisposition::attachment_filename(bad) {
      Err(ServerError::Http(e)) => {
        assert_eq!(e.status, 400, "expected 400 for {bad:?}");
        assert!(e.message.contains("invalid Content-Disposition filename"), "unexpected message for {bad:?}: {}", e.message);
      }
      other => panic!("expected Http(400) error for {bad:?}, got {other:?}"),
    }
  }
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn send_file_download_named_file_ranges_etag_precompressed_and_confinement() {
  let tmp = TempDir::new("file-responder");
  let root = tmp.path();

  let small_content = b"hello world from cordis file responder!";
  let large_content: Vec<u8> = (0..(300 * 1024)).map(|i| (i % 251) as u8).collect();
  std::fs::write(root.join("hello.txt"), small_content).expect("write hello.txt");
  std::fs::write(root.join("hello.txt.gz"), b"FAKE-GZIP-PAYLOAD").expect("write hello.txt.gz");
  std::fs::write(root.join("large.bin"), &large_content).expect("write large.bin");
  std::fs::write(root.join(".secret"), b"top-secret").expect("write .secret");

  let outside = TempDir::new("file-outside");
  std::fs::write(outside.path().join("escape.txt"), b"escaped").expect("write outside");

  let (ctx, server) = in_mem(no_comp_cfg());
  let fs = Fs::new();
  let _mount = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();

  let root_str = root.to_string_lossy().to_string();

  // 1. Response::send_file with root confinement, precompressed, and range support
  let fs1 = fs.clone();
  let root1 = root_str.clone();
  let _r_send = server
    .on(&ctx, "GET", "/files/*path", move |req, res| {
      let fs1 = fs1.clone();
      let root1 = root1.clone();
      async move {
        let rel = req.param("path").unwrap_or("").to_owned();
        let opts = SendFileOptions::new().with_root(root1).with_precompressed(true).with_cache_control("public, max-age=60").with_dotfiles(DotfilesPolicy::Deny);
        res.send_file(&req, &fs1, &rel, &opts).await?;
        Ok(())
      }
    })
    .unwrap();

  // 2. Response::download with Unicode filename
  let fs2 = fs.clone();
  let root2 = root_str.clone();
  let _r_dl = server
    .on(&ctx, "GET", "/download", move |req, res| {
      let fs2 = fs2.clone();
      let root2 = root2.clone();
      async move {
        let opts = SendFileOptions::new().with_root(root2);
        res.download(&req, &fs2, "hello.txt", "résumé.txt", &opts).await?;
        Ok(())
      }
    })
    .unwrap();

  // 3. NamedFile via typed_handler (IntoResponse)
  let fs3 = fs.clone();
  let root3 = root_str.clone();
  let _r_named = typed_get(&server, &ctx, "/named", move |req: Request| {
    let fs3 = fs3.clone();
    let root3 = root3.clone();
    async move {
      let opts = SendFileOptions::new().with_root(root3);
      let file = NamedFile::open_for_request(&req, &fs3, "hello.txt", opts).await?;
      assert_eq!(file.content_length(), Some(small_content.len() as u64));
      assert!(file.content_type().unwrap_or("").starts_with("text/plain"));
      file.into_attachment("custom.txt")
    }
  });

  // GET small file + ETag + 304
  let r_small = inject_get_raw(&server, "/files/hello.txt").await;
  assert_eq!(r_small.status, 200);
  let etag = r_small.headers.get("etag").expect("etag").to_owned();
  let last_mod = r_small.headers.get("last-modified").expect("last-modified").to_owned();
  assert_eq!(r_small.headers.get("cache-control"), Some("public, max-age=60"));
  assert_eq!(r_small.headers.get("accept-ranges"), Some("bytes"));
  assert_eq!(read_body_bytes(r_small.body).await, small_content);

  let r_304_etag = inject_raw(&server, "GET", "/files/hello.txt", &[("if-none-match", etag.as_str())]).await;
  assert_eq!(r_304_etag.status, 304);
  assert!(read_body_bytes(r_304_etag.body).await.is_empty());

  let r_304_ims = inject_raw(&server, "GET", "/files/hello.txt", &[("if-modified-since", last_mod.as_str())]).await;
  assert_eq!(r_304_ims.status, 304);

  // RFC 9110 §13.2.2 combined If-None-Match + If-Modified-Since precedence on send_file
  let r_inm_wins_304 = inject_raw(&server, "GET", "/files/hello.txt", &[("if-none-match", etag.as_str()), ("if-modified-since", "Wed, 21 Oct 2015 07:28:00 GMT")]).await;
  assert_eq!(r_inm_wins_304.status, 304);
  assert!(read_body_bytes(r_inm_wins_304.body).await.is_empty());

  let r_inm_mismatch_200 = inject_raw(&server, "GET", "/files/hello.txt", &[("if-none-match", "\"non-matching-etag\""), ("if-modified-since", "Wed, 21 Oct 2099 07:28:00 GMT")]).await;
  assert_eq!(r_inm_mismatch_200.status, 200);
  assert_eq!(read_body_bytes(r_inm_mismatch_200.body).await, small_content);

  // HEAD returns headers and empty body
  let r_head = inject_raw(&server, "HEAD", "/files/hello.txt", &[]).await;
  assert_eq!(r_head.status, 200);
  assert_eq!(r_head.headers.get("content-length"), Some(small_content.len().to_string().as_str()));
  assert!(read_body_bytes(r_head.body).await.is_empty());

  // Precompressed .gz selection
  let r_gz = inject_raw(&server, "GET", "/files/hello.txt", &[("accept-encoding", "gzip")]).await;
  assert_eq!(r_gz.status, 200);
  assert_eq!(r_gz.headers.get("content-encoding"), Some("gzip"));
  assert_eq!(read_body_bytes(r_gz.body).await, b"FAKE-GZIP-PAYLOAD");

  // Large file (> 256 KiB) streams via NativeStream
  let r_large = inject_get_raw(&server, "/files/large.bin").await;
  assert_eq!(r_large.status, 200);
  assert!(matches!(r_large.body, FinalizedBody::NativeStream { content_length: Some(n), .. } if n == large_content.len() as u64));
  assert_eq!(read_body_bytes(r_large.body).await, large_content);

  // Byte Range 206 (with matching If-Range Last-Modified), If-Range weak-ETag/mismatch -> 200, and unsatisfiable Range -> 416
  let r_206 = inject_raw(&server, "GET", "/files/hello.txt", &[("range", "bytes=0-4"), ("if-range", last_mod.as_str())]).await;
  assert_eq!(r_206.status, 206);
  assert_eq!(r_206.headers.get("content-range"), Some(format!("bytes 0-4/{}", small_content.len()).as_str()));
  assert_eq!(read_body_bytes(r_206.body).await, b"hello");

  let r_if_range_weak = inject_raw(&server, "GET", "/files/hello.txt", &[("range", "bytes=0-4"), ("if-range", etag.as_str())]).await;
  assert_eq!(r_if_range_weak.status, 200);
  assert_eq!(read_body_bytes(r_if_range_weak.body).await, small_content);

  let r_416 = inject_raw(&server, "GET", "/files/hello.txt", &[("range", "bytes=9999-10000")]).await;
  assert_eq!(r_416.status, 416);
  assert_eq!(r_416.headers.get("content-range"), Some(format!("bytes */{}", small_content.len()).as_str()));

  // Response::download sets RFC 6266 + 5987 Content-Disposition
  let r_dl = inject_get_raw(&server, "/download").await;
  assert_eq!(r_dl.status, 200);
  let cd = r_dl.headers.get("content-disposition").expect("content-disposition");
  assert!(cd.starts_with("attachment; filename=\"r_sum_.txt\"; filename*=UTF-8''r%C3%A9sum%C3%A9.txt"), "got {cd}");
  assert_eq!(read_body_bytes(r_dl.body).await, small_content);

  // NamedFile IntoResponse
  let r_named = inject_get_raw(&server, "/named").await;
  assert_eq!(r_named.status, 200);
  assert_eq!(r_named.headers.get("content-disposition"), Some("attachment; filename=\"custom.txt\""));
  assert_eq!(read_body_bytes(r_named.body).await, small_content);

  // Dotfile deny -> 403, path traversal -> 400, symlink escape -> 403
  let r_dot = inject_get_raw(&server, "/files/.secret").await;
  assert_eq!(r_dot.status, 403);

  let r_trav = inject_get_raw(&server, "/files/../escape.txt").await;
  assert_eq!(r_trav.status, 400);

  #[cfg(unix)]
  {
    std::os::unix::fs::symlink(outside.path().join("escape.txt"), root.join("link-escape.txt")).expect("symlink");
    let r_sym = inject_get_raw(&server, "/files/link-escape.txt").await;
    assert_eq!(r_sym.status, 403);
  }

  // Confirm NamedFile::open_with_options works without Request
  let opened = NamedFile::open_with_options(&fs, "hello.txt", SendFileOptions::new().with_root(root_str)).await.expect("NamedFile::open");
  assert_eq!(opened.content_length(), Some(small_content.len() as u64));
  let dummy_res = Response::new();
  opened.into_response(&dummy_res).expect("into_response");
  let _ = ServerError::bad_request("check import");
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn rfc9110_live_http_conditional_precedence_matrix() {
  let payload = b"rfc9110-conditional-precedence-body";
  let app = StaticApp::no_comp("cordis-rfc9110-cond-matrix", &[("hello.txt", payload)], |c| c.fallthrough = false).await;

  let baseline = send_get(&app.server, "/hello.txt").await;
  assert_eq!(baseline.status, 200);
  assert_eq!(baseline.body.as_slice(), payload);
  let weak_etag = baseline.header("etag").expect("weak etag");
  let last_mod = baseline.header("last-modified").expect("last-modified");
  assert!(weak_etag.starts_with("W/\""), "expected weak ETag, got {weak_etag}");
  let strong_form = weak_etag.strip_prefix("W/").expect("strip W/ prefix");
  let list_with_weak = format!("\"other\", {weak_etag}");

  let older_date = "Wed, 21 Oct 2015 07:28:00 GMT";
  let newer_date = "Wed, 21 Oct 2099 07:28:00 GMT";

  // RFC 9110 §13.2.2: when If-None-Match is present, it takes precedence over If-Modified-Since.
  let matrix: &[(&str, &str, &str, u16, &[u8])] = &[
    ("INM match + IMS older -> 304", weak_etag.as_str(), older_date, 304, b""),
    ("INM mismatch + IMS exact -> 200", "\"no-match\"", last_mod.as_str(), 200, payload),
    ("INM mismatch + IMS newer -> 200", "\"no-match\"", newer_date, 200, payload),
    ("INM wildcard * + IMS older -> 304", "*", older_date, 304, b""),
    ("INM strong form matches weak ETag + IMS older -> 304", strong_form, older_date, 304, b""),
    ("INM list with weak ETag + IMS older -> 304", list_with_weak.as_str(), older_date, 304, b""),
  ];

  for &(label, inm, ims, expected_status, expected_body) in matrix {
    let resp = send(&app.server, TestRequest::get("/hello.txt").header("if-none-match", inm).header("if-modified-since", ims)).await;
    assert_eq!(resp.status, expected_status, "{label}: unexpected status");
    assert_eq!(resp.body.as_slice(), expected_body, "{label}: unexpected body");
  }

  app.dispose().await;
}

#[cfg(all(unix, feature = "static-files"))]
struct CountingLocalFs {
  inner: LocalFs,
  realpath_calls: Arc<AtomicUsize>,
  stat_batch_calls: Arc<AtomicUsize>,
}

#[cfg(all(unix, feature = "static-files"))]
impl CountingLocalFs {
  fn new(realpath_calls: Arc<AtomicUsize>) -> Self {
    Self { inner: LocalFs::new(), realpath_calls, stat_batch_calls: Arc::new(AtomicUsize::new(0)) }
  }
  fn with_stat_batch(realpath_calls: Arc<AtomicUsize>, stat_batch_calls: Arc<AtomicUsize>) -> Self {
    Self { inner: LocalFs::new(), realpath_calls, stat_batch_calls }
  }
}

#[cfg(all(unix, feature = "static-files"))]
impl cordis_fs::FsProvider for CountingLocalFs {
  fn capabilities(&self) -> cordis_fs::Capabilities {
    self.inner.capabilities()
  }
  fn supported_ops(&self) -> cordis_fs::SupportedOps {
    self.inner.supported_ops()
  }
  fn realpath(&self, url: url::Url, ctx: &cordis_fs::OpContext) -> cordis_fs::BoxFuture<'_, cordis_fs::FsResult<cordis_fs::RealpathResult>> {
    self.realpath_calls.fetch_add(1, Ordering::Relaxed);
    self.inner.realpath(url, ctx)
  }
  fn stat(&self, url: url::Url, follow: bool, ctx: &cordis_fs::OpContext) -> cordis_fs::BoxFuture<'_, cordis_fs::FsResult<cordis_fs::Stats>> {
    self.inner.stat(url, follow, ctx)
  }
  fn read(&self, url: url::Url, opts: cordis_fs::ReadOptions, ctx: &cordis_fs::OpContext) -> cordis_fs::BoxFuture<'_, cordis_fs::FsResult<cordis_fs::ReadResult>> {
    self.inner.read(url, opts, ctx)
  }
  fn resolve_and_stat(&self, url: url::Url, follow: bool, ctx: &cordis_fs::OpContext) -> cordis_fs::BoxFuture<'_, cordis_fs::FsResult<cordis_fs::ResolveAndStatResult>> {
    self.inner.resolve_and_stat(url, follow, ctx)
  }
  fn resolve_and_stat_batch(&self, urls: &[url::Url], opts: cordis_fs::StatOptions, ctx: &cordis_fs::OpContext) -> cordis_fs::BoxFuture<'_, Vec<cordis_fs::FsResult<cordis_fs::ResolveAndStatResult>>> {
    self.stat_batch_calls.fetch_add(1, Ordering::Relaxed);
    self.inner.resolve_and_stat_batch(urls, opts, ctx)
  }
  fn resolve_and_open_batch(
    &self, urls: &[url::Url], opts: cordis_fs::StatOptions, inline_limit: usize, ctx: &cordis_fs::OpContext,
  ) -> cordis_fs::BoxFuture<'_, Vec<cordis_fs::FsResult<cordis_fs::ResolveAndOpenResult>>> {
    self.inner.resolve_and_open_batch(urls, opts, inline_limit, ctx)
  }
}

#[cfg(all(unix, feature = "static-files"))]
#[tokio::test]
async fn static_files_and_rooted_single_file_hit_root_cache_without_redundant_realpath() {
  use cordis_server::static_files::{self, StaticConfig};

  let tmp = TempDir::new("root-cache-warm-hits");
  let v1 = tmp.path().join("v1");
  let v2 = tmp.path().join("v2");
  let outside = tmp.path().join("outside");
  let current = tmp.path().join("current");
  let next_link = tmp.path().join("current.next");
  std::fs::create_dir_all(&v1).unwrap();
  std::fs::create_dir_all(&v2).unwrap();
  std::fs::create_dir_all(&outside).unwrap();
  std::fs::write(v1.join("hello.txt"), b"v1-body").unwrap();
  std::fs::write(v2.join("hello.txt"), b"v2-body").unwrap();
  std::fs::write(outside.join("secret.txt"), b"outside-secret").unwrap();
  std::os::unix::fs::symlink(outside.join("secret.txt"), v1.join("escape.txt")).unwrap();
  std::os::unix::fs::symlink(&v1, &current).unwrap();

  // 1. Static file middleware on real directory root
  let static_realpaths = Arc::new(AtomicUsize::new(0));
  let (ctx_static, srv_static) = in_mem(no_comp_cfg());
  let fs_static = Fs::new();
  let _m1 = fs_static.mount("file:///", Arc::new(CountingLocalFs::new(Arc::clone(&static_realpaths)))).unwrap();
  ctx_static.provide(Arc::new(fs_static)).unwrap();
  static_files::register(&ctx_static, StaticConfig { root: v1.to_string_lossy().into_owned(), fallthrough: false, ..StaticConfig::default() }).unwrap();

  let r0 = inject_get_raw(&srv_static, "/hello.txt").await;
  assert_eq!((r0.status, read_body_bytes(r0.body).await), (200, b"v1-body".to_vec()));
  assert_eq!(static_realpaths.load(Ordering::Relaxed), 1, "cold static request should call realpath once");

  for _ in 0..5 {
    let r = inject_get_raw(&srv_static, "/hello.txt").await;
    assert_eq!((r.status, read_body_bytes(r.body).await), (200, b"v1-body".to_vec()));
  }
  // Creating a new file inside root changes dir mtime, but must NOT invalidate RootCache
  std::fs::write(v1.join("added.txt"), b"added").unwrap();
  let r_added = inject_get_raw(&srv_static, "/added.txt").await;
  assert_eq!((r_added.status, read_body_bytes(r_added.body).await), (200, b"added".to_vec()));
  assert_eq!(static_realpaths.load(Ordering::Relaxed), 1, "warm static requests must not call realpath again");

  // Symlink escape inside root still fails closed
  let r_esc = inject_get_raw(&srv_static, "/escape.txt").await;
  assert_eq!(r_esc.status, 403);
  assert_eq!(static_realpaths.load(Ordering::Relaxed), 1);

  // 2. Rooted Response::send_file and NamedFile::open_for_request share bounded root cache
  let single_realpaths = Arc::new(AtomicUsize::new(0));
  let (ctx_single, srv_single) = in_mem(no_comp_cfg());
  let fs_single = Fs::new();
  let _m2 = fs_single.mount("file:///", Arc::new(CountingLocalFs::new(Arc::clone(&single_realpaths)))).unwrap();
  let cur_str = current.to_string_lossy().into_owned();

  let fs_send = fs_single.clone();
  let root_send = cur_str.clone();
  let _r_send = srv_single
    .on(&ctx_single, "GET", "/send/*path", move |req, res| {
      let fs_send = fs_send.clone();
      let root_send = root_send.clone();
      async move {
        let rel = req.param("path").unwrap_or("").to_owned();
        let opts = SendFileOptions::new().with_root(root_send);
        res.send_file(&req, &fs_send, &rel, &opts).await?;
        Ok(())
      }
    })
    .unwrap();

  let fs_named = fs_single.clone();
  let root_named = cur_str.clone();
  let _r_named = typed_get(&srv_single, &ctx_single, "/named/*path", move |req: Request| {
    let fs_named = fs_named.clone();
    let root_named = root_named.clone();
    async move {
      let rel = req.param("path").unwrap_or("").to_owned();
      let opts = SendFileOptions::new().with_root(root_named);
      NamedFile::open_for_request(&req, &fs_named, &rel, opts).await
    }
  });

  // Cold miss populates shared cache
  let s0 = inject_get_raw(&srv_single, "/send/hello.txt").await;
  assert_eq!((s0.status, read_body_bytes(s0.body).await), (200, b"v1-body".to_vec()));
  assert_eq!(single_realpaths.load(Ordering::Relaxed), 1);

  // Subsequent warm send_file and NamedFile requests reuse shared cache without realpath
  for _ in 0..4 {
    let s = inject_get_raw(&srv_single, "/send/hello.txt").await;
    assert_eq!((s.status, read_body_bytes(s.body).await), (200, b"v1-body".to_vec()));
    let n = inject_get_raw(&srv_single, "/named/hello.txt").await;
    assert_eq!((n.status, read_body_bytes(n.body).await), (200, b"v1-body".to_vec()));
  }
  assert_eq!(single_realpaths.load(Ordering::Relaxed), 1, "warm rooted send_file/NamedFile must not call realpath again");

  // Symlink escape inside symlinked root fails closed
  let s_esc = inject_get_raw(&srv_single, "/send/escape.txt").await;
  assert_eq!(s_esc.status, 403);
  let n_esc = inject_get_raw(&srv_single, "/named/escape.txt").await;
  assert_eq!(n_esc.status, 403);

  // Atomic symlink root swap: current -> v2 immediately invalidates cache and serves v2 with zero delay
  std::os::unix::fs::symlink(&v2, &next_link).unwrap();
  std::fs::rename(&next_link, &current).unwrap();
  let s_v2 = inject_get_raw(&srv_single, "/send/hello.txt").await;
  assert_eq!((s_v2.status, read_body_bytes(s_v2.body).await), (200, b"v2-body".to_vec()));
  assert_eq!(single_realpaths.load(Ordering::Relaxed), 2, "symlink swap must trigger a single re-resolve");
  let n_v2 = inject_get_raw(&srv_single, "/named/hello.txt").await;
  assert_eq!((n_v2.status, read_body_bytes(n_v2.body).await), (200, b"v2-body".to_vec()));
  assert_eq!(single_realpaths.load(Ordering::Relaxed), 2, "warm requests after swap must hit cache again");

  // Deleting the root fails closed immediately on the next request
  std::fs::remove_file(&current).unwrap();
  let s_gone = inject_get_raw(&srv_single, "/send/hello.txt").await;
  assert_eq!(s_gone.status, 404);

  // 3. Shared cache must not leak confinement or provider config across distinct Fs instances
  let fs_limited = Fs::new();
  let _m3 = fs_limited.mount("file:///", Arc::new(LocalFs::new().with_max_read_bytes(2))).unwrap();
  let err = NamedFile::open_with_options(&fs_limited, "hello.txt", SendFileOptions::new().with_root(v1.to_string_lossy().into_owned())).await;
  assert!(err.is_err(), "distinct Fs with max_read_bytes must not bypass its provider via shared cache");
}

#[cfg(all(unix, feature = "static-files"))]
#[tokio::test]
async fn root_cache_invalidates_on_ancestor_dir_rename_symlink_retarget_and_canonical_ancestor_replacement() {
  use cordis_server::static_files::{self, StaticConfig};

  // 1. Ancestor directory rename replaced by symlink (same leaf inode) + ancestor symlink retarget
  let tmp = TempDir::new("root-cache-ancestor-validation");
  let ancestor = tmp.path().join("base dir");
  let ancestor_moved = tmp.path().join("base dir moved");
  let alt_ancestor = tmp.path().join("alt dir");
  let next_link = tmp.path().join("base dir.next");
  let leaf = ancestor.join("sub");
  let alt_leaf = alt_ancestor.join("sub");
  std::fs::create_dir_all(&leaf).unwrap();
  std::fs::create_dir_all(&alt_leaf).unwrap();
  std::fs::write(leaf.join("hello.txt"), b"v1-ancestor").unwrap();
  std::fs::write(alt_leaf.join("hello.txt"), b"v2-ancestor").unwrap();
  let root_str = leaf.to_string_lossy().into_owned();

  let static_realpaths = Arc::new(AtomicUsize::new(0));
  let (ctx_static, srv_static) = in_mem(no_comp_cfg());
  let fs_static = Fs::new();
  let _m1 = fs_static.mount("file:///", Arc::new(CountingLocalFs::new(Arc::clone(&static_realpaths)))).unwrap();
  ctx_static.provide(Arc::new(fs_static)).unwrap();
  static_files::register(&ctx_static, StaticConfig { root: root_str.clone(), fallthrough: false, ..StaticConfig::default() }).unwrap();

  let single_realpaths = Arc::new(AtomicUsize::new(0));
  let (ctx_single, srv_single) = in_mem(no_comp_cfg());
  let fs_single = Fs::new();
  let _m2 = fs_single.mount("file:///", Arc::new(CountingLocalFs::new(Arc::clone(&single_realpaths)))).unwrap();
  let fs_send = fs_single.clone();
  let root_send = root_str.clone();
  let _r_send = srv_single
    .on(&ctx_single, "GET", "/send/*path", move |req, res| {
      let fs_send = fs_send.clone();
      let root_send = root_send.clone();
      async move {
        let rel = req.param("path").unwrap_or("").to_owned();
        res.send_file(&req, &fs_send, &rel, &SendFileOptions::new().with_root(root_send)).await?;
        Ok(())
      }
    })
    .unwrap();
  let fs_named = fs_single.clone();
  let root_named = root_str.clone();
  let _r_named = typed_get(&srv_single, &ctx_single, "/named/*path", move |req: Request| {
    let fs_named = fs_named.clone();
    let root_named = root_named.clone();
    async move {
      let rel = req.param("path").unwrap_or("").to_owned();
      NamedFile::open_for_request(&req, &fs_named, &rel, SendFileOptions::new().with_root(root_named)).await
    }
  });

  // Cold + warm hits suppress redundant realpath calls (including percent-encoded space in ancestor)
  let r0 = inject_get_raw(&srv_static, "/hello.txt").await;
  assert_eq!((r0.status, read_body_bytes(r0.body).await), (200, b"v1-ancestor".to_vec()));
  let s0 = inject_get_raw(&srv_single, "/send/hello.txt").await;
  assert_eq!((s0.status, read_body_bytes(s0.body).await), (200, b"v1-ancestor".to_vec()));
  assert_eq!((static_realpaths.load(Ordering::Relaxed), single_realpaths.load(Ordering::Relaxed)), (1, 1));

  for _ in 0..3 {
    let r = inject_get_raw(&srv_static, "/hello.txt").await;
    assert_eq!((r.status, read_body_bytes(r.body).await), (200, b"v1-ancestor".to_vec()));
    let s = inject_get_raw(&srv_single, "/send/hello.txt").await;
    assert_eq!((s.status, read_body_bytes(s.body).await), (200, b"v1-ancestor".to_vec()));
    let n = inject_get_raw(&srv_single, "/named/hello.txt").await;
    assert_eq!((n.status, read_body_bytes(n.body).await), (200, b"v1-ancestor".to_vec()));
  }
  assert_eq!((static_realpaths.load(Ordering::Relaxed), single_realpaths.load(Ordering::Relaxed)), (1, 1));

  // Rename ancestor directory and replace with symlink pointing to moved dir (leaf inode unchanged!)
  std::fs::rename(&ancestor, &ancestor_moved).unwrap();
  std::os::unix::fs::symlink(&ancestor_moved, &ancestor).unwrap();

  let r_moved = inject_get_raw(&srv_static, "/hello.txt").await;
  assert_eq!((r_moved.status, read_body_bytes(r_moved.body).await), (200, b"v1-ancestor".to_vec()));
  let s_moved = inject_get_raw(&srv_single, "/send/hello.txt").await;
  assert_eq!((s_moved.status, read_body_bytes(s_moved.body).await), (200, b"v1-ancestor".to_vec()));
  let n_moved = inject_get_raw(&srv_single, "/named/hello.txt").await;
  assert_eq!((n_moved.status, read_body_bytes(n_moved.body).await), (200, b"v1-ancestor".to_vec()));
  assert_eq!((static_realpaths.load(Ordering::Relaxed), single_realpaths.load(Ordering::Relaxed)), (2, 2));

  // Warm requests after ancestor rename hit cache again without realpath
  let r_warm = inject_get_raw(&srv_static, "/hello.txt").await;
  assert_eq!((r_warm.status, read_body_bytes(r_warm.body).await), (200, b"v1-ancestor".to_vec()));
  let s_warm = inject_get_raw(&srv_single, "/send/hello.txt").await;
  assert_eq!((s_warm.status, read_body_bytes(s_warm.body).await), (200, b"v1-ancestor".to_vec()));
  assert_eq!((static_realpaths.load(Ordering::Relaxed), single_realpaths.load(Ordering::Relaxed)), (2, 2));

  // Atomic retarget of ancestor symlink to alt_ancestor (detected immediately on next request)
  std::os::unix::fs::symlink(&alt_ancestor, &next_link).unwrap();
  std::fs::rename(&next_link, &ancestor).unwrap();

  let r_retarget = inject_get_raw(&srv_static, "/hello.txt").await;
  assert_eq!((r_retarget.status, read_body_bytes(r_retarget.body).await), (200, b"v2-ancestor".to_vec()));
  let s_retarget = inject_get_raw(&srv_single, "/send/hello.txt").await;
  assert_eq!((s_retarget.status, read_body_bytes(s_retarget.body).await), (200, b"v2-ancestor".to_vec()));
  let n_retarget = inject_get_raw(&srv_single, "/named/hello.txt").await;
  assert_eq!((n_retarget.status, read_body_bytes(n_retarget.body).await), (200, b"v2-ancestor".to_vec()));
  assert_eq!((static_realpaths.load(Ordering::Relaxed), single_realpaths.load(Ordering::Relaxed)), (3, 3));

  // Warm hits after symlink retarget stay at 3
  let r_warm2 = inject_get_raw(&srv_static, "/hello.txt").await;
  assert_eq!((r_warm2.status, read_body_bytes(r_warm2.body).await), (200, b"v2-ancestor".to_vec()));
  let s_warm2 = inject_get_raw(&srv_single, "/send/hello.txt").await;
  assert_eq!((s_warm2.status, read_body_bytes(s_warm2.body).await), (200, b"v2-ancestor".to_vec()));
  assert_eq!((static_realpaths.load(Ordering::Relaxed), single_realpaths.load(Ordering::Relaxed)), (3, 3));

  // 2. Canonical ancestor replacement (raw symlink and leaf inode stay unchanged)
  let real_a = tmp.path().join("real-a");
  let real_a_moved = tmp.path().join("real-a-moved");
  let real_b = tmp.path().join("real-b");
  let canon_link = tmp.path().join("canon-link");
  let real_a_next = tmp.path().join("real-a.next");
  std::fs::create_dir_all(real_a.join("sub")).unwrap();
  std::fs::create_dir_all(real_b.join("sub")).unwrap();
  std::fs::write(real_a.join("sub/hello.txt"), b"canon-a").unwrap();
  std::fs::write(real_b.join("sub/hello.txt"), b"canon-b").unwrap();
  std::os::unix::fs::symlink(&real_a, &canon_link).unwrap();
  let canon_root_str = canon_link.join("sub").to_string_lossy().into_owned();

  let canon_static_rp = Arc::new(AtomicUsize::new(0));
  let (ctx_cs, srv_cs) = in_mem(no_comp_cfg());
  let fs_cs = Fs::new();
  let _mc1 = fs_cs.mount("file:///", Arc::new(CountingLocalFs::new(Arc::clone(&canon_static_rp)))).unwrap();
  ctx_cs.provide(Arc::new(fs_cs)).unwrap();
  static_files::register(&ctx_cs, StaticConfig { root: canon_root_str.clone(), fallthrough: false, ..StaticConfig::default() }).unwrap();

  let canon_single_rp = Arc::new(AtomicUsize::new(0));
  let (ctx_cf, srv_cf) = in_mem(no_comp_cfg());
  let fs_cf = Fs::new();
  let _mc2 = fs_cf.mount("file:///", Arc::new(CountingLocalFs::new(Arc::clone(&canon_single_rp)))).unwrap();
  let fs_cf_send = fs_cf.clone();
  let canon_root_send = canon_root_str.clone();
  let _rc = srv_cf
    .on(&ctx_cf, "GET", "/send/*path", move |req, res| {
      let fs_cf_send = fs_cf_send.clone();
      let canon_root_send = canon_root_send.clone();
      async move {
        let rel = req.param("path").unwrap_or("").to_owned();
        res.send_file(&req, &fs_cf_send, &rel, &SendFileOptions::new().with_root(canon_root_send)).await?;
        Ok(())
      }
    })
    .unwrap();

  // Cold + warm
  let c0 = inject_get_raw(&srv_cs, "/hello.txt").await;
  assert_eq!((c0.status, read_body_bytes(c0.body).await), (200, b"canon-a".to_vec()));
  let cf0 = inject_get_raw(&srv_cf, "/send/hello.txt").await;
  assert_eq!((cf0.status, read_body_bytes(cf0.body).await), (200, b"canon-a".to_vec()));
  assert_eq!((canon_static_rp.load(Ordering::Relaxed), canon_single_rp.load(Ordering::Relaxed)), (1, 1));

  let c_warm = inject_get_raw(&srv_cs, "/hello.txt").await;
  assert_eq!((c_warm.status, read_body_bytes(c_warm.body).await), (200, b"canon-a".to_vec()));
  let cf_warm = inject_get_raw(&srv_cf, "/send/hello.txt").await;
  assert_eq!((cf_warm.status, read_body_bytes(cf_warm.body).await), (200, b"canon-a".to_vec()));
  assert_eq!((canon_static_rp.load(Ordering::Relaxed), canon_single_rp.load(Ordering::Relaxed)), (1, 1));

  // Rename canonical ancestor real-a -> real-a-moved and replace with symlink real-a -> real-a-moved
  std::fs::rename(&real_a, &real_a_moved).unwrap();
  std::os::unix::fs::symlink(&real_a_moved, &real_a).unwrap();

  let c_moved = inject_get_raw(&srv_cs, "/hello.txt").await;
  assert_eq!((c_moved.status, read_body_bytes(c_moved.body).await), (200, b"canon-a".to_vec()));
  let cf_moved = inject_get_raw(&srv_cf, "/send/hello.txt").await;
  assert_eq!((cf_moved.status, read_body_bytes(cf_moved.body).await), (200, b"canon-a".to_vec()));
  assert_eq!((canon_static_rp.load(Ordering::Relaxed), canon_single_rp.load(Ordering::Relaxed)), (2, 2));

  // Warm hit after canonical ancestor replacement
  let c_moved_warm = inject_get_raw(&srv_cs, "/hello.txt").await;
  assert_eq!((c_moved_warm.status, read_body_bytes(c_moved_warm.body).await), (200, b"canon-a".to_vec()));
  let cf_moved_warm = inject_get_raw(&srv_cf, "/send/hello.txt").await;
  assert_eq!((cf_moved_warm.status, read_body_bytes(cf_moved_warm.body).await), (200, b"canon-a".to_vec()));
  assert_eq!((canon_static_rp.load(Ordering::Relaxed), canon_single_rp.load(Ordering::Relaxed)), (2, 2));

  // Atomic retarget of canonical ancestor symlink real-a -> real-b (detected immediately on next request)
  std::os::unix::fs::symlink(&real_b, &real_a_next).unwrap();
  std::fs::rename(&real_a_next, &real_a).unwrap();

  let c_b = inject_get_raw(&srv_cs, "/hello.txt").await;
  assert_eq!((c_b.status, read_body_bytes(c_b.body).await), (200, b"canon-b".to_vec()));
  let cf_b = inject_get_raw(&srv_cf, "/send/hello.txt").await;
  assert_eq!((cf_b.status, read_body_bytes(cf_b.body).await), (200, b"canon-b".to_vec()));
  assert_eq!((canon_static_rp.load(Ordering::Relaxed), canon_single_rp.load(Ordering::Relaxed)), (3, 3));

  let c_b_warm = inject_get_raw(&srv_cs, "/hello.txt").await;
  assert_eq!((c_b_warm.status, read_body_bytes(c_b_warm.body).await), (200, b"canon-b".to_vec()));
  let cf_b_warm = inject_get_raw(&srv_cf, "/send/hello.txt").await;
  assert_eq!((cf_b_warm.status, read_body_bytes(cf_b_warm.body).await), (200, b"canon-b".to_vec()));
  assert_eq!((canon_static_rp.load(Ordering::Relaxed), canon_single_rp.load(Ordering::Relaxed)), (3, 3));

  // 3. Fail-closed eviction when ancestor lstat is denied by FsIntercept
  let restricted_root = url::Url::from_directory_path(&alt_leaf).unwrap();
  let restricted_rp = Arc::new(AtomicUsize::new(0));
  let fs_restricted_base = Fs::new();
  let _mr = fs_restricted_base.mount("file:///", Arc::new(CountingLocalFs::new(Arc::clone(&restricted_rp)))).unwrap();
  let fs_restricted = fs_restricted_base.with_intercept(cordis_fs::FsIntercept::allow(restricted_root.as_str(), cordis_fs::FsPermissionSet::READ)).unwrap();
  let alt_root_str = alt_leaf.to_string_lossy().into_owned();
  // First populate SINGLE_FILE_ROOT_CACHE for alt_leaf via unrestricted fs_single
  let _ = NamedFile::open_with_options(&fs_single, "hello.txt", SendFileOptions::new().with_root(alt_root_str.clone())).await.unwrap();
  // Request via restricted fs fails ancestor lstat -> evicts stale entry & falls back to realpath
  let opened1 = NamedFile::open_with_options(&fs_restricted, "hello.txt", SendFileOptions::new().with_root(alt_root_str.clone())).await.unwrap();
  assert_eq!(opened1.content_length(), Some(b"v2-ancestor".len() as u64));
  let opened2 = NamedFile::open_with_options(&fs_restricted, "hello.txt", SendFileOptions::new().with_root(alt_root_str)).await.unwrap();
  assert_eq!(opened2.content_length(), Some(b"v2-ancestor".len() as u64));
  assert_eq!(restricted_rp.load(Ordering::Relaxed), 2, "unvalidatable ancestor must fail closed through realpath on every request");
}

#[cfg(all(unix, feature = "static-files"))]
#[tokio::test]
async fn per_request_root_validation_skips_realpath_and_detects_symlink_swap_immediately() {
  use cordis_server::static_files::{self, StaticConfig};

  let tmp = TempDir::new("per-request-root-validation");
  let v1 = tmp.path().join("v1");
  let v2 = tmp.path().join("v2");
  let outside = tmp.path().join("outside");
  let current = tmp.path().join("current");
  let next_link = tmp.path().join("current.next");
  std::fs::create_dir_all(&v1).unwrap();
  std::fs::create_dir_all(&v2).unwrap();
  std::fs::create_dir_all(&outside).unwrap();
  std::fs::write(v1.join("a.txt"), b"v1-a").unwrap();
  std::fs::write(v2.join("a.txt"), b"v2-a").unwrap();
  std::fs::write(v2.join("only-v2.txt"), b"v2-only").unwrap();
  std::fs::write(outside.join("secret.txt"), b"secret").unwrap();
  std::os::unix::fs::symlink(outside.join("secret.txt"), v1.join("escape.txt")).unwrap();
  std::os::unix::fs::symlink(&v1, &current).unwrap();
  let cur_str = current.to_string_lossy().into_owned();

  // 1. Static files middleware: warm hits skip realpath while validating ancestors on every request
  let stat_batches = Arc::new(AtomicUsize::new(0));
  let realpaths = Arc::new(AtomicUsize::new(0));
  let (ctx_st, srv_st) = in_mem(no_comp_cfg());
  let fs_st = Fs::new();
  let _m1 = fs_st.mount("file:///", Arc::new(CountingLocalFs::with_stat_batch(Arc::clone(&realpaths), Arc::clone(&stat_batches)))).unwrap();
  ctx_st.provide(Arc::new(fs_st)).unwrap();
  static_files::register(&ctx_st, StaticConfig { root: cur_str.clone(), fallthrough: false, ..StaticConfig::default() }).unwrap();

  let r0 = inject_get_raw(&srv_st, "/a.txt").await;
  assert_eq!((r0.status, read_body_bytes(r0.body).await), (200, b"v1-a".to_vec()));
  assert_eq!((realpaths.load(Ordering::Relaxed), stat_batches.load(Ordering::Relaxed)), (1, 1));

  for _ in 0..8 {
    let r = inject_get_raw(&srv_st, "/a.txt").await;
    assert_eq!((r.status, read_body_bytes(r.body).await), (200, b"v1-a".to_vec()));
  }
  assert_eq!(realpaths.load(Ordering::Relaxed), 1, "warm static hits must not call realpath again");
  assert_eq!(stat_batches.load(Ordering::Relaxed), 9, "every warm static hit must validate cached root ancestors");

  // Symlink escape inside root is still rejected with 403 on every open
  let esc = inject_get_raw(&srv_st, "/escape.txt").await;
  assert_eq!(esc.status, 403);

  // Swap root current -> v2; requesting a path that exists in BOTH v1 and v2 immediately serves v2 with zero delay
  std::os::unix::fs::symlink(&v2, &next_link).unwrap();
  std::fs::rename(&next_link, &current).unwrap();
  let r_v2 = inject_get_raw(&srv_st, "/a.txt").await;
  assert_eq!((r_v2.status, read_body_bytes(r_v2.body).await), (200, b"v2-a".to_vec()));
  assert_eq!(realpaths.load(Ordering::Relaxed), 2, "atomic symlink swap must immediately re-resolve root");
  let r_v2_only = inject_get_raw(&srv_st, "/only-v2.txt").await;
  assert_eq!((r_v2_only.status, read_body_bytes(r_v2_only.body).await), (200, b"v2-only".to_vec()));
  assert_eq!(realpaths.load(Ordering::Relaxed), 2, "warm hit after swap must reuse newly validated root");

  // 2. Shared rooted send_file and NamedFile: warm hits skip realpath, validate per request, and detect swaps immediately
  std::os::unix::fs::symlink(&v1, &next_link).unwrap();
  std::fs::rename(&next_link, &current).unwrap();
  let sf_batches = Arc::new(AtomicUsize::new(0));
  let sf_realpaths = Arc::new(AtomicUsize::new(0));
  let (ctx_sf, srv_sf) = in_mem(no_comp_cfg());
  let fs_sf = Fs::new();
  let _m2 = fs_sf.mount("file:///", Arc::new(CountingLocalFs::with_stat_batch(Arc::clone(&sf_realpaths), Arc::clone(&sf_batches)))).unwrap();
  let fs_send = fs_sf.clone();
  let root_send = cur_str.clone();
  srv_sf
    .on(&ctx_sf, "GET", "/send/*path", move |req, res| {
      let fs_send = fs_send.clone();
      let root_send = root_send.clone();
      async move {
        let rel = req.param("path").unwrap_or("").to_owned();
        res.send_file(&req, &fs_send, &rel, &SendFileOptions::new().with_root(root_send)).await?;
        Ok(())
      }
    })
    .unwrap();
  let fs_named = fs_sf.clone();
  let root_named = cur_str;
  let _r_named = typed_get(&srv_sf, &ctx_sf, "/named/*path", move |req: Request| {
    let fs_named = fs_named.clone();
    let root_named = root_named.clone();
    async move {
      let rel = req.param("path").unwrap_or("").to_owned();
      NamedFile::open_for_request(&req, &fs_named, &rel, SendFileOptions::new().with_root(root_named)).await
    }
  });

  let s0 = inject_get_raw(&srv_sf, "/send/a.txt").await;
  assert_eq!((s0.status, read_body_bytes(s0.body).await), (200, b"v1-a".to_vec()));
  let base_batches = sf_batches.load(Ordering::Relaxed);
  let base_rp = sf_realpaths.load(Ordering::Relaxed);
  for _ in 0..8 {
    let s = inject_get_raw(&srv_sf, "/send/a.txt").await;
    assert_eq!((s.status, read_body_bytes(s.body).await), (200, b"v1-a".to_vec()));
  }
  assert_eq!(sf_realpaths.load(Ordering::Relaxed), base_rp, "warm send_file hits must not call realpath again");
  assert_eq!(sf_batches.load(Ordering::Relaxed), base_batches + 8, "every warm send_file hit must validate cached root ancestors");
  assert_eq!(inject_get_raw(&srv_sf, "/send/escape.txt").await.status, 403);

  // Swap current -> v2; the very next send_file and NamedFile requests must serve v2-a immediately with zero delay
  std::os::unix::fs::symlink(&v2, &next_link).unwrap();
  std::fs::rename(&next_link, &current).unwrap();
  let s_after = inject_get_raw(&srv_sf, "/send/a.txt").await;
  assert_eq!((s_after.status, read_body_bytes(s_after.body).await), (200, b"v2-a".to_vec()));
  assert_eq!(sf_realpaths.load(Ordering::Relaxed), base_rp + 1, "send_file must re-resolve root immediately after symlink swap");
  let n_after = inject_get_raw(&srv_sf, "/named/a.txt").await;
  assert_eq!((n_after.status, read_body_bytes(n_after.body).await), (200, b"v2-a".to_vec()));
  assert_eq!(sf_realpaths.load(Ordering::Relaxed), base_rp + 1, "NamedFile must reuse newly validated root after swap");

  // Swap back v2 -> v1 and verify NamedFile as the very first request after swap also detects immediately
  std::os::unix::fs::symlink(&v1, &next_link).unwrap();
  std::fs::rename(&next_link, &current).unwrap();
  let n_v1 = inject_get_raw(&srv_sf, "/named/a.txt").await;
  assert_eq!((n_v1.status, read_body_bytes(n_v1.body).await), (200, b"v1-a".to_vec()));
  assert_eq!(sf_realpaths.load(Ordering::Relaxed), base_rp + 2, "NamedFile must re-resolve root immediately after symlink swap");
}

#[cfg(feature = "forwarded")]
#[tokio::test]
async fn wave1_proxy_aware_request_accessors_and_ipv6_supernet_trust_proxy() {
  use cordis_server::forwarded::TrustProxyConfig;
  use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

  // 1. Broad IPv6 supernets (::/0, ::/64, ::/80) match IPv4-mapped IPv6 peers and XFF hops
  for cidr in ["::/0", "::/64", "::/80"] {
    let cfg = TrustProxyConfig::Ranges(vec![cidr.into()]);
    let peer_mapped: IpAddr = "::ffff:10.0.0.1".parse().unwrap();
    let resolved = cfg.resolve_client_ip(peer_mapped, Some("203.0.113.9, ::ffff:10.0.0.2"));
    assert_eq!(resolved, IpAddr::V4(Ipv4Addr::new(203, 0, 113, 9)), "trust_proxy={cidr} must trust mapped IPv6 peer and hop");

    // Plain IPv4 peer must NOT match pure IPv6 supernet
    let peer_v4: IpAddr = "10.0.0.1".parse().unwrap();
    assert_eq!(cfg.resolve_client_ip(peer_v4, Some("203.0.113.9")), peer_v4, "trust_proxy={cidr} must not trust plain IPv4 peer");
  }

  // 2. ServerConfig::with_trust_proxy wires client_ip(), ips(), scheme(), is_secure(), host(), hostname()
  use cordis_core::Context;
  use cordis_server::{Server, ServerConfig};
  let ctx = Context::new();
  let cfg = ServerConfig::default().with_trust_proxy(TrustProxyConfig::Ranges(vec!["::/64".into(), "10.0.0.0/8".into()]));
  let srv = Server::new_in_memory(&ctx, cfg).unwrap();
  srv
    .get_async(&ctx, "/inspect", |req, res| async move {
      let body = format!("ip={:?}|ips={:?}|scheme={}|secure={}|host={:?}|hostname={:?}", req.client_ip(), req.ips(), req.scheme(), req.is_secure(), req.host(), req.hostname());
      res.text(body);
      Ok(())
    })
    .unwrap();

  // Trusted IPv4-mapped IPv6 proxy peer honors X-Forwarded-* headers
  let trusted = srv
    .inject(
      Request::get("/inspect")
        .with_remote_ip("::ffff:10.0.0.1".parse().unwrap())
        .with_header("host", "internal.local:8080")
        .with_header("x-forwarded-for", "198.51.100.42, ::ffff:10.0.0.2")
        .with_header("x-forwarded-proto", "https")
        .with_header("x-forwarded-host", "app.example.com:8443"),
    )
    .await;
  assert_eq!(trusted.status, 200);
  let trusted_body = String::from_utf8(read_body_bytes(trusted.body).await).unwrap();
  assert!(trusted_body.contains("ip=Some(198.51.100.42)"), "got: {trusted_body}");
  assert!(trusted_body.contains("ips=[198.51.100.42, 10.0.0.2]"), "got: {trusted_body}");
  assert!(trusted_body.contains("scheme=https|secure=true"), "got: {trusted_body}");
  assert!(trusted_body.contains("host=Some(\"app.example.com:8443\")|hostname=Some(\"app.example.com\")"), "got: {trusted_body}");

  // Untrusted peer ignores spoofed forwarding headers and falls back to peer IP / http / Host
  let untrusted = srv
    .inject(
      Request::get("/inspect")
        .with_remote_ip("203.0.113.7".parse().unwrap())
        .with_header("host", "[2001:db8::1]:9000")
        .with_header("x-forwarded-for", "198.51.100.42")
        .with_header("x-forwarded-proto", "https")
        .with_header("x-forwarded-host", "evil.example.com"),
    )
    .await;
  assert_eq!(untrusted.status, 200);
  let untrusted_body = String::from_utf8(read_body_bytes(untrusted.body).await).unwrap();
  assert!(untrusted_body.contains("ip=Some(203.0.113.7)|ips=[]"), "got: {untrusted_body}");
  assert!(untrusted_body.contains("scheme=http|secure=false"), "got: {untrusted_body}");
  assert!(untrusted_body.contains("host=Some(\"[2001:db8::1]:9000\")|hostname=Some(\"[2001:db8::1]\")"), "got: {untrusted_body}");

  // RFC 7239 Forwarded fallback + invalid X-Forwarded-Host rejection + with_tls(true)
  let rfc = Request::get("/inspect")
    .with_remote_ip(IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3)))
    .with_trust_proxy(TrustProxyConfig::Ranges(vec!["10.0.0.0/8".into()]))
    .with_header("host", "fallback.example:80")
    .with_header("forwarded", "for=\"[2001:db8::9]:443\";proto=https;host=\"edge.example:443\"");
  assert_eq!(rfc.client_ip(), Some(IpAddr::V6("2001:db8::9".parse::<Ipv6Addr>().unwrap())));
  assert_eq!(rfc.scheme(), "https");
  assert!(rfc.is_secure());
  assert_eq!(rfc.host(), Some("edge.example:443"));
  assert_eq!(rfc.hostname(), Some("edge.example"));

  let tls_req = Request::get("/inspect").with_tls(true).with_header("host", "tls.example:443");
  assert_eq!(tls_req.scheme(), "https");
  assert!(tls_req.is_secure());
  assert_eq!(tls_req.hostname(), Some("tls.example"));
}

#[cfg(all(unix, feature = "static-files"))]
#[tokio::test]
async fn wave1_single_file_root_cache_eviction_above_64_roots() {
  use cordis_fs::Fs;
  use cordis_server::{NamedFile, SendFileOptions};

  let tmp = TempDir::new("single-file-root-cache-evict");
  let realpaths = Arc::new(AtomicUsize::new(0));
  let fs = Fs::new();
  let _m = fs.mount("file:///", Arc::new(CountingLocalFs::new(Arc::clone(&realpaths)))).unwrap();

  let mut roots = Vec::with_capacity(70);
  for i in 0..70 {
    let dir = tmp.path().join(format!("root-{i:03}"));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("f.txt"), format!("payload-{i}")).unwrap();
    roots.push(dir.to_string_lossy().into_owned());
  }

  // Fill past SINGLE_FILE_ROOT_CACHE_MAX (64) to trigger O(1) FIFO eviction
  for (i, root) in roots.iter().enumerate() {
    let nf = NamedFile::open_with_options(&fs, "f.txt", SendFileOptions::new().with_root(root.clone())).await.unwrap();
    assert_eq!(nf.content_length(), Some(format!("payload-{i}").len() as u64));
  }
  assert_eq!(realpaths.load(Ordering::Relaxed), 70, "each distinct root resolves once on cold miss");

  // Recent roots near the tail of the 64-entry FIFO remain cached and hit without realpath
  let rp_before_warm = realpaths.load(Ordering::Relaxed);
  for (i, root) in roots.iter().enumerate().skip(54) {
    let nf = NamedFile::open_with_options(&fs, "f.txt", SendFileOptions::new().with_root(root.clone())).await.unwrap();
    assert_eq!(nf.content_length(), Some(format!("payload-{i}").len() as u64));
  }
  assert_eq!(realpaths.load(Ordering::Relaxed), rp_before_warm, "recent roots within cache capacity must hit bounded FIFO cache");

  // Re-opening evicted early roots (0..6) must trigger fresh realpath and resolve cleanly
  for (i, root) in roots.iter().take(6).enumerate() {
    let nf = NamedFile::open_with_options(&fs, "f.txt", SendFileOptions::new().with_root(root.clone())).await.unwrap();
    assert_eq!(nf.content_length(), Some(format!("payload-{i}").len() as u64));
  }
  assert_eq!(realpaths.load(Ordering::Relaxed), rp_before_warm + 6, "evicted early roots must re-resolve on miss");
}

#[cfg(feature = "forwarded")]
#[tokio::test]
async fn rtl_forwarded_headers_resist_leftmost_spoofing_and_handle_rfc7239() {
  use cordis_server::forwarded::TrustProxyConfig;
  use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

  let proxy_peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
  let client_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9));
  let untrusted_peer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));

  // 1. Spoofed leftmost X-Forwarded-Proto & X-Forwarded-Host behind appending single proxy
  for tp in [TrustProxyConfig::Hops(1), TrustProxyConfig::Ranges(vec!["10.0.0.0/8".into()])] {
    let req = Request::get("/inspect")
      .with_remote_ip(proxy_peer)
      .with_trust_proxy(tp.clone())
      .with_header("host", "fallback.local")
      .with_header("x-forwarded-for", "1.2.3.4, 198.51.100.9")
      .with_header("x-forwarded-proto", "https, http")
      .with_header("x-forwarded-host", "evil.example, app.example");
    assert_eq!(req.client_ip(), Some(client_ip), "tp={tp:?}");
    assert_eq!(req.scheme(), "http", "tp={tp:?} must ignore spoofed leftmost proto");
    assert!(!req.is_secure(), "tp={tp:?}");
    assert_eq!(req.host(), Some("app.example"), "tp={tp:?} must ignore spoofed leftmost host");
  }

  // All(true) without XFF still trusts only 1 hop (direct peer) for proto/host
  let all_no_xff = Request::get("/inspect")
    .with_remote_ip(proxy_peer)
    .with_trust_proxy(TrustProxyConfig::All(true))
    .with_header("host", "fallback.local")
    .with_header("x-forwarded-proto", "https, http")
    .with_header("x-forwarded-host", "evil.example, app.example");
  assert_eq!(all_no_xff.scheme(), "http");
  assert_eq!(all_no_xff.host(), Some("app.example"));

  // Invalid or empty trusted rightmost X-Forwarded-Host/Proto must fall back rather than leak spoofed leftmost
  let bad_trusted = Request::get("/inspect")
    .with_remote_ip(proxy_peer)
    .with_trust_proxy(TrustProxyConfig::Hops(1))
    .with_header("host", "fallback.local")
    .with_header("x-forwarded-proto", "https, ")
    .with_header("x-forwarded-host", "evil.example, bad host!!");
  assert_eq!(bad_trusted.scheme(), "http");
  assert_eq!(bad_trusted.host(), Some("fallback.local"));

  // 2. Multiple header lines walked right-to-left (last line to first)
  let multi_line = Request::get("/inspect")
    .with_remote_ip(proxy_peer)
    .with_trust_proxy(TrustProxyConfig::Hops(1))
    .with_header("host", "fallback.local")
    .with_append_header("x-forwarded-for", "1.2.3.4")
    .with_append_header("x-forwarded-for", "198.51.100.9")
    .with_append_header("x-forwarded-proto", "https")
    .with_append_header("x-forwarded-proto", "http")
    .with_append_header("x-forwarded-host", "evil.example")
    .with_append_header("x-forwarded-host", "app.example");
  assert_eq!(multi_line.client_ip(), Some(client_ip));
  assert_eq!(multi_line.scheme(), "http");
  assert_eq!(multi_line.host(), Some("app.example"));

  // Multiple RFC 7239 Forwarded lines
  let multi_fwd = Request::get("/inspect")
    .with_remote_ip(proxy_peer)
    .with_trust_proxy(TrustProxyConfig::Ranges(vec!["10.0.0.0/8".into()]))
    .with_header("host", "fallback.local")
    .with_append_header("forwarded", "for=1.2.3.4;proto=https;host=evil.example")
    .with_append_header("forwarded", "for=198.51.100.9;proto=http;host=app.example");
  assert_eq!(multi_fwd.client_ip(), Some(client_ip));
  assert_eq!(multi_fwd.scheme(), "http");
  assert_eq!(multi_fwd.host(), Some("app.example"));

  // 3. Multi-hop trusted proxy chains (Edge 10.0.0.2 -> Internal 10.0.0.1)
  for tp in [TrustProxyConfig::Hops(2), TrustProxyConfig::Ranges(vec!["10.0.0.0/8".into()])] {
    let two_hop = Request::get("/inspect")
      .with_remote_ip(proxy_peer)
      .with_trust_proxy(tp.clone())
      .with_header("host", "internal.local")
      .with_header("x-forwarded-for", "1.2.3.4, 198.51.100.9, 10.0.0.2")
      .with_header("x-forwarded-proto", "http, https, http")
      .with_header("x-forwarded-host", "evil.example, app.example, internal.local");
    assert_eq!(two_hop.client_ip(), Some(client_ip), "tp={tp:?}");
    assert_eq!(two_hop.ips(), vec![client_ip, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))], "tp={tp:?}");
    assert_eq!(two_hop.scheme(), "https", "tp={tp:?} must pick edge proxy proto");
    assert_eq!(two_hop.host(), Some("app.example"), "tp={tp:?} must pick edge proxy host");
  }

  // 4. RFC 7239 Forwarded with missing or invalid leftmost for=
  for tp in [TrustProxyConfig::Hops(1), TrustProxyConfig::Hops(2), TrustProxyConfig::Ranges(vec!["10.0.0.0/8".into()]), TrustProxyConfig::All(true)] {
    let missing_for = Request::get("/inspect")
      .with_remote_ip(proxy_peer)
      .with_trust_proxy(tp.clone())
      .with_header("host", "fallback.local")
      .with_header("forwarded", "proto=https, for=198.51.100.9;proto=http;host=app.example");
    assert_eq!(missing_for.client_ip(), Some(client_ip), "tp={tp:?}");
    assert_eq!(missing_for.scheme(), "http", "tp={tp:?}");
    assert_eq!(missing_for.host(), Some("app.example"), "tp={tp:?}");
  }

  // RFC 7239 multi-hop with obfuscated leftmost for= stops right-to-left at invalid token
  let obf_fwd = Request::get("/inspect")
    .with_remote_ip(proxy_peer)
    .with_trust_proxy(TrustProxyConfig::Ranges(vec!["10.0.0.0/8".into()]))
    .with_header("host", "fallback.local")
    .with_header("forwarded", "for=_hidden;proto=http;host=evil.example, for=\"[2001:db8::9]:443\";proto=https;host=\"edge.example:443\", for=10.0.0.2;proto=http;host=internal.local");
  assert_eq!(obf_fwd.client_ip(), Some(IpAddr::V6("2001:db8::9".parse::<Ipv6Addr>().unwrap())));
  assert_eq!(obf_fwd.scheme(), "https");
  assert_eq!(obf_fwd.host(), Some("edge.example:443"));

  // 5. Untrusted peer ignores all forwarded headers
  let untrusted = Request::get("/inspect")
    .with_remote_ip(untrusted_peer)
    .with_trust_proxy(TrustProxyConfig::Ranges(vec!["10.0.0.0/8".into()]))
    .with_header("host", "real.example")
    .with_header("forwarded", "for=198.51.100.9;proto=https;host=evil.example");
  assert_eq!(untrusted.client_ip(), Some(untrusted_peer));
  assert_eq!(untrusted.scheme(), "http");
  assert_eq!(untrusted.host(), Some("real.example"));
}

#[cfg(feature = "forwarded")]
#[test]
fn rfc7239_forwarded_quote_aware_commas_semicolons_escapes_and_unclosed_quotes() {
  use cordis_server::forwarded::TrustProxyConfig;
  use std::net::{IpAddr, Ipv4Addr};

  let proxy_peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
  let client_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 42));
  let tp_hops1 = TrustProxyConfig::Hops(1);
  let tp_ranges = TrustProxyConfig::Ranges(vec!["10.0.0.0/8".into()]);

  // 1. Quoted commas, quoted semicolons, and embedded key=value pairs inside quoted-string must not split hops or params
  for tp in [tp_hops1.clone(), tp_ranges.clone()] {
    let req = Request::get("/inspect")
      .with_remote_ip(proxy_peer)
      .with_trust_proxy(tp.clone())
      .with_header("host", "fallback.local")
      .with_header("forwarded", "by=\"edge,1;for=1.2.3.4;proto=http;host=evil.example\";for=\"198.51.100.42\";proto=https;host=\"app.example:8443\"");
    assert_eq!(req.client_ip(), Some(client_ip), "tp={tp:?}");
    assert_eq!(req.scheme(), "https", "tp={tp:?}");
    assert_eq!(req.host(), Some("app.example:8443"), "tp={tp:?}");
  }

  // 2. Escaped quotes (\") inside a quoted-string do not terminate the quoted-string prematurely
  let escaped_quote = Request::get("/inspect")
    .with_remote_ip(proxy_peer)
    .with_trust_proxy(tp_ranges.clone())
    .with_header("host", "fallback.local")
    .with_header("forwarded", "note=\"a\\\"b,for=9.9.9.9;proto=http\";for=198.51.100.42;proto=https;host=\"secure.example\"");
  assert_eq!(escaped_quote.client_ip(), Some(client_ip));
  assert_eq!(escaped_quote.scheme(), "https");
  assert_eq!(escaped_quote.host(), Some("secure.example"));

  // 3. Escaped backslash immediately before closing quote (\\") closes the quoted-string cleanly,
  // and escaped Forwarded host values (with port / IPv6) are unescaped, validated, and cached in LazyRequestData
  let escaped_backslash = Request::get("/inspect")
    .with_remote_ip(proxy_peer)
    .with_trust_proxy(tp_ranges.clone())
    .with_header("host", "fallback.local")
    .with_header("forwarded", "by=\"proxy\\\\\";for=198.51.100.42;proto=\"http\\s\";host=\"edge\\.example:8443\"");
  assert_eq!(escaped_backslash.client_ip(), Some(client_ip));
  assert_eq!(escaped_backslash.scheme(), "https");
  assert_eq!(escaped_backslash.host(), Some("edge.example:8443"));
  assert_eq!(escaped_backslash.host(), Some("edge.example:8443"));
  assert_eq!(escaped_backslash.hostname(), Some("edge.example"));

  // Escaped IPv6 literal host with port
  let escaped_v6 = Request::get("/inspect")
    .with_remote_ip(proxy_peer)
    .with_trust_proxy(tp_ranges.clone())
    .with_header("host", "fallback.local")
    .with_header("forwarded", "for=198.51.100.42;proto=https;host=\"\\[2001:db8::9\\]:443\"");
  assert_eq!(escaped_v6.host(), Some("[2001:db8::9]:443"));
  assert_eq!(escaped_v6.hostname(), Some("[2001:db8::9]"));

  // Invalid escaped Forwarded hosts fail is_valid_http_host without caching and fall back to raw Host
  for bad_host in ["\"bad\\ host\"", "\"evil.example\\/path\"", "\"bad\\:port\""] {
    let req = Request::get("/inspect")
      .with_remote_ip(proxy_peer)
      .with_trust_proxy(tp_ranges.clone())
      .with_header("host", "fallback.local")
      .with_header("forwarded", format!("for=198.51.100.42;host={bad_host}"));
    assert_eq!(req.host(), Some("fallback.local"), "bad_host={bad_host}");
    assert_eq!(req.hostname(), Some("fallback.local"), "bad_host={bad_host}");
  }

  // Cache invalidation on with_header, with_headers, with_remote_ip, with_trust_proxy, and clone isolation
  let mut_base = escaped_backslash.clone();
  assert_eq!(mut_base.host(), Some("edge.example:8443"));
  let updated_hdr = mut_base.clone().with_header("forwarded", "for=198.51.100.42;host=\"next\\.example:9443\"");
  assert_eq!(updated_hdr.host(), Some("next.example:9443"));
  assert_eq!(updated_hdr.hostname(), Some("next.example"));
  let mut extra_hdrs = cordis_server::Headers::new();
  extra_hdrs.set("forwarded", "for=198.51.100.42;host=\"batch\\.example:7443\"");
  let updated_hdrs = mut_base.clone().with_headers(extra_hdrs);
  assert_eq!(updated_hdrs.host(), Some("batch.example:7443"));
  let untrusted_ip = mut_base.clone().with_remote_ip(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7)));
  assert_eq!(untrusted_ip.host(), Some("fallback.local"));
  let disabled_tp = mut_base.clone().with_trust_proxy(TrustProxyConfig::None);
  assert_eq!(disabled_tp.host(), Some("fallback.local"));
  assert_eq!(escaped_backslash.host(), Some("edge.example:8443"));

  // 4. Multi-hop chain where the earlier hop has quoted commas/semicolons
  let multi_quoted = Request::get("/inspect")
    .with_remote_ip(proxy_peer)
    .with_trust_proxy(tp_ranges.clone())
    .with_header("host", "fallback.local")
    .with_header("forwarded", "for=198.51.100.42;note=\"x,y;for=5.5.5.5\";proto=https;host=\"public.example\", by=\"gw,2\";for=10.0.0.2;proto=http;host=\"internal.local\"");
  assert_eq!(multi_quoted.client_ip(), Some(client_ip));
  assert_eq!(multi_quoted.ips(), vec![client_ip, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))]);
  assert_eq!(multi_quoted.scheme(), "https");
  assert_eq!(multi_quoted.host(), Some("public.example"));

  // 5. Unclosed quotes fail closed without panicking and stop right-to-left traversal
  for malformed in ["for=\"198.51.100.42;proto=https;host=evil.example", "for=198.51.100.42;by=\"unclosed", "for=198.51.100.42, for=\"unclosed"] {
    let req = Request::get("/inspect").with_remote_ip(proxy_peer).with_trust_proxy(tp_ranges.clone()).with_header("host", "fallback.local").with_header("forwarded", malformed);
    assert_eq!(req.client_ip(), Some(proxy_peer), "malformed={malformed:?}");
    assert_eq!(req.scheme(), "http", "malformed={malformed:?}");
    assert_eq!(req.host(), Some("fallback.local"), "malformed={malformed:?}");
  }

  // Trailing characters after a closing quote reject that parameter value cleanly
  let trailing = Request::get("/inspect")
    .with_remote_ip(proxy_peer)
    .with_trust_proxy(tp_ranges)
    .with_header("host", "fallback.local")
    .with_header("forwarded", "for=\"198.51.100.42\"trailing;host=\"evil.example\"trailing;proto=\"https\"trailing");
  assert_eq!(trailing.client_ip(), Some(proxy_peer));
  assert_eq!(trailing.scheme(), "http");
  assert_eq!(trailing.host(), Some("fallback.local"));
}

#[cfg(all(feature = "forwarded", feature = "rate-limit"))]
#[tokio::test]
async fn rate_limit_client_ip_extractor_matches_request_client_ip_for_rfc7239_forwarded() {
  use cordis_core::Context;
  use cordis_server::forwarded::TrustProxyConfig;
  use cordis_server::middleware::rate_limit::{self, ClientIpKeyExtractor, KeyExtractor, RateLimitConfig};
  use cordis_server::{RouteOptionValue, RouteOptions, Server, ServerConfig};
  use std::net::{IpAddr, Ipv4Addr};

  // Verify additive RouteOptionValue From impls
  let opts = RouteOptions::new().with_meta("enabled", true).with_meta("retries", 3_i64).with_meta("tag", String::from("rl"));
  assert_eq!(opts.metadata.get("enabled"), Some(&RouteOptionValue::Bool(true)));
  assert_eq!(opts.metadata.get("retries"), Some(&RouteOptionValue::Int(3)));
  assert_eq!(opts.metadata.get("tag"), Some(&RouteOptionValue::String("rl".into())));

  let proxy_peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
  let untrusted_peer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 7));
  let tp = TrustProxyConfig::Ranges(vec!["10.0.0.0/8".into()]);
  let extractor = ClientIpKeyExtractor::new(&tp);

  // Parity checks between ClientIpKeyExtractor::extract and Request::client_ip
  let cases = [
    Request::get("/rl").with_remote_ip(proxy_peer).with_trust_proxy(tp.clone()).with_header("forwarded", "proto=https, for=198.51.100.9;proto=http;host=app.example"),
    Request::get("/rl")
      .with_remote_ip(proxy_peer)
      .with_trust_proxy(tp.clone())
      .with_append_header("forwarded", "for=1.2.3.4;proto=https")
      .with_append_header("forwarded", "for=\"[2001:db8::9]:443\", for=10.0.0.2"),
    Request::get("/rl").with_remote_ip(untrusted_peer).with_trust_proxy(tp.clone()).with_header("forwarded", "for=198.51.100.9"),
    Request::get("/rl").with_remote_ip("::ffff:203.0.113.7".parse().unwrap()).with_trust_proxy(TrustProxyConfig::None).with_header("forwarded", "for=198.51.100.9"),
  ];
  for (i, req) in cases.iter().enumerate() {
    let ext = if i == 3 { ClientIpKeyExtractor::new(&TrustProxyConfig::None) } else { extractor.clone() };
    assert_eq!(ext.extract(req), req.client_ip(), "case {i}: extractor must match Request::client_ip");
  }

  // End-to-end rate_limit::register with RFC 7239 Forwarded-only requests behind trusted proxy
  let ctx = Context::new();
  let server = Server::new_in_memory(&ctx, ServerConfig::default().with_trust_proxy(tp.clone())).unwrap();
  let _rl = rate_limit::register(&ctx, RateLimitConfig { max: 2, window_ms: 60_000, trust_proxy: tp, ..RateLimitConfig::default() }).unwrap();
  let _r = get_sync(&server, &ctx, "/rl", |_req, res| {
    res.text("ok");
    Ok(())
  });

  // Client A: spoofed leftmost for= changes each request, but rightmost trusted for=198.51.100.10 is rate-limited
  for (attempt, spoof) in ["proto=https", "for=1.1.1.1", "for=2.2.2.2"].into_iter().enumerate() {
    let req = Request::get("/rl").with_remote_ip(proxy_peer).with_header("forwarded", format!("{spoof}, for=198.51.100.10;proto=http"));
    let resp = server.inject(req).await;
    assert_eq!(resp.status, if attempt < 2 { 200 } else { 429 }, "attempt {attempt} for client A");
  }

  // Client B behind the same proxy peer still gets its own quota (not throttled by proxy peer IP)
  let req_b = Request::get("/rl").with_remote_ip(proxy_peer).with_header("forwarded", "for=198.51.100.20;proto=https");
  assert_eq!(server.inject(req_b).await.status, 200);
}

#[cfg(all(unix, feature = "static-files"))]
#[tokio::test(start_paused = true)]
async fn single_file_root_cache_isolates_distinct_fs_instances_and_remounts() {
  use cordis_fs::MemoryFs;

  let tmp = TempDir::new("single-file-root-cache-identity");
  let target_a = tmp.path().join("target_a");
  let link = tmp.path().join("link");
  std::fs::create_dir_all(&target_a).unwrap();
  std::fs::write(target_a.join("hello.txt"), b"from-local-target-a").unwrap();
  std::os::unix::fs::symlink(&target_a, &link).unwrap();

  let link_str = link.to_string_lossy().into_owned();
  let link_url = url::Url::from_directory_path(&link).unwrap();

  // 1. Two distinct Fs instances serving the exact same root URL within the 500 ms TTL
  //    must never share SINGLE_FILE_ROOT_CACHE entries.
  let fs_local = Fs::new();
  let _m_local = fs_local.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let fs_mem = Fs::new();
  let _m_mem = fs_mem.mount("file:///", Arc::new(MemoryFs::new())).unwrap();
  fs_mem.mkdir_all(&link_url).await.unwrap();
  fs_mem.write_file(link_url.join("hello.txt").unwrap(), "from-memory-fs").await.unwrap();

  assert_ne!(fs_local.cache_identity().0, fs_mem.cache_identity().0, "distinct Fs instances must have distinct instance_ids");

  let (ctx, srv) = in_mem(no_comp_cfg());
  let fs_l = fs_local.clone();
  let root_l = link_str.clone();
  let _r_l = srv
    .on(&ctx, "GET", "/local/*path", move |req, res| {
      let fs_l = fs_l.clone();
      let root_l = root_l.clone();
      async move {
        let rel = req.param("path").unwrap_or("").to_owned();
        res.send_file(&req, &fs_l, &rel, &SendFileOptions::new().with_root(root_l)).await?;
        Ok(())
      }
    })
    .unwrap();

  let fs_m = fs_mem.clone();
  let root_m = link_str.clone();
  let _r_m = srv
    .on(&ctx, "GET", "/mem/*path", move |req, res| {
      let fs_m = fs_m.clone();
      let root_m = root_m.clone();
      async move {
        let rel = req.param("path").unwrap_or("").to_owned();
        res.send_file(&req, &fs_m, &rel, &SendFileOptions::new().with_root(root_m)).await?;
        Ok(())
      }
    })
    .unwrap();

  let fs_m_nf = fs_mem.clone();
  let root_m_nf = link_str.clone();
  let _r_m_nf = typed_get(&srv, &ctx, "/mem-named/*path", move |req: Request| {
    let fs_m_nf = fs_m_nf.clone();
    let root_m_nf = root_m_nf.clone();
    async move {
      let rel = req.param("path").unwrap_or("").to_owned();
      NamedFile::open_for_request(&req, &fs_m_nf, &rel, SendFileOptions::new().with_root(root_m_nf)).await
    }
  });

  // Warm SINGLE_FILE_ROOT_CACHE with fs_local (resolves `link` -> `target_a`).
  let r_local = inject_get_raw(&srv, "/local/hello.txt").await;
  assert_eq!((r_local.status, read_body_bytes(r_local.body).await), (200, b"from-local-target-a".to_vec()));

  // Immediately query fs_mem for the same root URL within the 500 ms TTL (no clock advance).
  // Must resolve against fs_mem and serve "from-memory-fs", not reuse fs_local's `target_a`.
  let r_mem = inject_get_raw(&srv, "/mem/hello.txt").await;
  assert_eq!((r_mem.status, read_body_bytes(r_mem.body).await), (200, b"from-memory-fs".to_vec()));
  let r_nf_mem = inject_get_raw(&srv, "/mem-named/hello.txt").await;
  assert_eq!((r_nf_mem.status, read_body_bytes(r_nf_mem.body).await), (200, b"from-memory-fs".to_vec()));

  // 2. Remounting a single Fs instance bumps mount_generation and immediately invalidates
  //    cached single-file roots within the 500 ms TTL.
  let fs_remount = Fs::new();
  let id_initial = fs_remount.cache_identity();
  let mount_v1 = fs_remount.mount("file:///", Arc::new(LocalFs::new())).unwrap();
  let id_v1 = fs_remount.cache_identity();
  assert_eq!(id_v1.0, id_initial.0);
  assert!(id_v1.1 > id_initial.1, "mount() must increment mount_generation");

  // Cloned handle shares identical cache_identity().
  assert_eq!(fs_remount.clone().cache_identity(), id_v1);

  let (ctx_rm, srv_rm) = in_mem(no_comp_cfg());
  let fs_rm_h = fs_remount.clone();
  let root_rm = link_str.clone();
  let _r_rm = srv_rm
    .on(&ctx_rm, "GET", "/rm/*path", move |req, res| {
      let fs_rm_h = fs_rm_h.clone();
      let root_rm = root_rm.clone();
      async move {
        let rel = req.param("path").unwrap_or("").to_owned();
        res.send_file(&req, &fs_rm_h, &rel, &SendFileOptions::new().with_root(root_rm)).await?;
        Ok(())
      }
    })
    .unwrap();

  let r_v1 = inject_get_raw(&srv_rm, "/rm/hello.txt").await;
  assert_eq!((r_v1.status, read_body_bytes(r_v1.body).await), (200, b"from-local-target-a".to_vec()));

  // Unmount LocalFs and mount MemoryFs at the same prefix within the 500 ms TTL.
  drop(mount_v1);
  let id_unmounted = fs_remount.cache_identity();
  assert!(id_unmounted.1 > id_v1.1, "unmounting must increment mount_generation");

  let _mount_v2 = fs_remount.mount("file:///", Arc::new(MemoryFs::new())).unwrap();
  let id_v2 = fs_remount.cache_identity();
  assert!(id_v2.1 > id_unmounted.1, "remounting must increment mount_generation");
  fs_remount.mkdir_all(&link_url).await.unwrap();
  fs_remount.write_file(link_url.join("hello.txt").unwrap(), "from-remounted-memory").await.unwrap();

  let r_v2 = inject_get_raw(&srv_rm, "/rm/hello.txt").await;
  assert_eq!((r_v2.status, read_body_bytes(r_v2.body).await), (200, b"from-remounted-memory".to_vec()));
}

#[cfg(all(unix, feature = "static-files"))]
#[tokio::test(start_paused = true)]
async fn static_files_root_cache_invalidates_immediately_on_remount() {
  use cordis_fs::MemoryFs;
  use cordis_server::static_files::{self, StaticConfig};

  let tmp = TempDir::new("static-files-root-cache-remount");
  let target_a = tmp.path().join("target_a");
  let link = tmp.path().join("link");
  std::fs::create_dir_all(&target_a).unwrap();
  std::fs::write(target_a.join("hello.txt"), b"from-local-target-a").unwrap();
  std::os::unix::fs::symlink(&target_a, &link).unwrap();

  let link_str = link.to_string_lossy().into_owned();
  let link_url = url::Url::from_directory_path(&link).unwrap();
  let target_a_url = url::Url::from_directory_path(&target_a).unwrap();

  let fs = Fs::new();
  let mount_v1 = fs.mount("file:///", Arc::new(LocalFs::new())).unwrap();

  let (ctx, srv) = in_mem(no_comp_cfg());
  ctx.provide(Arc::new(fs.clone())).unwrap();
  static_files::register(&ctx, StaticConfig { root: link_str, fallthrough: false, ..StaticConfig::default() }).unwrap();

  // Warm StaticFiles RootCache with LocalFs (resolves `link` -> `target_a`).
  let r_v1 = inject_get_raw(&srv, "/hello.txt").await;
  assert_eq!((r_v1.status, read_body_bytes(r_v1.body).await), (200, b"from-local-target-a".to_vec()));

  // Unmount LocalFs and mount MemoryFs at the same prefix within the 500 ms TTL (no clock advance).
  // Populate both `target_a/hello.txt` (the old resolved root) and `link/hello.txt` (the new root)
  // so reusing the stale cached confined root would silently serve `stale-target-a`.
  drop(mount_v1);
  let mount_v2 = fs.mount("file:///", Arc::new(MemoryFs::new())).unwrap();
  fs.mkdir_all(&target_a_url).await.unwrap();
  fs.write_file(target_a_url.join("hello.txt").unwrap(), "stale-target-a").await.unwrap();
  fs.mkdir_all(&link_url).await.unwrap();
  fs.write_file(link_url.join("hello.txt").unwrap(), "from-remounted-memory-v2").await.unwrap();

  let r_v2 = inject_get_raw(&srv, "/hello.txt").await;
  assert_eq!((r_v2.status, read_body_bytes(r_v2.body).await), (200, b"from-remounted-memory-v2".to_vec()));

  // Remount again to a fresh MemoryFs containing only `link/hello.txt` within the 500 ms TTL.
  drop(mount_v2);
  let _mount_v3 = fs.mount("file:///", Arc::new(MemoryFs::new())).unwrap();
  fs.mkdir_all(&link_url).await.unwrap();
  fs.write_file(link_url.join("hello.txt").unwrap(), "from-remounted-memory-v3").await.unwrap();

  let r_v3 = inject_get_raw(&srv, "/hello.txt").await;
  assert_eq!((r_v3.status, read_body_bytes(r_v3.body).await), (200, b"from-remounted-memory-v3".to_vec()));
}

#[cfg(all(unix, feature = "static-files"))]
#[tokio::test]
async fn single_file_root_cache_isolates_policies_and_reuses_confined_root() {
  use cordis_fs::{FsIntercept, FsPermissionSet};
  use std::sync::atomic::{AtomicUsize, Ordering};

  struct RealpathCountingLocalFs {
    inner: LocalFs,
    realpath_calls: Arc<AtomicUsize>,
  }
  impl cordis_fs::FsProvider for RealpathCountingLocalFs {
    fn capabilities(&self) -> cordis_fs::Capabilities {
      self.inner.capabilities()
    }
    fn supported_ops(&self) -> cordis_fs::SupportedOps {
      self.inner.supported_ops()
    }
    fn realpath(&self, url: url::Url, ctx: &cordis_fs::OpContext) -> cordis_fs::BoxFuture<'_, cordis_fs::FsResult<cordis_fs::RealpathResult>> {
      self.realpath_calls.fetch_add(1, Ordering::Relaxed);
      self.inner.realpath(url, ctx)
    }
    fn stat(&self, url: url::Url, follow: bool, ctx: &cordis_fs::OpContext) -> cordis_fs::BoxFuture<'_, cordis_fs::FsResult<cordis_fs::Stats>> {
      self.inner.stat(url, follow, ctx)
    }
    fn read(&self, url: url::Url, opts: cordis_fs::ReadOptions, ctx: &cordis_fs::OpContext) -> cordis_fs::BoxFuture<'_, cordis_fs::FsResult<cordis_fs::ReadResult>> {
      self.inner.read(url, opts, ctx)
    }
    fn resolve_and_stat(&self, url: url::Url, follow: bool, ctx: &cordis_fs::OpContext) -> cordis_fs::BoxFuture<'_, cordis_fs::FsResult<cordis_fs::ResolveAndStatResult>> {
      self.inner.resolve_and_stat(url, follow, ctx)
    }
    fn resolve_and_stat_batch(
      &self, urls: &[url::Url], opts: cordis_fs::StatOptions, ctx: &cordis_fs::OpContext,
    ) -> cordis_fs::BoxFuture<'_, Vec<cordis_fs::FsResult<cordis_fs::ResolveAndStatResult>>> {
      self.inner.resolve_and_stat_batch(urls, opts, ctx)
    }
    fn resolve_and_open_batch(
      &self, urls: &[url::Url], opts: cordis_fs::StatOptions, inline_limit: usize, ctx: &cordis_fs::OpContext,
    ) -> cordis_fs::BoxFuture<'_, Vec<cordis_fs::FsResult<cordis_fs::ResolveAndOpenResult>>> {
      self.inner.resolve_and_open_batch(urls, opts, inline_limit, ctx)
    }
  }

  let tmp = TempDir::new("single-file-root-cache-policy");
  let root_dir = tmp.path().join("root");
  let sub_a = root_dir.join("sub_a");
  let sub_b = root_dir.join("sub_b");
  std::fs::create_dir_all(&sub_a).unwrap();
  std::fs::create_dir_all(&sub_b).unwrap();
  std::fs::write(sub_a.join("secret.txt"), b"only-a").unwrap();
  std::fs::write(sub_b.join("secret.txt"), b"only-b").unwrap();

  let rp_calls = Arc::new(AtomicUsize::new(0));
  let fs_base = Fs::new();
  let _m = fs_base.mount("file:///", Arc::new(RealpathCountingLocalFs { inner: LocalFs::new(), realpath_calls: Arc::clone(&rp_calls) })).unwrap();

  let sub_a_url = url::Url::from_directory_path(&sub_a).unwrap();
  let sub_b_url = url::Url::from_directory_path(&sub_b).unwrap();
  let fs_all_read = fs_base.with_intercept(FsIntercept::allow("file:///", FsPermissionSet::READ)).unwrap();
  let fs_only_a = fs_base.with_intercept(FsIntercept::allow(sub_a_url.as_str(), FsPermissionSet::READ)).unwrap();
  let fs_only_b = fs_base.with_intercept(FsIntercept::allow(sub_b_url.as_str(), FsPermissionSet::READ)).unwrap();

  // Monotonic policy_id semantics (0 for unrestricted, strictly increasing non-zero for compiled policies).
  assert_eq!(fs_base.policy_id(), 0);
  assert_eq!(fs_base.clone().policy_id(), 0);
  assert!(fs_all_read.policy_id() > 0);
  assert_eq!(fs_all_read.clone().policy_id(), fs_all_read.policy_id());
  assert!(fs_only_a.policy_id() > fs_all_read.policy_id());
  assert!(fs_only_b.policy_id() > fs_only_a.policy_id());
  let transient_id = {
    let transient = fs_base.with_intercept(FsIntercept::allow("file:///", FsPermissionSet::READ)).unwrap();
    transient.policy_id()
  };
  let after_drop = fs_base.with_intercept(FsIntercept::allow("file:///", FsPermissionSet::READ)).unwrap();
  assert!(after_drop.policy_id() > transient_id, "policy_id must remain monotonic after drop");

  // All handles share one FsInner cache_identity().
  assert_eq!(fs_base.cache_identity(), fs_all_read.cache_identity());
  assert_eq!(fs_base.cache_identity(), fs_only_a.cache_identity());
  assert_eq!(fs_base.cache_identity(), fs_only_b.cache_identity());

  let root_str = root_dir.to_string_lossy().into_owned();

  // Warm cache with unrestricted fs_base (policy_id == 0): 1 realpath call, then cached hit.
  let f1 = NamedFile::open_with_options(&fs_base, "sub_a/secret.txt", SendFileOptions::new().with_root(root_str.clone())).await.unwrap();
  assert_eq!(f1.content_length(), Some(b"only-a".len() as u64));
  let f2 = NamedFile::open_with_options(&fs_base, "sub_b/secret.txt", SendFileOptions::new().with_root(root_str.clone())).await.unwrap();
  assert_eq!(f2.content_length(), Some(b"only-b".len() as u64));
  assert_eq!(rp_calls.load(Ordering::Relaxed), 1, "unrestricted cache hit must reuse ConfinedRoot without realpath");

  // Scoped fs_all_read (policy_id > 0) uses its own cache slot, caches once, and reuses on hit.
  let f3 = NamedFile::open_with_options(&fs_all_read, "sub_a/secret.txt", SendFileOptions::new().with_root(root_str.clone())).await.unwrap();
  assert_eq!(f3.content_length(), Some(b"only-a".len() as u64));
  let f4 = NamedFile::open_with_options(&fs_all_read, "sub_b/secret.txt", SendFileOptions::new().with_root(root_str.clone())).await.unwrap();
  assert_eq!(f4.content_length(), Some(b"only-b".len() as u64));
  assert_eq!(rp_calls.load(Ordering::Relaxed), 2, "scoped fs_all_read must not share policy_id 0 slot, then hit its own slot");

  // Scoped fs_only_a and fs_only_b share FsInner with fs_base but must never inherit fs_base's cached ConfinedRoot.
  assert!(NamedFile::open_with_options(&fs_only_a, "sub_b/secret.txt", SendFileOptions::new().with_root(root_str.clone())).await.is_err());
  assert!(NamedFile::open_with_options(&fs_only_b, "sub_a/secret.txt", SendFileOptions::new().with_root(root_str.clone())).await.is_err());

  // URL roots with missing or duplicate trailing slashes normalize in place and cache cleanly.
  let root_url = url::Url::from_directory_path(&root_dir).unwrap();
  let url_no_slash = root_url.as_str().trim_end_matches('/').to_owned();
  let url_double_slash = format!("{url_no_slash}//");
  let before_url = rp_calls.load(Ordering::Relaxed);
  let _ = NamedFile::open_with_options(&fs_base, "sub_a/secret.txt", SendFileOptions::new().with_root(url_no_slash.clone())).await.unwrap();
  let _ = NamedFile::open_with_options(&fs_base, "sub_b/secret.txt", SendFileOptions::new().with_root(url_no_slash)).await.unwrap();
  assert_eq!(rp_calls.load(Ordering::Relaxed), before_url + 1, "URL root without trailing slash must cache cleanly");
  let _ = NamedFile::open_with_options(&fs_base, "sub_a/secret.txt", SendFileOptions::new().with_root(url_double_slash.clone())).await.unwrap();
  let _ = NamedFile::open_with_options(&fs_base, "sub_b/secret.txt", SendFileOptions::new().with_root(url_double_slash)).await.unwrap();
  assert_eq!(rp_calls.load(Ordering::Relaxed), before_url + 2, "URL root with duplicate trailing slashes must cache cleanly");

  // Relative opts.root resolves via current_dir() before cache lookup.
  let rel_file = NamedFile::open_with_options(&fs_base, "lib.rs", SendFileOptions::new().with_root("src")).await.unwrap();
  assert!(rel_file.content_length().unwrap_or(0) > 0);
}

#[cfg(all(unix, feature = "static-files"))]
struct WatchedCountingLocalFs {
  inner: LocalFs,
  realpath_calls: Arc<AtomicUsize>,
  stat_batch_calls: Arc<AtomicUsize>,
}

#[cfg(all(unix, feature = "static-files"))]
impl WatchedCountingLocalFs {
  fn new(realpath_calls: Arc<AtomicUsize>, stat_batch_calls: Arc<AtomicUsize>) -> Self {
    Self { inner: LocalFs::new(), realpath_calls, stat_batch_calls }
  }
}

#[cfg(all(unix, feature = "static-files"))]
impl cordis_fs::FsProvider for WatchedCountingLocalFs {
  fn capabilities(&self) -> cordis_fs::Capabilities {
    self.inner.capabilities()
  }
  fn supported_ops(&self) -> cordis_fs::SupportedOps {
    self.inner.supported_ops()
  }
  fn realpath(&self, url: url::Url, ctx: &cordis_fs::OpContext) -> cordis_fs::BoxFuture<'_, cordis_fs::FsResult<cordis_fs::RealpathResult>> {
    self.realpath_calls.fetch_add(1, Ordering::Relaxed);
    self.inner.realpath(url, ctx)
  }
  fn rename(&self, src: url::Url, dst: url::Url, ctx: &cordis_fs::OpContext) -> cordis_fs::BoxFuture<'_, cordis_fs::FsResult<()>> {
    self.inner.rename(src, dst, ctx)
  }
  fn stat(&self, url: url::Url, follow: bool, ctx: &cordis_fs::OpContext) -> cordis_fs::BoxFuture<'_, cordis_fs::FsResult<cordis_fs::Stats>> {
    self.inner.stat(url, follow, ctx)
  }
  fn read(&self, url: url::Url, opts: cordis_fs::ReadOptions, ctx: &cordis_fs::OpContext) -> cordis_fs::BoxFuture<'_, cordis_fs::FsResult<cordis_fs::ReadResult>> {
    self.inner.read(url, opts, ctx)
  }
  fn resolve_and_stat(&self, url: url::Url, follow: bool, ctx: &cordis_fs::OpContext) -> cordis_fs::BoxFuture<'_, cordis_fs::FsResult<cordis_fs::ResolveAndStatResult>> {
    self.inner.resolve_and_stat(url, follow, ctx)
  }
  fn resolve_and_stat_batch(&self, urls: &[url::Url], opts: cordis_fs::StatOptions, ctx: &cordis_fs::OpContext) -> cordis_fs::BoxFuture<'_, Vec<cordis_fs::FsResult<cordis_fs::ResolveAndStatResult>>> {
    self.stat_batch_calls.fetch_add(1, Ordering::Relaxed);
    self.inner.resolve_and_stat_batch(urls, opts, ctx)
  }
  fn resolve_and_open_batch(
    &self, urls: &[url::Url], opts: cordis_fs::StatOptions, inline_limit: usize, ctx: &cordis_fs::OpContext,
  ) -> cordis_fs::BoxFuture<'_, Vec<cordis_fs::FsResult<cordis_fs::ResolveAndOpenResult>>> {
    self.inner.resolve_and_open_batch(urls, opts, inline_limit, ctx)
  }
  fn watch_root(&self, url: &url::Url, ctx: &cordis_fs::OpContext) -> cordis_fs::BoxFuture<'_, Option<cordis_fs::WatchedRoot>> {
    self.inner.watch_root(url, ctx)
  }
}

#[cfg(all(unix, feature = "static-files"))]
#[tokio::test]
async fn watched_root_reuse_skips_ancestor_stat_batches_and_invalidates_on_symlink_swap() {
  use cordis_server::static_files::{self, StaticConfig};

  let tmp = TempDir::new("watched-root-zero-lstat");
  let canon_base = std::fs::canonicalize(tmp.path()).unwrap();
  let parent = canon_base.join("parent");
  let parent_moved = canon_base.join("parent_moved");
  let alt_parent = canon_base.join("alt_parent");
  let outside = canon_base.join("outside");
  let site = parent.join("site");
  let alt_site = alt_parent.join("site");
  std::fs::create_dir_all(&site).unwrap();
  std::fs::create_dir_all(&alt_site).unwrap();
  std::fs::create_dir_all(&outside).unwrap();
  std::fs::write(site.join("a.txt"), b"v1-watched").unwrap();
  std::fs::write(alt_site.join("a.txt"), b"v2-swapped").unwrap();
  std::fs::write(outside.join("secret.txt"), b"secret").unwrap();
  std::os::unix::fs::symlink(outside.join("secret.txt"), site.join("escape.txt")).unwrap();
  let root_str = site.to_string_lossy().into_owned();

  // 1. Static files middleware (ConfinedRootCache) + NamedFile (SINGLE_FILE_ROOT_CACHE) on watched LocalFs
  let static_rp = Arc::new(AtomicUsize::new(0));
  let static_sb = Arc::new(AtomicUsize::new(0));
  let (ctx_st, srv_st) = in_mem(no_comp_cfg());
  let fs_st = Fs::new();
  let _m1 = fs_st.mount("file:///", Arc::new(WatchedCountingLocalFs::new(Arc::clone(&static_rp), Arc::clone(&static_sb)))).unwrap();
  ctx_st.provide(Arc::new(fs_st.clone())).unwrap();
  static_files::register(&ctx_st, StaticConfig { root: root_str.clone(), fallthrough: false, ..StaticConfig::default() }).unwrap();

  let r0 = inject_get_raw(&srv_st, "/a.txt").await;
  assert_eq!((r0.status, read_body_bytes(r0.body).await), (200, b"v1-watched".to_vec()));
  assert_eq!((static_rp.load(Ordering::Relaxed), static_sb.load(Ordering::Relaxed)), (1, 0), "watched LocalFs root must not run resolve_and_stat_batch");

  for _ in 0..10 {
    let r = inject_get_raw(&srv_st, "/a.txt").await;
    assert_eq!((r.status, read_body_bytes(r.body).await), (200, b"v1-watched".to_vec()));
  }
  assert_eq!(static_rp.load(Ordering::Relaxed), 1, "steady-state watched static hits must not re-run realpath");
  assert_eq!(static_sb.load(Ordering::Relaxed), 0, "steady-state watched static hits must execute zero ancestor lstat batches");

  // NamedFile sharing the same watched LocalFs also executes zero ancestor lstat batches
  let nf0 = NamedFile::open_with_options(&fs_st, "a.txt", SendFileOptions::new().with_root(root_str.clone())).await.unwrap();
  assert_eq!(nf0.content_length(), Some(b"v1-watched".len() as u64));
  let rp_after_nf0 = static_rp.load(Ordering::Relaxed);
  for _ in 0..10 {
    let nf = NamedFile::open_with_options(&fs_st, "a.txt", SendFileOptions::new().with_root(root_str.clone())).await.unwrap();
    assert_eq!(nf.content_length(), Some(b"v1-watched".len() as u64));
  }
  assert_eq!(static_rp.load(Ordering::Relaxed), rp_after_nf0, "steady-state watched NamedFile hits must reuse cached root");
  assert_eq!(static_sb.load(Ordering::Relaxed), 0, "steady-state watched NamedFile hits must execute zero ancestor lstat batches");

  // Symlink escape inside watched root still fails closed with 403
  assert_eq!(inject_get_raw(&srv_st, "/escape.txt").await.status, 403);

  // Mutating ancestor via Fs::rename triggers RootCache::invalidate_path synchronously; symlink swap forces immediate re-resolution
  fs_st.rename(url::Url::from_directory_path(&parent).unwrap(), url::Url::from_directory_path(&parent_moved).unwrap()).await.unwrap();
  std::os::unix::fs::symlink(&alt_parent, &parent).unwrap();

  let r_swapped = inject_get_raw(&srv_st, "/a.txt").await;
  assert_eq!((r_swapped.status, read_body_bytes(r_swapped.body).await), (200, b"v2-swapped".to_vec()));
  assert_eq!(static_rp.load(Ordering::Relaxed), rp_after_nf0 + 1, "ancestor rename + symlink swap must force immediate root re-resolution");

  let nf_swapped = NamedFile::open_with_options(&fs_st, "a.txt", SendFileOptions::new().with_root(root_str)).await.unwrap();
  assert_eq!(nf_swapped.content_length(), Some(b"v2-swapped".len() as u64));
  assert_eq!(static_rp.load(Ordering::Relaxed), rp_after_nf0 + 2, "NamedFile must also re-resolve immediately after RootCache::invalidate_path");
}

#[cfg(all(unix, feature = "static-files"))]
#[tokio::test]
async fn shared_root_cache_lru_eviction_and_recency_promotion() {
  let tmp = TempDir::new("shared-root-lru-eviction");
  let canon_base = std::fs::canonicalize(tmp.path()).unwrap();
  let mut roots = Vec::with_capacity(67);
  for i in 0..67usize {
    let dir = canon_base.join(format!("r_{i:02}"));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("f.txt"), format!("body-{i}")).unwrap();
    roots.push(dir.to_string_lossy().into_owned());
  }

  let rp = Arc::new(AtomicUsize::new(0));
  let sb = Arc::new(AtomicUsize::new(0));
  let fs = Fs::new();
  let _m = fs.mount("file:///", Arc::new(WatchedCountingLocalFs::new(Arc::clone(&rp), Arc::clone(&sb)))).unwrap();

  // Warm r_00 (hot) and r_01 (cold).
  let _ = NamedFile::open_with_options(&fs, "f.txt", SendFileOptions::new().with_root(roots[0].clone())).await.unwrap();
  let _ = NamedFile::open_with_options(&fs, "f.txt", SendFileOptions::new().with_root(roots[1].clone())).await.unwrap();
  assert_eq!(rp.load(Ordering::Relaxed), 2);

  // Insert 65 additional roots while touching r_00 on every iteration:
  // - Under LRU, r_00 stays at the MRU tail and never misses (0 extra realpaths).
  // - r_01 is untouched across >64 insertions (exceeding SINGLE_FILE_ROOT_CACHE_MAX=64), so it MUST be evicted.
  for r in &roots[2..67] {
    let _ = NamedFile::open_with_options(&fs, "f.txt", SendFileOptions::new().with_root(r.clone())).await.unwrap();
    let before_hot = rp.load(Ordering::Relaxed);
    let _ = NamedFile::open_with_options(&fs, "f.txt", SendFileOptions::new().with_root(roots[0].clone())).await.unwrap();
    assert_eq!(rp.load(Ordering::Relaxed), before_hot, "frequently touched r_00 must stay cached via LRU promotion");
  }
  assert_eq!(rp.load(Ordering::Relaxed), 67);

  // r_01 was evicted -> must re-resolve via realpath (miss).
  let _ = NamedFile::open_with_options(&fs, "f.txt", SendFileOptions::new().with_root(roots[1].clone())).await.unwrap();
  assert_eq!(rp.load(Ordering::Relaxed), 68, "untouched LRU entry r_01 must be evicted once >64 other roots are inserted");
}

#[cfg(feature = "static-files")]
#[tokio::test]
async fn static_custom_error_pages_emit_custom_headers_without_overriding_content_headers() {
  let body_404 = b"<h1>Custom 404</h1>";
  let body_403 = b"<h1>Custom 403</h1>";
  let app = StaticApp::no_comp("static-error-page-headers", &[("errors/404.html", body_404), ("errors/403.html", body_403), (".hidden.txt", b"secret")], |c| {
    c.fallthrough = false;
    c.dotfiles = cordis_server::static_files::DotfilesPolicy::Deny;
    c.error_pages.insert(404, "errors/404.html".into());
    c.error_pages.insert(403, "errors/403.html".into());
    c.headers.insert("content-security-policy".into(), "default-src 'self'".into());
    c.headers.insert("x-content-type-options".into(), "nosniff".into());
    c.headers.insert("x-custom-error".into(), "applied".into());
    c.headers.insert("content-type".into(), "text/plain".into());
    c.headers.insert("content-length".into(), "999999".into());
  })
  .await;

  for (path, expected_status, expected_body) in [("/missing.html", 404u16, body_404.as_slice()), ("/.hidden.txt", 403u16, body_403.as_slice())] {
    let resp = send_get(&app.server, path).await;
    assert_eq!(resp.status, expected_status, "unexpected status for {path}");
    assert_eq!(resp.body.as_slice(), expected_body, "unexpected body for {path}");
    assert_eq!(resp.header("content-security-policy").as_deref(), Some("default-src 'self'"));
    assert_eq!(resp.header("x-content-type-options").as_deref(), Some("nosniff"));
    assert_eq!(resp.header("x-custom-error").as_deref(), Some("applied"));
    assert_eq!(resp.header("content-type").as_deref(), Some("text/html; charset=utf-8"));
    assert_eq!(resp.header("content-length").as_deref(), Some(expected_body.len().to_string().as_str()));
  }

  app.dispose().await;
}
