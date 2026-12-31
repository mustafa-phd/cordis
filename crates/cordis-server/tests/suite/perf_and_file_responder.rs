use crate::common::{get_sync, hdrs, in_mem, inject_get_raw, inject_raw, no_comp_cfg, on_route_check};
use cordis_server::sse::{SseEvent, SseKeepAlive};
use cordis_server::{BodyLimit, ContentDisposition, DispositionType, FinalizedBody, HttpResponseData, Request, RouteNext, RouteOptions, RoutePath, ServerError, async_middleware};
use futures_util::StreamExt;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;

#[cfg(feature = "static-files")]
use crate::common::typed_get;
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

#[cfg(all(unix, feature = "static-files"))]
struct CountingLocalFs {
  inner: LocalFs,
  realpath_calls: Arc<AtomicUsize>,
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
  let _m1 = fs_static.mount("file:///", Arc::new(CountingLocalFs { inner: LocalFs::new(), realpath_calls: Arc::clone(&static_realpaths) })).unwrap();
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
  let _m2 = fs_single.mount("file:///", Arc::new(CountingLocalFs { inner: LocalFs::new(), realpath_calls: Arc::clone(&single_realpaths) })).unwrap();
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

  // Atomic symlink root swap: current -> v2 invalidates cache and serves v2
  std::os::unix::fs::symlink(&v2, &next_link).unwrap();
  std::fs::rename(&next_link, &current).unwrap();
  let s_v2 = inject_get_raw(&srv_single, "/send/hello.txt").await;
  assert_eq!((s_v2.status, read_body_bytes(s_v2.body).await), (200, b"v2-body".to_vec()));
  assert_eq!(single_realpaths.load(Ordering::Relaxed), 2, "symlink swap must trigger a single re-resolve");
  let n_v2 = inject_get_raw(&srv_single, "/named/hello.txt").await;
  assert_eq!((n_v2.status, read_body_bytes(n_v2.body).await), (200, b"v2-body".to_vec()));
  assert_eq!(single_realpaths.load(Ordering::Relaxed), 2, "warm requests after swap must hit cache again");

  // Deleting the root fails closed
  std::fs::remove_file(&current).unwrap();
  let s_gone = inject_get_raw(&srv_single, "/send/hello.txt").await;
  assert_eq!(s_gone.status, 404);

  // 3. Shared cache must not leak confinement or provider config across distinct Fs instances
  let fs_limited = Fs::new();
  let _m3 = fs_limited.mount("file:///", Arc::new(LocalFs::new().with_max_read_bytes(2))).unwrap();
  let err = NamedFile::open_with_options(&fs_limited, "hello.txt", SendFileOptions::new().with_root(v1.to_string_lossy().into_owned())).await;
  assert!(err.is_err(), "distinct Fs with max_read_bytes must not bypass its provider via shared cache");
}
