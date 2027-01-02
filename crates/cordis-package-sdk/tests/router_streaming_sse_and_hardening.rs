use cordis_package_sdk::wasi_cloud::secrets::{SecretValue, SecretsError};
use cordis_package_sdk::wasi_http::{
  AppendHeaders, Body, EVENT_STREAM_CONTENT_TYPE, Event, Extension, HTML_CONTENT_TYPE, Headers, Html, HttpError, HttpHeaders, IncomingBodyStream, IntoResponse, IntoResponseParts, Method, Redirect,
  Request, Response, ResponseParts, ResponseWriter, Router, Sse, StreamingHttpHandler, StreamingRequest, dispatch_streaming_handler,
};

#[derive(Clone)]
struct SuperSecretInternalAuthContext;

#[test]
fn extension_missing_500_does_not_leak_rust_type_path() {
  let mut router = Router::new();
  router.get_typed("/secret", |_ctx: Extension<SuperSecretInternalAuthContext>| "ok");

  let resp = router.handle(Request::get("/secret"));
  assert_eq!(resp.status, 500);
  let body = resp.body_text().unwrap();
  assert_eq!(body, "missing request extension");
  assert!(!body.contains("SuperSecretInternalAuthContext"), "type name leaked: {body}");
  assert!(!body.contains("::"), "module path leaked: {body}");
}

#[test]
fn secret_value_into_utf8_string_validates_before_taking_bytes() {
  let s = SecretValue::String(String::from("token-123"));
  assert_eq!(s.into_utf8_string().unwrap(), "token-123");

  let valid_bin = SecretValue::Binary(b"utf8-secret".to_vec());
  assert_eq!(valid_bin.into_utf8_string().unwrap(), "utf8-secret");

  let invalid_bin = SecretValue::Binary(vec![0xFF, 0xFE, 0x80]);
  let err = invalid_bin.into_utf8_string().unwrap_err();
  assert!(matches!(err, SecretsError::Other(ref m) if m.contains("not valid UTF-8")), "unexpected error: {err:?}");
}

#[test]
fn sse_event_formatting_multiline_and_injection_sanitization() {
  let empty = Event::new();
  assert_eq!(empty.to_sse_string(), "");

  let ev = Event::new().comment("keep-alive\nline2").id("evt-1\r\n\0injected").event("update\r\ndata: evil").retry(2500).data("first\r\nsecond\nthird");
  let formatted = ev.to_sse_string();
  assert_eq!(formatted, ":keep-alive\n:line2\nevent: updatedata: evil\nretry: 2500\ndata: first\ndata: second\ndata: third\n\n");
  assert_eq!(format!("{ev}"), formatted);

  let crlf_id = Event::new().id("evt-1\r\n2").data("ok");
  assert_eq!(crlf_id.to_sse_string(), "id: evt-12\ndata: ok\n\n");

  let nul_only_id = Event::new().id("bad\0id");
  assert_eq!(nul_only_id.to_sse_string(), "");

  let empty_data = Event::new().data("");
  assert_eq!(empty_data.to_sse_string(), "data: \n\n");
}

#[cfg(feature = "json")]
#[test]
fn sse_event_json_data_formatting() {
  #[derive(cordis_package_sdk::Serialize)]
  struct Payload {
    count: u32,
  }
  let ev = Event::new().event("tick").json_data(&Payload { count: 42 }).unwrap();
  assert_eq!(ev.to_sse_string(), "event: tick\ndata: {\"count\":42}\n\n");
}

#[test]
fn sse_buffered_into_response_and_error_handling() {
  let resp = Sse::from_events([Event::new().event("a").data("1"), Event::new().data("2")]).header("x-stream", "yes").into_response();
  assert_eq!(resp.status, 200);
  assert_eq!(resp.header_value("content-type"), Some(EVENT_STREAM_CONTENT_TYPE));
  assert_eq!(resp.header_value("cache-control"), Some("no-cache"));
  assert_eq!(resp.header_value("x-stream"), Some("yes"));
  assert_eq!(resp.body_text().unwrap(), "event: a\ndata: 1\n\ndata: 2\n\n");

  let err_resp = Sse::stream(|_sse| Err(HttpError::Other(String::from("boom")))).into_response();
  assert_eq!(err_resp.status, 500);
}

#[test]
fn router_streaming_sse_and_body_dispatch() {
  let mut router = Router::with_state(String::from("v1"));
  router
    .get("/health", |_req, _params| "ok")
    .get_streaming("/chunks/:name", |mut req, params, writer| {
      let body = req.body.read_to_end(1024)?;
      let mut out = writer.start(200, HttpHeaders::from_pairs([("content-type", "text/plain; charset=utf-8")]))?;
      out.write_str("hello ")?;
      out.write_str(params.get("name").unwrap_or("anon"))?;
      if !body.is_empty() {
        out.write_str(":")?;
        out.write_chunk(&body)?;
      }
      out.finish()
    })
    .sse_with_state("/events/:topic", |_req, params, state, mut sse| {
      let topic = params.get("topic").unwrap_or("all");
      sse.send_comment("connected")?;
      sse.send(&Event::new().id("1").event(topic).data(format!("state={state}")))?;
      sse.send_data("done")?;
      sse.finish()
    })
    .route_body(Method::Get, "/body/stream", |_req, _params| {
      Response::streaming(200, |out| {
        out.write_str("part-1|")?;
        out.write_str("part-2")
      })
      .header("content-type", "text/plain; charset=utf-8")
    })
    .route_body(Method::Get, "/body/sse", |_req, _params| Sse::from_events([Event::new().data("from-body")]).header("x-via", "body"))
    .route_body(Method::Get, "/body/bytes", |_req, _params| Response { status: 200, headers: HttpHeaders::new(), body: Body::from_text("static-body"), trailers: None });

  // Streaming route with params via dispatch_streaming.
  let chunked = router.dispatch_streaming(Request::get("/chunks/alice").body("hi")).unwrap();
  assert_eq!(chunked.status, 200);
  assert_eq!(chunked.body_text().unwrap(), "hello alice:hi");

  // SSE route with state and path param.
  let sse = router.dispatch_streaming(Request::get("/events/news")).unwrap();
  assert_eq!(sse.status, 200);
  assert_eq!(sse.header_value("content-type"), Some(EVENT_STREAM_CONTENT_TYPE));
  assert_eq!(sse.header_value("cache-control"), Some("no-cache"));
  assert_eq!(sse.body_text().unwrap(), ":connected\n\nid: 1\nevent: news\ndata: state=v1\n\ndata: done\n\n");

  // HEAD on SSE route suppresses body automatically while preserving headers.
  let head_sse = router.dispatch_streaming(Request::head("/events/news")).unwrap();
  assert_eq!(head_sse.status, 200);
  assert_eq!(head_sse.header_value("content-type"), Some(EVENT_STREAM_CONTENT_TYPE));
  assert!(head_sse.body.is_empty());

  // Body::Stream, Sse -> Response<Body>, and Body::Bytes via route_body.
  let body_stream = router.dispatch_streaming(Request::get("/body/stream")).unwrap();
  assert_eq!((body_stream.status, body_stream.body_text().unwrap()), (200, "part-1|part-2"));

  let body_sse = router.dispatch_streaming(Request::get("/body/sse")).unwrap();
  assert_eq!(body_sse.status, 200);
  assert_eq!(body_sse.header_value("x-via"), Some("body"));
  assert_eq!(body_sse.body_text().unwrap(), "data: from-body\n\n");

  let body_bytes = router.dispatch_streaming(Request::get("/body/bytes")).unwrap();
  assert_eq!((body_bytes.status, body_bytes.body_text().unwrap()), (200, "static-body"));

  // Buffered route still dispatches cleanly via dispatch_streaming.
  let health = router.dispatch_streaming(Request::get("/health")).unwrap();
  assert_eq!((health.status, health.body_text().unwrap()), (200, "ok"));

  // 405 Method Not Allowed includes Allow header for streaming routes.
  let mna = router.dispatch_streaming(Request::post("/events/news")).unwrap();
  assert_eq!(mna.status, 405);
  assert_eq!(mna.header_value("allow"), Some("GET, HEAD"));

  // 404 Not Found and bad path normalization.
  assert_eq!(router.dispatch_streaming(Request::get("/missing")).unwrap().status, 404);
  assert_eq!(router.dispatch_streaming(Request::get("/../escape")).unwrap().status, 400);

  // Native Router::handle also executes streaming routes in memory.
  let via_handle = router.handle(Request::get("/events/alerts"));
  assert_eq!(via_handle.status, 200);
  assert!(via_handle.body_text().unwrap().contains("event: alerts"));
}

#[test]
fn router_streaming_nest_merge_and_body_limit() {
  let mut sub = Router::new();
  sub.sse("/feed", |_req, _params, mut sse| {
    sse.send_data("nested-event")?;
    sse.finish()
  });

  let mut root = Router::new();
  root.max_request_body_bytes(4).post("/echo", |req, _params| req.body).nest("/api/v1", sub).fallback(|_req| (404, "custom-404"));

  let nested = root.dispatch_streaming(Request::get("/api/v1/feed")).unwrap();
  assert_eq!(nested.status, 200);
  assert_eq!(nested.body_text().unwrap(), "data: nested-event\n\n");

  let small = root.dispatch_streaming(Request::post("/echo").body("1234")).unwrap();
  assert_eq!((small.status, small.body_text().unwrap()), (200, "1234"));

  let too_big = root.dispatch_streaming(Request::post("/echo").body("12345")).unwrap();
  assert_eq!(too_big.status, 413);

  let fb = root.dispatch_streaming(Request::get("/unknown")).unwrap();
  assert_eq!((fb.status, fb.body_text().unwrap()), (404, "custom-404"));
}

#[test]
fn sse_bare_cr_and_mixed_line_endings_prevent_frame_injection() {
  let data_bare_cr = Event::new().data("safe\revent: evil\rdata: spoofed").to_sse_string();
  assert!(!data_bare_cr.contains('\r'), "raw CR leaked: {data_bare_cr:?}");
  assert_eq!(data_bare_cr, "data: safe\ndata: event: evil\ndata: data: spoofed\n\n");

  let data_double_cr = Event::new().data("a\r\revent: evil\rdata: b").to_sse_string();
  assert!(!data_double_cr.contains('\r'), "raw CR leaked: {data_double_cr:?}");
  assert_eq!(data_double_cr, "data: a\ndata: \ndata: event: evil\ndata: data: b\n\n");

  let data_mixed = Event::new().data("l1\r\nl2\nl3\rl4\n\rl5\r").to_sse_string();
  assert!(!data_mixed.contains('\r'), "raw CR leaked: {data_mixed:?}");
  assert_eq!(data_mixed, "data: l1\ndata: l2\ndata: l3\ndata: l4\ndata: \ndata: l5\ndata: \n\n");

  let data_utf8 = Event::new().data("héllo\r🌍\r\n世界\nend").to_sse_string();
  assert!(!data_utf8.contains('\r'), "raw CR leaked: {data_utf8:?}");
  assert_eq!(data_utf8, "data: héllo\ndata: 🌍\ndata: 世界\ndata: end\n\n");

  let comment_bare_cr = Event::new().comment("keep-alive\revent: evil\rdata: spoofed").to_sse_string();
  assert!(!comment_bare_cr.contains('\r'), "raw CR leaked: {comment_bare_cr:?}");
  assert_eq!(comment_bare_cr, ":keep-alive\n:event: evil\n:data: spoofed\n\n");

  let comment_mixed = Event::new().comment("c1\r\nc2\nc3\r\rc4").to_sse_string();
  assert!(!comment_mixed.contains('\r'), "raw CR leaked: {comment_mixed:?}");
  assert_eq!(comment_mixed, ":c1\n:c2\n:c3\n:\n:c4\n\n");

  let single_line = Event::new().id("id-1\r\0bad").event("msg\rdata: evil").data("ok\rnext").to_sse_string();
  assert!(!single_line.contains('\r'), "raw CR leaked: {single_line:?}");
  assert!(!single_line.contains('\0'), "raw NUL leaked: {single_line:?}");
  assert_eq!(single_line, "event: msgdata: evil\ndata: ok\ndata: next\n\n");
}

#[test]
fn router_streaming_and_sse_with_middleware_pass_through_and_short_circuit() {
  use std::cell::Cell;
  use std::rc::Rc;

  #[derive(Clone)]
  struct RequestTag(&'static str);

  let stream_calls = Rc::new(Cell::new(0usize));
  let sse_calls = Rc::new(Cell::new(0usize));
  let override_calls = Rc::new(Cell::new(0usize));

  let mut router = Router::with_state(String::from("v2"));
  router
    .middleware(|mut req, next| {
      if req.header_value("x-deny").is_some() {
        return Response::unauthorized("denied").header("x-blocked", "yes");
      }
      req.headers.append("x-req-mw", "global");
      req.extensions_mut().insert(RequestTag("mw-tag"));
      next.run(req).header("x-resp-global", "ok")
    })
    .middleware_for("/api", |mut req, next| {
      req.headers.append("x-req-scoped", "api");
      next.run(req).header("x-resp-scoped", "yes")
    })
    .middleware_for("/override", |req, next| {
      let _ = next.run(req);
      Response::forbidden("post-blocked")
    })
    .post_streaming("/api/chunks/:name", {
      let calls = Rc::clone(&stream_calls);
      move |mut req, params, writer| {
        calls.set(calls.get() + 1);
        let body = req.body.read_to_end(1024)?;
        let mw = req.header_value("x-req-mw").unwrap_or("missing");
        let scoped = req.header_value("x-req-scoped").unwrap_or("missing");
        let tag = req.extensions().get::<RequestTag>().map_or("none", |t| t.0);
        let mut out = writer.start(200, HttpHeaders::from_pairs([("content-type", "text/plain; charset=utf-8"), ("x-handler", "stream")]))?;
        out.write_str(params.get("name").unwrap_or("anon"))?;
        out.write_str("|")?;
        out.write_str(mw)?;
        out.write_str("|")?;
        out.write_str(scoped)?;
        out.write_str("|")?;
        out.write_str(tag)?;
        out.write_str("|")?;
        out.write_chunk(&body)?;
        out.finish()
      }
    })
    .sse_with_state("/api/events/:topic", {
      let calls = Rc::clone(&sse_calls);
      move |req, params, state, mut sse| {
        calls.set(calls.get() + 1);
        let topic = params.get("topic").unwrap_or("all");
        let mw = req.header_value("x-req-mw").unwrap_or("missing");
        let scoped = req.header_value("x-req-scoped").unwrap_or("missing");
        sse.send(&Event::new().event(topic).data(format!("{state}:{mw}:{scoped}")))?;
        sse.finish()
      }
    })
    .route_body(Method::Get, "/api/body-sse", |_req, _params| Sse::from_events([Event::new().data("body-event")]).header("x-via", "body"))
    .get_streaming("/override/stream", {
      let calls = Rc::clone(&override_calls);
      move |_req, _params, writer| {
        calls.set(calls.get() + 1);
        let mut out = writer.start(200, HttpHeaders::new())?;
        out.write_str("should-not-run")?;
        out.finish()
      }
    })
    .get("/api/buffered", |req, _params| format!("buf:{}", req.header_value("x-req-mw").unwrap_or("")));

  // Pass-through streaming route with stacked global + scoped middleware.
  let stream_resp = router.dispatch_streaming(Request::post("/api/chunks/bob").body("payload")).unwrap();
  assert_eq!(stream_resp.status, 200);
  assert_eq!(stream_resp.header_value("x-handler"), Some("stream"));
  assert_eq!(stream_resp.header_value("x-resp-scoped"), Some("yes"));
  assert_eq!(stream_resp.header_value("x-resp-global"), Some("ok"));
  assert_eq!(stream_resp.body_text().unwrap(), "bob|global|api|mw-tag|payload");
  assert_eq!(stream_calls.get(), 1);

  // Pass-through SSE route with stacked middleware.
  let sse_resp = router.dispatch_streaming(Request::get("/api/events/updates")).unwrap();
  assert_eq!(sse_resp.status, 200);
  assert_eq!(sse_resp.header_value("content-type"), Some(EVENT_STREAM_CONTENT_TYPE));
  assert_eq!(sse_resp.header_value("cache-control"), Some("no-cache"));
  assert_eq!(sse_resp.header_value("x-resp-scoped"), Some("yes"));
  assert_eq!(sse_resp.header_value("x-resp-global"), Some("ok"));
  assert_eq!(sse_resp.body_text().unwrap(), "event: updates\ndata: v2:global:api\n\n");
  assert_eq!(sse_calls.get(), 1);

  // Pass-through route_body SSE route with middleware.
  let body_sse = router.dispatch_streaming(Request::get("/api/body-sse")).unwrap();
  assert_eq!(body_sse.status, 200);
  assert_eq!(body_sse.header_value("content-type"), Some(EVENT_STREAM_CONTENT_TYPE));
  assert_eq!(body_sse.header_value("x-via"), Some("body"));
  assert_eq!(body_sse.header_value("x-resp-scoped"), Some("yes"));
  assert_eq!(body_sse.header_value("x-resp-global"), Some("ok"));
  assert_eq!(body_sse.body_text().unwrap(), "data: body-event\n\n");

  // HEAD request on SSE route through middleware preserves headers and suppresses body.
  let head_sse = router.dispatch_streaming(Request::head("/api/events/updates")).unwrap();
  assert_eq!(head_sse.status, 200);
  assert_eq!(head_sse.header_value("content-type"), Some(EVENT_STREAM_CONTENT_TYPE));
  assert_eq!(head_sse.header_value("x-resp-global"), Some("ok"));
  assert!(head_sse.body.is_empty());

  // Short-circuiting middleware blocks both streaming and SSE handlers without invoking them.
  let denied_stream = router.dispatch_streaming(Request::post("/api/chunks/bob").header("x-deny", "1")).unwrap();
  assert_eq!(denied_stream.status, 401);
  assert_eq!(denied_stream.header_value("x-blocked"), Some("yes"));
  assert_eq!(stream_calls.get(), 1);

  let denied_sse = router.dispatch_streaming(Request::get("/api/events/updates").header("x-deny", "1")).unwrap();
  assert_eq!(denied_sse.status, 401);
  assert_eq!(denied_sse.header_value("x-blocked"), Some("yes"));
  assert_eq!(sse_calls.get(), 2); // 1 from GET + 1 from HEAD, unchanged by denied request

  // Middleware overriding response after next.run() suppresses streaming handler execution.
  let overridden = router.dispatch_streaming(Request::get("/override/stream")).unwrap();
  assert_eq!(overridden.status, 403);
  assert_eq!(overridden.header_value("x-resp-global"), Some("ok"));
  assert_eq!(overridden.body_text().unwrap(), "post-blocked");
  assert_eq!(override_calls.get(), 0);

  // Buffered route behind the same middleware still works through dispatch_streaming.
  let buffered = router.dispatch_streaming(Request::get("/api/buffered")).unwrap();
  assert_eq!(buffered.status, 200);
  assert_eq!(buffered.header_value("x-resp-scoped"), Some("yes"));
  assert_eq!(buffered.header_value("x-resp-global"), Some("ok"));
  assert_eq!(buffered.body_text().unwrap(), "buf:global");
}

#[test]
fn router_streaming_middleware_path_rewrite_to_sse() {
  let mut router = Router::new();
  router
    .middleware(|mut req, next| {
      if req.path() == "/legacy/feed" {
        req.path_with_query = String::from("/v2/events/live");
      }
      next.run(req).header("x-rewritten", "1")
    })
    .sse("/v2/events/:topic", |_req, params, mut sse| {
      sse.send(&Event::new().event(params.get("topic").unwrap_or("none")).data("ok"))?;
      sse.finish()
    });

  let resp = router.dispatch_streaming(Request::get("/legacy/feed")).unwrap();
  assert_eq!(resp.status, 200);
  assert_eq!(resp.header_value("content-type"), Some(EVENT_STREAM_CONTENT_TYPE));
  assert_eq!(resp.header_value("x-rewritten"), Some("1"));
  assert_eq!(resp.body_text().unwrap(), "event: live\ndata: ok\n\n");
}

#[test]
fn router_handle_streaming_suppresses_head_bodies_on_direct_routes() {
  struct RewritingHeadHandler;
  impl StreamingHttpHandler for RewritingHeadHandler {
    fn handle(mut req: StreamingRequest, writer: ResponseWriter) -> Result<(), HttpError> {
      let mut router = Router::new();
      router
        .get_streaming("/direct-stream", |_req, _params, w| {
          let mut out = w.start(200, HttpHeaders::from_pairs([("x-kind", "stream")]))?;
          out.write_str("stream-body")?;
          out.finish_with_trailers(HttpHeaders::from_pairs([("x-trailer", "t1")]))
        })
        .get("/direct-buffered", |_req, _params| Response::text("buffered-body").header("x-kind", "buffered"))
        .sse("/direct-sse", |_req, _params, mut sse| {
          sse.send_data("hello")?;
          sse.finish()
        });
      // Incoming request started as GET so writer.suppress_body is initially false;
      // Router::handle_streaming must still suppress bodies on direct HEAD routes.
      req.method = Method::Head;
      router.handle_streaming(req, writer)
    }
  }

  for path in ["/direct-stream", "/direct-buffered", "/direct-sse", "/missing", "/../bad"] {
    let resp = dispatch_streaming_handler::<RewritingHeadHandler>(Request::get(path)).unwrap();
    assert!(resp.body.is_empty(), "HEAD body leaked for {path}: {:?}", resp.body);
    assert!(resp.trailers.is_none(), "HEAD trailers leaked for {path}: {:?}", resp.trailers);
  }
  let stream = dispatch_streaming_handler::<RewritingHeadHandler>(Request::get("/direct-stream")).unwrap();
  assert_eq!(stream.status, 200);
  assert_eq!(stream.header_value("x-kind"), Some("stream"));
}

#[test]
fn router_streaming_middleware_does_not_buffer_request_body_and_preserves_trailers() {
  struct TrailerStreamingHandler;
  impl StreamingHttpHandler for TrailerStreamingHandler {
    fn handle(mut req: StreamingRequest, writer: ResponseWriter) -> Result<(), HttpError> {
      req.body = IncomingBodyStream::from_request_bytes(b"0123456789abcdef".repeat(128)).with_trailers(HttpHeaders::from_pairs([("x-req-trailer", "sig-ok")]));
      let mut router = Router::new();
      router
        .max_request_body_bytes(4)
        .middleware(|mut req, next| {
          req.headers.append("x-mw", "passed");
          next.run(req).header("x-resp-mw", "1")
        })
        .post_streaming("/upload", |mut req, _params, w| {
          let mut total = 0usize;
          let mut chunks = 0usize;
          while let Some(chunk) = req.body.next_chunk(64)? {
            total += chunk.len();
            chunks += 1;
          }
          let trailer = req.body.trailers()?.and_then(|t| t.get("x-req-trailer").map(String::from)).unwrap_or_default();
          let mut out = w.start(200, HttpHeaders::from_pairs([("x-mw-seen", req.header_value("x-mw").unwrap_or(""))]))?;
          out.write_str(&format!("total={total};chunks={chunks};trailer={trailer}"))?;
          out.finish()
        })
        .post("/buffered", |req, _params| format!("len={}", req.body.len()));
      router.handle_streaming(req, writer)
    }
  }

  // Streaming route behind middleware succeeds with a 2048-byte body despite 4-byte buffered limit.
  let streamed = dispatch_streaming_handler::<TrailerStreamingHandler>(Request::post("/upload")).unwrap();
  assert_eq!(streamed.status, 200);
  assert_eq!(streamed.header_value("x-mw-seen"), Some("passed"));
  assert_eq!(streamed.header_value("x-resp-mw"), Some("1"));
  assert_eq!(streamed.body_text().unwrap(), "total=2048;chunks=32;trailer=sig-ok");

  // Buffered route behind the same middleware enforces max_request_body_bytes lazily.
  let too_large = dispatch_streaming_handler::<TrailerStreamingHandler>(Request::post("/buffered")).unwrap();
  assert_eq!(too_large.status, 413);

  // Buffered route with small body behind middleware still receives full body.
  let mut small_router = Router::new();
  small_router.max_request_body_bytes(4).middleware(|req, next| next.run(req).header("x-mw", "ok")).post("/buffered", |req, _params| req.body);
  let small = small_router.dispatch_streaming(Request::post("/buffered").body("abcd")).unwrap();
  assert_eq!(small.status, 200);
  assert_eq!(small.header_value("x-mw"), Some("ok"));
  assert_eq!(small.body_text().unwrap(), "abcd");
}

#[test]
fn router_streaming_middleware_empty_200_and_retry_clearing() {
  use std::cell::Cell;
  use std::rc::Rc;

  let stream_a_calls = Rc::new(Cell::new(0usize));
  let stream_b_calls = Rc::new(Cell::new(0usize));

  let mut router = Router::new();
  router
    .middleware(|req, next| match req.header_value("x-mode") {
      Some("empty-200") => {
        let _ = next.run(req);
        Response::new(200, Vec::new()).header("x-from-mw", "empty-200")
      }
      Some("retry-to-buffered") => {
        let _ = next.run(req);
        next.run(Request::get("/buffered-empty"))
      }
      Some("retry-to-404") => {
        let _ = next.run(req);
        next.run(Request::get("/does-not-exist"))
      }
      Some("retry-to-stream-b") => {
        let _ = next.run(req);
        next.run(Request::get("/stream-b")).header("x-retried", "b")
      }
      Some("stale-token") => {
        let first = next.run(req);
        let _second = next.run(Request::get("/stream-b"));
        first.header("x-stale", "1")
      }
      _ => next.run(req),
    })
    .get_streaming("/stream-a", {
      let calls = Rc::clone(&stream_a_calls);
      move |_req, _params, w| {
        calls.set(calls.get() + 1);
        w.send(Response::text("from-a"))
      }
    })
    .get_streaming("/stream-b", {
      let calls = Rc::clone(&stream_b_calls);
      move |_req, _params, w| {
        calls.set(calls.get() + 1);
        w.send(Response::text("from-b"))
      }
    })
    .get("/buffered-empty", |_req, _params| Response::new(200, Vec::new()).header("x-buf", "empty"));

  // Middleware returning a legitimate empty 200 after next.run() must NOT invoke streaming handler.
  let empty = router.dispatch_streaming(Request::get("/stream-a").header("x-mode", "empty-200")).unwrap();
  assert_eq!(empty.status, 200);
  assert!(empty.body.is_empty());
  assert_eq!(empty.header_value("x-from-mw"), Some("empty-200"));
  assert_eq!(stream_a_calls.get(), 0);

  // Retrying from streaming route to buffered empty-200 route clears deferred streaming state.
  let retried_buf = router.dispatch_streaming(Request::get("/stream-a").header("x-mode", "retry-to-buffered")).unwrap();
  assert_eq!(retried_buf.status, 200);
  assert!(retried_buf.body.is_empty());
  assert_eq!(retried_buf.header_value("x-buf"), Some("empty"));
  assert_eq!(stream_a_calls.get(), 0);

  // Retrying from streaming route to 404 clears deferred streaming state.
  let retried_404 = router.dispatch_streaming(Request::get("/stream-a").header("x-mode", "retry-to-404")).unwrap();
  assert_eq!(retried_404.status, 404);
  assert_eq!(stream_a_calls.get(), 0);

  // Retrying from stream-a to stream-b runs only stream-b.
  let retried_b = router.dispatch_streaming(Request::get("/stream-a").header("x-mode", "retry-to-stream-b")).unwrap();
  assert_eq!(retried_b.status, 200);
  assert_eq!(retried_b.header_value("x-retried"), Some("b"));
  assert_eq!(retried_b.body_text().unwrap(), "from-b");
  assert_eq!(stream_a_calls.get(), 0);
  assert_eq!(stream_b_calls.get(), 1);

  // Returning stale sentinel from attempt 1 after attempt 2 must not execute either handler.
  let stale = router.dispatch_streaming(Request::get("/stream-a").header("x-mode", "stale-token")).unwrap();
  assert_eq!(stale.status, 200);
  assert!(stale.body.is_empty());
  assert_eq!(stale.header_value("x-stale"), Some("1"));
  assert_eq!(stream_a_calls.get(), 0);
  assert_eq!(stream_b_calls.get(), 1);
}

#[test]
fn response_writer_start_deduplicates_middleware_headers_while_preserving_set_cookie() {
  let mut router = Router::new();
  router.middleware(|req, next| next.run(req).header("cache-control", "no-store").header("x-custom", "from-mw").header("set-cookie", "mw=2").header("x-mw-only", "yes")).get_streaming(
    "/headers",
    |_req, _params, w| {
      let mut out = w.start(200, HttpHeaders::from_pairs([("cache-control", "no-cache"), ("x-custom", "from-handler"), ("set-cookie", "handler=1"), ("x-handler-only", "ok")]))?;
      out.write_str("ok")?;
      out.finish()
    },
  );

  let resp = router.dispatch_streaming(Request::get("/headers")).unwrap();
  assert_eq!(resp.status, 200);
  assert_eq!(resp.header_values("cache-control").collect::<Vec<_>>(), vec!["no-store"]);
  assert_eq!(resp.header_values("x-custom").collect::<Vec<_>>(), vec!["from-mw"]);
  assert_eq!(resp.header_values("x-mw-only").collect::<Vec<_>>(), vec!["yes"]);
  assert_eq!(resp.header_values("x-handler-only").collect::<Vec<_>>(), vec!["ok"]);
  assert_eq!(resp.header_values("set-cookie").collect::<Vec<_>>(), vec!["handler=1", "mw=2"]);
}

#[test]
fn router_streaming_mid_stream_error_trailers_and_large_chunk_backpressure() {
  let mut router = Router::new();
  router
    .get_streaming("/mid-error", |_req, _params, w| {
      let mut out = w.start(200, HttpHeaders::new())?;
      out.write_str("partial")?;
      Err(HttpError::Other(String::from("mid-stream failure")))
    })
    .get_streaming("/large-trailers", |_req, _params, w| {
      let mut out = w.start(200, HttpHeaders::from_pairs([("content-type", "application/octet-stream")]))?;
      let payload = vec![0xABu8; 150_000];
      out.write_chunk(&payload)?;
      out.finish_with_trailers(HttpHeaders::from_pairs([("x-digest", "sha256-abc")]))
    })
    .get_streaming("/bad-trailer", |_req, _params, w| {
      let mut out = w.start(200, HttpHeaders::new())?;
      out.write_str("ok")?;
      out.finish_with_trailers(HttpHeaders::from_pairs([("host", "forbidden-trailer")]))
    });

  let mid_err = router.dispatch_streaming(Request::get("/mid-error")).unwrap_err();
  assert!(matches!(mid_err, HttpError::Other(ref m) if m == "mid-stream failure"));

  let large = router.dispatch_streaming(Request::get("/large-trailers")).unwrap();
  assert_eq!(large.status, 200);
  assert_eq!(large.body.len(), 150_000);
  assert!(large.body.iter().all(|&b| b == 0xAB));
  assert_eq!(large.trailers().and_then(|t| t.get("x-digest")), Some("sha256-abc"));

  let large_head = router.dispatch_streaming(Request::head("/large-trailers")).unwrap();
  assert_eq!(large_head.status, 200);
  assert!(large_head.body.is_empty());
  assert!(large_head.trailers().is_none());

  let bad_trailer = router.dispatch_streaming(Request::get("/bad-trailer")).unwrap_err();
  assert!(matches!(bad_trailer, HttpError::InvalidHeader(_)));
}

#[test]
fn router_mixed_post_wildcard_and_deep_parameterized_routes() {
  let mut router = Router::new();
  router
    .get("/files/*path/meta", |_req, params| format!("meta:{}", params.get("path").unwrap_or("")))
    .get("/users/:id", |_req, params| format!("user:{}", params.get("id").unwrap_or("")))
    .get("/deep/:p1/:p2/:p3/:p4/:p5/:p6/:p7/:p8/:p9/:p10", |_req, params| format!("{}:{}", params.get("p1").unwrap_or(""), params.get("p10").unwrap_or("")));

  assert_eq!(router.handle(Request::get("/users/42")).body_text().unwrap(), "user:42");
  assert_eq!(router.handle(Request::get("/files/a/b/c/meta")).body_text().unwrap(), "meta:a/b/c");
  assert_eq!(router.handle(Request::get("/deep/1/2/3/4/5/6/7/8/9/10")).body_text().unwrap(), "1:10");
}

#[test]
fn into_response_parts_tuples_html_redirect_and_append_headers() {
  struct AddTrailer(&'static str, &'static str);
  impl IntoResponseParts for AddTrailer {
    type Error = core::convert::Infallible;
    fn into_response_parts(self, mut res: ResponseParts) -> Result<ResponseParts, Self::Error> {
      res.trailers_mut().get_or_insert_with(HttpHeaders::new).append(self.0, self.1);
      Ok(res)
    }
  }

  let html = Html("<h1>hi</h1>").into_response();
  assert_eq!(html.status, 200);
  assert_eq!(html.header_value("content-type"), Some(HTML_CONTENT_TYPE));
  assert_eq!(html.body_text().unwrap(), "<h1>hi</h1>");

  let html_bytes = Html::from(b"<p>ok</p>".to_vec()).into_response();
  assert_eq!(html_bytes.header_value("content-type"), Some(HTML_CONTENT_TYPE));
  assert_eq!(html_bytes.body_text().unwrap(), "<p>ok</p>");

  let r_to = Redirect::to("/login");
  assert_eq!((r_to.status_code(), r_to.location()), (303, "/login"));
  let r_to_resp = r_to.into_response();
  assert_eq!((r_to_resp.status, r_to_resp.header_value("location")), (303, Some("/login")));
  assert_eq!(Redirect::temporary("/tmp").into_response().status, 307);
  assert_eq!(Redirect::permanent("/perm").into_response().status, 308);
  assert_eq!(Redirect::found("/found").into_response().status, 302);
  assert_eq!(Redirect::moved_permanently("/moved").into_response().status, 301);

  // Array header part replaces default content-type cleanly.
  let xml = ([("content-type", "application/xml"), ("x-a", "1")], "<ok/>").into_response();
  assert_eq!(xml.status, 200);
  assert_eq!(xml.header_values("content-type").collect::<Vec<_>>(), vec!["application/xml"]);
  assert_eq!(xml.header_value("x-a"), Some("1"));
  assert_eq!(xml.body_text().unwrap(), "<ok/>");

  // Multi-part tuple with status, array headers, AppendHeaders, Option, and custom trailers part.
  let multi = (201u16, [("x-a", "1")], AppendHeaders([("set-cookie", "a=1"), ("set-cookie", "b=2")]), Some(Headers(HttpHeaders::from_pairs([("x-opt", "yes")]))), AddTrailer("x-sig", "ok"), "created")
    .into_response();
  assert_eq!(multi.status, 201);
  assert_eq!(multi.header_value("x-a"), Some("1"));
  assert_eq!(multi.header_value("x-opt"), Some("yes"));
  assert_eq!(multi.header_values("set-cookie").collect::<Vec<_>>(), vec!["a=1", "b=2"]);
  assert_eq!(multi.trailers().and_then(|t| t.get("x-sig")), Some("ok"));
  assert_eq!(multi.body_text().unwrap(), "created");

  // Option::None is a no-op and Result::Err short-circuits with error response.
  let none_part = (None::<[(&str, &str); 1]>, "plain").into_response();
  assert_eq!((none_part.status, none_part.body_text().unwrap()), (200, "plain"));

  let err_part = (201u16, Err::<[(&str, &str); 1], _>((400u16, "bad-part")), "ignored").into_response();
  assert_eq!((err_part.status, err_part.body_text().unwrap()), (400, "bad-part"));

  // Standalone AppendHeaders and array IntoResponse.
  let standalone = AppendHeaders([("set-cookie", "c=1"), ("set-cookie", "d=2")]).into_response();
  assert_eq!(standalone.status, 200);
  assert_eq!(standalone.header_values("set-cookie").collect::<Vec<_>>(), vec!["c=1", "d=2"]);
  let arr_only = [("x-only", "1")].into_response();
  assert_eq!((arr_only.status, arr_only.header_value("x-only")), (200, Some("1")));
}

#[cfg(feature = "http")]
#[test]
fn into_response_parts_with_http_crate_status_and_header_map() {
  use cordis_package_sdk::wasi_http::http::{HeaderMap, HeaderValue, StatusCode};

  let mut map = HeaderMap::new();
  map.insert("x-from-http", HeaderValue::from_static("ok"));
  map.insert("content-type", HeaderValue::from_static("text/custom"));

  let resp = (StatusCode::CREATED, map, AppendHeaders([("set-cookie", "a=1"), ("set-cookie", "b=2")]), "body").into_response();
  assert_eq!(resp.status, 201);
  assert_eq!(resp.header_value("x-from-http"), Some("ok"));
  assert_eq!(resp.header_values("content-type").collect::<Vec<_>>(), vec!["text/custom"]);
  assert_eq!(resp.header_values("set-cookie").collect::<Vec<_>>(), vec!["a=1", "b=2"]);
  assert_eq!(resp.body_text().unwrap(), "body");

  let mut invalid_map = HeaderMap::new();
  invalid_map.insert("x-bin", HeaderValue::from_bytes(&[0xFF, 0xFE]).unwrap());
  let err_resp = (StatusCode::OK, invalid_map, "ignored").into_response();
  assert_eq!(err_resp.status, 500);
}
