use cordis_package_sdk::wasi_cloud::secrets::{SecretValue, SecretsError};
use cordis_package_sdk::wasi_http::{Body, EVENT_STREAM_CONTENT_TYPE, Event, Extension, HttpError, HttpHeaders, IntoResponse, Method, Request, Response, Router, Sse};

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
  assert_eq!(formatted, ":keep-alive\n:line2\nid: evt-1injected\nevent: updatedata: evil\nretry: 2500\ndata: first\ndata: second\ndata: third\n\n");
  assert_eq!(format!("{ev}"), formatted);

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
