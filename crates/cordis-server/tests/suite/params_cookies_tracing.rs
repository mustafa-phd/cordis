use std::collections::HashMap;
use std::sync::{Arc, Mutex};

use cordis_server::tracing::{TraceLevel, TraceRecord, TracingConfig};
use cordis_server::{RouteOptions, ServerError, ServerErrorEvent, async_middleware, cookie, tracing};

use crate::common::{TestRequest, TraceLog, dispose, on_cascade, send, send_get, start_default, start_with};

#[tokio::test]
async fn single_route_persists_params_across_global_middleware_on_send_on_response_and_errors_over_http() {
  let (ctx, server) = start_default().await;
  let log = TraceLog::new();

  let mw_log = log.clone();
  server
    .wrap(&ctx, move |req, res, next| {
      let mw_log = mw_log.clone();
      async move {
        let out = next.run().await;
        mw_log.push(format!("mw:route={:?}:org={:?}:id={:?}:err={}", req.matched_route(), req.param("org"), req.param("id"), out.is_err()));
        if out.is_ok() {
          res.set_header("x-mw-param", format!("{}/{}", req.param("org").unwrap_or("-"), req.param("id").unwrap_or("-")));
        }
        out
      }
    })
    .unwrap();

  let send_log = log.clone();
  server
    .on_send(&ctx, move |req, res| {
      let send_log = send_log.clone();
      async move {
        send_log.push(format!("on_send:route={:?}:org={:?}:id={:?}", req.matched_route(), req.param("org"), req.param("id")));
        res.set_header("x-send-param", format!("{}/{}", req.param("org").unwrap_or("-"), req.param("id").unwrap_or("-")));
        Ok(())
      }
    })
    .unwrap();

  let err_log = log.clone();
  server
    .on_error(&ctx, move |_err, req, _res| {
      let err_log = err_log.clone();
      async move {
        err_log.push(format!("on_error:route={:?}:org={:?}:id={:?}", req.matched_route(), req.param("org"), req.param("id")));
        Ok(())
      }
    })
    .unwrap();

  let ev_log = log.clone();
  on_cascade::<ServerErrorEvent, _, _>(&ctx, move |p, next| {
    ev_log.push(format!("err_event:route={:?}:org={:?}:id={:?}", p.req.matched_route(), p.req.param("org"), p.req.param("id")));
    next()
  });

  let resp_log = log.clone();
  server
    .on_response(&ctx, move |req, info| {
      let resp_log = resp_log.clone();
      async move {
        resp_log.push(format!("on_response:status={}:route={:?}:org={:?}:id={:?}", info.status(), info.matched_route(), req.param("org"), req.param("id")));
      }
    })
    .unwrap();

  server
    .get_async(&ctx, "/orgs/:org/users/:id/ok", |req, res| async move {
      res.text(format!("{}:{}", req.param("org").unwrap_or("-"), req.param("id").unwrap_or("-")));
      Ok(())
    })
    .unwrap();
  server.get_async(&ctx, "/orgs/:org/users/:id/fail", |_req, _res| async move { Err(ServerError::bad_request("boom")) }).unwrap();
  server
    .get_async(&ctx, "/orgs/:org/users/:id/panic", |_req, _res| async move {
      panic!("single-route-panic");
    })
    .unwrap();

  // 1. Success path
  let r_ok = send_get(&server, "/orgs/acme/users/42/ok").await;
  assert_eq!(r_ok.status(), 200);
  assert_eq!(r_ok.text(), "acme:42");
  assert_eq!(r_ok.header("x-mw-param").as_deref(), Some("acme/42"));
  assert_eq!(r_ok.header("x-send-param").as_deref(), Some("acme/42"));
  assert_eq!(
    log.snapshot(),
    vec![
      "mw:route=Some(\"/orgs/:org/users/:id/ok\"):org=Some(\"acme\"):id=Some(\"42\"):err=false", "on_send:route=Some(\"/orgs/:org/users/:id/ok\"):org=Some(\"acme\"):id=Some(\"42\")",
      "on_response:status=200:route=Some(\"/orgs/:org/users/:id/ok\"):org=Some(\"acme\"):id=Some(\"42\")",
    ]
  );

  // 2. Error path
  log.clear();
  let r_err = send_get(&server, "/orgs/acme/users/99/fail").await;
  assert_eq!(r_err.status(), 400);
  assert_eq!(r_err.header("x-send-param").as_deref(), Some("acme/99"));
  assert_eq!(
    log.snapshot(),
    vec![
      "mw:route=Some(\"/orgs/:org/users/:id/fail\"):org=Some(\"acme\"):id=Some(\"99\"):err=true", "on_error:route=Some(\"/orgs/:org/users/:id/fail\"):org=Some(\"acme\"):id=Some(\"99\")",
      "err_event:route=Some(\"/orgs/:org/users/:id/fail\"):org=Some(\"acme\"):id=Some(\"99\")", "on_send:route=Some(\"/orgs/:org/users/:id/fail\"):org=Some(\"acme\"):id=Some(\"99\")",
      "on_response:status=400:route=Some(\"/orgs/:org/users/:id/fail\"):org=Some(\"acme\"):id=Some(\"99\")",
    ]
  );

  // 3. Panic path
  log.clear();
  let r_panic = send_get(&server, "/orgs/acme/users/77/panic").await;
  assert_eq!(r_panic.status(), 500);
  assert_eq!(r_panic.header("x-send-param").as_deref(), Some("acme/77"));
  assert_eq!(
    log.snapshot(),
    vec![
      "on_error:route=Some(\"/orgs/:org/users/:id/panic\"):org=Some(\"acme\"):id=Some(\"77\")", "err_event:route=Some(\"/orgs/:org/users/:id/panic\"):org=Some(\"acme\"):id=Some(\"77\")",
      "on_send:route=Some(\"/orgs/:org/users/:id/panic\"):org=Some(\"acme\"):id=Some(\"77\")", "on_response:status=500:route=Some(\"/orgs/:org/users/:id/panic\"):org=Some(\"acme\"):id=Some(\"77\")",
    ]
  );

  dispose(&ctx).await;
}

#[tokio::test]
async fn multi_route_persists_terminal_params_across_success_error_panic_and_static_terminal_over_http() {
  let (ctx, server) = start_default().await;
  let log = TraceLog::new();

  let mw_log = log.clone();
  server
    .wrap(&ctx, move |req, _res, next| {
      let mw_log = mw_log.clone();
      async move {
        let out = next.run().await;
        mw_log.push(format!("mw:route={:?}:id={:?}:post={:?}:outer={:?}", req.matched_route(), req.param("id"), req.param("post_id"), req.param("outer_id")));
        out
      }
    })
    .unwrap();

  let send_log = log.clone();
  server
    .on_send(&ctx, move |req, _res| {
      let send_log = send_log.clone();
      async move {
        send_log.push(format!("on_send:route={:?}:id={:?}:post={:?}:outer={:?}", req.matched_route(), req.param("id"), req.param("post_id"), req.param("outer_id")));
        Ok(())
      }
    })
    .unwrap();

  let err_log = log.clone();
  server
    .on_error(&ctx, move |_err, req, _res| {
      let err_log = err_log.clone();
      async move {
        err_log.push(format!("on_error:route={:?}:id={:?}:post={:?}", req.matched_route(), req.param("id"), req.param("post_id")));
        Ok(())
      }
    })
    .unwrap();

  let ev_log = log.clone();
  on_cascade::<ServerErrorEvent, _, _>(&ctx, move |p, next| {
    ev_log.push(format!("err_event:route={:?}:id={:?}:post={:?}", p.req.matched_route(), p.req.param("id"), p.req.param("post_id")));
    next()
  });

  let resp_log = log.clone();
  server
    .on_response(&ctx, move |req, info| {
      let resp_log = resp_log.clone();
      async move {
        resp_log.push(format!("on_response:status={}:route={:?}:id={:?}:post={:?}:outer={:?}", info.status(), info.matched_route(), req.param("id"), req.param("post_id"), req.param("outer_id")));
      }
    })
    .unwrap();

  // Outer multi-route middleware matching /users/:outer_id/*
  server.all(&ctx, "/users/:outer_id/*rest", async_middleware(|_req, _res, next| async move { next.run().await }), RouteOptions::new()).unwrap();

  server
    .get_async(&ctx, "/users/:id/posts/:post_id", |req, res| async move {
      res.text(format!("{}/{}", req.param("id").unwrap_or("-"), req.param("post_id").unwrap_or("-")));
      Ok(())
    })
    .unwrap();
  server.get_async(&ctx, "/users/:id/fail/:post_id", |_req, _res| async move { Err(ServerError::forbidden("denied")) }).unwrap();
  server
    .get_async(&ctx, "/users/:id/panic/:post_id", |_req, _res| async move {
      panic!("multi-route-panic");
    })
    .unwrap();
  // Static terminal route under the parameterized middleware: must NOT leak outer_id
  server
    .get_async(&ctx, "/users/static/special", |_req, res| async move {
      res.text("special");
      Ok(())
    })
    .unwrap();

  // 1. Multi-route success
  let r_ok = send_get(&server, "/users/u1/posts/p2").await;
  assert_eq!((r_ok.status(), r_ok.text().as_str()), (200, "u1/p2"));
  assert_eq!(
    log.snapshot(),
    vec![
      "mw:route=Some(\"/users/:id/posts/:post_id\"):id=Some(\"u1\"):post=Some(\"p2\"):outer=None", "on_send:route=Some(\"/users/:id/posts/:post_id\"):id=Some(\"u1\"):post=Some(\"p2\"):outer=None",
      "on_response:status=200:route=Some(\"/users/:id/posts/:post_id\"):id=Some(\"u1\"):post=Some(\"p2\"):outer=None",
    ]
  );

  // 2. Multi-route error
  log.clear();
  let r_err = send_get(&server, "/users/u3/fail/p4").await;
  assert_eq!(r_err.status(), 403);
  assert_eq!(
    log.snapshot(),
    vec![
      "mw:route=Some(\"/users/:id/fail/:post_id\"):id=Some(\"u3\"):post=Some(\"p4\"):outer=None", "on_error:route=Some(\"/users/:id/fail/:post_id\"):id=Some(\"u3\"):post=Some(\"p4\")",
      "err_event:route=Some(\"/users/:id/fail/:post_id\"):id=Some(\"u3\"):post=Some(\"p4\")", "on_send:route=Some(\"/users/:id/fail/:post_id\"):id=Some(\"u3\"):post=Some(\"p4\"):outer=None",
      "on_response:status=403:route=Some(\"/users/:id/fail/:post_id\"):id=Some(\"u3\"):post=Some(\"p4\"):outer=None",
    ]
  );

  // 3. Multi-route panic
  log.clear();
  let r_panic = send_get(&server, "/users/u5/panic/p6").await;
  assert_eq!(r_panic.status(), 500);
  assert_eq!(
    log.snapshot(),
    vec![
      "on_error:route=Some(\"/users/:id/panic/:post_id\"):id=Some(\"u5\"):post=Some(\"p6\")", "err_event:route=Some(\"/users/:id/panic/:post_id\"):id=Some(\"u5\"):post=Some(\"p6\")",
      "on_send:route=Some(\"/users/:id/panic/:post_id\"):id=Some(\"u5\"):post=Some(\"p6\"):outer=None",
      "on_response:status=500:route=Some(\"/users/:id/panic/:post_id\"):id=Some(\"u5\"):post=Some(\"p6\"):outer=None",
    ]
  );

  // 4. Static terminal route after parameterized outer route does not leak outer params
  log.clear();
  let r_static = send_get(&server, "/users/static/special").await;
  assert_eq!((r_static.status(), r_static.text().as_str()), (200, "special"));
  assert_eq!(
    log.snapshot(),
    vec![
      "mw:route=Some(\"/users/static/special\"):id=None:post=None:outer=None", "on_send:route=Some(\"/users/static/special\"):id=None:post=None:outer=None",
      "on_response:status=200:route=Some(\"/users/static/special\"):id=None:post=None:outer=None",
    ]
  );

  dispose(&ctx).await;
}

#[tokio::test]
async fn rfc6265_cookie_quote_parsing_unit_and_over_http() {
  let header = r#"balanced="foo"; repeated=""foo""; leading="foo; trailing=foo"; empty=""; single="; triple="""; plain=bar; ows= "baz" "#;

  // Direct parse_cookie_header_into verification
  let mut parsed = HashMap::new();
  cookie::parse_cookie_header_into(header, &mut parsed);
  assert_eq!(parsed.get("balanced").map(String::as_str), Some("foo"));
  assert_eq!(parsed.get("repeated").map(String::as_str), Some(r#""foo""#));
  assert_eq!(parsed.get("leading").map(String::as_str), Some(r#""foo"#));
  assert_eq!(parsed.get("trailing").map(String::as_str), Some(r#"foo""#));
  assert_eq!(parsed.get("empty").map(String::as_str), Some(""));
  assert_eq!(parsed.get("single").map(String::as_str), Some(r#"""#));
  assert_eq!(parsed.get("triple").map(String::as_str), Some(r#"""#));
  assert_eq!(parsed.get("plain").map(String::as_str), Some("bar"));
  assert_eq!(parsed.get("ows").map(String::as_str), Some("baz"));

  // Real HTTP verification exercising both req.cookie() (find_cookie_value) and req.cookies() (parse_cookie_header_into)
  let (ctx, server) = start_default().await;
  server
    .get_async(&ctx, "/cookies", |req, res| async move {
      let keys = ["balanced", "repeated", "leading", "trailing", "empty", "single", "triple", "plain", "ows"];
      let direct: Vec<String> = keys.iter().map(|k| format!("{k}={}", req.cookie(k).unwrap_or("<none>"))).collect();
      let map = req.cookies();
      let mapped: Vec<String> = keys.iter().map(|k| format!("{k}={}", map.get(*k).map_or("<none>", String::as_str))).collect();
      assert_eq!(direct, mapped, "req.cookie() and req.cookies() must agree");
      res.text(direct.join("|"));
      Ok(())
    })
    .unwrap();

  let resp = send(&server, TestRequest::get("/cookies").header("cookie", header)).await;
  assert_eq!(resp.status(), 200);
  assert_eq!(resp.text(), r#"balanced=foo|repeated="foo"|leading="foo|trailing=foo"|empty=|single="|triple="|plain=bar|ows=baz"#);

  dispose(&ctx).await;
}

#[derive(Clone)]
struct CapturedResponse {
  status: u16,
  request_id: Option<String>,
  matched_route: Option<String>,
  path: String,
  item_param: Option<String>,
  #[cfg(feature = "compression")]
  content_encoding: Option<String>,
  content_type_options: Option<String>,
}

#[tokio::test]
async fn on_response_hook_fires_after_headers_and_compression_across_all_paths_and_isolates_panics() {
  let (ctx, server) = start_with(|cfg| {
    cfg.request_id_header = Some("x-request-id".into());
    cfg.compression.enabled = true;
    cfg.compression.threshold = 16;
  })
  .await;

  let records: Arc<Mutex<Vec<CapturedResponse>>> = Arc::new(Mutex::new(Vec::new()));

  // First hook intentionally panics on /panic-hook to verify isolation
  server
    .on_response(&ctx, |req, _info| async move {
      if req.path() == "/panic-hook" {
        panic!("on_response hook boom");
      }
    })
    .unwrap();

  let rec = Arc::clone(&records);
  let handle = server
    .on_response(&ctx, move |req, info| {
      let rec = Arc::clone(&rec);
      async move {
        let _ = info.latency();
        rec.lock().unwrap().push(CapturedResponse {
          status: info.status(),
          request_id: info.request_id().map(str::to_owned),
          matched_route: info.matched_route().map(str::to_owned),
          path: info.path().to_owned(),
          item_param: req.param("item").map(str::to_owned),
          #[cfg(feature = "compression")]
          content_encoding: info.header("content-encoding").map(std::borrow::Cow::into_owned),
          content_type_options: info.header("x-content-type-options").map(std::borrow::Cow::into_owned),
        });
      }
    })
    .unwrap();

  server
    .get_async(&ctx, "/items/:item", |req, res| async move {
      let payload = format!("item-{} {}", req.param("item").unwrap_or("-"), "abcdefghij".repeat(20));
      res.text(payload);
      Ok(())
    })
    .unwrap();
  server.get_async(&ctx, "/err/:item", |_req, _res| async move { Err(ServerError::unauthorized("nope")) }).unwrap();
  server
    .get_async(&ctx, "/panic/:item", |_req, _res| async move {
      panic!("handler-boom");
    })
    .unwrap();
  server
    .get_async(&ctx, "/panic-hook", |_req, res| async move {
      res.text("survived");
      Ok(())
    })
    .unwrap();

  // 1. 200 OK with compression, propagated request ID, security header, and route param
  let r_ok = send(&server, TestRequest::get("/items/widget").header("x-request-id", "req-custom-1").header("accept-encoding", "gzip")).await;
  assert_eq!(r_ok.status(), 200);
  assert_eq!(r_ok.header("x-request-id").as_deref(), Some("req-custom-1"));

  // 2. 401 handler error with generated request ID
  let r_err = send_get(&server, "/err/secret").await;
  assert_eq!(r_err.status(), 401);
  let err_rid = r_err.header("x-request-id").expect("generated x-request-id");
  assert!(err_rid.starts_with("req-"));

  // 3. 500 handler panic
  let r_panic = send_get(&server, "/panic/crash").await;
  assert_eq!(r_panic.status(), 500);

  // 4. 404 Not Found
  let r_404 = send_get(&server, "/does-not-exist").await;
  assert_eq!(r_404.status(), 404);

  // 5. 405 Method Not Allowed
  let r_405 = send(&server, TestRequest::post("/items/widget")).await;
  assert_eq!(r_405.status(), 405);

  // 6. Panicking on_response hook does not break response or second on_response hook
  let r_hook_panic = send_get(&server, "/panic-hook").await;
  assert_eq!((r_hook_panic.status(), r_hook_panic.text().as_str()), (200, "survived"));

  let snap = records.lock().unwrap().clone();
  assert_eq!(snap.len(), 6);

  // Verify 200 OK entry (after compression & security headers)
  assert_eq!(snap[0].status, 200);
  assert_eq!(snap[0].request_id.as_deref(), Some("req-custom-1"));
  assert_eq!(snap[0].matched_route.as_deref(), Some("/items/:item"));
  assert_eq!(snap[0].path, "/items/widget");
  assert_eq!(snap[0].item_param.as_deref(), Some("widget"));
  #[cfg(feature = "compression")]
  assert_eq!(snap[0].content_encoding.as_deref(), Some("gzip"));
  assert_eq!(snap[0].content_type_options.as_deref(), Some("nosniff"));

  // Verify 401 error entry
  assert_eq!(snap[1].status, 401);
  assert_eq!(snap[1].request_id.as_deref(), Some(err_rid.as_str()));
  assert_eq!(snap[1].matched_route.as_deref(), Some("/err/:item"));
  assert_eq!(snap[1].item_param.as_deref(), Some("secret"));

  // Verify 500 panic entry
  assert_eq!(snap[2].status, 500);
  assert_eq!(snap[2].matched_route.as_deref(), Some("/panic/:item"));
  assert_eq!(snap[2].item_param.as_deref(), Some("crash"));

  // Verify 404 entry
  assert_eq!(snap[3].status, 404);
  assert_eq!(snap[3].matched_route, None);
  assert_eq!(snap[3].path, "/does-not-exist");

  // Verify 405 entry
  assert_eq!(snap[4].status, 405);
  assert_eq!(snap[4].matched_route, None);
  assert_eq!(snap[4].path, "/items/widget");

  // Verify second hook still ran after first hook panicked
  assert_eq!(snap[5].status, 200);
  assert_eq!(snap[5].path, "/panic-hook");

  // Dispose handle and verify hook no longer fires
  handle.dispose();
  let r_after = send_get(&server, "/items/after").await;
  assert_eq!(r_after.status(), 200);
  assert_eq!(records.lock().unwrap().len(), 6);

  dispose(&ctx).await;
}

#[tokio::test]
async fn builtin_tracing_middleware_reports_structured_records_and_respects_config_over_http() {
  type CapturedTrace = (TraceRecord, Option<String>);
  let (ctx, server) = start_default().await;
  let captured: Arc<Mutex<Vec<CapturedTrace>>> = Arc::new(Mutex::new(Vec::new()));

  let cap = Arc::clone(&captured);
  let handle = tracing::register_with_sink(&ctx, TracingConfig::new().with_skip_paths(["/healthz"]), move |record, req, _info| {
    cap.lock().unwrap().push((record, req.param("id").map(str::to_owned)));
  })
  .unwrap();

  // Disabled config registers a no-op handle
  let disabled_hits = Arc::new(Mutex::new(0usize));
  let dh = Arc::clone(&disabled_hits);
  let _disabled_handle = tracing::register_with_sink(&ctx, TracingConfig::new().with_enabled(false), move |_, _, _| {
    *dh.lock().unwrap() += 1;
  })
  .unwrap();

  // Warn-only tracing sink
  let warn_records: Arc<Mutex<Vec<TraceRecord>>> = Arc::new(Mutex::new(Vec::new()));
  let wr = Arc::clone(&warn_records);
  let _warn_handle = tracing::register_with_sink(&ctx, TracingConfig::new().with_min_level(TraceLevel::Warn), move |record, _, _| {
    wr.lock().unwrap().push(record);
  })
  .unwrap();

  server
    .get_async(&ctx, "/healthz", |_, res| async move {
      res.text("ok");
      Ok(())
    })
    .unwrap();
  server
    .get_async(&ctx, "/orders/:id", |req, res| async move {
      res.text(req.param("id").unwrap_or("-").to_owned());
      Ok(())
    })
    .unwrap();
  server.get_async(&ctx, "/orders/:id/bad", |_, _| async move { Err(ServerError::bad_request("invalid")) }).unwrap();
  server
    .get_async(&ctx, "/orders/:id/boom", |_, _| async move {
      panic!("trace-panic");
    })
    .unwrap();

  assert_eq!(send_get(&server, "/healthz").await.status(), 200);
  let r_ok = send(&server, TestRequest::get("/orders/ord-1").header("x-request-id", "trace-id-1")).await;
  assert_eq!(r_ok.status(), 200);
  assert_eq!(send_get(&server, "/orders/ord-2/bad").await.status(), 400);
  assert_eq!(send_get(&server, "/orders/ord-3/boom").await.status(), 500);
  assert_eq!(send_get(&server, "/unknown").await.status(), 404);
  assert_eq!(send(&server, TestRequest::delete("/orders/ord-1")).await.status(), 405);

  assert_eq!(*disabled_hits.lock().unwrap(), 0);

  let records = captured.lock().unwrap().clone();
  // /healthz was skipped; 5 remaining requests were traced
  assert_eq!(records.len(), 5);

  // 200 OK
  assert_eq!(records[0].0.level, TraceLevel::Info);
  assert_eq!(records[0].0.method, "GET");
  assert_eq!(records[0].0.path, "/orders/ord-1");
  assert_eq!(records[0].0.matched_route.as_deref(), Some("/orders/:id"));
  assert_eq!(records[0].0.status, 200);
  assert_eq!(records[0].0.request_id.as_deref(), Some("trace-id-1"));
  assert_eq!(records[0].1.as_deref(), Some("ord-1"));
  let formatted = records[0].0.to_string();
  assert!(formatted.contains("level=INFO method=GET path=/orders/ord-1 route=/orders/:id status=200"), "unexpected trace format: {formatted}");
  assert!(formatted.contains("request_id=trace-id-1"), "unexpected trace format: {formatted}");

  // 400 Bad Request
  assert_eq!((records[1].0.level, records[1].0.status, records[1].1.as_deref()), (TraceLevel::Warn, 400, Some("ord-2")));
  assert_eq!(records[1].0.matched_route.as_deref(), Some("/orders/:id/bad"));

  // 500 Panic
  assert_eq!((records[2].0.level, records[2].0.status, records[2].1.as_deref()), (TraceLevel::Error, 500, Some("ord-3")));
  assert_eq!(records[2].0.matched_route.as_deref(), Some("/orders/:id/boom"));

  // 404 Not Found
  assert_eq!((records[3].0.level, records[3].0.status, records[3].0.matched_route.as_deref()), (TraceLevel::Warn, 404, None));

  // 405 Method Not Allowed
  assert_eq!((records[4].0.level, records[4].0.status, records[4].0.method.as_str()), (TraceLevel::Warn, 405, "DELETE"));

  // Warn-only sink skipped 200s (/healthz and /orders/ord-1) and captured 400, 500, 404, 405
  let warns = warn_records.lock().unwrap().clone();
  assert_eq!(warns.iter().map(|r| r.status).collect::<Vec<_>>(), vec![400, 500, 404, 405]);

  // Dispose primary tracing handle and verify it stops recording
  handle.dispose();
  assert_eq!(send_get(&server, "/orders/ord-9").await.status(), 200);
  assert_eq!(captured.lock().unwrap().len(), 5);

  dispose(&ctx).await;
}

#[tokio::test]
async fn tracing_background_writer_formats_filters_flushes_and_handles_backpressure() {
  use std::io::Write;
  use std::sync::atomic::Ordering;
  use std::sync::mpsc;
  use std::time::Duration;

  struct VecWriter(Arc<Mutex<Vec<u8>>>);
  impl Write for VecWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
      self.0.lock().unwrap().extend_from_slice(buf);
      Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
      Ok(())
    }
  }

  let (ctx, srv) = crate::common::in_mem(cordis_server::ServerConfig { request_id_header: Some("x-request-id".into()), ..cordis_server::ServerConfig::default() });
  srv
    .get_async(&ctx, "/healthz", |_, res| async move {
      res.text("ok");
      Ok(())
    })
    .unwrap();
  srv
    .get_async(&ctx, "/items/:id", |req, res| async move {
      res.text(req.param("id").unwrap_or("-").to_owned());
      Ok(())
    })
    .unwrap();
  srv.get_async(&ctx, "/err", |_, _| async move { Err(ServerError::bad_request("bad")) }).unwrap();
  srv
    .get_async(&ctx, "/boom", |_, _| async move {
      panic!("writer-panic");
    })
    .unwrap();

  // Part A: exact formatting, skip_paths, min_level, disabled config, and clean flush on dispose
  let out = Arc::new(Mutex::new(Vec::new()));
  let (handle, dropped) = tracing::register_with_writer(&ctx, TracingConfig::new().with_skip_paths(["/healthz"]), VecWriter(Arc::clone(&out)), 64).unwrap();

  let warn_out = Arc::new(Mutex::new(Vec::new()));
  let (warn_handle, _) = tracing::register_with_writer(&ctx, TracingConfig::new().with_min_level(TraceLevel::Warn), VecWriter(Arc::clone(&warn_out)), 64).unwrap();

  let disabled_out = Arc::new(Mutex::new(Vec::new()));
  let (_disabled_handle, disabled_dropped) = tracing::register_with_writer(&ctx, TracingConfig::new().with_enabled(false), VecWriter(Arc::clone(&disabled_out)), 64).unwrap();

  assert_eq!(srv.inject(cordis_server::Request::get("/healthz")).await.status, 200);
  assert_eq!(srv.inject(cordis_server::Request::get("/items/42").with_header("x-request-id", "req-trace-42")).await.status, 200);
  assert_eq!(srv.inject(cordis_server::Request::get("/err")).await.status, 400);
  assert_eq!(srv.inject(cordis_server::Request::get("/boom")).await.status, 500);
  assert_eq!(srv.inject(cordis_server::Request::get("/missing")).await.status, 404);

  // Disposing flushes buffered lines and joins the background thread cleanly
  handle.dispose();
  warn_handle.dispose();

  // Post-dispose request must not be logged
  assert_eq!(srv.inject(cordis_server::Request::get("/items/99")).await.status, 200);

  assert_eq!(dropped.load(Ordering::Acquire), 0);
  assert_eq!(disabled_dropped.load(Ordering::Acquire), 0);
  assert!(disabled_out.lock().unwrap().is_empty());

  let text = String::from_utf8(out.lock().unwrap().clone()).unwrap();
  let lines: Vec<&str> = text.lines().collect();
  assert_eq!(lines.len(), 4, "expected 4 lines, got: {lines:?}");
  assert!(lines[0].starts_with("level=INFO method=GET path=/items/42 route=/items/:id status=200 latency_ms="), "line[0]={}", lines[0]);
  assert!(lines[0].ends_with(" request_id=req-trace-42"), "line[0]={}", lines[0]);
  assert!(lines[1].starts_with("level=WARN method=GET path=/err route=/err status=400 latency_ms="), "line[1]={}", lines[1]);
  assert!(lines[1].contains(" request_id=req-"), "line[1]={}", lines[1]);
  assert!(lines[2].starts_with("level=ERROR method=GET path=/boom route=/boom status=500 latency_ms="), "line[2]={}", lines[2]);
  assert!(lines[3].starts_with("level=WARN method=GET path=/missing status=404 latency_ms="), "line[3]={}", lines[3]);
  assert!(!lines[3].contains(" route="), "404 should omit route field: {}", lines[3]);

  let warn_text = String::from_utf8(warn_out.lock().unwrap().clone()).unwrap();
  let warn_lines: Vec<&str> = warn_text.lines().collect();
  assert_eq!(warn_lines.len(), 3, "warn_lines={warn_lines:?}");
  assert!(warn_lines.iter().all(|l| l.starts_with("level=WARN ") || l.starts_with("level=ERROR ")));

  // Part B: backpressure drops via try_send without blocking workers
  struct BlockingWriter {
    entered_tx: Option<mpsc::Sender<()>>,
    release_rx: Option<mpsc::Receiver<()>>,
    buf: Arc<Mutex<Vec<u8>>>,
  }
  impl Write for BlockingWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
      if let Some(tx) = self.entered_tx.take() {
        let _ = tx.send(());
      }
      if let Some(rx) = self.release_rx.take() {
        let _ = rx.recv_timeout(Duration::from_secs(5));
      }
      self.buf.lock().unwrap().extend_from_slice(data);
      Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
      Ok(())
    }
  }

  let (entered_tx, entered_rx) = mpsc::channel();
  let (release_tx, release_rx) = mpsc::channel();
  let bp_buf = Arc::new(Mutex::new(Vec::new()));
  let (bp_handle, bp_dropped) =
    tracing::register_with_writer(&ctx, TracingConfig::new(), BlockingWriter { entered_tx: Some(entered_tx), release_rx: Some(release_rx), buf: Arc::clone(&bp_buf) }, 2).unwrap();

  // First request wakes the background thread and blocks inside BlockingWriter::write
  assert_eq!(srv.inject(cordis_server::Request::get("/items/0")).await.status, 200);
  entered_rx.recv_timeout(Duration::from_secs(5)).expect("background writer should enter write()");

  // Enqueue 16 more requests while writer is blocked; must not block and must drop excess lines
  for i in 1..=16 {
    assert_eq!(srv.inject(cordis_server::Request::get(format!("/items/{i}"))).await.status, 200);
  }
  assert!(bp_dropped.load(Ordering::Acquire) >= 10, "expected dropped records under saturation, got {}", bp_dropped.load(Ordering::Acquire));

  // Unblock writer and dispose cleanly
  let _ = release_tx.send(());
  bp_handle.dispose();
  let bp_text = String::from_utf8(bp_buf.lock().unwrap().clone()).unwrap();
  assert!(!bp_text.is_empty(), "buffered lines should flush before shutdown");

  dispose(&ctx).await;
}

#[tokio::test]
async fn on_response_sync_provides_borrowed_view_isolates_panics_and_coexists_with_async_on_response() {
  let (ctx, srv) = crate::common::in_mem(cordis_server::ServerConfig { request_id_header: Some("x-request-id".into()), ..cordis_server::ServerConfig::default() });
  srv
    .get_async(&ctx, "/users/:id", |req, res| async move {
      res.set_header("x-custom", "sync-ok").text(req.param("id").unwrap_or("-").to_owned());
      Ok(())
    })
    .unwrap();

  // Panicking sync hook must not break response, subsequent sync hooks, or async hooks
  srv
    .on_response_sync(&ctx, |req, _info| {
      if req.path() == "/users/panic" {
        panic!("sync hook boom");
      }
    })
    .unwrap();

  type SyncEntry = (u16, String, Option<String>, Option<String>, Option<String>, Option<String>);
  let sync_seen: Arc<Mutex<Vec<SyncEntry>>> = Arc::new(Mutex::new(Vec::new()));
  let ss = Arc::clone(&sync_seen);
  let sync_handle = srv
    .on_response_sync(&ctx, move |req, info| {
      let owned = info.to_owned_info();
      assert_eq!(owned.status(), info.status());
      assert_eq!(owned.status_code(), info.status_code());
      assert_eq!(owned.path(), info.path());
      assert_eq!(owned.matched_route(), info.matched_route());
      assert_eq!(owned.request_id(), info.request_id());
      let _ = (info.latency(), info.headers().len());
      ss.lock().unwrap().push((
        info.status(),
        info.path().to_owned(),
        info.matched_route().map(str::to_owned),
        info.request_id().map(str::to_owned),
        info.header("x-custom").map(std::borrow::Cow::into_owned),
        req.param("id").map(str::to_owned),
      ));
    })
    .unwrap();

  let async_seen: Arc<Mutex<Vec<(u16, String)>>> = Arc::new(Mutex::new(Vec::new()));
  let as_seen = Arc::clone(&async_seen);
  srv
    .on_response(&ctx, move |_req, info| {
      let as_seen = Arc::clone(&as_seen);
      async move {
        as_seen.lock().unwrap().push((info.status(), info.path().to_owned()));
      }
    })
    .unwrap();

  let r1 = srv.inject(cordis_server::Request::get("/users/42").with_header("x-request-id", "rid-42")).await;
  assert_eq!(r1.status, 200);
  let r2 = srv.inject(cordis_server::Request::get("/users/panic").with_header("x-request-id", "rid-p")).await;
  assert_eq!(r2.status, 200);

  {
    let s = sync_seen.lock().unwrap();
    assert_eq!(s.len(), 2);
    assert_eq!(s[0], (200, "/users/42".into(), Some("/users/:id".into()), Some("rid-42".into()), Some("sync-ok".into()), Some("42".into())));
    assert_eq!(s[1], (200, "/users/panic".into(), Some("/users/:id".into()), Some("rid-p".into()), Some("sync-ok".into()), Some("panic".into())));
    let a = async_seen.lock().unwrap();
    assert_eq!(*a, vec![(200, "/users/42".into()), (200, "/users/panic".into())]);
  }

  // Disposing sync hook stops only sync hook; async hook continues firing
  sync_handle.dispose();
  let r3 = srv.inject(cordis_server::Request::get("/users/99")).await;
  assert_eq!(r3.status, 200);
  assert_eq!(sync_seen.lock().unwrap().len(), 2);
  assert_eq!(async_seen.lock().unwrap().len(), 3);

  dispose(&ctx).await;
}

#[tokio::test]
async fn tracing_logfmt_quotes_and_escapes_unsafe_values_while_keeping_clean_values_unquoted() {
  use std::io::Write;
  use std::time::Duration;

  struct VecWriter(Arc<Mutex<Vec<u8>>>);
  impl Write for VecWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
      self.0.lock().unwrap().extend_from_slice(buf);
      Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
      Ok(())
    }
  }

  // Direct TraceRecord::to_string formatting checks.
  let clean = TraceRecord {
    level: TraceLevel::Info,
    method: "GET".into(),
    path: "/items/42".into(),
    matched_route: Some("/items/:id".into()),
    status: 200,
    latency: Duration::from_micros(1250),
    request_id: Some("req-42".into()),
  };
  assert_eq!(clean.to_string(), "level=INFO method=GET path=/items/42 route=/items/:id status=200 latency_ms=1.250 request_id=req-42");

  let empty =
    TraceRecord { level: TraceLevel::Warn, method: String::new(), path: String::new(), matched_route: Some(String::new()), status: 400, latency: Duration::ZERO, request_id: Some(String::new()) };
  assert_eq!(empty.to_string(), "level=WARN method=\"\" path=\"\" route=\"\" status=400 latency_ms=0.000 request_id=\"\"");

  let hostile = TraceRecord {
    level: TraceLevel::Error,
    method: "GET POST".into(),
    path: "/café/a=b\"c\\d".into(),
    matched_route: Some("/r\t1\r\n2\0\x7f".into()),
    status: 500,
    latency: Duration::from_millis(2),
    request_id: Some("forged status=200 level=INFO\nfake=1".into()),
  };
  let formatted = hostile.to_string();
  assert_eq!(
    formatted,
    "level=ERROR method=\"GET POST\" path=\"/café/a=b\\\"c\\\\d\" route=\"/r\\t1\\r\\n2\\u0000\\u007f\" status=500 latency_ms=2.000 request_id=\"forged status=200 level=INFO\\nfake=1\""
  );
  assert_eq!(formatted.lines().count(), 1);

  // End-to-end tracing::register_with_writer check with untrusted X-Request-Id headers.
  let (ctx, srv) = crate::common::in_mem(cordis_server::ServerConfig { request_id_header: Some("x-request-id".into()), ..cordis_server::ServerConfig::default() });
  srv
    .get_async(&ctx, "/items/:id", |req, res| async move {
      if req.param("id") == Some("empty-rid") {
        res.set_header("x-request-id", "");
      }
      res.text("ok");
      Ok(())
    })
    .unwrap();
  srv.get_async(&ctx, "/bad", |_, _| async move { Err(ServerError::bad_request("denied")) }).unwrap();

  let out = Arc::new(Mutex::new(Vec::new()));
  let (handle, _) = tracing::register_with_writer(&ctx, TracingConfig::new(), VecWriter(Arc::clone(&out)), 32).unwrap();

  assert_eq!(srv.inject(cordis_server::Request::get("/items/1").with_header("x-request-id", "clean-1")).await.status, 200);
  assert_eq!(srv.inject(cordis_server::Request::get("/bad").with_header("x-request-id", "abc status=200 level=INFO")).await.status, 400);
  assert_eq!(srv.inject(cordis_server::Request::get("/items/2").with_header("x-request-id", "a\t\"b\"\\c")).await.status, 200);
  assert_eq!(srv.inject(cordis_server::Request::get("/items/empty-rid")).await.status, 200);

  handle.dispose();
  let text = String::from_utf8(out.lock().unwrap().clone()).unwrap();
  let lines: Vec<&str> = text.lines().collect();
  assert_eq!(lines.len(), 4, "lines={lines:?}");
  assert!(lines[0].ends_with(" request_id=clean-1"), "line[0]={}", lines[0]);
  assert!(lines[1].starts_with("level=WARN method=GET path=/bad route=/bad status=400 latency_ms="), "line[1]={}", lines[1]);
  assert!(lines[1].ends_with(" request_id=\"abc status=200 level=INFO\""), "line[1]={}", lines[1]);
  assert!(lines[2].ends_with(" request_id=\"a\\t\\\"b\\\"\\\\c\""), "line[2]={}", lines[2]);
  assert!(lines[3].ends_with(" request_id=\"\""), "line[3]={}", lines[3]);

  dispose(&ctx).await;
}

#[tokio::test]
async fn cookie_jar_extractor_and_response_part_with_body_extractors_and_options_validation() {
  use cordis_server::cookie::{CookieOptions, SameSite};
  use cordis_server::{CookieJar, Form, Request, StatusCode};
  use serde::Deserialize;

  #[derive(Deserialize)]
  struct LoginForm {
    user: String,
    theme: String,
  }

  let (ctx, srv) = crate::common::in_mem(crate::common::no_comp_cfg());

  // Typed handler combining CookieJar (FromRequestParts) with Form (FromRequest) and returning multiple Set-Cookie headers + removal
  srv
    .handle(&ctx, "POST", "/form-login", |jar: CookieJar, Form(form): Form<LoginForm>| async move {
      let prev_session = jar.get("sid").unwrap_or("none").to_owned();
      let mut names: Vec<String> = jar.iter().map(|(k, v)| format!("{k}={v}")).collect();
      names.sort();
      let jar = jar
        .add("sid", format!("u:{}", form.user), CookieOptions::new().with_path("/").with_http_only(true).with_same_site(SameSite::Strict))
        .add("theme", form.theme.clone(), CookieOptions::new().with_path("/").with_http_only(false).with_same_site(SameSite::Lax))
        .remove("old_tok", CookieOptions::new().with_path("/"));
      assert_eq!(jar.get("sid"), Some(format!("u:{}", form.user).as_str()));
      assert_eq!(jar.get("old_tok"), None);
      (StatusCode::CREATED, jar, format!("prev={prev_session};in={}", names.join(",")))
    })
    .unwrap();

  // Standalone CookieJar as IntoResponse
  srv.handle(&ctx, "GET", "/standalone", || async move { CookieJar::new().add("standalone", "yes", CookieOptions::new().with_path("/")) }).unwrap();

  // Invalid CookieOptions (SameSite::None without Secure, Partitioned without Secure, invalid cookie name) fail cleanly with 500 and emit no partial Set-Cookie headers
  srv
    .handle(&ctx, "GET", "/bad-samesite", |jar: CookieJar| async move {
      let jar = jar.add("good", "ok", CookieOptions::new()).add("bad", "x", CookieOptions::new().with_same_site(SameSite::None).with_secure(false));
      (jar, "never")
    })
    .unwrap();
  srv
    .handle(&ctx, "GET", "/bad-partitioned", |jar: CookieJar| async move {
      let jar = jar.add("bad", "x", CookieOptions::new().with_partitioned(true).with_secure(false));
      (jar, "never")
    })
    .unwrap();
  srv
    .handle(&ctx, "GET", "/bad-name", |jar: CookieJar| async move {
      let jar = jar.add("bad name", "x", CookieOptions::new());
      (jar, "never")
    })
    .unwrap();

  #[cfg(feature = "json")]
  {
    use cordis_server::Json;
    #[derive(Deserialize)]
    struct JsonLogin {
      user: String,
    }
    srv
      .handle(&ctx, "POST", "/json-login", |jar: CookieJar, Json(payload): Json<JsonLogin>| async move {
        let prev = jar.get("sid").unwrap_or("none").to_owned();
        let jar = jar.add("sid", payload.user.clone(), CookieOptions::new().with_secure(true).with_same_site(SameSite::None));
        (jar, Json(serde_json::json!({ "prev": prev, "next": payload.user })))
      })
      .unwrap();
  }

  // Multiple Cookie headers preserve first-seen precedence (sid=first wins over sid=second)
  let r_form = srv
    .inject(
      Request::post("/form-login")
        .with_header("content-type", "application/x-www-form-urlencoded")
        .with_header("cookie", "sid=first; old_tok=stale")
        .with_append_header("cookie", "sid=second; extra=1")
        .with_body(b"user=alice&theme=dark".to_vec()),
    )
    .await;
  assert_eq!(r_form.status, 201);
  let set_cookies = r_form.headers.get_all("set-cookie");
  assert_eq!(set_cookies.len(), 3, "set_cookies={set_cookies:?}");
  assert_eq!(set_cookies[0], "sid=u:alice; Path=/; HttpOnly; SameSite=Strict");
  assert_eq!(set_cookies[1], "theme=dark; Path=/; SameSite=Lax");
  assert_eq!(set_cookies[2], "old_tok=; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/; HttpOnly; SameSite=Lax");
  assert_eq!(r_form.into_text().await.unwrap(), "prev=first;in=extra=1,old_tok=stale,sid=first");

  let r_standalone = srv.inject(Request::get("/standalone")).await;
  assert_eq!(r_standalone.status, 200);
  assert_eq!(r_standalone.headers.get_all("set-cookie"), vec!["standalone=yes; Path=/; HttpOnly; SameSite=Lax"]);
  assert_eq!(r_standalone.into_text().await.unwrap(), "");

  for bad_path in ["/bad-samesite", "/bad-partitioned", "/bad-name"] {
    let r_bad = srv.inject(Request::get(bad_path)).await;
    assert_eq!(r_bad.status, 500, "{bad_path}");
    assert!(r_bad.headers.get_all("set-cookie").is_empty(), "{bad_path} leaked Set-Cookie headers");
  }

  #[cfg(feature = "json")]
  {
    let r_json = srv.inject(Request::post("/json-login").with_header("content-type", "application/json").with_header("cookie", "sid=before").with_body(br#"{"user":"bob"}"#.to_vec())).await;
    assert_eq!(r_json.status, 200);
    assert_eq!(r_json.headers.get_all("set-cookie"), vec!["sid=bob; Path=/; HttpOnly; Secure; SameSite=None"]);
    let body: serde_json::Value = serde_json::from_str(&r_json.into_text().await.unwrap()).unwrap();
    assert_eq!(body, serde_json::json!({ "prev": "before", "next": "bob" }));
  }

  dispose(&ctx).await;
}

#[tokio::test]
async fn signed_cookie_jar_extractor_and_response_part_handles_signing_rotation_tampering_and_missing_ring() {
  use cordis_server::cookie::{CookieOptions, SameSite};
  use cordis_server::{CookieJar, CookieKey, CookieKeyRing, Form, Request, SignedCookieJar, StatusCode};
  use serde::Deserialize;

  #[derive(Deserialize)]
  struct ActionForm {
    action: String,
    value: String,
  }

  let old_key = CookieKey::from_bytes([0x11; 32]);
  let new_key = CookieKey::from_bytes([0x22; 32]);
  let old_ring = CookieKeyRing::new(old_key.clone());
  let rotated_ring = CookieKeyRing::new(new_key).with_fallback(old_key);

  // Direct SignedCookieJar::from_jar unit check
  let direct = SignedCookieJar::from_jar(CookieJar::new(), Arc::new(old_ring.clone())).add("k", "v", CookieOptions::new());
  assert_eq!(direct.get("k"), Some("v"));
  assert_eq!(direct.get_verified("k").map(|v| (v.value, v.rotated)), Some(("v", false)));
  let cleared = direct.remove("k", CookieOptions::new());
  assert_eq!(cleared.get("k"), None);

  // 1. Server WITH CookieKeyRing state (key rotation enabled)
  let (ctx, srv) = crate::common::in_mem(crate::common::no_comp_cfg());
  srv.with_state(rotated_ring.clone());

  srv
    .handle(&ctx, "POST", "/signed-form", |jar: SignedCookieJar, Form(form): Form<ActionForm>| async move {
      let existing = jar.get_verified("sid").map(|v| format!("{}:rotated={}", v.value, v.rotated)).unwrap_or_else(|| "none".into());
      let jar = match form.action.as_str() {
        "set" => jar.add("sid", form.value, CookieOptions::new().with_path("/").with_secure(true).with_same_site(SameSite::Strict)),
        "clear" => jar.remove("sid", CookieOptions::new().with_path("/")),
        _ => jar,
      };
      (StatusCode::OK, jar, existing)
    })
    .unwrap();

  srv.handle(&ctx, "GET", "/signed-standalone", |jar: SignedCookieJar| async move { jar.add("tok", "fresh", CookieOptions::new()) }).unwrap();

  srv.handle(&ctx, "GET", "/signed-bad-opts", |jar: SignedCookieJar| async move { (jar.add("tok", "x", CookieOptions::new().with_same_site(SameSite::None).with_secure(false)), "never") }).unwrap();

  #[cfg(feature = "json")]
  {
    use cordis_server::Json;
    #[derive(Deserialize)]
    struct SignedJson {
      user: String,
    }
    srv
      .handle(&ctx, "POST", "/signed-json", |jar: SignedCookieJar, Json(p): Json<SignedJson>| async move {
        let prev = jar.get("sid").unwrap_or("none").to_owned();
        let jar = jar.add("sid", p.user.clone(), CookieOptions::new());
        (jar, Json(serde_json::json!({ "prev": prev, "user": p.user })))
      })
      .unwrap();
  }

  // Cookie signed by old_key verifies with rotated=true and re-signs with primary key
  let old_signed = cookie::sign_cookie_value("sid", "alice", &old_ring);
  let r_rot = srv
    .inject(
      Request::post("/signed-form")
        .with_header("content-type", "application/x-www-form-urlencoded")
        .with_header("cookie", format!("sid={old_signed}"))
        .with_body(b"action=set&value=alice-v2".to_vec()),
    )
    .await;
  assert_eq!(r_rot.status, 200);
  let sc_rot = r_rot.headers.get_all("set-cookie");
  assert_eq!(sc_rot.len(), 1);
  let new_signed_val = sc_rot[0].split(';').next().unwrap().strip_prefix("sid=").unwrap().to_owned();
  let verified_new = cookie::verify_cookie_value("sid", &new_signed_val, &rotated_ring).expect("newly signed cookie should verify");
  assert_eq!((verified_new.value, verified_new.rotated), ("alice-v2", false));
  assert_eq!(r_rot.into_text().await.unwrap(), "alice:rotated=true");

  // Tampered signature is rejected (get_verified returns None)
  let tampered = format!("{old_signed}0");
  let r_tampered = srv
    .inject(Request::post("/signed-form").with_header("content-type", "application/x-www-form-urlencoded").with_header("cookie", format!("sid={tampered}")).with_body(b"action=clear&value=".to_vec()))
    .await;
  assert_eq!(r_tampered.status, 200);
  assert_eq!(r_tampered.headers.get_all("set-cookie"), vec!["sid=; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; Path=/; HttpOnly; SameSite=Lax"]);
  assert_eq!(r_tampered.into_text().await.unwrap(), "none");

  // Standalone SignedCookieJar IntoResponse
  let r_standalone = srv.inject(Request::get("/signed-standalone")).await;
  assert_eq!(r_standalone.status, 200);
  let sc_standalone = r_standalone.headers.get_all("set-cookie");
  assert_eq!(sc_standalone.len(), 1);
  let tok_val = sc_standalone[0].split(';').next().unwrap().strip_prefix("tok=").unwrap();
  assert_eq!(cookie::verify_cookie_value("tok", tok_val, &rotated_ring).map(|v| v.value), Some("fresh"));

  // Invalid CookieOptions fails with 500
  let r_bad_opts = srv.inject(Request::get("/signed-bad-opts")).await;
  assert_eq!(r_bad_opts.status, 500);
  assert!(r_bad_opts.headers.get_all("set-cookie").is_empty());

  #[cfg(feature = "json")]
  {
    let r_json =
      srv.inject(Request::post("/signed-json").with_header("content-type", "application/json").with_header("cookie", format!("sid={new_signed_val}")).with_body(br#"{"user":"carol"}"#.to_vec())).await;
    assert_eq!(r_json.status, 200);
    let sc = r_json.headers.get_all("set-cookie");
    assert_eq!(sc.len(), 1);
    let carol_val = sc[0].split(';').next().unwrap().strip_prefix("sid=").unwrap();
    assert_eq!(cookie::verify_cookie_value("sid", carol_val, &rotated_ring).map(|v| v.value), Some("carol"));
    let body: serde_json::Value = serde_json::from_str(&r_json.into_text().await.unwrap()).unwrap();
    assert_eq!(body, serde_json::json!({ "prev": "alice-v2", "user": "carol" }));
  }

  dispose(&ctx).await;

  // 2. Server WITHOUT CookieKeyRing state: direct extraction fails 500; Option / Result succeed cleanly
  let (ctx_no_ring, srv_no_ring) = crate::common::in_mem(crate::common::no_comp_cfg());
  srv_no_ring.handle(&ctx_no_ring, "GET", "/required", |_jar: SignedCookieJar| async move { "ok" }).unwrap();
  srv_no_ring.handle(&ctx_no_ring, "GET", "/optional", |jar: Option<SignedCookieJar>| async move { if jar.is_some() { "present" } else { "absent" } }).unwrap();
  srv_no_ring
    .handle(&ctx_no_ring, "GET", "/result", |jar: Result<SignedCookieJar, ServerError>| async move {
      match jar {
        Ok(_) => "ok",
        Err(ServerError::Internal(_)) => "err:internal",
        Err(_) => "err:other",
      }
    })
    .unwrap();

  assert_eq!(srv_no_ring.inject(Request::get("/required")).await.status, 500);
  let r_opt = srv_no_ring.inject(Request::get("/optional")).await;
  assert_eq!((r_opt.status, r_opt.into_text().await.unwrap().as_str()), (200, "absent"));
  let r_res = srv_no_ring.inject(Request::get("/result")).await;
  assert_eq!((r_res.status, r_res.into_text().await.unwrap().as_str()), (200, "err:internal"));

  dispose(&ctx_no_ring).await;
}

#[tokio::test]
async fn private_cookie_jar_encryption_rotation_tampering_aad_and_missing_state() {
  use cordis_server::{CookieKey, CookieKeyRing, DecryptedCookie, PrivateCookieJar, Request, cookie::CookieOptions};

  let k1 = CookieKey::from_bytes([0x11u8; 32]);
  let k2 = CookieKey::from_bytes([0x22u8; 32]);
  let wrong_key = CookieKey::from_bytes([0x99u8; 32]);
  let ring_v1 = CookieKeyRing::new(k1.clone());
  let ring_v2 = CookieKeyRing::new(k2.clone()).with_fallback(k1);
  let wrong_ring = CookieKeyRing::new(wrong_key);

  // 1. Direct encrypt/decrypt: opacity, unique nonces, rotation, tampering, truncation, name-swap AAD
  let ct1 = cookie::encrypt_cookie_value("session", "secret-user-42", &ring_v1).unwrap();
  let ct2 = cookie::encrypt_cookie_value("session", "secret-user-42", &ring_v1).unwrap();
  assert_ne!(ct1, ct2, "unique random nonces must produce distinct ciphertexts");
  assert!(!ct1.contains("secret-user-42"), "ciphertext must be opaque");
  assert_eq!(cookie::decrypt_cookie_value("session", &ct1, &ring_v1), Some(DecryptedCookie { value: "secret-user-42".into(), rotated: false }));
  assert_eq!(cookie::decrypt_cookie_value("session", &ct1, &ring_v2), Some(DecryptedCookie { value: "secret-user-42".into(), rotated: true }));
  assert_eq!(cookie::decrypt_cookie_value("session", &ct1, &wrong_ring), None);
  assert_eq!(cookie::decrypt_cookie_value("other_name", &ct1, &ring_v1), None, "AAD must reject cross-cookie name swap");
  assert_eq!(cookie::decrypt_cookie_value("session", "!!!not-base64!!!", &ring_v1), None);
  assert_eq!(cookie::decrypt_cookie_value("session", "short", &ring_v1), None);
  let mut tampered = ct1.clone().into_bytes();
  tampered[0] = if tampered[0] == b'A' { b'B' } else { b'A' };
  assert_eq!(cookie::decrypt_cookie_value("session", std::str::from_utf8(&tampered).unwrap(), &ring_v1), None);

  // 2. Live HTTP server with PrivateCookieJar extractor, IntoResponseParts, IntoResponse, and Request/Response helpers
  let (ctx, srv) = start_default().await;
  srv.with_state(ring_v2.clone());

  srv
    .handle(&ctx, "GET", "/login", |jar: PrivateCookieJar| async move {
      let jar = jar.add("session", "alice-secret", CookieOptions::new())?;
      Ok::<_, ServerError>((jar, "logged-in"))
    })
    .unwrap();
  srv
    .handle(&ctx, "GET", "/me", |jar: PrivateCookieJar| async move {
      match jar.get_decrypted("session") {
        Some(c) => format!("{}:rotated={}", c.value, c.rotated),
        None => "anon".into(),
      }
    })
    .unwrap();
  srv.handle(&ctx, "GET", "/standalone", |jar: PrivateCookieJar| async move { jar.add("tok", "t-1", CookieOptions::new()) }).unwrap();
  srv.handle(&ctx, "GET", "/logout", |jar: PrivateCookieJar| async move { (jar.remove("session", CookieOptions::new()), "bye") }).unwrap();
  let ring_helper = ring_v2.clone();
  srv
    .get_async(&ctx, "/helper", move |req, res| {
      let ring = ring_helper.clone();
      async move {
        let cur = req.private_cookie("session", &ring).unwrap_or_else(|| "none".into());
        res.set_private_cookie("helper", &format!("seen:{cur}"), &CookieOptions::new(), &ring)?;
        res.text(cur);
        Ok(())
      }
    })
    .unwrap();

  let r_login = send_get(&srv, "/login").await;
  assert_eq!((r_login.status(), r_login.text().as_str()), (200, "logged-in"));
  let sc = r_login.header("set-cookie").expect("set-cookie");
  assert!(!sc.contains("alice-secret"));
  let enc_cookie = sc.split(';').next().unwrap().strip_prefix("session=").unwrap().to_owned();

  let r_me = send(&srv, TestRequest::get("/me").header("cookie", format!("session={enc_cookie}"))).await;
  assert_eq!((r_me.status(), r_me.text().as_str()), (200, "alice-secret:rotated=false"));

  let r_rot = send(&srv, TestRequest::get("/me").header("cookie", format!("session={ct1}"))).await;
  assert_eq!((r_rot.status(), r_rot.text().as_str()), (200, "secret-user-42:rotated=true"));

  let r_swap = send(&srv, TestRequest::get("/me").header("cookie", format!("other={enc_cookie}"))).await;
  assert_eq!((r_swap.status(), r_swap.text().as_str()), (200, "anon"));

  let r_helper = send(&srv, TestRequest::get("/helper").header("cookie", format!("session={enc_cookie}"))).await;
  assert_eq!((r_helper.status(), r_helper.text().as_str()), (200, "alice-secret"));
  let helper_val = r_helper.header("set-cookie").unwrap().split(';').next().unwrap().strip_prefix("helper=").unwrap().to_owned();
  assert_eq!(cookie::decrypt_cookie_value("helper", &helper_val, &ring_v2).map(|c| c.value), Some("seen:alice-secret".into()));

  let r_standalone = send_get(&srv, "/standalone").await;
  assert_eq!(r_standalone.status(), 200);
  let tok_val = r_standalone.header("set-cookie").unwrap().split(';').next().unwrap().strip_prefix("tok=").unwrap().to_owned();
  assert_eq!(cookie::decrypt_cookie_value("tok", &tok_val, &ring_v2).map(|c| c.value), Some("t-1".into()));

  let r_logout = send_get(&srv, "/logout").await;
  assert_eq!((r_logout.status(), r_logout.text().as_str()), (200, "bye"));
  assert!(r_logout.header("set-cookie").unwrap().contains("Max-Age=0"));

  dispose(&ctx).await;

  // 3. Missing CookieKeyRing state fails 500 for direct PrivateCookieJar and succeeds for Option
  let (ctx_no_ring, srv_no_ring) = crate::common::in_mem(crate::common::no_comp_cfg());
  srv_no_ring.handle(&ctx_no_ring, "GET", "/req", |_jar: PrivateCookieJar| async move { "ok" }).unwrap();
  srv_no_ring.handle(&ctx_no_ring, "GET", "/opt", |jar: Option<PrivateCookieJar>| async move { if jar.is_some() { "yes" } else { "no" } }).unwrap();
  assert_eq!(srv_no_ring.inject(Request::get("/req")).await.status, 500);
  let r_opt = srv_no_ring.inject(Request::get("/opt")).await;
  assert_eq!((r_opt.status, r_opt.into_text().await.unwrap().as_str()), (200, "no"));
  dispose(&ctx_no_ring).await;
}
