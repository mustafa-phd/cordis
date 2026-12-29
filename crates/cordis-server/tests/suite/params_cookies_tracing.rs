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
        let out = next().await;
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
        let out = next().await;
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
  server.all(&ctx, "/users/:outer_id/*rest", async_middleware(|_req, _res, next| async move { next().await }), RouteOptions::new()).unwrap();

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
      let mapped: Vec<String> = keys.iter().map(|k| format!("{k}={}", map.get(*k).map(String::as_str).unwrap_or("<none>"))).collect();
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
          content_encoding: info.header("content-encoding").map(|v| v.into_owned()),
          content_type_options: info.header("x-content-type-options").map(|v| v.into_owned()),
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
