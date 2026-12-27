use std::sync::{Arc, Weak};

use cordis_core::Context;
use cordis_server::{ErrorFormat, HttpError, RouteOptions, Server, ServerConfig, ServerError, ServerErrorEvent, ServerIntercept};

use crate::common::{TraceLog, decode_error_fields, dispose, expected_error_ct, get_sync, in_mem, inject_get, inject_req, on_cascade};

fn err_status(err: &ServerError) -> u16 {
  match err {
    ServerError::Http(h) => h.status,
    _ => 500,
  }
}

fn err_code(err: &ServerError) -> Option<&str> {
  match err {
    ServerError::Http(h) => h.code.as_deref(),
    _ => None,
  }
}

#[tokio::test(start_paused = true)]
async fn scoped_error_hooks_isolate_sibling_groups_across_errors_panics_timeouts_404_and_405() {
  let (ctx, server) = in_mem(ServerConfig::default());

  let api = server.group(&ctx, "/api");
  api
    .on_error(|err, req, res| async move {
      let st = err_status(&err);
      res.status(st).set_header("content-type", "application/json").set_header("x-err-scope", "api").text(format!("{{\"scope\":\"api\",\"status\":{st},\"path\":\"{}\"}}", req.path()));
      Ok(())
    })
    .unwrap();
  api
    .get_async("/ok", |_, res| async move {
      res.text("api-ok");
      Ok(())
    })
    .unwrap();
  api.get_async("/fail", |_, _| async move { Err(ServerError::bad_request("bad api payload")) }).unwrap();
  api.get_async("/panic", |_, _| async move { panic!("api-boom") }).unwrap();
  api
    .on_with_options("GET", "/slow", RouteOptions::new().with_timeout_ms(25), |_, _| async move {
      futures_util::future::pending::<()>().await;
      Ok(())
    })
    .unwrap();

  let app = server.group(&ctx, "/app");
  app
    .on_error(|err, req, res| async move {
      let st = err_status(&err);
      res.status(st).set_header("content-type", "text/html").set_header("x-err-scope", "app").text(format!("<h1>app-error:{st}:{}</h1>", req.path()));
      Ok(())
    })
    .unwrap();
  app
    .get_async("/ok", |_, res| async move {
      res.text("app-ok");
      Ok(())
    })
    .unwrap();
  app.get_async("/fail", |_, _| async move { Err(ServerError::forbidden("no app access")) }).unwrap();
  app.get_async("/panic", |_, _| async move { panic!("app-boom") }).unwrap();
  app
    .on_with_options("GET", "/slow", RouteOptions::new().with_timeout_ms(25), |_, _| async move {
      futures_util::future::pending::<()>().await;
      Ok(())
    })
    .unwrap();

  // Happy paths succeed without triggering error hooks
  let (st, hdrs, body) = inject_get(&server, "/api/ok").await;
  assert_eq!((st, hdrs.get("x-err-scope"), String::from_utf8(body).unwrap().as_str()), (200, None, "api-ok"));
  let (st, hdrs, body) = inject_get(&server, "/app/ok").await;
  assert_eq!((st, hdrs.get("x-err-scope"), String::from_utf8(body).unwrap().as_str()), (200, None, "app-ok"));

  // /api errors: handler error, panic, timeout, 404, 405
  for (method, path, expected_st) in [("GET", "/api/fail", 400), ("GET", "/api/panic", 500), ("GET", "/api/slow", 408), ("GET", "/api/missing", 404), ("POST", "/api/ok", 405)] {
    let (st, hdrs, body) = inject_req(&server, method, path, &[], b"").await;
    assert_eq!(st, expected_st, "{method} {path}");
    assert_eq!(hdrs.get("x-err-scope"), Some("api"), "{method} {path}");
    assert_eq!(hdrs.get("content-type"), Some("application/json"), "{method} {path}");
    assert_eq!(String::from_utf8(body).unwrap(), format!("{{\"scope\":\"api\",\"status\":{expected_st},\"path\":\"{path}\"}}"), "{method} {path}");
  }

  // /app errors: handler error, panic, timeout, 404, 405
  for (method, path, expected_st) in [("GET", "/app/fail", 403), ("GET", "/app/panic", 500), ("GET", "/app/slow", 408), ("GET", "/app/missing", 404), ("POST", "/app/ok", 405)] {
    let (st, hdrs, body) = inject_req(&server, method, path, &[], b"").await;
    assert_eq!(st, expected_st, "{method} {path}");
    assert_eq!(hdrs.get("x-err-scope"), Some("app"), "{method} {path}");
    assert_eq!(hdrs.get("content-type"), Some("text/html"), "{method} {path}");
    assert_eq!(String::from_utf8(body).unwrap(), format!("<h1>app-error:{expected_st}:{path}</h1>"), "{method} {path}");
  }

  // Segment-boundary isolation: /apiv2 and /app-extra must not match /api or /app
  for path in ["/apiv2/missing", "/app-extra/missing", "/other"] {
    let (st, hdrs, _) = inject_get(&server, path).await;
    assert_eq!((st, hdrs.get("x-err-scope"), hdrs.get("content-type")), (404, None, Some(expected_error_ct(ErrorFormat::Legacy))), "{path}");
  }

  dispose(&ctx).await;
}

#[tokio::test]
async fn scoped_error_hooks_cascade_longest_prefix_first_bubble_transform_and_override() {
  let (ctx, server) = in_mem(ServerConfig::default());
  let trace = TraceLog::new();

  let api = server.group(&ctx, "/api");
  let v2 = api.group("/v2");

  // Routes under /api/v2
  v2.get_async("/bubble", |_, _| async move { Err(ServerError::bad_request("v2-raw").with_code("V2_RAW")) }).unwrap();
  v2.get_async("/recover", |_, _| async move { Err(ServerError::internal("recoverable")) }).unwrap();
  v2.get_async("/panic-hook", |_, _| async move { Err(ServerError::not_found("missing-v2")) }).unwrap();

  // /api/v2 scoped hook: transforms on /bubble, recovers on /recover, panics on /panic-hook
  let t = trace.clone();
  v2.on_error(move |err, req, res| {
    let t = t.clone();
    async move {
      t.push(format!("v2:{}:{}", err_status(&err), err_code(&err).unwrap_or("-")));
      match req.path() {
        "/api/v2/bubble" => Err(HttpError::new(422, Some("v2-mapped")).with_code("V2_MAPPED").into()),
        "/api/v2/recover" => {
          res.status(200).set_header("x-recovered", "v2").text("recovered-by-v2");
          Ok(())
        }
        "/api/v2/panic-hook" => panic!("v2-hook-panicked"),
        _ => Ok(()),
      }
    }
  })
  .unwrap();

  // /api parent scoped hook: escalates 422 -> 502 on /bubble, passes through otherwise
  let t = trace.clone();
  api
    .on_error(move |err, _, _| {
      let t = t.clone();
      async move {
        t.push(format!("api:{}:{}", err_status(&err), err_code(&err).unwrap_or("-")));
        if err_code(&err) == Some("V2_MAPPED") {
          return Err(HttpError::new(502, Some("api-escalated")).with_code("API_ESC").into());
        }
        Ok(())
      }
    })
    .unwrap();

  // Root scoped hook via prefix_on_error("/")
  let t = trace.clone();
  server
    .prefix_on_error(&ctx, "/", move |err, _, _| {
      let t = t.clone();
      async move {
        t.push(format!("root-scoped:{}:{}", err_status(&err), err_code(&err).unwrap_or("-")));
        Ok(())
      }
    })
    .unwrap();

  // Global Server::on_error
  let t = trace.clone();
  server
    .on_error(&ctx, move |err, _, _| {
      let t = t.clone();
      async move {
        t.push(format!("global:{}:{}", err_status(&err), err_code(&err).unwrap_or("-")));
        Ok(())
      }
    })
    .unwrap();

  // ServerErrorEvent runs after global on_error
  let t = trace.clone();
  on_cascade::<ServerErrorEvent, _, _>(&ctx, move |p, next| {
    let t = t.clone();
    async move {
      t.push(format!("event:{}:{}", err_status(&p.error), err_code(&p.error).unwrap_or("-")));
      next().await
    }
  });

  // 1. Bubbling + error transformation from /api/v2 -> /api -> root-scoped -> global -> event -> default error body
  trace.clear();
  let (st, hdrs, body) = inject_get(&server, "/api/v2/bubble").await;
  let (err_st, err_msg, err_cd) = decode_error_fields(ErrorFormat::Legacy, &body);
  assert_eq!((st, hdrs.get("content-type")), (502, Some(expected_error_ct(ErrorFormat::Legacy))));
  assert_eq!((err_st, err_msg.as_str(), err_cd.as_deref()), (502, "api-escalated", Some("API_ESC")));
  assert_eq!(trace.snapshot(), vec!["v2:400:V2_RAW", "api:422:V2_MAPPED", "root-scoped:502:API_ESC", "global:502:API_ESC", "event:502:API_ESC"]);

  // 2. Override / recovery short-circuits parent scoped, root scoped, global, and event
  trace.clear();
  let (st, hdrs, body) = inject_get(&server, "/api/v2/recover").await;
  assert_eq!((st, hdrs.get("x-recovered"), String::from_utf8(body).unwrap().as_str()), (200, Some("v2"), "recovered-by-v2"));
  assert_eq!(trace.snapshot(), vec!["v2:500:-"]);

  // 3. Panic inside a scoped error hook is caught and bubbles to parent/global hooks
  trace.clear();
  let (st, _, _) = inject_get(&server, "/api/v2/panic-hook").await;
  assert_eq!(st, 404);
  assert_eq!(trace.snapshot(), vec!["v2:404:-", "api:404:-", "root-scoped:404:-", "global:404:-", "event:404:-"]);

  dispose(&ctx).await;
}

#[tokio::test]
async fn scoped_error_hooks_compose_server_intercept_and_clean_up_on_disposal() {
  let (ctx, server) = in_mem(ServerConfig::default());

  // ServerIntercept composition
  let tenant_ctx = ctx.intercept::<Server>(ServerIntercept { path: Some("/tenant".into()) });
  let tenant_api = server.group(&tenant_ctx, "/api");
  tenant_api.get_async("/err", |_, _| async move { Err(ServerError::bad_request("tenant-fail")) }).unwrap();
  let tok_handle = Arc::new(());
  let weak_handle: Weak<()> = Arc::downgrade(&tok_handle);
  let handle = tenant_api
    .on_error(move |_, _, res| {
      let _keep = Arc::clone(&tok_handle);
      async move {
        res.status(418).text("tenant-api-err");
        Ok(())
      }
    })
    .unwrap();

  let (st, _, body) = inject_get(&server, "/tenant/api/err").await;
  assert_eq!((st, String::from_utf8(body).unwrap().as_str()), (418, "tenant-api-err"));

  // Non-intercepted /api/err must NOT match /tenant/api scoped hook
  get_sync(&server, &ctx, "/api/err", |_, _| Err(ServerError::bad_request("plain-api-fail")));
  let (st, hdrs, _) = inject_get(&server, "/api/err").await;
  assert_eq!((st, hdrs.get("content-type")), (400, Some(expected_error_ct(ErrorFormat::Legacy))));

  // Explicit handle disposal removes the hook and drops captured state with no leaks
  handle.dispose();
  assert!(weak_handle.upgrade().is_none(), "disposed scoped error hook closure must be dropped immediately");
  let (st, hdrs, _) = inject_get(&server, "/tenant/api/err").await;
  assert_eq!((st, hdrs.get("content-type")), (400, Some(expected_error_ct(ErrorFormat::Legacy))));

  // Context disposal cleanup + interaction with global error hook flag
  let global_handle = server
    .on_error(&ctx, |_, _, res| async move {
      res.status(503).text("global-fallback");
      Ok(())
    })
    .unwrap();

  let plugin_ctx = Context::new();
  let tok_plugin = Arc::new(());
  let weak_plugin: Weak<()> = Arc::downgrade(&tok_plugin);
  server
    .prefix_on_error(&plugin_ctx, "/plugin", move |_, _, res| {
      let _keep = Arc::clone(&tok_plugin);
      async move {
        res.status(409).text("plugin-scoped");
        Ok(())
      }
    })
    .unwrap();

  let (st, _, body) = inject_get(&server, "/plugin/missing").await;
  assert_eq!((st, String::from_utf8(body).unwrap().as_str()), (409, "plugin-scoped"));

  // Disposing global hook must keep scoped hook active (has_error_hooks stays true)
  global_handle.dispose();
  let (st, _, body) = inject_get(&server, "/plugin/missing").await;
  assert_eq!((st, String::from_utf8(body).unwrap().as_str()), (409, "plugin-scoped"));

  // Disposing plugin Context removes the scoped hook and drops captured state
  dispose(&plugin_ctx).await;
  assert!(weak_plugin.upgrade().is_none(), "context-disposed scoped error hook closure must be dropped");
  let (st, hdrs, _) = inject_get(&server, "/plugin/missing").await;
  assert_eq!((st, hdrs.get("content-type")), (404, Some(expected_error_ct(ErrorFormat::Legacy))));

  // Server::close clears remaining scoped error hooks without leaking
  let tok_close = Arc::new(());
  let weak_close: Weak<()> = Arc::downgrade(&tok_close);
  server
    .prefix_on_error(&ctx, "/close-check", move |_, _, res| {
      let _keep = Arc::clone(&tok_close);
      async move {
        res.status(500).text("close-check");
        Ok(())
      }
    })
    .unwrap();
  let (st, _, body) = inject_get(&server, "/close-check/x").await;
  assert_eq!((st, String::from_utf8(body).unwrap().as_str()), (500, "close-check"));
  server.close().await;
  assert!(weak_close.upgrade().is_none(), "server.close must clear and drop scoped error hooks");

  dispose(&ctx).await;
}
