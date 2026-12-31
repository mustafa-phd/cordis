use std::future::Ready;
use std::marker::PhantomData;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use cordis_integrity::codec::encode_postcard;
use cordis_server::{
  BodyLimit, Extension, Form, FromRequestParts, Handler, Headers, MatchedPath, POSTCARD_CONTENT_TYPE, Path, Postcard, Query, Request, RouteOptions, ServerConfig, ServerError, ServerRouteCheckEvent,
  State, Text, async_middleware, typed_handler,
};
#[cfg(feature = "json")]
use cordis_server::{Json, StatusCode};
use serde::{Deserialize, Serialize};

use crate::common::{TestRequest, assert_internal_err, check_405, check_gets, check_inject, dispose, get_sync, get_text, in_mem, send, send_get, send_post, start_no_comp};

#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
struct UserPath {
  id: u64,
}
#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
struct SearchQuery {
  q: String,
  #[serde(default)]
  page: u32,
}
#[derive(Debug, Deserialize, Serialize, PartialEq, Eq)]
struct ItemPayload {
  name: String,
  count: u32,
}
#[derive(Debug)]
struct AppLabel(&'static str);
#[derive(Debug)]
struct MissingState;
#[derive(Debug)]
struct ReqUser(String);
#[derive(Debug)]
struct MissingExt;

#[tokio::test]
async fn typed_extractors_on_server_and_route_group() {
  let (ctx, srv) = in_mem(ServerConfig::default());
  srv.with_state(AppLabel("cordis-app"));
  srv
    .wrap(&ctx, |req, _, next| async move {
      if let Some(u) = req.header("x-user") {
        req.insert_ext(ReqUser(u.into_owned()));
      }
      next.run().await
    })
    .unwrap();
  srv.handle(&ctx, "GET", "/zero", || async { "zero-ok" }).unwrap();
  srv.handle(&ctx, "GET", "/raw", |req: Request| async move { format!("method={};path={}", req.method(), req.path()) }).unwrap();
  srv
    .handle(&ctx, "GET", "/users/:id", |Path(p): Path<UserPath>, Query(q): Query<SearchQuery>, State(st): State<AppLabel>, Extension(user): Extension<ReqUser>, hdrs: Headers| async move {
      format!("id={};q={};page={};app={};user={};hdr={}", p.id, q.q, q.page, st.0, user.0, hdrs.get_first("x-trace").unwrap_or("none"))
    })
    .unwrap();
  srv
    .handle(&ctx, "GET", "/optional-ext", |opt_ext: Option<Extension<ReqUser>>, res_q: Result<Query<SearchQuery>, ServerError>, opt_st: Option<State<MissingState>>| async move {
      let user = opt_ext.map_or("anon", |Extension(e)| if e.0 == "alice" { "alice" } else { "other" });
      format!("user={user};q_ok={};st={}", res_q.is_ok(), opt_st.is_some())
    })
    .unwrap();
  srv.handle(&ctx, "POST", "/bytes", |body: Bytes| async move { format!("len={}", body.len()) }).unwrap();
  srv.handle(&ctx, "POST", "/text", |body: String| async move { format!("echo:{body}") }).unwrap();
  srv.handle(&ctx, "POST", "/form", |Form(item): Form<ItemPayload>| async move { format!("form:{}:{}", item.name, item.count) }).unwrap();
  srv.handle(&ctx, "POST", "/postcard", |Postcard(item): Postcard<ItemPayload>| async move { Postcard(ItemPayload { name: format!("ok:{}", item.name), count: item.count + 1 }) }).unwrap();
  #[cfg(feature = "json")]
  srv.handle(&ctx, "POST", "/json", |Json(item): Json<ItemPayload>| async move { (StatusCode::CREATED, Json(ItemPayload { name: format!("ok:{}", item.name), count: item.count + 1 })) }).unwrap();
  srv
    .handle(
      &ctx,
      "POST",
      "/eight/:id",
      |Path(p): Path<UserPath>,
       Query(q): Query<SearchQuery>,
       State(st): State<AppLabel>,
       Extension(u): Extension<ReqUser>,
       h: Headers,
       opt: Option<State<MissingState>>,
       res: Result<Extension<MissingExt>, ServerError>,
       body: String| async move { format!("{}:{}:{}:{}:{}:{}:{}:{}", p.id, q.q, st.0, u.0, h.get_first("x-k").unwrap_or("-"), opt.is_some(), res.is_err(), body) },
    )
    .unwrap();
  let api = srv.group(&ctx, "/api");
  api.handle("GET", "/ping", || async { Text("group-pong") }).unwrap();
  api.handle_with_options("POST", "/small", RouteOptions::new().with_body_limit(BodyLimit::Bytes(4)), |body: Bytes| async move { format!("small={}", body.len()) }).unwrap();
  srv.get(&ctx, "/direct-typed", typed_handler(|State(st): State<AppLabel>| async move { st.0 }), RouteOptions::new()).unwrap();

  for (req, status, body) in [
    (Request::get("/zero"), 200, "zero-ok"),
    (Request::get("/raw"), 200, "method=GET;path=/raw"),
    (Request::get("/users/42?q=rust&page=3").with_header("x-user", "alice").with_header("x-trace", "t1"), 200, "id=42;q=rust;page=3;app=cordis-app;user=alice;hdr=t1"),
    (Request::get("/optional-ext"), 200, "user=anon;q_ok=false;st=false"),
    (Request::get("/optional-ext?q=hi").with_header("x-user", "alice"), 200, "user=alice;q_ok=true;st=false"),
    (Request::post("/bytes").with_body(b"abcde".to_vec()), 200, "len=5"),
    (Request::post("/text").with_text("hello"), 200, "echo:hello"),
    (Request::post("/form").with_header("content-type", "application/x-www-form-urlencoded").with_body(b"name=bolt&count=9".to_vec()), 200, "form:bolt:9"),
    (Request::post("/eight/7?q=ok").with_header("x-user", "bob").with_header("x-k", "v").with_text("payload"), 200, "7:ok:cordis-app:bob:v:false:true:payload"),
    (Request::get("/api/ping"), 200, "group-pong"),
    (Request::post("/api/small").with_body(b"1234".to_vec()), 200, "small=4"),
    (Request::post("/api/small").with_body(b"12345".to_vec()), 413, ""),
    (Request::get("/direct-typed"), 200, "cordis-app"),
  ] {
    check_inject(&srv, req, status, body).await;
  }
  let pc_body = encode_postcard(&ItemPayload { name: "wire".into(), count: 10 }).unwrap();
  let r_pc = srv.inject(Request::post("/postcard").with_header("content-type", POSTCARD_CONTENT_TYPE).with_body(pc_body)).await;
  assert_eq!(r_pc.status, 200);
  assert_eq!(cordis_integrity::codec::decode_postcard::<ItemPayload>(&r_pc.bytes().await.unwrap()).unwrap(), ItemPayload { name: "ok:wire".into(), count: 11 });
  #[cfg(feature = "json")]
  {
    let r_json = srv.inject(Request::post("/json").with_json(&ItemPayload { name: "box".into(), count: 5 }).unwrap()).await;
    assert_eq!(r_json.status, 201);
    assert_eq!(r_json.into_json::<ItemPayload>().await.unwrap(), ItemPayload { name: "ok:box".into(), count: 6 });
  }
}

#[tokio::test]
async fn extractor_error_status_codes_and_on_error_hook() {
  let (ctx, srv) = in_mem(ServerConfig::default());
  let seen = Arc::new(Mutex::new(Vec::<String>::new()));
  let seen_ref = Arc::clone(&seen);
  srv
    .on_error(&ctx, move |err, _, _| {
      seen_ref.lock().unwrap().push(err.to_string());
      async { Ok(()) }
    })
    .unwrap();
  srv.handle(&ctx, "GET", "/path/:id", |Path(p): Path<UserPath>| async move { format!("{}", p.id) }).unwrap();
  srv.handle(&ctx, "GET", "/query", |Query(q): Query<SearchQuery>| async move { q.q }).unwrap();
  srv.handle(&ctx, "GET", "/missing-state", |State(_): State<MissingState>| async { "ok" }).unwrap();
  srv.handle(&ctx, "GET", "/missing-ext", |Extension(_): Extension<MissingExt>| async { "ok" }).unwrap();
  srv.handle_with_options(&ctx, "POST", "/limited", RouteOptions::new().with_body_limit(BodyLimit::Bytes(3)), |b: Bytes| async move { format!("{}", b.len()) }).unwrap();
  srv.handle(&ctx, "POST", "/utf8", |s: String| async move { s }).unwrap();
  srv.handle(&ctx, "POST", "/form", |Form(item): Form<ItemPayload>| async move { item.name }).unwrap();
  srv.handle(&ctx, "POST", "/postcard", |Postcard(item): Postcard<ItemPayload>| async move { item.name }).unwrap();
  #[cfg(feature = "json")]
  srv.handle(&ctx, "POST", "/json", |Json(item): Json<ItemPayload>| async move { item.name }).unwrap();

  for (req, status) in [
    (Request::get("/path/not-a-number"), 400),
    (Request::get("/query"), 400),
    (Request::post("/utf8").with_body(vec![0xff, 0xfe]), 400),
    (Request::post("/form").with_header("content-type", "application/x-www-form-urlencoded").with_body(b"name=only".to_vec()), 400),
    (Request::post("/postcard").with_body(vec![0xff, 0xff, 0xff]), 400),
    (Request::post("/limited").with_body(b"1234".to_vec()), 413),
    (Request::post("/form").with_header("content-type", "application/json").with_body(b"{}".to_vec()), 415),
    (Request::get("/missing-state"), 500),
    (Request::get("/missing-ext"), 500),
  ] {
    assert_eq!(srv.inject(req).await.status, status);
  }
  #[cfg(feature = "json")]
  assert_eq!(srv.inject(Request::post("/json").with_body(b"{bad json".to_vec())).await.status, 400);
  assert!(seen.lock().unwrap().len() >= 9);
}

#[test]
fn body_extractors_are_rejected_as_non_final_handler_arguments() {
  trait AssertNotParts {
    const IS_PARTS: bool = false;
  }
  struct CheckParts<T>(PhantomData<T>);
  impl<T> AssertNotParts for CheckParts<T> {}
  impl<T: FromRequestParts> CheckParts<T> {
    const IS_PARTS: bool = true;
  }
  trait AssertNotHandler<Args> {
    const IS_HANDLER: bool = false;
  }
  struct CheckHandler<H, Args>(PhantomData<(H, Args)>);
  impl<H, Args> AssertNotHandler<Args> for CheckHandler<H, Args> {}
  impl<H: Handler<Args>, Args> CheckHandler<H, Args> {
    const IS_HANDLER: bool = true;
  }

  const {
    assert!(CheckParts::<Path<UserPath>>::IS_PARTS && CheckParts::<Query<SearchQuery>>::IS_PARTS && CheckParts::<State<AppLabel>>::IS_PARTS);
    assert!(
      CheckParts::<Extension<ReqUser>>::IS_PARTS
        && CheckParts::<Headers>::IS_PARTS
        && CheckParts::<Option<Query<SearchQuery>>>::IS_PARTS
        && CheckParts::<Result<Query<SearchQuery>, ServerError>>::IS_PARTS
    );
    assert!(
      !CheckParts::<Request>::IS_PARTS
        && !CheckParts::<Bytes>::IS_PARTS
        && !CheckParts::<String>::IS_PARTS
        && !CheckParts::<Form<ItemPayload>>::IS_PARTS
        && !CheckParts::<Postcard<ItemPayload>>::IS_PARTS
    );
    #[cfg(feature = "json")]
    assert!(!CheckParts::<Json<ItemPayload>>::IS_PARTS);

    assert!(CheckHandler::<fn() -> Ready<()>, ()>::IS_HANDLER && CheckHandler::<fn(Request) -> Ready<()>, (Request,)>::IS_HANDLER);
    assert!(CheckHandler::<fn(Headers, Bytes) -> Ready<()>, (Headers, Bytes)>::IS_HANDLER && CheckHandler::<fn(Path<UserPath>, String) -> Ready<()>, (Path<UserPath>, String)>::IS_HANDLER);
    assert!(!CheckHandler::<fn(Bytes, String) -> Ready<()>, (Bytes, String)>::IS_HANDLER && !CheckHandler::<fn(Request, Bytes) -> Ready<()>, (Request, Bytes)>::IS_HANDLER);
    assert!(
      !CheckHandler::<fn(Bytes, Headers) -> Ready<()>, (Bytes, Headers)>::IS_HANDLER
        && !CheckHandler::<fn(Form<ItemPayload>, Postcard<ItemPayload>) -> Ready<()>, (Form<ItemPayload>, Postcard<ItemPayload>)>::IS_HANDLER
    );
    #[cfg(feature = "json")]
    assert!(!CheckHandler::<fn(Json<ItemPayload>, Json<ItemPayload>) -> Ready<()>, (Json<ItemPayload>, Json<ItemPayload>)>::IS_HANDLER);
  }
}

#[tokio::test]
async fn optional_and_inline_path_params_disposal_and_405_allow() {
  let (ctx, srv) = start_no_comp().await;
  let calls = Arc::new(AtomicUsize::new(0));
  let c_ref = Arc::clone(&calls);
  let r_users = get_sync(&srv, &ctx, "/users/:id?", move |req, res| {
    c_ref.fetch_add(1, Ordering::Relaxed);
    res.text(format!("id={}", req.param("id").unwrap_or("none")));
    Ok(())
  });
  let r_archive = get_text(&srv, &ctx, "/archive/:year?/:month?", |req| format!("y={};m={}", req.param("year").unwrap_or("none"), req.param("month").unwrap_or("none")));
  get_text(&srv, &ctx, "/orgs/:org?/items/:item?", |req| format!("org={};item={}", req.param("org").unwrap_or("none"), req.param("item").unwrap_or("none")));
  get_text(&srv, &ctx, "/cap/:a?/:b?/:c?/:d?/:e?", |req| {
    format!("{},{},{},{},{}", req.param("a").unwrap_or("-"), req.param("b").unwrap_or("-"), req.param("c").unwrap_or("-"), req.param("d").unwrap_or("-"), req.param("e").unwrap_or("-"))
  });
  let r_files = get_text(&srv, &ctx, "/files/:name.:ext", |req| format!("name={};ext={}", req.param("name").unwrap_or("none"), req.param("ext").unwrap_or("none")));
  srv.handle(&ctx, "PUT", "/files/:name.:ext", |req: Request| async move { format!("put:{}.{}", req.param("name").unwrap_or(""), req.param("ext").unwrap_or("")) }).unwrap();
  get_text(&srv, &ctx, "/coords/:lat-:lng", |req| format!("lat={};lng={}", req.param("lat").unwrap_or("none"), req.param("lng").unwrap_or("none")));
  get_text(&srv, &ctx, "/file-:id", |req| format!("file={}", req.param("id").unwrap_or("none")));
  get_text(&srv, &ctx, "/v:major.:minor/info", |req| format!("v={}.{}", req.param("major").unwrap_or("none"), req.param("minor").unwrap_or("none")));
  get_text(&srv, &ctx, "/items/:id.json", |req| format!("json_id={}", req.param("id").unwrap_or("none")));
  assert_eq!(srv.routes().len(), 10);

  check_gets(
    &srv,
    &[
      ("/users", 200, "id=none"),
      ("/users/42", 200, "id=42"),
      ("/users/hello%20world", 200, "id=hello world"),
      ("/users/42/extra", 404, ""),
      ("/archive", 200, "y=none;m=none"),
      ("/archive/2025", 200, "y=2025;m=none"),
      ("/archive/2025/04", 200, "y=2025;m=04"),
      ("/archive/2025/04/01", 404, ""),
      ("/orgs/items", 200, "org=none;item=none"),
      ("/orgs/acme/items", 200, "org=acme;item=none"),
      ("/orgs/items/7", 200, "org=none;item=7"),
      ("/orgs/acme/items/7", 200, "org=acme;item=7"),
      ("/cap", 404, ""),
      ("/cap/last", 200, "-,-,-,-,last"),
      ("/cap/1/2/3/4/5", 200, "1,2,3,4,5"),
      ("/files/report.pdf", 200, "name=report;ext=pdf"),
      ("/files/my%20doc.tar%2Bgz", 200, "name=my doc;ext=tar+gz"),
      ("/files/.pdf", 404, ""),
      ("/files/report.", 404, ""),
      ("/files/noext", 404, ""),
      ("/coords/37.77--122.41", 200, "lat=37.77;lng=-122.41"),
      ("/coords/10-20", 200, "lat=10;lng=20"),
      ("/coords/-20", 404, ""),
      ("/file-99", 200, "file=99"),
      ("/file-", 404, ""),
      ("/other-99", 404, ""),
      ("/v2.14/info", 200, "v=2.14"),
      ("/v2/info", 404, ""),
      ("/x2.14/info", 404, ""),
      ("/items/123.json", 200, "json_id=123"),
      ("/items/.json", 404, ""),
    ],
  )
  .await;
  assert_eq!(calls.load(Ordering::Relaxed), 3);

  check_405(&srv, TestRequest::post("/users"), "GET, HEAD, OPTIONS").await;
  check_405(&srv, TestRequest::post("/users/42"), "GET, HEAD, OPTIONS").await;
  check_405(&srv, TestRequest::delete("/files/report.pdf"), "GET, HEAD, OPTIONS, PUT").await;
  let put_inline = send(&srv, TestRequest::put("/files/report.pdf")).await;
  assert_eq!((put_inline.status, put_inline.text().as_str()), (200, "put:report.pdf"));

  r_users.dispose();
  check_gets(&srv, &[("/users", 404, ""), ("/users/42", 404, "")]).await;
  assert_eq!(send_post(&srv, "/users", b"").await.status, 404);
  r_archive.dispose();
  check_gets(&srv, &[("/archive", 404, ""), ("/archive/2025", 404, ""), ("/archive/2025/04", 404, "")]).await;
  r_files.dispose();
  check_405(&srv, TestRequest::get("/files/report.pdf"), "OPTIONS, PUT").await;
  dispose(&ctx).await;
}

#[tokio::test]
async fn matched_route_and_matched_path_extractor_across_dispatch_lifecycle() {
  let (ctx, srv) = start_no_comp().await;
  let log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
  let raw_req = Request::get("/unmatched");
  assert_eq!(raw_req.matched_route(), None);
  assert!(matches!(MatchedPath::from_request_parts(&raw_req).await, Err(ServerError::Internal(_))));
  assert_eq!(Option::<MatchedPath>::from_request_parts(&raw_req).await.unwrap(), None);

  let (mw_log, send_log, err_log, check_log, chain_log) = (Arc::clone(&log), Arc::clone(&log), Arc::clone(&log), Arc::clone(&log), Arc::clone(&log));
  srv
    .middleware(
      &ctx,
      async_middleware(move |req, _, next| {
        let l = Arc::clone(&mw_log);
        async move {
          l.lock().unwrap().push(format!("mw-before:{:?}", req.matched_route()));
          let out = next.run().await;
          l.lock().unwrap().push(format!("mw-after:{:?}", req.matched_route()));
          out
        }
      }),
    )
    .unwrap();
  srv
    .on_send(&ctx, move |req, _| {
      let l = Arc::clone(&send_log);
      async move {
        l.lock().unwrap().push(format!("on-send:{:?}", req.matched_route()));
        Ok(())
      }
    })
    .unwrap();
  srv
    .on_error(&ctx, move |_, req, _| {
      let l = Arc::clone(&err_log);
      async move {
        l.lock().unwrap().push(format!("on-error:{:?}", req.matched_route()));
        Ok(())
      }
    })
    .unwrap();
  ctx
    .on::<ServerRouteCheckEvent, _>(
      move |p| {
        if p.req.path().starts_with("/bailed/") {
          check_log.lock().unwrap().push(format!("route-check:{:?}", p.req.matched_route()));
          return Ok(Some(true));
        }
        Ok(None)
      },
      Default::default(),
    )
    .unwrap();

  srv
    .handle(&ctx, "GET", "/health", |mp: MatchedPath, req: Request| async move {
      assert_eq!(mp, mp.clone());
      assert_eq!(
        (mp.as_str(), &*mp, mp.as_ref(), format!("{mp}").as_str(), format!("{mp:?}").as_str(), req.matched_route()),
        ("/health", "/health", "/health", "/health", "MatchedPath(\"/health\")", Some("/health"))
      );
      format!("static:{mp}")
    })
    .unwrap();
  srv
    .handle(&ctx, "GET", "/users/:id/posts/:post_id", |mp: MatchedPath, opt: Option<MatchedPath>, req: Request| async move {
      assert_eq!(opt.as_ref().map(MatchedPath::as_str), Some("/users/:id/posts/:post_id"));
      format!("{}|{}", mp, req.matched_route().unwrap_or("none"))
    })
    .unwrap();
  srv.group(&ctx, "/api/v1").handle("GET", "/items/:id", |mp: MatchedPath| async move { format!("group:{mp}") }).unwrap();
  srv
    .get(
      &ctx,
      "/chain/:kind",
      async_middleware(move |req, _, next| {
        let l = Arc::clone(&chain_log);
        async move {
          l.lock().unwrap().push(format!("chain-outer-before:{:?}", req.matched_route()));
          let out = next.run().await;
          l.lock().unwrap().push(format!("chain-outer-after:{:?}", req.matched_route()));
          out
        }
      }),
      RouteOptions::new(),
    )
    .unwrap();
  srv
    .handle(&ctx, "GET", "/chain/terminal", |mp: MatchedPath, req: Request| async move {
      assert_eq!(req.matched_route(), Some("/chain/terminal"));
      format!("terminal:{mp}")
    })
    .unwrap();
  srv
    .get_async(&ctx, "/boom/:code", |req, _| async move {
      assert_eq!(req.matched_route(), Some("/boom/:code"));
      Err(ServerError::bad_request("boom"))
    })
    .unwrap();
  srv
    .get_async(&ctx, "/bailed/:id", |_, res| async move {
      res.text("should-not-run");
      Ok(())
    })
    .unwrap();
  srv
    .prefix_fallback(
      &ctx,
      "/fb",
      async_middleware(|req, res, _| async move {
        assert_eq!((Option::<MatchedPath>::from_request_parts(&req).await.unwrap(), req.matched_route()), (None, None));
        assert_internal_err(MatchedPath::from_request_parts(&req).await, "missing matched route path");
        res.status(404).text("fallback-ok");
        Ok(None)
      }),
      RouteOptions::new(),
    )
    .unwrap();

  let cases: &[(&str, &str, u16, &str, &[&str])] = &[
    ("GET", "/health", 200, "static:/health", &["mw-before:None", "mw-after:Some(\"/health\")", "on-send:Some(\"/health\")"]),
    (
      "GET",
      "/users/42/posts/99",
      200,
      "/users/:id/posts/:post_id|/users/:id/posts/:post_id",
      &["mw-before:None", "mw-after:Some(\"/users/:id/posts/:post_id\")", "on-send:Some(\"/users/:id/posts/:post_id\")"],
    ),
    ("GET", "/api/v1/items/7", 200, "group:/api/v1/items/:id", &["mw-before:None", "mw-after:Some(\"/api/v1/items/:id\")", "on-send:Some(\"/api/v1/items/:id\")"]),
    (
      "GET",
      "/chain/terminal",
      200,
      "terminal:/chain/terminal",
      &["mw-before:None", "chain-outer-before:Some(\"/chain/:kind\")", "chain-outer-after:Some(\"/chain/:kind\")", "mw-after:Some(\"/chain/terminal\")", "on-send:Some(\"/chain/terminal\")"],
    ),
    ("GET", "/boom/123", 400, "", &["mw-before:None", "mw-after:Some(\"/boom/:code\")", "on-error:Some(\"/boom/:code\")", "on-send:Some(\"/boom/:code\")"]),
    ("GET", "/bailed/5", 404, "", &["mw-before:None", "route-check:None", "mw-after:None", "on-error:None", "on-send:None"]),
    ("GET", "/does-not-exist", 404, "", &["mw-before:None", "mw-after:None", "on-error:None", "on-send:None"]),
    ("POST", "/health", 405, "", &["mw-before:None", "mw-after:None", "on-error:None", "on-send:None"]),
    ("GET", "/fb/missing", 404, "fallback-ok", &["mw-before:None", "mw-after:None", "on-send:None"]),
  ];
  for &(m, path, status, body, expected_log) in cases {
    log.lock().unwrap().clear();
    let r = if m == "GET" { send_get(&srv, path).await } else { send_post(&srv, path, b"").await };
    assert_eq!(r.status, status, "{m} {path}");
    if !body.is_empty() {
      assert_eq!(r.text(), body, "{m} {path}");
    }
    assert_eq!(*log.lock().unwrap(), expected_log, "{m} {path}");
  }
  dispose(&ctx).await;
}

#[tokio::test]
async fn inline_matcher_offset_aware_separators_and_utf8() {
  let (ctx, srv) = start_no_comp().await;
  let pair = |p: &str, k1: &'static str, k2: &'static str| {
    get_sync(&srv, &ctx, p, move |req, res| {
      res.text(format!("{k1}={};{k2}={}", req.param(k1).unwrap_or("none"), req.param(k2).unwrap_or("none")));
      Ok(())
    });
  };
  pair("/coords/:lat-:lng", "lat", "lng");
  pair("/files/:name.:ext", "name", "ext");
  for p in ["/utf8/:a-:b", "/em/:a%E2%80%94:b", "/raw-utf8/:a-:b", "/raw-em/:a\u{2014}:b", "/pair/:a--:b"] {
    pair(p, "a", "b");
  }
  get_sync(&srv, &ctx, "/file-:id", |req, res| {
    res.text(format!("file={}", req.param("id").unwrap_or("none")));
    Ok(())
  });
  get_sync(&srv, &ctx, "/items/:id.json", |req, res| {
    res.text(format!("json_id={}", req.param("id").unwrap_or("none")));
    Ok(())
  });
  for p in ["/raw-utf8/日本語-東京", "/raw-utf8/-日本語--東京", "/raw-utf8/😀--🚀", "/raw-em/\u{2014}α\u{2014}β", "/raw-em/α\u{2014}\u{2014}β"] {
    get_sync(&srv, &ctx, p, |_, res| {
      res.text("static");
      Ok(())
    });
  }
  get_sync(&srv, &ctx, "/fall/:a-:b-:c", |req, res| {
    res.text(format!("inline={},{},{}", req.param("a").unwrap_or(""), req.param("b").unwrap_or(""), req.param("c").unwrap_or("")));
    Ok(())
  });
  get_sync(&srv, &ctx, "/fall/:whole", |req, res| {
    res.text(format!("whole={}", req.param("whole").unwrap_or("none")));
    Ok(())
  });

  check_gets(
    &srv,
    &[
      ("/coords/-37.77-122.41", 200, "lat=-37.77;lng=122.41"),
      ("/coords/-37.77--122.41", 200, "lat=-37.77;lng=-122.41"),
      ("/coords/37.77--122.41", 200, "lat=37.77;lng=-122.41"),
      ("/utf8/%E6%97%A5%E6%9C%AC%E8%AA%9E-%E6%9D%B1%E4%BA%AC", 200, "a=日本語;b=東京"),
      ("/utf8/-%E6%97%A5%E6%9C%AC%E8%AA%9E--%E6%9D%B1%E4%BA%AC", 200, "a=-日本語;b=-東京"),
      ("/utf8/%F0%9F%98%80--%F0%9F%9A%80", 200, "a=😀;b=-🚀"),
      ("/utf8/-%F0%9F%98%80", 404, ""),
      ("/em/%E2%80%94%CE%B1%E2%80%94%CE%B2", 200, "a=\u{2014}α;b=β"),
      ("/em/%CE%B1%E2%80%94%E2%80%94%CE%B2", 200, "a=α;b=\u{2014}β"),
      ("/em/%E2%80%94%CE%B1", 404, ""),
      ("/em/%CE%B1%E2%80%94", 404, ""),
      ("/pair/--foo---bar", 200, "a=--foo;b=-bar"),
      ("/pair/---", 404, ""),
      ("/coords/-20", 404, ""),
      ("/coords/--", 404, ""),
      ("/coords/-", 404, ""),
      ("/files/.pdf", 404, ""),
      ("/files/report.", 404, ""),
      ("/file-", 404, ""),
      ("/items/.json", 404, ""),
      ("/fall/foo-bar", 200, "whole=foo-bar"),
    ],
  )
  .await;
  dispose(&ctx).await;

  for (pattern, checks) in [
    ("/:a-:b", &[("/-foo-bar", 200, "a=-foo;b=bar")][..]),
    ("/:a-:b-:c", &[("/a--b-c", 200, "a=a;b=-b;c=c"), ("/a-b--c", 200, "a=a;b=b;c=-c")][..]),
    ("/:a.:b-:c", &[("/a.-b-c", 200, "a=a;b=-b;c=c")][..]),
  ] {
    let (ctx, srv) = start_no_comp().await;
    get_sync(&srv, &ctx, pattern, |req, res| {
      let mut s = format!("a={};b={}", req.param("a").unwrap_or("none"), req.param("b").unwrap_or("none"));
      if let Some(c) = req.param("c") {
        s.push_str(&format!(";c={c}"));
      }
      res.text(s);
      Ok(())
    });
    check_gets(&srv, checks).await;
    dispose(&ctx).await;
  }
}

#[tokio::test]
async fn named_routes_url_for_encoding_errors_and_disposal() {
  use std::collections::BTreeMap;

  let (ctx, srv) = start_no_comp().await;
  let no_params: [(&str, &str); 0] = [];

  // Static root, static path, grouped route, :param, {param}, inline, optional, and wildcard routes.
  let h_root = srv
    .on_with_options(&ctx, "GET", "/", RouteOptions::new().name("home"), |_, res| async move {
      res.text("home");
      Ok(())
    })
    .unwrap();
  let h_user = srv
    .on_with_options(&ctx, "GET", "/users/:id/posts/{post_id}", RouteOptions::new().name("user_post"), |req, res| async move {
      let self_url = req.url_for("user_post", [("id", req.param("id").unwrap_or("")), ("post_id", req.param("post_id").unwrap_or(""))])?;
      let home_url = req.url_for("home", [] as [(&str, &str); 0])?;
      res.text(format!("{}|{}|{}|{home_url}", req.param("id").unwrap_or(""), req.param("post_id").unwrap_or(""), self_url));
      Ok(())
    })
    .unwrap();
  let _h_opt = srv
    .on_with_options(&ctx, "GET", "/archive/:year/:month?", RouteOptions::new().name("archive"), |req, res| async move {
      res.text(format!("y={};m={}", req.param("year").unwrap_or(""), req.param("month").unwrap_or("none")));
      Ok(())
    })
    .unwrap();
  let _h_inline = srv
    .on_with_options(&ctx, "GET", "/coords/:lat-:lng", RouteOptions::new().name("coords"), |req, res| async move {
      res.text(format!("{},{}", req.param("lat").unwrap_or(""), req.param("lng").unwrap_or("")));
      Ok(())
    })
    .unwrap();
  let _h_wild = srv
    .on_with_options(&ctx, "GET", "/files/*filepath", RouteOptions::new().name("files"), |req, res| async move {
      res.text(req.param("filepath").unwrap_or(""));
      Ok(())
    })
    .unwrap();
  let _h_anon_wild = srv
    .on_with_options(&ctx, "GET", "/raw/{*}", RouteOptions::new().name("raw_wild"), |req, res| async move {
      res.text(req.params().wildcard.as_deref().unwrap_or(""));
      Ok(())
    })
    .unwrap();
  let api = srv.group(&ctx, "/api/v1");
  let _h_group = api
    .on_with_options("GET", "/items/{item_id}", RouteOptions::new().name("api_item"), |req, res| async move {
      res.text(req.param("item_id").unwrap_or(""));
      Ok(())
    })
    .unwrap();

  // RouteDescriptor exposes the route name.
  assert!(srv.routes().iter().any(|d| d.name() == Some("user_post")));
  assert!(srv.routes().iter().any(|d| d.name() == Some("api_item")));

  // Static & grouped URL generation (array, slice, and BTreeMap params).
  assert_eq!(srv.url_for("home", no_params).unwrap(), "/");
  assert_eq!(srv.url_for("api_item", [("item_id", "abc-123")].as_slice()).unwrap(), "/api/v1/items/abc-123");
  let mut map = BTreeMap::new();
  map.insert("id".to_owned(), "42".to_owned());
  map.insert("post_id".to_owned(), "hello world".to_owned());
  assert_eq!(srv.url_for("user_post", &map).unwrap(), "/users/42/posts/hello%20world");

  // Optional & inline parameters.
  assert_eq!(srv.url_for("archive", [("year", "2026")]).unwrap(), "/archive/2026");
  assert_eq!(srv.url_for("archive", [("year", "2026"), ("month", "12")]).unwrap(), "/archive/2026/12");
  assert_eq!(srv.url_for("coords", [("lat", "37.77"), ("lng", "-122.41")]).unwrap(), "/coords/37.77--122.41");

  // Percent-encoding of reserved/UTF-8 chars and round-trip through real HTTP dispatch.
  let enc_user_url = srv.url_for("user_post", [("id", "a/b?c#d"), ("post_id", "café 100%")]).unwrap();
  assert_eq!(enc_user_url, "/users/a%2Fb%3Fc%23d/posts/caf%C3%A9%20100%25");
  let resp = send(&srv, TestRequest::get(&enc_user_url)).await;
  assert_eq!((resp.status, resp.text()), (200, format!("a/b?c#d|café 100%|{enc_user_url}|/")));

  // Wildcard preserves '/' separators while percent-encoding each segment.
  let wild_url = srv.url_for("files", [("filepath", "docs/my report/v1#final.pdf")]).unwrap();
  assert_eq!(wild_url, "/files/docs/my%20report/v1%23final.pdf");
  let wild_resp = send(&srv, TestRequest::get(&wild_url)).await;
  assert_eq!((wild_resp.status, wild_resp.text().as_str()), (200, "docs/my report/v1#final.pdf"));
  assert_eq!(srv.url_for("files", [("filepath", "")]).unwrap(), "/files");
  assert_eq!(srv.url_for("raw_wild", [("*", "a/b c")]).unwrap(), "/raw/a/b%20c");

  // Error cases: unknown route, missing param, empty required param, standalone Request.
  let err_unknown = srv.url_for("does_not_exist", no_params).unwrap_err();
  assert!(matches!(err_unknown, ServerError::Http(ref e) if e.code.as_deref() == Some("UNKNOWN_ROUTE")));
  let err_missing = srv.url_for("user_post", [("id", "42")]).unwrap_err();
  assert!(matches!(err_missing, ServerError::Http(ref e) if e.code.as_deref() == Some("MISSING_ROUTE_PARAM")));
  let err_empty = srv.url_for("user_post", [("id", ""), ("post_id", "1")]).unwrap_err();
  assert!(matches!(err_empty, ServerError::Http(ref e) if e.code.as_deref() == Some("INVALID_ROUTE_PARAM")));
  let err_wild_missing = srv.url_for("files", no_params).unwrap_err();
  assert!(matches!(err_wild_missing, ServerError::Http(ref e) if e.code.as_deref() == Some("MISSING_ROUTE_PARAM")));
  let standalone = Request::get("/");
  assert!(matches!(standalone.url_for("home", no_params), Err(ServerError::Http(ref e)) if e.code.as_deref() == Some("UNKNOWN_ROUTE")));

  // Disposal cleanup & duplicate-name shadowing restoration.
  h_root.dispose();
  assert!(matches!(srv.url_for("home", no_params), Err(ServerError::Http(ref e)) if e.code.as_deref() == Some("UNKNOWN_ROUTE")));

  let h_shadow = srv
    .on_with_options(&ctx, "GET", "/v2/users/:id/posts/:post_id", RouteOptions::new().name("user_post"), |_, res| async move {
      res.text("v2");
      Ok(())
    })
    .unwrap();
  assert_eq!(srv.url_for("user_post", [("id", "7"), ("post_id", "9")]).unwrap(), "/v2/users/7/posts/9");
  h_shadow.dispose();
  assert_eq!(srv.url_for("user_post", [("id", "7"), ("post_id", "9")]).unwrap(), "/users/7/posts/9");
  h_user.dispose();
  assert!(matches!(srv.url_for("user_post", [("id", "7"), ("post_id", "9")]), Err(ServerError::Http(ref e)) if e.code.as_deref() == Some("UNKNOWN_ROUTE")));

  dispose(&ctx).await;
}

#[tokio::test]
async fn url_for_security_multi_optional_inline_separators_and_group_naming() {
  let (ctx, srv) = start_no_comp().await;
  let no_params: [(&str, &str); 0] = [];
  let assert_invalid = |res: Result<String, ServerError>| {
    let err = res.unwrap_err();
    assert!(matches!(err, ServerError::Http(ref e) if e.code.as_deref() == Some("INVALID_ROUTE_PARAM")), "expected INVALID_ROUTE_PARAM, got {err:?}");
  };

  // 1. Dot-segment encoding for :param, :opt?, and inline .:id / :id. routes + HTTP round-trip.
  let _h_item = srv
    .on_with_options(&ctx, "GET", "/items/:id/detail", RouteOptions::new().name("item_detail"), |req, res| async move {
      res.text(req.param("id").unwrap_or(""));
      Ok(())
    })
    .unwrap();
  let _h_dot_pre = srv
    .on_with_options(&ctx, "GET", "/hidden/.:name", RouteOptions::new().name("dot_pre"), |req, res| async move {
      res.text(req.param("name").unwrap_or(""));
      Ok(())
    })
    .unwrap();
  let _h_dot_suf = srv
    .on_with_options(&ctx, "GET", "/suffix/:name.", RouteOptions::new().name("dot_suf"), |req, res| async move {
      res.text(req.param("name").unwrap_or(""));
      Ok(())
    })
    .unwrap();

  let dot_url = srv.url_for("item_detail", [("id", ".")]).unwrap();
  assert_eq!(dot_url, "/items/%2E/detail");
  let resp = send(&srv, TestRequest::get(&dot_url)).await;
  assert_eq!((resp.status, resp.text().as_str()), (200, "."));

  let dotdot_url = srv.url_for("item_detail", [("id", "..")]).unwrap();
  assert_eq!(dotdot_url, "/items/%2E%2E/detail");
  let resp = send(&srv, TestRequest::get(&dotdot_url)).await;
  assert_eq!((resp.status, resp.text().as_str()), (200, ".."));

  let dot_pre_url = srv.url_for("dot_pre", [("name", ".")]).unwrap();
  assert_eq!(dot_pre_url, "/hidden/.%2E");
  let resp = send(&srv, TestRequest::get(&dot_pre_url)).await;
  assert_eq!((resp.status, resp.text().as_str()), (200, "."));

  let dot_suf_url = srv.url_for("dot_suf", [("name", ".")]).unwrap();
  assert_eq!(dot_suf_url, "/suffix/%2E.");
  let resp = send(&srv, TestRequest::get(&dot_suf_url)).await;
  assert_eq!((resp.status, resp.text().as_str()), (200, "."));

  // 2. Wildcard validation rejects '.', '..', and empty interior/repeated segments.
  let _h_wild = srv
    .on_with_options(&ctx, "GET", "/files/*filepath", RouteOptions::new().name("files"), |req, res| async move {
      res.text(req.param("filepath").unwrap_or(""));
      Ok(())
    })
    .unwrap();
  let _h_raw = srv
    .on_with_options(&ctx, "GET", "/raw/{*}", RouteOptions::new().name("raw_wild"), |req, res| async move {
      res.text(req.params().wildcard.as_deref().unwrap_or(""));
      Ok(())
    })
    .unwrap();

  for bad in [".", "..", "../secret", "docs/../secret", "docs/./secret", "docs/..", "docs/.", "a//b", "//a/b", "a/b/", "//"] {
    assert_invalid(srv.url_for("files", [("filepath", bad)]));
    assert_invalid(srv.url_for("raw_wild", [("*", bad)]));
  }
  assert_eq!(srv.url_for("files", [("filepath", "")]).unwrap(), "/files");
  assert_eq!(srv.url_for("files", [("filepath", "/docs/readme.md")]).unwrap(), "/files/docs/readme.md");

  // 3. Multi-optional route parameter binding prevents silent parameter shifting.
  let _h_multi_opt = srv
    .on_with_options(&ctx, "GET", "/archive/:year?/:month?/:day?", RouteOptions::new().name("multi_archive"), |req, res| async move {
      res.text(format!("y={};m={};d={}", req.param("year").unwrap_or("none"), req.param("month").unwrap_or("none"), req.param("day").unwrap_or("none")));
      Ok(())
    })
    .unwrap();

  for (params, expected_url, expected_body) in [
    (vec![], "/archive", "y=none;m=none;d=none"),
    (vec![("year", "2026")], "/archive/2026", "y=2026;m=none;d=none"),
    (vec![("year", "2026"), ("month", "12")], "/archive/2026/12", "y=2026;m=12;d=none"),
    (vec![("year", "2026"), ("month", "12"), ("day", "26")], "/archive/2026/12/26", "y=2026;m=12;d=26"),
    (vec![("year", "..")], "/archive/%2E%2E", "y=..;m=none;d=none"),
  ] {
    let url = srv.url_for("multi_archive", params).unwrap();
    assert_eq!(url, expected_url);
    let resp = send(&srv, TestRequest::get(&url)).await;
    assert_eq!((resp.status, resp.text().as_str()), (200, expected_body));
  }
  assert_invalid(srv.url_for("multi_archive", [("month", "12")]));
  assert_invalid(srv.url_for("multi_archive", [("year", ""), ("month", "12")]));
  assert_invalid(srv.url_for("multi_archive", [("year", "2026"), ("day", "26")]));
  assert_invalid(srv.url_for("multi_archive", [("day", "26")]));

  // 3b. Non-adjacent optional parameters separated by static or inline delimiters render cleanly;
  // required parameter bridges still reject omitted earlier optional params to prevent shifting.
  let _h_non_adj_static = srv
    .on_with_options(&ctx, "GET", "/:lang?/posts/:page?", RouteOptions::new().name("posts_by_lang"), |req, res| async move {
      res.text(format!("lang={};page={}", req.param("lang").unwrap_or("none"), req.param("page").unwrap_or("none")));
      Ok(())
    })
    .unwrap();
  let _h_non_adj_inline = srv
    .on_with_options(&ctx, "GET", "/:lang?/v:ver/:page?", RouteOptions::new().name("ver_by_lang"), |req, res| async move {
      res.text(format!("lang={};ver={};page={}", req.param("lang").unwrap_or("none"), req.param("ver").unwrap_or("none"), req.param("page").unwrap_or("none")));
      Ok(())
    })
    .unwrap();
  let _h_non_adj_mixed = srv
    .on_with_options(&ctx, "GET", "/:a?/:b?/articles/:c?", RouteOptions::new().name("mixed_opt"), |req, res| async move {
      res.text(format!("a={};b={};c={}", req.param("a").unwrap_or("none"), req.param("b").unwrap_or("none"), req.param("c").unwrap_or("none")));
      Ok(())
    })
    .unwrap();
  let _h_req_bridge = srv
    .on_with_options(&ctx, "GET", "/bridge/:a?/:req/:b?", RouteOptions::new().name("req_bridge"), |req, res| async move {
      res.text(format!("a={};req={};b={}", req.param("a").unwrap_or("none"), req.param("req").unwrap_or("none"), req.param("b").unwrap_or("none")));
      Ok(())
    })
    .unwrap();

  for (route, params, expected_url, expected_body) in [
    ("posts_by_lang", vec![], "/posts", "lang=none;page=none"),
    ("posts_by_lang", vec![("page", "2")], "/posts/2", "lang=none;page=2"),
    ("posts_by_lang", vec![("lang", ""), ("page", "2")], "/posts/2", "lang=none;page=2"),
    ("posts_by_lang", vec![("lang", "en"), ("page", "2")], "/en/posts/2", "lang=en;page=2"),
    ("ver_by_lang", vec![("ver", "1"), ("page", "3")], "/v1/3", "lang=none;ver=1;page=3"),
    ("ver_by_lang", vec![("lang", "fr"), ("ver", "2"), ("page", "9")], "/fr/v2/9", "lang=fr;ver=2;page=9"),
    ("mixed_opt", vec![("c", "5")], "/articles/5", "a=none;b=none;c=5"),
    ("mixed_opt", vec![("a", "x"), ("c", "5")], "/x/articles/5", "a=x;b=none;c=5"),
    ("req_bridge", vec![("req", "mid")], "/bridge/mid", "a=none;req=mid;b=none"),
    ("req_bridge", vec![("a", "1"), ("req", "mid"), ("b", "2")], "/bridge/1/mid/2", "a=1;req=mid;b=2"),
  ] {
    let url = srv.url_for(route, params).unwrap();
    assert_eq!(url, expected_url);
    let resp = send(&srv, TestRequest::get(&url)).await;
    assert_eq!((resp.status, resp.text().as_str()), (200, expected_body));
  }
  assert_invalid(srv.url_for("mixed_opt", [("b", "y"), ("c", "5")]));
  assert_invalid(srv.url_for("req_bridge", [("req", "mid"), ("b", "2")]));

  // 4. Inline separator percent-encoding round-trips cleanly through forward routing.
  let _h_coords = srv
    .on_with_options(&ctx, "GET", "/coords/:lat-:lng", RouteOptions::new().name("coords"), |req, res| async move {
      res.text(format!("{}|{}", req.param("lat").unwrap_or(""), req.param("lng").unwrap_or("")));
      Ok(())
    })
    .unwrap();
  let _h_doc = srv
    .on_with_options(&ctx, "GET", "/docs/:name.:ext", RouteOptions::new().name("doc_file"), |req, res| async move {
      res.text(format!("{}|{}", req.param("name").unwrap_or(""), req.param("ext").unwrap_or("")));
      Ok(())
    })
    .unwrap();
  let _h_range = srv
    .on_with_options(&ctx, "GET", "/range/:from--:to", RouteOptions::new().name("range"), |req, res| async move {
      res.text(format!("{}|{}", req.param("from").unwrap_or(""), req.param("to").unwrap_or("")));
      Ok(())
    })
    .unwrap();
  let _h_mixed = srv
    .on_with_options(&ctx, "GET", "/multi/:a-:b.:c", RouteOptions::new().name("mixed"), |req, res| async move {
      res.text(format!("{}|{}|{}", req.param("a").unwrap_or(""), req.param("b").unwrap_or(""), req.param("c").unwrap_or("")));
      Ok(())
    })
    .unwrap();

  let coords_url = srv.url_for("coords", [("lat", "a-b"), ("lng", "-122.41")]).unwrap();
  assert_eq!(coords_url, "/coords/a%2Db--122.41");
  let resp = send(&srv, TestRequest::get(&coords_url)).await;
  assert_eq!((resp.status, resp.text().as_str()), (200, "a-b|-122.41"));

  let neg_coords_url = srv.url_for("coords", [("lat", "-37.77"), ("lng", "-122.41")]).unwrap();
  assert_eq!(neg_coords_url, "/coords/%2D37.77--122.41");
  let resp = send(&srv, TestRequest::get(&neg_coords_url)).await;
  assert_eq!((resp.status, resp.text().as_str()), (200, "-37.77|-122.41"));

  let doc_url = srv.url_for("doc_file", [("name", "archive.tar"), ("ext", "v1.gz")]).unwrap();
  assert_eq!(doc_url, "/docs/archive%2Etar.v1.gz");
  let resp = send(&srv, TestRequest::get(&doc_url)).await;
  assert_eq!((resp.status, resp.text().as_str()), (200, "archive.tar|v1.gz"));

  let range_url = srv.url_for("range", [("from", "a-"), ("to", "-b")]).unwrap();
  assert_eq!(range_url, "/range/a%2D---b");
  let resp = send(&srv, TestRequest::get(&range_url)).await;
  assert_eq!((resp.status, resp.text().as_str()), (200, "a-|-b"));

  let mixed_url = srv.url_for("mixed", [("a", "1-2"), ("b", "3.4"), ("c", "5-6.7")]).unwrap();
  assert_eq!(mixed_url, "/multi/1%2D2-3%2E4.5-6.7");
  let resp = send(&srv, TestRequest::get(&mixed_url)).await;
  assert_eq!((resp.status, resp.text().as_str()), (200, "1-2|3.4|5-6.7"));

  // 5. RouteGroup does not copy a group-level literal name into child routes.
  let api = srv.group(&ctx, "/api").with_options(RouteOptions::new().name("api_group").with_timeout_ms(4321).with_meta("scope", "api"));
  let _h_u = api
    .on("GET", "/users", |_, res| async move {
      res.text("users");
      Ok(())
    })
    .unwrap();
  let _h_p = api
    .on_with_options("GET", "/posts/:id", RouteOptions::new().name("api_post"), |req, res| async move {
      res.text(req.param("id").unwrap_or(""));
      Ok(())
    })
    .unwrap();
  let nested = api.group("/v2").with_options(RouteOptions::new().name("v2_group").with_meta("ver", "2"));
  let _h_n = nested
    .on_with_options("GET", "/items/:id", RouteOptions::new().name("v2_item"), |req, res| async move {
      res.text(req.param("id").unwrap_or(""));
      Ok(())
    })
    .unwrap();

  let err_grp = srv.url_for("api_group", no_params).unwrap_err();
  assert!(matches!(err_grp, ServerError::Http(ref e) if e.code.as_deref() == Some("UNKNOWN_ROUTE")));
  let err_v2 = srv.url_for("v2_group", no_params).unwrap_err();
  assert!(matches!(err_v2, ServerError::Http(ref e) if e.code.as_deref() == Some("UNKNOWN_ROUTE")));
  assert_eq!(srv.url_for("api_post", [("id", "9")]).unwrap(), "/api/posts/9");
  assert_eq!(srv.url_for("v2_item", [("id", "42")]).unwrap(), "/api/v2/items/42");

  let routes = srv.routes();
  let users_desc = routes.iter().find(|d| matches!(&d.pattern, cordis_server::RoutePatternDescriptor::Pattern { full_pattern, .. } if full_pattern == "/api/users")).unwrap();
  assert_eq!(users_desc.name(), None);
  assert_eq!(users_desc.options.timeout_ms, Some(4321));
  assert_eq!(users_desc.options.metadata.get("scope"), Some(&cordis_server::RouteOptionValue::String("api".into())));

  let v2_desc = routes.iter().find(|d| d.name() == Some("v2_item")).unwrap();
  assert_eq!(v2_desc.options.timeout_ms, Some(4321));
  assert_eq!(v2_desc.options.metadata.get("scope"), Some(&cordis_server::RouteOptionValue::String("api".into())));
  assert_eq!(v2_desc.options.metadata.get("ver"), Some(&cordis_server::RouteOptionValue::String("2".into())));

  dispose(&ctx).await;
}

#[tokio::test]
async fn url_for_optional_before_wildcard_prevents_param_shifting() {
  let (ctx, srv) = start_no_comp().await;
  let assert_invalid = |res: Result<String, ServerError>| {
    let err = res.unwrap_err();
    assert!(matches!(err, ServerError::Http(ref e) if e.code.as_deref() == Some("INVALID_ROUTE_PARAM")), "expected INVALID_ROUTE_PARAM, got {err:?}");
  };

  // 1. Optional param directly before wildcard: empty wildcard and populated optional both round-trip;
  // omitted (or empty) optional + non-empty wildcard is rejected to prevent shifting.
  let h_opt_wild = srv
    .on_with_options(&ctx, "GET", "/files/:lang?/*filepath", RouteOptions::new().name("opt_files"), |req, res| async move {
      res.text(format!("lang={};filepath={}", req.param("lang").unwrap_or("none"), req.param("filepath").unwrap_or("")));
      Ok(())
    })
    .unwrap();

  for (params, expected_url, expected_body) in [
    (vec![("filepath", "")], "/files", "lang=none;filepath="),
    (vec![("lang", ""), ("filepath", "")], "/files", "lang=none;filepath="),
    (vec![("lang", "en"), ("filepath", "docs/a.txt")], "/files/en/docs/a.txt", "lang=en;filepath=docs/a.txt"),
  ] {
    let url = srv.url_for("opt_files", params).unwrap();
    assert_eq!(url, expected_url);
    let resp = send(&srv, TestRequest::get(&url)).await;
    assert_eq!((resp.status, resp.text().as_str()), (200, expected_body));
  }
  assert_invalid(srv.url_for("opt_files", [("filepath", "docs/a.txt")]));
  assert_invalid(srv.url_for("opt_files", [("lang", ""), ("filepath", "docs/a.txt")]));
  h_opt_wild.dispose();

  // 2. Optional param separated from wildcard by a static delimiter renders and round-trips cleanly.
  let _h_delimited_wild = srv
    .on_with_options(&ctx, "GET", "/:lang?/files/*filepath", RouteOptions::new().name("lang_files"), |req, res| async move {
      res.text(format!("lang={};filepath={}", req.param("lang").unwrap_or("none"), req.param("filepath").unwrap_or("")));
      Ok(())
    })
    .unwrap();

  for (params, expected_url, expected_body) in [
    (vec![("filepath", "docs/a.txt")], "/files/docs/a.txt", "lang=none;filepath=docs/a.txt"),
    (vec![("lang", "en"), ("filepath", "docs/a.txt")], "/en/files/docs/a.txt", "lang=en;filepath=docs/a.txt"),
  ] {
    let url = srv.url_for("lang_files", params).unwrap();
    assert_eq!(url, expected_url);
    let resp = send(&srv, TestRequest::get(&url)).await;
    assert_eq!((resp.status, resp.text().as_str()), (200, expected_body));
  }

  // 3. Optional param bridged by a required param before wildcard: rejects non-empty wildcard when omitted,
  // while empty wildcard round-trips cleanly.
  let _h_bridge_wild = srv
    .on_with_options(&ctx, "GET", "/bridge/:a?/:req/*filepath", RouteOptions::new().name("bridge_files"), |req, res| async move {
      res.text(format!("a={};req={};filepath={}", req.param("a").unwrap_or("none"), req.param("req").unwrap_or("none"), req.param("filepath").unwrap_or("")));
      Ok(())
    })
    .unwrap();

  let url = srv.url_for("bridge_files", [("req", "mid"), ("filepath", "")]).unwrap();
  assert_eq!(url, "/bridge/mid");
  let resp = send(&srv, TestRequest::get(&url)).await;
  assert_eq!((resp.status, resp.text().as_str()), (200, "a=none;req=mid;filepath="));
  assert_invalid(srv.url_for("bridge_files", [("req", "mid"), ("filepath", "x/y")]));
  assert_invalid(srv.url_for("bridge_files", [("a", ""), ("req", "mid"), ("filepath", "x/y")]));

  dispose(&ctx).await;
}

#[tokio::test]
async fn router_param_cap_backtracking_does_not_leak_stale_params() {
  let (ctx, srv) = in_mem(ServerConfig::default());
  srv
    .handle(&ctx, "GET", "/deep/:p1/:p2/:p3/:p4/:p5/:p6/:p7/:p8/:p9/:p10/leaf", |req: Request| async move {
      let vals: Vec<&str> = ["p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8", "p9", "p10"].into_iter().map(|k| req.param(k).unwrap_or("-")).collect();
      format!("leaf:{}", vals.join(","))
    })
    .unwrap();
  srv
    .handle(&ctx, "GET", "/deep/*rest", |req: Request| async move {
      let params = req.params();
      format!("wc:len={}:p1={}:rest={}", params.named.len(), req.param("p1").unwrap_or("-"), req.param("rest").unwrap_or("-"))
    })
    .unwrap();
  // Inline branch (>8 params) backtracks via truncate(0) before sibling param branch runs.
  srv.handle(&ctx, "GET", "/mix/a-:p1/b-:p2/c-:p3/d-:p4/e-:p5/f-:p6/g-:p7/h-:p8/i-:p9/leaf", |req: Request| async move { format!("mix-leaf:{}", req.param("p9").unwrap_or("-")) }).unwrap();
  srv
    .handle(&ctx, "GET", "/mix/:first/:second/*tail", |req: Request| async move {
      format!("mix-fb:{}:{}:{}", req.param("first").unwrap_or("-"), req.param("second").unwrap_or("-"), req.param("tail").unwrap_or("-"))
    })
    .unwrap();
  // Partial-depth spill (>8 total params, truncating across inline/heap boundary back to depth 2).
  srv
    .handle(&ctx, "GET", "/part/:s1/:s2/a-:p1/b-:p2/c-:p3/d-:p4/e-:p5/f-:p6/g-:p7/leaf", |req: Request| async move {
      format!("part-leaf:{}:{}", req.param("s1").unwrap_or("-"), req.param("p7").unwrap_or("-"))
    })
    .unwrap();
  srv
    .handle(&ctx, "GET", "/part/:s1/:s2/:k1/*tail", |req: Request| async move {
      format!("part-fb:{}:{}:{}:{}", req.param("s1").unwrap_or("-"), req.param("s2").unwrap_or("-"), req.param("k1").unwrap_or("-"), req.param("tail").unwrap_or("-"))
    })
    .unwrap();

  for (path, body) in [
    ("/deep/v1/v2/v3/v4/v5/v6/v7/v8/v9/v10/leaf", "leaf:v1,v2,v3,v4,v5,v6,v7,v8,v9,v10"),
    ("/deep/v1/v2/v3/v4/v5/v6/v7/v8/v9/v10/miss", "wc:len=1:p1=-:rest=v1/v2/v3/v4/v5/v6/v7/v8/v9/v10/miss"),
    ("/mix/a-1/b-2/c-3/d-4/e-5/f-6/g-7/h-8/i-9/leaf", "mix-leaf:9"),
    ("/mix/a-1/b-2/c-3/d-4/e-5/f-6/g-7/h-8/i-9/miss", "mix-fb:a-1:b-2:c-3/d-4/e-5/f-6/g-7/h-8/i-9/miss"),
    ("/part/u1/u2/a-1/b-2/c-3/d-4/e-5/f-6/g-7/leaf", "part-leaf:u1:7"),
    ("/part/u1/u2/a-1/b-2/c-3/d-4/e-5/f-6/g-7/miss", "part-fb:u1:u2:a-1:b-2/c-3/d-4/e-5/f-6/g-7/miss"),
  ] {
    check_inject(&srv, Request::get(path), 200, body).await;
  }
  dispose(&ctx).await;
}

#[tokio::test]
async fn async_from_request_parts_composes_with_body_extractors_and_rejects() {
  struct SessionStore(tokio::sync::RwLock<std::collections::HashMap<String, String>>);
  #[derive(Debug, Clone, PartialEq, Eq)]
  struct AsyncAuthUser(String);

  impl FromRequestParts for AsyncAuthUser {
    async fn from_request_parts(req: &Request) -> Result<Self, ServerError> {
      tokio::task::yield_now().await;
      let token = req.header("authorization").and_then(|v| v.strip_prefix("Bearer ").map(str::to_owned)).ok_or_else(|| ServerError::unauthorized("missing bearer token"))?;
      let store = req.state::<SessionStore>().ok_or_else(|| ServerError::internal("missing session store"))?;
      let guard = store.0.read().await;
      guard.get(&token).cloned().map(Self).ok_or_else(|| ServerError::forbidden("invalid session token"))
    }
  }

  let mut sessions = std::collections::HashMap::new();
  sessions.insert("tok-alice".to_owned(), "alice".to_owned());
  let (ctx, srv) = in_mem(ServerConfig::default());
  srv.with_state(SessionStore(tokio::sync::RwLock::new(sessions)));

  let ran = Arc::new(AtomicUsize::new(0));
  let ran_ref = Arc::clone(&ran);
  srv
    .handle(&ctx, "POST", "/items/:id", move |auth: AsyncAuthUser, Path(p): Path<UserPath>, Postcard(item): Postcard<ItemPayload>| {
      let ran = Arc::clone(&ran_ref);
      async move {
        ran.fetch_add(1, Ordering::Relaxed);
        format!("user={};id={};name={};count={}", auth.0, p.id, item.name, item.count)
      }
    })
    .unwrap();
  srv
    .handle(&ctx, "POST", "/opt-auth", |opt: Option<AsyncAuthUser>, res: Result<AsyncAuthUser, ServerError>, body: String| async move {
      format!("opt={};res_ok={};body={body}", opt.map_or("anon", |u| if u.0 == "alice" { "alice" } else { "other" }), res.is_ok())
    })
    .unwrap();
  srv.handle(&ctx, "GET", "/whoami", |auth: AsyncAuthUser| async move { auth.0 }).unwrap();

  let pc = encode_postcard(&ItemPayload { name: "widget".into(), count: 3 }).unwrap();
  check_inject(
    &srv,
    Request::post("/items/42").with_header("authorization", "Bearer tok-alice").with_header("content-type", POSTCARD_CONTENT_TYPE).with_body(pc.clone()),
    200,
    "user=alice;id=42;name=widget;count=3",
  )
  .await;
  assert_eq!(ran.load(Ordering::Relaxed), 1);

  let r_unauth = srv.inject(Request::post("/items/42").with_header("content-type", POSTCARD_CONTENT_TYPE).with_body(pc.clone())).await;
  assert_eq!(r_unauth.status, 401);
  let r_forbid = srv.inject(Request::post("/items/42").with_header("authorization", "Bearer bad-tok").with_header("content-type", POSTCARD_CONTENT_TYPE).with_body(pc)).await;
  assert_eq!(r_forbid.status, 403);
  assert_eq!(ran.load(Ordering::Relaxed), 1);

  check_inject(&srv, Request::post("/opt-auth").with_text("hi"), 200, "opt=anon;res_ok=false;body=hi").await;
  check_inject(&srv, Request::post("/opt-auth").with_header("authorization", "Bearer tok-alice").with_text("hi"), 200, "opt=alice;res_ok=true;body=hi").await;
  check_inject(&srv, Request::get("/whoami").with_header("authorization", "Bearer tok-alice"), 200, "alice").await;
  assert_eq!(srv.inject(Request::get("/whoami")).await.status, 401);

  dispose(&ctx).await;
}

#[tokio::test]
async fn single_route_fallthrough_does_not_pollute_matched_route_or_params() {
  type ResponseSnapshot = (u16, Option<String>, Option<String>, Option<String>);
  type CheckEntry = (String, Option<String>);

  async fn run_case(with_route_check: bool) {
    let (ctx, srv) = in_mem(ServerConfig::default());
    let sync_log: Arc<Mutex<Vec<ResponseSnapshot>>> = Arc::new(Mutex::new(Vec::new()));
    let async_log: Arc<Mutex<Vec<ResponseSnapshot>>> = Arc::new(Mutex::new(Vec::new()));
    let check_log: Arc<Mutex<Vec<CheckEntry>>> = Arc::new(Mutex::new(Vec::new()));

    let sl = Arc::clone(&sync_log);
    srv
      .on_response_sync(&ctx, move |req, info| {
        sl.lock().unwrap().push((info.status(), info.matched_route().map(str::to_owned), req.matched_route().map(str::to_owned), req.param("id").map(str::to_owned)));
      })
      .unwrap();
    let al = Arc::clone(&async_log);
    srv
      .on_response(&ctx, move |req, info| {
        let al = Arc::clone(&al);
        async move {
          al.lock().unwrap().push((info.status(), info.matched_route().map(str::to_owned), req.matched_route().map(str::to_owned), req.param("id").map(str::to_owned)));
        }
      })
      .unwrap();

    if with_route_check {
      let cl = Arc::clone(&check_log);
      ctx
        .on::<ServerRouteCheckEvent, _>(
          move |p| {
            cl.lock().unwrap().push((p.req.path().to_owned(), p.req.matched_route().map(str::to_owned)));
            Ok((p.req.param("id") == Some("bailed")).then_some(true))
          },
          Default::default(),
        )
        .unwrap();
    }

    // Single route without fallback under /only/:id
    srv
      .get(
        &ctx,
        "/only/:id",
        async_middleware(|req, res, _| async move {
          assert_eq!(req.matched_route(), Some("/only/:id"));
          match req.param("id") {
            Some("fallthrough") => Ok(None),
            Some("finalize") => {
              res.text("finalized");
              Ok(None)
            }
            Some("err") => Err(ServerError::bad_request("single-err")),
            Some("panic") => panic!("single-panic"),
            other => {
              res.text(other.unwrap_or("-").to_owned());
              Ok(None)
            }
          }
        }),
        RouteOptions::new(),
      )
      .unwrap();

    // Single route with a prefix fallback under /fb/:id
    srv
      .get(
        &ctx,
        "/fb/:id",
        async_middleware(|req, _res, _| async move {
          assert_eq!(req.matched_route(), Some("/fb/:id"));
          assert_eq!(req.param("id"), Some("decline"));
          Ok(None)
        }),
        RouteOptions::new(),
      )
      .unwrap();
    srv
      .prefix_fallback(
        &ctx,
        "/fb",
        async_middleware(|req, res, _| async move {
          assert_eq!(req.matched_route(), None);
          assert_eq!(req.param("id"), None);
          res.status(200).text("fb-handled");
          Ok(None)
        }),
        RouteOptions::new(),
      )
      .unwrap();

    // 1. Fallthrough to 404 leaves matched_route and params unset.
    assert_eq!(srv.inject(Request::get("/only/fallthrough")).await.status, 404);
    // 2. Fallthrough to fallback handler leaves matched_route and params unset.
    check_inject(&srv, Request::get("/fb/decline"), 200, "fb-handled").await;
    // 3. Finalized Ok(None), Err, and panic still persist matched_route and params.
    check_inject(&srv, Request::get("/only/finalize"), 200, "finalized").await;
    assert_eq!(srv.inject(Request::get("/only/err")).await.status, 400);
    assert_eq!(srv.inject(Request::get("/only/panic")).await.status, 500);
    // 4. Bailed via ServerRouteCheckEvent (when enabled) also leaves matched_route unset.
    if with_route_check {
      assert_eq!(srv.inject(Request::get("/only/bailed")).await.status, 404);
    }

    let mut expected = vec![
      (404, None, None, None),
      (200, None, None, None),
      (200, Some("/only/:id".into()), Some("/only/:id".into()), Some("finalize".into())),
      (400, Some("/only/:id".into()), Some("/only/:id".into()), Some("err".into())),
      (500, Some("/only/:id".into()), Some("/only/:id".into()), Some("panic".into())),
    ];
    if with_route_check {
      expected.push((404, None, None, None));
      assert!(check_log.lock().unwrap().iter().all(|(_, route)| route.is_none()), "route check must see matched_route=None: {:?}", *check_log.lock().unwrap());
    }
    assert_eq!(*sync_log.lock().unwrap(), expected, "with_route_check={with_route_check}");
    assert_eq!(*async_log.lock().unwrap(), expected, "with_route_check={with_route_check}");

    dispose(&ctx).await;
  }

  run_case(false).await;
  run_case(true).await;
}

#[tokio::test]
async fn metadata_from_request_parts_extractors_with_bodies_and_trust_proxy() {
  use cordis_server::{ClientIp, Host, Method, RawQuery, Scheme, Uri};
  use std::borrow::Cow;
  use std::net::{IpAddr, Ipv4Addr};

  // 1. Request::raw_query edge cases
  assert_eq!(Request::get("/no-query").raw_query(), None);
  assert_eq!(Request::get("/empty-query?").raw_query(), Some(""));
  assert_eq!(Request::get("/with-query?sig=a%2Bb&ts=123").raw_query(), Some("sig=a%2Bb&ts=123"));

  // 2. Ergonomic traits (Deref, AsRef, Debug, Clone, PartialEq, Display) and zero-alloc standard Method
  let m = Method::from_request_parts(&Request::post("/x")).await.unwrap();
  assert!(matches!(m.0, Cow::Borrowed("POST")));
  assert_eq!(&*m, "POST");
  assert_eq!(m.as_ref(), "POST");
  assert_eq!(m.to_string(), "POST");
  assert_eq!(m.clone(), m);
  assert!(format!("{m:?}").contains("POST"));

  let s = Scheme::from_request_parts(&Request::get("/x").with_tls(true)).await.unwrap();
  assert_eq!(&*s, "https");
  assert_eq!(s.as_ref(), "https");
  assert_eq!(s.to_string(), "https");

  let u = Uri::from_request_parts(&Request::get("/a/b?c=1")).await.unwrap();
  assert_eq!(&*u, "/a/b?c=1");
  assert_eq!(u.as_ref(), "/a/b?c=1");
  assert_eq!(u.to_string(), "/a/b?c=1");

  let rq_none = RawQuery::from_request_parts(&Request::get("/a/b")).await.unwrap();
  assert_eq!(rq_none.as_deref(), None);
  let rq_some = RawQuery::from_request_parts(&Request::get("/a/b?x=1&y=2")).await.unwrap();
  assert_eq!(rq_some.as_deref(), Some("x=1&y=2"));

  // 3. Typed handlers combining metadata extractors with Postcard, Json, Form, String, and Bytes
  #[cfg(feature = "forwarded")]
  let cfg = ServerConfig::default().with_trust_proxy(cordis_server::forwarded::TrustProxyConfig::Ranges(vec!["10.0.0.0/8".into()]));
  #[cfg(not(feature = "forwarded"))]
  let cfg = ServerConfig::default();
  let (ctx, srv) = in_mem(cfg);

  srv
    .handle(&ctx, "POST", "/webhook", |method: Method, uri: Uri, RawQuery(rq): RawQuery, host: Host, scheme: Scheme, ip: ClientIp, Postcard(item): Postcard<ItemPayload>| async move {
      format!("{method}|{uri}|{rq:?}|{host}|{scheme}|{ip}|{}:{}", item.name, item.count)
    })
    .unwrap();
  srv.handle(&ctx, "POST", "/bytes-meta", |host: Host, opt_ip: Option<ClientIp>, body: Bytes| async move { format!("host={host};ip={:?};len={}", opt_ip.map(|c| c.0), body.len()) }).unwrap();
  srv.handle(&ctx, "POST", "/form-meta", |method: Method, RawQuery(rq): RawQuery, Form(item): Form<ItemPayload>| async move { format!("{method}|{rq:?}|{}:{}", item.name, item.count) }).unwrap();
  srv
    .handle(&ctx, "POST", "/text-meta", |opt_host: Option<Host>, res_ip: Result<ClientIp, ServerError>, body: String| async move {
      format!("host={:?};ip_ok={};body={body}", opt_host.map(|h| h.0), res_ip.is_ok())
    })
    .unwrap();
  srv.handle(&ctx, "GET", "/req-host", |host: Host| async move { host.0 }).unwrap();
  srv.handle(&ctx, "GET", "/req-ip", |ip: ClientIp| async move { ip.to_string() }).unwrap();
  #[cfg(feature = "json")]
  srv
    .handle(&ctx, "POST", "/json-meta", |method: Method, scheme: Scheme, host: Host, Json(item): Json<ItemPayload>| async move { format!("{method}|{scheme}|{host}|{}:{}", item.name, item.count) })
    .unwrap();

  let proxy_peer = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
  let direct_peer = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 5));

  // Direct peer request with Postcard body
  let pc = encode_postcard(&ItemPayload { name: "evt".into(), count: 3 }).unwrap();
  let r_direct = srv
    .inject(Request::post("/webhook?sig=abc&v=1").with_remote_ip(direct_peer).with_header("host", "api.example.com:8080").with_header("content-type", POSTCARD_CONTENT_TYPE).with_body(pc.clone()))
    .await;
  assert_eq!(r_direct.status, 200);
  assert_eq!(r_direct.into_text().await.unwrap(), "POST|/webhook?sig=abc&v=1|Some(\"sig=abc&v=1\")|api.example.com:8080|http|203.0.113.5|evt:3");

  // Trust-proxy resolution for ClientIp, Host, and Scheme
  #[cfg(feature = "forwarded")]
  {
    let r_proxy = srv
      .inject(
        Request::post("/webhook")
          .with_remote_ip(proxy_peer)
          .with_header("host", "internal.local")
          .with_header("x-forwarded-for", "198.51.100.42")
          .with_header("x-forwarded-proto", "https")
          .with_header("x-forwarded-host", "tenant.example.com:8443")
          .with_header("content-type", POSTCARD_CONTENT_TYPE)
          .with_body(pc),
      )
      .await;
    assert_eq!(r_proxy.status, 200);
    assert_eq!(r_proxy.into_text().await.unwrap(), "POST|/webhook|None|tenant.example.com:8443|https|198.51.100.42|evt:3");
  }
  let _ = proxy_peer;

  // Bytes, Form, String, optional/Result metadata, and missing Host/ClientIp 400 errors
  check_inject(&srv, Request::post("/bytes-meta").with_header("host", "b.example").with_body(b"12345".to_vec()), 200, "host=b.example;ip=None;len=5").await;
  check_inject(&srv, Request::post("/form-meta?raw=1").with_header("content-type", "application/x-www-form-urlencoded").with_body(b"name=k&count=2".to_vec()), 200, "POST|Some(\"raw=1\")|k:2").await;
  check_inject(&srv, Request::post("/text-meta").with_text("hi"), 200, "host=None;ip_ok=false;body=hi").await;
  assert_eq!(srv.inject(Request::get("/req-host")).await.status, 400);
  assert_eq!(srv.inject(Request::get("/req-ip")).await.status, 400);
  #[cfg(feature = "json")]
  {
    let r_json = srv.inject(Request::post("/json-meta").with_tls(true).with_header("host", "j.example").with_json(&ItemPayload { name: "j".into(), count: 7 }).unwrap()).await;
    assert_eq!(r_json.status, 200);
    assert_eq!(r_json.into_text().await.unwrap(), "POST|https|j.example|j:7");
  }

  dispose(&ctx).await;
}
