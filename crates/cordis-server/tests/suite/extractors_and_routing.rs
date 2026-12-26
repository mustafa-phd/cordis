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

use crate::common::{TestRequest, assert_internal_err, dispose, get_sync, in_mem, send, send_get, send_post, start_no_comp};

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

  // Middleware inserting per-request extension when `x-user` header is present.
  srv
    .wrap(&ctx, |req, _, next| async move {
      if let Some(u) = req.header("x-user") {
        req.insert_ext(ReqUser(u.into_owned()));
      }
      next().await
    })
    .unwrap();

  // 0-arg handler
  srv.handle(&ctx, "GET", "/zero", || async { "zero-ok" }).unwrap();

  // Raw Request handler
  srv.handle(&ctx, "GET", "/raw", |req: Request| async move { format!("method={};path={}", req.method(), req.path()) }).unwrap();

  // Path + Query + State + Extension + Headers
  srv
    .handle(&ctx, "GET", "/users/:id", |Path(p): Path<UserPath>, Query(q): Query<SearchQuery>, State(st): State<AppLabel>, Extension(user): Extension<ReqUser>, hdrs: Headers| async move {
      format!("id={};q={};page={};app={};user={};hdr={}", p.id, q.q, q.page, st.0, user.0, hdrs.get_first("x-trace").unwrap_or("none"))
    })
    .unwrap();

  // Option<T> and Result<T, ServerError> extractors
  srv
    .handle(&ctx, "GET", "/optional-ext", |opt_ext: Option<Extension<ReqUser>>, res_q: Result<Query<SearchQuery>, ServerError>, opt_st: Option<State<MissingState>>| async move {
      let user = opt_ext.map_or("anon", |Extension(e)| if e.0 == "alice" { "alice" } else { "other" });
      let q_ok = res_q.is_ok();
      let st_some = opt_st.is_some();
      format!("user={user};q_ok={q_ok};st={st_some}")
    })
    .unwrap();

  // Body extractors: Bytes, String, Form, Postcard, Json
  srv.handle(&ctx, "POST", "/bytes", |body: Bytes| async move { format!("len={}", body.len()) }).unwrap();
  srv.handle(&ctx, "POST", "/text", |body: String| async move { format!("echo:{body}") }).unwrap();
  srv.handle(&ctx, "POST", "/form", |Form(item): Form<ItemPayload>| async move { format!("form:{}:{}", item.name, item.count) }).unwrap();
  srv.handle(&ctx, "POST", "/postcard", |Postcard(item): Postcard<ItemPayload>| async move { Postcard(ItemPayload { name: format!("ok:{}", item.name), count: item.count + 1 }) }).unwrap();
  #[cfg(feature = "json")]
  srv.handle(&ctx, "POST", "/json", |Json(item): Json<ItemPayload>| async move { (StatusCode::CREATED, Json(ItemPayload { name: format!("ok:{}", item.name), count: item.count + 1 })) }).unwrap();

  // 8-arg handler (max arity)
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

  // RouteGroup::handle and RouteGroup::handle_with_options + typed_handler directly
  let api = srv.group(&ctx, "/api");
  api.handle("GET", "/ping", || async { Text("group-pong") }).unwrap();
  api.handle_with_options("POST", "/small", RouteOptions::new().with_body_limit(BodyLimit::Bytes(4)), |body: Bytes| async move { format!("small={}", body.len()) }).unwrap();
  srv.get(&ctx, "/direct-typed", typed_handler(|State(st): State<AppLabel>| async move { st.0 }), RouteOptions::new()).unwrap();

  // Assertions
  let r0 = srv.inject(Request::get("/zero")).await;
  assert_eq!((r0.status, r0.into_text().await.unwrap().as_str()), (200, "zero-ok"));

  let r_raw = srv.inject(Request::get("/raw")).await;
  assert_eq!((r_raw.status, r_raw.into_text().await.unwrap().as_str()), (200, "method=GET;path=/raw"));

  let r_parts = srv.inject(Request::get("/users/42?q=rust&page=3").with_header("x-user", "alice").with_header("x-trace", "t1")).await;
  assert_eq!((r_parts.status, r_parts.into_text().await.unwrap().as_str()), (200, "id=42;q=rust;page=3;app=cordis-app;user=alice;hdr=t1"));

  let r_opt1 = srv.inject(Request::get("/optional-ext")).await;
  assert_eq!((r_opt1.status, r_opt1.into_text().await.unwrap().as_str()), (200, "user=anon;q_ok=false;st=false"));
  let r_opt2 = srv.inject(Request::get("/optional-ext?q=hi").with_header("x-user", "alice")).await;
  assert_eq!((r_opt2.status, r_opt2.into_text().await.unwrap().as_str()), (200, "user=alice;q_ok=true;st=false"));

  let r_bytes = srv.inject(Request::post("/bytes").with_body(b"abcde".to_vec())).await;
  assert_eq!((r_bytes.status, r_bytes.into_text().await.unwrap().as_str()), (200, "len=5"));

  let r_text = srv.inject(Request::post("/text").with_text("hello")).await;
  assert_eq!((r_text.status, r_text.into_text().await.unwrap().as_str()), (200, "echo:hello"));

  let r_form = srv.inject(Request::post("/form").with_header("content-type", "application/x-www-form-urlencoded").with_body(b"name=bolt&count=9".to_vec())).await;
  assert_eq!((r_form.status, r_form.into_text().await.unwrap().as_str()), (200, "form:bolt:9"));

  let pc_body = encode_postcard(&ItemPayload { name: "wire".into(), count: 10 }).unwrap();
  let r_pc = srv.inject(Request::post("/postcard").with_header("content-type", POSTCARD_CONTENT_TYPE).with_body(pc_body)).await;
  assert_eq!(r_pc.status, 200);
  let pc_out: ItemPayload = cordis_integrity::codec::decode_postcard(&r_pc.bytes().await.unwrap()).unwrap();
  assert_eq!(pc_out, ItemPayload { name: "ok:wire".into(), count: 11 });

  #[cfg(feature = "json")]
  {
    let r_json = srv.inject(Request::post("/json").with_json(&ItemPayload { name: "box".into(), count: 5 }).unwrap()).await;
    assert_eq!(r_json.status, 201);
    assert_eq!(r_json.into_json::<ItemPayload>().await.unwrap(), ItemPayload { name: "ok:box".into(), count: 6 });
  }

  let r_8 = srv.inject(Request::post("/eight/7?q=ok").with_header("x-user", "bob").with_header("x-k", "v").with_text("payload")).await;
  assert_eq!((r_8.status, r_8.into_text().await.unwrap().as_str()), (200, "7:ok:cordis-app:bob:v:false:true:payload"));

  let r_grp = srv.inject(Request::get("/api/ping")).await;
  assert_eq!((r_grp.status, r_grp.into_text().await.unwrap().as_str()), (200, "group-pong"));

  let r_small_ok = srv.inject(Request::post("/api/small").with_body(b"1234".to_vec())).await;
  assert_eq!((r_small_ok.status, r_small_ok.into_text().await.unwrap().as_str()), (200, "small=4"));
  let r_small_big = srv.inject(Request::post("/api/small").with_body(b"12345".to_vec())).await;
  assert_eq!(r_small_big.status, 413);

  let r_dir = srv.inject(Request::get("/direct-typed")).await;
  assert_eq!((r_dir.status, r_dir.into_text().await.unwrap().as_str()), (200, "cordis-app"));
}

#[tokio::test]
async fn extractor_error_status_codes_and_on_error_hook() {
  let (ctx, srv) = in_mem(ServerConfig::default());
  let seen_errors = Arc::new(Mutex::new(Vec::<String>::new()));
  let seen_ref = Arc::clone(&seen_errors);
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

  // 400 Bad Request
  assert_eq!(srv.inject(Request::get("/path/not-a-number")).await.status, 400);
  assert_eq!(srv.inject(Request::get("/query")).await.status, 400);
  assert_eq!(srv.inject(Request::post("/utf8").with_body(vec![0xff, 0xfe])).await.status, 400);
  assert_eq!(srv.inject(Request::post("/form").with_header("content-type", "application/x-www-form-urlencoded").with_body(b"name=only".to_vec())).await.status, 400);
  assert_eq!(srv.inject(Request::post("/postcard").with_body(vec![0xff, 0xff, 0xff])).await.status, 400);
  #[cfg(feature = "json")]
  assert_eq!(srv.inject(Request::post("/json").with_body(b"{bad json".to_vec())).await.status, 400);

  // 413 Payload Too Large
  assert_eq!(srv.inject(Request::post("/limited").with_body(b"1234".to_vec())).await.status, 413);

  // 415 Unsupported Media Type
  assert_eq!(srv.inject(Request::post("/form").with_header("content-type", "application/json").with_body(b"{}".to_vec())).await.status, 415);

  // 500 Internal Server Error
  assert_eq!(srv.inject(Request::get("/missing-state")).await.status, 500);
  assert_eq!(srv.inject(Request::get("/missing-ext")).await.status, 500);

  // Verify on_error hook ran for extraction failures
  assert!(seen_errors.lock().unwrap().len() >= 9);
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

  const {
    // Non-body extractors implement FromRequestParts
    assert!(CheckParts::<Path<UserPath>>::IS_PARTS);
    assert!(CheckParts::<Query<SearchQuery>>::IS_PARTS);
    assert!(CheckParts::<State<AppLabel>>::IS_PARTS);
    assert!(CheckParts::<Extension<ReqUser>>::IS_PARTS);
    assert!(CheckParts::<Headers>::IS_PARTS);
    assert!(CheckParts::<Option<Query<SearchQuery>>>::IS_PARTS);
    assert!(CheckParts::<Result<Query<SearchQuery>, ServerError>>::IS_PARTS);

    // Body-consuming extractors do NOT implement FromRequestParts
    assert!(!CheckParts::<Request>::IS_PARTS);
    assert!(!CheckParts::<Bytes>::IS_PARTS);
    assert!(!CheckParts::<String>::IS_PARTS);
    assert!(!CheckParts::<Form<ItemPayload>>::IS_PARTS);
    assert!(!CheckParts::<Postcard<ItemPayload>>::IS_PARTS);
    #[cfg(feature = "json")]
    assert!(!CheckParts::<Json<ItemPayload>>::IS_PARTS);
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
    // Valid combinations implement Handler
    assert!(CheckHandler::<fn() -> Ready<()>, ()>::IS_HANDLER);
    assert!(CheckHandler::<fn(Request) -> Ready<()>, (Request,)>::IS_HANDLER);
    assert!(CheckHandler::<fn(Headers, Bytes) -> Ready<()>, (Headers, Bytes)>::IS_HANDLER);
    assert!(CheckHandler::<fn(Path<UserPath>, String) -> Ready<()>, (Path<UserPath>, String)>::IS_HANDLER);

    // Double body extractors and body-before-parts do NOT implement Handler
    assert!(!CheckHandler::<fn(Bytes, String) -> Ready<()>, (Bytes, String)>::IS_HANDLER);
    assert!(!CheckHandler::<fn(Request, Bytes) -> Ready<()>, (Request, Bytes)>::IS_HANDLER);
    assert!(!CheckHandler::<fn(Bytes, Headers) -> Ready<()>, (Bytes, Headers)>::IS_HANDLER);
    assert!(!CheckHandler::<fn(Form<ItemPayload>, Postcard<ItemPayload>) -> Ready<()>, (Form<ItemPayload>, Postcard<ItemPayload>)>::IS_HANDLER);
    #[cfg(feature = "json")]
    assert!(!CheckHandler::<fn(Json<ItemPayload>, Json<ItemPayload>) -> Ready<()>, (Json<ItemPayload>, Json<ItemPayload>)>::IS_HANDLER);
  }
}

#[tokio::test]
async fn optional_and_inline_path_params_disposal_and_405_allow() {
  let (ctx, srv) = start_no_comp().await;

  let calls = Arc::new(AtomicUsize::new(0));
  let calls_ref = Arc::clone(&calls);

  // Optional single param
  let r_users = get_sync(&srv, &ctx, "/users/:id?", move |req, res| {
    calls_ref.fetch_add(1, Ordering::Relaxed);
    res.text(format!("id={}", req.param("id").unwrap_or("none")));
    Ok(())
  });

  // Consecutive optional params (left-to-right binding)
  let r_archive = get_sync(&srv, &ctx, "/archive/:year?/:month?", |req, res| {
    res.text(format!("y={};m={}", req.param("year").unwrap_or("none"), req.param("month").unwrap_or("none")));
    Ok(())
  });

  // Non-consecutive optional params
  get_sync(&srv, &ctx, "/orgs/:org?/items/:item?", |req, res| {
    res.text(format!("org={};item={}", req.param("org").unwrap_or("none"), req.param("item").unwrap_or("none")));
    Ok(())
  });

  // >4 optional params cap (first 4 optional, 5th required)
  get_sync(&srv, &ctx, "/cap/:a?/:b?/:c?/:d?/:e?", |req, res| {
    res.text(format!("{},{},{},{},{}", req.param("a").unwrap_or("-"), req.param("b").unwrap_or("-"), req.param("c").unwrap_or("-"), req.param("d").unwrap_or("-"), req.param("e").unwrap_or("-")));
    Ok(())
  });

  // Inline / affixed params
  let r_files = get_sync(&srv, &ctx, "/files/:name.:ext", |req, res| {
    res.text(format!("name={};ext={}", req.param("name").unwrap_or("none"), req.param("ext").unwrap_or("none")));
    Ok(())
  });
  srv.handle(&ctx, "PUT", "/files/:name.:ext", |req: Request| async move { format!("put:{}.{}", req.param("name").unwrap_or(""), req.param("ext").unwrap_or("")) }).unwrap();
  get_sync(&srv, &ctx, "/coords/:lat-:lng", |req, res| {
    res.text(format!("lat={};lng={}", req.param("lat").unwrap_or("none"), req.param("lng").unwrap_or("none")));
    Ok(())
  });
  get_sync(&srv, &ctx, "/file-:id", |req, res| {
    res.text(format!("file={}", req.param("id").unwrap_or("none")));
    Ok(())
  });
  get_sync(&srv, &ctx, "/v:major.:minor/info", |req, res| {
    res.text(format!("v={}.{}", req.param("major").unwrap_or("none"), req.param("minor").unwrap_or("none")));
    Ok(())
  });
  get_sync(&srv, &ctx, "/items/:id.json", |req, res| {
    res.text(format!("json_id={}", req.param("id").unwrap_or("none")));
    Ok(())
  });

  // Exactly one RouteDescriptor per registered route ID (10 routes above)
  assert_eq!(srv.routes().len(), 10);

  // Optional single param
  let u0 = send_get(&srv, "/users").await;
  assert_eq!((u0.status, u0.text().as_str()), (200, "id=none"));
  let u1 = send_get(&srv, "/users/42").await;
  assert_eq!((u1.status, u1.text().as_str()), (200, "id=42"));
  let u_pct = send_get(&srv, "/users/hello%20world").await;
  assert_eq!((u_pct.status, u_pct.text().as_str()), (200, "id=hello world"));
  assert_eq!(send_get(&srv, "/users/42/extra").await.status, 404);
  assert_eq!(calls.load(Ordering::Relaxed), 3);

  // Consecutive optional params
  assert_eq!(send_get(&srv, "/archive").await.text(), "y=none;m=none");
  assert_eq!(send_get(&srv, "/archive/2025").await.text(), "y=2025;m=none");
  assert_eq!(send_get(&srv, "/archive/2025/04").await.text(), "y=2025;m=04");
  assert_eq!(send_get(&srv, "/archive/2025/04/01").await.status, 404);

  // Non-consecutive optional params
  assert_eq!(send_get(&srv, "/orgs/items").await.text(), "org=none;item=none");
  assert_eq!(send_get(&srv, "/orgs/acme/items").await.text(), "org=acme;item=none");
  assert_eq!(send_get(&srv, "/orgs/items/7").await.text(), "org=none;item=7");
  assert_eq!(send_get(&srv, "/orgs/acme/items/7").await.text(), "org=acme;item=7");

  // Cap at 4 optional segments (5th is required)
  assert_eq!(send_get(&srv, "/cap").await.status, 404);
  assert_eq!(send_get(&srv, "/cap/last").await.text(), "-,-,-,-,last");
  assert_eq!(send_get(&srv, "/cap/1/2/3/4/5").await.text(), "1,2,3,4,5");

  // Inline params + percent decoding
  assert_eq!(send_get(&srv, "/files/report.pdf").await.text(), "name=report;ext=pdf");
  assert_eq!(send_get(&srv, "/files/my%20doc.tar%2Bgz").await.text(), "name=my doc;ext=tar+gz");
  assert_eq!(send_get(&srv, "/files/.pdf").await.status, 404);
  assert_eq!(send_get(&srv, "/files/report.").await.status, 404);
  assert_eq!(send_get(&srv, "/files/noext").await.status, 404);

  assert_eq!(send_get(&srv, "/coords/37.77--122.41").await.text(), "lat=37.77;lng=-122.41");
  assert_eq!(send_get(&srv, "/coords/10-20").await.text(), "lat=10;lng=20");
  assert_eq!(send_get(&srv, "/coords/-20").await.status, 404);

  assert_eq!(send_get(&srv, "/file-99").await.text(), "file=99");
  assert_eq!(send_get(&srv, "/file-").await.status, 404);
  assert_eq!(send_get(&srv, "/other-99").await.status, 404);

  assert_eq!(send_get(&srv, "/v2.14/info").await.text(), "v=2.14");
  assert_eq!(send_get(&srv, "/v2/info").await.status, 404);
  assert_eq!(send_get(&srv, "/x2.14/info").await.status, 404);

  assert_eq!(send_get(&srv, "/items/123.json").await.text(), "json_id=123");
  assert_eq!(send_get(&srv, "/items/.json").await.status, 404);

  // 405 Allow headers across optional and inline routes
  let mna_opt0 = send_post(&srv, "/users", b"").await;
  assert_eq!((mna_opt0.status, mna_opt0.header("allow").as_deref()), (405, Some("GET, HEAD, OPTIONS")));
  let mna_opt1 = send_post(&srv, "/users/42", b"").await;
  assert_eq!((mna_opt1.status, mna_opt1.header("allow").as_deref()), (405, Some("GET, HEAD, OPTIONS")));
  let mna_inline = send(&srv, TestRequest::delete("/files/report.pdf")).await;
  assert_eq!((mna_inline.status, mna_inline.header("allow").as_deref()), (405, Some("GET, HEAD, OPTIONS, PUT")));
  let put_inline = send(&srv, TestRequest::put("/files/report.pdf")).await;
  assert_eq!((put_inline.status, put_inline.text().as_str()), (200, "put:report.pdf"));

  // Dispose optional and inline routes cleanly -> all expanded variants return 404
  r_users.dispose();
  assert_eq!(send_get(&srv, "/users").await.status, 404);
  assert_eq!(send_get(&srv, "/users/42").await.status, 404);
  assert_eq!(send_post(&srv, "/users", b"").await.status, 404);

  r_archive.dispose();
  assert_eq!(send_get(&srv, "/archive").await.status, 404);
  assert_eq!(send_get(&srv, "/archive/2025").await.status, 404);
  assert_eq!(send_get(&srv, "/archive/2025/04").await.status, 404);

  r_files.dispose();
  // GET /files/:name.:ext removed, PUT still registered -> GET returns 405 Allow: OPTIONS, PUT
  let after_disp = send_get(&srv, "/files/report.pdf").await;
  assert_eq!((after_disp.status, after_disp.header("allow").as_deref()), (405, Some("OPTIONS, PUT")));

  dispose(&ctx).await;
}

#[tokio::test]
async fn matched_route_and_matched_path_extractor_across_dispatch_lifecycle() {
  let (ctx, srv) = start_no_comp().await;
  let log: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

  // Unmatched Request directly returns None / internal error / Ok(None)
  let raw_req = Request::get("/unmatched");
  assert_eq!(raw_req.matched_route(), None);
  assert!(matches!(MatchedPath::from_request_parts(&raw_req), Err(ServerError::Internal(_))));
  assert_eq!(Option::<MatchedPath>::from_request_parts(&raw_req).unwrap(), None);

  // Global middleware records matched_route before and after next()
  let mw_log = Arc::clone(&log);
  srv
    .middleware(
      &ctx,
      async_middleware(move |req, _res, next| {
        let mw_log = Arc::clone(&mw_log);
        async move {
          mw_log.lock().unwrap().push(format!("mw-before:{:?}", req.matched_route()));
          let out = next().await;
          mw_log.lock().unwrap().push(format!("mw-after:{:?}", req.matched_route()));
          out
        }
      }),
    )
    .unwrap();

  // on_send records matched_route
  let send_log = Arc::clone(&log);
  srv
    .on_send(&ctx, move |req, _res| {
      let send_log = Arc::clone(&send_log);
      async move {
        send_log.lock().unwrap().push(format!("on-send:{:?}", req.matched_route()));
        Ok(())
      }
    })
    .unwrap();

  // on_error records matched_route
  let err_log = Arc::clone(&log);
  srv
    .on_error(&ctx, move |_err, req, _res| {
      let err_log = Arc::clone(&err_log);
      async move {
        err_log.lock().unwrap().push(format!("on-error:{:?}", req.matched_route()));
        Ok(())
      }
    })
    .unwrap();

  // Bailing route check on /bailed/:id must see matched_route() == None and leave it unset
  let check_log = Arc::clone(&log);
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

  // 1. Static route + MatchedPath trait coverage (as_str, Deref, AsRef, Clone, Debug, Display, PartialEq, Eq)
  srv
    .handle(&ctx, "GET", "/health", |mp: MatchedPath, req: Request| async move {
      let cloned = mp.clone();
      assert_eq!(mp, cloned);
      assert_eq!(mp.as_str(), "/health");
      assert_eq!(&*mp, "/health");
      assert_eq!(mp.as_ref(), "/health");
      assert_eq!(format!("{mp}"), "/health");
      assert_eq!(format!("{mp:?}"), "MatchedPath(\"/health\")");
      assert_eq!(req.matched_route(), Some("/health"));
      format!("static:{mp}")
    })
    .unwrap();

  // 2. Parameterized route
  srv
    .handle(&ctx, "GET", "/users/:id/posts/:post_id", |mp: MatchedPath, opt: Option<MatchedPath>, req: Request| async move {
      assert_eq!(opt.as_ref().map(MatchedPath::as_str), Some("/users/:id/posts/:post_id"));
      format!("{}|{}", mp, req.matched_route().unwrap_or("none"))
    })
    .unwrap();

  // 3. RouteGroup prefix
  let api = srv.group(&ctx, "/api/v1");
  api.handle("GET", "/items/:id", |mp: MatchedPath| async move { format!("group:{mp}") }).unwrap();

  // 4. Chained routes: outer calls next(), inner handles -> outer sees its own pattern during execution,
  //    inner sees terminal pattern, and global middleware + on_send see terminal pattern.
  let chain_log = Arc::clone(&log);
  srv
    .get(
      &ctx,
      "/chain/:kind",
      async_middleware(move |req, _res, next| {
        let chain_log = Arc::clone(&chain_log);
        async move {
          chain_log.lock().unwrap().push(format!("chain-outer-before:{:?}", req.matched_route()));
          let out = next().await;
          chain_log.lock().unwrap().push(format!("chain-outer-after:{:?}", req.matched_route()));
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

  // 5. Route that returns an error (exercises on_error + on_send with matched_route)
  srv
    .get_async(&ctx, "/boom/:code", |req, _res| async move {
      assert_eq!(req.matched_route(), Some("/boom/:code"));
      Err(ServerError::bad_request("boom"))
    })
    .unwrap();

  // 6. Bailed route (skipped by ServerRouteCheckEvent)
  srv
    .get_async(&ctx, "/bailed/:id", |_req, res| async move {
      res.text("should-not-run");
      Ok(())
    })
    .unwrap();

  // 7. Fallback under /fb (matched_route must remain None; Option<MatchedPath> is None; MatchedPath errors)
  srv
    .prefix_fallback(
      &ctx,
      "/fb",
      async_middleware(|req, res, _next| async move {
        let opt = Option::<MatchedPath>::from_request_parts(&req).unwrap();
        assert_eq!(opt, None);
        assert_internal_err(MatchedPath::from_request_parts(&req), "missing matched route path");
        assert_eq!(req.matched_route(), None);
        res.status(404).text("fallback-ok");
        Ok(None)
      }),
      RouteOptions::new(),
    )
    .unwrap();

  // Static route
  log.lock().unwrap().clear();
  let r_static = send_get(&srv, "/health").await;
  assert_eq!((r_static.status, r_static.text().as_str()), (200, "static:/health"));
  assert_eq!(*log.lock().unwrap(), vec!["mw-before:None", "mw-after:Some(\"/health\")", "on-send:Some(\"/health\")"]);

  // Parameterized route
  log.lock().unwrap().clear();
  let r_param = send_get(&srv, "/users/42/posts/99").await;
  assert_eq!((r_param.status, r_param.text().as_str()), (200, "/users/:id/posts/:post_id|/users/:id/posts/:post_id"));
  assert_eq!(*log.lock().unwrap(), vec!["mw-before:None", "mw-after:Some(\"/users/:id/posts/:post_id\")", "on-send:Some(\"/users/:id/posts/:post_id\")"]);

  // RouteGroup prefix
  log.lock().unwrap().clear();
  let r_group = send_get(&srv, "/api/v1/items/7").await;
  assert_eq!((r_group.status, r_group.text().as_str()), (200, "group:/api/v1/items/:id"));
  assert_eq!(*log.lock().unwrap(), vec!["mw-before:None", "mw-after:Some(\"/api/v1/items/:id\")", "on-send:Some(\"/api/v1/items/:id\")"]);

  // Chained route
  log.lock().unwrap().clear();
  let r_chain = send_get(&srv, "/chain/terminal").await;
  assert_eq!((r_chain.status, r_chain.text().as_str()), (200, "terminal:/chain/terminal"));
  assert_eq!(
    *log.lock().unwrap(),
    vec!["mw-before:None", "chain-outer-before:Some(\"/chain/:kind\")", "chain-outer-after:Some(\"/chain/:kind\")", "mw-after:Some(\"/chain/terminal\")", "on-send:Some(\"/chain/terminal\")",]
  );

  // Error route -> on_error and on_send both see matched pattern
  log.lock().unwrap().clear();
  let r_err = send_get(&srv, "/boom/123").await;
  assert_eq!(r_err.status, 400);
  assert_eq!(*log.lock().unwrap(), vec!["mw-before:None", "mw-after:Some(\"/boom/:code\")", "on-error:Some(\"/boom/:code\")", "on-send:Some(\"/boom/:code\")"]);

  // Bailed route -> check sees None, falls through to 404 with matched_route == None
  log.lock().unwrap().clear();
  let r_bailed = send_get(&srv, "/bailed/5").await;
  assert_eq!(r_bailed.status, 404);
  assert_eq!(*log.lock().unwrap(), vec!["mw-before:None", "route-check:None", "mw-after:None", "on-error:None", "on-send:None"]);

  // 404 NotFound -> matched_route == None
  log.lock().unwrap().clear();
  let r_404 = send_get(&srv, "/does-not-exist").await;
  assert_eq!(r_404.status, 404);
  assert_eq!(*log.lock().unwrap(), vec!["mw-before:None", "mw-after:None", "on-error:None", "on-send:None"]);

  // 405 MethodNotAllowed -> matched_route == None
  log.lock().unwrap().clear();
  let r_405 = send_post(&srv, "/health", b"").await;
  assert_eq!(r_405.status, 405);
  assert_eq!(*log.lock().unwrap(), vec!["mw-before:None", "mw-after:None", "on-error:None", "on-send:None"]);

  // Fallback -> matched_route == None
  log.lock().unwrap().clear();
  let r_fb = send_get(&srv, "/fb/missing").await;
  assert_eq!((r_fb.status, r_fb.text().as_str()), (404, "fallback-ok"));
  assert_eq!(*log.lock().unwrap(), vec!["mw-before:None", "mw-after:None", "on-send:None"]);

  dispose(&ctx).await;
}

#[tokio::test]
async fn inline_matcher_offset_aware_separators_and_utf8() {
  // Negative coordinates, multi-byte UTF-8, multi-byte separators, empty-param 404s, and ParamCap rollback
  let (ctx, srv) = start_no_comp().await;
  get_sync(&srv, &ctx, "/coords/:lat-:lng", |req, res| {
    res.text(format!("lat={};lng={}", req.param("lat").unwrap_or("none"), req.param("lng").unwrap_or("none")));
    Ok(())
  });
  get_sync(&srv, &ctx, "/files/:name.:ext", |req, res| {
    res.text(format!("name={};ext={}", req.param("name").unwrap_or("none"), req.param("ext").unwrap_or("none")));
    Ok(())
  });
  get_sync(&srv, &ctx, "/file-:id", |req, res| {
    res.text(format!("file={}", req.param("id").unwrap_or("none")));
    Ok(())
  });
  get_sync(&srv, &ctx, "/items/:id.json", |req, res| {
    res.text(format!("json_id={}", req.param("id").unwrap_or("none")));
    Ok(())
  });
  get_sync(&srv, &ctx, "/utf8/:a-:b", |req, res| {
    res.text(format!("a={};b={}", req.param("a").unwrap_or("none"), req.param("b").unwrap_or("none")));
    Ok(())
  });
  get_sync(&srv, &ctx, "/em/:a%E2%80%94:b", |req, res| {
    res.text(format!("a={};b={}", req.param("a").unwrap_or("none"), req.param("b").unwrap_or("none")));
    Ok(())
  });
  // Register raw UTF-8 static routes alongside raw UTF-8 inline routes so compile_snapshot()
  // exercises InlineMatcher::match_seg directly on raw multi-byte UTF-8 without panicking.
  get_sync(&srv, &ctx, "/raw-utf8/:a-:b", |req, res| {
    res.text(format!("a={};b={}", req.param("a").unwrap_or("none"), req.param("b").unwrap_or("none")));
    Ok(())
  });
  get_sync(&srv, &ctx, "/raw-utf8/日本語-東京", |_req, res| {
    res.text("static");
    Ok(())
  });
  get_sync(&srv, &ctx, "/raw-utf8/-日本語--東京", |_req, res| {
    res.text("static");
    Ok(())
  });
  get_sync(&srv, &ctx, "/raw-utf8/😀--🚀", |_req, res| {
    res.text("static");
    Ok(())
  });
  get_sync(&srv, &ctx, "/raw-em/:a\u{2014}:b", |req, res| {
    res.text(format!("a={};b={}", req.param("a").unwrap_or("none"), req.param("b").unwrap_or("none")));
    Ok(())
  });
  get_sync(&srv, &ctx, "/raw-em/\u{2014}α\u{2014}β", |_req, res| {
    res.text("static");
    Ok(())
  });
  get_sync(&srv, &ctx, "/raw-em/α\u{2014}\u{2014}β", |_req, res| {
    res.text("static");
    Ok(())
  });
  get_sync(&srv, &ctx, "/pair/:a--:b", |req, res| {
    res.text(format!("a={};b={}", req.param("a").unwrap_or("none"), req.param("b").unwrap_or("none")));
    Ok(())
  });
  // Partial inline mismatch must roll back ParamCap before falling through to :whole
  get_sync(&srv, &ctx, "/fall/:a-:b-:c", |req, res| {
    res.text(format!("inline={},{},{}", req.param("a").unwrap_or(""), req.param("b").unwrap_or(""), req.param("c").unwrap_or("")));
    Ok(())
  });
  get_sync(&srv, &ctx, "/fall/:whole", |req, res| {
    res.text(format!("whole={}", req.param("whole").unwrap_or("none")));
    Ok(())
  });

  // Negative and positive coordinates (preserving leftmost-lazy capture order)
  let c1 = send_get(&srv, "/coords/-37.77-122.41").await;
  assert_eq!((c1.status, c1.text().as_str()), (200, "lat=-37.77;lng=122.41"));
  let c2 = send_get(&srv, "/coords/-37.77--122.41").await;
  assert_eq!((c2.status, c2.text().as_str()), (200, "lat=-37.77;lng=-122.41"));
  let c3 = send_get(&srv, "/coords/37.77--122.41").await;
  assert_eq!((c3.status, c3.text().as_str()), (200, "lat=37.77;lng=-122.41"));

  // Multi-byte UTF-8 segments (percent-encoded per RFC 3986) with leading and repeated separators
  let u1 = send_get(&srv, "/utf8/%E6%97%A5%E6%9C%AC%E8%AA%9E-%E6%9D%B1%E4%BA%AC").await;
  assert_eq!((u1.status, u1.text().as_str()), (200, "a=日本語;b=東京"));
  let u2 = send_get(&srv, "/utf8/-%E6%97%A5%E6%9C%AC%E8%AA%9E--%E6%9D%B1%E4%BA%AC").await;
  assert_eq!((u2.status, u2.text().as_str()), (200, "a=-日本語;b=-東京"));
  let u3 = send_get(&srv, "/utf8/%F0%9F%98%80--%F0%9F%9A%80").await;
  assert_eq!((u3.status, u3.text().as_str()), (200, "a=😀;b=-🚀"));
  assert_eq!(send_get(&srv, "/utf8/-%F0%9F%98%80").await.status, 404);

  let e1 = send_get(&srv, "/em/%E2%80%94%CE%B1%E2%80%94%CE%B2").await;
  assert_eq!((e1.status, e1.text().as_str()), (200, "a=\u{2014}α;b=β"));
  let e2 = send_get(&srv, "/em/%CE%B1%E2%80%94%E2%80%94%CE%B2").await;
  assert_eq!((e2.status, e2.text().as_str()), (200, "a=α;b=\u{2014}β"));
  assert_eq!(send_get(&srv, "/em/%E2%80%94%CE%B1").await.status, 404);
  assert_eq!(send_get(&srv, "/em/%CE%B1%E2%80%94").await.status, 404);

  let p1 = send_get(&srv, "/pair/--foo---bar").await;
  assert_eq!((p1.status, p1.text().as_str()), (200, "a=--foo;b=-bar"));
  assert_eq!(send_get(&srv, "/pair/---").await.status, 404);

  // Invalid empty-parameter segments return 404
  assert_eq!(send_get(&srv, "/coords/-20").await.status, 404);
  assert_eq!(send_get(&srv, "/coords/--").await.status, 404);
  assert_eq!(send_get(&srv, "/coords/-").await.status, 404);
  assert_eq!(send_get(&srv, "/files/.pdf").await.status, 404);
  assert_eq!(send_get(&srv, "/files/report.").await.status, 404);
  assert_eq!(send_get(&srv, "/file-").await.status, 404);
  assert_eq!(send_get(&srv, "/items/.json").await.status, 404);

  // ParamCap rollback on mismatch falls through cleanly to :whole
  let f1 = send_get(&srv, "/fall/foo-bar").await;
  assert_eq!((f1.status, f1.text().as_str()), (200, "whole=foo-bar"));
  dispose(&ctx).await;

  // Root-level inline patterns: /:a-:b, /:a-:b-:c, /:a.:b-:c
  let (ctx2, srv2) = start_no_comp().await;
  get_sync(&srv2, &ctx2, "/:a-:b", |req, res| {
    res.text(format!("a={};b={}", req.param("a").unwrap_or("none"), req.param("b").unwrap_or("none")));
    Ok(())
  });
  let r2 = send_get(&srv2, "/-foo-bar").await;
  assert_eq!((r2.status, r2.text().as_str()), (200, "a=-foo;b=bar"));
  dispose(&ctx2).await;

  let (ctx3, srv3) = start_no_comp().await;
  get_sync(&srv3, &ctx3, "/:a-:b-:c", |req, res| {
    res.text(format!("a={};b={};c={}", req.param("a").unwrap_or("none"), req.param("b").unwrap_or("none"), req.param("c").unwrap_or("none")));
    Ok(())
  });
  let r3a = send_get(&srv3, "/a--b-c").await;
  assert_eq!((r3a.status, r3a.text().as_str()), (200, "a=a;b=-b;c=c"));
  let r3b = send_get(&srv3, "/a-b--c").await;
  assert_eq!((r3b.status, r3b.text().as_str()), (200, "a=a;b=b;c=-c"));
  dispose(&ctx3).await;

  let (ctx4, srv4) = start_no_comp().await;
  get_sync(&srv4, &ctx4, "/:a.:b-:c", |req, res| {
    res.text(format!("a={};b={};c={}", req.param("a").unwrap_or("none"), req.param("b").unwrap_or("none"), req.param("c").unwrap_or("none")));
    Ok(())
  });
  let r4 = send_get(&srv4, "/a.-b-c").await;
  assert_eq!((r4.status, r4.text().as_str()), (200, "a=a;b=-b;c=c"));
  dispose(&ctx4).await;
}
