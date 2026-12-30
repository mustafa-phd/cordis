#[cfg(feature = "json")]
use cordis_package_sdk::wasi_http::Json;
use cordis_package_sdk::wasi_http::{Extension, ExtractionRejection, Headers, Method, Path, Postcard, Request, Router, State, typed};
#[cfg(feature = "std")]
use cordis_package_sdk::wasi_http::{FORM_CONTENT_TYPE, Form, FromRequestParts, IntoResponse, MAX_URLENCODED_BYTES, Query, RequestParts, Response};
use cordis_package_sdk::{Deserialize, POSTCARD_CONTENT_TYPE, Serialize};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ItemPayload {
  id: u64,
  name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct OrgUserParams {
  org: String,
  id: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct ItemId(u64);

#[cfg(feature = "std")]
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct SearchQuery {
  q: String,
  #[serde(default)]
  page: u32,
}

#[cfg(feature = "std")]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct LoginForm {
  username: String,
  remember: bool,
}

#[derive(Debug, Clone)]
struct AppState {
  prefix: String,
  hits: Arc<AtomicUsize>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AuthUser(String);

#[derive(Debug, Clone, PartialEq, Eq)]
struct TraceId(String);

#[test]
fn typed_extractors_zero_arg_and_path_variants() {
  let mut router = Router::new();
  router
    .get_typed("/health", || "ok")
    .get_typed("/items/:id", |Path(id): Path<u64>| format!("id={id}"))
    .get_typed("/newtype/:id", |Path(ItemId(id)): Path<ItemId>| format!("nt={id}"))
    .get_typed("/one/:id", |Path((id,)): Path<(u64,)>| format!("one={id}"))
    .get_typed("/pair/:id/:slug", |Path((id, slug)): Path<(u64, String)>| format!("{id}:{slug}"))
    .get_typed("/triple/:name/:count/:flag", |Path((name, count, flag)): Path<(String, u32, bool)>| format!("{name}:{count}:{flag}"))
    .get_typed("/orgs/:org/users/:id", |Path(p): Path<OrgUserParams>| format!("{}#{}", p.org, p.id));

  assert_eq!(router.handle(Request::get("/health")).body_text().unwrap(), "ok");
  assert_eq!(router.handle(Request::get("/items/42")).body_text().unwrap(), "id=42");
  assert_eq!(router.handle(Request::get("/newtype/99")).body_text().unwrap(), "nt=99");
  assert_eq!(router.handle(Request::get("/one/7")).body_text().unwrap(), "one=7");
  assert_eq!(router.handle(Request::get("/pair/12/widget")).body_text().unwrap(), "12:widget");
  assert_eq!(router.handle(Request::get("/triple/alpha/3/true")).body_text().unwrap(), "alpha:3:true");
  assert_eq!(router.handle(Request::get("/orgs/cordis/users/55")).body_text().unwrap(), "cordis#55");
}

#[test]
fn typed_extractors_path_rejections_do_not_run_handler() {
  let calls = Arc::new(AtomicUsize::new(0));
  let c1 = Arc::clone(&calls);
  let c2 = Arc::clone(&calls);
  let c3 = Arc::clone(&calls);

  let mut router = Router::new();
  router
    .get_typed("/items/:id", move |Path(id): Path<u64>| {
      c1.fetch_add(1, Ordering::SeqCst);
      format!("{id}")
    })
    .get_typed("/wrong-arity/:a", move |Path((a, b)): Path<(u64, String)>| {
      c2.fetch_add(1, Ordering::SeqCst);
      format!("{a}:{b}")
    })
    .get_typed("/too-many/:a/:b", move |Path(a): Path<u64>| {
      c3.fetch_add(1, Ordering::SeqCst);
      format!("{a}")
    });

  for req in [Request::get("/items/not-a-number"), Request::get("/wrong-arity/10"), Request::get("/too-many/10/20")] {
    let resp = router.handle(req);
    assert_eq!(resp.status_code(), 400);
    assert_eq!(resp.body_text().unwrap(), "invalid path parameters");
  }
  assert_eq!(calls.load(Ordering::SeqCst), 0);
}

#[cfg(feature = "std")]
#[test]
fn typed_extractors_query_and_form() {
  let calls = Arc::new(AtomicUsize::new(0));
  let c_query = Arc::clone(&calls);
  let c_form = Arc::clone(&calls);

  let mut router = Router::new();
  router
    .get_typed("/search", move |Query(q): Query<SearchQuery>| {
      c_query.fetch_add(1, Ordering::SeqCst);
      format!("{}:{}", q.q, q.page)
    })
    .post_typed("/login", move |Form(form): Form<LoginForm>| {
      c_form.fetch_add(1, Ordering::SeqCst);
      format!("{}:{}", form.username, form.remember)
    });

  let ok_q = router.handle(Request::get("/search?q=cordis&page=3"));
  assert_eq!((ok_q.status_code(), ok_q.body_text().unwrap()), (200, "cordis:3"));
  let ok_q_default = router.handle(Request::get("/search?q=rust"));
  assert_eq!((ok_q_default.status_code(), ok_q_default.body_text().unwrap()), (200, "rust:0"));

  let ok_form = router.handle(Request::post("/login").body_form(&LoginForm { username: "alice".into(), remember: true }).unwrap());
  assert_eq!((ok_form.status_code(), ok_form.body_text().unwrap()), (200, "alice:true"));

  let ok_form_charset = router.handle(Request::post("/login").header("Content-Type", "APPLICATION/X-WWW-FORM-URLENCODED; charset=utf-8").body("username=bob&remember=false"));
  assert_eq!((ok_form_charset.status_code(), ok_form_charset.body_text().unwrap()), (200, "bob:false"));

  assert_eq!(calls.load(Ordering::SeqCst), 4);

  // Missing required query field -> 400
  let bad_q = router.handle(Request::get("/search?page=2"));
  assert_eq!((bad_q.status_code(), bad_q.body_text().unwrap()), (400, "invalid query parameters"));

  // Oversized query -> 400
  let huge_q = format!("/search?q={}", "a".repeat(MAX_URLENCODED_BYTES + 16));
  let oversized_q = router.handle(Request::get(huge_q));
  assert_eq!((oversized_q.status_code(), oversized_q.body_text().unwrap()), (400, "invalid query parameters"));

  // Missing Content-Type on Form -> 415
  let missing_ct = router.handle(Request::post("/login").body("username=bob&remember=true"));
  assert_eq!((missing_ct.status_code(), missing_ct.body_text().unwrap()), (415, "unsupported media type"));

  // Wrong Content-Type on Form -> 415
  let wrong_ct = router.handle(Request::post("/login").header("content-type", "text/plain").body("username=bob&remember=true"));
  assert_eq!((wrong_ct.status_code(), wrong_ct.body_text().unwrap()), (415, "unsupported media type"));

  // Oversized Form body -> 400
  let oversized_form = router.handle(Request::post("/login").header("content-type", FORM_CONTENT_TYPE).body(vec![b'x'; MAX_URLENCODED_BYTES + 1]));
  assert_eq!((oversized_form.status_code(), oversized_form.body_text().unwrap()), (400, "invalid form payload"));

  // Unprocessable Form body (missing required field / bad bool) -> 422
  let bad_form = router.handle(Request::post("/login").header("content-type", FORM_CONTENT_TYPE).body("username=bob&remember=notabool"));
  assert_eq!((bad_form.status_code(), bad_form.body_text().unwrap()), (422, "unprocessable form payload"));

  // Handler was never called on any rejection
  assert_eq!(calls.load(Ordering::SeqCst), 4);
}

#[cfg(feature = "json")]
#[test]
fn typed_extractors_json_success_and_rejections() {
  let calls = Arc::new(AtomicUsize::new(0));
  let c = Arc::clone(&calls);

  let mut router = Router::new();
  router.post_typed("/items", move |Json(item): Json<ItemPayload>| {
    c.fetch_add(1, Ordering::SeqCst);
    Json(ItemPayload { id: item.id + 1, name: item.name })
  });

  let ok = router.handle(Request::post("/items").body_json_value(&ItemPayload { id: 41, name: "widget".into() }).unwrap());
  assert_eq!(ok.status_code(), 200);
  assert_eq!(ok.body_json::<ItemPayload>().unwrap(), ItemPayload { id: 42, name: "widget".into() });

  // Vendor +json media type with charset parameter
  let vendor = router.handle(Request::post("/items").header("Content-Type", "application/vnd.cordis+json; charset=utf-8").body(r#"{"id":1,"name":"v"}"#));
  assert_eq!(vendor.status_code(), 200);
  assert_eq!(vendor.body_json::<ItemPayload>().unwrap(), ItemPayload { id: 2, name: "v".into() });
  assert_eq!(calls.load(Ordering::SeqCst), 2);

  // Missing Content-Type -> 415
  let no_ct = router.handle(Request::post("/items").body(r#"{"id":1,"name":"v"}"#));
  assert_eq!((no_ct.status_code(), no_ct.body_text().unwrap()), (415, "unsupported media type"));

  // Wrong Content-Type -> 415
  let wrong_ct = router.handle(Request::post("/items").body_text(r#"{"id":1,"name":"v"}"#));
  assert_eq!((wrong_ct.status_code(), wrong_ct.body_text().unwrap()), (415, "unsupported media type"));

  // Invalid JSON syntax -> 400 (sanitized, no parser line/col leak)
  let bad_syntax = router.handle(Request::post("/items").body_json(r#"{"id": 1, "name":"#));
  assert_eq!((bad_syntax.status_code(), bad_syntax.body_text().unwrap()), (400, "invalid JSON syntax"));

  // Valid JSON syntax, wrong schema/type -> 422 (sanitized, no field name leak)
  let bad_data = router.handle(Request::post("/items").body_json(r#"{"id":"not_u64","name":"v"}"#));
  assert_eq!((bad_data.status_code(), bad_data.body_text().unwrap()), (422, "unprocessable JSON payload"));
  assert!(!bad_data.body_text().unwrap().contains("not_u64"));

  assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn typed_extractors_postcard_headers_state_extension_and_combinators() {
  let hits = Arc::new(AtomicUsize::new(0));
  let state = AppState { prefix: "v1".into(), hits: Arc::clone(&hits) };
  let mut router = Router::with_state(state);

  router
    .middleware(|mut req, params, next| {
      if let Some(user) = req.header_value("x-user").map(String::from) {
        req.insert_extension(AuthUser(user));
      }
      next(req, params)
    })
    .post_typed("/items/:id", |Path(id): Path<u64>, Headers(headers): Headers, State(st): State<AppState>, Extension(AuthUser(user)): Extension<AuthUser>, Postcard(payload): Postcard<ItemPayload>| {
      st.hits.fetch_add(1, Ordering::SeqCst);
      let req_id = headers.get("x-req-id").unwrap_or("none");
      Postcard(ItemPayload { id: id + payload.id, name: format!("{}:{user}:{req_id}:{}", st.prefix, payload.name) })
    })
    .get_typed("/headers", |headers: Headers| headers.get("x-custom").unwrap_or("missing").to_string())
    .post_typed("/optional/:id", |opt_ext: Option<Extension<TraceId>>, path_res: Result<Path<u64>, ExtractionRejection>, body_res: Result<Postcard<ItemPayload>, ExtractionRejection>| {
      let trace = opt_ext.map_or("no-trace".to_string(), |Extension(TraceId(t))| t);
      let id = match path_res {
        Ok(Path(v)) => format!("id={v}"),
        Err(e) => format!("path_err={}", e.status_code()),
      };
      let body = match body_res {
        Ok(Postcard(p)) => format!("body={}", p.name),
        Err(e) => format!("body_err={}", e.status_code()),
      };
      format!("{trace}|{id}|{body}")
    })
    .post_typed("/opt-body", |body: Option<Postcard<ItemPayload>>| match body {
      Some(Postcard(p)) => format!("got:{}", p.name),
      None => "none".to_string(),
    })
    .get_with_state("/via-adapter/:id", typed(|Path(id): Path<u64>, State(st): State<AppState>| format!("{}:{id}", st.prefix)))
    .get("/legacy/:id", |_req, params| format!("legacy:{}", params.get("id").unwrap_or("")))
    .fallback_typed(|method: Method| (404, format!("fallback:{method}")));

  // Happy path with all extractors combined
  let req = Request::post("/items/10").header("x-user", "alice").header("x-req-id", "r9").body_postcard(&ItemPayload { id: 5, name: "bolt".into() }).unwrap();
  let resp = router.handle(req);
  assert_eq!(resp.status_code(), 200);
  assert_eq!(resp.body_postcard::<ItemPayload>().unwrap(), ItemPayload { id: 15, name: "v1:alice:r9:bolt".into() });
  assert_eq!(hits.load(Ordering::SeqCst), 1);

  // Missing Extension -> 500, handler does not run
  let no_ext = Request::post("/items/10").body_postcard(&ItemPayload { id: 5, name: "bolt".into() }).unwrap();
  let resp_500 = router.handle(no_ext);
  assert_eq!((resp_500.status_code(), resp_500.body_text().unwrap()), (500, "missing request extension"));

  // Wrong Content-Type for Postcard -> 415, handler does not run
  let wrong_ct = Request::post("/items/10").header("x-user", "alice").body_text("not postcard");
  let resp_415 = router.handle(wrong_ct);
  assert_eq!((resp_415.status_code(), resp_415.body_text().unwrap()), (415, "unsupported media type"));

  // Invalid Postcard payload -> 400, handler does not run
  let bad_pc = Request::post("/items/10").header("x-user", "alice").header("content-type", POSTCARD_CONTENT_TYPE).body(vec![0xFF, 0xFF, 0xFF]);
  let resp_400 = router.handle(bad_pc);
  assert_eq!((resp_400.status_code(), resp_400.body_text().unwrap()), (400, "invalid postcard payload"));
  assert_eq!(hits.load(Ordering::SeqCst), 1);

  // Headers Deref
  assert_eq!(router.handle(Request::get("/headers").header("x-custom", "hello")).body_text().unwrap(), "hello");

  // Option<T> and Result<T, T::Rejection>
  let opt_ok = router.handle(Request::post("/optional/7").with_extension(TraceId("t1".into())).body_postcard(&ItemPayload { id: 1, name: "ok".into() }).unwrap());
  assert_eq!(opt_ok.body_text().unwrap(), "t1|id=7|body=ok");

  let opt_err = router.handle(Request::post("/optional/bad").body_text("wrong-ct"));
  assert_eq!(opt_err.body_text().unwrap(), "no-trace|path_err=400|body_err=415");

  assert_eq!(router.handle(Request::post("/opt-body").body_text("bad")).body_text().unwrap(), "none");
  assert_eq!(router.handle(Request::post("/opt-body").body_postcard(&ItemPayload { id: 2, name: "yes".into() }).unwrap()).body_text().unwrap(), "got:yes");

  // typed(...) adapter, legacy positional handler coexistence, and fallback_typed
  assert_eq!(router.handle(Request::get("/via-adapter/88")).body_text().unwrap(), "v1:88");
  assert_eq!(router.handle(Request::get("/legacy/33")).body_text().unwrap(), "legacy:33");
  let fb = router.handle(Request::get("/unknown"));
  assert_eq!((fb.status_code(), fb.body_text().unwrap()), (404, "fallback:GET"));
}

#[cfg(feature = "std")]
#[test]
fn typed_extractors_eight_arguments_and_custom_extractor() {
  struct BearerToken(String);
  struct Unauthorized;
  impl IntoResponse for Unauthorized {
    fn into_response(self) -> Response {
      Response::unauthorized("missing bearer token")
    }
  }
  impl<S> FromRequestParts<S> for BearerToken {
    type Rejection = Unauthorized;
    fn from_request_parts(parts: &mut RequestParts, _state: &S) -> Result<Self, Self::Rejection> {
      parts.header_value("authorization").and_then(|v| v.strip_prefix("Bearer ")).map(|tok| Self(tok.to_string())).ok_or(Unauthorized)
    }
  }

  let mut router = Router::with_state("svc".to_string());
  router.post_typed(
    "/all8/:id",
    |method: Method,
     headers: Headers,
     Path(id): Path<u64>,
     Query(q): Query<SearchQuery>,
     State(st): State<String>,
     Extension(AuthUser(u)): Extension<AuthUser>,
     BearerToken(tok): BearerToken,
     body: String| { format!("{method}:{}:{id}:{}:{st}:{u}:{tok}:{body}", headers.get("x-k").unwrap_or(""), q.q) },
  );

  let ok = router.handle(Request::post("/all8/5?q=hi").header("x-k", "k1").header("authorization", "Bearer secret").with_extension(AuthUser("bob".into())).body_text("payload"));
  assert_eq!((ok.status_code(), ok.body_text().unwrap()), (200, "POST:k1:5:hi:svc:bob:secret:payload"));

  let unauth = router.handle(Request::post("/all8/5?q=hi").with_extension(AuthUser("bob".into())).body_text("payload"));
  assert_eq!((unauth.status_code(), unauth.body_text().unwrap()), (401, "missing bearer token"));

  let bad_utf8 = router.handle(Request::post("/all8/5?q=hi").header("authorization", "Bearer secret").with_extension(AuthUser("bob".into())).body(vec![0xFF, 0xFE]));
  assert_eq!((bad_utf8.status_code(), bad_utf8.body_text().unwrap()), (400, "invalid UTF-8 request body"));
}

#[cfg(feature = "runtime")]
#[test]
fn typed_extractors_are_reexported_from_prelude() {
  use cordis_package_sdk::prelude::{
    Extension as PExt, ExtractionRejection as PRej, Form as PForm, FromRequest as PFromReq, FromRequestParts as PFromParts, Handler as PHandler, Headers as PHeaders, Path as PPath,
    Postcard as PPostcard, Query as PQuery, RequestParts as PParts, State as PState, typed as p_typed,
  };
  let _ = core::any::type_name::<PPath<u64>>();
  let _ = core::any::type_name::<PQuery<SearchQuery>>();
  let _ = core::any::type_name::<PForm<LoginForm>>();
  let _ = core::any::type_name::<PPostcard<ItemPayload>>();
  let _ = core::any::type_name::<PHeaders>();
  let _ = core::any::type_name::<PState<()>>();
  let _ = core::any::type_name::<PExt<AuthUser>>();
  let _ = core::any::type_name::<PParts>();
  let _ = PRej::InvalidPathParams.status_code();
  fn assert_traits<T: PFromParts<()>, B: PFromReq<()>, H: PHandler<((),), ()>>(_: H) {}
  assert_traits::<PPath<u64>, PPostcard<ItemPayload>, _>(|| "ok");
  let mut r = Router::new();
  r.get_with_state("/p", p_typed(|| "ok"));
  assert_eq!(r.handle(Request::get("/p")).body_text().unwrap(), "ok");
}

#[test]
fn router_path_params_percent_decoding_and_malformed_400() {
  use cordis_package_sdk::wasi_http::StreamingRouter;

  let calls = Arc::new(AtomicUsize::new(0));
  let c1 = Arc::clone(&calls);
  let c2 = Arc::clone(&calls);

  let mut router = Router::new();
  router
    .get("/raw/:name", move |_req, params| {
      c1.fetch_add(1, Ordering::SeqCst);
      params.get("name").unwrap_or("").to_string()
    })
    .get_typed("/typed/:name", |Path(name): Path<String>| name)
    .get("/files/*path", |_req, params| params.get("path").unwrap_or("").to_string());

  assert_eq!(router.handle(Request::get("/raw/hello%20world")).body_text().unwrap(), "hello world");
  assert_eq!(router.handle(Request::get("/raw/caf%C3%A9")).body_text().unwrap(), "café");
  assert_eq!(router.handle(Request::get("/raw/a+b")).body_text().unwrap(), "a+b");
  assert_eq!(router.handle(Request::get("/raw/double%2520enc")).body_text().unwrap(), "double%20enc");
  assert_eq!(router.handle(Request::get("/typed/hello%20world")).body_text().unwrap(), "hello world");
  assert_eq!(router.handle(Request::get("/typed/caf%C3%A9")).body_text().unwrap(), "café");
  assert_eq!(router.handle(Request::get("/files/dir/a%2Fb%20c.txt")).body_text().unwrap(), "dir/a/b c.txt");

  // >48-byte heap-allocated decoded param path
  let long_raw = format!("/raw/{}%20{}", "x".repeat(40), "y".repeat(20));
  let long_expected = format!("{} {}", "x".repeat(40), "y".repeat(20));
  assert_eq!(router.handle(Request::get(&long_raw)).body_text().unwrap(), long_expected);

  let before_bad = calls.load(Ordering::SeqCst);
  for bad in ["/raw/bad%ZZ", "/raw/trunc%2", "/raw/badutf8%FF", "/typed/bad%ZZ", "/files/a/%FF"] {
    let resp = router.handle(Request::get(bad));
    assert_eq!(resp.status_code(), 400, "expected 400 for {bad}");
    assert_eq!(resp.body_text().unwrap(), "invalid path parameters");
  }
  assert_eq!(calls.load(Ordering::SeqCst), before_bad, "handler must not run on malformed path escapes");

  // StreamingRouter parity
  let mut srouter = StreamingRouter::new();
  srouter.get("/items/:name", move |_req, params, writer| {
    c2.fetch_add(1, Ordering::SeqCst);
    writer.send(cordis_package_sdk::wasi_http::Response::text(params.get("name").unwrap_or("")))
  });
  let ok = srouter.handle_buffered(Request::get("/items/hello%20caf%C3%A9+1")).unwrap();
  assert_eq!((ok.status_code(), ok.body_text().unwrap()), (200, "hello café+1"));
  let before_s_bad = calls.load(Ordering::SeqCst);
  for bad in ["/items/bad%ZZ", "/items/bad%FF"] {
    let resp = srouter.handle_buffered(Request::get(bad)).unwrap();
    assert_eq!(resp.status_code(), 400, "expected 400 from StreamingRouter for {bad}");
    assert_eq!(resp.body_text().unwrap(), "invalid path parameters");
  }
  assert_eq!(calls.load(Ordering::SeqCst), before_s_bad, "StreamingRouter handler must not run on malformed path escapes");
}
