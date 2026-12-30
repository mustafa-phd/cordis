#[cfg(feature = "json")]
use cordis_package_sdk::wasi_http::Json;
use cordis_package_sdk::wasi_http::{
  Extension, ExtractionRejection, FORM_CONTENT_TYPE, Form, FromRequestParts, Headers, IntoResponse, MAX_URLENCODED_BYTES, Method, Path, Postcard, Query, Request, RequestParts, Response, Router,
  State, typed,
};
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

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct SearchQuery {
  q: String,
  #[serde(default)]
  page: u32,
}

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
  use cordis_package_sdk::MatchedPath as RootMatchedPath;
  use cordis_package_sdk::prelude::{
    Extension as PExt, ExtractionRejection as PRej, Form as PForm, FromRef as PFromRef, FromRequest as PFromReq, FromRequestParts as PFromParts, Handler as PHandler, Headers as PHeaders,
    MatchedPath as PMatchedPath, Path as PPath, Postcard as PPostcard, Query as PQuery, RequestParts as PParts, State as PState, StreamingHandler as PStreamHandler,
    from_fn_with_state as p_from_fn_with_state, typed as p_typed,
  };
  use cordis_package_sdk::wasi_http::{MatchedPath as WasiMatchedPath, ResponseWriter, StreamingRequest};
  assert_eq!(core::any::TypeId::of::<RootMatchedPath>(), core::any::TypeId::of::<WasiMatchedPath>());
  assert_eq!(core::any::TypeId::of::<PMatchedPath>(), core::any::TypeId::of::<WasiMatchedPath>());
  let _ = core::any::type_name::<PPath<u64>>();
  let _ = core::any::type_name::<PQuery<SearchQuery>>();
  let _ = core::any::type_name::<PForm<LoginForm>>();
  let _ = core::any::type_name::<PPostcard<ItemPayload>>();
  let _ = core::any::type_name::<PHeaders>();
  let _ = core::any::type_name::<PMatchedPath>();
  let _ = core::any::type_name::<PState<()>>();
  let _ = core::any::type_name::<PExt<AuthUser>>();
  let _ = core::any::type_name::<PParts>();
  let _ = PRej::InvalidPathParams.status_code();
  assert_eq!((PRej::MissingMatchedPath.status_code(), PRej::MissingMatchedPath.message()), (500, "missing matched path"));
  fn assert_traits<T: PFromParts<()>, B: PFromReq<()>, R: PFromRef<()>, H: PHandler<((),), ()>, SH: PStreamHandler<(), ()>>(_: H, _: SH) {}
  assert_traits::<PMatchedPath, PPostcard<ItemPayload>, (), _, _>(|| "ok", |_req: StreamingRequest, w: ResponseWriter| w.send(Response::text("ok")));
  let mut r = Router::new();
  r.route_layer_with_state(p_from_fn_with_state(|req: Request, next: &dyn Fn(Request) -> Response| next(req).header("x-pre", "1"))).get_with_state("/p", p_typed(|| "ok"));
  let resp = r.handle(Request::get("/p"));
  assert_eq!((resp.body_text().unwrap(), resp.header_value("x-pre")), ("ok", Some("1")));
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
    writer.send(Response::text(params.get("name").unwrap_or("")))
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct AuthConfig {
  api_key: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TenantConfig {
  tenant: String,
}

#[derive(Debug, Clone)]
struct RootState {
  auth: AuthConfig,
  tenant: TenantConfig,
}

impl cordis_package_sdk::wasi_http::FromRef<RootState> for AuthConfig {
  fn from_ref(input: &RootState) -> Self {
    input.auth.clone()
  }
}

impl cordis_package_sdk::wasi_http::FromRef<RootState> for TenantConfig {
  fn from_ref(input: &RootState) -> Self {
    input.tenant.clone()
  }
}

#[test]
fn from_ref_substate_and_blanket_root_state_on_router_and_streaming_router() {
  use cordis_package_sdk::wasi_http::{Response, ResponseWriter, StreamingRequest, StreamingRouter};

  let root = RootState { auth: AuthConfig { api_key: "secret-k".into() }, tenant: TenantConfig { tenant: "acme".into() } };

  let mut router = Router::with_state(root.clone());
  router
    .get_typed("/auth", |State(auth): State<AuthConfig>| auth.api_key)
    .get_typed("/both", |State(auth): State<AuthConfig>, State(t): State<TenantConfig>| format!("{}:{}", t.tenant, auth.api_key))
    .get_typed("/root", |State(r): State<RootState>| format!("{}|{}", r.tenant.tenant, r.auth.api_key));

  assert_eq!(router.handle(Request::get("/auth")).body_text().unwrap(), "secret-k");
  assert_eq!(router.handle(Request::get("/both")).body_text().unwrap(), "acme:secret-k");
  assert_eq!(router.handle(Request::get("/root")).body_text().unwrap(), "acme|secret-k");

  let mut srouter = StreamingRouter::with_state(root);
  srouter
    .get_typed("/auth", |State(auth): State<AuthConfig>, _req: StreamingRequest, w: ResponseWriter| w.send(Response::text(auth.api_key)))
    .get_typed("/root", |State(r): State<RootState>, _req: StreamingRequest, w: ResponseWriter| w.send(Response::text(r.tenant.tenant)));

  assert_eq!(srouter.handle_buffered(Request::get("/auth")).unwrap().body_text().unwrap(), "secret-k");
  assert_eq!(srouter.handle_buffered(Request::get("/root")).unwrap().body_text().unwrap(), "acme");
}

#[test]
fn streaming_router_typed_handlers_verbs_streaming_body_and_rejections() {
  use cordis_package_sdk::wasi_http::{HttpHeaders, Response, ResponseWriter, RouteParams, StreamingRequest, StreamingRouter};

  let root = RootState { auth: AuthConfig { api_key: "k9".into() }, tenant: TenantConfig { tenant: "t1".into() } };
  let calls = Arc::new(AtomicUsize::new(0));
  let c_post = Arc::clone(&calls);

  let mut sr = StreamingRouter::with_state(root);
  sr.middleware(|mut req, params, writer, next| {
    if let Some(u) = req.header_value("x-user").map(String::from) {
      req.insert_extension(AuthUser(u));
    }
    next(req, params, writer)
  })
  .get_typed("/zero", |_req: StreamingRequest, w: ResponseWriter| w.send(Response::text("zero")))
  .post_typed(
    "/upload/:id",
    move |Path(id): Path<u64>, headers: Headers, State(auth): State<AuthConfig>, Extension(AuthUser(user)): Extension<AuthUser>, mut req: StreamingRequest, w: ResponseWriter| {
      c_post.fetch_add(1, Ordering::SeqCst);
      let tag = headers.get("x-tag").unwrap_or("none");
      let mut out = w.start(201, HttpHeaders::from_pairs([("x-streamed".into(), "1".into())]))?;
      out.write_str(&format!("{id}:{tag}:{}:{user}:", auth.api_key))?;
      while let Some(chunk) = req.body.next_chunk(4)? {
        out.write_chunk(&chunk)?;
      }
      out.finish()
    },
  )
  .put_typed("/v", |m: Method, _req: StreamingRequest, w: ResponseWriter| w.send(Response::text(m.as_str())))
  .patch_typed("/v", |m: Method, _req: StreamingRequest, w: ResponseWriter| w.send(Response::text(m.as_str())))
  .delete_typed("/v", |m: Method, _req: StreamingRequest, w: ResponseWriter| w.send(Response::text(m.as_str())))
  .head_typed("/h", |_req: StreamingRequest, w: ResponseWriter| w.send(Response::text("body-suppressed").header("x-h", "1")))
  .options_typed("/v", |m: Method, _req: StreamingRequest, w: ResponseWriter| w.send(Response::text(m.as_str())))
  .route_typed(Method::Other("PURGE".into()), "/purge", |m: Method, _req: StreamingRequest, w: ResponseWriter| w.send(Response::text(m.as_str())))
  .any_typed("/any/:k", |params: RouteParams, _req: StreamingRequest, w: ResponseWriter| w.send(Response::text(params.get("k").unwrap_or(""))))
  .fallback_typed(|m: Method, _req: StreamingRequest, w: ResponseWriter| w.send(Response::not_found(format!("sfb:{m}"))));

  assert_eq!(sr.handle_buffered(Request::get("/zero")).unwrap().body_text().unwrap(), "zero");

  let up = sr.handle_buffered(Request::post("/upload/42").header("x-user", "alice").header("x-tag", "v2").body("hello-stream")).unwrap();
  assert_eq!((up.status_code(), up.header_value("x-streamed"), up.body_text().unwrap()), (201, Some("1"), "42:v2:k9:alice:hello-stream"));
  assert_eq!(calls.load(Ordering::SeqCst), 1);

  // Failing Path extractor writes sanitized 400 directly to ResponseWriter without calling handler.
  let bad_path = sr.handle_buffered(Request::post("/upload/not-u64").header("x-user", "alice").body("x")).unwrap();
  assert_eq!((bad_path.status_code(), bad_path.body_text().unwrap()), (400, "invalid path parameters"));

  // Missing Extension writes sanitized 500 directly to ResponseWriter without calling handler.
  let missing_ext = sr.handle_buffered(Request::post("/upload/42").body("x")).unwrap();
  assert_eq!((missing_ext.status_code(), missing_ext.body_text().unwrap()), (500, "missing request extension"));
  assert_eq!(calls.load(Ordering::SeqCst), 1);

  for (req, exp) in [
    (Request::put("/v"), "PUT"),
    (Request::patch("/v"), "PATCH"),
    (Request::delete("/v"), "DELETE"),
    (Request::options("/v"), "OPTIONS"),
    (Request::new(Method::Other("PURGE".into()), "/purge"), "PURGE"),
    (Request::get("/any/abc"), "abc"),
  ] {
    assert_eq!(sr.handle_buffered(req).unwrap().body_text().unwrap(), exp);
  }
  let head_resp = sr.handle_buffered(Request::head("/h")).unwrap();
  assert_eq!((head_resp.status_code(), head_resp.header_value("x-h"), head_resp.body_bytes()), (200, Some("1"), b"".as_slice()));

  let fb = sr.handle_buffered(Request::get("/no-such-route")).unwrap();
  assert_eq!((fb.status_code(), fb.body_text().unwrap()), (404, "sfb:GET"));
}

#[test]
fn streaming_router_typed_query_and_eight_extractors() {
  use cordis_package_sdk::wasi_http::{ResponseWriter, RouteParams, StreamingRequest, StreamingRouter};

  let root = RootState { auth: AuthConfig { api_key: "k8".into() }, tenant: TenantConfig { tenant: "t8".into() } };
  let mut sr = StreamingRouter::with_state(root);
  sr.post_typed(
    "/s8/:id",
    |m: Method,
     Path(id): Path<u64>,
     Query(q): Query<SearchQuery>,
     headers: Headers,
     State(auth): State<AuthConfig>,
     State(tenant): State<TenantConfig>,
     Extension(AuthUser(u)): Extension<AuthUser>,
     params: RouteParams,
     mut req: StreamingRequest,
     w: ResponseWriter| {
      let body = String::from_utf8(req.body.read_to_end(1024)?).unwrap_or_default();
      w.send(Response::text(format!("{m}:{id}:{}:{}:{}:{}:{u}:{}:{body}", q.q, headers.get("x-h").unwrap_or(""), auth.api_key, tenant.tenant, params.len())))
    },
  );

  let ok = sr.handle_buffered(Request::post("/s8/9?q=go").header("x-h", "hv").with_extension(AuthUser("bob".into())).body("data")).unwrap();
  assert_eq!((ok.status_code(), ok.body_text().unwrap()), (200, "POST:9:go:hv:k8:t8:bob:1:data"));

  let bad_q = sr.handle_buffered(Request::post("/s8/9?page=1").with_extension(AuthUser("bob".into())).body("data")).unwrap();
  assert_eq!((bad_q.status_code(), bad_q.body_text().unwrap()), (400, "invalid query parameters"));
}

#[test]
fn route_layer_runs_only_on_matched_routes_and_skips_404_405_and_fallback() {
  use cordis_package_sdk::wasi_http::{Response, StreamingRouter};

  let global_hits = Arc::new(AtomicUsize::new(0));
  let route_hits = Arc::new(AtomicUsize::new(0));
  let gh = Arc::clone(&global_hits);
  let rh = Arc::clone(&route_hits);

  let root = RootState { auth: AuthConfig { api_key: "secret".into() }, tenant: TenantConfig { tenant: "org".into() } };

  let mut sub = Router::with_state(root.clone());
  sub.route_layer(|req, p, next| next(req, p).header("x-sub-rl", "1")).get("/ping", |_, _| "pong");

  let mut router = Router::with_state(root.clone());
  router
    .layer(move |req, p, next| {
      gh.fetch_add(1, Ordering::SeqCst);
      next(req, p).header("x-global", "1")
    })
    .route_layer(move |req, p, next| {
      rh.fetch_add(1, Ordering::SeqCst);
      next(req, p).header("x-route-layer", "1")
    })
    .route_layer_with_state(|req, p, st, next| next(req, p, st).header("x-tenant", st.tenant.tenant.as_str()))
    .get("/ok/:id", |_, p| format!("ok:{}", p.get("id").unwrap_or("")))
    .nest("/sub", sub);

  // Matched route runs global layer + route_layer + route_layer_with_state.
  let matched = router.handle(Request::get("/ok/7"));
  assert_eq!(
    (matched.status_code(), matched.body_text().unwrap(), matched.header_value("x-global"), matched.header_value("x-route-layer"), matched.header_value("x-tenant")),
    (200, "ok:7", Some("1"), Some("1"), Some("org"))
  );
  assert_eq!((global_hits.load(Ordering::SeqCst), route_hits.load(Ordering::SeqCst)), (1, 1));

  // Nested matched route runs parent + sub route_layers.
  let nested = router.handle(Request::get("/sub/ping"));
  assert_eq!(
    (nested.status_code(), nested.body_text().unwrap(), nested.header_value("x-global"), nested.header_value("x-route-layer"), nested.header_value("x-sub-rl")),
    (200, "pong", Some("1"), Some("1"), Some("1"))
  );
  assert_eq!((global_hits.load(Ordering::SeqCst), route_hits.load(Ordering::SeqCst)), (2, 2));

  // 404 skips route_layer, still runs global layer.
  let r404 = router.handle(Request::get("/missing"));
  assert_eq!((r404.status_code(), r404.header_value("x-global"), r404.header_value("x-route-layer"), r404.header_value("x-tenant")), (404, Some("1"), None, None));

  // 405 skips route_layer, still runs global layer.
  let r405 = router.handle(Request::post("/ok/7"));
  assert_eq!((r405.status_code(), r405.header_value("x-global"), r405.header_value("x-route-layer"), r405.header_value("x-tenant")), (405, Some("1"), None, None));

  // 400 malformed path param skips route_layer, still runs global layer.
  let r400 = router.handle(Request::get("/ok/bad%ZZ"));
  assert_eq!((r400.status_code(), r400.header_value("x-global"), r400.header_value("x-route-layer")), (400, Some("1"), None));

  assert_eq!((global_hits.load(Ordering::SeqCst), route_hits.load(Ordering::SeqCst)), (5, 2));

  // into_stateless preserves route_layer scoping.
  let stateless = router.into_stateless();
  let s_ok = stateless.handle(Request::get("/ok/9"));
  assert_eq!((s_ok.status_code(), s_ok.header_value("x-route-layer"), s_ok.header_value("x-tenant")), (200, Some("1"), Some("org")));
  let s_404 = stateless.handle(Request::get("/nope"));
  assert_eq!((s_404.status_code(), s_404.header_value("x-global"), s_404.header_value("x-route-layer")), (404, Some("1"), None));

  // Fallback skips route_layer, still runs global layer.
  let mut fb_router = Router::new();
  fb_router
    .layer(|req, p, next| next(req, p).header("x-global", "1"))
    .route_layer(|req, p, next| next(req, p).header("x-route-layer", "1"))
    .get("/hit", |_, _| "hit")
    .fallback(|_, _| (404, "custom-fb"));
  let fb_resp = fb_router.handle(Request::get("/miss"));
  assert_eq!((fb_resp.status_code(), fb_resp.body_text().unwrap(), fb_resp.header_value("x-global"), fb_resp.header_value("x-route-layer")), (404, "custom-fb", Some("1"), None));

  // StreamingRouter parity for route_layer and route_layer_with_state.
  let sr_hits = Arc::new(AtomicUsize::new(0));
  let srh = Arc::clone(&sr_hits);
  let mut srouter = StreamingRouter::with_state(root);
  srouter
    .route_layer(move |req, p, w, next| {
      srh.fetch_add(1, Ordering::SeqCst);
      next(req, p, w)
    })
    .route_layer_with_state(|mut req, p, w, st, next| {
      req.insert_extension(TenantConfig { tenant: st.tenant.tenant.clone() });
      next(req, p, w, st)
    })
    .get_typed("/s", |Extension(TenantConfig { tenant }): Extension<TenantConfig>, _req: cordis_package_sdk::wasi_http::StreamingRequest, w: cordis_package_sdk::wasi_http::ResponseWriter| {
      w.send(Response::text(tenant))
    });

  let sm = srouter.handle_buffered(Request::get("/s")).unwrap();
  assert_eq!((sm.status_code(), sm.body_text().unwrap()), (200, "org"));
  assert_eq!(sr_hits.load(Ordering::SeqCst), 1);

  assert_eq!(srouter.handle_buffered(Request::get("/nope")).unwrap().status_code(), 404);
  assert_eq!(srouter.handle_buffered(Request::post("/s")).unwrap().status_code(), 405);
  assert_eq!(sr_hits.load(Ordering::SeqCst), 1);
}

#[test]
fn from_fn_with_state_extracts_substate_and_headers_and_short_circuits_rejections() {
  use cordis_package_sdk::wasi_http::{Response, from_fn_with_state};

  let root = RootState { auth: AuthConfig { api_key: "top-secret".into() }, tenant: TenantConfig { tenant: "cordis".into() } };
  let mw_calls = Arc::new(AtomicUsize::new(0));
  let mc = Arc::clone(&mw_calls);

  let mut router = Router::with_state(root);
  router
    .route_layer_with_state(from_fn_with_state(move |State(auth): State<AuthConfig>, headers: Headers, mut req: Request, next: &dyn Fn(Request) -> Response| {
      mc.fetch_add(1, Ordering::SeqCst);
      if headers.get("x-api-key") != Some(auth.api_key.as_str()) {
        return Response::unauthorized("bad api key");
      }
      req.insert_extension(AuthUser(headers.get("x-user").unwrap_or("anon").to_string()));
      next(req).header("x-authed", "true")
    }))
    .get_typed("/items/:id", |Path(id): Path<u64>, State(t): State<TenantConfig>, Extension(AuthUser(u)): Extension<AuthUser>| format!("{}:{u}:{id}", t.tenant));

  // Authorized matched request passes through middleware and handler.
  let ok = router.handle(Request::get("/items/5").header("x-api-key", "top-secret").header("x-user", "alice"));
  assert_eq!((ok.status_code(), ok.header_value("x-authed"), ok.body_text().unwrap()), (200, Some("true"), "cordis:alice:5"));

  // Unauthorized matched request is rejected by middleware.
  let denied = router.handle(Request::get("/items/5").header("x-api-key", "wrong"));
  assert_eq!((denied.status_code(), denied.body_text().unwrap()), (401, "bad api key"));
  assert_eq!(mw_calls.load(Ordering::SeqCst), 2);

  // Unmatched 404 and 405 bypass route_layer_with_state(from_fn_with_state(...)).
  assert_eq!(router.handle(Request::get("/unknown")).status_code(), 404);
  assert_eq!(router.handle(Request::post("/items/5")).status_code(), 405);
  assert_eq!(mw_calls.load(Ordering::SeqCst), 2);

  // Failing extractor inside from_fn_with_state short-circuits without running middleware body or next.
  let body_calls = Arc::new(AtomicUsize::new(0));
  let bc = Arc::clone(&body_calls);
  let mut rej_router = Router::new();
  rej_router
    .route_layer_with_state(from_fn_with_state(move |Extension(TraceId(_)): Extension<TraceId>, req: Request, next: &dyn Fn(Request) -> Response| {
      bc.fetch_add(1, Ordering::SeqCst);
      next(req)
    }))
    .get_typed("/t", || "ok");
  let rej = rej_router.handle(Request::get("/t"));
  assert_eq!((rej.status_code(), rej.body_text().unwrap()), (500, "missing request extension"));
  assert_eq!(body_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn typed_extractors_path_composite_and_optional_newtypes() {
  #[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
  struct Wrapper<T>(T);

  let mut router = Router::new();
  router
    .get_typed("/orgs/:org/users/:id", |Path(Wrapper(p)): Path<Wrapper<OrgUserParams>>| format!("{}#{}", p.org, p.id))
    .get_typed("/pair/:id/:slug", |Path(Wrapper((id, slug))): Path<Wrapper<(u64, String)>>| format!("{id}:{slug}"))
    .get_typed("/opt-wrap", |Path(Wrapper(opt)): Path<Wrapper<Option<u64>>>| format!("{opt:?}"))
    .get_typed("/opt-wrap/:id", |Path(Wrapper(opt)): Path<Wrapper<Option<u64>>>| format!("{opt:?}"))
    .get_typed("/wrap-opt", |Path(opt): Path<Option<Wrapper<u64>>>| format!("{opt:?}"))
    .get_typed("/wrap-opt/:id", |Path(opt): Path<Option<Wrapper<u64>>>| format!("{opt:?}"))
    .get_typed("/wrap-opt-two/:a/:b", |Path(opt): Path<Option<Wrapper<u64>>>| format!("{opt:?}"))
    .get_typed("/opt-struct", |Path(opt): Path<Option<OrgUserParams>>| format!("{opt:?}"))
    .get_typed("/opt-struct/:org/:id", |Path(opt): Path<Option<OrgUserParams>>| format!("{opt:?}"));

  assert_eq!(router.handle(Request::get("/orgs/cordis/users/42")).body_text().unwrap(), "cordis#42");
  assert_eq!(router.handle(Request::get("/pair/7/widget")).body_text().unwrap(), "7:widget");
  assert_eq!(router.handle(Request::get("/opt-wrap")).body_text().unwrap(), "None");
  assert_eq!(router.handle(Request::get("/opt-wrap/9")).body_text().unwrap(), "Some(9)");
  assert_eq!(router.handle(Request::get("/wrap-opt")).body_text().unwrap(), "None");
  assert_eq!(router.handle(Request::get("/wrap-opt/11")).body_text().unwrap(), "Some(Wrapper(11))");
  assert_eq!(router.handle(Request::get("/wrap-opt-two/1/2")).status_code(), 400);
  assert_eq!(router.handle(Request::get("/opt-struct")).body_text().unwrap(), "None");
  assert_eq!(router.handle(Request::get("/opt-struct/acme/88")).body_text().unwrap(), "Some(OrgUserParams { org: \"acme\", id: 88 })");
  assert_eq!(router.handle(Request::get("/orgs/cordis/users/not-a-num")).status_code(), 400);
}

#[test]
fn typed_responses_html_redirect_into_response_parts_and_tuples() {
  use cordis_package_sdk::wasi_http::{HTML_CONTENT_TYPE, Html, HttpHeaders, IntoResponseParts, Redirect, ResponseParts};

  struct SetCookie(&'static str);
  impl IntoResponseParts for SetCookie {
    type Error = core::convert::Infallible;
    fn into_response_parts(self, mut res: ResponseParts) -> Result<ResponseParts, Self::Error> {
      res.headers_mut().append("set-cookie", self.0);
      Ok(res)
    }
  }

  struct AddTrailer(&'static str, &'static str);
  impl IntoResponseParts for AddTrailer {
    type Error = core::convert::Infallible;
    fn into_response_parts(self, mut res: ResponseParts) -> Result<ResponseParts, Self::Error> {
      res.trailers_mut().get_or_insert_with(HttpHeaders::new).append(self.0, self.1);
      assert!(res.trailers().is_some());
      Ok(res)
    }
  }

  struct FallibleHeader(Result<(&'static str, &'static str), &'static str>);
  impl IntoResponseParts for FallibleHeader {
    type Error = (u16, &'static str);
    fn into_response_parts(self, mut res: ResponseParts) -> Result<ResponseParts, Self::Error> {
      let (k, v) = self.0.map_err(|msg| (400, msg))?;
      res.headers_mut().append(k, v);
      Ok(res)
    }
  }

  // Html<T> variants
  let html_str = Html("<h1>hi</h1>").into_response();
  assert_eq!((html_str.status_code(), html_str.header_value("content-type"), html_str.body_text().unwrap()), (200, Some(HTML_CONTENT_TYPE), "<h1>hi</h1>"));
  let html_owned = Html::from(String::from("<p>ok</p>")).into_response();
  assert_eq!((html_owned.status_code(), html_owned.header_value("content-type"), html_owned.body_text().unwrap()), (200, Some(HTML_CONTENT_TYPE), "<p>ok</p>"));

  // Redirect constructors
  for (redir, expected_status, expected_loc) in [
    (Redirect::to("/home"), 303, "/home"),
    (Redirect::see_other("/done"), 303, "/done"),
    (Redirect::temporary("/tmp"), 307, "/tmp"),
    (Redirect::permanent("/perm"), 308, "/perm"),
    (Redirect::found("/found"), 302, "/found"),
    (Redirect::moved_permanently("/moved"), 301, "/moved"),
  ] {
    assert_eq!((redir.status_code(), redir.location()), (expected_status, expected_loc));
    let resp = redir.into_response();
    assert_eq!((resp.status_code(), resp.header_value("location"), resp.body_bytes().is_empty()), (expected_status, Some(expected_loc), true));
  }

  // Router typed handlers using Html, Redirect, u16, Headers, arrays, Option, and custom IntoResponseParts
  let mut router = Router::new();
  router
    .get_typed("/page", || ([("x-frame-options", "DENY")], Html("<h1>cordis</h1>")))
    .get_typed("/go", || Redirect::temporary("/target"))
    .get_typed("/bad-redir", || Redirect::to("/bad\r\ninject: 1"))
    .get_typed("/created", || (201u16, [("location", "/items/1"), ("x-id", "1")], "created"))
    .get_typed("/no-content", || 204u16)
    .get_typed("/headers-only", || (202u16, [("x-queued", "1")]))
    .get_typed("/multi-parts", || {
      let mut h = HttpHeaders::new();
      h.append("x-hdr", "from-headers");
      (200u16, Headers(h), SetCookie("sid=abc"), Some([("x-opt", "yes")]), AddTrailer("x-sig", "ok"), "body")
    })
    .get_typed("/none-part", || ((), None::<[(&str, &str); 1]>, "plain"))
    .get_typed("/fallible/:mode", |Path(mode): Path<String>| {
      let part = if mode == "ok" { FallibleHeader(Ok(("x-good", "1"))) } else { FallibleHeader(Err("bad header part")) };
      (201u16, part, "done")
    });

  let page = router.handle(Request::get("/page"));
  assert_eq!((page.status_code(), page.header_value("content-type"), page.header_value("x-frame-options"), page.body_text().unwrap()), (200, Some(HTML_CONTENT_TYPE), Some("DENY"), "<h1>cordis</h1>"));

  let go = router.handle(Request::get("/go"));
  assert_eq!((go.status_code(), go.header_value("location")), (307, Some("/target")));

  let bad_redir = router.handle(Request::get("/bad-redir"));
  assert_eq!(bad_redir.status_code(), 500);

  let created = router.handle(Request::get("/created"));
  assert_eq!((created.status_code(), created.header_value("location"), created.header_value("x-id"), created.body_text().unwrap()), (201, Some("/items/1"), Some("1"), "created"));

  let nc = router.handle(Request::get("/no-content"));
  assert_eq!((nc.status_code(), nc.body_bytes().is_empty()), (204, true));

  let ho = router.handle(Request::get("/headers-only"));
  assert_eq!((ho.status_code(), ho.header_value("x-queued"), ho.body_bytes().is_empty()), (202, Some("1"), true));

  let multi = router.handle(Request::get("/multi-parts"));
  assert_eq!(
    (multi.status_code(), multi.header_value("x-hdr"), multi.header_value("set-cookie"), multi.header_value("x-opt"), multi.trailers().and_then(|t| t.get("x-sig")), multi.body_text().unwrap(),),
    (200, Some("from-headers"), Some("sid=abc"), Some("yes"), Some("ok"), "body")
  );

  let np = router.handle(Request::get("/none-part"));
  assert_eq!((np.status_code(), np.body_text().unwrap()), (200, "plain"));

  let fok = router.handle(Request::get("/fallible/ok"));
  assert_eq!((fok.status_code(), fok.header_value("x-good"), fok.body_text().unwrap()), (201, Some("1"), "done"));
  let ferr = router.handle(Request::get("/fallible/err"));
  assert_eq!((ferr.status_code(), ferr.body_text().unwrap()), (400, "bad header part"));

  // Verify prelude re-exports compile cleanly when runtime feature is enabled.
  #[cfg(feature = "runtime")]
  {
    use cordis_package_sdk::prelude::{Html as PHtml, IntoResponse as PIntoResponse, IntoResponseParts as PIntoResponseParts, Redirect as PRedirect, ResponseParts as PResponseParts};
    fn _check_part<T: PIntoResponseParts>(_: T, _: fn(PResponseParts) -> PResponseParts) {}
    assert_eq!(PHtml("x").into_response().status_code(), 200);
    assert_eq!(PRedirect::to("/").into_response().status_code(), 303);
    let _ = PIntoResponse::into_response(200u16);
  }
}

#[test]
fn matched_path_static_normalized_parameterized_and_wildcard_routes() {
  use cordis_package_sdk::MatchedPath;
  use cordis_package_sdk::wasi_http::RouteParams;

  struct PartsMatched(Option<String>);
  impl<S> FromRequestParts<S> for PartsMatched {
    type Rejection = core::convert::Infallible;
    fn from_request_parts(parts: &mut RequestParts, _state: &S) -> Result<Self, Self::Rejection> {
      Ok(Self(parts.matched_path().map(str::to_string)))
    }
  }

  let mut router = Router::new();
  router
    .get_typed("", |mp: MatchedPath, opt: Option<MatchedPath>, PartsMatched(pm): PartsMatched| {
      assert_eq!(mp.as_str(), "/");
      assert_eq!(&*mp, "/");
      assert_eq!(mp.as_ref(), "/");
      assert_eq!(format!("{mp}"), "/");
      assert_eq!(opt.as_ref(), Some(&mp));
      assert_eq!(pm.as_deref(), Some("/"));
      mp.to_string()
    })
    .get_typed("///health///", |mp: MatchedPath, params: RouteParams| {
      // RouteParams equality ignores matched_path metadata.
      assert_eq!(params, RouteParams::default());
      assert_eq!(params.matched_path(), Some("/health"));
      mp.to_string()
    })
    .get_typed("/users//:id//profile/", |mp: MatchedPath, Path(id): Path<u64>, params: RouteParams| {
      assert_eq!(params.matched_path(), Some("/users/:id/profile"));
      format!("{mp}|{id}")
    })
    .get_typed("/orgs/{org}/members/{id}", |mp: MatchedPath, Path(p): Path<OrgUserParams>| format!("{mp}|{}#{}", p.org, p.id))
    .get_typed("/files/*rest", |mp: MatchedPath, params: RouteParams| format!("{mp}|{}", params.get("rest").unwrap_or("")))
    .get_typed("/assets/{*path}", |mp: MatchedPath, params: RouteParams| format!("{mp}|{}", params.get("path").unwrap_or("")))
    .any_typed("/any/:slug?ignored=1", |mp: MatchedPath, params: RouteParams| format!("{mp}|{}", params.get("slug").unwrap_or("")));

  assert_eq!(router.handle(Request::get("/")).body_text().unwrap(), "/");
  assert_eq!(router.handle(Request::get("/health")).body_text().unwrap(), "/health");
  assert_eq!(router.handle(Request::get("/users/42/profile")).body_text().unwrap(), "/users/:id/profile|42");
  // HEAD matches GET route and preserves matched_path.
  assert_eq!(router.handle(Request::head("/users/42/profile")).status_code(), 200);
  assert_eq!(router.handle(Request::get("/orgs/cordis/members/7")).body_text().unwrap(), "/orgs/{org}/members/{id}|cordis#7");
  assert_eq!(router.handle(Request::get("/files/a/b/c.txt")).body_text().unwrap(), "/files/*rest|a/b/c.txt");
  assert_eq!(router.handle(Request::get("/assets/js/app.js")).body_text().unwrap(), "/assets/{*path}|js/app.js");
  assert_eq!(router.handle(Request::post("/any/hello")).body_text().unwrap(), "/any/:slug|hello");
}

#[test]
fn matched_path_nested_multilevel_and_merged_routers() {
  use cordis_package_sdk::wasi_http::{MatchedPath, RouteParams};

  // Multi-level nesting: root -> /api/:tenant -> /v2 -> leaf routes
  let mut leaf = Router::with_state("leaf-state".to_string());
  leaf
    .get_typed("/", |mp: MatchedPath, State(st): State<String>| format!("{mp}|{st}"))
    .get_typed("/items//:id/", |mp: MatchedPath, params: RouteParams, State(st): State<String>| format!("{mp}|{}|{}|{st}", params.get("tenant").unwrap_or(""), params.get("id").unwrap_or("")))
    .fallback_typed(|opt: Option<MatchedPath>, params: RouteParams| {
      assert!(opt.is_none());
      assert_eq!(params.matched_path(), None);
      (404, format!("nested-fb:{}", params.get("tenant").unwrap_or("")))
    });

  let mut mid = Router::new();
  mid.get_typed("", |mp: MatchedPath| mp.to_string()).nest_with_state("//v2///", leaf);

  let mut merged = Router::new();
  merged.get_typed("/", |mp: MatchedPath| format!("merged-root:{mp}")).get_typed("/status/", |mp: MatchedPath| format!("merged:{mp}"));

  let mut merged_stateful = Router::with_state("ms".to_string());
  merged_stateful.get_typed("/ping/:id", |mp: MatchedPath, Path(id): Path<u64>, State(st): State<String>| format!("{mp}|{id}|{st}"));

  let mut root = Router::new();
  root.nest("/api/:tenant/", mid).merge(merged).merge_with_state(merged_stateful);

  // Nested root yields "/api/:tenant" (no trailing slash).
  assert_eq!(root.handle(Request::get("/api/acme")).body_text().unwrap(), "/api/:tenant");
  // Multi-level nested root yields "/api/:tenant/v2".
  assert_eq!(root.handle(Request::get("/api/acme/v2")).body_text().unwrap(), "/api/:tenant/v2|leaf-state");
  // Multi-level nested parameterized route joins prefixes and child template.
  assert_eq!(root.handle(Request::get("/api/acme/v2/items/99")).body_text().unwrap(), "/api/:tenant/v2/items/:id|acme|99|leaf-state");
  // Nested fallback keeps matched_path as None while preserving prefix params.
  let nfb = root.handle(Request::get("/api/acme/v2/nope"));
  assert_eq!((nfb.status_code(), nfb.body_text().unwrap()), (404, "nested-fb:acme"));

  // Merged routes preserve "/" and child templates without duplicate slashes.
  assert_eq!(root.handle(Request::get("/")).body_text().unwrap(), "merged-root:/");
  assert_eq!(root.handle(Request::get("/status")).body_text().unwrap(), "merged:/status");
  assert_eq!(root.handle(Request::get("/ping/5")).body_text().unwrap(), "/ping/:id|5|ms");

  // into_stateless preserves matched_path across all routes.
  let stateless = root.into_stateless();
  assert_eq!(stateless.handle(Request::get("/api/acme/v2/items/12")).body_text().unwrap(), "/api/:tenant/v2/items/:id|acme|12|leaf-state");
}

#[test]
fn matched_path_middleware_errors_and_fallbacks() {
  use cordis_package_sdk::wasi_http::{MatchedPath, from_fn_with_state};

  // Router without fallback: test global layer, route_layer, 404, 405, malformed-param 400.
  let mut router = Router::new();
  router
    .layer_with_state(from_fn_with_state(|opt: Option<MatchedPath>, req: Request, next: &dyn Fn(Request) -> Response| {
      let label = opt.as_deref().unwrap_or("none");
      next(req).header("x-global-matched", label)
    }))
    .route_layer_with_state(from_fn_with_state(|mp: MatchedPath, req: Request, next: &dyn Fn(Request) -> Response| next(req).header("x-route-matched", mp.as_str())))
    .get_typed("/items/:id", |mp: MatchedPath, Path(id): Path<u64>| format!("{mp}:{id}"));

  let ok = router.handle(Request::get("/items/7"));
  assert_eq!((ok.status_code(), ok.body_text().unwrap(), ok.header_value("x-global-matched"), ok.header_value("x-route-matched")), (200, "/items/:id:7", Some("/items/:id"), Some("/items/:id")));

  // 404 -> matched_path is None in global layer.
  let r404 = router.handle(Request::get("/does-not-exist"));
  assert_eq!((r404.status_code(), r404.header_value("x-global-matched"), r404.header_value("x-route-matched")), (404, Some("none"), None));

  // 405 -> matched_path is None in global layer.
  let r405 = router.handle(Request::post("/items/7"));
  assert_eq!((r405.status_code(), r405.header_value("x-global-matched"), r405.header_value("x-route-matched")), (405, Some("none"), None));

  // Malformed percent-encoded param -> 400 with matched_path None in global layer.
  let r400 = router.handle(Request::get("/items/bad%ZZ"));
  assert_eq!((r400.status_code(), r400.header_value("x-global-matched"), r400.header_value("x-route-matched")), (400, Some("none"), None));

  // Fallback with Option<MatchedPath> gets None.
  let mut fb_opt = Router::new();
  fb_opt
    .layer(|req, params, next| {
      let label = params.matched_path().unwrap_or("none").to_string();
      next(req, params).header("x-fb-layer", label)
    })
    .get_typed("/ok", |mp: MatchedPath| mp.to_string())
    .fallback_typed(|opt: Option<MatchedPath>, res: Result<MatchedPath, ExtractionRejection>| {
      assert!(opt.is_none());
      assert_eq!(res, Err(ExtractionRejection::MissingMatchedPath));
      (404, "opt-fallback")
    });
  let f1 = fb_opt.handle(Request::get("/missing"));
  assert_eq!((f1.status_code(), f1.body_text().unwrap(), f1.header_value("x-fb-layer")), (404, "opt-fallback", Some("none")));

  // Fallback requiring MatchedPath rejects with HTTP 500 "missing matched path".
  let fb_calls = Arc::new(AtomicUsize::new(0));
  let fc = Arc::clone(&fb_calls);
  let mut fb_req = Router::new();
  fb_req.fallback_typed(move |_mp: MatchedPath| {
    fc.fetch_add(1, Ordering::SeqCst);
    "unreachable"
  });
  let f500 = fb_req.handle(Request::get("/missing"));
  assert_eq!((f500.status_code(), f500.body_text().unwrap()), (500, "missing matched path"));
  assert_eq!(fb_calls.load(Ordering::SeqCst), 0);
}

#[test]
fn matched_path_streaming_router_parity() {
  use cordis_package_sdk::wasi_http::{MatchedPath, Response, ResponseWriter, StreamingRequest, StreamingRouter};

  let mut sub = StreamingRouter::new();
  sub
    .get_typed("/", |mp: MatchedPath, _req: StreamingRequest, w: ResponseWriter| w.send(Response::text(mp.as_str())))
    .get_typed("/files/*rest", |mp: MatchedPath, _req: StreamingRequest, w: ResponseWriter| w.send(Response::text(mp.as_str())));

  let mut sr = StreamingRouter::new();
  sr.layer(|req, params, w, next| {
    let seen = params.matched_path().unwrap_or("none").to_string();
    if req.path() == "/probe-err-header" {
      return w.send(Response::not_found(seen));
    }
    next(req, params, w)
  })
  .get_typed("/stream/:id", |mp: MatchedPath, Path(id): Path<u64>, _req: StreamingRequest, w: ResponseWriter| w.send(Response::text(format!("{mp}:{id}"))))
  .nest("/v1/", sub)
  .fallback_typed(|opt: Option<MatchedPath>, _req: StreamingRequest, w: ResponseWriter| {
    assert!(opt.is_none());
    w.send(Response::not_found("stream-fb"))
  });

  assert_eq!(sr.handle_buffered(Request::get("/stream/5")).unwrap().body_text().unwrap(), "/stream/:id:5");
  assert_eq!(sr.handle_buffered(Request::get("/v1")).unwrap().body_text().unwrap(), "/v1");
  assert_eq!(sr.handle_buffered(Request::get("/v1/files/a/b")).unwrap().body_text().unwrap(), "/v1/files/*rest");

  let fb = sr.handle_buffered(Request::get("/unknown")).unwrap();
  assert_eq!((fb.status_code(), fb.body_text().unwrap()), (404, "stream-fb"));
  assert_eq!(sr.handle_buffered(Request::post("/stream/5")).unwrap().status_code(), 405);
  assert_eq!(sr.handle_buffered(Request::get("/stream/bad%ZZ")).unwrap().status_code(), 400);

  // StreamingRouter fallback requiring MatchedPath rejects with HTTP 500.
  let mut sr_fb_req = StreamingRouter::new();
  sr_fb_req.fallback_typed(|_mp: MatchedPath, _req: StreamingRequest, w: ResponseWriter| w.send(Response::text("unreachable")));
  let sr500 = sr_fb_req.handle_buffered(Request::get("/missing")).unwrap();
  assert_eq!((sr500.status_code(), sr500.body_text().unwrap()), (500, "missing matched path"));
}
