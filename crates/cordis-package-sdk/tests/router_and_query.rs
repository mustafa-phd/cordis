#![forbid(unsafe_code)]

use cordis_package_sdk::wasi_http::{IntoResponse, Method, Params, Request, Response, Router};

#[test]
fn router_static_param_wildcard_precedence_and_params() {
  let mut router = Router::new();
  router
    .get("/", |_req, _params| Response::text("root"))
    .get("/users/me", |_req, _params| Response::text("static-me"))
    .get("/users/:id", |_req, params| Response::text(format!("user:{}", params.get("id").unwrap_or(""))))
    .get("/users/:id/posts/:post_id", |_req, params| Response::text(format!("{}:{}", params.get("id").unwrap_or(""), params.get("post_id").unwrap_or(""))))
    .get("/files/*path", |_req, params| Response::text(format!("file:{}", params.get("path").unwrap_or(""))));

  let root = router.handle(Request::get("/"));
  assert_eq!(root.status, 200);
  assert_eq!(root.body, b"root");

  // Static route beats `:id` param.
  let me = router.handle(Request::get("/users/me"));
  assert_eq!(me.status, 200);
  assert_eq!(me.body, b"static-me");

  // `:id` param matches non-static segment.
  let u = router.handle(Request::get("/users/42?tab=profile"));
  assert_eq!(u.status, 200);
  assert_eq!(u.body, b"user:42");

  // Nested params.
  let post = router.handle(Request::get("/users/7/posts/99"));
  assert_eq!(post.status, 200);
  assert_eq!(post.body, b"7:99");

  // Wildcard captures remainder.
  let file = router.handle(Request::get("/files/a/b/c.txt"));
  assert_eq!(file.status, 200);
  assert_eq!(file.body, b"file:a/b/c.txt");

  // Empty wildcard match.
  let empty_file = router.handle(Request::get("/files/"));
  assert_eq!(empty_file.status, 200);
  assert_eq!(empty_file.body, b"file:");

  // Params helper methods.
  let p = Params::default();
  assert!(p.is_empty());
  assert_eq!(p.len(), 0);
  assert_eq!(p.get("missing"), None);
}

#[test]
fn router_404_405_allow_header_and_head_fallback() {
  let mut router = Router::new();
  router
    .post("/items/:id", |_req, params| Response::text(format!("created:{}", params.get("id").unwrap_or(""))))
    .get("/items/:id", |_req, params| Response::text(format!("got:{}", params.get("id").unwrap_or(""))))
    .delete("/items/:id", |_req, _params| Response::new(204, Vec::new()));

  // Unknown path -> 404
  let not_found = router.handle(Request::get("/nope"));
  assert_eq!(not_found.status, 404);

  // Unsupported method -> 405 with sorted Allow (including HEAD because GET is registered)
  let bad_method = router.handle(Request::new(Method::Put, "/items/123"));
  assert_eq!(bad_method.status, 405);
  assert_eq!(bad_method.headers.get("allow"), Some("DELETE, GET, HEAD, POST"));

  // HEAD falls back to GET and strips body.
  let head = router.handle(Request::new(Method::Head, "/items/123"));
  assert_eq!(head.status, 200);
  assert!(head.body.is_empty(), "HEAD response body must be stripped");

  // Explicit HEAD handler overrides GET fallback.
  router.route(Method::Head, "/explicit", |_req, _params| Response::new(202, Vec::new()).header("x-head", "yes"));
  router.get("/explicit", |_req, _params| Response::text("get-body"));
  let explicit_head = router.handle(Request::new(Method::Head, "/explicit"));
  assert_eq!(explicit_head.status, 202);
  assert_eq!(explicit_head.headers.get("x-head"), Some("yes"));
}

#[test]
fn request_query_params_decoding_and_edge_cases() {
  let req = Request::get("/search?q=hello+world&tag=rust%2Fwasi&empty=&flag&dup=1&dup=2&bad=%2&bad2=%ZZ&utf8=%FF%FE#section");
  assert_eq!(req.query_param("q").as_deref(), Some("hello world"));
  assert_eq!(req.query_param("tag").as_deref(), Some("rust/wasi"));
  assert_eq!(req.query_param("empty").as_deref(), Some(""));
  assert_eq!(req.query_param("flag").as_deref(), Some(""));
  assert_eq!(req.query_param("dup").as_deref(), Some("1"));
  assert_eq!(req.query_param("bad").as_deref(), Some("%2"));
  assert_eq!(req.query_param("bad2").as_deref(), Some("%ZZ"));
  assert_eq!(req.query_param("utf8").as_deref(), Some("\u{FFFD}\u{FFFD}"));
  assert_eq!(req.query_param("missing"), None);

  let all = req.query_params();
  let dups: Vec<&str> = all.iter().filter(|(k, _)| k == "dup").map(|(_, v)| v.as_str()).collect();
  assert_eq!(dups, vec!["1", "2"]);

  // No query string
  let plain = Request::get("/plain#hash");
  assert!(plain.query_params().is_empty());
  assert_eq!(plain.query_param("anything"), None);
}

#[test]
fn router_per_route_param_names_do_not_clobber_siblings() {
  let mut router = Router::new();
  router
    .get("/users/:user_id/profile", |_req, params| Response::text(format!("profile:{}", params.get("user_id").unwrap_or("MISSING"))))
    .post("/users/:id/settings", |_req, params| Response::text(format!("settings:{}", params.get("id").unwrap_or("MISSING"))))
    .get("/items/:item_id", |_req, params| Response::text(format!("get:{}", params.get("item_id").unwrap_or("MISSING"))))
    .delete("/items/:id", |_req, params| Response::text(format!("del:{}", params.get("id").unwrap_or("MISSING"))))
    .get("/files/*filepath/meta", |_req, params| Response::text(format!("meta:{}", params.get("filepath").unwrap_or("MISSING"))))
    .post("/files/*path/upload", |_req, params| Response::text(format!("upload:{}", params.get("path").unwrap_or("MISSING"))))
    .get("/assets/*a", |_req, params| Response::text(format!("a:{}", params.get("a").unwrap_or("MISSING"))))
    .delete("/assets/*b", |_req, params| Response::text(format!("b:{}", params.get("b").unwrap_or("MISSING"))))
    .get("/raw/*", |_req, params| Response::text(format!("len:{}", params.len())));

  assert_eq!(router.handle(Request::get("/users/alice/profile")).body_text().unwrap(), "profile:alice");
  assert_eq!(router.handle(Request::post("/users/bob/settings")).body_text().unwrap(), "settings:bob");
  assert_eq!(router.handle(Request::get("/items/42")).body_text().unwrap(), "get:42");
  assert_eq!(router.handle(Request::delete("/items/99")).body_text().unwrap(), "del:99");
  assert_eq!(router.handle(Request::get("/files/a/b/meta")).body_text().unwrap(), "meta:a/b");
  assert_eq!(router.handle(Request::post("/files/x/y/upload")).body_text().unwrap(), "upload:x/y");
  assert_eq!(router.handle(Request::get("/assets/img/logo.png")).body_text().unwrap(), "a:img/logo.png");
  assert_eq!(router.handle(Request::delete("/assets/img/old.png")).body_text().unwrap(), "b:img/old.png");
  assert_eq!(router.handle(Request::get("/raw/one/two")).body_text().unwrap(), "len:0");
}

#[test]
fn router_method_backtracking_across_static_param_and_wildcard_siblings() {
  let mut router = Router::new();
  router
    .get("/users/me", |_req, _params| Response::text("static-me"))
    .post("/users/:id", |_req, params| Response::text(format!("param-post:{}", params.get("id").unwrap_or(""))))
    .delete("/users/*rest", |_req, params| Response::text(format!("wild-del:{}", params.get("rest").unwrap_or(""))))
    .post("/items/special", |_req, _params| Response::text("special-post"))
    .get("/items/:id", |_req, params| Response::text(format!("item-get:{}", params.get("id").unwrap_or(""))).header("x-id", params.get("id").unwrap_or("")))
    .post("/docs/index", |_req, _params| Response::text("docs-post"))
    .any("/docs/:slug", |req, params| Response::text(format!("any:{}:{}", req.method(), params.get("slug").unwrap_or(""))));

  // Static route wins for its registered method.
  assert_eq!(router.handle(Request::get("/users/me")).body_text().unwrap(), "static-me");
  // POST /users/me backtracks from static `/users/me` to param `POST /users/:id`.
  let post_me = router.handle(Request::post("/users/me"));
  assert_eq!((post_me.status, post_me.body_text().unwrap()), (200, "param-post:me"));
  // DELETE /users/me backtracks through static and param to wildcard `DELETE /users/*rest`.
  let del_me = router.handle(Request::delete("/users/me"));
  assert_eq!((del_me.status, del_me.body_text().unwrap()), (200, "wild-del:me"));
  // HEAD /users/me uses static GET fallback.
  let head_me = router.handle(Request::head("/users/me"));
  assert_eq!((head_me.status, head_me.body_bytes()), (200, b"".as_slice()));
  // PUT /users/me matches no method on any branch -> 405 with unioned Allow across all 3 branches.
  let put_me = router.handle(Request::put("/users/me"));
  assert_eq!(put_me.status, 405);
  assert_eq!(put_me.headers.get("allow"), Some("DELETE, GET, HEAD, POST"));

  // HEAD /items/special backtracks from static POST to param GET fallback.
  let head_special = router.handle(Request::head("/items/special"));
  assert_eq!((head_special.status, head_special.headers.get("x-id"), head_special.body_bytes()), (200, Some("special"), b"".as_slice()));

  // GET /docs/index backtracks from static POST to `any /docs/:slug`.
  let get_docs = router.handle(Request::get("/docs/index"));
  assert_eq!((get_docs.status, get_docs.body_text().unwrap()), (200, "any:GET:index"));
}

#[test]
fn router_trailing_wildcard_segments_and_backtracking() {
  let mut router = Router::new();
  router
    .get("/files/*path/download", |_req, params| Response::text(format!("dl:{}", params.get("path").unwrap_or(""))))
    .get("/files/*path", |_req, params| Response::text(format!("raw:{}", params.get("path").unwrap_or(""))))
    .delete("/files/*path", |_req, params| Response::text(format!("del:{}", params.get("path").unwrap_or(""))))
    .get("/archive/*path/:action", |_req, params| Response::text(format!("{}:{}", params.get("path").unwrap_or(""), params.get("action").unwrap_or(""))));

  // Trailing static segment after wildcard beats bare wildcard.
  assert_eq!(router.handle(Request::get("/files/a/b/c.txt/download")).body_text().unwrap(), "dl:a/b/c.txt");
  // Greedy wildcard match when trailing segment also appears earlier in path.
  assert_eq!(router.handle(Request::get("/files/a/download/download")).body_text().unwrap(), "dl:a/download");
  // Empty wildcard capture before trailing segment.
  assert_eq!(router.handle(Request::get("/files/download")).body_text().unwrap(), "dl:");
  // Non-matching trailing segment falls back to bare wildcard.
  assert_eq!(router.handle(Request::get("/files/a/b/c.txt")).body_text().unwrap(), "raw:a/b/c.txt");
  // Method backtracking from `/files/*path/download` (GET only) to `DELETE /files/*path`.
  assert_eq!(router.handle(Request::delete("/files/a/b/download")).body_text().unwrap(), "del:a/b/download");
  // Trailing param segment after wildcard.
  assert_eq!(router.handle(Request::get("/archive/2026/q1/report/inspect")).body_text().unwrap(), "2026/q1/report:inspect");
  assert_eq!(router.handle(Request::get("/archive/inspect")).body_text().unwrap(), ":inspect");
}

#[test]
fn router_static_canonicalization_and_deep_dynamic_paths() {
  let mut static_only = Router::new();
  static_only.get("/", |_req, _params| Response::text("root")).get("/api/v1/health", |_req, _params| Response::text("ok"));

  for p in ["/", "", "///"] {
    assert_eq!(static_only.handle(Request::get(p)).body_text().unwrap(), "root", "path {p:?}");
  }
  for p in ["/api/v1/health", "/api/v1/health/", "/api//v1/health", "api/v1/health"] {
    assert_eq!(static_only.handle(Request::get(p)).body_text().unwrap(), "ok", "path {p:?}");
  }
  assert_eq!(static_only.handle(Request::get("/missing")).status, 404);
  let r405 = static_only.handle(Request::post("/api/v1/health"));
  assert_eq!((r405.status, r405.headers.get("allow")), (405, Some("GET, HEAD")));

  // Dynamic path deeper than stack segment buffer (16 segments).
  let mut deep = Router::new();
  deep.get("/s1/s2/s3/s4/s5/s6/s7/s8/s9/s10/s11/s12/s13/s14/s15/s16/s17/:leaf", |_req, params| Response::text(params.get("leaf").unwrap_or("")));
  let deep_resp = deep.handle(Request::get("/s1/s2/s3/s4/s5/s6/s7/s8/s9/s10/s11/s12/s13/s14/s15/s16/s17/hello%20world"));
  assert_eq!((deep_resp.status, deep_resp.body_text().unwrap()), (200, "hello world"));
}

#[test]
fn from_request_extractors_and_router_route_typed() {
  use cordis_package_sdk::wasi_http::{ExtractError, FromRequest, Postcard};
  use cordis_package_sdk::{Deserialize, Serialize};

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct Payload {
    name: String,
    count: u32,
  }

  struct BearerToken(String);
  impl FromRequest for BearerToken {
    type Error = ExtractError;
    fn from_request(req: &Request, _params: &Params) -> Result<Self, Self::Error> {
      req.header_value("authorization").and_then(|v| v.strip_prefix("Bearer ")).map(|t| Self(String::from(t))).ok_or_else(|| ExtractError::new(401, "missing bearer token"))
    }
  }

  let mut router = Router::new();
  router
    .route_typed(Method::Post, "/echo/:tag", |(params, body): (Params, String)| format!("{}:{body}", params.get("tag").unwrap_or("")))
    .route_typed(Method::Post, "/postcard/:id", |(token, params, Postcard(p)): (BearerToken, Params, Postcard<Payload>)| {
      Postcard(Payload { name: format!("{}:{}:{}", token.0, params.get("id").unwrap_or(""), p.name), count: p.count + 1 })
    })
    .route_typed(Method::Post, "/opt", |opt: Option<String>| opt.unwrap_or_else(|| String::from("fallback")));

  // Valid tuple extraction.
  let ok = router.handle(Request::post("/echo/v1").body_text("hello"));
  assert_eq!((ok.status, ok.body_text().unwrap()), (200, "v1:hello"));

  // Invalid UTF-8 -> 400 Bad Request.
  let bad_utf8 = router.handle(Request::post("/echo/v1").body(vec![0xFF, 0xFE]));
  assert_eq!(bad_utf8.status, 400);

  // 3-tuple with custom BearerToken + Params + Postcard<Payload>.
  let item = Payload { name: String::from("widget"), count: 4 };
  let pc_req = Request::post("/postcard/7").header("authorization", "Bearer secret").body_postcard(&item).unwrap();
  let pc_resp = router.handle(pc_req);
  assert_eq!(pc_resp.status, 200);
  assert_eq!(pc_resp.body_postcard::<Payload>().unwrap(), Payload { name: String::from("secret:7:widget"), count: 5 });

  // Missing bearer token -> 401 from custom extractor.
  let unauth = router.handle(Request::post("/postcard/7").body_postcard(&item).unwrap());
  assert_eq!((unauth.status, unauth.body_text().unwrap()), (401, "missing bearer token"));

  // Invalid postcard body -> 400.
  let bad_pc = router.handle(Request::post("/postcard/7").header("authorization", "Bearer ok").body(vec![0xFF]));
  assert_eq!(bad_pc.status, 400);

  // Option<T> turns extraction failure into None.
  assert_eq!(router.handle(Request::post("/opt").body(vec![0xFF, 0xFE])).body_text().unwrap(), "fallback");
  assert_eq!(router.handle(Request::post("/opt").body_text("ok")).body_text().unwrap(), "ok");

  // Direct Request::extract helper.
  let direct = Request::post("/x").body(b"abc".to_vec());
  assert_eq!(direct.extract::<Vec<u8>>(&Params::default()).unwrap(), b"abc");
  assert_eq!(direct.extract::<()>(&Params::default()).unwrap(), ());

  #[cfg(feature = "json")]
  {
    use cordis_package_sdk::wasi_http::Json;
    router.route_typed(Method::Post, "/json", |Json(p): Json<Payload>| Json(Payload { name: p.name, count: p.count * 2 }));
    let j_ok = router.handle(Request::post("/json").body_json_value(&item).unwrap());
    assert_eq!(j_ok.status, 200);
    assert_eq!(j_ok.body_json::<Payload>().unwrap(), Payload { name: String::from("widget"), count: 8 });
    let j_bad = router.handle(Request::post("/json").body_json("{bad"));
    assert_eq!(j_bad.status, 400);
  }
}

#[test]
fn router_middleware_chaining_mutation_and_short_circuit() {
  let mut router = Router::new();
  router
    .middleware(|mut req, next| {
      req = req.header("x-order", "m1");
      let resp = next.run(req);
      resp.header("x-resp-order", "m1")
    })
    .middleware(|mut req, next| {
      if req.header_value("x-block") == Some("1") {
        return (403u16, "blocked").into_response();
      }
      req = req.header("x-order", "m2");
      let resp = next.run(req);
      resp.header("x-resp-order", "m2")
    })
    .get("/ping", |req, _params| {
      let seen: Vec<&str> = req.header_values("x-order").collect();
      Response::text(seen.join(","))
    });

  // Full chain: m1 -> m2 -> handler -> m2 -> m1.
  let ok = router.handle(Request::get("/ping"));
  assert_eq!((ok.status, ok.body_text().unwrap()), (200, "m1,m2"));
  assert_eq!(ok.header_values("x-resp-order").collect::<Vec<_>>(), vec!["m2", "m1"]);

  // Short-circuit in m2 skips handler; m1 still wraps the returned response.
  let blocked = router.handle(Request::get("/ping").header("x-block", "1"));
  assert_eq!((blocked.status, blocked.body_text().unwrap()), (403, "blocked"));
  assert_eq!(blocked.header_values("x-resp-order").collect::<Vec<_>>(), vec!["m1"]);

  // Middlewares also wrap automatic 404 and 405 responses.
  let r404 = router.handle(Request::get("/missing"));
  assert_eq!(r404.status, 404);
  assert_eq!(r404.header_values("x-resp-order").collect::<Vec<_>>(), vec!["m2", "m1"]);
  let r405 = router.handle(Request::post("/ping"));
  assert_eq!(r405.status, 405);
  assert_eq!(r405.header_values("x-resp-order").collect::<Vec<_>>(), vec!["m2", "m1"]);
}
