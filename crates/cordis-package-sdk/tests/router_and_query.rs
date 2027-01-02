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
    fn from_request(req: &Request, _params: &Params, _state: &()) -> Result<Self, Self::Error> {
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

#[test]
fn router_multi_wildcard_matching_is_linear_and_resists_backtracking_dos() {
  let mut router = Router::new();
  router.get("/*a/*b/*c/*d/end", |_req, params| {
    Response::text(format!("{}|{}|{}|{}", params.get("a").unwrap_or(""), params.get("b").unwrap_or(""), params.get("c").unwrap_or(""), params.get("d").unwrap_or(""),))
  });

  // Valid multi-wildcard match still works.
  let hit = router.handle(Request::get("/one/two/three/end"));
  assert_eq!(hit.status, 200);
  assert_eq!(hit.body_text().unwrap(), "one/two/three|||");

  // Unmatched 64-segment path against a 4-wildcard route would take ~700k recursive calls
  // without memoization; with O(nodes * N) memoization it completes in microseconds.
  let long_unmatched = format!("/{}", (0..64).map(|i| format!("seg{i}")).collect::<Vec<_>>().join("/"));
  let start = std::time::Instant::now();
  let miss = router.handle(Request::get(long_unmatched));
  let elapsed = start.elapsed();
  assert_eq!(miss.status, 404);
  assert!(elapsed.as_millis() < 250, "4-wildcard unmatched path took unexpectedly long: {elapsed:?}");
}

#[test]
fn router_normalizes_and_percent_decodes_paths_before_matching() {
  let mut router = Router::new();
  router
    .get("/users/me", |_req, _params| Response::text("static-me"))
    .get("/users/:id", |_req, params| Response::text(format!("param:{}", params.get("id").unwrap_or(""))))
    .get("/files/*path", |_req, params| Response::text(format!("file:{}", params.get("path").unwrap_or(""))));

  // Percent-encoded characters cannot bypass static routes to hit dynamic routes.
  assert_eq!(router.handle(Request::get("/users/%6de")).body_text().unwrap(), "static-me");
  assert_eq!(router.handle(Request::get("/users/%6d%65")).body_text().unwrap(), "static-me");

  // Dot and dot-dot segments are normalized before static & dynamic matching.
  assert_eq!(router.handle(Request::get("/users/./me")).body_text().unwrap(), "static-me");
  assert_eq!(router.handle(Request::get("/users/%2e/me")).body_text().unwrap(), "static-me");
  assert_eq!(router.handle(Request::get("/users/other/../me")).body_text().unwrap(), "static-me");
  assert_eq!(router.handle(Request::get("/users/other/%2e%2e/me")).body_text().unwrap(), "static-me");
  assert_eq!(router.handle(Request::get("/files/a/../b")).body_text().unwrap(), "file:b");
  assert_eq!(router.handle(Request::get("/files/a/..")).body_text().unwrap(), "file:");

  // Dotfiles and filenames with dots still work cleanly.
  assert_eq!(router.handle(Request::get("/files/.hidden")).body_text().unwrap(), "file:.hidden");
  assert_eq!(router.handle(Request::get("/files/report.v1.pdf")).body_text().unwrap(), "file:report.v1.pdf");

  // Single-decoding: percent-encoded '%' must not be double-decoded.
  assert_eq!(router.handle(Request::get("/users/100%25")).body_text().unwrap(), "param:100%");
  assert_eq!(router.handle(Request::get("/users/%252e%252e")).body_text().unwrap(), "param:%2e%2e");

  // Root-escaping traversal, literal/encoded slashes/backslashes/NUL, and malformed percent-encoding -> 400.
  for bad in [
    "/../etc/passwd", "/files/../../etc/passwd", "/files/%2e%2e/%2e%2e/etc/passwd", "/users/a%2fb", "/users/a%2Fb", "/files/a\\b", "/files/a%20\\b", "/files/a%5cb", "/users/a%5cb", "/users/a%5Cb",
    "/users/a%00b", "/users/bad%2", "/users/bad%ZZ", "/users/bad%FF",
  ] {
    let resp = router.handle(Request::get(bad));
    assert_eq!(resp.status, 400, "path {bad:?} must be rejected with 400");
  }
}

#[test]
fn request_path_and_query_strip_fragments_on_relative_paths() {
  let r1 = Request::get("/plain#hash");
  assert_eq!((r1.path(), r1.query()), ("/plain", None));

  let r2 = Request::get("/search?q=1#section");
  assert_eq!((r2.path(), r2.query()), ("/search", Some("q=1")));

  let r3 = Request::get("/a#b?c=1");
  assert_eq!((r3.path(), r3.query()), ("/a", None));

  let mut router = Router::new();
  router.get("/users/me", |_req, _params| Response::text("ok"));
  let hit = router.handle(Request::get("/users/me#top"));
  assert_eq!((hit.status, hit.body_text().unwrap()), (200, "ok"));
}

#[test]
fn router_handle_strips_body_and_trailers_on_all_head_responses() {
  use cordis_package_sdk::wasi_http::HttpHeaders;

  let mut router = Router::new();
  router
    .middleware(|req, next| {
      if req.header_value("x-block") == Some("1") {
        return Response::forbidden("blocked by middleware");
      }
      next.run(req)
    })
    .get("/get-only", |_req, _params| {
      let mut trailers = HttpHeaders::new();
      trailers.append("x-digest", "abc");
      Response::text("get body").with_trailers(trailers)
    })
    .head("/explicit-head", |_req, _params| {
      let mut trailers = HttpHeaders::new();
      trailers.append("x-digest", "def");
      Response::text("should be stripped").header("x-head", "1").with_trailers(trailers)
    })
    .any("/any", |_req, _params| Response::text("any body"))
    .post("/post-only", |_req, _params| Response::text("posted"));

  // Explicit HEAD handler body & trailers stripped, headers preserved.
  let exp = router.handle(Request::head("/explicit-head"));
  assert_eq!((exp.status, exp.header_value("x-head"), exp.body_bytes(), exp.trailers()), (200, Some("1"), b"".as_slice(), None));

  // GET fallback body & trailers stripped.
  let fb = router.handle(Request::head("/get-only"));
  assert_eq!((fb.status, fb.body_bytes(), fb.trailers()), (200, b"".as_slice(), None));

  // `any` handler body stripped on HEAD.
  let any = router.handle(Request::head("/any"));
  assert_eq!((any.status, any.body_bytes()), (200, b"".as_slice()));

  // Middleware short-circuit body stripped on HEAD.
  let mw = router.handle(Request::head("/get-only").header("x-block", "1"));
  assert_eq!((mw.status, mw.body_bytes()), (403, b"".as_slice()));

  // 404 on HEAD has empty body.
  let r404 = router.handle(Request::head("/missing"));
  assert_eq!((r404.status, r404.body_bytes()), (404, b"".as_slice()));

  // 405 on HEAD preserves Allow header and has empty body.
  let r405 = router.handle(Request::head("/post-only"));
  assert_eq!((r405.status, r405.headers.get("allow"), r405.body_bytes()), (405, Some("POST"), b"".as_slice()));

  // 400 from path normalization on HEAD has empty body.
  let r400 = router.handle(Request::head("/../etc/passwd"));
  assert_eq!((r400.status, r400.body_bytes()), (400, b"".as_slice()));
}

#[test]
fn typed_extractors_avoid_body_cloning_and_enforce_json_limit() {
  let payload = b"zero-clone-payload-buffer".to_vec();
  let orig_ptr = payload.as_ptr() as usize;

  let mut router = Router::new();
  router
    .route_typed(Method::Post, "/raw", |body: Vec<u8>| Response::text(format!("{}", body.as_ptr() as usize)))
    .route_typed(Method::Post, "/str", |body: String| Response::text(format!("{}", body.as_ptr() as usize)))
    .route_typed(Method::Post, "/req", |req: Request| Response::text(format!("{}", req.body.as_ptr() as usize)))
    .route_typed(Method::Post, "/tuple/:id", |(params, body): (Params, Vec<u8>)| Response::text(format!("{}:{}", params.get("id").unwrap_or(""), body.as_ptr() as usize)));

  let raw_resp = router.handle(Request::post("/raw").body(payload));
  assert_eq!(raw_resp.body_text().unwrap(), format!("{orig_ptr}"));

  let s_payload = b"utf8-zero-clone-buffer".to_vec();
  let s_ptr = s_payload.as_ptr() as usize;
  let str_resp = router.handle(Request::post("/str").body(s_payload));
  assert_eq!(str_resp.body_text().unwrap(), format!("{s_ptr}"));

  let r_payload = b"req-zero-clone-buffer".to_vec();
  let r_ptr = r_payload.as_ptr() as usize;
  let req_resp = router.handle(Request::post("/req").body(r_payload));
  assert_eq!(req_resp.body_text().unwrap(), format!("{r_ptr}"));

  let t_payload = b"tuple-zero-clone-buffer".to_vec();
  let t_ptr = t_payload.as_ptr() as usize;
  let tuple_resp = router.handle(Request::post("/tuple/42").body(t_payload));
  assert_eq!(tuple_resp.body_text().unwrap(), format!("42:{t_ptr}"));

  // Direct Request::into_extract also avoids cloning.
  let direct_payload = b"direct-owned".to_vec();
  let direct_ptr = direct_payload.as_ptr() as usize;
  let extracted = Request::post("/direct").body(direct_payload).into_extract::<Vec<u8>>(Params::default()).unwrap();
  assert_eq!(extracted.as_ptr() as usize, direct_ptr);

  #[cfg(feature = "json")]
  {
    use cordis_package_sdk::wasi_http::{DEFAULT_MAX_JSON_BODY_BYTES, HttpError, Json};
    use cordis_package_sdk::{Deserialize, Serialize};

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct Item {
      n: u32,
    }

    router.route_typed(Method::Post, "/bounded-json", |Json(item): Json<Item>| Response::text(format!("{}", item.n)));
    let oversized = vec![b' '; DEFAULT_MAX_JSON_BODY_BYTES + 1];
    let resp_413 = router.handle(Request::post("/bounded-json").body(oversized));
    assert_eq!(resp_413.status, 413);
    assert!(resp_413.body_text().unwrap().contains("exceeds limit"));

    let small_req = Request::post("/bounded-json").body_json(r#"{"n":7}"#);
    assert_eq!(small_req.json_bounded::<Item>(64).unwrap(), Item { n: 7 });
    assert!(matches!(small_req.json_bounded::<Item>(2), Err(HttpError::RequestBodyTooLarge { limit: 2, .. })));
  }
}

#[test]
fn router_normalizes_paths_before_middlewares_preventing_prefix_bypass() {
  use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
  };

  let mw_hits = Arc::new(AtomicUsize::new(0));
  let mw_hits_clone = Arc::clone(&mw_hits);

  let mut router = Router::new();
  router
    .middleware(move |req, next| {
      mw_hits_clone.fetch_add(1, Ordering::Relaxed);
      if req.path().starts_with("/admin") && req.header_value("x-auth") != Some("ok") {
        return Response::forbidden(format!("denied:{}", req.path()));
      }
      next.run(req)
    })
    .get("/admin/secret", |req, _params| Response::text(format!("secret:{}:{:?}", req.path(), req.query())))
    .get("/users/:id", |req, params| Response::text(format!("{}:{}", req.path(), params.get("id").unwrap_or(""))));

  // Traversal, percent-encoding, dot, duplicate slash, and trailing slash variants must all be normalized BEFORE middleware runs.
  for bypass in ["/public/../admin/secret", "/%61dmin/secret", "/admin/%73ecret", "/./admin//secret/", "/public/%2e%2e/admin/secret?k=v#frag", "admin/secret"] {
    let blocked = router.handle(Request::get(bypass));
    assert_eq!(blocked.status, 403, "bypass {bypass:?} must be blocked by auth middleware");
    assert_eq!(blocked.body_text().unwrap(), "denied:/admin/secret", "bypass {bypass:?}");
  }

  // Authorized request preserves normalized path and query string.
  let ok = router.handle(Request::get("/public/../admin/secret?mode=full#top").header("x-auth", "ok"));
  assert_eq!((ok.status, ok.body_text().unwrap()), (200, "secret:/admin/secret:Some(\"mode=full\")"));

  // Canonical %25 is preserved in req.path() while extracted params are single-decoded (no double-decoding).
  let pct = router.handle(Request::get("/users/100%25"));
  assert_eq!((pct.status, pct.body_text().unwrap()), (200, "/users/100%25:100%"));
  let dbl = router.handle(Request::get("/users/%252e%252e"));
  assert_eq!((dbl.status, dbl.body_text().unwrap()), (200, "/users/%252e%252e:%2e%2e"));

  // Malformed, literal/encoded backslash, or root-escaping paths fail with 400 BEFORE middlewares execute.
  let before = mw_hits.load(Ordering::Relaxed);
  for bad in ["/../etc/passwd", "/users/a%2fb", "/files/a\\b", "/files/a%20\\b", "/files/a%5cb", "/files/a%5Cb", "/users/a%00b", "/users/bad%2"] {
    let resp = router.handle(Request::get(bad));
    assert_eq!(resp.status, 400, "bad path {bad:?}");
  }
  assert_eq!(mw_hits.load(Ordering::Relaxed), before, "middleware must not run on invalid paths");

  // If a middleware rewrites the path, subsequent middlewares and dispatch see the re-normalized path.
  let mut rewrite_router = Router::new();
  rewrite_router
    .middleware(|mut req, next| {
      if req.path() == "/alias" {
        req.path_with_query = String::from("/public/../admin/panel?from=alias");
      }
      next.run(req)
    })
    .middleware(|req, next| if req.path().starts_with("/admin") { Response::forbidden(req.path()) } else { next.run(req) })
    .get("/admin/panel", |_req, _params| Response::text("panel"));
  let rewritten = rewrite_router.handle(Request::get("/alias"));
  assert_eq!((rewritten.status, rewritten.body_text().unwrap()), (403, "/admin/panel"));
}

#[test]
fn postcard_extractor_enforces_1mib_body_limit() {
  use cordis_package_sdk::Deserialize;
  use cordis_package_sdk::wasi_http::{DEFAULT_MAX_POSTCARD_BODY_BYTES, Postcard};

  #[derive(Debug, Deserialize)]
  struct Blob {
    #[allow(dead_code)]
    data: Vec<u8>,
  }

  let mut router = Router::new();
  router.route_typed(Method::Post, "/pc", |Postcard(_): Postcard<Blob>| Response::text("ok"));

  let oversized = vec![0u8; DEFAULT_MAX_POSTCARD_BODY_BYTES + 1];
  let resp_413 = router.handle(Request::post("/pc").body(oversized));
  assert_eq!(resp_413.status, 413);
  assert!(resp_413.body_text().unwrap().contains("exceeds limit"));
}

#[test]
fn router_wildcard_empty_trailing_matches_when_child_nodes_exist() {
  let mut router = Router::new();
  router
    .get("/files/*path/download", |_req, params| Response::text(format!("dl:{}", params.get("path").unwrap_or(""))))
    .get("/files/*path", |_req, params| Response::text(format!("raw:{}", params.get("path").unwrap_or(""))))
    .get("/nested/*a/*b", |_req, params| Response::text(format!("{}|{}", params.get("a").unwrap_or(""), params.get("b").unwrap_or(""))))
    .get("/nested/*a/meta", |_req, params| Response::text(format!("meta:{}", params.get("a").unwrap_or(""))))
    .get("/nested/*a/*b/tail", |_req, params| Response::text(format!("tail:{}|{}", params.get("a").unwrap_or(""), params.get("b").unwrap_or(""))));

  // Empty trailing wildcard on `/files/*path` when static child `download` exists.
  assert_eq!(router.handle(Request::get("/files")).body_text().unwrap(), "raw:");
  assert_eq!(router.handle(Request::get("/files/")).body_text().unwrap(), "raw:");
  assert_eq!(router.handle(Request::get("/files/download")).body_text().unwrap(), "dl:");
  assert_eq!(router.handle(Request::get("/files/a/b/download")).body_text().unwrap(), "dl:a/b");
  assert_eq!(router.handle(Request::get("/files/a/b")).body_text().unwrap(), "raw:a/b");

  // Nested wildcards with sibling static child and trailing child nodes.
  assert_eq!(router.handle(Request::get("/nested")).body_text().unwrap(), "|");
  assert_eq!(router.handle(Request::get("/nested/")).body_text().unwrap(), "|");
  assert_eq!(router.handle(Request::get("/nested/x/meta")).body_text().unwrap(), "meta:x");
  assert_eq!(router.handle(Request::get("/nested/x/y/tail")).body_text().unwrap(), "tail:x/y|");
  let nested_hit = router.handle(Request::get("/nested/x/y"));
  assert_eq!(nested_hit.status, 200);
}

#[test]
fn typed_query_and_path_extractors_with_serde_and_400_errors() {
  use cordis_package_sdk::Deserialize;
  use cordis_package_sdk::wasi_http::{Path, Query};
  use std::collections::BTreeMap;

  #[derive(Debug, PartialEq, Eq, Deserialize)]
  #[serde(rename_all = "lowercase")]
  enum SortDir {
    Asc,
    Desc,
  }

  #[derive(Debug, PartialEq, Eq, Deserialize)]
  struct SearchQuery {
    q: String,
    page: u32,
    #[serde(default)]
    active: bool,
    sort: Option<SortDir>,
  }

  #[derive(Debug, PartialEq, Eq, Deserialize)]
  struct PostPath {
    user_id: u64,
    slug: String,
  }

  let mut router = Router::new();
  router
    .route_typed(Method::Get, "/search", |Query(q): Query<SearchQuery>| format!("{}:{}:{}:{:?}", q.q, q.page, q.active, q.sort))
    .route_typed(Method::Get, "/users/:id", |(Path(id), Query(map)): (Path<u64>, Query<BTreeMap<String, String>>)| format!("{id}:{}", map.get("tab").map(String::as_str).unwrap_or("none")))
    .route_typed(Method::Get, "/posts/:user_id/:slug", |Path(p): Path<PostPath>| format!("{}:{}", p.user_id, p.slug))
    .route_typed(Method::Get, "/tuple/:a/:b", |Path((a, b)): Path<(i32, bool)>| format!("{a}:{b}"))
    .route_typed(Method::Get, "/unit", |Query(()): Query<()>| "empty-ok");

  // Query struct with percent-decoding, '+' as space, bool, enum, and Option.
  let ok_q = router.handle(Request::get("/search?q=hello+world&page=3&active=true&sort=desc"));
  assert_eq!((ok_q.status, ok_q.body_text().unwrap()), (200, "hello world:3:true:Some(Desc)"));

  // Optional & default fields omitted.
  let opt_q = router.handle(Request::get("/search?q=rust%20sdk&page=1"));
  assert_eq!((opt_q.status, opt_q.body_text().unwrap()), (200, "rust sdk:1:false:None"));

  // Missing required query field -> 400 with clear message.
  let miss_q = router.handle(Request::get("/search?q=rust"));
  assert_eq!(miss_q.status, 400);
  assert!(miss_q.body_text().unwrap().contains("missing field `page`"));

  // Invalid numeric query value -> 400 with clear message.
  let bad_q = router.handle(Request::get("/search?q=rust&page=abc"));
  assert_eq!(bad_q.status, 400);
  assert!(bad_q.body_text().unwrap().contains("invalid query parameters"));

  // Invalid enum query value -> 400.
  let bad_enum = router.handle(Request::get("/search?q=rust&page=1&sort=sideways"));
  assert_eq!(bad_enum.status, 400);

  // Tuple composition of Path<u64> + Query<BTreeMap<..>>.
  let user_ok = router.handle(Request::get("/users/42?tab=profile"));
  assert_eq!((user_ok.status, user_ok.body_text().unwrap()), (200, "42:profile"));
  let user_bad = router.handle(Request::get("/users/not-a-number?tab=profile"));
  assert_eq!(user_bad.status, 400);
  assert!(user_bad.body_text().unwrap().contains("invalid path parameters"));

  // Struct Path<PostPath> and tuple Path<(i32, bool)>.
  let post_ok = router.handle(Request::get("/posts/7/hello%20world"));
  assert_eq!((post_ok.status, post_ok.body_text().unwrap()), (200, "7:hello world"));
  let post_bad = router.handle(Request::get("/posts/nope/slug"));
  assert_eq!(post_bad.status, 400);

  let tuple_ok = router.handle(Request::get("/tuple/-5/true"));
  assert_eq!((tuple_ok.status, tuple_ok.body_text().unwrap()), (200, "-5:true"));
  let tuple_bad = router.handle(Request::get("/tuple/-5/maybe"));
  assert_eq!(tuple_bad.status, 400);

  // Query<()> succeeds on empty query and fails with 400 on non-empty query.
  assert_eq!(router.handle(Request::get("/unit")).status, 200);
  assert_eq!(router.handle(Request::get("/unit?x=1")).status, 400);
}

#[test]
fn router_preserves_encoded_delimiters_in_path_with_query() {
  use cordis_package_sdk::wasi_http::{Path, Query};
  use std::collections::BTreeMap;

  // 1. %3F / %3f must NOT inject query parameters into Query or truncate path.
  let mut query_router = Router::new();
  query_router
    .route_typed(Method::Get, "/users/:id", |(req, Path(id), Query(q)): (Request, Path<String>, Query<BTreeMap<String, String>>)| {
      format!("{}|{}|role={}", req.path(), id, q.get("role").map_or("none", String::as_str))
    })
    .get("/users/alice", |_req, _params| Response::text("static-alice"));

  let q_upper = query_router.handle(Request::get("/users/alice%3Frole=admin"));
  assert_eq!((q_upper.status, q_upper.body_text().unwrap()), (200, "/users/alice%3Frole=admin|alice?role=admin|role=none"));

  let q_lower = query_router.handle(Request::get("/users/alice%3frole=admin?role=user"));
  assert_eq!((q_lower.status, q_lower.body_text().unwrap()), (200, "/users/alice%3Frole=admin|alice?role=admin|role=user"));

  // 2. %23 must NOT truncate path or route /admin%23public to /admin.
  let mut frag_router = Router::new();
  frag_router.get("/admin", |_req, _params| Response::text("admin-only"));
  assert_eq!(frag_router.handle(Request::get("/admin%23public")).status, 404);

  let mut frag_param_router = Router::new();
  frag_param_router.get("/admin", |_req, _params| Response::text("admin-only")).get("/:slug", |req, params| Response::text(format!("{}|{}", req.path(), params.get("slug").unwrap_or(""))));
  let frag_hit = frag_param_router.handle(Request::get("/admin%23public"));
  assert_eq!((frag_hit.status, frag_hit.body_text().unwrap()), (200, "/admin%23public|admin#public"));

  // 3 & 4. Re-normalization after middleware path rewrite must NOT double-decode %252e%252e
  //        (ACL bypass) and must NOT return 400 Bad Request on valid /api/items/100%25 literals.
  let mut mw_router = Router::new();
  mw_router
    .middleware(|mut req, next| {
      if let Some(stripped) = req.path_with_query.strip_prefix("/api") {
        req.path_with_query = String::from(stripped);
      }
      next.run(req)
    })
    .middleware(|req, next| if req.path().starts_with("/admin") { Response::forbidden("acl-denied") } else { next.run(req) })
    .get("/admin", |_req, _params| Response::text("secret-admin"))
    .get("/public/:seg/admin", |req, params| Response::text(format!("{}|{}", req.path(), params.get("seg").unwrap_or(""))))
    .get("/items/:id", |req, params| Response::text(format!("{}|{}", req.path(), params.get("id").unwrap_or(""))));

  let dbl = mw_router.handle(Request::get("/api/public/%252e%252e/admin"));
  assert_eq!((dbl.status, dbl.body_text().unwrap()), (200, "/public/%252e%252e/admin|%2e%2e"));

  let pct = mw_router.handle(Request::get("/api/items/100%25"));
  assert_eq!((pct.status, pct.body_text().unwrap()), (200, "/items/100%25|100%"));
}

#[test]
fn router_canonical_percent_encoding_acceptance_and_static_patterns() {
  // 1. Encoded '?' and '&' in path parameter must not alter req.query_param("role").
  let mut router = Router::new();
  router
    .get("/users/:id", |req, params| Response::text(format!("{}|{}|role={}", req.path(), params.get("id").unwrap_or(""), req.query_param("role").as_deref().unwrap_or("none"))))
    .get("/items/100%", |req, _params| Response::text(format!("static-pct:{}", req.path())))
    .get("/items/a?b", |req, _params| Response::text(format!("static-q:{}|k={}", req.path(), req.query_param("k").as_deref().unwrap_or("none"))))
    .get("/items/tag#1", |req, _params| Response::text(format!("static-hash:{}|view={}", req.path(), req.query_param("view").as_deref().unwrap_or("none"))))
    .get("/items/100%/:id", |req, params| Response::text(format!("dyn-pct:{}|{}", req.path(), params.get("id").unwrap_or(""))))
    .get("/tag#1/:id", |req, params| Response::text(format!("dyn-hash:{}|{}", req.path(), params.get("id").unwrap_or(""))));

  let q_smuggle = router.handle(Request::get("/users/alice%3frole=admin%26x=1?role=user"));
  assert_eq!((q_smuggle.status, q_smuggle.body_text().unwrap()), (200, "/users/alice%3Frole=admin&x=1|alice?role=admin&x=1|role=user"));

  let frag_smuggle = router.handle(Request::get("/users/alice%23frag?role=user"));
  assert_eq!((frag_smuggle.status, frag_smuggle.body_text().unwrap()), (200, "/users/alice%23frag|alice#frag|role=user"));

  // 2. Canonicalized static route patterns and dynamic static literals match O(1) / trie lookups.
  let static_pct = router.handle(Request::get("/items/100%25"));
  assert_eq!((static_pct.status, static_pct.body_text().unwrap()), (200, "static-pct:/items/100%25"));

  let static_q = router.handle(Request::get("/items/a%3fb?k=v"));
  assert_eq!((static_q.status, static_q.body_text().unwrap()), (200, "static-q:/items/a%3Fb|k=v"));

  let static_hash = router.handle(Request::get("/items/tag%231?view=full"));
  assert_eq!((static_hash.status, static_hash.body_text().unwrap()), (200, "static-hash:/items/tag%231|view=full"));

  let dyn_pct = router.handle(Request::get("/items/100%25/42"));
  assert_eq!((dyn_pct.status, dyn_pct.body_text().unwrap()), (200, "dyn-pct:/items/100%25/42|42"));

  let dyn_hash = router.handle(Request::get("/tag%231/abc%3Fx=1"));
  assert_eq!((dyn_hash.status, dyn_hash.body_text().unwrap()), (200, "dyn-hash:/tag%231/abc%3Fx=1|abc?x=1"));

  // 3. Middleware stripping /v1 stays idempotent for %252e%252e and 100%25.
  let mut v1_router = Router::new();
  v1_router
    .middleware(|mut req, next| {
      if let Some(stripped) = req.path_with_query.strip_prefix("/v1") {
        req.path_with_query = String::from(stripped);
      }
      next.run(req)
    })
    .middleware(|req, next| if req.path().starts_with("/admin") { Response::forbidden("denied") } else { next.run(req) })
    .get("/admin", |_req, _params| Response::text("secret-admin"))
    .get("/public/:seg/admin", |req, params| Response::text(format!("{}|{}", req.path(), params.get("seg").unwrap_or(""))))
    .get("/items/:id", |req, params| Response::text(format!("{}|{}", req.path(), params.get("id").unwrap_or(""))));

  let v1_dbl = v1_router.handle(Request::get("/v1/public/%252e%252e/admin"));
  assert_eq!((v1_dbl.status, v1_dbl.body_text().unwrap()), (200, "/public/%252e%252e/admin|%2e%2e"));

  let v1_pct = v1_router.handle(Request::get("/v1/items/100%25"));
  assert_eq!((v1_pct.status, v1_pct.body_text().unwrap()), (200, "/items/100%25|100%"));

  // 4. Normalized requests remain compatible with http::Request conversion.
  #[cfg(feature = "http")]
  {
    let mut interop_router = Router::new();
    interop_router.get("/users/:id", |req, params| {
      let http_req = http::Request::try_from(req).expect("canonical path_with_query must parse as http::Uri");
      Response::text(format!("{}|{}", http_req.uri(), params.get("id").unwrap_or("")))
    });
    for (input, expected) in [
      ("/users/alice%3frole=admin%26x=1?role=user", "/users/alice%3Frole=admin&x=1?role=user|alice?role=admin&x=1"),
      ("/users/alice%23frag?role=user", "/users/alice%23frag?role=user|alice#frag"),
      ("/users/100%25", "/users/100%25|100%"),
    ] {
      let resp = interop_router.handle(Request::get(input));
      assert_eq!((resp.status, resp.body_text().unwrap()), (200, expected), "http interop for {input:?}");
    }
  }
}

#[test]
fn extensions_map_operations_clone_eq_and_map_body() {
  use cordis_package_sdk::wasi_http::Extensions;

  #[derive(Debug, Clone, PartialEq, Eq)]
  struct UserId(u64);
  #[derive(Debug, Clone, PartialEq, Eq)]
  struct Role(String);

  let mut ext = Extensions::new();
  assert!(ext.is_empty());
  assert_eq!(ext.len(), 0);
  assert!(!ext.contains::<UserId>());
  assert_eq!(ext.get::<UserId>(), None);
  assert!(ext.remove::<UserId>().is_none());

  assert!(ext.insert(UserId(10)).is_none());
  assert!(ext.insert(Role(String::from("admin"))).is_none());
  assert!(!ext.is_empty());
  assert_eq!(ext.len(), 2);
  assert!(ext.contains::<UserId>());
  assert_eq!(ext.get::<UserId>(), Some(&UserId(10)));
  assert_eq!(ext.get::<Role>(), Some(&Role(String::from("admin"))));

  // Overwriting returns previous value.
  let prev = ext.insert(UserId(42)).expect("previous UserId");
  assert_eq!(*prev, UserId(10));
  assert_eq!(ext.get::<UserId>(), Some(&UserId(42)));
  assert_eq!(ext.len(), 2);

  // Cloning shares Rc handles in O(1) without affecting mutations on the original.
  let cloned = ext.clone();
  assert_eq!(cloned.get::<UserId>(), Some(&UserId(42)));
  let removed = ext.remove::<UserId>().expect("removed UserId");
  assert_eq!(*removed, UserId(42));
  assert!(!ext.contains::<UserId>());
  assert_eq!(ext.len(), 1);
  assert_eq!(cloned.get::<UserId>(), Some(&UserId(42)));

  // Debug formatting succeeds.
  assert!(format!("{ext:?}").contains("Extensions"));

  // Clear empties the map.
  ext.clear();
  assert!(ext.is_empty());
  assert_eq!(ext.len(), 0);
  assert_eq!(ext.get::<Role>(), None);

  // Request PartialEq/Eq compares HTTP wire fields only, ignoring extensions.
  let mut r1 = Request::get("/items").header("x-k", "v");
  let r2 = Request::get("/items").header("x-k", "v");
  r1.extensions_mut().insert(UserId(7));
  assert_eq!(r1, r2);

  // Request::map_body preserves extensions.
  let mapped = r1.map_body(|b| b.len());
  assert_eq!(mapped.body, 0);
  assert_eq!(mapped.extensions().get::<UserId>(), Some(&UserId(7)));
}

#[test]
fn router_with_state_from_ref_and_middleware_next_state() {
  use cordis_package_sdk::wasi_http::{FromRef, State};

  #[derive(Clone)]
  struct DbConfig {
    bucket: String,
  }

  #[derive(Clone)]
  struct AuthConfig {
    secret: String,
  }

  #[derive(Clone)]
  struct AppState {
    db: DbConfig,
    auth: AuthConfig,
  }

  impl FromRef<AppState> for DbConfig {
    fn from_ref(input: &AppState) -> Self {
      input.db.clone()
    }
  }

  impl FromRef<AppState> for AuthConfig {
    fn from_ref(input: &AppState) -> Self {
      input.auth.clone()
    }
  }

  let state = AppState { db: DbConfig { bucket: String::from("users-kv") }, auth: AuthConfig { secret: String::from("s3cr3t") } };
  let mut router = Router::with_state(state);
  assert_eq!(router.state().db.bucket, "users-kv");

  router
    .middleware(|req, next| {
      if req.path().starts_with("/private") && req.header_value("x-api-key") != Some(next.state().auth.secret.as_str()) {
        return Response::unauthorized("bad api key");
      }
      next.run(req)
    })
    .route_typed(Method::Get, "/full", |State(app): State<AppState>| format!("{}:{}", app.db.bucket, app.auth.secret))
    .route_typed(Method::Get, "/private/bucket", |mut db: State<DbConfig>| {
      db.bucket.push_str(":ro");
      db.bucket.clone()
    });

  let full = router.handle(Request::get("/full"));
  assert_eq!((full.status, full.body_text().unwrap()), (200, "users-kv:s3cr3t"));

  let denied = router.handle(Request::get("/private/bucket"));
  assert_eq!((denied.status, denied.body_text().unwrap()), (401, "bad api key"));

  let ok = router.handle(Request::get("/private/bucket").header("x-api-key", "s3cr3t"));
  assert_eq!((ok.status, ok.body_text().unwrap()), (200, "users-kv:ro"));
}

#[test]
fn request_extensions_extractor_option_overwrite_remove_and_missing_500() {
  use cordis_package_sdk::wasi_http::Extension;

  #[derive(Debug, Clone, PartialEq, Eq)]
  struct AuthUser {
    name: String,
  }

  #[derive(Debug, Clone, PartialEq, Eq)]
  struct TraceId(u64);

  let mut router = Router::new();
  router
    .middleware(|mut req, next| {
      req.extensions_mut().insert(TraceId(1));
      if let Some(user) = req.header_value("x-user").map(String::from) {
        req.extensions_mut().insert(AuthUser { name: user });
      }
      next.run(req)
    })
    .middleware(|mut req, next| {
      if req.header_value("x-override-trace") == Some("1") {
        let prev = req.extensions_mut().insert(TraceId(99)).expect("previous TraceId");
        assert_eq!(*prev, TraceId(1));
      }
      if req.header_value("x-drop-user") == Some("1") {
        let removed = req.extensions_mut().remove::<AuthUser>().expect("AuthUser to remove");
        assert_eq!(removed.name, "alice");
      }
      next.run(req)
    })
    .route_typed(Method::Get, "/protected", |(mut user, trace): (Extension<AuthUser>, Extension<TraceId>)| {
      user.name.push('!');
      format!("{}:{}", user.name, (*trace).0)
    })
    .route_typed(Method::Get, "/optional", |opt: Option<Extension<AuthUser>>| match opt {
      Some(Extension(u)) => format!("user:{}", u.name),
      None => String::from("anon"),
    });

  let ok = router.handle(Request::get("/protected").header("x-user", "alice"));
  assert_eq!((ok.status, ok.body_text().unwrap()), (200, "alice!:1"));

  let overwritten = router.handle(Request::get("/protected").header("x-user", "alice").header("x-override-trace", "1"));
  assert_eq!((overwritten.status, overwritten.body_text().unwrap()), (200, "alice!:99"));

  // Missing required extension returns HTTP 500 instead of panicking.
  let missing = router.handle(Request::get("/protected"));
  assert_eq!(missing.status, 500);
  assert!(missing.body_text().unwrap().contains("missing request extension"));

  // Removed extension in middleware also triggers HTTP 500 for required Extension<T>.
  let dropped = router.handle(Request::get("/protected").header("x-user", "alice").header("x-drop-user", "1"));
  assert_eq!(dropped.status, 500);

  // Optional extension yields None when absent or removed.
  assert_eq!(router.handle(Request::get("/optional")).body_text().unwrap(), "anon");
  assert_eq!(router.handle(Request::get("/optional").header("x-user", "bob")).body_text().unwrap(), "user:bob");
  assert_eq!(router.handle(Request::get("/optional").header("x-user", "alice").header("x-drop-user", "1")).body_text().unwrap(), "anon");
}

#[test]
fn from_request_six_tuple_composition_and_http_interop() {
  use cordis_package_sdk::Deserialize;
  use cordis_package_sdk::wasi_http::{Extension, Path, Query, State};

  #[derive(Clone)]
  struct Env(&'static str);

  #[derive(Clone)]
  struct Actor(String);

  #[derive(Deserialize)]
  struct Q {
    mode: String,
  }

  let mut router = Router::with_state(Env("prod"));
  router
    .middleware(|mut req, next| {
      req.extensions_mut().insert(Actor(String::from("svc")));
      next.run(req)
    })
    .route_typed(Method::Post, "/items/:id", |(State(env), Extension(actor), Path(id), Query(q), params, body): (State<Env>, Extension<Actor>, Path<u64>, Query<Q>, Params, String)| {
      format!("{}|{}|{id}|{}|{}|{}", env.0, actor.0, q.mode, params.get("id").unwrap_or(""), body.as_ptr() as usize)
    });

  let payload = b"six-tuple-body".to_vec();
  let ptr = payload.as_ptr() as usize;
  let resp = router.handle(Request::post("/items/42?mode=fast").body(payload));
  assert_eq!((resp.status, resp.body_text().unwrap()), (200, format!("prod|svc|42|fast|42|{ptr}").as_str()));

  #[cfg(feature = "http")]
  {
    let std_req = http::Request::builder().method("GET").uri("https://example.com/hello?a=1").header("x-test", "1").body(b"hi".to_vec()).unwrap();
    let mut sdk_req = Request::try_from(std_req).unwrap();
    assert!(sdk_req.extensions().is_empty());
    sdk_req.extensions_mut().insert(Actor(String::from("interop")));
    assert_eq!(sdk_req.extensions().get::<Actor>().map(|a| a.0.as_str()), Some("interop"));
    let back = http::Request::try_from(sdk_req).unwrap();
    assert_eq!(back.uri(), "https://example.com/hello?a=1");
    assert_eq!(back.body(), b"hi");
  }
}

#[test]
fn router_nest_merge_prefix_middleware_and_custom_fallback() {
  let mut v1 = Router::with_state(String::from("app"));
  v1.middleware(|req, next| next.run(req).header("x-v1", "1"))
    .get("/", |_req, _params| Response::text("v1-root"))
    .get("/users/:id", |_req, params| Response::text(format!("u:{}", params.get("id").unwrap_or(""))))
    .fallback_with_state(|req, state| Response::not_found(format!("v1-404:{state}:{}", req.path())));

  let mut admin = Router::with_state(String::from("app"));
  admin.get("/health", |_req, _params| Response::text("admin-ok"));

  let mut root = Router::with_state(String::from("app"));
  root
    .middleware(|req, next| next.run(req).header("x-root", "1"))
    .middleware_for("/api", |req, next| next.run(req).header("x-api", "1"))
    .get("/ping", |_req, _params| Response::text("pong"))
    .nest("/api/v1", v1)
    .merge(admin)
    .fallback(|req| Response::not_found(format!("root-404:{}", req.path())));

  // Nested static root + dynamic route + scoped middleware chain.
  let r_v1_root = root.handle(Request::get("/api/v1"));
  assert_eq!((r_v1_root.status, r_v1_root.body_text().unwrap()), (200, "v1-root"));
  assert_eq!(r_v1_root.headers.get("x-root"), Some("1"));
  assert_eq!(r_v1_root.headers.get("x-api"), Some("1"));
  assert_eq!(r_v1_root.headers.get("x-v1"), Some("1"));

  let r_user = root.handle(Request::get("/api/v1/users/42"));
  assert_eq!((r_user.status, r_user.body_text().unwrap()), (200, "u:42"));
  assert_eq!(r_user.headers.get("x-v1"), Some("1"));

  // Segment-boundary check: `/apiv2` must NOT trigger `/api` middleware.
  let r_apiv2 = root.handle(Request::get("/apiv2"));
  assert_eq!((r_apiv2.status, r_apiv2.body_text().unwrap()), (404, "root-404:/apiv2"));
  assert_eq!(r_apiv2.headers.get("x-root"), Some("1"));
  assert_eq!(r_apiv2.headers.get("x-api"), None);
  assert_eq!(r_apiv2.headers.get("x-v1"), None);

  // Merged root route works without `/api` middleware.
  let r_admin = root.handle(Request::get("/health"));
  assert_eq!((r_admin.status, r_admin.body_text().unwrap()), (200, "admin-ok"));
  assert_eq!(r_admin.headers.get("x-api"), None);

  // Sub-router scoped fallback wins for `/api/v1/*` 404s, runs inside middlewares, and strips body on HEAD.
  let r_v1_404 = root.handle(Request::get("/api/v1/unknown"));
  assert_eq!((r_v1_404.status, r_v1_404.body_text().unwrap()), (404, "v1-404:app:/api/v1/unknown"));
  assert_eq!(r_v1_404.headers.get("x-v1"), Some("1"));

  let r_v1_head_404 = root.handle(Request::head("/api/v1/unknown"));
  assert_eq!((r_v1_head_404.status, r_v1_head_404.body_bytes()), (404, b"".as_slice()));

  // 405 Method Not Allowed must NOT invoke custom fallback.
  let r_405 = root.handle(Request::post("/api/v1/users/42"));
  assert_eq!(r_405.status, 405);
  assert_eq!(r_405.headers.get("allow"), Some("GET, HEAD"));

  // Path rewrite in earlier middleware affects downstream `middleware_for`.
  let mut rw = Router::new();
  rw.middleware(|mut req, next| {
    if req.path() == "/legacy" {
      req.path_with_query = String::from("/api/new");
    }
    next.run(req)
  })
  .middleware_for("/api", |req, next| next.run(req).header("x-rewritten-api", "yes"))
  .get("/api/new", |_req, _params| Response::text("new-ok"));
  let r_rw = rw.handle(Request::get("/legacy"));
  assert_eq!((r_rw.status, r_rw.body_text().unwrap(), r_rw.headers.get("x-rewritten-api")), (200, "new-ok", Some("yes")));

  // Dynamic nest prefix propagates prefix param names to nested static and dynamic routes.
  let mut tenant_sub = Router::new();
  tenant_sub
    .get("/info", |_req, params| Response::text(format!("t={}", params.get("tid").unwrap_or(""))))
    .get("/docs/:doc", |_req, params| Response::text(format!("t={},d={}", params.get("tid").unwrap_or(""), params.get("doc").unwrap_or(""))));
  let mut dyn_root = Router::new();
  dyn_root.nest("/tenants/:tid", tenant_sub);
  assert_eq!(dyn_root.handle(Request::get("/tenants/acme/info")).body_text().unwrap(), "t=acme");
  assert_eq!(dyn_root.handle(Request::get("/tenants/acme/docs/readme")).body_text().unwrap(), "t=acme,d=readme");
}

#[test]
fn router_dynamic_nest_scopes_middlewares_fallbacks_and_avoids_double_encoding() {
  // Nested sub-router under `/users/:id` with its own middleware, scoped middleware, static/dynamic routes, and fallback.
  let mut posts_sub = Router::with_state(String::from("st"));
  posts_sub
    .middleware(|req, next| next.run(req).header("x-posts-mw", "1"))
    .get("/:post_id", |_req, params| Response::text(format!("u={},p={}", params.get("id").unwrap_or(""), params.get("post_id").unwrap_or(""))))
    .fallback(|req| Response::not_found(format!("posts-404:{}", req.path())));

  let mut user_sub = Router::with_state(String::from("st"));
  user_sub
    .middleware(|req, next| next.run(req).header("x-user-mw", "1"))
    .middleware_for("/100%", |req, next| next.run(req).header("x-pct-mw", "1"))
    .get("/", |_req, params| Response::text(format!("user-root:{}", params.get("id").unwrap_or(""))))
    .get("/100%", |req, params| Response::text(format!("pct:{}|{}", params.get("id").unwrap_or(""), req.path())))
    .get("/a?b", |req, params| Response::text(format!("q:{}|k={}", params.get("id").unwrap_or(""), req.query_param("k").as_deref().unwrap_or("none"))))
    .get("/tag#1", |_req, params| Response::text(format!("hash:{}", params.get("id").unwrap_or(""))))
    .nest("/posts", posts_sub)
    .fallback_with_state(|req, state| Response::not_found(format!("user-404:{state}:{}", req.path())));

  let mut me_sub = Router::with_state(String::from("st"));
  me_sub.fallback(|req| Response::not_found(format!("me-404:{}", req.path())));

  let mut files_sub = Router::with_state(String::from("st"));
  files_sub
    .middleware(|req, next| next.run(req).header("x-files-mw", "1"))
    .get("/meta", |_req, params| Response::text(format!("meta:{}", params.get("rest").unwrap_or(""))))
    .fallback(|req| Response::not_found(format!("files-404:{}", req.path())));

  let mut pct_prefix_sub = Router::with_state(String::from("st"));
  pct_prefix_sub
    .middleware(|req, next| next.run(req).header("x-pct-prefix-mw", "1"))
    .get("/info", |_req, params| Response::text(format!("pct-prefix:{}", params.get("id").unwrap_or(""))))
    .fallback(|req| Response::not_found(format!("pct-prefix-404:{}", req.path())));

  let mut root = Router::with_state(String::from("st"));
  root
    .middleware(|req, next| next.run(req).header("x-root-mw", "1"))
    .middleware_for("/tenants/:tid", |req, next| next.run(req).header("x-tenant-mw", "1"))
    .get("/health", |_req, _params| Response::text("ok"))
    .get("/tenants/:tid/ping", |_req, params| Response::text(format!("ping:{}", params.get("tid").unwrap_or(""))))
    .nest("/users/:id", user_sub)
    .nest("/users/me", me_sub)
    .nest("/files/*rest", files_sub)
    .nest("/100%/:id", pct_prefix_sub)
    .fallback(|req| Response::not_found(format!("root-404:{}", req.path())));

  // 1. Sibling and outer routes must NOT receive nested dynamic middlewares or fallbacks.
  let health = root.handle(Request::get("/health"));
  assert_eq!((health.status, health.body_text().unwrap()), (200, "ok"));
  assert_eq!(health.headers.get("x-root-mw"), Some("1"));
  assert_eq!(health.headers.get("x-user-mw"), None);
  assert_eq!(health.headers.get("x-posts-mw"), None);
  assert_eq!(health.headers.get("x-files-mw"), None);
  assert_eq!(health.headers.get("x-tenant-mw"), None);

  let root_404 = root.handle(Request::get("/unknown"));
  assert_eq!((root_404.status, root_404.body_text().unwrap()), (404, "root-404:/unknown"));
  assert_eq!(root_404.headers.get("x-user-mw"), None);

  // `/users` lacks the `:id` segment, so `/users/:id` middleware & fallback must NOT run.
  let users_bare = root.handle(Request::get("/users"));
  assert_eq!((users_bare.status, users_bare.body_text().unwrap()), (404, "root-404:/users"));
  assert_eq!(users_bare.headers.get("x-user-mw"), None);

  // 2. Dynamic prefix `/users/:id` matches root, nested routes, and scoped fallback with middleware preserved.
  let u_root = root.handle(Request::get("/users/42"));
  assert_eq!((u_root.status, u_root.body_text().unwrap()), (200, "user-root:42"));
  assert_eq!(u_root.headers.get("x-root-mw"), Some("1"));
  assert_eq!(u_root.headers.get("x-user-mw"), Some("1"));
  assert_eq!(u_root.headers.get("x-posts-mw"), None);

  let u_404 = root.handle(Request::get("/users/42/nope"));
  assert_eq!((u_404.status, u_404.body_text().unwrap()), (404, "user-404:st:/users/42/nope"));
  assert_eq!(u_404.headers.get("x-user-mw"), Some("1"));
  assert_eq!(u_404.headers.get("x-posts-mw"), None);

  // Multi-level nesting: `/users/:id/posts/:post_id` and its deeper fallback.
  let post_hit = root.handle(Request::get("/users/42/posts/99"));
  assert_eq!((post_hit.status, post_hit.body_text().unwrap()), (200, "u=42,p=99"));
  assert_eq!(post_hit.headers.get("x-user-mw"), Some("1"));
  assert_eq!(post_hit.headers.get("x-posts-mw"), Some("1"));

  let post_404 = root.handle(Request::get("/users/42/posts/99/extra"));
  assert_eq!((post_404.status, post_404.body_text().unwrap()), (404, "posts-404:/users/42/posts/99/extra"));
  assert_eq!(post_404.headers.get("x-user-mw"), Some("1"));
  assert_eq!(post_404.headers.get("x-posts-mw"), Some("1"));

  // Static `/users/me` fallback has higher specificity than dynamic `/users/:id` fallback.
  let me_404 = root.handle(Request::get("/users/me/unknown"));
  assert_eq!((me_404.status, me_404.body_text().unwrap()), (404, "me-404:/users/me/unknown"));

  // 405 takes precedence over nested fallback.
  let r405 = root.handle(Request::post("/users/42/posts/99"));
  assert_eq!((r405.status, r405.headers.get("allow")), (405, Some("GET, HEAD")));

  // 3. No double-encoding for static routes (`%`, `?`, `#`), `middleware_for`, or dynamic prefix itself.
  let pct = root.handle(Request::get("/users/42/100%25"));
  assert_eq!((pct.status, pct.body_text().unwrap()), (200, "pct:42|/users/42/100%25"));
  assert_eq!(pct.headers.get("x-user-mw"), Some("1"));
  assert_eq!(pct.headers.get("x-pct-mw"), Some("1"));

  let q = root.handle(Request::get("/users/42/a%3Fb?k=v"));
  assert_eq!((q.status, q.body_text().unwrap()), (200, "q:42|k=v"));
  assert_eq!(q.headers.get("x-pct-mw"), None);

  let hash = root.handle(Request::get("/users/42/tag%231"));
  assert_eq!((hash.status, hash.body_text().unwrap()), (200, "hash:42"));

  let pct_pre = root.handle(Request::get("/100%25/7/info"));
  assert_eq!((pct_pre.status, pct_pre.body_text().unwrap()), (200, "pct-prefix:7"));
  assert_eq!(pct_pre.headers.get("x-pct-prefix-mw"), Some("1"));

  let pct_pre_404 = root.handle(Request::get("/100%25/7/missing"));
  assert_eq!((pct_pre_404.status, pct_pre_404.body_text().unwrap()), (404, "pct-prefix-404:/100%25/7/missing"));
  assert_eq!(pct_pre_404.headers.get("x-pct-prefix-mw"), Some("1"));

  // 4. Wildcard dynamic prefix scopes routes, middlewares, and fallbacks.
  let file_meta = root.handle(Request::get("/files/a/b/meta"));
  assert_eq!((file_meta.status, file_meta.body_text().unwrap()), (200, "meta:a/b"));
  assert_eq!(file_meta.headers.get("x-files-mw"), Some("1"));

  let file_404 = root.handle(Request::get("/files/a/b/other"));
  assert_eq!((file_404.status, file_404.body_text().unwrap()), (404, "files-404:/files/a/b/other"));
  assert_eq!(file_404.headers.get("x-files-mw"), Some("1"));

  // 5. Direct `middleware_for` with dynamic prefix.
  let t_hit = root.handle(Request::get("/tenants/acme/ping"));
  assert_eq!((t_hit.status, t_hit.body_text().unwrap(), t_hit.headers.get("x-tenant-mw")), (200, "ping:acme", Some("1")));
  let t_miss = root.handle(Request::get("/tenants"));
  assert_eq!((t_miss.status, t_miss.headers.get("x-tenant-mw")), (404, None));
}

#[test]
fn router_head_runs_middlewares_before_dispatch_and_handles_method_rewrites() {
  use cordis_package_sdk::wasi_http::HttpHeaders;
  use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
  };

  let handler_hits = Arc::new(AtomicUsize::new(0));
  let handler_hits_clone = Arc::clone(&handler_hits);

  let mut sub = Router::new();
  sub
    .middleware(|req, next| {
      let method_seen = req.method().as_str().to_string();
      next.run(req).header("x-sub-mw", method_seen)
    })
    .get("/doc", move |_req, params| {
      handler_hits_clone.fetch_add(1, Ordering::Relaxed);
      let mut trailers = HttpHeaders::new();
      trailers.append("x-trail", "t");
      Response::text(format!("doc-body-for-{}", params.get("id").unwrap_or(""))).with_trailers(trailers)
    })
    .fallback(|_req| Response::not_found("sub-missing"));

  let mut router = Router::new();
  router
    .middleware(|mut req, next| {
      if req.header_value("x-deny") == Some("1") {
        return Response::unauthorized("denied-in-mw");
      }
      if req.header_value("x-override-head") == Some("1") {
        req.method = Method::Head;
      }
      let resp = next.run(req);
      let len = resp.body_bytes().len().to_string();
      resp.header("x-outer-mw", "ran").header("content-length", len)
    })
    .nest("/items/:id", sub);

  // 1. HEAD runs outer + nested dynamic middleware BEFORE GET fallback; middleware sees body len, final response strips body & trailers.
  let head_ok = router.handle(Request::head("/items/9/doc"));
  assert_eq!(head_ok.status, 200);
  assert_eq!(head_ok.headers.get("x-outer-mw"), Some("ran"));
  assert_eq!(head_ok.headers.get("x-sub-mw"), Some("HEAD"));
  assert_eq!(head_ok.headers.get("content-length"), Some("14")); // "doc-body-for-9".len()
  assert!(head_ok.body_bytes().is_empty());
  assert_eq!(head_ok.trailers(), None);
  assert_eq!(handler_hits.load(Ordering::Relaxed), 1);

  // 2. Middleware short-circuit on HEAD prevents GET handler from executing at all.
  let head_denied = router.handle(Request::head("/items/9/doc").header("x-deny", "1"));
  assert_eq!(head_denied.status, 401);
  assert!(head_denied.body_bytes().is_empty());
  assert_eq!(handler_hits.load(Ordering::Relaxed), 1);

  // 3. HEAD 404 runs middlewares before scoped fallback and strips body.
  let head_404 = router.handle(Request::head("/items/9/missing"));
  assert_eq!(head_404.status, 404);
  assert_eq!(head_404.headers.get("x-outer-mw"), Some("ran"));
  assert_eq!(head_404.headers.get("x-sub-mw"), Some("HEAD"));
  assert!(head_404.body_bytes().is_empty());

  // 4. Middleware rewriting GET -> HEAD still dispatches HEAD/GET fallback and strips body & trailers.
  let rewritten = router.handle(Request::get("/items/9/doc").header("x-override-head", "1"));
  assert_eq!(rewritten.status, 200);
  assert_eq!(rewritten.headers.get("x-sub-mw"), Some("HEAD"));
  assert_eq!(rewritten.headers.get("content-length"), Some("14"));
  assert!(rewritten.body_bytes().is_empty());
  assert_eq!(rewritten.trailers(), None);
}

#[test]
fn axum_style_multi_argument_handler_extractors() {
  use cordis_package_sdk::Deserialize;
  use cordis_package_sdk::wasi_http::{Extension, ExtractError, FromRef, FromRequest, Handler, Headers, HttpHeaders, Path, Postcard, Query, State};

  #[derive(Clone)]
  struct AppState {
    prefix: String,
  }

  impl FromRef<AppState> for String {
    fn from_ref(input: &AppState) -> Self {
      input.prefix.clone()
    }
  }

  #[derive(Clone)]
  struct ReqId(u32);

  #[derive(Deserialize)]
  struct Filter {
    limit: u32,
  }

  struct ApiKey(String);
  impl FromRequest<AppState> for ApiKey {
    type Error = ExtractError;
    fn from_request(req: &Request, _params: &Params, _state: &AppState) -> Result<Self, Self::Error> {
      req.header_value("x-api-key").map(|v| Self(String::from(v))).ok_or_else(|| ExtractError::new(401, "missing api key"))
    }
  }

  fn named_fn_handler(State(prefix): State<String>, Path(id): Path<u64>, Query(filter): Query<Filter>, Headers(hdrs): Headers) -> String {
    format!("{prefix}:{id}:{}:{}", filter.limit, hdrs.get("x-tag").unwrap_or("none"))
  }

  // Verify `Handler` trait bound directly on a function item.
  fn assert_handler<T, S, H: Handler<T, S>>(_: &H) {}
  assert_handler::<(State<String>, Path<u64>, Query<Filter>, Headers), AppState, _>(&named_fn_handler);

  let mut router = Router::with_state(AppState { prefix: String::from("v2") });
  router
    .middleware(|mut req, next| {
      req.extensions_mut().insert(ReqId(77));
      next.run(req)
    })
    .get_typed("/zero", || "zero-ok")
    .get_typed("/named/:id", named_fn_handler)
    .post_typed(
      "/eight/:id",
      |State(app): State<AppState>, Extension(rid): Extension<ReqId>, Path(id): Path<u64>, Query(f): Query<Filter>, hdrs: HttpHeaders, method: Method, key: ApiKey, body: Vec<u8>| {
        format!("{}|{}|{id}|{}|{}|{}|{}|{}", app.prefix, rid.0, f.limit, hdrs.get("x-extra").unwrap_or(""), method, key.0, body.as_ptr() as usize)
      },
    )
    .put_typed("/postcard/:id", |Path(id): Path<u32>, Postcard(val): Postcard<u32>| format!("{id}:{val}"))
    .any_typed("/any/:slug", |method: Method, Path(slug): Path<String>, req: Request| format!("{method}:{slug}:{}", req.body.len()));

  // 0-arg handler + HEAD fallback on `get_typed`.
  let z = router.handle(Request::get("/zero"));
  assert_eq!((z.status, z.body_text().unwrap()), (200, "zero-ok"));
  let z_head = router.handle(Request::head("/zero"));
  assert_eq!((z_head.status, z_head.body_bytes()), (200, b"".as_slice()));

  // Named function item with 4 extractors (State substate, Path, Query, Headers).
  let named = router.handle(Request::get("/named/42?limit=10").header("x-tag", "beta"));
  assert_eq!((named.status, named.body_text().unwrap()), (200, "v2:42:10:beta"));

  // 8-argument handler with zero-clone ownership transfer for final `Vec<u8>` argument.
  let payload = b"eight-arg-body".to_vec();
  let ptr = payload.as_ptr() as usize;
  let eight = router.handle(Request::post("/eight/9?limit=5").header("x-extra", "ok").header("x-api-key", "k123").body(payload));
  assert_eq!((eight.status, eight.body_text().unwrap()), (200, format!("v2|77|9|5|ok|POST|k123|{ptr}").as_str()));

  // Failing custom extractor returns its error status without calling handler.
  let unauth = router.handle(Request::post("/eight/9?limit=5"));
  assert_eq!((unauth.status, unauth.body_text().unwrap()), (401, "missing api key"));

  // Failing Path extractor returns 400.
  let bad_path = router.handle(Request::get("/named/not-a-num?limit=1"));
  assert_eq!(bad_path.status, 400);

  // Postcard multi-arg handler.
  let pc = router.handle(Request::put("/postcard/3").body_postcard(&99u32).unwrap());
  assert_eq!((pc.status, pc.body_text().unwrap()), (200, "3:99"));

  // `any_typed` with Method + Path + Request.
  let any = router.handle(Request::patch("/any/hello").body_text("abc"));
  assert_eq!((any.status, any.body_text().unwrap()), (200, "PATCH:hello:3"));

  #[cfg(feature = "json")]
  {
    use cordis_package_sdk::Serialize;
    use cordis_package_sdk::wasi_http::Json;

    #[derive(Serialize, Deserialize)]
    struct Item {
      name: String,
    }

    router.post_typed("/json/:id", |State(prefix): State<String>, Path(id): Path<u64>, Json(item): Json<Item>| Json(Item { name: format!("{prefix}:{id}:{}", item.name) }));
    let j = router.handle(Request::post("/json/5").body_json(r#"{"name":"bolt"}"#));
    assert_eq!(j.status, 200);
    assert_eq!(j.body_json::<Item>().unwrap().name, "v2:5:bolt");
  }
}
