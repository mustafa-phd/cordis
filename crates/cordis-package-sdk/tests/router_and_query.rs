#![forbid(unsafe_code)]

use cordis_package_sdk::wasi_http::{Method, Params, Request, Response, Router};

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
