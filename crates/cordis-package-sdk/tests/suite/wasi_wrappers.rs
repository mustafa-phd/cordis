use cordis_package_sdk::wasi_cloud::{config, kv, logging};
use cordis_package_sdk::wasi_http::{
  BYTES_CONTENT_TYPE, DEFAULT_MAX_HTTP_BODY_BYTES, HTML_CONTENT_TYPE, HttpError, HttpHandler, IntoErrorResponse, IntoResponse, JSON_CONTENT_TYPE, Method, Request, RequestOptions, Response, Scheme,
  TEXT_CONTENT_TYPE, dispatch_handler, send, send_with_options,
};
use cordis_package_sdk::{Deserialize, POSTCARD_CONTENT_TYPE, Serialize, export_http_handler, http_handler};
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ItemDto {
  id: u64,
  label: String,
}
#[test]
fn wasi_http_request_and_response_builders_headers_and_body_helpers() {
  for (raw, expected) in [
    ("get", Method::Get),
    ("HEAD", Method::Head),
    ("POST", Method::Post),
    ("PUT", Method::Put),
    ("DELETE", Method::Delete),
    ("CONNECT", Method::Connect),
    ("OPTIONS", Method::Options),
    ("TRACE", Method::Trace),
    ("PATCH", Method::Patch),
    ("PURGE", Method::Other("PURGE".into())),
  ] {
    let parsed = Method::from(raw);
    assert_eq!((&parsed, parsed.to_string().as_str()), (&expected, expected.as_str()));
  }
  for (s, exp) in [(Scheme::Http, "http"), (Scheme::Https, "https"), (Scheme::Other("custom".into()), "custom")] {
    assert_eq!(s.to_string(), exp);
  }
  let dto = ItemDto { id: 42, label: "widget".into() };
  let req = Request::post("/api/items?page=2&tag=rust&flag")
    .scheme(Scheme::Https)
    .authority("api.cordis.test")
    .header("X-Trace", "abc")
    .header("x-trace", "def")
    .headers([("Authorization", "Bearer tok"), ("X-Temp", "1")])
    .set_header("authorization", "Bearer updated")
    .remove_header("x-temp")
    .body_postcard(&dto)
    .expect("encode postcard request");
  assert_eq!((req.method(), req.path_with_query(), req.path(), req.query()), (&Method::Post, "/api/items?page=2&tag=rust&flag", "/api/items", Some("page=2&tag=rust&flag")));
  for (k, exp) in [("page", Some("2")), ("tag", Some("rust")), ("flag", Some("")), ("missing", None)] {
    assert_eq!(req.query_param(k).expect("query_param").as_deref(), exp);
  }
  assert_eq!((req.scheme_ref(), req.authority_str()), (Some(&Scheme::Https), Some("api.cordis.test")));
  assert_eq!((req.header_value("AUTHORIZATION"), req.header_value("x-temp"), req.header_value("content-type")), (Some("Bearer updated"), None, Some(POSTCARD_CONTENT_TYPE)));
  assert_eq!(req.header_values("x-trace").collect::<Vec<_>>(), vec!["abc", "def"]);
  assert!(req.validate_headers().is_ok());
  assert_eq!(req.postcard::<ItemDto>().expect("decode postcard"), dto);
  let text_req = Request::put("/note").body_text("hello");
  assert_eq!((text_req.header_value("content-type"), text_req.text().expect("utf8")), (Some(TEXT_CONTENT_TYPE), "hello"));
  let json_req = Request::patch("/doc").body_json(r#"{"ok":true}"#);
  assert_eq!((json_req.header_value("content-type"), json_req.text().expect("utf8")), (Some(JSON_CONTENT_TYPE), r#"{"ok":true}"#));
  let custom_ct = Request::post("/custom").header("Content-Type", "application/vnd.test+json").body_json("{}");
  assert_eq!(custom_ct.header_value("content-type"), Some("application/vnd.test+json"));
  for (r, m) in [(Request::get("/"), Method::Get), (Request::head("/"), Method::Head), (Request::delete("/"), Method::Delete), (Request::options("/"), Method::Options)] {
    assert_eq!(r.method(), &m);
  }
  let ok_resp = Response::ok_postcard(&dto).expect("postcard resp").header("X-Req", "1").set_header("x-req", "2");
  assert_eq!((ok_resp.status_code(), ok_resp.is_success(), ok_resp.is_client_error(), ok_resp.is_server_error()), (200, true, false, false));
  assert_eq!((ok_resp.header_value("content-type"), ok_resp.header_value("x-req")), (Some(POSTCARD_CONTENT_TYPE), Some("2")));
  assert_eq!(ok_resp.body_postcard::<ItemDto>().expect("decode resp"), dto);
  for (r, status, hdr, val) in [
    (Response::created(b"ok".as_slice()), 201, None, None),
    (Response::no_content(), 204, None, None),
    (Response::text("hi"), 200, Some("content-type"), Some(TEXT_CONTENT_TYPE)),
    (Response::html("<p>hi</p>"), 200, Some("content-type"), Some(HTML_CONTENT_TYPE)),
    (Response::json(r#"{"a":1}"#), 200, Some("content-type"), Some(JSON_CONTENT_TYPE)),
    (Response::json_bytes(b"[]".as_slice()), 200, Some("content-type"), Some(JSON_CONTENT_TYPE)),
    (Response::bytes(vec![1, 2, 3]), 200, Some("content-type"), Some(BYTES_CONTENT_TYPE)),
    (Response::redirect(302, "/next"), 302, Some("location"), Some("/next")),
    (Response::bad_request("bad"), 400, None, None),
    (Response::unauthorized("no"), 401, None, None),
    (Response::forbidden("deny"), 403, None, None),
    (Response::not_found("missing"), 404, None, None),
    (Response::method_not_allowed("nope"), 405, None, None),
    (Response::payload_too_large("big"), 413, None, None),
    (Response::internal_error("boom"), 500, None, None),
  ] {
    assert_eq!(r.status_code(), status);
    if let Some(h) = hdr {
      assert_eq!(r.header_value(h), val);
    }
  }
  assert!(Response::bad_request("bad").is_client_error());
  assert!(Response::internal_error("boom").is_server_error());
}
#[test]
fn wasi_http_into_response_handler_trait_and_declarative_macros() {
  assert_eq!("hello".into_response().body_text().expect("utf8"), "hello");
  assert_eq!(String::from("owned").into_response().status_code(), 200);
  assert_eq!(b"raw".as_slice().into_response().body_bytes(), b"raw");
  assert_eq!(vec![9u8, 8].into_response().into_body(), vec![9u8, 8]);
  assert_eq!((().into_response().status_code(), (201, "created").into_response().status_code(), Ok::<&'static str, &str>("good").into_response().status_code()), (204, 201, 200));
  let err_resp = Err::<&'static str, HttpError>(HttpError::Other("db down".into())).into_response();
  assert_eq!((err_resp.status_code(), err_resp.body_text().expect("utf8")), (500, "internal HTTP request error"));
  struct EchoHandler;
  impl HttpHandler for EchoHandler {
    type Response = Result<Response, String>;
    fn handle(request: Request) -> Self::Response {
      if request.path() == "/fail" {
        return Err("simulated failure".into());
      }
      Ok(Response::text(format!("{} {}", request.method(), request.path())).header("x-handled", "true"))
    }
  }
  export_http_handler!(EchoHandler);
  let ok = dispatch_handler::<EchoHandler>(Request::get("/ping"));
  assert_eq!((ok.status_code(), ok.body_text().expect("utf8"), ok.header_value("x-handled")), (200, "GET /ping", Some("true")));
  let failed = dispatch_handler::<EchoHandler>(Request::get("/fail"));
  assert_eq!((failed.status_code(), failed.body_text().expect("utf8")), (500, "internal HTTP request error"));
  http_handler!(BoundedHandler, max_body: 8, |req: Request| -> Result<Response, HttpError> {
    Ok(Response::json(format!(r#"{{"echo":"{}"}}"#, req.text()?)))
  });
  let small = dispatch_handler::<BoundedHandler>(Request::post("/echo").body_text("12345678"));
  assert_eq!((small.status_code(), small.header_value("content-type"), small.body_text().expect("utf8")), (200, Some(JSON_CONTENT_TYPE), r#"{"echo":"12345678"}"#));
  let too_big = dispatch_handler::<BoundedHandler>(Request::post("/echo").body(vec![b'x'; 9]));
  assert_eq!(too_big.status_code(), 413);
  assert!(too_big.body_text().expect("utf8").contains("exceeds limit of 8 bytes"));
  let bad_utf8 = dispatch_handler::<BoundedHandler>(Request::post("/echo").body(vec![0xFF, 0xFE]));
  assert_eq!((bad_utf8.status_code(), bad_utf8.body_text().expect("utf8")), (500, "internal HTTP request error"));
  mod anon_mod {
    use super::*;
    http_handler!(|req: Request| format!("anon:{}", req.path()));
    pub(crate) fn run(req: Request) -> Response {
      dispatch_handler::<__CordisFnHttpHandler>(req)
    }
  }
  assert_eq!(anon_mod::run(Request::get("/ok")).body_text().expect("utf8"), "anon:/ok");
}
#[test]
fn wasi_http_outgoing_native_validation_and_options() {
  use cordis_package_sdk::wasi_http::{poll_ready, send_streaming, send_streaming_with_options, start_request, start_request_with_options, start_streaming_request, wait_all, wait_any};
  macro_rules! check_err { ($pat:pat => $($e:expr),+ $(,)?) => { $(assert!(matches!($e, Err($pat)));)+ }; }
  let req = Request::get("/no-handler");
  check_err!(HttpError::Unsupported(_) => send(&req), send_streaming(&req), start_request(&req), start_streaming_request(&Request::post("/upload"), None));
  assert_eq!(poll_ready(&[]).expect("empty poll_ready"), Vec::<usize>::new());
  assert!(wait_any(&mut Vec::new()).expect("empty wait_any").is_none());
  assert!(wait_all(Vec::new()).is_empty());
  let bad_req = Request::get("/bad").header("bad\r\nheader", "val");
  check_err!(HttpError::InvalidHeader(_) => send(&bad_req), send_streaming(&bad_req), start_request(&bad_req), start_streaming_request(&bad_req, None));
  let opts = RequestOptions::new().connect_timeout_ms(500).first_byte_timeout_ms(1000).between_bytes_timeout_ms(250);
  assert_eq!((opts.connect_timeout_ns, opts.first_byte_timeout_ns, opts.between_bytes_timeout_ns), (Some(500_000_000), Some(1_000_000_000), Some(250_000_000)));
  let up = Request::get("/upstream");
  check_err!(HttpError::Unsupported(_) => send_with_options(&up, Some(&opts), DEFAULT_MAX_HTTP_BODY_BYTES), send_streaming_with_options(&up, Some(&opts)), start_request_with_options(&up, Some(&opts)));
}
#[test]
fn wasi_http_router_params_wildcards_method_dispatch_404_and_405() {
  use cordis_package_sdk::streaming_http_handler;
  use cordis_package_sdk::wasi_http::{ResponseWriter, RouteParams, Router, StreamingRequest, StreamingRouter};
  let mut router = Router::new();
  router
    .get("/", |_, _| Response::text("root"))
    .get("/users/me", |_, _| Response::text("static-me"))
    .get("/users/:id", |_, p| Response::text(format!("user:{}", p.parse::<u64>("id").unwrap_or(0))))
    .delete("/users/{id}", |_, p| Response::text(format!("delete:{}", p.get("id").unwrap_or(""))))
    .get("/users/:id/posts/{post_id}", |_, p| Response::text(format!("u={} p={}", p.get("id").unwrap_or(""), p.get("post_id").unwrap_or(""))))
    .get("/files/*path", |_, p| Response::text(format!("file:{}", p.get("path").unwrap_or(""))))
    .get("/assets/{*rest}", |_, p| Response::text(format!("asset:{}", p.get("rest").unwrap_or(""))))
    .any("/health", |req, _| Response::text(format!("ok:{}", req.method())))
    .get("/api/:ver/static", |_, p| Response::text(format!("ver:{}", p.get("ver").unwrap_or(""))))
    .get("/api/*fallback", |_, p| Response::text(format!("fb:{}", p.get("fallback").unwrap_or(""))));
  for (req, exp) in [
    (Request::get("/"), "root"),
    (Request::get("/users/me"), "static-me"),
    (Request::get("/users/42?expand=true"), "user:42"),
    (Request::delete("/users/99"), "delete:99"),
    (Request::get("/users/7/posts/abc"), "u=7 p=abc"),
    (Request::get("/files/a/b/c.txt"), "file:a/b/c.txt"),
    (Request::get("/assets/js/app.min.js"), "asset:js/app.min.js"),
    (Request::get("/api/v1/static"), "ver:v1"),
    (Request::get("/api/v1/other/path"), "fb:v1/other/path"),
    (Request::post("/health"), "ok:POST"),
    (Request::get("/health"), "ok:GET"),
  ] {
    assert_eq!(router.handle(req).body_text().unwrap(), exp);
  }
  let not_allowed = router.handle(Request::post("/users/42"));
  assert_eq!((not_allowed.status_code(), not_allowed.header_value("allow")), (405, Some("DELETE, GET, HEAD")));
  assert_eq!(router.handle(Request::get("/does/not/exist")).status_code(), 404);
  let empty = RouteParams::new();
  assert!((empty.is_empty(), empty.len(), empty.get("id")) == (true, 0, None));
  streaming_http_handler!(EchoStream, |req: StreamingRequest, res: ResponseWriter| {
    let mut sr = StreamingRouter::new();
    sr.get("/stream/:id", |_, p, w| w.send(Response::text(format!("id={}", p.get("id").unwrap_or("")))));
    sr.handle(req, res)
  });
  let _ = core::any::type_name::<EchoStream>();
}
#[test]
fn wasi_http_router_empty_segment_resolution_and_empty_wildcard_tail() {
  use cordis_package_sdk::wasi_http::Router;
  let empty_router = Router::new();
  for p in ["/", ""] {
    assert_eq!(empty_router.handle(Request::get(p)).status_code(), 404);
  }
  let mut router = Router::new();
  router.get("/", |_, _| Response::text("root-get")).head("/", |_, _| Response::no_content()).get("/files/*path", |_, p| Response::text(format!("file:{}", p.get("path").unwrap_or("<missing>"))));
  for (p, exp) in [("/", "root-get"), ("", "root-get"), ("/files", "file:"), ("/files/", "file:")] {
    assert_eq!(router.handle(Request::get(p)).body_text().expect("utf8"), exp);
  }
  for (p, allow) in [("/", "GET, HEAD"), ("/files", "GET, HEAD")] {
    let r = router.handle(Request::post(p));
    assert_eq!((r.status_code(), r.header_value("allow")), (405, Some(allow)));
  }
}
#[test]
fn wire_encode_bounded_roundtrips_items() {
  use cordis_package_sdk::codec::{DEFAULT_MAX_WIRE_PAYLOAD_BYTES, decode, encode_bounded};
  for i in 0..16u64 {
    let item = ItemDto { id: i, label: format!("item-{i}") };
    let buf = encode_bounded(&item, DEFAULT_MAX_WIRE_PAYLOAD_BYTES).expect("encode_bounded");
    assert_eq!(decode::<ItemDto>(&buf).expect("decode"), item);
  }
}
#[test]
fn wasi_cloud_native_unsupported_and_types() {
  assert!(matches!(kv::Store::open_default(), Err(kv::KvError::Other(ref m)) if m.contains("wasm32")));
  assert!(matches!(kv::Store::open("app"), Err(kv::KvError::Other(ref m)) if m.contains("wasm32")));
  assert!(matches!(config::get("k"), Err(config::ConfigError::Other(ref m)) if m.contains("wasm32")));
  assert!(matches!(config::get_all(), Err(config::ConfigError::Other(ref m)) if m.contains("wasm32")));
  for f in [logging::trace, logging::debug, logging::info, logging::warn, logging::error, logging::critical] {
    f("ctx", "msg");
  }
  assert_eq!(logging::Level::Critical.to_string(), "critical");
  let cas_err = kv::CasError::from(kv::KvError::AccessDenied);
  assert!(matches!(cas_err, kv::CasError::StoreError(kv::KvError::AccessDenied)));
  assert_eq!(cas_err.to_string(), "key-value store access denied");
}
#[test]
fn wasi_http_request_constructors_parse_full_urls_and_edge_cases() {
  for (req, method, scheme, auth, path) in [
    (Request::get("http://api.example.com:8080/v1/items?limit=10&sort=asc"), Method::Get, Some(Scheme::Http), Some("api.example.com:8080"), "/v1/items?limit=10&sort=asc"),
    (Request::post("https://secure.example.test/submit"), Method::Post, Some(Scheme::Https), Some("secure.example.test"), "/submit"),
    (Request::put("HTTPS://Example.COM/Upper"), Method::Put, Some(Scheme::Https), Some("Example.COM"), "/Upper"),
    (Request::delete("HtTp://host.local/x"), Method::Delete, Some(Scheme::Http), Some("host.local"), "/x"),
    (Request::patch("Custom+v1.2-beta://svc.internal/rpc?a=1"), Method::Patch, Some(Scheme::Other("custom+v1.2-beta".into())), Some("svc.internal"), "/rpc?a=1"),
    (Request::head("https://host-only.test"), Method::Head, Some(Scheme::Https), Some("host-only.test"), "/"),
    (Request::options("http://host.test?k=v&x=1"), Method::Options, Some(Scheme::Http), Some("host.test"), "/?k=v&x=1"),
    (Request::get("http://[::1]:8080/health?ok=1"), Method::Get, Some(Scheme::Http), Some("[::1]:8080"), "/health?ok=1"),
    (Request::get("https://[2001:db8::1]"), Method::Get, Some(Scheme::Https), Some("[2001:db8::1]"), "/"),
    (Request::get("https://example.test/docs/guide?v=2#section-1"), Method::Get, Some(Scheme::Https), Some("example.test"), "/docs/guide?v=2"),
    (Request::get("https://example.test#top"), Method::Get, Some(Scheme::Https), Some("example.test"), "/"),
    (Request::get("https://example.test?a=1#frag"), Method::Get, Some(Scheme::Https), Some("example.test"), "/?a=1"),
    (Request::post("http://old.test/path").scheme(Scheme::Https).authority("new.test:443"), Method::Post, Some(Scheme::Https), Some("new.test:443"), "/path"),
  ] {
    assert_eq!((req.method(), req.scheme_ref(), req.authority_str(), req.path_with_query()), (&method, scheme.as_ref(), auth, path));
  }
  for raw in ["/", "/api/v1?x=1", "", "https:///path", "http://", "http://?k=v", "http://#frag", "1http://host/path", "ht_tp://host/path", "http:/single-slash", "just-a-path"] {
    let r = Request::new(Method::Get, raw);
    assert_eq!((r.scheme_ref(), r.authority_str(), r.path_with_query()), (None, None, raw), "input {raw:?}");
  }
}
#[test]
fn wasi_http_router_exact_over_any_per_route_params_empty_tail_wildcard_and_merged_405() {
  use cordis_package_sdk::wasi_http::Router;
  let mut router = Router::new();
  router
    .any("/x", |req, _| Response::text(format!("any:{}", req.method())))
    .get("/x", |_, _| Response::text("exact:GET"))
    .get("/files", |_, _| Response::text("files-index"))
    .post("/files/*rest", |_, p| Response::text(format!("files-post:{}", p.get("rest").unwrap_or("<missing>"))))
    .get("/users/:user_id/posts", |_, p| Response::text(format!("user_id={}", p.get("user_id").unwrap_or("<missing>"))))
    .post("/users/:id/settings", |_, p| Response::text(format!("id={}", p.get("id").unwrap_or("<missing>"))))
    .get("/items/me", |_, _| Response::text("item-me"))
    .delete("/items/:item_id", |_, p| Response::text(format!("del:{}", p.get("item_id").unwrap_or(""))))
    .post("/items/*tail", |_, p| Response::text(format!("post:{}", p.get("tail").unwrap_or(""))))
    .route(Method::Other("PURGE".into()), "/items/:other_id", |_, _| Response::text("purge"));
  for (req, exp) in [
    (Request::get("/x"), "exact:GET"),
    (Request::post("/x"), "any:POST"),
    (Request::get("/files"), "files-index"),
    (Request::post("/files"), "files-post:"),
    (Request::post("/files/a/b"), "files-post:a/b"),
    (Request::get("/users/alice/posts"), "user_id=alice"),
    (Request::post("/users/42/settings"), "id=42"),
  ] {
    assert_eq!(router.handle(req).body_text().unwrap(), exp);
  }
  for (req, allow) in [(Request::delete("/files"), "GET, HEAD, POST"), (Request::patch("/items/me"), "DELETE, GET, HEAD, POST, PURGE")] {
    let r = router.handle(req);
    assert_eq!((r.status_code(), r.header_value("allow")), (405, Some(allow)));
  }
}
#[test]
fn wasi_http_forbidden_headers_shared_predicate() {
  use cordis_package_wasm::wire::services::http::is_forbidden_http_header;
  for f in
    ["host", "Host", "connection", "Connection", "keep-alive", "transfer-encoding", "content-length", "te", "upgrade", "trailer", "proxy-connection", "proxy-authenticate", "proxy-authorization"]
  {
    assert!(is_forbidden_http_header(f), "{f} must be forbidden");
  }
  for a in ["content-type", "x-custom", "cache-control", "accept"] {
    assert!(!is_forbidden_http_header(a), "{a} must be allowed");
  }
}
#[test]
fn wasi_http_headers_inline_indexed_spill_and_postcard_compat() {
  use cordis_package_sdk::wasi_http::HttpHeaders;
  use cordis_package_sdk::{decode, encode};
  let mut hdrs = HttpHeaders::new();
  assert!(hdrs.is_empty());
  for i in 0..8 {
    hdrs.append(format!("X-Key-{i}"), format!("v{i}"));
  }
  assert_eq!((hdrs.len(), hdrs.get("x-key-0"), hdrs.get("X-KEY-7"), hdrs.get("x-missing")), (8, Some("v0"), Some("v7"), None));
  hdrs.append("X-Key-8", "v8");
  assert_eq!(hdrs.len(), 9);
  for i in 0..9 {
    assert_eq!(hdrs.get(&format!("x-key-{i}")), Some(format!("v{i}").as_str()));
  }
  hdrs.append("X-Multi", "first");
  hdrs.append("x-multi", "second");
  assert_eq!(hdrs.values("X-MULTI").collect::<Vec<_>>(), vec!["first", "second"]);
  hdrs.set("x-multi", "only");
  assert_eq!(hdrs.values("x-multi").collect::<Vec<_>>(), vec!["only"]);
  hdrs.remove("X-KEY-4");
  assert!(!hdrs.contains_key("x-key-4") && hdrs.get("x-key-4").is_none());
  let pairs: Vec<(String, String)> = hdrs.iter().map(|(k, v)| (k.to_owned(), v.to_owned())).collect();
  let (encoded_hdrs, encoded_vec) = (encode(&hdrs).expect("encode HttpHeaders"), encode(&pairs).expect("encode Vec"));
  assert_eq!(encoded_hdrs, encoded_vec);
  let decoded: HttpHeaders = decode(&encoded_vec).expect("decode HttpHeaders");
  assert_eq!((&decoded, decoded.get("x-multi"), decoded.get("x-key-8")), (&hdrs, Some("only"), Some("v8")));
}
#[test]
fn wasi_http_headers_logical_equality_across_inline_and_indexed_modes() {
  use cordis_package_sdk::wasi_http::{HttpHeaders, Request, Response};
  use cordis_package_sdk::{decode, encode};
  let mk = |pairs: &[(&str, &str)]| {
    let mut h = HttpHeaders::new();
    for &(k, v) in pairs {
      h.append(k, v);
    }
    h
  };
  let promote_and_strip = |extra: &[(&str, &str)]| {
    let mut h = HttpHeaders::new();
    for i in 0..9 {
      h.append(format!("X-Drop-{i}"), format!("d{i}"));
    }
    for &(k, v) in extra {
      h.append(k, v);
    }
    for i in 0..9 {
      h.remove(&format!("x-drop-{i}"));
    }
    h
  };
  let empty_inline = HttpHeaders::new();
  let emptied_indexed = promote_and_strip(&[]);
  assert!(emptied_indexed.is_empty() && empty_inline == emptied_indexed && emptied_indexed == empty_inline);

  let indexed = promote_and_strip(&[("Content-Type", "text/plain"), ("X-Multi", "first"), ("x-multi", "second")]);
  let inline = mk(&[("x-multi", "first"), ("CONTENT-TYPE", "text/plain"), ("X-MULTI", "second")]);
  assert!(inline == indexed && indexed == inline);

  let decoded: HttpHeaders = decode(&encode(&indexed).expect("encode")).expect("decode");
  assert!(decoded == indexed && indexed == decoded && decoded == inline);

  assert_eq!(inline, mk(&[("content-type", "text/plain"), ("X-Multi", "first"), ("X-Multi", "second")]));
  for neq in [mk(&[("content-type", "text/plain"), ("x-multi", "second"), ("x-multi", "first")]), mk(&[("content-type", "TEXT/PLAIN"), ("x-multi", "first"), ("x-multi", "second")])] {
    assert!(inline != neq && indexed != neq);
  }

  let (mut req_a, mut req_b) = (Request::get("https://example.com/a"), Request::get("https://example.com/a"));
  (req_a.headers, req_b.headers) = (inline.clone(), indexed.clone());
  assert_eq!(req_a, req_b);
  let (mut resp_a, mut resp_b) = (Response::text("ok"), Response::text("ok"));
  (resp_a.headers, resp_b.headers) = (inline, indexed);
  assert_eq!(resp_a, resp_b);
}
#[test]
fn wasi_http_router_nest_merge_middleware_fallback_and_auto_head() {
  use cordis_package_sdk::wasi_http::Router;
  // 1. Sub-router with scoped middleware, fallback, params, wildcards, and GET/HEAD routes
  let mut users = Router::new();
  users
    .middleware(|req, p, next| {
      if req.header_value("x-block-users").is_some() {
        return Response::forbidden("users-blocked");
      }
      next(req, p).header("x-scope", "users")
    })
    .get("/", |_, _| Response::text("users-index").header("x-handler", "get-index"))
    .get("/:id", |_, p| Response::text(format!("user:{}", p.get("id").unwrap_or(""))).header("x-user", p.get("id").unwrap_or("")))
    .head("/custom", |_, _| Response::no_content().header("x-explicit-head", "yes"))
    .get("/custom", |_, _| Response::text("custom-get-body").header("x-explicit-head", "no"))
    .post("/:id", |_, p| Response::created(format!("created:{}", p.get("id").unwrap_or(""))))
    .get("/files/*rest", |_, p| Response::text(format!("ufile:{}", p.get("rest").unwrap_or(""))))
    .fallback(|req, _| Response::not_found(format!("users-404:{}", req.path())));

  // 2. Merged router with its own middleware
  let mut admin = Router::new();
  admin.layer(|req, p, next| next(req, p).header("x-admin", "1")).get("/admin/stats", |_, _| Response::text("stats-ok"));

  // 3. Nested router under a parameterized prefix
  let mut org_items = Router::new();
  org_items.get("/items/:item_id", |_, p| Response::text(format!("{}:{}", p.get("org").unwrap_or(""), p.get("item_id").unwrap_or(""))));

  // 4. Root router with layered middleware ordering + root fallback
  let mut app = Router::new();
  app
    .middleware(|req, p, next| {
      if req.header_value("x-auth") == Some("deny") {
        return Response::unauthorized("denied-outer");
      }
      let mut resp = next(req, p);
      let prev = resp.header_value("x-order").unwrap_or("").to_owned();
      resp = resp.set_header("x-order", if prev.is_empty() { "outer".to_owned() } else { format!("{prev}->outer") });
      resp
    })
    .layer(|req, p, next| {
      let mut resp = next(req, p);
      let prev = resp.header_value("x-order").unwrap_or("").to_owned();
      resp = resp.set_header("x-order", if prev.is_empty() { "inner".to_owned() } else { format!("{prev}->inner") });
      resp
    })
    .nest("///api/v1/users///", users)
    .nest("/orgs/:org/", org_items)
    .merge(admin)
    .get("/health", |_, _| Response::text("ok").header("x-health", "1"))
    .post("/submit", |_, _| Response::created("submitted"))
    .fallback(|req, _| Response::not_found(format!("root-404:{}", req.path())));

  for (req, status, body, hdrs) in [
    (Request::get("/api/v1/users"), 200u16, "users-index", &[("x-scope", Some("users")), ("x-order", Some("inner->outer"))][..]),
    (Request::get("/api/v1/users/"), 200, "users-index", &[]),
    (Request::get("/api/v1/users/42"), 200, "user:42", &[("x-scope", Some("users"))]),
    (Request::get("/api/v1/users/files/a/b.txt"), 200, "ufile:a/b.txt", &[("x-scope", Some("users"))]),
    (Request::get("/orgs/acme/items/99"), 200, "acme:99", &[("x-scope", None)]),
    (Request::get("/admin/stats"), 200, "stats-ok", &[("x-admin", Some("1")), ("x-scope", None)]),
    (Request::get("/health"), 200, "ok", &[("x-admin", None), ("x-scope", None)]),
    (Request::get("/api/v1/users/42").header("x-auth", "deny"), 401, "denied-outer", &[("x-order", None)]),
    (Request::get("/api/v1/users/42").header("x-block-users", "1"), 403, "users-blocked", &[("x-order", Some("inner->outer"))]),
    (Request::get("/api/v1/users/unknown/path"), 404, "users-404:/api/v1/users/unknown/path", &[("x-scope", Some("users")), ("x-order", Some("inner->outer"))]),
    (Request::get("/nowhere"), 404, "root-404:/nowhere", &[("x-scope", None), ("x-order", Some("inner->outer"))]),
    (Request::head("/api/v1/users/77"), 200, "", &[("x-user", Some("77")), ("x-scope", Some("users")), ("x-order", Some("inner->outer"))]),
    (Request::head("/health"), 200, "", &[("x-health", Some("1"))]),
    (Request::head("/api/v1/users/custom"), 204, "", &[("x-explicit-head", Some("yes"))]),
  ] {
    let r = app.handle(req);
    assert_eq!((r.status_code(), r.body_text().unwrap()), (status, body));
    for &(k, v) in hdrs {
      assert_eq!(r.header_value(k), v);
    }
  }
  for (req, allow, order) in [(Request::put("/api/v1/users/42"), "GET, HEAD, POST", Some("inner->outer")), (Request::head("/submit"), "POST", Some("inner->outer"))] {
    let r = app.handle(req);
    assert_eq!((r.status_code(), r.header_value("allow"), r.header_value("x-order")), (405, Some(allow), order));
  }
}
#[test]
fn wasi_http_streaming_router_nest_merge_middleware_fallback_and_auto_head() {
  use cordis_package_sdk::wasi_http::{HttpHeaders, StreamingRouter};
  use std::sync::{Arc, Mutex};
  let trace: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));

  let mut sub = StreamingRouter::new();
  let t_sub = Arc::clone(&trace);
  sub
    .middleware(move |req, p, w, next| {
      t_sub.lock().unwrap().push("sub-mw");
      if req.header_value("x-short").is_some() {
        return w.send(Response::forbidden("short-circuit"));
      }
      next(req, p, w)
    })
    .get("/stream/:id", |_, p, w| {
      let mut hdrs = HttpHeaders::new();
      hdrs.append("x-stream-id", p.get("id").unwrap_or(""));
      let mut out = w.start(200, hdrs)?;
      out.write_str("chunk-1:")?;
      out.write_str(p.get("id").unwrap_or(""))?;
      out.finish()
    })
    .head("/explicit", |_, _, w| w.send(Response::no_content().header("x-head", "explicit")))
    .get("/explicit", |_, _, w| w.send(Response::text("get-body").header("x-head", "get")))
    .fallback(|req, _, w| w.send(Response::not_found(format!("stream-sub-404:{}", req.path()))));

  let mut merged = StreamingRouter::new();
  merged.post("/echo", |mut req, _, w| {
    let body = req.body.read_to_end(1024)?;
    w.send(Response::ok(body).header("x-echo", "1"))
  });

  let mut app = StreamingRouter::new();
  let t_outer = Arc::clone(&trace);
  app
    .layer(move |req, p, w, next| {
      t_outer.lock().unwrap().push("outer-mw");
      next(req, p, w)
    })
    .nest("/v1/", sub)
    .merge(merged)
    .fallback(|req, _, w| w.send(Response::not_found(format!("stream-root-404:{}", req.path()))));

  for (req, status, body, hdr, check_trace) in [
    (Request::get("/v1/stream/7"), 200u16, "chunk-1:7", Some(("x-stream-id", "7")), true),
    (Request::head("/v1/stream/7"), 200, "", Some(("x-stream-id", "7")), true),
    (Request::head("/v1/explicit"), 204, "", Some(("x-head", "explicit")), false),
    (Request::get("/v1/stream/7").header("x-short", "1"), 403, "short-circuit", None, false),
    (Request::post("/echo").body_text("hello-stream"), 200, "hello-stream", Some(("x-echo", "1")), false),
    (Request::get("/v1/missing"), 404, "stream-sub-404:/v1/missing", None, false),
    (Request::get("/missing"), 404, "stream-root-404:/missing", None, false),
  ] {
    trace.lock().unwrap().clear();
    let r = app.handle_buffered(req).expect("buffered dispatch");
    assert_eq!((r.status_code(), r.body_text().unwrap()), (status, body));
    if let Some((k, v)) = hdr {
      assert_eq!(r.header_value(k), Some(v));
    }
    if check_trace {
      assert_eq!(*trace.lock().unwrap(), vec!["outer-mw", "sub-mw"]);
    }
  }
  let r_405 = app.handle_buffered(Request::delete("/echo")).expect("405");
  assert_eq!((r_405.status_code(), r_405.header_value("allow")), (405, Some("POST")));
}
#[test]
fn wasi_http_error_direction_and_typed_size_errors() {
  use cordis_package_sdk::wasi_http::{HttpError, IncomingBodyStream, Response};
  let req_err = IncomingBodyStream::from_request_bytes(vec![b'a'; 16]).read_to_end(8).expect_err("request body overflow");
  assert_eq!(req_err, HttpError::RequestBodyTooLarge { size: 16, limit: 8 });
  let resp_err = IncomingBodyStream::from_response_bytes(vec![b'b'; 16]).read_to_end(8).expect_err("response body overflow");
  assert_eq!(resp_err, HttpError::BodyTooLarge { size: 16, limit: 8 });
  for (err, status, msg) in [
    (req_err, 413u16, Some("HTTP request body exceeds limit of 8 bytes")),
    (resp_err, 502, Some("upstream HTTP response body exceeds limit of 8 bytes")),
    (HttpError::RequestBodyTooLarge { size: 0, limit: 0 }, 413, Some("HTTP request body exceeds maximum allowed size")),
    (HttpError::BodyTooLarge { size: 0, limit: 0 }, 502, Some("upstream HTTP response body exceeds maximum allowed size")),
    (HttpError::PayloadTooLarge, 413, None),
  ] {
    let r = err.to_response();
    assert_eq!(r.status_code(), status);
    if let Some(m) = msg {
      assert_eq!(r.body_text().unwrap(), m);
    }
  }
  let gw = Response::bad_gateway("upstream overflow");
  assert_eq!((gw.status_code(), gw.body_text().unwrap()), (502, "upstream overflow"));
}

#[derive(Debug, Clone, Copy)]
enum ApiError {
  BadInput(&'static str),
  NotFound(&'static str),
}
impl IntoErrorResponse for ApiError {
  fn into_error_response(self) -> Response {
    match self {
      Self::BadInput(msg) => Response::bad_request(msg),
      Self::NotFound(msg) => Response::not_found(msg),
    }
  }
}

#[test]
fn wasi_http_into_error_response_status_mapping_sanitization_and_custom_errors() {
  use cordis_package_sdk::GuestError;
  use cordis_package_sdk::wasi_http::Router;

  // 1. Direct IntoResponse for HttpError and Result<T, HttpError>
  let r413_limit = Err::<&str, HttpError>(HttpError::RequestBodyTooLarge { size: 32, limit: 16 }).into_response();
  assert_eq!((r413_limit.status_code(), r413_limit.body_text().unwrap()), (413, "HTTP request body exceeds limit of 16 bytes"));
  let r413_direct = HttpError::PayloadTooLarge.into_response();
  assert_eq!(r413_direct.status_code(), 413);
  let r413_payload = Err::<&str, HttpError>(HttpError::PayloadTooLarge).into_response();
  assert_eq!(r413_payload.status_code(), 413);
  let r502 = Err::<&str, HttpError>(HttpError::BodyTooLarge { size: 64, limit: 32 }).into_response();
  assert_eq!((r502.status_code(), r502.body_text().unwrap()), (502, "upstream HTTP response body exceeds limit of 32 bytes"));

  for err in [
    HttpError::Transport("secret-db-host:5432".into()),
    HttpError::Codec(GuestError::TrailingBytes { remaining: 7 }),
    HttpError::Utf8("secret-utf8-detail".into()),
    HttpError::Other("secret-internal-trace".into()),
  ] {
    let resp = Err::<&str, HttpError>(err).into_response();
    let body = resp.body_text().unwrap();
    assert_eq!((resp.status_code(), body), (500, "internal HTTP request error"));
    assert!(!body.contains("secret"));
  }

  let str_err = Err::<&str, &str>("secret-str-error").into_response();
  assert_eq!((str_err.status_code(), str_err.body_text().unwrap()), (500, "internal HTTP request error"));
  let owned_err = Err::<&str, String>(String::from("secret-string-error")).into_response();
  assert_eq!((owned_err.status_code(), owned_err.body_text().unwrap()), (500, "internal HTTP request error"));

  // 2. Through dispatch_handler and http_handler!
  http_handler!(ErrorMappingHandler, |req: Request| -> Result<&'static str, HttpError> {
    match req.path() {
      "/413-limit" => Err(HttpError::RequestBodyTooLarge { size: 20, limit: 10 }),
      "/413" => Err(HttpError::PayloadTooLarge),
      "/502" => Err(HttpError::BodyTooLarge { size: 50, limit: 25 }),
      "/transport" => Err(HttpError::Transport("secret-socket-err".into())),
      "/codec" => Err(HttpError::Codec(GuestError::TrailingBytes { remaining: 2 })),
      "/utf8" => Err(HttpError::Utf8("secret-utf8".into())),
      _ => Ok("ok"),
    }
  });
  for (path, status, expected_substr, forbidden) in [
    ("/413-limit", 413u16, "exceeds limit of 10 bytes", "secret"),
    ("/413", 413, "maximum allowed size", "secret"),
    ("/502", 502, "exceeds limit of 25 bytes", "secret"),
    ("/transport", 500, "internal HTTP request error", "secret-socket-err"),
    ("/codec", 500, "internal HTTP request error", "trailing"),
    ("/utf8", 500, "internal HTTP request error", "secret-utf8"),
    ("/ok", 200, "ok", "secret"),
  ] {
    let resp = dispatch_handler::<ErrorMappingHandler>(Request::get(path));
    let body = resp.body_text().unwrap();
    assert_eq!(resp.status_code(), status, "path {path}");
    assert!(body.contains(expected_substr), "path {path} body {body:?}");
    assert!(!body.contains(forbidden), "path {path} leaked {forbidden:?}");
  }

  // 3. Custom domain error enum via dispatch_handler, http_handler!, and Router
  http_handler!(DomainErrorHandler, |req: Request| -> Result<&'static str, ApiError> {
    match req.path() {
      "/bad" => Err(ApiError::BadInput("invalid email")),
      "/missing" => Err(ApiError::NotFound("item not found")),
      _ => Ok("domain-ok"),
    }
  });
  assert_eq!((dispatch_handler::<DomainErrorHandler>(Request::get("/bad")).status_code(), dispatch_handler::<DomainErrorHandler>(Request::get("/bad")).body_text().unwrap()), (400, "invalid email"));
  assert_eq!(
    (dispatch_handler::<DomainErrorHandler>(Request::get("/missing")).status_code(), dispatch_handler::<DomainErrorHandler>(Request::get("/missing")).body_text().unwrap()),
    (404, "item not found")
  );

  // 4. Router handlers and middleware returning generic IntoResponse types
  let mut router = Router::new();
  router
    .middleware(|req, p, next| -> Result<Response, ApiError> {
      if req.header_value("x-bad-mw").is_some() {
        return Err(ApiError::BadInput("mw rejected"));
      }
      Ok(next(req, p).header("x-mw", "ok"))
    })
    .get("/str", |_, _| "hello-str")
    .post("/tuple", |_, _| (201, "created-tuple"))
    .get("/http-err", |_, _| HttpError::PayloadTooLarge)
    .get("/res-413", |_, _| Err::<&'static str, HttpError>(HttpError::RequestBodyTooLarge { size: 99, limit: 12 }))
    .get("/res-502", |_, _| Err::<&'static str, HttpError>(HttpError::BodyTooLarge { size: 99, limit: 12 }))
    .get("/res-500", |_, _| Err::<&'static str, &str>("secret-router-err"))
    .get("/res-domain", |_, _| Err::<&'static str, ApiError>(ApiError::NotFound("no such record")))
    .fallback(|_, _| (404, "custom-fallback"));

  for (req, status, body) in [
    (Request::get("/str"), 200u16, "hello-str"),
    (Request::head("/str"), 200, ""),
    (Request::post("/tuple"), 201, "created-tuple"),
    (Request::get("/http-err"), 413, "HTTP request body exceeds maximum allowed size"),
    (Request::get("/res-413"), 413, "HTTP request body exceeds limit of 12 bytes"),
    (Request::get("/res-502"), 502, "upstream HTTP response body exceeds limit of 12 bytes"),
    (Request::get("/res-500"), 500, "internal HTTP request error"),
    (Request::get("/res-domain"), 404, "no such record"),
    (Request::get("/str").header("x-bad-mw", "1"), 400, "mw rejected"),
    (Request::get("/unknown"), 404, "custom-fallback"),
  ] {
    let resp = router.handle(req);
    assert_eq!((resp.status_code(), resp.body_text().unwrap()), (status, body));
  }
}

#[test]
fn wasi_http_router_nested_wildcards_head_allow_and_fallback_prefix_params() {
  use cordis_package_sdk::wasi_http::{Router, StreamingRouter};

  // 1. Wildcard-prefixed Router::nest with root, static, param, and fallback routes
  let mut wild_sub = Router::new();
  wild_sub
    .get("/", |_, p| format!("root:{}", p.get("rest").unwrap_or("<none>")))
    .get("/info", |_, p| format!("info:{}", p.get("rest").unwrap_or("<none>")))
    .get("/items/:id", |_, p| format!("item:{}:{}", p.get("rest").unwrap_or("<none>"), p.get("id").unwrap_or("<none>")));

  let mut wild_fb_sub = Router::new();
  wild_fb_sub.get("/status", |_, p| format!("status:{}", p.get("tail").unwrap_or("<none>"))).fallback(|req, p| (404, format!("wild-fb:{}@{}", p.get("tail").unwrap_or("<none>"), req.path())));

  // 2. Parameterized prefix with nested fallback + sibling route that must NOT receive leaked fallback params
  let mut org_sub = Router::new();
  org_sub
    .get("/members/:member", |_, p| format!("org={} member={}", p.get("org").unwrap_or("<none>"), p.get("member").unwrap_or("<none>")))
    .fallback(|req, p| (404, format!("org-fb:org={} path={}", p.get("org").unwrap_or("<none>"), req.path())));

  let mut app = Router::new();
  app
    .nest("/prefix/*rest", wild_sub)
    .nest("/files/*tail", wild_fb_sub)
    .nest("/orgs/:org", org_sub)
    .get("/:a/:b/special", |_, p| format!("sibling:a={} b={} org={}", p.get("a").unwrap_or("<none>"), p.get("b").unwrap_or("<none>"), p.get("org").unwrap_or("<none>")));

  for (req, status, body) in [
    (Request::get("/prefix"), 200u16, "root:"),
    (Request::get("/prefix/"), 200, "root:"),
    (Request::get("/prefix/a/b"), 200, "root:a/b"),
    (Request::get("/prefix/info"), 200, "info:"),
    (Request::get("/prefix/a/b/info"), 200, "info:a/b"),
    (Request::get("/prefix/items/42"), 200, "item::42"),
    (Request::get("/prefix/x/y/items/42"), 200, "item:x/y:42"),
    (Request::get("/files"), 404, "wild-fb:@/files"),
    (Request::get("/files/"), 404, "wild-fb:@/files/"),
    (Request::get("/files/status"), 200, "status:"),
    (Request::get("/files/dir/status"), 200, "status:dir"),
    (Request::get("/files/a/b/missing"), 404, "wild-fb:a/b/missing@/files/a/b/missing"),
    (Request::get("/orgs/acme/members/bob"), 200, "org=acme member=bob"),
    (Request::get("/orgs/acme/unknown"), 404, "org-fb:org=acme path=/orgs/acme/unknown"),
    (Request::get("/orgs/acme/special"), 200, "sibling:a=orgs b=acme org=<none>"),
  ] {
    let r = app.handle(req);
    assert_eq!((r.status_code(), r.body_text().unwrap()), (status, body));
  }

  let r405 = app.handle(Request::post("/files/dir/status"));
  assert_eq!((r405.status_code(), r405.header_value("allow")), (405, Some("GET, HEAD")));

  // 3. StreamingRouter wildcard-prefixed nest + fallback + prefix params + 405 HEAD Allow
  let mut stream_sub = StreamingRouter::new();
  stream_sub
    .get("/meta", |_, p, w| w.send(Response::text(format!("smeta:{}", p.get("rest").unwrap_or("<none>")))))
    .fallback(|_, p, w| w.send(Response::not_found(format!("sfb:{}", p.get("rest").unwrap_or("<none>")))));

  let mut stream_org = StreamingRouter::new();
  stream_org.fallback(|_, p, w| w.send(Response::not_found(format!("sorg:{}", p.get("org").unwrap_or("<none>")))));

  let mut stream_app = StreamingRouter::new();
  stream_app.nest("/stream/*rest", stream_sub).nest("/sorgs/:org", stream_org);

  for (req, status, body) in [
    (Request::get("/stream"), 404u16, "sfb:"),
    (Request::get("/stream/"), 404, "sfb:"),
    (Request::get("/stream/meta"), 200, "smeta:"),
    (Request::get("/stream/a/b/meta"), 200, "smeta:a/b"),
    (Request::get("/stream/a/b/other"), 404, "sfb:a/b/other"),
    (Request::get("/sorgs/beta/missing"), 404, "sorg:beta"),
  ] {
    let r = stream_app.handle_buffered(req).expect("streaming dispatch");
    assert_eq!((r.status_code(), r.body_text().unwrap()), (status, body));
  }
  let s405 = stream_app.handle_buffered(Request::delete("/stream/meta")).expect("405");
  assert_eq!((s405.status_code(), s405.header_value("allow")), (405, Some("GET, HEAD")));
}

#[test]
fn wasi_http_incoming_and_outgoing_trailers() {
  use cordis_package_sdk::wasi_http::{HttpHeaders, IncomingBodyStream, StreamingResponse, StreamingRouter};

  // 1. Incoming trailers: pre-EOF error, EOF resolution, and cached repeated calls
  let mut expected = HttpHeaders::new();
  expected.append("x-checksum", "sha256:abc123");
  expected.append("grpc-status", "0");

  let mut req_stream = IncomingBodyStream::from_request_bytes(b"hello").with_trailers(expected.clone());
  assert!(matches!(req_stream.trailers(), Err(HttpError::Transport(ref msg)) if msg.contains("EOF")));
  assert_eq!(req_stream.next_chunk(5).expect("chunk"), Some(b"hello".to_vec()));
  assert!(matches!(req_stream.trailers(), Err(HttpError::Transport(_))));
  assert_eq!(req_stream.next_chunk(5).expect("eof"), None);
  let first = req_stream.trailers().expect("trailers after EOF");
  let second = req_stream.trailers().expect("cached trailers");
  assert_eq!(first, Some(expected.clone()));
  assert_eq!(second, first);

  // 2. StreamingResponse::trailers forwarding
  let mut streaming_resp = StreamingResponse { status: 200, headers: HttpHeaders::new(), body: IncomingBodyStream::from_response_bytes(b"payload").with_trailers(expected.clone()), trailers: None };
  assert!(matches!(streaming_resp.trailers(), Err(HttpError::Transport(_))));
  assert_eq!(streaming_resp.read_body_to_end(64).expect("read body"), b"payload");
  assert_eq!(streaming_resp.trailers().expect("response trailers"), Some(expected.clone()));
  assert_eq!(streaming_resp.trailers().expect("cached response trailers"), Some(expected));

  // 3. Empty trailers (omitted and explicitly empty) and pre-EOF on empty body
  for mut stream in [IncomingBodyStream::from_request_bytes(b""), IncomingBodyStream::from_response_bytes(b"").with_trailers(HttpHeaders::new())] {
    assert!(matches!(stream.trailers(), Err(HttpError::Transport(_))));
    assert_eq!(stream.read_to_end(16).expect("empty read"), Vec::<u8>::new());
    assert_eq!(stream.trailers().expect("empty trailers"), None);
    assert_eq!(stream.trailers().expect("cached empty trailers"), None);
  }

  // 4. Outgoing trailers: valid, empty, suppressed on HEAD, forbidden, and invalid CRLF
  let mut router = StreamingRouter::new();
  router
    .get("/with-trailers", |_, _, w| {
      let mut out = w.start(200, HttpHeaders::new())?;
      out.write_str("streamed-body")?;
      let mut trailers = HttpHeaders::new();
      trailers.append("x-digest", "deadbeef");
      out.finish_with_trailers(trailers)
    })
    .get("/empty-trailers", |_, _, w| {
      let mut out = w.start(200, HttpHeaders::new())?;
      out.write_str("no-trailers")?;
      out.finish_with_trailers(HttpHeaders::new())
    })
    .get("/forbidden-trailer", |_, _, w| {
      let mut out = w.start(200, HttpHeaders::new())?;
      out.write_str("bad")?;
      let mut trailers = HttpHeaders::new();
      trailers.append("content-length", "3");
      out.finish_with_trailers(trailers)
    })
    .get("/invalid-trailer", |_, _, w| {
      let out = w.start(200, HttpHeaders::new())?;
      let mut trailers = HttpHeaders::new();
      trailers.append("x-bad\r\nname", "val");
      out.finish_with_trailers(trailers)
    });

  let ok = router.handle_buffered(Request::get("/with-trailers")).expect("valid outgoing trailers");
  assert_eq!((ok.status_code(), ok.body_text().unwrap()), (200, "streamed-body"));
  assert_eq!(ok.trailers().and_then(|t| t.get("x-digest")), Some("deadbeef"));

  let empty = router.handle_buffered(Request::get("/empty-trailers")).expect("empty outgoing trailers");
  assert_eq!((empty.status_code(), empty.body_text().unwrap()), (200, "no-trailers"));
  assert!(empty.trailers().is_none());

  let head = router.handle_buffered(Request::head("/with-trailers")).expect("HEAD suppresses body and trailers");
  assert_eq!((head.status_code(), head.body_text().unwrap()), (200, ""));
  assert!(head.trailers().is_none());

  for req in [Request::get("/forbidden-trailer"), Request::head("/forbidden-trailer"), Request::get("/invalid-trailer")] {
    let err = router.handle_buffered(req).expect_err("forbidden or invalid trailer must fail");
    assert!(matches!(err, HttpError::InvalidHeader(_)), "unexpected error: {err:?}");
  }

  // RFC 9110 Section 6.5.1 forbidden trailer fields must all be rejected.
  for forbidden in [
    "set-cookie", "authorization", "host", "transfer-encoding", "content-length", "content-type", "content-encoding", "content-range", "cache-control", "age", "date", "location", "www-authenticate",
    "cookie", "trailer", "te", "upgrade", "connection",
  ] {
    let mut r = StreamingRouter::new();
    let name = forbidden.to_owned();
    r.get("/t", move |_, _, w| {
      let mut out = w.start(200, HttpHeaders::new())?;
      out.write_str("x")?;
      let mut trailers = HttpHeaders::new();
      trailers.append(name.clone(), "val");
      out.finish_with_trailers(trailers)
    });
    let err = r.handle_buffered(Request::get("/t")).expect_err(&format!("forbidden trailer {forbidden} must fail"));
    assert!(matches!(err, HttpError::InvalidHeader(_)), "unexpected error for {forbidden}: {err:?}");
  }
}

#[test]
fn wasi_http_response_writer_send_validates_trailers_before_committing() {
  use cordis_package_sdk::wasi_http::{HttpHeaders, ResponseWriter, StreamingHttpHandler, StreamingRequest, StreamingRouter, dispatch_streaming_handler};

  fn mk_trailers(name: &str, value: &str) -> HttpHeaders {
    let mut trailers = HttpHeaders::new();
    trailers.append(name, value);
    trailers
  }

  struct SendTrailersHandler;
  impl StreamingHttpHandler for SendTrailersHandler {
    fn handle(request: StreamingRequest, response: ResponseWriter) -> Result<(), HttpError> {
      match request.path() {
        "/valid" => response.send(Response::text("ok-body").header("x-hdr", "1").with_trailers(mk_trailers("x-digest", "abc123"))),
        "/empty-some" => {
          let mut resp = Response::text("empty-trailers-body");
          resp.trailers = Some(HttpHeaders::new());
          response.send(resp)
        }
        "/forbidden" => response.send(Response::text("bad").with_trailers(mk_trailers("content-length", "3"))),
        "/invalid" => response.send(Response::text("bad").with_trailers(mk_trailers("x-bad\r\nname", "val"))),
        "/forbidden-swallow" => {
          let err = response.send(Response::text("bad").with_trailers(mk_trailers("set-cookie", "a=1"))).expect_err("forbidden trailer must fail");
          assert!(matches!(err, HttpError::InvalidHeader(_)), "unexpected error: {err:?}");
          Ok(())
        }
        "/invalid-swallow" => {
          let err = response.send(Response::text("bad").with_trailers(mk_trailers("x-bad\r\nname", "val"))).expect_err("invalid trailer must fail");
          assert!(matches!(err, HttpError::InvalidHeader(_)), "unexpected error: {err:?}");
          Ok(())
        }
        _ => response.send(Response::not_found("missing")),
      }
    }
  }

  let valid = dispatch_streaming_handler::<SendTrailersHandler>(Request::get("/valid")).expect("valid trailers via ResponseWriter::send");
  assert_eq!((valid.status_code(), valid.body_text().unwrap(), valid.header_value("x-hdr")), (200, "ok-body", Some("1")));
  assert_eq!(valid.trailers().and_then(|t| t.get("x-digest")), Some("abc123"));

  let empty_some = dispatch_streaming_handler::<SendTrailersHandler>(Request::get("/empty-some")).expect("Some(empty) trailers treated as absent");
  assert_eq!((empty_some.status_code(), empty_some.body_text().unwrap()), (200, "empty-trailers-body"));
  assert!(empty_some.trailers().is_none());

  for path in ["/forbidden", "/invalid"] {
    let err = dispatch_streaming_handler::<SendTrailersHandler>(Request::get(path)).expect_err("invalid/forbidden trailer must fail");
    assert!(matches!(err, HttpError::InvalidHeader(_)), "path {path}: {err:?}");
  }

  for path in ["/forbidden-swallow", "/invalid-swallow"] {
    let err = dispatch_streaming_handler::<SendTrailersHandler>(Request::get(path)).expect_err("slot must remain uncommitted after trailer error");
    assert!(matches!(err, HttpError::Transport(ref msg) if msg.contains("without starting a response")), "path {path}: {err:?}");
  }

  let mut router = StreamingRouter::new();
  router
    .get("/valid", |_, _, w| w.send(Response::text("router-body").header("x-route", "ok").with_trailers(mk_trailers("x-digest", "deadbeef"))))
    .get("/empty-some", |_, _, w| {
      let mut resp = Response::text("router-empty");
      resp.trailers = Some(HttpHeaders::new());
      w.send(resp)
    })
    .get("/forbidden", |_, _, w| w.send(Response::text("bad").with_trailers(mk_trailers("content-length", "3"))))
    .get("/invalid", |_, _, w| w.send(Response::text("bad").with_trailers(mk_trailers("x-bad\r\nname", "val"))))
    .get("/forbidden-swallow", |_, _, w| {
      let err = w.send(Response::text("bad").with_trailers(mk_trailers("content-length", "3"))).expect_err("forbidden trailer must fail");
      assert!(matches!(err, HttpError::InvalidHeader(_)), "unexpected error: {err:?}");
      Ok(())
    })
    .get("/invalid-swallow", |_, _, w| {
      let err = w.send(Response::text("bad").with_trailers(mk_trailers("x-bad\r\nname", "val"))).expect_err("invalid trailer must fail");
      assert!(matches!(err, HttpError::InvalidHeader(_)), "unexpected error: {err:?}");
      Ok(())
    });

  let r_get = router.handle_buffered(Request::get("/valid")).expect("GET via StreamingRouter::handle_buffered");
  assert_eq!((r_get.status_code(), r_get.body_text().unwrap(), r_get.header_value("x-route")), (200, "router-body", Some("ok")));
  assert_eq!(r_get.trailers().and_then(|t| t.get("x-digest")), Some("deadbeef"));

  let r_head = router.handle_buffered(Request::head("/valid")).expect("HEAD fallback suppresses body and trailers in ResponseWriter::send");
  assert_eq!((r_head.status_code(), r_head.body_text().unwrap(), r_head.header_value("x-route")), (200, "", Some("ok")));
  assert!(r_head.trailers().is_none());

  let r_empty = router.handle_buffered(Request::get("/empty-some")).expect("Some(empty) trailers via StreamingRouter");
  assert_eq!((r_empty.status_code(), r_empty.body_text().unwrap()), (200, "router-empty"));
  assert!(r_empty.trailers().is_none());

  for req in [Request::get("/forbidden"), Request::head("/forbidden"), Request::get("/invalid"), Request::head("/invalid")] {
    let err = router.handle_buffered(req).expect_err("invalid/forbidden trailer must fail");
    assert!(matches!(err, HttpError::InvalidHeader(_)), "unexpected error: {err:?}");
  }

  for req in [Request::get("/forbidden-swallow"), Request::head("/forbidden-swallow"), Request::get("/invalid-swallow"), Request::head("/invalid-swallow")] {
    let err = router.handle_buffered(req).expect_err("slot must remain uncommitted after trailer error");
    assert!(matches!(err, HttpError::Transport(ref msg) if msg.contains("without starting a response")), "unexpected error: {err:?}");
  }
}

#[test]
fn wasi_http_router_head_fallback_strips_body_and_trailers() {
  use cordis_package_sdk::wasi_http::{HttpHeaders, Router};

  let mut router = Router::new();
  router.get("/report", |_, _| {
    let mut trailers = HttpHeaders::new();
    trailers.append("x-digest", "sha256:999");
    Response::text("report-body").header("x-report", "v1").with_trailers(trailers)
  });

  let get_resp = router.handle(Request::get("/report"));
  assert_eq!((get_resp.status_code(), get_resp.body_text().unwrap()), (200, "report-body"));
  assert_eq!((get_resp.header_value("content-type"), get_resp.header_value("x-report")), (Some(TEXT_CONTENT_TYPE), Some("v1")));
  assert_eq!(get_resp.trailers().and_then(|t| t.get("x-digest")), Some("sha256:999"));

  let head_resp = router.handle(Request::head("/report"));
  assert_eq!((head_resp.status_code(), head_resp.body_text().unwrap()), (200, ""));
  assert_eq!((head_resp.header_value("content-type"), head_resp.header_value("x-report")), (Some(TEXT_CONTENT_TYPE), Some("v1")));
  assert!(head_resp.trailers().is_none());
}

#[test]
fn wasi_http_streaming_head_suppresses_body_and_trailers_across_all_paths() {
  use cordis_package_sdk::wasi_http::{HttpHeaders, ResponseWriter, StreamingHttpHandler, StreamingRequest, StreamingRouter, dispatch_streaming_handler};

  fn mk_trailers(k: &str, v: &str) -> HttpHeaders {
    let mut t = HttpHeaders::new();
    t.append(k, v);
    t
  }

  struct DirectStreamingHandler;
  impl StreamingHttpHandler for DirectStreamingHandler {
    fn handle(request: StreamingRequest, response: ResponseWriter) -> Result<(), HttpError> {
      match request.path() {
        "/stream" => {
          let mut hdrs = HttpHeaders::new();
          hdrs.append("content-type", TEXT_CONTENT_TYPE);
          hdrs.append("etag", "\"v1\"");
          hdrs.append("x-content-length", "12");
          let mut out = response.start(200, hdrs)?;
          out.write_str("hello ")?;
          out.write_str("world!")?;
          out.finish_with_trailers(mk_trailers("x-digest", "sha256:aaa"))
        }
        "/send" => response.send(Response::text("sent-payload").header("etag", "\"v2\"").header("x-content-length", "12").with_trailers(mk_trailers("x-digest", "sha256:bbb"))),
        "/bad-trailer" => response.send(Response::text("bad").with_trailers(mk_trailers("content-length", "3"))),
        _ => response.send(Response::not_found("missing")),
      }
    }
  }

  // 1. dispatch_streaming_handler: GET keeps body+trailers; HEAD suppresses both while preserving headers
  let get_stream = dispatch_streaming_handler::<DirectStreamingHandler>(Request::get("/stream")).expect("GET /stream");
  assert_eq!((get_stream.status_code(), get_stream.body_text().unwrap()), (200, "hello world!"));
  assert_eq!((get_stream.header_value("etag"), get_stream.header_value("x-content-length")), (Some("\"v1\""), Some("12")));
  assert_eq!(get_stream.trailers().and_then(|t| t.get("x-digest")), Some("sha256:aaa"));

  for (path, etag) in [("/stream", "\"v1\""), ("/send", "\"v2\"")] {
    let head = dispatch_streaming_handler::<DirectStreamingHandler>(Request::head(path)).expect("HEAD direct streaming handler");
    assert_eq!((head.status_code(), head.body_text().unwrap()), (200, ""), "path {path}");
    assert_eq!((head.header_value("content-type"), head.header_value("etag"), head.header_value("x-content-length")), (Some(TEXT_CONTENT_TYPE), Some(etag), Some("12")), "path {path}");
    assert!(head.trailers().is_none(), "path {path} must suppress trailers");
  }
  assert!(matches!(dispatch_streaming_handler::<DirectStreamingHandler>(Request::head("/bad-trailer")), Err(HttpError::InvalidHeader(_))));

  // 2. StreamingRouter::handle_buffered across direct .head(), .any(), .fallback(), HEAD-to-GET, 405, and middleware short-circuit
  let mut router = StreamingRouter::new();
  router
    .middleware(|req, p, w, next| {
      if req.header_value("x-deny").is_some() {
        return w.send(Response::forbidden("denied-body").header("x-mw", "blocked").with_trailers(mk_trailers("x-mw-trailer", "1")));
      }
      next(req, p, w)
    })
    .head("/direct-head", |_, _, w| {
      let mut hdrs = HttpHeaders::new();
      hdrs.append("content-type", TEXT_CONTENT_TYPE);
      hdrs.append("etag", "\"direct\"");
      hdrs.append("x-content-length", "99");
      let mut out = w.start(200, hdrs)?;
      out.write_str("must-not-appear")?;
      out.finish_with_trailers(mk_trailers("x-digest", "drop-me"))
    })
    .head("/direct-head-send", |_, _, w| w.send(Response::text("must-not-appear").header("etag", "\"direct-send\"").with_trailers(mk_trailers("x-digest", "drop-me"))))
    .get("/get-only", |_, _, w| w.send(Response::text("get-payload").header("etag", "\"get\"").header("x-content-length", "11").with_trailers(mk_trailers("x-digest", "sha256:get"))))
    .any("/any-route", |req, _, w| w.send(Response::text(format!("any:{}", req.method())).header("etag", "\"any\"").with_trailers(mk_trailers("x-digest", "sha256:any"))))
    .post("/post-only", |_, _, w| w.send(Response::created("created")))
    .fallback(|req, _, w| w.send(Response::not_found(format!("fb:{}", req.path())).header("x-fallback", "1").with_trailers(mk_trailers("x-fb-trailer", "drop"))));

  // Non-HEAD sanity checks
  let get_any = router.handle_buffered(Request::get("/any-route")).expect("GET /any-route");
  assert_eq!((get_any.status_code(), get_any.body_text().unwrap(), get_any.trailers().and_then(|t| t.get("x-digest"))), (200, "any:GET", Some("sha256:any")));
  let get_fb = router.handle_buffered(Request::get("/missing")).expect("GET /missing fallback");
  assert_eq!((get_fb.status_code(), get_fb.body_text().unwrap(), get_fb.trailers().and_then(|t| t.get("x-fb-trailer"))), (404, "fb:/missing", Some("drop")));

  // All HEAD paths must produce empty body and no trailers while preserving status and explicit headers
  for (req, status, hdr_k, hdr_v) in [
    (Request::head("/direct-head"), 200u16, "x-content-length", "99"),
    (Request::head("/direct-head-send"), 200, "etag", "\"direct-send\""),
    (Request::head("/get-only"), 200, "x-content-length", "11"),
    (Request::head("/any-route"), 200, "etag", "\"any\""),
    (Request::head("/missing"), 404, "x-fallback", "1"),
    (Request::head("/post-only"), 405, "allow", "POST"),
    (Request::head("/get-only").header("x-deny", "1"), 403, "x-mw", "blocked"),
  ] {
    let resp = router.handle_buffered(req).expect("HEAD streaming router dispatch");
    assert_eq!((resp.status_code(), resp.body_text().unwrap()), (status, ""), "expected empty body for status {status}");
    assert!(resp.trailers().is_none(), "expected no trailers for status {status}");
    assert_eq!(resp.header_value(hdr_k), Some(hdr_v), "expected header {hdr_k}={hdr_v}");
  }

  // Default 404 (no fallback registered) also suppresses body on HEAD while keeping GET body
  let bare = StreamingRouter::new();
  let bare_get = bare.handle_buffered(Request::get("/nope")).expect("GET 404");
  assert_eq!((bare_get.status_code(), bare_get.body_text().unwrap()), (404, "Not Found"));
  let bare_head = bare.handle_buffered(Request::head("/nope")).expect("HEAD 404");
  assert_eq!((bare_head.status_code(), bare_head.body_text().unwrap(), bare_head.header_value("content-type")), (404, "", Some(TEXT_CONTENT_TYPE)));
  assert!(bare_head.trailers().is_none());
}

#[test]
fn wasi_http_request_extensions_and_middleware_context() {
  use cordis_package_sdk::wasi_http::{Extensions, Router, StreamingRouter};

  #[derive(Debug, Clone, PartialEq, Eq)]
  struct TenantId(String);
  #[derive(Debug, Clone, PartialEq, Eq)]
  struct TraceId(u64);

  // 1. Standalone Extensions container operations
  let mut ext = Extensions::new();
  assert_eq!((ext.is_empty(), ext.len(), ext.contains::<TraceId>()), (true, 0, false));
  assert_eq!(ext.insert(TraceId(10)), None);
  assert_eq!(ext.insert(TraceId(20)), Some(TraceId(10)));
  assert_eq!((ext.len(), ext.is_empty(), ext.contains::<TraceId>()), (1, false, true));
  assert_eq!(ext.get::<TraceId>(), Some(&TraceId(20)));
  if let Some(t) = ext.get_mut::<TraceId>() {
    t.0 += 5;
  }
  assert_eq!(ext.get::<TraceId>(), Some(&TraceId(25)));
  assert_eq!(ext.remove::<TraceId>(), Some(TraceId(25)));
  assert!(ext.is_empty() && ext.remove::<TraceId>().is_none());
  ext.insert(TenantId("acme".into()));
  ext.clear();
  assert!(ext.is_empty());

  // 2. Request<B> extension ergonomics, Clone independence, PartialEq semantics, and map_body preservation
  let mut req = Request::get("/items").with_extension(TenantId("acme".into()));
  assert_eq!(req.insert_extension(TraceId(7)), None);
  assert_eq!(req.extension::<TenantId>(), Some(&TenantId("acme".into())));
  assert_eq!(req.extensions().len(), 2);

  let mut cloned = req.clone();
  assert_eq!(cloned, req);
  if let Some(t) = cloned.extension_mut::<TraceId>() {
    t.0 = 99;
  }
  assert_eq!(req.extension::<TraceId>(), Some(&TraceId(7)));
  assert_eq!(cloned.extension::<TraceId>(), Some(&TraceId(99)));
  // PartialEq compares HTTP request fields, ignoring type-erased extensions (matching http::Request)
  assert_eq!(cloned, Request::get("/items"));
  assert!(format!("{req:?}").contains("Extensions"));

  let mapped = req.map_body(|b| b.len());
  assert_eq!(mapped.body, 0);
  assert_eq!(mapped.extension::<TenantId>(), Some(&TenantId("acme".into())));
  assert_eq!(mapped.extension::<TraceId>(), Some(&TraceId(7)));

  // 3. Middleware-to-handler typed context passing in Router
  let mut router = Router::new();
  router
    .middleware(|mut req, p, next| {
      if let Some(tenant) = req.header_value("x-tenant").map(str::to_owned) {
        req.insert_extension(TenantId(tenant));
      }
      req.insert_extension(TraceId(100));
      next(req, p)
    })
    .layer(|mut req, p, next| {
      if let Some(trace) = req.extension_mut::<TraceId>() {
        trace.0 += 1;
      }
      next(req, p)
    })
    .get("/whoami", |mut req, _| {
      let tenant = req.remove_extension::<TenantId>().map_or_else(|| "anon".to_owned(), |t| t.0);
      let trace = req.extension::<TraceId>().map_or(0, |t| t.0);
      assert!(req.extension::<TenantId>().is_none());
      Response::text(format!("{tenant}:{trace}"))
    });

  assert_eq!(router.handle(Request::get("/whoami").header("x-tenant", "cordis")).body_text().unwrap(), "cordis:101");
  assert_eq!(router.handle(Request::get("/whoami")).body_text().unwrap(), "anon:101");

  // 4. Pre-populated extensions and middleware-to-handler context passing in StreamingRouter
  let mut srouter = StreamingRouter::new();
  srouter
    .middleware(|mut req, p, w, next| {
      req.insert_extension(TraceId(555));
      next(req, p, w)
    })
    .get("/stream-ctx", |req, _, w| {
      let tenant = req.extension::<TenantId>().map_or("none", |t| t.0.as_str());
      let trace = req.extension::<TraceId>().map_or(0, |t| t.0);
      w.send(Response::text(format!("{tenant}:{trace}")))
    });

  let sreq = Request::get("/stream-ctx").with_extension(TenantId("edge".into()));
  let sresp = srouter.handle_buffered(sreq).expect("streaming ctx");
  assert_eq!((sresp.status_code(), sresp.body_text().unwrap()), (200, "edge:555"));
}

#[test]
fn wasi_http_stateful_router_and_streaming_router() {
  use cordis_package_sdk::wasi_http::{Router, StreamingRouter};
  use std::sync::atomic::{AtomicUsize, Ordering};

  struct AppState {
    service: String,
    hits: AtomicUsize,
  }
  struct AdminState {
    realm: String,
  }
  #[derive(Debug, Clone, PartialEq, Eq)]
  struct ServiceTag(String);

  // 1. Stateful Router::with_state with stateful + stateless routes, middleware, nesting, and fallback
  let mut shared_sub = Router::with_state(AppState { service: "unused-parent-wins".into(), hits: AtomicUsize::new(0) });
  shared_sub
    .middleware_with_state(|req, p, state, next| next(req, p, state).header("x-sub-svc", state.service.as_str()))
    .get_with_state("/items/:id", |_, p, state| {
      let n = state.hits.fetch_add(1, Ordering::Relaxed) + 1;
      Response::text(format!("{}:{}:{}", state.service, p.get("id").unwrap_or(""), n))
    })
    .fallback_with_state(|req, _, state| Response::not_found(format!("sub-404:{}:{}", state.service, req.path())));

  let mut admin_sub = Router::with_state(AdminState { realm: "ops".into() });
  admin_sub
    .middleware_with_state(|req, p, state, next| next(req, p, state).header("x-realm", state.realm.as_str()))
    .get_with_state("/status", |_, _, state| Response::text(format!("admin:{}", state.realm)))
    .fallback_with_state(|req, _, state| Response::not_found(format!("admin-404:{}:{}", state.realm, req.path())));

  let mut health_stateless = Router::new();
  health_stateless.get("/ping", |_, _| Response::text("pong"));

  let mut app = Router::with_state(AppState { service: "gateway".into(), hits: AtomicUsize::new(0) });
  app.state_mut().service = "gateway-v2".into();
  assert_eq!(app.state().service, "gateway-v2");

  app
    .middleware_with_state(|mut req, p, state, next| {
      req.insert_extension(ServiceTag(state.service.clone()));
      next(req, p, state).header("x-outer-svc", state.service.as_str())
    })
    // Stateless middleware must still forward &AppState to downstream stateful handlers
    .layer(|req, p, next| next(req, p).header("x-stateless-mw", "1"))
    .get("/stateless", |req, _| Response::text(req.extension::<ServiceTag>().map_or("none", |t| t.0.as_str())))
    .post_with_state("/submit", |_, _, state| Response::created(format!("submitted:{}", state.service)))
    .nest("/api", shared_sub)
    .nest_with_state("/admin", admin_sub)
    .merge_with_state(health_stateless)
    .fallback_with_state(|req, _, state| Response::not_found(format!("root-404:{}:{}", state.service, req.path())));

  for (req, status, body, hdrs) in [
    (Request::get("/api/items/42"), 200u16, "gateway-v2:42:1", &[("x-outer-svc", "gateway-v2"), ("x-sub-svc", "gateway-v2"), ("x-stateless-mw", "1")][..]),
    (Request::get("/api/items/43"), 200, "gateway-v2:43:2", &[("x-outer-svc", "gateway-v2")]),
    (Request::get("/api/missing"), 404, "sub-404:gateway-v2:/api/missing", &[("x-sub-svc", "gateway-v2")]),
    (Request::get("/admin/status"), 200, "admin:ops", &[("x-outer-svc", "gateway-v2"), ("x-realm", "ops")]),
    (Request::get("/admin/nope"), 404, "admin-404:ops:/admin/nope", &[("x-realm", "ops")]),
    (Request::get("/ping"), 200, "pong", &[("x-outer-svc", "gateway-v2")]),
    (Request::get("/stateless"), 200, "gateway-v2", &[("x-stateless-mw", "1")]),
    (Request::post("/submit"), 201, "submitted:gateway-v2", &[("x-outer-svc", "gateway-v2")]),
    (Request::get("/nowhere"), 404, "root-404:gateway-v2:/nowhere", &[("x-outer-svc", "gateway-v2")]),
  ] {
    let r = app.handle(req);
    assert_eq!((r.status_code(), r.body_text().unwrap()), (status, body));
    for &(k, v) in hdrs {
      assert_eq!(r.header_value(k), Some(v));
    }
  }
  assert_eq!(app.state().hits.load(Ordering::Relaxed), 2);

  // into_stateless converts Router<AppState> into Router<()> while preserving state in routes, middleware, and 405
  let stateless_app: Router = app.into_stateless();
  let r_ok = stateless_app.handle(Request::get("/api/items/99"));
  assert_eq!((r_ok.status_code(), r_ok.body_text().unwrap(), r_ok.header_value("x-outer-svc")), (200, "gateway-v2:99:3", Some("gateway-v2")));
  let r_405 = stateless_app.handle(Request::delete("/submit"));
  assert_eq!((r_405.status_code(), r_405.header_value("allow"), r_405.header_value("x-outer-svc")), (405, Some("POST"), Some("gateway-v2")));

  // 2. Stateful StreamingRouter::with_state with middleware, nesting, fallback, HEAD suppression, and into_stateless
  let mut stream_admin = StreamingRouter::with_state(AdminState { realm: "stream-ops".into() });
  stream_admin.get_with_state("/info", |_, _, w, state| w.send(Response::text(format!("s-admin:{}", state.realm))));

  let mut sapp = StreamingRouter::with_state(AppState { service: "stream-gw".into(), hits: AtomicUsize::new(0) });
  sapp
    .middleware_with_state(|mut req, p, w, state, next| {
      req.insert_extension(ServiceTag(state.service.clone()));
      next(req, p, w, state)
    })
    .layer(|req, p, w, next| next(req, p, w))
    .get_with_state("/count/:id", |req, p, w, state| {
      let n = state.hits.fetch_add(1, Ordering::Relaxed) + 1;
      let tag = req.extension::<ServiceTag>().map_or("none", |t| t.0.as_str());
      w.send(Response::text(format!("{tag}:{}:{n}", p.get("id").unwrap_or(""))).header("x-svc", state.service.as_str()))
    })
    .nest_with_state("/admin", stream_admin)
    .fallback_with_state(|req, _, w, state| w.send(Response::not_found(format!("s-404:{}:{}", state.service, req.path()))));

  let s1 = sapp.handle_buffered(Request::get("/count/7")).expect("stream stateful GET");
  assert_eq!((s1.status_code(), s1.body_text().unwrap(), s1.header_value("x-svc")), (200, "stream-gw:7:1", Some("stream-gw")));

  let s_head = sapp.handle_buffered(Request::head("/count/7")).expect("stream stateful HEAD");
  assert_eq!((s_head.status_code(), s_head.body_text().unwrap(), s_head.header_value("x-svc")), (200, "", Some("stream-gw")));

  let s_admin = sapp.handle_buffered(Request::get("/admin/info")).expect("stream nested stateful GET");
  assert_eq!((s_admin.status_code(), s_admin.body_text().unwrap()), (200, "s-admin:stream-ops"));

  let s_fb = sapp.handle_buffered(Request::get("/unknown")).expect("stream stateful fallback");
  assert_eq!((s_fb.status_code(), s_fb.body_text().unwrap()), (404, "s-404:stream-gw:/unknown"));

  let stateless_stream: StreamingRouter = sapp.into_stateless();
  let s_after = stateless_stream.handle_buffered(Request::get("/count/8")).expect("stream into_stateless");
  assert_eq!((s_after.status_code(), s_after.body_text().unwrap()), (200, "stream-gw:8:3"));
}

#[test]
fn wasi_http_router_large_static_route_table_and_precedence() {
  use cordis_package_sdk::wasi_http::Router;

  const FLAT_ROUTES: usize = 1_024;
  const SUB_ROUTES: usize = 256;

  let mut router = Router::new();
  for i in 0..FLAT_ROUTES {
    let path = format!("/api/v1/resource_{i:04}");
    router.get(&path, move |_, _| Response::text(format!("flat:{i}")));
  }
  // Overwrite an existing static route and register a second HTTP method on the same static path.
  router
    .get("/api/v1/resource_0512", |_, _| Response::text("flat:512:updated"))
    .post("/api/v1/resource_0512", |_, _| Response::created("flat:512:post"))
    // Register parameter and wildcard routes alongside the large static table to verify static precedence.
    .get("/api/v1/:fallback_id", |_, p| Response::text(format!("param:{}", p.get("fallback_id").unwrap_or(""))))
    .get("/api/*rest", |_, p| Response::text(format!("wild:{}", p.get("rest").unwrap_or(""))));

  // Nest a sub-router with many static routes and scoped middleware (exercises StaticChildren::map_handlers and merge_from).
  let mut sub = Router::new();
  sub.middleware(|req, p, next| next(req, p).header("x-nested", "1"));
  for i in 0..SUB_ROUTES {
    let path = format!("/item_{i:03}/detail");
    sub.get(&path, move |_, _| Response::text(format!("nested:{i}")));
  }
  // Also merge overlapping static siblings under /api/v1 via nest.
  let mut extra_v1 = Router::new();
  for i in 0..64usize {
    let path = format!("/extra_{i:02}");
    extra_v1.get(&path, move |_, _| Response::text(format!("extra:{i}")));
  }
  router.nest("/catalog", sub).nest("/api/v1", extra_v1);

  // Verify every flat static route resolves accurately.
  for i in 0..FLAT_ROUTES {
    let resp = router.handle(Request::get(format!("/api/v1/resource_{i:04}")));
    let expected = if i == 512 { String::from("flat:512:updated") } else { format!("flat:{i}") };
    assert_eq!((resp.status_code(), resp.body_text().unwrap()), (200, expected.as_str()));
  }

  // Verify second method, 405 Allow header, param fallback, wildcard fallback, and 404 miss.
  let post_512 = router.handle(Request::post("/api/v1/resource_0512"));
  assert_eq!((post_512.status_code(), post_512.body_text().unwrap()), (201, "flat:512:post"));
  let del_512 = router.handle(Request::delete("/api/v1/resource_0512"));
  assert_eq!((del_512.status_code(), del_512.header_value("allow")), (405, Some("GET, HEAD, POST")));
  assert_eq!(router.handle(Request::get("/api/v1/not_in_static_table")).body_text().unwrap(), "param:not_in_static_table");
  assert_eq!(router.handle(Request::get("/api/v2/other/path")).body_text().unwrap(), "wild:v2/other/path");
  assert_eq!(router.handle(Request::get("/completely/unknown")).status_code(), 404);

  // Verify all nested and merged static routes resolve with their middleware intact.
  for i in 0..SUB_ROUTES {
    let resp = router.handle(Request::get(format!("/catalog/item_{i:03}/detail")));
    assert_eq!((resp.status_code(), resp.body_text().unwrap(), resp.header_value("x-nested")), (200, format!("nested:{i}").as_str(), Some("1")));
  }
  for i in 0..64usize {
    let resp = router.handle(Request::get(format!("/api/v1/extra_{i:02}")));
    assert_eq!((resp.status_code(), resp.body_text().unwrap()), (200, format!("extra:{i}").as_str()));
  }
}

#[test]
fn wasi_http_router_backtracking_after_heap_spill_and_owned_wildcard() {
  use cordis_package_sdk::wasi_http::{Router, StreamingRouter};

  // 1. 5+ parameter spill followed by truncate(0) and truncate(mark > 0) backtracking
  let mut router = Router::new();
  router
    .get("/:a/:b/:c/:d/:e/only", |_, p| {
      Response::text(format!("five:{},{},{},{},{}", p.get("a").unwrap_or(""), p.get("b").unwrap_or(""), p.get("c").unwrap_or(""), p.get("d").unwrap_or(""), p.get("e").unwrap_or("")))
    })
    .get("/*rest", |_, p| Response::text(format!("wild:{}", p.get("rest").unwrap_or("<none>"))))
    .get("/scoped/:p1/:p2/:p3/:p4/:p5/only", |_, p| Response::text(format!("scoped5:{}", p.get("p5").unwrap_or(""))))
    .get("/scoped/:p1/*tail", |_, p| Response::text(format!("scoped-wild:{}|{}", p.get("p1").unwrap_or("<none>"), p.get("tail").unwrap_or("<none>"))));

  for (path, expected) in [
    ("/1/2/3/4/5/only", "five:1,2,3,4,5"),
    ("/1/2/3/4/5/other", "wild:1/2/3/4/5/other"),
    ("/a/b/c/d/e/f/g", "wild:a/b/c/d/e/f/g"),
    ("/scoped/s1/s2/s3/s4/s5/only", "scoped5:s5"),
    ("/scoped/s1/s2/s3/s4/s5/other", "scoped-wild:s1|s2/s3/s4/s5/other"),
  ] {
    let resp = router.handle(Request::get(path));
    assert_eq!((resp.status_code(), resp.body_text().unwrap()), (200, expected), "path {path}");
  }

  // 2. Cow::Owned wildcard normalization ("//") backtracking at mark == 0 and mark > 0
  let mut owned_sub = Router::new();
  owned_sub.get("/only", |_, p| Response::text(format!("only:{}", p.get("w").unwrap_or("<none>")))).get("/", |_, p| Response::text(format!("leaf:{}", p.get("w").unwrap_or("<none>"))));

  let mut scoped_owned_sub = Router::new();
  scoped_owned_sub
    .get("/only", |_, p| Response::text(format!("sonly:{}|{}", p.get("p1").unwrap_or("<none>"), p.get("w").unwrap_or("<none>"))))
    .get("/", |_, p| Response::text(format!("sleaf:{}|{}", p.get("p1").unwrap_or("<none>"), p.get("w").unwrap_or("<none>"))));

  let mut owned_router = Router::new();
  owned_router.nest("/w/*w", owned_sub).nest("/p/:p1/*w", scoped_owned_sub);

  for (path, expected) in [("/w/a//b/c/only", "only:a/b/c"), ("/w/a//b/c/other", "leaf:a/b/c/other"), ("/p/x1/a//b/c/only", "sonly:x1|a/b/c"), ("/p/x1/a//b/c/other", "sleaf:x1|a/b/c/other")] {
    let resp = owned_router.handle(Request::get(path));
    assert_eq!((resp.status_code(), resp.body_text().unwrap()), (200, expected), "path {path}");
  }

  // 3. Same 5+ parameter and Cow::Owned wildcard backtracking on StreamingRouter
  let mut s_owned_sub = StreamingRouter::new();
  s_owned_sub
    .get("/only", |_, p, w| w.send(Response::text(format!("sonly:{}", p.get("w").unwrap_or("<none>")))))
    .get("/", |_, p, w| w.send(Response::text(format!("sleaf:{}", p.get("w").unwrap_or("<none>")))));

  let mut srouter = StreamingRouter::new();
  srouter
    .get("/:a/:b/:c/:d/:e/only", |_, p, w| w.send(Response::text(format!("sfive:{}", p.get("e").unwrap_or("")))))
    .get("/*rest", |_, p, w| w.send(Response::text(format!("swild:{}", p.get("rest").unwrap_or("<none>")))))
    .nest("/sw/*w", s_owned_sub);

  for (path, expected) in [("/1/2/3/4/5/other", "swild:1/2/3/4/5/other"), ("/sw/a//b/c/other", "sleaf:a/b/c/other")] {
    let resp = srouter.handle_buffered(Request::get(path)).expect("streaming backtrack");
    assert_eq!((resp.status_code(), resp.body_text().unwrap()), (200, expected), "path {path}");
  }
}

#[test]
fn wasi_http_router_head_suppresses_body_and_trailers_across_all_response_kinds() {
  use cordis_package_sdk::wasi_http::{HttpHeaders, Router};

  fn mk_trailers(k: &str, v: &str) -> HttpHeaders {
    let mut t = HttpHeaders::new();
    t.append(k, v);
    t
  }

  let mut router = Router::new();
  router
    .middleware(|req, p, next| {
      if req.header_value("x-deny").is_some() {
        return Response::forbidden("denied-body").header("x-mw", "blocked").with_trailers(mk_trailers("x-mw-trailer", "1"));
      }
      let mut resp = next(req, p).header("x-mw", "pass");
      if resp.header_value("x-mw-append").is_some() {
        resp.body.extend_from_slice(b"-mw-extra");
        resp.trailers = Some(mk_trailers("x-mw-post-trailer", "2"));
      }
      resp
    })
    .head("/explicit-head", |_, _| Response::text("explicit-head-body").header("etag", "\"explicit\"").with_trailers(mk_trailers("x-digest", "drop")))
    .get("/get-fallback", |_, _| Response::text("get-body").header("etag", "\"get\"").header("x-mw-append", "1").with_trailers(mk_trailers("x-digest", "sha256:get")))
    .any("/any-route", |req, _| Response::text(format!("any:{}", req.method())).header("etag", "\"any\"").with_trailers(mk_trailers("x-digest", "sha256:any")))
    .post("/post-only", |_, _| Response::created("created"))
    .fallback(|req, _| Response::not_found(format!("fb:{}", req.path())).header("x-fallback", "1").with_trailers(mk_trailers("x-fb-trailer", "drop")));

  // Non-HEAD sanity checks preserve bodies and trailers
  let get_fb = router.handle(Request::get("/get-fallback"));
  assert_eq!((get_fb.status_code(), get_fb.body_text().unwrap()), (200, "get-body-mw-extra"));
  assert_eq!(get_fb.trailers().and_then(|t| t.get("x-mw-post-trailer")), Some("2"));
  let get_any = router.handle(Request::get("/any-route"));
  assert_eq!((get_any.status_code(), get_any.body_text().unwrap(), get_any.trailers().and_then(|t| t.get("x-digest"))), (200, "any:GET", Some("sha256:any")));
  let get_missing = router.handle(Request::get("/missing"));
  assert_eq!((get_missing.status_code(), get_missing.body_text().unwrap(), get_missing.trailers().and_then(|t| t.get("x-fb-trailer"))), (404, "fb:/missing", Some("drop")));

  // Every HEAD response kind strips body and trailers while preserving status and headers
  for (req, status, hdr_k, hdr_v) in [
    (Request::head("/explicit-head"), 200u16, "etag", "\"explicit\""),
    (Request::head("/get-fallback"), 200, "etag", "\"get\""),
    (Request::head("/any-route"), 200, "etag", "\"any\""),
    (Request::head("/missing"), 404, "x-fallback", "1"),
    (Request::head("/post-only"), 405, "allow", "POST"),
    (Request::head("/get-fallback").header("x-deny", "1"), 403, "x-mw", "blocked"),
  ] {
    let resp = router.handle(req);
    assert_eq!((resp.status_code(), resp.body_text().unwrap()), (status, ""), "status {status}");
    assert!(resp.trailers().is_none(), "status {status} must strip trailers");
    assert_eq!(resp.header_value(hdr_k), Some(hdr_v), "header {hdr_k}");
  }

  // Default 404 without custom fallback also strips body on HEAD while keeping GET body
  let bare = Router::new();
  assert_eq!((bare.handle(Request::get("/nope")).status_code(), bare.handle(Request::get("/nope")).body_text().unwrap()), (404, "Not Found"));
  let bare_head = bare.handle(Request::head("/nope"));
  assert_eq!((bare_head.status_code(), bare_head.body_text().unwrap(), bare_head.header_value("content-type")), (404, "", Some(TEXT_CONTENT_TYPE)));
  assert!(bare_head.trailers().is_none());
}

#[test]
fn wasi_http_error_to_response_sanitizes_internal_details() {
  use cordis_package_sdk::GuestError;

  for (err, forbidden) in [
    (HttpError::InvalidHeader("secret-header-token".into()), "secret-header-token"),
    (HttpError::InvalidStatus(999), "999"),
    (HttpError::Transport("secret-backend:5432".into()), "secret-backend"),
    (HttpError::Unsupported("secret-unsupported-detail"), "secret-unsupported"),
    (HttpError::Utf8("secret-utf8-offset".into()), "secret-utf8"),
    (HttpError::Codec(GuestError::TrailingBytes { remaining: 17 }), "17"),
    (HttpError::Other("secret-internal-stack".into()), "secret-internal"),
  ] {
    let resp = err.to_response();
    let body = resp.body_text().unwrap();
    assert_eq!((resp.status_code(), body), (500, "internal HTTP request error"));
    assert!(!body.contains(forbidden), "response leaked {forbidden:?}");
  }

  let req_limit = HttpError::RequestBodyTooLarge { size: 9999, limit: 64 }.to_response();
  assert_eq!((req_limit.status_code(), req_limit.body_text().unwrap()), (413, "HTTP request body exceeds limit of 64 bytes"));
  assert!(!req_limit.body_text().unwrap().contains("9999"));

  let resp_limit = HttpError::BodyTooLarge { size: 8888, limit: 128 }.to_response();
  assert_eq!((resp_limit.status_code(), resp_limit.body_text().unwrap()), (502, "upstream HTTP response body exceeds limit of 128 bytes"));
  assert!(!resp_limit.body_text().unwrap().contains("8888"));
}

#[test]
fn wasi_http_router_nested_wildcards_repeated_slashes_and_mid_path_routes() {
  use cordis_package_sdk::wasi_http::{Router, StreamingRouter};

  // 1. 5-level nested wildcard sub-routers over 100+ non-matching segments finish quickly (no exponential blowup)
  let mut deep_router = Router::new();
  deep_router.get("/never", |_, _| Response::text("matched"));
  for level in 0..5 {
    let mut parent = Router::new();
    parent.nest(&format!("/*w{level}"), deep_router);
    deep_router = parent;
  }
  let long_non_matching = format!("/{}", (0..110).map(|i| format!("s{i}")).collect::<Vec<_>>().join("/"));
  assert_eq!(deep_router.handle(Request::get(&long_non_matching)).status_code(), 404);
  assert_eq!(deep_router.handle(Request::get("/a/b/c/never")).body_text().unwrap(), "matched");

  let mut deep_streaming = StreamingRouter::new();
  deep_streaming.get("/never", |_, _, w| w.send(Response::text("smatched")));
  for level in 0..5 {
    let mut parent = StreamingRouter::new();
    parent.nest(&format!("/*w{level}"), deep_streaming);
    deep_streaming = parent;
  }
  assert_eq!(deep_streaming.handle_buffered(Request::get(&long_non_matching)).unwrap().status_code(), 404);
  assert_eq!(deep_streaming.handle_buffered(Request::get("/a/b/c/never")).unwrap().body_text().unwrap(), "smatched");

  // 2. Long repeated-slash paths against nested wildcard routers
  let many_slashes = format!("/a{}nope", "/".repeat(4096));
  let repeated_pairs = format!("/{}", "x//".repeat(512));
  assert_eq!(deep_router.handle(Request::get(&many_slashes)).status_code(), 404);
  assert_eq!(deep_router.handle(Request::get(&repeated_pairs)).status_code(), 404);
  assert_eq!(deep_streaming.handle_buffered(Request::get(&many_slashes)).unwrap().status_code(), 404);

  // 3. Mid-path wildcard routes (direct and nested) preserve trailing segments on Router and StreamingRouter
  let mut mid_sub = Router::new();
  mid_sub.get("/info", |_, p| Response::text(format!("nested:{}", p.get("dir").unwrap_or("<none>"))));
  let mut mid_router = Router::new();
  mid_router.get("/files/*dir/meta", |_, p| Response::text(format!("meta:{}", p.get("dir").unwrap_or("<none>")))).nest("/nest/*dir/sub", mid_sub);

  let ok_meta = mid_router.handle(Request::get("/files/a/b/meta"));
  assert_eq!((ok_meta.status_code(), ok_meta.body_text().unwrap()), (200, "meta:a/b"));
  let ok_norm = mid_router.handle(Request::get("/files/a///b//c/meta"));
  assert_eq!((ok_norm.status_code(), ok_norm.body_text().unwrap()), (200, "meta:a/b/c"));
  assert_eq!(mid_router.handle(Request::get("/files/a/b")).status_code(), 404);
  let ok_nested = mid_router.handle(Request::get("/nest/x/y/sub/info"));
  assert_eq!((ok_nested.status_code(), ok_nested.body_text().unwrap()), (200, "nested:x/y"));
  assert_eq!(mid_router.handle(Request::get("/nest/x/y")).status_code(), 404);

  let mut smid_sub = StreamingRouter::new();
  smid_sub.get("/info", |_, p, w| w.send(Response::text(format!("snested:{}", p.get("dir").unwrap_or("<none>")))));
  let mut smid_router = StreamingRouter::new();
  smid_router.get("/files/*dir/meta", |_, p, w| w.send(Response::text(format!("smeta:{}", p.get("dir").unwrap_or("<none>"))))).nest("/nest/*dir/sub", smid_sub);

  let sok_meta = smid_router.handle_buffered(Request::get("/files/a/b/meta")).unwrap();
  assert_eq!((sok_meta.status_code(), sok_meta.body_text().unwrap()), (200, "smeta:a/b"));
  assert_eq!(smid_router.handle_buffered(Request::get("/files/a/b")).unwrap().status_code(), 404);
  let sok_nested = smid_router.handle_buffered(Request::get("/nest/x/y/sub/info")).unwrap();
  assert_eq!((sok_nested.status_code(), sok_nested.body_text().unwrap()), (200, "snested:x/y"));
  assert_eq!(smid_router.handle_buffered(Request::get("/nest/x/y")).unwrap().status_code(), 404);
}

#[test]
fn wasi_http_dispatch_handler_strips_body_and_trailers_on_head() {
  use cordis_package_sdk::wasi_http::{HttpHandler, HttpHeaders, dispatch_handler};

  struct SmallLimitHandler;
  impl HttpHandler for SmallLimitHandler {
    type Response = Response;
    fn handle(_request: Request) -> Response {
      let mut trailers = HttpHeaders::new();
      trailers.append("x-digest", "sha256:abc");
      Response::text("hello-body").header("etag", "\"v1\"").with_trailers(trailers)
    }
    fn max_request_body_bytes() -> usize {
      8
    }
  }

  let get_ok = dispatch_handler::<SmallLimitHandler>(Request::get("/item"));
  assert_eq!((get_ok.status_code(), get_ok.body_text().unwrap(), get_ok.header_value("etag")), (200, "hello-body", Some("\"v1\"")));
  assert_eq!(get_ok.trailers().and_then(|t| t.get("x-digest")), Some("sha256:abc"));

  let head_ok = dispatch_handler::<SmallLimitHandler>(Request::head("/item"));
  assert_eq!((head_ok.status_code(), head_ok.body_text().unwrap(), head_ok.header_value("etag")), (200, "", Some("\"v1\"")));
  assert!(head_ok.trailers().is_none());

  let get_413 = dispatch_handler::<SmallLimitHandler>(Request::get("/item").body_text("oversized-payload"));
  assert_eq!(get_413.status_code(), 413);
  assert!(!get_413.body.is_empty());

  let head_413 = dispatch_handler::<SmallLimitHandler>(Request::head("/item").body_text("oversized-payload"));
  assert_eq!((head_413.status_code(), head_413.body_text().unwrap(), head_413.header_value("content-type")), (413, "", Some(TEXT_CONTENT_TYPE)));
  assert!(head_413.trailers().is_none());
}

#[cfg(feature = "json")]
#[test]
fn wasi_http_and_kv_json_helpers_round_trips_and_error_paths() {
  use cordis_package_sdk::wasi_http::{Json, Router};
  use std::collections::BTreeMap;

  let dto = ItemDto { id: 99, label: "json-widget".into() };

  // 1. Request::body_json_value & Request::json round-trip + custom Content-Type preservation
  let req = Request::post("/items").body_json_value(&dto).expect("encode json request");
  assert_eq!(req.header_value("content-type"), Some(JSON_CONTENT_TYPE));
  assert_eq!(req.json::<ItemDto>().expect("decode json request"), dto);

  let custom_req = Request::put("/items/99").header("Content-Type", "application/vnd.cordis+json").body_json_value(&dto).expect("encode custom ct json");
  assert_eq!(custom_req.header_value("content-type"), Some("application/vnd.cordis+json"));
  assert_eq!(custom_req.json::<ItemDto>().expect("decode custom ct json"), dto);

  // 2. Response::ok_json, Response::json_value, and Response::body_json round-trips
  let ok_resp = Response::ok_json(&dto).expect("ok_json");
  assert_eq!((ok_resp.status_code(), ok_resp.header_value("content-type")), (200, Some(JSON_CONTENT_TYPE)));
  assert_eq!(ok_resp.body_json::<ItemDto>().expect("decode ok_json"), dto);

  let created_resp = Response::json_value(201, &dto).expect("json_value");
  assert_eq!((created_resp.status_code(), created_resp.header_value("content-type")), (201, Some(JSON_CONTENT_TYPE)));
  assert_eq!(created_resp.body_json::<ItemDto>().expect("decode json_value"), dto);

  // 3. Json<T> and (u16, Json<T>) IntoResponse directly and through Router
  let wrapped = Json(dto.clone()).into_response();
  assert_eq!((wrapped.status_code(), wrapped.header_value("content-type")), (200, Some(JSON_CONTENT_TYPE)));
  assert_eq!(wrapped.body_json::<ItemDto>().expect("decode Json<T>"), dto);

  let tuple_wrapped = (202, Json(dto.clone())).into_response();
  assert_eq!((tuple_wrapped.status_code(), tuple_wrapped.header_value("content-type")), (202, Some(JSON_CONTENT_TYPE)));
  assert_eq!(tuple_wrapped.body_json::<ItemDto>().expect("decode (u16, Json<T>)"), dto);

  let mut router = Router::new();
  router.post("/echo", |req, _| -> Result<(u16, Json<ItemDto>), HttpError> { Ok((201, Json(req.json::<ItemDto>()?))) });
  let routed_ok = router.handle(Request::post("/echo").body_json_value(&dto).expect("req"));
  assert_eq!((routed_ok.status_code(), routed_ok.header_value("content-type")), (201, Some(JSON_CONTENT_TYPE)));
  assert_eq!(routed_ok.body_json::<ItemDto>().expect("routed decode"), dto);

  // 4. Parse error paths & sanitized error responses
  let bad_req = Request::post("/echo").body_json("{invalid");
  let req_err = bad_req.json::<ItemDto>().expect_err("invalid json request");
  assert!(matches!(req_err, HttpError::Json(_)));
  assert!(req_err.to_string().starts_with("HTTP JSON error:"));

  let bad_resp_err = Response::json("{invalid").body_json::<ItemDto>().expect_err("invalid json response");
  assert!(matches!(bad_resp_err, HttpError::Json(_)));

  let routed_err = router.handle(bad_req);
  assert_eq!((routed_err.status_code(), routed_err.body_text().unwrap()), (500, "internal HTTP request error"));

  // 5. Serialization failure paths (non-string map keys fail in serde_json)
  let bad_map: BTreeMap<(u8, u8), u8> = BTreeMap::from([((1, 2), 3)]);
  assert!(matches!(Request::post("/bad").body_json_value(&bad_map), Err(HttpError::Json(_))));
  assert!(matches!(Response::ok_json(&bad_map), Err(HttpError::Json(_))));
  assert!(matches!(Response::json_value(201, &bad_map), Err(HttpError::Json(_))));

  let sanitized = Json(bad_map).into_response();
  assert_eq!((sanitized.status_code(), sanitized.body_text().unwrap()), (500, "internal HTTP request error"));

  // 6. KV JSON error paths and method signatures
  let ser_err = serde_json::from_slice::<ItemDto>(b"{bad").expect_err("json parse err");
  let kv_err = kv::KvError::from(ser_err);
  assert!(matches!(kv_err, kv::KvError::Json(_)));
  assert!(kv_err.to_string().starts_with("key-value JSON error:"));
  let cas_err = kv::CasError::from(kv_err.clone());
  assert!(matches!(cas_err, kv::CasError::StoreError(kv::KvError::Json(_))));
  assert_eq!(cas_err.to_string(), kv_err.to_string());
}

#[test]
fn wasi_http_native_parity_response_validation_outbound_headers_and_dropped_writer() {
  use cordis_package_sdk::wasi_http::{
    HttpHandler, HttpHeaders, ResponseWriter, Router, StreamingHttpHandler, StreamingRequest, StreamingRouter, dispatch_handler, dispatch_streaming_handler, start_request_with_options,
    start_streaming_request,
  };

  fn invalid_response_for(path: &str) -> Response {
    match path {
      "/status-99" => Response::new(99, "too-low"),
      "/status-600" => Response::new(600, "too-high"),
      "/bad-cl" => Response::text("ok").header("content-length", "2"),
      "/bad-conn" => Response::text("ok").header("connection", "close"),
      "/bad-trailer" => {
        let mut t = HttpHeaders::new();
        t.append("set-cookie", "a=1");
        Response::text("ok").with_trailers(t)
      }
      _ => Response::text("ok"),
    }
  }

  struct InvalidHandler;
  impl HttpHandler for InvalidHandler {
    type Response = Response;
    fn handle(req: Request) -> Response {
      invalid_response_for(req.path())
    }
  }

  let mut router = Router::new();
  for p in ["/status-99", "/status-600", "/bad-cl", "/bad-conn", "/bad-trailer"] {
    router.get(p, |req, _| invalid_response_for(req.path()));
  }

  for p in ["/status-99", "/status-600", "/bad-cl", "/bad-conn", "/bad-trailer"] {
    let g = dispatch_handler::<InvalidHandler>(Request::get(p));
    assert_eq!((g.status_code(), g.body_text().unwrap()), (500, "internal HTTP request error"), "dispatch_handler GET {p}");
    let h = dispatch_handler::<InvalidHandler>(Request::head(p));
    assert_eq!((h.status_code(), h.body_text().unwrap()), (500, ""), "dispatch_handler HEAD {p}");
    assert!(h.trailers().is_none());

    let rg = router.handle(Request::get(p));
    assert_eq!((rg.status_code(), rg.body_text().unwrap()), (500, "internal HTTP request error"), "Router GET {p}");
    let rh = router.handle(Request::head(p));
    assert_eq!((rh.status_code(), rh.body_text().unwrap()), (500, ""), "Router HEAD {p}");
    assert!(rh.trailers().is_none());
  }

  // Forbidden outbound headers must fail with InvalidHeader before Unsupported on native.
  for (name, val) in [("content-length", "4"), ("host", "example.com"), ("transfer-encoding", "chunked"), ("connection", "keep-alive")] {
    let req = Request::post("https://example.com/api").header(name, val);
    assert!(matches!(start_request_with_options(&req, None), Err(HttpError::InvalidHeader(_))), "start_request_with_options forbidden {name}");
    assert!(matches!(start_streaming_request(&req, None), Err(HttpError::InvalidHeader(_))), "start_streaming_request forbidden {name}");
  }

  // Dropping OutgoingBodyWriter without calling finish/finish_with_trailers must fail with Transport.
  struct DropEmptyWriter;
  impl StreamingHttpHandler for DropEmptyWriter {
    fn handle(_req: StreamingRequest, writer: ResponseWriter) -> Result<(), HttpError> {
      let _body = writer.start(200, HttpHeaders::new())?;
      Ok(())
    }
  }
  struct DropPartialWriter;
  impl StreamingHttpHandler for DropPartialWriter {
    fn handle(_req: StreamingRequest, writer: ResponseWriter) -> Result<(), HttpError> {
      let mut body = writer.start(200, HttpHeaders::new())?;
      body.write_str("partial-data")?;
      Ok(())
    }
  }

  assert!(matches!(dispatch_streaming_handler::<DropEmptyWriter>(Request::get("/empty")), Err(HttpError::Transport(_))));
  assert!(matches!(dispatch_streaming_handler::<DropPartialWriter>(Request::get("/partial")), Err(HttpError::Transport(_))));

  let mut srouter = StreamingRouter::new();
  srouter
    .get("/empty", |_, _, w| {
      let _body = w.start(200, HttpHeaders::new())?;
      Ok(())
    })
    .get("/partial", |_, _, w| {
      let mut body = w.start(200, HttpHeaders::new())?;
      body.write_str("partial-chunk")?;
      Ok(())
    });
  assert!(matches!(srouter.handle_buffered(Request::get("/empty")), Err(HttpError::Transport(_))));
  assert!(matches!(srouter.handle_buffered(Request::get("/partial")), Err(HttpError::Transport(_))));
}

#[test]
fn wasi_http_structured_error_code_predicates_display_and_sanitized_responses() {
  use cordis_package_sdk::wasi_http::{DnsErrorPayload, ErrorCode, FieldSizePayload, TlsAlertReceivedPayload};

  // Timeout codes -> 504 Gateway Timeout
  let timeouts = [ErrorCode::DnsTimeout, ErrorCode::ConnectionTimeout, ErrorCode::ConnectionReadTimeout, ErrorCode::ConnectionWriteTimeout, ErrorCode::HttpResponseTimeout];
  for code in timeouts {
    assert!(code.is_timeout());
    assert!(!code.is_policy_denied());
    assert!(code.is_retryable());
    let err = HttpError::from(code.clone());
    assert_eq!(err.error_code(), Some(&code));
    assert!(err.is_timeout());
    assert!(err.is_retryable());
    assert!(!err.is_policy_denied());
    let resp = err.to_response();
    assert_eq!((resp.status_code(), resp.body_text().unwrap()), (504, "upstream HTTP request timed out"));
  }

  // Policy denial codes -> 403 Forbidden
  for code in [ErrorCode::HttpRequestDenied, ErrorCode::DestinationIpProhibited] {
    assert!(code.is_policy_denied());
    assert!(!code.is_timeout());
    assert!(!code.is_retryable());
    let err = HttpError::Wasi(code.clone());
    assert!(err.is_policy_denied());
    let resp = err.to_response();
    assert_eq!((resp.status_code(), resp.body_text().unwrap()), (403, "outbound HTTP request denied"));
  }

  // Retryable non-timeout upstream codes -> 502 Bad Gateway
  for code in [ErrorCode::DestinationUnavailable, ErrorCode::ConnectionRefused, ErrorCode::ConnectionTerminated, ErrorCode::ConnectionLimitReached, ErrorCode::HttpResponseIncomplete] {
    assert!(code.is_retryable());
    assert!(!code.is_timeout());
    assert!(!code.is_policy_denied());
    let resp = HttpError::Wasi(code).to_response();
    assert_eq!((resp.status_code(), resp.body_text().unwrap()), (502, "upstream HTTP request failed"));
  }

  // Internal/configuration errors -> 500 Internal Server Error, sanitized
  let internal = ErrorCode::InternalError(Some("secret-internal-host:5432".into()));
  assert!(internal.to_string().contains("secret-internal-host:5432"));
  assert!(HttpError::Wasi(internal.clone()).to_string().contains("WASI HTTP error:"));
  let internal_resp = HttpError::Wasi(internal).to_response();
  assert_eq!((internal_resp.status_code(), internal_resp.body_text().unwrap()), (500, "internal HTTP request error"));
  assert!(!internal_resp.body_text().unwrap().contains("secret-internal-host"));

  let cfg_resp = HttpError::Wasi(ErrorCode::ConfigurationError).to_response();
  assert_eq!((cfg_resp.status_code(), cfg_resp.body_text().unwrap()), (500, "internal HTTP request error"));

  // Payload-bearing upstream errors -> 502 Bad Gateway, sanitized (no leak of DNS/TLS/header payloads)
  let dns = ErrorCode::DnsError(DnsErrorPayload { rcode: Some("NXDOMAIN-secret.corp".into()), info_code: Some(3) });
  assert!(dns.to_string().contains("NXDOMAIN-secret.corp"));
  let dns_resp = HttpError::Wasi(dns).to_response();
  assert_eq!((dns_resp.status_code(), dns_resp.body_text().unwrap()), (502, "upstream HTTP request failed"));
  assert!(!dns_resp.body_text().unwrap().contains("NXDOMAIN"));

  let tls = ErrorCode::TlsAlertReceived(TlsAlertReceivedPayload { alert_id: Some(42), alert_message: Some("bad_certificate_secret".into()) });
  assert!(tls.to_string().contains("bad_certificate_secret"));
  let tls_resp = HttpError::Wasi(tls).to_response();
  assert_eq!((tls_resp.status_code(), tls_resp.body_text().unwrap()), (502, "upstream HTTP request failed"));
  assert!(!tls_resp.body_text().unwrap().contains("bad_certificate_secret"));

  let hdr_size = ErrorCode::HttpResponseHeaderSize(FieldSizePayload { field_name: Some("x-secret-hdr".into()), field_size: Some(9999) });
  assert!(hdr_size.to_string().contains("x-secret-hdr"));
  let hdr_resp = HttpError::Wasi(hdr_size).to_response();
  assert_eq!((hdr_resp.status_code(), hdr_resp.body_text().unwrap()), (502, "upstream HTTP request failed"));
  assert!(!hdr_resp.body_text().unwrap().contains("x-secret-hdr"));

  // Non-Wasi HttpError returns None for error_code() and false for predicates
  let non_wasi = HttpError::Transport("stream closed".into());
  assert_eq!(non_wasi.error_code(), None);
  assert!(!non_wasi.is_timeout() && !non_wasi.is_policy_denied() && !non_wasi.is_retryable());

  // Response::gateway_timeout builder
  let gt = Response::gateway_timeout("timed out");
  assert_eq!((gt.status_code(), gt.body_text().unwrap()), (504, "timed out"));
}

#[test]
fn wasi_http_query_decoded_repeated_keys_and_query_as() {
  use cordis_package_sdk::wasi_http::{HttpError, Request};
  use std::borrow::Cow;
  use std::collections::BTreeMap;

  // 1. Percent-decoding, '+' spaces, UTF-8, malformed escapes, keys without '=', repeated keys, and unified decoded query_param
  let req = Request::get("/search?q=hello+world%21&lang=%E4%B8%AD%E6%96%87&emoji=%F0%9F%A6%80&tag=rust&tag=wasm+32&tag=a%2Fb%3Dc%26d&flag&&bad=%ZZ%2%2g%&raw_utf8=%FF&expr=x=y=z");
  assert_eq!(req.query_param("q").expect("q"), Some(Cow::Owned(String::from("hello world!"))));
  assert_eq!(req.query_param("lang").expect("lang"), Some(Cow::Owned(String::from("中文"))));
  assert_eq!(req.query_param("emoji").expect("emoji"), Some(Cow::Owned(String::from("🦀"))));
  assert_eq!(req.query_param("flag").expect("flag"), Some(Cow::Borrowed("")));
  assert_eq!(req.query_param("bad").expect("bad"), Some(Cow::Owned(String::from("%ZZ%2%2g%"))));
  assert_eq!(req.query_param("raw_utf8").expect("raw_utf8"), Some(Cow::Owned(String::from("\u{FFFD}"))));
  assert_eq!(req.query_param("expr").expect("expr"), Some(Cow::Borrowed("x=y=z")));
  assert_eq!(req.query_param("missing").expect("missing"), None);
  assert!(matches!(req.query_param("tag").expect("tag"), Some(Cow::Borrowed("rust"))));

  // Percent-encoded keys decode identically across query_param, query_pairs, query_params, and query_as (prevents middleware/handler smuggling).
  #[derive(Debug, PartialEq, Eq, Deserialize)]
  struct RoleQuery {
    role: String,
  }
  let smuggled = Request::get("/admin?r%6fle=admin&r%6fle=auditor");
  assert_eq!(smuggled.query_param("role").expect("decoded key"), Some(Cow::Borrowed("admin")));
  assert_eq!(smuggled.query_params("role").expect("decoded params").collect::<Vec<_>>(), vec![Cow::Borrowed("admin"), Cow::Borrowed("auditor")]);
  assert_eq!(smuggled.query_pairs().expect("decoded pairs").collect::<Vec<_>>(), vec![(Cow::Owned("role".into()), Cow::Borrowed("admin")), (Cow::Owned("role".into()), Cow::Borrowed("auditor"))]);
  assert_eq!(Request::get("/admin?r%6fle=admin").query_as::<RoleQuery>().expect("decoded query_as"), RoleQuery { role: "admin".into() });

  let tags: Vec<String> = req.query_params("tag").expect("tags").map(Cow::into_owned).collect();
  assert_eq!(tags, vec!["rust", "wasm 32", "a/b=c&d"]);
  assert_eq!(req.query_params("missing").expect("missing params").count(), 0);

  let pairs: Vec<(String, String)> = req.query_pairs().expect("pairs").map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
  assert_eq!(
    pairs,
    vec![
      ("q".into(), "hello world!".into()),
      ("lang".into(), "中文".into()),
      ("emoji".into(), "🦀".into()),
      ("tag".into(), "rust".into()),
      ("tag".into(), "wasm 32".into()),
      ("tag".into(), "a/b=c&d".into()),
      ("flag".into(), "".into()),
      ("bad".into(), "%ZZ%2%2g%".into()),
      ("raw_utf8".into(), "\u{FFFD}".into()),
      ("expr".into(), "x=y=z".into()),
    ]
  );

  // 2. Empty and absent query strings
  for path in ["/items", "/items?", "/items?&&"] {
    let r = Request::get(path);
    assert_eq!(r.query_pairs().expect("empty pairs").count(), 0);
    assert_eq!(r.query_param("a").expect("empty param"), None);
    assert_eq!(r.query_params("a").expect("empty params").count(), 0);
  }

  // 3. Typed query_as: optional/defaulted fields, numbers, bool, char, enum, newtype
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  enum SortOrder {
    #[serde(rename = "asc")]
    Asc,
    #[serde(rename = "desc")]
    Desc,
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct TenantId(u64);
  #[derive(Debug, Default, PartialEq, Deserialize)]
  struct SearchQuery {
    #[serde(default)]
    q: String,
    #[serde(default)]
    page: u32,
    offset: Option<i64>,
    ratio: Option<f64>,
    active: Option<bool>,
    grade: Option<char>,
    sort: Option<SortOrder>,
    tenant: Option<TenantId>,
  }

  let empty_parsed: SearchQuery = Request::get("/items").query_as().expect("absent query deserializes defaults");
  assert_eq!(empty_parsed, SearchQuery::default());
  let blank_parsed: SearchQuery = Request::get("/items?").query_as().expect("empty query deserializes defaults");
  assert_eq!(blank_parsed, SearchQuery::default());

  let typed_req = Request::get("/items?q=hello+rust&page=3&offset=-10&ratio=2.5&active=true&grade=A&sort=desc&tenant=99&tag=a&tag=b%20c");
  let parsed: SearchQuery = typed_req.query_as().expect("typed query_as");
  assert_eq!(
    parsed,
    SearchQuery { q: "hello rust".into(), page: 3, offset: Some(-10), ratio: Some(2.5), active: Some(true), grade: Some('A'), sort: Some(SortOrder::Desc), tenant: Some(TenantId(99)) }
  );
  let tags: Vec<String> = typed_req.query_params("tag").expect("typed tags").map(|v| v.into_owned()).collect();
  assert_eq!(tags, vec!["a".to_owned(), "b c".to_owned()]);

  // Map (last-wins for duplicate scalar key) and Vec<(String, String)>
  let map: BTreeMap<String, String> = Request::get("/m?k=first&k=second&x=1").query_as().expect("query map");
  assert_eq!(map.get("k").map(String::as_str), Some("second"));
  assert_eq!(map.get("x").map(String::as_str), Some("1"));
  let seq_pairs: Vec<(String, String)> = Request::get("/m?k=first&k=second").query_as().expect("query pair vec");
  assert_eq!(seq_pairs, vec![("k".into(), "first".into()), ("k".into(), "second".into())]);

  // 4. Error cases for query_as
  #[derive(Debug, PartialEq, Eq, Deserialize)]
  struct StrictQuery {
    page: u32,
  }
  #[derive(Debug, Deserialize)]
  #[allow(dead_code)]
  struct NestedInner {
    x: u32,
  }
  #[derive(Debug, Deserialize)]
  #[allow(dead_code)]
  struct NestedOuter {
    inner: NestedInner,
  }
  assert_eq!(Request::get("/s?page=7").query_as::<StrictQuery>().expect("valid strict query").page, 7);
  for bad_url in ["/s", "/s?page=not-a-number", "/s?page=1&page=2"] {
    assert!(matches!(Request::get(bad_url).query_as::<StrictQuery>(), Err(HttpError::UrlEncoded(_))), "expected error for {bad_url}");
  }
  assert!(matches!(Request::get("/s?active=maybe").query_as::<SearchQuery>(), Err(HttpError::UrlEncoded(_))));
  assert!(matches!(Request::get("/s?inner=1").query_as::<NestedOuter>(), Err(HttpError::UrlEncoded(_))));
  assert!(Request::get("/empty").query_as::<()>().is_ok());
  assert!(matches!(Request::get("/nonempty?a=1").query_as::<()>(), Err(HttpError::UrlEncoded(_))));
  assert!(matches!(Request::get("/scalar?a=1").query_as::<u32>(), Err(HttpError::UrlEncoded(_))));

  #[derive(Debug, PartialEq, Eq, Deserialize)]
  struct QueryWrapper(StrictQuery);
  assert_eq!(Request::get("/w?page=11").query_as::<QueryWrapper>().expect("newtype struct query"), QueryWrapper(StrictQuery { page: 11 }));
  assert_eq!(Request::get("/opt").query_as::<Option<StrictQuery>>().expect("empty option query"), None);
  assert_eq!(Request::get("/opt?page=12").query_as::<Option<StrictQuery>>().expect("some option query"), Some(StrictQuery { page: 12 }));
}

#[test]
fn wasi_http_urlencoded_ignores_repeated_unknown_keys_and_preserves_strict_errors() {
  use cordis_package_sdk::wasi_http::{HttpError, Request};

  #[derive(Debug, PartialEq, Eq, Deserialize)]
  struct PageQuery {
    page: u32,
  }

  #[derive(Debug, PartialEq, Eq, Deserialize)]
  #[serde(deny_unknown_fields)]
  struct DenyUnknownQuery {
    page: u32,
  }

  // Single and repeated unknown keys are ignored in query_as
  let q_single: PageQuery = Request::get("/items?page=2&utm=a").query_as().expect("single unknown query key");
  assert_eq!(q_single, PageQuery { page: 2 });
  let q_repeated: PageQuery = Request::get("/items?page=2&utm=a&utm=b&extra=1&extra=2&flag&flag").query_as().expect("repeated unknown query keys");
  assert_eq!(q_repeated, PageQuery { page: 2 });

  // Single and repeated unknown keys are ignored in form
  let f_single: PageQuery = Request::post("/items").body(b"page=3&utm=a".to_vec()).form().expect("single unknown form key");
  assert_eq!(f_single, PageQuery { page: 3 });
  let f_repeated: PageQuery = Request::post("/items").body(b"page=3&utm=a&utm=b&extra=1&extra=2".to_vec()).form().expect("repeated unknown form keys");
  assert_eq!(f_repeated, PageQuery { page: 3 });

  // Repeated known scalar fields still fail in both query_as and form
  assert!(matches!(Request::get("/items?page=1&page=2&utm=a&utm=b").query_as::<PageQuery>(), Err(HttpError::UrlEncoded(_))));
  assert!(matches!(Request::post("/items").body(b"page=1&page=2&utm=a&utm=b".to_vec()).form::<PageQuery>(), Err(HttpError::UrlEncoded(_))));

  // #[serde(deny_unknown_fields)] still rejects single and repeated unknown keys in query_as and form
  assert_eq!(Request::get("/items?page=4").query_as::<DenyUnknownQuery>().expect("valid deny_unknown query"), DenyUnknownQuery { page: 4 });
  assert_eq!(Request::post("/items").body(b"page=4".to_vec()).form::<DenyUnknownQuery>().expect("valid deny_unknown form"), DenyUnknownQuery { page: 4 });
  for bad_url in ["/items?page=4&utm=a", "/items?page=4&utm=a&utm=b"] {
    assert!(matches!(Request::get(bad_url).query_as::<DenyUnknownQuery>(), Err(HttpError::UrlEncoded(_))), "expected deny_unknown_fields error for {bad_url}");
  }
  for bad_body in [b"page=4&utm=a".as_slice(), b"page=4&utm=a&utm=b".as_slice()] {
    assert!(matches!(Request::post("/items").body(bad_body.to_vec()).form::<DenyUnknownQuery>(), Err(HttpError::UrlEncoded(_))));
  }
}

#[test]
fn wasi_http_form_codecs_content_type_and_urlencoded_error_response() {
  use cordis_package_sdk::wasi_http::{FORM_CONTENT_TYPE, HttpError, IntoErrorResponse, IntoResponse, Method, Request};
  use std::borrow::Cow;

  assert_eq!(FORM_CONTENT_TYPE, "application/x-www-form-urlencoded");

  // 1. body_form_pairs & form_pairs
  let req = Request::post("/submit").body_form_pairs([("name", "Jane Doe"), ("note", "a+b=c&d/e"), ("lang", "中文"), ("tag", "r1"), ("tag", "r2")]).expect("encode form pairs");
  assert_eq!(req.header_value("content-type"), Some(FORM_CONTENT_TYPE));
  assert_eq!(req.text().expect("utf8"), "name=Jane+Doe&note=a%2Bb%3Dc%26d%2Fe&lang=%E4%B8%AD%E6%96%87&tag=r1&tag=r2");
  let decoded_pairs: Vec<(String, String)> = req.form_pairs().expect("form pairs").map(|(k, v)| (k.into_owned(), v.into_owned())).collect();
  assert_eq!(decoded_pairs, vec![("name".into(), "Jane Doe".into()), ("note".into(), "a+b=c&d/e".into()), ("lang".into(), "中文".into()), ("tag".into(), "r1".into()), ("tag".into(), "r2".into())]);

  // form_pairs on borrowed &[u8] body
  let slice_req = Request::with_body(Method::Post, "/raw", b"k=hello+world&flag".as_slice());
  let slice_pairs: Vec<(Cow<'_, str>, Cow<'_, str>)> = slice_req.form_pairs().expect("slice form pairs").collect();
  assert_eq!(slice_pairs, vec![(Cow::Borrowed("k"), Cow::Owned(String::from("hello world"))), (Cow::Borrowed("flag"), Cow::Borrowed(""))]);

  // Custom Content-Type preserved if set before body_form_pairs / body_form
  let custom_pairs = Request::post("/submit").header("Content-Type", "application/x-www-form-urlencoded; charset=utf-8").body_form_pairs([("a", "1")]).expect("custom ct form pairs");
  assert_eq!(custom_pairs.header_value("content-type"), Some("application/x-www-form-urlencoded; charset=utf-8"));

  // 2. body_form & form typed round-trip
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  enum Role {
    #[serde(rename = "admin")]
    Admin,
    #[serde(rename = "member")]
    Member,
  }
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct SignupForm {
    username: String,
    age: u32,
    accepted: bool,
    nickname: Option<String>,
    bio: Option<String>,
    role: Role,
  }
  let payload = SignupForm { username: "alice smith".into(), age: 28, accepted: true, nickname: None, bio: Some("rust & wasm".into()), role: Role::Admin };
  let form_req = Request::post("/signup").body_form(&payload).expect("encode form");
  assert_eq!(form_req.header_value("content-type"), Some(FORM_CONTENT_TYPE));
  assert_eq!(form_req.text().expect("utf8"), "username=alice+smith&age=28&accepted=true&bio=rust+%26+wasm&role=admin");
  assert_eq!(form_req.form::<SignupForm>().expect("decode form"), payload);

  let custom_form = Request::post("/signup").header("Content-Type", "application/vnd.custom+form").body_form(&payload).expect("encode custom ct form");
  assert_eq!(custom_form.header_value("content-type"), Some("application/vnd.custom+form"));

  // Map, pair-sequence, unit, and newtype struct serialization via body_form
  let map_payload = std::collections::BTreeMap::from([("a", "1"), ("b", "hello world")]);
  let map_req = Request::post("/map").body_form(&map_payload).expect("encode map form");
  assert_eq!(map_req.text().expect("utf8"), "a=1&b=hello+world");

  let seq_payload = vec![("k", "v1"), ("k", "v 2")];
  let seq_req = Request::post("/seq").body_form(&seq_payload).expect("encode seq form");
  assert_eq!(seq_req.text().expect("utf8"), "k=v1&k=v+2");

  let unit_req = Request::post("/unit").body_form(&()).expect("encode unit form");
  assert_eq!(unit_req.text().expect("utf8"), "");

  #[derive(Serialize)]
  struct FormWrap<'a>(&'a SignupForm);
  let wrap_req = Request::post("/wrap").body_form(&FormWrap(&payload)).expect("encode newtype form");
  assert_eq!(wrap_req.form::<SignupForm>().expect("decode wrapped form"), payload);

  // 3. body_form & form error cases
  #[derive(Serialize)]
  struct Inner {
    a: u8,
  }
  #[derive(Serialize)]
  struct UnsupportedNested {
    inner: Inner,
  }
  assert!(matches!(Request::post("/bad").body_form(&UnsupportedNested { inner: Inner { a: 1 } }), Err(HttpError::UrlEncoded(_))));
  assert!(matches!(Request::post("/bad").body_form(&42u32), Err(HttpError::UrlEncoded(_))));
  assert!(matches!(Request::post("/bad").body_form(&vec!["not-a-pair"]), Err(HttpError::UrlEncoded(_))));
  assert!(matches!(Request::post("/bad").body_form(&vec![("a", "b", "c")]), Err(HttpError::UrlEncoded(_))));
  let invalid_form_req = Request::post("/signup").body(b"username=alice&age=abc&accepted=true&role=admin".to_vec());
  assert!(matches!(invalid_form_req.form::<SignupForm>(), Err(HttpError::UrlEncoded(_))));

  // 4. HttpError::UrlEncoded Display and 400 Bad Request sanitized response mapping
  let err = HttpError::UrlEncoded("secret-field parse failure".into());
  assert_eq!(err.to_string(), "HTTP URL-encoded error: secret-field parse failure");
  let resp = err.to_response();
  assert_eq!((resp.status_code(), resp.body_text().unwrap()), (400, "invalid URL-encoded request data"));
  assert!(!resp.body_text().unwrap().contains("secret-field"));
  let via_trait = HttpError::UrlEncoded("another-secret".into()).into_error_response();
  assert_eq!((via_trait.status_code(), via_trait.body_text().unwrap()), (400, "invalid URL-encoded request data"));
  let via_result = Err::<&str, HttpError>(HttpError::UrlEncoded("leak-check".into())).into_response();
  assert_eq!((via_result.status_code(), via_result.body_text().unwrap()), (400, "invalid URL-encoded request data"));
}

#[test]
fn wasi_http_urlencoded_enforces_byte_and_pair_bounds() {
  use cordis_package_sdk::wasi_http::{HttpError, MAX_URLENCODED_BYTES, MAX_URLENCODED_PAIRS, Request};

  // Oversized byte payload fails closed across query_param, query_pairs, query_params, query_as, form_pairs, form, body_form_pairs, and body_form.
  let oversized_val = "a".repeat(MAX_URLENCODED_BYTES + 16);
  let oversized_req = Request::get(format!("/items?k={oversized_val}"));
  assert!(matches!(oversized_req.query_param("k"), Err(HttpError::UrlEncoded(_))));
  assert!(matches!(oversized_req.query_pairs(), Err(HttpError::UrlEncoded(_))));
  assert!(matches!(oversized_req.query_params("k"), Err(HttpError::UrlEncoded(_))));
  assert!(matches!(oversized_req.query_as::<Vec<(String, String)>>(), Err(HttpError::UrlEncoded(_))));
  let oversized_body = format!("k={oversized_val}").into_bytes();
  let oversized_form = Request::post("/submit").body(oversized_body);
  assert!(matches!(oversized_form.form_pairs(), Err(HttpError::UrlEncoded(_))));
  assert!(matches!(oversized_form.form::<Vec<(String, String)>>(), Err(HttpError::UrlEncoded(_))));
  assert!(matches!(Request::post("/submit").body_form_pairs([("k", oversized_val.as_str())]), Err(HttpError::UrlEncoded(_))));
  assert!(matches!(Request::post("/submit").body_form(&[("k", oversized_val.as_str())]), Err(HttpError::UrlEncoded(_))));

  // Excess pair count fails closed across query_param, query_pairs, query_params, query_as, form_pairs, form, and body_form_pairs.
  let many_pairs: String = (0..=MAX_URLENCODED_PAIRS).map(|i| format!("k{i}=1")).collect::<Vec<_>>().join("&");
  let many_req = Request::get(format!("/items?{many_pairs}"));
  assert!(matches!(many_req.query_param("k0"), Err(HttpError::UrlEncoded(_))));
  assert!(matches!(many_req.query_pairs(), Err(HttpError::UrlEncoded(_))));
  assert!(matches!(many_req.query_params("k0"), Err(HttpError::UrlEncoded(_))));
  assert!(matches!(many_req.query_as::<Vec<(String, String)>>(), Err(HttpError::UrlEncoded(_))));

  let many_form = Request::post("/submit").body(many_pairs.into_bytes());
  assert!(matches!(many_form.form_pairs(), Err(HttpError::UrlEncoded(_))));
  assert!(matches!(many_form.form::<Vec<(String, String)>>(), Err(HttpError::UrlEncoded(_))));
  let many_vec: Vec<(String, &'static str)> = (0..=MAX_URLENCODED_PAIRS).map(|i| (format!("k{i}"), "1")).collect();
  assert!(matches!(Request::post("/submit").body_form_pairs(many_vec.iter().map(|(k, v)| (k.as_str(), *v))), Err(HttpError::UrlEncoded(_))));
  assert!(matches!(Request::post("/submit").body_form(&many_vec), Err(HttpError::UrlEncoded(_))));
}

#[test]
fn wasi_http_router_large_static_heap_table_nest_merge_and_into_stateless() {
  use cordis_package_sdk::wasi_http::Router;

  // Stateful router with > 8 static siblings (spills StaticChildren::Small -> StaticChildren::Map(HeapTable)),
  // plus route_layer, middleware, and fallback, converted via into_stateless().
  let mut stateful = Router::with_state(String::from("tenant-a"));
  stateful
    .middleware_with_state(|req, p, state, next| next(req, p, state).header("x-mw", state.as_str()))
    .route_layer_with_state(|req, p, state, next| next(req, p, state).header("x-route-layer", "1"))
    .fallback_with_state(|req, _, state| Response::not_found(format!("fb:{state}:{}", req.path())));
  for i in 0..32usize {
    stateful.get_with_state(&format!("/svc/ep_{i:02}"), move |_, _, state| Response::text(format!("{state}:ep_{i:02}")));
  }
  let mut stateless = stateful.into_stateless();

  // Merge another large static router (> 8 siblings) with overlapping and distinct routes.
  let mut merged_in = Router::new();
  merged_in.middleware(|req, p, next| next(req, p).header("x-merged", "yes"));
  for i in 16..48usize {
    merged_in.get(&format!("/svc/ep_{i:02}"), move |_, _| Response::text(format!("merged:ep_{i:02}")));
  }
  stateless.merge(merged_in);

  // Nest a third large static router under /nested.
  let mut nested_in = Router::new();
  nested_in.route_layer(|req, p, next| next(req, p).header("x-nested-layer", "ok"));
  for i in 0..24usize {
    nested_in.get(&format!("/n_{i:02}"), move |_, _| Response::text(format!("nested:n_{i:02}")));
  }
  stateless.nest("/nested", nested_in);

  // Verify non-overwritten stateful->stateless routes keep middleware & route_layer.
  for i in 0..16usize {
    let resp = stateless.handle(Request::get(format!("/svc/ep_{i:02}")));
    assert_eq!(
      (resp.status_code(), resp.body_text().unwrap(), resp.header_value("x-mw"), resp.header_value("x-route-layer"), resp.header_value("x-merged")),
      (200, format!("tenant-a:ep_{i:02}").as_str(), Some("tenant-a"), Some("1"), None)
    );
  }
  // Verify merged routes override 16..32 and add 32..48 with both outer & merged middleware.
  for i in 16..48usize {
    let resp = stateless.handle(Request::get(format!("/svc/ep_{i:02}")));
    assert_eq!(
      (resp.status_code(), resp.body_text().unwrap(), resp.header_value("x-mw"), resp.header_value("x-route-layer"), resp.header_value("x-merged")),
      (200, format!("merged:ep_{i:02}").as_str(), Some("tenant-a"), Some("1"), Some("yes"))
    );
  }
  // Verify nested routes, HEAD-to-GET dispatch, 405 Allow, and fallback (no route_layer on fallback).
  for i in 0..24usize {
    let resp = stateless.handle(Request::get(format!("/nested/n_{i:02}")));
    assert_eq!(
      (resp.status_code(), resp.body_text().unwrap(), resp.header_value("x-nested-layer"), resp.header_value("x-mw")),
      (200, format!("nested:n_{i:02}").as_str(), Some("ok"), Some("tenant-a"))
    );
  }
  let head_resp = stateless.handle(Request::head("/svc/ep_00"));
  assert_eq!((head_resp.status_code(), head_resp.body_bytes().is_empty(), head_resp.header_value("x-mw")), (200, true, Some("tenant-a")));
  let mna = stateless.handle(Request::post("/svc/ep_00"));
  assert_eq!((mna.status_code(), mna.header_value("allow")), (405, Some("GET, HEAD")));
  let fb = stateless.handle(Request::get("/svc/missing"));
  assert_eq!((fb.status_code(), fb.body_text().unwrap(), fb.header_value("x-mw"), fb.header_value("x-route-layer")), (404, "fb:tenant-a:/svc/missing", Some("tenant-a"), None));
}

#[test]
fn wasi_http_urlencoded_roundtrips_tuples_tuple_structs_and_fixed_arrays() {
  #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
  struct PairList((String, u32), (String, bool));

  #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
  struct KvPair(String, u32);

  #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
  struct WrappedPair((String, u32));

  // Fixed-size pair arrays (including 0-length)
  let arr = [(String::from("a"), String::from("1")), (String::from("b"), String::from("two words"))];
  let req = Request::post("/f").body_form(&arr).unwrap();
  assert_eq!(req.form::<[(String, String); 2]>().unwrap(), arr);
  let empty_req = Request::post("/f").body_form(&[] as &[(String, u32); 0]).unwrap();
  assert_eq!(empty_req.form::<[(String, u32); 0]>().unwrap(), []);

  // Heterogeneous pair tuples
  let tup = ((String::from("count"), 42u32), (String::from("active"), true));
  let req_tup = Request::post("/f").body_form(&tup).unwrap();
  assert_eq!(req_tup.form::<((String, u32), (String, bool))>().unwrap(), tup);
  assert_eq!(Request::get("/q?count=42&active=true").query_as::<((String, u32), (String, bool))>().unwrap(), tup);

  // Tuple structs (outer and inner) and newtype-wrapped pairs
  let list = PairList((String::from("x"), 7), (String::from("ok"), false));
  let req_list = Request::post("/f").body_form(&list).unwrap();
  assert_eq!(req_list.form::<PairList>().unwrap(), list);

  let kv_arr = [KvPair(String::from("k1"), 10), KvPair(String::from("k2"), 20)];
  let req_kv = Request::post("/f").body_form(&kv_arr).unwrap();
  assert_eq!(req_kv.form::<[KvPair; 2]>().unwrap(), kv_arr);

  let wrapped_arr = [WrappedPair((String::from("w1"), 1)), WrappedPair((String::from("w2"), 2))];
  let req_w = Request::post("/f").body_form(&wrapped_arr).unwrap();
  assert_eq!(req_w.form::<[WrappedPair; 2]>().unwrap(), wrapped_arr);

  // Arity mismatches must be rejected (both too few and too many pairs)
  let err_few = Request::get("/q?a=1").query_as::<[(String, String); 2]>().expect_err("too few pairs must fail").to_string();
  assert!(err_few.contains("invalid length") || err_few.contains("expected"), "unexpected too-few error: {err_few}");
  let err_many = Request::get("/q?a=1&b=2&c=3").query_as::<[(String, String); 2]>().expect_err("too many pairs must fail").to_string();
  assert!(err_many.contains("trailing") || err_many.contains("invalid length") || err_many.contains("expected"), "unexpected too-many error: {err_many}");
  let err_zero = Request::get("/q?a=1").query_as::<[(String, String); 0]>().expect_err("non-empty for 0-len array must fail").to_string();
  assert!(err_zero.contains("trailing") || err_zero.contains("invalid length") || err_zero.contains("expected"), "unexpected zero-len error: {err_zero}");
  let err_tuple = Request::get("/q?x=1&ok=true&extra=3").query_as::<PairList>().expect_err("extra pair for PairList must fail").to_string();
  assert!(err_tuple.contains("trailing") || err_tuple.contains("invalid length") || err_tuple.contains("expected"), "unexpected extra-pair error: {err_tuple}");
}

#[test]
fn wasi_http_wait_all_batch_drain_ordering_empty_and_errors() {
  use cordis_package_sdk::wasi_http::{__wait_all_with, wait_all};

  // 1. Empty input (both public wait_all and __wait_all_with)
  assert!(wait_all(Vec::new()).is_empty());
  let mut empty_polls = 0usize;
  let empty_out: Vec<Result<usize, HttpError>> = __wait_all_with(
    Vec::<usize>::new(),
    |_| {
      empty_polls += 1;
      Ok(Vec::new())
    },
    Ok,
  );
  assert!(empty_out.is_empty());
  assert_eq!(empty_polls, 0);

  // 2. Single-item fast path bypasses polling
  let mut single_polls = 0usize;
  let single = __wait_all_with(
    vec![42usize],
    |_| {
      single_polls += 1;
      Ok(vec![0])
    },
    |v| Ok(v * 2),
  );
  assert_eq!(single, vec![Ok(84)]);
  assert_eq!(single_polls, 0);

  // 3. Multi-round out-of-order batch draining with duplicates and out-of-bounds indices
  //    Verifies exact original-index ordering and O(rounds) poll invocations.
  let mut poll_rounds = 0usize;
  let items: Vec<usize> = (0..6).collect();
  let res = __wait_all_with(
    items,
    |pending| {
      poll_rounds += 1;
      // Mark all items whose value matches the current batch as ready, plus duplicates & an OOB index.
      let mut ready: Vec<usize> = pending
        .iter()
        .enumerate()
        .filter_map(|(pos, &val)| match poll_rounds {
          1 if matches!(val, 1 | 4) => Some(pos),
          2 if matches!(val, 0 | 3 | 5) => Some(pos),
          _ => None,
        })
        .collect();
      if poll_rounds == 1 {
        ready.push(ready[0]); // duplicate index
        ready.push(999); // out-of-bounds index
      }
      Ok(ready)
    },
    |v| Ok(v * 10),
  );
  assert_eq!(res, vec![Ok(0), Ok(10), Ok(20), Ok(30), Ok(40), Ok(50)]);
  // Round 1 drains {1, 4} (4 left); Round 2 drains {0, 3, 5} (1 left -> fast-path wait without round 3)
  assert_eq!(poll_rounds, 2);

  // 4. All items ready in a single poll round (1 poll call total for N items)
  let mut all_ready_polls = 0usize;
  let all_ready = __wait_all_with(
    (0..16usize).collect(),
    |pending| {
      all_ready_polls += 1;
      Ok((0..pending.len()).collect())
    },
    |v| Ok(v + 1),
  );
  assert_eq!(all_ready, (1..=16usize).map(Ok).collect::<Vec<_>>());
  assert_eq!(all_ready_polls, 1);

  // 5. Per-item wait_fn errors are placed at their original index without aborting other items
  let mixed = __wait_all_with(vec![0usize, 1, 2, 3], |pending| Ok(vec![pending.len() - 1, 0]), |v| if v % 2 == 1 { Err(HttpError::Other(format!("fail-{v}"))) } else { Ok(v) });
  assert_eq!(mixed, vec![Ok(0), Err(HttpError::Other(String::from("fail-1"))), Ok(2), Err(HttpError::Other(String::from("fail-3")))]);

  // 6. Poll error mid-way preserves already-completed items and fills remaining slots with the error
  let mut err_rounds = 0usize;
  let partial = __wait_all_with(
    vec![0usize, 1, 2, 3],
    |pending| {
      err_rounds += 1;
      if err_rounds == 1 {
        let pos = pending.iter().position(|&v| v == 2).unwrap();
        Ok(vec![pos])
      } else {
        Err(HttpError::Other(String::from("poll boom")))
      }
    },
    |v| Ok(v * 100),
  );
  assert_eq!(partial, vec![Err(HttpError::Other(String::from("poll boom"))), Err(HttpError::Other(String::from("poll boom"))), Ok(200), Err(HttpError::Other(String::from("poll boom"))),]);

  // 7. Empty ready list (or only out-of-bounds indices) from poll_fn propagates transport error
  let no_ready: Vec<Result<usize, HttpError>> = __wait_all_with(vec![0usize, 1], |_| Ok(vec![42]), Ok);
  assert_eq!(no_ready.len(), 2);
  for item in no_ready {
    assert!(matches!(item, Err(HttpError::Transport(ref m)) if m.contains("no ready responses")));
  }
}

#[test]
fn wasi_cloud_tracing_wrappers_builders_and_guard_lifecycle() {
  use cordis_package_sdk::wasi_cloud::tracing::{
    Datetime, InstrumentationScope, KeyValue, SpanContext, SpanData, SpanEvent, SpanGuard, SpanKind, SpanStatus, child_span, on_end, on_start, outer_span_context, start_child_span,
  };

  let dt = Datetime::from_unix_nanos(1_700_000_000_123_456_789);
  assert_eq!(dt, Datetime::new(1_700_000_000, 123_456_789));
  assert_eq!(dt.to_unix_nanos(), 1_700_000_000_123_456_789);

  let empty = outer_span_context();
  assert!(!empty.is_valid());
  let zero_ctx = SpanContext { trace_id: "00000000000000000000000000000000".into(), span_id: "0000000000000000".into(), ..SpanContext::default() };
  assert!(!zero_ctx.is_valid());
  let valid_ctx =
    SpanContext { trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".into(), span_id: "1122334455667788".into(), sampled: true, is_remote: false, trace_state: vec![("vendor".into(), "abc".into())] };
  assert!(valid_ctx.is_valid());

  for (kind, expected) in [(SpanKind::Client, "client"), (SpanKind::Server, "server"), (SpanKind::Producer, "producer"), (SpanKind::Consumer, "consumer"), (SpanKind::Internal, "internal")] {
    assert_eq!(kind.as_str(), expected);
    assert_eq!(kind.to_string(), expected);
  }

  let data = SpanData::new("cache.lookup", valid_ctx.clone())
    .with_parent_span_id("00f067aa0ba902b7")
    .with_kind(SpanKind::Client)
    .with_start_time(Datetime::new(10, 0))
    .with_end_time(Datetime::new(10, 5_000))
    .with_attribute("cache.key", "user:42")
    .with_event(SpanEvent::new("miss", Datetime::new(10, 2_000)).with_attribute("tier", "l1"))
    .with_status(SpanStatus::Ok)
    .with_scope(InstrumentationScope::new("demo-plugin"));
  assert_eq!(data.name, "cache.lookup");
  assert_eq!(data.parent_span_id, "00f067aa0ba902b7");
  assert_eq!(data.attributes, vec![KeyValue::new("cache.key", "user:42")]);
  assert_eq!(data.events.len(), 1);
  assert_eq!(data.events[0].attributes, vec![KeyValue::new("tier", "l1")]);
  assert_eq!(data.instrumentation_scope.name, "demo-plugin");

  // Native no-op paths must not panic.
  on_start(&valid_ctx);
  on_end(&data);

  let child = child_span("child.op", "abcdef0123456789");
  assert_eq!(child.name, "child.op");
  assert_eq!(child.span_context.span_id, "abcdef0123456789");

  let mut guard = start_child_span("guarded.op", "fedcba9876543210");
  guard
    .set_kind(SpanKind::Server)
    .set_start_time(Datetime::new(1, 0))
    .set_end_time(Datetime::new(1, 1_000))
    .set_attribute("k", "v")
    .add_event(SpanEvent::new("ev", Datetime::new(1, 500)))
    .set_status(SpanStatus::Error("err".into()));
  assert_eq!(guard.data().name, "guarded.op");
  assert_eq!(guard.data().span_kind, SpanKind::Server);
  guard.end();

  // Drop path also ends cleanly without panicking.
  let _drop_guard = SpanGuard::start(data);
}
#[cfg(not(all(target_arch = "wasm32", feature = "wasi-http")))]
#[test]
fn incoming_body_stream_early_drop_drops_child_stream_before_parent_body() {
  use cordis_package_sdk::wasi_http::{HttpHeaders, IncomingBodyStream, ResponseWriter, StreamingHttpHandler, StreamingRequest, dispatch_streaming_handler};

  struct EarlyDropIncomingHandler;
  impl StreamingHttpHandler for EarlyDropIncomingHandler {
    fn handle(mut request: StreamingRequest, response: ResponseWriter) -> Result<(), HttpError> {
      let first = request.body.next_chunk(4)?;
      assert_eq!(first.as_deref(), Some(b"hell".as_slice()));
      assert!(matches!(request.body.trailers(), Err(HttpError::Transport(ref m)) if m.contains("EOF")));
      drop(request.body);
      response.send(Response::text("dropped-before-eof"))
    }
  }

  let req = Request::post("/early-drop").body_text("hello-world-remaining");
  let resp = dispatch_streaming_handler::<EarlyDropIncomingHandler>(req).expect("early-drop handler should succeed");
  assert_eq!((resp.status_code(), resp.body_text().expect("utf8")), (200, "dropped-before-eof"));

  // Early drop before EOF must close child stream before parent body without panicking.
  let mut trailers = HttpHeaders::new();
  trailers.append("x-checksum", "sha256:abc");
  let mut resp_stream = IncomingBodyStream::from_response_bytes(b"0123456789").with_trailers(trailers.clone());
  assert_eq!(resp_stream.next_chunk(3).expect("partial chunk"), Some(b"012".to_vec()));
  assert!(matches!(resp_stream.trailers(), Err(HttpError::Transport(ref m)) if m.contains("EOF")));
  drop(resp_stream);

  // Full read to EOF closes handles cleanly, exposes trailers, and drops without error.
  let mut req_stream = IncomingBodyStream::from_request_bytes(b"abc").with_trailers(trailers);
  assert_eq!(req_stream.next_chunk(16).expect("full chunk"), Some(b"abc".to_vec()));
  assert_eq!(req_stream.next_chunk(16).expect("eof"), None);
  assert_eq!(req_stream.trailers().expect("trailers").and_then(|t| t.get("x-checksum").map(String::from)).as_deref(), Some("sha256:abc"));
  drop(req_stream);
}
