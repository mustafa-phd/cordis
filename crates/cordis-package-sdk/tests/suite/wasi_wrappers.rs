use cordis_package_sdk::wasi_cloud::{config, kv, logging};
use cordis_package_sdk::wasi_http::{
  BYTES_CONTENT_TYPE, DEFAULT_MAX_HTTP_BODY_BYTES, HTML_CONTENT_TYPE, HttpError, HttpHandler, IntoResponse, JSON_CONTENT_TYPE, Method, Request, RequestOptions, Response, Scheme, TEXT_CONTENT_TYPE,
  dispatch_handler, send, send_with_options,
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
    assert_eq!(req.query_param(k), exp);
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
  assert_eq!((err_resp.status_code(), err_resp.body_text().expect("utf8")), (500, "db down"));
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
  assert_eq!((failed.status_code(), failed.body_text().expect("utf8")), (500, "simulated failure"));
  http_handler!(BoundedHandler, max_body: 8, |req: Request| -> Result<Response, HttpError> {
    Ok(Response::json(format!(r#"{{"echo":"{}"}}"#, req.text()?)))
  });
  let small = dispatch_handler::<BoundedHandler>(Request::post("/echo").body_text("12345678"));
  assert_eq!((small.status_code(), small.header_value("content-type"), small.body_text().expect("utf8")), (200, Some(JSON_CONTENT_TYPE), r#"{"echo":"12345678"}"#));
  let too_big = dispatch_handler::<BoundedHandler>(Request::post("/echo").body(vec![b'x'; 9]));
  assert_eq!(too_big.status_code(), 413);
  assert!(too_big.body_text().expect("utf8").contains("exceeds limit of 8 bytes"));
  let bad_utf8 = dispatch_handler::<BoundedHandler>(Request::post("/echo").body(vec![0xFF, 0xFE]));
  assert_eq!(bad_utf8.status_code(), 500);
  assert!(bad_utf8.body_text().expect("utf8").contains("invalid UTF-8"));
  mod anon_mod {
    use super::*;
    http_handler!(|req: Request| format!("anon:{}", req.path()));
    pub fn run(req: Request) -> Response {
      dispatch_handler::<__CordisFnHttpHandler>(req)
    }
  }
  assert_eq!(anon_mod::run(Request::get("/ok")).body_text().expect("utf8"), "anon:/ok");
}
#[test]
fn wasi_http_outgoing_native_validation_and_options() {
  use cordis_package_sdk::wasi_http::{poll_ready, send_streaming, send_streaming_with_options, start_request, start_request_with_options, start_streaming_request, wait_all, wait_any};
  let req = Request::get("/no-handler");
  assert!(matches!(send(&req), Err(HttpError::Unsupported(_))));
  assert!(matches!(send_streaming(&req), Err(HttpError::Unsupported(_))));
  assert!(matches!(start_request(&req), Err(HttpError::Unsupported(_))));
  assert!(matches!(start_streaming_request(&Request::post("/upload"), None), Err(HttpError::Unsupported(_))));
  assert_eq!(poll_ready(&[]).expect("empty poll_ready"), Vec::<usize>::new());
  assert!(wait_any(&mut Vec::new()).expect("empty wait_any").is_none());
  assert!(wait_all(Vec::new()).is_empty());
  let bad_req = Request::get("/bad").header("bad\r\nheader", "val");
  assert!(matches!(send(&bad_req), Err(HttpError::InvalidHeader(_))));
  assert!(matches!(send_streaming(&bad_req), Err(HttpError::InvalidHeader(_))));
  assert!(matches!(start_request(&bad_req), Err(HttpError::InvalidHeader(_))));
  assert!(matches!(start_streaming_request(&bad_req, None), Err(HttpError::InvalidHeader(_))));
  let opts = RequestOptions::new().connect_timeout_ms(500).first_byte_timeout_ms(1000).between_bytes_timeout_ms(250);
  assert_eq!((opts.connect_timeout_ns, opts.first_byte_timeout_ns, opts.between_bytes_timeout_ns), (Some(500_000_000), Some(1_000_000_000), Some(250_000_000)));
  let up = Request::get("/upstream");
  assert!(matches!(send_with_options(&up, Some(&opts), DEFAULT_MAX_HTTP_BODY_BYTES), Err(HttpError::Unsupported(_))));
  assert!(matches!(send_streaming_with_options(&up, Some(&opts)), Err(HttpError::Unsupported(_))));
  assert!(matches!(start_request_with_options(&up, Some(&opts)), Err(HttpError::Unsupported(_))));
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
  assert_eq!((not_allowed.status_code(), not_allowed.header_value("allow")), (405, Some("DELETE, GET")));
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
  for (p, allow) in [("/", "GET, HEAD"), ("/files", "GET")] {
    let r = router.handle(Request::post(p));
    assert_eq!((r.status_code(), r.header_value("allow")), (405, Some(allow)));
  }
}
#[test]
fn wire_encode_into_bounded_reuses_caller_buffer() {
  use cordis_package_sdk::codec::{DEFAULT_MAX_WIRE_PAYLOAD_BYTES, decode, encode_into_bounded};
  let mut buf = Vec::with_capacity(256);
  let (initial_ptr, initial_cap) = (buf.as_ptr(), buf.capacity());
  for i in 0..16u64 {
    let item = ItemDto { id: i, label: format!("item-{i}") };
    encode_into_bounded(&item, &mut buf, DEFAULT_MAX_WIRE_PAYLOAD_BYTES).expect("encode_into_bounded");
    assert_eq!((buf.as_ptr(), buf.capacity()), (initial_ptr, initial_cap));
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
  for (req, allow) in [(Request::delete("/files"), "GET, POST"), (Request::patch("/items/me"), "DELETE, GET, POST, PURGE")] {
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
