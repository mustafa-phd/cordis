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
#[test]
fn wasi_http_headers_logical_equality_across_inline_and_indexed_modes() {
  use cordis_package_sdk::wasi_http::{HttpHeaders, Request, Response};
  use cordis_package_sdk::{decode, encode};
  // 1. Empty Inline vs emptied Indexed (promoted to 9 headers then all removed).
  let empty_inline = HttpHeaders::new();
  let mut emptied_indexed = HttpHeaders::new();
  for i in 0..9 {
    emptied_indexed.append(format!("X-Tmp-{i}"), format!("v{i}"));
  }
  for i in 0..9 {
    emptied_indexed.remove(&format!("x-tmp-{i}"));
  }
  assert!(emptied_indexed.is_empty());
  assert_eq!(empty_inline, emptied_indexed);
  assert_eq!(emptied_indexed, empty_inline);

  // 2. Cross-threshold equality after append + remove, with mixed case and different insertion order.
  let mut indexed = HttpHeaders::new();
  for i in 0..9 {
    indexed.append(format!("X-Drop-{i}"), format!("d{i}"));
  }
  indexed.append("Content-Type", "text/plain");
  indexed.append("X-Multi", "first");
  indexed.append("x-multi", "second");
  for i in 0..9 {
    indexed.remove(&format!("x-drop-{i}"));
  }
  let mut inline = HttpHeaders::new();
  inline.append("x-multi", "first");
  inline.append("CONTENT-TYPE", "text/plain");
  inline.append("X-MULTI", "second");
  assert_eq!(inline, indexed);
  assert_eq!(indexed, inline);

  // 3. Postcard round-trip converts 3-entry Indexed into Inline and stays equal.
  let decoded: HttpHeaders = decode(&encode(&indexed).expect("encode")).expect("decode");
  assert_eq!(decoded, indexed);
  assert_eq!(indexed, decoded);
  assert_eq!(decoded, inline);

  // 4. Inline vs Inline with different key casing & order.
  let mut inline_other_order = HttpHeaders::new();
  inline_other_order.append("content-type", "text/plain");
  inline_other_order.append("X-Multi", "first");
  inline_other_order.append("X-Multi", "second");
  assert_eq!(inline, inline_other_order);

  // 5. Per-key value order and value case sensitivity must be preserved.
  let mut reversed_vals = HttpHeaders::new();
  reversed_vals.append("content-type", "text/plain");
  reversed_vals.append("x-multi", "second");
  reversed_vals.append("x-multi", "first");
  assert_ne!(inline, reversed_vals);
  assert_ne!(indexed, reversed_vals);
  let mut different_case_val = HttpHeaders::new();
  different_case_val.append("content-type", "TEXT/PLAIN");
  different_case_val.append("x-multi", "first");
  different_case_val.append("x-multi", "second");
  assert_ne!(inline, different_case_val);
  assert_ne!(indexed, different_case_val);

  // 6. Request and Response equality propagate logical HttpHeaders equality.
  let mut req_a = Request::get("https://example.com/a");
  req_a.headers = inline.clone();
  let mut req_b = Request::get("https://example.com/a");
  req_b.headers = indexed.clone();
  assert_eq!(req_a, req_b);
  let mut resp_a = Response::text("ok");
  resp_a.headers = inline;
  let mut resp_b = Response::text("ok");
  resp_b.headers = indexed;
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

  // Nesting with slash normalization, params, wildcards, and scoped middleware
  let r_idx = app.handle(Request::get("/api/v1/users"));
  assert_eq!((r_idx.status_code(), r_idx.body_text().unwrap(), r_idx.header_value("x-scope"), r_idx.header_value("x-order")), (200, "users-index", Some("users"), Some("inner->outer")));
  let r_idx_slash = app.handle(Request::get("/api/v1/users/"));
  assert_eq!((r_idx_slash.status_code(), r_idx_slash.body_text().unwrap()), (200, "users-index"));
  let r_user = app.handle(Request::get("/api/v1/users/42"));
  assert_eq!((r_user.status_code(), r_user.body_text().unwrap(), r_user.header_value("x-scope")), (200, "user:42", Some("users")));
  let r_wild = app.handle(Request::get("/api/v1/users/files/a/b.txt"));
  assert_eq!((r_wild.status_code(), r_wild.body_text().unwrap(), r_wild.header_value("x-scope")), (200, "ufile:a/b.txt", Some("users")));

  // Parameterized nest prefix preserves both prefix and nested params
  let r_org = app.handle(Request::get("/orgs/acme/items/99"));
  assert_eq!((r_org.status_code(), r_org.body_text().unwrap(), r_org.header_value("x-scope")), (200, "acme:99", None));

  // Merged router preserves routes and its own scoped middleware (not leaking to /health)
  let r_admin = app.handle(Request::get("/admin/stats"));
  assert_eq!((r_admin.status_code(), r_admin.body_text().unwrap(), r_admin.header_value("x-admin"), r_admin.header_value("x-scope")), (200, "stats-ok", Some("1"), None));
  let r_health = app.handle(Request::get("/health"));
  assert_eq!((r_health.status_code(), r_health.body_text().unwrap(), r_health.header_value("x-admin"), r_health.header_value("x-scope")), (200, "ok", None, None));

  // Middleware short-circuiting (outer and nested)
  let r_unauth = app.handle(Request::get("/api/v1/users/42").header("x-auth", "deny"));
  assert_eq!((r_unauth.status_code(), r_unauth.body_text().unwrap(), r_unauth.header_value("x-order")), (401, "denied-outer", None));
  let r_blocked = app.handle(Request::get("/api/v1/users/42").header("x-block-users", "1"));
  assert_eq!((r_blocked.status_code(), r_blocked.body_text().unwrap(), r_blocked.header_value("x-order")), (403, "users-blocked", Some("inner->outer")));

  // Scoped fallback vs root fallback
  let r_sub_fb = app.handle(Request::get("/api/v1/users/unknown/path"));
  assert_eq!(
    (r_sub_fb.status_code(), r_sub_fb.body_text().unwrap(), r_sub_fb.header_value("x-scope"), r_sub_fb.header_value("x-order")),
    (404, "users-404:/api/v1/users/unknown/path", Some("users"), Some("inner->outer"))
  );
  let r_root_fb = app.handle(Request::get("/nowhere"));
  assert_eq!((r_root_fb.status_code(), r_root_fb.body_text().unwrap(), r_root_fb.header_value("x-scope"), r_root_fb.header_value("x-order")), (404, "root-404:/nowhere", None, Some("inner->outer")));

  // Automatic HEAD dispatches to GET and strips body while preserving status & headers
  let r_head_auto = app.handle(Request::head("/api/v1/users/77"));
  assert_eq!(
    (r_head_auto.status_code(), r_head_auto.body_bytes().len(), r_head_auto.header_value("x-user"), r_head_auto.header_value("x-scope"), r_head_auto.header_value("x-order")),
    (200, 0, Some("77"), Some("users"), Some("inner->outer"))
  );
  let r_head_health = app.handle(Request::head("/health"));
  assert_eq!((r_head_health.status_code(), r_head_health.body_bytes().len(), r_head_health.header_value("x-health")), (200, 0, Some("1")));

  // Explicit HEAD takes precedence over GET
  let r_head_explicit = app.handle(Request::head("/api/v1/users/custom"));
  assert_eq!((r_head_explicit.status_code(), r_head_explicit.body_bytes().len(), r_head_explicit.header_value("x-explicit-head")), (204, 0, Some("yes")));

  // 405 Method Not Allowed for non-GET/HEAD methods (never swallowed by fallback)
  let r_405_put = app.handle(Request::put("/api/v1/users/42"));
  assert_eq!((r_405_put.status_code(), r_405_put.header_value("allow"), r_405_put.header_value("x-order")), (405, Some("GET, POST"), Some("inner->outer")));
  let r_405_head_on_post = app.handle(Request::head("/submit"));
  assert_eq!((r_405_head_on_post.status_code(), r_405_head_on_post.header_value("allow")), (405, Some("POST")));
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

  // GET streams chunks normally and runs middleware in outer -> sub order
  let r_get = app.handle_buffered(Request::get("/v1/stream/7")).expect("stream get");
  assert_eq!((r_get.status_code(), r_get.body_text().unwrap(), r_get.header_value("x-stream-id")), (200, "chunk-1:7", Some("7")));
  assert_eq!(*trace.lock().unwrap(), vec!["outer-mw", "sub-mw"]);
  trace.lock().unwrap().clear();

  // Automatic HEAD on streaming GET preserves status & headers and suppresses all streamed chunks
  let r_head = app.handle_buffered(Request::head("/v1/stream/7")).expect("stream auto head");
  assert_eq!((r_head.status_code(), r_head.body_bytes().len(), r_head.header_value("x-stream-id")), (200, 0, Some("7")));
  assert_eq!(*trace.lock().unwrap(), vec!["outer-mw", "sub-mw"]);
  trace.lock().unwrap().clear();

  // Explicit HEAD precedence
  let r_exp = app.handle_buffered(Request::head("/v1/explicit")).expect("stream explicit head");
  assert_eq!((r_exp.status_code(), r_exp.body_bytes().len(), r_exp.header_value("x-head")), (204, 0, Some("explicit")));

  // Middleware short-circuit
  let r_sc = app.handle_buffered(Request::get("/v1/stream/7").header("x-short", "1")).expect("short-circuit");
  assert_eq!((r_sc.status_code(), r_sc.body_text().unwrap()), (403, "short-circuit"));

  // Merged POST route reading incoming body stream
  let r_echo = app.handle_buffered(Request::post("/echo").body_text("hello-stream")).expect("stream echo");
  assert_eq!((r_echo.status_code(), r_echo.body_text().unwrap(), r_echo.header_value("x-echo")), (200, "hello-stream", Some("1")));

  // Scoped fallback & root fallback & 405
  let r_sub_fb = app.handle_buffered(Request::get("/v1/missing")).expect("sub fallback");
  assert_eq!((r_sub_fb.status_code(), r_sub_fb.body_text().unwrap()), (404, "stream-sub-404:/v1/missing"));
  let r_root_fb = app.handle_buffered(Request::get("/missing")).expect("root fallback");
  assert_eq!((r_root_fb.status_code(), r_root_fb.body_text().unwrap()), (404, "stream-root-404:/missing"));
  let r_405 = app.handle_buffered(Request::delete("/echo")).expect("405");
  assert_eq!((r_405.status_code(), r_405.header_value("allow")), (405, Some("POST")));
}
#[test]
fn wasi_http_error_direction_and_typed_size_errors() {
  use cordis_package_sdk::wasi_http::{HttpError, IncomingBodyStream, Response};

  // Incoming client request body overflow -> RequestBodyTooLarge -> HTTP 413
  let mut req_body = IncomingBodyStream::from_request_bytes(vec![b'a'; 16]);
  let req_err = req_body.read_to_end(8).expect_err("request body overflow must fail");
  assert_eq!(req_err, HttpError::RequestBodyTooLarge { size: 16, limit: 8 });
  let req_resp = req_err.to_response();
  assert_eq!(req_resp.status_code(), 413);
  assert_eq!(req_resp.body_text().unwrap(), "HTTP request body exceeds limit of 8 bytes");

  // Upstream outgoing HTTP response body overflow -> BodyTooLarge -> HTTP 502 (not 413)
  let mut resp_body = IncomingBodyStream::from_response_bytes(vec![b'b'; 16]);
  let resp_err = resp_body.read_to_end(8).expect_err("upstream response body overflow must fail");
  assert_eq!(resp_err, HttpError::BodyTooLarge { size: 16, limit: 8 });
  let resp_out = resp_err.to_response();
  assert_eq!(resp_out.status_code(), 502);
  assert_eq!(resp_out.body_text().unwrap(), "upstream HTTP response body exceeds limit of 8 bytes");

  // Unknown-limit variants still classify 413 vs 502 cleanly
  let req_unknown = HttpError::RequestBodyTooLarge { size: 0, limit: 0 }.to_response();
  assert_eq!(req_unknown.status_code(), 413);
  assert_eq!(req_unknown.body_text().unwrap(), "HTTP request body exceeds maximum allowed size");

  let upstream_unknown = HttpError::BodyTooLarge { size: 0, limit: 0 }.to_response();
  assert_eq!(upstream_unknown.status_code(), 502);
  assert_eq!(upstream_unknown.body_text().unwrap(), "upstream HTTP response body exceeds maximum allowed size");

  let payload_resp = HttpError::PayloadTooLarge.to_response();
  assert_eq!(payload_resp.status_code(), 413);

  let gw = Response::bad_gateway("upstream overflow");
  assert_eq!((gw.status_code(), gw.body_text().unwrap()), (502, "upstream overflow"));
}
