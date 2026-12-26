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
  // Method parsing & Display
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
    ("PURGE", Method::Other(String::from("PURGE"))),
  ] {
    let parsed = Method::from(raw);
    assert_eq!(parsed, expected);
    assert_eq!(parsed.to_string(), expected.as_str());
  }

  assert_eq!(Scheme::Http.to_string(), "http");
  assert_eq!(Scheme::Https.to_string(), "https");
  assert_eq!(Scheme::Other(String::from("custom")).to_string(), "custom");

  // Request builders, query parsing, headers, and body helpers
  let dto = ItemDto { id: 42, label: String::from("widget") };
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

  assert_eq!(req.method(), &Method::Post);
  assert_eq!(req.path_with_query(), "/api/items?page=2&tag=rust&flag");
  assert_eq!(req.path(), "/api/items");
  assert_eq!(req.query(), Some("page=2&tag=rust&flag"));
  assert_eq!(req.query_param("page"), Some("2"));
  assert_eq!(req.query_param("tag"), Some("rust"));
  assert_eq!(req.query_param("flag"), Some(""));
  assert_eq!(req.query_param("missing"), None);
  assert_eq!(req.scheme_ref(), Some(&Scheme::Https));
  assert_eq!(req.authority_str(), Some("api.cordis.test"));
  assert_eq!(req.header_value("AUTHORIZATION"), Some("Bearer updated"));
  assert_eq!(req.header_value("x-temp"), None);
  assert_eq!(req.header_value("content-type"), Some(POSTCARD_CONTENT_TYPE));
  assert_eq!(req.header_values("x-trace").collect::<Vec<_>>(), vec!["abc", "def"]);
  assert!(req.validate_headers().is_ok());
  assert_eq!(req.postcard::<ItemDto>().expect("decode postcard"), dto);

  // Text & JSON request helpers respect explicit content-type
  let text_req = Request::put("/note").body_text("hello");
  assert_eq!(text_req.header_value("content-type"), Some(TEXT_CONTENT_TYPE));
  assert_eq!(text_req.text().expect("utf8"), "hello");

  let json_req = Request::patch("/doc").body_json(r#"{"ok":true}"#);
  assert_eq!(json_req.header_value("content-type"), Some(JSON_CONTENT_TYPE));
  assert_eq!(json_req.text().expect("utf8"), r#"{"ok":true}"#);

  let custom_ct = Request::post("/custom").header("Content-Type", "application/vnd.test+json").body_json("{}");
  assert_eq!(custom_ct.header_value("content-type"), Some("application/vnd.test+json"));

  // Shorthand method constructors
  assert_eq!(Request::get("/").method(), &Method::Get);
  assert_eq!(Request::head("/").method(), &Method::Head);
  assert_eq!(Request::delete("/").method(), &Method::Delete);
  assert_eq!(Request::options("/").method(), &Method::Options);

  // Response builders & accessors
  let ok_resp = Response::ok_postcard(&dto).expect("postcard resp").header("X-Req", "1").set_header("x-req", "2");
  assert_eq!(ok_resp.status_code(), 200);
  assert!(ok_resp.is_success());
  assert!(!ok_resp.is_client_error());
  assert!(!ok_resp.is_server_error());
  assert_eq!(ok_resp.header_value("content-type"), Some(POSTCARD_CONTENT_TYPE));
  assert_eq!(ok_resp.header_value("x-req"), Some("2"));
  assert_eq!(ok_resp.body_postcard::<ItemDto>().expect("decode resp"), dto);

  assert_eq!(Response::created(b"ok".as_slice()).status_code(), 201);
  assert_eq!(Response::no_content().status_code(), 204);
  assert_eq!(Response::text("hi").header_value("content-type"), Some(TEXT_CONTENT_TYPE));
  assert_eq!(Response::html("<p>hi</p>").header_value("content-type"), Some(HTML_CONTENT_TYPE));
  assert_eq!(Response::json(r#"{"a":1}"#).header_value("content-type"), Some(JSON_CONTENT_TYPE));
  assert_eq!(Response::json_bytes(b"[]".as_slice()).header_value("content-type"), Some(JSON_CONTENT_TYPE));
  assert_eq!(Response::bytes(vec![1, 2, 3]).header_value("content-type"), Some(BYTES_CONTENT_TYPE));
  assert_eq!(Response::redirect(302, "/next").header_value("location"), Some("/next"));
  assert!(Response::bad_request("bad").is_client_error());
  assert_eq!(Response::unauthorized("no").status_code(), 401);
  assert_eq!(Response::forbidden("deny").status_code(), 403);
  assert_eq!(Response::not_found("missing").status_code(), 404);
  assert_eq!(Response::method_not_allowed("nope").status_code(), 405);
  assert_eq!(Response::payload_too_large("big").status_code(), 413);
  assert!(Response::internal_error("boom").is_server_error());
}

#[test]
fn wasi_http_into_response_handler_trait_and_declarative_macros() {
  // IntoResponse conversions
  assert_eq!("hello".into_response().body_text().expect("utf8"), "hello");
  assert_eq!(String::from("owned").into_response().status_code(), 200);
  assert_eq!(b"raw".as_slice().into_response().body_bytes(), b"raw");
  assert_eq!(vec![9u8, 8].into_response().into_body(), vec![9u8, 8]);
  assert_eq!(().into_response().status_code(), 204);
  assert_eq!((201, "created").into_response().status_code(), 201);
  assert_eq!(Ok::<&'static str, &str>("good").into_response().status_code(), 200);

  let err_resp = Err::<&'static str, HttpError>(HttpError::Other(String::from("db down"))).into_response();
  assert_eq!(err_resp.status_code(), 500);
  assert_eq!(err_resp.body_text().expect("utf8"), "db down");

  // Trait-based handler + export_http_handler! macro
  struct EchoHandler;
  impl HttpHandler for EchoHandler {
    type Response = Result<Response, String>;
    fn handle(request: Request) -> Self::Response {
      if request.path() == "/fail" {
        return Err(String::from("simulated failure"));
      }
      Ok(Response::text(format!("{} {}", request.method(), request.path())).header("x-handled", "true"))
    }
  }
  export_http_handler!(EchoHandler);

  let ok = dispatch_handler::<EchoHandler>(Request::get("/ping"));
  assert_eq!(ok.status_code(), 200);
  assert_eq!(ok.body_text().expect("utf8"), "GET /ping");
  assert_eq!(ok.header_value("x-handled"), Some("true"));

  let failed = dispatch_handler::<EchoHandler>(Request::get("/fail"));
  assert_eq!(failed.status_code(), 500);
  assert_eq!(failed.body_text().expect("utf8"), "simulated failure");

  // Function-based http_handler! macro (named + custom max_body)
  http_handler!(BoundedHandler, max_body: 8, |req: Request| -> Result<Response, HttpError> {
    let body = req.text()?;
    Ok(Response::json(format!(r#"{{"echo":"{body}"}}"#)))
  });

  let small = dispatch_handler::<BoundedHandler>(Request::post("/echo").body_text("12345678"));
  assert_eq!(small.status_code(), 200);
  assert_eq!(small.header_value("content-type"), Some(JSON_CONTENT_TYPE));
  assert_eq!(small.body_text().expect("utf8"), r#"{"echo":"12345678"}"#);

  let too_big = dispatch_handler::<BoundedHandler>(Request::post("/echo").body(vec![b'x'; 9]));
  assert_eq!(too_big.status_code(), 413);
  assert!(too_big.body_text().expect("utf8").contains("exceeds limit of 8 bytes"));

  // Invalid UTF-8 returns 500 via Result<Response, HttpError> -> IntoResponse
  let bad_utf8 = dispatch_handler::<BoundedHandler>(Request::post("/echo").body(vec![0xFF, 0xFE]));
  assert_eq!(bad_utf8.status_code(), 500);
  assert!(bad_utf8.body_text().expect("utf8").contains("invalid UTF-8"));

  // Anonymous http_handler! macro form compiles cleanly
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

  // Without wasm32+wasi-http, send and streaming send return Unsupported
  let err = send(&Request::get("/no-handler")).unwrap_err();
  assert!(matches!(err, HttpError::Unsupported(_)));
  assert!(matches!(send_streaming(&Request::get("/no-handler")), Err(HttpError::Unsupported(_))));
  assert!(matches!(start_request(&Request::get("/no-handler")), Err(HttpError::Unsupported(_))));
  assert!(matches!(start_streaming_request(&Request::post("/upload"), None), Err(HttpError::Unsupported(_))));

  // Empty-slice guards on concurrent polling helpers work without host calls
  assert_eq!(poll_ready(&[]).expect("empty poll_ready"), Vec::<usize>::new());
  assert!(wait_any(&mut Vec::new()).expect("empty wait_any").is_none());
  assert!(wait_all(Vec::new()).is_empty());

  // Invalid headers are rejected before invoking transport
  let bad_req = Request::get("/bad").header("bad\r\nheader", "val");
  assert!(matches!(send(&bad_req), Err(HttpError::InvalidHeader(_))));
  assert!(matches!(send_streaming(&bad_req), Err(HttpError::InvalidHeader(_))));
  assert!(matches!(start_request(&bad_req), Err(HttpError::InvalidHeader(_))));
  assert!(matches!(start_streaming_request(&bad_req, None), Err(HttpError::InvalidHeader(_))));

  // Timeout options convert ms -> ns accurately
  let opts = RequestOptions::new().connect_timeout_ms(500).first_byte_timeout_ms(1000).between_bytes_timeout_ms(250);
  assert_eq!(opts.connect_timeout_ns, Some(500_000_000));
  assert_eq!(opts.first_byte_timeout_ns, Some(1_000_000_000));
  assert_eq!(opts.between_bytes_timeout_ns, Some(250_000_000));
  assert!(matches!(send_with_options(&Request::get("/upstream"), Some(&opts), DEFAULT_MAX_HTTP_BODY_BYTES), Err(HttpError::Unsupported(_))));
  assert!(matches!(send_streaming_with_options(&Request::get("/upstream"), Some(&opts)), Err(HttpError::Unsupported(_))));
  assert!(matches!(start_request_with_options(&Request::get("/upstream"), Some(&opts)), Err(HttpError::Unsupported(_))));
}

#[test]
fn wasi_http_router_params_wildcards_method_dispatch_404_and_405() {
  use cordis_package_sdk::streaming_http_handler;
  use cordis_package_sdk::wasi_http::{ResponseWriter, RouteParams, Router, StreamingRequest, StreamingRouter};

  let mut router = Router::new();
  router
    .get("/", |_req, _params| Response::text("root"))
    .get("/users/me", |_req, _params| Response::text("static-me"))
    .get("/users/:id", |_req, params| {
      let id: u64 = params.parse("id").unwrap_or(0);
      Response::text(format!("user:{id}"))
    })
    .delete("/users/{id}", |_req, params| Response::text(format!("delete:{}", params.get("id").unwrap_or(""))))
    .get("/users/:id/posts/{post_id}", |_req, params| Response::text(format!("u={} p={}", params.get("id").unwrap_or(""), params.get("post_id").unwrap_or(""))))
    .get("/files/*path", |_req, params| Response::text(format!("file:{}", params.get("path").unwrap_or(""))))
    .get("/assets/{*rest}", |_req, params| Response::text(format!("asset:{}", params.get("rest").unwrap_or(""))))
    .any("/health", |req, _params| Response::text(format!("ok:{}", req.method())))
    .get("/api/:ver/static", |_req, params| Response::text(format!("ver:{}", params.get("ver").unwrap_or(""))))
    .get("/api/*fallback", |_req, params| Response::text(format!("fb:{}", params.get("fallback").unwrap_or(""))));

  // Static root & static priority over param
  assert_eq!(router.handle(Request::get("/")).body_text().unwrap(), "root");
  assert_eq!(router.handle(Request::get("/users/me")).body_text().unwrap(), "static-me");

  // Named params (:id and {id}) + query stripping + typed parse
  assert_eq!(router.handle(Request::get("/users/42?expand=true")).body_text().unwrap(), "user:42");
  assert_eq!(router.handle(Request::delete("/users/99")).body_text().unwrap(), "delete:99");
  assert_eq!(router.handle(Request::get("/users/7/posts/abc")).body_text().unwrap(), "u=7 p=abc");

  // Wildcard capture (*path and {*rest})
  assert_eq!(router.handle(Request::get("/files/a/b/c.txt")).body_text().unwrap(), "file:a/b/c.txt");
  assert_eq!(router.handle(Request::get("/assets/js/app.min.js")).body_text().unwrap(), "asset:js/app.min.js");

  // Backtracking from param branch to wildcard fallback
  assert_eq!(router.handle(Request::get("/api/v1/static")).body_text().unwrap(), "ver:v1");
  assert_eq!(router.handle(Request::get("/api/v1/other/path")).body_text().unwrap(), "fb:v1/other/path");

  // Wildcard method (any)
  assert_eq!(router.handle(Request::post("/health")).body_text().unwrap(), "ok:POST");
  assert_eq!(router.handle(Request::get("/health")).body_text().unwrap(), "ok:GET");

  // Automatic 405 Method Not Allowed with sorted Allow header
  let not_allowed = router.handle(Request::post("/users/42"));
  assert_eq!(not_allowed.status_code(), 405);
  assert_eq!(not_allowed.header_value("allow"), Some("DELETE, GET"));

  // Automatic 404 Not Found
  let not_found = router.handle(Request::get("/does/not/exist"));
  assert_eq!(not_found.status_code(), 404);

  // RouteParams empty helper
  let empty = RouteParams::new();
  assert!(empty.is_empty());
  assert_eq!(empty.len(), 0);
  assert_eq!(empty.get("id"), None);

  // StreamingRouter & streaming_http_handler! macro compile cleanly on native
  streaming_http_handler!(EchoStream, |req: StreamingRequest, res: ResponseWriter| {
    let mut sr = StreamingRouter::new();
    sr.get("/stream/:id", |_req, params, writer| writer.send(Response::text(format!("id={}", params.get("id").unwrap_or("")))));
    sr.handle(req, res)
  });
  let _ = core::any::type_name::<EchoStream>();
}

#[test]
fn wasi_http_router_empty_segment_resolution_and_empty_wildcard_tail() {
  use cordis_package_sdk::wasi_http::Router;

  // Empty router returns 404 for root and empty paths
  let empty_router = Router::new();
  assert_eq!(empty_router.handle(Request::get("/")).status_code(), 404);
  assert_eq!(empty_router.handle(Request::get("")).status_code(), 404);

  // Root handler, root 405, and wildcard empty-tail matching
  let mut router = Router::new();
  router
    .get("/", |_req, _params| Response::text("root-get"))
    .head("/", |_req, _params| Response::no_content())
    .get("/files/*path", |_req, params| Response::text(format!("file:{}", params.get("path").unwrap_or("<missing>"))));

  assert_eq!(router.handle(Request::get("/")).body_text().expect("utf8"), "root-get");
  assert_eq!(router.handle(Request::get("")).body_text().expect("utf8"), "root-get");

  let root_405 = router.handle(Request::post("/"));
  assert_eq!(root_405.status_code(), 405);
  assert_eq!(root_405.header_value("allow"), Some("GET, HEAD"));

  assert_eq!(router.handle(Request::get("/files")).body_text().expect("utf8"), "file:");
  assert_eq!(router.handle(Request::get("/files/")).body_text().expect("utf8"), "file:");
  let files_405 = router.handle(Request::post("/files"));
  assert_eq!(files_405.status_code(), 405);
  assert_eq!(files_405.header_value("allow"), Some("GET"));
}

#[test]
fn wire_encode_into_bounded_reuses_caller_buffer() {
  use cordis_package_sdk::codec::{DEFAULT_MAX_WIRE_PAYLOAD_BYTES, decode, encode_into_bounded};

  let mut buf = Vec::with_capacity(256);
  let initial_ptr = buf.as_ptr();
  let initial_cap = buf.capacity();

  for i in 0..16u64 {
    let item = ItemDto { id: i, label: format!("item-{i}") };
    encode_into_bounded(&item, &mut buf, DEFAULT_MAX_WIRE_PAYLOAD_BYTES).expect("encode_into_bounded");
    assert_eq!(buf.as_ptr(), initial_ptr, "caller buffer should be reused without reallocating");
    assert_eq!(buf.capacity(), initial_cap);
    let decoded: ItemDto = decode(&buf).expect("decode");
    assert_eq!(decoded, item);
  }
}

#[test]
fn wasi_cloud_native_unsupported_and_types() {
  // Outside wasm32+wasi-cloud, kv & config return errors and logging is a safe no-op
  assert!(matches!(kv::Store::open_default(), Err(kv::KvError::Other(ref m)) if m.contains("wasm32")));
  assert!(matches!(kv::Store::open("app"), Err(kv::KvError::Other(ref m)) if m.contains("wasm32")));
  assert!(matches!(config::get("k"), Err(config::ConfigError::Other(ref m)) if m.contains("wasm32")));
  assert!(matches!(config::get_all(), Err(config::ConfigError::Other(ref m)) if m.contains("wasm32")));
  logging::trace("ctx", "t");
  logging::debug("ctx", "d");
  logging::info("boot", "no-op on native");
  logging::warn("kv", "w");
  logging::error("cfg", "e");
  logging::critical("sys", "c");
  assert_eq!(logging::Level::Critical.to_string(), "critical");

  let cas_err = kv::CasError::from(kv::KvError::AccessDenied);
  assert!(matches!(cas_err, kv::CasError::StoreError(kv::KvError::AccessDenied)));
  assert_eq!(cas_err.to_string(), "key-value store access denied");
}

#[test]
fn wasi_http_request_constructors_parse_full_urls_and_edge_cases() {
  // HTTP & HTTPS full URLs with paths and queries across method constructors
  let get_req = Request::get("http://api.example.com:8080/v1/items?limit=10&sort=asc");
  assert_eq!(get_req.method(), &Method::Get);
  assert_eq!(get_req.scheme_ref(), Some(&Scheme::Http));
  assert_eq!(get_req.authority_str(), Some("api.example.com:8080"));
  assert_eq!(get_req.path_with_query(), "/v1/items?limit=10&sort=asc");

  let post_req = Request::post("https://secure.example.test/submit");
  assert_eq!(post_req.method(), &Method::Post);
  assert_eq!(post_req.scheme_ref(), Some(&Scheme::Https));
  assert_eq!(post_req.authority_str(), Some("secure.example.test"));
  assert_eq!(post_req.path_with_query(), "/submit");

  // Uppercase & mixed-case schemes, plus custom RFC 3986 schemes
  let upper = Request::put("HTTPS://Example.COM/Upper");
  assert_eq!(upper.scheme_ref(), Some(&Scheme::Https));
  assert_eq!(upper.authority_str(), Some("Example.COM"));
  assert_eq!(upper.path_with_query(), "/Upper");

  let upper_http = Request::delete("HtTp://host.local/x");
  assert_eq!(upper_http.scheme_ref(), Some(&Scheme::Http));
  assert_eq!(upper_http.authority_str(), Some("host.local"));
  assert_eq!(upper_http.path_with_query(), "/x");

  let custom = Request::patch("Custom+v1.2-beta://svc.internal/rpc?a=1");
  assert_eq!(custom.scheme_ref(), Some(&Scheme::Other(String::from("custom+v1.2-beta"))));
  assert_eq!(custom.authority_str(), Some("svc.internal"));
  assert_eq!(custom.path_with_query(), "/rpc?a=1");

  // Host-only URL defaults path to "/"
  let host_only = Request::head("https://host-only.test");
  assert_eq!(host_only.scheme_ref(), Some(&Scheme::Https));
  assert_eq!(host_only.authority_str(), Some("host-only.test"));
  assert_eq!(host_only.path_with_query(), "/");

  // Query-only remainder prepends "/"
  let query_only = Request::options("http://host.test?k=v&x=1");
  assert_eq!(query_only.scheme_ref(), Some(&Scheme::Http));
  assert_eq!(query_only.authority_str(), Some("host.test"));
  assert_eq!(query_only.path_with_query(), "/?k=v&x=1");

  // IPv6 bracketed authority with port
  let ipv6 = Request::get("http://[::1]:8080/health?ok=1");
  assert_eq!(ipv6.scheme_ref(), Some(&Scheme::Http));
  assert_eq!(ipv6.authority_str(), Some("[::1]:8080"));
  assert_eq!(ipv6.path_with_query(), "/health?ok=1");

  let ipv6_host_only = Request::get("https://[2001:db8::1]");
  assert_eq!(ipv6_host_only.scheme_ref(), Some(&Scheme::Https));
  assert_eq!(ipv6_host_only.authority_str(), Some("[2001:db8::1]"));
  assert_eq!(ipv6_host_only.path_with_query(), "/");

  // Fragment stripping (with path, query-only, and host-only)
  let frag_path = Request::get("https://example.test/docs/guide?v=2#section-1");
  assert_eq!(frag_path.path_with_query(), "/docs/guide?v=2");
  let frag_host = Request::get("https://example.test#top");
  assert_eq!(frag_host.authority_str(), Some("example.test"));
  assert_eq!(frag_host.path_with_query(), "/");
  let frag_query = Request::get("https://example.test?a=1#frag");
  assert_eq!(frag_query.path_with_query(), "/?a=1");

  // Relative paths & empty input keep O(1) pass-through with scheme=None, authority=None
  for rel in ["/", "/api/v1?x=1", ""] {
    let r = Request::get(rel);
    assert_eq!(r.scheme_ref(), None);
    assert_eq!(r.authority_str(), None);
    assert_eq!(r.path_with_query(), rel);
  }

  // Explicit .scheme(...) and .authority(...) overrides win over parsed values
  let overridden = Request::post("http://old.test/path").scheme(Scheme::Https).authority("new.test:443");
  assert_eq!(overridden.scheme_ref(), Some(&Scheme::Https));
  assert_eq!(overridden.authority_str(), Some("new.test:443"));
  assert_eq!(overridden.path_with_query(), "/path");

  // Malformed inputs (empty authority, invalid scheme chars, missing "//") stay unparsed
  for bad in ["https:///path", "http://", "http://?k=v", "http://#frag", "1http://host/path", "ht_tp://host/path", "http:/single-slash", "just-a-path"] {
    let r = Request::new(Method::Get, bad);
    assert_eq!(r.scheme_ref(), None, "malformed input {bad:?} must not parse scheme");
    assert_eq!(r.authority_str(), None, "malformed input {bad:?} must not parse authority");
    assert_eq!(r.path_with_query(), bad, "malformed input {bad:?} must stay verbatim");
  }
}

#[test]
fn wasi_http_router_exact_over_any_per_route_params_empty_tail_wildcard_and_merged_405() {
  use cordis_package_sdk::wasi_http::Router;

  let mut router = Router::new();
  router
    // 1. Register `any` BEFORE exact `get` on the same path — exact must always win.
    .any("/x", |req, _params| Response::text(format!("any:{}", req.method())))
    .get("/x", |_req, _params| Response::text("exact:GET"))
    // 2. Sibling exact route + wildcard route on `/files` and `/files/*rest`.
    .get("/files", |_req, _params| Response::text("files-index"))
    .post("/files/*rest", |_req, params| Response::text(format!("files-post:{}", params.get("rest").unwrap_or("<missing>"))))
    // 3. Sibling param routes with distinct parameter names at the same trie depth.
    .get("/users/:user_id/posts", |_req, params| Response::text(format!("user_id={}", params.get("user_id").unwrap_or("<missing>"))))
    .post("/users/:id/settings", |_req, params| Response::text(format!("id={}", params.get("id").unwrap_or("<missing>"))))
    // 4. Overlapping static, param, wildcard, and custom methods for merged 405 Allow.
    .get("/items/me", |_req, _params| Response::text("item-me"))
    .delete("/items/:item_id", |_req, params| Response::text(format!("del:{}", params.get("item_id").unwrap_or(""))))
    .post("/items/*tail", |_req, params| Response::text(format!("post:{}", params.get("tail").unwrap_or(""))))
    .route(Method::Other(String::from("PURGE")), "/items/:other_id", |_req, _params| Response::text("purge"));

  // Exact GET beats earlier `any` registration; other methods still hit `any`.
  assert_eq!(router.handle(Request::get("/x")).body_text().unwrap(), "exact:GET");
  assert_eq!(router.handle(Request::post("/x")).body_text().unwrap(), "any:POST");

  // Empty-tail wildcard matches even when sibling exact handler exists on `/files`.
  assert_eq!(router.handle(Request::get("/files")).body_text().unwrap(), "files-index");
  assert_eq!(router.handle(Request::post("/files")).body_text().unwrap(), "files-post:");
  assert_eq!(router.handle(Request::post("/files/a/b")).body_text().unwrap(), "files-post:a/b");
  let files_405 = router.handle(Request::delete("/files"));
  assert_eq!(files_405.status_code(), 405);
  assert_eq!(files_405.header_value("allow"), Some("GET, POST"));

  // Per-route parameter names are preserved independently.
  assert_eq!(router.handle(Request::get("/users/alice/posts")).body_text().unwrap(), "user_id=alice");
  assert_eq!(router.handle(Request::post("/users/42/settings")).body_text().unwrap(), "id=42");

  // Merged 405 Allow across static + param + wildcard + custom methods, sorted and deduplicated.
  let items_405 = router.handle(Request::patch("/items/me"));
  assert_eq!(items_405.status_code(), 405);
  assert_eq!(items_405.header_value("allow"), Some("DELETE, GET, POST, PURGE"));
}

#[test]
fn wasi_http_forbidden_headers_shared_predicate() {
  use cordis_package_wasm::wire::services::http::is_forbidden_http_header;

  for forbidden in
    ["host", "Host", "connection", "Connection", "keep-alive", "transfer-encoding", "content-length", "te", "upgrade", "trailer", "proxy-connection", "proxy-authenticate", "proxy-authorization"]
  {
    assert!(is_forbidden_http_header(forbidden), "{forbidden} must be forbidden");
  }
  for allowed in ["content-type", "x-custom", "cache-control", "accept"] {
    assert!(!is_forbidden_http_header(allowed), "{allowed} must be allowed");
  }
}

#[test]
fn wasi_http_headers_inline_indexed_spill_and_postcard_compat() {
  use cordis_package_sdk::wasi_http::HttpHeaders;
  use cordis_package_sdk::{decode, encode};

  // Exact inline boundary (8 entries) -> indexed spill boundary (9 entries).
  let mut hdrs = HttpHeaders::new();
  assert!(hdrs.is_empty());
  for i in 0..8 {
    hdrs.append(format!("X-Key-{i}"), format!("v{i}"));
  }
  assert_eq!(hdrs.len(), 8);
  assert_eq!(hdrs.get("x-key-0"), Some("v0"));
  assert_eq!(hdrs.get("X-KEY-7"), Some("v7"));
  assert_eq!(hdrs.get("x-missing"), None);

  // 9th append triggers spill to indexed mode while preserving order & case-insensitive lookup.
  hdrs.append("X-Key-8", "v8");
  assert_eq!(hdrs.len(), 9);
  for i in 0..9 {
    assert_eq!(hdrs.get(&format!("x-key-{i}")), Some(format!("v{i}").as_str()));
  }

  // Multi-value append, set replacement, and remove in indexed mode.
  hdrs.append("X-Multi", "first");
  hdrs.append("x-multi", "second");
  assert_eq!(hdrs.values("X-MULTI").collect::<Vec<_>>(), vec!["first", "second"]);
  hdrs.set("x-multi", "only");
  assert_eq!(hdrs.values("x-multi").collect::<Vec<_>>(), vec!["only"]);
  hdrs.remove("X-KEY-4");
  assert!(!hdrs.contains_key("x-key-4"));
  assert_eq!(hdrs.get("x-key-4"), None);

  // Postcard wire format is 100% compatible with Vec<(String, String)> in both directions.
  let pairs: Vec<(String, String)> = hdrs.iter().map(|(k, v)| (k.to_owned(), v.to_owned())).collect();
  let encoded_hdrs = encode(&hdrs).expect("encode HttpHeaders");
  let encoded_vec = encode(&pairs).expect("encode Vec<(String, String)>");
  assert_eq!(encoded_hdrs, encoded_vec, "HttpHeaders postcard wire bytes must match Vec<(String, String)>");
  let decoded: HttpHeaders = decode(&encoded_vec).expect("decode HttpHeaders from Vec bytes");
  assert_eq!(decoded, hdrs);
  assert_eq!(decoded.get("x-multi"), Some("only"));
  assert_eq!(decoded.get("x-key-8"), Some("v8"));
}
