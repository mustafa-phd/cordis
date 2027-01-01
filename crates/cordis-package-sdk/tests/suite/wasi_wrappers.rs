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
  for i in 0..32 {
    hdrs.append(format!("X-Key-{i}"), format!("v{i}"));
  }
  assert_eq!((hdrs.len(), hdrs.get("x-key-0"), hdrs.get("X-KEY-31"), hdrs.get("x-missing")), (32, Some("v0"), Some("v31"), None));
  hdrs.append("X-Key-32", "v32");
  assert_eq!(hdrs.len(), 33);
  for i in 0..33 {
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
  assert_eq!((&decoded, decoded.get("x-multi"), decoded.get("x-key-32")), (&hdrs, Some("only"), Some("v32")));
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
    for i in 0..33 {
      h.append(format!("X-Drop-{i}"), format!("d{i}"));
    }
    for &(k, v) in extra {
      h.append(k, v);
    }
    for i in 0..33 {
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

  // 3. Custom domain error enum via dispatch_handler and http_handler!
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
}

#[test]
fn wasi_http_incoming_and_outgoing_trailers() {
  use cordis_package_sdk::wasi_http::{HttpHeaders, IncomingBodyStream, ResponseWriter, StreamingHttpHandler, StreamingRequest, StreamingResponse, dispatch_streaming_handler};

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
  struct TrailerHandler;
  impl StreamingHttpHandler for TrailerHandler {
    fn handle(req: StreamingRequest, w: ResponseWriter) -> Result<(), HttpError> {
      match req.path() {
        "/with-trailers" => {
          let mut out = w.start(200, HttpHeaders::new())?;
          out.write_str("streamed-body")?;
          let mut trailers = HttpHeaders::new();
          trailers.append("x-digest", "deadbeef");
          out.finish_with_trailers(trailers)
        }
        "/empty-trailers" => {
          let mut out = w.start(200, HttpHeaders::new())?;
          out.write_str("no-trailers")?;
          out.finish_with_trailers(HttpHeaders::new())
        }
        "/forbidden-trailer" => {
          let mut out = w.start(200, HttpHeaders::new())?;
          out.write_str("bad")?;
          let mut trailers = HttpHeaders::new();
          trailers.append("content-length", "3");
          out.finish_with_trailers(trailers)
        }
        "/invalid-trailer" => {
          let out = w.start(200, HttpHeaders::new())?;
          let mut trailers = HttpHeaders::new();
          trailers.append("x-bad\r\nname", "val");
          out.finish_with_trailers(trailers)
        }
        other => {
          let name = other.trim_start_matches("/forbidden/");
          let mut out = w.start(200, HttpHeaders::new())?;
          out.write_str("x")?;
          let mut trailers = HttpHeaders::new();
          trailers.append(name, "val");
          out.finish_with_trailers(trailers)
        }
      }
    }
  }

  let ok = dispatch_streaming_handler::<TrailerHandler>(Request::get("/with-trailers")).expect("valid outgoing trailers");
  assert_eq!((ok.status_code(), ok.body_text().unwrap()), (200, "streamed-body"));
  assert_eq!(ok.trailers().and_then(|t| t.get("x-digest")), Some("deadbeef"));

  let empty = dispatch_streaming_handler::<TrailerHandler>(Request::get("/empty-trailers")).expect("empty outgoing trailers");
  assert_eq!((empty.status_code(), empty.body_text().unwrap()), (200, "no-trailers"));
  assert!(empty.trailers().is_none());

  let head = dispatch_streaming_handler::<TrailerHandler>(Request::head("/with-trailers")).expect("HEAD suppresses body and trailers");
  assert_eq!((head.status_code(), head.body_text().unwrap()), (200, ""));
  assert!(head.trailers().is_none());

  for req in [Request::get("/forbidden-trailer"), Request::head("/forbidden-trailer"), Request::get("/invalid-trailer")] {
    let err = dispatch_streaming_handler::<TrailerHandler>(req).expect_err("forbidden or invalid trailer must fail");
    assert!(matches!(err, HttpError::InvalidHeader(_)), "unexpected error: {err:?}");
  }

  // RFC 9110 Section 6.5.1 forbidden trailer fields must all be rejected.
  for forbidden in [
    "set-cookie", "authorization", "host", "transfer-encoding", "content-length", "content-type", "content-encoding", "content-range", "cache-control", "age", "date", "location", "www-authenticate",
    "cookie", "trailer", "te", "upgrade", "connection",
  ] {
    let err = dispatch_streaming_handler::<TrailerHandler>(Request::get(format!("/forbidden/{forbidden}"))).expect_err(&format!("forbidden trailer {forbidden} must fail"));
    assert!(matches!(err, HttpError::InvalidHeader(_)), "unexpected error for {forbidden}: {err:?}");
  }
}

#[test]
fn wasi_http_response_writer_send_validates_trailers_before_committing() {
  use cordis_package_sdk::wasi_http::{HttpHeaders, ResponseWriter, StreamingHttpHandler, StreamingRequest, dispatch_streaming_handler};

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
}

#[test]
fn wasi_http_streaming_head_suppresses_body_and_trailers_across_all_paths() {
  use cordis_package_sdk::wasi_http::{HttpHeaders, ResponseWriter, StreamingHttpHandler, StreamingRequest, dispatch_streaming_handler};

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
  use cordis_package_sdk::wasi_http::Json;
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

  // 3. Json<T> and (u16, Json<T>) IntoResponse directly and through HttpHandler
  let wrapped = Json(dto.clone()).into_response();
  assert_eq!((wrapped.status_code(), wrapped.header_value("content-type")), (200, Some(JSON_CONTENT_TYPE)));
  assert_eq!(wrapped.body_json::<ItemDto>().expect("decode Json<T>"), dto);

  let tuple_wrapped = (202, Json(dto.clone())).into_response();
  assert_eq!((tuple_wrapped.status_code(), tuple_wrapped.header_value("content-type")), (202, Some(JSON_CONTENT_TYPE)));
  assert_eq!(tuple_wrapped.body_json::<ItemDto>().expect("decode (u16, Json<T>)"), dto);

  struct JsonEchoHandler;
  impl HttpHandler for JsonEchoHandler {
    type Response = Result<(u16, Json<ItemDto>), HttpError>;
    fn handle(req: Request) -> Self::Response {
      Ok((201, Json(req.json::<ItemDto>()?)))
    }
  }
  let routed_ok = dispatch_handler::<JsonEchoHandler>(Request::post("/echo").body_json_value(&dto).expect("req"));
  assert_eq!((routed_ok.status_code(), routed_ok.header_value("content-type")), (201, Some(JSON_CONTENT_TYPE)));
  assert_eq!(routed_ok.body_json::<ItemDto>().expect("routed decode"), dto);

  // 4. Parse error paths & sanitized error responses
  let bad_req = Request::post("/echo").body_json("{invalid");
  let req_err = bad_req.json::<ItemDto>().expect_err("invalid json request");
  assert!(matches!(req_err, HttpError::Json(_)));
  assert!(req_err.to_string().starts_with("HTTP JSON error:"));

  let bad_resp_err = Response::json("{invalid").body_json::<ItemDto>().expect_err("invalid json response");
  assert!(matches!(bad_resp_err, HttpError::Json(_)));

  let routed_err = dispatch_handler::<JsonEchoHandler>(bad_req);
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
    HttpHandler, HttpHeaders, ResponseWriter, StreamingHttpHandler, StreamingRequest, dispatch_handler, dispatch_streaming_handler, start_request_with_options, start_streaming_request,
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

  for p in ["/status-99", "/status-600", "/bad-cl", "/bad-conn", "/bad-trailer"] {
    let g = dispatch_handler::<InvalidHandler>(Request::get(p));
    assert_eq!((g.status_code(), g.body_text().unwrap()), (500, "internal HTTP request error"), "dispatch_handler GET {p}");
    let h = dispatch_handler::<InvalidHandler>(Request::head(p));
    assert_eq!((h.status_code(), h.body_text().unwrap()), (500, ""), "dispatch_handler HEAD {p}");
    assert!(h.trailers().is_none());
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
  // Strict W3C hex validation rejects wrong length, uppercase hex, non-hex, and control chars.
  for (tid, sid) in [
    ("abc", "1122334455667788"),
    ("4bf92f3577b34da6a3ce929d0e0e4736", "short"),
    ("4BF92F3577B34DA6A3CE929D0E0E4736", "1122334455667788"),
    ("4bf92f3577b34da6a3ce929d0e0e4736", "112233445566778G"),
    ("4bf92f3577b34da6a3ce929d0e0e47\n6", "1122334455667788"),
    ("00000000000000000000000000000000", "1122334455667788"),
    ("4bf92f3577b34da6a3ce929d0e0e4736", "0000000000000000"),
  ] {
    let invalid = SpanContext { trace_id: tid.into(), span_id: sid.into(), ..SpanContext::default() };
    assert!(!invalid.is_valid(), "expected invalid SpanContext for ({tid:?}, {sid:?})");
  }
  let valid_ctx =
    SpanContext { trace_id: "4bf92f3577b34da6a3ce929d0e0e4736".into(), span_id: "1122334455667788".into(), sampled: true, is_remote: false, trace_state: vec![("vendor".into(), "abc".into())] };
  assert!(valid_ctx.is_valid());

  // KeyValue JSON encoding per wasi:otel/types@0.2.0-rc.2.
  assert_eq!(KeyValue::new("s", "user:42").value, "\"user:42\"");
  assert_eq!(KeyValue::new("esc", "a\"b\\c\n\r\t\x08\x0c\x01").value, "\"a\\\"b\\\\c\\n\\r\\t\\b\\f\\u0001\"");
  assert_eq!(KeyValue::bool("ok", true).value, "true");
  assert_eq!(KeyValue::bool("ok", false).value, "false");
  assert_eq!(KeyValue::i64("n", -42).value, "-42");
  assert_eq!(KeyValue::f64("f", 1.5).value, "1.5");
  assert_eq!(KeyValue::f64("nan", f64::NAN).value, "null");
  assert_eq!(KeyValue::f64("inf", f64::INFINITY).value, "null");
  assert_eq!(KeyValue::from_json("raw", "[1,2]").value, "[1,2]");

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
    .with_attribute_kv(KeyValue::bool("cache.hit", false))
    .with_event(SpanEvent::new("miss", Datetime::new(10, 2_000)).with_attribute("tier", "l1").with_attribute_kv(KeyValue::i64("attempt", 2)))
    .with_status(SpanStatus::Ok)
    .with_scope(InstrumentationScope::new("demo-plugin"));
  assert_eq!(data.name, "cache.lookup");
  assert_eq!(data.parent_span_id, "00f067aa0ba902b7");
  assert_eq!(data.attributes, vec![KeyValue::from_json("cache.key", "\"user:42\""), KeyValue::from_json("cache.hit", "false")]);
  assert_eq!(data.events.len(), 1);
  assert_eq!(data.events[0].attributes, vec![KeyValue::from_json("tier", "\"l1\""), KeyValue::from_json("attempt", "2")]);
  assert_eq!(data.instrumentation_scope.name, "demo-plugin");

  // Native no-op paths must not panic.
  on_start(&valid_ctx);
  on_end(&data);

  let child = child_span("child.op", "abcdef0123456789");
  assert_eq!(child.name, "child.op");
  assert_eq!(child.span_context.span_id, "abcdef0123456789");
  #[cfg(feature = "std")]
  assert!(child.start_time.to_unix_nanos() > 0, "child_span should capture non-zero wall-clock start_time");

  let mut guard = start_child_span("guarded.op", "fedcba9876543210");
  #[cfg(feature = "std")]
  assert!(guard.data().start_time.to_unix_nanos() > 0, "SpanGuard should capture non-zero wall-clock start_time");
  guard
    .set_kind(SpanKind::Server)
    .set_start_time(Datetime::new(1, 0))
    .set_end_time(Datetime::new(1, 1_000))
    .set_attribute("k", "v")
    .set_attribute_kv(KeyValue::i64("retries", 3))
    .add_event(SpanEvent::new("ev", Datetime::new(1, 500)))
    .set_status(SpanStatus::Error("err".into()));
  assert_eq!(guard.data().name, "guarded.op");
  assert_eq!(guard.data().span_kind, SpanKind::Server);
  assert_eq!(guard.data().start_time, Datetime::new(1, 0));
  assert_eq!(guard.data().end_time, Datetime::new(1, 1_000));
  guard.end();

  // SpanGuard::start fills start_time when unset, and Drop ends cleanly without panicking.
  let auto_guard = SpanGuard::start(SpanData::new("auto.ts", valid_ctx));
  #[cfg(feature = "std")]
  assert!(auto_guard.data().start_time.to_unix_nanos() > 0);
  drop(auto_guard);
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

#[test]
fn wasi_http_streaming_body_io_fmt_and_wasi_cloud_otel_metrics_logs() {
  use cordis_package_sdk::wasi_cloud::{logs, metrics, tracing::Datetime};
  #[cfg(feature = "std")]
  use cordis_package_sdk::wasi_http::IncomingBodyStream;
  use cordis_package_sdk::wasi_http::{HttpError, HttpHeaders, Request, ResponseWriter, StreamingHttpHandler, StreamingRequest, dispatch_streaming_handler};
  use core::fmt::Write as _;

  struct IoFmtStreamingHandler;
  impl StreamingHttpHandler for IoFmtStreamingHandler {
    fn handle(mut request: StreamingRequest, response: ResponseWriter) -> Result<(), HttpError> {
      #[cfg(feature = "std")]
      let body = {
        use std::io::Read as _;
        let mut s = String::new();
        request.body.read_to_string(&mut s).map_err(|e| HttpError::Transport(e.to_string()))?;
        s
      };
      #[cfg(not(feature = "std"))]
      let body = String::from_utf8(request.body.read_to_end(1024)?).unwrap();

      let mut writer = response.start(200, HttpHeaders::new())?;
      write!(writer, "fmt:{body}:").map_err(|_| HttpError::Transport("fmt failed".into()))?;
      #[cfg(feature = "std")]
      {
        use std::io::Write as _;
        writer.write_all(b"io-ok").map_err(|e| HttpError::Transport(e.to_string()))?;
        writer.flush().map_err(|e| HttpError::Transport(e.to_string()))?;
      }
      #[cfg(not(feature = "std"))]
      writer.write_str("io-ok")?;
      writer.finish()
    }
  }

  let resp = dispatch_streaming_handler::<IoFmtStreamingHandler>(Request::post("/io").body_text("ping")).expect("io/fmt handler");
  assert_eq!((resp.status_code(), resp.body_text().unwrap()), (200, "fmt:ping:io-ok"));

  #[cfg(feature = "std")]
  {
    let mut s = IncomingBodyStream::from_response_bytes(b"hello-world");
    let mut buf = [0u8; 5];
    assert_eq!(std::io::Read::read(&mut s, &mut buf).unwrap(), 5);
    assert_eq!(&buf, b"hello");
    let mut rest = Vec::new();
    std::io::Read::read_to_end(&mut s, &mut rest).unwrap();
    assert_eq!(rest, b"-world");
    assert_eq!(std::io::Read::read(&mut s, &mut buf).unwrap(), 0);
  }

  // Exercise wasi:otel/metrics & wasi:otel/logs SDK types on native.
  let rm = metrics::ResourceMetrics {
    resource: metrics::OtelResource::default(),
    scope_metrics: vec![metrics::ScopeMetrics {
      scope: Default::default(),
      metrics: vec![metrics::Metric {
        name: "requests_total".into(),
        description: "total requests".into(),
        unit: "1".into(),
        data: metrics::MetricData::Sum {
          data_points: vec![metrics::MetricDataPoint::new(metrics::MetricValue::U64(42))],
          start_time: Datetime::new(1, 0),
          time: Datetime::new(2, 0),
          temporality: metrics::Temporality::Cumulative,
          is_monotonic: true,
        },
      }],
    }],
  };
  assert!(metrics::export(&rm).is_ok());
  let rec = logs::OtelLogRecord::new("hello").with_severity(9, "INFO").with_event_name("boot").with_attribute("env", "test");
  logs::on_emit(&rec);
  assert_eq!(rec.severity_number, Some(9));
}

#[test]
fn wasi_cloud_logging_log_fmt_and_wasi_log_macro_no_std_compat() {
  use cordis_package_sdk::wasi_log;
  let code = 503u16;
  for lvl in [logging::Level::Trace, logging::Level::Debug, logging::Level::Info, logging::Level::Warn, logging::Level::Error, logging::Level::Critical] {
    logging::log_fmt(lvl, "http", format_args!("static"));
    logging::log_fmt(lvl, "http", format_args!("status={code}"));
    wasi_log!(lvl, "http", "var-static");
    wasi_log!(lvl, "http", "var-dyn={}", code,);
  }
  wasi_log!(trace, "ctx", "static-trace");
  wasi_log!(debug, "ctx", "static-debug",);
  wasi_log!(info, "ctx", "status={code}");
  wasi_log!(warn, "ctx", "status={}", code);
  wasi_log!(error, "ctx", "status={} {}", code, "retry",);
  wasi_log!(critical, "ctx", "critical={code}");
  wasi_log!(logging::Level::Critical, "ctx", "expr-critical={}", code,);
}

#[test]
fn wasi_cloud_blobstore_streaming_reader_writer_and_io_traits() {
  use cordis_package_sdk::wasi_cloud::blobstore::{BlobError, Container, IncomingValueStream, ObjectNameStream, OutgoingValue, OutgoingValueWriter};
  use core::fmt::Write as _;

  fn assert_debug<T: core::fmt::Debug>() {}
  assert_debug::<ObjectNameStream>();
  assert_debug::<OutgoingValue>();
  assert_debug::<OutgoingValueWriter>();

  // Native container/outgoing constructors remain unsupported outside wasm32 + wasi-cloud.
  assert!(matches!(Container::create("bucket"), Err(BlobError::Store(ref m)) if m.contains("wasm32")));
  assert!(matches!(OutgoingValue::new(), Err(BlobError::Store(ref m)) if m.contains("wasm32")));

  // 1. IncomingValueStream: size, next_chunk clamping (0 -> 1, >65536 -> 65536), and EOF.
  let mut empty = IncomingValueStream::from_bytes(Vec::new());
  assert_eq!(empty.size(), 0);
  assert_eq!(empty.next_chunk(16).unwrap(), None);

  let mut small = IncomingValueStream::from_bytes(b"hello-blob".to_vec());
  assert_eq!(small.size(), 10);
  assert!(format!("{small:?}").contains("IncomingValueStream"));
  assert_eq!(small.next_chunk(0).unwrap(), Some(b"h".to_vec()));
  assert_eq!(small.next_chunk(4).unwrap(), Some(b"ello".to_vec()));
  assert_eq!(small.next_chunk(16).unwrap(), Some(b"-blob".to_vec()));
  assert_eq!(small.next_chunk(16).unwrap(), None);
  assert_eq!(small.next_chunk(16).unwrap(), None);
  assert_eq!(small.size(), 10);

  let large_payload: Vec<u8> = (0..70_000usize).map(|i| (i % 251) as u8).collect();
  let mut large = IncomingValueStream::from_bytes(large_payload.clone());
  assert_eq!(large.size(), 70_000);
  let first = large.next_chunk(100_000).unwrap().expect("first clamped chunk");
  assert_eq!(first.len(), 65_536);
  let second = large.next_chunk(100_000).unwrap().expect("second chunk");
  assert_eq!(second.len(), 4_464);
  assert_eq!(large.next_chunk(16).unwrap(), None);
  let mut reassembled = first;
  reassembled.extend_from_slice(&second);
  assert_eq!(reassembled, large_payload);

  // 2. OutgoingValueWriter: write_chunk (empty, small, >4096), flush, core::fmt::Write, finish.
  let (mut writer, sink) = OutgoingValueWriter::in_memory();
  assert!(format!("{writer:?}").contains("OutgoingValueWriter"));
  writer.write_chunk(&[]).unwrap();
  writer.write_chunk(b"head:").unwrap();
  write!(writer, "fmt={}:", 42).unwrap();
  let multi_chunk = vec![b'z'; 9_000];
  writer.write_chunk(&multi_chunk).unwrap();
  writer.flush().unwrap();
  writer.finish().unwrap();
  let mut expected = b"head:fmt=42:".to_vec();
  expected.extend_from_slice(&multi_chunk);
  assert_eq!(*sink.borrow(), expected);

  // 3. Closed writer returns BlobError::Stream on write_chunk, flush, fmt::Write, and finish.
  let mut closed = OutgoingValueWriter::closed();
  assert!(matches!(closed.write_chunk(b"data"), Err(BlobError::Stream(_))));
  assert!(matches!(closed.write_chunk(&[]), Err(BlobError::Stream(_))));
  assert!(matches!(closed.flush(), Err(BlobError::Stream(_))));
  assert!(write!(closed, "fail").is_err());
  #[cfg(feature = "std")]
  {
    use std::io::Write as _;
    assert_eq!(closed.write(&[]).unwrap(), 0);
    assert!(closed.write(b"x").is_err());
    assert!(closed.flush().is_err());
  }
  assert!(matches!(closed.finish(), Err(BlobError::Stream(_))));

  // 4. std::io::Read, std::io::Write, and std::io::copy round-trip across >64 KiB boundary.
  #[cfg(feature = "std")]
  {
    use std::io::{Read as _, Write as _};

    let mut reader = IncomingValueStream::from_bytes(b"streaming-io".to_vec());
    assert_eq!(reader.read(&mut []).unwrap(), 0);
    let mut prefix = [0u8; 9];
    assert_eq!(reader.read(&mut prefix).unwrap(), 9);
    assert_eq!(&prefix, b"streaming");
    let mut rest = Vec::new();
    reader.read_to_end(&mut rest).unwrap();
    assert_eq!(rest, b"-io");
    assert_eq!(reader.read(&mut prefix).unwrap(), 0);

    let mut src = IncomingValueStream::from_bytes(large_payload.clone());
    let (mut dst, copied_sink) = OutgoingValueWriter::in_memory();
    assert_eq!(dst.write(&[]).unwrap(), 0);
    let copied = std::io::copy(&mut src, &mut dst).unwrap();
    assert_eq!(copied, large_payload.len() as u64);
    dst.flush().unwrap();
    dst.finish().unwrap();
    assert_eq!(*copied_sink.borrow(), large_payload);
  }

  // 5. Large (>64 KiB) single-call OutgoingValueWriter::write_chunk without 4 KiB splitting.
  let payload_256k: Vec<u8> = (0..256 * 1024usize).map(|i| (i % 251) as u8).collect();
  let (mut bulk_writer, bulk_sink) = OutgoingValueWriter::in_memory();
  bulk_writer.write_chunk(&payload_256k).unwrap();
  bulk_writer.flush().unwrap();
  bulk_writer.finish().unwrap();
  assert_eq!(*bulk_sink.borrow(), payload_256k);
}

#[cfg(feature = "std")]
#[test]
fn wasi_http_and_blobstore_io_write_single_chunk_contract() {
  use cordis_package_sdk::wasi_cloud::blobstore::{BlobError, IncomingValueStream, OutgoingValueWriter};
  use cordis_package_sdk::wasi_http::{HttpError, HttpHeaders, IncomingBodyStream, Method, Request, ResponseWriter, StreamingHttpHandler, StreamingRequest, dispatch_streaming_handler};
  use std::io::{BufWriter, Write as _};

  // 1. OutgoingBodyWriter: single-chunk Write::write (capped at 64 KiB), write_all, BufWriter, io::copy, empty slice.
  struct SingleChunkHttpHandler;
  impl StreamingHttpHandler for SingleChunkHttpHandler {
    fn handle(_request: StreamingRequest, response: ResponseWriter) -> Result<(), HttpError> {
      let mut writer = response.start(200, HttpHeaders::new())?;
      assert_eq!(writer.write(&[]).unwrap(), 0);

      let big = vec![b'A'; 150_000];
      let first = writer.write(&big).unwrap();
      assert_eq!(first, 65_536, "OutgoingBodyWriter::write must write at most one 64 KiB chunk");
      writer.write_all(&big[first..]).unwrap();
      writer.flush().unwrap();

      {
        let mut buffered = BufWriter::with_capacity(4096, &mut writer);
        buffered.write_all(b":buf:").unwrap();
        buffered.flush().unwrap();
      }

      let copy_payload = vec![b'B'; 70_000];
      let mut reader = IncomingBodyStream::from_response_bytes(copy_payload);
      let copied = std::io::copy(&mut reader, &mut writer).unwrap();
      assert_eq!(copied, 70_000);
      writer.flush().unwrap();
      writer.finish()
    }
  }

  let resp = dispatch_streaming_handler::<SingleChunkHttpHandler>(Request::get("/single-chunk")).unwrap();
  assert_eq!(resp.status_code(), 200);
  assert_eq!(resp.body.len(), 150_000 + 5 + 70_000);
  assert!(resp.body[..150_000].iter().all(|&b| b == b'A'));
  assert_eq!(&resp.body[150_000..150_005], b":buf:");
  assert!(resp.body[150_005..].iter().all(|&b| b == b'B'));

  // 2. OutgoingBodyWriter on HEAD request (suppress_body == true): write returns Ok(buf.len()), body remains empty.
  struct HeadWriteHandler;
  impl StreamingHttpHandler for HeadWriteHandler {
    fn handle(_request: StreamingRequest, response: ResponseWriter) -> Result<(), HttpError> {
      let mut writer = response.start(200, HttpHeaders::new())?;
      assert_eq!(writer.write(&[]).unwrap(), 0);
      assert_eq!(writer.write(b"ignored").unwrap(), 7);
      writer.write_all(&vec![b'H'; 150_000]).unwrap();
      writer.flush().unwrap();
      writer.finish()
    }
  }

  let head_req = Request { method: Method::Head, ..Request::get("/head") };
  let head_resp = dispatch_streaming_handler::<HeadWriteHandler>(head_req).unwrap();
  assert_eq!(head_resp.status_code(), 200);
  assert!(head_resp.body.is_empty(), "HEAD response body must remain suppressed");

  // 3. OutgoingValueWriter: single-chunk Write::write (capped at 64 KiB), write_all, BufWriter, io::copy, closed writer.
  let (mut writer, sink) = OutgoingValueWriter::in_memory();
  assert_eq!(writer.write(&[]).unwrap(), 0);
  let big = vec![b'V'; 150_000];
  let first = writer.write(&big).unwrap();
  assert_eq!(first, 65_536, "OutgoingValueWriter::write must write at most one 64 KiB chunk");
  writer.write_all(&big[first..]).unwrap();
  {
    let mut buffered = BufWriter::with_capacity(4096, &mut writer);
    buffered.write_all(b":blob:").unwrap();
    buffered.flush().unwrap();
  }
  let mut src = IncomingValueStream::from_bytes(vec![b'C'; 70_000]);
  let copied = std::io::copy(&mut src, &mut writer).unwrap();
  assert_eq!(copied, 70_000);
  writer.flush().unwrap();
  writer.finish().unwrap();
  let bytes = sink.borrow();
  assert_eq!(bytes.len(), 150_000 + 6 + 70_000);
  assert!(bytes[..150_000].iter().all(|&b| b == b'V'));
  assert_eq!(&bytes[150_000..150_006], b":blob:");
  assert!(bytes[150_006..].iter().all(|&b| b == b'C'));

  let mut closed = OutgoingValueWriter::closed();
  assert_eq!(closed.write(&[]).unwrap(), 0);
  assert!(closed.write(b"nope").is_err());
  assert!(closed.flush().is_err());
  assert!(matches!(closed.write_chunk(&[]), Err(BlobError::Stream(_))));
}

#[test]
fn wasi_cloud_messaging_wrappers_postcard_json_and_native_fallback() {
  use cordis_package_sdk::wasi_cloud::messaging::{Client, Message, MessagingError, RequestOptions};

  let opts = RequestOptions::new().with_expected_replies(3).with_timeout_ms(250);
  assert_eq!((opts.expected_replies, opts.timeout_ms), (Some(3), Some(250)));

  let mut msg = Message::from_text("hello messaging");
  assert_eq!(msg.content_type().as_deref(), Some("text/plain; charset=utf-8"));
  assert_eq!(msg.text().expect("utf8"), "hello messaging");
  assert_eq!(msg.topic(), None);
  assert_eq!(msg.metadata(), None);

  msg.add_metadata("trace-id", "abc");
  msg.add_metadata("env", "prod");
  assert_eq!(msg.metadata(), Some(vec![("trace-id".into(), "abc".into()), ("env".into(), "prod".into())]));
  msg.remove_metadata("trace-id");
  assert_eq!(msg.metadata(), Some(vec![("env".into(), "prod".into())]));
  msg.set_metadata(&[("k".into(), "v".into())]);
  assert_eq!(msg.metadata(), Some(vec![("k".into(), "v".into())]));
  msg.set_data(b"raw");
  assert_eq!(msg.data(), b"raw");

  let dto = ItemDto { id: 77, label: "order".into() };
  let pc_msg = Message::from_postcard(&dto).expect("encode postcard message");
  assert_eq!(pc_msg.content_type().as_deref(), Some("application/x-postcard"));
  assert_eq!(pc_msg.postcard::<ItemDto>().expect("decode postcard message"), dto);

  #[cfg(feature = "json")]
  {
    let json_msg = Message::from_json(&dto).expect("encode json message");
    assert_eq!(json_msg.content_type().as_deref(), Some("application/json"));
    assert_eq!(json_msg.json::<ItemDto>().expect("decode json message"), dto);
  }

  assert!(matches!(Client::connect_default(), Err(MessagingError::Other(ref m)) if m.contains("wasm32")));
  assert!(matches!(Client::connect("nats"), Err(MessagingError::Other(ref m)) if m.contains("wasm32")));
  assert!(matches!(pc_msg.reply_bytes(b"ok"), Err(MessagingError::Other(ref m)) if m.contains("wasm32")));

  assert_eq!(MessagingError::Timeout.to_string(), "messaging operation timed out");
  assert!(MessagingError::Connection("closed".into()).to_string().contains("closed"));
  assert!(MessagingError::PermissionDenied("denied".into()).to_string().contains("denied"));
  assert!(MessagingError::InvalidData("bad".into()).to_string().contains("bad"));
}

#[test]
fn wasi_cloud_messaging_handler_trait_macros_and_native_dispatch() {
  use cordis_package_sdk::wasi_cloud::messaging::{Message, MessagingError, MessagingHandler, dispatch_handler as dispatch_messaging};
  use cordis_package_sdk::{export_messaging_handler, messaging_handler};

  struct TopicEchoHandler;
  impl MessagingHandler for TopicEchoHandler {
    fn handle(message: Message) -> Result<(), MessagingError> {
      let topic = message.topic().ok_or_else(|| MessagingError::InvalidData("missing topic".into()))?;
      if topic == "orders.fail" {
        return Err(MessagingError::PermissionDenied("denied".into()));
      }
      if topic == "orders.fire_and_forget" {
        return Ok(());
      }
      let item: ItemDto = message.postcard()?;
      let reply = ItemDto { id: item.id + 1, label: format!("{topic}:{}", item.label) };
      message.reply_postcard(&reply)
    }
  }
  export_messaging_handler!(TopicEchoHandler);

  let (res, replies) = dispatch_messaging::<TopicEchoHandler>(Message::from_text("ignored").with_topic("orders.fire_and_forget"));
  assert_eq!(res, Ok(()));
  assert!(replies.is_empty());

  let (res, replies) = dispatch_messaging::<TopicEchoHandler>(Message::from_text("no topic"));
  assert_eq!(res, Err(MessagingError::InvalidData("missing topic".into())));
  assert!(replies.is_empty());

  let (res, replies) = dispatch_messaging::<TopicEchoHandler>(Message::from_text("nope").with_topic("orders.fail"));
  assert_eq!(res, Err(MessagingError::PermissionDenied("denied".into())));
  assert!(replies.is_empty());

  let req_msg = Message::from_postcard(&ItemDto { id: 10, label: "widget".into() }).expect("encode postcard").with_topic("orders.rpc");
  assert_eq!(req_msg.topic().as_deref(), Some("orders.rpc"));
  let (res, replies) = dispatch_messaging::<TopicEchoHandler>(req_msg);
  assert_eq!(res, Ok(()));
  assert_eq!(replies.len(), 1);
  assert_eq!(replies[0].content_type().as_deref(), Some("application/x-postcard"));
  assert_eq!(replies[0].postcard::<ItemDto>().expect("decode reply"), ItemDto { id: 11, label: "orders.rpc:widget".into() });

  messaging_handler!(ClosureReplyHandler, |msg: Message| {
    let text = msg.text()?;
    let topic = msg.topic().unwrap_or_default();
    msg.reply_bytes(format!("{topic}:{text}").as_bytes())
  });
  let (res, replies) = dispatch_messaging::<ClosureReplyHandler>(Message::from_text("ping").with_topic("health"));
  assert_eq!(res, Ok(()));
  assert_eq!(replies.len(), 1);
  assert_eq!(replies[0].text().expect("utf8 reply"), "health:ping");

  #[cfg(feature = "json")]
  {
    messaging_handler!(JsonReplyHandler, |msg: Message| {
      let item: ItemDto = msg.json()?;
      msg.reply_json(&ItemDto { id: item.id * 2, label: item.label })
    });
    let json_req = Message::from_json(&ItemDto { id: 21, label: "json".into() }).expect("encode json").with_topic("orders.json");
    let (res, replies) = dispatch_messaging::<JsonReplyHandler>(json_req);
    assert_eq!(res, Ok(()));
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].content_type().as_deref(), Some("application/json"));
    assert_eq!(replies[0].json::<ItemDto>().expect("decode json reply"), ItemDto { id: 42, label: "json".into() });
  }

  #[cfg(feature = "runtime")]
  {
    use cordis_package_sdk::prelude::{MessagingHandler as PreludeMessagingHandler, export_messaging_handler as prelude_export_messaging_handler, messaging_handler as prelude_messaging_handler};

    struct PreludeHandler;
    impl PreludeMessagingHandler for PreludeHandler {
      fn handle(message: Message) -> Result<(), MessagingError> {
        message.reply_bytes(b"ok")
      }
    }
    prelude_export_messaging_handler!(PreludeHandler);
    let (res, replies) = dispatch_messaging::<PreludeHandler>(Message::new(b"req"));
    assert_eq!(res, Ok(()));
    assert_eq!(replies.len(), 1);
    assert_eq!(replies[0].data(), b"ok");

    prelude_messaging_handler!(PreludeFnHandler, |_msg: Message| Ok(()));
    let (res, replies) = dispatch_messaging::<PreludeFnHandler>(Message::new(b"req"));
    assert_eq!(res, Ok(()));
    assert!(replies.is_empty());
  }
}

#[test]
fn wasi_cloud_and_http_borrowing_api_contracts() {
  use cordis_package_sdk::wasi_cloud::{blobstore, kv, logs, metrics, tracing};
  use cordis_package_sdk::wasi_http::{HttpHeaders, Method, Request, Response, Scheme, start_request_with_options};

  // Verify KV & blobstore batch signatures accept both borrowed (&str / &[u8]) and owned (String / Vec<u8>) slices.
  fn _check_kv_batch(store: &kv::Store) {
    let _ = store.get_many(&["k1", "k2"]);
    let _ = store.get_many(&[String::from("k1")]);
    let _ = store.set_many(&[("k1", b"v1".as_slice()), ("k2", b"v2".as_slice())]);
    let _ = store.set_many(&[(String::from("k1"), b"v1".to_vec())]);
    let _ = store.delete_many(&["k1", "k2"]);
    let _ = store.delete_many(&[String::from("k1")]);
  }
  fn _check_blob_batch(container: &blobstore::Container) {
    let _ = container.delete_objects(&["a.bin", "b.bin"]);
    let _ = container.delete_objects(&[String::from("a.bin")]);
  }
  let _ = (_check_kv_batch, _check_blob_batch);

  let src = blobstore::ObjectId::new("src-bucket", "a.bin");
  let dst = blobstore::ObjectId::new("dst-bucket", "b.bin");
  assert!(matches!(blobstore::copy_object(&src, &dst), Err(blobstore::BlobError::Store(ref m)) if m.contains("wasm32")));
  assert!(matches!(blobstore::move_object(&src, &dst), Err(blobstore::BlobError::Store(ref m)) if m.contains("wasm32")));

  let scope = tracing::InstrumentationScope {
    name: String::from("cordis-sdk"),
    version: Some(String::from("1.0.0")),
    schema_url: Some(String::from("https://opentelemetry.io/schemas/1.24.0")),
    attributes: vec![tracing::KeyValue::new("sdk.lang", "rust")],
  };
  let ctx = tracing::SpanContext {
    trace_id: String::from("4bf92f3577b34da6a3ce929d0e0e4736"),
    span_id: String::from("1122334455667788"),
    sampled: true,
    is_remote: false,
    trace_state: vec![(String::from("vendor"), String::from("abc"))],
  };
  let mut span = tracing::SpanData::new("batch.op", ctx.clone())
    .with_parent_span_id("00f067aa0ba902b7")
    .with_kind(tracing::SpanKind::Client)
    .with_start_time(tracing::Datetime::new(10, 0))
    .with_end_time(tracing::Datetime::new(10, 1_000))
    .with_attribute("db.system", "kv")
    .with_event(tracing::SpanEvent::new("flush", tracing::Datetime::new(10, 500)).with_attribute("batch.size", "4"))
    .with_status(tracing::SpanStatus::Error(String::from("partial")))
    .with_scope(scope.clone());
  span.links.push(tracing::SpanLink { span_context: ctx.clone(), attributes: vec![tracing::KeyValue::i64("link.idx", 0)] });
  tracing::on_start(&ctx);
  tracing::on_end(&span);

  let resource = metrics::OtelResource { attributes: vec![tracing::KeyValue::new("service.name", "plugin")], schema_url: Some(String::from("https://opentelemetry.io/schemas/1.24.0")) };
  let rm = metrics::ResourceMetrics {
    resource: resource.clone(),
    scope_metrics: vec![metrics::ScopeMetrics {
      scope: scope.clone(),
      metrics: vec![
        metrics::Metric {
          name: String::from("mem.bytes"),
          description: String::from("gauge"),
          unit: String::from("By"),
          data: metrics::MetricData::Gauge {
            data_points: vec![metrics::MetricDataPoint::new(metrics::MetricValue::F64(128.0)).with_attribute("pool", "heap")],
            start_time: Some(tracing::Datetime::new(1, 0)),
            time: tracing::Datetime::new(2, 0),
          },
        },
        metrics::Metric {
          name: String::from("req.latency"),
          description: String::from("histogram"),
          unit: String::from("ms"),
          data: metrics::MetricData::Histogram {
            data_points: vec![metrics::HistogramDataPoint {
              attributes: vec![tracing::KeyValue::new("route", "/api")],
              count: 3,
              bounds: vec![1.0, 5.0, 10.0],
              bucket_counts: vec![1, 1, 1, 0],
              min: Some(0.5),
              max: Some(8.0),
              sum: 12.5,
            }],
            start_time: tracing::Datetime::new(1, 0),
            time: tracing::Datetime::new(2, 0),
            temporality: metrics::Temporality::Delta,
          },
        },
      ],
    }],
  };
  assert!(metrics::export(&rm).is_ok());

  let mut log_rec = logs::OtelLogRecord::new("batch complete").with_severity(9, "INFO").with_event_name("kv.batch").with_attribute("count", "4");
  log_rec.resource = Some(resource);
  log_rec.instrumentation_scope = Some(scope);
  logs::on_emit(&log_rec);

  let req =
    Request::new(Method::Other(String::from("PURGE")), "/cache/item").scheme(Scheme::Other(String::from("custom+v1"))).authority("cache.internal").header("x-req-id", "req-1").header("x-tag", "a");
  assert!(matches!(start_request_with_options(&req, None), Err(HttpError::Unsupported(_))));
  let mut trailers = HttpHeaders::new();
  trailers.append("x-digest", "sha256:00");
  let resp = Response::text("ok").header("x-resp", "1").with_trailers(trailers);
  assert_eq!(resp.trailers().and_then(|t| t.get("x-digest")), Some("sha256:00"));
}

#[cfg(feature = "http")]
#[test]
fn wasi_http_crate_interop_round_trips_into_response_and_errors() {
  use cordis_package_sdk::wasi_http::http as std_http;
  use cordis_package_sdk::wasi_http::{HttpHeaders, headers_from_http_map, headers_to_http_map};

  // 1. Re-export coexists with crate::http (services::http)
  let _service_http_marker: fn(&str) -> bool = cordis_package_sdk::http::is_valid_http_token;

  // 2. Method conversions (all standard variants + custom + invalid)
  for (wasi_m, http_m) in [
    (Method::Get, std_http::Method::GET),
    (Method::Head, std_http::Method::HEAD),
    (Method::Post, std_http::Method::POST),
    (Method::Put, std_http::Method::PUT),
    (Method::Delete, std_http::Method::DELETE),
    (Method::Connect, std_http::Method::CONNECT),
    (Method::Options, std_http::Method::OPTIONS),
    (Method::Trace, std_http::Method::TRACE),
    (Method::Patch, std_http::Method::PATCH),
    (Method::Other(String::from("PURGE")), std_http::Method::from_bytes(b"PURGE").expect("valid custom method")),
  ] {
    assert_eq!(Method::from(&http_m), wasi_m);
    assert_eq!(Method::from(http_m.clone()), wasi_m);
    assert_eq!(std_http::Method::try_from(&wasi_m).expect("method ref to http"), http_m);
    assert_eq!(std_http::Method::try_from(wasi_m).expect("method to http"), http_m);
  }
  for bad in ["", "BAD METHOD", "GET\r\n"] {
    assert!(matches!(std_http::Method::try_from(Method::Other(String::from(bad))), Err(HttpError::Other(_))));
  }

  // 3. Scheme conversions (http, https, custom, invalid)
  for (wasi_s, http_s) in [
    (Scheme::Http, std_http::uri::Scheme::HTTP),
    (Scheme::Https, std_http::uri::Scheme::HTTPS),
    (Scheme::Other(String::from("custom+v1")), std_http::uri::Scheme::try_from("custom+v1").expect("valid scheme")),
  ] {
    assert_eq!(Scheme::from(&http_s), wasi_s);
    assert_eq!(Scheme::from(http_s.clone()), wasi_s);
    assert_eq!(std_http::uri::Scheme::try_from(&wasi_s).expect("scheme ref to http"), http_s);
    assert_eq!(std_http::uri::Scheme::try_from(wasi_s).expect("scheme to http"), http_s);
  }
  for bad in ["", "bad:scheme", "bad scheme"] {
    assert!(matches!(std_http::uri::Scheme::try_from(Scheme::Other(String::from(bad))), Err(HttpError::Other(_))));
  }

  // 4. Multi-value header map helpers and error cases
  let mut http_map = std_http::HeaderMap::new();
  http_map.append(std_http::header::SET_COOKIE, std_http::HeaderValue::from_static("a=1"));
  http_map.append(std_http::header::SET_COOKIE, std_http::HeaderValue::from_static("b=2"));
  http_map.append(std_http::header::HeaderName::from_static("x-trace"), std_http::HeaderValue::from_static("t1"));
  let wasi_hdrs = headers_from_http_map(&http_map).expect("headers_from_http_map");
  assert_eq!(wasi_hdrs.values("set-cookie").collect::<Vec<_>>(), vec!["a=1", "b=2"]);
  assert_eq!(wasi_hdrs.get("x-trace"), Some("t1"));

  let round_tripped_map = headers_to_http_map(&wasi_hdrs).expect("headers_to_http_map");
  let cookies: Vec<&str> = round_tripped_map.get_all(std_http::header::SET_COOKIE).iter().map(|v| v.to_str().expect("ascii")).collect();
  assert_eq!(cookies, vec!["a=1", "b=2"]);
  assert_eq!(round_tripped_map.get("x-trace").and_then(|v| v.to_str().ok()), Some("t1"));

  let mut non_utf8_map = std_http::HeaderMap::new();
  non_utf8_map.insert(std_http::header::HeaderName::from_static("x-bin"), std_http::HeaderValue::from_bytes(&[0xFF, 0xFE]).expect("obs-text bytes"));
  assert!(matches!(headers_from_http_map(&non_utf8_map), Err(HttpError::InvalidHeader(_))));

  let mut bad_name_hdrs = HttpHeaders::new();
  bad_name_hdrs.append("bad header\r\n", "ok");
  assert!(matches!(headers_to_http_map(&bad_name_hdrs), Err(HttpError::InvalidHeader(_))));

  let mut bad_val_hdrs = HttpHeaders::new();
  bad_val_hdrs.append("x-ok", "bad\r\nvalue");
  assert!(matches!(headers_to_http_map(&bad_val_hdrs), Err(HttpError::InvalidHeader(_))));

  // 5. Request<B> <-> ::http::Request<B> round-trips and edge cases
  let orig_req =
    Request::post("https://api.cordis.test:8443/v1/items?page=2&tag=rust").header("x-multi", "one").header("x-multi", "two").header("content-type", TEXT_CONTENT_TYPE).body(b"payload".to_vec());
  let std_req = std_http::Request::try_from(orig_req.clone()).expect("Request -> http::Request");
  assert_eq!(std_req.method(), &std_http::Method::POST);
  assert_eq!(std_req.uri(), "https://api.cordis.test:8443/v1/items?page=2&tag=rust");
  let multi_vals: Vec<&str> = std_req.headers().get_all("x-multi").iter().map(|v| v.to_str().expect("utf8")).collect();
  assert_eq!(multi_vals, vec!["one", "two"]);
  assert_eq!(std_req.body(), b"payload");

  let back_req = Request::try_from(std_req).expect("http::Request -> Request");
  assert_eq!(back_req, orig_req);

  // Path-only URI and custom body type
  let rel_req = Request::with_body(Method::Get, "/items?q=1", 42u32);
  let rel_std = std_http::Request::try_from(rel_req.clone()).expect("relative Request -> http::Request");
  assert_eq!(rel_std.uri(), "/items?q=1");
  assert_eq!(*rel_std.body(), 42u32);
  assert_eq!(Request::try_from(rel_std).expect("relative http::Request -> Request"), rel_req);

  // Omitted URI path defaults to "/"
  let omitted_path_req = std_http::Request::builder().method(std_http::Method::GET).uri("https://example.com").body(()).expect("build request without path");
  let converted_omitted = Request::try_from(omitted_path_req).expect("convert omitted path");
  assert_eq!((converted_omitted.scheme_ref(), converted_omitted.authority_str(), converted_omitted.path_with_query()), (Some(&Scheme::Https), Some("example.com"), "/"));

  // Empty path_with_query on wasi_http::Request defaults to "/"
  let empty_path_std = std_http::Request::try_from(Request::get("")).expect("empty path defaults to /");
  assert_eq!(empty_path_std.uri(), "/");

  // Request conversion error paths
  let bad_std_req = std_http::Request::builder().uri("/x").header("x-bin", std_http::HeaderValue::from_bytes(&[0xFF, 0xFE]).expect("bytes")).body(Vec::<u8>::new()).expect("build");
  assert!(matches!(Request::try_from(bad_std_req), Err(HttpError::InvalidHeader(_))));
  assert!(matches!(std_http::Request::try_from(Request::get("/x").header("bad name", "v")), Err(HttpError::InvalidHeader(_))));
  assert!(matches!(std_http::Request::try_from(Request::get("/bad path with space")), Err(HttpError::Other(_))));

  // 6. Response<B> <-> ::http::Response<B> round-trips, trailers omission, and error cases
  let mut trailers = HttpHeaders::new();
  trailers.append("x-digest", "sha256:abc");
  let orig_resp = Response::created(b"created-body".to_vec()).header("x-tag", "a").header("x-tag", "b").with_trailers(trailers);
  let std_resp = std_http::Response::try_from(orig_resp.clone()).expect("Response -> http::Response");
  assert_eq!(std_resp.status(), std_http::StatusCode::CREATED);
  let tags: Vec<&str> = std_resp.headers().get_all("x-tag").iter().map(|v| v.to_str().expect("utf8")).collect();
  assert_eq!(tags, vec!["a", "b"]);
  assert_eq!(std_resp.body(), b"created-body");

  let back_resp = Response::try_from(std_resp).expect("http::Response -> Response");
  assert_eq!((back_resp.status_code(), back_resp.body_bytes(), back_resp.trailers()), (201, b"created-body".as_slice(), None));
  assert_eq!(back_resp.header_values("x-tag").collect::<Vec<_>>(), vec!["a", "b"]);

  for bad_status in [0u16, 99, 1000] {
    assert_eq!(std_http::Response::try_from(Response::new(bad_status, Vec::new())).expect_err("invalid status"), HttpError::InvalidStatus(bad_status));
  }
  assert!(matches!(std_http::Response::try_from(Response::ok("hi").header("bad name", "1")), Err(HttpError::InvalidHeader(_))));

  let non_utf8_resp = std_http::Response::builder().status(200).header("x-bin", std_http::HeaderValue::from_bytes(&[0xFF, 0xFE]).expect("bytes")).body(Vec::<u8>::new()).expect("build");
  assert!(matches!(Response::try_from(non_utf8_resp), Err(HttpError::InvalidHeader(_))));

  // 7. IntoResponse for StatusCode, (StatusCode, R), and ::http::Response<B>
  let status_only = std_http::StatusCode::NO_CONTENT.into_response();
  assert_eq!((status_only.status_code(), status_only.body_bytes()), (204, b"".as_slice()));

  let tuple_resp = (std_http::StatusCode::ACCEPTED, "queued").into_response();
  assert_eq!((tuple_resp.status_code(), tuple_resp.body_text().expect("utf8"), tuple_resp.header_value("content-type")), (202, "queued", Some(TEXT_CONTENT_TYPE)));

  let from_std_string = std_http::Response::builder().status(std_http::StatusCode::CREATED).header("x-k", "v1").header("x-k", "v2").body(String::from("hello-http")).expect("build").into_response();
  assert_eq!((from_std_string.status_code(), from_std_string.body_text().expect("utf8")), (201, "hello-http"));
  assert_eq!(from_std_string.header_values("x-k").collect::<Vec<_>>(), vec!["v1", "v2"]);

  let from_std_slice = std_http::Response::builder().status(200).body(b"bytes".as_slice()).expect("build").into_response();
  assert_eq!((from_std_slice.status_code(), from_std_slice.body_bytes()), (200, b"bytes".as_slice()));

  let fallback_500 = std_http::Response::builder().status(200).header("x-bin", std_http::HeaderValue::from_bytes(&[0xFF, 0xFE]).expect("bytes")).body(Vec::<u8>::new()).expect("build").into_response();
  assert_eq!((fallback_500.status_code(), fallback_500.body_text().expect("utf8")), (500, "internal HTTP request error"));

  struct HttpCrateHandler;
  impl HttpHandler for HttpCrateHandler {
    type Response = std_http::Response<String>;
    fn handle(request: Request) -> Self::Response {
      std_http::Response::builder().status(std_http::StatusCode::OK).header("x-path", request.path()).body(format!("method={}", request.method())).expect("build response")
    }
  }
  let dispatched = dispatch_handler::<HttpCrateHandler>(Request::get("/hello"));
  assert_eq!((dispatched.status_code(), dispatched.header_value("x-path"), dispatched.body_text().expect("utf8")), (200, Some("/hello"), "method=GET"));
}

#[test]
fn wasi_messaging_message_with_content_type_and_reply_text() {
  use cordis_package_sdk::wasi_cloud::messaging::{Message, MessagingError, MessagingHandler, dispatch_handler};

  let msg = Message::new(b"hello").with_content_type("text/plain");
  assert_eq!(msg.data(), b"hello");
  assert_eq!(msg.content_type().as_deref(), Some("text/plain"));

  struct ReplyTextHandler;
  impl MessagingHandler for ReplyTextHandler {
    fn handle(message: Message) -> Result<(), MessagingError> {
      message.reply_text("pong")
    }
  }

  let (res, replies) = dispatch_handler::<ReplyTextHandler>(Message::new(b"ping").with_topic("rpc.echo"));
  assert!(res.is_ok(), "reply_text must succeed on native: {res:?}");
  assert_eq!(replies.len(), 1);
  assert_eq!(replies[0].data(), b"pong");
  assert_eq!(replies[0].content_type().as_deref(), Some("text/plain; charset=utf-8"));
}

#[cfg(feature = "http")]
#[test]
fn wasi_http_interop_utf8_headers_and_authority_form_uris() {
  use cordis_package_sdk::wasi_http::http as std_http;
  use cordis_package_sdk::wasi_http::{HttpHeaders, headers_from_http_map, headers_to_http_map};

  // 1. Non-ASCII UTF-8 header values round-trip cleanly without HttpError::InvalidHeader.
  let mut utf8_hdrs = HttpHeaders::new();
  utf8_hdrs.append("x-city", "München");
  utf8_hdrs.append("x-greeting", "こんにちは");
  utf8_hdrs.append("x-note", "café-naïve");
  utf8_hdrs.validate().expect("UTF-8 headers are valid");

  let http_map = headers_to_http_map(&utf8_hdrs).expect("headers_to_http_map accepts valid non-ASCII UTF-8");
  assert_eq!(http_map.get("x-city").map(|v| v.as_bytes()), Some("München".as_bytes()));
  assert_eq!(http_map.get("x-greeting").map(|v| v.as_bytes()), Some("こんにちは".as_bytes()));
  let back_hdrs = headers_from_http_map(&http_map).expect("headers_from_http_map round-trips UTF-8");
  assert_eq!(back_hdrs.get("x-city"), Some("München"));
  assert_eq!(back_hdrs.get("x-greeting"), Some("こんにちは"));
  assert_eq!(back_hdrs.get("x-note"), Some("café-naïve"));

  let utf8_resp = Response::ok("ok").header("x-label", "über");
  let std_resp = std_http::Response::try_from(utf8_resp).expect("Response -> http::Response with UTF-8 header");
  let back_resp = Response::try_from(std_resp).expect("http::Response -> Response with UTF-8 header");
  assert_eq!(back_resp.header_value("x-label"), Some("über"));

  // 2. Authority-form CONNECT request round-trips without forcing path_and_query = Some("/").
  let connect_std = std_http::Request::builder()
    .method(std_http::Method::CONNECT)
    .uri("example.com:443")
    .header("x-proxy", std_http::header::HeaderValue::from_bytes("café".as_bytes()).expect("utf8 HeaderValue"))
    .body(Vec::<u8>::new())
    .expect("build CONNECT request");
  let connect_wasi = Request::try_from(connect_std).expect("CONNECT http::Request -> Request");
  assert_eq!(connect_wasi.method(), &Method::Connect);
  assert_eq!(connect_wasi.scheme_ref(), None);
  assert_eq!(connect_wasi.authority_str(), Some("example.com:443"));
  assert_eq!(connect_wasi.path_with_query(), "");
  assert_eq!(connect_wasi.header_value("x-proxy"), Some("café"));

  let connect_back = std_http::Request::try_from(connect_wasi).expect("CONNECT Request -> http::Request");
  assert_eq!(connect_back.method(), &std_http::Method::CONNECT);
  assert_eq!(connect_back.uri(), "example.com:443");
  assert!(connect_back.uri().scheme().is_none());
  assert_eq!(connect_back.uri().authority().map(|a| a.as_str()), Some("example.com:443"));
  assert!(connect_back.uri().path_and_query().is_none());

  // 3. Scheme-less request with an authority and empty path converts cleanly without breaking Uri::from_parts.
  let schemeless_req = Request::new(Method::Get, "").authority("service.internal:8080");
  let schemeless_std = std_http::Request::try_from(schemeless_req.clone()).expect("scheme-less authority Request -> http::Request");
  assert_eq!(schemeless_std.uri(), "service.internal:8080");
  assert_eq!(Request::try_from(schemeless_std).expect("round-trip scheme-less authority"), schemeless_req);

  // 4. Partial URI with authority and non-empty path/query but no explicit scheme must be rejected (no silent HTTP downgrade).
  let partial_req = Request::get("/v1/items?page=2&sort=asc").authority("api.example.com:8080");
  assert!(matches!(std_http::Request::try_from(partial_req), Err(HttpError::Other(ref msg)) if msg.contains("scheme")));

  let partial_root = Request::post("/").authority("service.internal");
  assert!(matches!(std_http::Request::try_from(partial_root), Err(HttpError::Other(ref msg)) if msg.contains("scheme")));

  // Explicit HTTP/HTTPS schemes with authority + path still convert and round-trip cleanly.
  let explicit_http = Request::get("/v1/items?page=2&sort=asc").scheme(Scheme::Http).authority("api.example.com:8080");
  let explicit_http_std = std_http::Request::try_from(explicit_http).expect("explicit http authority+path -> http::Request");
  assert_eq!(explicit_http_std.uri(), "http://api.example.com:8080/v1/items?page=2&sort=asc");
  let explicit_back = Request::try_from(explicit_http_std).expect("round-trip explicit HTTP URI");
  assert_eq!((explicit_back.scheme_ref(), explicit_back.authority_str(), explicit_back.path_with_query()), (Some(&Scheme::Http), Some("api.example.com:8080"), "/v1/items?page=2&sort=asc"));

  // Invalid authority still fails cleanly even on partial URIs.
  assert!(matches!(std_http::Request::try_from(Request::get("/v1").authority("bad host")), Err(HttpError::Other(_))));
}

#[cfg(feature = "http")]
#[test]
fn wasi_http_interop_scheme_without_authority_status_bounds_and_authority_query_uris() {
  use cordis_package_sdk::wasi_http::http as std_http;

  // 1. Request with scheme (e.g. HTTPS) and no authority converts cleanly without invalid URI error.
  let health_req = Request::get("/health").scheme(Scheme::Https);
  let health_std = std_http::Request::try_from(health_req).expect("GET /health with HTTPS scheme and no authority must convert");
  assert_eq!(health_std.method(), &std_http::Method::GET);
  assert_eq!(health_std.uri(), "/health");
  assert!(health_std.uri().scheme().is_none());
  assert!(health_std.uri().authority().is_none());

  let health_query = Request::get("/health?verbose=1").scheme(Scheme::Https);
  let health_query_std = std_http::Request::try_from(health_query).expect("GET /health?verbose=1 with HTTPS scheme and no authority must convert");
  assert_eq!(health_query_std.uri(), "/health?verbose=1");

  // 2. Status codes 600..=999 are rejected in both directions so transport validation and interop agree.
  for bad_status in [0u16, 99, 600, 650, 700, 999, 1000] {
    assert_eq!(std_http::Response::try_from(Response::new(bad_status, Vec::new())).expect_err("status must be rejected"), HttpError::InvalidStatus(bad_status));
  }
  for bad_ext_status in [600u16, 777, 999] {
    let ext_resp = std_http::Response::builder().status(std_http::StatusCode::from_u16(bad_ext_status).expect("http crate allows 600..=999")).body(Vec::<u8>::new()).expect("build response");
    assert_eq!(Response::try_from(ext_resp).expect_err("600..=999 from http::Response must be rejected"), HttpError::InvalidStatus(bad_ext_status));
  }
  for ok_status in [100u16, 200, 404, 599] {
    let std_resp = std_http::Response::try_from(Response::new(ok_status, Vec::new())).expect("valid 100..=599 status");
    assert_eq!(Response::try_from(std_resp).expect("round-trip valid status").status_code(), ok_status);
  }

  // 3. Authority URIs with query strings (`?query` without leading `/`) reject missing scheme and convert cleanly with explicit scheme.
  let auth_query_no_scheme = Request::get("?foo=bar&n=1").authority("api.example.com:8080");
  assert!(matches!(std_http::Request::try_from(auth_query_no_scheme), Err(HttpError::Other(ref msg)) if msg.contains("scheme")));

  let auth_query_https = Request::get("?foo=bar").scheme(Scheme::Https).authority("api.example.com");
  let auth_query_https_std = std_http::Request::try_from(auth_query_https).expect("authority + ?query with https scheme");
  assert_eq!(auth_query_https_std.uri(), "https://api.example.com/?foo=bar");
  let back = Request::try_from(auth_query_https_std).expect("round-trip authority + query");
  assert_eq!((back.scheme_ref(), back.authority_str(), back.path_with_query()), (Some(&Scheme::Https), Some("api.example.com"), "/?foo=bar"));

  let ext_auth_query = std_http::Request::builder().uri("https://api.example.com?x=1").body(Vec::<u8>::new()).expect("build authority?query");
  let wasi_auth_query = Request::try_from(ext_auth_query).expect("http::Request authority?query -> Request");
  assert_eq!((wasi_auth_query.scheme_ref(), wasi_auth_query.authority_str(), wasi_auth_query.path_with_query()), (Some(&Scheme::Https), Some("api.example.com"), "/?x=1"));
}

#[test]
fn wasi_cloud_sql_ergonomics_typed_values_named_columns_and_transactions() {
  use cordis_package_sdk::sql_params;
  use cordis_package_sdk::wasi_cloud::sql::{
    self, Connection, FromSqlValue, OwnedRow, Row, Rows, SqlColumn, SqlError, SqlExecuteResult, SqlRowSet, SqlValue, SqlValueExt, opt_param, run_transaction_with,
  };

  // 1. Native unsupported connection open errors.
  assert!(matches!(sql::open("app"), Err(SqlError::Other(ref m)) if m.contains("wasm32")));
  assert!(matches!(Connection::open("app"), Err(SqlError::Other(ref m)) if m.contains("wasm32")));

  // 2. sql_params! macro and opt_param helper.
  let empty: Vec<SqlValue> = sql_params![];
  assert!(empty.is_empty());
  let params = sql_params![42i64, "alice", true, 3.5f64, b"bin".as_slice(), opt_param(Some("note")), opt_param(None::<i64>)];
  assert_eq!(params.len(), 7);
  assert_eq!(params[0], SqlValue::S64(42));
  assert_eq!(params[1], SqlValue::Text(String::from("alice")));
  assert_eq!(params[2], SqlValue::Bool(true));
  assert_eq!(params[3], SqlValue::F64(3.5));
  assert_eq!(params[4], SqlValue::Blob(b"bin".to_vec()));
  assert_eq!(params[5], SqlValue::Text(String::from("note")));
  assert_eq!(params[6], SqlValue::Null);

  // 3. SqlValueExt accessors and FromSqlValue conversions.
  assert!(SqlValue::Null.is_null());
  assert_eq!(SqlValue::Bool(true).as_bool(), Some(true));
  assert_eq!(SqlValue::S64(99).as_i64(), Some(99));
  assert_eq!(SqlValue::F64(1.25).as_f64(), Some(1.25));
  assert_eq!(SqlValue::Text(String::from("hi")).as_str(), Some("hi"));
  assert_eq!(SqlValue::Blob(vec![1, 2]).as_blob(), Some([1u8, 2].as_slice()));
  assert_eq!(SqlValue::S64(1).as_str(), None);

  assert!(!bool::from_sql_value(&SqlValue::Bool(false)).unwrap());
  assert_eq!(i64::from_sql_value(&SqlValue::S64(-7)).unwrap(), -7);
  assert_eq!(i32::from_sql_value(&SqlValue::S64(123)).unwrap(), 123);
  assert_eq!(u32::from_sql_value(&SqlValue::S64(456)).unwrap(), 456);
  assert_eq!(f64::from_sql_value(&SqlValue::F64(2.5)).unwrap(), 2.5);
  assert_eq!(String::from_sql_value(&SqlValue::Text(String::from("ok"))).unwrap(), "ok");
  assert_eq!(Vec::<u8>::from_sql_value(&SqlValue::Blob(vec![9, 8])).unwrap(), vec![9, 8]);
  assert_eq!(Option::<i64>::from_sql_value(&SqlValue::Null).unwrap(), None);
  assert_eq!(Option::<i64>::from_sql_value(&SqlValue::S64(5)).unwrap(), Some(5));
  assert_eq!(SqlValue::from_sql_value(&SqlValue::Bool(true)).unwrap(), SqlValue::Bool(true));

  // Checked range and type mismatch errors.
  assert!(matches!(i32::from_sql_value(&SqlValue::S64(i64::MAX)), Err(SqlError::InvalidQuery(_))));
  assert!(matches!(u32::from_sql_value(&SqlValue::S64(-1)), Err(SqlError::InvalidQuery(_))));
  assert!(matches!(String::from_sql_value(&SqlValue::S64(1)), Err(SqlError::InvalidQuery(ref m)) if m.contains("expected text, got s64")));

  // 4. Rows, Row, and OwnedRow named and positional access.
  let raw_set = SqlRowSet {
    columns: vec![
      SqlColumn { name: String::from("id"), type_name: String::from("INTEGER") },
      SqlColumn { name: String::from("name"), type_name: String::from("TEXT") },
      SqlColumn { name: String::from("active"), type_name: String::from("BOOLEAN") },
      SqlColumn { name: String::from("score"), type_name: String::from("REAL") },
      SqlColumn { name: String::from("payload"), type_name: String::from("BLOB") },
      SqlColumn { name: String::from("nickname"), type_name: String::from("TEXT") },
    ],
    rows: vec![
      vec![SqlValue::S64(1), SqlValue::Text(String::from("alice")), SqlValue::Bool(true), SqlValue::F64(9.5), SqlValue::Blob(vec![0xAA, 0xBB]), SqlValue::Null],
      vec![SqlValue::S64(2), SqlValue::Text(String::from("bob")), SqlValue::Bool(false), SqlValue::F64(7.0), SqlValue::Blob(vec![0xCC]), SqlValue::Text(String::from("bobby"))],
    ],
  };

  let rows = Rows::from(raw_set.clone());
  assert_eq!((rows.len(), rows.is_empty(), rows.columns().len()), (2, false, 6));
  assert_eq!(rows.column_index("name"), Some(1));
  assert_eq!(rows.column_index("missing"), None);
  assert_eq!(rows.scalar(), Some(&SqlValue::S64(1)));
  assert_eq!(rows.as_row_set(), &raw_set);

  let r0: Row<'_> = rows.first().expect("first row");
  assert_eq!((r0.len(), r0.is_empty()), (6, false));
  assert_eq!(r0.get_i64("id").unwrap(), 1);
  assert_eq!(r0.get_i64(0).unwrap(), 1);
  assert_eq!(r0.get_str("name").unwrap(), "alice");
  assert!(r0.get_bool("active").unwrap());
  assert_eq!(r0.get_f64("score").unwrap(), 9.5);
  assert_eq!(r0.get_blob("payload").unwrap(), &[0xAA, 0xBB]);
  assert!(r0.is_null("nickname"));
  assert_eq!(r0.get_opt::<String>("nickname").unwrap(), None);
  assert_eq!(r0.get_as::<Option<String>>("nickname").unwrap(), None);
  assert!(matches!(r0.get_str("missing"), Err(SqlError::InvalidQuery(_))));
  assert!(matches!(r0.get_i64(99), Err(SqlError::InvalidQuery(_))));
  assert!(matches!(r0.get_i64("name"), Err(SqlError::InvalidQuery(_))));

  let names: Vec<&str> = rows.iter().map(|r| r.get_str("name").unwrap()).collect();
  assert_eq!(names, vec!["alice", "bob"]);
  assert_eq!(rows.get(1).unwrap().get_opt::<String>("nickname").unwrap().as_deref(), Some("bobby"));

  let owned: OwnedRow = rows.clone().into_first().expect("into_first");
  assert_eq!((owned.len(), owned.is_empty()), (6, false));
  assert_eq!(owned.get_i64("id").unwrap(), 1);
  assert_eq!(owned.get_str("name").unwrap(), "alice");
  assert!(owned.get_bool("active").unwrap());
  assert_eq!(owned.get_f64("score").unwrap(), 9.5);
  assert_eq!(owned.get_blob("payload").unwrap(), &[0xAA, 0xBB]);
  assert!(owned.is_null("nickname"));
  assert_eq!(owned.get_opt::<String>("nickname").unwrap(), None);
  assert_eq!(owned.into_values().len(), 6);

  assert_eq!(rows.clone().into_scalar(), Some(SqlValue::S64(1)));
  assert_eq!(SqlRowSet::from(rows), raw_set);
  assert!(Rows::default().is_empty());
  assert!(Rows::default().into_first().is_none());
  assert!(Rows::default().into_scalar().is_none());

  let exec = SqlExecuteResult { rows_affected: 3, last_insert_id: Some(10) };
  assert_eq!((exec.rows_affected, exec.last_insert_id), (3, Some(10)));

  // 5. Transaction helper: commit on Ok, rollback on Err, preserve original error.
  let mut committed = false;
  let mut rolled_back = false;
  let ok_res: Result<i64, SqlError> = run_transaction_with(
    "tx-1",
    |tx| {
      assert_eq!(*tx, "tx-1");
      Ok(42)
    },
    |_| {
      committed = true;
      Ok(())
    },
    |_| {
      rolled_back = true;
      Ok(())
    },
  );
  assert_eq!((ok_res.unwrap(), committed, rolled_back), (42, true, false));

  let commit_err: Result<i64, SqlError> = run_transaction_with("tx-2", |_| Ok(1), |_| Err(SqlError::Timeout), |_| Ok(()));
  assert_eq!(commit_err.unwrap_err(), SqlError::Timeout);

  let mut rolled_back_err = false;
  let err_res: Result<i64, SqlError> = run_transaction_with(
    "tx-3",
    |_| Err(SqlError::InvalidQuery(String::from("bad constraint"))),
    |_| Ok(()),
    |_| {
      rolled_back_err = true;
      Err(SqlError::Connection(String::from("rollback failed")))
    },
  );
  assert!(rolled_back_err);
  assert_eq!(err_res.unwrap_err(), SqlError::InvalidQuery(String::from("bad constraint")));
}

#[test]
fn wasi_http_incoming_body_state_caches_errors_and_drops_in_order() {
  use cordis_package_sdk::wasi_http::{__IncomingBodyState, __StreamReadOutcome, ErrorCode, HttpHeaders};
  use std::cell::RefCell;
  use std::rc::Rc;

  struct TrackedHandle {
    label: &'static str,
    log: Rc<RefCell<Vec<&'static str>>>,
  }
  impl Drop for TrackedHandle {
    fn drop(&mut self) {
      self.log.borrow_mut().push(self.label);
    }
  }

  // 1. Terminal read error drops stream before body, skips finish_body, and caches error for retries & trailers().
  let log = Rc::new(RefCell::new(Vec::new()));
  let mut state = __IncomingBodyState::new(TrackedHandle { label: "drop:stream", log: Rc::clone(&log) }, TrackedHandle { label: "drop:body", log: Rc::clone(&log) });
  let mut reads = 0usize;
  let chunk = state
    .next_chunk(
      |_| {
        reads += 1;
        __StreamReadOutcome::Chunk(b"part".to_vec())
      },
      |_| panic!("finish_body must not run on chunk"),
    )
    .expect("first chunk");
  assert_eq!(chunk.as_deref(), Some(b"part".as_slice()));

  let err = state
    .next_chunk(
      |_| {
        reads += 1;
        __StreamReadOutcome::Failed(HttpError::Wasi(ErrorCode::ConnectionTerminated))
      },
      |_| panic!("finish_body must not run on stream failure"),
    )
    .expect_err("second read fails");
  assert_eq!(err, HttpError::Wasi(ErrorCode::ConnectionTerminated));
  assert_eq!(*log.borrow(), vec!["drop:stream", "drop:body"]);

  // Subsequent next_chunk and trailers() return the cached error without calling read_fn or resolve_trailers.
  let retry_err = state.next_chunk(|_| panic!("read_fn must not be called after failure"), |_| panic!("finish_body must not run on retry")).expect_err("retry returns cached error");
  assert_eq!(retry_err, HttpError::Wasi(ErrorCode::ConnectionTerminated));
  let trailers_err = state.trailers(|_: ()| panic!("resolve_trailers must not run after failure")).expect_err("trailers returns cached error");
  assert_eq!(trailers_err, HttpError::Wasi(ErrorCode::ConnectionTerminated));
  assert_eq!(reads, 2);

  // Drop cleanup after failure does not invoke finish_body.
  state.drop_with(|_| {
    log.borrow_mut().push("finish:body");
  });
  assert_eq!(*log.borrow(), vec!["drop:stream", "drop:body"]);

  // 2. Dropping a healthy unread stream drops child stream before calling finish_body on parent body.
  let drop_log = Rc::new(RefCell::new(Vec::new()));
  let mut unread = __IncomingBodyState::new(TrackedHandle { label: "drop:stream", log: Rc::clone(&drop_log) }, TrackedHandle { label: "drop:body", log: Rc::clone(&drop_log) });
  unread.drop_with(|b| {
    drop_log.borrow_mut().push("finish:body");
    drop(b);
  });
  assert_eq!(*drop_log.borrow(), vec!["drop:stream", "finish:body", "drop:body"]);

  // 3. Normal EOF drops child stream before finish_body and resolves/caches trailers.
  let eof_log = Rc::new(RefCell::new(Vec::new()));
  let mut healthy = __IncomingBodyState::new(TrackedHandle { label: "drop:stream", log: Rc::clone(&eof_log) }, TrackedHandle { label: "drop:body", log: Rc::clone(&eof_log) });
  assert!(matches!(healthy.trailers(|_: &'static str| Ok(None)), Err(HttpError::Transport(ref m)) if m.contains("before body stream reaches EOF")));
  let mut step = 0usize;
  let data = healthy
    .next_chunk(
      |_| {
        step += 1;
        if step == 1 { __StreamReadOutcome::Chunk(Vec::new()) } else { __StreamReadOutcome::Chunk(b"ok".to_vec()) }
      },
      |_| panic!("finish_body must not run before EOF"),
    )
    .expect("chunk after empty");
  assert_eq!(data.as_deref(), Some(b"ok".as_slice()));

  let eof = healthy
    .next_chunk(
      |_| __StreamReadOutcome::Closed,
      |b| {
        eof_log.borrow_mut().push("finish:body");
        drop(b);
        "future-trailers"
      },
    )
    .expect("EOF");
  assert_eq!(eof, None);
  assert_eq!(*eof_log.borrow(), vec!["drop:stream", "finish:body", "drop:body"]);
  assert_eq!(healthy.next_chunk(|_| panic!("no reads after EOF"), |_| "unused").expect("second EOF"), None);

  let mut resolved = 0usize;
  let expected_trailers = HttpHeaders::from_pairs([("x-checksum", "abc")]);
  let t1 = healthy
    .trailers(|tag| {
      assert_eq!(tag, "future-trailers");
      resolved += 1;
      Ok(Some(expected_trailers.clone()))
    })
    .expect("first trailers");
  let t2 = healthy.trailers(|_| panic!("trailers must be cached")).expect("cached trailers");
  assert_eq!(resolved, 1);
  assert_eq!(t1, Some(expected_trailers.clone()));
  assert_eq!(t2, Some(expected_trailers));
}

#[cfg(feature = "http")]
#[test]
fn wasi_http_interop_scheme_validation_and_options_asterisk() {
  use cordis_package_sdk::wasi_http::http as std_http;

  // 1. Invalid Scheme::Other is rejected even when authority is None.
  for bad_scheme in ["", "bad scheme", "bad/scheme"] {
    let req = Request::get("/health").scheme(Scheme::Other(String::from(bad_scheme)));
    assert!(matches!(std_http::Request::try_from(req), Err(HttpError::Other(ref m)) if m.contains("scheme")), "expected invalid scheme error for `{bad_scheme}`");
  }

  // 2. Valid schemes without authority are preserved in extensions and round-trip losslessly.
  for scheme in [Scheme::Http, Scheme::Https, Scheme::Other(String::from("custom"))] {
    let req = Request::get("/health?ok=1").scheme(scheme.clone());
    let std_req = std_http::Request::try_from(req).expect("scheme without authority converts");
    assert_eq!(std_req.uri(), "/health?ok=1");
    assert!(std_req.uri().scheme().is_none());
    assert!(std_req.uri().authority().is_none());
    assert_eq!(std_req.extensions().get::<std_http::uri::Scheme>().map(Scheme::from), Some(scheme.clone()));

    let back = Request::try_from(std_req).expect("round-trip scheme without authority");
    assert_eq!(back.scheme_ref(), Some(&scheme));
    assert_eq!(back.authority_str(), None);
    assert_eq!(back.path_with_query(), "/health?ok=1");
  }

  // 3. RFC 9110 OPTIONS * with authority and no scheme produces asterisk-form URI and inserts Host header.
  let opt_req = Request::options("*").authority("example.com:8443");
  let opt_std = std_http::Request::try_from(opt_req).expect("OPTIONS * with authority converts");
  assert_eq!(opt_std.method(), &std_http::Method::OPTIONS);
  assert_eq!(opt_std.uri(), "*");
  assert!(opt_std.uri().scheme().is_none());
  assert!(opt_std.uri().authority().is_none());
  assert_eq!(opt_std.headers().get(std_http::header::HOST).and_then(|v| v.to_str().ok()), Some("example.com:8443"));

  // Existing Host header on OPTIONS * is preserved without duplication.
  let opt_with_host = Request::options("*").authority("fallback.example").header("Host", "explicit.example");
  let opt_with_host_std = std_http::Request::try_from(opt_with_host).expect("OPTIONS * with existing Host converts");
  assert_eq!(opt_with_host_std.uri(), "*");
  let host_vals: Vec<&str> = opt_with_host_std.headers().get_all(std_http::header::HOST).iter().map(|v| v.to_str().expect("utf8")).collect();
  assert_eq!(host_vals, vec!["explicit.example"]);

  // Invalid authority on OPTIONS * is rejected.
  let opt_bad_auth = Request::options("*").authority("bad host");
  assert!(matches!(std_http::Request::try_from(opt_bad_auth), Err(HttpError::Other(ref m)) if m.contains("authority")));

  // 4. Non-OPTIONS methods with `*` and authority without scheme remain rejected.
  for method in [Method::Get, Method::Post] {
    let req = Request::new(method, "*").authority("example.com");
    assert!(matches!(std_http::Request::try_from(req), Err(HttpError::Other(ref m)) if m.contains("scheme")));
  }

  // 5. OPTIONS * with BOTH scheme and authority produces asterisk-form URI, inserts Host, and preserves scheme in extensions.
  let opt_both = Request::options("*").scheme(Scheme::Https).authority("api.example.com:8443");
  let opt_both_std = std_http::Request::try_from(opt_both).expect("OPTIONS * with scheme and authority converts");
  assert_eq!(opt_both_std.method(), &std_http::Method::OPTIONS);
  assert_eq!(opt_both_std.uri(), "*");
  assert!(opt_both_std.uri().scheme().is_none());
  assert!(opt_both_std.uri().authority().is_none());
  assert_eq!(opt_both_std.headers().get(std_http::header::HOST).and_then(|v| v.to_str().ok()), Some("api.example.com:8443"));
  assert_eq!(opt_both_std.extensions().get::<std_http::uri::Scheme>().map(Scheme::from), Some(Scheme::Https));
  let back = Request::try_from(opt_both_std).expect("round-trip OPTIONS * with scheme");
  assert_eq!(back.method(), &Method::Options);
  assert_eq!(back.path_with_query(), "*");
  assert_eq!(back.scheme_ref(), Some(&Scheme::Https));
}

#[test]
fn wasi_cloud_secrets_wrappers_redaction_and_native_fallback() {
  use cordis_package_sdk::wasi_cloud::secrets::{self, SecretValue, SecretsError};

  // Native stubs return structured SecretsError::Other.
  assert!(matches!(secrets::get("api_key"), Err(SecretsError::Other(ref m)) if m.contains("wasmcloud:secrets")));
  assert!(matches!(secrets::get_opaque("db", Some("pass")), Err(SecretsError::Other(ref m)) if m.contains("wasmcloud:secrets")));
  assert!(matches!(secrets::get_and_reveal("api_key"), Err(SecretsError::Other(_))));
  assert!(matches!(secrets::get_string("api_key"), Err(SecretsError::Other(_))));
  assert!(matches!(secrets::get_bytes("api_key"), Err(SecretsError::Other(_))));

  // SecretValue accessors and redacted Debug (never leaks plaintext).
  let s_val = SecretValue::String(String::from("sk-super-secret"));
  assert_eq!(s_val.as_str(), Some("sk-super-secret"));
  assert_eq!(s_val.as_bytes(), b"sk-super-secret");
  assert_eq!(s_val.len(), 15);
  assert!(!s_val.is_empty());
  let s_dbg = format!("{s_val:?}");
  assert!(s_dbg.contains("REDACTED") && !s_dbg.contains("sk-super-secret"), "unexpected debug: {s_dbg}");
  assert_eq!(s_val.into_string().as_deref(), Some("sk-super-secret"));

  let b_val = SecretValue::Binary(vec![0xDE, 0xAD, 0xBE, 0xEF]);
  assert_eq!(b_val.as_str(), None);
  assert_eq!(b_val.as_bytes(), &[0xDE, 0xAD, 0xBE, 0xEF]);
  assert_eq!(b_val.len(), 4);
  let b_dbg = format!("{b_val:?}");
  assert!(b_dbg.contains("REDACTED") && b_dbg.contains("4 bytes"), "unexpected debug: {b_dbg}");
  assert_eq!(b_val.into_bytes(), vec![0xDE, 0xAD, 0xBE, 0xEF]);

  // SecretsError Display formatting.
  assert!(SecretsError::NotFound.to_string().contains("not found"));
  assert!(SecretsError::Upstream(String::from("vault")).to_string().contains("vault"));
  assert!(SecretsError::Io(String::from("eof")).to_string().contains("eof"));
}
