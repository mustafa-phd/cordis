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
  // Without wasm32+wasi-http, send returns Unsupported
  let err = send(&Request::get("/no-handler")).unwrap_err();
  assert!(matches!(err, HttpError::Unsupported(_)));

  // Invalid headers are rejected before invoking transport
  let bad_hdr = send(&Request::get("/bad").header("bad\r\nheader", "val")).unwrap_err();
  assert!(matches!(bad_hdr, HttpError::InvalidHeader(_)));

  // Timeout options convert ms -> ns accurately
  let opts = RequestOptions::new().connect_timeout_ms(500).first_byte_timeout_ms(1000).between_bytes_timeout_ms(250);
  assert_eq!(opts.connect_timeout_ns, Some(500_000_000));
  assert_eq!(opts.first_byte_timeout_ns, Some(1_000_000_000));
  assert_eq!(opts.between_bytes_timeout_ns, Some(250_000_000));
  assert!(matches!(send_with_options(&Request::get("/upstream"), Some(&opts), DEFAULT_MAX_HTTP_BODY_BYTES).unwrap_err(), HttpError::Unsupported(_)));
}

#[test]
fn wasi_http_streaming_request_and_response_incremental_chunks() {
  use cordis_package_sdk::streaming_http_handler;
  use cordis_package_sdk::wasi_http::{IncomingBodyStream, ResponseWriter, StreamingHttpHandler, StreamingRequest, dispatch_streaming_chunks, dispatch_streaming_handler};

  // IncomingBodyStream splits oversized chunks and reads incrementally
  let mut stream = IncomingBodyStream::from_chunks([b"hello ".to_vec(), b"streaming ".to_vec(), b"world!".to_vec()]);
  assert_eq!(stream.next_chunk(4).expect("chunk 1"), Some(b"hell".to_vec()));
  assert_eq!(stream.next_chunk(4).expect("chunk 2"), Some(b"o ".to_vec()));
  assert_eq!(stream.read_to_end(64).expect("rest"), b"streaming world!");
  assert_eq!(stream.next_chunk(8).expect("eof"), None);

  // read_to_end enforces max_bytes
  let mut big_stream = IncomingBodyStream::from_bytes_chunked(&[b'x'; 20], 7);
  let err = big_stream.read_to_end(10).unwrap_err();
  assert_eq!(err, HttpError::BodyTooLarge { size: 14, limit: 10 });

  // StreamingHttpHandler reads incoming chunks and emits SSE/chunked response incrementally
  streaming_http_handler!(EchoUpperStream, |mut req: StreamingRequest, res: ResponseWriter| {
    let mut writer = res.start(200, vec![(String::from("content-type"), String::from("text/event-stream")), (String::from("x-path"), String::from(req.path()))])?;
    while let Some(chunk) = req.body.next_chunk(5)? {
      let upper = String::from_utf8_lossy(&chunk).to_ascii_uppercase();
      writer.write_str(&format!("data: {upper}\n\n"))?;
    }
    writer.finish()
  });

  let req = StreamingRequest::new(Method::Post, "/events?room=1", IncomingBodyStream::from_chunks([b"first".to_vec(), b"second".to_vec()])).header("x-req", "ok");
  assert_eq!(req.query_param("room"), Some("1"));
  assert_eq!(req.header_value("x-req"), Some("ok"));

  let (status, headers, chunks) = dispatch_streaming_chunks::<EchoUpperStream>(req).expect("streaming dispatch");
  assert_eq!(status, 200);
  assert_eq!(headers.iter().find(|(k, _)| k == "x-path").map(|(_, v)| v.as_str()), Some("/events"));
  assert_eq!(chunks, vec![b"data: FIRST\n\n".to_vec(), b"data: SECON\n\n".to_vec(), b"data: D\n\n".to_vec()]);

  // Buffered convenience dispatch over a StreamingHttpHandler
  let resp = dispatch_streaming_handler::<EchoUpperStream>(Request::post("/sse").body("abc")).expect("dispatch_streaming_handler");
  assert_eq!(resp.status_code(), 200);
  assert_eq!(resp.body_text().expect("utf8"), "data: ABC\n\n");

  // ResponseWriter validates status and headers and supports buffered send()
  struct BadStatusHandler;
  impl StreamingHttpHandler for BadStatusHandler {
    fn handle(_req: StreamingRequest, res: ResponseWriter) -> Result<(), HttpError> {
      let _ = res.start(99, Vec::new())?;
      Ok(())
    }
  }
  assert_eq!(dispatch_streaming_handler::<BadStatusHandler>(Request::get("/")).unwrap_err(), HttpError::InvalidStatus(99));

  struct BufferedSendHandler;
  impl StreamingHttpHandler for BufferedSendHandler {
    fn handle(_req: StreamingRequest, res: ResponseWriter) -> Result<(), HttpError> {
      res.send(Response::text("buffered-via-writer").status(201))
    }
  }
  let buffered = dispatch_streaming_handler::<BufferedSendHandler>(Request::get("/")).expect("buffered send");
  assert_eq!(buffered.status_code(), 201);
  assert_eq!(buffered.body_text().expect("utf8"), "buffered-via-writer");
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
