#[cfg(feature = "std")]
use cordis_package_sdk::wasi_cloud::{config, kv, logging};
use cordis_package_sdk::wasi_http::{
  BYTES_CONTENT_TYPE, HTML_CONTENT_TYPE, HttpError, HttpHandler, IntoResponse, JSON_CONTENT_TYPE, Method, Request, Response, Scheme, TEXT_CONTENT_TYPE, dispatch_handler,
};
#[cfg(feature = "std")]
use cordis_package_sdk::wasi_http::{DEFAULT_MAX_HTTP_BODY_BYTES, RequestOptions, send, send_with_options};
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

#[cfg(feature = "std")]
#[test]
fn wasi_http_outgoing_mock_hook_bounds_validation_and_panic_safety() {
  use cordis_package_sdk::wasi_http::with_outgoing_handler;

  // Without handler installed, send returns Unsupported
  let err = send(&Request::get("/no-handler")).unwrap_err();
  assert!(matches!(err, HttpError::Unsupported(_)));

  // Invalid headers are rejected before invoking transport
  let bad_hdr = send(&Request::get("/bad").header("bad\r\nheader", "val")).unwrap_err();
  assert!(matches!(bad_hdr, HttpError::InvalidHeader(_)));

  // Outgoing handler receives request + options and enforces response body limit
  let opts = RequestOptions::new().connect_timeout_ms(500).first_byte_timeout_ms(1000).between_bytes_timeout_ms(250);
  assert_eq!(opts.connect_timeout_ns, Some(500_000_000));
  assert_eq!(opts.first_byte_timeout_ns, Some(1_000_000_000));
  assert_eq!(opts.between_bytes_timeout_ns, Some(250_000_000));

  with_outgoing_handler(
    |req, received_opts| {
      assert_eq!(req.path(), "/upstream");
      assert_eq!(received_opts.and_then(|o| o.connect_timeout_ns), Some(500_000_000));
      Ok(Response::text("upstream-ok").header("x-upstream", "1"))
    },
    || {
      let resp = send_with_options(&Request::get("/upstream"), Some(&opts), DEFAULT_MAX_HTTP_BODY_BYTES).expect("send ok");
      assert_eq!(resp.status_code(), 200);
      assert_eq!(resp.header_value("x-upstream"), Some("1"));
      assert_eq!(resp.body_text().expect("utf8"), "upstream-ok");

      // Body size cap enforced on response
      let err = send_with_options(&Request::get("/upstream"), Some(&opts), 4).unwrap_err();
      assert_eq!(err, HttpError::BodyTooLarge { size: 11, limit: 4 });
    },
  );

  // Panic inside with_outgoing_handler restores previous state cleanly
  let panicked = std::panic::catch_unwind(|| {
    with_outgoing_handler(|_, _| Ok(Response::text("never")), || panic!("simulated panic"));
  });
  assert!(panicked.is_err());
  assert!(matches!(send(&Request::get("/after-panic")).unwrap_err(), HttpError::Unsupported(_)));
}

#[cfg(feature = "std")]
#[test]
fn wasi_cloud_kv_config_logging_and_edge_cases() {
  use cordis_package_sdk::wasi_cloud::{CloudMock, with_cloud_mock};

  // Outside mock, kv & config return errors and logging is a safe no-op
  assert!(kv::Store::open_default().is_err());
  assert!(config::get("k").is_err());
  assert!(config::get_all().is_err());
  logging::info("boot", "no-op outside mock");

  let mock = CloudMock::new()
    .with_store("")
    .with_store("app")
    .deny_store("secret")
    .strict_stores()
    .with_kv_page_size(2)
    .with_kv("", "pre", b"existing".to_vec())
    .with_config("env", "prod")
    .with_config("region", "us-west");

  let ((), final_mock) = with_cloud_mock(mock, || {
    // Store opening rules
    assert_eq!(kv::Store::open("missing").unwrap_err(), kv::KvError::NoSuchStore);
    assert_eq!(kv::Store::open("secret").unwrap_err(), kv::KvError::AccessDenied);

    let default_store = kv::Store::open_default().expect("open default");
    assert_eq!(default_store.name(), "");
    assert_eq!(default_store.get_str("pre").expect("get pre").as_deref(), Some("existing"));
    assert!(default_store.exists("pre").expect("exists"));
    assert!(!default_store.exists("nope").expect("not exists"));

    // Set, get, postcard, delete
    let dto = ItemDto { id: 9, label: String::from("cloud") };
    default_store.set_postcard("dto", &dto).expect("set postcard");
    assert_eq!(default_store.get_postcard::<ItemDto>("dto").expect("get postcard"), Some(dto));

    default_store.set("bad_utf8", &[0xFF, 0xFE]).expect("set raw");
    assert!(matches!(default_store.get_str("bad_utf8").unwrap_err(), kv::KvError::Utf8(_)));
    default_store.delete("bad_utf8").expect("delete");
    assert_eq!(default_store.get("bad_utf8").expect("after delete"), None);

    // Atomic increment & overflow protection
    let app = kv::Store::open("app").expect("open app");
    assert_eq!(app.increment("hits", 1).expect("incr 1"), 1);
    assert_eq!(app.increment("hits", 4).expect("incr +4"), 5);
    assert_eq!(app.increment("hits", -2).expect("decr -2"), 3);
    assert!(app.increment("hits", i64::MAX).is_err());

    // Batch operations + cursor pagination
    app.set_many(&[("a", b"1".as_slice()), ("b", b"2".as_slice()), ("c", b"3".as_slice())]).expect("set_many");
    let got = app.get_many(&["a", "missing", "c"]).expect("get_many");
    assert_eq!(got, vec![(String::from("a"), Some(b"1".to_vec())), (String::from("missing"), None), (String::from("c"), Some(b"3".to_vec()))]);

    let page1 = app.list_keys(None).expect("page 1");
    assert_eq!(page1.keys, vec!["a", "b"]);
    assert_eq!(page1.cursor.as_deref(), Some("2"));
    let page2 = app.list_keys(page1.cursor.as_deref()).expect("page 2");
    assert_eq!(page2.keys, vec!["c", "hits"]);
    assert_eq!(page2.cursor, None);
    assert!(app.list_keys(Some("not-a-number")).is_err());

    app.delete_many(&["a", "b"]).expect("delete_many");
    assert!(!app.exists("a").expect("a deleted"));
    assert!(app.exists("c").expect("c remains"));

    // Runtime config
    assert_eq!(config::get("env").expect("get env").as_deref(), Some("prod"));
    assert_eq!(config::get("missing").expect("get missing"), None);
    assert_eq!(config::get_or("missing", "fallback").expect("get_or"), "fallback");
    assert_eq!(config::get_required("region").expect("get_required"), "us-west");
    assert!(config::get_required("missing").is_err());
    assert_eq!(config::get_all().expect("get_all"), vec![(String::from("env"), String::from("prod")), (String::from("region"), String::from("us-west"))]);

    // Structured logging across all 6 levels
    logging::trace("ctx", "t");
    logging::debug("ctx", "d");
    logging::info("http", "handled");
    logging::warn("kv", "slow");
    logging::error("cfg", "fallback");
    logging::critical("sys", "oom");
  });

  // Assert mutated KV state and captured logs
  assert_eq!(final_mock.kv_entry("app", "hits"), Some(b"3".as_slice()));
  assert_eq!(final_mock.kv_entry("app", "c"), Some(b"3".as_slice()));
  assert_eq!(final_mock.logs().len(), 6);
  assert_eq!(final_mock.logs()[2], logging::LogRecord { level: logging::Level::Info, context: String::from("http"), message: String::from("handled") });
  assert_eq!(logging::Level::Critical.to_string(), "critical");

  // Config error propagation + panic safety
  let (res, _) = with_cloud_mock(CloudMock::new().with_config_error(config::ConfigError::Upstream(String::from("vault unreachable"))), || {
    assert_eq!(config::get("k").unwrap_err(), config::ConfigError::Upstream(String::from("vault unreachable")));
    assert_eq!(config::get_all().unwrap_err(), config::ConfigError::Upstream(String::from("vault unreachable")));
  });
  assert_eq!(res, ());

  let panicked = std::panic::catch_unwind(|| {
    with_cloud_mock(CloudMock::new(), || panic!("cloud panic"));
  });
  assert!(panicked.is_err());
  assert!(kv::Store::open_default().is_err());
}
