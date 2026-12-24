use std::collections::BTreeMap;

use cordis_package_sdk::codec::{GuestError, INITIAL_ENCODE_CAPACITY, decode, decode_bounded, encode, encode_bounded, encode_into_bounded};
use cordis_package_sdk::services::http::{HttpRequest, HttpResponse};
use cordis_package_sdk::services::server::{HttpRequestEnvelope, HttpResponseEnvelope, POSTCARD_CONTENT_TYPE};
use cordis_package_sdk::services::ssr::TemplateValue;
use cordis_package_sdk::{
  ConfigFieldSchema, ConfigFieldType, ConfigSchema, DEFAULT_MAX_WIRE_PAYLOAD_BYTES, Deserialize, MAX_WIRE_PAYLOAD_BYTES, SERVICE_ENV, SERVICE_FS, SERVICE_HTTP, SERVICE_KV, SERVICE_LOGGER,
  SERVICE_SERVER, SERVICE_SSR, SERVICE_TIMER, SERVICE_VARIABLES, Serialize, WireConfigValue,
};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SamplePayload {
  id: u32,
  name: String,
}

#[test]
fn no_std_surface_round_trips_wire_types_and_service_constants() {
  assert_eq!(DEFAULT_MAX_WIRE_PAYLOAD_BYTES, MAX_WIRE_PAYLOAD_BYTES);
  assert_eq!(
    [SERVICE_FS, SERVICE_HTTP, SERVICE_TIMER, SERVICE_LOGGER, SERVICE_ENV, SERVICE_SERVER, SERVICE_SSR, SERVICE_KV, SERVICE_VARIABLES],
    ["fs", "http", "timer", "logger", "env", "server", "ssr", "kv", "variables"]
  );
  let sample = SamplePayload { id: 123, name: String::from("no_std_ok") };
  let bytes = encode(&sample).expect("no_std encode");
  assert_eq!(decode::<SamplePayload>(&bytes).expect("no_std decode"), sample);
}

#[test]
fn encode_into_bounded_clears_buffer_and_enforces_exact_boundary() {
  let payload = vec![0x5Au8; 15];
  let expected = encode(&payload).unwrap();
  assert_eq!(expected.len(), 16);

  let mut buf = vec![0xFFu8; 32];
  encode_into_bounded(&payload, &mut buf, expected.len()).unwrap();
  assert_eq!(buf, expected);

  let err = encode_into_bounded(&payload, &mut buf, expected.len() - 1).unwrap_err();
  assert_eq!(err, GuestError::PayloadTooLarge { size: expected.len(), limit: expected.len() - 1 });
  assert!(buf.is_empty());

  buf.extend_from_slice(&[1, 2, 3]);
  encode_into_bounded(&(), &mut buf, 0).unwrap();
  assert!(buf.is_empty());

  let err = encode_into_bounded(&1u8, &mut buf, 0).unwrap_err();
  assert_eq!(err, GuestError::PayloadTooLarge { size: 1, limit: 0 });
  assert!(buf.is_empty());
}

#[test]
fn encode_bounded_presizes_buffer_capacity() {
  let large_limit = encode_bounded(&42u32, 1024).unwrap();
  assert!(large_limit.capacity() >= INITIAL_ENCODE_CAPACITY);

  let small_limit = encode_bounded(&42u32, 16).unwrap();
  assert!(small_limit.capacity() >= 16);
}

#[test]
fn http_request_builders_construct_and_chain() {
  assert_eq!(HttpRequest::new("OPTIONS", "https://a.test").method, "OPTIONS");
  assert_eq!(HttpRequest::get("https://a.test").method, "GET");
  assert_eq!(HttpRequest::post("https://a.test").method, "POST");
  assert_eq!(HttpRequest::put("https://a.test").method, "PUT");
  assert_eq!(HttpRequest::patch("https://a.test").method, "PATCH");
  assert_eq!(HttpRequest::delete("https://a.test").method, "DELETE");
  assert_eq!(HttpRequest::head("https://a.test").method, "HEAD");

  let req = HttpRequest::post("https://api.example.com/items")
    .header("authorization", "Bearer secret")
    .headers([("x-trace-id", "abc"), ("accept", "application/x-postcard")])
    .body_text("hello world")
    .timeout_ms(3000);

  assert_eq!(req.method, "POST");
  assert_eq!(req.url, "https://api.example.com/items");
  assert_eq!(
    req.headers,
    vec![("authorization".to_string(), "Bearer secret".to_string()), ("x-trace-id".to_string(), "abc".to_string()), ("accept".to_string(), "application/x-postcard".to_string())]
  );
  assert_eq!(req.body, b"hello world");
  assert_eq!(req.timeout_ms, Some(3000));

  let raw_req = HttpRequest::put("https://api.example.com/raw").body(vec![1u8, 2, 3]);
  assert_eq!(raw_req.body, vec![1, 2, 3]);
}

#[test]
fn http_request_body_postcard_encodes_and_respects_existing_content_type() {
  let payload = SamplePayload { id: 7, name: "cordis".to_string() };
  let req = HttpRequest::post("https://api.example.com/rpc").body_postcard(&payload).unwrap();
  assert_eq!(req.body, encode(&payload).unwrap());
  assert_eq!(req.headers, vec![("content-type".to_string(), POSTCARD_CONTENT_TYPE.to_string())]);

  let custom = HttpRequest::post("https://api.example.com/rpc").header("Content-Type", "application/octet-stream").body_postcard(&payload).unwrap();
  assert_eq!(custom.headers, vec![("Content-Type".to_string(), "application/octet-stream".to_string())]);
}

#[test]
fn http_response_status_header_text_and_postcard_helpers() {
  let payload = SamplePayload { id: 42, name: "ok".to_string() };
  let encoded = encode(&payload).unwrap();

  let ok_resp = HttpResponse { status: 201, headers: vec![("Content-Type".to_string(), POSTCARD_CONTENT_TYPE.to_string()), ("X-Request-Id".to_string(), "req-1".to_string())], body: encoded.clone() };
  assert!(ok_resp.is_success());
  assert!(!ok_resp.is_client_error());
  assert!(!ok_resp.is_server_error());
  assert_eq!(ok_resp.header("content-type"), Some(POSTCARD_CONTENT_TYPE));
  assert_eq!(ok_resp.header("CONTENT-TYPE"), Some(POSTCARD_CONTENT_TYPE));
  assert_eq!(ok_resp.header("x-request-id"), Some("req-1"));
  assert_eq!(ok_resp.header("x-missing"), None);
  assert_eq!(ok_resp.postcard::<SamplePayload>().unwrap(), payload);

  let text_resp = HttpResponse { status: 404, headers: Vec::new(), body: b"not found".to_vec() };
  assert!(!text_resp.is_success());
  assert!(text_resp.is_client_error());
  assert!(!text_resp.is_server_error());
  assert_eq!(text_resp.text().unwrap(), "not found");

  let invalid_utf8 = HttpResponse { status: 503, headers: Vec::new(), body: vec![0xFF, 0xFE] };
  assert!(!invalid_utf8.is_success());
  assert!(!invalid_utf8.is_client_error());
  assert!(invalid_utf8.is_server_error());
  assert!(invalid_utf8.text().is_err());

  let mut with_trailing = encoded;
  with_trailing.push(0x99);
  let trailing_resp = HttpResponse { status: 200, headers: Vec::new(), body: with_trailing };
  assert!(matches!(trailing_resp.postcard::<SamplePayload>(), Err(GuestError::TrailingBytes { remaining: 1 })));
}

#[test]
fn strict_and_bounded_postcard_codec_rejects_trailing_and_oversized_payloads() {
  let payload = SamplePayload { id: 1, name: String::from("strict") };
  let mut bytes = encode(&payload).unwrap();
  bytes.push(0x42);
  assert_eq!(decode::<SamplePayload>(&bytes).unwrap_err(), GuestError::TrailingBytes { remaining: 1 });

  let oversized = vec![0u8; 65];
  assert_eq!(decode_bounded::<Vec<u8>>(&oversized, 64).unwrap_err(), GuestError::PayloadTooLarge { size: 65, limit: 64 });
}

#[test]
fn server_response_envelope_constructors_and_wire_types_round_trip() {
  let ok = HttpResponseEnvelope::text("hello");
  assert_eq!(ok.status, 200);
  assert_eq!(ok.body, b"hello");

  let postcard = HttpResponseEnvelope::ok_postcard(&42u32).unwrap();
  assert_eq!(postcard.status, 200);
  assert_eq!(decode::<u32>(&postcard.body).unwrap(), 42);
  assert!(postcard.headers.iter().any(|(k, v)| k.eq_ignore_ascii_case("content-type") && v == POSTCARD_CONTENT_TYPE));

  let mut schema = ConfigSchema::new().with_field("name", ConfigFieldType::String, true).with_strict(true);
  schema.fields.insert(String::from("token"), ConfigFieldSchema::required(ConfigFieldType::String).with_secret(true).with_default(WireConfigValue::String(String::from("default-token"))));
  let schema_bytes = encode(&schema).unwrap();
  assert_eq!(decode::<ConfigSchema>(&schema_bytes).unwrap(), schema);

  let val =
    TemplateValue::Map(BTreeMap::from([(String::from("ok"), TemplateValue::from(true)), (String::from("items"), TemplateValue::List(vec![TemplateValue::from(1i64), TemplateValue::from("a")]))]));
  let val_bytes = val.to_postcard().unwrap();
  assert_eq!(TemplateValue::from_postcard(&val_bytes).unwrap(), val);
  assert!(val.is_truthy());
  assert_eq!(val.type_name(), "map");
  assert_eq!(val.to_json_string(), r#"{"items":[1,"a"],"ok":true}"#);
  assert_eq!(val.to_string(), r#"{"items":[1,"a"],"ok":true}"#);
  assert!(val.alloc_weight_capped(100) > 0);

  let entries = [
    cordis_package_sdk::WasmConfigEntry { key: String::from("port"), value: cordis_package_sdk::WasmConfigValue::Int(8080), nodes: Vec::new() },
    cordis_package_sdk::WasmConfigEntry { key: String::from("host"), value: cordis_package_sdk::WasmConfigValue::String(String::from("127.0.0.1")), nodes: Vec::new() },
  ];
  assert_eq!(cordis_package_sdk::config_entry_str(&entries, "host"), Some("127.0.0.1"));
  assert_eq!(cordis_package_sdk::config_entry_str(&entries, "port"), None);
  assert_eq!(cordis_package_sdk::config_entry_str(&entries, "missing"), None);

  let lvl = cordis_package_sdk::HostLogLevel::Warn;
  assert_eq!(decode::<cordis_package_sdk::HostLogLevel>(&encode(&lvl).unwrap()).unwrap(), lvl);
}

#[test]
fn http_request_envelope_headers_query_params_text_and_postcard_helpers() {
  let payload = SamplePayload { id: 9, name: String::from("envelope") };
  let encoded = encode(&payload).unwrap();

  let req = HttpRequestEnvelope {
    method: String::from("POST"),
    url: String::from("/items/42?filter=active&page=2"),
    path: String::from("/items/42"),
    query: vec![(String::from("filter"), String::from("active")), (String::from("page"), String::from("2"))],
    headers: vec![(String::from("X-Trace-Id"), String::from("trace-99")), (String::from("Content-Type"), POSTCARD_CONTENT_TYPE.to_string())],
    params: BTreeMap::from([(String::from("id"), String::from("42"))]),
    body: encoded.clone(),
  };

  assert_eq!(req.header("x-trace-id"), Some("trace-99"));
  assert_eq!(req.header("X-TRACE-ID"), Some("trace-99"));
  assert_eq!(req.header("content-type"), Some(POSTCARD_CONTENT_TYPE));
  assert_eq!(req.header("x-missing"), None);

  assert_eq!(req.query_param("filter"), Some("active"));
  assert_eq!(req.query_param("page"), Some("2"));
  assert_eq!(req.query_param("missing"), None);

  assert_eq!(req.param("id"), Some("42"));
  assert_eq!(req.param("other"), None);

  assert_eq!(req.postcard::<SamplePayload>().unwrap(), payload);

  let mut trailing = encoded;
  trailing.push(0xAB);
  let bad_postcard = HttpRequestEnvelope { body: trailing, ..req.clone() };
  assert!(matches!(bad_postcard.postcard::<SamplePayload>(), Err(GuestError::TrailingBytes { remaining: 1 })));

  let text_req = HttpRequestEnvelope { body: b"hello utf8".to_vec(), ..req.clone() };
  assert_eq!(text_req.text().unwrap(), "hello utf8");

  let invalid_utf8 = HttpRequestEnvelope { body: vec![0xFF, 0xFE], ..req };
  assert!(invalid_utf8.text().is_err());
}

#[test]
fn http_response_envelope_status_constructors_and_fluent_header_builders() {
  let ok = HttpResponseEnvelope::ok(b"ok-bytes".to_vec()).header("x-one", "1").header("x-two", "2");
  assert_eq!(ok.status, 200);
  assert_eq!(ok.body, b"ok-bytes");
  assert!(ok.headers.iter().any(|(k, v)| k == "x-one" && v == "1"));
  assert!(ok.headers.iter().any(|(k, v)| k == "x-two" && v == "2"));

  let created = HttpResponseEnvelope::created(b"new".to_vec());
  assert_eq!(created.status, 201);
  assert_eq!(created.body, b"new");

  let no_content = HttpResponseEnvelope::no_content();
  assert_eq!(no_content.status, 204);
  assert!(no_content.body.is_empty());
  assert!(no_content.headers.is_empty());

  let bad = HttpResponseEnvelope::bad_request("invalid input");
  assert_eq!(bad.status, 400);
  assert_eq!(bad.body, b"invalid input");

  let missing = HttpResponseEnvelope::not_found("missing item");
  assert_eq!(missing.status, 404);
  assert_eq!(missing.body, b"missing item");

  let err = HttpResponseEnvelope::internal_error("boom");
  assert_eq!(err.status, 500);
  assert_eq!(err.body, b"boom");

  let custom = HttpResponseEnvelope::text("accepted").status(202).header("x-job", "42");
  assert_eq!(custom.status, 202);
  assert_eq!(custom.body, b"accepted");
  assert!(custom.headers.iter().any(|(k, v)| k == "x-job" && v == "42"));
}

#[test]
fn http_stream_wire_builders_and_header_validation() {
  use cordis_package_sdk::services::http::HttpStreamRequestOpenRequest;
  use cordis_package_sdk::services::server::HttpStreamRouteResponse;

  assert_eq!(HttpStreamRequestOpenRequest::new("OPTIONS", "https://s.test").method, "OPTIONS");
  assert_eq!(HttpStreamRequestOpenRequest::get("https://s.test").method, "GET");
  assert_eq!(HttpStreamRequestOpenRequest::post("https://s.test").method, "POST");
  assert_eq!(HttpStreamRequestOpenRequest::put("https://s.test").method, "PUT");
  assert_eq!(HttpStreamRequestOpenRequest::patch("https://s.test").method, "PATCH");
  assert_eq!(HttpStreamRequestOpenRequest::delete("https://s.test").method, "DELETE");
  assert_eq!(HttpStreamRequestOpenRequest::head("https://s.test").method, "HEAD");

  let req = HttpStreamRequestOpenRequest::post("https://s.test/up").header("x-one", "1").headers([("x-two", "2")]).timeout_ms(2500);
  assert_eq!(req.headers, vec![(String::from("x-one"), String::from("1")), (String::from("x-two"), String::from("2"))]);
  assert_eq!(req.timeout_ms, Some(2500));
  assert!(req.validate_headers().is_ok());

  let bad_req = HttpStreamRequestOpenRequest::get("https://s.test").header("x-bad\r\n", "1");
  assert!(bad_req.validate_headers().is_err());

  let sse = HttpStreamRouteResponse::sse(7).header("x-stream", "yes").initial_chunk(b"data: hi\n\n".to_vec()).eof(false);
  assert_eq!(sse.status, 200);
  assert_eq!(sse.stream_id, 7);
  assert_eq!(sse.initial_chunk, b"data: hi\n\n");
  assert!(!sse.eof);
  assert!(sse.headers.iter().any(|(k, v)| k == "content-type" && v.contains("text/event-stream")));
  assert!(sse.headers.iter().any(|(k, v)| k == "cache-control" && v == "no-cache"));
  assert!(sse.validate_headers().is_ok());

  let custom = HttpStreamRouteResponse::new(206, 9).status(202).eof(true);
  assert_eq!(custom.status, 202);
  assert!(custom.eof);
  assert!(custom.validate_headers().is_ok());

  let bad_resp = HttpStreamRouteResponse::ok(1).header("x-bad", "val\r\ninjected");
  assert!(bad_resp.validate_headers().is_err());

  let read_req = cordis_package_sdk::services::http::HttpStreamReadRequest { stream_id: 9, max_bytes: Some(u32::MAX) };
  assert_eq!(decode::<cordis_package_sdk::services::http::HttpStreamReadRequest>(&encode(&read_req).unwrap()).unwrap(), read_req);
  let write_resp = cordis_package_sdk::services::http::HttpStreamWriteResponse { written: u32::MAX };
  assert_eq!(decode::<cordis_package_sdk::services::http::HttpStreamWriteResponse>(&encode(&write_resp).unwrap()).unwrap(), write_resp);
}

#[test]
fn log_level_postcard_discriminants_and_log_entry_builders() {
  use cordis_package_sdk::services::logger::{LogEntry, LogLevel};

  for (level, expected_byte) in [(LogLevel::Error, 0u8), (LogLevel::Warn, 1u8), (LogLevel::Info, 2u8), (LogLevel::Debug, 3u8), (LogLevel::Trace, 4u8)] {
    let bytes = encode(&level).expect("encode LogLevel");
    assert_eq!(bytes, vec![expected_byte], "unexpected postcard discriminant for {level:?}");
    assert_eq!(decode::<LogLevel>(&bytes).expect("decode LogLevel"), level);
  }
  assert!(decode::<LogLevel>(&[5]).is_err(), "unknown LogLevel discriminant must fail decode");

  let entry = LogEntry::trace("sdk::wire", "tracing request").field("req_id", "42").fields([("method", "GET"), ("status", "200")]);
  assert_eq!(entry.level, LogLevel::Trace);
  assert_eq!(entry.target, "sdk::wire");
  assert_eq!(entry.message, "tracing request");
  assert_eq!(entry.fields, vec![(String::from("req_id"), String::from("42")), (String::from("method"), String::from("GET")), (String::from("status"), String::from("200"))]);
  assert_eq!(decode::<LogEntry>(&encode(&entry).unwrap()).unwrap(), entry);

  assert_eq!(LogEntry::new(LogLevel::Info, "t", "m").level, LogLevel::Info);
  assert_eq!(LogEntry::error("t", "e").level, LogLevel::Error);
  assert_eq!(LogEntry::warn("t", "w").level, LogLevel::Warn);
  assert_eq!(LogEntry::info("t", "i").level, LogLevel::Info);
  assert_eq!(LogEntry::debug("t", "d").level, LogLevel::Debug);
  assert_eq!(LogEntry::trace("t", "tr").level, LogLevel::Trace);
}
