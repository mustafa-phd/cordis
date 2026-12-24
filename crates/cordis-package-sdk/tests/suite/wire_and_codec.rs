mod codec_and_wire {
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

    let ok_resp =
      HttpResponse { status: 201, headers: vec![("Content-Type".to_string(), POSTCARD_CONTENT_TYPE.to_string()), ("X-Request-Id".to_string(), "req-1".to_string())], body: encoded.clone() };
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
  fn multi_value_headers_query_params_and_header_mutation() {
    let req = HttpRequest::post("https://api.example.com/items")
      .header("Content-Type", "text/plain")
      .header("content-type", "application/octet-stream")
      .header("x-keep", "1")
      .set_header("content-type", "application/x-postcard")
      .remove_header("X-KEEP");
    assert_eq!(req.headers, vec![("content-type".to_string(), "application/x-postcard".to_string())]);

    let resp = HttpResponse {
      status: 200,
      headers: vec![("Set-Cookie".to_string(), "a=1".to_string()), ("set-cookie".to_string(), "b=2".to_string()), ("X-Other".to_string(), "v".to_string())],
      body: Vec::new(),
    };
    assert_eq!(resp.header("set-cookie"), Some("a=1"));
    assert_eq!(resp.header_values("SET-COOKIE").collect::<Vec<_>>(), vec!["a=1", "b=2"]);
    assert!(resp.header_values("x-missing").next().is_none());

    let env = HttpRequestEnvelope {
      method: String::from("GET"),
      url: String::from("/search?tag=rust&tag=wasm&page=1"),
      path: String::from("/search"),
      query: vec![(String::from("tag"), String::from("rust")), (String::from("tag"), String::from("wasm")), (String::from("page"), String::from("1"))],
      headers: vec![(String::from("Cookie"), String::from("s=1")), (String::from("cookie"), String::from("t=2"))],
      params: BTreeMap::new(),
      body: Vec::new(),
    };
    assert_eq!(env.header_values("cookie").collect::<Vec<_>>(), vec!["s=1", "t=2"]);
    assert_eq!(env.query_params("tag").collect::<Vec<_>>(), vec!["rust", "wasm"]);
    assert!(env.query_params("missing").next().is_none());

    let env_resp =
      HttpResponseEnvelope::ok(b"{}".to_vec()).header("Content-Type", "text/plain").set_header("content-type", "application/json").header("X-Remove-Me", "bye").remove_header("x-remove-me");
    assert_eq!(env_resp.headers, vec![("content-type".to_string(), "application/json".to_string())]);
  }

  #[cfg(feature = "json")]
  #[test]
  fn json_feature_helpers_round_trip_and_deduplicate_content_type() {
    use cordis_package_sdk::services::http::JSON_CONTENT_TYPE;

    let payload = SamplePayload { id: 77, name: String::from("json-ok") };
    let req = HttpRequest::post("https://api.example.com/json").header("Content-Type", "text/plain").body_json(&payload).expect("encode request json");
    assert_eq!(req.headers, vec![("content-type".to_string(), JSON_CONTENT_TYPE.to_string())]);

    let resp = HttpResponse { status: 200, headers: vec![("content-type".to_string(), JSON_CONTENT_TYPE.to_string())], body: req.body.clone() };
    assert_eq!(resp.json::<SamplePayload>().expect("decode response json"), payload);

    let bad_resp = HttpResponse { status: 200, headers: Vec::new(), body: b"{not-json".to_vec() };
    assert!(bad_resp.json::<SamplePayload>().is_err());

    let env_req = HttpRequestEnvelope {
      method: String::from("POST"),
      url: String::from("/json"),
      path: String::from("/json"),
      query: Vec::new(),
      headers: vec![("content-type".to_string(), JSON_CONTENT_TYPE.to_string())],
      params: BTreeMap::new(),
      body: req.body,
    };
    assert_eq!(env_req.json::<SamplePayload>().expect("decode envelope json"), payload);

    let env_resp = HttpResponseEnvelope::ok_json(&payload).expect("encode envelope json");
    assert_eq!(env_resp.status, 200);
    assert_eq!(env_resp.headers, vec![("content-type".to_string(), JSON_CONTENT_TYPE.to_string())]);
    assert_eq!(serde_json::from_slice::<SamplePayload>(&env_resp.body).unwrap(), payload);
  }

  #[cfg(feature = "runtime")]
  #[test]
  fn stream_body_mutation_and_response_stream_header_values() {
    use cordis_package_sdk::services::http::HttpStreamOpenResponse;
    use cordis_package_sdk::{HttpResponseStream, HttpStreamBody};

    let body = HttpStreamBody::sse().set_header("Content-Type", "application/x-ndjson").remove_header("Cache-Control");
    assert_eq!(body.headers, vec![("Content-Type".to_string(), "application/x-ndjson".to_string())]);

    let mut stream = HttpResponseStream::from_open_response(HttpStreamOpenResponse {
      stream_id: 99,
      status: 200,
      headers: vec![("Set-Cookie".to_string(), "c1=1".to_string()), ("set-cookie".to_string(), "c2=2".to_string())],
    });
    assert_eq!(stream.header_values("set-cookie").collect::<Vec<_>>(), vec!["c1=1", "c2=2"]);
    let _ = stream.close();
  }

  #[test]
  fn fs_range_and_write_stream_wire_dtos_round_trip() {
    use cordis_package_sdk::fs::{
      ReadFileRangeRequest, ReadFileRangeResponse, WriteStreamAbortRequest, WriteStreamAbortResponse, WriteStreamChunkRequest, WriteStreamChunkResponse, WriteStreamFinishRequest,
      WriteStreamOpenRequest, WriteStreamOpenResponse,
    };

    let range_req = ReadFileRangeRequest { path: String::from("big.bin"), offset: 1024, length: 4096 };
    assert_eq!(decode::<ReadFileRangeRequest>(&encode(&range_req).unwrap()).unwrap(), range_req);
    let range_res = ReadFileRangeResponse { data: vec![1, 2, 3], eof: true };
    assert_eq!(decode::<ReadFileRangeResponse>(&encode(&range_res).unwrap()).unwrap(), range_res);

    let open_req = WriteStreamOpenRequest { path: String::from("out.bin") };
    assert_eq!(decode::<WriteStreamOpenRequest>(&encode(&open_req).unwrap()).unwrap(), open_req);
    let open_res = WriteStreamOpenResponse { stream_id: 42 };
    assert_eq!(decode::<WriteStreamOpenResponse>(&encode(&open_res).unwrap()).unwrap(), open_res);
    let chunk_req = WriteStreamChunkRequest { stream_id: 42, chunk: vec![9, 8, 7] };
    assert_eq!(decode::<WriteStreamChunkRequest>(&encode(&chunk_req).unwrap()).unwrap(), chunk_req);
    let chunk_res = WriteStreamChunkResponse { written: 3 };
    assert_eq!(decode::<WriteStreamChunkResponse>(&encode(&chunk_res).unwrap()).unwrap(), chunk_res);
    let fin_req = WriteStreamFinishRequest { stream_id: 42 };
    assert_eq!(decode::<WriteStreamFinishRequest>(&encode(&fin_req).unwrap()).unwrap(), fin_req);
    let abort_req = WriteStreamAbortRequest { stream_id: 42 };
    assert_eq!(decode::<WriteStreamAbortRequest>(&encode(&abort_req).unwrap()).unwrap(), abort_req);
    let abort_res = WriteStreamAbortResponse { aborted: true };
    assert_eq!(decode::<WriteStreamAbortResponse>(&encode(&abort_res).unwrap()).unwrap(), abort_res);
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
}

mod http_token {
  use std::collections::BTreeMap;

  use cordis_package_sdk::codec::encode;
  use cordis_package_sdk::services::http::{HttpRequest, HttpResponse, is_valid_http_field_value, is_valid_http_header_value, is_valid_http_token, validate_http_headers};
  use cordis_package_sdk::services::server::{HttpRequestEnvelope, HttpResponseEnvelope};

  #[test]
  fn accepts_valid_http_tokens() {
    assert!(is_valid_http_token("GET"));
    assert!(is_valid_http_token("POST"));
    assert!(is_valid_http_token("DELETE"));
    assert!(is_valid_http_token("M-SEARCH"));
    assert!(is_valid_http_token("Content-Type"));
    assert!(is_valid_http_token("x-custom_header.v1"));
    assert!(is_valid_http_token("0123456789"));
    assert!(is_valid_http_token("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"));
    assert!(is_valid_http_token("!#$%&'*+-.^_`|~"));

    for ch in "!#$%&'*+-.^_`|~".chars() {
      let single = ch.to_string();
      assert!(is_valid_http_token(&single), "expected tchar {ch:?} to be valid");
    }
  }

  #[test]
  fn rejects_empty_string() {
    assert!(!is_valid_http_token(""));
  }

  #[test]
  fn rejects_whitespace() {
    for input in [" ", "\t", "\r", "\n", "\r\n", " GET", "GET ", "G ET", "Content-Type\t", "X-Foo\r\nX-Bar"] {
      assert!(!is_valid_http_token(input), "expected whitespace input {input:?} to be rejected");
    }
  }

  #[test]
  fn rejects_control_bytes() {
    for byte in (0x00u8..=0x1Fu8).chain(core::iter::once(0x7Fu8)) {
      let ch = byte as char;
      let single = ch.to_string();
      let embedded = format!("abc{ch}def");
      assert!(!is_valid_http_token(&single), "expected control byte 0x{byte:02x} to be rejected");
      assert!(!is_valid_http_token(&embedded), "expected embedded control byte 0x{byte:02x} to be rejected");
    }
  }

  #[test]
  fn rejects_non_ascii_utf8() {
    for input in ["é", "héader", "日本語", "X-🚀", "\u{0080}", "\u{00A0}"] {
      assert!(!is_valid_http_token(input), "expected non-ASCII input {input:?} to be rejected");
    }
  }

  #[test]
  fn rejects_rfc9110_delimiters() {
    let delimiters = ['(', ')', '<', '>', '@', ',', ';', ':', '\\', '"', '/', '[', ']', '?', '=', '{', '}'];
    assert_eq!(delimiters.len(), 17);

    for delim in delimiters {
      let single = delim.to_string();
      let embedded = format!("foo{delim}bar");
      assert!(!is_valid_http_token(&single), "expected delimiter {delim:?} to be rejected");
      assert!(!is_valid_http_token(&embedded), "expected embedded delimiter {delim:?} to be rejected");
    }
  }

  #[test]
  fn matches_rfc9110_tchar_across_all_ascii_bytes() {
    let mut valid_count = 0usize;
    for byte in 0x00u8..=0x7Fu8 {
      let s = [byte];
      let s = core::str::from_utf8(&s).expect("ASCII byte is valid UTF-8");
      let expected = byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte);
      assert_eq!(is_valid_http_token(s), expected, "mismatch for ASCII byte 0x{byte:02x}");
      if expected {
        valid_count += 1;
      }
    }
    assert_eq!(valid_count, 77);
  }

  #[test]
  fn header_value_validator_rejects_cr_lf_and_nul_and_accepts_valid_values() {
    for ok in ["", "application/json", "text/plain; charset=UTF-8", "a\tb", "Bearer tok_123.abc-xyz"] {
      assert!(is_valid_http_header_value(ok), "expected {ok:?} to be valid");
    }

    for bad in ["\r", "\n", "\0", "ok\r\nX-Injected: 1", "ok\rbad", "ok\nbad", "ok\0bad", "\0prefix", "suffix\n"] {
      assert!(!is_valid_http_header_value(bad), "expected {bad:?} to be rejected");
    }

    assert!(validate_http_headers(&[("content-type".into(), "text/plain".into()), ("x-id".into(), "1".into())]).is_ok());
    for bad_name in ["", "X-Bad\rName", "X-Bad\nName", "X-Bad\0Name", "X Bad", "X:Bad"] {
      assert!(validate_http_headers(&[(bad_name.into(), "ok".into())]).is_err(), "expected header name {bad_name:?} to fail");
    }
    for bad_val in ["v\r1", "v\n1", "v\x001", "v\r\nSet-Cookie: a=1"] {
      assert!(validate_http_headers(&[("x-test".into(), bad_val.into())]).is_err(), "expected header value {bad_val:?} to fail");
    }
  }

  #[test]
  fn http_request_and_response_envelopes_fail_fast_on_crlf_and_nul_headers() {
    let valid_req = HttpRequestEnvelope {
      method: "GET".into(),
      url: "/items".into(),
      path: "/items".into(),
      query: Vec::new(),
      headers: vec![("x-trace-id".into(), "abc-123".into())],
      params: BTreeMap::new(),
      body: Vec::new(),
    };
    let valid_req_bytes = valid_req.to_postcard().expect("valid request envelope encodes");
    assert_eq!(HttpRequestEnvelope::from_postcard(&valid_req_bytes).unwrap(), valid_req);

    let valid_resp = HttpResponseEnvelope::text("ok").header("x-custom", "safe-value");
    let valid_resp_bytes = valid_resp.to_postcard().expect("valid response envelope encodes");
    assert_eq!(HttpResponseEnvelope::from_postcard(&valid_resp_bytes).unwrap(), valid_resp);

    for injected in ["bad\rval", "bad\nval", "bad\0val", "v\r\nX-Evil: 1"] {
      let mut bad_req_val = valid_req.clone();
      bad_req_val.headers.push(("x-test".into(), injected.into()));
      assert!(bad_req_val.validate_headers().is_err());
      assert!(bad_req_val.to_postcard().is_err(), "request to_postcard must reject value {injected:?}");
      let raw = encode(&bad_req_val).unwrap();
      assert!(HttpRequestEnvelope::from_postcard(&raw).is_err(), "request from_postcard must reject value {injected:?}");

      let mut bad_req_name = valid_req.clone();
      bad_req_name.headers.push((injected.into(), "ok".into()));
      assert!(bad_req_name.validate_headers().is_err());
      assert!(bad_req_name.to_postcard().is_err(), "request to_postcard must reject name {injected:?}");
      let raw = encode(&bad_req_name).unwrap();
      assert!(HttpRequestEnvelope::from_postcard(&raw).is_err(), "request from_postcard must reject name {injected:?}");

      let bad_resp_val = HttpResponseEnvelope::text("ok").header("x-test", injected);
      assert!(bad_resp_val.validate_headers().is_err());
      assert!(bad_resp_val.to_postcard().is_err(), "response to_postcard must reject value {injected:?}");
      let raw = encode(&bad_resp_val).unwrap();
      assert!(HttpResponseEnvelope::from_postcard(&raw).is_err(), "response from_postcard must reject value {injected:?}");

      let bad_resp_name = HttpResponseEnvelope::text("ok").header(injected, "ok");
      assert!(bad_resp_name.validate_headers().is_err());
      assert!(bad_resp_name.to_postcard().is_err(), "response to_postcard must reject name {injected:?}");
      let raw = encode(&bad_resp_name).unwrap();
      assert!(HttpResponseEnvelope::from_postcard(&raw).is_err(), "response from_postcard must reject name {injected:?}");

      let mut bad_status_text = valid_resp.clone();
      bad_status_text.status_text = injected.into();
      assert!(bad_status_text.validate_headers().is_err());
      assert!(bad_status_text.to_postcard().is_err(), "response to_postcard must reject status_text {injected:?}");
      let raw = encode(&bad_status_text).unwrap();
      assert!(HttpResponseEnvelope::from_postcard(&raw).is_err(), "response from_postcard must reject status_text {injected:?}");

      let bad_http_req = HttpRequest::get("https://example.test/").header("x-test", injected);
      assert!(bad_http_req.validate_headers().is_err());
      let bad_http_resp = HttpResponse { status: 200, headers: vec![("x-test".into(), injected.into())], body: Vec::new() };
      assert!(bad_http_resp.validate_headers().is_err());
    }
  }

  #[test]
  fn field_value_validator_matches_rfc9110_across_all_ascii_and_obs_text() {
    let mut valid_ascii_count = 0usize;
    for byte in 0x00u8..=0x7Fu8 {
      let raw = [byte];
      let single = core::str::from_utf8(&raw).expect("ASCII byte is valid UTF-8");
      let embedded = format!("a{single}b");
      let expected = byte == b'\t' || (0x20..=0x7E).contains(&byte);
      assert_eq!(is_valid_http_field_value(single), expected, "field value mismatch for byte 0x{byte:02x}");
      assert_eq!(is_valid_http_field_value(&embedded), expected, "embedded field value mismatch for byte 0x{byte:02x}");
      assert_eq!(is_valid_http_header_value(single), expected, "header value mismatch for byte 0x{byte:02x}");
      assert_eq!(is_valid_http_header_value(&embedded), expected, "embedded header value mismatch for byte 0x{byte:02x}");
      if expected {
        valid_ascii_count += 1;
      }
    }
    assert_eq!(valid_ascii_count, 96);

    for ok in ["", "\t", "a\tb", " ", " ~", "é", "héader", "日本語", "val-🚀", "\u{0080}", "\u{00A0}", "café\tlatte"] {
      assert!(is_valid_http_field_value(ok), "expected {ok:?} to be valid field value");
      assert!(is_valid_http_header_value(ok), "expected {ok:?} to be valid header value");
      assert!(validate_http_headers(&[("x-ok".into(), ok.into())]).is_ok(), "expected header value {ok:?} to pass");
      assert!(HttpResponseEnvelope::text("ok").header("x-ok", ok).validate_headers().is_ok());
    }

    for byte in (0x00u8..=0x08u8).chain(0x0Au8..=0x1Fu8).chain(core::iter::once(0x7Fu8)) {
      let ch = byte as char;
      let bad = format!("v{ch}1");
      assert!(!is_valid_http_field_value(&bad), "expected 0x{byte:02x} to be rejected");
      assert!(validate_http_headers(&[("x-test".into(), bad.clone())]).is_err(), "validate_http_headers must reject 0x{byte:02x}");
      assert!(HttpRequest::get("https://example.test/").header("x-test", bad.clone()).validate_headers().is_err());
      assert!(HttpResponse { status: 200, headers: vec![("x-test".into(), bad.clone())], body: Vec::new() }.validate_headers().is_err());
      assert!(HttpResponseEnvelope::text("ok").header("x-test", bad.clone()).validate_headers().is_err());
      let mut bad_status = HttpResponseEnvelope::text("ok");
      bad_status.status_text = bad;
      assert!(bad_status.validate_headers().is_err(), "HttpResponseEnvelope status_text must reject 0x{byte:02x}");
    }
  }
}

mod wire_services {
  use std::collections::BTreeMap;

  use cordis_package_sdk::codec::{DEFAULT_MAX_WIRE_PAYLOAD_BYTES, GuestError, decode, encode};
  use cordis_package_sdk::config::{WasmConfigEntry, WasmConfigField, WasmConfigValue, config_entry_str};
  use cordis_package_sdk::fs::{DirEntry, EntryType, ReadDirResponse, ReadFileRequest, ReadFileResponse, Stats, WatchEvent, WatchEventKind, WriteFileRequest};
  use cordis_package_sdk::services::env::{EnvGetRequest, EnvGetResponse};
  use cordis_package_sdk::services::http::{HttpRequest, HttpResponse};
  use cordis_package_sdk::services::kv::{KvIncrementRequest, KvSetWithTtlRequest};
  use cordis_package_sdk::services::logger::{HostLogLevel, LogEntry, LogLevel};
  use cordis_package_sdk::services::server::{HttpRequestEnvelope, HttpResponseEnvelope};
  use cordis_package_sdk::services::ssr::{DEFAULT_MAX_JSON_DEPTH, FragmentBody, FragmentRequest, FragmentResponse, HeadElement, HtmlNode, TemplateValue};
  use cordis_package_sdk::services::timer::{ConflictPolicy, NamedTimerKind, ScheduleNamedTimerRequest};
  use cordis_package_sdk::services::{SERVICE_ENV, SERVICE_FS, SERVICE_HTTP, SERVICE_KV, SERVICE_LOGGER, SERVICE_SERVER, SERVICE_SSR, SERVICE_TIMER, SERVICE_VARIABLES};

  #[test]
  fn wire_fs_and_service_dtos_round_trip() {
    assert_eq!(
      [SERVICE_ENV, SERVICE_FS, SERVICE_HTTP, SERVICE_KV, SERVICE_LOGGER, SERVICE_SERVER, SERVICE_SSR, SERVICE_TIMER, SERVICE_VARIABLES],
      ["env", "fs", "http", "kv", "logger", "server", "ssr", "timer", "variables"]
    );

    let fs_stats = Stats { entry_type: EntryType::File, size: 128, mtime_ms: 1_700_000_000_000, mode: Some(0o644), ino: Some(7), dev: Some(1), version: Some("v1".to_owned()) };
    assert_eq!(decode::<Stats>(&encode(&fs_stats).unwrap()).unwrap(), fs_stats);
    let read_dir = ReadDirResponse { entries: vec![DirEntry { name: "a.txt".to_owned(), entry_type: EntryType::File }] };
    assert_eq!(decode::<ReadDirResponse>(&encode(&read_dir).unwrap()).unwrap(), read_dir);
    let watch = WatchEvent { path: "/data/a.txt".to_owned(), kind: WatchEventKind::Modify };
    assert_eq!(decode::<WatchEvent>(&encode(&watch).unwrap()).unwrap(), watch);
    let rf_req = ReadFileRequest { path: "/data/a.txt".to_owned() };
    assert_eq!(decode::<ReadFileRequest>(&encode(&rf_req).unwrap()).unwrap(), rf_req);
    let rf_res = ReadFileResponse { data: b"hello".to_vec() };
    assert_eq!(decode::<ReadFileResponse>(&encode(&rf_res).unwrap()).unwrap(), rf_res);
    let wf_req = WriteFileRequest { path: "/data/b.txt".to_owned(), data: b"world".to_vec() };
    assert_eq!(decode::<WriteFileRequest>(&encode(&wf_req).unwrap()).unwrap(), wf_req);

    let env_req = EnvGetRequest { key: "APP_ENV".to_owned() };
    assert_eq!(decode::<EnvGetRequest>(&encode(&env_req).unwrap()).unwrap(), env_req);
    let env_res = EnvGetResponse { value: Some("prod".to_owned()) };
    assert_eq!(decode::<EnvGetResponse>(&encode(&env_res).unwrap()).unwrap(), env_res);

    let http_req = HttpRequest::post("https://example.test/api").header("x-test", "1").body_postcard(&42u32).unwrap().timeout_ms(500);
    assert_eq!(decode::<HttpRequest>(&encode(&http_req).unwrap()).unwrap(), http_req);
    let http_res = HttpResponse { status: 200, headers: vec![("content-type".to_owned(), "text/plain".to_owned())], body: b"ok".to_vec() };
    assert_eq!(decode::<HttpResponse>(&encode(&http_res).unwrap()).unwrap(), http_res);

    let kv_set = KvSetWithTtlRequest { store: "cache".to_owned(), key: "k".to_owned(), value: b"v".to_vec(), ttl_ms: 5_000 };
    assert_eq!(decode::<KvSetWithTtlRequest>(&encode(&kv_set).unwrap()).unwrap(), kv_set);
    let kv_inc = KvIncrementRequest { store: "cache".to_owned(), key: "n".to_owned(), delta: -2, ttl_ms: Some(1_000) };
    assert_eq!(decode::<KvIncrementRequest>(&encode(&kv_inc).unwrap()).unwrap(), kv_inc);
    let kv_page_req = cordis_package_sdk::services::kv::KvListKeysPageRequest { store: "cache".to_owned(), prefix: Some("p:".to_owned()), cursor: Some("p:1".to_owned()), limit: Some(10) };
    assert_eq!(decode::<cordis_package_sdk::services::kv::KvListKeysPageRequest>(&encode(&kv_page_req).unwrap()).unwrap(), kv_page_req);
    let kv_page_res = cordis_package_sdk::services::kv::KvListKeysPageResponse { keys: vec!["p:2".to_owned()], next_cursor: Some("p:2".to_owned()) };
    assert_eq!(decode::<cordis_package_sdk::services::kv::KvListKeysPageResponse>(&encode(&kv_page_res).unwrap()).unwrap(), kv_page_res);
    let kv_cas_res = cordis_package_sdk::services::kv::KvCompareAndSwapResponse { result: cordis_package_sdk::services::kv::KvCasResult::Conflict { current_version: Some(3) } };
    assert_eq!(decode::<cordis_package_sdk::services::kv::KvCompareAndSwapResponse>(&encode(&kv_cas_res).unwrap()).unwrap(), kv_cas_res);
    let kv_ver_res = cordis_package_sdk::services::kv::KvGetVersionedResponse { entry: Some(cordis_package_sdk::services::kv::KvVersionedValue { value: b"v".to_vec(), version: 4 }) };
    assert_eq!(decode::<cordis_package_sdk::services::kv::KvGetVersionedResponse>(&encode(&kv_ver_res).unwrap()).unwrap(), kv_ver_res);
    let kv_set_many = cordis_package_sdk::services::kv::KvSetManyRequest {
      store: "cache".to_owned(),
      entries: vec![cordis_package_sdk::services::kv::KvSetEntry { key: "k".to_owned(), value: b"v".to_vec(), ttl_ms: None }],
    };
    assert_eq!(decode::<cordis_package_sdk::services::kv::KvSetManyRequest>(&encode(&kv_set_many).unwrap()).unwrap(), kv_set_many);
    let kv_get_many = cordis_package_sdk::services::kv::KvGetManyResponse { values: vec![Some(b"v".to_vec()), None] };
    assert_eq!(decode::<cordis_package_sdk::services::kv::KvGetManyResponse>(&encode(&kv_get_many).unwrap()).unwrap(), kv_get_many);
    let kv_del_many = cordis_package_sdk::services::kv::KvDeleteManyResponse { deleted: 2 };
    assert_eq!(decode::<cordis_package_sdk::services::kv::KvDeleteManyResponse>(&encode(&kv_del_many).unwrap()).unwrap(), kv_del_many);

    let log_entry = LogEntry { level: LogLevel::Warn, target: "plug".to_owned(), message: "msg".to_owned(), fields: vec![("k".to_owned(), "v".to_owned())] };
    assert_eq!(decode::<LogEntry>(&encode(&log_entry).unwrap()).unwrap(), log_entry);

    let srv_req = HttpRequestEnvelope {
      method: "GET".to_owned(),
      url: "/items/1?q=a".to_owned(),
      path: "/items/1".to_owned(),
      query: vec![("q".to_owned(), "a".to_owned())],
      headers: vec![("accept".to_owned(), "*/*".to_owned())],
      params: BTreeMap::from([("id".to_owned(), "1".to_owned())]),
      body: Vec::new(),
    };
    assert_eq!(HttpRequestEnvelope::from_postcard(&srv_req.to_postcard().unwrap()).unwrap(), srv_req);
    let srv_res = HttpResponseEnvelope::ok_postcard(&"ok").unwrap();
    assert_eq!(HttpResponseEnvelope::from_postcard(&srv_res.to_postcard().unwrap()).unwrap(), srv_res);

    let frag_req = FragmentRequest { slot_id: 1, plugin: "p".to_owned(), fragment: "f".to_owned(), path: "/".to_owned(), props: vec![1, 2] };
    assert_eq!(decode::<FragmentRequest>(&encode(&frag_req).unwrap()).unwrap(), frag_req);
    let frag_res = FragmentResponse {
      slot_id: 1,
      head: vec![HeadElement::Meta { name: "x".to_owned(), content: "y".to_owned() }],
      body: FragmentBody::Nodes(vec![HtmlNode::element("div").attr("id", "main").child("hi")]),
    };
    assert_eq!(decode::<FragmentResponse>(&encode(&frag_res).unwrap()).unwrap(), frag_res);
    let tpl = TemplateValue::Map(BTreeMap::from([("ok".to_owned(), TemplateValue::from(true))]));
    assert_eq!(TemplateValue::from_postcard(&tpl.to_postcard().unwrap()).unwrap(), tpl);
    assert!(tpl.is_truthy());
    assert_eq!(tpl.type_name(), "map");
    assert_eq!(tpl.to_json_string(), r#"{"ok":true}"#);
    assert_eq!(DEFAULT_MAX_JSON_DEPTH, 128);
    assert!(tpl.alloc_weight_capped(64) > 0);

    let cfg_entries = [
      WasmConfigEntry { key: "num".to_owned(), value: WasmConfigValue::Int(42), nodes: Vec::new() },
      WasmConfigEntry { key: "name".to_owned(), value: WasmConfigValue::String("cordis".to_owned()), nodes: Vec::new() },
    ];
    assert_eq!(config_entry_str(&cfg_entries, "name"), Some("cordis"));
    assert_eq!(config_entry_str(&cfg_entries, "num"), None);
    assert_eq!(config_entry_str(&cfg_entries, "absent"), None);

    for lvl in [HostLogLevel::Trace, HostLogLevel::Debug, HostLogLevel::Info, HostLogLevel::Warn, HostLogLevel::Error] {
      assert_eq!(decode::<HostLogLevel>(&encode(&lvl).unwrap()).unwrap(), lvl);
    }

    let timer_req = ScheduleNamedTimerRequest {
      name: "job".to_owned(),
      kind: NamedTimerKind::Cron { expression: "0 * * * *".to_owned(), utc_offset_secs: 0 },
      policy: ConflictPolicy::Replace,
      event_name: "timer:tick".to_owned(),
      payload: b"tick".to_vec(),
    };
    assert_eq!(decode::<ScheduleNamedTimerRequest>(&encode(&timer_req).unwrap()).unwrap(), timer_req);
  }

  #[test]
  fn http_envelopes_bounded_and_postcard_methods_round_trip_and_enforce_bounds() {
    let req = HttpRequestEnvelope {
      method: "POST".to_owned(),
      url: "/v1/items?limit=5".to_owned(),
      path: "/v1/items".to_owned(),
      query: vec![("limit".to_owned(), "5".to_owned())],
      headers: vec![("content-type".to_owned(), "application/x-postcard".to_owned())],
      params: BTreeMap::from([("id".to_owned(), "7".to_owned())]),
      body: b"payload".to_vec(),
    };
    let req_bytes = req.to_postcard_bounded().expect("bounded request encode");
    assert_eq!(HttpRequestEnvelope::from_postcard_bounded(&req_bytes).unwrap(), req);
    assert_eq!(HttpRequestEnvelope::from_postcard(&req_bytes).unwrap(), req);

    let mut req_trailing = req_bytes;
    req_trailing.push(0x01);
    assert_eq!(HttpRequestEnvelope::from_postcard_bounded(&req_trailing), Err(GuestError::TrailingBytes { remaining: 1 }));
    assert_eq!(HttpRequestEnvelope::from_postcard(&req_trailing), Err(postcard::Error::DeserializeBadEncoding));

    let oversized_req = HttpRequestEnvelope { body: vec![0xAA; DEFAULT_MAX_WIRE_PAYLOAD_BYTES + 16], ..req.clone() };
    assert!(matches!(oversized_req.to_postcard_bounded(), Err(GuestError::PayloadTooLarge { limit: DEFAULT_MAX_WIRE_PAYLOAD_BYTES, .. })));
    assert_eq!(oversized_req.to_postcard(), Err(postcard::Error::SerializeBufferFull));
    let raw_oversized_req = postcard::to_allocvec(&oversized_req).expect("raw postcard encode");
    assert!(matches!(HttpRequestEnvelope::from_postcard_bounded(&raw_oversized_req), Err(GuestError::PayloadTooLarge { limit: DEFAULT_MAX_WIRE_PAYLOAD_BYTES, .. })));
    assert_eq!(HttpRequestEnvelope::from_postcard(&raw_oversized_req), Err(postcard::Error::DeserializeBadEncoding));

    let bad_req = HttpRequestEnvelope { headers: vec![("bad\r\nheader".to_owned(), "v".to_owned())], ..req };
    assert!(matches!(bad_req.to_postcard_bounded(), Err(GuestError::Postcard(postcard::Error::SerdeSerCustom))));

    let resp = HttpResponseEnvelope::ok(b"hello".to_vec()).header("x-id", "42");
    let resp_bytes = resp.to_postcard_bounded().expect("bounded response encode");
    assert_eq!(HttpResponseEnvelope::from_postcard_bounded(&resp_bytes).unwrap(), resp);
    assert_eq!(HttpResponseEnvelope::from_postcard(&resp_bytes).unwrap(), resp);

    let mut resp_trailing = resp_bytes;
    resp_trailing.push(0xFF);
    assert_eq!(HttpResponseEnvelope::from_postcard_bounded(&resp_trailing), Err(GuestError::TrailingBytes { remaining: 1 }));
    assert_eq!(HttpResponseEnvelope::from_postcard(&resp_trailing), Err(postcard::Error::DeserializeBadEncoding));

    let oversized_resp = HttpResponseEnvelope::ok(vec![0xBB; DEFAULT_MAX_WIRE_PAYLOAD_BYTES + 16]);
    assert!(matches!(oversized_resp.to_postcard_bounded(), Err(GuestError::PayloadTooLarge { limit: DEFAULT_MAX_WIRE_PAYLOAD_BYTES, .. })));
    assert_eq!(oversized_resp.to_postcard(), Err(postcard::Error::SerializeBufferFull));
    let raw_oversized_resp = postcard::to_allocvec(&oversized_resp).expect("raw postcard encode");
    assert!(matches!(HttpResponseEnvelope::from_postcard_bounded(&raw_oversized_resp), Err(GuestError::PayloadTooLarge { limit: DEFAULT_MAX_WIRE_PAYLOAD_BYTES, .. })));
    assert_eq!(HttpResponseEnvelope::from_postcard(&raw_oversized_resp), Err(postcard::Error::DeserializeBadEncoding));

    let ok_small = HttpResponseEnvelope::ok_postcard(&"small-body").expect("small ok_postcard");
    assert_eq!(ok_small.status, 200);
    assert_eq!(decode::<String>(&ok_small.body).unwrap(), "small-body");
    let oversized_body = vec![0xCCu8; DEFAULT_MAX_WIRE_PAYLOAD_BYTES + 16];
    assert_eq!(HttpResponseEnvelope::ok_postcard(&oversized_body), Err(postcard::Error::SerializeBufferFull));
  }

  #[test]
  fn wire_config_entries_round_trip() {
    let entries =
      vec![WasmConfigEntry { key: "nested".to_owned(), value: WasmConfigValue::Object(vec![WasmConfigField { key: "flag".to_owned(), node: 0 }]), nodes: vec![WasmConfigValue::Bool(true)] }];
    let encoded = encode(&entries).unwrap();
    let decoded: Vec<WasmConfigEntry> = decode(&encoded).unwrap();
    assert_eq!(decoded, entries);
  }

  #[test]
  fn ssr_head_elements_all_seven_variants_round_trip_and_byte_len() {
    use cordis_package_sdk::ssr::{HeadElement, HtmlNode};

    let elements = [
      (0u8, HeadElement::Meta { name: "description".into(), content: "cordis".into() }, 17usize),
      (1u8, HeadElement::Link { rel: "stylesheet".into(), href: "/app.css".into() }, 18usize),
      (2u8, HeadElement::Style("body{margin:0}".into()), 14usize),
      (3u8, HeadElement::PropertyMeta { property: "og:title".into(), content: "Cordis".into() }, 14usize),
      (4u8, HeadElement::Charset("utf-8".into()), 5usize),
      (5u8, HeadElement::HttpEquiv { http_equiv: "refresh".into(), content: "30".into() }, 9usize),
      (6u8, HeadElement::Preload { href: "/font.woff2".into(), as_type: "font".into(), crossorigin: Some("anonymous".into()) }, 24usize),
    ];

    for (expected_discriminant, element, expected_len) in elements {
      assert_eq!(element.byte_len(), expected_len);
      let encoded = encode(&element).expect("encode HeadElement");
      assert_eq!(encoded[0], expected_discriminant, "postcard discriminant mismatch for {element:?}");
      let decoded: HeadElement = decode(&encoded).expect("decode HeadElement");
      assert_eq!(decoded, element);
    }

    let preload_no_cors = HeadElement::Preload { href: "/hero.png".into(), as_type: "image".into(), crossorigin: None };
    assert_eq!(preload_no_cors.byte_len(), "/hero.png".len() + "image".len());

    // Deeply nested HtmlNode tree drops iteratively without stack overflow.
    let mut node = HtmlNode::text("leaf");
    for _ in 0..50_000 {
      node = HtmlNode::element("div").child(node);
    }
    drop(node);
  }
}

mod wit_contract {
  use std::path::Path;

  const POLYGLOT_EXAMPLES: &[&str] = &["wasm-plugin-c", "wasm-plugin-cpp", "wasm-plugin-go", "wasm-plugin-js", "wasm-plugin-python", "wasm-plugin-ts"];
  const STALE_WIT_MARKERS: &[&str] = &["cordis:plugin@0.2.0", "interface lifecycle", "on-http-request", "on-fs-watch", "on-ssr-head", "on-ssr-slot"];

  #[test]
  fn polyglot_examples_match_canonical_wit_byte_for_byte() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir.parent().and_then(Path::parent).expect("repository root");
    let examples_dir = repo_root.join("examples");

    let canonical_path = repo_root.join("crates/cordis-package-wasm/wit/plugin.wit");
    let canonical_bytes = std::fs::read(&canonical_path).expect("read canonical crates/cordis-package-wasm/wit/plugin.wit");
    let canonical_text = std::str::from_utf8(&canonical_bytes).expect("canonical WIT must be valid UTF-8");
    assert!(canonical_text.contains("package cordis:plugin@1.0.0;"));
    assert!(canonical_text.contains("world plugin {"));

    let shared_wit_path = examples_dir.join("wit/cordis-plugin.wit");
    let actual_bytes = std::fs::read(&shared_wit_path).unwrap_or_else(|e| panic!("failed to read {}: {e}", shared_wit_path.display()));
    assert_eq!(actual_bytes, canonical_bytes, "{} must be byte-identical to {}", shared_wit_path.display(), canonical_path.display());

    let actual_text = std::str::from_utf8(&actual_bytes).expect("example WIT must be valid UTF-8");
    for marker in STALE_WIT_MARKERS {
      assert!(!actual_text.contains(marker), "{} contains stale 0.2.0 symbol {marker:?}", shared_wit_path.display());
    }

    for example in POLYGLOT_EXAMPLES {
      let dup_wit_path = examples_dir.join(example).join("wit/cordis-plugin.wit");
      assert!(!dup_wit_path.exists(), "{} should use shared examples/wit/cordis-plugin.wit instead of a duplicate copy", dup_wit_path.display());
    }
  }

  #[test]
  fn examples_have_no_stale_0_2_0_references() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let repo_root = manifest_dir.parent().and_then(Path::parent).expect("repository root");
    let examples_dir = repo_root.join("examples");

    let files_to_check = [
      "wasm-plugin/Cargo.toml", "wasm-plugin/README.md", "wasmtime-plugin/README.md", "wasm-plugin-c/README.md", "wasm-plugin-c/src/plugin.c", "wasm-plugin-cpp/README.md",
      "wasm-plugin-cpp/src/plugin.cpp", "wasm-plugin-go/README.md", "wasm-plugin-go/main.go", "wasm-plugin-js/README.md", "wasm-plugin-js/src/plugin.js", "wasm-plugin-python/README.md",
      "wasm-plugin-python/app.py", "wasm-plugin-python/pyproject.toml", "wasm-plugin-ts/README.md", "wasm-plugin-ts/src/plugin.ts",
    ];

    for rel in files_to_check {
      let path = examples_dir.join(rel);
      let content = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));
      assert!(!content.contains("0.2.0"), "{} still references 0.2.0", path.display());
      assert!(!content.contains("lifecycle.on-event"), "{} still references lifecycle.on-event", path.display());
    }
  }
}
