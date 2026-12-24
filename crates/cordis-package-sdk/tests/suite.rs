#![forbid(unsafe_code)]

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

#[cfg(all(feature = "runtime", feature = "std"))]
mod rpc_contract {
  use cordis_package_sdk::prelude::*;
  use cordis_package_sdk::services::http::HttpStreamOpenResponse;
  use cordis_package_sdk::{HttpRequestStream as RootReqStream, HttpResponseStream as RootRespStream, KvStore as RootKvStore, Logger as RootLogger, env, fs, http, kv, server, ssr, timer, variables};

  const UNSUPPORTED_HOST_MSG: &str = "cordis:plugin/host@1.0.0 is only available on wasm32 targets";

  #[test]
  fn borrowed_rpc_request_tuples_match_owned_wire_structs_byte_for_byte() {
    fn assert_wire_parity<B: Serialize, O: Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug>(borrowed: &B, owned: &O) {
      let borrowed_bytes = encode(borrowed).expect("encode borrowed");
      let owned_bytes = encode(owned).expect("encode owned");
      assert_eq!(borrowed_bytes, owned_bytes);
      let decoded: O = decode(&borrowed_bytes).expect("decode borrowed into owned");
      assert_eq!(decoded, *owned);
    }

    assert_wire_parity(&("/a/b",), &fs::ReadFileRequest { path: String::from("/a/b") });
    assert_wire_parity(&("/a/b",), &fs::StatRequest { path: String::from("/a/b") });
    assert_wire_parity(&("/a/b",), &fs::ReadDirRequest { path: String::from("/a/b") });
    assert_wire_parity(&("/w", b"bytes".as_slice()), &fs::WriteFileRequest { path: String::from("/w"), data: b"bytes".to_vec() });
    assert_wire_parity(&("/d", true), &fs::MkdirRequest { path: String::from("/d"), recursive: true });
    assert_wire_parity(&("/r", true, false), &fs::RemoveRequest { path: String::from("/r"), recursive: true, force: false });
    assert_wire_parity(&("/old", "/new"), &fs::RenameRequest { from: String::from("/old"), to: String::from("/new") });
    assert_wire_parity(&("GET", "https://example.test/ping", &[] as &[(&str, &str)], &[] as &[u8], None::<u64>), &http::HttpRequest::get("https://example.test/ping"));
    assert_wire_parity(&("POST", "https://example.test/raw", &[] as &[(&str, &str)], b"abc".as_slice(), None::<u64>), &http::HttpRequest::post("https://example.test/raw").body(b"abc".to_vec()));
    let postcard_body = encode(&42u32).unwrap();
    assert_wire_parity(
      &("POST", "https://example.test/rpc", &[("content-type", server::POSTCARD_CONTENT_TYPE)][..], postcard_body.as_slice(), Some(1500u64)),
      &http::HttpRequest::post("https://example.test/rpc").body_postcard(&42u32).unwrap().timeout_ms(1500),
    );
    assert_wire_parity(&(9u64, b"abc".as_slice()), &http::HttpStreamWriteRequest { stream_id: 9, chunk: b"abc".to_vec() });
    assert_wire_parity(&(logger::LogLevel::Trace, "sdk", "hello", &[("k", "v")][..]), &logger::LogEntry::trace("sdk", "hello").field("k", "v"));
    assert_wire_parity(&("nightly",), &timer::NamedTimerRequest { name: String::from("nightly") });
    assert_wire_parity(&("RUST_LOG",), &env::EnvGetRequest { key: String::from("RUST_LOG") });
    assert_wire_parity(&("s", "k"), &kv::KvGetRequest { store: String::from("s"), key: String::from("k") });
    assert_wire_parity(&("s", "k"), &kv::KvDeleteRequest { store: String::from("s"), key: String::from("k") });
    assert_wire_parity(&("s", "k"), &kv::KvExistsRequest { store: String::from("s"), key: String::from("k") });
    assert_wire_parity(&("s",), &kv::KvListKeysRequest { store: String::from("s") });
    assert_wire_parity(&("s", "pre:"), &kv::KvListKeysPrefixRequest { store: String::from("s"), prefix: String::from("pre:") });
    assert_wire_parity(&("s", "k", b"val".as_slice()), &kv::KvSetRequest { store: String::from("s"), key: String::from("k"), value: b"val".to_vec() });
    assert_wire_parity(&("s", "k", b"val".as_slice(), 5_000u64), &kv::KvSetWithTtlRequest { store: String::from("s"), key: String::from("k"), value: b"val".to_vec(), ttl_ms: 5_000 });
    assert_wire_parity(&("s", "cnt", -3i64, Some(1_000u64)), &kv::KvIncrementRequest { store: String::from("s"), key: String::from("cnt"), delta: -3, ttl_ms: Some(1_000) });
    assert_wire_parity(&("API_URL",), &variables::VariableGetRequest { key: String::from("API_URL") });
    assert_wire_parity(&("GET", "/items", "ev.items"), &server::RegisterRouteRequest { method: String::from("GET"), path: String::from("/items"), event_name: String::from("ev.items") });
    assert_wire_parity(&("head.seo", 10i32), &ssr::RegisterHeadHookRequest { event_name: String::from("head.seo"), priority: 10 });
  }

  #[test]
  fn rpc_clients_accept_borrowed_and_owned_inputs_and_enforce_wire_bounds() {
    let owned_path = String::from("/tmp/file");
    let owned_bytes = b"hello".to_vec();

    assert_eq!(rpc::fs::read_file("/tmp/file").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::fs::read_file(&owned_path).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::fs::write_file("/tmp/file", b"hello").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::fs::write_file(owned_path.clone(), owned_bytes.clone()).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::fs::stat("/tmp/file").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::fs::read_dir("/tmp").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::fs::mkdir("/tmp/dir", true).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::fs::remove("/tmp/dir", true, true).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::fs::rename("/a", "/b").unwrap_err(), UNSUPPORTED_HOST_MSG);

    assert_eq!(rpc::http::request(&http::HttpRequest::get("https://example.test/")).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::http::stream_open(&http::HttpStreamOpenRequest::get("https://example.test/stream")).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::http::stream_read(1, Some(64)).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::http::stream_close(1).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(
      rpc::http::stream_request_open(&http::HttpStreamRequestOpenRequest { method: String::from("POST"), url: String::from("https://example.test/up"), headers: Vec::new(), timeout_ms: None })
        .unwrap_err(),
      UNSUPPORTED_HOST_MSG
    );
    assert_eq!(rpc::http::stream_write(1, b"chunk").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::http::stream_write(1, owned_bytes.clone()).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::http::stream_finish(1).unwrap_err(), UNSUPPORTED_HOST_MSG);

    assert_eq!(rpc::timer::schedule(&timer::ScheduleTimerRequest { delay_ms: 10, event_name: String::from("t:ev"), payload: Vec::new(), repeat: false }).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::timer::cancel(1).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(
      rpc::timer::schedule_cron(&timer::ScheduleCronRequest { expression: String::from("* * * * *"), utc_offset_secs: 0, event_name: String::from("t:cron"), payload: Vec::new() }).unwrap_err(),
      UNSUPPORTED_HOST_MSG
    );
    assert_eq!(
      rpc::timer::schedule_named(&timer::ScheduleNamedTimerRequest {
        name: String::from("job"),
        kind: timer::NamedTimerKind::Timeout { delay_ms: 10 },
        policy: timer::ConflictPolicy::Reject,
        event_name: String::from("t:named"),
        payload: Vec::new(),
      })
      .unwrap_err(),
      UNSUPPORTED_HOST_MSG
    );
    assert_eq!(rpc::timer::cancel_named("job").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::timer::pause_named("job").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::timer::resume_named("job").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::timer::get_named("job").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::timer::list_named().unwrap_err(), UNSUPPORTED_HOST_MSG);

    assert_eq!(rpc::logger::log(&logger::LogEntry { level: logger::LogLevel::Info, target: String::from("sdk"), message: String::from("hi"), fields: Vec::new() }).unwrap_err(), UNSUPPORTED_HOST_MSG);

    assert_eq!(rpc::env::get("HOME").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::env::list().unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::variables::get("TOKEN").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::variables::list().unwrap_err(), UNSUPPORTED_HOST_MSG);

    assert_eq!(rpc::kv::get("s", "k").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::kv::set("s", "k", b"v").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::kv::set_with_ttl("s", "k", &owned_bytes, 1000).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::kv::delete("s", "k").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::kv::exists("s", "k").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::kv::list_keys("s").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::kv::list_keys_prefix("s", "p:").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::kv::increment("s", "k", 1, None).unwrap_err(), UNSUPPORTED_HOST_MSG);

    assert_eq!(rpc::server::register_route("GET", "/x", "ev.x").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::server::register_streaming_route("GET", "/y", "ev.y").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::server::unregister_route(1).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::ssr::register_head_hook("head.x", 0).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::ssr::unregister_head_hook(1).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::ssr::register_slot_provider("slot", ssr::SlotProviderSource::Text(String::from("hi")), 0).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::ssr::unregister_slot_provider(1).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::ssr::render_fragment(&ssr::RenderFragmentRequest { fragment: String::from("f"), path: String::from("/"), props: Vec::new() }).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::ssr::render_template(&ssr::RenderTemplateRequest { template_id: String::from("t"), props: Vec::new() }).unwrap_err(), UNSUPPORTED_HOST_MSG);

    let oversized = vec![0u8; MAX_WIRE_PAYLOAD_BYTES + 1];
    let err = rpc::fs::write_file("/big", &oversized).unwrap_err();
    assert!(err.contains("exceeds limit"), "expected PayloadTooLarge error, got: {err}");
    let err = rpc::kv::set("s", "big", &oversized).unwrap_err();
    assert!(err.contains("exceeds limit"), "expected PayloadTooLarge error, got: {err}");
  }

  #[test]
  fn kv_store_scoped_handle_typed_helpers_and_wire_bounds() {
    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct Profile {
      id: u64,
      name: String,
    }

    let store = KvStore::open("sessions");
    let owned_store = RootKvStore::open(String::from("sessions"));
    assert_eq!(store, owned_store);
    assert_eq!(store.clone().name(), "sessions");
    assert!(format!("{store:?}").contains("sessions"));

    let key = String::from("user:1");
    let val_bytes = b"raw-bytes".to_vec();
    let profile = Profile { id: 7, name: String::from("alice") };

    assert_eq!(store.get("user:1").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.get(&key).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.set("user:1", b"v").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.set(&key, &val_bytes).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.set_with_ttl(&key, &val_bytes, 5_000).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.delete("user:1").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.exists("user:1").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.list_keys().unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.list_keys_prefix("user:").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.increment("counter", 1, Some(1_000)).unwrap_err(), UNSUPPORTED_HOST_MSG);

    assert_eq!(store.get_postcard::<Profile>("user:1").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.set_postcard("user:1", &profile).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.set_postcard_with_ttl("user:1", &profile, 60_000).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.get_str("greeting").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.set_str("greeting", "hello").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(store.set_str(&key, String::from("owned")).unwrap_err(), UNSUPPORTED_HOST_MSG);

    let oversized = vec![0u8; MAX_WIRE_PAYLOAD_BYTES + 1];
    let oversized_str = "x".repeat(MAX_WIRE_PAYLOAD_BYTES + 1);
    assert!(store.set_postcard("big", &oversized).unwrap_err().contains("exceeds limit"));
    assert!(store.set_postcard_with_ttl("big", &oversized, 1_000).unwrap_err().contains("exceeds limit"));
    assert!(store.set_str("big", &oversized_str).unwrap_err().contains("exceeds limit"));
    assert!(store.set("big", &oversized).unwrap_err().contains("exceeds limit"));
    assert!(store.set_with_ttl("big", &oversized, 1_000).unwrap_err().contains("exceeds limit"));
  }

  #[test]
  fn rpc_logger_level_helpers_and_scoped_logger_handle() {
    use std::cell::RefCell;
    use std::rc::Rc;

    let captured = Rc::new(RefCell::new(Vec::<logger::LogEntry>::new()));
    let captured_cb = Rc::clone(&captured);

    let scoped = Logger::new("auth").with_field("service", "oauth").with_fields([("region", "us-west")]);
    let root_scoped = RootLogger::new(String::from("auth")).with_field("service", "oauth").with_field("region", "us-west");
    assert_eq!(scoped, root_scoped);
    assert_eq!(scoped.clone().target(), "auth");
    assert_eq!(scoped.default_fields(), &[(String::from("service"), String::from("oauth")), (String::from("region"), String::from("us-west"))]);
    assert!(format!("{scoped:?}").contains("auth"));
    assert_eq!(scoped.entry(logger::LogLevel::Info, "boot"), logger::LogEntry::info("auth", "boot").field("service", "oauth").field("region", "us-west"));

    // Without a host handler, all logger helpers return UNSUPPORTED_HOST_MSG.
    assert_eq!(rpc::logger::error("t", "e").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::logger::warn("t", "w").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::logger::info("t", "i").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::logger::debug("t", "d").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::logger::trace("t", "tr").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(scoped.info("no host").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(scoped.trace_with("no host", [("k", "v")]).unwrap_err(), UNSUPPORTED_HOST_MSG);

    let oversized_msg = "x".repeat(MAX_WIRE_PAYLOAD_BYTES + 1);
    assert!(rpc::logger::info("t", &oversized_msg).unwrap_err().contains("exceeds limit"));
    assert!(scoped.error(&oversized_msg).unwrap_err().contains("exceeds limit"));

    cordis_package_sdk::runtime::with_host_call_handler(
      move |service, method, payload| {
        assert_eq!(service, SERVICE_LOGGER);
        assert_eq!(method, "log");
        let entry: logger::LogEntry = decode(payload).map_err(|e| e.to_string())?;
        captured_cb.borrow_mut().push(entry);
        Ok(Vec::new())
      },
      || {
        rpc::logger::error("rpc", "e").unwrap();
        rpc::logger::warn("rpc", "w").unwrap();
        rpc::logger::info("rpc", "i").unwrap();
        rpc::logger::debug("rpc", "d").unwrap();
        rpc::logger::trace("rpc", "tr").unwrap();

        scoped.error("se").unwrap();
        scoped.warn("sw").unwrap();
        scoped.info("si").unwrap();
        scoped.debug("sd").unwrap();
        scoped.trace("str").unwrap();

        scoped.error_with("ew", [("code", "500")]).unwrap();
        scoped.warn_with("ww", [("retry", "1")]).unwrap();
        scoped.info_with("iw", [("user", "alice")]).unwrap();
        scoped.debug_with("dw", [("ms", "12")]).unwrap();
        scoped.trace_with("tw", [("span", "s1"), ("parent", "s0")]).unwrap();
      },
    );

    let entries = captured.borrow();
    assert_eq!(entries.len(), 15);
    assert_eq!(entries[0], logger::LogEntry::error("rpc", "e"));
    assert_eq!(entries[1], logger::LogEntry::warn("rpc", "w"));
    assert_eq!(entries[2], logger::LogEntry::info("rpc", "i"));
    assert_eq!(entries[3], logger::LogEntry::debug("rpc", "d"));
    assert_eq!(entries[4], logger::LogEntry::trace("rpc", "tr"));

    let base_fields = [("service", "oauth"), ("region", "us-west")];
    assert_eq!(entries[5], logger::LogEntry::error("auth", "se").fields(base_fields));
    assert_eq!(entries[6], logger::LogEntry::warn("auth", "sw").fields(base_fields));
    assert_eq!(entries[7], logger::LogEntry::info("auth", "si").fields(base_fields));
    assert_eq!(entries[8], logger::LogEntry::debug("auth", "sd").fields(base_fields));
    assert_eq!(entries[9], logger::LogEntry::trace("auth", "str").fields(base_fields));

    assert_eq!(entries[10], logger::LogEntry::error("auth", "ew").fields(base_fields).field("code", "500"));
    assert_eq!(entries[11], logger::LogEntry::warn("auth", "ww").fields(base_fields).field("retry", "1"));
    assert_eq!(entries[12], logger::LogEntry::info("auth", "iw").fields(base_fields).field("user", "alice"));
    assert_eq!(entries[13], logger::LogEntry::debug("auth", "dw").fields(base_fields).field("ms", "12"));
    assert_eq!(entries[14], logger::LogEntry::trace("auth", "tw").fields(base_fields).fields([("span", "s1"), ("parent", "s0")]));

    // Default fields on `scoped` remain untouched after per-call field logging.
    assert_eq!(scoped.default_fields().len(), 2);
  }

  #[test]
  fn http_request_stream_write_returns_u32_and_read_all_clamps_u32_limit() {
    use std::cell::RefCell;
    use std::rc::Rc;

    let seen_max_bytes = Rc::new(RefCell::new(Vec::<Option<u32>>::new()));
    let seen_max_bytes_cb = Rc::clone(&seen_max_bytes);

    cordis_package_sdk::runtime::with_host_call_handler(
      move |service, method, payload| match (service, method) {
        (SERVICE_HTTP, "stream_write") => {
          let req: http::HttpStreamWriteRequest = decode(payload).map_err(|e| e.to_string())?;
          assert_eq!(req.stream_id, 11);
          assert_eq!(req.chunk, b"hello");
          encode(&http::HttpStreamWriteResponse { written: 5u32 }).map_err(|e| e.to_string())
        }
        (SERVICE_HTTP, "stream_read") => {
          let req: http::HttpStreamReadRequest = decode(payload).map_err(|e| e.to_string())?;
          seen_max_bytes_cb.borrow_mut().push(req.max_bytes);
          encode(&http::HttpStreamReadResponse { chunk: b"ok".to_vec(), eof: true }).map_err(|e| e.to_string())
        }
        (SERVICE_HTTP, "stream_close") => encode(&http::HttpStreamCloseResponse { closed: true }).map_err(|e| e.to_string()),
        _ => Err(format!("unexpected RPC {service}.{method}")),
      },
      || {
        let mut req_stream = HttpRequestStream::from_stream_id(11);
        let written: u32 = req_stream.write(b"hello").expect("u32 written");
        assert_eq!(written, 5u32);
        let _ = req_stream.close();

        let mut resp_stream = HttpResponseStream::from_stream_id(12);
        assert_eq!(resp_stream.read_all(usize::MAX).expect("read_all with usize::MAX"), b"ok");
      },
    );

    assert_eq!(*seen_max_bytes.borrow(), vec![Some(u32::MAX)]);
  }

  #[test]
  fn http_shortcuts_and_raii_stream_guards_enforce_close_idempotency_and_drop() {
    #[derive(Serialize)]
    struct Body {
      ok: bool,
    }

    let owned_url = String::from("https://example.test/ping");
    assert_eq!(rpc::http::get("https://example.test/ping").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::http::get(&owned_url).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::http::post_bytes("https://example.test/raw", b"abc".to_vec()).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(rpc::http::post_postcard("https://example.test/rpc", &Body { ok: true }).unwrap_err(), UNSUPPORTED_HOST_MSG);

    let oversized = vec![0u8; MAX_WIRE_PAYLOAD_BYTES + 1];
    assert!(rpc::http::post_bytes("https://example.test/big", oversized.clone()).unwrap_err().contains("exceeds limit"));
    assert!(rpc::http::post_postcard("https://example.test/big", &oversized).unwrap_err().contains("exceeds limit"));

    assert_eq!(HttpResponseStream::open(&http::HttpStreamOpenRequest::get("https://example.test/stream")).unwrap_err(), UNSUPPORTED_HOST_MSG);

    let open_resp = HttpStreamOpenResponse { stream_id: 42, status: 200, headers: vec![(String::from("Content-Type"), String::from("text/plain")), (String::from("X-Trace"), String::from("abc"))] };
    let mut resp_stream: HttpResponseStream = open_resp.into();
    assert_eq!(resp_stream.stream_id(), 42);
    assert_eq!(resp_stream.status(), 200);
    assert!(resp_stream.is_success());
    assert!(!resp_stream.is_client_error());
    assert!(!resp_stream.is_server_error());
    assert_eq!(resp_stream.header("content-type"), Some("text/plain"));
    assert_eq!(resp_stream.header("X-TRACE"), Some("abc"));
    assert_eq!(resp_stream.header("x-missing"), None);
    assert_eq!(resp_stream.headers(), &[(String::from("Content-Type"), String::from("text/plain")), (String::from("X-Trace"), String::from("abc"))]);
    assert!(!resp_stream.is_closed());
    assert_eq!(resp_stream.read(Some(1024)).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(resp_stream.read(None).unwrap_err(), UNSUPPORTED_HOST_MSG);

    assert_eq!(resp_stream.close().unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert!(resp_stream.is_closed());
    assert!(!resp_stream.close().unwrap());
    assert!(resp_stream.read(Some(64)).unwrap_err().contains("already closed"));
    assert!(resp_stream.read_all(1024).unwrap_err().contains("already closed"));
    drop(resp_stream);

    let mut err_404: HttpResponseStream = HttpStreamOpenResponse { stream_id: 43, status: 404, headers: Vec::new() }.into();
    assert!(!err_404.is_success());
    assert!(err_404.is_client_error());
    assert!(!err_404.is_server_error());
    assert_eq!(err_404.read_all(64).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert!(err_404.is_closed());

    let err_503: HttpResponseStream = HttpStreamOpenResponse { stream_id: 44, status: 503, headers: Vec::new() }.into();
    assert!(!err_503.is_success());
    assert!(!err_503.is_client_error());
    assert!(err_503.is_server_error());
    drop(err_503);

    let unclosed_resp = RootRespStream::from_stream_id(99);
    assert_eq!(unclosed_resp.stream_id(), 99);
    assert_eq!(unclosed_resp.status(), 0);
    assert!(unclosed_resp.headers().is_empty());
    assert!(!unclosed_resp.is_closed());
    drop(unclosed_resp);

    let req_open = http::HttpStreamRequestOpenRequest { method: String::from("POST"), url: String::from("https://example.test/upload"), headers: Vec::new(), timeout_ms: Some(5_000) };
    assert_eq!(HttpRequestStream::open(&req_open).unwrap_err(), UNSUPPORTED_HOST_MSG);

    let mut req_stream = RootReqStream::from_stream_id(7);
    assert_eq!(req_stream.stream_id(), 7);
    assert!(!req_stream.is_closed());
    assert_eq!(req_stream.write(b"part-1").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(req_stream.write(vec![1u8, 2, 3]).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert!(req_stream.write(&oversized).unwrap_err().contains("exceeds limit"));

    assert_eq!(req_stream.close().unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert!(req_stream.is_closed());
    assert!(!req_stream.close().unwrap());
    assert!(req_stream.write(b"after-close").unwrap_err().contains("already closed"));
    assert!(req_stream.finish().unwrap_err().contains("already closed"));

    let finish_stream = HttpRequestStream::from_stream_id(8);
    assert_eq!(finish_stream.finish().unwrap_err(), UNSUPPORTED_HOST_MSG);

    let unclosed_req = HttpRequestStream::from_stream_id(9);
    drop(unclosed_req);
  }

  #[test]
  fn http_response_stream_eof_marks_closed_and_skips_stream_close_rpc_on_drop() {
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::rc::Rc;

    let close_calls = Rc::new(RefCell::new(Vec::<u64>::new()));
    let chunks = Rc::new(RefCell::new(VecDeque::from([http::HttpStreamReadResponse { chunk: b"hello ".to_vec(), eof: false }, http::HttpStreamReadResponse { chunk: b"world".to_vec(), eof: true }])));

    let close_calls_cb = Rc::clone(&close_calls);
    let chunks_cb = Rc::clone(&chunks);
    cordis_package_sdk::runtime::with_host_call_handler(
      move |service, method, payload| match (service, method) {
        (SERVICE_HTTP, "stream_read") => {
          let req: http::HttpStreamReadRequest = decode(payload).map_err(|e| e.to_string())?;
          assert_eq!(req.stream_id, 42);
          let resp = chunks_cb.borrow_mut().pop_front().ok_or_else(|| String::from("HTTP stream 42 not found or already closed"))?;
          encode(&resp).map_err(|e| e.to_string())
        }
        (SERVICE_HTTP, "stream_close") => {
          let req: http::HttpStreamCloseRequest = decode(payload).map_err(|e| e.to_string())?;
          close_calls_cb.borrow_mut().push(req.stream_id);
          encode(&http::HttpStreamCloseResponse { closed: true }).map_err(|e| e.to_string())
        }
        _ => Err(format!("unexpected RPC {service}.{method}")),
      },
      || {
        let mut stream = HttpResponseStream::from_stream_id(42);
        assert!(!stream.is_closed());

        let first = stream.read(Some(64)).expect("first chunk");
        assert_eq!(first.chunk, b"hello ");
        assert!(!first.eof);
        assert!(!stream.is_closed());

        let second = stream.read(Some(64)).expect("eof chunk");
        assert_eq!(second.chunk, b"world");
        assert!(second.eof);
        assert!(stream.is_closed());

        assert!(!stream.close().expect("close after EOF is a no-op"));
        assert!(stream.read(Some(64)).unwrap_err().contains("already closed"));
        drop(stream);
      },
    );

    assert!(close_calls.borrow().is_empty(), "expected zero http.stream_close RPCs after EOF, got {:?}", *close_calls.borrow());
  }

  #[test]
  fn http_response_stream_read_all_eof_sends_zero_stream_close_rpcs() {
    use std::cell::RefCell;
    use std::collections::VecDeque;
    use std::rc::Rc;

    let close_calls = Rc::new(RefCell::new(Vec::<u64>::new()));
    let chunks =
      Rc::new(RefCell::new(VecDeque::from([http::HttpStreamReadResponse { chunk: b"part-1-".to_vec(), eof: false }, http::HttpStreamReadResponse { chunk: b"part-2".to_vec(), eof: true }])));

    let close_calls_cb = Rc::clone(&close_calls);
    let chunks_cb = Rc::clone(&chunks);
    cordis_package_sdk::runtime::with_host_call_handler(
      move |service, method, payload| match (service, method) {
        (SERVICE_HTTP, "stream_read") => {
          let _req: http::HttpStreamReadRequest = decode(payload).map_err(|e| e.to_string())?;
          let resp = chunks_cb.borrow_mut().pop_front().ok_or_else(|| String::from("HTTP stream 55 not found or already closed"))?;
          encode(&resp).map_err(|e| e.to_string())
        }
        (SERVICE_HTTP, "stream_close") => {
          let req: http::HttpStreamCloseRequest = decode(payload).map_err(|e| e.to_string())?;
          close_calls_cb.borrow_mut().push(req.stream_id);
          encode(&http::HttpStreamCloseResponse { closed: true }).map_err(|e| e.to_string())
        }
        _ => Err(format!("unexpected RPC {service}.{method}")),
      },
      || {
        let mut stream = HttpResponseStream::from_stream_id(55);
        let body = stream.read_all(128).expect("read_all to EOF");
        assert_eq!(body, b"part-1-part-2");
        assert!(stream.is_closed());
        drop(stream);
      },
    );

    assert!(close_calls.borrow().is_empty(), "expected zero http.stream_close RPCs after read_all EOF, got {:?}", *close_calls.borrow());
  }

  #[test]
  fn http_response_stream_host_closed_error_marks_closed_and_skips_drop_close_while_open_drop_closes() {
    use std::cell::RefCell;
    use std::rc::Rc;

    let close_calls = Rc::new(RefCell::new(Vec::<u64>::new()));
    let close_calls_cb = Rc::clone(&close_calls);

    cordis_package_sdk::runtime::with_host_call_handler(
      move |service, method, payload| match (service, method) {
        (SERVICE_HTTP, "stream_read") => {
          let req: http::HttpStreamReadRequest = decode(payload).map_err(|e| e.to_string())?;
          match req.stream_id {
            70 => Err(String::from("HTTP stream 70 not found or already closed")),
            71 => Err(String::from("HTTP stream 71 timed out after 5000ms")),
            _ => encode(&http::HttpStreamReadResponse { chunk: b"open".to_vec(), eof: false }).map_err(|e| e.to_string()),
          }
        }
        (SERVICE_HTTP, "stream_close") => {
          let req: http::HttpStreamCloseRequest = decode(payload).map_err(|e| e.to_string())?;
          close_calls_cb.borrow_mut().push(req.stream_id);
          encode(&http::HttpStreamCloseResponse { closed: true }).map_err(|e| e.to_string())
        }
        _ => Err(format!("unexpected RPC {service}.{method}")),
      },
      || {
        let mut closed_by_host = HttpResponseStream::from_stream_id(70);
        assert!(closed_by_host.read(Some(64)).unwrap_err().contains("already closed"));
        assert!(closed_by_host.is_closed());
        drop(closed_by_host);

        let mut timed_out = HttpResponseStream::from_stream_id(71);
        assert!(timed_out.read(Some(64)).unwrap_err().contains("timed out"));
        assert!(timed_out.is_closed());
        drop(timed_out);

        // Control: an open stream dropped before EOF still sends http.stream_close once.
        let mut still_open = HttpResponseStream::from_stream_id(72);
        let chunk = still_open.read(Some(64)).expect("non-eof chunk");
        assert_eq!(chunk.chunk, b"open");
        assert!(!still_open.is_closed());
        drop(still_open);
      },
    );

    assert_eq!(*close_calls.borrow(), vec![72]);
  }

  #[test]
  fn http_response_stream_read_all_enforces_exact_max_bytes_and_overflow_boundaries() {
    use std::cell::RefCell;
    use std::collections::{BTreeMap, VecDeque};
    use std::rc::Rc;

    let close_calls = Rc::new(RefCell::new(Vec::<u64>::new()));
    let streams = Rc::new(RefCell::new(BTreeMap::from([
      (56u64, VecDeque::from([http::HttpStreamReadResponse { chunk: b"part-1-".to_vec(), eof: false }, http::HttpStreamReadResponse { chunk: b"part-2".to_vec(), eof: true }])),
      (57u64, VecDeque::from([http::HttpStreamReadResponse { chunk: b"part-1-".to_vec(), eof: false }, http::HttpStreamReadResponse { chunk: b"part-2!".to_vec(), eof: false }])),
      (58u64, VecDeque::from([http::HttpStreamReadResponse { chunk: Vec::new(), eof: true }])),
      (59u64, VecDeque::from([http::HttpStreamReadResponse { chunk: b"x".to_vec(), eof: false }])),
    ])));

    let close_calls_cb = Rc::clone(&close_calls);
    let streams_cb = Rc::clone(&streams);
    cordis_package_sdk::runtime::with_host_call_handler(
      move |service, method, payload| match (service, method) {
        (SERVICE_HTTP, "stream_read") => {
          let req: http::HttpStreamReadRequest = decode(payload).map_err(|e| e.to_string())?;
          let resp = streams_cb.borrow_mut().get_mut(&req.stream_id).and_then(VecDeque::pop_front).ok_or_else(|| format!("HTTP stream {} not found or already closed", req.stream_id))?;
          encode(&resp).map_err(|e| e.to_string())
        }
        (SERVICE_HTTP, "stream_close") => {
          let req: http::HttpStreamCloseRequest = decode(payload).map_err(|e| e.to_string())?;
          close_calls_cb.borrow_mut().push(req.stream_id);
          encode(&http::HttpStreamCloseResponse { closed: true }).map_err(|e| e.to_string())
        }
        _ => Err(format!("unexpected RPC {service}.{method}")),
      },
      || {
        let mut exact = HttpResponseStream::from_stream_id(56);
        assert_eq!(exact.read_all(13).expect("exact max_bytes succeeds"), b"part-1-part-2");
        assert!(exact.is_closed());
        drop(exact);

        let mut overflow = HttpResponseStream::from_stream_id(57);
        assert_eq!(overflow.read_all(13).unwrap_err(), "http response stream exceeded max_bytes limit (14 > 13)");
        assert!(overflow.is_closed());
        drop(overflow);

        let mut zero_exact = HttpResponseStream::from_stream_id(58);
        assert!(zero_exact.read_all(0).expect("zero max_bytes with empty EOF succeeds").is_empty());
        assert!(zero_exact.is_closed());
        drop(zero_exact);

        let mut zero_overflow = HttpResponseStream::from_stream_id(59);
        assert_eq!(zero_overflow.read_all(0).unwrap_err(), "http response stream exceeded max_bytes limit (1 > 0)");
        assert!(zero_overflow.is_closed());
        drop(zero_overflow);
      },
    );

    assert_eq!(*close_calls.borrow(), vec![57, 59]);
  }

  #[test]
  fn http_response_stream_non_terminal_read_error_stays_open_and_closes_on_drop() {
    use std::cell::RefCell;
    use std::rc::Rc;

    let close_calls = Rc::new(RefCell::new(Vec::<u64>::new()));
    let close_calls_cb = Rc::clone(&close_calls);

    cordis_package_sdk::runtime::with_host_call_handler(
      move |service, method, payload| match (service, method) {
        (SERVICE_HTTP, "stream_read") => {
          let req: http::HttpStreamReadRequest = decode(payload).map_err(|e| e.to_string())?;
          assert_eq!(req.stream_id, 73);
          Err(String::from("upstream read temporarily interrupted"))
        }
        (SERVICE_HTTP, "stream_close") => {
          let req: http::HttpStreamCloseRequest = decode(payload).map_err(|e| e.to_string())?;
          close_calls_cb.borrow_mut().push(req.stream_id);
          encode(&http::HttpStreamCloseResponse { closed: true }).map_err(|e| e.to_string())
        }
        _ => Err(format!("unexpected RPC {service}.{method}")),
      },
      || {
        let mut stream = HttpResponseStream::from_stream_id(73);
        assert_eq!(stream.read(Some(64)).unwrap_err(), "upstream read temporarily interrupted");
        assert!(!stream.is_closed());
        assert!(close_calls.borrow().is_empty());
        drop(stream);
      },
    );

    assert_eq!(*close_calls.borrow(), vec![73]);
  }

  #[test]
  fn http_request_stream_finish_transfers_raii_ownership_and_supports_empty_body() {
    use std::cell::RefCell;
    use std::rc::Rc;

    let events = Rc::new(RefCell::new(Vec::<(&'static str, u64)>::new()));
    let close_calls = Rc::new(RefCell::new(Vec::<u64>::new()));
    let next_req_id = Rc::new(RefCell::new(101u64));

    let events_cb = Rc::clone(&events);
    let close_calls_cb = Rc::clone(&close_calls);
    let next_req_id_cb = Rc::clone(&next_req_id);

    cordis_package_sdk::runtime::with_host_call_handler(
      move |service, method, payload| match (service, method) {
        (SERVICE_HTTP, "stream_request_open") => {
          let req: http::HttpStreamRequestOpenRequest = decode(payload).map_err(|e| e.to_string())?;
          assert_eq!(req.method, "POST");
          let mut id_guard = next_req_id_cb.borrow_mut();
          let stream_id = *id_guard;
          *id_guard += 1;
          events_cb.borrow_mut().push(("open", stream_id));
          encode(&http::HttpStreamRequestOpenResponse { stream_id }).map_err(|e| e.to_string())
        }
        (SERVICE_HTTP, "stream_write") => {
          let req: http::HttpStreamWriteRequest = decode(payload).map_err(|e| e.to_string())?;
          events_cb.borrow_mut().push(("write", req.stream_id));
          encode(&http::HttpStreamWriteResponse { written: u32::try_from(req.chunk.len()).expect("chunk len fits u32") }).map_err(|e| e.to_string())
        }
        (SERVICE_HTTP, "stream_finish") => {
          let req: http::HttpStreamFinishRequest = decode(payload).map_err(|e| e.to_string())?;
          events_cb.borrow_mut().push(("finish", req.stream_id));
          let resp = match req.stream_id {
            101 => HttpStreamOpenResponse {
              stream_id: 201,
              status: 201,
              headers: vec![(String::from("Content-Type"), String::from("application/octet-stream")), (String::from("X-Upload"), String::from("ok"))],
            },
            102 => HttpStreamOpenResponse { stream_id: 202, status: 204, headers: vec![(String::from("X-Empty"), String::from("true"))] },
            103 => HttpStreamOpenResponse { stream_id: 203, status: 200, headers: Vec::new() },
            104 => HttpStreamOpenResponse { stream_id: 104, status: 200, headers: vec![(String::from("X-Same-Id"), String::from("1"))] },
            other => return Err(format!("unexpected finish stream_id {other}")),
          };
          encode(&resp).map_err(|e| e.to_string())
        }
        (SERVICE_HTTP, "stream_read") => {
          let req: http::HttpStreamReadRequest = decode(payload).map_err(|e| e.to_string())?;
          events_cb.borrow_mut().push(("read", req.stream_id));
          let resp = match req.stream_id {
            201 => http::HttpStreamReadResponse { chunk: b"ack".to_vec(), eof: false },
            202 => http::HttpStreamReadResponse { chunk: Vec::new(), eof: true },
            104 => http::HttpStreamReadResponse { chunk: b"same-id".to_vec(), eof: false },
            other => return Err(format!("unexpected read stream_id {other}")),
          };
          encode(&resp).map_err(|e| e.to_string())
        }
        (SERVICE_HTTP, "stream_close") => {
          let req: http::HttpStreamCloseRequest = decode(payload).map_err(|e| e.to_string())?;
          events_cb.borrow_mut().push(("close", req.stream_id));
          close_calls_cb.borrow_mut().push(req.stream_id);
          encode(&http::HttpStreamCloseResponse { closed: true }).map_err(|e| e.to_string())
        }
        _ => Err(format!("unexpected RPC {service}.{method}")),
      },
      || {
        // 1) Write chunks, finish() transfers ownership without premature stream_close, then Drop closes response once.
        let open_req = http::HttpStreamRequestOpenRequest { method: String::from("POST"), url: String::from("https://example.test/upload"), headers: Vec::new(), timeout_ms: Some(5_000) };
        let mut req_stream = HttpRequestStream::open(&open_req).expect("open request stream");
        assert_eq!(req_stream.stream_id(), 101);
        assert_eq!(req_stream.write(b"chunk-a").expect("write chunk-a"), 7);
        assert_eq!(req_stream.write(b"chunk-b").expect("write chunk-b"), 7);

        let mut resp_stream = req_stream.finish().expect("finish transfers ownership");
        assert!(close_calls.borrow().is_empty(), "finish() must not close consumed HttpRequestStream");
        assert_eq!(resp_stream.stream_id(), 201);
        assert_eq!(resp_stream.status(), 201);
        assert!(resp_stream.is_success());
        assert_eq!(resp_stream.header("content-type"), Some("application/octet-stream"));
        assert_eq!(resp_stream.header("x-upload"), Some("ok"));
        assert_eq!(resp_stream.headers().len(), 2);
        assert!(!resp_stream.is_closed());

        let chunk = resp_stream.read(Some(64)).expect("read response chunk");
        assert_eq!(chunk.chunk, b"ack");
        assert!(!chunk.eof);
        assert!(close_calls.borrow().is_empty());
        drop(resp_stream);
        assert_eq!(*close_calls.borrow(), vec![201]);

        // 2) Finish without prior writes (empty body); read_all reaches EOF so Drop sends no stream_close.
        let empty_req = HttpRequestStream::open(&open_req).expect("open empty-body request stream");
        assert_eq!(empty_req.stream_id(), 102);
        let mut empty_resp = empty_req.finish().expect("finish empty body");
        assert_eq!(empty_resp.stream_id(), 202);
        assert_eq!(empty_resp.status(), 204);
        assert_eq!(empty_resp.header("x-empty"), Some("true"));
        assert!(empty_resp.read_all(64).expect("read_all empty EOF").is_empty());
        assert!(empty_resp.is_closed());
        drop(empty_resp);
        assert_eq!(*close_calls.borrow(), vec![201]);

        // 3) Explicit close() on transferred HttpResponseStream sends stream_close once and suppresses Drop close.
        let explicit_req = HttpRequestStream::from_stream_id(103);
        let mut explicit_resp = explicit_req.finish().expect("finish for explicit close");
        assert_eq!(explicit_resp.stream_id(), 203);
        assert!(explicit_resp.close().expect("explicit close"));
        assert!(explicit_resp.is_closed());
        assert!(!explicit_resp.close().expect("second close is no-op"));
        drop(explicit_resp);

        // 4) Same stream_id ownership transfer: consumed HttpRequestStream must not close 104 before HttpResponseStream drops.
        let same_id_req = HttpRequestStream::from_stream_id(104);
        let mut same_id_resp = same_id_req.finish().expect("finish reusing stream_id");
        assert_eq!(same_id_resp.stream_id(), 104);
        assert_eq!(same_id_resp.header("x-same-id"), Some("1"));
        assert_eq!(*close_calls.borrow(), vec![201, 203]);
        let same_chunk = same_id_resp.read(Some(64)).expect("read reused stream_id");
        assert_eq!(same_chunk.chunk, b"same-id");
        assert!(!same_chunk.eof);
        drop(same_id_resp);
      },
    );

    assert_eq!(*close_calls.borrow(), vec![201, 203, 104]);
    assert_eq!(
      *events.borrow(),
      vec![
        ("open", 101),
        ("write", 101),
        ("write", 101),
        ("finish", 101),
        ("read", 201),
        ("close", 201),
        ("open", 102),
        ("finish", 102),
        ("read", 202),
        ("finish", 103),
        ("close", 203),
        ("finish", 104),
        ("read", 104),
        ("close", 104),
      ]
    );
  }

  #[test]
  fn http_request_stream_finish_error_and_malformed_response_skip_double_close() {
    use std::cell::RefCell;
    use std::rc::Rc;

    let finish_calls = Rc::new(RefCell::new(Vec::<u64>::new()));
    let close_calls = Rc::new(RefCell::new(Vec::<u64>::new()));

    let finish_calls_cb = Rc::clone(&finish_calls);
    let close_calls_cb = Rc::clone(&close_calls);

    cordis_package_sdk::runtime::with_host_call_handler(
      move |service, method, payload| match (service, method) {
        (SERVICE_HTTP, "stream_finish") => {
          let req: http::HttpStreamFinishRequest = decode(payload).map_err(|e| e.to_string())?;
          finish_calls_cb.borrow_mut().push(req.stream_id);
          match req.stream_id {
            110 => Err(String::from("upstream rejected request body")),
            111 => Ok(vec![0xFF, 0xFF]),
            other => Err(format!("unexpected finish stream_id {other}")),
          }
        }
        (SERVICE_HTTP, "stream_close") => {
          let req: http::HttpStreamCloseRequest = decode(payload).map_err(|e| e.to_string())?;
          close_calls_cb.borrow_mut().push(req.stream_id);
          encode(&http::HttpStreamCloseResponse { closed: true }).map_err(|e| e.to_string())
        }
        _ => Err(format!("unexpected RPC {service}.{method}")),
      },
      || {
        // Host error during finish(): handle was taken before RPC, so Drop must not send stream_close.
        let host_err_req = HttpRequestStream::from_stream_id(110);
        assert_eq!(host_err_req.finish().unwrap_err(), "upstream rejected request body");
        assert!(close_calls.borrow().is_empty());

        // Malformed postcard response during finish(): decode fails and Drop must not send stream_close.
        let malformed_req = HttpRequestStream::from_stream_id(111);
        let decode_err = malformed_req.finish().unwrap_err();
        assert!(!decode_err.is_empty());
        assert!(close_calls.borrow().is_empty());

        // Calling finish() after explicit close() fails locally without issuing stream_finish or double-closing.
        let mut closed_req = HttpRequestStream::from_stream_id(112);
        assert!(closed_req.close().expect("explicit close"));
        assert!(closed_req.is_closed());
        assert!(closed_req.finish().unwrap_err().contains("already closed"));
      },
    );

    assert_eq!(*finish_calls.borrow(), vec![110, 111]);
    assert_eq!(*close_calls.borrow(), vec![112]);
  }

  #[test]
  fn http_request_stream_write_error_and_unfinished_drop_close_once() {
    use std::cell::RefCell;
    use std::rc::Rc;

    let write_calls = Rc::new(RefCell::new(Vec::<(u64, Vec<u8>)>::new()));
    let close_calls = Rc::new(RefCell::new(Vec::<u64>::new()));

    let write_calls_cb = Rc::clone(&write_calls);
    let close_calls_cb = Rc::clone(&close_calls);

    cordis_package_sdk::runtime::with_host_call_handler(
      move |service, method, payload| match (service, method) {
        (SERVICE_HTTP, "stream_write") => {
          let req: http::HttpStreamWriteRequest = decode(payload).map_err(|e| e.to_string())?;
          write_calls_cb.borrow_mut().push((req.stream_id, req.chunk.clone()));
          match req.stream_id {
            120 | 121 => Err(String::from("upstream write backpressure")),
            122 => encode(&http::HttpStreamWriteResponse { written: u32::try_from(req.chunk.len()).expect("chunk len fits u32") }).map_err(|e| e.to_string()),
            other => Err(format!("unexpected write stream_id {other}")),
          }
        }
        (SERVICE_HTTP, "stream_close") => {
          let req: http::HttpStreamCloseRequest = decode(payload).map_err(|e| e.to_string())?;
          close_calls_cb.borrow_mut().push(req.stream_id);
          encode(&http::HttpStreamCloseResponse { closed: true }).map_err(|e| e.to_string())
        }
        _ => Err(format!("unexpected RPC {service}.{method}")),
      },
      || {
        // Host error from write() leaves stream open; Drop sends http.stream_close once.
        let mut err_drop = HttpRequestStream::from_stream_id(120);
        assert_eq!(err_drop.write(b"bad").unwrap_err(), "upstream write backpressure");
        assert!(!err_drop.is_closed());
        assert!(close_calls.borrow().is_empty());
        drop(err_drop);
        assert_eq!(*close_calls.borrow(), vec![120]);

        // Host error from write() followed by explicit close() sends http.stream_close once and Drop is a no-op.
        let mut err_close = HttpRequestStream::from_stream_id(121);
        assert_eq!(err_close.write(b"bad").unwrap_err(), "upstream write backpressure");
        assert!(!err_close.is_closed());
        assert!(err_close.close().expect("explicit close after write error"));
        assert!(err_close.is_closed());
        assert!(!err_close.close().expect("second close is no-op"));
        drop(err_close);
        assert_eq!(*close_calls.borrow(), vec![120, 121]);

        // Dropping an unfinished HttpRequestStream after writing sends http.stream_close once.
        let mut unfinished = HttpRequestStream::from_stream_id(122);
        assert_eq!(unfinished.write(b"partial").expect("write partial"), 7);
        assert!(!unfinished.is_closed());
        drop(unfinished);

        // Local wire-limit error from write() skips stream_write RPC and still closes once on Drop.
        let mut oversized_req = HttpRequestStream::from_stream_id(123);
        let oversized = vec![0u8; MAX_WIRE_PAYLOAD_BYTES + 1];
        assert!(oversized_req.write(&oversized).unwrap_err().contains("exceeds limit"));
        assert!(!oversized_req.is_closed());
        drop(oversized_req);
      },
    );

    assert_eq!(*write_calls.borrow(), vec![(120, b"bad".to_vec()), (121, b"bad".to_vec()), (122, b"partial".to_vec())]);
    assert_eq!(*close_calls.borrow(), vec![120, 121, 122, 123]);
  }
}

#[cfg(all(feature = "runtime", feature = "std"))]
mod local_callback_dispatch {
  use std::collections::BTreeMap;
  use std::sync::{Arc, Mutex};

  use cordis_package_sdk::prelude::*;
  use cordis_package_sdk::runtime::{self, dispatch_call};
  use cordis_package_sdk::services::server::{HttpStreamChunkRequest, HttpStreamChunkResponse, HttpStreamRouteCloseRequest, HttpStreamRouteCloseResponse, HttpStreamRouteResponse};
  use cordis_package_sdk::services::ssr::HeadElement;

  struct ResetGuard;

  impl ResetGuard {
    fn new() -> Self {
      runtime::run_disposers();
      Self
    }
  }

  impl Drop for ResetGuard {
    fn drop(&mut self) {
      runtime::run_disposers();
    }
  }

  #[test]
  fn local_callback_registers_without_host_provide_and_dispatches_via_default_plugin_on_call() {
    let _guard = ResetGuard::new();

    assert!(provide(SERVICE_SERVER, |_method, _payload| Ok(Vec::new())).is_err());
    assert!(provide(SERVICE_SSR, |_method, _payload| Ok(Vec::new())).is_err());

    struct DefaultCallPlugin;
    impl CordisPlugin for DefaultCallPlugin {
      type Config = ();
      fn apply(_config: Self::Config) -> Result<(), String> {
        Ok(())
      }
    }

    register_callback_raw(SERVICE_SERVER, "health", |payload| {
      let mut out = b"ok:".to_vec();
      out.extend_from_slice(payload);
      Ok(out)
    });

    let reply = DefaultCallPlugin::on_call(SERVICE_SERVER, "health", b"ping").expect("default on_call should dispatch local callback");
    assert_eq!(reply, b"ok:ping");

    let missing_method = DefaultCallPlugin::on_call(SERVICE_SERVER, "missing_route", b"").unwrap_err();
    assert!(missing_method.contains(SERVICE_SERVER), "error should mention service: {missing_method}");
    assert!(missing_method.contains("missing_route"), "error should mention method: {missing_method}");

    let missing_service = dispatch_call("unknown_svc", "op", b"").unwrap_err();
    assert!(missing_service.contains("unknown_svc"), "error should mention service: {missing_service}");
    assert!(missing_service.contains("op"), "error should mention method: {missing_service}");

    DefaultCallPlugin::dispose();
    assert!(DefaultCallPlugin::on_call(SERVICE_SERVER, "health", b"ping").is_err());
  }

  #[test]
  fn o1_callback_table_routes_many_service_method_pairs_replacement_and_reentrancy() {
    let _guard = ResetGuard::new();

    for i in 0..256u32 {
      let svc = if i % 2 == 0 { SERVICE_SERVER } else { SERVICE_SSR };
      let method = format!("route_{i}");
      register_callback::<u32, u32, _>(svc, &method, move |x| Ok(x + i));
    }

    for i in [0u32, 1, 7, 128, 255] {
      let svc = if i % 2 == 0 { SERVICE_SERVER } else { SERVICE_SSR };
      let method = format!("route_{i}");
      let raw = dispatch_call(svc, &method, &encode(&10u32).unwrap()).expect("dispatch should succeed");
      assert_eq!(decode::<u32>(&raw).unwrap(), 10 + i);
    }

    register_callback::<u32, u32, _>(SERVICE_SERVER, "route_0", |x| Ok(x * 100));
    let replaced = dispatch_call(SERVICE_SERVER, "route_0", &encode(&4u32).unwrap()).unwrap();
    assert_eq!(decode::<u32>(&replaced).unwrap(), 400);

    register_callback::<u32, u32, _>(SERVICE_SERVER, "outer", |x| {
      let inner_bytes = dispatch_call(SERVICE_SSR, "route_1", &encode(&x).map_err(|e| e.to_string())?)?;
      let inner_val: u32 = decode(&inner_bytes).map_err(|e| e.to_string())?;
      Ok(inner_val * 2)
    });
    let nested = dispatch_call(SERVICE_SERVER, "outer", &encode(&5u32).unwrap()).unwrap();
    assert_eq!(decode::<u32>(&nested).unwrap(), (5 + 1) * 2);
  }

  #[test]
  fn rpc_server_buffered_route_typed_postcard_roundtrip_errors_and_unregister() {
    let _guard = ResetGuard::new();

    rpc::server::on_route("route:echo", |req| {
      let id = req.params.get("id").cloned().unwrap_or_default();
      if id == "fail" {
        return Err(String::from("simulated handler failure"));
      }
      let body = format!("{}:{}:{}", req.method, id, String::from_utf8_lossy(&req.body));
      Ok(HttpResponseEnvelope::text(body))
    });

    let req = HttpRequestEnvelope {
      method: String::from("POST"),
      url: String::from("/items/42?verbose=1"),
      path: String::from("/items/42"),
      query: vec![(String::from("verbose"), String::from("1"))],
      headers: vec![(String::from("x-test"), String::from("1"))],
      params: BTreeMap::from([(String::from("id"), String::from("42"))]),
      body: b"hello".to_vec(),
    };

    let raw_resp = dispatch_call(SERVICE_SERVER, "route:echo", &encode(&req).unwrap()).expect("buffered route callback");
    let resp: HttpResponseEnvelope = decode(&raw_resp).expect("decode HttpResponseEnvelope");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"POST:42:hello");

    let mut err_req = req.clone();
    err_req.params.insert(String::from("id"), String::from("fail"));
    let err = dispatch_call(SERVICE_SERVER, "route:echo", &encode(&err_req).unwrap()).unwrap_err();
    assert_eq!(err, "simulated handler failure");

    let mut bad_payload = encode(&req).unwrap();
    bad_payload.push(0xFF);
    assert!(dispatch_call(SERVICE_SERVER, "route:echo", &bad_payload).is_err());

    assert!(rpc::server::off_route("route:echo"));
    assert!(!rpc::server::off_route("route:echo"));
    assert!(dispatch_call(SERVICE_SERVER, "route:echo", &encode(&req).unwrap()).is_err());
  }

  #[test]
  fn rpc_server_streaming_route_chunk_pull_and_close_flow() {
    let _guard = ResetGuard::new();

    let streams: Arc<Mutex<BTreeMap<u64, Vec<Vec<u8>>>>> = Arc::new(Mutex::new(BTreeMap::new()));
    let closed_ids: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(Vec::new()));

    let open_streams = Arc::clone(&streams);
    rpc::server::on_streaming_route("route:stream", move |req| {
      let stream_id = 77u64;
      open_streams.lock().unwrap().insert(stream_id, vec![b"chunk-2".to_vec(), b"chunk-1".to_vec()]);
      Ok(HttpStreamRouteResponse {
        status: 200,
        status_text: String::new(),
        headers: vec![(String::from("content-type"), String::from("text/plain"))],
        stream_id,
        initial_chunk: format!("init:{}", req.path).into_bytes(),
        eof: false,
      })
    });

    let pull_streams = Arc::clone(&streams);
    rpc::server::on_stream_chunk(move |req| {
      let mut guard = pull_streams.lock().unwrap();
      let Some(queue) = guard.get_mut(&req.stream_id) else {
        return Err(format!("unknown stream {}", req.stream_id));
      };
      let chunk = queue.pop().unwrap_or_default();
      let eof = queue.is_empty();
      Ok(HttpStreamChunkResponse { chunk, eof })
    });

    let close_streams = Arc::clone(&streams);
    let close_log = Arc::clone(&closed_ids);
    rpc::server::on_stream_close(move |req| {
      let removed = close_streams.lock().unwrap().remove(&req.stream_id).is_some();
      close_log.lock().unwrap().push(req.stream_id);
      Ok(HttpStreamRouteCloseResponse { closed: removed })
    });

    let req = HttpRequestEnvelope {
      method: String::from("GET"),
      url: String::from("/events"),
      path: String::from("/events"),
      query: Vec::new(),
      headers: Vec::new(),
      params: BTreeMap::new(),
      body: Vec::new(),
    };

    let open_bytes = dispatch_call(SERVICE_SERVER, "route:stream", &encode(&req).unwrap()).expect("streaming open");
    let open: HttpStreamRouteResponse = decode(&open_bytes).unwrap();
    assert_eq!(open.status, 200);
    assert_eq!(open.stream_id, 77);
    assert_eq!(open.initial_chunk, b"init:/events");
    assert!(!open.eof);

    let pull1_bytes = dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: 77, max_bytes: Some(1024) }).unwrap()).expect("chunk 1");
    let pull1: HttpStreamChunkResponse = decode(&pull1_bytes).unwrap();
    assert_eq!(pull1.chunk, b"chunk-1");
    assert!(!pull1.eof);

    let pull2_bytes = dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: 77, max_bytes: Some(1024) }).unwrap()).expect("chunk 2");
    let pull2: HttpStreamChunkResponse = decode(&pull2_bytes).unwrap();
    assert_eq!(pull2.chunk, b"chunk-2");
    assert!(pull2.eof);

    let close_bytes = dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CLOSE, &encode(&HttpStreamRouteCloseRequest { stream_id: 77 }).unwrap()).expect("stream close");
    let close_resp: HttpStreamRouteCloseResponse = decode(&close_bytes).unwrap();
    assert!(close_resp.closed);
    assert_eq!(*closed_ids.lock().unwrap(), vec![77]);

    assert!(rpc::server::off_stream_chunk());
    assert!(!rpc::server::off_stream_chunk());
    assert!(dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: 77, max_bytes: None }).unwrap()).is_err());

    let close2_bytes = dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CLOSE, &encode(&HttpStreamRouteCloseRequest { stream_id: 77 }).unwrap()).expect("stream close still bound");
    let close2: HttpStreamRouteCloseResponse = decode(&close2_bytes).unwrap();
    assert!(!close2.closed);

    assert!(rpc::server::off_stream_close());
    assert!(rpc::server::off_route("route:stream"));
  }

  #[test]
  fn rpc_ssr_head_hook_and_dynamic_slot_provider_wire_compatibility_and_cleanup() {
    let _guard = ResetGuard::new();

    rpc::ssr::on_head_hook("head:seo", |path, title| {
      Ok(vec![
        HeadElement::Meta { name: String::from("description"), content: format!("{title} @ {path}") },
        HeadElement::Link { rel: String::from("canonical"), href: format!("https://example.test{path}") },
      ])
    });

    #[derive(Debug, Serialize, Deserialize)]
    struct BannerProps {
      user: String,
      unread: u32,
    }

    rpc::ssr::on_slot_provider("slot:banner", |slot_name, props| {
      let parsed: BannerProps = decode(&props).map_err(|e| e.to_string())?;
      Ok(format!("[{slot_name}] hello {} ({})", parsed.user, parsed.unread))
    });

    let head_payload = encode(&("/docs", "Cordis Docs")).unwrap();
    let head_reply = dispatch_call(SERVICE_SSR, "head:seo", &head_payload).expect("head hook dispatch");
    let elements: Vec<HeadElement> = decode(&head_reply).expect("decode Vec<HeadElement>");
    assert_eq!(
      elements,
      vec![
        HeadElement::Meta { name: String::from("description"), content: String::from("Cordis Docs @ /docs") },
        HeadElement::Link { rel: String::from("canonical"), href: String::from("https://example.test/docs") },
      ]
    );

    let props_bytes = encode(&BannerProps { user: String::from("alice"), unread: 3 }).unwrap();
    let slot_payload = encode(&("header-banner", props_bytes.as_slice())).unwrap();
    let slot_reply = dispatch_call(SERVICE_SSR, "slot:banner", &slot_payload).expect("slot provider dispatch");
    let rendered: String = decode(&slot_reply).expect("decode String");
    assert_eq!(rendered, "[header-banner] hello alice (3)");

    assert!(rpc::ssr::off_head_hook("head:seo"));
    assert!(!rpc::ssr::off_head_hook("head:seo"));
    assert!(dispatch_call(SERVICE_SSR, "head:seo", &head_payload).is_err());
    assert!(dispatch_call(SERVICE_SSR, "slot:banner", &slot_payload).is_ok());

    assert!(rpc::ssr::off_slot_provider("slot:banner"));
    assert!(!rpc::ssr::off_slot_provider("slot:banner"));
    assert!(dispatch_call(SERVICE_SSR, "slot:banner", &slot_payload).is_err());
  }

  #[test]
  fn failed_host_registration_does_not_leak_local_callbacks() {
    let _guard = ResetGuard::new();

    assert!(rpc::server::register_route_handler("GET", "/a", "ev:a", |_| Ok(HttpResponseEnvelope::text("a"))).is_err());
    assert!(!rpc::server::off_route("ev:a"));

    assert!(
      rpc::server::register_streaming_route_handler("GET", "/b", "ev:b", |_| {
        Ok(HttpStreamRouteResponse { status: 200, status_text: String::new(), headers: Vec::new(), stream_id: 1, initial_chunk: Vec::new(), eof: true })
      })
      .is_err()
    );
    assert!(!rpc::server::off_route("ev:b"));

    assert!(rpc::ssr::register_head_hook_handler("ev:head", 0, |_, _| Ok(Vec::new())).is_err());
    assert!(!rpc::ssr::off_head_hook("ev:head"));

    assert!(rpc::ssr::register_slot_provider_handler("main", "ev:slot", 0, |_, _| Ok(String::new())).is_err());
    assert!(!rpc::ssr::off_slot_provider("ev:slot"));
  }

  #[test]
  fn run_disposers_clears_all_local_callbacks_and_runs_disposers_lifo() {
    let _guard = ResetGuard::new();

    let order = Arc::new(Mutex::new(Vec::new()));
    let o1 = Arc::clone(&order);
    on_dispose(move || o1.lock().unwrap().push(1));
    let o2 = Arc::clone(&order);
    on_dispose(move || o2.lock().unwrap().push(2));

    register_callback_raw(SERVICE_SERVER, "cb1", |_| Ok(vec![1]));
    register_callback_raw(SERVICE_SSR, "cb2", |_| Ok(vec![2]));
    assert_eq!(dispatch_call(SERVICE_SERVER, "cb1", b"").unwrap(), vec![1]);
    assert_eq!(dispatch_call(SERVICE_SSR, "cb2", b"").unwrap(), vec![2]);

    runtime::run_disposers();

    assert_eq!(*order.lock().unwrap(), vec![2, 1]);
    assert!(!unregister_callback(SERVICE_SERVER, "cb1"));
    assert!(!unregister_callback(SERVICE_SSR, "cb2"));
    assert!(dispatch_call(SERVICE_SERVER, "cb1", b"").is_err());
    assert!(dispatch_call(SERVICE_SSR, "cb2", b"").is_err());
  }
}

#[cfg(all(feature = "runtime", feature = "std"))]
mod runtime_and_plugin_contract {
  use std::collections::BTreeMap;
  use std::sync::{Arc, Mutex};

  use cordis_package_sdk::prelude::*;
  use cordis_package_sdk::runtime::{dispatch_call, dispatch_event, run_disposers};
  use cordis_package_sdk::server::{HttpStreamChunkRequest, HttpStreamChunkResponse, HttpStreamRouteCloseRequest, HttpStreamRouteCloseResponse, HttpStreamRouteResponse};
  use cordis_package_sdk::ssr::HeadElement;

  const UNSUPPORTED_HOST_MSG: &str = "cordis:plugin/host@1.0.0 is only available on wasm32 targets";

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct PluginConfig {
    greeting: String,
  }

  #[test]
  fn host_runtime_log_level_wrappers_forward_exact_levels_and_messages() {
    use std::cell::RefCell;
    use std::rc::Rc;

    let events = Rc::new(RefCell::new(Vec::<(HostLogLevel, String)>::new()));
    let events_cb = Rc::clone(&events);

    cordis_package_sdk::runtime::with_host_log_handler(
      move |level, message| {
        events_cb.borrow_mut().push((level, message.to_string()));
      },
      || {
        // Prelude re-exports
        trace("p-trace");
        debug("p-debug");
        info("p-info");
        warn("p-warn");
        error("p-error");

        // Crate-root re-exports
        cordis_package_sdk::trace("r-trace");
        cordis_package_sdk::debug("r-debug");
        cordis_package_sdk::info("r-info");
        cordis_package_sdk::warn("r-warn");
        cordis_package_sdk::error("r-error");

        // runtime module direct functions
        cordis_package_sdk::runtime::trace("rt-trace");
        cordis_package_sdk::runtime::debug("rt-debug");
        cordis_package_sdk::runtime::info("rt-info");
        cordis_package_sdk::runtime::warn("rt-warn");
        cordis_package_sdk::runtime::error("rt-error");
      },
    );

    assert_eq!(
      *events.borrow(),
      vec![
        (HostLogLevel::Trace, String::from("p-trace")),
        (HostLogLevel::Debug, String::from("p-debug")),
        (HostLogLevel::Info, String::from("p-info")),
        (HostLogLevel::Warn, String::from("p-warn")),
        (HostLogLevel::Error, String::from("p-error")),
        (HostLogLevel::Trace, String::from("r-trace")),
        (HostLogLevel::Debug, String::from("r-debug")),
        (HostLogLevel::Info, String::from("r-info")),
        (HostLogLevel::Warn, String::from("r-warn")),
        (HostLogLevel::Error, String::from("r-error")),
        (HostLogLevel::Trace, String::from("rt-trace")),
        (HostLogLevel::Debug, String::from("rt-debug")),
        (HostLogLevel::Info, String::from("rt-info")),
        (HostLogLevel::Warn, String::from("rt-warn")),
        (HostLogLevel::Error, String::from("rt-error")),
      ]
    );
  }

  #[test]
  fn non_wasm32_host_stubs_return_expected_errors_and_defaults() {
    run_disposers();

    for lvl in [HostLogLevel::Trace, HostLogLevel::Debug, HostLogLevel::Info, HostLogLevel::Warn, HostLogLevel::Error] {
      log(lvl, "native noop");
    }
    trace("noop-trace");
    debug("noop-debug");
    info("noop-info");
    warn("noop-warn");
    error("noop-error");

    assert_eq!(emit_raw("topic.a", b"payload").unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.to_string()));
    assert_eq!(emit("topic.a", &42u32).unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.to_string()));

    assert_eq!(on_raw("topic.a", |_| Ok(())).unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.to_string()));
    assert_eq!(on::<u32, _>("topic.a", |_| Ok(())).unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.to_string()));
    assert_eq!(provide("custom.svc", |_, _| Ok(Vec::new())).unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.to_string()));
    assert_eq!(call_raw("custom.svc", "ping", b"").unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert_eq!(call::<u32, u32>("custom.svc", "ping", &1).unwrap_err(), GuestError::Host(UNSUPPORTED_HOST_MSG.to_string()));

    assert_eq!(rpc::server::register_route_handler("GET", "/a", "route_a", |_| Ok(HttpResponseEnvelope::text("ok"))).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert!(!rpc::server::off_route("route_a"));

    assert_eq!(
      rpc::server::register_streaming_route_handler("GET", "/s", "stream_a", |_| Ok(HttpStreamRouteResponse {
        status: 200,
        status_text: String::new(),
        headers: Vec::new(),
        stream_id: 1,
        initial_chunk: Vec::new(),
        eof: true,
      }))
      .unwrap_err(),
      UNSUPPORTED_HOST_MSG
    );
    assert!(!rpc::server::off_route("stream_a"));

    assert_eq!(rpc::ssr::register_head_hook_handler("head_a", 0, |_, _| Ok(Vec::new())).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert!(!rpc::ssr::off_head_hook("head_a"));

    assert_eq!(rpc::ssr::register_slot_provider_handler("sidebar", "slot_a", 0, |_, _| Ok(String::new())).unwrap_err(), UNSUPPORTED_HOST_MSG);
    assert!(!rpc::ssr::off_slot_provider("slot_a"));
  }

  #[test]
  fn local_callback_dispatch_isolation_errors_reentrancy_and_cleanup() {
    run_disposers();

    let missing_err = dispatch_call("server", "missing", b"").unwrap_err();
    assert!(missing_err.contains("server") && missing_err.contains("missing"), "unexpected error: {missing_err}");
    dispatch_event("unsubscribed.topic", b"").unwrap();

    register_callback(SERVICE_SERVER, "echo", |n: u32| Ok(n + 1));
    register_callback(SERVICE_SSR, "echo", |n: u32| Ok(n + 10));
    register_callback_raw(SERVICE_SERVER, "raw", |bytes| Ok(bytes.iter().rev().copied().collect()));

    let s1: u32 = decode(&dispatch_call(SERVICE_SERVER, "echo", &encode(&5u32).unwrap()).unwrap()).unwrap();
    let s2: u32 = decode(&dispatch_call(SERVICE_SSR, "echo", &encode(&5u32).unwrap()).unwrap()).unwrap();
    assert_eq!(s1, 6);
    assert_eq!(s2, 15);
    assert_eq!(dispatch_call(SERVICE_SERVER, "raw", b"abc").unwrap(), b"cba");

    assert!(dispatch_call(SERVICE_SERVER, "echo", &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]).is_err());
    register_callback(SERVICE_SERVER, "fail", |_: ()| -> Result<(), String> { Err(String::from("boom")) });
    assert_eq!(dispatch_call(SERVICE_SERVER, "fail", &encode(&()).unwrap()).unwrap_err(), "boom");

    register_callback(SERVICE_SERVER, "outer", |n: u32| {
      let inner_bytes = dispatch_call(SERVICE_SSR, "echo", &encode(&n).unwrap())?;
      let inner_val: u32 = decode(&inner_bytes).map_err(|e| e.to_string())?;
      Ok(inner_val * 2)
    });
    let outer_val: u32 = decode(&dispatch_call(SERVICE_SERVER, "outer", &encode(&3u32).unwrap()).unwrap()).unwrap();
    assert_eq!(outer_val, 26);

    register_callback(SERVICE_SERVER, "once", |_: ()| {
      assert!(unregister_callback(SERVICE_SERVER, "once"));
      Ok(7u32)
    });
    let once_val: u32 = decode(&dispatch_call(SERVICE_SERVER, "once", &encode(&()).unwrap()).unwrap()).unwrap();
    assert_eq!(once_val, 7);
    assert!(dispatch_call(SERVICE_SERVER, "once", &encode(&()).unwrap()).is_err());

    register_callback(SERVICE_SERVER, "swap", |_: ()| {
      register_callback(SERVICE_SERVER, "swap", |_: ()| Ok(2u32));
      Ok(1u32)
    });
    let first: u32 = decode(&dispatch_call(SERVICE_SERVER, "swap", &encode(&()).unwrap()).unwrap()).unwrap();
    let second: u32 = decode(&dispatch_call(SERVICE_SERVER, "swap", &encode(&()).unwrap()).unwrap()).unwrap();
    assert_eq!((first, second), (1, 2));

    assert!(unregister_callback(SERVICE_SERVER, "raw"));
    assert!(!unregister_callback(SERVICE_SERVER, "raw"));
    assert!(dispatch_call(SERVICE_SERVER, "raw", b"abc").is_err());

    let order = Arc::new(Mutex::new(Vec::new()));
    let o1 = Arc::clone(&order);
    let o2 = Arc::clone(&order);
    on_dispose(move || o1.lock().unwrap().push(1));
    on_dispose(move || o2.lock().unwrap().push(2));

    run_disposers();
    assert_eq!(*order.lock().unwrap(), vec![2, 1]);
    assert!(dispatch_call(SERVICE_SERVER, "echo", &encode(&1u32).unwrap()).is_err());
    assert!(dispatch_call(SERVICE_SSR, "echo", &encode(&1u32).unwrap()).is_err());

    run_disposers();
    assert_eq!(*order.lock().unwrap(), vec![2, 1]);
  }

  #[test]
  fn typed_server_and_ssr_callback_helpers_round_trip_wire_format() {
    run_disposers();

    rpc::server::on_route("route.hello", |req| Ok(HttpResponseEnvelope::text(format!("{}:{}", req.method, req.path))));
    let req = HttpRequestEnvelope {
      method: String::from("GET"),
      url: String::from("/hello?x=1"),
      path: String::from("/hello"),
      query: vec![(String::from("x"), String::from("1"))],
      headers: Vec::new(),
      params: BTreeMap::new(),
      body: Vec::new(),
    };
    let resp: HttpResponseEnvelope = decode(&dispatch_call(SERVICE_SERVER, "route.hello", &encode(&req).unwrap()).unwrap()).unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"GET:/hello");
    assert!(rpc::server::off_route("route.hello"));
    assert!(dispatch_call(SERVICE_SERVER, "route.hello", &encode(&req).unwrap()).is_err());

    rpc::server::on_streaming_route("route.stream", |_| {
      Ok(HttpStreamRouteResponse { status: 200, status_text: String::new(), headers: Vec::new(), stream_id: 9, initial_chunk: b"init".to_vec(), eof: false })
    });
    rpc::server::on_stream_chunk(|pull| Ok(HttpStreamChunkResponse { chunk: format!("chunk-{}", pull.stream_id).into_bytes(), eof: true }));
    rpc::server::on_stream_close(|close| Ok(HttpStreamRouteCloseResponse { closed: close.stream_id == 9 }));

    let stream_resp: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, "route.stream", &encode(&req).unwrap()).unwrap()).unwrap();
    assert_eq!(stream_resp.stream_id, 9);
    assert_eq!(stream_resp.initial_chunk, b"init");

    let chunk_resp: HttpStreamChunkResponse =
      decode(&dispatch_call(SERVICE_SERVER, "stream_chunk", &encode(&HttpStreamChunkRequest { stream_id: 9, max_bytes: Some(128) }).unwrap()).unwrap()).unwrap();
    assert_eq!(chunk_resp.chunk, b"chunk-9");
    assert!(chunk_resp.eof);

    let close_resp: HttpStreamRouteCloseResponse = decode(&dispatch_call(SERVICE_SERVER, "stream_close", &encode(&HttpStreamRouteCloseRequest { stream_id: 9 }).unwrap()).unwrap()).unwrap();
    assert!(close_resp.closed);

    assert!(rpc::server::off_stream_chunk());
    assert!(rpc::server::off_stream_close());
    assert!(dispatch_call(SERVICE_SERVER, "stream_chunk", &encode(&HttpStreamChunkRequest { stream_id: 9, max_bytes: None }).unwrap()).is_err());
    assert!(dispatch_call(SERVICE_SERVER, "stream_close", &encode(&HttpStreamRouteCloseRequest { stream_id: 9 }).unwrap()).is_err());

    rpc::ssr::on_head_hook("head.meta", |path, title| Ok(vec![HeadElement::Meta { name: String::from("description"), content: format!("{title} @ {path}") }]));
    let head_payload = encode(&("/docs", "Guide")).unwrap();
    let head_els: Vec<HeadElement> = decode(&dispatch_call(SERVICE_SSR, "head.meta", &head_payload).unwrap()).unwrap();
    assert_eq!(head_els, vec![HeadElement::Meta { name: String::from("description"), content: String::from("Guide @ /docs") }]);
    assert!(rpc::ssr::off_head_hook("head.meta"));
    assert!(dispatch_call(SERVICE_SSR, "head.meta", &head_payload).is_err());

    rpc::ssr::on_slot_provider("slot.banner", |slot, props| Ok(format!("{slot}:{}", String::from_utf8_lossy(&props))));
    let slot_payload = encode(&("banner", b"hello".as_slice())).unwrap();
    let rendered: String = decode(&dispatch_call(SERVICE_SSR, "slot.banner", &slot_payload).unwrap()).unwrap();
    assert_eq!(rendered, "banner:hello");
    assert!(rpc::ssr::off_slot_provider("slot.banner"));
    assert!(dispatch_call(SERVICE_SSR, "slot.banner", &slot_payload).is_err());

    run_disposers();
  }

  struct TraitPlugin;

  impl CordisPlugin for TraitPlugin {
    type Config = PluginConfig;

    fn apply(config: Self::Config) -> Result<(), String> {
      rpc::server::on_route("greet", move |req| Ok(HttpResponseEnvelope::text(format!("{}, {}", config.greeting, req.path))));
      Ok(())
    }
  }

  export_plugin!(TraitPlugin);

  mod fn_plugin_mod {
    use super::*;

    fn init(cfg: PluginConfig) -> Result<(), String> {
      rpc::ssr::on_slot_provider("fn.slot", move |slot, _| Ok(format!("{}:{slot}", cfg.greeting)));
      Ok(())
    }

    plugin!(PluginConfig, init);

    pub fn run_contract() {
      let cfg_bytes = encode(&PluginConfig { greeting: String::from("hi") }).unwrap();
      cordis_package_sdk::__apply_trait_plugin::<__CordisFnPlugin>(&cfg_bytes).unwrap();

      let payload = encode(&("hero", b"".as_slice())).unwrap();
      let out: String = decode(&__CordisFnPlugin::on_call(SERVICE_SSR, "fn.slot", &payload).unwrap()).unwrap();
      assert_eq!(out, "hi:hero");

      __CordisFnPlugin::on_event("unused", b"").unwrap();
      __CordisFnPlugin::dispose();
      assert!(__CordisFnPlugin::on_call(SERVICE_SSR, "fn.slot", &payload).is_err());
    }
  }

  #[test]
  fn cordis_plugin_defaults_apply_helper_and_macros_work_end_to_end() {
    run_disposers();

    let err = cordis_package_sdk::__apply_trait_plugin::<TraitPlugin>(&[0xFF, 0xFF, 0xFF]).unwrap_err();
    assert!(err.starts_with("config decode failed:"), "unexpected error: {err}");

    let cfg_bytes = encode(&PluginConfig { greeting: String::from("hello") }).unwrap();
    cordis_package_sdk::__apply_trait_plugin::<TraitPlugin>(&cfg_bytes).unwrap();

    let req =
      HttpRequestEnvelope { method: String::from("GET"), url: String::from("/world"), path: String::from("/world"), query: Vec::new(), headers: Vec::new(), params: BTreeMap::new(), body: Vec::new() };
    let resp: HttpResponseEnvelope = decode(&TraitPlugin::on_call(SERVICE_SERVER, "greet", &encode(&req).unwrap()).unwrap()).unwrap();
    assert_eq!(resp.body, b"hello, /world");

    TraitPlugin::on_event("noop", b"").unwrap();
    TraitPlugin::dispose();
    assert!(TraitPlugin::on_call(SERVICE_SERVER, "greet", &encode(&req).unwrap()).is_err());

    fn_plugin_mod::run_contract();
  }

  #[test]
  fn dispatch_event_unknown_topics_and_oversized_payloads() {
    run_disposers();

    for i in 0..1_000u32 {
      let topic = format!("unknown.topic.{i}");
      dispatch_event(&topic, b"payload").unwrap();
    }

    let oversized = vec![0u8; MAX_WIRE_PAYLOAD_BYTES + 1];
    assert!(matches!(emit("topic.big", &oversized), Err(GuestError::PayloadTooLarge { limit: MAX_WIRE_PAYLOAD_BYTES, .. })));
    assert!(matches!(call::<Vec<u8>, ()>("svc", "m", &oversized), Err(GuestError::PayloadTooLarge { limit: MAX_WIRE_PAYLOAD_BYTES, .. })));

    run_disposers();
  }

  #[test]
  fn service_router_dispatches_typed_raw_unknown_and_replaced_methods() {
    run_disposers();

    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct AddReq {
      a: i32,
      b: i32,
    }

    let mut calls = 0u32;
    let mut router = ServiceRouter::default()
      .method("add", move |req: AddReq| {
        calls += 1;
        Ok(req.a + req.b + calls as i32)
      })
      .method_raw("echo", |bytes| Ok(bytes.iter().rev().copied().collect()))
      .method("replace_me", |x: u32| Ok(x + 1))
      .method("replace_me", |x: u32| Ok(x * 10));

    let r1: i32 = decode(&router.dispatch("add", &encode(&AddReq { a: 2, b: 3 }).unwrap()).unwrap()).unwrap();
    let r2: i32 = decode(&router.dispatch("add", &encode(&AddReq { a: 2, b: 3 }).unwrap()).unwrap()).unwrap();
    assert_eq!((r1, r2), (6, 7));

    assert_eq!(router.dispatch("echo", b"cordis").unwrap(), b"sidroc");

    let replaced: u32 = decode(&router.dispatch("replace_me", &encode(&4u32).unwrap()).unwrap()).unwrap();
    assert_eq!(replaced, 40);

    let err = router.dispatch("missing_op", b"").unwrap_err();
    assert!(err.contains("missing_op"), "unknown-method error should name the method: {err}");

    assert!(router.dispatch("add", &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF]).is_err());

    let reg_err = ServiceRouter::new().method("ping", |_: ()| Ok(1u8)).register("math.svc").unwrap_err();
    assert_eq!(reg_err, GuestError::Host(UNSUPPORTED_HOST_MSG.to_string()));
    assert!(dispatch_call("math.svc", "ping", &encode(&()).unwrap()).is_err());

    run_disposers();
  }

  #[test]
  fn http_router_registers_dispatches_and_rolls_back_on_partial_failure() {
    run_disposers();

    let mut registered = Vec::new();
    let ids = HttpRouter::default()
      .get("/health", |req| Ok(HttpResponseEnvelope::text(format!("get:{}", req.path))))
      .post("/items", |req| Ok(HttpResponseEnvelope::text(format!("post:{}", String::from_utf8_lossy(&req.body)))))
      .put("/items/:id", |req| Ok(HttpResponseEnvelope::text(format!("put:{}", req.params.get("id").map(String::as_str).unwrap_or("")))))
      .patch("/items/:id", |_| Ok(HttpResponseEnvelope::text("patch")))
      .delete("/items/:id", |_| Ok(HttpResponseEnvelope::text("delete")))
      .route("OPTIONS", "/items", |_| Ok(HttpResponseEnvelope::text("options")))
      .register_with(
        |method, path, key| {
          registered.push((method.to_string(), path.to_string(), key.to_string()));
          Ok(registered.len() as u64)
        },
        |_| Ok(true),
      )
      .expect("http router registration should succeed");

    assert_eq!(ids, vec![1, 2, 3, 4, 5, 6]);
    assert_eq!(
      registered,
      vec![
        (String::from("GET"), String::from("/health"), String::from("http:0:GET:/health")),
        (String::from("POST"), String::from("/items"), String::from("http:1:POST:/items")),
        (String::from("PUT"), String::from("/items/:id"), String::from("http:2:PUT:/items/:id")),
        (String::from("PATCH"), String::from("/items/:id"), String::from("http:3:PATCH:/items/:id")),
        (String::from("DELETE"), String::from("/items/:id"), String::from("http:4:DELETE:/items/:id")),
        (String::from("OPTIONS"), String::from("/items"), String::from("http:5:OPTIONS:/items")),
      ]
    );

    let get_req = make_http_request("GET", "/health");
    let get_resp = dispatch_http("http:0:GET:/health", &get_req).unwrap();
    assert_eq!(get_resp.status, 200);
    assert_eq!(get_resp.body, b"get:/health");

    let mut post_req = make_http_request("POST", "/items");
    post_req.body = b"payload".to_vec();
    assert_eq!(dispatch_http("http:1:POST:/items", &post_req).unwrap().body, b"post:payload");

    let mut put_req = make_http_request("PUT", "/items/99");
    put_req.params.insert(String::from("id"), String::from("99"));
    assert_eq!(dispatch_http("http:2:PUT:/items/:id", &put_req).unwrap().body, b"put:99");

    let unknown_err = dispatch_call(SERVICE_SERVER, "http:99:GET:/nope", &encode(&get_req).unwrap()).unwrap_err();
    assert!(unknown_err.contains("http:99:GET:/nope"), "unexpected error: {unknown_err}");

    run_disposers();

    let mut next_id = 10u64;
    let mut rolled_back = Vec::new();
    let err = HttpRouter::new()
      .get("/a", |_| Ok(HttpResponseEnvelope::text("a")))
      .post("/b", |_| Ok(HttpResponseEnvelope::text("b")))
      .delete("/c", |_| Ok(HttpResponseEnvelope::text("c")))
      .register_with(
        |_method, path, _key| {
          if path == "/c" {
            return Err(String::from("route limit exceeded"));
          }
          let id = next_id;
          next_id += 1;
          Ok(id)
        },
        |id| {
          rolled_back.push(id);
          Ok(true)
        },
      )
      .unwrap_err();

    assert_eq!(err, "route limit exceeded");
    assert_eq!(rolled_back, vec![11, 10]);
    assert!(dispatch_call(SERVICE_SERVER, "http:0:GET:/a", &encode(&get_req).unwrap()).is_err());

    let native_err = HttpRouter::new().get("/native", |_| Ok(HttpResponseEnvelope::text("native"))).register().unwrap_err();
    assert_eq!(native_err, UNSUPPORTED_HOST_MSG);
    assert!(dispatch_call(SERVICE_SERVER, "http:0:GET:/native", &encode(&get_req).unwrap()).is_err());

    run_disposers();
  }

  #[test]
  fn cordis_plugin_unit_config_error_propagation_and_custom_overrides() {
    run_disposers();

    struct UnitConfigPlugin;
    impl CordisPlugin for UnitConfigPlugin {
      type Config = ();

      fn apply((): ()) -> Result<(), String> {
        Ok(())
      }

      fn on_event(topic: &str, payload: &[u8]) -> Result<(), String> {
        if topic == "fail" { Err(format!("rejected:{}", payload.len())) } else { Ok(()) }
      }

      fn on_call(service: &str, method: &str, payload: &[u8]) -> Result<Vec<u8>, String> {
        Ok(format!("{service}:{method}:{}", payload.len()).into_bytes())
      }
    }

    cordis_package_sdk::__apply_trait_plugin::<UnitConfigPlugin>(&[]).unwrap();
    UnitConfigPlugin::on_event("ok", b"abc").unwrap();
    assert_eq!(UnitConfigPlugin::on_event("fail", b"abcd").unwrap_err(), "rejected:4");
    assert_eq!(UnitConfigPlugin::on_call("svc", "op", b"xy").unwrap(), b"svc:op:2");

    mod failing_fn_plugin {
      use super::*;

      fn fail_init(cfg: PluginConfig) -> Result<(), String> {
        Err(format!("bad greeting: {}", cfg.greeting))
      }

      plugin!(PluginConfig, fail_init);

      pub fn verify() {
        let bytes = encode(&PluginConfig { greeting: String::from("nope") }).unwrap();
        let err = cordis_package_sdk::__apply_trait_plugin::<__CordisFnPlugin>(&bytes).unwrap_err();
        assert_eq!(err, "bad greeting: nope");
      }
    }

    failing_fn_plugin::verify();
    run_disposers();
  }

  #[test]
  fn dispatch_call_callback_precedence_service_reentrancy_and_disposer_cleanup() {
    run_disposers();

    let order = Arc::new(Mutex::new(Vec::new()));
    let disposer_order = Arc::clone(&order);

    register_callback(SERVICE_SERVER, "helper", |n: u32| Ok(n * 3));
    let ids = HttpRouter::new()
      .get("/reentrant", move |req| {
        let o = Arc::clone(&disposer_order);
        on_dispose(move || o.lock().unwrap().push("from_route"));
        let inner = dispatch_call(SERVICE_SERVER, "helper", &encode(&7u32).unwrap())?;
        let val: u32 = decode(&inner).map_err(|e| e.to_string())?;
        Ok(HttpResponseEnvelope::text(format!("{}:{val}", req.path)))
      })
      .register_with(|_, _, _| Ok(1), |_| Ok(true))
      .unwrap();
    assert_eq!(ids, vec![1]);

    let req = make_http_request("GET", "/reentrant");
    assert_eq!(dispatch_http("http:0:GET:/reentrant", &req).unwrap().body, b"/reentrant:21");
    assert_eq!(dispatch_http("http:0:GET:/reentrant", &req).unwrap().body, b"/reentrant:21");

    register_callback_raw(SERVICE_SERVER, "http:0:GET:/reentrant", |_| encode(&HttpResponseEnvelope::text("override")).map_err(|e| e.to_string()));
    assert_eq!(dispatch_http("http:0:GET:/reentrant", &req).unwrap().body, b"override");

    assert!(unregister_callback(SERVICE_SERVER, "http:0:GET:/reentrant"));
    assert_eq!(dispatch_http("http:0:GET:/reentrant", &req).unwrap().body, b"/reentrant:21");

    let outer_order = Arc::clone(&order);
    on_dispose(move || outer_order.lock().unwrap().push("last"));
    run_disposers();

    assert_eq!(*order.lock().unwrap(), vec!["last", "from_route", "from_route", "from_route"]);
    assert!(dispatch_call(SERVICE_SERVER, "helper", &encode(&1u32).unwrap()).is_err());
    assert!(dispatch_call(SERVICE_SERVER, "http:0:GET:/reentrant", &encode(&req).unwrap()).is_err());
  }

  fn make_http_request(method: &str, path: &str) -> HttpRequestEnvelope {
    HttpRequestEnvelope { method: String::from(method), url: String::from(path), path: String::from(path), query: Vec::new(), headers: Vec::new(), params: BTreeMap::new(), body: Vec::new() }
  }

  fn dispatch_http(key: &str, req: &HttpRequestEnvelope) -> Result<HttpResponseEnvelope, String> {
    let bytes = dispatch_call(SERVICE_SERVER, key, &encode(req).unwrap())?;
    decode(&bytes).map_err(|e| e.to_string())
  }

  #[test]
  fn http_router_nest_normalizes_paths_across_edge_cases_and_multi_level_nesting() {
    run_disposers();

    let users = HttpRouter::new().get("/users", |_| Ok(HttpResponseEnvelope::text("users"))).get("/", |_| Ok(HttpResponseEnvelope::text("api-root")));
    let root_slash = HttpRouter::new().get("/users", |_| Ok(HttpResponseEnvelope::text("slash-users")));
    let both_empty = HttpRouter::new().get("", |_| Ok(HttpResponseEnvelope::text("empty-root")));
    let both_slash = HttpRouter::new().get("/", |_| Ok(HttpResponseEnvelope::text("slash-root")));

    let leaf = HttpRouter::new().get("/items/:id", |_| Ok(HttpResponseEnvelope::text("item")));
    let v1 = HttpRouter::new().nest("/v1/", leaf);

    let mut registered = Vec::new();
    let ids = HttpRouter::new()
      .nest("/api/", users)
      .nest("/", root_slash)
      .nest("", both_empty)
      .nest("/", both_slash)
      .nest("/api//", v1)
      .register_with(
        |method, path, key| {
          registered.push((method.to_string(), path.to_string(), key.to_string()));
          Ok(registered.len() as u64)
        },
        |_| Ok(true),
      )
      .expect("nested router registration should succeed");

    assert_eq!(ids, vec![1, 2, 3, 4, 5, 6]);
    assert_eq!(
      registered,
      vec![
        (String::from("GET"), String::from("/api/users"), String::from("http:0:GET:/api/users")),
        (String::from("GET"), String::from("/api"), String::from("http:1:GET:/api")),
        (String::from("GET"), String::from("/users"), String::from("http:2:GET:/users")),
        (String::from("GET"), String::from("/"), String::from("http:3:GET:/")),
        (String::from("GET"), String::from("/"), String::from("http:4:GET:/")),
        (String::from("GET"), String::from("/api/v1/items/:id"), String::from("http:5:GET:/api/v1/items/:id")),
      ]
    );

    assert_eq!(dispatch_http("http:0:GET:/api/users", &make_http_request("GET", "/api/users")).unwrap().body, b"users");
    assert_eq!(dispatch_http("http:1:GET:/api", &make_http_request("GET", "/api")).unwrap().body, b"api-root");
    assert_eq!(dispatch_http("http:2:GET:/users", &make_http_request("GET", "/users")).unwrap().body, b"slash-users");
    assert_eq!(dispatch_http("http:3:GET:/", &make_http_request("GET", "/")).unwrap().body, b"empty-root");
    assert_eq!(dispatch_http("http:4:GET:/", &make_http_request("GET", "/")).unwrap().body, b"slash-root");
    assert_eq!(dispatch_http("http:5:GET:/api/v1/items/:id", &make_http_request("GET", "/api/v1/items/7")).unwrap().body, b"item");

    run_disposers();
  }

  #[test]
  fn http_router_middleware_order_nesting_mutation_and_short_circuit() {
    run_disposers();

    let trace: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

    let t_child = Arc::clone(&trace);
    let child = HttpRouter::new()
      .get("/secret", {
        let t_handler = Arc::clone(&trace);
        move |req| {
          t_handler.lock().unwrap().push(String::from("handler"));
          let hdr = req.headers.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(",");
          Ok(HttpResponseEnvelope::text(hdr))
        }
      })
      .wrap(move |mut req, next| {
        t_child.lock().unwrap().push(String::from("child:before"));
        if req.headers.iter().any(|(k, v)| k == "x-block" && v == "child") {
          t_child.lock().unwrap().push(String::from("child:short"));
          return Ok(HttpResponseEnvelope { status: 403, ..HttpResponseEnvelope::text("child-denied") });
        }
        req.headers.push((String::from("x-child"), String::from("1")));
        let mut res = next(req)?;
        res.headers.push((String::from("x-res-child"), String::from("1")));
        t_child.lock().unwrap().push(String::from("child:after"));
        Ok(res)
      });

    let t_outer = Arc::clone(&trace);
    let t_inner = Arc::clone(&trace);
    let parent = HttpRouter::new()
      .wrap(move |mut req, next| {
        t_outer.lock().unwrap().push(String::from("outer:before"));
        if req.headers.iter().any(|(k, v)| k == "x-block" && v == "outer") {
          t_outer.lock().unwrap().push(String::from("outer:short"));
          return Ok(HttpResponseEnvelope { status: 401, ..HttpResponseEnvelope::text("outer-denied") });
        }
        req.headers.push((String::from("x-outer"), String::from("1")));
        let mut res = next(req)?;
        res.headers.push((String::from("x-res-outer"), String::from("1")));
        t_outer.lock().unwrap().push(String::from("outer:after"));
        Ok(res)
      })
      .wrap(move |mut req, next| {
        t_inner.lock().unwrap().push(String::from("inner:before"));
        req.headers.push((String::from("x-inner"), String::from("1")));
        let mut res = next(req)?;
        res.headers.push((String::from("x-res-inner"), String::from("1")));
        t_inner.lock().unwrap().push(String::from("inner:after"));
        Ok(res)
      })
      .nest("/v1", child);

    let mut keys = Vec::new();
    parent
      .register_with(
        |_, _, key| {
          keys.push(key.to_string());
          Ok(keys.len() as u64)
        },
        |_| Ok(true),
      )
      .expect("nested middleware router should register");
    assert_eq!(keys, vec![String::from("http:0:GET:/v1/secret")]);

    let res = dispatch_http("http:0:GET:/v1/secret", &make_http_request("GET", "/v1/secret")).unwrap();
    assert_eq!(res.status, 200);
    assert_eq!(res.body, b"x-outer=1,x-inner=1,x-child=1");
    assert_eq!(
      res.headers,
      vec![
        (String::from("content-type"), String::from("text/plain;charset=UTF-8")),
        (String::from("x-res-child"), String::from("1")),
        (String::from("x-res-inner"), String::from("1")),
        (String::from("x-res-outer"), String::from("1")),
      ]
    );
    assert_eq!(*trace.lock().unwrap(), vec!["outer:before", "inner:before", "child:before", "handler", "child:after", "inner:after", "outer:after"]);

    trace.lock().unwrap().clear();
    let mut child_block_req = make_http_request("GET", "/v1/secret");
    child_block_req.headers.push((String::from("x-block"), String::from("child")));
    let blocked_child = dispatch_http("http:0:GET:/v1/secret", &child_block_req).unwrap();
    assert_eq!(blocked_child.status, 403);
    assert_eq!(blocked_child.body, b"child-denied");
    assert_eq!(*trace.lock().unwrap(), vec!["outer:before", "inner:before", "child:before", "child:short", "inner:after", "outer:after"]);

    trace.lock().unwrap().clear();
    let mut outer_block_req = make_http_request("GET", "/v1/secret");
    outer_block_req.headers.push((String::from("x-block"), String::from("outer")));
    let blocked_outer = dispatch_http("http:0:GET:/v1/secret", &outer_block_req).unwrap();
    assert_eq!(blocked_outer.status, 401);
    assert_eq!(blocked_outer.body, b"outer-denied");
    assert_eq!(*trace.lock().unwrap(), vec!["outer:before", "outer:short"]);

    run_disposers();
  }

  #[test]
  fn http_router_merge_preserves_per_router_middleware_isolation() {
    run_disposers();

    let router_a = HttpRouter::new().get("/a", |req| Ok(HttpResponseEnvelope::text(req.headers.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(",")))).wrap(|mut req, next| {
      req.headers.push((String::from("x-from"), String::from("a")));
      next(req)
    });

    let router_b = HttpRouter::new().get("/b", |req| Ok(HttpResponseEnvelope::text(req.headers.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join(",")))).wrap(|mut req, next| {
      req.headers.push((String::from("x-from"), String::from("b")));
      next(req)
    });

    let merged = router_a.merge(router_b).wrap(|mut req, next| {
      req.headers.push((String::from("x-shared"), String::from("1")));
      next(req)
    });

    let mut keys = Vec::new();
    merged
      .register_with(
        |_, _, key| {
          keys.push(key.to_string());
          Ok(keys.len() as u64)
        },
        |_| Ok(true),
      )
      .expect("merged router should register");
    assert_eq!(keys, vec![String::from("http:0:GET:/a"), String::from("http:1:GET:/b")]);

    assert_eq!(dispatch_http("http:0:GET:/a", &make_http_request("GET", "/a")).unwrap().body, b"x-shared=1,x-from=a");
    assert_eq!(dispatch_http("http:1:GET:/b", &make_http_request("GET", "/b")).unwrap().body, b"x-shared=1,x-from=b");

    run_disposers();
  }

  #[test]
  fn http_router_multiple_register_with_calls_coexist_and_rollback_isolated() {
    run_disposers();

    let mut next_id = 1u64;
    let mut keys_first = Vec::new();
    let ids_first = HttpRouter::new()
      .get("/health", |_| Ok(HttpResponseEnvelope::text("ok")))
      .get("/version", |_| Ok(HttpResponseEnvelope::text("1.0")))
      .register_with(
        |_, _, key| {
          keys_first.push(key.to_string());
          let id = next_id;
          next_id += 1;
          Ok(id)
        },
        |_| Ok(true),
      )
      .expect("first router should register");
    assert_eq!(ids_first, vec![1, 2]);
    assert_eq!(keys_first, vec![String::from("http:0:GET:/health"), String::from("http:1:GET:/version")]);

    let mut keys_second = Vec::new();
    let ids_second = HttpRouter::new()
      .post("/jobs", |_| Ok(HttpResponseEnvelope::text("created")))
      .register_with(
        |_, _, key| {
          keys_second.push(key.to_string());
          let id = next_id;
          next_id += 1;
          Ok(id)
        },
        |_| Ok(true),
      )
      .expect("second router should register additively");
    assert_eq!(ids_second, vec![3]);
    assert_eq!(keys_second, vec![String::from("http:2:POST:/jobs")]);

    assert_eq!(dispatch_http("http:0:GET:/health", &make_http_request("GET", "/health")).unwrap().body, b"ok");
    assert_eq!(dispatch_http("http:1:GET:/version", &make_http_request("GET", "/version")).unwrap().body, b"1.0");
    assert_eq!(dispatch_http("http:2:POST:/jobs", &make_http_request("POST", "/jobs")).unwrap().body, b"created");

    let mut failed_keys = Vec::new();
    let mut rolled_back = Vec::new();
    let err = HttpRouter::new()
      .get("/partial-1", |_| Ok(HttpResponseEnvelope::text("p1")))
      .get("/partial-2", |_| Ok(HttpResponseEnvelope::text("p2")))
      .get("/boom", |_| Ok(HttpResponseEnvelope::text("boom")))
      .register_with(
        |_, path, key| {
          failed_keys.push(key.to_string());
          if path == "/boom" {
            return Err(String::from("host rejected /boom"));
          }
          let id = next_id;
          next_id += 1;
          Ok(id)
        },
        |id| {
          rolled_back.push(id);
          Ok(true)
        },
      )
      .unwrap_err();

    assert_eq!(err, "host rejected /boom");
    assert_eq!(rolled_back, vec![5, 4]);
    assert_eq!(failed_keys, vec![String::from("http:3:GET:/partial-1"), String::from("http:4:GET:/partial-2"), String::from("http:5:GET:/boom")]);

    assert!(dispatch_http("http:3:GET:/partial-1", &make_http_request("GET", "/partial-1")).is_err());
    assert!(dispatch_http("http:4:GET:/partial-2", &make_http_request("GET", "/partial-2")).is_err());
    assert!(dispatch_http("http:5:GET:/boom", &make_http_request("GET", "/boom")).is_err());

    assert_eq!(dispatch_http("http:0:GET:/health", &make_http_request("GET", "/health")).unwrap().body, b"ok");
    assert_eq!(dispatch_http("http:1:GET:/version", &make_http_request("GET", "/version")).unwrap().body, b"1.0");
    assert_eq!(dispatch_http("http:2:POST:/jobs", &make_http_request("POST", "/jobs")).unwrap().body, b"created");

    run_disposers();
  }

  #[test]
  fn http_router_unified_streaming_routes_middleware_nest_merge_rollback_and_managed_streams() {
    use cordis_package_sdk::services::server::{HttpStreamChunkRequest, HttpStreamChunkResponse, HttpStreamRouteCloseRequest, HttpStreamRouteCloseResponse, HttpStreamRouteResponse};
    run_disposers();

    let closed_events: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
    let c1 = Arc::clone(&closed_events);
    let c2 = Arc::clone(&closed_events);

    let sub = HttpRouter::new()
      .get("/info", |req| Ok(HttpResponseEnvelope::text(format!("info:{}", req.header("x-outer").unwrap_or("")))))
      .stream_get("/events", move |req| {
        let seen_outer = req.header("x-outer").unwrap_or("").to_string();
        let seen_sub = req.header("x-sub").unwrap_or("").to_string();
        let c1 = Arc::clone(&c1);
        Ok(
          HttpStreamBody::sse()
            .initial_chunk(format!("init:{seen_outer}:{seen_sub}").into_bytes())
            .from_chunks(vec![b"chunk-1".to_vec(), b"chunk-2".to_vec()])
            .on_close(move || c1.lock().unwrap().push("events-closed")),
        )
      })
      .wrap(|mut req, next| {
        req.headers.push((String::from("x-sub"), String::from("1")));
        let mut res = next(req)?;
        res.headers.push((String::from("x-res-sub"), String::from("1")));
        Ok(res)
      });

    let extra = HttpRouter::new()
      .stream_post("/upload", move |_| {
        let c2 = Arc::clone(&c2);
        Ok(HttpStreamBody::ok().status(202).initial_chunk(b"start".to_vec()).chunks(|_| Ok(HttpStreamChunkResponse { chunk: b"more".to_vec(), eof: false })).on_close(move || {
          c2.lock().unwrap().push("upload-closed");
        }))
      })
      .stream_put("/p", |_| Ok(HttpStreamBody::ok().eof(true)))
      .stream_patch("/pa", |_| Ok(HttpStreamBody::ok().eof(true)))
      .stream_delete("/d", |_| Ok(HttpStreamBody::ok().eof(true)))
      .stream_route("OPTIONS", "/o", |_| Ok(HttpStreamBody::ok().eof(true)));

    let router = HttpRouter::new().nest("/api", sub).merge(extra).wrap(|mut req, next| {
      if req.header("x-deny") == Some("1") {
        return Ok(HttpResponseEnvelope::text("blocked").status(401));
      }
      req.headers.push((String::from("x-outer"), String::from("yes")));
      let mut res = next(req)?;
      res.headers.push((String::from("x-res-outer"), String::from("yes")));
      Ok(res)
    });

    let mut registered = Vec::new();
    let ids = router
      .register_routes_with(
        |kind, method, path, key| {
          registered.push((kind, method.to_string(), path.to_string(), key.to_string()));
          Ok(registered.len() as u64)
        },
        |_| Ok(true),
      )
      .expect("unified router registration should succeed");
    assert_eq!(ids, vec![1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(registered[0].0, HttpRouteKind::Buffered);
    assert_eq!(registered[0].2, "/api/info");
    assert_eq!(registered[1].0, HttpRouteKind::Streaming);
    assert_eq!(registered[1].2, "/api/events");
    assert_eq!(registered[2].0, HttpRouteKind::Streaming);
    assert_eq!(registered[2].2, "/upload");

    // Buffered route runs shared middleware.
    let info_resp = dispatch_http(&registered[0].3, &make_http_request("GET", "/api/info")).unwrap();
    assert_eq!(info_resp.body, b"info:yes");
    assert!(info_resp.headers.iter().any(|(k, v)| k == "x-res-sub" && v == "1"));
    assert!(info_resp.headers.iter().any(|(k, v)| k == "x-res-outer" && v == "yes"));

    // Streaming route runs outer + sub middleware and allocates a managed stream.
    let open_bytes = dispatch_call(SERVICE_SERVER, &registered[1].3, &encode(&make_http_request("GET", "/api/events")).unwrap()).unwrap();
    let open: HttpStreamRouteResponse = decode(&open_bytes).unwrap();
    assert_eq!(open.status, 200);
    assert_eq!(open.initial_chunk, b"init:yes:1");
    assert!(!open.eof);
    assert!(open.headers.iter().any(|(k, v)| k == "x-res-sub" && v == "1"));
    assert!(open.headers.iter().any(|(k, v)| k == "x-res-outer" && v == "yes"));

    let c1_bytes = dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: open.stream_id, max_bytes: Some(64) }).unwrap()).unwrap();
    let chunk1: HttpStreamChunkResponse = decode(&c1_bytes).unwrap();
    assert_eq!(chunk1.chunk, b"chunk-1");
    assert!(!chunk1.eof);
    assert!(closed_events.lock().unwrap().is_empty());

    let c2_bytes = dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: open.stream_id, max_bytes: Some(64) }).unwrap()).unwrap();
    let chunk2: HttpStreamChunkResponse = decode(&c2_bytes).unwrap();
    assert_eq!(chunk2.chunk, b"chunk-2");
    assert!(chunk2.eof);
    assert_eq!(*closed_events.lock().unwrap(), vec!["events-closed"]);

    // Stream is removed immediately on EOF.
    assert!(dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: open.stream_id, max_bytes: None }).unwrap()).is_err());

    // Middleware short-circuiting a streaming route returns eof=true without registering an active stream.
    let mut deny_req = make_http_request("GET", "/api/events");
    deny_req.headers.push((String::from("x-deny"), String::from("1")));
    let denied_bytes = dispatch_call(SERVICE_SERVER, &registered[1].3, &encode(&deny_req).unwrap()).unwrap();
    let denied: HttpStreamRouteResponse = decode(&denied_bytes).unwrap();
    assert_eq!(denied.status, 401);
    assert_eq!(denied.initial_chunk, b"blocked");
    assert!(denied.eof);
    assert_ne!(denied.stream_id, open.stream_id);
    assert!(dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: denied.stream_id, max_bytes: None }).unwrap()).is_err());

    // Disconnect via stream_close invokes on_close and is idempotent.
    let up_bytes = dispatch_call(SERVICE_SERVER, &registered[2].3, &encode(&make_http_request("POST", "/upload")).unwrap()).unwrap();
    let up: HttpStreamRouteResponse = decode(&up_bytes).unwrap();
    assert_eq!(up.status, 202);
    assert!(!up.eof);
    let close_bytes = dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CLOSE, &encode(&HttpStreamRouteCloseRequest { stream_id: up.stream_id }).unwrap()).unwrap();
    let close_resp: HttpStreamRouteCloseResponse = decode(&close_bytes).unwrap();
    assert!(close_resp.closed);
    assert_eq!(*closed_events.lock().unwrap(), vec!["events-closed", "upload-closed"]);
    let close_again: HttpStreamRouteCloseResponse =
      decode(&dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CLOSE, &encode(&HttpStreamRouteCloseRequest { stream_id: up.stream_id }).unwrap()).unwrap()).unwrap();
    assert!(!close_again.closed);

    // Manual on_stream_chunk callback takes precedence over managed streams.
    let up2_bytes = dispatch_call(SERVICE_SERVER, &registered[2].3, &encode(&make_http_request("POST", "/upload")).unwrap()).unwrap();
    let up2: HttpStreamRouteResponse = decode(&up2_bytes).unwrap();
    rpc::server::on_stream_chunk(|_| Ok(HttpStreamChunkResponse { chunk: b"manual".to_vec(), eof: false }));
    let manual_chunk: HttpStreamChunkResponse =
      decode(&dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: up2.stream_id, max_bytes: None }).unwrap()).unwrap()).unwrap();
    assert_eq!(manual_chunk.chunk, b"manual");
    assert!(rpc::server::off_stream_chunk());

    // Atomic rollback on partial failure across mixed buffered + streaming routes.
    let mut rolled_back = Vec::new();
    let err = HttpRouter::new()
      .get("/ok", |_| Ok(HttpResponseEnvelope::text("ok")))
      .stream_get("/ok-stream", |_| Ok(HttpStreamBody::ok().eof(true)))
      .stream_post("/fail-stream", |_| Ok(HttpStreamBody::ok().eof(true)))
      .register_routes_with(
        |_kind, _method, path, _key| {
          if path == "/fail-stream" {
            return Err(String::from("stream limit exceeded"));
          }
          Ok(if path == "/ok" { 100 } else { 101 })
        },
        |id| {
          rolled_back.push(id);
          Ok(true)
        },
      )
      .unwrap_err();
    assert_eq!(err, "stream limit exceeded");
    assert_eq!(rolled_back, vec![101, 100]);

    // run_disposers clears remaining active streams and fires on_close.
    run_disposers();
    assert_eq!(*closed_events.lock().unwrap(), vec!["events-closed", "upload-closed", "upload-closed"]);
    assert!(dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: up2.stream_id, max_bytes: None }).unwrap()).is_err());
  }

  #[test]
  fn http_stream_on_close_runs_once_across_all_exit_paths() {
    use cordis_package_sdk::services::server::{HttpStreamChunkRequest, HttpStreamChunkResponse, HttpStreamRouteCloseRequest, HttpStreamRouteCloseResponse, HttpStreamRouteResponse};
    use std::sync::atomic::{AtomicUsize, Ordering};
    run_disposers();

    let eof_closes = Arc::new(AtomicUsize::new(0));
    let immediate_eof_closes = Arc::new(AtomicUsize::new(0));
    let no_producer_closes = Arc::new(AtomicUsize::new(0));
    let producer_err_closes = Arc::new(AtomicUsize::new(0));
    let mw_override_closes = Arc::new(AtomicUsize::new(0));
    let mw_err_closes = Arc::new(AtomicUsize::new(0));
    let explicit_close_closes = Arc::new(AtomicUsize::new(0));
    let dispose_closes = Arc::new(AtomicUsize::new(0));

    let c_eof = Arc::clone(&eof_closes);
    let c_imm = Arc::clone(&immediate_eof_closes);
    let c_none = Arc::clone(&no_producer_closes);
    let c_perr = Arc::clone(&producer_err_closes);
    let c_mwo = Arc::clone(&mw_override_closes);
    let c_mwe = Arc::clone(&mw_err_closes);
    let c_exp = Arc::clone(&explicit_close_closes);
    let c_disp = Arc::clone(&dispose_closes);

    let mut keys = Vec::new();
    HttpRouter::new()
      .stream_get("/eof", move |_| {
        let c = Arc::clone(&c_eof);
        Ok(HttpStreamBody::ok().from_chunks(vec![b"a".to_vec(), b"b".to_vec()]).on_close(move || {
          c.fetch_add(1, Ordering::SeqCst);
        }))
      })
      .stream_get("/immediate-eof", move |_| {
        let c = Arc::clone(&c_imm);
        Ok(HttpStreamBody::ok().initial_chunk(b"done".to_vec()).eof(true).chunks(|_| Ok(HttpStreamChunkResponse { chunk: b"never".to_vec(), eof: true })).on_close(move || {
          c.fetch_add(1, Ordering::SeqCst);
        }))
      })
      .stream_get("/no-producer", move |_| {
        let c = Arc::clone(&c_none);
        Ok(HttpStreamBody::ok().initial_chunk(b"only".to_vec()).on_close(move || {
          c.fetch_add(1, Ordering::SeqCst);
        }))
      })
      .stream_get("/producer-err", move |_| {
        let c = Arc::clone(&c_perr);
        let mut step = 0u8;
        Ok(
          HttpStreamBody::ok()
            .chunks(move |_| {
              step += 1;
              if step == 1 { Ok(HttpStreamChunkResponse { chunk: b"ok".to_vec(), eof: false }) } else { Err(String::from("cursor failed")) }
            })
            .on_close(move || {
              c.fetch_add(1, Ordering::SeqCst);
            }),
        )
      })
      .stream_get("/mw-override", move |_| {
        let c = Arc::clone(&c_mwo);
        Ok(HttpStreamBody::ok().chunks(|_| Ok(HttpStreamChunkResponse { chunk: b"never".to_vec(), eof: false })).on_close(move || {
          c.fetch_add(1, Ordering::SeqCst);
        }))
      })
      .stream_get("/mw-err", move |_| {
        let c = Arc::clone(&c_mwe);
        Ok(HttpStreamBody::ok().chunks(|_| Ok(HttpStreamChunkResponse { chunk: b"never".to_vec(), eof: false })).on_close(move || {
          c.fetch_add(1, Ordering::SeqCst);
        }))
      })
      .stream_get("/explicit-close", move |_| {
        let c = Arc::clone(&c_exp);
        Ok(HttpStreamBody::ok().chunks(|_| Ok(HttpStreamChunkResponse { chunk: b"tick".to_vec(), eof: false })).on_close(move || {
          c.fetch_add(1, Ordering::SeqCst);
        }))
      })
      .stream_get("/dispose-close", move |_| {
        let c = Arc::clone(&c_disp);
        Ok(HttpStreamBody::ok().chunks(|_| Ok(HttpStreamChunkResponse { chunk: b"tick".to_vec(), eof: false })).on_close(move || {
          c.fetch_add(1, Ordering::SeqCst);
        }))
      })
      .wrap(|req, next| {
        let path = req.path.clone();
        let res = next(req)?;
        if path == "/mw-override" {
          return Ok(HttpResponseEnvelope::text("overridden").status(200));
        }
        if path == "/mw-err" {
          return Err(String::from("middleware failed"));
        }
        Ok(res)
      })
      .register_routes_with(
        |_kind, _method, _path, key| {
          keys.push(key.to_string());
          Ok(keys.len() as u64)
        },
        |_| Ok(true),
      )
      .expect("streaming routes should register");

    // 1. Normal EOF: does not fire until eof=true, fires once, clears active_streams.
    let eof_open: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, &keys[0], &encode(&make_http_request("GET", "/eof")).unwrap()).unwrap()).unwrap();
    assert!(!eof_open.eof);
    assert_eq!(eof_closes.load(Ordering::SeqCst), 0);
    let ch1: HttpStreamChunkResponse =
      decode(&dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: eof_open.stream_id, max_bytes: None }).unwrap()).unwrap()).unwrap();
    assert!(!ch1.eof);
    assert_eq!(eof_closes.load(Ordering::SeqCst), 0);
    let ch2: HttpStreamChunkResponse =
      decode(&dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: eof_open.stream_id, max_bytes: None }).unwrap()).unwrap()).unwrap();
    assert!(ch2.eof);
    assert_eq!(eof_closes.load(Ordering::SeqCst), 1);
    let close_after_eof: HttpStreamRouteCloseResponse =
      decode(&dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CLOSE, &encode(&HttpStreamRouteCloseRequest { stream_id: eof_open.stream_id }).unwrap()).unwrap()).unwrap();
    assert!(!close_after_eof.closed);
    assert_eq!(eof_closes.load(Ordering::SeqCst), 1);

    // 2. Immediate EOF (`eof: true`) invokes on_close once and registers no active stream.
    let imm_open: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, &keys[1], &encode(&make_http_request("GET", "/immediate-eof")).unwrap()).unwrap()).unwrap();
    assert!(imm_open.eof);
    assert_eq!(imm_open.initial_chunk, b"done");
    assert_eq!(immediate_eof_closes.load(Ordering::SeqCst), 1);
    assert!(dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: imm_open.stream_id, max_bytes: None }).unwrap()).is_err());

    // 3. `producer: None` invokes on_close once and registers no active stream.
    let none_open: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, &keys[2], &encode(&make_http_request("GET", "/no-producer")).unwrap()).unwrap()).unwrap();
    assert!(none_open.eof);
    assert_eq!(none_open.initial_chunk, b"only");
    assert_eq!(no_producer_closes.load(Ordering::SeqCst), 1);
    assert!(dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: none_open.stream_id, max_bytes: None }).unwrap()).is_err());

    // 4. Producer returning Err invokes on_close once and clears active_streams.
    let perr_open: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, &keys[3], &encode(&make_http_request("GET", "/producer-err")).unwrap()).unwrap()).unwrap();
    let ok_ch: HttpStreamChunkResponse =
      decode(&dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: perr_open.stream_id, max_bytes: None }).unwrap()).unwrap()).unwrap();
    assert_eq!(ok_ch.chunk, b"ok");
    assert_eq!(producer_err_closes.load(Ordering::SeqCst), 0);
    let err = dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: perr_open.stream_id, max_bytes: None }).unwrap()).unwrap_err();
    assert_eq!(err, "cursor failed");
    assert_eq!(producer_err_closes.load(Ordering::SeqCst), 1);
    assert!(dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: perr_open.stream_id, max_bytes: None }).unwrap()).is_err());

    // 5. Middleware body override drops stashed HttpStreamBody and invokes on_close once.
    let mwo_open: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, &keys[4], &encode(&make_http_request("GET", "/mw-override")).unwrap()).unwrap()).unwrap();
    assert!(mwo_open.eof);
    assert_eq!(mwo_open.initial_chunk, b"overridden");
    assert_eq!(mw_override_closes.load(Ordering::SeqCst), 1);
    assert!(dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: mwo_open.stream_id, max_bytes: None }).unwrap()).is_err());

    // 6. Middleware returning Err drops stashed HttpStreamBody and invokes on_close once.
    let mw_err = dispatch_call(SERVICE_SERVER, &keys[5], &encode(&make_http_request("GET", "/mw-err")).unwrap()).unwrap_err();
    assert_eq!(mw_err, "middleware failed");
    assert_eq!(mw_err_closes.load(Ordering::SeqCst), 1);

    // 7. Explicit stream_close invokes on_close once and is idempotent.
    let exp_open: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, &keys[6], &encode(&make_http_request("GET", "/explicit-close")).unwrap()).unwrap()).unwrap();
    assert_eq!(explicit_close_closes.load(Ordering::SeqCst), 0);
    let close1: HttpStreamRouteCloseResponse =
      decode(&dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CLOSE, &encode(&HttpStreamRouteCloseRequest { stream_id: exp_open.stream_id }).unwrap()).unwrap()).unwrap();
    assert!(close1.closed);
    assert_eq!(explicit_close_closes.load(Ordering::SeqCst), 1);
    let close2: HttpStreamRouteCloseResponse =
      decode(&dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CLOSE, &encode(&HttpStreamRouteCloseRequest { stream_id: exp_open.stream_id }).unwrap()).unwrap()).unwrap();
    assert!(!close2.closed);
    assert_eq!(explicit_close_closes.load(Ordering::SeqCst), 1);

    // 8. Early direct drop of HttpStreamBody invokes on_close once (and replacing on_close disarms prior callback).
    let direct_drop = Arc::new(AtomicUsize::new(0));
    let replaced_cb = Arc::new(AtomicUsize::new(0));
    {
      let d = Arc::clone(&direct_drop);
      let r = Arc::clone(&replaced_cb);
      let _body = HttpStreamBody::ok()
        .on_close(move || {
          r.fetch_add(1, Ordering::SeqCst);
        })
        .on_close(move || {
          d.fetch_add(1, Ordering::SeqCst);
        });
      assert_eq!(replaced_cb.load(Ordering::SeqCst), 0);
      assert_eq!(direct_drop.load(Ordering::SeqCst), 0);
    }
    assert_eq!(replaced_cb.load(Ordering::SeqCst), 0);
    assert_eq!(direct_drop.load(Ordering::SeqCst), 1);

    // 9. run_disposers drops remaining active streams and invokes on_close once.
    let disp_open: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, &keys[7], &encode(&make_http_request("GET", "/dispose-close")).unwrap()).unwrap()).unwrap();
    assert_eq!(dispose_closes.load(Ordering::SeqCst), 0);
    run_disposers();
    assert_eq!(dispose_closes.load(Ordering::SeqCst), 1);
    assert!(dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: disp_open.stream_id, max_bytes: None }).unwrap()).is_err());
  }

  #[test]
  fn http_stream_on_close_allows_reentrant_sdk_state_access_without_borrow_panic() {
    use cordis_package_sdk::services::server::{HttpStreamChunkRequest, HttpStreamChunkResponse, HttpStreamRouteCloseRequest, HttpStreamRouteCloseResponse, HttpStreamRouteResponse};
    run_disposers();

    let events: Arc<Mutex<Vec<&'static str>>> = Arc::new(Mutex::new(Vec::new()));
    let e_eof = Arc::clone(&events);
    let e_err = Arc::clone(&events);
    let e_close = Arc::clone(&events);
    let e_disp = Arc::clone(&events);

    let mut keys = Vec::new();
    HttpRouter::new()
      .stream_get("/reentrant-eof", move |_| {
        let e = Arc::clone(&e_eof);
        Ok(HttpStreamBody::ok().from_chunks(vec![b"end".to_vec()]).on_close(move || {
          register_callback("reentrant", "eof", |x: u32| Ok(x + 1));
          let out: u32 = decode(&dispatch_call("reentrant", "eof", &encode(&1u32).unwrap()).unwrap()).unwrap();
          assert_eq!(out, 2);
          assert!(unregister_callback("reentrant", "eof"));
          e.lock().unwrap().push("eof");
        }))
      })
      .stream_get("/reentrant-err", move |_| {
        let e = Arc::clone(&e_err);
        Ok(HttpStreamBody::ok().chunks(|_| Err(String::from("boom"))).on_close(move || {
          on_dispose(|| {});
          register_callback("reentrant", "err", |x: u32| Ok(x + 1));
          assert!(unregister_callback("reentrant", "err"));
          e.lock().unwrap().push("err");
        }))
      })
      .stream_get("/reentrant-close", move |_| {
        let e = Arc::clone(&e_close);
        Ok(HttpStreamBody::ok().chunks(|_| Ok(HttpStreamChunkResponse { chunk: b"x".to_vec(), eof: false })).on_close(move || {
          register_callback("reentrant", "close", |x: u32| Ok(x + 1));
          assert!(unregister_callback("reentrant", "close"));
          e.lock().unwrap().push("close");
        }))
      })
      .stream_get("/reentrant-dispose", move |_| {
        let e = Arc::clone(&e_disp);
        Ok(HttpStreamBody::ok().chunks(|_| Ok(HttpStreamChunkResponse { chunk: b"x".to_vec(), eof: false })).on_close(move || {
          register_callback("reentrant", "dispose", |x: u32| Ok(x + 1));
          assert!(unregister_callback("reentrant", "dispose"));
          e.lock().unwrap().push("dispose");
        }))
      })
      .register_routes_with(
        |_kind, _method, _path, key| {
          keys.push(key.to_string());
          Ok(keys.len() as u64)
        },
        |_| Ok(true),
      )
      .expect("reentrant routes should register");

    let s_eof: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, &keys[0], &encode(&make_http_request("GET", "/reentrant-eof")).unwrap()).unwrap()).unwrap();
    let _: HttpStreamChunkResponse =
      decode(&dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: s_eof.stream_id, max_bytes: None }).unwrap()).unwrap()).unwrap();

    let s_err: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, &keys[1], &encode(&make_http_request("GET", "/reentrant-err")).unwrap()).unwrap()).unwrap();
    assert!(dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CHUNK, &encode(&HttpStreamChunkRequest { stream_id: s_err.stream_id, max_bytes: None }).unwrap()).is_err());

    let s_close: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, &keys[2], &encode(&make_http_request("GET", "/reentrant-close")).unwrap()).unwrap()).unwrap();
    let close_resp: HttpStreamRouteCloseResponse =
      decode(&dispatch_call(SERVICE_SERVER, rpc::server::METHOD_STREAM_CLOSE, &encode(&HttpStreamRouteCloseRequest { stream_id: s_close.stream_id }).unwrap()).unwrap()).unwrap();
    assert!(close_resp.closed);

    let _s_disp: HttpStreamRouteResponse = decode(&dispatch_call(SERVICE_SERVER, &keys[3], &encode(&make_http_request("GET", "/reentrant-dispose")).unwrap()).unwrap()).unwrap();
    run_disposers();

    assert_eq!(*events.lock().unwrap(), vec!["eof", "err", "close", "dispose"]);
  }
}

#[cfg(all(feature = "runtime", feature = "std"))]
mod config_entries_and_apply {
  use std::cell::RefCell;
  use std::collections::BTreeMap;

  use cordis_package_sdk::{__apply_trait_plugin, CordisPlugin, Deserialize, GuestError, Serialize, WasmConfigEntry, WasmConfigField, WasmConfigValue, decode_config_entries, encode};

  fn default_greeting() -> String {
    String::from("Hello")
  }

  fn default_retries() -> u32 {
    3
  }

  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  struct DefaultPluginConfig {
    #[serde(default = "default_greeting")]
    greeting: String,
    #[serde(default = "default_retries")]
    retries: u32,
    #[serde(default)]
    enabled: bool,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct RequiredPluginConfig {
    api_key: String,
  }

  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  struct NestedServerConfig {
    host: String,
    port: u16,
    tags: Vec<String>,
    optional_note: Option<String>,
  }

  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  struct ComplexPluginConfig {
    greeting: String,
    ratio: f64,
    server: NestedServerConfig,
    matrix: Vec<Vec<i64>>,
    metadata: BTreeMap<String, String>,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct PositionalConfig {
    id: u64,
    label: String,
    active: bool,
  }

  std::thread_local! {
    static CAPTURED_DEFAULT: RefCell<Option<DefaultPluginConfig>> = const { RefCell::new(None) };
    static CAPTURED_UNIT: RefCell<bool> = const { RefCell::new(false) };
    static CAPTURED_COMPLEX: RefCell<Option<ComplexPluginConfig>> = const { RefCell::new(None) };
    static CAPTURED_POSITIONAL: RefCell<Option<PositionalConfig>> = const { RefCell::new(None) };
  }

  struct UnitPlugin;
  impl CordisPlugin for UnitPlugin {
    type Config = ();
    fn apply(_config: Self::Config) -> Result<(), String> {
      CAPTURED_UNIT.with(|c| *c.borrow_mut() = true);
      Ok(())
    }
  }

  struct DefaultPlugin;
  impl CordisPlugin for DefaultPlugin {
    type Config = DefaultPluginConfig;
    fn apply(config: Self::Config) -> Result<(), String> {
      CAPTURED_DEFAULT.with(|c| *c.borrow_mut() = Some(config));
      Ok(())
    }
  }

  struct RequiredPlugin;
  impl CordisPlugin for RequiredPlugin {
    type Config = RequiredPluginConfig;
    fn apply(_config: Self::Config) -> Result<(), String> {
      Ok(())
    }
  }

  struct ComplexPlugin;
  impl CordisPlugin for ComplexPlugin {
    type Config = ComplexPluginConfig;
    fn apply(config: Self::Config) -> Result<(), String> {
      CAPTURED_COMPLEX.with(|c| *c.borrow_mut() = Some(config));
      Ok(())
    }
  }

  struct PositionalPlugin;
  impl CordisPlugin for PositionalPlugin {
    type Config = PositionalConfig;
    fn apply(config: Self::Config) -> Result<(), String> {
      CAPTURED_POSITIONAL.with(|c| *c.borrow_mut() = Some(config));
      Ok(())
    }
  }

  #[test]
  fn apply_trait_plugin_decodes_entry_list_config() {
    CAPTURED_DEFAULT.with(|c| *c.borrow_mut() = None);
    let entries = vec![
      WasmConfigEntry { key: String::from("greeting"), value: WasmConfigValue::String(String::from("Bonjour")), nodes: Vec::new() },
      WasmConfigEntry { key: String::from("retries"), value: WasmConfigValue::Int(7), nodes: Vec::new() },
      WasmConfigEntry { key: String::from("enabled"), value: WasmConfigValue::Bool(true), nodes: Vec::new() },
    ];
    let bytes = encode(&entries).expect("encode entries");
    __apply_trait_plugin::<DefaultPlugin>(&bytes).expect("apply entry-list config");

    let got = CAPTURED_DEFAULT.with(|c| c.borrow_mut().take()).expect("captured config");
    assert_eq!(got, DefaultPluginConfig { greeting: String::from("Bonjour"), retries: 7, enabled: true });
  }

  #[test]
  fn apply_trait_plugin_empty_slice_supports_unit_and_default_structs() {
    CAPTURED_UNIT.with(|c| *c.borrow_mut() = false);
    __apply_trait_plugin::<UnitPlugin>(&[]).expect("empty slice should decode unit ()");
    assert!(CAPTURED_UNIT.with(|c| *c.borrow()));

    CAPTURED_DEFAULT.with(|c| *c.borrow_mut() = None);
    __apply_trait_plugin::<DefaultPlugin>(&[]).expect("empty slice should decode #[serde(default)] struct");
    let got = CAPTURED_DEFAULT.with(|c| c.borrow_mut().take()).expect("captured default config");
    assert_eq!(got, DefaultPluginConfig { greeting: String::from("Hello"), retries: 3, enabled: false });

    let err = __apply_trait_plugin::<RequiredPlugin>(&[]).unwrap_err();
    assert!(err.contains("config decode failed"), "unexpected error: {err}");
    assert!(err.contains("api_key"), "expected missing field name in error: {err}");
  }

  #[test]
  fn apply_trait_plugin_decodes_nested_arrays_and_objects() {
    CAPTURED_COMPLEX.with(|c| *c.borrow_mut() = None);
    let server_entry = WasmConfigEntry {
      key: String::from("server"),
      value: WasmConfigValue::Object(vec![
        WasmConfigField { key: String::from("host"), node: 0 },
        WasmConfigField { key: String::from("port"), node: 1 },
        WasmConfigField { key: String::from("tags"), node: 4 },
        WasmConfigField { key: String::from("optional_note"), node: 5 },
      ]),
      nodes: vec![
        WasmConfigValue::String(String::from("127.0.0.1")),
        WasmConfigValue::Int(8080),
        WasmConfigValue::String(String::from("edge")),
        WasmConfigValue::String(String::from("wasm")),
        WasmConfigValue::Array(vec![2, 3]),
        WasmConfigValue::Null,
      ],
    };
    let matrix_entry = WasmConfigEntry {
      key: String::from("matrix"),
      value: WasmConfigValue::Array(vec![2, 5]),
      nodes: vec![WasmConfigValue::Int(1), WasmConfigValue::Int(2), WasmConfigValue::Array(vec![0, 1]), WasmConfigValue::Int(3), WasmConfigValue::Int(4), WasmConfigValue::Array(vec![3, 4])],
    };
    let metadata_entry = WasmConfigEntry {
      key: String::from("metadata"),
      value: WasmConfigValue::Object(vec![WasmConfigField { key: String::from("env"), node: 0 }]),
      nodes: vec![WasmConfigValue::String(String::from("prod"))],
    };
    let entries = vec![
      WasmConfigEntry { key: String::from("greeting"), value: WasmConfigValue::String(String::from("Hi")), nodes: Vec::new() },
      WasmConfigEntry { key: String::from("ratio"), value: WasmConfigValue::Float(0.75), nodes: Vec::new() },
      server_entry,
      matrix_entry,
      metadata_entry,
    ];

    let bytes = encode(&entries).expect("encode nested entries");
    __apply_trait_plugin::<ComplexPlugin>(&bytes).expect("apply nested config");

    let got = CAPTURED_COMPLEX.with(|c| c.borrow_mut().take()).expect("captured complex config");
    assert_eq!(
      got,
      ComplexPluginConfig {
        greeting: String::from("Hi"),
        ratio: 0.75,
        server: NestedServerConfig { host: String::from("127.0.0.1"), port: 8080, tags: vec![String::from("edge"), String::from("wasm")], optional_note: None },
        matrix: vec![vec![1, 2], vec![3, 4]],
        metadata: BTreeMap::from([(String::from("env"), String::from("prod"))]),
      }
    );
  }

  #[test]
  fn apply_trait_plugin_falls_back_to_positional_struct_when_entry_decode_fails() {
    CAPTURED_POSITIONAL.with(|c| *c.borrow_mut() = None);
    let expected = PositionalConfig { id: 9001, label: String::from("positional-host"), active: true };
    let bytes = encode(&expected).expect("encode positional struct");
    __apply_trait_plugin::<PositionalPlugin>(&bytes).expect("positional fallback should succeed");

    let got = CAPTURED_POSITIONAL.with(|c| c.borrow_mut().take()).expect("captured positional config");
    assert_eq!(got, expected);
  }

  #[test]
  fn decode_config_entries_rejects_invalid_types_oob_nodes_and_excessive_depth() {
    // Type mismatch: string where u32 is expected.
    let bad_type = vec![WasmConfigEntry { key: String::from("retries"), value: WasmConfigValue::String(String::from("not-a-number")), nodes: Vec::new() }];
    assert!(matches!(decode_config_entries::<DefaultPluginConfig>(&bad_type), Err(GuestError::ConfigDecode(_))));
    let apply_err = __apply_trait_plugin::<DefaultPlugin>(&encode(&bad_type).unwrap()).unwrap_err();
    assert!(apply_err.contains("config decode failed"), "unexpected apply error: {apply_err}");

    // Out-of-bounds array node index.
    let oob_array = vec![WasmConfigEntry { key: String::from("matrix"), value: WasmConfigValue::Array(vec![99]), nodes: Vec::new() }];
    let err = decode_config_entries::<BTreeMap<String, Vec<i64>>>(&oob_array).unwrap_err();
    assert!(matches!(err, GuestError::ConfigDecode(ref msg) if msg.contains("out of bounds")));

    // Out-of-bounds object field node index.
    let oob_object = vec![WasmConfigEntry {
      key: String::from("metadata"),
      value: WasmConfigValue::Object(vec![WasmConfigField { key: String::from("env"), node: 4 }]),
      nodes: vec![WasmConfigValue::String(String::from("only-node-0"))],
    }];
    let err = decode_config_entries::<BTreeMap<String, BTreeMap<String, String>>>(&oob_object).unwrap_err();
    assert!(matches!(err, GuestError::ConfigDecode(ref msg) if msg.contains("out of bounds")));

    // Cyclic node reference is rejected immediately by the per-entry visited-node bitset.
    #[derive(Debug, Deserialize)]
    struct RecursiveList(#[allow(dead_code)] Vec<RecursiveList>);
    let cyclic = vec![WasmConfigEntry { key: String::from("loop"), value: WasmConfigValue::Array(vec![0]), nodes: vec![WasmConfigValue::Array(vec![0])] }];
    let err = decode_config_entries::<BTreeMap<String, RecursiveList>>(&cyclic).unwrap_err();
    assert!(matches!(err, GuestError::ConfigDecode(ref msg) if msg.contains("already visited")), "expected visited-node cycle error, got {err:?}");

    // Non-empty entries rejected for unit type ().
    let non_empty = vec![WasmConfigEntry { key: String::from("extra"), value: WasmConfigValue::Bool(true), nodes: Vec::new() }];
    assert!(matches!(decode_config_entries::<()>(&non_empty), Err(GuestError::ConfigDecode(_))));
  }

  #[test]
  fn apply_trait_plugin_decodes_falsy_positional_single_field_configs_and_defaults() {
    fn default_true() -> bool {
      true
    }
    fn default_num() -> u32 {
      42
    }
    fn default_str() -> String {
      String::from("non-empty")
    }
    fn default_opt() -> Option<String> {
      Some(String::from("present"))
    }
    fn default_vec() -> Vec<u32> {
      vec![1, 2, 3]
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct ReqBool {
      flag: bool,
    }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct DefBool {
      #[serde(default = "default_true")]
      flag: bool,
    }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct ReqU32 {
      count: u32,
    }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct DefU32 {
      #[serde(default = "default_num")]
      count: u32,
    }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct ReqStr {
      text: String,
    }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct DefStr {
      #[serde(default = "default_str")]
      text: String,
    }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct ReqOpt {
      opt: Option<String>,
    }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct DefOpt {
      #[serde(default = "default_opt")]
      opt: Option<String>,
    }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct ReqVec {
      items: Vec<u32>,
    }
    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    struct DefVec {
      #[serde(default = "default_vec")]
      items: Vec<u32>,
    }

    macro_rules! check_falsy {
      ($ty:ty, $val:expr) => {{
        std::thread_local! {
          static OUT: RefCell<Option<$ty>> = const { RefCell::new(None) };
        }
        struct P;
        impl CordisPlugin for P {
          type Config = $ty;
          fn apply(config: Self::Config) -> Result<(), String> {
            OUT.with(|c| *c.borrow_mut() = Some(config));
            Ok(())
          }
        }
        let expected: $ty = $val;
        let bytes = encode(&expected).expect("encode falsy positional");
        assert_eq!(bytes, [0x00], "expected [0x00] collision payload for {}", core::any::type_name::<$ty>());
        __apply_trait_plugin::<P>(&bytes).expect("apply falsy positional payload");
        let got = OUT.with(|c| c.borrow_mut().take()).expect("captured");
        assert_eq!(got, expected);
      }};
    }

    check_falsy!(ReqBool, ReqBool { flag: false });
    check_falsy!(DefBool, DefBool { flag: false });
    check_falsy!(ReqU32, ReqU32 { count: 0 });
    check_falsy!(DefU32, DefU32 { count: 0 });
    check_falsy!(ReqStr, ReqStr { text: String::new() });
    check_falsy!(DefStr, DefStr { text: String::new() });
    check_falsy!(ReqOpt, ReqOpt { opt: None });
    check_falsy!(DefOpt, DefOpt { opt: None });
    check_falsy!(ReqVec, ReqVec { items: Vec::new() });
    check_falsy!(DefVec, DefVec { items: Vec::new() });

    // Legacy [0x00] empty Vec<WasmConfigEntry> still works for () and multi-field #[serde(default)] structs.
    CAPTURED_UNIT.with(|c| *c.borrow_mut() = false);
    __apply_trait_plugin::<UnitPlugin>(&[0x00]).expect("[0x00] should still decode unit ()");
    assert!(CAPTURED_UNIT.with(|c| *c.borrow()));

    CAPTURED_DEFAULT.with(|c| *c.borrow_mut() = None);
    __apply_trait_plugin::<DefaultPlugin>(&[0x00]).expect("[0x00] should fall back to defaults for multi-field struct");
    let got = CAPTURED_DEFAULT.with(|c| c.borrow_mut().take()).expect("captured default");
    assert_eq!(got, DefaultPluginConfig { greeting: String::from("Hello"), retries: 3, enabled: false });

    // Empty &[] still works for () and #[serde(default)] structs.
    CAPTURED_UNIT.with(|c| *c.borrow_mut() = false);
    __apply_trait_plugin::<UnitPlugin>(&[]).expect("&[] should decode unit ()");
    assert!(CAPTURED_UNIT.with(|c| *c.borrow()));
  }
}
