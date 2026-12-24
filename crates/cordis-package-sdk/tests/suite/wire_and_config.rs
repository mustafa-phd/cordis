use std::collections::BTreeMap;
use std::fmt::Debug;
use std::path::Path;

use cordis_package_sdk::codec::{GuestError, INITIAL_ENCODE_CAPACITY, decode, decode_bounded, encode, encode_bounded, encode_into_bounded};
use cordis_package_sdk::fs::{
  DirEntry, EntryType, ReadDirResponse, ReadFileRangeRequest, ReadFileRangeResponse, ReadFileRequest, ReadFileResponse, Stats, WriteFileRequest, WriteStreamAbortRequest, WriteStreamAbortResponse,
  WriteStreamChunkRequest, WriteStreamChunkResponse, WriteStreamFinishRequest, WriteStreamOpenRequest, WriteStreamOpenResponse,
};
use cordis_package_sdk::services::env::{EnvGetRequest, EnvGetResponse};
use cordis_package_sdk::services::http::{
  HttpRequest, HttpResponse, HttpStreamReadRequest, HttpStreamRequestOpenRequest, HttpStreamWriteResponse, is_valid_http_field_value, is_valid_http_header_value, is_valid_http_token,
  validate_http_headers,
};
use cordis_package_sdk::services::kv::{
  KvCasResult, KvCompareAndSwapResponse, KvDeleteManyResponse, KvGetManyResponse, KvGetVersionedResponse, KvIncrementRequest, KvListKeysPageRequest, KvListKeysPageResponse, KvSetEntry,
  KvSetManyRequest, KvSetWithTtlRequest, KvVersionedValue,
};
use cordis_package_sdk::services::logger::{HostLogLevel, LogEntry, LogLevel};
use cordis_package_sdk::services::server::{HttpRequestEnvelope, HttpResponseEnvelope, HttpStreamRouteResponse, POSTCARD_CONTENT_TYPE};
#[cfg(feature = "ssr")]
use cordis_package_sdk::services::ssr::{DEFAULT_MAX_JSON_DEPTH, FragmentBody, FragmentRequest, FragmentResponse, HeadElement, HtmlNode, TemplateValue};
use cordis_package_sdk::services::timer::{ConflictPolicy, NamedTimerKind, ScheduleNamedTimerRequest};
use cordis_package_sdk::{
  ConfigFieldSchema, ConfigFieldType, ConfigSchema, DEFAULT_MAX_WIRE_PAYLOAD_BYTES, Deserialize, SERVICE_ENV, SERVICE_FS, SERVICE_HTTP, SERVICE_KV, SERVICE_LOGGER, SERVICE_SERVER, SERVICE_SSR,
  SERVICE_TIMER, SERVICE_VARIABLES, Serialize, WireConfigValue,
};
use serde::de::DeserializeOwned;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SamplePayload {
  id: u32,
  name: String,
}

fn assert_rt<T: Serialize + DeserializeOwned + PartialEq + Debug>(val: &T) {
  let bytes = encode(val).expect("postcard encode");
  assert_eq!(decode::<T>(&bytes).expect("postcard decode"), *val);
}

#[test]
fn codec_bounds_presizing_and_service_constants() {
  assert_eq!(
    [SERVICE_FS, SERVICE_HTTP, SERVICE_TIMER, SERVICE_LOGGER, SERVICE_ENV, SERVICE_SERVER, SERVICE_SSR, SERVICE_KV, SERVICE_VARIABLES],
    ["fs", "http", "timer", "logger", "env", "server", "ssr", "kv", "variables"]
  );

  let sample = SamplePayload { id: 123, name: String::from("no_std_ok") };
  assert_rt(&sample);

  let mut trailing = encode(&sample).unwrap();
  trailing.push(0x42);
  assert_eq!(decode::<SamplePayload>(&trailing).unwrap_err(), GuestError::TrailingBytes { remaining: 1 });
  assert_eq!(decode_bounded::<Vec<u8>>(&[0u8; 65], 64).unwrap_err(), GuestError::PayloadTooLarge { size: 65, limit: 64 });

  // encode_into_bounded clears buffer and enforces exact boundary.
  let payload = vec![0x5Au8; 15];
  let expected = encode(&payload).unwrap();
  assert_eq!(expected.len(), 16);
  let mut buf = vec![0xFFu8; 32];
  encode_into_bounded(&payload, &mut buf, expected.len()).unwrap();
  assert_eq!(buf, expected);
  assert_eq!(encode_into_bounded(&payload, &mut buf, expected.len() - 1).unwrap_err(), GuestError::PayloadTooLarge { size: expected.len(), limit: expected.len() - 1 });
  assert!(buf.is_empty());

  buf.extend_from_slice(&[1, 2, 3]);
  encode_into_bounded(&(), &mut buf, 0).unwrap();
  assert!(buf.is_empty());
  assert_eq!(encode_into_bounded(&1u8, &mut buf, 0).unwrap_err(), GuestError::PayloadTooLarge { size: 1, limit: 0 });
  assert!(buf.is_empty());

  assert!(encode_bounded(&42u32, 1024).unwrap().capacity() >= INITIAL_ENCODE_CAPACITY);
  assert!(encode_bounded(&42u32, 16).unwrap().capacity() >= 16);
}

#[test]
fn http_builders_envelopes_headers_and_bounds() {
  for (got, exp) in [
    (HttpRequest::new("OPTIONS", "https://a.test").method, "OPTIONS"),
    (HttpRequest::get("https://a.test").method, "GET"),
    (HttpRequest::post("https://a.test").method, "POST"),
    (HttpRequest::put("https://a.test").method, "PUT"),
    (HttpRequest::patch("https://a.test").method, "PATCH"),
    (HttpRequest::delete("https://a.test").method, "DELETE"),
    (HttpRequest::head("https://a.test").method, "HEAD"),
    (HttpStreamRequestOpenRequest::new("OPTIONS", "https://s.test").method, "OPTIONS"),
    (HttpStreamRequestOpenRequest::get("https://s.test").method, "GET"),
    (HttpStreamRequestOpenRequest::post("https://s.test").method, "POST"),
    (HttpStreamRequestOpenRequest::put("https://s.test").method, "PUT"),
    (HttpStreamRequestOpenRequest::patch("https://s.test").method, "PATCH"),
    (HttpStreamRequestOpenRequest::delete("https://s.test").method, "DELETE"),
    (HttpStreamRequestOpenRequest::head("https://s.test").method, "HEAD"),
  ] {
    assert_eq!(got, exp);
  }

  let req = HttpRequest::post("https://api.example.com/items")
    .header("authorization", "Bearer secret")
    .headers([("x-trace-id", "abc"), ("accept", POSTCARD_CONTENT_TYPE)])
    .body_text("hello world")
    .timeout_ms(3000);
  assert_eq!(req.headers.len(), 3);
  assert_eq!(req.body, b"hello world");
  assert_eq!(req.timeout_ms, Some(3000));
  assert_eq!(HttpRequest::put("https://api.example.com/raw").body(vec![1u8, 2, 3]).body, vec![1, 2, 3]);

  // body_postcard sets content-type unless already present.
  let payload = SamplePayload { id: 7, name: "cordis".into() };
  let pc_req = HttpRequest::post("https://api.example.com/rpc").body_postcard(&payload).unwrap();
  assert_eq!(pc_req.body, encode(&payload).unwrap());
  assert_eq!(pc_req.headers, vec![("content-type".into(), POSTCARD_CONTENT_TYPE.into())]);
  let custom_ct = HttpRequest::post("https://api.example.com/rpc").header("Content-Type", "application/octet-stream").body_postcard(&payload).unwrap();
  assert_eq!(custom_ct.headers, vec![("Content-Type".into(), "application/octet-stream".into())]);

  // Header mutation & multi-value queries.
  let mutated = HttpRequest::post("https://api.example.com/items")
    .header("Content-Type", "text/plain")
    .header("content-type", "application/octet-stream")
    .header("x-keep", "1")
    .set_header("content-type", POSTCARD_CONTENT_TYPE)
    .remove_header("X-KEEP");
  assert_eq!(mutated.headers, vec![("content-type".into(), POSTCARD_CONTENT_TYPE.into())]);

  // HttpResponse status/header/text/postcard helpers.
  let encoded = encode(&payload).unwrap();
  let ok_resp =
    HttpResponse { status: 201, headers: vec![("Content-Type".into(), POSTCARD_CONTENT_TYPE.into()), ("Set-Cookie".into(), "a=1".into()), ("set-cookie".into(), "b=2".into())], body: encoded.clone() };
  assert!((ok_resp.is_success(), ok_resp.is_client_error(), ok_resp.is_server_error()) == (true, false, false));
  assert_eq!(ok_resp.header("CONTENT-TYPE"), Some(POSTCARD_CONTENT_TYPE));
  assert_eq!(ok_resp.header("x-missing"), None);
  assert_eq!(ok_resp.header_values("SET-COOKIE").collect::<Vec<_>>(), vec!["a=1", "b=2"]);
  assert!(ok_resp.header_values("x-missing").next().is_none());
  assert_eq!(ok_resp.postcard::<SamplePayload>().unwrap(), payload);

  let resp_404 = HttpResponse { status: 404, headers: Vec::new(), body: b"not found".to_vec() };
  assert!((resp_404.is_success(), resp_404.is_client_error(), resp_404.is_server_error()) == (false, true, false));
  assert_eq!(resp_404.text().unwrap(), "not found");

  let resp_503 = HttpResponse { status: 503, headers: Vec::new(), body: vec![0xFF, 0xFE] };
  assert!((resp_503.is_success(), resp_503.is_client_error(), resp_503.is_server_error()) == (false, false, true));
  assert!(resp_503.text().is_err());

  let mut trailing_body = encoded.clone();
  trailing_body.push(0x99);
  assert!(matches!(HttpResponse { status: 200, headers: Vec::new(), body: trailing_body.clone() }.postcard::<SamplePayload>(), Err(GuestError::TrailingBytes { remaining: 1 })));

  // HttpRequestEnvelope helpers.
  let env_req = HttpRequestEnvelope {
    method: "POST".into(),
    url: "/items/42?tag=rust&tag=wasm".into(),
    path: "/items/42".into(),
    query: vec![("tag".into(), "rust".into()), ("tag".into(), "wasm".into())],
    headers: vec![("X-Trace-Id".into(), "t-99".into()), ("Cookie".into(), "s=1".into()), ("cookie".into(), "t=2".into())],
    params: BTreeMap::from([("id".into(), "42".into())]),
    body: encoded,
  };
  assert_eq!(env_req.header("x-trace-id"), Some("t-99"));
  assert_eq!(env_req.header("x-missing"), None);
  assert_eq!(env_req.header_values("cookie").collect::<Vec<_>>(), vec!["s=1", "t=2"]);
  assert_eq!(env_req.query_param("tag"), Some("rust"));
  assert_eq!(env_req.query_param("missing"), None);
  assert_eq!(env_req.query_params("tag").collect::<Vec<_>>(), vec!["rust", "wasm"]);
  assert!(env_req.query_params("missing").next().is_none());
  assert_eq!(env_req.param("id"), Some("42"));
  assert_eq!(env_req.param("other"), None);
  assert_eq!(env_req.postcard::<SamplePayload>().unwrap(), payload);
  assert!(matches!(HttpRequestEnvelope { body: trailing_body, ..env_req.clone() }.postcard::<SamplePayload>(), Err(GuestError::TrailingBytes { remaining: 1 })));
  assert_eq!(HttpRequestEnvelope { body: b"utf8".to_vec(), ..env_req.clone() }.text().unwrap(), "utf8");
  assert!(HttpRequestEnvelope { body: vec![0xFF, 0xFE], ..env_req.clone() }.text().is_err());

  // HttpResponseEnvelope status constructors & header mutation.
  for (env, status, body) in [
    (HttpResponseEnvelope::ok(b"ok".to_vec()), 200u16, b"ok".as_slice()),
    (HttpResponseEnvelope::created(b"new".to_vec()), 201, b"new".as_slice()),
    (HttpResponseEnvelope::no_content(), 204, b"".as_slice()),
    (HttpResponseEnvelope::bad_request("bad"), 400, b"bad".as_slice()),
    (HttpResponseEnvelope::not_found("gone"), 404, b"gone".as_slice()),
    (HttpResponseEnvelope::internal_error("boom"), 500, b"boom".as_slice()),
    (HttpResponseEnvelope::text("acc").status(202), 202, b"acc".as_slice()),
  ] {
    assert_eq!((env.status, env.body.as_slice()), (status, body));
  }
  let mut_resp = HttpResponseEnvelope::ok(b"{}".to_vec()).header("Content-Type", "text/plain").set_header("content-type", "application/json").header("X-Remove", "bye").remove_header("x-remove");
  assert_eq!(mut_resp.headers, vec![("content-type".into(), "application/json".into())]);

  // Bounded & postcard envelope round-trips, trailing bytes, oversized payloads.
  let req_bytes = env_req.to_postcard_bounded().unwrap();
  assert_eq!(HttpRequestEnvelope::from_postcard_bounded(&req_bytes).unwrap(), env_req);
  assert_eq!(HttpRequestEnvelope::from_postcard(&req_bytes).unwrap(), env_req);
  let mut req_trail = req_bytes;
  req_trail.push(0x01);
  assert_eq!(HttpRequestEnvelope::from_postcard_bounded(&req_trail), Err(GuestError::TrailingBytes { remaining: 1 }));
  assert_eq!(HttpRequestEnvelope::from_postcard(&req_trail), Err(postcard::Error::DeserializeBadEncoding));
  let big_req = HttpRequestEnvelope { body: vec![0xAA; DEFAULT_MAX_WIRE_PAYLOAD_BYTES + 16], ..env_req.clone() };
  assert!(matches!(big_req.to_postcard_bounded(), Err(GuestError::PayloadTooLarge { limit: DEFAULT_MAX_WIRE_PAYLOAD_BYTES, .. })));
  assert_eq!(big_req.to_postcard(), Err(postcard::Error::SerializeBufferFull));
  let raw_big_req = postcard::to_allocvec(&big_req).unwrap();
  assert!(matches!(HttpRequestEnvelope::from_postcard_bounded(&raw_big_req), Err(GuestError::PayloadTooLarge { limit: DEFAULT_MAX_WIRE_PAYLOAD_BYTES, .. })));
  assert_eq!(HttpRequestEnvelope::from_postcard(&raw_big_req), Err(postcard::Error::DeserializeBadEncoding));

  let resp = HttpResponseEnvelope::ok(b"hello".to_vec()).header("x-id", "42");
  let resp_bytes = resp.to_postcard_bounded().unwrap();
  assert_eq!(HttpResponseEnvelope::from_postcard_bounded(&resp_bytes).unwrap(), resp);
  let mut resp_trail = resp_bytes;
  resp_trail.push(0xFF);
  assert_eq!(HttpResponseEnvelope::from_postcard_bounded(&resp_trail), Err(GuestError::TrailingBytes { remaining: 1 }));
  assert_eq!(HttpResponseEnvelope::from_postcard(&resp_trail), Err(postcard::Error::DeserializeBadEncoding));
  let big_resp = HttpResponseEnvelope::ok(vec![0xBB; DEFAULT_MAX_WIRE_PAYLOAD_BYTES + 16]);
  assert!(matches!(big_resp.to_postcard_bounded(), Err(GuestError::PayloadTooLarge { limit: DEFAULT_MAX_WIRE_PAYLOAD_BYTES, .. })));
  assert_eq!(big_resp.to_postcard(), Err(postcard::Error::SerializeBufferFull));
  let raw_big_resp = postcard::to_allocvec(&big_resp).unwrap();
  assert!(matches!(HttpResponseEnvelope::from_postcard_bounded(&raw_big_resp), Err(GuestError::PayloadTooLarge { limit: DEFAULT_MAX_WIRE_PAYLOAD_BYTES, .. })));
  assert_eq!(HttpResponseEnvelope::ok_postcard(&42u32).unwrap().status, 200);
  assert_eq!(HttpResponseEnvelope::ok_postcard(&vec![0xCCu8; DEFAULT_MAX_WIRE_PAYLOAD_BYTES + 16]), Err(postcard::Error::SerializeBufferFull));

  // Streaming wire builders & header validation.
  let s_req = HttpStreamRequestOpenRequest::post("https://s.test/up").header("x-one", "1").headers([("x-two", "2")]).timeout_ms(2500);
  assert_eq!((s_req.headers.len(), s_req.timeout_ms), (2, Some(2500)));
  assert!(s_req.validate_headers().is_ok());
  assert!(HttpStreamRequestOpenRequest::get("https://s.test").header("x-bad\r\n", "1").validate_headers().is_err());

  let sse = HttpStreamRouteResponse::sse(7).header("x-stream", "yes").initial_chunk(b"data: hi\n\n".to_vec()).eof(false);
  assert_eq!((sse.status, sse.stream_id, sse.eof), (200, 7, false));
  assert!(sse.validate_headers().is_ok());
  assert_eq!(HttpStreamRouteResponse::new(206, 9).status(202).eof(true).status, 202);
  assert!(HttpStreamRouteResponse::ok(1).header("x-bad", "val\r\ninjected").validate_headers().is_err());

  #[cfg(feature = "runtime")]
  {
    use cordis_package_sdk::HttpResponseStream;
    use cordis_package_sdk::services::http::HttpStreamOpenResponse;
    let mut stream =
      HttpResponseStream::from_open_response(HttpStreamOpenResponse { stream_id: 99, status: 200, headers: vec![("Set-Cookie".into(), "c1=1".into()), ("set-cookie".into(), "c2=2".into())] });
    assert_eq!(stream.header_values("set-cookie").collect::<Vec<_>>(), vec!["c1=1", "c2=2"]);
    let _ = stream.close();
  }
}

#[test]
fn wire_dtos_log_levels_and_ssr_head_elements_round_trip() {
  // FS + range + write-stream DTOs.
  assert_rt(&Stats { entry_type: EntryType::File, size: 128, mtime_ms: 1_700_000_000_000, mode: Some(0o644), ino: Some(7), dev: Some(1), version: Some("v1".into()) });
  assert_rt(&ReadDirResponse { entries: vec![DirEntry { name: "a.txt".into(), entry_type: EntryType::File }] });
  assert_rt(&ReadFileRequest { path: "/data/a.txt".into() });
  assert_rt(&ReadFileResponse { data: b"hello".to_vec() });
  assert_rt(&WriteFileRequest { path: "/data/b.txt".into(), data: b"world".to_vec() });
  assert_rt(&ReadFileRangeRequest { path: "big.bin".into(), offset: 1024, length: 4096 });
  assert_rt(&ReadFileRangeResponse { data: vec![1, 2, 3], eof: true });
  assert_rt(&WriteStreamOpenRequest { path: "out.bin".into() });
  assert_rt(&WriteStreamOpenResponse { stream_id: 42 });
  assert_rt(&WriteStreamChunkRequest { stream_id: 42, chunk: vec![9, 8, 7] });
  assert_rt(&WriteStreamChunkResponse { written: 3 });
  assert_rt(&WriteStreamFinishRequest { stream_id: 42 });
  assert_rt(&WriteStreamAbortRequest { stream_id: 42 });
  assert_rt(&WriteStreamAbortResponse { aborted: true });

  // Env, HTTP stream, KV, Timer, ConfigSchema, TemplateValue, SSR DTOs.
  assert_rt(&EnvGetRequest { key: "APP_ENV".into() });
  assert_rt(&EnvGetResponse { value: Some("prod".into()) });
  assert_rt(&HttpStreamReadRequest { stream_id: 9, max_bytes: Some(u32::MAX) });
  assert_rt(&HttpStreamWriteResponse { written: u32::MAX });
  assert_rt(&KvSetWithTtlRequest { store: "cache".into(), key: "k".into(), value: b"v".to_vec(), ttl_ms: 5_000 });
  assert_rt(&KvIncrementRequest { store: "cache".into(), key: "n".into(), delta: -2, ttl_ms: Some(1_000) });
  assert_rt(&KvListKeysPageRequest { store: "cache".into(), prefix: Some("p:".into()), cursor: Some("p:1".into()), limit: Some(10) });
  assert_rt(&KvListKeysPageResponse { keys: vec!["p:2".into()], next_cursor: Some("p:2".into()) });
  assert_rt(&KvCompareAndSwapResponse { result: KvCasResult::Conflict { current_version: Some(3) } });
  assert_rt(&KvGetVersionedResponse { entry: Some(KvVersionedValue { value: b"v".to_vec(), version: 4 }) });
  assert_rt(&KvSetManyRequest { store: "cache".into(), entries: vec![KvSetEntry { key: "k".into(), value: b"v".to_vec(), ttl_ms: None }] });
  assert_rt(&KvGetManyResponse { values: vec![Some(b"v".to_vec()), None] });
  assert_rt(&KvDeleteManyResponse { deleted: 2 });
  assert_rt(&ScheduleNamedTimerRequest {
    name: "job".into(),
    kind: NamedTimerKind::Cron { expression: "0 * * * *".into(), utc_offset_secs: 0 },
    policy: ConflictPolicy::Replace,
    event_name: "timer:tick".into(),
    payload: b"tick".to_vec(),
  });

  let mut schema = ConfigSchema::new().with_field("name", ConfigFieldType::String, true).with_strict(true);
  schema.fields.insert("token".into(), ConfigFieldSchema::required(ConfigFieldType::String).with_secret(true).with_default(WireConfigValue::String("default-token".into())));
  assert_rt(&schema);

  let wire_cfg = WireConfigValue::Object(vec![
    ("port".into(), WireConfigValue::Int(8080)),
    ("host".into(), WireConfigValue::String("127.0.0.1".into())),
    ("nested".into(), WireConfigValue::Object(vec![("flag".into(), WireConfigValue::Bool(true))])),
  ]);
  assert_rt(&wire_cfg);

  // LogLevel discriminants, HostLogLevel, and LogEntry builders.
  for (level, byte) in [(LogLevel::Error, 0u8), (LogLevel::Warn, 1), (LogLevel::Info, 2), (LogLevel::Debug, 3), (LogLevel::Trace, 4)] {
    assert_eq!(encode(&level).unwrap(), vec![byte]);
    assert_eq!(decode::<LogLevel>(&[byte]).unwrap(), level);
  }
  assert!(decode::<LogLevel>(&[5]).is_err());
  for lvl in [HostLogLevel::Trace, HostLogLevel::Debug, HostLogLevel::Info, HostLogLevel::Warn, HostLogLevel::Error] {
    assert_rt(&lvl);
  }
  let entry = LogEntry::trace("sdk::wire", "tracing").field("req_id", "42").fields([("method", "GET"), ("status", "200")]);
  assert_rt(&entry);
  for (e, lvl) in [
    (LogEntry::new(LogLevel::Info, "t", "m"), LogLevel::Info),
    (LogEntry::error("t", "e"), LogLevel::Error),
    (LogEntry::warn("t", "w"), LogLevel::Warn),
    (LogEntry::info("t", "i"), LogLevel::Info),
    (LogEntry::debug("t", "d"), LogLevel::Debug),
    (LogEntry::trace("t", "tr"), LogLevel::Trace),
  ] {
    assert_eq!(e.level, lvl);
  }

  // SSR fragments, TemplateValue, all 7 HeadElement discriminants + iterative drop of deep HtmlNode.
  #[cfg(feature = "ssr")]
  {
    assert_rt(&FragmentRequest { slot_id: 1, plugin: "p".into(), fragment: "f".into(), path: "/".into(), props: vec![1, 2] });
    assert_rt(&FragmentResponse {
      slot_id: 1,
      head: vec![HeadElement::Meta { name: "x".into(), content: "y".into() }],
      body: FragmentBody::Nodes(vec![HtmlNode::element("div").attr("id", "main").child("hi")]),
    });
    let tpl = TemplateValue::Map(BTreeMap::from([("ok".into(), TemplateValue::from(true)), ("items".into(), TemplateValue::List(vec![TemplateValue::from(1i64), TemplateValue::from("a")]))]));
    assert_eq!(TemplateValue::from_postcard(&tpl.to_postcard().unwrap()).unwrap(), tpl);
    assert!(tpl.is_truthy() && tpl.type_name() == "map" && tpl.to_json_string() == r#"{"items":[1,"a"],"ok":true}"# && tpl.alloc_weight_capped(100) > 0 && DEFAULT_MAX_JSON_DEPTH == 128);

    for (disc, el, expected_len) in [
      (0u8, HeadElement::Meta { name: "description".into(), content: "cordis".into() }, 17usize),
      (1, HeadElement::Link { rel: "stylesheet".into(), href: "/app.css".into() }, 18),
      (2, HeadElement::Style("body{margin:0}".into()), 14),
      (3, HeadElement::PropertyMeta { property: "og:title".into(), content: "Cordis".into() }, 14),
      (4, HeadElement::Charset("utf-8".into()), 5),
      (5, HeadElement::HttpEquiv { http_equiv: "refresh".into(), content: "30".into() }, 9),
      (6, HeadElement::Preload { href: "/font.woff2".into(), as_type: "font".into(), crossorigin: Some("anonymous".into()) }, 24),
    ] {
      assert_eq!(el.byte_len(), expected_len);
      let encoded = encode(&el).unwrap();
      assert_eq!(encoded[0], disc);
      assert_eq!(decode::<HeadElement>(&encoded).unwrap(), el);
    }
    assert_eq!(HeadElement::Preload { href: "/hero.png".into(), as_type: "image".into(), crossorigin: None }.byte_len(), 14);
    let mut node = HtmlNode::text("leaf");
    for _ in 0..50_000 {
      node = HtmlNode::element("div").child(node);
    }
    drop(node);
  }
}

#[test]
fn http_token_and_header_validation_matches_rfc9110() {
  // Valid tokens and exhaustive ASCII tchar table (77 valid chars).
  for ok in ["GET", "POST", "M-SEARCH", "Content-Type", "x-custom_header.v1", "0123456789", "!#$%&'*+-.^_`|~"] {
    assert!(is_valid_http_token(ok), "expected valid token: {ok:?}");
  }
  let mut tchar_count = 0usize;
  for byte in 0x00u8..=0x7Fu8 {
    let s = core::str::from_utf8(core::slice::from_ref(&byte)).unwrap();
    let expected = byte.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&byte);
    assert_eq!(is_valid_http_token(s), expected, "tchar mismatch for 0x{byte:02x}");
    if expected {
      tchar_count += 1;
    }
  }
  assert_eq!(tchar_count, 77);
  for bad in ["", " ", "\t", " GET", "GET ", "G ET", "X-Foo\r\nX-Bar", "é", "日本語", "X-🚀", "\u{0080}", "\u{00A0}", "foo:bar", "a(b)"] {
    assert!(!is_valid_http_token(bad), "expected invalid token: {bad:?}");
  }

  // Exhaustive ASCII field-value / header-value validation (96 valid ASCII bytes: HTAB + 0x20..=0x7E) + obs-text.
  let mut valid_ascii = 0usize;
  for byte in 0x00u8..=0x7Fu8 {
    let single = core::str::from_utf8(core::slice::from_ref(&byte)).unwrap();
    let embedded = format!("a{single}b");
    let expected = byte == b'\t' || (0x20..=0x7E).contains(&byte);
    assert_eq!(is_valid_http_field_value(single), expected);
    assert_eq!(is_valid_http_field_value(&embedded), expected);
    assert_eq!(is_valid_http_header_value(single), expected);
    assert_eq!(is_valid_http_header_value(&embedded), expected);
    if expected {
      valid_ascii += 1;
    }
  }
  assert_eq!(valid_ascii, 96);
  for ok in ["", "\t", "application/json", "text/plain; charset=UTF-8", "é", "日本語", "val-🚀", "\u{0080}", "café\tlatte"] {
    assert!(is_valid_http_field_value(ok) && validate_http_headers(&[("x-ok".into(), ok.into())]).is_ok());
  }

  // Envelopes and HTTP DTOs fail fast on CR/LF/NUL/CTL injection in names, values, and status_text.
  let valid_req =
    HttpRequestEnvelope { method: "GET".into(), url: "/".into(), path: "/".into(), query: Vec::new(), headers: vec![("x-id".into(), "1".into())], params: BTreeMap::new(), body: Vec::new() };
  let valid_resp = HttpResponseEnvelope::text("ok").header("x-custom", "safe");
  assert_eq!(HttpRequestEnvelope::from_postcard(&valid_req.to_postcard().unwrap()).unwrap(), valid_req);
  assert_eq!(HttpResponseEnvelope::from_postcard(&valid_resp.to_postcard().unwrap()).unwrap(), valid_resp);

  for injected in ["bad\rval", "bad\nval", "bad\0val", "v\r\nX-Evil: 1", "v\x7f1"] {
    let mut bad_req_v = valid_req.clone();
    bad_req_v.headers.push(("x-test".into(), injected.into()));
    assert!(bad_req_v.validate_headers().is_err() && bad_req_v.to_postcard().is_err() && HttpRequestEnvelope::from_postcard(&encode(&bad_req_v).unwrap()).is_err());

    let mut bad_req_n = valid_req.clone();
    bad_req_n.headers.push((injected.into(), "ok".into()));
    assert!(bad_req_n.validate_headers().is_err() && bad_req_n.to_postcard().is_err() && HttpRequestEnvelope::from_postcard(&encode(&bad_req_n).unwrap()).is_err());

    let bad_resp_v = HttpResponseEnvelope::text("ok").header("x-test", injected);
    assert!(bad_resp_v.validate_headers().is_err() && bad_resp_v.to_postcard().is_err() && HttpResponseEnvelope::from_postcard(&encode(&bad_resp_v).unwrap()).is_err());

    let bad_resp_n = HttpResponseEnvelope::text("ok").header(injected, "ok");
    assert!(bad_resp_n.validate_headers().is_err() && bad_resp_n.to_postcard().is_err() && HttpResponseEnvelope::from_postcard(&encode(&bad_resp_n).unwrap()).is_err());

    let mut bad_status = valid_resp.clone();
    bad_status.status_text = injected.into();
    assert!(bad_status.validate_headers().is_err() && bad_status.to_postcard().is_err() && HttpResponseEnvelope::from_postcard(&encode(&bad_status).unwrap()).is_err());

    assert!(HttpRequest::get("https://example.test/").header("x-test", injected).validate_headers().is_err());
    assert!(HttpResponse { status: 200, headers: vec![("x-test".into(), injected.into())], body: Vec::new() }.validate_headers().is_err());
  }
}

#[test]
fn wit_contract_and_polyglot_examples_stay_synced() {
  let repo_root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().and_then(Path::parent).expect("repo root");
  let examples_dir = repo_root.join("examples");

  let canonical = std::fs::read(repo_root.join("crates/cordis-package-wasm/wit/plugin.wit")).expect("read canonical wit");
  let canonical_str = std::str::from_utf8(&canonical).unwrap();
  assert!(canonical_str.contains("package cordis:plugin@1.0.0;") && canonical_str.contains("world plugin {"));

  let shared = std::fs::read(examples_dir.join("wit/cordis-plugin.wit")).expect("read shared example wit");
  assert_eq!(shared, canonical);
  let shared_str = std::str::from_utf8(&shared).unwrap();
  for stale in ["cordis:plugin@0.2.0", "interface lifecycle", "on-http-request", "on-fs-watch", "on-ssr-head", "on-ssr-slot"] {
    assert!(!shared_str.contains(stale), "stale WIT marker {stale:?}");
  }
  for ex in ["wasm-plugin-c", "wasm-plugin-cpp", "wasm-plugin-go", "wasm-plugin-js", "wasm-plugin-python", "wasm-plugin-ts"] {
    assert!(!examples_dir.join(ex).join("wit/cordis-plugin.wit").exists());
  }
  for rel in [
    "wasm-plugin/Cargo.toml", "wasm-plugin/README.md", "wasmtime-plugin/README.md", "wasm-plugin-c/README.md", "wasm-plugin-c/src/plugin.c", "wasm-plugin-cpp/README.md",
    "wasm-plugin-cpp/src/plugin.cpp", "wasm-plugin-go/README.md", "wasm-plugin-go/main.go", "wasm-plugin-js/README.md", "wasm-plugin-js/src/plugin.js", "wasm-plugin-python/README.md",
    "wasm-plugin-python/app.py", "wasm-plugin-python/pyproject.toml", "wasm-plugin-ts/README.md", "wasm-plugin-ts/src/plugin.ts",
  ] {
    let content = std::fs::read_to_string(examples_dir.join(rel)).unwrap_or_else(|e| panic!("read {rel}: {e}"));
    assert!(!content.contains("0.2.0") && !content.contains("lifecycle.on-event"), "stale ref in {rel}");
  }
}

#[cfg(all(feature = "runtime", feature = "std"))]
mod config_entries_and_apply {
  use std::cell::RefCell;
  use std::collections::BTreeMap;

  use cordis_package_sdk::config::{MAX_CONFIG_DECODE_DEPTH, decode_wire_config};
  use cordis_package_sdk::{__apply_trait_plugin, CordisPlugin, Deserialize, GuestError, Serialize, WireConfigValue, encode};

  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  struct NestedServer {
    host: String,
    port: u16,
    tags: Vec<String>,
    optional_note: Option<String>,
  }
  #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
  struct ComplexConfig {
    greeting: String,
    ratio: f64,
    server: NestedServer,
    matrix: Vec<Vec<i64>>,
    metadata: BTreeMap<String, String>,
  }

  fn apply_and_capture<T: serde::de::DeserializeOwned + 'static>(bytes: &[u8]) -> Result<T, String> {
    std::thread_local! {
      static SLOT: RefCell<Option<Box<dyn std::any::Any>>> = const { RefCell::new(None) };
    }
    struct Capture<C>(core::marker::PhantomData<C>);
    impl<C: serde::de::DeserializeOwned + 'static> CordisPlugin for Capture<C> {
      type Config = C;
      fn apply(config: Self::Config) -> Result<(), String> {
        SLOT.with(|s| *s.borrow_mut() = Some(Box::new(config)));
        Ok(())
      }
    }
    __apply_trait_plugin::<Capture<T>>(bytes)?;
    Ok(*SLOT.with(|s| s.borrow_mut().take()).expect("captured config").downcast::<T>().expect("type match"))
  }

  #[test]
  fn apply_trait_plugin_decodes_postcard_entries_wire_falsy_and_defaults() {
    #[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
    struct Defaulted {
      #[serde(default)]
      retries: u32,
      #[serde(default)]
      label: String,
    }
    #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
    struct Required {
      api_key: String,
    }

    assert_eq!(apply_and_capture::<()>(&[]).unwrap(), ());
    assert_eq!(apply_and_capture::<Defaulted>(&[]).unwrap(), Defaulted::default());
    assert!(apply_and_capture::<Required>(&[]).unwrap_err().contains("config decode failed"));

    // Falsy single-field positional structs (all encode to [0x00]).
    macro_rules! check_falsy {
      ($name:ident { $field:ident: $ty:ty } = $val:expr) => {{
        #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
        struct $name {
          $field: $ty,
        }
        let v = $name { $field: $val };
        let b = encode(&v).unwrap();
        assert_eq!(b, [0x00]);
        assert_eq!(apply_and_capture::<$name>(&b).unwrap(), v);
      }};
    }
    check_falsy!(ReqBool { flag: bool } = false);
    check_falsy!(ReqU32 { count: u32 } = 0);
    check_falsy!(ReqStr { text: String } = String::new());
    check_falsy!(ReqOpt { opt: Option<String> } = None);
    check_falsy!(ReqVec { items: Vec<u32> } = Vec::new());

    // Canonical postcard and WireConfigValue both decode into ComplexConfig.
    let expected = ComplexConfig {
      greeting: "Hello".into(),
      ratio: 0.25,
      server: NestedServer { host: "0.0.0.0".into(), port: 3000, tags: vec!["a".into(), "b".into()], optional_note: Some("note".into()) },
      matrix: vec![vec![10, 20], vec![-5]],
      metadata: BTreeMap::from([("env".into(), "staging".into())]),
    };
    assert_eq!(apply_and_capture::<ComplexConfig>(&encode(&expected).unwrap()).unwrap(), expected);

    let wire = WireConfigValue::Object(vec![
      ("greeting".into(), WireConfigValue::String("Hello".into())),
      ("ratio".into(), WireConfigValue::Float(0.25)),
      (
        "server".into(),
        WireConfigValue::Object(vec![
          ("host".into(), WireConfigValue::String("0.0.0.0".into())),
          ("port".into(), WireConfigValue::Int(3000)),
          ("tags".into(), WireConfigValue::Array(vec![WireConfigValue::String("a".into()), WireConfigValue::String("b".into())])),
          ("optional_note".into(), WireConfigValue::String("note".into())),
        ]),
      ),
      ("matrix".into(), WireConfigValue::Array(vec![WireConfigValue::Array(vec![WireConfigValue::Int(10), WireConfigValue::Int(20)]), WireConfigValue::Array(vec![WireConfigValue::Int(-5)])])),
      ("metadata".into(), WireConfigValue::Object(vec![("env".into(), WireConfigValue::String("staging".into()))])),
    ]);
    assert_eq!(apply_and_capture::<ComplexConfig>(&encode(&wire).unwrap()).unwrap(), expected);
  }

  #[test]
  fn wire_config_deserializer_rejects_depth_and_overflow() {
    #[derive(Debug, Deserialize)]
    struct NestedList {
      _root: RecursiveVal,
    }
    #[derive(Debug, Deserialize)]
    #[serde(untagged)]
    enum RecursiveVal {
      Leaf(#[serde(rename = "v")] i64),
      List(Vec<RecursiveVal>),
      Map(BTreeMap<String, RecursiveVal>),
    }
    impl RecursiveVal {
      fn weight(&self) -> usize {
        match self {
          Self::Leaf(v) => *v as usize,
          Self::List(items) => items.iter().map(Self::weight).sum(),
          Self::Map(map) => map.values().map(Self::weight).sum(),
        }
      }
    }
    #[derive(Debug, Deserialize)]
    struct PortCfg {
      _port: u16,
    }

    let shallow = WireConfigValue::Object(vec![("_root".into(), WireConfigValue::Object(vec![("k".into(), WireConfigValue::Array(vec![WireConfigValue::Int(7)]))]))]);
    assert_eq!(decode_wire_config::<NestedList>(&shallow).unwrap()._root.weight(), 7);

    let mut deep_leaf = WireConfigValue::Int(1);
    for _ in 0..(MAX_CONFIG_DECODE_DEPTH + 4) {
      deep_leaf = WireConfigValue::Array(vec![deep_leaf]);
    }
    let deep = WireConfigValue::Object(vec![("_root".into(), deep_leaf)]);
    assert!(matches!(decode_wire_config::<NestedList>(&deep), Err(GuestError::DepthExceeded { max }) if max == MAX_CONFIG_DECODE_DEPTH));

    let overflow = WireConfigValue::Object(vec![("_port".into(), WireConfigValue::Int(70_000))]);
    assert!(matches!(decode_wire_config::<PortCfg>(&overflow), Err(GuestError::ConfigDecode(m)) if m.contains("out of range")));
  }

  #[test]
  fn apply_trait_plugin_decodes_deeply_nested_wire_config_and_surfaces_limit_errors() {
    use cordis_package_sdk::{DEFAULT_MAX_WIRE_DEPTH, DEFAULT_MAX_WIRE_PAYLOAD_BYTES};

    #[derive(Debug, PartialEq, Deserialize)]
    #[serde(untagged)]
    enum DeepVal {
      Int(i64),
      Str(String),
      Bool(bool),
      Null,
      List(Vec<DeepVal>),
      Map(BTreeMap<String, DeepVal>),
    }

    #[derive(Debug, Default, PartialEq, Eq, Deserialize)]
    struct DefaultedCfg {
      #[serde(default)]
      name: String,
    }

    fn nested_objects(depth: usize, leaf: WireConfigValue) -> WireConfigValue {
      (0..depth).fold(leaf, |acc, i| WireConfigValue::Object(vec![(format!("l{i}"), acc)]))
    }

    fn nested_arrays(depth: usize, leaf: WireConfigValue) -> WireConfigValue {
      (0..depth).fold(leaf, |acc, _| WireConfigValue::Array(vec![acc]))
    }

    // Valid nested WireConfigValue objects up to MAX_CONFIG_DECODE_DEPTH (32) round-trip cleanly
    // through __apply_trait_plugin (previously falsely rejected at depth >= 11 because each
    // Object consumes 3 postcard serde container frames).
    let max_obj = nested_objects(MAX_CONFIG_DECODE_DEPTH, WireConfigValue::Int(42));
    let decoded_obj = apply_and_capture::<DeepVal>(&encode(&max_obj).unwrap()).expect("depth 32 nested objects must decode");
    let expected_obj = decode_wire_config::<DeepVal>(&max_obj).unwrap();
    assert_eq!(decoded_obj, expected_obj);

    // Valid nested WireConfigValue arrays up to MAX_CONFIG_DECODE_DEPTH (32) round-trip cleanly.
    let max_arr = nested_arrays(MAX_CONFIG_DECODE_DEPTH, WireConfigValue::String("leaf".into()));
    let decoded_arr = apply_and_capture::<DeepVal>(&encode(&max_arr).unwrap()).expect("depth 32 nested arrays must decode");
    assert_eq!(decoded_arr, decode_wire_config::<DeepVal>(&max_arr).unwrap());

    // Valid mixed nested maps/lists/primitives at depth 16 (> old broken threshold of 11).
    let mut mixed = WireConfigValue::Object(vec![("flag".into(), WireConfigValue::Bool(true)), ("empty".into(), WireConfigValue::Null), ("count".into(), WireConfigValue::Int(-7))]);
    for i in 0..8 {
      mixed = WireConfigValue::Object(vec![(format!("group_{i}"), WireConfigValue::Array(vec![mixed]))]);
    }
    let decoded_mixed = apply_and_capture::<DeepVal>(&encode(&mixed).unwrap()).expect("mixed depth-16 nested WireConfigValue must decode");
    assert_eq!(decoded_mixed, decode_wire_config::<DeepVal>(&mixed).unwrap());

    // Depth MAX_CONFIG_DECODE_DEPTH + 1 (33) is explicitly rejected with DepthExceeded (32).
    let too_deep_obj = nested_objects(MAX_CONFIG_DECODE_DEPTH + 1, WireConfigValue::Int(1));
    let err = apply_and_capture::<DeepVal>(&encode(&too_deep_obj).unwrap()).unwrap_err();
    assert!(err.contains(&format!("nesting depth exceeds limit of {MAX_CONFIG_DECODE_DEPTH}")), "expected explicit depth limit error, got: {err}");

    let too_deep_arr = nested_arrays(MAX_CONFIG_DECODE_DEPTH + 1, WireConfigValue::Int(1));
    let err = apply_and_capture::<DeepVal>(&encode(&too_deep_arr).unwrap()).unwrap_err();
    assert!(err.contains(&format!("nesting depth exceeds limit of {MAX_CONFIG_DECODE_DEPTH}")), "expected explicit depth limit error, got: {err}");

    // Over-deep subtree inside an ignored field is also rejected rather than silently skipped.
    let ignored_deep = WireConfigValue::Object(vec![("name".into(), WireConfigValue::String("ok".into())), ("extra".into(), nested_objects(MAX_CONFIG_DECODE_DEPTH, WireConfigValue::Int(1)))]);
    assert_eq!(decode_wire_config::<DefaultedCfg>(&ignored_deep), Err(GuestError::DepthExceeded { max: MAX_CONFIG_DECODE_DEPTH }));
    let err = apply_and_capture::<DefaultedCfg>(&encode(&ignored_deep).unwrap()).unwrap_err();
    assert!(err.contains(&format!("nesting depth exceeds limit of {MAX_CONFIG_DECODE_DEPTH}")), "expected depth error for ignored field, got: {err}");

    // Extreme nesting depth exceeding DEFAULT_MAX_WIRE_DEPTH (128 serde frames) surfaces
    // explicit DepthExceeded instead of being swallowed as a raw postcard decode error.
    let extreme_obj = nested_objects(50, WireConfigValue::Int(1));
    let extreme_bytes = postcard::to_allocvec(&extreme_obj).unwrap();
    let err = apply_and_capture::<DefaultedCfg>(&extreme_bytes).unwrap_err();
    assert!(err.contains(&format!("nesting depth exceeds limit of {DEFAULT_MAX_WIRE_DEPTH}")), "expected explicit wire depth limit error, got: {err}");

    // Oversized WireConfigValue payload surfaces explicit PayloadTooLarge error.
    let oversized_wire = WireConfigValue::Object(vec![("name".into(), WireConfigValue::String("x".repeat(DEFAULT_MAX_WIRE_PAYLOAD_BYTES + 64)))]);
    let oversized_bytes = postcard::to_allocvec(&oversized_wire).unwrap();
    let err = apply_and_capture::<DefaultedCfg>(&oversized_bytes).unwrap_err();
    assert!(err.contains(&format!("exceeds limit of {DEFAULT_MAX_WIRE_PAYLOAD_BYTES}")), "expected explicit payload size limit error, got: {err}");

    // Valid WireConfigValue with trailing bytes surfaces explicit TrailingBytes error.
    let mut with_trailing = encode(&WireConfigValue::Object(vec![("name".into(), WireConfigValue::String("ok".into()))])).unwrap();
    with_trailing.push(0xAA);
    let err = apply_and_capture::<DefaultedCfg>(&with_trailing).unwrap_err();
    assert!(err.contains("trailing bytes rejected (1 unread)"), "expected explicit trailing bytes error, got: {err}");

    // Non-empty malformed bytes for a #[serde(default)] config must fail explicitly, never default.
    let err = apply_and_capture::<DefaultedCfg>(&[0xFF, 0xFF, 0xFF]).unwrap_err();
    assert!(err.starts_with("config decode failed:"), "expected explicit decode error, got: {err}");
  }
}
