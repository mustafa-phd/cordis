#[cfg(all(feature = "runtime", feature = "std"))]
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt::Debug;
use std::path::Path;

#[cfg(feature = "runtime")]
use cordis_package_sdk::HttpResponseStream;
use cordis_package_sdk::codec::{GuestError, INITIAL_ENCODE_CAPACITY, decode, decode_bounded, encode, encode_bounded, encode_into_bounded};
#[cfg(all(feature = "runtime", feature = "std"))]
use cordis_package_sdk::config::{MAX_CONFIG_DECODE_DEPTH, decode_wire_config};
use cordis_package_sdk::fs::{
  DirEntry, EntryType, ReadDirResponse, ReadFileRangeRequest, ReadFileRangeResponse, ReadFileRequest, ReadFileResponse, Stats, WriteFileRequest, WriteStreamAbortRequest, WriteStreamAbortResponse,
  WriteStreamChunkRequest, WriteStreamChunkResponse, WriteStreamFinishRequest, WriteStreamOpenRequest, WriteStreamOpenResponse,
};
use cordis_package_sdk::services::env::{EnvGetRequest, EnvGetResponse};
#[cfg(feature = "runtime")]
use cordis_package_sdk::services::http::HttpStreamOpenResponse;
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
#[cfg(all(feature = "runtime", feature = "std"))]
use cordis_package_sdk::{__apply_trait_plugin, CordisPlugin, DEFAULT_MAX_WIRE_DEPTH, WireConfigValue};
use cordis_package_sdk::{
  ConfigFieldSchema, ConfigFieldType, ConfigSchema, DEFAULT_MAX_WIRE_PAYLOAD_BYTES, Deserialize, SERVICE_ENV, SERVICE_FS, SERVICE_HTTP, SERVICE_KV, SERVICE_LOGGER, SERVICE_SERVER, SERVICE_SSR,
  SERVICE_TIMER, SERVICE_VARIABLES, Serialize,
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

  // Custom Serialize that writes partial bytes then fails must also leave `buf` empty while preserving capacity.
  struct FailingAfterPartial;
  impl Serialize for FailingAfterPartial {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
      use serde::ser::SerializeSeq;
      let mut seq = serializer.serialize_seq(Some(2))?;
      seq.serialize_element(&0x1234_5678u32)?;
      Err(serde::ser::Error::custom("partial write failure"))
    }
  }
  let cap_before = buf.capacity();
  let err = encode_into_bounded(&FailingAfterPartial, &mut buf, 1024).unwrap_err();
  assert!(matches!(err, GuestError::Postcard(_)), "expected Postcard error, got {err:?}");
  assert!(buf.is_empty(), "encode_into_bounded must clear partial bytes on serializer error");
  assert!(buf.capacity() >= cap_before);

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
  assert_eq!(resp_503.text().unwrap_err().valid_up_to(), 0);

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
  assert!(matches!(HttpRequestEnvelope { body: trailing_body, ..env_req.clone() }.postcard::<SamplePayload>().map_err(GuestError::from), Err(GuestError::TrailingBytes { remaining: 1 })));
  assert_eq!(HttpRequestEnvelope { body: b"utf8".to_vec(), ..env_req.clone() }.text().unwrap(), "utf8");
  assert_eq!(HttpRequestEnvelope { body: vec![0xFF, 0xFE], ..env_req.clone() }.text().unwrap_err().valid_up_to(), 0);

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
  assert_eq!(HttpRequestEnvelope::from_postcard_bounded(&req_trail).map_err(GuestError::from), Err(GuestError::TrailingBytes { remaining: 1 }));
  assert_eq!(HttpRequestEnvelope::from_postcard(&req_trail), Err(postcard::Error::DeserializeBadEncoding));
  let big_req = HttpRequestEnvelope { body: vec![0xAA; DEFAULT_MAX_WIRE_PAYLOAD_BYTES + 16], ..env_req.clone() };
  assert!(matches!(big_req.to_postcard_bounded().map_err(GuestError::from), Err(GuestError::PayloadTooLarge { limit: DEFAULT_MAX_WIRE_PAYLOAD_BYTES, .. })));
  assert_eq!(big_req.to_postcard(), Err(postcard::Error::SerializeBufferFull));
  let raw_big_req = postcard::to_allocvec(&big_req).unwrap();
  assert!(matches!(HttpRequestEnvelope::from_postcard_bounded(&raw_big_req).map_err(GuestError::from), Err(GuestError::PayloadTooLarge { limit: DEFAULT_MAX_WIRE_PAYLOAD_BYTES, .. })));
  assert_eq!(HttpRequestEnvelope::from_postcard(&raw_big_req), Err(postcard::Error::DeserializeBadEncoding));

  let resp = HttpResponseEnvelope::ok(b"hello".to_vec()).header("x-id", "42");
  let resp_bytes = resp.to_postcard_bounded().unwrap();
  assert_eq!(HttpResponseEnvelope::from_postcard_bounded(&resp_bytes).unwrap(), resp);
  let mut resp_trail = resp_bytes;
  resp_trail.push(0xFF);
  assert_eq!(HttpResponseEnvelope::from_postcard_bounded(&resp_trail).map_err(GuestError::from), Err(GuestError::TrailingBytes { remaining: 1 }));
  assert_eq!(HttpResponseEnvelope::from_postcard(&resp_trail), Err(postcard::Error::DeserializeBadEncoding));
  let big_resp = HttpResponseEnvelope::ok(vec![0xBB; DEFAULT_MAX_WIRE_PAYLOAD_BYTES + 16]);
  assert!(matches!(big_resp.to_postcard_bounded().map_err(GuestError::from), Err(GuestError::PayloadTooLarge { limit: DEFAULT_MAX_WIRE_PAYLOAD_BYTES, .. })));
  assert_eq!(big_resp.to_postcard(), Err(postcard::Error::SerializeBufferFull));
  let raw_big_resp = postcard::to_allocvec(&big_resp).unwrap();
  assert!(matches!(HttpResponseEnvelope::from_postcard_bounded(&raw_big_resp).map_err(GuestError::from), Err(GuestError::PayloadTooLarge { limit: DEFAULT_MAX_WIRE_PAYLOAD_BYTES, .. })));
  assert_eq!(HttpResponseEnvelope::ok_postcard(&42u32).unwrap().status, 200);
  assert_eq!(HttpResponseEnvelope::ok_postcard(&vec![0xCCu8; DEFAULT_MAX_WIRE_PAYLOAD_BYTES + 16]), Err(postcard::Error::SerializeBufferFull));

  // Streaming wire builders & header validation.
  let s_req = HttpStreamRequestOpenRequest::post("https://s.test/up").header("x-one", "1").headers([("x-two", "2")]).timeout_ms(2500);
  assert_eq!((s_req.headers.len(), s_req.timeout_ms), (2, Some(2500)));
  assert!(s_req.validate_headers().is_ok());
  assert!(HttpStreamRequestOpenRequest::get("https://s.test").header("x-bad\r\n", "1").validate_headers().unwrap_err().contains("header"));

  let sse = HttpStreamRouteResponse::sse(7).header("x-stream", "yes").initial_chunk(b"data: hi\n\n".to_vec()).eof(false);
  assert_eq!((sse.status, sse.stream_id, sse.eof), (200, 7, false));
  assert!(sse.validate_headers().is_ok());
  assert_eq!(HttpStreamRouteResponse::new(206, 9).status(202).eof(true).status, 202);
  assert!(HttpStreamRouteResponse::ok(1).header("x-bad", "val\r\ninjected").validate_headers().unwrap_err().contains("header"));

  #[cfg(feature = "runtime")]
  {
    let mut stream =
      HttpResponseStream::from_open_response(HttpStreamOpenResponse { stream_id: 99, status: 200, headers: vec![("Set-Cookie".into(), "c1=1".into()), ("set-cookie".into(), "c2=2".into())] });
    assert_eq!(stream.header_values("set-cookie").collect::<Vec<_>>(), vec!["c1=1", "c2=2"]);
    let _ = stream.close();
  }
}

#[test]
fn wire_dtos_log_levels_and_ssr_head_elements_round_trip() {
  // FS + range + write-stream DTOs.
  assert_rt(&Stats {
    entry_type: EntryType::File,
    size: 128,
    mtime_ms: 1_700_000_000_000,
    atime_ms: None,
    birthtime_ms: None,
    mode: Some(0o644),
    ino: Some(7),
    dev: Some(1),
    version: Some("v1".into()),
  });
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
  schema.fields.insert("token".into(), ConfigFieldSchema::required(ConfigFieldType::String).with_secret(true).with_default(cfg_val!("default-token")));
  assert_rt(&schema);

  let wire_cfg = cfg_val!({ "port" => 8080, "host" => "127.0.0.1", "nested" => { "flag" => true } });
  assert_rt(&wire_cfg);

  // LogLevel discriminants, HostLogLevel, and LogEntry builders.
  for (level, byte) in [(LogLevel::Error, 0u8), (LogLevel::Warn, 1), (LogLevel::Info, 2), (LogLevel::Debug, 3), (LogLevel::Trace, 4)] {
    assert_eq!(encode(&level).unwrap(), vec![byte]);
    assert_eq!(decode::<LogLevel>(&[byte]).unwrap(), level);
  }
  assert!(matches!(decode::<LogLevel>(&[5]), Err(GuestError::Postcard(postcard::Error::DeserializeBadEnum | postcard::Error::SerdeDeCustom))));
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
    assert!(bad_req_v.validate_headers().unwrap_err().contains("header"));
    assert_eq!(bad_req_v.to_postcard(), Err(postcard::Error::SerdeSerCustom));
    assert_eq!(HttpRequestEnvelope::from_postcard(&encode(&bad_req_v).unwrap()), Err(postcard::Error::DeserializeBadEncoding));

    let mut bad_req_n = valid_req.clone();
    bad_req_n.headers.push((injected.into(), "ok".into()));
    assert!(bad_req_n.validate_headers().unwrap_err().contains("header"));
    assert_eq!(bad_req_n.to_postcard(), Err(postcard::Error::SerdeSerCustom));
    assert_eq!(HttpRequestEnvelope::from_postcard(&encode(&bad_req_n).unwrap()), Err(postcard::Error::DeserializeBadEncoding));

    let bad_resp_v = HttpResponseEnvelope::text("ok").header("x-test", injected);
    assert!(bad_resp_v.validate_headers().unwrap_err().contains("header"));
    assert_eq!(bad_resp_v.to_postcard(), Err(postcard::Error::SerdeSerCustom));
    assert_eq!(HttpResponseEnvelope::from_postcard(&encode(&bad_resp_v).unwrap()), Err(postcard::Error::DeserializeBadEncoding));

    let bad_resp_n = HttpResponseEnvelope::text("ok").header(injected, "ok");
    assert!(bad_resp_n.validate_headers().unwrap_err().contains("header"));
    assert_eq!(bad_resp_n.to_postcard(), Err(postcard::Error::SerdeSerCustom));
    assert_eq!(HttpResponseEnvelope::from_postcard(&encode(&bad_resp_n).unwrap()), Err(postcard::Error::DeserializeBadEncoding));

    let mut bad_status = valid_resp.clone();
    bad_status.status_text = injected.into();
    assert!(bad_status.validate_headers().unwrap_err().contains("status text"));
    assert_eq!(bad_status.to_postcard(), Err(postcard::Error::SerdeSerCustom));
    assert_eq!(HttpResponseEnvelope::from_postcard(&encode(&bad_status).unwrap()), Err(postcard::Error::DeserializeBadEncoding));

    assert!(HttpRequest::get("https://example.test/").header("x-test", injected).validate_headers().unwrap_err().contains("header"));
    assert!(HttpResponse { status: 200, headers: vec![("x-test".into(), injected.into())], body: Vec::new() }.validate_headers().unwrap_err().contains("header"));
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
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct NestedServer {
  host: String,
  port: u16,
  tags: Vec<String>,
  optional_note: Option<String>,
}

#[cfg(all(feature = "runtime", feature = "std"))]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct ComplexConfig {
  greeting: String,
  ratio: f64,
  server: NestedServer,
  matrix: Vec<Vec<i64>>,
  metadata: BTreeMap<String, String>,
}

#[cfg(all(feature = "runtime", feature = "std"))]
fn apply_and_capture<T: DeserializeOwned + 'static>(bytes: &[u8]) -> Result<T, String> {
  std::thread_local! {
    static SLOT: RefCell<Option<Box<dyn std::any::Any>>> = const { RefCell::new(None) };
  }
  struct Capture<C>(core::marker::PhantomData<C>);
  impl<C: DeserializeOwned + 'static> CordisPlugin for Capture<C> {
    type Config = C;
    fn apply(config: Self::Config) -> Result<(), String> {
      SLOT.with(|s| *s.borrow_mut() = Some(Box::new(config)));
      Ok(())
    }
  }
  __apply_trait_plugin::<Capture<T>>(bytes)?;
  Ok(*SLOT.with(|s| s.borrow_mut().take()).expect("captured config").downcast::<T>().expect("type match"))
}

#[cfg(all(feature = "runtime", feature = "std"))]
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

  let wire = cfg_val!({
    "greeting" => "Hello",
    "ratio" => 0.25,
    "server" => { "host" => "0.0.0.0", "port" => 3000, "tags" => ["a", "b"], "optional_note" => "note" },
    "matrix" => [[10, 20], [-5]],
    "metadata" => { "env" => "staging" },
  });
  assert_eq!(apply_and_capture::<ComplexConfig>(&encode(&wire).unwrap()).unwrap(), expected);
}

#[cfg(all(feature = "runtime", feature = "std"))]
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

  let shallow = cfg_val!({ "_root" => { "k" => [7] } });
  assert_eq!(decode_wire_config::<NestedList>(&shallow).unwrap()._root.weight(), 7);

  let deep_leaf = (0..(MAX_CONFIG_DECODE_DEPTH + 4)).fold(cfg_val!(1), |acc, _| cfg_val!([acc]));
  assert!(matches!(decode_wire_config::<NestedList>(&cfg_val!({ "_root" => deep_leaf })), Err(GuestError::DepthExceeded { max }) if max == MAX_CONFIG_DECODE_DEPTH));

  let overflow = cfg_val!({ "_port" => 70_000 });
  assert!(matches!(decode_wire_config::<PortCfg>(&overflow), Err(GuestError::ConfigDecode(m)) if m.contains("out of range")));
}

#[cfg(all(feature = "runtime", feature = "std"))]
#[test]
fn apply_trait_plugin_decodes_deeply_nested_wire_config_and_surfaces_limit_errors() {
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
    (0..depth).fold(leaf, |acc, i| cfg_val!({ format!("l{i}") => acc }))
  }

  fn nested_arrays(depth: usize, leaf: WireConfigValue) -> WireConfigValue {
    (0..depth).fold(leaf, |acc, _| cfg_val!([acc]))
  }

  // Valid nested objects, arrays (depth 32), and mixed depth-16 values all round-trip cleanly.
  let mut mixed = cfg_val!({ "flag" => true, "empty" => null, "count" => -7 });
  for i in 0..8 {
    mixed = cfg_val!({ format!("group_{i}") => [mixed] });
  }
  for val in [nested_objects(MAX_CONFIG_DECODE_DEPTH, cfg_val!(42)), nested_arrays(MAX_CONFIG_DECODE_DEPTH, cfg_val!("leaf")), mixed] {
    assert_eq!(apply_and_capture::<DeepVal>(&encode(&val).unwrap()).unwrap(), decode_wire_config::<DeepVal>(&val).unwrap());
  }

  // Depth MAX_CONFIG_DECODE_DEPTH + 1 (33) is explicitly rejected with DepthExceeded (32).
  let depth_needle = format!("nesting depth exceeds limit of {MAX_CONFIG_DECODE_DEPTH}");
  for too_deep in [nested_objects(MAX_CONFIG_DECODE_DEPTH + 1, cfg_val!(1)), nested_arrays(MAX_CONFIG_DECODE_DEPTH + 1, cfg_val!(1))] {
    let err = apply_and_capture::<DeepVal>(&encode(&too_deep).unwrap()).unwrap_err();
    assert!(err.contains(&depth_needle), "expected explicit depth limit error, got: {err}");
  }

  // Over-deep subtree inside an ignored field is also rejected rather than silently skipped.
  let ignored_deep = cfg_val!({ "name" => "ok", "extra" => nested_objects(MAX_CONFIG_DECODE_DEPTH, cfg_val!(1)) });
  assert_eq!(decode_wire_config::<DefaultedCfg>(&ignored_deep), Err(GuestError::DepthExceeded { max: MAX_CONFIG_DECODE_DEPTH }));
  let err = apply_and_capture::<DefaultedCfg>(&encode(&ignored_deep).unwrap()).unwrap_err();
  assert!(err.contains(&depth_needle), "expected depth error for ignored field, got: {err}");

  // Extreme wire depth, oversized payload, trailing bytes, and malformed bytes all surface explicit errors.
  let extreme_bytes = postcard::to_allocvec(&nested_objects(50, cfg_val!(1))).unwrap();
  let oversized_bytes = postcard::to_allocvec(&cfg_val!({ "name" => "x".repeat(DEFAULT_MAX_WIRE_PAYLOAD_BYTES + 64) })).unwrap();
  let mut with_trailing = encode(&cfg_val!({ "name" => "ok" })).unwrap();
  with_trailing.push(0xAA);
  for (bytes, needle) in [
    (extreme_bytes, format!("nesting depth exceeds limit of {DEFAULT_MAX_WIRE_DEPTH}")),
    (oversized_bytes, format!("exceeds limit of {DEFAULT_MAX_WIRE_PAYLOAD_BYTES}")),
    (with_trailing, "trailing bytes rejected (1 unread)".into()),
    (vec![0xFF, 0xFF, 0xFF], "config decode failed:".into()),
  ] {
    let err = apply_and_capture::<DefaultedCfg>(&bytes).unwrap_err();
    assert!(err.contains(&needle), "expected {needle:?}, got: {err}");
  }
}

#[cfg(all(feature = "runtime", feature = "std"))]
#[test]
fn wire_config_lazy_depth_enforcement_on_unconsumed_container_tails() {
  use serde::de::{IgnoredAny, MapAccess, Visitor};

  fn nested_arrays(depth: usize, leaf: WireConfigValue) -> WireConfigValue {
    (0..depth).fold(leaf, |acc, _| cfg_val!([acc]))
  }
  fn nested_objects(depth: usize, leaf: WireConfigValue) -> WireConfigValue {
    (0..depth).fold(leaf, |acc, i| cfg_val!({ format!("k{i}") => acc }))
  }

  // Custom Deserialize that reads only the first map entry ("keep") and leaves the remaining tail unconsumed.
  #[derive(Debug, PartialEq, Eq)]
  struct FirstMapEntryOnly(i64);
  impl<'de> Deserialize<'de> for FirstMapEntryOnly {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
      struct FirstVisitor;
      impl<'de> Visitor<'de> for FirstVisitor {
        type Value = FirstMapEntryOnly;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
          f.write_str("map starting with integer field")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
          let (_, v): (String, i64) = map.next_entry()?.ok_or_else(|| serde::de::Error::custom("empty map"))?;
          Ok(FirstMapEntryOnly(v))
        }
      }
      deserializer.deserialize_map(FirstVisitor)
    }
  }

  #[derive(Debug, PartialEq, Eq, Deserialize)]
  struct KeepOnly {
    keep: i64,
  }

  // Table-driven ISO 29119 boundary cases around MAX_CONFIG_DECODE_DEPTH (32) for ignored vs unconsumed tails.
  // Inside a top-level container (depth 0 -> child depth 1):
  // - child depth = MAX_CONFIG_DECODE_DEPTH - 1 (31) => max leaf depth = 32 (allowed).
  // - child depth = MAX_CONFIG_DECODE_DEPTH     (32) => max leaf depth = 33 (rejected if visited/ignored).
  for (child_depth, expect_visited_ok) in [(MAX_CONFIG_DECODE_DEPTH - 1, true), (MAX_CONFIG_DECODE_DEPTH, false), (MAX_CONFIG_DECODE_DEPTH + 4, false)] {
    let arr_with_tail = cfg_val!([7, nested_arrays(child_depth, cfg_val!(1))]);
    let obj_with_tail = cfg_val!({ "keep" => 7, "tail" => nested_objects(child_depth, cfg_val!(1)) });

    // Unconsumed container tails are not walked by lazy ConfigSeqAccess / ConfigMapAccess.
    assert_eq!(decode_wire_config::<(i64,)>(&arr_with_tail).unwrap(), (7,));
    assert_eq!(decode_wire_config::<FirstMapEntryOnly>(&obj_with_tail).unwrap(), FirstMapEntryOnly(7));

    // Visiting or explicitly ignoring the same tail via serde enforces MAX_CONFIG_DECODE_DEPTH.
    let arr_visited = decode_wire_config::<(i64, IgnoredAny)>(&arr_with_tail).map(|(v, _)| v);
    let obj_visited = decode_wire_config::<KeepOnly>(&obj_with_tail).map(|c| c.keep);
    if expect_visited_ok {
      assert_eq!(arr_visited.unwrap(), 7);
      assert_eq!(obj_visited.unwrap(), 7);
    } else {
      assert_eq!(arr_visited.unwrap_err(), GuestError::DepthExceeded { max: MAX_CONFIG_DECODE_DEPTH });
      assert_eq!(obj_visited.unwrap_err(), GuestError::DepthExceeded { max: MAX_CONFIG_DECODE_DEPTH });
    }
  }
}

#[cfg(all(feature = "runtime", feature = "std"))]
#[test]
fn streaming_wire_de_drains_unread_seq_and_map_tails_and_enforces_depth_bounds() {
  use serde::de::{MapAccess, Visitor};

  fn nested_arrays(depth: usize, leaf: WireConfigValue) -> WireConfigValue {
    (0..depth).fold(leaf, |acc, _| cfg_val!([acc]))
  }
  fn nested_objects(depth: usize, leaf: WireConfigValue) -> WireConfigValue {
    (0..depth).fold(leaf, |acc, i| cfg_val!({ format!("k{i}") => acc }))
  }

  // 1. Fixed-size array and tuple fields inside a struct followed by sibling fields:
  //    extra trailing elements in the wire array must be drained so sibling fields stay aligned.
  #[derive(Debug, PartialEq, Eq, Deserialize)]
  struct FixedWithSiblings {
    pair_arr: [i64; 2],
    after_arr: String,
    pair_tup: (i64, bool),
    after_tup: u32,
  }
  let wire_siblings = cfg_val!({
    "pair_arr" => [10, 20, 99, 100],
    "after_arr" => "aligned-1",
    "pair_tup" => [7, true, "extra-ignored"],
    "after_tup" => 42,
  });
  let decoded = apply_and_capture::<FixedWithSiblings>(&encode(&wire_siblings).unwrap()).unwrap();
  assert_eq!(decoded, FixedWithSiblings { pair_arr: [10, 20], after_arr: "aligned-1".into(), pair_tup: (7, true), after_tup: 42 });

  // 2. Partial map inside a struct followed by a sibling field: unread map entries must be drained.
  #[derive(Debug, PartialEq, Eq)]
  struct FirstEntry(i64);
  impl<'de> Deserialize<'de> for FirstEntry {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
      struct V;
      impl<'de> Visitor<'de> for V {
        type Value = FirstEntry;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
          f.write_str("map starting with integer field")
        }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
          let (_, v): (String, i64) = map.next_entry()?.ok_or_else(|| serde::de::Error::custom("empty map"))?;
          Ok(FirstEntry(v))
        }
      }
      deserializer.deserialize_map(V)
    }
  }
  #[derive(Debug, PartialEq, Eq, Deserialize)]
  struct MapWithSibling {
    partial: FirstEntry,
    sibling: String,
  }
  let wire_map_sibling = cfg_val!({
    "partial" => { "a" => 11, "b" => [1, 2, 3], "c" => { "nested" => true } },
    "sibling" => "still-aligned",
  });
  assert_eq!(apply_and_capture::<MapWithSibling>(&encode(&wire_map_sibling).unwrap()).unwrap(), MapWithSibling { partial: FirstEntry(11), sibling: "still-aligned".into() });

  // 3. Top-level partial sequence and partial map drain unread tails cleanly without trailing-bytes errors.
  let top_seq = cfg_val!([7, "tail-1", [1, 2]]);
  let top_map = cfg_val!({ "keep" => 7, "drop1" => "x", "drop2" => { "k" => 1 } });
  assert_eq!(apply_and_capture::<(i64,)>(&encode(&top_seq).unwrap()).unwrap(), (7,));
  assert_eq!(apply_and_capture::<FirstEntry>(&encode(&top_map).unwrap()).unwrap(), FirstEntry(7));

  // 4. Over-deep unread tails in streaming WireDe are rejected with DepthExceeded during drain.
  let deep_seq_tail = cfg_val!([7, nested_arrays(MAX_CONFIG_DECODE_DEPTH, cfg_val!(1))]);
  let deep_map_tail = cfg_val!({ "keep" => 7, "tail" => nested_objects(MAX_CONFIG_DECODE_DEPTH, cfg_val!(1)) });
  let depth_needle = format!("nesting depth exceeds limit of {MAX_CONFIG_DECODE_DEPTH}");
  let err_seq = apply_and_capture::<(i64,)>(&encode(&deep_seq_tail).unwrap()).unwrap_err();
  let err_map = apply_and_capture::<FirstEntry>(&encode(&deep_map_tail).unwrap()).unwrap_err();
  assert!(err_seq.contains(&depth_needle), "expected depth error for deep seq tail, got: {err_seq}");
  assert!(err_map.contains(&depth_needle), "expected depth error for deep map tail, got: {err_map}");

  // 5. Scalar / Option decoding at exact wire_depth boundary vs one level past it.
  //    MAX_CONFIG_DECODE_DEPTH nested arrays with Option<i64> leaf succeeds;
  //    DEFAULT_MAX_WIRE_DEPTH nested arrays with scalar/Option leaf is rejected cleanly.
  #[derive(Debug, PartialEq, Deserialize)]
  #[serde(untagged)]
  enum OptTree {
    Leaf(Option<i64>),
    Seq(Vec<OptTree>),
  }
  let at_config_limit = nested_arrays(MAX_CONFIG_DECODE_DEPTH, cfg_val!(null));
  assert!(apply_and_capture::<OptTree>(&encode(&at_config_limit).unwrap()).is_ok());

  let past_wire_limit = nested_arrays(DEFAULT_MAX_WIRE_DEPTH + 1, cfg_val!(null));
  let wire_bytes = postcard::to_allocvec(&past_wire_limit).unwrap();
  let err_wire = apply_and_capture::<OptTree>(&wire_bytes).unwrap_err();
  assert!(err_wire.contains(&format!("nesting depth exceeds limit of {DEFAULT_MAX_WIRE_DEPTH}")), "expected wire depth error, got: {err_wire}");
}

#[cfg(all(feature = "runtime", feature = "std"))]
#[test]
fn wire_config_parity_map_null_unit_enum_u128_narrowing_and_non_finite_floats() {
  #[derive(Debug, PartialEq, Eq, Deserialize)]
  enum Mode {
    Fast,
    Detailed(String),
  }

  #[derive(Debug, PartialEq, Eq, Deserialize)]
  struct EnumCfg {
    mode: Mode,
  }

  // 1. Map-null unit enum (`{"Fast": null}`) parity between `decode_wire_config` and `decode_wire_config_bytes`.
  let map_null_enum = cfg_val!({ "mode" => { "Fast" => null } });
  assert_eq!(decode_wire_config::<EnumCfg>(&map_null_enum).unwrap(), EnumCfg { mode: Mode::Fast });
  assert_eq!(apply_and_capture::<EnumCfg>(&encode(&map_null_enum).unwrap()).unwrap(), EnumCfg { mode: Mode::Fast });

  let str_enum = cfg_val!({ "mode" => "Fast" });
  assert_eq!(decode_wire_config::<EnumCfg>(&str_enum).unwrap(), EnumCfg { mode: Mode::Fast });
  assert_eq!(apply_and_capture::<EnumCfg>(&encode(&str_enum).unwrap()).unwrap(), EnumCfg { mode: Mode::Fast });

  let newtype_enum = cfg_val!({ "mode" => { "Detailed" => "verbose" } });
  assert_eq!(decode_wire_config::<EnumCfg>(&newtype_enum).unwrap(), EnumCfg { mode: Mode::Detailed("verbose".into()) });
  assert_eq!(apply_and_capture::<EnumCfg>(&encode(&newtype_enum).unwrap()).unwrap(), EnumCfg { mode: Mode::Detailed("verbose".into()) });

  // 2. Checked `u128` narrowing: non-negative `i64` succeeds, negative `i64` is rejected on both paths.
  #[derive(Debug, PartialEq, Eq, Deserialize)]
  struct BigCountCfg {
    count: u128,
  }
  let ok_u128 = cfg_val!({ "count" => i64::MAX });
  assert_eq!(decode_wire_config::<BigCountCfg>(&ok_u128).unwrap(), BigCountCfg { count: i64::MAX as u128 });
  assert_eq!(apply_and_capture::<BigCountCfg>(&encode(&ok_u128).unwrap()).unwrap(), BigCountCfg { count: i64::MAX as u128 });

  let neg_u128 = cfg_val!({ "count" => -1 });
  assert!(matches!(decode_wire_config::<BigCountCfg>(&neg_u128), Err(GuestError::ConfigDecode(_))));
  assert!(apply_and_capture::<BigCountCfg>(&encode(&neg_u128).unwrap()).is_err());

  // 3. Non-finite float rejection (`NaN`, `+Inf`, `-Inf`) on both `decode_wire_config` and `decode_wire_config_bytes`.
  #[derive(Debug, Deserialize)]
  struct FloatCfg {
    #[allow(dead_code)]
    ratio: f64,
  }
  for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
    let bad_val = WireConfigValue::Object(vec![("ratio".into(), WireConfigValue::Float(bad))]);
    assert!(matches!(decode_wire_config::<FloatCfg>(&bad_val), Err(GuestError::ConfigDecode(_))), "expected decode_wire_config to reject {bad}");
    assert!(apply_and_capture::<FloatCfg>(&encode(&bad_val).unwrap()).is_err(), "expected decode_wire_config_bytes to reject {bad}");
  }
  let ok_float = WireConfigValue::Object(vec![("ratio".into(), WireConfigValue::Float(1.5))]);
  assert!(decode_wire_config::<FloatCfg>(&ok_float).is_ok());
  assert!(apply_and_capture::<FloatCfg>(&encode(&ok_float).unwrap()).is_ok());
}

#[cfg(all(feature = "runtime", feature = "std"))]
#[test]
fn config_host_parity_map_null_unit_enum_checked_u128_and_non_finite_floats() {
  // 1. Map-null unit enum encoding ({"Auto": null}) matches host deserializer parity.
  #[derive(Debug, PartialEq, Eq, Deserialize)]
  enum Mode {
    Auto,
    Fixed(u32),
  }
  let map_unit = cfg_val!({ "Auto" => null });
  assert_eq!(decode_wire_config::<Mode>(&map_unit).unwrap(), Mode::Auto);
  assert_eq!(apply_and_capture::<Mode>(&encode(&map_unit).unwrap()).unwrap(), Mode::Auto);
  let map_newtype = cfg_val!({ "Fixed" => 42 });
  assert_eq!(decode_wire_config::<Mode>(&map_newtype).unwrap(), Mode::Fixed(42));
  assert_eq!(apply_and_capture::<Mode>(&encode(&map_newtype).unwrap()).unwrap(), Mode::Fixed(42));

  // 2. Checked u128 narrowing accepts valid non-negative integers and rejects negative integers.
  #[derive(Debug, PartialEq, Eq, Deserialize)]
  struct BigU128 {
    n: u128,
  }
  let ok_u128 = cfg_val!({ "n" => 9_007_199_254_740_991_i64 });
  assert_eq!(decode_wire_config::<BigU128>(&ok_u128).unwrap(), BigU128 { n: 9_007_199_254_740_991 });
  assert_eq!(apply_and_capture::<BigU128>(&encode(&ok_u128).unwrap()).unwrap(), BigU128 { n: 9_007_199_254_740_991 });
  let neg_u128 = cfg_val!({ "n" => -1_i64 });
  assert!(decode_wire_config::<BigU128>(&neg_u128).is_err());
  assert!(apply_and_capture::<BigU128>(&encode(&neg_u128).unwrap()).is_err());

  // 3. Non-finite floats (NaN, +Inf, -Inf) are rejected on both direct and wire-bytes paths.
  #[derive(Debug, Deserialize)]
  struct FloatCfg {
    #[allow(dead_code)]
    x: f64,
  }
  for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
    let v = WireConfigValue::Object(vec![("x".into(), WireConfigValue::Float(bad))]);
    assert!(decode_wire_config::<FloatCfg>(&v).is_err(), "decode_wire_config must reject {bad:?}");
    assert!(apply_and_capture::<FloatCfg>(&encode(&v).unwrap()).is_err(), "apply_and_capture must reject {bad:?}");
  }
}
