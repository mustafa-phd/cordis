#[cfg(feature = "runtime")]
use cordis_package_sdk::HttpResponseStream;
use cordis_package_sdk::codec::{GuestError, decode, decode_bounded, encode, encode_bounded};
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
  HttpHeaders, HttpRequest, HttpResponse, HttpStreamReadRequest, HttpStreamRequestOpenRequest, HttpStreamWriteResponse, is_valid_http_field_value, is_valid_http_header_value, is_valid_http_token,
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
#[cfg(all(feature = "runtime", feature = "std"))]
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fmt::Debug;
use std::path::Path;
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
  let payload = vec![0x5Au8; 15];
  let expected = encode(&payload).unwrap();
  assert_eq!(expected.len(), 16);
  assert_eq!(encode_bounded(&payload, expected.len()).unwrap(), expected);
  assert_eq!(encode_bounded(&payload, expected.len() - 1).unwrap_err(), GuestError::PayloadTooLarge { size: expected.len(), limit: expected.len() - 1 });
  assert!(encode_bounded(&(), 0).unwrap().is_empty());
  assert_eq!(encode_bounded(&1u8, 0).unwrap_err(), GuestError::PayloadTooLarge { size: 1, limit: 0 });
  struct FailingAfterPartial;
  impl Serialize for FailingAfterPartial {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
      use serde::ser::SerializeSeq;
      let mut seq = serializer.serialize_seq(Some(2))?;
      seq.serialize_element(&0x1234_5678u32)?;
      Err(serde::ser::Error::custom("partial write failure"))
    }
  }
  let err = encode_bounded(&FailingAfterPartial, 1024).unwrap_err();
  assert!(matches!(err, GuestError::Postcard(_)), "expected Postcard error, got {err:?}");
  assert!(encode_bounded(&42u32, 1024).unwrap().capacity() >= 64);
  assert!(encode_bounded(&42u32, 16).unwrap().capacity() >= 16);
}
macro_rules! check_rt { ($($v:expr;)+) => { $(assert_rt(&$v);)+ }; }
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
  let payload = SamplePayload { id: 7, name: "cordis".into() };
  let pc_req = HttpRequest::post("https://api.example.com/rpc").body_postcard(&payload).unwrap();
  assert_eq!(pc_req.body, encode(&payload).unwrap());
  assert_eq!(pc_req.headers.to_vec(), vec![("content-type".into(), POSTCARD_CONTENT_TYPE.into())]);
  let custom_ct = HttpRequest::post("https://api.example.com/rpc").header("Content-Type", "application/octet-stream").body_postcard(&payload).unwrap();
  assert_eq!(custom_ct.headers.to_vec(), vec![("Content-Type".into(), "application/octet-stream".into())]);
  let mutated = HttpRequest::post("https://api.example.com/items")
    .header("Content-Type", "text/plain")
    .header("content-type", "application/octet-stream")
    .header("x-keep", "1")
    .set_header("content-type", POSTCARD_CONTENT_TYPE)
    .remove_header("X-KEEP");
  assert_eq!(mutated.headers.to_vec(), vec![("content-type".into(), POSTCARD_CONTENT_TYPE.into())]);
  let encoded = encode(&payload).unwrap();
  let ok_resp = HttpResponse { status: 201, headers: HttpHeaders::from_pairs([("Content-Type", POSTCARD_CONTENT_TYPE), ("Set-Cookie", "a=1"), ("set-cookie", "b=2")]), body: encoded.clone() };
  assert!((ok_resp.is_success(), ok_resp.is_client_error(), ok_resp.is_server_error()) == (true, false, false));
  assert_eq!(ok_resp.header("CONTENT-TYPE"), Some(POSTCARD_CONTENT_TYPE));
  assert_eq!(ok_resp.header("x-missing"), None);
  assert_eq!(ok_resp.header_values("SET-COOKIE").collect::<Vec<_>>(), vec!["a=1", "b=2"]);
  assert!(ok_resp.header_values("x-missing").next().is_none());
  assert_eq!(ok_resp.postcard::<SamplePayload>().unwrap(), payload);
  let resp_404 = HttpResponse { status: 404, headers: HttpHeaders::new(), body: b"not found".to_vec() };
  assert!((resp_404.is_success(), resp_404.is_client_error(), resp_404.is_server_error()) == (false, true, false));
  assert_eq!(resp_404.text().unwrap(), "not found");
  let resp_503 = HttpResponse { status: 503, headers: HttpHeaders::new(), body: vec![0xFF, 0xFE] };
  assert!((resp_503.is_success(), resp_503.is_client_error(), resp_503.is_server_error()) == (false, false, true));
  assert_eq!(resp_503.text().unwrap_err().valid_up_to(), 0);
  let mut trailing_body = encoded.clone();
  trailing_body.push(0x99);
  assert!(matches!(HttpResponse { status: 200, headers: HttpHeaders::new(), body: trailing_body.clone() }.postcard::<SamplePayload>(), Err(GuestError::TrailingBytes { remaining: 1 })));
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
    let mut stream = HttpResponseStream::from_open_response(HttpStreamOpenResponse { stream_id: 99, status: 200, headers: HttpHeaders::from_pairs([("Set-Cookie", "c1=1"), ("set-cookie", "c2=2")]) });
    assert_eq!(stream.header_values("set-cookie").collect::<Vec<_>>(), vec!["c1=1", "c2=2"]);
    let _ = stream.close();
  }
}
#[test]
fn wire_dtos_log_levels_and_ssr_head_elements_round_trip() {
  check_rt! {
    Stats { entry_type: EntryType::File, size: 128, mtime_ms: 1_700_000_000_000, atime_ms: None, birthtime_ms: None, mode: Some(0o644), ino: Some(7), dev: Some(1), version: Some("v1".into()) };
    ReadDirResponse { entries: vec![DirEntry { name: "a.txt".into(), entry_type: EntryType::File }] };
    ReadFileRequest { path: "/data/a.txt".into() }; ReadFileResponse { data: b"hello".to_vec() }; WriteFileRequest { path: "/data/b.txt".into(), data: b"world".to_vec() };
    ReadFileRangeRequest { path: "big.bin".into(), offset: 1024, length: 4096 }; ReadFileRangeResponse { data: vec![1, 2, 3], eof: true };
    WriteStreamOpenRequest { path: "out.bin".into() }; WriteStreamOpenResponse { stream_id: 42 }; WriteStreamChunkRequest { stream_id: 42, chunk: vec![9, 8, 7] };
    WriteStreamChunkResponse { written: 3 }; WriteStreamFinishRequest { stream_id: 42 }; WriteStreamAbortRequest { stream_id: 42 }; WriteStreamAbortResponse { aborted: true };
    EnvGetRequest { key: "APP_ENV".into() }; EnvGetResponse { value: Some("prod".into()) }; HttpStreamReadRequest { stream_id: 9, max_bytes: Some(u32::MAX) }; HttpStreamWriteResponse { written: u32::MAX };
    KvSetWithTtlRequest { store: "cache".into(), key: "k".into(), value: b"v".to_vec(), ttl_ms: 5_000 }; KvIncrementRequest { store: "cache".into(), key: "n".into(), delta: -2, ttl_ms: Some(1_000) };
    KvListKeysPageRequest { store: "cache".into(), prefix: Some("p:".into()), cursor: Some("p:1".into()), limit: Some(10) }; KvListKeysPageResponse { keys: vec!["p:2".into()], next_cursor: Some("p:2".into()) };
    KvCompareAndSwapResponse { result: KvCasResult::Conflict { current_version: Some(3) } }; KvGetVersionedResponse { entry: Some(KvVersionedValue { value: b"v".to_vec(), version: 4 }) };
    KvSetManyRequest { store: "cache".into(), entries: vec![KvSetEntry { key: "k".into(), value: b"v".to_vec(), ttl_ms: None }] }; KvGetManyResponse { values: vec![Some(b"v".to_vec()), None] };
    KvDeleteManyResponse { deleted: 2 };
    ScheduleNamedTimerRequest { name: "job".into(), kind: NamedTimerKind::Cron { expression: "0 * * * *".into(), utc_offset_secs: 0 }, policy: ConflictPolicy::Replace, event_name: "timer:tick".into(), payload: b"tick".to_vec() };
  }
  let mut schema = ConfigSchema::new().with_field("name", ConfigFieldType::String, true).with_strict(true);
  schema.fields.insert("token".into(), ConfigFieldSchema::required(ConfigFieldType::String).with_secret(true).with_default(cfg_val!("default-token")));
  assert_rt(&schema);
  let wire_cfg = cfg_val!({ "port" => 8080, "host" => "127.0.0.1", "nested" => { "flag" => true } });
  assert_rt(&wire_cfg);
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
    assert!(tpl.is_truthy() && tpl.type_name() == "map" && !format!("{tpl}").is_empty() && tpl.alloc_weight_capped(100) > 0 && DEFAULT_MAX_JSON_DEPTH == 128);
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
  let valid_req =
    HttpRequestEnvelope { method: "GET".into(), url: "/".into(), path: "/".into(), query: Vec::new(), headers: vec![("x-id".into(), "1".into())], params: BTreeMap::new(), body: Vec::new() };
  let valid_resp = HttpResponseEnvelope::text("ok").header("x-custom", "safe");
  assert_eq!(HttpRequestEnvelope::from_postcard(&valid_req.to_postcard().unwrap()).unwrap(), valid_req);
  assert_eq!(HttpResponseEnvelope::from_postcard(&valid_resp.to_postcard().unwrap()).unwrap(), valid_resp);
  for injected in ["bad\rval", "bad\nval", "bad\0val", "v\r\nX-Evil: 1", "v\x7f1"] {
    let req_with = |k: &str, v: &str| {
      let mut r = valid_req.clone();
      r.headers.push((k.into(), v.into()));
      r
    };
    for r in [req_with("x-test", injected), req_with(injected, "ok")] {
      assert!(r.validate_headers().unwrap_err().contains("header"));
      assert_eq!(r.to_postcard(), Err(postcard::Error::SerdeSerCustom));
      assert_eq!(HttpRequestEnvelope::from_postcard(&encode(&r).unwrap()), Err(postcard::Error::DeserializeBadEncoding));
    }
    let mut bad_status = valid_resp.clone();
    bad_status.status_text = injected.into();
    for (r, needle) in [(HttpResponseEnvelope::text("ok").header("x-test", injected), "header"), (HttpResponseEnvelope::text("ok").header(injected, "ok"), "header"), (bad_status, "status text")] {
      assert!(r.validate_headers().unwrap_err().contains(needle));
      assert_eq!(r.to_postcard(), Err(postcard::Error::SerdeSerCustom));
      assert_eq!(HttpResponseEnvelope::from_postcard(&encode(&r).unwrap()), Err(postcard::Error::DeserializeBadEncoding));
    }
    assert!(HttpRequest::get("https://example.test/").header("x-test", injected).validate_headers().unwrap_err().contains("header"));
    assert!(HttpResponse { status: 200, headers: HttpHeaders::from_pairs([("x-test", injected)]), body: Vec::new() }.validate_headers().unwrap_err().contains("header"));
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
  apply_and_capture_with::<T, false>(bytes)
}
#[cfg(all(feature = "runtime", feature = "std"))]
fn apply_and_capture_raw<T: DeserializeOwned + 'static>(bytes: &[u8]) -> Result<T, String> {
  apply_and_capture_with::<T, true>(bytes)
}
#[cfg(all(feature = "runtime", feature = "std"))]
fn apply_and_capture_with<T: DeserializeOwned + 'static, const RAW: bool>(bytes: &[u8]) -> Result<T, String> {
  std::thread_local! {
    static SLOT: RefCell<Option<Box<dyn std::any::Any>>> = const { RefCell::new(None) };
  }
  struct Capture<C, const R: bool>(core::marker::PhantomData<C>);
  impl<C: DeserializeOwned + 'static, const R: bool> CordisPlugin for Capture<C, R> {
    type Config = C;
    const CONFIG_ENCODING: cordis_package_sdk::ConfigEncoding = if R { cordis_package_sdk::ConfigEncoding::Raw } else { cordis_package_sdk::ConfigEncoding::Wire };
    fn apply(config: Self::Config) -> Result<(), String> {
      SLOT.with(|s| *s.borrow_mut() = Some(Box::new(config)));
      Ok(())
    }
  }
  __apply_trait_plugin::<Capture<T, RAW>>(bytes)?;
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
  assert_eq!(apply_and_capture_raw::<()>(&[]).unwrap(), ());
  assert_eq!(apply_and_capture::<Defaulted>(&[]).unwrap(), Defaulted::default());
  assert_eq!(apply_and_capture_raw::<Defaulted>(&[]).unwrap(), Defaulted::default());
  assert!(apply_and_capture::<Required>(&[]).unwrap_err().contains("config decode failed"));
  assert!(apply_and_capture_raw::<Required>(&[]).unwrap_err().contains("config decode failed"));
  macro_rules! check_falsy {
    ($name:ident { $field:ident: $ty:ty } = $val:expr) => {{
      #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
      struct $name {
        $field: $ty,
      }
      let v = $name { $field: $val };
      let b = encode(&v).unwrap();
      assert_eq!(b, [0x00]);
      assert_eq!(apply_and_capture_raw::<$name>(&b).unwrap(), v);
    }};
  }
  check_falsy!(ReqBool { flag: bool } = false);
  check_falsy!(ReqU32 { count: u32 } = 0);
  check_falsy!(ReqStr { text: String } = String::new());
  check_falsy!(ReqOpt { opt: Option<String> } = None);
  check_falsy!(ReqVec { items: Vec<u32> } = Vec::new());
  let expected = ComplexConfig {
    greeting: "Hello".into(),
    ratio: 0.25,
    server: NestedServer { host: "0.0.0.0".into(), port: 3000, tags: vec!["a".into(), "b".into()], optional_note: Some("note".into()) },
    matrix: vec![vec![10, 20], vec![-5]],
    metadata: BTreeMap::from([("env".into(), "staging".into())]),
  };
  assert_eq!(apply_and_capture_raw::<ComplexConfig>(&encode(&expected).unwrap()).unwrap(), expected);
  let wire = cfg_val!({
    "greeting" => "Hello",
    "ratio" => 0.25,
    "server" => { "host" => "0.0.0.0", "port" => 3000, "tags" => ["a", "b"], "optional_note" => "note" },
    "matrix" => [[10, 20], [-5]],
    "metadata" => { "env" => "staging" },
  });
  assert_eq!(apply_and_capture::<ComplexConfig>(&encode(&wire).unwrap()).unwrap(), expected);

  // Wire mode decodes WireConfigValue::Object payloads (0x06); Raw mode decodes raw positional structs including 0x00..=0x06 without collision.
  fn default_greeting() -> String {
    "Hello".into()
  }
  #[derive(Debug, PartialEq, Eq, Deserialize)]
  struct PluginConfig {
    #[serde(default = "default_greeting")]
    greeting: String,
  }
  let id_one_bytes = encode(&cfg_val!({ "id" => 1 })).unwrap();
  assert_eq!(id_one_bytes[0], 0x06);
  assert_eq!(apply_and_capture::<PluginConfig>(&id_one_bytes).unwrap(), PluginConfig { greeting: "Hello".into() });

  #[derive(Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
  struct DefaultedPair {
    #[serde(default)]
    count: u32,
    #[serde(default)]
    enabled: bool,
  }
  #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
  struct RequiredPair {
    count: u32,
    enabled: bool,
  }
  let empty_obj_bytes = encode(&cfg_val!({})).unwrap();
  assert_eq!(empty_obj_bytes, [0x06, 0x00]);
  assert_eq!(apply_and_capture::<DefaultedPair>(&empty_obj_bytes).unwrap(), DefaultedPair::default());
  let req_err = apply_and_capture::<RequiredPair>(&empty_obj_bytes).unwrap_err();
  assert!(req_err.contains("config decode error"), "unexpected error: {req_err}");

  // Raw mode decodes every leading byte 0x00..=0x06 accurately, including (6u32, false) == [0x06, 0x00].
  for leading in 0u32..=6 {
    let raw_def = DefaultedPair { count: leading, enabled: false };
    let raw_req = RequiredPair { count: leading, enabled: false };
    let raw_bytes = encode(&raw_req).unwrap();
    assert_eq!(raw_bytes, [leading as u8, 0x00]);
    assert_eq!(apply_and_capture_raw::<DefaultedPair>(&raw_bytes).unwrap(), raw_def);
    assert_eq!(apply_and_capture_raw::<RequiredPair>(&raw_bytes).unwrap(), raw_req);
  }
  // Wire mode decodes every WireConfigValue discriminant 0x00..=0x06 cleanly.
  assert_eq!(apply_and_capture::<Option<i64>>(&encode(&WireConfigValue::Null).unwrap()).unwrap(), None);
  assert!(apply_and_capture::<bool>(&encode(&WireConfigValue::Bool(true)).unwrap()).unwrap());
  assert_eq!(apply_and_capture::<i64>(&encode(&WireConfigValue::Int(42)).unwrap()).unwrap(), 42);
  assert_eq!(apply_and_capture::<f64>(&encode(&WireConfigValue::Float(1.5)).unwrap()).unwrap(), 1.5);
  assert_eq!(apply_and_capture::<String>(&encode(&WireConfigValue::String("hi".into())).unwrap()).unwrap(), "hi");
  assert_eq!(apply_and_capture::<Vec<i64>>(&encode(&cfg_val!([1, 2])).unwrap()).unwrap(), vec![1, 2]);
  assert_eq!(apply_and_capture::<DefaultedPair>(&encode(&cfg_val!({ "count" => 6, "enabled" => true })).unwrap()).unwrap(), DefaultedPair { count: 6, enabled: true });

  // Verify `plugin!(raw ...)` macro arm compiles and sets ConfigEncoding::Raw.
  mod raw_macro_check {
    #[derive(serde::Deserialize)]
    struct Cfg(u32, bool);
    cordis_package_sdk::plugin!(raw Cfg, |cfg| {
      let _ = (cfg.0, cfg.1);
      Ok(())
    });
    pub(crate) fn encoding() -> cordis_package_sdk::ConfigEncoding {
      <__CordisFnPlugin as cordis_package_sdk::CordisPlugin>::CONFIG_ENCODING
    }
  }
  assert_eq!(raw_macro_check::encoding(), cordis_package_sdk::ConfigEncoding::Raw);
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
fn nested_objects(depth: usize, leaf: WireConfigValue) -> WireConfigValue {
  (0..depth).fold(leaf, |acc, i| cfg_val!({ format!("k{i}") => acc }))
}
#[cfg(all(feature = "runtime", feature = "std"))]
fn nested_arrays(depth: usize, leaf: WireConfigValue) -> WireConfigValue {
  (0..depth).fold(leaf, |acc, _| cfg_val!([acc]))
}
#[cfg(all(feature = "runtime", feature = "std"))]
#[derive(Debug, PartialEq, Eq)]
struct FirstMapEntry(i64);
#[cfg(all(feature = "runtime", feature = "std"))]
impl<'de> Deserialize<'de> for FirstMapEntry {
  fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
    struct V;
    impl<'de> serde::de::Visitor<'de> for V {
      type Value = FirstMapEntry;
      fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("map starting with integer field")
      }
      fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let (_, v): (String, i64) = map.next_entry()?.ok_or_else(|| serde::de::Error::custom("empty map"))?;
        Ok(FirstMapEntry(v))
      }
    }
    deserializer.deserialize_map(V)
  }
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
  let mut mixed = cfg_val!({ "flag" => true, "empty" => null, "count" => -7 });
  for i in 0..8 {
    mixed = cfg_val!({ format!("group_{i}") => [mixed] });
  }
  for val in [nested_objects(MAX_CONFIG_DECODE_DEPTH, cfg_val!(42)), nested_arrays(MAX_CONFIG_DECODE_DEPTH, cfg_val!("leaf")), mixed] {
    assert_eq!(apply_and_capture::<DeepVal>(&encode(&val).unwrap()).unwrap(), decode_wire_config::<DeepVal>(&val).unwrap());
  }
  let depth_needle = format!("nesting depth exceeds limit of {MAX_CONFIG_DECODE_DEPTH}");
  for too_deep in [nested_objects(MAX_CONFIG_DECODE_DEPTH + 1, cfg_val!(1)), nested_arrays(MAX_CONFIG_DECODE_DEPTH + 1, cfg_val!(1))] {
    assert!(apply_and_capture::<DeepVal>(&encode(&too_deep).unwrap()).unwrap_err().contains(&depth_needle));
  }
  let ignored_deep = cfg_val!({ "name" => "ok", "extra" => nested_objects(MAX_CONFIG_DECODE_DEPTH, cfg_val!(1)) });
  assert_eq!(decode_wire_config::<DefaultedCfg>(&ignored_deep), Err(GuestError::DepthExceeded { max: MAX_CONFIG_DECODE_DEPTH }));
  assert!(apply_and_capture::<DefaultedCfg>(&encode(&ignored_deep).unwrap()).unwrap_err().contains(&depth_needle));
  let mut with_trailing = encode(&cfg_val!({ "name" => "ok" })).unwrap();
  with_trailing.push(0xAA);
  for (bytes, needle) in [
    (postcard::to_allocvec(&nested_objects(50, cfg_val!(1))).unwrap(), format!("nesting depth exceeds limit of {DEFAULT_MAX_WIRE_DEPTH}")),
    (postcard::to_allocvec(&cfg_val!({ "name" => "x".repeat(DEFAULT_MAX_WIRE_PAYLOAD_BYTES + 64) })).unwrap(), format!("exceeds limit of {DEFAULT_MAX_WIRE_PAYLOAD_BYTES}")),
    (with_trailing, "trailing bytes rejected (1 unread)".into()),
    (vec![0xFF, 0xFF, 0xFF], "config decode failed:".into()),
  ] {
    assert!(apply_and_capture::<DefaultedCfg>(&bytes).unwrap_err().contains(&needle));
  }
}
#[cfg(all(feature = "runtime", feature = "std"))]
#[test]
fn wire_config_lazy_depth_enforcement_on_unconsumed_container_tails() {
  use serde::de::IgnoredAny;
  #[derive(Debug, PartialEq, Eq, Deserialize)]
  struct KeepOnly {
    keep: i64,
  }
  for (child_depth, expect_ok) in [(MAX_CONFIG_DECODE_DEPTH - 1, true), (MAX_CONFIG_DECODE_DEPTH, false), (MAX_CONFIG_DECODE_DEPTH + 4, false)] {
    let arr_with_tail = cfg_val!([7, nested_arrays(child_depth, cfg_val!(1))]);
    let obj_with_tail = cfg_val!({ "keep" => 7, "tail" => nested_objects(child_depth, cfg_val!(1)) });
    assert_eq!(decode_wire_config::<(i64,)>(&arr_with_tail).unwrap(), (7,));
    assert_eq!(decode_wire_config::<FirstMapEntry>(&obj_with_tail).unwrap(), FirstMapEntry(7));
    let arr_v = decode_wire_config::<(i64, IgnoredAny)>(&arr_with_tail).map(|(v, _)| v);
    let obj_v = decode_wire_config::<KeepOnly>(&obj_with_tail).map(|c| c.keep);
    if expect_ok {
      assert_eq!((arr_v.unwrap(), obj_v.unwrap()), (7, 7));
    } else {
      assert_eq!((arr_v.unwrap_err(), obj_v.unwrap_err()), (GuestError::DepthExceeded { max: MAX_CONFIG_DECODE_DEPTH }, GuestError::DepthExceeded { max: MAX_CONFIG_DECODE_DEPTH }));
    }
  }
}
#[cfg(all(feature = "runtime", feature = "std"))]
#[test]
fn streaming_wire_de_drains_unread_seq_and_map_tails_and_enforces_depth_bounds() {
  #[derive(Debug, PartialEq, Eq, Deserialize)]
  struct FixedWithSiblings {
    pair_arr: [i64; 2],
    after_arr: String,
    pair_tup: (i64, bool),
    after_tup: u32,
  }
  let wire_siblings = cfg_val!({ "pair_arr" => [10, 20, 99, 100], "after_arr" => "aligned-1", "pair_tup" => [7, true, "extra-ignored"], "after_tup" => 42 });
  assert_eq!(
    apply_and_capture::<FixedWithSiblings>(&encode(&wire_siblings).unwrap()).unwrap(),
    FixedWithSiblings { pair_arr: [10, 20], after_arr: "aligned-1".into(), pair_tup: (7, true), after_tup: 42 }
  );
  #[derive(Debug, PartialEq, Eq, Deserialize)]
  struct MapWithSibling {
    partial: FirstMapEntry,
    sibling: String,
  }
  let wire_map_sibling = cfg_val!({ "partial" => { "a" => 11, "b" => [1, 2, 3], "c" => { "nested" => true } }, "sibling" => "still-aligned" });
  assert_eq!(apply_and_capture::<MapWithSibling>(&encode(&wire_map_sibling).unwrap()).unwrap(), MapWithSibling { partial: FirstMapEntry(11), sibling: "still-aligned".into() });
  assert_eq!(apply_and_capture::<(i64,)>(&encode(&cfg_val!([7, "tail-1", [1, 2]])).unwrap()).unwrap(), (7,));
  assert_eq!(apply_and_capture::<FirstMapEntry>(&encode(&cfg_val!({ "keep" => 7, "drop1" => "x", "drop2" => { "k" => 1 } })).unwrap()).unwrap(), FirstMapEntry(7));
  let depth_needle = format!("nesting depth exceeds limit of {MAX_CONFIG_DECODE_DEPTH}");
  assert!(apply_and_capture::<(i64,)>(&encode(&cfg_val!([7, nested_arrays(MAX_CONFIG_DECODE_DEPTH, cfg_val!(1))])).unwrap()).unwrap_err().contains(&depth_needle));
  assert!(apply_and_capture::<FirstMapEntry>(&encode(&cfg_val!({ "keep" => 7, "tail" => nested_objects(MAX_CONFIG_DECODE_DEPTH, cfg_val!(1)) })).unwrap()).unwrap_err().contains(&depth_needle));
  #[derive(Debug, PartialEq, Deserialize)]
  #[serde(untagged)]
  enum OptTree {
    Leaf(Option<i64>),
    Seq(Vec<OptTree>),
  }
  assert!(apply_and_capture::<OptTree>(&encode(&nested_arrays(MAX_CONFIG_DECODE_DEPTH, cfg_val!(null))).unwrap()).is_ok());
  let wire_bytes = postcard::to_allocvec(&nested_arrays(DEFAULT_MAX_WIRE_DEPTH + 1, cfg_val!(null))).unwrap();
  assert!(apply_and_capture::<OptTree>(&wire_bytes).unwrap_err().contains(&format!("nesting depth exceeds limit of {DEFAULT_MAX_WIRE_DEPTH}")));
}
#[cfg(all(feature = "runtime", feature = "std"))]
#[test]
fn wire_config_parity_map_null_unit_enum_u128_narrowing_and_non_finite_floats() {
  #[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
  enum Mode {
    Fast,
    Detailed(String),
  }
  #[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
  struct EnumCfg {
    mode: Mode,
  }
  for (val, exp) in [
    (cfg_val!({ "mode" => { "Fast" => null } }), EnumCfg { mode: Mode::Fast }),
    (cfg_val!({ "mode" => "Fast" }), EnumCfg { mode: Mode::Fast }),
    (cfg_val!({ "mode" => { "Detailed" => "verbose" } }), EnumCfg { mode: Mode::Detailed("verbose".into()) }),
  ] {
    assert_eq!((decode_wire_config::<EnumCfg>(&val).unwrap(), apply_and_capture::<EnumCfg>(&encode(&val).unwrap()).unwrap()), (exp.clone(), exp));
  }
  let top_unit = cfg_val!({ "Fast" => null });
  assert_eq!((decode_wire_config::<Mode>(&top_unit).unwrap(), apply_and_capture::<Mode>(&encode(&top_unit).unwrap()).unwrap()), (Mode::Fast, Mode::Fast));
  #[derive(Debug, PartialEq, Eq, Deserialize)]
  struct BigCountCfg {
    count: u128,
  }
  for n in [9_007_199_254_740_991_i64, i64::MAX] {
    let ok = cfg_val!({ "count" => n });
    assert_eq!((decode_wire_config::<BigCountCfg>(&ok).unwrap().count, apply_and_capture::<BigCountCfg>(&encode(&ok).unwrap()).unwrap().count), (n as u128, n as u128));
  }
  let neg = cfg_val!({ "count" => -1 });
  assert!(matches!(decode_wire_config::<BigCountCfg>(&neg), Err(GuestError::ConfigDecode(_))));
  let neg_err = apply_and_capture::<BigCountCfg>(&encode(&neg).unwrap()).unwrap_err();
  assert!(neg_err.contains("config decode failed"), "unexpected negative u128 error: {neg_err}");
  #[derive(Debug, Deserialize)]
  struct FloatCfg {
    _ratio: f64,
  }
  for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
    let v = WireConfigValue::Object(vec![("_ratio".into(), WireConfigValue::Float(bad))]);
    assert!(matches!(decode_wire_config::<FloatCfg>(&v), Err(GuestError::ConfigDecode(_))));
    let float_err = apply_and_capture::<FloatCfg>(&encode(&v).unwrap()).unwrap_err();
    assert!(float_err.contains("config decode failed"), "unexpected non-finite float error for {bad}: {float_err}");
  }
  let ok_f = WireConfigValue::Object(vec![("_ratio".into(), WireConfigValue::Float(1.5))]);
  assert!(decode_wire_config::<FloatCfg>(&ok_f).is_ok() && apply_and_capture::<FloatCfg>(&encode(&ok_f).unwrap()).is_ok());
}
#[cfg(all(feature = "runtime", feature = "std"))]
#[test]
fn wire_cursor_and_config_reject_oversized_varint_lengths() {
  use cordis_integrity::{VarintError, WireCursor, WireCursorError};
  let mut overflow_u64 = vec![0x80u8; 10];
  overflow_u64.push(0x02);
  assert_eq!(WireCursor::new(&overflow_u64).read_varint_usize(), Err(WireCursorError::BadVarint(VarintError::Overflow)));
  let mut str_varint_overflow = vec![3u8];
  str_varint_overflow.extend_from_slice(&overflow_u64);
  for bad in [&[3u8, 0x80, 0x80, 0x80, 0x80, 0x10][..], &str_varint_overflow[..]] {
    let err = apply_and_capture::<String>(bad).unwrap_err();
    assert!(err.contains("config decode failed"), "unexpected oversized string varint error: {err}");
  }
  let arr_err = apply_and_capture::<Vec<i64>>(&[4u8, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]).unwrap_err();
  assert!(arr_err.contains("config decode failed"), "unexpected oversized array varint error: {arr_err}");
}
#[cfg(all(feature = "runtime", feature = "std"))]
#[test]
fn flat_wire_arena_bounds_untrusted_lengths_and_decodes_large_valid_configs() {
  // 4-byte malformed array and object payloads claiming 1,048,576 elements (varint [0x80, 0x80, 0x40]).
  for bad in [&[0x05u8, 0x80, 0x80, 0x40][..], &[0x06u8, 0x80, 0x80, 0x40][..]] {
    let err = apply_and_capture::<serde::de::IgnoredAny>(bad).unwrap_err();
    assert!(err.contains("config decode failed"), "expected budget rejection for {bad:?}, got: {err}");
  }
  // Nested length-amplification: outer array(2) -> inner array(10) of nulls -> inner array(10) truncated.
  let mut nested_amp = vec![0x05u8, 0x02, 0x05, 0x0a];
  nested_amp.extend(core::iter::repeat_n(0x00u8, 10));
  nested_amp.extend_from_slice(&[0x05, 0x0a]);
  assert!(apply_and_capture::<serde::de::IgnoredAny>(&nested_amp).unwrap_err().contains("config decode failed"));
  // Object length-amplification: 6-byte payload claiming 4 entries (requires >= 8 bytes).
  assert!(apply_and_capture::<serde::de::IgnoredAny>(&[0x06u8, 0x04, 0x00, 0x00, 0x00, 0x00]).unwrap_err().contains("config decode failed"));
  // Large truncated/corrupt payloads (> 64 bytes) declaring > 64 elements fail incrementally without huge prealloc.
  let mut large_bad_arr = vec![0x05u8, 0xd0, 0x0f]; // Array(2000)
  large_bad_arr.extend_from_slice(&[0x00, 0x00, 0x7f]); // 2 nulls then invalid WireConfigTag
  large_bad_arr.resize(4096, 0x00);
  assert!(apply_and_capture::<Vec<Option<i64>>>(&large_bad_arr).unwrap_err().contains("config decode failed"));
  let mut large_bad_obj = vec![0x06u8, 0xe8, 0x07]; // Object(1000)
  large_bad_obj.extend_from_slice(&[0x01, b'a', 0x00, 0x01, b'b', 0x7f]); // 1 valid entry then invalid value tag
  large_bad_obj.resize(4096, 0x00);
  assert!(apply_and_capture::<BTreeMap<String, Option<i64>>>(&large_bad_obj).unwrap_err().contains("config decode failed"));
  // Valid empty, inline (<= 16), and large (> 64) arrays/objects with nesting match decode_wire_config.
  assert_eq!(apply_and_capture::<Vec<i64>>(&encode(&WireConfigValue::Array(Vec::new())).unwrap()).unwrap(), Vec::<i64>::new());
  assert_eq!(apply_and_capture::<BTreeMap<String, i64>>(&encode(&WireConfigValue::Object(Vec::new())).unwrap()).unwrap(), BTreeMap::new());
  let large_arr = WireConfigValue::Array((0..100i64).map(WireConfigValue::Int).collect());
  assert_eq!(apply_and_capture::<Vec<i64>>(&encode(&large_arr).unwrap()).unwrap(), (0..100i64).collect::<Vec<_>>());
  let large_obj = WireConfigValue::Object((0..100i64).map(|i| (format!("k{i:03}"), WireConfigValue::Array(vec![WireConfigValue::Int(i), WireConfigValue::Bool(i % 2 == 0)]))).collect());
  let expected_map: BTreeMap<String, (i64, bool)> = decode_wire_config(&large_obj).unwrap();
  assert_eq!(apply_and_capture::<BTreeMap<String, (i64, bool)>>(&encode(&large_obj).unwrap()).unwrap(), expected_map);
}
#[cfg(all(feature = "runtime", feature = "std"))]
#[test]
fn flat_arena_seeded_splitmix64_differential_against_wire_config_value() {
  struct SplitMix64(u64);
  impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
      self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
      let mut z = self.0;
      z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
      z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
      z ^ (z >> 31)
    }
    fn gen_range(&mut self, upper: usize) -> usize {
      (self.next_u64() as usize) % upper
    }
    fn gen_string(&mut self, max_len: usize) -> String {
      const ALPHABET: &[char] = &['a', 'b', 'c', '0', '9', '_', '-', '/', ' ', 'é', '中', '🦀'];
      let len = self.gen_range(max_len + 1);
      let mut s = String::with_capacity(len);
      for _ in 0..len {
        s.push(ALPHABET[self.gen_range(ALPHABET.len())]);
      }
      s
    }
    fn gen_wire_value(&mut self, depth: usize, max_depth: usize) -> WireConfigValue {
      let kind = if depth >= max_depth { self.gen_range(5) } else { self.gen_range(7) };
      match kind {
        0 => WireConfigValue::Null,
        1 => WireConfigValue::Bool(self.next_u64() & 1 == 0),
        2 => match self.gen_range(5) {
          0 => WireConfigValue::Int(0),
          1 => WireConfigValue::Int(-1),
          2 => WireConfigValue::Int(i64::MIN),
          3 => WireConfigValue::Int(i64::MAX),
          _ => WireConfigValue::Int(self.next_u64() as i64),
        },
        3 => match self.gen_range(6) {
          0 => WireConfigValue::Float(0.0),
          1 => WireConfigValue::Float(-0.0),
          2 => WireConfigValue::Float(1.5),
          3 => WireConfigValue::Float(-42.25),
          4 => WireConfigValue::Float(1e-12),
          _ => WireConfigValue::Float(((self.next_u64() & 0xFFFF) as f64) / 16.0 - 2048.0),
        },
        4 => WireConfigValue::String(self.gen_string(24)),
        5 => {
          // Span empty, inline (<=16), heap (17..=24), and >MAX_PREALLOC_CAP (68) at shallow depths.
          let len = if depth == 0 && self.gen_range(8) == 0 {
            68
          } else if depth <= 1 && self.gen_range(4) == 0 {
            17 + self.gen_range(8)
          } else {
            self.gen_range(6)
          };
          WireConfigValue::Array((0..len).map(|_| self.gen_wire_value(depth + 1, max_depth)).collect())
        }
        _ => {
          let len = if depth == 0 && self.gen_range(8) == 0 {
            68
          } else if depth <= 1 && self.gen_range(4) == 0 {
            17 + self.gen_range(8)
          } else {
            self.gen_range(6)
          };
          let mut entries = Vec::with_capacity(len);
          for idx in 0..len {
            let key = if self.gen_range(5) == 0 {
              // Exercise duplicate or empty keys.
              if self.gen_range(2) == 0 { String::new() } else { format!("dup_{}", idx % 3) }
            } else {
              format!("k_{idx}_{}", self.gen_string(6))
            };
            entries.push((key, self.gen_wire_value(depth + 1, max_depth)));
          }
          WireConfigValue::Object(entries)
        }
      }
    }
  }

  #[derive(Debug, PartialEq, Deserialize)]
  #[serde(untagged)]
  enum DiffVal {
    Null,
    Bool(bool),
    Int(i64),
    Float(f64),
    Str(String),
    List(Vec<DiffVal>),
    Map(BTreeMap<String, DiffVal>),
  }

  #[derive(Debug, PartialEq, Deserialize)]
  struct NestedLookupCfg {
    #[serde(default)]
    target: Option<DiffVal>,
    #[serde(default)]
    nested: Option<InnerLookup>,
  }

  #[derive(Debug, PartialEq, Deserialize)]
  struct InnerLookup {
    #[serde(default)]
    id: i64,
    #[serde(default)]
    tags: Vec<String>,
  }

  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  enum DecodeErrorCategory {
    DepthExceeded,
    NonFiniteFloat,
    TrailingBytes,
    PayloadTooLarge,
    Postcard,
    ConfigDecode,
  }

  fn classify_guest_err(err: &GuestError) -> DecodeErrorCategory {
    match err {
      GuestError::DepthExceeded { .. } => DecodeErrorCategory::DepthExceeded,
      GuestError::TrailingBytes { .. } => DecodeErrorCategory::TrailingBytes,
      GuestError::PayloadTooLarge { .. } => DecodeErrorCategory::PayloadTooLarge,
      GuestError::Postcard(_) => DecodeErrorCategory::Postcard,
      GuestError::ConfigDecode(msg) if msg.contains("non-finite") || msg.contains("NaN") || msg.contains("infinit") => DecodeErrorCategory::NonFiniteFloat,
      GuestError::ConfigDecode(_) | GuestError::Host(_) | GuestError::HandlerNotFound(_) => DecodeErrorCategory::ConfigDecode,
    }
  }

  fn classify_apply_err(err: &str) -> DecodeErrorCategory {
    assert!(err.starts_with("config decode failed: "), "unexpected apply_and_capture error prefix: {err}");
    if err.contains("nesting depth exceeds limit") {
      DecodeErrorCategory::DepthExceeded
    } else if err.contains("trailing bytes rejected") {
      DecodeErrorCategory::TrailingBytes
    } else if err.contains("payload size") && err.contains("exceeds limit") {
      DecodeErrorCategory::PayloadTooLarge
    } else if err.contains("postcard codec error:") {
      DecodeErrorCategory::Postcard
    } else if err.contains("non-finite") || err.contains("NaN") || err.contains("infinit") {
      DecodeErrorCategory::NonFiniteFloat
    } else {
      DecodeErrorCategory::ConfigDecode
    }
  }

  fn make_over_depth_tree(rng: &mut SplitMix64, depth: usize) -> WireConfigValue {
    let mut node = WireConfigValue::Int((rng.next_u64() & 0xFF) as i64);
    for level in 0..depth {
      node = if (level + (rng.next_u64() as usize)).is_multiple_of(2) { WireConfigValue::Array(vec![node]) } else { WireConfigValue::Object(vec![(format!("d{level}"), node)]) };
    }
    node
  }

  const SEEDS: [u64; 8] =
    [0xDEAD_BEEF_CAFE_BABE, 0x0123_4567_89AB_CDEF, 0xA5A5_5A5A_F0F0_0F0F, 0x0000_0000_0000_0007, 0xFFFF_FFFF_FFFF_FFFF, 0x1357_9BDF_2468_ACE0, 0x4242_4242_1337_1337, 0x8000_0000_0000_0001];

  for &seed in &SEEDS {
    let mut rng = SplitMix64(seed);
    for step in 0..64usize {
      let max_depth = 1 + rng.gen_range(5);
      let val = match step % 16 {
        // Inject over-depth trees exceeding MAX_CONFIG_DECODE_DEPTH.
        13 => {
          let extra = rng.gen_range(3);
          make_over_depth_tree(&mut rng, MAX_CONFIG_DECODE_DEPTH + 1 + extra)
        }
        // Inject non-finite floats (NaN, +inf, -inf) into the seeded loop.
        14 => {
          let bad = match rng.gen_range(3) {
            0 => f64::NAN,
            1 => f64::INFINITY,
            _ => f64::NEG_INFINITY,
          };
          if rng.gen_range(2) == 0 { WireConfigValue::Float(bad) } else { WireConfigValue::Object(vec![("bad_float".into(), WireConfigValue::Float(bad))]) }
        }
        _ => rng.gen_wire_value(0, max_depth),
      };
      let bytes = encode(&val).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step}: encode failed: {e}"));

      // 1. Full tree round-trip & structured error-category parity between WireConfigValue and FlatArena.
      let ref_res = decode_wire_config::<DiffVal>(&val);
      let flat_res = apply_and_capture::<DiffVal>(&bytes);
      match (ref_res, flat_res) {
        (Ok(expected), Ok(actual)) => {
          assert_ne!(step % 16, 13, "seed={seed:#018x} step={step}: over-depth tree must not succeed");
          assert_ne!(step % 16, 14, "seed={seed:#018x} step={step}: non-finite float must not succeed");
          assert_eq!(actual, expected, "seed={seed:#018x} step={step}: FlatArena DiffVal mismatch");
        }
        (Err(ref_err), Err(flat_err)) => {
          let ref_cat = classify_guest_err(&ref_err);
          let flat_cat = classify_apply_err(&flat_err);
          assert_eq!(ref_cat, flat_cat, "seed={seed:#018x} step={step}: error-category mismatch: ref={ref_cat:?} ({ref_err:?}) vs flat={flat_cat:?} ({flat_err:?})");
          if step % 16 == 13 {
            assert_eq!(ref_cat, DecodeErrorCategory::DepthExceeded, "seed={seed:#018x} step={step}: expected DepthExceeded");
          }
        }
        (r, f) => panic!("seed={seed:#018x} step={step}: Ok/Err mismatch: ref={r:?}, flat={f:?}"),
      }

      // 1b. When injecting a non-finite float, also verify typed f64 decoding yields NonFiniteFloat parity.
      if step % 16 == 14 && matches!(val, WireConfigValue::Float(_)) {
        let ref_err = decode_wire_config::<f64>(&val).unwrap_err();
        let flat_err = apply_and_capture::<f64>(&bytes).unwrap_err();
        assert_eq!(classify_guest_err(&ref_err), DecodeErrorCategory::NonFiniteFloat, "seed={seed:#018x} step={step}: ref non-finite float err={ref_err:?}");
        assert_eq!(classify_apply_err(&flat_err), DecodeErrorCategory::NonFiniteFloat, "seed={seed:#018x} step={step}: flat non-finite float err={flat_err:?}");
      }

      // 1c. Inject trailing bytes into the seeded loop and verify TrailingBytes error-category parity.
      if step % 16 == 15 {
        let mut trailing = bytes.clone();
        let extra = 1 + rng.gen_range(4);
        for _ in 0..extra {
          trailing.push((rng.next_u64() & 0xFF) as u8);
        }
        let ref_trailing = decode_bounded::<WireConfigValue>(&trailing, DEFAULT_MAX_WIRE_PAYLOAD_BYTES).unwrap_err();
        let flat_trailing = apply_and_capture::<DiffVal>(&trailing).unwrap_err();
        assert_eq!(classify_guest_err(&ref_trailing), DecodeErrorCategory::TrailingBytes, "seed={seed:#018x} step={step}: ref trailing err={ref_trailing:?}");
        assert_eq!(classify_apply_err(&flat_trailing), DecodeErrorCategory::TrailingBytes, "seed={seed:#018x} step={step}: flat trailing err={flat_trailing:?}");
      }

      // 2. Nested struct lookup parity (with extra sibling keys ignored and partial fields defaulted).
      let id_val = (rng.next_u64() as i64) % 10_000;
      let tags: Vec<WireConfigValue> = (0..rng.gen_range(5)).map(|_| WireConfigValue::String(rng.gen_string(8))).collect();
      let wrapped = WireConfigValue::Object(vec![
        ("extra_before".into(), val.clone()),
        ("target".into(), val),
        (
          "nested".into(),
          WireConfigValue::Object(vec![
            ("id".into(), WireConfigValue::Int(id_val)),
            ("tags".into(), WireConfigValue::Array(tags)),
            ("ignored_inner".into(), WireConfigValue::Array(vec![WireConfigValue::Null, WireConfigValue::Bool(true)])),
          ]),
        ),
        ("extra_after".into(), WireConfigValue::String(rng.gen_string(12))),
      ]);
      let wrapped_bytes = encode(&wrapped).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step}: encode wrapped failed: {e}"));
      let ref_lookup = decode_wire_config::<NestedLookupCfg>(&wrapped);
      let flat_lookup = apply_and_capture::<NestedLookupCfg>(&wrapped_bytes);
      match (ref_lookup, flat_lookup) {
        (Ok(expected), Ok(actual)) => {
          assert_eq!(actual, expected, "seed={seed:#018x} step={step}: FlatArena nested lookup mismatch");
        }
        (Err(ref_err), Err(flat_err)) => {
          let ref_cat = classify_guest_err(&ref_err);
          let flat_cat = classify_apply_err(&flat_err);
          assert_eq!(ref_cat, flat_cat, "seed={seed:#018x} step={step}: nested lookup error-category mismatch: ref={ref_cat:?} ({ref_err:?}) vs flat={flat_cat:?} ({flat_err:?})");
        }
        (r, f) => panic!("seed={seed:#018x} step={step}: nested lookup Ok/Err mismatch: ref={r:?}, flat={f:?}"),
      }
    }
  }
}
