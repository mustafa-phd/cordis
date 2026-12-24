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
  let entries = vec![WasmConfigEntry { key: "nested".to_owned(), value: WasmConfigValue::Object(vec![WasmConfigField { key: "flag".to_owned(), node: 0 }]), nodes: vec![WasmConfigValue::Bool(true)] }];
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
