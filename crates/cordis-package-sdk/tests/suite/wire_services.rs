use std::collections::BTreeMap;

use cordis_package_sdk::codec::{DEFAULT_MAX_WIRE_PAYLOAD_BYTES, GuestError, decode, encode};
use cordis_package_sdk::config::{MAX_CONFIG_DECODE_DEPTH, WasmConfigEntry, WasmConfigField, WasmConfigValue, config_entry_str, decode_config_entries};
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
fn wire_config_entries_round_trip_and_deserialize() {
  let entries = vec![WasmConfigEntry { key: "nested".to_owned(), value: WasmConfigValue::Object(vec![WasmConfigField { key: "flag".to_owned(), node: 0 }]), nodes: vec![WasmConfigValue::Bool(true)] }];
  let encoded = encode(&entries).unwrap();
  let decoded: Vec<WasmConfigEntry> = decode(&encoded).unwrap();
  assert_eq!(decoded, entries);

  let map: BTreeMap<String, BTreeMap<String, bool>> = decode_config_entries(&decoded).unwrap();
  assert!(map["nested"]["flag"]);
}

#[test]
fn decode_config_entries_covers_enum_option_newtype_and_exact_depth_limit() {
  use serde::Deserialize;

  #[derive(Debug, PartialEq, Eq, Deserialize)]
  enum Mode {
    Unit,
    Newtype(i64),
    Tuple(String, bool),
    Struct { x: i64, y: String },
  }

  #[derive(Debug, PartialEq, Eq, Deserialize)]
  struct WrappedStr(String);

  #[derive(Debug, PartialEq, Eq, Deserialize)]
  struct TopConfig {
    mode_unit_str: Mode,
    mode_unit_obj: Mode,
    mode_newtype: Mode,
    mode_tuple: Mode,
    mode_struct: Mode,
    opt_none: Option<i64>,
    opt_some: Option<i64>,
    wrapped: WrappedStr,
  }

  #[derive(Debug, PartialEq, Eq, Deserialize)]
  struct TopNewtype(BTreeMap<String, i64>);

  let entries = vec![
    WasmConfigEntry { key: "mode_unit_str".to_owned(), value: WasmConfigValue::String("Unit".to_owned()), nodes: Vec::new() },
    WasmConfigEntry { key: "mode_unit_obj".to_owned(), value: WasmConfigValue::Object(vec![WasmConfigField { key: "Unit".to_owned(), node: 0 }]), nodes: vec![WasmConfigValue::Null] },
    WasmConfigEntry { key: "mode_newtype".to_owned(), value: WasmConfigValue::Object(vec![WasmConfigField { key: "Newtype".to_owned(), node: 0 }]), nodes: vec![WasmConfigValue::Int(42)] },
    WasmConfigEntry {
      key: "mode_tuple".to_owned(),
      value: WasmConfigValue::Object(vec![WasmConfigField { key: "Tuple".to_owned(), node: 0 }]),
      nodes: vec![WasmConfigValue::Array(vec![1, 2]), WasmConfigValue::String("ok".to_owned()), WasmConfigValue::Bool(true)],
    },
    WasmConfigEntry {
      key: "mode_struct".to_owned(),
      value: WasmConfigValue::Object(vec![WasmConfigField { key: "Struct".to_owned(), node: 0 }]),
      nodes: vec![
        WasmConfigValue::Object(vec![WasmConfigField { key: "x".to_owned(), node: 1 }, WasmConfigField { key: "y".to_owned(), node: 2 }]),
        WasmConfigValue::Int(7),
        WasmConfigValue::String("hi".to_owned()),
      ],
    },
    WasmConfigEntry { key: "opt_none".to_owned(), value: WasmConfigValue::Null, nodes: Vec::new() },
    WasmConfigEntry { key: "opt_some".to_owned(), value: WasmConfigValue::Int(99), nodes: Vec::new() },
    WasmConfigEntry { key: "wrapped".to_owned(), value: WasmConfigValue::String("inner".to_owned()), nodes: Vec::new() },
  ];

  let cfg: TopConfig = decode_config_entries(&entries).expect("decode full config");
  assert_eq!(
    cfg,
    TopConfig {
      mode_unit_str: Mode::Unit,
      mode_unit_obj: Mode::Unit,
      mode_newtype: Mode::Newtype(42),
      mode_tuple: Mode::Tuple("ok".to_owned(), true),
      mode_struct: Mode::Struct { x: 7, y: "hi".to_owned() },
      opt_none: None,
      opt_some: Some(99),
      wrapped: WrappedStr("inner".to_owned()),
    }
  );

  assert_eq!(decode_config_entries::<Option<BTreeMap<String, i64>>>(&[]).unwrap(), None);
  let one = [WasmConfigEntry { key: "a".to_owned(), value: WasmConfigValue::Int(1), nodes: Vec::new() }];
  assert_eq!(decode_config_entries::<Option<BTreeMap<String, i64>>>(&one).unwrap(), Some(BTreeMap::from([("a".to_owned(), 1)])));
  assert_eq!(decode_config_entries::<TopNewtype>(&one).unwrap(), TopNewtype(BTreeMap::from([("a".to_owned(), 1)])));

  #[derive(Debug, Deserialize)]
  struct EnumHolder {
    #[allow(dead_code)]
    mode: Mode,
  }
  let bad_enum_cases = [
    WasmConfigEntry { key: "mode".to_owned(), value: WasmConfigValue::Int(5), nodes: Vec::new() },
    WasmConfigEntry { key: "mode".to_owned(), value: WasmConfigValue::Object(Vec::new()), nodes: Vec::new() },
    WasmConfigEntry {
      key: "mode".to_owned(),
      value: WasmConfigValue::Object(vec![WasmConfigField { key: "Unit".to_owned(), node: 0 }, WasmConfigField { key: "Newtype".to_owned(), node: 1 }]),
      nodes: vec![WasmConfigValue::Null, WasmConfigValue::Int(1)],
    },
    WasmConfigEntry { key: "mode".to_owned(), value: WasmConfigValue::Object(vec![WasmConfigField { key: "Unit".to_owned(), node: 0 }]), nodes: vec![WasmConfigValue::Int(1)] },
    WasmConfigEntry { key: "mode".to_owned(), value: WasmConfigValue::Object(vec![WasmConfigField { key: "Newtype".to_owned(), node: 9 }]), nodes: Vec::new() },
  ];
  for case in bad_enum_cases {
    assert!(matches!(decode_config_entries::<EnumHolder>(&[case]), Err(GuestError::ConfigDecode(_))));
  }

  #[derive(Debug, PartialEq, Eq, Deserialize)]
  #[serde(untagged)]
  enum Nest {
    Leaf(i64),
    Arr(Vec<Nest>),
  }
  let make_nested_entry = |depth: usize| -> WasmConfigEntry {
    assert!(depth >= 1);
    let mut nodes = Vec::with_capacity(depth);
    for i in 0..(depth - 1) {
      nodes.push(WasmConfigValue::Array(vec![(i + 1) as u32]));
    }
    nodes.push(WasmConfigValue::Int(7));
    WasmConfigEntry { key: "nest".to_owned(), value: WasmConfigValue::Array(vec![0]), nodes }
  };

  let at_limit = [make_nested_entry(MAX_CONFIG_DECODE_DEPTH)];
  let ok_map: BTreeMap<String, Nest> = decode_config_entries(&at_limit).expect("exact MAX_CONFIG_DECODE_DEPTH must succeed");
  assert!(ok_map.contains_key("nest"));

  let over_limit = [make_nested_entry(MAX_CONFIG_DECODE_DEPTH + 1)];
  assert!(matches!(decode_config_entries::<BTreeMap<String, Nest>>(&over_limit), Err(GuestError::ConfigDecode(_))));
}

#[test]
fn decode_config_entries_rejects_exponential_diamond_dag_and_cycles_in_linear_time() {
  use serde::Deserialize;

  #[derive(Debug, PartialEq, Eq, Deserialize)]
  #[serde(untagged)]
  enum TreeVal {
    Leaf(i64),
    Arr(Vec<TreeVal>),
    Obj(BTreeMap<String, TreeVal>),
  }

  // 32-level binary diamond DAG: would expand to 2^32 (~4.29B) nodes without a visited-node bitset.
  const DAG_LEVELS: usize = 32;
  let mut dag_nodes = Vec::with_capacity(DAG_LEVELS);
  for i in 0..(DAG_LEVELS - 1) {
    let next = (i + 1) as u32;
    dag_nodes.push(WasmConfigValue::Array(vec![next, next]));
  }
  dag_nodes.push(WasmConfigValue::Int(1));
  let diamond_dag = [WasmConfigEntry { key: "bomb".to_owned(), value: WasmConfigValue::Array(vec![0, 0]), nodes: dag_nodes }];
  let err = decode_config_entries::<BTreeMap<String, TreeVal>>(&diamond_dag).unwrap_err();
  assert!(matches!(err, GuestError::ConfigDecode(ref msg) if msg.contains("already visited")), "expected visited-node rejection for diamond DAG, got {err:?}");

  // Object diamond DAG (two fields aliasing the same child node index >= 64 to exercise multi-word bitset).
  let mut wide_nodes: Vec<WasmConfigValue> = (0..69).map(WasmConfigValue::Int).collect();
  wide_nodes.push(WasmConfigValue::Object(vec![WasmConfigField { key: "a".to_owned(), node: 68 }, WasmConfigField { key: "b".to_owned(), node: 68 }]));
  let obj_dag = [WasmConfigEntry { key: "wide".to_owned(), value: WasmConfigValue::Array(vec![69]), nodes: wide_nodes }];
  let err = decode_config_entries::<BTreeMap<String, TreeVal>>(&obj_dag).unwrap_err();
  assert!(matches!(err, GuestError::ConfigDecode(ref msg) if msg.contains("already visited")), "expected visited-node rejection for aliased object field, got {err:?}");

  // Cyclic object reference (node 0 -> node 1 -> node 0).
  let cyclic_obj = [WasmConfigEntry {
    key: "cycle".to_owned(),
    value: WasmConfigValue::Object(vec![WasmConfigField { key: "start".to_owned(), node: 0 }]),
    nodes: vec![WasmConfigValue::Object(vec![WasmConfigField { key: "next".to_owned(), node: 1 }]), WasmConfigValue::Object(vec![WasmConfigField { key: "back".to_owned(), node: 0 }])],
  }];
  let err = decode_config_entries::<BTreeMap<String, TreeVal>>(&cyclic_obj).unwrap_err();
  assert!(matches!(err, GuestError::ConfigDecode(ref msg) if msg.contains("already visited")), "expected visited-node rejection for cyclic object, got {err:?}");

  // Separate entries each have their own node pool and visited bitset, so both may use node index 0.
  let two_entries = [
    WasmConfigEntry { key: "first".to_owned(), value: WasmConfigValue::Array(vec![0]), nodes: vec![WasmConfigValue::Int(10)] },
    WasmConfigEntry { key: "second".to_owned(), value: WasmConfigValue::Array(vec![0]), nodes: vec![WasmConfigValue::Int(20)] },
  ];
  let decoded: BTreeMap<String, Vec<i64>> = decode_config_entries(&two_entries).expect("independent entries must not share visited bitsets");
  assert_eq!(decoded["first"], vec![10]);
  assert_eq!(decoded["second"], vec![20]);
}
