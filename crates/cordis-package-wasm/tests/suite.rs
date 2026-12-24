#![forbid(unsafe_code)]
#![recursion_limit = "256"]

#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
#[path = "suite/common.rs"]
mod common;

#[cfg(feature = "host")]
#[path = "suite/abi_and_signatures.rs"]
mod abi_and_signatures;
#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
#[path = "suite/byte_bus_e2e.rs"]
mod byte_bus_e2e;
#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
#[path = "suite/fault_isolation.rs"]
mod fault_isolation;
#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
#[path = "suite/host_and_runtime.rs"]
mod host_and_runtime;
#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
#[path = "suite/loader_and_cache.rs"]
mod loader_and_cache;
#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
#[path = "suite/manifest_and_profiles.rs"]
mod manifest_and_profiles;
#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
#[path = "suite/security_hardening.rs"]
mod security_hardening;

mod wire_roundtrips {
  use std::collections::BTreeMap;

  use cordis_package_wasm::wire::codec::{DEFAULT_MAX_WIRE_DEPTH, DEFAULT_MAX_WIRE_PAYLOAD_BYTES, GuestError, decode, decode_bounded, decode_bounded_with_depth, encode, encode_bounded};
  use cordis_package_wasm::wire::config::{
    ConfigFieldSchema, ConfigFieldType, ConfigSchema, WasmConfigEntry, WasmConfigField, WasmConfigValue, WireConfigValue, config_entry_str, decode_config_entries,
  };
  use cordis_package_wasm::wire::fs::{DirEntry, EntryType, ReadDirResponse, ReadFileRequest, ReadFileResponse, Stats, WatchEvent, WatchEventKind, WriteFileRequest};
  use cordis_package_wasm::wire::services::env::{EnvGetRequest, EnvGetResponse};
  use cordis_package_wasm::wire::services::http::{HttpRequest, HttpResponse};
  use cordis_package_wasm::wire::services::kv::{KvIncrementRequest, KvSetWithTtlRequest};
  use cordis_package_wasm::wire::services::logger::{HostLogLevel, LogEntry, LogLevel};
  use cordis_package_wasm::wire::services::server::{HttpRequestEnvelope, HttpResponseEnvelope};
  use cordis_package_wasm::wire::services::ssr::{DEFAULT_MAX_JSON_DEPTH, FragmentBody, FragmentRequest, FragmentResponse, HeadElement, HtmlNode, TemplateValue};
  use cordis_package_wasm::wire::services::timer::{ConflictPolicy, NamedTimerKind, ScheduleNamedTimerRequest};
  use cordis_package_wasm::wire::services::{SERVICE_ENV, SERVICE_FS, SERVICE_HTTP, SERVICE_KV, SERVICE_LOGGER, SERVICE_SERVER, SERVICE_SSR, SERVICE_TIMER, SERVICE_VARIABLES};

  #[test]
  fn wire_codec_enforces_bounds_and_rejects_trailing_bytes() {
    let payload = vec![0xABu8; 32];
    let bytes = encode_bounded(&payload, 64).unwrap();
    assert_eq!(decode_bounded::<Vec<u8>>(&bytes, 64).unwrap(), payload);

    assert!(matches!(encode_bounded(&payload, 8), Err(GuestError::PayloadTooLarge { limit: 8, .. })));
    assert!(matches!(decode_bounded::<Vec<u8>>(&bytes, 8), Err(GuestError::PayloadTooLarge { limit: 8, .. })));

    let mut with_trailing = bytes;
    with_trailing.push(0x00);
    assert_eq!(decode::<Vec<u8>>(&with_trailing), Err(GuestError::TrailingBytes { remaining: 1 }));
  }

  #[test]
  fn wire_config_schema_and_values_round_trip() {
    assert_eq!(ConfigFieldType::parse("str"), Some(ConfigFieldType::String));
    assert_eq!(ConfigFieldType::parse("integer"), Some(ConfigFieldType::Int));
    assert_eq!(ConfigFieldType::parse("f64"), Some(ConfigFieldType::Float));
    assert_eq!(ConfigFieldType::parse("num"), Some(ConfigFieldType::Number));
    assert_eq!(ConfigFieldType::parse("boolean"), Some(ConfigFieldType::Bool));
    assert_eq!(ConfigFieldType::parse("list"), Some(ConfigFieldType::Array));
    assert_eq!(ConfigFieldType::parse("map"), Some(ConfigFieldType::Object));
    assert_eq!(ConfigFieldType::parse("any"), Some(ConfigFieldType::Any));
    assert_eq!(ConfigFieldType::parse("unknown"), None);
    assert_eq!(ConfigFieldType::Number.as_str(), "number");

    let mut schema = ConfigSchema::new().with_strict(true).with_field("endpoint", ConfigFieldType::String, true);
    schema.fields.insert("api_key".to_owned(), ConfigFieldSchema::required(ConfigFieldType::String).with_secret(true).with_default(WireConfigValue::String("dev-key".to_owned())));
    schema.fields.insert(
      "nested".to_owned(),
      ConfigFieldSchema::optional(ConfigFieldType::Object).with_default(WireConfigValue::Object(vec![
        ("retries".to_owned(), WireConfigValue::Int(3)),
        ("ratio".to_owned(), WireConfigValue::Float(0.25)),
        ("tags".to_owned(), WireConfigValue::Array(vec![WireConfigValue::Bool(true), WireConfigValue::Null])),
      ])),
    );

    let encoded = encode(&schema).unwrap();
    let decoded: ConfigSchema = decode(&encoded).unwrap();
    assert_eq!(decoded, schema);
    assert!(decoded.fields["api_key"].secret);
    assert_eq!(decoded.fields["api_key"].default, Some(WireConfigValue::String("dev-key".to_owned())));
  }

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
    #[cfg(feature = "host")]
    {
      let host_lvl: cordis_package_wasm::WasmLogLevel = HostLogLevel::Info;
      assert_eq!(host_lvl, HostLogLevel::Info);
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
  fn wire_codec_decode_bounded_enforces_depth_size_and_trailing_limits() {
    fn nested_wire_value(depth: usize) -> WireConfigValue {
      let mut val = WireConfigValue::Int(42);
      for _ in 0..depth {
        val = WireConfigValue::Array(vec![val]);
      }
      val
    }

    // Shallow nesting succeeds within explicit depth limit.
    let shallow = nested_wire_value(2);
    let shallow_bytes = encode_bounded(&shallow, 256).unwrap();
    assert_eq!(decode_bounded_with_depth::<WireConfigValue>(&shallow_bytes, 256, 16).unwrap(), shallow);

    // Exceeding explicit depth limit returns GuestError::DepthExceeded.
    let too_deep = nested_wire_value(8);
    let too_deep_bytes = encode_bounded(&too_deep, 1024).unwrap();
    assert_eq!(decode_bounded_with_depth::<WireConfigValue>(&too_deep_bytes, 1024, 4), Err(GuestError::DepthExceeded { max: 4 }));

    // Exceeding default depth limit returns GuestError::DepthExceeded with DEFAULT_MAX_WIRE_DEPTH.
    let default_overflow = nested_wire_value(DEFAULT_MAX_WIRE_DEPTH + 4);
    let default_overflow_bytes = encode(&default_overflow).unwrap();
    assert_eq!(decode_bounded::<WireConfigValue>(&default_overflow_bytes, DEFAULT_MAX_WIRE_PAYLOAD_BYTES), Err(GuestError::DepthExceeded { max: DEFAULT_MAX_WIRE_DEPTH }));

    // Size limit takes precedence before deserialization.
    assert_eq!(decode_bounded::<WireConfigValue>(&shallow_bytes, 2), Err(GuestError::PayloadTooLarge { size: shallow_bytes.len(), limit: 2 }));

    // Trailing bytes rejected.
    let mut with_trailing = shallow_bytes;
    with_trailing.extend_from_slice(&[0xDE, 0xAD]);
    assert_eq!(decode_bounded::<WireConfigValue>(&with_trailing, 256), Err(GuestError::TrailingBytes { remaining: 2 }));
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
    let entries =
      vec![WasmConfigEntry { key: "nested".to_owned(), value: WasmConfigValue::Object(vec![WasmConfigField { key: "flag".to_owned(), node: 0 }]), nodes: vec![WasmConfigValue::Bool(true)] }];
    let encoded = encode(&entries).unwrap();
    let decoded: Vec<WasmConfigEntry> = decode(&encoded).unwrap();
    assert_eq!(decoded, entries);

    let map: BTreeMap<String, BTreeMap<String, bool>> = decode_config_entries(&decoded).unwrap();
    assert!(map["nested"]["flag"]);
  }

  #[test]
  fn decode_config_entries_covers_enum_option_newtype_and_exact_depth_limit() {
    use cordis_package_wasm::wire::config::MAX_CONFIG_DECODE_DEPTH;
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

    // Top-level Option<T> and newtype struct.
    assert_eq!(decode_config_entries::<Option<BTreeMap<String, i64>>>(&[]).unwrap(), None);
    let one = [WasmConfigEntry { key: "a".to_owned(), value: WasmConfigValue::Int(1), nodes: Vec::new() }];
    assert_eq!(decode_config_entries::<Option<BTreeMap<String, i64>>>(&one).unwrap(), Some(BTreeMap::from([("a".to_owned(), 1)])));
    assert_eq!(decode_config_entries::<TopNewtype>(&one).unwrap(), TopNewtype(BTreeMap::from([("a".to_owned(), 1)])));

    // Malformed enum encodings return GuestError::ConfigDecode.
    #[derive(Debug, Deserialize)]
    struct EnumHolder {
      #[allow(dead_code)]
      mode: Mode,
    }
    let bad_enum_cases = [
      // Scalar non-string
      WasmConfigEntry { key: "mode".to_owned(), value: WasmConfigValue::Int(5), nodes: Vec::new() },
      // Empty object
      WasmConfigEntry { key: "mode".to_owned(), value: WasmConfigValue::Object(Vec::new()), nodes: Vec::new() },
      // Multi-key object
      WasmConfigEntry {
        key: "mode".to_owned(),
        value: WasmConfigValue::Object(vec![WasmConfigField { key: "Unit".to_owned(), node: 0 }, WasmConfigField { key: "Newtype".to_owned(), node: 1 }]),
        nodes: vec![WasmConfigValue::Null, WasmConfigValue::Int(1)],
      },
      // Unit variant with non-null payload
      WasmConfigEntry { key: "mode".to_owned(), value: WasmConfigValue::Object(vec![WasmConfigField { key: "Unit".to_owned(), node: 0 }]), nodes: vec![WasmConfigValue::Int(1)] },
      // Out-of-bounds node index
      WasmConfigEntry { key: "mode".to_owned(), value: WasmConfigValue::Object(vec![WasmConfigField { key: "Newtype".to_owned(), node: 9 }]), nodes: Vec::new() },
    ];
    for case in bad_enum_cases {
      assert!(matches!(decode_config_entries::<EnumHolder>(&[case]), Err(GuestError::ConfigDecode(_))));
    }

    // Exact MAX_CONFIG_DECODE_DEPTH (32) succeeds; MAX_CONFIG_DECODE_DEPTH + 1 (33) fails with ConfigDecode.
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

  #[cfg(feature = "host")]
  #[test]
  fn abi_decode_postcard_enforces_size_and_depth_bounds() {
    use cordis_package_wasm::{WasmHostError, decode_postcard};

    let oversized = vec![0u8; 4 * 1024 * 1024 + 1];
    assert!(matches!(decode_postcard::<Vec<u8>>(&oversized), Err(WasmHostError::PayloadTooLarge { .. })));

    let mut deep = WireConfigValue::Null;
    for _ in 0..140 {
      deep = WireConfigValue::Array(vec![deep]);
    }
    let deep_bytes = encode(&deep).unwrap();
    assert!(matches!(decode_postcard::<WireConfigValue>(&deep_bytes), Err(WasmHostError::Postcard(postcard::Error::DeserializeBadEncoding))));
  }
}

#[cfg(all(feature = "host", not(target_arch = "wasm32")))]
mod doc_sync {
  use std::fs;
  use std::path::Path;

  use cordis_package_wasm::{WasmPluginLoader, WasmWasiPolicy, WasmWasiStdioMode};

  fn normalize_wit_lines(src: &str) -> Vec<&str> {
    src.lines().map(str::trim).filter(|line| !line.is_empty() && !line.starts_with("//")).collect()
  }

  fn extract_wit_block(markdown: &str) -> String {
    let mut lines = markdown.lines();
    assert!(lines.any(|line| line.trim() == "```wit"), "missing ```wit code block in guide");
    lines.take_while(|line| line.trim() != "```").collect::<Vec<_>>().join("\n")
  }

  fn parse_cargo_features(cargo_toml: &str) -> (String, Vec<String>) {
    let mut in_features = false;
    let mut default_line = String::new();
    let mut features = Vec::new();
    for raw in cargo_toml.lines() {
      let line = raw.trim();
      if line.starts_with('[') {
        in_features = line == "[features]";
        continue;
      }
      if !in_features || line.is_empty() || line.starts_with('#') {
        continue;
      }
      if let Some((key, _)) = line.split_once('=') {
        let key = key.trim();
        if key == "default" {
          default_line = line.to_owned();
        } else {
          features.push(key.to_owned());
        }
      }
    }
    (default_line, features)
  }

  #[test]
  fn wasm_docs_stay_synced_with_live_wit_policy_and_features() {
    let crate_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let workspace_root = crate_dir.join("../..");

    let wit = fs::read_to_string(crate_dir.join("wit/plugin.wit")).expect("read wit/plugin.wit");
    let cargo_toml = fs::read_to_string(crate_dir.join("Cargo.toml")).expect("read Cargo.toml");
    let readme = fs::read_to_string(crate_dir.join("README.md")).expect("read crate README.md");
    let guide = fs::read_to_string(workspace_root.join("docs/guide/advanced/rust-wasm-plugins.md")).expect("read rust-wasm-plugins.md");

    // 1. WIT code block in the guide matches canonical wit/plugin.wit signatures.
    let guide_wit = extract_wit_block(&guide);
    assert_eq!(normalize_wit_lines(&guide_wit), normalize_wit_lines(&wit), "WIT code block in docs/guide/advanced/rust-wasm-plugins.md drifted from wit/plugin.wit");

    // 2. WasmPluginLoader defaults to WasmWasiPolicy::bounded_logger(), with new() for dropping stdio.
    let loader = WasmPluginLoader::with_defaults().expect("create default WasmPluginLoader");
    let bounded = WasmWasiPolicy::bounded_logger();
    let drop_stdio = WasmWasiPolicy::new();
    let active = loader.wasi_policy();
    assert_eq!(active.stdio_mode, bounded.stdio_mode);
    assert_eq!(bounded.stdio_mode, WasmWasiStdioMode::BoundedLogger);
    assert!(active.effective_allow_stdout() && active.effective_allow_stderr());
    assert!(active.env.is_empty() && active.args.is_empty());
    assert!(!active.allow_wall_clock && !active.allow_monotonic_clock);
    assert_eq!(drop_stdio.stdio_mode, WasmWasiStdioMode::Drop);
    assert!(!drop_stdio.effective_allow_stdout() && !drop_stdio.effective_allow_stderr());
    assert!(guide.contains("WasmWasiPolicy::bounded_logger()"), "guide must document WasmWasiPolicy::bounded_logger()");
    assert!(guide.contains("WasmWasiPolicy::new()"), "guide must document WasmWasiPolicy::new()");

    // 3. Crate README matches live WIT package version, interfaces, and Cargo.toml features.
    let wit_pkg = wit.lines().map(str::trim).find_map(|line| line.strip_prefix("package ").and_then(|rest| rest.strip_suffix(';'))).expect("package header in wit/plugin.wit");
    assert!(readme.contains(wit_pkg), "README.md must reference live WIT package {wit_pkg}");
    assert!(readme.contains("`host`") && readme.contains("`guest`"), "README.md must document host and guest interfaces");

    let (default_feature_line, features) = parse_cargo_features(&cargo_toml);
    assert!(!features.is_empty(), "expected at least one Cargo feature in Cargo.toml");
    assert!(readme.contains(&default_feature_line), "README.md must document live default feature set `{default_feature_line}`");
    for feature in &features {
      assert!(readme.contains(&format!("`{feature}`")), "README.md must document Cargo feature `{feature}`");
    }

    // 4. Removed / nonexistent symbols must not reappear in docs.
    for forbidden in ["WasmWasiPolicy::Minimal", "TestHarness", "cordis:plugin@0.1.0", "feature = \"ntex\""] {
      assert!(!guide.contains(forbidden), "docs/guide/advanced/rust-wasm-plugins.md contains removed token `{forbidden}`");
      assert!(!readme.contains(forbidden), "crates/cordis-package-wasm/README.md contains removed token `{forbidden}`");
    }
  }
}
