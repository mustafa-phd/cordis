#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::sync::Arc;

use cordis_logger::{
  Bindings, LogValue, LoggerLevel, LoggerType, MAX_LOG_ARGS, MAX_LOG_ARRAY_LEN, MAX_LOG_BINDINGS, MAX_LOG_KEY_BYTES, MAX_LOG_OBJECT_ENTRIES, MAX_LOG_STRING_BYTES, MAX_LOG_TOTAL_BYTES,
  MAX_LOG_VALUE_DEPTH, MAX_SPAN_CHAIN_DEPTH, MAX_SPAN_NAME_BYTES, Message,
};
use serde::Serialize;

#[derive(Serialize)]
struct RawMessageWireMap {
  sn: u64,
  ts: u64,
  name: String,
  #[serde(rename = "type")]
  kind: LoggerType,
  level: u8,
  args: Vec<LogValue>,
  bindings: BTreeMap<String, LogValue>,
  trace_id: Option<[u8; 16]>,
  span_id: Option<[u8; 8]>,
  trace_flags: u8,
  span_name: Option<String>,
  span_names: Option<Vec<String>>,
}

fn base_wire_map() -> RawMessageWireMap {
  RawMessageWireMap {
    sn: 1,
    ts: 1_700_000_000_000,
    name: "svc:test".into(),
    kind: LoggerType::Info,
    level: LoggerLevel::Info.as_u8(),
    args: Vec::new(),
    bindings: BTreeMap::new(),
    trace_id: None,
    span_id: None,
    trace_flags: 0,
    span_name: None,
    span_names: None,
  }
}

fn make_nested_array(depth: usize) -> LogValue {
  let mut v = LogValue::Int(1);
  for _ in 0..depth {
    v = LogValue::Array(vec![v]);
  }
  v
}

fn make_nested_object(depth: usize) -> LogValue {
  let mut v = LogValue::Int(1);
  for _ in 0..depth {
    v = LogValue::Object(BTreeMap::from([("k".into(), v)]));
  }
  v
}

#[test]
fn log_value_postcard_and_json_limits() {
  // Depth boundary: MAX_LOG_VALUE_DEPTH accepted, +1 rejected.
  let ok_arr = make_nested_array(MAX_LOG_VALUE_DEPTH);
  let bad_arr = make_nested_array(MAX_LOG_VALUE_DEPTH + 1);
  let ok_obj = make_nested_object(MAX_LOG_VALUE_DEPTH);
  let bad_obj = make_nested_object(MAX_LOG_VALUE_DEPTH + 1);

  assert_eq!(postcard::from_bytes::<LogValue>(&postcard::to_allocvec(&ok_arr).unwrap()).unwrap(), ok_arr);
  assert!(postcard::from_bytes::<LogValue>(&postcard::to_allocvec(&bad_arr).unwrap()).is_err());
  assert_eq!(postcard::from_bytes::<LogValue>(&postcard::to_allocvec(&ok_obj).unwrap()).unwrap(), ok_obj);
  assert!(postcard::from_bytes::<LogValue>(&postcard::to_allocvec(&bad_obj).unwrap()).is_err());

  // String length boundary.
  let ok_str = LogValue::String("a".repeat(MAX_LOG_STRING_BYTES));
  let bad_str = LogValue::String("a".repeat(MAX_LOG_STRING_BYTES + 1));
  assert_eq!(postcard::from_bytes::<LogValue>(&postcard::to_allocvec(&ok_str).unwrap()).unwrap(), ok_str);
  assert!(postcard::from_bytes::<LogValue>(&postcard::to_allocvec(&bad_str).unwrap()).is_err());

  // Array length boundary.
  let ok_vec = LogValue::Array((0..MAX_LOG_ARRAY_LEN).map(|i| LogValue::Uint(i as u64)).collect());
  let bad_vec = LogValue::Array((0..=MAX_LOG_ARRAY_LEN).map(|i| LogValue::Uint(i as u64)).collect());
  assert_eq!(postcard::from_bytes::<LogValue>(&postcard::to_allocvec(&ok_vec).unwrap()).unwrap(), ok_vec);
  assert!(postcard::from_bytes::<LogValue>(&postcard::to_allocvec(&bad_vec).unwrap()).is_err());

  // Object entry count and key length boundaries.
  let ok_map = LogValue::Object((0..MAX_LOG_OBJECT_ENTRIES).map(|i| (format!("k{i:02}"), LogValue::Uint(i as u64))).collect());
  let bad_map = LogValue::Object((0..=MAX_LOG_OBJECT_ENTRIES).map(|i| (format!("k{i:02}"), LogValue::Uint(i as u64))).collect());
  assert_eq!(postcard::from_bytes::<LogValue>(&postcard::to_allocvec(&ok_map).unwrap()).unwrap(), ok_map);
  assert!(postcard::from_bytes::<LogValue>(&postcard::to_allocvec(&bad_map).unwrap()).is_err());

  let ok_key = LogValue::Object(BTreeMap::from([("k".repeat(MAX_LOG_KEY_BYTES), LogValue::Null)]));
  let bad_key = LogValue::Object(BTreeMap::from([("k".repeat(MAX_LOG_KEY_BYTES + 1), LogValue::Null)]));
  assert_eq!(postcard::from_bytes::<LogValue>(&postcard::to_allocvec(&ok_key).unwrap()).unwrap(), ok_key);
  assert!(postcard::from_bytes::<LogValue>(&postcard::to_allocvec(&bad_key).unwrap()).is_err());

  // Cumulative total byte budget: 5 x 14 KiB strings exceed 64 KiB MAX_LOG_TOTAL_BYTES.
  let over_budget = LogValue::Array((0..5).map(|_| LogValue::String("x".repeat(14 * 1024))).collect());
  assert!(postcard::from_bytes::<LogValue>(&postcard::to_allocvec(&over_budget).unwrap()).is_err());

  #[cfg(feature = "json")]
  {
    assert_eq!(serde_json::from_str::<LogValue>(&serde_json::to_string(&ok_arr).unwrap()).unwrap(), ok_arr);
    assert!(serde_json::from_str::<LogValue>(&serde_json::to_string(&bad_arr).unwrap()).is_err());
    assert_eq!(serde_json::from_str::<LogValue>(&serde_json::to_string(&ok_obj).unwrap()).unwrap(), ok_obj);
    assert!(serde_json::from_str::<LogValue>(&serde_json::to_string(&bad_obj).unwrap()).is_err());
    assert_eq!(serde_json::from_str::<LogValue>(&serde_json::to_string(&ok_str).unwrap()).unwrap(), ok_str);
    assert!(serde_json::from_str::<LogValue>(&serde_json::to_string(&bad_str).unwrap()).is_err());
    assert_eq!(serde_json::from_str::<LogValue>(&serde_json::to_string(&ok_vec).unwrap()).unwrap(), ok_vec);
    assert!(serde_json::from_str::<LogValue>(&serde_json::to_string(&bad_vec).unwrap()).is_err());
    assert_eq!(serde_json::from_str::<LogValue>(&serde_json::to_string(&ok_map).unwrap()).unwrap(), ok_map);
    assert!(serde_json::from_str::<LogValue>(&serde_json::to_string(&bad_map).unwrap()).is_err());
    assert_eq!(serde_json::from_str::<LogValue>(&serde_json::to_string(&ok_key).unwrap()).unwrap(), ok_key);
    assert!(serde_json::from_str::<LogValue>(&serde_json::to_string(&bad_key).unwrap()).is_err());
    assert!(serde_json::from_str::<LogValue>(&serde_json::to_string(&over_budget).unwrap()).is_err());
  }
}

#[test]
fn bindings_streaming_sort_dedup_and_limits() {
  // Entry count boundary.
  let ok_map: BTreeMap<String, LogValue> = (0..MAX_LOG_BINDINGS).map(|i| (format!("b{i:02}"), LogValue::Uint(i as u64))).collect();
  let bad_map: BTreeMap<String, LogValue> = (0..=MAX_LOG_BINDINGS).map(|i| (format!("b{i:02}"), LogValue::Uint(i as u64))).collect();
  let decoded_ok: Bindings = postcard::from_bytes(&postcard::to_allocvec(&ok_map).unwrap()).unwrap();
  assert_eq!(decoded_ok.len(), MAX_LOG_BINDINGS);
  assert!(postcard::from_bytes::<Bindings>(&postcard::to_allocvec(&bad_map).unwrap()).is_err());

  // Key length boundary.
  let ok_key: BTreeMap<String, LogValue> = BTreeMap::from([("k".repeat(MAX_LOG_KEY_BYTES), LogValue::Bool(true))]);
  let bad_key: BTreeMap<String, LogValue> = BTreeMap::from([("k".repeat(MAX_LOG_KEY_BYTES + 1), LogValue::Bool(true))]);
  assert_eq!(postcard::from_bytes::<Bindings>(&postcard::to_allocvec(&ok_key).unwrap()).unwrap().len(), 1);
  assert!(postcard::from_bytes::<Bindings>(&postcard::to_allocvec(&bad_key).unwrap()).is_err());

  // Unsorted and duplicate keys in wire map stream directly into sorted, last-write-wins FlatBindings.
  // Serialize a map with unsorted + duplicate keys in JSON.
  #[cfg(feature = "json")]
  {
    let raw_json = r#"{"z":{"Int":1},"a":{"String":"first"},"m":{"Bool":true},"a":{"String":"second"}}"#;
    let b: Bindings = serde_json::from_str(raw_json).unwrap();
    let pairs: Vec<(&str, &LogValue)> = b.iter().collect();
    assert_eq!(pairs, vec![("a", &LogValue::String("second".into())), ("m", &LogValue::Bool(true)), ("z", &LogValue::Int(1))]);
    assert_eq!(b.get("a"), Some(&LogValue::String("second".into())));

    assert_eq!(serde_json::from_str::<Bindings>(&serde_json::to_string(&ok_map).unwrap()).unwrap().len(), MAX_LOG_BINDINGS);
    assert!(serde_json::from_str::<Bindings>(&serde_json::to_string(&bad_map).unwrap()).is_err());
    assert!(serde_json::from_str::<Bindings>(&serde_json::to_string(&bad_key).unwrap()).is_err());
  }
}

#[test]
fn message_streaming_budgets_and_amplification_rejection() {
  // Valid message round-trip via postcard and JSON.
  let valid = Message {
    sn: 7,
    ts: 1_700_000_000_007,
    name: Arc::from("svc:edge"),
    kind: LoggerType::Warn,
    level: LoggerLevel::Warn.as_u8(),
    args: vec![LogValue::from("hello"), LogValue::Array(vec![LogValue::Uint(1), LogValue::Null])],
    bindings: Bindings::from(BTreeMap::from([("env".into(), LogValue::from("prod")), ("req".into(), LogValue::Uint(99))])),
    trace_id: Some([1u8; 16]),
    span_id: Some([2u8; 8]),
    trace_flags: 1,
    span_name: Some(Arc::from("http:req")),
  };
  let pc = valid.to_postcard().unwrap();
  assert_eq!(Message::from_postcard(&pc).unwrap(), valid);
  #[cfg(feature = "json")]
  {
    let json = serde_json::to_string(&valid).unwrap();
    assert_eq!(serde_json::from_str::<Message>(&json).unwrap(), valid);
  }

  // name > MAX_SPAN_NAME_BYTES rejected.
  let mut w = base_wire_map();
  w.name = "n".repeat(MAX_SPAN_NAME_BYTES + 1);
  assert!(Message::from_postcard(&postcard::to_allocvec(&w).unwrap()).is_err());

  // span_name > MAX_SPAN_NAME_BYTES rejected.
  let mut w = base_wire_map();
  w.span_name = Some("s".repeat(MAX_SPAN_NAME_BYTES + 1));
  assert!(Message::from_postcard(&postcard::to_allocvec(&w).unwrap()).is_err());

  // span_names > MAX_SPAN_CHAIN_DEPTH rejected.
  let mut w = base_wire_map();
  w.span_names = Some((0..=MAX_SPAN_CHAIN_DEPTH).map(|i| format!("s{i}")).collect());
  assert!(Message::from_postcard(&postcard::to_allocvec(&w).unwrap()).is_err());

  // args > MAX_LOG_ARGS rejected (and exact MAX_LOG_ARGS accepted).
  let mut w = base_wire_map();
  w.args = (0..MAX_LOG_ARGS).map(|_| LogValue::Null).collect();
  assert!(Message::from_postcard(&postcard::to_allocvec(&w).unwrap()).is_ok());
  w.args.push(LogValue::Null);
  assert!(Message::from_postcard(&postcard::to_allocvec(&w).unwrap()).is_err());

  // Memory-amplification payload: 50,000 1-byte LogValue::Null args (~50 KiB wire, would amplify 32x to 1.6 MiB).
  let mut amp = base_wire_map();
  amp.args = vec![LogValue::Null; 50_000];
  let amp_bytes = postcard::to_allocvec(&amp).unwrap();
  assert!(Message::from_postcard(&amp_bytes).is_err());

  // Shared DecodeBudget across args + bindings: each < 64 KiB individually, combined > MAX_LOG_TOTAL_BYTES.
  let mut shared = base_wire_map();
  shared.args = (0..3).map(|_| LogValue::String("a".repeat(14 * 1024))).collect(); // ~42 KiB
  shared.bindings = (0..2).map(|i| (format!("k{i}"), LogValue::String("b".repeat(14 * 1024)))).collect(); // ~28 KiB -> total ~70 KiB > 64 KiB
  let shared_pc = postcard::to_allocvec(&shared).unwrap();
  assert!(Message::from_postcard(&shared_pc).is_err());
  assert!(shared_pc.len() > MAX_LOG_TOTAL_BYTES);

  #[cfg(feature = "json")]
  {
    assert!(serde_json::from_str::<Message>(&serde_json::to_string(&shared).unwrap()).is_err());
    // Minimal JSON with omitted #[serde(default)] fields + unknown field still decodes cleanly.
    let minimal = r#"{"sn":1,"ts":2,"name":"min","type":"info","level":2,"args":[],"extra_ignored":123}"#;
    let m: Message = serde_json::from_str(minimal).unwrap();
    assert_eq!(m.name.as_ref(), "min");
    assert!(m.bindings.is_empty());
    assert_eq!(m.trace_id, None);
    assert_eq!(m.span_name, None);
  }
}

#[test]
fn message_unknown_map_fields_charged_to_decode_budget() {
  let base = r#""sn":1,"ts":2,"name":"min","type":"info","level":2,"args":[]"#;

  // 1. Small unknown fields (scalar, string, shallow array/object) still decode cleanly.
  let small_unknown = format!(r#"{{{base},"u_num":42,"u_str":"ok","u_arr":[1,true,null],"u_obj":{{"a":"b"}}}}"#);
  let decoded: Message = serde_json::from_str(&small_unknown).unwrap();
  assert_eq!(decoded.name.as_ref(), "min");

  // 2. Single oversized unknown key exceeds MAX_LOG_TOTAL_BYTES.
  let huge_key = "k".repeat(MAX_LOG_TOTAL_BYTES + 64);
  let json_huge_key = format!(r#"{{{base},"{huge_key}":1}}"#);
  assert!(serde_json::from_str::<Message>(&json_huge_key).is_err(), "oversized unknown map key must exceed DecodeBudget");

  // 3. Many tiny unknown keys exceed MAX_LOG_TOTAL_BYTES.
  let mut many_keys = format!("{{{base}");
  for i in 0..3_000usize {
    many_keys.push_str(&format!(r#","u{i}":0"#));
  }
  many_keys.push('}');
  assert!(serde_json::from_str::<Message>(&many_keys).is_err(), "unbounded count of unknown keys must exceed DecodeBudget");

  // 4. Oversized unknown string value exceeds MAX_LOG_TOTAL_BYTES.
  let huge_val = "v".repeat(MAX_LOG_TOTAL_BYTES + 64);
  let json_huge_val = format!(r#"{{{base},"extra":"{huge_val}"}}"#);
  assert!(serde_json::from_str::<Message>(&json_huge_val).is_err(), "oversized unknown string value must exceed DecodeBudget");

  // 5. Large unknown array of nulls exceeds MAX_LOG_TOTAL_BYTES.
  let mut huge_arr = format!(r#"{{{base},"extra":["#);
  for i in 0..3_000usize {
    if i > 0 {
      huge_arr.push(',');
    }
    huge_arr.push_str("null");
  }
  huge_arr.push_str("]}");
  assert!(serde_json::from_str::<Message>(&huge_arr).is_err(), "large unknown array must exceed DecodeBudget");

  // 6. Deeply nested unknown array and object enforce MAX_LOG_VALUE_DEPTH.
  let ok_nested_arr = format!(r#"{{{base},"extra":{}1{}}}"#, "[".repeat(MAX_LOG_VALUE_DEPTH), "]".repeat(MAX_LOG_VALUE_DEPTH));
  assert!(serde_json::from_str::<Message>(&ok_nested_arr).is_ok());
  let bad_nested_arr = format!(r#"{{{base},"extra":{}1{}}}"#, "[".repeat(MAX_LOG_VALUE_DEPTH + 1), "]".repeat(MAX_LOG_VALUE_DEPTH + 1));
  assert!(serde_json::from_str::<Message>(&bad_nested_arr).is_err(), "deeply nested unknown array must be rejected");

  let mut ok_nested_obj = String::from("1");
  for _ in 0..MAX_LOG_VALUE_DEPTH {
    ok_nested_obj = format!(r#"{{"a":{ok_nested_obj}}}"#);
  }
  assert!(serde_json::from_str::<Message>(&format!(r#"{{{base},"extra":{ok_nested_obj}}}"#)).is_ok());
  let bad_nested_obj = format!(r#"{{"a":{ok_nested_obj}}}"#);
  assert!(serde_json::from_str::<Message>(&format!(r#"{{{base},"extra":{bad_nested_obj}}}"#)).is_err(), "deeply nested unknown object must be rejected");

  // 7. Shared DecodeBudget across known args + unknown field: each < 64 KiB, combined > 64 KiB.
  let arg_chunk = "a".repeat(14 * 1024);
  let extra_chunk = "e".repeat(28 * 1024);
  let combined = format!(r#"{{"sn":1,"ts":2,"name":"min","type":"info","level":2,"args":[{{"String":"{arg_chunk}"}},{{"String":"{arg_chunk}"}},{{"String":"{arg_chunk}"}}],"extra":"{extra_chunk}"}}"#);
  assert!(serde_json::from_str::<Message>(&combined).is_err(), "combined known args + unknown field exceeding 64 KiB must be rejected");
}
