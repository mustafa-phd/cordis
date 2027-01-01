use std::collections::BTreeMap;
use std::sync::Arc;

use cordis_logger::{
  Bindings, LogValue, LoggerLevel, LoggerType, MAX_LOG_ARGS, MAX_LOG_ARRAY_LEN, MAX_LOG_BINDINGS, MAX_LOG_KEY_BYTES, MAX_LOG_OBJECT_ENTRIES, MAX_LOG_STRING_BYTES, MAX_LOG_TOTAL_BYTES,
  MAX_LOG_VALUE_DEPTH, MAX_SPAN_CHAIN_DEPTH, MAX_SPAN_NAME_BYTES, Message, PostcardDecodeError,
};
use serde::Serialize;

use crate::common::base_wire_map;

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

fn assert_postcard_custom<T: std::fmt::Debug>(res: &Result<T, postcard::Error>) {
  assert!(matches!(res, Err(postcard::Error::SerdeDeCustom)), "expected postcard SerdeDeCustom, got {res:?}");
}

fn assert_msg_postcard_custom(res: &Result<Message, PostcardDecodeError>) {
  assert!(matches!(res, Err(PostcardDecodeError::Postcard(postcard::Error::SerdeDeCustom))), "expected PostcardDecodeError::Postcard(SerdeDeCustom), got {res:?}");
}

fn assert_json_err<T: std::fmt::Debug>(res: Result<T, serde_json::Error>, expected: &str) {
  let err = res.expect_err(&format!("expected serde_json error containing {expected:?}"));
  assert!(err.to_string().contains(expected), "expected error containing {expected:?}, got: {err}");
}

#[test]
fn log_value_postcard_and_json_limits() {
  // Depth boundary: MAX_LOG_VALUE_DEPTH accepted, +1 rejected.
  let ok_arr = make_nested_array(MAX_LOG_VALUE_DEPTH);
  let bad_arr = make_nested_array(MAX_LOG_VALUE_DEPTH + 1);
  let ok_obj = make_nested_object(MAX_LOG_VALUE_DEPTH);
  let bad_obj = make_nested_object(MAX_LOG_VALUE_DEPTH + 1);

  assert_eq!(postcard::from_bytes::<LogValue>(&postcard::to_allocvec(&ok_arr).unwrap()).unwrap(), ok_arr);
  assert_postcard_custom(&postcard::from_bytes::<LogValue>(&postcard::to_allocvec(&bad_arr).unwrap()));
  assert_eq!(postcard::from_bytes::<LogValue>(&postcard::to_allocvec(&ok_obj).unwrap()).unwrap(), ok_obj);
  assert_postcard_custom(&postcard::from_bytes::<LogValue>(&postcard::to_allocvec(&bad_obj).unwrap()));

  // String length boundary.
  let ok_str = LogValue::String("a".repeat(MAX_LOG_STRING_BYTES));
  let bad_str = LogValue::String("a".repeat(MAX_LOG_STRING_BYTES + 1));
  assert_eq!(postcard::from_bytes::<LogValue>(&postcard::to_allocvec(&ok_str).unwrap()).unwrap(), ok_str);
  assert_postcard_custom(&postcard::from_bytes::<LogValue>(&postcard::to_allocvec(&bad_str).unwrap()));

  // Array length boundary.
  let ok_vec = LogValue::Array((0..MAX_LOG_ARRAY_LEN).map(|i| LogValue::Uint(i as u64)).collect());
  let bad_vec = LogValue::Array((0..=MAX_LOG_ARRAY_LEN).map(|i| LogValue::Uint(i as u64)).collect());
  assert_eq!(postcard::from_bytes::<LogValue>(&postcard::to_allocvec(&ok_vec).unwrap()).unwrap(), ok_vec);
  assert_postcard_custom(&postcard::from_bytes::<LogValue>(&postcard::to_allocvec(&bad_vec).unwrap()));

  // Object entry count and key length boundaries.
  let ok_map = LogValue::Object((0..MAX_LOG_OBJECT_ENTRIES).map(|i| (format!("k{i:02}"), LogValue::Uint(i as u64))).collect());
  let bad_map = LogValue::Object((0..=MAX_LOG_OBJECT_ENTRIES).map(|i| (format!("k{i:02}"), LogValue::Uint(i as u64))).collect());
  assert_eq!(postcard::from_bytes::<LogValue>(&postcard::to_allocvec(&ok_map).unwrap()).unwrap(), ok_map);
  assert_postcard_custom(&postcard::from_bytes::<LogValue>(&postcard::to_allocvec(&bad_map).unwrap()));

  let ok_key = LogValue::Object(BTreeMap::from([("k".repeat(MAX_LOG_KEY_BYTES), LogValue::Null)]));
  let bad_key = LogValue::Object(BTreeMap::from([("k".repeat(MAX_LOG_KEY_BYTES + 1), LogValue::Null)]));
  assert_eq!(postcard::from_bytes::<LogValue>(&postcard::to_allocvec(&ok_key).unwrap()).unwrap(), ok_key);
  assert_postcard_custom(&postcard::from_bytes::<LogValue>(&postcard::to_allocvec(&bad_key).unwrap()));

  // Cumulative total byte budget: 5 x 14 KiB strings exceed 64 KiB MAX_LOG_TOTAL_BYTES.
  let over_budget = LogValue::Array((0..5).map(|_| LogValue::String("x".repeat(14 * 1024))).collect());
  assert_postcard_custom(&postcard::from_bytes::<LogValue>(&postcard::to_allocvec(&over_budget).unwrap()));

  #[cfg(feature = "json")]
  {
    assert_eq!(serde_json::from_str::<LogValue>(&serde_json::to_string(&ok_arr).unwrap()).unwrap(), ok_arr);
    assert_json_err(serde_json::from_str::<LogValue>(&serde_json::to_string(&bad_arr).unwrap()), "maximum nesting depth");
    assert_eq!(serde_json::from_str::<LogValue>(&serde_json::to_string(&ok_obj).unwrap()).unwrap(), ok_obj);
    assert_json_err(serde_json::from_str::<LogValue>(&serde_json::to_string(&bad_obj).unwrap()), "maximum nesting depth");
    assert_eq!(serde_json::from_str::<LogValue>(&serde_json::to_string(&ok_str).unwrap()).unwrap(), ok_str);
    assert_json_err(serde_json::from_str::<LogValue>(&serde_json::to_string(&bad_str).unwrap()), "maximum byte length");
    assert_eq!(serde_json::from_str::<LogValue>(&serde_json::to_string(&ok_vec).unwrap()).unwrap(), ok_vec);
    assert_json_err(serde_json::from_str::<LogValue>(&serde_json::to_string(&bad_vec).unwrap()), "maximum length");
    assert_eq!(serde_json::from_str::<LogValue>(&serde_json::to_string(&ok_map).unwrap()).unwrap(), ok_map);
    assert_json_err(serde_json::from_str::<LogValue>(&serde_json::to_string(&bad_map).unwrap()), "maximum length");
    assert_eq!(serde_json::from_str::<LogValue>(&serde_json::to_string(&ok_key).unwrap()).unwrap(), ok_key);
    assert_json_err(serde_json::from_str::<LogValue>(&serde_json::to_string(&bad_key).unwrap()), "maximum byte length");
    assert_json_err(serde_json::from_str::<LogValue>(&serde_json::to_string(&over_budget).unwrap()), "maximum total byte budget");
  }
}

#[test]
fn bindings_streaming_sort_dedup_and_limits() {
  // Entry count boundary.
  let ok_map: BTreeMap<String, LogValue> = (0..MAX_LOG_BINDINGS).map(|i| (format!("b{i:02}"), LogValue::Uint(i as u64))).collect();
  let bad_map: BTreeMap<String, LogValue> = (0..=MAX_LOG_BINDINGS).map(|i| (format!("b{i:02}"), LogValue::Uint(i as u64))).collect();
  let decoded_ok: Bindings = postcard::from_bytes(&postcard::to_allocvec(&ok_map).unwrap()).unwrap();
  assert_eq!(decoded_ok.len(), MAX_LOG_BINDINGS);
  assert_postcard_custom(&postcard::from_bytes::<Bindings>(&postcard::to_allocvec(&bad_map).unwrap()));

  // Key length boundary.
  let ok_key: BTreeMap<String, LogValue> = BTreeMap::from([("k".repeat(MAX_LOG_KEY_BYTES), LogValue::Bool(true))]);
  let bad_key: BTreeMap<String, LogValue> = BTreeMap::from([("k".repeat(MAX_LOG_KEY_BYTES + 1), LogValue::Bool(true))]);
  assert_eq!(postcard::from_bytes::<Bindings>(&postcard::to_allocvec(&ok_key).unwrap()).unwrap().len(), 1);
  assert_postcard_custom(&postcard::from_bytes::<Bindings>(&postcard::to_allocvec(&bad_key).unwrap()));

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
    assert_json_err(serde_json::from_str::<Bindings>(&serde_json::to_string(&bad_map).unwrap()), "maximum length");
    assert_json_err(serde_json::from_str::<Bindings>(&serde_json::to_string(&bad_key).unwrap()), "maximum byte length");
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
    parent_span_id: Some([3u8; 8]),
    trace_flags: 1,
    span_name: Some(Arc::from("http:req")),
    span_names: None,
    tracestate: None,
    file: None,
    line: None,
    thread_id: None,
    thread_name: None,
    stacktrace: None,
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
  assert_msg_postcard_custom(&Message::from_postcard(&postcard::to_allocvec(&w).unwrap()));

  // span_name > MAX_SPAN_NAME_BYTES rejected.
  let mut w = base_wire_map();
  w.span_name = Some("s".repeat(MAX_SPAN_NAME_BYTES + 1));
  assert_msg_postcard_custom(&Message::from_postcard(&postcard::to_allocvec(&w).unwrap()));

  // span_names > MAX_SPAN_CHAIN_DEPTH rejected.
  let mut w = base_wire_map();
  w.span_names = Some((0..=MAX_SPAN_CHAIN_DEPTH).map(|i| format!("s{i}")).collect());
  assert_msg_postcard_custom(&Message::from_postcard(&postcard::to_allocvec(&w).unwrap()));

  // args > MAX_LOG_ARGS rejected (and exact MAX_LOG_ARGS accepted).
  let mut w = base_wire_map();
  w.args = (0..MAX_LOG_ARGS).map(|_| LogValue::Null).collect();
  assert!(Message::from_postcard(&postcard::to_allocvec(&w).unwrap()).is_ok());
  w.args.push(LogValue::Null);
  assert_msg_postcard_custom(&Message::from_postcard(&postcard::to_allocvec(&w).unwrap()));

  // Memory-amplification payload: 50,000 1-byte LogValue::Null args (~50 KiB wire, would amplify 32x to 1.6 MiB).
  let mut amp = base_wire_map();
  amp.args = vec![LogValue::Null; 50_000];
  let amp_bytes = postcard::to_allocvec(&amp).unwrap();
  assert_msg_postcard_custom(&Message::from_postcard(&amp_bytes));

  // Shared DecodeBudget across args + bindings: each < 64 KiB individually, combined > MAX_LOG_TOTAL_BYTES.
  let mut shared = base_wire_map();
  shared.args = (0..3).map(|_| LogValue::String("a".repeat(14 * 1024))).collect(); // ~42 KiB
  shared.bindings = (0..2).map(|i| (format!("k{i}"), LogValue::String("b".repeat(14 * 1024)))).collect(); // ~28 KiB -> total ~70 KiB > 64 KiB
  let shared_pc = postcard::to_allocvec(&shared).unwrap();
  assert!(matches!(Message::from_postcard(&shared_pc), Err(PostcardDecodeError::Postcard(postcard::Error::SerdeDeCustom) | PostcardDecodeError::PayloadTooLarge { .. })));
  assert!(shared_pc.len() > MAX_LOG_TOTAL_BYTES);

  #[cfg(feature = "json")]
  {
    assert_json_err(serde_json::from_str::<Message>(&serde_json::to_string(&shared).unwrap()), "maximum total byte budget");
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
  assert_json_err(serde_json::from_str::<Message>(&json_huge_key), "maximum total byte budget");

  // 3. Many tiny unknown keys exceed MAX_LOG_TOTAL_BYTES.
  let mut many_keys = format!("{{{base}");
  for i in 0..3_000usize {
    many_keys.push_str(&format!(r#","u{i}":0"#));
  }
  many_keys.push('}');
  assert_json_err(serde_json::from_str::<Message>(&many_keys), "maximum total byte budget");

  // 4. Oversized unknown string value exceeds MAX_LOG_TOTAL_BYTES.
  let huge_val = "v".repeat(MAX_LOG_TOTAL_BYTES + 64);
  let json_huge_val = format!(r#"{{{base},"extra":"{huge_val}"}}"#);
  assert_json_err(serde_json::from_str::<Message>(&json_huge_val), "maximum total byte budget");

  // 5. Large unknown array of nulls exceeds MAX_LOG_TOTAL_BYTES.
  let mut huge_arr = format!(r#"{{{base},"extra":["#);
  for i in 0..3_000usize {
    if i > 0 {
      huge_arr.push(',');
    }
    huge_arr.push_str("null");
  }
  huge_arr.push_str("]}");
  assert_json_err(serde_json::from_str::<Message>(&huge_arr), "maximum total byte budget");

  // 6. Deeply nested unknown array and object enforce MAX_LOG_VALUE_DEPTH.
  let ok_nested_arr = format!(r#"{{{base},"extra":{}1{}}}"#, "[".repeat(MAX_LOG_VALUE_DEPTH), "]".repeat(MAX_LOG_VALUE_DEPTH));
  assert!(serde_json::from_str::<Message>(&ok_nested_arr).is_ok());
  let bad_nested_arr = format!(r#"{{{base},"extra":{}1{}}}"#, "[".repeat(MAX_LOG_VALUE_DEPTH + 1), "]".repeat(MAX_LOG_VALUE_DEPTH + 1));
  assert_json_err(serde_json::from_str::<Message>(&bad_nested_arr), "maximum nesting depth");

  let mut ok_nested_obj = String::from("1");
  for _ in 0..MAX_LOG_VALUE_DEPTH {
    ok_nested_obj = format!(r#"{{"a":{ok_nested_obj}}}"#);
  }
  assert!(serde_json::from_str::<Message>(&format!(r#"{{{base},"extra":{ok_nested_obj}}}"#)).is_ok());
  let bad_nested_obj = format!(r#"{{"a":{ok_nested_obj}}}"#);
  assert_json_err(serde_json::from_str::<Message>(&format!(r#"{{{base},"extra":{bad_nested_obj}}}"#)), "maximum nesting depth");

  // 7. Shared DecodeBudget across known args + unknown field: each < 64 KiB, combined > 64 KiB.
  let arg_chunk = "a".repeat(14 * 1024);
  let extra_chunk = "e".repeat(28 * 1024);
  let combined = format!(r#"{{"sn":1,"ts":2,"name":"min","type":"info","level":2,"args":[{{"String":"{arg_chunk}"}},{{"String":"{arg_chunk}"}},{{"String":"{arg_chunk}"}}],"extra":"{extra_chunk}"}}"#);
  assert_json_err(serde_json::from_str::<Message>(&combined), "maximum total byte budget");
}

#[test]
fn postcard_framed_record_roundtrip_and_exact_max_bytes_boundary() {
  use cordis_logger::{EncodeScratch, FormatOptions, OutputFormat, encode_record_into};

  let msg = Message {
    sn: 42,
    ts: 1_700_000_000_042,
    name: Arc::from("svc:framed"),
    kind: LoggerType::Info,
    level: LoggerLevel::Info.as_u8(),
    args: vec![LogValue::from("payload-check")],
    bindings: Bindings::from(BTreeMap::from([("a".into(), LogValue::Uint(1)), ("b".into(), LogValue::Uint(2)), ("c".into(), LogValue::Uint(3))])),
    trace_id: None,
    span_id: None,
    parent_span_id: None,
    trace_flags: 0,
    span_name: None,
    span_names: None,
    tracestate: None,
    file: None,
    line: None,
    thread_id: None,
    thread_name: None,
    stacktrace: None,
  };
  let opts = FormatOptions { format: OutputFormat::Postcard, ..FormatOptions::default() };
  let raw_payload = msg.to_postcard().unwrap();
  let exact_max = raw_payload.len() + 4;

  // Exact fit succeeds and matches 4-byte BE length + payload.
  let mut scratch = EncodeScratch::with_max_bytes(exact_max, exact_max);
  encode_record_into(opts, &msg, &mut scratch).unwrap();
  let framed = scratch.as_bytes();
  assert_eq!(framed.len(), exact_max);
  assert_eq!(u32::from_be_bytes([framed[0], framed[1], framed[2], framed[3]]) as usize, raw_payload.len());
  assert_eq!(&framed[4..], raw_payload.as_slice());
  assert_eq!(Message::from_postcard(&framed[4..]).unwrap(), msg);

  // 1 byte below exact_max fails cleanly.
  let mut too_small = EncodeScratch::with_max_bytes(exact_max - 1, exact_max - 1);
  let err = encode_record_into(opts, &msg, &mut too_small).expect_err("buffer 1 byte below exact_max must fail");
  assert!(err.contains("max") || err.contains("exceed") || err.contains("limit") || err.contains("bytes"), "unexpected encode error: {err}");

  // Sorted vs unsorted/duplicate bindings round-trip identically via postcard.
  let unsorted_wire: Vec<(String, LogValue)> = vec![("z".into(), LogValue::Int(1)), ("a".into(), LogValue::String("first".into())), ("a".into(), LogValue::String("second".into()))];
  struct RawMap<'a>(&'a [(String, LogValue)]);
  impl Serialize for RawMap<'_> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
      use serde::ser::SerializeMap as _;
      let mut m = s.serialize_map(Some(self.0.len()))?;
      for (k, v) in self.0 {
        m.serialize_entry(k, v)?;
      }
      m.end()
    }
  }
  let decoded_unsorted: Bindings = postcard::from_bytes(&postcard::to_allocvec(&RawMap(&unsorted_wire)).unwrap()).unwrap();
  assert_eq!(decoded_unsorted.iter().collect::<Vec<_>>(), vec![("a", &LogValue::String("second".into())), ("z", &LogValue::Int(1))]);
}

#[test]
fn multilayer_bindings_override_precedence_postcard_parity_and_depth_guard() {
  use cordis_logger::{DEFAULT_MAX_POSTCARD_DEPTH, EncodeScratch, FormatOptions, OutputFormat, Span, encode_record_into};

  let (svc, cap) = crate::common::new_test_service(0, LoggerLevel::Trace);
  let root = Span::named_with_fields("root", [("a", LogValue::from("root")), ("k1", LogValue::Int(1)), ("override_all", LogValue::from("root")), ("override_mid", LogValue::from("root"))]);
  let mid = root.child_named_with_fields("mid", [("k2", LogValue::Int(2)), ("override_all", LogValue::from("mid")), ("override_mid", LogValue::from("mid"))]);
  let leaf = mid.child_named_with_fields("leaf", [("k3", LogValue::Int(3)), ("override_all", LogValue::from("leaf")), ("z", LogValue::from("leaf"))]);
  let child = svc.logger("svc:pc").child([("k4", LogValue::Int(4)), ("override_all", LogValue::from("child")), ("override_child", LogValue::from("child"))]);

  leaf.in_scope(|| {
    child.log_with_fields(
      LoggerType::Info,
      LoggerLevel::Info.as_u8(),
      vec![LogValue::from("multi")],
      [("k5", LogValue::Int(5)), ("override_all", LogValue::from("overlay")), ("override_child", LogValue::from("overlay"))],
    );
  });

  let multi_msg = cap.take_messages().into_iter().next().expect("captured message");
  let expected_pairs: Vec<(&str, LogValue)> = vec![
    ("a", LogValue::from("root")),
    ("k1", LogValue::Int(1)),
    ("k2", LogValue::Int(2)),
    ("k3", LogValue::Int(3)),
    ("k4", LogValue::Int(4)),
    ("k5", LogValue::Int(5)),
    ("override_all", LogValue::from("overlay")),
    ("override_child", LogValue::from("overlay")),
    ("override_mid", LogValue::from("mid")),
    ("z", LogValue::from("leaf")),
  ];
  let actual_pairs: Vec<(&str, LogValue)> = multi_msg.bindings.iter().map(|(k, v)| (k, v.clone())).collect();
  assert_eq!(actual_pairs, expected_pairs);
  assert_eq!(multi_msg.bindings.len(), expected_pairs.len());

  let mut single_msg = multi_msg.clone();
  single_msg.bindings = Bindings::from_iter(expected_pairs.iter().map(|(k, v)| ((*k).to_owned(), v.clone())));

  // Exact byte parity between multi-layer and single-layer Postcard encoding (both to_postcard and framed encode_record_into).
  let multi_pc = multi_msg.to_postcard().unwrap();
  let single_pc = single_msg.to_postcard().unwrap();
  assert_eq!(multi_pc, single_pc);
  assert_eq!(Message::from_postcard(&multi_pc).unwrap(), single_msg);

  let opts = FormatOptions { format: OutputFormat::Postcard, ..FormatOptions::default() };
  let (mut s_multi, mut s_single) = (EncodeScratch::new(256), EncodeScratch::new(256));
  encode_record_into(opts, &multi_msg, &mut s_multi).unwrap();
  encode_record_into(opts, &single_msg, &mut s_single).unwrap();
  assert_eq!(s_multi.as_bytes(), s_single.as_bytes());

  // Depth error in multi-layer Postcard takes precedence over MaxBytes (when max_bytes >= 4).
  let too_deep = make_nested_array(DEFAULT_MAX_POSTCARD_DEPTH + 1);
  let mut deep_msg = single_msg.clone();
  deep_msg.bindings = Bindings::from_iter([("deep", too_deep)]);
  assert!(matches!(deep_msg.to_postcard(), Err(postcard::Error::SerdeSerCustom)));
  let mut tiny = EncodeScratch::with_max_bytes(16, 16);
  let err = encode_record_into(opts, &deep_msg, &mut tiny).unwrap_err();
  assert_eq!(err, format!("log value nesting depth exceeds maximum of {DEFAULT_MAX_POSTCARD_DEPTH}"));
}
