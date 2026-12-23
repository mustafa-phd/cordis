use cordis_spec::value::{ConfigObject, ConfigValue};

fn assert_object_matches(obj: &ConfigObject, expected: &[(String, ConfigValue)]) {
  assert_eq!(obj.len(), expected.len());
  assert_eq!(obj.is_empty(), expected.is_empty());
  assert_eq!(obj.as_slice(), expected);

  let iterated: Vec<(String, ConfigValue)> = obj.into_iter().cloned().collect();
  assert_eq!(iterated, expected);

  for (k, v) in expected {
    assert!(obj.contains_key(k), "expected key {k:?} to be present");
    assert_eq!(obj.get(k), Some(v), "mismatch for key {k:?}");
  }
  assert!(!obj.contains_key("__missing__"));
  assert_eq!(obj.get("__missing__"), None);
}

#[test]
fn config_object_operations_below_threshold() {
  let mut obj = ConfigObject::new();
  let mut expected: Vec<(String, ConfigValue)> = Vec::new();
  assert_object_matches(&obj, &expected);
  assert_eq!(obj.get_mut("missing"), None);
  assert_eq!(obj.remove("missing"), None);

  // Insert 7 entries (below OBJECT_INDEX_THRESHOLD = 8).
  for i in 0..7_i64 {
    let key = format!("k{i}");
    let val = ConfigValue::Int(i);
    obj.insert(key.clone(), val.clone());
    expected.push((key, val));
    assert_object_matches(&obj, &expected);
  }

  // Overwrite existing keys via insert; order and length must be preserved.
  obj.insert("k0", ConfigValue::Int(100));
  expected[0].1 = ConfigValue::Int(100);
  obj.insert("k3", ConfigValue::String("updated".into()));
  expected[3].1 = ConfigValue::String("updated".into());
  obj.insert("k6", ConfigValue::Bool(true));
  expected[6].1 = ConfigValue::Bool(true);
  assert_object_matches(&obj, &expected);

  // Mutate in place via get_mut.
  *obj.get_mut("k2").expect("k2 exists") = ConfigValue::Int(222);
  expected[2].1 = ConfigValue::Int(222);
  assert_object_matches(&obj, &expected);

  // Remove first, middle, and last keys while below threshold.
  assert_eq!(obj.remove("k0"), Some(ConfigValue::Int(100)));
  expected.remove(0);
  assert!(!obj.contains_key("k0"));
  assert_eq!(obj.get("k0"), None);
  assert_eq!(obj.get_mut("k0"), None);
  assert_eq!(obj.remove("k0"), None);
  assert_object_matches(&obj, &expected);

  assert_eq!(obj.remove("k3"), Some(ConfigValue::String("updated".into())));
  expected.remove(2);
  assert_object_matches(&obj, &expected);

  assert_eq!(obj.remove("k6"), Some(ConfigValue::Bool(true)));
  expected.pop();
  assert_object_matches(&obj, &expected);
}

#[test]
fn config_object_operations_at_exact_threshold() {
  // Incremental construction to exactly 8 entries (OBJECT_INDEX_THRESHOLD).
  let mut obj = ConfigObject::new();
  let mut expected: Vec<(String, ConfigValue)> = Vec::new();
  for i in 0..8_i64 {
    let key = format!("key_{i}");
    let val = ConfigValue::Int(i * 10);
    obj.insert(key.clone(), val.clone());
    expected.push((key, val));
  }
  assert_object_matches(&obj, &expected);

  // Construct directly via from_entries at exact threshold.
  let from_vec = ConfigObject::from_entries(expected.clone());
  assert_object_matches(&from_vec, &expected);
  assert_eq!(obj, from_vec);

  // Update first and last keys at threshold.
  obj.insert("key_0", ConfigValue::Int(-1));
  expected[0].1 = ConfigValue::Int(-1);
  *obj.get_mut("key_7").expect("key_7 exists") = ConfigValue::Int(777);
  expected[7].1 = ConfigValue::Int(777);
  assert_object_matches(&obj, &expected);

  // Remove and re-insert back to exact threshold.
  assert_eq!(obj.remove("key_4"), Some(ConfigValue::Int(40)));
  expected.remove(4);
  assert_object_matches(&obj, &expected);

  obj.insert("key_4", ConfigValue::Int(404));
  expected.push(("key_4".into(), ConfigValue::Int(404)));
  assert_object_matches(&obj, &expected);
}

#[test]
fn config_object_crosses_above_threshold_and_rebuilds_index_on_remove() {
  let mut obj = ConfigObject::new();
  let mut expected: Vec<(String, ConfigValue)> = Vec::new();

  // Grow from 0 through threshold (8) up to 24 entries.
  for i in 0..24_i64 {
    let key = format!("field_{i:02}");
    let val = ConfigValue::Int(i);
    obj.insert(key.clone(), val.clone());
    expected.push((key, val));
    assert_object_matches(&obj, &expected);
  }

  // Overwrite keys spanning first, threshold boundary (7/8/9), middle, and last.
  for &(idx, new_val) in &[(0, 1000), (7, 1007), (8, 1008), (9, 1009), (23, 1023)] {
    let key = expected[idx].0.clone();
    obj.insert(key, ConfigValue::Int(new_val));
    expected[idx].1 = ConfigValue::Int(new_val);
  }
  assert_object_matches(&obj, &expected);

  // Mutate via get_mut while indexed.
  for &(idx, new_val) in &[(1, -11), (12, -12), (22, -22)] {
    let key = expected[idx].0.clone();
    *obj.get_mut(&key).expect("key exists") = ConfigValue::Int(new_val);
    expected[idx].1 = ConfigValue::Int(new_val);
  }
  assert_object_matches(&obj, &expected);

  // Remove first key while above threshold (forces shift of all subsequent indices).
  let (first_key, first_val) = expected.remove(0);
  assert_eq!(obj.remove(&first_key), Some(first_val));
  assert!(!obj.contains_key(&first_key));
  assert_eq!(obj.get(&first_key), None);
  assert_eq!(obj.get_mut(&first_key), None);
  assert_eq!(obj.remove(&first_key), None);
  assert_object_matches(&obj, &expected);

  // Remove middle key while above threshold.
  let mid_idx = expected.len() / 2;
  let (mid_key, mid_val) = expected.remove(mid_idx);
  assert_eq!(obj.remove(&mid_key), Some(mid_val));
  assert!(!obj.contains_key(&mid_key));
  assert_object_matches(&obj, &expected);

  // Remove last key while above threshold.
  let (last_key, last_val) = expected.pop().expect("non-empty");
  assert_eq!(obj.remove(&last_key), Some(last_val));
  assert!(!obj.contains_key(&last_key));
  assert_object_matches(&obj, &expected);

  // Removing a non-existent key leaves indexed state intact.
  assert_eq!(obj.remove("nonexistent"), None);
  assert_object_matches(&obj, &expected);

  // Insert brand-new keys and re-insert previously removed keys while indexed.
  obj.insert(first_key.clone(), ConfigValue::String("reinserted".into()));
  expected.push((first_key, ConfigValue::String("reinserted".into())));
  obj.insert("fresh_key", ConfigValue::Bool(false));
  expected.push(("fresh_key".into(), ConfigValue::Bool(false)));
  assert_object_matches(&obj, &expected);
}

#[test]
fn config_object_shrinks_below_threshold_and_regrows_above_threshold() {
  // Start above threshold via from_entries (16 entries).
  let mut expected: Vec<(String, ConfigValue)> = (0..16_i64).map(|i| (format!("k{i:02}"), ConfigValue::Int(i))).collect();
  let mut obj = ConfigObject::from_entries(expected.clone());
  assert_object_matches(&obj, &expected);

  // Shrink from 16 -> 4 by alternating removals from front, middle, and back,
  // crossing the threshold (9 -> 8 -> 7 -> ... -> 4).
  let removal_pattern = [0, 7, 13, 0, 5, 10, 0, 4, 7, 0, 2, 4];
  for idx in removal_pattern {
    let (key, val) = expected.remove(idx);
    assert_eq!(obj.remove(&key), Some(val));
    assert!(!obj.contains_key(&key));
    assert_eq!(obj.get(&key), None);
    assert_object_matches(&obj, &expected);
  }
  assert_eq!(obj.len(), 4);

  // Mutate and insert while back below threshold (4 -> 6 entries).
  let existing_key = expected[1].0.clone();
  *obj.get_mut(&existing_key).expect("key exists") = ConfigValue::Int(999);
  expected[1].1 = ConfigValue::Int(999);
  obj.insert("k00", ConfigValue::String("back_below".into()));
  expected.push(("k00".into(), ConfigValue::String("back_below".into())));
  obj.insert("below_extra", ConfigValue::Bool(true));
  expected.push(("below_extra".into(), ConfigValue::Bool(true)));
  assert_object_matches(&obj, &expected);

  // Regrow back across threshold (6 -> 16 entries) using a mix of re-inserted and new keys.
  for i in 0..10_i64 {
    let key = format!("regrow_{i:02}");
    let val = ConfigValue::Int(500 + i);
    obj.insert(key.clone(), val.clone());
    expected.push((key, val));
    assert_object_matches(&obj, &expected);
  }

  // Verify updates and first/middle/last removals after regrowing above threshold.
  obj.insert("k00", ConfigValue::String("updated_above".into()));
  let k00_pos = expected.iter().position(|(k, _)| k == "k00").unwrap();
  expected[k00_pos].1 = ConfigValue::String("updated_above".into());
  *obj.get_mut("regrow_09").expect("regrow_09 exists") = ConfigValue::Int(909);
  expected.last_mut().unwrap().1 = ConfigValue::Int(909);
  assert_object_matches(&obj, &expected);

  for remove_idx in [0, expected.len() / 2, expected.len() - 1] {
    let idx = remove_idx.min(expected.len() - 1);
    let (key, val) = expected.remove(idx);
    assert_eq!(obj.remove(&key), Some(val));
    assert_object_matches(&obj, &expected);
  }

  // Shrink all the way to empty and regrow above threshold once more.
  while let Some((key, val)) = expected.pop() {
    assert_eq!(obj.remove(&key), Some(val));
    assert_object_matches(&obj, &expected);
  }
  assert!(obj.is_empty());

  for i in 0..12_i64 {
    let key = format!("final_{i}");
    let val = ConfigValue::Int(i * 3);
    obj.insert(key.clone(), val.clone());
    expected.push((key, val));
  }
  assert_object_matches(&obj, &expected);
}

#[test]
fn config_object_above_threshold_equality_and_postcard_roundtrip() {
  let entries_a: Vec<(String, ConfigValue)> = (0..15_i64).map(|i| (format!("key_{i:02}"), ConfigValue::Int(i))).collect();
  let entries_b: Vec<(String, ConfigValue)> = entries_a.iter().rev().cloned().collect();

  let obj_a = ConfigObject::from_entries(entries_a);
  let obj_b = ConfigObject::from_entries(entries_b);
  assert_eq!(obj_a, obj_b);

  let bytes = postcard::to_allocvec(&obj_a).expect("encode ConfigObject");
  let (decoded, trailing): (ConfigObject, _) = postcard::take_from_bytes(&bytes).expect("decode ConfigObject");
  assert!(trailing.is_empty());
  assert_eq!(decoded, obj_a);
  assert_eq!(decoded.as_slice(), obj_a.as_slice());
  assert_eq!(decoded.get("key_00"), Some(&ConfigValue::Int(0)));
  assert_eq!(decoded.get("key_14"), Some(&ConfigValue::Int(14)));
}

#[test]
fn from_value_and_to_value_roundtrip_typed_structs_and_preserve_field_order() {
  use std::collections::BTreeMap;

  use cordis_spec::schema::{Schema, SchemaType};
  use serde::{Deserialize, Serialize};

  #[derive(Debug, PartialEq, Serialize, Deserialize)]
  struct Nested {
    enabled: bool,
    ratio: f64,
  }

  #[derive(Debug, PartialEq, Serialize, Deserialize)]
  struct ServerCfg {
    zebra: String,
    alpha: u16,
    nested: Nested,
    tags: Vec<String>,
    opt_some: Option<i64>,
    opt_none: Option<String>,
    labels: BTreeMap<String, String>,
  }

  let cfg = ServerCfg {
    zebra: "127.0.0.1".into(),
    alpha: 8080,
    nested: Nested { enabled: true, ratio: 1.5 },
    tags: vec!["a".into(), "b".into()],
    opt_some: Some(-42),
    opt_none: None,
    labels: BTreeMap::from([("env".into(), "prod".into())]),
  };

  let val = ConfigValue::to_value(&cfg).expect("serialize ServerCfg to ConfigValue");
  let keys: Vec<&str> = val.as_object().unwrap().iter().map(|(k, _)| k.as_str()).collect();
  assert_eq!(keys, vec!["zebra", "alpha", "nested", "tags", "opt_some", "opt_none", "labels"]);

  let roundtripped: ServerCfg = val.from_value().expect("deserialize ServerCfg from ConfigValue");
  assert_eq!(roundtripped, cfg);

  // End-to-end SchemaType::resolve -> ConfigValue::from_value.
  #[derive(Debug, PartialEq, Deserialize)]
  struct AppCfg {
    host: String,
    port: u16,
  }
  let schema = SchemaType::object().field_with_default("host", String::schema(), ConfigValue::String("localhost".into())).field_with_default("port", u16::schema(), ConfigValue::Int(3000)).build();
  let resolved = schema.resolve(&ConfigValue::object(vec![])).expect("resolve empty config");
  let app: AppCfg = resolved.from_value().expect("deserialize resolved config");
  assert_eq!(app, AppCfg { host: "localhost".into(), port: 3000 });
}

#[test]
fn to_value_maps_u64_above_i64_max_to_float() {
  assert_eq!(ConfigValue::to_value(&(i64::MAX as u64)).unwrap(), ConfigValue::Int(i64::MAX));
  assert_eq!(ConfigValue::to_value(&i64::MIN).unwrap(), ConfigValue::Int(i64::MIN));

  let above = (i64::MAX as u64) + 1;
  assert!(matches!(ConfigValue::to_value(&above).unwrap(), ConfigValue::Float(f) if f == above as f64));
  assert!(matches!(ConfigValue::to_value(&u64::MAX).unwrap(), ConfigValue::Float(f) if f == u64::MAX as f64));
}

#[test]
fn from_value_and_to_value_propagate_serde_json_errors() {
  use std::collections::HashMap;

  let bad = ConfigValue::String("not-a-number".into());
  assert!(bad.from_value::<u16>().is_err());

  let mut unserializable_map = HashMap::new();
  unserializable_map.insert(vec![1, 2], "v");
  assert!(ConfigValue::to_value(&unserializable_map).is_err());
}
