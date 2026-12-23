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

  // Remove first, middle, swapped-tail, and last keys while below threshold.
  assert_eq!(obj.remove("k0"), Some(ConfigValue::Int(100)));
  expected.swap_remove(0);
  assert!(!obj.contains_key("k0"));
  assert_eq!(obj.get("k0"), None);
  assert_eq!(obj.get_mut("k0"), None);
  assert_eq!(obj.remove("k0"), None);
  assert_object_matches(&obj, &expected);

  let k3_idx = expected.iter().position(|(k, _)| k == "k3").expect("k3 exists");
  assert_eq!(obj.remove("k3"), Some(ConfigValue::String("updated".into())));
  expected.swap_remove(k3_idx);
  assert_object_matches(&obj, &expected);

  let k6_idx = expected.iter().position(|(k, _)| k == "k6").expect("k6 exists");
  assert_eq!(obj.remove("k6"), Some(ConfigValue::Bool(true)));
  expected.swap_remove(k6_idx);
  assert_object_matches(&obj, &expected);

  let (last_key, last_val) = expected.pop().expect("non-empty");
  assert_eq!(obj.remove(&last_key), Some(last_val));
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
  expected.swap_remove(4);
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

  // Remove first key while above threshold (swaps tail into index 0 and repairs index).
  let (first_key, first_val) = expected.swap_remove(0);
  assert_eq!(obj.remove(&first_key), Some(first_val));
  assert!(!obj.contains_key(&first_key));
  assert_eq!(obj.get(&first_key), None);
  assert_eq!(obj.get_mut(&first_key), None);
  assert_eq!(obj.remove(&first_key), None);
  assert_object_matches(&obj, &expected);

  // Remove middle key while above threshold.
  let mid_idx = expected.len() / 2;
  let (mid_key, mid_val) = expected.swap_remove(mid_idx);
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
    let (key, val) = expected.swap_remove(idx);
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
    let (key, val) = expected.swap_remove(idx);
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

#[test]
fn config_object_swap_remove_repairs_swapped_tail_index_above_threshold() {
  let mut expected: Vec<(String, ConfigValue)> = (0..20_i64).map(|i| (format!("k{i:02}"), ConfigValue::Int(i))).collect();
  let mut obj = ConfigObject::from_entries(expected.clone());
  assert_object_matches(&obj, &expected);

  // Remove first element ("k00"): tail ("k19") swaps into index 0.
  let (k0, v0) = expected.swap_remove(0);
  assert_eq!(obj.remove(&k0), Some(v0));
  assert_eq!(obj.as_slice()[0].0, "k19");
  assert_eq!(obj.get("k19"), Some(&ConfigValue::Int(19)));
  assert_object_matches(&obj, &expected);

  // Update the swapped-in tail element via both get_mut and insert.
  *obj.get_mut("k19").expect("k19 exists after swap") = ConfigValue::Int(190);
  expected[0].1 = ConfigValue::Int(190);
  assert_object_matches(&obj, &expected);

  obj.insert("k19", ConfigValue::Int(191));
  expected[0].1 = ConfigValue::Int(191);
  assert_object_matches(&obj, &expected);

  // Remove a middle element ("k09"): current tail ("k18") swaps into index 9.
  let mid_idx = expected.iter().position(|(k, _)| k == "k09").expect("k09 exists");
  let (km, vm) = expected.swap_remove(mid_idx);
  assert_eq!(obj.remove(&km), Some(vm));
  assert_eq!(obj.as_slice()[mid_idx].0, "k18");
  assert_eq!(obj.get("k18"), Some(&ConfigValue::Int(18)));
  assert_object_matches(&obj, &expected);

  // Remove the previously swapped-in elements ("k19" at index 0, then "k18" at mid_idx).
  let (swapped_a, val_a) = expected.swap_remove(0);
  assert_eq!(swapped_a, "k19");
  assert_eq!(obj.remove("k19"), Some(val_a));
  assert!(!obj.contains_key("k19"));
  assert_eq!(obj.get("k19"), None);
  assert_object_matches(&obj, &expected);

  let k18_idx = expected.iter().position(|(k, _)| k == "k18").expect("k18 exists");
  let (swapped_b, val_b) = expected.swap_remove(k18_idx);
  assert_eq!(swapped_b, "k18");
  assert_eq!(obj.remove("k18"), Some(val_b));
  assert!(!obj.contains_key("k18"));
  assert_object_matches(&obj, &expected);

  // Remove the current last element (no swap occurs).
  let (last_key, last_val) = expected.pop().expect("non-empty");
  assert_eq!(obj.remove(&last_key), Some(last_val));
  assert_object_matches(&obj, &expected);

  // Order-independent PartialEq holds against a freshly constructed ConfigObject in reversed order.
  let reversed_ref = ConfigObject::from_entries(expected.iter().rev().cloned().collect());
  assert_eq!(obj, reversed_ref);
}

#[test]
fn config_object_repeated_interleaved_mutations_across_threshold() {
  let mut obj = ConfigObject::new();
  let mut expected: Vec<(String, ConfigValue)> = Vec::new();

  // Populate 40 entries well above OBJECT_INDEX_THRESHOLD (8).
  for i in 0..40_i64 {
    let k = format!("item_{i:02}");
    let v = ConfigValue::Int(i);
    obj.insert(k.clone(), v.clone());
    expected.push((k, v));
  }
  assert_object_matches(&obj, &expected);

  // Repeatedly remove from front, middle, and back, updating swapped-in keys and inserting new ones.
  for round in 0..12_i64 {
    let front_idx = 0;
    let (fk, fv) = expected.swap_remove(front_idx);
    assert_eq!(obj.remove(&fk), Some(fv));
    assert_object_matches(&obj, &expected);

    let mid_idx = expected.len() / 2;
    let (mk, mv) = expected.swap_remove(mid_idx);
    assert_eq!(obj.remove(&mk), Some(mv));
    assert_object_matches(&obj, &expected);

    // Mutate the element that was just swapped into index 0.
    let swapped_key = expected[0].0.clone();
    let updated = ConfigValue::Int(10_000 + round);
    *obj.get_mut(&swapped_key).expect("swapped key exists") = updated.clone();
    expected[0].1 = updated;

    // Insert a fresh key and remove the tail.
    let fresh_key = format!("fresh_{round:02}");
    let fresh_val = ConfigValue::String(format!("r{round}"));
    obj.insert(fresh_key.clone(), fresh_val.clone());
    expected.push((fresh_key, fresh_val));

    let (lk, lv) = expected.pop().expect("non-empty");
    assert_eq!(obj.remove(&lk), Some(lv));
    assert_object_matches(&obj, &expected);
  }

  // Shrink from 16 -> 5 (crossing back below OBJECT_INDEX_THRESHOLD = 8), verifying every step.
  while expected.len() > 5 {
    let idx = expected.len() / 3;
    let (k, v) = expected.swap_remove(idx);
    assert_eq!(obj.remove(&k), Some(v));
    assert!(!obj.contains_key(&k));
    assert_object_matches(&obj, &expected);
  }

  // Verify lookups, updates, and order-independent equality after shrinking below threshold.
  let first_key = expected[0].0.clone();
  obj.insert(first_key, ConfigValue::Bool(true));
  expected[0].1 = ConfigValue::Bool(true);
  assert_object_matches(&obj, &expected);
  assert_eq!(obj, ConfigObject::from_entries(expected.iter().rev().cloned().collect()));
}

#[test]
fn config_object_from_entries_deduplicates_below_threshold() {
  use cordis_spec::dump_json;

  let raw = vec![
    ("a".into(), ConfigValue::Int(1)),
    ("b".into(), ConfigValue::Int(2)),
    ("a".into(), ConfigValue::Int(10)),
    ("c".into(), ConfigValue::Int(3)),
    ("b".into(), ConfigValue::Int(20)),
    ("a".into(), ConfigValue::Int(100)),
  ];
  let expected = vec![("a".into(), ConfigValue::Int(100)), ("b".into(), ConfigValue::Int(20)), ("c".into(), ConfigValue::Int(3))];

  let obj = ConfigObject::from_entries(raw.clone());
  assert_object_matches(&obj, &expected);

  let from_into: ConfigObject = raw.into();
  assert_object_matches(&from_into, &expected);
  assert_eq!(obj, from_into);

  // Must match an object built incrementally via insert (same first-occurrence order and values).
  let mut inserted = ConfigObject::new();
  for (k, v) in [("a", 1), ("b", 2), ("a", 10), ("c", 3), ("b", 20), ("a", 100)] {
    inserted.insert(k, ConfigValue::Int(v));
  }
  assert_eq!(obj, inserted);
  assert_eq!(dump_json(&ConfigValue::Object(obj.clone())), dump_json(&ConfigValue::Object(inserted)));

  // All-identical keys within threshold collapse to a single entry with the last value.
  let collapsed = ConfigObject::from_entries(vec![("dup".into(), ConfigValue::Int(1)), ("dup".into(), ConfigValue::Int(2)), ("dup".into(), ConfigValue::Int(3))]);
  assert_object_matches(&collapsed, &[("dup".into(), ConfigValue::Int(3))]);
}

#[test]
fn config_object_from_entries_deduplicates_above_threshold_and_collapses_below_threshold() {
  use cordis_spec::dump_json;

  // Case 1: >8 raw entries deduplicating to >8 unique entries (16 raw -> 11 unique).
  let mut raw_above = Vec::new();
  let mut expected_above = Vec::new();
  for i in 0..11_i64 {
    let k = format!("k{i:02}");
    raw_above.push((k.clone(), ConfigValue::Int(i)));
    expected_above.push((k, ConfigValue::Int(i)));
  }
  // Append duplicates for first, middle, and last keys (including repeated overwrites).
  raw_above.push(("k00".into(), ConfigValue::Int(100)));
  raw_above.push(("k05".into(), ConfigValue::Int(500)));
  raw_above.push(("k10".into(), ConfigValue::Int(1000)));
  raw_above.push(("k00".into(), ConfigValue::Int(101)));
  raw_above.push(("k05".into(), ConfigValue::Int(501)));
  expected_above[0].1 = ConfigValue::Int(101);
  expected_above[5].1 = ConfigValue::Int(501);
  expected_above[10].1 = ConfigValue::Int(1000);

  let obj_above = ConfigObject::from_entries(raw_above.clone());
  assert_object_matches(&obj_above, &expected_above);

  let mut inserted_above = ConfigObject::new();
  for (k, v) in raw_above {
    inserted_above.insert(k, v);
  }
  assert_eq!(obj_above, inserted_above);
  assert_eq!(dump_json(&ConfigValue::Object(obj_above)), dump_json(&ConfigValue::Object(inserted_above)));

  // Case 2: >8 raw entries (15 raw) deduplicating to <=8 unique entries (5 unique).
  let raw_collapsed: Vec<(String, ConfigValue)> = (0..15_i64).map(|i| (format!("u{}", i % 5), ConfigValue::Int(i))).collect();
  let mut expected_collapsed: Vec<(String, ConfigValue)> = (0..5_i64).map(|i| (format!("u{i}"), ConfigValue::Int(10 + i))).collect();
  let mut obj_collapsed = ConfigObject::from_entries(raw_collapsed);
  assert_object_matches(&obj_collapsed, &expected_collapsed);

  // Mutate, remove, and regrow across OBJECT_INDEX_THRESHOLD (8) to verify index invariant holds.
  assert_eq!(obj_collapsed.remove("u2"), Some(ConfigValue::Int(12)));
  expected_collapsed.swap_remove(2);
  assert_object_matches(&obj_collapsed, &expected_collapsed);

  for i in 0..8_i64 {
    let k = format!("grow_{i}");
    let v = ConfigValue::Int(200 + i);
    obj_collapsed.insert(k.clone(), v.clone());
    expected_collapsed.push((k, v));
    assert_object_matches(&obj_collapsed, &expected_collapsed);
  }

  // Case 3: >8 raw entries (12 raw) deduplicating to exact OBJECT_INDEX_THRESHOLD (8 unique).
  let mut raw_exact: Vec<(String, ConfigValue)> = (0..8_i64).map(|i| (format!("e{i}"), ConfigValue::Int(i))).collect();
  raw_exact.extend([("e0".into(), ConfigValue::Int(80)), ("e3".into(), ConfigValue::Int(83)), ("e7".into(), ConfigValue::Int(87)), ("e3".into(), ConfigValue::Int(830))]);
  let mut expected_exact: Vec<(String, ConfigValue)> = (0..8_i64).map(|i| (format!("e{i}"), ConfigValue::Int(i))).collect();
  expected_exact[0].1 = ConfigValue::Int(80);
  expected_exact[3].1 = ConfigValue::Int(830);
  expected_exact[7].1 = ConfigValue::Int(87);

  let mut obj_exact = ConfigObject::from_entries(raw_exact);
  assert_object_matches(&obj_exact, &expected_exact);
  obj_exact.insert("e8", ConfigValue::Int(88));
  expected_exact.push(("e8".into(), ConfigValue::Int(88)));
  assert_object_matches(&obj_exact, &expected_exact);
}

#[test]
fn config_object_swap_remove_on_large_deduplicated_object_and_threshold_crossing() {
  use cordis_spec::dump_json;

  // 12 unique keys with duplicates at front, middle, and tail (previously orphaned on swap_remove).
  let mut raw: Vec<(String, ConfigValue)> = (0..12_i64).map(|i| (format!("k{i:02}"), ConfigValue::Int(i))).collect();
  raw.extend([
    ("k00".into(), ConfigValue::Int(100)),
    ("k06".into(), ConfigValue::Int(600)),
    ("k11".into(), ConfigValue::Int(1100)),
    ("k01".into(), ConfigValue::Int(101)),
    ("k11".into(), ConfigValue::Int(1111)),
  ]);

  let mut expected: Vec<(String, ConfigValue)> = (0..12_i64).map(|i| (format!("k{i:02}"), ConfigValue::Int(i))).collect();
  expected[0].1 = ConfigValue::Int(100);
  expected[1].1 = ConfigValue::Int(101);
  expected[6].1 = ConfigValue::Int(600);
  expected[11].1 = ConfigValue::Int(1111);

  let mut obj = ConfigObject::from_entries(raw);
  assert_object_matches(&obj, &expected);

  // Remove entries from front, middle, and back across OBJECT_INDEX_THRESHOLD (12 -> 0).
  let indices = [0, 5, 9, 0, 3, 0, 2, 0, 1, 0, 0, 0];
  for idx in indices {
    let (key, val) = expected.swap_remove(idx);
    assert_eq!(obj.remove(&key), Some(val));
    assert!(!obj.contains_key(&key));
    assert_eq!(obj.get(&key), None);
    assert_eq!(obj.remove(&key), None);
    assert_object_matches(&obj, &expected);

    // Deref slice, PartialEq (order-independent), JSON serialization, and postcard must all agree.
    let deref_slice: &[(String, ConfigValue)] = &obj;
    assert_eq!(deref_slice, expected.as_slice());

    let reference = ConfigObject::from_entries(expected.clone());
    let reversed_reference = ConfigObject::from_entries(expected.iter().rev().cloned().collect());
    assert_eq!(obj, reference);
    assert_eq!(obj, reversed_reference);
    assert_eq!(dump_json(&ConfigValue::Object(obj.clone())), dump_json(&ConfigValue::Object(reference)));

    let encoded = postcard::to_allocvec(&obj).expect("encode ConfigObject");
    let decoded: ConfigObject = postcard::from_bytes(&encoded).expect("decode ConfigObject");
    assert_eq!(decoded, obj);
    assert_eq!(decoded.as_slice(), expected.as_slice());
  }
  assert!(obj.is_empty());
}

#[test]
fn config_object_and_json_deserialization_deduplicate_repeated_keys() {
  use cordis_spec::dump_json;
  use serde::ser::{Serialize, SerializeMap, Serializer};

  struct RawJsonObj<'a>(&'a [(&'a str, i64)]);
  impl Serialize for RawJsonObj<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
      let mut m = s.serialize_map(Some(self.0.len()))?;
      for (k, v) in self.0 {
        m.serialize_entry(k, v)?;
      }
      m.end()
    }
  }

  // 1. JSON deserialization via JsonValVisitor::visit_map below threshold.
  let small_pairs = [("x", 1), ("y", 2), ("x", 3), ("z", 4), ("y", 5)];
  let small_val = ConfigValue::to_value(&RawJsonObj(&small_pairs)).expect("deserialize small JSON object");
  let small_expected = vec![("x".into(), ConfigValue::Int(3)), ("y".into(), ConfigValue::Int(5)), ("z".into(), ConfigValue::Int(4))];
  assert_object_matches(small_val.as_object_ref().expect("object"), &small_expected);

  // 2. JSON deserialization via JsonValVisitor::visit_map above threshold (>8 unique).
  let large_pairs = [("k0", 0), ("k1", 1), ("k2", 2), ("k3", 3), ("k4", 4), ("k5", 5), ("k6", 6), ("k7", 7), ("k8", 8), ("k9", 9), ("k0", 100), ("k9", 900)];
  let mut large_val = ConfigValue::to_value(&RawJsonObj(&large_pairs)).expect("deserialize large JSON object");
  let mut large_expected = vec![
    ("k0".into(), ConfigValue::Int(100)),
    ("k1".into(), ConfigValue::Int(1)),
    ("k2".into(), ConfigValue::Int(2)),
    ("k3".into(), ConfigValue::Int(3)),
    ("k4".into(), ConfigValue::Int(4)),
    ("k5".into(), ConfigValue::Int(5)),
    ("k6".into(), ConfigValue::Int(6)),
    ("k7".into(), ConfigValue::Int(7)),
    ("k8".into(), ConfigValue::Int(8)),
    ("k9".into(), ConfigValue::Int(900)),
  ];
  assert_object_matches(large_val.as_object_ref().expect("object"), &large_expected);

  // Removing a previously duplicated key from the deserialized JSON object must leave no orphans.
  assert_eq!(large_val.remove_field("k0"), Some(ConfigValue::Int(100)));
  large_expected.swap_remove(0);
  assert_object_matches(large_val.as_object_ref().expect("object"), &large_expected);

  // 3. JSON deserialization with >8 raw entries collapsing to <=8 unique entries.
  let collapsed_pairs = [("a", 1), ("b", 2), ("c", 3), ("a", 4), ("b", 5), ("c", 6), ("a", 7), ("b", 8), ("c", 9), ("d", 10)];
  let collapsed_val = ConfigValue::to_value(&RawJsonObj(&collapsed_pairs)).expect("deserialize collapsed JSON object");
  let collapsed_expected = vec![("a".into(), ConfigValue::Int(7)), ("b".into(), ConfigValue::Int(8)), ("c".into(), ConfigValue::Int(9)), ("d".into(), ConfigValue::Int(10))];
  assert_object_matches(collapsed_val.as_object_ref().expect("object"), &collapsed_expected);

  // 4. ConfigObject::deserialize with duplicate keys via postcard and serde_json.
  let raw_entries: Vec<(String, ConfigValue)> = vec![
    ("k0".into(), ConfigValue::Int(0)),
    ("k1".into(), ConfigValue::Int(1)),
    ("k2".into(), ConfigValue::Int(2)),
    ("k3".into(), ConfigValue::Int(3)),
    ("k4".into(), ConfigValue::Int(4)),
    ("k5".into(), ConfigValue::Int(5)),
    ("k6".into(), ConfigValue::Int(6)),
    ("k7".into(), ConfigValue::Int(7)),
    ("k8".into(), ConfigValue::Int(8)),
    ("k0".into(), ConfigValue::Int(90)),
    ("k8".into(), ConfigValue::Int(98)),
  ];
  let expected_deser = vec![
    ("k0".into(), ConfigValue::Int(90)),
    ("k1".into(), ConfigValue::Int(1)),
    ("k2".into(), ConfigValue::Int(2)),
    ("k3".into(), ConfigValue::Int(3)),
    ("k4".into(), ConfigValue::Int(4)),
    ("k5".into(), ConfigValue::Int(5)),
    ("k6".into(), ConfigValue::Int(6)),
    ("k7".into(), ConfigValue::Int(7)),
    ("k8".into(), ConfigValue::Int(98)),
  ];

  let postcard_bytes = postcard::to_allocvec(&raw_entries).expect("encode raw entries");
  let decoded_postcard: ConfigObject = postcard::from_bytes(&postcard_bytes).expect("decode ConfigObject from postcard");
  assert_object_matches(&decoded_postcard, &expected_deser);

  let json_entries = serde_json::to_string(&raw_entries).expect("encode raw entries as JSON");
  let decoded_json: ConfigObject = serde_json::from_str(&json_entries).expect("decode ConfigObject from JSON");
  assert_object_matches(&decoded_json, &expected_deser);
  assert_eq!(decoded_postcard, decoded_json);
  assert_eq!(dump_json(&ConfigValue::Object(decoded_postcard)), dump_json(&ConfigValue::Object(decoded_json)));
}
