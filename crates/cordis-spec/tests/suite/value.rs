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
  assert_eq!(obj.as_slice(), inserted.as_slice());

  // All-identical keys within threshold collapse to a single entry with the last value.
  let collapsed = ConfigObject::from_entries(vec![("dup".into(), ConfigValue::Int(1)), ("dup".into(), ConfigValue::Int(2)), ("dup".into(), ConfigValue::Int(3))]);
  assert_object_matches(&collapsed, &[("dup".into(), ConfigValue::Int(3))]);
}

#[test]
fn config_object_from_entries_deduplicates_above_threshold_and_collapses_below_threshold() {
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
  assert_eq!(obj_above.as_slice(), inserted_above.as_slice());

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
    assert_eq!(obj.as_slice(), reference.as_slice());

    let encoded = postcard::to_allocvec(&obj).expect("encode ConfigObject");
    let decoded: ConfigObject = postcard::from_bytes(&encoded).expect("decode ConfigObject");
    assert_eq!(decoded, obj);
    assert_eq!(decoded.as_slice(), expected.as_slice());
  }
  assert!(obj.is_empty());
}

#[test]
fn config_object_postcard_deserialization_deduplicates_repeated_keys() {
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
}

#[test]
fn config_object_small_edge_cases_empty_single_and_pair() {
  // Empty object.
  let mut empty = ConfigObject::from_entries(Vec::new());
  assert_object_matches(&empty, &[]);
  assert_eq!(empty.remove("anything"), None);
  assert_eq!(empty.get_mut("anything"), None);

  // Single entry: insert, overwrite, get_mut, remove (no tail swap), re-insert.
  empty.insert("only", ConfigValue::Int(1));
  assert_object_matches(&empty, &[("only".into(), ConfigValue::Int(1))]);
  empty.insert("only", ConfigValue::Int(2));
  assert_object_matches(&empty, &[("only".into(), ConfigValue::Int(2))]);
  *empty.get_mut("only").unwrap() = ConfigValue::Int(3);
  assert_eq!(empty.remove("only"), Some(ConfigValue::Int(3)));
  assert_object_matches(&empty, &[]);
  assert_eq!(empty.remove("only"), None);

  // Two entries: remove first (tail swaps into index 0), verify swapped element lookup and removal.
  let mut pair = ConfigObject::from_entries(vec![("first".into(), ConfigValue::Int(10)), ("second".into(), ConfigValue::Int(20))]);
  assert_eq!(pair.remove("first"), Some(ConfigValue::Int(10)));
  assert_object_matches(&pair, &[("second".into(), ConfigValue::Int(20))]);
  *pair.get_mut("second").unwrap() = ConfigValue::Int(21);
  assert_eq!(pair.remove("second"), Some(ConfigValue::Int(21)));
  assert_object_matches(&pair, &[]);
}

#[test]
fn config_object_large_scale_lookup_dedup_swap_remove_and_order() {
  const N: usize = 2_000;
  let mut raw: Vec<(String, ConfigValue)> = Vec::with_capacity(N + 400);
  let mut expected: Vec<(String, ConfigValue)> = Vec::with_capacity(N);
  for i in 0..N {
    let k = format!("key_{i:04}");
    let v = ConfigValue::Int(i as i64);
    raw.push((k.clone(), v.clone()));
    expected.push((k, v));
  }
  // Interleave duplicate overwrites at front, middle, and tail positions.
  for step in 0..400 {
    let target = (step * 5) % N;
    let new_val = ConfigValue::Int(100_000 + step as i64);
    raw.push((format!("key_{target:04}"), new_val.clone()));
    expected[target].1 = new_val;
  }

  let mut obj = ConfigObject::from_entries(raw);
  assert_object_matches(&obj, &expected);

  // Verify O(1) lookup, get_mut, and swap-remove index maintenance across 500 removals.
  for round in 0..500 {
    let idx = match round % 3 {
      0 => 0,
      1 => expected.len() / 2,
      _ => expected.len() - 1,
    };
    let (key, val) = expected.swap_remove(idx);
    assert_eq!(obj.remove(&key), Some(val));
    assert!(!obj.contains_key(&key));
    assert_eq!(obj.get(&key), None);

    // If a tail element was swapped into `idx`, verify its updated index via get & get_mut.
    if idx < expected.len() {
      let swapped_key = expected[idx].0.clone();
      let bumped = ConfigValue::Int(200_000 + round as i64);
      *obj.get_mut(&swapped_key).expect("swapped tail must remain indexed") = bumped.clone();
      expected[idx].1 = bumped;
    }
  }
  assert_object_matches(&obj, &expected);

  // Re-insert previously removed keys and verify insertion order appends at the end.
  for i in 0..50 {
    let key = format!("reinserted_{i:02}");
    let val = ConfigValue::String(format!("v{i}"));
    obj.insert(key.clone(), val.clone());
    expected.push((key, val));
  }
  assert_object_matches(&obj, &expected);
}

#[test]
fn config_object_clone_preserves_hash_state_and_mutates_independently() {
  let original = ConfigObject::from_entries((0..64_i64).map(|i| (format!("c_{i:02}"), ConfigValue::Int(i))).collect());
  let mut cloned = original.clone();

  assert_eq!(cloned, original);
  assert_eq!(cloned.as_slice(), original.as_slice());

  // Mutate, remove, and insert on the clone; original must remain intact.
  assert_eq!(cloned.remove("c_00"), Some(ConfigValue::Int(0)));
  assert_eq!(cloned.remove("c_31"), Some(ConfigValue::Int(31)));
  *cloned.get_mut("c_63").expect("swapped tail in clone") = ConfigValue::Int(6300);
  cloned.insert("brand_new", ConfigValue::Bool(true));

  assert_eq!(original.len(), 64);
  assert_eq!(original.get("c_00"), Some(&ConfigValue::Int(0)));
  assert_eq!(original.get("c_31"), Some(&ConfigValue::Int(31)));
  assert_eq!(original.get("c_63"), Some(&ConfigValue::Int(63)));
  assert!(!original.contains_key("brand_new"));

  assert!(!cloned.contains_key("c_00"));
  assert!(!cloned.contains_key("c_31"));
  assert_eq!(cloned.get("c_63"), Some(&ConfigValue::Int(6300)));
  assert_eq!(cloned.get("brand_new"), Some(&ConfigValue::Bool(true)));
}

#[test]
fn config_object_serde_roundtrip_preserves_order_and_supports_post_decode_mutations() {
  let entries: Vec<(String, ConfigValue)> = (0..128_i64)
    .map(|i| {
      let val = match i % 4 {
        0 => ConfigValue::Int(i),
        1 => ConfigValue::String(format!("s_{i}")),
        2 => ConfigValue::Bool(i % 8 == 2),
        _ => ConfigValue::Array(vec![ConfigValue::Int(i), ConfigValue::Null]),
      };
      (format!("field_{:03}", 127 - i), val)
    })
    .collect();

  let obj = ConfigObject::from_entries(entries.clone());
  let bytes = postcard::to_allocvec(&obj).expect("encode large ConfigObject");
  let (mut decoded, trailing): (ConfigObject, _) = postcard::take_from_bytes(&bytes).expect("decode large ConfigObject");
  assert!(trailing.is_empty());
  assert_object_matches(&decoded, &entries);

  // Verify post-deserialization index works for remove + insert + get_mut.
  let mut expected = entries;
  let (rm_key, rm_val) = expected.swap_remove(0);
  assert_eq!(decoded.remove(&rm_key), Some(rm_val));
  *decoded.get_mut(&expected[0].0).expect("swapped tail after decode") = ConfigValue::String("mutated".into());
  expected[0].1 = ConfigValue::String("mutated".into());
  decoded.insert("appended", ConfigValue::Int(999));
  expected.push(("appended".into(), ConfigValue::Int(999)));
  assert_object_matches(&decoded, &expected);
}

#[test]
fn deep_equal_exact_int_float_boundaries_and_equivalence() {
  use cordis_spec::value::deep_equal;

  let pow53: i64 = 1_i64 << 53; // 9007199254740992
  let pow53_f: f64 = 9_007_199_254_740_992.0;
  let pow63_f: f64 = 9_223_372_036_854_775_808.0; // 2^63 (out of i64 range)
  let max_exact_i64_f: f64 = 9_223_372_036_854_774_784.0; // 2^63 - 1024
  let min_i64_f: f64 = -9_223_372_036_854_775_808.0; // -2^63 == i64::MIN
  let below_min_i64_f: f64 = -9_223_372_036_854_777_856.0; // -2^63 - 2048

  // Exact matches across Int and Float.
  let eq_pairs = [
    (ConfigValue::Int(0), ConfigValue::Float(0.0)),
    (ConfigValue::Int(0), ConfigValue::Float(-0.0)),
    (ConfigValue::Int(42), ConfigValue::Float(42.0)),
    (ConfigValue::Int(-42), ConfigValue::Float(-42.0)),
    (ConfigValue::Int(pow53), ConfigValue::Float(pow53_f)),
    (ConfigValue::Int(-pow53), ConfigValue::Float(-pow53_f)),
    (ConfigValue::Int(9_223_372_036_854_774_784), ConfigValue::Float(max_exact_i64_f)),
    (ConfigValue::Int(i64::MIN), ConfigValue::Float(min_i64_f)),
  ];
  for (a, b) in &eq_pairs {
    assert!(deep_equal(a, b), "expected deep_equal({a:?}, {b:?})");
    assert!(deep_equal(b, a), "expected deep_equal({b:?}, {a:?})");
    assert_eq!(a, b);
    assert_eq!(b, a);
  }

  // Must NOT match when precision loss or out-of-range rounding would otherwise equate them.
  let ne_pairs = [
    (ConfigValue::Int(pow53 + 1), ConfigValue::Float(pow53_f)),
    (ConfigValue::Int(-pow53 - 1), ConfigValue::Float(-pow53_f)),
    (ConfigValue::Int(i64::MAX), ConfigValue::Float(pow63_f)),
    (ConfigValue::Int(i64::MAX), ConfigValue::Float(max_exact_i64_f)),
    (ConfigValue::Int(i64::MIN + 1), ConfigValue::Float(min_i64_f)),
    (ConfigValue::Int(i64::MIN), ConfigValue::Float(below_min_i64_f)),
    (ConfigValue::Int(0), ConfigValue::Float(f64::MIN_POSITIVE)),
    (ConfigValue::Int(0), ConfigValue::Float(-f64::MIN_POSITIVE)),
    (ConfigValue::Int(1), ConfigValue::Float(1.5)),
    (ConfigValue::Int(-1), ConfigValue::Float(-1.5)),
    (ConfigValue::Int(0), ConfigValue::Float(f64::NAN)),
    (ConfigValue::Int(i64::MAX), ConfigValue::Float(f64::INFINITY)),
    (ConfigValue::Int(i64::MIN), ConfigValue::Float(f64::NEG_INFINITY)),
  ];
  for (a, b) in &ne_pairs {
    assert!(!deep_equal(a, b), "expected !deep_equal({a:?}, {b:?})");
    assert!(!deep_equal(b, a), "expected !deep_equal({b:?}, {a:?})");
    assert_ne!(a, b);
    assert_ne!(b, a);
  }

  // Verify reflexivity, symmetry, and transitivity across all boundary values.
  let samples = [
    ConfigValue::Int(i64::MIN),
    ConfigValue::Int(i64::MIN + 1),
    ConfigValue::Int(-pow53 - 1),
    ConfigValue::Int(-pow53),
    ConfigValue::Int(-1),
    ConfigValue::Int(0),
    ConfigValue::Int(1),
    ConfigValue::Int(pow53 - 1),
    ConfigValue::Int(pow53),
    ConfigValue::Int(pow53 + 1),
    ConfigValue::Int(9_223_372_036_854_774_784),
    ConfigValue::Int(i64::MAX),
    ConfigValue::Float(below_min_i64_f),
    ConfigValue::Float(min_i64_f),
    ConfigValue::Float(-pow53_f),
    ConfigValue::Float(-1.5),
    ConfigValue::Float(-0.0),
    ConfigValue::Float(0.0),
    ConfigValue::Float(1.5),
    ConfigValue::Float(pow53_f),
    ConfigValue::Float(max_exact_i64_f),
    ConfigValue::Float(pow63_f),
    ConfigValue::Float(f64::NAN),
    ConfigValue::Float(f64::INFINITY),
    ConfigValue::Float(f64::NEG_INFINITY),
  ];
  for a in &samples {
    assert_eq!(a, a, "reflexivity failed for {a:?}");
    for b in &samples {
      assert_eq!(a == b, b == a, "symmetry failed for {a:?} vs {b:?}");
      if a == b {
        for c in &samples {
          if b == c {
            assert_eq!(a, c, "transitivity failed for {a:?} == {b:?} == {c:?}");
          }
        }
      }
    }
  }
}

fn drop_iteratively(root: ConfigValue) {
  let mut stack = vec![root];
  while let Some(val) = stack.pop() {
    match val {
      ConfigValue::Array(items) => stack.extend(items),
      ConfigValue::Object(obj) => stack.extend(obj.into_entries().into_iter().map(|(_, v)| v)),
      _ => {}
    }
  }
}

fn nested_array(depth: usize, leaf: ConfigValue) -> ConfigValue {
  let mut val = leaf;
  for i in 0..depth {
    val = ConfigValue::Array(vec![ConfigValue::Int(i as i64), val]);
  }
  val
}

fn nested_object(depth: usize, leaf: ConfigValue, reverse_keys: bool) -> ConfigObject {
  let mut val = leaf;
  let mut root = ConfigObject::new();
  for i in 0..depth {
    let mut obj = ConfigObject::new();
    if reverse_keys {
      obj.insert("child", val);
      obj.insert("depth", ConfigValue::Float(i as f64));
    } else {
      obj.insert("depth", ConfigValue::Int(i as i64));
      obj.insert("child", val);
    }
    if i + 1 == depth {
      root = obj;
      break;
    }
    val = ConfigValue::Object(obj);
  }
  root
}

fn nested_alternating(depth: usize, leaf: ConfigValue) -> ConfigValue {
  let mut val = leaf;
  for i in 0..depth {
    val = if i % 2 == 0 {
      let mut obj = ConfigObject::new();
      obj.insert("step", ConfigValue::Int(i as i64));
      obj.insert("next", val);
      ConfigValue::Object(obj)
    } else {
      ConfigValue::Array(vec![val, ConfigValue::Bool(i % 4 == 1)])
    };
  }
  val
}

#[test]
fn deep_equal_deeply_nested_arrays_without_stack_overflow() {
  use cordis_spec::value::deep_equal;

  const DEPTH: usize = 5_000;
  let a = nested_array(DEPTH, ConfigValue::Int(42));
  let b = nested_array(DEPTH, ConfigValue::Float(42.0));
  let c = nested_array(DEPTH, ConfigValue::Int(43));
  let nan_a = nested_array(DEPTH, ConfigValue::Float(f64::NAN));
  let nan_b = nested_array(DEPTH, ConfigValue::Float(f64::NAN));

  assert!(deep_equal(&a, &b));
  assert_eq!(a, b);
  assert!(!deep_equal(&a, &c));
  assert_ne!(a, c);
  assert!(deep_equal(&nan_a, &nan_b));
  assert_eq!(nan_a, nan_b);

  // Array order sensitivity at depth.
  let ordered_a = nested_array(DEPTH, ConfigValue::Array(vec![ConfigValue::Int(1), ConfigValue::Int(2)]));
  let ordered_b = nested_array(DEPTH, ConfigValue::Array(vec![ConfigValue::Int(2), ConfigValue::Int(1)]));
  assert!(!deep_equal(&ordered_a, &ordered_b));
  assert_ne!(ordered_a, ordered_b);

  for v in [a, b, c, nan_a, nan_b, ordered_a, ordered_b] {
    drop_iteratively(v);
  }
}

#[test]
fn deep_equal_deeply_nested_objects_without_stack_overflow() {
  use cordis_spec::value::deep_equal;

  const DEPTH: usize = 5_000;
  let obj_a = nested_object(DEPTH, ConfigValue::String("leaf".into()), false);
  let obj_b = nested_object(DEPTH, ConfigValue::String("leaf".into()), true);
  let obj_c = nested_object(DEPTH, ConfigValue::String("other".into()), true);

  assert_eq!(obj_a, obj_b);
  assert_ne!(obj_a, obj_c);

  let val_a = ConfigValue::Object(obj_a);
  let val_b = ConfigValue::Object(obj_b);
  let val_c = ConfigValue::Object(obj_c);

  assert!(deep_equal(&val_a, &val_b));
  assert_eq!(val_a, val_b);
  assert!(!deep_equal(&val_a, &val_c));
  assert_ne!(val_a, val_c);

  for v in [val_a, val_b, val_c] {
    drop_iteratively(v);
  }
}

#[test]
fn deep_equal_deeply_nested_alternating_array_object_without_stack_overflow() {
  use cordis_spec::value::deep_equal;

  const DEPTH: usize = 5_000;
  let a = nested_alternating(DEPTH, ConfigValue::Int(7));
  let b = nested_alternating(DEPTH, ConfigValue::Float(7.0));
  let c = nested_alternating(DEPTH, ConfigValue::Int(8));

  assert!(deep_equal(&a, &b));
  assert_eq!(a, b);
  assert!(!deep_equal(&a, &c));
  assert_ne!(a, c);

  for v in [a, b, c] {
    drop_iteratively(v);
  }
}

#[test]
fn config_object_remove_preserves_swapped_key_index_integrity() {
  let mut obj =
    ConfigObject::from_entries(vec![("alpha".into(), ConfigValue::Int(1)), ("beta".into(), ConfigValue::Int(2)), ("gamma".into(), ConfigValue::Int(3)), ("delta".into(), ConfigValue::Int(4))]);

  // Removing "alpha" at index 0 swaps tail "delta" into index 0.
  assert_eq!(obj.remove("alpha"), Some(ConfigValue::Int(1)));
  assert!(!obj.contains_key("alpha"));
  assert_eq!(obj.get("alpha"), None);
  assert_eq!(obj.as_slice()[0].0, "delta");
  assert!(obj.contains_key("delta"));
  assert_eq!(obj.get("delta"), Some(&ConfigValue::Int(4)));

  // Mutating and overwriting the swapped-in key must update slot 0 in place without duplicating.
  *obj.get_mut("delta").expect("swapped-in key must be indexed") = ConfigValue::Int(40);
  assert_eq!(obj.as_slice()[0], ("delta".into(), ConfigValue::Int(40)));
  obj.insert("delta", ConfigValue::Int(400));
  assert_eq!(obj.len(), 3);
  assert_eq!(obj.get("delta"), Some(&ConfigValue::Int(400)));
  assert_eq!(obj.as_slice()[0], ("delta".into(), ConfigValue::Int(400)));

  // Removing "beta" swaps "gamma" into index 1, then removing "delta" swaps "gamma" again into index 0.
  assert_eq!(obj.remove("beta"), Some(ConfigValue::Int(2)));
  assert_eq!(obj.get("gamma"), Some(&ConfigValue::Int(3)));
  assert_eq!(obj.remove("delta"), Some(ConfigValue::Int(400)));
  assert_eq!(obj.len(), 1);
  assert_eq!(obj.as_slice()[0], ("gamma".into(), ConfigValue::Int(3)));
  assert_eq!(obj.get("gamma"), Some(&ConfigValue::Int(3)));
  assert_eq!(obj.remove("gamma"), Some(ConfigValue::Int(3)));
  assert!(obj.is_empty());
}

#[derive(Clone)]
enum RawInput {
  Unit,
  None,
  Bool(bool),
  I64(i64),
  U64(u64),
  F64(f64),
  Str(&'static str),
  String(String),
  Seq(Vec<RawInput>),
  Map(Vec<(String, RawInput)>),
}

impl<'de> serde::de::IntoDeserializer<'de, serde::de::value::Error> for RawInput {
  type Deserializer = Self;
  fn into_deserializer(self) -> Self {
    self
  }
}

impl<'de> serde::Deserializer<'de> for RawInput {
  type Error = serde::de::value::Error;

  fn deserialize_any<V: serde::de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    match self {
      Self::Unit => visitor.visit_unit(),
      Self::None => visitor.visit_none(),
      Self::Bool(v) => visitor.visit_bool(v),
      Self::I64(v) => visitor.visit_i64(v),
      Self::U64(v) => visitor.visit_u64(v),
      Self::F64(v) => visitor.visit_f64(v),
      Self::Str(v) => visitor.visit_str(v),
      Self::String(v) => visitor.visit_string(v),
      Self::Seq(v) => visitor.visit_seq(serde::de::value::SeqDeserializer::new(v.into_iter())),
      Self::Map(v) => visitor.visit_map(serde::de::value::MapDeserializer::new(v.into_iter())),
    }
  }

  serde::forward_to_deserialize_any! {
    bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
    bytes byte_buf option unit unit_struct newtype_struct seq tuple
    tuple_struct map struct enum identifier ignored_any
  }
}

fn decode_lenient(input: RawInput) -> Result<ConfigValue, serde::de::value::Error> {
  let v: cordis_spec::UntaggedConfigValue = serde::Deserialize::deserialize(input)?;
  Ok(v.0)
}

fn decode_strict(input: RawInput) -> Result<ConfigValue, serde::de::value::Error> {
  let v: cordis_spec::value::UntaggedConfigValue<true> = serde::Deserialize::deserialize(input)?;
  Ok(v.0)
}

#[test]
fn untagged_config_value_decodes_all_scalar_variants_in_lenient_and_strict_modes() {
  let cases = [
    (RawInput::Unit, ConfigValue::Null),
    (RawInput::None, ConfigValue::Null),
    (RawInput::Bool(true), ConfigValue::Bool(true)),
    (RawInput::Bool(false), ConfigValue::Bool(false)),
    (RawInput::I64(i64::MIN), ConfigValue::Int(i64::MIN)),
    (RawInput::I64(-42), ConfigValue::Int(-42)),
    (RawInput::I64(0), ConfigValue::Int(0)),
    (RawInput::I64(42), ConfigValue::Int(42)),
    (RawInput::I64(i64::MAX), ConfigValue::Int(i64::MAX)),
    (RawInput::U64(0), ConfigValue::Int(0)),
    (RawInput::U64(99), ConfigValue::Int(99)),
    (RawInput::U64(i64::MAX as u64), ConfigValue::Int(i64::MAX)),
    (RawInput::F64(-3.25), ConfigValue::Float(-3.25)),
    (RawInput::F64(1.5), ConfigValue::Float(1.5)),
    (RawInput::Str("borrowed"), ConfigValue::String("borrowed".into())),
    (RawInput::String("owned".into()), ConfigValue::String("owned".into())),
  ];
  for (input, expected) in cases {
    assert_eq!(decode_lenient(input.clone()).expect("lenient decode"), expected);
    assert_eq!(decode_strict(input).expect("strict decode"), expected);
  }
}

#[test]
fn untagged_config_value_decodes_nested_arrays_and_objects() {
  let input = RawInput::Map(vec![
    ("empty_arr".into(), RawInput::Seq(vec![])),
    ("empty_obj".into(), RawInput::Map(vec![])),
    (
      "items".into(),
      RawInput::Seq(vec![
        RawInput::None,
        RawInput::U64(i64::MAX as u64),
        RawInput::Map(vec![("nested_str".into(), RawInput::String("ok".into())), ("nested_arr".into(), RawInput::Seq(vec![RawInput::Bool(true), RawInput::F64(2.5)]))]),
      ]),
    ),
  ]);
  let expected = ConfigValue::object(vec![
    ("empty_arr".into(), ConfigValue::Array(vec![])),
    ("empty_obj".into(), ConfigValue::object(vec![])),
    (
      "items".into(),
      ConfigValue::Array(vec![
        ConfigValue::Null,
        ConfigValue::Int(i64::MAX),
        ConfigValue::object(vec![("nested_str".into(), ConfigValue::String("ok".into())), ("nested_arr".into(), ConfigValue::Array(vec![ConfigValue::Bool(true), ConfigValue::Float(2.5)]))]),
      ]),
    ),
  ]);

  assert_eq!(decode_lenient(input.clone()).expect("lenient nested"), expected);
  assert_eq!(decode_strict(input).expect("strict nested"), expected);
}

#[test]
fn untagged_config_value_rejects_u64_above_i64_max() {
  let max_ok = RawInput::U64(i64::MAX as u64);
  assert_eq!(decode_lenient(max_ok.clone()).expect("lenient i64::MAX"), ConfigValue::Int(i64::MAX));
  assert_eq!(decode_strict(max_ok).expect("strict i64::MAX"), ConfigValue::Int(i64::MAX));

  let overflow_cases =
    [RawInput::U64((i64::MAX as u64) + 1), RawInput::U64(u64::MAX), RawInput::Seq(vec![RawInput::U64((i64::MAX as u64) + 1)]), RawInput::Map(vec![("big".into(), RawInput::U64(u64::MAX))])];
  for input in overflow_cases {
    let err_lenient = decode_lenient(input.clone()).unwrap_err().to_string();
    assert!(err_lenient.contains("exceeds i64::MAX"), "unexpected lenient error: {err_lenient}");
    let err_strict = decode_strict(input).unwrap_err().to_string();
    assert!(err_strict.contains("exceeds i64::MAX"), "unexpected strict error: {err_strict}");
  }
}

#[test]
fn untagged_config_value_rejects_excessive_nesting_depth() {
  use cordis_spec::schema::MAX_SCHEMA_DEPTH;

  let build_seq = |depth: usize| {
    let mut v = RawInput::I64(1);
    for _ in 0..depth {
      v = RawInput::Seq(vec![v]);
    }
    v
  };
  let build_map = |depth: usize| {
    let mut v = RawInput::I64(1);
    for _ in 0..depth {
      v = RawInput::Map(vec![("k".into(), v)]);
    }
    v
  };
  let build_mixed = |depth: usize| {
    let mut v = RawInput::Bool(true);
    for i in 0..depth {
      v = if i % 2 == 0 { RawInput::Seq(vec![v]) } else { RawInput::Map(vec![("k".into(), v)]) };
    }
    v
  };

  // Exact MAX_SCHEMA_DEPTH succeeds for arrays, maps, and mixed nesting.
  for ok_input in [build_seq(MAX_SCHEMA_DEPTH), build_map(MAX_SCHEMA_DEPTH), build_mixed(MAX_SCHEMA_DEPTH)] {
    assert!(decode_lenient(ok_input.clone()).is_ok());
    assert!(decode_strict(ok_input).is_ok());
  }

  // Exceeding MAX_SCHEMA_DEPTH fails cleanly with a serde error.
  for too_deep in [build_seq(MAX_SCHEMA_DEPTH + 1), build_map(MAX_SCHEMA_DEPTH + 1), build_mixed(MAX_SCHEMA_DEPTH + 1), build_seq(MAX_SCHEMA_DEPTH + 32), build_map(MAX_SCHEMA_DEPTH + 32)] {
    let err_lenient = decode_lenient(too_deep.clone()).unwrap_err().to_string();
    assert!(err_lenient.contains("nesting depth exceeded"), "unexpected lenient error: {err_lenient}");
    let err_strict = decode_strict(too_deep).unwrap_err().to_string();
    assert!(err_strict.contains("nesting depth exceeded"), "unexpected strict error: {err_strict}");
  }
}

struct ForgedSeqAccess {
  hint: Option<usize>,
  items: std::vec::IntoIter<RawInput>,
}
impl<'de> serde::de::SeqAccess<'de> for ForgedSeqAccess {
  type Error = serde::de::value::Error;
  fn next_element_seed<T: serde::de::DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error> {
    match self.items.next() {
      Some(item) => seed.deserialize(item).map(Some),
      None => Ok(None),
    }
  }
  fn size_hint(&self) -> Option<usize> {
    self.hint
  }
}

struct ForgedMapAccess {
  hint: Option<usize>,
  entries: std::vec::IntoIter<(String, RawInput)>,
  pending: Option<RawInput>,
}
impl<'de> serde::de::MapAccess<'de> for ForgedMapAccess {
  type Error = serde::de::value::Error;
  fn next_key_seed<K: serde::de::DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error> {
    match self.entries.next() {
      Some((k, v)) => {
        self.pending = Some(v);
        seed.deserialize(RawInput::String(k)).map(Some)
      }
      None => Ok(None),
    }
  }
  fn next_value_seed<V: serde::de::DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Self::Error> {
    let v = self.pending.take().expect("next_value_seed called without next_key_seed");
    seed.deserialize(v)
  }
  fn size_hint(&self) -> Option<usize> {
    self.hint
  }
}

enum ForgedContainer {
  Seq(Option<usize>, Vec<RawInput>),
  Map(Option<usize>, Vec<(String, RawInput)>),
}
impl<'de> serde::Deserializer<'de> for ForgedContainer {
  type Error = serde::de::value::Error;
  fn deserialize_any<V: serde::de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    match self {
      Self::Seq(hint, items) => visitor.visit_seq(ForgedSeqAccess { hint, items: items.into_iter() }),
      Self::Map(hint, entries) => visitor.visit_map(ForgedMapAccess { hint, entries: entries.into_iter(), pending: None }),
    }
  }
  serde::forward_to_deserialize_any! {
    bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
    bytes byte_buf option unit unit_struct newtype_struct seq tuple
    tuple_struct map struct enum identifier ignored_any
  }
}

#[test]
fn untagged_config_value_caps_forged_size_hint_without_oom() {
  for hint in [Some(usize::MAX), Some(1_000_000_000)] {
    // Empty seq & map with forged huge size_hint.
    let empty_seq_lenient: cordis_spec::UntaggedConfigValue = serde::Deserialize::deserialize(ForgedContainer::Seq(hint, vec![])).expect("lenient empty forged seq");
    assert_eq!(empty_seq_lenient.0, ConfigValue::Array(vec![]));
    let empty_seq_strict: cordis_spec::value::UntaggedConfigValue<true> = serde::Deserialize::deserialize(ForgedContainer::Seq(hint, vec![])).expect("strict empty forged seq");
    assert_eq!(empty_seq_strict.0, ConfigValue::Array(vec![]));

    let empty_map_lenient: cordis_spec::UntaggedConfigValue = serde::Deserialize::deserialize(ForgedContainer::Map(hint, vec![])).expect("lenient empty forged map");
    assert_eq!(empty_map_lenient.0, ConfigValue::object(vec![]));
    let empty_map_strict: cordis_spec::value::UntaggedConfigValue<true> = serde::Deserialize::deserialize(ForgedContainer::Map(hint, vec![])).expect("strict empty forged map");
    assert_eq!(empty_map_strict.0, ConfigValue::object(vec![]));

    // Small non-empty seq & map with forged huge size_hint.
    let seq_items = vec![RawInput::I64(1), RawInput::Str("two")];
    let seq_lenient: cordis_spec::UntaggedConfigValue = serde::Deserialize::deserialize(ForgedContainer::Seq(hint, seq_items.clone())).expect("lenient forged seq");
    assert_eq!(seq_lenient.0, ConfigValue::Array(vec![ConfigValue::Int(1), ConfigValue::String("two".into())]));
    let seq_strict: cordis_spec::value::UntaggedConfigValue<true> = serde::Deserialize::deserialize(ForgedContainer::Seq(hint, seq_items)).expect("strict forged seq");
    assert_eq!(seq_strict.0, ConfigValue::Array(vec![ConfigValue::Int(1), ConfigValue::String("two".into())]));

    let map_entries = vec![("a".into(), RawInput::I64(10)), ("b".into(), RawInput::Bool(true))];
    let map_lenient: cordis_spec::UntaggedConfigValue = serde::Deserialize::deserialize(ForgedContainer::Map(hint, map_entries.clone())).expect("lenient forged map");
    assert_eq!(map_lenient.0, ConfigValue::object(vec![("a".into(), ConfigValue::Int(10)), ("b".into(), ConfigValue::Bool(true))]));
    let map_strict: cordis_spec::value::UntaggedConfigValue<true> = serde::Deserialize::deserialize(ForgedContainer::Map(hint, map_entries)).expect("strict forged map");
    assert_eq!(map_strict.0, ConfigValue::object(vec![("a".into(), ConfigValue::Int(10)), ("b".into(), ConfigValue::Bool(true))]));

    // Verify the underlying allocation capacity itself is tightly bounded (<= 256).
    let ConfigValue::Array(arr) = empty_seq_lenient.0 else { panic!("expected array") };
    assert!(arr.capacity() <= 256, "forged seq preallocated {} slots", arr.capacity());
    let ConfigValue::Object(obj) = empty_map_lenient.0 else { panic!("expected object") };
    let cap = obj.into_entries().capacity();
    assert!(cap <= 256, "forged map preallocated {cap} slots");
  }
}

struct TruncatedForgedSeq(usize);
impl<'de> serde::de::SeqAccess<'de> for TruncatedForgedSeq {
  type Error = serde::de::value::Error;
  fn next_element_seed<T: serde::de::DeserializeSeed<'de>>(&mut self, _seed: T) -> Result<Option<T::Value>, Self::Error> {
    Err(serde::de::Error::custom("unexpected EOF in binary seq"))
  }
  fn size_hint(&self) -> Option<usize> {
    Some(self.0)
  }
}

struct TruncatedForgedMap(usize);
impl<'de> serde::de::MapAccess<'de> for TruncatedForgedMap {
  type Error = serde::de::value::Error;
  fn next_key_seed<K: serde::de::DeserializeSeed<'de>>(&mut self, _seed: K) -> Result<Option<K::Value>, Self::Error> {
    Err(serde::de::Error::custom("unexpected EOF in binary map"))
  }
  fn next_value_seed<V: serde::de::DeserializeSeed<'de>>(&mut self, _seed: V) -> Result<V::Value, Self::Error> {
    Err(serde::de::Error::custom("unexpected EOF in binary map value"))
  }
  fn size_hint(&self) -> Option<usize> {
    Some(self.0)
  }
}

enum TruncatedForgedDeserializer {
  Seq(usize),
  Map(usize),
}
impl<'de> serde::Deserializer<'de> for TruncatedForgedDeserializer {
  type Error = serde::de::value::Error;
  fn deserialize_any<V: serde::de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    match self {
      Self::Seq(hint) => visitor.visit_seq(TruncatedForgedSeq(hint)),
      Self::Map(hint) => visitor.visit_map(TruncatedForgedMap(hint)),
    }
  }
  serde::forward_to_deserialize_any! {
    bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
    bytes byte_buf option unit unit_struct newtype_struct seq tuple
    tuple_struct map struct enum identifier ignored_any
  }
}

#[test]
fn untagged_config_value_rejects_truncated_spoofed_size_hint_without_oom() {
  for hint in [usize::MAX, 1_usize << 40, 1_000_000_000] {
    let err_seq_lenient = <cordis_spec::UntaggedConfigValue as serde::Deserialize>::deserialize(TruncatedForgedDeserializer::Seq(hint)).unwrap_err();
    assert!(err_seq_lenient.to_string().contains("unexpected EOF in binary seq"));

    let err_seq_strict = <cordis_spec::value::UntaggedConfigValue<true> as serde::Deserialize>::deserialize(TruncatedForgedDeserializer::Seq(hint)).unwrap_err();
    assert!(err_seq_strict.to_string().contains("unexpected EOF in binary seq"));

    let err_map_lenient = <cordis_spec::UntaggedConfigValue as serde::Deserialize>::deserialize(TruncatedForgedDeserializer::Map(hint)).unwrap_err();
    assert!(err_map_lenient.to_string().contains("unexpected EOF in binary map"));

    let err_map_strict = <cordis_spec::value::UntaggedConfigValue<true> as serde::Deserialize>::deserialize(TruncatedForgedDeserializer::Map(hint)).unwrap_err();
    assert!(err_map_strict.to_string().contains("unexpected EOF in binary map"));
  }
}

// Minimal zero-dependency JSON Deserializer with NO internal recursion limit,
// ensuring UntaggedConfigValue enforces its own depth bound independently of serde_json.
struct UnboundedJsonDe<'de> {
  input: &'de [u8],
  pos: usize,
}
impl<'de> UnboundedJsonDe<'de> {
  fn new(s: &'de str) -> Self {
    Self { input: s.as_bytes(), pos: 0 }
  }
  fn skip_ws(&mut self) {
    while self.pos < self.input.len() && self.input[self.pos].is_ascii_whitespace() {
      self.pos += 1;
    }
  }
  fn peek(&mut self) -> Option<u8> {
    self.skip_ws();
    self.input.get(self.pos).copied()
  }
  fn parse_str(&mut self) -> Result<&'de str, serde::de::value::Error> {
    self.skip_ws();
    if self.input.get(self.pos) != Some(&b'"') {
      return Err(serde::de::Error::custom("expected '\"'"));
    }
    self.pos += 1;
    let start = self.pos;
    while self.pos < self.input.len() && self.input[self.pos] != b'"' {
      self.pos += 1;
    }
    if self.pos >= self.input.len() {
      return Err(serde::de::Error::custom("unterminated string"));
    }
    let s = std::str::from_utf8(&self.input[start..self.pos]).map_err(serde::de::Error::custom)?;
    self.pos += 1;
    Ok(s)
  }
}
impl<'de> serde::de::SeqAccess<'de> for &mut UnboundedJsonDe<'de> {
  type Error = serde::de::value::Error;
  fn next_element_seed<T: serde::de::DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error> {
    if self.peek() == Some(b']') {
      self.pos += 1;
      return Ok(None);
    }
    let val = seed.deserialize(&mut **self)?;
    if self.peek() == Some(b',') {
      self.pos += 1;
    }
    Ok(Some(val))
  }
}
impl<'de> serde::de::MapAccess<'de> for &mut UnboundedJsonDe<'de> {
  type Error = serde::de::value::Error;
  fn next_key_seed<K: serde::de::DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error> {
    if self.peek() == Some(b'}') {
      self.pos += 1;
      return Ok(None);
    }
    let key = seed.deserialize(&mut **self)?;
    if self.peek() != Some(b':') {
      return Err(serde::de::Error::custom("expected ':'"));
    }
    self.pos += 1;
    Ok(Some(key))
  }
  fn next_value_seed<V: serde::de::DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Self::Error> {
    let val = seed.deserialize(&mut **self)?;
    if self.peek() == Some(b',') {
      self.pos += 1;
    }
    Ok(val)
  }
}
impl<'de> serde::Deserializer<'de> for &mut UnboundedJsonDe<'de> {
  type Error = serde::de::value::Error;
  fn deserialize_any<V: serde::de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
    match self.peek() {
      Some(b'[') => {
        self.pos += 1;
        visitor.visit_seq(self)
      }
      Some(b'{') => {
        self.pos += 1;
        visitor.visit_map(self)
      }
      Some(b'"') => visitor.visit_borrowed_str(self.parse_str()?),
      Some(b't') if self.input[self.pos..].starts_with(b"true") => {
        self.pos += 4;
        visitor.visit_bool(true)
      }
      Some(b'f') if self.input[self.pos..].starts_with(b"false") => {
        self.pos += 5;
        visitor.visit_bool(false)
      }
      Some(b'n') if self.input[self.pos..].starts_with(b"null") => {
        self.pos += 4;
        visitor.visit_unit()
      }
      Some(b'0'..=b'9' | b'-') => {
        let start = self.pos;
        if self.input[self.pos] == b'-' {
          self.pos += 1;
        }
        while self.pos < self.input.len() && self.input[self.pos].is_ascii_digit() {
          self.pos += 1;
        }
        let n: i64 = std::str::from_utf8(&self.input[start..self.pos]).map_err(serde::de::Error::custom)?.parse().map_err(serde::de::Error::custom)?;
        visitor.visit_i64(n)
      }
      _ => Err(serde::de::Error::custom("unexpected JSON token")),
    }
  }
  serde::forward_to_deserialize_any! {
    bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
    bytes byte_buf option unit unit_struct newtype_struct seq tuple
    tuple_struct map struct enum identifier ignored_any
  }
}

#[test]
fn untagged_config_value_enforces_depth_limit_on_raw_json_payloads() {
  use cordis_spec::schema::MAX_SCHEMA_DEPTH;

  let json_arr = |depth: usize| format!("{}1{}", "[".repeat(depth), "]".repeat(depth));
  let json_obj = |depth: usize| format!("{}1{}", "{\"a\":".repeat(depth), "}".repeat(depth));
  let json_mixed = |depth: usize| {
    let mut open = String::new();
    let mut close = String::new();
    for i in 0..depth {
      if i % 2 == 0 {
        open.push('[');
        close.insert(0, ']');
      } else {
        open.push_str("{\"k\":");
        close.insert(0, '}');
      }
    }
    format!("{open}true{close}")
  };

  // Exact MAX_SCHEMA_DEPTH succeeds on raw JSON arrays, objects, and alternating nesting.
  for ok_json in [json_arr(MAX_SCHEMA_DEPTH), json_obj(MAX_SCHEMA_DEPTH), json_mixed(MAX_SCHEMA_DEPTH)] {
    let mut de_lenient = UnboundedJsonDe::new(&ok_json);
    assert!(<cordis_spec::UntaggedConfigValue as serde::Deserialize>::deserialize(&mut de_lenient).is_ok());
    let mut de_strict = UnboundedJsonDe::new(&ok_json);
    assert!(<cordis_spec::value::UntaggedConfigValue<true> as serde::Deserialize>::deserialize(&mut de_strict).is_ok());
  }

  // Exceeding MAX_SCHEMA_DEPTH fails cleanly with nesting depth error even when the JSON deserializer has no depth limit.
  for bad_json in [json_arr(MAX_SCHEMA_DEPTH + 1), json_obj(MAX_SCHEMA_DEPTH + 1), json_mixed(MAX_SCHEMA_DEPTH + 1), json_arr(MAX_SCHEMA_DEPTH + 64), json_obj(MAX_SCHEMA_DEPTH + 64)] {
    let mut de_lenient = UnboundedJsonDe::new(&bad_json);
    let err_lenient = <cordis_spec::UntaggedConfigValue as serde::Deserialize>::deserialize(&mut de_lenient).unwrap_err().to_string();
    assert!(err_lenient.contains("nesting depth exceeded"), "unexpected lenient JSON error: {err_lenient}");

    let mut de_strict = UnboundedJsonDe::new(&bad_json);
    let err_strict = <cordis_spec::value::UntaggedConfigValue<true> as serde::Deserialize>::deserialize(&mut de_strict).unwrap_err().to_string();
    assert!(err_strict.contains("nesting depth exceeded"), "unexpected strict JSON error: {err_strict}");
  }
}

#[test]
fn untagged_config_value_empty_keys_strict_vs_lenient() {
  let root_empty = RawInput::Map(vec![(String::new(), RawInput::Str("val")), ("ok".into(), RawInput::I64(1))]);
  assert_eq!(
    decode_lenient(root_empty.clone()).expect("lenient accepts root empty key"),
    ConfigValue::object(vec![(String::new(), ConfigValue::String("val".into())), ("ok".into(), ConfigValue::Int(1))])
  );
  assert_eq!(decode_strict(root_empty).unwrap_err().to_string(), "empty config field key");

  let nested_empty = RawInput::Map(vec![("outer".into(), RawInput::Map(vec![("a".into(), RawInput::I64(1)), (String::new(), RawInput::Bool(false))]))]);
  assert_eq!(
    decode_lenient(nested_empty.clone()).expect("lenient accepts nested empty key"),
    ConfigValue::object(vec![("outer".into(), ConfigValue::object(vec![("a".into(), ConfigValue::Int(1)), (String::new(), ConfigValue::Bool(false))]))])
  );
  assert_eq!(decode_strict(nested_empty).unwrap_err().to_string(), "empty config field key");

  let array_nested_empty = RawInput::Seq(vec![RawInput::Map(vec![(String::new(), RawInput::Unit)])]);
  assert_eq!(decode_lenient(array_nested_empty.clone()).expect("lenient accepts empty key inside array"), ConfigValue::Array(vec![ConfigValue::object(vec![(String::new(), ConfigValue::Null)])]));
  assert_eq!(decode_strict(array_nested_empty).unwrap_err().to_string(), "empty config field key");
}

#[test]
fn untagged_config_value_duplicate_keys_strict_vs_lenient() {
  let root_dup = RawInput::Map(vec![("name".into(), RawInput::Str("first")), ("other".into(), RawInput::I64(1)), ("name".into(), RawInput::Str("second"))]);
  let lenient_root = decode_lenient(root_dup.clone()).expect("lenient overwrites duplicate root key");
  assert_eq!(lenient_root, ConfigValue::object(vec![("name".into(), ConfigValue::String("second".into())), ("other".into(), ConfigValue::Int(1))]));
  assert_eq!(lenient_root.as_object().expect("object"), &[("name".into(), ConfigValue::String("second".into())), ("other".into(), ConfigValue::Int(1))]);
  assert_eq!(decode_strict(root_dup).unwrap_err().to_string(), "duplicate config field `name`");

  let nested_dup = RawInput::Map(vec![("nested".into(), RawInput::Map(vec![("k".into(), RawInput::I64(1)), ("k".into(), RawInput::I64(2))]))]);
  assert_eq!(
    decode_lenient(nested_dup.clone()).expect("lenient overwrites duplicate nested key"),
    ConfigValue::object(vec![("nested".into(), ConfigValue::object(vec![("k".into(), ConfigValue::Int(2))]))])
  );
  assert_eq!(decode_strict(nested_dup).unwrap_err().to_string(), "duplicate config field `k`");

  let array_nested_dup = RawInput::Seq(vec![RawInput::Map(vec![("dup".into(), RawInput::Bool(true)), ("dup".into(), RawInput::Bool(false))])]);
  assert_eq!(
    decode_lenient(array_nested_dup.clone()).expect("lenient overwrites duplicate key inside array"),
    ConfigValue::Array(vec![ConfigValue::object(vec![("dup".into(), ConfigValue::Bool(false))])])
  );
  assert_eq!(decode_strict(array_nested_dup).unwrap_err().to_string(), "duplicate config field `dup`");
}

#[test]
fn config_object_threshold_12_promotion_swap_remove_and_duplicate_overwrites() {
  let mut obj = ConfigObject::new();
  let mut expected: Vec<(String, ConfigValue)> = Vec::new();

  // Populate exactly 12 unique entries (OBJECT_INDEX_THRESHOLD = 12).
  for i in 0..12_i64 {
    let k = format!("f{i:02}");
    let v = ConfigValue::Int(i);
    obj.insert(k.clone(), v.clone());
    expected.push((k, v));
    assert_object_matches(&obj, &expected);
  }

  // Duplicate overwrites at len == 12 keep exact order and length without promoting.
  for (idx, val) in [(0, 100), (6, 106), (11, 111)] {
    obj.insert(expected[idx].0.clone(), ConfigValue::Int(val));
    expected[idx].1 = ConfigValue::Int(val);
    assert_object_matches(&obj, &expected);
  }

  // Promote across 12 -> 13 and grow to 15.
  for i in 12..15_i64 {
    let k = format!("f{i:02}");
    let v = ConfigValue::Int(i);
    obj.insert(k.clone(), v.clone());
    expected.push((k, v));
    assert_object_matches(&obj, &expected);
  }

  // Duplicate overwrites across boundary indices (0, 11, 12, 14) while indexed.
  for (idx, val) in [(0, 200), (11, 211), (12, 212), (14, 214)] {
    obj.insert(expected[idx].0.clone(), ConfigValue::Int(val));
    expected[idx].1 = ConfigValue::Int(val);
  }
  assert_object_matches(&obj, &expected);

  // swap_remove from front and middle while staying > 12 (15 -> 14 -> 13), then cross 13 -> 12.
  for remove_idx in [0usize, 6, 0] {
    let (k, v) = expected.swap_remove(remove_idx);
    assert_eq!(obj.remove(&k), Some(v));
    assert!(!obj.contains_key(&k));
    assert_eq!(obj.get(&k), None);
    assert_object_matches(&obj, &expected);
  }
  assert_eq!(obj.len(), 12);

  // Re-promote 12 -> 13 and verify swapped-tail and newly inserted keys.
  obj.insert("promoted_13", ConfigValue::String("ok".into()));
  expected.push(("promoted_13".into(), ConfigValue::String("ok".into())));
  assert_object_matches(&obj, &expected);

  // from_entries with duplicates collapsing to exactly 12 vs 13 unique keys.
  let mut raw_12: Vec<(String, ConfigValue)> = (0..12_i64).map(|i| (format!("u{i:02}"), ConfigValue::Int(i))).collect();
  raw_12.extend([("u00".into(), ConfigValue::Int(500)), ("u11".into(), ConfigValue::Int(511)), ("u00".into(), ConfigValue::Int(600))]);
  let mut obj_12 = ConfigObject::from_entries(raw_12);
  let mut exp_12: Vec<(String, ConfigValue)> = (0..12_i64).map(|i| (format!("u{i:02}"), ConfigValue::Int(i))).collect();
  exp_12[0].1 = ConfigValue::Int(600);
  exp_12[11].1 = ConfigValue::Int(511);
  assert_object_matches(&obj_12, &exp_12);

  obj_12.insert("u12", ConfigValue::Int(12));
  exp_12.push(("u12".into(), ConfigValue::Int(12)));
  assert_object_matches(&obj_12, &exp_12);
}

#[test]
fn config_value_scalar_accessors_and_numeric_coercion() {
  let null = ConfigValue::Null;
  let b_true = ConfigValue::Bool(true);
  let b_false = ConfigValue::Bool(false);
  let int_v = ConfigValue::Int(-42);
  let int_max = ConfigValue::Int(i64::MAX);
  let float_v = ConfigValue::Float(3.25);
  let float_whole = ConfigValue::Float(42.0);
  let float_nan = ConfigValue::Float(f64::NAN);
  let float_inf = ConfigValue::Float(f64::INFINITY);
  let str_v = ConfigValue::String("hello".into());
  let arr_v = ConfigValue::Array(vec![ConfigValue::Int(1)]);
  let obj_v = ConfigValue::object(vec![("a".into(), ConfigValue::Int(1))]);

  // is_null
  assert!(null.is_null());
  for v in [&b_true, &b_false, &int_v, &float_v, &str_v, &arr_v, &obj_v] {
    assert!(!v.is_null(), "expected !is_null() for {v:?}");
  }

  // as_bool
  assert_eq!(b_true.as_bool(), Some(true));
  assert_eq!(b_false.as_bool(), Some(false));
  for v in [&null, &int_v, &float_v, &str_v, &arr_v, &obj_v] {
    assert_eq!(v.as_bool(), None);
  }

  // as_i64 (strict: floats never coerce or truncate)
  assert_eq!(int_v.as_i64(), Some(-42));
  assert_eq!(int_max.as_i64(), Some(i64::MAX));
  for v in [&null, &b_true, &float_v, &float_whole, &float_nan, &float_inf, &str_v, &arr_v, &obj_v] {
    assert_eq!(v.as_i64(), None, "as_i64 must be strict for {v:?}");
  }

  // as_f64 (coerces Int -> f64, preserves NaN and Infinity)
  assert_eq!(float_v.as_f64(), Some(3.25));
  assert_eq!(float_whole.as_f64(), Some(42.0));
  assert_eq!(int_v.as_f64(), Some(-42.0));
  assert_eq!(int_max.as_f64(), Some(i64::MAX as f64));
  assert!(float_nan.as_f64().is_some_and(f64::is_nan));
  assert_eq!(float_inf.as_f64(), Some(f64::INFINITY));
  for v in [&null, &b_true, &str_v, &arr_v, &obj_v] {
    assert_eq!(v.as_f64(), None);
  }
}

#[test]
fn config_value_get_path_and_get_path_mut() {
  use cordis_spec::value::PathSegment;

  // Empty path returns Some(self) for scalars and containers.
  let mut scalar = ConfigValue::Int(7);
  assert_eq!(scalar.get_path(&[]), Some(&ConfigValue::Int(7)));
  *scalar.get_path_mut(&[]).expect("empty path mut") = ConfigValue::Int(9);
  assert_eq!(scalar, ConfigValue::Int(9));

  // Nested object + array traversal (including an indexed >12-key ConfigObject).
  let mut wide_entries: Vec<(String, ConfigValue)> = (0..16_i64).map(|i| (format!("k{i:02}"), ConfigValue::Int(i))).collect();
  wide_entries.push((
    "routes".into(),
    ConfigValue::Array(vec![
      ConfigValue::object(vec![("path".into(), ConfigValue::String("/a".into())), ("ports".into(), ConfigValue::Array(vec![ConfigValue::Int(80), ConfigValue::Int(443)]))]),
      ConfigValue::object(vec![("path".into(), ConfigValue::String("/b".into()))]),
    ]),
  ));
  let mut root = ConfigValue::object(wide_entries);

  assert_eq!(root.get_path(&[]), Some(&root));
  assert_eq!(root.get_path(&[PathSegment::Key("k15".into())]), Some(&ConfigValue::Int(15)));

  let deep_path = [PathSegment::Key("routes".into()), PathSegment::Index(0), PathSegment::Key("ports".into()), PathSegment::Index(1)];
  assert_eq!(root.get_path(&deep_path), Some(&ConfigValue::Int(443)));

  *root.get_path_mut(&deep_path).expect("nested path mut") = ConfigValue::Int(8443);
  assert_eq!(root.get_path(&deep_path), Some(&ConfigValue::Int(8443)));

  // Missing keys, out-of-bounds indices, and container mismatches return None.
  let invalid_paths: &[&[PathSegment]] = &[
    &[PathSegment::Key("missing".into())],
    &[PathSegment::Index(0)],
    &[PathSegment::Key("routes".into()), PathSegment::Index(2)],
    &[PathSegment::Key("routes".into()), PathSegment::Key("not_an_object".into())],
    &[PathSegment::Key("routes".into()), PathSegment::Index(0), PathSegment::Index(0)],
    &[PathSegment::Key("routes".into()), PathSegment::Index(0), PathSegment::Key("path".into()), PathSegment::Key("deeper".into())],
    &[PathSegment::Key("routes".into()), PathSegment::Index(0), PathSegment::Key("ports".into()), PathSegment::Index(99)],
  ];
  for path in invalid_paths {
    assert_eq!(root.get_path(path), None, "expected None for get_path({path:?})");
    assert_eq!(root.get_path_mut(path), None, "expected None for get_path_mut({path:?})");
  }
}

#[test]
fn config_value_from_impls() {
  assert_eq!(ConfigValue::from(true), ConfigValue::Bool(true));
  assert_eq!(ConfigValue::from(false), ConfigValue::Bool(false));
  assert_eq!(ConfigValue::from(-123_i64), ConfigValue::Int(-123));
  assert_eq!(ConfigValue::from(2.5_f64), ConfigValue::Float(2.5));
  assert!(ConfigValue::from(f64::NAN).as_f64().is_some_and(f64::is_nan));
  assert_eq!(ConfigValue::from(String::from("owned")), ConfigValue::String("owned".into()));
  assert_eq!(ConfigValue::from("borrowed"), ConfigValue::String("borrowed".into()));
  assert_eq!(ConfigValue::from(vec![ConfigValue::from(1_i64), ConfigValue::from("two")]), ConfigValue::Array(vec![ConfigValue::Int(1), ConfigValue::String("two".into())]));

  let mut obj = ConfigObject::new();
  obj.insert("flag", true.into());
  let cv_obj: ConfigValue = obj.clone().into();
  assert_eq!(cv_obj, ConfigValue::Object(obj));
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
  let mut h = 0xcbf2_9ce4_8422_2325_u64;
  for &b in bytes {
    h = (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3);
  }
  h
}

#[test]
fn keyed_hasher_produces_distinct_hashes_across_instances_and_resists_fnv1a_collisions() {
  use std::collections::BTreeSet;
  use std::time::Instant;

  // Independent KeyHasher instances must produce distinct hashes for the same key
  // across varying lengths (exercising empty, partial-block, exact-block, and multi-block paths).
  for key in ["", "a", "1234567", "12345678", "123456789", "collision-probe-payload-16b"] {
    let hashes: BTreeSet<u64> = (0..32).map(|_| cordis_spec::hash_key_once(key)).collect();
    assert_eq!(hashes.len(), 32, "expected 32 distinct keyed hashes across instances for {key:?}");
  }

  // Generate 1,024 distinct keys that all collide in the low 11 bits of unseeded FNV-1a (slot 0 of a 2048-slot table).
  let mut colliding_keys = Vec::with_capacity(1024);
  let mut n = 0_u64;
  while colliding_keys.len() < 1024 {
    let candidate = format!("k_{n}");
    if (fnv1a_64(candidate.as_bytes()) & 0x7ff) == 0 {
      colliding_keys.push(candidate);
    }
    n += 1;
  }

  let start = Instant::now();
  let mut obj = ConfigObject::new();
  for (i, k) in colliding_keys.iter().enumerate() {
    obj.insert(k.clone(), ConfigValue::Int(i as i64));
  }
  assert_eq!(obj.len(), 1024);
  for (i, k) in colliding_keys.iter().enumerate() {
    assert_eq!(obj.get(k), Some(&ConfigValue::Int(i as i64)));
  }
  // Overwrite and remove half the colliding keys to exercise probing and swap_remove repair.
  for (i, k) in colliding_keys.iter().enumerate().step_by(2) {
    obj.insert(k.clone(), ConfigValue::Int((i as i64) * 10));
    assert_eq!(obj.remove(k), Some(ConfigValue::Int((i as i64) * 10)));
    assert_eq!(obj.get(k), None);
  }
  for (i, k) in colliding_keys.iter().enumerate().skip(1).step_by(2) {
    assert_eq!(obj.get(k), Some(&ConfigValue::Int(i as i64)));
  }
  assert!(start.elapsed().as_secs() < 2, "ConfigObject FNV-1a collision workload took too long: {:?}", start.elapsed());
}

#[test]
fn config_object_with_capacity_and_from_entries_presizing_and_index_drop() {
  // 1. with_capacity across below-threshold, exact-threshold, and above-threshold capacities.
  for cap in [0usize, 12, 13, 64, 256] {
    let mut obj = ConfigObject::with_capacity(cap);
    assert!(obj.is_empty());
    assert_eq!(obj.len(), 0);

    // Fill past initial capacity to exercise both pre-sized slots and rebuild growth.
    let target = (cap + 16).min(128);
    let mut expected = Vec::with_capacity(target);
    for i in 0..target {
      let k = format!("k_{i:03}");
      let v = ConfigValue::Int(i as i64);
      obj.insert(k.clone(), v.clone());
      expected.push((k, v));
    }
    assert_object_matches(&obj, &expected);

    // Overwrite first, middle, and last keys.
    for idx in [0, target / 2, target - 1] {
      let key = expected[idx].0.clone();
      let new_val = ConfigValue::Int(10_000 + idx as i64);
      obj.insert(key, new_val.clone());
      expected[idx].1 = new_val;
    }
    assert_object_matches(&obj, &expected);

    // Shrink below threshold (12) and verify lookups/mutations still work.
    while expected.len() > 5 {
      let (k, v) = expected.swap_remove(0);
      assert_eq!(obj.remove(&k), Some(v));
    }
    assert_object_matches(&obj, &expected);
  }

  // 2. Under-filled with_capacity(64) with only 5 entries: remove drops index cleanly and regrows above 12.
  let mut under = ConfigObject::with_capacity(64);
  let mut under_exp = Vec::new();
  for i in 0..5_i64 {
    let k = format!("u_{i}");
    under.insert(k.clone(), ConfigValue::Int(i));
    under_exp.push((k, ConfigValue::Int(i)));
  }
  assert_object_matches(&under, &under_exp);
  let (rk, rv) = under_exp.swap_remove(2);
  assert_eq!(under.remove(&rk), Some(rv));
  assert_object_matches(&under, &under_exp);
  for i in 0..16_i64 {
    let k = format!("g_{i:02}");
    under.insert(k.clone(), ConfigValue::Int(100 + i));
    under_exp.push((k, ConfigValue::Int(100 + i)));
  }
  assert_object_matches(&under, &under_exp);

  // 3. from_entries with > 12 raw entries collapsing to <= 12 unique entries (6 and 12) and > 12 (20).
  for unique_count in [6usize, 12, 20] {
    let raw: Vec<(String, ConfigValue)> = (0..40_usize).map(|i| (format!("d_{:02}", i % unique_count), ConfigValue::Int(i as i64))).collect();
    let mut expected: Vec<(String, ConfigValue)> = Vec::new();
    for (k, v) in &raw {
      if let Some((_, existing)) = expected.iter_mut().find(|(ek, _)| ek == k) {
        *existing = v.clone();
      } else {
        expected.push((k.clone(), v.clone()));
      }
    }

    let mut obj = ConfigObject::from_entries(raw.clone());
    assert_object_matches(&obj, &expected);

    // Postcard sequence deserialization must match from_entries identically.
    let encoded = postcard::to_allocvec(&raw).expect("encode raw entries");
    let decoded: ConfigObject = postcard::from_bytes(&encoded).expect("decode ConfigObject");
    assert_object_matches(&decoded, &expected);

    // Mutate, remove, and regrow across threshold 12.
    let (rk, rv) = expected.swap_remove(0);
    assert_eq!(obj.remove(&rk), Some(rv));
    assert_object_matches(&obj, &expected);
    for i in 0..15_i64 {
      let k = format!("extra_{i:02}");
      obj.insert(k.clone(), ConfigValue::Int(500 + i));
      expected.push((k, ConfigValue::Int(500 + i)));
    }
    assert_object_matches(&obj, &expected);
  }
}

#[test]
fn untagged_strict_map_rejects_empty_and_duplicate_keys_before_deserializing_values() {
  use std::cell::Cell;

  struct CountingMapDeserializer<'a> {
    size_hint: Option<usize>,
    entries: Vec<(String, i64)>,
    values_parsed: &'a Cell<usize>,
  }

  struct CountingMapAccess<'a> {
    size_hint: Option<usize>,
    iter: std::vec::IntoIter<(String, i64)>,
    pending_val: Option<i64>,
    values_parsed: &'a Cell<usize>,
  }

  impl<'de> serde::de::MapAccess<'de> for CountingMapAccess<'_> {
    type Error = serde::de::value::Error;

    fn next_key_seed<K: serde::de::DeserializeSeed<'de>>(&mut self, seed: K) -> Result<Option<K::Value>, Self::Error> {
      match self.iter.next() {
        Some((k, v)) => {
          self.pending_val = Some(v);
          seed.deserialize(serde::de::value::StringDeserializer::new(k)).map(Some)
        }
        None => Ok(None),
      }
    }

    fn next_value_seed<V: serde::de::DeserializeSeed<'de>>(&mut self, seed: V) -> Result<V::Value, Self::Error> {
      self.values_parsed.set(self.values_parsed.get() + 1);
      let v = self.pending_val.take().expect("value paired with key");
      seed.deserialize(serde::de::value::I64Deserializer::new(v))
    }

    fn size_hint(&self) -> Option<usize> {
      self.size_hint
    }
  }

  impl<'de> serde::Deserializer<'de> for CountingMapDeserializer<'_> {
    type Error = serde::de::value::Error;

    fn deserialize_any<V: serde::de::Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      visitor.visit_map(CountingMapAccess { size_hint: self.size_hint, iter: self.entries.into_iter(), pending_val: None, values_parsed: self.values_parsed })
    }

    serde::forward_to_deserialize_any! {
      bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
      bytes byte_buf option unit unit_struct newtype_struct seq tuple
      tuple_struct map struct enum identifier ignored_any
    }
  }

  // 1. Empty key at index 0 rejected before parsing value (with and without pre-sized index).
  for hint in [None, Some(0), Some(32)] {
    let parsed = Cell::new(0);
    let de = CountingMapDeserializer { size_hint: hint, entries: vec![("".into(), 1)], values_parsed: &parsed };
    let err = <cordis_spec::value::UntaggedConfigValue<true> as serde::Deserialize>::deserialize(de).unwrap_err();
    assert_eq!(err.to_string(), "empty config field key");
    assert_eq!(parsed.get(), 0, "value must not be parsed for empty key");
  }

  // 2. Empty key after 15 valid keys (above OBJECT_INDEX_THRESHOLD) rejected before parsing value.
  for hint in [None, Some(16), Some(64)] {
    let mut entries: Vec<(String, i64)> = (0..15_i64).map(|i| (format!("k_{i:02}"), i)).collect();
    entries.push(("".into(), 999));
    let parsed = Cell::new(0);
    let de = CountingMapDeserializer { size_hint: hint, entries, values_parsed: &parsed };
    let err = <cordis_spec::value::UntaggedConfigValue<true> as serde::Deserialize>::deserialize(de).unwrap_err();
    assert_eq!(err.to_string(), "empty config field key");
    assert_eq!(parsed.get(), 15, "value must not be parsed for empty key after indexed entries");
  }

  // 3. Duplicate key below threshold (5 unique keys, then duplicate of k_02) rejected before parsing duplicate value.
  {
    let mut entries: Vec<(String, i64)> = (0..5_i64).map(|i| (format!("k_{i:02}"), i)).collect();
    entries.push(("k_02".into(), 999));
    let parsed = Cell::new(0);
    let de = CountingMapDeserializer { size_hint: Some(6), entries, values_parsed: &parsed };
    let err = <cordis_spec::value::UntaggedConfigValue<true> as serde::Deserialize>::deserialize(de).unwrap_err();
    assert_eq!(err.to_string(), "duplicate config field `k_02`");
    assert_eq!(parsed.get(), 5, "duplicate value must not be parsed below threshold");
  }

  // 4. Duplicate key above threshold (24 unique keys, then duplicate of first/middle/last) across various size_hints.
  for dup_key in ["k_00", "k_12", "k_23"] {
    for hint in [None, Some(10), Some(25), Some(100)] {
      let mut entries: Vec<(String, i64)> = (0..24_i64).map(|i| (format!("k_{i:02}"), i)).collect();
      entries.push((dup_key.into(), 999));
      let parsed = Cell::new(0);
      let de = CountingMapDeserializer { size_hint: hint, entries, values_parsed: &parsed };
      let err = <cordis_spec::value::UntaggedConfigValue<true> as serde::Deserialize>::deserialize(de).unwrap_err();
      assert_eq!(err.to_string(), format!("duplicate config field `{dup_key}`"));
      assert_eq!(parsed.get(), 24, "duplicate value must not be parsed for {dup_key} with hint {hint:?}");
    }
  }

  // 5. Overestimated size_hint (Some(64)) with <= 12 actual entries drops index cleanly on both strict and lenient maps.
  let small_entries: Vec<(String, i64)> = (0..5_i64).map(|i| (format!("s_{i}"), i)).collect();
  let parsed_strict = Cell::new(0);
  let strict_val =
    <cordis_spec::value::UntaggedConfigValue<true> as serde::Deserialize>::deserialize(CountingMapDeserializer { size_hint: Some(64), entries: small_entries.clone(), values_parsed: &parsed_strict })
      .expect("strict map with overestimated hint")
      .0;
  assert_eq!(parsed_strict.get(), 5);
  let mut strict_obj = match strict_val {
    ConfigValue::Object(o) => o,
    other => panic!("expected object, got {other:?}"),
  };
  assert_eq!(strict_obj.remove("s_2"), Some(ConfigValue::Int(2)));
  assert_eq!(strict_obj.len(), 4);

  // 6. Lenient map with > 12 raw entries collapsing to <= 12 unique entries drops index cleanly.
  let dup_entries: Vec<(String, i64)> = (0..32_i64).map(|i| (format!("m_{}", i % 6), i)).collect();
  let parsed_lenient = Cell::new(0);
  let lenient_val = <cordis_spec::UntaggedConfigValue as serde::Deserialize>::deserialize(CountingMapDeserializer { size_hint: Some(32), entries: dup_entries, values_parsed: &parsed_lenient })
    .expect("lenient map collapsing below threshold")
    .0;
  assert_eq!(parsed_lenient.get(), 32);
  let mut lenient_obj = match lenient_val {
    ConfigValue::Object(o) => o,
    other => panic!("expected object, got {other:?}"),
  };
  assert_eq!(lenient_obj.len(), 6);
  assert_eq!(lenient_obj.get("m_0"), Some(&ConfigValue::Int(30)));
  assert_eq!(lenient_obj.get("m_1"), Some(&ConfigValue::Int(31)));
  assert_eq!(lenient_obj.remove("m_3"), Some(ConfigValue::Int(27)));
  assert_eq!(lenient_obj.len(), 5);
}
