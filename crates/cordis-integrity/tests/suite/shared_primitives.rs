use std::borrow::Cow;
use std::collections::BTreeMap;
use std::hash::{BuildHasher, Hash, Hasher};

use cordis_integrity::codec::{
  DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, DepthState, DepthWrap, PostcardDecodeError, StackOrVecBuf, StackOrVecFlavor, VarintError, WireCursor, WireCursorError,
  decode_postcard_borrowed_with_limits, decode_postcard_prefix_with_limits, decode_postcard_with_limits, encode_postcard, encode_postcard_bounded, encode_postcard_into_bounded, postcard_varint_len,
  read_varint_u64, varint_u64_len, with_encoded_postcard_bounded, write_len_prefixed_bytes, write_varint_u64,
};
use cordis_integrity::config_de::{ConfigDecodeError, ConfigDecodeOptions, ConfigNode, ConfigNodeDeserializer, ConfigNodeKind, deserialize_config_node};
use cordis_integrity::fxhash::{FX_K, FxBuildHasher, FxHasher, fx_hash_ascii_lowercase, fx_hash_bytes, fx_hash_one, fx_hash_str, fx_hash_str_pair, fx_mix, fx_process_seed};
use cordis_integrity::inline_map::{HeapTable, InlineMap};
use serde::{Deserialize, Serialize};

#[test]
fn fxhash_constant_mix_and_determinism() {
  assert_eq!(FX_K, 0x517c_c1b7_2722_0a95);
  assert_eq!(fx_mix(0, 1), FX_K);
  assert_eq!(fx_mix(1, 0), 32u64.wrapping_mul(FX_K));
  assert_eq!(FxHasher::new(), FxHasher::default());
  assert_eq!(FxHasher::new().finish(), 0);
  assert_eq!(FxHasher::with_seed(0x1234_5678).finish(), 0x1234_5678);

  let builder = FxBuildHasher::new();
  assert_eq!(builder, FxBuildHasher::default());
  assert_eq!(builder.seed(), fx_process_seed());
  assert_ne!(builder.seed(), 0);
  assert_eq!(builder.hash_one("cordis"), builder.hash_one("cordis"));

  let (z, s) = (FxBuildHasher::with_seed(0), FxBuildHasher::with_seed(42));
  assert_eq!((z.seed(), s.seed()), (0, 42));
  assert_eq!(z.hash_one("cordis"), fx_hash_one("cordis"));
  assert_ne!(s.hash_one("cordis"), z.hash_one("cordis"));
  assert_eq!(s.hash_one("cordis"), s.hash_one("cordis"));
}

#[test]
fn fxhash_all_integer_and_chunk_boundary_writes() {
  let mut seen = BTreeMap::new();
  for len in 0..=25usize {
    let data: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(7)).collect();
    let (mut h, mut h2) = (FxHasher::new(), FxHasher::new());
    h.write(&data);
    h2.write(&data);
    let digest = h.finish();
    assert_eq!(digest, h2.finish());
    assert_eq!(h.finish_avalanching(), digest ^ (digest >> 32));
    assert!(seen.insert(digest, len).is_none(), "collision at len={len}");
  }

  let feed_ints = |h: &mut FxHasher| {
    h.write_u8(1);
    h.write_u16(2);
    h.write_u32(3);
    h.write_u64(4);
    h.write_u128(5);
    h.write_usize(6);
    h.write_i8(-1);
    h.write_i16(-2);
    h.write_i32(-3);
    h.write_i64(-4);
    h.write_i128(-5);
    h.write_isize(-6);
  };
  let (mut h1, mut h2) = (FxHasher::new(), FxHasher::new());
  feed_ints(&mut h1);
  feed_ints(&mut h2);
  assert_ne!(h1.finish(), 0);
  assert_eq!(h1.finish(), h2.finish());
}

#[test]
fn fxhash_one_shot_helpers_cover_bytes_pairs_and_ascii_case() {
  assert_eq!(fx_hash_str("alpha"), fx_hash_bytes(b"alpha"));
  assert_ne!(fx_hash_bytes(b"a"), fx_hash_bytes(b"b"));
  assert_ne!(fx_hash_bytes(b""), fx_hash_bytes(b"\0"));
  assert_ne!(fx_hash_str_pair("ab", "c"), fx_hash_str_pair("a", "bc"));
  assert_eq!(fx_hash_str_pair("svc", "method"), fx_hash_str_pair("svc", "method"));
  for (a, b) in [("Content-Type", "content-type"), ("X-CORDIS-ID", "x-cordis-id")] {
    assert_eq!(fx_hash_ascii_lowercase(a), fx_hash_ascii_lowercase(b));
  }
  assert_ne!(fx_hash_ascii_lowercase("alpha"), fx_hash_ascii_lowercase("beta"));
}

#[cfg(feature = "std")]
#[test]
fn fxhash_std_collections_and_randomized_builder() {
  use cordis_integrity::fxhash::{FxHashMap, FxHashSet};
  let map: FxHashMap<String, usize> = (0..64).map(|i| (format!("key-{i}"), i)).collect();
  for i in 0..64 {
    assert_eq!(map.get(&format!("key-{i}")), Some(&i));
  }
  let set: FxHashSet<u64> = (0..32u64).collect();
  assert_eq!(set.len(), 32);
  let rnd = FxBuildHasher::randomized();
  assert_eq!(rnd.hash_one("stable"), rnd.hash_one("stable"));
}

#[test]
fn heap_table_crud_hash_directed_ops_and_traits() {
  let mut t: HeapTable<String, usize> = HeapTable::with_seed(0xCAFE);
  assert!(t.is_empty() && t.seed() == 0xCAFE);
  assert_eq!(t.get("missing"), None);
  assert_eq!(t.remove("missing"), None);

  for i in 0..256usize {
    assert_eq!(t.insert(format!("k{i}"), i), None);
  }
  assert_eq!(t.len(), 256);
  assert!(!t.insert_if_absent("k10".into(), 999));
  assert_eq!(t.get("k10"), Some(&10));
  assert!(t.insert_if_absent("k256".into(), 256));
  assert_eq!(t.insert("k10".into(), 1000), Some(10));
  *t.get_mut("k10").unwrap() += 5;
  assert_eq!(t.get("k10"), Some(&1005));
  assert!(t.contains_key("k256"));

  // Remove even keys to exercise backward-shift deletion.
  for i in (0..256usize).step_by(2) {
    assert_eq!(t.remove(&format!("k{i}")), Some(if i == 10 { 1005 } else { i }));
    assert_eq!(t.remove(&format!("k{i}")), None);
  }
  for i in 0..256usize {
    assert_eq!(t.get(&format!("k{i}")), (i % 2 == 1).then_some(&i));
  }

  // Hash-directed pair lookup without allocating a tuple key.
  let mut pairs: HeapTable<(String, String), u32> = HeapTable::with_capacity(8, 7);
  let h = fx_hash_str_pair("svc", "op");
  assert_eq!(pairs.upsert_by_hash(h, |(a, b)| a == "svc" && b == "op", || ("svc".into(), "op".into()), 1, true), (None, true));
  assert_eq!(pairs.get_by_hash(h, |(a, b)| a == "svc" && b == "op"), Some(&1));
  *pairs.get_mut_by_hash(h, |(a, b)| a == "svc" && b == "op").unwrap() = 2;
  assert_eq!(pairs.upsert_by_hash(h, |(a, b)| a == "svc" && b == "op", || unreachable!(), 9, false), (None, false));
  assert_eq!(pairs.upsert_by_hash(h, |(a, b)| a == "svc" && b == "op", || unreachable!(), 3, true), (Some(2), false));
  assert_eq!(pairs.remove_by_hash(h, |(a, b)| a == "svc" && b == "op"), Some(3));
  assert!(pairs.is_empty());

  // Traits: FromIterator, Clone, PartialEq, Debug, iter_mut, clear.
  let mut collected: HeapTable<i32, i32> = [(1, 10), (2, 20)].into_iter().collect();
  assert_eq!(collected.clone(), collected);
  assert!(!format!("{collected:?}").is_empty());
  for (_, v) in collected.iter_mut() {
    *v *= 2;
  }
  assert_eq!(collected.get(&1), Some(&20));
  collected.clear();
  assert!(collected.is_empty() && collected.get(&1).is_none());
}

#[test]
fn heap_table_into_iter_get_or_insert_with_and_map_values() {
  // Empty table into_iter and map_values.
  let empty: HeapTable<String, u32> = HeapTable::new();
  let empty_seed = empty.seed();
  let mapped_empty = empty.map_values(|v| u64::from(v) + 1);
  assert!(mapped_empty.is_empty() && mapped_empty.seed() == empty_seed);
  let mut empty_it = mapped_empty.into_iter();
  assert_eq!((empty_it.len(), empty_it.size_hint(), empty_it.next(), empty_it.next()), (0, (0, Some(0)), None, None));

  // Single-probe get_or_insert_with and get_or_insert_with_key across empty, hit, non-growing, and growing inserts.
  let mut t: HeapTable<Box<str>, usize> = HeapTable::with_seed(0xBEEF);
  for i in 0..64usize {
    let key = format!("seg_{i:02}");
    let v = t.get_or_insert_with_key(key.as_str(), || Box::from(key.as_str()), || i * 10);
    assert_eq!(*v, i * 10);
    *v += 1;
    let existing = t.get_or_insert_with_key(key.as_str(), || unreachable!("key closure must not run on hit"), || unreachable!("val closure must not run on hit"));
    assert_eq!(*existing, i * 10 + 1);
  }
  assert_eq!(t.len(), 64);

  // Owned get_or_insert_with on existing and new keys.
  let hit = t.get_or_insert_with(Box::from("seg_10"), || unreachable!("val closure must not run on hit"));
  assert_eq!(*hit, 101);
  let inserted = t.get_or_insert_with(Box::from("seg_extra"), || 777);
  assert_eq!(*inserted, 777);
  assert_eq!(t.len(), 65);

  // map_values transforms value type without re-hashing and preserves seed/entries.
  let mapped: HeapTable<Box<str>, String> = t.map_values(|v| format!("v={v}"));
  assert_eq!((mapped.len(), mapped.seed(), mapped.get("seg_10").map(String::as_str), mapped.get("seg_extra").map(String::as_str)), (65, 0xBEEF, Some("v=101"), Some("v=777")));

  // Owned IntoIterator after removals (backward-shift) with ExactSizeIterator checks.
  let mut after_rm = mapped;
  for i in (0..64usize).step_by(2) {
    assert!(after_rm.remove(format!("seg_{i:02}").as_str()).is_some());
  }
  assert_eq!(after_rm.len(), 33);
  let mut it = after_rm.into_iter();
  assert_eq!((it.len(), it.size_hint()), (33, (33, Some(33))));
  let mut drained = BTreeMap::new();
  for (k, v) in &mut it {
    assert!(drained.insert(k, v).is_none());
  }
  assert_eq!((it.len(), it.next(), drained.len()), (0, None, 33));
  assert_eq!(drained.get("seg_extra").map(String::as_str), Some("v=777"));
  for i in 0..64usize {
    let key = format!("seg_{i:02}");
    let exp = (i % 2 == 1).then(|| format!("v={}", i * 10 + 1));
    assert_eq!(drained.get(key.as_str()).cloned(), exp);
  }
}

#[test]
fn inline_map_inline_operations_and_spill_boundary() {
  let mut map: InlineMap<String, u32, 4> = InlineMap::new();
  assert!(map.is_empty() && !map.is_spilled());
  for i in 0..4u32 {
    assert_eq!(map.insert(format!("k{i}"), i), None);
    assert!(!map.is_spilled());
  }
  assert_eq!(map.insert("k2".into(), 200), Some(2));
  assert!(!map.insert_if_absent("k1".into(), 999));
  assert!(!map.is_spilled() && map.len() == 4);

  assert_eq!(map.insert("k4".into(), 4), None);
  assert!(map.is_spilled() && map.len() == 5);
  for (k, v) in [("k0", 0), ("k1", 1), ("k2", 200), ("k3", 3), ("k4", 4)] {
    assert_eq!(map.get(k), Some(&v));
  }
  assert!(map.contains_key("k3") && !map.contains_key("missing"));
  assert_eq!(map.insert("k4".into(), 400), Some(4));
  assert!(!map.insert_if_absent("k4".into(), 999));
  assert!(map.insert_if_absent("k5".into(), 5));
  assert_eq!((map.get("k4"), map.get("k5"), map.len()), (Some(&400), Some(&5), 6));
}

#[test]
fn inline_map_borrow_cow_get_mut_and_non_ord_keys() {
  #[derive(Debug, Clone, PartialEq, Eq, Hash)]
  enum NonOrdKey {
    Title,
    Meta(Cow<'static, str>),
  }

  let mut non_ord: InlineMap<NonOrdKey, usize, 2> = InlineMap::default();
  assert!(non_ord.insert_if_absent(NonOrdKey::Title, 0));
  assert!(non_ord.insert_if_absent(NonOrdKey::Meta(Cow::Borrowed("desc")), 1));
  assert!(!non_ord.is_spilled());
  assert!(non_ord.insert_if_absent(NonOrdKey::Meta(Cow::Borrowed("author")), 2));
  assert!(non_ord.is_spilled());
  assert_eq!(non_ord.get(&NonOrdKey::Title), Some(&0));
  assert_eq!(non_ord.get(&NonOrdKey::Meta(Cow::Borrowed("desc"))), Some(&1));
  assert_eq!(non_ord.get(&NonOrdKey::Meta(Cow::Borrowed("author"))), Some(&2));

  let mut attrs: InlineMap<Cow<'static, str>, i32, 3> = InlineMap::new();
  attrs.insert(Cow::Borrowed("class"), 1);
  attrs.insert(Cow::Owned("data-id".into()), 2);
  *attrs.get_mut("class").unwrap() += 10;
  assert_eq!(attrs.get("class"), Some(&11));
  attrs.insert(Cow::Borrowed("lang"), 3);
  attrs.insert(Cow::Borrowed("dir"), 4);
  assert!(attrs.is_spilled());
  *attrs.get_mut("data-id").unwrap() += 20;
  assert_eq!(attrs.get("data-id"), Some(&22));
}

#[test]
fn inline_map_remove_probe_chains_clear_and_zero_inline_cap() {
  let mut small: InlineMap<&str, usize, 4> = [("a", 1), ("b", 2), ("c", 3)].into_iter().collect();
  assert_eq!((small.remove("b"), small.remove("b"), small.len()), (Some(2), None, 2));
  assert_eq!((small.get("a"), small.get("c")), (Some(&1), Some(&3)));
  assert_eq!((small.remove("c"), small.remove("a"), small.is_empty()), (Some(3), Some(1), true));

  let mut large: InlineMap<usize, usize, 4> = (0..512).map(|i| (i, i * 10)).collect();
  assert!(large.is_spilled() && large.len() == 512);
  for i in (0..512).step_by(2) {
    assert_eq!((large.remove(&i), large.remove(&i)), (Some(i * 10), None));
  }
  assert_eq!(large.len(), 256);
  for i in 0..512 {
    assert_eq!(large.get(&i), (i % 2 == 1).then_some(&(i * 10)));
  }
  for i in (0..512).step_by(2) {
    assert_eq!(large.insert(i, i * 20), None);
  }
  for i in 0..512 {
    assert_eq!(large.get(&i), Some(&if i % 2 == 0 { i * 20 } else { i * 10 }));
  }
  large.clear();
  assert!(large.is_empty() && large.get(&1).is_none());
  assert_eq!((large.insert(7, 70), large.get(&7)), (None, Some(&70)));

  let mut zero_cap: InlineMap<&str, u8, 0> = InlineMap::new();
  assert!(zero_cap.is_empty() && !zero_cap.is_spilled());
  assert_eq!(zero_cap.insert("first", 1), None);
  assert!(zero_cap.is_spilled() && zero_cap.get("first") == Some(&1));
}

#[test]
fn inline_map_iteration_equality_clone_and_collect() {
  let mut inline_m: InlineMap<String, i32, 8> = [("a".into(), 1), ("b".into(), 2), ("c".into(), 3)].into_iter().collect();
  let mut spilled_m: InlineMap<String, i32, 2> = InlineMap::new();
  spilled_m.extend([("c".into(), 3), ("a".into(), 1), ("b".into(), 2)]);
  assert!(!inline_m.is_spilled() && spilled_m.is_spilled());

  let collected: BTreeMap<String, i32> = (&spilled_m).into_iter().map(|(k, &v)| (k.clone(), v)).collect();
  assert_eq!(collected, [("a".into(), 1), ("b".into(), 2), ("c".into(), 3)].into_iter().collect());

  for (_, v) in &mut inline_m {
    *v *= 10;
  }
  assert_eq!((inline_m.keys().count(), inline_m.values().sum::<i32>()), (3, 60));
  assert_eq!(inline_m.clone(), inline_m);

  let m1: InlineMap<i32, i32, 2> = [(1, 10), (2, 20)].into_iter().collect();
  let mut m2: InlineMap<i32, i32, 2> = [(1, 10), (2, 20), (3, 30)].into_iter().collect();
  m2.remove(&3);
  assert!(!m1.is_spilled() && m2.is_spilled() && m1 == m2);
  let mut sum = 0;
  m2.for_each(|k, v| sum += k + v);
  assert_eq!(sum, 33);
}

fn verify_inline_map_iso29119_boundaries<const N: usize>(mut map: InlineMap<usize, usize, N>) {
  assert!(map.is_empty() && !map.is_spilled());
  if N == 0 {
    assert_eq!(map.insert(0, 100), None);
    assert!(map.is_spilled() && map.get(&0) == Some(&100));
    assert_eq!(map.remove(&0), Some(100));
    assert!(map.is_empty() && map.is_spilled());
    assert_eq!((map.insert(1, 200), map.get(&1)), (None, Some(&200)));
    return;
  }
  for i in 0..N {
    assert_eq!(map.insert(i, i * 10), None);
    assert!(!map.is_spilled());
  }
  assert_eq!((map.insert(0, 999), map.insert_if_absent(N - 1, 888), map.insert(0, 0)), (Some(0), false, Some(999)));
  assert!(!map.is_spilled());
  assert_eq!((map.remove(&(N - 1)), map.insert(N - 1, (N - 1) * 10)), (Some((N - 1) * 10), None));
  assert!(!map.is_spilled());

  assert_eq!(map.insert(N, N * 10), None);
  assert!(map.is_spilled() && map.len() == N + 1);
  for i in 0..=N {
    assert_eq!(map.get(&i), Some(&(i * 10)));
  }
  assert_eq!((map.remove(&N), map.remove(&(N - 1))), (Some(N * 10), Some((N - 1) * 10)));
  assert!(map.is_spilled() && map.len() == N - 1);
  assert_eq!((map.insert(N - 1, (N - 1) * 100), map.insert(N, N * 100)), (None, None));
  for i in 0..(N - 1) {
    assert_eq!(map.get(&i), Some(&(i * 10)));
  }
  assert_eq!((map.get(&(N - 1)), map.get(&N)), (Some(&((N - 1) * 100)), Some(&(N * 100))));
}

#[test]
fn inline_map_iso29119_spill_boundaries_and_seeded_constructor() {
  verify_inline_map_iso29119_boundaries(InlineMap::<usize, usize, 0>::new());
  verify_inline_map_iso29119_boundaries(InlineMap::<usize, usize, 1>::new());
  verify_inline_map_iso29119_boundaries(InlineMap::<usize, usize, 4>::new());
  verify_inline_map_iso29119_boundaries(InlineMap::<usize, usize, 8>::new());
  verify_inline_map_iso29119_boundaries(InlineMap::<usize, usize, 16>::new());
  verify_inline_map_iso29119_boundaries(InlineMap::<usize, usize, 1>::with_seed(0));
  verify_inline_map_iso29119_boundaries(InlineMap::<usize, usize, 8>::with_seed(0xdead_beef));
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum NestedNode {
  Leaf(u32),
  Wrap(Box<NestedNode>),
}

#[test]
fn depth_wrap_and_bounded_postcard_decode_semantics() {
  #[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
  struct BorrowedFrame<'a> {
    name: &'a str,
    payload: &'a [u8],
    count: u32,
  }

  let frame = BorrowedFrame { name: "cordis-wire", payload: b"hello-zero-copy", count: 99 };
  let bytes = encode_postcard(&frame).unwrap();
  assert_eq!(decode_postcard_borrowed_with_limits::<BorrowedFrame<'_>>(&bytes, bytes.len(), 16).unwrap(), frame);
  assert_eq!(decode_postcard_borrowed_with_limits::<BorrowedFrame<'_>>(&bytes, bytes.len() - 1, 16), Err(PostcardDecodeError::PayloadTooLarge { actual: bytes.len(), max: bytes.len() - 1 }));
  assert!(matches!(decode_postcard_borrowed_with_limits::<BorrowedFrame<'_>>(&bytes[..bytes.len() - 1], 1024, 16), Err(PostcardDecodeError::Postcard(_))));

  let mut with_tail = bytes.clone();
  with_tail.extend_from_slice(&[0xDE, 0xAD]);
  assert_eq!(decode_postcard_prefix_with_limits::<BorrowedFrame<'_>>(&with_tail, 16).unwrap(), (frame, &[0xDE, 0xAD][..]));
  assert_eq!(decode_postcard_borrowed_with_limits::<BorrowedFrame<'_>>(&with_tail, 1024, 16), Err(PostcardDecodeError::TrailingBytes { count: 2 }));

  let deep = (0..10).fold(NestedNode::Leaf(42), |acc, _| NestedNode::Wrap(Box::new(acc)));
  let deep_bytes = encode_postcard(&deep).unwrap();
  assert_eq!(decode_postcard_with_limits::<NestedNode>(&deep_bytes, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH).unwrap(), deep);
  assert_eq!(decode_postcard_with_limits::<NestedNode>(&deep_bytes, DEFAULT_MAX_POSTCARD_BYTES, 5), Err(PostcardDecodeError::DepthExceeded { max: 5 }));

  let (mut de_ok, st_ok) = (postcard::Deserializer::from_bytes(&deep_bytes), DepthState::new(32));
  assert_eq!(NestedNode::deserialize(DepthWrap::new(&mut de_ok, &st_ok)).unwrap(), deep);
  assert!(!st_ok.exceeded() && st_ok.remaining() == 32);

  let (mut de_fail, st_fail) = (postcard::Deserializer::from_bytes(&deep_bytes), DepthState::new(3));
  assert_eq!(NestedNode::deserialize(DepthWrap::new(&mut de_fail, &st_fail)), Err(postcard::Error::SerdeDeCustom));
  assert!(st_fail.exceeded());
  assert_eq!(DepthWrap::new(123u32, &st_ok).into_inner(), 123u32);
}

#[test]
fn bounded_postcard_encode_into_and_stack_to_heap_helpers() {
  let small = ("cordis", 42u64, true);
  let expected_small = encode_postcard(&small).unwrap();
  let mut reusable = vec![0xAA; 16];
  encode_postcard_into_bounded(&small, &mut reusable, 64).unwrap();
  assert_eq!(reusable, expected_small);
  assert_eq!(encode_postcard_bounded(&small, 64).unwrap(), expected_small);
  assert_eq!(with_encoded_postcard_bounded(&small, 64, <[u8]>::to_vec).unwrap(), expected_small);

  let small_limit = expected_small.len() - 1;
  assert!(matches!(encode_postcard_into_bounded(&small, &mut reusable, small_limit), Err(PostcardDecodeError::PayloadTooLarge { max, .. }) if max == small_limit));
  assert!(reusable.is_empty());
  assert!(matches!(with_encoded_postcard_bounded(&small, small_limit, <[u8]>::len), Err(PostcardDecodeError::PayloadTooLarge { max, .. }) if max == small_limit));

  let large: Vec<u8> = (0..512u32).map(|i| (i & 0xFF) as u8).collect();
  let expected_large = encode_postcard(&large).unwrap();
  assert!(expected_large.len() > 128);
  assert_eq!(with_encoded_postcard_bounded(&large, 1024, <[u8]>::to_vec).unwrap(), expected_large);
  assert!(matches!(with_encoded_postcard_bounded(&large, 256, <[u8]>::len), Err(PostcardDecodeError::PayloadTooLarge { max: 256, .. })));

  // Direct StackOrVecBuf / StackOrVecFlavor spill & overflow verification.
  let (mut buf, mut overflow) = (StackOrVecBuf::<16>::new(), None);
  assert!(buf.is_empty() && !buf.is_spilled());
  postcard::serialize_with_flavor(&small, StackOrVecFlavor::new(&mut buf, 64, &mut overflow)).unwrap();
  assert_eq!((buf.as_slice(), buf.is_spilled(), overflow), (expected_small.as_slice(), false, None));
  assert_eq!(buf.into_vec(), expected_small);

  let (mut big_buf, mut big_ovf) = (StackOrVecBuf::<16>::default(), None);
  postcard::serialize_with_flavor(&large, StackOrVecFlavor::new(&mut big_buf, 1024, &mut big_ovf)).unwrap();
  assert!(big_buf.is_spilled() && big_buf.as_slice() == expected_large.as_slice());
  assert_eq!(big_buf.into_vec(), expected_large);

  // Zero-copy 4-byte length-prefixed framed encoder tests.
  use cordis_integrity::codec::encode_postcard_framed_into_bounded;
  let mut framed = vec![0xFF; 8];
  encode_postcard_framed_into_bounded(&small, &mut framed, expected_small.len() + 4).unwrap();
  assert_eq!(u32::from_be_bytes([framed[0], framed[1], framed[2], framed[3]]) as usize, expected_small.len());
  assert_eq!(&framed[4..], expected_small.as_slice());

  // Payload exceeding max_bytes - 4 fails and clears buffer.
  assert!(matches!(encode_postcard_framed_into_bounded(&small, &mut framed, expected_small.len() + 3), Err(PostcardDecodeError::PayloadTooLarge { .. })));
  assert!(framed.is_empty());

  // max_bytes < 4 fails immediately.
  assert_eq!(encode_postcard_framed_into_bounded(&small, &mut framed, 3), Err(PostcardDecodeError::PayloadTooLarge { actual: 4, max: 3 }));
  assert!(framed.is_empty());
}

#[test]
fn varint_u64_wire_cursor_roundtrip_and_error_cases() {
  let samples = [0u64, 1, 127, 128, 129, 16_383, 16_384, u32::MAX as u64, (1u64 << 63) - 1, 1u64 << 63, u64::MAX];
  let mut buf = Vec::new();
  for &v in &samples {
    buf.clear();
    write_varint_u64(&mut buf, v);
    assert_eq!(buf.len(), varint_u64_len(v));
    if let Ok(u) = usize::try_from(v) {
      assert_eq!(postcard_varint_len(u), buf.len());
    }
    assert_eq!(read_varint_u64(&buf), Ok((v, &[][..])));
  }

  buf.clear();
  write_varint_u64(&mut buf, 300);
  buf.extend_from_slice(&[0xAA, 0xBB]);
  assert_eq!(read_varint_u64(&buf), Ok((300, &[0xAA, 0xBB][..])));

  for (bad, expected) in [
    (&[][..], VarintError::Eof),
    (&[0x80][..], VarintError::Eof),
    (&[0x80, 0x80][..], VarintError::Eof),
    (&[0x80, 0x00][..], VarintError::NonCanonical),
    (&[0x81, 0x80, 0x00][..], VarintError::NonCanonical),
    (&[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00][..], VarintError::NonCanonical),
    (&[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02][..], VarintError::Overflow),
  ] {
    assert_eq!(read_varint_u64(bad), Err(expected));
  }

  // WireCursor + write_len_prefixed_bytes roundtrip & error cases.
  let mut wire = Vec::new();
  wire.push(0x42);
  write_varint_u64(&mut wire, 16_384);
  write_len_prefixed_bytes(&mut wire, b"hello");
  write_len_prefixed_bytes(&mut wire, b"utf8-ok");
  let mut cur = WireCursor::new(&wire);
  assert_eq!((cur.peek(), cur.remaining_len(), cur.is_empty()), (Some(0x42), wire.len(), false));
  assert_eq!(cur.read_u8(), Ok(0x42));
  assert_eq!(cur.read_varint_usize(), Ok(16_384));
  assert_eq!(cur.read_bounded_bytes(5), Ok(&b"hello"[..]));
  assert_eq!(cur.read_str(), Ok("utf8-ok"));
  assert!(cur.is_empty() && cur.peek().is_none());
  assert_eq!(cur.read_u8(), Err(WireCursorError::UnexpectedEnd));

  let mut bad_cur = WireCursor::new(&[0x03, 0xFF, 0xFE, 0xFD]);
  assert_eq!(bad_cur.read_bounded_bytes(2), Err(WireCursorError::LimitExceeded { actual: 3, max: 2 }));
  let mut bad_utf8 = WireCursor::new(&[0x02, 0xFF, 0xFE]);
  assert_eq!(bad_utf8.read_str(), Err(WireCursorError::BadUtf8));

  // Varint > u64::MAX must always fail closed with Overflow.
  let mut ovf_u64 = WireCursor::new(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02]);
  assert_eq!(ovf_u64.read_varint_usize(), Err(WireCursorError::BadVarint(VarintError::Overflow)));

  // Varints above u32::MAX must fail closed with Overflow on 32-bit/wasm32 targets
  // and decode without truncation on 64-bit targets.
  for val in [u64::from(u32::MAX) + 1, u64::MAX] {
    let mut encoded = Vec::new();
    write_varint_u64(&mut encoded, val);
    let mut cur = WireCursor::new(&encoded);
    #[cfg(target_pointer_width = "32")]
    {
      assert_eq!(cur.read_varint_usize(), Err(WireCursorError::BadVarint(VarintError::Overflow)));
      let mut len_cur = WireCursor::new(&encoded);
      assert_eq!(len_cur.read_bounded_bytes(usize::MAX), Err(WireCursorError::BadVarint(VarintError::Overflow)));
    }
    #[cfg(target_pointer_width = "64")]
    assert_eq!(cur.read_varint_usize(), Ok(usize::try_from(val).unwrap()));
  }
}

#[test]
fn config_de_key_normalization_handles_small_and_spilled_objects() {
  #[derive(Clone)]
  enum Val {
    Null,
    Int(i64),
    Obj(Vec<(String, Val)>),
  }
  #[derive(Clone, Copy)]
  struct ValNode<'a>(&'a Val);
  impl<'de> ConfigNode<'de> for ValNode<'de> {
    fn kind(self) -> ConfigNodeKind<'de> {
      match self.0 {
        Val::Null => ConfigNodeKind::Null,
        Val::Int(i) => ConfigNodeKind::Int(*i),
        Val::Obj(es) => ConfigNodeKind::Object(es.len()),
      }
    }
    fn array_get(self, _: usize) -> Option<Self> {
      None
    }
    fn object_get(self, i: usize) -> Option<(&'de str, Self)> {
      match self.0 {
        Val::Obj(es) => es.get(i).map(|(k, v)| (k.as_str(), Self(v))),
        _ => None,
      }
    }
  }

  let mut entries: Vec<(String, Val)> = (0..24).map(|i| (format!("fieldKey{i}"), Val::Int(i))).collect();
  entries.extend([("field_key0".into(), Val::Int(100)), ("field_key1".into(), Val::Null)]);
  let root = Val::Obj(entries);

  let opts = ConfigDecodeOptions { normalize_keys: true, skip_null_fields: true, ..ConfigDecodeOptions::new(16) };
  let decoded: BTreeMap<String, i64> = deserialize_config_node(ValNode(&root), opts).unwrap();
  assert_eq!((decoded.len(), decoded.get("field_key0"), decoded.get("field_key1"), decoded.get("field_key23")), (23, Some(&100), None, Some(&23)));

  // Direct ConfigNodeDeserializer::new and with_depth.
  let nested = Val::Obj(vec![("a".into(), Val::Obj(vec![("b".into(), Val::Int(1))]))]);
  let ok: BTreeMap<String, BTreeMap<String, i64>> = Deserialize::deserialize(ConfigNodeDeserializer::new(ValNode(&nested), ConfigDecodeOptions::new(2))).unwrap();
  assert_eq!(ok["a"]["b"], 1);
  let err: Result<BTreeMap<String, BTreeMap<String, i64>>, ConfigDecodeError> = Deserialize::deserialize(ConfigNodeDeserializer::with_depth(ValNode(&nested), ConfigDecodeOptions::new(1), 1));
  assert_eq!(err, Err(ConfigDecodeError::DepthExceeded { max: 1 }));
}

#[test]
fn config_de_error_paths_include_dotted_keys_and_preserve_depth_exceeded() {
  #[derive(Clone)]
  enum Val {
    Int(i64),
    Str(&'static str),
    Obj(Vec<(&'static str, Val)>),
  }
  #[derive(Clone, Copy)]
  struct ValNode<'a>(&'a Val);
  impl<'de> ConfigNode<'de> for ValNode<'de> {
    fn kind(self) -> ConfigNodeKind<'de> {
      match self.0 {
        Val::Int(i) => ConfigNodeKind::Int(*i),
        Val::Str(s) => ConfigNodeKind::String(s),
        Val::Obj(es) => ConfigNodeKind::Object(es.len()),
      }
    }
    fn array_get(self, _: usize) -> Option<Self> {
      None
    }
    fn object_get(self, i: usize) -> Option<(&'de str, Self)> {
      match self.0 {
        Val::Obj(es) => es.get(i).map(|(k, v)| (*k, Self(v))),
        _ => None,
      }
    }
  }

  #[derive(Debug, Deserialize, PartialEq, Eq)]
  #[serde(rename_all = "snake_case")]
  enum ErrorMode {
    Strict,
    Lenient,
  }
  #[derive(Debug, Deserialize, PartialEq, Eq)]
  struct InnerOpts {
    max_items: u8,
  }
  #[derive(Debug, Deserialize, PartialEq, Eq)]
  struct RenderOptions {
    error_mode: ErrorMode,
    #[serde(default)]
    nested: Option<InnerOpts>,
  }
  #[derive(Debug, Deserialize, PartialEq, Eq)]
  struct RootConfig {
    port: u8,
    render_options: RenderOptions,
  }

  let opts = ConfigDecodeOptions { normalize_keys: true, checked_int_narrowing: true, ..ConfigDecodeOptions::new(16) };

  // 1. Single-level integer range error -> "port: ..."
  let bad_port = Val::Obj(vec![("port", Val::Int(999)), ("render_options", Val::Obj(vec![("error_mode", Val::Str("strict"))]))]);
  let err = deserialize_config_node::<_, RootConfig>(ValNode(&bad_port), opts).unwrap_err();
  let ConfigDecodeError::Message(msg) = err else { panic!("expected Message, got {err:?}") };
  assert!(msg.starts_with("port: "), "unexpected single-level error: {msg}");

  // 2. Single-level type mismatch error -> "port: invalid type: ..."
  let bad_port_type = Val::Obj(vec![("port", Val::Str("nope")), ("render_options", Val::Obj(vec![("error_mode", Val::Str("strict"))]))]);
  let err = deserialize_config_node::<_, RootConfig>(ValNode(&bad_port_type), opts).unwrap_err();
  let ConfigDecodeError::Message(msg) = err else { panic!("expected Message, got {err:?}") };
  assert!(msg.starts_with("port: "), "unexpected type mismatch error: {msg}");

  // 3. Nested 2-level struct error (including camelCase normalization) -> "render_options.error_mode: ..."
  let bad_mode = Val::Obj(vec![("port", Val::Int(80)), ("renderOptions", Val::Obj(vec![("errorMode", Val::Str("bogus"))]))]);
  let err = deserialize_config_node::<_, RootConfig>(ValNode(&bad_mode), opts).unwrap_err();
  let ConfigDecodeError::Message(msg) = err else { panic!("expected Message, got {err:?}") };
  assert!(msg.starts_with("render_options.error_mode: "), "unexpected 2-level error: {msg}");

  // 4. Nested 3-level struct error -> "render_options.nested.max_items: ..."
  let bad_inner = Val::Obj(vec![("port", Val::Int(80)), ("render_options", Val::Obj(vec![("error_mode", Val::Str("lenient")), ("nested", Val::Obj(vec![("max_items", Val::Int(300))]))]))]);
  let err = deserialize_config_node::<_, RootConfig>(ValNode(&bad_inner), opts).unwrap_err();
  let ConfigDecodeError::Message(msg) = err else { panic!("expected Message, got {err:?}") };
  assert!(msg.starts_with("render_options.nested.max_items: "), "unexpected 3-level error: {msg}");

  // 5. Map (`next_entry_seed`) nested error -> "outer.inner: ..."
  let bad_map = Val::Obj(vec![("outer", Val::Obj(vec![("inner", Val::Str("not-a-number"))]))]);
  let err = deserialize_config_node::<_, BTreeMap<String, BTreeMap<String, u8>>>(ValNode(&bad_map), opts).unwrap_err();
  let ConfigDecodeError::Message(msg) = err else { panic!("expected Message, got {err:?}") };
  assert!(msg.starts_with("outer.inner: "), "unexpected map nested error: {msg}");

  // 6. DepthExceeded must be preserved unchanged without being wrapped into Message.
  let deep = Val::Obj(vec![("a", Val::Obj(vec![("b", Val::Obj(vec![("c", Val::Int(1))]))]))]);
  let err = deserialize_config_node::<_, BTreeMap<String, BTreeMap<String, BTreeMap<String, i64>>>>(ValNode(&deep), ConfigDecodeOptions::new(2)).unwrap_err();
  assert_eq!(err, ConfigDecodeError::DepthExceeded { max: 2 });
}

#[test]
fn http_host_and_authority_validation_covers_valid_ipv6_and_malformed_cases() {
  use cordis_integrity::{is_valid_http_host, is_valid_http_host_bytes, validate_authority_and_host};

  for valid in [
    "example.com", "example.com:0", "example.com:80", "Example.COM:443", "example.com:65535", "localhost", "localhost:8080", "127.0.0.1", "127.0.0.1:3000", "[::1]", "[::1]:0", "[::1]:80",
    "[::1]:443", "[::1]:8080", "[::1]:65535", "[2001:db8::1]:443", "[::ffff:127.0.0.1]:8080", "sub_domain.example-1.test",
  ] {
    assert!(is_valid_http_host(valid), "expected valid host: {valid:?}");
  }
  for invalid in [
    "", " ", "example.com ", " example.com", "example.com\t", "example.com\r\n", "example.com\0", "exämple.com", "example.com/path", "example.com?q=1", "example.com#frag", "user@example.com",
    "user:pass@example.com", ":80", "example.com:", "example.com:abc", "example.com:80:90", "example.com:65536", "example.com:999999999", "example.com:+80", "[::1", "::1]", "[]", "[::1]extra",
    "[::1]:", "[::1]:abc", "[::1]:65536", "[::1]:999999999", "[::1]:+80", "[[::1]]", "[not-an-ip]", "[!$&'()]", "[127.0.0.1]", "[127.0.0.1]:8080", "example.com\\evil",
  ] {
    assert!(!is_valid_http_host(invalid), "expected invalid host: {invalid:?}");
  }
  assert!(!is_valid_http_host_bytes(b"example.com\x80"));
  assert!(!is_valid_http_host_bytes(b"example.com\x7f"));

  assert_eq!(validate_authority_and_host(None, core::iter::empty::<&[u8]>()), Ok(None));
  assert_eq!(validate_authority_and_host(Some("example.com:443"), core::iter::empty::<&[u8]>()), Ok(Some("example.com:443")));
  assert_eq!(validate_authority_and_host(None, [b"example.com".as_slice()]), Ok(Some("example.com")));
  assert_eq!(validate_authority_and_host(Some("Example.COM:443"), [b"example.com:443".as_slice()]), Ok(Some("Example.COM:443")));
  assert_eq!(validate_authority_and_host(Some("[::1]:8080"), [b"[::1]:8080".as_slice()]), Ok(Some("[::1]:8080")));

  assert_eq!(validate_authority_and_host(Some("good.example"), [b"evil.example".as_slice()]), Err("conflicting HTTP authority and Host header"));
  assert_eq!(validate_authority_and_host(Some("example.com:443"), [b"example.com:8443".as_slice()]), Err("conflicting HTTP authority and Host header"));
  assert_eq!(validate_authority_and_host(None, [b"a.example".as_slice(), b"a.example".as_slice()]), Err("duplicate HTTP Host header"));
  assert_eq!(validate_authority_and_host(Some("a.example"), [b"a.example".as_slice(), b"b.example".as_slice()]), Err("duplicate HTTP Host header"));
  assert_eq!(validate_authority_and_host(Some("user@example.com"), core::iter::empty::<&[u8]>()), Err("invalid HTTP authority"));
  assert_eq!(validate_authority_and_host(None, [b"bad/host".as_slice()]), Err("invalid HTTP Host header"));
}

#[test]
fn hex_nibble_lut_and_const_fn_cover_all_256_bytes() {
  use cordis_integrity::{HEX_NIBBLE_LUT, hex_nibble};

  const ZERO: Option<u8> = hex_nibble(b'0');
  const LOWER_F: Option<u8> = hex_nibble(b'f');
  const UPPER_A: Option<u8> = hex_nibble(b'A');
  const INVALID: Option<u8> = hex_nibble(b'g');
  assert_eq!((ZERO, LOWER_F, UPPER_A, INVALID), (Some(0), Some(15), Some(10), None));

  for b in 0u8..=255 {
    let expected = match b {
      b'0'..=b'9' => Some(b - b'0'),
      b'a'..=b'f' => Some(b - b'a' + 10),
      b'A'..=b'F' => Some(b - b'A' + 10),
      _ => None,
    };
    assert_eq!(HEX_NIBBLE_LUT[b as usize], expected.unwrap_or(0xFF), "HEX_NIBBLE_LUT mismatch at byte 0x{b:02x}");
    assert_eq!(hex_nibble(b), expected, "hex_nibble mismatch at byte 0x{b:02x}");
  }
}

#[test]
fn http_field_val_lut_matches_rfc9110_for_all_256_bytes() {
  use cordis_integrity::{HTTP_FIELD_VAL_LUT, is_valid_http_field_value_bytes};

  for b in 0u8..=255 {
    let expected = b == b'\t' || (b >= 0x20 && b != 0x7F);
    assert_eq!(HTTP_FIELD_VAL_LUT[b as usize] != 0, expected, "HTTP_FIELD_VAL_LUT mismatch at byte 0x{b:02x}");
    assert_eq!(is_valid_http_field_value_bytes(&[b]), expected, "is_valid_http_field_value_bytes mismatch at byte 0x{b:02x}");
  }
}

#[cfg(feature = "pqc")]
#[test]
fn current_unix_secs_returns_plausible_timestamp_on_native() {
  let now = cordis_integrity::current_unix_secs("test_at").expect("native system clock should be available");
  assert!(now > 1_700_000_000, "unexpected unix timestamp: {now}");
}

#[test]
fn consolidated_hex_swar_ascii_u64_and_percent_decode_primitives() {
  use cordis_integrity::http::{decode_percent_strict, decode_percent_strict_cow, decode_percent_strict_into};
  use cordis_integrity::{HEX_LOWER, has_byte_swar, has_byte_swar_mask, has_zero_byte, parse_ascii_u64};

  assert_eq!(HEX_LOWER, b"0123456789abcdef");
  assert_eq!(has_zero_byte(u64::from_le_bytes(*b"abcdefgh")), 0);
  assert_eq!(has_zero_byte(u64::from_le_bytes(*b"abc\0efgh")), 0x80u64 << 24);
  assert_eq!(has_zero_byte(u64::from_le_bytes([0, 1, 0, 1, 2, 0x80, 0xFF, 0])), 0x8000_0000_0080_0080);
  let w = u64::from_le_bytes(*b"a%cdef%h");
  assert_eq!(has_byte_swar_mask(w, b'%'), (0x80u64 << 8) | (0x80u64 << 48));
  assert!(has_byte_swar(w, b'%') && has_byte_swar(w, b'a') && !has_byte_swar(w, b'z'));

  assert_eq!((parse_ascii_u64(b"0"), parse_ascii_u64(b"00042"), parse_ascii_u64(b"18446744073709551615")), (Some(0), Some(42), Some(u64::MAX)));
  for bad in [&b""[..], b"+1", b"-1", b" 1", b"1 ", b"12a3", b"18446744073709551616", b"99999999999999999999"] {
    assert_eq!(parse_ascii_u64(bad), None, "expected None for {bad:?}");
  }

  let mut buf = [0u8; 64];
  for clean in ["", "abc", "src/components/button/index.tsx"] {
    assert!(matches!(decode_percent_strict_cow(clean), Ok(Cow::Borrowed(s)) if s == clean));
    assert_eq!(decode_percent_strict(clean).as_deref(), Ok(clean));
    assert_eq!(decode_percent_strict_into(clean, &mut buf), Ok(clean.len()));
    assert_eq!(&buf[..clean.len()], clean.as_bytes());
  }
  let (encoded, expected) = ("hello%20world%2F%E2%9C%93%21%2fend", "hello world/\u{2713}!/end");
  assert!(matches!(decode_percent_strict_cow(encoded), Ok(Cow::Owned(ref s)) if s == expected));
  assert_eq!(decode_percent_strict(encoded).as_deref(), Ok(expected));
  let n = decode_percent_strict_into(encoded, &mut buf).unwrap();
  assert_eq!(&buf[..n], expected.as_bytes());
  for bad in ["%", "a%", "trunc%2", "bad%2G", "bad%G2", "%zz"] {
    assert_eq!((decode_percent_strict(bad), decode_percent_strict_into(bad, &mut buf)), (Err("malformed percent-encoding"), Err("malformed percent-encoding")));
  }
  for bad_utf8 in ["%FF", "%C3%28", "ok%80tail"] {
    assert_eq!((decode_percent_strict(bad_utf8), decode_percent_strict_into(bad_utf8, &mut buf)), (Err("invalid UTF-8"), Err("invalid UTF-8")));
  }
  let mut tiny = [0u8; 2];
  assert_eq!(decode_percent_strict_into("abcd", &mut tiny), Err("destination buffer too small"));
  assert_eq!(decode_percent_strict_into("a%20bc", &mut tiny), Err("destination buffer too small"));
}

#[test]
fn push_u64_and_push_u64_bytes_edge_values_and_append() {
  use cordis_integrity::ascii::{push_u64, push_u64_bytes};

  for v in [0u64, 1, 9, 10, 99, 100, 999, 1000, 123_456_789, u64::MAX - 1, u64::MAX] {
    let expected = v.to_string();
    let (mut s, mut b) = (String::new(), Vec::new());
    push_u64(&mut s, v);
    push_u64_bytes(&mut b, v);
    assert_eq!(s, expected);
    assert_eq!(b, expected.as_bytes());
  }

  let mut s = String::from("id=");
  push_u64(&mut s, 0);
  s.push(':');
  push_u64(&mut s, 9);
  s.push(':');
  push_u64(&mut s, 10);
  s.push(':');
  push_u64(&mut s, u64::MAX);
  assert_eq!(s, format!("id=0:9:10:{}", u64::MAX));

  let mut b = b"len=".to_vec();
  push_u64_bytes(&mut b, 0);
  b.push(b',');
  push_u64_bytes(&mut b, 9);
  b.push(b',');
  push_u64_bytes(&mut b, 10);
  b.push(b',');
  push_u64_bytes(&mut b, u64::MAX);
  assert_eq!(b, format!("len=0,9,10,{}", u64::MAX).into_bytes());
}

#[test]
fn w3c_traceparent_parse_and_format_vectors() {
  use cordis_integrity::{format_traceparent, parse_traceparent};

  let valid_v00 = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
  let expected_trace_id = [0x4b, 0xf9, 0x2f, 0x35, 0x77, 0xb3, 0x4d, 0xa6, 0xa3, 0xce, 0x92, 0x9d, 0x0e, 0x0e, 0x47, 0x36];
  let expected_span_id = [0x00, 0xf0, 0x67, 0xaa, 0x0b, 0xa9, 0x02, 0xb7];

  let parsed = parse_traceparent(valid_v00).expect("valid v00 traceparent");
  assert_eq!(parsed, (expected_trace_id, expected_span_id, 0x01));
  assert_eq!(format_traceparent(&parsed.0, &parsed.1, parsed.2).as_deref(), Some(valid_v00));

  // ASCII space and tab trimming, plus unsampled / high trace_flags round-trip.
  let unsampled = parse_traceparent(" \t00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00\t ").expect("trimmed traceparent");
  assert_eq!(unsampled, (expected_trace_id, expected_span_id, 0x00));
  assert_eq!(format_traceparent(&unsampled.0, &unsampled.1, unsampled.2).as_deref(), Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00"));

  let custom_flags = parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-fe").expect("custom flags");
  assert_eq!(custom_flags, (expected_trace_id, expected_span_id, 0xfe));
  assert_eq!(format_traceparent(&custom_flags.0, &custom_flags.1, custom_flags.2).as_deref(), Some("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-fe"));

  // Future versions 01..=fe: exact 55 bytes and non-empty `-<ext>` tail both accepted; emitted as v00.
  for hdr in
    ["01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-ext", "fe-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra-fields"]
  {
    let ctx = parse_traceparent(hdr).expect("valid future version");
    assert_eq!(ctx, parsed);
    assert_eq!(format_traceparent(&ctx.0, &ctx.1, ctx.2).as_deref(), Some(valid_v00));
  }

  // Invalid inputs rejected per W3C Trace Context Level 1.
  for bad in [
    "", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-ext",
    "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", "ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-ext", "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-",
    "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01x", "01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01extra", "0A-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    "00-4BF92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", "00-4bf92f3577b34da6a3ce929d0e0e4736-00F067aa0ba902b7-01", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-0F",
    "00-00000000000000000000000000000000-00f067aa0ba902b7-01", "00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01", "00_4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    "00-4bf92f3577b34da6a3ce929d0e0e4736_00f067aa0ba902b7-01", "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7_01", "\n00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01\r\n", "00-4bf92f3577b34da6a3ce929d0e0e473\u{00e9}-00f067aa0ba902b7-01",
  ] {
    assert_eq!(parse_traceparent(bad), None, "expected rejection for {bad:?}");
  }

  // Zero trace_id or span_id cannot be formatted.
  assert_eq!(format_traceparent(&[0; 16], &[1; 8], 0x01), None);
  assert_eq!(format_traceparent(&[1; 16], &[0; 8], 0x01), None);
  assert_eq!(format_traceparent(&[0; 16], &[0; 8], 0x00), None);
}

#[test]
fn days_from_civil_and_civil_from_days_round_trip() {
  use cordis_integrity::{civil_from_days, days_from_civil};

  assert_eq!(days_from_civil(1970, 1, 1), 0);
  assert_eq!(days_from_civil(1969, 12, 31), -1);
  assert_eq!(days_from_civil(2000, 1, 1), 10_957);
  assert_eq!(days_from_civil(2000, 2, 29), 11_016);
  assert_eq!(days_from_civil(2024, 2, 29), 19_782);
  assert_eq!(days_from_civil(2100, 3, 1), 47_541);
  assert_eq!(days_from_civil(0, 1, 1), -719_528);

  for z in [-719_528i64, -100_000, -1, 0, 1, 10_957, 11_016, 19_782, 47_541, 100_000] {
    let (y, m, d) = civil_from_days(z);
    assert_eq!(days_from_civil(y, u32::from(m), u32::from(d)), z, "round-trip failed for z={z}");
  }
  for z in -1_500i64..=1_500 {
    let (y, m, d) = civil_from_days(z);
    assert_eq!(days_from_civil(y, u32::from(m), u32::from(d)), z);
  }
}

#[test]
fn format_rfc3339_utc_epoch_leap_days_and_boundaries() {
  use cordis_integrity::{days_from_civil, format_rfc3339_utc};

  assert_eq!(format_rfc3339_utc(0), "1970-01-01T00:00:00Z");
  assert_eq!(format_rfc3339_utc(86_399), "1970-01-01T23:59:59Z");
  assert_eq!(format_rfc3339_utc(86_400), "1970-01-02T00:00:00Z");
  assert_eq!(format_rfc3339_utc((days_from_civil(2000, 2, 29) as u64) * 86_400), "2000-02-29T00:00:00Z");
  assert_eq!(format_rfc3339_utc((days_from_civil(2024, 2, 29) as u64) * 86_400 + 86_399), "2024-02-29T23:59:59Z");
  assert_eq!(format_rfc3339_utc((days_from_civil(2100, 3, 1) as u64) * 86_400), "2100-03-01T00:00:00Z");
  assert_eq!(format_rfc3339_utc(1_700_000_000), "2023-11-14T22:13:20Z");
}

#[test]
fn find_byte_swar_all_offsets_and_edge_bytes() {
  use cordis_integrity::find_byte_swar;

  assert_eq!(find_byte_swar(b"", b'%'), None);
  assert_eq!(find_byte_swar(b"abcdefg", b'%'), None);
  assert_eq!(find_byte_swar(b"abcdefgh", b'%'), None);
  assert_eq!(find_byte_swar(b"abcdefghijklmnop", b'%'), None);

  for len in 1..=25usize {
    for pos in 0..len {
      for needle in [0x00u8, b'%', b'/', 0x7F, 0x80, 0xFF] {
        let fill = if needle == b'a' { b'b' } else { b'a' };
        let mut buf = vec![fill; len];
        buf[pos] = needle;
        assert_eq!(find_byte_swar(&buf, needle), Some(pos), "len={len} pos={pos} needle={needle:#x}");
        if pos + 1 < len {
          buf[len - 1] = needle;
          assert_eq!(find_byte_swar(&buf, needle), Some(pos), "first-match len={len} pos={pos} needle={needle:#x}");
        }
      }
    }
  }
}

#[test]
fn fmt_i64_and_fmt_u128_boundary_values() {
  use cordis_integrity::ascii::{fmt_i64, fmt_u64, fmt_u128};

  for v in [i64::MIN, i64::MIN + 1, -1_000_000_000, -100, -99, -10, -9, -1, 0, 1, 9, 10, 99, 100, 1_000_000_000, i64::MAX - 1, i64::MAX] {
    let mut buf = [0u8; 21];
    assert_eq!(fmt_i64(v, &mut buf), v.to_string().as_bytes(), "fmt_i64 mismatch for {v}");
  }
  for v in [0u64, 9, 10, 99, 100, u64::MAX - 1, u64::MAX] {
    let mut buf = [0u8; 20];
    assert_eq!(fmt_u64(v, &mut buf), v.to_string().as_bytes(), "fmt_u64 mismatch for {v}");
  }
  for v in [0u128, 1, 99, 100, u64::MAX as u128, u64::MAX as u128 + 1, u128::MAX - 1, u128::MAX] {
    let mut buf = [0u8; 40];
    assert_eq!(fmt_u128(v, &mut buf), v.to_string().as_bytes(), "fmt_u128 mismatch for {v}");
  }
}

#[cfg(feature = "hash")]
#[test]
fn blake3_xof_rekey_fill_rekeys_deterministically_and_domain_separates() {
  use cordis_integrity::{BLAKE3_HASH_LEN, blake3_xof_rekey_fill};

  let init = [0x42u8; BLAKE3_HASH_LEN];
  let (mut k1, mut k2, mut k3) = (init, init, init);
  let (mut out1, mut out2, mut out3) = ([0u8; 128], [0u8; 128], [0u8; 128]);

  blake3_xof_rekey_fill(&mut k1, b"ctx-a", &mut out1);
  blake3_xof_rekey_fill(&mut k2, b"ctx-a", &mut out2);
  blake3_xof_rekey_fill(&mut k3, b"ctx-b", &mut out3);

  assert_eq!(out1, out2, "identical key+context must produce identical output");
  assert_eq!(k1, k2, "identical key+context must produce identical rekeyed state");
  assert_ne!(k1, init, "key must be rotated for fast key erasure");
  assert_ne!(out1, [0u8; 128], "output must be non-zero");
  assert_ne!(out1, out3, "distinct context must domain-separate output");
  assert_ne!(k1, k3, "distinct context must domain-separate rotated key");

  let mut out1_next = [0u8; 128];
  let k1_prev = k1;
  blake3_xof_rekey_fill(&mut k1, b"ctx-a", &mut out1_next);
  assert_ne!(out1_next, out1, "subsequent call must produce fresh stream bytes");
  assert_ne!(k1, k1_prev, "subsequent call must rotate key again");
}
