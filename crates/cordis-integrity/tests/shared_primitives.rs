#![forbid(unsafe_code)]

use std::borrow::Cow;
use std::collections::BTreeMap;
use std::hash::{BuildHasher, Hash, Hasher};

use cordis_integrity::codec::{
  DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, DepthState, DepthWrap, PostcardDecodeError, VarintError, decode_postcard_borrowed_with_limits, decode_postcard_prefix_with_limits,
  decode_postcard_with_limits, encode_postcard, encode_postcard_bounded, encode_postcard_into_bounded, read_varint_u64, with_encoded_postcard_bounded, write_varint_u64,
};
use cordis_integrity::config_de::{ConfigDecodeError, ConfigDecodeOptions, ConfigNode, ConfigNodeKind, deserialize_config_node};
use cordis_integrity::fxhash::{FX_K, FxBuildHasher, FxHasher, fx_hash_ascii_lowercase, fx_hash_bytes, fx_hash_one, fx_hash_str, fx_hash_str_pair, fx_mix, fx_process_seed};
use cordis_integrity::inline_map::InlineMap;
use serde::{Deserialize, Serialize};

// --- FxHasher / FxBuildHasher tests ---

#[test]
fn fxhash_constant_mix_and_determinism() {
  assert_eq!(FX_K, 0x517c_c1b7_2722_0a95);
  assert_eq!(fx_mix(0, 1), FX_K);
  assert_eq!(fx_mix(1, 0), 32u64.wrapping_mul(FX_K));

  let h1 = FxHasher::new();
  let h2 = FxHasher::default();
  assert_eq!(h1, h2);
  assert_eq!(h1.finish(), 0);

  let seeded = FxHasher::with_seed(0x1234_5678);
  assert_eq!(seeded.finish(), 0x1234_5678);

  let builder = FxBuildHasher::new();
  assert_eq!(builder, FxBuildHasher::default());
  assert_eq!(builder.seed(), fx_process_seed());
  assert_ne!(builder.seed(), 0);
  assert_eq!(builder.hash_one("cordis"), builder.hash_one("cordis"));

  let zero_builder = FxBuildHasher::with_seed(0);
  assert_eq!(zero_builder.seed(), 0);
  assert_eq!(zero_builder.hash_one("cordis"), fx_hash_one("cordis"));

  let seeded_builder = FxBuildHasher::with_seed(42);
  assert_eq!(seeded_builder.seed(), 42);
  assert_ne!(seeded_builder.hash_one("cordis"), zero_builder.hash_one("cordis"));
  assert_eq!(seeded_builder.hash_one("cordis"), seeded_builder.hash_one("cordis"));
}

#[test]
fn fxhash_all_integer_and_chunk_boundary_writes() {
  // Verify chunking boundaries across lengths 0..=25 (8, 4, 2, 1 tail branches).
  let mut seen = BTreeMap::new();
  for len in 0..=25usize {
    let data: Vec<u8> = (0..len).map(|i| (i as u8).wrapping_mul(31).wrapping_add(7)).collect();
    let mut h = FxHasher::new();
    h.write(&data);
    let digest = h.finish();
    // Same input must produce identical output.
    let mut h2 = FxHasher::new();
    h2.write(&data);
    assert_eq!(digest, h2.finish());
    assert_eq!(h.finish_avalanching(), digest ^ (digest >> 32));
    // Distinct length slices of this sequence should not collide.
    assert!(seen.insert(digest, len).is_none(), "unexpected collision at len={len}");
  }

  // Exercise all integer Hasher methods.
  let mut h = FxHasher::new();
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
  let out1 = h.finish();
  assert_ne!(out1, 0);

  let mut h_copy = FxHasher::new();
  h_copy.write_u8(1);
  h_copy.write_u16(2);
  h_copy.write_u32(3);
  h_copy.write_u64(4);
  h_copy.write_u128(5);
  h_copy.write_usize(6);
  h_copy.write_i8(-1);
  h_copy.write_i16(-2);
  h_copy.write_i32(-3);
  h_copy.write_i64(-4);
  h_copy.write_i128(-5);
  h_copy.write_isize(-6);
  assert_eq!(out1, h_copy.finish());
}

#[test]
fn fxhash_one_shot_helpers_cover_bytes_pairs_and_ascii_case() {
  assert_eq!(fx_hash_str("alpha"), fx_hash_bytes(b"alpha"));
  assert_ne!(fx_hash_bytes(b"a"), fx_hash_bytes(b"b"));
  assert_ne!(fx_hash_bytes(b""), fx_hash_bytes(b"\0"));

  // Boundary safety for pair hashing: ("ab", "c") != ("a", "bc").
  assert_ne!(fx_hash_str_pair("ab", "c"), fx_hash_str_pair("a", "bc"));
  assert_eq!(fx_hash_str_pair("svc", "method"), fx_hash_str_pair("svc", "method"));

  // ASCII case-insensitive hashing.
  assert_eq!(fx_hash_ascii_lowercase("Content-Type"), fx_hash_ascii_lowercase("content-type"));
  assert_eq!(fx_hash_ascii_lowercase("X-CORDIS-ID"), fx_hash_ascii_lowercase("x-cordis-id"));
  assert_ne!(fx_hash_ascii_lowercase("alpha"), fx_hash_ascii_lowercase("beta"));
}

#[cfg(feature = "std")]
#[test]
fn fxhash_std_collections_and_randomized_builder() {
  use cordis_integrity::fxhash::{FxHashMap, FxHashSet};

  let mut map: FxHashMap<String, usize> = FxHashMap::default();
  for i in 0..64 {
    map.insert(format!("key-{i}"), i);
  }
  for i in 0..64 {
    assert_eq!(map.get(&format!("key-{i}")), Some(&i));
  }

  let mut set: FxHashSet<u64> = FxHashSet::default();
  for i in 0..32u64 {
    assert!(set.insert(i));
  }
  assert_eq!(set.len(), 32);

  let rnd = FxBuildHasher::randomized();
  assert_eq!(rnd.hash_one("stable-within-builder"), rnd.hash_one("stable-within-builder"));
}

// --- InlineMap tests ---

#[test]
fn inline_map_inline_operations_and_spill_boundary() {
  let mut map: InlineMap<String, u32, 4> = InlineMap::new();
  assert!(map.is_empty());
  assert_eq!(map.len(), 0);
  assert!(!map.is_spilled());

  // Fill up to exact inline capacity N = 4.
  for i in 0..4u32 {
    assert_eq!(map.insert(format!("k{i}"), i), None);
    assert!(!map.is_spilled());
  }
  assert_eq!(map.len(), 4);

  // Overwriting an existing key while full does NOT spill.
  assert_eq!(map.insert("k2".into(), 200), Some(2));
  assert!(!map.is_spilled());
  assert_eq!(map.len(), 4);
  assert_eq!(map.get("k2"), Some(&200));

  // insert_if_absent on existing key while full returns false and does NOT spill.
  assert!(!map.insert_if_absent("k1".into(), 999));
  assert!(!map.is_spilled());
  assert_eq!(map.get("k1"), Some(&1));

  // Inserting the (N + 1)-th distinct key triggers spill to heap.
  assert_eq!(map.insert("k4".into(), 4), None);
  assert!(map.is_spilled());
  assert_eq!(map.len(), 5);

  // All inline entries survive spill intact and support Borrow<&str> lookups.
  assert_eq!(map.get("k0"), Some(&0));
  assert_eq!(map.get("k1"), Some(&1));
  assert_eq!(map.get("k2"), Some(&200));
  assert_eq!(map.get("k3"), Some(&3));
  assert_eq!(map.get("k4"), Some(&4));
  assert!(map.contains_key("k3"));
  assert!(!map.contains_key("missing"));

  // Overwrite and insert_if_absent after spill.
  assert_eq!(map.insert("k4".into(), 400), Some(4));
  assert_eq!(map.get("k4"), Some(&400));
  assert!(!map.insert_if_absent("k4".into(), 999));
  assert_eq!(map.get("k4"), Some(&400));
  assert!(map.insert_if_absent("k5".into(), 5));
  assert_eq!(map.get("k5"), Some(&5));
  assert_eq!(map.len(), 6);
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

  // Cow<'static, str> keys looked up with &str.
  let mut attrs: InlineMap<Cow<'static, str>, i32, 3> = InlineMap::new();
  attrs.insert(Cow::Borrowed("class"), 1);
  attrs.insert(Cow::Owned("data-id".into()), 2);
  if let Some(v) = attrs.get_mut("class") {
    *v += 10;
  }
  assert_eq!(attrs.get("class"), Some(&11));
  attrs.insert(Cow::Borrowed("lang"), 3);
  attrs.insert(Cow::Borrowed("dir"), 4);
  assert!(attrs.is_spilled());
  if let Some(v) = attrs.get_mut("data-id") {
    *v += 20;
  }
  assert_eq!(attrs.get("data-id"), Some(&22));
}

#[test]
fn inline_map_remove_probe_chains_clear_and_zero_inline_cap() {
  // Inline remove (first, middle, last, missing).
  let mut small: InlineMap<&str, usize, 4> = InlineMap::new();
  small.insert("a", 1);
  small.insert("b", 2);
  small.insert("c", 3);
  assert_eq!(small.remove("b"), Some(2));
  assert_eq!(small.remove("b"), None);
  assert_eq!(small.len(), 2);
  assert_eq!(small.get("a"), Some(&1));
  assert_eq!(small.get("c"), Some(&3));
  assert_eq!(small.remove("c"), Some(3));
  assert_eq!(small.remove("a"), Some(1));
  assert!(small.is_empty());

  // Spilled remove stress test verifying backward-shift deletion keeps probe chains intact.
  let mut large: InlineMap<usize, usize, 4> = InlineMap::new();
  for i in 0..512usize {
    assert_eq!(large.insert(i, i * 10), None);
  }
  assert!(large.is_spilled());
  assert_eq!(large.len(), 512);

  // Remove all even keys and verify all odd keys remain reachable.
  for i in (0..512usize).step_by(2) {
    assert_eq!(large.remove(&i), Some(i * 10));
    assert_eq!(large.remove(&i), None);
  }
  assert_eq!(large.len(), 256);
  for i in 0..512usize {
    if i % 2 == 0 {
      assert_eq!(large.get(&i), None);
    } else {
      assert_eq!(large.get(&i), Some(&(i * 10)));
    }
  }

  // Re-insert removed keys and verify full integrity.
  for i in (0..512usize).step_by(2) {
    assert_eq!(large.insert(i, i * 20), None);
  }
  assert_eq!(large.len(), 512);
  for i in 0..512usize {
    let expected = if i % 2 == 0 { i * 20 } else { i * 10 };
    assert_eq!(large.get(&i), Some(&expected));
  }

  // Clear preserves usability.
  large.clear();
  assert!(large.is_empty());
  assert_eq!(large.get(&1), None);
  assert_eq!(large.insert(7, 70), None);
  assert_eq!(large.get(&7), Some(&70));

  // N == 0 edge case: spills immediately on first insert without panicking.
  let mut zero_cap: InlineMap<&str, u8, 0> = InlineMap::new();
  assert!(zero_cap.is_empty());
  assert!(!zero_cap.is_spilled());
  assert_eq!(zero_cap.insert("first", 1), None);
  assert!(zero_cap.is_spilled());
  assert_eq!(zero_cap.get("first"), Some(&1));
}

#[test]
fn inline_map_iteration_equality_clone_and_collect() {
  let mut inline_m: InlineMap<String, i32, 8> = [("a".into(), 1), ("b".into(), 2), ("c".into(), 3)].into_iter().collect();
  assert!(!inline_m.is_spilled());

  // Build an equivalent map that has spilled (N = 2).
  let mut spilled_m: InlineMap<String, i32, 2> = InlineMap::new();
  spilled_m.extend([("c".into(), 3), ("a".into(), 1), ("b".into(), 2)]);
  assert!(spilled_m.is_spilled());

  // Check iter, iter_mut, keys, values, for_each, and IntoIterator.
  let mut collected: BTreeMap<String, i32> = BTreeMap::new();
  for (k, &v) in &spilled_m {
    collected.insert(k.clone(), v);
  }
  assert_eq!(collected.len(), 3);
  assert_eq!(collected["a"], 1);
  assert_eq!(collected["b"], 2);
  assert_eq!(collected["c"], 3);

  for (_, v) in &mut inline_m {
    *v *= 10;
  }
  assert_eq!(inline_m.get("a"), Some(&10));
  assert_eq!(inline_m.get("b"), Some(&20));
  assert_eq!(inline_m.get("c"), Some(&30));

  let keys_count = inline_m.keys().count();
  let vals_sum: i32 = inline_m.values().sum();
  assert_eq!(keys_count, 3);
  assert_eq!(vals_sum, 60);

  let cloned = inline_m.clone();
  assert_eq!(cloned, inline_m);

  // Equality across inline vs spilled with same N.
  let mut m1: InlineMap<i32, i32, 2> = InlineMap::new();
  m1.insert(1, 10);
  m1.insert(2, 20);
  let mut m2: InlineMap<i32, i32, 2> = InlineMap::new();
  m2.insert(1, 10);
  m2.insert(2, 20);
  m2.insert(3, 30);
  m2.remove(&3);
  assert!(!m1.is_spilled());
  assert!(m2.is_spilled());
  assert_eq!(m1, m2);

  // for_each consumes all items.
  let mut sum = 0;
  m2.for_each(|k, v| sum += k + v);
  assert_eq!(sum, 1 + 10 + 2 + 20);
}

fn verify_inline_map_iso29119_boundaries<const N: usize>(mut map: InlineMap<usize, usize, N>) {
  assert!(map.is_empty());
  assert!(!map.is_spilled());

  if N == 0 {
    assert_eq!(map.insert(0, 100), None);
    assert!(map.is_spilled());
    assert_eq!(map.len(), 1);
    assert_eq!(map.get(&0), Some(&100));
    assert_eq!(map.remove(&0), Some(100));
    assert!(map.is_empty());
    assert!(map.is_spilled());
    assert_eq!(map.insert(1, 200), None);
    assert_eq!(map.get(&1), Some(&200));
    return;
  }

  // N - 1 boundary: stays inline.
  for i in 0..(N - 1) {
    assert_eq!(map.insert(i, i * 10), None);
    assert!(!map.is_spilled());
  }
  assert_eq!(map.len(), N - 1);

  // Exact N boundary: still inline; overwrite and insert_if_absent on existing key do not spill.
  assert_eq!(map.insert(N - 1, (N - 1) * 10), None);
  assert_eq!(map.len(), N);
  assert!(!map.is_spilled());
  assert_eq!(map.insert(0, 999), Some(0));
  assert!(!map.is_spilled());
  assert!(!map.insert_if_absent(N - 1, 888));
  assert!(!map.is_spilled());
  assert_eq!(map.insert(0, 0), Some(999));

  // Removal at N -> N - 1 and re-insert back to N stays inline.
  assert_eq!(map.remove(&(N - 1)), Some((N - 1) * 10));
  assert_eq!(map.len(), N - 1);
  assert!(!map.is_spilled());
  assert_eq!(map.insert(N - 1, (N - 1) * 10), None);
  assert_eq!(map.len(), N);
  assert!(!map.is_spilled());

  // N + 1 boundary: triggers spill to heap; all N + 1 entries survive intact.
  assert_eq!(map.insert(N, N * 10), None);
  assert_eq!(map.len(), N + 1);
  assert!(map.is_spilled());
  for i in 0..=N {
    assert_eq!(map.get(&i), Some(&(i * 10)));
  }

  // Removal back across N + 1 -> N -> N - 1 and re-insertion across boundary preserves integrity.
  assert_eq!(map.remove(&N), Some(N * 10));
  assert_eq!(map.len(), N);
  assert!(map.is_spilled());
  assert_eq!(map.remove(&(N - 1)), Some((N - 1) * 10));
  assert_eq!(map.len(), N - 1);
  assert!(map.is_spilled());
  assert_eq!(map.insert(N - 1, (N - 1) * 100), None);
  assert_eq!(map.insert(N, N * 100), None);
  assert_eq!(map.len(), N + 1);
  for i in 0..(N - 1) {
    assert_eq!(map.get(&i), Some(&(i * 10)));
  }
  assert_eq!(map.get(&(N - 1)), Some(&((N - 1) * 100)));
  assert_eq!(map.get(&N), Some(&(N * 100)));
}

#[test]
fn inline_map_iso29119_spill_boundaries_and_seeded_constructor() {
  verify_inline_map_iso29119_boundaries(InlineMap::<usize, usize, 0>::new());
  verify_inline_map_iso29119_boundaries(InlineMap::<usize, usize, 1>::new());
  verify_inline_map_iso29119_boundaries(InlineMap::<usize, usize, 4>::new());
  verify_inline_map_iso29119_boundaries(InlineMap::<usize, usize, 8>::new());
  verify_inline_map_iso29119_boundaries(InlineMap::<usize, usize, 16>::new());

  // Deterministic seeded constructor behaves identically across all spill boundaries.
  verify_inline_map_iso29119_boundaries(InlineMap::<usize, usize, 1>::with_seed(0));
  verify_inline_map_iso29119_boundaries(InlineMap::<usize, usize, 8>::with_seed(0xdead_beef));
}

// --- DepthWrap / bounded postcard / varint tests ---

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum NestedNode {
  Leaf(u32),
  Wrap(Box<NestedNode>),
}

fn build_nested(depth: usize) -> NestedNode {
  let mut node = NestedNode::Leaf(42);
  for _ in 0..depth {
    node = NestedNode::Wrap(Box::new(node));
  }
  node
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

  // Borrowed zero-copy bounded decode.
  let decoded: BorrowedFrame<'_> = decode_postcard_borrowed_with_limits(&bytes, 1024, 16).unwrap();
  assert_eq!(decoded, frame);

  // Prefix decode with remaining bytes preserved.
  let mut with_tail = bytes.clone();
  with_tail.extend_from_slice(&[0xDE, 0xAD]);
  let (prefixed, rem): (BorrowedFrame<'_>, &[u8]) = decode_postcard_prefix_with_limits(&with_tail, 16).unwrap();
  assert_eq!(prefixed, frame);
  assert_eq!(rem, &[0xDE, 0xAD]);

  // Trailing bytes rejected by full decode.
  assert_eq!(decode_postcard_borrowed_with_limits::<BorrowedFrame<'_>>(&with_tail, 1024, 16), Err(PostcardDecodeError::TrailingBytes { count: 2 }));

  // Payload size limit enforced.
  assert_eq!(decode_postcard_borrowed_with_limits::<BorrowedFrame<'_>>(&bytes, bytes.len() - 1, 16), Err(PostcardDecodeError::PayloadTooLarge { actual: bytes.len(), max: bytes.len() - 1 }));
  // Exact payload size limit succeeds.
  assert_eq!(decode_postcard_borrowed_with_limits::<BorrowedFrame<'_>>(&bytes, bytes.len(), 16).unwrap(), frame);

  // Truncated input rejected with Postcard error.
  let truncated = &bytes[..bytes.len() - 1];
  assert!(matches!(decode_postcard_borrowed_with_limits::<BorrowedFrame<'_>>(truncated, 1024, 16), Err(PostcardDecodeError::Postcard(_))));

  // Nesting depth enforcement: exact limit passes, limit - 1 fails with DepthExceeded.
  let deep = build_nested(10);
  let deep_bytes = encode_postcard(&deep).unwrap();
  // Each Wrap enum + newtype consumes depth; verify a sufficiently high limit succeeds and a too-small limit fails.
  assert_eq!(decode_postcard_with_limits::<NestedNode>(&deep_bytes, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH).unwrap(), deep);
  assert_eq!(decode_postcard_with_limits::<NestedNode>(&deep_bytes, DEFAULT_MAX_POSTCARD_BYTES, 5), Err(PostcardDecodeError::DepthExceeded { max: 5 }));

  // Direct DepthState / DepthWrap usage on a postcard::Deserializer.
  let mut de_ok = postcard::Deserializer::from_bytes(&deep_bytes);
  let st_ok = DepthState::new(32);
  let val = NestedNode::deserialize(DepthWrap::new(&mut de_ok, &st_ok)).unwrap();
  assert_eq!(val, deep);
  assert!(!st_ok.exceeded());
  assert_eq!(st_ok.remaining(), 32);

  let mut de_fail = postcard::Deserializer::from_bytes(&deep_bytes);
  let st_fail = DepthState::new(3);
  let err = NestedNode::deserialize(DepthWrap::new(&mut de_fail, &st_fail));
  assert_eq!(err, Err(postcard::Error::SerdeDeCustom));
  assert!(st_fail.exceeded());

  // DepthWrap::into_inner returns the wrapped value.
  let st_inner = DepthState::new(4);
  let wrapped = DepthWrap::new(123u32, &st_inner);
  assert_eq!(wrapped.into_inner(), 123u32);
}

#[test]
fn bounded_postcard_encode_into_and_stack_to_heap_helpers() {
  // Small payload (stays on 128-byte stack fast path).
  let small = ("cordis", 42u64, true);
  let expected_small = encode_postcard(&small).unwrap();

  let mut reusable = vec![0xAA; 16];
  encode_postcard_into_bounded(&small, &mut reusable, 64).unwrap();
  assert_eq!(reusable, expected_small);
  assert_eq!(encode_postcard_bounded(&small, 64).unwrap(), expected_small);

  let via_stack = with_encoded_postcard_bounded(&small, 64, |b| b.to_vec()).unwrap();
  assert_eq!(via_stack, expected_small);

  // Overflow on small limit clears reusable buffer and reports PayloadTooLarge.
  let small_limit = expected_small.len() - 1;
  let err_into = encode_postcard_into_bounded(&small, &mut reusable, small_limit).unwrap_err();
  assert!(matches!(err_into, PostcardDecodeError::PayloadTooLarge { max, .. } if max == small_limit));
  assert!(reusable.is_empty());

  let err_stack = with_encoded_postcard_bounded(&small, small_limit, |b| b.len()).unwrap_err();
  assert!(matches!(err_stack, PostcardDecodeError::PayloadTooLarge { max, .. } if max == small_limit));

  // Large payload (> 128 bytes, exercises heap spill path in with_encoded_postcard_bounded).
  let large: Vec<u8> = (0..512u32).map(|i| (i & 0xFF) as u8).collect();
  let expected_large = encode_postcard(&large).unwrap();
  assert!(expected_large.len() > 128);

  let via_heap = with_encoded_postcard_bounded(&large, 1024, |b| b.to_vec()).unwrap();
  assert_eq!(via_heap, expected_large);

  // Overflow after spilling past 128 bytes.
  let err_heap = with_encoded_postcard_bounded(&large, 256, |b| b.len()).unwrap_err();
  assert!(matches!(err_heap, PostcardDecodeError::PayloadTooLarge { max: 256, .. }));
}

#[test]
fn varint_u64_roundtrip_and_error_cases() {
  let samples = [0u64, 1, 127, 128, 129, 16_383, 16_384, u32::MAX as u64, (1u64 << 63) - 1, 1u64 << 63, u64::MAX];
  let mut buf = Vec::new();
  for &v in &samples {
    buf.clear();
    write_varint_u64(&mut buf, v);
    let (decoded, rem) = read_varint_u64(&buf).unwrap();
    assert_eq!(decoded, v);
    assert!(rem.is_empty());
  }

  // Remaining slice preserved.
  buf.clear();
  write_varint_u64(&mut buf, 300);
  buf.extend_from_slice(&[0xAA, 0xBB]);
  let (decoded, rem) = read_varint_u64(&buf).unwrap();
  assert_eq!(decoded, 300);
  assert_eq!(rem, &[0xAA, 0xBB]);

  // EOF on empty and truncated multi-byte varints.
  assert_eq!(read_varint_u64(&[]), Err(VarintError::Eof));
  assert_eq!(read_varint_u64(&[0x80]), Err(VarintError::Eof));
  assert_eq!(read_varint_u64(&[0x80, 0x80]), Err(VarintError::Eof));

  // Non-canonical overlong encodings rejected.
  assert_eq!(read_varint_u64(&[0x80, 0x00]), Err(VarintError::NonCanonical));
  assert_eq!(read_varint_u64(&[0x81, 0x80, 0x00]), Err(VarintError::NonCanonical));
  assert_eq!(read_varint_u64(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00]), Err(VarintError::NonCanonical));

  // 10th byte > 1 overflows u64.
  assert_eq!(read_varint_u64(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02]), Err(VarintError::Overflow));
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
    fn array_get(self, _index: usize) -> Option<Self> {
      None
    }
    fn object_get(self, index: usize) -> Option<(&'de str, Self)> {
      match self.0 {
        Val::Obj(es) => es.get(index).map(|(k, v)| (k.as_str(), Self(v))),
        _ => None,
      }
    }
  }

  // Build an object with > 16 camelCase keys (triggers InlineMap spill in config_de),
  // plus duplicate normalized key override and skip_null_fields removal.
  let mut entries: Vec<(String, Val)> = (0..24).map(|i| (format!("fieldKey{i}"), Val::Int(i))).collect();
  entries.push(("field_key0".into(), Val::Int(100)));
  entries.push(("field_key1".into(), Val::Null));
  let root = Val::Obj(entries);

  let opts = ConfigDecodeOptions { normalize_keys: true, skip_null_fields: true, ..ConfigDecodeOptions::new(16) };
  let decoded: BTreeMap<String, i64> = deserialize_config_node(ValNode(&root), opts).unwrap();
  assert_eq!(decoded.len(), 23);
  assert_eq!(decoded.get("field_key0"), Some(&100));
  assert!(!decoded.contains_key("field_key1"));
  assert_eq!(decoded.get("field_key23"), Some(&23));

  // Depth exceeded check.
  let nested = Val::Obj(vec![("a".into(), Val::Obj(vec![("b".into(), Val::Int(1))]))]);
  let err: Result<BTreeMap<String, BTreeMap<String, i64>>, ConfigDecodeError> = deserialize_config_node(ValNode(&nested), ConfigDecodeOptions::new(1));
  assert_eq!(err, Err(ConfigDecodeError::DepthExceeded { max: 1 }));
}
