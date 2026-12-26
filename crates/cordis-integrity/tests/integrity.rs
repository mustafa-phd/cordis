#![forbid(unsafe_code)]

#[cfg(feature = "pqc")]
use std::collections::BTreeMap;
#[cfg(any(feature = "hash", feature = "pqc"))]
use std::collections::BTreeSet;
#[cfg(feature = "hash")]
use std::collections::HashMap;
#[cfg(feature = "std")]
use std::path::Path;

use cordis_integrity::PostcardError;
use cordis_integrity::codec::{
  DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, PostcardCodec, PostcardDecodeError, decode_hex_array, decode_hex_bytes, decode_postcard, decode_postcard_bounded,
  decode_postcard_with_limits, encode_hex_lower, encode_postcard, hex_nibble,
};
#[cfg(feature = "hash")]
use cordis_integrity::{BLAKE3_HASH_LEN, Blake3HashFlavor, constant_time_eq_32};
#[cfg(any(feature = "hash", feature = "ledger", feature = "pqc"))]
use cordis_integrity::{Blake3Hash, IntegrityError};
#[cfg(any(feature = "hash", feature = "ledger"))]
use cordis_integrity::{Blake3Hasher, blake3_hash};
#[cfg(feature = "ledger")]
use cordis_integrity::{DEFAULT_LEDGER_MAX_ENTRIES, IntegrityLedger, LedgerEntry, LedgerLimits};
#[cfg(all(feature = "ledger", feature = "pqc"))]
use cordis_integrity::{DEFAULT_LEDGER_ORIGIN, LedgerCheckpoint, MAX_LEDGER_ORIGIN_BYTES, VerifyPolicy};
#[cfg(feature = "pqc")]
use cordis_integrity::{
  KeyRoles, ML_DSA_65_MAX_CONTEXT_LEN, ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SECRET_KEY_LEN, ML_DSA_65_SIGNATURE_LEN, ML_KEM_768_CIPHERTEXT_LEN, ML_KEM_768_PUBLIC_KEY_LEN, ML_KEM_768_SECRET_KEY_LEN,
  ML_KEM_768_SEED_LEN, ML_KEM_768_SESSION_KEY_LEN, MlDsa65Keypair, MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature, MlKem768Ciphertext, MlKem768Keypair, MlKem768PublicKey, MlKem768SecretKey,
  MlKem768SessionKey, SignedEnvelope, TRUST_STORE_UPDATE_VERSION, TrustStore, TrustStoreUpdate, Zeroizing,
};
#[cfg(all(feature = "ledger", feature = "pqc"))]
use cordis_integrity::{MerkleConsistencyProof, verify_consistency};
#[cfg(feature = "ledger")]
use cordis_integrity::{MerkleFrontier, merkle_empty_root, merkle_leaf_hash, merkle_node_hash, verify_inclusion};

#[test]
fn postcard_and_hex_codecs_enforce_bounds_and_strict_decoding() {
  #[derive(Debug, PartialEq, serde::Serialize, serde::Deserialize)]
  struct Sample {
    id: u32,
    tag: String,
  }
  let s = Sample { id: 7, tag: "cordis".into() };
  let bytes = s.to_postcard().unwrap();
  assert_eq!(encode_postcard(&s).unwrap(), bytes);
  assert_eq!(Sample::from_postcard(&bytes).unwrap(), s);
  assert_eq!(Sample::from_postcard_bounded(&bytes).unwrap(), s);
  assert_eq!(decode_postcard::<Sample>(&bytes).unwrap(), s);
  assert_eq!(decode_postcard_bounded::<Sample>(&bytes).unwrap(), s);

  // Trailing bytes, payload size, and nesting depth limits.
  let mut trailing = bytes.clone();
  trailing.push(0xFF);
  assert_eq!(Sample::from_postcard_bounded(&trailing), Err(PostcardDecodeError::TrailingBytes { count: 1 }));
  assert_eq!(Sample::from_postcard(&trailing), Err(PostcardError::DeserializeBadEncoding));
  assert_eq!(Sample::from_postcard_with_limits(&bytes, 2, DEFAULT_MAX_POSTCARD_DEPTH), Err(PostcardDecodeError::PayloadTooLarge { actual: bytes.len(), max: 2 }));
  assert_eq!(decode_postcard_with_limits::<Sample>(&bytes, DEFAULT_MAX_POSTCARD_BYTES, 0), Err(PostcardDecodeError::DepthExceeded { max: 0 }));

  // Hex helpers.
  assert_eq!(encode_hex_lower(&[0x00, 0xAB, 0xFF]), "00abff");
  assert_eq!(decode_hex_array::<3>("00AbFf").unwrap(), [0x00, 0xAB, 0xFF]);
  assert_eq!(decode_hex_bytes("deadbeef").unwrap(), vec![0xDE, 0xAD, 0xBE, 0xEF]);
  assert!(decode_hex_array::<3>("00ab").unwrap_err().contains("expected 6 hex chars, got 4"));
  assert!(decode_hex_bytes("abc").unwrap_err().contains("expected even number of hex chars"));
  assert!(decode_hex_bytes("zz").unwrap_err().contains("offset 0"));
  assert_eq!(hex_nibble(b'a'), Some(10));
  assert_eq!(hex_nibble(b'F'), Some(15));
  assert_eq!(hex_nibble(b'g'), None);
  // Exhaustive hex_nibble check across all 256 byte values + exact error offset reporting.
  for b in 0u8..=255 {
    let expected = match b {
      b'0'..=b'9' => Some(b - b'0'),
      b'a'..=b'f' => Some(b - b'a' + 10),
      b'A'..=b'F' => Some(b - b'A' + 10),
      _ => None,
    };
    assert_eq!(hex_nibble(b), expected);
  }
  assert_eq!(encode_hex_lower(&[]), "");
  assert_eq!(decode_hex_bytes("").unwrap(), Vec::<u8>::new());
  assert!(decode_hex_array::<2>("0a1z").unwrap_err().contains("offset 3"));
  assert!(decode_hex_array::<2>("0az1").unwrap_err().contains("offset 2"));
}

#[cfg(feature = "std")]
#[test]
fn sidecar_path_appends_extension() {
  assert_eq!(cordis_integrity::sidecar_path_for(Path::new("/tmp/a.bin"), "sig"), Path::new("/tmp/a.bin.sig"));
}

#[cfg(feature = "hash")]
#[test]
fn blake3_hash_hex_ct_eq_ord_and_postcard() {
  let h1 = blake3_hash(b"hello cordis");
  let mut hasher = Blake3Hasher::new();
  hasher.update(b"hello ").update(b"cordis");
  assert_eq!(h1, hasher.finalize());

  // Length-prefixed hashing prevents boundary collisions.
  let mut a = Blake3Hasher::new();
  a.update_len_prefixed(b"ab").update_len_prefixed(b"c");
  let mut b = Blake3Hasher::new();
  b.update_len_prefixed(b"a").update_len_prefixed(b"bc");
  assert_ne!(a.finalize(), b.finalize());

  // Hex, slice, postcard, constant-time eq, Ord/Hash consistency.
  assert_eq!(format!("{h1}"), h1.to_hex());
  assert_eq!(Blake3Hash::from_hex(&h1.to_hex()).unwrap(), h1);
  assert_eq!(Blake3Hash::try_from_slice(h1.as_bytes()).unwrap(), h1);
  assert!(matches!(Blake3Hash::try_from_slice(&[0u8; 31]), Err(IntegrityError::InvalidLength { expected: BLAKE3_HASH_LEN, actual: 31, .. })));
  assert!(matches!(Blake3Hash::from_hex("zz"), Err(IntegrityError::InvalidHex(_))));
  assert_eq!(decode_postcard::<Blake3Hash>(&encode_postcard(&h1).unwrap()).unwrap(), h1);

  let mut flipped = *h1.as_bytes();
  flipped[31] ^= 1;
  assert!(constant_time_eq_32(h1.as_bytes(), h1.as_bytes()));
  assert!(!constant_time_eq_32(h1.as_bytes(), &flipped));

  let h2 = Blake3Hash::from_bytes(flipped);
  let mut map = HashMap::new();
  map.insert(h1, 1);
  map.insert(h2, 2);
  assert_eq!(map.get(&h1), Some(&1));
  let set: BTreeSet<_> = [h2, h1, Blake3Hash::ZERO].into_iter().collect();
  assert_eq!(set.len(), 3);
}

#[cfg(feature = "hash")]
#[test]
fn blake3_hasher_update_postcard_and_flavor_match_allocvec() {
  #[derive(serde::Serialize)]
  struct Payload {
    id: u64,
    name: String,
    tags: Vec<String>,
    flag: bool,
    nested: Option<(u16, [u8; 4])>,
  }

  let payload = Payload { id: 42, name: "cordis-integrity".into(), tags: vec!["blake3".into(), "postcard".into()], flag: true, nested: Some((7, [1, 2, 3, 4])) };
  let wire = postcard::to_allocvec(&payload).unwrap();

  // Without domain prefix: update_postcard and Blake3HashFlavor match hashing postcard::to_allocvec.
  let expected = blake3_hash(&wire);
  let mut h_method = Blake3Hasher::new();
  h_method.update_postcard(&payload).unwrap();
  assert_eq!(h_method.finalize(), expected);

  let mut h_flavor = Blake3Hasher::new();
  postcard::serialize_with_flavor(&payload, Blake3HashFlavor::new(&mut h_flavor)).unwrap();
  assert_eq!(h_flavor.finalize(), expected);

  // Unsized values (&str) work directly through update_postcard.
  let mut h_unsized = Blake3Hasher::new();
  h_unsized.update_postcard("unsized-str").unwrap();
  assert_eq!(h_unsized.finalize(), blake3_hash(&postcard::to_allocvec("unsized-str").unwrap()));

  // With domain-prefix bytes: streaming after domain matches hashing domain || postcard::to_allocvec.
  const DOMAIN: &[u8] = b"cordis:integrity:test:v1\0";
  let mut expected_dom = Blake3Hasher::new();
  expected_dom.update(DOMAIN).update(&wire);
  let expected_dom = expected_dom.finalize();
  assert_ne!(expected_dom, expected);

  let mut h_dom_method = Blake3Hasher::new();
  h_dom_method.update(DOMAIN);
  h_dom_method.update_postcard(&payload).unwrap();
  assert_eq!(h_dom_method.finalize(), expected_dom);

  let mut h_dom_flavor = Blake3Hasher::new();
  h_dom_flavor.update(DOMAIN);
  postcard::serialize_with_flavor(&payload, Blake3HashFlavor::new(&mut h_dom_flavor)).unwrap();
  assert_eq!(h_dom_flavor.finalize(), expected_dom);

  // Serialization errors propagate cleanly.
  struct FailingSerialize;
  impl serde::Serialize for FailingSerialize {
    fn serialize<S: serde::Serializer>(&self, _serializer: S) -> Result<S::Ok, S::Error> {
      Err(serde::ser::Error::custom("serialize failed"))
    }
  }
  let mut h_err = Blake3Hasher::new();
  assert_eq!(h_err.update_postcard(&FailingSerialize), Err(PostcardError::SerdeSerCustom));
  assert_eq!(postcard::serialize_with_flavor(&FailingSerialize, Blake3HashFlavor::new(&mut h_err)), Err(PostcardError::SerdeSerCustom));
}

#[cfg(feature = "ledger")]
#[test]
fn ledger_append_eviction_verify_tamper_and_postcard_limits() {
  let mut ledger = IntegrityLedger::with_max_entries(3);
  assert!(ledger.is_empty() && ledger.is_verified());
  ledger.append("a", blake3_hash(b"1")).unwrap();
  ledger.try_append("b", blake3_hash(b"2")).unwrap();
  ledger.append_postcard("c", &42u32).unwrap();
  assert_eq!(ledger.len(), 3);
  assert_eq!(ledger.total_count(), 3);
  assert_eq!(ledger.evicted_count(), 0);
  assert!(ledger.verify().is_ok());

  // 4th append evicts seq 0 and updates anchor_prev_hash.
  let e0_hash = ledger.get(0).unwrap().entry_hash;
  ledger.append("d", blake3_hash(b"4")).unwrap();
  assert_eq!(ledger.len(), 3);
  assert_eq!(ledger.evicted_count(), 1);
  assert_eq!(ledger.anchor_prev_hash(), e0_hash);
  assert!(ledger.get(0).is_none());
  assert_eq!(ledger.get(3).unwrap().kind, "d");
  assert_eq!(ledger.head(), ledger.get(3).unwrap().entry_hash);

  // Postcard verified round-trip.
  let bytes = ledger.to_postcard().unwrap();
  let rt = IntegrityLedger::from_postcard_verified(&bytes).unwrap();
  assert_eq!(rt, ledger);
  assert!(rt.is_verified());

  // Tampering detection on raw deserialized wire.
  let (ev, anchor, peaks, mut entries): (u64, Blake3Hash, Vec<Blake3Hash>, Vec<LedgerEntry>) = decode_postcard(&bytes).unwrap();
  entries[1].kind = "tampered".into();
  let tampered = encode_postcard(&(ev, anchor, &peaks, &entries)).unwrap();
  assert!(matches!(IntegrityLedger::from_postcard_verified(&tampered), Err(IntegrityError::EntryHashMismatch { index: 1, .. })));

  // Broken anchor when evicted_count == 0, and non-zero evicted with empty entries.
  let bad_anchor = encode_postcard(&(0u64, blake3_hash(b"x"), Vec::<Blake3Hash>::new(), Vec::<LedgerEntry>::new())).unwrap();
  assert!(matches!(IntegrityLedger::from_postcard_verified(&bad_anchor), Err(IntegrityError::BrokenLink { index: 0, .. })));
  let bad_empty = encode_postcard(&(1u64, blake3_hash(b"x"), vec![blake3_hash(b"p0")], Vec::<LedgerEntry>::new())).unwrap();
  assert!(matches!(IntegrityLedger::from_postcard_verified(&bad_empty), Err(IntegrityError::SequenceMismatch { index: 0, .. })));

  // Sequence overflow near u64::MAX rejected.
  let mut ovf_ledger = IntegrityLedger::new();
  ovf_ledger.append("a", blake3_hash(b"1")).unwrap();
  let mut ovf_entry = ovf_ledger.get(0).unwrap().clone();
  ovf_entry.seq = u64::MAX;
  let ovf_wire = encode_postcard(&(u64::MAX, ovf_entry.prev_hash, vec![Blake3Hash::ZERO; 64], vec![ovf_entry])).unwrap();
  assert_eq!(IntegrityLedger::from_postcard_verified(&ovf_wire), Err(IntegrityError::SequenceMismatch { index: 1, expected: u64::MAX, actual: u64::MAX }));

  // Custom limits enforced on append, to_postcard, and from_postcard_verified_with_limits.
  let limits = LedgerLimits { max_entries: 2, max_bytes: 256, max_kind_bytes: 8 };
  let mut lim = IntegrityLedger::with_limits(limits);
  assert!(matches!(lim.try_append("123456789", blake3_hash(b"x")), Err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: 8, actual: 9 })));
  assert!(matches!(lim.append("123456789", blake3_hash(b"x")), Err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: 8, actual: 9 })));
  assert!(lim.is_empty(), "rejected append must not mutate ledger");
  assert!(matches!(IntegrityLedger::from_postcard_verified_with_limits(&bytes, limits), Err(IntegrityError::LimitExceeded { .. })));

  // Exact-length to_postcard enforces max_bytes fail-fast and matches append_postcard zero-alloc hash.
  let mut tight_bytes = IntegrityLedger::with_limits(LedgerLimits { max_entries: 16, max_bytes: 150, max_kind_bytes: 1024 });
  let complex_payload = (42u64, "nested".to_owned(), vec![1u8, 2, 3, 4, 5]);
  let expected_payload_hash = blake3_hash(&encode_postcard(&complex_payload).unwrap());
  let e0 = tight_bytes.append_postcard("short", &complex_payload).unwrap().clone();
  assert_eq!(e0.payload_hash, expected_payload_hash);
  assert!(tight_bytes.to_postcard().is_ok());
  tight_bytes.append("second", blake3_hash(b"2")).unwrap();
  assert!(matches!(tight_bytes.to_postcard(), Err(IntegrityError::LimitExceeded { kind: "ledger bytes", limit: 150, .. })));

  // Short (<= 256B fast path) and long (> 256B streaming path) entry kinds both verify identically.
  let mut kind_ledger = IntegrityLedger::new();
  kind_ledger.append("a".repeat(256), blake3_hash(b"256")).unwrap();
  kind_ledger.append("b".repeat(257), blake3_hash(b"257")).unwrap();
  kind_ledger.append("c".repeat(1024), blake3_hash(b"1024")).unwrap();
  let kw = kind_ledger.to_postcard().unwrap();
  let krt = IntegrityLedger::from_postcard_verified(&kw).unwrap();
  assert_eq!(krt, kind_ledger);
}

#[cfg(feature = "ledger")]
#[test]
fn ledger_streaming_decode_bounds_and_serde_json() {
  // 1. Mid-stream oversized kind rejected before EOF.
  let mut stream = Vec::new();
  stream.push(0x00);
  stream.extend_from_slice(Blake3Hash::ZERO.as_bytes());
  stream.push(0x00); // evicted_peaks len = 0
  stream.push(0x02);
  stream.push(0x00);
  stream.extend_from_slice(Blake3Hash::ZERO.as_bytes());
  stream.extend_from_slice(Blake3Hash::ZERO.as_bytes());
  stream.extend_from_slice(&encode_postcard(&"k".repeat(1025)).unwrap());
  assert_eq!(IntegrityLedger::from_postcard_verified(&stream), Err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: 1024, actual: 1025 }));

  // 2. Claimed entry count > max_entries rejected immediately via BoundedSeqSeed (O(1) DoS protection).
  let mut sample = IntegrityLedger::new();
  for i in 0..4u8 {
    sample.append("ok", blake3_hash(&[i])).unwrap();
  }
  let sample_wire = sample.to_postcard().unwrap();
  let tight = LedgerLimits { max_entries: 2, ..LedgerLimits::default() };
  assert_eq!(IntegrityLedger::from_postcard_verified_with_limits(&sample_wire, tight), Err(IntegrityError::LimitExceeded { kind: "ledger entries", limit: 2, actual: 4 }));

  // 3. LedgerEntry & IntegrityLedger JSON round-trip and kind limit enforcement.
  let mut ledger = IntegrityLedger::new();
  let entry = ledger.append("audit", blake3_hash(b"p")).unwrap().clone();
  let json = serde_json::to_string(&entry).unwrap();
  assert_eq!(serde_json::from_str::<LedgerEntry>(&json).unwrap(), entry);
  let ledger_json = serde_json::to_string(&ledger).unwrap();
  assert_eq!(serde_json::from_str::<IntegrityLedger>(&ledger_json).unwrap(), ledger);
  let mut big = entry;
  big.kind = "x".repeat(1025);
  assert!(serde_json::from_str::<LedgerEntry>(&serde_json::to_string(&big).unwrap()).unwrap_err().to_string().contains("ledger entry kind bytes"));
}

#[cfg(feature = "ledger")]
#[test]
fn ledger_prefix_continuity_detects_rollback_truncation_fork_and_tamper() {
  let mut ledger = IntegrityLedger::with_max_entries(3);
  assert_eq!(ledger.head_at(0), Some(Blake3Hash::ZERO));
  assert_eq!(ledger.head_at(1), None);
  assert!(ledger.verify_prefix(0, &Blake3Hash::ZERO).is_ok());
  assert!(matches!(ledger.verify_prefix(0, &blake3_hash(b"bogus")), Err(IntegrityError::DigestMismatch { .. })));

  ledger.append("e0", blake3_hash(b"0")).unwrap();
  ledger.append("e1", blake3_hash(b"1")).unwrap();
  let h2 = ledger.head();
  assert_eq!(ledger.head_at(2), Some(h2));
  assert!(ledger.verify_prefix(0, &Blake3Hash::ZERO).is_ok());
  assert!(ledger.verify_prefix(2, &h2).is_ok());

  // Rollback: prefix count exceeds ledger total_count.
  assert!(matches!(ledger.verify_prefix(3, &h2), Err(IntegrityError::SequenceMismatch { expected: 3, actual: 2, .. })));

  // Extend to eviction boundary: 5 total entries with max_entries=3 => evicted_count=2, anchor=h2.
  ledger.append("e2", blake3_hash(b"2")).unwrap();
  ledger.append("e3", blake3_hash(b"3")).unwrap();
  ledger.append("e4", blake3_hash(b"4")).unwrap();
  assert_eq!(ledger.evicted_count(), 2);
  assert_eq!(ledger.head_at(2), Some(h2));
  assert!(ledger.verify_prefix(2, &h2).is_ok());
  // Truncation: entry_count < evicted_count cannot be verified.
  assert_eq!(ledger.head_at(1), None);
  assert!(matches!(ledger.verify_prefix(0, &Blake3Hash::ZERO), Err(IntegrityError::SequenceMismatch { expected: 0, actual: 2, .. })));
  assert!(matches!(ledger.verify_prefix(1, &blake3_hash(b"x")), Err(IntegrityError::SequenceMismatch { expected: 1, actual: 2, .. })));

  // One more append evicts boundary entry 2 => truncation detected for h2.
  ledger.append("e5", blake3_hash(b"5")).unwrap();
  assert_eq!(ledger.evicted_count(), 3);
  assert!(matches!(ledger.verify_prefix(2, &h2), Err(IntegrityError::SequenceMismatch { expected: 2, actual: 3, .. })));

  // Fork detection (diverging entry at or before boundary).
  let mut forked = IntegrityLedger::new();
  forked.append("e0", blake3_hash(b"0")).unwrap();
  forked.append("e1-fork", blake3_hash(b"1")).unwrap();
  forked.append("e2", blake3_hash(b"2")).unwrap();
  assert!(matches!(forked.verify_prefix(2, &h2), Err(IntegrityError::DigestMismatch { .. })));

  // Tampered unverified deserialized ledger rejected by verify_prefix.
  let mut clean = IntegrityLedger::new();
  clean.append("a", blake3_hash(b"a")).unwrap();
  clean.append("b", blake3_hash(b"b")).unwrap();
  let clean_h1 = clean.head_at(1).unwrap();
  let json = serde_json::to_string(&clean).unwrap().replace("\"b\"", "\"x\"");
  let tampered: IntegrityLedger = serde_json::from_str(&json).unwrap();
  assert!(matches!(tampered.verify_prefix(1, &clean_h1), Err(IntegrityError::EntryHashMismatch { index: 1, .. })));
}

#[cfg(feature = "ledger")]
#[test]
fn ledger_append_rejects_oversized_kind_and_u64_max_overflow_without_mutating() {
  // 1. Oversized kind rejected with LimitExceeded instead of silent truncation.
  let limits = LedgerLimits { max_entries: 4, max_bytes: 1024, max_kind_bytes: 6 };
  let mut ledger = IntegrityLedger::with_limits(limits);
  assert_eq!(ledger.append("1234567", blake3_hash(b"oversized")), Err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: 6, actual: 7 }));
  assert!(ledger.is_empty());
  assert_eq!(ledger.total_count(), 0);
  assert!(ledger.append("123456", blake3_hash(b"exact")).is_ok());
  assert_eq!(ledger.len(), 1);
  assert_eq!(ledger.get(0).unwrap().kind, "123456");

  // 2. u64::MAX sequence boundary returns SequenceMismatch instead of panicking.
  let evicted = u64::MAX - 1;
  let anchor = blake3_hash(b"anchor-near-max");
  let payload_hash = blake3_hash(b"last-payload");
  let kind = "last".to_owned();
  let mut h = Blake3Hasher::new();
  h.update(b"cordis:integrity:ledger:v1\0").update(&evicted.to_le_bytes()).update(anchor.as_bytes()).update(payload_hash.as_bytes()).update_len_prefixed(kind.as_bytes());
  let last_entry = LedgerEntry { seq: evicted, prev_hash: anchor, payload_hash, kind, entry_hash: h.finalize() };
  let wire = encode_postcard(&(evicted, anchor, vec![Blake3Hash::ZERO; 63], vec![last_entry.clone()])).unwrap();

  let mut at_max = IntegrityLedger::from_postcard_verified(&wire).unwrap();
  assert_eq!(at_max.total_count(), u64::MAX);
  let head_before = at_max.head();
  assert_eq!(at_max.append("overflow", blake3_hash(b"ovf")), Err(IntegrityError::SequenceMismatch { index: 1, expected: u64::MAX, actual: u64::MAX }));
  assert_eq!(at_max.len(), 1);
  assert_eq!(at_max.evicted_count(), evicted);
  assert_eq!(at_max.head(), head_before);
  assert_eq!(at_max.get(evicted), Some(&last_entry));
}

#[cfg(feature = "ledger")]
#[test]
fn ledger_direct_postcard_codec_matches_serde_wire_and_rejects_malformed_inputs() {
  let mut ledger = IntegrityLedger::with_max_entries(4);
  for i in 0..6u8 {
    let kind = if i % 2 == 0 { format!("k-{i}") } else { "x".repeat(300) };
    ledger.append(kind, blake3_hash(&[i])).unwrap();
  }
  // Direct encoder must match serde postcard::to_allocvec byte-for-byte.
  let direct_wire = ledger.to_postcard().unwrap();
  let serde_wire = encode_postcard(&ledger).unwrap();
  assert_eq!(direct_wire, serde_wire);
  assert_eq!(IntegrityLedger::from_postcard_verified(&direct_wire).unwrap(), ledger);

  // Trailing bytes rejected.
  let mut trailing = direct_wire.clone();
  trailing.push(0x00);
  assert!(matches!(IntegrityLedger::from_postcard_verified(&trailing), Err(IntegrityError::Serialization(_))));

  // Truncated input rejected.
  assert!(matches!(IntegrityLedger::from_postcard_verified(&direct_wire[..direct_wire.len() - 1]), Err(IntegrityError::Serialization(_))));

  // Malformed varint (> 10 bytes / overflow at 10th byte) rejected.
  let bad_varint = [0x80u8; 10];
  assert!(matches!(IntegrityLedger::from_postcard_verified(&bad_varint), Err(IntegrityError::Serialization(_))));
  let mut overflow_varint = [0x80u8; 10];
  overflow_varint[9] = 0x02;
  assert!(matches!(IntegrityLedger::from_postcard_verified(&overflow_varint), Err(IntegrityError::Serialization(_))));

  // Invalid UTF-8 in entry kind rejected.
  let mut bad_utf8 = Vec::new();
  bad_utf8.push(0x00); // evicted = 0
  bad_utf8.extend_from_slice(Blake3Hash::ZERO.as_bytes());
  bad_utf8.push(0x00); // evicted_peaks len = 0
  bad_utf8.push(0x01); // count = 1
  bad_utf8.push(0x00); // seq = 0
  bad_utf8.extend_from_slice(Blake3Hash::ZERO.as_bytes());
  bad_utf8.extend_from_slice(Blake3Hash::ZERO.as_bytes());
  bad_utf8.push(0x02); // kind len = 2
  bad_utf8.extend_from_slice(&[0xFF, 0xFE]); // invalid utf-8
  bad_utf8.extend_from_slice(Blake3Hash::ZERO.as_bytes());
  assert!(matches!(IntegrityLedger::from_postcard_verified(&bad_utf8), Err(IntegrityError::Serialization(_))));
}

#[cfg(feature = "ledger")]
#[test]
fn ledger_zero_bound_and_normalized_limits() {
  // 1. max_entries == 0 normalizes to 1 across with_limits, with_max_entries, and verified decode.
  assert_eq!(IntegrityLedger::with_max_entries(0).max_entries(), 1);
  assert_eq!(IntegrityLedger::with_max_entries(usize::MAX).max_entries(), DEFAULT_LEDGER_MAX_ENTRIES);

  let zero_entries = LedgerLimits { max_entries: 0, ..LedgerLimits::default() };
  let mut one = IntegrityLedger::with_limits(zero_entries);
  assert_eq!(one.limits().max_entries, 1);
  assert_eq!(one.max_entries(), 1);
  let e0_hash = one.append("first", blake3_hash(b"0")).unwrap().entry_hash;
  let one_entry_wire = one.to_postcard().unwrap();
  let e1_hash = one.append("second", blake3_hash(b"1")).unwrap().entry_hash;
  assert_eq!(one.len(), 1);
  assert_eq!(one.evicted_count(), 1);
  assert_eq!(one.anchor_prev_hash(), e0_hash);
  assert_eq!(one.head(), e1_hash);
  assert!(one.verify().is_ok());

  let rt_one = IntegrityLedger::from_postcard_verified_with_limits(&one_entry_wire, zero_entries).unwrap();
  assert_eq!(rt_one.limits().max_entries, 1);
  assert_eq!(rt_one.len(), 1);

  let mut two = IntegrityLedger::new();
  two.append("a", blake3_hash(b"a")).unwrap();
  two.append("b", blake3_hash(b"b")).unwrap();
  let two_wire = two.to_postcard().unwrap();
  assert_eq!(IntegrityLedger::from_postcard_verified_with_limits(&two_wire, zero_entries), Err(IntegrityError::LimitExceeded { kind: "ledger entries", limit: 1, actual: 2 }));

  // 2. max_bytes == 0 stays 0 and rejects serialization and non-empty wire decoding fail-closed.
  let zero_bytes = LedgerLimits { max_bytes: 0, ..LedgerLimits::default() };
  let empty_zero_bytes = IntegrityLedger::with_limits(zero_bytes);
  assert_eq!(empty_zero_bytes.limits().max_bytes, 0);
  let empty_wire = IntegrityLedger::new().to_postcard().unwrap();
  assert_eq!(empty_zero_bytes.to_postcard(), Err(IntegrityError::LimitExceeded { kind: "ledger bytes", limit: 0, actual: empty_wire.len() }));
  assert_eq!(IntegrityLedger::from_postcard_verified_with_limits(&empty_wire, zero_bytes), Err(IntegrityError::LimitExceeded { kind: "ledger bytes", limit: 0, actual: empty_wire.len() }));
  assert!(matches!(IntegrityLedger::from_postcard_verified_with_limits(&[], zero_bytes), Err(IntegrityError::Serialization(_))));

  // 3. max_kind_bytes == 0 stays 0: allows empty kind "" and rejects any non-empty kind without mutating.
  let zero_kind = LedgerLimits { max_kind_bytes: 0, ..LedgerLimits::default() };
  let mut zk = IntegrityLedger::with_limits(zero_kind);
  assert_eq!(zk.limits().max_kind_bytes, 0);
  assert_eq!(zk.append("a", blake3_hash(b"1")), Err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: 0, actual: 1 }));
  assert_eq!(zk.try_append("a", blake3_hash(b"1")), Err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: 0, actual: 1 }));
  assert_eq!(zk.append_postcard("a", &1u8), Err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: 0, actual: 1 }));
  assert!(zk.is_empty());
  assert!(zk.append("", blake3_hash(b"empty")).is_ok());
  assert!(zk.append_postcard("", &7u32).is_ok());
  let zk_wire = zk.to_postcard().unwrap();
  assert_eq!(IntegrityLedger::from_postcard_verified_with_limits(&zk_wire, zero_kind).unwrap(), zk);
  assert_eq!(IntegrityLedger::from_postcard_verified_with_limits(&one_entry_wire, zero_kind), Err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: 0, actual: 5 }));

  // 4. All-zero LedgerLimits normalizes only max_entries to 1 and enforces all three bounds.
  let mut all_zero = IntegrityLedger::with_limits(LedgerLimits { max_entries: 0, max_bytes: 0, max_kind_bytes: 0 });
  assert_eq!(all_zero.limits(), LedgerLimits { max_entries: 1, max_bytes: 0, max_kind_bytes: 0 });
  assert!(matches!(all_zero.append("x", blake3_hash(b"x")), Err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: 0, actual: 1 })));
  assert!(all_zero.append("", blake3_hash(b"0")).is_ok());
  assert!(all_zero.append("", blake3_hash(b"1")).is_ok());
  assert_eq!(all_zero.len(), 1);
  assert_eq!(all_zero.evicted_count(), 1);
  assert!(matches!(all_zero.to_postcard(), Err(IntegrityError::LimitExceeded { kind: "ledger bytes", limit: 0, .. })));
}

#[cfg(feature = "pqc")]
#[test]
fn ml_dsa_65_keys_signing_zeroize_and_serde_bounds() {
  let kp = MlDsa65Keypair::from_seed(&[0x42; 32]);
  let pk = kp.public_key();
  let sk = kp.secret_key();
  assert_eq!(pk.key_id(), sk.key_id());
  assert_eq!(MlDsa65PublicKey::try_from_slice(pk.as_bytes()).unwrap(), *pk);

  // Deterministic + OS RNG signing & context length enforcement.
  let sig = sk.sign_deterministic(b"msg", b"ctx").unwrap();
  assert!(pk.verify(b"msg", &sig, b"ctx"));
  assert!(pk.verify_strict(b"msg", &sig, b"ctx").is_ok());
  assert!(!pk.verify(b"tampered", &sig, b"ctx"));
  let long_ctx = vec![b'c'; ML_DSA_65_MAX_CONTEXT_LEN + 1];
  assert!(matches!(sk.sign_deterministic(b"msg", &long_ctx), Err(IntegrityError::ContextTooLong { .. })));
  assert!(!pk.verify(b"msg", &sig, &long_ctx));
  assert!(matches!(pk.verify_strict(b"msg", &sig, &long_ctx), Err(IntegrityError::ContextTooLong { .. })));

  #[cfg(not(target_arch = "wasm32"))]
  {
    let os_kp = MlDsa65Keypair::generate().unwrap();
    let os_sig = os_kp.secret_key().sign(b"os", b"ctx").unwrap();
    assert!(os_kp.public_key().verify(b"os", &os_sig, b"ctx"));
  }

  // Secret key Debug redaction, try_to_bytes Zeroizing, and fail-closed after zeroize().
  assert_eq!(format!("{sk:?}"), "MlDsa65SecretKey { bytes: \"[REDACTED]\" }");
  let mut sk_clone = sk.clone();
  let exported = sk_clone.try_to_bytes().unwrap();
  assert_eq!(exported.len(), ML_DSA_65_SECRET_KEY_LEN);
  assert_eq!(MlDsa65SecretKey::try_from_slice(&exported[..]).unwrap().key_id(), pk.key_id());
  zeroize::Zeroize::zeroize(&mut sk_clone);
  assert!(matches!(sk_clone.try_to_bytes(), Err(IntegrityError::InvalidKey(_))));
  assert!(matches!(sk_clone.sign_deterministic(b"m", b""), Err(IntegrityError::InvalidKey(_))));

  // Transparent serde for Zeroizing<Vec<u8>>.
  let z = Zeroizing::new(vec![1u8, 2, 3, 4]);
  let zw = encode_postcard(&z).unwrap();
  assert_eq!(zw, encode_postcard(&vec![1u8, 2, 3, 4]).unwrap());
  assert_eq!(*decode_postcard::<Zeroizing<Vec<u8>>>(&zw).unwrap(), vec![1, 2, 3, 4]);

  // Fixed-length serde rejects wrong sizes.
  assert_eq!(decode_postcard::<MlDsa65PublicKey>(&encode_postcard(&vec![0u8; ML_DSA_65_PUBLIC_KEY_LEN - 1]).unwrap()), Err(PostcardError::SerdeDeCustom));
  assert_eq!(decode_postcard::<MlDsa65Signature>(&encode_postcard(&vec![0u8; ML_DSA_65_SIGNATURE_LEN + 1]).unwrap()), Err(PostcardError::SerdeDeCustom));
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_windows_revocation_merge_serde_and_signed_envelope() {
  let kp1 = MlDsa65Keypair::from_seed(&[1; 32]);
  let kp2 = MlDsa65Keypair::from_seed(&[2; 32]);
  let id1 = kp1.public_key().key_id();
  let id2 = kp2.public_key().key_id();

  let mut store = TrustStore::new();
  // Inverted window rejected.
  assert!(matches!(store.insert_with_window(kp1.public_key().clone(), Some(200), Some(100)), Err(IntegrityError::InvalidKey(_))));
  store.insert_with_window(kp1.public_key().clone(), Some(100), Some(200)).unwrap();
  assert_eq!(store.validity_window(&id1), Some((Some(100), Some(200))));
  assert!(matches!(store.resolve_key_at(&id1, 99), Err(IntegrityError::NotYetValid { .. })));
  assert!(store.resolve_key_at(&id1, 100).is_ok());
  assert!(store.resolve_key_at(&id1, 200).is_ok());
  assert!(matches!(store.resolve_key_at(&id1, 201), Err(IntegrityError::Expired { .. })));

  // Monotonic window intersection & atomic rollback on disjoint windows in try_extend_from.
  let mut tighter = TrustStore::new();
  tighter.insert_with_window(kp1.public_key().clone(), Some(120), Some(180)).unwrap();
  tighter.insert(kp2.public_key().clone()).unwrap();
  store.try_extend_from(tighter).unwrap();
  assert_eq!(store.validity_window(&id1), Some((Some(120), Some(180))));
  assert!(store.contains(&id2));

  let mut disjoint = TrustStore::new();
  disjoint.insert_with_window(kp1.public_key().clone(), Some(250), Some(300)).unwrap();
  assert!(matches!(store.try_extend_from(disjoint), Err(IntegrityError::InvalidKey(_))));
  assert_eq!(store.validity_window(&id1), Some((Some(120), Some(180))), "failed merge must roll back");

  // Revocation is permanent and beats re-insertion.
  assert!(store.revoke(id2));
  assert!(store.is_revoked(&id2) && !store.contains(&id2));
  assert!(matches!(store.resolve_key(&id2), Err(IntegrityError::RevokedKey(_))));
  assert!(matches!(store.insert(kp2.public_key().clone()), Err(IntegrityError::InvalidKey(_))));

  // Canonical postcard round-trip + digest + legacy 2-tuple + raw key + strict JSON 3-tuple.
  let bytes = store.to_postcard().unwrap();
  let rt = TrustStore::from_postcard(&bytes).unwrap();
  assert_eq!(rt, store);
  assert_eq!(rt.digest(b"dom"), store.digest(b"dom"));

  // Legacy 2-tuple is rejected; raw key and single postcard key still decode.
  let legacy_wire = encode_postcard(&(vec![kp1.public_key().clone()], vec![id2])).unwrap();
  assert!(matches!(TrustStore::from_postcard(&legacy_wire), Err(IntegrityError::Serialization(_))));
  assert!(TrustStore::from_postcard(kp1.public_key().as_bytes()).unwrap().contains(&id1));
  // Single postcard-encoded MlDsa65PublicKey (leading varint 1952 > DEFAULT_MAX_TRUST_STORE_KEYS) must still decode.
  let single_pk_wire = encode_postcard(kp1.public_key()).unwrap();
  assert!(TrustStore::from_postcard(&single_pk_wire).unwrap().contains(&id1));
  // Oversized trust store key count (varint 1025 with >=1025 remaining bytes) must fail closed in O(1) with LimitExceeded.
  let mut oversized_keys = vec![0x81u8, 0x08]; // varint 1025
  oversized_keys.resize(2 + 1025, 0);
  assert_eq!(TrustStore::from_postcard(&oversized_keys), Err(IntegrityError::LimitExceeded { kind: "trust store keys", limit: TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, actual: 1025 }));
  assert!(serde_json::from_str::<TrustStore>(&serde_json::to_string(&store).unwrap()).is_ok());
  assert!(serde_json::from_str::<TrustStore>("[[]]").unwrap_err().is_data());

  // SignedEnvelope sign, verify, version mismatch, and trust-store window enforcement.
  let digest_fn = |v: u16, k: &Blake3Hash, body: &String| {
    let mut h = cordis_integrity::Blake3Hasher::new();
    h.update(&v.to_le_bytes()).update(k.as_bytes()).update(body.as_bytes());
    h.finalize()
  };
  let env = SignedEnvelope::sign_deterministic(kp1.secret_key(), 1, "payload".to_owned(), digest_fn, b"env").unwrap();
  let env_wire = env.to_postcard().unwrap();
  let env_rt = SignedEnvelope::<String>::from_postcard(&env_wire, 1, "test").unwrap();
  assert!(env_rt.verify_signature(1, kp1.public_key(), digest_fn, b"env", "test").is_ok());
  // Boundary and interior timestamps via deterministic _at helper: window is [120, 180].
  assert!(matches!(env_rt.verify_with_trust_store_for_role_at(1, &store, KeyRoles::WASM_PLUGIN, 119, digest_fn, b"env", "test"), Err(IntegrityError::NotYetValid { not_before: 120, now: 119, .. })));
  for valid_ts in [120, 150, 180] {
    assert_eq!(env_rt.verify_with_trust_store_for_role_at(1, &store, KeyRoles::WASM_PLUGIN, valid_ts, digest_fn, b"env", "test").unwrap(), id1);
  }
  assert!(matches!(env_rt.verify_with_trust_store_for_role_at(1, &store, KeyRoles::WASM_PLUGIN, 181, digest_fn, b"env", "test"), Err(IntegrityError::Expired { expires_at: 180, now: 181, .. })));
  assert_eq!(
    env_rt.verify_with_trust_store_for_role_at(1, &store, KeyRoles::NONE, 150, digest_fn, b"env", "test"),
    Err(IntegrityError::UnauthorizedRole { key_id: id1, required: KeyRoles::NONE, actual: KeyRoles::OPERATIONAL })
  );
  assert_eq!(
    env_rt.verify_with_trust_store_for_role_at(1, &store, KeyRoles::ROOT, 150, digest_fn, b"env", "test"),
    Err(IntegrityError::UnauthorizedRole { key_id: id1, required: KeyRoles::ROOT, actual: KeyRoles::OPERATIONAL })
  );
  // Non-_at verify_with_trust_store_for_role enforces real-clock expiration on native and fails closed on wasm32.
  #[cfg(not(target_arch = "wasm32"))]
  {
    assert!(matches!(env_rt.verify_with_trust_store_for_role(1, &store, KeyRoles::WASM_PLUGIN, digest_fn, b"env", "test"), Err(IntegrityError::Expired { expires_at: 180, .. })));
    let mut future_store = TrustStore::new();
    future_store.insert_with_window(kp1.public_key().clone(), Some(u64::MAX - 1), Some(u64::MAX)).unwrap();
    assert!(matches!(env_rt.verify_with_trust_store_for_role(1, &future_store, KeyRoles::WASM_PLUGIN, digest_fn, b"env", "test"), Err(IntegrityError::NotYetValid { .. })));
    let unbounded = TrustStore::new().with_key(kp1.public_key().clone());
    assert_eq!(env_rt.verify_with_trust_store_for_role(1, &unbounded, KeyRoles::WASM_PLUGIN, digest_fn, b"env", "test").unwrap(), id1);
    assert_eq!(
      env_rt.verify_with_trust_store_for_role(1, &unbounded, KeyRoles::NONE, digest_fn, b"env", "test"),
      Err(IntegrityError::UnauthorizedRole { key_id: id1, required: KeyRoles::NONE, actual: KeyRoles::OPERATIONAL })
    );
    assert_eq!(
      env_rt.verify_with_trust_store_for_role(1, &unbounded, KeyRoles::ROOT, digest_fn, b"env", "test"),
      Err(IntegrityError::UnauthorizedRole { key_id: id1, required: KeyRoles::ROOT, actual: KeyRoles::OPERATIONAL })
    );
  }
  #[cfg(target_arch = "wasm32")]
  {
    assert!(matches!(env_rt.verify_with_trust_store_for_role(1, &store, KeyRoles::WASM_PLUGIN, digest_fn, b"env", "test"), Err(IntegrityError::ClockUnavailable(_))));
  }
  assert!(matches!(SignedEnvelope::<String>::from_postcard(&env_wire, 2, "test"), Err(IntegrityError::Serialization(ref msg)) if msg.contains("unsupported test version 1 (expected 2)")));
  assert!(matches!(SignedEnvelope::<String>::from_postcard_with_max_bytes(&env_wire, 16, 1, "test"), Err(IntegrityError::LimitExceeded { .. })));
}

#[cfg(feature = "pqc")]
#[test]
fn signed_envelope_negative_security_cases() {
  let kp_valid = MlDsa65Keypair::from_seed(&[61; 32]);
  let kp_other = MlDsa65Keypair::from_seed(&[62; 32]);
  let kp_revoked = MlDsa65Keypair::from_seed(&[63; 32]);
  let kp_untrusted = MlDsa65Keypair::from_seed(&[64; 32]);

  let id_valid = kp_valid.public_key().key_id();
  let id_other = kp_other.public_key().key_id();
  let id_revoked = kp_revoked.public_key().key_id();
  let id_untrusted = kp_untrusted.public_key().key_id();

  let digest_fn = |v: u16, k: &Blake3Hash, body: &String| {
    let mut h = cordis_integrity::Blake3Hasher::new();
    h.update(b"cordis:test:envelope:v1\0").update(&v.to_le_bytes()).update(k.as_bytes()).update(body.as_bytes());
    h.finalize()
  };

  let mut store = TrustStore::new();
  store.insert_with_window(kp_valid.public_key().clone(), Some(1_000), Some(2_000)).unwrap();
  store.insert(kp_other.public_key().clone()).unwrap();
  store.insert(kp_revoked.public_key().clone()).unwrap();
  assert!(store.revoke(id_revoked));

  let env = SignedEnvelope::sign_deterministic(kp_valid.secret_key(), 1, "authentic-body".to_owned(), digest_fn, b"ctx-v1").unwrap();
  // Sanity check: valid within [1000, 2000] for authorized role.
  assert_eq!(env.verify_with_trust_store_for_role_at(1, &store, KeyRoles::WASM_PLUGIN, 1_000, digest_fn, b"ctx-v1", "test").unwrap(), id_valid);
  assert_eq!(env.verify_with_trust_store_for_role_at(1, &store, KeyRoles::CHECKPOINT, 2_000, digest_fn, b"ctx-v1", "test").unwrap(), id_valid);
  assert_eq!(
    env.verify_with_trust_store_for_role_at(1, &store, KeyRoles::ROOT, 1_500, digest_fn, b"ctx-v1", "test"),
    Err(IntegrityError::UnauthorizedRole { key_id: id_valid, required: KeyRoles::ROOT, actual: KeyRoles::OPERATIONAL })
  );
  assert_eq!(
    env.verify_with_trust_store_for_role_at(1, &store, KeyRoles::NONE, 1_500, digest_fn, b"ctx-v1", "test"),
    Err(IntegrityError::UnauthorizedRole { key_id: id_valid, required: KeyRoles::NONE, actual: KeyRoles::OPERATIONAL })
  );

  // 1. Not-yet-valid key (not_before > now) and expired key (expires_at < now).
  assert!(matches!(
    env.verify_with_trust_store_for_role_at(1, &store, KeyRoles::WASM_PLUGIN, 999, digest_fn, b"ctx-v1", "test"),
    Err(IntegrityError::NotYetValid { key_id, not_before: 1_000, now: 999 }) if key_id == id_valid
  ));
  assert!(matches!(
    env.verify_with_trust_store_for_role_at(1, &store, KeyRoles::WASM_PLUGIN, 2_001, digest_fn, b"ctx-v1", "test"),
    Err(IntegrityError::Expired { key_id, expires_at: 2_000, now: 2_001 }) if key_id == id_valid
  ));

  // 2. Revoked key.
  let revoked_env = SignedEnvelope::sign_deterministic(kp_revoked.secret_key(), 1, "revoked-body".to_owned(), digest_fn, b"ctx-v1").unwrap();
  assert!(matches!(
    revoked_env.verify_with_trust_store_for_role_at(1, &store, KeyRoles::WASM_PLUGIN, 1_500, digest_fn, b"ctx-v1", "test"),
    Err(IntegrityError::RevokedKey(id)) if id == id_revoked
  ));

  // 3. Untrusted / unknown key.
  let untrusted_env = SignedEnvelope::sign_deterministic(kp_untrusted.secret_key(), 1, "rogue-body".to_owned(), digest_fn, b"ctx-v1").unwrap();
  assert!(matches!(
    untrusted_env.verify_with_trust_store_for_role_at(1, &store, KeyRoles::WASM_PLUGIN, 1_500, digest_fn, b"ctx-v1", "test"),
    Err(IntegrityError::UntrustedKey(id)) if id == id_untrusted
  ));

  // 4. Wrong ML-DSA-65 context string & oversized context.
  assert!(matches!(env.verify_with_trust_store_for_role_at(1, &store, KeyRoles::WASM_PLUGIN, 1_500, digest_fn, b"wrong-ctx", "test"), Err(IntegrityError::VerificationFailed)));
  assert!(matches!(env.verify_signature(1, kp_valid.public_key(), digest_fn, b"wrong-ctx", "test"), Err(IntegrityError::VerificationFailed)));
  let long_ctx = vec![b'x'; ML_DSA_65_MAX_CONTEXT_LEN + 1];
  assert!(matches!(env.verify_with_trust_store_for_role_at(1, &store, KeyRoles::WASM_PLUGIN, 1_500, digest_fn, &long_ctx, "test"), Err(IntegrityError::ContextTooLong { .. })));

  // 5. Tampered envelope body.
  let mut bad_body = env.clone();
  bad_body.body = "tampered-body".to_owned();
  assert!(matches!(bad_body.verify_with_trust_store_for_role_at(1, &store, KeyRoles::WASM_PLUGIN, 1_500, digest_fn, b"ctx-v1", "test"), Err(IntegrityError::VerificationFailed)));
  assert!(matches!(bad_body.verify_signature(1, kp_valid.public_key(), digest_fn, b"ctx-v1", "test"), Err(IntegrityError::VerificationFailed)));

  // 6. Tampered signature.
  let mut bad_sig = env.clone();
  let mut sig_bytes = *bad_sig.signature.as_bytes();
  sig_bytes[0] ^= 0xFF;
  bad_sig.signature = MlDsa65Signature::from_bytes(sig_bytes);
  assert!(matches!(bad_sig.verify_with_trust_store_for_role_at(1, &store, KeyRoles::WASM_PLUGIN, 1_500, digest_fn, b"ctx-v1", "test"), Err(IntegrityError::VerificationFailed)));
  assert!(matches!(bad_sig.verify_signature(1, kp_valid.public_key(), digest_fn, b"ctx-v1", "test"), Err(IntegrityError::VerificationFailed)));

  // 7. Tampered version (both against expected_version=1 and cryptographically against expected_version=2).
  let mut bad_ver = env.clone();
  bad_ver.version = 2;
  assert!(matches!(bad_ver.verify_with_trust_store_for_role_at(1, &store, KeyRoles::WASM_PLUGIN, 1_500, digest_fn, b"ctx-v1", "test"), Err(IntegrityError::Serialization(_))));
  assert!(matches!(bad_ver.verify_with_trust_store_for_role_at(2, &store, KeyRoles::WASM_PLUGIN, 1_500, digest_fn, b"ctx-v1", "test"), Err(IntegrityError::VerificationFailed)));
  assert!(matches!(bad_ver.verify_signature(1, kp_valid.public_key(), digest_fn, b"ctx-v1", "test"), Err(IntegrityError::Serialization(_))));
  assert!(matches!(bad_ver.verify_signature(2, kp_valid.public_key(), digest_fn, b"ctx-v1", "test"), Err(IntegrityError::VerificationFailed)));

  // 8. Tampered key_id (swapped to another trusted key vs. unknown key).
  let mut swapped_trusted_key = env.clone();
  swapped_trusted_key.key_id = id_other;
  assert!(matches!(swapped_trusted_key.verify_with_trust_store_for_role_at(1, &store, KeyRoles::WASM_PLUGIN, 1_500, digest_fn, b"ctx-v1", "test"), Err(IntegrityError::VerificationFailed)));
  assert!(matches!(swapped_trusted_key.verify_signature(1, kp_valid.public_key(), digest_fn, b"ctx-v1", "test"), Err(IntegrityError::VerificationFailed)));
  let mut swapped_unknown_key = env.clone();
  swapped_unknown_key.key_id = id_untrusted;
  assert!(matches!(
    swapped_unknown_key.verify_with_trust_store_for_role_at(1, &store, KeyRoles::WASM_PLUGIN, 1_500, digest_fn, b"ctx-v1", "test"),
    Err(IntegrityError::UntrustedKey(id)) if id == id_untrusted
  ));

  // 9. Wall-clock verify_with_trust_store_for_role enforces roles, validity windows, revocation,
  // untrusted keys, context, and tampering on native targets, and fails closed with ClockUnavailable on wasm32.
  #[cfg(not(target_arch = "wasm32"))]
  {
    let unbounded_store = TrustStore::new().with_key(kp_valid.public_key().clone());
    assert_eq!(env.verify_with_trust_store_for_role(1, &unbounded_store, KeyRoles::WASM_PLUGIN, digest_fn, b"ctx-v1", "test").unwrap(), id_valid);
    assert!(matches!(
      env.verify_with_trust_store_for_role(1, &unbounded_store, KeyRoles::ROOT, digest_fn, b"ctx-v1", "test"),
      Err(IntegrityError::UnauthorizedRole { key_id, required: KeyRoles::ROOT, actual: KeyRoles::OPERATIONAL }) if key_id == id_valid
    ));
    assert!(matches!(
      env.verify_with_trust_store_for_role(1, &unbounded_store, KeyRoles::NONE, digest_fn, b"ctx-v1", "test"),
      Err(IntegrityError::UnauthorizedRole { key_id, required: KeyRoles::NONE, actual: KeyRoles::OPERATIONAL }) if key_id == id_valid
    ));
    assert!(
      matches!(env.verify_with_trust_store_for_role(1, &store, KeyRoles::WASM_PLUGIN, digest_fn, b"ctx-v1", "test"), Err(IntegrityError::Expired { key_id, expires_at: 2_000, .. }) if key_id == id_valid)
    );
    let mut future_store = TrustStore::new();
    future_store.insert_with_window(kp_valid.public_key().clone(), Some(u64::MAX - 1), Some(u64::MAX)).unwrap();
    assert!(
      matches!(env.verify_with_trust_store_for_role(1, &future_store, KeyRoles::WASM_PLUGIN, digest_fn, b"ctx-v1", "test"), Err(IntegrityError::NotYetValid { key_id, .. }) if key_id == id_valid)
    );
    assert!(matches!(revoked_env.verify_with_trust_store_for_role(1, &store, KeyRoles::WASM_PLUGIN, digest_fn, b"ctx-v1", "test"), Err(IntegrityError::RevokedKey(id)) if id == id_revoked));
    assert!(matches!(untrusted_env.verify_with_trust_store_for_role(1, &store, KeyRoles::WASM_PLUGIN, digest_fn, b"ctx-v1", "test"), Err(IntegrityError::UntrustedKey(id)) if id == id_untrusted));
    assert!(matches!(env.verify_with_trust_store_for_role(1, &unbounded_store, KeyRoles::WASM_PLUGIN, digest_fn, b"wrong-ctx", "test"), Err(IntegrityError::VerificationFailed)));
    assert!(matches!(bad_body.verify_with_trust_store_for_role(1, &unbounded_store, KeyRoles::WASM_PLUGIN, digest_fn, b"ctx-v1", "test"), Err(IntegrityError::VerificationFailed)));
    assert!(matches!(bad_sig.verify_with_trust_store_for_role(1, &unbounded_store, KeyRoles::WASM_PLUGIN, digest_fn, b"ctx-v1", "test"), Err(IntegrityError::VerificationFailed)));
    assert!(matches!(bad_ver.verify_with_trust_store_for_role(1, &unbounded_store, KeyRoles::WASM_PLUGIN, digest_fn, b"ctx-v1", "test"), Err(IntegrityError::Serialization(_))));
  }
  #[cfg(target_arch = "wasm32")]
  {
    assert!(matches!(env.verify_with_trust_store_for_role(1, &store, KeyRoles::WASM_PLUGIN, digest_fn, b"ctx-v1", "test"), Err(IntegrityError::ClockUnavailable(_))));
  }
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_signed_monotonic_updates_prevent_rollback_and_freeze() {
  let root_kp = MlDsa65Keypair::from_seed(&[41; 32]);
  let old_kp = MlDsa65Keypair::from_seed(&[42; 32]);
  let new_kp = MlDsa65Keypair::from_seed(&[43; 32]);
  let revoked_kp = MlDsa65Keypair::from_seed(&[44; 32]);
  let rogue_kp = MlDsa65Keypair::from_seed(&[45; 32]);

  let root_id = root_kp.public_key().key_id();
  let old_id = old_kp.public_key().key_id();
  let new_id = new_kp.public_key().key_id();
  let revoked_id = revoked_kp.public_key().key_id();

  let mut store = TrustStore::new();
  assert_eq!(store.version(), 0);
  store.insert_with_window_and_roles(root_kp.public_key().clone(), Some(100), Some(1000), KeyRoles::ROOT).unwrap();
  store.insert(old_kp.public_key().clone()).unwrap();
  store.revoke(revoked_id);

  // Build v1 target store: rotate in new_kp, revoke old_kp, and attempt to resurrect revoked_kp.
  let mut v1_target = TrustStore::new();
  v1_target.insert_with_window_and_roles(root_kp.public_key().clone(), Some(100), Some(1000), KeyRoles::ROOT).unwrap();
  v1_target.insert_with_window_and_roles(new_kp.public_key().clone(), Some(200), Some(800), KeyRoles::ROOT).unwrap();
  v1_target.insert(revoked_kp.public_key().clone()).unwrap();
  v1_target.revoke(old_id);

  let v1_update = TrustStoreUpdate::sign_deterministic(root_kp.secret_key(), 1, 500, v1_target).unwrap();
  assert_eq!(v1_update.version, TRUST_STORE_UPDATE_VERSION);
  let wire = v1_update.to_postcard().unwrap();
  let v1_rt = TrustStoreUpdate::from_postcard(&wire).unwrap();
  assert_eq!(v1_rt, v1_update);

  // Freeze attack: expired update rejected at now = 501 without mutating store.
  assert!(matches!(store.verify_signed_update_at(&v1_rt, 501), Err(IntegrityError::TrustStoreExpired { version: 1, expires_at: 500, now: 501 })));
  assert!(matches!(store.apply_signed_update_at(&v1_rt, 501), Err(IntegrityError::TrustStoreExpired { version: 1, expires_at: 500, now: 501 })));
  assert_eq!(store.version(), 0);

  // Signer validity window enforced (root_kp not valid before 100).
  assert!(matches!(store.apply_signed_update_at(&v1_rt, 99), Err(IntegrityError::NotYetValid { not_before: 100, now: 99, .. })));

  // Untrusted signer rejected.
  let rogue_update = TrustStoreUpdate::sign_deterministic(rogue_kp.secret_key(), 1, 500, TrustStore::new()).unwrap();
  assert!(matches!(store.apply_signed_update_at(&rogue_update, 250), Err(IntegrityError::UntrustedKey(_))));

  // Tampering with version, expires_at, store contents, or signature fails verification.
  let mut bad_ver = v1_rt.clone();
  bad_ver.body.version = 2;
  assert!(matches!(store.apply_signed_update_at(&bad_ver, 250), Err(IntegrityError::VerificationFailed)));

  let mut bad_exp = v1_rt.clone();
  bad_exp.body.expires_at = 9999;
  assert!(matches!(store.apply_signed_update_at(&bad_exp, 250), Err(IntegrityError::VerificationFailed)));

  let mut bad_store = v1_rt.clone();
  bad_store.body.store.insert(rogue_kp.public_key().clone()).unwrap();
  assert!(matches!(store.apply_signed_update_at(&bad_store, 250), Err(IntegrityError::VerificationFailed)));

  let mut bad_sig = v1_rt.clone();
  let mut sig_bytes = *bad_sig.signature.as_bytes();
  sig_bytes[0] ^= 0xFF;
  bad_sig.signature = MlDsa65Signature::from_bytes(sig_bytes);
  assert!(matches!(store.apply_signed_update_at(&bad_sig, 250), Err(IntegrityError::VerificationFailed)));

  // Version 0 rejected against initial version 0 (must be strictly monotonic).
  let v0_update = TrustStoreUpdate::sign_deterministic(root_kp.secret_key(), 0, 500, TrustStore::new()).unwrap();
  assert!(matches!(store.apply_signed_update_at(&v0_update, 250), Err(IntegrityError::TrustStoreRollback { current_version: 0, update_version: 0 })));

  // Valid apply at inclusive expiry boundary (now = 500): succeeds, advances version, preserves permanent revocations.
  assert_eq!(store.apply_signed_update_at(&v1_rt, 500).unwrap(), root_id);
  assert_eq!(store.version(), 1);
  assert!(store.contains(&new_id));
  assert_eq!(store.validity_window(&new_id), Some((Some(200), Some(800))));
  assert!(store.is_revoked(&old_id) && !store.contains(&old_id));
  assert!(store.is_revoked(&revoked_id) && !store.contains(&revoked_id), "permanent revocation must not be resurrected");

  // Replay of v1 and rollback to v0 both rejected.
  assert!(matches!(store.apply_signed_update_at(&v1_rt, 500), Err(IntegrityError::TrustStoreRollback { current_version: 1, update_version: 1 })));
  assert!(matches!(store.apply_signed_update_at(&v0_update, 500), Err(IntegrityError::TrustStoreRollback { current_version: 1, update_version: 0 })));

  // Revoked old_kp cannot sign v2; rotated new_kp can sign v2.
  let v2_revoked = TrustStoreUpdate::sign_deterministic(old_kp.secret_key(), 2, 900, TrustStore::new()).unwrap();
  assert!(matches!(store.apply_signed_update_at(&v2_revoked, 600), Err(IntegrityError::RevokedKey(id)) if id == old_id));

  let mut v2_target = TrustStore::new();
  v2_target.insert_with_roles(new_kp.public_key().clone(), KeyRoles::ROOT).unwrap();
  let v2_update = TrustStoreUpdate::sign_deterministic(new_kp.secret_key(), 2, 900, v2_target).unwrap();
  assert_eq!(store.apply_signed_update_at(&v2_update, 600).unwrap(), new_id);
  assert_eq!(store.version(), 2);
  assert!(!store.contains(&root_id));
  assert!(store.is_revoked(&old_id) && store.is_revoked(&revoked_id));

  // Real-clock helper rejects expired metadata on native and fails closed on wasm32.
  let v3_expired = TrustStoreUpdate::sign_deterministic(new_kp.secret_key(), 3, 100, TrustStore::new()).unwrap();
  #[cfg(not(target_arch = "wasm32"))]
  assert!(matches!(store.apply_signed_update(&v3_expired), Err(IntegrityError::TrustStoreExpired { version: 3, expires_at: 100, .. })));
  #[cfg(target_arch = "wasm32")]
  assert!(matches!(store.apply_signed_update(&v3_expired), Err(IntegrityError::ClockUnavailable(_))));
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_iterators_merge_intersections_and_deserialization_errors() {
  let kp1 = MlDsa65Keypair::from_seed(&[21; 32]);
  let kp2 = MlDsa65Keypair::from_seed(&[22; 32]);
  let kp3 = MlDsa65Keypair::from_seed(&[23; 32]);
  let id1 = kp1.public_key().key_id();
  let id2 = kp2.public_key().key_id();
  let id3 = kp3.public_key().key_id();

  // 1. Read-only iterators on keys, entries (with validity windows), and revoked IDs.
  let mut store = TrustStore::new();
  assert_eq!(store.keys().count(), 0);
  assert_eq!(store.entries().count(), 0);
  assert_eq!(store.revoked().count(), 0);
  assert_eq!(store.revoked_len(), 0);

  store.insert_with_window(kp1.public_key().clone(), Some(100), None).unwrap();
  store.insert_with_window(kp1.public_key().clone(), None, Some(200)).unwrap(); // intersects partial bounds
  assert_eq!(store.validity_window(&id1), Some((Some(100), Some(200))));
  // Disjoint duplicate insert fails closed without mutating existing window.
  assert!(matches!(store.insert_with_window(kp1.public_key().clone(), Some(201), Some(300)), Err(IntegrityError::InvalidKey(_))));
  assert_eq!(store.validity_window(&id1), Some((Some(100), Some(200))));

  store.insert(kp2.public_key().clone()).unwrap();
  store.insert_with_window(kp3.public_key().clone(), Some(50), Some(150)).unwrap();
  assert!(store.revoke(id3));

  let keys: BTreeMap<Blake3Hash, MlDsa65PublicKey> = store.keys().map(|(&id, pk)| (id, pk.clone())).collect();
  assert_eq!(keys.len(), 2);
  assert_eq!(keys.get(&id1), Some(kp1.public_key()));
  assert_eq!(keys.get(&id2), Some(kp2.public_key()));
  assert!(!keys.contains_key(&id3));

  let entries: BTreeMap<Blake3Hash, (Option<u64>, Option<u64>)> = store.entries().map(|(&id, _pk, win)| (id, win)).collect();
  assert_eq!(entries.get(&id1), Some(&(Some(100), Some(200))));
  assert_eq!(entries.get(&id2), Some(&(None, None)));
  assert!(!entries.contains_key(&id3));

  let revoked: BTreeSet<Blake3Hash> = store.revoked().copied().collect();
  assert_eq!(store.revoked_len(), 1);
  assert_eq!(revoked, BTreeSet::from([id3]));

  // 2. extend_from intersects overlapping windows and rejects disjoint windows without revoking or mutating.
  let mut overlap = TrustStore::new();
  overlap.insert_with_window(kp1.public_key().clone(), Some(120), Some(180)).unwrap();
  store.extend_from(overlap).unwrap();
  assert_eq!(store.validity_window(&id1), Some((Some(120), Some(180))));

  let mut disjoint = TrustStore::new();
  disjoint.insert_with_window(kp1.public_key().clone(), Some(250), Some(300)).unwrap();
  assert!(matches!(store.extend_from(disjoint), Err(IntegrityError::InvalidKey(_))));
  assert!(store.contains(&id1) && !store.is_revoked(&id1), "disjoint merge must not revoke existing key");
  assert_eq!(store.validity_window(&id1), Some((Some(120), Some(180))));
  assert_eq!(store.revoked_len(), 1);

  // 3. Wire deserialization intersects duplicate keys, rejects disjoint duplicates, and never swallows window errors.
  let dup_ok = encode_postcard(&(
    vec![kp2.public_key().clone(), kp2.public_key().clone()],
    Vec::<Blake3Hash>::new(),
    vec![(Some(10u64), Some(100u64)), (Some(50u64), Some(80u64))],
    0u64,
    vec![KeyRoles::OPERATIONAL.bits(), KeyRoles::OPERATIONAL.bits()],
  ))
  .unwrap();
  let dup_store = TrustStore::from_postcard(&dup_ok).unwrap();
  assert_eq!(dup_store.validity_window(&id2), Some((Some(50), Some(80))));

  let dup_disjoint = encode_postcard(&(
    vec![kp2.public_key().clone(), kp2.public_key().clone()],
    Vec::<Blake3Hash>::new(),
    vec![(Some(10u64), Some(20u64)), (Some(30u64), Some(40u64))],
    0u64,
    vec![KeyRoles::OPERATIONAL.bits(), KeyRoles::OPERATIONAL.bits()],
  ))
  .unwrap();
  assert!(matches!(TrustStore::from_postcard(&dup_disjoint), Err(IntegrityError::InvalidKey(_))));

  // Truncated or corrupt 3rd tuple element in postcard must be rejected.
  let valid_windowed = encode_postcard(&(vec![kp2.public_key().clone()], Vec::<Blake3Hash>::new(), vec![(Some(10u64), Some(20u64))], 0u64, vec![KeyRoles::OPERATIONAL.bits()])).unwrap();
  let truncated_windows = &valid_windowed[..valid_windowed.len() - 1];
  assert!(matches!(TrustStore::from_postcard(truncated_windows), Err(IntegrityError::Serialization(_))));

  let mut corrupt_windows = encode_postcard(&(vec![kp2.public_key().clone()], Vec::<Blake3Hash>::new())).unwrap();
  corrupt_windows.extend_from_slice(&[1u8, 0xFF]); // invalid Option tag in windows sequence
  assert!(matches!(TrustStore::from_postcard(&corrupt_windows), Err(IntegrityError::Serialization(_))));

  let mismatched_windows = encode_postcard(&(vec![kp2.public_key().clone()], Vec::<Blake3Hash>::new(), Vec::<(Option<u64>, Option<u64>)>::new(), 0u64, vec![KeyRoles::OPERATIONAL.bits()])).unwrap();
  assert!(matches!(TrustStore::from_postcard(&mismatched_windows), Err(IntegrityError::Serialization(_))));

  // Strict serde_json deserialization propagates errors and preserves valid windows and version.
  let json_ok = serde_json::to_string(&dup_store).unwrap();
  let json_rt: TrustStore = serde_json::from_str(&json_ok).unwrap();
  assert_eq!(json_rt.validity_window(&id2), Some((Some(50), Some(80))));
  assert_eq!(json_rt.version(), 0);
  assert!(serde_json::from_str::<TrustStore>("[[], []]").unwrap_err().is_data());
  assert!(serde_json::from_str::<TrustStore>("[[], [], []]").unwrap_err().is_data());
  assert!(serde_json::from_str::<TrustStore>("[[], [], \"invalid\", 0]").unwrap_err().is_data());
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_version_persists_across_reload_and_supports_legacy_wire_formats() {
  let root_kp = MlDsa65Keypair::from_seed(&[71; 32]);
  let rotated_kp = MlDsa65Keypair::from_seed(&[72; 32]);
  let revoked_kp = MlDsa65Keypair::from_seed(&[73; 32]);
  let root_id = root_kp.public_key().key_id();
  let rotated_id = rotated_kp.public_key().key_id();
  let revoked_id = revoked_kp.public_key().key_id();

  let mut store = TrustStore::new();
  store.insert_with_window_and_roles(root_kp.public_key().clone(), Some(100), Some(2_000), KeyRoles::ROOT).unwrap();
  store.revoke(revoked_id);

  // Advance store to version 5 via a signed monotonic update.
  let mut v5_target = TrustStore::new();
  v5_target.insert_with_window_and_roles(root_kp.public_key().clone(), Some(100), Some(2_000), KeyRoles::ROOT).unwrap();
  v5_target.insert_with_window_and_roles(rotated_kp.public_key().clone(), Some(150), Some(1_500), KeyRoles::ROOT).unwrap();
  let v5_update = TrustStoreUpdate::sign_deterministic(root_kp.secret_key(), 5, 1_000, v5_target).unwrap();
  assert_eq!(store.apply_signed_update_at(&v5_update, 500).unwrap(), root_id);
  assert_eq!(store.version(), 5);

  // 1. 4-tuple postcard and JSON round-trips preserve version, keys, windows, and revocations.
  let wire = store.to_postcard().unwrap();
  let reloaded = TrustStore::from_postcard(&wire).unwrap();
  assert_eq!(reloaded, store);
  assert_eq!(reloaded.version(), 5);
  assert_eq!(reloaded.validity_window(&rotated_id), Some((Some(150), Some(1_500))));
  assert!(reloaded.is_revoked(&revoked_id));

  let json = serde_json::to_string(&store).unwrap();
  let json_reloaded: TrustStore = serde_json::from_str(&json).unwrap();
  assert_eq!(json_reloaded, store);
  assert_eq!(json_reloaded.version(), 5);

  // 2. Post-reload replay of older unexpired signed updates (version <= 5) is rejected with TrustStoreRollback.
  let mut reloaded_mut = reloaded;
  assert_eq!(reloaded_mut.verify_signed_update_at(&v5_update, 500), Err(IntegrityError::TrustStoreRollback { current_version: 5, update_version: 5 }));
  assert_eq!(reloaded_mut.apply_signed_update_at(&v5_update, 500), Err(IntegrityError::TrustStoreRollback { current_version: 5, update_version: 5 }));

  let v3_update = TrustStoreUpdate::sign_deterministic(root_kp.secret_key(), 3, 1_000, TrustStore::new()).unwrap();
  assert_eq!(reloaded_mut.apply_signed_update_at(&v3_update, 500), Err(IntegrityError::TrustStoreRollback { current_version: 5, update_version: 3 }));
  assert_eq!(reloaded_mut.version(), 5);

  // Higher version update still verifies and applies cleanly after reload.
  let mut v6_target = TrustStore::new();
  v6_target.insert_with_roles(rotated_kp.public_key().clone(), KeyRoles::ROOT).unwrap();
  let v6_update = TrustStoreUpdate::sign_deterministic(rotated_kp.secret_key(), 6, 1_000, v6_target).unwrap();
  assert_eq!(reloaded_mut.apply_signed_update_at(&v6_update, 500).unwrap(), rotated_id);
  assert_eq!(reloaded_mut.version(), 6);

  // 3. Legacy 2/3/4-tuple wire formats are rejected; canonical 5-tuple and trailing-byte checks enforced.
  let v3_wire = encode_postcard(&(vec![root_kp.public_key().clone()], vec![revoked_id], vec![(Some(100u64), Some(2_000u64))])).unwrap();
  assert!(matches!(TrustStore::from_postcard(&v3_wire), Err(IntegrityError::Serialization(_))));

  let v2_wire = encode_postcard(&(vec![root_kp.public_key().clone()], vec![revoked_id])).unwrap();
  assert!(matches!(TrustStore::from_postcard(&v2_wire), Err(IntegrityError::Serialization(_))));

  let v4_wire = encode_postcard(&(vec![root_kp.public_key().clone()], vec![revoked_id], vec![(Some(100u64), Some(2_000u64))], 128u64)).unwrap();
  assert!(matches!(TrustStore::from_postcard(&v4_wire), Err(IntegrityError::Serialization(_))));

  let mut trailing_v5 = store.to_postcard().unwrap();
  trailing_v5.push(0x00);
  assert!(matches!(TrustStore::from_postcard(&trailing_v5), Err(IntegrityError::Serialization(ref msg)) if msg.contains("trailing byte")));

  // 4. Truncated multi-byte version varint in canonical 5-tuple is rejected.
  let high_ver_wire = encode_postcard(&(vec![root_kp.public_key().clone()], vec![revoked_id], vec![(Some(100u64), Some(2_000u64))], 128u64, vec![KeyRoles::ROOT.bits()])).unwrap();
  assert_eq!(TrustStore::from_postcard(&high_ver_wire).unwrap().version(), 128);
  assert!(matches!(TrustStore::from_postcard(&high_ver_wire[..high_ver_wire.len() - 1]), Err(IntegrityError::Serialization(_))));

  // 5. Bounded decoding limits (PayloadTooLarge, revocation cap) are never masked by fallback.
  let oversized_bytes = vec![0u8; DEFAULT_MAX_POSTCARD_BYTES + 1];
  assert_eq!(TrustStore::from_postcard(&oversized_bytes), Err(IntegrityError::LimitExceeded { kind: "trust store bytes", limit: DEFAULT_MAX_POSTCARD_BYTES, actual: DEFAULT_MAX_POSTCARD_BYTES + 1 }));
  let mut oversized_revoked = vec![0u8]; // 0 keys
  oversized_revoked.extend_from_slice(&[0x81, 0x20]); // varint 4097 revocations
  oversized_revoked.resize(3 + 4097, 0);
  assert_eq!(TrustStore::from_postcard(&oversized_revoked), Err(IntegrityError::LimitExceeded { kind: "trust store revocations", limit: TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED, actual: 4097 }));
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_extend_from_propagates_capacity_and_window_errors_without_mutating() {
  let kp1 = MlDsa65Keypair::from_seed(&[81; 32]);
  let kp2 = MlDsa65Keypair::from_seed(&[82; 32]);
  let id1 = kp1.public_key().key_id();
  let id2 = kp2.public_key().key_id();

  // 1. Disjoint window conflict in extend_from rejects atomically without revoking or applying other revocations/keys.
  let mut base = TrustStore::new();
  base.insert_with_window(kp1.public_key().clone(), Some(10), Some(50)).unwrap();
  let mut incoming = TrustStore::new();
  incoming.insert_with_window(kp1.public_key().clone(), Some(60), Some(100)).unwrap();
  incoming.revoke(id2);
  assert!(matches!(base.extend_from(incoming), Err(IntegrityError::InvalidKey(_))));
  assert!(base.contains(&id1) && !base.is_revoked(&id1));
  assert_eq!(base.validity_window(&id1), Some((Some(10), Some(50))));
  assert!(!base.is_revoked(&id2));

  // 2. Revocation capacity overflow in extend_from propagates LimitExceeded without mutating base.
  let mut rev_base = TrustStore::new();
  rev_base.insert(kp1.public_key().clone()).unwrap();
  for i in 0..TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED {
    rev_base.revoke(cordis_integrity::blake3_hash(&i.to_le_bytes()));
  }
  let mut rev_extra = TrustStore::new();
  rev_extra.revoke(id2);
  assert_eq!(
    rev_base.extend_from(rev_extra),
    Err(IntegrityError::LimitExceeded { kind: "trust store revocations", limit: TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED, actual: TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED + 1 })
  );
  assert_eq!(rev_base.revoked_len(), TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED);
  assert!(rev_base.contains(&id1) && !rev_base.is_revoked(&id2));

  // 3. Key capacity overflow in extend_from propagates LimitExceeded without mutating base.
  let mut key_base = TrustStore::new();
  let mut wire_keys = Vec::with_capacity(TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS);
  for i in 0..TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS {
    let mut raw = [0u8; ML_DSA_65_PUBLIC_KEY_LEN];
    raw[..8].copy_from_slice(&(i as u64).to_le_bytes());
    wire_keys.push(MlDsa65PublicKey::try_from_slice(&raw).unwrap());
  }
  let full_windows = vec![(None::<u64>, None::<u64>); wire_keys.len()];
  let full_roles = vec![KeyRoles::OPERATIONAL.bits(); wire_keys.len()];
  let full_wire = encode_postcard(&(wire_keys, Vec::<Blake3Hash>::new(), full_windows, 0u64, full_roles)).unwrap();
  key_base.extend_from(TrustStore::from_postcard(&full_wire).unwrap()).unwrap();
  assert_eq!(key_base.len(), TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS);

  let mut one_more = TrustStore::new();
  one_more.insert(kp2.public_key().clone()).unwrap();
  assert_eq!(
    key_base.extend_from(one_more),
    Err(IntegrityError::LimitExceeded { kind: "trust store keys", limit: TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, actual: TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS + 1 })
  );
  assert_eq!(key_base.len(), TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS);
  assert!(!key_base.contains(&id2));
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_remove_and_window_merge_conflicts() {
  let kp1 = MlDsa65Keypair::from_seed(&[91; 32]);
  let kp2 = MlDsa65Keypair::from_seed(&[92; 32]);
  let kp3 = MlDsa65Keypair::from_seed(&[93; 32]);
  let id1 = kp1.public_key().key_id();
  let id2 = kp2.public_key().key_id();
  let id3 = kp3.public_key().key_id();

  // 1. TrustStore::remove removes an active key without revoking it and allows clean re-insertion.
  let mut store = TrustStore::new();
  assert_eq!(store.remove(&id1), None);
  store.insert_with_window(kp1.public_key().clone(), Some(100), Some(200)).unwrap();
  assert_eq!(store.remove(&id1), Some(kp1.public_key().clone()));
  assert_eq!(store.remove(&id1), None);
  assert!(store.is_empty());
  assert!(!store.contains(&id1) && !store.is_revoked(&id1));
  assert_eq!(store.validity_window(&id1), None);
  assert_eq!(store.resolve_key(&id1), Err(IntegrityError::UntrustedKey(id1)));

  // Re-inserting a removed key succeeds with a completely new validity window.
  store.insert_with_window(kp1.public_key().clone(), Some(200), Some(300)).unwrap();
  assert_eq!(store.validity_window(&id1), Some((Some(200), Some(300))));

  // Removing a revoked key returns None and preserves permanent revocation.
  assert!(store.revoke(id3));
  assert_eq!(store.remove(&id3), None);
  assert!(store.is_revoked(&id3));
  assert_eq!(store.resolve_key(&id3), Err(IntegrityError::RevokedKey(id3)));

  // 2. Reverse disjoint window conflict (existing [200, 300] vs incoming [50, 199]) rolls back atomically.
  let mut rev_conflict = TrustStore::new();
  rev_conflict.insert_with_window(kp1.public_key().clone(), Some(50), Some(199)).unwrap();
  rev_conflict.insert(kp2.public_key().clone()).unwrap();
  rev_conflict.revoke(cordis_integrity::blake3_hash(b"extra-rev"));
  assert!(matches!(store.try_extend_from(rev_conflict), Err(IntegrityError::InvalidKey(_))));
  assert_eq!(store.validity_window(&id1), Some((Some(200), Some(300))));
  assert!(!store.contains(&id2));
  assert_eq!(store.revoked_len(), 1);

  // 3. Open-ended disjoint window conflict ((Some(200), None) vs (None, Some(199))) rolls back atomically.
  let mut open_base = TrustStore::new();
  open_base.insert_with_window(kp1.public_key().clone(), Some(200), None).unwrap();
  let mut open_incoming = TrustStore::new();
  open_incoming.insert_with_window(kp1.public_key().clone(), None, Some(199)).unwrap();
  open_incoming.insert(kp2.public_key().clone()).unwrap();
  assert!(matches!(open_base.extend_from(open_incoming), Err(IntegrityError::InvalidKey(_))));
  assert_eq!(open_base.validity_window(&id1), Some((Some(200), None)));
  assert!(!open_base.contains(&id2));

  // 4. Touching boundary ([100, 200] ∩ [200, 300]) narrows to single instant [200, 200].
  let mut touch = TrustStore::new();
  touch.insert_with_window(kp1.public_key().clone(), Some(100), Some(200)).unwrap();
  store.extend_from(touch).unwrap();
  assert_eq!(store.validity_window(&id1), Some((Some(200), Some(200))));
  assert!(matches!(store.resolve_key_at(&id1, 199), Err(IntegrityError::NotYetValid { .. })));
  assert!(store.resolve_key_at(&id1, 200).is_ok());
  assert!(matches!(store.resolve_key_at(&id1, 201), Err(IntegrityError::Expired { .. })));
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_from_postcard_accepts_raw_keys_with_varint_gt_1024_and_enforces_postcard_limits() {
  // 1. Deterministic raw ML-DSA-65 public keys whose leading bytes decode as postcard varints > 1024
  // (1025 = [0x81, 0x08], 1950 = [0x9E, 0x0F]), or resemble a 0-key postcard prefix with trailing
  // bytes / oversized windows, must all decode cleanly as single-key TrustStores.
  for prefix in [&[0x81u8, 0x08][..], &[0x9E, 0x0F], &[0xFF, 0x7F], &[0x00, 0x00, 0x00, 0x00], &[0x00, 0x00, 0x81, 0x08]] {
    let mut raw = [0u8; ML_DSA_65_PUBLIC_KEY_LEN];
    raw[..prefix.len()].copy_from_slice(prefix);
    let pk = MlDsa65PublicKey::try_from_slice(&raw).unwrap();
    let store = TrustStore::from_postcard(&raw).unwrap();
    assert_eq!(store.len(), 1);
    assert_eq!(store.get(&pk.key_id()), Some(&pk));
  }

  // 2. Real generated ML-DSA-65 keypair whose random leading rho bytes decode as a postcard varint
  // in (1024, ML_DSA_65_PUBLIC_KEY_LEN) must decode cleanly and verify signatures.
  let kp = (0u32..4096)
    .map(|i| {
      let mut seed = [0u8; 32];
      seed[..4].copy_from_slice(&i.to_le_bytes());
      MlDsa65Keypair::from_seed(&seed)
    })
    .find(|kp| {
      let b = kp.public_key().as_bytes();
      let varint = if b[0] & 0x80 != 0 && b[1] & 0x80 == 0 { usize::from(b[0] & 0x7F) | (usize::from(b[1]) << 7) } else { 0 };
      varint > TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS && varint <= ML_DSA_65_PUBLIC_KEY_LEN - 2
    })
    .expect("deterministic seed search must find a key with leading varint in 1025..=1950");
  let decoded = TrustStore::from_postcard(kp.public_key().as_bytes()).unwrap();
  assert_eq!(decoded.len(), 1);
  assert_eq!(decoded.get(&kp.public_key().key_id()), Some(kp.public_key()));
  let sig = kp.secret_key().sign_deterministic(b"regression", b"ctx").unwrap();
  assert!(decoded.resolve_key(&kp.public_key().key_id()).unwrap().verify(b"regression", &sig, b"ctx"));

  // 3. Genuine oversized / malformed postcard inputs must still fail with LimitExceeded / Serialization.
  let mut oversized_keys = vec![0x81u8, 0x08]; // varint 1025 keys
  oversized_keys.resize(2 + 1025, 0);
  assert_eq!(TrustStore::from_postcard(&oversized_keys), Err(IntegrityError::LimitExceeded { kind: "trust store keys", limit: TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, actual: 1025 }));

  let mut oversized_revoked = vec![0x00u8, 0x81, 0x20]; // 0 keys, varint 4097 revocations
  oversized_revoked.resize(3 + 4097, 0);
  assert_eq!(TrustStore::from_postcard(&oversized_revoked), Err(IntegrityError::LimitExceeded { kind: "trust store revocations", limit: TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED, actual: 4097 }));

  let mut oversized_windows = vec![0x00u8, 0x00, 0x81, 0x08]; // 0 keys, 0 revocations, varint 1025 windows
  oversized_windows.resize(4 + 1025, 0);
  assert_eq!(TrustStore::from_postcard(&oversized_windows), Err(IntegrityError::LimitExceeded { kind: "trust store keys", limit: TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, actual: 1025 }));

  let oversized_bytes = vec![0u8; DEFAULT_MAX_POSTCARD_BYTES + 1];
  assert_eq!(TrustStore::from_postcard(&oversized_bytes), Err(IntegrityError::LimitExceeded { kind: "trust store bytes", limit: DEFAULT_MAX_POSTCARD_BYTES, actual: DEFAULT_MAX_POSTCARD_BYTES + 1 }));

  assert!(matches!(TrustStore::from_postcard(&[0xFF, 0xFF, 0xFF]), Err(IntegrityError::Serialization(_))));
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_key_roles_separation_of_duties_wire_digest_and_merge() {
  // 1. KeyRoles bitmask operations, from_bits validation, and Display formatting.
  assert_eq!(KeyRoles::NONE.bits(), 0);
  assert_eq!(KeyRoles::ROOT.bits(), 1 << 0);
  assert_eq!(KeyRoles::CHECKPOINT.bits(), 1 << 1);
  assert_eq!(KeyRoles::WASM_PLUGIN.bits(), 1 << 2);
  assert_eq!(KeyRoles::OPERATIONAL, KeyRoles::CHECKPOINT | KeyRoles::WASM_PLUGIN);
  assert_eq!(KeyRoles::ALL, KeyRoles::ROOT | KeyRoles::CHECKPOINT | KeyRoles::WASM_PLUGIN);
  assert!(KeyRoles::NONE.is_empty());
  assert!(!KeyRoles::ROOT.is_empty());
  assert!(KeyRoles::ALL.contains(KeyRoles::ROOT));
  assert!(KeyRoles::ALL.contains(KeyRoles::OPERATIONAL));
  assert!(!KeyRoles::OPERATIONAL.contains(KeyRoles::ROOT));
  assert_eq!(KeyRoles::ROOT.union(KeyRoles::CHECKPOINT), KeyRoles::ROOT | KeyRoles::CHECKPOINT);
  assert_eq!(KeyRoles::ALL.intersection(KeyRoles::OPERATIONAL), KeyRoles::OPERATIONAL);
  assert_eq!(KeyRoles::from_bits(KeyRoles::ALL.bits()), Some(KeyRoles::ALL));
  assert_eq!(KeyRoles::from_bits(0), Some(KeyRoles::NONE));
  assert_eq!(KeyRoles::from_bits(1 << 3), None);
  assert_eq!(KeyRoles::from_bits(0xFF), None);
  assert_eq!(format!("{}", KeyRoles::NONE), "NONE");
  assert_eq!(format!("{}", KeyRoles::ROOT), "ROOT");
  assert_eq!(format!("{}", KeyRoles::OPERATIONAL), "CHECKPOINT|WASM_PLUGIN");
  assert_eq!(format!("{}", KeyRoles::ALL), "ROOT|CHECKPOINT|WASM_PLUGIN");

  let mut mask = KeyRoles::CHECKPOINT;
  mask |= KeyRoles::WASM_PLUGIN;
  assert_eq!(mask, KeyRoles::OPERATIONAL);
  mask &= KeyRoles::WASM_PLUGIN;
  assert_eq!(mask, KeyRoles::WASM_PLUGIN);

  // 2. SignedTrustStoreUpdate accepts ROOT and rejects CHECKPOINT / WASM_PLUGIN / OPERATIONAL / NONE.
  let root_kp = MlDsa65Keypair::from_seed(&[101; 32]);
  let cp_kp = MlDsa65Keypair::from_seed(&[102; 32]);
  let wasm_kp = MlDsa65Keypair::from_seed(&[103; 32]);
  let op_kp = MlDsa65Keypair::from_seed(&[104; 32]);
  let none_kp = MlDsa65Keypair::from_seed(&[105; 32]);

  let root_id = root_kp.public_key().key_id();
  let cp_id = cp_kp.public_key().key_id();
  let wasm_id = wasm_kp.public_key().key_id();
  let op_id = op_kp.public_key().key_id();
  let none_id = none_kp.public_key().key_id();

  let mut store = TrustStore::new();
  store.insert_with_window_and_roles(root_kp.public_key().clone(), Some(100), Some(1_000), KeyRoles::ROOT).unwrap();
  store.insert_with_window_and_roles(cp_kp.public_key().clone(), Some(100), Some(1_000), KeyRoles::CHECKPOINT).unwrap();
  store.insert_with_roles(wasm_kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
  store.insert(op_kp.public_key().clone()).unwrap(); // defaults to OPERATIONAL
  assert!(matches!(store.insert_with_roles(none_kp.public_key().clone(), KeyRoles::NONE), Err(IntegrityError::InvalidKey(_))));
  assert!(matches!(store.insert_with_window_and_roles(none_kp.public_key().clone(), Some(100), Some(1_000), KeyRoles::NONE), Err(IntegrityError::InvalidKey(_))));
  assert!(!store.contains(&none_id));

  assert_eq!(store.roles(&root_id), Some(KeyRoles::ROOT));
  assert_eq!(store.roles(&cp_id), Some(KeyRoles::CHECKPOINT));
  assert_eq!(store.roles(&wasm_id), Some(KeyRoles::WASM_PLUGIN));
  assert_eq!(store.roles(&op_id), Some(KeyRoles::OPERATIONAL));
  assert_eq!(store.roles(&none_id), None);

  // Validity window is checked before role mismatch, and KeyRoles::NONE is always rejected.
  assert!(matches!(store.resolve_key_for_role_at(&cp_id, KeyRoles::ROOT, 99), Err(IntegrityError::NotYetValid { key_id, .. }) if key_id == cp_id));
  assert!(matches!(store.resolve_key_for_role_at(&cp_id, KeyRoles::ROOT, 1_001), Err(IntegrityError::Expired { key_id, .. }) if key_id == cp_id));
  assert_eq!(store.resolve_key_for_role_at(&cp_id, KeyRoles::ROOT, 500), Err(IntegrityError::UnauthorizedRole { key_id: cp_id, required: KeyRoles::ROOT, actual: KeyRoles::CHECKPOINT }));
  assert_eq!(store.resolve_key_for_role_at(&root_id, KeyRoles::NONE, 500), Err(IntegrityError::UnauthorizedRole { key_id: root_id, required: KeyRoles::NONE, actual: KeyRoles::ROOT }));

  for (kp, id, expected_roles) in [(&cp_kp, cp_id, KeyRoles::CHECKPOINT), (&wasm_kp, wasm_id, KeyRoles::WASM_PLUGIN), (&op_kp, op_id, KeyRoles::OPERATIONAL)] {
    let attempt = TrustStoreUpdate::sign_deterministic(kp.secret_key(), 1, 900, TrustStore::new()).unwrap();
    assert_eq!(store.apply_signed_update_at(&attempt, 500), Err(IntegrityError::UnauthorizedRole { key_id: id, required: KeyRoles::ROOT, actual: expected_roles }));
    assert_eq!(store.version(), 0, "unauthorized update must not mutate store");
  }

  let mut target = TrustStore::new();
  target.insert_with_roles(root_kp.public_key().clone(), KeyRoles::ROOT).unwrap();
  target.insert_with_roles(wasm_kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
  let root_update = TrustStoreUpdate::sign_deterministic(root_kp.secret_key(), 1, 900, target).unwrap();
  assert_eq!(store.apply_signed_update_at(&root_update, 500).unwrap(), root_id);
  assert_eq!(store.version(), 1);
  assert_eq!(store.roles(&root_id), Some(KeyRoles::ROOT));
  assert_eq!(store.roles(&wasm_id), Some(KeyRoles::WASM_PLUGIN));

  // 3. Postcard 5-tuple round-trip preserves exact roles; malformed role vectors rejected; legacy 2/3/4-tuples decode as OPERATIONAL.
  let wire = store.to_postcard().unwrap();
  let rt = TrustStore::from_postcard(&wire).unwrap();
  assert_eq!(rt, store);
  assert_eq!(rt.roles(&root_id), Some(KeyRoles::ROOT));
  assert_eq!(rt.roles(&wasm_id), Some(KeyRoles::WASM_PLUGIN));

  // Length-mismatched role vectors (too few and too many) rejected.
  let short_roles = encode_postcard(&(vec![root_kp.public_key().clone()], Vec::<Blake3Hash>::new(), vec![(None::<u64>, None::<u64>)], 0u64, Vec::<u8>::new())).unwrap();
  assert!(matches!(TrustStore::from_postcard(&short_roles), Err(IntegrityError::Serialization(_))));
  let long_roles =
    encode_postcard(&(vec![root_kp.public_key().clone()], Vec::<Blake3Hash>::new(), vec![(None::<u64>, None::<u64>)], 0u64, vec![KeyRoles::ROOT.bits(), KeyRoles::CHECKPOINT.bits()])).unwrap();
  assert!(matches!(TrustStore::from_postcard(&long_roles), Err(IntegrityError::Serialization(_))));

  // Unknown role bits and empty KeyRoles::NONE (0x00) rejected on wire decode.
  let unknown_bits = encode_postcard(&(vec![root_kp.public_key().clone()], Vec::<Blake3Hash>::new(), vec![(None::<u64>, None::<u64>)], 0u64, vec![0x08u8])).unwrap();
  assert!(matches!(TrustStore::from_postcard(&unknown_bits), Err(IntegrityError::Serialization(_))));
  let empty_bits = encode_postcard(&(vec![root_kp.public_key().clone()], Vec::<Blake3Hash>::new(), vec![(None::<u64>, None::<u64>)], 0u64, vec![0x00u8])).unwrap();
  assert!(matches!(TrustStore::from_postcard(&empty_bits), Err(IntegrityError::Serialization(_))));

  // Legacy 2-tuple, 3-tuple, and 4-tuple wire formats are rejected; single postcard key and raw key decode as OPERATIONAL (never ROOT).
  let legacy_2 = encode_postcard(&(vec![root_kp.public_key().clone()], Vec::<Blake3Hash>::new())).unwrap();
  let legacy_3 = encode_postcard(&(vec![root_kp.public_key().clone()], Vec::<Blake3Hash>::new(), vec![(Some(10u64), Some(20u64))])).unwrap();
  let legacy_4 = encode_postcard(&(vec![root_kp.public_key().clone()], Vec::<Blake3Hash>::new(), vec![(Some(10u64), Some(20u64))], 7u64)).unwrap();
  for legacy in [legacy_2.as_slice(), legacy_3.as_slice(), legacy_4.as_slice()] {
    assert!(matches!(TrustStore::from_postcard(legacy), Err(IntegrityError::Serialization(_))));
  }
  let single_pk = encode_postcard(root_kp.public_key()).unwrap();
  for single in [single_pk.as_slice(), root_kp.public_key().as_bytes()] {
    let decoded = TrustStore::from_postcard(single).unwrap();
    assert_eq!(decoded.roles(&root_id), Some(KeyRoles::OPERATIONAL));
    assert!(!decoded.roles(&root_id).unwrap().contains(KeyRoles::ROOT));
  }

  // 4. TrustStore::digest changes whenever any key's KeyRoles changes (binding roles in SignedTrustStoreUpdate).
  let mut s_wasm = TrustStore::new();
  s_wasm.insert_with_roles(wasm_kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
  let mut s_all = TrustStore::new();
  s_all.insert_with_roles(wasm_kp.public_key().clone(), KeyRoles::ALL).unwrap();
  assert_ne!(s_wasm.digest(b"dom"), s_all.digest(b"dom"));

  // 5. upsert_entry and try_extend_from intersect roles without privilege escalation and reject disjoint intersections.
  let mut base = TrustStore::new();
  base.insert_with_window_and_roles(root_kp.public_key().clone(), Some(100), Some(1_000), KeyRoles::OPERATIONAL).unwrap();
  base.insert_with_roles(cp_kp.public_key().clone(), KeyRoles::ALL).unwrap();

  // Re-inserting with ROOT intersects OPERATIONAL & ROOT => NONE => rejected with InvalidKey without mutating entry.
  assert!(matches!(base.insert_with_window_and_roles(root_kp.public_key().clone(), Some(200), Some(500), KeyRoles::ROOT), Err(IntegrityError::InvalidKey(_))));
  assert_eq!(base.roles(&root_id), Some(KeyRoles::OPERATIONAL));
  assert_eq!(base.validity_window(&root_id), Some((Some(100), Some(1_000))));

  // Extending with a disjoint-role key fails atomically without adding unrelated keys.
  let mut disjoint_incoming = TrustStore::new();
  disjoint_incoming.insert_with_roles(root_kp.public_key().clone(), KeyRoles::ROOT).unwrap();
  disjoint_incoming.insert_with_roles(none_kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
  assert!(matches!(base.try_extend_from(disjoint_incoming), Err(IntegrityError::InvalidKey(_))));
  assert_eq!(base.roles(&root_id), Some(KeyRoles::OPERATIONAL));
  assert!(!base.contains(&none_id));

  let mut incoming = TrustStore::new();
  incoming.insert_with_roles(cp_kp.public_key().clone(), KeyRoles::OPERATIONAL).unwrap();
  incoming.insert_with_roles(wasm_kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
  base.try_extend_from(incoming).unwrap();
  assert_eq!(base.roles(&cp_id), Some(KeyRoles::OPERATIONAL));
  assert_eq!(base.roles(&wasm_id), Some(KeyRoles::WASM_PLUGIN));

  // Merging a ROOT-granting bundle into an OPERATIONAL bundle can never escalate to ROOT.
  let mut op_bundle = TrustStore::new();
  op_bundle.insert_with_roles(wasm_kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
  let mut root_bundle = TrustStore::new();
  root_bundle.insert_with_roles(wasm_kp.public_key().clone(), KeyRoles::ALL).unwrap();
  op_bundle.try_extend_from(root_bundle).unwrap();
  assert_eq!(op_bundle.roles(&wasm_id), Some(KeyRoles::WASM_PLUGIN));
}

#[cfg(all(feature = "ledger", feature = "pqc"))]
#[test]
fn ledger_checkpoint_sign_verify_trust_store_and_tamper() {
  let kp = MlDsa65Keypair::from_seed(&[9; 32]);
  let mut ledger = IntegrityLedger::new();
  ledger.append("boot", blake3_hash(b"v1")).unwrap();
  let cp = ledger.sign_checkpoint_deterministic(kp.secret_key()).unwrap();
  let wire = cp.to_postcard().unwrap();
  let rt = LedgerCheckpoint::from_postcard(&wire).unwrap();
  assert_eq!(rt, cp);
  let pk_policy = VerifyPolicy::with_public_key(kp.public_key());
  assert!(ledger.verify_checkpoint(&rt, &pk_policy).is_ok());

  let mut store = TrustStore::new();
  // Untrusted key rejected before trusting.
  assert!(matches!(rt.verify(&VerifyPolicy::with_trust_store(&store).at(150)), Err(IntegrityError::UntrustedKey(_))));
  assert!(matches!(ledger.verify_checkpoint(&rt, &VerifyPolicy::with_trust_store(&store).at(150)), Err(IntegrityError::UntrustedKey(_))));

  store.insert_with_window(kp.public_key().clone(), Some(100), Some(200)).unwrap();
  // Boundary and interior timestamps: not-yet-valid, valid [100, 200], expired.
  assert!(matches!(rt.verify(&VerifyPolicy::with_trust_store(&store).at(99)), Err(IntegrityError::NotYetValid { not_before: 100, now: 99, .. })));
  assert!(matches!(ledger.verify_checkpoint(&rt, &VerifyPolicy::with_trust_store(&store).at(99)), Err(IntegrityError::NotYetValid { not_before: 100, now: 99, .. })));
  for valid_ts in [100, 150, 200] {
    let pol = VerifyPolicy::with_trust_store(&store).at(valid_ts);
    assert!(rt.verify(&pol).is_ok());
    assert!(ledger.verify_checkpoint(&rt, &pol).is_ok());
  }
  assert!(matches!(rt.verify(&VerifyPolicy::with_trust_store(&store).at(201)), Err(IntegrityError::Expired { expires_at: 200, now: 201, .. })));
  assert!(matches!(ledger.verify_checkpoint(&rt, &VerifyPolicy::with_trust_store(&store).at(201)), Err(IntegrityError::Expired { expires_at: 200, now: 201, .. })));

  // Non-_at trust-store policies enforce real-clock expiration on native targets and fail closed on wasm32.
  let store_pol = VerifyPolicy::with_trust_store(&store);
  #[cfg(not(target_arch = "wasm32"))]
  {
    assert!(matches!(rt.verify(&store_pol), Err(IntegrityError::Expired { expires_at: 200, .. })));
    assert!(matches!(ledger.verify_checkpoint(&rt, &store_pol), Err(IntegrityError::Expired { expires_at: 200, .. })));
    assert!(matches!(ledger.verify_extends_checkpoint(&rt, &store_pol), Err(IntegrityError::Expired { expires_at: 200, .. })));
    assert!(matches!(ledger.verify_checkpoint_continuity(&rt, &rt, &store_pol), Err(IntegrityError::Expired { expires_at: 200, .. })));
    let unbounded = TrustStore::new().with_key(kp.public_key().clone());
    let unbounded_pol = VerifyPolicy::with_trust_store(&unbounded);
    assert!(rt.verify(&unbounded_pol).is_ok());
    assert!(ledger.verify_checkpoint(&rt, &unbounded_pol).is_ok());
  }
  #[cfg(target_arch = "wasm32")]
  {
    assert!(matches!(rt.verify(&store_pol), Err(IntegrityError::ClockUnavailable(_))));
    assert!(matches!(ledger.verify_checkpoint(&rt, &store_pol), Err(IntegrityError::ClockUnavailable(_))));
    assert!(matches!(ledger.verify_extends_checkpoint(&rt, &store_pol), Err(IntegrityError::ClockUnavailable(_))));
    assert!(matches!(ledger.verify_checkpoint_continuity(&rt, &rt, &store_pol), Err(IntegrityError::ClockUnavailable(_))));
  }

  // Revoking key rejects both signature and checkpoint verification.
  store.revoke(kp.public_key().key_id());
  let rev_pol = VerifyPolicy::with_trust_store(&store).at(150);
  assert!(matches!(rt.verify(&rev_pol), Err(IntegrityError::RevokedKey(_))));
  assert!(matches!(ledger.verify_checkpoint(&rt, &rev_pol), Err(IntegrityError::RevokedKey(_))));

  // Appending to ledger invalidates checkpoint count match.
  ledger.append("next", blake3_hash(b"v2")).unwrap();
  assert!(matches!(ledger.verify_checkpoint(&rt, &pk_policy), Err(IntegrityError::SequenceMismatch { .. })));

  // Verify fixed-buffer signing_payload_with_merkle_root matches streaming Blake3Hasher byte-for-byte.
  assert_eq!(cp.origin, cordis_integrity::DEFAULT_LEDGER_ORIGIN);
  let mut h = cordis_integrity::Blake3Hasher::new();
  h.update(b"cordis:integrity:ledger-checkpoint:v1\0")
    .update(&cp.version.to_le_bytes())
    .update(&cp.entry_count.to_le_bytes())
    .update(cp.head_hash.as_bytes())
    .update(cp.merkle_root.as_bytes())
    .update(cp.key_id.as_bytes())
    .update_len_prefixed(cp.origin.as_bytes());
  assert_eq!(LedgerCheckpoint::signing_payload_with_merkle_root(cp.version, &cp.origin, cp.entry_count, &cp.head_hash, &cp.merkle_root, &cp.key_id), h.finalize());
}

#[cfg(all(feature = "ledger", feature = "pqc"))]
#[test]
fn ledger_checkpoint_explicit_origin_prevents_cross_log_replay() {
  let kp = MlDsa65Keypair::from_seed(&[51; 32]);
  let mut store = TrustStore::new();
  store.insert_with_window(kp.public_key().clone(), Some(100), Some(200)).unwrap();

  // Two independent logs with identical entries and identical signing key, distinguished only by origin.
  let mut ledger = IntegrityLedger::new();
  ledger.append("boot", blake3_hash(b"v1")).unwrap();
  let cp_a1 = ledger.sign_checkpoint_for_origin_deterministic(kp.secret_key(), "prod/audit-log-a").unwrap();
  let cp_b1 = ledger.sign_checkpoint_for_origin_deterministic(kp.secret_key(), "prod/audit-log-b").unwrap();
  assert_eq!(cp_a1.origin, "prod/audit-log-a");
  assert_ne!(cp_a1.signature, cp_b1.signature);

  // Postcard and JSON round-trips preserve origin.
  let rt_a1 = LedgerCheckpoint::from_postcard(&cp_a1.to_postcard().unwrap()).unwrap();
  assert_eq!(rt_a1, cp_a1);
  let json_rt: LedgerCheckpoint = serde_json::from_str(&serde_json::to_string(&cp_a1).unwrap()).unwrap();
  assert_eq!(json_rt, cp_a1);

  let pk_a = VerifyPolicy::with_public_key(kp.public_key()).with_origin("prod/audit-log-a");
  let pk_b = VerifyPolicy::with_public_key(kp.public_key()).with_origin("prod/audit-log-b");
  let ts_a = VerifyPolicy::with_trust_store(&store).with_origin("prod/audit-log-a").at(150);
  let ts_b = VerifyPolicy::with_trust_store(&store).with_origin("prod/audit-log-b").at(150);

  // Valid verification against matching origin succeeds.
  assert!(rt_a1.verify(&pk_a).is_ok());
  assert!(rt_a1.verify(&ts_a).is_ok());
  assert!(ledger.verify_checkpoint(&rt_a1, &pk_a).is_ok());
  assert!(ledger.verify_checkpoint(&rt_a1, &ts_a).is_ok());

  // Cross-origin replay rejected across all verification entry points (including default origin).
  assert!(matches!(rt_a1.verify(&pk_b), Err(IntegrityError::OriginMismatch { .. })));
  assert!(matches!(rt_a1.verify(&ts_b), Err(IntegrityError::OriginMismatch { .. })));
  assert!(matches!(ledger.verify_checkpoint(&rt_a1, &pk_b), Err(IntegrityError::OriginMismatch { .. })));
  assert!(matches!(ledger.verify_checkpoint(&rt_a1, &ts_b), Err(IntegrityError::OriginMismatch { .. })));
  assert!(
    matches!(ledger.verify_checkpoint(&rt_a1, &VerifyPolicy::with_public_key(kp.public_key())), Err(IntegrityError::OriginMismatch { expected, actual }) if expected == DEFAULT_LEDGER_ORIGIN && actual == "prod/audit-log-a")
  );

  // Mutating origin in-memory invalidates the ML-DSA-65 signature (proving cryptographic binding).
  let mut forged_origin = rt_a1.clone();
  forged_origin.origin = "prod/audit-log-b".into();
  assert!(matches!(forged_origin.verify(&pk_b), Err(IntegrityError::VerificationFailed)));
  assert!(matches!(ledger.verify_checkpoint(&forged_origin, &pk_b), Err(IntegrityError::VerificationFailed)));

  // Extension and continuity checks enforce matching origin and reject mixed-origin pairs.
  ledger.append("step", blake3_hash(b"v2")).unwrap();
  let cp_a2 = ledger.sign_checkpoint_for_origin_deterministic(kp.secret_key(), "prod/audit-log-a").unwrap();
  let cp_b2 = ledger.sign_checkpoint_for_origin_deterministic(kp.secret_key(), "prod/audit-log-b").unwrap();
  assert!(ledger.verify_extends_checkpoint(&cp_a1, &pk_a).is_ok());
  assert!(ledger.verify_extends_checkpoint(&cp_a1, &ts_a).is_ok());
  assert!(matches!(ledger.verify_extends_checkpoint(&cp_a1, &pk_b), Err(IntegrityError::OriginMismatch { .. })));
  assert!(ledger.verify_checkpoint_continuity(&cp_a1, &cp_a2, &pk_a).is_ok());
  assert!(ledger.verify_checkpoint_continuity(&cp_a1, &cp_a2, &ts_a).is_ok());
  assert!(matches!(ledger.verify_checkpoint_continuity(&cp_a1, &cp_b2, &pk_a), Err(IntegrityError::OriginMismatch { .. })));
  assert!(matches!(ledger.verify_checkpoint_continuity(&cp_b1, &cp_a2, &ts_a), Err(IntegrityError::OriginMismatch { .. })));

  // Empty and oversized origins rejected fail-closed on sign and postcard decode.
  assert!(matches!(ledger.sign_checkpoint_for_origin_deterministic(kp.secret_key(), ""), Err(IntegrityError::Serialization(_))));
  let too_long = "o".repeat(MAX_LEDGER_ORIGIN_BYTES + 1);
  assert!(matches!(
    ledger.sign_checkpoint_for_origin_deterministic(kp.secret_key(), &too_long),
    Err(IntegrityError::LimitExceeded { kind: "ledger checkpoint origin bytes", limit: MAX_LEDGER_ORIGIN_BYTES, .. })
  ));
  let oversized_wire = encode_postcard(&(cp_a1.version, cp_a1.key_id, (too_long.as_str(), cp_a1.entry_count, cp_a1.head_hash), &cp_a1.signature)).unwrap();
  assert!(matches!(LedgerCheckpoint::from_postcard(&oversized_wire), Err(IntegrityError::LimitExceeded { kind: "ledger checkpoint origin bytes", limit: MAX_LEDGER_ORIGIN_BYTES, .. })));
  let empty_wire = encode_postcard(&(cp_a1.version, cp_a1.key_id, ("", cp_a1.entry_count, cp_a1.head_hash), &cp_a1.signature)).unwrap();
  assert!(matches!(LedgerCheckpoint::from_postcard(&empty_wire), Err(IntegrityError::Serialization(_))));

  // Verify streaming fallback (> MAX_LEDGER_ORIGIN_BYTES) in signing_payload_with_merkle_root matches Blake3Hasher.
  let mut h = cordis_integrity::Blake3Hasher::new();
  h.update(b"cordis:integrity:ledger-checkpoint:v1\0")
    .update(&cp_a1.version.to_le_bytes())
    .update(&cp_a1.entry_count.to_le_bytes())
    .update(cp_a1.head_hash.as_bytes())
    .update(cp_a1.merkle_root.as_bytes())
    .update(cp_a1.key_id.as_bytes())
    .update_len_prefixed(too_long.as_bytes());
  assert_eq!(LedgerCheckpoint::signing_payload_with_merkle_root(cp_a1.version, &too_long, cp_a1.entry_count, &cp_a1.head_hash, &cp_a1.merkle_root, &cp_a1.key_id), h.finalize());
}

#[cfg(all(feature = "ledger", feature = "pqc"))]
#[test]
fn ledger_checkpoint_continuity_verifies_extensions_key_rotation_and_rejects_rollback_truncation_fork() {
  let kp1 = MlDsa65Keypair::from_seed(&[31; 32]);
  let kp2 = MlDsa65Keypair::from_seed(&[32; 32]);
  let pk1_pol = VerifyPolicy::with_public_key(kp1.public_key());
  let pk2_pol = VerifyPolicy::with_public_key(kp2.public_key());

  let mut ledger = IntegrityLedger::with_max_entries(4);
  let cp0 = ledger.sign_checkpoint_deterministic(kp1.secret_key()).unwrap();
  ledger.append("e0", blake3_hash(b"0")).unwrap();
  ledger.append("e1", blake3_hash(b"1")).unwrap();
  let cp2 = ledger.sign_checkpoint_deterministic(kp1.secret_key()).unwrap();

  // Valid extension from cp0 -> cp2 and zero-growth cp2 -> cp2.
  assert!(ledger.verify_extends_checkpoint(&cp0, &pk1_pol).is_ok());
  assert!(ledger.verify_checkpoint_continuity(&cp0, &cp2, &pk1_pol).is_ok());
  assert!(ledger.verify_checkpoint_continuity(&cp2, &cp2, &pk1_pol).is_ok());

  // Append more entries and rotate signing key to kp2 for newer checkpoint.
  ledger.append("e2", blake3_hash(b"2")).unwrap();
  ledger.append("e3", blake3_hash(b"3")).unwrap();
  let cp4 = ledger.sign_checkpoint_deterministic(kp2.secret_key()).unwrap();

  let mut store = TrustStore::new();
  store.insert_with_window(kp1.public_key().clone(), Some(100), Some(200)).unwrap();
  store.insert_with_window(kp2.public_key().clone(), Some(150), Some(300)).unwrap();

  let pol_175 = VerifyPolicy::with_trust_store(&store).at(175);
  // Key rotation + validity windows enforced.
  assert!(ledger.verify_extends_checkpoint(&cp2, &pol_175).is_ok());
  assert!(ledger.verify_checkpoint_continuity(&cp2, &cp4, &pol_175).is_ok());
  assert!(matches!(ledger.verify_checkpoint_continuity(&cp2, &cp4, &VerifyPolicy::with_trust_store(&store).at(120)), Err(IntegrityError::NotYetValid { .. })));
  assert!(matches!(ledger.verify_checkpoint_continuity(&cp2, &cp4, &VerifyPolicy::with_trust_store(&store).at(250)), Err(IntegrityError::Expired { .. })));

  // Rollback: newer checkpoint has smaller entry_count than earlier.
  assert!(matches!(ledger.verify_checkpoint_continuity(&cp4, &cp2, &pol_175), Err(IntegrityError::SequenceMismatch { expected: 4, actual: 2, .. })));

  // Tail truncation: ledger shorter than newer checkpoint.
  let mut short_ledger = IntegrityLedger::new();
  short_ledger.append("e0", blake3_hash(b"0")).unwrap();
  short_ledger.append("e1", blake3_hash(b"1")).unwrap();
  assert!(matches!(short_ledger.verify_checkpoint_continuity(&cp2, &cp4, &pol_175), Err(IntegrityError::SequenceMismatch { expected: 4, actual: 2, .. })));
  assert!(matches!(short_ledger.verify_extends_checkpoint(&cp4, &pk2_pol), Err(IntegrityError::SequenceMismatch { expected: 4, actual: 2, .. })));

  // Front truncation via eviction: cp2 sits right at evicted_count==2 (still valid), then evicting one more breaks continuity.
  ledger.append("e4", blake3_hash(b"4")).unwrap();
  ledger.append("e5", blake3_hash(b"5")).unwrap();
  assert_eq!(ledger.evicted_count(), 2);
  let cp6 = ledger.sign_checkpoint_deterministic(kp2.secret_key()).unwrap();
  assert!(ledger.verify_checkpoint_continuity(&cp2, &cp6, &pol_175).is_ok());
  // cp0 (count 0 < evicted_count 2) is now truncated.
  assert!(matches!(ledger.verify_checkpoint_continuity(&cp0, &cp6, &pol_175), Err(IntegrityError::SequenceMismatch { expected: 0, actual: 2, .. })));

  ledger.append("e6", blake3_hash(b"6")).unwrap();
  assert_eq!(ledger.evicted_count(), 3);
  let cp7 = ledger.sign_checkpoint_deterministic(kp2.secret_key()).unwrap();
  assert!(matches!(ledger.verify_checkpoint_continuity(&cp2, &cp7, &pol_175), Err(IntegrityError::SequenceMismatch { expected: 2, actual: 3, .. })));

  // Fork detection: diverging ledger history at same or greater height.
  let mut forked = IntegrityLedger::new();
  forked.append("e0", blake3_hash(b"0")).unwrap();
  forked.append("e1-diverged", blake3_hash(b"1")).unwrap();
  let cp2_fork = forked.sign_checkpoint_deterministic(kp1.secret_key()).unwrap();
  forked.append("e2", blake3_hash(b"2")).unwrap();
  forked.append("e3", blake3_hash(b"3")).unwrap();
  let cp4_fork = forked.sign_checkpoint_deterministic(kp2.secret_key()).unwrap();

  assert!(matches!(forked.verify_extends_checkpoint(&cp2, &pk1_pol), Err(IntegrityError::DigestMismatch { .. })));
  assert!(matches!(forked.verify_checkpoint_continuity(&cp2, &cp2_fork, &pk1_pol), Err(IntegrityError::DigestMismatch { .. })));
  assert!(matches!(forked.verify_checkpoint_continuity(&cp2, &cp4_fork, &pol_175), Err(IntegrityError::DigestMismatch { .. })));

  // Forged signature on newer checkpoint rejected.
  let mut bad_cp4 = cp4_fork.clone();
  let mut bad_sig = *bad_cp4.signature.as_bytes();
  bad_sig[0] ^= 0xFF;
  bad_cp4.signature = MlDsa65Signature::from_bytes(bad_sig);
  assert!(matches!(forked.verify_checkpoint_continuity(&cp2_fork, &bad_cp4, &pol_175), Err(IntegrityError::VerificationFailed)));

  // Revoked signer rejected.
  store.revoke(kp1.public_key().key_id());
  assert!(matches!(forked.verify_checkpoint_continuity(&cp2_fork, &cp4_fork, &VerifyPolicy::with_trust_store(&store).at(175)), Err(IntegrityError::RevokedKey(_))));
}

#[cfg(all(feature = "ledger", feature = "pqc"))]
#[test]
fn ledger_checkpoint_enforces_checkpoint_key_role() {
  let cp_kp = MlDsa65Keypair::from_seed(&[111; 32]);
  let root_kp = MlDsa65Keypair::from_seed(&[112; 32]);
  let wasm_kp = MlDsa65Keypair::from_seed(&[113; 32]);
  let cp_id = cp_kp.public_key().key_id();
  let root_id = root_kp.public_key().key_id();
  let wasm_id = wasm_kp.public_key().key_id();

  let mut store = TrustStore::new();
  store.insert_with_roles(cp_kp.public_key().clone(), KeyRoles::CHECKPOINT).unwrap();
  store.insert_with_roles(root_kp.public_key().clone(), KeyRoles::ROOT).unwrap();
  store.insert_with_roles(wasm_kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();

  let mut ledger = IntegrityLedger::new();
  ledger.append("e0", blake3_hash(b"0")).unwrap();
  let cp_ok_1 = ledger.sign_checkpoint_deterministic(cp_kp.secret_key()).unwrap();
  let cp_root = ledger.sign_checkpoint_deterministic(root_kp.secret_key()).unwrap();
  let cp_wasm = ledger.sign_checkpoint_deterministic(wasm_kp.secret_key()).unwrap();

  ledger.append("e1", blake3_hash(b"1")).unwrap();
  let cp_ok_2 = ledger.sign_checkpoint_deterministic(cp_kp.secret_key()).unwrap();
  let cp_root_2 = ledger.sign_checkpoint_deterministic(root_kp.secret_key()).unwrap();
  let cp_wasm_2 = ledger.sign_checkpoint_deterministic(wasm_kp.secret_key()).unwrap();

  let pol = VerifyPolicy::with_trust_store(&store).at(100);
  // CHECKPOINT key succeeds across all trust-store verifiers.
  assert!(cp_ok_2.verify(&pol).is_ok());
  assert!(ledger.verify_checkpoint(&cp_ok_2, &pol).is_ok());
  assert!(ledger.verify_extends_checkpoint(&cp_ok_1, &pol).is_ok());
  assert!(ledger.verify_checkpoint_continuity(&cp_ok_1, &cp_ok_2, &pol).is_ok());

  // ROOT-only and WASM_PLUGIN-only keys are rejected with UnauthorizedRole across all verifiers.
  for (cp_early, cp_late, id, actual) in [(&cp_root, &cp_root_2, root_id, KeyRoles::ROOT), (&cp_wasm, &cp_wasm_2, wasm_id, KeyRoles::WASM_PLUGIN)] {
    let expected = Err(IntegrityError::UnauthorizedRole { key_id: id, required: KeyRoles::CHECKPOINT, actual });
    assert_eq!(cp_late.verify(&pol), expected);
    assert_eq!(ledger.verify_checkpoint(cp_late, &pol), expected);
    assert_eq!(ledger.verify_extends_checkpoint(cp_early, &pol), expected);
    assert_eq!(ledger.verify_checkpoint_continuity(cp_early, &cp_ok_2, &pol), expected);
    assert_eq!(ledger.verify_checkpoint_continuity(&cp_ok_1, cp_late, &pol), expected);
  }
  assert_eq!(store.roles(&cp_id), Some(KeyRoles::CHECKPOINT));
}

#[cfg(feature = "ledger")]
#[test]
fn ledger_rejects_overlong_non_canonical_varints() {
  // 1. Overlong evicted_count ([0x80, 0x00] for 0) on an otherwise valid empty ledger.
  let mut overlong_evicted = vec![0x80, 0x00];
  overlong_evicted.extend_from_slice(Blake3Hash::ZERO.as_bytes());
  overlong_evicted.push(0x00); // evicted_peaks len = 0
  overlong_evicted.push(0x00); // count = 0
  assert!(matches!(IntegrityLedger::from_postcard_verified(&overlong_evicted), Err(IntegrityError::Serialization(_))));

  // 2. Overlong entry count ([0x80, 0x00] for 0) on an otherwise valid empty ledger.
  let mut overlong_count = vec![0x00];
  overlong_count.extend_from_slice(Blake3Hash::ZERO.as_bytes());
  overlong_count.push(0x00); // evicted_peaks len = 0
  overlong_count.extend_from_slice(&[0x80, 0x00]); // count = 0 (overlong)
  assert!(matches!(IntegrityLedger::from_postcard_verified(&overlong_count), Err(IntegrityError::Serialization(_))));

  // Build a valid single-entry ledger to splice overlong entry varints.
  let mut ledger = IntegrityLedger::new();
  let entry = ledger.append("k", blake3_hash(b"payload")).unwrap().clone();
  assert!(IntegrityLedger::from_postcard_verified(&ledger.to_postcard().unwrap()).is_ok());

  // 3. Overlong entry seq ([0x80, 0x00] for 0).
  let mut overlong_seq = vec![0x00];
  overlong_seq.extend_from_slice(Blake3Hash::ZERO.as_bytes());
  overlong_seq.push(0x00); // evicted_peaks len = 0
  overlong_seq.push(0x01); // count = 1
  overlong_seq.extend_from_slice(&[0x80, 0x00]); // seq = 0 (overlong)
  overlong_seq.extend_from_slice(entry.prev_hash.as_bytes());
  overlong_seq.extend_from_slice(entry.payload_hash.as_bytes());
  overlong_seq.push(0x01); // kind len = 1
  overlong_seq.push(b'k');
  overlong_seq.extend_from_slice(entry.entry_hash.as_bytes());
  assert!(matches!(IntegrityLedger::from_postcard_verified(&overlong_seq), Err(IntegrityError::Serialization(_))));

  // 4. Overlong entry kind length ([0x81, 0x00] for 1).
  let mut overlong_kind_len = vec![0x00];
  overlong_kind_len.extend_from_slice(Blake3Hash::ZERO.as_bytes());
  overlong_kind_len.push(0x00); // evicted_peaks len = 0
  overlong_kind_len.push(0x01); // count = 1
  overlong_kind_len.push(0x00); // seq = 0
  overlong_kind_len.extend_from_slice(entry.prev_hash.as_bytes());
  overlong_kind_len.extend_from_slice(entry.payload_hash.as_bytes());
  overlong_kind_len.extend_from_slice(&[0x81, 0x00]); // kind len = 1 (overlong)
  overlong_kind_len.push(b'k');
  overlong_kind_len.extend_from_slice(entry.entry_hash.as_bytes());
  assert!(matches!(IntegrityLedger::from_postcard_verified(&overlong_kind_len), Err(IntegrityError::Serialization(_))));
}

#[cfg(feature = "ledger")]
#[test]
fn ledger_evicted_u64_max_with_entries_returns_sequence_mismatch_without_overflow() {
  let mut sample = IntegrityLedger::new();
  let mut entry = sample.append("a", blake3_hash(b"1")).unwrap().clone();
  entry.seq = u64::MAX;

  // 1. Wire with evicted_count == u64::MAX and 1 entry fails with SequenceMismatch.
  let wire = encode_postcard(&(u64::MAX, blake3_hash(b"anchor"), vec![Blake3Hash::ZERO; 64], vec![entry.clone()])).unwrap();
  assert!(matches!(IntegrityLedger::from_postcard_verified(&wire), Err(IntegrityError::SequenceMismatch { index: 1, expected: u64::MAX, actual: u64::MAX })));

  // 2. Wire with evicted_count == u64::MAX and large declared count (no entry bytes) fails immediately at anchor check without allocating entries.
  let mut header_only = encode_postcard(&u64::MAX).unwrap();
  header_only.extend_from_slice(blake3_hash(b"anchor").as_bytes());
  header_only.extend_from_slice(&encode_postcard(&vec![Blake3Hash::ZERO; 64]).unwrap());
  header_only.extend_from_slice(&encode_postcard(&(DEFAULT_LEDGER_MAX_ENTRIES as u64)).unwrap());
  assert!(matches!(IntegrityLedger::from_postcard_verified(&header_only), Err(IntegrityError::SequenceMismatch { expected: u64::MAX, actual: u64::MAX, .. })));

  // 3. Direct IntegrityLedger::verify on unverified JSON-deserialized ledger with evicted_count == u64::MAX fails cleanly without wrapping/panicking.
  let json = serde_json::to_string(&(u64::MAX, blake3_hash(b"anchor"), vec![Blake3Hash::ZERO; 64], vec![entry])).unwrap();
  let deserialized: IntegrityLedger = serde_json::from_str(&json).unwrap();
  assert!(matches!(deserialized.verify(), Err(IntegrityError::SequenceMismatch { index: 1, expected: u64::MAX, actual: u64::MAX })));
}

#[cfg(feature = "ledger")]
#[test]
fn ledger_corrupt_first_entry_or_anchor_with_large_count_fails_fast_without_allocating() {
  // 1. Corrupt first entry with declared count == DEFAULT_LEDGER_MAX_ENTRIES and NO remaining 65,535 entries.
  // Streaming verification must fail on entry 0 with EntryHashMismatch rather than reading/allocating the remaining entries (which would hit EOF/Serialization).
  let mut ledger = IntegrityLedger::new();
  let mut corrupt = ledger.append("e0", blake3_hash(b"0")).unwrap().clone();
  corrupt.entry_hash = blake3_hash(b"corrupt-hash");

  let mut wire = vec![0x00]; // evicted_count = 0
  wire.extend_from_slice(Blake3Hash::ZERO.as_bytes());
  wire.push(0x00); // evicted_peaks len = 0
  wire.extend_from_slice(&encode_postcard(&(DEFAULT_LEDGER_MAX_ENTRIES as u64)).unwrap());
  wire.extend_from_slice(&encode_postcard(&corrupt).unwrap());
  assert!(matches!(IntegrityLedger::from_postcard_verified(&wire), Err(IntegrityError::EntryHashMismatch { index: 0, .. })));

  // 2. Invalid anchor (evicted_count == 0 with non-zero anchor) and declared count == DEFAULT_LEDGER_MAX_ENTRIES with NO entry bytes at all.
  let mut bad_anchor_wire = vec![0x00];
  bad_anchor_wire.extend_from_slice(blake3_hash(b"non-zero-anchor").as_bytes());
  bad_anchor_wire.push(0x00); // evicted_peaks len = 0
  bad_anchor_wire.extend_from_slice(&encode_postcard(&(DEFAULT_LEDGER_MAX_ENTRIES as u64)).unwrap());
  assert!(matches!(IntegrityLedger::from_postcard_verified(&bad_anchor_wire), Err(IntegrityError::BrokenLink { index: 0, .. })));
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_from_postcard_handles_4096_shared_prefix_revocations_cleanly() {
  let count = TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED;
  let shared_prefix = [0xAAu8; 8];
  let mut store = TrustStore::new();
  let mut hashes = Vec::with_capacity(count);
  for i in 0..count {
    let mut raw = [0u8; 32];
    raw[..8].copy_from_slice(&shared_prefix);
    raw[8..16].copy_from_slice(&(i as u64).to_le_bytes());
    let h = Blake3Hash::from_bytes(raw);
    assert!(store.revoke(h));
    hashes.push(h);
  }
  assert_eq!(store.revoked_len(), count);

  let wire = store.to_postcard().unwrap();
  let rt = TrustStore::from_postcard(&wire).unwrap();
  assert_eq!(rt.revoked_len(), count);
  assert_eq!(rt, store);
  assert_eq!(rt.digest(b"prefix-dos-test"), store.digest(b"prefix-dos-test"));
  assert_eq!(rt.to_postcard().unwrap(), wire);

  for h in &hashes {
    assert!(rt.is_revoked(h));
  }
  let mut unrevoked = [0u8; 32];
  unrevoked[..8].copy_from_slice(&shared_prefix);
  unrevoked[8..16].copy_from_slice(&(count as u64).to_le_bytes());
  assert!(!rt.is_revoked(&Blake3Hash::from_bytes(unrevoked)));
}

#[cfg(feature = "pqc")]
#[test]
fn ml_kem_768_round_trip_domain_separated_session_key_and_tamper() {
  // 1. Deterministic keygen from (d, z) seeds and deterministic encapsulation/decapsulation.
  let d = [0x42u8; ML_KEM_768_SEED_LEN];
  let z = [0x24u8; ML_KEM_768_SEED_LEN];
  let kp_a = MlKem768Keypair::from_seed(&d, &z);
  let kp_b = MlKem768Keypair::from_seed(&d, &z);
  assert_eq!(kp_a.public_key(), kp_b.public_key());
  assert_eq!(kp_a.public_key().as_bytes().len(), ML_KEM_768_PUBLIC_KEY_LEN);
  let sk_bytes = kp_a.secret_key().try_to_bytes().unwrap();
  assert_eq!(sk_bytes.len(), ML_KEM_768_SECRET_KEY_LEN);
  let sk_rt = MlKem768SecretKey::try_from_slice(&sk_bytes[..]).unwrap();
  assert_eq!(sk_rt.public_key_ref(), kp_a.public_key());

  let (ct, session_enc) = kp_a.public_key().encapsulate_from_seed(&[0x19u8; ML_KEM_768_SEED_LEN]);
  assert_eq!(ct.as_bytes().len(), ML_KEM_768_CIPHERTEXT_LEN);
  assert_eq!(session_enc.as_bytes().len(), ML_KEM_768_SESSION_KEY_LEN);
  let session_dec = kp_a.decapsulate(&ct).unwrap();
  assert_eq!(session_enc, session_dec);
  assert_eq!(sk_rt.decapsulate(&ct).unwrap(), session_enc);

  // 2. Keyed BLAKE3 MAC tag verification under derived session key.
  let tag = session_enc.tag(b"frame-payload");
  assert!(session_dec.verify_tag(b"frame-payload", &tag));
  assert!(!session_dec.verify_tag(b"frame-tampered", &tag));

  // 3. Tampered ciphertext yields implicit-rejection session key that differs and fails tag verification.
  let mut bad_ct_bytes = *ct.as_bytes();
  bad_ct_bytes[0] ^= 0x01;
  let bad_ct = MlKem768Ciphertext::from_bytes(bad_ct_bytes);
  let bad_session = kp_a.decapsulate(&bad_ct).unwrap();
  assert_ne!(bad_session, session_enc);
  assert!(!bad_session.verify_tag(b"frame-payload", &tag));

  // 4. Random keygen + encapsulation on non-wasm32 targets.
  #[cfg(not(target_arch = "wasm32"))]
  {
    let rand_kp = MlKem768Keypair::generate().unwrap();
    let (rand_ct, rand_enc) = rand_kp.public_key().encapsulate().unwrap();
    let rand_dec = rand_kp.decapsulate(&rand_ct).unwrap();
    assert_eq!(rand_enc, rand_dec);
  }

  // 5. Postcard / slice validation rejects invalid lengths.
  assert_eq!(MlKem768PublicKey::try_from_slice(&[0u8; 16]), Err(IntegrityError::InvalidLength { kind: "ML-KEM-768 public key", expected: ML_KEM_768_PUBLIC_KEY_LEN, actual: 16 }));
  assert_eq!(MlKem768SecretKey::try_from_slice(&[0u8; 16]).unwrap_err(), IntegrityError::InvalidLength { kind: "ML-KEM-768 secret key", expected: ML_KEM_768_SECRET_KEY_LEN, actual: 16 });
  assert_eq!(MlKem768Ciphertext::try_from_slice(&[0u8; 16]), Err(IntegrityError::InvalidLength { kind: "ML-KEM-768 ciphertext", expected: ML_KEM_768_CIPHERTEXT_LEN, actual: 16 }));
  let pk_wire = encode_postcard(kp_a.public_key()).unwrap();
  assert_eq!(decode_postcard::<MlKem768PublicKey>(&pk_wire).unwrap(), *kp_a.public_key());
  let ct_wire = encode_postcard(&ct).unwrap();
  assert_eq!(decode_postcard::<MlKem768Ciphertext>(&ct_wire).unwrap(), ct);
}

#[test]
fn ascii_integer_formatting_matches_std_display() {
  use cordis_integrity::ascii::{fmt_i64, fmt_u64, fmt_u128};

  let mut buf_u64 = [0u8; 20];
  for n in [0u64, 1, 9, 10, 99, 100, 999, 1000, 12_345_678, u64::MAX - 1, u64::MAX] {
    assert_eq!(fmt_u64(n, &mut buf_u64), n.to_string().as_bytes());
  }
  let mut buf_i64 = [0u8; 21];
  for n in [i64::MIN, i64::MIN + 1, -1_000_000, -100, -10, -1, 0, 1, 10, 100, i64::MAX - 1, i64::MAX] {
    assert_eq!(fmt_i64(n, &mut buf_i64), n.to_string().as_bytes());
  }
  let mut buf_u128 = [0u8; 40];
  for n in [
    0u128,
    1,
    9,
    10,
    99,
    100,
    999_999_999_999_999_999,
    1_000_000_000_000_000_000,
    1_000_000_000_000_000_001,
    u64::MAX as u128,
    (u64::MAX as u128) + 1,
    1_000_000_000_000_000_000_000,
    10u128.pow(36),
    10u128.pow(36) + 1,
    u128::MAX - 1,
    u128::MAX,
  ] {
    assert_eq!(fmt_u128(n, &mut buf_u128), n.to_string().as_bytes());
  }
}

#[cfg(all(feature = "ledger", feature = "pqc"))]
#[test]
fn checkpoint_rejects_overlong_non_canonical_varints_and_matches_serde_wire() {
  let kp = MlDsa65Keypair::from_seed(&[77; 32]);
  let mut ledger = IntegrityLedger::new();
  ledger.append("e0", blake3_hash(b"0")).unwrap();
  let cp = ledger.sign_checkpoint_for_origin_deterministic(kp.secret_key(), "abc").unwrap();

  // Direct to_postcard must match Serde encode_postcard byte-for-byte.
  let wire = cp.to_postcard().unwrap();
  assert_eq!(wire, encode_postcard(&cp).unwrap());
  assert_eq!(LedgerCheckpoint::from_postcard(&wire).unwrap(), cp);

  let build = |ver: &[u8], origin_len: &[u8], entry_count: &[u8], sig_len: &[u8]| {
    let mut out = Vec::new();
    out.extend_from_slice(ver);
    out.extend_from_slice(cp.key_id.as_bytes());
    out.extend_from_slice(origin_len);
    out.extend_from_slice(b"abc");
    out.extend_from_slice(entry_count);
    out.extend_from_slice(cp.head_hash.as_bytes());
    out.extend_from_slice(cp.merkle_root.as_bytes());
    out.extend_from_slice(sig_len);
    out.extend_from_slice(cp.signature.as_slice());
    out
  };

  // Canonical baseline matches wire.
  let sig_len_canonical = encode_postcard(&(ML_DSA_65_SIGNATURE_LEN as u64)).unwrap();
  assert_eq!(build(&[0x01], &[0x03], &[0x01], &sig_len_canonical), wire);

  // Overlong varint in each position (version, origin_len, entry_count, sig_len) must be rejected.
  let sig_len_overlong = [0xEDu8, 0x99, 0x00]; // overlong 3309
  for bad in [
    build(&[0x81, 0x00], &[0x03], &[0x01], &sig_len_canonical),
    build(&[0x01], &[0x83, 0x00], &[0x01], &sig_len_canonical),
    build(&[0x01], &[0x03], &[0x81, 0x00], &sig_len_canonical),
    build(&[0x01], &[0x03], &[0x01], &sig_len_overlong),
  ] {
    assert!(
      matches!(LedgerCheckpoint::from_postcard(&bad), Err(IntegrityError::Serialization(ref msg)) if msg.contains("non-canonical varint")),
      "overlong varint in LedgerCheckpoint must fail with non-canonical varint error"
    );
  }
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_and_update_reject_overlong_non_canonical_varints() {
  let root_kp = MlDsa65Keypair::from_seed(&[88; 32]);
  let mut store = TrustStore::new();
  store.insert_with_window_and_roles(root_kp.public_key().clone(), Some(1), Some(2), KeyRoles::ROOT).unwrap();
  let wire = store.to_postcard().unwrap();
  assert_eq!(wire, encode_postcard(&store).unwrap());
  assert_eq!(TrustStore::from_postcard(&wire).unwrap(), store);

  let pk_len_canonical = encode_postcard(&(ML_DSA_65_PUBLIC_KEY_LEN as u64)).unwrap();
  let pk_len_overlong = [0xA0u8, 0x8F, 0x00]; // overlong 1952

  let build_store = |k_len: &[u8], pk_len: &[u8], r_len: &[u8], w_len: &[u8], nb: &[u8], ver: &[u8], roles_len: &[u8]| {
    let mut out = Vec::new();
    out.extend_from_slice(k_len);
    out.extend_from_slice(pk_len);
    out.extend_from_slice(root_kp.public_key().as_bytes());
    out.extend_from_slice(r_len);
    out.extend_from_slice(w_len);
    out.push(1); // Some(nb)
    out.extend_from_slice(nb);
    out.push(1); // Some(2)
    out.push(2);
    out.extend_from_slice(ver);
    out.extend_from_slice(roles_len);
    out.push(KeyRoles::ROOT.bits());
    out
  };

  assert_eq!(build_store(&[0x01], &pk_len_canonical, &[0x00], &[0x01], &[0x01], &[0x00], &[0x01]), wire);

  // Overlong varints in every TrustStore wire position must be rejected.
  for bad_store in [
    build_store(&[0x81, 0x00], &pk_len_canonical, &[0x00], &[0x01], &[0x01], &[0x00], &[0x01]),
    build_store(&[0x01], &pk_len_overlong, &[0x00], &[0x01], &[0x01], &[0x00], &[0x01]),
    build_store(&[0x01], &pk_len_canonical, &[0x80, 0x00], &[0x01], &[0x01], &[0x00], &[0x01]),
    build_store(&[0x01], &pk_len_canonical, &[0x00], &[0x81, 0x00], &[0x01], &[0x00], &[0x01]),
    build_store(&[0x01], &pk_len_canonical, &[0x00], &[0x01], &[0x81, 0x00], &[0x00], &[0x01]),
    build_store(&[0x01], &pk_len_canonical, &[0x00], &[0x01], &[0x01], &[0x80, 0x00], &[0x01]),
    build_store(&[0x01], &pk_len_canonical, &[0x00], &[0x01], &[0x01], &[0x00], &[0x81, 0x00]),
  ] {
    assert!(
      matches!(TrustStore::from_postcard(&bad_store), Err(IntegrityError::Serialization(ref msg)) if msg.contains("non-canonical varint")),
      "overlong varint in TrustStore must fail with non-canonical varint error"
    );
  }

  // Single postcard-encoded MlDsa65PublicKey fallback must also reject overlong length prefix.
  let mut overlong_single_pk = Vec::from(pk_len_overlong);
  overlong_single_pk.extend_from_slice(root_kp.public_key().as_bytes());
  assert!(
    matches!(TrustStore::from_postcard(&overlong_single_pk), Err(IntegrityError::Serialization(ref msg)) if msg.contains("non-canonical varint")),
    "overlong varint in single-key TrustStore fallback must fail"
  );

  // TrustStoreUpdate::from_postcard_with_max_bytes rejects overlong varints in every position.
  let update = TrustStoreUpdate::sign_deterministic(root_kp.secret_key(), 1, 10, store.clone()).unwrap();
  let update_wire = update.to_postcard().unwrap();
  assert_eq!(TrustStoreUpdate::from_postcard(&update_wire).unwrap(), update);

  let sig_len_canonical = encode_postcard(&(ML_DSA_65_SIGNATURE_LEN as u64)).unwrap();
  let sig_len_overlong = [0xEDu8, 0x99, 0x00];
  let build_update = |env_ver: &[u8], body_ver: &[u8], expires_at: &[u8], store_bytes: &[u8], sig_len: &[u8]| {
    let mut out = Vec::new();
    out.extend_from_slice(env_ver);
    out.extend_from_slice(update.key_id.as_bytes());
    out.extend_from_slice(body_ver);
    out.extend_from_slice(expires_at);
    out.extend_from_slice(store_bytes);
    out.extend_from_slice(sig_len);
    out.extend_from_slice(update.signature.as_slice());
    out
  };
  assert_eq!(build_update(&[0x01], &[0x01], &[0x0A], &wire, &sig_len_canonical), update_wire);

  let overlong_inner_store = build_store(&[0x01], &pk_len_canonical, &[0x00], &[0x01], &[0x01], &[0x80, 0x00], &[0x01]);
  for bad_update in [
    build_update(&[0x81, 0x00], &[0x01], &[0x0A], &wire, &sig_len_canonical),
    build_update(&[0x01], &[0x81, 0x00], &[0x0A], &wire, &sig_len_canonical),
    build_update(&[0x01], &[0x01], &[0x8A, 0x00], &wire, &sig_len_canonical),
    build_update(&[0x01], &[0x01], &[0x0A], &overlong_inner_store, &sig_len_canonical),
    build_update(&[0x01], &[0x01], &[0x0A], &wire, &sig_len_overlong),
  ] {
    assert!(
      matches!(TrustStoreUpdate::from_postcard(&bad_update), Err(IntegrityError::Serialization(ref msg)) if msg.contains("non-canonical varint")),
      "overlong varint in TrustStoreUpdate must fail with non-canonical varint error"
    );
  }
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_enforces_limits_in_both_serde_serialize_and_to_postcard() {
  let max_rev = TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED;
  let mut store = TrustStore::new();
  for i in 0..max_rev {
    let mut raw = [0u8; 32];
    raw[..8].copy_from_slice(&(i as u64).to_le_bytes());
    store.revoke(Blake3Hash::from_bytes(raw));
  }
  assert_eq!(store.revoked_len(), max_rev);
  // At exact cap: to_postcard, Serde postcard, and Serde JSON all succeed and match.
  let wire = store.to_postcard().unwrap();
  assert_eq!(wire, encode_postcard(&store).unwrap());
  assert!(serde_json::to_string(&store).is_ok());

  // One past cap: both to_postcard and Serde Serialize (postcard & JSON) must fail closed.
  let mut extra = [0u8; 32];
  extra[..8].copy_from_slice(&(max_rev as u64).to_le_bytes());
  store.revoke(Blake3Hash::from_bytes(extra));
  assert_eq!(store.revoked_len(), max_rev + 1);
  assert_eq!(store.to_postcard(), Err(IntegrityError::LimitExceeded { kind: "trust store revocations", limit: max_rev, actual: max_rev + 1 }));
  assert_eq!(encode_postcard(&store), Err(PostcardError::SerdeSerCustom));
  let json_err = serde_json::to_string(&store).unwrap_err().to_string();
  assert!(json_err.contains("trust store revocations"), "unexpected serde_json error: {json_err}");
}

#[cfg(feature = "pqc")]
#[test]
fn ml_kem_768_context_binding_and_labeled_subkey_derivation() {
  let d = [0x33u8; ML_KEM_768_SEED_LEN];
  let z = [0x44u8; ML_KEM_768_SEED_LEN];
  let seed = [0x55u8; ML_KEM_768_SEED_LEN];
  let kp = MlKem768Keypair::from_seed(&d, &z);
  let pk = kp.public_key();
  let sk = kp.secret_key();

  // 1. Empty-context backward compatibility: explicit &[] matches legacy methods identically.
  let (ct_legacy, sess_legacy) = pk.encapsulate_from_seed(&seed);
  let (ct_empty, sess_empty) = pk.encapsulate_from_seed_with_context(&seed, &[]);
  assert_eq!(ct_legacy, ct_empty);
  assert_eq!(sess_legacy, sess_empty);
  assert_eq!(kp.decapsulate(&ct_empty).unwrap(), sess_legacy);
  assert_eq!(kp.decapsulate_with_context(&ct_empty, &[]).unwrap(), sess_legacy);
  assert_eq!(sk.decapsulate_with_context(&ct_empty, &[]).unwrap(), sess_legacy);

  // 2. Context-bound round-trip & mismatched context separation.
  let ctx_a = b"cordis:session:tenant-a:v1";
  let ctx_b = b"cordis:session:tenant-b:v1";
  let (ct_a, sess_a) = pk.encapsulate_from_seed_with_context(&seed, ctx_a);
  assert_eq!(ct_a, ct_legacy, "ML-KEM ciphertext depends only on seed, not KDF context");
  assert_ne!(sess_a, sess_legacy, "non-empty context must derive a distinct session key");
  assert_eq!(kp.decapsulate_with_context(&ct_a, ctx_a).unwrap(), sess_a);
  assert_eq!(sk.decapsulate_with_context(&ct_a, ctx_a).unwrap(), sess_a);
  assert_ne!(kp.decapsulate_with_context(&ct_a, ctx_b).unwrap(), sess_a, "mismatched context must derive a distinct session key");
  assert_ne!(kp.decapsulate(&ct_a).unwrap(), sess_a, "empty context must not match non-empty context");

  #[cfg(not(target_arch = "wasm32"))]
  {
    let (rand_ct, rand_enc) = pk.encapsulate_with_context(ctx_a).unwrap();
    assert_eq!(kp.decapsulate_with_context(&rand_ct, ctx_a).unwrap(), rand_enc);
    assert_ne!(kp.decapsulate_with_context(&rand_ct, ctx_b).unwrap(), rand_enc);
  }

  // 3. Labeled subkey derivation: distinct labels/contexts produce distinct keys, distinct from base session key.
  let sub_enc = sess_a.derive_subkey(b"aead-key", b"dir=c2s");
  let sub_mac = sess_a.derive_subkey(b"mac-key", b"dir=c2s");
  let sub_s2c = sess_a.derive_subkey(b"aead-key", b"dir=s2c");
  assert_ne!(sub_enc, sess_a);
  assert_ne!(sub_enc, sub_mac);
  assert_ne!(sub_enc, sub_s2c);
  assert_ne!(sub_mac, sub_s2c);
  assert_eq!(sub_enc, sess_a.derive_subkey(b"aead-key", b"dir=c2s"));

  // 4. Boundary-ambiguity resistance: ("ab", "c") != ("a", "bc").
  let ambig_1 = sess_a.derive_subkey(b"ab", b"c");
  let ambig_2 = sess_a.derive_subkey(b"a", b"bc");
  assert_ne!(ambig_1, ambig_2);
  let mut exp_ambig_1 = [0u8; 48];
  let mut exp_ambig_2 = [0u8; 48];
  sess_a.export_secret(b"ab", b"c", &mut exp_ambig_1);
  sess_a.export_secret(b"a", b"bc", &mut exp_ambig_2);
  assert_ne!(exp_ambig_1, exp_ambig_2);

  // 5. Variable-length and zero-length export_secret: domain-separated from derive_subkey and length-bound.
  sess_a.export_secret(b"aead-key", b"dir=c2s", &mut []);
  let mut out16 = [0u8; 16];
  let mut out32 = [0u8; 32];
  let mut out32_repeat = [0u8; 32];
  let mut out64 = [0u8; 64];
  let mut out128 = [0u8; 128];
  sess_a.export_secret(b"aead-key", b"dir=c2s", &mut out16);
  sess_a.export_secret(b"aead-key", b"dir=c2s", &mut out32);
  sess_a.export_secret(b"aead-key", b"dir=c2s", &mut out32_repeat);
  sess_a.export_secret(b"aead-key", b"dir=c2s", &mut out64);
  sess_a.export_secret(b"aead-key", b"dir=c2s", &mut out128);
  assert_eq!(out32, out32_repeat);
  assert_ne!(&out32, sub_enc.as_bytes(), "32-byte export_secret must not collide with derive_subkey");
  assert_ne!(&out16, &out32[..16], "16-byte export must not be a prefix of 32-byte export");
  assert_ne!(&out32, &out64[..32], "32-byte export must not be a prefix of 64-byte export");
  assert_ne!(&out64, &out128[..64], "64-byte export must not be a prefix of 128-byte export");
  assert_ne!(&out64[..32], &out64[32..]);

  // 6. Zeroized MlKem768SecretKey fails closed on both try_to_bytes and decapsulate_with_context.
  let mut sk_clone = sk.clone();
  zeroize::Zeroize::zeroize(&mut sk_clone);
  assert!(matches!(sk_clone.try_to_bytes(), Err(IntegrityError::InvalidKey(_))));
  assert!(matches!(sk_clone.decapsulate_with_context(&ct_a, ctx_a), Err(IntegrityError::InvalidKey(_))));
}

#[cfg(feature = "pqc")]
#[test]
fn ml_kem_768_error_paths_report_accurate_messages() {
  // 1. Invalid lengths report the exact ML-KEM-768 kind without mentioning ML-DSA-65.
  let pk_len_err = MlKem768PublicKey::try_from_slice(&[0u8; 16]).unwrap_err();
  assert_eq!(pk_len_err, IntegrityError::InvalidLength { kind: "ML-KEM-768 public key", expected: ML_KEM_768_PUBLIC_KEY_LEN, actual: 16 });
  assert!(pk_len_err.to_string().contains("ML-KEM-768 public key"));
  assert!(!pk_len_err.to_string().contains("ML-DSA-65"));

  let sk_len_err = MlKem768SecretKey::try_from_slice(&[0u8; 16]).unwrap_err();
  assert_eq!(sk_len_err, IntegrityError::InvalidLength { kind: "ML-KEM-768 secret key", expected: ML_KEM_768_SECRET_KEY_LEN, actual: 16 });
  assert!(sk_len_err.to_string().contains("ML-KEM-768 secret key"));
  assert!(!sk_len_err.to_string().contains("ML-DSA-65"));

  let ct_len_err = MlKem768Ciphertext::try_from_slice(&[0u8; 16]).unwrap_err();
  assert_eq!(ct_len_err, IntegrityError::InvalidLength { kind: "ML-KEM-768 ciphertext", expected: ML_KEM_768_CIPHERTEXT_LEN, actual: 16 });
  assert!(ct_len_err.to_string().contains("ML-KEM-768 ciphertext"));
  assert!(!ct_len_err.to_string().contains("ML-DSA-65"));

  // 2. Malformed fixed-size ML-KEM-768 public and secret keys fail FIPS 203 validation cleanly.
  let bad_pk_err = MlKem768PublicKey::try_from_slice(&[0xFFu8; ML_KEM_768_PUBLIC_KEY_LEN]).unwrap_err();
  assert!(matches!(bad_pk_err, IntegrityError::InvalidKey(_)));
  assert!(!bad_pk_err.to_string().contains("ML-DSA-65"));

  let bad_sk_err = MlKem768SecretKey::try_from_slice(&[0xFFu8; ML_KEM_768_SECRET_KEY_LEN]).unwrap_err();
  assert!(matches!(bad_sk_err, IntegrityError::InvalidKey(_)));
  assert!(!bad_sk_err.to_string().contains("ML-DSA-65"));

  // 3. Zeroized secret key reports ML-KEM-768 zeroization on decapsulate and export.
  let kp = MlKem768Keypair::from_seed(&[0x11; ML_KEM_768_SEED_LEN], &[0x22; ML_KEM_768_SEED_LEN]);
  let (ct, _) = kp.public_key().encapsulate_from_seed(&[0x33; ML_KEM_768_SEED_LEN]);
  let mut sk = kp.secret_key().clone();
  zeroize::Zeroize::zeroize(&mut sk);
  let decap_err = sk.decapsulate(&ct).unwrap_err();
  assert!(matches!(decap_err, IntegrityError::InvalidKey(_)));
  assert!(decap_err.to_string().contains("ML-KEM-768 secret key has been zeroized"));
  assert!(!decap_err.to_string().contains("ML-DSA-65"));

  // 4. IntegrityError::KemFailed formats as an ML-KEM-768 failure, distinct from ML-DSA-65 SigningFailed.
  let kem_err = IntegrityError::KemFailed("rng entropy unavailable".into());
  let kem_msg = kem_err.to_string();
  assert_eq!(kem_msg, "ML-KEM-768 operation failed: rng entropy unavailable");
  assert!(!kem_msg.contains("ML-DSA-65"));
  assert!(!kem_msg.contains("signing"));

  let sig_err = IntegrityError::SigningFailed("rng entropy unavailable".into());
  assert_eq!(sig_err.to_string(), "ML-DSA-65 signing failed: rng entropy unavailable");
}

#[cfg(feature = "pqc")]
#[test]
fn pqc_zeroize_on_drop_guard_debug_redaction_and_post_zeroize_fail_closed() {
  // 1. Compile-time ZeroizeOnDrop trait bound guard for all PQC secret key and session key types.
  const fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
  assert_zeroize_on_drop::<MlDsa65SecretKey>();
  assert_zeroize_on_drop::<MlKem768SecretKey>();
  assert_zeroize_on_drop::<MlKem768SessionKey>();

  // 2. ML-KEM-768 Debug redaction: secret key, session key, and keypair never leak secret material.
  let kem_kp = MlKem768Keypair::from_seed(&[0x61; ML_KEM_768_SEED_LEN], &[0x62; ML_KEM_768_SEED_LEN]);
  let kem_sk = kem_kp.secret_key();
  let (ct, mut session) = kem_kp.public_key().encapsulate_from_seed(&[0x63; ML_KEM_768_SEED_LEN]);

  let sk_hex = encode_hex_lower(&kem_sk.try_to_bytes().unwrap()[..32]);
  let sess_hex = encode_hex_lower(session.as_bytes());
  let sk_dbg = format!("{kem_sk:?}");
  let sess_dbg = format!("{session:?}");
  let kp_dbg = format!("{kem_kp:?}");

  assert_eq!(sk_dbg, "MlKem768SecretKey { bytes: \"[REDACTED]\" }");
  assert_eq!(sess_dbg, "MlKem768SessionKey { bytes: \"[REDACTED]\" }");
  assert!(kp_dbg.contains("[REDACTED]"), "MlKem768Keypair Debug must redact secret key: {kp_dbg}");
  assert!(!sk_dbg.contains(&sk_hex));
  assert!(!kp_dbg.contains(&sk_hex));
  assert!(!sess_dbg.contains(&sess_hex));

  // 3. Post-zeroize fail-closed behavior for MlKem768SecretKey, MlKem768SessionKey, and MlDsa65SecretKey.
  let mut kem_sk_z = kem_sk.clone();
  zeroize::Zeroize::zeroize(&mut kem_sk_z);
  assert!(matches!(kem_sk_z.try_to_bytes(), Err(IntegrityError::InvalidKey(ref msg)) if msg.contains("ML-KEM-768 secret key has been zeroized")));
  assert!(matches!(kem_sk_z.decapsulate(&ct), Err(IntegrityError::InvalidKey(ref msg)) if msg.contains("ML-KEM-768 secret key has been zeroized")));
  assert!(matches!(kem_sk_z.decapsulate_with_context(&ct, b"ctx"), Err(IntegrityError::InvalidKey(ref msg)) if msg.contains("ML-KEM-768 secret key has been zeroized")));
  // Repeated zeroize() is idempotent and keeps Debug redacted.
  zeroize::Zeroize::zeroize(&mut kem_sk_z);
  assert_eq!(format!("{kem_sk_z:?}"), "MlKem768SecretKey { bytes: \"[REDACTED]\" }");
  assert!(matches!(kem_sk_z.decapsulate(&ct), Err(IntegrityError::InvalidKey(_))));

  assert_ne!(session.as_bytes(), &[0u8; ML_KEM_768_SESSION_KEY_LEN]);
  zeroize::Zeroize::zeroize(&mut session);
  assert_eq!(session.as_bytes(), &[0u8; ML_KEM_768_SESSION_KEY_LEN]);

  let dsa_kp = MlDsa65Keypair::from_seed(&[0x64; 32]);
  let mut dsa_sk_z = dsa_kp.secret_key().clone();
  zeroize::Zeroize::zeroize(&mut dsa_sk_z);
  assert!(matches!(dsa_sk_z.try_to_bytes(), Err(IntegrityError::InvalidKey(ref msg)) if msg.contains("ML-DSA-65 secret key has been zeroized")));
  assert!(matches!(dsa_sk_z.sign_deterministic(b"msg", b"ctx"), Err(IntegrityError::InvalidKey(ref msg)) if msg.contains("ML-DSA-65 secret key has been zeroized")));
  #[cfg(not(target_arch = "wasm32"))]
  assert!(matches!(dsa_sk_z.sign(b"msg", b"ctx"), Err(IntegrityError::InvalidKey(ref msg)) if msg.contains("ML-DSA-65 secret key has been zeroized")));
}

#[cfg(feature = "pqc")]
#[test]
fn ml_kem_768_malformed_fips203_keys_and_from_seed_sensitivity() {
  // 1. Malformed FIPS 203 public keys: off-by-one lengths and out-of-range 12-bit NTT coefficients (>= 3329).
  assert_eq!(
    MlKem768PublicKey::try_from_slice(&[0u8; ML_KEM_768_PUBLIC_KEY_LEN - 1]),
    Err(IntegrityError::InvalidLength { kind: "ML-KEM-768 public key", expected: ML_KEM_768_PUBLIC_KEY_LEN, actual: ML_KEM_768_PUBLIC_KEY_LEN - 1 })
  );
  assert_eq!(
    MlKem768PublicKey::try_from_slice(&[0u8; ML_KEM_768_PUBLIC_KEY_LEN + 1]),
    Err(IntegrityError::InvalidLength { kind: "ML-KEM-768 public key", expected: ML_KEM_768_PUBLIC_KEY_LEN, actual: ML_KEM_768_PUBLIC_KEY_LEN + 1 })
  );
  assert_eq!(decode_postcard::<MlKem768PublicKey>(&encode_postcard(&vec![0u8; ML_KEM_768_PUBLIC_KEY_LEN - 1]).unwrap()), Err(PostcardError::SerdeDeCustom));
  assert_eq!(decode_postcard::<MlKem768Ciphertext>(&encode_postcard(&vec![0u8; ML_KEM_768_CIPHERTEXT_LEN + 1]).unwrap()), Err(PostcardError::SerdeDeCustom));

  let kp = MlKem768Keypair::from_seed(&[0x71; ML_KEM_768_SEED_LEN], &[0x72; ML_KEM_768_SEED_LEN]);
  let mut bad_coeff_pk = kp.public_key().to_bytes();
  // First 12-bit NTT coefficient set to 0xFFF = 4095 >= q (3329).
  bad_coeff_pk[0] = 0xFF;
  bad_coeff_pk[1] |= 0x0F;
  assert!(matches!(MlKem768PublicKey::try_from_slice(&bad_coeff_pk), Err(IntegrityError::InvalidKey(_))));
  assert_eq!(decode_postcard::<MlKem768PublicKey>(&encode_postcard(&bad_coeff_pk.as_slice()).unwrap()), Err(PostcardError::SerdeDeCustom));

  // 2. Malformed FIPS 203 secret keys: off-by-one lengths, corrupted embedded H(ek) hash, and corrupted embedded ek.
  assert_eq!(
    MlKem768SecretKey::try_from_slice(&[0u8; ML_KEM_768_SECRET_KEY_LEN - 1]).unwrap_err(),
    IntegrityError::InvalidLength { kind: "ML-KEM-768 secret key", expected: ML_KEM_768_SECRET_KEY_LEN, actual: ML_KEM_768_SECRET_KEY_LEN - 1 }
  );
  assert_eq!(
    MlKem768SecretKey::try_from_slice(&[0u8; ML_KEM_768_SECRET_KEY_LEN + 1]).unwrap_err(),
    IntegrityError::InvalidLength { kind: "ML-KEM-768 secret key", expected: ML_KEM_768_SECRET_KEY_LEN, actual: ML_KEM_768_SECRET_KEY_LEN + 1 }
  );
  const DK_PKE_LEN: usize = 384 * 3;
  let valid_sk = kp.secret_key().try_to_bytes().unwrap();

  // Corrupted embedded H(ek) digest (immediately after dk_pke || ek).
  let mut bad_hash_sk = *valid_sk;
  bad_hash_sk[DK_PKE_LEN + ML_KEM_768_PUBLIC_KEY_LEN] ^= 0x01;
  assert!(matches!(MlKem768SecretKey::try_from_slice(&bad_hash_sk), Err(IntegrityError::InvalidKey(_))));

  // Corrupted embedded ek bytes (mismatching H(ek) / invalid NTT coefficient).
  let mut bad_ek_sk = *valid_sk;
  bad_ek_sk[DK_PKE_LEN] = 0xFF;
  bad_ek_sk[DK_PKE_LEN + 1] |= 0x0F;
  assert!(matches!(MlKem768SecretKey::try_from_slice(&bad_ek_sk), Err(IntegrityError::InvalidKey(_))));

  // 3. from_seed single-bit sensitivity for ML-KEM-768 (d, z, and encapsulation seed) and ML-DSA-65.
  let d = [0xA5u8; ML_KEM_768_SEED_LEN];
  let z = [0x5Au8; ML_KEM_768_SEED_LEN];
  let kem_base = MlKem768Keypair::from_seed(&d, &z);
  let kem_base_sk = kem_base.secret_key().try_to_bytes().unwrap();

  // Flipping a single bit in d changes both pk and sk.
  for (byte_idx, mask) in [(0usize, 0x01u8), (ML_KEM_768_SEED_LEN - 1, 0x80u8)] {
    let mut d_flip = d;
    d_flip[byte_idx] ^= mask;
    let kp_d = MlKem768Keypair::from_seed(&d_flip, &z);
    assert_ne!(kp_d.public_key(), kem_base.public_key(), "single-bit flip in d[{byte_idx}] must change ML-KEM pk");
    assert_ne!(kp_d.secret_key().try_to_bytes().unwrap().as_slice(), kem_base_sk.as_slice());
  }

  // Flipping a single bit in z preserves pk (K-PKE.KeyGen uses d only) but changes sk and implicit-rejection output.
  let (ct_base, sess_base) = kem_base.public_key().encapsulate_from_seed(&[0x3Cu8; ML_KEM_768_SEED_LEN]);
  let mut tampered_ct_bytes = *ct_base.as_bytes();
  tampered_ct_bytes[0] ^= 0x01;
  let tampered_ct = MlKem768Ciphertext::from_bytes(tampered_ct_bytes);
  let rej_base = kem_base.decapsulate(&tampered_ct).unwrap();
  for (byte_idx, mask) in [(0usize, 0x01u8), (ML_KEM_768_SEED_LEN - 1, 0x80u8)] {
    let mut z_flip = z;
    z_flip[byte_idx] ^= mask;
    let kp_z = MlKem768Keypair::from_seed(&d, &z_flip);
    assert_eq!(kp_z.public_key(), kem_base.public_key());
    assert_ne!(kp_z.secret_key().try_to_bytes().unwrap().as_slice(), kem_base_sk.as_slice());
    assert_ne!(kp_z.decapsulate(&tampered_ct).unwrap(), rej_base, "single-bit flip in z[{byte_idx}] must change implicit rejection key");
  }

  // Flipping a single bit in encapsulate_from_seed seed changes both ct and derived session key.
  let mut enc_seed_flip = [0x3Cu8; ML_KEM_768_SEED_LEN];
  enc_seed_flip[ML_KEM_768_SEED_LEN - 1] ^= 0x01;
  let (ct_flip, sess_flip) = kem_base.public_key().encapsulate_from_seed(&enc_seed_flip);
  assert_ne!(ct_flip, ct_base);
  assert_ne!(sess_flip, sess_base);

  // ML-DSA-65 from_seed single-bit sensitivity.
  let dsa_seed = [0x4Du8; 32];
  let dsa_base = MlDsa65Keypair::from_seed(&dsa_seed);
  let dsa_base_sig = dsa_base.secret_key().sign_deterministic(b"seed-check", b"ctx").unwrap();
  for (byte_idx, mask) in [(0usize, 0x01u8), (31usize, 0x80u8)] {
    let mut seed_flip = dsa_seed;
    seed_flip[byte_idx] ^= mask;
    let kp_flip = MlDsa65Keypair::from_seed(&seed_flip);
    assert_ne!(kp_flip.public_key(), dsa_base.public_key());
    assert_ne!(kp_flip.public_key().key_id(), dsa_base.public_key().key_id());
    assert_ne!(kp_flip.secret_key().try_to_bytes().unwrap().as_slice(), dsa_base.secret_key().try_to_bytes().unwrap().as_slice());
    assert_ne!(kp_flip.secret_key().sign_deterministic(b"seed-check", b"ctx").unwrap(), dsa_base_sig);
  }
}

#[cfg(all(feature = "ledger", feature = "pqc"))]
#[test]
fn trust_store_and_checkpoint_canonical_varint_overflow_and_10_byte_boundaries() {
  const OVERFLOW_10B: [u8; 10] = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02];
  const OVERLONG_11B: [u8; 11] = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01];
  const NON_CANONICAL_10B_ZERO: [u8; 10] = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00];
  const U16_OVERFLOW_65536: [u8; 3] = [0x80, 0x80, 0x04];

  let kp = MlDsa65Keypair::from_seed(&[99; 32]);
  let mut ledger = IntegrityLedger::new();
  ledger.append("v", blake3_hash(b"0")).unwrap();
  let cp = ledger.sign_checkpoint_for_origin_deterministic(kp.secret_key(), "abc").unwrap();
  let sig_len_canonical = encode_postcard(&(ML_DSA_65_SIGNATURE_LEN as u64)).unwrap();

  let build_cp = |ver: &[u8], origin_len: &[u8], entry_count: &[u8], sig_len: &[u8]| {
    let mut out = Vec::new();
    out.extend_from_slice(ver);
    out.extend_from_slice(cp.key_id.as_bytes());
    out.extend_from_slice(origin_len);
    out.extend_from_slice(b"abc");
    out.extend_from_slice(entry_count);
    out.extend_from_slice(cp.head_hash.as_bytes());
    out.extend_from_slice(cp.merkle_root.as_bytes());
    out.extend_from_slice(sig_len);
    out.extend_from_slice(cp.signature.as_slice());
    out
  };

  // LedgerCheckpoint: 10-byte overflow, 11-byte overlong, 10-byte non-canonical zero, and u16 version overflow.
  for bad_varint in [&OVERFLOW_10B[..], &OVERLONG_11B[..], &NON_CANONICAL_10B_ZERO[..]] {
    for bad_cp in [
      build_cp(bad_varint, &[0x03], &[0x01], &sig_len_canonical),
      build_cp(&[0x01], bad_varint, &[0x01], &sig_len_canonical),
      build_cp(&[0x01], &[0x03], bad_varint, &sig_len_canonical),
      build_cp(&[0x01], &[0x03], &[0x01], bad_varint),
    ] {
      assert!(matches!(LedgerCheckpoint::from_postcard(&bad_cp), Err(IntegrityError::Serialization(_))), "bad varint {bad_varint:02x?} in LedgerCheckpoint must fail with Serialization");
    }
  }
  assert!(matches!(LedgerCheckpoint::from_postcard(&build_cp(&U16_OVERFLOW_65536, &[0x03], &[0x01], &sig_len_canonical)), Err(IntegrityError::Serialization(_))));

  // TrustStore: non-canonical expires_at + 10-byte overflow / 11-byte overlong / 10-byte non-canonical zero in every field.
  let pk_len_canonical = encode_postcard(&(ML_DSA_65_PUBLIC_KEY_LEN as u64)).unwrap();
  let build_store = |k_len: &[u8], nb: &[u8], exp: &[u8], ver: &[u8], roles_len: &[u8]| {
    let mut out = Vec::new();
    out.extend_from_slice(k_len);
    out.extend_from_slice(&pk_len_canonical);
    out.extend_from_slice(kp.public_key().as_bytes());
    out.push(0x00); // 0 revoked
    out.push(0x01); // 1 window
    out.push(0x01); // Some(nb)
    out.extend_from_slice(nb);
    out.push(0x01); // Some(exp)
    out.extend_from_slice(exp);
    out.extend_from_slice(ver);
    out.extend_from_slice(roles_len);
    out.push(KeyRoles::ROOT.bits());
    out
  };

  assert!(matches!(
    TrustStore::from_postcard(&build_store(&[0x01], &[0x01], &[0x82, 0x00], &[0x00], &[0x01])),
    Err(IntegrityError::Serialization(ref msg)) if msg.contains("non-canonical varint")
  ));
  for bad_varint in [&OVERFLOW_10B[..], &OVERLONG_11B[..], &NON_CANONICAL_10B_ZERO[..]] {
    for bad_store in [
      build_store(bad_varint, &[0x01], &[0x02], &[0x00], &[0x01]),
      build_store(&[0x01], bad_varint, &[0x02], &[0x00], &[0x01]),
      build_store(&[0x01], &[0x01], bad_varint, &[0x00], &[0x01]),
      build_store(&[0x01], &[0x01], &[0x02], bad_varint, &[0x01]),
      build_store(&[0x01], &[0x01], &[0x02], &[0x00], bad_varint),
    ] {
      assert!(matches!(TrustStore::from_postcard(&bad_store), Err(IntegrityError::Serialization(_))), "bad varint {bad_varint:02x?} in TrustStore must fail with Serialization");
    }
  }
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_digest_and_signed_update_authenticate_embedded_store_version() {
  let root_kp = MlDsa65Keypair::from_seed(&[121; 32]);
  let mut base = TrustStore::new();
  base.insert_with_roles(root_kp.public_key().clone(), KeyRoles::ROOT).unwrap();

  let mut target = TrustStore::new();
  target.insert_with_roles(root_kp.public_key().clone(), KeyRoles::ROOT).unwrap();
  assert_eq!(target.version(), 0);

  // Two TrustStores differing only in `version` must have distinct digests.
  let forged_store_wire = encode_postcard(&(vec![root_kp.public_key().clone()], Vec::<Blake3Hash>::new(), vec![(None::<u64>, None::<u64>)], u64::MAX, vec![KeyRoles::ROOT.bits()])).unwrap();
  let forged_store = TrustStore::from_postcard(&forged_store_wire).unwrap();
  assert_eq!(forged_store.version(), u64::MAX);
  assert_ne!(target.digest(b"dom"), forged_store.digest(b"dom"));

  // Forging `body.store.version = u64::MAX` inside a serialized SignedTrustStoreUpdate must fail verification.
  let update = TrustStoreUpdate::sign_deterministic(root_kp.secret_key(), 1, 500, target).unwrap();
  assert!(base.verify_signed_update_at(&update, 250).is_ok());

  let mut forged_wire = Vec::new();
  forged_wire.extend_from_slice(&encode_postcard(&update.version).unwrap());
  forged_wire.extend_from_slice(update.key_id.as_bytes());
  forged_wire.extend_from_slice(&encode_postcard(&update.body.version).unwrap());
  forged_wire.extend_from_slice(&encode_postcard(&update.body.expires_at).unwrap());
  forged_wire.extend_from_slice(&forged_store_wire);
  forged_wire.extend_from_slice(&encode_postcard(&update.signature).unwrap());

  let decoded_forged = TrustStoreUpdate::from_postcard(&forged_wire).unwrap();
  assert_eq!(decoded_forged.body.store.version(), u64::MAX);
  assert_eq!(base.verify_signed_update_at(&decoded_forged, 250), Err(IntegrityError::VerificationFailed));
  assert_eq!(base.apply_signed_update_at(&decoded_forged, 250), Err(IntegrityError::VerificationFailed));
}

#[cfg(feature = "pqc")]
#[test]
fn signed_envelope_rejects_non_canonical_overlong_varints_and_trailing_bytes() {
  let kp = MlDsa65Keypair::from_seed(&[122; 32]);
  let digest_fn = |v: u16, k: &Blake3Hash, body: &String| {
    let mut h = cordis_integrity::Blake3Hasher::new();
    h.update(&v.to_le_bytes()).update(k.as_bytes()).update(body.as_bytes());
    h.finalize()
  };
  let env = SignedEnvelope::sign_deterministic(kp.secret_key(), 1, "hello".to_owned(), digest_fn, b"env").unwrap();
  let wire = env.to_postcard().unwrap();
  assert_eq!(SignedEnvelope::<String>::from_postcard_with_max_bytes(&wire, DEFAULT_MAX_POSTCARD_BYTES, 1, "env").unwrap(), env);

  let sig_len_canonical = encode_postcard(&(ML_DSA_65_SIGNATURE_LEN as u64)).unwrap();
  let sig_len_overlong = [0xEDu8, 0x99, 0x00]; // overlong 3309
  let body_wire = encode_postcard(&env.body).unwrap();

  let build_env = |ver: &[u8], sig_len: &[u8], trailing: &[u8]| {
    let mut out = Vec::new();
    out.extend_from_slice(ver);
    out.extend_from_slice(env.key_id.as_bytes());
    out.extend_from_slice(&body_wire);
    out.extend_from_slice(sig_len);
    out.extend_from_slice(env.signature.as_slice());
    out.extend_from_slice(trailing);
    out
  };
  assert_eq!(build_env(&[0x01], &sig_len_canonical, &[]), wire);

  // Overlong varints in envelope version and signature length must be rejected with non-canonical varint error.
  for bad in [build_env(&[0x81, 0x00], &sig_len_canonical, &[]), build_env(&[0x01], &sig_len_overlong, &[])] {
    assert!(
      matches!(SignedEnvelope::<String>::from_postcard(&bad, 1, "env"), Err(IntegrityError::Serialization(ref msg)) if msg.contains("non-canonical varint")),
      "non-canonical varint in SignedEnvelope must fail with non-canonical varint error"
    );
  }
  // Overlong version varint is rejected before decoding/allocating body (even if remaining bytes are truncated).
  assert!(matches!(
    SignedEnvelope::<String>::from_postcard(&[0x81, 0x00], 1, "env"),
    Err(IntegrityError::Serialization(ref msg)) if msg.contains("non-canonical varint")
  ));
  // Overflowing u16 version varint (65536) must be rejected.
  let overflow_ver = build_env(&[0x80, 0x80, 0x04], &sig_len_canonical, &[]);
  assert!(matches!(SignedEnvelope::<String>::from_postcard_with_max_bytes(&overflow_ver, DEFAULT_MAX_POSTCARD_BYTES, 1, "env"), Err(IntegrityError::Serialization(_))));

  // Trailing bytes must be rejected.
  let with_trailing = build_env(&[0x01], &sig_len_canonical, &[0x00]);
  assert!(matches!(
    SignedEnvelope::<String>::from_postcard_with_max_bytes(&with_trailing, DEFAULT_MAX_POSTCARD_BYTES, 1, "env"),
    Err(IntegrityError::Serialization(ref msg)) if msg.contains("trailing byte")
  ));

  // Symmetric output bounds: to_postcard_with_max_bytes succeeds at exact wire length and rejects exact - 1.
  assert_eq!(env.to_postcard_with_max_bytes(wire.len()).unwrap(), wire);
  assert!(matches!(
    env.to_postcard_with_max_bytes(wire.len() - 1),
    Err(IntegrityError::LimitExceeded { kind: "postcard bytes", limit, actual }) if limit == wire.len() - 1 && actual > limit
  ));

  // Symmetric 4 MiB default bound: to_postcard rejects oversized payloads (> DEFAULT_MAX_POSTCARD_BYTES).
  let oversized_body = vec![0xA5u8; DEFAULT_MAX_POSTCARD_BYTES];
  let oversized_env = SignedEnvelope::sign_deterministic(
    kp.secret_key(),
    1,
    oversized_body,
    |v, k, body| {
      let mut h = cordis_integrity::Blake3Hasher::new();
      h.update(&v.to_le_bytes()).update(k.as_bytes()).update(&(body.len() as u64).to_le_bytes());
      h.finalize()
    },
    b"env",
  )
  .unwrap();
  assert!(matches!(
    oversized_env.to_postcard(),
    Err(IntegrityError::LimitExceeded { kind: "postcard bytes", limit: DEFAULT_MAX_POSTCARD_BYTES, actual }) if actual > DEFAULT_MAX_POSTCARD_BYTES
  ));
}

#[cfg(feature = "ledger")]
#[test]
fn merkle_inclusion_proofs_cover_single_pow2_non_pow2_eviction_and_tampering() {
  // Empty ledger has RFC 9162 empty root BLAKE3("").
  let empty = IntegrityLedger::new();
  assert_eq!(empty.merkle_root(), merkle_empty_root());
  assert!(matches!(empty.merkle_inclusion_proof(0), Err(IntegrityError::SequenceMismatch { .. })));

  // Reference recursive RFC 9162 MTH for independent cross-check.
  fn ref_mth(entries: &[Blake3Hash]) -> Blake3Hash {
    match entries.len() {
      0 => merkle_empty_root(),
      1 => merkle_leaf_hash(&entries[0]),
      n => {
        let k = 1usize << (usize::BITS - 1 - (n - 1).leading_zeros());
        merkle_node_hash(&ref_mth(&entries[..k]), &ref_mth(&entries[k..]))
      }
    }
  }

  // Test single-leaf (1), power-of-two (2, 4, 8), and non-power-of-two (3, 5, 7, 13) tree sizes.
  let mut ledger = IntegrityLedger::new();
  let mut all_hashes = Vec::new();
  for i in 0..13u64 {
    let eh = ledger.append(format!("ev-{i}"), blake3_hash(&i.to_le_bytes())).unwrap().entry_hash;
    all_hashes.push(eh);
    let expected_root = ref_mth(&all_hashes);
    assert_eq!(ledger.merkle_root(), expected_root, "frontier root must match RFC 9162 MTH at size {}", i + 1);

    for idx in 0..=i {
      let proof = ledger.merkle_inclusion_proof(idx).unwrap();
      assert_eq!(proof.leaf_index, idx);
      assert_eq!(proof.tree_size, i + 1);
      assert!(proof.hashes.len() <= 64);
      assert!(proof.verify_inclusion(&all_hashes[idx as usize], &expected_root).is_ok());
      assert!(verify_inclusion(&proof, &all_hashes[idx as usize], &expected_root).is_ok());
    }
  }

  // Tampering checks on a non-power-of-two tree (size 13, leaf index 5).
  let root = ledger.merkle_root();
  let proof = ledger.merkle_inclusion_proof(5).unwrap();
  let leaf = all_hashes[5];

  // Tampered leaf entry hash rejected.
  assert!(matches!(proof.verify_inclusion(&blake3_hash(b"forged-leaf"), &root), Err(IntegrityError::DigestMismatch { .. })));
  // Tampered sibling hash rejected.
  let mut bad_sib = proof.clone();
  bad_sib.hashes[0] = blake3_hash(b"forged-sibling");
  assert!(matches!(bad_sib.verify_inclusion(&leaf, &root), Err(IntegrityError::DigestMismatch { .. })));
  // Tampered leaf_index rejected.
  let mut bad_idx = proof.clone();
  bad_idx.leaf_index = 6;
  assert!(matches!(bad_idx.verify_inclusion(&leaf, &root), Err(IntegrityError::DigestMismatch { .. })));
  // Out-of-range leaf_index rejected.
  let mut oob_idx = proof.clone();
  oob_idx.leaf_index = 13;
  assert!(matches!(oob_idx.verify_inclusion(&leaf, &root), Err(IntegrityError::SequenceMismatch { .. })));
  // Extra trailing proof hash and truncated proof hashes rejected.
  let mut extra_hash = proof.clone();
  extra_hash.hashes.push(Blake3Hash::ZERO);
  assert_eq!(extra_hash.verify_inclusion(&leaf, &root), Err(IntegrityError::VerificationFailed));
  let mut short_hash = proof.clone();
  short_hash.hashes.pop();
  assert_eq!(short_hash.verify_inclusion(&leaf, &root), Err(IntegrityError::VerificationFailed));
  // Wrong root rejected.
  assert!(matches!(proof.verify_inclusion(&leaf, &blake3_hash(b"wrong-root")), Err(IntegrityError::DigestMismatch { .. })));

  // Default bounded ledger keeps memory O(max_entries) (no tile store): retained leaves [7..11) verify, evicted leaves [0..7) are rejected.
  let mut bounded = IntegrityLedger::with_max_entries(4);
  let mut tiled = IntegrityLedger::with_memory_tile_store(LedgerLimits { max_entries: 4, ..LedgerLimits::default() });
  let mut bounded_hashes = Vec::new();
  for i in 0..11u64 {
    let eh = bounded.append(format!("b-{i}"), blake3_hash(&i.to_le_bytes())).unwrap().entry_hash;
    let tiled_eh = tiled.append(format!("b-{i}"), blake3_hash(&i.to_le_bytes())).unwrap().entry_hash;
    assert_eq!(eh, tiled_eh);
    bounded_hashes.push(eh);
  }
  assert_eq!(bounded.evicted_count(), 7);
  assert_eq!(bounded.merkle_root(), ref_mth(&bounded_hashes));
  assert!(matches!(bounded.merkle_inclusion_proof(6), Err(IntegrityError::SequenceMismatch { .. })));
  for seq in 7..11u64 {
    let p = bounded.merkle_inclusion_proof(seq).unwrap();
    assert!(p.verify_inclusion(&bounded_hashes[seq as usize], &bounded.merkle_root()).is_ok());
  }
  // Opt-in tile-backed ledger produces valid inclusion proofs for both evicted [0..7) and retained [7..11) leaves.
  for seq in 0..11u64 {
    let p = tiled.merkle_inclusion_proof(seq).unwrap();
    assert!(p.verify_inclusion(&bounded_hashes[seq as usize], &tiled.merkle_root()).is_ok());
  }
  // Deserialized ledger without an attached tile store rejects evicted leaves, matching default bounded ledger.
  let untiled = IntegrityLedger::from_postcard_verified(&tiled.to_postcard().unwrap()).unwrap();
  assert!(matches!(untiled.merkle_inclusion_proof(6), Err(IntegrityError::SequenceMismatch { .. })));

  // Standalone MerkleFrontier matches ref_mth.
  let mut frontier = MerkleFrontier::new();
  assert!(frontier.is_empty());
  for h in &bounded_hashes {
    frontier.push(h);
  }
  assert_eq!(frontier.len(), bounded_hashes.len() as u64);
  assert_eq!(frontier.root(), bounded.merkle_root());
}

#[cfg(all(feature = "ledger", feature = "pqc"))]
#[test]
fn merkle_consistency_proofs_cover_eviction_checkpoints_and_tampering() {
  let kp = MlDsa65Keypair::from_seed(&[123; 32]);
  let pol = VerifyPolicy::with_public_key(kp.public_key());

  // 1. Full matrix of consistency proofs across sizes 0..=16 (empty, equal, pow2, non-pow2).
  let mut full = IntegrityLedger::new();
  let mut roots = vec![full.merkle_root()];
  let mut checkpoints = vec![full.sign_checkpoint_deterministic(kp.secret_key()).unwrap()];
  for i in 0..16u64 {
    full.append(format!("c-{i}"), blake3_hash(&i.to_le_bytes())).unwrap();
    let root = full.merkle_root();
    let cp = full.sign_checkpoint_deterministic(kp.secret_key()).unwrap();
    assert_eq!(cp.merkle_root, root);
    assert!(full.verify_checkpoint(&cp, &pol).is_ok());
    roots.push(root);
    checkpoints.push(cp);
  }

  for old_size in 0..=16u64 {
    let proof = full.merkle_consistency_proof(old_size).unwrap();
    assert_eq!(proof.old_size, old_size);
    assert_eq!(proof.new_size, 16);
    assert!(proof.verify_consistency(&roots[old_size as usize], &roots[16]).is_ok());
    assert!(verify_consistency(&proof, &roots[old_size as usize], &roots[16]).is_ok());
    assert!(checkpoints[16].verify_consistency_from(&checkpoints[old_size as usize], &proof).is_ok());
    // Postcard round-trip of consistency proof.
    let wire = encode_postcard(&proof).unwrap();
    let rt: MerkleConsistencyProof = decode_postcard(&wire).unwrap();
    assert_eq!(rt, proof);
    assert!(rt.verify_consistency(&roots[old_size as usize], &roots[16]).is_ok());
  }

  // 2. Bounded-capacity eviction: prove continuity across checkpoints without transferring full ledger.
  let mut bounded = IntegrityLedger::with_max_entries(4);
  let mut bounded_cps = Vec::new();
  for i in 0..10u64 {
    bounded.append(format!("e-{i}"), blake3_hash(&i.to_le_bytes())).unwrap();
    bounded_cps.push(bounded.sign_checkpoint_deterministic(kp.secret_key()).unwrap());
  }
  assert_eq!(bounded.evicted_count(), 6);
  // Consistency proofs from evicted_count (6), retained sizes (7, 8, 9), and peak-aligned evicted size (4) all verify.
  for old_size in [4u64, 6, 7, 8, 9, 10] {
    let proof = bounded.merkle_consistency_proof(old_size).unwrap();
    let old_cp = &bounded_cps[(old_size - 1) as usize];
    let new_cp = &bounded_cps[9];
    assert!(new_cp.verify_consistency_from(old_cp, &proof).is_ok());
  }
  // Inclusion proof verified directly against LedgerCheckpoint.
  let inc = bounded.merkle_inclusion_proof(8).unwrap();
  assert!(bounded_cps[9].verify_inclusion(&inc, &bounded.get(8).unwrap().entry_hash).is_ok());

  // 3. Tampering checks on consistency proofs: tampered old_root, new_root, proof hash, size rollback, and tampered checkpoint merkle_root.
  let proof_5_16 = full.merkle_consistency_proof(5).unwrap();
  assert!(matches!(proof_5_16.verify_consistency(&blake3_hash(b"bad-old"), &roots[16]), Err(IntegrityError::DigestMismatch { .. })));
  assert!(matches!(proof_5_16.verify_consistency(&roots[5], &blake3_hash(b"bad-new")), Err(IntegrityError::DigestMismatch { .. })));

  let mut bad_hash = proof_5_16.clone();
  bad_hash.hashes[0] = blake3_hash(b"bad-node");
  assert!(matches!(bad_hash.verify_consistency(&roots[5], &roots[16]), Err(IntegrityError::DigestMismatch { .. })));

  let mut bad_rollback = proof_5_16.clone();
  bad_rollback.old_size = 17;
  assert!(matches!(bad_rollback.verify_consistency(&roots[5], &roots[16]), Err(IntegrityError::SequenceMismatch { .. })));

  let mut bad_size = proof_5_16.clone();
  bad_size.new_size = 15;
  assert!(matches!(bad_size.verify_consistency(&roots[5], &roots[15]), Err(IntegrityError::DigestMismatch { .. })));

  // Forging merkle_root on a signed LedgerCheckpoint breaks ML-DSA-65 verification.
  let mut forged_cp = checkpoints[16].clone();
  forged_cp.merkle_root = blake3_hash(b"forged-merkle-root");
  assert_eq!(forged_cp.verify(&pol), Err(IntegrityError::VerificationFailed));
  assert!(matches!(full.verify_checkpoint(&forged_cp, &pol), Err(IntegrityError::DigestMismatch { .. })));
}

#[cfg(all(feature = "ledger", feature = "pqc"))]
#[test]
fn ledger_evicted_frontier_persists_across_roundtrips_checkpoints_and_proofs() {
  let kp = MlDsa65Keypair::from_seed(&[88; 32]);
  let pol = VerifyPolicy::with_public_key(kp.public_key());

  let mut full = IntegrityLedger::new();
  let mut bounded = IntegrityLedger::with_max_entries(4);
  let mut roots = vec![merkle_empty_root()];
  let mut checkpoints = vec![bounded.sign_checkpoint_deterministic(kp.secret_key()).unwrap()];

  // Step through zero (0..=4), single (5), and multiple (6..=11) evictions.
  for i in 0..11u64 {
    let payload = blake3_hash(&i.to_le_bytes());
    full.append(format!("ev-{i}"), payload).unwrap();
    bounded.append(format!("ev-{i}"), payload).unwrap();
    assert_eq!(bounded.merkle_root(), full.merkle_root());
    roots.push(bounded.merkle_root());
    checkpoints.push(bounded.sign_checkpoint_deterministic(kp.secret_key()).unwrap());

    let wire = bounded.to_postcard().unwrap();
    let rt = IntegrityLedger::from_postcard_verified(&wire).unwrap();
    assert_eq!(rt, bounded);
    assert_eq!(rt.merkle_root(), bounded.merkle_root());
    assert_eq!(rt.merkle_root_at(0), Some(merkle_empty_root()));
    assert_eq!(rt.merkle_root_at(rt.total_count()), Some(rt.merkle_root()));
    assert_eq!(rt.merkle_root_at(rt.total_count() + 1), None);

    // JSON serde round-trip also preserves evicted_frontier and merkle_root().
    let json_rt: IntegrityLedger = serde_json::from_str(&serde_json::to_string(&bounded).unwrap()).unwrap();
    assert_eq!(json_rt, bounded);
    assert_eq!(json_rt.merkle_root(), bounded.merkle_root());

    // Pre-persistence checkpoint verifies against reloaded ledger.
    let current_cp = checkpoints.last().unwrap();
    assert!(rt.verify_checkpoint(current_cp, &pol).is_ok());

    // Retained prefix roots, extensions, continuity, inclusion, and consistency proofs all pass post-reload.
    let evicted = rt.evicted_count();
    for k in evicted..=rt.total_count() {
      assert_eq!(rt.merkle_root_at(k), Some(roots[k as usize]));
      assert!(rt.verify_extends_checkpoint(&checkpoints[k as usize], &pol).is_ok());
      assert!(rt.verify_checkpoint_continuity(&checkpoints[k as usize], current_cp, &pol).is_ok());
      let cproof = rt.merkle_consistency_proof(k).unwrap();
      assert!(current_cp.verify_consistency_from(&checkpoints[k as usize], &cproof).is_ok());
    }
    for seq in evicted..rt.total_count() {
      let iproof = rt.merkle_inclusion_proof(seq).unwrap();
      let entry_hash = rt.get(seq).unwrap().entry_hash;
      assert!(iproof.verify_inclusion(&entry_hash, &rt.merkle_root()).is_ok());
      assert!(current_cp.verify_inclusion(&iproof, &entry_hash).is_ok());
    }
  }

  // PartialEq distinguishes ledgers with identical retained entries but different evicted_frontier peaks.
  let wire = bounded.to_postcard().unwrap();
  let (ev, anchor, mut peaks, entries): (u64, Blake3Hash, Vec<Blake3Hash>, Vec<LedgerEntry>) = decode_postcard(&wire).unwrap();
  assert!(!peaks.is_empty());
  peaks[0] = blake3_hash(b"mutated-peak");
  let altered_wire = encode_postcard(&(ev, anchor, &peaks, &entries)).unwrap();
  let altered = IntegrityLedger::from_postcard_verified(&altered_wire).unwrap();
  assert_ne!(altered, bounded);
  assert_ne!(altered.merkle_root(), bounded.merkle_root());
  assert!(matches!(altered.verify_checkpoint(checkpoints.last().unwrap(), &pol), Err(IntegrityError::DigestMismatch { .. })));
}

#[cfg(feature = "ledger")]
#[test]
fn ledger_rejects_mismatched_evicted_peaks_and_oversized_proof_hashes() {
  let mut ledger = IntegrityLedger::with_max_entries(2);
  for i in 0..5u64 {
    ledger.append(format!("k-{i}"), blake3_hash(&i.to_le_bytes())).unwrap();
  }
  assert_eq!(ledger.evicted_count(), 3); // popcount(3) == 2
  let wire = ledger.to_postcard().unwrap();
  let (ev, anchor, peaks, entries): (u64, Blake3Hash, Vec<Blake3Hash>, Vec<LedgerEntry>) = decode_postcard(&wire).unwrap();
  assert_eq!(peaks.len(), 2);

  // 1. Non-empty peaks when evicted_count == 0 rejected by both verified and serde decoders.
  let empty_bad_peaks = encode_postcard(&(0u64, Blake3Hash::ZERO, vec![blake3_hash(b"extra")], Vec::<LedgerEntry>::new())).unwrap();
  assert!(matches!(IntegrityLedger::from_postcard_verified(&empty_bad_peaks), Err(IntegrityError::Serialization(_))));
  assert_eq!(decode_postcard::<IntegrityLedger>(&empty_bad_peaks), Err(PostcardError::SerdeDeCustom));

  // 2. Mismatched peak counts (0, 1, 3 for evicted_count == 3) rejected by both verified and serde decoders.
  for wrong_len in [0usize, 1, 3] {
    let wrong_peaks = vec![blake3_hash(b"p"); wrong_len];
    let bad_wire = encode_postcard(&(ev, anchor, &wrong_peaks, &entries)).unwrap();
    assert!(matches!(IntegrityLedger::from_postcard_verified(&bad_wire), Err(IntegrityError::Serialization(_))));
    assert_eq!(decode_postcard::<IntegrityLedger>(&bad_wire), Err(PostcardError::SerdeDeCustom));
    let bad_json = serde_json::to_string(&(ev, anchor, &wrong_peaks, &entries)).unwrap();
    assert!(serde_json::from_str::<IntegrityLedger>(&bad_json).unwrap_err().is_data());
  }

  // 3. Peak count exceeding MAX_MERKLE_PROOF_LEN (64) rejected fail-fast with LimitExceeded.
  let too_many_peaks = vec![Blake3Hash::ZERO; 65];
  let oversized_peaks_wire = encode_postcard(&(ev, anchor, &too_many_peaks, &entries)).unwrap();
  assert_eq!(IntegrityLedger::from_postcard_verified(&oversized_peaks_wire), Err(IntegrityError::LimitExceeded { kind: "ledger evicted frontier peaks", limit: 64, actual: 65 }));
  assert_eq!(decode_postcard::<IntegrityLedger>(&oversized_peaks_wire), Err(PostcardError::SerdeDeCustom));

  // 4. Oversized MerkleInclusionProof and MerkleConsistencyProof hash vectors (> 64) rejected during deserialization.
  let oversized_hashes = vec![Blake3Hash::ZERO; 65];
  let inc_wire = encode_postcard(&(0u64, 100u64, &oversized_hashes)).unwrap();
  assert_eq!(decode_postcard::<cordis_integrity::MerkleInclusionProof>(&inc_wire), Err(PostcardError::SerdeDeCustom));
  let con_wire = encode_postcard(&(10u64, 100u64, &oversized_hashes)).unwrap();
  assert_eq!(decode_postcard::<cordis_integrity::MerkleConsistencyProof>(&con_wire), Err(PostcardError::SerdeDeCustom));
}

#[cfg(all(feature = "ledger", feature = "pqc"))]
#[test]
fn ledger_continuity_rejects_tampered_prefix_merkle_root() {
  let kp = MlDsa65Keypair::from_seed(&[89; 32]);
  let pol = VerifyPolicy::with_public_key(kp.public_key());

  let mut ledger = IntegrityLedger::with_max_entries(4);
  for i in 0..3u64 {
    ledger.append(format!("a-{i}"), blake3_hash(&i.to_le_bytes())).unwrap();
  }
  let cp_early = ledger.sign_checkpoint_deterministic(kp.secret_key()).unwrap();
  for i in 3..6u64 {
    ledger.append(format!("a-{i}"), blake3_hash(&i.to_le_bytes())).unwrap();
  }
  let cp_mid = ledger.sign_checkpoint_deterministic(kp.secret_key()).unwrap();
  ledger.append("a-6", blake3_hash(&6u64.to_le_bytes())).unwrap();
  let cp_late = ledger.sign_checkpoint_deterministic(kp.secret_key()).unwrap();

  // Baseline valid continuity checks pass.
  assert!(ledger.verify_extends_checkpoint(&cp_early, &pol).is_ok());
  assert!(ledger.verify_checkpoint_continuity(&cp_early, &cp_mid, &pol).is_ok());
  assert!(ledger.verify_checkpoint_continuity(&cp_mid, &cp_late, &pol).is_ok());

  // Craft a validly signed checkpoint with matching entry_count and head_hash, but a forged merkle_root.
  let resign_with_root = |base: &LedgerCheckpoint, bad_root: Blake3Hash| -> LedgerCheckpoint {
    let mut forged = base.clone();
    forged.merkle_root = bad_root;
    let payload = LedgerCheckpoint::signing_payload_with_merkle_root(forged.version, &forged.origin, forged.entry_count, &forged.head_hash, &forged.merkle_root, &forged.key_id);
    forged.signature = kp.secret_key().sign_deterministic(payload.as_bytes(), b"cordis:integrity:ledger-checkpoint:v1").unwrap();
    forged
  };

  let forged_early = resign_with_root(&cp_early, blake3_hash(b"forged-early-root"));
  let forged_mid = resign_with_root(&cp_mid, blake3_hash(b"forged-mid-root"));
  let forged_late = resign_with_root(&cp_late, blake3_hash(b"forged-late-root"));

  // Standalone signature verification passes because the forged checkpoint was validly signed,
  // proving that DigestMismatch comes from ledger prefix Merkle root re-verification.
  assert!(forged_early.verify(&pol).is_ok());
  assert!(forged_mid.verify(&pol).is_ok());
  assert!(forged_late.verify(&pol).is_ok());

  assert!(matches!(ledger.verify_extends_checkpoint(&forged_early, &pol), Err(IntegrityError::DigestMismatch { .. })));
  assert!(matches!(ledger.verify_extends_checkpoint(&forged_late, &pol), Err(IntegrityError::DigestMismatch { .. })));
  assert!(matches!(ledger.verify_checkpoint_continuity(&forged_early, &cp_late, &pol), Err(IntegrityError::DigestMismatch { .. })));
  assert!(matches!(ledger.verify_checkpoint_continuity(&cp_early, &forged_mid, &pol), Err(IntegrityError::DigestMismatch { .. })));
  assert!(matches!(ledger.verify_checkpoint_continuity(&cp_early, &forged_late, &pol), Err(IntegrityError::DigestMismatch { .. })));
  assert!(matches!(ledger.verify_checkpoint_continuity(&forged_mid, &forged_mid, &pol), Err(IntegrityError::DigestMismatch { .. })));
}
