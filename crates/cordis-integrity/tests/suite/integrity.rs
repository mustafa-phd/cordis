#[cfg(feature = "pqc")]
use std::collections::BTreeMap;
#[cfg(any(feature = "hash", feature = "pqc"))]
use std::collections::BTreeSet;
#[cfg(feature = "hash")]
use std::collections::HashMap;
#[cfg(feature = "std")]
use std::path::Path;

use cordis_integrity::PostcardError;
#[cfg(feature = "c2sp")]
use cordis_integrity::WitnessCosignature;
use cordis_integrity::codec::{
  DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, PostcardCodec, PostcardDecodeError, decode_hex_array, decode_hex_bytes, decode_postcard, decode_postcard_bounded,
  decode_postcard_with_limits, encode_hex_lower, encode_hex_lower_stack, encode_postcard, hex_nibble,
};
#[cfg(feature = "hash")]
use cordis_integrity::{BLAKE3_HASH_LEN, Blake3HashFlavor, constant_time_eq_32, constant_time_eq_bytes};
#[cfg(any(feature = "hash", feature = "ledger", feature = "pqc"))]
use cordis_integrity::{Blake3Hash, IntegrityError};
#[cfg(any(feature = "hash", feature = "ledger"))]
use cordis_integrity::{Blake3Hasher, blake3_hash};
#[cfg(feature = "pqc")]
use cordis_integrity::{
  C2spKeyType, KeyRoles, ML_DSA_65_MAX_CONTEXT_LEN, ML_DSA_65_PUBLIC_KEY_LEN, ML_DSA_65_SECRET_KEY_LEN, ML_DSA_65_SIGNATURE_LEN, ML_KEM_768_CIPHERTEXT_LEN, ML_KEM_768_PUBLIC_KEY_LEN,
  ML_KEM_768_SECRET_KEY_LEN, ML_KEM_768_SEED_LEN, ML_KEM_768_SESSION_KEY_LEN, MlDsa65Keypair, MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature, MlKem768Ciphertext, MlKem768Keypair,
  MlKem768PublicKey, MlKem768SecretKey, MlKem768SessionKey, RootCounterSignature, SignedEnvelope, TRUST_STORE_UPDATE_VERSION, TrustStore, TrustStoreUpdate, Zeroizing,
};
#[cfg(feature = "ledger")]
use cordis_integrity::{
  DEFAULT_LEDGER_MAX_ENTRIES, IntegrityLedger, LedgerEntry, LedgerLimits, MerkleConsistencyProof, MerkleFrontier, merkle_empty_root, merkle_leaf_hash, merkle_node_hash, verify_consistency,
  verify_inclusion,
};
#[cfg(all(feature = "ledger", feature = "pqc"))]
use cordis_integrity::{DEFAULT_LEDGER_ORIGIN, LedgerCheckpoint, MAX_LEDGER_ORIGIN_BYTES, VerifyPolicy};

#[cfg(any(feature = "ledger", feature = "pqc"))]
const ABOVE_U32_MAX_VARINT: [u8; 5] = [0x80, 0x80, 0x80, 0x80, 0x10];
#[cfg(any(feature = "ledger", feature = "pqc"))]
const U64_MAX_VARINT: [u8; 10] = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01];
#[cfg(any(feature = "ledger", feature = "pqc"))]
const ABOVE_U64_MAX_VARINT: [u8; 10] = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02];

#[cfg(any(feature = "ledger", feature = "pqc"))]
fn assert_usize_overflow_res<T: std::fmt::Debug>(res: &Result<T, IntegrityError>, expected_u64: u64, expected_kind: &str) {
  #[cfg(target_pointer_width = "32")]
  {
    let _ = (expected_u64, expected_kind);
    assert!(matches!(res, Err(IntegrityError::Serialization(m)) if m.contains("varint overflow")));
  }
  #[cfg(target_pointer_width = "64")]
  {
    let expected_actual = usize::try_from(expected_u64).unwrap();
    assert!(matches!(res, Err(IntegrityError::LimitExceeded { kind, actual, .. }) if *kind == expected_kind && *actual == expected_actual));
  }
}

#[cfg(any(feature = "ledger", feature = "pqc"))]
fn concat(parts: &[&[u8]]) -> Vec<u8> {
  let mut out = Vec::with_capacity(parts.iter().map(|p| p.len()).sum());
  for p in parts {
    out.extend_from_slice(p);
  }
  out
}

#[cfg(feature = "pqc")]
use crate::common::kp;

#[cfg(feature = "pqc")]
fn flip_sig(sig: &MlDsa65Signature) -> MlDsa65Signature {
  let mut b = *sig.as_bytes();
  b[0] ^= 0xFF;
  MlDsa65Signature::from_bytes(b)
}

#[cfg(feature = "pqc")]
fn padded(prefix: &[u8], extra: usize) -> Vec<u8> {
  let mut v = prefix.to_vec();
  v.resize(prefix.len() + extra, 0);
  v
}

#[cfg(feature = "pqc")]
fn simple_digest(v: u16, k: &Blake3Hash, body: &String) -> Blake3Hash {
  let mut h = Blake3Hasher::new();
  h.update(&v.to_le_bytes()).update(k.as_bytes()).update(body.as_bytes());
  h.finalize()
}

#[cfg(feature = "pqc")]
const EMPTY_DELEGATIONS: &[()] = &[];

#[cfg(feature = "pqc")]
fn build_store_wire(pk: &MlDsa65PublicKey, f: [&[u8]; 8]) -> Vec<u8> {
  concat(&[f[0], f[1], pk.as_bytes(), f[2], f[3], &[1], f[4], &[1], f[5], f[6], f[7], &[KeyRoles::ROOT.bits()], &[0], &[0], &[1]])
}

#[cfg(all(feature = "ledger", feature = "pqc"))]
fn build_cp_wire(cp: &LedgerCheckpoint, ver: &[u8], origin_len: &[u8], entry_count: &[u8], sig_len: &[u8]) -> Vec<u8> {
  concat(&[ver, cp.key_id.as_bytes(), origin_len, b"abc", entry_count, cp.head_hash.as_bytes(), cp.merkle_root.as_bytes(), sig_len, cp.signature.as_slice()])
}

#[cfg(all(feature = "ledger", feature = "pqc"))]
fn cp_payload_ref(cp: &LedgerCheckpoint, origin: &str) -> Blake3Hash {
  let mut h = Blake3Hasher::new();
  h.update(b"cordis:integrity:ledger-checkpoint:v1\0")
    .update(&cp.version.to_le_bytes())
    .update(&cp.entry_count.to_le_bytes())
    .update(cp.head_hash.as_bytes())
    .update(cp.merkle_root.as_bytes())
    .update(cp.key_id.as_bytes())
    .update_len_prefixed(origin.as_bytes());
  h.finalize()
}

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

  let mut trailing = bytes.clone();
  trailing.push(0xFF);
  assert_eq!(Sample::from_postcard_bounded(&trailing), Err(PostcardDecodeError::TrailingBytes { count: 1 }));
  assert_eq!(Sample::from_postcard(&trailing), Err(PostcardError::DeserializeBadEncoding));
  assert_eq!(Sample::from_postcard_with_limits(&bytes, 2, DEFAULT_MAX_POSTCARD_DEPTH), Err(PostcardDecodeError::PayloadTooLarge { actual: bytes.len(), max: 2 }));
  assert_eq!(decode_postcard_with_limits::<Sample>(&bytes, DEFAULT_MAX_POSTCARD_BYTES, 0), Err(PostcardDecodeError::DepthExceeded { max: 0 }));

  assert_eq!(encode_hex_lower(&[0x00, 0xAB, 0xFF]), "00abff");
  assert_eq!(encode_hex_lower(&[]), "");
  const STACK_HEX_CONST: [u8; 6] = encode_hex_lower_stack::<3, 6>(&[0x00, 0xAB, 0xFF]);
  assert_eq!(&STACK_HEX_CONST, b"00abff");
  assert_eq!(encode_hex_lower_stack::<0, 0>(&[]), [0u8; 0]);
  assert_eq!(&encode_hex_lower_stack::<8, 16>(&[0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF]), b"0123456789abcdef");
  let bytes16 = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
  assert_eq!(encode_hex_lower_stack::<16, 32>(&bytes16).as_slice(), encode_hex_lower(&bytes16).as_bytes());
  let bytes32 = [0xA5u8; 32];
  assert_eq!(encode_hex_lower_stack::<32, 64>(&bytes32).as_slice(), encode_hex_lower(&bytes32).as_bytes());
  assert_eq!(decode_hex_array::<3>("00AbFf").unwrap(), [0x00, 0xAB, 0xFF]);
  assert_eq!(decode_hex_bytes("deadbeef").unwrap(), vec![0xDE, 0xAD, 0xBE, 0xEF]);
  assert_eq!(decode_hex_bytes("").unwrap(), Vec::<u8>::new());
  assert!(decode_hex_array::<3>("00ab").unwrap_err().contains("expected 6 hex chars, got 4"));
  assert!(decode_hex_bytes("abc").unwrap_err().contains("expected even number of hex chars"));
  assert!(decode_hex_bytes("zz").unwrap_err().contains("offset 0"));
  assert!(decode_hex_array::<2>("0a1z").unwrap_err().contains("offset 3"));
  assert!(decode_hex_array::<2>("0az1").unwrap_err().contains("offset 2"));
  for b in 0u8..=255 {
    let expected = match b {
      b'0'..=b'9' => Some(b - b'0'),
      b'a'..=b'f' => Some(b - b'a' + 10),
      b'A'..=b'F' => Some(b - b'A' + 10),
      _ => None,
    };
    assert_eq!(hex_nibble(b), expected);
  }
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

  let (mut a, mut b) = (Blake3Hasher::new(), Blake3Hasher::new());
  a.update_len_prefixed(b"ab").update_len_prefixed(b"c");
  b.update_len_prefixed(b"a").update_len_prefixed(b"bc");
  assert_ne!(a.finalize(), b.finalize());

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
  let map = HashMap::from([(h1, 1), (h2, 2)]);
  assert_eq!(map.get(&h1), Some(&1));
  assert_eq!(BTreeSet::from([h2, h1, Blake3Hash::ZERO]).len(), 3);
}

#[cfg(feature = "hash")]
#[test]
fn constant_time_eq_bytes_handles_equal_diff_and_length_mismatch() {
  assert!(constant_time_eq_bytes(b"", b""));
  assert!(constant_time_eq_bytes(b"secret-key-material", b"secret-key-material"));
  assert!(!constant_time_eq_bytes(b"", b"a"));
  assert!(!constant_time_eq_bytes(b"a", b""));
  assert!(!constant_time_eq_bytes(b"secret", b"secret!"));
  assert!(!constant_time_eq_bytes(b"secret!", b"secret"));

  let base = [0x5Au8; 64];
  for idx in [0usize, 1, 31, 32, 63] {
    let mut flipped = base;
    flipped[idx] ^= 1;
    assert!(!constant_time_eq_bytes(&base, &flipped), "single-bit flip at index {idx} must compare unequal");
  }
}

#[cfg(feature = "hash")]
#[test]
fn blake3_hasher_new_keyed_matches_blake3_and_isolates_keys() {
  let key_a = [0x42u8; BLAKE3_HASH_LEN];
  let mut key_b = key_a;
  key_b[31] ^= 1;

  let mut keyed = Blake3Hasher::new_keyed(&key_a);
  keyed.update(b"cordis-server:signed-cookie:v2\0").update_len_prefixed(b"sid").update_len_prefixed(b"tok_123");
  let digest_a = keyed.finalize();

  let mut raw_msg = Vec::new();
  raw_msg.extend_from_slice(b"cordis-server:signed-cookie:v2\0");
  raw_msg.extend_from_slice(&(3u64).to_le_bytes());
  raw_msg.extend_from_slice(b"sid");
  raw_msg.extend_from_slice(&(7u64).to_le_bytes());
  raw_msg.extend_from_slice(b"tok_123");

  assert_eq!(digest_a, Blake3Hash::from_bytes(*blake3::keyed_hash(&key_a, &raw_msg).as_bytes()));
  assert_ne!(digest_a, blake3_hash(&raw_msg));

  let mut keyed_b = Blake3Hasher::new_keyed(&key_b);
  keyed_b.update(&raw_msg);
  assert_ne!(digest_a, keyed_b.finalize());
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
  let expected = blake3_hash(&wire);

  let (mut hm, mut hf, mut hu) = (Blake3Hasher::new(), Blake3Hasher::new(), Blake3Hasher::new());
  hm.update_postcard(&payload).unwrap();
  postcard::serialize_with_flavor(&payload, Blake3HashFlavor::new(&mut hf)).unwrap();
  hu.update_postcard("unsized-str").unwrap();
  assert_eq!(hm.finalize(), expected);
  assert_eq!(hf.finalize(), expected);
  assert_eq!(hu.finalize(), blake3_hash(&postcard::to_allocvec("unsized-str").unwrap()));

  const DOMAIN: &[u8] = b"cordis:integrity:test:v1\0";
  let mut ed = Blake3Hasher::new();
  ed.update(DOMAIN).update(&wire);
  let expected_dom = ed.finalize();
  assert_ne!(expected_dom, expected);

  let (mut hdm, mut hdf) = (Blake3Hasher::new(), Blake3Hasher::new());
  hdm.update(DOMAIN);
  hdm.update_postcard(&payload).unwrap();
  hdf.update(DOMAIN);
  postcard::serialize_with_flavor(&payload, Blake3HashFlavor::new(&mut hdf)).unwrap();
  assert_eq!(hdm.finalize(), expected_dom);
  assert_eq!(hdf.finalize(), expected_dom);

  struct FailingSerialize;
  impl serde::Serialize for FailingSerialize {
    fn serialize<S: serde::Serializer>(&self, _: S) -> Result<S::Ok, S::Error> {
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
  ledger.append("b", blake3_hash(b"2")).unwrap();
  ledger.append_postcard("c", &42u32).unwrap();
  assert_eq!((ledger.len(), ledger.total_count(), ledger.evicted_count()), (3, 3, 0));
  assert!(ledger.verify().is_ok());

  let e0_hash = ledger.get(0).unwrap().entry_hash;
  ledger.append("d", blake3_hash(b"4")).unwrap();
  assert_eq!((ledger.len(), ledger.evicted_count(), ledger.anchor_prev_hash()), (3, 1, e0_hash));
  assert!(ledger.get(0).is_none());
  assert_eq!(ledger.get(3).unwrap().kind, "d");
  assert_eq!(ledger.head(), ledger.get(3).unwrap().entry_hash);

  let bytes = ledger.to_postcard().unwrap();
  let rt = IntegrityLedger::from_postcard_verified(&bytes).unwrap();
  assert_eq!(rt, ledger);
  assert!(rt.is_verified());

  let (ev, anchor, peaks, mut entries): (u64, Blake3Hash, Vec<Blake3Hash>, Vec<LedgerEntry>) = decode_postcard(&bytes).unwrap();
  entries[1].kind = "tampered".into();
  assert!(matches!(IntegrityLedger::from_postcard_verified(&encode_postcard(&(ev, anchor, &peaks, &entries)).unwrap()), Err(IntegrityError::EntryHashMismatch { index: 1, .. })));

  let bad_anchor = encode_postcard(&(0u64, blake3_hash(b"x"), Vec::<Blake3Hash>::new(), Vec::<LedgerEntry>::new())).unwrap();
  assert!(matches!(IntegrityLedger::from_postcard_verified(&bad_anchor), Err(IntegrityError::BrokenLink { index: 0, .. })));
  let bad_empty = encode_postcard(&(1u64, blake3_hash(b"x"), vec![blake3_hash(b"p0")], Vec::<LedgerEntry>::new())).unwrap();
  assert!(matches!(IntegrityLedger::from_postcard_verified(&bad_empty), Err(IntegrityError::SequenceMismatch { index: 0, .. })));

  let mut ovf = IntegrityLedger::new();
  ovf.append("a", blake3_hash(b"1")).unwrap();
  let mut ovf_e = ovf.get(0).unwrap().clone();
  ovf_e.seq = u64::MAX;
  let ovf_wire = encode_postcard(&(u64::MAX, ovf_e.prev_hash, vec![Blake3Hash::ZERO; 64], vec![ovf_e])).unwrap();
  assert_eq!(IntegrityLedger::from_postcard_verified(&ovf_wire), Err(IntegrityError::SequenceMismatch { index: 1, expected: u64::MAX, actual: u64::MAX }));

  let limits = LedgerLimits { max_entries: 2, max_bytes: 256, max_kind_bytes: 8 };
  let mut lim = IntegrityLedger::with_limits(limits);
  let over = Err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: 8, actual: 9 });
  assert_eq!(lim.append("123456789", blake3_hash(b"x")).map(|_| ()), over);
  assert!(lim.is_empty());
  assert!(matches!(IntegrityLedger::from_postcard_verified_with_limits(&bytes, limits), Err(IntegrityError::LimitExceeded { .. })));

  let mut tight = IntegrityLedger::with_limits(LedgerLimits { max_entries: 16, max_bytes: 150, max_kind_bytes: 1024 });
  let payload = (42u64, "nested".to_owned(), vec![1u8, 2, 3, 4, 5]);
  assert_eq!(tight.append_postcard("short", &payload).unwrap().payload_hash, blake3_hash(&encode_postcard(&payload).unwrap()));
  assert!(tight.to_postcard().is_ok());
  tight.append("second", blake3_hash(b"2")).unwrap();
  assert!(matches!(tight.to_postcard(), Err(IntegrityError::LimitExceeded { kind: "ledger bytes", limit: 150, .. })));

  let mut kind_ledger = IntegrityLedger::new();
  for (ch, n) in [("a", 256), ("b", 257), ("c", 1024)] {
    kind_ledger.append(ch.repeat(n), blake3_hash(&n.to_le_bytes())).unwrap();
  }
  assert_eq!(IntegrityLedger::from_postcard_verified(&kind_ledger.to_postcard().unwrap()).unwrap(), kind_ledger);
}

#[cfg(feature = "ledger")]
#[test]
fn ledger_streaming_decode_bounds_and_serde_json() {
  let big_kind = encode_postcard(&"k".repeat(1025)).unwrap();
  let stream = concat(&[&[0x00], Blake3Hash::ZERO.as_bytes(), &[0x00, 0x02, 0x00], Blake3Hash::ZERO.as_bytes(), Blake3Hash::ZERO.as_bytes(), &big_kind]);
  assert_eq!(IntegrityLedger::from_postcard_verified(&stream), Err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: 1024, actual: 1025 }));

  let mut sample = IntegrityLedger::new();
  for i in 0..4u8 {
    sample.append("ok", blake3_hash(&[i])).unwrap();
  }
  let tight = LedgerLimits { max_entries: 2, ..LedgerLimits::default() };
  assert_eq!(IntegrityLedger::from_postcard_verified_with_limits(&sample.to_postcard().unwrap(), tight), Err(IntegrityError::LimitExceeded { kind: "ledger entries", limit: 2, actual: 4 }));

  let mut ledger = IntegrityLedger::new();
  let mut entry = ledger.append("audit", blake3_hash(b"p")).unwrap().clone();
  assert_eq!(serde_json::from_str::<LedgerEntry>(&serde_json::to_string(&entry).unwrap()).unwrap(), entry);
  assert_eq!(serde_json::from_str::<IntegrityLedger>(&serde_json::to_string(&ledger).unwrap()).unwrap(), ledger);
  entry.kind = "x".repeat(1025);
  assert!(serde_json::from_str::<LedgerEntry>(&serde_json::to_string(&entry).unwrap()).unwrap_err().to_string().contains("ledger entry kind bytes"));
}

#[cfg(feature = "ledger")]
#[test]
fn ledger_prefix_continuity_detects_rollback_truncation_fork_and_tamper() {
  let mut ledger = IntegrityLedger::with_max_entries(3);
  assert_eq!((ledger.head_at(0), ledger.head_at(1)), (Some(Blake3Hash::ZERO), None));
  assert!(ledger.verify_prefix(0, &Blake3Hash::ZERO).is_ok());
  assert!(matches!(ledger.verify_prefix(0, &blake3_hash(b"bogus")), Err(IntegrityError::DigestMismatch { .. })));

  ledger.append("e0", blake3_hash(b"0")).unwrap();
  ledger.append("e1", blake3_hash(b"1")).unwrap();
  let h2 = ledger.head();
  assert_eq!(ledger.head_at(2), Some(h2));
  assert!(ledger.verify_prefix(0, &Blake3Hash::ZERO).is_ok() && ledger.verify_prefix(2, &h2).is_ok());
  assert!(matches!(ledger.verify_prefix(3, &h2), Err(IntegrityError::SequenceMismatch { expected: 3, actual: 2, .. })));

  for (k, p) in [("e2", b"2"), ("e3", b"3"), ("e4", b"4")] {
    ledger.append(k, blake3_hash(p)).unwrap();
  }
  assert_eq!((ledger.evicted_count(), ledger.head_at(2), ledger.head_at(1)), (2, Some(h2), None));
  assert!(ledger.verify_prefix(2, &h2).is_ok());
  assert!(matches!(ledger.verify_prefix(0, &Blake3Hash::ZERO), Err(IntegrityError::SequenceMismatch { expected: 0, actual: 2, .. })));
  assert!(matches!(ledger.verify_prefix(1, &blake3_hash(b"x")), Err(IntegrityError::SequenceMismatch { expected: 1, actual: 2, .. })));

  ledger.append("e5", blake3_hash(b"5")).unwrap();
  assert_eq!(ledger.evicted_count(), 3);
  assert!(matches!(ledger.verify_prefix(2, &h2), Err(IntegrityError::SequenceMismatch { expected: 2, actual: 3, .. })));

  let mut forked = IntegrityLedger::new();
  for (k, p) in [("e0", b"0"), ("e1-fork", b"1"), ("e2", b"2")] {
    forked.append(k, blake3_hash(p)).unwrap();
  }
  assert!(matches!(forked.verify_prefix(2, &h2), Err(IntegrityError::DigestMismatch { .. })));

  let mut clean = IntegrityLedger::new();
  clean.append("a", blake3_hash(b"a")).unwrap();
  clean.append("b", blake3_hash(b"b")).unwrap();
  let h1 = clean.head_at(1).unwrap();
  let tampered: IntegrityLedger = serde_json::from_str(&serde_json::to_string(&clean).unwrap().replace("\"b\"", "\"x\"")).unwrap();
  assert!(matches!(tampered.verify_prefix(1, &h1), Err(IntegrityError::EntryHashMismatch { index: 1, .. })));
}

#[cfg(feature = "ledger")]
#[test]
fn ledger_append_rejects_oversized_kind_and_u64_max_overflow_without_mutating() {
  let mut ledger = IntegrityLedger::with_limits(LedgerLimits { max_entries: 4, max_bytes: 1024, max_kind_bytes: 6 });
  assert_eq!(ledger.append("1234567", blake3_hash(b"oversized")), Err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: 6, actual: 7 }));
  assert!(ledger.is_empty() && ledger.total_count() == 0);
  assert!(ledger.append("123456", blake3_hash(b"exact")).is_ok());
  assert_eq!((ledger.len(), ledger.get(0).unwrap().kind.as_str()), (1, "123456"));

  let (evicted, anchor, payload_hash, kind) = (u64::MAX - 1, blake3_hash(b"anchor-near-max"), blake3_hash(b"last-payload"), "last".to_owned());
  let mut h = Blake3Hasher::new();
  h.update(b"cordis:integrity:ledger:v1\0").update(&evicted.to_le_bytes()).update(anchor.as_bytes()).update(payload_hash.as_bytes()).update_len_prefixed(kind.as_bytes());
  let last = LedgerEntry { seq: evicted, prev_hash: anchor, payload_hash, kind, entry_hash: h.finalize() };
  let wire = encode_postcard(&(evicted, anchor, vec![Blake3Hash::ZERO; 63], vec![last.clone()])).unwrap();

  let mut at_max = IntegrityLedger::from_postcard_verified(&wire).unwrap();
  assert_eq!(at_max.total_count(), u64::MAX);
  let head_before = at_max.head();
  assert_eq!(at_max.append("overflow", blake3_hash(b"ovf")), Err(IntegrityError::SequenceMismatch { index: 1, expected: u64::MAX, actual: u64::MAX }));
  assert_eq!((at_max.len(), at_max.evicted_count(), at_max.head(), at_max.get(evicted)), (1, evicted, head_before, Some(&last)));
}

#[cfg(feature = "ledger")]
#[test]
fn ledger_direct_postcard_codec_matches_serde_wire_and_rejects_malformed_inputs() {
  let mut ledger = IntegrityLedger::with_max_entries(4);
  for i in 0..6u8 {
    ledger.append(if i % 2 == 0 { format!("k-{i}") } else { "x".repeat(300) }, blake3_hash(&[i])).unwrap();
  }
  let direct = ledger.to_postcard().unwrap();
  assert_eq!(direct, encode_postcard(&ledger).unwrap());
  assert_eq!(IntegrityLedger::from_postcard_verified(&direct).unwrap(), ledger);

  let mut trailing = direct.clone();
  trailing.push(0x00);
  let mut ovf = [0x80u8; 10];
  ovf[9] = 0x02;
  let bad_utf8 = concat(&[&[0x00], Blake3Hash::ZERO.as_bytes(), &[0x00, 0x01, 0x00], Blake3Hash::ZERO.as_bytes(), Blake3Hash::ZERO.as_bytes(), &[0x02, 0xFF, 0xFE], Blake3Hash::ZERO.as_bytes()]);
  for bad in [trailing.as_slice(), &direct[..direct.len() - 1], &[0x80u8; 10], &ovf, &bad_utf8] {
    assert!(matches!(IntegrityLedger::from_postcard_verified(bad), Err(IntegrityError::Serialization(_))));
  }
}

#[cfg(feature = "ledger")]
#[test]
fn ledger_zero_bound_and_normalized_limits() {
  assert_eq!(IntegrityLedger::with_max_entries(0).max_entries(), 1);
  assert_eq!(IntegrityLedger::with_max_entries(usize::MAX).max_entries(), DEFAULT_LEDGER_MAX_ENTRIES);

  let zero_entries = LedgerLimits { max_entries: 0, ..LedgerLimits::default() };
  let mut one = IntegrityLedger::with_limits(zero_entries);
  assert_eq!((one.limits().max_entries, one.max_entries()), (1, 1));
  let e0_hash = one.append("first", blake3_hash(b"0")).unwrap().entry_hash;
  let one_wire = one.to_postcard().unwrap();
  let e1_hash = one.append("second", blake3_hash(b"1")).unwrap().entry_hash;
  assert_eq!((one.len(), one.evicted_count(), one.anchor_prev_hash(), one.head()), (1, 1, e0_hash, e1_hash));
  assert!(one.verify().is_ok());

  let rt_one = IntegrityLedger::from_postcard_verified_with_limits(&one_wire, zero_entries).unwrap();
  assert_eq!((rt_one.limits().max_entries, rt_one.len()), (1, 1));

  let mut two = IntegrityLedger::new();
  two.append("a", blake3_hash(b"a")).unwrap();
  two.append("b", blake3_hash(b"b")).unwrap();
  assert_eq!(IntegrityLedger::from_postcard_verified_with_limits(&two.to_postcard().unwrap(), zero_entries), Err(IntegrityError::LimitExceeded { kind: "ledger entries", limit: 1, actual: 2 }));

  let zero_bytes = LedgerLimits { max_bytes: 0, ..LedgerLimits::default() };
  let empty_zb = IntegrityLedger::with_limits(zero_bytes);
  let empty_wire = IntegrityLedger::new().to_postcard().unwrap();
  let zb_err = Err(IntegrityError::LimitExceeded { kind: "ledger bytes", limit: 0, actual: empty_wire.len() });
  assert_eq!((empty_zb.limits().max_bytes, empty_zb.to_postcard()), (0, zb_err.clone()));
  assert_eq!(IntegrityLedger::from_postcard_verified_with_limits(&empty_wire, zero_bytes).map(|_| ()), zb_err.map(|_| ()));
  assert!(matches!(IntegrityLedger::from_postcard_verified_with_limits(&[], zero_bytes), Err(IntegrityError::Serialization(_))));

  let zero_kind = LedgerLimits { max_kind_bytes: 0, ..LedgerLimits::default() };
  let mut zk = IntegrityLedger::with_limits(zero_kind);
  let zk_err = Err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: 0, actual: 1 });
  assert_eq!(zk.limits().max_kind_bytes, 0);
  assert_eq!(zk.append("a", blake3_hash(b"1")).map(|_| ()), zk_err);
  assert_eq!(zk.append_postcard("a", &1u8).map(|_| ()), zk_err);
  assert!(zk.is_empty());
  assert!(zk.append("", blake3_hash(b"empty")).is_ok() && zk.append_postcard("", &7u32).is_ok());
  assert_eq!(IntegrityLedger::from_postcard_verified_with_limits(&zk.to_postcard().unwrap(), zero_kind).unwrap(), zk);
  assert_eq!(IntegrityLedger::from_postcard_verified_with_limits(&one_wire, zero_kind), Err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: 0, actual: 5 }));

  let mut az = IntegrityLedger::with_limits(LedgerLimits { max_entries: 0, max_bytes: 0, max_kind_bytes: 0 });
  assert_eq!(az.limits(), LedgerLimits { max_entries: 1, max_bytes: 0, max_kind_bytes: 0 });
  assert!(matches!(az.append("x", blake3_hash(b"x")), Err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: 0, actual: 1 })));
  assert!(az.append("", blake3_hash(b"0")).is_ok() && az.append("", blake3_hash(b"1")).is_ok());
  assert_eq!((az.len(), az.evicted_count()), (1, 1));
  assert!(matches!(az.to_postcard(), Err(IntegrityError::LimitExceeded { kind: "ledger bytes", limit: 0, .. })));
}

#[cfg(feature = "pqc")]
#[test]
fn ml_dsa_65_keys_signing_zeroize_and_serde_bounds() {
  let k = kp(0x42);
  let (pk, sk) = (k.public_key(), k.secret_key());
  assert_eq!(pk.key_id(), sk.key_id());
  assert_eq!(MlDsa65PublicKey::try_from_slice(pk.as_bytes()).unwrap(), *pk);

  let sig = sk.sign_deterministic(b"msg", b"ctx").unwrap();
  assert!(pk.verify(b"msg", &sig, b"ctx") && pk.verify_strict(b"msg", &sig, b"ctx").is_ok() && !pk.verify(b"tampered", &sig, b"ctx"));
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

  assert_eq!(format!("{sk:?}"), "MlDsa65SecretKey { bytes: \"[REDACTED]\" }");
  let mut sk_clone = sk.clone();
  let exported = sk_clone.try_to_bytes().unwrap();
  assert_eq!(exported.len(), ML_DSA_65_SECRET_KEY_LEN);
  assert_eq!(MlDsa65SecretKey::try_from_slice(&exported[..]).unwrap().key_id(), pk.key_id());
  zeroize::Zeroize::zeroize(&mut sk_clone);
  assert!(matches!(sk_clone.try_to_bytes(), Err(IntegrityError::InvalidKey(_))));
  assert!(matches!(sk_clone.sign_deterministic(b"m", b""), Err(IntegrityError::InvalidKey(_))));

  let zw = encode_postcard(&Zeroizing::new(vec![1u8, 2, 3, 4])).unwrap();
  assert_eq!(zw, encode_postcard(&vec![1u8, 2, 3, 4]).unwrap());
  assert_eq!(*decode_postcard::<Zeroizing<Vec<u8>>>(&zw).unwrap(), vec![1, 2, 3, 4]);
  assert_eq!(decode_postcard::<MlDsa65PublicKey>(&encode_postcard(&vec![0u8; ML_DSA_65_PUBLIC_KEY_LEN - 1]).unwrap()), Err(PostcardError::SerdeDeCustom));
  assert_eq!(decode_postcard::<MlDsa65Signature>(&encode_postcard(&vec![0u8; ML_DSA_65_SIGNATURE_LEN + 1]).unwrap()), Err(PostcardError::SerdeDeCustom));
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_windows_revocation_merge_serde_and_signed_envelope() {
  let (kp1, kp2) = (kp(1), kp(2));
  let (id1, id2) = (kp1.public_key().key_id(), kp2.public_key().key_id());

  let mut store = TrustStore::new();
  assert!(matches!(store.insert_with_window(kp1.public_key().clone(), Some(200), Some(100)), Err(IntegrityError::InvalidKey(_))));
  store.insert_with_window(kp1.public_key().clone(), Some(100), Some(200)).unwrap();
  assert_eq!(store.validity_window(&id1), Some((Some(100), Some(200))));
  assert!(matches!(store.resolve_key_at(&id1, 99), Err(IntegrityError::NotYetValid { .. })));
  assert!(store.resolve_key_at(&id1, 100).is_ok() && store.resolve_key_at(&id1, 200).is_ok());
  assert!(matches!(store.resolve_key_at(&id1, 201), Err(IntegrityError::Expired { .. })));

  let mut tighter = TrustStore::new();
  tighter.insert_with_window(kp1.public_key().clone(), Some(120), Some(180)).unwrap();
  tighter.insert(kp2.public_key().clone()).unwrap();
  store.try_extend_from(tighter).unwrap();
  assert_eq!((store.validity_window(&id1), store.contains(&id2)), (Some((Some(120), Some(180))), true));

  let mut disjoint = TrustStore::new();
  disjoint.insert_with_window(kp1.public_key().clone(), Some(250), Some(300)).unwrap();
  assert!(matches!(store.try_extend_from(disjoint), Err(IntegrityError::InvalidKey(_))));
  assert_eq!(store.validity_window(&id1), Some((Some(120), Some(180))));

  assert!(store.revoke(id2) && store.is_revoked(&id2) && !store.contains(&id2));
  assert!(matches!(store.resolve_key(&id2), Err(IntegrityError::RevokedKey(_))));
  assert!(matches!(store.insert(kp2.public_key().clone()), Err(IntegrityError::InvalidKey(_))));

  let rt = TrustStore::from_postcard(&store.to_postcard().unwrap()).unwrap();
  assert_eq!((&rt, rt.digest(b"dom")), (&store, store.digest(b"dom")));

  let legacy_wire = encode_postcard(&(vec![kp1.public_key().clone()], vec![id2])).unwrap();
  assert!(matches!(TrustStore::from_postcard(&legacy_wire), Err(IntegrityError::Serialization(_))));
  assert!(TrustStore::from_postcard(kp1.public_key().as_bytes()).unwrap().contains(&id1));
  assert!(TrustStore::from_postcard(&encode_postcard(kp1.public_key()).unwrap()).unwrap().contains(&id1));
  assert_eq!(TrustStore::from_postcard(&padded(&[0x81, 0x08], 1025)), Err(IntegrityError::LimitExceeded { kind: "trust store keys", limit: TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, actual: 1025 }));
  assert!(serde_json::from_str::<TrustStore>(&serde_json::to_string(&store).unwrap()).is_ok());
  assert!(serde_json::from_str::<TrustStore>("[[]]").unwrap_err().is_data());

  let env = SignedEnvelope::sign_deterministic(kp1.secret_key(), 1, "payload".to_owned(), simple_digest, b"env").unwrap();
  let env_wire = env.to_postcard().unwrap();
  let env_rt = SignedEnvelope::<String>::from_postcard(&env_wire, 1, "test").unwrap();
  let v_at = |r, ts| env_rt.verify_with_trust_store_for_role_at(1, &store, r, ts, simple_digest, b"env", "test");
  assert!(env_rt.verify_signature(1, kp1.public_key(), simple_digest, b"env", "test").is_ok());
  assert!(matches!(v_at(KeyRoles::WASM_PLUGIN, 119), Err(IntegrityError::NotYetValid { not_before: 120, now: 119, .. })));
  for ts in [120, 150, 180] {
    assert_eq!(v_at(KeyRoles::WASM_PLUGIN, ts).unwrap(), id1);
  }
  assert!(matches!(v_at(KeyRoles::WASM_PLUGIN, 181), Err(IntegrityError::Expired { expires_at: 180, now: 181, .. })));
  for req in [KeyRoles::NONE, KeyRoles::ROOT] {
    assert_eq!(v_at(req, 150), Err(IntegrityError::UnauthorizedRole { key_id: id1, required: req, actual: KeyRoles::OPERATIONAL }));
  }
  #[cfg(not(target_arch = "wasm32"))]
  {
    let v_now = |st: &TrustStore, r| env_rt.verify_with_trust_store_for_role(1, st, r, simple_digest, b"env", "test");
    assert!(matches!(v_now(&store, KeyRoles::WASM_PLUGIN), Err(IntegrityError::Expired { expires_at: 180, .. })));
    let mut future = TrustStore::new();
    future.insert_with_window(kp1.public_key().clone(), Some(u64::MAX - 1), Some(u64::MAX)).unwrap();
    assert!(matches!(v_now(&future, KeyRoles::WASM_PLUGIN), Err(IntegrityError::NotYetValid { .. })));
    let unbounded = TrustStore::new().with_key(kp1.public_key().clone());
    assert_eq!(v_now(&unbounded, KeyRoles::WASM_PLUGIN).unwrap(), id1);
    for req in [KeyRoles::NONE, KeyRoles::ROOT] {
      assert_eq!(v_now(&unbounded, req), Err(IntegrityError::UnauthorizedRole { key_id: id1, required: req, actual: KeyRoles::OPERATIONAL }));
    }
  }
  #[cfg(target_arch = "wasm32")]
  assert!(matches!(env_rt.verify_with_trust_store_for_role(1, &store, KeyRoles::WASM_PLUGIN, simple_digest, b"env", "test"), Err(IntegrityError::ClockUnavailable(_))));

  assert!(matches!(SignedEnvelope::<String>::from_postcard(&env_wire, 2, "test"), Err(IntegrityError::Serialization(ref m)) if m.contains("unsupported test version 1 (expected 2)")));
  assert!(matches!(SignedEnvelope::<String>::from_postcard_with_max_bytes(&env_wire, 16, 1, "test"), Err(IntegrityError::LimitExceeded { .. })));
}

#[cfg(feature = "pqc")]
#[test]
fn signed_envelope_negative_security_cases() {
  let (kp_valid, kp_other, kp_revoked, kp_untrusted) = (kp(61), kp(62), kp(63), kp(64));
  let (id_valid, id_other, id_revoked, id_untrusted) = (kp_valid.public_key().key_id(), kp_other.public_key().key_id(), kp_revoked.public_key().key_id(), kp_untrusted.public_key().key_id());
  let digest_fn = |v: u16, k: &Blake3Hash, body: &String| {
    let mut h = Blake3Hasher::new();
    h.update(b"cordis:test:envelope:v1\0").update(&v.to_le_bytes()).update(k.as_bytes()).update(body.as_bytes());
    h.finalize()
  };

  let mut store = TrustStore::new();
  store.insert_with_window(kp_valid.public_key().clone(), Some(1_000), Some(2_000)).unwrap();
  store.insert(kp_other.public_key().clone()).unwrap();
  store.insert(kp_revoked.public_key().clone()).unwrap();
  assert!(store.revoke(id_revoked));

  let v_at = |e: &SignedEnvelope<String>, ver, role, ts, ctx: &[u8]| e.verify_with_trust_store_for_role_at(ver, &store, role, ts, digest_fn, ctx, "test");
  let env = SignedEnvelope::sign_deterministic(kp_valid.secret_key(), 1, "authentic-body".to_owned(), digest_fn, b"ctx-v1").unwrap();
  assert_eq!(v_at(&env, 1, KeyRoles::WASM_PLUGIN, 1_000, b"ctx-v1").unwrap(), id_valid);
  assert_eq!(v_at(&env, 1, KeyRoles::CHECKPOINT, 2_000, b"ctx-v1").unwrap(), id_valid);
  for req in [KeyRoles::ROOT, KeyRoles::NONE] {
    assert_eq!(v_at(&env, 1, req, 1_500, b"ctx-v1"), Err(IntegrityError::UnauthorizedRole { key_id: id_valid, required: req, actual: KeyRoles::OPERATIONAL }));
  }
  assert!(matches!(v_at(&env, 1, KeyRoles::WASM_PLUGIN, 999, b"ctx-v1"), Err(IntegrityError::NotYetValid { key_id, not_before: 1_000, now: 999 }) if key_id == id_valid));
  assert!(matches!(v_at(&env, 1, KeyRoles::WASM_PLUGIN, 2_001, b"ctx-v1"), Err(IntegrityError::Expired { key_id, expires_at: 2_000, now: 2_001 }) if key_id == id_valid));

  let revoked_env = SignedEnvelope::sign_deterministic(kp_revoked.secret_key(), 1, "revoked-body".to_owned(), digest_fn, b"ctx-v1").unwrap();
  let untrusted_env = SignedEnvelope::sign_deterministic(kp_untrusted.secret_key(), 1, "rogue-body".to_owned(), digest_fn, b"ctx-v1").unwrap();
  assert!(matches!(v_at(&revoked_env, 1, KeyRoles::WASM_PLUGIN, 1_500, b"ctx-v1"), Err(IntegrityError::RevokedKey(id)) if id == id_revoked));
  assert!(matches!(v_at(&untrusted_env, 1, KeyRoles::WASM_PLUGIN, 1_500, b"ctx-v1"), Err(IntegrityError::UntrustedKey(id)) if id == id_untrusted));

  let long_ctx = vec![b'x'; ML_DSA_65_MAX_CONTEXT_LEN + 1];
  assert!(matches!(v_at(&env, 1, KeyRoles::WASM_PLUGIN, 1_500, b"wrong-ctx"), Err(IntegrityError::VerificationFailed)));
  assert!(matches!(env.verify_signature(1, kp_valid.public_key(), digest_fn, b"wrong-ctx", "test"), Err(IntegrityError::VerificationFailed)));
  assert!(matches!(v_at(&env, 1, KeyRoles::WASM_PLUGIN, 1_500, &long_ctx), Err(IntegrityError::ContextTooLong { .. })));

  let (mut bad_body, mut bad_sig, mut bad_ver, mut swapped_trusted, mut swapped_unknown) = (env.clone(), env.clone(), env.clone(), env.clone(), env.clone());
  (bad_body.body, bad_sig.signature, bad_ver.version, swapped_trusted.key_id, swapped_unknown.key_id) = ("tampered-body".to_owned(), flip_sig(&bad_sig.signature), 2, id_other, id_untrusted);

  for bad in [&bad_body, &bad_sig, &swapped_trusted] {
    assert!(matches!(v_at(bad, 1, KeyRoles::WASM_PLUGIN, 1_500, b"ctx-v1"), Err(IntegrityError::VerificationFailed)));
    assert!(matches!(bad.verify_signature(1, kp_valid.public_key(), digest_fn, b"ctx-v1", "test"), Err(IntegrityError::VerificationFailed)));
  }
  assert!(matches!(v_at(&bad_ver, 1, KeyRoles::WASM_PLUGIN, 1_500, b"ctx-v1"), Err(IntegrityError::Serialization(_))));
  assert!(matches!(v_at(&bad_ver, 2, KeyRoles::WASM_PLUGIN, 1_500, b"ctx-v1"), Err(IntegrityError::VerificationFailed)));
  assert!(matches!(bad_ver.verify_signature(1, kp_valid.public_key(), digest_fn, b"ctx-v1", "test"), Err(IntegrityError::Serialization(_))));
  assert!(matches!(bad_ver.verify_signature(2, kp_valid.public_key(), digest_fn, b"ctx-v1", "test"), Err(IntegrityError::VerificationFailed)));
  assert!(matches!(v_at(&swapped_unknown, 1, KeyRoles::WASM_PLUGIN, 1_500, b"ctx-v1"), Err(IntegrityError::UntrustedKey(id)) if id == id_untrusted));

  #[cfg(not(target_arch = "wasm32"))]
  {
    let v_now = |e: &SignedEnvelope<String>, st: &TrustStore, role, ctx: &[u8]| e.verify_with_trust_store_for_role(1, st, role, digest_fn, ctx, "test");
    let unbounded = TrustStore::new().with_key(kp_valid.public_key().clone());
    assert_eq!(v_now(&env, &unbounded, KeyRoles::WASM_PLUGIN, b"ctx-v1").unwrap(), id_valid);
    for req in [KeyRoles::ROOT, KeyRoles::NONE] {
      assert_eq!(v_now(&env, &unbounded, req, b"ctx-v1"), Err(IntegrityError::UnauthorizedRole { key_id: id_valid, required: req, actual: KeyRoles::OPERATIONAL }));
    }
    assert!(matches!(v_now(&env, &store, KeyRoles::WASM_PLUGIN, b"ctx-v1"), Err(IntegrityError::Expired { key_id, expires_at: 2_000, .. }) if key_id == id_valid));
    let mut future = TrustStore::new();
    future.insert_with_window(kp_valid.public_key().clone(), Some(u64::MAX - 1), Some(u64::MAX)).unwrap();
    assert!(matches!(v_now(&env, &future, KeyRoles::WASM_PLUGIN, b"ctx-v1"), Err(IntegrityError::NotYetValid { key_id, .. }) if key_id == id_valid));
    assert!(matches!(v_now(&revoked_env, &store, KeyRoles::WASM_PLUGIN, b"ctx-v1"), Err(IntegrityError::RevokedKey(id)) if id == id_revoked));
    assert!(matches!(v_now(&untrusted_env, &store, KeyRoles::WASM_PLUGIN, b"ctx-v1"), Err(IntegrityError::UntrustedKey(id)) if id == id_untrusted));
    assert!(matches!(v_now(&env, &unbounded, KeyRoles::WASM_PLUGIN, b"wrong-ctx"), Err(IntegrityError::VerificationFailed)));
    assert!(matches!(v_now(&bad_body, &unbounded, KeyRoles::WASM_PLUGIN, b"ctx-v1"), Err(IntegrityError::VerificationFailed)));
    assert!(matches!(v_now(&bad_sig, &unbounded, KeyRoles::WASM_PLUGIN, b"ctx-v1"), Err(IntegrityError::VerificationFailed)));
    assert!(matches!(v_now(&bad_ver, &unbounded, KeyRoles::WASM_PLUGIN, b"ctx-v1"), Err(IntegrityError::Serialization(_))));
  }
  #[cfg(target_arch = "wasm32")]
  assert!(matches!(env.verify_with_trust_store_for_role(1, &store, KeyRoles::WASM_PLUGIN, digest_fn, b"ctx-v1", "test"), Err(IntegrityError::ClockUnavailable(_))));
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_signed_monotonic_updates_prevent_rollback_and_freeze() {
  let (root_kp, old_kp, new_kp, revoked_kp, rogue_kp) = (kp(41), kp(42), kp(43), kp(44), kp(45));
  let (root_id, old_id, new_id, revoked_id) = (root_kp.public_key().key_id(), old_kp.public_key().key_id(), new_kp.public_key().key_id(), revoked_kp.public_key().key_id());

  let mut store = TrustStore::new();
  assert_eq!(store.version(), 0);
  store.insert_with_window_and_roles(root_kp.public_key().clone(), Some(100), Some(1000), KeyRoles::ROOT).unwrap();
  store.insert(old_kp.public_key().clone()).unwrap();
  store.revoke(revoked_id);

  let mut v1_target = TrustStore::new();
  v1_target.insert_with_window_and_roles(root_kp.public_key().clone(), Some(100), Some(1000), KeyRoles::ROOT).unwrap();
  v1_target.insert_with_window_and_roles(new_kp.public_key().clone(), Some(200), Some(800), KeyRoles::ROOT).unwrap();
  v1_target.insert(revoked_kp.public_key().clone()).unwrap();
  v1_target.revoke(old_id);

  let v1 = TrustStoreUpdate::sign_deterministic(root_kp.secret_key(), 1, 500, v1_target).unwrap();
  assert_eq!(v1.version, TRUST_STORE_UPDATE_VERSION);
  let v1_rt = TrustStoreUpdate::from_postcard(&v1.to_postcard().unwrap()).unwrap();
  assert_eq!(v1_rt, v1);

  assert!(matches!(store.verify_signed_update_at(&v1_rt, 501), Err(IntegrityError::TrustStoreExpired { version: 1, expires_at: 500, now: 501 })));
  assert!(matches!(store.apply_signed_update_at(&v1_rt, 501), Err(IntegrityError::TrustStoreExpired { version: 1, expires_at: 500, now: 501 })));
  assert_eq!(store.version(), 0);
  assert!(matches!(store.apply_signed_update_at(&v1_rt, 99), Err(IntegrityError::NotYetValid { not_before: 100, now: 99, .. })));

  let rogue_u = TrustStoreUpdate::sign_deterministic(rogue_kp.secret_key(), 1, 500, TrustStore::new()).unwrap();
  assert!(matches!(store.apply_signed_update_at(&rogue_u, 250), Err(IntegrityError::UntrustedKey(_))));

  let (mut bad_ver, mut bad_exp, mut bad_store, mut bad_sig) = (v1_rt.clone(), v1_rt.clone(), v1_rt.clone(), v1_rt.clone());
  bad_ver.body.version = 2;
  assert_eq!(store.apply_signed_update_at(&bad_ver, 250), Err(IntegrityError::TrustStoreVersionSkip { current_version: 0, expected_version: 1, update_version: 2 }));
  bad_exp.body.expires_at = 9999;
  bad_store.body.store.insert(rogue_kp.public_key().clone()).unwrap();
  bad_sig.signature = flip_sig(&bad_sig.signature);
  for bad in [&bad_exp, &bad_store, &bad_sig] {
    assert!(matches!(store.apply_signed_update_at(bad, 250), Err(IntegrityError::VerificationFailed)));
  }

  let v0 = TrustStoreUpdate::sign_deterministic(root_kp.secret_key(), 0, 500, TrustStore::new()).unwrap();
  assert!(matches!(store.apply_signed_update_at(&v0, 250), Err(IntegrityError::TrustStoreRollback { current_version: 0, update_version: 0 })));

  assert_eq!(store.apply_signed_update_at(&v1_rt, 500).unwrap(), root_id);
  assert_eq!((store.version(), store.contains(&new_id), store.validity_window(&new_id)), (1, true, Some((Some(200), Some(800)))));
  assert!(store.is_revoked(&old_id) && !store.contains(&old_id) && store.is_revoked(&revoked_id) && !store.contains(&revoked_id));

  assert!(matches!(store.apply_signed_update_at(&v1_rt, 500), Err(IntegrityError::TrustStoreRollback { current_version: 1, update_version: 1 })));
  assert!(matches!(store.apply_signed_update_at(&v0, 500), Err(IntegrityError::TrustStoreRollback { current_version: 1, update_version: 0 })));

  let v2_rev = TrustStoreUpdate::sign_deterministic(old_kp.secret_key(), 2, 900, TrustStore::new()).unwrap();
  assert!(matches!(store.apply_signed_update_at(&v2_rev, 600), Err(IntegrityError::RevokedKey(id)) if id == old_id));

  let mut v2_target = TrustStore::new();
  v2_target.insert_with_roles(new_kp.public_key().clone(), KeyRoles::ROOT).unwrap();
  let v2 = TrustStoreUpdate::sign_deterministic(new_kp.secret_key(), 2, 900, v2_target).unwrap();
  assert_eq!(store.apply_signed_update_at(&v2, 600).unwrap(), new_id);
  assert_eq!((store.version(), store.contains(&root_id), store.is_revoked(&old_id), store.is_revoked(&revoked_id)), (2, false, true, true));

  let v3_exp = TrustStoreUpdate::sign_deterministic(new_kp.secret_key(), 3, 100, TrustStore::new()).unwrap();
  #[cfg(not(target_arch = "wasm32"))]
  assert!(matches!(store.apply_signed_update(&v3_exp), Err(IntegrityError::TrustStoreExpired { version: 3, expires_at: 100, .. })));
  #[cfg(target_arch = "wasm32")]
  assert!(matches!(store.apply_signed_update(&v3_exp), Err(IntegrityError::ClockUnavailable(_))));
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_iterators_merge_intersections_and_deserialization_errors() {
  let (kp1, kp2, kp3) = (kp(21), kp(22), kp(23));
  let (id1, id2, id3) = (kp1.public_key().key_id(), kp2.public_key().key_id(), kp3.public_key().key_id());

  let mut store = TrustStore::new();
  assert_eq!((store.keys().count(), store.entries().count(), store.revoked().count(), store.revoked_len()), (0, 0, 0, 0));

  store.insert_with_window(kp1.public_key().clone(), Some(100), None).unwrap();
  store.insert_with_window(kp1.public_key().clone(), None, Some(200)).unwrap();
  assert_eq!(store.validity_window(&id1), Some((Some(100), Some(200))));
  assert!(matches!(store.insert_with_window(kp1.public_key().clone(), Some(201), Some(300)), Err(IntegrityError::InvalidKey(_))));
  assert_eq!(store.validity_window(&id1), Some((Some(100), Some(200))));

  store.insert(kp2.public_key().clone()).unwrap();
  store.insert_with_window(kp3.public_key().clone(), Some(50), Some(150)).unwrap();
  assert!(store.revoke(id3));

  let keys: BTreeMap<Blake3Hash, MlDsa65PublicKey> = store.keys().map(|(&id, pk)| (id, pk.clone())).collect();
  assert_eq!((keys.len(), keys.get(&id1), keys.get(&id2), keys.contains_key(&id3)), (2, Some(kp1.public_key()), Some(kp2.public_key()), false));
  let entries: BTreeMap<Blake3Hash, (Option<u64>, Option<u64>)> = store.entries().map(|(&id, _, win)| (id, win)).collect();
  assert_eq!((entries.get(&id1), entries.get(&id2), entries.contains_key(&id3)), (Some(&(Some(100), Some(200))), Some(&(None, None)), false));
  assert_eq!((store.revoked_len(), store.revoked().copied().collect::<BTreeSet<_>>()), (1, BTreeSet::from([id3])));

  let mut overlap = TrustStore::new();
  overlap.insert_with_window(kp1.public_key().clone(), Some(120), Some(180)).unwrap();
  store.try_extend_from(overlap).unwrap();
  assert_eq!(store.validity_window(&id1), Some((Some(120), Some(180))));

  let mut disjoint = TrustStore::new();
  disjoint.insert_with_window(kp1.public_key().clone(), Some(250), Some(300)).unwrap();
  assert!(matches!(store.try_extend_from(disjoint), Err(IntegrityError::InvalidKey(_))));
  assert!(store.contains(&id1) && !store.is_revoked(&id1) && store.validity_window(&id1) == Some((Some(120), Some(180))) && store.revoked_len() == 1);

  let empty_names = Vec::<(Blake3Hash, String)>::new();
  let dup_ok = encode_postcard(&(
    vec![kp2.public_key().clone(), kp2.public_key().clone()],
    Vec::<Blake3Hash>::new(),
    vec![(Some(10u64), Some(100u64)), (Some(50u64), Some(80u64))],
    0u64,
    vec![KeyRoles::OPERATIONAL.bits(); 2],
    &empty_names,
    EMPTY_DELEGATIONS,
    1u32,
  ))
  .unwrap();
  let dup_store = TrustStore::from_postcard(&dup_ok).unwrap();
  assert_eq!(dup_store.validity_window(&id2), Some((Some(50), Some(80))));

  let dup_disjoint = encode_postcard(&(
    vec![kp2.public_key().clone(), kp2.public_key().clone()],
    Vec::<Blake3Hash>::new(),
    vec![(Some(10u64), Some(20u64)), (Some(30u64), Some(40u64))],
    0u64,
    vec![KeyRoles::OPERATIONAL.bits(); 2],
    &empty_names,
    EMPTY_DELEGATIONS,
    1u32,
  ))
  .unwrap();
  assert!(matches!(TrustStore::from_postcard(&dup_disjoint), Err(IntegrityError::InvalidKey(_))));

  let valid_win =
    encode_postcard(&(vec![kp2.public_key().clone()], Vec::<Blake3Hash>::new(), vec![(Some(10u64), Some(20u64))], 0u64, vec![KeyRoles::OPERATIONAL.bits()], &empty_names, EMPTY_DELEGATIONS, 1u32))
      .unwrap();
  let mut corrupt_win = encode_postcard(&(vec![kp2.public_key().clone()], Vec::<Blake3Hash>::new())).unwrap();
  corrupt_win.extend_from_slice(&[1u8, 0xFF]);
  let mismatched_win = encode_postcard(&(vec![kp2.public_key().clone()], Vec::<Blake3Hash>::new(), Vec::<(Option<u64>, Option<u64>)>::new(), 0u64, vec![KeyRoles::OPERATIONAL.bits()])).unwrap();
  for bad in [&valid_win[..valid_win.len() - 1], &corrupt_win, &mismatched_win] {
    assert!(matches!(TrustStore::from_postcard(bad), Err(IntegrityError::Serialization(_))));
  }

  let json_rt: TrustStore = serde_json::from_str(&serde_json::to_string(&dup_store).unwrap()).unwrap();
  assert_eq!((json_rt.validity_window(&id2), json_rt.version()), (Some((Some(50), Some(80))), 0));
  for bad_json in ["[[], []]", "[[], [], []]", "[[], [], \"invalid\", 0]"] {
    assert!(serde_json::from_str::<TrustStore>(bad_json).unwrap_err().is_data());
  }
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_version_persists_across_reload_and_supports_legacy_wire_formats() {
  let (root_kp, rotated_kp, revoked_kp) = (kp(71), kp(72), kp(73));
  let (root_id, rotated_id, revoked_id) = (root_kp.public_key().key_id(), rotated_kp.public_key().key_id(), revoked_kp.public_key().key_id());

  let mut store = TrustStore::new();
  store.insert_with_window_and_roles(root_kp.public_key().clone(), Some(100), Some(2_000), KeyRoles::ROOT).unwrap();
  store.revoke(revoked_id);

  let mut v5_target = TrustStore::new();
  v5_target.insert_with_window_and_roles(root_kp.public_key().clone(), Some(100), Some(2_000), KeyRoles::ROOT).unwrap();
  v5_target.insert_with_window_and_roles(rotated_kp.public_key().clone(), Some(150), Some(1_500), KeyRoles::ROOT).unwrap();
  let mut v5 = TrustStoreUpdate::sign_deterministic(root_kp.secret_key(), 1, 1_000, v5_target.clone()).unwrap();
  for ver in 1..=5 {
    v5 = TrustStoreUpdate::sign_deterministic(root_kp.secret_key(), ver, 1_000, v5_target.clone()).unwrap();
    assert_eq!(store.apply_signed_update_at(&v5, 500).unwrap(), root_id);
  }
  assert_eq!(store.version(), 5);

  let mut reloaded = TrustStore::from_postcard(&store.to_postcard().unwrap()).unwrap();
  assert_eq!((&reloaded, reloaded.version(), reloaded.validity_window(&rotated_id), reloaded.is_revoked(&revoked_id)), (&store, 5, Some((Some(150), Some(1_500))), true));
  let json_rt: TrustStore = serde_json::from_str(&serde_json::to_string(&store).unwrap()).unwrap();
  assert_eq!((&json_rt, json_rt.version()), (&store, 5));

  assert_eq!(reloaded.verify_signed_update_at(&v5, 500), Err(IntegrityError::TrustStoreRollback { current_version: 5, update_version: 5 }));
  assert_eq!(reloaded.apply_signed_update_at(&v5, 500), Err(IntegrityError::TrustStoreRollback { current_version: 5, update_version: 5 }));
  let v3 = TrustStoreUpdate::sign_deterministic(root_kp.secret_key(), 3, 1_000, TrustStore::new()).unwrap();
  assert_eq!(reloaded.apply_signed_update_at(&v3, 500), Err(IntegrityError::TrustStoreRollback { current_version: 5, update_version: 3 }));
  assert_eq!(reloaded.version(), 5);

  let mut v6_target = TrustStore::new();
  v6_target.insert_with_roles(rotated_kp.public_key().clone(), KeyRoles::ROOT).unwrap();
  let v6 = TrustStoreUpdate::sign_deterministic(rotated_kp.secret_key(), 6, 1_000, v6_target).unwrap();
  assert_eq!(reloaded.apply_signed_update_at(&v6, 500).unwrap(), rotated_id);
  assert_eq!(reloaded.version(), 6);

  let pk_v = vec![root_kp.public_key().clone()];
  let rev_v = vec![revoked_id];
  let win_v = vec![(Some(100u64), Some(2_000u64))];
  for legacy in [
    encode_postcard(&(&pk_v, &rev_v)).unwrap(),
    encode_postcard(&(&pk_v, &rev_v, &win_v)).unwrap(),
    encode_postcard(&(&pk_v, &rev_v, &win_v, 128u64)).unwrap(),
    encode_postcard(&(&pk_v, &rev_v, &win_v, 128u64, vec![KeyRoles::ROOT.bits()])).unwrap(),
  ] {
    assert!(matches!(TrustStore::from_postcard(&legacy), Err(IntegrityError::Serialization(_))));
  }
  let mut trailing = store.to_postcard().unwrap();
  trailing.push(0x00);
  assert!(matches!(TrustStore::from_postcard(&trailing), Err(IntegrityError::Serialization(ref m)) if m.contains("trailing byte")));

  let high_ver = encode_postcard(&(&pk_v, &rev_v, &win_v, 128u64, vec![KeyRoles::ROOT.bits()], Vec::<(Blake3Hash, String)>::new(), EMPTY_DELEGATIONS, 1u32)).unwrap();
  assert_eq!(TrustStore::from_postcard(&high_ver).unwrap().version(), 128);
  assert!(matches!(TrustStore::from_postcard(&high_ver[..high_ver.len() - 1]), Err(IntegrityError::Serialization(_))));

  assert_eq!(
    TrustStore::from_postcard(&vec![0u8; DEFAULT_MAX_POSTCARD_BYTES + 1]),
    Err(IntegrityError::LimitExceeded { kind: "trust store bytes", limit: DEFAULT_MAX_POSTCARD_BYTES, actual: DEFAULT_MAX_POSTCARD_BYTES + 1 })
  );
  assert_eq!(
    TrustStore::from_postcard(&padded(&[0x00, 0x81, 0x20], 4097)),
    Err(IntegrityError::LimitExceeded { kind: "trust store revocations", limit: TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED, actual: 4097 })
  );
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_extend_from_propagates_capacity_and_window_errors_without_mutating() {
  let (kp1, kp2) = (kp(81), kp(82));
  let (id1, id2) = (kp1.public_key().key_id(), kp2.public_key().key_id());

  let mut base = TrustStore::new();
  base.insert_with_window(kp1.public_key().clone(), Some(10), Some(50)).unwrap();
  let mut incoming = TrustStore::new();
  incoming.insert_with_window(kp1.public_key().clone(), Some(60), Some(100)).unwrap();
  incoming.revoke(id2);
  assert!(matches!(base.try_extend_from(incoming), Err(IntegrityError::InvalidKey(_))));
  assert!(base.contains(&id1) && !base.is_revoked(&id1) && !base.is_revoked(&id2) && base.validity_window(&id1) == Some((Some(10), Some(50))));

  let mut rev_base = TrustStore::new();
  rev_base.insert(kp1.public_key().clone()).unwrap();
  for i in 0..TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED {
    rev_base.revoke(blake3_hash(&i.to_le_bytes()));
  }
  let mut rev_extra = TrustStore::new();
  rev_extra.revoke(id2);
  assert_eq!(
    rev_base.try_extend_from(rev_extra),
    Err(IntegrityError::LimitExceeded { kind: "trust store revocations", limit: TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED, actual: TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED + 1 })
  );
  assert_eq!((rev_base.revoked_len(), rev_base.contains(&id1), rev_base.is_revoked(&id2)), (TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED, true, false));

  let wire_keys: Vec<_> = (0..TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS)
    .map(|i| {
      let mut raw = [0u8; ML_DSA_65_PUBLIC_KEY_LEN];
      raw[..8].copy_from_slice(&(i as u64).to_le_bytes());
      MlDsa65PublicKey::try_from_slice(&raw).unwrap()
    })
    .collect();
  let full_wire = encode_postcard(&(
    &wire_keys,
    Vec::<Blake3Hash>::new(),
    vec![(None::<u64>, None::<u64>); wire_keys.len()],
    0u64,
    vec![KeyRoles::OPERATIONAL.bits(); wire_keys.len()],
    Vec::<(Blake3Hash, String)>::new(),
    EMPTY_DELEGATIONS,
    1u32,
  ))
  .unwrap();
  let mut key_base = TrustStore::new();
  key_base.try_extend_from(TrustStore::from_postcard(&full_wire).unwrap()).unwrap();
  assert_eq!(key_base.len(), TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS);

  let mut one_more = TrustStore::new();
  one_more.insert(kp2.public_key().clone()).unwrap();
  assert_eq!(
    key_base.try_extend_from(one_more),
    Err(IntegrityError::LimitExceeded { kind: "trust store keys", limit: TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, actual: TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS + 1 })
  );
  assert_eq!((key_base.len(), key_base.contains(&id2)), (TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, false));
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_remove_and_window_merge_conflicts() {
  let (kp1, kp2, kp3) = (kp(91), kp(92), kp(93));
  let (id1, id2, id3) = (kp1.public_key().key_id(), kp2.public_key().key_id(), kp3.public_key().key_id());

  let mut store = TrustStore::new();
  assert_eq!(store.remove(&id1), None);
  store.insert_with_window(kp1.public_key().clone(), Some(100), Some(200)).unwrap();
  assert_eq!((store.remove(&id1), store.remove(&id1)), (Some(kp1.public_key().clone()), None));
  assert!(store.is_empty() && !store.contains(&id1) && !store.is_revoked(&id1) && store.validity_window(&id1).is_none());
  assert_eq!(store.resolve_key(&id1), Err(IntegrityError::UntrustedKey(id1)));

  store.insert_with_window(kp1.public_key().clone(), Some(200), Some(300)).unwrap();
  assert_eq!(store.validity_window(&id1), Some((Some(200), Some(300))));

  assert!(store.revoke(id3) && store.remove(&id3).is_none() && store.is_revoked(&id3));
  assert_eq!(store.resolve_key(&id3), Err(IntegrityError::RevokedKey(id3)));

  let mut rev_conflict = TrustStore::new();
  rev_conflict.insert_with_window(kp1.public_key().clone(), Some(50), Some(199)).unwrap();
  rev_conflict.insert(kp2.public_key().clone()).unwrap();
  rev_conflict.revoke(blake3_hash(b"extra-rev"));
  assert!(matches!(store.try_extend_from(rev_conflict), Err(IntegrityError::InvalidKey(_))));
  assert_eq!((store.validity_window(&id1), store.contains(&id2), store.revoked_len()), (Some((Some(200), Some(300))), false, 1));

  let (mut open_base, mut open_in) = (TrustStore::new(), TrustStore::new());
  open_base.insert_with_window(kp1.public_key().clone(), Some(200), None).unwrap();
  open_in.insert_with_window(kp1.public_key().clone(), None, Some(199)).unwrap();
  open_in.insert(kp2.public_key().clone()).unwrap();
  assert!(matches!(open_base.try_extend_from(open_in), Err(IntegrityError::InvalidKey(_))));
  assert_eq!((open_base.validity_window(&id1), open_base.contains(&id2)), (Some((Some(200), None)), false));

  let mut touch = TrustStore::new();
  touch.insert_with_window(kp1.public_key().clone(), Some(100), Some(200)).unwrap();
  store.try_extend_from(touch).unwrap();
  assert_eq!(store.validity_window(&id1), Some((Some(200), Some(200))));
  assert!(matches!(store.resolve_key_at(&id1, 199), Err(IntegrityError::NotYetValid { .. })));
  assert!(store.resolve_key_at(&id1, 200).is_ok());
  assert!(matches!(store.resolve_key_at(&id1, 201), Err(IntegrityError::Expired { .. })));
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_from_postcard_accepts_raw_keys_with_varint_gt_1024_and_enforces_postcard_limits() {
  for prefix in [&[0x81u8, 0x08][..], &[0x9E, 0x0F], &[0xFF, 0x7F], &[0x00, 0x00, 0x00, 0x00], &[0x00, 0x00, 0x81, 0x08]] {
    let mut raw = [0u8; ML_DSA_65_PUBLIC_KEY_LEN];
    raw[..prefix.len()].copy_from_slice(prefix);
    let pk = MlDsa65PublicKey::try_from_slice(&raw).unwrap();
    let store = TrustStore::from_postcard(&raw).unwrap();
    assert_eq!((store.len(), store.get(&pk.key_id())), (1, Some(&pk)));
  }

  let found = (0u32..4096)
    .map(|i| {
      let mut seed = [0u8; 32];
      seed[..4].copy_from_slice(&i.to_le_bytes());
      MlDsa65Keypair::from_seed(&seed)
    })
    .find(|k| {
      let b = k.public_key().as_bytes();
      let v = if b[0] & 0x80 != 0 && b[1] & 0x80 == 0 { usize::from(b[0] & 0x7F) | (usize::from(b[1]) << 7) } else { 0 };
      v > TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS && v <= ML_DSA_65_PUBLIC_KEY_LEN - 2
    })
    .expect("seed search must find key with leading varint in 1025..=1950");
  let decoded = TrustStore::from_postcard(found.public_key().as_bytes()).unwrap();
  assert_eq!((decoded.len(), decoded.get(&found.public_key().key_id())), (1, Some(found.public_key())));
  let sig = found.secret_key().sign_deterministic(b"regression", b"ctx").unwrap();
  assert!(decoded.resolve_key(&found.public_key().key_id()).unwrap().verify(b"regression", &sig, b"ctx"));

  for (bytes, expected) in [
    (padded(&[0x81, 0x08], 1025), IntegrityError::LimitExceeded { kind: "trust store keys", limit: TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, actual: 1025 }),
    (padded(&[0x00, 0x81, 0x20], 4097), IntegrityError::LimitExceeded { kind: "trust store revocations", limit: TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED, actual: 4097 }),
    (padded(&[0x00, 0x00, 0x81, 0x08], 1025), IntegrityError::LimitExceeded { kind: "trust store keys", limit: TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, actual: 1025 }),
    (vec![0u8; DEFAULT_MAX_POSTCARD_BYTES + 1], IntegrityError::LimitExceeded { kind: "trust store bytes", limit: DEFAULT_MAX_POSTCARD_BYTES, actual: DEFAULT_MAX_POSTCARD_BYTES + 1 }),
  ] {
    assert_eq!(TrustStore::from_postcard(&bytes), Err(expected));
  }
  assert!(matches!(TrustStore::from_postcard(&[0xFF, 0xFF, 0xFF]), Err(IntegrityError::Serialization(_))));
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_key_roles_separation_of_duties_wire_digest_and_merge() {
  assert_eq!(
    (
      KeyRoles::NONE.bits(),
      KeyRoles::ROOT.bits(),
      KeyRoles::CHECKPOINT.bits(),
      KeyRoles::WASM_PLUGIN.bits(),
      KeyRoles::WITNESS.bits(),
      KeyRoles::TIMESTAMP.bits(),
      KeyRoles::SNAPSHOT.bits(),
      KeyRoles::TARGETS.bits(),
    ),
    (0, 1, 2, 4, 8, 16, 32, 64)
  );
  assert_eq!(
    (KeyRoles::OPERATIONAL, KeyRoles::ALL),
    (KeyRoles::CHECKPOINT | KeyRoles::WASM_PLUGIN, KeyRoles::ROOT | KeyRoles::CHECKPOINT | KeyRoles::WASM_PLUGIN | KeyRoles::WITNESS | KeyRoles::TIMESTAMP | KeyRoles::SNAPSHOT | KeyRoles::TARGETS)
  );
  assert!(
    KeyRoles::NONE.is_empty()
      && !KeyRoles::ROOT.is_empty()
      && KeyRoles::ALL.contains(KeyRoles::ROOT)
      && KeyRoles::ALL.contains(KeyRoles::OPERATIONAL)
      && KeyRoles::ALL.contains(KeyRoles::WITNESS)
      && KeyRoles::ALL.contains(KeyRoles::TIMESTAMP)
      && KeyRoles::ALL.contains(KeyRoles::SNAPSHOT)
      && KeyRoles::ALL.contains(KeyRoles::TARGETS)
      && !KeyRoles::OPERATIONAL.contains(KeyRoles::ROOT)
      && !KeyRoles::OPERATIONAL.contains(KeyRoles::WITNESS)
      && !KeyRoles::OPERATIONAL.contains(KeyRoles::TIMESTAMP)
      && !KeyRoles::OPERATIONAL.contains(KeyRoles::SNAPSHOT)
      && !KeyRoles::OPERATIONAL.contains(KeyRoles::TARGETS)
  );
  assert_eq!(KeyRoles::ROOT.union(KeyRoles::CHECKPOINT), KeyRoles::ROOT | KeyRoles::CHECKPOINT);
  assert_eq!(KeyRoles::ALL.intersection(KeyRoles::OPERATIONAL), KeyRoles::OPERATIONAL);
  assert_eq!(
    (
      KeyRoles::from_bits(KeyRoles::ALL.bits()),
      KeyRoles::from_bits(0),
      KeyRoles::from_bits(1 << 3),
      KeyRoles::from_bits(1 << 4),
      KeyRoles::from_bits(1 << 5),
      KeyRoles::from_bits(1 << 6),
      KeyRoles::from_bits(1 << 7),
      KeyRoles::from_bits(0xFF)
    ),
    (Some(KeyRoles::ALL), Some(KeyRoles::NONE), Some(KeyRoles::WITNESS), Some(KeyRoles::TIMESTAMP), Some(KeyRoles::SNAPSHOT), Some(KeyRoles::TARGETS), None, None)
  );
  for (r, s) in [
    (KeyRoles::NONE, "NONE"),
    (KeyRoles::ROOT, "ROOT"),
    (KeyRoles::WITNESS, "WITNESS"),
    (KeyRoles::TIMESTAMP, "TIMESTAMP"),
    (KeyRoles::SNAPSHOT, "SNAPSHOT"),
    (KeyRoles::TARGETS, "TARGETS"),
    (KeyRoles::OPERATIONAL, "CHECKPOINT|WASM_PLUGIN"),
    (KeyRoles::ALL, "ROOT|CHECKPOINT|WASM_PLUGIN|WITNESS|TIMESTAMP|SNAPSHOT|TARGETS"),
  ] {
    assert_eq!(format!("{r}"), s);
  }
  let mut mask = KeyRoles::CHECKPOINT;
  mask |= KeyRoles::WASM_PLUGIN;
  assert_eq!(mask, KeyRoles::OPERATIONAL);
  mask &= KeyRoles::WASM_PLUGIN;
  assert_eq!(mask, KeyRoles::WASM_PLUGIN);

  let (root_kp, cp_kp, wasm_kp, op_kp, none_kp) = (kp(101), kp(102), kp(103), kp(104), kp(105));
  let (root_id, cp_id, wasm_id, op_id, none_id) =
    (root_kp.public_key().key_id(), cp_kp.public_key().key_id(), wasm_kp.public_key().key_id(), op_kp.public_key().key_id(), none_kp.public_key().key_id());

  let mut store = TrustStore::new();
  store.insert_with_window_and_roles(root_kp.public_key().clone(), Some(100), Some(1_000), KeyRoles::ROOT).unwrap();
  store.insert_with_window_and_roles(cp_kp.public_key().clone(), Some(100), Some(1_000), KeyRoles::CHECKPOINT).unwrap();
  store.insert_with_roles(wasm_kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
  store.insert(op_kp.public_key().clone()).unwrap();
  assert!(matches!(store.insert_with_roles(none_kp.public_key().clone(), KeyRoles::NONE), Err(IntegrityError::InvalidKey(_))));
  assert!(matches!(store.insert_with_window_and_roles(none_kp.public_key().clone(), Some(100), Some(1_000), KeyRoles::NONE), Err(IntegrityError::InvalidKey(_))));
  assert!(!store.contains(&none_id));
  for (id, expected) in [(root_id, Some(KeyRoles::ROOT)), (cp_id, Some(KeyRoles::CHECKPOINT)), (wasm_id, Some(KeyRoles::WASM_PLUGIN)), (op_id, Some(KeyRoles::OPERATIONAL)), (none_id, None)] {
    assert_eq!(store.roles(&id), expected);
  }

  assert!(matches!(store.resolve_key_for_role_at(&cp_id, KeyRoles::ROOT, 99), Err(IntegrityError::NotYetValid { key_id, .. }) if key_id == cp_id));
  assert!(matches!(store.resolve_key_for_role_at(&cp_id, KeyRoles::ROOT, 1_001), Err(IntegrityError::Expired { key_id, .. }) if key_id == cp_id));
  assert_eq!(store.resolve_key_for_role_at(&cp_id, KeyRoles::ROOT, 500), Err(IntegrityError::UnauthorizedRole { key_id: cp_id, required: KeyRoles::ROOT, actual: KeyRoles::CHECKPOINT }));
  assert_eq!(store.resolve_key_for_role_at(&root_id, KeyRoles::NONE, 500), Err(IntegrityError::UnauthorizedRole { key_id: root_id, required: KeyRoles::NONE, actual: KeyRoles::ROOT }));

  for (k, id, actual) in [(&cp_kp, cp_id, KeyRoles::CHECKPOINT), (&wasm_kp, wasm_id, KeyRoles::WASM_PLUGIN), (&op_kp, op_id, KeyRoles::OPERATIONAL)] {
    let attempt = TrustStoreUpdate::sign_deterministic(k.secret_key(), 1, 900, TrustStore::new()).unwrap();
    assert_eq!(store.apply_signed_update_at(&attempt, 500), Err(IntegrityError::UnauthorizedRole { key_id: id, required: KeyRoles::ROOT, actual }));
    assert_eq!(store.version(), 0);
  }

  let mut target = TrustStore::new();
  target.insert_with_roles(root_kp.public_key().clone(), KeyRoles::ROOT).unwrap();
  target.insert_with_roles(wasm_kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
  let root_u = TrustStoreUpdate::sign_deterministic(root_kp.secret_key(), 1, 900, target).unwrap();
  assert_eq!(store.apply_signed_update_at(&root_u, 500).unwrap(), root_id);
  assert_eq!((store.version(), store.roles(&root_id), store.roles(&wasm_id)), (1, Some(KeyRoles::ROOT), Some(KeyRoles::WASM_PLUGIN)));

  let rt = TrustStore::from_postcard(&store.to_postcard().unwrap()).unwrap();
  assert_eq!((&rt, rt.roles(&root_id), rt.roles(&wasm_id)), (&store, Some(KeyRoles::ROOT), Some(KeyRoles::WASM_PLUGIN)));

  let pk_v = vec![root_kp.public_key().clone()];
  let empty_rev = Vec::<Blake3Hash>::new();
  let one_win = vec![(None::<u64>, None::<u64>)];
  for bad_roles in [Vec::<u8>::new(), vec![KeyRoles::ROOT.bits(), KeyRoles::CHECKPOINT.bits()], vec![0x10], vec![0x00]] {
    let bad = encode_postcard(&(&pk_v, &empty_rev, &one_win, 0u64, bad_roles)).unwrap();
    assert!(matches!(TrustStore::from_postcard(&bad), Err(IntegrityError::Serialization(_))));
  }
  for legacy in [
    encode_postcard(&(&pk_v, &empty_rev)).unwrap(),
    encode_postcard(&(&pk_v, &empty_rev, vec![(Some(10u64), Some(20u64))])).unwrap(),
    encode_postcard(&(&pk_v, &empty_rev, vec![(Some(10u64), Some(20u64))], 7u64)).unwrap(),
  ] {
    assert!(matches!(TrustStore::from_postcard(&legacy), Err(IntegrityError::Serialization(_))));
  }
  let single_pk = encode_postcard(root_kp.public_key()).unwrap();
  for single in [single_pk.as_slice(), root_kp.public_key().as_bytes()] {
    let d = TrustStore::from_postcard(single).unwrap();
    assert_eq!(d.roles(&root_id), Some(KeyRoles::OPERATIONAL));
    assert!(!d.roles(&root_id).unwrap().contains(KeyRoles::ROOT));
  }

  let (mut s_wasm, mut s_all) = (TrustStore::new(), TrustStore::new());
  s_wasm.insert_with_roles(wasm_kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
  s_all.insert_with_roles(wasm_kp.public_key().clone(), KeyRoles::ALL).unwrap();
  assert_ne!(s_wasm.digest(b"dom"), s_all.digest(b"dom"));

  let mut base = TrustStore::new();
  base.insert_with_window_and_roles(root_kp.public_key().clone(), Some(100), Some(1_000), KeyRoles::OPERATIONAL).unwrap();
  base.insert_with_roles(cp_kp.public_key().clone(), KeyRoles::ALL).unwrap();
  assert!(matches!(base.insert_with_window_and_roles(root_kp.public_key().clone(), Some(200), Some(500), KeyRoles::ROOT), Err(IntegrityError::InvalidKey(_))));
  assert_eq!((base.roles(&root_id), base.validity_window(&root_id)), (Some(KeyRoles::OPERATIONAL), Some((Some(100), Some(1_000)))));

  let mut dis_in = TrustStore::new();
  dis_in.insert_with_roles(root_kp.public_key().clone(), KeyRoles::ROOT).unwrap();
  dis_in.insert_with_roles(none_kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
  assert!(matches!(base.try_extend_from(dis_in), Err(IntegrityError::InvalidKey(_))));
  assert_eq!((base.roles(&root_id), base.contains(&none_id)), (Some(KeyRoles::OPERATIONAL), false));

  let mut incoming = TrustStore::new();
  incoming.insert_with_roles(cp_kp.public_key().clone(), KeyRoles::OPERATIONAL).unwrap();
  incoming.insert_with_roles(wasm_kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
  base.try_extend_from(incoming).unwrap();
  assert_eq!((base.roles(&cp_id), base.roles(&wasm_id)), (Some(KeyRoles::OPERATIONAL), Some(KeyRoles::WASM_PLUGIN)));

  let (mut op_b, mut root_b) = (TrustStore::new(), TrustStore::new());
  op_b.insert_with_roles(wasm_kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
  root_b.insert_with_roles(wasm_kp.public_key().clone(), KeyRoles::ALL).unwrap();
  op_b.try_extend_from(root_b).unwrap();
  assert_eq!(op_b.roles(&wasm_id), Some(KeyRoles::WASM_PLUGIN));
}

#[cfg(all(feature = "ledger", feature = "pqc"))]
#[test]
fn ledger_checkpoint_sign_verify_trust_store_and_tamper() {
  let k = kp(9);
  let mut ledger = IntegrityLedger::new();
  ledger.append("boot", blake3_hash(b"v1")).unwrap();
  let cp = ledger.sign_checkpoint_deterministic(k.secret_key()).unwrap();
  let rt = LedgerCheckpoint::from_postcard(&cp.to_postcard().unwrap()).unwrap();
  assert_eq!(rt, cp);
  let pk_pol = VerifyPolicy::with_public_key(k.public_key());
  assert!(ledger.verify_checkpoint(&rt, &pk_pol).is_ok());

  let mut store = TrustStore::new();
  assert!(matches!(rt.verify(&VerifyPolicy::with_trust_store(&store).at(150)), Err(IntegrityError::UntrustedKey(_))));
  assert!(matches!(ledger.verify_checkpoint(&rt, &VerifyPolicy::with_trust_store(&store).at(150)), Err(IntegrityError::UntrustedKey(_))));

  store.insert_with_window(k.public_key().clone(), Some(100), Some(200)).unwrap();
  assert!(matches!(rt.verify(&VerifyPolicy::with_trust_store(&store).at(99)), Err(IntegrityError::NotYetValid { not_before: 100, now: 99, .. })));
  assert!(matches!(ledger.verify_checkpoint(&rt, &VerifyPolicy::with_trust_store(&store).at(99)), Err(IntegrityError::NotYetValid { not_before: 100, now: 99, .. })));
  for ts in [100, 150, 200] {
    let pol = VerifyPolicy::with_trust_store(&store).at(ts);
    assert!(rt.verify(&pol).is_ok() && ledger.verify_checkpoint(&rt, &pol).is_ok());
  }
  assert!(matches!(rt.verify(&VerifyPolicy::with_trust_store(&store).at(201)), Err(IntegrityError::Expired { expires_at: 200, now: 201, .. })));
  assert!(matches!(ledger.verify_checkpoint(&rt, &VerifyPolicy::with_trust_store(&store).at(201)), Err(IntegrityError::Expired { expires_at: 200, now: 201, .. })));

  let store_pol = VerifyPolicy::with_trust_store(&store);
  #[cfg(not(target_arch = "wasm32"))]
  {
    for r in [rt.verify(&store_pol), ledger.verify_checkpoint(&rt, &store_pol), ledger.verify_extends_checkpoint(&rt, &store_pol), ledger.verify_checkpoint_continuity(&rt, &rt, &store_pol)] {
      assert!(matches!(r, Err(IntegrityError::Expired { expires_at: 200, .. })));
    }
    let unbounded = TrustStore::new().with_key(k.public_key().clone());
    let up = VerifyPolicy::with_trust_store(&unbounded);
    assert!(rt.verify(&up).is_ok() && ledger.verify_checkpoint(&rt, &up).is_ok());
  }
  #[cfg(target_arch = "wasm32")]
  for r in [rt.verify(&store_pol), ledger.verify_checkpoint(&rt, &store_pol), ledger.verify_extends_checkpoint(&rt, &store_pol), ledger.verify_checkpoint_continuity(&rt, &rt, &store_pol)] {
    assert!(matches!(r, Err(IntegrityError::ClockUnavailable(_))));
  }

  store.revoke(k.public_key().key_id());
  let rev_pol = VerifyPolicy::with_trust_store(&store).at(150);
  assert!(matches!(rt.verify(&rev_pol), Err(IntegrityError::RevokedKey(_))));
  assert!(matches!(ledger.verify_checkpoint(&rt, &rev_pol), Err(IntegrityError::RevokedKey(_))));

  ledger.append("next", blake3_hash(b"v2")).unwrap();
  assert!(matches!(ledger.verify_checkpoint(&rt, &pk_pol), Err(IntegrityError::SequenceMismatch { .. })));

  assert_eq!(cp.origin, DEFAULT_LEDGER_ORIGIN);
  assert_eq!(LedgerCheckpoint::signing_payload_with_merkle_root(cp.version, &cp.origin, cp.entry_count, &cp.head_hash, &cp.merkle_root, &cp.key_id), cp_payload_ref(&cp, &cp.origin));
}

#[cfg(all(feature = "ledger", feature = "pqc"))]
#[test]
fn ledger_checkpoint_explicit_origin_prevents_cross_log_replay() {
  let k = kp(51);
  let mut store = TrustStore::new();
  store.insert_with_window(k.public_key().clone(), Some(100), Some(200)).unwrap();

  let mut ledger = IntegrityLedger::new();
  ledger.append("boot", blake3_hash(b"v1")).unwrap();
  let cp_a1 = ledger.sign_checkpoint_for_origin_deterministic(k.secret_key(), "prod/audit-log-a").unwrap();
  let cp_b1 = ledger.sign_checkpoint_for_origin_deterministic(k.secret_key(), "prod/audit-log-b").unwrap();
  assert_eq!(cp_a1.origin, "prod/audit-log-a");
  assert_ne!(cp_a1.signature, cp_b1.signature);

  let rt_a1 = LedgerCheckpoint::from_postcard(&cp_a1.to_postcard().unwrap()).unwrap();
  assert_eq!(rt_a1, cp_a1);
  assert_eq!(serde_json::from_str::<LedgerCheckpoint>(&serde_json::to_string(&cp_a1).unwrap()).unwrap(), cp_a1);

  let (pk_a, pk_b) = (VerifyPolicy::with_public_key(k.public_key()).with_origin("prod/audit-log-a"), VerifyPolicy::with_public_key(k.public_key()).with_origin("prod/audit-log-b"));
  let (ts_a, ts_b) = (VerifyPolicy::with_trust_store(&store).with_origin("prod/audit-log-a").at(150), VerifyPolicy::with_trust_store(&store).with_origin("prod/audit-log-b").at(150));

  for pol in [&pk_a, &ts_a] {
    assert!(rt_a1.verify(pol).is_ok() && ledger.verify_checkpoint(&rt_a1, pol).is_ok());
  }
  for pol in [&pk_b, &ts_b] {
    assert!(matches!(rt_a1.verify(pol), Err(IntegrityError::OriginMismatch { .. })));
    assert!(matches!(ledger.verify_checkpoint(&rt_a1, pol), Err(IntegrityError::OriginMismatch { .. })));
  }
  assert!(matches!(
    ledger.verify_checkpoint(&rt_a1, &VerifyPolicy::with_public_key(k.public_key())),
    Err(IntegrityError::OriginMismatch { expected, actual }) if expected == DEFAULT_LEDGER_ORIGIN && actual == "prod/audit-log-a"
  ));

  let mut forged = rt_a1.clone();
  forged.origin = "prod/audit-log-b".into();
  assert!(matches!(forged.verify(&pk_b), Err(IntegrityError::VerificationFailed)));
  assert!(matches!(ledger.verify_checkpoint(&forged, &pk_b), Err(IntegrityError::VerificationFailed)));

  ledger.append("step", blake3_hash(b"v2")).unwrap();
  let cp_a2 = ledger.sign_checkpoint_for_origin_deterministic(k.secret_key(), "prod/audit-log-a").unwrap();
  let cp_b2 = ledger.sign_checkpoint_for_origin_deterministic(k.secret_key(), "prod/audit-log-b").unwrap();
  assert!(ledger.verify_extends_checkpoint(&cp_a1, &pk_a).is_ok() && ledger.verify_extends_checkpoint(&cp_a1, &ts_a).is_ok());
  assert!(matches!(ledger.verify_extends_checkpoint(&cp_a1, &pk_b), Err(IntegrityError::OriginMismatch { .. })));
  assert!(ledger.verify_checkpoint_continuity(&cp_a1, &cp_a2, &pk_a).is_ok() && ledger.verify_checkpoint_continuity(&cp_a1, &cp_a2, &ts_a).is_ok());
  assert!(matches!(ledger.verify_checkpoint_continuity(&cp_a1, &cp_b2, &pk_a), Err(IntegrityError::OriginMismatch { .. })));
  assert!(matches!(ledger.verify_checkpoint_continuity(&cp_b1, &cp_a2, &ts_a), Err(IntegrityError::OriginMismatch { .. })));

  assert!(matches!(ledger.sign_checkpoint_for_origin_deterministic(k.secret_key(), ""), Err(IntegrityError::Serialization(_))));
  let too_long = "o".repeat(MAX_LEDGER_ORIGIN_BYTES + 1);
  assert!(matches!(
    ledger.sign_checkpoint_for_origin_deterministic(k.secret_key(), &too_long),
    Err(IntegrityError::LimitExceeded { kind: "ledger checkpoint origin bytes", limit: MAX_LEDGER_ORIGIN_BYTES, .. })
  ));
  let oversized_wire = encode_postcard(&(cp_a1.version, cp_a1.key_id, (too_long.as_str(), cp_a1.entry_count, cp_a1.head_hash), &cp_a1.signature)).unwrap();
  assert!(matches!(LedgerCheckpoint::from_postcard(&oversized_wire), Err(IntegrityError::LimitExceeded { kind: "ledger checkpoint origin bytes", limit: MAX_LEDGER_ORIGIN_BYTES, .. })));
  let empty_wire = encode_postcard(&(cp_a1.version, cp_a1.key_id, ("", cp_a1.entry_count, cp_a1.head_hash), &cp_a1.signature)).unwrap();
  assert!(matches!(LedgerCheckpoint::from_postcard(&empty_wire), Err(IntegrityError::Serialization(_))));
  assert_eq!(LedgerCheckpoint::signing_payload_with_merkle_root(cp_a1.version, &too_long, cp_a1.entry_count, &cp_a1.head_hash, &cp_a1.merkle_root, &cp_a1.key_id), cp_payload_ref(&cp_a1, &too_long));
}

#[cfg(all(feature = "ledger", feature = "pqc"))]
#[test]
fn ledger_checkpoint_continuity_verifies_extensions_key_rotation_and_rejects_rollback_truncation_fork() {
  let (kp1, kp2) = (kp(31), kp(32));
  let (pk1_pol, pk2_pol) = (VerifyPolicy::with_public_key(kp1.public_key()), VerifyPolicy::with_public_key(kp2.public_key()));

  let mut ledger = IntegrityLedger::with_max_entries(4);
  let cp0 = ledger.sign_checkpoint_deterministic(kp1.secret_key()).unwrap();
  ledger.append("e0", blake3_hash(b"0")).unwrap();
  ledger.append("e1", blake3_hash(b"1")).unwrap();
  let cp2 = ledger.sign_checkpoint_deterministic(kp1.secret_key()).unwrap();
  assert!(
    ledger.verify_extends_checkpoint(&cp0, &pk1_pol).is_ok() && ledger.verify_checkpoint_continuity(&cp0, &cp2, &pk1_pol).is_ok() && ledger.verify_checkpoint_continuity(&cp2, &cp2, &pk1_pol).is_ok()
  );

  ledger.append("e2", blake3_hash(b"2")).unwrap();
  ledger.append("e3", blake3_hash(b"3")).unwrap();
  let cp4 = ledger.sign_checkpoint_deterministic(kp2.secret_key()).unwrap();

  let mut store = TrustStore::new();
  store.insert_with_window(kp1.public_key().clone(), Some(100), Some(200)).unwrap();
  store.insert_with_window(kp2.public_key().clone(), Some(150), Some(300)).unwrap();
  let pol_175 = VerifyPolicy::with_trust_store(&store).at(175);
  assert!(ledger.verify_extends_checkpoint(&cp2, &pol_175).is_ok() && ledger.verify_checkpoint_continuity(&cp2, &cp4, &pol_175).is_ok());
  assert!(matches!(ledger.verify_checkpoint_continuity(&cp2, &cp4, &VerifyPolicy::with_trust_store(&store).at(120)), Err(IntegrityError::NotYetValid { .. })));
  assert!(matches!(ledger.verify_checkpoint_continuity(&cp2, &cp4, &VerifyPolicy::with_trust_store(&store).at(250)), Err(IntegrityError::Expired { .. })));
  assert!(matches!(ledger.verify_checkpoint_continuity(&cp4, &cp2, &pol_175), Err(IntegrityError::SequenceMismatch { expected: 4, actual: 2, .. })));

  let mut short = IntegrityLedger::new();
  short.append("e0", blake3_hash(b"0")).unwrap();
  short.append("e1", blake3_hash(b"1")).unwrap();
  assert!(matches!(short.verify_checkpoint_continuity(&cp2, &cp4, &pol_175), Err(IntegrityError::SequenceMismatch { expected: 4, actual: 2, .. })));
  assert!(matches!(short.verify_extends_checkpoint(&cp4, &pk2_pol), Err(IntegrityError::SequenceMismatch { expected: 4, actual: 2, .. })));

  ledger.append("e4", blake3_hash(b"4")).unwrap();
  ledger.append("e5", blake3_hash(b"5")).unwrap();
  assert_eq!(ledger.evicted_count(), 2);
  let cp6 = ledger.sign_checkpoint_deterministic(kp2.secret_key()).unwrap();
  assert!(ledger.verify_checkpoint_continuity(&cp2, &cp6, &pol_175).is_ok());
  assert!(matches!(ledger.verify_checkpoint_continuity(&cp0, &cp6, &pol_175), Err(IntegrityError::SequenceMismatch { expected: 0, actual: 2, .. })));

  ledger.append("e6", blake3_hash(b"6")).unwrap();
  assert_eq!(ledger.evicted_count(), 3);
  let cp7 = ledger.sign_checkpoint_deterministic(kp2.secret_key()).unwrap();
  assert!(matches!(ledger.verify_checkpoint_continuity(&cp2, &cp7, &pol_175), Err(IntegrityError::SequenceMismatch { expected: 2, actual: 3, .. })));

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

  let mut bad_cp4 = cp4_fork.clone();
  bad_cp4.signature = flip_sig(&bad_cp4.signature);
  assert!(matches!(forked.verify_checkpoint_continuity(&cp2_fork, &bad_cp4, &pol_175), Err(IntegrityError::VerificationFailed)));

  store.revoke(kp1.public_key().key_id());
  assert!(matches!(forked.verify_checkpoint_continuity(&cp2_fork, &cp4_fork, &VerifyPolicy::with_trust_store(&store).at(175)), Err(IntegrityError::RevokedKey(_))));
}

#[cfg(all(feature = "ledger", feature = "pqc"))]
#[test]
fn ledger_checkpoint_enforces_checkpoint_key_role() {
  let (cp_kp, root_kp, wasm_kp) = (kp(111), kp(112), kp(113));
  let (cp_id, root_id, wasm_id) = (cp_kp.public_key().key_id(), root_kp.public_key().key_id(), wasm_kp.public_key().key_id());

  let mut store = TrustStore::new();
  store.insert_with_roles(cp_kp.public_key().clone(), KeyRoles::CHECKPOINT).unwrap();
  store.insert_with_roles(root_kp.public_key().clone(), KeyRoles::ROOT).unwrap();
  store.insert_with_roles(wasm_kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();

  let mut ledger = IntegrityLedger::new();
  ledger.append("e0", blake3_hash(b"0")).unwrap();
  let (cp_ok_1, cp_root, cp_wasm) = (
    ledger.sign_checkpoint_deterministic(cp_kp.secret_key()).unwrap(),
    ledger.sign_checkpoint_deterministic(root_kp.secret_key()).unwrap(),
    ledger.sign_checkpoint_deterministic(wasm_kp.secret_key()).unwrap(),
  );
  ledger.append("e1", blake3_hash(b"1")).unwrap();
  let (cp_ok_2, cp_root_2, cp_wasm_2) = (
    ledger.sign_checkpoint_deterministic(cp_kp.secret_key()).unwrap(),
    ledger.sign_checkpoint_deterministic(root_kp.secret_key()).unwrap(),
    ledger.sign_checkpoint_deterministic(wasm_kp.secret_key()).unwrap(),
  );

  let pol = VerifyPolicy::with_trust_store(&store).at(100);
  assert!(
    cp_ok_2.verify(&pol).is_ok()
      && ledger.verify_checkpoint(&cp_ok_2, &pol).is_ok()
      && ledger.verify_extends_checkpoint(&cp_ok_1, &pol).is_ok()
      && ledger.verify_checkpoint_continuity(&cp_ok_1, &cp_ok_2, &pol).is_ok()
  );
  for (early, late, id, actual) in [(&cp_root, &cp_root_2, root_id, KeyRoles::ROOT), (&cp_wasm, &cp_wasm_2, wasm_id, KeyRoles::WASM_PLUGIN)] {
    let exp = Err(IntegrityError::UnauthorizedRole { key_id: id, required: KeyRoles::CHECKPOINT, actual });
    assert_eq!(late.verify(&pol), exp);
    assert_eq!(ledger.verify_checkpoint(late, &pol), exp);
    assert_eq!(ledger.verify_extends_checkpoint(early, &pol), exp);
    assert_eq!(ledger.verify_checkpoint_continuity(early, &cp_ok_2, &pol), exp);
    assert_eq!(ledger.verify_checkpoint_continuity(&cp_ok_1, late, &pol), exp);
  }
  assert_eq!(store.roles(&cp_id), Some(KeyRoles::CHECKPOINT));
}

#[cfg(feature = "ledger")]
#[test]
fn ledger_rejects_overlong_non_canonical_varints() {
  let mut ledger = IntegrityLedger::new();
  let e = ledger.append("k", blake3_hash(b"payload")).unwrap().clone();
  assert!(IntegrityLedger::from_postcard_verified(&ledger.to_postcard().unwrap()).is_ok());

  let z = Blake3Hash::ZERO.as_bytes();
  for bad in [
    concat(&[&[0x80, 0x00], z, &[0x00, 0x00]]),
    concat(&[&[0x00], z, &[0x00, 0x80, 0x00]]),
    concat(&[&[0x00], z, &[0x00, 0x01, 0x80, 0x00], e.prev_hash.as_bytes(), e.payload_hash.as_bytes(), &[0x01, b'k'], e.entry_hash.as_bytes()]),
    concat(&[&[0x00], z, &[0x00, 0x01, 0x00], e.prev_hash.as_bytes(), e.payload_hash.as_bytes(), &[0x81, 0x00, b'k'], e.entry_hash.as_bytes()]),
  ] {
    assert!(matches!(IntegrityLedger::from_postcard_verified(&bad), Err(IntegrityError::Serialization(_))));
  }
}

#[cfg(feature = "ledger")]
#[test]
fn ledger_evicted_u64_max_with_entries_returns_sequence_mismatch_without_overflow() {
  let mut sample = IntegrityLedger::new();
  let mut entry = sample.append("a", blake3_hash(b"1")).unwrap().clone();
  entry.seq = u64::MAX;
  let anchor = blake3_hash(b"anchor");
  let peaks = vec![Blake3Hash::ZERO; 64];

  let wire = encode_postcard(&(u64::MAX, anchor, &peaks, vec![entry.clone()])).unwrap();
  assert!(matches!(IntegrityLedger::from_postcard_verified(&wire), Err(IntegrityError::SequenceMismatch { index: 1, expected: u64::MAX, actual: u64::MAX })));

  let header_only = concat(&[&encode_postcard(&u64::MAX).unwrap(), anchor.as_bytes(), &encode_postcard(&peaks).unwrap(), &encode_postcard(&(DEFAULT_LEDGER_MAX_ENTRIES as u64)).unwrap()]);
  assert!(matches!(IntegrityLedger::from_postcard_verified(&header_only), Err(IntegrityError::SequenceMismatch { expected: u64::MAX, actual: u64::MAX, .. })));

  let deserialized: IntegrityLedger = serde_json::from_str(&serde_json::to_string(&(u64::MAX, anchor, &peaks, vec![entry])).unwrap()).unwrap();
  assert!(matches!(deserialized.verify(), Err(IntegrityError::SequenceMismatch { index: 1, expected: u64::MAX, actual: u64::MAX })));
}

#[cfg(feature = "ledger")]
#[test]
fn ledger_corrupt_first_entry_or_anchor_with_large_count_fails_fast_without_allocating() {
  let mut ledger = IntegrityLedger::new();
  let mut corrupt = ledger.append("e0", blake3_hash(b"0")).unwrap().clone();
  corrupt.entry_hash = blake3_hash(b"corrupt-hash");
  let max_cnt = encode_postcard(&(DEFAULT_LEDGER_MAX_ENTRIES as u64)).unwrap();

  let wire = concat(&[&[0x00], Blake3Hash::ZERO.as_bytes(), &[0x00], &max_cnt, &encode_postcard(&corrupt).unwrap()]);
  assert!(matches!(IntegrityLedger::from_postcard_verified(&wire), Err(IntegrityError::EntryHashMismatch { index: 0, .. })));

  let bad_anchor = concat(&[&[0x00], blake3_hash(b"non-zero-anchor").as_bytes(), &[0x00], &max_cnt]);
  assert!(matches!(IntegrityLedger::from_postcard_verified(&bad_anchor), Err(IntegrityError::BrokenLink { index: 0, .. })));
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_from_postcard_handles_4096_shared_prefix_revocations_cleanly() {
  let count = TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED;
  let shared = [0xAAu8; 8];
  let mk = |i: usize| {
    let mut raw = [0u8; 32];
    raw[..8].copy_from_slice(&shared);
    raw[8..16].copy_from_slice(&(i as u64).to_le_bytes());
    Blake3Hash::from_bytes(raw)
  };
  let mut store = TrustStore::new();
  let hashes: Vec<_> = (0..count).map(mk).collect();
  for &h in &hashes {
    assert!(store.revoke(h));
  }
  assert_eq!(store.revoked_len(), count);
  let wire = store.to_postcard().unwrap();
  let rt = TrustStore::from_postcard(&wire).unwrap();
  assert_eq!((rt.revoked_len(), &rt, rt.digest(b"prefix-dos-test"), rt.to_postcard().unwrap()), (count, &store, store.digest(b"prefix-dos-test"), wire));
  assert!(hashes.iter().all(|h| rt.is_revoked(h)) && !rt.is_revoked(&mk(count)));
}

#[cfg(feature = "pqc")]
#[test]
fn ml_kem_768_round_trip_domain_separated_session_key_and_tamper() {
  let (d, z) = ([0x42u8; ML_KEM_768_SEED_LEN], [0x24u8; ML_KEM_768_SEED_LEN]);
  let (kp_a, kp_b) = (MlKem768Keypair::from_seed(&d, &z), MlKem768Keypair::from_seed(&d, &z));
  assert_eq!((kp_a.public_key(), kp_a.public_key().as_bytes().len()), (kp_b.public_key(), ML_KEM_768_PUBLIC_KEY_LEN));
  let sk_bytes = kp_a.secret_key().try_to_bytes().unwrap();
  assert_eq!(sk_bytes.len(), ML_KEM_768_SECRET_KEY_LEN);
  let sk_rt = MlKem768SecretKey::try_from_slice(&sk_bytes[..]).unwrap();
  assert_eq!(sk_rt.public_key_ref(), kp_a.public_key());

  let (ct, session_enc) = kp_a.public_key().encapsulate_from_seed(&[0x19u8; ML_KEM_768_SEED_LEN]);
  assert_eq!((ct.as_bytes().len(), session_enc.as_bytes().len()), (ML_KEM_768_CIPHERTEXT_LEN, ML_KEM_768_SESSION_KEY_LEN));
  let session_dec = kp_a.decapsulate(&ct).unwrap();
  assert_eq!((&session_enc, sk_rt.decapsulate(&ct).unwrap()), (&session_dec, session_enc.clone()));

  let tag = session_enc.tag(b"frame-payload");
  assert!(session_dec.verify_tag(b"frame-payload", &tag) && !session_dec.verify_tag(b"frame-tampered", &tag));

  let mut bad_ct = *ct.as_bytes();
  bad_ct[0] ^= 0x01;
  let bad_session = kp_a.decapsulate(&MlKem768Ciphertext::from_bytes(bad_ct)).unwrap();
  assert_ne!(bad_session, session_enc);
  assert!(!bad_session.verify_tag(b"frame-payload", &tag));

  #[cfg(not(target_arch = "wasm32"))]
  {
    let r = MlKem768Keypair::generate().unwrap();
    let (rct, renc) = r.public_key().encapsulate().unwrap();
    assert_eq!(renc, r.decapsulate(&rct).unwrap());
  }

  assert_eq!(MlKem768PublicKey::try_from_slice(&[0u8; 16]), Err(IntegrityError::InvalidLength { kind: "ML-KEM-768 public key", expected: ML_KEM_768_PUBLIC_KEY_LEN, actual: 16 }));
  assert_eq!(MlKem768SecretKey::try_from_slice(&[0u8; 16]).unwrap_err(), IntegrityError::InvalidLength { kind: "ML-KEM-768 secret key", expected: ML_KEM_768_SECRET_KEY_LEN, actual: 16 });
  assert_eq!(MlKem768Ciphertext::try_from_slice(&[0u8; 16]), Err(IntegrityError::InvalidLength { kind: "ML-KEM-768 ciphertext", expected: ML_KEM_768_CIPHERTEXT_LEN, actual: 16 }));
  assert_eq!(decode_postcard::<MlKem768PublicKey>(&encode_postcard(kp_a.public_key()).unwrap()).unwrap(), *kp_a.public_key());
  assert_eq!(decode_postcard::<MlKem768Ciphertext>(&encode_postcard(&ct).unwrap()).unwrap(), ct);
}

#[test]
fn ascii_integer_formatting_matches_std_display() {
  use cordis_integrity::ascii::{fmt_i64, fmt_u64, fmt_u128};
  let (mut b64, mut bi64, mut b128) = ([0u8; 20], [0u8; 21], [0u8; 40]);
  for n in [0u64, 1, 9, 10, 99, 100, 999, 1000, 12_345_678, u64::MAX - 1, u64::MAX] {
    assert_eq!(fmt_u64(n, &mut b64), n.to_string().as_bytes());
  }
  for n in [i64::MIN, i64::MIN + 1, -1_000_000, -100, -10, -1, 0, 1, 10, 100, i64::MAX - 1, i64::MAX] {
    assert_eq!(fmt_i64(n, &mut bi64), n.to_string().as_bytes());
  }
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
    u64::MAX as u128 + 1,
    1_000_000_000_000_000_000_000,
    10u128.pow(36),
    10u128.pow(36) + 1,
    u128::MAX - 1,
    u128::MAX,
  ] {
    assert_eq!(fmt_u128(n, &mut b128), n.to_string().as_bytes());
  }
}

#[cfg(all(feature = "ledger", feature = "pqc"))]
#[test]
fn checkpoint_rejects_overlong_non_canonical_varints_and_matches_serde_wire() {
  let k = kp(77);
  let mut ledger = IntegrityLedger::new();
  ledger.append("e0", blake3_hash(b"0")).unwrap();
  let cp = ledger.sign_checkpoint_for_origin_deterministic(k.secret_key(), "abc").unwrap();
  let wire = cp.to_postcard().unwrap();
  assert_eq!(wire, encode_postcard(&cp).unwrap());
  assert_eq!(LedgerCheckpoint::from_postcard(&wire).unwrap(), cp);

  let sig_len = encode_postcard(&(ML_DSA_65_SIGNATURE_LEN as u64)).unwrap();
  let legacy_v1 = build_cp_wire(&cp, &[0x01], &[0x03], &[0x01], &sig_len);
  assert_eq!(LedgerCheckpoint::from_postcard(&legacy_v1).unwrap(), cp);
  assert_eq!(concat(&[&legacy_v1, &[0x00]]), wire);
  for bad in [
    build_cp_wire(&cp, &[0x81, 0x00], &[0x03], &[0x01], &sig_len),
    build_cp_wire(&cp, &[0x01], &[0x83, 0x00], &[0x01], &sig_len),
    build_cp_wire(&cp, &[0x01], &[0x03], &[0x81, 0x00], &sig_len),
    build_cp_wire(&cp, &[0x01], &[0x03], &[0x01], &[0xED, 0x99, 0x00]),
  ] {
    assert!(matches!(LedgerCheckpoint::from_postcard(&bad), Err(IntegrityError::Serialization(ref m)) if m.contains("non-canonical varint")));
  }
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_and_update_reject_overlong_non_canonical_varints() {
  let root_kp = kp(88);
  let mut store = TrustStore::new();
  store.insert_with_window_and_roles(root_kp.public_key().clone(), Some(1), Some(2), KeyRoles::ROOT).unwrap();
  let wire = store.to_postcard().unwrap();
  assert_eq!(wire, encode_postcard(&store).unwrap());
  assert_eq!(TrustStore::from_postcard(&wire).unwrap(), store);

  let pk_len = encode_postcard(&(ML_DSA_65_PUBLIC_KEY_LEN as u64)).unwrap();
  let pk_over = &[0xA0u8, 0x8F, 0x00];
  let b = |kl: &[u8], pl: &[u8], rl: &[u8], wl: &[u8], nb: &[u8], v: &[u8], rll: &[u8]| build_store_wire(root_kp.public_key(), [kl, pl, rl, wl, nb, &[2], v, rll]);
  assert_eq!(b(&[1], &pk_len, &[0], &[1], &[1], &[0], &[1]), wire);
  for bad in [
    b(&[0x81, 0], &pk_len, &[0], &[1], &[1], &[0], &[1]),
    b(&[1], pk_over, &[0], &[1], &[1], &[0], &[1]),
    b(&[1], &pk_len, &[0x80, 0], &[1], &[1], &[0], &[1]),
    b(&[1], &pk_len, &[0], &[0x81, 0], &[1], &[0], &[1]),
    b(&[1], &pk_len, &[0], &[1], &[0x81, 0], &[0], &[1]),
    b(&[1], &pk_len, &[0], &[1], &[1], &[0x80, 0], &[1]),
    b(&[1], &pk_len, &[0], &[1], &[1], &[0], &[0x81, 0]),
    concat(&[pk_over, root_kp.public_key().as_bytes()]),
  ] {
    assert!(matches!(TrustStore::from_postcard(&bad), Err(IntegrityError::Serialization(ref m)) if m.contains("non-canonical varint")));
  }

  let update = TrustStoreUpdate::sign_deterministic(root_kp.secret_key(), 1, 10, store.clone()).unwrap();
  let u_wire = update.to_postcard().unwrap();
  assert_eq!(TrustStoreUpdate::from_postcard(&u_wire).unwrap(), update);
  let store_v1_wire = update.body.store.to_postcard().unwrap();
  let sig_len = encode_postcard(&(ML_DSA_65_SIGNATURE_LEN as u64)).unwrap();
  let bu = |ev: &[u8], bv: &[u8], exp: &[u8], sb: &[u8], sl: &[u8]| concat(&[ev, update.key_id.as_bytes(), bv, exp, sb, &[0], &[0], sl, update.signature.as_slice()]);
  assert_eq!(bu(&[1], &[1], &[0x0A], &store_v1_wire, &sig_len), u_wire);
  let over_inner = b(&[1], &pk_len, &[0], &[1], &[1], &[0x81, 0], &[1]);
  for bad in [
    bu(&[0x81, 0], &[1], &[0x0A], &store_v1_wire, &sig_len),
    bu(&[1], &[0x81, 0], &[0x0A], &store_v1_wire, &sig_len),
    bu(&[1], &[1], &[0x8A, 0], &store_v1_wire, &sig_len),
    bu(&[1], &[1], &[0x0A], &over_inner, &sig_len),
    bu(&[1], &[1], &[0x0A], &store_v1_wire, &[0xED, 0x99, 0x00]),
  ] {
    assert!(matches!(TrustStoreUpdate::from_postcard(&bad), Err(IntegrityError::Serialization(ref m)) if m.contains("non-canonical varint")));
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
  assert_eq!(store.to_postcard().unwrap(), encode_postcard(&store).unwrap());
  assert!(serde_json::to_string(&store).is_ok());

  let mut extra = [0u8; 32];
  extra[..8].copy_from_slice(&(max_rev as u64).to_le_bytes());
  store.revoke(Blake3Hash::from_bytes(extra));
  assert_eq!(store.revoked_len(), max_rev + 1);
  assert_eq!(store.to_postcard(), Err(IntegrityError::LimitExceeded { kind: "trust store revocations", limit: max_rev, actual: max_rev + 1 }));
  assert_eq!(encode_postcard(&store), Err(PostcardError::SerdeSerCustom));
  assert!(serde_json::to_string(&store).unwrap_err().to_string().contains("trust store revocations"));
}

#[cfg(feature = "pqc")]
#[test]
fn ml_kem_768_context_binding_and_labeled_subkey_derivation() {
  let (d, z, seed) = ([0x33u8; ML_KEM_768_SEED_LEN], [0x44u8; ML_KEM_768_SEED_LEN], [0x55u8; ML_KEM_768_SEED_LEN]);
  let k = MlKem768Keypair::from_seed(&d, &z);
  let (pk, sk) = (k.public_key(), k.secret_key());

  let (ct_leg, sess_leg) = pk.encapsulate_from_seed(&seed);
  let (ct_emp, sess_emp) = pk.encapsulate_from_seed_with_context(&seed, &[]);
  assert_eq!((&ct_leg, &sess_leg), (&ct_emp, &sess_emp));
  assert_eq!(k.decapsulate(&ct_emp).unwrap(), sess_leg);
  assert_eq!(k.decapsulate_with_context(&ct_emp, &[]).unwrap(), sess_leg);
  assert_eq!(sk.decapsulate_with_context(&ct_emp, &[]).unwrap(), sess_leg);

  let (ctx_a, ctx_b) = (b"cordis:session:tenant-a:v1", b"cordis:session:tenant-b:v1");
  let (ct_a, sess_a) = pk.encapsulate_from_seed_with_context(&seed, ctx_a);
  assert_eq!(ct_a, ct_leg);
  assert_ne!(sess_a, sess_leg);
  assert_eq!((k.decapsulate_with_context(&ct_a, ctx_a).unwrap(), sk.decapsulate_with_context(&ct_a, ctx_a).unwrap()), (sess_a.clone(), sess_a.clone()));
  assert_ne!(k.decapsulate_with_context(&ct_a, ctx_b).unwrap(), sess_a);
  assert_ne!(k.decapsulate(&ct_a).unwrap(), sess_a);

  #[cfg(not(target_arch = "wasm32"))]
  {
    let (rct, renc) = pk.encapsulate_with_context(ctx_a).unwrap();
    assert_eq!(k.decapsulate_with_context(&rct, ctx_a).unwrap(), renc);
    assert_ne!(k.decapsulate_with_context(&rct, ctx_b).unwrap(), renc);
  }

  let (sub_enc, sub_mac, sub_s2c) = (sess_a.derive_subkey(b"aead-key", b"dir=c2s"), sess_a.derive_subkey(b"mac-key", b"dir=c2s"), sess_a.derive_subkey(b"aead-key", b"dir=s2c"));
  assert!(sub_enc != sess_a && sub_enc != sub_mac && sub_enc != sub_s2c && sub_mac != sub_s2c);
  assert_eq!(sub_enc, sess_a.derive_subkey(b"aead-key", b"dir=c2s"));
  assert_ne!(sess_a.derive_subkey(b"ab", b"c"), sess_a.derive_subkey(b"a", b"bc"));

  let (mut ea1, mut ea2) = ([0u8; 48], [0u8; 48]);
  sess_a.export_secret(b"ab", b"c", &mut ea1);
  sess_a.export_secret(b"a", b"bc", &mut ea2);
  assert_ne!(ea1, ea2);

  sess_a.export_secret(b"aead-key", b"dir=c2s", &mut []);
  let (mut o16, mut o32, mut o32b, mut o64, mut o128) = ([0u8; 16], [0u8; 32], [0u8; 32], [0u8; 64], [0u8; 128]);
  for out in [&mut o16[..], &mut o32[..], &mut o32b[..], &mut o64[..], &mut o128[..]] {
    sess_a.export_secret(b"aead-key", b"dir=c2s", out);
  }
  assert_eq!(o32, o32b);
  assert!(&o32 != sub_enc.as_bytes() && o16 != o32[..16] && o32 != o64[..32] && o64 != o128[..64] && o64[..32] != o64[32..]);

  let mut sk_clone = sk.clone();
  zeroize::Zeroize::zeroize(&mut sk_clone);
  assert!(matches!(sk_clone.try_to_bytes(), Err(IntegrityError::InvalidKey(_))));
  assert!(matches!(sk_clone.decapsulate_with_context(&ct_a, ctx_a), Err(IntegrityError::InvalidKey(_))));
}

#[cfg(feature = "pqc")]
#[test]
fn ml_kem_768_error_paths_report_accurate_messages() {
  for (err, kind, expected) in [
    (MlKem768PublicKey::try_from_slice(&[0u8; 16]).unwrap_err(), "ML-KEM-768 public key", ML_KEM_768_PUBLIC_KEY_LEN),
    (MlKem768SecretKey::try_from_slice(&[0u8; 16]).unwrap_err(), "ML-KEM-768 secret key", ML_KEM_768_SECRET_KEY_LEN),
    (MlKem768Ciphertext::try_from_slice(&[0u8; 16]).unwrap_err(), "ML-KEM-768 ciphertext", ML_KEM_768_CIPHERTEXT_LEN),
  ] {
    assert_eq!(err, IntegrityError::InvalidLength { kind, expected, actual: 16 });
    let msg = err.to_string();
    assert!(msg.contains(kind) && !msg.contains("ML-DSA-65"));
  }
  for err in [MlKem768PublicKey::try_from_slice(&[0xFFu8; ML_KEM_768_PUBLIC_KEY_LEN]).unwrap_err(), MlKem768SecretKey::try_from_slice(&[0xFFu8; ML_KEM_768_SECRET_KEY_LEN]).unwrap_err()] {
    assert!(matches!(err, IntegrityError::InvalidKey(_)) && !err.to_string().contains("ML-DSA-65"));
  }
  let k = MlKem768Keypair::from_seed(&[0x11; ML_KEM_768_SEED_LEN], &[0x22; ML_KEM_768_SEED_LEN]);
  let (ct, _) = k.public_key().encapsulate_from_seed(&[0x33; ML_KEM_768_SEED_LEN]);
  let mut sk = k.secret_key().clone();
  zeroize::Zeroize::zeroize(&mut sk);
  let decap_err = sk.decapsulate(&ct).unwrap_err();
  assert!(matches!(decap_err, IntegrityError::InvalidKey(_)) && decap_err.to_string().contains("ML-KEM-768 secret key has been zeroized") && !decap_err.to_string().contains("ML-DSA-65"));

  let kem_msg = IntegrityError::KemFailed("rng entropy unavailable".into()).to_string();
  assert_eq!(kem_msg, "ML-KEM-768 operation failed: rng entropy unavailable");
  assert!(!kem_msg.contains("ML-DSA-65") && !kem_msg.contains("signing"));
  assert_eq!(IntegrityError::SigningFailed("rng entropy unavailable".into()).to_string(), "ML-DSA-65 signing failed: rng entropy unavailable");
}

#[cfg(feature = "pqc")]
#[test]
fn pqc_zeroize_on_drop_guard_debug_redaction_and_post_zeroize_fail_closed() {
  const fn assert_zeroize_on_drop<T: zeroize::ZeroizeOnDrop>() {}
  assert_zeroize_on_drop::<MlDsa65SecretKey>();
  assert_zeroize_on_drop::<MlKem768SecretKey>();
  assert_zeroize_on_drop::<MlKem768SessionKey>();

  let kem_kp = MlKem768Keypair::from_seed(&[0x61; ML_KEM_768_SEED_LEN], &[0x62; ML_KEM_768_SEED_LEN]);
  let kem_sk = kem_kp.secret_key();
  let (ct, mut session) = kem_kp.public_key().encapsulate_from_seed(&[0x63; ML_KEM_768_SEED_LEN]);

  let (sk_hex, sess_hex) = (encode_hex_lower(&kem_sk.try_to_bytes().unwrap()[..32]), encode_hex_lower(session.as_bytes()));
  let (sk_dbg, sess_dbg, kp_dbg) = (format!("{kem_sk:?}"), format!("{session:?}"), format!("{kem_kp:?}"));
  assert_eq!((sk_dbg.as_str(), sess_dbg.as_str()), ("MlKem768SecretKey { bytes: \"[REDACTED]\" }", "MlKem768SessionKey { bytes: \"[REDACTED]\" }"));
  assert!(kp_dbg.contains("[REDACTED]") && !sk_dbg.contains(&sk_hex) && !kp_dbg.contains(&sk_hex) && !sess_dbg.contains(&sess_hex));

  let mut kem_sk_z = kem_sk.clone();
  zeroize::Zeroize::zeroize(&mut kem_sk_z);
  assert!(matches!(kem_sk_z.try_to_bytes(), Err(IntegrityError::InvalidKey(ref m)) if m.contains("ML-KEM-768 secret key has been zeroized")));
  assert!(matches!(kem_sk_z.decapsulate(&ct), Err(IntegrityError::InvalidKey(ref m)) if m.contains("ML-KEM-768 secret key has been zeroized")));
  assert!(matches!(kem_sk_z.decapsulate_with_context(&ct, b"ctx"), Err(IntegrityError::InvalidKey(ref m)) if m.contains("ML-KEM-768 secret key has been zeroized")));
  zeroize::Zeroize::zeroize(&mut kem_sk_z);
  assert_eq!(format!("{kem_sk_z:?}"), "MlKem768SecretKey { bytes: \"[REDACTED]\" }");
  assert!(matches!(kem_sk_z.decapsulate(&ct), Err(IntegrityError::InvalidKey(_))));

  assert_ne!(session.as_bytes(), &[0u8; ML_KEM_768_SESSION_KEY_LEN]);
  zeroize::Zeroize::zeroize(&mut session);
  assert_eq!(session.as_bytes(), &[0u8; ML_KEM_768_SESSION_KEY_LEN]);

  let mut dsa_sk_z = kp(0x64).secret_key().clone();
  zeroize::Zeroize::zeroize(&mut dsa_sk_z);
  assert!(matches!(dsa_sk_z.try_to_bytes(), Err(IntegrityError::InvalidKey(ref m)) if m.contains("ML-DSA-65 secret key has been zeroized")));
  assert!(matches!(dsa_sk_z.sign_deterministic(b"msg", b"ctx"), Err(IntegrityError::InvalidKey(ref m)) if m.contains("ML-DSA-65 secret key has been zeroized")));
  #[cfg(not(target_arch = "wasm32"))]
  assert!(matches!(dsa_sk_z.sign(b"msg", b"ctx"), Err(IntegrityError::InvalidKey(ref m)) if m.contains("ML-DSA-65 secret key has been zeroized")));
}

#[cfg(feature = "pqc")]
#[test]
fn ml_kem_768_malformed_fips203_keys_and_from_seed_sensitivity() {
  for delta in [ML_KEM_768_PUBLIC_KEY_LEN - 1, ML_KEM_768_PUBLIC_KEY_LEN + 1] {
    assert_eq!(MlKem768PublicKey::try_from_slice(&vec![0u8; delta]), Err(IntegrityError::InvalidLength { kind: "ML-KEM-768 public key", expected: ML_KEM_768_PUBLIC_KEY_LEN, actual: delta }));
  }
  assert_eq!(decode_postcard::<MlKem768PublicKey>(&encode_postcard(&vec![0u8; ML_KEM_768_PUBLIC_KEY_LEN - 1]).unwrap()), Err(PostcardError::SerdeDeCustom));
  assert_eq!(decode_postcard::<MlKem768Ciphertext>(&encode_postcard(&vec![0u8; ML_KEM_768_CIPHERTEXT_LEN + 1]).unwrap()), Err(PostcardError::SerdeDeCustom));

  let k = MlKem768Keypair::from_seed(&[0x71; ML_KEM_768_SEED_LEN], &[0x72; ML_KEM_768_SEED_LEN]);
  let mut bad_pk = k.public_key().to_bytes();
  bad_pk[0] = 0xFF;
  bad_pk[1] |= 0x0F;
  assert!(matches!(MlKem768PublicKey::try_from_slice(&bad_pk), Err(IntegrityError::InvalidKey(_))));
  assert_eq!(decode_postcard::<MlKem768PublicKey>(&encode_postcard(&bad_pk.as_slice()).unwrap()), Err(PostcardError::SerdeDeCustom));

  for delta in [ML_KEM_768_SECRET_KEY_LEN - 1, ML_KEM_768_SECRET_KEY_LEN + 1] {
    assert_eq!(MlKem768SecretKey::try_from_slice(&vec![0u8; delta]).unwrap_err(), IntegrityError::InvalidLength { kind: "ML-KEM-768 secret key", expected: ML_KEM_768_SECRET_KEY_LEN, actual: delta });
  }
  const DK_PKE_LEN: usize = 384 * 3;
  let valid_sk = k.secret_key().try_to_bytes().unwrap();
  let (mut bad_hash_sk, mut bad_ek_sk) = (*valid_sk, *valid_sk);
  bad_hash_sk[DK_PKE_LEN + ML_KEM_768_PUBLIC_KEY_LEN] ^= 0x01;
  bad_ek_sk[DK_PKE_LEN] = 0xFF;
  bad_ek_sk[DK_PKE_LEN + 1] |= 0x0F;
  assert!(matches!(MlKem768SecretKey::try_from_slice(&bad_hash_sk), Err(IntegrityError::InvalidKey(_))));
  assert!(matches!(MlKem768SecretKey::try_from_slice(&bad_ek_sk), Err(IntegrityError::InvalidKey(_))));

  let (d, z) = ([0xA5u8; ML_KEM_768_SEED_LEN], [0x5Au8; ML_KEM_768_SEED_LEN]);
  let kem_base = MlKem768Keypair::from_seed(&d, &z);
  let kem_base_sk = kem_base.secret_key().try_to_bytes().unwrap();
  let (ct_base, sess_base) = kem_base.public_key().encapsulate_from_seed(&[0x3Cu8; ML_KEM_768_SEED_LEN]);
  let mut t_ct = *ct_base.as_bytes();
  t_ct[0] ^= 0x01;
  let tampered_ct = MlKem768Ciphertext::from_bytes(t_ct);
  let rej_base = kem_base.decapsulate(&tampered_ct).unwrap();

  for (idx, mask) in [(0usize, 0x01u8), (ML_KEM_768_SEED_LEN - 1, 0x80u8)] {
    let (mut df, mut zf) = (d, z);
    df[idx] ^= mask;
    zf[idx] ^= mask;
    let kp_d = MlKem768Keypair::from_seed(&df, &z);
    assert_ne!(kp_d.public_key(), kem_base.public_key());
    assert_ne!(kp_d.secret_key().try_to_bytes().unwrap().as_slice(), kem_base_sk.as_slice());
    let kp_z = MlKem768Keypair::from_seed(&d, &zf);
    assert_eq!(kp_z.public_key(), kem_base.public_key());
    assert_ne!(kp_z.secret_key().try_to_bytes().unwrap().as_slice(), kem_base_sk.as_slice());
    assert_ne!(kp_z.decapsulate(&tampered_ct).unwrap(), rej_base);
  }
  let mut enc_flip = [0x3Cu8; ML_KEM_768_SEED_LEN];
  enc_flip[ML_KEM_768_SEED_LEN - 1] ^= 0x01;
  let (ct_flip, sess_flip) = kem_base.public_key().encapsulate_from_seed(&enc_flip);
  assert!(ct_flip != ct_base && sess_flip != sess_base);

  let dsa_seed = [0x4Du8; 32];
  let dsa_base = MlDsa65Keypair::from_seed(&dsa_seed);
  let dsa_sig = dsa_base.secret_key().sign_deterministic(b"seed-check", b"ctx").unwrap();
  for (idx, mask) in [(0usize, 0x01u8), (31usize, 0x80u8)] {
    let mut sf = dsa_seed;
    sf[idx] ^= mask;
    let kf = MlDsa65Keypair::from_seed(&sf);
    assert!(kf.public_key() != dsa_base.public_key() && kf.public_key().key_id() != dsa_base.public_key().key_id());
    assert_ne!(kf.secret_key().try_to_bytes().unwrap().as_slice(), dsa_base.secret_key().try_to_bytes().unwrap().as_slice());
    assert_ne!(kf.secret_key().sign_deterministic(b"seed-check", b"ctx").unwrap(), dsa_sig);
  }
}

#[cfg(all(feature = "ledger", feature = "pqc"))]
#[test]
fn trust_store_and_checkpoint_canonical_varint_overflow_and_10_byte_boundaries() {
  const OVF_10: [u8; 10] = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02];
  const OVER_11: [u8; 11] = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01];
  const ZERO_10: [u8; 10] = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00];

  let k = kp(99);
  let mut ledger = IntegrityLedger::new();
  ledger.append("v", blake3_hash(b"0")).unwrap();
  let cp = ledger.sign_checkpoint_for_origin_deterministic(k.secret_key(), "abc").unwrap();
  let sig_len = encode_postcard(&(ML_DSA_65_SIGNATURE_LEN as u64)).unwrap();

  for bv in [&OVF_10[..], &OVER_11[..], &ZERO_10[..]] {
    for bad in [build_cp_wire(&cp, bv, &[3], &[1], &sig_len), build_cp_wire(&cp, &[1], bv, &[1], &sig_len), build_cp_wire(&cp, &[1], &[3], bv, &sig_len), build_cp_wire(&cp, &[1], &[3], &[1], bv)] {
      assert!(matches!(LedgerCheckpoint::from_postcard(&bad), Err(IntegrityError::Serialization(_))));
    }
  }
  assert!(matches!(LedgerCheckpoint::from_postcard(&build_cp_wire(&cp, &[0x80, 0x80, 0x04], &[3], &[1], &sig_len)), Err(IntegrityError::Serialization(_))));

  let pk_len = encode_postcard(&(ML_DSA_65_PUBLIC_KEY_LEN as u64)).unwrap();
  let bs = |kl: &[u8], nb: &[u8], exp: &[u8], v: &[u8], rl: &[u8]| build_store_wire(k.public_key(), [kl, &pk_len, &[0], &[1], nb, exp, v, rl]);
  assert!(matches!(TrustStore::from_postcard(&bs(&[1], &[1], &[0x82, 0], &[0], &[1])), Err(IntegrityError::Serialization(ref m)) if m.contains("non-canonical varint")));
  for bv in [&OVF_10[..], &OVER_11[..], &ZERO_10[..]] {
    for bad in [bs(bv, &[1], &[2], &[0], &[1]), bs(&[1], bv, &[2], &[0], &[1]), bs(&[1], &[1], bv, &[0], &[1]), bs(&[1], &[1], &[2], bv, &[1]), bs(&[1], &[1], &[2], &[0], bv)] {
      assert!(matches!(TrustStore::from_postcard(&bad), Err(IntegrityError::Serialization(_))));
    }
  }
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_digest_and_signed_update_authenticate_embedded_store_version() {
  let root_kp = kp(121);
  let (mut base, mut target) = (TrustStore::new(), TrustStore::new());
  base.insert_with_roles(root_kp.public_key().clone(), KeyRoles::ROOT).unwrap();
  target.insert_with_roles(root_kp.public_key().clone(), KeyRoles::ROOT).unwrap();
  assert_eq!(target.version(), 0);

  let forged_wire = encode_postcard(&(
    vec![root_kp.public_key().clone()],
    Vec::<Blake3Hash>::new(),
    vec![(None::<u64>, None::<u64>)],
    u64::MAX,
    vec![KeyRoles::ROOT.bits()],
    Vec::<(Blake3Hash, String)>::new(),
    EMPTY_DELEGATIONS,
    1u32,
  ))
  .unwrap();
  let forged = TrustStore::from_postcard(&forged_wire).unwrap();
  assert_eq!(forged.version(), u64::MAX);
  assert_ne!(target.digest(b"dom"), forged.digest(b"dom"));

  let update = TrustStoreUpdate::sign_deterministic(root_kp.secret_key(), 1, 500, target).unwrap();
  assert!(base.verify_signed_update_at(&update, 250).is_ok());

  let u_forged = concat(&[
    &encode_postcard(&update.version).unwrap(),
    update.key_id.as_bytes(),
    &encode_postcard(&update.body.version).unwrap(),
    &encode_postcard(&update.body.expires_at).unwrap(),
    &forged_wire,
    &[0],
    &[0],
    &encode_postcard(&update.signature).unwrap(),
  ]);
  let decoded = TrustStoreUpdate::from_postcard(&u_forged).unwrap();
  assert_eq!(decoded.body.store.version(), u64::MAX);
  assert!(matches!(base.verify_signed_update_at(&decoded, 250), Err(IntegrityError::PolicyViolation(_))));
  assert!(matches!(base.apply_signed_update_at(&decoded, 250), Err(IntegrityError::PolicyViolation(_))));
}

#[cfg(feature = "pqc")]
#[test]
fn signed_envelope_rejects_non_canonical_overlong_varints_and_trailing_bytes() {
  let k = kp(122);
  let env = SignedEnvelope::sign_deterministic(k.secret_key(), 1, "hello".to_owned(), simple_digest, b"env").unwrap();
  let wire = env.to_postcard().unwrap();
  assert_eq!(SignedEnvelope::<String>::from_postcard_with_max_bytes(&wire, DEFAULT_MAX_POSTCARD_BYTES, 1, "env").unwrap(), env);

  let sig_len = encode_postcard(&(ML_DSA_65_SIGNATURE_LEN as u64)).unwrap();
  let body_wire = encode_postcard(&env.body).unwrap();
  let be = |ver: &[u8], sl: &[u8], tr: &[u8]| concat(&[ver, env.key_id.as_bytes(), &body_wire, sl, env.signature.as_slice(), tr]);
  assert_eq!(be(&[1], &sig_len, &[]), wire);

  for bad in [be(&[0x81, 0], &sig_len, &[]), be(&[1], &[0xED, 0x99, 0], &[]), vec![0x81, 0]] {
    assert!(matches!(SignedEnvelope::<String>::from_postcard(&bad, 1, "env"), Err(IntegrityError::Serialization(ref m)) if m.contains("non-canonical varint")));
  }
  assert!(matches!(SignedEnvelope::<String>::from_postcard_with_max_bytes(&be(&[0x80, 0x80, 0x04], &sig_len, &[]), DEFAULT_MAX_POSTCARD_BYTES, 1, "env"), Err(IntegrityError::Serialization(_))));
  assert!(
    matches!(SignedEnvelope::<String>::from_postcard_with_max_bytes(&be(&[1], &sig_len, &[0]), DEFAULT_MAX_POSTCARD_BYTES, 1, "env"), Err(IntegrityError::Serialization(ref m)) if m.contains("trailing byte"))
  );

  assert_eq!(env.to_postcard_with_max_bytes(wire.len()).unwrap(), wire);
  assert!(matches!(env.to_postcard_with_max_bytes(wire.len() - 1), Err(IntegrityError::LimitExceeded { kind: "postcard bytes", limit, actual }) if limit == wire.len() - 1 && actual > limit));

  let oversized = SignedEnvelope::sign_deterministic(
    k.secret_key(),
    1,
    vec![0xA5u8; DEFAULT_MAX_POSTCARD_BYTES],
    |v, key, b| {
      let mut h = Blake3Hasher::new();
      h.update(&v.to_le_bytes()).update(key.as_bytes()).update(&(b.len() as u64).to_le_bytes());
      h.finalize()
    },
    b"env",
  )
  .unwrap();
  assert!(matches!(oversized.to_postcard(), Err(IntegrityError::LimitExceeded { kind: "postcard bytes", limit: DEFAULT_MAX_POSTCARD_BYTES, actual }) if actual > DEFAULT_MAX_POSTCARD_BYTES));
}

#[cfg(feature = "ledger")]
#[test]
fn merkle_inclusion_proofs_cover_single_pow2_non_pow2_eviction_and_tampering() {
  let empty = IntegrityLedger::new();
  assert_eq!(empty.merkle_root(), merkle_empty_root());
  assert!(matches!(empty.merkle_inclusion_proof(0), Err(IntegrityError::SequenceMismatch { .. })));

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

  let (mut ledger, mut all) = (IntegrityLedger::new(), Vec::new());
  for i in 0..13u64 {
    all.push(ledger.append(format!("ev-{i}"), blake3_hash(&i.to_le_bytes())).unwrap().entry_hash);
    let root = ref_mth(&all);
    assert_eq!(ledger.merkle_root(), root);
    for idx in 0..=i {
      let p = ledger.merkle_inclusion_proof(idx).unwrap();
      assert!((p.leaf_index, p.tree_size) == (idx, i + 1) && p.hashes.len() <= 64);
      assert!(p.verify_inclusion(&all[idx as usize], &root).is_ok() && verify_inclusion(&p, &all[idx as usize], &root).is_ok());
    }
  }

  let (root, proof, leaf) = (ledger.merkle_root(), ledger.merkle_inclusion_proof(5).unwrap(), all[5]);
  assert!(matches!(proof.verify_inclusion(&blake3_hash(b"forged-leaf"), &root), Err(IntegrityError::DigestMismatch { .. })));
  assert!(matches!(proof.verify_inclusion(&leaf, &blake3_hash(b"wrong-root")), Err(IntegrityError::DigestMismatch { .. })));
  let (mut bad_sib, mut bad_idx, mut oob_idx, mut extra, mut short) = (proof.clone(), proof.clone(), proof.clone(), proof.clone(), proof.clone());
  bad_sib.hashes[0] = blake3_hash(b"forged-sibling");
  bad_idx.leaf_index = 6;
  oob_idx.leaf_index = 13;
  extra.hashes.push(Blake3Hash::ZERO);
  short.hashes.pop();
  assert!(matches!(bad_sib.verify_inclusion(&leaf, &root), Err(IntegrityError::DigestMismatch { .. })));
  assert!(matches!(bad_idx.verify_inclusion(&leaf, &root), Err(IntegrityError::DigestMismatch { .. })));
  assert!(matches!(oob_idx.verify_inclusion(&leaf, &root), Err(IntegrityError::SequenceMismatch { .. })));
  assert_eq!((extra.verify_inclusion(&leaf, &root), short.verify_inclusion(&leaf, &root)), (Err(IntegrityError::VerificationFailed), Err(IntegrityError::VerificationFailed)));

  let mut bounded = IntegrityLedger::with_max_entries(4);
  #[cfg(not(target_arch = "wasm32"))]
  let tile_dir = crate::common_temp_dir::TempDir::new("integrity-merkle-tiled");
  #[cfg(not(target_arch = "wasm32"))]
  let mut tiled = IntegrityLedger::with_tile_store(LedgerLimits { max_entries: 4, ..LedgerLimits::default() }, std::sync::Arc::new(cordis_integrity::PosixTileStore::new(tile_dir.path()).unwrap()));
  let mut hashes = Vec::new();
  for i in 0..11u64 {
    let eh = bounded.append(format!("b-{i}"), blake3_hash(&i.to_le_bytes())).unwrap().entry_hash;
    #[cfg(not(target_arch = "wasm32"))]
    assert_eq!(eh, tiled.append(format!("b-{i}"), blake3_hash(&i.to_le_bytes())).unwrap().entry_hash);
    hashes.push(eh);
  }
  assert_eq!((bounded.evicted_count(), bounded.merkle_root()), (7, ref_mth(&hashes)));
  assert!(matches!(bounded.merkle_inclusion_proof(6), Err(IntegrityError::SequenceMismatch { .. })));
  for seq in 7..11u64 {
    assert!(bounded.merkle_inclusion_proof(seq).unwrap().verify_inclusion(&hashes[seq as usize], &bounded.merkle_root()).is_ok());
  }
  #[cfg(not(target_arch = "wasm32"))]
  {
    for seq in 0..11u64 {
      assert!(tiled.merkle_inclusion_proof(seq).unwrap().verify_inclusion(&hashes[seq as usize], &tiled.merkle_root()).is_ok());
    }
    let untiled = IntegrityLedger::from_postcard_verified(&tiled.to_postcard().unwrap()).unwrap();
    assert!(matches!(untiled.merkle_inclusion_proof(6), Err(IntegrityError::SequenceMismatch { .. })));
  }

  let mut frontier = MerkleFrontier::new();
  assert!(frontier.is_empty());
  for h in &hashes {
    frontier.push(h);
  }
  assert_eq!((frontier.len(), frontier.root()), (hashes.len() as u64, bounded.merkle_root()));
}

#[cfg(all(feature = "ledger", feature = "pqc"))]
#[test]
fn merkle_consistency_proofs_cover_eviction_checkpoints_and_tampering() {
  let k = kp(123);
  let pol = VerifyPolicy::with_public_key(k.public_key());

  let mut full = IntegrityLedger::new();
  let mut roots = vec![full.merkle_root()];
  let mut cps = vec![full.sign_checkpoint_deterministic(k.secret_key()).unwrap()];
  for i in 0..16u64 {
    full.append(format!("c-{i}"), blake3_hash(&i.to_le_bytes())).unwrap();
    let cp = full.sign_checkpoint_deterministic(k.secret_key()).unwrap();
    assert_eq!(cp.merkle_root, full.merkle_root());
    assert!(full.verify_checkpoint(&cp, &pol).is_ok());
    roots.push(cp.merkle_root);
    cps.push(cp);
  }
  for old in 0..=16u64 {
    let p = full.merkle_consistency_proof(old).unwrap();
    assert_eq!((p.old_size, p.new_size), (old, 16));
    assert!(p.verify_consistency(&roots[old as usize], &roots[16]).is_ok());
    assert!(verify_consistency(&p, &roots[old as usize], &roots[16]).is_ok());
    assert!(cps[16].verify_consistency_from(&cps[old as usize], &p).is_ok());
    let rt: MerkleConsistencyProof = decode_postcard(&encode_postcard(&p).unwrap()).unwrap();
    assert_eq!(rt, p);
    assert!(rt.verify_consistency(&roots[old as usize], &roots[16]).is_ok());
  }

  let (mut bounded, mut bcps) = (IntegrityLedger::with_max_entries(4), Vec::new());
  for i in 0..10u64 {
    bounded.append(format!("e-{i}"), blake3_hash(&i.to_le_bytes())).unwrap();
    bcps.push(bounded.sign_checkpoint_deterministic(k.secret_key()).unwrap());
  }
  assert_eq!(bounded.evicted_count(), 6);
  for old in [4u64, 6, 7, 8, 9, 10] {
    assert!(bcps[9].verify_consistency_from(&bcps[(old - 1) as usize], &bounded.merkle_consistency_proof(old).unwrap()).is_ok());
  }
  assert!(bcps[9].verify_inclusion(&bounded.merkle_inclusion_proof(8).unwrap(), &bounded.get(8).unwrap().entry_hash).is_ok());

  let p5 = full.merkle_consistency_proof(5).unwrap();
  assert!(matches!(p5.verify_consistency(&blake3_hash(b"bad-old"), &roots[16]), Err(IntegrityError::DigestMismatch { .. })));
  assert!(matches!(p5.verify_consistency(&roots[5], &blake3_hash(b"bad-new")), Err(IntegrityError::DigestMismatch { .. })));
  let (mut bh, mut br, mut bs) = (p5.clone(), p5.clone(), p5.clone());
  bh.hashes[0] = blake3_hash(b"bad-node");
  br.old_size = 17;
  bs.new_size = 15;
  assert!(matches!(bh.verify_consistency(&roots[5], &roots[16]), Err(IntegrityError::DigestMismatch { .. })));
  assert!(matches!(br.verify_consistency(&roots[5], &roots[16]), Err(IntegrityError::SequenceMismatch { .. })));
  assert!(matches!(bs.verify_consistency(&roots[5], &roots[15]), Err(IntegrityError::DigestMismatch { .. })));

  let mut forged_cp = cps[16].clone();
  forged_cp.merkle_root = blake3_hash(b"forged-merkle-root");
  assert_eq!(forged_cp.verify(&pol), Err(IntegrityError::VerificationFailed));
  assert!(matches!(full.verify_checkpoint(&forged_cp, &pol), Err(IntegrityError::DigestMismatch { .. })));
}

#[cfg(all(feature = "ledger", feature = "pqc"))]
#[test]
fn ledger_evicted_frontier_persists_across_roundtrips_checkpoints_and_proofs() {
  let k = kp(88);
  let pol = VerifyPolicy::with_public_key(k.public_key());
  let (mut full, mut bounded) = (IntegrityLedger::new(), IntegrityLedger::with_max_entries(4));
  let mut roots = vec![merkle_empty_root()];
  let mut cps = vec![bounded.sign_checkpoint_deterministic(k.secret_key()).unwrap()];

  for i in 0..11u64 {
    let payload = blake3_hash(&i.to_le_bytes());
    full.append(format!("ev-{i}"), payload).unwrap();
    bounded.append(format!("ev-{i}"), payload).unwrap();
    assert_eq!(bounded.merkle_root(), full.merkle_root());
    roots.push(bounded.merkle_root());
    cps.push(bounded.sign_checkpoint_deterministic(k.secret_key()).unwrap());

    let rt = IntegrityLedger::from_postcard_verified(&bounded.to_postcard().unwrap()).unwrap();
    assert_eq!(
      (&rt, rt.merkle_root(), rt.merkle_root_at(0), rt.merkle_root_at(rt.total_count()), rt.merkle_root_at(rt.total_count() + 1)),
      (&bounded, bounded.merkle_root(), Some(merkle_empty_root()), Some(rt.merkle_root()), None)
    );
    let jrt: IntegrityLedger = serde_json::from_str(&serde_json::to_string(&bounded).unwrap()).unwrap();
    assert_eq!((&jrt, jrt.merkle_root()), (&bounded, bounded.merkle_root()));

    let cur = cps.last().unwrap();
    assert!(rt.verify_checkpoint(cur, &pol).is_ok());
    let evicted = rt.evicted_count();
    for s in evicted..=rt.total_count() {
      assert_eq!(rt.merkle_root_at(s), Some(roots[s as usize]));
      assert!(rt.verify_extends_checkpoint(&cps[s as usize], &pol).is_ok());
      assert!(rt.verify_checkpoint_continuity(&cps[s as usize], cur, &pol).is_ok());
      assert!(cur.verify_consistency_from(&cps[s as usize], &rt.merkle_consistency_proof(s).unwrap()).is_ok());
    }
    for seq in evicted..rt.total_count() {
      let (ip, eh) = (rt.merkle_inclusion_proof(seq).unwrap(), rt.get(seq).unwrap().entry_hash);
      assert!(ip.verify_inclusion(&eh, &rt.merkle_root()).is_ok() && cur.verify_inclusion(&ip, &eh).is_ok());
    }
  }

  let (ev, anchor, mut peaks, entries): (u64, Blake3Hash, Vec<Blake3Hash>, Vec<LedgerEntry>) = decode_postcard(&bounded.to_postcard().unwrap()).unwrap();
  assert!(!peaks.is_empty());
  peaks[0] = blake3_hash(b"mutated-peak");
  let altered = IntegrityLedger::from_postcard_verified(&encode_postcard(&(ev, anchor, &peaks, &entries)).unwrap()).unwrap();
  assert!(altered != bounded && altered.merkle_root() != bounded.merkle_root());
  assert!(matches!(altered.verify_checkpoint(cps.last().unwrap(), &pol), Err(IntegrityError::DigestMismatch { .. })));
}

#[cfg(feature = "ledger")]
#[test]
fn ledger_rejects_mismatched_evicted_peaks_and_oversized_proof_hashes() {
  let mut ledger = IntegrityLedger::with_max_entries(2);
  for i in 0..5u64 {
    ledger.append(format!("k-{i}"), blake3_hash(&i.to_le_bytes())).unwrap();
  }
  assert_eq!(ledger.evicted_count(), 3);
  let (ev, anchor, peaks, entries): (u64, Blake3Hash, Vec<Blake3Hash>, Vec<LedgerEntry>) = decode_postcard(&ledger.to_postcard().unwrap()).unwrap();
  assert_eq!(peaks.len(), 2);

  let empty_bad = encode_postcard(&(0u64, Blake3Hash::ZERO, vec![blake3_hash(b"extra")], Vec::<LedgerEntry>::new())).unwrap();
  assert!(matches!(IntegrityLedger::from_postcard_verified(&empty_bad), Err(IntegrityError::Serialization(_))));
  assert_eq!(decode_postcard::<IntegrityLedger>(&empty_bad), Err(PostcardError::SerdeDeCustom));

  for wrong_len in [0usize, 1, 3] {
    let wp = vec![blake3_hash(b"p"); wrong_len];
    let bad = encode_postcard(&(ev, anchor, &wp, &entries)).unwrap();
    assert!(matches!(IntegrityLedger::from_postcard_verified(&bad), Err(IntegrityError::Serialization(_))));
    assert_eq!(decode_postcard::<IntegrityLedger>(&bad), Err(PostcardError::SerdeDeCustom));
    assert!(serde_json::from_str::<IntegrityLedger>(&serde_json::to_string(&(ev, anchor, &wp, &entries)).unwrap()).unwrap_err().is_data());
  }

  let too_many = vec![Blake3Hash::ZERO; 65];
  let over_peaks = encode_postcard(&(ev, anchor, &too_many, &entries)).unwrap();
  assert_eq!(IntegrityLedger::from_postcard_verified(&over_peaks), Err(IntegrityError::LimitExceeded { kind: "ledger evicted frontier peaks", limit: 64, actual: 65 }));
  assert_eq!(decode_postcard::<IntegrityLedger>(&over_peaks), Err(PostcardError::SerdeDeCustom));
  assert_eq!(decode_postcard::<cordis_integrity::MerkleInclusionProof>(&encode_postcard(&(0u64, 100u64, &too_many)).unwrap()), Err(PostcardError::SerdeDeCustom));
  assert_eq!(decode_postcard::<MerkleConsistencyProof>(&encode_postcard(&(10u64, 100u64, &too_many)).unwrap()), Err(PostcardError::SerdeDeCustom));
}

#[cfg(all(feature = "ledger", feature = "pqc"))]
#[test]
fn ledger_continuity_rejects_tampered_prefix_merkle_root() {
  let k = kp(89);
  let pol = VerifyPolicy::with_public_key(k.public_key());
  let mut ledger = IntegrityLedger::with_max_entries(4);
  for i in 0..3u64 {
    ledger.append(format!("a-{i}"), blake3_hash(&i.to_le_bytes())).unwrap();
  }
  let cp_early = ledger.sign_checkpoint_deterministic(k.secret_key()).unwrap();
  for i in 3..6u64 {
    ledger.append(format!("a-{i}"), blake3_hash(&i.to_le_bytes())).unwrap();
  }
  let cp_mid = ledger.sign_checkpoint_deterministic(k.secret_key()).unwrap();
  ledger.append("a-6", blake3_hash(&6u64.to_le_bytes())).unwrap();
  let cp_late = ledger.sign_checkpoint_deterministic(k.secret_key()).unwrap();
  assert!(
    ledger.verify_extends_checkpoint(&cp_early, &pol).is_ok()
      && ledger.verify_checkpoint_continuity(&cp_early, &cp_mid, &pol).is_ok()
      && ledger.verify_checkpoint_continuity(&cp_mid, &cp_late, &pol).is_ok()
  );

  let resign = |base: &LedgerCheckpoint, bad_root: Blake3Hash| {
    let mut f = base.clone();
    f.merkle_root = bad_root;
    let payload = LedgerCheckpoint::signing_payload_with_merkle_root(f.version, &f.origin, f.entry_count, &f.head_hash, &f.merkle_root, &f.key_id);
    f.signature = k.secret_key().sign_deterministic(payload.as_bytes(), b"cordis:integrity:ledger-checkpoint:v1").unwrap();
    f
  };
  let (fe, fm, fl) = (resign(&cp_early, blake3_hash(b"forged-early-root")), resign(&cp_mid, blake3_hash(b"forged-mid-root")), resign(&cp_late, blake3_hash(b"forged-late-root")));
  assert!(fe.verify(&pol).is_ok() && fm.verify(&pol).is_ok() && fl.verify(&pol).is_ok());
  for r in [
    ledger.verify_extends_checkpoint(&fe, &pol),
    ledger.verify_extends_checkpoint(&fl, &pol),
    ledger.verify_checkpoint_continuity(&fe, &cp_late, &pol),
    ledger.verify_checkpoint_continuity(&cp_early, &fm, &pol),
    ledger.verify_checkpoint_continuity(&cp_early, &fl, &pol),
    ledger.verify_checkpoint_continuity(&fm, &fm, &pol),
  ] {
    assert!(matches!(r, Err(IntegrityError::DigestMismatch { .. })));
  }
}

#[cfg(feature = "c2sp")]
#[test]
fn ledger_checkpoint_c2sp_signed_note_roundtrip_and_postcard_compatibility() {
  let k = kp(141);
  let pol = VerifyPolicy::with_public_key(k.public_key());

  // Empty ledger (entry_count == 0) and populated ledger with custom origin
  let empty_ledger = IntegrityLedger::new();
  let empty_cp = empty_ledger.sign_checkpoint_deterministic(k.secret_key()).unwrap();
  let empty_note = empty_cp.to_c2sp_note("cordis.example/empty").unwrap();
  let empty_rt = LedgerCheckpoint::from_c2sp_note(&empty_note).unwrap();
  assert_eq!(empty_rt, empty_cp);
  assert_eq!(empty_rt.verify(&pol), Err(IntegrityError::VerificationFailed));
  assert!(empty_rt.verify(&pol.with_signer_name("cordis.example/empty")).is_ok());

  let mut ledger = IntegrityLedger::new();
  for i in 0..5u64 {
    ledger.append(format!("evt-{i}"), blake3_hash(&i.to_le_bytes())).unwrap();
  }
  let origin = "cordis.example/audit/v1";
  let cp = ledger.sign_checkpoint_for_origin_deterministic(k.secret_key(), origin).unwrap();
  let origin_pol = VerifyPolicy::with_public_key(k.public_key()).with_origin(origin).with_signer_name("cordis.example/signer");

  // Canonical C2SP tlog-checkpoint body lines
  let body = cp.to_c2sp_body().unwrap();
  assert!(body.ends_with('\n') && !body.contains("\n\n") && !body.contains('\r'));
  let body_lines: Vec<&str> = body.trim_end_matches('\n').split('\n').collect();
  assert_eq!(body_lines.len(), 4);
  assert_eq!(body_lines[0], origin);
  assert_eq!(body_lines[1], "5");
  assert_eq!(body_lines[2].len(), 44);
  assert!(body_lines[2].ends_with('='));
  assert_eq!(body_lines[3], format!("cordis v={} head={} key={}", cp.version, cp.head_hash.to_hex(), cp.key_id.to_hex()));

  // Canonical C2SP signed-note framing
  let note = cp.to_c2sp_note("cordis.example/signer").unwrap();
  let (note_body, sig_block) = note.split_once("\n\n").unwrap();
  assert_eq!(format!("{note_body}\n"), body);
  assert!(sig_block.starts_with("\u{2014} cordis.example/signer ") && sig_block.ends_with('\n'));

  // Round-trip verification & postcard compatibility
  let from_note = LedgerCheckpoint::from_c2sp_note(&note).unwrap();
  let from_wire = LedgerCheckpoint::from_postcard(&cp.to_postcard().unwrap()).unwrap();
  assert_eq!(from_note, cp);
  assert_eq!(from_note, from_wire);
  assert_eq!(from_note.to_postcard().unwrap(), cp.to_postcard().unwrap());
  assert_eq!(from_wire.to_c2sp_note("cordis.example/signer").unwrap(), note);
  assert!(from_note.verify(&origin_pol).is_ok());
  assert!(ledger.verify_checkpoint(&from_note, &origin_pol).is_ok());

  // Tampered body / signature fails cryptographic verification
  let tampered_count = note.replacen("\n5\n", "\n6\n", 1);
  let tampered_cp = LedgerCheckpoint::from_c2sp_note(&tampered_count).unwrap();
  assert_eq!(tampered_cp.verify(&origin_pol), Err(IntegrityError::VerificationFailed));

  // Witness cosignature line with non-colliding key hash is accepted
  let with_cosig = format!("{note_body}\n\n\u{2014} witness.example/cosig AAAAAAAA\n{sig_block}");
  assert_eq!(LedgerCheckpoint::from_c2sp_note(&with_cosig).unwrap(), cp);

  // Unknown unauthenticated extension line is rejected fail-closed
  let with_unknown_ext = format!("{note_body}\nextra-witness-ext 123\n\n\u{2014} witness.example/cosig AAAAAAAA\n{sig_block}");
  assert!(matches!(LedgerCheckpoint::from_c2sp_note(&with_unknown_ext), Err(IntegrityError::Serialization(_))));
}

#[cfg(feature = "c2sp")]
#[test]
fn ledger_checkpoint_c2sp_signed_note_rejects_malformed_and_oversized_inputs() {
  let k = kp(142);
  let mut ledger = IntegrityLedger::new();
  ledger.append("e0", blake3_hash(b"0")).unwrap();
  let cp = ledger.sign_checkpoint_deterministic(k.secret_key()).unwrap();
  let valid_note = cp.to_c2sp_note("cordis.example/log").unwrap();
  let (body_no_nl, sig_block) = valid_note.split_once("\n\n").unwrap();

  // Encoding validation: bad origin, bad version, bad signer names
  let mut nl_origin = cp.clone();
  nl_origin.origin = "bad\norigin".into();
  assert!(matches!(nl_origin.to_c2sp_body(), Err(IntegrityError::Serialization(_))));
  assert!(matches!(nl_origin.to_c2sp_note("ok"), Err(IntegrityError::Serialization(_))));

  let mut cr_origin = cp.clone();
  cr_origin.origin = "bad\rorigin".into();
  assert!(matches!(cr_origin.to_c2sp_body(), Err(IntegrityError::Serialization(_))));

  let mut empty_origin = cp.clone();
  empty_origin.origin.clear();
  assert!(matches!(empty_origin.to_c2sp_body(), Err(IntegrityError::Serialization(_))));

  let mut huge_origin = cp.clone();
  huge_origin.origin = "a".repeat(MAX_LEDGER_ORIGIN_BYTES + 1);
  assert!(matches!(huge_origin.to_c2sp_body(), Err(IntegrityError::LimitExceeded { kind: "ledger checkpoint origin bytes", .. })));

  let mut bad_ver = cp.clone();
  bad_ver.version = 2;
  assert!(matches!(bad_ver.to_c2sp_body(), Err(IntegrityError::Serialization(_))));

  for bad_signer in ["", "has space", "has\ttab", "has\nline", "has\rcr", "has+plus", "has\x00nul"] {
    assert!(matches!(cp.to_c2sp_note(bad_signer), Err(IntegrityError::Serialization(_))));
  }
  assert!(matches!(cp.to_c2sp_note(&"s".repeat(MAX_LEDGER_ORIGIN_BYTES + 1)), Err(IntegrityError::LimitExceeded { kind: "C2SP signer name bytes", .. })));

  // Oversized input bounded by DEFAULT_MAX_POSTCARD_BYTES
  let oversized = "x".repeat(DEFAULT_MAX_POSTCARD_BYTES + 1);
  assert!(matches!(LedgerCheckpoint::from_c2sp_note(&oversized), Err(IntegrityError::LimitExceeded { kind: "C2SP signed note bytes", limit: DEFAULT_MAX_POSTCARD_BYTES, .. })));

  // Framing, body, base64, extension, and signature errors
  let body_lines: Vec<&str> = body_no_nl.split('\n').collect();
  let bad_notes = [
    // Missing blank-line separator
    format!("{body_no_nl}\n{sig_block}"),
    // CRLF line endings
    valid_note.replace('\n', "\r\n"),
    // Empty signature block
    format!("{body_no_nl}\n\n"),
    format!("{body_no_nl}\n\n\n"),
    // Missing trailing newline on signature block
    valid_note.trim_end_matches('\n').to_owned(),
    // Missing em-dash prefix
    format!("{body_no_nl}\n\n- cordis.example/log AAAA\n"),
    // Whitespace / invalid signer name in signature line
    format!("{body_no_nl}\n\n\u{2014} bad\tsigner AAAA\n"),
    format!("{body_no_nl}\n\n\u{2014} bad+signer AAAA\n"),
    format!("{body_no_nl}\n\n\u{2014}  AAAA\n"),
    // Invalid base64 in signature line
    format!("{body_no_nl}\n\n\u{2014} cordis.example/log !!!not-base64!!!\n"),
    // Truncated signature payload (< 4 bytes)
    format!("{body_no_nl}\n\n\u{2014} cordis.example/log AAE=\n"),
    // Mismatched 4-byte key hash prefix
    format!("{body_no_nl}\n\n\u{2014} cordis.example/log AAAAAAAA\n"),
    // Non-canonical tree size
    format!("{}\n+1\n{}\n{}\n\n{sig_block}", body_lines[0], body_lines[2], body_lines[3]),
    format!("{}\n01\n{}\n{}\n\n{sig_block}", body_lines[0], body_lines[2], body_lines[3]),
    format!("{}\nabc\n{}\n{}\n\n{sig_block}", body_lines[0], body_lines[2], body_lines[3]),
    // Invalid root base64 / wrong root length
    format!("{}\n1\n!!!bad!!!\n{}\n\n{sig_block}", body_lines[0], body_lines[3]),
    // Missing / duplicate / unsupported version extension
    format!("{}\n1\n{}\n\n{sig_block}", body_lines[0], body_lines[2]),
    format!("{body_no_nl}\n{}\n\n{sig_block}", body_lines[3]),
    format!("{}\n1\n{}\ncordis v=2 head={} key={}\n\n{sig_block}", body_lines[0], body_lines[2], cp.head_hash.to_hex(), cp.key_id.to_hex()),
    // Empty origin
    format!("\n1\n{}\n{}\n\n{sig_block}", body_lines[2], body_lines[3]),
  ];
  for bad in &bad_notes {
    assert!(matches!(LedgerCheckpoint::from_c2sp_note(bad), Err(IntegrityError::Serialization(_))), "expected Serialization error for malformed note: {bad:?}");
  }

  // Wrong-length root hash (valid base64, 4 bytes instead of 32)
  let short_root_note = format!("{}\n1\nAAAAAA==\n{}\n\n{sig_block}", body_lines[0], body_lines[3]);
  assert!(matches!(LedgerCheckpoint::from_c2sp_note(&short_root_note), Err(IntegrityError::InvalidLength { expected: BLAKE3_HASH_LEN, actual: 4, .. })));

  // Matching 4-byte key_id prefix but truncated signature payload (5 sig bytes instead of ML_DSA_65_SIGNATURE_LEN)
  let sig_b64 = sig_block.trim_end_matches('\n').rsplit_once(' ').unwrap().1;
  // First 12 base64 chars decode to 9 bytes (4-byte key_id prefix + 5 signature bytes, truncated!)
  let truncated_sig_note = format!("{body_no_nl}\n\n\u{2014} cordis.example/log {}\n", &sig_b64[..12]);
  assert!(matches!(LedgerCheckpoint::from_c2sp_note(&truncated_sig_note), Err(IntegrityError::InvalidLength { expected: ML_DSA_65_SIGNATURE_LEN, actual: 5, .. })));
}

#[cfg(feature = "c2sp")]
#[test]
fn ledger_checkpoint_c2sp_security_extension_malleability_and_signature_shadowing() {
  const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
  let b64_encode = |bytes: &[u8]| -> String {
    let mut out = Vec::with_capacity(bytes.len().div_ceil(3) * 4);
    let (chunks, rem) = bytes.as_chunks::<3>();
    for &[a, b, c] in chunks {
      let n = (u32::from(a) << 16) | (u32::from(b) << 8) | u32::from(c);
      out.extend_from_slice(&[B64[((n >> 18) & 63) as usize], B64[((n >> 12) & 63) as usize], B64[((n >> 6) & 63) as usize], B64[(n & 63) as usize]]);
    }
    match rem {
      [a] => out.extend_from_slice(&[B64[(a >> 2) as usize], B64[((a & 3) << 4) as usize], b'=', b'=']),
      [a, b] => out.extend_from_slice(&[B64[(a >> 2) as usize], B64[(((a & 3) << 4) | (b >> 4)) as usize], B64[((b & 15) << 2) as usize], b'=']),
      _ => {}
    }
    String::from_utf8(out).unwrap()
  };

  let k = kp(143);
  let mut ledger = IntegrityLedger::new();
  for i in 0..3u64 {
    ledger.append(format!("sec-{i}"), blake3_hash(&i.to_le_bytes())).unwrap();
  }
  let origin = "cordis.example/security/v1";
  let cp = ledger.sign_checkpoint_for_origin_deterministic(k.secret_key(), origin).unwrap();
  let pol = VerifyPolicy::with_public_key(k.public_key()).with_origin(origin).with_signer_name("cordis.example/log");
  let note = cp.to_c2sp_note("cordis.example/log").unwrap();
  let (body_no_nl, sig_block) = note.split_once("\n\n").unwrap();
  let body_lines: Vec<&str> = body_no_nl.split('\n').collect();
  assert_eq!(body_lines.len(), 4);

  // (a) Injecting or tampering with unknown C2SP extension lines fails fail-closed
  let ext_after = format!("{body_no_nl}\ninjected-ext foo=bar\n\n{sig_block}");
  let ext_before = format!("{}\n{}\n{}\ninjected-ext foo=bar\n{}\n\n{sig_block}", body_lines[0], body_lines[1], body_lines[2], body_lines[3]);
  let ext_malformed_prefix = format!("{body_no_nl}\ncordis2 v=1\n\n{sig_block}");
  for tampered in [&ext_after, &ext_before, &ext_malformed_prefix] {
    assert!(matches!(LedgerCheckpoint::from_c2sp_note(tampered), Err(IntegrityError::Serialization(_))));
    assert!(matches!(LedgerCheckpoint::from_c2sp_note_verified(tampered, &pol), Err(IntegrityError::Serialization(_))));
  }

  let key_hash = &cp.key_id.as_bytes()[..4];
  let encode_sig_payload = |sig_bytes: &[u8]| {
    let mut raw = Vec::with_capacity(4 + sig_bytes.len());
    raw.extend_from_slice(key_hash);
    raw.extend_from_slice(sig_bytes);
    b64_encode(&raw)
  };

  // (b1) Prepending a colliding truncated/witness signature does NOT prevent decoding or verification
  let colliding_short_b64 = encode_sig_payload(&[0xAA; 5]);
  let colliding_ed25519_b64 = encode_sig_payload(&[0xBB; 64]);
  let with_colliding_short = format!("{body_no_nl}\n\n\u{2014} relay.example/short {colliding_short_b64}\n\u{2014} witness.example/ed25519 {colliding_ed25519_b64}\n{sig_block}");
  let decoded_short = LedgerCheckpoint::from_c2sp_note(&with_colliding_short).unwrap();
  assert_eq!(decoded_short, cp);
  assert!(decoded_short.verify(&pol).is_ok());
  assert!(ledger.verify_checkpoint(&decoded_short, &pol).is_ok());
  assert_eq!(LedgerCheckpoint::from_c2sp_note_verified(&with_colliding_short, &pol).unwrap(), cp);

  // (b2) Prepending forged full-length ML-DSA-65 signatures with a colliding 4-byte key-hash prefix
  // does NOT prevent verification of a valid checkpoint signature
  let forged_sig_1 = flip_sig(&cp.signature);
  let mut forged_bytes_2 = *cp.signature.as_bytes();
  forged_bytes_2[1] ^= 0xFF;
  let forged_sig_2 = MlDsa65Signature::from_bytes(forged_bytes_2);
  let mut forged_zeros = vec![0u8; ML_DSA_65_SIGNATURE_LEN];
  forged_zeros[0] = 0x5A;
  let forged_1_b64 = encode_sig_payload(forged_sig_1.as_slice());
  let forged_2_b64 = encode_sig_payload(forged_sig_2.as_slice());
  let forged_3_b64 = encode_sig_payload(&forged_zeros);
  let with_colliding_forged =
    format!("{body_no_nl}\n\n\u{2014} attacker.example/f1 {forged_1_b64}\n\u{2014} attacker.example/f2 {forged_2_b64}\n\u{2014} attacker.example/f3 {forged_3_b64}\n{sig_block}");
  let mut decoded_forged = LedgerCheckpoint::from_c2sp_note(&with_colliding_forged).unwrap();
  assert_eq!(decoded_forged.signature, forged_sig_1);
  // Unnormalized checkpoint with unresolved candidates MUST fail closed on serialization
  assert!(matches!(decoded_forged.to_postcard(), Err(IntegrityError::Serialization(_))));
  assert!(matches!(decoded_forged.to_c2sp_note("cordis.example/log"), Err(IntegrityError::Serialization(_))));
  let json_err = serde_json::to_string(&decoded_forged).unwrap_err().to_string();
  assert!(json_err.contains("verify_and_normalize") || json_err.contains("candidate") || json_err.contains("unverified"), "unexpected json serialization error: {json_err}");

  // Failed verify_and_normalize leaves checkpoint untouched
  let before_failed_norm = decoded_forged.clone();
  let wrong_origin_pol = VerifyPolicy::with_public_key(k.public_key()).with_origin("wrong/origin");
  assert!(matches!(decoded_forged.verify_and_normalize(&wrong_origin_pol), Err(IntegrityError::OriginMismatch { .. })));
  assert_eq!(decoded_forged, before_failed_norm);

  assert!(decoded_forged.verify(&pol).is_ok());
  assert!(ledger.verify_checkpoint(&decoded_forged, &pol).is_ok());
  // verify_and_normalize promotes the verified signature and enables full round-trip serialization
  decoded_forged.verify_and_normalize(&pol).unwrap();
  assert_eq!(decoded_forged, cp);
  assert_eq!(decoded_forged.signature, cp.signature);
  assert_eq!(LedgerCheckpoint::from_postcard(&decoded_forged.to_postcard().unwrap()).unwrap(), cp);
  assert_eq!(decoded_forged.to_c2sp_note("cordis.example/log").unwrap(), note);
  assert_eq!(serde_json::from_str::<LedgerCheckpoint>(&serde_json::to_string(&decoded_forged).unwrap()).unwrap(), cp);

  let verified_canonical = LedgerCheckpoint::from_c2sp_note_verified(&with_colliding_forged, &pol).unwrap();
  assert_eq!(verified_canonical, cp);
  assert_eq!(verified_canonical.signature, cp.signature);

  // (c) A note with ONLY forged signatures (matching 4-byte key-hash prefix) still fails verification
  let only_forged_note = format!("{body_no_nl}\n\n\u{2014} attacker.example/f1 {forged_1_b64}\n\u{2014} attacker.example/f2 {forged_2_b64}\n\u{2014} attacker.example/f3 {forged_3_b64}\n");
  let mut decoded_only_forged = LedgerCheckpoint::from_c2sp_note(&only_forged_note).unwrap();
  let only_forged_snapshot = decoded_only_forged.clone();
  assert_eq!(decoded_only_forged.verify(&pol), Err(IntegrityError::VerificationFailed));
  assert_eq!(decoded_only_forged.verify_and_normalize(&pol), Err(IntegrityError::VerificationFailed));
  assert_eq!(decoded_only_forged, only_forged_snapshot);
  assert_eq!(ledger.verify_checkpoint(&decoded_only_forged, &pol), Err(IntegrityError::VerificationFailed));
  assert_eq!(LedgerCheckpoint::from_c2sp_note_verified(&only_forged_note, &pol), Err(IntegrityError::VerificationFailed));
}

#[cfg(feature = "c2sp")]
#[test]
fn ledger_checkpoint_c2sp_witness_cosignatures_and_policy() {
  let (cp_kp, w1_kp, w2_kp, w_revoked_kp, w_expired_kp, w_wrong_role_kp) = (kp(151), kp(152), kp(153), kp(154), kp(155), kp(156));
  let mut ledger = IntegrityLedger::new();
  for i in 0..4u64 {
    ledger.append(format!("w-{i}"), blake3_hash(&i.to_le_bytes())).unwrap();
  }
  let origin = "cordis.example/witnessed/v1";
  let mut cp = ledger.sign_checkpoint_for_origin_deterministic(cp_kp.secret_key(), origin).unwrap();

  let mut store = TrustStore::new();
  store.insert_with_window_and_roles(cp_kp.public_key().clone(), Some(1_000), Some(5_000), KeyRoles::CHECKPOINT).unwrap();
  store.insert_with_window_and_roles(w1_kp.public_key().clone(), Some(1_000), Some(5_000), KeyRoles::WITNESS).unwrap();
  store.insert_with_window_and_roles(w2_kp.public_key().clone(), Some(1_000), Some(5_000), KeyRoles::WITNESS).unwrap();
  store.insert_with_window_and_roles(w_revoked_kp.public_key().clone(), Some(1_000), Some(5_000), KeyRoles::WITNESS).unwrap();
  store.revoke(w_revoked_kp.public_key().key_id());
  store.insert_with_window_and_roles(w_expired_kp.public_key().clone(), Some(1_000), Some(1_500), KeyRoles::WITNESS).unwrap();
  store.insert_with_window_and_roles(w_wrong_role_kp.public_key().clone(), Some(1_000), Some(5_000), KeyRoles::CHECKPOINT).unwrap();

  // Cosign with 2 distinct witnesses
  let c1 = cp.cosign_deterministic(w1_kp.secret_key(), "witness-a.example/v1", 2_000).unwrap().clone();
  let c2 = WitnessCosignature::sign_deterministic(w2_kp.secret_key(), "witness-b.example/v1", 2_005, &cp).unwrap();
  assert!(c1.verify(w1_kp.public_key(), &cp).is_ok());
  assert!(c2.verify(w2_kp.public_key(), &cp).is_ok());
  cp.add_cosignature(c2.clone()).unwrap();
  assert_eq!(cp.cosignatures().len(), 2);

  // C2SP signed note preserves witness cosignatures across round-trips,
  // and blocks re-serialization until verify_and_normalize succeeds.
  let note = cp.to_c2sp_note("cordis.example/log").unwrap();
  let mut rt = LedgerCheckpoint::from_c2sp_note(&note).unwrap();
  assert_eq!(rt, cp);
  assert_eq!(rt.cosignatures(), &[c1.clone(), c2.clone()]);
  assert!(matches!(rt.to_c2sp_note("cordis.example/log"), Err(IntegrityError::Serialization(_))));
  assert!(matches!(rt.to_postcard(), Err(IntegrityError::Serialization(_))));

  // Postcard wire format preserves all witness cosignatures losslessly.
  let pc_rt = LedgerCheckpoint::from_postcard(&cp.to_postcard().unwrap()).unwrap();
  assert_eq!(pc_rt, cp);
  assert_eq!(pc_rt.cosignatures(), &[c1.clone(), c2.clone()]);

  // Threshold enforcement & skew bounds
  let pol_2 = VerifyPolicy::with_trust_store(&store).with_origin(origin).with_signer_name("cordis.example/log").at(2_010).with_min_witnesses(2).with_max_witness_skew_secs(30);
  assert!(rt.verify(&pol_2).is_ok());
  assert!(ledger.verify_checkpoint(&rt, &pol_2).is_ok());
  assert_eq!(LedgerCheckpoint::from_c2sp_note_verified(&note, &pol_2).unwrap(), cp);
  rt.verify_and_normalize(&pol_2).unwrap();
  assert_eq!(rt.to_c2sp_note("cordis.example/log").unwrap(), note);

  let pol_3 = pol_2.with_min_witnesses(3);
  assert_eq!(rt.verify(&pol_3), Err(IntegrityError::VerificationFailed));
  assert_eq!(LedgerCheckpoint::from_c2sp_note_verified(&note, &pol_3), Err(IntegrityError::VerificationFailed));

  // Timestamp skew rejection (past and future)
  let pol_tight_past = VerifyPolicy::with_trust_store(&store).with_origin(origin).with_signer_name("cordis.example/log").at(2_050).with_min_witnesses(2).with_max_witness_past_skew_secs(10);
  assert_eq!(rt.verify(&pol_tight_past), Err(IntegrityError::VerificationFailed));
  let pol_tight_future = VerifyPolicy::with_trust_store(&store).with_origin(origin).with_signer_name("cordis.example/log").at(1_990).with_min_witnesses(2).with_max_witness_future_skew_secs(10);
  assert_eq!(rt.verify(&pol_tight_future), Err(IntegrityError::VerificationFailed));

  // Duplicate witness key does NOT count twice toward min_witnesses
  let mut dup_cp = ledger.sign_checkpoint_for_origin_deterministic(cp_kp.secret_key(), origin).unwrap();
  dup_cp.cosign_deterministic(w1_kp.secret_key(), "witness-a.example/v1", 2_000).unwrap();
  dup_cp.cosign_deterministic(w1_kp.secret_key(), "witness-a.example/alias", 2_001).unwrap();
  assert!(dup_cp.verify(&pol_2.with_min_witnesses(1)).is_ok());
  assert_eq!(dup_cp.verify(&pol_2), Err(IntegrityError::VerificationFailed));

  // Tampered timestamp fails signature verification
  let mut tampered_ts_cp = ledger.sign_checkpoint_for_origin_deterministic(cp_kp.secret_key(), origin).unwrap();
  let mut tampered_cosig = c1.clone();
  tampered_cosig.timestamp += 1;
  assert_eq!(tampered_cosig.verify(w1_kp.public_key(), &tampered_ts_cp), Err(IntegrityError::VerificationFailed));
  tampered_ts_cp.add_cosignature(tampered_cosig).unwrap();
  assert_eq!(tampered_ts_cp.verify(&pol_2.with_min_witnesses(1)), Err(IntegrityError::VerificationFailed));

  // Revoked, expired, and unauthorized-role witnesses are rejected with specific errors
  let pol_1 = pol_2.with_min_witnesses(1);
  let mut rev_cp = ledger.sign_checkpoint_for_origin_deterministic(cp_kp.secret_key(), origin).unwrap();
  rev_cp.cosign_deterministic(w_revoked_kp.secret_key(), "witness-rev.example/v1", 2_000).unwrap();
  assert_eq!(rev_cp.verify(&pol_1), Err(IntegrityError::RevokedKey(w_revoked_kp.public_key().key_id())));

  let mut exp_cp = ledger.sign_checkpoint_for_origin_deterministic(cp_kp.secret_key(), origin).unwrap();
  exp_cp.cosign_deterministic(w_expired_kp.secret_key(), "witness-exp.example/v1", 2_000).unwrap();
  assert!(matches!(exp_cp.verify(&pol_1), Err(IntegrityError::Expired { key_id, expires_at: 1_500, now: 2_010 }) if key_id == w_expired_kp.public_key().key_id()));

  let mut role_cp = ledger.sign_checkpoint_for_origin_deterministic(cp_kp.secret_key(), origin).unwrap();
  role_cp.cosign_deterministic(w_wrong_role_kp.secret_key(), "witness-role.example/v1", 2_000).unwrap();
  assert_eq!(role_cp.verify(&pol_1), Err(IntegrityError::UnauthorizedRole { key_id: w_wrong_role_kp.public_key().key_id(), required: KeyRoles::WITNESS, actual: KeyRoles::CHECKPOINT }));

  // Strict signature line cap in from_c2sp_note
  let (body_no_nl, sig_block) = cp.to_c2sp_note("cordis.example/log").unwrap().split_once("\n\n").map(|(a, b)| (a.to_owned(), b.to_owned())).unwrap();
  let mut flooded = format!("{body_no_nl}\n\n{sig_block}");
  for i in 0..65 {
    flooded.push_str(&format!("\u{2014} flood-{i}.example/w AAAAAAAA\n"));
  }
  assert!(matches!(LedgerCheckpoint::from_c2sp_note(&flooded), Err(IntegrityError::LimitExceeded { kind: "C2SP signature lines", .. })));
}

#[cfg(feature = "ledger")]
#[test]
fn ledger_read_usize_overflow_varints_fail_closed() {
  assert_eq!(encode_postcard(&(u64::from(u32::MAX) + 1)).unwrap(), ABOVE_U32_MAX_VARINT);
  assert_eq!(encode_postcard(&u64::MAX).unwrap(), U64_MAX_VARINT);

  let limits = LedgerLimits { max_entries: 16, max_bytes: 4096, max_kind_bytes: 64 };
  let unbounded_limits = LedgerLimits { max_entries: usize::MAX, max_bytes: 4096, max_kind_bytes: usize::MAX };
  let (zero, payload) = (Blake3Hash::ZERO, blake3_hash(b"overflow-varint"));
  let wire_peaks = |v: &[u8]| concat(&[&[0x00], zero.as_bytes(), v, &[0x00]]);
  let wire_count = |v: &[u8]| concat(&[&[0x00], zero.as_bytes(), &[0x00], v]);
  let wire_kind = |v: &[u8]| concat(&[&[0x00], zero.as_bytes(), &[0x00], &[0x01], &[0x00], zero.as_bytes(), payload.as_bytes(), v]);

  for wire in [wire_peaks(&ABOVE_U64_MAX_VARINT), wire_count(&ABOVE_U64_MAX_VARINT), wire_kind(&ABOVE_U64_MAX_VARINT)] {
    for lim in [limits, unbounded_limits] {
      assert!(matches!(IntegrityLedger::from_postcard_verified_with_limits(&wire, lim), Err(IntegrityError::Serialization(ref m)) if m.contains("varint overflow")));
    }
  }
  for (varint, expected_u64) in [(&ABOVE_U32_MAX_VARINT[..], u64::from(u32::MAX) + 1), (&U64_MAX_VARINT[..], u64::MAX)] {
    for (wire, expected_kind) in [(wire_peaks(varint), "ledger evicted frontier peaks"), (wire_count(varint), "ledger entries"), (wire_kind(varint), "ledger entry kind bytes")] {
      assert_usize_overflow_res(&IntegrityLedger::from_postcard_verified_with_limits(&wire, limits), expected_u64, expected_kind);
      let unbounded_res = IntegrityLedger::from_postcard_verified_with_limits(&wire, unbounded_limits);
      #[cfg(target_pointer_width = "32")]
      assert!(matches!(unbounded_res, Err(IntegrityError::Serialization(ref m)) if m.contains("varint overflow")));
      #[cfg(target_pointer_width = "64")]
      assert!(matches!(unbounded_res, Err(IntegrityError::LimitExceeded { .. } | IntegrityError::Serialization(_))));
    }
  }
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_read_usize_overflow_varints_fail_closed() {
  let k = kp(144);
  let pk_len = encode_postcard(&(ML_DSA_65_PUBLIC_KEY_LEN as u64)).unwrap();
  let bs = |kl: &[u8], rl: &[u8], wl: &[u8], roles_len: &[u8]| build_store_wire(k.public_key(), [kl, &pk_len, rl, wl, &[1], &[2], &[0], roles_len]);

  for wire in [bs(&ABOVE_U64_MAX_VARINT, &[0], &[1], &[1]), bs(&[1], &ABOVE_U64_MAX_VARINT, &[1], &[1]), bs(&[1], &[0], &ABOVE_U64_MAX_VARINT, &[1]), bs(&[1], &[0], &[1], &ABOVE_U64_MAX_VARINT)] {
    assert!(matches!(TrustStore::from_postcard(&wire), Err(IntegrityError::Serialization(ref m)) if m.contains("varint overflow")));
  }
  for (varint, expected_u64) in [(&ABOVE_U32_MAX_VARINT[..], u64::from(u32::MAX) + 1), (&U64_MAX_VARINT[..], u64::MAX)] {
    for (wire, kind) in [
      (bs(varint, &[0], &[1], &[1]), "trust store keys"),
      (bs(&[1], varint, &[1], &[1]), "trust store revocations"),
      (bs(&[1], &[0], varint, &[1]), "trust store keys"),
      (bs(&[1], &[0], &[1], varint), "trust store key roles"),
    ] {
      assert_usize_overflow_res(&TrustStore::from_postcard(&wire), expected_u64, kind);
    }
  }
}

#[cfg(all(feature = "ledger", feature = "pqc"))]
#[test]
fn checkpoint_read_usize_overflow_varints_fail_closed() {
  let k = kp(145);
  let mut ledger = IntegrityLedger::new();
  ledger.append("ovf", blake3_hash(b"cp")).unwrap();
  let cp = ledger.sign_checkpoint_for_origin_deterministic(k.secret_key(), "abc").unwrap();
  let sig_len = encode_postcard(&(ML_DSA_65_SIGNATURE_LEN as u64)).unwrap();

  let wire_u64_ovf = build_cp_wire(&cp, &[1], &ABOVE_U64_MAX_VARINT, &[1], &sig_len);
  assert!(matches!(LedgerCheckpoint::from_postcard(&wire_u64_ovf), Err(IntegrityError::Serialization(ref m)) if m.contains("varint overflow")));
  for (varint, expected_u64) in [(&ABOVE_U32_MAX_VARINT[..], u64::from(u32::MAX) + 1), (&U64_MAX_VARINT[..], u64::MAX)] {
    assert_usize_overflow_res(&LedgerCheckpoint::from_postcard(&build_cp_wire(&cp, &[1], varint, &[1], &sig_len)), expected_u64, "ledger checkpoint origin bytes");
  }
}

#[cfg(feature = "c2sp")]
#[test]
fn ledger_checkpoint_c2sp_signer_binding_origin_controls_and_lowercase_hex() {
  let k = kp(146);
  let mut ledger = IntegrityLedger::new();
  for i in 0..3u64 {
    ledger.append(format!("bind-{i}"), blake3_hash(&i.to_le_bytes())).unwrap();
  }
  let origin = "cordis.example/prod/log";
  let cp = ledger.sign_checkpoint_for_origin_deterministic(k.secret_key(), origin).unwrap();

  // 1. Default signer binding requires signer_name == policy.origin
  let default_pol = VerifyPolicy::with_public_key(k.public_key()).with_origin(origin);
  let origin_note = cp.to_c2sp_note(origin).unwrap();
  let origin_rt = LedgerCheckpoint::from_c2sp_note(&origin_note).unwrap();
  assert_eq!(origin_rt, cp);
  assert!(origin_rt.verify(&default_pol).is_ok());
  assert!(ledger.verify_checkpoint(&origin_rt, &default_pol).is_ok());
  assert_eq!(LedgerCheckpoint::from_c2sp_note_verified(&origin_note, &default_pol).unwrap(), cp);

  // 2. Valid ML-DSA-65 signature with mismatched C2SP signer_name is rejected
  let custom_signer = "cordis.example/custom-signer";
  let custom_note = cp.to_c2sp_note(custom_signer).unwrap();
  let custom_rt = LedgerCheckpoint::from_c2sp_note(&custom_note).unwrap();
  assert_eq!(custom_rt, cp);
  assert_eq!(custom_rt.verify(&default_pol), Err(IntegrityError::VerificationFailed));
  assert_eq!(ledger.verify_checkpoint(&custom_rt, &default_pol), Err(IntegrityError::VerificationFailed));
  assert_eq!(LedgerCheckpoint::from_c2sp_note_verified(&custom_note, &default_pol), Err(IntegrityError::VerificationFailed));

  // Explicit with_signer_name accepts the matching signer and rejects any other
  let custom_pol = default_pol.with_signer_name(custom_signer);
  assert!(custom_rt.verify(&custom_pol).is_ok());
  assert!(ledger.verify_checkpoint(&custom_rt, &custom_pol).is_ok());
  assert_eq!(LedgerCheckpoint::from_c2sp_note_verified(&custom_note, &custom_pol).unwrap(), cp);
  assert_eq!(custom_rt.verify(&default_pol.with_signer_name("cordis.example/other")), Err(IntegrityError::VerificationFailed));

  // 3. Prepended forged sigs and prepended valid sig under wrong signer do not shadow valid signer-matched sig
  let (body_no_nl, custom_sig_line) = custom_note.split_once("\n\n").unwrap();
  let valid_sig_b64 = custom_sig_line.trim_end_matches('\n').rsplit_once(' ').unwrap().1;
  let forged_sig = flip_sig(&cp.signature);
  let mut forged_cp = cp.clone();
  forged_cp.signature = forged_sig;
  let forged_sig_line = forged_cp.to_c2sp_note(custom_signer).unwrap().split_once("\n\n").unwrap().1.to_owned();
  let shadowed_note = format!("{body_no_nl}\n\n{forged_sig_line}\u{2014} attacker.example/spoof {valid_sig_b64}\n{custom_sig_line}");
  let mut shadowed = LedgerCheckpoint::from_c2sp_note(&shadowed_note).unwrap();
  // PartialEq compares canonical fields only (forged_sig != cp.signature before normalization)
  assert_eq!(shadowed, forged_cp);
  assert_ne!(shadowed, cp);
  assert_eq!(shadowed.verify(&default_pol), Err(IntegrityError::VerificationFailed));
  assert!(shadowed.verify(&custom_pol).is_ok());
  assert!(matches!(shadowed.to_postcard(), Err(IntegrityError::Serialization(_))));
  shadowed.verify_and_normalize(&custom_pol).unwrap();
  assert_eq!(shadowed, cp);
  assert_eq!(shadowed.signature, cp.signature);
  assert_eq!(LedgerCheckpoint::from_postcard(&shadowed.to_postcard().unwrap()).unwrap(), cp);
  assert_eq!(LedgerCheckpoint::from_c2sp_note_verified(&shadowed_note, &custom_pol).unwrap(), cp);

  // 4. validate_c2sp_origin rejects NUL, ASCII/Unicode control chars, and Unicode line/paragraph separators
  for bad_origin in ["bad\0origin", "bad\x07bell", "bad\x7fdel", "bad\u{0085}nel", "bad\u{2028}lsep", "bad\u{2029}psep"] {
    let mut bad_cp = cp.clone();
    bad_cp.origin = bad_origin.into();
    assert!(matches!(bad_cp.to_c2sp_body(), Err(IntegrityError::Serialization(_))), "to_c2sp_body must reject {bad_origin:?}");
    assert!(matches!(bad_cp.to_c2sp_note(custom_signer), Err(IntegrityError::Serialization(_))), "to_c2sp_note must reject {bad_origin:?}");
    let bad_note = origin_note.replacen(origin, bad_origin, 1);
    assert!(matches!(LedgerCheckpoint::from_c2sp_note(&bad_note), Err(IntegrityError::Serialization(_))), "from_c2sp_note must reject {bad_origin:?}");
  }

  // 5. parse_c2sp_ext_line rejects uppercase hex in head= and key=
  let head_hex = cp.head_hash.to_hex();
  let key_hex = cp.key_id.to_hex();
  let upper_head = head_hex.to_ascii_uppercase();
  let upper_key = key_hex.to_ascii_uppercase();
  assert_ne!(head_hex, upper_head, "test hash must contain hex letters");
  assert_ne!(key_hex, upper_key, "test key_id must contain hex letters");
  let bad_head_note = origin_note.replacen(&format!("head={head_hex}"), &format!("head={upper_head}"), 1);
  let bad_key_note = origin_note.replacen(&format!("key={key_hex}"), &format!("key={upper_key}"), 1);
  assert!(matches!(LedgerCheckpoint::from_c2sp_note(&bad_head_note), Err(IntegrityError::InvalidHex(_))));
  assert!(matches!(LedgerCheckpoint::from_c2sp_note(&bad_key_note), Err(IntegrityError::InvalidHex(_))));
}

#[cfg(feature = "c2sp")]
#[test]
fn ledger_checkpoint_verify_and_normalize_filters_cosignatures_binds_signer_names_and_roundtrips_postcard() {
  let (cp_kp, w1_kp, w2_kp, w_exp_kp, w_rev_kp, w_unknown_kp) = (kp(160), kp(161), kp(162), kp(163), kp(164), kp(165));
  let mut ledger = IntegrityLedger::new();
  for i in 0..4u64 {
    ledger.append(format!("filt-{i}"), blake3_hash(&i.to_le_bytes())).unwrap();
  }
  let origin = "cordis.example/filtered/v1";
  let base_cp = ledger.sign_checkpoint_for_origin_deterministic(cp_kp.secret_key(), origin).unwrap();

  // Build TrustStore with bound canonical witness signer names (O(1) lookup).
  let mut store = TrustStore::new();
  store.insert_with_window_and_roles(cp_kp.public_key().clone(), Some(1_000), Some(5_000), KeyRoles::CHECKPOINT).unwrap();
  let w1_id = store.insert_with_window_roles_and_signer_name(w1_kp.public_key().clone(), Some(1_000), Some(5_000), KeyRoles::WITNESS, "witness-1.example/v1").unwrap();
  let w2_id = store.insert_witness(w2_kp.public_key().clone(), "witness-2.example/v1").unwrap();
  store.insert_with_window_roles_and_signer_name(w_exp_kp.public_key().clone(), Some(1_000), Some(1_500), KeyRoles::WITNESS, "witness-exp.example/v1").unwrap();
  let w_rev_id = store.insert_witness(w_rev_kp.public_key().clone(), "witness-rev.example/v1").unwrap();
  store.revoke(w_rev_id);

  assert_eq!(store.signer_name(&w1_id), Some("witness-1.example/v1"));
  assert_eq!(store.signer_name(&w2_id), Some("witness-2.example/v1"));
  assert_eq!(store.signer_name(&w_rev_id), None);

  // Conflicting signer names fail atomically in try_extend_from.
  let mut conflict_store = TrustStore::new();
  conflict_store.insert_witness(w2_kp.public_key().clone(), "witness-2-conflict.example/v1").unwrap();
  assert!(matches!(store.clone().try_extend_from(conflict_store), Err(IntegrityError::InvalidKey(_))));

  // Construct valid and invalid cosignatures.
  let valid_w1 = WitnessCosignature::sign_deterministic(w1_kp.secret_key(), "witness-1.example/v1", 2_000, &base_cp).unwrap();
  let dup_w1 = WitnessCosignature::sign_deterministic(w1_kp.secret_key(), "witness-1.example/v1", 2_002, &base_cp).unwrap();
  let wrong_name_w1 = WitnessCosignature::sign_deterministic(w1_kp.secret_key(), "spoofed-name.example/v1", 2_003, &base_cp).unwrap();
  let valid_w2 = WitnessCosignature::sign_deterministic(w2_kp.secret_key(), "witness-2.example/v1", 2_005, &base_cp).unwrap();
  let mut forged_w2 = valid_w2.clone();
  forged_w2.signature = flip_sig(&forged_w2.signature);
  let expired_cosig = WitnessCosignature::sign_deterministic(w_exp_kp.secret_key(), "witness-exp.example/v1", 2_000, &base_cp).unwrap();
  let revoked_cosig = WitnessCosignature::sign_deterministic(w_rev_kp.secret_key(), "witness-rev.example/v1", 2_000, &base_cp).unwrap();
  let past_skew_w2 = WitnessCosignature::sign_deterministic(w2_kp.secret_key(), "witness-2.example/v1", 1_900, &base_cp).unwrap();
  let future_skew_w2 = WitnessCosignature::sign_deterministic(w2_kp.secret_key(), "witness-2.example/v1", 2_100, &base_cp).unwrap();
  let unknown_cosig = WitnessCosignature::sign_deterministic(w_unknown_kp.secret_key(), "unknown.example/v1", 2_000, &base_cp).unwrap();

  // Assemble a dirty C2SP note containing valid + forged + expired + revoked + out-of-skew + duplicate + wrong-name + unknown cosignatures.
  let mut dirty_cp = base_cp.clone();
  for cosig in [&wrong_name_w1, &forged_w2, &expired_cosig, &revoked_cosig, &past_skew_w2, &future_skew_w2, &unknown_cosig, &valid_w1, &dup_w1, &valid_w2] {
    dirty_cp.add_cosignature(cosig.clone()).unwrap();
  }
  let dirty_note = dirty_cp.to_c2sp_note(origin).unwrap();

  // Loading via from_c2sp_note blocks to_c2sp_note, to_postcard, and Serialize before verify_and_normalize.
  let mut parsed = LedgerCheckpoint::from_c2sp_note(&dirty_note).unwrap();
  assert_eq!(parsed.cosignatures().len(), 10);
  assert!(matches!(parsed.to_c2sp_note(origin), Err(IntegrityError::Serialization(_))));
  assert!(matches!(parsed.to_postcard(), Err(IntegrityError::Serialization(_))));
  let json_err = serde_json::to_string(&parsed).unwrap_err().to_string();
  assert!(json_err.contains("unverified") || json_err.contains("verify_and_normalize"), "expected unverified checkpoint JSON error, got: {json_err}");

  // verify_and_normalize with min_witnesses = 1 does NOT stop early at quorum:
  // it validates every entry, strips all invalid/duplicate/wrong-name entries, and retains both unique valid witnesses.
  let pol = VerifyPolicy::with_trust_store(&store).with_origin(origin).at(2_010).with_min_witnesses(1).with_max_witness_skew_secs(30);
  parsed.verify_and_normalize(&pol).unwrap();
  assert_eq!(parsed.cosignatures(), &[valid_w1.clone(), valid_w2.clone()]);

  // Re-serialized C2SP note contains ONLY the two verified witness cosignatures.
  let clean_note = parsed.to_c2sp_note(origin).unwrap();
  let (_, sig_block) = clean_note.split_once("\n\n").unwrap();
  let sig_lines: Vec<&str> = sig_block.trim_end_matches('\n').split('\n').collect();
  assert_eq!(sig_lines.len(), 3, "expected 1 checkpoint sig + 2 verified witness cosigs: {sig_lines:?}");
  assert!(sig_lines[1].contains("witness-1.example/v1"));
  assert!(sig_lines[2].contains("witness-2.example/v1"));

  // Wrong-name cosignature alone fails verification even though its ML-DSA-65 signature is cryptographically valid.
  let mut wrong_name_only = base_cp.clone();
  wrong_name_only.add_cosignature(wrong_name_w1).unwrap();
  let wrong_name_note = wrong_name_only.to_c2sp_note(origin).unwrap();
  assert_eq!(LedgerCheckpoint::from_c2sp_note_verified(&wrong_name_note, &pol), Err(IntegrityError::VerificationFailed));

  // When min_witnesses == 0 and no witness store is supplied, verify_and_normalize clears all cosignatures.
  let no_witness_pol = VerifyPolicy::with_public_key(cp_kp.public_key()).with_origin(origin);
  let mut cleared = LedgerCheckpoint::from_c2sp_note(&dirty_note).unwrap();
  assert_eq!(cleared.cosignatures().len(), 10);
  cleared.verify_and_normalize(&no_witness_pol).unwrap();
  assert!(cleared.cosignatures().is_empty());
  assert_eq!(cleared, base_cp);
  assert_eq!(cleared.to_c2sp_note(origin).unwrap(), base_cp.to_c2sp_note(origin).unwrap());

  // When min_witnesses == 0 WITH a witness store, verify_and_normalize still strips invalid entries and keeps verified ones.
  let pol_zero = pol.with_min_witnesses(0);
  let mut filtered_zero = LedgerCheckpoint::from_c2sp_note(&dirty_note).unwrap();
  filtered_zero.verify_and_normalize(&pol_zero).unwrap();
  assert_eq!(filtered_zero.cosignatures(), &[valid_w1.clone(), valid_w2.clone()]);

  // Lossless postcard round-trip equality for 0, 1, and multiple witness cosignatures.
  let mut one_cp = base_cp.clone();
  one_cp.add_cosignature(valid_w1.clone()).unwrap();
  let mut two_cp = one_cp.clone();
  two_cp.add_cosignature(valid_w2.clone()).unwrap();

  for cp_case in [&base_cp, &one_cp, &two_cp] {
    let wire = cp_case.to_postcard().unwrap();
    assert_eq!(wire, encode_postcard(cp_case).unwrap());
    let decoded = LedgerCheckpoint::from_postcard(&wire).unwrap();
    assert_eq!(decoded, *cp_case);
    let json = serde_json::to_string(cp_case).unwrap();
    assert_eq!(serde_json::from_str::<LedgerCheckpoint>(&json).unwrap(), *cp_case);
  }

  // Legacy v1 postcard payload (signed envelope with no trailing cosignatures bytes) decodes with empty cosignatures.
  let wire0 = base_cp.to_postcard().unwrap();
  assert_eq!(wire0.last().copied(), Some(0x00));
  let legacy_v1_bytes = &wire0[..wire0.len() - 1];
  let legacy_decoded = LedgerCheckpoint::from_postcard(legacy_v1_bytes).unwrap();
  assert_eq!(legacy_decoded, base_cp);
  assert!(legacy_decoded.cosignatures().is_empty());

  // Exceeding MAX_C2SP_WITNESS_COSIGNATURES in postcard fails with LimitExceeded.
  let max_cosigs = cordis_integrity::MAX_C2SP_WITNESS_COSIGNATURES;
  let mut too_many_wire = legacy_v1_bytes.to_vec();
  too_many_wire.extend_from_slice(&encode_postcard(&((max_cosigs + 1) as u64)).unwrap());
  assert_eq!(LedgerCheckpoint::from_postcard(&too_many_wire), Err(IntegrityError::LimitExceeded { kind: "C2SP witness cosignatures", limit: max_cosigs, actual: max_cosigs + 1 }));
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_signer_names_roundtrip_canonical_encoding_and_digest() {
  let (root_kp, w1_kp, w2_kp, rev_kp) = (kp(170), kp(171), kp(172), kp(173));
  let (w1_id, w2_id, rev_id) = (w1_kp.public_key().key_id(), w2_kp.public_key().key_id(), rev_kp.public_key().key_id());

  // Build two identical stores inserting witnesses in opposite orders to verify deterministic wire & digest.
  let mut store_a = TrustStore::new();
  store_a.insert_with_roles(root_kp.public_key().clone(), KeyRoles::ROOT).unwrap();
  store_a.insert_witness(w1_kp.public_key().clone(), "witness-alpha.example/v1").unwrap();
  store_a.insert_witness(w2_kp.public_key().clone(), "witness-beta.example/v1").unwrap();
  store_a.revoke(rev_id);

  let mut store_b = TrustStore::new();
  store_b.revoke(rev_id);
  store_b.insert_witness(w2_kp.public_key().clone(), "witness-beta.example/v1").unwrap();
  store_b.insert_witness(w1_kp.public_key().clone(), "witness-alpha.example/v1").unwrap();
  store_b.insert_with_roles(root_kp.public_key().clone(), KeyRoles::ROOT).unwrap();

  let wire_a = store_a.to_postcard().unwrap();
  let wire_b = store_b.to_postcard().unwrap();
  assert_eq!(wire_a, wire_b);
  assert_eq!(wire_a, encode_postcard(&store_a).unwrap());
  assert_eq!(store_a.digest(b"dom"), store_b.digest(b"dom"));

  // Round-trip via postcard and serde_json preserves signer_names and PartialEq.
  let rt = TrustStore::from_postcard(&wire_a).unwrap();
  assert_eq!(rt, store_a);
  assert_eq!(rt.signer_name(&w1_id), Some("witness-alpha.example/v1"));
  assert_eq!(rt.signer_name(&w2_id), Some("witness-beta.example/v1"));
  assert_eq!(rt.signer_name(&root_kp.public_key().key_id()), None);
  assert_eq!(rt.signer_name(&rev_id), None);

  let json = serde_json::to_string(&store_a).unwrap();
  let json_rt: TrustStore = serde_json::from_str(&json).unwrap();
  assert_eq!(json_rt, store_a);
  assert_eq!(json_rt.signer_name(&w1_id), Some("witness-alpha.example/v1"));
  assert_eq!(json_rt.signer_name(&w2_id), Some("witness-beta.example/v1"));

  // Digest changes when signer_names is added, modified, or removed.
  let mut unbound = TrustStore::new();
  unbound.insert_with_roles(w1_kp.public_key().clone(), KeyRoles::WITNESS).unwrap();
  let d_unbound = unbound.digest(b"dom");

  let mut bound = unbound.clone();
  bound.set_signer_name(&w1_id, "witness-1.example/v1").unwrap();
  let d_bound = bound.digest(b"dom");
  assert_ne!(d_unbound, d_bound);

  let mut modified = bound.clone();
  modified.set_signer_name(&w1_id, "witness-1-renamed.example/v1").unwrap();
  let d_modified = modified.digest(b"dom");
  assert_ne!(d_bound, d_modified);
  assert_ne!(d_unbound, d_modified);

  let mut removed = bound.clone();
  removed.remove(&w1_id);
  removed.insert_with_roles(w1_kp.public_key().clone(), KeyRoles::WITNESS).unwrap();
  assert_eq!(removed.digest(b"dom"), d_unbound);
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_signed_update_authenticates_and_preserves_signer_names() {
  let (root_kp, w_kp) = (kp(174), kp(175));
  let (root_id, w_id) = (root_kp.public_key().key_id(), w_kp.public_key().key_id());

  let mut base = TrustStore::new();
  base.insert_with_roles(root_kp.public_key().clone(), KeyRoles::ROOT).unwrap();

  let mut target = TrustStore::new();
  target.insert_with_roles(root_kp.public_key().clone(), KeyRoles::ROOT).unwrap();
  target.insert_witness(w_kp.public_key().clone(), "witness-auth.example/v1").unwrap();

  let update = TrustStoreUpdate::sign_deterministic(root_kp.secret_key(), 1, 500, target.clone()).unwrap();
  let update_wire = update.to_postcard().unwrap();
  let decoded_update = TrustStoreUpdate::from_postcard(&update_wire).unwrap();
  assert_eq!(decoded_update, update);
  assert_eq!(decoded_update.body.store.signer_name(&w_id), Some("witness-auth.example/v1"));

  // Valid update succeeds and preserves signer_names bindings on the applied store.
  let mut applied = base.clone();
  assert_eq!(applied.apply_signed_update_at(&decoded_update, 250).unwrap(), root_id);
  assert_eq!(applied.version(), 1);
  assert_eq!(applied.signer_name(&w_id), Some("witness-auth.example/v1"));

  // Tampering signer_names (modifying or stripping) on the signed update fails signature verification.
  let mut tampered_modified = update.body.store.clone();
  tampered_modified.set_signer_name(&w_id, "witness-spoofed.example/v1").unwrap();
  let mut tampered_stripped = update.body.store.clone();
  tampered_stripped.remove(&w_id);
  tampered_stripped.insert_with_roles(w_kp.public_key().clone(), KeyRoles::WITNESS).unwrap();

  for tampered_store in [tampered_modified, tampered_stripped] {
    let forged_wire = concat(&[
      &encode_postcard(&update.version).unwrap(),
      update.key_id.as_bytes(),
      &encode_postcard(&update.body.version).unwrap(),
      &encode_postcard(&update.body.expires_at).unwrap(),
      &tampered_store.to_postcard().unwrap(),
      &[0],
      &[0],
      &encode_postcard(&update.signature).unwrap(),
    ]);
    let forged_update = TrustStoreUpdate::from_postcard(&forged_wire).unwrap();
    assert_eq!(base.verify_signed_update_at(&forged_update, 250), Err(IntegrityError::VerificationFailed));
    let mut attempt = base.clone();
    assert_eq!(attempt.apply_signed_update_at(&forged_update, 250), Err(IntegrityError::VerificationFailed));
    assert_eq!(attempt.version(), 0);
  }
}

#[cfg(feature = "c2sp")]
#[test]
fn trust_store_signer_names_c2sp_witness_verification_after_persistence_and_update() {
  let (root_kp, cp_kp, w_kp) = (kp(176), kp(177), kp(178));
  let w_id = w_kp.public_key().key_id();
  let origin = "cordis.example/persisted-witness/v1";

  let mut ledger = IntegrityLedger::new();
  ledger.append("entry-0", blake3_hash(b"payload-0")).unwrap();
  let base_cp = ledger.sign_checkpoint_for_origin_deterministic(cp_kp.secret_key(), origin).unwrap();

  let valid_cosig = WitnessCosignature::sign_deterministic(w_kp.secret_key(), "witness-real.example/v1", 2_000, &base_cp).unwrap();
  let spoofed_cosig = WitnessCosignature::sign_deterministic(w_kp.secret_key(), "witness-spoof.example/v1", 2_000, &base_cp).unwrap();

  let mut valid_cp = base_cp.clone();
  valid_cp.add_cosignature(valid_cosig).unwrap();
  let valid_note = valid_cp.to_c2sp_note(origin).unwrap();

  let mut spoofed_cp = base_cp.clone();
  spoofed_cp.add_cosignature(spoofed_cosig).unwrap();
  let spoofed_note = spoofed_cp.to_c2sp_note(origin).unwrap();

  let mut store = TrustStore::new();
  store.insert_with_roles(root_kp.public_key().clone(), KeyRoles::ROOT).unwrap();
  store.insert_with_roles(cp_kp.public_key().clone(), KeyRoles::CHECKPOINT).unwrap();
  store.insert_witness(w_kp.public_key().clone(), "witness-real.example/v1").unwrap();

  // 1. After TrustStore postcard round-trip persistence.
  let persisted = TrustStore::from_postcard(&store.to_postcard().unwrap()).unwrap();
  assert_eq!(persisted.signer_name(&w_id), Some("witness-real.example/v1"));
  let pol_persisted = VerifyPolicy::with_trust_store(&persisted).with_origin(origin).at(2_005).with_min_witnesses(1).with_max_witness_skew_secs(30);
  assert!(LedgerCheckpoint::from_c2sp_note_verified(&valid_note, &pol_persisted).is_ok());
  assert_eq!(LedgerCheckpoint::from_c2sp_note_verified(&spoofed_note, &pol_persisted), Err(IntegrityError::VerificationFailed));

  // 2. After signed TrustStoreUpdate round-trip + application.
  let mut live = TrustStore::new();
  live.insert_with_roles(root_kp.public_key().clone(), KeyRoles::ROOT).unwrap();
  let update = TrustStoreUpdate::sign_deterministic(root_kp.secret_key(), 1, 5_000, store).unwrap();
  let decoded_update = TrustStoreUpdate::from_postcard(&update.to_postcard().unwrap()).unwrap();
  live.apply_signed_update_at(&decoded_update, 2_000).unwrap();
  assert_eq!(live.signer_name(&w_id), Some("witness-real.example/v1"));

  let pol_live = VerifyPolicy::with_trust_store(&live).with_origin(origin).at(2_005).with_min_witnesses(1).with_max_witness_skew_secs(30);
  assert!(LedgerCheckpoint::from_c2sp_note_verified(&valid_note, &pol_live).is_ok());
  assert_eq!(LedgerCheckpoint::from_c2sp_note_verified(&spoofed_note, &pol_live), Err(IntegrityError::VerificationFailed));
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_signer_names_malformed_wire_and_serde_rejected_fail_closed() {
  let (kp1, kp2, rev_kp, unknown_kp) = (kp(179), kp(180), kp(181), kp(182));
  let (id1, id2, rev_id, unknown_id) = (kp1.public_key().key_id(), kp2.public_key().key_id(), rev_kp.public_key().key_id(), unknown_kp.public_key().key_id());
  let (lo_id, hi_id) = if id1 < id2 { (id1, id2) } else { (id2, id1) };

  let keys = vec![kp1.public_key().clone(), kp2.public_key().clone()];
  let revoked = vec![rev_id];
  let windows = vec![(None::<u64>, None::<u64>); 2];
  let roles = vec![KeyRoles::WITNESS.bits(); 2];

  let encode_with_names = |names: Vec<(Blake3Hash, String)>| encode_postcard(&(&keys, &revoked, &windows, 0u64, &roles, &names, EMPTY_DELEGATIONS, 1u32)).unwrap();
  let encode_json_with_names = |names: Vec<(Blake3Hash, String)>| serde_json::to_string(&(&keys, &revoked, &windows, 0u64, &roles, &names, EMPTY_DELEGATIONS, 1u32)).unwrap();

  // Duplicate key, out-of-order keys, orphan/unknown key, revoked key, empty/invalid signer names.
  let bad_cases: Vec<(Vec<(Blake3Hash, String)>, &str)> = vec![
    (vec![(lo_id, "w-a.example/v1".into()), (lo_id, "w-b.example/v1".into())], "duplicate"),
    (vec![(hi_id, "w-hi.example/v1".into()), (lo_id, "w-lo.example/v1".into())], "out-of-order"),
    (vec![(unknown_id, "w-unknown.example/v1".into())], "unknown"),
    (vec![(rev_id, "w-revoked.example/v1".into())], "revoked"),
    (vec![(lo_id, String::new())], "cannot be empty"),
    (vec![(lo_id, "bad name".into())], "whitespace"),
    (vec![(lo_id, "bad+name".into())], "whitespace"),
    (vec![(lo_id, "bad\nname".into())], "whitespace"),
  ];
  for (bad_names, expected_reason) in bad_cases {
    let wire = encode_with_names(bad_names.clone());
    assert!(matches!(TrustStore::from_postcard(&wire), Err(IntegrityError::Serialization(_))), "expected wire rejection for {bad_names:?}");
    let json = encode_json_with_names(bad_names.clone());
    let err = serde_json::from_str::<TrustStore>(&json).expect_err(&format!("expected JSON rejection for {bad_names:?}"));
    assert!(err.to_string().contains(expected_reason), "expected `{expected_reason}` for {bad_names:?}, got: {err}");
  }

  // Oversized signer name (> 256 bytes) fails with LimitExceeded in postcard and error in serde_json.
  let over_name = "a".repeat(257);
  let over_wire = encode_with_names(vec![(lo_id, over_name.clone())]);
  assert_eq!(TrustStore::from_postcard(&over_wire), Err(IntegrityError::LimitExceeded { kind: "C2SP signer name bytes", limit: 256, actual: 257 }));
  let over_json = encode_json_with_names(vec![(lo_id, over_name)]);
  let over_err = serde_json::from_str::<TrustStore>(&over_json).expect_err("expected oversized signer name JSON rejection");
  assert!(over_err.to_string().contains("C2SP signer name bytes"), "unexpected JSON error: {over_err}");

  // Signer names count exceeding DEFAULT_MAX_TRUST_STORE_KEYS fails with LimitExceeded.
  let prefix = encode_postcard(&(&keys, &revoked, &windows, 0u64, &roles)).unwrap();
  let mut too_many_wire = prefix.clone();
  too_many_wire.extend_from_slice(&encode_postcard(&((TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS + 1) as u64)).unwrap());
  assert_eq!(
    TrustStore::from_postcard(&too_many_wire),
    Err(IntegrityError::LimitExceeded { kind: "trust store signer names", limit: TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, actual: TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS + 1 })
  );

  // Truncated signer_names payload (declares 1 entry but missing body) and non-canonical varints fail closed.
  let mut trunc_wire = prefix.clone();
  trunc_wire.push(1);
  assert!(matches!(TrustStore::from_postcard(&trunc_wire), Err(IntegrityError::Serialization(_))));

  let mut non_canon_sn_len = prefix.clone();
  non_canon_sn_len.extend_from_slice(&[0x80, 0x00]);
  assert!(matches!(TrustStore::from_postcard(&non_canon_sn_len), Err(IntegrityError::Serialization(ref m)) if m.contains("non-canonical varint")));

  let mut non_canon_name_len = prefix.clone();
  non_canon_name_len.push(1);
  non_canon_name_len.extend_from_slice(lo_id.as_bytes());
  non_canon_name_len.extend_from_slice(&[0x81, 0x00, b'a']);
  assert!(matches!(TrustStore::from_postcard(&non_canon_name_len), Err(IntegrityError::Serialization(ref m)) if m.contains("non-canonical varint")));

  let mut ovf_sn_len = prefix;
  ovf_sn_len.extend_from_slice(&ABOVE_U64_MAX_VARINT);
  assert!(matches!(TrustStore::from_postcard(&ovf_sn_len), Err(IntegrityError::Serialization(ref m)) if m.contains("varint overflow")));
}

#[cfg(all(feature = "ledger", feature = "pqc"))]
#[test]
fn ledger_checkpoint_decode_postcard_requires_5_fields_while_from_postcard_supports_legacy_v1() {
  let k = kp(183);
  let mut ledger = IntegrityLedger::new();
  ledger.append("diff-0", blake3_hash(b"parser-diff")).unwrap();
  let cp = ledger.sign_checkpoint_for_origin_deterministic(k.secret_key(), "cordis.example/diff/v1").unwrap();

  // Canonical 5-field checkpoint is accepted identically by both decode_postcard and from_postcard.
  let wire = cp.to_postcard().unwrap();
  assert_eq!(wire.last().copied(), Some(0x00));
  assert_eq!(LedgerCheckpoint::from_postcard(&wire).unwrap(), cp);
  assert_eq!(decode_postcard::<LedgerCheckpoint>(&wire).unwrap(), cp);

  // Legacy 4-field v1 checkpoint (omitting trailing cosignatures field) is explicitly handled
  // by from_postcard, while generic decode_postcard rejects the truncated 4-field payload.
  let legacy_v1 = &wire[..wire.len() - 1];
  let legacy_decoded = LedgerCheckpoint::from_postcard(legacy_v1).unwrap();
  assert_eq!(legacy_decoded, cp);
  assert!(legacy_decoded.cosignatures().is_empty());
  assert_eq!(decode_postcard::<LedgerCheckpoint>(legacy_v1), Err(postcard::Error::DeserializeUnexpectedEnd));
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_btreemap_canonical_order_determinism_and_merge_invariants() {
  let kps: Vec<_> = (200u8..208).map(kp).collect();
  let ids: Vec<_> = kps.iter().map(|k| k.public_key().key_id()).collect();

  // Build store_a in forward insertion order.
  let mut store_a = TrustStore::new();
  for (i, kp_i) in kps.iter().enumerate().take(5) {
    store_a
      .insert_with_window_roles_and_signer_name(
        kp_i.public_key().clone(),
        Some(100 + i as u64 * 10),
        Some(1_000 - i as u64 * 10),
        KeyRoles::OPERATIONAL | KeyRoles::WITNESS,
        format!("witness-{i}.example"),
      )
      .unwrap();
  }
  for &rev_id in &ids[5..] {
    assert!(store_a.revoke(rev_id));
  }

  // Build store_b in reverse insertion order via two merged halves.
  let mut left = TrustStore::new();
  for i in (0..3).rev() {
    left.insert_with_window_roles_and_signer_name(kps[i].public_key().clone(), Some(50), Some(1_000 - i as u64 * 10), KeyRoles::ALL, format!("witness-{i}.example")).unwrap();
  }
  left.insert_with_window_roles_and_signer_name(kps[5].public_key().clone(), None, None, KeyRoles::WITNESS, "revoked.example").unwrap();
  let mut right = TrustStore::new();
  for i in (0..5).rev() {
    let exp = if i < 3 { Some(1_500) } else { Some(1_000 - i as u64 * 10) };
    right.insert_with_window_and_roles(kps[i].public_key().clone(), Some(100 + i as u64 * 10), exp, KeyRoles::OPERATIONAL | KeyRoles::WITNESS).unwrap();
    if i >= 3 {
      right.set_signer_name(&ids[i], format!("witness-{i}.example")).unwrap();
    }
  }
  for &rev_id in ids[5..].iter().rev() {
    assert!(right.revoke(rev_id));
  }
  left.try_extend_from(right).unwrap();
  let store_b = left;

  // Iterators yield keys, entries, and revocations in strictly ascending Blake3Hash order.
  let key_ids: Vec<_> = store_a.keys().map(|(&id, _)| id).collect();
  let entry_ids: Vec<_> = store_a.entries().map(|(&id, _, _)| id).collect();
  let revoked_ids: Vec<_> = store_a.revoked().copied().collect();
  assert!(key_ids.windows(2).all(|w| w[0] < w[1]));
  assert_eq!(entry_ids, key_ids);
  assert!(revoked_ids.windows(2).all(|w| w[0] < w[1]));

  // Revocation from right overrides active key and strips its signer name.
  assert!(store_b.is_revoked(&ids[5]) && store_b.signer_name(&ids[5]).is_none());

  // Byte-for-byte canonical postcard, JSON, and digest determinism regardless of build/merge order.
  let (wire_a, wire_b) = (store_a.to_postcard().unwrap(), store_b.to_postcard().unwrap());
  assert_eq!(store_a, store_b);
  assert_eq!(wire_a, wire_b);
  assert_eq!(store_a.digest(b"wave33-canonical"), store_b.digest(b"wave33-canonical"));
  assert_eq!(serde_json::to_string(&store_a).unwrap(), serde_json::to_string(&store_b).unwrap());
  assert_eq!(TrustStore::from_postcard(&wire_a).unwrap(), store_a);
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_tuf_sequential_versions_reject_skip_replay_rollback_and_overflow() {
  let root_kp = kp(201);
  let root_id = root_kp.public_key().key_id();
  let mut store = TrustStore::new();
  store.insert_with_roles(root_kp.public_key().clone(), KeyRoles::ROOT).unwrap();

  let mut target = TrustStore::new();
  target.insert_with_roles(root_kp.public_key().clone(), KeyRoles::ROOT).unwrap();

  // Replay at v0 (0 -> 0) fails with TrustStoreRollback.
  let v0 = TrustStoreUpdate::sign_deterministic(root_kp.secret_key(), 0, 5_000, target.clone()).unwrap();
  assert_eq!(store.verify_signed_update_at(&v0, 1_000), Err(IntegrityError::TrustStoreRollback { current_version: 0, update_version: 0 }));
  assert_eq!(store.apply_signed_update_at(&v0, 1_000), Err(IntegrityError::TrustStoreRollback { current_version: 0, update_version: 0 }));

  // Arbitrary version skip (0 -> 2) fails with TrustStoreVersionSkip and leaves store untouched.
  let v2_skip = TrustStoreUpdate::sign_deterministic(root_kp.secret_key(), 2, 5_000, target.clone()).unwrap();
  assert_eq!(store.verify_signed_update_at(&v2_skip, 1_000), Err(IntegrityError::TrustStoreVersionSkip { current_version: 0, expected_version: 1, update_version: 2 }));
  assert_eq!(store.apply_signed_update_at(&v2_skip, 1_000), Err(IntegrityError::TrustStoreVersionSkip { current_version: 0, expected_version: 1, update_version: 2 }));
  assert_eq!(store.version(), 0);

  // Sequential increment (0 -> 1) succeeds.
  let v1 = TrustStoreUpdate::sign_deterministic(root_kp.secret_key(), 1, 5_000, target.clone()).unwrap();
  assert_eq!(store.apply_signed_update_at(&v1, 1_000).unwrap(), root_id);
  assert_eq!(store.version(), 1);

  // Replay (1 -> 1) and rollback (1 -> 0) fail with TrustStoreRollback.
  assert_eq!(store.verify_signed_update_at(&v1, 1_000), Err(IntegrityError::TrustStoreRollback { current_version: 1, update_version: 1 }));
  assert_eq!(store.apply_signed_update_at(&v0, 1_000), Err(IntegrityError::TrustStoreRollback { current_version: 1, update_version: 0 }));

  // Version skip from v1 (1 -> 3) fails with TrustStoreVersionSkip.
  let v3_skip = TrustStoreUpdate::sign_deterministic(root_kp.secret_key(), 3, 5_000, target.clone()).unwrap();
  assert_eq!(store.apply_signed_update_at(&v3_skip, 1_000), Err(IntegrityError::TrustStoreVersionSkip { current_version: 1, expected_version: 2, update_version: 3 }));
  assert_eq!(store.version(), 1);

  // Overflow when current store is at u64::MAX fails with TrustStoreVersionOverflow.
  let empty_names = Vec::<(Blake3Hash, String)>::new();
  let max_wire =
    encode_postcard(&(vec![root_kp.public_key().clone()], Vec::<Blake3Hash>::new(), vec![(None::<u64>, None::<u64>)], u64::MAX, vec![KeyRoles::ROOT.bits()], &empty_names, EMPTY_DELEGATIONS, 1u32))
      .unwrap();
  let mut max_store = TrustStore::from_postcard(&max_wire).unwrap();
  assert_eq!(max_store.version(), u64::MAX);
  let u_max = TrustStoreUpdate::sign_deterministic(root_kp.secret_key(), u64::MAX, 5_000, target).unwrap();
  assert_eq!(max_store.verify_signed_update_at(&u_max, 1_000), Err(IntegrityError::TrustStoreVersionOverflow { current_version: u64::MAX }));
  assert_eq!(max_store.apply_signed_update_at(&u_max, 1_000), Err(IntegrityError::TrustStoreVersionOverflow { current_version: u64::MAX }));
  assert_eq!(max_store.version(), u64::MAX);
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_tuf_root_rotation_requires_valid_cross_signature_and_prevents_lockout() {
  let (root1, root2, root3, revoked_root, op_kp, rogue_kp) = (kp(202), kp(203), kp(204), kp(205), kp(206), kp(207));
  let (r1_id, r3_id, rev_id, op_id, rogue_id) =
    (root1.public_key().key_id(), root3.public_key().key_id(), revoked_root.public_key().key_id(), op_kp.public_key().key_id(), rogue_kp.public_key().key_id());

  let mut store = TrustStore::new();
  store.insert_with_window_and_roles(root1.public_key().clone(), Some(100), Some(10_000), KeyRoles::ROOT).unwrap();
  store.insert(op_kp.public_key().clone()).unwrap();
  store.revoke(rev_id);
  let snapshot = store.clone();

  // 1. Zero-active-root lockout cases must be rejected before mutating `store`:
  //    (a) empty target store
  let empty_u = TrustStoreUpdate::sign_deterministic(root1.secret_key(), 1, 5_000, TrustStore::new()).unwrap();
  assert_eq!(store.apply_signed_update_at(&empty_u, 1_000), Err(IntegrityError::TrustStoreRootLockout { version: 1 }));
  assert_eq!(store, snapshot);

  //    (b) operational-only keys (no KeyRoles::ROOT)
  let mut op_only = TrustStore::new();
  op_only.insert(op_kp.public_key().clone()).unwrap();
  let op_only_u = TrustStoreUpdate::sign_deterministic(root1.secret_key(), 1, 5_000, op_only).unwrap();
  assert_eq!(store.apply_signed_update_at(&op_only_u, 1_000), Err(IntegrityError::TrustStoreRootLockout { version: 1 }));
  assert_eq!(store, snapshot);

  //    (c) only root key in target is permanently revoked in `store`
  let mut only_rev_root = TrustStore::new();
  only_rev_root.insert_with_roles(revoked_root.public_key().clone(), KeyRoles::ROOT).unwrap();
  let rev_root_u = TrustStoreUpdate::sign_rotation_deterministic(root1.secret_key(), revoked_root.secret_key(), 1, 5_000, only_rev_root).unwrap();
  assert_eq!(store.apply_signed_update_at(&rev_root_u, 1_000), Err(IntegrityError::TrustStoreRootLockout { version: 1 }));
  assert_eq!(store, snapshot);

  //    (d) only root key in target is expired or not-yet-valid at `now`
  let mut exp_root = TrustStore::new();
  exp_root.insert_with_window_and_roles(root2.public_key().clone(), Some(100), Some(999), KeyRoles::ROOT).unwrap();
  let exp_root_u = TrustStoreUpdate::sign_rotation_deterministic(root1.secret_key(), root2.secret_key(), 1, 5_000, exp_root).unwrap();
  assert_eq!(store.apply_signed_update_at(&exp_root_u, 1_000), Err(IntegrityError::TrustStoreRootLockout { version: 1 }));
  let mut future_root = TrustStore::new();
  future_root.insert_with_window_and_roles(root2.public_key().clone(), Some(1_001), Some(5_000), KeyRoles::ROOT).unwrap();
  let future_root_u = TrustStoreUpdate::sign_rotation_deterministic(root1.secret_key(), root2.secret_key(), 1, 5_000, future_root).unwrap();
  assert_eq!(store.apply_signed_update_at(&future_root_u, 1_000), Err(IntegrityError::TrustStoreRootLockout { version: 1 }));
  assert_eq!(store, snapshot);

  // 2. Root rotation without incoming counter-signature must be rejected whenever old root is:
  //    (a) absent, (b) revoked, (c) expired in target, or (d) demoted from KeyRoles::ROOT.
  let mut r2_only = TrustStore::new();
  r2_only.insert_with_roles(root2.public_key().clone(), KeyRoles::ROOT).unwrap();

  let mut r1_revoked = r2_only.clone();
  r1_revoked.revoke(r1_id);

  let mut r1_expired = r2_only.clone();
  r1_expired.insert_with_window_and_roles(root1.public_key().clone(), Some(100), Some(999), KeyRoles::ROOT).unwrap();

  let mut r1_demoted = r2_only.clone();
  r1_demoted.insert_with_roles(root1.public_key().clone(), KeyRoles::OPERATIONAL).unwrap();

  for target in [r2_only.clone(), r1_revoked, r1_expired, r1_demoted] {
    let missing_cosig = TrustStoreUpdate::sign_deterministic(root1.secret_key(), 1, 5_000, target).unwrap();
    assert_eq!(store.verify_signed_update_at(&missing_cosig, 1_000), Err(IntegrityError::TrustStoreMissingRootCounterSignature { version: 1, old_key_id: r1_id }));
    assert_eq!(store.apply_signed_update_at(&missing_cosig, 1_000), Err(IntegrityError::TrustStoreMissingRootCounterSignature { version: 1, old_key_id: r1_id }));
    assert_eq!(store, snapshot);
  }

  // 3. Invalid / tampered / replayed / revoked / unauthorized / expired counter-signatures must be rejected.
  let valid_rot = TrustStoreUpdate::sign_rotation_deterministic(root1.secret_key(), root2.secret_key(), 1, 5_000, r2_only.clone()).unwrap();

  //    (a) flipped counter-signature bytes
  let mut bad_cosig_sig = valid_rot.clone();
  let cs = bad_cosig_sig.body.counter_signature.as_mut().unwrap();
  cs.signature = flip_sig(&cs.signature);
  assert_eq!(store.apply_signed_update_at(&bad_cosig_sig, 1_000), Err(IntegrityError::VerificationFailed));

  //    (b) domain-separation replay: old-root signature copied into counter_signature (even when old root stays active!)
  let mut keep_r1 = TrustStore::new();
  keep_r1.insert_with_roles(root1.public_key().clone(), KeyRoles::ROOT).unwrap();
  let mut replay_sig = TrustStoreUpdate::sign_deterministic(root1.secret_key(), 1, 5_000, keep_r1).unwrap();
  replay_sig.body.counter_signature = Some(RootCounterSignature { key_id: r1_id, signature: replay_sig.signature.clone() });
  assert_eq!(store.apply_signed_update_at(&replay_sig, 1_000), Err(IntegrityError::VerificationFailed));

  //    (c) counter-signature from untrusted key not in target store
  let rogue_cosig = TrustStoreUpdate::sign_rotation_deterministic(root1.secret_key(), rogue_kp.secret_key(), 1, 5_000, r2_only.clone()).unwrap();
  assert_eq!(store.apply_signed_update_at(&rogue_cosig, 1_000), Err(IntegrityError::UntrustedKey(rogue_id)));

  //    (d) counter-signature from key permanently revoked in `store` (even if target includes another active root + tries to re-insert revoked_root)
  let mut r2_plus_rev = r2_only.clone();
  r2_plus_rev.insert_with_roles(revoked_root.public_key().clone(), KeyRoles::ROOT).unwrap();
  let rev_cosig = TrustStoreUpdate::sign_rotation_deterministic(root1.secret_key(), revoked_root.secret_key(), 1, 5_000, r2_plus_rev).unwrap();
  assert_eq!(store.apply_signed_update_at(&rev_cosig, 1_000), Err(IntegrityError::RevokedKey(rev_id)));

  //    (e) counter-signature from non-ROOT key in target store
  let mut r2_plus_op = r2_only.clone();
  r2_plus_op.insert_with_roles(op_kp.public_key().clone(), KeyRoles::OPERATIONAL).unwrap();
  let op_cosig = TrustStoreUpdate::sign_rotation_deterministic(root1.secret_key(), op_kp.secret_key(), 1, 5_000, r2_plus_op).unwrap();
  assert_eq!(store.apply_signed_update_at(&op_cosig, 1_000), Err(IntegrityError::UnauthorizedRole { key_id: op_id, required: KeyRoles::ROOT, actual: KeyRoles::OPERATIONAL }));

  //    (f) counter-signature from not-yet-valid or expired root key in target store
  let mut r2_plus_future_r3 = r2_only.clone();
  r2_plus_future_r3.insert_with_window_and_roles(root3.public_key().clone(), Some(2_000), Some(5_000), KeyRoles::ROOT).unwrap();
  let future_cosig = TrustStoreUpdate::sign_rotation_deterministic(root1.secret_key(), root3.secret_key(), 1, 5_000, r2_plus_future_r3).unwrap();
  assert_eq!(store.apply_signed_update_at(&future_cosig, 1_000), Err(IntegrityError::NotYetValid { key_id: r3_id, not_before: 2_000, now: 1_000 }));
  assert_eq!(store, snapshot);
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_tuf_chained_root_rotations_and_canonical_postcard_roundtrip() {
  let (root1, root2, root3, root4, op_kp) = (kp(208), kp(209), kp(210), kp(211), kp(212));
  let (r1_id, r2_id, r3_id, r4_id, op_id) = (root1.public_key().key_id(), root2.public_key().key_id(), root3.public_key().key_id(), root4.public_key().key_id(), op_kp.public_key().key_id());

  let mut store = TrustStore::new();
  store.insert_with_roles(root1.public_key().clone(), KeyRoles::ROOT).unwrap();

  // v0 -> v1: routine operational update keeping root1 active (compact wire format, no counter-signature).
  let mut v1_target = TrustStore::new();
  v1_target.insert_with_roles(root1.public_key().clone(), KeyRoles::ROOT).unwrap();
  v1_target.insert(op_kp.public_key().clone()).unwrap();
  let v1 = TrustStoreUpdate::sign_deterministic(root1.secret_key(), 1, 5_000, v1_target).unwrap();
  assert!(v1.body.counter_signature.is_none());
  let v1_wire = v1.to_postcard().unwrap();
  assert_eq!(TrustStoreUpdate::from_postcard(&v1_wire).unwrap(), v1);
  assert_eq!(store.apply_signed_update_at(&v1, 1_000).unwrap(), r1_id);
  assert_eq!((store.version(), store.contains(&r1_id), store.contains(&op_id)), (1, true, true));

  // v1 -> v2: cross-signed root rotation root1 -> root2 (revoking root1) via `sign_rotation_deterministic`.
  let mut v2_target = TrustStore::new();
  v2_target.insert_with_roles(root2.public_key().clone(), KeyRoles::ROOT).unwrap();
  v2_target.insert(op_kp.public_key().clone()).unwrap();
  v2_target.revoke(r1_id);
  let v2 = TrustStoreUpdate::sign_rotation_deterministic(root1.secret_key(), root2.secret_key(), 2, 5_000, v2_target).unwrap();
  assert_eq!(v2.body.counter_signature.as_ref().map(|c| c.key_id), Some(r2_id));
  let v2_wire = v2.to_postcard().unwrap();
  let v2_rt = TrustStoreUpdate::from_postcard(&v2_wire).unwrap();
  assert_eq!(v2_rt, v2);
  // Canonical postcard rejects invalid Option discriminant (0x02) on counter_signature.
  let mut bad_opt = v1_wire.clone();
  let sig_tail = encode_postcard(&v1.signature).unwrap().len();
  bad_opt[v1_wire.len() - sig_tail - 1] = 2;
  assert!(matches!(TrustStoreUpdate::from_postcard(&bad_opt), Err(IntegrityError::Serialization(_))));

  assert_eq!(store.apply_signed_update_at(&v2_rt, 1_000).unwrap(), r1_id);
  assert_eq!((store.version(), store.is_revoked(&r1_id), store.contains(&r2_id)), (2, true, true));

  // v2 -> v3: cross-signed root rotation root2 -> root3 via two-step `sign_deterministic` + `counter_sign_deterministic`.
  let mut v3_target = TrustStore::new();
  v3_target.insert_with_roles(root3.public_key().clone(), KeyRoles::ROOT).unwrap();
  let mut v3 = TrustStoreUpdate::sign_deterministic(root2.secret_key(), 3, 5_000, v3_target).unwrap();
  assert_eq!(store.verify_signed_update_at(&v3, 1_000), Err(IntegrityError::TrustStoreMissingRootCounterSignature { version: 3, old_key_id: r2_id }));
  TrustStoreUpdate::counter_sign_deterministic(&mut v3, root3.secret_key()).unwrap();
  let v3_rt = TrustStoreUpdate::from_postcard(&v3.to_postcard().unwrap()).unwrap();
  assert_eq!(v3_rt, v3);
  assert_eq!(store.apply_signed_update_at(&v3_rt, 1_000).unwrap(), r2_id);
  assert_eq!((store.version(), store.contains(&r2_id), store.contains(&r3_id)), (3, false, true));

  // v3 -> v4: explicit cross-signed operational update keeping root3 active AND pre-staging root4.
  let mut v4_target = TrustStore::new();
  v4_target.insert_with_roles(root3.public_key().clone(), KeyRoles::ROOT).unwrap();
  v4_target.insert_with_roles(root4.public_key().clone(), KeyRoles::ROOT).unwrap();
  let v4 = TrustStoreUpdate::sign_rotation_deterministic(root3.secret_key(), root4.secret_key(), 4, 5_000, v4_target).unwrap();
  assert_eq!(store.apply_signed_update_at(&v4, 1_000).unwrap(), r3_id);
  assert_eq!((store.version(), store.contains(&r3_id), store.contains(&r4_id)), (4, true, true));

  // Old revoked root1 cannot sign any further updates.
  let mut bogus = TrustStore::new();
  bogus.insert_with_roles(root4.public_key().clone(), KeyRoles::ROOT).unwrap();
  let rev_attempt = TrustStoreUpdate::sign_rotation_deterministic(root1.secret_key(), root4.secret_key(), 5, 5_000, bogus).unwrap();
  assert_eq!(store.apply_signed_update_at(&rev_attempt, 1_000), Err(IntegrityError::RevokedKey(r1_id)));
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_sorted_storage_index_consistency_and_reference_digest() {
  use std::collections::BTreeMap;

  let kps: Vec<_> = (213u8..229).map(kp).collect();
  let ids: Vec<_> = kps.iter().map(|k| k.public_key().key_id()).collect();

  // Build store via interleaved inserts, removals, active-to-revoked transitions, and direct revokes.
  let mut store = TrustStore::new();
  for i in (0..12).rev() {
    let nb = (i % 2 == 0).then_some(100 + i as u64);
    let exp = (i % 3 != 0).then_some(5_000 - i as u64);
    let roles = if i == 0 { KeyRoles::ROOT | KeyRoles::OPERATIONAL } else { KeyRoles::OPERATIONAL | KeyRoles::WITNESS };
    store.insert_with_window_roles_and_signer_name(kps[i].public_key().clone(), nb, exp, roles, format!("node-{i}.example")).unwrap();
  }
  assert!(store.remove(&ids[3]).is_some());
  assert!(store.remove(&ids[9]).is_some());
  assert!(store.revoke(ids[2])); // active -> revoked
  assert!(store.revoke(ids[7])); // active -> revoked
  assert!(!store.revoke(ids[2])); // already revoked
  for &id in &ids[12..16] {
    assert!(store.revoke(id)); // direct revoke
  }
  // Re-insert removed key with new window.
  store.insert_with_window_and_roles(kps[3].public_key().clone(), Some(200), Some(4_000), KeyRoles::CHECKPOINT).unwrap();

  // Verify O(1) index agrees with sorted iterators for every single key.
  let active_ids: Vec<_> = store.keys().map(|(&id, _)| id).collect();
  let revoked_ids: Vec<_> = store.revoked().copied().collect();
  assert!(active_ids.windows(2).all(|w| w[0] < w[1]));
  assert!(revoked_ids.windows(2).all(|w| w[0] < w[1]));
  for &id in &active_ids {
    assert!(store.contains(&id) && !store.is_revoked(&id) && store.get(&id).is_some() && store.resolve_key(&id).is_ok());
  }
  for &id in &revoked_ids {
    assert!(!store.contains(&id) && store.is_revoked(&id) && store.get(&id).is_none() && store.resolve_key(&id) == Err(IntegrityError::RevokedKey(id)));
  }
  assert!(!store.contains(&ids[9]) && !store.is_revoked(&ids[9]) && store.get(&ids[9]).is_none());

  // Independent reference canonical digest computation must match TrustStore::digest byte-for-byte.
  let domain = b"cordis:test:canonical-digest-ref";
  let mut ref_h = Blake3Hasher::new();
  ref_h.update_len_prefixed(domain);
  ref_h.update(&store.version().to_le_bytes());
  ref_h.update(&(active_ids.len() as u64).to_le_bytes());
  for &id in &active_ids {
    ref_h.update(id.as_bytes());
    let (nb, exp) = store.validity_window(&id).unwrap();
    for bound in [nb, exp] {
      ref_h.update(&[u8::from(bound.is_some())]);
      if let Some(ts) = bound {
        ref_h.update(&ts.to_le_bytes());
      }
    }
    ref_h.update(&[store.roles(&id).unwrap().bits()]);
  }
  ref_h.update(&(revoked_ids.len() as u64).to_le_bytes());
  for &id in &revoked_ids {
    ref_h.update(id.as_bytes());
  }
  let mut signer_map = BTreeMap::new();
  for &id in &active_ids {
    if let Some(name) = store.signer_name(&id) {
      signer_map.insert(id, name.to_string());
    }
  }
  ref_h.update(&(signer_map.len() as u64).to_le_bytes());
  for (id, name) in &signer_map {
    ref_h.update(id.as_bytes());
    ref_h.update_len_prefixed(name.as_bytes());
  }
  ref_h.update(&0u64.to_le_bytes());
  assert_eq!(store.digest(domain), ref_h.finalize());

  // Unsorted legacy wire with duplicate revocations deserializes to byte-for-byte identical canonical store.
  let rev_keys: Vec<_> = active_ids.iter().rev().map(|id| store.get(id).unwrap().clone()).collect();
  let rev_windows: Vec<_> = active_ids.iter().rev().map(|id| store.validity_window(id).unwrap()).collect();
  let rev_roles: Vec<_> = active_ids.iter().rev().map(|id| store.roles(id).unwrap().bits()).collect();
  let mut dup_revoked: Vec<_> = revoked_ids.iter().rev().copied().collect();
  dup_revoked.push(revoked_ids[0]);
  let signer_vec: Vec<_> = signer_map.iter().map(|(&id, n)| (id, n.clone())).collect();
  let legacy_wire = encode_postcard(&(rev_keys, dup_revoked, rev_windows, store.version(), rev_roles, signer_vec, EMPTY_DELEGATIONS, 1u32)).unwrap();
  let reloaded = TrustStore::from_postcard(&legacy_wire).unwrap();
  assert_eq!(reloaded, store);
  assert_eq!(reloaded.to_postcard().unwrap(), store.to_postcard().unwrap());
  assert_eq!(reloaded.digest(domain), store.digest(domain));
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_root_rotation_lockout_precedence_and_prefix_lookup_consistency() {
  let (root1, root2, rogue) = (kp(230), kp(231), kp(232));
  let mut store = TrustStore::new();
  store.insert_with_roles(root1.public_key().clone(), KeyRoles::ROOT).unwrap();

  // Incoming store has zero active ROOT keys, even though a counter_signature from rogue is attached:
  // TrustStoreRootLockout must take precedence over UntrustedKey(rogue).
  let empty_next = TrustStore::new();
  let lockout_with_cosig = TrustStoreUpdate::sign_rotation_deterministic(root1.secret_key(), rogue.secret_key(), 1, 5_000, empty_next).unwrap();
  assert_eq!(store.verify_signed_update_at(&lockout_with_cosig, 1_000), Err(IntegrityError::TrustStoreRootLockout { version: 1 }));

  // Valid rotation keeping a second root while attaching an untrusted cosig must return UntrustedKey(rogue).
  let mut next_with_root2 = TrustStore::new();
  next_with_root2.insert_with_roles(root2.public_key().clone(), KeyRoles::ROOT).unwrap();
  let bad_cosig = TrustStoreUpdate::sign_rotation_deterministic(root1.secret_key(), rogue.secret_key(), 1, 5_000, next_with_root2.clone()).unwrap();
  assert_eq!(store.verify_signed_update_at(&bad_cosig, 1_000), Err(IntegrityError::UntrustedKey(rogue.public_key().key_id())));

  // Valid rotation counter-signed by root2 succeeds and matches counter_signing_payload.
  let good_rot = TrustStoreUpdate::sign_rotation_deterministic(root1.secret_key(), root2.secret_key(), 1, 5_000, next_with_root2).unwrap();
  assert_eq!(store.apply_signed_update_at(&good_rot, 1_000).unwrap(), root1.public_key().key_id());
  assert!(store.contains(&root2.public_key().key_id()) && !store.contains(&root1.public_key().key_id()));

  #[cfg(feature = "ledger")]
  {
    let empty = TrustStore::new();
    assert!(empty.key_ids_by_prefix([0x00; 4]).next().is_none());

    // Add 32 active keys + 128 revoked keys + forced 3-way prefix collision (active + 2 revoked).
    let mut big = TrustStore::new();
    let mut all_ids = Vec::new();
    for s in 233u8..255 {
      let id = big.insert(kp(s).public_key().clone()).unwrap();
      all_ids.push(id);
    }
    let target_id = all_ids[0];
    let pfx: [u8; 4] = target_id.as_bytes()[..4].try_into().unwrap();
    let mut lo_rev = [0x00u8; 32];
    lo_rev[..4].copy_from_slice(&pfx);
    let mut hi_rev = [0xFFu8; 32];
    hi_rev[..4].copy_from_slice(&pfx);
    for id in [Blake3Hash::from_bytes(lo_rev), Blake3Hash::from_bytes(hi_rev)] {
      big.revoke(id);
      all_ids.push(id);
    }
    for i in 0u32..128 {
      let id = blake3_hash(&i.to_le_bytes());
      big.revoke(id);
      all_ids.push(id);
    }
    let mut expected_pfx: Vec<_> = all_ids.iter().copied().filter(|id| id.as_bytes()[..4] == pfx).collect();
    expected_pfx.sort_unstable();
    assert_eq!(big.key_ids_by_prefix(pfx).copied().collect::<Vec<_>>(), expected_pfx);
    assert!(big.key_ids_by_prefix([0xDE, 0xAD, 0xBE, 0xEF]).next().is_none());
  }
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_root_chain_offline_recovery_with_expired_intermediates_and_monotonic_revocations() {
  let (root1, root2, root3, root4, op1, op2) = (kp(10), kp(11), kp(12), kp(13), kp(14), kp(15));
  let (r1_id, r2_id, r3_id, r4_id, op2_id) = (root1.public_key().key_id(), root2.public_key().key_id(), root3.public_key().key_id(), root4.public_key().key_id(), op2.public_key().key_id());

  let mut store = TrustStore::new();
  store.insert_with_window_and_roles(root1.public_key().clone(), Some(100), Some(2_000), KeyRoles::ROOT).unwrap();
  store.insert(op1.public_key().clone()).unwrap();
  let snapshot = store.clone();

  // v0 -> v1 (expired intermediate update metadata, valid root1, no root rotation, adds op2 with signer name).
  let mut v1_store = TrustStore::new();
  v1_store.insert_with_window_and_roles(root1.public_key().clone(), Some(100), Some(2_000), KeyRoles::ROOT).unwrap();
  v1_store.insert_with_window_roles_and_signer_name(op2.public_key().clone(), None, None, KeyRoles::OPERATIONAL, "op2.example").unwrap();
  let v1 = TrustStoreUpdate::sign_deterministic(root1.secret_key(), 1, 250, v1_store).unwrap();

  // v1 -> v2 (expired intermediate update metadata, rotates root1 -> root2, revokes root1).
  let mut v2_store = TrustStore::new();
  v2_store.insert_with_window_and_roles(root2.public_key().clone(), Some(150), Some(2_500), KeyRoles::ROOT).unwrap();
  v2_store.insert_with_window_roles_and_signer_name(op2.public_key().clone(), None, None, KeyRoles::OPERATIONAL, "op2.example").unwrap();
  v2_store.revoke(r1_id);
  let v2 = TrustStoreUpdate::sign_rotation_deterministic(root1.secret_key(), root2.secret_key(), 2, 350, v2_store).unwrap();

  // v2 -> v3 (expired intermediate update metadata, rotates root2 -> root3, revokes root2).
  let mut v3_store = TrustStore::new();
  v3_store.insert_with_window_and_roles(root3.public_key().clone(), Some(300), Some(3_000), KeyRoles::ROOT).unwrap();
  v3_store.insert_with_window_roles_and_signer_name(op2.public_key().clone(), None, None, KeyRoles::OPERATIONAL, "op2.example").unwrap();
  v3_store.revoke(r2_id);
  let v3 = TrustStoreUpdate::sign_rotation_deterministic(root2.secret_key(), root3.secret_key(), 3, 500, v3_store).unwrap();

  // v3 -> v4 (valid at now = 1_000; rotates root3 -> valid root4, attempts to re-insert revoked root1).
  let mut v4_store = TrustStore::new();
  v4_store.insert_with_window_and_roles(root1.public_key().clone(), Some(100), Some(5_000), KeyRoles::ROOT).unwrap();
  v4_store.insert_with_window_and_roles(root4.public_key().clone(), Some(500), None, KeyRoles::ROOT).unwrap();
  v4_store.insert_with_window_roles_and_signer_name(op2.public_key().clone(), None, None, KeyRoles::OPERATIONAL, "op2.example").unwrap();
  v4_store.revoke(r3_id);
  let v4 = TrustStoreUpdate::sign_rotation_deterministic(root3.secret_key(), root4.secret_key(), 4, 2_000, v4_store).unwrap();

  let chain = [v1.clone(), v2, v3, v4];

  // Single-step update cannot apply expired v1 at now = 1_000.
  assert_eq!(store.verify_signed_update_at(&v1, 1_000), Err(IntegrityError::TrustStoreExpired { version: 1, expires_at: 250, now: 1_000 }));

  // Chain verification succeeds without mutating `store`.
  assert_eq!(store.verify_signed_update_chain_at(&chain, 1_000), Ok(r3_id));
  assert_eq!(store, snapshot);

  // Chain application commits v4 atomically with monotonic revocations and signer names.
  assert_eq!(store.apply_signed_update_chain_at(&chain, 1_000), Ok(r3_id));
  assert_eq!(store.version(), 4);
  assert!(store.is_revoked(&r1_id) && !store.contains(&r1_id));
  assert!(store.is_revoked(&r2_id) && !store.contains(&r2_id));
  assert!(store.is_revoked(&r3_id) && !store.contains(&r3_id));
  assert!(store.contains(&r4_id) && !store.is_revoked(&r4_id));
  assert!(store.contains(&op2_id));
  assert_eq!(store.signer_name(&op2_id), Some("op2.example"));

  // Wall-clock convenience wrappers work with a far-future expiration.
  let mut v5_store = TrustStore::new();
  v5_store.insert_with_roles(root4.public_key().clone(), KeyRoles::ROOT).unwrap();
  let v5 = TrustStoreUpdate::sign_deterministic(root4.secret_key(), 5, u64::MAX, v5_store).unwrap();
  let mut clock_store = store.clone();
  assert_eq!(clock_store.verify_signed_update_chain(std::slice::from_ref(&v5)), Ok(r4_id));
  assert_eq!(clock_store.version(), 4);
  assert_eq!(clock_store.apply_signed_update_chain(&[v5]), Ok(r4_id));
  assert_eq!(clock_store.version(), 5);
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_root_chain_rejects_failures_atomically_without_mutation() {
  let (root1, root2, root3, root4, op1) = (kp(20), kp(21), kp(22), kp(23), kp(24));
  let (r1_id, r2_id, op1_id) = (root1.public_key().key_id(), root2.public_key().key_id(), op1.public_key().key_id());

  let mut store = TrustStore::new();
  store.insert_with_window_and_roles(root1.public_key().clone(), Some(100), Some(2_000), KeyRoles::ROOT).unwrap();
  store.insert_with_window_and_roles(op1.public_key().clone(), Some(500), Some(5_000), KeyRoles::OPERATIONAL).unwrap();
  let snapshot = store.clone();

  // Valid hop 1: v0 -> v1 (root1 -> root2, revokes root1).
  let mut v1_store = TrustStore::new();
  v1_store.insert_with_window_and_roles(root2.public_key().clone(), Some(150), Some(2_500), KeyRoles::ROOT).unwrap();
  v1_store.insert_with_window_and_roles(op1.public_key().clone(), Some(500), Some(5_000), KeyRoles::OPERATIONAL).unwrap();
  v1_store.revoke(r1_id);
  let v1 = TrustStoreUpdate::sign_rotation_deterministic(root1.secret_key(), root2.secret_key(), 1, 250, v1_store).unwrap();

  // Valid hop 2: v1 -> v2 (root2 -> root3, revokes root2).
  let mut v2_store = TrustStore::new();
  v2_store.insert_with_window_and_roles(root3.public_key().clone(), Some(300), Some(3_000), KeyRoles::ROOT).unwrap();
  v2_store.revoke(r2_id);
  let v2 = TrustStoreUpdate::sign_rotation_deterministic(root2.secret_key(), root3.secret_key(), 2, 500, v2_store).unwrap();

  // (a) Empty chain rejected before crypto.
  assert!(matches!(store.verify_signed_update_chain_at(&[], 1_000), Err(IntegrityError::PolicyViolation(_))));
  assert!(matches!(store.apply_signed_update_chain_at(&[], 1_000), Err(IntegrityError::PolicyViolation(_))));
  assert_eq!(store, snapshot);

  // (b) Oversized chain exceeding DEFAULT_MAX_ROOT_ROTATIONS rejected before crypto (even with corrupted sig).
  let mut bad_sig_u = v1.clone();
  bad_sig_u.signature = flip_sig(&bad_sig_u.signature);
  let oversized = vec![bad_sig_u; TrustStore::DEFAULT_MAX_ROOT_ROTATIONS + 1];
  let expected_limit_err = Err(IntegrityError::LimitExceeded { kind: "trust store root rotations", limit: TrustStore::DEFAULT_MAX_ROOT_ROTATIONS, actual: TrustStore::DEFAULT_MAX_ROOT_ROTATIONS + 1 });
  assert_eq!(store.verify_signed_update_chain_at(&oversized, 1_000), expected_limit_err);
  assert_eq!(store.apply_signed_update_chain_at(&oversized, 1_000), expected_limit_err);
  assert_eq!(store, snapshot);

  // (c) Expired final update -> TrustStoreExpired.
  let mut v3_valid_store = TrustStore::new();
  v3_valid_store.insert_with_window_and_roles(root4.public_key().clone(), Some(500), Some(5_000), KeyRoles::ROOT).unwrap();
  let v3_expired = TrustStoreUpdate::sign_rotation_deterministic(root3.secret_key(), root4.secret_key(), 3, 999, v3_valid_store).unwrap();
  let exp_chain = [v1.clone(), v2.clone(), v3_expired];
  assert_eq!(store.verify_signed_update_chain_at(&exp_chain, 1_000), Err(IntegrityError::TrustStoreExpired { version: 3, expires_at: 999, now: 1_000 }));
  assert_eq!(store.apply_signed_update_chain_at(&exp_chain, 1_000), Err(IntegrityError::TrustStoreExpired { version: 3, expires_at: 999, now: 1_000 }));
  assert_eq!(store, snapshot);

  // (d) Final root lockout: expired final root, not-yet-valid final root, operational-only, or only-revoked root.
  let mut exp_root_store = TrustStore::new();
  exp_root_store.insert_with_window_and_roles(root4.public_key().clone(), Some(100), Some(999), KeyRoles::ROOT).unwrap();
  let v3_exp_root = TrustStoreUpdate::sign_rotation_deterministic(root3.secret_key(), root4.secret_key(), 3, 5_000, exp_root_store).unwrap();

  let mut future_root_store = TrustStore::new();
  future_root_store.insert_with_window_and_roles(root4.public_key().clone(), Some(1_001), Some(5_000), KeyRoles::ROOT).unwrap();
  let v3_future_root = TrustStoreUpdate::sign_rotation_deterministic(root3.secret_key(), root4.secret_key(), 3, 5_000, future_root_store).unwrap();

  let mut op_only_store = TrustStore::new();
  op_only_store.insert(op1.public_key().clone()).unwrap();
  let v3_op_only = TrustStoreUpdate::sign_deterministic(root3.secret_key(), 3, 5_000, op_only_store).unwrap();

  let mut only_rev_r1_store = TrustStore::new();
  only_rev_r1_store.insert_with_roles(root1.public_key().clone(), KeyRoles::ROOT).unwrap();
  let v3_only_rev_r1 = TrustStoreUpdate::sign_rotation_deterministic(root3.secret_key(), root1.secret_key(), 3, 5_000, only_rev_r1_store).unwrap();

  for v3_bad in [v3_exp_root, v3_future_root, v3_op_only, v3_only_rev_r1] {
    let chain = [v1.clone(), v2.clone(), v3_bad];
    assert_eq!(store.verify_signed_update_chain_at(&chain, 1_000), Err(IntegrityError::TrustStoreRootLockout { version: 3 }));
    assert_eq!(store.apply_signed_update_chain_at(&chain, 1_000), Err(IntegrityError::TrustStoreRootLockout { version: 3 }));
    assert_eq!(store, snapshot);
  }

  // (e) Revoked key reuse in a later hop (both as primary signer and as counter-signer).
  let mut r3_store = TrustStore::new();
  r3_store.insert_with_roles(root3.public_key().clone(), KeyRoles::ROOT).unwrap();
  let v2_revoked_primary = TrustStoreUpdate::sign_rotation_deterministic(root1.secret_key(), root3.secret_key(), 2, 5_000, r3_store.clone()).unwrap();
  assert_eq!(store.apply_signed_update_chain_at(&[v1.clone(), v2_revoked_primary], 1_000), Err(IntegrityError::RevokedKey(r1_id)));
  assert_eq!(store, snapshot);

  let mut r3_plus_r1_store = r3_store.clone();
  r3_plus_r1_store.insert_with_roles(root1.public_key().clone(), KeyRoles::ROOT).unwrap();
  let v2_revoked_cosig = TrustStoreUpdate::sign_rotation_deterministic(root2.secret_key(), root1.secret_key(), 2, 5_000, r3_plus_r1_store).unwrap();
  assert_eq!(store.apply_signed_update_chain_at(&[v1.clone(), v2_revoked_cosig], 1_000), Err(IntegrityError::RevokedKey(r1_id)));
  assert_eq!(store, snapshot);

  // (f) Version skip and version rollback.
  assert_eq!(store.apply_signed_update_chain_at(std::slice::from_ref(&v2), 1_000), Err(IntegrityError::TrustStoreVersionSkip { current_version: 0, expected_version: 1, update_version: 2 }));
  assert_eq!(store, snapshot);

  assert_eq!(store.apply_signed_update_chain_at(&[v1.clone(), v1.clone()], 1_000), Err(IntegrityError::TrustStoreRollback { current_version: 1, update_version: 1 }));
  assert_eq!(store, snapshot);

  let v3_skip = TrustStoreUpdate::sign_rotation_deterministic(root2.secret_key(), root3.secret_key(), 3, 5_000, r3_store.clone()).unwrap();
  assert_eq!(store.apply_signed_update_chain_at(&[v1.clone(), v3_skip], 1_000), Err(IntegrityError::TrustStoreVersionSkip { current_version: 1, expected_version: 2, update_version: 3 }));
  assert_eq!(store, snapshot);

  // (g) Corrupted signature, missing counter-signature, and unauthorized non-ROOT key with not_before > 0.
  let mut v2_bad_sig = v2.clone();
  v2_bad_sig.signature = flip_sig(&v2_bad_sig.signature);
  assert_eq!(store.apply_signed_update_chain_at(&[v1.clone(), v2_bad_sig], 1_000), Err(IntegrityError::VerificationFailed));
  assert_eq!(store, snapshot);

  let v2_no_cosig = TrustStoreUpdate::sign_deterministic(root2.secret_key(), 2, 5_000, r3_store.clone()).unwrap();
  assert_eq!(store.apply_signed_update_chain_at(&[v1.clone(), v2_no_cosig], 1_000), Err(IntegrityError::TrustStoreMissingRootCounterSignature { version: 2, old_key_id: r2_id }));
  assert_eq!(store, snapshot);

  let v2_op_signer = TrustStoreUpdate::sign_rotation_deterministic(op1.secret_key(), root3.secret_key(), 2, 5_000, r3_store).unwrap();
  assert_eq!(store.apply_signed_update_chain_at(&[v1, v2_op_signer], 1_000), Err(IntegrityError::UnauthorizedRole { key_id: op1_id, required: KeyRoles::ROOT, actual: KeyRoles::OPERATIONAL }));
  assert_eq!(store, snapshot);
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_root_chain_enforces_key_validity_windows_on_initial_and_intermediate_keys() {
  let (root1, root2, root3) = (kp(25), kp(26), kp(27));
  let (r1_id, r2_id) = (root1.public_key().key_id(), root2.public_key().key_id());

  // 1. Expired initial root key cannot sign a chain (even if final root is valid at `now = 1_000`).
  let mut expired_init = TrustStore::new();
  expired_init.insert_with_window_and_roles(root1.public_key().clone(), Some(100), Some(999), KeyRoles::ROOT).unwrap();
  let exp_snap = expired_init.clone();
  let mut r3_valid_store = TrustStore::new();
  r3_valid_store.insert_with_window_and_roles(root3.public_key().clone(), Some(500), Some(5_000), KeyRoles::ROOT).unwrap();
  let v1_from_expired = TrustStoreUpdate::sign_rotation_deterministic(root1.secret_key(), root3.secret_key(), 1, 5_000, r3_valid_store.clone()).unwrap();
  assert_eq!(expired_init.verify_signed_update_chain_at(std::slice::from_ref(&v1_from_expired), 1_000), Err(IntegrityError::Expired { key_id: r1_id, expires_at: 999, now: 1_000 }));
  assert_eq!(expired_init.apply_signed_update_chain_at(&[v1_from_expired], 1_000), Err(IntegrityError::Expired { key_id: r1_id, expires_at: 999, now: 1_000 }));
  assert_eq!(expired_init, exp_snap);

  // 2. Future (not_before > now) initial root key cannot sign a chain.
  let mut future_init = TrustStore::new();
  future_init.insert_with_window_and_roles(root1.public_key().clone(), Some(1_001), Some(5_000), KeyRoles::ROOT).unwrap();
  let fut_snap = future_init.clone();
  let v1_from_future = TrustStoreUpdate::sign_rotation_deterministic(root1.secret_key(), root3.secret_key(), 1, 5_000, r3_valid_store.clone()).unwrap();
  assert_eq!(future_init.verify_signed_update_chain_at(std::slice::from_ref(&v1_from_future), 1_000), Err(IntegrityError::NotYetValid { key_id: r1_id, not_before: 1_001, now: 1_000 }));
  assert_eq!(future_init.apply_signed_update_chain_at(&[v1_from_future], 1_000), Err(IntegrityError::NotYetValid { key_id: r1_id, not_before: 1_001, now: 1_000 }));
  assert_eq!(future_init, fut_snap);

  // 3. Intermediate root key validity windows enforced for both counter-signers and primary signers.
  let mut valid_init = TrustStore::new();
  valid_init.insert_with_window_and_roles(root1.public_key().clone(), Some(100), Some(5_000), KeyRoles::ROOT).unwrap();
  let valid_snap = valid_init.clone();

  // 3a. Expired intermediate root2 as counter-signer alongside valid root1 -> Expired.
  let mut v1_with_exp_r2 = TrustStore::new();
  v1_with_exp_r2.insert_with_window_and_roles(root1.public_key().clone(), Some(100), Some(5_000), KeyRoles::ROOT).unwrap();
  v1_with_exp_r2.insert_with_window_and_roles(root2.public_key().clone(), Some(100), Some(999), KeyRoles::ROOT).unwrap();
  let hop1_exp_cosig = TrustStoreUpdate::sign_rotation_deterministic(root1.secret_key(), root2.secret_key(), 1, 5_000, v1_with_exp_r2.clone()).unwrap();
  let hop2_from_r2 = TrustStoreUpdate::sign_rotation_deterministic(root2.secret_key(), root3.secret_key(), 2, 5_000, r3_valid_store.clone()).unwrap();
  assert_eq!(valid_init.apply_signed_update_chain_at(&[hop1_exp_cosig, hop2_from_r2.clone()], 1_000), Err(IntegrityError::Expired { key_id: r2_id, expires_at: 999, now: 1_000 }));
  assert_eq!(valid_init, valid_snap);

  // 3b. Expired intermediate root2 installed without counter-sig in hop 1, then signing hop 2 -> Expired.
  let hop1_install_exp_r2 = TrustStoreUpdate::sign_deterministic(root1.secret_key(), 1, 5_000, v1_with_exp_r2).unwrap();
  assert_eq!(valid_init.apply_signed_update_chain_at(&[hop1_install_exp_r2, hop2_from_r2.clone()], 1_000), Err(IntegrityError::Expired { key_id: r2_id, expires_at: 999, now: 1_000 }));
  assert_eq!(valid_init, valid_snap);

  // 3c. Future intermediate root2 as counter-signer alongside valid root1 -> NotYetValid.
  let mut v1_with_fut_r2 = TrustStore::new();
  v1_with_fut_r2.insert_with_window_and_roles(root1.public_key().clone(), Some(100), Some(5_000), KeyRoles::ROOT).unwrap();
  v1_with_fut_r2.insert_with_window_and_roles(root2.public_key().clone(), Some(1_001), Some(5_000), KeyRoles::ROOT).unwrap();
  let hop1_fut_cosig = TrustStoreUpdate::sign_rotation_deterministic(root1.secret_key(), root2.secret_key(), 1, 5_000, v1_with_fut_r2.clone()).unwrap();
  assert_eq!(valid_init.apply_signed_update_chain_at(&[hop1_fut_cosig, hop2_from_r2.clone()], 1_000), Err(IntegrityError::NotYetValid { key_id: r2_id, not_before: 1_001, now: 1_000 }));
  assert_eq!(valid_init, valid_snap);

  // 3d. Future intermediate root2 installed without counter-sig in hop 1, then signing hop 2 -> NotYetValid.
  let hop1_install_fut_r2 = TrustStoreUpdate::sign_deterministic(root1.secret_key(), 1, 5_000, v1_with_fut_r2).unwrap();
  assert_eq!(valid_init.apply_signed_update_chain_at(&[hop1_install_fut_r2, hop2_from_r2], 1_000), Err(IntegrityError::NotYetValid { key_id: r2_id, not_before: 1_001, now: 1_000 }));
  assert_eq!(valid_init, valid_snap);

  // 3e. Rotating solely into an expired or future intermediate root -> TrustStoreRootLockout on hop 1.
  let mut sole_exp_r2 = TrustStore::new();
  sole_exp_r2.insert_with_window_and_roles(root2.public_key().clone(), Some(100), Some(999), KeyRoles::ROOT).unwrap();
  let hop1_sole_exp = TrustStoreUpdate::sign_rotation_deterministic(root1.secret_key(), root2.secret_key(), 1, 5_000, sole_exp_r2).unwrap();
  let hop2_valid_r3 = TrustStoreUpdate::sign_rotation_deterministic(root2.secret_key(), root3.secret_key(), 2, 5_000, r3_valid_store).unwrap();
  assert_eq!(valid_init.apply_signed_update_chain_at(&[hop1_sole_exp, hop2_valid_r3], 1_000), Err(IntegrityError::TrustStoreRootLockout { version: 1 }));
  assert_eq!(valid_init, valid_snap);
}

#[cfg(feature = "c2sp")]
#[test]
fn c2sp_note_roundtrips_max_witness_cosignatures_and_rejects_excess_signature_lines() {
  let log_kp = kp(180);
  let witness_kp = kp(181);
  let origin = "cordis.example/log/c2sp-limit";

  let mut ledger = IntegrityLedger::new();
  ledger.append("entry-0", blake3_hash(b"payload-0")).unwrap();
  let mut cp = ledger.sign_checkpoint_for_origin_deterministic(log_kp.secret_key(), origin).unwrap();

  let max_cosigs = cordis_integrity::MAX_C2SP_WITNESS_COSIGNATURES;
  assert_eq!(max_cosigs, 64);
  for i in 0..max_cosigs {
    let cosig = WitnessCosignature::sign_deterministic(witness_kp.secret_key(), format!("witness-{i}.example/v1"), 2_000 + i as u64, &cp).unwrap();
    cp.add_cosignature(cosig).unwrap();
  }
  assert_eq!(cp.cosignatures().len(), max_cosigs);

  let extra_cosig = WitnessCosignature::sign_deterministic(witness_kp.secret_key(), "witness-extra.example/v1", 3_000, &cp).unwrap();
  assert_eq!(cp.add_cosignature(extra_cosig), Err(IntegrityError::LimitExceeded { kind: "C2SP witness cosignatures", limit: max_cosigs, actual: max_cosigs + 1 }));

  let note = cp.to_c2sp_note(origin).unwrap();
  let (_, sig_block) = note.split_once("\n\n").unwrap();
  let sig_lines: Vec<&str> = sig_block.trim_end_matches('\n').split('\n').collect();
  assert_eq!(sig_lines.len(), max_cosigs + 1);

  let parsed = LedgerCheckpoint::from_c2sp_note(&note).unwrap();
  assert_eq!(parsed.cosignatures().len(), max_cosigs);
  assert_eq!(parsed.cosignatures(), cp.cosignatures());

  let mut over_limit = note;
  over_limit.push_str("\u{2014} overflow.example/w AAAAAAAA\n");
  assert_eq!(LedgerCheckpoint::from_c2sp_note(&over_limit), Err(IntegrityError::LimitExceeded { kind: "C2SP signature lines", limit: max_cosigs + 1, actual: max_cosigs + 2 }));
}

#[cfg(feature = "pqc")]
#[test]
fn c2sp_vkey_roundtrip_validation_and_trust_store_helpers() {
  use base64::Engine as _;
  use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;

  // C2spKeyType conversions and role mapping
  assert_eq!(C2spKeyType::from_byte(0x81), Some(C2spKeyType::Checkpoint));
  assert_eq!(C2spKeyType::from_byte(0x84), Some(C2spKeyType::Witness));
  assert_eq!(C2spKeyType::from_byte(0x00), None);
  assert_eq!(C2spKeyType::from_byte(0x01), None);
  assert_eq!(C2spKeyType::from_byte(0x82), None);
  assert_eq!(C2spKeyType::from_byte(0xFF), None);
  assert_eq!(C2spKeyType::Checkpoint.role(), KeyRoles::CHECKPOINT);
  assert_eq!(C2spKeyType::Witness.role(), KeyRoles::WITNESS);

  let log_kp = kp(190);
  let witness_kp = kp(191);
  let other_kp = kp(192);
  let log_name = "cordis.example/log/v1";
  let witness_name = "witness.cordis.example/v1";

  // Round-trip Checkpoint and Witness vkeys
  let log_vkey = log_kp.public_key().to_c2sp_vkey(log_name, C2spKeyType::Checkpoint).unwrap();
  let (parsed_log_name, parsed_log_type, parsed_log_pk) = MlDsa65PublicKey::from_c2sp_vkey(&log_vkey).unwrap();
  assert_eq!(parsed_log_name, log_name);
  assert_eq!(parsed_log_type, C2spKeyType::Checkpoint);
  assert_eq!(parsed_log_pk, *log_kp.public_key());

  let witness_vkey = witness_kp.public_key().to_c2sp_vkey(witness_name, C2spKeyType::Witness).unwrap();
  let (parsed_w_name, parsed_w_type, parsed_w_pk) = MlDsa65PublicKey::from_c2sp_vkey(&witness_vkey).unwrap();
  assert_eq!(parsed_w_name, witness_name);
  assert_eq!(parsed_w_type, C2spKeyType::Witness);
  assert_eq!(parsed_w_pk, *witness_kp.public_key());

  // Exact max-length signer name (256 bytes) round-trips, 257 bytes fails
  let max_name = "a".repeat(256);
  let max_vkey = log_kp.public_key().to_c2sp_vkey(&max_name, C2spKeyType::Checkpoint).unwrap();
  assert_eq!(max_vkey.len(), 256 + 1 + 8 + 1 + 2604);
  let (rt_max_name, rt_max_type, rt_max_pk) = MlDsa65PublicKey::from_c2sp_vkey(&max_vkey).unwrap();
  assert_eq!(rt_max_name, max_name);
  assert_eq!(rt_max_type, C2spKeyType::Checkpoint);
  assert_eq!(rt_max_pk, *log_kp.public_key());

  let too_long_name = "a".repeat(257);
  assert!(matches!(log_kp.public_key().to_c2sp_vkey(&too_long_name, C2spKeyType::Checkpoint), Err(IntegrityError::LimitExceeded { .. })));

  // Reject inputs exceeding exact max byte length before base64 decoding
  let over_max = format!("{max_vkey}A");
  assert!(matches!(MlDsa65PublicKey::from_c2sp_vkey(&over_max), Err(IntegrityError::LimitExceeded { kind: "C2SP verifier key bytes", limit: 2870, actual: 2871 })));

  // Reject invalid signer names on format
  for bad_name in ["", "bad name", "bad+name", "bad\nname", "bad\tname"] {
    let err = log_kp.public_key().to_c2sp_vkey(bad_name, C2spKeyType::Checkpoint).unwrap_err();
    assert!(matches!(err, IntegrityError::Serialization(_)), "expected Serialization for {bad_name:?}, got: {err}");
  }

  let (v_name, rest) = log_vkey.split_once('+').unwrap();
  let (v_hex, v_b64) = rest.split_once('+').unwrap();
  assert_eq!(v_name, log_name);
  assert_eq!(v_hex.len(), 8);
  assert_eq!(v_b64.len(), 2604);

  // Reject malformed separator / structure cases
  assert!(matches!(MlDsa65PublicKey::from_c2sp_vkey("no-plus-separator"), Err(IntegrityError::InvalidKey(_))));
  assert!(matches!(MlDsa65PublicKey::from_c2sp_vkey("only-one+plus"), Err(IntegrityError::InvalidKey(_))));
  assert!(matches!(MlDsa65PublicKey::from_c2sp_vkey(&format!("+{v_hex}+{v_b64}")), Err(IntegrityError::Serialization(_))));

  // Reject uppercase hex key hash (ensure at least one alpha hex digit is uppercased)
  let upper_hex = if v_hex.bytes().any(|b| b.is_ascii_lowercase()) { v_hex.to_ascii_uppercase() } else { "DEADBEEF".to_owned() };
  let upper_vkey = format!("{v_name}+{upper_hex}+{v_b64}");
  assert!(matches!(MlDsa65PublicKey::from_c2sp_vkey(&upper_vkey), Err(IntegrityError::InvalidHex(_))));

  // Reject wrong hex hash length and non-hex chars
  assert!(matches!(MlDsa65PublicKey::from_c2sp_vkey(&format!("{v_name}+123456+{v_b64}")), Err(IntegrityError::InvalidHex(_))));
  assert!(matches!(MlDsa65PublicKey::from_c2sp_vkey(&format!("{v_name}+1234567890+{v_b64}")), Err(IntegrityError::InvalidHex(_))));
  assert!(matches!(MlDsa65PublicKey::from_c2sp_vkey(&format!("{v_name}+zzzzzzzz+{v_b64}")), Err(IntegrityError::InvalidHex(_))));

  // Reject extra '+' separators
  assert!(matches!(MlDsa65PublicKey::from_c2sp_vkey(&format!("a+b+{v_hex}+{v_b64}")), Err(IntegrityError::InvalidHex(_))));
  assert!(matches!(MlDsa65PublicKey::from_c2sp_vkey(&format!("{v_name}+{v_hex}++{v_b64}")), Err(IntegrityError::InvalidKey(_))));
  assert!(matches!(MlDsa65PublicKey::from_c2sp_vkey(&format!("{v_name}+{v_hex}+{v_b64}+extra")), Err(IntegrityError::InvalidKey(_))));

  // Reject trailing base64 bytes, padded/truncated base64, and invalid base64
  assert!(matches!(MlDsa65PublicKey::from_c2sp_vkey(&format!("{log_vkey}AAAA")), Err(IntegrityError::InvalidKey(_))));
  let mut padded_b64 = v_b64[..2602].to_owned();
  padded_b64.push_str("==");
  assert!(matches!(MlDsa65PublicKey::from_c2sp_vkey(&format!("{v_name}+{v_hex}+{padded_b64}")), Err(IntegrityError::InvalidKey(_))));
  let bad_b64 = format!("!{}", &v_b64[1..]);
  assert!(matches!(MlDsa65PublicKey::from_c2sp_vkey(&format!("{v_name}+{v_hex}+{bad_b64}")), Err(IntegrityError::InvalidKey(_))));

  // Reject unknown type byte
  let mut bad_type_raw = vec![0x82u8];
  bad_type_raw.extend_from_slice(log_kp.public_key().as_bytes());
  let bad_type_b64 = BASE64_STANDARD.encode(&bad_type_raw);
  assert!(matches!(MlDsa65PublicKey::from_c2sp_vkey(&format!("{v_name}+{v_hex}+{bad_type_b64}")), Err(IntegrityError::InvalidKey(_))));

  // Reject mismatched 4-byte key_id prefix
  let wrong_hex = encode_hex_lower(&other_kp.public_key().key_id().as_bytes()[..4]);
  assert_ne!(wrong_hex, v_hex);
  assert!(matches!(MlDsa65PublicKey::from_c2sp_vkey(&format!("{v_name}+{wrong_hex}+{v_b64}")), Err(IntegrityError::InvalidKey(_))));

  // TrustStore insert_c2sp_vkey, insert_c2sp_vkey_with_window, export_c2sp_vkey
  let mut store = TrustStore::new();
  let log_id = store.insert_c2sp_vkey(&log_vkey).unwrap();
  assert_eq!(log_id, log_kp.public_key().key_id());
  assert_eq!(store.roles(&log_id), Some(KeyRoles::CHECKPOINT));
  assert_eq!(store.signer_name(&log_id), Some(log_name));
  assert_eq!(store.export_c2sp_vkey(&log_id, C2spKeyType::Checkpoint).unwrap(), log_vkey);
  // Wrong role on export returns InvalidKey
  assert!(matches!(store.export_c2sp_vkey(&log_id, C2spKeyType::Witness), Err(IntegrityError::InvalidKey(_))));

  let witness_id = store.insert_c2sp_vkey_with_window(&witness_vkey, Some(1_000), Some(2_000)).unwrap();
  assert_eq!(witness_id, witness_kp.public_key().key_id());
  assert_eq!(store.roles(&witness_id), Some(KeyRoles::WITNESS));
  assert_eq!(store.signer_name(&witness_id), Some(witness_name));
  assert_eq!(store.validity_window(&witness_id), Some((Some(1_000), Some(2_000))));
  assert!(matches!(store.resolve_key_for_role_at(&witness_id, KeyRoles::WITNESS, 999), Err(IntegrityError::NotYetValid { .. })));
  assert!(store.resolve_key_for_role_at(&witness_id, KeyRoles::WITNESS, 1_500).is_ok());
  assert!(matches!(store.resolve_key_for_role_at(&witness_id, KeyRoles::WITNESS, 2_001), Err(IntegrityError::Expired { .. })));
  assert_eq!(store.export_c2sp_vkey(&witness_id, C2spKeyType::Witness).unwrap(), witness_vkey);
  assert!(matches!(store.export_c2sp_vkey(&witness_id, C2spKeyType::Checkpoint), Err(IntegrityError::InvalidKey(_))));

  // Missing bound signer name on export returns InvalidKey
  let unnamed_id = store.insert_with_roles(other_kp.public_key().clone(), KeyRoles::CHECKPOINT).unwrap();
  assert!(matches!(store.export_c2sp_vkey(&unnamed_id, C2spKeyType::Checkpoint), Err(IntegrityError::InvalidKey(_))));

  // Revoked-key rejection on import and export
  assert!(store.revoke(log_id));
  assert!(matches!(store.export_c2sp_vkey(&log_id, C2spKeyType::Checkpoint), Err(IntegrityError::RevokedKey(id)) if id == log_id));
  assert!(matches!(store.insert_c2sp_vkey(&log_vkey), Err(IntegrityError::InvalidKey(_))));
  assert!(matches!(store.insert_c2sp_vkey_with_window(&log_vkey, Some(100), Some(200)), Err(IntegrityError::InvalidKey(_))));

  // Untrusted key export returns UntrustedKey
  let unknown_id = kp(193).public_key().key_id();
  assert!(matches!(store.export_c2sp_vkey(&unknown_id, C2spKeyType::Checkpoint), Err(IntegrityError::UntrustedKey(id)) if id == unknown_id));
}

#[cfg(all(feature = "ledger", feature = "pqc"))]
#[test]
fn trust_store_bound_signer_name_enforced_across_checkpoint_verification_paths() {
  let k_a = kp(194);
  let k_b = kp(195);
  let k_custom = kp(196);
  let k_unbound = kp(197);
  let k_expired = kp(198);
  let k_revoked = kp(199);
  let k_witness_only = kp(200);

  let origin_a = "cordis.example/prod/log-a";
  let origin_b = "cordis.example/prod/log-b";
  let custom_signer = "cordis.example/prod/custom-signer";
  let now = 1_700_050_000u64;

  let mut store = TrustStore::new();
  store.insert_c2sp_vkey(&k_a.public_key().to_c2sp_vkey(origin_a, C2spKeyType::Checkpoint).unwrap()).unwrap();
  store.insert_c2sp_vkey(&k_b.public_key().to_c2sp_vkey(origin_b, C2spKeyType::Checkpoint).unwrap()).unwrap();
  store.insert_with_window_roles_and_signer_name(k_custom.public_key().clone(), None, None, KeyRoles::CHECKPOINT, custom_signer).unwrap();
  store.insert_with_roles(k_unbound.public_key().clone(), KeyRoles::CHECKPOINT).unwrap();
  store.insert_with_window_roles_and_signer_name(k_expired.public_key().clone(), Some(now - 200), Some(now - 100), KeyRoles::CHECKPOINT, origin_b).unwrap();
  let revoked_id = store.insert_c2sp_vkey(&k_revoked.public_key().to_c2sp_vkey(origin_b, C2spKeyType::Checkpoint).unwrap()).unwrap();
  store.revoke(revoked_id);
  store.insert_c2sp_vkey(&k_witness_only.public_key().to_c2sp_vkey(origin_b, C2spKeyType::Witness).unwrap()).unwrap();

  let mut ledger = IntegrityLedger::new();
  for i in 0..3u64 {
    ledger.append(format!("early-{i}"), blake3_hash(&i.to_le_bytes())).unwrap();
  }
  let cp_a_early = ledger.sign_checkpoint_for_origin_deterministic(k_a.secret_key(), origin_a).unwrap();

  for i in 3..6u64 {
    ledger.append(format!("late-{i}"), blake3_hash(&i.to_le_bytes())).unwrap();
  }
  let cp_a_late = ledger.sign_checkpoint_for_origin_deterministic(k_a.secret_key(), origin_a).unwrap();

  // Cross-origin forgery: k_b (bound to origin_b) signs a checkpoint for origin_a
  let cp_forged = ledger.sign_checkpoint_for_origin_deterministic(k_b.secret_key(), origin_a).unwrap();
  let mut forged_postcard = LedgerCheckpoint::from_postcard(&cp_forged.to_postcard().unwrap()).unwrap();

  let pol_a = VerifyPolicy::with_trust_store(&store).with_origin(origin_a).at(now);

  // Valid bound key for origin_a succeeds across all paths
  cp_a_late.verify(&pol_a).unwrap();
  ledger.verify_checkpoint(&cp_a_late, &pol_a).unwrap();
  ledger.verify_extends_checkpoint(&cp_a_early, &pol_a).unwrap();
  ledger.verify_checkpoint_continuity(&cp_a_early, &cp_a_late, &pol_a).unwrap();

  // Mismatched bound signer rejected across postcard and IntegrityLedger verification paths
  assert_eq!(forged_postcard.verify(&pol_a), Err(IntegrityError::VerificationFailed));
  assert_eq!(forged_postcard.verify_and_normalize(&pol_a), Err(IntegrityError::VerificationFailed));
  assert_eq!(forged_postcard.verify_with_witness_timestamps(&pol_a), Err(IntegrityError::VerificationFailed));
  assert_eq!(ledger.verify_checkpoint(&forged_postcard, &pol_a), Err(IntegrityError::VerificationFailed));
  assert_eq!(ledger.verify_extends_checkpoint(&forged_postcard, &pol_a), Err(IntegrityError::VerificationFailed));
  assert_eq!(ledger.verify_checkpoint_continuity(&cp_a_early, &forged_postcard, &pol_a), Err(IntegrityError::VerificationFailed));
  assert_eq!(ledger.verify_checkpoint_continuity(&forged_postcard, &cp_a_late, &pol_a), Err(IntegrityError::VerificationFailed));

  #[cfg(feature = "c2sp")]
  {
    LedgerCheckpoint::from_c2sp_note_verified(&cp_a_late.to_c2sp_note(origin_a).unwrap(), &pol_a).unwrap();
    let forged_note = cp_forged.to_c2sp_note(origin_a).unwrap();
    let mut forged_note_cp = LedgerCheckpoint::from_c2sp_note(&forged_note).unwrap();
    assert_eq!(LedgerCheckpoint::from_c2sp_note_verified(&forged_note, &pol_a), Err(IntegrityError::VerificationFailed));
    assert_eq!(forged_note_cp.verify(&pol_a), Err(IntegrityError::VerificationFailed));
    assert_eq!(forged_note_cp.verify_and_normalize(&pol_a), Err(IntegrityError::VerificationFailed));
    assert_eq!(forged_note_cp.verify_with_witness_timestamps(&pol_a), Err(IntegrityError::VerificationFailed));
  }

  // Direct PublicKey pinning keeps its existing behavior (no TrustStore signer binding)
  let pinned_b = VerifyPolicy::with_public_key(k_b.public_key()).with_origin(origin_a);
  forged_postcard.verify(&pinned_b).unwrap();

  // Custom VerifyPolicy::with_signer_name override accepts matching bound key and rejects mismatched bound key
  let pol_custom = pol_a.with_signer_name(custom_signer);
  let cp_custom = ledger.sign_checkpoint_for_origin_deterministic(k_custom.secret_key(), origin_a).unwrap();
  let cp_custom_postcard = LedgerCheckpoint::from_postcard(&cp_custom.to_postcard().unwrap()).unwrap();
  cp_custom_postcard.verify(&pol_custom).unwrap();
  ledger.verify_checkpoint(&cp_custom_postcard, &pol_custom).unwrap();
  #[cfg(feature = "c2sp")]
  LedgerCheckpoint::from_c2sp_note_verified(&cp_custom.to_c2sp_note(custom_signer).unwrap(), &pol_custom).unwrap();
  assert_eq!(cp_custom_postcard.verify(&pol_a), Err(IntegrityError::VerificationFailed));
  assert_eq!(cp_a_late.verify(&pol_custom), Err(IntegrityError::VerificationFailed));

  // Unbound TrustStore key (signer_name == None) remains accepted for backward compatibility
  let cp_unbound = ledger.sign_checkpoint_for_origin_deterministic(k_unbound.secret_key(), origin_a).unwrap();
  let cp_unbound_postcard = LedgerCheckpoint::from_postcard(&cp_unbound.to_postcard().unwrap()).unwrap();
  cp_unbound_postcard.verify(&pol_a).unwrap();
  cp_unbound_postcard.verify(&pol_custom).unwrap();
  ledger.verify_checkpoint(&cp_unbound_postcard, &pol_a).unwrap();

  // Precedence: revoked, expired, and unauthorized-role errors still run before signer-name binding check
  let cp_revoked = ledger.sign_checkpoint_for_origin_deterministic(k_revoked.secret_key(), origin_a).unwrap();
  assert_eq!(cp_revoked.verify(&pol_a), Err(IntegrityError::RevokedKey(revoked_id)));
  let cp_expired = ledger.sign_checkpoint_for_origin_deterministic(k_expired.secret_key(), origin_a).unwrap();
  assert!(matches!(cp_expired.verify(&pol_a), Err(IntegrityError::Expired { .. })));
  let cp_wrong_role = ledger.sign_checkpoint_for_origin_deterministic(k_witness_only.secret_key(), origin_a).unwrap();
  assert!(matches!(cp_wrong_role.verify(&pol_a), Err(IntegrityError::UnauthorizedRole { .. })));
}

#[cfg(feature = "hash")]
#[test]
fn blake3_hex_serde_helpers_serialize_expected_json() {
  use cordis_integrity::{ser_blake3_hex, ser_blake3_hex_slice, ser_opt_blake3_hex};

  #[derive(serde::Serialize)]
  struct Sample {
    #[serde(serialize_with = "ser_blake3_hex")]
    single: Blake3Hash,
    #[serde(serialize_with = "ser_opt_blake3_hex")]
    some: Option<Blake3Hash>,
    #[serde(serialize_with = "ser_opt_blake3_hex")]
    none: Option<Blake3Hash>,
    #[serde(serialize_with = "ser_blake3_hex_slice")]
    list: Vec<Blake3Hash>,
  }

  let h1 = blake3_hash(b"alpha");
  let h2 = blake3_hash(b"beta");
  let sample = Sample { single: h1, some: Some(h2), none: None, list: vec![h1, h2] };
  let val = serde_json::to_value(&sample).unwrap();
  assert_eq!(val["single"], serde_json::Value::String(h1.to_hex()));
  assert_eq!(val["some"], serde_json::Value::String(h2.to_hex()));
  assert_eq!(val["none"], serde_json::Value::Null);
  assert_eq!(val["list"], serde_json::json!([h1.to_hex(), h2.to_hex()]));
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_path_delegations_exact_prefix_glob_terminating_and_traversal() {
  use cordis_integrity::PathDelegation;

  let (root_kp, pub_a, pub_b, internal_kp, cp_kp) = (kp(230), kp(231), kp(232), kp(233), kp(234));
  let mut store = TrustStore::new();
  store.insert_with_window_and_roles(root_kp.public_key().clone(), Some(100), Some(9_000), KeyRoles::ROOT).unwrap();
  let id_a = store.insert_with_window_and_roles(pub_a.public_key().clone(), Some(100), Some(9_000), KeyRoles::WASM_PLUGIN).unwrap();
  let id_b = store.insert_with_window_and_roles(pub_b.public_key().clone(), Some(100), Some(9_000), KeyRoles::WASM_PLUGIN).unwrap();
  let id_int = store.insert_with_window_and_roles(internal_kp.public_key().clone(), Some(100), Some(9_000), KeyRoles::WASM_PLUGIN).unwrap();
  let id_cp = store.insert_with_window_and_roles(cp_kp.public_key().clone(), Some(100), Some(9_000), KeyRoles::CHECKPOINT).unwrap();

  // Empty delegation table preserves existing unscoped behavior while rejecting malformed paths.
  assert!(store.delegations().is_empty());
  assert_eq!(store.resolve_key_for_role_and_path_at(&id_a, KeyRoles::WASM_PLUGIN, "anything/plugin.wasm", 500).unwrap(), pub_a.public_key());
  for bad_path in ["", "/", ".", "..", "../secret.wasm", "acme/../secret.wasm", "acme/foo\0bar.wasm", "acme/foo\nbar.wasm", "acme\\auth.wasm", &"a".repeat(PathDelegation::MAX_PATH_BYTES + 1)] {
    assert!(
      matches!(store.resolve_key_for_role_and_path_at(&id_a, KeyRoles::WASM_PLUGIN, bad_path, 500), Err(IntegrityError::PolicyViolation(_) | IntegrityError::LimitExceeded { .. })),
      "malformed path {bad_path:?} must be rejected"
    );
  }

  // Add ordered delegations: terminating core/*, exact + prefix + glob rules, and fallback wildcard **.
  store.add_delegation(PathDelegation::new("core", KeyRoles::WASM_PLUGIN, vec![id_int], vec!["core/*".into()], true).unwrap()).unwrap();
  store
    .add_delegation(
      PathDelegation::new("acme", KeyRoles::WASM_PLUGIN, vec![id_a], vec!["/acme/exact.wasm".into(), "acme/dir/".into(), "acme/v?/mod-*.wasm".into(), "utf8/café-?.wasm".into()], false).unwrap(),
    )
    .unwrap();
  store.add_delegation(PathDelegation::new("partner", KeyRoles::WASM_PLUGIN, vec![id_b], vec!["partner/*".into()], false).unwrap()).unwrap();
  store.add_delegation(PathDelegation::new("fallback", KeyRoles::WASM_PLUGIN, vec![id_a], vec!["**".into()], false).unwrap()).unwrap();
  assert_eq!(store.delegations_len(), 4);

  // Terminating rule: internal key passes core/router.wasm, pub_a is blocked despite trailing '*' fallback!
  assert_eq!(store.resolve_key_for_role_and_path_at(&id_int, KeyRoles::WASM_PLUGIN, "core/router.wasm", 500).unwrap(), internal_kp.public_key());
  assert_eq!(
    store.resolve_key_for_role_and_path_at(&id_a, KeyRoles::WASM_PLUGIN, "core/router.wasm", 500),
    Err(IntegrityError::UnauthorizedTargetPath { key_id: id_a, role: KeyRoles::WASM_PLUGIN, target_path: "core/router.wasm".into() })
  );

  // Exact, segment prefix, ? and * wildcards, UTF-8 single-char ?, and leading/redundant slash normalization.
  assert!(store.resolve_key_for_role_and_path_at(&id_a, KeyRoles::WASM_PLUGIN, "acme/exact.wasm", 500).is_ok());
  assert!(store.resolve_key_for_role_and_path_at(&id_a, KeyRoles::WASM_PLUGIN, "/acme//./exact.wasm", 500).is_ok());
  assert!(store.resolve_key_for_role_and_path_at(&id_a, KeyRoles::WASM_PLUGIN, "acme/dir/sub/p.wasm", 500).is_ok());
  assert!(store.resolve_key_for_role_and_path_at(&id_a, KeyRoles::WASM_PLUGIN, "acme/v2/mod-auth.wasm", 500).is_ok());
  assert!(store.resolve_key_for_role_and_path_at(&id_a, KeyRoles::WASM_PLUGIN, "utf8/café-α.wasm", 500).is_ok());
  assert!(store.resolve_key_for_role_and_path_at(&id_b, KeyRoles::WASM_PLUGIN, "partner/billing.wasm", 500).is_ok());

  // Non-matching publisher fails with UnauthorizedTargetPath on non-fallback paths; pub_a reaches '*' fallback for other/*.
  assert!(store.resolve_key_for_role_and_path_at(&id_a, KeyRoles::WASM_PLUGIN, "other/misc.wasm", 500).is_ok());
  assert_eq!(
    store.resolve_key_for_role_and_path_at(&id_b, KeyRoles::WASM_PLUGIN, "acme/exact.wasm", 500),
    Err(IntegrityError::UnauthorizedTargetPath { key_id: id_b, role: KeyRoles::WASM_PLUGIN, target_path: "acme/exact.wasm".into() })
  );

  // Remove fallback rule: now partner/billing.wasm rejects pub_a.
  assert!(store.remove_delegation("fallback").is_some());
  assert_eq!(
    store.resolve_key_for_role_and_path_at(&id_a, KeyRoles::WASM_PLUGIN, "partner/billing.wasm", 500),
    Err(IntegrityError::UnauthorizedTargetPath { key_id: id_a, role: KeyRoles::WASM_PLUGIN, target_path: "partner/billing.wasm".into() })
  );
  // Segment prefix 'acme/dir/' must not match 'acme/dir-other/x.wasm' or 'acme/dir'.
  assert!(matches!(store.resolve_key_for_role_and_path_at(&id_a, KeyRoles::WASM_PLUGIN, "acme/dir-other/x.wasm", 500), Err(IntegrityError::UnauthorizedTargetPath { .. })));
  assert!(matches!(store.resolve_key_for_role_and_path_at(&id_a, KeyRoles::WASM_PLUGIN, "acme/dir", 500), Err(IntegrityError::UnauthorizedTargetPath { .. })));
  // UTF-8 '?' must match exactly one scalar value, not two.
  assert!(matches!(store.resolve_key_for_role_and_path_at(&id_a, KeyRoles::WASM_PLUGIN, "utf8/café-αβ.wasm", 500), Err(IntegrityError::UnauthorizedTargetPath { .. })));

  // Unscoped roles (CHECKPOINT) are unaffected when delegations only govern WASM_PLUGIN.
  assert_eq!(store.resolve_key_for_role_and_path_at(&id_cp, KeyRoles::CHECKPOINT, "checkpoint/prod", 500).unwrap(), cp_kp.public_key());

  // Validity window, role mismatch, and revocation take precedence over path checks.
  assert!(matches!(store.resolve_key_for_role_and_path_at(&id_a, KeyRoles::WASM_PLUGIN, "acme/exact.wasm", 50), Err(IntegrityError::NotYetValid { .. })));
  assert!(matches!(store.resolve_key_for_role_and_path_at(&id_a, KeyRoles::WASM_PLUGIN, "acme/exact.wasm", 9_500), Err(IntegrityError::Expired { .. })));
  assert!(matches!(store.resolve_key_for_role_and_path_at(&id_cp, KeyRoles::WASM_PLUGIN, "acme/exact.wasm", 500), Err(IntegrityError::UnauthorizedRole { .. })));

  assert!(store.revoke(id_a));
  assert_eq!(store.resolve_key_for_role_and_path_at(&id_a, KeyRoles::WASM_PLUGIN, "acme/exact.wasm", 500), Err(IntegrityError::RevokedKey(id_a)));
  assert!(!store.delegations().iter().any(|d| d.authorizes_key(&id_a)), "revoke must prune revoked key ID from all delegations");
  assert_eq!(store.add_delegation(PathDelegation::new("rev-attempt", KeyRoles::WASM_PLUGIN, vec![id_a], vec!["x/*".into()], false).unwrap()), Err(IntegrityError::RevokedKey(id_a)));
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_path_delegation_single_star_does_not_cross_slash_and_double_star_matches_nested() {
  use cordis_integrity::PathDelegation;

  let kp_a = kp(245);
  let id_a = kp_a.public_key().key_id();

  // Single '*' is segment-scoped and must NOT cross '/' separators.
  let single_seg = PathDelegation::new("single-seg", KeyRoles::WASM_PLUGIN, vec![id_a], vec!["acme/*".into()], false).unwrap();
  assert!(single_seg.matches_path("acme/auth.wasm").unwrap());
  assert!(!single_seg.matches_path("acme/sub/auth.wasm").unwrap());
  assert!(!single_seg.matches_path("acme/a/b/auth.wasm").unwrap());

  let single_ext = PathDelegation::new("single-ext", KeyRoles::WASM_PLUGIN, vec![id_a], vec!["acme/*.wasm".into()], false).unwrap();
  assert!(single_ext.matches_path("acme/auth.wasm").unwrap());
  assert!(!single_ext.matches_path("acme/sub/auth.wasm").unwrap());

  let single_mid = PathDelegation::new("single-mid", KeyRoles::WASM_PLUGIN, vec![id_a], vec!["acme/*/mod.wasm".into()], false).unwrap();
  assert!(single_mid.matches_path("acme/v1/mod.wasm").unwrap());
  assert!(!single_mid.matches_path("acme/v1/v2/mod.wasm").unwrap());
  assert!(!single_mid.matches_path("acme/mod.wasm").unwrap());

  let root_star = PathDelegation::new("root-star", KeyRoles::WASM_PLUGIN, vec![id_a], vec!["*".into()], false).unwrap();
  assert!(root_star.matches_path("top.wasm").unwrap());
  assert!(!root_star.matches_path("dir/top.wasm").unwrap());

  // '?' matches a single non-'/' UTF-8 char and never crosses '/'.
  let q_seg = PathDelegation::new("q-seg", KeyRoles::WASM_PLUGIN, vec![id_a], vec!["acme/a?b.wasm".into()], false).unwrap();
  assert!(q_seg.matches_path("acme/axb.wasm").unwrap());
  assert!(q_seg.matches_path("acme/aαb.wasm").unwrap());
  assert!(!q_seg.matches_path("acme/a/b.wasm").unwrap());

  // '**' crosses '/' separators and '**/' matches zero or more intermediate segments.
  let any_all = PathDelegation::new("any-all", KeyRoles::WASM_PLUGIN, vec![id_a], vec!["**".into()], false).unwrap();
  assert!(any_all.matches_path("top.wasm").unwrap());
  assert!(any_all.matches_path("a/b/c.wasm").unwrap());

  let nested_under = PathDelegation::new("nested-under", KeyRoles::WASM_PLUGIN, vec![id_a], vec!["acme/**".into()], false).unwrap();
  assert!(nested_under.matches_path("acme/auth.wasm").unwrap());
  assert!(nested_under.matches_path("acme/sub/auth.wasm").unwrap());
  assert!(nested_under.matches_path("acme/a/b/c.wasm").unwrap());
  assert!(!nested_under.matches_path("acme").unwrap());
  assert!(!nested_under.matches_path("acme-other/auth.wasm").unwrap());

  let nested_mid = PathDelegation::new("nested-mid", KeyRoles::WASM_PLUGIN, vec![id_a], vec!["acme/**/mod.wasm".into()], false).unwrap();
  assert!(nested_mid.matches_path("acme/mod.wasm").unwrap());
  assert!(nested_mid.matches_path("acme/v1/mod.wasm").unwrap());
  assert!(nested_mid.matches_path("acme/v1/v2/mod.wasm").unwrap());
  assert!(!nested_mid.matches_path("acme/v1mod.wasm").unwrap());
  assert!(!nested_mid.matches_path("other/v1/mod.wasm").unwrap());

  let leading_dstar = PathDelegation::new("leading-dstar", KeyRoles::WASM_PLUGIN, vec![id_a], vec!["**/mod.wasm".into()], false).unwrap();
  assert!(leading_dstar.matches_path("mod.wasm").unwrap());
  assert!(leading_dstar.matches_path("a/mod.wasm").unwrap());
  assert!(leading_dstar.matches_path("a/b/mod.wasm").unwrap());
  assert!(!leading_dstar.matches_path("xmod.wasm").unwrap());

  // Wildcard directory prefix ('acme/v*/') matches nested descendants under matching directory segment.
  let dir_glob = PathDelegation::new("dir-glob", KeyRoles::WASM_PLUGIN, vec![id_a], vec!["acme/v*/".into()], false).unwrap();
  assert!(dir_glob.matches_path("acme/v1/mod.wasm").unwrap());
  assert!(dir_glob.matches_path("acme/v2/sub/mod.wasm").unwrap());
  assert!(!dir_glob.matches_path("acme/x1/mod.wasm").unwrap());
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_path_delegations_postcard_digest_signed_update_and_bounds() {
  use cordis_integrity::PathDelegation;

  let (root_kp, pub_a, pub_b) = (kp(235), kp(236), kp(237));
  let mut base = TrustStore::new();
  base.insert_with_window_and_roles(root_kp.public_key().clone(), Some(100), Some(9_000), KeyRoles::ROOT).unwrap();
  let id_a = base.insert_with_window_and_roles(pub_a.public_key().clone(), Some(100), Some(9_000), KeyRoles::WASM_PLUGIN).unwrap();
  let id_b = base.insert_with_window_and_roles(pub_b.public_key().clone(), Some(100), Some(9_000), KeyRoles::WASM_PLUGIN).unwrap();

  let d0 = base.digest(b"delegation-digest");

  let mut next = base.clone();
  next.add_delegation(PathDelegation::new("acme", KeyRoles::WASM_PLUGIN, vec![id_a], vec!["acme/*".into()], false).unwrap()).unwrap();
  let d1 = next.digest(b"delegation-digest");
  assert_ne!(d0, d1, "adding a delegation must change TrustStore::digest");

  // Mutating terminating flag, pattern, or key_ids each changes digest.
  let mut next_term = next.clone();
  next_term.add_delegation(PathDelegation::new("acme", KeyRoles::WASM_PLUGIN, vec![id_a], vec!["acme/*".into()], true).unwrap()).unwrap();
  assert_ne!(d1, next_term.digest(b"delegation-digest"));

  let mut next_pat = next.clone();
  next_pat.add_delegation(PathDelegation::new("acme", KeyRoles::WASM_PLUGIN, vec![id_a], vec!["acme/v1/*".into()], false).unwrap()).unwrap();
  assert_ne!(d1, next_pat.digest(b"delegation-digest"));

  let mut next_key = next.clone();
  next_key.add_delegation(PathDelegation::new("acme", KeyRoles::WASM_PLUGIN, vec![id_a, id_b], vec!["acme/*".into()], false).unwrap()).unwrap();
  assert_ne!(d1, next_key.digest(b"delegation-digest"));

  // Postcard & JSON round-trip preserves delegations identically.
  let wire = next_term.to_postcard().unwrap();
  let rt = TrustStore::from_postcard(&wire).unwrap();
  assert_eq!(rt, next_term);
  assert_eq!(rt.delegations(), next_term.delegations());
  let json = serde_json::to_string(&next_term).unwrap();
  assert_eq!(serde_json::from_str::<TrustStore>(&json).unwrap(), next_term);

  // SignedTrustStoreUpdate authenticates delegations and rejects tampered delegation bytes.
  let update = TrustStoreUpdate::sign_deterministic(root_kp.secret_key(), 1, 5_000, next_term.clone()).unwrap();
  let mut tampered = update.clone();
  tampered.body.store.clear_delegations();
  assert_eq!(base.verify_signed_update_at(&tampered, 500), Err(IntegrityError::VerificationFailed));

  let update_wire = update.to_postcard().unwrap();
  let update_rt = TrustStoreUpdate::from_postcard(&update_wire).unwrap();
  base.apply_signed_update_at(&update_rt, 500).unwrap();
  assert_eq!(base.delegations(), next_term.delegations());
  assert!(base.resolve_key_for_role_and_path_at(&id_a, KeyRoles::WASM_PLUGIN, "acme/auth.wasm", 500).is_ok());
  assert!(matches!(base.resolve_key_for_role_and_path_at(&id_b, KeyRoles::WASM_PLUGIN, "acme/auth.wasm", 500), Err(IntegrityError::UnauthorizedTargetPath { .. })));

  // try_extend_from merges non-conflicting delegations and rejects conflicting ones.
  let mut extra = TrustStore::new();
  extra.insert_with_window_and_roles(pub_b.public_key().clone(), Some(100), Some(9_000), KeyRoles::WASM_PLUGIN).unwrap();
  extra.add_delegation(PathDelegation::new("partner", KeyRoles::WASM_PLUGIN, vec![id_b], vec!["partner/*".into()], false).unwrap()).unwrap();
  base.try_extend_from(extra).unwrap();
  assert_eq!(base.delegations_len(), 2);
  assert!(base.resolve_key_for_role_and_path_at(&id_b, KeyRoles::WASM_PLUGIN, "partner/pay.wasm", 500).is_ok());

  let mut conflict = TrustStore::new();
  conflict.add_delegation(PathDelegation::new("partner", KeyRoles::WASM_PLUGIN, vec![id_a], vec!["partner/*".into()], false).unwrap()).unwrap();
  assert!(matches!(base.try_extend_from(conflict), Err(IntegrityError::PolicyViolation(_))));

  // Malformed wire delegations (duplicate name, unsorted key_ids, traversal pattern, >MAX_DELEGATIONS) fail closed.
  let keys = vec![root_kp.public_key().clone()];
  let empty_rev = Vec::<Blake3Hash>::new();
  let wins = vec![(None::<u64>, None::<u64>)];
  let roles = vec![KeyRoles::ROOT.bits()];
  let empty_names = Vec::<(Blake3Hash, String)>::new();
  let empty_prefixes = Vec::<String>::new();
  let dup_dels = vec![
    ("dup".to_owned(), KeyRoles::WASM_PLUGIN.bits(), vec![id_a], vec!["a/*".to_owned()], empty_prefixes.clone(), false),
    ("dup".to_owned(), KeyRoles::WASM_PLUGIN.bits(), vec![id_b], vec!["b/*".to_owned()], empty_prefixes.clone(), false),
  ];
  let dup_wire = encode_postcard(&(&keys, &empty_rev, &wins, 0u64, &roles, &empty_names, &dup_dels, 1u32)).unwrap();
  assert!(matches!(TrustStore::from_postcard(&dup_wire), Err(IntegrityError::Serialization(_))));

  let (hi, lo) = if id_a > id_b { (id_a, id_b) } else { (id_b, id_a) };
  let unsorted_keys_wire = encode_postcard(&(
    &keys,
    &empty_rev,
    &wins,
    0u64,
    &roles,
    &empty_names,
    vec![("u".to_owned(), KeyRoles::WASM_PLUGIN.bits(), vec![hi, lo], vec!["a/*".to_owned()], empty_prefixes.clone(), false)],
    1u32,
  ))
  .unwrap();
  assert!(matches!(TrustStore::from_postcard(&unsorted_keys_wire), Err(IntegrityError::Serialization(_))));

  let traversal_wire =
    encode_postcard(&(&keys, &empty_rev, &wins, 0u64, &roles, &empty_names, vec![("t".to_owned(), KeyRoles::WASM_PLUGIN.bits(), vec![id_a], vec!["../x".to_owned()], empty_prefixes, false)], 1u32))
      .unwrap();
  assert!(matches!(TrustStore::from_postcard(&traversal_wire), Err(IntegrityError::PolicyViolation(_))));

  let prefix = encode_postcard(&(&keys, &empty_rev, &wins, 0u64, &roles, &empty_names)).unwrap();
  let mut too_many_dels = prefix;
  too_many_dels.extend_from_slice(&encode_postcard(&((TrustStore::DEFAULT_MAX_TRUST_STORE_DELEGATIONS + 1) as u64)).unwrap());
  assert_eq!(
    TrustStore::from_postcard(&too_many_dels),
    Err(IntegrityError::LimitExceeded { kind: "trust store delegations", limit: TrustStore::DEFAULT_MAX_TRUST_STORE_DELEGATIONS, actual: TrustStore::DEFAULT_MAX_TRUST_STORE_DELEGATIONS + 1 })
  );
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_multi_role_path_delegations_enforce_per_role_bit_and_terminating() {
  use cordis_integrity::PathDelegation;

  let (op_a, op_b) = (kp(240), kp(241));
  let mut store = TrustStore::new();
  let id_a = store.insert_with_window_and_roles(op_a.public_key().clone(), Some(100), Some(9_000), KeyRoles::OPERATIONAL).unwrap();
  let id_b = store.insert_with_window_and_roles(op_b.public_key().clone(), Some(100), Some(9_000), KeyRoles::OPERATIONAL).unwrap();

  // 1. A single-role WASM_PLUGIN delegation must still block a multi-bit KeyRoles::OPERATIONAL lookup
  // when the key is not authorized for WASM_PLUGIN on that path.
  store.add_delegation(PathDelegation::new("wasm-acme", KeyRoles::WASM_PLUGIN, vec![id_a], vec!["acme/*".into()], false).unwrap()).unwrap();
  assert_eq!(store.resolve_key_for_role_and_path_at(&id_a, KeyRoles::OPERATIONAL, "acme/mod.wasm", 500).unwrap(), op_a.public_key());
  assert_eq!(
    store.resolve_key_for_role_and_path_at(&id_b, KeyRoles::OPERATIONAL, "acme/mod.wasm", 500),
    Err(IntegrityError::UnauthorizedTargetPath { key_id: id_b, role: KeyRoles::OPERATIONAL, target_path: "acme/mod.wasm".into() })
  );

  // 2. Separate per-role delegations must BOTH authorize the key for KeyRoles::OPERATIONAL.
  store.add_delegation(PathDelegation::new("cp-acme", KeyRoles::CHECKPOINT, vec![id_b], vec!["acme/*".into()], false).unwrap()).unwrap();
  assert!(matches!(store.resolve_key_for_role_and_path_at(&id_a, KeyRoles::OPERATIONAL, "acme/mod.wasm", 500), Err(IntegrityError::UnauthorizedTargetPath { .. })));
  assert!(matches!(store.resolve_key_for_role_and_path_at(&id_b, KeyRoles::OPERATIONAL, "acme/mod.wasm", 500), Err(IntegrityError::UnauthorizedTargetPath { .. })));

  // Authorizing id_a for CHECKPOINT as well satisfies both role bits via separate rules.
  store.add_delegation(PathDelegation::new("cp-acme-a", KeyRoles::CHECKPOINT, vec![id_a], vec!["acme/*".into()], false).unwrap()).unwrap();
  assert_eq!(store.resolve_key_for_role_and_path_at(&id_a, KeyRoles::OPERATIONAL, "acme/mod.wasm", 500).unwrap(), op_a.public_key());

  // 3. A single-role terminating rule overrides a later multi-role rule for that role bit.
  store.clear_delegations();
  store.add_delegation(PathDelegation::new("wasm-term", KeyRoles::WASM_PLUGIN, vec![id_a], vec!["core/*".into()], true).unwrap()).unwrap();
  store.add_delegation(PathDelegation::new("op-fallback", KeyRoles::OPERATIONAL, vec![id_b], vec!["core/*".into()], false).unwrap()).unwrap();
  assert_eq!(
    store.resolve_key_for_role_and_path_at(&id_b, KeyRoles::OPERATIONAL, "core/kernel.wasm", 500),
    Err(IntegrityError::UnauthorizedTargetPath { key_id: id_b, role: KeyRoles::OPERATIONAL, target_path: "core/kernel.wasm".into() })
  );
  // Single-role CHECKPOINT lookup is unaffected by the WASM_PLUGIN terminating rule and hits op-fallback.
  assert_eq!(store.resolve_key_for_role_and_path_at(&id_b, KeyRoles::CHECKPOINT, "core/kernel.wasm", 500).unwrap(), op_b.public_key());
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_path_delegation_rejects_root_role_via_api_and_postcard_wire() {
  use cordis_integrity::PathDelegation;

  let (root_kp, op_kp) = (kp(245), kp(246));
  let mut store = TrustStore::new();
  store.insert_with_window_and_roles(root_kp.public_key().clone(), Some(100), Some(9_000), KeyRoles::ROOT).unwrap();
  let id_op = store.insert_with_window_and_roles(op_kp.public_key().clone(), Some(100), Some(9_000), KeyRoles::OPERATIONAL).unwrap();

  for forbidden_roles in [KeyRoles::ROOT, KeyRoles::ROOT | KeyRoles::WASM_PLUGIN, KeyRoles::ALL] {
    assert!(matches!(PathDelegation::new("root-pat", forbidden_roles, vec![id_op], vec!["acme/*".into()], false), Err(IntegrityError::PolicyViolation(_))));
    assert!(matches!(PathDelegation::new_hash_prefixes("root-hash", forbidden_roles, vec![id_op], vec!["ab".into()], false), Err(IntegrityError::PolicyViolation(_))));
    let raw_struct =
      PathDelegation { name: "root-raw".to_owned(), roles: forbidden_roles, key_ids: vec![id_op], path_patterns: vec!["acme/*".to_owned()], path_hash_prefixes: Vec::new(), terminating: false };
    assert!(matches!(store.add_delegation(raw_struct), Err(IntegrityError::PolicyViolation(_))));
  }
  assert!(store.delegations().is_empty());

  // Postcard wire deserialization (PathDelegationSeed) must also reject ROOT delegations.
  let keys = vec![root_kp.public_key().clone()];
  let empty_rev = Vec::<Blake3Hash>::new();
  let wins = vec![(None::<u64>, None::<u64>)];
  let roles = vec![KeyRoles::ROOT.bits()];
  let empty_names = Vec::<(Blake3Hash, String)>::new();
  let empty_prefixes = Vec::<String>::new();
  for forbidden_bits in [KeyRoles::ROOT.bits(), (KeyRoles::ROOT | KeyRoles::WASM_PLUGIN).bits(), KeyRoles::ALL.bits()] {
    let wire = encode_postcard(&(
      &keys,
      &empty_rev,
      &wins,
      0u64,
      &roles,
      &empty_names,
      vec![("root-wire".to_owned(), forbidden_bits, vec![id_op], vec!["acme/*".to_owned()], empty_prefixes.clone(), false)],
      1u32,
    ))
    .unwrap();
    assert!(matches!(TrustStore::from_postcard(&wire), Err(IntegrityError::PolicyViolation(_))));
  }
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_path_delegation_trailing_slash_double_star_matches_top_level_unlike_single_star() {
  use cordis_integrity::PathDelegation;

  let id_a = kp(247).public_key().key_id();
  let double_star_slash = PathDelegation::new("dstar-slash", KeyRoles::WASM_PLUGIN, vec![id_a], vec!["**/".into()], false).unwrap();
  assert!(double_star_slash.matches_path("foo.wasm").unwrap());
  assert!(double_star_slash.matches_path("a/foo.wasm").unwrap());
  assert!(double_star_slash.matches_path("a/b/c/foo.wasm").unwrap());

  let single_star_slash = PathDelegation::new("star-slash", KeyRoles::WASM_PLUGIN, vec![id_a], vec!["*/".into()], false).unwrap();
  assert!(!single_star_slash.matches_path("foo.wasm").unwrap());
  assert!(single_star_slash.matches_path("a/foo.wasm").unwrap());
  assert!(single_star_slash.matches_path("a/b/foo.wasm").unwrap());

  let dir_slash = PathDelegation::new("dir-slash", KeyRoles::WASM_PLUGIN, vec![id_a], vec!["dir/".into()], false).unwrap();
  assert!(!dir_slash.matches_path("foo.wasm").unwrap());
  assert!(!dir_slash.matches_path("dir").unwrap());
  assert!(dir_slash.matches_path("dir/foo.wasm").unwrap());
  assert!(dir_slash.matches_path("dir/sub/foo.wasm").unwrap());

  let nested_dstar_slash = PathDelegation::new("nested-dstar-slash", KeyRoles::WASM_PLUGIN, vec![id_a], vec!["acme/**/".into()], false).unwrap();
  assert!(!nested_dstar_slash.matches_path("foo.wasm").unwrap());
  assert!(!nested_dstar_slash.matches_path("other/foo.wasm").unwrap());
  assert!(nested_dstar_slash.matches_path("acme/foo.wasm").unwrap());
  assert!(nested_dstar_slash.matches_path("acme/sub/foo.wasm").unwrap());
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_path_hash_prefixes_delegations_and_wire_codec() {
  use cordis_integrity::PathDelegation;

  let (root_kp, bin_kp, other_kp) = (kp(242), kp(243), kp(244));
  let mut store = TrustStore::new();
  store.insert_with_window_and_roles(root_kp.public_key().clone(), Some(100), Some(9_000), KeyRoles::ROOT).unwrap();
  let id_bin = store.insert_with_window_and_roles(bin_kp.public_key().clone(), Some(100), Some(9_000), KeyRoles::WASM_PLUGIN).unwrap();
  let id_other = store.insert_with_window_and_roles(other_kp.public_key().clone(), Some(100), Some(9_000), KeyRoles::WASM_PLUGIN).unwrap();

  let target_path = "packages/cordis-core/v1.wasm";
  let target_hex = blake3_hash(target_path.as_bytes()).to_hex();
  let p1 = target_hex[..1].to_string();
  let p2 = target_hex[..2].to_string();
  let non_matching_prefix = if target_hex.starts_with('0') { "ff".to_string() } else { "00".to_string() };

  // Uppercase hex is normalized to lowercase, sorted, and deduplicated by new_hash_prefixes.
  let del = PathDelegation::new_hash_prefixes("bin-a", KeyRoles::WASM_PLUGIN, vec![id_bin], vec![p2.to_ascii_uppercase(), non_matching_prefix.clone(), p2.clone()], true).unwrap();
  assert!(del.path_patterns.is_empty());
  assert_eq!(del.path_hash_prefixes.len(), 2);
  assert!(del.path_hash_prefixes.windows(2).all(|w| w[0] < w[1]));
  assert!(del.matches_path(target_path).unwrap());
  assert!(del.matches_path(&format!("/{target_path}")).unwrap());

  // Overlapping variable-length prefixes (e.g. "a" + "a0".."af" where shorter prefix must still match).
  let sibling_longer = format!("{p1}{}", if target_hex.as_bytes()[1] == b'0' { "1" } else { "0" });
  let overlap_del = PathDelegation::new_hash_prefixes("bin-overlap", KeyRoles::WASM_PLUGIN, vec![id_bin], vec![p1.clone(), sibling_longer], false).unwrap();
  assert!(overlap_del.matches_path(target_path).unwrap());

  // Validation errors: empty, non-hex, >64 chars, too many prefixes, and mutual exclusion.
  assert!(matches!(PathDelegation::new_hash_prefixes("e", KeyRoles::WASM_PLUGIN, vec![id_bin], vec![], false), Err(IntegrityError::PolicyViolation(_))));
  assert!(matches!(PathDelegation::new_hash_prefixes("e", KeyRoles::WASM_PLUGIN, vec![id_bin], vec!["".into()], false), Err(IntegrityError::PolicyViolation(_))));
  assert!(matches!(PathDelegation::new_hash_prefixes("e", KeyRoles::WASM_PLUGIN, vec![id_bin], vec!["0g".into()], false), Err(IntegrityError::PolicyViolation(_))));
  assert!(matches!(
    PathDelegation::new_hash_prefixes("e", KeyRoles::WASM_PLUGIN, vec![id_bin], vec!["a".repeat(PathDelegation::MAX_HASH_PREFIX_BYTES + 1)], false),
    Err(IntegrityError::LimitExceeded { .. })
  ));
  let too_many: Vec<String> = (0..=PathDelegation::MAX_HASH_PREFIXES).map(|i| format!("{i:04x}")).collect();
  assert!(matches!(PathDelegation::new_hash_prefixes("e", KeyRoles::WASM_PLUGIN, vec![id_bin], too_many, false), Err(IntegrityError::LimitExceeded { .. })));

  // Mutual exclusion: both path_patterns and path_hash_prefixes populated must be rejected.
  let mut both = del.clone();
  both.path_patterns.push("packages/*".into());
  assert!(matches!(store.add_delegation(both), Err(IntegrityError::PolicyViolation(_))));

  // Terminating hash-bin rule blocks fallback wildcard for unauthorized keys, allows authorized key.
  let d0 = store.digest(b"hash-bin-digest");
  store.add_delegation(del.clone()).unwrap();
  let d1 = store.digest(b"hash-bin-digest");
  assert_ne!(d0, d1, "adding hash-prefix delegation must change TrustStore::digest");
  store.add_delegation(PathDelegation::new("fallback", KeyRoles::WASM_PLUGIN, vec![id_other], vec!["**".into()], false).unwrap()).unwrap();

  assert_eq!(store.resolve_key_for_role_and_path_at(&id_bin, KeyRoles::WASM_PLUGIN, target_path, 500).unwrap(), bin_kp.public_key());
  assert_eq!(
    store.resolve_key_for_role_and_path_at(&id_other, KeyRoles::WASM_PLUGIN, target_path, 500),
    Err(IntegrityError::UnauthorizedTargetPath { key_id: id_other, role: KeyRoles::WASM_PLUGIN, target_path: target_path.into() })
  );

  // Find a path whose hash does not start with either prefix in `del`; it should fall through to `fallback`.
  let other_path = (0..1000u32).map(|i| format!("other/pkg-{i}.wasm")).find(|p| !del.matches_path(p).unwrap()).expect("must find non-matching target path");
  assert_eq!(store.resolve_key_for_role_and_path_at(&id_other, KeyRoles::WASM_PLUGIN, &other_path, 500).unwrap(), other_kp.public_key());

  // Canonical postcard round-trip preserves path_hash_prefixes identically.
  let wire = store.to_postcard().unwrap();
  let rt = TrustStore::from_postcard(&wire).unwrap();
  assert_eq!(rt, store);
  assert_eq!(rt.delegations()[0].path_hash_prefixes, del.path_hash_prefixes);

  // Non-canonical wire forms (uppercase hex, unsorted prefixes, both fields set) must fail closed.
  let keys = vec![root_kp.public_key().clone()];
  let empty_rev = Vec::<Blake3Hash>::new();
  let wins = vec![(None::<u64>, None::<u64>)];
  let roles = vec![KeyRoles::ROOT.bits()];
  let empty_names = Vec::<(Blake3Hash, String)>::new();
  let empty_pats = Vec::<String>::new();

  let upper_wire = encode_postcard(&(
    &keys,
    &empty_rev,
    &wins,
    0u64,
    &roles,
    &empty_names,
    vec![("u".to_owned(), KeyRoles::WASM_PLUGIN.bits(), vec![id_bin], empty_pats.clone(), vec!["AB".to_owned()], false)],
    1u32,
  ))
  .unwrap();
  assert!(matches!(TrustStore::from_postcard(&upper_wire), Err(IntegrityError::Serialization(_))));

  let unsorted_wire = encode_postcard(&(
    &keys,
    &empty_rev,
    &wins,
    0u64,
    &roles,
    &empty_names,
    vec![("s".to_owned(), KeyRoles::WASM_PLUGIN.bits(), vec![id_bin], empty_pats, vec!["ff".to_owned(), "00".to_owned()], false)],
    1u32,
  ))
  .unwrap();
  assert!(matches!(TrustStore::from_postcard(&unsorted_wire), Err(IntegrityError::Serialization(_))));

  let both_wire = encode_postcard(&(
    &keys,
    &empty_rev,
    &wins,
    0u64,
    &roles,
    &empty_names,
    vec![("b".to_owned(), KeyRoles::WASM_PLUGIN.bits(), vec![id_bin], vec!["a/*".to_owned()], vec!["00".to_owned()], false)],
    1u32,
  ))
  .unwrap();
  assert!(matches!(TrustStore::from_postcard(&both_wire), Err(IntegrityError::PolicyViolation(_))));
}

#[cfg(feature = "ledger")]
#[test]
fn rfc9162_consistency_proof_five_normative_rejection_cases() {
  let mut ledger = IntegrityLedger::new();
  let mut roots = vec![ledger.merkle_root()];
  for i in 0..16u64 {
    ledger.append(format!("rfc9162-{i}"), blake3_hash(&i.to_le_bytes())).unwrap();
    roots.push(ledger.merkle_root());
  }

  // 1. Empty old tree (old_size == 0): non-empty proof hashes or non-empty old/new root rejected.
  let empty_with_hash = MerkleConsistencyProof { old_size: 0, new_size: 8, hashes: vec![blake3_hash(b"extra")] };
  assert_eq!(verify_consistency(&empty_with_hash, &merkle_empty_root(), &roots[8]), Err(IntegrityError::VerificationFailed));
  let empty_bad_old = MerkleConsistencyProof { old_size: 0, new_size: 8, hashes: Vec::new() };
  assert!(matches!(verify_consistency(&empty_bad_old, &blake3_hash(b"not-empty-root"), &roots[8]), Err(IntegrityError::DigestMismatch { .. })));
  let zero_to_zero_bad_new = MerkleConsistencyProof { old_size: 0, new_size: 0, hashes: Vec::new() };
  assert!(matches!(verify_consistency(&zero_to_zero_bad_new, &merkle_empty_root(), &blake3_hash(b"not-empty-root")), Err(IntegrityError::DigestMismatch { .. })));

  // 2. Equal non-zero tree sizes (old_size == new_size): non-empty proof hashes or mismatched roots rejected.
  let eq_with_hash = MerkleConsistencyProof { old_size: 8, new_size: 8, hashes: vec![roots[8]] };
  assert_eq!(verify_consistency(&eq_with_hash, &roots[8], &roots[8]), Err(IntegrityError::VerificationFailed));
  let eq_mismatched = MerkleConsistencyProof { old_size: 8, new_size: 8, hashes: Vec::new() };
  assert!(matches!(verify_consistency(&eq_mismatched, &roots[8], &roots[7]), Err(IntegrityError::DigestMismatch { .. })));

  // 3. Truncated proof (empty or missing trailing hashes) for both non-power-of-two and power-of-two old_size.
  let p5 = ledger.merkle_consistency_proof(5).unwrap();
  assert!(verify_consistency(&p5, &roots[5], &roots[16]).is_ok());
  assert_eq!(verify_consistency(&MerkleConsistencyProof { old_size: 5, new_size: 16, hashes: Vec::new() }, &roots[5], &roots[16]), Err(IntegrityError::VerificationFailed));
  let mut p5_trunc = p5.clone();
  p5_trunc.hashes.pop();
  assert_eq!(verify_consistency(&p5_trunc, &roots[5], &roots[16]), Err(IntegrityError::VerificationFailed));
  assert_eq!(verify_consistency(&MerkleConsistencyProof { old_size: 4, new_size: 16, hashes: Vec::new() }, &roots[4], &roots[16]), Err(IntegrityError::VerificationFailed));

  // 4. Trailing extra hashes after reaching tree root and oversized (> 64) proof hashes.
  let mut p5_extra = p5.clone();
  p5_extra.hashes.push(blake3_hash(b"trailing"));
  assert_eq!(verify_consistency(&p5_extra, &roots[5], &roots[16]), Err(IntegrityError::VerificationFailed));
  let oversized = MerkleConsistencyProof { old_size: 5, new_size: 16, hashes: vec![blake3_hash(b"x"); 65] };
  assert_eq!(verify_consistency(&oversized, &roots[5], &roots[16]), Err(IntegrityError::VerificationFailed));

  // 5. Power-of-two vs non-power-of-two structural confusion (prepending old_root on power-of-two,
  // omitting first on non-power-of-two, and old_size > new_size).
  let p4 = ledger.merkle_consistency_proof(4).unwrap();
  assert!(verify_consistency(&p4, &roots[4], &roots[16]).is_ok());
  let mut p4_prepended = p4.clone();
  p4_prepended.hashes.insert(0, roots[4]);
  assert_eq!(verify_consistency(&p4_prepended, &roots[4], &roots[16]), Err(IntegrityError::VerificationFailed));
  let mut p5_missing_first = p5;
  p5_missing_first.hashes.remove(0);
  assert_eq!(verify_consistency(&p5_missing_first, &roots[5], &roots[16]), Err(IntegrityError::VerificationFailed));
  assert_eq!(
    verify_consistency(&MerkleConsistencyProof { old_size: 9, new_size: 8, hashes: Vec::new() }, &roots[9], &roots[8]),
    Err(IntegrityError::SequenceMismatch { index: 0, expected: 9, actual: 8 })
  );
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_fail_closed_delegations_remove_pruning_and_signed_envelope() {
  use cordis_integrity::{PathDelegation, SignedEnvelope};

  let (root_kp, plugin_kp, cp_kp, wit_kp) = (kp(245), kp(246), kp(247), kp(248));
  let mut store = TrustStore::new();
  store.insert_with_window_and_roles(root_kp.public_key().clone(), Some(100), Some(9_000), KeyRoles::ROOT).unwrap();
  let id_plugin = store.insert_with_window_and_roles(plugin_kp.public_key().clone(), Some(100), Some(9_000), KeyRoles::WASM_PLUGIN).unwrap();
  let id_cp = store.insert_with_window_and_roles(cp_kp.public_key().clone(), Some(100), Some(9_000), KeyRoles::CHECKPOINT).unwrap();
  let id_wit = store.insert_with_window_and_roles(wit_kp.public_key().clone(), Some(100), Some(9_000), KeyRoles::WITNESS).unwrap();

  // Without delegations, unscoped lookups succeed.
  assert_eq!(store.resolve_key_for_role_at(&id_plugin, KeyRoles::WASM_PLUGIN, 500).unwrap(), plugin_kp.public_key());
  assert_eq!(store.resolve_key_for_role_opt_path_at(&id_plugin, KeyRoles::WASM_PLUGIN, None, 500).unwrap(), plugin_kp.public_key());

  // Add delegation only for WASM_PLUGIN.
  store.add_delegation(PathDelegation::new("acme", KeyRoles::WASM_PLUGIN, vec![id_plugin], vec!["acme/*".into()], false).unwrap()).unwrap();

  // Fail-closed rejection when target_path is missing (resolve_key_for_role_at / None) or empty (Some("")).
  let expected_empty = IntegrityError::UnauthorizedTargetPath { key_id: id_plugin, role: KeyRoles::WASM_PLUGIN, target_path: String::new() };
  assert_eq!(store.resolve_key_for_role_at(&id_plugin, KeyRoles::WASM_PLUGIN, 500), Err(expected_empty.clone()));
  assert_eq!(store.resolve_key_for_role_opt_path_at(&id_plugin, KeyRoles::WASM_PLUGIN, None, 500), Err(expected_empty.clone()));
  assert_eq!(store.resolve_key_for_role_opt_path_at(&id_plugin, KeyRoles::WASM_PLUGIN, Some(""), 500), Err(expected_empty.clone()));
  assert_eq!(store.resolve_key_for_role_opt_path_at(&id_plugin, KeyRoles::WASM_PLUGIN, Some("acme/app.wasm"), 500).unwrap(), plugin_kp.public_key());
  assert_eq!(
    store.resolve_key_for_role_opt_path_at(&id_plugin, KeyRoles::WASM_PLUGIN, Some("other/app.wasm"), 500),
    Err(IntegrityError::UnauthorizedTargetPath { key_id: id_plugin, role: KeyRoles::WASM_PLUGIN, target_path: "other/app.wasm".into() })
  );

  // Undelegated roles (CHECKPOINT, WITNESS) still pass in O(1) without a target path.
  assert_eq!(store.resolve_key_for_role_at(&id_cp, KeyRoles::CHECKPOINT, 500).unwrap(), cp_kp.public_key());
  assert_eq!(store.resolve_key_for_role_at(&id_wit, KeyRoles::WITNESS, 500).unwrap(), wit_kp.public_key());
  assert_eq!(store.resolve_key_for_role_opt_path_at(&id_cp, KeyRoles::CHECKPOINT, None, 500).unwrap(), cp_kp.public_key());
  assert_eq!(store.resolve_key_for_role_opt_path_at(&id_wit, KeyRoles::WITNESS, None, 500).unwrap(), wit_kp.public_key());

  // SignedEnvelope::verify_with_trust_store_for_role_and_path_at enforces active delegations.
  let digest_fn = |ver: u16, kid: &Blake3Hash, body: &String| {
    let mut h = blake3::Hasher::new();
    h.update(&ver.to_le_bytes());
    h.update(kid.as_bytes());
    h.update(body.as_bytes());
    Blake3Hash::from_bytes(*h.finalize().as_bytes())
  };
  let env = SignedEnvelope::sign_deterministic(plugin_kp.secret_key(), 1, "payload".to_owned(), digest_fn, b"test:ctx").unwrap();
  assert_eq!(env.verify_with_trust_store_for_role_at(1, &store, KeyRoles::WASM_PLUGIN, 500, digest_fn, b"test:ctx", "env"), Err(expected_empty.clone()));
  assert_eq!(env.verify_with_trust_store_for_role_and_path_at(1, &store, KeyRoles::WASM_PLUGIN, None, 500, digest_fn, b"test:ctx", "env"), Err(expected_empty.clone()));
  assert_eq!(env.verify_with_trust_store_for_role_and_path_at(1, &store, KeyRoles::WASM_PLUGIN, Some(""), 500, digest_fn, b"test:ctx", "env"), Err(expected_empty.clone()));
  assert_eq!(
    env.verify_with_trust_store_for_role_and_path_at(1, &store, KeyRoles::WASM_PLUGIN, Some("other/app.wasm"), 500, digest_fn, b"test:ctx", "env"),
    Err(IntegrityError::UnauthorizedTargetPath { key_id: id_plugin, role: KeyRoles::WASM_PLUGIN, target_path: "other/app.wasm".into() })
  );
  assert_eq!(env.verify_with_trust_store_for_role_and_path_at(1, &store, KeyRoles::WASM_PLUGIN, Some("acme/app.wasm"), 500, digest_fn, b"test:ctx", "env").unwrap(), id_plugin);

  // Postcard round-trip, try_extend_from, and apply_signed_update_at all preserve delegated_roles_mask.
  let rt = TrustStore::from_postcard(&store.to_postcard().unwrap()).unwrap();
  assert_eq!(rt.resolve_key_for_role_at(&id_plugin, KeyRoles::WASM_PLUGIN, 500), Err(expected_empty.clone()));
  assert_eq!(rt.resolve_key_for_role_at(&id_cp, KeyRoles::CHECKPOINT, 500).unwrap(), cp_kp.public_key());

  let mut merged = TrustStore::new();
  merged.try_extend_from(store.clone()).unwrap();
  assert_eq!(merged.resolve_key_for_role_at(&id_plugin, KeyRoles::WASM_PLUGIN, 500), Err(expected_empty.clone()));

  let mut base_for_update = TrustStore::new();
  base_for_update.insert_with_window_and_roles(root_kp.public_key().clone(), Some(100), Some(9_000), KeyRoles::ROOT).unwrap();
  let update = TrustStoreUpdate::sign_deterministic(root_kp.secret_key(), 1, 5_000, store.clone()).unwrap();
  base_for_update.apply_signed_update_at(&update, 500).unwrap();
  assert_eq!(base_for_update.resolve_key_for_role_at(&id_plugin, KeyRoles::WASM_PLUGIN, 500), Err(expected_empty.clone()));

  // TrustStore::remove prunes the removed key ID from delegations so re-inserting it never restores stale path access.
  assert!(store.remove(&id_plugin).is_some());
  assert!(!store.delegations().iter().any(|d| d.authorizes_key(&id_plugin)));
  store.insert_with_window_and_roles(plugin_kp.public_key().clone(), Some(100), Some(9_000), KeyRoles::WASM_PLUGIN).unwrap();
  assert_eq!(
    store.resolve_key_for_role_and_path_at(&id_plugin, KeyRoles::WASM_PLUGIN, "acme/app.wasm", 500),
    Err(IntegrityError::UnauthorizedTargetPath { key_id: id_plugin, role: KeyRoles::WASM_PLUGIN, target_path: "acme/app.wasm".into() })
  );
  assert_eq!(store.resolve_key_for_role_at(&id_plugin, KeyRoles::WASM_PLUGIN, 500), Err(expected_empty.clone()));

  // Removing or clearing delegations clears the cached mask so unscoped lookups succeed again.
  assert!(store.remove_delegation("acme").is_some());
  assert_eq!(store.resolve_key_for_role_at(&id_plugin, KeyRoles::WASM_PLUGIN, 500).unwrap(), plugin_kp.public_key());

  store.add_delegation(PathDelegation::new("acme-2", KeyRoles::WASM_PLUGIN, vec![id_plugin], vec!["acme/*".into()], false).unwrap()).unwrap();
  assert_eq!(store.resolve_key_for_role_at(&id_plugin, KeyRoles::WASM_PLUGIN, 500), Err(expected_empty));
  store.clear_delegations();
  assert_eq!(store.resolve_key_for_role_at(&id_plugin, KeyRoles::WASM_PLUGIN, 500).unwrap(), plugin_kp.public_key());
}
