#![forbid(unsafe_code)]

#[cfg(feature = "ledger")]
use cordis_integrity::IntegrityError;
#[cfg(feature = "ledger")]
use cordis_integrity::codec::encode_postcard;
#[cfg(feature = "hash")]
use cordis_integrity::{Blake3Hash, Blake3HashFlavor, Blake3Hasher, blake3_hash};
#[cfg(feature = "ledger")]
use cordis_integrity::{IntegrityLedger, LedgerEntry, LedgerLimits};

#[cfg(feature = "ledger")]
fn reference_entry_hash(seq: u64, prev: &Blake3Hash, payload: &Blake3Hash, kind: &str) -> Blake3Hash {
  let mut h = Blake3Hasher::new();
  h.update(b"cordis:integrity:ledger:v1\0").update(&seq.to_le_bytes()).update(prev.as_bytes()).update(payload.as_bytes()).update_len_prefixed(kind.as_bytes());
  h.finalize()
}

#[cfg(feature = "ledger")]
fn deterministic_ascii_kind(len: usize) -> String {
  const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789-_";
  (0..len).map(|i| ALPHABET[(i * 7 + 3) % ALPHABET.len()] as char).collect()
}

#[cfg(feature = "ledger")]
#[test]
fn compute_entry_hash_boundary_lengths_64_65_and_256_257() {
  let payload = blake3_hash(b"boundary-payload");
  let boundary_lens = [0usize, 63, 64, 65, 255, 256, 257];

  for &len in &boundary_lens {
    let kind = deterministic_ascii_kind(len);
    let expected = reference_entry_hash(0, &Blake3Hash::ZERO, &payload, &kind);
    let (mut l1, mut l2) = (IntegrityLedger::new(), IntegrityLedger::new());
    let h1 = l1.append(&kind, payload).unwrap().entry_hash;
    assert_eq!(h1, expected);
    assert_eq!(h1, l2.append(&kind, payload).unwrap().entry_hash);

    if len > 0 {
      for flip_idx in [0usize, len - 1] {
        let mut flipped = kind.as_bytes().to_vec();
        flipped[flip_idx] = if flipped[flip_idx] == b'Z' { b'Y' } else { b'Z' };
        let flipped_kind = String::from_utf8(flipped).unwrap();
        let hf = IntegrityLedger::new().append(&flipped_kind, payload).unwrap().entry_hash;
        assert_ne!(hf, h1);
        assert_eq!(hf, reference_entry_hash(0, &Blake3Hash::ZERO, &payload, &flipped_kind));
      }
    }
  }

  for (lo, hi) in [(64usize, 65usize), (256usize, 257usize)] {
    let kind_lo = deterministic_ascii_kind(lo);
    let kind_hi = format!("{kind_lo}X");
    assert_eq!((kind_lo.len(), kind_hi.len()), (lo, hi));
    let h_lo = IntegrityLedger::new().append(&kind_lo, payload).unwrap().entry_hash;
    let h_hi = IntegrityLedger::new().append(&kind_hi, payload).unwrap().entry_hash;
    assert_ne!(h_lo, h_hi);
    assert_eq!(h_lo, reference_entry_hash(0, &Blake3Hash::ZERO, &payload, &kind_lo));
    assert_eq!(h_hi, reference_entry_hash(0, &Blake3Hash::ZERO, &payload, &kind_hi));
  }

  let mut chained = IntegrityLedger::new();
  for (i, &len) in boundary_lens.iter().enumerate() {
    let (kind, p, prev) = (deterministic_ascii_kind(len), blake3_hash(&(i as u64).to_le_bytes()), chained.head());
    assert_eq!(chained.append(&kind, p).unwrap().entry_hash, reference_entry_hash(i as u64, &prev, &p, &kind));
  }
  assert!(chained.verify().is_ok());
  let wire = chained.to_postcard().unwrap();
  assert_eq!(IntegrityLedger::from_postcard_verified(&wire).unwrap(), chained);

  for target_idx in [2usize, 3, 5, 6] {
    let (ev, anchor, peaks, mut entries): (u64, Blake3Hash, Vec<Blake3Hash>, Vec<LedgerEntry>) = cordis_integrity::codec::decode_postcard(&wire).unwrap();
    let mut kb = entries[target_idx].kind.as_bytes().to_vec();
    let last = kb.len() - 1;
    kb[last] = if kb[last] == b'Q' { b'R' } else { b'Q' };
    entries[target_idx].kind = String::from_utf8(kb).unwrap();
    let tampered = encode_postcard(&(ev, anchor, &peaks, &entries)).unwrap();
    assert!(matches!(IntegrityLedger::from_postcard_verified(&tampered), Err(IntegrityError::EntryHashMismatch { index, .. }) if index == target_idx));
  }
}

#[cfg(feature = "hash")]
fn assert_update_postcard_matches_reference<T: serde::Serialize + ?Sized>(value: &T, expected_wire_len: usize) {
  let wire = postcard::to_allocvec(value).unwrap();
  assert_eq!(wire.len(), expected_wire_len);
  let expected_ref = Blake3Hash::from_bytes(*blake3::hash(&wire).as_bytes());
  assert_eq!(expected_ref, blake3_hash(&wire));

  let (mut buffered, mut unbuffered) = (Blake3Hasher::new(), Blake3Hasher::new());
  buffered.update_postcard(value).unwrap();
  postcard::serialize_with_flavor(value, Blake3HashFlavor::new(&mut unbuffered)).unwrap();
  assert_eq!((buffered.finalize(), unbuffered.finalize()), (expected_ref, expected_ref));

  const DOMAIN: &[u8] = b"cordis:integrity:buffered-flavor-boundary:v1\0";
  let mut ref_dom = blake3::Hasher::new();
  ref_dom.update(DOMAIN).update(&wire);
  let mut buffered_dom = Blake3Hasher::new();
  buffered_dom.update(DOMAIN).update_postcard(value).unwrap();
  assert_eq!(buffered_dom.finalize(), Blake3Hash::from_bytes(*ref_dom.finalize().as_bytes()));
}

#[cfg(feature = "hash")]
fn repeating_alpha(len: usize, base: u8) -> String {
  (0..len).map(|i| (base + (i % 26) as u8) as char).collect()
}

#[cfg(feature = "hash")]
struct TupleBytes<const N: usize>([u8; N]);
#[cfg(feature = "hash")]
impl<const N: usize> serde::Serialize for TupleBytes<N> {
  fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
    use serde::ser::SerializeTuple as _;
    let mut tup = serializer.serialize_tuple(N)?;
    for b in &self.0 {
      tup.serialize_element(b)?;
    }
    tup.end()
  }
}
#[cfg(feature = "hash")]
fn mk_tuple<const N: usize>(mul: u8, add: u8) -> TupleBytes<N> {
  TupleBytes(std::array::from_fn(|i| (i as u8).wrapping_mul(mul).wrapping_add(add)))
}

#[cfg(feature = "hash")]
#[test]
fn buffered_blake3_flavor_boundary_lengths_63_64_65() {
  assert_update_postcard_matches_reference(&mk_tuple::<63>(3, 1), 63);
  assert_update_postcard_matches_reference(&mk_tuple::<64>(5, 2), 64);
  assert_update_postcard_matches_reference(&mk_tuple::<65>(7, 3), 65);
  assert_update_postcard_matches_reference(&mk_tuple::<127>(11, 4), 127);
  assert_update_postcard_matches_reference(&mk_tuple::<128>(13, 5), 128);
  assert_update_postcard_matches_reference(&mk_tuple::<129>(17, 6), 129);

  for str_len in [62usize, 63, 64] {
    assert_update_postcard_matches_reference(repeating_alpha(str_len, b'a').as_str(), str_len + 1);
  }
  let prefix40 = mk_tuple::<40>(1, 0x20);
  for (tail_len, wire_len) in [(22usize, 63usize), (23, 64), (24, 65)] {
    assert_update_postcard_matches_reference(&(&prefix40, repeating_alpha(tail_len, b'A').as_str()), wire_len);
  }
}

#[cfg(feature = "ledger")]
fn assert_append_postcard_matches_ref<T: serde::Serialize + ?Sized>(ledger: &mut IntegrityLedger, kind: &str, value: &T, expected_wire_len: usize) {
  let wire = encode_postcard(value).unwrap();
  assert_eq!(wire.len(), expected_wire_len);
  let entry = ledger.append_postcard(kind, &value).unwrap().clone();
  assert_eq!(entry.payload_hash, Blake3Hash::from_bytes(*blake3::hash(&wire).as_bytes()));
}

#[cfg(feature = "ledger")]
#[test]
fn ledger_append_postcard_matches_reference_at_63_64_65_bytes() {
  let mut ledger = IntegrityLedger::new();
  assert_append_postcard_matches_ref(&mut ledger, "b63", &mk_tuple::<63>(1, 0), 63);
  assert_append_postcard_matches_ref(&mut ledger, "b64", &mk_tuple::<64>(1, 1), 64);
  assert_append_postcard_matches_ref(&mut ledger, "b65", &mk_tuple::<65>(1, 2), 65);
  let wire = ledger.to_postcard().unwrap();
  assert_eq!(IntegrityLedger::from_postcard_verified(&wire).unwrap(), ledger);
}

#[cfg(feature = "ledger")]
#[test]
fn stack_postcard_hash_flavor_spill_boundaries_255_256_257() {
  let mut ledger = IntegrityLedger::new();
  assert_append_postcard_matches_ref(&mut ledger, "push-255", &mk_tuple::<255>(3, 1), 255);
  assert_append_postcard_matches_ref(&mut ledger, "push-256", &mk_tuple::<256>(5, 2), 256);
  assert_append_postcard_matches_ref(&mut ledger, "push-257", &mk_tuple::<257>(7, 3), 257);
  assert_append_postcard_matches_ref(&mut ledger, "push-511", &mk_tuple::<511>(11, 4), 511);
  assert_append_postcard_matches_ref(&mut ledger, "push-512", &mk_tuple::<512>(13, 5), 512);
  assert_append_postcard_matches_ref(&mut ledger, "push-513", &mk_tuple::<513>(17, 6), 513);

  for str_len in [253usize, 254, 255, 256] {
    assert_append_postcard_matches_ref(&mut ledger, &format!("str-{str_len}"), repeating_alpha(str_len, b'a').as_str(), str_len + 2);
  }
  let prefix200 = mk_tuple::<200>(1, 0x10);
  for (label, tail_len, wire_len) in [("mix-255", 54, 255), ("mix-256", 55, 256), ("mix-257", 56, 257), ("mix-direct-462", 260, 462)] {
    assert_append_postcard_matches_ref(&mut ledger, label, &(&prefix200, repeating_alpha(tail_len, b'A').as_str()), wire_len);
  }
  let wire = ledger.to_postcard().unwrap();
  assert_eq!(IntegrityLedger::from_postcard_verified(&wire).unwrap(), ledger);
}

#[cfg(feature = "ledger")]
#[test]
fn ledger_from_postcard_verified_with_limits_10_byte_varint_boundaries() {
  const U64_MAX_V: [u8; 10] = [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01];
  const U64_MAX_M1_V: [u8; 10] = [0xFE, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01];
  const NON_CANON_ZERO: [u8; 10] = [0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00];
  let bad_varints: &[&[u8]] = &[
    &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x02],
    &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02],
    &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01],
    &[0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x01],
  ];
  assert_eq!(encode_postcard(&u64::MAX).unwrap(), U64_MAX_V);
  assert_eq!(encode_postcard(&(u64::MAX - 1)).unwrap(), U64_MAX_M1_V);

  let limits = LedgerLimits { max_entries: 16, max_bytes: 4096, max_kind_bytes: 64 };
  let (evicted, anchor, payload_hash) = (u64::MAX - 1, blake3_hash(b"max-10-byte-anchor"), blake3_hash(b"max-10-byte-payload"));
  let entry_hash = reference_entry_hash(evicted, &anchor, &payload_hash, "k");
  let concat = |parts: &[&[u8]]| -> Vec<u8> { parts.iter().flat_map(|p| p.iter().copied()).collect() };
  let zero_ev = |tail: &[&[u8]]| -> Vec<u8> {
    let mut w = concat(&[&[0x00], Blake3Hash::ZERO.as_bytes(), &[0x00]]);
    for p in tail {
      w.extend_from_slice(p);
    }
    w
  };

  let valid_wire = concat(&[&U64_MAX_M1_V, anchor.as_bytes(), &[63], &[0u8; 63 * 32], &[0x01], &U64_MAX_M1_V, anchor.as_bytes(), payload_hash.as_bytes(), &[0x01, b'k'], entry_hash.as_bytes()]);
  let decoded = IntegrityLedger::from_postcard_verified_with_limits(&valid_wire, limits).unwrap();
  assert_eq!((decoded.evicted_count(), decoded.total_count(), decoded.len(), decoded.is_verified()), (u64::MAX - 1, u64::MAX, 1, true));

  let max_ev_empty = concat(&[&U64_MAX_V, anchor.as_bytes(), &[64], &[0u8; 64 * 32], &[0x00]]);
  assert_eq!(IntegrityLedger::from_postcard_verified_with_limits(&max_ev_empty, limits), Err(IntegrityError::SequenceMismatch { index: 0, expected: u64::MAX, actual: 0 }));
  assert!(matches!(IntegrityLedger::from_postcard_verified_with_limits(&zero_ev(&[&U64_MAX_V]), limits), Err(IntegrityError::LimitExceeded { .. } | IntegrityError::Serialization(_))));
  let max_seq = zero_ev(&[&[0x01], &U64_MAX_V, Blake3Hash::ZERO.as_bytes(), payload_hash.as_bytes(), &[0x01, b'k'], entry_hash.as_bytes()]);
  assert_eq!(IntegrityLedger::from_postcard_verified_with_limits(&max_seq, limits), Err(IntegrityError::SequenceMismatch { index: 0, expected: 0, actual: u64::MAX }));

  let seq0_k = reference_entry_hash(0, &Blake3Hash::ZERO, &payload_hash, "k");
  for &bad in bad_varints {
    for wire in [
      concat(&[bad, Blake3Hash::ZERO.as_bytes(), &[0x00, 0x00]]),
      zero_ev(&[bad, &[0u8; 32]]),
      zero_ev(&[&[0x01], bad, Blake3Hash::ZERO.as_bytes(), payload_hash.as_bytes(), &[0x01, b'k'], seq0_k.as_bytes()]),
      zero_ev(&[&[0x01, 0x00], Blake3Hash::ZERO.as_bytes(), payload_hash.as_bytes(), bad, b"kind-bytes", seq0_k.as_bytes()]),
    ] {
      assert!(matches!(IntegrityLedger::from_postcard_verified_with_limits(&wire, limits), Err(IntegrityError::Serialization(_))));
    }
  }

  let seq0_empty = reference_entry_hash(0, &Blake3Hash::ZERO, &payload_hash, "");
  for wire in [
    concat(&[&NON_CANON_ZERO, Blake3Hash::ZERO.as_bytes(), &[0x00, 0x00]]),
    zero_ev(&[&NON_CANON_ZERO]),
    zero_ev(&[&[0x01], &NON_CANON_ZERO, Blake3Hash::ZERO.as_bytes(), payload_hash.as_bytes(), &[0x01, b'k'], seq0_k.as_bytes()]),
    zero_ev(&[&[0x01, 0x00], Blake3Hash::ZERO.as_bytes(), payload_hash.as_bytes(), &NON_CANON_ZERO, seq0_empty.as_bytes()]),
  ] {
    assert!(matches!(IntegrityLedger::from_postcard_verified_with_limits(&wire, limits), Err(IntegrityError::Serialization(ref m)) if m.contains("non-canonical varint")));
  }
}

#[cfg(feature = "pqc")]
#[test]
fn mldsa65_fast_verify_boundaries_malformed_and_concurrency() {
  use cordis_integrity::{ML_DSA_65_SIGNATURE_LEN, MlDsa65Keypair, MlDsa65Signature};

  let (kp, other_kp) = (MlDsa65Keypair::from_seed(&[0x5Au8; 32]), MlDsa65Keypair::from_seed(&[0xA5u8; 32]));
  let pk = kp.public_key().clone();
  for clen in [0usize, 1, 23, 70, 71, 255] {
    let ctx: Vec<u8> = (0..clen).map(|i| (i as u8).wrapping_mul(13).wrapping_add(5)).collect();
    for mlen in [0usize, 1, 69, 70, 71, 135, 136, 137, 256, 4096, 16 * 1024] {
      let msg: Vec<u8> = (0..mlen).map(|i| (i as u8).wrapping_mul(7).wrapping_add(1)).collect();
      let sig = kp.secret_key().sign_deterministic(&msg, &ctx).unwrap();
      assert!(pk.verify(&msg, &sig, &ctx) && !other_kp.public_key().verify(&msg, &sig, &ctx));
    }
  }

  let (msg, ctx) = (b"cordis-integrity-mldsa65-tamper-payload", b"cordis:test:ctx");
  let sig = kp.secret_key().sign_deterministic(msg, ctx).unwrap();
  assert!(!pk.verify(msg, &sig, &[0x11u8; 256]));

  let assert_bad_sig = |mutate: fn(&mut [u8; ML_DSA_65_SIGNATURE_LEN])| {
    let mut bad = *sig.as_bytes();
    mutate(&mut bad);
    assert!(!pk.verify(msg, &MlDsa65Signature::from_bytes(bad), ctx));
  };
  for pos in [0usize, 47, 48 + 17, 48 + 640 + 17, 48 + 2 * 640 + 17, 48 + 3 * 640 + 17, 48 + 4 * 640 + 17] {
    let mut bad = *sig.as_bytes();
    bad[pos] ^= if pos < 48 { 0x01 } else { 0x80 };
    assert!(!pk.verify(msg, &MlDsa65Signature::from_bytes(bad), ctx));
  }
  assert_bad_sig(|b| {
    b[48] = 196;
    b[49] = 0;
    b[50] &= 0xF0;
  });
  const HO: usize = ML_DSA_65_SIGNATURE_LEN - 61;
  for mutate in [
    (|b| b[HO + 55] = 56) as fn(&mut [u8; ML_DSA_65_SIGNATURE_LEN]),
    |b| {
      b[HO + 55] = 2;
      b[HO + 56] = 1;
    },
    |b| {
      b[HO] = 10;
      b[HO + 1] = 10;
      b[HO + 2..HO + 55].fill(0);
      b[HO + 55..HO + 61].fill(2);
    },
    |b| {
      b[HO + 54] = 1;
      b[HO + 55..HO + 61].fill(0);
    },
  ] {
    assert_bad_sig(mutate);
  }

  let fresh_pk = cordis_integrity::MlDsa65PublicKey::try_from_slice(pk.as_bytes()).unwrap();
  let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
  let handles: Vec<_> = (0..4)
    .map(|_| {
      let (p, s, b) = (fresh_pk.clone(), sig.clone(), std::sync::Arc::clone(&barrier));
      std::thread::spawn(move || {
        b.wait();
        assert!(p.verify(msg, &s, ctx));
      })
    })
    .collect();
  for h in handles {
    h.join().unwrap();
  }
}

#[cfg(feature = "hash")]
#[test]
fn merkle_empty_root_matches_blake3_empty() {
  assert_eq!(cordis_integrity::merkle_empty_root(), blake3_hash(&[]));
}

#[cfg(all(feature = "ledger", feature = "pqc"))]
#[test]
fn checkpoint_signing_payload_with_merkle_root_boundaries() {
  use cordis_integrity::LedgerCheckpoint;
  let (head, root, key_id) = (blake3_hash(b"head"), blake3_hash(b"root"), blake3_hash(b"kid"));
  for len in [0usize, 1, 63, 64, 65, 255, 256, 257] {
    let origin = deterministic_ascii_kind(len);
    let actual = LedgerCheckpoint::signing_payload_with_merkle_root(1, &origin, 42, &head, &root, &key_id);
    let mut h = Blake3Hasher::new();
    h.update(b"cordis:integrity:ledger-checkpoint:v1\0")
      .update(&1u16.to_le_bytes())
      .update(&42u64.to_le_bytes())
      .update(head.as_bytes())
      .update(root.as_bytes())
      .update(key_id.as_bytes())
      .update_len_prefixed(origin.as_bytes());
    assert_eq!(actual, h.finalize());
  }
}

#[cfg(feature = "pqc")]
#[test]
fn pqc_public_key_wrapper_macro_parity() {
  use cordis_integrity::codec::{decode_postcard, encode_postcard};
  use cordis_integrity::{IntegrityError, ML_DSA_65_PUBLIC_KEY_LEN, ML_KEM_768_PUBLIC_KEY_LEN, MlDsa65Keypair, MlDsa65PublicKey, MlKem768Keypair, MlKem768PublicKey};

  let (dsa_a, dsa_b) = (MlDsa65Keypair::from_seed(&[0x11; 32]), MlDsa65Keypair::from_seed(&[0x22; 32]));
  let dsa_pk = dsa_a.public_key();
  assert_eq!((dsa_pk.to_bytes(), dsa_pk.key_id(), &dsa_pk.clone()), (*dsa_pk.as_bytes(), blake3_hash(dsa_pk.as_bytes()), dsa_pk));
  assert_eq!(format!("{dsa_pk:?}"), format!("MlDsa65PublicKey {{ key_id: {:?} }}", dsa_pk.key_id()));
  let dsa_parsed = MlDsa65PublicKey::try_from_slice(dsa_pk.as_bytes()).unwrap();
  assert!(dsa_parsed == *dsa_pk && dsa_parsed != *dsa_b.public_key());
  assert_eq!(decode_postcard::<MlDsa65PublicKey>(&encode_postcard(dsa_pk).unwrap()).unwrap(), *dsa_pk);
  assert_eq!(serde_json::from_str::<MlDsa65PublicKey>(&serde_json::to_string(dsa_pk).unwrap()).unwrap(), *dsa_pk);
  assert_eq!(MlDsa65PublicKey::try_from_slice(&[0u8; 8]), Err(IntegrityError::InvalidLength { kind: "ML-DSA-65 public key", expected: ML_DSA_65_PUBLIC_KEY_LEN, actual: 8 }));

  let sig = dsa_a.secret_key().sign_deterministic(b"wrapper-msg", b"wrapper-ctx").unwrap();
  let dsa_clone = dsa_parsed.clone();
  assert!(dsa_parsed.verify(b"wrapper-msg", &sig, b"wrapper-ctx"));
  assert!(dsa_parsed.verify_strict(b"wrapper-msg", &sig, b"wrapper-ctx").is_ok() && dsa_clone.verify_strict(b"wrapper-msg", &sig, b"wrapper-ctx").is_ok());
  assert!(!dsa_clone.verify(b"tampered", &sig, b"wrapper-ctx"));

  let (kem_a, kem_b) = (MlKem768Keypair::from_seed(&[0x33; 32], &[0x44; 32]), MlKem768Keypair::from_seed(&[0x55; 32], &[0x66; 32]));
  let kem_pk = kem_a.public_key();
  assert_eq!((kem_pk.to_bytes(), kem_pk.key_id(), &kem_pk.clone()), (*kem_pk.as_bytes(), blake3_hash(kem_pk.as_bytes()), kem_pk));
  assert_eq!(format!("{kem_pk:?}"), format!("MlKem768PublicKey {{ key_id: {:?} }}", kem_pk.key_id()));
  let kem_parsed = MlKem768PublicKey::try_from_slice(kem_pk.as_bytes()).unwrap();
  assert!(kem_parsed == *kem_pk && kem_parsed != *kem_b.public_key());
  assert_eq!(decode_postcard::<MlKem768PublicKey>(&encode_postcard(kem_pk).unwrap()).unwrap(), *kem_pk);
  assert_eq!(serde_json::from_str::<MlKem768PublicKey>(&serde_json::to_string(kem_pk).unwrap()).unwrap(), *kem_pk);
  assert_eq!(MlKem768PublicKey::try_from_slice(&[0u8; 8]), Err(IntegrityError::InvalidLength { kind: "ML-KEM-768 public key", expected: ML_KEM_768_PUBLIC_KEY_LEN, actual: 8 }));
  assert!(matches!(MlKem768PublicKey::try_from_slice(&[0xFFu8; ML_KEM_768_PUBLIC_KEY_LEN]), Err(IntegrityError::InvalidKey(_))));
}
