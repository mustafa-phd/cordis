#[cfg(feature = "hash")]
use cordis_integrity::*;

#[cfg(feature = "hash")]
#[test]
fn blake3_hash_and_hex_round_trip() {
  let digest = blake3_hash(b"cordis-integrity");
  assert_ne!(digest, Blake3Hash::ZERO);
  let hex = digest.to_hex();
  assert_eq!(hex.len(), 64);
  assert_eq!(Blake3Hash::from_hex(&hex).unwrap(), digest);

  let mut hasher = Blake3Hasher::new();
  hasher.update(b"cordis").update_len_prefixed(b"integrity");
  assert_ne!(hasher.finalize(), Blake3Hash::ZERO);

  assert!(matches!(Blake3Hash::from_hex("deadbeef"), Err(IntegrityError::InvalidHex(_))));
  assert!(matches!(Blake3Hash::try_from_slice(&[1, 2, 3]), Err(IntegrityError::InvalidLength { .. })));
}

#[cfg(feature = "pqc")]
#[test]
fn ml_dsa_65_deterministic_keygen_sign_verify_and_postcard() {
  let seed = [0x11u8; ML_DSA_65_SEED_LEN];
  let kp = MlDsa65Keypair::from_seed(&seed);
  let msg = b"cordis post-quantum ledger head";
  let ctx = b"cordis.v1";

  let sig = kp.secret_key().sign_deterministic(msg, ctx).unwrap();
  assert_eq!(sig.as_slice().len(), ML_DSA_65_SIGNATURE_LEN);
  assert!(kp.public_key().verify(msg, &sig, ctx));
  assert!(kp.public_key().verify_strict(msg, &sig, ctx).is_ok());

  // Determinism check
  let sig2 = kp.secret_key().sign_deterministic(msg, ctx).unwrap();
  assert_eq!(sig, sig2);

  // Postcard round-trip of public key and signature
  let pk_bytes = postcard::to_allocvec(kp.public_key()).unwrap();
  let pk_rt: MlDsa65PublicKey = postcard::from_bytes(&pk_bytes).unwrap();
  assert_eq!(&pk_rt, kp.public_key());
  assert_eq!(pk_rt.key_id(), kp.public_key().key_id());

  let sig_bytes = postcard::to_allocvec(&sig).unwrap();
  let sig_rt: MlDsa65Signature = postcard::from_bytes(&sig_bytes).unwrap();
  assert_eq!(sig_rt, sig);
  assert!(pk_rt.verify(msg, &sig_rt, ctx));

  // Secret key round-trip & public key derivation
  let sk_bytes = kp.secret_key().try_to_bytes().unwrap();
  let sk_rt = MlDsa65SecretKey::try_from_slice(&*sk_bytes).unwrap();
  assert_eq!(sk_rt.public_key(), *kp.public_key());

  // Reject tampered message, wrong context, wrong key, or tampered signature
  assert!(!pk_rt.verify(b"tampered message", &sig_rt, ctx));
  assert!(!pk_rt.verify(msg, &sig_rt, b"wrong.ctx"));

  let other_kp = MlDsa65Keypair::from_seed(&[0x22u8; ML_DSA_65_SEED_LEN]);
  assert!(!other_kp.public_key().verify(msg, &sig_rt, ctx));

  let mut bad_sig_bytes = *sig.as_bytes();
  bad_sig_bytes[0] ^= 0x01;
  let bad_sig = MlDsa65Signature::from_bytes(bad_sig_bytes);
  assert!(matches!(pk_rt.verify_strict(msg, &bad_sig, ctx), Err(IntegrityError::VerificationFailed)));

  // Reject context > 255 bytes
  let long_ctx = [0u8; 256];
  assert!(matches!(kp.secret_key().sign_deterministic(msg, &long_ctx), Err(IntegrityError::ContextTooLong { actual: 256 })));
}

#[cfg(all(feature = "pqc", not(target_arch = "wasm32")))]
#[test]
fn ml_dsa_65_os_rng_keygen_and_sign() {
  let kp = MlDsa65Keypair::generate().unwrap();
  let msg = b"native os-rng signed ledger checkpoint";
  let sig = kp.secret_key().sign(msg, b"cordis").unwrap();
  assert!(kp.public_key().verify(msg, &sig, b"cordis"));
}

#[cfg(feature = "ledger")]
#[test]
fn ledger_append_head_verify_and_postcard_round_trip() {
  let mut chain = IntegrityLedger::new();
  assert!(chain.is_empty());
  assert_eq!(chain.head(), Blake3Hash::ZERO);
  assert!(chain.verify().is_ok());

  let e0 = chain.append("init", blake3_hash(b"genesis")).clone();
  assert_eq!(e0.seq, 0);
  assert_eq!(e0.prev_hash, Blake3Hash::ZERO);
  assert_eq!(chain.head(), e0.entry_hash);

  let e1 = chain.append("update", blake3_hash(b"step-1")).clone();
  assert_eq!(e1.seq, 1);
  assert_eq!(e1.prev_hash, e0.entry_hash);
  assert_eq!(chain.head(), e1.entry_hash);

  let e2 = chain.append_postcard("commit", &vec![1u32, 2, 3]).unwrap().clone();
  assert_eq!(e2.seq, 2);
  assert_eq!(e2.prev_hash, e1.entry_hash);
  assert_eq!(chain.len(), 3);
  assert_eq!(chain.get(1), Some(&e1));
  assert!(chain.verify().is_ok());

  let wire = chain.to_postcard().unwrap();
  let restored = IntegrityLedger::from_postcard_verified(&wire).unwrap();
  assert_eq!(restored, chain);
  assert_eq!(restored.head(), e2.entry_hash);
}

#[cfg(feature = "ledger")]
#[test]
fn ledger_detects_tampering() {
  let mut chain = IntegrityLedger::new();
  chain.append("a", blake3_hash(b"payload-a"));
  chain.append("b", blake3_hash(b"payload-b"));
  chain.append("c", blake3_hash(b"payload-c"));

  // 1. Tamper payload_hash via serialized entries
  let mut entries: Vec<_> = chain.iter().cloned().collect();
  entries[1].payload_hash = blake3_hash(b"forged");
  let wire = postcard::to_allocvec(&(0u64, Blake3Hash::ZERO, &entries)).unwrap();
  assert!(matches!(IntegrityLedger::from_postcard_verified(&wire), Err(IntegrityError::EntryHashMismatch { index: 1, .. })));

  // 2. Tamper kind
  let mut entries: Vec<_> = chain.iter().cloned().collect();
  entries[0].kind = "evil".to_string();
  let wire = postcard::to_allocvec(&(0u64, Blake3Hash::ZERO, &entries)).unwrap();
  assert!(matches!(IntegrityLedger::from_postcard_verified(&wire), Err(IntegrityError::EntryHashMismatch { index: 0, .. })));

  // 3. Tamper sequence number
  let mut entries: Vec<_> = chain.iter().cloned().collect();
  entries[2].seq = 99;
  let wire = postcard::to_allocvec(&(0u64, Blake3Hash::ZERO, &entries)).unwrap();
  assert!(matches!(IntegrityLedger::from_postcard_verified(&wire), Err(IntegrityError::SequenceMismatch { index: 2, expected: 2, actual: 99 })));
}

#[cfg(all(feature = "ledger", feature = "pqc"))]
#[test]
fn ledger_checkpoint_sign_verify_roundtrip_and_attack_rejection() {
  let kp = MlDsa65Keypair::from_seed(&[0x33u8; ML_DSA_65_SEED_LEN]);
  let wrong_kp = MlDsa65Keypair::from_seed(&[0x44u8; ML_DSA_65_SEED_LEN]);

  // Empty ledger checkpoint works cleanly.
  let empty = IntegrityLedger::new();
  let empty_cp = empty.sign_checkpoint_deterministic(kp.secret_key()).expect("sign empty ledger checkpoint");
  assert_eq!(empty_cp.version, LEDGER_CHECKPOINT_VERSION);
  assert_eq!(empty_cp.entry_count, 0);
  assert_eq!(empty_cp.head_hash, Blake3Hash::ZERO);
  assert_eq!(empty_cp.key_id, kp.public_key().key_id());
  assert!(empty.verify_checkpoint(&empty_cp, kp.public_key()).is_ok());

  // Non-empty ledger checkpoint + strict postcard round-trip.
  let mut ledger = IntegrityLedger::new();
  ledger.append("wasm.load", blake3_hash(b"plugin-a"));
  ledger.append("config.reconcile", blake3_hash(b"rev-1"));
  ledger.append("backup.create", blake3_hash(b"snap-1"));

  let checkpoint = ledger.sign_checkpoint_deterministic(kp.secret_key()).expect("sign ledger checkpoint");
  let checkpoint_det_2 = ledger.sign_checkpoint_deterministic(kp.secret_key()).expect("deterministic checkpoint");
  assert_eq!(checkpoint, checkpoint_det_2);
  assert_eq!(checkpoint.entry_count, 3);
  assert_eq!(checkpoint.head_hash, ledger.head());

  let wire = checkpoint.to_postcard().expect("encode checkpoint");
  let decoded = LedgerCheckpoint::from_postcard(&wire).expect("decode checkpoint");
  assert_eq!(decoded, checkpoint);
  assert!(ledger.verify_checkpoint(&decoded, kp.public_key()).is_ok());
  assert!(decoded.verify_signature(kp.public_key()).is_ok());

  // 1. Forged ledger with recomputed valid BLAKE3 chain (same length, different head).
  let mut forged = IntegrityLedger::new();
  forged.append("wasm.load", blake3_hash(b"evil-plugin"));
  forged.append("config.reconcile", blake3_hash(b"rev-1"));
  forged.append("backup.create", blake3_hash(b"snap-1"));
  assert!(forged.verify().is_ok());
  assert!(matches!(forged.verify_checkpoint(&decoded, kp.public_key()), Err(IntegrityError::DigestMismatch { .. })));

  // 2. Truncated ledger (valid prefix hash chain, fewer entries).
  let mut truncated = IntegrityLedger::new();
  truncated.append("wasm.load", blake3_hash(b"plugin-a"));
  truncated.append("config.reconcile", blake3_hash(b"rev-1"));
  assert!(truncated.verify().is_ok());
  assert!(matches!(truncated.verify_checkpoint(&decoded, kp.public_key()), Err(IntegrityError::SequenceMismatch { index: 2, expected: 3, actual: 2 })));

  // 3. Wrong public key.
  assert!(matches!(ledger.verify_checkpoint(&decoded, wrong_kp.public_key()), Err(IntegrityError::VerificationFailed)));
  assert!(matches!(decoded.verify_signature(wrong_kp.public_key()), Err(IntegrityError::VerificationFailed)));

  // 4. Tampered signature bytes.
  let mut bad_sig_cp = decoded.clone();
  let mut sig_bytes = *bad_sig_cp.signature.as_bytes();
  sig_bytes[0] ^= 0x80;
  bad_sig_cp.signature = MlDsa65Signature::from_bytes(sig_bytes);
  assert!(matches!(ledger.verify_checkpoint(&bad_sig_cp, kp.public_key()), Err(IntegrityError::VerificationFailed)));
  assert!(matches!(bad_sig_cp.verify_signature(kp.public_key()), Err(IntegrityError::VerificationFailed)));

  // 5. Reject trailing postcard bytes.
  let mut with_trailing = wire.clone();
  with_trailing.push(0x00);
  assert!(matches!(
    LedgerCheckpoint::from_postcard(&with_trailing),
    Err(IntegrityError::Serialization(msg)) if msg.contains("trailing")
  ));

  // 6. Reject unsupported checkpoint version (both decode and verify).
  let mut future_cp = decoded.clone();
  future_cp.version = 4;
  let future_wire = future_cp.to_postcard().unwrap();
  assert!(matches!(
    LedgerCheckpoint::from_postcard(&future_wire),
    Err(IntegrityError::Serialization(msg)) if msg.contains("unsupported ledger checkpoint version")
  ));
  assert!(matches!(
    ledger.verify_checkpoint(&future_cp, kp.public_key()),
    Err(IntegrityError::Serialization(msg)) if msg.contains("unsupported ledger checkpoint version")
  ));
  assert!(matches!(
    future_cp.verify_signature(kp.public_key()),
    Err(IntegrityError::Serialization(msg)) if msg.contains("unsupported ledger checkpoint version")
  ));

  // 7. Sidecar path helper appends `.sig`.
  let sidecar = LedgerCheckpoint::sidecar_path_for(std::path::Path::new("/tmp/cordis.ledger.postcard"));
  assert_eq!(sidecar, std::path::PathBuf::from("/tmp/cordis.ledger.postcard.sig"));
}

#[cfg(all(feature = "ledger", feature = "pqc", not(target_arch = "wasm32")))]
#[test]
fn ledger_checkpoint_os_rng_sign_and_verify() {
  let kp = MlDsa65Keypair::generate().unwrap();
  let mut ledger = IntegrityLedger::new();
  ledger.append("boot", blake3_hash(b"native-checkpoint"));
  let cp = ledger.sign_checkpoint(kp.secret_key()).unwrap();
  assert!(ledger.verify_checkpoint(&cp, kp.public_key()).is_ok());
}

#[cfg(feature = "hash")]
#[test]
fn blake3_hash_equality_and_constant_time_eq_32_edge_cases() {
  let base = blake3_hash(b"cordis-constant-time-eq");
  let identical = Blake3Hash::from_bytes(*base.as_bytes());
  assert_eq!(base, identical);
  assert!(constant_time_eq_32(base.as_bytes(), identical.as_bytes()));
  assert!(cordis_integrity::constant_time_eq_32(base.as_bytes(), identical.as_bytes()));

  // Single-bit flip in the first byte.
  let mut first_bit_flipped = *base.as_bytes();
  first_bit_flipped[0] ^= 0x01;
  let first_hash = Blake3Hash::from_bytes(first_bit_flipped);
  assert_ne!(base, first_hash);
  assert!(!constant_time_eq_32(base.as_bytes(), &first_bit_flipped));

  // Single-bit flip in the last byte.
  let mut last_bit_flipped = *base.as_bytes();
  last_bit_flipped[BLAKE3_HASH_LEN - 1] ^= 0x80;
  let last_hash = Blake3Hash::from_bytes(last_bit_flipped);
  assert_ne!(base, last_hash);
  assert!(!constant_time_eq_32(base.as_bytes(), &last_bit_flipped));

  // All-zero vs all-0xff edge cases.
  let zeros = [0x00u8; 32];
  let ones = [0xffu8; 32];
  assert!(constant_time_eq_32(&zeros, &zeros));
  assert!(constant_time_eq_32(&ones, &ones));
  assert!(!constant_time_eq_32(&zeros, &ones));
  assert!(!constant_time_eq_32(&ones, &zeros));
  assert_eq!(Blake3Hash::ZERO, Blake3Hash::from_bytes(zeros));
  assert_ne!(Blake3Hash::ZERO, Blake3Hash::from_bytes(ones));
}

#[cfg(feature = "hash")]
#[test]
fn blake3_hash_ord_consistency_with_eq_and_hash_map() {
  use std::cmp::Ordering;
  use std::collections::HashMap;

  let mut samples = vec![Blake3Hash::ZERO, Blake3Hash::from_bytes([0xffu8; 32]), blake3_hash(b"alpha"), blake3_hash(b"beta"), blake3_hash(b"gamma")];
  let mut flip_first = *samples[2].as_bytes();
  flip_first[0] ^= 0x01;
  samples.push(Blake3Hash::from_bytes(flip_first));

  let mut flip_last = *samples[2].as_bytes();
  flip_last[31] ^= 0x01;
  samples.push(Blake3Hash::from_bytes(flip_last));

  for a in &samples {
    for b in &samples {
      assert_eq!(a == b, a.cmp(b) == Ordering::Equal);
      assert_eq!(a.partial_cmp(b), Some(a.cmp(b)));
      assert_eq!(a.cmp(b), b.cmp(a).reverse());
    }
  }

  // HashMap key lookup remains consistent with manual PartialEq + derived Hash.
  let mut map = HashMap::new();
  for (idx, h) in samples.iter().enumerate() {
    map.insert(*h, idx);
  }
  for (idx, h) in samples.iter().enumerate() {
    assert_eq!(map.get(&Blake3Hash::from_bytes(*h.as_bytes())), Some(&idx));
  }
}

#[cfg(feature = "hash")]
#[test]
fn blake3_hash_postcard_round_trip_unchanged() {
  let original = blake3_hash(b"cordis-postcard-wire-format");
  let encoded = postcard::to_allocvec(&original).unwrap();
  // `#[repr(transparent)]` over `[u8; 32]` encodes as 32 raw bytes in postcard.
  assert_eq!(encoded.len(), BLAKE3_HASH_LEN);
  assert_eq!(encoded.as_slice(), original.as_bytes());
  let decoded: Blake3Hash = postcard::from_bytes(&encoded).unwrap();
  assert_eq!(decoded, original);
}

#[cfg(feature = "ledger")]
#[test]
fn ledger_ring_buffer_bounds_growth_evicts_oldest_and_verifies() {
  let mut ledger = IntegrityLedger::with_max_entries(4);
  assert_eq!(ledger.max_entries(), 4);
  assert_eq!(ledger.evicted_count(), 0);
  assert_eq!(ledger.total_count(), 0);

  let mut hashes = Vec::new();
  for i in 0..20u64 {
    let entry = ledger.append(format!("event.{i}"), blake3_hash(&i.to_le_bytes()));
    assert_eq!(entry.seq, i);
    hashes.push(entry.entry_hash);
  }

  assert_eq!(ledger.len(), 4);
  assert_eq!(ledger.evicted_count(), 16);
  assert_eq!(ledger.total_count(), 20);
  assert_eq!(ledger.head(), hashes[19]);
  assert!(ledger.verify().is_ok());

  for evicted_seq in 0..16u64 {
    assert!(ledger.get(evicted_seq).is_none());
  }
  for retained_seq in 16..20u64 {
    let entry = ledger.get(retained_seq).expect("retained entry");
    assert_eq!(entry.seq, retained_seq);
    assert_eq!(entry.kind, format!("event.{retained_seq}"));
    assert_eq!(entry.prev_hash, hashes[(retained_seq - 1) as usize]);
    assert_eq!(entry.entry_hash, hashes[retained_seq as usize]);
  }

  let (s1, s2) = ledger.as_slices();
  let via_slices: Vec<&LedgerEntry> = s1.iter().chain(s2.iter()).collect();
  let via_iter: Vec<&LedgerEntry> = ledger.iter().collect();
  assert_eq!(via_slices.len(), 4);
  for (idx, entry) in via_slices.iter().enumerate() {
    assert_eq!(*entry, via_iter[idx]);
    assert_eq!(entry.seq, 16 + idx as u64);
  }

  ledger.append("event.20", blake3_hash(b"twenty"));
  assert_eq!(ledger.len(), 4);
  assert_eq!(ledger.evicted_count(), 17);
  assert_eq!(ledger.total_count(), 21);
  assert_eq!(ledger.iter().next().unwrap().seq, 17);
  assert_eq!(ledger.iter().next_back().unwrap().seq, 20);
  assert!(ledger.verify().is_ok());

  // Checkpoint signing & verification accounts for total monotonic count.
  #[cfg(feature = "pqc")]
  {
    let kp = MlDsa65Keypair::from_seed(&[0x55u8; ML_DSA_65_SEED_LEN]);
    let cp = ledger.sign_checkpoint_deterministic(kp.secret_key()).expect("checkpoint on evicted ledger");
    assert_eq!(cp.entry_count, 21);
    assert_eq!(cp.head_hash, ledger.head());
    assert!(ledger.verify_checkpoint(&cp, kp.public_key()).is_ok());
  }

  // Zero capacity clamps safely to 1 so append never panics.
  let mut single = IntegrityLedger::with_max_entries(0);
  assert_eq!(single.max_entries(), 1);
  single.append("first", blake3_hash(b"1"));
  single.append("second", blake3_hash(b"2"));
  assert_eq!(single.len(), 1);
  assert_eq!(single.evicted_count(), 1);
  assert_eq!(single.iter().next().unwrap().kind, "second");
  assert!(single.verify().is_ok());
}

#[cfg(feature = "ledger")]
#[test]
fn ledger_decode_bounds_rejects_oversized_and_malicious_payloads() {
  let mut ledger = IntegrityLedger::new();
  for i in 0..5u64 {
    ledger.append(format!("kind-{i:02}"), blake3_hash(&i.to_le_bytes()));
  }
  let wire = ledger.to_postcard().unwrap();
  let decoded = IntegrityLedger::from_postcard_verified(&wire).unwrap();
  assert_eq!(decoded, ledger);

  // 1. Oversized kind (> 1024 bytes) rejected on decode.
  let oversized_entry = LedgerEntry { seq: 0, prev_hash: Blake3Hash::ZERO, payload_hash: blake3_hash(b"payload"), kind: "k".repeat(1025), entry_hash: Blake3Hash::ZERO };
  let oversized_kind_wire = encode_postcard(&(0u64, Blake3Hash::ZERO, vec![oversized_entry])).unwrap();
  assert_eq!(IntegrityLedger::from_postcard_verified(&oversized_kind_wire), Err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: 1024, actual: 1025 }));
  assert!(postcard::from_bytes::<IntegrityLedger>(&oversized_kind_wire).is_err());

  // 2. Oversized byte buffer (> 16 MiB) rejected before decode.
  let oversized_buf = vec![0u8; 16 * 1024 * 1024 + 1];
  assert!(matches!(IntegrityLedger::from_postcard_verified(&oversized_buf), Err(IntegrityError::LimitExceeded { kind: "ledger bytes", .. })));

  // 3. Exceeding DEFAULT_LEDGER_MAX_ENTRIES rejected.
  let entry_bytes = postcard::to_allocvec(ledger.get(0).unwrap()).unwrap();
  let count = DEFAULT_LEDGER_MAX_ENTRIES + 1;
  let mut max_stream = Vec::with_capacity(1 + BLAKE3_HASH_LEN + 5 + entry_bytes.len() * count);
  max_stream.push(0x00);
  max_stream.extend_from_slice(Blake3Hash::ZERO.as_bytes());
  max_stream.extend_from_slice(&postcard::to_allocvec(&count).unwrap());
  for _ in 0..count {
    max_stream.extend_from_slice(&entry_bytes);
  }
  assert_eq!(IntegrityLedger::from_postcard_verified(&max_stream), Err(IntegrityError::LimitExceeded { kind: "ledger entries", limit: DEFAULT_LEDGER_MAX_ENTRIES, actual: count }));
  assert!(postcard::from_bytes::<IntegrityLedger>(&max_stream).is_err());

  // 4. Malicious varint claiming 1_000_000_000 entries in a tiny buffer is rejected without OOM.
  let mut forged_huge_len = Vec::with_capacity(1 + BLAKE3_HASH_LEN + 5);
  forged_huge_len.push(0x00); // evicted_count = 0
  forged_huge_len.extend_from_slice(Blake3Hash::ZERO.as_bytes());
  forged_huge_len.extend_from_slice(&[0x80, 0x94, 0xeb, 0xdc, 0x03]); // 1_000_000_000
  assert!(matches!(IntegrityLedger::from_postcard_verified(&forged_huge_len), Err(IntegrityError::Serialization(_))));

  // 5. Trailing bytes after a valid ledger are rejected.
  let mut with_trailing = wire;
  with_trailing.push(0x42);
  assert!(matches!(IntegrityLedger::from_postcard_verified(&with_trailing), Err(IntegrityError::Serialization(_))));
}

#[cfg(feature = "ledger")]
#[test]
fn evicted_ledger_postcard_round_trip_checkpoint_and_tamper() {
  let mut ledger = IntegrityLedger::with_max_entries(4);
  let mut hashes = Vec::new();
  for i in 0..10u64 {
    let entry = ledger.append(format!("evicted.{i}"), blake3_hash(&i.to_le_bytes()));
    hashes.push(entry.entry_hash);
  }
  assert_eq!(ledger.evicted_count(), 6);
  assert_eq!(ledger.anchor_prev_hash(), hashes[5]);
  assert_eq!(ledger.total_count(), 10);
  assert_eq!(ledger.len(), 4);
  assert_eq!(ledger.head(), hashes[9]);

  // 1. Round-trip through postcard preserves eviction metadata, total count, head, and entries.
  let wire = ledger.to_postcard().expect("encode evicted ledger");
  let restored = IntegrityLedger::from_postcard_verified(&wire).expect("decode and verify evicted ledger");
  assert_eq!(restored, ledger);
  assert_eq!(restored.evicted_count(), 6);
  assert_eq!(restored.anchor_prev_hash(), hashes[5]);
  assert_eq!(restored.total_count(), 10);
  assert_eq!(restored.head(), hashes[9]);
  assert_eq!(restored.iter().collect::<Vec<_>>(), ledger.iter().collect::<Vec<_>>());
  assert!(restored.verify().is_ok());
  assert!(restored.get(5).is_none());
  assert_eq!(restored.get(6), ledger.get(6));
  assert_eq!(restored.get(9), ledger.get(9));

  // 2. ML-DSA-65 LedgerCheckpoint verifies on the deserialized evicted ledger.
  #[cfg(feature = "pqc")]
  {
    let kp = MlDsa65Keypair::from_seed(&[0x5au8; ML_DSA_65_SEED_LEN]);
    let cp = ledger.sign_checkpoint_deterministic(kp.secret_key()).expect("sign evicted ledger checkpoint");
    assert_eq!(cp.entry_count, 10);
    assert_eq!(cp.head_hash, hashes[9]);
    assert!(restored.verify_checkpoint(&cp, kp.public_key()).is_ok());
  }

  let retained: Vec<LedgerEntry> = ledger.iter().cloned().collect();

  // 3. Tampering with evicted_count is rejected.
  let bad_evicted_wire = postcard::to_allocvec(&(7u64, hashes[5], &retained)).unwrap();
  assert!(matches!(IntegrityLedger::from_postcard_verified(&bad_evicted_wire), Err(IntegrityError::SequenceMismatch { index: 0, expected: 7, actual: 6 })));

  // 4. Tampering with anchor_prev_hash is rejected.
  let bad_anchor = blake3_hash(b"forged-anchor");
  let bad_anchor_wire = postcard::to_allocvec(&(6u64, bad_anchor, &retained)).unwrap();
  assert!(matches!(IntegrityLedger::from_postcard_verified(&bad_anchor_wire), Err(IntegrityError::BrokenLink { index: 0, expected, actual }) if expected == bad_anchor && actual == hashes[5]));

  // 5. Forging non-zero anchor_prev_hash with evicted_count == 0 is rejected (empty and non-empty).
  let forged_empty_anchor = postcard::to_allocvec(&(0u64, bad_anchor, Vec::<LedgerEntry>::new())).unwrap();
  assert!(matches!(
    IntegrityLedger::from_postcard_verified(&forged_empty_anchor),
    Err(IntegrityError::BrokenLink { index: 0, expected, actual }) if expected == Blake3Hash::ZERO && actual == bad_anchor
  ));

  let forged_entry_payload = blake3_hash(b"forged-entry");
  let mut forged_entry = retained[0].clone();
  forged_entry.seq = 0;
  forged_entry.prev_hash = bad_anchor;
  forged_entry.payload_hash = forged_entry_payload;
  let forged_non_empty_anchor = postcard::to_allocvec(&(0u64, bad_anchor, vec![forged_entry])).unwrap();
  assert!(matches!(
    IntegrityLedger::from_postcard_verified(&forged_non_empty_anchor),
    Err(IntegrityError::BrokenLink { index: 0, expected, actual }) if expected == Blake3Hash::ZERO && actual == bad_anchor
  ));

  // 6. Non-zero evicted_count with empty retained entries is rejected.
  let forged_evicted_empty = postcard::to_allocvec(&(6u64, hashes[5], Vec::<LedgerEntry>::new())).unwrap();
  assert!(matches!(IntegrityLedger::from_postcard_verified(&forged_evicted_empty), Err(IntegrityError::SequenceMismatch { index: 0, expected: 6, actual: 0 })));

  // 7. Tampering with retained entry data in an evicted ledger is rejected.
  let mut tampered_entries = retained;
  tampered_entries[2].payload_hash = blake3_hash(b"tampered");
  let tampered_entry_wire = postcard::to_allocvec(&(6u64, hashes[5], &tampered_entries)).unwrap();
  assert!(matches!(IntegrityLedger::from_postcard_verified(&tampered_entry_wire), Err(IntegrityError::EntryHashMismatch { index: 2, .. })));

  // 8. Forged huge entry count after a multi-byte evicted_count varint + 32-byte anchor is rejected without OOM.
  let mut forged_evicted_huge = postcard::to_allocvec(&(100_000u64, hashes[5])).unwrap();
  forged_evicted_huge.extend_from_slice(&[0x80, 0x94, 0xeb, 0xdc, 0x03]); // 1_000_000_000 entries
  assert!(matches!(IntegrityLedger::from_postcard_verified(&forged_evicted_huge), Err(IntegrityError::Serialization(_))));

  // 9. Trailing bytes after a valid evicted ledger are rejected.
  let mut trailing = wire;
  trailing.push(0x99);
  assert!(matches!(IntegrityLedger::from_postcard_verified(&trailing), Err(IntegrityError::Serialization(_))));
}

#[cfg(feature = "pqc")]
#[test]
fn ml_dsa_65_secret_key_debug_redacts_key_bytes() {
  let kp = MlDsa65Keypair::from_seed(&[0x7au8; ML_DSA_65_SEED_LEN]);
  let sk = kp.secret_key();
  let sk_bytes = sk.try_to_bytes().unwrap();

  let dbg_compact = format!("{sk:?}");
  let dbg_pretty = format!("{sk:#?}");
  let kp_dbg = format!("{kp:?}");

  assert!(dbg_compact.contains("[REDACTED]"));
  assert!(dbg_pretty.contains("[REDACTED]"));
  assert!(kp_dbg.contains("[REDACTED]"));

  let head_hex = cordis_integrity::codec::encode_hex_lower(&sk_bytes[..16]);
  let mid_hex = cordis_integrity::codec::encode_hex_lower(&sk_bytes[1024..1040]);
  let tail_hex = cordis_integrity::codec::encode_hex_lower(&sk_bytes[ML_DSA_65_SECRET_KEY_LEN - 16..]);
  let raw_slice_dbg = format!("{:?}", &sk_bytes[..8]);

  for output in [&dbg_compact, &dbg_pretty, &kp_dbg] {
    assert!(!output.contains(&head_hex));
    assert!(!output.contains(&mid_hex));
    assert!(!output.contains(&tail_hex));
    assert!(!output.contains(&raw_slice_dbg));
  }
}

#[cfg(feature = "pqc")]
#[test]
fn ml_dsa_65_malformed_keys_and_corrupted_postcard_deserialization_fail() {
  // Wrong-length slices rejected for secret key, public key, and signature.
  for bad_len in [0usize, 1, 31, ML_DSA_65_SECRET_KEY_LEN - 1, ML_DSA_65_SECRET_KEY_LEN + 1] {
    let buf = vec![0xabu8; bad_len];
    assert!(matches!(
      MlDsa65SecretKey::try_from_slice(&buf),
      Err(IntegrityError::InvalidLength {
        kind: "ML-DSA-65 secret key",
        expected: ML_DSA_65_SECRET_KEY_LEN,
        actual,
      }) if actual == bad_len
    ));
  }
  assert!(matches!(MlDsa65PublicKey::try_from_slice(&[0u8; 16]), Err(IntegrityError::InvalidLength { kind: "ML-DSA-65 public key", expected: ML_DSA_65_PUBLIC_KEY_LEN, actual: 16 })));
  assert!(matches!(MlDsa65Signature::try_from_slice(&[0u8; 16]), Err(IntegrityError::InvalidLength { kind: "ML-DSA-65 signature", expected: ML_DSA_65_SIGNATURE_LEN, actual: 16 })));

  // Exact-length but structurally invalid secret key bytes (out-of-range eta coefficients).
  let invalid_sk = [0xffu8; ML_DSA_65_SECRET_KEY_LEN];
  assert!(matches!(MlDsa65SecretKey::try_from_slice(&invalid_sk), Err(IntegrityError::InvalidKey(_))));

  // Corrupted / truncated postcard payloads fail cleanly.
  let truncated = &[0x80, 0x10, 0xde, 0xad];
  assert!(cordis_integrity::codec::decode_postcard::<MlDsa65PublicKey>(truncated).is_err());
  assert!(cordis_integrity::codec::decode_postcard::<MlDsa65Signature>(truncated).is_err());
  #[cfg(feature = "ledger")]
  {
    assert!(matches!(LedgerCheckpoint::from_postcard(truncated), Err(IntegrityError::Serialization(_))));
    assert!(matches!(IntegrityLedger::from_postcard_verified(truncated), Err(IntegrityError::Serialization(_))));
  }
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_revocation_canonical_serde_and_multiformat_decoding() {
  let kp1 = MlDsa65Keypair::from_seed(&[0x41u8; 32]);
  let kp2 = MlDsa65Keypair::from_seed(&[0x42u8; 32]);
  let kp3 = MlDsa65Keypair::from_seed(&[0x43u8; 32]);
  let id1 = kp1.public_key().key_id();
  let id2 = kp2.public_key().key_id();
  let id3 = kp3.public_key().key_id();

  // Canonical serialization & digest are insertion-order independent
  let mut s_ab = TrustStore::new();
  s_ab.insert(kp1.public_key().clone()).unwrap();
  s_ab.insert(kp2.public_key().clone()).unwrap();
  let mut s_ba = TrustStore::new();
  s_ba.insert(kp2.public_key().clone()).unwrap();
  s_ba.insert(kp1.public_key().clone()).unwrap();
  assert_eq!(s_ab.to_postcard().unwrap(), s_ba.to_postcard().unwrap());
  assert_eq!(s_ab.digest(b"domain-a\0"), s_ba.digest(b"domain-a\0"));
  assert_ne!(s_ab.digest(b"domain-a\0"), s_ab.digest(b"domain-b\0"));

  // Revocation removes active key, blocks re-insertion, and survives postcard round-trip
  assert!(s_ab.revoke(id1));
  assert!(s_ab.is_revoked(&id1));
  assert!(!s_ab.contains(&id1));
  assert!(s_ab.get(&id1).is_none());
  assert!(matches!(s_ab.insert(kp1.public_key().clone()), Err(IntegrityError::InvalidKey(_))));

  let encoded = s_ab.to_postcard().unwrap();
  let decoded = TrustStore::from_postcard(&encoded).expect("decode full trust store");
  assert_eq!(decoded, s_ab);
  assert!(decoded.is_revoked(&id1));
  assert!(decoded.contains(&id2));

  // extend_from: revocation in either store takes precedence
  let mut other = TrustStore::new();
  other.insert(kp1.public_key().clone()).unwrap();
  other.insert(kp3.public_key().clone()).unwrap();
  other.revoke(id2);
  s_ab.extend_from(other);
  assert!(s_ab.is_revoked(&id1));
  assert!(s_ab.is_revoked(&id2));
  assert!(s_ab.contains(&id3));

  // Multi-format decoding: single postcard public key, raw key bytes
  let single_pk_postcard = cordis_integrity::codec::encode_postcard(kp3.public_key()).unwrap();
  let from_single = TrustStore::from_postcard(&single_pk_postcard).expect("single pk");
  assert!(from_single.contains(&id3));

  let raw_pk = kp3.public_key().to_bytes();
  let from_raw = TrustStore::from_postcard(&raw_pk).expect("raw pk bytes");
  assert!(from_raw.contains(&id3));
}

#[cfg(all(feature = "pqc", feature = "ledger"))]
#[test]
fn ledger_checkpoint_verify_with_trust_store_rotation_revocation_and_tamper() {
  let kp_old = MlDsa65Keypair::from_seed(&[0x61u8; ML_DSA_65_SEED_LEN]);
  let kp_new = MlDsa65Keypair::from_seed(&[0x62u8; ML_DSA_65_SEED_LEN]);
  let kp_unknown = MlDsa65Keypair::from_seed(&[0x63u8; ML_DSA_65_SEED_LEN]);

  let mut ledger = IntegrityLedger::new();
  ledger.append("boot", blake3_hash(b"v1"));
  let cp_old = ledger.sign_checkpoint_deterministic(kp_old.secret_key()).expect("sign old checkpoint");
  let ledger_v1 = ledger.clone();

  ledger.append("rotate", blake3_hash(b"v2"));
  let cp_new = ledger.sign_checkpoint_deterministic(kp_new.secret_key()).expect("sign rotated checkpoint");

  // Both active keys verify their respective checkpoints during a rotation window.
  let mut store = TrustStore::new();
  let old_id = store.insert(kp_old.public_key().clone()).unwrap();
  store.insert(kp_new.public_key().clone()).unwrap();
  assert!(ledger_v1.verify_checkpoint_with_trust_store(&cp_old, &store).is_ok());
  assert!(ledger.verify_checkpoint_with_trust_store(&cp_new, &store).is_ok());
  assert!(cp_new.verify_signature_with_trust_store(&store).is_ok());

  // Unknown key is rejected with UntrustedKey.
  let cp_unknown = ledger.sign_checkpoint_deterministic(kp_unknown.secret_key()).expect("sign unknown");
  assert_eq!(ledger.verify_checkpoint_with_trust_store(&cp_unknown, &store), Err(IntegrityError::UntrustedKey(kp_unknown.public_key().key_id())));

  // Revoking the old key rejects its checkpoint with RevokedKey while the rotated key still verifies.
  assert!(store.revoke(old_id));
  assert_eq!(ledger_v1.verify_checkpoint_with_trust_store(&cp_old, &store), Err(IntegrityError::RevokedKey(old_id)));
  assert_eq!(cp_old.verify_signature_with_trust_store(&store), Err(IntegrityError::RevokedKey(old_id)));
  assert!(ledger.verify_checkpoint_with_trust_store(&cp_new, &store).is_ok());

  // Tampered checkpoint signature is rejected with VerificationFailed.
  let mut bad_sig = cp_new.clone();
  let mut sig_bytes = *bad_sig.signature.as_bytes();
  sig_bytes[0] ^= 0x01;
  bad_sig.signature = MlDsa65Signature::from_bytes(sig_bytes);
  assert_eq!(ledger.verify_checkpoint_with_trust_store(&bad_sig, &store), Err(IntegrityError::VerificationFailed));

  // Tampered checkpoint head hash is rejected with DigestMismatch.
  let mut bad_head = cp_new;
  bad_head.head_hash = blake3_hash(b"forged-head");
  assert!(matches!(ledger.verify_checkpoint_with_trust_store(&bad_head, &store), Err(IntegrityError::DigestMismatch { .. })));
}

#[cfg(feature = "pqc")]
#[test]
fn ml_dsa_65_cached_key_accessors_equality_and_try_from_slice_parity() {
  let kp = MlDsa65Keypair::from_seed(&[0x71u8; ML_DSA_65_SEED_LEN]);
  let other_kp = MlDsa65Keypair::from_seed(&[0x72u8; ML_DSA_65_SEED_LEN]);

  let sk_bytes = kp.secret_key().try_to_bytes().expect("encode secret key");
  let sk_rt = MlDsa65SecretKey::try_from_slice(&*sk_bytes).expect("decode secret key");
  let pk_bytes = kp.public_key().to_bytes();
  let pk_rt = MlDsa65PublicKey::try_from_slice(&pk_bytes).expect("decode public key");

  // Cached key_id, public_key, public_key_ref, as_bytes, and try_to_bytes all match.
  assert_eq!(kp.secret_key().key_id(), kp.public_key().key_id());
  assert_eq!(sk_rt.key_id(), kp.public_key().key_id());
  assert_eq!(pk_rt.key_id(), kp.public_key().key_id());
  assert_eq!(kp.secret_key().public_key_ref(), kp.public_key());
  assert_eq!(sk_rt.public_key_ref(), kp.public_key());
  assert_eq!(sk_rt.public_key(), *kp.public_key());
  assert_eq!(kp.public_key().as_bytes(), &pk_bytes);
  assert_eq!(pk_rt.as_bytes(), &pk_bytes);
  assert_eq!(sk_rt.public_key_ref().as_bytes(), &pk_bytes);
  assert_eq!(&*sk_rt.try_to_bytes().expect("re-encode secret key"), &*sk_bytes);

  // PartialEq matches for equivalent keys and rejects distinct keys.
  assert_eq!(pk_rt, *kp.public_key());
  assert_eq!(sk_rt.public_key(), pk_rt);
  assert_ne!(pk_rt, *other_kp.public_key());
  assert_ne!(sk_rt.public_key(), *other_kp.public_key());

  // Deterministic signatures match between from_seed and try_from_slice.
  let msg = b"cached-ml-dsa-65-key-parity";
  let ctx = b"cordis:test:key-cache:v1";
  let sig_seed = kp.secret_key().sign_deterministic(msg, ctx).expect("sign from_seed");
  let sig_rt = sk_rt.sign_deterministic(msg, ctx).expect("sign try_from_slice");
  assert_eq!(sig_seed, sig_rt);
  assert!(pk_rt.verify_strict(msg, &sig_rt, ctx).is_ok());
  assert!(sk_rt.public_key_ref().verify_strict(msg, &sig_seed, ctx).is_ok());
}

#[cfg(all(feature = "ledger", feature = "pqc"))]
#[test]
fn ledger_unverified_deserialize_rejects_tampered_checkpoints_and_o1_mismatches() {
  let kp = MlDsa65Keypair::from_seed(&[0x81u8; ML_DSA_65_SEED_LEN]);
  let wrong_kp = MlDsa65Keypair::from_seed(&[0x82u8; ML_DSA_65_SEED_LEN]);

  let mut valid = IntegrityLedger::new();
  valid.append("step.0", blake3_hash(b"zero"));
  valid.append("step.1", blake3_hash(b"one"));
  valid.append("step.2", blake3_hash(b"two"));
  let valid_cp = valid.sign_checkpoint_deterministic(kp.secret_key()).expect("sign valid ledger");

  // Build a tampered ledger with corrupted interior entry 1 while keeping total_count and head_hash identical.
  let mut tampered_entries: Vec<_> = valid.iter().cloned().collect();
  tampered_entries[1].payload_hash = blake3_hash(b"forged-interior-payload");
  let tampered_wire = postcard::to_allocvec(&(0u64, Blake3Hash::ZERO, &tampered_entries)).expect("encode tampered");
  let tampered: IntegrityLedger = postcard::from_bytes(&tampered_wire).expect("raw serde deserialize");

  // Unverified tampered ledger must be rejected by signing, verifying, cloning, and appending.
  assert!(matches!(tampered.sign_checkpoint_deterministic(kp.secret_key()), Err(IntegrityError::EntryHashMismatch { index: 1, .. })));
  #[cfg(not(target_arch = "wasm32"))]
  assert!(matches!(tampered.sign_checkpoint(kp.secret_key()), Err(IntegrityError::EntryHashMismatch { index: 1, .. })));
  assert!(matches!(tampered.verify_checkpoint(&valid_cp, kp.public_key()), Err(IntegrityError::EntryHashMismatch { index: 1, .. })));

  let tampered_clone = tampered.clone();
  assert!(matches!(tampered_clone.sign_checkpoint_deterministic(kp.secret_key()), Err(IntegrityError::EntryHashMismatch { index: 1, .. })));
  assert!(matches!(tampered_clone.verify_checkpoint(&valid_cp, kp.public_key()), Err(IntegrityError::EntryHashMismatch { index: 1, .. })));

  // Appending to an unverified deserialized ledger must NOT mark it verified.
  let mut tampered_appended = tampered.clone();
  tampered_appended.append("step.3", blake3_hash(b"three"));
  assert!(matches!(tampered_appended.sign_checkpoint_deterministic(kp.secret_key()), Err(IntegrityError::EntryHashMismatch { index: 1, .. })));
  let mut valid_extended = valid.clone();
  valid_extended.append("step.3", blake3_hash(b"three"));
  let extended_cp = valid_extended.sign_checkpoint_deterministic(kp.secret_key()).expect("sign extended valid");
  assert_eq!(tampered_appended.total_count(), extended_cp.entry_count);
  assert_eq!(tampered_appended.head(), extended_cp.head_hash);
  assert!(matches!(tampered_appended.verify_checkpoint(&extended_cp, kp.public_key()), Err(IntegrityError::EntryHashMismatch { index: 1, .. })));

  // O(1) mismatch checks in verify_checkpoint run BEFORE ensure_verified() on unverified ledgers.
  let mut bad_version = valid_cp.clone();
  bad_version.version = 99;
  assert!(matches!(tampered.verify_checkpoint(&bad_version, kp.public_key()), Err(IntegrityError::Serialization(_))));

  let mut bad_count = valid_cp.clone();
  bad_count.entry_count = 999;
  assert!(matches!(tampered.verify_checkpoint(&bad_count, kp.public_key()), Err(IntegrityError::SequenceMismatch { expected: 999, actual: 3, .. })));

  let mut bad_head = valid_cp.clone();
  bad_head.head_hash = blake3_hash(b"wrong-head");
  assert!(matches!(tampered.verify_checkpoint(&bad_head, kp.public_key()), Err(IntegrityError::DigestMismatch { .. })));

  assert!(matches!(tampered.verify_checkpoint(&valid_cp, wrong_kp.public_key()), Err(IntegrityError::VerificationFailed)));

  // Verified deserialized ledgers and their clones succeed for checkpoint signing and verification.
  let valid_wire = valid.to_postcard().expect("encode valid");
  let restored = IntegrityLedger::from_postcard_verified(&valid_wire).expect("verified decode");
  let restored_clone = restored.clone();
  assert!(restored.verify_checkpoint(&valid_cp, kp.public_key()).is_ok());
  assert!(restored_clone.verify_checkpoint(&valid_cp, kp.public_key()).is_ok());
  let clone_cp = restored_clone.sign_checkpoint_deterministic(kp.secret_key()).expect("sign cloned verified");
  assert_eq!(clone_cp, valid_cp);

  // Explicit verify() latches verified state on a valid raw-deserialized ledger and propagates across clone().
  let raw_valid: IntegrityLedger = postcard::from_bytes(&valid_wire).expect("raw deserialize valid");
  raw_valid.verify().expect("explicit verify latches state");
  let raw_valid_clone = raw_valid.clone();
  assert!(raw_valid_clone.verify_checkpoint(&valid_cp, kp.public_key()).is_ok());
  assert_eq!(raw_valid_clone.sign_checkpoint_deterministic(kp.secret_key()).expect("sign after verify"), valid_cp);
}

#[test]
fn postcard_codec_round_trip_and_rejects_trailing_bytes() {
  use cordis_integrity::codec::{PostcardCodec, decode_postcard, encode_postcard};
  #[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
  struct Sample {
    id: u32,
    name: String,
  }
  let value = Sample { id: 7, name: "cordis".to_owned() };
  let encoded = encode_postcard(&value).unwrap();
  assert_eq!(decode_postcard::<Sample>(&encoded).unwrap(), value);
  assert_eq!(<Sample as PostcardCodec>::from_postcard(&encoded).unwrap(), value);
  let mut trailing = encoded;
  trailing.push(0xFF);
  assert_eq!(decode_postcard::<Sample>(&trailing), Err(postcard::Error::DeserializeBadEncoding));
}

#[test]
fn hex_codecs_encode_and_decode_strictly() {
  use cordis_integrity::codec::{decode_hex_array, decode_hex_bytes, encode_hex_lower};
  assert_eq!(encode_hex_lower(&[]), "");
  assert_eq!(encode_hex_lower(&[0x00, 0x0a, 0xde, 0xad, 0xff]), "000adeadff");
  assert_eq!(decode_hex_bytes("").unwrap(), Vec::<u8>::new());
  assert_eq!(decode_hex_bytes("000aDEadFF").unwrap(), vec![0x00, 0x0a, 0xde, 0xad, 0xff]);
  assert!(decode_hex_bytes("abc").unwrap_err().contains("even"));
  assert!(decode_hex_bytes("0aZZ").unwrap_err().contains("offset 2"));
  let digest_bytes = [0xab; 32];
  let digest_hex = encode_hex_lower(&digest_bytes);
  assert_eq!(digest_hex.len(), 64);
  assert_eq!(decode_hex_array::<32>(&digest_hex).unwrap(), digest_bytes);
  assert_eq!(decode_hex_array::<32>(&digest_hex.to_uppercase()).unwrap(), digest_bytes);
  assert!(decode_hex_array::<32>("deadbeef").unwrap_err().contains("expected 64"));
  let mut bad_hex = digest_hex;
  bad_hex.replace_range(5..6, "g");
  assert!(decode_hex_array::<32>(&bad_hex).unwrap_err().contains("offset 5"));
}

#[test]
fn bounded_postcard_enforces_byte_depth_and_trailing_byte_limits() {
  use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, PostcardDecodeError, decode_postcard_bounded, decode_postcard_with_limits, encode_postcard};
  #[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
  enum Nested {
    Leaf(u32),
    Wrap(Box<Nested>),
  }
  let shallow = Nested::Wrap(Box::new(Nested::Wrap(Box::new(Nested::Leaf(9)))));
  let bytes = encode_postcard(&shallow).unwrap();
  assert_eq!(decode_postcard_bounded::<Nested>(&bytes).unwrap(), shallow);
  assert_eq!(decode_postcard_with_limits::<Nested>(&bytes, bytes.len(), DEFAULT_MAX_POSTCARD_DEPTH).unwrap(), shallow);
  assert_eq!(decode_postcard_with_limits::<Nested>(&bytes, bytes.len() - 1, DEFAULT_MAX_POSTCARD_DEPTH), Err(PostcardDecodeError::PayloadTooLarge { actual: bytes.len(), max: bytes.len() - 1 }));
  assert_eq!(decode_postcard_with_limits::<Nested>(&bytes, DEFAULT_MAX_POSTCARD_BYTES, 2), Err(PostcardDecodeError::DepthExceeded { max: 2 }));
  let mut deep = vec![1u8; 200];
  deep.extend_from_slice(&[0, 0]);
  assert_eq!(decode_postcard_bounded::<Nested>(&deep), Err(PostcardDecodeError::DepthExceeded { max: DEFAULT_MAX_POSTCARD_DEPTH }));
  let mut trailing = bytes;
  trailing.extend_from_slice(&[0xAA, 0xBB]);
  assert_eq!(decode_postcard_bounded::<Nested>(&trailing), Err(PostcardDecodeError::TrailingBytes { count: 2 }));
}

#[cfg(feature = "pqc")]
#[test]
fn pqc_fixed_length_deserialization_rejects_oversized_and_undersized_before_allocation() {
  use serde::Deserialize;
  use serde::de::{self, DeserializeSeed, Deserializer, SeqAccess, Visitor};

  // 1. Postcard visit_bytes path rejects undersized, oversized, and forged huge varint payloads.
  for bad_len in [0usize, 1, ML_DSA_65_PUBLIC_KEY_LEN - 1, ML_DSA_65_PUBLIC_KEY_LEN + 1, ML_DSA_65_PUBLIC_KEY_LEN + 4096] {
    let encoded = cordis_integrity::codec::encode_postcard(&vec![0xabu8; bad_len]).unwrap();
    assert!(cordis_integrity::codec::decode_postcard::<MlDsa65PublicKey>(&encoded).is_err(), "public key len {bad_len} should fail");
  }
  for bad_len in [0usize, 1, ML_DSA_65_SIGNATURE_LEN - 1, ML_DSA_65_SIGNATURE_LEN + 1, ML_DSA_65_SIGNATURE_LEN + 4096] {
    let encoded = cordis_integrity::codec::encode_postcard(&vec![0xcdu8; bad_len]).unwrap();
    assert!(cordis_integrity::codec::decode_postcard::<MlDsa65Signature>(&encoded).is_err(), "signature len {bad_len} should fail");
  }
  let forged_huge_varint = [0x80u8, 0x94, 0xeb, 0xdc, 0x03]; // 1_000_000_000 bytes claimed
  assert!(cordis_integrity::codec::decode_postcard::<MlDsa65PublicKey>(&forged_huge_varint).is_err());
  assert!(cordis_integrity::codec::decode_postcard::<MlDsa65Signature>(&forged_huge_varint).is_err());

  // 2. SeqAccess path with oversized size_hint rejects immediately before reading any element.
  #[derive(Debug)]
  struct DummyErr(String);
  impl std::fmt::Display for DummyErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
      f.write_str(&self.0)
    }
  }
  impl std::error::Error for DummyErr {}
  impl de::Error for DummyErr {
    fn custom<T: std::fmt::Display>(msg: T) -> Self {
      Self(msg.to_string())
    }
  }

  struct OversizedHintSeq(usize);
  impl<'de> SeqAccess<'de> for OversizedHintSeq {
    type Error = DummyErr;

    fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, _seed: T) -> Result<Option<T::Value>, Self::Error> {
      panic!("visitor must reject oversized size_hint before reading elements");
    }

    fn size_hint(&self) -> Option<usize> {
      Some(self.0)
    }
  }

  struct OversizedHintDeserializer(usize);
  impl<'de> Deserializer<'de> for OversizedHintDeserializer {
    type Error = DummyErr;

    fn deserialize_any<V: Visitor<'de>>(self, _visitor: V) -> Result<V::Value, Self::Error> {
      unreachable!()
    }

    fn deserialize_bytes<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
      visitor.visit_seq(OversizedHintSeq(self.0))
    }

    serde::forward_to_deserialize_any! {
      bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string byte_buf option unit
      unit_struct newtype_struct seq tuple tuple_struct map struct enum identifier ignored_any
    }
  }

  assert!(MlDsa65PublicKey::deserialize(OversizedHintDeserializer(ML_DSA_65_PUBLIC_KEY_LEN + 1)).is_err());
  assert!(MlDsa65PublicKey::deserialize(OversizedHintDeserializer(usize::MAX)).is_err());
  assert!(MlDsa65Signature::deserialize(OversizedHintDeserializer(ML_DSA_65_SIGNATURE_LEN + 1)).is_err());
  assert!(MlDsa65Signature::deserialize(OversizedHintDeserializer(usize::MAX)).is_err());
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_resolve_key_public_api_handles_trusted_untrusted_and_revoked() {
  let kp_trusted = MlDsa65Keypair::from_seed(&[0xa1u8; ML_DSA_65_SEED_LEN]);
  let kp_unknown = MlDsa65Keypair::from_seed(&[0xa2u8; ML_DSA_65_SEED_LEN]);

  let mut store = TrustStore::new();
  let trusted_id = store.insert(kp_trusted.public_key().clone()).unwrap();
  let unknown_id = kp_unknown.public_key().key_id();

  assert_eq!(store.resolve_key(&trusted_id), Ok(kp_trusted.public_key()));
  assert_eq!(store.resolve_key(&unknown_id), Err(IntegrityError::UntrustedKey(unknown_id)));

  store.revoke(trusted_id);
  assert_eq!(store.resolve_key(&trusted_id), Err(IntegrityError::RevokedKey(trusted_id)));
}

#[cfg(feature = "pqc")]
#[test]
fn ml_dsa_65_secret_key_zeroize_on_drop_debug_clone_and_all_zero_after_zeroize() {
  use zeroize::{Zeroize, ZeroizeOnDrop};

  fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
  assert_zeroize_on_drop::<MlDsa65SecretKey>();

  let kp = MlDsa65Keypair::from_seed(&[0xb1u8; ML_DSA_65_SEED_LEN]);
  let mut sk_clone = kp.secret_key().clone();
  let pk = kp.public_key().clone();
  let sk_bytes = sk_clone.try_to_bytes().expect("active secret key exports");
  assert_ne!(&*sk_bytes, &[0u8; ML_DSA_65_SECRET_KEY_LEN]);

  // Debug redacts raw secret key material.
  let dbg = format!("{sk_clone:?}");
  assert!(dbg.contains("[REDACTED]"));
  assert!(!dbg.contains(&encode_hex_lower(&sk_bytes[..16])));

  // Cloned secret key survives dropping the original keypair and continues signing.
  drop(kp);
  let sig = sk_clone.sign_deterministic(b"post-drop-signing", b"cordis.drop.v1").expect("cloned secret key signs after original dropped");
  assert!(pk.verify_strict(b"post-drop-signing", &sig, b"cordis.drop.v1").is_ok());

  // Explicit zeroize() wipes the underlying key and fails closed on export.
  sk_clone.zeroize();
  assert!(matches!(sk_clone.try_to_bytes(), Err(IntegrityError::InvalidKey(msg)) if msg.contains("zeroized")));
}

#[cfg(feature = "pqc")]
#[test]
fn ml_dsa_65_verify_rejects_oversized_context_lengths() {
  let kp = MlDsa65Keypair::from_seed(&[0x91u8; ML_DSA_65_SEED_LEN]);
  let msg = b"context-bound-check";
  let max_ctx = [0x5Au8; ML_DSA_65_MAX_CONTEXT_LEN];
  let sig = kp.secret_key().sign_deterministic(msg, &max_ctx).expect("sign with 255-byte context");
  assert!(kp.public_key().verify(msg, &sig, &max_ctx));
  assert!(kp.public_key().verify_strict(msg, &sig, &max_ctx).is_ok());

  let ctx_256 = [0x5Au8; ML_DSA_65_MAX_CONTEXT_LEN + 1];
  let ctx_512 = [0x5Au8; 512];
  assert!(!kp.public_key().verify(msg, &sig, &ctx_256));
  assert!(!kp.public_key().verify(msg, &sig, &ctx_512));
  assert_eq!(kp.public_key().verify_strict(msg, &sig, &ctx_256), Err(IntegrityError::ContextTooLong { actual: 256 }));
  assert_eq!(kp.public_key().verify_strict(msg, &sig, &ctx_512), Err(IntegrityError::ContextTooLong { actual: 512 }));
}

#[cfg(feature = "pqc")]
#[test]
fn sidecar_path_helper_appends_extension() {
  assert_eq!(sidecar_path_for(std::path::Path::new("dir/app.wasm"), "sig"), std::path::PathBuf::from("dir/app.wasm.sig"));
}

#[test]
fn decode_postcard_and_postcard_codec_enforce_default_bounds_and_limits() {
  use cordis_integrity::codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, PostcardCodec, PostcardDecodeError, decode_postcard, encode_postcard};

  #[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
  enum Nested {
    Leaf(u32),
    Wrap(Box<Nested>),
  }

  // 1. Valid round-trips across decode_postcard and all PostcardCodec methods.
  let shallow = Nested::Wrap(Box::new(Nested::Wrap(Box::new(Nested::Leaf(42)))));
  let encoded = shallow.to_postcard().expect("encode shallow");
  assert_eq!(decode_postcard::<Nested>(&encoded), Ok(Nested::Wrap(Box::new(Nested::Wrap(Box::new(Nested::Leaf(42)))))));
  assert_eq!(Nested::from_postcard(&encoded), Ok(Nested::Wrap(Box::new(Nested::Wrap(Box::new(Nested::Leaf(42)))))));
  assert_eq!(Nested::from_postcard_bounded(&encoded), Ok(Nested::Wrap(Box::new(Nested::Wrap(Box::new(Nested::Leaf(42)))))));
  assert_eq!(Nested::from_postcard_with_limits(&encoded, encoded.len(), DEFAULT_MAX_POSTCARD_DEPTH), Ok(Nested::Wrap(Box::new(Nested::Wrap(Box::new(Nested::Leaf(42)))))));

  // 2. Real oversized payload (> DEFAULT_MAX_POSTCARD_BYTES = 4 MiB) is rejected by default.
  let oversized_vec = vec![0xABu8; DEFAULT_MAX_POSTCARD_BYTES + 1];
  let oversized_wire = encode_postcard(&oversized_vec).expect("encode oversized vec");
  assert!(oversized_wire.len() > DEFAULT_MAX_POSTCARD_BYTES);
  assert_eq!(decode_postcard::<Vec<u8>>(&oversized_wire), Err(postcard::Error::DeserializeBadEncoding));
  assert_eq!(<Vec<u8> as PostcardCodec>::from_postcard(&oversized_wire), Err(postcard::Error::DeserializeBadEncoding));
  assert_eq!(<Vec<u8> as PostcardCodec>::from_postcard_bounded(&oversized_wire), Err(PostcardDecodeError::PayloadTooLarge { actual: oversized_wire.len(), max: DEFAULT_MAX_POSTCARD_BYTES }));

  // 3. Deeply nested payload (> DEFAULT_MAX_POSTCARD_DEPTH = 128) is rejected by default.
  let mut deep = vec![1u8; DEFAULT_MAX_POSTCARD_DEPTH + 32];
  deep.extend_from_slice(&[0, 7]);
  assert_eq!(decode_postcard::<Nested>(&deep), Err(postcard::Error::DeserializeBadEncoding));
  assert_eq!(Nested::from_postcard(&deep), Err(postcard::Error::DeserializeBadEncoding));
  assert_eq!(Nested::from_postcard_bounded(&deep), Err(PostcardDecodeError::DepthExceeded { max: DEFAULT_MAX_POSTCARD_DEPTH }));

  // 4. Trailing bytes are rejected by all entrypoints.
  let mut trailing = encoded.clone();
  trailing.extend_from_slice(&[0xDE, 0xAD]);
  assert_eq!(decode_postcard::<Nested>(&trailing), Err(postcard::Error::DeserializeBadEncoding));
  assert_eq!(Nested::from_postcard(&trailing), Err(postcard::Error::DeserializeBadEncoding));
  assert_eq!(Nested::from_postcard_bounded(&trailing), Err(PostcardDecodeError::TrailingBytes { count: 2 }));
  assert_eq!(Nested::from_postcard_with_limits(&trailing, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH), Err(PostcardDecodeError::TrailingBytes { count: 2 }));

  // 5. Custom limits via PostcardCodec::from_postcard_with_limits.
  assert_eq!(Nested::from_postcard_with_limits(&encoded, encoded.len() - 1, DEFAULT_MAX_POSTCARD_DEPTH), Err(PostcardDecodeError::PayloadTooLarge { actual: encoded.len(), max: encoded.len() - 1 }));
  assert_eq!(Nested::from_postcard_with_limits(&encoded, DEFAULT_MAX_POSTCARD_BYTES, 2), Err(PostcardDecodeError::DepthExceeded { max: 2 }));

  // 6. Underlying postcard error (truncated buffer) is preserved through decode_postcard.
  assert_eq!(decode_postcard::<Nested>(&[]), Err(postcard::Error::DeserializeUnexpectedEnd));
  assert_eq!(Nested::from_postcard(&[]), Err(postcard::Error::DeserializeUnexpectedEnd));
  assert_eq!(Nested::from_postcard_bounded(&[]), Err(PostcardDecodeError::Postcard(postcard::Error::DeserializeUnexpectedEnd)));
}

#[cfg(feature = "ledger")]
#[test]
fn ledger_streaming_deserialize_seed_rejects_oversized_kind_and_entries_mid_stream() {
  // 1. Entry 0 has kind > 1024 bytes, followed by truncated garbage (missing entry_hash and entry 1).
  //    Because BoundedKindSeed enforces max_kind_bytes during decode before reading the rest of the entry/stream,
  //    it must return LimitExceeded rather than EOF/Serialization.
  let mut stream = Vec::new();
  stream.push(0x00); // evicted_count = 0
  stream.extend_from_slice(Blake3Hash::ZERO.as_bytes()); // anchor_prev_hash
  stream.push(0x02); // 2 entries claimed
  stream.push(0x00); // entry[0].seq = 0
  stream.extend_from_slice(Blake3Hash::ZERO.as_bytes()); // entry[0].prev_hash
  stream.extend_from_slice(Blake3Hash::ZERO.as_bytes()); // entry[0].payload_hash
  let oversized_kind = "k".repeat(1025);
  stream.extend_from_slice(&encode_postcard(&oversized_kind).unwrap()); // entry[0].kind (1025 bytes)
  // Intentionally omit entry[0].entry_hash and entry[1] completely!

  assert_eq!(IntegrityLedger::from_postcard_verified(&stream), Err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: 1024, actual: 1025 }));
  assert!(postcard::from_bytes::<IntegrityLedger>(&stream).is_err());

  // 2. Stream claiming DEFAULT_LEDGER_MAX_ENTRIES + 5 entries, where only DEFAULT_LEDGER_MAX_ENTRIES + 1
  //    are present (truncated after entry 65_537). Streaming BoundedEntriesSeed stops at entry 65_537
  //    and reports LimitExceeded instead of decoding further or hitting EOF.
  let mut sample = IntegrityLedger::new();
  sample.append("ok", blake3_hash(b"p"));
  let entry_bytes = encode_postcard(sample.get(0).unwrap()).unwrap();
  let claimed = DEFAULT_LEDGER_MAX_ENTRIES + 5;
  let mut truncated_over = Vec::with_capacity(1 + BLAKE3_HASH_LEN + 5 + entry_bytes.len() * (DEFAULT_LEDGER_MAX_ENTRIES + 1));
  truncated_over.push(0x00);
  truncated_over.extend_from_slice(Blake3Hash::ZERO.as_bytes());
  truncated_over.extend_from_slice(&encode_postcard(&claimed).unwrap());
  for _ in 0..=DEFAULT_LEDGER_MAX_ENTRIES {
    truncated_over.extend_from_slice(&entry_bytes);
  }
  assert_eq!(
    IntegrityLedger::from_postcard_verified(&truncated_over),
    Err(IntegrityError::LimitExceeded { kind: "ledger entries", limit: DEFAULT_LEDGER_MAX_ENTRIES, actual: DEFAULT_LEDGER_MAX_ENTRIES + 1 })
  );
  assert!(postcard::from_bytes::<IntegrityLedger>(&truncated_over).is_err());
}

#[cfg(feature = "pqc")]
#[test]
fn signed_envelope_negative_verification_and_decode_matrix() {
  let kp = MlDsa65Keypair::from_seed(&[0xc1u8; ML_DSA_65_SEED_LEN]);
  let other_kp = MlDsa65Keypair::from_seed(&[0xc2u8; ML_DSA_65_SEED_LEN]);
  let mut store = TrustStore::new();
  store.insert(kp.public_key().clone()).unwrap();

  let ctx = b"cordis.test.env";
  let digest_fn = |v: u16, key_id: &Blake3Hash, body: &String| {
    let mut h = Blake3Hasher::new();
    h.update(b"cordis:test:env:v1\0").update(&v.to_le_bytes()).update(key_id.as_bytes()).update_len_prefixed(body.as_bytes());
    h.finalize()
  };

  let env = SignedEnvelope::sign_deterministic(kp.secret_key(), 1, "hello".to_owned(), digest_fn, ctx).expect("sign envelope");
  let wire = env.to_postcard().expect("encode envelope");
  let decoded = SignedEnvelope::<String>::from_postcard(&wire, 1, "test envelope").expect("decode envelope");
  assert_eq!(decoded, env);
  assert!(decoded.verify_signature(1, kp.public_key(), digest_fn, ctx, "test envelope").is_ok());
  assert_eq!(decoded.verify_with_trust_store(1, &store, digest_fn, ctx, "test envelope"), Ok(kp.public_key().key_id()));

  // 1. Exact max_bytes succeeds; exact_len - 1 fails with LimitExceeded.
  let exact = SignedEnvelope::<String>::from_postcard_with_max_bytes(&wire, wire.len(), 1, "test envelope").expect("exact max_bytes succeeds");
  assert_eq!(exact, env);
  assert_eq!(
    SignedEnvelope::<String>::from_postcard_with_max_bytes(&wire, wire.len() - 1, 1, "test envelope"),
    Err(IntegrityError::LimitExceeded { kind: "postcard bytes", limit: wire.len() - 1, actual: wire.len() })
  );

  // 2. Unsupported version numbers rejected on truncated decode, full decode, and verification.
  let bad_version_only = encode_postcard(&99u16).unwrap();
  assert!(matches!(
    SignedEnvelope::<String>::from_postcard(&bad_version_only, 1, "test envelope"),
    Err(IntegrityError::Serialization(msg)) if msg.contains("unsupported test envelope version 99")
  ));
  let mut bad_ver = env.clone();
  bad_ver.version = 2;
  let bad_ver_wire = bad_ver.to_postcard().unwrap();
  assert!(matches!(
    SignedEnvelope::<String>::from_postcard(&bad_ver_wire, 1, "test envelope"),
    Err(IntegrityError::Serialization(msg)) if msg.contains("unsupported test envelope version 2")
  ));
  assert!(matches!(
    bad_ver.verify_signature(1, kp.public_key(), digest_fn, ctx, "test envelope"),
    Err(IntegrityError::Serialization(msg)) if msg.contains("unsupported test envelope version 2")
  ));
  assert!(matches!(
    bad_ver.verify_with_trust_store(1, &store, digest_fn, ctx, "test envelope"),
    Err(IntegrityError::Serialization(msg)) if msg.contains("unsupported test envelope version 2")
  ));

  // 3. Wrong signer key rejected (both key_id mismatch and forged key_id).
  assert_eq!(env.verify_signature(1, other_kp.public_key(), digest_fn, ctx, "test envelope"), Err(IntegrityError::VerificationFailed));
  let mut swapped_key = env.clone();
  swapped_key.key_id = other_kp.public_key().key_id();
  assert_eq!(swapped_key.verify_signature(1, other_kp.public_key(), digest_fn, ctx, "test envelope"), Err(IntegrityError::VerificationFailed));

  // 4. Wrong context string rejected.
  assert_eq!(env.verify_signature(1, kp.public_key(), digest_fn, b"wrong.ctx", "test envelope"), Err(IntegrityError::VerificationFailed));
  assert_eq!(env.verify_with_trust_store(1, &store, digest_fn, b"wrong.ctx", "test envelope"), Err(IntegrityError::VerificationFailed));

  // 5. Tampered payload bytes rejected.
  let mut tampered_body = env.clone();
  tampered_body.body = "tampered".to_owned();
  assert_eq!(tampered_body.verify_signature(1, kp.public_key(), digest_fn, ctx, "test envelope"), Err(IntegrityError::VerificationFailed));
  assert_eq!(tampered_body.verify_with_trust_store(1, &store, digest_fn, ctx, "test envelope"), Err(IntegrityError::VerificationFailed));

  // 6. Tampered ML-DSA-65 signature bytes rejected.
  let mut tampered_sig = env.clone();
  let mut sig_bytes = *tampered_sig.signature.as_bytes();
  sig_bytes[0] ^= 0x01;
  tampered_sig.signature = MlDsa65Signature::from_bytes(sig_bytes);
  assert_eq!(tampered_sig.verify_signature(1, kp.public_key(), digest_fn, ctx, "test envelope"), Err(IntegrityError::VerificationFailed));
  assert_eq!(tampered_sig.verify_with_trust_store(1, &store, digest_fn, ctx, "test envelope"), Err(IntegrityError::VerificationFailed));

  // 7. Oversized context (ML_DSA_65_MAX_CONTEXT_LEN + 1) rejected on sign and verify.
  let oversized_ctx = [0x42u8; ML_DSA_65_MAX_CONTEXT_LEN + 1];
  assert_eq!(SignedEnvelope::sign_deterministic(kp.secret_key(), 1, "hello".to_owned(), digest_fn, &oversized_ctx), Err(IntegrityError::ContextTooLong { actual: ML_DSA_65_MAX_CONTEXT_LEN + 1 }));
  assert_eq!(env.verify_signature(1, kp.public_key(), digest_fn, &oversized_ctx, "test envelope"), Err(IntegrityError::ContextTooLong { actual: ML_DSA_65_MAX_CONTEXT_LEN + 1 }));
  assert_eq!(env.verify_with_trust_store(1, &store, digest_fn, &oversized_ctx, "test envelope"), Err(IntegrityError::ContextTooLong { actual: ML_DSA_65_MAX_CONTEXT_LEN + 1 }));

  // 8. UntrustedKey rejected by TrustStore.
  let untrusted_env = SignedEnvelope::sign_deterministic(other_kp.secret_key(), 1, "untrusted".to_owned(), digest_fn, ctx).expect("sign untrusted");
  assert_eq!(untrusted_env.verify_with_trust_store(1, &store, digest_fn, ctx, "test envelope"), Err(IntegrityError::UntrustedKey(other_kp.public_key().key_id())));

  // 9. RevokedKey rejected by TrustStore.
  let signer_id = kp.public_key().key_id();
  assert!(store.revoke(signer_id));
  assert_eq!(env.verify_with_trust_store(1, &store, digest_fn, ctx, "test envelope"), Err(IntegrityError::RevokedKey(signer_id)));
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_remove_without_revocation_and_deserialize_revoked_filtering() {
  let kp1 = MlDsa65Keypair::from_seed(&[0xd1u8; ML_DSA_65_SEED_LEN]);
  let kp2 = MlDsa65Keypair::from_seed(&[0xd2u8; ML_DSA_65_SEED_LEN]);
  let pk1 = kp1.public_key().clone();
  let pk2 = kp2.public_key().clone();
  let id1 = pk1.key_id();
  let id2 = pk2.key_id();

  // 1. TrustStore::remove removes an active key without revoking it, allowing re-insertion.
  let mut store = TrustStore::new();
  assert_eq!(store.insert(pk1.clone()), Ok(id1));
  assert!(store.contains(&id1));
  assert_eq!(store.remove(&id1), Some(pk1.clone()));
  assert_eq!(store.remove(&id1), None);
  assert!(!store.contains(&id1));
  assert!(!store.is_revoked(&id1));
  assert!(store.get(&id1).is_none());
  assert_eq!(store.resolve_key(&id1), Err(IntegrityError::UntrustedKey(id1)));

  assert_eq!(store.insert(pk1.clone()), Ok(id1));
  assert!(store.contains(&id1));
  assert_eq!(store.resolve_key(&id1), Ok(&pk1));

  // 2. Deserializing a wire bundle whose active key list includes a revoked key filters it out.
  // Legacy 2-tuple is accepted only by TrustStore::from_postcard; strict Deserialize requires 3-tuple.
  let conflicting_legacy_wire = encode_postcard(&(vec![pk1.clone(), pk2.clone()], vec![id1])).expect("encode conflicting legacy trust store wire");
  assert!(decode_postcard::<TrustStore>(&conflicting_legacy_wire).is_err());
  let conflicting_wire = encode_postcard(&(vec![pk1.clone(), pk2.clone()], vec![id1], vec![(None::<u64>, None::<u64>), (None::<u64>, None::<u64>)])).expect("encode conflicting trust store wire");
  for decoded in [
    TrustStore::from_postcard(&conflicting_legacy_wire).expect("legacy from_postcard"),
    TrustStore::from_postcard(&conflicting_wire).expect("from_postcard"),
    decode_postcard::<TrustStore>(&conflicting_wire).expect("decode_postcard"),
  ] {
    assert!(decoded.is_revoked(&id1));
    assert!(!decoded.contains(&id1));
    assert!(decoded.get(&id1).is_none());
    assert_eq!(decoded.resolve_key(&id1), Err(IntegrityError::RevokedKey(id1)));
    assert!(decoded.contains(&id2));
    assert_eq!(decoded.get(&id2), Some(&pk2));
    assert_eq!(decoded.len(), 1);
  }
}

#[cfg(feature = "ledger")]
fn make_ledger_entry(seq: u64, prev_hash: Blake3Hash, payload_hash: Blake3Hash, kind: &str) -> LedgerEntry {
  let mut h = Blake3Hasher::new();
  h.update(b"cordis:integrity:ledger:v1\0").update(&seq.to_le_bytes()).update(prev_hash.as_bytes()).update(payload_hash.as_bytes()).update_len_prefixed(kind.as_bytes());
  LedgerEntry { seq, prev_hash, payload_hash, kind: kind.to_owned(), entry_hash: h.finalize() }
}

#[cfg(feature = "ledger")]
#[test]
fn ledger_verify_rejects_evicted_count_u64_max_sequence_overflow() {
  let anchor = blake3_hash(b"max-evicted-anchor");
  let e0 = make_ledger_entry(u64::MAX, anchor, blake3_hash(b"payload-0"), "boundary.0");
  let e1 = make_ledger_entry(u64::MAX, e0.entry_hash, blake3_hash(b"payload-1"), "boundary.1");
  let wire = encode_postcard(&(u64::MAX, anchor, vec![e0, e1])).expect("encode overflow ledger");
  let ledger: IntegrityLedger = postcard::from_bytes(&wire).expect("raw deserialize overflow ledger");
  assert_eq!(ledger.evicted_count(), u64::MAX);
  assert_eq!(ledger.len(), 2);

  let expected = IntegrityError::SequenceMismatch { index: 1, expected: u64::MAX, actual: u64::MAX };
  assert_eq!(ledger.verify(), Err(expected.clone()));
  assert_eq!(IntegrityLedger::from_postcard_verified(&wire), Err(expected));
}

#[cfg(all(feature = "ledger", feature = "pqc"))]
#[test]
fn ledger_checkpoint_serde_layout_matches_signed_envelope_and_postcard_codec() {
  let kp = MlDsa65Keypair::from_seed(&[0x55u8; ML_DSA_65_SEED_LEN]);
  let mut ledger = IntegrityLedger::new();
  ledger.append("boot", blake3_hash(b"genesis"));
  ledger.append("config.apply", blake3_hash(b"rev-2"));

  let checkpoint = ledger.sign_checkpoint_deterministic(kp.secret_key()).expect("sign checkpoint");

  // 1. Byte-for-byte equality between LedgerCheckpoint::to_postcard and generic postcard encoding.
  let to_postcard_wire = checkpoint.to_postcard().expect("LedgerCheckpoint::to_postcard");
  let generic_wire = encode_postcard(&checkpoint).expect("encode_postcard(&checkpoint)");
  let trait_wire = <LedgerCheckpoint as PostcardCodec>::to_postcard(&checkpoint).expect("PostcardCodec::to_postcard");
  assert_eq!(to_postcard_wire, generic_wire);
  assert_eq!(to_postcard_wire, trait_wire);

  // 2. Cross-decoding in both directions (and as SignedEnvelope<(u64, Blake3Hash)>).
  let from_generic = LedgerCheckpoint::from_postcard(&generic_wire).expect("from_postcard(encode_postcard)");
  assert_eq!(from_generic, checkpoint);
  assert!(ledger.verify_checkpoint(&from_generic, kp.public_key()).is_ok());

  let via_decode_postcard: LedgerCheckpoint = decode_postcard(&to_postcard_wire).expect("decode_postcard(to_postcard)");
  assert_eq!(via_decode_postcard, checkpoint);

  let via_postcard_from_bytes: LedgerCheckpoint = postcard::from_bytes(&to_postcard_wire).expect("postcard::from_bytes(to_postcard)");
  assert_eq!(via_postcard_from_bytes, checkpoint);

  let via_bounded = <LedgerCheckpoint as PostcardCodec>::from_postcard_bounded(&to_postcard_wire).expect("PostcardCodec::from_postcard_bounded");
  assert_eq!(via_bounded, checkpoint);

  let via_envelope: SignedEnvelope<(u64, Blake3Hash)> = decode_postcard(&generic_wire).expect("decode_postcard as SignedEnvelope");
  assert_eq!(via_envelope.version, checkpoint.version);
  assert_eq!(via_envelope.key_id, checkpoint.key_id);
  assert_eq!(via_envelope.body, (checkpoint.entry_count, checkpoint.head_hash));
  assert_eq!(via_envelope.signature, checkpoint.signature);

  // 3. Round-tripping LedgerCheckpoint embedded inside a parent struct via generic postcard codec.
  #[derive(Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
  struct SnapshotBundle {
    label: String,
    checkpoint: LedgerCheckpoint,
    epoch: u64,
  }

  let bundle = SnapshotBundle { label: "nightly-1".to_owned(), checkpoint: checkpoint.clone(), epoch: 42 };
  let bundle_wire = encode_postcard(&bundle).expect("encode parent struct");
  let decoded_bundle: SnapshotBundle = decode_postcard(&bundle_wire).expect("decode parent struct");
  assert_eq!(decoded_bundle, bundle);
  assert!(ledger.verify_checkpoint(&decoded_bundle.checkpoint, kp.public_key()).is_ok());
  assert!(decoded_bundle.checkpoint.verify_signature(kp.public_key()).is_ok());

  // 4. Pre-allocation version check in LedgerCheckpoint::from_postcard remains intact.
  let bad_version_only = encode_postcard(&99u16).unwrap();
  assert!(matches!(
    LedgerCheckpoint::from_postcard(&bad_version_only),
    Err(IntegrityError::Serialization(msg)) if msg.contains("unsupported ledger checkpoint version 99")
  ));
}

#[cfg(feature = "pqc")]
#[test]
fn ml_dsa_65_secret_key_try_to_bytes_zeroizing_and_fail_closed_after_zeroize() {
  use cordis_integrity::pqc::Zeroizing as PqcZeroizing;
  use zeroize::{Zeroize, ZeroizeOnDrop};

  fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
  assert_zeroize_on_drop::<PqcZeroizing<[u8; ML_DSA_65_SECRET_KEY_LEN]>>();

  let kp = MlDsa65Keypair::from_seed(&[0xe1u8; ML_DSA_65_SEED_LEN]);
  let mut sk = kp.secret_key().clone();

  let exported: PqcZeroizing<[u8; ML_DSA_65_SECRET_KEY_LEN]> = sk.try_to_bytes().expect("active secret key exports");
  assert_ne!(&*exported, &[0u8; ML_DSA_65_SECRET_KEY_LEN]);

  let restored = MlDsa65SecretKey::try_from_slice(&*exported).expect("round-trip exported secret key");
  assert_eq!(restored.public_key(), *kp.public_key());
  let sig_orig = sk.sign_deterministic(b"export-parity", b"cordis.export.v1").expect("sign orig");
  let sig_restored = restored.sign_deterministic(b"export-parity", b"cordis.export.v1").expect("sign restored");
  assert_eq!(sig_orig, sig_restored);
  assert!(kp.public_key().verify_strict(b"export-parity", &sig_restored, b"cordis.export.v1").is_ok());

  drop(exported);

  // Zeroized secret key must fail closed instead of returning all-zero bytes.
  sk.zeroize();
  assert!(matches!(sk.try_to_bytes(), Err(IntegrityError::InvalidKey(msg)) if msg.contains("zeroized")));
  assert!(matches!(sk.sign_deterministic(b"export-parity", b"cordis.export.v1"), Err(IntegrityError::InvalidKey(_))));
}

#[cfg(all(feature = "ledger", feature = "pqc"))]
#[test]
fn signed_envelope_ref_and_checkpoint_zero_clone_encode_and_verify() {
  let kp = MlDsa65Keypair::from_seed(&[0xe2u8; ML_DSA_65_SEED_LEN]);
  let other_kp = MlDsa65Keypair::from_seed(&[0xe3u8; ML_DSA_65_SEED_LEN]);
  let mut store = TrustStore::new();
  let key_id = store.insert(kp.public_key().clone()).unwrap();

  let mut ledger = IntegrityLedger::new();
  ledger.append("init", blake3_hash(b"zero"));
  ledger.append("commit", blake3_hash(b"one"));
  let checkpoint = ledger.sign_checkpoint_deterministic(kp.secret_key()).expect("sign checkpoint");

  // LedgerCheckpoint wire bytes match owned SignedEnvelope byte-for-byte.
  let cp_wire = checkpoint.to_postcard().expect("encode LedgerCheckpoint");
  let owned_env: SignedEnvelope<(u64, Blake3Hash)> = decode_postcard(&cp_wire).expect("decode owned SignedEnvelope");
  let owned_wire = owned_env.to_postcard().expect("encode owned SignedEnvelope");
  assert_eq!(cp_wire, owned_wire);

  // Valid verification via LedgerCheckpoint and SignedEnvelope.
  assert!(checkpoint.verify_signature(kp.public_key()).is_ok());
  assert!(checkpoint.verify_signature_with_trust_store(&store).is_ok());
  assert!(
    owned_env
      .verify_signature(LEDGER_CHECKPOINT_VERSION, kp.public_key(), |v, k, (n, head)| LedgerCheckpoint::signing_payload(v, *n, head, k), b"cordis:integrity:ledger-checkpoint:v1", "ledger checkpoint",)
      .is_ok()
  );
  assert_eq!(
    owned_env.verify_with_trust_store(
      LEDGER_CHECKPOINT_VERSION,
      &store,
      |v, k, (n, head)| LedgerCheckpoint::signing_payload(v, *n, head, k),
      b"cordis:integrity:ledger-checkpoint:v1",
      "ledger checkpoint",
    ),
    Ok(key_id)
  );

  // Tampered checkpoint head and signature are rejected by both direct and trust-store verification.
  let mut tampered_head = checkpoint.clone();
  tampered_head.head_hash = blake3_hash(b"tampered-head");
  assert_eq!(tampered_head.verify_signature(kp.public_key()), Err(IntegrityError::VerificationFailed));
  assert_eq!(tampered_head.verify_signature_with_trust_store(&store), Err(IntegrityError::VerificationFailed));

  let mut tampered_sig = checkpoint.clone();
  let mut sig_bytes = *tampered_sig.signature.as_bytes();
  sig_bytes[ML_DSA_65_SIGNATURE_LEN - 1] ^= 0x01;
  tampered_sig.signature = MlDsa65Signature::from_bytes(sig_bytes);
  assert_eq!(tampered_sig.verify_signature(kp.public_key()), Err(IntegrityError::VerificationFailed));
  assert_eq!(tampered_sig.verify_signature_with_trust_store(&store), Err(IntegrityError::VerificationFailed));
  assert_eq!(checkpoint.verify_signature(other_kp.public_key()), Err(IntegrityError::VerificationFailed));

  assert!(store.revoke(key_id));
  assert_eq!(checkpoint.verify_signature_with_trust_store(&store), Err(IntegrityError::RevokedKey(key_id)));
}

#[cfg(feature = "ledger")]
#[test]
fn ledger_verify_rejects_evicted_count_u64_max_single_entry_and_total_count_overflow() {
  let anchor = blake3_hash(b"u64-max-single-entry-anchor");

  // 1. evicted_count == u64::MAX with 1 structurally valid entry (seq == u64::MAX) overflows total_count.
  let e_max = make_ledger_entry(u64::MAX, anchor, blake3_hash(b"payload-max"), "overflow.single");
  let single_wire = encode_postcard(&(u64::MAX, anchor, vec![e_max])).expect("encode single-entry overflow ledger");
  let single_max: IntegrityLedger = postcard::from_bytes(&single_wire).expect("raw deserialize single overflow");
  assert_eq!(single_max.evicted_count(), u64::MAX);
  assert_eq!(single_max.len(), 1);
  assert_eq!(single_max.get(u64::MAX).expect("entry at u64::MAX").seq, u64::MAX);

  let expected_single = IntegrityError::SequenceMismatch { index: 1, expected: u64::MAX, actual: u64::MAX };
  assert_eq!(single_max.verify(), Err(expected_single.clone()));
  assert_eq!(IntegrityLedger::from_postcard_verified(&single_wire), Err(expected_single));

  // 2. evicted_count == u64::MAX - 1 with 1 entry reaches total_count == u64::MAX (valid boundary),
  //    but a forged 2nd entry overflows total_count and is rejected.
  let e_ok = make_ledger_entry(u64::MAX - 1, anchor, blake3_hash(b"payload-ok"), "boundary.ok");
  let valid_near_max_wire = encode_postcard(&(u64::MAX - 1, anchor, vec![e_ok.clone()])).expect("encode valid near-max");
  let near_max = IntegrityLedger::from_postcard_verified(&valid_near_max_wire).expect("total_count == u64::MAX is valid");
  assert_eq!(near_max.total_count(), u64::MAX);
  assert!(near_max.verify().is_ok());

  let e_over = make_ledger_entry(u64::MAX, e_ok.entry_hash, blake3_hash(b"payload-overflow"), "boundary.overflow");
  let pair_wire = encode_postcard(&(u64::MAX - 1, anchor, vec![e_ok, e_over])).expect("encode pair overflow ledger");
  let pair_overflow: IntegrityLedger = postcard::from_bytes(&pair_wire).expect("raw deserialize pair overflow");
  assert_eq!(pair_overflow.len(), 2);
  let expected_pair = IntegrityError::SequenceMismatch { index: 2, expected: u64::MAX, actual: u64::MAX };
  assert_eq!(pair_overflow.verify(), Err(expected_pair.clone()));
  assert_eq!(IntegrityLedger::from_postcard_verified(&pair_wire), Err(expected_pair));
}

#[cfg(feature = "pqc")]
#[test]
fn zeroizing_vec_u8_supports_alloc_and_transparent_serde() {
  use cordis_integrity::pqc::Zeroizing as PqcZeroizing;

  let raw = vec![0x11u8, 0x22, 0x33, 0x44, 0x55];
  let secret: PqcZeroizing<Vec<u8>> = PqcZeroizing::new(raw.clone());

  let wire_zeroizing = encode_postcard(&secret).expect("encode Zeroizing<Vec<u8>>");
  let wire_plain = encode_postcard(&raw).expect("encode Vec<u8>");
  assert_eq!(wire_zeroizing, wire_plain, "Zeroizing<Vec<u8>> must serialize transparently");

  let decoded: PqcZeroizing<Vec<u8>> = decode_postcard(&wire_zeroizing).expect("decode Zeroizing<Vec<u8>>");
  assert_eq!(&*decoded, &raw);
}

#[cfg(all(feature = "pqc", not(target_arch = "wasm32")))]
#[test]
fn trust_store_load_from_path_handles_file_dir_revocation_oversized_and_symlinks() {
  use cordis_integrity::{MlDsa65Keypair, TrustStore};
  use std::fs;
  use std::time::{SystemTime, UNIX_EPOCH};

  let unique = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
  let root = std::env::temp_dir().join(format!("cordis-integrity-trust-store-{}-{unique}", std::process::id()));
  fs::create_dir_all(&root).unwrap();

  let kp1 = MlDsa65Keypair::generate().unwrap();
  let kp2 = MlDsa65Keypair::generate().unwrap();
  let key1_path = root.join("key1.pub");
  fs::write(&key1_path, kp1.public_key().to_bytes()).unwrap();

  let single = TrustStore::load_from_path(&key1_path).expect("load single raw key file");
  assert_eq!(single.len(), 1);
  assert!(single.contains(&kp1.public_key().key_id()));

  let keys_dir = root.join("keys");
  fs::create_dir_all(&keys_dir).unwrap();
  fs::write(keys_dir.join("a.pub"), kp1.public_key().to_bytes()).unwrap();
  fs::write(keys_dir.join("b.pub"), encode_postcard(kp2.public_key()).unwrap()).unwrap();
  let mut loaded_dir = TrustStore::load_from_path(&keys_dir).expect("load key directory");
  assert_eq!(loaded_dir.len(), 2);
  assert!(loaded_dir.contains(&kp1.public_key().key_id()));
  assert!(loaded_dir.contains(&kp2.public_key().key_id()));
  assert!(loaded_dir.revoke(kp1.public_key().key_id()));
  assert!(loaded_dir.is_revoked(&kp1.public_key().key_id()));

  let oversized_path = root.join("oversized.pub");
  fs::write(&oversized_path, vec![0u8; TrustStore::DEFAULT_MAX_TRUST_STORE_FILE_BYTES + 1]).unwrap();
  assert!(matches!(TrustStore::load_from_path(&oversized_path), Err(IntegrityError::LimitExceeded { .. })));

  #[cfg(unix)]
  {
    let symlink_file = root.join("link.pub");
    std::os::unix::fs::symlink(&key1_path, &symlink_file).unwrap();
    assert!(matches!(TrustStore::load_from_path(&symlink_file), Err(IntegrityError::Io { .. })));

    let symlink_dir = root.join("link-dir");
    std::os::unix::fs::symlink(&keys_dir, &symlink_dir).unwrap();
    assert!(matches!(TrustStore::load_from_path(&symlink_dir), Err(IntegrityError::Io { .. })));
  }

  let _ = fs::remove_dir_all(&root);
}

#[cfg(feature = "ledger")]
#[test]
fn ledger_write_serialize_and_reopen_limits_stay_consistent() {
  // 1. with_max_entries clamps to 1..=DEFAULT_LEDGER_MAX_ENTRIES so default writes always reopen.
  let clamped_high = IntegrityLedger::with_max_entries(DEFAULT_LEDGER_MAX_ENTRIES + 50_000);
  assert_eq!(clamped_high.max_entries(), DEFAULT_LEDGER_MAX_ENTRIES);
  assert_eq!(clamped_high.limits(), LedgerLimits::default());

  // 2. try_append and append_postcard reject oversized kind without mutating the ledger.
  let mut ledger = IntegrityLedger::new();
  let exact_kind = "k".repeat(DEFAULT_LEDGER_MAX_KIND_BYTES);
  let over_kind = "k".repeat(DEFAULT_LEDGER_MAX_KIND_BYTES + 1);
  assert!(ledger.try_append(exact_kind.clone(), blake3_hash(b"ok")).is_ok());
  let head_before = ledger.head();
  assert_eq!(
    ledger.try_append(over_kind.clone(), blake3_hash(b"bad")),
    Err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: DEFAULT_LEDGER_MAX_KIND_BYTES, actual: DEFAULT_LEDGER_MAX_KIND_BYTES + 1 })
  );
  assert_eq!(
    ledger.append_postcard(over_kind, &42u32),
    Err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: DEFAULT_LEDGER_MAX_KIND_BYTES, actual: DEFAULT_LEDGER_MAX_KIND_BYTES + 1 })
  );
  assert_eq!(ledger.len(), 1);
  assert_eq!(ledger.head(), head_before);

  // 3. Infallible append clamps oversized UTF-8 kind on a valid char boundary and still reopens cleanly.
  let utf8_over = "é".repeat(DEFAULT_LEDGER_MAX_KIND_BYTES); // 2 bytes each => 2048 bytes
  let appended = ledger.append(utf8_over, blake3_hash(b"utf8"));
  assert!(appended.kind.len() <= DEFAULT_LEDGER_MAX_KIND_BYTES);
  assert_eq!(appended.kind.len(), DEFAULT_LEDGER_MAX_KIND_BYTES);
  let wire = ledger.to_postcard().expect("serialize clamped ledger");
  let reopened = IntegrityLedger::from_postcard_verified(&wire).expect("reopen clamped ledger");
  assert_eq!(reopened, ledger);

  // 4. to_postcard rejects ledgers exceeding configured max_bytes so un-reopenable bytes are never emitted.
  let tight = LedgerLimits { max_entries: 16, max_bytes: 256, max_kind_bytes: 64 };
  let mut tight_ledger = IntegrityLedger::with_limits(tight);
  assert_eq!(tight_ledger.limits(), tight);
  assert_eq!(tight_ledger.try_append("x".repeat(65), blake3_hash(b"over-custom-kind")), Err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: 64, actual: 65 }));
  for i in 0..4u64 {
    tight_ledger.try_append(format!("ev.{i}"), blake3_hash(&i.to_le_bytes())).unwrap();
  }
  assert!(matches!(tight_ledger.to_postcard(), Err(IntegrityError::LimitExceeded { kind: "ledger bytes", limit: 256, .. })));

  // 5. Custom limits round-trip with from_postcard_verified_with_limits (including relaxed kind cap).
  let custom = LedgerLimits { max_entries: 8, max_bytes: 64 * 1024, max_kind_bytes: 2048 };
  let mut custom_ledger = IntegrityLedger::with_limits(custom);
  custom_ledger.try_append("c".repeat(1500), blake3_hash(b"custom-kind")).expect("custom kind accepted");
  let custom_wire = custom_ledger.to_postcard().expect("serialize custom ledger");
  // Default decode rejects the 1500-byte kind, while matching custom limits reopen cleanly.
  assert_eq!(IntegrityLedger::from_postcard_verified(&custom_wire), Err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: DEFAULT_LEDGER_MAX_KIND_BYTES, actual: 1500 }));
  let custom_reopened = IntegrityLedger::from_postcard_verified_with_limits(&custom_wire, custom).expect("reopen with custom limits");
  assert_eq!(custom_reopened, custom_ledger);
  assert_eq!(custom_reopened.limits(), custom);

  // Tighter custom max_entries rejects on decode.
  let mut two_entries = IntegrityLedger::with_limits(LedgerLimits { max_entries: 4, max_bytes: 8192, max_kind_bytes: 64 });
  two_entries.try_append("a", blake3_hash(b"1")).unwrap();
  two_entries.try_append("b", blake3_hash(b"2")).unwrap();
  let two_wire = two_entries.to_postcard().unwrap();
  assert_eq!(
    IntegrityLedger::from_postcard_verified_with_limits(&two_wire, LedgerLimits { max_entries: 1, max_bytes: 8192, max_kind_bytes: 64 }),
    Err(IntegrityError::LimitExceeded { kind: "ledger entries", limit: 1, actual: 2 })
  );

  // 6. Standalone LedgerEntry deserialization also enforces DEFAULT_LEDGER_MAX_KIND_BYTES.
  let valid_entry = LedgerEntry { seq: 0, prev_hash: Blake3Hash::ZERO, payload_hash: Blake3Hash::ZERO, kind: exact_kind, entry_hash: Blake3Hash::ZERO };
  let valid_entry_wire = encode_postcard(&valid_entry).unwrap();
  assert_eq!(decode_postcard::<LedgerEntry>(&valid_entry_wire).unwrap(), valid_entry);

  let bad_entry = LedgerEntry { seq: 0, prev_hash: Blake3Hash::ZERO, payload_hash: Blake3Hash::ZERO, kind: "k".repeat(DEFAULT_LEDGER_MAX_KIND_BYTES + 1), entry_hash: Blake3Hash::ZERO };
  let bad_entry_wire = encode_postcard(&bad_entry).unwrap();
  assert!(decode_postcard::<LedgerEntry>(&bad_entry_wire).is_err());
  assert!(postcard::from_bytes::<LedgerEntry>(&bad_entry_wire).is_err());
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_deserialization_and_mutations_enforce_strict_element_caps() {
  use serde::Deserialize;
  use serde::de::{self, DeserializeSeed, Deserializer, SeqAccess, Visitor};

  // 1. Real postcard-encoded oversized revocation list (> DEFAULT_MAX_TRUST_STORE_REVOKED) is rejected.
  let over_revoked_count = TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED + 1;
  let over_revoked: Vec<Blake3Hash> = (0..over_revoked_count as u64).map(|i| blake3_hash(&i.to_le_bytes())).collect();
  let over_revoked_wire = encode_postcard(&(Vec::<MlDsa65PublicKey>::new(), &over_revoked)).expect("encode oversized revoked list");
  assert_eq!(
    TrustStore::from_postcard(&over_revoked_wire),
    Err(IntegrityError::LimitExceeded { kind: "trust store revocations", limit: TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED, actual: over_revoked_count })
  );
  assert!(decode_postcard::<TrustStore>(&over_revoked_wire).is_err());
  assert!(postcard::from_bytes::<TrustStore>(&over_revoked_wire).is_err());

  // Exact DEFAULT_MAX_TRUST_STORE_REVOKED round-trips cleanly.
  let exact_revoked_wire = encode_postcard(&(Vec::<MlDsa65PublicKey>::new(), &over_revoked[..TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED])).unwrap();
  let exact_store = TrustStore::from_postcard(&exact_revoked_wire).expect("exact revocation cap succeeds");
  assert!(exact_store.is_revoked(&over_revoked[0]));
  assert!(exact_store.is_revoked(&over_revoked[TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED - 1]));
  assert!(exact_store.to_postcard().unwrap().len() <= DEFAULT_MAX_POSTCARD_BYTES);

  // 2. Real postcard-encoded oversized public key list (> DEFAULT_MAX_TRUST_STORE_KEYS) is rejected.
  let kp = MlDsa65Keypair::from_seed(&[0x55u8; ML_DSA_65_SEED_LEN]);
  let pk_wire = encode_postcard(kp.public_key()).unwrap();
  let over_keys_count = TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS + 1;
  let mut over_keys_wire = Vec::with_capacity(8 + pk_wire.len() * over_keys_count);
  over_keys_wire.extend_from_slice(&encode_postcard(&over_keys_count).unwrap());
  for _ in 0..over_keys_count {
    over_keys_wire.extend_from_slice(&pk_wire);
  }
  over_keys_wire.push(0x00); // 0 revoked hashes
  assert!(over_keys_wire.len() <= DEFAULT_MAX_POSTCARD_BYTES, "oversized key sequence must fit under 4 MiB so element cap is what rejects it");
  assert_eq!(TrustStore::from_postcard(&over_keys_wire), Err(IntegrityError::LimitExceeded { kind: "trust store keys", limit: TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, actual: over_keys_count }));
  assert!(decode_postcard::<TrustStore>(&over_keys_wire).is_err());
  assert!(postcard::from_bytes::<TrustStore>(&over_keys_wire).is_err());

  // 3. Oversized raw byte buffer (> DEFAULT_MAX_POSTCARD_BYTES) returns LimitExceeded.
  let oversized_buf = vec![0u8; DEFAULT_MAX_POSTCARD_BYTES + 1];
  assert_eq!(TrustStore::from_postcard(&oversized_buf), Err(IntegrityError::LimitExceeded { kind: "trust store bytes", limit: DEFAULT_MAX_POSTCARD_BYTES, actual: DEFAULT_MAX_POSTCARD_BYTES + 1 }));

  // 4. Local revoke is lossless even at capacity: removes active key, records revocation, and blocks re-insertion.
  let mut store = exact_store;
  let kp_id = kp.public_key().key_id();
  store.insert(kp.public_key().clone()).unwrap();
  assert!(store.contains(&kp_id));
  assert!(store.revoke(kp_id));
  assert!(!store.contains(&kp_id));
  assert!(store.is_revoked(&kp_id));
  assert!(matches!(store.insert(kp.public_key().clone()), Err(IntegrityError::InvalidKey(_))));

  // 5. Forged SeqAccess::size_hint on TrustStore::deserialize rejects before reading any element.
  #[derive(Debug)]
  struct HintErr(String);
  impl std::fmt::Display for HintErr {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
      f.write_str(&self.0)
    }
  }
  impl std::error::Error for HintErr {}
  impl de::Error for HintErr {
    fn custom<T: std::fmt::Display>(msg: T) -> Self {
      Self(msg.to_string())
    }
  }
  struct HugeHintSeq(usize);
  impl<'de> SeqAccess<'de> for HugeHintSeq {
    type Error = HintErr;
    fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, _seed: T) -> Result<Option<T::Value>, Self::Error> {
      panic!("TrustStore visitor must reject oversized size_hint before reading elements");
    }
    fn size_hint(&self) -> Option<usize> {
      Some(self.0)
    }
  }
  struct HugeHintInnerDe(usize);
  impl<'de> Deserializer<'de> for HugeHintInnerDe {
    type Error = HintErr;
    fn deserialize_any<V: Visitor<'de>>(self, _v: V) -> Result<V::Value, Self::Error> {
      unreachable!()
    }
    fn deserialize_seq<V: Visitor<'de>>(self, v: V) -> Result<V::Value, Self::Error> {
      v.visit_seq(HugeHintSeq(self.0))
    }
    serde::forward_to_deserialize_any! {
      bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf option unit
      unit_struct newtype_struct tuple tuple_struct map struct enum identifier ignored_any
    }
  }
  struct TupleSeq {
    hint: usize,
    idx: usize,
  }
  impl<'de> SeqAccess<'de> for TupleSeq {
    type Error = HintErr;
    fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, seed: T) -> Result<Option<T::Value>, Self::Error> {
      let cur = self.idx;
      self.idx += 1;
      match cur {
        0 => seed.deserialize(HugeHintInnerDe(self.hint)).map(Some),
        _ => Ok(None),
      }
    }
  }
  struct TupleDe(usize);
  impl<'de> Deserializer<'de> for TupleDe {
    type Error = HintErr;
    fn deserialize_any<V: Visitor<'de>>(self, _v: V) -> Result<V::Value, Self::Error> {
      unreachable!()
    }
    fn deserialize_tuple<V: Visitor<'de>>(self, _len: usize, v: V) -> Result<V::Value, Self::Error> {
      v.visit_seq(TupleSeq { hint: self.0, idx: 0 })
    }
    serde::forward_to_deserialize_any! {
      bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string bytes byte_buf option unit
      unit_struct newtype_struct seq tuple_struct map struct enum identifier ignored_any
    }
  }
  assert!(TrustStore::deserialize(TupleDe(TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS + 1)).is_err());
  assert!(TrustStore::deserialize(TupleDe(usize::MAX)).is_err());
}

#[cfg(feature = "ledger")]
#[test]
fn ledger_append_paths_reject_u64_max_sequence_overflow_without_mutating() {
  let anchor = blake3_hash(b"u64-max-append-anchor");

  // 1. evicted_count == u64::MAX (0 entries): all append paths reject without mutating.
  let max_seed_wire = encode_postcard(&(u64::MAX, anchor, Vec::<LedgerEntry>::new())).expect("encode u64::MAX seed");
  let mut at_max: IntegrityLedger = postcard::from_bytes(&max_seed_wire).expect("raw deserialize u64::MAX seed");
  assert_eq!(at_max.try_append("over.try", blake3_hash(b"p0")), Err(IntegrityError::SequenceMismatch { index: 0, expected: u64::MAX, actual: u64::MAX }));
  assert_eq!(at_max.append_postcard("over.postcard", &1u32), Err(IntegrityError::SequenceMismatch { index: 0, expected: u64::MAX, actual: u64::MAX }));
  assert_eq!(at_max.len(), 0);
  assert_eq!(at_max.evicted_count(), u64::MAX);
  assert_eq!(at_max.head(), anchor);
  let mut at_max_panic = at_max.clone();
  assert!(
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
      at_max_panic.append("over.infallible", blake3_hash(b"p1"));
    }))
    .is_err()
  );
  assert_eq!(at_max_panic.len(), 0);

  // 2. evicted_count == u64::MAX - 1: first append reaches total_count == u64::MAX cleanly,
  //    and subsequent appends reject without emitting duplicate u64::MAX sequence numbers.
  let near_max_wire = encode_postcard(&(u64::MAX - 1, anchor, Vec::<LedgerEntry>::new())).expect("encode near-max seed");
  let mut near_max: IntegrityLedger = postcard::from_bytes(&near_max_wire).expect("raw deserialize near-max");
  let last_entry = near_max.try_append("boundary.last", blake3_hash(b"last-ok")).expect("seq u64::MAX - 1 succeeds").clone();
  assert_eq!(last_entry.seq, u64::MAX - 1);
  assert_eq!(near_max.total_count(), u64::MAX);
  assert!(near_max.verify().is_ok());

  let head_at_max = near_max.head();
  assert_eq!(near_max.try_append("boundary.over", blake3_hash(b"over")), Err(IntegrityError::SequenceMismatch { index: 1, expected: u64::MAX, actual: u64::MAX }));
  assert_eq!(near_max.append_postcard("boundary.over.pc", &"x"), Err(IntegrityError::SequenceMismatch { index: 1, expected: u64::MAX, actual: u64::MAX }));
  assert_eq!(near_max.len(), 1);
  assert_eq!(near_max.evicted_count(), u64::MAX - 1);
  assert_eq!(near_max.head(), head_at_max);
  assert!(near_max.verify().is_ok());

  let mut near_max_panic = near_max.clone();
  assert!(
    std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
      near_max_panic.append("boundary.over.infallible", blake3_hash(b"over2"));
    }))
    .is_err()
  );
  assert_eq!(near_max_panic.len(), 1);
  assert_eq!(near_max_panic.head(), head_at_max);

  // 3. Ring-buffer eviction at max_entries == 1 near u64::MAX:
  //    evicting from u64::MAX - 2 -> u64::MAX - 1 succeeds; the next append rejects without evicting.
  let e_prev = make_ledger_entry(u64::MAX - 2, anchor, blake3_hash(b"e-prev"), "ring.prev");
  let ring_wire = encode_postcard(&(u64::MAX - 2, anchor, vec![e_prev.clone()])).expect("encode ring seed");
  let limits = LedgerLimits { max_entries: 1, ..LedgerLimits::default() };
  let mut ring = IntegrityLedger::from_postcard_verified_with_limits(&ring_wire, limits).expect("verify ring seed");
  let evicted_push = ring.append_postcard("ring.last", &99u64).expect("final eviction to total_count == u64::MAX succeeds").clone();
  assert_eq!(evicted_push.seq, u64::MAX - 1);
  assert_eq!(ring.evicted_count(), u64::MAX - 1);
  assert_eq!(ring.anchor_prev_hash(), e_prev.entry_hash);
  assert_eq!(ring.total_count(), u64::MAX);
  assert!(ring.verify().is_ok());

  assert_eq!(ring.try_append("ring.overflow", blake3_hash(b"nope")), Err(IntegrityError::SequenceMismatch { index: 1, expected: u64::MAX, actual: u64::MAX }));
  assert_eq!(ring.evicted_count(), u64::MAX - 1);
  assert_eq!(ring.anchor_prev_hash(), e_prev.entry_hash);
  assert_eq!(ring.head(), evicted_push.entry_hash);
  assert!(ring.verify().is_ok());
}

#[cfg(all(feature = "ledger", feature = "pqc"))]
#[test]
fn ledger_mutation_invalidates_cached_verification_and_guards_sign_checkpoint() {
  let kp = MlDsa65Keypair::from_seed(&[0xf1u8; ML_DSA_65_SEED_LEN]);
  let anchor = blake3_hash(b"verified-cache-anchor");

  // 1. Valid ledger at total_count == u64::MAX verifies and signs a checkpoint; rejected overflow leaves it intact and valid.
  let e_last = make_ledger_entry(u64::MAX - 1, anchor, blake3_hash(b"last"), "boundary.last");
  let valid_wire = encode_postcard(&(u64::MAX - 1, anchor, vec![e_last])).expect("encode boundary ledger");
  let mut ledger = IntegrityLedger::from_postcard_verified(&valid_wire).expect("verified boundary ledger");
  let cp = ledger.sign_checkpoint_deterministic(kp.secret_key()).expect("sign checkpoint at u64::MAX");
  assert_eq!(cp.entry_count, u64::MAX);
  assert!(ledger.verify_checkpoint(&cp, kp.public_key()).is_ok());
  assert!(ledger.try_append("overflow", blake3_hash(b"bad")).is_err());
  assert!(ledger.verify_checkpoint(&cp, kp.public_key()).is_ok());

  // 2. Deserialized overflowed/corrupted ledger can never be signed even after failed mutation attempts.
  let e0 = make_ledger_entry(u64::MAX, anchor, blake3_hash(b"p0"), "corrupt.0");
  let corrupt_wire = encode_postcard(&(u64::MAX, anchor, vec![e0])).expect("encode corrupt overflow");
  let mut corrupt: IntegrityLedger = postcard::from_bytes(&corrupt_wire).expect("raw deserialize corrupt");
  assert!(matches!(corrupt.try_append("corrupt.1", blake3_hash(b"p1")), Err(IntegrityError::SequenceMismatch { .. })));
  assert!(matches!(corrupt.sign_checkpoint_deterministic(kp.secret_key()), Err(IntegrityError::SequenceMismatch { .. })));
  #[cfg(not(target_arch = "wasm32"))]
  assert!(matches!(corrupt.sign_checkpoint(kp.secret_key()), Err(IntegrityError::SequenceMismatch { .. })));

  // 3. Valid mutations across append / try_append / append_postcard re-verify cleanly on subsequent checkpoint signing.
  let mut live = IntegrityLedger::new();
  let cp0 = live.sign_checkpoint_deterministic(kp.secret_key()).expect("sign empty");
  assert_eq!(cp0.entry_count, 0);
  live.append("m.append", blake3_hash(b"1"));
  let cp1 = live.sign_checkpoint_deterministic(kp.secret_key()).expect("sign after append");
  assert_eq!(cp1.entry_count, 1);
  assert!(live.verify_checkpoint(&cp1, kp.public_key()).is_ok());

  live.try_append("m.try_append", blake3_hash(b"2")).unwrap();
  let cp2 = live.sign_checkpoint_deterministic(kp.secret_key()).expect("sign after try_append");
  assert_eq!(cp2.entry_count, 2);
  assert!(live.verify_checkpoint(&cp2, kp.public_key()).is_ok());

  live.append_postcard("m.append_postcard", &3u32).unwrap();
  let cp3 = live.sign_checkpoint_deterministic(kp.secret_key()).expect("sign after append_postcard");
  assert_eq!(cp3.entry_count, 3);
  assert!(live.verify_checkpoint(&cp3, kp.public_key()).is_ok());
}

#[cfg(all(feature = "pqc", unix))]
#[test]
fn trust_store_load_from_path_rejects_in_directory_symlinks() {
  use std::fs;
  use std::os::unix::fs::symlink;
  use std::time::{SystemTime, UNIX_EPOCH};

  let unique = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
  let root = std::env::temp_dir().join(format!("cordis-integrity-dir-symlinks-{}-{unique}", std::process::id()));
  fs::create_dir_all(&root).unwrap();

  let kp = MlDsa65Keypair::from_seed(&[0xf2u8; ML_DSA_65_SEED_LEN]);
  let outside_key = root.join("outside.pub");
  fs::write(&outside_key, kp.public_key().to_bytes()).unwrap();

  let assert_symlink_rejected = |dir: &std::path::Path, label: &str| {
    let res = TrustStore::load_from_path(dir);
    assert!(matches!(res, Err(IntegrityError::Io { ref message, .. }) if message.contains("symlink")), "{label}: expected symlink Io error, got {res:?}");
  };

  // 1. Directory with a valid .pub file and an in-directory .pub symlink pointing outside.
  let dir_ext = root.join("dir-ext-pub");
  fs::create_dir_all(&dir_ext).unwrap();
  fs::write(dir_ext.join("valid.pub"), kp.public_key().to_bytes()).unwrap();
  symlink(&outside_key, dir_ext.join("escaped.pub")).unwrap();
  assert_symlink_rejected(&dir_ext, "in-directory .pub symlink to outside file");

  // 2. Directory with an in-directory .pk symlink pointing to a sibling regular file.
  let dir_pk = root.join("dir-int-pk");
  fs::create_dir_all(&dir_pk).unwrap();
  let target_pk = dir_pk.join("real.pk");
  fs::write(&target_pk, kp.public_key().to_bytes()).unwrap();
  symlink(&target_pk, dir_pk.join("alias.pk")).unwrap();
  assert_symlink_rejected(&dir_pk, "in-directory .pk symlink");

  // 3. Directory with an in-directory .trust.postcard symlink.
  let dir_bundle = root.join("dir-bundle");
  fs::create_dir_all(&dir_bundle).unwrap();
  let outside_bundle = root.join("outside.trust.postcard");
  let store = TrustStore::new().with_key(kp.public_key().clone());
  fs::write(&outside_bundle, store.to_postcard().unwrap()).unwrap();
  symlink(&outside_bundle, dir_bundle.join("linked.trust.postcard")).unwrap();
  assert_symlink_rejected(&dir_bundle, "in-directory .trust.postcard symlink");

  // 4. Directory with a dangling .pub symlink.
  let dir_dangling = root.join("dir-dangling");
  fs::create_dir_all(&dir_dangling).unwrap();
  symlink(root.join("does-not-exist.pub"), dir_dangling.join("dangling.pub")).unwrap();
  assert_symlink_rejected(&dir_dangling, "in-directory dangling .pub symlink");

  // 5. Directory with a symlink named *.pub pointing to a subdirectory (must not be skipped as a dir).
  let dir_sublink = root.join("dir-sublink");
  let subdir = root.join("target-subdir");
  fs::create_dir_all(&dir_sublink).unwrap();
  fs::create_dir_all(&subdir).unwrap();
  symlink(&subdir, dir_sublink.join("subdir.pub")).unwrap();
  assert_symlink_rejected(&dir_sublink, "in-directory .pub symlink to directory");

  let _ = fs::remove_dir_all(&root);
}

#[cfg(all(feature = "pqc", unix))]
#[test]
fn trust_store_load_from_path_rejects_symlink_loops_chains_and_internal_dir_symlinks() {
  use std::fs;
  use std::os::unix::fs::symlink;
  use std::path::{Path, PathBuf};
  use std::time::{SystemTime, UNIX_EPOCH};

  struct TempDirGuard(PathBuf);
  impl Drop for TempDirGuard {
    fn drop(&mut self) {
      let _ = fs::remove_dir_all(&self.0);
    }
  }

  let unique = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
  let root = std::env::temp_dir().join(format!("cordis-integrity-symlink-loops-{}-{unique}", std::process::id()));
  fs::create_dir_all(&root).unwrap();
  let _guard = TempDirGuard(root.clone());

  let kp = MlDsa65Keypair::from_seed(&[0xf3u8; ML_DSA_65_SEED_LEN]);
  let outside_pub = root.join("outside.pub");
  fs::write(&outside_pub, kp.public_key().to_bytes()).unwrap();
  let outside_bundle = root.join("outside.trust.postcard");
  fs::write(&outside_bundle, TrustStore::new().with_key(kp.public_key().clone()).to_postcard().unwrap()).unwrap();
  let outside_dir = root.join("outside-dir");
  fs::create_dir_all(&outside_dir).unwrap();
  fs::write(outside_dir.join("secret.pub"), kp.public_key().to_bytes()).unwrap();

  let assert_symlink_io_err = |path: &Path, label: &str| {
    let res = TrustStore::load_from_path(path);
    assert!(matches!(res, Err(IntegrityError::Io { ref message, .. }) if message.contains("symlink")), "{label}: expected symlink Io error, got {res:?}");
  };

  // 1. In-directory self-referential symlink loop (self_loop.pub -> self_loop.pub).
  let dir_self_loop = root.join("dir-self-loop");
  fs::create_dir_all(&dir_self_loop).unwrap();
  symlink("self_loop.pub", dir_self_loop.join("self_loop.pub")).unwrap();
  assert_symlink_io_err(&dir_self_loop, "in-directory self-referential .pub symlink loop");

  // 2. In-directory mutual 2-cycle symlink loop (cycle_a.pub <-> cycle_b.pub).
  let dir_mutual_loop = root.join("dir-mutual-loop");
  fs::create_dir_all(&dir_mutual_loop).unwrap();
  symlink("cycle_b.pub", dir_mutual_loop.join("cycle_a.pub")).unwrap();
  symlink("cycle_a.pub", dir_mutual_loop.join("cycle_b.pub")).unwrap();
  assert_symlink_io_err(&dir_mutual_loop, "in-directory mutual .pub symlink loop");

  // 3. In-directory self-directory symlink loop with matching extensions (dot_loop.pub -> ., dot_loop.pk -> .).
  let dir_dot_pub = root.join("dir-dot-pub");
  fs::create_dir_all(&dir_dot_pub).unwrap();
  symlink(".", dir_dot_pub.join("dot_loop.pub")).unwrap();
  assert_symlink_io_err(&dir_dot_pub, "in-directory .pub symlink to current directory");

  let dir_dot_pk = root.join("dir-dot-pk");
  fs::create_dir_all(&dir_dot_pk).unwrap();
  symlink(".", dir_dot_pk.join("dot_loop.pk")).unwrap();
  assert_symlink_io_err(&dir_dot_pk, "in-directory .pk symlink to current directory");

  // 4. Top-level symlink loops, dangling symlink, and trailing-slash symlinked directory.
  let top_self = root.join("top-self.pub");
  symlink(&top_self, &top_self).unwrap();
  assert_symlink_io_err(&top_self, "top-level self-referential symlink loop");

  let top_a = root.join("top-a.pub");
  let top_b = root.join("top-b.pub");
  symlink(&top_b, &top_a).unwrap();
  symlink(&top_a, &top_b).unwrap();
  assert_symlink_io_err(&top_a, "top-level mutual symlink loop");

  let top_dangling = root.join("top-dangling.pub");
  symlink(root.join("missing-target.pub"), &top_dangling).unwrap();
  assert_symlink_io_err(&top_dangling, "top-level dangling symlink");

  let top_link_dir = root.join("top-link-dir");
  symlink(&outside_dir, &top_link_dir).unwrap();
  let trailing_slash_link_dir = PathBuf::from(format!("{}/", top_link_dir.display()));
  let trailing_res = TrustStore::load_from_path(&trailing_slash_link_dir);
  assert!(matches!(trailing_res, Err(IntegrityError::Io { .. })), "top-level trailing-slash symlinked directory must fail with Io error, got {trailing_res:?}");

  // 5. In-directory relative symlinks pointing to files and subdirectories INSIDE the root directory.
  let dir_internal_subdir = root.join("dir-internal-subdir");
  let inner_sub = dir_internal_subdir.join("inner");
  fs::create_dir_all(&inner_sub).unwrap();
  fs::write(inner_sub.join("nested.pub"), kp.public_key().to_bytes()).unwrap();
  symlink("inner", dir_internal_subdir.join("alias_dir.pub")).unwrap();
  assert_symlink_io_err(&dir_internal_subdir, "in-directory relative .pub symlink to internal subdirectory");

  let dir_internal_nested = root.join("dir-internal-nested");
  let inner_sub2 = dir_internal_nested.join("inner");
  fs::create_dir_all(&inner_sub2).unwrap();
  fs::write(inner_sub2.join("nested.pub"), kp.public_key().to_bytes()).unwrap();
  symlink("inner/nested.pub", dir_internal_nested.join("nested_link.pub")).unwrap();
  assert_symlink_io_err(&dir_internal_nested, "in-directory relative .pub symlink to internal nested file");

  let dir_internal_sibling = root.join("dir-internal-sibling");
  fs::create_dir_all(&dir_internal_sibling).unwrap();
  fs::write(dir_internal_sibling.join("real.pub"), kp.public_key().to_bytes()).unwrap();
  symlink("real.pub", dir_internal_sibling.join("sibling.pub")).unwrap();
  assert_symlink_io_err(&dir_internal_sibling, "in-directory relative .pub symlink to sibling file");

  // 6. Relative parent-traversal symlinks pointing OUTSIDE the root directory.
  let dir_rel_escape_file = root.join("dir-rel-escape-file");
  fs::create_dir_all(&dir_rel_escape_file).unwrap();
  symlink("../outside.pub", dir_rel_escape_file.join("escape.pub")).unwrap();
  assert_symlink_io_err(&dir_rel_escape_file, "in-directory relative parent-traversal .pub symlink");

  let dir_rel_escape_dir = root.join("dir-rel-escape-dir");
  fs::create_dir_all(&dir_rel_escape_dir).unwrap();
  symlink("../outside-dir", dir_rel_escape_dir.join("escape.trust.postcard")).unwrap();
  assert_symlink_io_err(&dir_rel_escape_dir, "in-directory relative parent-traversal .trust.postcard dir symlink");

  // 7. Chained multi-hop symlinks (both escaping outside and dangling).
  let dir_chain_escape = root.join("dir-chain-escape");
  fs::create_dir_all(&dir_chain_escape).unwrap();
  symlink("../outside.pub", dir_chain_escape.join("mid_hop")).unwrap();
  symlink("mid_hop", dir_chain_escape.join("chain.pub")).unwrap();
  assert_symlink_io_err(&dir_chain_escape, "in-directory chained multi-hop .pub symlink to outside file");

  let dir_chain_dangling = root.join("dir-chain-dangling");
  fs::create_dir_all(&dir_chain_dangling).unwrap();
  symlink("does-not-exist.pk", dir_chain_dangling.join("mid_dangling")).unwrap();
  symlink("mid_dangling", dir_chain_dangling.join("chain_dangling.pk")).unwrap();
  assert_symlink_io_err(&dir_chain_dangling, "in-directory chained dangling .pk symlink");

  // 8. Uppercase and mixed-case extension symlinks must not bypass symlink rejection.
  for (dir_name, target, link_name) in
    [("dir-upper-pub", "../outside.pub", "ESCAPE.PUB"), ("dir-upper-pk", "../outside.pub", "ALIAS.PK"), ("dir-mixed-bundle", "../outside.trust.postcard", "BUNDLE.Trust.Postcard")]
  {
    let d = root.join(dir_name);
    fs::create_dir_all(&d).unwrap();
    symlink(target, d.join(link_name)).unwrap();
    assert_symlink_io_err(&d, link_name);
  }
}

#[cfg(all(feature = "pqc", feature = "ledger", unix))]
#[test]
fn trust_store_load_from_path_confinement_ignores_non_key_symlinks_and_blocks_untrusted_verification() {
  use std::fs;
  use std::os::unix::fs::symlink;
  use std::path::PathBuf;
  use std::time::{SystemTime, UNIX_EPOCH};

  struct TempDirGuard(PathBuf);
  impl Drop for TempDirGuard {
    fn drop(&mut self) {
      let _ = fs::remove_dir_all(&self.0);
    }
  }

  let unique = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
  let root = std::env::temp_dir().join(format!("cordis-integrity-confinement-{}-{unique}", std::process::id()));
  let trust_dir = root.join("trust");
  let outside_dir = root.join("outside");
  let nested_dir = trust_dir.join("nested");
  let nested_pub_dir = trust_dir.join("nested.pub");
  fs::create_dir_all(&trust_dir).unwrap();
  fs::create_dir_all(&outside_dir).unwrap();
  fs::create_dir_all(&nested_dir).unwrap();
  fs::create_dir_all(&nested_pub_dir).unwrap();
  let _guard = TempDirGuard(root.clone());

  let kp_trusted = MlDsa65Keypair::from_seed(&[0xf4u8; ML_DSA_65_SEED_LEN]);
  let kp_outside = MlDsa65Keypair::from_seed(&[0xf5u8; ML_DSA_65_SEED_LEN]);
  let trusted_id = kp_trusted.public_key().key_id();
  let outside_id = kp_outside.public_key().key_id();

  // Place one legitimate trusted key in trust_dir and the untrusted key outside / in subdirectories.
  fs::write(trust_dir.join("trusted.pub"), kp_trusted.public_key().to_bytes()).unwrap();
  let outside_key_path = outside_dir.join("outside.pub");
  fs::write(&outside_key_path, kp_outside.public_key().to_bytes()).unwrap();
  fs::write(nested_dir.join("nested_outside.pub"), kp_outside.public_key().to_bytes()).unwrap();
  fs::write(nested_pub_dir.join("nested_outside.pub"), kp_outside.public_key().to_bytes()).unwrap();

  // Add non-matching-extension symlinks (directory self-loop, mutual loop, dangling, outside escapes).
  // None of these may cause infinite recursion or leak outside keys into the loaded TrustStore.
  symlink(".", trust_dir.join("self_loop")).unwrap();
  symlink("cycle_b", trust_dir.join("cycle_a")).unwrap();
  symlink("cycle_a", trust_dir.join("cycle_b")).unwrap();
  symlink("does-not-exist", trust_dir.join("dangling_note")).unwrap();
  symlink("../outside", trust_dir.join("escape_dir")).unwrap();
  symlink("../outside/outside.pub", trust_dir.join("escape_file")).unwrap();

  let loaded = TrustStore::load_from_path(&trust_dir).expect("non-key symlinks and subdirectories must not recurse or fail load");
  assert_eq!(loaded.len(), 1);
  assert!(loaded.contains(&trusted_id));
  assert!(!loaded.contains(&outside_id));

  // Digest matches a clean TrustStore with only kp_trusted (unaffected by ignored symlinks or outside keys).
  let expected_store = TrustStore::new().with_key(kp_trusted.public_key().clone());
  let digest_domain = b"cordis:integrity:confinement:v1\0";
  assert_eq!(loaded.digest(digest_domain), expected_store.digest(digest_domain));

  // SignedEnvelope and LedgerCheckpoint verification succeed for kp_trusted and reject kp_outside.
  let env_ctx = b"cordis.confinement.env.v1";
  let env_digest = |v: u16, key_id: &Blake3Hash, body: &String| {
    let mut h = Blake3Hasher::new();
    h.update(b"cordis:confinement:env:v1\0").update(&v.to_le_bytes()).update(key_id.as_bytes()).update_len_prefixed(body.as_bytes());
    h.finalize()
  };
  let trusted_env = SignedEnvelope::sign_deterministic(kp_trusted.secret_key(), 1, "manifest-v1".to_owned(), env_digest, env_ctx).unwrap();
  let outside_env = SignedEnvelope::sign_deterministic(kp_outside.secret_key(), 1, "manifest-v1".to_owned(), env_digest, env_ctx).unwrap();
  assert_eq!(trusted_env.verify_with_trust_store(1, &loaded, env_digest, env_ctx, "manifest"), Ok(trusted_id));
  assert_eq!(outside_env.verify_with_trust_store(1, &loaded, env_digest, env_ctx, "manifest"), Err(IntegrityError::UntrustedKey(outside_id)));

  let mut ledger = IntegrityLedger::new();
  ledger.append("manifest.hash", blake3_hash(b"artifact-bytes"));
  let trusted_cp = ledger.sign_checkpoint_deterministic(kp_trusted.secret_key()).unwrap();
  let outside_cp = ledger.sign_checkpoint_deterministic(kp_outside.secret_key()).unwrap();
  assert!(ledger.verify_checkpoint_with_trust_store(&trusted_cp, &loaded).is_ok());
  assert_eq!(ledger.verify_checkpoint_with_trust_store(&outside_cp, &loaded), Err(IntegrityError::UntrustedKey(outside_id)));

  // Attempting to smuggle the outside key via a matching-extension symlink fails the entire load closed.
  symlink("../outside/outside.pub", trust_dir.join("injected.pub")).unwrap();
  let smuggled = TrustStore::load_from_path(&trust_dir);
  assert!(matches!(smuggled, Err(IntegrityError::Io { ref message, .. }) if message.contains("symlink")), "matching-extension symlink to outside key must fail closed, got {smuggled:?}");
}

#[cfg(all(feature = "pqc", unix))]
#[test]
fn trust_store_load_from_path_rejects_fifos_and_trailing_slash_file() {
  use std::fs;
  use std::path::PathBuf;
  use std::process::Command;
  use std::time::{SystemTime, UNIX_EPOCH};

  struct TempDirGuard(PathBuf);
  impl Drop for TempDirGuard {
    fn drop(&mut self) {
      let _ = fs::remove_dir_all(&self.0);
    }
  }

  let unique = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
  let root = std::env::temp_dir().join(format!("cordis-integrity-fifo-{}-{unique}", std::process::id()));
  fs::create_dir_all(&root).unwrap();
  let _guard = TempDirGuard(root.clone());

  let kp = MlDsa65Keypair::from_seed(&[0xf6u8; ML_DSA_65_SEED_LEN]);
  let key_path = root.join("key.pub");
  fs::write(&key_path, kp.public_key().to_bytes()).unwrap();

  // 1. Trailing slash on a regular file must fail closed with Io error.
  let trailing_file = PathBuf::from(format!("{}/", key_path.display()));
  assert!(matches!(TrustStore::load_from_path(&trailing_file), Err(IntegrityError::Io { .. })));

  // 2. Top-level FIFO must fail closed immediately without blocking.
  let top_fifo = root.join("top.pub");
  assert!(Command::new("mkfifo").arg(&top_fifo).status().expect("run mkfifo").success());
  assert!(matches!(TrustStore::load_from_path(&top_fifo), Err(IntegrityError::Serialization(_))));

  // 3. In-directory FIFO with a matching extension must fail closed immediately without blocking.
  let fifo_dir = root.join("fifo-dir");
  fs::create_dir_all(&fifo_dir).unwrap();
  fs::write(fifo_dir.join("valid.pub"), kp.public_key().to_bytes()).unwrap();
  let dir_fifo = fifo_dir.join("pipe.pub");
  assert!(Command::new("mkfifo").arg(&dir_fifo).status().expect("run mkfifo").success());
  assert!(matches!(TrustStore::load_from_path(&fifo_dir), Err(IntegrityError::Io { ref message, .. }) if message.contains("not a regular file")));
}

#[cfg(all(feature = "ledger", feature = "pqc"))]
#[test]
fn ledger_try_push_entry_preserves_verified_state_across_appends_eviction_and_checkpoints() {
  let kp = MlDsa65Keypair::from_seed(&[0xf7u8; ML_DSA_65_SEED_LEN]);
  let mut ledger = IntegrityLedger::with_max_entries(3);
  assert!(ledger.is_verified());

  ledger.append("step.0", blake3_hash(b"zero"));
  assert!(ledger.is_verified());
  let cp0 = ledger.sign_checkpoint_deterministic(kp.secret_key()).expect("sign after append");
  assert!(ledger.is_verified());
  assert!(ledger.verify_checkpoint(&cp0, kp.public_key()).is_ok());

  ledger.try_append("step.1", blake3_hash(b"one")).expect("try_append");
  assert!(ledger.is_verified());
  #[cfg(not(target_arch = "wasm32"))]
  {
    let cp1 = ledger.sign_checkpoint(kp.secret_key()).expect("sign_checkpoint after try_append");
    assert!(ledger.is_verified());
    assert!(ledger.verify_checkpoint(&cp1, kp.public_key()).is_ok());
  }

  ledger.append_postcard("step.2", &42u32).expect("append_postcard");
  assert!(ledger.is_verified());

  // Ring-buffer eviction preserves verified status.
  ledger.append("step.3", blake3_hash(b"three"));
  ledger.try_append("step.4", blake3_hash(b"four")).expect("evicting try_append");
  assert_eq!(ledger.evicted_count(), 2);
  assert!(ledger.is_verified());
  let cp_evicted = ledger.sign_checkpoint_deterministic(kp.secret_key()).expect("sign evicted ledger");
  assert!(ledger.is_verified());
  assert_eq!(cp_evicted.entry_count, 5);
  assert!(ledger.verify_checkpoint(&cp_evicted, kp.public_key()).is_ok());

  // Raw-deserialized ledger starts unverified and remains unverified across appends until verify() succeeds.
  let wire = ledger.to_postcard().expect("encode ledger");
  let mut raw: IntegrityLedger = postcard::from_bytes(&wire).expect("raw deserialize");
  assert!(!raw.is_verified());
  raw.append("step.5", blake3_hash(b"five"));
  assert!(!raw.is_verified());
  raw.verify().expect("explicit verify latches verified state");
  assert!(raw.is_verified());
  raw.try_append("step.6", blake3_hash(b"six")).expect("append after verify");
  assert!(raw.is_verified());
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_from_postcard_preserves_limit_exceeded_even_at_raw_public_key_length() {
  // 1. Forged TrustStore header claiming DEFAULT_MAX_TRUST_STORE_KEYS + 1 keys, padded to exact ML_DSA_65_PUBLIC_KEY_LEN.
  let over_keys = TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS + 1;
  let mut over_keys_raw_len = encode_postcard(&over_keys).expect("encode key count varint");
  over_keys_raw_len.resize(ML_DSA_65_PUBLIC_KEY_LEN, 0xAA);
  assert_eq!(over_keys_raw_len.len(), ML_DSA_65_PUBLIC_KEY_LEN);
  assert_eq!(TrustStore::from_postcard(&over_keys_raw_len), Err(IntegrityError::LimitExceeded { kind: "trust store keys", limit: TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, actual: over_keys }));

  // 2. Boundary case at exact ML_DSA_65_PUBLIC_KEY_LEN with 1950 keys claimed (still <= remaining bytes so postcard emits size_hint).
  let max_hint_keys = ML_DSA_65_PUBLIC_KEY_LEN - 2;
  let mut max_hint_raw_len = encode_postcard(&max_hint_keys).expect("encode boundary key count varint");
  max_hint_raw_len.resize(ML_DSA_65_PUBLIC_KEY_LEN, 0xCC);
  assert_eq!(max_hint_raw_len.len(), ML_DSA_65_PUBLIC_KEY_LEN);
  assert_eq!(TrustStore::from_postcard(&max_hint_raw_len), Err(IntegrityError::LimitExceeded { kind: "trust store keys", limit: TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, actual: max_hint_keys }));

  // 3. Forged TrustStore header with 0 keys and DEFAULT_MAX_TRUST_STORE_REVOKED + 1 revocations (truncated well below full payload size).
  let over_revoked = TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED + 1;
  let mut over_revoked_truncated = vec![0x00]; // 0 keys
  over_revoked_truncated.extend_from_slice(&encode_postcard(&over_revoked).expect("encode revoked count varint"));
  over_revoked_truncated.resize(over_revoked_truncated.len() + over_revoked, 0xBB);
  assert_eq!(
    TrustStore::from_postcard(&over_revoked_truncated),
    Err(IntegrityError::LimitExceeded { kind: "trust store revocations", limit: TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED, actual: over_revoked })
  );

  // 4. Single postcard-encoded MlDsa65PublicKey still decodes cleanly.
  let kp = MlDsa65Keypair::from_seed(&[0xf8u8; ML_DSA_65_SEED_LEN]);
  let single_wire = encode_postcard(kp.public_key()).expect("encode single public key");
  let decoded = TrustStore::from_postcard(&single_wire).expect("decode single postcard public key");
  assert!(decoded.contains(&kp.public_key().key_id()));
}

#[cfg(all(feature = "pqc", unix))]
#[test]
fn trust_store_load_from_path_rejects_symlinked_ancestors_and_fifos() {
  use std::fs;
  use std::os::unix::fs::symlink;
  use std::path::{Path, PathBuf};
  use std::process::Command;
  use std::time::{SystemTime, UNIX_EPOCH};

  struct TempDirGuard(PathBuf);
  impl Drop for TempDirGuard {
    fn drop(&mut self) {
      let _ = fs::remove_dir_all(&self.0);
    }
  }

  let unique = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
  let root = std::env::temp_dir().join(format!("cordis-integrity-ancestor-sym-{}-{unique}", std::process::id()));
  let real_parent = root.join("real-parent");
  let nested_dir = real_parent.join("nested").join("keys");
  fs::create_dir_all(&nested_dir).unwrap();
  let _guard = TempDirGuard(root.clone());

  let kp = MlDsa65Keypair::from_seed(&[0xf9u8; ML_DSA_65_SEED_LEN]);
  let key_file = nested_dir.join("trusted.pub");
  fs::write(&key_file, kp.public_key().to_bytes()).unwrap();
  let bundle_file = nested_dir.join("trusted.trust.postcard");
  fs::write(&bundle_file, TrustStore::new().with_key(kp.public_key().clone()).to_postcard().unwrap()).unwrap();

  // Direct load via real path succeeds.
  let direct = TrustStore::load_from_path(&nested_dir).expect("direct non-symlink path loads");
  assert!(direct.contains(&kp.public_key().key_id()));

  let sym_parent = root.join("sym-parent");
  symlink(&real_parent, &sym_parent).unwrap();

  let assert_symlink_rejected = |p: &Path, label: &str| {
    let res = TrustStore::load_from_path(p);
    assert!(matches!(res, Err(IntegrityError::Io { ref message, .. }) if message.contains("symlink")), "{label}: expected symlink Io error, got {res:?}");
  };

  // 1. Single file under symlinked ancestor directory is rejected.
  assert_symlink_rejected(&sym_parent.join("nested").join("keys").join("trusted.pub"), "single .pub under symlinked ancestor");
  assert_symlink_rejected(&sym_parent.join("nested").join("keys").join("trusted.trust.postcard"), "single .trust.postcard under symlinked ancestor");

  // 2. Directory under symlinked ancestor directory is rejected.
  assert_symlink_rejected(&sym_parent.join("nested").join("keys"), "directory under symlinked ancestor");

  // 3. Path traversing symlinked ancestor via parent-dir (`..`) is rejected.
  assert_symlink_rejected(&sym_parent.join("nested").join("..").join("nested").join("keys").join("trusted.pub"), "parent-dir traversal through symlinked ancestor");

  // 4. FIFO under real directory fails closed without blocking.
  let fifo_file = real_parent.join("stream.pub");
  assert!(Command::new("mkfifo").arg(&fifo_file).status().expect("run mkfifo").success());
  assert!(TrustStore::load_from_path(&fifo_file).is_err());
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_revocation_and_merge_are_lossless_at_capacity() {
  let mut store = TrustStore::new();
  for i in 0..TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED as u64 {
    assert!(store.revoke(blake3_hash(&i.to_le_bytes())));
  }

  let kp_local = MlDsa65Keypair::from_seed(&[0xa1u8; ML_DSA_65_SEED_LEN]);
  let id_local = kp_local.public_key().key_id();
  let kp_merged = MlDsa65Keypair::from_seed(&[0xa2u8; ML_DSA_65_SEED_LEN]);
  let id_merged = kp_merged.public_key().key_id();
  let kp_active = MlDsa65Keypair::from_seed(&[0xa3u8; ML_DSA_65_SEED_LEN]);
  let id_active = kp_active.public_key().key_id();

  // 1. Revoking a key at 4096 revocations records the revocation and permanently blocks re-insertion.
  store.insert(kp_local.public_key().clone()).unwrap();
  assert!(store.revoke(id_local));
  assert!(store.is_revoked(&id_local));
  assert!(!store.contains(&id_local));
  assert_eq!(store.resolve_key(&id_local), Err(IntegrityError::RevokedKey(id_local)));
  assert!(matches!(store.insert(kp_local.public_key().clone()), Err(IntegrityError::InvalidKey(_))));

  // Idempotent re-revocation returns false while keeping the key revoked.
  assert!(!store.revoke(id_local));
  assert!(store.is_revoked(&id_local));
  assert!(!store.revoke(blake3_hash(&0u64.to_le_bytes())));

  // 2. Merging another store at or beyond 4096 revocations never drops revocations or re-trusts revoked keys.
  store.insert(kp_merged.public_key().clone()).unwrap();
  let mut other = TrustStore::new();
  other.revoke(id_merged);
  other.insert(kp_active.public_key().clone()).unwrap();
  store.extend_from(other);

  assert!(store.is_revoked(&id_merged));
  assert!(!store.contains(&id_merged));
  assert_eq!(store.resolve_key(&id_merged), Err(IntegrityError::RevokedKey(id_merged)));
  assert!(matches!(store.insert(kp_merged.public_key().clone()), Err(IntegrityError::InvalidKey(_))));
  assert!(store.contains(&id_active));

  // Merging a third store that still trusts the revoked keys must not re-insert them.
  let reinsert_attempt = TrustStore::new().with_key(kp_local.public_key().clone()).with_key(kp_merged.public_key().clone());
  store.extend_from(reinsert_attempt);
  assert!(!store.contains(&id_local));
  assert!(!store.contains(&id_merged));
  assert!(store.is_revoked(&id_local));
  assert!(store.is_revoked(&id_merged));

  // 3. to_postcard still refuses to emit a store exceeding the wire revocation limit.
  assert!(matches!(store.to_postcard(), Err(IntegrityError::LimitExceeded { kind: "trust store revocations", limit: TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED, .. })));
}

#[cfg(feature = "ledger")]
#[test]
fn ledger_entry_serde_json_round_trip_bounds_and_field_errors() {
  let mut ledger = IntegrityLedger::new();
  let entry = ledger.append("audit.json.roundtrip", blake3_hash(b"json-payload")).clone();

  // 1. Round-trip LedgerEntry and IntegrityLedger through serde_json.
  let entry_json = serde_json::to_string(&entry).expect("serialize LedgerEntry to JSON");
  let decoded_entry: LedgerEntry = serde_json::from_str(&entry_json).expect("deserialize LedgerEntry from JSON");
  assert_eq!(decoded_entry, entry);

  let ledger_json = serde_json::to_string(&ledger).expect("serialize IntegrityLedger to JSON");
  let decoded_ledger: IntegrityLedger = serde_json::from_str(&ledger_json).expect("deserialize IntegrityLedger from JSON");
  assert_eq!(decoded_ledger, ledger);
  assert!(decoded_ledger.verify().is_ok());

  // 2. Exact DEFAULT_LEDGER_MAX_KIND_BYTES succeeds; +1 byte is rejected via KindSeed.
  let exact_entry = LedgerEntry { kind: "k".repeat(DEFAULT_LEDGER_MAX_KIND_BYTES), ..entry.clone() };
  let exact_json = serde_json::to_string(&exact_entry).unwrap();
  assert_eq!(serde_json::from_str::<LedgerEntry>(&exact_json).expect("exact kind limit succeeds"), exact_entry);

  let oversized_entry = LedgerEntry { kind: "k".repeat(DEFAULT_LEDGER_MAX_KIND_BYTES + 1), ..entry.clone() };
  let oversized_json = serde_json::to_string(&oversized_entry).unwrap();
  let err = serde_json::from_str::<LedgerEntry>(&oversized_json).expect_err("oversized kind must be rejected");
  assert!(err.to_string().contains("ledger entry kind bytes limit exceeded"), "unexpected error: {err}");

  // 3. Unknown fields are ignored safely without failing deserialization.
  let mut obj = serde_json::to_value(&entry).unwrap();
  obj.as_object_mut().unwrap().insert("extra_unknown".to_string(), serde_json::json!({ "nested": [1, 2, 3] }));
  let with_unknown = serde_json::to_string(&obj).unwrap();
  assert_eq!(serde_json::from_str::<LedgerEntry>(&with_unknown).expect("unknown fields ignored"), entry);

  // 4. Missing required field returns a standard serde missing-field error.
  for field in ["seq", "prev_hash", "payload_hash", "kind", "entry_hash"] {
    let mut missing = serde_json::to_value(&entry).unwrap();
    missing.as_object_mut().unwrap().remove(field);
    let err = serde_json::from_value::<LedgerEntry>(missing).expect_err("missing field must fail");
    assert!(err.to_string().contains("missing field") && err.to_string().contains(field), "field `{field}` error: {err}");
  }

  // 5. Duplicate field returns a standard serde duplicate-field error.
  let dup_json = format!(r#"{{"seq":0,{}}}"#, &entry_json[1..]);
  let dup_err = serde_json::from_str::<LedgerEntry>(&dup_json).expect_err("duplicate field must fail");
  assert!(dup_err.to_string().contains("duplicate field") && dup_err.to_string().contains("seq"), "unexpected error: {dup_err}");
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_key_validity_windows_boundaries_errors_and_revocation() {
  let kp_bounded = MlDsa65Keypair::from_seed(&[0xa1u8; ML_DSA_65_SEED_LEN]);
  let kp_point = MlDsa65Keypair::from_seed(&[0xa2u8; ML_DSA_65_SEED_LEN]);
  let kp_not_before_only = MlDsa65Keypair::from_seed(&[0xa3u8; ML_DSA_65_SEED_LEN]);
  let kp_expires_only = MlDsa65Keypair::from_seed(&[0xa4u8; ML_DSA_65_SEED_LEN]);
  let kp_unbounded = MlDsa65Keypair::from_seed(&[0xa5u8; ML_DSA_65_SEED_LEN]);
  let kp_unknown = MlDsa65Keypair::from_seed(&[0xa6u8; ML_DSA_65_SEED_LEN]);

  let mut store = TrustStore::new();
  let id_bounded = store.insert_with_window(kp_bounded.public_key().clone(), Some(1_000), Some(2_000)).unwrap();
  let id_point = store.insert_with_window(kp_point.public_key().clone(), Some(1_500), Some(1_500)).unwrap();
  let id_nb = store.insert_with_window(kp_not_before_only.public_key().clone(), Some(500), None).unwrap();
  let id_exp = store.insert_with_window(kp_expires_only.public_key().clone(), None, Some(3_000)).unwrap();
  let id_unbounded = store.insert(kp_unbounded.public_key().clone()).unwrap();
  let id_unknown = kp_unknown.public_key().key_id();

  // Exact inclusive boundaries [1_000, 2_000] and interior timestamp succeed.
  assert_eq!(store.resolve_key_at(&id_bounded, 1_000).unwrap(), kp_bounded.public_key());
  assert_eq!(store.resolve_key_at(&id_bounded, 1_500).unwrap(), kp_bounded.public_key());
  assert_eq!(store.resolve_key_at(&id_bounded, 2_000).unwrap(), kp_bounded.public_key());

  // Before not_before -> NotYetValid with Display containing key_id, not_before, and now.
  let err_before = store.resolve_key_at(&id_bounded, 999).unwrap_err();
  assert_eq!(err_before, IntegrityError::NotYetValid { key_id: id_bounded, not_before: 1_000, now: 999 });
  let msg_before = err_before.to_string();
  assert!(msg_before.contains(&id_bounded.to_string()), "missing key_id: {msg_before}");
  assert!(msg_before.contains("1000"), "missing not_before: {msg_before}");
  assert!(msg_before.contains("999"), "missing now: {msg_before}");

  // After expires_at -> Expired with Display containing key_id, expires_at, and now.
  let err_after = store.resolve_key_at(&id_bounded, 2_001).unwrap_err();
  assert_eq!(err_after, IntegrityError::Expired { key_id: id_bounded, expires_at: 2_000, now: 2_001 });
  let msg_after = err_after.to_string();
  assert!(msg_after.contains(&id_bounded.to_string()), "missing key_id: {msg_after}");
  assert!(msg_after.contains("2000"), "missing expires_at: {msg_after}");
  assert!(msg_after.contains("2001"), "missing now: {msg_after}");

  // Single-instant inclusive window [1_500, 1_500].
  assert_eq!(store.resolve_key_at(&id_point, 1_500).unwrap(), kp_point.public_key());
  assert_eq!(store.resolve_key_at(&id_point, 1_499), Err(IntegrityError::NotYetValid { key_id: id_point, not_before: 1_500, now: 1_499 }));
  assert_eq!(store.resolve_key_at(&id_point, 1_501), Err(IntegrityError::Expired { key_id: id_point, expires_at: 1_500, now: 1_501 }));

  // Open-ended bounds and unbounded insert().
  assert_eq!(store.resolve_key_at(&id_nb, 499), Err(IntegrityError::NotYetValid { key_id: id_nb, not_before: 500, now: 499 }));
  assert_eq!(store.resolve_key_at(&id_nb, 500).unwrap(), kp_not_before_only.public_key());
  assert_eq!(store.resolve_key_at(&id_nb, u64::MAX).unwrap(), kp_not_before_only.public_key());
  assert_eq!(store.resolve_key_at(&id_exp, 0).unwrap(), kp_expires_only.public_key());
  assert_eq!(store.resolve_key_at(&id_exp, 3_000).unwrap(), kp_expires_only.public_key());
  assert_eq!(store.resolve_key_at(&id_exp, 3_001), Err(IntegrityError::Expired { key_id: id_exp, expires_at: 3_000, now: 3_001 }));
  assert_eq!(store.resolve_key_at(&id_unbounded, 0).unwrap(), kp_unbounded.public_key());
  assert_eq!(store.resolve_key_at(&id_unbounded, u64::MAX).unwrap(), kp_unbounded.public_key());

  // Non-time-checked resolve_key still succeeds regardless of window bounds.
  assert_eq!(store.resolve_key(&id_bounded).unwrap(), kp_bounded.public_key());

  // Unknown key -> UntrustedKey; revoked key -> RevokedKey (even outside its former window).
  assert_eq!(store.resolve_key_at(&id_unknown, 1_500), Err(IntegrityError::UntrustedKey(id_unknown)));
  assert!(store.revoke(id_bounded));
  assert_eq!(store.resolve_key_at(&id_bounded, 1_500), Err(IntegrityError::RevokedKey(id_bounded)));
  assert_eq!(store.resolve_key_at(&id_bounded, 999), Err(IntegrityError::RevokedKey(id_bounded)));
  assert_eq!(store.resolve_key_at(&id_bounded, 2_001), Err(IntegrityError::RevokedKey(id_bounded)));

  // Inverted window rejected on insert_with_window without mutating the store.
  assert!(matches!(store.insert_with_window(kp_unknown.public_key().clone(), Some(2_001), Some(2_000)), Err(IntegrityError::InvalidKey(_))));
  assert!(!store.contains(&id_unknown));
}

#[cfg(feature = "pqc")]
#[test]
fn signed_envelope_verify_with_trust_store_at_enforces_validity_windows() {
  let kp_active = MlDsa65Keypair::from_seed(&[0xb1u8; ML_DSA_65_SEED_LEN]);
  let kp_unknown = MlDsa65Keypair::from_seed(&[0xb2u8; ML_DSA_65_SEED_LEN]);
  let env_ctx = b"cordis:test:windowed-envelope:v1";
  let env_digest = |v: u16, k: &Blake3Hash, body: &String| {
    let mut h = Blake3Hasher::new();
    h.update(b"cordis:test:windowed-envelope:v1\0").update(&v.to_le_bytes()).update(k.as_bytes()).update_len_prefixed(body.as_bytes());
    h.finalize()
  };

  let mut store = TrustStore::new();
  let id_active = store.insert_with_window(kp_active.public_key().clone(), Some(10_000), Some(20_000)).unwrap();
  let env = SignedEnvelope::sign_deterministic(kp_active.secret_key(), 1, "release-artifact".to_owned(), env_digest, env_ctx).unwrap();

  // Active window and inclusive boundaries succeed for SignedEnvelope.
  for now in [10_000, 15_000, 20_000] {
    assert_eq!(env.verify_with_trust_store_at(1, &store, now, env_digest, env_ctx, "test envelope"), Ok(id_active));
  }

  // Before not_before -> NotYetValid.
  assert_eq!(env.verify_with_trust_store_at(1, &store, 9_999, env_digest, env_ctx, "test envelope"), Err(IntegrityError::NotYetValid { key_id: id_active, not_before: 10_000, now: 9_999 }));

  // After expires_at -> Expired.
  assert_eq!(env.verify_with_trust_store_at(1, &store, 20_001, env_digest, env_ctx, "test envelope"), Err(IntegrityError::Expired { key_id: id_active, expires_at: 20_000, now: 20_001 }));

  // Tampered signature still fails inside the active window.
  let mut bad_sig_env = env.clone();
  let mut sig_bytes = *bad_sig_env.signature.as_bytes();
  sig_bytes[0] ^= 0x01;
  bad_sig_env.signature = MlDsa65Signature::from_bytes(sig_bytes);
  assert_eq!(bad_sig_env.verify_with_trust_store_at(1, &store, 15_000, env_digest, env_ctx, "test envelope"), Err(IntegrityError::VerificationFailed));

  // Unknown key fails with UntrustedKey.
  let unknown_env = SignedEnvelope::sign_deterministic(kp_unknown.secret_key(), 1, "release-artifact".to_owned(), env_digest, env_ctx).unwrap();
  assert_eq!(unknown_env.verify_with_trust_store_at(1, &store, 15_000, env_digest, env_ctx, "test envelope"), Err(IntegrityError::UntrustedKey(kp_unknown.public_key().key_id())));

  // Revoking the key rejects verification with RevokedKey.
  store.revoke(id_active);
  assert_eq!(env.verify_with_trust_store_at(1, &store, 15_000, env_digest, env_ctx, "test envelope"), Err(IntegrityError::RevokedKey(id_active)));
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_digest_and_postcard_window_roundtrip_and_legacy_compat() {
  let kp1 = MlDsa65Keypair::from_seed(&[0xc1u8; ML_DSA_65_SEED_LEN]);
  let kp2 = MlDsa65Keypair::from_seed(&[0xc2u8; ML_DSA_65_SEED_LEN]);
  let kp3 = MlDsa65Keypair::from_seed(&[0xc3u8; ML_DSA_65_SEED_LEN]);
  let id1 = kp1.public_key().key_id();
  let id2 = kp2.public_key().key_id();
  let id3 = kp3.public_key().key_id();
  let domain = b"cordis:test:trust-digest:v1\0";

  // 1. TrustStore::digest is sensitive to validity windows and insertion-order independent.
  let mut s_none = TrustStore::new();
  s_none.insert(kp1.public_key().clone()).unwrap();
  let mut s_zero = TrustStore::new();
  s_zero.insert_with_window(kp1.public_key().clone(), Some(0), None).unwrap();
  let mut s_nb = TrustStore::new();
  s_nb.insert_with_window(kp1.public_key().clone(), Some(100), None).unwrap();
  let mut s_exp = TrustStore::new();
  s_exp.insert_with_window(kp1.public_key().clone(), None, Some(100)).unwrap();
  let mut s_both = TrustStore::new();
  s_both.insert_with_window(kp1.public_key().clone(), Some(100), Some(200)).unwrap();

  let digests = [s_none.digest(domain), s_zero.digest(domain), s_nb.digest(domain), s_exp.digest(domain), s_both.digest(domain)];
  for i in 0..digests.len() {
    for j in (i + 1)..digests.len() {
      assert_ne!(digests[i], digests[j], "digest collision between variant {i} and {j}");
    }
  }

  // Canonical serialization & digest are insertion-order independent with windows.
  let mut s_ab = TrustStore::new();
  s_ab.insert_with_window(kp1.public_key().clone(), Some(100), Some(500)).unwrap();
  s_ab.insert_with_window(kp2.public_key().clone(), Some(200), None).unwrap();
  s_ab.revoke(id3);

  let mut s_ba = TrustStore::new();
  s_ba.revoke(id3);
  s_ba.insert_with_window(kp2.public_key().clone(), Some(200), None).unwrap();
  s_ba.insert_with_window(kp1.public_key().clone(), Some(100), Some(500)).unwrap();

  assert_eq!(s_ab.digest(domain), s_ba.digest(domain));
  let wire = s_ab.to_postcard().unwrap();
  assert_eq!(wire, s_ba.to_postcard().unwrap());

  // 2. Windowed bundle round-trips through from_postcard preserving windows and revocations.
  let restored = TrustStore::from_postcard(&wire).expect("decode windowed trust store");
  assert_eq!(restored, s_ab);
  assert_eq!(restored.digest(domain), s_ab.digest(domain));
  assert_eq!(restored.resolve_key_at(&id1, 99), Err(IntegrityError::NotYetValid { key_id: id1, not_before: 100, now: 99 }));
  assert!(restored.resolve_key_at(&id1, 100).is_ok());
  assert!(restored.resolve_key_at(&id1, 500).is_ok());
  assert_eq!(restored.resolve_key_at(&id1, 501), Err(IntegrityError::Expired { key_id: id1, expires_at: 500, now: 501 }));
  assert_eq!(restored.resolve_key_at(&id2, 199), Err(IntegrityError::NotYetValid { key_id: id2, not_before: 200, now: 199 }));
  assert!(restored.resolve_key_at(&id2, u64::MAX).is_ok());
  assert_eq!(restored.resolve_key_at(&id3, 300), Err(IntegrityError::RevokedKey(id3)));

  // 3. Merging stores preserves validity windows.
  let mut merged = TrustStore::new();
  merged.extend_from(restored);
  assert_eq!(merged, s_ab);

  // 4. Inverted window and mismatched window counts in postcard wire payload are rejected on both from_postcard and Deserialize.
  let inverted_wire = encode_postcard(&(vec![kp1.public_key().clone()], Vec::<Blake3Hash>::new(), vec![(Some(500u64), Some(499u64))])).unwrap();
  assert!(matches!(TrustStore::from_postcard(&inverted_wire), Err(IntegrityError::InvalidKey(_))));
  assert!(decode_postcard::<TrustStore>(&inverted_wire).is_err());

  let mismatched_windows_wire = encode_postcard(&(vec![kp1.public_key().clone()], Vec::<Blake3Hash>::new(), Vec::<(Option<u64>, Option<u64>)>::new())).unwrap();
  assert!(matches!(TrustStore::from_postcard(&mismatched_windows_wire), Err(IntegrityError::Serialization(_))));
  assert!(decode_postcard::<TrustStore>(&mismatched_windows_wire).is_err());

  // 5. Backward-compatible decoding of legacy 2-tuple (Vec<MlDsa65PublicKey>, Vec<Blake3Hash>).
  // Single key + 1 revocation (including a hash whose leading bytes could look like Option tags).
  let legacy_single = encode_postcard(&(vec![kp1.public_key().clone()], vec![id3])).unwrap();
  let decoded_single = TrustStore::from_postcard(&legacy_single).expect("decode legacy 1-key bundle");
  assert!(decoded_single.contains(&id1));
  assert!(decoded_single.is_revoked(&id3));
  assert!(decoded_single.resolve_key_at(&id1, 0).is_ok());
  assert!(decoded_single.resolve_key_at(&id1, u64::MAX).is_ok());
  assert_eq!(decoded_single.digest(domain), {
    let mut expected = TrustStore::new();
    expected.insert(kp1.public_key().clone()).unwrap();
    expected.revoke(id3);
    expected.digest(domain)
  });

  // Multiple keys + revocations in legacy 2-tuple format.
  let legacy_multi = encode_postcard(&(vec![kp1.public_key().clone(), kp2.public_key().clone()], vec![id3])).unwrap();
  let decoded_multi = TrustStore::from_postcard(&legacy_multi).expect("decode legacy multi-key bundle");
  assert!(decoded_multi.contains(&id1));
  assert!(decoded_multi.contains(&id2));
  assert!(decoded_multi.is_revoked(&id3));
  assert!(decoded_multi.resolve_key_at(&id1, 0).is_ok());
  assert!(decoded_multi.resolve_key_at(&id2, u64::MAX).is_ok());

  // Legacy 1-key bundle exceeding revocation cap still returns LimitExceeded.
  let over_revoked_count = TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED + 1;
  let over_revoked: Vec<Blake3Hash> = (0..over_revoked_count as u64).map(|i| blake3_hash(&i.to_le_bytes())).collect();
  let legacy_over_revoked = encode_postcard(&(vec![kp1.public_key().clone()], &over_revoked)).unwrap();
  assert_eq!(
    TrustStore::from_postcard(&legacy_over_revoked),
    Err(IntegrityError::LimitExceeded { kind: "trust store revocations", limit: TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED, actual: over_revoked_count })
  );
}

#[cfg(all(feature = "ledger", feature = "pqc"))]
#[test]
fn ledger_checkpoint_verify_with_trust_store_at_enforces_validity_windows() {
  let kp_windowed = MlDsa65Keypair::from_seed(&[0xd1u8; ML_DSA_65_SEED_LEN]);
  let kp_unbounded = MlDsa65Keypair::from_seed(&[0xd2u8; ML_DSA_65_SEED_LEN]);
  let kp_unknown = MlDsa65Keypair::from_seed(&[0xd3u8; ML_DSA_65_SEED_LEN]);
  let id_windowed = kp_windowed.public_key().key_id();
  let id_unknown = kp_unknown.public_key().key_id();

  let mut store = TrustStore::new();
  store.insert_with_window(kp_windowed.public_key().clone(), Some(1_000), Some(2_000)).unwrap();
  store.insert(kp_unbounded.public_key().clone()).unwrap();

  let mut ledger = IntegrityLedger::new();
  ledger.append("boot", blake3_hash(b"entry-0"));
  ledger.append("commit", blake3_hash(b"entry-1"));

  let cp_windowed = ledger.sign_checkpoint_deterministic(kp_windowed.secret_key()).unwrap();
  let cp_unbounded = ledger.sign_checkpoint_deterministic(kp_unbounded.secret_key()).unwrap();
  let cp_unknown = ledger.sign_checkpoint_deterministic(kp_unknown.secret_key()).unwrap();

  // Active window and inclusive boundaries succeed for both LedgerCheckpoint and IntegrityLedger.
  for now in [1_000, 1_500, 2_000] {
    assert_eq!(cp_windowed.verify_signature_with_trust_store_at(&store, now), Ok(()));
    assert_eq!(ledger.verify_checkpoint_with_trust_store_at(&cp_windowed, &store, now), Ok(()));
  }

  // Before not_before -> NotYetValid.
  assert_eq!(cp_windowed.verify_signature_with_trust_store_at(&store, 999), Err(IntegrityError::NotYetValid { key_id: id_windowed, not_before: 1_000, now: 999 }));
  assert_eq!(ledger.verify_checkpoint_with_trust_store_at(&cp_windowed, &store, 999), Err(IntegrityError::NotYetValid { key_id: id_windowed, not_before: 1_000, now: 999 }));

  // After expires_at -> Expired.
  assert_eq!(cp_windowed.verify_signature_with_trust_store_at(&store, 2_001), Err(IntegrityError::Expired { key_id: id_windowed, expires_at: 2_000, now: 2_001 }));
  assert_eq!(ledger.verify_checkpoint_with_trust_store_at(&cp_windowed, &store, 2_001), Err(IntegrityError::Expired { key_id: id_windowed, expires_at: 2_000, now: 2_001 }));

  // Unbounded key succeeds at any timestamp.
  for now in [0, 1_500, u64::MAX] {
    assert_eq!(cp_unbounded.verify_signature_with_trust_store_at(&store, now), Ok(()));
    assert_eq!(ledger.verify_checkpoint_with_trust_store_at(&cp_unbounded, &store, now), Ok(()));
  }

  // Unknown key fails with UntrustedKey.
  assert_eq!(cp_unknown.verify_signature_with_trust_store_at(&store, 1_500), Err(IntegrityError::UntrustedKey(id_unknown)));
  assert_eq!(ledger.verify_checkpoint_with_trust_store_at(&cp_unknown, &store, 1_500), Err(IntegrityError::UntrustedKey(id_unknown)));

  // RevokedKey takes precedence over time bounds (even outside the validity window).
  store.revoke(id_windowed);
  for now in [0, 999, 1_500, 2_001] {
    assert_eq!(cp_windowed.verify_signature_with_trust_store_at(&store, now), Err(IntegrityError::RevokedKey(id_windowed)));
    assert_eq!(ledger.verify_checkpoint_with_trust_store_at(&cp_windowed, &store, now), Err(IntegrityError::RevokedKey(id_windowed)));
  }
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_validity_window_and_duplicate_wire_rejection() {
  let kp1 = MlDsa65Keypair::from_seed(&[0xe1u8; ML_DSA_65_SEED_LEN]);
  let kp2 = MlDsa65Keypair::from_seed(&[0xe2u8; ML_DSA_65_SEED_LEN]);
  let kp3 = MlDsa65Keypair::from_seed(&[0xe3u8; ML_DSA_65_SEED_LEN]);
  let id1 = kp1.public_key().key_id();
  let id2 = kp2.public_key().key_id();
  let id3 = kp3.public_key().key_id();

  // 1. TrustStore::validity_window returns expected windows for active, unbounded, revoked, and unknown keys.
  let mut store = TrustStore::new();
  store.insert_with_window(kp1.public_key().clone(), Some(100), Some(500)).unwrap();
  store.insert(kp2.public_key().clone()).unwrap();
  assert_eq!(store.validity_window(&id1), Some((Some(100), Some(500))));
  assert_eq!(store.validity_window(&id2), Some((None, None)));
  assert_eq!(store.validity_window(&id3), None);
  store.revoke(id1);
  assert_eq!(store.validity_window(&id1), None);

  // 2. Duplicate active key_id with disjoint windows in postcard wire payload is rejected on both from_postcard and Deserialize.
  let dup_wire_v2 = encode_postcard(&(vec![kp1.public_key().clone(), kp1.public_key().clone()], Vec::<Blake3Hash>::new(), vec![(Some(100u64), Some(200u64)), (Some(300u64), Some(400u64))])).unwrap();
  assert!(matches!(TrustStore::from_postcard(&dup_wire_v2), Err(IntegrityError::InvalidKey(_))));
  assert!(decode_postcard::<TrustStore>(&dup_wire_v2).is_err());

  // 3. Duplicate active key_id with overlapping windows intersects monotonically.
  let dup_overlap = encode_postcard(&(vec![kp1.public_key().clone(), kp1.public_key().clone()], Vec::<Blake3Hash>::new(), vec![(Some(100u64), Some(500u64)), (Some(200u64), Some(400u64))])).unwrap();
  for decoded in [TrustStore::from_postcard(&dup_overlap).expect("from_postcard overlap"), decode_postcard::<TrustStore>(&dup_overlap).expect("decode_postcard overlap")] {
    assert_eq!(decoded.validity_window(&id1), Some((Some(200), Some(400))));
  }

  // 4. Duplicate key_id in legacy 2-tuple format intersects to unbounded via from_postcard and is rejected by strict Deserialize.
  let dup_legacy = encode_postcard(&(vec![kp1.public_key().clone(), kp1.public_key().clone()], Vec::<Blake3Hash>::new())).unwrap();
  assert_eq!(TrustStore::from_postcard(&dup_legacy).expect("legacy dup").validity_window(&id1), Some((None, None)));
  assert!(decode_postcard::<TrustStore>(&dup_legacy).is_err());

  // 5. Duplicate key_id where key is also revoked stays revoked and inactive.
  let dup_revoked = encode_postcard(&(vec![kp1.public_key().clone(), kp1.public_key().clone()], vec![id1], vec![(None::<u64>, None::<u64>), (None::<u64>, None::<u64>)])).unwrap();
  let decoded_revoked = TrustStore::from_postcard(&dup_revoked).expect("revoked duplicate stays revoked");
  assert!(decoded_revoked.is_revoked(&id1));
  assert!(!decoded_revoked.contains(&id1));
}

#[cfg(all(feature = "pqc", feature = "safe-open", not(target_arch = "wasm32")))]
#[test]
fn trust_store_load_from_path_supports_large_bundle_and_rejects_symlinks() {
  use std::fs;
  use std::time::{SystemTime, UNIX_EPOCH};

  assert_eq!(TrustStore::DEFAULT_MAX_TRUST_STORE_FILE_BYTES, DEFAULT_MAX_POSTCARD_BYTES);

  let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
  let root = std::env::temp_dir().join(format!("cordis-integrity-large-trust-{nanos}-{}", std::process::id()));
  fs::create_dir_all(&root).unwrap();

  // Build a trust store bundle > 64 KiB (40 ML-DSA-65 keys ≈ 78 KiB).
  let mut large_store = TrustStore::new();
  for i in 0u8..40 {
    let mut seed = [0u8; ML_DSA_65_SEED_LEN];
    seed[0] = i;
    seed[1] = 0xAA;
    let kp = MlDsa65Keypair::from_seed(&seed);
    large_store.insert_with_window(kp.public_key().clone(), Some(u64::from(i) * 10), Some(10_000 + u64::from(i))).unwrap();
  }
  let bundle_bytes = large_store.to_postcard().unwrap();
  assert!(bundle_bytes.len() > 64 * 1024, "bundle must exceed legacy 64 KiB cap (actual: {})", bundle_bytes.len());
  let bundle_path = root.join("large.trust");
  fs::write(&bundle_path, &bundle_bytes).unwrap();

  let loaded = TrustStore::load_from_path(&bundle_path).expect("load >64 KiB trust store bundle");
  assert_eq!(loaded, large_store);

  // Reject symlinked ancestor directory and symlinked entry inside a directory.
  #[cfg(unix)]
  {
    let real_dir = root.join("real_dir");
    fs::create_dir_all(&real_dir).unwrap();
    fs::write(real_dir.join("bundle.trust"), &bundle_bytes).unwrap();

    let sym_parent = root.join("sym_parent");
    std::os::unix::fs::symlink(&real_dir, &sym_parent).unwrap();
    let err = TrustStore::load_from_path(&sym_parent.join("bundle.trust")).unwrap_err();
    assert!(matches!(err, IntegrityError::Io { .. }), "expected Io error for symlinked ancestor, got {err:?}");

    let dir_with_sym = root.join("dir_with_sym");
    fs::create_dir_all(&dir_with_sym).unwrap();
    std::os::unix::fs::symlink(&bundle_path, dir_with_sym.join("linked.trust.postcard")).unwrap();
    let err_entry = TrustStore::load_from_path(&dir_with_sym).unwrap_err();
    assert!(matches!(err_entry, IntegrityError::Io { .. }), "expected Io error for symlinked file in dir, got {err_entry:?}");
  }

  let _ = fs::remove_dir_all(&root);
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_strict_three_tuple_deserialization_fails_closed() {
  let kp = MlDsa65Keypair::from_seed(&[0x19u8; ML_DSA_65_SEED_LEN]);
  let id = kp.public_key().key_id();

  // 1. Legacy 2-tuple is rejected by Deserialize (both postcard and JSON) and accepted only by from_postcard.
  let legacy_wire = encode_postcard(&(vec![kp.public_key().clone()], Vec::<Blake3Hash>::new())).unwrap();
  assert!(TrustStore::from_postcard(&legacy_wire).unwrap().contains(&id));
  assert!(decode_postcard::<TrustStore>(&legacy_wire).is_err());

  // 2. Truncated continuation varint (0x80 + EOF) in the 3rd tuple element fails closed on both paths.
  let mut truncated_varint = legacy_wire.clone();
  truncated_varint.push(0x80);
  assert!(TrustStore::from_postcard(&truncated_varint).is_err());
  assert!(decode_postcard::<TrustStore>(&truncated_varint).is_err());

  // Empty 2-tuple + truncated continuation varint also fails closed.
  let empty_truncated = [0x00u8, 0x00, 0x80];
  assert!(TrustStore::from_postcard(&empty_truncated).is_err());
  assert!(decode_postcard::<TrustStore>(&empty_truncated).is_err());

  // Truncated non-empty 3rd element (claims 1 window, then EOF) fails closed.
  let mut truncated_windows = legacy_wire;
  truncated_windows.push(0x01);
  assert!(TrustStore::from_postcard(&truncated_windows).is_err());
  assert!(decode_postcard::<TrustStore>(&truncated_windows).is_err());

  // 3. Valid 3-tuple JSON round-trips cleanly.
  let mut store = TrustStore::new();
  store.insert_with_window(kp.public_key().clone(), Some(100), Some(200)).unwrap();
  let valid_json = serde_json::to_string(&store).unwrap();
  let rt: TrustStore = serde_json::from_str(&valid_json).expect("valid 3-tuple JSON");
  assert_eq!(rt, store);

  // 4. Malformed JSON third elements (null, string, int, object) and 2-element array all fail closed.
  let keys_json = serde_json::to_string(&vec![kp.public_key().clone()]).unwrap();
  for malformed in [
    format!("[{keys_json}, [], null]"),
    format!("[{keys_json}, [], \"bad\"]"),
    format!("[{keys_json}, [], 42]"),
    format!("[{keys_json}, [], {{}}]"),
    format!("[{keys_json}, []]"),
    "[[], [], null]".to_owned(),
    "[[], [], \"bad\"]".to_owned(),
    "[[], [], 123]".to_owned(),
    "[[], [], {}]".to_owned(),
    "[[], []]".to_owned(),
  ] {
    assert!(serde_json::from_str::<TrustStore>(&malformed).is_err(), "malformed TrustStore JSON must fail closed: {malformed}");
  }
}

#[cfg(feature = "pqc")]
#[test]
fn trust_store_monotonic_window_intersection_commutativity_and_rollback() {
  let kp1 = MlDsa65Keypair::from_seed(&[0x29u8; ML_DSA_65_SEED_LEN]);
  let kp2 = MlDsa65Keypair::from_seed(&[0x2au8; ML_DSA_65_SEED_LEN]);
  let kp3 = MlDsa65Keypair::from_seed(&[0x2bu8; ML_DSA_65_SEED_LEN]);
  let id1 = kp1.public_key().key_id();
  let id2 = kp2.public_key().key_id();
  let id3 = kp3.public_key().key_id();
  let domain = b"cordis:test:intersect:v1\0";

  // 1. insert_with_window is commutative and monotonically narrows windows (Some stricter than None).
  let mut a_then_b = TrustStore::new();
  a_then_b.insert_with_window(kp1.public_key().clone(), None, Some(500)).unwrap();
  a_then_b.insert_with_window(kp1.public_key().clone(), Some(100), None).unwrap();
  a_then_b.insert_with_window(kp1.public_key().clone(), Some(150), Some(450)).unwrap();

  let mut b_then_a = TrustStore::new();
  b_then_a.insert_with_window(kp1.public_key().clone(), Some(150), Some(450)).unwrap();
  b_then_a.insert_with_window(kp1.public_key().clone(), Some(100), None).unwrap();
  b_then_a.insert_with_window(kp1.public_key().clone(), None, Some(500)).unwrap();

  assert_eq!(a_then_b.validity_window(&id1), Some((Some(150), Some(450))));
  assert_eq!(b_then_a.validity_window(&id1), Some((Some(150), Some(450))));
  assert_eq!(a_then_b, b_then_a);
  assert_eq!(a_then_b.digest(domain), b_then_a.digest(domain));

  // Disjoint insert_with_window fails with InvalidKey without mutating existing window.
  assert!(matches!(a_then_b.insert_with_window(kp1.public_key().clone(), Some(451), Some(600)), Err(IntegrityError::InvalidKey(_))));
  assert_eq!(a_then_b.validity_window(&id1), Some((Some(150), Some(450))));

  // 2. try_extend_from is commutative and atomically rolls back on disjoint intersection.
  let mut left = TrustStore::new();
  left.insert_with_window(kp1.public_key().clone(), Some(100), Some(300)).unwrap();
  left.insert_with_window(kp2.public_key().clone(), None, Some(1_000)).unwrap();

  let mut right = TrustStore::new();
  right.insert_with_window(kp1.public_key().clone(), Some(200), Some(400)).unwrap();
  right.insert_with_window(kp2.public_key().clone(), Some(500), None).unwrap();

  let mut lr = left.clone();
  lr.try_extend_from(right.clone()).unwrap();
  let mut rl = right.clone();
  rl.try_extend_from(left.clone()).unwrap();
  assert_eq!(lr, rl);
  assert_eq!(lr.validity_window(&id1), Some((Some(200), Some(300))));
  assert_eq!(lr.validity_window(&id2), Some((Some(500), Some(1_000))));

  // Atomic rollback: other has a new key (kp3), a revocation (id2), AND a disjoint window on kp1.
  let mut conflicting = TrustStore::new();
  conflicting.insert(kp3.public_key().clone()).unwrap();
  conflicting.revoke(id2);
  conflicting.insert_with_window(kp1.public_key().clone(), Some(301), Some(500)).unwrap();

  let snapshot = lr.clone();
  assert!(matches!(lr.try_extend_from(conflicting.clone()), Err(IntegrityError::InvalidKey(_))));
  assert_eq!(lr, snapshot, "failed try_extend_from must leave self completely unchanged");
  assert!(!lr.contains(&id3));
  assert!(!lr.is_revoked(&id2));
  assert!(lr.contains(&id2));

  // 3. Infallible extend_from revokes any key whose merged window is disjoint.
  let mut ext = snapshot;
  ext.extend_from(conflicting);
  assert!(ext.is_revoked(&id1), "disjoint intersection in extend_from must revoke key");
  assert!(!ext.contains(&id1));
  assert_eq!(ext.resolve_key_at(&id1, 250), Err(IntegrityError::RevokedKey(id1)));
  assert_eq!(ext.resolve_key_at(&id1, 400), Err(IntegrityError::RevokedKey(id1)));
  assert!(ext.is_revoked(&id2));
  assert!(ext.contains(&id3));

  // 4. Directory load order independence on native targets.
  #[cfg(not(target_arch = "wasm32"))]
  {
    use std::fs;
    use std::time::{SystemTime, UNIX_EPOCH};

    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
    let root = std::env::temp_dir().join(format!("cordis-integrity-dir-order-{nanos}-{}", std::process::id()));
    let dir_ab = root.join("ab");
    let dir_ba = root.join("ba");
    fs::create_dir_all(&dir_ab).unwrap();
    fs::create_dir_all(&dir_ba).unwrap();

    let wire_l = left.to_postcard().unwrap();
    let wire_r = right.to_postcard().unwrap();
    fs::write(dir_ab.join("01.trust.postcard"), &wire_l).unwrap();
    fs::write(dir_ab.join("02.trust.postcard"), &wire_r).unwrap();
    fs::write(dir_ba.join("01.trust.postcard"), &wire_r).unwrap();
    fs::write(dir_ba.join("02.trust.postcard"), &wire_l).unwrap();

    let loaded_ab = TrustStore::load_from_path(&dir_ab).unwrap();
    let loaded_ba = TrustStore::load_from_path(&dir_ba).unwrap();
    assert_eq!(loaded_ab, loaded_ba);
    assert_eq!(loaded_ab.digest(domain), loaded_ba.digest(domain));
    assert_eq!(loaded_ab.validity_window(&id1), Some((Some(200), Some(300))));
    assert_eq!(loaded_ab.validity_window(&id2), Some((Some(500), Some(1_000))));

    let _ = fs::remove_dir_all(&root);
  }
}

#[cfg(all(feature = "ledger", feature = "pqc"))]
#[test]
fn ledger_checkpoint_time_bounded_verification_enforces_current_time_and_tamper() {
  let kp_valid = MlDsa65Keypair::from_seed(&[0x39u8; ML_DSA_65_SEED_LEN]);
  let kp_expired = MlDsa65Keypair::from_seed(&[0x3au8; ML_DSA_65_SEED_LEN]);
  let kp_future = MlDsa65Keypair::from_seed(&[0x3bu8; ML_DSA_65_SEED_LEN]);
  let id_expired = kp_expired.public_key().key_id();
  let id_future = kp_future.public_key().key_id();

  let mut store = TrustStore::new();
  store.insert_with_window(kp_valid.public_key().clone(), Some(1_000), Some(u64::MAX - 1)).unwrap();
  store.insert_with_window(kp_expired.public_key().clone(), Some(1), Some(100)).unwrap();
  store.insert_with_window(kp_future.public_key().clone(), Some(u64::MAX), None).unwrap();

  let mut ledger = IntegrityLedger::new();
  ledger.append("boot", blake3_hash(b"t0"));
  ledger.append("commit", blake3_hash(b"t1"));

  let cp_valid = ledger.sign_checkpoint_deterministic(kp_valid.secret_key()).unwrap();
  let cp_expired = ledger.sign_checkpoint_deterministic(kp_expired.secret_key()).unwrap();
  let cp_future = ledger.sign_checkpoint_deterministic(kp_future.secret_key()).unwrap();

  // Tampered head and tampered signature rejected by *_at inside the active window.
  let mut bad_head = cp_valid.clone();
  bad_head.head_hash = blake3_hash(b"forged-head");
  assert_eq!(bad_head.verify_signature_with_trust_store_at(&store, 2_000), Err(IntegrityError::VerificationFailed));
  assert!(matches!(ledger.verify_checkpoint_with_trust_store_at(&bad_head, &store, 2_000), Err(IntegrityError::DigestMismatch { .. })));

  let mut bad_sig = cp_valid.clone();
  let mut sig_bytes = *bad_sig.signature.as_bytes();
  sig_bytes[0] ^= 0x01;
  bad_sig.signature = MlDsa65Signature::from_bytes(sig_bytes);
  assert_eq!(bad_sig.verify_signature_with_trust_store_at(&store, 2_000), Err(IntegrityError::VerificationFailed));
  assert_eq!(ledger.verify_checkpoint_with_trust_store_at(&bad_sig, &store, 2_000), Err(IntegrityError::VerificationFailed));

  // On native std targets, verify_*_with_trust_store enforces current UNIX time.
  #[cfg(not(target_arch = "wasm32"))]
  {
    assert_eq!(cp_valid.verify_signature_with_trust_store(&store), Ok(()));
    assert_eq!(ledger.verify_checkpoint_with_trust_store(&cp_valid, &store), Ok(()));
    assert!(matches!(cp_expired.verify_signature_with_trust_store(&store), Err(IntegrityError::Expired { key_id, expires_at: 100, .. }) if key_id == id_expired));
    assert!(matches!(ledger.verify_checkpoint_with_trust_store(&cp_expired, &store), Err(IntegrityError::Expired { key_id, expires_at: 100, .. }) if key_id == id_expired));
    assert!(matches!(cp_future.verify_signature_with_trust_store(&store), Err(IntegrityError::NotYetValid { key_id, not_before: u64::MAX, .. }) if key_id == id_future));
    assert!(matches!(ledger.verify_checkpoint_with_trust_store(&cp_future, &store), Err(IntegrityError::NotYetValid { key_id, not_before: u64::MAX, .. }) if key_id == id_future));

    // RevokedKey takes precedence over Expired even under current-time enforcement.
    store.revoke(id_expired);
    assert_eq!(cp_expired.verify_signature_with_trust_store(&store), Err(IntegrityError::RevokedKey(id_expired)));
    assert_eq!(ledger.verify_checkpoint_with_trust_store(&cp_expired, &store), Err(IntegrityError::RevokedKey(id_expired)));
  }
  #[cfg(target_arch = "wasm32")]
  {
    let _ = (id_expired, id_future, cp_expired, cp_future);
  }
}
