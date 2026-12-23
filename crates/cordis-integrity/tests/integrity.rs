use cordis_integrity::*;
use serde::Serialize;

#[test]
fn blake3_hash_and_hex_round_trip() {
  let digest = blake3_hash(b"cordis-integrity");
  assert_ne!(digest, Blake3Hash::ZERO);
  let hex = digest.to_hex();
  assert_eq!(hex.len(), 64);
  assert_eq!(Blake3Hash::from_hex(&hex).unwrap(), digest);

  let keyed = blake3_keyed_hash(&[0x42u8; 32], b"payload");
  assert_ne!(keyed, blake3_hash(b"payload"));

  let derived = blake3_derive_key("cordis test key", b"material");
  assert_ne!(derived, Blake3Hash::ZERO);

  assert!(matches!(Blake3Hash::from_hex("deadbeef"), Err(IntegrityError::InvalidHex(_))));
  assert!(matches!(Blake3Hash::try_from_slice(&[1, 2, 3]), Err(IntegrityError::InvalidLength { .. })));
}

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
  let sk_bytes = kp.secret_key().to_bytes();
  let sk_rt = MlDsa65SecretKey::try_from_slice(&sk_bytes).unwrap();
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

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn ml_dsa_65_os_rng_keygen_and_sign() {
  let kp = MlDsa65Keypair::generate().unwrap();
  let msg = b"native os-rng signed ledger checkpoint";
  let sig = kp.secret_key().sign(msg, b"cordis").unwrap();
  assert!(kp.public_key().verify(msg, &sig, b"cordis"));
}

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

#[test]
fn ledger_detects_tampering() {
  let mut chain = IntegrityLedger::new();
  chain.append("a", blake3_hash(b"payload-a"));
  chain.append("b", blake3_hash(b"payload-b"));
  chain.append("c", blake3_hash(b"payload-c"));

  // 1. Tamper payload_hash via serialized entries
  let mut entries = chain.entries().to_vec();
  entries[1].payload_hash = blake3_hash(b"forged");
  let wire = postcard::to_allocvec(&(0u64, Blake3Hash::ZERO, &entries)).unwrap();
  assert!(matches!(IntegrityLedger::from_postcard_verified(&wire), Err(IntegrityError::EntryHashMismatch { index: 1, .. })));

  // 2. Tamper kind
  let mut entries = chain.entries().to_vec();
  entries[0].kind = "evil".to_string();
  let wire = postcard::to_allocvec(&(0u64, Blake3Hash::ZERO, &entries)).unwrap();
  assert!(matches!(IntegrityLedger::from_postcard_verified(&wire), Err(IntegrityError::EntryHashMismatch { index: 0, .. })));

  // 3. Tamper sequence number
  let mut entries = chain.entries().to_vec();
  entries[2].seq = 99;
  let wire = postcard::to_allocvec(&(0u64, Blake3Hash::ZERO, &entries)).unwrap();
  assert!(matches!(IntegrityLedger::from_postcard_verified(&wire), Err(IntegrityError::SequenceMismatch { index: 2, expected: 2, actual: 99 })));
}

#[test]
fn sha256_fips_180_4_vectors_and_padding_boundaries() {
  assert_eq!(sha256_hex(b""), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
  assert_eq!(sha256_hex(b"abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
  assert_eq!(sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"), "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
  // 55 bytes: single-block padding boundary (55 + 1 + 8 == 64)
  assert_eq!(sha256_hex(&[b'a'; 55]), "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318");
  // 56 bytes: two-block padding boundary (56 + 1 + 8 > 64)
  assert_eq!(sha256_hex(&[b'a'; 56]), "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a");
  // 64 bytes: exact one-block multiple
  assert_eq!(sha256_hex(&[b'a'; 64]), "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb");
  // 128 bytes: exact two-block multiple
  assert_eq!(sha256_hex(&[b'a'; 128]), "6836cf13bac400e9105071cd6af47084dfacad4e5e302c94bfed24e013afb73e");
  let bytes = sha256_bytes(b"abc");
  assert_eq!(bytes[0], 0xba);
  assert_eq!(bytes[31], 0xad);
}

#[test]
fn blake3_hash_postcard_matches_allocvec_across_payload_shapes() {
  #[derive(Serialize)]
  enum NestedEnum {
    Unit,
    Tuple(u64, String),
    Struct { flag: bool, items: Vec<i32> },
  }

  #[derive(Serialize)]
  struct ComplexPayload {
    id: String,
    numbers: Vec<u64>,
    optional: Option<String>,
    variants: Vec<NestedEnum>,
    blob: Vec<u8>,
  }

  let assert_equiv = |value: &dyn erased_check::Checkable| {
    value.assert_matches_allocvec();
  };

  mod erased_check {
    use cordis_integrity::*;
    use serde::Serialize;
    pub trait Checkable {
      fn assert_matches_allocvec(&self);
    }
    impl<T: Serialize> Checkable for T {
      fn assert_matches_allocvec(&self) {
        let streamed = blake3_hash_postcard(self).unwrap();
        let allocated = blake3_hash(&postcard::to_allocvec(self).unwrap());
        assert_eq!(streamed, allocated);
      }
    }
  }

  assert_equiv(&());
  assert_equiv(&0u8);
  assert_equiv(&u64::MAX);
  assert_equiv(&"");
  assert_equiv(&"cordis streaming postcard blake3 digest");
  assert_equiv(&Vec::<u8>::new());
  assert_equiv(&(0..4096u32).collect::<Vec<_>>());
  assert_equiv(&ComplexPayload {
    id: "entry-42".to_string(),
    numbers: vec![0, 1, 127, 128, 16_384, u64::MAX],
    optional: Some("nested value".to_string()),
    variants: vec![NestedEnum::Unit, NestedEnum::Tuple(99, "tuple-str".to_string()), NestedEnum::Struct { flag: true, items: vec![-1, 0, 1, i32::MIN, i32::MAX] }],
    blob: (0..2048).map(|i| (i % 251) as u8).collect(),
  });
}

#[test]
fn ledger_checkpoint_sign_verify_roundtrip_and_attack_rejection() {
  let kp = MlDsa65Keypair::from_seed(&[0x33u8; ML_DSA_65_SEED_LEN]);
  let wrong_kp = MlDsa65Keypair::from_seed(&[0x44u8; ML_DSA_65_SEED_LEN]);

  // Empty ledger checkpoint works cleanly.
  let empty = IntegrityLedger::new();
  let empty_cp = empty.sign_checkpoint_deterministic(kp.secret_key()).expect("sign empty ledger checkpoint");
  assert_eq!(empty_cp.version, LEDGER_CHECKPOINT_VERSION_V2);
  assert_eq!(empty_cp.merkle_root, Some(merkle_empty_hash()));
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

  // 4. Tampered signature bytes.
  let mut bad_sig_cp = decoded.clone();
  let mut sig_bytes = *bad_sig_cp.signature.as_bytes();
  sig_bytes[0] ^= 0x80;
  bad_sig_cp.signature = MlDsa65Signature::from_bytes(sig_bytes);
  assert!(matches!(ledger.verify_checkpoint(&bad_sig_cp, kp.public_key()), Err(IntegrityError::VerificationFailed)));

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

  // 7. Sidecar path helper appends `.sig`.
  let sidecar = LedgerCheckpoint::sidecar_path_for(std::path::Path::new("/tmp/cordis.ledger.postcard"));
  assert_eq!(sidecar, std::path::PathBuf::from("/tmp/cordis.ledger.postcard.sig"));
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn ledger_checkpoint_os_rng_sign_and_verify() {
  let kp = MlDsa65Keypair::generate().unwrap();
  let mut ledger = IntegrityLedger::new();
  ledger.append("boot", blake3_hash(b"native-checkpoint"));
  let cp = ledger.sign_checkpoint(kp.secret_key()).unwrap();
  assert!(ledger.verify_checkpoint(&cp, kp.public_key()).is_ok());
}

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

  let via_entries = ledger.entries();
  let via_iter: Vec<&LedgerEntry> = ledger.iter().collect();
  let (front, back) = ledger.as_slices();
  assert_eq!(via_entries.len(), 4);
  assert_eq!(front.len() + back.len(), 4);
  for (idx, entry) in via_entries.iter().enumerate() {
    assert_eq!(entry, via_iter[idx]);
    assert_eq!(entry.seq, 16 + idx as u64);
  }

  // Mutating after reading `entries()` invalidates any cached contiguous view.
  ledger.append("event.20", blake3_hash(b"twenty"));
  assert_eq!(ledger.len(), 4);
  assert_eq!(ledger.evicted_count(), 17);
  assert_eq!(ledger.total_count(), 21);
  assert_eq!(ledger.entries()[0].seq, 17);
  assert_eq!(ledger.entries()[3].seq, 20);
  assert!(ledger.verify().is_ok());

  // Checkpoint signing & verification accounts for total monotonic count.
  let kp = MlDsa65Keypair::from_seed(&[0x55u8; ML_DSA_65_SEED_LEN]);
  let cp = ledger.sign_checkpoint_deterministic(kp.secret_key()).expect("checkpoint on evicted ledger");
  assert_eq!(cp.entry_count, 21);
  assert_eq!(cp.head_hash, ledger.head());
  assert!(ledger.verify_checkpoint(&cp, kp.public_key()).is_ok());

  // Zero capacity clamps safely to 1 so append never panics.
  let mut single = IntegrityLedger::with_max_entries(0);
  assert_eq!(single.max_entries(), 1);
  single.append("first", blake3_hash(b"1"));
  single.append("second", blake3_hash(b"2"));
  assert_eq!(single.len(), 1);
  assert_eq!(single.evicted_count(), 1);
  assert_eq!(single.entries()[0].kind, "second");
  assert!(single.verify().is_ok());
}

#[test]
fn ledger_decode_limits_rejects_oversized_and_malicious_payloads() {
  let mut ledger = IntegrityLedger::new();
  for i in 0..5u64 {
    ledger.append(format!("kind-{i:02}"), blake3_hash(&i.to_le_bytes()));
  }
  let wire = ledger.to_postcard().unwrap();

  // Exact tight limits succeed.
  let tight = LedgerDecodeLimits { max_bytes: wire.len(), max_entries: 5, max_kind_bytes: 7 };
  let decoded = IntegrityLedger::from_postcard_verified_with_limits(&wire, tight).unwrap();
  assert_eq!(decoded, ledger);

  // 1. Exceeding max_bytes rejected before decode.
  assert!(matches!(
      IntegrityLedger::from_postcard_verified_with_limits(
          &wire,
          LedgerDecodeLimits {
              max_bytes: wire.len() - 1,
              ..tight
          }
      ),
      Err(IntegrityError::LimitExceeded {
          kind: "ledger bytes",
          limit,
          actual,
      }) if limit == wire.len() - 1 && actual == wire.len()
  ));

  // 2. Exceeding max_entries rejected.
  assert!(matches!(
    IntegrityLedger::from_postcard_verified_with_limits(&wire, LedgerDecodeLimits { max_entries: 4, ..tight }),
    Err(IntegrityError::LimitExceeded { kind: "ledger entries", limit: 4, actual: 5 })
  ));

  // 3. Exceeding max_kind_bytes rejected.
  assert!(matches!(
    IntegrityLedger::from_postcard_verified_with_limits(&wire, LedgerDecodeLimits { max_kind_bytes: 6, ..tight }),
    Err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: 6, actual: 7 })
  ));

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

#[test]
fn evicted_ledger_postcard_round_trip_checkpoint_tamper_and_limits() {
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
  assert_eq!(restored.entries(), ledger.entries());
  assert!(restored.verify().is_ok());
  assert!(restored.get(5).is_none());
  assert_eq!(restored.get(6), ledger.get(6));
  assert_eq!(restored.get(9), ledger.get(9));

  // Tight limits on evicted ledger succeed and enforce max_entries.
  let tight = LedgerDecodeLimits { max_bytes: wire.len(), max_entries: 4, max_kind_bytes: 16 };
  let restored_tight = IntegrityLedger::from_postcard_verified_with_limits(&wire, tight).expect("tight decode");
  assert_eq!(restored_tight, ledger);
  assert!(matches!(
    IntegrityLedger::from_postcard_verified_with_limits(&wire, LedgerDecodeLimits { max_entries: 3, ..tight }),
    Err(IntegrityError::LimitExceeded { kind: "ledger entries", limit: 3, actual: 4 })
  ));

  // 2. ML-DSA-65 LedgerCheckpoint verifies on the deserialized evicted ledger.
  let kp = MlDsa65Keypair::from_seed(&[0x5au8; ML_DSA_65_SEED_LEN]);
  let cp = ledger.sign_checkpoint_deterministic(kp.secret_key()).expect("sign evicted ledger checkpoint");
  assert_eq!(cp.entry_count, 10);
  assert_eq!(cp.head_hash, hashes[9]);
  assert!(restored.verify_checkpoint(&cp, kp.public_key()).is_ok());

  // 3. Tampering with evicted_count is rejected.
  let bad_evicted_wire = postcard::to_allocvec(&(7u64, hashes[5], ledger.entries())).unwrap();
  assert!(matches!(IntegrityLedger::from_postcard_verified(&bad_evicted_wire), Err(IntegrityError::SequenceMismatch { index: 0, expected: 7, actual: 6 })));

  // 4. Tampering with anchor_prev_hash is rejected.
  let bad_anchor = blake3_hash(b"forged-anchor");
  let bad_anchor_wire = postcard::to_allocvec(&(6u64, bad_anchor, ledger.entries())).unwrap();
  assert!(matches!(IntegrityLedger::from_postcard_verified(&bad_anchor_wire), Err(IntegrityError::BrokenLink { index: 0, expected, actual }) if expected == bad_anchor && actual == hashes[5]));

  // 5. Forging non-zero anchor_prev_hash with evicted_count == 0 is rejected (empty and non-empty).
  let forged_empty_anchor = postcard::to_allocvec(&(0u64, bad_anchor, Vec::<LedgerEntry>::new())).unwrap();
  assert!(matches!(
    IntegrityLedger::from_postcard_verified(&forged_empty_anchor),
    Err(IntegrityError::BrokenLink { index: 0, expected, actual }) if expected == Blake3Hash::ZERO && actual == bad_anchor
  ));

  let forged_entry_payload = blake3_hash(b"forged-entry");
  let mut forged_entry = ledger.entries()[0].clone();
  forged_entry.seq = 0;
  forged_entry.prev_hash = bad_anchor;
  forged_entry.payload_hash = forged_entry_payload;
  // Recompute a valid-looking entry_hash via a temporary chain? Even if entry_hash matched,
  // verify() must reject evicted_count == 0 with non-zero anchor before checking entries.
  let forged_non_empty_anchor = postcard::to_allocvec(&(0u64, bad_anchor, vec![forged_entry])).unwrap();
  assert!(matches!(
    IntegrityLedger::from_postcard_verified(&forged_non_empty_anchor),
    Err(IntegrityError::BrokenLink { index: 0, expected, actual }) if expected == Blake3Hash::ZERO && actual == bad_anchor
  ));

  // 6. Non-zero evicted_count with empty retained entries is rejected.
  let forged_evicted_empty = postcard::to_allocvec(&(6u64, hashes[5], Vec::<LedgerEntry>::new())).unwrap();
  assert!(matches!(IntegrityLedger::from_postcard_verified(&forged_evicted_empty), Err(IntegrityError::SequenceMismatch { index: 0, expected: 6, actual: 0 })));

  // 7. Tampering with retained entry data in an evicted ledger is rejected.
  let mut tampered_entries = ledger.entries().to_vec();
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

#[test]
fn ml_dsa_65_secret_key_debug_redacts_key_bytes() {
  let kp = MlDsa65Keypair::from_seed(&[0x7au8; ML_DSA_65_SEED_LEN]);
  let sk = kp.secret_key();
  let sk_bytes = sk.to_bytes();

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
  assert!(matches!(LedgerCheckpoint::from_postcard(truncated), Err(IntegrityError::Serialization(_))));
  assert!(matches!(IntegrityLedger::from_postcard_verified(truncated), Err(IntegrityError::Serialization(_))));
}

#[cfg(feature = "pqc")]
#[test]
fn ml_kem_768_key_agreement_and_mac_verification() {
  // Deterministic seed path (also exercises wasm32-compatible API)
  let det_rx = MlKem768Receiver::from_seed([0x11u8; 32], [0x22u8; 32]);
  let (det_ct, det_sender) = offer_with_seed(det_rx.public(), [0x33u8; 32]).expect("offer");
  assert_eq!(det_ct.len(), ML_KEM_768_CT_LEN);
  let det_recv = det_rx.accept(&det_ct).expect("accept");
  let det_tag = det_sender.tag(b"deterministic-hello");
  assert!(det_recv.check(b"deterministic-hello", &det_tag));
  assert!(!det_recv.check(b"deterministic-hullo", &det_tag));

  // Fresh randomized key agreement on native targets
  #[cfg(not(target_arch = "wasm32"))]
  {
    let receiver = MlKem768Receiver::generate().expect("generate ML-KEM-768 receiver");
    assert_eq!(receiver.public().len(), ML_KEM_768_EK_LEN);
    let (ct, sender) = offer(receiver.public()).expect("encapsulate");
    let received = receiver.accept(&ct).expect("decapsulate");

    let msg = b"post-quantum authenticated payload";
    let tag = sender.tag(msg);
    assert!(received.check(msg, &tag));
    assert!(!received.check(b"tampered payload", &tag));

    let mut bad_tag = tag;
    bad_tag[0] ^= 0x01;
    assert!(!received.check(msg, &bad_tag));

    // Truncated ciphertext is rejected
    assert!(matches!(receiver.accept(&ct[1..]), Err(IntegrityError::InvalidLength { .. })));

    // Implicit rejection: flipping a ciphertext byte derives an unrelated session key
    let mut flipped_ct = ct.clone();
    flipped_ct[0] ^= 0x80;
    let wrong_session = receiver.accept(&flipped_ct).expect("implicit rejection");
    assert!(!wrong_session.check(msg, &tag));

    // Invalid public key length rejected
    assert!(matches!(offer(&receiver.public()[1..]), Err(IntegrityError::InvalidLength { .. })));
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

#[cfg(feature = "pqc")]
#[test]
fn signed_envelope_wire_layout_and_revocation_rejection() {
  #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
  struct SampleBody {
    name: String,
    digest: Blake3Hash,
  }
  #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
  struct FlatEquivalent {
    version: u16,
    key_id: Blake3Hash,
    name: String,
    digest: Blake3Hash,
    signature: MlDsa65Signature,
  }

  let kp = MlDsa65Keypair::from_seed(&[0x51u8; 32]);
  let ctx = b"cordis:test:envelope:v1";
  let digest_fn = |ver: u16, kid: &Blake3Hash, body: &SampleBody| {
    let mut h = Blake3Hasher::new();
    h.update(&ver.to_le_bytes()).update(kid.as_bytes()).update_len_prefixed(body.name.as_bytes()).update(body.digest.as_bytes());
    h.finalize()
  };

  let body = SampleBody { name: "artifact.wasm".into(), digest: blake3_hash(b"payload") };
  let env = SignedEnvelope::sign_deterministic(kp.secret_key(), 1, body.clone(), ctx, digest_fn).expect("sign envelope");
  let wire = env.to_postcard().expect("encode envelope");

  // Exact positional postcard wire layout matches a flat struct with zero framing bytes
  let flat = FlatEquivalent { version: env.version, key_id: env.key_id, name: body.name, digest: body.digest, signature: env.signature.clone() };
  assert_eq!(wire, cordis_integrity::codec::encode_postcard(&flat).unwrap());

  // Round-trip & trailing byte / version mismatch rejection
  let decoded: SignedEnvelope<SampleBody> = SignedEnvelope::from_postcard(&wire, 1, "sample").expect("decode");
  assert_eq!(decoded, env);
  let mut with_trailing = wire.clone();
  with_trailing.push(0x00);
  assert!(matches!(SignedEnvelope::<SampleBody>::from_postcard(&with_trailing, 1, "sample"), Err(IntegrityError::Serialization(_))));
  assert!(matches!(SignedEnvelope::<SampleBody>::from_postcard(&wire, 2, "sample"), Err(IntegrityError::Serialization(_))));

  // TrustStore verification and revoked-key rejection
  let mut store = TrustStore::new();
  let kid = store.insert(kp.public_key().clone()).unwrap();
  decoded.verify_with_trust_store(&store, 1, ctx, digest_fn).expect("trusted key verifies");
  store.revoke(kid);
  assert_eq!(decoded.verify_with_trust_store(&store, 1, ctx, digest_fn), Err(IntegrityError::RevokedKey(kid)));

  assert_eq!(sidecar_path_for(std::path::Path::new("dir/app.wasm"), "sig"), std::path::PathBuf::from("dir/app.wasm.sig"));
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

  // Unknown key is rejected with UntrustedKey.
  let cp_unknown = ledger.sign_checkpoint_deterministic(kp_unknown.secret_key()).expect("sign unknown");
  assert_eq!(ledger.verify_checkpoint_with_trust_store(&cp_unknown, &store), Err(IntegrityError::UntrustedKey(kp_unknown.public_key().key_id())));

  // Revoking the old key rejects its checkpoint with RevokedKey while the rotated key still verifies.
  assert!(store.revoke(old_id));
  assert_eq!(ledger_v1.verify_checkpoint_with_trust_store(&cp_old, &store), Err(IntegrityError::RevokedKey(old_id)));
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

#[test]
fn ml_dsa_65_cached_key_accessors_equality_and_try_from_slice_parity() {
  let kp = MlDsa65Keypair::from_seed(&[0x71u8; ML_DSA_65_SEED_LEN]);
  let other_kp = MlDsa65Keypair::from_seed(&[0x72u8; ML_DSA_65_SEED_LEN]);

  let sk_bytes = kp.secret_key().to_bytes();
  let sk_rt = MlDsa65SecretKey::try_from_slice(&sk_bytes).expect("decode secret key");
  let pk_bytes = kp.public_key().to_bytes();
  let pk_rt = MlDsa65PublicKey::try_from_slice(&pk_bytes).expect("decode public key");

  // Cached key_id, public_key, public_key_ref, as_bytes, and to_bytes all match.
  assert_eq!(kp.secret_key().key_id(), kp.public_key().key_id());
  assert_eq!(sk_rt.key_id(), kp.public_key().key_id());
  assert_eq!(pk_rt.key_id(), kp.public_key().key_id());
  assert_eq!(kp.secret_key().public_key_ref(), kp.public_key());
  assert_eq!(sk_rt.public_key_ref(), kp.public_key());
  assert_eq!(sk_rt.public_key(), *kp.public_key());
  assert_eq!(kp.public_key().as_bytes(), &pk_bytes);
  assert_eq!(pk_rt.as_bytes(), &pk_bytes);
  assert_eq!(sk_rt.public_key_ref().as_bytes(), &pk_bytes);
  assert_eq!(sk_rt.to_bytes(), sk_bytes);

  // PartialEq matches for equivalent keys and rejects distinct keys.
  assert_eq!(pk_rt, *kp.public_key());
  assert_eq!(sk_rt.public_key(), pk_rt);
  assert_ne!(pk_rt, *other_kp.public_key());
  assert_ne!(sk_rt.public_key(), *other_kp.public_key());

  // Deterministic signatures and SignedEnvelope output match between from_seed and try_from_slice.
  let msg = b"cached-ml-dsa-65-key-parity";
  let ctx = b"cordis:test:key-cache:v1";
  let sig_seed = kp.secret_key().sign_deterministic(msg, ctx).expect("sign from_seed");
  let sig_rt = sk_rt.sign_deterministic(msg, ctx).expect("sign try_from_slice");
  assert_eq!(sig_seed, sig_rt);
  assert!(pk_rt.verify_strict(msg, &sig_rt, ctx).is_ok());
  assert!(sk_rt.public_key_ref().verify_strict(msg, &sig_seed, ctx).is_ok());

  let digest_fn = |ver: u16, kid: &Blake3Hash, body: &String| {
    let mut h = Blake3Hasher::new();
    h.update(&ver.to_le_bytes()).update(kid.as_bytes()).update_len_prefixed(body.as_bytes());
    h.finalize()
  };
  let env_seed = SignedEnvelope::sign_deterministic(kp.secret_key(), 1, "payload".to_string(), ctx, digest_fn).expect("env seed");
  let env_rt = SignedEnvelope::sign_deterministic(&sk_rt, 1, "payload".to_string(), ctx, digest_fn).expect("env rt");
  assert_eq!(env_seed, env_rt);
  assert!(env_rt.verify_with_key(&pk_rt, 1, ctx, digest_fn).is_ok());
}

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
  let mut tampered_entries = valid.entries().to_vec();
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
  use cordis_integrity::codec::{HexDecodeError, decode_hex_array, decode_hex_bytes, encode_hex_lower};
  assert_eq!(encode_hex_lower(&[]), "");
  assert_eq!(encode_hex_lower(&[0x00, 0x0a, 0xde, 0xad, 0xff]), "000adeadff");
  assert_eq!(decode_hex_bytes("").unwrap(), Vec::<u8>::new());
  assert_eq!(decode_hex_bytes("000aDEadFF").unwrap(), vec![0x00, 0x0a, 0xde, 0xad, 0xff]);
  assert_eq!(decode_hex_bytes("abc"), Err(HexDecodeError::OddLength { actual: 3 }));
  assert_eq!(decode_hex_bytes("0aZZ"), Err(HexDecodeError::InvalidByte { offset: 2, byte: b'Z' }));
  let digest_bytes = [0xab; 32];
  let digest_hex = encode_hex_lower(&digest_bytes);
  assert_eq!(digest_hex.len(), 64);
  assert_eq!(decode_hex_array::<32>(&digest_hex).unwrap(), digest_bytes);
  assert_eq!(decode_hex_array::<32>(&digest_hex.to_uppercase()).unwrap(), digest_bytes);
  assert_eq!(decode_hex_array::<32>("deadbeef"), Err(HexDecodeError::InvalidLength { expected: 64, actual: 8 }));
  let mut bad_hex = digest_hex;
  bad_hex.replace_range(5..6, "g");
  assert_eq!(decode_hex_array::<32>(&bad_hex), Err(HexDecodeError::InvalidByte { offset: 5, byte: b'g' }));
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

#[cfg(feature = "ledger")]
#[test]
fn ledger_streaming_decode_rejects_excess_entries_and_kind_mid_stream() {
  // Build a truncated stream claiming 100 entries but only containing 5 entries.
  // Streaming decode with max_entries = 4 must stop at entry 5 and return LimitExceeded
  // (rather than trying to decode all 100 entries and hitting EOF / Serialization error).
  let mut sample = IntegrityLedger::new();
  for i in 0..5u64 {
    sample.append(format!("ev.{i}"), blake3_hash(&i.to_le_bytes()));
  }
  let mut stream = Vec::new();
  stream.push(0x00); // evicted_count = 0
  stream.extend_from_slice(Blake3Hash::ZERO.as_bytes());
  stream.push(100u8); // varint claiming 100 entries
  for entry in sample.iter() {
    stream.extend_from_slice(&postcard::to_allocvec(entry).unwrap());
  }
  let limits = LedgerDecodeLimits { max_bytes: usize::MAX, max_entries: 4, max_kind_bytes: 64 };
  assert_eq!(IntegrityLedger::from_postcard_verified_with_limits(&stream, limits), Err(IntegrityError::LimitExceeded { kind: "ledger entries", limit: 4, actual: 5 }));

  // Oversized kind in the first entry of a truncated stream is rejected mid-stream before EOF.
  let mut bad_kind_ledger = IntegrityLedger::new();
  bad_kind_ledger.append("a".repeat(20), blake3_hash(b"payload"));
  let mut kind_stream = Vec::new();
  kind_stream.push(0x00);
  kind_stream.extend_from_slice(Blake3Hash::ZERO.as_bytes());
  kind_stream.push(10u8); // varint claiming 10 entries, only 1 present
  kind_stream.extend_from_slice(&postcard::to_allocvec(bad_kind_ledger.get(0).unwrap()).unwrap());
  let kind_limits = LedgerDecodeLimits { max_bytes: usize::MAX, max_entries: 16, max_kind_bytes: 8 };
  assert_eq!(IntegrityLedger::from_postcard_verified_with_limits(&kind_stream, kind_limits), Err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: 8, actual: 20 }));

  // Stream claiming DEFAULT_LEDGER_MAX_ENTRIES + 1 entries stops right after DEFAULT_LEDGER_MAX_ENTRIES.
  let entry_bytes = postcard::to_allocvec(sample.get(0).unwrap()).unwrap();
  let count = DEFAULT_LEDGER_MAX_ENTRIES + 1;
  let mut max_stream = Vec::with_capacity(1 + BLAKE3_HASH_LEN + 5 + entry_bytes.len() * count);
  max_stream.push(0x00);
  max_stream.extend_from_slice(Blake3Hash::ZERO.as_bytes());
  max_stream.extend_from_slice(&postcard::to_allocvec(&count).unwrap());
  for _ in 0..count {
    max_stream.extend_from_slice(&entry_bytes);
  }
  assert_eq!(
    IntegrityLedger::from_postcard_verified_with_limits(&max_stream, LedgerDecodeLimits { max_bytes: usize::MAX, ..LedgerDecodeLimits::default() }),
    Err(IntegrityError::LimitExceeded { kind: "ledger entries", limit: DEFAULT_LEDGER_MAX_ENTRIES, actual: count })
  );
  assert!(postcard::from_bytes::<IntegrityLedger>(&max_stream).is_err());
}

#[test]
fn blake3_hash_postcard_with_domain_matches_domain_separated_output() {
  #[derive(Serialize)]
  struct Payload {
    tag: String,
    count: u64,
    bytes: Vec<u8>,
  }

  let payload = Payload { tag: "cordis-envelope".to_owned(), count: 42, bytes: vec![1, 2, 3, 4, 5] };
  let domain_a = b"cordis:domain:a:v1\0";
  let domain_b = b"cordis:domain:b:v1\0";

  let hashed_a = blake3_hash_postcard_with_domain(domain_a, &payload).unwrap();
  let hashed_b = blake3_hash_postcard_with_domain(domain_b, &payload).unwrap();

  let mut expected = Blake3Hasher::new();
  expected.update(domain_a).update(&postcard::to_allocvec(&payload).unwrap());
  assert_eq!(hashed_a, expected.finalize());
  assert_ne!(hashed_a, hashed_b);
  assert_eq!(blake3_hash_postcard_with_domain(b"", &payload).unwrap(), blake3_hash_postcard(&payload).unwrap());
}

#[cfg(all(feature = "pqc", feature = "ledger"))]
#[test]
fn ledger_checkpoint_roundtrips_and_verifies_via_signed_envelope() {
  #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
  struct CheckpointBodyWire {
    entry_count: u64,
    head_hash: Blake3Hash,
    merkle_root: Blake3Hash,
  }

  let kp = MlDsa65Keypair::from_seed(&[0x99u8; ML_DSA_65_SEED_LEN]);
  let mut store = TrustStore::new();
  let kid = store.insert(kp.public_key().clone()).unwrap();

  let mut ledger = IntegrityLedger::new();
  ledger.append("init", blake3_hash(b"entry-0"));
  ledger.append("commit", blake3_hash(b"entry-1"));

  let cp = ledger.sign_checkpoint_deterministic(kp.secret_key()).expect("sign checkpoint");
  let wire = cp.to_postcard().expect("encode checkpoint");
  let decoded = LedgerCheckpoint::from_postcard(&wire).expect("decode checkpoint");
  assert_eq!(decoded, cp);
  assert!(decoded.verify_signature(kp.public_key()).is_ok());
  assert!(decoded.verify_signature_with_trust_store(&store).is_ok());

  // V2 checkpoint wire format decodes directly as SignedEnvelope and verifies via SignedEnvelope APIs.
  let env: SignedEnvelope<CheckpointBodyWire> = SignedEnvelope::from_postcard(&wire, LEDGER_CHECKPOINT_VERSION_V2, "ledger checkpoint").expect("decode as SignedEnvelope");
  assert_eq!(env.version, cp.version);
  assert_eq!(env.key_id, cp.key_id);
  assert_eq!(env.body.entry_count, cp.entry_count);
  assert_eq!(env.body.head_hash, cp.head_hash);
  assert_eq!(Some(env.body.merkle_root), cp.merkle_root);
  assert_eq!(env.signature, cp.signature);

  let ctx = b"cordis:integrity:ledger-checkpoint:v2";
  let digest_fn = |v: u16, key_id: &Blake3Hash, body: &CheckpointBodyWire| LedgerCheckpoint::signing_payload_v2(v, body.entry_count, &body.head_hash, &body.merkle_root, key_id);
  assert!(env.verify_with_key(kp.public_key(), LEDGER_CHECKPOINT_VERSION_V2, ctx, digest_fn).is_ok());
  assert!(env.verify_with_trust_store(&store, LEDGER_CHECKPOINT_VERSION_V2, ctx, digest_fn).is_ok());

  store.revoke(kid);
  assert_eq!(env.verify_with_trust_store(&store, LEDGER_CHECKPOINT_VERSION_V2, ctx, digest_fn), Err(IntegrityError::RevokedKey(kid)));
  assert_eq!(decoded.verify_signature_with_trust_store(&store), Err(IntegrityError::RevokedKey(kid)));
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
fn ml_dsa_65_secret_key_needs_drop_and_clone_survives_drop() {
  assert!(std::mem::needs_drop::<MlDsa65SecretKey>());
  let kp = MlDsa65Keypair::from_seed(&[0xb1u8; ML_DSA_65_SEED_LEN]);
  let sk_clone = kp.secret_key().clone();
  let pk = kp.public_key().clone();
  drop(kp);
  let sig = sk_clone.sign_deterministic(b"post-drop-signing", b"cordis.drop.v1").expect("cloned secret key signs after original dropped");
  assert!(pk.verify_strict(b"post-drop-signing", &sig, b"cordis.drop.v1").is_ok());
}

#[cfg(feature = "pqc")]
#[test]
fn multi_signed_envelope_quorum_dedup_revocation_tamper_and_bounded_decode() {
  #[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
  struct ReleaseBody {
    name: String,
    digest: Blake3Hash,
  }

  let kp1 = MlDsa65Keypair::from_seed(&[0xc1u8; ML_DSA_65_SEED_LEN]);
  let kp2 = MlDsa65Keypair::from_seed(&[0xc2u8; ML_DSA_65_SEED_LEN]);
  let kp3 = MlDsa65Keypair::from_seed(&[0xc3u8; ML_DSA_65_SEED_LEN]);
  let kp_untrusted = MlDsa65Keypair::from_seed(&[0xc4u8; ML_DSA_65_SEED_LEN]);

  let mut store = TrustStore::new();
  let id1 = store.insert(kp1.public_key().clone()).unwrap();
  store.insert(kp2.public_key().clone()).unwrap();
  store.insert(kp3.public_key().clone()).unwrap();

  let ctx = b"cordis:test:multisig:v1";
  let digest_fn = |ver: u16, body: &ReleaseBody| {
    let mut h = Blake3Hasher::new();
    h.update(b"cordis:test:multisig:v1\0").update(&ver.to_le_bytes()).update_len_prefixed(body.name.as_bytes()).update(body.digest.as_bytes());
    h.finalize()
  };

  let body = ReleaseBody { name: "plugin.wasm".into(), digest: blake3_hash(b"wasm-artifact") };
  let mut env = MultiSignedEnvelope::sign_deterministic(kp1.secret_key(), 1, body.clone(), ctx, digest_fn).expect("initial sign");
  assert_eq!(env.body, body);
  assert_eq!(env.signatures.len(), 1);

  // Threshold 0 is always rejected.
  assert_eq!(env.verify_quorum(&store, 1, ctx, 0, digest_fn), Err(IntegrityError::InvalidThreshold { threshold: 0 }));

  // 1-of-3 passes threshold 1, fails threshold 2.
  assert_eq!(env.verify_quorum(&store, 1, ctx, 1, digest_fn), Ok(1));
  assert_eq!(env.verify_quorum(&store, 1, ctx, 2, digest_fn), Err(IntegrityError::QuorumNotMet { required: 2, verified: 1 }));

  // Duplicate signature from the same trusted key must NOT count twice.
  let mut dup_env = env.clone();
  dup_env.cosign_deterministic(kp1.secret_key(), ctx, digest_fn).expect("duplicate cosign");
  assert_eq!(dup_env.signatures.len(), 2);
  assert_eq!(dup_env.verify_quorum(&store, 1, ctx, 2, digest_fn), Err(IntegrityError::QuorumNotMet { required: 2, verified: 1 }));

  // Untrusted key co-signature does NOT count toward quorum.
  let mut untrusted_env = env.clone();
  untrusted_env.cosign_deterministic(kp_untrusted.secret_key(), ctx, digest_fn).expect("untrusted cosign");
  assert_eq!(untrusted_env.verify_quorum(&store, 1, ctx, 2, digest_fn), Err(IntegrityError::QuorumNotMet { required: 2, verified: 1 }));

  // Append second distinct trusted co-signature without mutating body.
  env.cosign_deterministic(kp2.secret_key(), ctx, digest_fn).expect("cosign kp2");
  assert_eq!(env.body, body);
  assert_eq!(env.signatures.len(), 2);
  assert_eq!(env.verify_quorum(&store, 1, ctx, 2, digest_fn), Ok(2));
  assert_eq!(env.verify_quorum(&store, 1, ctx, 3, digest_fn), Err(IntegrityError::QuorumNotMet { required: 3, verified: 2 }));

  // Postcard round-trip, trailing-byte rejection, version mismatch, and oversized rejection.
  let wire = env.to_postcard().expect("encode multisig envelope");
  let decoded: MultiSignedEnvelope<ReleaseBody> = MultiSignedEnvelope::from_postcard(&wire, 1, "release envelope").expect("decode multisig envelope");
  assert_eq!(decoded, env);
  assert_eq!(decoded.verify_quorum(&store, 1, ctx, 2, digest_fn), Ok(2));

  let mut trailing = wire.clone();
  trailing.push(0x01);
  assert!(matches!(MultiSignedEnvelope::<ReleaseBody>::from_postcard(&trailing, 1, "release envelope"), Err(IntegrityError::Serialization(msg)) if msg.contains("trailing")));
  assert!(matches!(MultiSignedEnvelope::<ReleaseBody>::from_postcard(&wire, 2, "release envelope"), Err(IntegrityError::Serialization(_))));
  assert!(matches!(
    decode_versioned_postcard_with_max_bytes::<MultiSignedEnvelope<ReleaseBody>>(&wire, wire.len() - 1, 1, |e| e.version, "release envelope"),
    Err(IntegrityError::LimitExceeded { kind: "postcard bytes", .. })
  ));

  // Forged signature entry for kp2 before a valid signature for kp2 does not poison kp2, and kp2 still counts only once.
  let mut forged_then_valid = decoded.clone();
  let mut bad_sig_bytes = *forged_then_valid.signatures[1].signature.as_bytes();
  bad_sig_bytes[0] ^= 0xff;
  let valid_kp2 = forged_then_valid.signatures[1].clone();
  forged_then_valid.signatures[1].signature = MlDsa65Signature::from_bytes(bad_sig_bytes);
  forged_then_valid.signatures.push(valid_kp2);
  assert_eq!(forged_then_valid.verify_quorum(&store, 1, ctx, 2, digest_fn), Ok(2));
  assert_eq!(forged_then_valid.verify_quorum(&store, 1, ctx, 3, digest_fn), Err(IntegrityError::QuorumNotMet { required: 3, verified: 2 }));

  // Tampered payload fails quorum verification.
  let mut tampered = decoded.clone();
  tampered.body.name = "evil.wasm".into();
  assert_eq!(tampered.verify_quorum(&store, 1, ctx, 1, digest_fn), Err(IntegrityError::QuorumNotMet { required: 1, verified: 0 }));

  // Revoking one of the two signers drops verified signers from 2 to 1.
  store.revoke(id1);
  assert_eq!(decoded.verify_quorum(&store, 1, ctx, 2, digest_fn), Err(IntegrityError::QuorumNotMet { required: 2, verified: 1 }));
  assert_eq!(decoded.verify_quorum(&store, 1, ctx, 1, digest_fn), Ok(1));

  // Third active signer restores 2-of-3 quorum after key 1 was revoked.
  let mut restored = decoded;
  restored.cosign_deterministic(kp3.secret_key(), ctx, digest_fn).expect("cosign kp3");
  assert_eq!(restored.verify_quorum(&store, 1, ctx, 2, digest_fn), Ok(2));
}

#[cfg(all(feature = "pqc", feature = "ledger"))]
#[test]
fn ledger_checkpoint_v3_multisig_quorum_and_v1_v2_compatibility() {
  let kp1 = MlDsa65Keypair::from_seed(&[0xd1u8; ML_DSA_65_SEED_LEN]);
  let kp2 = MlDsa65Keypair::from_seed(&[0xd2u8; ML_DSA_65_SEED_LEN]);
  let kp3 = MlDsa65Keypair::from_seed(&[0xd3u8; ML_DSA_65_SEED_LEN]);
  let kp_other = MlDsa65Keypair::from_seed(&[0xd4u8; ML_DSA_65_SEED_LEN]);

  let mut store = TrustStore::new();
  let id1 = store.insert(kp1.public_key().clone()).unwrap();
  store.insert(kp2.public_key().clone()).unwrap();
  store.insert(kp3.public_key().clone()).unwrap();

  let mut ledger = IntegrityLedger::new();
  ledger.append("boot", blake3_hash(b"entry-0"));
  ledger.append("deploy", blake3_hash(b"entry-1"));
  ledger.append("audit", blake3_hash(b"entry-2"));

  // V2 single-signer checkpoint verifies with threshold 1 and fails threshold 2.
  let mut cp_v2 = ledger.sign_checkpoint_deterministic(kp1.secret_key()).expect("sign v2");
  assert_eq!(ledger.verify_checkpoint_quorum(&cp_v2, &store, 1), Ok(1));
  assert_eq!(ledger.verify_checkpoint_quorum(&cp_v2, &store, 2), Err(IntegrityError::QuorumNotMet { required: 2, verified: 1 }));
  assert_eq!(ledger.verify_checkpoint_quorum(&cp_v2, &store, 0), Err(IntegrityError::InvalidThreshold { threshold: 0 }));
  assert!(matches!(cp_v2.cosign_deterministic(kp2.secret_key()), Err(IntegrityError::Serialization(_))));

  // V1 legacy single-signer checkpoint verifies with threshold 1 and fails threshold 2.
  #[derive(Serialize)]
  struct LegacyV1Wire {
    version: u16,
    entry_count: u64,
    head_hash: Blake3Hash,
    key_id: Blake3Hash,
    signature: MlDsa65Signature,
  }
  let v1_payload = LedgerCheckpoint::signing_payload(LEDGER_CHECKPOINT_VERSION_V1, ledger.total_count(), &ledger.head(), &id1);
  let v1_sig = kp1.secret_key().sign_deterministic(v1_payload.as_bytes(), b"cordis:integrity:ledger-checkpoint:v1").unwrap();
  let v1_wire = postcard::to_allocvec(&LegacyV1Wire { version: LEDGER_CHECKPOINT_VERSION_V1, entry_count: ledger.total_count(), head_hash: ledger.head(), key_id: id1, signature: v1_sig }).unwrap();
  let cp_v1 = LedgerCheckpoint::from_postcard(&v1_wire).expect("decode v1");
  assert_eq!(ledger.verify_checkpoint_quorum(&cp_v1, &store, 1), Ok(1));
  assert_eq!(ledger.verify_checkpoint_quorum(&cp_v1, &store, 2), Err(IntegrityError::QuorumNotMet { required: 2, verified: 1 }));

  // V3 multisig checkpoint: sign with kp1, co-sign with kp2, round-trip via postcard.
  let mut cp_v3 = ledger.sign_checkpoint_multisig_deterministic(kp1.secret_key()).expect("sign v3");
  assert_eq!(cp_v3.version, LEDGER_CHECKPOINT_VERSION_V3);
  assert_eq!(cp_v3.signature_count(), 1);
  assert_eq!(ledger.verify_checkpoint_quorum(&cp_v3, &store, 1), Ok(1));
  assert_eq!(ledger.verify_checkpoint_quorum(&cp_v3, &store, 2), Err(IntegrityError::QuorumNotMet { required: 2, verified: 1 }));

  // Duplicate kp1 signature does not satisfy threshold 2.
  let mut dup_v3 = cp_v3.clone();
  dup_v3.cosign_deterministic(kp1.secret_key()).expect("dup cosign");
  assert_eq!(dup_v3.signature_count(), 2);
  assert_eq!(ledger.verify_checkpoint_quorum(&dup_v3, &store, 2), Err(IntegrityError::QuorumNotMet { required: 2, verified: 1 }));

  cp_v3.cosign_deterministic(kp2.secret_key()).expect("cosign kp2");
  assert_eq!(cp_v3.signature_count(), 2);

  let v3_wire = cp_v3.to_postcard().expect("encode v3");
  let v3_decoded = LedgerCheckpoint::from_postcard(&v3_wire).expect("decode v3");
  assert_eq!(v3_decoded, cp_v3);
  assert_eq!(ledger.verify_checkpoint_quorum(&v3_decoded, &store, 2), Ok(2));
  assert!(ledger.verify_checkpoint(&v3_decoded, kp1.public_key()).is_ok());
  assert!(ledger.verify_checkpoint(&v3_decoded, kp2.public_key()).is_ok());
  assert_eq!(ledger.verify_checkpoint(&v3_decoded, kp_other.public_key()), Err(IntegrityError::VerificationFailed));
  assert!(ledger.verify_checkpoint_with_trust_store(&v3_decoded, &store).is_ok());

  // Trailing bytes and empty v3 signature list are rejected cleanly.
  let mut v3_trailing = v3_wire;
  v3_trailing.push(0xAA);
  assert!(matches!(LedgerCheckpoint::from_postcard(&v3_trailing), Err(IntegrityError::Serialization(msg)) if msg.contains("trailing")));

  let empty_v3_wire = postcard::to_allocvec(&(LEDGER_CHECKPOINT_VERSION_V3, ledger.total_count(), ledger.head(), ledger.merkle_root(), Vec::<SignatureEntry>::new())).unwrap();
  assert!(matches!(LedgerCheckpoint::from_postcard(&empty_v3_wire), Err(IntegrityError::Serialization(_))));

  // Tampered merkle_root is rejected.
  let mut bad_root = v3_decoded.clone();
  bad_root.merkle_root = Some(blake3_hash(b"forged-v3-root"));
  assert!(matches!(ledger.verify_checkpoint_quorum(&bad_root, &store, 1), Err(IntegrityError::DigestMismatch { .. })));

  // Revoking kp1 drops quorum below 2; co-signing with kp3 restores quorum to 2.
  store.revoke(id1);
  assert_eq!(ledger.verify_checkpoint_quorum(&v3_decoded, &store, 2), Err(IntegrityError::QuorumNotMet { required: 2, verified: 1 }));
  assert_eq!(ledger.verify_checkpoint_quorum(&v3_decoded, &store, 1), Ok(1));

  let mut v3_rotated = v3_decoded;
  v3_rotated.cosign_deterministic(kp3.secret_key()).expect("cosign kp3");
  assert_eq!(ledger.verify_checkpoint_quorum(&v3_rotated, &store, 2), Ok(2));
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
fn pqc_secret_types_implement_drop_zeroization() {
  assert!(std::mem::needs_drop::<SessionKey>());
  assert!(std::mem::needs_drop::<MlDsa65SecretKey>());
  assert!(std::mem::needs_drop::<MlKem768Receiver>());

  // Exercise full ML-DSA-65 secret key lifecycle and explicit drop.
  let kp = MlDsa65Keypair::from_seed(&[0xA1u8; ML_DSA_65_SEED_LEN]);
  let sk_bytes = kp.secret_key().to_bytes();
  let sk_copy = MlDsa65SecretKey::try_from_slice(&sk_bytes).expect("parse secret key");
  let sig = sk_copy.sign_deterministic(b"drop-test", b"ctx").expect("sign");
  assert!(kp.public_key().verify(b"drop-test", &sig, b"ctx"));
  drop(sk_copy);

  // Exercise full ML-KEM-768 receiver + SessionKey lifecycle and explicit drop.
  let receiver = MlKem768Receiver::from_seed([0xB1u8; ML_KEM_768_SEED_LEN], [0xC2u8; ML_KEM_768_SEED_LEN]);
  let (ct, sender_key) = offer_with_seed(receiver.public(), [0xD3u8; ML_KEM_768_SEED_LEN]).expect("offer");
  let receiver_key = receiver.accept(&ct).expect("accept");
  let tag = sender_key.tag(b"session-drop-test");
  assert!(receiver_key.check(b"session-drop-test", &tag));
  drop(sender_key);
  drop(receiver_key);
  drop(receiver);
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
fn ledger_proofs_and_evicted_peaks_surface_structured_postcard_limit_errors() {
  let oversized = vec![0u8; DEFAULT_MAX_POSTCARD_BYTES + 1];
  assert_eq!(MerkleInclusionProof::from_postcard(&oversized), Err(IntegrityError::LimitExceeded { kind: "postcard bytes", limit: DEFAULT_MAX_POSTCARD_BYTES, actual: oversized.len() }));
  assert_eq!(MerkleConsistencyProof::from_postcard(&oversized), Err(IntegrityError::LimitExceeded { kind: "postcard bytes", limit: DEFAULT_MAX_POSTCARD_BYTES, actual: oversized.len() }));

  // Evicted ledger whose trailing peaks slice exceeds DEFAULT_MAX_POSTCARD_BYTES surfaces LimitExceeded.
  let mut ledger = IntegrityLedger::with_max_entries(2);
  for i in 0..4u64 {
    ledger.append(format!("ev.{i}"), blake3_hash(&i.to_le_bytes()));
  }
  let mut wire = postcard::to_allocvec(&(ledger.evicted_count(), ledger.anchor_prev_hash(), ledger.entries())).expect("encode wire");
  wire.extend_from_slice(&oversized);
  let limits = LedgerDecodeLimits { max_bytes: usize::MAX, ..LedgerDecodeLimits::default() };
  assert_eq!(
    IntegrityLedger::from_postcard_verified_with_limits(&wire, limits),
    Err(IntegrityError::LimitExceeded { kind: "postcard bytes", limit: DEFAULT_MAX_POSTCARD_BYTES, actual: oversized.len() })
  );
}
