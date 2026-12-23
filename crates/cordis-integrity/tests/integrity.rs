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
  assert_eq!(empty_cp.version, 1);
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
  future_cp.version = 2;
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
  assert!(matches!(IntegrityLedger::from_postcard_verified(&forged_huge_len), Err(IntegrityError::LimitExceeded { kind: "ledger entries", limit: DEFAULT_LEDGER_MAX_ENTRIES, actual: 1_000_000_000 })));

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

  // 8. Forged huge entry count after a multi-byte evicted_count varint + 32-byte anchor is rejected before allocation.
  let mut forged_evicted_huge = postcard::to_allocvec(&(100_000u64, hashes[5])).unwrap();
  forged_evicted_huge.extend_from_slice(&[0x80, 0x94, 0xeb, 0xdc, 0x03]); // 1_000_000_000 entries
  assert!(matches!(
    IntegrityLedger::from_postcard_verified(&forged_evicted_huge),
    Err(IntegrityError::LimitExceeded { kind: "ledger entries", limit: DEFAULT_LEDGER_MAX_ENTRIES, actual: 1_000_000_000 })
  ));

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

  let head_hex = cordis_core::encode_hex_lower(&sk_bytes[..16]);
  let mid_hex = cordis_core::encode_hex_lower(&sk_bytes[1024..1040]);
  let tail_hex = cordis_core::encode_hex_lower(&sk_bytes[ML_DSA_65_SECRET_KEY_LEN - 16..]);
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
  assert!(cordis_core::decode_postcard::<MlDsa65PublicKey>(truncated).is_err());
  assert!(cordis_core::decode_postcard::<MlDsa65Signature>(truncated).is_err());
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
    let receiver = Receiver::generate().expect("generate ML-KEM-768 receiver");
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
  let single_pk_postcard = cordis_core::encode_postcard(kp3.public_key()).unwrap();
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
  assert_eq!(wire, cordis_core::encode_postcard(&flat).unwrap());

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

#[cfg(all(feature = "pqc", feature = "ledger", not(target_arch = "wasm32")))]
#[test]
fn durable_ledger_on_disk_persistence_restart_tamper_forged_and_truncation_checks() {
  let kp = MlDsa65Keypair::from_seed(&[0x61u8; 32]);
  let stranger = MlDsa65Keypair::from_seed(&[0x62u8; 32]);

  // 1. In-memory mode: detects entry tamper, removal, and forged checkpoint
  let mut mem = DurableLedger::in_memory(kp.clone(), 3).expect("in-memory ledger");
  for i in 0..5u64 {
    mem.append("event.mem", blake3_hash(&i.to_le_bytes())).expect("append");
  }
  mem.checkpoint().expect("final checkpoint");
  let tip = mem.tip();
  assert_eq!(tip.height, 5);
  assert_eq!(tip.signed_height, 5);
  assert_eq!(verify_frames(mem.frames(), kp.public_key()), Ok(tip));

  let mut tampered = mem.frames().to_vec();
  if let LedgerFrame::Entry(ref mut e) = tampered[1] {
    e.kind = "event.tampered".into();
  }
  assert!(matches!(verify_frames(&tampered, kp.public_key()), Err(IntegrityError::EntryHashMismatch { index: 1, .. })));

  let mut removed = mem.frames().to_vec();
  removed.remove(1);
  assert!(matches!(verify_frames(&removed, kp.public_key()), Err(IntegrityError::SequenceMismatch { index: 1, .. })));

  assert!(matches!(verify_frames(mem.frames(), stranger.public_key()), Err(IntegrityError::ForgedCheckpoint { .. })));

  // 2. On-disk mode: persists frames with sync_data(), continues across restarts,
  //    and fails closed on truncation or tampering.
  let path = std::env::temp_dir().join(format!("cordis-durable-ledger-{}-{}.bin", std::process::id(), blake3_hash(b"durable-test").to_hex()));
  let _ = std::fs::remove_file(&path);

  let first_tip = {
    let mut disk = DurableLedger::open(&path, kp.clone(), 2).expect("open new ledger");
    disk.append("boot", blake3_hash(b"boot-1")).unwrap();
    disk.append("load", blake3_hash(b"wasm-1")).unwrap();
    disk.append("ready", blake3_hash(b"ready-1")).unwrap();
    disk.checkpoint().unwrap();
    disk.tip()
  };
  assert_eq!(first_tip.height, 3);
  assert_eq!(first_tip.signed_height, 3);

  // Re-open with same key continues chain seamlessly
  let second_tip = {
    let mut disk = DurableLedger::open(&path, kp.clone(), 2).expect("reopen ledger");
    assert_eq!(disk.tip(), first_tip);
    disk.append("reload", blake3_hash(b"wasm-2")).unwrap();
    disk.checkpoint().unwrap();
    disk.tip()
  };
  assert_eq!(second_tip.height, 4);
  assert_eq!(second_tip.signed_height, 4);

  let raw = std::fs::read(&path).expect("read ledger file");
  let frames = decode_frames(&raw).expect("decode frames");
  assert_eq!(verify_frames(&frames, kp.public_key()), Ok(second_tip));

  // Wrong key fails closed on open
  assert!(matches!(DurableLedger::open(&path, stranger.clone(), 2), Err(IntegrityError::ForgedCheckpoint { .. })));

  // Truncated file fails closed on decode and open
  let mut truncated = raw.clone();
  truncated.pop();
  assert!(matches!(decode_frames(&truncated), Err(IntegrityError::Truncated { .. })));
  std::fs::write(&path, &truncated).expect("write truncated ledger");
  assert!(matches!(DurableLedger::open(&path, kp.clone(), 2), Err(IntegrityError::Truncated { .. })));

  // Corrupting an entry payload byte fails closed on open
  let mut corrupted = raw;
  let mid = corrupted.len() / 4;
  corrupted[mid] ^= 0xff;
  std::fs::write(&path, &corrupted).expect("write corrupted ledger");
  assert!(DurableLedger::open(&path, kp, 2).is_err());

  let _ = std::fs::remove_file(&path);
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

#[cfg(all(feature = "pqc", feature = "ledger", not(target_arch = "wasm32")))]
#[test]
fn durable_ledger_decode_and_open_enforce_limits() {
  let kp = MlDsa65Keypair::from_seed(&[0x91u8; ML_DSA_65_SEED_LEN]);
  let path = std::env::temp_dir().join(format!("cordis-durable-limits-{}.bin", std::process::id()));
  let bad_frame_path = std::env::temp_dir().join(format!("cordis-durable-badframe-{}.bin", std::process::id()));
  let _ = std::fs::remove_file(&path);
  let _ = std::fs::remove_file(&bad_frame_path);

  let expected_tip = {
    let mut disk = DurableLedger::open(&path, kp.clone(), 2).expect("open new ledger");
    for i in 0..4u64 {
      disk.append(format!("evt-{i:02}"), blake3_hash(&i.to_le_bytes())).expect("append");
    }
    disk.tip()
  };
  let raw = std::fs::read(&path).expect("read ledger bytes");
  let tight = LedgerDecodeLimits { max_bytes: raw.len(), max_entries: 4, max_kind_bytes: 6 };

  // Exact tight limits succeed on both decode_frames_with_limits and open_with_limits.
  let frames = decode_frames_with_limits(&raw, tight).expect("tight decode");
  assert_eq!(verify_frames_with_cadence(&frames, kp.public_key(), 2), Ok(expected_tip));
  let reopened = DurableLedger::open_with_limits(&path, kp.clone(), 2, tight).expect("tight open");
  assert_eq!(reopened.tip(), expected_tip);
  drop(reopened);

  // 1. Oversized file / byte buffer rejected before unbounded read.
  let small_bytes = LedgerDecodeLimits { max_bytes: raw.len() - 1, ..tight };
  assert!(matches!(decode_frames_with_limits(&raw, small_bytes), Err(IntegrityError::LimitExceeded { kind: "ledger bytes", limit, actual }) if limit == raw.len() - 1 && actual == raw.len()));
  assert!(matches!(
    DurableLedger::open_with_limits(&path, kp.clone(), 2, small_bytes),
    Err(IntegrityError::LimitExceeded { kind: "ledger bytes", limit, actual }) if limit == raw.len() - 1 && actual == raw.len()
  ));

  // 2. Excessive entry count rejected.
  let small_entries = LedgerDecodeLimits { max_entries: 3, ..tight };
  assert!(matches!(decode_frames_with_limits(&raw, small_entries), Err(IntegrityError::LimitExceeded { kind: "ledger entries", limit: 3, actual: 4 })));
  assert!(matches!(DurableLedger::open_with_limits(&path, kp.clone(), 2, small_entries), Err(IntegrityError::LimitExceeded { kind: "ledger entries", limit: 3, actual: 4 })));

  // 3. Oversized LedgerEntry.kind rejected.
  let small_kind = LedgerDecodeLimits { max_kind_bytes: 5, ..tight };
  assert!(matches!(decode_frames_with_limits(&raw, small_kind), Err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: 5, actual: 6 })));
  assert!(matches!(DurableLedger::open_with_limits(&path, kp.clone(), 2, small_kind), Err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: 5, actual: 6 })));

  // 4. Malicious oversized frame length header (u32::MAX and > max_frame_bytes) rejected without OOM.
  let mut forged_u32_max = Vec::from(u32::MAX.to_le_bytes());
  forged_u32_max.extend_from_slice(&[0u8; 8]);
  assert!(matches!(decode_frames_with_limits(&forged_u32_max, LedgerDecodeLimits::default()), Err(IntegrityError::LimitExceeded { kind: "ledger frame bytes", .. })));
  std::fs::write(&bad_frame_path, &forged_u32_max).expect("write forged header");
  assert!(matches!(DurableLedger::open(&bad_frame_path, kp.clone(), 2), Err(IntegrityError::LimitExceeded { kind: "ledger frame bytes", .. })));

  let mut forged_5000 = Vec::from(5000u32.to_le_bytes());
  forged_5000.extend_from_slice(&[0u8; 8]);
  assert!(matches!(decode_frames_with_limits(&forged_5000, LedgerDecodeLimits::default()), Err(IntegrityError::LimitExceeded { kind: "ledger frame bytes", actual: 5000, .. })));
  std::fs::write(&bad_frame_path, &forged_5000).expect("write forged 5000 header");
  assert!(matches!(DurableLedger::open(&bad_frame_path, kp, 2), Err(IntegrityError::LimitExceeded { kind: "ledger frame bytes", actual: 5000, .. })));

  let _ = std::fs::remove_file(&path);
  let _ = std::fs::remove_file(&bad_frame_path);
}

#[cfg(all(feature = "pqc", feature = "ledger", unix))]
#[test]
fn durable_ledger_open_rejects_symlinks_and_non_regular_files() {
  use std::os::unix::fs::symlink;

  let kp = MlDsa65Keypair::from_seed(&[0x92u8; ML_DSA_65_SEED_LEN]);
  let dir = std::env::temp_dir().join(format!("cordis-durable-symlink-{}", std::process::id()));
  let _ = std::fs::remove_dir_all(&dir);
  std::fs::create_dir_all(&dir).expect("create temp dir");

  // Real target ledger file.
  let real_path = dir.join("real.bin");
  {
    let mut disk = DurableLedger::open(&real_path, kp.clone(), 1).expect("open real ledger");
    disk.append("init", blake3_hash(b"real")).expect("append");
  }
  let real_bytes = std::fs::read(&real_path).expect("read real ledger");

  // 1. Symlink to existing regular file is rejected via O_NOFOLLOW without modifying target.
  let link_existing = dir.join("link_existing.bin");
  symlink(&real_path, &link_existing).expect("symlink existing");
  assert!(matches!(DurableLedger::open(&link_existing, kp.clone(), 1), Err(IntegrityError::Io(_))));
  assert_eq!(std::fs::read(&real_path).expect("re-read real"), real_bytes);

  // 2. Dangling symlink is rejected via O_NOFOLLOW without creating target.
  let missing_target = dir.join("missing.bin");
  let link_dangling = dir.join("link_dangling.bin");
  symlink(&missing_target, &link_dangling).expect("symlink dangling");
  assert!(matches!(DurableLedger::open(&link_dangling, kp.clone(), 1), Err(IntegrityError::Io(_))));
  assert!(!missing_target.exists());

  // 3. Directory path is rejected.
  let subdir = dir.join("subdir.bin");
  std::fs::create_dir_all(&subdir).expect("create subdir");
  assert!(matches!(DurableLedger::open(&subdir, kp.clone(), 1), Err(IntegrityError::Io(_))));

  // 4. Non-regular file (FIFO / named pipe) is rejected via metadata().is_file().
  let fifo_path = dir.join("pipe.bin");
  let status = std::process::Command::new("mkfifo").arg(&fifo_path).status().expect("spawn mkfifo");
  assert!(status.success(), "mkfifo failed");
  assert!(matches!(DurableLedger::open(&fifo_path, kp, 1), Err(IntegrityError::Io(_))));

  let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(all(feature = "pqc", feature = "ledger", not(target_arch = "wasm32")))]
#[test]
fn durable_ledger_cadence_rejects_stripped_checkpoints_and_unsigned_tails() {
  let kp = MlDsa65Keypair::from_seed(&[0x93u8; ML_DSA_65_SEED_LEN]);
  let path = std::env::temp_dir().join(format!("cordis-durable-cadence-{}.bin", std::process::id()));
  let _ = std::fs::remove_file(&path);

  let mut mem = DurableLedger::in_memory(kp.clone(), 2).expect("in-memory ledger");
  for i in 0..5u64 {
    mem.append(format!("step.{i}"), blake3_hash(&i.to_le_bytes())).expect("append");
  }
  // Frames: [E0, E1, CP2, E2, E3, CP4, E4] (height=5, signed_height=4, unsigned tail=1 < 2).
  let full = mem.frames().to_vec();
  assert_eq!(full.len(), 7);
  assert_eq!(verify_frames_with_cadence(&full, kp.public_key(), 2), Ok(mem.tip()));
  assert!(matches!(verify_frames_with_cadence(&full, kp.public_key(), 0), Err(IntegrityError::Serialization(_))));

  let encode_all = |frames: &[LedgerFrame]| -> Vec<u8> { frames.iter().flat_map(|f| encode_frame(f).expect("encode frame")).collect() };

  // 1. Valid unsigned tail (< checkpoint_every) opens cleanly.
  let valid_tail = &full[..4]; // [E0, E1, CP2, E2]: height=3, signed=2
  std::fs::write(&path, encode_all(valid_tail)).expect("write valid tail");
  let opened = DurableLedger::open(&path, kp.clone(), 2).expect("open valid unsigned tail");
  assert_eq!(opened.tip().height, 3);
  assert_eq!(opened.tip().signed_height, 2);
  drop(opened);

  // 2. Stripped interior checkpoint (CP2 removed) fails cadence verification and open.
  let mut stripped_interior = full.clone();
  stripped_interior.remove(2);
  assert!(verify_frames(&stripped_interior, kp.public_key()).is_ok());
  assert!(matches!(verify_frames_with_cadence(&stripped_interior, kp.public_key(), 2), Err(IntegrityError::ForgedCheckpoint { height: 2 })));
  std::fs::write(&path, encode_all(&stripped_interior)).expect("write stripped interior");
  assert!(matches!(DurableLedger::open(&path, kp.clone(), 2), Err(IntegrityError::ForgedCheckpoint { height: 2 })));

  // 3. Stripped trailing checkpoint (CP4 removed, leaving [E0, E1, CP2, E2, E3]) fails at EOF.
  let unsigned_tail_4 = &full[..5];
  assert!(matches!(verify_frames_with_cadence(unsigned_tail_4, kp.public_key(), 2), Err(IntegrityError::ForgedCheckpoint { height: 4 })));
  std::fs::write(&path, encode_all(unsigned_tail_4)).expect("write unsigned tail 4");
  assert!(matches!(DurableLedger::open(&path, kp.clone(), 2), Err(IntegrityError::ForgedCheckpoint { height: 4 })));

  // 4. All checkpoints stripped ([E0, E1]) fails closed instead of allowing reopen+append signing oracle.
  let no_checkpoints = &full[..2];
  assert!(matches!(verify_frames_with_cadence(no_checkpoints, kp.public_key(), 2), Err(IntegrityError::ForgedCheckpoint { height: 2 })));
  std::fs::write(&path, encode_all(no_checkpoints)).expect("write no checkpoints");
  assert!(matches!(DurableLedger::open(&path, kp, 2), Err(IntegrityError::ForgedCheckpoint { height: 2 })));

  let _ = std::fs::remove_file(&path);
}

#[cfg(all(feature = "pqc", feature = "ledger", target_os = "linux"))]
#[test]
fn durable_ledger_append_io_failure_rolls_back_file_and_preserves_tip() {
  if std::env::var_os("CORDIS_TEST_FSIZE_CHILD").is_none() {
    let exe = std::env::current_exe().expect("current_exe");
    let status = std::process::Command::new("sh")
      .args(["-c", r#"trap "" XFSZ; ulimit -f 1; exec "$1" --exact durable_ledger_append_io_failure_rolls_back_file_and_preserves_tip --nocapture"#, "--"])
      .arg(exe)
      .env("CORDIS_TEST_FSIZE_CHILD", "1")
      .status()
      .expect("spawn child under RLIMIT_FSIZE");
    assert!(status.success(), "child rollback test failed with status {status}");
    return;
  }

  let kp = MlDsa65Keypair::from_seed(&[0x94u8; ML_DSA_65_SEED_LEN]);
  let path = std::env::temp_dir().join(format!("cordis-durable-rollback-{}.bin", std::process::id()));
  let _ = std::fs::remove_file(&path);

  let mut disk = DurableLedger::open(&path, kp.clone(), 2).expect("open new ledger");
  disk.append("init", blake3_hash(b"entry-0")).expect("small first entry fits under 512B");
  let tip_before = disk.tip();
  assert_eq!(tip_before.height, 1);
  assert_eq!(tip_before.signed_height, 0);
  let bytes_before = std::fs::read(&path).expect("read bytes before failed append");
  assert!(!bytes_before.is_empty());

  // Second append triggers a ~3.4KB ML-DSA-65 checkpoint, exceeding the 512B RLIMIT_FSIZE (EFBIG).
  assert!(matches!(disk.append("trigger-cp", blake3_hash(b"entry-1")), Err(IntegrityError::Io(_))));
  assert_eq!(disk.tip(), tip_before, "tip must remain unchanged after failed append");
  assert_eq!(std::fs::read(&path).expect("read bytes after failed append"), bytes_before, "partial write must be rolled back");

  // Explicit checkpoint also fails cleanly without mutating tip or file contents.
  assert!(matches!(disk.checkpoint(), Err(IntegrityError::Io(_))));
  assert_eq!(disk.tip(), tip_before, "tip must remain unchanged after failed checkpoint");
  assert_eq!(std::fs::read(&path).expect("read bytes after failed checkpoint"), bytes_before, "partial checkpoint write must be rolled back");
  drop(disk);

  // File remains valid and reopenable at tip_before.
  let reopened = DurableLedger::open(&path, kp, 2).expect("reopen rolled-back ledger");
  assert_eq!(reopened.tip(), tip_before);

  let _ = std::fs::remove_file(&path);
}
