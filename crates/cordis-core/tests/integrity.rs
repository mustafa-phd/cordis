use cordis_core::integrity::*;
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

    assert!(matches!(
        Blake3Hash::from_hex("deadbeef"),
        Err(IntegrityError::InvalidHex(_))
    ));
    assert!(matches!(
        Blake3Hash::try_from_slice(&[1, 2, 3]),
        Err(IntegrityError::InvalidLength { .. })
    ));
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
    assert!(matches!(
        pk_rt.verify_strict(msg, &bad_sig, ctx),
        Err(IntegrityError::VerificationFailed)
    ));

    // Reject context > 255 bytes
    let long_ctx = [0u8; 256];
    assert!(matches!(
        kp.secret_key().sign_deterministic(msg, &long_ctx),
        Err(IntegrityError::ContextTooLong { actual: 256 })
    ));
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

    let e2 = chain
        .append_postcard("commit", &vec![1u32, 2, 3])
        .unwrap()
        .clone();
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
    let wire = postcard::to_allocvec(&entries).unwrap();
    assert!(matches!(
        IntegrityLedger::from_postcard_verified(&wire),
        Err(IntegrityError::EntryHashMismatch { index: 1, .. })
    ));

    // 2. Tamper kind
    let mut entries = chain.entries().to_vec();
    entries[0].kind = "evil".to_string();
    let wire = postcard::to_allocvec(&entries).unwrap();
    assert!(matches!(
        IntegrityLedger::from_postcard_verified(&wire),
        Err(IntegrityError::EntryHashMismatch { index: 0, .. })
    ));

    // 3. Tamper sequence number
    let mut entries = chain.entries().to_vec();
    entries[2].seq = 99;
    let wire = postcard::to_allocvec(&entries).unwrap();
    assert!(matches!(
        IntegrityLedger::from_postcard_verified(&wire),
        Err(IntegrityError::SequenceMismatch {
            index: 2,
            expected: 2,
            actual: 99
        })
    ));
}

#[test]
fn sha256_fips_180_4_vectors_and_padding_boundaries() {
    assert_eq!(
        sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    assert_eq!(
        sha256_hex(b"abc"),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );
    assert_eq!(
        sha256_hex(b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"),
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    );
    // 55 bytes: single-block padding boundary (55 + 1 + 8 == 64)
    assert_eq!(
        sha256_hex(&[b'a'; 55]),
        "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318"
    );
    // 56 bytes: two-block padding boundary (56 + 1 + 8 > 64)
    assert_eq!(
        sha256_hex(&[b'a'; 56]),
        "b35439a4ac6f0948b6d6f9e3c6af0f5f590ce20f1bde7090ef7970686ec6738a"
    );
    // 64 bytes: exact one-block multiple
    assert_eq!(
        sha256_hex(&[b'a'; 64]),
        "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb"
    );
    // 128 bytes: exact two-block multiple
    assert_eq!(
        sha256_hex(&[b'a'; 128]),
        "6836cf13bac400e9105071cd6af47084dfacad4e5e302c94bfed24e013afb73e"
    );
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
        use cordis_core::integrity::*;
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
        variants: vec![
            NestedEnum::Unit,
            NestedEnum::Tuple(99, "tuple-str".to_string()),
            NestedEnum::Struct {
                flag: true,
                items: vec![-1, 0, 1, i32::MIN, i32::MAX],
            },
        ],
        blob: (0..2048).map(|i| (i % 251) as u8).collect(),
    });
}

#[test]
fn ledger_checkpoint_sign_verify_roundtrip_and_attack_rejection() {
    let kp = MlDsa65Keypair::from_seed(&[0x33u8; ML_DSA_65_SEED_LEN]);
    let wrong_kp = MlDsa65Keypair::from_seed(&[0x44u8; ML_DSA_65_SEED_LEN]);

    // Empty ledger checkpoint works cleanly.
    let empty = IntegrityLedger::new();
    let empty_cp = empty
        .sign_checkpoint_deterministic(kp.secret_key())
        .expect("sign empty ledger checkpoint");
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

    let checkpoint = ledger
        .sign_checkpoint_deterministic(kp.secret_key())
        .expect("sign ledger checkpoint");
    let checkpoint_det_2 = ledger
        .sign_checkpoint_deterministic(kp.secret_key())
        .expect("deterministic checkpoint");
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
    assert!(matches!(
        forged.verify_checkpoint(&decoded, kp.public_key()),
        Err(IntegrityError::DigestMismatch { .. })
    ));

    // 2. Truncated ledger (valid prefix hash chain, fewer entries).
    let mut truncated = IntegrityLedger::new();
    truncated.append("wasm.load", blake3_hash(b"plugin-a"));
    truncated.append("config.reconcile", blake3_hash(b"rev-1"));
    assert!(truncated.verify().is_ok());
    assert!(matches!(
        truncated.verify_checkpoint(&decoded, kp.public_key()),
        Err(IntegrityError::SequenceMismatch {
            index: 2,
            expected: 3,
            actual: 2
        })
    ));

    // 3. Wrong public key.
    assert!(matches!(
        ledger.verify_checkpoint(&decoded, wrong_kp.public_key()),
        Err(IntegrityError::VerificationFailed)
    ));

    // 4. Tampered signature bytes.
    let mut bad_sig_cp = decoded.clone();
    let mut sig_bytes = *bad_sig_cp.signature.as_bytes();
    sig_bytes[0] ^= 0x80;
    bad_sig_cp.signature = MlDsa65Signature::from_bytes(sig_bytes);
    assert!(matches!(
        ledger.verify_checkpoint(&bad_sig_cp, kp.public_key()),
        Err(IntegrityError::VerificationFailed)
    ));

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
    let sidecar =
        LedgerCheckpoint::sidecar_path_for(std::path::Path::new("/tmp/cordis.ledger.postcard"));
    assert_eq!(
        sidecar,
        std::path::PathBuf::from("/tmp/cordis.ledger.postcard.sig")
    );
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
    assert!(cordis_core::constant_time_eq_32(
        base.as_bytes(),
        identical.as_bytes()
    ));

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

    let mut samples = vec![
        Blake3Hash::ZERO,
        Blake3Hash::from_bytes([0xffu8; 32]),
        blake3_hash(b"alpha"),
        blake3_hash(b"beta"),
        blake3_hash(b"gamma"),
    ];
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
    let cp = ledger
        .sign_checkpoint_deterministic(kp.secret_key())
        .expect("checkpoint on evicted ledger");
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
    let tight = LedgerDecodeLimits {
        max_bytes: wire.len(),
        max_entries: 5,
        max_kind_bytes: 7,
    };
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
        IntegrityLedger::from_postcard_verified_with_limits(
            &wire,
            LedgerDecodeLimits {
                max_entries: 4,
                ..tight
            }
        ),
        Err(IntegrityError::LimitExceeded {
            kind: "ledger entries",
            limit: 4,
            actual: 5,
        })
    ));

    // 3. Exceeding max_kind_bytes rejected.
    assert!(matches!(
        IntegrityLedger::from_postcard_verified_with_limits(
            &wire,
            LedgerDecodeLimits {
                max_kind_bytes: 6,
                ..tight
            }
        ),
        Err(IntegrityError::LimitExceeded {
            kind: "ledger entry kind bytes",
            limit: 6,
            actual: 7,
        })
    ));

    // 4. Malicious varint claiming 1_000_000_000 entries in a tiny buffer is rejected without OOM.
    let forged_huge_len: &[u8] = &[0x80, 0x94, 0xeb, 0xdc, 0x03];
    assert!(matches!(
        IntegrityLedger::from_postcard_verified(forged_huge_len),
        Err(IntegrityError::LimitExceeded {
            kind: "ledger entries",
            limit: DEFAULT_LEDGER_MAX_ENTRIES,
            actual: 1_000_000_000,
        })
    ));

    // 5. Trailing bytes after a valid ledger are rejected.
    let mut with_trailing = wire;
    with_trailing.push(0x42);
    assert!(matches!(
        IntegrityLedger::from_postcard_verified(&with_trailing),
        Err(IntegrityError::Serialization(_))
    ));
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
    for bad_len in [
        0usize,
        1,
        31,
        ML_DSA_65_SECRET_KEY_LEN - 1,
        ML_DSA_65_SECRET_KEY_LEN + 1,
    ] {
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
    assert!(matches!(
        MlDsa65PublicKey::try_from_slice(&[0u8; 16]),
        Err(IntegrityError::InvalidLength {
            kind: "ML-DSA-65 public key",
            expected: ML_DSA_65_PUBLIC_KEY_LEN,
            actual: 16,
        })
    ));
    assert!(matches!(
        MlDsa65Signature::try_from_slice(&[0u8; 16]),
        Err(IntegrityError::InvalidLength {
            kind: "ML-DSA-65 signature",
            expected: ML_DSA_65_SIGNATURE_LEN,
            actual: 16,
        })
    ));

    // Exact-length but structurally invalid secret key bytes (out-of-range eta coefficients).
    let invalid_sk = [0xffu8; ML_DSA_65_SECRET_KEY_LEN];
    assert!(matches!(
        MlDsa65SecretKey::try_from_slice(&invalid_sk),
        Err(IntegrityError::InvalidKey(_))
    ));

    // Corrupted / truncated postcard payloads fail cleanly.
    let truncated = &[0x80, 0x10, 0xde, 0xad];
    assert!(cordis_core::decode_postcard::<MlDsa65PublicKey>(truncated).is_err());
    assert!(cordis_core::decode_postcard::<MlDsa65Signature>(truncated).is_err());
    assert!(matches!(
        LedgerCheckpoint::from_postcard(truncated),
        Err(IntegrityError::Serialization(_))
    ));
    assert!(matches!(
        IntegrityLedger::from_postcard_verified(truncated),
        Err(IntegrityError::Serialization(_))
    ));
}
