use cordis_core::integrity::*;
use serde::Serialize;

#[test]
fn blake3_hash_and_hex_round_trip() {
    let digest = blake3_hash(b"cordis-integrity");
    assert_ne!(digest, Blake3Hash::ZERO);
    let hex = digest.to_hex();
    assert_eq!(hex.len(), 64);
    assert_eq!(Blake3Hash::from_hex(&hex).unwrap(), digest);

    let streamed = blake3_hash_slices(&[b"cordis-", b"integrity"]);
    assert_eq!(streamed, digest);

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
    let mut chain = HashChain::new();
    assert!(chain.is_empty());
    assert_eq!(chain.head(), Blake3Hash::ZERO);
    assert!(chain.verify().is_ok());

    let e0 = chain.append_bytes("init", b"genesis").clone();
    assert_eq!(e0.seq, 0);
    assert_eq!(e0.prev_hash, Blake3Hash::ZERO);
    assert_eq!(chain.head(), e0.entry_hash);

    let e1 = chain.append_bytes("update", b"step-1").clone();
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
    chain.append_bytes("a", b"payload-a");
    chain.append_bytes("b", b"payload-b");
    chain.append_bytes("c", b"payload-c");

    // 1. Tamper payload_hash
    let mut entries = chain.entries().to_vec();
    entries[1].payload_hash = blake3_hash(b"forged");
    let tampered = IntegrityLedger::from_entries_unverified(entries);
    assert!(matches!(
        tampered.verify(),
        Err(IntegrityError::EntryHashMismatch { index: 1, .. })
    ));
    let wire = tampered.to_postcard().unwrap();
    assert!(matches!(
        IntegrityLedger::from_postcard_verified(&wire),
        Err(IntegrityError::EntryHashMismatch { index: 1, .. })
    ));

    // 2. Tamper kind
    let mut entries = chain.entries().to_vec();
    entries[0].kind = "evil".to_string();
    assert!(matches!(
        IntegrityLedger::from_entries_unverified(entries).verify(),
        Err(IntegrityError::EntryHashMismatch { index: 0, .. })
    ));

    // 3. Recompute entry 1 hash after tampering, leaving entry 2's prev_hash broken
    let mut entries = chain.entries().to_vec();
    entries[1].payload_hash = blake3_hash(b"forged");
    entries[1].entry_hash = LedgerEntry::compute_entry_hash(
        entries[1].seq,
        &entries[1].prev_hash,
        &entries[1].payload_hash,
        &entries[1].kind,
    );
    assert!(matches!(
        IntegrityLedger::from_entries_unverified(entries).verify(),
        Err(IntegrityError::BrokenLink { index: 2, .. })
    ));

    // 4. Tamper sequence number
    let mut entries = chain.entries().to_vec();
    entries[2].seq = 99;
    assert!(matches!(
        IntegrityLedger::from_entries_unverified(entries).verify(),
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
    assert_eq!(empty_cp.version, LEDGER_CHECKPOINT_VERSION);
    assert_eq!(empty_cp.entry_count, 0);
    assert_eq!(empty_cp.head_hash, Blake3Hash::ZERO);
    assert_eq!(empty_cp.key_id, kp.public_key().key_id());
    assert!(empty.verify_checkpoint(&empty_cp, kp.public_key()).is_ok());

    // Non-empty ledger checkpoint + strict postcard round-trip.
    let mut ledger = IntegrityLedger::new();
    ledger.append_bytes("wasm.load", b"plugin-a");
    ledger.append_bytes("config.reconcile", b"rev-1");
    ledger.append_bytes("backup.create", b"snap-1");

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
    forged.append_bytes("wasm.load", b"evil-plugin");
    forged.append_bytes("config.reconcile", b"rev-1");
    forged.append_bytes("backup.create", b"snap-1");
    assert!(forged.verify().is_ok());
    assert!(matches!(
        forged.verify_checkpoint(&decoded, kp.public_key()),
        Err(IntegrityError::DigestMismatch { .. })
    ));

    // 2. Truncated ledger (valid prefix hash chain, fewer entries).
    let truncated = IntegrityLedger::from_entries_unverified(ledger.entries()[..2].to_vec());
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
    future_cp.version = LEDGER_CHECKPOINT_VERSION + 1;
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
    ledger.append_bytes("boot", b"native-checkpoint");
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
