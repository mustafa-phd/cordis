use super::*;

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
