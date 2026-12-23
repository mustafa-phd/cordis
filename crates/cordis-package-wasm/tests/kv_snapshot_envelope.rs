#![cfg(not(target_arch = "wasm32"))]

use cordis_fs::{Fs, MemoryFs, WriteOptions, WriteSource};
use cordis_integrity::{Blake3Hash, MlDsa65Keypair, MlDsa65Signature};
use cordis_package_wasm::{
    KV_SNAPSHOT_ENVELOPE_VERSION, KvSnapshotEnvelope, KvSnapshotPolicy, KvStore, KvStoreLimits,
    WasmTrustStore, encode_postcard,
};
use futures_util::StreamExt;
use std::collections::BTreeMap;
use std::sync::Arc;
use url::Url;

fn mount_memory_fs() -> (Fs, cordis_fs::MountGuard) {
    let fs = Fs::new();
    let guard = fs
        .mount("memory:///", Arc::new(MemoryFs::new()))
        .expect("mount memory fs");
    (fs, guard)
}

async fn write_raw(fs: &Fs, url: &Url, bytes: Vec<u8>) {
    let file = fs.file(url.clone()).expect("open file");
    file.write(WriteSource::Bytes(bytes), WriteOptions::default())
        .await
        .expect("write snapshot bytes");
}

async fn read_raw(fs: &Fs, url: &Url) -> Vec<u8> {
    let file = fs.file(url.clone()).expect("open file");
    let mut stream = file.stream(None).expect("stream file");
    let mut out = Vec::new();
    while let Some(chunk) = stream.next().await {
        out.extend_from_slice(&chunk.expect("read chunk"));
    }
    out
}

#[tokio::test]
async fn signed_snapshot_round_trip_with_public_key_and_trust_store() {
    let (fs, _guard) = mount_memory_fs();
    let keypair = MlDsa65Keypair::from_seed(&[0xA1; 32]);
    let url = Url::parse("memory:///prod.kv.bin").unwrap();

    let source = KvStore::new();
    source
        .set("plugin-a", "session".to_owned(), b"token-123".to_vec())
        .unwrap();
    source
        .set("plugin-b", "count".to_owned(), b"42".to_vec())
        .unwrap();
    source
        .save_snapshot(&fs, &url, keypair.secret_key())
        .await
        .expect("save signed snapshot");

    // Verify persisted wire bytes form a valid versioned KvSnapshotEnvelope.
    let raw = read_raw(&fs, &url).await;
    let envelope = KvSnapshotEnvelope::from_postcard(&raw).expect("decode signed envelope");
    assert_eq!(envelope.version, KV_SNAPSHOT_ENVELOPE_VERSION);
    assert_eq!(envelope.key_id, keypair.public_key().key_id());
    assert_eq!(envelope.scope, url.as_str());
    assert_eq!(
        envelope.digest,
        KvSnapshotEnvelope::compute_digest(
            envelope.version,
            &envelope.key_id,
            &envelope.scope,
            &envelope.payload,
        )
    );

    // Load using a single trusted MlDsa65PublicKey.
    let restored_pk = KvStore::new();
    restored_pk
        .load_snapshot(&fs, &url, keypair.public_key())
        .await
        .expect("load with single public key");
    assert_eq!(
        restored_pk.get("plugin-a", "session"),
        Some(b"token-123".to_vec())
    );
    assert_eq!(restored_pk.get("plugin-b", "count"), Some(b"42".to_vec()));

    // Load using an O(1) WasmTrustStore.
    let trust_store = WasmTrustStore::new().with_key(keypair.public_key().clone());
    let restored_store = KvStore::new();
    restored_store
        .load_snapshot(&fs, &url, &trust_store)
        .await
        .expect("load with trust store");
    assert_eq!(
        restored_store.get("plugin-a", "session"),
        Some(b"token-123".to_vec())
    );
    assert_eq!(
        restored_store.get("plugin-b", "count"),
        Some(b"42".to_vec())
    );
}

#[tokio::test]
async fn signed_snapshot_key_rotation_via_trust_store() {
    let (fs, _guard) = mount_memory_fs();
    let old_kp = MlDsa65Keypair::from_seed(&[0x10; 32]);
    let new_kp = MlDsa65Keypair::from_seed(&[0x20; 32]);
    let old_url = Url::parse("memory:///old.kv.bin").unwrap();
    let new_url = Url::parse("memory:///new.kv.bin").unwrap();

    let kv = KvStore::new();
    kv.set("app", "phase".to_owned(), b"v1".to_vec()).unwrap();
    kv.save_snapshot(&fs, &old_url, old_kp.secret_key())
        .await
        .unwrap();

    // During rotation both old and new keys are trusted in WasmTrustStore.
    let mut trust_store = WasmTrustStore::new()
        .with_key(old_kp.public_key().clone())
        .with_key(new_kp.public_key().clone());

    let restored = KvStore::new();
    restored
        .load_snapshot(&fs, &old_url, &trust_store)
        .await
        .expect("old snapshot loads during key rotation");
    assert_eq!(restored.get("app", "phase"), Some(b"v1".to_vec()));

    // Host writes a new snapshot using the rotated key.
    restored
        .set("app", "phase".to_owned(), b"v2".to_vec())
        .unwrap();
    restored
        .save_snapshot(&fs, &new_url, new_kp.secret_key())
        .await
        .unwrap();

    // Complete rotation by removing the old key.
    let removed = trust_store.remove(&old_kp.public_key().key_id());
    assert!(removed.is_some());

    let live = KvStore::new();
    live.set("app", "phase".to_owned(), b"live".to_vec())
        .unwrap();

    // Old snapshot is now rejected and live state remains intact.
    let err = live
        .load_snapshot(&fs, &old_url, &trust_store)
        .await
        .unwrap_err();
    assert!(
        err.contains("untrusted"),
        "expected untrusted key error after rotation, got: {err}"
    );
    assert_eq!(live.get("app", "phase"), Some(b"live".to_vec()));

    // New snapshot verifies cleanly with the rotated key.
    live.load_snapshot(&fs, &new_url, &trust_store)
        .await
        .expect("new snapshot loads after rotation");
    assert_eq!(live.get("app", "phase"), Some(b"v2".to_vec()));
}

#[tokio::test]
async fn tampered_envelope_fields_fail_before_decoding_buckets_and_preserve_live_state() {
    let (fs, _guard) = mount_memory_fs();
    let kp = MlDsa65Keypair::from_seed(&[0x44; 32]);
    let other_kp = MlDsa65Keypair::from_seed(&[0x55; 32]);
    let trust_store = WasmTrustStore::new()
        .with_key(kp.public_key().clone())
        .with_key(other_kp.public_key().clone());
    let url = Url::parse("memory:///tamper.kv.bin").unwrap();

    // Sign a snapshot whose payload is an intentional malicious varint claiming 1,000,000 stores.
    // Any tampering MUST fail on cryptographic verification BEFORE decode_bounded_snapshot runs.
    let quota_bomb_envelope = KvSnapshotEnvelope::sign_deterministic(
        kp.secret_key(),
        url.as_str(),
        vec![0xC0, 0x84, 0x3D],
    )
    .expect("sign envelope");

    let live = KvStore::with_limits(KvStoreLimits {
        max_stores: 2,
        ..KvStoreLimits::default()
    });
    live.set("live", "guard".to_owned(), b"intact".to_vec())
        .unwrap();
    let assert_live_unchanged = || {
        assert_eq!(live.get("live", "guard"), Some(b"intact".to_vec()));
        assert_eq!(live.list_keys("live", None), vec!["guard".to_owned()]);
    };

    // 1. Flip a bit in payload -> fails with BLAKE3 digest mismatch (before bucket decode).
    {
        let mut tampered = quota_bomb_envelope.clone();
        tampered.payload[0] ^= 0x01;
        write_raw(&fs, &url, tampered.to_postcard().unwrap()).await;
        let err = live
            .load_snapshot(&fs, &url, &trust_store)
            .await
            .unwrap_err();
        assert!(
            err.contains("BLAKE3 digest mismatch"),
            "expected digest mismatch before bucket decode, got: {err}"
        );
        assert_live_unchanged();
    }

    // 2. Flip a bit in digest -> fails with BLAKE3 digest mismatch.
    {
        let mut tampered = quota_bomb_envelope.clone();
        let mut d = *tampered.digest.as_bytes();
        d[0] ^= 0x80;
        tampered.digest = Blake3Hash::from_bytes(d);
        write_raw(&fs, &url, tampered.to_postcard().unwrap()).await;
        let err = live
            .load_snapshot(&fs, &url, &trust_store)
            .await
            .unwrap_err();
        assert!(
            err.contains("BLAKE3 digest mismatch"),
            "expected digest mismatch, got: {err}"
        );
        assert_live_unchanged();
    }

    // 3. Flip a bit in version -> fails with unsupported version.
    {
        let mut tampered = quota_bomb_envelope.clone();
        tampered.version ^= 0x0002;
        write_raw(&fs, &url, tampered.to_postcard().unwrap()).await;
        let err = live
            .load_snapshot(&fs, &url, &trust_store)
            .await
            .unwrap_err();
        assert!(
            err.contains("unsupported kv snapshot envelope version"),
            "expected unsupported version error, got: {err}"
        );
        assert_live_unchanged();
    }

    // 4. Mutate signer key_id (even to another trusted key in trust_store) -> fails with digest mismatch.
    {
        let mut tampered = quota_bomb_envelope.clone();
        tampered.key_id = other_kp.public_key().key_id();
        write_raw(&fs, &url, tampered.to_postcard().unwrap()).await;
        let err = live
            .load_snapshot(&fs, &url, &trust_store)
            .await
            .unwrap_err();
        assert!(
            err.contains("BLAKE3 digest mismatch"),
            "expected digest mismatch on mutated key_id, got: {err}"
        );
        assert_live_unchanged();
    }

    // 5. Mutate scope in envelope -> fails with scope mismatch.
    {
        let mut tampered = quota_bomb_envelope.clone();
        tampered.scope = "memory:///other.kv.bin".to_owned();
        write_raw(&fs, &url, tampered.to_postcard().unwrap()).await;
        let err = live
            .load_snapshot(&fs, &url, &trust_store)
            .await
            .unwrap_err();
        assert!(
            err.contains("scope mismatch"),
            "expected scope mismatch, got: {err}"
        );
        assert_live_unchanged();
    }

    // 6. Replay unmodified valid envelope at a different URL -> fails with scope mismatch.
    {
        let replayed_url = Url::parse("memory:///replayed.kv.bin").unwrap();
        write_raw(
            &fs,
            &replayed_url,
            quota_bomb_envelope.to_postcard().unwrap(),
        )
        .await;
        let err = live
            .load_snapshot(&fs, &replayed_url, &trust_store)
            .await
            .unwrap_err();
        assert!(
            err.contains("scope mismatch"),
            "expected scope mismatch on cross-scope replay, got: {err}"
        );
        assert_live_unchanged();
    }

    // 7. Flip a bit in ML-DSA-65 signature -> fails with ML-DSA-65 verification error (before bucket decode).
    {
        let mut tampered = quota_bomb_envelope.clone();
        let mut sig_bytes = *tampered.signature.as_bytes();
        sig_bytes[17] ^= 0x04;
        tampered.signature = MlDsa65Signature::from_bytes(sig_bytes);
        write_raw(&fs, &url, tampered.to_postcard().unwrap()).await;
        let err = live
            .load_snapshot(&fs, &url, &trust_store)
            .await
            .unwrap_err();
        assert!(
            err.contains("ML-DSA-65 signature verification failed"),
            "expected signature verification error before bucket decode, got: {err}"
        );
        assert_live_unchanged();
    }

    // 8. When the signature IS valid, decode_bounded_snapshot runs and still enforces quotas atomically.
    {
        write_raw(&fs, &url, quota_bomb_envelope.to_postcard().unwrap()).await;
        let err = live
            .load_snapshot(&fs, &url, &trust_store)
            .await
            .unwrap_err();
        assert!(
            err.contains("max_stores"),
            "expected quota enforcement after valid signature, got: {err}"
        );
        assert_live_unchanged();
    }
}

#[tokio::test]
async fn strict_mode_rejects_unsigned_legacy_snapshots_and_opt_out_allows_them() {
    let (fs, _guard) = mount_memory_fs();
    let kp = MlDsa65Keypair::from_seed(&[0x66; 32]);
    let v1_url = Url::parse("memory:///legacy-v1.bin").unwrap();
    let v2_url = Url::parse("memory:///legacy-v2.bin").unwrap();

    // Build a raw unsigned legacy v1 postcard snapshot.
    let mut v1_map: BTreeMap<String, BTreeMap<String, Vec<u8>>> = BTreeMap::new();
    let mut inner = BTreeMap::new();
    inner.insert("legacy_key".to_owned(), b"legacy_val".to_vec());
    v1_map.insert("legacy_store".to_owned(), inner);
    write_raw(&fs, &v1_url, encode_postcard(&v1_map).unwrap()).await;

    // Build a raw unsigned legacy v2 postcard snapshot (KV_SNAPSHOT_V2_MAGIC + map).
    #[derive(serde::Serialize)]
    struct LegacyV2Entry {
        value: Vec<u8>,
        expires_at_ms: Option<u64>,
    }
    let mut v2_map: BTreeMap<String, BTreeMap<String, LegacyV2Entry>> = BTreeMap::new();
    let mut v2_inner = BTreeMap::new();
    v2_inner.insert(
        "v2_key".to_owned(),
        LegacyV2Entry {
            value: b"v2_val".to_vec(),
            expires_at_ms: None,
        },
    );
    v2_map.insert("legacy_v2_store".to_owned(), v2_inner);
    let mut v2_bytes = vec![0x00, b'C', b'K', b'V', 2];
    v2_bytes.extend_from_slice(&encode_postcard(&v2_map).unwrap());
    write_raw(&fs, &v2_url, v2_bytes).await;

    let kv = KvStore::new();
    kv.set("existing", "k".to_owned(), b"keep".to_vec())
        .unwrap();

    // Default strict mode rejects both unsigned v1 and unsigned v2 snapshots.
    assert!(
        kv.load_snapshot(&fs, &v1_url, kp.public_key())
            .await
            .is_err()
    );
    assert!(
        kv.load_snapshot(&fs, &v2_url, kp.public_key())
            .await
            .is_err()
    );
    assert_eq!(kv.get("existing", "k"), Some(b"keep".to_vec()));

    // Strict mode with no verifier fails closed.
    let err = kv
        .load_snapshot_with_policy(&fs, &v1_url, None, KvSnapshotPolicy::Strict)
        .await
        .unwrap_err();
    assert!(err.contains("strict kv snapshot policy"), "{err}");

    // Explicit AllowUnsignedLegacy opt-out permits both raw unsigned legacy formats.
    kv.load_snapshot_with_policy(
        &fs,
        &v1_url,
        Some(kp.public_key().into()),
        KvSnapshotPolicy::AllowUnsignedLegacy,
    )
    .await
    .expect("legacy v1 loads under AllowUnsignedLegacy");
    assert_eq!(
        kv.get("legacy_store", "legacy_key"),
        Some(b"legacy_val".to_vec())
    );

    kv.load_snapshot_with_policy(&fs, &v2_url, None, KvSnapshotPolicy::AllowUnsignedLegacy)
        .await
        .expect("legacy v2 loads under AllowUnsignedLegacy");
    assert_eq!(
        kv.get("legacy_v2_store", "v2_key"),
        Some(b"v2_val".to_vec())
    );

    // Even under AllowUnsignedLegacy with a verifier, a tampered signed envelope is rejected.
    let signed_url = Url::parse("memory:///signed.bin").unwrap();
    kv.save_snapshot(&fs, &signed_url, kp.secret_key())
        .await
        .unwrap();
    let mut env = KvSnapshotEnvelope::from_postcard(&read_raw(&fs, &signed_url).await).unwrap();
    env.payload[0] ^= 0xFF;
    write_raw(&fs, &signed_url, env.to_postcard().unwrap()).await;
    let err = kv
        .load_snapshot_with_policy(
            &fs,
            &signed_url,
            Some(kp.public_key().into()),
            KvSnapshotPolicy::AllowUnsignedLegacy,
        )
        .await
        .unwrap_err();
    assert!(err.contains("BLAKE3 digest mismatch"), "{err}");
}

#[tokio::test]
async fn rejects_untrusted_keys_trailing_bytes_and_oversized_envelopes() {
    let (fs, _guard) = mount_memory_fs();
    let trusted_kp = MlDsa65Keypair::from_seed(&[0x77; 32]);
    let untrusted_kp = MlDsa65Keypair::from_seed(&[0x88; 32]);
    let url = Url::parse("memory:///checks.kv.bin").unwrap();

    let writer = KvStore::new();
    writer.set("s", "k".to_owned(), b"value".to_vec()).unwrap();
    writer
        .save_snapshot(&fs, &url, untrusted_kp.secret_key())
        .await
        .unwrap();

    let live = KvStore::new();
    live.set("live", "k".to_owned(), b"safe".to_vec()).unwrap();

    // 1. Untrusted signer rejected against single public key.
    let err = live
        .load_snapshot(&fs, &url, trusted_kp.public_key())
        .await
        .unwrap_err();
    assert!(err.contains("untrusted"), "{err}");
    assert_eq!(live.get("live", "k"), Some(b"safe".to_vec()));

    // 2. Untrusted signer rejected against WasmTrustStore.
    let trust_store = WasmTrustStore::new().with_key(trusted_kp.public_key().clone());
    let err = live
        .load_snapshot(&fs, &url, &trust_store)
        .await
        .unwrap_err();
    assert!(err.contains("untrusted"), "{err}");
    assert_eq!(live.get("live", "k"), Some(b"safe".to_vec()));

    // 3. Trailing bytes after a valid signed envelope are rejected.
    writer
        .save_snapshot(&fs, &url, trusted_kp.secret_key())
        .await
        .unwrap();
    let mut with_trailing = read_raw(&fs, &url).await;
    with_trailing.push(0x00);
    write_raw(&fs, &url, with_trailing).await;
    let err = live
        .load_snapshot(&fs, &url, trusted_kp.public_key())
        .await
        .unwrap_err();
    assert!(
        err.contains("trailing byte"),
        "expected trailing byte error, got: {err}"
    );
    assert_eq!(live.get("live", "k"), Some(b"safe".to_vec()));

    // 4. Oversized signed envelope exceeding max_snapshot_bytes is rejected before verification.
    writer
        .save_snapshot(&fs, &url, trusted_kp.secret_key())
        .await
        .unwrap();
    let small_limit_kv = KvStore::with_limits(KvStoreLimits {
        max_snapshot_bytes: 1024,
        ..KvStoreLimits::default()
    });
    small_limit_kv
        .set("live", "k".to_owned(), b"safe".to_vec())
        .unwrap();
    let err = small_limit_kv
        .load_snapshot(&fs, &url, trusted_kp.public_key())
        .await
        .unwrap_err();
    assert!(
        err.contains("max_snapshot_bytes"),
        "expected max_snapshot_bytes error, got: {err}"
    );
    assert_eq!(small_limit_kv.get("live", "k"), Some(b"safe".to_vec()));
}

#[test]
fn wasm_trust_store_revocation_rejects_wasm_and_kv_and_preserves_wire_compatibility() {
    use cordis_integrity::SignedEnvelope;
    use cordis_package_wasm::{WasmHostError, WasmSignatureEnvelope, WasmTrustBundle};

    let kp = MlDsa65Keypair::from_seed(&[0x71u8; 32]);
    let wasm = b"\0asm\x0d\0\x01\0";
    let wasm_env = WasmSignatureEnvelope::sign_deterministic(
        kp.secret_key(),
        wasm,
        Some("revoked-plugin".into()),
    )
    .expect("sign wasm envelope");
    let kv_env = KvSnapshotEnvelope::sign_deterministic(
        kp.secret_key(),
        "file:///kv/revoked.snap",
        b"kv-bytes".to_vec(),
    )
    .expect("sign kv envelope");

    // Wire compatibility: WasmSignatureEnvelope and KvSnapshotEnvelope match SignedEnvelope<B>
    let wasm_wire = wasm_env.to_postcard().expect("encode wasm env");
    let wasm_generic: SignedEnvelope<(Blake3Hash, Option<String>)> =
        SignedEnvelope::from_postcard(&wasm_wire, 1, "wasm").expect("decode as SignedEnvelope");
    assert_eq!(wasm_generic.to_postcard().unwrap(), wasm_wire);

    let kv_wire = kv_env.to_postcard().expect("encode kv env");
    let kv_generic: SignedEnvelope<(String, Blake3Hash, Vec<u8>)> =
        SignedEnvelope::from_postcard(&kv_wire, 1, "kv").expect("decode as SignedEnvelope");
    assert_eq!(kv_generic.to_postcard().unwrap(), kv_wire);

    // Legacy key-only WasmTrustBundle decodes into WasmTrustStore
    let legacy_bytes = cordis_core::encode_postcard(&WasmTrustBundle {
        keys: vec![kp.public_key().clone()],
    })
    .expect("encode legacy bundle");
    let mut store = WasmTrustStore::from_postcard(&legacy_bytes).expect("decode legacy bundle");
    let kid = kp.public_key().key_id();
    assert!(store.contains(&kid));
    store
        .verify_envelope(wasm, &wasm_env, Some("revoked-plugin"))
        .expect("trusted key verifies wasm");
    kv_env
        .verify(&store, "file:///kv/revoked.snap")
        .expect("trusted key verifies kv");

    // Revoking key rejects both WASM and KV verification, blocks re-insert, and survives round-trip
    assert!(store.revoke(kid));
    assert!(store.is_revoked(&kid));
    assert!(!store.contains(&kid));
    store.insert(kp.public_key().clone());
    assert!(
        !store.contains(&kid),
        "revoked key must not be re-inserted without clear_revocation"
    );

    assert!(matches!(
        store.verify_envelope(wasm, &wasm_env, Some("revoked-plugin")),
        Err(WasmHostError::UntrustedKey { key_id }) if key_id == kid
    ));
    assert!(
        kv_env
            .verify(&store, "file:///kv/revoked.snap")
            .unwrap_err()
            .contains("untrusted kv snapshot signing key")
    );

    let roundtripped = WasmTrustStore::from_postcard(&store.to_postcard().unwrap())
        .expect("roundtrip revoked trust store");
    assert!(roundtripped.is_revoked(&kid));
    assert!(!roundtripped.contains(&kid));
}
