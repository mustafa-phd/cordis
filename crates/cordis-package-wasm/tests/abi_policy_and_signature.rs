use cordis_core::integrity::{ML_DSA_65_SEED_LEN, MlDsa65Keypair, MlDsa65Signature, blake3_hash};
use cordis_package_wasm::abi::{decode_postcard, encode_postcard};
use cordis_package_wasm::error::WasmHostError;
use cordis_package_wasm::manifest::{
    WasmManifestLimits, WasmManifestSignature, WasmPluginManifest,
};
use cordis_package_wasm::signature::{
    WASM_SIGNATURE_CONTEXT, WasmSignatureEnvelope, WasmTrustStore, manifest_signing_payload,
    sign_manifest_ml_dsa_65_signature_deterministic, verify_manifest_ml_dsa_65_signature,
    verify_manifest_ml_dsa_65_signature_with_digest,
};
use cordis_package_wasm::wasm_policy::{
    FORBIDDEN_NATIVE_EXTENSIONS, find_forbidden_native_extension, is_forbidden_native_extension,
    is_wasm_path,
};

#[test]
fn decode_postcard_accepts_exact_and_unit_payloads_and_rejects_trailing_bytes() {
    let encoded = encode_postcard(&42u32).unwrap();
    assert_eq!(decode_postcard::<u32>(&encoded).unwrap(), 42);

    let mut with_trailing = encoded.clone();
    with_trailing.push(0x99);
    assert!(
        matches!(
            decode_postcard::<u32>(&with_trailing),
            Err(WasmHostError::Postcard(
                postcard::Error::DeserializeBadEncoding
            ))
        ),
        "expected trailing bytes to be rejected"
    );

    // Empty payload decodes unit `()` cleanly with zero remaining bytes.
    let unit_bytes = encode_postcard(&()).unwrap();
    assert!(unit_bytes.is_empty());
    decode_postcard::<()>(&unit_bytes).unwrap();
    assert!(
        decode_postcard::<()>(&[0x01]).is_err(),
        "expected trailing byte after unit payload to be rejected"
    );
}

#[test]
fn detects_all_forbidden_native_extensions() {
    for ext in FORBIDDEN_NATIVE_EXTENSIONS {
        let p = format!("/plugins/bad{ext}");
        assert!(is_forbidden_native_extension(&p));
        assert_eq!(find_forbidden_native_extension(&p), Some(*ext));
        let upper = format!("/plugins/bad{}", ext.to_ascii_uppercase());
        assert!(is_forbidden_native_extension(&upper));
        assert_eq!(find_forbidden_native_extension(&upper), Some(*ext));
        let with_query = format!("/plugins/bad{ext}?v=1#frag");
        assert!(is_forbidden_native_extension(&with_query));
        assert!(!is_wasm_path(&p));
    }
}

#[test]
fn validates_wasm_paths_case_insensitively() {
    assert!(is_wasm_path("/plugins/echo.wasm"));
    assert!(is_wasm_path("/plugins/ECHO.WASM?v=2#main"));
    assert!(!is_wasm_path("/plugins/readme.txt"));
    assert!(!is_wasm_path(""));
    assert!(!is_wasm_path(".was"));
}

#[test]
fn envelope_sign_verify_and_postcard_roundtrip() {
    let kp = MlDsa65Keypair::from_seed(&[0x33u8; ML_DSA_65_SEED_LEN]);
    let wasm = b"\0asm\x01\x00\x00\x00test-module";
    let env = WasmSignatureEnvelope::sign_deterministic(
        kp.secret_key(),
        wasm,
        Some("demo-plugin".to_owned()),
    )
    .unwrap();

    let wire = env.to_postcard().unwrap();
    let decoded = WasmSignatureEnvelope::from_postcard(&wire).unwrap();
    assert_eq!(decoded, env);

    let store = WasmTrustStore::new().with_key(kp.public_key().clone());
    let verified = store
        .verify_envelope(wasm, &decoded, Some("demo-plugin"))
        .unwrap();
    assert_eq!(verified.digest, blake3_hash(wasm));
    assert_eq!(verified.signer_key_id, Some(kp.public_key().key_id()));

    // Expected plugin name mismatch fails with PluginNameMismatch
    let mismatch = store.verify_envelope(wasm, &decoded, Some("other-plugin"));
    assert!(matches!(
        mismatch,
        Err(WasmHostError::PluginNameMismatch {
            ref expected,
            actual: Some(ref actual),
        }) if expected == "other-plugin" && actual == "demo-plugin"
    ));

    // Envelope without plugin_name fails when an expected name is enforced
    let unnamed_env =
        WasmSignatureEnvelope::sign_deterministic(kp.secret_key(), wasm, None).unwrap();
    let missing_name = store.verify_envelope(wasm, &unnamed_env, Some("demo-plugin"));
    assert!(matches!(
        missing_name,
        Err(WasmHostError::PluginNameMismatch {
            ref expected,
            actual: None,
        }) if expected == "demo-plugin"
    ));
    // Passing None allows inspection without binding check
    assert!(store.verify_envelope(wasm, &unnamed_env, None).is_ok());

    // Tampered WASM bytes fail with DigestMismatch
    let err = store.verify_envelope(b"\0asm\x01\x00\x00\x00tampered", &decoded, None);
    assert!(matches!(err, Err(WasmHostError::DigestMismatch { .. })));

    // Untrusted key fails with UntrustedKey
    let empty_store = WasmTrustStore::new();
    assert!(matches!(
        empty_store.verify_envelope(wasm, &decoded, Some("demo-plugin")),
        Err(WasmHostError::UntrustedKey { .. })
    ));

    // Tampered signature fails with InvalidSignature
    let mut bad_sig_bytes = *decoded.signature.as_bytes();
    bad_sig_bytes[0] ^= 0xff;
    let bad_env = WasmSignatureEnvelope {
        signature: MlDsa65Signature::from_bytes(bad_sig_bytes),
        ..decoded.clone()
    };
    assert!(matches!(
        store.verify_envelope(wasm, &bad_env, Some("demo-plugin")),
        Err(WasmHostError::InvalidSignature { .. })
    ));

    // Trailing bytes rejected
    let mut with_trailing = wire.clone();
    with_trailing.push(0x42);
    assert!(matches!(
        WasmSignatureEnvelope::from_postcard(&with_trailing),
        Err(WasmHostError::InvalidSignatureEnvelope { .. })
    ));
}

#[test]
fn trust_store_postcard_roundtrip() {
    let kp1 = MlDsa65Keypair::from_seed(&[0x01u8; ML_DSA_65_SEED_LEN]);
    let kp2 = MlDsa65Keypair::from_seed(&[0x02u8; ML_DSA_65_SEED_LEN]);
    let store = WasmTrustStore::new()
        .with_key(kp1.public_key().clone())
        .with_key(kp2.public_key().clone());
    assert_eq!(store.len(), 2);

    let wire = store.to_postcard().unwrap();
    let restored = WasmTrustStore::from_postcard(&wire).unwrap();
    assert_eq!(restored.len(), 2);
    assert!(restored.contains(&kp1.public_key().key_id()));
    assert!(restored.contains(&kp2.public_key().key_id()));

    // Single public key postcard also decodes into a 1-key store
    let single_wire = postcard::to_allocvec(kp1.public_key()).unwrap();
    let single_store = WasmTrustStore::from_postcard(&single_wire).unwrap();
    assert_eq!(single_store.len(), 1);
    assert!(single_store.contains(&kp1.public_key().key_id()));
}

#[test]
fn verify_manifest_ml_dsa_65_signature_accepts_only_canonical_manifest_payload_with_context() {
    let kp = MlDsa65Keypair::from_seed(&[0x44u8; ML_DSA_65_SEED_LEN]);
    let wasm = b"\0asm\x01\x00\x00\x00canonical-manifest-test";
    let store = WasmTrustStore::new().with_key(kp.public_key().clone());
    let pk_bytes = kp.public_key().to_bytes().to_vec();
    let key_id = kp.public_key().key_id();

    let manifest = WasmPluginManifest::new("alpha-plugin")
        .with_inject(["kv", "logger"])
        .with_allowed_events(["evt.b", "evt.a"])
        .with_allowed_outbound_hosts(["https://api.example.com"])
        .with_allowed_env(["APP_ENV"])
        .with_allowed_kv_stores(["cache"])
        .with_allowed_variables(["region"])
        .with_fs_root("data")
        .with_limits(WasmManifestLimits {
            max_memory_bytes: Some(4 * 1024 * 1024),
            initial_fuel: Some(500_000),
            ..WasmManifestLimits::default()
        });

    // Deterministic payload is independent of HashSet insertion order.
    let reordered_manifest = WasmPluginManifest::new("alpha-plugin")
        .with_inject(["logger", "kv"])
        .with_allowed_events(["evt.a", "evt.b"])
        .with_allowed_outbound_hosts(["https://api.example.com"])
        .with_allowed_env(["APP_ENV"])
        .with_allowed_kv_stores(["cache"])
        .with_allowed_variables(["region"])
        .with_fs_root("data")
        .with_limits(WasmManifestLimits {
            max_memory_bytes: Some(4 * 1024 * 1024),
            initial_fuel: Some(500_000),
            ..WasmManifestLimits::default()
        });
    let digest = blake3_hash(wasm);
    assert_eq!(
        manifest_signing_payload(&key_id, &digest, &manifest),
        manifest_signing_payload(&key_id, &digest, &reordered_manifest)
    );

    // Canonical: manifest_signing_payload with WASM_SIGNATURE_CONTEXT -> succeeds.
    let canonical_manifest_sig =
        sign_manifest_ml_dsa_65_signature_deterministic(kp.secret_key(), wasm, &manifest).unwrap();
    assert!(
        verify_manifest_ml_dsa_65_signature(wasm, &manifest, &canonical_manifest_sig, Some(&store))
            .is_ok()
    );
    assert!(
        verify_manifest_ml_dsa_65_signature(
            wasm,
            &reordered_manifest,
            &canonical_manifest_sig,
            Some(&store)
        )
        .is_ok()
    );

    // Cross-manifest replay: changing name or any capability/limit grant must fail.
    let mut renamed = manifest.clone();
    renamed.name = "beta-plugin".to_owned();
    assert!(
        verify_manifest_ml_dsa_65_signature(wasm, &renamed, &canonical_manifest_sig, Some(&store))
            .is_err()
    );

    let mut escalated_inject = manifest.clone();
    escalated_inject.inject.insert("http".to_owned());
    assert!(
        verify_manifest_ml_dsa_65_signature(
            wasm,
            &escalated_inject,
            &canonical_manifest_sig,
            Some(&store)
        )
        .is_err()
    );

    let mut escalated_events = manifest.clone();
    escalated_events
        .allowed_events
        .insert("evt.admin".to_owned());
    assert!(
        verify_manifest_ml_dsa_65_signature(
            wasm,
            &escalated_events,
            &canonical_manifest_sig,
            Some(&store)
        )
        .is_err()
    );

    let mut escalated_hosts = manifest.clone();
    escalated_hosts
        .allowed_outbound_hosts
        .insert("https://evil.example.com".to_owned());
    assert!(
        verify_manifest_ml_dsa_65_signature(
            wasm,
            &escalated_hosts,
            &canonical_manifest_sig,
            Some(&store)
        )
        .is_err()
    );

    let mut escalated_env = manifest.clone();
    escalated_env.allowed_env.insert("SECRET_KEY".to_owned());
    assert!(
        verify_manifest_ml_dsa_65_signature(
            wasm,
            &escalated_env,
            &canonical_manifest_sig,
            Some(&store)
        )
        .is_err()
    );

    let mut escalated_kv = manifest.clone();
    escalated_kv.allowed_kv_stores.insert("secrets".to_owned());
    assert!(
        verify_manifest_ml_dsa_65_signature(
            wasm,
            &escalated_kv,
            &canonical_manifest_sig,
            Some(&store)
        )
        .is_err()
    );

    let mut escalated_vars = manifest.clone();
    escalated_vars.allowed_variables.insert("token".to_owned());
    assert!(
        verify_manifest_ml_dsa_65_signature(
            wasm,
            &escalated_vars,
            &canonical_manifest_sig,
            Some(&store)
        )
        .is_err()
    );

    let mut changed_fs_root = manifest.clone();
    changed_fs_root.fs_root = Some("other".to_owned());
    assert!(
        verify_manifest_ml_dsa_65_signature(
            wasm,
            &changed_fs_root,
            &canonical_manifest_sig,
            Some(&store)
        )
        .is_err()
    );

    let mut changed_limits = manifest.clone();
    changed_limits.limits = Some(WasmManifestLimits {
        max_memory_bytes: Some(8 * 1024 * 1024),
        initial_fuel: Some(500_000),
        ..WasmManifestLimits::default()
    });
    assert!(
        verify_manifest_ml_dsa_65_signature(
            wasm,
            &changed_limits,
            &canonical_manifest_sig,
            Some(&store)
        )
        .is_err()
    );

    // Legacy raw BLAKE3 digest with WASM_SIGNATURE_CONTEXT -> must fail.
    let raw_digest_sig = kp
        .secret_key()
        .sign_deterministic(digest.as_bytes(), WASM_SIGNATURE_CONTEXT)
        .unwrap();
    let raw_digest_manifest_sig = WasmManifestSignature {
        algorithm: "ml-dsa-65".to_owned(),
        public_key: pk_bytes.clone(),
        signature: raw_digest_sig.as_bytes().to_vec(),
    };
    assert!(
        verify_manifest_ml_dsa_65_signature(
            wasm,
            &manifest,
            &raw_digest_manifest_sig,
            Some(&store)
        )
        .is_err()
    );

    // Raw bytes with WASM_SIGNATURE_CONTEXT -> must fail.
    let raw_ctx_sig = kp
        .secret_key()
        .sign_deterministic(wasm, WASM_SIGNATURE_CONTEXT)
        .unwrap();
    let raw_ctx_manifest_sig = WasmManifestSignature {
        algorithm: "ml-dsa-65".to_owned(),
        public_key: pk_bytes.clone(),
        signature: raw_ctx_sig.as_bytes().to_vec(),
    };
    assert!(
        verify_manifest_ml_dsa_65_signature(wasm, &manifest, &raw_ctx_manifest_sig, Some(&store))
            .is_err()
    );

    // Canonical payload with empty context b"" -> must fail.
    let payload = manifest_signing_payload(&key_id, &digest, &manifest);
    let empty_ctx_sig = kp
        .secret_key()
        .sign_deterministic(payload.as_bytes(), b"")
        .unwrap();
    let empty_ctx_manifest_sig = WasmManifestSignature {
        algorithm: "ml-dsa-65".to_owned(),
        public_key: pk_bytes,
        signature: empty_ctx_sig.as_bytes().to_vec(),
    };
    assert!(
        verify_manifest_ml_dsa_65_signature(wasm, &manifest, &empty_ctx_manifest_sig, Some(&store))
            .is_err()
    );

    // Empty trust store rejects even a valid canonical signature.
    let empty_store = WasmTrustStore::new();
    let err = verify_manifest_ml_dsa_65_signature(
        wasm,
        &manifest,
        &canonical_manifest_sig,
        Some(&empty_store),
    )
    .unwrap_err();
    assert!(err.contains("untrusted"));
}

#[cfg(not(target_arch = "wasm32"))]
struct TempDir(std::path::PathBuf);

#[cfg(not(target_arch = "wasm32"))]
impl TempDir {
    fn new(label: &str) -> Self {
        use std::sync::atomic::{AtomicU64, Ordering};
        static COUNTER: AtomicU64 = AtomicU64::new(0);
        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("cordis-{label}-{}-{id}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn load_from_path_directory_loads_only_typed_trust_extensions_and_preserves_single_file() {
    let temp = TempDir::new("trust-dir-ext-test");
    let dir = temp.path();

    let kp1 = MlDsa65Keypair::from_seed(&[0x11u8; ML_DSA_65_SEED_LEN]);
    let kp2 = MlDsa65Keypair::from_seed(&[0x22u8; ML_DSA_65_SEED_LEN]);
    let kp3 = MlDsa65Keypair::from_seed(&[0x33u8; ML_DSA_65_SEED_LEN]);

    // Valid trust files: .pk (postcard single key), .pub (raw 1,952-byte key), .trust.postcard (bundle).
    std::fs::write(
        dir.join("publisher.pk"),
        postcard::to_allocvec(kp1.public_key()).unwrap(),
    )
    .unwrap();
    std::fs::write(dir.join("raw.pub"), kp2.public_key().to_bytes()).unwrap();
    let bundle = WasmTrustStore::new()
        .with_key(kp3.public_key().clone())
        .to_postcard()
        .unwrap();
    std::fs::write(dir.join("release.trust.postcard"), &bundle).unwrap();

    // Non-trust files in the same directory MUST be ignored without failing directory load.
    std::fs::write(dir.join("secret.key"), b"not-a-public-key").unwrap();
    std::fs::write(dir.join("plugin.wasm.postcard"), b"manifest-bytes").unwrap();
    std::fs::write(dir.join("plugin.manifest.postcard"), b"manifest-bytes").unwrap();
    std::fs::write(dir.join("cordis.ledger.postcard"), b"ledger-bytes").unwrap();
    std::fs::write(dir.join("misc.postcard"), b"other-postcard-bytes").unwrap();

    let loaded = WasmTrustStore::load_from_path(dir).unwrap();
    assert_eq!(loaded.len(), 3);
    assert!(loaded.contains(&kp1.public_key().key_id()));
    assert!(loaded.contains(&kp2.public_key().key_id()));
    assert!(loaded.contains(&kp3.public_key().key_id()));

    // Single-file loading still accepts any filename for raw 1,952-byte keys, postcard keys, and bundles.
    let raw_custom = dir.join("custom.key");
    std::fs::write(&raw_custom, kp2.public_key().to_bytes()).unwrap();
    let single_raw = WasmTrustStore::load_from_path(&raw_custom).unwrap();
    assert_eq!(single_raw.len(), 1);
    assert!(single_raw.contains(&kp2.public_key().key_id()));

    let single_bundle =
        WasmTrustStore::load_from_path(&dir.join("release.trust.postcard")).unwrap();
    assert_eq!(single_bundle.len(), 1);
    assert!(single_bundle.contains(&kp3.public_key().key_id()));
}

#[test]
fn verify_manifest_ml_dsa_65_signature_with_digest_returns_signer_key_id_and_rejects_tamper() {
    let kp = MlDsa65Keypair::from_seed(&[0x55u8; ML_DSA_65_SEED_LEN]);
    let wasm = b"\0asm\x0d\x00\x01\x00single-pass-digest-payload";
    let digest = blake3_hash(wasm);
    let manifest = WasmPluginManifest::new("single-pass-plugin")
        .with_inject(["logger"])
        .with_allowed_events(["ping"]);
    let sig =
        sign_manifest_ml_dsa_65_signature_deterministic(kp.secret_key(), wasm, &manifest).unwrap();

    let store = WasmTrustStore::new().with_key(kp.public_key().clone());
    let expected_key_id = kp.public_key().key_id();

    let verified_key_id =
        verify_manifest_ml_dsa_65_signature_with_digest(digest, &manifest, &sig, Some(&store))
            .unwrap();
    assert_eq!(verified_key_id, expected_key_id);

    // Backwards-compatible wrapper agrees.
    verify_manifest_ml_dsa_65_signature(wasm, &manifest, &sig, Some(&store)).unwrap();

    // Tampered precomputed digest fails verification.
    let tampered_digest = blake3_hash(b"\0asm\x0d\x00\x01\x00tampered-payload");
    let err = verify_manifest_ml_dsa_65_signature_with_digest(
        tampered_digest,
        &manifest,
        &sig,
        Some(&store),
    )
    .unwrap_err();
    assert!(err.contains("signature verification failed"));

    // Untrusted key fails O(1) trust store check.
    let empty_store = WasmTrustStore::new();
    let err = verify_manifest_ml_dsa_65_signature_with_digest(
        digest,
        &manifest,
        &sig,
        Some(&empty_store),
    )
    .unwrap_err();
    assert!(err.contains("untrusted"));
}

#[test]
fn manifest_signature_v2_binds_config_schema_rejects_strip_and_supports_v1_fallback() {
    use cordis_core::integrity::Blake3Hasher;
    use cordis_package_wasm::manifest::{WasmConfigFieldType, WasmConfigSchema};

    let kp = MlDsa65Keypair::from_seed(&[0x66u8; ML_DSA_65_SEED_LEN]);
    let wasm = b"\0asm\x0d\x00\x01\x00config-schema-signing-v2";
    let digest = blake3_hash(wasm);
    let key_id = kp.public_key().key_id();
    let store = WasmTrustStore::new().with_key(kp.public_key().clone());

    let schema_a = WasmConfigSchema::new()
        .with_strict(true)
        .with_field("zeta", WasmConfigFieldType::Int, false)
        .with_field("alpha", WasmConfigFieldType::String, true);
    let schema_b = WasmConfigSchema::new()
        .with_strict(true)
        .with_field("alpha", WasmConfigFieldType::String, true)
        .with_field("zeta", WasmConfigFieldType::Int, false);

    let manifest_a = WasmPluginManifest::new("schema-signed")
        .with_allowed_events(["evt.a"])
        .with_config_schema(schema_a);
    let manifest_b = WasmPluginManifest::new("schema-signed")
        .with_allowed_events(["evt.a"])
        .with_config_schema(schema_b);

    // 1. Canonical key-order independence.
    assert_eq!(
        manifest_signing_payload(&key_id, &digest, &manifest_a),
        manifest_signing_payload(&key_id, &digest, &manifest_b)
    );

    let sig = sign_manifest_ml_dsa_65_signature_deterministic(kp.secret_key(), wasm, &manifest_a)
        .unwrap();
    verify_manifest_ml_dsa_65_signature(wasm, &manifest_a, &sig, Some(&store)).unwrap();
    verify_manifest_ml_dsa_65_signature(wasm, &manifest_b, &sig, Some(&store)).unwrap();

    // 2. Tampering any config_schema field (strict, type, required, extra field) fails.
    let mut tampered_strict = manifest_a.clone();
    tampered_strict.config_schema.as_mut().unwrap().strict = false;
    assert!(
        verify_manifest_ml_dsa_65_signature(wasm, &tampered_strict, &sig, Some(&store)).is_err()
    );

    let mut tampered_type = manifest_a.clone();
    tampered_type
        .config_schema
        .as_mut()
        .unwrap()
        .fields
        .get_mut("alpha")
        .unwrap()
        .field_type = WasmConfigFieldType::Any;
    assert!(verify_manifest_ml_dsa_65_signature(wasm, &tampered_type, &sig, Some(&store)).is_err());

    let mut tampered_required = manifest_a.clone();
    tampered_required
        .config_schema
        .as_mut()
        .unwrap()
        .fields
        .get_mut("alpha")
        .unwrap()
        .required = false;
    assert!(
        verify_manifest_ml_dsa_65_signature(wasm, &tampered_required, &sig, Some(&store)).is_err()
    );

    let mut tampered_extra = manifest_a.clone();
    tampered_extra
        .config_schema
        .as_mut()
        .unwrap()
        .fields
        .insert(
            "injected".to_owned(),
            cordis_package_wasm::WasmConfigFieldSchema::optional(WasmConfigFieldType::Any),
        );
    assert!(
        verify_manifest_ml_dsa_65_signature(wasm, &tampered_extra, &sig, Some(&store)).is_err()
    );

    // 2b. Tampering `secret` or `default` on config_schema fields invalidates verification,
    //     and reordered object keys / normalized floats in `default` produce identical digests.
    let mut tampered_secret = manifest_a.clone();
    tampered_secret
        .config_schema
        .as_mut()
        .unwrap()
        .fields
        .get_mut("alpha")
        .unwrap()
        .secret = true;
    assert!(
        verify_manifest_ml_dsa_65_signature(wasm, &tampered_secret, &sig, Some(&store)).is_err(),
        "flipping secret on a signed config_schema field must fail verification"
    );

    let mut tampered_injected_default = manifest_a.clone();
    tampered_injected_default
        .config_schema
        .as_mut()
        .unwrap()
        .fields
        .get_mut("alpha")
        .unwrap()
        .default = Some(cordis_spec::ConfigValue::String("bypass".to_owned()));
    assert!(
        verify_manifest_ml_dsa_65_signature(wasm, &tampered_injected_default, &sig, Some(&store))
            .is_err(),
        "injecting a default onto a required signed config_schema field must fail verification"
    );

    let obj_default_1 = cordis_spec::ConfigValue::object(vec![
        ("b".to_owned(), cordis_spec::ConfigValue::Float(-0.0)),
        (
            "a".to_owned(),
            cordis_spec::ConfigValue::Array(vec![
                cordis_spec::ConfigValue::Int(1),
                cordis_spec::ConfigValue::Bool(true),
            ]),
        ),
    ]);
    let obj_default_2 = cordis_spec::ConfigValue::object(vec![
        (
            "a".to_owned(),
            cordis_spec::ConfigValue::Array(vec![
                cordis_spec::ConfigValue::Int(1),
                cordis_spec::ConfigValue::Bool(true),
            ]),
        ),
        ("b".to_owned(), cordis_spec::ConfigValue::Float(0.0)),
    ]);
    let mut schema_nested_1 = WasmConfigSchema::new();
    schema_nested_1.fields.insert(
        "nested".to_owned(),
        cordis_package_wasm::WasmConfigFieldSchema::required(WasmConfigFieldType::Object)
            .with_secret(true)
            .with_default(obj_default_1),
    );
    let mut schema_nested_2 = WasmConfigSchema::new();
    schema_nested_2.fields.insert(
        "nested".to_owned(),
        cordis_package_wasm::WasmConfigFieldSchema::required(WasmConfigFieldType::Object)
            .with_secret(true)
            .with_default(obj_default_2),
    );
    let manifest_nested_1 =
        WasmPluginManifest::new("nested-default").with_config_schema(schema_nested_1);
    let manifest_nested_2 =
        WasmPluginManifest::new("nested-default").with_config_schema(schema_nested_2);
    assert_eq!(
        manifest_signing_payload(&key_id, &digest, &manifest_nested_1),
        manifest_signing_payload(&key_id, &digest, &manifest_nested_2),
        "reordered object keys and -0.0/0.0 defaults must hash identically"
    );
    let nested_sig =
        sign_manifest_ml_dsa_65_signature_deterministic(kp.secret_key(), wasm, &manifest_nested_1)
            .unwrap();
    verify_manifest_ml_dsa_65_signature(wasm, &manifest_nested_2, &nested_sig, Some(&store))
        .expect("reordered object keys in default must verify");

    let mut tampered_nested = manifest_nested_1.clone();
    tampered_nested
        .config_schema
        .as_mut()
        .unwrap()
        .fields
        .get_mut("nested")
        .unwrap()
        .default = Some(cordis_spec::ConfigValue::object(vec![
        ("b".to_owned(), cordis_spec::ConfigValue::Float(0.0)),
        (
            "a".to_owned(),
            cordis_spec::ConfigValue::Array(vec![
                cordis_spec::ConfigValue::Int(2),
                cordis_spec::ConfigValue::Bool(true),
            ]),
        ),
    ]));
    assert!(
        verify_manifest_ml_dsa_65_signature(wasm, &tampered_nested, &nested_sig, Some(&store))
            .is_err(),
        "mutating nested default value must fail verification"
    );

    // 3. Stripping config_schema from a v2-signed manifest fails BOTH v2 and v1 verification.
    let mut stripped = manifest_a.clone();
    stripped.config_schema = None;
    assert!(
        verify_manifest_ml_dsa_65_signature(wasm, &stripped, &sig, Some(&store)).is_err(),
        "stripping config_schema from a v2-signed manifest must fail verification"
    );

    // 4. Legacy v1-signed manifest without config_schema verifies via v1 fallback.
    let legacy_manifest = WasmPluginManifest::new("legacy-v1");
    let mut v1_hasher = Blake3Hasher::new();
    v1_hasher
        .update(b"cordis:wasm:manifest-sig:v1\0")
        .update(key_id.as_bytes())
        .update(digest.as_bytes())
        .update_len_prefixed(legacy_manifest.name.as_bytes());
    // 6 empty capability sets (inject, allowed_events, allowed_outbound_hosts, allowed_env,
    // allowed_kv_stores, allowed_variables)
    for _ in 0..6 {
        v1_hasher.update(&0u64.to_le_bytes());
    }
    // fs_root=None, profile=None, limits=None, wasi=None
    v1_hasher.update(&[0u8, 0u8, 0u8, 0u8]);
    let v1_payload = v1_hasher.finalize();
    let v1_raw_sig = kp
        .secret_key()
        .sign_deterministic(v1_payload.as_bytes(), WASM_SIGNATURE_CONTEXT)
        .unwrap();
    let v1_manifest_sig = WasmManifestSignature {
        algorithm: "ml-dsa-65".to_owned(),
        public_key: kp.public_key().to_bytes().to_vec(),
        signature: v1_raw_sig.as_bytes().to_vec(),
    };
    verify_manifest_ml_dsa_65_signature(wasm, &legacy_manifest, &v1_manifest_sig, Some(&store))
        .expect("legacy v1 signature without config_schema must verify via v1 fallback");

    // Attaching a config_schema to a v1-signed manifest must fail (v1 fallback disallowed).
    let legacy_with_schema = legacy_manifest.with_config_schema(
        WasmConfigSchema::new().with_field("x", WasmConfigFieldType::String, false),
    );
    assert!(
        verify_manifest_ml_dsa_65_signature(
            wasm,
            &legacy_with_schema,
            &v1_manifest_sig,
            Some(&store)
        )
        .is_err(),
        "v1 fallback must be disallowed when manifest.config_schema is Some"
    );
}
