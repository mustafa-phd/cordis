use std::collections::HashMap;
use std::path::Path;

use cordis_integrity::{IntegrityError, MlDsa65Keypair};
use cordis_template::{
    CompiledTemplate, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, SignedTemplateBundle,
    TEMPLATE_BUNDLE_VERSION, TemplateCache, TemplateCompiler, TemplateConfig, TemplateError,
    TemplateService, TemplateTrustStore, TemplateValue, from_postcard_bounded,
    from_postcard_with_limits,
};

#[test]
fn native_hedged_sign_produces_distinct_valid_signatures_while_deterministic_is_reproducible() {
    let keypair = MlDsa65Keypair::from_seed(&[7u8; 32]);
    let compiled = TemplateCompiler::new()
        .compile("---\nconst mode = \"hedged\";\n---\n<section>{mode}</section>")
        .expect("compile");

    // 1. Native hedged signing produces distinct signatures across repeated calls on identical input
    let b1 = SignedTemplateBundle::sign("pages/hedged.cordis", &compiled, &keypair)
        .expect("first hedged sign");
    let b2 = SignedTemplateBundle::sign("pages/hedged.cordis", &compiled, &keypair)
        .expect("second hedged sign");
    assert_eq!(b1.version, TEMPLATE_BUNDLE_VERSION);
    assert_eq!(b2.version, TEMPLATE_BUNDLE_VERSION);
    assert_eq!(b1.key_id, keypair.public_key().key_id());
    assert_eq!(b2.key_id, keypair.public_key().key_id());
    assert_eq!(b1.digest, b2.digest);
    assert_ne!(
        b1.signature, b2.signature,
        "hedged ML-DSA-65 signing must produce distinct signatures across repeated calls"
    );
    assert_eq!(
        b1.verify(keypair.public_key())
            .expect("verify hedged b1")
            .hash,
        compiled.hash
    );
    assert_eq!(
        b2.verify(keypair.public_key())
            .expect("verify hedged b2")
            .hash,
        compiled.hash
    );

    // 2. Deterministic signing produces identical signatures for identical inputs
    let d1 = SignedTemplateBundle::sign_deterministic("pages/det.cordis", &compiled, &keypair)
        .expect("first deterministic sign");
    let d2 = SignedTemplateBundle::sign_deterministic("pages/det.cordis", &compiled, &keypair)
        .expect("second deterministic sign");
    assert_eq!(d1, d2);
    assert_eq!(d1.version, TEMPLATE_BUNDLE_VERSION);
    assert_eq!(d1.key_id, keypair.public_key().key_id());
    assert_eq!(
        d1.verify(keypair.public_key())
            .expect("verify deterministic")
            .hash,
        compiled.hash
    );
}

#[test]
fn signed_bundle_verify_rejects_unsupported_version_and_all_tampered_fields() {
    let kp1 = MlDsa65Keypair::from_seed(&[11u8; 32]);
    let kp2 = MlDsa65Keypair::from_seed(&[22u8; 32]);
    let compiled = TemplateCompiler::new()
        .compile("<div>integrity</div>")
        .expect("compile");

    let valid = SignedTemplateBundle::sign("pages/check.cordis", &compiled, &kp1).expect("sign");

    // 1. Unsupported version (without and with recomputed digest)
    let mut bad_ver = valid.clone();
    bad_ver.version = TEMPLATE_BUNDLE_VERSION + 1;
    assert!(matches!(
        bad_ver.verify(kp1.public_key()),
        Err(TemplateError::Codec(_))
    ));
    bad_ver.digest = SignedTemplateBundle::compute_digest(
        bad_ver.version,
        &bad_ver.key_id,
        &bad_ver.path,
        &bad_ver.payload,
    );
    assert!(matches!(
        bad_ver.verify(kp1.public_key()),
        Err(TemplateError::Codec(_))
    ));

    // 2. Tampered key_id alone -> DigestMismatch
    let mut bad_key_id = valid.clone();
    bad_key_id.key_id = kp2.public_key().key_id();
    assert!(matches!(
        bad_key_id.verify(kp1.public_key()),
        Err(TemplateError::Integrity(
            IntegrityError::DigestMismatch { .. }
        ))
    ));

    // 3. Tampered key_id with recomputed digest -> VerificationFailed
    bad_key_id.digest = SignedTemplateBundle::compute_digest(
        bad_key_id.version,
        &bad_key_id.key_id,
        &bad_key_id.path,
        &bad_key_id.payload,
    );
    assert!(matches!(
        bad_key_id.verify(kp1.public_key()),
        Err(TemplateError::Integrity(IntegrityError::VerificationFailed))
    ));
    assert!(matches!(
        bad_key_id.verify(kp2.public_key()),
        Err(TemplateError::Integrity(IntegrityError::VerificationFailed))
    ));

    // 4. Tampered digest -> DigestMismatch
    let mut bad_digest = valid.clone();
    let mut raw_digest = *bad_digest.digest.as_bytes();
    raw_digest[0] ^= 0x01;
    bad_digest.digest = cordis_integrity::Blake3Hash::from_bytes(raw_digest);
    assert!(matches!(
        bad_digest.verify(kp1.public_key()),
        Err(TemplateError::Integrity(
            IntegrityError::DigestMismatch { .. }
        ))
    ));

    // 5. Tampered path -> DigestMismatch
    let mut bad_path = valid.clone();
    bad_path.path = "pages/other.cordis".to_owned();
    assert!(matches!(
        bad_path.verify(kp1.public_key()),
        Err(TemplateError::Integrity(
            IntegrityError::DigestMismatch { .. }
        ))
    ));

    // 6. Tampered payload -> DigestMismatch (rejected before decoding corrupted payload)
    let mut bad_payload = valid;
    bad_payload.payload = vec![0xFF; 64];
    assert!(matches!(
        bad_payload.verify(kp1.public_key()),
        Err(TemplateError::Integrity(
            IntegrityError::DigestMismatch { .. }
        ))
    ));
}

#[test]
fn trust_store_multi_key_rotation_permanent_revocation_and_postcard_roundtrip() {
    let kp1 = MlDsa65Keypair::from_seed(&[31u8; 32]);
    let kp2 = MlDsa65Keypair::from_seed(&[32u8; 32]);
    let kp3 = MlDsa65Keypair::from_seed(&[33u8; 32]);

    let mut store = TemplateTrustStore::new();
    let id1 = store.insert(kp1.public_key().clone()).expect("insert kp1");
    let id2 = store.insert(kp2.public_key().clone()).expect("insert kp2");
    assert_eq!(store.len(), 2);
    assert!(store.contains(&id1));
    assert!(store.contains(&id2));
    assert!(!store.contains(&kp3.public_key().key_id()));

    // Non-permanent removal allows re-insertion
    assert!(store.remove(&id2).is_some());
    assert!(!store.contains(&id2));
    assert!(!store.is_revoked(&id2));
    store
        .insert(kp2.public_key().clone())
        .expect("re-insert removed key");
    assert!(store.contains(&id2));

    // Permanent revocation removes key and rejects re-insertion until explicitly cleared
    assert!(store.revoke(id1));
    assert!(!store.revoke(id1), "second revoke is idempotent");
    assert!(store.is_revoked(&id1));
    assert!(!store.contains(&id1));
    assert!(store.get(&id1).is_none());
    assert!(matches!(
        store.insert(kp1.public_key().clone()),
        Err(TemplateError::Integrity(IntegrityError::InvalidKey(_)))
    ));

    // Postcard round-trip preserves both active keys and revocations deterministically
    let wire1 = store.to_postcard().expect("encode trust store");
    let wire2 = store.to_postcard().expect("encode trust store again");
    assert_eq!(wire1, wire2, "trust store serialization must be canonical");
    let restored = TemplateTrustStore::from_postcard(&wire1).expect("decode trust store");
    assert_eq!(restored, store);
    assert!(restored.contains(&id2));
    assert!(restored.is_revoked(&id1));
    assert!(restored.get(&id1).is_none());

    // Explicit clear_revocation allows re-insertion
    let mut cleared = restored;
    assert!(cleared.clear_revocation(&id1));
    assert!(!cleared.is_revoked(&id1));
    cleared
        .insert(kp1.public_key().clone())
        .expect("re-insert after clearing revocation");
    assert!(cleared.contains(&id1));
}

#[test]
fn cache_and_service_key_rotation_revocation_and_ledger_audit_trail() {
    let kp_old = MlDsa65Keypair::from_seed(&[41u8; 32]);
    let kp_new = MlDsa65Keypair::from_seed(&[42u8; 32]);
    let kp_unknown = MlDsa65Keypair::from_seed(&[43u8; 32]);

    let compiler = TemplateCompiler::new();
    let compiled_v1 = compiler.compile("<p>v1</p>").expect("compile v1");
    let compiled_v2 = compiler.compile("<p>v2</p>").expect("compile v2");

    let bundle_old =
        SignedTemplateBundle::sign("pages/home.cordis", &compiled_v1, &kp_old).expect("sign old");
    let bundle_new =
        SignedTemplateBundle::sign("pages/about.cordis", &compiled_v2, &kp_new).expect("sign new");
    let bundle_unknown =
        SignedTemplateBundle::sign("pages/bad.cordis", &compiled_v1, &kp_unknown).expect("sign");

    // 1. TemplateCache zero-downtime rotation
    let mut cache = TemplateCache::new();
    let old_id = cache
        .add_trusted_key(kp_old.public_key().clone())
        .expect("trust old key");
    let new_id = cache
        .add_trusted_key(kp_new.public_key().clone())
        .expect("trust new key");

    cache
        .load_signed_bundle(&bundle_old)
        .expect("old key verifies during rotation");
    cache
        .load_signed_bundle(&bundle_new)
        .expect("new key verifies during rotation");
    assert!(matches!(
        cache.load_signed_bundle(&bundle_unknown),
        Err(TemplateError::Integrity(IntegrityError::VerificationFailed))
    ));

    // Revoke old key -> immediate rejection & cannot re-add
    assert!(cache.revoke_key(old_id));
    assert!(matches!(
        cache.load_signed_bundle(&bundle_old),
        Err(TemplateError::Integrity(IntegrityError::VerificationFailed))
    ));
    assert!(matches!(
        cache.add_trusted_key(kp_old.public_key().clone()),
        Err(TemplateError::Integrity(IntegrityError::InvalidKey(_)))
    ));
    // New key still verifies cleanly
    cache
        .load_signed_bundle(&bundle_new)
        .expect("new key remains valid after old key revocation");

    // Verify IntegrityLedger records key_trusted, key_revoked, and bundle_verified:<key_id>
    cache.verify_ledger().expect("ledger chain unbroken");
    let kinds: Vec<&str> = cache
        .ledger()
        .entries()
        .iter()
        .map(|e| e.kind.as_str())
        .collect();
    assert!(kinds.contains(&"template.key_trusted"));
    assert!(kinds.contains(&"template.key_revoked"));
    assert!(kinds.contains(&format!("template.bundle_verified:{old_id}").as_str()));
    assert!(kinds.contains(&format!("template.bundle_verified:{new_id}").as_str()));

    // 2. TemplateService key rotation & revocation via TemplateConfig + runtime methods
    let initial_store = TemplateTrustStore::new()
        .with_key(kp_old.public_key().clone())
        .expect("store with old key");
    let service = TemplateService::with_config(TemplateConfig {
        trust_store: initial_store,
        ..TemplateConfig::default()
    });
    service
        .load_signed_bundle(&bundle_old)
        .expect("service loads bundle with initial trust_store");
    service
        .add_trusted_key(kp_new.public_key().clone())
        .expect("service adds rotated key");
    service
        .load_signed_bundle(&bundle_new)
        .expect("service loads bundle with rotated key");
    assert!(service.revoke_key(old_id));
    assert!(matches!(
        service.load_signed_bundle(&bundle_old),
        Err(TemplateError::Integrity(IntegrityError::VerificationFailed))
    ));
    let html = service
        .render(Path::new("pages/about.cordis"), &HashMap::new())
        .expect("render verified bundle");
    assert_eq!(html.html, "<p>v2</p>");
    service.verify_ledger().expect("service ledger unbroken");
}

#[test]
fn pre_allocation_byte_caps_enforced_across_codec_bundle_template_cache_and_service() {
    let keypair = MlDsa65Keypair::from_seed(&[55u8; 32]);
    let compiled = TemplateCompiler::new()
        .compile("<div>capped-template-body</div>")
        .expect("compile");
    let tpl_bytes = compiled.to_postcard().expect("encode template");
    let bundle =
        SignedTemplateBundle::sign("pages/capped.cordis", &compiled, &keypair).expect("sign");
    let bundle_bytes = bundle.to_postcard().expect("encode bundle");

    // 1. Default cap rejection on from_postcard_bounded, CompiledTemplate::from_postcard,
    //    and SignedTemplateBundle::from_postcard
    let oversized_default = vec![0u8; DEFAULT_MAX_POSTCARD_BYTES + 1];
    assert!(matches!(
        from_postcard_bounded::<TemplateValue>(&oversized_default),
        Err(TemplateError::Codec(_))
    ));
    assert!(matches!(
        CompiledTemplate::from_postcard(&oversized_default),
        Err(TemplateError::Codec(_))
    ));
    assert!(matches!(
        SignedTemplateBundle::from_postcard(&oversized_default),
        Err(TemplateError::Codec(_))
    ));

    // 2. Explicit tight cap via from_postcard_with_limits / *_with_limits
    let tight_tpl_cap = tpl_bytes.len() - 1;
    assert!(matches!(
        from_postcard_with_limits::<CompiledTemplate>(
            &tpl_bytes,
            tight_tpl_cap,
            DEFAULT_MAX_POSTCARD_DEPTH
        ),
        Err(TemplateError::Codec(_))
    ));
    assert!(matches!(
        CompiledTemplate::from_postcard_with_limits(
            &tpl_bytes,
            tight_tpl_cap,
            DEFAULT_MAX_POSTCARD_DEPTH
        ),
        Err(TemplateError::Codec(_))
    ));
    assert!(
        CompiledTemplate::from_postcard_with_limits(
            &tpl_bytes,
            tpl_bytes.len(),
            DEFAULT_MAX_POSTCARD_DEPTH
        )
        .is_ok()
    );

    let tight_bundle_cap = bundle_bytes.len() - 1;
    assert!(matches!(
        SignedTemplateBundle::from_postcard_with_limits(
            &bundle_bytes,
            tight_bundle_cap,
            DEFAULT_MAX_POSTCARD_DEPTH
        ),
        Err(TemplateError::Codec(_))
    ));
    assert!(
        SignedTemplateBundle::from_postcard_with_limits(
            &bundle_bytes,
            bundle_bytes.len(),
            DEFAULT_MAX_POSTCARD_DEPTH
        )
        .is_ok()
    );

    // 3. SignedTemplateBundle::verify_with_max_bytes rejects oversized payload BEFORE hashing/sig check
    let mut huge_payload_bundle = bundle.clone();
    huge_payload_bundle.payload = vec![0xAA; 128];
    assert!(matches!(
        huge_payload_bundle.verify_with_max_bytes(keypair.public_key(), 64),
        Err(TemplateError::Codec(_))
    ));

    // 4. TemplateCache::load_signed_bundle enforces max_bundle_bytes before verification
    let mut cache = TemplateCache::new()
        .with_public_key(keypair.public_key().clone())
        .with_max_bundle_bytes(tight_tpl_cap);
    assert_eq!(cache.max_bundle_bytes(), tight_tpl_cap);
    assert!(matches!(
        cache.load_signed_bundle(&bundle),
        Err(TemplateError::Codec(_))
    ));
    assert!(matches!(
        cache.load_signed_bundle_postcard(&bundle_bytes),
        Err(TemplateError::Codec(_))
    ));

    // Raising cap to bundle_bytes.len() allows both postcard and struct load
    cache.set_max_bundle_bytes(bundle_bytes.len());
    cache
        .load_signed_bundle_postcard(&bundle_bytes)
        .expect("loads within configured max_bundle_bytes");

    // 5. TemplateConfig::max_bundle_bytes propagates to TemplateService
    let service = TemplateService::with_config(TemplateConfig {
        public_key: Some(keypair.public_key().clone()),
        max_bundle_bytes: tight_tpl_cap,
        ..TemplateConfig::default()
    });
    assert_eq!(service.max_bundle_bytes(), tight_tpl_cap);
    assert!(matches!(
        service.load_signed_bundle(&bundle),
        Err(TemplateError::Codec(_))
    ));
    service.set_max_bundle_bytes(bundle_bytes.len());
    service
        .load_signed_bundle_postcard(&bundle_bytes)
        .expect("service loads within updated max_bundle_bytes");
}

#[test]
fn signed_template_bundle_wire_layout_matches_signed_envelope() {
    use cordis_integrity::{Blake3Hash, SignedEnvelope};

    let kp = MlDsa65Keypair::from_seed(&[0x73u8; 32]);
    let compiled = TemplateCompiler::new()
        .compile("<p>wire-check</p>")
        .expect("compile");
    let bundle = SignedTemplateBundle::sign_deterministic("pages/wire.cordis", &compiled, &kp)
        .expect("sign");
    let wire = bundle.to_postcard().expect("encode");

    let generic: SignedEnvelope<(String, Vec<u8>, Blake3Hash)> =
        SignedEnvelope::from_postcard(&wire, 1, "template bundle")
            .expect("decode as SignedEnvelope");
    assert_eq!(generic.version, bundle.version);
    assert_eq!(generic.key_id, bundle.key_id);
    assert_eq!(generic.body.0, bundle.path);
    assert_eq!(generic.body.1, bundle.payload);
    assert_eq!(generic.body.2, bundle.digest);
    assert_eq!(generic.to_postcard().unwrap(), wire);
}
