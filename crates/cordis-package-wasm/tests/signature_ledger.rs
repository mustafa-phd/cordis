#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

mod common;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use cordis_core::integrity::{MlDsa65Keypair, blake3_hash};
use cordis_core::{Context, FiberOptions, FiberState, Inject};
use cordis_package_wasm::{
    WasmHostError, WasmManifestSignature, WasmPluginConfig, WasmPluginLoader, WasmPluginManifest,
    WasmPluginObserver, WasmSignatureEnvelope, WasmTrustPolicy, WasmTrustStore, encode_postcard,
    ml_dsa_65_signature_verifier, sign_manifest_ml_dsa_65_signature,
};
use serde::{Deserialize, Serialize};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
    fn new(tag: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "cordis-wasm-sig-test-{tag}-{}-{id}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct RevTag {
    rev: u32,
}

fn build_plugin(rev: u32) -> Vec<u8> {
    common::build_static_plugin_wasm(&encode_postcard(&RevTag { rev }).unwrap(), &[])
}

#[tokio::test]
async fn strict_policy_accepts_valid_signed_wasm_and_rejects_unsigned_tampered_and_untrusted() {
    let dir = TempDir::new("strict");
    let wasm_bytes = build_plugin(1);
    let wasm_path = dir.path().join("signed.wasm");
    let sig_path = WasmSignatureEnvelope::sidecar_path_for(&wasm_path);
    std::fs::write(&wasm_path, &wasm_bytes).unwrap();

    let trusted_kp = MlDsa65Keypair::generate().unwrap();
    let untrusted_kp = MlDsa65Keypair::generate().unwrap();
    let mut store = WasmTrustStore::new();
    let trusted_key_id = store.insert(trusted_kp.public_key().clone());

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_store(store);
    assert_eq!(loader.trust_policy(), WasmTrustPolicy::Strict);

    // 1. Missing .wasm.sig -> MissingSignature + ledger rejection recorded.
    let err = loader.compile_file(&wasm_path).err().unwrap();
    assert!(
        matches!(err, WasmHostError::MissingSignature { .. }),
        "expected MissingSignature, got: {err:?}"
    );
    assert!(loader.verify_ledger().is_ok());
    let snap = loader.ledger_snapshot();
    assert_eq!(snap.len(), 1);
    assert_eq!(snap.entries()[0].kind, "wasm.rejected");

    // 2. Unsigned in-memory bytes -> UnsignedPluginRejected.
    let err = loader
        .compile_bytes("inline-unsigned", &wasm_bytes)
        .err()
        .unwrap();
    assert!(matches!(err, WasmHostError::UnsignedPluginRejected { .. }));

    // 3. Valid detached ML-DSA-65 signature -> succeeds (sync and async) + BLAKE3 cache hit.
    let envelope = WasmSignatureEnvelope::sign(
        trusted_kp.secret_key(),
        &wasm_bytes,
        Some("signed".to_owned()),
    )
    .unwrap();
    std::fs::write(&sig_path, envelope.to_postcard().unwrap()).unwrap();

    let compiled_sync = loader.compile_file(&wasm_path).unwrap();
    assert_eq!(compiled_sync.digest(), blake3_hash(&wasm_bytes));
    assert_eq!(compiled_sync.signer_key_id(), Some(trusted_key_id));
    assert_eq!(loader.cached_component_count(), 1);

    let compiled_async = loader.compile_file_async(&wasm_path).await.unwrap();
    assert_eq!(compiled_async.digest(), compiled_sync.digest());
    assert_eq!(compiled_async.signer_key_id(), Some(trusted_key_id));
    // Same BLAKE3 digest reuses the O(1) cache entry.
    assert_eq!(loader.cached_component_count(), 1);

    // 4. Signed with an untrusted key -> UntrustedKey.
    let untrusted_env = WasmSignatureEnvelope::sign(
        untrusted_kp.secret_key(),
        &wasm_bytes,
        Some("signed".to_owned()),
    )
    .unwrap();
    std::fs::write(&sig_path, untrusted_env.to_postcard().unwrap()).unwrap();
    let err = loader.compile_file_async(&wasm_path).await.err().unwrap();
    assert!(
        matches!(err, WasmHostError::UntrustedKey { .. }),
        "expected UntrustedKey, got: {err:?}"
    );

    // 5. Tampered .wasm bytes with original signature -> DigestMismatch.
    std::fs::write(&sig_path, envelope.to_postcard().unwrap()).unwrap();
    let mut tampered = wasm_bytes.clone();
    tampered.push(0x00);
    std::fs::write(&wasm_path, &tampered).unwrap();
    let err = loader.compile_file(&wasm_path).err().unwrap();
    assert!(
        matches!(err, WasmHostError::DigestMismatch { .. }),
        "expected DigestMismatch, got: {err:?}"
    );

    // 6. Corrupted .wasm.sig postcard bytes -> InvalidSignatureEnvelope.
    std::fs::write(&wasm_path, &wasm_bytes).unwrap();
    std::fs::write(&sig_path, b"not-valid-postcard-envelope").unwrap();
    let err = loader.compile_file(&wasm_path).err().unwrap();
    assert!(
        matches!(err, WasmHostError::InvalidSignatureEnvelope { .. }),
        "expected InvalidSignatureEnvelope, got: {err:?}"
    );

    // 7. Tampered signature bytes inside valid envelope -> InvalidSignature.
    let mut bad_env = envelope.clone();
    let mut sig_bytes = *bad_env.signature.as_bytes();
    sig_bytes[0] ^= 0xff;
    bad_env.signature = cordis_core::integrity::MlDsa65Signature::from_bytes(sig_bytes);
    std::fs::write(&sig_path, bad_env.to_postcard().unwrap()).unwrap();
    let err = loader.compile_file(&wasm_path).err().unwrap();
    assert!(
        matches!(err, WasmHostError::InvalidSignature { .. }),
        "expected InvalidSignature, got: {err:?}"
    );

    // Ledger remains hash-chain valid across all loads and rejections.
    assert!(loader.verify_ledger().is_ok());
    assert!(loader.ledger_snapshot().len() >= 6);
}

#[tokio::test]
async fn allow_unsigned_opt_out_and_manifest_blake3_pin_and_ledger_lifecycle() {
    let wasm_v1 = build_plugin(1);
    let wasm_v2 = build_plugin(2);
    let digest_v1 = blake3_hash(&wasm_v1);
    let digest_v2 = blake3_hash(&wasm_v2);

    let kp = MlDsa65Keypair::generate().unwrap();
    let mut store = WasmTrustStore::new();
    store.insert(kp.public_key().clone());

    // Dev opt-out allows unsigned bytes while still verifying BLAKE3 pins and recording ledger.
    let dev_loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    let pinned_manifest =
        WasmPluginManifest::new("pinned-plugin").with_expected_blake3(digest_v1.to_hex());
    let compiled_v1 = dev_loader
        .compile_bytes_with_manifest(&pinned_manifest, &wasm_v1)
        .unwrap();
    assert_eq!(compiled_v1.digest(), digest_v1);

    // Wrong BLAKE3 pin is rejected even under AllowUnsigned.
    let err = dev_loader
        .compile_bytes_with_manifest(&pinned_manifest, &wasm_v2)
        .err()
        .unwrap();
    assert!(
        matches!(err, WasmHostError::DigestMismatch { .. }),
        "expected DigestMismatch, got: {err:?}"
    );

    // Mount v1, reload to v2, and dispose -> ledger records load, reload, and unload.
    let ctx = Context::new();
    let comp_v1 = dev_loader.into_component(compiled_v1, Inject::empty());
    let fiber = ctx
        .components()
        .use_component_with(
            comp_v1.clone(),
            Arc::new(WasmPluginConfig::empty()),
            FiberOptions::default(),
        )
        .unwrap();
    fiber.settle().await;
    assert_eq!(fiber.state(), FiberState::Active);

    let compiled_v2 = dev_loader.compile_bytes("pinned-plugin", &wasm_v2).unwrap();
    assert_eq!(compiled_v2.digest(), digest_v2);
    let obs_v2 = WasmPluginObserver::new();
    let (_comp_v2, replaced) = dev_loader.reload(
        &ctx.components(),
        &comp_v1,
        compiled_v2,
        Inject::empty(),
        Some(obs_v2.clone()),
    );
    for f in &replaced {
        f.settle().await;
    }
    assert_eq!(
        obs_v2
            .latest_handle()
            .unwrap()
            .decode_init_output::<RevTag>()
            .unwrap(),
        RevTag { rev: 2 }
    );

    let _ = fiber.dispose().await;
    assert!(dev_loader.verify_ledger().is_ok());
    let kinds: Vec<String> = dev_loader
        .ledger_snapshot()
        .entries()
        .iter()
        .map(|e| e.kind.clone())
        .collect();
    assert!(kinds.iter().any(|k| k == "wasm.load.unsigned"));
    assert!(kinds.iter().any(|k| k == "wasm.rejected"));
    assert!(kinds.iter().any(|k| k == "wasm.reload.unsigned"));
    assert!(kinds.iter().any(|k| k == "wasm.unload"));

    // Verify ml_dsa_65_signature_verifier helper works with WasmPluginManifest::signature.
    let strict_loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_store(store.clone())
        .with_signature_verifier(ml_dsa_65_signature_verifier(Arc::new(store)));
    let env_v1 =
        WasmSignatureEnvelope::sign(kp.secret_key(), &wasm_v1, Some("signed-async".to_owned()))
            .unwrap();
    let compiled_signed = strict_loader
        .compile_signed_bytes_async("signed-async", wasm_v1, env_v1)
        .await
        .unwrap();
    assert_eq!(compiled_signed.digest(), digest_v1);
    assert!(strict_loader.verify_ledger().is_ok());
}

fn sign_manifest_inline(
    kp: &MlDsa65Keypair,
    wasm_bytes: &[u8],
    manifest: &WasmPluginManifest,
) -> WasmManifestSignature {
    sign_manifest_ml_dsa_65_signature(kp.secret_key(), wasm_bytes, manifest).unwrap()
}

#[tokio::test]
async fn compile_file_with_manifest_sync_and_async_validation_sidecar_and_name_fallback() {
    let dir = TempDir::new("manifest-file");
    let wasm_bytes = build_plugin(10);
    let digest = blake3_hash(&wasm_bytes);
    let wasm_path = dir.path().join("stem-fallback.wasm");
    let sig_path = WasmSignatureEnvelope::sidecar_path_for(&wasm_path);
    std::fs::write(&wasm_path, &wasm_bytes).unwrap();

    let kp = MlDsa65Keypair::generate().unwrap();
    let expected_key_id = kp.public_key().key_id();
    let mut store = WasmTrustStore::new();
    store.insert(kp.public_key().clone());

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_store(store);
    let blank_name_manifest = WasmPluginManifest::new("   ").with_expected_blake3(digest.to_hex());

    // 1. Bad extension (.txt) and forbidden native addon (.node) fail before reading bytes.
    let txt_path = dir.path().join("not-wasm.txt");
    std::fs::write(&txt_path, &wasm_bytes).unwrap();
    assert!(matches!(
        loader.compile_file_with_manifest(&txt_path, &blank_name_manifest),
        Err(WasmHostError::InvalidArtifact { .. })
    ));
    assert!(matches!(
        loader
            .compile_file_with_manifest_async(&txt_path, &blank_name_manifest)
            .await,
        Err(WasmHostError::InvalidArtifact { .. })
    ));

    let native_path = dir.path().join("addon.node");
    std::fs::write(&native_path, b"fake-native").unwrap();
    assert!(matches!(
        loader.compile_file_with_manifest(&native_path, &blank_name_manifest),
        Err(WasmHostError::NativeAddonForbidden { .. })
    ));
    assert!(matches!(
        loader
            .compile_file_with_manifest_async(&native_path, &blank_name_manifest)
            .await,
        Err(WasmHostError::NativeAddonForbidden { .. })
    ));

    // 2. Bad WebAssembly magic header is rejected for both sync and async manifest file methods.
    let bad_magic_path = dir.path().join("bad-magic.wasm");
    std::fs::write(&bad_magic_path, b"not-a-wasm-header").unwrap();
    assert!(matches!(
        loader.compile_file_with_manifest(&bad_magic_path, &blank_name_manifest),
        Err(WasmHostError::InvalidArtifact { .. })
    ));
    assert!(matches!(
        loader
            .compile_file_with_manifest_async(&bad_magic_path, &blank_name_manifest)
            .await,
        Err(WasmHostError::InvalidArtifact { .. })
    ));

    // 3. Invalid BLAKE3 digest fails BEFORE touching missing .wasm.sig.
    let wrong_digest = blake3_hash(&build_plugin(99));
    let wrong_pin_manifest =
        WasmPluginManifest::new("wrong-pin").with_expected_blake3(wrong_digest.to_hex());
    assert!(matches!(
        loader.compile_file_with_manifest(&wasm_path, &wrong_pin_manifest),
        Err(WasmHostError::DigestMismatch { .. })
    ));
    assert!(matches!(
        loader
            .compile_file_with_manifest_async(&wasm_path, &wrong_pin_manifest)
            .await,
        Err(WasmHostError::DigestMismatch { .. })
    ));

    // 4. Strict missing .wasm.sig -> MissingSignature + wasm.rejected ledger entries.
    let before_missing = loader.ledger_snapshot().len();
    assert!(matches!(
        loader.compile_file_with_manifest(&wasm_path, &blank_name_manifest),
        Err(WasmHostError::MissingSignature { .. })
    ));
    assert!(matches!(
        loader
            .compile_file_with_manifest_async(&wasm_path, &blank_name_manifest)
            .await,
        Err(WasmHostError::MissingSignature { .. })
    ));
    let snap_after_missing = loader.ledger_snapshot();
    assert_eq!(snap_after_missing.len(), before_missing + 2);
    assert_eq!(
        snap_after_missing.entries()[before_missing].kind,
        "wasm.rejected"
    );
    assert_eq!(
        snap_after_missing.entries()[before_missing + 1].kind,
        "wasm.rejected"
    );

    // 5. Corrupt .wasm.sig -> InvalidSignatureEnvelope + wasm.rejected ledger entries.
    std::fs::write(&sig_path, b"corrupt-postcard-bytes").unwrap();
    let before_corrupt = loader.ledger_snapshot().len();
    assert!(matches!(
        loader.compile_file_with_manifest(&wasm_path, &blank_name_manifest),
        Err(WasmHostError::InvalidSignatureEnvelope { .. })
    ));
    assert!(matches!(
        loader
            .compile_file_with_manifest_async(&wasm_path, &blank_name_manifest)
            .await,
        Err(WasmHostError::InvalidSignatureEnvelope { .. })
    ));
    let snap_after_corrupt = loader.ledger_snapshot();
    assert_eq!(snap_after_corrupt.len(), before_corrupt + 2);
    assert_eq!(
        snap_after_corrupt.entries()[before_corrupt].kind,
        "wasm.rejected"
    );
    assert_eq!(
        snap_after_corrupt.entries()[before_corrupt + 1].kind,
        "wasm.rejected"
    );

    // 6. Valid sidecar .wasm.sig -> blank manifest name falls back to file stem.
    let envelope = WasmSignatureEnvelope::sign(
        kp.secret_key(),
        &wasm_bytes,
        Some("stem-fallback".to_owned()),
    )
    .unwrap();
    std::fs::write(&sig_path, envelope.to_postcard().unwrap()).unwrap();

    let compiled_sync = loader
        .compile_file_with_manifest(&wasm_path, &blank_name_manifest)
        .unwrap();
    assert_eq!(compiled_sync.name(), "stem-fallback");
    assert_eq!(compiled_sync.digest(), digest);
    assert_eq!(compiled_sync.signer_key_id(), Some(expected_key_id));

    let compiled_async = loader
        .compile_file_with_manifest_async(&wasm_path, &blank_name_manifest)
        .await
        .unwrap();
    assert_eq!(compiled_async.name(), "stem-fallback");
    assert_eq!(compiled_async.digest(), digest);
    assert_eq!(compiled_async.signer_key_id(), Some(expected_key_id));

    // 7. Inline manifest ML-DSA-65 signature works without sidecar .wasm.sig and preserves signer_key_id.
    std::fs::remove_file(&sig_path).unwrap();
    let inline_base = WasmPluginManifest::new("").with_expected_blake3(digest.to_hex());
    let inline_sig = sign_manifest_inline(&kp, &wasm_bytes, &inline_base);
    let inline_signed_manifest = inline_base.with_signature(inline_sig);

    let compiled_inline_sync = loader
        .compile_file_with_manifest(&wasm_path, &inline_signed_manifest)
        .unwrap();
    assert_eq!(compiled_inline_sync.name(), "stem-fallback");
    assert_eq!(compiled_inline_sync.signer_key_id(), Some(expected_key_id));

    let compiled_inline_async = loader
        .compile_file_with_manifest_async(&wasm_path, &inline_signed_manifest)
        .await
        .unwrap();
    assert_eq!(compiled_inline_async.name(), "stem-fallback");
    assert_eq!(compiled_inline_async.signer_key_id(), Some(expected_key_id));

    assert!(loader.verify_ledger().is_ok());
}

#[tokio::test]
async fn compile_bytes_with_manifest_async_strict_rejection_name_fallback_and_signer_key() {
    let wasm_bytes = build_plugin(20);
    let digest = blake3_hash(&wasm_bytes);

    let kp = MlDsa65Keypair::generate().unwrap();
    let expected_key_id = kp.public_key().key_id();
    let mut store = WasmTrustStore::new();
    store.insert(kp.public_key().clone());

    let strict_loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_store(store);

    // 1. Strict policy rejects unsigned manifest bytes and records wasm.rejected with fallback name.
    let unsigned_blank_manifest =
        WasmPluginManifest::new("  ").with_expected_blake3(digest.to_hex());
    let err = strict_loader
        .compile_bytes_with_manifest_async(&unsigned_blank_manifest, wasm_bytes.clone())
        .await
        .err()
        .unwrap();
    assert!(
        matches!(
            err,
            WasmHostError::UnsignedPluginRejected { ref plugin_name } if plugin_name == "wasm-plugin"
        ),
        "expected UnsignedPluginRejected with fallback name, got: {err:?}"
    );
    let snap = strict_loader.ledger_snapshot();
    assert_eq!(snap.len(), 1);
    assert_eq!(snap.entries()[0].kind, "wasm.rejected");

    // 2. Valid inline ML-DSA-65 manifest signature compiles async with fallback name and signer_key_id.
    let signed_blank_base = WasmPluginManifest::new("").with_expected_blake3(digest.to_hex());
    let signed_blank_sig = sign_manifest_inline(&kp, &wasm_bytes, &signed_blank_base);
    let signed_blank_manifest = signed_blank_base.with_signature(signed_blank_sig);
    let compiled = strict_loader
        .compile_bytes_with_manifest_async(&signed_blank_manifest, wasm_bytes.clone())
        .await
        .unwrap();
    assert_eq!(compiled.name(), "wasm-plugin");
    assert_eq!(compiled.digest(), digest);
    assert_eq!(compiled.signer_key_id(), Some(expected_key_id));
    assert!(strict_loader.verify_ledger().is_ok());

    // 3. AllowUnsigned accepts unsigned manifest bytes with blank name falling back to "wasm-plugin".
    let dev_loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let compiled_dev = dev_loader
        .compile_bytes_with_manifest_async(&unsigned_blank_manifest, wasm_bytes)
        .await
        .unwrap();
    assert_eq!(compiled_dev.name(), "wasm-plugin");
    assert_eq!(compiled_dev.digest(), digest);
    assert_eq!(compiled_dev.signer_key_id(), None);
    assert!(dev_loader.verify_ledger().is_ok());
}

#[tokio::test]
async fn compile_signed_bytes_enforces_plugin_name_binding_and_records_ledger_rejection() {
    let wasm_bytes = build_plugin(30);
    let kp = MlDsa65Keypair::generate().unwrap();
    let store = WasmTrustStore::new().with_key(kp.public_key().clone());
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_store(store);

    // 1. Valid signature for "plugin-a" compiles under "plugin-a".
    let env_a =
        WasmSignatureEnvelope::sign(kp.secret_key(), &wasm_bytes, Some("plugin-a".to_owned()))
            .unwrap();
    assert!(
        loader
            .compile_signed_bytes("plugin-a", &wasm_bytes, &env_a)
            .is_ok()
    );

    // 2. Loading "plugin-a"'s valid signature under "plugin-b" fails with PluginNameMismatch
    //    and records a wasm.rejected ledger entry (both sync and async).
    let before = loader.ledger_snapshot().len();
    let sync_err = loader
        .compile_signed_bytes("plugin-b", &wasm_bytes, &env_a)
        .err()
        .expect("mismatched plugin name must fail sync");
    assert!(
        matches!(
            sync_err,
            WasmHostError::PluginNameMismatch {
                ref expected,
                actual: Some(ref actual),
            } if expected == "plugin-b" && actual == "plugin-a"
        ),
        "expected PluginNameMismatch, got: {sync_err:?}"
    );
    assert!(sync_err.to_string().contains("cordis sign-wasm"));
    assert!(sync_err.to_string().contains("--plugin-name plugin-b"));

    let async_err = loader
        .compile_signed_bytes_async("plugin-b", wasm_bytes.clone(), env_a.clone())
        .await
        .err()
        .expect("mismatched plugin name must fail async");
    assert!(
        matches!(
            async_err,
            WasmHostError::PluginNameMismatch {
                ref expected,
                actual: Some(ref actual),
            } if expected == "plugin-b" && actual == "plugin-a"
        ),
        "expected PluginNameMismatch async, got: {async_err:?}"
    );

    // 3. Signature with plugin_name = None fails with PluginNameMismatch and records wasm.rejected.
    let unnamed_env = WasmSignatureEnvelope::sign(kp.secret_key(), &wasm_bytes, None).unwrap();
    let unnamed_sync_err = loader
        .compile_signed_bytes("plugin-a", &wasm_bytes, &unnamed_env)
        .err()
        .expect("missing plugin_name must fail sync");
    assert!(
        matches!(
            unnamed_sync_err,
            WasmHostError::PluginNameMismatch {
                ref expected,
                actual: None,
            } if expected == "plugin-a"
        ),
        "expected PluginNameMismatch(None), got: {unnamed_sync_err:?}"
    );
    assert!(
        unnamed_sync_err
            .to_string()
            .contains("--plugin-name plugin-a")
    );

    let unnamed_async_err = loader
        .compile_signed_bytes_async("plugin-a", wasm_bytes, unnamed_env)
        .await
        .err()
        .expect("missing plugin_name must fail async");
    assert!(matches!(
        unnamed_async_err,
        WasmHostError::PluginNameMismatch {
            ref expected,
            actual: None,
        } if expected == "plugin-a"
    ));

    let snap = loader.ledger_snapshot();
    assert_eq!(snap.len(), before + 4);
    for entry in &snap.entries()[before..] {
        assert_eq!(entry.kind, "wasm.rejected");
    }
    assert!(loader.verify_ledger().is_ok());
}

#[tokio::test]
async fn manifest_signature_requires_trusted_key_even_under_allow_unsigned() {
    let dir = TempDir::new("allow-unsigned-manifest-sig");
    let wasm_bytes = build_plugin(40);
    let wasm_path = dir.path().join("pinned.wasm");
    std::fs::write(&wasm_path, &wasm_bytes).unwrap();

    let kp = MlDsa65Keypair::generate().unwrap();
    let pinned_base = WasmPluginManifest::new("pinned");
    let pinned_sig = sign_manifest_inline(&kp, &wasm_bytes, &pinned_base);
    let signed_manifest = pinned_base.with_signature(pinned_sig);

    // Empty trust store + AllowUnsigned MUST still reject explicit manifest.signature pins.
    let dev_loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    let sync_err = dev_loader
        .compile_bytes_with_manifest(&signed_manifest, &wasm_bytes)
        .err()
        .expect("manifest.signature with empty trust store must fail sync");
    assert!(
        matches!(
            sync_err,
            WasmHostError::IntegrityMismatch { ref reason, .. } if reason.contains("untrusted")
        ),
        "expected untrusted-key IntegrityMismatch, got: {sync_err:?}"
    );

    let async_err = dev_loader
        .compile_file_with_manifest_async(&wasm_path, &signed_manifest)
        .await
        .err()
        .expect("manifest.signature with empty trust store must fail async");
    assert!(
        matches!(
            async_err,
            WasmHostError::IntegrityMismatch { ref reason, .. } if reason.contains("untrusted")
        ),
        "expected untrusted-key IntegrityMismatch async, got: {async_err:?}"
    );
    assert!(dev_loader.verify_ledger().is_ok());
}

#[tokio::test]
async fn inline_manifest_signature_rejects_cross_manifest_replay_sync_and_async() {
    let dir = TempDir::new("cross-manifest-replay");
    let wasm_bytes = build_plugin(55);
    let wasm_path = dir.path().join("plugin.wasm");
    std::fs::write(&wasm_path, &wasm_bytes).unwrap();

    let kp = MlDsa65Keypair::generate().unwrap();
    let store = WasmTrustStore::new().with_key(kp.public_key().clone());
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_store(store);

    let base = WasmPluginManifest::new("least-priv")
        .with_inject(["logger"])
        .with_allowed_events(["status.ping"])
        .with_fs_root("sandbox");
    let sig = sign_manifest_inline(&kp, &wasm_bytes, &base);
    let signed = base.with_signature(sig);

    // Original signed manifest compiles cleanly (sync & async).
    loader
        .compile_bytes_with_manifest(&signed, &wasm_bytes)
        .expect("valid inline manifest signature must succeed sync");
    loader
        .compile_file_with_manifest_async(&wasm_path, &signed)
        .await
        .expect("valid inline manifest signature must succeed async");

    // Replaying the signature with a changed name or escalated grants fails (sync & async).
    let mut renamed = signed.clone();
    renamed.name = "admin-plugin".to_owned();
    assert!(matches!(
        loader.compile_bytes_with_manifest(&renamed, &wasm_bytes),
        Err(WasmHostError::IntegrityMismatch { .. })
    ));
    assert!(matches!(
        loader
            .compile_file_with_manifest_async(&wasm_path, &renamed)
            .await,
        Err(WasmHostError::IntegrityMismatch { .. })
    ));

    let mut escalated = signed.clone();
    escalated
        .allowed_env
        .insert("AWS_SECRET_ACCESS_KEY".to_owned());
    assert!(matches!(
        loader.compile_bytes_with_manifest(&escalated, &wasm_bytes),
        Err(WasmHostError::IntegrityMismatch { .. })
    ));
    assert!(matches!(
        loader
            .compile_file_with_manifest_async(&wasm_path, &escalated)
            .await,
        Err(WasmHostError::IntegrityMismatch { .. })
    ));
    assert!(loader.verify_ledger().is_ok());
}

#[tokio::test]
async fn v0_2_0_strict_ml_dsa_65_signature_blake3_pin_and_ledger_verification() {
    use cordis_package_wasm::WasmPluginAbiVersion;

    let Some(v2_src_path) = common::compiled_e2e_guest_v2_wasm() else {
        return;
    };
    let wasm_bytes = std::fs::read(&v2_src_path).expect("read compiled v2 component");
    let digest = blake3_hash(&wasm_bytes);

    let dir = TempDir::new("v0-2-0-strict");
    let wasm_path = dir.path().join("e2e_v2.wasm");
    let sig_path = WasmSignatureEnvelope::sidecar_path_for(&wasm_path);
    std::fs::write(&wasm_path, &wasm_bytes).unwrap();

    let trusted_kp = MlDsa65Keypair::generate().unwrap();
    let untrusted_kp = MlDsa65Keypair::generate().unwrap();
    let mut store = WasmTrustStore::new();
    let trusted_key_id = store.insert(trusted_kp.public_key().clone());

    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trust_store(store);
    assert_eq!(loader.trust_policy(), WasmTrustPolicy::Strict);

    // 1. Unsigned 0.2.0 component is rejected under Strict policy.
    let err = loader.compile_file(&wasm_path).err().unwrap();
    assert!(matches!(err, WasmHostError::MissingSignature { .. }));

    // 2. Valid ML-DSA-65 detached signature + matching BLAKE3 manifest pin succeeds.
    let envelope = WasmSignatureEnvelope::sign(
        trusted_kp.secret_key(),
        &wasm_bytes,
        Some("e2e_v2".to_owned()),
    )
    .unwrap();
    std::fs::write(&sig_path, envelope.to_postcard().unwrap()).unwrap();

    let pinned_base = WasmPluginManifest::new("e2e_v2").with_expected_blake3(digest.to_hex());
    let pinned_sig = sign_manifest_inline(&trusted_kp, &wasm_bytes, &pinned_base);
    let pinned_manifest = pinned_base.with_signature(pinned_sig);
    let compiled = loader
        .compile_file_with_manifest(&wasm_path, &pinned_manifest)
        .expect("signed & BLAKE3-pinned 0.2.0 component must load");
    assert_eq!(compiled.abi_version(), WasmPluginAbiVersion::V0_2_0);
    assert_eq!(compiled.digest(), digest);
    assert_eq!(compiled.signer_key_id(), Some(trusted_key_id));

    // 3. Wrong BLAKE3 pin is rejected even with valid ML-DSA-65 signature.
    let wrong_pin = WasmPluginManifest::new("e2e_v2").with_expected_blake3("0".repeat(64));
    let pin_err = loader
        .compile_file_with_manifest(&wasm_path, &wrong_pin)
        .err()
        .unwrap();
    assert!(matches!(pin_err, WasmHostError::DigestMismatch { .. }));

    // 4. Untrusted ML-DSA-65 signer is rejected under Strict policy.
    let untrusted_env = WasmSignatureEnvelope::sign(
        untrusted_kp.secret_key(),
        &wasm_bytes,
        Some("e2e_v2".to_owned()),
    )
    .unwrap();
    std::fs::write(&sig_path, untrusted_env.to_postcard().unwrap()).unwrap();
    let untrusted_err = loader.compile_file(&wasm_path).err().unwrap();
    assert!(matches!(untrusted_err, WasmHostError::UntrustedKey { .. }));

    // 5. Tampered 0.2.0 component bytes with original valid signature -> DigestMismatch.
    std::fs::write(&sig_path, envelope.to_postcard().unwrap()).unwrap();
    let mut tampered = wasm_bytes.clone();
    tampered.push(0x00);
    std::fs::write(&wasm_path, &tampered).unwrap();
    let tamper_err = loader.compile_file(&wasm_path).err().unwrap();
    assert!(matches!(tamper_err, WasmHostError::DigestMismatch { .. }));

    // 6. Integrity ledger hash-chain remains valid across all accepts and rejections.
    assert!(loader.verify_ledger().is_ok());
    let snap = loader.ledger_snapshot();
    assert!(
        snap.len() >= 4,
        "expected >= 4 ledger entries, got {}",
        snap.len()
    );
    assert!(snap.entries().iter().any(|e| e.kind == "wasm.rejected"));
}

#[tokio::test]
async fn strict_manifest_file_compilation_verifies_sidecar_binding_missing_and_skip_if_digest() {
    let dir = TempDir::new("manifest-sidecar-strict");
    let wasm_bytes = build_plugin(77);
    let digest = blake3_hash(&wasm_bytes);
    let wasm_path = dir.path().join("plugin.wasm");
    let sig_path = WasmSignatureEnvelope::sidecar_path_for(&wasm_path);
    std::fs::write(&wasm_path, &wasm_bytes).unwrap();

    let kp = MlDsa65Keypair::generate().unwrap();
    let expected_key_id = kp.public_key().key_id();
    let loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_trusted_key(kp.public_key().clone())
        .with_module_root(dir.path());
    assert_eq!(loader.trust_policy(), WasmTrustPolicy::Strict);

    let manifest = WasmPluginManifest::new("my-plugin");

    // 1. Missing sidecar -> MissingSignature (sync & async).
    assert!(matches!(
        loader.compile_file_with_manifest(&wasm_path, &manifest),
        Err(WasmHostError::MissingSignature { .. })
    ));
    assert!(matches!(
        loader
            .compile_file_with_manifest_async(&wasm_path, &manifest)
            .await,
        Err(WasmHostError::MissingSignature { .. })
    ));

    // 2. Unbound sidecar (plugin_name = None) -> PluginNameMismatch (sync & async).
    let unbound_env = WasmSignatureEnvelope::sign(kp.secret_key(), &wasm_bytes, None).unwrap();
    std::fs::write(&sig_path, unbound_env.to_postcard().unwrap()).unwrap();
    assert!(matches!(
        loader.compile_file_with_manifest(&wasm_path, &manifest),
        Err(WasmHostError::PluginNameMismatch {
            ref expected,
            actual: None,
        }) if expected == "my-plugin"
    ));
    assert!(matches!(
        loader
            .compile_file_with_manifest_async(&wasm_path, &manifest)
            .await,
        Err(WasmHostError::PluginNameMismatch {
            ref expected,
            actual: None,
        }) if expected == "my-plugin"
    ));

    // 3. Valid bound sidecar -> succeeds sync & async and preserves signer_key_id.
    let bound_env =
        WasmSignatureEnvelope::sign(kp.secret_key(), &wasm_bytes, Some("my-plugin".to_owned()))
            .unwrap();
    std::fs::write(&sig_path, bound_env.to_postcard().unwrap()).unwrap();

    let compiled_sync = loader
        .compile_file_with_manifest(&wasm_path, &manifest)
        .expect("valid bound sidecar must compile sync");
    assert_eq!(compiled_sync.name(), "my-plugin");
    assert_eq!(compiled_sync.digest(), digest);
    assert_eq!(compiled_sync.signer_key_id(), Some(expected_key_id));

    let compiled_async = loader
        .compile_file_with_manifest_async(&wasm_path, &manifest)
        .await
        .expect("valid bound sidecar must compile async");
    assert_eq!(compiled_async.name(), "my-plugin");
    assert_eq!(compiled_async.digest(), digest);
    assert_eq!(compiled_async.signer_key_id(), Some(expected_key_id));

    // 4. Unchanged digest with valid sidecar skips recompilation (Ok(None)).
    let skipped = loader
        .compile_file_with_manifest_if_changed_async(&wasm_path, &manifest, Some(digest))
        .await
        .expect("valid unchanged sidecar must skip");
    assert!(skipped.is_none());

    // 5. skip_if_digest still rejects revoked signing key (UntrustedKey).
    let revoked_loader = WasmPluginLoader::with_defaults()
        .unwrap()
        .with_module_root(dir.path());
    assert!(matches!(
        revoked_loader
            .compile_file_with_manifest_if_changed_async(&wasm_path, &manifest, Some(digest))
            .await,
        Err(WasmHostError::UntrustedKey { .. })
    ));

    // 6. skip_if_digest still rejects tampered sidecar signature (InvalidSignature).
    let mut tampered_env = bound_env.clone();
    let mut sig_bytes = *tampered_env.signature.as_bytes();
    sig_bytes[0] ^= 0xff;
    tampered_env.signature = cordis_core::integrity::MlDsa65Signature::from_bytes(sig_bytes);
    std::fs::write(&sig_path, tampered_env.to_postcard().unwrap()).unwrap();
    assert!(matches!(
        loader
            .compile_file_with_manifest_if_changed_async(&wasm_path, &manifest, Some(digest))
            .await,
        Err(WasmHostError::InvalidSignature { .. })
    ));

    // 7. In-memory compile_bytes_with_manifest(_async) remains strict (UnsignedPluginRejected).
    assert!(matches!(
        loader.compile_bytes_with_manifest(&manifest, &wasm_bytes),
        Err(WasmHostError::UnsignedPluginRejected { .. })
    ));
    assert!(matches!(
        loader
            .compile_bytes_with_manifest_async(&manifest, wasm_bytes)
            .await,
        Err(WasmHostError::UnsignedPluginRejected { .. })
    ));

    assert!(loader.verify_ledger().is_ok());
    assert!(revoked_loader.verify_ledger().is_ok());
}
