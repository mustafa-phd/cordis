#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

mod common;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use cordis_core::integrity::{MlDsa65Keypair, blake3_hash};
use cordis_core::{Context, FiberOptions, FiberState, Inject};
use cordis_wasm_host::{
    WasmHostError, WasmPluginConfig, WasmPluginLoader, WasmPluginManifest, WasmPluginObserver,
    WasmSignatureEnvelope, WasmTrustPolicy, WasmTrustStore, encode_postcard,
    ml_dsa_65_signature_verifier,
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
    let envelope = WasmSignatureEnvelope::sign(trusted_kp.secret_key(), &wasm_bytes, None).unwrap();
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
    let untrusted_env =
        WasmSignatureEnvelope::sign(untrusted_kp.secret_key(), &wasm_bytes, None).unwrap();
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
    let env_v1 = WasmSignatureEnvelope::sign(kp.secret_key(), &wasm_v1, None).unwrap();
    let compiled_signed = strict_loader
        .compile_signed_bytes_async("signed-async", wasm_v1, env_v1)
        .await
        .unwrap();
    assert_eq!(compiled_signed.digest(), digest_v1);
    assert!(strict_loader.verify_ledger().is_ok());
}
