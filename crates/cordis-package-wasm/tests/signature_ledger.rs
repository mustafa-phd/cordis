#![forbid(unsafe_code)]
#![cfg(not(target_arch = "wasm32"))]

mod common;

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use cordis_core::{Context, FiberOptions, FiberState, Inject};
use cordis_integrity::{MlDsa65Keypair, blake3_hash};
use cordis_package_wasm::{
  WasmHostError, WasmManifestSignature, WasmPluginAbiVersion, WasmPluginConfig, WasmPluginLoader, WasmPluginManifest, WasmSignatureEnvelope, WasmTrustPolicy, WasmTrustStore, encode_postcard,
  ml_dsa_65_signature_verifier, sign_manifest_ml_dsa_65_signature,
};
use serde::{Deserialize, Serialize};

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

struct TempDir(PathBuf);

impl TempDir {
  fn new(tag: &str) -> Self {
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("cordis-wasm-sig-test-{tag}-{}-{id}", std::process::id()));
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

fn sign_manifest_inline(kp: &MlDsa65Keypair, wasm_bytes: &[u8], manifest: &WasmPluginManifest) -> WasmManifestSignature {
  sign_manifest_ml_dsa_65_signature(kp.secret_key(), wasm_bytes, manifest).unwrap()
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

  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_store(store);
  assert_eq!(loader.trust_policy(), WasmTrustPolicy::Strict);

  // 1. Missing .wasm.sig -> MissingSignature + ledger rejection recorded.
  let err = loader.compile_file_async(&wasm_path).await.err().unwrap();
  assert!(matches!(err, WasmHostError::MissingSignature { .. }), "expected MissingSignature, got: {err:?}");
  assert!(loader.verify_ledger().is_ok());
  let snap = loader.ledger_snapshot();
  assert_eq!(snap.len(), 1);
  assert_eq!(snap.entries()[0].kind, "wasm.rejected");

  // 2. Unsigned in-memory bytes -> UnsignedPluginRejected.
  let err = loader.compile_bytes_async("inline-unsigned", wasm_bytes.clone()).await.err().unwrap();
  assert!(matches!(err, WasmHostError::UnsignedPluginRejected { .. }));

  // 3. Valid detached ML-DSA-65 signature -> succeeds + BLAKE3 cache hit.
  let envelope = WasmSignatureEnvelope::sign(trusted_kp.secret_key(), &wasm_bytes, Some("signed".to_owned())).unwrap();
  std::fs::write(&sig_path, envelope.to_postcard().unwrap()).unwrap();

  let compiled1 = loader.compile_file_async(&wasm_path).await.unwrap();
  assert_eq!(compiled1.digest(), blake3_hash(&wasm_bytes));
  assert_eq!(compiled1.signer_key_id(), Some(trusted_key_id));
  assert_eq!(loader.cached_component_count(), 1);

  let compiled2 = loader.compile_file_async(&wasm_path).await.unwrap();
  assert_eq!(compiled2.digest(), compiled1.digest());
  assert_eq!(compiled2.signer_key_id(), Some(trusted_key_id));
  assert_eq!(loader.cached_component_count(), 1);

  // 4. Signed with an untrusted key -> UntrustedKey.
  let untrusted_env = WasmSignatureEnvelope::sign(untrusted_kp.secret_key(), &wasm_bytes, Some("signed".to_owned())).unwrap();
  std::fs::write(&sig_path, untrusted_env.to_postcard().unwrap()).unwrap();
  let err = loader.compile_file_async(&wasm_path).await.err().unwrap();
  assert!(matches!(err, WasmHostError::UntrustedKey { .. }), "expected UntrustedKey, got: {err:?}");

  // 5. Tampered .wasm bytes with original signature -> DigestMismatch.
  std::fs::write(&sig_path, envelope.to_postcard().unwrap()).unwrap();
  let mut tampered = wasm_bytes.clone();
  tampered.push(0x00);
  std::fs::write(&wasm_path, &tampered).unwrap();
  let err = loader.compile_file_async(&wasm_path).await.err().unwrap();
  assert!(matches!(err, WasmHostError::DigestMismatch { .. }), "expected DigestMismatch, got: {err:?}");

  // 6. Corrupted .wasm.sig postcard bytes -> InvalidSignatureEnvelope.
  std::fs::write(&wasm_path, &wasm_bytes).unwrap();
  std::fs::write(&sig_path, b"not-valid-postcard-envelope").unwrap();
  let err = loader.compile_file_async(&wasm_path).await.err().unwrap();
  assert!(matches!(err, WasmHostError::InvalidSignatureEnvelope { .. }), "expected InvalidSignatureEnvelope, got: {err:?}");

  // 7. Tampered signature bytes inside valid envelope -> InvalidSignature.
  let mut bad_env = envelope.clone();
  let mut sig_bytes = *bad_env.signature.as_bytes();
  sig_bytes[0] ^= 0xff;
  bad_env.signature = cordis_integrity::MlDsa65Signature::from_bytes(sig_bytes);
  std::fs::write(&sig_path, bad_env.to_postcard().unwrap()).unwrap();
  let err = loader.compile_file_async(&wasm_path).await.err().unwrap();
  assert!(matches!(err, WasmHostError::InvalidSignature { .. }), "expected InvalidSignature, got: {err:?}");

  assert!(loader.verify_ledger().is_ok());
  assert!(loader.ledger_snapshot().len() >= 6);
}

#[tokio::test]
async fn allow_unsigned_opt_out_and_manifest_blake3_pin_and_ledger_lifecycle() {
  let wasm_v1 = build_plugin(1);
  let wasm_v2 = build_plugin(2);
  let digest_v1 = blake3_hash(&wasm_v1);

  let kp = MlDsa65Keypair::generate().unwrap();
  let mut store = WasmTrustStore::new();
  store.insert(kp.public_key().clone());

  let dev_loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);

  let pinned_manifest = WasmPluginManifest::new("pinned-plugin").with_expected_blake3(digest_v1.to_hex());
  let compiled_v1 = dev_loader.compile_bytes_with_manifest_async(&pinned_manifest, wasm_v1.clone()).await.unwrap();
  assert_eq!(compiled_v1.digest(), digest_v1);

  let err = dev_loader.compile_bytes_with_manifest_async(&pinned_manifest, wasm_v2).await.err().unwrap();
  assert!(matches!(err, WasmHostError::DigestMismatch { .. }), "expected DigestMismatch, got: {err:?}");

  let ctx = Context::new();
  let comp_v1 = dev_loader.into_component(compiled_v1, Inject::empty());
  let fiber = ctx.components().use_component_with(comp_v1, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  fiber.settle().await;
  assert_eq!(fiber.state(), FiberState::Active);

  let _ = fiber.dispose().await;
  assert!(dev_loader.verify_ledger().is_ok());
  let kinds: Vec<String> = dev_loader.ledger_snapshot().entries().iter().map(|e| e.kind.clone()).collect();
  assert!(kinds.iter().any(|k| k == "wasm.load.unsigned"));
  assert!(kinds.iter().any(|k| k == "wasm.rejected"));
  assert!(kinds.iter().any(|k| k == "wasm.unload"));

  let strict_loader = WasmPluginLoader::with_defaults().unwrap().with_trust_store(store.clone()).with_signature_verifier(ml_dsa_65_signature_verifier(Arc::new(store)));
  let env_v1 = WasmSignatureEnvelope::sign(kp.secret_key(), &wasm_v1, Some("signed-async".to_owned())).unwrap();
  let compiled_signed = strict_loader.compile_signed_bytes_async("signed-async", wasm_v1, env_v1).await.unwrap();
  assert_eq!(compiled_signed.digest(), digest_v1);
  assert!(strict_loader.verify_ledger().is_ok());
}

#[tokio::test]
async fn compile_file_with_manifest_async_validation_sidecar_and_name_fallback() {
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

  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_store(store);
  let blank_name_manifest = WasmPluginManifest::new("   ").with_expected_blake3(digest.to_hex());

  let txt_path = dir.path().join("not-wasm.txt");
  std::fs::write(&txt_path, &wasm_bytes).unwrap();
  assert!(matches!(loader.compile_file_with_manifest_async(&txt_path, &blank_name_manifest).await, Err(WasmHostError::InvalidArtifact { .. })));

  let native_path = dir.path().join("addon.node");
  std::fs::write(&native_path, b"fake-native").unwrap();
  assert!(matches!(loader.compile_file_with_manifest_async(&native_path, &blank_name_manifest).await, Err(WasmHostError::NativeAddonForbidden { .. })));

  let bad_magic_path = dir.path().join("bad-magic.wasm");
  std::fs::write(&bad_magic_path, b"not-a-wasm-header").unwrap();
  assert!(matches!(loader.compile_file_with_manifest_async(&bad_magic_path, &blank_name_manifest).await, Err(WasmHostError::InvalidArtifact { .. })));

  let wrong_digest = blake3_hash(&build_plugin(99));
  let wrong_pin_manifest = WasmPluginManifest::new("wrong-pin").with_expected_blake3(wrong_digest.to_hex());
  assert!(matches!(loader.compile_file_with_manifest_async(&wasm_path, &wrong_pin_manifest).await, Err(WasmHostError::DigestMismatch { .. })));

  let before_missing = loader.ledger_snapshot().len();
  assert!(matches!(loader.compile_file_with_manifest_async(&wasm_path, &blank_name_manifest).await, Err(WasmHostError::MissingSignature { .. })));
  assert_eq!(loader.ledger_snapshot().len(), before_missing + 1);

  std::fs::write(&sig_path, b"corrupt-postcard-bytes").unwrap();
  let before_corrupt = loader.ledger_snapshot().len();
  assert!(matches!(loader.compile_file_with_manifest_async(&wasm_path, &blank_name_manifest).await, Err(WasmHostError::InvalidSignatureEnvelope { .. })));
  assert_eq!(loader.ledger_snapshot().len(), before_corrupt + 1);

  let envelope = WasmSignatureEnvelope::sign(kp.secret_key(), &wasm_bytes, Some("stem-fallback".to_owned())).unwrap();
  std::fs::write(&sig_path, envelope.to_postcard().unwrap()).unwrap();

  let compiled_async = loader.compile_file_with_manifest_async(&wasm_path, &blank_name_manifest).await.unwrap();
  assert_eq!(compiled_async.name(), "stem-fallback");
  assert_eq!(compiled_async.digest(), digest);
  assert_eq!(compiled_async.signer_key_id(), Some(expected_key_id));

  std::fs::remove_file(&sig_path).unwrap();
  let inline_base = WasmPluginManifest::new("").with_expected_blake3(digest.to_hex());
  let inline_sig = sign_manifest_inline(&kp, &wasm_bytes, &inline_base);
  let inline_signed_manifest = inline_base.with_signature(inline_sig);

  let compiled_inline = loader.compile_file_with_manifest_async(&wasm_path, &inline_signed_manifest).await.unwrap();
  assert_eq!(compiled_inline.name(), "stem-fallback");
  assert_eq!(compiled_inline.signer_key_id(), Some(expected_key_id));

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

  let strict_loader = WasmPluginLoader::with_defaults().unwrap().with_trust_store(store);

  let unsigned_blank_manifest = WasmPluginManifest::new("  ").with_expected_blake3(digest.to_hex());
  let err = strict_loader.compile_bytes_with_manifest_async(&unsigned_blank_manifest, wasm_bytes.clone()).await.err().unwrap();
  assert!(matches!(err, WasmHostError::UnsignedPluginRejected { ref plugin_name } if plugin_name == "wasm-plugin"));

  let signed_blank_base = WasmPluginManifest::new("").with_expected_blake3(digest.to_hex());
  let signed_blank_sig = sign_manifest_inline(&kp, &wasm_bytes, &signed_blank_base);
  let signed_blank_manifest = signed_blank_base.with_signature(signed_blank_sig);
  let compiled = strict_loader.compile_bytes_with_manifest_async(&signed_blank_manifest, wasm_bytes.clone()).await.unwrap();
  assert_eq!(compiled.name(), "wasm-plugin");
  assert_eq!(compiled.digest(), digest);
  assert_eq!(compiled.signer_key_id(), Some(expected_key_id));

  let dev_loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let compiled_dev = dev_loader.compile_bytes_with_manifest_async(&unsigned_blank_manifest, wasm_bytes).await.unwrap();
  assert_eq!(compiled_dev.name(), "wasm-plugin");
  assert_eq!(compiled_dev.digest(), digest);
  assert_eq!(compiled_dev.signer_key_id(), None);
}

#[tokio::test]
async fn compile_signed_bytes_enforces_plugin_name_binding_and_records_ledger_rejection() {
  let wasm_bytes = build_plugin(30);
  let kp = MlDsa65Keypair::generate().unwrap();
  let store = WasmTrustStore::new().with_key(kp.public_key().clone());
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_store(store);

  let env_a = WasmSignatureEnvelope::sign(kp.secret_key(), &wasm_bytes, Some("plugin-a".to_owned())).unwrap();
  assert!(loader.compile_signed_bytes_async("plugin-a", wasm_bytes.clone(), env_a.clone()).await.is_ok());

  let before = loader.ledger_snapshot().len();
  let async_err = loader.compile_signed_bytes_async("plugin-b", wasm_bytes.clone(), env_a).await.err().expect("mismatched plugin name must fail");
  assert!(matches!(async_err, WasmHostError::PluginNameMismatch { ref expected, actual: Some(ref actual) } if expected == "plugin-b" && actual == "plugin-a"));
  assert!(async_err.to_string().contains("plugin-b"));
  assert!(async_err.to_string().contains("plugin-a"));

  let unnamed_env = WasmSignatureEnvelope::sign(kp.secret_key(), &wasm_bytes, None).unwrap();
  let unnamed_err = loader.compile_signed_bytes_async("plugin-a", wasm_bytes, unnamed_env).await.err().expect("missing plugin_name must fail");
  assert!(matches!(unnamed_err, WasmHostError::PluginNameMismatch { ref expected, actual: None } if expected == "plugin-a"));

  let snap = loader.ledger_snapshot();
  assert_eq!(snap.len(), before + 2);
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

  let dev_loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);

  let bytes_err = dev_loader.compile_bytes_with_manifest_async(&signed_manifest, wasm_bytes).await.err().unwrap();
  assert!(matches!(bytes_err, WasmHostError::IntegrityMismatch { ref reason, .. } if reason.contains("untrusted")));

  let file_err = dev_loader.compile_file_with_manifest_async(&wasm_path, &signed_manifest).await.err().unwrap();
  assert!(matches!(file_err, WasmHostError::IntegrityMismatch { ref reason, .. } if reason.contains("untrusted")));
  assert!(dev_loader.verify_ledger().is_ok());
}

#[tokio::test]
async fn inline_manifest_signature_rejects_cross_manifest_replay() {
  let dir = TempDir::new("cross-manifest-replay");
  let wasm_bytes = build_plugin(55);
  let wasm_path = dir.path().join("plugin.wasm");
  std::fs::write(&wasm_path, &wasm_bytes).unwrap();

  let kp = MlDsa65Keypair::generate().unwrap();
  let store = WasmTrustStore::new().with_key(kp.public_key().clone());
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_store(store);

  let base = WasmPluginManifest::new("least-priv").with_inject(["logger"]).with_allowed_events(["status.ping"]).with_fs_root("sandbox");
  let sig = sign_manifest_inline(&kp, &wasm_bytes, &base);
  let signed = base.with_signature(sig);

  loader.compile_bytes_with_manifest_async(&signed, wasm_bytes.clone()).await.expect("valid inline manifest signature must succeed");
  loader.compile_file_with_manifest_async(&wasm_path, &signed).await.expect("valid inline manifest signature must succeed from file");

  let mut renamed = signed.clone();
  renamed.name = "admin-plugin".to_owned();
  assert!(matches!(loader.compile_bytes_with_manifest_async(&renamed, wasm_bytes.clone()).await, Err(WasmHostError::IntegrityMismatch { .. })));
  assert!(matches!(loader.compile_file_with_manifest_async(&wasm_path, &renamed).await, Err(WasmHostError::IntegrityMismatch { .. })));

  let mut escalated = signed.clone();
  escalated.allowed_env.insert("AWS_SECRET_ACCESS_KEY".to_owned());
  assert!(matches!(loader.compile_bytes_with_manifest_async(&escalated, wasm_bytes).await, Err(WasmHostError::IntegrityMismatch { .. })));
  assert!(matches!(loader.compile_file_with_manifest_async(&wasm_path, &escalated).await, Err(WasmHostError::IntegrityMismatch { .. })));
  assert!(loader.verify_ledger().is_ok());
}

#[tokio::test]
async fn v1_0_0_strict_ml_dsa_65_signature_blake3_pin_and_ledger_verification() {
  let src_path = common::compiled_e2e_guest_wasm();
  let wasm_bytes = std::fs::read(&src_path).expect("read compiled e2e component");
  let digest = blake3_hash(&wasm_bytes);

  let dir = TempDir::new("v1-0-0-strict");
  let wasm_path = dir.path().join("e2e_v1.wasm");
  let sig_path = WasmSignatureEnvelope::sidecar_path_for(&wasm_path);
  std::fs::write(&wasm_path, &wasm_bytes).unwrap();

  let trusted_kp = MlDsa65Keypair::generate().unwrap();
  let untrusted_kp = MlDsa65Keypair::generate().unwrap();
  let mut store = WasmTrustStore::new();
  let trusted_key_id = store.insert(trusted_kp.public_key().clone());

  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_store(store);
  assert_eq!(loader.trust_policy(), WasmTrustPolicy::Strict);

  let err = loader.compile_file_async(&wasm_path).await.err().unwrap();
  assert!(matches!(err, WasmHostError::MissingSignature { .. }));

  let envelope = WasmSignatureEnvelope::sign(trusted_kp.secret_key(), &wasm_bytes, Some("e2e_v1".to_owned())).unwrap();
  std::fs::write(&sig_path, envelope.to_postcard().unwrap()).unwrap();

  let pinned_base = WasmPluginManifest::new("e2e_v1").with_expected_blake3(digest.to_hex());
  let pinned_sig = sign_manifest_inline(&trusted_kp, &wasm_bytes, &pinned_base);
  let pinned_manifest = pinned_base.with_signature(pinned_sig);
  let compiled = loader.compile_file_with_manifest_async(&wasm_path, &pinned_manifest).await.expect("signed & BLAKE3-pinned 1.0.0 component must load");
  assert_eq!(compiled.abi_version(), WasmPluginAbiVersion::V1_0_0);
  assert_eq!(compiled.digest(), digest);
  assert_eq!(compiled.signer_key_id(), Some(trusted_key_id));

  let wrong_pin = WasmPluginManifest::new("e2e_v1").with_expected_blake3("0".repeat(64));
  let pin_err = loader.compile_file_with_manifest_async(&wasm_path, &wrong_pin).await.err().unwrap();
  assert!(matches!(pin_err, WasmHostError::DigestMismatch { .. }));

  let untrusted_env = WasmSignatureEnvelope::sign(untrusted_kp.secret_key(), &wasm_bytes, Some("e2e_v1".to_owned())).unwrap();
  std::fs::write(&sig_path, untrusted_env.to_postcard().unwrap()).unwrap();
  let untrusted_err = loader.compile_file_async(&wasm_path).await.err().unwrap();
  assert!(matches!(untrusted_err, WasmHostError::UntrustedKey { .. }));

  std::fs::write(&sig_path, envelope.to_postcard().unwrap()).unwrap();
  let mut tampered = wasm_bytes.clone();
  tampered.push(0x00);
  std::fs::write(&wasm_path, &tampered).unwrap();
  let tamper_err = loader.compile_file_async(&wasm_path).await.err().unwrap();
  assert!(matches!(tamper_err, WasmHostError::DigestMismatch { .. }));

  assert!(loader.verify_ledger().is_ok());
  assert!(loader.ledger_snapshot().len() >= 4);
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
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trusted_key(kp.public_key().clone()).with_module_root(dir.path());
  assert_eq!(loader.trust_policy(), WasmTrustPolicy::Strict);

  let manifest = WasmPluginManifest::new("my-plugin");

  assert!(matches!(loader.compile_file_with_manifest_async(&wasm_path, &manifest).await, Err(WasmHostError::MissingSignature { .. })));

  let unbound_env = WasmSignatureEnvelope::sign(kp.secret_key(), &wasm_bytes, None).unwrap();
  std::fs::write(&sig_path, unbound_env.to_postcard().unwrap()).unwrap();
  assert!(matches!(
    loader.compile_file_with_manifest_async(&wasm_path, &manifest).await,
    Err(WasmHostError::PluginNameMismatch { ref expected, actual: None }) if expected == "my-plugin"
  ));

  let bound_env = WasmSignatureEnvelope::sign(kp.secret_key(), &wasm_bytes, Some("my-plugin".to_owned())).unwrap();
  std::fs::write(&sig_path, bound_env.to_postcard().unwrap()).unwrap();

  let compiled_async = loader.compile_file_with_manifest_async(&wasm_path, &manifest).await.expect("valid bound sidecar must compile");
  assert_eq!(compiled_async.name(), "my-plugin");
  assert_eq!(compiled_async.digest(), digest);
  assert_eq!(compiled_async.signer_key_id(), Some(expected_key_id));

  let skipped = loader.compile_file_with_manifest_if_changed_async(&wasm_path, &manifest, Some(digest)).await.expect("valid unchanged sidecar must skip");
  assert!(skipped.is_none());

  let revoked_loader = WasmPluginLoader::with_defaults().unwrap().with_module_root(dir.path());
  assert!(matches!(revoked_loader.compile_file_with_manifest_if_changed_async(&wasm_path, &manifest, Some(digest)).await, Err(WasmHostError::UntrustedKey { .. })));

  let mut tampered_env = bound_env.clone();
  let mut sig_bytes = *tampered_env.signature.as_bytes();
  sig_bytes[0] ^= 0xff;
  tampered_env.signature = cordis_integrity::MlDsa65Signature::from_bytes(sig_bytes);
  std::fs::write(&sig_path, tampered_env.to_postcard().unwrap()).unwrap();
  assert!(matches!(loader.compile_file_with_manifest_if_changed_async(&wasm_path, &manifest, Some(digest)).await, Err(WasmHostError::InvalidSignature { .. })));

  assert!(matches!(loader.compile_bytes_with_manifest_async(&manifest, wasm_bytes).await, Err(WasmHostError::UnsignedPluginRejected { .. })));
  assert!(loader.verify_ledger().is_ok());
  assert!(revoked_loader.verify_ledger().is_ok());
}

#[tokio::test]
async fn into_component_with_manifest_enforces_expected_blake3_and_records_rejection() {
  let wasm_v1 = build_plugin(81);
  let wasm_v2 = build_plugin(82);
  let digest_v1 = blake3_hash(&wasm_v1);
  let digest_v2 = blake3_hash(&wasm_v2);

  let kp = MlDsa65Keypair::generate().unwrap();
  let strict_loader = WasmPluginLoader::with_defaults().unwrap().with_trusted_key(kp.public_key().clone());
  let env_v1 = WasmSignatureEnvelope::sign(kp.secret_key(), &wasm_v1, Some("pin-test".to_owned())).unwrap();
  let compiled_v1 = strict_loader.compile_signed_bytes_async("pin-test", wasm_v1.clone(), env_v1).await.unwrap();

  let bad_pin_base = WasmPluginManifest::new("pin-test").with_expected_blake3(digest_v2.to_hex());
  let bad_pin_sig = sign_manifest_inline(&kp, &wasm_v1, &bad_pin_base);
  let bad_pin_manifest = bad_pin_base.with_signature(bad_pin_sig);

  let before = strict_loader.ledger_len();
  let err = strict_loader.into_component_with_manifest(compiled_v1.clone(), &bad_pin_manifest, None).err().expect("mismatched expected_blake3 must fail");
  assert!(matches!(err, WasmHostError::DigestMismatch { expected, actual } if expected == digest_v2 && actual == digest_v1), "expected DigestMismatch, got: {err:?}");
  let snap = strict_loader.ledger_snapshot();
  assert_eq!(snap.len(), before + 1);
  assert_eq!(snap.entries()[before].kind, "wasm.rejected");
  assert!(strict_loader.verify_ledger().is_ok());

  // AllowUnsigned also enforces expected_blake3 pinning.
  let dev_loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
  let compiled_dev = dev_loader.compile_bytes_async("pin-dev", wasm_v1).await.unwrap();
  let dev_bad_manifest = WasmPluginManifest::new("pin-dev").with_expected_blake3(digest_v2.to_hex());
  let dev_before = dev_loader.ledger_len();
  let dev_err = dev_loader.into_component_with_manifest(compiled_dev, &dev_bad_manifest, None).err().expect("mismatched expected_blake3 must fail under AllowUnsigned");
  assert!(matches!(dev_err, WasmHostError::DigestMismatch { expected, actual } if expected == digest_v2 && actual == digest_v1));
  let dev_snap = dev_loader.ledger_snapshot();
  assert_eq!(dev_snap.len(), dev_before + 1);
  assert_eq!(dev_snap.entries()[dev_before].kind, "wasm.rejected");
  assert!(dev_loader.verify_ledger().is_ok());
}

#[tokio::test]
async fn into_component_with_manifest_enforces_strict_trust_policy_and_signature_verification() {
  let wasm_bytes = build_plugin(83);
  let digest = blake3_hash(&wasm_bytes);

  let kp = MlDsa65Keypair::generate().unwrap();
  let untrusted_kp = MlDsa65Keypair::generate().unwrap();
  let strict_loader = WasmPluginLoader::with_defaults().unwrap().with_trusted_key(kp.public_key().clone());
  let dev_loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);

  let env = WasmSignatureEnvelope::sign(kp.secret_key(), &wasm_bytes, Some("trust-test".to_owned())).unwrap();
  let signed_compiled = strict_loader.compile_signed_bytes_async("trust-test", wasm_bytes.clone(), env).await.unwrap();
  let unsigned_compiled = dev_loader.compile_bytes_async("unsigned-test", wasm_bytes.clone()).await.unwrap();

  // 1. Strict rejects unsigned manifest with policy overrides even when compiled plugin is signed.
  let unsigned_override_manifest = WasmPluginManifest::new("trust-test").with_inject(["kv"]).with_allowed_events(["evt.a"]);
  let before = strict_loader.ledger_len();
  let err = strict_loader.into_component_with_manifest(signed_compiled.clone(), &unsigned_override_manifest, None).err().expect("unsigned policy overrides must be rejected under Strict");
  assert!(matches!(err, WasmHostError::UnsignedPluginRejected { ref plugin_name } if plugin_name == "trust-test"), "expected UnsignedPluginRejected, got: {err:?}");
  assert_eq!(strict_loader.ledger_len(), before + 1);
  assert_eq!(strict_loader.ledger_snapshot().entries()[before].kind, "wasm.rejected");

  // 2. Strict rejects unsigned compiled plugin even when manifest has no policy overrides.
  let plain_manifest = WasmPluginManifest::new("");
  let before = strict_loader.ledger_len();
  let err = strict_loader.into_component_with_manifest(unsigned_compiled.clone(), &plain_manifest, None).err().expect("unsigned compiled plugin must be rejected under Strict");
  assert!(matches!(err, WasmHostError::UnsignedPluginRejected { ref plugin_name } if plugin_name == "unsigned-test"), "expected UnsignedPluginRejected with compiled name fallback, got: {err:?}");
  assert_eq!(strict_loader.ledger_len(), before + 1);
  assert_eq!(strict_loader.ledger_snapshot().entries()[before].kind, "wasm.rejected");

  // 3. Unknown signature algorithm is rejected with IntegrityMismatch and recorded in ledger.
  let unknown_alg_manifest = WasmPluginManifest::new("trust-test").with_signature(WasmManifestSignature { algorithm: "ed25519".to_owned(), public_key: vec![1u8; 32], signature: vec![2u8; 64] });
  let before = strict_loader.ledger_len();
  let err = strict_loader.into_component_with_manifest(signed_compiled.clone(), &unknown_alg_manifest, None).err().expect("unknown signature algorithm must be rejected");
  assert!(matches!(err, WasmHostError::IntegrityMismatch { ref plugin_name, ref reason } if plugin_name == "trust-test" && reason.contains("ed25519")));
  assert_eq!(strict_loader.ledger_len(), before + 1);
  assert_eq!(strict_loader.ledger_snapshot().entries()[before].kind, "wasm.rejected");

  // 4. Untrusted ML-DSA-65 manifest signature is rejected with IntegrityMismatch and recorded in ledger.
  let untrusted_sig = sign_manifest_inline(&untrusted_kp, &wasm_bytes, &unsigned_override_manifest);
  let untrusted_manifest = unsigned_override_manifest.clone().with_signature(untrusted_sig);
  let before = strict_loader.ledger_len();
  let err = strict_loader.into_component_with_manifest(signed_compiled.clone(), &untrusted_manifest, None).err().expect("untrusted manifest signature must be rejected");
  assert!(matches!(err, WasmHostError::IntegrityMismatch { ref reason, .. } if reason.contains("untrusted")));
  assert_eq!(strict_loader.ledger_len(), before + 1);
  assert_eq!(strict_loader.ledger_snapshot().entries()[before].kind, "wasm.rejected");

  // 5. Strict accepts signed compiled plugin with unsigned manifest that has no policy overrides (and matching expected_blake3).
  let pinned_plain_manifest = WasmPluginManifest::new("trust-test").with_expected_blake3(digest.to_hex());
  assert!(strict_loader.into_component_with_manifest(signed_compiled.clone(), &pinned_plain_manifest, None).is_ok());

  // 6. Strict accepts validly ML-DSA-65 signed manifest with policy overrides (for both signed and unsigned compiled plugins).
  let valid_sig = sign_manifest_inline(&kp, &wasm_bytes, &unsigned_override_manifest);
  let valid_signed_manifest = unsigned_override_manifest.with_signature(valid_sig);
  assert!(strict_loader.into_component_with_manifest(signed_compiled, &valid_signed_manifest, None).is_ok());
  assert!(strict_loader.into_component_with_manifest(unsigned_compiled, &valid_signed_manifest, None).is_ok());

  assert!(strict_loader.verify_ledger().is_ok());
}
