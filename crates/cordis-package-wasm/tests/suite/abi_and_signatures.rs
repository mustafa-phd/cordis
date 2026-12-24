#![cfg(feature = "host")]

use cordis_integrity::{ML_DSA_65_SEED_LEN, MlDsa65Keypair, MlDsa65Signature, TrustStore, blake3_hash};
use cordis_package_wasm::abi::{decode_postcard, encode_postcard};
use cordis_package_wasm::error::WasmHostError;
use cordis_package_wasm::manifest::{WasmManifestLimits, WasmPluginManifest};
use cordis_package_wasm::signature::{
  WASM_SIGNATURE_CONTEXT, WasmSignedEnvelope, decode_wasm_envelope, encode_wasm_envelope, manifest_canonical_digest, sign_wasm_artifact_deterministic, verify_wasm_envelope,
  verify_wasm_envelope_with_digest,
};
use cordis_package_wasm::wasm_policy::{FORBIDDEN_NATIVE_EXTENSIONS, find_forbidden_native_extension, is_forbidden_native_extension, is_wasm_path};

#[test]
fn decode_postcard_accepts_exact_and_unit_payloads_and_rejects_trailing_bytes() {
  let encoded = encode_postcard(&42u32).unwrap();
  assert_eq!(decode_postcard::<u32>(&encoded).unwrap(), 42);

  let mut with_trailing = encoded.clone();
  with_trailing.push(0x99);
  assert!(matches!(decode_postcard::<u32>(&with_trailing), Err(WasmHostError::Postcard(postcard::Error::DeserializeBadEncoding))), "expected trailing bytes to be rejected");

  // Empty payload decodes unit `()` cleanly with zero remaining bytes.
  let unit_bytes = encode_postcard(&()).unwrap();
  assert!(unit_bytes.is_empty());
  decode_postcard::<()>(&unit_bytes).unwrap();
  assert!(decode_postcard::<()>(&[0x01]).is_err(), "expected trailing byte after unit payload to be rejected");
}

#[test]
fn detects_all_forbidden_native_extensions() {
  assert_eq!(cordis_package_wasm::FORBIDDEN_NATIVE_EXTENSIONS, FORBIDDEN_NATIVE_EXTENSIONS);
  for ext in FORBIDDEN_NATIVE_EXTENSIONS {
    assert!(ext.starts_with('.'), "expected canonical dotted extension, got {ext}");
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
  let env = sign_wasm_artifact_deterministic(kp.secret_key(), wasm, Some("demo-plugin".to_owned()), None).unwrap();

  let wire = encode_wasm_envelope(&env).unwrap();
  let decoded = decode_wasm_envelope(&wire).unwrap();
  assert_eq!(decoded, env);

  let store = TrustStore::new().with_key(kp.public_key().clone());
  let verified = verify_wasm_envelope(&store, wasm, &decoded, Some("demo-plugin"), None).unwrap();
  assert_eq!(verified.digest, blake3_hash(wasm));
  assert_eq!(verified.signer_key_id, Some(kp.public_key().key_id()));

  // Expected plugin name mismatch fails with PluginNameMismatch
  let mismatch = verify_wasm_envelope(&store, wasm, &decoded, Some("other-plugin"), None);
  assert!(matches!(
      mismatch,
      Err(WasmHostError::PluginNameMismatch {
          ref expected,
          actual: Some(ref actual),
      }) if expected == "other-plugin" && actual == "demo-plugin"
  ));

  // Envelope without plugin_name fails when an expected name is enforced
  let unnamed_env = sign_wasm_artifact_deterministic(kp.secret_key(), wasm, None, None).unwrap();
  let missing_name = verify_wasm_envelope(&store, wasm, &unnamed_env, Some("demo-plugin"), None);
  assert!(matches!(
      missing_name,
      Err(WasmHostError::PluginNameMismatch {
          ref expected,
          actual: None,
      }) if expected == "demo-plugin"
  ));
  // Passing None allows inspection without binding check
  assert!(verify_wasm_envelope(&store, wasm, &unnamed_env, None, None).is_ok());

  // Tampered WASM bytes fail with DigestMismatch
  let err = verify_wasm_envelope(&store, b"\0asm\x01\x00\x00\x00tampered", &decoded, None, None);
  assert!(matches!(err, Err(WasmHostError::DigestMismatch { .. })));

  // Untrusted key fails with UntrustedKey
  let empty_store = TrustStore::new();
  assert!(matches!(verify_wasm_envelope(&empty_store, wasm, &decoded, Some("demo-plugin"), None), Err(WasmHostError::UntrustedKey { .. })));

  // Tampered signature fails with InvalidSignature
  let mut bad_sig_bytes = *decoded.signature.as_bytes();
  bad_sig_bytes[0] ^= 0xff;
  let bad_env = WasmSignedEnvelope { signature: MlDsa65Signature::from_bytes(bad_sig_bytes), ..decoded.clone() };
  assert!(matches!(verify_wasm_envelope(&store, wasm, &bad_env, Some("demo-plugin"), None), Err(WasmHostError::InvalidSignature { .. })));

  // Trailing bytes rejected
  let mut with_trailing = wire.clone();
  with_trailing.push(0x42);
  assert!(matches!(decode_wasm_envelope(&with_trailing), Err(WasmHostError::InvalidSignatureEnvelope { .. })));
}

#[test]
fn trust_store_postcard_roundtrip() {
  let kp1 = MlDsa65Keypair::from_seed(&[0x01u8; ML_DSA_65_SEED_LEN]);
  let kp2 = MlDsa65Keypair::from_seed(&[0x02u8; ML_DSA_65_SEED_LEN]);
  let store = TrustStore::new().with_key(kp1.public_key().clone()).with_key(kp2.public_key().clone());
  assert_eq!(store.len(), 2);

  let wire = store.to_postcard().unwrap();
  let restored = TrustStore::from_postcard(&wire).unwrap();
  assert_eq!(restored.len(), 2);
  assert!(restored.contains(&kp1.public_key().key_id()));
  assert!(restored.contains(&kp2.public_key().key_id()));

  // Single public key postcard also decodes into a 1-key store
  let single_wire = postcard::to_allocvec(kp1.public_key()).unwrap();
  let single_store = TrustStore::from_postcard(&single_wire).unwrap();
  assert_eq!(single_store.len(), 1);
  assert!(single_store.contains(&kp1.public_key().key_id()));
}

#[test]
fn verify_manifest_ml_dsa_65_signature_accepts_only_canonical_manifest_payload_with_context() {
  let kp = MlDsa65Keypair::from_seed(&[0x44u8; ML_DSA_65_SEED_LEN]);
  let wasm = b"\0asm\x01\x00\x00\x00canonical-manifest-test";
  let store = TrustStore::new().with_key(kp.public_key().clone());

  let manifest = WasmPluginManifest::new("alpha-plugin")
    .with_inject(["kv", "logger"])
    .with_allowed_events(["evt.b", "evt.a"])
    .with_allowed_outbound_hosts(["https://api.example.com"])
    .with_allowed_env(["APP_ENV"])
    .with_allowed_kv_stores(["cache"])
    .with_allowed_variables(["region"])
    .with_fs_root("data")
    .with_limits(WasmManifestLimits { max_memory_bytes: Some(4 * 1024 * 1024), initial_fuel: Some(500_000), ..WasmManifestLimits::default() });

  // Deterministic canonical manifest digest is independent of HashSet insertion order.
  let reordered_manifest = WasmPluginManifest::new("alpha-plugin")
    .with_inject(["logger", "kv"])
    .with_allowed_events(["evt.a", "evt.b"])
    .with_allowed_outbound_hosts(["https://api.example.com"])
    .with_allowed_env(["APP_ENV"])
    .with_allowed_kv_stores(["cache"])
    .with_allowed_variables(["region"])
    .with_fs_root("data")
    .with_limits(WasmManifestLimits { max_memory_bytes: Some(4 * 1024 * 1024), initial_fuel: Some(500_000), ..WasmManifestLimits::default() });
  assert_eq!(manifest_canonical_digest(&manifest), manifest_canonical_digest(&reordered_manifest));

  // Canonical unified envelope with WASM_SIGNATURE_CONTEXT -> succeeds.
  let canonical_env = sign_wasm_artifact_deterministic(kp.secret_key(), wasm, Some(manifest.name.clone()), Some(&manifest)).unwrap();
  assert!(verify_wasm_envelope(&store, wasm, &canonical_env, Some(&manifest.name), Some(&manifest)).is_ok());
  assert!(verify_wasm_envelope(&store, wasm, &canonical_env, Some(&reordered_manifest.name), Some(&reordered_manifest)).is_ok());

  // Cross-manifest replay: changing name or any capability/limit grant must fail.
  let mut renamed = manifest.clone();
  renamed.name = "beta-plugin".to_owned();
  assert!(verify_wasm_envelope(&store, wasm, &canonical_env, Some(&renamed.name), Some(&renamed)).is_err());

  let mut escalated_inject = manifest.clone();
  escalated_inject.inject.insert("http".to_owned());
  assert!(verify_wasm_envelope(&store, wasm, &canonical_env, Some(&escalated_inject.name), Some(&escalated_inject)).is_err());

  let mut escalated_events = manifest.clone();
  escalated_events.allowed_events.insert("evt.admin".to_owned());
  assert!(verify_wasm_envelope(&store, wasm, &canonical_env, Some(&escalated_events.name), Some(&escalated_events)).is_err());

  let mut escalated_hosts = manifest.clone();
  escalated_hosts.allowed_outbound_hosts.insert("https://evil.example.com".to_owned());
  assert!(verify_wasm_envelope(&store, wasm, &canonical_env, Some(&escalated_hosts.name), Some(&escalated_hosts)).is_err());

  let mut escalated_env = manifest.clone();
  escalated_env.allowed_env.insert("SECRET_KEY".to_owned());
  assert!(verify_wasm_envelope(&store, wasm, &canonical_env, Some(&escalated_env.name), Some(&escalated_env)).is_err());

  let mut escalated_kv = manifest.clone();
  escalated_kv.allowed_kv_stores.insert("secrets".to_owned());
  assert!(verify_wasm_envelope(&store, wasm, &canonical_env, Some(&escalated_kv.name), Some(&escalated_kv)).is_err());

  let mut escalated_vars = manifest.clone();
  escalated_vars.allowed_variables.insert("token".to_owned());
  assert!(verify_wasm_envelope(&store, wasm, &canonical_env, Some(&escalated_vars.name), Some(&escalated_vars)).is_err());

  let mut changed_fs_root = manifest.clone();
  changed_fs_root.fs_root = Some("other".to_owned());
  assert!(verify_wasm_envelope(&store, wasm, &canonical_env, Some(&changed_fs_root.name), Some(&changed_fs_root)).is_err());

  let mut changed_limits = manifest.clone();
  changed_limits.limits = Some(WasmManifestLimits { max_memory_bytes: Some(8 * 1024 * 1024), initial_fuel: Some(500_000), ..WasmManifestLimits::default() });
  assert!(verify_wasm_envelope(&store, wasm, &canonical_env, Some(&changed_limits.name), Some(&changed_limits)).is_err());

  // Wrong domain context fails verification.
  let wrong_ctx_env = cordis_integrity::SignedEnvelope::sign_deterministic(
    kp.secret_key(),
    canonical_env.version,
    canonical_env.body.clone(),
    |version, key_id, body| blake3_hash(&encode_postcard(&(version, key_id, body)).unwrap()),
    b"",
  )
  .unwrap();
  assert!(verify_wasm_envelope(&store, wasm, &wrong_ctx_env, Some(&manifest.name), Some(&manifest)).is_err());

  // Empty trust store rejects even a valid canonical signature.
  let empty_store = TrustStore::new();
  assert!(matches!(verify_wasm_envelope(&empty_store, wasm, &canonical_env, Some(&manifest.name), Some(&manifest)), Err(WasmHostError::UntrustedKey { .. })));
  assert!(!WASM_SIGNATURE_CONTEXT.is_empty());
}

#[cfg(not(target_arch = "wasm32"))]
use crate::common::TempDir;

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn load_from_path_directory_loads_only_typed_trust_extensions_and_preserves_single_file() {
  let temp = TempDir::new("trust-dir-ext-test");
  let dir = temp.path();

  let kp1 = MlDsa65Keypair::from_seed(&[0x11u8; ML_DSA_65_SEED_LEN]);
  let kp2 = MlDsa65Keypair::from_seed(&[0x22u8; ML_DSA_65_SEED_LEN]);
  let kp3 = MlDsa65Keypair::from_seed(&[0x33u8; ML_DSA_65_SEED_LEN]);

  // Valid trust files: .pk (postcard single key), .pub (raw 1,952-byte key), .trust.postcard (bundle).
  std::fs::write(dir.join("publisher.pk"), postcard::to_allocvec(kp1.public_key()).unwrap()).unwrap();
  std::fs::write(dir.join("raw.pub"), kp2.public_key().to_bytes()).unwrap();
  let bundle = TrustStore::new().with_key(kp3.public_key().clone()).to_postcard().unwrap();
  std::fs::write(dir.join("release.trust.postcard"), &bundle).unwrap();

  // Non-trust files in the same directory MUST be ignored without failing directory load.
  std::fs::write(dir.join("secret.key"), b"not-a-public-key").unwrap();
  std::fs::write(dir.join("plugin.wasm.postcard"), b"manifest-bytes").unwrap();
  std::fs::write(dir.join("plugin.manifest.postcard"), b"manifest-bytes").unwrap();
  std::fs::write(dir.join("cordis.ledger.postcard"), b"ledger-bytes").unwrap();
  std::fs::write(dir.join("misc.postcard"), b"other-postcard-bytes").unwrap();

  let loaded = TrustStore::load_from_path(dir).unwrap();
  assert_eq!(loaded.len(), 3);
  assert!(loaded.contains(&kp1.public_key().key_id()));
  assert!(loaded.contains(&kp2.public_key().key_id()));
  assert!(loaded.contains(&kp3.public_key().key_id()));

  // Single-file loading still accepts any filename for raw 1,952-byte keys, postcard keys, and bundles.
  let raw_custom = dir.join("custom.key");
  std::fs::write(&raw_custom, kp2.public_key().to_bytes()).unwrap();
  let single_raw = TrustStore::load_from_path(&raw_custom).unwrap();
  assert_eq!(single_raw.len(), 1);
  assert!(single_raw.contains(&kp2.public_key().key_id()));

  let single_bundle = TrustStore::load_from_path(&dir.join("release.trust.postcard")).unwrap();
  assert_eq!(single_bundle.len(), 1);
  assert!(single_bundle.contains(&kp3.public_key().key_id()));
}

#[test]
fn verify_manifest_ml_dsa_65_signature_with_digest_returns_signer_key_id_and_rejects_tamper() {
  let kp = MlDsa65Keypair::from_seed(&[0x55u8; ML_DSA_65_SEED_LEN]);
  let wasm = b"\0asm\x0d\x00\x01\x00single-pass-digest-payload";
  let digest = blake3_hash(wasm);
  let manifest = WasmPluginManifest::new("single-pass-plugin").with_inject(["logger"]).with_allowed_events(["ping"]);
  let env = sign_wasm_artifact_deterministic(kp.secret_key(), wasm, Some(manifest.name.clone()), Some(&manifest)).unwrap();

  let store = TrustStore::new().with_key(kp.public_key().clone());
  let expected_key_id = kp.public_key().key_id();

  let verified = verify_wasm_envelope_with_digest(&store, digest, &env, Some(&manifest.name), Some(&manifest)).unwrap();
  assert_eq!(verified.signer_key_id, Some(expected_key_id));

  // Backwards-compatible wrapper agrees.
  verify_wasm_envelope(&store, wasm, &env, Some(&manifest.name), Some(&manifest)).unwrap();

  // Tampered precomputed digest fails verification.
  let tampered_digest = blake3_hash(b"\0asm\x0d\x00\x01\x00tampered-payload");
  assert!(matches!(verify_wasm_envelope_with_digest(&store, tampered_digest, &env, Some(&manifest.name), Some(&manifest)), Err(WasmHostError::DigestMismatch { .. })));

  // Untrusted key fails O(1) trust store check.
  let empty_store = TrustStore::new();
  assert!(matches!(verify_wasm_envelope_with_digest(&empty_store, digest, &env, Some(&manifest.name), Some(&manifest)), Err(WasmHostError::UntrustedKey { .. })));
}

#[test]
fn manifest_signature_v2_binds_config_schema_rejects_strip_and_supports_v1_fallback() {
  use cordis_package_wasm::manifest::{WasmConfigFieldType, WasmConfigSchema};

  let kp = MlDsa65Keypair::from_seed(&[0x66u8; ML_DSA_65_SEED_LEN]);
  let wasm = b"\0asm\x0d\x00\x01\x00config-schema-signing-v2";
  let store = TrustStore::new().with_key(kp.public_key().clone());

  let schema_a = WasmConfigSchema::new().with_strict(true).with_field("zeta", WasmConfigFieldType::Int, false).with_field("alpha", WasmConfigFieldType::String, true);
  let schema_b = WasmConfigSchema::new().with_strict(true).with_field("alpha", WasmConfigFieldType::String, true).with_field("zeta", WasmConfigFieldType::Int, false);

  let manifest_a = WasmPluginManifest::new("schema-signed").with_allowed_events(["evt.a"]).with_config_schema(schema_a);
  let manifest_b = WasmPluginManifest::new("schema-signed").with_allowed_events(["evt.a"]).with_config_schema(schema_b);

  // 1. Canonical key-order independence.
  assert_eq!(manifest_canonical_digest(&manifest_a), manifest_canonical_digest(&manifest_b));

  let sig = sign_wasm_artifact_deterministic(kp.secret_key(), wasm, Some(manifest_a.name.clone()), Some(&manifest_a)).unwrap();
  verify_wasm_envelope(&store, wasm, &sig, Some(&manifest_a.name), Some(&manifest_a)).unwrap();
  verify_wasm_envelope(&store, wasm, &sig, Some(&manifest_b.name), Some(&manifest_b)).unwrap();

  // 2. Tampering any config_schema field (strict, type, required, extra field) fails.
  let mut tampered_strict = manifest_a.clone();
  tampered_strict.config_schema.as_mut().unwrap().strict = false;
  assert!(verify_wasm_envelope(&store, wasm, &sig, Some(&tampered_strict.name), Some(&tampered_strict)).is_err());

  let mut tampered_type = manifest_a.clone();
  tampered_type.config_schema.as_mut().unwrap().fields.get_mut("alpha").unwrap().field_type = WasmConfigFieldType::Any;
  assert!(verify_wasm_envelope(&store, wasm, &sig, Some(&tampered_type.name), Some(&tampered_type)).is_err());

  let mut tampered_required = manifest_a.clone();
  tampered_required.config_schema.as_mut().unwrap().fields.get_mut("alpha").unwrap().required = false;
  assert!(verify_wasm_envelope(&store, wasm, &sig, Some(&tampered_required.name), Some(&tampered_required)).is_err());

  let mut tampered_extra = manifest_a.clone();
  tampered_extra.config_schema.as_mut().unwrap().fields.insert("injected".to_owned(), cordis_package_wasm::WasmConfigFieldSchema::optional(WasmConfigFieldType::Any));
  assert!(verify_wasm_envelope(&store, wasm, &sig, Some(&tampered_extra.name), Some(&tampered_extra)).is_err());

  // 2b. Tampering `secret` or `default` on config_schema fields invalidates verification,
  //     and reordered object keys / normalized floats in `default` produce identical digests.
  let mut tampered_secret = manifest_a.clone();
  tampered_secret.config_schema.as_mut().unwrap().fields.get_mut("alpha").unwrap().secret = true;
  assert!(verify_wasm_envelope(&store, wasm, &sig, Some(&tampered_secret.name), Some(&tampered_secret)).is_err(), "flipping secret on a signed config_schema field must fail verification");

  let mut tampered_injected_default = manifest_a.clone();
  tampered_injected_default.config_schema.as_mut().unwrap().fields.get_mut("alpha").unwrap().default = Some(cordis_spec::ConfigValue::String("bypass".to_owned()));
  assert!(
    verify_wasm_envelope(&store, wasm, &sig, Some(&tampered_injected_default.name), Some(&tampered_injected_default)).is_err(),
    "injecting a default onto a required signed config_schema field must fail verification"
  );

  let obj_default_1 = cordis_spec::ConfigValue::object(vec![
    ("b".to_owned(), cordis_spec::ConfigValue::Float(-0.0)),
    ("a".to_owned(), cordis_spec::ConfigValue::Array(vec![cordis_spec::ConfigValue::Int(1), cordis_spec::ConfigValue::Bool(true)])),
  ]);
  let obj_default_2 = cordis_spec::ConfigValue::object(vec![
    ("a".to_owned(), cordis_spec::ConfigValue::Array(vec![cordis_spec::ConfigValue::Int(1), cordis_spec::ConfigValue::Bool(true)])),
    ("b".to_owned(), cordis_spec::ConfigValue::Float(0.0)),
  ]);
  let mut schema_nested_1 = WasmConfigSchema::new();
  schema_nested_1.fields.insert("nested".to_owned(), cordis_package_wasm::WasmConfigFieldSchema::required(WasmConfigFieldType::Object).with_secret(true).with_default(obj_default_1));
  let mut schema_nested_2 = WasmConfigSchema::new();
  schema_nested_2.fields.insert("nested".to_owned(), cordis_package_wasm::WasmConfigFieldSchema::required(WasmConfigFieldType::Object).with_secret(true).with_default(obj_default_2));
  let manifest_nested_1 = WasmPluginManifest::new("nested-default").with_config_schema(schema_nested_1);
  let manifest_nested_2 = WasmPluginManifest::new("nested-default").with_config_schema(schema_nested_2);
  assert_eq!(manifest_canonical_digest(&manifest_nested_1), manifest_canonical_digest(&manifest_nested_2), "reordered object keys and -0.0/0.0 defaults must hash identically");
  let nested_sig = sign_wasm_artifact_deterministic(kp.secret_key(), wasm, Some(manifest_nested_1.name.clone()), Some(&manifest_nested_1)).unwrap();
  verify_wasm_envelope(&store, wasm, &nested_sig, Some(&manifest_nested_2.name), Some(&manifest_nested_2)).expect("reordered object keys in default must verify");

  let mut tampered_nested = manifest_nested_1.clone();
  tampered_nested.config_schema.as_mut().unwrap().fields.get_mut("nested").unwrap().default = Some(cordis_spec::ConfigValue::object(vec![
    ("b".to_owned(), cordis_spec::ConfigValue::Float(0.0)),
    ("a".to_owned(), cordis_spec::ConfigValue::Array(vec![cordis_spec::ConfigValue::Int(2), cordis_spec::ConfigValue::Bool(true)])),
  ]));
  assert!(verify_wasm_envelope(&store, wasm, &nested_sig, Some(&tampered_nested.name), Some(&tampered_nested)).is_err(), "mutating nested default value must fail verification");

  // 3. Stripping config_schema from a signed manifest fails verification.
  let mut stripped = manifest_a.clone();
  stripped.config_schema = None;
  assert!(verify_wasm_envelope(&store, wasm, &sig, Some(&stripped.name), Some(&stripped)).is_err(), "stripping config_schema from a signed manifest must fail verification");
}

#[cfg(not(target_arch = "wasm32"))]
mod host_abi_and_ledger {
  use crate::common::{self, TempDir};
  use cordis_core::{Context, FiberOptions, FiberState, Inject};
  use cordis_integrity::{MlDsa65Keypair, TrustStore, blake3_hash};
  use cordis_package_wasm::{
    WasmHostError, WasmPluginAbiVersion, WasmPluginConfig, WasmPluginLoader, WasmPluginManifest, WasmSignedEnvelope, WasmTrustPolicy, encode_wasm_envelope, sign_wasm_artifact,
  };
  use std::sync::Arc;

  fn v1_byte_bus_component_wat(host_import: &str) -> String {
    let lifts = common::GUEST_LIFTS_AND_EXPORT_WAT;
    format!(
      r#"
(component
  (import "{host_import}" (instance $host
    (export "emit" (func (param "topic" string) (param "payload" (list u8)) (result (result u32 (error string)))))
    (export "subscribe" (func (param "topic" string) (result (result (error string)))))
  ))

  (core module $mem_mod
    (memory (export "memory") 1)
    (global $bump (mut i32) (i32.const 4096))
    (func (export "realloc") (param $old_ptr i32) (param $old_size i32) (param $align i32) (param $new_size i32) (result i32)
      (local $ptr i32) (local $mask i32)
      (local.set $mask (i32.sub (local.get $align) (i32.const 1)))
      (local.set $ptr (i32.and (i32.add (global.get $bump) (local.get $mask)) (i32.xor (local.get $mask) (i32.const -1))))
      (global.set $bump (i32.add (local.get $ptr) (local.get $new_size)))
      (local.get $ptr)
    )
  )
  (core instance $mem_inst (instantiate $mem_mod))
  (alias core export $mem_inst "memory" (core memory $memory))
  (alias core export $mem_inst "realloc" (core func $realloc))

  (core module $impl_mod
    (import "env" "memory" (memory 1))
    (func (export "apply") (param i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-event") (param i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
    (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
    (func (export "dispose"))
  )

  (core instance $impl_inst (instantiate $impl_mod
    (with "env" (instance (export "memory" (memory $memory))))
  ))

  {lifts}
)
"#
    )
  }

  /// Legacy `cordis:plugin/lifecycle@0.2.0` component WAT that must be rejected.
  fn legacy_lifecycle_component_wat(version: &str) -> String {
    format!(
      r#"
(component
  (core module $impl_mod
    (memory (export "memory") 1)
    (func (export "realloc") (param i32 i32 i32 i32) (result i32) (i32.const 4096))
    (func (export "init") (param i32 i32) (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.store (i32.const 260) (i32.const 0))
      (i32.store (i32.const 264) (i32.const 0))
      (i32.const 256)
    )
    (func (export "dispose") (result i32)
      (i32.store (i32.const 256) (i32.const 0))
      (i32.const 256)
    )
  )
  (core instance $impl_inst (instantiate $impl_mod))
  (alias core export $impl_inst "memory" (core memory $memory))
  (alias core export $impl_inst "realloc" (core func $realloc))
  (func $lifted_init (param "config" (list u8)) (result (result (list u8) (error string)))
    (canon lift (core func $impl_inst "init") (memory $memory) (realloc $realloc))
  )
  (func $lifted_dispose (result (result (error string)))
    (canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc))
  )
  (instance $lifecycle_inst
    (export "init" (func $lifted_init))
    (export "dispose" (func $lifted_dispose))
  )
  (export "cordis:plugin/lifecycle@{version}" (instance $lifecycle_inst))
)
"#
    )
  }

  #[tokio::test]
  async fn loader_accepts_v1_byte_bus_and_rejects_legacy_or_mismatched_abis() {
    let loader = WasmPluginLoader::with_defaults().expect("loader").with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    // 1. Legacy 0.1.0 and 0.2.0 components MUST be rejected.
    for version in ["0.1.0", "0.2.0"] {
      let legacy = wat::parse_str(legacy_lifecycle_component_wat(version)).expect("legacy WAT");
      let err = loader
        .compile(cordis_package_wasm::WasmSource::Bytes { name: format!("legacy-{version}"), bytes: (legacy) }, cordis_package_wasm::CompileOptions::default())
        .await
        .map(|o| o.unwrap())
        .err()
        .expect("legacy component must be rejected");
      assert!(err.to_string().contains("cordis:plugin/guest@1.0.0"), "expected guest@1.0.0 requirement error for {version}, got: {err}");
    }

    // 2. Valid 1.0.0 component (imports cordis:plugin/host@1.0.0) compiles cleanly.
    let valid = wat::parse_str(v1_byte_bus_component_wat("cordis:plugin/host@1.0.0")).expect("valid 1.0.0 WAT");
    let compiled = loader
      .compile(cordis_package_wasm::WasmSource::Bytes { name: ("valid-v1").into(), bytes: (valid) }, cordis_package_wasm::CompileOptions::default())
      .await
      .map(|o| o.unwrap())
      .expect("valid 1.0.0 component must compile");
    assert_eq!(compiled.abi_version(), WasmPluginAbiVersion::V1_0_0);

    // 3. Mismatched 1.0.0 component importing legacy cordis:plugin/events@0.2.0 MUST be rejected.
    let mismatched = wat::parse_str(v1_byte_bus_component_wat("cordis:plugin/events@0.2.0")).expect("mismatched WAT");
    let err = loader
      .compile(cordis_package_wasm::WasmSource::Bytes { name: ("mismatched-v1").into(), bytes: (mismatched) }, cordis_package_wasm::CompileOptions::default())
      .await
      .map(|o| o.unwrap())
      .err()
      .expect("component importing unknown host interface must fail pre-instantiation");
    let msg = err.to_string();
    assert!(msg.contains("cordis:plugin/events@0.2.0") || msg.contains("import") || msg.contains("ABI"), "expected clear import/ABI error, got: {msg}");
  }

  use crate::common::build_plugin;

  fn sign_manifest_inline(kp: &MlDsa65Keypair, wasm_bytes: &[u8], manifest: &WasmPluginManifest) -> WasmSignedEnvelope {
    sign_wasm_artifact(kp.secret_key(), wasm_bytes, Some(manifest.name.clone()), Some(manifest)).unwrap()
  }

  #[tokio::test]
  async fn strict_policy_accepts_valid_signed_wasm_and_rejects_unsigned_tampered_and_untrusted() {
    let dir = TempDir::new("strict");
    let wasm_bytes = build_plugin(1);
    let wasm_path = dir.path().join("signed.wasm");
    let sig_path = cordis_package_wasm::wasm_signature_sidecar_path(&wasm_path);
    std::fs::write(&wasm_path, &wasm_bytes).unwrap();

    let trusted_kp = MlDsa65Keypair::generate().unwrap();
    let untrusted_kp = MlDsa65Keypair::generate().unwrap();
    let mut store = TrustStore::new();
    let trusted_key_id = store.insert(trusted_kp.public_key().clone()).unwrap();

    let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_store(store);
    assert_eq!(loader.trust_policy(), WasmTrustPolicy::Strict);

    // 1. Missing .wasm.sig -> MissingSignature + ledger rejection recorded.
    let err = loader.compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).err().unwrap();
    assert!(matches!(err, WasmHostError::MissingSignature { .. }), "expected MissingSignature, got: {err:?}");
    assert!(loader.verify_ledger().is_ok());
    let snap = loader.ledger_snapshot();
    assert_eq!(snap.len(), 1);
    assert_eq!(snap.iter().next().unwrap().kind, "wasm.rejected");

    // 2. Unsigned in-memory bytes -> UnsignedPluginRejected.
    let err = loader
      .compile(cordis_package_wasm::WasmSource::Bytes { name: ("inline-unsigned").into(), bytes: (wasm_bytes.clone()) }, cordis_package_wasm::CompileOptions::default())
      .await
      .map(|o| o.unwrap())
      .err()
      .unwrap();
    assert!(matches!(err, WasmHostError::UnsignedPluginRejected { .. }));

    // 3. Valid detached ML-DSA-65 signature -> succeeds + BLAKE3 cache hit.
    let envelope = sign_wasm_artifact(trusted_kp.secret_key(), &wasm_bytes, Some("signed".to_owned()), None).unwrap();
    std::fs::write(&sig_path, encode_wasm_envelope(&envelope).unwrap()).unwrap();

    let compiled1 = loader.compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
    assert_eq!(compiled1.digest(), blake3_hash(&wasm_bytes));
    assert_eq!(compiled1.signer_key_id(), Some(trusted_key_id));
    assert_eq!(loader.cached_component_count(), 1);

    let compiled2 = loader.compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
    assert_eq!(compiled2.digest(), compiled1.digest());
    assert_eq!(compiled2.signer_key_id(), Some(trusted_key_id));
    assert_eq!(loader.cached_component_count(), 1);

    // 4. Signed with an untrusted key -> UntrustedKey.
    let untrusted_env = sign_wasm_artifact(untrusted_kp.secret_key(), &wasm_bytes, Some("signed".to_owned()), None).unwrap();
    std::fs::write(&sig_path, encode_wasm_envelope(&untrusted_env).unwrap()).unwrap();
    let err = loader.compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).err().unwrap();
    assert!(matches!(err, WasmHostError::UntrustedKey { .. }), "expected UntrustedKey, got: {err:?}");

    // 5. Tampered .wasm bytes with original signature -> DigestMismatch.
    std::fs::write(&sig_path, encode_wasm_envelope(&envelope).unwrap()).unwrap();
    let mut tampered = wasm_bytes.clone();
    tampered.push(0x00);
    std::fs::write(&wasm_path, &tampered).unwrap();
    let err = loader.compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).err().unwrap();
    assert!(matches!(err, WasmHostError::DigestMismatch { .. }), "expected DigestMismatch, got: {err:?}");

    // 6. Corrupted .wasm.sig postcard bytes -> InvalidSignatureEnvelope.
    std::fs::write(&wasm_path, &wasm_bytes).unwrap();
    std::fs::write(&sig_path, b"not-valid-postcard-envelope").unwrap();
    let err = loader.compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).err().unwrap();
    assert!(matches!(err, WasmHostError::InvalidSignatureEnvelope { .. }), "expected InvalidSignatureEnvelope, got: {err:?}");

    // 7. Tampered signature bytes inside valid envelope -> InvalidSignature.
    let mut bad_env = envelope.clone();
    let mut sig_bytes = *bad_env.signature.as_bytes();
    sig_bytes[0] ^= 0xff;
    bad_env.signature = cordis_integrity::MlDsa65Signature::from_bytes(sig_bytes);
    std::fs::write(&sig_path, encode_wasm_envelope(&bad_env).unwrap()).unwrap();
    let err = loader.compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).err().unwrap();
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
    let mut store = TrustStore::new();
    store.insert(kp.public_key().clone()).unwrap();

    let dev_loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);

    let pinned_manifest = WasmPluginManifest::new("pinned-plugin").with_expected_blake3(digest_v1.to_hex());
    let compiled_v1 = dev_loader
      .compile(
        cordis_package_wasm::WasmSource::Bytes { name: pinned_manifest.name.clone(), bytes: (wasm_v1.clone()) },
        cordis_package_wasm::CompileOptions { manifest: Some(pinned_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
      )
      .await
      .map(|o| o.unwrap())
      .unwrap();
    assert_eq!(compiled_v1.digest(), digest_v1);

    let err = dev_loader
      .compile(
        cordis_package_wasm::WasmSource::Bytes { name: pinned_manifest.name.clone(), bytes: (wasm_v2) },
        cordis_package_wasm::CompileOptions { manifest: Some(pinned_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
      )
      .await
      .map(|o| o.unwrap())
      .err()
      .unwrap();
    assert!(matches!(err, WasmHostError::DigestMismatch { .. }), "expected DigestMismatch, got: {err:?}");

    let ctx = Context::new();
    let comp_v1 = dev_loader.into_component(compiled_v1, cordis_package_wasm::ComponentOptions { inject: Inject::empty(), ..cordis_package_wasm::ComponentOptions::default() }).unwrap();
    let fiber = ctx.components().use_component_with(comp_v1, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
    fiber.settle().await;
    assert_eq!(fiber.state(), FiberState::Active);

    let _ = fiber.dispose().await;
    assert!(dev_loader.verify_ledger().is_ok());
    let kinds: Vec<String> = dev_loader.ledger_snapshot().iter().map(|e| e.kind.clone()).collect();
    assert!(kinds.iter().any(|k| k == "wasm.load.unsigned"));
    assert!(kinds.iter().any(|k| k == "wasm.rejected"));
    assert!(kinds.iter().any(|k| k == "wasm.unload"));

    let strict_loader = WasmPluginLoader::with_defaults().unwrap().with_trust_store(store);
    let env_v1 = sign_wasm_artifact(kp.secret_key(), &wasm_v1, Some("signed-async".to_owned()), None).unwrap();
    let compiled_signed = strict_loader
      .compile(
        cordis_package_wasm::WasmSource::Bytes { name: ("signed-async").into(), bytes: (wasm_v1) },
        cordis_package_wasm::CompileOptions { envelope: Some((env_v1).clone()), ..cordis_package_wasm::CompileOptions::default() },
      )
      .await
      .map(|o| o.unwrap())
      .unwrap();
    assert_eq!(compiled_signed.digest(), digest_v1);
    assert!(strict_loader.verify_ledger().is_ok());
  }

  #[tokio::test]
  async fn compile_file_with_manifest_async_validation_sidecar_and_name_fallback() {
    let dir = TempDir::new("manifest-file");
    let wasm_bytes = build_plugin(10);
    let digest = blake3_hash(&wasm_bytes);
    let wasm_path = dir.path().join("stem-fallback.wasm");
    let sig_path = cordis_package_wasm::wasm_signature_sidecar_path(&wasm_path);
    std::fs::write(&wasm_path, &wasm_bytes).unwrap();

    let kp = MlDsa65Keypair::generate().unwrap();
    let expected_key_id = kp.public_key().key_id();
    let mut store = TrustStore::new();
    store.insert(kp.public_key().clone()).unwrap();

    let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_store(store);
    let blank_name_manifest = WasmPluginManifest::new("   ").with_expected_blake3(digest.to_hex());

    let txt_path = dir.path().join("not-wasm.txt");
    std::fs::write(&txt_path, &wasm_bytes).unwrap();
    assert!(matches!(
      loader
        .compile(
          cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&txt_path)),
          cordis_package_wasm::CompileOptions { manifest: Some(blank_name_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() }
        )
        .await
        .map(|o| o.unwrap()),
      Err(WasmHostError::InvalidArtifact { .. })
    ));

    let native_path = dir.path().join("addon.node");
    std::fs::write(&native_path, b"fake-native").unwrap();
    assert!(matches!(
      loader
        .compile(
          cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&native_path)),
          cordis_package_wasm::CompileOptions { manifest: Some(blank_name_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() }
        )
        .await
        .map(|o| o.unwrap()),
      Err(WasmHostError::NativeAddonForbidden { .. })
    ));

    let bad_magic_path = dir.path().join("bad-magic.wasm");
    std::fs::write(&bad_magic_path, b"not-a-wasm-header").unwrap();
    assert!(matches!(
      loader
        .compile(
          cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&bad_magic_path)),
          cordis_package_wasm::CompileOptions { manifest: Some(blank_name_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() }
        )
        .await
        .map(|o| o.unwrap()),
      Err(WasmHostError::InvalidArtifact { .. })
    ));

    let wrong_digest = blake3_hash(&build_plugin(99));
    let wrong_pin_manifest = WasmPluginManifest::new("wrong-pin").with_expected_blake3(wrong_digest.to_hex());
    assert!(matches!(
      loader
        .compile(
          cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)),
          cordis_package_wasm::CompileOptions { manifest: Some(wrong_pin_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() }
        )
        .await
        .map(|o| o.unwrap()),
      Err(WasmHostError::DigestMismatch { .. })
    ));

    let before_missing = loader.ledger_snapshot().len();
    assert!(matches!(
      loader
        .compile(
          cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)),
          cordis_package_wasm::CompileOptions { manifest: Some(blank_name_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() }
        )
        .await
        .map(|o| o.unwrap()),
      Err(WasmHostError::MissingSignature { .. })
    ));
    assert_eq!(loader.ledger_snapshot().len(), before_missing + 1);

    std::fs::write(&sig_path, b"corrupt-postcard-bytes").unwrap();
    let before_corrupt = loader.ledger_snapshot().len();
    assert!(matches!(
      loader
        .compile(
          cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)),
          cordis_package_wasm::CompileOptions { manifest: Some(blank_name_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() }
        )
        .await
        .map(|o| o.unwrap()),
      Err(WasmHostError::InvalidSignatureEnvelope { .. })
    ));
    assert_eq!(loader.ledger_snapshot().len(), before_corrupt + 1);

    let envelope = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("stem-fallback".to_owned()), None).unwrap();
    std::fs::write(&sig_path, encode_wasm_envelope(&envelope).unwrap()).unwrap();

    let compiled_async = loader
      .compile(
        cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)),
        cordis_package_wasm::CompileOptions { manifest: Some(blank_name_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
      )
      .await
      .map(|o| o.unwrap())
      .unwrap();
    assert_eq!(compiled_async.name(), "stem-fallback");
    assert_eq!(compiled_async.digest(), digest);
    assert_eq!(compiled_async.signer_key_id(), Some(expected_key_id));

    std::fs::remove_file(&sig_path).unwrap();
    let inline_base = WasmPluginManifest::new("").with_expected_blake3(digest.to_hex());
    let inline_sig = sign_manifest_inline(&kp, &wasm_bytes, &inline_base);
    let inline_signed_manifest = inline_base.with_signature(inline_sig);

    let compiled_inline = loader
      .compile(
        cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)),
        cordis_package_wasm::CompileOptions { manifest: Some(inline_signed_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
      )
      .await
      .map(|o| o.unwrap())
      .unwrap();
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
    let mut store = TrustStore::new();
    store.insert(kp.public_key().clone()).unwrap();

    let strict_loader = WasmPluginLoader::with_defaults().unwrap().with_trust_store(store);

    let unsigned_blank_manifest = WasmPluginManifest::new("  ").with_expected_blake3(digest.to_hex());
    let err = strict_loader
      .compile(
        cordis_package_wasm::WasmSource::Bytes { name: unsigned_blank_manifest.name.clone(), bytes: (wasm_bytes.clone()) },
        cordis_package_wasm::CompileOptions { manifest: Some(unsigned_blank_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
      )
      .await
      .map(|o| o.unwrap())
      .err()
      .unwrap();
    assert!(matches!(err, WasmHostError::UnsignedPluginRejected { ref plugin_name } if plugin_name == "wasm-plugin"));

    let signed_blank_base = WasmPluginManifest::new("").with_expected_blake3(digest.to_hex());
    let signed_blank_sig = sign_manifest_inline(&kp, &wasm_bytes, &signed_blank_base);
    let signed_blank_manifest = signed_blank_base.with_signature(signed_blank_sig);
    let compiled = strict_loader
      .compile(
        cordis_package_wasm::WasmSource::Bytes { name: signed_blank_manifest.name.clone(), bytes: (wasm_bytes.clone()) },
        cordis_package_wasm::CompileOptions { manifest: Some(signed_blank_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
      )
      .await
      .map(|o| o.unwrap())
      .unwrap();
    assert_eq!(compiled.name(), "wasm-plugin");
    assert_eq!(compiled.digest(), digest);
    assert_eq!(compiled.signer_key_id(), Some(expected_key_id));

    let dev_loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let compiled_dev = dev_loader
      .compile(
        cordis_package_wasm::WasmSource::Bytes { name: unsigned_blank_manifest.name.clone(), bytes: (wasm_bytes) },
        cordis_package_wasm::CompileOptions { manifest: Some(unsigned_blank_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
      )
      .await
      .map(|o| o.unwrap())
      .unwrap();
    assert_eq!(compiled_dev.name(), "wasm-plugin");
    assert_eq!(compiled_dev.digest(), digest);
    assert_eq!(compiled_dev.signer_key_id(), None);
  }

  #[tokio::test]
  async fn compile_signed_bytes_enforces_plugin_name_binding_and_records_ledger_rejection() {
    let wasm_bytes = build_plugin(30);
    let kp = MlDsa65Keypair::generate().unwrap();
    let store = TrustStore::new().with_key(kp.public_key().clone());
    let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_store(store);

    let env_a = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("plugin-a".to_owned()), None).unwrap();
    assert!(
      loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: ("plugin-a").into(), bytes: (wasm_bytes.clone()) },
          cordis_package_wasm::CompileOptions { envelope: Some((env_a.clone()).clone()), ..cordis_package_wasm::CompileOptions::default() }
        )
        .await
        .map(|o| o.unwrap())
        .is_ok()
    );

    let before = loader.ledger_snapshot().len();
    let async_err = loader
      .compile(
        cordis_package_wasm::WasmSource::Bytes { name: ("plugin-b").into(), bytes: (wasm_bytes.clone()) },
        cordis_package_wasm::CompileOptions { envelope: Some((env_a).clone()), ..cordis_package_wasm::CompileOptions::default() },
      )
      .await
      .map(|o| o.unwrap())
      .err()
      .expect("mismatched plugin name must fail");
    assert!(matches!(async_err, WasmHostError::PluginNameMismatch { ref expected, actual: Some(ref actual) } if expected == "plugin-b" && actual == "plugin-a"));
    assert!(async_err.to_string().contains("plugin-b"));
    assert!(async_err.to_string().contains("plugin-a"));

    let unnamed_env = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, None, None).unwrap();
    let unnamed_err = loader
      .compile(
        cordis_package_wasm::WasmSource::Bytes { name: ("plugin-a").into(), bytes: (wasm_bytes) },
        cordis_package_wasm::CompileOptions { envelope: Some((unnamed_env).clone()), ..cordis_package_wasm::CompileOptions::default() },
      )
      .await
      .map(|o| o.unwrap())
      .err()
      .expect("missing plugin_name must fail");
    assert!(matches!(unnamed_err, WasmHostError::PluginNameMismatch { ref expected, actual: None } if expected == "plugin-a"));

    let snap = loader.ledger_snapshot();
    assert_eq!(snap.len(), before + 2);
    for entry in snap.iter().skip(before) {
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

    let bytes_err = dev_loader
      .compile(
        cordis_package_wasm::WasmSource::Bytes { name: signed_manifest.name.clone(), bytes: (wasm_bytes) },
        cordis_package_wasm::CompileOptions { manifest: Some(signed_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
      )
      .await
      .map(|o| o.unwrap())
      .err()
      .unwrap();
    assert!(matches!(bytes_err, WasmHostError::UntrustedKey { .. }));

    let file_err = dev_loader
      .compile(
        cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)),
        cordis_package_wasm::CompileOptions { manifest: Some(signed_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
      )
      .await
      .map(|o| o.unwrap())
      .err()
      .unwrap();
    assert!(matches!(file_err, WasmHostError::UntrustedKey { .. }));
    assert!(dev_loader.verify_ledger().is_ok());
  }

  #[tokio::test]
  async fn inline_manifest_signature_rejects_cross_manifest_replay() {
    let dir = TempDir::new("cross-manifest-replay");
    let wasm_bytes = build_plugin(55);
    let wasm_path = dir.path().join("plugin.wasm");
    std::fs::write(&wasm_path, &wasm_bytes).unwrap();

    let kp = MlDsa65Keypair::generate().unwrap();
    let store = TrustStore::new().with_key(kp.public_key().clone());
    let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_store(store);

    let base = WasmPluginManifest::new("least-priv").with_inject(["logger"]).with_allowed_events(["status.ping"]).with_fs_root("sandbox");
    let sig = sign_manifest_inline(&kp, &wasm_bytes, &base);
    let signed = base.with_signature(sig);

    loader
      .compile(
        cordis_package_wasm::WasmSource::Bytes { name: signed.name.clone(), bytes: wasm_bytes.clone() },
        cordis_package_wasm::CompileOptions { manifest: Some(signed.clone()), ..cordis_package_wasm::CompileOptions::default() },
      )
      .await
      .map(|o| o.unwrap())
      .expect("valid inline manifest signature must succeed");
    loader
      .compile(
        cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)),
        cordis_package_wasm::CompileOptions { manifest: Some(signed.clone()), ..cordis_package_wasm::CompileOptions::default() },
      )
      .await
      .map(|o| o.unwrap())
      .expect("valid inline manifest signature must succeed from file");

    let mut renamed = signed.clone();
    renamed.name = "admin-plugin".to_owned();
    assert!(matches!(
      loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: renamed.name.clone(), bytes: wasm_bytes.clone() },
          cordis_package_wasm::CompileOptions { manifest: Some(renamed.clone()), ..cordis_package_wasm::CompileOptions::default() }
        )
        .await
        .map(|o| o.unwrap()),
      Err(WasmHostError::IntegrityMismatch { .. } | WasmHostError::PluginNameMismatch { .. })
    ));
    assert!(matches!(
      loader
        .compile(
          cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)),
          cordis_package_wasm::CompileOptions { manifest: Some(renamed.clone()), ..cordis_package_wasm::CompileOptions::default() }
        )
        .await
        .map(|o| o.unwrap()),
      Err(WasmHostError::IntegrityMismatch { .. } | WasmHostError::PluginNameMismatch { .. })
    ));

    let mut escalated = signed.clone();
    escalated.allowed_env.insert("AWS_SECRET_ACCESS_KEY".to_owned());
    assert!(matches!(
      loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: escalated.name.clone(), bytes: (wasm_bytes) },
          cordis_package_wasm::CompileOptions { manifest: Some(escalated.clone()), ..cordis_package_wasm::CompileOptions::default() }
        )
        .await
        .map(|o| o.unwrap()),
      Err(WasmHostError::IntegrityMismatch { .. })
    ));
    assert!(matches!(
      loader
        .compile(
          cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)),
          cordis_package_wasm::CompileOptions { manifest: Some(escalated.clone()), ..cordis_package_wasm::CompileOptions::default() }
        )
        .await
        .map(|o| o.unwrap()),
      Err(WasmHostError::IntegrityMismatch { .. })
    ));
    assert!(loader.verify_ledger().is_ok());
  }

  #[tokio::test]
  async fn v1_0_0_strict_ml_dsa_65_signature_blake3_pin_and_ledger_verification() {
    let src_path = common::compiled_e2e_guest_wasm();
    let wasm_bytes = std::fs::read(&src_path).expect("read compiled e2e component");
    let digest = blake3_hash(&wasm_bytes);

    let dir = TempDir::new("v1-0-0-strict");
    let wasm_path = dir.path().join("e2e_v1.wasm");
    let sig_path = cordis_package_wasm::wasm_signature_sidecar_path(&wasm_path);
    std::fs::write(&wasm_path, &wasm_bytes).unwrap();

    let trusted_kp = MlDsa65Keypair::generate().unwrap();
    let untrusted_kp = MlDsa65Keypair::generate().unwrap();
    let mut store = TrustStore::new();
    let trusted_key_id = store.insert(trusted_kp.public_key().clone()).unwrap();

    let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_store(store);
    assert_eq!(loader.trust_policy(), WasmTrustPolicy::Strict);

    let err = loader.compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).err().unwrap();
    assert!(matches!(err, WasmHostError::MissingSignature { .. }));

    let envelope = sign_wasm_artifact(trusted_kp.secret_key(), &wasm_bytes, Some("e2e_v1".to_owned()), None).unwrap();
    std::fs::write(&sig_path, encode_wasm_envelope(&envelope).unwrap()).unwrap();

    let pinned_base = WasmPluginManifest::new("e2e_v1").with_expected_blake3(digest.to_hex());
    let pinned_sig = sign_manifest_inline(&trusted_kp, &wasm_bytes, &pinned_base);
    let pinned_manifest = pinned_base.with_signature(pinned_sig);
    let compiled = loader
      .compile(
        cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)),
        cordis_package_wasm::CompileOptions { manifest: Some(pinned_manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
      )
      .await
      .map(|o| o.unwrap())
      .expect("signed & BLAKE3-pinned 1.0.0 component must load");
    assert_eq!(compiled.abi_version(), WasmPluginAbiVersion::V1_0_0);
    assert_eq!(compiled.digest(), digest);
    assert_eq!(compiled.signer_key_id(), Some(trusted_key_id));

    let wrong_pin = WasmPluginManifest::new("e2e_v1").with_expected_blake3("0".repeat(64));
    let pin_err = loader
      .compile(
        cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)),
        cordis_package_wasm::CompileOptions { manifest: Some(wrong_pin.clone()), ..cordis_package_wasm::CompileOptions::default() },
      )
      .await
      .map(|o| o.unwrap())
      .err()
      .unwrap();
    assert!(matches!(pin_err, WasmHostError::DigestMismatch { .. }));

    let untrusted_env = sign_wasm_artifact(untrusted_kp.secret_key(), &wasm_bytes, Some("e2e_v1".to_owned()), None).unwrap();
    std::fs::write(&sig_path, encode_wasm_envelope(&untrusted_env).unwrap()).unwrap();
    let untrusted_err =
      loader.compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).err().unwrap();
    assert!(matches!(untrusted_err, WasmHostError::UntrustedKey { .. }));

    std::fs::write(&sig_path, encode_wasm_envelope(&envelope).unwrap()).unwrap();
    let mut tampered = wasm_bytes.clone();
    tampered.push(0x00);
    std::fs::write(&wasm_path, &tampered).unwrap();
    let tamper_err =
      loader.compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)), cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).err().unwrap();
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
    let sig_path = cordis_package_wasm::wasm_signature_sidecar_path(&wasm_path);
    std::fs::write(&wasm_path, &wasm_bytes).unwrap();

    let kp = MlDsa65Keypair::generate().unwrap();
    let expected_key_id = kp.public_key().key_id();
    let loader = WasmPluginLoader::with_defaults().unwrap().with_trusted_key(kp.public_key().clone()).with_module_root(dir.path());
    assert_eq!(loader.trust_policy(), WasmTrustPolicy::Strict);

    let manifest = WasmPluginManifest::new("my-plugin");

    assert!(matches!(
      loader
        .compile(
          cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)),
          cordis_package_wasm::CompileOptions { manifest: Some(manifest.clone()), ..cordis_package_wasm::CompileOptions::default() }
        )
        .await
        .map(|o| o.unwrap()),
      Err(WasmHostError::MissingSignature { .. })
    ));

    let unbound_env = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, None, None).unwrap();
    std::fs::write(&sig_path, encode_wasm_envelope(&unbound_env).unwrap()).unwrap();
    assert!(matches!(
      loader.compile(cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)), cordis_package_wasm::CompileOptions { manifest: Some(manifest.clone()), ..cordis_package_wasm::CompileOptions::default() }).await.map(|o| o.unwrap()),
      Err(WasmHostError::PluginNameMismatch { ref expected, actual: None }) if expected == "my-plugin"
    ));

    let bound_env = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("my-plugin".to_owned()), None).unwrap();
    std::fs::write(&sig_path, encode_wasm_envelope(&bound_env).unwrap()).unwrap();

    let compiled_async = loader
      .compile(
        cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)),
        cordis_package_wasm::CompileOptions { manifest: Some(manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
      )
      .await
      .map(|o| o.unwrap())
      .expect("valid bound sidecar must compile");
    assert_eq!(compiled_async.name(), "my-plugin");
    assert_eq!(compiled_async.digest(), digest);
    assert_eq!(compiled_async.signer_key_id(), Some(expected_key_id));

    let skipped = loader
      .compile(
        cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)),
        cordis_package_wasm::CompileOptions { manifest: Some(manifest.clone()), skip_if_digest: Some(digest), ..cordis_package_wasm::CompileOptions::default() },
      )
      .await
      .expect("valid unchanged sidecar must skip");
    assert!(skipped.is_none());

    let revoked_loader = WasmPluginLoader::with_defaults().unwrap().with_module_root(dir.path());
    assert!(matches!(
      revoked_loader
        .compile(
          cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)),
          cordis_package_wasm::CompileOptions { manifest: Some(manifest.clone()), skip_if_digest: Some(digest), ..cordis_package_wasm::CompileOptions::default() }
        )
        .await,
      Err(WasmHostError::UntrustedKey { .. })
    ));

    let mut tampered_env = bound_env.clone();
    let mut sig_bytes = *tampered_env.signature.as_bytes();
    sig_bytes[0] ^= 0xff;
    tampered_env.signature = cordis_integrity::MlDsa65Signature::from_bytes(sig_bytes);
    std::fs::write(&sig_path, encode_wasm_envelope(&tampered_env).unwrap()).unwrap();
    assert!(matches!(
      loader
        .compile(
          cordis_package_wasm::WasmSource::File(std::path::PathBuf::from(&wasm_path)),
          cordis_package_wasm::CompileOptions { manifest: Some(manifest.clone()), skip_if_digest: Some(digest), ..cordis_package_wasm::CompileOptions::default() }
        )
        .await,
      Err(WasmHostError::InvalidSignature { .. })
    ));

    assert!(matches!(
      loader
        .compile(
          cordis_package_wasm::WasmSource::Bytes { name: manifest.name.clone(), bytes: (wasm_bytes) },
          cordis_package_wasm::CompileOptions { manifest: Some(manifest.clone()), ..cordis_package_wasm::CompileOptions::default() }
        )
        .await
        .map(|o| o.unwrap()),
      Err(WasmHostError::UnsignedPluginRejected { .. })
    ));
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
    let env_v1 = sign_wasm_artifact(kp.secret_key(), &wasm_v1, Some("pin-test".to_owned()), None).unwrap();
    let compiled_v1 = strict_loader
      .compile(
        cordis_package_wasm::WasmSource::Bytes { name: ("pin-test").into(), bytes: (wasm_v1.clone()) },
        cordis_package_wasm::CompileOptions { envelope: Some((env_v1).clone()), ..cordis_package_wasm::CompileOptions::default() },
      )
      .await
      .map(|o| o.unwrap())
      .unwrap();

    let bad_pin_base = WasmPluginManifest::new("pin-test").with_expected_blake3(digest_v2.to_hex());
    let bad_pin_sig = sign_manifest_inline(&kp, &wasm_v1, &bad_pin_base);
    let bad_pin_manifest = bad_pin_base.with_signature(bad_pin_sig);

    let before = strict_loader.ledger_len();
    let err = strict_loader
      .into_component(compiled_v1.clone(), cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(bad_pin_manifest.clone()), observer: None })
      .err()
      .expect("mismatched expected_blake3 must fail");
    assert!(matches!(err, WasmHostError::DigestMismatch { expected, actual } if expected == digest_v2 && actual == digest_v1), "expected DigestMismatch, got: {err:?}");
    let snap = strict_loader.ledger_snapshot();
    assert_eq!(snap.len(), before + 1);
    assert_eq!(snap.iter().nth(before).unwrap().kind, "wasm.rejected");
    assert!(strict_loader.verify_ledger().is_ok());

    // AllowUnsigned also enforces expected_blake3 pinning.
    let dev_loader = WasmPluginLoader::with_defaults().unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned);
    let compiled_dev =
      dev_loader.compile(cordis_package_wasm::WasmSource::Bytes { name: ("pin-dev").into(), bytes: (wasm_v1) }, cordis_package_wasm::CompileOptions::default()).await.map(|o| o.unwrap()).unwrap();
    let dev_bad_manifest = WasmPluginManifest::new("pin-dev").with_expected_blake3(digest_v2.to_hex());
    let dev_before = dev_loader.ledger_len();
    let dev_err = dev_loader
      .into_component(compiled_dev, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(dev_bad_manifest.clone()), observer: None })
      .err()
      .expect("mismatched expected_blake3 must fail under AllowUnsigned");
    assert!(matches!(dev_err, WasmHostError::DigestMismatch { expected, actual } if expected == digest_v2 && actual == digest_v1));
    let dev_snap = dev_loader.ledger_snapshot();
    assert_eq!(dev_snap.len(), dev_before + 1);
    assert_eq!(dev_snap.iter().nth(dev_before).unwrap().kind, "wasm.rejected");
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

    let env = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("trust-test".to_owned()), None).unwrap();
    let signed_compiled = strict_loader
      .compile(
        cordis_package_wasm::WasmSource::Bytes { name: ("trust-test").into(), bytes: (wasm_bytes.clone()) },
        cordis_package_wasm::CompileOptions { envelope: Some((env).clone()), ..cordis_package_wasm::CompileOptions::default() },
      )
      .await
      .map(|o| o.unwrap())
      .unwrap();
    let unsigned_compiled = dev_loader
      .compile(cordis_package_wasm::WasmSource::Bytes { name: ("unsigned-test").into(), bytes: (wasm_bytes.clone()) }, cordis_package_wasm::CompileOptions::default())
      .await
      .map(|o| o.unwrap())
      .unwrap();

    // 1. Strict rejects unsigned manifest with policy overrides even when compiled plugin is signed.
    let unsigned_override_manifest = WasmPluginManifest::new("trust-test").with_inject(["kv"]).with_allowed_events(["evt.a"]);
    let before = strict_loader.ledger_len();
    let err = strict_loader
      .into_component(signed_compiled.clone(), cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(unsigned_override_manifest.clone()), observer: None })
      .err()
      .expect("unsigned policy overrides must be rejected under Strict");
    assert!(matches!(err, WasmHostError::UnsignedPluginRejected { ref plugin_name } if plugin_name == "trust-test"), "expected UnsignedPluginRejected, got: {err:?}");
    assert_eq!(strict_loader.ledger_len(), before + 1);
    assert_eq!(strict_loader.ledger_snapshot().iter().nth(before).unwrap().kind, "wasm.rejected");

    // 2. Strict rejects unsigned compiled plugin even when manifest has no policy overrides.
    let plain_manifest = WasmPluginManifest::new("");
    let before = strict_loader.ledger_len();
    let err = strict_loader
      .into_component(unsigned_compiled.clone(), cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(plain_manifest.clone()), observer: None })
      .err()
      .expect("unsigned compiled plugin must be rejected under Strict");
    assert!(matches!(err, WasmHostError::UnsignedPluginRejected { ref plugin_name } if plugin_name == "unsigned-test"), "expected UnsignedPluginRejected with compiled name fallback, got: {err:?}");
    assert_eq!(strict_loader.ledger_len(), before + 1);
    assert_eq!(strict_loader.ledger_snapshot().iter().nth(before).unwrap().kind, "wasm.rejected");

    // 3. Tampered manifest signature is rejected and recorded in ledger.
    let mut bad_sig = sign_manifest_inline(&kp, &wasm_bytes, &unsigned_override_manifest);
    let mut bad_bytes = *bad_sig.signature.as_bytes();
    bad_bytes[0] ^= 0xff;
    bad_sig.signature = cordis_integrity::MlDsa65Signature::from_bytes(bad_bytes);
    let tampered_sig_manifest = unsigned_override_manifest.clone().with_signature(bad_sig);
    let before = strict_loader.ledger_len();
    let err = strict_loader
      .into_component(signed_compiled.clone(), cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(tampered_sig_manifest), observer: None })
      .err()
      .expect("tampered manifest signature must be rejected");
    assert!(matches!(err, WasmHostError::InvalidSignature { .. } | WasmHostError::IntegrityMismatch { .. }), "expected InvalidSignature or IntegrityMismatch, got: {err:?}");
    assert_eq!(strict_loader.ledger_len(), before + 1);
    assert_eq!(strict_loader.ledger_snapshot().iter().nth(before).unwrap().kind, "wasm.rejected");

    // 4. Untrusted ML-DSA-65 manifest signature is rejected and recorded in ledger.
    let untrusted_sig = sign_manifest_inline(&untrusted_kp, &wasm_bytes, &unsigned_override_manifest);
    let untrusted_manifest = unsigned_override_manifest.clone().with_signature(untrusted_sig);
    let before = strict_loader.ledger_len();
    let err = strict_loader
      .into_component(signed_compiled.clone(), cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(untrusted_manifest), observer: None })
      .err()
      .expect("untrusted manifest signature must be rejected");
    assert!(matches!(err, WasmHostError::UntrustedKey { .. } | WasmHostError::IntegrityMismatch { .. }), "expected UntrustedKey or IntegrityMismatch, got: {err:?}");
    assert_eq!(strict_loader.ledger_len(), before + 1);
    assert_eq!(strict_loader.ledger_snapshot().iter().nth(before).unwrap().kind, "wasm.rejected");

    // 5. Strict accepts signed compiled plugin with unsigned manifest that has no policy overrides (and matching expected_blake3).
    let pinned_plain_manifest = WasmPluginManifest::new("trust-test").with_expected_blake3(digest.to_hex());
    assert!(
      strict_loader
        .into_component(signed_compiled.clone(), cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(pinned_plain_manifest.clone()), observer: None })
        .is_ok()
    );

    // 6. Strict accepts validly ML-DSA-65 signed manifest with policy overrides (for both signed and unsigned compiled plugins).
    let valid_sig = sign_manifest_inline(&kp, &wasm_bytes, &unsigned_override_manifest);
    let valid_signed_manifest = unsigned_override_manifest.with_signature(valid_sig);
    assert!(strict_loader.into_component(signed_compiled, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(valid_signed_manifest.clone()), observer: None }).is_ok());
    assert!(
      strict_loader.into_component(unsigned_compiled, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(valid_signed_manifest.clone()), observer: None }).is_ok()
    );

    assert!(strict_loader.verify_ledger().is_ok());
  }

  #[test]
  fn wasm_signature_envelope_prechecks_version_before_deserializing_body_or_signature() {
    // Only a 1-byte postcard version varint (99) with no body/signature payload at all.
    let err = cordis_package_wasm::decode_wasm_envelope(&[99u8]).unwrap_err();
    assert!(
      matches!(err, WasmHostError::InvalidSignatureEnvelope { ref reason } if reason.contains("unsupported") && reason.contains("99")),
      "expected unsupported version error before body/signature decode, got: {err:?}"
    );
  }

  #[cfg(unix)]
  #[test]
  fn safe_open_supports_confined_and_unconfined_io_and_rejects_symlinks_and_parent_traversal() {
    use cordis_package_wasm::safe_open::{
      SafeOpenOptions, create_dir_all_leaf_nofollow, create_dir_all_nofollow, open_dir_nofollow, open_file_leaf_nofollow, open_file_nofollow, open_file_nofollow_in, open_file_nofollow_in_dir,
    };
    use std::io::{self, Read, Write};
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::Path;
    use std::process::Command;

    let dir = TempDir::new("safe-open-unit");
    let nested = dir.path().join("a/b/c");
    let nested_dir = create_dir_all_nofollow(&nested, Some(0o700)).unwrap();

    let file_path = nested.join("payload.bin");
    {
      let mut f = open_file_nofollow(&file_path, SafeOpenOptions::write_create_new()).unwrap();
      f.write_all(b"hello-safe-open").unwrap();
    }

    let mut content = Vec::new();
    open_file_nofollow_in_dir(&nested_dir, Path::new("payload.bin"), SafeOpenOptions::read_only()).unwrap().read_to_end(&mut content).unwrap();
    assert_eq!(content, b"hello-safe-open");

    let mut content2 = Vec::new();
    open_file_nofollow_in(&nested, Path::new("payload.bin"), SafeOpenOptions::read_only()).unwrap().read_to_end(&mut content2).unwrap();
    assert_eq!(content2, b"hello-safe-open");

    let reopened = open_dir_nofollow(&nested).unwrap();
    assert!(open_file_nofollow_in_dir(&reopened, Path::new("../c/payload.bin"), SafeOpenOptions::read_only()).is_err());

    let link_path = nested.join("link.bin");
    symlink(&file_path, &link_path).unwrap();
    assert!(open_file_nofollow(&link_path, SafeOpenOptions::read_only()).is_err());
    assert!(open_file_nofollow_in_dir(&reopened, Path::new("link.bin"), SafeOpenOptions::read_only()).is_err());

    let dir_link = dir.path().join("link-dir");
    symlink(&nested, &dir_link).unwrap();
    assert!(open_dir_nofollow(&dir_link).is_err());
    assert!(open_file_nofollow(&dir_link.join("payload.bin"), SafeOpenOptions::read_only()).is_err());

    // Absolute rel_path rejected by confined open helpers.
    for abs in [Path::new("/etc/passwd"), file_path.as_path()] {
      assert_eq!(open_file_nofollow_in(&nested, abs, SafeOpenOptions::read_only()).unwrap_err().kind(), io::ErrorKind::InvalidInput);
      assert_eq!(open_file_nofollow_in_dir(&reopened, abs, SafeOpenOptions::read_only()).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    }

    // Non-file suffix paths (., .., trailing /, /., /..) rejected across all file open helpers.
    for bad in [Path::new(""), Path::new("."), Path::new(".."), Path::new("sub/"), Path::new("sub/."), Path::new("sub/..")] {
      assert_eq!(open_file_nofollow(&nested.join(bad), SafeOpenOptions::read_only()).unwrap_err().kind(), io::ErrorKind::InvalidInput, "open_file_nofollow({bad:?})");
      assert_eq!(open_file_nofollow_in(&nested, bad, SafeOpenOptions::read_only()).unwrap_err().kind(), io::ErrorKind::InvalidInput, "open_file_nofollow_in({bad:?})");
      assert_eq!(open_file_nofollow_in_dir(&reopened, bad, SafeOpenOptions::read_only()).unwrap_err().kind(), io::ErrorKind::InvalidInput, "open_file_nofollow_in_dir({bad:?})");
      assert_eq!(open_file_leaf_nofollow(&nested.join(bad), SafeOpenOptions::read_only()).unwrap_err().kind(), io::ErrorKind::InvalidInput, "open_file_leaf_nofollow({bad:?})");
    }

    // Real Unix FIFO created via `mkfifo` (zero unsafe) rejected without blocking.
    let fifo_path = nested.join("pipe.fifo");
    let mkfifo_status = Command::new("mkfifo").arg(&fifo_path).status().expect("spawn mkfifo");
    assert!(mkfifo_status.success(), "mkfifo must succeed");
    assert_eq!(open_file_nofollow(&fifo_path, SafeOpenOptions::read_only()).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    assert_eq!(open_file_nofollow_in(&nested, Path::new("pipe.fifo"), SafeOpenOptions::read_only()).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    assert_eq!(open_file_nofollow_in_dir(&reopened, Path::new("pipe.fifo"), SafeOpenOptions::read_only()).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    assert_eq!(open_file_leaf_nofollow(&fifo_path, SafeOpenOptions::read_only()).unwrap_err().kind(), io::ErrorKind::InvalidInput);

    // Directory targets rejected by all file open helpers.
    let sub_dir = nested.join("subdir");
    std::fs::create_dir(&sub_dir).unwrap();
    assert_eq!(open_file_nofollow(&sub_dir, SafeOpenOptions::read_only()).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    assert_eq!(open_file_nofollow_in(&nested, Path::new("subdir"), SafeOpenOptions::read_only()).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    assert_eq!(open_file_nofollow_in_dir(&reopened, Path::new("subdir"), SafeOpenOptions::read_only()).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    assert_eq!(open_file_leaf_nofollow(&sub_dir, SafeOpenOptions::read_only()).unwrap_err().kind(), io::ErrorKind::InvalidInput);

    // Nested symlinked subdirectories rejected by confined and full nofollow helpers.
    let real_target_dir = dir.path().join("real-target");
    std::fs::create_dir(&real_target_dir).unwrap();
    std::fs::write(real_target_dir.join("secret.txt"), b"secret").unwrap();
    let nested_dir_link = nested.join("sub-link");
    symlink(&real_target_dir, &nested_dir_link).unwrap();
    assert!(open_file_nofollow(&nested_dir_link.join("secret.txt"), SafeOpenOptions::read_only()).is_err());
    assert!(open_file_nofollow_in(&nested, Path::new("sub-link/secret.txt"), SafeOpenOptions::read_only()).is_err());
    assert!(open_file_nofollow_in_dir(&reopened, Path::new("sub-link/secret.txt"), SafeOpenOptions::read_only()).is_err());

    // SafeOpenOptions::append_create and with_mode on Unix.
    let log_path = nested.join("append.log");
    {
      let mut f = open_file_nofollow(&log_path, SafeOpenOptions::append_create().with_mode(0o600)).unwrap();
      f.write_all(b"line1\n").unwrap();
    }
    let mode = std::fs::metadata(&log_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "expected mode 0o600, got {mode:o}");
    {
      let mut f = open_file_nofollow(&log_path, SafeOpenOptions::append_create()).unwrap();
      f.write_all(b"line2\n").unwrap();
    }
    assert_eq!(std::fs::read(&log_path).unwrap(), b"line1\nline2\n");

    // open_file_leaf_nofollow: permits symlinked ancestors, rejects leaf symlinks.
    let mut via_ancestor = Vec::new();
    open_file_leaf_nofollow(&dir_link.join("payload.bin"), SafeOpenOptions::read_only()).unwrap().read_to_end(&mut via_ancestor).unwrap();
    assert_eq!(via_ancestor, b"hello-safe-open");
    assert!(open_file_leaf_nofollow(&link_path, SafeOpenOptions::read_only()).is_err());
    assert!(open_file_leaf_nofollow(&dir_link.join("link.bin"), SafeOpenOptions::read_only()).is_err());

    // create_dir_all_leaf_nofollow: permits symlinked ancestors, rejects leaf symlinks,
    // rejects symlinks in newly created suffixes, rejects empty paths and `..` in missing suffixes,
    // and returns NotADirectory on regular file targets.
    let created_under_ancestor = dir_link.join("new-sub/deep");
    let _cap = create_dir_all_leaf_nofollow(&created_under_ancestor, Some(0o700)).unwrap();
    assert!(nested.join("new-sub/deep").is_dir());

    assert_eq!(create_dir_all_leaf_nofollow(&dir_link, None).unwrap_err().kind(), io::ErrorKind::InvalidInput);

    let dangling_link = nested.join("dangling-dir-link");
    symlink(dir.path().join("nonexistent-target"), &dangling_link).unwrap();
    assert!(create_dir_all_leaf_nofollow(&dangling_link, None).is_err());
    assert!(create_dir_all_leaf_nofollow(&dangling_link.join("child"), None).is_err());

    assert_eq!(create_dir_all_leaf_nofollow(Path::new(""), None).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    assert_eq!(create_dir_all_leaf_nofollow(&nested.join("missing/../escape"), None).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    assert_eq!(create_dir_all_leaf_nofollow(&file_path, None).unwrap_err().kind(), io::ErrorKind::NotADirectory);
  }

  #[tokio::test]
  async fn trust_store_isolation_across_loaders_and_shared_on_clone() {
    let wasm_bytes = build_plugin(91);
    let kp = MlDsa65Keypair::generate().unwrap();
    let other_kp = MlDsa65Keypair::generate().unwrap();
    let base = WasmPluginManifest::new("cross-loader-plugin");
    let sig = sign_manifest_inline(&kp, &wasm_bytes, &base);
    let manifest = base.with_signature(sig);

    let trusted_loader = WasmPluginLoader::with_defaults().unwrap().with_trusted_key(kp.public_key().clone());
    let untrusted_loader = WasmPluginLoader::with_defaults().unwrap().with_trusted_key(other_kp.public_key().clone());
    let cloned_trusted = trusted_loader.clone();

    let compiled = trusted_loader
      .compile(
        cordis_package_wasm::WasmSource::Bytes { name: manifest.name.clone(), bytes: wasm_bytes },
        cordis_package_wasm::CompileOptions { manifest: Some(manifest.clone()), ..cordis_package_wasm::CompileOptions::default() },
      )
      .await
      .map(|o| o.unwrap())
      .unwrap();

    // Cloned loader sharing the same trust store succeeds.
    assert!(cloned_trusted.into_component(compiled.clone(), cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(manifest.clone()), observer: None }).is_ok());

    // Different loader without the signer key must reject with UntrustedKey.
    let err = untrusted_loader
      .into_component(compiled, cordis_package_wasm::ComponentOptions { inject: Default::default(), manifest: Some(manifest), observer: None })
      .err()
      .expect("untrusted loader must reject foreign signed plugin");
    assert!(matches!(err, WasmHostError::UntrustedKey { .. }), "expected UntrustedKey, got: {err:?}");
  }

  #[test]
  fn wasm_plugin_config_from_entries_empty_serializes_as_empty_slice() {
    let cfg = WasmPluginConfig::from_entries(&[]).expect("empty entries");
    assert!(cfg.as_bytes().is_empty(), "empty entries must serialize as &[], got {:?}", cfg.as_bytes());
    assert_eq!(cfg, WasmPluginConfig::empty());
  }

  #[test]
  fn http_stream_fixed_width_u32_wire_abi_roundtrip() {
    use cordis_package_sdk::services::http::{HttpStreamReadRequest, HttpStreamWriteResponse};
    use cordis_package_sdk::services::server::HttpStreamChunkRequest;
    use cordis_package_wasm::{decode_postcard, encode_postcard};

    for max_bytes in [None, Some(0u32), Some(64u32), Some(65_536u32), Some(u32::MAX)] {
      let read_req = HttpStreamReadRequest { stream_id: 42, max_bytes };
      let bytes = encode_postcard(&read_req).unwrap();
      let decoded: HttpStreamReadRequest = decode_postcard(&bytes).unwrap();
      assert_eq!(decoded, read_req);

      // HttpStreamChunkRequest is a type alias for HttpStreamReadRequest with identical u32 framing.
      let chunk_req: HttpStreamChunkRequest = decode_postcard(&bytes).unwrap();
      assert_eq!(chunk_req.stream_id, 42);
      assert_eq!(chunk_req.max_bytes, max_bytes);
    }

    // Verify exact fixed-width u32 LEB128 wire bytes for u32::MAX (5 varint bytes).
    let max_read = HttpStreamReadRequest { stream_id: 1, max_bytes: Some(u32::MAX) };
    assert_eq!(encode_postcard(&max_read).unwrap(), vec![0x01, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0x0F]);

    for written in [0u32, 1u32, 4_096u32, u32::MAX] {
      let resp = HttpStreamWriteResponse { written };
      let bytes = encode_postcard(&resp).unwrap();
      let decoded: HttpStreamWriteResponse = decode_postcard(&bytes).unwrap();
      assert_eq!(decoded, resp);
    }
    assert_eq!(encode_postcard(&HttpStreamWriteResponse { written: u32::MAX }).unwrap(), vec![0xFF, 0xFF, 0xFF, 0xFF, 0x0F]);
  }

  #[test]
  fn log_level_trace_and_log_entry_builders_wire_roundtrip() {
    use cordis_package_sdk::services::logger::{LogEntry, LogLevel};
    use cordis_package_wasm::{decode_postcard, encode_postcard};

    // Discriminant stability: 0=Error, 1=Warn, 2=Info, 3=Debug, 4=Trace.
    for (idx, level) in [(0u8, LogLevel::Error), (1, LogLevel::Warn), (2, LogLevel::Info), (3, LogLevel::Debug), (4, LogLevel::Trace)] {
      assert_eq!(level as u8, idx);
      let bytes = encode_postcard(&level).unwrap();
      assert_eq!(bytes, vec![idx]);
      assert_eq!(decode_postcard::<LogLevel>(&bytes).unwrap(), level);
    }
    assert!(LogLevel::Error < LogLevel::Warn);
    assert!(LogLevel::Warn < LogLevel::Info);
    assert!(LogLevel::Info < LogLevel::Debug);
    assert!(LogLevel::Debug < LogLevel::Trace);

    let entries = [
      LogEntry::new(LogLevel::Info, "mod::a", "custom"),
      LogEntry::error("mod::err", "boom").field("code", "500"),
      LogEntry::warn("mod::warn", "slow").fields([("ms", "120"), ("path", "/api")]),
      LogEntry::info("mod::info", "started"),
      LogEntry::debug("mod::dbg", "detail").field("step", "2"),
      LogEntry::trace("mod::trace", "verbose").field("k1", "v1").fields([("k2", "v2"), ("k3", "v3")]),
    ];

    assert_eq!(entries[0], LogEntry { level: LogLevel::Info, target: "mod::a".into(), message: "custom".into(), fields: Vec::new() });
    assert_eq!(entries[1].level, LogLevel::Error);
    assert_eq!(entries[1].fields, vec![("code".to_owned(), "500".to_owned())]);
    assert_eq!(entries[2].level, LogLevel::Warn);
    assert_eq!(entries[2].fields, vec![("ms".to_owned(), "120".to_owned()), ("path".to_owned(), "/api".to_owned())]);
    assert_eq!(entries[3].level, LogLevel::Info);
    assert_eq!(entries[4].level, LogLevel::Debug);
    assert_eq!(entries[5].level, LogLevel::Trace);
    assert_eq!(entries[5].fields, vec![("k1".to_owned(), "v1".to_owned()), ("k2".to_owned(), "v2".to_owned()), ("k3".to_owned(), "v3".to_owned())]);

    for entry in &entries {
      let bytes = encode_postcard(entry).unwrap();
      let decoded: LogEntry = decode_postcard(&bytes).unwrap();
      assert_eq!(&decoded, entry);
    }
  }

  #[tokio::test]
  async fn wasm_signature_validity_windows_enforce_active_boundary_expired_not_yet_valid_inverted_tampered_and_ledger() {
    use cordis_integrity::{ML_DSA_65_SEED_LEN, MlDsa65Keypair, TrustStore};
    use cordis_package_wasm::{
      CompileOptions, WasmHostError, WasmPluginLoader, WasmSource, WasmTrustPolicy, decode_wasm_envelope, encode_wasm_envelope, sign_wasm_artifact_deterministic_with_window, verify_wasm_envelope_at,
    };

    let kp = MlDsa65Keypair::from_seed(&[0x77u8; ML_DSA_65_SEED_LEN]);
    let wasm = crate::common::build_static_plugin_wasm(b"win-plugin", b"ok");

    // 1. Inverted window is rejected at signing time.
    let inv_err = sign_wasm_artifact_deterministic_with_window(kp.secret_key(), &wasm, Some("win-plugin".into()), None, Some(2_000), Some(1_000)).unwrap_err();
    assert!(matches!(inv_err, WasmHostError::InvalidSignatureEnvelope { .. }), "expected InvalidSignatureEnvelope for inverted window, got {inv_err:?}");

    // 2. Sign with [not_before = 1_000, expires_at = 2_000] and verify active, boundary, not-yet-valid, and expired.
    let env = sign_wasm_artifact_deterministic_with_window(kp.secret_key(), &wasm, Some("win-plugin".into()), None, Some(1_000), Some(2_000)).expect("sign windowed artifact");
    let encoded = encode_wasm_envelope(&env).expect("encode envelope");
    let decoded = decode_wasm_envelope(&encoded).expect("decode envelope");
    assert_eq!(decoded, env);

    let store = TrustStore::new().with_key(kp.public_key().clone());
    // Exact lower boundary, midpoint, exact upper boundary all succeed.
    assert!(verify_wasm_envelope_at(&store, &wasm, &env, Some("win-plugin"), None, 1_000).is_ok());
    assert!(verify_wasm_envelope_at(&store, &wasm, &env, Some("win-plugin"), None, 1_500).is_ok());
    assert!(verify_wasm_envelope_at(&store, &wasm, &env, Some("win-plugin"), None, 2_000).is_ok());

    // Before not_before -> SignatureNotYetValid.
    assert!(matches!(verify_wasm_envelope_at(&store, &wasm, &env, Some("win-plugin"), None, 999), Err(WasmHostError::SignatureNotYetValid { not_before: 1_000, now: 999, .. })));

    // After expires_at -> SignatureExpired.
    assert!(matches!(verify_wasm_envelope_at(&store, &wasm, &env, Some("win-plugin"), None, 2_001), Err(WasmHostError::SignatureExpired { expires_at: 2_000, now: 2_001, .. })));

    // 3. Key-level validity window in TrustStore is also enforced via verify_wasm_envelope_at.
    let mut windowed_store = TrustStore::new();
    windowed_store.insert_with_window(kp.public_key().clone(), Some(1_200), Some(1_800)).unwrap();
    assert!(verify_wasm_envelope_at(&windowed_store, &wasm, &env, Some("win-plugin"), None, 1_500).is_ok());
    assert!(matches!(verify_wasm_envelope_at(&windowed_store, &wasm, &env, Some("win-plugin"), None, 1_199), Err(WasmHostError::SignatureNotYetValid { not_before: 1_200, now: 1_199, .. })));
    assert!(matches!(verify_wasm_envelope_at(&windowed_store, &wasm, &env, Some("win-plugin"), None, 1_801), Err(WasmHostError::SignatureExpired { expires_at: 1_800, now: 1_801, .. })));

    // 4. Tampering with not_before or expires_at invalidates the ML-DSA-65 signature.
    let mut tampered_exp = env.clone();
    tampered_exp.body.expires_at = Some(9_999);
    assert!(matches!(verify_wasm_envelope_at(&store, &wasm, &tampered_exp, Some("win-plugin"), None, 1_500), Err(WasmHostError::InvalidSignature { .. })));

    let mut tampered_nb = env.clone();
    tampered_nb.body.not_before = Some(500);
    assert!(matches!(verify_wasm_envelope_at(&store, &wasm, &tampered_nb, Some("win-plugin"), None, 1_500), Err(WasmHostError::InvalidSignature { .. })));

    // 5. Inverted window in a deserialized/tampered envelope is rejected both in-memory and at wire decode time.
    let mut tampered_inv = env.clone();
    tampered_inv.body.not_before = Some(3_000);
    tampered_inv.body.expires_at = Some(2_000);
    let inv_wire_bytes = encode_wasm_envelope(&tampered_inv).expect("encode inverted envelope for wire decode test");
    let inv_decode_err = decode_wasm_envelope(&inv_wire_bytes).unwrap_err();
    assert!(
      matches!(inv_decode_err, WasmHostError::InvalidSignatureEnvelope { ref reason } if reason.contains("inverted")),
      "expected wire-level InvalidSignatureEnvelope for inverted window, got {inv_decode_err:?}"
    );
    assert!(matches!(verify_wasm_envelope_at(&store, &wasm, &tampered_inv, Some("win-plugin"), None, 2_500), Err(WasmHostError::InvalidSignatureEnvelope { .. })));

    // 6. WasmPluginLoader rejects expired and not-yet-valid artifacts and records `wasm.rejected` in the ledger.
    let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_store(store).with_trust_policy(WasmTrustPolicy::Strict);

    let expired_env = sign_wasm_artifact_deterministic_with_window(kp.secret_key(), &wasm, Some("expired-plugin".into()), None, Some(1), Some(2)).unwrap();
    let expired_err = loader
      .compile(WasmSource::Bytes { name: "expired-plugin".into(), bytes: wasm.clone() }, CompileOptions { envelope: Some(expired_env), ..CompileOptions::default() })
      .await
      .err()
      .expect("expired artifact must fail");
    assert!(matches!(expired_err, WasmHostError::SignatureExpired { expires_at: 2, .. }), "expected SignatureExpired, got {expired_err:?}");

    let future_ts = u64::MAX - 10;
    let future_env = sign_wasm_artifact_deterministic_with_window(kp.secret_key(), &wasm, Some("future-plugin".into()), None, Some(future_ts), None).unwrap();
    let future_err = loader
      .compile(WasmSource::Bytes { name: "future-plugin".into(), bytes: wasm.clone() }, CompileOptions { envelope: Some(future_env), ..CompileOptions::default() })
      .await
      .err()
      .expect("not-yet-valid artifact must fail");
    assert!(matches!(future_err, WasmHostError::SignatureNotYetValid { not_before, .. } if not_before == future_ts), "expected SignatureNotYetValid, got {future_err:?}");

    assert!(loader.ledger_len() >= 2, "expected at least 2 wasm.rejected ledger entries, got {}", loader.ledger_len());

    // 7. TrustGatedPassthrough fallback with expired / not-yet-valid signature & key validity windows.
    use cordis_package_wasm::{WasmCapabilityCeilingPolicy, WasmCapabilitySet, WasmPluginManifest};

    let fallback_caps = WasmCapabilitySet::deny_all().with_allowed_inject(["safe"]);
    let base_manifest = WasmPluginManifest::new("windowed-passthrough").with_inject(["safe", "privileged"]);

    // 7a. Expired signature window -> resolve_manifest_inject falls back, compile rejects with SignatureExpired.
    let expired_sig = sign_wasm_artifact_deterministic_with_window(kp.secret_key(), &wasm, Some(base_manifest.name.clone()), Some(&base_manifest), Some(1), Some(2)).unwrap();
    let expired_manifest = base_manifest.clone().with_signature(expired_sig);
    let passthrough_loader = WasmPluginLoader::with_defaults()
      .unwrap()
      .with_trust_store(TrustStore::new().with_key(kp.public_key().clone()))
      .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
      .with_capability_ceiling(WasmCapabilityCeilingPolicy::TrustGatedPassthrough { fallback: fallback_caps.clone() });
    let expired_inject = passthrough_loader.resolve_manifest_inject(&expired_manifest);
    assert!(expired_inject.contains("safe") && !expired_inject.contains("privileged"), "expired signature must fall back to fallback allowlist");
    let expired_manifest_err = passthrough_loader
      .compile(WasmSource::Bytes { name: base_manifest.name.clone(), bytes: wasm.clone() }, CompileOptions { manifest: Some(expired_manifest), ..CompileOptions::default() })
      .await
      .err()
      .expect("expired manifest signature must be rejected");
    assert!(matches!(expired_manifest_err, WasmHostError::SignatureExpired { expires_at: 2, .. }), "expected SignatureExpired, got {expired_manifest_err:?}");

    // 7b. Not-yet-valid signature window -> resolve_manifest_inject falls back, compile rejects with SignatureNotYetValid.
    let future_sig = sign_wasm_artifact_deterministic_with_window(kp.secret_key(), &wasm, Some(base_manifest.name.clone()), Some(&base_manifest), Some(future_ts), None).unwrap();
    let future_manifest = base_manifest.clone().with_signature(future_sig);
    let future_inject = passthrough_loader.resolve_manifest_inject(&future_manifest);
    assert!(future_inject.contains("safe") && !future_inject.contains("privileged"), "not-yet-valid signature must fall back to fallback allowlist");
    let future_manifest_err = passthrough_loader
      .compile(WasmSource::Bytes { name: base_manifest.name.clone(), bytes: wasm.clone() }, CompileOptions { manifest: Some(future_manifest), ..CompileOptions::default() })
      .await
      .err()
      .expect("not-yet-valid manifest signature must be rejected");
    assert!(matches!(future_manifest_err, WasmHostError::SignatureNotYetValid { not_before, .. } if not_before == future_ts), "expected SignatureNotYetValid, got {future_manifest_err:?}");

    // 7c. Expired & not-yet-valid TrustStore key windows -> resolve_manifest_inject falls back, compile rejects.
    let valid_sig = sign_wasm_artifact_deterministic_with_window(kp.secret_key(), &wasm, Some(base_manifest.name.clone()), Some(&base_manifest), None, None).unwrap();
    let signed_manifest = base_manifest.clone().with_signature(valid_sig);

    let mut expired_key_store = TrustStore::new();
    expired_key_store.insert_with_window(kp.public_key().clone(), Some(1), Some(2)).unwrap();
    let expired_key_loader = WasmPluginLoader::with_defaults()
      .unwrap()
      .with_trust_store(expired_key_store)
      .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
      .with_capability_ceiling(WasmCapabilityCeilingPolicy::TrustGatedPassthrough { fallback: fallback_caps.clone() });
    let ek_inject = expired_key_loader.resolve_manifest_inject(&signed_manifest);
    assert!(ek_inject.contains("safe") && !ek_inject.contains("privileged"), "expired trust key must fall back to fallback allowlist");
    let ek_err = expired_key_loader
      .compile(WasmSource::Bytes { name: base_manifest.name.clone(), bytes: wasm.clone() }, CompileOptions { manifest: Some(signed_manifest.clone()), ..CompileOptions::default() })
      .await
      .err()
      .expect("expired trust key must reject signed manifest");
    assert!(matches!(ek_err, WasmHostError::SignatureExpired { expires_at: 2, .. }), "expected SignatureExpired, got {ek_err:?}");

    let mut future_key_store = TrustStore::new();
    future_key_store.insert_with_window(kp.public_key().clone(), Some(future_ts), None).unwrap();
    let future_key_loader = WasmPluginLoader::with_defaults()
      .unwrap()
      .with_trust_store(future_key_store)
      .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
      .with_capability_ceiling(WasmCapabilityCeilingPolicy::TrustGatedPassthrough { fallback: fallback_caps });
    let fk_inject = future_key_loader.resolve_manifest_inject(&signed_manifest);
    assert!(fk_inject.contains("safe") && !fk_inject.contains("privileged"), "not-yet-valid trust key must fall back to fallback allowlist");
    let fk_err = future_key_loader
      .compile(WasmSource::Bytes { name: base_manifest.name.clone(), bytes: wasm }, CompileOptions { manifest: Some(signed_manifest), ..CompileOptions::default() })
      .await
      .err()
      .expect("not-yet-valid trust key must reject signed manifest");
    assert!(matches!(fk_err, WasmHostError::SignatureNotYetValid { not_before, .. } if not_before == future_ts), "expected SignatureNotYetValid, got {fk_err:?}");
  }
}
