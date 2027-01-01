#![cfg(feature = "host")]
use cordis_integrity::{KeyRoles, ML_DSA_65_SEED_LEN, MlDsa65Keypair, MlDsa65Signature, TrustStore, blake3_hash};
use cordis_package_wasm::abi::{decode_postcard, encode_postcard};
use cordis_package_wasm::error::WasmHostError;
use cordis_package_wasm::manifest::{WasmConfigFieldType, WasmConfigSchema, WasmManifestLimits, WasmPluginManifest};
use cordis_package_wasm::signature::{
  WASM_SIGNATURE_CONTEXT, WASM_SIGNATURE_ENVELOPE_VERSION, WasmSignedEnvelope, decode_wasm_envelope, encode_wasm_envelope, manifest_canonical_digest, sign_wasm_artifact,
  sign_wasm_artifact_with_window, verify_wasm_envelope, verify_wasm_envelope_with_digest_at, wasm_envelope_signing_payload,
};
use cordis_package_wasm::wasm_policy::{FORBIDDEN_NATIVE_EXTENSIONS, find_forbidden_native_extension, is_forbidden_native_extension, is_wasm_path};
fn corrupt_sig(env: &WasmSignedEnvelope) -> WasmSignedEnvelope {
  let mut b = *env.signature.as_bytes();
  b[0] ^= 0xff;
  WasmSignedEnvelope { signature: MlDsa65Signature::from_bytes(b), ..env.clone() }
}
#[test]
fn abi_codec_paths_and_wire_types_contract() {
  let encoded = encode_postcard(&42u32).unwrap();
  assert_eq!(decode_postcard::<u32>(&encoded).unwrap(), 42);
  let mut trailing = encoded;
  trailing.push(0x99);
  assert!(matches!(decode_postcard::<u32>(&trailing), Err(WasmHostError::Postcard(postcard::Error::DeserializeBadEncoding))));
  let unit = encode_postcard(&()).unwrap();
  assert!(unit.is_empty());
  decode_postcard::<()>(&unit).unwrap();
  assert!(matches!(decode_postcard::<()>(&[0x01]), Err(WasmHostError::Postcard(postcard::Error::DeserializeBadEncoding))));
  assert_eq!(FORBIDDEN_NATIVE_EXTENSIONS, &[".node", ".so", ".dylib", ".dll", ".pyd", ".sl"]);
  for ext in FORBIDDEN_NATIVE_EXTENSIONS {
    assert!(ext.starts_with('.'));
    for p in [format!("/plugins/bad{ext}"), format!("/plugins/bad{}", ext.to_ascii_uppercase()), format!("/plugins/bad{ext}?v=1#frag")] {
      assert!(is_forbidden_native_extension(&p));
      assert_eq!(find_forbidden_native_extension(&p), Some(*ext));
    }
    assert!(!is_wasm_path(&format!("/plugins/bad{ext}")));
  }
  assert!(!is_forbidden_native_extension("/plugins/good.wasm"));
  assert_eq!(find_forbidden_native_extension("/plugins/good.wasm"), None);
  for (p, ok) in [("/plugins/echo.wasm", true), ("/plugins/ECHO.WASM?v=2#main", true), ("/plugins/readme.txt", false), ("", false), (".was", false)] {
    assert_eq!(is_wasm_path(p), ok, "is_wasm_path({p:?})");
  }
  let ver_err = decode_wasm_envelope(&[99u8]).unwrap_err();
  assert!(matches!(ver_err, WasmHostError::InvalidSignatureEnvelope { ref reason } if reason.contains("unsupported") && reason.contains("99")));
  let kp1 = MlDsa65Keypair::from_seed(&[0x01u8; ML_DSA_65_SEED_LEN]);
  let kp2 = MlDsa65Keypair::from_seed(&[0x02u8; ML_DSA_65_SEED_LEN]);
  let store = TrustStore::new().with_key(kp1.public_key().clone()).with_key(kp2.public_key().clone());
  let restored = TrustStore::from_postcard(&store.to_postcard().unwrap()).unwrap();
  assert_eq!(restored.len(), 2);
  assert!(restored.contains(&kp1.public_key().key_id()) && restored.contains(&kp2.public_key().key_id()));
  let single = TrustStore::from_postcard(&postcard::to_allocvec(kp1.public_key()).unwrap()).unwrap();
  assert_eq!(single.len(), 1);
  assert!(single.contains(&kp1.public_key().key_id()));
}
#[test]
fn envelope_and_manifest_canonical_ml_dsa_65_signatures_enforce_integrity() {
  let kp = MlDsa65Keypair::from_seed(&[0x33u8; ML_DSA_65_SEED_LEN]);
  let wasm = b"\0asm\x01\x00\x00\x00test-module";
  let (digest, store, empty_store) = (blake3_hash(wasm), TrustStore::new().with_key(kp.public_key().clone()), TrustStore::new());
  let env = sign_wasm_artifact(kp.secret_key(), wasm, Some("demo-plugin".into()), None).unwrap();
  let wire = encode_wasm_envelope(&env).unwrap();
  let decoded = decode_wasm_envelope(&wire).unwrap();
  assert_eq!(decoded, env);
  let verified = verify_wasm_envelope(&store, wasm, &decoded, Some("demo-plugin"), None).unwrap();
  assert_eq!((verified.digest, verified.signer_key_id), (digest, Some(kp.public_key().key_id())));
  assert!(
    matches!(verify_wasm_envelope(&store, wasm, &decoded, Some("other-plugin"), None), Err(WasmHostError::PluginNameMismatch { ref expected, actual: Some(ref a) }) if expected == "other-plugin" && a == "demo-plugin")
  );
  let unnamed = sign_wasm_artifact(kp.secret_key(), wasm, None, None).unwrap();
  assert!(matches!(verify_wasm_envelope(&store, wasm, &unnamed, Some("demo-plugin"), None), Err(WasmHostError::PluginNameMismatch { ref expected, actual: None }) if expected == "demo-plugin"));
  assert!(verify_wasm_envelope(&store, wasm, &unnamed, None, None).is_ok());
  assert!(matches!(verify_wasm_envelope(&store, b"\0asm\x01\x00\x00\x00tampered", &decoded, None, None), Err(WasmHostError::DigestMismatch { .. })));
  assert!(matches!(verify_wasm_envelope(&empty_store, wasm, &decoded, Some("demo-plugin"), None), Err(WasmHostError::UntrustedKey { .. })));
  assert!(matches!(verify_wasm_envelope(&store, wasm, &corrupt_sig(&decoded), Some("demo-plugin"), None), Err(WasmHostError::InvalidSignature { .. })));
  let mut with_trailing = wire;
  with_trailing.push(0x42);
  assert!(matches!(decode_wasm_envelope(&with_trailing), Err(WasmHostError::InvalidSignatureEnvelope { .. })));
  let base_manifest = |inj: [&str; 2], evs: [&str; 2]| {
    WasmPluginManifest::new("alpha-plugin")
      .with_inject(inj)
      .with_allowed_events(evs)
      .with_allowed_outbound_hosts(["https://api.example.com"])
      .with_allowed_env(["APP_ENV"])
      .with_allowed_kv_stores(["cache"])
      .with_allowed_variables(["region"])
      .with_fs_root("data")
      .with_limits(WasmManifestLimits { max_memory_bytes: Some(4 * 1024 * 1024), initial_fuel: Some(500_000), ..Default::default() })
  };
  let (m1, m2) = (base_manifest(["kv", "logger"], ["evt.b", "evt.a"]), base_manifest(["logger", "kv"], ["evt.a", "evt.b"]));
  assert_eq!(manifest_canonical_digest(&m1), manifest_canonical_digest(&m2));
  let m_env = sign_wasm_artifact(kp.secret_key(), wasm, Some(m1.name.clone()), Some(&m1)).unwrap();
  assert!(verify_wasm_envelope(&store, wasm, &m_env, Some(&m1.name), Some(&m1)).is_ok());
  assert!(verify_wasm_envelope(&store, wasm, &m_env, Some(&m2.name), Some(&m2)).is_ok());
  assert_eq!(verify_wasm_envelope_with_digest_at(&store, digest, &m_env, Some(&m1.name), Some(&m1), 1_000).unwrap().signer_key_id, Some(kp.public_key().key_id()));
  assert!(matches!(verify_wasm_envelope_with_digest_at(&store, blake3_hash(b"tampered"), &m_env, Some(&m1.name), Some(&m1), 1_000), Err(WasmHostError::DigestMismatch { .. })));
  assert!(matches!(verify_wasm_envelope_with_digest_at(&empty_store, digest, &m_env, Some(&m1.name), Some(&m1), 1_000), Err(WasmHostError::UntrustedKey { .. })));
  let mutations: Vec<fn(&mut WasmPluginManifest)> = vec![
    |m| m.name = "beta-plugin".into(),
    |m| _ = m.inject.insert("http".into()),
    |m| _ = m.allowed_events.insert("evt.admin".into()),
    |m| _ = m.allowed_outbound_hosts.insert("https://evil.example.com".into()),
    |m| _ = m.allowed_env.insert("SECRET_KEY".into()),
    |m| _ = m.allowed_kv_stores.insert("secrets".into()),
    |m| _ = m.allowed_variables.insert("token".into()),
    |m| m.fs_root = Some("other".into()),
    |m| m.limits = Some(WasmManifestLimits { max_memory_bytes: Some(8 * 1024 * 1024), initial_fuel: Some(500_000), ..Default::default() }),
  ];
  for mutate in mutations {
    let mut bad = m1.clone();
    mutate(&mut bad);
    let err = verify_wasm_envelope(&store, wasm, &m_env, Some(&bad.name), Some(&bad)).unwrap_err();
    assert!(
      matches!(err, WasmHostError::PluginNameMismatch { .. } | WasmHostError::DigestMismatch { .. } | WasmHostError::InvalidSignature { .. } | WasmHostError::IntegrityMismatch { .. }),
      "unexpected verify error: {err:?}"
    );
  }
  let wrong_ctx = cordis_integrity::SignedEnvelope::sign_deterministic(kp.secret_key(), m_env.version, m_env.body.clone(), |v, k, b| blake3_hash(&encode_postcard(&(v, k, b)).unwrap()), b"").unwrap();
  assert!(matches!(verify_wasm_envelope(&store, wasm, &wrong_ctx, Some(&m1.name), Some(&m1)), Err(WasmHostError::InvalidSignature { .. })));
  assert!(!WASM_SIGNATURE_CONTEXT.is_empty());
  let sa = WasmConfigSchema::new().with_strict(true).with_field("zeta", WasmConfigFieldType::Int, false).with_field("alpha", WasmConfigFieldType::String, true);
  let sb = WasmConfigSchema::new().with_strict(true).with_field("alpha", WasmConfigFieldType::String, true).with_field("zeta", WasmConfigFieldType::Int, false);
  let ma = WasmPluginManifest::new("schema-signed").with_allowed_events(["evt.a"]).with_config_schema(sa);
  let mb = WasmPluginManifest::new("schema-signed").with_allowed_events(["evt.a"]).with_config_schema(sb);
  assert_eq!(manifest_canonical_digest(&ma), manifest_canonical_digest(&mb));
  let s_env = sign_wasm_artifact(kp.secret_key(), wasm, Some(ma.name.clone()), Some(&ma)).unwrap();
  verify_wasm_envelope(&store, wasm, &s_env, Some(&mb.name), Some(&mb)).unwrap();
  let schema_mutations: Vec<fn(&mut WasmPluginManifest)> = vec![
    |m| m.config_schema.as_mut().unwrap().strict = false,
    |m| m.config_schema.as_mut().unwrap().fields.get_mut("alpha").unwrap().field_type = WasmConfigFieldType::Any,
    |m| m.config_schema.as_mut().unwrap().fields.get_mut("alpha").unwrap().required = false,
    |m| _ = m.config_schema.as_mut().unwrap().fields.insert("injected".into(), cordis_package_wasm::WasmConfigFieldSchema::optional(WasmConfigFieldType::Any)),
    |m| m.config_schema.as_mut().unwrap().fields.get_mut("alpha").unwrap().secret = true,
    |m| m.config_schema.as_mut().unwrap().fields.get_mut("alpha").unwrap().default = Some(cordis_spec::ConfigValue::String("bypass".into())),
    |m| m.config_schema = None,
  ];
  for mutate in schema_mutations {
    let mut bad = ma.clone();
    mutate(&mut bad);
    assert!(matches!(verify_wasm_envelope(&store, wasm, &s_env, Some(&bad.name), Some(&bad)), Err(WasmHostError::IntegrityMismatch { .. })));
  }
  let mk_nested = |flip_float: f64, reverse: bool, int_val: i64| {
    let mut pairs = vec![
      ("b".to_owned(), cordis_spec::ConfigValue::Float(flip_float)),
      ("a".to_owned(), cordis_spec::ConfigValue::Array(vec![cordis_spec::ConfigValue::Int(int_val), cordis_spec::ConfigValue::Bool(true)])),
    ];
    if reverse {
      pairs.reverse();
    }
    let mut s = WasmConfigSchema::new();
    s.fields.insert("nested".into(), cordis_package_wasm::WasmConfigFieldSchema::required(WasmConfigFieldType::Object).with_secret(true).with_default(cordis_spec::ConfigValue::object(pairs)));
    WasmPluginManifest::new("nested-default").with_config_schema(s)
  };
  let (mn1, mn2) = (mk_nested(-0.0, false, 1), mk_nested(0.0, true, 1));
  assert_eq!(manifest_canonical_digest(&mn1), manifest_canonical_digest(&mn2));
  let n_sig = sign_wasm_artifact(kp.secret_key(), wasm, Some(mn1.name.clone()), Some(&mn1)).unwrap();
  verify_wasm_envelope(&store, wasm, &n_sig, Some(&mn2.name), Some(&mn2)).unwrap();
  let mn_bad = mk_nested(0.0, false, 2);
  assert!(matches!(verify_wasm_envelope(&store, wasm, &n_sig, Some(&mn_bad.name), Some(&mn_bad)), Err(WasmHostError::IntegrityMismatch { .. })));
}
#[test]
fn wasm_envelope_enforces_wasm_plugin_key_role() {
  let wasm_kp = MlDsa65Keypair::from_seed(&[0x51u8; ML_DSA_65_SEED_LEN]);
  let op_kp = MlDsa65Keypair::from_seed(&[0x52u8; ML_DSA_65_SEED_LEN]);
  let root_kp = MlDsa65Keypair::from_seed(&[0x53u8; ML_DSA_65_SEED_LEN]);
  let cp_kp = MlDsa65Keypair::from_seed(&[0x54u8; ML_DSA_65_SEED_LEN]);
  let none_kp = MlDsa65Keypair::from_seed(&[0x55u8; ML_DSA_65_SEED_LEN]);
  let wasm = b"\0asm\x01\x00\x00\x00role-test-module";
  let digest = blake3_hash(wasm);
  let mut store = TrustStore::new();
  store.insert_with_roles(wasm_kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
  store.insert(op_kp.public_key().clone()).unwrap(); // OPERATIONAL includes WASM_PLUGIN
  store.insert_with_roles(root_kp.public_key().clone(), KeyRoles::ROOT).unwrap();
  store.insert_with_roles(cp_kp.public_key().clone(), KeyRoles::CHECKPOINT).unwrap();
  assert!(matches!(store.insert_with_roles(none_kp.public_key().clone(), KeyRoles::NONE), Err(cordis_integrity::IntegrityError::InvalidKey(_))));
  let sign_for = |kp: &MlDsa65Keypair| {
    let body = WasmArtifactSignatureBody { artifact_digest: digest, plugin_name: Some("role-plugin".into()), manifest_digest: None, not_before: None, expires_at: None };
    cordis_integrity::SignedEnvelope::sign_deterministic(kp.secret_key(), WASM_SIGNATURE_ENVELOPE_VERSION, body, wasm_envelope_signing_payload, WASM_SIGNATURE_CONTEXT).unwrap()
  };
  for kp in [&wasm_kp, &op_kp] {
    let env = sign_for(kp);
    let verified = verify_wasm_envelope_with_digest_at(&store, digest, &env, Some("role-plugin"), None, 1_000).unwrap();
    assert_eq!(verified.signer_key_id, Some(kp.public_key().key_id()));
  }
  for (kp, expected_actual) in [(&root_kp, KeyRoles::ROOT), (&cp_kp, KeyRoles::CHECKPOINT)] {
    let env = sign_for(kp);
    let err = verify_wasm_envelope_with_digest_at(&store, digest, &env, Some("role-plugin"), None, 1_000).unwrap_err();
    assert!(matches!(
      err,
      WasmHostError::UnauthorizedKeyRole { key_id, required, actual }
        if key_id == kp.public_key().key_id() && required == KeyRoles::WASM_PLUGIN && actual == expected_actual
    ));
  }
}
#[cfg(not(target_arch = "wasm32"))]
use crate::common::{
  self, RevTag, TempDir, build_plugin, cfg_val, comp_opts_manifest, compile_bytes, compile_file, default_loader, mount_active, mount_with_manifest, opts_envelope, opts_manifest, permissive_loader,
  sign_bytes, sign_manifest_inline, trusted_loader, with_inline_sig, write_sidecar_sig,
};
#[cfg(not(target_arch = "wasm32"))]
use cordis_core::{Context, FiberOptions, FiberSnapshot, FiberState, Inject};
#[cfg(not(target_arch = "wasm32"))]
use cordis_package_wasm::manifest::{DEFAULT_MAX_SIDECAR_MANIFEST_BYTES, load_wasm_sidecar_manifest_confined};
#[cfg(not(target_arch = "wasm32"))]
use cordis_package_wasm::{
  CompileOptions, ComponentOptions, DEFAULT_MAX_OPEN_HTTP_STREAMS, DEFAULT_MAX_OUTBOUND_HTTP_TIMEOUT_MS, WasmArtifactSignatureBody, WasmCapabilityCeilingPolicy, WasmCapabilitySet,
  WasmPluginAbiVersion, WasmPluginConfig, WasmPluginLoader, WasmPluginObserver, WasmResourceLimits, WasmResourceProfile, WasmRpcCallerContext, WasmRpcService, WasmSource, WasmTrapKind,
  WasmTrustPolicy, WasmWasiPolicy, WasmWasiStdioMode, WireConfigValue, find_wasm_sidecar_manifest, load_wasm_sidecar_manifest, wasm_signature_sidecar_path,
};
#[cfg(not(target_arch = "wasm32"))]
use std::collections::HashSet;
#[cfg(all(unix, not(target_arch = "wasm32")))]
use std::os::unix::fs::symlink;
#[cfg(not(target_arch = "wasm32"))]
use std::path::PathBuf;
#[cfg(not(target_arch = "wasm32"))]
use std::str::FromStr;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::Arc;
#[cfg(not(target_arch = "wasm32"))]
fn v1_byte_bus_wat(host_import: &str) -> String {
  let lifts = common::GUEST_LIFTS_AND_EXPORT_WAT;
  format!(
    r#"(component (import "{host_import}" (instance $host (export "emit" (func (param "topic" string) (param "payload" (list u8)) (result (result u32 (error string))))) (export "subscribe" (func (param "topic" string) (result (result (error string))))) )) (core module $mem_mod (memory (export "memory") 1) (func (export "realloc") (param i32 i32 i32 i32) (result i32) (i32.const 4096))) (core instance $mem_inst (instantiate $mem_mod)) (alias core export $mem_inst "memory" (core memory $memory)) (alias core export $mem_inst "realloc" (core func $realloc)) (core module $impl_mod (import "env" "memory" (memory 1)) (func (export "apply") (param i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256)) (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256)) (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 0)) (i32.store (i32.const 264) (i32.const 0)) (i32.const 256)) (func (export "dispose")) ) (core instance $impl_inst (instantiate $impl_mod (with "env" (instance (export "memory" (memory $memory)))))) {lifts} )"#
  )
}
#[cfg(not(target_arch = "wasm32"))]
fn legacy_lifecycle_wat(version: &str) -> String {
  format!(
    r#"(component (core module $impl_mod (memory (export "memory") 1) (func (export "realloc") (param i32 i32 i32 i32) (result i32) (i32.const 4096)) (func (export "init") (param i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 0)) (i32.store (i32.const 264) (i32.const 0)) (i32.const 256)) (func (export "dispose") (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256)) ) (core instance $impl_inst (instantiate $impl_mod)) (alias core export $impl_inst "memory" (core memory $memory)) (alias core export $impl_inst "realloc" (core func $realloc)) (func $lifted_init (param "config" (list u8)) (result (result (list u8) (error string))) (canon lift (core func $impl_inst "init") (memory $memory) (realloc $realloc))) (func $lifted_dispose (result (result (error string))) (canon lift (core func $impl_inst "dispose") (memory $memory) (realloc $realloc))) (instance $lifecycle_inst (export "init" (func $lifted_init)) (export "dispose" (func $lifted_dispose))) (export "cordis:plugin/lifecycle@{version}" (instance $lifecycle_inst)) )"#
  )
}
#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn loader_accepts_v1_byte_bus_and_rejects_legacy_or_mismatched_abis() {
  let loader = default_loader();
  for v in ["0.1.0", "0.2.0"] {
    let err = compile_bytes(&loader, format!("legacy-{v}"), wat::parse_str(legacy_lifecycle_wat(v)).unwrap(), CompileOptions::default()).await.err().unwrap();
    assert!(err.to_string().contains("cordis:plugin/guest@1.0.0"), "unexpected error for {v}: {err}");
  }
  let compiled = compile_bytes(&loader, "valid-v1", wat::parse_str(v1_byte_bus_wat("cordis:plugin/host@1.0.0")).unwrap(), CompileOptions::default()).await.unwrap();
  assert_eq!(compiled.abi_version(), WasmPluginAbiVersion::V1_0_0);
  let err = compile_bytes(&loader, "mismatched-v1", wat::parse_str(v1_byte_bus_wat("cordis:plugin/events@0.2.0")).unwrap(), CompileOptions::default()).await.err().unwrap();
  let msg = err.to_string();
  assert!(msg.contains("cordis:plugin/events@0.2.0") || msg.contains("import") || msg.contains("ABI"), "unexpected error: {msg}");
}
#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn strict_trust_policy_sidecar_inline_replay_and_e2e_v1_verification() {
  let (dir, wasm) = (TempDir::new("strict-trust"), build_plugin(1));
  let (digest, wasm_path) = (blake3_hash(&wasm), dir.path().join("signed.wasm"));
  let sig_path = wasm_signature_sidecar_path(&wasm_path);
  std::fs::write(&wasm_path, &wasm).unwrap();
  let (trusted_kp, untrusted_kp) = (MlDsa65Keypair::generate().unwrap(), MlDsa65Keypair::generate().unwrap());
  let (trusted_id, loader) = (trusted_kp.public_key().key_id(), trusted_loader(&trusted_kp));
  assert_eq!(loader.trust_policy(), WasmTrustPolicy::Strict);
  assert!(matches!(compile_file(&loader, &wasm_path, CompileOptions::default()).await, Err(WasmHostError::MissingSignature { .. })));
  assert_eq!(loader.ledger_snapshot().iter().next().unwrap().kind, "wasm.rejected");
  assert!(matches!(compile_bytes(&loader, "inline-unsigned", wasm.clone(), CompileOptions::default()).await, Err(WasmHostError::UnsignedPluginRejected { .. })));
  let env = sign_bytes(&trusted_kp, &wasm, Some("signed"));
  write_sidecar_sig(&wasm_path, &env);
  let c1 = compile_file(&loader, &wasm_path, CompileOptions::default()).await.unwrap();
  let c2 = compile_file(&loader, &wasm_path, CompileOptions::default()).await.unwrap();
  assert_eq!((c1.digest(), c1.signer_key_id(), c2.digest(), loader.cached_component_count()), (digest, Some(trusted_id), digest, 1));
  write_sidecar_sig(&wasm_path, &sign_bytes(&untrusted_kp, &wasm, Some("signed")));
  assert!(matches!(compile_file(&loader, &wasm_path, CompileOptions::default()).await, Err(WasmHostError::UntrustedKey { .. })));
  write_sidecar_sig(&wasm_path, &env);
  let mut tampered = wasm.clone();
  tampered.push(0x00);
  std::fs::write(&wasm_path, &tampered).unwrap();
  assert!(matches!(compile_file(&loader, &wasm_path, CompileOptions::default()).await, Err(WasmHostError::DigestMismatch { .. })));
  std::fs::write(&wasm_path, &wasm).unwrap();
  std::fs::write(&sig_path, b"not-valid-postcard").unwrap();
  assert!(matches!(compile_file(&loader, &wasm_path, CompileOptions::default()).await, Err(WasmHostError::InvalidSignatureEnvelope { .. })));
  write_sidecar_sig(&wasm_path, &corrupt_sig(&env));
  assert!(matches!(compile_file(&loader, &wasm_path, CompileOptions::default()).await, Err(WasmHostError::InvalidSignature { .. })));
  assert!(loader.verify_ledger().is_ok() && loader.ledger_len() >= 6);
  let env_a = sign_bytes(&trusted_kp, &wasm, Some("plugin-a"));
  assert!(compile_bytes(&loader, "plugin-a", wasm.clone(), opts_envelope(env_a.clone())).await.is_ok());
  let before = loader.ledger_len();
  assert!(
    matches!(compile_bytes(&loader, "plugin-b", wasm.clone(), opts_envelope(env_a)).await, Err(WasmHostError::PluginNameMismatch { ref expected, actual: Some(ref a) }) if expected == "plugin-b" && a == "plugin-a")
  );
  let unnamed = sign_bytes(&trusted_kp, &wasm, None);
  assert!(matches!(compile_bytes(&loader, "plugin-a", wasm.clone(), opts_envelope(unnamed)).await, Err(WasmHostError::PluginNameMismatch { ref expected, actual: None }) if expected == "plugin-a"));
  assert_eq!(loader.ledger_len(), before + 2);
  let (dev_loader, pin) = (default_loader(), WasmPluginManifest::new("pinned").with_expected_blake3(digest.to_hex()));
  let compiled_v1 = compile_bytes(&dev_loader, "pinned", wasm.clone(), opts_manifest(pin.clone())).await.unwrap();
  assert!(matches!(compile_bytes(&dev_loader, "pinned", build_plugin(2), opts_manifest(pin)).await, Err(WasmHostError::DigestMismatch { .. })));
  let (ctx, comp) = (Context::new(), dev_loader.into_component(compiled_v1, ComponentOptions::default()).unwrap());
  let fiber = ctx.use_component_with(comp, Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
  assert_eq!(fiber.settle().await, FiberSnapshot::Active);
  let _ = fiber.dispose().await;
  let kinds: HashSet<String> = dev_loader.ledger_snapshot().iter().map(|e| e.kind.clone()).collect();
  assert!(kinds.contains("wasm.load.unsigned") && kinds.contains("wasm.rejected") && kinds.contains("wasm.unload"));
  let base_m = WasmPluginManifest::new("least-priv").with_inject(["logger"]).with_allowed_events(["status.ping"]).with_fs_root("sandbox");
  let signed_m = with_inline_sig(&trusted_kp, &wasm, base_m);
  assert!(matches!(compile_bytes(&dev_loader, &signed_m.name, wasm.clone(), opts_manifest(signed_m.clone())).await, Err(WasmHostError::UntrustedKey { .. })));
  assert!(matches!(compile_file(&dev_loader, &wasm_path, opts_manifest(signed_m.clone())).await, Err(WasmHostError::UntrustedKey { .. })));
  compile_bytes(&loader, &signed_m.name, wasm.clone(), opts_manifest(signed_m.clone())).await.unwrap();
  compile_file(&loader, &wasm_path, opts_manifest(signed_m.clone())).await.unwrap();
  let mut renamed = signed_m.clone();
  renamed.name = "admin-plugin".into();
  assert!(matches!(compile_bytes(&loader, &renamed.name, wasm.clone(), opts_manifest(renamed.clone())).await, Err(WasmHostError::IntegrityMismatch { .. } | WasmHostError::PluginNameMismatch { .. })));
  assert!(matches!(compile_file(&loader, &wasm_path, opts_manifest(renamed)).await, Err(WasmHostError::IntegrityMismatch { .. } | WasmHostError::PluginNameMismatch { .. })));
  let mut escalated = signed_m.clone();
  escalated.allowed_env.insert("AWS_SECRET_ACCESS_KEY".into());
  assert!(matches!(compile_bytes(&loader, &escalated.name, wasm.clone(), opts_manifest(escalated.clone())).await, Err(WasmHostError::IntegrityMismatch { .. })));
  assert!(matches!(compile_file(&loader, &wasm_path, opts_manifest(escalated)).await, Err(WasmHostError::IntegrityMismatch { .. })));
  let e2e_bytes = std::fs::read(common::compiled_e2e_guest_wasm()).unwrap();
  let (e2e_digest, e2e_path) = (blake3_hash(&e2e_bytes), dir.path().join("e2e_v1.wasm"));
  std::fs::write(&e2e_path, &e2e_bytes).unwrap();
  assert!(matches!(compile_file(&loader, &e2e_path, CompileOptions::default()).await, Err(WasmHostError::MissingSignature { .. })));
  write_sidecar_sig(&e2e_path, &sign_bytes(&trusted_kp, &e2e_bytes, Some("e2e_v1")));
  let e2e_m = with_inline_sig(&trusted_kp, &e2e_bytes, WasmPluginManifest::new("e2e_v1").with_expected_blake3(e2e_digest.to_hex()));
  let c_e2e = compile_file(&loader, &e2e_path, opts_manifest(e2e_m)).await.unwrap();
  assert_eq!((c_e2e.abi_version(), c_e2e.digest(), c_e2e.signer_key_id()), (WasmPluginAbiVersion::V1_0_0, e2e_digest, Some(trusted_id)));
  assert!(matches!(compile_file(&loader, &e2e_path, opts_manifest(WasmPluginManifest::new("e2e_v1").with_expected_blake3("0".repeat(64)))).await, Err(WasmHostError::DigestMismatch { .. })));
}
#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn manifest_compile_name_fallback_skip_if_digest_and_into_component_trust() {
  let (dir, wasm) = (TempDir::new("manifest-file-strict"), build_plugin(10));
  let (digest, wasm_path) = (blake3_hash(&wasm), dir.path().join("stem-fallback.wasm"));
  let sig_path = wasm_signature_sidecar_path(&wasm_path);
  std::fs::write(&wasm_path, &wasm).unwrap();
  let (kp, other_kp) = (MlDsa65Keypair::generate().unwrap(), MlDsa65Keypair::generate().unwrap());
  let (key_id, loader, dev_loader) = (kp.public_key().key_id(), trusted_loader(&kp).with_module_root(dir.path()), default_loader());
  let (blank_m, txt_path, native_path) = (WasmPluginManifest::new("   ").with_expected_blake3(digest.to_hex()), dir.path().join("not-wasm.txt"), dir.path().join("addon.node"));
  let bad_magic = dir.path().join("bad-magic.wasm");
  std::fs::write(&txt_path, &wasm).unwrap();
  std::fs::write(&native_path, b"fake-native").unwrap();
  std::fs::write(&bad_magic, b"not-a-wasm-header").unwrap();
  assert!(matches!(compile_file(&loader, &txt_path, opts_manifest(blank_m.clone())).await, Err(WasmHostError::InvalidArtifact { .. })));
  assert!(matches!(compile_file(&loader, &native_path, opts_manifest(blank_m.clone())).await, Err(WasmHostError::NativeAddonForbidden { .. })));
  assert!(matches!(compile_file(&loader, &bad_magic, opts_manifest(blank_m.clone())).await, Err(WasmHostError::InvalidArtifact { .. })));
  assert!(matches!(
    compile_file(&loader, &wasm_path, opts_manifest(WasmPluginManifest::new("wrong").with_expected_blake3(blake3_hash(&build_plugin(99)).to_hex()))).await,
    Err(WasmHostError::DigestMismatch { .. })
  ));
  assert!(matches!(compile_file(&loader, &wasm_path, opts_manifest(blank_m.clone())).await, Err(WasmHostError::MissingSignature { .. })));
  std::fs::write(&sig_path, b"corrupt-postcard").unwrap();
  assert!(matches!(compile_file(&loader, &wasm_path, opts_manifest(blank_m.clone())).await, Err(WasmHostError::InvalidSignatureEnvelope { .. })));
  write_sidecar_sig(&wasm_path, &sign_bytes(&kp, &wasm, None));
  assert!(
    matches!(compile_file(&loader, &wasm_path, opts_manifest(WasmPluginManifest::new("my-plugin"))).await, Err(WasmHostError::PluginNameMismatch { ref expected, actual: None }) if expected == "my-plugin")
  );
  let bound = sign_bytes(&kp, &wasm, Some("stem-fallback"));
  write_sidecar_sig(&wasm_path, &bound);
  let c_file = compile_file(&loader, &wasm_path, opts_manifest(blank_m.clone())).await.unwrap();
  assert_eq!((c_file.name(), c_file.digest(), c_file.signer_key_id()), ("stem-fallback", digest, Some(key_id)));
  assert!(loader.compile(WasmSource::File(wasm_path.clone()), CompileOptions { manifest: Some(blank_m.clone()), skip_if_digest: Some(digest), ..Default::default() }).await.unwrap().is_none());
  let untrusted_loader = trusted_loader(&other_kp).with_module_root(dir.path());
  assert!(matches!(
    untrusted_loader.compile(WasmSource::File(wasm_path.clone()), CompileOptions { manifest: Some(blank_m.clone()), skip_if_digest: Some(digest), ..Default::default() }).await,
    Err(WasmHostError::UntrustedKey { .. })
  ));
  write_sidecar_sig(&wasm_path, &corrupt_sig(&bound));
  assert!(matches!(
    loader.compile(WasmSource::File(wasm_path.clone()), CompileOptions { manifest: Some(blank_m.clone()), skip_if_digest: Some(digest), ..Default::default() }).await,
    Err(WasmHostError::InvalidSignature { .. })
  ));
  std::fs::remove_file(&sig_path).unwrap();
  assert!(
    matches!(compile_bytes(&loader, &blank_m.name, wasm.clone(), opts_manifest(blank_m.clone())).await, Err(WasmHostError::UnsignedPluginRejected { ref plugin_name }) if plugin_name == "wasm-plugin")
  );
  let inline_m = with_inline_sig(&kp, &wasm, WasmPluginManifest::new("").with_expected_blake3(digest.to_hex()));
  assert_eq!(compile_file(&loader, &wasm_path, opts_manifest(inline_m.clone())).await.unwrap().name(), "stem-fallback");
  let c_bytes = compile_bytes(&loader, "", wasm.clone(), opts_manifest(inline_m)).await.unwrap();
  assert_eq!((c_bytes.name(), c_bytes.signer_key_id()), ("wasm-plugin", Some(key_id)));
  let c_dev = compile_bytes(&dev_loader, blank_m.name.clone(), wasm.clone(), opts_manifest(blank_m)).await.unwrap();
  assert_eq!((c_dev.name(), c_dev.signer_key_id()), ("wasm-plugin", None));
  let d2 = blake3_hash(&build_plugin(82));
  let bad_pin = with_inline_sig(&kp, &wasm, WasmPluginManifest::new("pin-test").with_expected_blake3(d2.to_hex()));
  assert!(matches!(loader.into_component(c_file.clone(), comp_opts_manifest(bad_pin, None)), Err(WasmHostError::DigestMismatch { expected, actual }) if expected == d2 && actual == digest));
  assert!(matches!(
    dev_loader.into_component(c_dev.clone(), comp_opts_manifest(WasmPluginManifest::new("pin-dev").with_expected_blake3(d2.to_hex()), None)),
    Err(WasmHostError::DigestMismatch { .. })
  ));
  let ov = WasmPluginManifest::new("trust-test").with_inject(["kv"]).with_allowed_events(["evt.a"]);
  assert!(matches!(loader.into_component(c_file.clone(), comp_opts_manifest(ov.clone(), None)), Err(WasmHostError::UnsignedPluginRejected { ref plugin_name }) if plugin_name == "trust-test"));
  assert!(matches!(loader.into_component(c_dev.clone(), comp_opts_manifest(WasmPluginManifest::new(""), None)), Err(WasmHostError::UnsignedPluginRejected { .. })));
  assert!(matches!(
    loader.into_component(c_file.clone(), comp_opts_manifest(ov.clone().with_signature(corrupt_sig(&sign_manifest_inline(&kp, &wasm, &ov))), None)),
    Err(WasmHostError::InvalidSignature { .. } | WasmHostError::IntegrityMismatch { .. })
  ));
  assert!(matches!(
    loader.into_component(c_file.clone(), comp_opts_manifest(with_inline_sig(&other_kp, &wasm, ov.clone()), None)),
    Err(WasmHostError::UntrustedKey { .. } | WasmHostError::IntegrityMismatch { .. })
  ));
  let plain_pin = WasmPluginManifest::new("stem-fallback").with_expected_blake3(digest.to_hex());
  assert!(loader.into_component(c_file.clone(), comp_opts_manifest(plain_pin, None)).is_ok());
  let valid_ov = with_inline_sig(&kp, &wasm, ov);
  assert!(loader.clone().into_component(c_file.clone(), comp_opts_manifest(valid_ov.clone(), None)).is_ok());
  assert!(loader.into_component(c_dev, comp_opts_manifest(valid_ov.clone(), None)).is_ok());
  assert!(matches!(untrusted_loader.into_component(c_file, comp_opts_manifest(valid_ov, None)), Err(WasmHostError::UntrustedKey { .. })));
  assert!(loader.verify_ledger().is_ok());
}
#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn signature_validity_windows_and_trust_gated_passthrough_fallback() {
  let kp = MlDsa65Keypair::from_seed(&[0x77u8; ML_DSA_65_SEED_LEN]);
  let wasm = common::build_static_plugin_wasm(b"win-plugin", b"ok");
  let (digest, store) = (blake3_hash(&wasm), TrustStore::new().with_key(kp.public_key().clone()));
  assert!(matches!(
    sign_wasm_artifact_with_window(kp.secret_key(), &wasm, Some("win-plugin".into()), None, Some(2_001), Some(2_000)),
    Err(WasmHostError::InvalidSignatureEnvelope { ref reason }) if reason.contains("inverted")
  ));
  let env = sign_wasm_artifact_with_window(kp.secret_key(), &wasm, Some("win-plugin".into()), None, Some(1_000), Some(2_000)).unwrap();
  assert_eq!(decode_wasm_envelope(&encode_wasm_envelope(&env).unwrap()).unwrap(), env);
  for t in [1_000, 1_500, 2_000] {
    verify_wasm_envelope_with_digest_at(&store, digest, &env, Some("win-plugin"), None, t).unwrap();
  }
  assert!(matches!(verify_wasm_envelope_with_digest_at(&store, digest, &env, Some("win-plugin"), None, 999), Err(WasmHostError::SignatureNotYetValid { not_before: 1_000, now: 999, .. })));
  assert!(matches!(verify_wasm_envelope_with_digest_at(&store, digest, &env, Some("win-plugin"), None, 2_001), Err(WasmHostError::SignatureExpired { expires_at: 2_000, now: 2_001, .. })));
  let mut w_store = TrustStore::new();
  w_store.insert_with_window(kp.public_key().clone(), Some(1_200), Some(1_800)).unwrap();
  verify_wasm_envelope_with_digest_at(&w_store, digest, &env, Some("win-plugin"), None, 1_500).unwrap();
  assert!(matches!(verify_wasm_envelope_with_digest_at(&w_store, digest, &env, Some("win-plugin"), None, 1_199), Err(WasmHostError::SignatureNotYetValid { not_before: 1_200, .. })));
  assert!(matches!(verify_wasm_envelope_with_digest_at(&w_store, digest, &env, Some("win-plugin"), None, 1_801), Err(WasmHostError::SignatureExpired { expires_at: 1_800, .. })));
  let mut t_exp = env.clone();
  t_exp.body.expires_at = Some(9_999);
  assert!(matches!(verify_wasm_envelope_with_digest_at(&store, digest, &t_exp, Some("win-plugin"), None, 1_500), Err(WasmHostError::InvalidSignature { .. })));
  let mut t_nb = env.clone();
  t_nb.body.not_before = Some(500);
  assert!(matches!(verify_wasm_envelope_with_digest_at(&store, digest, &t_nb, Some("win-plugin"), None, 1_500), Err(WasmHostError::InvalidSignature { .. })));
  let mut t_inv = env.clone();
  t_inv.body.not_before = Some(3_000);
  t_inv.body.expires_at = Some(2_000);
  assert!(matches!(decode_wasm_envelope(&encode_wasm_envelope(&t_inv).unwrap()), Err(WasmHostError::InvalidSignatureEnvelope { ref reason }) if reason.contains("inverted")));
  assert!(matches!(verify_wasm_envelope_with_digest_at(&store, digest, &t_inv, Some("win-plugin"), None, 2_500), Err(WasmHostError::InvalidSignatureEnvelope { .. })));
  let (loader, future_ts) = (WasmPluginLoader::with_defaults().unwrap().with_trust_store(store), u64::MAX - 10);
  let exp_env = sign_wasm_artifact_with_window(kp.secret_key(), &wasm, Some("exp".into()), None, Some(1), Some(2)).unwrap();
  let fut_env = sign_wasm_artifact_with_window(kp.secret_key(), &wasm, Some("fut".into()), None, Some(future_ts), None).unwrap();
  assert!(matches!(compile_bytes(&loader, "exp", wasm.clone(), opts_envelope(exp_env)).await, Err(WasmHostError::SignatureExpired { expires_at: 2, .. })));
  assert!(matches!(compile_bytes(&loader, "fut", wasm.clone(), opts_envelope(fut_env)).await, Err(WasmHostError::SignatureNotYetValid { not_before, .. }) if not_before == future_ts));
  assert!(loader.ledger_len() >= 2);
  let (fallback, base_m) = (WasmCapabilitySet::deny_all().with_allowed_inject(["safe"]), WasmPluginManifest::new("windowed-pt").with_inject(["safe", "privileged"]));
  let pt_loader = |ts: TrustStore| default_loader().with_trust_store(ts).with_capability_ceiling(WasmCapabilityCeilingPolicy::TrustGatedPassthrough { fallback: fallback.clone() });
  let active_pt = pt_loader(TrustStore::new().with_key(kp.public_key().clone()));
  for (nb, exp, is_exp) in [(Some(1), Some(2), true), (Some(future_ts), None, false)] {
    let m = base_m.clone().with_signature(sign_wasm_artifact_with_window(kp.secret_key(), &wasm, Some(base_m.name.clone()), Some(&base_m), nb, exp).unwrap());
    let inj = active_pt.resolve_manifest_inject(&m);
    assert!(inj.contains("safe") && !inj.contains("privileged"));
    let err = compile_bytes(&active_pt, &base_m.name, wasm.clone(), opts_manifest(m)).await.err().unwrap();
    assert!(if is_exp {
      matches!(err, WasmHostError::SignatureExpired { expires_at: 2, .. })
    } else {
      matches!(err, WasmHostError::SignatureNotYetValid { not_before, .. } if not_before == future_ts)
    });
  }
  let valid_m = base_m.clone().with_signature(sign_wasm_artifact_with_window(kp.secret_key(), &wasm, Some(base_m.name.clone()), Some(&base_m), None, None).unwrap());
  for (nb, exp, is_exp) in [(Some(1), Some(2), true), (Some(future_ts), None, false)] {
    let mut ts = TrustStore::new();
    ts.insert_with_window(kp.public_key().clone(), nb, exp).unwrap();
    let l = pt_loader(ts);
    let inj = l.resolve_manifest_inject(&valid_m);
    assert!(inj.contains("safe") && !inj.contains("privileged"));
    let err = compile_bytes(&l, &base_m.name, wasm.clone(), opts_manifest(valid_m.clone())).await.err().unwrap();
    assert!(if is_exp {
      matches!(err, WasmHostError::SignatureExpired { expires_at: 2, .. })
    } else {
      matches!(err, WasmHostError::SignatureNotYetValid { not_before, .. } if not_before == future_ts)
    });
  }
}
#[cfg(not(target_arch = "wasm32"))]
#[test]
fn trust_store_dir_loading_and_wire_sdk_types() {
  use cordis_package_sdk::services::http::{HttpStreamReadRequest, HttpStreamWriteResponse};
  use cordis_package_sdk::services::logger::{LogEntry, LogLevel};
  use cordis_package_sdk::services::server::HttpStreamChunkRequest;
  let temp = TempDir::new("trust-dir-ext");
  let dir = temp.path();
  let (kp1, kp2, kp3) = (MlDsa65Keypair::from_seed(&[0x11u8; ML_DSA_65_SEED_LEN]), MlDsa65Keypair::from_seed(&[0x22u8; ML_DSA_65_SEED_LEN]), MlDsa65Keypair::from_seed(&[0x33u8; ML_DSA_65_SEED_LEN]));
  std::fs::write(dir.join("publisher.pk"), postcard::to_allocvec(kp1.public_key()).unwrap()).unwrap();
  std::fs::write(dir.join("raw.pub"), kp2.public_key().to_bytes()).unwrap();
  std::fs::write(dir.join("release.trust.postcard"), TrustStore::new().with_key(kp3.public_key().clone()).to_postcard().unwrap()).unwrap();
  for ignored in ["secret.key", "plugin.wasm.postcard", "plugin.manifest.postcard", "cordis.ledger.postcard", "misc.postcard"] {
    std::fs::write(dir.join(ignored), b"ignored").unwrap();
  }
  let loaded = cordis_package_wasm::load_trust_store_from_path(dir).unwrap();
  assert_eq!(loaded.len(), 3);
  assert!(loaded.contains(&kp1.public_key().key_id()) && loaded.contains(&kp2.public_key().key_id()) && loaded.contains(&kp3.public_key().key_id()));
  let custom = dir.join("custom.key");
  std::fs::write(&custom, kp2.public_key().to_bytes()).unwrap();
  assert_eq!(cordis_package_wasm::load_trust_store_from_path(&custom).unwrap().len(), 1);
  assert_eq!(cordis_package_wasm::load_trust_store_from_path(&dir.join("release.trust.postcard")).unwrap().len(), 1);
  let cfg = WasmPluginConfig::empty();
  assert!(cfg.as_bytes().is_empty());
  for profile in [WasmResourceProfile::Minimal, WasmResourceProfile::Standard, WasmResourceProfile::Polyglot] {
    let lim = WasmResourceLimits::from_profile(profile);
    assert!(!lim.wasi_allow_stdout && !lim.wasi_allow_stderr && !lim.wasi_allow_env && !lim.wasi_allow_args && !lim.wasi_allow_wall_clock && !lim.wasi_allow_monotonic_clock);
  }
  for max_bytes in [None, Some(0), Some(64), Some(65_536), Some(u32::MAX)] {
    let req = HttpStreamReadRequest { stream_id: 42, max_bytes };
    let bytes = encode_postcard(&req).unwrap();
    assert_eq!(decode_postcard::<HttpStreamReadRequest>(&bytes).unwrap(), req);
    let chunk: HttpStreamChunkRequest = decode_postcard(&bytes).unwrap();
    assert_eq!((chunk.stream_id, chunk.max_bytes), (42, max_bytes));
  }
  assert_eq!(encode_postcard(&HttpStreamReadRequest { stream_id: 1, max_bytes: Some(u32::MAX) }).unwrap(), vec![0x01, 0x01, 0xFF, 0xFF, 0xFF, 0xFF, 0x0F]);
  assert_eq!(encode_postcard(&HttpStreamWriteResponse { written: u32::MAX }).unwrap(), vec![0xFF, 0xFF, 0xFF, 0xFF, 0x0F]);
  for (i, lvl) in [(0u8, LogLevel::Error), (1, LogLevel::Warn), (2, LogLevel::Info), (3, LogLevel::Debug), (4, LogLevel::Trace)] {
    assert_eq!(encode_postcard(&lvl).unwrap(), vec![i]);
    assert_eq!(decode_postcard::<LogLevel>(&[i]).unwrap(), lvl);
  }
  assert!(LogLevel::Error < LogLevel::Warn && LogLevel::Warn < LogLevel::Info && LogLevel::Info < LogLevel::Debug && LogLevel::Debug < LogLevel::Trace);
  for entry in [
    LogEntry::new(LogLevel::Info, "mod::a", "custom"),
    LogEntry::error("mod::err", "boom").field("code", "500"),
    LogEntry::warn("mod::warn", "slow").fields([("ms", "120"), ("path", "/api")]),
    LogEntry::debug("mod::dbg", "detail").field("step", "2"),
    LogEntry::trace("mod::trace", "verbose").field("k1", "v1").fields([("k2", "v2"), ("k3", "v3")]),
  ] {
    assert_eq!(decode_postcard::<LogEntry>(&encode_postcard(&entry).unwrap()).unwrap(), entry);
  }
}
#[cfg(all(unix, not(target_arch = "wasm32")))]
#[test]
fn safe_open_confinement_symlinks_fifo_and_modes() {
  use cordis_package_wasm::safe_open::{
    SafeOpenOptions, create_dir_all_leaf_nofollow, create_dir_all_nofollow, open_dir_nofollow, open_file_leaf_nofollow, open_file_nofollow, open_file_nofollow_in, open_file_nofollow_in_dir,
  };
  use std::io::{self, Read, Write};
  use std::os::unix::fs::PermissionsExt;
  use std::path::Path;
  use std::process::Command;
  let dir = TempDir::new("safe-open-unit");
  let nested = dir.path().join("a/b/c");
  let (nested_dir, file_path) = (create_dir_all_nofollow(&nested, Some(0o700)).unwrap(), nested.join("payload.bin"));
  open_file_nofollow(&file_path, SafeOpenOptions::write_create_new()).unwrap().write_all(b"hello-safe-open").unwrap();
  for mut f in [
    open_file_nofollow_in_dir(&nested_dir, Path::new("payload.bin"), SafeOpenOptions::read_only()).unwrap(),
    open_file_nofollow_in(&nested, Path::new("payload.bin"), SafeOpenOptions::read_only()).unwrap(),
  ] {
    let mut buf = Vec::new();
    f.read_to_end(&mut buf).unwrap();
    assert_eq!(buf, b"hello-safe-open");
  }
  let reopened = open_dir_nofollow(&nested).unwrap();
  assert_eq!(open_file_nofollow_in_dir(&reopened, Path::new("../c/payload.bin"), SafeOpenOptions::read_only()).unwrap_err().kind(), io::ErrorKind::InvalidInput);
  let (link_path, dir_link) = (nested.join("link.bin"), dir.path().join("link-dir"));
  symlink(&file_path, &link_path).unwrap();
  symlink(&nested, &dir_link).unwrap();
  let assert_nofollow_err = |err: io::Error| {
    assert!(err.kind() == io::ErrorKind::InvalidInput || format!("{:?}", err.kind()) == "FilesystemLoop", "expected FilesystemLoop or InvalidInput, got: {err:?}");
  };
  assert_nofollow_err(open_file_nofollow(&link_path, SafeOpenOptions::read_only()).unwrap_err());
  assert_nofollow_err(open_file_nofollow_in_dir(&reopened, Path::new("link.bin"), SafeOpenOptions::read_only()).unwrap_err());
  assert_nofollow_err(open_dir_nofollow(&dir_link).unwrap_err());
  assert_nofollow_err(open_file_nofollow(&dir_link.join("payload.bin"), SafeOpenOptions::read_only()).unwrap_err());
  for abs in [Path::new("/etc/passwd"), file_path.as_path()] {
    assert_eq!(open_file_nofollow_in(&nested, abs, SafeOpenOptions::read_only()).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    assert_eq!(open_file_nofollow_in_dir(&reopened, abs, SafeOpenOptions::read_only()).unwrap_err().kind(), io::ErrorKind::InvalidInput);
  }
  for bad in [Path::new(""), Path::new("."), Path::new(".."), Path::new("sub/"), Path::new("sub/."), Path::new("sub/..")] {
    assert_eq!(open_file_nofollow(&nested.join(bad), SafeOpenOptions::read_only()).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    assert_eq!(open_file_nofollow_in(&nested, bad, SafeOpenOptions::read_only()).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    assert_eq!(open_file_nofollow_in_dir(&reopened, bad, SafeOpenOptions::read_only()).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    assert_eq!(open_file_leaf_nofollow(&nested.join(bad), SafeOpenOptions::read_only()).unwrap_err().kind(), io::ErrorKind::InvalidInput);
  }
  let fifo = nested.join("pipe.fifo");
  assert!(Command::new("mkfifo").arg(&fifo).status().unwrap().success());
  let sub_dir = nested.join("subdir");
  std::fs::create_dir(&sub_dir).unwrap();
  for (p, rel) in [(fifo.as_path(), Path::new("pipe.fifo")), (sub_dir.as_path(), Path::new("subdir"))] {
    assert_eq!(open_file_nofollow(p, SafeOpenOptions::read_only()).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    assert_eq!(open_file_nofollow_in(&nested, rel, SafeOpenOptions::read_only()).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    assert_eq!(open_file_nofollow_in_dir(&reopened, rel, SafeOpenOptions::read_only()).unwrap_err().kind(), io::ErrorKind::InvalidInput);
    assert_eq!(open_file_leaf_nofollow(p, SafeOpenOptions::read_only()).unwrap_err().kind(), io::ErrorKind::InvalidInput);
  }
  let real_target = dir.path().join("real-target");
  std::fs::create_dir(&real_target).unwrap();
  std::fs::write(real_target.join("secret.txt"), b"secret").unwrap();
  let nested_dir_link = nested.join("sub-link");
  symlink(&real_target, &nested_dir_link).unwrap();
  assert_nofollow_err(open_file_nofollow(&nested_dir_link.join("secret.txt"), SafeOpenOptions::read_only()).unwrap_err());
  assert_nofollow_err(open_file_nofollow_in(&nested, Path::new("sub-link/secret.txt"), SafeOpenOptions::read_only()).unwrap_err());
  assert_nofollow_err(open_file_nofollow_in_dir(&reopened, Path::new("sub-link/secret.txt"), SafeOpenOptions::read_only()).unwrap_err());
  let log_path = nested.join("append.log");
  open_file_nofollow(&log_path, SafeOpenOptions::append_create().with_mode(0o600)).unwrap().write_all(b"line1\n").unwrap();
  assert_eq!(std::fs::metadata(&log_path).unwrap().permissions().mode() & 0o777, 0o600);
  open_file_nofollow(&log_path, SafeOpenOptions::append_create()).unwrap().write_all(b"line2\n").unwrap();
  assert_eq!(std::fs::read(&log_path).unwrap(), b"line1\nline2\n");
  let mut via_anc = Vec::new();
  open_file_leaf_nofollow(&dir_link.join("payload.bin"), SafeOpenOptions::read_only()).unwrap().read_to_end(&mut via_anc).unwrap();
  assert_eq!(via_anc, b"hello-safe-open");
  assert_nofollow_err(open_file_leaf_nofollow(&link_path, SafeOpenOptions::read_only()).unwrap_err());
  assert_nofollow_err(open_file_leaf_nofollow(&dir_link.join("link.bin"), SafeOpenOptions::read_only()).unwrap_err());
  let _cap = create_dir_all_leaf_nofollow(&dir_link.join("new-sub/deep"), Some(0o700)).unwrap();
  assert!(nested.join("new-sub/deep").is_dir());
  assert_nofollow_err(create_dir_all_leaf_nofollow(&dir_link, None).unwrap_err());
  let dangling = nested.join("dangling-dir-link");
  symlink(dir.path().join("nonexistent-target"), &dangling).unwrap();
  assert_nofollow_err(create_dir_all_leaf_nofollow(&dangling, None).unwrap_err());
  assert_nofollow_err(create_dir_all_leaf_nofollow(&dangling.join("child"), None).unwrap_err());
  assert_eq!(create_dir_all_leaf_nofollow(Path::new(""), None).unwrap_err().kind(), io::ErrorKind::InvalidInput);
  assert_eq!(create_dir_all_leaf_nofollow(&nested.join("missing/../escape"), None).unwrap_err().kind(), io::ErrorKind::InvalidInput);
  assert!(matches!(create_dir_all_leaf_nofollow(&file_path, None).unwrap_err().kind(), io::ErrorKind::NotADirectory | io::ErrorKind::AlreadyExists | io::ErrorKind::InvalidInput));
}
#[cfg(not(target_arch = "wasm32"))]
#[test]
fn manifest_limits_profiles_wasi_policy_and_unknown_field_denial() {
  let (minimal, standard) = (WasmResourceLimits::from_profile(WasmResourceProfile::Minimal), WasmResourceLimits::from_profile(WasmResourceProfile::Standard));
  let polyglot = WasmResourceLimits::from_profile(WasmResourceProfile::Polyglot);
  assert_eq!(minimal, WasmResourceLimits::default());
  assert_eq!((minimal.max_memory_bytes, minimal.max_wasm_module_bytes, minimal.init_fuel, minimal.initial_fuel), (16 << 20, 32 << 20, Some(10_000_000), Some(10_000_000)));
  assert_eq!((standard.max_memory_bytes, standard.max_wasm_module_bytes, standard.init_fuel, standard.initial_fuel), (64 << 20, 32 << 20, Some(100_000_000), Some(10_000_000)));
  assert_eq!((polyglot.max_memory_bytes, polyglot.max_wasm_module_bytes, polyglot.init_fuel, polyglot.initial_fuel), (256 << 20, 64 << 20, Some(500_000_000), Some(25_000_000)));
  assert_eq!(polyglot.clamp_to(&minimal).max_wasm_module_bytes, 32 << 20);
  for (raw, exp) in [("minimal", WasmResourceProfile::Minimal), ("MINIMAL", WasmResourceProfile::Minimal), ("  Standard  ", WasmResourceProfile::Standard), ("PolyGlot", WasmResourceProfile::Polyglot)]
  {
    assert_eq!(WasmResourceProfile::parse(raw), Some(exp));
    assert_eq!(WasmResourceProfile::from_str(raw).unwrap(), exp);
    assert_eq!(decode_postcard::<WasmResourceProfile>(&encode_postcard(&exp).unwrap()).unwrap(), exp);
  }
  assert!(WasmResourceProfile::parse("").is_none());
  assert!(WasmResourceProfile::from_str("turbo").unwrap_err().to_string().contains("turbo"));
  for p in [WasmResourceProfile::Minimal, WasmResourceProfile::Standard, WasmResourceProfile::Polyglot] {
    let l = WasmPluginLoader::with_profile(p).unwrap();
    assert_eq!(l.limits(), &WasmResourceLimits::from_profile(p));
    assert_eq!(
      (l.limits().max_concurrent_instances, l.limits().max_outbound_http_timeout_ms, l.limits().max_open_http_streams),
      (None, DEFAULT_MAX_OUTBOUND_HTTP_TIMEOUT_MS, DEFAULT_MAX_OPEN_HTTP_STREAMS)
    );
  }
  let ceiling = WasmResourceLimits {
    max_memory_bytes: 16 << 20,
    max_table_elements: 2_000,
    max_payload_bytes: 4096,
    max_subscriptions: 16,
    max_provided_services: 4,
    max_active_timers: 8,
    min_timer_interval_ms: 50,
    initial_fuel: Some(100_000),
    dispose_fuel: Some(10_000),
    epoch_deadline: Some(5),
    max_concurrent_instances: Some(4),
    max_outbound_http_timeout_ms: 15_000,
    max_open_http_streams: 4,
    ..Default::default()
  };
  let tighter = WasmManifestLimits {
    max_memory_bytes: Some(4 << 20),
    max_table_elements: Some(500),
    max_payload_bytes: Some(256),
    max_subscriptions: Some(2),
    max_provided_services: Some(2),
    max_active_timers: Some(1),
    min_timer_interval_ms: Some(200),
    initial_fuel: Some(10_000),
    dispose_fuel: Some(1_000),
    epoch_deadline: Some(2),
    ..Default::default()
  };
  let res = ceiling.apply_manifest_limits(&tighter).unwrap();
  assert_eq!((res.max_memory_bytes, res.max_table_elements, res.max_payload_bytes, res.min_timer_interval_ms, res.initial_fuel), (4 << 20, 500, 256, 200, Some(10_000)));
  let looser = WasmManifestLimits {
    max_memory_bytes: Some(128 << 20),
    max_table_elements: Some(99_999),
    max_payload_bytes: Some(1 << 20),
    max_subscriptions: Some(1024),
    max_provided_services: Some(1024),
    max_active_timers: Some(1024),
    min_timer_interval_ms: Some(1),
    initial_fuel: Some(999_999_999),
    dispose_fuel: Some(999_999_999),
    epoch_deadline: Some(100),
    ..Default::default()
  };
  assert_eq!(ceiling.apply_manifest_limits(&looser).unwrap(), ceiling);
  for bad in [
    WasmManifestLimits { max_memory_bytes: Some(0), ..Default::default() },
    WasmManifestLimits { max_payload_bytes: Some(0), ..Default::default() },
    WasmManifestLimits { init_fuel: Some(0), ..Default::default() },
  ] {
    assert!(matches!(ceiling.apply_manifest_limits(&bad), Err(WasmHostError::InvalidManifest(_))));
  }
  let host_fb = WasmResourceLimits { init_fuel: None, initial_fuel: Some(5_000_000), ..Default::default() };
  let fb_loader = WasmPluginLoader::new(host_fb.clone()).unwrap();
  let poly_m = WasmPluginManifest::new("p").with_profile(WasmResourceProfile::Polyglot).with_limits(WasmManifestLimits { init_fuel: Some(900_000_000), ..Default::default() });
  assert_eq!(fb_loader.resolve_manifest_limits(&poly_m).unwrap().effective_init_fuel(), Some(5_000_000));
  assert_eq!(WasmResourceLimits { init_fuel: None, initial_fuel: None, ..Default::default() }.clamp_to(&host_fb).effective_init_fuel(), Some(5_000_000));
  assert_eq!(
    WasmResourceLimits { init_fuel: None, initial_fuel: None, ..Default::default() }.clamp_to(&WasmResourceLimits { init_fuel: None, initial_fuel: None, ..Default::default() }).effective_init_fuel(),
    None
  );
  let d_poly = manifest_canonical_digest(&poly_m);
  let mut mut_p = poly_m.clone();
  mut_p.profile = Some(WasmResourceProfile::Standard);
  assert_ne!(d_poly, manifest_canonical_digest(&mut_p));
  let mut mut_f = poly_m.clone();
  mut_f.limits.as_mut().unwrap().init_fuel = Some(123_456);
  assert_ne!(d_poly, manifest_canonical_digest(&mut_f));
  let kept = WasmResourceLimits { max_outbound_http_timeout_ms: 5_000, max_open_http_streams: 2, ..Default::default() }.clamp_to(&ceiling);
  let p_ctx = WasmRpcCallerContext::for_plugin(42, Arc::new(HashSet::new()), &kept);
  assert_eq!((p_ctx.max_outbound_http_timeout_ms(), p_ctx.max_open_http_streams()), (5_000, 2));
  assert_eq!(
    (WasmRpcCallerContext::host().max_outbound_http_timeout_ms(), WasmRpcCallerContext::host().max_open_http_streams()),
    (DEFAULT_MAX_OUTBOUND_HTTP_TIMEOUT_MS, DEFAULT_MAX_OPEN_HTTP_STREAMS)
  );
  let m = WasmPluginManifest::new("roundtrip")
    .with_inject(["logger"])
    .with_allowed_events(["app:ready"])
    .with_allowed_provides(["custom:echo"])
    .with_fs_root("data/roundtrip")
    .with_expected_blake3("a".repeat(64))
    .with_limits(tighter);
  assert_eq!(decode_postcard::<WasmPluginManifest>(&encode_postcard(&m).unwrap()).unwrap(), m);
  assert!(WasmPluginManifest::default().allowed_events.is_empty() && WasmPluginManifest::default().allowed_provides.is_empty());
  for reserved in [
    cordis_package_sdk::SERVICE_ENV,
    cordis_package_sdk::SERVICE_FS,
    cordis_package_sdk::SERVICE_HTTP,
    cordis_package_sdk::SERVICE_KV,
    cordis_package_sdk::SERVICE_LOGGER,
    cordis_package_sdk::SERVICE_SERVER,
    cordis_package_sdk::SERVICE_SSR,
    cordis_package_sdk::SERVICE_TIMER,
    cordis_package_sdk::SERVICE_VARIABLES,
    "__cordis_internal",
    " kv ",
    "   ",
  ] {
    assert!(matches!(WasmPluginManifest::new("bad").with_allowed_provides([reserved]).validate(), Err(WasmHostError::InvalidManifest(_))));
  }
  for bad_wasi in [
    WasmWasiPolicy::bounded_logger().with_max_stdio_line_bytes(0),
    WasmWasiPolicy::bounded_logger().with_max_stdio_buffer_bytes(0),
    WasmWasiPolicy::bounded_logger().with_max_stdio_line_bytes(1024).with_max_stdio_buffer_bytes(512),
    WasmWasiPolicy::new().with_env("   ", "val"),
    WasmWasiPolicy::new().with_env("BAD=KEY", "val"),
    WasmWasiPolicy::new().with_env("BAD\0KEY", "val"),
    WasmWasiPolicy::new().with_env("OK_KEY", "bad\0val"),
    WasmWasiPolicy::new().with_arg("bad\0arg"),
  ] {
    assert!(matches!(WasmPluginManifest::new("bad-wasi").with_wasi(bad_wasi).validate(), Err(WasmHostError::InvalidManifest(_))));
  }
  let wasi_limits = WasmResourceLimits {
    max_stdio_line_bytes: 256,
    max_stdio_buffer_bytes: 1024,
    max_wasi_env_entries: 2,
    max_wasi_args: 2,
    wasi_allow_stdout: true,
    wasi_allow_stderr: true,
    wasi_allow_env: true,
    wasi_allow_args: true,
    wasi_allow_wall_clock: true,
    wasi_allow_monotonic_clock: false,
    ..Default::default()
  };
  let wasi_host = WasmWasiPolicy::bounded_logger()
    .with_env("ALLOWED_A", "host-a")
    .with_env("ALLOWED_B", "host-b")
    .with_args(["--ok", "--verbose"])
    .with_wall_clock(true)
    .with_monotonic_clock(true)
    .with_max_stdio_line_bytes(128)
    .with_max_stdio_buffer_bytes(512);
  let wasi_loader = WasmPluginLoader::new(wasi_limits).unwrap().with_wasi_policy(wasi_host);
  let esc_m = WasmPluginManifest::new("esc").with_wasi(
    WasmWasiPolicy::bounded_logger()
      .with_env("ALLOWED_A", "plugin-a")
      .with_env("FORBIDDEN", "x")
      .with_args(["--ok", "--bad", "--verbose"])
      .with_wall_clock(true)
      .with_monotonic_clock(true)
      .with_max_stdio_line_bytes(8192)
      .with_max_stdio_buffer_bytes(65536),
  );
  let rw = wasi_loader.resolve_manifest_wasi_policy(&esc_m).unwrap();
  assert_eq!((rw.stdio_mode, rw.allow_wall_clock, rw.allow_monotonic_clock, rw.max_stdio_line_bytes, rw.max_stdio_buffer_bytes), (WasmWasiStdioMode::BoundedLogger, true, false, Some(128), Some(512)));
  assert_eq!(rw.env.get("ALLOWED_A").map(String::as_str), Some("host-a"));
  assert!(!rw.env.contains_key("FORBIDDEN") && rw.args == vec!["--ok", "--verbose"]);
  let ceil_sub = WasmWasiPolicy::bounded_logger().with_env("delta", "a").with_env("bravo", "a").with_env("echo", "a").with_env("alpha", "a");
  let req_env = WasmWasiPolicy::bounded_logger().with_env("zulu", "z").with_env("charlie", "c").with_env("echo", "e").with_env("alpha", "a").with_env("delta", "d").with_env("bravo", "b");
  let mut sorted_keys: Vec<_> = req_env
    .clamp_to(
      &ceil_sub,
      cordis_package_wasm::WasmWasiClampLimits {
        allow_stdout: true,
        allow_stderr: true,
        allow_env: true,
        allow_args: true,
        allow_wall_clock: true,
        allow_monotonic_clock: true,
        max_env_entries: 2,
        max_args: 0,
        max_stdio_line_bytes: 128,
        max_stdio_buffer_bytes: 512,
        ..Default::default()
      },
    )
    .env
    .keys()
    .cloned()
    .collect();
  sorted_keys.sort();
  assert_eq!(sorted_keys, vec!["alpha", "bravo"]);
  use serde::Deserialize;
  use serde::de::value::{Error as ValueDeError, MapDeserializer};
  assert_eq!(WasmPluginManifest::deserialize(MapDeserializer::<_, ValueDeError>::new([("name", "strict-ok")].into_iter())).unwrap().name, "strict-ok");
  assert!(WasmPluginManifest::deserialize(MapDeserializer::<_, ValueDeError>::new([("name", "bad"), ("unknown_capability", "all")].into_iter())).unwrap_err().to_string().contains("unknown field"));
  assert!(WasmArtifactSignatureBody::deserialize(MapDeserializer::<_, ValueDeError>::new([("unexpected_sig_field", "x")].into_iter())).unwrap_err().to_string().contains("unknown field"));
}
#[cfg(not(target_arch = "wasm32"))]
#[test]
fn config_entry_validation_and_sidecar_confinement() {
  let opt = WasmConfigSchema::new()
    .with_field("name", WasmConfigFieldType::String, false)
    .with_field("count", WasmConfigFieldType::Int, false)
    .with_field("ratio", WasmConfigFieldType::Float, false)
    .with_field("amount", WasmConfigFieldType::Number, false)
    .with_field("enabled", WasmConfigFieldType::Bool, false)
    .with_field("tags", WasmConfigFieldType::Array, false)
    .with_field("meta", WasmConfigFieldType::Object, false)
    .with_field("extra", WasmConfigFieldType::Any, false);
  opt.validate_config_value("p", Some(&cfg_val!({}))).unwrap();
  opt
    .validate_config_value(
      "p",
      Some(&cfg_val!({
        "name" => "cordis", "count" => 42i64, "ratio" => 2i64, "amount" => 1.5f64,
        "enabled" => true, "tags" => [], "meta" => { "k" => true }, "extra" => null, "undeclared" => false,
      })),
    )
    .unwrap();
  let strict = WasmConfigSchema::new().with_strict(true).with_field("api_key", WasmConfigFieldType::String, true).with_field("retries", WasmConfigFieldType::Int, false).with_field(
    "nested",
    WasmConfigFieldType::Object,
    false,
  );
  strict.validate_config_value("p", Some(&cfg_val!({ "api_key" => "ok", "retries" => null }))).unwrap();
  for bad in [cfg_val!({}), cfg_val!({ "api_key" => null }), cfg_val!({ "api_key" => "ok", "unknown" => true }), cfg_val!({ "api_key" => "s", "retries" => "nope" }), cfg_val!("not-an-object")] {
    assert!(matches!(strict.validate_config_value("p", Some(&bad)), Err(WasmHostError::InvalidManifest(_))));
  }
  let temp = TempDir::new("sidecar-all");
  let base = temp.path().join("workspace");
  let nested = base.join("plugins");
  std::fs::create_dir_all(&nested).unwrap();
  let wasm = nested.join("demo.wasm");
  std::fs::write(&wasm, b"\0asm\x0d\x00\x01\x00").unwrap();
  assert!(
    find_wasm_sidecar_manifest(&wasm).is_none()
      && load_wasm_sidecar_manifest(&wasm).unwrap().is_none()
      && load_wasm_sidecar_manifest_confined(&wasm, Some(&base), DEFAULT_MAX_SIDECAR_MANIFEST_BYTES).unwrap().is_none()
  );
  let alt = nested.join("demo.manifest.postcard");
  std::fs::write(&alt, encode_postcard(&WasmPluginManifest::new("from-alt")).unwrap()).unwrap();
  assert_eq!(load_wasm_sidecar_manifest_confined(&wasm, Some(&base), DEFAULT_MAX_SIDECAR_MANIFEST_BYTES).unwrap().unwrap().1.name, "from-alt");
  let direct = nested.join("demo.wasm.postcard");
  std::fs::write(&direct, encode_postcard(&WasmPluginManifest::new("from-direct")).unwrap()).unwrap();
  assert_eq!(find_wasm_sidecar_manifest(&wasm), Some(direct.clone()));
  assert_eq!(load_wasm_sidecar_manifest_confined(&PathBuf::from("plugins/demo.wasm"), Some(&base), DEFAULT_MAX_SIDECAR_MANIFEST_BYTES).unwrap().unwrap().1.name, "from-direct");
  std::fs::write(&direct, vec![0xAA; 65]).unwrap();
  assert!(matches!(load_wasm_sidecar_manifest_confined(&wasm, Some(&base), 64), Err(WasmHostError::FileTooLarge { actual_bytes: 65, max_bytes: 64, .. })));
  std::fs::write(&direct, vec![0xBB; DEFAULT_MAX_SIDECAR_MANIFEST_BYTES + 1]).unwrap();
  assert!(matches!(load_wasm_sidecar_manifest_confined(&wasm, Some(&base), DEFAULT_MAX_SIDECAR_MANIFEST_BYTES), Err(WasmHostError::FileTooLarge { .. })));
  assert!(matches!(load_wasm_sidecar_manifest(&wasm), Err(WasmHostError::FileTooLarge { .. })));
  std::fs::write(&direct, b"bad-postcard").unwrap();
  assert!(matches!(load_wasm_sidecar_manifest(&wasm), Err(WasmHostError::InvalidManifest(_))));
  let dir_wasm = base.join("dir.wasm");
  std::fs::write(&dir_wasm, b"\0asm\x0d\x00\x01\x00").unwrap();
  std::fs::create_dir_all(base.join("dir.wasm.postcard")).unwrap();
  assert!(matches!(load_wasm_sidecar_manifest_confined(&dir_wasm, Some(&base), DEFAULT_MAX_SIDECAR_MANIFEST_BYTES), Err(WasmHostError::InvalidManifest(ref m)) if m.contains("regular file")));
  assert!(matches!(load_wasm_sidecar_manifest(&dir_wasm), Err(WasmHostError::InvalidManifest(ref m)) if m.contains("regular file")));
  #[cfg(unix)]
  {
    use cordis_package_wasm::manifest::read_regular_file_bounded_io;
    let outside = temp.path().join("outside");
    std::fs::create_dir_all(&outside).unwrap();
    let outside_target = outside.join("secret.postcard");
    std::fs::write(&outside_target, encode_postcard(&WasmPluginManifest::new("secret")).unwrap()).unwrap();
    let sym_wasm = base.join("sym.wasm");
    std::fs::write(&sym_wasm, b"\0asm\x0d\x00\x01\x00").unwrap();
    symlink(&outside_target, base.join("sym.wasm.postcard")).unwrap();
    assert!(matches!(load_wasm_sidecar_manifest_confined(&sym_wasm, Some(&base), DEFAULT_MAX_SIDECAR_MANIFEST_BYTES), Err(WasmHostError::CapabilityDenied(_))));
    let dang_wasm = base.join("dang.wasm");
    std::fs::write(&dang_wasm, b"\0asm\x0d\x00\x01\x00").unwrap();
    symlink(outside.join("missing.postcard"), base.join("dang.wasm.postcard")).unwrap();
    assert!(matches!(load_wasm_sidecar_manifest_confined(&dang_wasm, Some(&base), DEFAULT_MAX_SIDECAR_MANIFEST_BYTES), Err(WasmHostError::CapabilityDenied(_))));
    assert!(matches!(load_wasm_sidecar_manifest(&dang_wasm), Err(WasmHostError::InvalidManifest(_))));
    let linked_base = temp.path().join("linked-ws");
    symlink(&base, &linked_base).unwrap();
    assert!(matches!(load_wasm_sidecar_manifest_confined(&linked_base.join("plugins/demo.wasm"), Some(&linked_base), DEFAULT_MAX_SIDECAR_MANIFEST_BYTES), Err(WasmHostError::CapabilityDenied(_))));
    assert!(read_regular_file_bounded_io(&linked_base.join("plugins/demo.wasm"), 1024).is_ok());
    assert!(matches!(read_regular_file_bounded_io(&base.join("sym.wasm.postcard"), 1024), Err(WasmHostError::Io { .. })));
  }
}
#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn runtime_enforces_sibling_isolation_config_schema_init_fuel_table_and_instances() {
  let (loader, ctx) = (default_loader().with_allowed_inject(["svc_a", "svc_b"]).with_allowed_events(["a:ping"]), Context::new());
  for svc in ["svc_a", "svc_b"] {
    ctx.provide_named(svc, Arc::new(WasmRpcService::new_sync(svc, |_, p| Ok(p)))).unwrap();
  }
  let m_a = WasmPluginManifest::new("plugin-a").with_inject(["svc_a"]).with_allowed_events(["a:ping"]).with_limits(WasmManifestLimits { max_payload_bytes: Some(64), ..Default::default() });
  let m_b = WasmPluginManifest::new("plugin-b").with_inject(["svc_b"]);
  let cases = [
    (common::build_service_calling_plugin_wasm_with_payload("svc_a", "ping", b"hi", None), m_a.clone(), FiberState::Active),
    (common::build_service_calling_plugin_wasm("svc_b", "ping", None), m_a.clone(), FiberState::Failed),
    (common::build_service_calling_plugin_wasm_with_payload("svc_a", "ping", &[b'x'; 80], None), m_a.clone(), FiberState::Failed),
    (common::build_service_calling_plugin_wasm_with_payload("svc_b", "ping", &[b'x'; 80], None), m_b.clone(), FiberState::Active),
    (common::build_event_pubsub_plugin_wasm("a:ping", "svc_a"), m_a.clone(), FiberState::Active),
    (common::build_event_pubsub_plugin_wasm("a:ping", "svc_a"), m_b.clone(), FiberState::Failed),
  ];
  for (wasm, m, expected) in cases {
    let c = compile_bytes(&loader, &m.name, wasm, opts_manifest(m.clone())).await.unwrap();
    let (f, _) = mount_with_manifest(&ctx, &loader, c, m, WasmPluginConfig::empty(), None).await;
    assert_eq!(f.state(), expected);
    let _ = f.dispose().await;
  }
  let wasm = common::build_static_plugin_wasm(&encode_postcard(&RevTag { rev: 42 }).unwrap(), b"ok");
  let compiled = compile_bytes(&loader, "direct-schema", wasm, CompileOptions::default()).await.unwrap();
  let schema_m = WasmPluginManifest::new("direct-schema").with_config_schema(WasmConfigSchema::new().with_strict(true).with_field("token", WasmConfigFieldType::String, true).with_field(
    "retries",
    WasmConfigFieldType::Int,
    false,
  ));
  let bad_cfgs = [
    WasmPluginConfig::empty(),
    WasmPluginConfig::from_value(&cfg_val!({ "token" => "a", "extra" => true })).unwrap(),
    WasmPluginConfig::from_value(&WireConfigValue::Object(vec![("token".into(), WireConfigValue::String("a".into())), ("retries".into(), WireConfigValue::String("bad".into()))])).unwrap(),
  ];
  for cfg in bad_cfgs {
    let (_, snap) = mount_with_manifest(&ctx, &loader, compiled.clone(), schema_m.clone(), cfg, None).await;
    assert_ne!(snap, FiberSnapshot::Active);
  }
  for ok_cfg in [
    WasmPluginConfig::from_value(&cfg_val!({ "token" => "abc", "retries" => 3i64 })).unwrap(),
    WasmPluginConfig::from_value(&WireConfigValue::Object(vec![("token".into(), WireConfigValue::String("abc".into())), ("retries".into(), WireConfigValue::Int(2))])).unwrap(),
  ] {
    let obs = WasmPluginObserver::new();
    let (f, snap) = mount_with_manifest(&ctx, &loader, compiled.clone(), schema_m.clone(), ok_cfg, Some(obs.clone())).await;
    assert_eq!(snap, FiberSnapshot::Active);
    assert_eq!(obs.latest_handle().unwrap().call_service_bytes("s", "m", &[]).await.unwrap(), b"ok");
    let _ = f.dispose().await;
  }
  let heavy_wasm = common::compile_plugin(
    "heavy init",
    common::PluginSpec {
      apply: "(local $i i32) (local.set $i (i32.const 20000)) (loop $w (local.set $i (i32.sub (local.get $i) (i32.const 1))) (br_if $w (i32.gt_u (local.get $i) (i32.const 0)))) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256)",
      on_event: "(loop $spin (br $spin)) (i32.const 256)",
      ..Default::default()
    },
  );
  let init_loader = permissive_loader(WasmResourceLimits { init_fuel: Some(500_000), initial_fuel: Some(5_000), epoch_deadline: None, epoch_tick_interval: None, ..Default::default() });
  let (f, h, _) = mount_active(&ctx, &init_loader, "heavy", heavy_wasm.clone(), Inject::empty(), None, None).await;
  let ev_err = h.call_event_bytes("ping", &[]).await.unwrap_err();
  assert_eq!(ev_err.trap_kind(), Some(&WasmTrapKind::OutOfFuel { budget: Some(5_000) }));
  f.dispose().await.unwrap();
  let fb_loader = permissive_loader(WasmResourceLimits { init_fuel: None, initial_fuel: Some(5_000), epoch_deadline: None, epoch_tick_interval: None, ..Default::default() });
  let c_fb = compile_bytes(&fb_loader, "heavy-fb", heavy_wasm, CompileOptions::default()).await.unwrap();
  for m in [
    WasmPluginManifest::new("poly-attempt").with_profile(WasmResourceProfile::Polyglot),
    WasmPluginManifest::new("ov-attempt").with_limits(WasmManifestLimits { init_fuel: Some(500_000), ..Default::default() }),
  ] {
    let (_, snap) = mount_with_manifest(&ctx, &fb_loader, c_fb.clone(), m, WasmPluginConfig::empty(), None).await;
    assert!(matches!(snap, FiberSnapshot::Failed { ref reason } if reason.contains("out of fuel") && reason.contains("5000")), "got: {snap:?}");
  }
  let tbl_wasm = common::compile_plugin(
    "table grow",
    common::PluginSpec {
      defs: "(table $tbl 1 funcref)",
      on_call: "(local $d i32) (local $p i32) (local.set $d (i32.load (local.get $payload_ptr))) (local.set $p (table.grow $tbl (ref.null func) (local.get $d))) (i32.store (i32.const 512) (local.get $p)) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 512)) (i32.store (i32.const 264) (i32.const 4)) (i32.const 256)",
      ..Default::default()
    },
  );
  let multi_wat = format!(
    r#"(component (core module $h (func (export "p") (result i32) (i32.const 7))) (core module $m (memory (export "memory") 1) (func (export "realloc") (param i32 i32 i32 i32) (result i32) (i32.const 4096)) (func (export "apply") (param i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256)) (func (export "on-event") (param i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.const 256)) (func (export "on-call") (param i32 i32 i32 i32 i32 i32) (result i32) (i32.store (i32.const 256) (i32.const 0)) (i32.store (i32.const 260) (i32.const 0)) (i32.store (i32.const 264) (i32.const 0)) (i32.const 256)) (func (export "dispose"))) (core instance $h1 (instantiate $h)) (core instance $h2 (instantiate $h)) (core instance $h3 (instantiate $h)) (core instance $impl_inst (instantiate $m)) (alias core export $impl_inst "memory" (core memory $memory)) (alias core export $impl_inst "realloc" (core func $realloc)) {} )"#,
    common::GUEST_LIFTS_AND_EXPORT_WAT
  );
  let multi_wasm = wat::parse_str(&multi_wat).unwrap();
  for pooling in [true, false] {
    let tl = permissive_loader(WasmResourceLimits { max_table_elements: 16, enable_pooling_allocator: pooling, ..Default::default() });
    let (f, h, _) = mount_active(&ctx, &tl, "tbl", tbl_wasm.clone(), Inject::empty(), None, None).await;
    assert_eq!(i32::from_le_bytes(h.call_service_bytes("t", "g", &4u32.to_le_bytes()).await.unwrap().as_slice().try_into().unwrap()), 1);
    assert!(h.call_service_bytes("t", "g", &32u32.to_le_bytes()).await.unwrap_err().is_wasmtime());
    f.dispose().await.unwrap();
    let tight = permissive_loader(WasmResourceLimits { max_instances: 2, enable_pooling_allocator: pooling, ..Default::default() });
    match compile_bytes(&tight, "mi-tight", multi_wasm.clone(), CompileOptions::default()).await {
      Err(e) => assert!(pooling && e.is_wasmtime() && e.to_string().contains("instance")),
      Ok(c) => {
        let f = ctx.use_component_with(tight.into_component(c, ComponentOptions::default()).unwrap(), Arc::new(WasmPluginConfig::empty()), FiberOptions::default()).unwrap();
        assert!(matches!(f.settle().await, FiberSnapshot::Failed { ref reason } if reason.contains("instance") || reason.contains("limit")));
      }
    }
    let wide = permissive_loader(WasmResourceLimits { max_instances: 8, enable_pooling_allocator: pooling, ..Default::default() });
    let (f_w, h_w, _) = mount_active(&ctx, &wide, "mi-wide", multi_wasm.clone(), Inject::empty(), None, None).await;
    assert!(h_w.call_event_bytes("ping", &[]).await.is_ok());
    f_w.dispose().await.unwrap();
  }
}
#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn loader_enforces_wasm_plugin_key_role_end_to_end() {
  let wasm = build_plugin(77);
  let wasm_kp = MlDsa65Keypair::from_seed(&[0x61u8; ML_DSA_65_SEED_LEN]);
  let root_kp = MlDsa65Keypair::from_seed(&[0x62u8; ML_DSA_65_SEED_LEN]);
  let cp_kp = MlDsa65Keypair::from_seed(&[0x63u8; ML_DSA_65_SEED_LEN]);
  let mut store = TrustStore::new();
  store.insert_with_roles(wasm_kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
  store.insert_with_roles(root_kp.public_key().clone(), KeyRoles::ROOT).unwrap();
  store.insert_with_roles(cp_kp.public_key().clone(), KeyRoles::CHECKPOINT).unwrap();
  let (loader, wasm_env) = (WasmPluginLoader::with_defaults().unwrap().with_trust_store(store), sign_bytes(&wasm_kp, &wasm, Some("role-e2e")));
  assert!(compile_bytes(&loader, "role-e2e", wasm.clone(), opts_envelope(wasm_env)).await.is_ok());
  for (kp, expected_actual) in [(&root_kp, KeyRoles::ROOT), (&cp_kp, KeyRoles::CHECKPOINT)] {
    let env = sign_bytes(kp, &wasm, Some("role-e2e"));
    let err = compile_bytes(&loader, "role-e2e", wasm.clone(), opts_envelope(env)).await.err().unwrap();
    assert!(matches!(
      err,
      WasmHostError::UnauthorizedKeyRole { key_id, required, actual }
        if key_id == kp.public_key().key_id() && required == KeyRoles::WASM_PLUGIN && actual == expected_actual
    ));
  }
}
#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn manifest_bound_signature_fails_closed_when_manifest_missing() {
  let wasm = build_plugin(88);
  let digest = blake3_hash(&wasm);
  let kp = MlDsa65Keypair::from_seed(&[0x71u8; ML_DSA_65_SEED_LEN]);
  let mut store = TrustStore::new();
  store.insert_with_roles(kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
  let manifest = WasmPluginManifest::new("bound-plugin").with_allowed_events(["evt.safe"]);
  let bound_env = sign_wasm_artifact(kp.secret_key(), &wasm, Some(manifest.name.clone()), Some(&manifest)).unwrap();
  assert!(bound_env.body.manifest_digest.is_some());
  assert!(matches!(
    verify_wasm_envelope(&store, &wasm, &bound_env, Some(&manifest.name), None),
    Err(WasmHostError::IntegrityMismatch { ref reason, .. }) if reason.contains("manifest_digest") && reason.contains("no manifest was provided")
  ));
  assert!(matches!(
    verify_wasm_envelope_with_digest_at(&store, digest, &bound_env, Some(&manifest.name), None, 1_000),
    Err(WasmHostError::IntegrityMismatch { ref reason, .. }) if reason.contains("manifest_digest")
  ));
  assert!(verify_wasm_envelope(&store, &wasm, &bound_env, Some(&manifest.name), Some(&manifest)).is_ok());
  let loader = WasmPluginLoader::with_defaults().unwrap().with_trust_store(store);
  let err = compile_bytes(&loader, "bound-plugin", wasm.clone(), CompileOptions { envelope: Some(bound_env.clone()), manifest: None, ..Default::default() }).await.err().unwrap();
  assert!(matches!(err, WasmHostError::IntegrityMismatch { ref reason, .. } if reason.contains("manifest_digest")), "unexpected err: {err:?}");
  let temp = TempDir::new("bound-sig-no-manifest");
  let (wasm_path, sig_path) = (temp.path().join("bound-plugin.wasm"), temp.path().join("bound-plugin.wasm.sig"));
  std::fs::write(&wasm_path, &wasm).unwrap();
  std::fs::write(&sig_path, encode_wasm_envelope(&bound_env).unwrap()).unwrap();
  let file_err = loader.compile(WasmSource::File(wasm_path.clone()), CompileOptions::default()).await.err().unwrap();
  assert!(matches!(file_err, WasmHostError::IntegrityMismatch { ref reason, .. } if reason.contains("manifest_digest")), "unexpected file err: {file_err:?}");
  let compiled = loader.compile(WasmSource::File(wasm_path), CompileOptions { manifest: Some(manifest), ..Default::default() }).await.unwrap().unwrap();
  assert_eq!(compiled.name(), "bound-plugin");
}
#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn per_plugin_ceiling_spoofing_signed_rename_trust_store_rotation_and_wasi_none() {
  use std::collections::HashMap;
  let wasm = build_plugin(91);
  let kp_old = MlDsa65Keypair::from_seed(&[0x51u8; ML_DSA_65_SEED_LEN]);
  let kp_new = MlDsa65Keypair::from_seed(&[0x52u8; ML_DSA_65_SEED_LEN]);
  let mut ceilings = HashMap::new();
  ceilings.insert("privileged".to_owned(), WasmCapabilitySet::deny_all().with_allowed_inject(["secret_svc"]));
  ceilings.insert("restricted".to_owned(), WasmCapabilitySet::deny_all().with_allowed_inject(["safe_svc"]));
  let policy = WasmCapabilityCeilingPolicy::PerPlugin { ceilings: Arc::new(ceilings), default: WasmCapabilitySet::deny_all() };
  let unsigned_loader = default_loader().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_capability_ceiling(policy.clone());
  let spoof_manifest = WasmPluginManifest::new("privileged").with_inject(["secret_svc"]);
  let spoof_comp = unsigned_loader.load_bytes("untrusted", wasm.clone(), ComponentOptions::new().with_manifest(spoof_manifest)).await.expect("load unsigned");
  assert!(!spoof_comp.inject_deps().contains("secret_svc"), "unsigned manifest must not inherit privileged PerPlugin ceiling");
  let strict_loader = default_loader().with_trust_store(TrustStore::new().with_key(kp_old.public_key().clone())).with_trust_policy(WasmTrustPolicy::Strict).with_capability_ceiling(policy.clone());
  let mut rename_manifest = WasmPluginManifest::new("restricted").with_inject(["secret_svc", "safe_svc"]);
  let rename_env = sign_wasm_artifact(kp_old.secret_key(), &wasm, Some("restricted".into()), Some(&rename_manifest)).unwrap();
  rename_manifest.signature = Some(rename_env);
  let compiled_renamed = compile_bytes(&strict_loader, "privileged", wasm.clone(), opts_manifest(rename_manifest.clone())).await.expect("compile signed rename");
  assert_eq!(compiled_renamed.name(), "restricted");
  let renamed_comp = strict_loader.into_component(compiled_renamed.clone(), ComponentOptions::new().with_manifest(rename_manifest.clone())).expect("into_component signed rename");
  assert!(renamed_comp.inject_deps().contains("safe_svc"), "renamed plugin should receive its own PerPlugin ceiling");
  assert!(!renamed_comp.inject_deps().contains("secret_svc"), "renamed plugin must not inherit source plugin's privileged ceiling");
  let padded_manifest = WasmPluginManifest::new("  privileged  ").with_inject(["secret_svc"]);
  assert!(strict_loader.resolve_manifest_inject(&padded_manifest).contains("secret_svc"));
  let bad_sig_env = sign_wasm_artifact(kp_new.secret_key(), &wasm, Some("privileged".into()), Some(&padded_manifest)).unwrap();
  let bad_sig_manifest = padded_manifest.with_signature(bad_sig_env);
  assert!(!strict_loader.resolve_manifest_inject(&bad_sig_manifest).contains("secret_svc"), "invalid inline signature must fall back to default ceiling");
  strict_loader.replace_trust_store(TrustStore::new().with_key(kp_new.public_key().clone()));
  let rotated_err = strict_loader.into_component(compiled_renamed, ComponentOptions::new().with_manifest(rename_manifest)).err().expect("old key must be rejected");
  assert!(matches!(rotated_err, WasmHostError::UntrustedKey { .. }), "old key proof must be invalidated after replace_trust_store: {rotated_err:?}");
  let mut new_manifest = WasmPluginManifest::new("restricted").with_inject(["safe_svc"]);
  new_manifest.signature = Some(sign_wasm_artifact(kp_new.secret_key(), &wasm, Some("restricted".into()), Some(&new_manifest)).unwrap());
  let new_comp = strict_loader.load_bytes("restricted", wasm.clone(), ComponentOptions::new().with_manifest(new_manifest)).await.expect("new key accepted after rotation");
  assert!(new_comp.inject_deps().contains("safe_svc"));
  let tmp = TempDir::new("wasi-none-preopen");
  let preopen_policy = WasmWasiPolicy::default().with_read_only_dir(tmp.path().to_string_lossy().into_owned(), "/data");
  let wasi_loader = default_loader().with_wasi_policy(preopen_policy);
  let _no_manifest_comp = wasi_loader.load_bytes("no-manifest", wasm, ComponentOptions::new()).await.expect("wasi: None with preopened_dir");
}
#[cfg(not(target_arch = "wasm32"))]
#[test]
fn decl_wasm_manifest_schema_matches_runtime_signed_manifest_and_rejects_legacy_fields() {
  use cordis_package_wasm::{WasmManifestLimits, decl_wasm_manifest_schema};
  let wasm = build_plugin(92);
  let kp = MlDsa65Keypair::from_seed(&[0x63u8; ML_DSA_65_SEED_LEN]);
  let mut manifest = WasmPluginManifest::new("schema-rt-plugin").with_inject(["logger"]).with_allowed_events(["evt.ok"]);
  manifest.limits = Some(WasmManifestLimits {
    max_memory_bytes: Some(16 * 1024 * 1024),
    max_invocations_per_instance: Some(100),
    max_idle_memory_bytes: Some(8 * 1024 * 1024),
    idle_ttl_ms: Some(30_000),
    ..Default::default()
  });
  manifest.wasi = Some(WasmWasiPolicy::default().with_read_only_dir("/tmp", "/mnt"));
  manifest.signature = Some(sign_wasm_artifact(kp.secret_key(), &wasm, Some("schema-rt-plugin".into()), Some(&manifest)).unwrap());
  fn json_to_config_value(v: serde_json::Value) -> cordis_spec::ConfigValue {
    match v {
      serde_json::Value::Null => cordis_spec::ConfigValue::Null,
      serde_json::Value::Bool(b) => cordis_spec::ConfigValue::Bool(b),
      serde_json::Value::Number(n) => {
        if let Some(i) = n.as_i64() {
          cordis_spec::ConfigValue::Int(i)
        } else if let Some(u) = n.as_u64() {
          cordis_spec::ConfigValue::Int(i64::try_from(u).expect("u64 fits i64"))
        } else {
          cordis_spec::ConfigValue::Float(n.as_f64().unwrap_or(0.0))
        }
      }
      serde_json::Value::String(s) => cordis_spec::ConfigValue::String(s),
      serde_json::Value::Array(arr) => cordis_spec::ConfigValue::Array(arr.into_iter().map(json_to_config_value).collect()),
      serde_json::Value::Object(map) => cordis_spec::ConfigValue::object(map.into_iter().map(|(k, val)| (k, json_to_config_value(val))).collect::<Vec<_>>()),
    }
  }
  let (schema, json_val) = (decl_wasm_manifest_schema(), serde_json::to_value(&manifest).expect("serialize manifest to json"));
  let cfg_val = json_to_config_value(json_val);
  schema.validate(&cfg_val).expect("runtime-valid signed manifest must pass decl_wasm_manifest_schema");
  let bad_limits = json_to_config_value(serde_json::json!({
    "name": "bad-limits",
    "limits": { "max_concurrent_instances": 4 }
  }));
  let bad_limits_err = schema.validate(&bad_limits).unwrap_err().to_string();
  assert!(bad_limits_err.contains("max_concurrent_instances"), "nonexistent max_concurrent_instances must be rejected, got: {bad_limits_err}");
  let bad_sig = json_to_config_value(serde_json::json!({
    "name": "bad-sig",
    "signature": { "algorithm": "ml-dsa-65", "key_id": "abc", "signature": "def" }
  }));
  let bad_sig_err = schema.validate(&bad_sig).unwrap_err().to_string();
  assert!(bad_sig_err.contains("algorithm") || bad_sig_err.contains("signature"), "legacy signature schema must be rejected, got: {bad_sig_err}");
}
#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn wasm_loader_live_trust_revalidation_revocation_expiry_allow_unsigned_and_wasi_none_preopens() {
  use cordis_integrity::KeyRoles;
  let wasm = build_plugin(93);
  let kp_a = MlDsa65Keypair::from_seed(&[0x71u8; ML_DSA_65_SEED_LEN]);
  let kp_b = MlDsa65Keypair::from_seed(&[0x72u8; ML_DSA_65_SEED_LEN]);
  let loader_a = WasmPluginLoader::with_defaults().unwrap().with_trust_store(TrustStore::new().with_key(kp_a.public_key().clone())).with_trust_policy(WasmTrustPolicy::Strict);
  let loader_b = WasmPluginLoader::with_defaults().unwrap().with_trust_store(TrustStore::new().with_key(kp_b.public_key().clone())).with_trust_policy(WasmTrustPolicy::Strict);
  let detached_env = sign_wasm_artifact(kp_a.secret_key(), &wasm, Some("cross-plugin".into()), None).unwrap();
  let compiled_detached = compile_bytes(&loader_a, "cross-plugin", wasm.clone(), opts_envelope(detached_env)).await.expect("compile detached on A");
  let cross_detached_err = loader_b.into_component(compiled_detached.clone(), ComponentOptions::new()).err().expect("B must reject A's detached artifact");
  assert!(matches!(cross_detached_err, WasmHostError::UntrustedKey { .. }), "expected UntrustedKey, got {cross_detached_err:?}");
  let mut signed_manifest = WasmPluginManifest::new("cross-manifest").with_inject(["secret_svc"]);
  signed_manifest.signature = Some(sign_wasm_artifact(kp_a.secret_key(), &wasm, Some("cross-manifest".into()), Some(&signed_manifest)).unwrap());
  let compiled_manifest = compile_bytes(&loader_a, "cross-manifest", wasm.clone(), opts_manifest(signed_manifest.clone())).await.expect("compile signed manifest on A");
  let cross_manifest_err =
    loader_b.into_component(compiled_manifest.clone(), ComponentOptions::new().with_manifest(signed_manifest.clone())).err().expect("B must reject A's signed manifest artifact");
  assert!(matches!(cross_manifest_err, WasmHostError::UntrustedKey { .. }), "expected UntrustedKey, got {cross_manifest_err:?}");
  let mut revoked_store = TrustStore::new().with_key(kp_a.public_key().clone());
  revoked_store.revoke(kp_a.public_key().key_id());
  loader_a.replace_trust_store(revoked_store);
  let ledger_before = loader_a.ledger_len();
  let err_no_manifest = loader_a.into_component(compiled_detached.clone(), ComponentOptions::new()).err().expect("revoked key must reject manifest: None");
  assert!(matches!(err_no_manifest, WasmHostError::RevokedKey { .. }), "expected RevokedKey, got {err_no_manifest:?}");
  let unsigned_manifest = WasmPluginManifest::new("cross-plugin");
  let err_unsigned_manifest = loader_a.into_component(compiled_detached.clone(), ComponentOptions::new().with_manifest(unsigned_manifest)).err().expect("revoked key must reject unsigned manifest");
  assert!(matches!(err_unsigned_manifest, WasmHostError::RevokedKey { .. }), "expected RevokedKey, got {err_unsigned_manifest:?}");
  let err_signed_manifest = loader_a.into_component(compiled_manifest.clone(), ComponentOptions::new().with_manifest(signed_manifest.clone())).err().expect("revoked key must reject signed manifest");
  assert!(matches!(err_signed_manifest, WasmHostError::RevokedKey { .. }), "expected RevokedKey, got {err_signed_manifest:?}");
  assert_eq!(loader_a.ledger_len(), ledger_before + 3, "each revoked rejection must log a wasm.rejected ledger event");
  let mut expired_store = TrustStore::new();
  expired_store.insert_with_window(kp_a.public_key().clone(), Some(1), Some(2)).unwrap();
  loader_a.replace_trust_store(expired_store);
  let err_expired = loader_a.into_component(compiled_detached.clone(), ComponentOptions::new()).err().expect("expired key must reject cached plugin");
  assert!(matches!(err_expired, WasmHostError::SignatureExpired { expires_at: 2, .. }), "expected SignatureExpired, got {err_expired:?}");
  let mut wrong_role_store = TrustStore::new();
  wrong_role_store.insert_with_roles(kp_a.public_key().clone(), KeyRoles::ROOT).unwrap();
  loader_a.replace_trust_store(wrong_role_store);
  let err_role = loader_a.into_component(compiled_detached.clone(), ComponentOptions::new()).err().expect("wrong role must reject cached plugin");
  assert!(matches!(err_role, WasmHostError::UnauthorizedKeyRole { .. }), "expected UnauthorizedKeyRole, got {err_role:?}");
  let passthrough_loader = WasmPluginLoader::with_defaults()
    .unwrap()
    .with_trust_policy(WasmTrustPolicy::AllowUnsigned)
    .with_trust_store(TrustStore::new().with_key(kp_a.public_key().clone()))
    .with_capability_ceiling(WasmCapabilityCeilingPolicy::TrustGatedPassthrough { fallback: WasmCapabilitySet::deny_all() });
  let unsigned_req = WasmPluginManifest::new("cross-plugin").with_inject(["secret_svc"]);
  let detached_for_passthrough = sign_wasm_artifact(kp_a.secret_key(), &wasm, Some("cross-plugin".into()), Some(&unsigned_req)).unwrap();
  let compiled_pt = compile_bytes(&passthrough_loader, "cross-plugin", wasm.clone(), CompileOptions::new().with_envelope(detached_for_passthrough).with_manifest(unsigned_req.clone()))
    .await
    .expect("compile under AllowUnsigned");
  let trusted_comp = passthrough_loader.into_component(compiled_pt.clone(), ComponentOptions::new().with_manifest(unsigned_req.clone())).expect("trusted passthrough");
  assert!(trusted_comp.inject_deps().contains("secret_svc"));
  let mut pt_revoked = TrustStore::new().with_key(kp_a.public_key().clone());
  pt_revoked.revoke(kp_a.public_key().key_id());
  passthrough_loader.replace_trust_store(pt_revoked);
  let downgraded_comp = passthrough_loader.into_component(compiled_pt, ComponentOptions::new().with_manifest(unsigned_req)).expect("AllowUnsigned downgrades revoked plugin");
  assert!(!downgraded_comp.inject_deps().contains("secret_svc"), "revoked cached plugin under AllowUnsigned must not unlock TrustGatedPassthrough");
  let tmp = TempDir::new("wasi-none-ceiling");
  let host_dir = tmp.path().to_string_lossy().into_owned();
  let loader_wasi = WasmWasiPolicy::bounded_logger().with_env("APP_ENV", "prod").with_arg("--flag").with_monotonic_clock(true).with_read_only_dir(&host_dir, "/data");
  let limits = WasmResourceLimits { wasi_allow_env: true, wasi_allow_args: true, wasi_allow_monotonic_clock: true, ..Default::default() };
  let wasi_loader = WasmPluginLoader::new(limits).unwrap().with_trust_policy(WasmTrustPolicy::AllowUnsigned).with_wasi_policy(loader_wasi);
  let manifest_wasi_none = WasmPluginManifest::new("no-wasi-section");
  assert!(manifest_wasi_none.wasi.is_none());
  let resolved = wasi_loader.resolve_manifest_wasi_policy(&manifest_wasi_none).expect("resolve wasi: None");
  assert!(resolved.preopened_dirs.is_empty(), "manifest with wasi: None must not inherit loader preopened_dirs");
  assert_eq!(resolved.env.get("APP_ENV").map(String::as_str), Some("prod"));
  assert_eq!(resolved.args, vec!["--flag"]);
  assert!(resolved.allow_monotonic_clock);
  let mut manifest_with_dir = WasmPluginManifest::new("with-wasi-dir");
  manifest_with_dir.wasi = Some(WasmWasiPolicy::bounded_logger().with_read_only_dir(&host_dir, "/data"));
  let resolved_with_dir = wasi_loader.resolve_manifest_wasi_policy(&manifest_with_dir).expect("resolve explicit dir");
  assert_eq!(resolved_with_dir.preopened_dirs.len(), 1);
  let _no_manifest_comp = wasi_loader.load_bytes("manifest-less", wasm, ComponentOptions::new()).await.expect("manifest-less load preserves loader policy");
}
#[cfg(not(target_arch = "wasm32"))]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wasm_loader_concurrent_replace_trust_store_and_compile_atomic_generation() {
  let wasm = build_plugin(94);
  let kp_a = MlDsa65Keypair::from_seed(&[0x81u8; ML_DSA_65_SEED_LEN]);
  let kp_b = MlDsa65Keypair::from_seed(&[0x82u8; ML_DSA_65_SEED_LEN]);
  let (env_a, store_a) = (sign_wasm_artifact(kp_a.secret_key(), &wasm, Some("race-plugin".into()), None).unwrap(), TrustStore::new().with_key(kp_a.public_key().clone()));
  let store_b = TrustStore::new().with_key(kp_b.public_key().clone());
  let loader = Arc::new(WasmPluginLoader::with_defaults().unwrap().with_trust_store(store_a.clone()).with_trust_policy(WasmTrustPolicy::Strict));
  let mut tasks = Vec::new();
  for i in 0..8usize {
    let l = Arc::clone(&loader);
    let (sa, sb) = (store_a.clone(), store_b.clone());
    let (w, ea) = (wasm.clone(), env_a.clone());
    tasks.push(tokio::spawn(async move {
      for round in 0..8usize {
        if (i + round) % 2 == 0 {
          l.replace_trust_store(sa.clone());
        } else {
          l.replace_trust_store(sb.clone());
        }
        let _ = l.compile(WasmSource::bytes("race-plugin", w.clone()), CompileOptions::new().with_envelope(ea.clone())).await;
      }
    }));
  }
  for t in tasks {
    t.await.expect("concurrent task join");
  }
  loader.replace_trust_store(store_a);
  let compiled_a = compile_bytes(&loader, "race-plugin", wasm, opts_envelope(env_a)).await.expect("compile with kp_a");
  loader.replace_trust_store(store_b);
  let err = loader.into_component(compiled_a, ComponentOptions::new()).err().expect("kp_a must be rejected after final rotation to kp_b");
  assert!(matches!(err, WasmHostError::UntrustedKey { .. }), "expected UntrustedKey, got {err:?}");
}
#[test]
fn iso29119_inline_to_spill_boundary_tests_store_dir_host_rules_cap_set_and_extra_ports() {
  use cordis_package_wasm::{OutboundHostMatcher, WasmResourceLimits, WasmRpcCallerContext};
  use std::collections::HashSet;
  #[cfg(any(feature = "bridges", feature = "wasi-cloud"))]
  {
    use cordis_package_wasm::KvStore;
    let kv = KvStore::new();
    for i in 0..16usize {
      kv.set(format!("store-{i:02}"), "k".into(), format!("v{i}").into_bytes(), None).expect("set within 16 inline stores");
    }
    for i in 0..16usize {
      assert_eq!(kv.get(&format!("store-{i:02}"), "k"), Some(format!("v{i}").into_bytes()));
    }
    assert_eq!(kv.get("store-16", "k"), None);
    kv.set("store-16".into(), "k".into(), b"v16".to_vec(), None).expect("set 17th store triggers spill");
    for i in 0..17usize {
      assert_eq!(kv.get(&format!("store-{i:02}"), "k"), Some(format!("v{i}").into_bytes()));
    }
    assert_eq!(kv.get("store-17", "k"), None);
  }
  let (limits, empty, parse) = (WasmResourceLimits::default(), Arc::new(HashSet::new()), |s: &str| url::Url::parse(s).expect("valid test url"));
  let hosts_16: Vec<String> = (0..16).map(|i| format!("https://h{i:02}.example.test")).collect();
  let m16 = Arc::new(OutboundHostMatcher::compile(hosts_16.iter().map(String::as_str)).expect("compile 16 hosts"));
  let ctx_16 = WasmRpcCallerContext::for_plugin(1, Arc::clone(&empty), &limits).with_allowed_outbound_hosts(m16);
  for i in 0..16 {
    assert!(ctx_16.check_outbound_host(&parse(&format!("https://h{i:02}.example.test/ok"))).is_ok());
  }
  assert!(ctx_16.check_outbound_host(&parse("https://h16.example.test/no")).unwrap_err().contains("allowed_outbound_hosts"));
  let hosts_17: Vec<String> = (0..17).map(|i| format!("https://h{i:02}.example.test")).collect();
  let m17 = Arc::new(OutboundHostMatcher::compile(hosts_17.iter().map(String::as_str)).expect("compile 17 hosts"));
  let ctx_17 = WasmRpcCallerContext::for_plugin(1, Arc::clone(&empty), &limits).with_allowed_outbound_hosts(m17);
  for i in 0..17 {
    assert!(ctx_17.check_outbound_host(&parse(&format!("https://h{i:02}.example.test/ok"))).is_ok());
  }
  assert!(ctx_17.check_outbound_host(&parse("https://h17.example.test/no")).unwrap_err().contains("allowed_outbound_hosts"));
  let caps_12: Arc<HashSet<String>> = Arc::new((0..12).map(|i| format!("cap-{i:02}")).collect());
  let ctx_cap_12 = WasmRpcCallerContext::for_plugin(1, Arc::clone(&caps_12), &limits).with_allowed_kv_stores(Arc::clone(&caps_12));
  for i in 0..12 {
    assert!(ctx_cap_12.check_kv_store(&format!("cap-{i:02}")).is_ok());
    assert!(ctx_cap_12.check_event_capability(&format!("cap-{i:02}")).is_ok());
  }
  assert!(ctx_cap_12.check_kv_store("cap-12").unwrap_err().contains("capability denied"));
  assert!(ctx_cap_12.check_event_capability("cap-12").unwrap_err().contains("capability denied"));
  let caps_13: Arc<HashSet<String>> = Arc::new((0..13).map(|i| format!("cap-{i:02}")).collect());
  let ctx_cap_13 = WasmRpcCallerContext::for_plugin(1, Arc::clone(&caps_13), &limits).with_allowed_kv_stores(Arc::clone(&caps_13));
  for i in 0..13 {
    assert!(ctx_cap_13.check_kv_store(&format!("cap-{i:02}")).is_ok());
    assert!(ctx_cap_13.check_event_capability(&format!("cap-{i:02}")).is_ok());
  }
  assert!(ctx_cap_13.check_kv_store("cap-13").unwrap_err().contains("capability denied"));
  assert!(ctx_cap_13.check_event_capability("cap-13").unwrap_err().contains("capability denied"));
  let ports_2 = Arc::new(OutboundHostMatcher::compile(["http://multi.example.test:8080", "http://multi.example.test:8081"]).expect("compile 2 ports"));
  let ctx_p2 = WasmRpcCallerContext::for_plugin(1, Arc::clone(&empty), &limits).with_allowed_outbound_hosts(ports_2);
  assert!(ctx_p2.check_outbound_host(&parse("http://multi.example.test:8080/a")).is_ok());
  assert!(ctx_p2.check_outbound_host(&parse("http://multi.example.test:8081/b")).is_ok());
  assert!(ctx_p2.check_outbound_host(&parse("http://multi.example.test:8082/c")).unwrap_err().contains("allowed_outbound_hosts"));
  let ports_3 = Arc::new(OutboundHostMatcher::compile(["http://multi.example.test:8080", "http://multi.example.test:8081", "http://multi.example.test:8082"]).expect("compile 3 ports"));
  let ctx_p3 = WasmRpcCallerContext::for_plugin(1, empty, &limits).with_allowed_outbound_hosts(ports_3);
  for port in [8080, 8081, 8082] {
    assert!(ctx_p3.check_outbound_host(&parse(&format!("http://multi.example.test:{port}/ok"))).is_ok());
  }
  assert!(ctx_p3.check_outbound_host(&parse("http://multi.example.test:8083/no")).unwrap_err().contains("allowed_outbound_hosts"));
  assert!(ctx_p3.check_outbound_host(&parse("https://multi.example.test:8080/wrong-scheme")).unwrap_err().contains("allowed_outbound_hosts"));
}
#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
#[test]
fn confined_wasm_bundle_and_verification_enforce_confinement_precedence_and_policy_binding() {
  use cordis_package_wasm::{
    decode_and_validate_sidecar, read_confined_wasm_bundle,
    signature::{encode_wasm_envelope, sign_wasm_artifact, verify_confined_wasm_artifact},
  };
  let temp = TempDir::new("confined-bundle-verify");
  let base = temp.path().join("plugins");
  let outside = temp.path().join("outside");
  std::fs::create_dir_all(&base).unwrap();
  std::fs::create_dir_all(&outside).unwrap();

  let wasm_bytes = build_plugin(91);
  let wasm_path = base.join("demo.wasm");
  std::fs::write(&wasm_path, &wasm_bytes).unwrap();

  let trusted_kp = MlDsa65Keypair::from_seed(&[0x71u8; ML_DSA_65_SEED_LEN]);
  let untrusted_kp = MlDsa65Keypair::from_seed(&[0x72u8; ML_DSA_65_SEED_LEN]);
  let mut store = TrustStore::new();
  store.insert_with_roles(trusted_kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();

  let manifest = WasmPluginManifest::new("demo").with_allowed_events(["app:ready"]);
  let trusted_env = sign_wasm_artifact(trusted_kp.secret_key(), &wasm_bytes, Some("demo".into()), Some(&manifest)).unwrap();
  let untrusted_env = sign_wasm_artifact(untrusted_kp.secret_key(), &wasm_bytes, Some("demo".into()), Some(&manifest)).unwrap();
  let manifest_path = base.join("demo.wasm.postcard");
  let sig_path = base.join("demo.wasm.sig");

  // 1. Happy path: confined read + decode_and_validate_sidecar + verify_confined_wasm_artifact.
  std::fs::write(&manifest_path, encode_postcard(&manifest).unwrap()).unwrap();
  std::fs::write(&sig_path, encode_wasm_envelope(&trusted_env).unwrap()).unwrap();
  let bundle = read_confined_wasm_bundle(&wasm_path, Some(&base), 1 << 20, 64 * 1024, DEFAULT_MAX_SIDECAR_MANIFEST_BYTES).unwrap();
  assert_eq!(bundle.wasm_bytes, wasm_bytes);
  assert!(bundle.sig_bytes.is_some());
  let decoded = decode_and_validate_sidecar(bundle.manifest_bytes.as_deref().unwrap(), bundle.manifest_path.as_deref().unwrap()).unwrap();
  assert_eq!(decoded.name, "demo");
  let verified = verify_confined_wasm_artifact(&wasm_path, Some(&base), &store, Some("demo"), 1 << 20, 64 * 1024, DEFAULT_MAX_SIDECAR_MANIFEST_BYTES).unwrap();
  assert_eq!(verified.signer_key_id, trusted_kp.public_key().key_id());
  assert_eq!(verified.manifest_digest, Some(manifest_canonical_digest(&manifest)));

  // 2. Escape rejection: `..` relative path and outside-base absolute path.
  let outside_wasm = outside.join("escaped.wasm");
  std::fs::write(&outside_wasm, &wasm_bytes).unwrap();
  assert!(matches!(read_confined_wasm_bundle(&PathBuf::from("../outside/escaped.wasm"), Some(&base), 1 << 20, 64 * 1024, DEFAULT_MAX_SIDECAR_MANIFEST_BYTES), Err(WasmHostError::CapabilityDenied(_))));
  assert!(matches!(read_confined_wasm_bundle(&outside_wasm, Some(&base), 1 << 20, 64 * 1024, DEFAULT_MAX_SIDECAR_MANIFEST_BYTES), Err(WasmHostError::CapabilityDenied(_))));

  // 3. Detached .wasm.sig takes precedence over embedded manifest.signature (both directions).
  let mut manifest_with_untrusted = manifest.clone();
  manifest_with_untrusted.signature = Some(untrusted_env.clone());
  std::fs::write(&manifest_path, encode_postcard(&manifest_with_untrusted).unwrap()).unwrap();
  let verified_detached_wins = verify_confined_wasm_artifact(&wasm_path, Some(&base), &store, Some("demo"), 1 << 20, 64 * 1024, DEFAULT_MAX_SIDECAR_MANIFEST_BYTES).unwrap();
  assert_eq!(verified_detached_wins.signer_key_id, trusted_kp.public_key().key_id());

  let mut manifest_with_trusted = manifest.clone();
  manifest_with_trusted.signature = Some(trusted_env.clone());
  std::fs::write(&manifest_path, encode_postcard(&manifest_with_trusted).unwrap()).unwrap();
  std::fs::write(&sig_path, encode_wasm_envelope(&untrusted_env).unwrap()).unwrap();
  assert!(matches!(verify_confined_wasm_artifact(&wasm_path, Some(&base), &store, Some("demo"), 1 << 20, 64 * 1024, DEFAULT_MAX_SIDECAR_MANIFEST_BYTES), Err(WasmHostError::UntrustedKey { .. })));

  // 4. Embedded manifest.signature succeeds when detached .wasm.sig is absent.
  std::fs::remove_file(&sig_path).unwrap();
  let verified_embedded = verify_confined_wasm_artifact(&wasm_path, Some(&base), &store, Some("demo"), 1 << 20, 64 * 1024, DEFAULT_MAX_SIDECAR_MANIFEST_BYTES).unwrap();
  assert_eq!(verified_embedded.signer_key_id, trusted_kp.public_key().key_id());

  // 5. Missing both detached and embedded signatures returns MissingSignature.
  std::fs::write(&manifest_path, encode_postcard(&manifest).unwrap()).unwrap();
  assert!(matches!(verify_confined_wasm_artifact(&wasm_path, Some(&base), &store, Some("demo"), 1 << 20, 64 * 1024, DEFAULT_MAX_SIDECAR_MANIFEST_BYTES), Err(WasmHostError::MissingSignature { .. })));

  // 6. Unbound policy-override manifest is rejected with UnsignedPluginRejected.
  let unbound_env = sign_wasm_artifact(trusted_kp.secret_key(), &wasm_bytes, Some("demo".into()), None).unwrap();
  std::fs::write(&sig_path, encode_wasm_envelope(&unbound_env).unwrap()).unwrap();
  assert!(matches!(
    verify_confined_wasm_artifact(&wasm_path, Some(&base), &store, Some("demo"), 1 << 20, 64 * 1024, DEFAULT_MAX_SIDECAR_MANIFEST_BYTES),
    Err(WasmHostError::UnsignedPluginRejected { .. })
  ));

  // 7. Symlink rejection for .wasm.sig, sidecar manifest, and .wasm under confinement.
  #[cfg(unix)]
  {
    let outside_sig = outside.join("real.sig");
    let outside_manifest = outside.join("real.postcard");
    std::fs::write(&outside_sig, encode_wasm_envelope(&trusted_env).unwrap()).unwrap();
    std::fs::write(&outside_manifest, encode_postcard(&manifest).unwrap()).unwrap();

    // Symlinked .wasm.sig
    let sym_sig_wasm = base.join("sym_sig.wasm");
    std::fs::write(&sym_sig_wasm, &wasm_bytes).unwrap();
    symlink(&outside_sig, base.join("sym_sig.wasm.sig")).unwrap();
    assert!(matches!(read_confined_wasm_bundle(&sym_sig_wasm, Some(&base), 1 << 20, 64 * 1024, DEFAULT_MAX_SIDECAR_MANIFEST_BYTES), Err(WasmHostError::CapabilityDenied(_))));

    // Symlinked sidecar manifest
    let sym_man_wasm = base.join("sym_man.wasm");
    std::fs::write(&sym_man_wasm, &wasm_bytes).unwrap();
    symlink(&outside_manifest, base.join("sym_man.wasm.postcard")).unwrap();
    assert!(matches!(read_confined_wasm_bundle(&sym_man_wasm, Some(&base), 1 << 20, 64 * 1024, DEFAULT_MAX_SIDECAR_MANIFEST_BYTES), Err(WasmHostError::CapabilityDenied(_))));

    // Symlinked .wasm artifact
    let sym_wasm = base.join("sym_mod.wasm");
    symlink(&outside_wasm, &sym_wasm).unwrap();
    assert!(matches!(read_confined_wasm_bundle(&sym_wasm, Some(&base), 1 << 20, 64 * 1024, DEFAULT_MAX_SIDECAR_MANIFEST_BYTES), Err(WasmHostError::CapabilityDenied(_))));
  }
}

#[test]
fn read_confined_wasm_sidecars_and_bundle_if_signed_handle_unsigned_and_escapes() {
  use cordis_package_wasm::{read_confined_wasm_bundle_if_signed, read_confined_wasm_sidecars};
  let root = TempDir::new("confined-sidecar-if-signed");
  let base = root.path().join("project");
  let outside = root.path().join("outside");
  std::fs::create_dir_all(&base).unwrap();
  std::fs::create_dir_all(&outside).unwrap();

  let kp = MlDsa65Keypair::generate().unwrap();
  let wasm_bytes = b"\0asm\x0d\0\x01\0".to_vec();
  let manifest = WasmPluginManifest::new("demo");
  let manifest_bytes = encode_postcard(&manifest).unwrap();
  let sig_env = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("demo".into()), Some(&manifest)).unwrap();
  let sig_bytes = encode_wasm_envelope(&sig_env).unwrap();

  // 1. read_confined_wasm_sidecars reads .wasm.sig and sidecar even when .wasm does not exist.
  let missing_wasm = base.join("missing.wasm");
  std::fs::write(base.join("missing.wasm.sig"), &sig_bytes).unwrap();
  std::fs::write(base.join("missing.wasm.postcard"), &manifest_bytes).unwrap();
  let sidecars = read_confined_wasm_sidecars(&missing_wasm, Some(&base), 64 * 1024, DEFAULT_MAX_SIDECAR_MANIFEST_BYTES).unwrap();
  assert_eq!(sidecars.sig_bytes.as_deref(), Some(sig_bytes.as_slice()));
  assert!(sidecars.manifest_bytes.is_some());

  // 2. read_confined_wasm_bundle_if_signed returns Ok(None) without reading missing or oversized unsigned .wasm.
  let unsigned_missing = base.join("unsigned_missing.wasm");
  assert!(read_confined_wasm_bundle_if_signed(&unsigned_missing, Some(&base), 16, 64 * 1024, DEFAULT_MAX_SIDECAR_MANIFEST_BYTES, false).unwrap().is_none());

  let unsigned_huge = base.join("unsigned_huge.wasm");
  std::fs::write(&unsigned_huge, vec![0u8; 64]).unwrap();
  assert!(read_confined_wasm_bundle_if_signed(&unsigned_huge, Some(&base), 16, 64 * 1024, DEFAULT_MAX_SIDECAR_MANIFEST_BYTES, false).unwrap().is_none());

  // 3. Signed artifact reads the full bundle (wasm + sig + sidecar).
  let signed_wasm = base.join("signed.wasm");
  std::fs::write(&signed_wasm, &wasm_bytes).unwrap();
  std::fs::write(base.join("signed.wasm.sig"), &sig_bytes).unwrap();
  std::fs::write(base.join("signed.wasm.postcard"), &manifest_bytes).unwrap();
  let bundle = read_confined_wasm_bundle_if_signed(&signed_wasm, Some(&base), 1 << 20, 64 * 1024, DEFAULT_MAX_SIDECAR_MANIFEST_BYTES, false).unwrap().expect("signed bundle must be returned");
  assert_eq!(bundle.wasm_bytes, wasm_bytes);
  assert_eq!(bundle.sig_bytes.as_deref(), Some(sig_bytes.as_slice()));
  assert!(bundle.manifest_bytes.is_some());

  // 4. Escaping paths are rejected even when unsigned.
  let escaped = outside.join("escape.wasm");
  assert!(matches!(read_confined_wasm_sidecars(&escaped, Some(&base), 64 * 1024, DEFAULT_MAX_SIDECAR_MANIFEST_BYTES), Err(WasmHostError::CapabilityDenied(_))));
  assert!(matches!(read_confined_wasm_bundle_if_signed(&escaped, Some(&base), 1 << 20, 64 * 1024, DEFAULT_MAX_SIDECAR_MANIFEST_BYTES, false), Err(WasmHostError::CapabilityDenied(_))));

  #[cfg(unix)]
  {
    let outside_sig = outside.join("out.sig");
    std::fs::write(&outside_sig, &sig_bytes).unwrap();
    let sym_target = base.join("sym_unsigned.wasm");
    symlink(&outside_sig, base.join("sym_unsigned.wasm.sig")).unwrap();
    assert!(matches!(read_confined_wasm_bundle_if_signed(&sym_target, Some(&base), 1 << 20, 64 * 1024, DEFAULT_MAX_SIDECAR_MANIFEST_BYTES, false), Err(WasmHostError::CapabilityDenied(_))));
  }
}

#[test]
fn manifest_profile_preserves_host_wasi_capabilities_and_non_profile_limits() {
  use cordis_package_wasm::WasmResourceProfile;
  use std::time::Duration;

  // 1. from_profile remains fail-closed by default for all 9 WASI capability flags.
  for profile in [WasmResourceProfile::Minimal, WasmResourceProfile::Standard, WasmResourceProfile::Polyglot] {
    let p = WasmResourceLimits::from_profile(profile);
    assert!(
      !(p.wasi_allow_stdout
        || p.wasi_allow_stderr
        || p.wasi_allow_env
        || p.wasi_allow_args
        || p.wasi_allow_wall_clock
        || p.wasi_allow_monotonic_clock
        || p.wasi_allow_tcp
        || p.wasi_allow_udp
        || p.wasi_allow_ip_name_lookup),
      "from_profile({profile}) must default all 9 wasi_allow_* flags to false"
    );
  }

  // 2. Host enables all 9 WASI capabilities and custom non-profile limits on a Polyglot host.
  let mut host_limits = WasmResourceLimits::from_profile(WasmResourceProfile::Polyglot);
  host_limits.wasi_allow_stdout = true;
  host_limits.wasi_allow_stderr = true;
  host_limits.wasi_allow_env = true;
  host_limits.wasi_allow_args = true;
  host_limits.wasi_allow_wall_clock = true;
  host_limits.wasi_allow_monotonic_clock = true;
  host_limits.wasi_allow_tcp = true;
  host_limits.wasi_allow_udp = true;
  host_limits.wasi_allow_ip_name_lookup = true;
  host_limits.max_wasi_env_entries = 12;
  host_limits.max_wasi_args = 9;
  host_limits.max_wasi_socket_addrs = 11;
  host_limits.max_call_duration = None;
  host_limits.dispose_fuel = None;
  host_limits.host_call_fuel_cost = Some(2_500);

  let host_wasi =
    WasmWasiPolicy::bounded_logger().with_env("APP_ENV", "prod").with_args(["--serve"]).with_wall_clock(true).with_monotonic_clock(true).with_tcp(true).with_udp(true).with_ip_name_lookup(true);
  let poly_loader = WasmPluginLoader::new(host_limits.clone()).unwrap().with_wasi_policy(host_wasi.clone());

  // Every profile preserves host-granted WASI capabilities and non-profile host limits.
  for profile in [WasmResourceProfile::Minimal, WasmResourceProfile::Standard, WasmResourceProfile::Polyglot] {
    let manifest = WasmPluginManifest::new("profile-wasi").with_profile(profile).with_wasi(host_wasi.clone());
    let resolved_limits = poly_loader.resolve_manifest_limits(&manifest).unwrap();
    assert!(resolved_limits.wasi_allow_stdout && resolved_limits.wasi_allow_stderr);
    assert!(resolved_limits.wasi_allow_env && resolved_limits.wasi_allow_args);
    assert!(resolved_limits.wasi_allow_wall_clock && resolved_limits.wasi_allow_monotonic_clock);
    assert!(resolved_limits.wasi_allow_tcp && resolved_limits.wasi_allow_udp && resolved_limits.wasi_allow_ip_name_lookup);
    assert_eq!(resolved_limits.max_wasi_env_entries, 12);
    assert_eq!(resolved_limits.max_wasi_args, 9);
    assert_eq!(resolved_limits.max_wasi_socket_addrs, 11);
    assert_eq!(resolved_limits.max_call_duration, None);
    assert_eq!(resolved_limits.dispose_fuel, None);
    assert_eq!(resolved_limits.host_call_fuel_cost, Some(2_500));

    let expected_tier = WasmResourceLimits::from_profile(profile);
    assert_eq!(resolved_limits.max_memory_bytes, expected_tier.max_memory_bytes);
    assert_eq!(resolved_limits.max_wasm_stack_bytes, expected_tier.max_wasm_stack_bytes);
    assert_eq!(resolved_limits.max_wasm_module_bytes, expected_tier.max_wasm_module_bytes);
    assert_eq!(resolved_limits.max_table_elements, expected_tier.max_table_elements);
    assert_eq!(resolved_limits.max_instances, expected_tier.max_instances);
    assert_eq!(resolved_limits.max_tables, expected_tier.max_tables);
    assert_eq!(resolved_limits.max_memories, expected_tier.max_memories);
    assert_eq!(resolved_limits.init_fuel, expected_tier.init_fuel);
    assert_eq!(resolved_limits.initial_fuel, expected_tier.initial_fuel);
    assert_eq!(resolved_limits.max_host_calls, expected_tier.max_host_calls);
    assert_eq!(resolved_limits.max_wasi_http_host_bytes, expected_tier.max_wasi_http_host_bytes);

    let resolved_wasi = poly_loader.resolve_manifest_wasi_policy(&manifest).unwrap();
    assert_eq!(resolved_wasi.stdio_mode, WasmWasiStdioMode::BoundedLogger);
    assert_eq!(resolved_wasi.env.get("APP_ENV").map(String::as_str), Some("prod"));
    assert_eq!(resolved_wasi.args, vec!["--serve"]);
    assert!(resolved_wasi.allow_wall_clock && resolved_wasi.allow_monotonic_clock);
    assert!(resolved_wasi.allow_tcp && resolved_wasi.allow_udp && resolved_wasi.allow_ip_name_lookup);
  }

  // 3. Escalation clamping: Polyglot manifest on Minimal host cannot exceed any Minimal ceiling.
  let mut min_host = WasmResourceLimits::from_profile(WasmResourceProfile::Minimal);
  min_host.wasi_allow_stdout = true;
  min_host.max_call_duration = Some(Duration::from_secs(5));
  let min_loader = WasmPluginLoader::new(min_host.clone()).unwrap().with_wasi_policy(WasmWasiPolicy::bounded_logger());
  let poly_manifest = WasmPluginManifest::new("escalate").with_profile(WasmResourceProfile::Polyglot).with_wasi(WasmWasiPolicy::bounded_logger());
  let clamped = min_loader.resolve_manifest_limits(&poly_manifest).unwrap();
  assert_eq!(clamped.max_memory_bytes, min_host.max_memory_bytes);
  assert_eq!(clamped.max_wasm_stack_bytes, min_host.max_wasm_stack_bytes);
  assert_eq!(clamped.max_wasm_module_bytes, min_host.max_wasm_module_bytes);
  assert_eq!(clamped.max_table_elements, min_host.max_table_elements);
  assert_eq!(clamped.max_instances, min_host.max_instances);
  assert_eq!(clamped.max_tables, min_host.max_tables);
  assert_eq!(clamped.max_memories, min_host.max_memories);
  assert_eq!(clamped.init_fuel, min_host.init_fuel);
  assert_eq!(clamped.initial_fuel, min_host.initial_fuel);
  assert_eq!(clamped.max_host_calls, min_host.max_host_calls);
  assert_eq!(clamped.max_wasi_http_host_bytes, min_host.max_wasi_http_host_bytes);
  assert!(clamped.wasi_allow_stdout);
  assert_eq!(clamped.max_call_duration, Some(Duration::from_secs(5)));
}

#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
#[test]
fn read_confined_wasm_sig_bundle_if_signed_skips_manifest_sidecars_and_enforces_confinement() {
  use cordis_package_wasm::read_confined_wasm_sig_bundle_if_signed;
  #[cfg(unix)]
  use std::os::unix::fs::symlink;

  let root = TempDir::new("confined-sig-bundle-if-signed");
  let base = root.path().join("project");
  let outside = root.path().join("outside");
  std::fs::create_dir_all(&base).unwrap();
  std::fs::create_dir_all(&outside).unwrap();

  let kp = MlDsa65Keypair::generate().unwrap();
  let wasm_bytes = b"\0asm\x0d\0\x01\0".to_vec();
  let sig_env = sign_wasm_artifact(kp.secret_key(), &wasm_bytes, Some("demo".into()), None).unwrap();
  let sig_bytes = encode_wasm_envelope(&sig_env).unwrap();

  // 1. Unsigned artifact returns Ok(None) without opening .wasm or adjacent .postcard / .manifest.postcard
  //    (even if sidecar contains corrupt/oversized bytes or an embedded manifest signature).
  let unsigned_wasm = base.join("unsigned.wasm");
  std::fs::write(&unsigned_wasm, vec![0u8; 64]).unwrap();
  let embedded_manifest = WasmPluginManifest::new("demo").with_signature(sig_env);
  std::fs::write(base.join("unsigned.wasm.postcard"), encode_postcard(&embedded_manifest).unwrap()).unwrap();
  std::fs::write(base.join("unsigned.manifest.postcard"), vec![0xffu8; 1024]).unwrap();
  assert!(read_confined_wasm_sig_bundle_if_signed(&unsigned_wasm, Some(&base), 16, 64 * 1024, false).unwrap().is_none());

  // 2. Detached .wasm.sig reads .wasm + .wasm.sig and completely skips adjacent .postcard / .manifest.postcard.
  let signed_wasm = base.join("signed.wasm");
  std::fs::write(&signed_wasm, &wasm_bytes).unwrap();
  std::fs::write(base.join("signed.wasm.sig"), &sig_bytes).unwrap();
  std::fs::write(base.join("signed.wasm.postcard"), b"not-valid-postcard").unwrap();
  std::fs::write(base.join("signed.manifest.postcard"), b"also-not-valid-postcard").unwrap();
  let bundle = read_confined_wasm_sig_bundle_if_signed(&signed_wasm, Some(&base), 1 << 20, 64 * 1024, false).unwrap().expect("signed bundle must be returned");
  assert_eq!(bundle.wasm_bytes, wasm_bytes);
  assert_eq!(bundle.sig_bytes.as_deref(), Some(sig_bytes.as_slice()));
  assert!(bundle.manifest_path.is_none());
  assert!(bundle.manifest_bytes.is_none());

  // 3. Preloaded signature flag reads .wasm even without .wasm.sig, still skipping adjacent .postcard.
  let preloaded_wasm = base.join("preloaded.wasm");
  std::fs::write(&preloaded_wasm, &wasm_bytes).unwrap();
  std::fs::write(base.join("preloaded.wasm.postcard"), b"corrupt-sidecar").unwrap();
  let preloaded = read_confined_wasm_sig_bundle_if_signed(&preloaded_wasm, Some(&base), 1 << 20, 64 * 1024, true).unwrap().expect("preloaded sig must read wasm");
  assert_eq!(preloaded.wasm_bytes, wasm_bytes);
  assert!(preloaded.sig_path.is_none());
  assert!(preloaded.sig_bytes.is_none());
  assert!(preloaded.manifest_path.is_none());
  assert!(preloaded.manifest_bytes.is_none());

  // 4. Escaping paths are rejected even when unsigned.
  let escaped = outside.join("escape.wasm");
  assert!(matches!(read_confined_wasm_sig_bundle_if_signed(&escaped, Some(&base), 1 << 20, 64 * 1024, false), Err(WasmHostError::CapabilityDenied(_))));

  // 5. Symlinked .wasm.sig and .wasm are rejected under base_dir confinement.
  #[cfg(unix)]
  {
    let outside_sig = outside.join("out.sig");
    std::fs::write(&outside_sig, &sig_bytes).unwrap();
    let sym_sig_target = base.join("sym_sig.wasm");
    symlink(&outside_sig, base.join("sym_sig.wasm.sig")).unwrap();
    assert!(matches!(read_confined_wasm_sig_bundle_if_signed(&sym_sig_target, Some(&base), 1 << 20, 64 * 1024, false), Err(WasmHostError::CapabilityDenied(_))));

    let outside_wasm = outside.join("out.wasm");
    std::fs::write(&outside_wasm, &wasm_bytes).unwrap();
    let sym_wasm_target = base.join("sym_wasm.wasm");
    symlink(&outside_wasm, &sym_wasm_target).unwrap();
    assert!(matches!(read_confined_wasm_sig_bundle_if_signed(&sym_wasm_target, Some(&base), 1 << 20, 64 * 1024, true), Err(WasmHostError::CapabilityDenied(_))));
  }
}
