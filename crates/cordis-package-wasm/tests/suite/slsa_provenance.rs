use std::collections::BTreeMap;

use cordis_integrity::{KeyRoles, MlDsa65Keypair, TrustStore};
use cordis_package_wasm::{
  CompileOptions, DEFAULT_SLSA_BUILD_TYPE, DEFAULT_SLSA_BUILDER_ID, SlsaProvenancePolicy, WasmPluginLoader, WasmResourceLimits, WasmSource, WasmTrustPolicy, encode_wasm_envelope, sign_wasm_artifact,
  sign_wasm_slsa_provenance, verify_wasm_slsa_provenance, wasm_provenance_sidecar_path, wasm_signature_sidecar_path,
};

use super::common::{TempDir, build_static_plugin_wasm};

#[test]
fn slsa_provenance_sign_verify_roundtrip_and_tamper_rejection() {
  let wasm = build_static_plugin_wasm(b"slsa-ok", b"ev");
  let kp = MlDsa65Keypair::generate().unwrap();
  let mut trust = TrustStore::new();
  let key_id = trust.insert_with_roles(kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();

  let dsse = sign_wasm_slsa_provenance(kp.secret_key(), &wasm, "demo-plugin", "https://ci.example.com/builder/v1", "https://cordis.dev/build/custom@v1", BTreeMap::new(), Vec::new()).unwrap();
  let policy = SlsaProvenancePolicy::new().allow_builder("https://ci.example.com/builder/v1").allow_build_type("https://cordis.dev/build/custom@v1");

  let (verified_key, stmt) = verify_wasm_slsa_provenance(&trust, &wasm, &dsse, Some("demo-plugin"), &policy).unwrap();
  assert_eq!(verified_key, key_id);
  assert_eq!(stmt.predicate.build_definition.build_type, "https://cordis.dev/build/custom@v1");
  assert_eq!(stmt.predicate.run_details.builder.id, "https://ci.example.com/builder/v1");

  // Policy violation: mismatched builder ID.
  let bad_builder = SlsaProvenancePolicy::new().allow_builder("https://other.example.com/builder");
  let err = verify_wasm_slsa_provenance(&trust, &wasm, &dsse, Some("demo-plugin"), &bad_builder).unwrap_err();
  assert!(err.to_string().contains("builder") || err.to_string().contains("policy") || err.to_string().contains("SLSA"), "unexpected error: {err}");

  // Policy violation: mismatched build type.
  let bad_type = SlsaProvenancePolicy::new().allow_build_type("https://other.example.com/build@v9");
  let err = verify_wasm_slsa_provenance(&trust, &wasm, &dsse, Some("demo-plugin"), &bad_type).unwrap_err();
  assert!(err.to_string().contains("buildType") || err.to_string().contains("policy") || err.to_string().contains("SLSA"), "unexpected error: {err}");

  // Tampered WASM bytes must fail subject digest verification.
  let mut tampered = wasm.clone();
  tampered.push(0x00);
  let err = verify_wasm_slsa_provenance(&trust, &tampered, &dsse, Some("demo-plugin"), &policy).unwrap_err();
  assert!(err.to_string().contains("digest") || err.to_string().contains("subject") || err.to_string().contains("SLSA"), "unexpected error: {err}");

  // Key lacking WASM_PLUGIN role must be rejected.
  let mut wrong_role = TrustStore::new();
  wrong_role.insert_with_roles(kp.public_key().clone(), KeyRoles::CHECKPOINT).unwrap();
  let err = verify_wasm_slsa_provenance(&wrong_role, &wasm, &dsse, Some("demo-plugin"), &policy).unwrap_err();
  assert!(err.to_string().contains("role") || err.to_string().contains("WASM_PLUGIN"), "unexpected error: {err}");

  // Revoked key must be rejected.
  let mut revoked = trust.clone();
  revoked.revoke(key_id);
  let err = verify_wasm_slsa_provenance(&revoked, &wasm, &dsse, Some("demo-plugin"), &policy).unwrap_err();
  assert!(err.to_string().to_ascii_lowercase().contains("revoked"), "unexpected error: {err}");
}

#[tokio::test]
async fn slsa_provenance_loader_enforcement_caching_revocation_and_ledger_events() {
  let wasm = build_static_plugin_wasm(b"slsa-loader", b"ev");
  let kp = MlDsa65Keypair::generate().unwrap();
  let mut trust = TrustStore::new();
  let key_id = trust.insert_with_roles(kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();

  let policy = SlsaProvenancePolicy::new().allow_builder(DEFAULT_SLSA_BUILDER_ID).allow_build_type(DEFAULT_SLSA_BUILD_TYPE);
  let loader = WasmPluginLoader::new(WasmResourceLimits::default()).unwrap().with_trust_store(trust.clone()).with_trust_policy(WasmTrustPolicy::Strict).with_provenance_policy(policy.clone());

  assert_eq!(loader.provenance_policy(), Some(&policy));

  let dir = TempDir::new("slsa-loader-sidecar");
  let wasm_path = dir.join("plug.wasm");
  std::fs::write(&wasm_path, &wasm).unwrap();
  let sig_env = sign_wasm_artifact(kp.secret_key(), &wasm, Some("plug".into()), None).unwrap();
  std::fs::write(wasm_signature_sidecar_path(&wasm_path), encode_wasm_envelope(&sig_env).unwrap()).unwrap();

  // 1. Missing .wasm.intoto.json sidecar must fail and record a wasm.rejected ledger event.
  let missing_err = loader.compile(WasmSource::file(&wasm_path), CompileOptions::default()).await.err().expect("expected missing provenance error");
  assert!(missing_err.to_string().contains("provenance") || missing_err.to_string().contains("intoto"), "unexpected error: {missing_err}");
  assert!(loader.ledger_snapshot().iter().any(|e| e.kind == "wasm.rejected"));

  // 2. Write valid .wasm.intoto.json sidecar -> compile succeeds (twice, exercising cache hit).
  let dsse = sign_wasm_slsa_provenance(kp.secret_key(), &wasm, "plug", DEFAULT_SLSA_BUILDER_ID, DEFAULT_SLSA_BUILD_TYPE, BTreeMap::new(), Vec::new()).unwrap();
  let prov_path = wasm_provenance_sidecar_path(&wasm_path);
  std::fs::write(&prov_path, dsse.to_json().unwrap()).unwrap();

  let c1 = loader.compile(WasmSource::file(&wasm_path), CompileOptions::default()).await.unwrap().expect("compiled");
  assert_eq!(c1.signer_key_id(), Some(key_id));
  let c2 = loader.compile(WasmSource::file(&wasm_path), CompileOptions::default()).await.unwrap().expect("compiled cached");
  assert_eq!(c2.signer_key_id(), Some(key_id));

  // 3. Explicit CompileOptions::with_provenance works for in-memory WasmSource::bytes.
  let c_mem = loader.compile(WasmSource::bytes("plug", wasm.clone()), CompileOptions::default().with_envelope(sig_env.clone()).with_provenance(dsse.clone())).await.unwrap().expect("compiled bytes");
  assert_eq!(c_mem.signer_key_id(), Some(key_id));

  // 4. Policy violation (wrong builder ID) fails and records wasm.rejected.
  let wrong_builder_dsse = sign_wasm_slsa_provenance(kp.secret_key(), &wasm, "plug", "https://untrusted.builder.example/v1", DEFAULT_SLSA_BUILD_TYPE, BTreeMap::new(), Vec::new()).unwrap();
  let count_before = loader.ledger_snapshot().total_count();
  let pol_err = loader
    .compile(WasmSource::bytes("plug", wasm.clone()), CompileOptions::default().with_envelope(sig_env.clone()).with_provenance(wrong_builder_dsse))
    .await
    .err()
    .expect("expected provenance policy error");
  assert!(pol_err.to_string().contains("provenance") || pol_err.to_string().contains("builder") || pol_err.to_string().contains("SLSA"), "unexpected error: {pol_err}");
  assert!(loader.ledger_snapshot().total_count() > count_before);

  // 5. Symlinked .wasm.intoto.json sidecar must be rejected on Unix.
  #[cfg(unix)]
  {
    let target = dir.join("real.intoto.json");
    std::fs::write(&target, dsse.to_json().unwrap()).unwrap();
    std::fs::remove_file(&prov_path).unwrap();
    std::os::unix::fs::symlink(&target, &prov_path).unwrap();
    let sym_err = loader.compile(WasmSource::file(&wasm_path), CompileOptions::default()).await.err().expect("expected symlink error");
    let sym_msg = sym_err.to_string().to_ascii_lowercase();
    assert!(sym_msg.contains("symlink") || sym_msg.contains("symbolic link"), "expected symlink rejection, got: {sym_err}");
  }

  // 6. Revoking signer key in updated loader trust store rejects previously-verified provenance.
  let mut revoked_trust = trust.clone();
  revoked_trust.revoke(key_id);
  let revoked_loader = loader.with_trust_store(revoked_trust);
  let rev_err = revoked_loader.compile(WasmSource::bytes("plug", wasm), CompileOptions::default().with_envelope(sig_env).with_provenance(dsse)).await.err().expect("expected revocation error");
  assert!(rev_err.to_string().to_ascii_lowercase().contains("revoked"), "expected revocation error, got: {rev_err}");
}
