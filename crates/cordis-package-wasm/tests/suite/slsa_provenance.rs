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

#[tokio::test]
async fn slsa_provenance_cached_plugin_revalidates_on_into_component() {
  use cordis_package_wasm::ComponentOptions;

  let wasm = build_static_plugin_wasm(b"slsa-cached-reval", b"ev");
  let artifact_kp = MlDsa65Keypair::generate().unwrap();
  let prov_kp = MlDsa65Keypair::generate().unwrap();

  let mut trust = TrustStore::new();
  let artifact_key_id = trust.insert_with_roles(artifact_kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
  let prov_key_id = trust.insert_with_roles(prov_kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();

  let policy = SlsaProvenancePolicy::new().allow_builder(DEFAULT_SLSA_BUILDER_ID).allow_build_type(DEFAULT_SLSA_BUILD_TYPE);
  let loader = WasmPluginLoader::new(WasmResourceLimits::default()).unwrap().with_trust_store(trust.clone()).with_trust_policy(WasmTrustPolicy::Strict).with_provenance_policy(policy.clone());

  let sig_env = sign_wasm_artifact(artifact_kp.secret_key(), &wasm, Some("plug".into()), None).unwrap();
  let dsse = sign_wasm_slsa_provenance(prov_kp.secret_key(), &wasm, "plug", DEFAULT_SLSA_BUILDER_ID, DEFAULT_SLSA_BUILD_TYPE, BTreeMap::new(), Vec::new()).unwrap();
  let compiled = loader.compile(WasmSource::bytes("plug", wasm.clone()), CompileOptions::default().with_envelope(sig_env.clone()).with_provenance(dsse)).await.unwrap().expect("compiled");
  assert_eq!(compiled.signer_key_id(), Some(artifact_key_id));

  // 1. Valid cached reuse under matching policy succeeds.
  loader.into_component(compiled.clone(), ComponentOptions::default()).expect("valid cached reuse must succeed");

  // 2. Revoking ONLY the provenance signer (while artifact signer stays valid) must reject cached into_component and log wasm.rejected.
  let mut prov_revoked_trust = trust.clone();
  prov_revoked_trust.revoke(prov_key_id);
  let prov_revoked_loader = loader.clone().with_trust_store(prov_revoked_trust);
  let before_rev = prov_revoked_loader.ledger_snapshot().total_count();
  let rev_err = prov_revoked_loader.into_component(compiled.clone(), ComponentOptions::default()).err().expect("revoked provenance signer must be rejected");
  assert!(rev_err.to_string().to_ascii_lowercase().contains("revoked"), "expected revoked error, got: {rev_err}");
  assert!(prov_revoked_loader.ledger_snapshot().total_count() > before_rev);
  assert!(prov_revoked_loader.ledger_snapshot().iter().any(|e| e.kind == "wasm.rejected"));

  // 3. Expiring ONLY the provenance signer key must reject cached into_component and log wasm.rejected.
  let mut prov_expired_trust = TrustStore::new();
  prov_expired_trust.insert_with_roles(artifact_kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
  prov_expired_trust.insert_with_window_and_roles(prov_kp.public_key().clone(), None, Some(1), KeyRoles::WASM_PLUGIN).unwrap();
  let prov_expired_loader = loader.clone().with_trust_store(prov_expired_trust);
  let before_exp = prov_expired_loader.ledger_snapshot().total_count();
  let exp_err = prov_expired_loader.into_component(compiled.clone(), ComponentOptions::default()).err().expect("expired provenance signer must be rejected");
  assert!(exp_err.to_string().to_ascii_lowercase().contains("expired"), "expected expired error, got: {exp_err}");
  assert!(prov_expired_loader.ledger_snapshot().total_count() > before_exp);

  // 4. Switching to a stricter loader SlsaProvenancePolicy must reject cached into_component and log wasm.rejected.
  let stricter_policy = SlsaProvenancePolicy::new().allow_builder("https://strict-ci.example.com/v2").allow_build_type(DEFAULT_SLSA_BUILD_TYPE);
  let stricter_loader = loader.clone().with_provenance_policy(stricter_policy);
  let before_pol = stricter_loader.ledger_snapshot().total_count();
  let pol_err = stricter_loader.into_component(compiled.clone(), ComponentOptions::default()).err().expect("policy change must reject cached plugin");
  assert!(pol_err.to_string().contains("policy"), "expected policy mismatch error, got: {pol_err}");
  assert!(stricter_loader.ledger_snapshot().total_count() > before_pol);

  // 5. A plugin compiled on a loader WITHOUT provenance policy must fail if passed to a loader WITH provenance policy.
  let no_prov_loader = WasmPluginLoader::new(WasmResourceLimits::default()).unwrap().with_trust_store(trust.clone()).with_trust_policy(WasmTrustPolicy::Strict);
  let no_prov_compiled = no_prov_loader.compile(WasmSource::bytes("plug", wasm), CompileOptions::default().with_envelope(sig_env)).await.unwrap().expect("compiled without provenance");
  let before_missing = loader.ledger_snapshot().total_count();
  let missing_err = loader.into_component(no_prov_compiled, ComponentOptions::default()).err().expect("plugin without provenance must be rejected");
  assert!(missing_err.to_string().contains("provenance"), "expected missing provenance error, got: {missing_err}");
  assert!(loader.ledger_snapshot().total_count() > before_missing);

  // 6. Revoking artifact signer while provenance signer stays valid still fails.
  let mut revoked_art_trust = trust;
  revoked_art_trust.revoke(artifact_key_id);
  let revoked_art_loader = loader.with_trust_store(revoked_art_trust);
  let art_err = revoked_art_loader.into_component(compiled, ComponentOptions::default()).err().expect("revoked artifact signer must fail");
  assert!(art_err.to_string().to_ascii_lowercase().contains("revoked"), "expected artifact revocation error, got: {art_err}");
}

#[tokio::test]
async fn slsa_provenance_loader_binds_subject_name_and_accepts_multi_subject() {
  use cordis_integrity::{DsseEnvelope, InTotoStatement, ResourceDescriptor, SlsaBuildDefinition, SlsaBuilder, SlsaProvenanceV1, SlsaRunDetails, blake3_hash};

  let wasm = build_static_plugin_wasm(b"slsa-subject-binding", b"ev");
  let kp = MlDsa65Keypair::generate().unwrap();
  let mut trust = TrustStore::new();
  let key_id = trust.insert_with_roles(kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();

  let policy = SlsaProvenancePolicy::new().allow_builder(DEFAULT_SLSA_BUILDER_ID).allow_build_type(DEFAULT_SLSA_BUILD_TYPE);
  let loader = WasmPluginLoader::new(WasmResourceLimits::default()).unwrap().with_trust_store(trust).with_trust_policy(WasmTrustPolicy::Strict).with_provenance_policy(policy);
  let sig_env = sign_wasm_artifact(kp.secret_key(), &wasm, Some("plug".into()), None).unwrap();

  // 1. Single-subject provenance with matching digest but wrong subject name must be rejected.
  let wrong_name_dsse = sign_wasm_slsa_provenance(kp.secret_key(), &wasm, "other-plugin", DEFAULT_SLSA_BUILDER_ID, DEFAULT_SLSA_BUILD_TYPE, BTreeMap::new(), Vec::new()).unwrap();
  let before = loader.ledger_snapshot().total_count();
  let err = loader
    .compile(WasmSource::bytes("plug", wasm.clone()), CompileOptions::default().with_envelope(sig_env.clone()).with_provenance(wrong_name_dsse))
    .await
    .err()
    .expect("mismatched single-subject provenance name must be rejected");
  assert!(err.to_string().contains("subject") || err.to_string().contains("provenance") || err.to_string().contains("SLSA"), "unexpected error: {err}");
  assert!(loader.ledger_snapshot().total_count() > before);

  // 2. Multi-subject in-toto statement containing the verified plugin name succeeds.
  let provenance = SlsaProvenanceV1 {
    build_definition: SlsaBuildDefinition { build_type: DEFAULT_SLSA_BUILD_TYPE.into(), external_parameters: BTreeMap::new(), internal_parameters: None, resolved_dependencies: Vec::new() },
    run_details: SlsaRunDetails { builder: SlsaBuilder { id: DEFAULT_SLSA_BUILDER_ID.into(), version: BTreeMap::new(), builder_dependencies: Vec::new() }, metadata: None, byproducts: Vec::new() },
  };
  let multi_stmt =
    InTotoStatement::slsa_v1(vec![ResourceDescriptor::with_blake3("sibling-plugin", blake3_hash(b"other-bytes")), ResourceDescriptor::with_blake3("plug", blake3_hash(&wasm))], provenance);
  let multi_dsse = DsseEnvelope::sign_statement(kp.secret_key(), &multi_stmt).unwrap();
  let compiled = loader
    .compile(WasmSource::bytes("plug", wasm.clone()), CompileOptions::default().with_envelope(sig_env).with_provenance(multi_dsse.clone()))
    .await
    .unwrap()
    .expect("multi-subject provenance matching verified plugin name must succeed");
  assert_eq!(compiled.signer_key_id(), Some(key_id));

  // 3. Same multi-subject statement rejected when loaded under an unattested plugin name.
  let other_sig = sign_wasm_artifact(kp.secret_key(), &wasm, Some("unlisted-plugin".into()), None).unwrap();
  let err = loader
    .compile(WasmSource::bytes("unlisted-plugin", wasm), CompileOptions::default().with_envelope(other_sig).with_provenance(multi_dsse))
    .await
    .err()
    .expect("multi-subject provenance must reject unattested plugin name");
  assert!(err.to_string().contains("subject") || err.to_string().contains("provenance") || err.to_string().contains("SLSA"), "unexpected error: {err}");
}
