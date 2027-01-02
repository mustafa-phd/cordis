use std::collections::BTreeMap;

use cordis_integrity::{KeyRoles, MAX_DSSE_ENVELOPE_BYTES, MlDsa65Keypair, TrustStore};
use cordis_package_wasm::{
  CompileOptions, DEFAULT_SLSA_BUILD_TYPE, DEFAULT_SLSA_BUILDER_ID, SlsaProvenancePolicy, WasmHostError, WasmPluginLoader, WasmResourceLimits, WasmSource, WasmTrustPolicy, encode_wasm_envelope,
  sign_wasm_artifact, sign_wasm_slsa_provenance, verify_wasm_slsa_provenance, verify_wasm_slsa_provenance_at, wasm_provenance_sidecar_path, wasm_signature_sidecar_path,
};

use super::common::{TempDir, build_static_plugin_wasm};

fn unwrap_err_inner(mut err: &WasmHostError) -> &WasmHostError {
  while let WasmHostError::Plugin { source, .. } = err {
    err = source.as_ref();
  }
  err
}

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
  assert!(matches!(err, WasmHostError::IntegrityMismatch { ref reason, .. } if reason.contains("builder.id") && reason.contains("is not allowed")), "unexpected error: {err}");

  // Policy violation: mismatched build type.
  let bad_type = SlsaProvenancePolicy::new().allow_builder("https://ci.example.com/builder/v1").allow_build_type("https://other.example.com/build@v9");
  let err = verify_wasm_slsa_provenance(&trust, &wasm, &dsse, Some("demo-plugin"), &bad_type).unwrap_err();
  assert!(matches!(err, WasmHostError::IntegrityMismatch { ref reason, .. } if reason.contains("buildType") && reason.contains("is not allowed")), "unexpected error: {err}");

  // Tampered WASM bytes must fail subject digest verification.
  let mut tampered = wasm.clone();
  tampered.push(0x00);
  let err = verify_wasm_slsa_provenance(&trust, &tampered, &dsse, Some("demo-plugin"), &policy).unwrap_err();
  assert!(matches!(err, WasmHostError::IntegrityMismatch { ref reason, .. } if reason.contains("digest mismatch")), "unexpected error: {err}");

  // Mismatched plugin_name must fail in-toto subject lookup.
  let err = verify_wasm_slsa_provenance(&trust, &wasm, &dsse, Some("other-plugin"), &policy).unwrap_err();
  assert!(matches!(err, WasmHostError::IntegrityMismatch { ref reason, .. } if reason.contains("in-toto subject \"other-plugin\" not found")), "unexpected error: {err}");

  // Forged DSSE PAE payloadType swap must fail envelope PAE signature verification.
  let mut forged_type = dsse.clone();
  forged_type.payload_type = "application/vnd.in-toto+json;forged=1".to_owned();
  let err = verify_wasm_slsa_provenance(&trust, &wasm, &forged_type, Some("demo-plugin"), &policy).unwrap_err();
  assert!(matches!(err, WasmHostError::IntegrityMismatch { ref reason, .. } if reason == "SLSA provenance signature or subject verification failed"), "unexpected error: {err}");

  // Key lacking WASM_PLUGIN role must be rejected.
  let mut wrong_role = TrustStore::new();
  wrong_role.insert_with_roles(kp.public_key().clone(), KeyRoles::CHECKPOINT).unwrap();
  let err = verify_wasm_slsa_provenance(&wrong_role, &wasm, &dsse, Some("demo-plugin"), &policy).unwrap_err();
  assert!(
    matches!(err, WasmHostError::UnauthorizedKeyRole { key_id: k, required, actual } if k == key_id && required == KeyRoles::WASM_PLUGIN && actual == KeyRoles::CHECKPOINT),
    "unexpected error: {err}"
  );

  // Revoked key must be rejected.
  let mut revoked = trust.clone();
  revoked.revoke(key_id);
  let err = verify_wasm_slsa_provenance(&revoked, &wasm, &dsse, Some("demo-plugin"), &policy).unwrap_err();
  assert!(matches!(err, WasmHostError::RevokedKey { key_id: k } if k == key_id), "unexpected error: {err}");

  // Key validity window boundaries via verify_wasm_slsa_provenance_at.
  let windowed_dsse = cordis_package_wasm::sign_wasm_slsa_provenance_at(
    kp.secret_key(),
    &wasm,
    "demo-plugin",
    "https://ci.example.com/builder/v1",
    "https://cordis.dev/build/custom@v1",
    BTreeMap::new(),
    Vec::new(),
    Some(1_000),
  )
  .unwrap();
  let mut windowed = TrustStore::new();
  windowed.insert_with_window_and_roles(kp.public_key().clone(), Some(1_000), Some(2_000), KeyRoles::WASM_PLUGIN).unwrap();
  verify_wasm_slsa_provenance_at(&windowed, &wasm, &windowed_dsse, Some("demo-plugin"), &policy, 1_000).unwrap();
  verify_wasm_slsa_provenance_at(&windowed, &wasm, &windowed_dsse, Some("demo-plugin"), &policy, 2_000).unwrap();
  let early = verify_wasm_slsa_provenance_at(&windowed, &wasm, &windowed_dsse, Some("demo-plugin"), &policy, 999).unwrap_err();
  assert!(matches!(early, WasmHostError::SignatureNotYetValid { key_id: k, not_before: 1_000, now: 999 } if k == key_id), "unexpected error: {early}");
  let expired = verify_wasm_slsa_provenance_at(&windowed, &wasm, &windowed_dsse, Some("demo-plugin"), &policy, 2_001).unwrap_err();
  assert!(matches!(expired, WasmHostError::SignatureExpired { key_id: k, expires_at: 2_000, now: 2_001 } if k == key_id), "unexpected error: {expired}");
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
  assert!(matches!(unwrap_err_inner(&missing_err), WasmHostError::IntegrityMismatch { reason, .. } if reason.starts_with("missing SLSA provenance sidecar ")), "unexpected error: {missing_err}");
  assert!(loader.ledger_snapshot().iter().any(|e| e.kind == "wasm.rejected"));

  // 1b. Oversized .wasm.intoto.json sidecar exceeding MAX_DSSE_ENVELOPE_BYTES must fail with FileTooLarge.
  let prov_path = wasm_provenance_sidecar_path(&wasm_path);
  std::fs::write(&prov_path, vec![b' '; MAX_DSSE_ENVELOPE_BYTES + 1]).unwrap();
  let oversized_err = loader.compile(WasmSource::file(&wasm_path), CompileOptions::default()).await.err().expect("expected oversized provenance error");
  assert!(
    matches!(unwrap_err_inner(&oversized_err), WasmHostError::FileTooLarge { actual_bytes, max_bytes, .. } if *actual_bytes > MAX_DSSE_ENVELOPE_BYTES as u64 && *max_bytes == MAX_DSSE_ENVELOPE_BYTES),
    "unexpected error: {oversized_err}"
  );

  // 2. Write valid .wasm.intoto.json sidecar -> compile succeeds (twice, exercising cache hit).
  let dsse = sign_wasm_slsa_provenance(kp.secret_key(), &wasm, "plug", DEFAULT_SLSA_BUILDER_ID, DEFAULT_SLSA_BUILD_TYPE, BTreeMap::new(), Vec::new()).unwrap();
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
  assert!(matches!(unwrap_err_inner(&pol_err), WasmHostError::IntegrityMismatch { reason, .. } if reason.contains("builder.id") && reason.contains("is not allowed")), "unexpected error: {pol_err}");
  assert!(loader.ledger_snapshot().total_count() > count_before);

  // 5. Symlinked .wasm.intoto.json sidecar must be rejected on Unix.
  #[cfg(unix)]
  {
    let target = dir.join("real.intoto.json");
    std::fs::write(&target, dsse.to_json().unwrap()).unwrap();
    std::fs::remove_file(&prov_path).unwrap();
    std::os::unix::fs::symlink(&target, &prov_path).unwrap();
    let sym_err = loader.compile(WasmSource::file(&wasm_path), CompileOptions::default()).await.err().expect("expected symlink error");
    assert!(matches!(unwrap_err_inner(&sym_err), WasmHostError::Io { .. }), "expected confined IO symlink error, got: {sym_err}");
    let sym_msg = sym_err.to_string().to_ascii_lowercase();
    assert!(sym_msg.contains("symbolic link"), "expected symlink rejection, got: {sym_err}");
  }

  // 6. Revoking signer key in updated loader trust store rejects previously-verified provenance.
  let mut revoked_trust = trust.clone();
  revoked_trust.revoke(key_id);
  let revoked_loader = loader.with_trust_store(revoked_trust);
  let rev_err = revoked_loader.compile(WasmSource::bytes("plug", wasm), CompileOptions::default().with_envelope(sig_env).with_provenance(dsse)).await.err().expect("expected revocation error");
  assert!(matches!(unwrap_err_inner(&rev_err), WasmHostError::RevokedKey { key_id: k } if *k == key_id), "expected revocation error, got: {rev_err}");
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
  assert!(matches!(unwrap_err_inner(&rev_err), WasmHostError::RevokedKey { key_id: k } if *k == prov_key_id), "expected revoked error, got: {rev_err}");
  assert!(prov_revoked_loader.ledger_snapshot().total_count() > before_rev);
  assert!(prov_revoked_loader.ledger_snapshot().iter().any(|e| e.kind == "wasm.rejected"));

  // 3. Expiring ONLY the provenance signer key must reject cached into_component and log wasm.rejected.
  let mut prov_expired_trust = TrustStore::new();
  prov_expired_trust.insert_with_roles(artifact_kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
  prov_expired_trust.insert_with_window_and_roles(prov_kp.public_key().clone(), None, Some(1), KeyRoles::WASM_PLUGIN).unwrap();
  let prov_expired_loader = loader.clone().with_trust_store(prov_expired_trust);
  let before_exp = prov_expired_loader.ledger_snapshot().total_count();
  let exp_err = prov_expired_loader.into_component(compiled.clone(), ComponentOptions::default()).err().expect("expired provenance signer must be rejected");
  assert!(matches!(unwrap_err_inner(&exp_err), WasmHostError::SignatureExpired { key_id: k, expires_at: 1, .. } if *k == prov_key_id), "expected expired error, got: {exp_err}");
  assert!(prov_expired_loader.ledger_snapshot().total_count() > before_exp);

  // 4. Switching to a stricter loader SlsaProvenancePolicy must reject cached into_component and log wasm.rejected.
  let stricter_policy = SlsaProvenancePolicy::new().allow_builder("https://strict-ci.example.com/v2").allow_build_type(DEFAULT_SLSA_BUILD_TYPE);
  let stricter_loader = loader.clone().with_provenance_policy(stricter_policy);
  let before_pol = stricter_loader.ledger_snapshot().total_count();
  let pol_err = stricter_loader.into_component(compiled.clone(), ComponentOptions::default()).err().expect("policy change must reject cached plugin");
  assert!(
    matches!(unwrap_err_inner(&pol_err), WasmHostError::IntegrityMismatch { reason, .. } if reason == "SLSA provenance policy changed since plugin was compiled"),
    "expected policy mismatch error, got: {pol_err}"
  );
  assert!(stricter_loader.ledger_snapshot().total_count() > before_pol);

  // 5. A plugin compiled on a loader WITHOUT provenance policy must fail if passed to a loader WITH provenance policy.
  let no_prov_loader = WasmPluginLoader::new(WasmResourceLimits::default()).unwrap().with_trust_store(trust.clone()).with_trust_policy(WasmTrustPolicy::Strict);
  let no_prov_compiled = no_prov_loader.compile(WasmSource::bytes("plug", wasm), CompileOptions::default().with_envelope(sig_env)).await.unwrap().expect("compiled without provenance");
  let before_missing = loader.ledger_snapshot().total_count();
  let missing_err = loader.into_component(no_prov_compiled, ComponentOptions::default()).err().expect("plugin without provenance must be rejected");
  assert!(
    matches!(unwrap_err_inner(&missing_err), WasmHostError::IntegrityMismatch { reason, .. } if reason == "SLSA provenance policy is configured but cached plugin has no verified provenance attestation"),
    "expected missing provenance error, got: {missing_err}"
  );
  assert!(loader.ledger_snapshot().total_count() > before_missing);

  // 6. Revoking artifact signer while provenance signer stays valid still fails.
  let mut revoked_art_trust = trust;
  revoked_art_trust.revoke(artifact_key_id);
  let revoked_art_loader = loader.with_trust_store(revoked_art_trust);
  let art_err = revoked_art_loader.into_component(compiled, ComponentOptions::default()).err().expect("revoked artifact signer must fail");
  assert!(matches!(unwrap_err_inner(&art_err), WasmHostError::RevokedKey { key_id: k } if *k == artifact_key_id), "expected artifact revocation error, got: {art_err}");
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
  assert!(matches!(unwrap_err_inner(&err), WasmHostError::IntegrityMismatch { reason, .. } if reason.contains("in-toto subject \"plug\" not found")), "unexpected error: {err}");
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
  assert!(matches!(unwrap_err_inner(&err), WasmHostError::IntegrityMismatch { reason, .. } if reason.contains("in-toto subject \"unlisted-plugin\" not found")), "unexpected error: {err}");
}

#[tokio::test]
async fn slsa_provenance_into_component_rejects_manifest_rename_subject_mismatch() {
  use cordis_package_wasm::{ComponentOptions, WasmPluginManifest};

  let wasm = build_static_plugin_wasm(b"slsa-rename-check", b"ev");
  let kp = MlDsa65Keypair::generate().unwrap();
  let mut trust = TrustStore::new();
  trust.insert_with_roles(kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();

  let policy = SlsaProvenancePolicy::new().allow_builder(DEFAULT_SLSA_BUILDER_ID).allow_build_type(DEFAULT_SLSA_BUILD_TYPE);
  let loader = WasmPluginLoader::new(WasmResourceLimits::default()).unwrap().with_trust_store(trust).with_trust_policy(WasmTrustPolicy::Strict).with_provenance_policy(policy);

  // Compile signed plugin "plug" with provenance attested for subject "plug".
  let sig_env = sign_wasm_artifact(kp.secret_key(), &wasm, Some("plug".into()), None).unwrap();
  let dsse = sign_wasm_slsa_provenance(kp.secret_key(), &wasm, "plug", DEFAULT_SLSA_BUILDER_ID, DEFAULT_SLSA_BUILD_TYPE, BTreeMap::new(), Vec::new()).unwrap();
  let compiled = loader.compile(WasmSource::bytes("plug", wasm.clone()), CompileOptions::default().with_envelope(sig_env).with_provenance(dsse)).await.unwrap().expect("compiled");

  // Passing a signed manifest that renames canonical_name to "renamed-plug" must be rejected with IntegrityMismatch + wasm.rejected ledger event.
  let mut renamed_manifest = WasmPluginManifest::new("renamed-plug");
  renamed_manifest.signature = Some(sign_wasm_artifact(kp.secret_key(), &wasm, Some("renamed-plug".into()), Some(&renamed_manifest)).unwrap());
  let before = loader.ledger_snapshot().total_count();
  let err = loader.into_component(compiled, ComponentOptions::default().with_manifest(renamed_manifest)).err().expect("renamed precompiled plugin must be rejected on provenance subject mismatch");
  assert!(
    matches!(unwrap_err_inner(&err), WasmHostError::IntegrityMismatch { plugin_name, reason } if plugin_name == "renamed-plug" && reason.contains("subject") && reason.contains("plug")),
    "expected IntegrityMismatch for subject mismatch, got: {err}"
  );
  assert!(loader.ledger_snapshot().total_count() > before);
  assert!(loader.ledger_snapshot().iter().any(|e| e.kind == "wasm.rejected"));
}

#[tokio::test]
async fn slsa_provenance_enforces_max_age_secs_on_cache_hit_and_compiled_reuse() {
  use cordis_integrity::{
    DsseEnvelope, InTotoStatement, ResourceDescriptor, SlsaBuildDefinition, SlsaBuildMetadata, SlsaBuilder, SlsaProvenanceV1, SlsaRunDetails, blake3_hash, verify_unix_timestamp_freshness,
  };
  use cordis_package_wasm::ComponentOptions;
  use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
  };

  let wasm = build_static_plugin_wasm(b"slsa-freshness", b"ev");
  let kp = MlDsa65Keypair::generate().unwrap();
  let mut trust = TrustStore::new();
  trust.insert_with_roles(kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();

  // 2023-11-14T22:13:20Z == 1_700_000_000 Unix seconds.
  let finished_on_secs = 1_700_000_000u64;
  let now = Arc::new(AtomicU64::new(finished_on_secs + 10));
  let clock_ref = Arc::clone(&now);
  let policy = SlsaProvenancePolicy::new().allow_builder(DEFAULT_SLSA_BUILDER_ID).allow_build_type(DEFAULT_SLSA_BUILD_TYPE).with_max_age_secs(60);

  let loader = WasmPluginLoader::new(WasmResourceLimits::default())
    .unwrap()
    .with_trust_store(trust.clone())
    .with_trust_policy(WasmTrustPolicy::Strict)
    .with_provenance_policy(policy.clone())
    .with_clock(Arc::new(move || clock_ref.load(Ordering::Acquire)));

  let sig_env = sign_wasm_artifact(kp.secret_key(), &wasm, Some("plug".into()), None).unwrap();
  let prov = SlsaProvenanceV1 {
    build_definition: SlsaBuildDefinition { build_type: DEFAULT_SLSA_BUILD_TYPE.into(), external_parameters: BTreeMap::new(), internal_parameters: None, resolved_dependencies: Vec::new() },
    run_details: SlsaRunDetails {
      builder: SlsaBuilder { id: DEFAULT_SLSA_BUILDER_ID.into(), version: BTreeMap::new(), builder_dependencies: Vec::new() },
      metadata: Some(SlsaBuildMetadata { invocation_id: None, started_on: None, finished_on: Some("2023-11-14T22:13:20Z".into()) }),
      byproducts: Vec::new(),
    },
  };
  assert_eq!(prov.finished_on_unix_secs(), Some(finished_on_secs));
  let stmt = InTotoStatement::slsa_v1(vec![ResourceDescriptor::with_blake3("plug", blake3_hash(&wasm))], prov);
  let dsse = DsseEnvelope::sign_statement(kp.secret_key(), &stmt).unwrap();

  // 1. Initial compile at t = finished_on + 10 succeeds (populates prov_cache).
  let compiled = loader
    .compile(WasmSource::bytes("plug", wasm.clone()), CompileOptions::default().with_envelope(sig_env.clone()).with_provenance(dsse.clone()))
    .await
    .unwrap()
    .expect("fresh provenance must compile");

  // 2. Second compile at t = finished_on + 60 hits prov_cache at exact max_age boundary and succeeds.
  now.store(finished_on_secs + 60, Ordering::Release);
  let _compiled2 = loader
    .compile(WasmSource::bytes("plug", wasm.clone()), CompileOptions::default().with_envelope(sig_env.clone()).with_provenance(dsse.clone()))
    .await
    .unwrap()
    .expect("provenance at exact max_age boundary must hit cache and succeed");

  // 3. CompiledWasmPlugin reuse at exact max_age boundary succeeds.
  loader.into_component(compiled.clone(), ComponentOptions::default()).expect("compiled reuse at max_age boundary must succeed");

  // 4. Advance clock past max_age_secs (t = finished_on + 61): prov_cache hit MUST reject and log wasm.rejected.
  now.store(finished_on_secs + 61, Ordering::Release);
  let before_cache_reject = loader.ledger_snapshot().total_count();
  let cache_err = loader
    .compile(WasmSource::bytes("plug", wasm.clone()), CompileOptions::default().with_envelope(sig_env.clone()).with_provenance(dsse))
    .await
    .err()
    .expect("expired provenance must be rejected on prov_cache hit");
  assert!(matches!(unwrap_err_inner(&cache_err), WasmHostError::IntegrityMismatch { reason, .. } if reason.contains("exceeds max_age_secs 60")), "unexpected cache hit error: {cache_err}");
  assert!(loader.ledger_snapshot().total_count() > before_cache_reject);

  // 5. CompiledWasmPlugin reuse after expiration MUST reject and record wasm.rejected ledger event.
  let before_reuse_reject = loader.ledger_snapshot().total_count();
  let reuse_err = loader.into_component(compiled, ComponentOptions::default()).err().expect("expired compiled plugin must be rejected on reuse");
  assert!(matches!(unwrap_err_inner(&reuse_err), WasmHostError::IntegrityMismatch { reason, .. } if reason.contains("exceeds max_age_secs 60")), "unexpected compiled reuse error: {reuse_err}");
  assert!(loader.ledger_snapshot().total_count() > before_reuse_reject);

  // 6. Missing metadata.finishedOn is rejected whenever max_age_secs is set.
  let err_fin = policy.verify_finished_on_freshness(None, Some(finished_on_secs + 10)).unwrap_err();
  assert!(err_fin.to_string().contains("finishedOn"), "expected finishedOn error, got: {err_fin}");
  let err_ts = verify_unix_timestamp_freshness(None, None, Some(60), Some(finished_on_secs + 10), "SLSA", "metadata.finishedOn").unwrap_err();
  assert!(err_ts.to_string().contains("finishedOn"), "expected finishedOn error, got: {err_ts}");
  now.store(finished_on_secs + 10, Ordering::Release);
  let no_ts_dsse = cordis_package_wasm::sign_wasm_slsa_provenance_at(kp.secret_key(), &wasm, "plug", DEFAULT_SLSA_BUILDER_ID, DEFAULT_SLSA_BUILD_TYPE, BTreeMap::new(), Vec::new(), None).unwrap();
  let missing_ts_err = loader
    .compile(WasmSource::bytes("plug", wasm), CompileOptions::default().with_envelope(sig_env).with_provenance(no_ts_dsse))
    .await
    .err()
    .expect("missing finishedOn must fail when max_age_secs is configured");
  assert!(
    matches!(unwrap_err_inner(&missing_ts_err), WasmHostError::IntegrityMismatch { reason, .. } if reason.contains("missing required metadata.finishedOn")),
    "unexpected error: {missing_ts_err}"
  );
}

#[tokio::test]
async fn trust_store_path_delegation_scopes_wasm_plugin_signing_keys() {
  use cordis_integrity::PathDelegation;

  let wasm = build_static_plugin_wasm(b"delegation-test", b"ev");
  let kp = MlDsa65Keypair::generate().unwrap();
  let mut trust = TrustStore::new();
  let key_id = trust.insert_with_roles(kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
  trust.add_delegation(PathDelegation::new("plugins-allow", KeyRoles::WASM_PLUGIN, vec![key_id], vec!["allowed-plug".into()], true).unwrap()).unwrap();

  let loader = WasmPluginLoader::new(WasmResourceLimits::default()).unwrap().with_trust_store(trust).with_trust_policy(WasmTrustPolicy::Strict);

  let ok_sig = sign_wasm_artifact(kp.secret_key(), &wasm, Some("allowed-plug".into()), None).unwrap();
  loader.compile(WasmSource::bytes("allowed-plug", wasm.clone()), CompileOptions::default().with_envelope(ok_sig)).await.unwrap().expect("delegated plugin name must compile");

  let denied_sig = sign_wasm_artifact(kp.secret_key(), &wasm, Some("denied-plug".into()), None).unwrap();
  let err = loader.compile(WasmSource::bytes("denied-plug", wasm), CompileOptions::default().with_envelope(denied_sig)).await.err().expect("non-delegated plugin name must be rejected");
  assert!(err.to_string().contains("denied-plug"), "expected path delegation error, got: {err}");
}

#[test]
fn fail_closed_tuf_delegations_reject_unnamed_and_self_labeled_wasm_and_provenance() {
  use cordis_integrity::{PathDelegation, blake3_hash};
  use cordis_package_wasm::{sign_wasm_slsa_provenance_at, verify_wasm_envelope_with_digest_at};

  let wasm = build_static_plugin_wasm(b"fail-closed-delegation", b"ev");
  let digest = blake3_hash(&wasm);
  let kp = MlDsa65Keypair::generate().unwrap();
  let mut trust = TrustStore::new();
  let key_id = trust.insert_with_roles(kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
  trust.add_delegation(PathDelegation::new("plugins-allow", KeyRoles::WASM_PLUGIN, vec![key_id], vec!["allowed-plug".into()], true).unwrap()).unwrap();

  let now = 1_700_000_000u64;
  // Envelope self-labels plugin_name = "allowed-plug", but caller passes expected_name = None and no manifest.
  // Delegated key MUST NOT bypass fail-closed delegation via untrusted env.body.plugin_name.
  let self_labeled_sig = sign_wasm_artifact(kp.secret_key(), &wasm, Some("allowed-plug".into()), None).unwrap();
  let err = verify_wasm_envelope_with_digest_at(&trust, digest, &self_labeled_sig, None, None, now).unwrap_err();
  assert!(err.to_string().contains("not delegated"), "expected fail-closed delegation error, got: {err}");

  // With trusted caller-supplied expected_name matching the delegation, verification succeeds.
  verify_wasm_envelope_with_digest_at(&trust, digest, &self_labeled_sig, Some("allowed-plug"), None, now).unwrap();

  // With trusted caller-supplied expected_name outside the delegation, verification fails.
  let denied_sig = sign_wasm_artifact(kp.secret_key(), &wasm, Some("denied-plug".into()), None).unwrap();
  let err = verify_wasm_envelope_with_digest_at(&trust, digest, &denied_sig, Some("denied-plug"), None, now).unwrap_err();
  assert!(err.to_string().contains("denied-plug"), "expected path delegation rejection, got: {err}");

  // SLSA provenance: None or empty subject_name must fail closed when delegations exist for WASM_PLUGIN.
  let policy = SlsaProvenancePolicy::new().allow_any_builder().allow_any_build_type();
  let dsse = sign_wasm_slsa_provenance_at(kp.secret_key(), &wasm, "allowed-plug", DEFAULT_SLSA_BUILDER_ID, DEFAULT_SLSA_BUILD_TYPE, BTreeMap::new(), Vec::new(), Some(now)).unwrap();
  for subject in [None, Some(""), Some("   ")] {
    let err = verify_wasm_slsa_provenance_at(&trust, &wasm, &dsse, subject, &policy, now).unwrap_err();
    assert!(err.to_string().contains("not delegated") || err.to_string().contains("subject"), "expected fail-closed delegation error for {subject:?}, got: {err}");
  }
  verify_wasm_slsa_provenance_at(&trust, &wasm, &dsse, Some("allowed-plug"), &policy, now).unwrap();

  let denied_dsse = sign_wasm_slsa_provenance_at(kp.secret_key(), &wasm, "denied-plug", DEFAULT_SLSA_BUILDER_ID, DEFAULT_SLSA_BUILD_TYPE, BTreeMap::new(), Vec::new(), Some(now)).unwrap();
  let err = verify_wasm_slsa_provenance_at(&trust, &wasm, &denied_dsse, Some("denied-plug"), &policy, now).unwrap_err();
  assert!(err.to_string().contains("denied-plug"), "expected provenance path delegation rejection, got: {err}");
}

#[test]
fn sign_wasm_slsa_provenance_emits_rfc3339_finished_on_and_enforces_freshness() {
  use cordis_package_wasm::sign_wasm_slsa_provenance_at;

  let wasm = build_static_plugin_wasm(b"finished-on-test", b"ev");
  let kp = MlDsa65Keypair::generate().unwrap();
  let mut trust = TrustStore::new();
  trust.insert_with_roles(kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();

  // Default sign_wasm_slsa_provenance populates metadata.finishedOn with current UTC timestamp.
  let policy = SlsaProvenancePolicy::new().allow_any_builder().allow_any_build_type().with_max_age_secs(3600);
  let dsse_now = sign_wasm_slsa_provenance(kp.secret_key(), &wasm, "plug", DEFAULT_SLSA_BUILDER_ID, DEFAULT_SLSA_BUILD_TYPE, BTreeMap::new(), Vec::new()).unwrap();
  let (_, stmt_now) = verify_wasm_slsa_provenance(&trust, &wasm, &dsse_now, Some("plug"), &policy).unwrap();
  let finished_str = stmt_now.predicate.run_details.metadata.as_ref().and_then(|m| m.finished_on.as_deref()).expect("finishedOn must be populated");
  assert!(finished_str.ends_with('Z'), "expected UTC RFC 3339 finishedOn, got: {finished_str}");
  assert!(stmt_now.predicate.finished_on_unix_secs().is_some());

  // Deterministic sign_wasm_slsa_provenance_at emits exact RFC 3339 UTC and enforces max_age / min_finished_on.
  let ts = 1_700_000_000u64;
  let dsse_at = sign_wasm_slsa_provenance_at(kp.secret_key(), &wasm, "plug", DEFAULT_SLSA_BUILDER_ID, DEFAULT_SLSA_BUILD_TYPE, BTreeMap::new(), Vec::new(), Some(ts)).unwrap();
  let fresh_policy = SlsaProvenancePolicy::new().allow_any_builder().allow_any_build_type().with_max_age_secs(60).require_min_finished_on(ts);
  let (_, stmt_at) = verify_wasm_slsa_provenance_at(&trust, &wasm, &dsse_at, Some("plug"), &fresh_policy, ts + 30).unwrap();
  assert_eq!(stmt_at.predicate.run_details.metadata.as_ref().and_then(|m| m.finished_on.as_deref()), Some("2023-11-14T22:13:20Z"));

  let err_age = verify_wasm_slsa_provenance_at(&trust, &wasm, &dsse_at, Some("plug"), &fresh_policy, ts + 61).unwrap_err();
  assert!(err_age.to_string().contains("exceeds max_age_secs 60"), "unexpected max_age error: {err_age}");

  let min_policy = SlsaProvenancePolicy::new().allow_any_builder().allow_any_build_type().require_min_finished_on(ts + 1);
  let err_min = verify_wasm_slsa_provenance_at(&trust, &wasm, &dsse_at, Some("plug"), &min_policy, ts + 10).unwrap_err();
  assert!(err_min.to_string().contains("precedes policy minimum"), "unexpected min_finished_on error: {err_min}");
}

#[tokio::test]
async fn tuf_delegation_preserves_host_fallback_names_for_manifest_and_confined_bundle() {
  use cordis_integrity::{PathDelegation, blake3_hash};
  use cordis_package_wasm::{WASM_MANIFEST_SIDECAR_EXT, WasmCapabilityCeilingPolicy, WasmCapabilitySet, WasmPluginManifest, encode_postcard, verify_confined_wasm_artifact};

  let wasm = build_static_plugin_wasm(b"delegation-fallback", b"ev");
  let kp = MlDsa65Keypair::generate().unwrap();
  let mut trust = TrustStore::new();
  let key_id = trust.insert_with_roles(kp.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
  trust.add_delegation(PathDelegation::new("plugins-allow", KeyRoles::WASM_PLUGIN, vec![key_id], vec!["allowed-plug".into()], true).unwrap()).unwrap();

  // 1. Manifest with empty name + embedded signature (no plugin_name in envelope) must use host-known fallback name.
  let mut empty_name_manifest = WasmPluginManifest::new("").with_inject(["db"]).with_expected_blake3(blake3_hash(&wasm).to_hex());
  let sig_with_manifest = sign_wasm_artifact(kp.secret_key(), &wasm, None, Some(&empty_name_manifest)).unwrap();
  empty_name_manifest.signature = Some(sig_with_manifest);

  let loader = WasmPluginLoader::new(WasmResourceLimits::default())
    .unwrap()
    .with_trust_store(trust.clone())
    .with_trust_policy(WasmTrustPolicy::Strict)
    .with_capability_ceiling(WasmCapabilityCeilingPolicy::TrustGatedPassthrough { fallback: WasmCapabilitySet::deny_all() });

  loader
    .compile(WasmSource::bytes("allowed-plug", wasm.clone()), CompileOptions::default().with_manifest(empty_name_manifest.clone()))
    .await
    .unwrap()
    .expect("empty-name manifest with delegated host fallback name must compile");

  let denied_err = loader
    .compile(WasmSource::bytes("denied-plug", wasm.clone()), CompileOptions::default().with_manifest(empty_name_manifest.clone()))
    .await
    .err()
    .expect("non-delegated host fallback name must be rejected");
  assert!(denied_err.to_string().contains("denied-plug"), "expected path delegation rejection, got: {denied_err}");

  // 2. TrustGatedPassthrough inject resolution must preserve fallback plugin name when manifest.name is empty.
  let allowed_inject = loader.resolve_manifest_inject_for_plugin(&empty_name_manifest, Some("allowed-plug"));
  assert!(allowed_inject.contains("db"), "delegated plugin must pass trust-gated inject passthrough");

  let denied_inject = loader.resolve_manifest_inject_for_plugin(&empty_name_manifest, Some("denied-plug"));
  assert!(!denied_inject.contains("db"), "non-delegated plugin must not pass trust-gated inject passthrough");

  // 3. Confined bundle verification with expected_name: None preserves the .wasm file stem fallback.
  let tmp = TempDir::new("tuf-confined-fallback");
  let allowed_path = tmp.path().join("allowed-plug.wasm");
  let denied_path = tmp.path().join("denied-plug.wasm");
  let raw_sig = sign_wasm_artifact(kp.secret_key(), &wasm, None, None).unwrap();
  std::fs::write(&allowed_path, &wasm).unwrap();
  std::fs::write(wasm_signature_sidecar_path(&allowed_path), encode_wasm_envelope(&raw_sig).unwrap()).unwrap();
  std::fs::write(&denied_path, &wasm).unwrap();
  std::fs::write(wasm_signature_sidecar_path(&denied_path), encode_wasm_envelope(&raw_sig).unwrap()).unwrap();

  verify_confined_wasm_artifact(&allowed_path, Some(tmp.path()), &trust, None, 1024 * 1024, 64 * 1024, 64 * 1024).expect("confined bundle must fall back to allowed-plug file stem");

  let confined_err = verify_confined_wasm_artifact(&denied_path, Some(tmp.path()), &trust, None, 1024 * 1024, 64 * 1024, 64 * 1024).unwrap_err();
  assert!(confined_err.to_string().contains("denied-plug"), "expected stem delegation rejection, got: {confined_err}");

  // 4. Confined bundle with an empty-name sidecar manifest also falls back to the .wasm file stem.
  let mut empty_sidecar_manifest = WasmPluginManifest::new("");
  let sidecar_sig = sign_wasm_artifact(kp.secret_key(), &wasm, None, Some(&empty_sidecar_manifest)).unwrap();
  empty_sidecar_manifest.signature = Some(sidecar_sig.clone());
  let sidecar_manifest_path = tmp.path().join(format!("allowed-plug.wasm.{WASM_MANIFEST_SIDECAR_EXT}"));
  std::fs::write(&sidecar_manifest_path, encode_postcard(&empty_sidecar_manifest).unwrap()).unwrap();
  std::fs::write(wasm_signature_sidecar_path(&allowed_path), encode_wasm_envelope(&sidecar_sig).unwrap()).unwrap();

  verify_confined_wasm_artifact(&allowed_path, Some(tmp.path()), &trust, None, 1024 * 1024, 64 * 1024, 64 * 1024)
    .expect("confined bundle with empty-name sidecar manifest must fall back to file stem");
}

#[cfg(all(feature = "safe-open", not(target_arch = "wasm32")))]
#[test]
fn tuf_delegation_rejects_unsigned_manifest_name_and_filename_stem_bypass() {
  use cordis_integrity::PathDelegation;
  use cordis_package_wasm::{WASM_MANIFEST_SIDECAR_EXT, WasmPluginManifest, encode_postcard, verify_confined_wasm_artifact};

  let wasm = build_static_plugin_wasm(b"delegation-bypass-regression", b"ev");
  let kp_slash = MlDsa65Keypair::generate().unwrap();
  let mut trust_slash = TrustStore::new();
  let key_slash = trust_slash.insert_with_roles(kp_slash.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
  trust_slash.add_delegation(PathDelegation::new("acme-slash", KeyRoles::WASM_PLUGIN, vec![key_slash], vec!["acme/*".into()], true).unwrap()).unwrap();

  let kp_dash = MlDsa65Keypair::generate().unwrap();
  let mut trust_dash = TrustStore::new();
  let key_dash = trust_dash.insert_with_roles(kp_dash.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
  trust_dash.add_delegation(PathDelegation::new("acme-dash", KeyRoles::WASM_PLUGIN, vec![key_dash], vec!["acme-*".into()], true).unwrap()).unwrap();

  let tmp = TempDir::new("tuf-delegation-bypass");

  // 1. Attack vector 1: key delegated to `acme/*` signing `plugin_name = Some("forbidden/evil")`
  //    with an unsigned `acme/spoof` sidecar manifest (`manifest_digest = None`) MUST be rejected.
  let evil_slash_path = tmp.path().join("evil.wasm");
  let evil_slash_sig = sign_wasm_artifact(kp_slash.secret_key(), &wasm, Some("forbidden/evil".into()), None).unwrap();
  let unsigned_spoof_manifest = WasmPluginManifest::new("acme/spoof");
  std::fs::write(&evil_slash_path, &wasm).unwrap();
  std::fs::write(wasm_signature_sidecar_path(&evil_slash_path), encode_wasm_envelope(&evil_slash_sig).unwrap()).unwrap();
  std::fs::write(tmp.path().join(format!("evil.wasm.{WASM_MANIFEST_SIDECAR_EXT}")), encode_postcard(&unsigned_spoof_manifest).unwrap()).unwrap();

  let err1 = verify_confined_wasm_artifact(&evil_slash_path, Some(tmp.path()), &trust_slash, None, 1024 * 1024, 64 * 1024, 64 * 1024)
    .expect_err("unsigned acme/spoof sidecar manifest must not bypass acme/* delegation");
  assert!(err1.to_string().contains("not delegated"), "expected path delegation rejection, got: {err1}");

  // 1b. Unsigned `acme/spoof` sidecar with `plugin_name = None` on `forbidden.wasm` MUST also be rejected.
  let unnamed_path = tmp.path().join("forbidden.wasm");
  let unnamed_sig = sign_wasm_artifact(kp_slash.secret_key(), &wasm, None, None).unwrap();
  std::fs::write(&unnamed_path, &wasm).unwrap();
  std::fs::write(wasm_signature_sidecar_path(&unnamed_path), encode_wasm_envelope(&unnamed_sig).unwrap()).unwrap();
  std::fs::write(tmp.path().join(format!("forbidden.wasm.{WASM_MANIFEST_SIDECAR_EXT}")), encode_postcard(&unsigned_spoof_manifest).unwrap()).unwrap();

  let err1b = verify_confined_wasm_artifact(&unnamed_path, Some(tmp.path()), &trust_slash, None, 1024 * 1024, 64 * 1024, 64 * 1024)
    .expect_err("unsigned acme/spoof sidecar manifest must not override forbidden.wasm stem");
  assert!(err1b.to_string().contains("forbidden"), "expected forbidden stem delegation rejection, got: {err1b}");

  // 1c. Digest-bound `acme/spoof` manifest cannot smuggle `plugin_name = Some("forbidden/evil")`.
  let smuggled_path = tmp.path().join("smuggled.wasm");
  let smuggled_sig = sign_wasm_artifact(kp_slash.secret_key(), &wasm, Some("forbidden/evil".into()), Some(&unsigned_spoof_manifest)).unwrap();
  std::fs::write(&smuggled_path, &wasm).unwrap();
  std::fs::write(wasm_signature_sidecar_path(&smuggled_path), encode_wasm_envelope(&smuggled_sig).unwrap()).unwrap();
  std::fs::write(tmp.path().join(format!("smuggled.wasm.{WASM_MANIFEST_SIDECAR_EXT}")), encode_postcard(&unsigned_spoof_manifest).unwrap()).unwrap();

  let err1c = verify_confined_wasm_artifact(&smuggled_path, Some(tmp.path()), &trust_slash, None, 1024 * 1024, 64 * 1024, 64 * 1024)
    .expect_err("bound acme/spoof manifest must not smuggle forbidden/evil plugin_name");
  assert!(err1c.to_string().contains("forbidden/evil"), "expected forbidden/evil delegation rejection, got: {err1c}");

  // 2. Attack vector 2: key delegated to `acme-*` signing `plugin_name = Some("forbidden/evil")`
  //    renamed to `acme-spoof.wasm` MUST be rejected.
  let spoof_dash_path = tmp.path().join("acme-spoof.wasm");
  let evil_dash_sig = sign_wasm_artifact(kp_dash.secret_key(), &wasm, Some("forbidden/evil".into()), None).unwrap();
  std::fs::write(&spoof_dash_path, &wasm).unwrap();
  std::fs::write(wasm_signature_sidecar_path(&spoof_dash_path), encode_wasm_envelope(&evil_dash_sig).unwrap()).unwrap();

  let err2 = verify_confined_wasm_artifact(&spoof_dash_path, Some(tmp.path()), &trust_dash, None, 1024 * 1024, 64 * 1024, 64 * 1024)
    .expect_err("renaming to acme-spoof.wasm must not bypass acme-* delegation for forbidden/evil");
  assert!(err2.to_string().contains("forbidden/evil"), "expected forbidden/evil delegation rejection, got: {err2}");

  // 3. Legitimate delegated signings where `plugin_name` matches the delegation MUST still succeed.
  // 3a. `acme/*` via digest-bound manifest with matching `plugin_name`.
  let legit_slash_path = tmp.path().join("legit_slash.wasm");
  let legit_slash_manifest = WasmPluginManifest::new("acme/legit");
  let legit_slash_sig = sign_wasm_artifact(kp_slash.secret_key(), &wasm, Some("acme/legit".into()), Some(&legit_slash_manifest)).unwrap();
  std::fs::write(&legit_slash_path, &wasm).unwrap();
  std::fs::write(wasm_signature_sidecar_path(&legit_slash_path), encode_wasm_envelope(&legit_slash_sig).unwrap()).unwrap();
  std::fs::write(tmp.path().join(format!("legit_slash.wasm.{WASM_MANIFEST_SIDECAR_EXT}")), encode_postcard(&legit_slash_manifest).unwrap()).unwrap();

  let ok_bound =
    verify_confined_wasm_artifact(&legit_slash_path, Some(tmp.path()), &trust_slash, None, 1024 * 1024, 64 * 1024, 64 * 1024).expect("legitimate acme/legit signing with bound manifest must succeed");
  assert_eq!(ok_bound.signer_key_id, key_slash);

  // 3b. `acme/*` via explicit `expected_name`.
  let ok_expected = verify_confined_wasm_artifact(&legit_slash_path, Some(tmp.path()), &trust_slash, Some("acme/legit"), 1024 * 1024, 64 * 1024, 64 * 1024)
    .expect("legitimate acme/legit signing with expected_name must succeed");
  assert_eq!(ok_expected.signer_key_id, key_slash);

  // 3c. `acme-*` via matching filename stem and `plugin_name`.
  let legit_dash_path = tmp.path().join("acme-legit.wasm");
  let legit_dash_sig = sign_wasm_artifact(kp_dash.secret_key(), &wasm, Some("acme-legit".into()), None).unwrap();
  std::fs::write(&legit_dash_path, &wasm).unwrap();
  std::fs::write(wasm_signature_sidecar_path(&legit_dash_path), encode_wasm_envelope(&legit_dash_sig).unwrap()).unwrap();

  let ok_dash = verify_confined_wasm_artifact(&legit_dash_path, Some(tmp.path()), &trust_dash, None, 1024 * 1024, 64 * 1024, 64 * 1024)
    .expect("legitimate acme-legit signing matching acme-* delegation must succeed");
  assert_eq!(ok_dash.signer_key_id, key_dash);
}
