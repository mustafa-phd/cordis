#![forbid(unsafe_code)]
#![cfg(feature = "attestation")]

use std::collections::BTreeMap;

use cordis_integrity::{
  DsseEnvelope, DsseSignature, IN_TOTO_PAYLOAD_TYPE, IN_TOTO_STATEMENT_V1_TYPE, InTotoStatement, IntegrityError, KeyRoles, MAX_DSSE_ENVELOPE_BYTES, MAX_DSSE_PAYLOAD_BYTES, MAX_DSSE_SIGNATURES,
  MAX_IN_TOTO_SUBJECTS, MlDsa65Keypair, ResourceDescriptor, SLSA_PROVENANCE_V1_PREDICATE_TYPE, SlsaBuildDefinition, SlsaBuildMetadata, SlsaBuilder, SlsaProvenanceV1, SlsaRunDetails, TrustStore,
  blake3_hash, dsse_pae,
};

fn kp(seed: u8) -> MlDsa65Keypair {
  MlDsa65Keypair::from_seed(&[seed; 32])
}

fn sample_slsa_statement(artifact_bytes: &[u8]) -> InTotoStatement<SlsaProvenanceV1> {
  let mut subject = ResourceDescriptor::with_blake3("cordis-plugin.wasm", blake3_hash(artifact_bytes));
  subject.digest.insert("sha256".to_owned(), "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned());
  subject.media_type = Some("application/wasm".to_owned());

  let mut builder_version = BTreeMap::new();
  builder_version.insert("cordis-builder".to_owned(), "1.0.0".to_owned());

  let provenance = SlsaProvenanceV1 {
    build_definition: SlsaBuildDefinition {
      build_type: "https://cordis.dev/build/wasm-plugin/v1".to_owned(),
      external_parameters: serde_json::json!({ "target": "wasm32-wasip2", "profile": "release" }),
      internal_parameters: Some(serde_json::json!({ "deterministic": true })),
      resolved_dependencies: vec![ResourceDescriptor {
        name: Some("Cargo.lock".to_owned()),
        uri: Some("git+https://github.com/mustafa-phd/cordis@refs/heads/main".to_owned()),
        digest: BTreeMap::from([("blake3".to_owned(), blake3_hash(b"cargo-lock-bytes").to_hex())]),
        media_type: None,
      }],
    },
    run_details: SlsaRunDetails {
      builder: SlsaBuilder { id: "https://cordis.dev/builders/ci/v1".to_owned(), version: builder_version },
      metadata: Some(SlsaBuildMetadata { invocation_id: Some("inv-0001".to_owned()), started_on: Some("2026-01-01T00:00:00Z".to_owned()), finished_on: Some("2026-01-01T00:01:00Z".to_owned()) }),
      byproducts: Vec::new(),
    },
  };

  InTotoStatement::slsa_v1(vec![subject], provenance)
}

#[test]
fn dsse_pae_matches_specification_vectors() {
  // Official DSSE PAE specification vector.
  assert_eq!(dsse_pae("http://example.com/HelloWorld", b"hello world"), b"DSSEv1 29 http://example.com/HelloWorld 11 hello world");
  // Empty type and empty payload.
  assert_eq!(dsse_pae("", b""), b"DSSEv1 0  0 ");
  // Binary payload with NUL bytes and exact UTF-8 byte lengths.
  let bin = [0x00u8, 0xFF, 0x10, 0x00];
  let mut expected = b"DSSEv1 24 application/octet-stream 4 ".to_vec();
  expected.extend_from_slice(&bin);
  assert_eq!(dsse_pae("application/octet-stream", &bin), expected);
}

#[test]
fn dsse_sign_verify_tampering_json_roundtrip_and_bounds() {
  let signer = kp(1);
  let other = kp(2);
  let payload = b"{\"hello\":\"world\"}";

  // Randomized + deterministic signing both verify and roundtrip through JSON.
  let env_rand = DsseEnvelope::sign(signer.secret_key(), "application/json", payload).unwrap();
  assert_eq!(env_rand.verify_with_key(signer.public_key()).unwrap(), payload);

  let env = DsseEnvelope::sign_deterministic(signer.secret_key(), "application/json", payload).unwrap();
  let env_det2 = DsseEnvelope::sign_deterministic(signer.secret_key(), "application/json", payload).unwrap();
  assert_eq!(env, env_det2);

  let json = env.to_json().unwrap();
  let parsed = DsseEnvelope::from_json(&json).unwrap();
  assert_eq!(parsed, env);
  assert_eq!(parsed.verify_with_key(signer.public_key()).unwrap(), payload);

  // Wrong key fails.
  assert_eq!(parsed.verify_with_key(other.public_key()), Err(IntegrityError::VerificationFailed));

  // Tampering payloadType fails (PAE binds payloadType).
  let mut bad_type = parsed.clone();
  bad_type.payload_type = "text/plain".to_owned();
  assert_eq!(bad_type.verify_with_key(signer.public_key()), Err(IntegrityError::VerificationFailed));

  // Tampering payload fails.
  let mut bad_payload = parsed.clone();
  bad_payload.payload = "eyJoZWxsbyI6ImV2aWwifQ==".to_owned();
  assert_eq!(bad_payload.verify_with_key(signer.public_key()), Err(IntegrityError::VerificationFailed));

  // Empty signatures fails.
  let mut no_sigs = parsed.clone();
  no_sigs.signatures.clear();
  assert_eq!(no_sigs.verify_with_key(signer.public_key()), Err(IntegrityError::VerificationFailed));

  // Bounds enforcement.
  let oversized_json = " ".repeat(MAX_DSSE_ENVELOPE_BYTES + 1);
  assert!(matches!(DsseEnvelope::from_json(&oversized_json), Err(IntegrityError::LimitExceeded { kind: "DSSE envelope bytes", .. })));

  let oversized_payload = vec![0x42u8; MAX_DSSE_PAYLOAD_BYTES + 1];
  assert!(matches!(DsseEnvelope::sign_deterministic(signer.secret_key(), "application/octet-stream", &oversized_payload), Err(IntegrityError::LimitExceeded { kind: "DSSE payload bytes", .. })));

  let mut too_many_sigs = parsed.clone();
  too_many_sigs.signatures = (0..=MAX_DSSE_SIGNATURES).map(|_| DsseSignature { keyid: signer.public_key().key_id().to_hex(), sig: String::new() }).collect();
  assert!(matches!(too_many_sigs.to_json(), Err(IntegrityError::LimitExceeded { kind: "DSSE signatures", .. })));

  assert!(matches!(DsseEnvelope::sign_deterministic(signer.secret_key(), "", b"abc"), Err(IntegrityError::Serialization(_))));
}

#[test]
fn dsse_trust_store_enforces_roles_validity_window_and_revocation() {
  let signer = kp(10);
  let env = DsseEnvelope::sign_deterministic(signer.secret_key(), IN_TOTO_PAYLOAD_TYPE, b"{\"ok\":true}").unwrap();
  let kid = signer.public_key().key_id();

  let mut store = TrustStore::new();
  store.insert_with_window_and_roles(signer.public_key().clone(), Some(1_000), Some(2_000), KeyRoles::WASM_PLUGIN).unwrap();

  // Valid role + timestamp inside window.
  let (verified_id, verified_payload) = env.verify_with_trust_store_for_role_at(&store, KeyRoles::WASM_PLUGIN, 1_500).unwrap();
  assert_eq!(verified_id, kid);
  assert_eq!(verified_payload, b"{\"ok\":true}");

  // Unauthorized role rejected.
  assert!(matches!(env.verify_with_trust_store_for_role_at(&store, KeyRoles::CHECKPOINT, 1_500), Err(IntegrityError::UnauthorizedRole { .. })));

  // Not yet valid rejected.
  assert!(matches!(env.verify_with_trust_store_for_role_at(&store, KeyRoles::WASM_PLUGIN, 999), Err(IntegrityError::NotYetValid { .. })));

  // Expired rejected.
  assert!(matches!(env.verify_with_trust_store_for_role_at(&store, KeyRoles::WASM_PLUGIN, 2_001), Err(IntegrityError::Expired { .. })));

  // Revoked key rejected.
  store.revoke(kid);
  assert_eq!(env.verify_with_trust_store_for_role_at(&store, KeyRoles::WASM_PLUGIN, 1_500), Err(IntegrityError::RevokedKey(kid)));
}

#[test]
fn in_toto_slsa_v1_statement_subject_validation_and_bounds() {
  let signer = kp(20);
  let artifact = b"\x00asm\x01\x00\x00\x00cordis-plugin-binary";
  let stmt = sample_slsa_statement(artifact);
  assert_eq!(stmt.statement_type, IN_TOTO_STATEMENT_V1_TYPE);
  assert_eq!(stmt.predicate_type, SLSA_PROVENANCE_V1_PREDICATE_TYPE);

  let env = DsseEnvelope::sign_statement_deterministic(signer.secret_key(), &stmt).unwrap();
  let wire = env.to_json().unwrap();
  let parsed_env = DsseEnvelope::from_json(&wire).unwrap();

  let mut store = TrustStore::new();
  store.insert_with_roles(signer.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
  let (verified_kid, _) = parsed_env.verify_with_trust_store_for_role_at(&store, KeyRoles::WASM_PLUGIN, 1_700_000_000).unwrap();
  assert_eq!(verified_kid, signer.public_key().key_id());

  let decoded: InTotoStatement<SlsaProvenanceV1> = parsed_env.decode_statement().unwrap();
  assert_eq!(decoded, stmt);

  // Subject blake3 verification passes on matching artifact and fails on tampered artifact.
  decoded.verify_subject_blake3(Some("cordis-plugin.wasm"), artifact).unwrap();
  decoded.verify_subject_blake3(None, artifact).unwrap();
  assert!(matches!(decoded.verify_subject_blake3(Some("cordis-plugin.wasm"), b"tampered-wasm"), Err(IntegrityError::DigestMismatch { .. })));
  assert!(matches!(decoded.verify_subject_blake3(Some("missing.wasm"), artifact), Err(IntegrityError::Serialization(_))));

  // Malformed sha256 hex digest rejected.
  let mut bad_sha256 = stmt.clone();
  bad_sha256.subject[0].digest.insert("sha256".to_owned(), "zzzz-not-hex".to_owned());
  assert!(matches!(bad_sha256.validate(), Err(IntegrityError::InvalidHex(_))));

  // Wrong _type rejected.
  let mut bad_type = stmt.clone();
  bad_type.statement_type = "https://in-toto.io/Statement/v0.1".to_owned();
  assert!(matches!(bad_type.validate(), Err(IntegrityError::Serialization(_))));

  // Empty subjects rejected.
  let mut empty_subjects = stmt.clone();
  empty_subjects.subject.clear();
  assert!(matches!(empty_subjects.validate(), Err(IntegrityError::Serialization(_))));

  // Exceeding MAX_IN_TOTO_SUBJECTS rejected.
  let mut too_many = stmt.clone();
  too_many.subject = (0..=MAX_IN_TOTO_SUBJECTS).map(|i| ResourceDescriptor::with_blake3(format!("art-{i}"), blake3_hash(&i.to_le_bytes()))).collect();
  assert!(matches!(too_many.validate(), Err(IntegrityError::LimitExceeded { kind: "in-toto statement subjects", .. })));
}

#[cfg(feature = "ledger")]
#[test]
fn anchor_verified_dsse_envelope_in_ledger_and_verify_merkle_inclusion() {
  use cordis_integrity::{DSSE_ATTESTATION_LEDGER_KIND, IntegrityLedger, anchor_verified_dsse_envelope, verify_inclusion};

  let signer = kp(30);
  let artifact = b"wasm-plugin-release-artifact-v1";
  let stmt = sample_slsa_statement(artifact);
  let env = DsseEnvelope::sign_statement_deterministic(signer.secret_key(), &stmt).unwrap();
  let expected_digest = env.digest().unwrap();

  let mut store = TrustStore::new();
  store.insert_with_roles(signer.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();

  let mut ledger = IntegrityLedger::new();
  let (anchored_kid, entry) = anchor_verified_dsse_envelope(&mut ledger, &env, &store, KeyRoles::WASM_PLUGIN, 1_700_000_000).unwrap();
  assert_eq!(anchored_kid, signer.public_key().key_id());
  assert_eq!(entry.kind, DSSE_ATTESTATION_LEDGER_KIND);
  assert_eq!(entry.payload_hash, expected_digest);
  let seq = entry.seq;
  let entry_hash = entry.entry_hash;

  // Verify Merkle inclusion proof for the anchored attestation entry.
  let proof = ledger.merkle_inclusion_proof(seq).unwrap();
  verify_inclusion(&proof, &entry_hash, &ledger.merkle_root()).unwrap();

  // Revoking key prevents anchoring and leaves ledger unchanged.
  store.revoke(signer.public_key().key_id());
  assert_eq!(anchor_verified_dsse_envelope(&mut ledger, &env, &store, KeyRoles::WASM_PLUGIN, 1_700_000_000), Err(IntegrityError::RevokedKey(signer.public_key().key_id())));
  assert_eq!(ledger.total_count(), 1);
}

#[test]
fn dsse_digest_invariance_per_signature_bounds_and_multikey_fallback() {
  use cordis_integrity::MAX_DSSE_KEYID_BYTES;

  let signer1 = kp(40);
  let signer2 = kp(41);
  let payload = b"{\"artifact\":\"cordis\"}";
  let env = DsseEnvelope::sign_deterministic(signer1.secret_key(), IN_TOTO_PAYLOAD_TYPE, payload).unwrap();
  let base_digest = env.digest().unwrap();

  // Appending junk signature, reordering signatures, and mutating keyid hex casing yield identical digest.
  let mut mutated = env.clone();
  mutated.signatures[0].keyid = mutated.signatures[0].keyid.to_ascii_uppercase();
  mutated.signatures.insert(0, DsseSignature { keyid: signer2.public_key().key_id().to_hex(), sig: "AAAA".to_owned() });
  assert_eq!(mutated.digest().unwrap(), base_digest);

  // Multi-signature fallback: first sig is untrusted/bad, second sig verifies.
  let mut store = TrustStore::new();
  store.insert_with_roles(signer1.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
  let (kid, verified_payload) = mutated.verify_with_trust_store_for_role_at(&store, KeyRoles::WASM_PLUGIN, 1_700_000_000).unwrap();
  assert_eq!(kid, signer1.public_key().key_id());
  assert_eq!(verified_payload, payload);

  // Per-signature structural bounds.
  let mut long_keyid = env.clone();
  long_keyid.signatures[0].keyid = "a".repeat(MAX_DSSE_KEYID_BYTES + 1);
  assert!(matches!(long_keyid.to_json(), Err(IntegrityError::LimitExceeded { kind: "DSSE keyid bytes", .. })));

  let mut non_hex_keyid = env.clone();
  non_hex_keyid.signatures[0].keyid = "zzzz-not-hex".to_owned();
  assert!(matches!(non_hex_keyid.to_json(), Err(IntegrityError::InvalidHex(_))));

  let mut long_sig = env.clone();
  long_sig.signatures[0].sig = "A".repeat(8192);
  assert!(matches!(long_sig.to_json(), Err(IntegrityError::LimitExceeded { kind: "DSSE signature bytes", .. })));

  // Malformed base64 payload and oversized base64 payload rejected.
  let mut bad_b64 = env.clone();
  bad_b64.payload = "!!!not-base64!!!".to_owned();
  assert!(matches!(bad_b64.decode_payload(), Err(IntegrityError::Serialization(_))));

  let mut huge_b64 = env.clone();
  huge_b64.payload = "A".repeat(MAX_DSSE_PAYLOAD_BYTES.div_ceil(3) * 4 + 4);
  assert!(matches!(huge_b64.decode_payload(), Err(IntegrityError::LimitExceeded { kind: "DSSE payload bytes", .. })));

  // Wrong payloadType rejected by decode_statement.
  let wrong_type = DsseEnvelope::sign_deterministic(signer1.secret_key(), "application/json", b"{}").unwrap();
  assert!(matches!(wrong_type.decode_statement::<serde_json::Value>(), Err(IntegrityError::Serialization(_))));
}

#[test]
fn resource_descriptor_and_in_toto_statement_hardening() {
  use cordis_integrity::MAX_IN_TOTO_DIGESTS_PER_SUBJECT;

  let art_a = b"artifact-a";
  let art_b = b"artifact-b";
  let valid_sha384 = "a".repeat(96);
  let valid_sha512 = "b".repeat(128);

  // Valid sha384 & sha512 accepted.
  let mut rd = ResourceDescriptor::with_blake3("a.wasm", blake3_hash(art_a));
  rd.digest.insert("sha384".to_owned(), valid_sha384);
  rd.digest.insert("sha512".to_owned(), valid_sha512);
  rd.validate_digests().unwrap();

  // Empty digest map rejected.
  let empty_rd = ResourceDescriptor { name: Some("x".to_owned()), uri: None, digest: BTreeMap::new(), media_type: None };
  assert!(matches!(empty_rd.validate_digests(), Err(IntegrityError::Serialization(_))));

  // Invalid algorithm keys rejected (empty, uppercase, space, >32B).
  for bad_alg in ["", "SHA256", "sha 256"] {
    let mut bad = rd.clone();
    bad.digest.insert(bad_alg.to_owned(), "00".to_owned());
    let res = bad.validate_digests();
    assert!(matches!(res, Err(IntegrityError::Serialization(_))), "expected Serialization error for alg {bad_alg:?}, got: {res:?}");
  }
  let mut long_alg = rd.clone();
  long_alg.digest.insert("a".repeat(33), "00".to_owned());
  let long_alg_res = long_alg.validate_digests();
  assert!(matches!(long_alg_res, Err(IntegrityError::LimitExceeded { kind: "in-toto digest algorithm bytes", .. })), "expected LimitExceeded for 33-byte alg, got: {long_alg_res:?}");

  // Invalid hex values rejected (empty, odd, uppercase, >128 chars).
  for bad_hex in ["", "abc", "ABCDEF"] {
    let bad = ResourceDescriptor { name: Some("x".to_owned()), uri: None, digest: BTreeMap::from([("custom-alg".to_owned(), bad_hex.to_owned())]), media_type: None };
    let res = bad.validate_digests();
    assert!(matches!(res, Err(IntegrityError::InvalidHex(_))), "expected InvalidHex for hex {bad_hex:?}, got: {res:?}");
  }
  let long_hex = ResourceDescriptor { name: Some("x".to_owned()), uri: None, digest: BTreeMap::from([("custom-alg".to_owned(), "a".repeat(130))]), media_type: None };
  let long_hex_res = long_hex.validate_digests();
  assert!(matches!(long_hex_res, Err(IntegrityError::LimitExceeded { kind: "in-toto digest hex bytes", .. })), "expected LimitExceeded for 130-char hex, got: {long_hex_res:?}");

  // Wrong byte lengths for blake3, sha256, sha384, sha512 rejected.
  for (alg, wrong_hex_len) in [("blake3", 62), ("sha256", 66), ("sha384", 64), ("sha512", 96)] {
    let bad = ResourceDescriptor { name: Some("x".to_owned()), uri: None, digest: BTreeMap::from([(alg.to_owned(), "a".repeat(wrong_hex_len))]), media_type: None };
    assert!(matches!(bad.validate_digests(), Err(IntegrityError::InvalidHex(_))), "expected InvalidHex for {alg} len {wrong_hex_len}");
  }

  // Exceeding MAX_IN_TOTO_DIGESTS_PER_SUBJECT rejected.
  let mut too_many_digests = BTreeMap::new();
  for i in 0..=MAX_IN_TOTO_DIGESTS_PER_SUBJECT {
    too_many_digests.insert(format!("alg-{i}"), "deadbeef".to_owned());
  }
  let over_rd = ResourceDescriptor { name: Some("x".to_owned()), uri: None, digest: too_many_digests, media_type: None };
  assert!(matches!(over_rd.validate_digests(), Err(IntegrityError::LimitExceeded { kind: "in-toto subject digests", .. })));

  // Missing blake3 digest rejected by verify_blake3.
  let sha256_only = ResourceDescriptor { name: Some("x".to_owned()), uri: None, digest: BTreeMap::from([("sha256".to_owned(), "a".repeat(64))]), media_type: None };
  assert!(matches!(sha256_only.verify_blake3(art_a), Err(IntegrityError::Serialization(_))));

  // Empty string subject name rejected.
  let empty_name_stmt = InTotoStatement::new(vec![ResourceDescriptor::with_blake3("", blake3_hash(art_a))], "https://example.com/p/v1", serde_json::json!({}));
  assert!(matches!(empty_name_stmt.validate(), Err(IntegrityError::Serialization(_))));

  // Duplicate subject names rejected.
  let dup_stmt = InTotoStatement::new(
    vec![ResourceDescriptor::with_blake3("dup.wasm", blake3_hash(art_a)), ResourceDescriptor::with_blake3("dup.wasm", blake3_hash(art_b))],
    "https://example.com/p/v1",
    serde_json::json!({}),
  );
  assert!(matches!(dup_stmt.validate(), Err(IntegrityError::Serialization(_))));

  // Multi-subject statement rejects None in verify_subject_blake3, accepts explicit name.
  let multi_stmt = InTotoStatement::new(
    vec![ResourceDescriptor::with_blake3("a.wasm", blake3_hash(art_a)), ResourceDescriptor::with_blake3("b.wasm", blake3_hash(art_b))],
    "https://example.com/p/v1",
    serde_json::json!({}),
  );
  assert!(matches!(multi_stmt.verify_subject_blake3(None, art_a), Err(IntegrityError::Serialization(_))));
  multi_stmt.verify_subject_blake3(Some("b.wasm"), art_b).unwrap();
}

#[test]
fn slsa_provenance_v1_policy_enforcement_and_typed_decoding() {
  use cordis_integrity::{SlsaProvenancePolicy, verify_slsa_provenance_v1_at};

  let signer = kp(50);
  let artifact = b"slsa-policy-release-artifact";
  let stmt = sample_slsa_statement(artifact);
  let env = DsseEnvelope::sign_statement_deterministic(signer.secret_key(), &stmt).unwrap();

  let mut store = TrustStore::new();
  store.insert_with_roles(signer.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();

  let policy = SlsaProvenancePolicy::new()
    .allow_builder("https://cordis.dev/builders/ci/v1")
    .allow_build_type("https://cordis.dev/build/wasm-plugin/v1")
    .require_source_uri("git+https://github.com/mustafa-phd/cordis@refs/heads/main")
    .require_external_parameter("target", serde_json::json!("wasm32-wasip2"))
    .require_external_parameter("profile", serde_json::json!("release"));

  let (kid, verified_stmt) = verify_slsa_provenance_v1_at(&env, &store, KeyRoles::WASM_PLUGIN, 1_700_000_000, Some("cordis-plugin.wasm"), artifact, &policy).unwrap();
  assert_eq!(kid, signer.public_key().key_id());
  assert_eq!(verified_stmt, stmt);

  // Wrong predicateType rejected by decode_typed_statement.
  let mut wrong_pred_stmt = stmt.clone();
  wrong_pred_stmt.predicate_type = "https://slsa.dev/provenance/v0.2".to_owned();
  let wrong_pred_env = DsseEnvelope::sign_statement_deterministic(signer.secret_key(), &wrong_pred_stmt).unwrap();
  assert!(matches!(wrong_pred_env.decode_typed_statement::<SlsaProvenanceV1>(), Err(IntegrityError::Serialization(_))));

  // Disallowed builder.id rejected with PolicyViolation.
  let bad_builder_policy = SlsaProvenancePolicy::new().allow_builder("https://other.dev/builder");
  assert!(matches!(verify_slsa_provenance_v1_at(&env, &store, KeyRoles::WASM_PLUGIN, 1_700_000_000, None, artifact, &bad_builder_policy), Err(IntegrityError::PolicyViolation(_))));

  // Disallowed buildType rejected with PolicyViolation.
  let bad_type_policy = SlsaProvenancePolicy::new().allow_build_type("https://other.dev/build/v2");
  assert!(matches!(verify_slsa_provenance_v1_at(&env, &store, KeyRoles::WASM_PLUGIN, 1_700_000_000, None, artifact, &bad_type_policy), Err(IntegrityError::PolicyViolation(_))));

  // Missing required source URI rejected with PolicyViolation.
  let bad_uri_policy = SlsaProvenancePolicy::new().require_source_uri("git+https://github.com/other/repo@main");
  assert!(matches!(verify_slsa_provenance_v1_at(&env, &store, KeyRoles::WASM_PLUGIN, 1_700_000_000, None, artifact, &bad_uri_policy), Err(IntegrityError::PolicyViolation(_))));

  // Mismatched externalParameters rejected with PolicyViolation.
  let bad_ext_policy = SlsaProvenancePolicy::new().require_external_parameter("profile", serde_json::json!("debug"));
  assert!(matches!(verify_slsa_provenance_v1_at(&env, &store, KeyRoles::WASM_PLUGIN, 1_700_000_000, None, artifact, &bad_ext_policy), Err(IntegrityError::PolicyViolation(_))));

  #[cfg(feature = "ledger")]
  {
    use cordis_integrity::{DSSE_ATTESTATION_LEDGER_KIND, IntegrityLedger, anchor_verified_slsa_provenance};
    let mut ledger = IntegrityLedger::new();
    let (anchored_kid, anchored_stmt, entry) = anchor_verified_slsa_provenance(&mut ledger, &env, &store, KeyRoles::WASM_PLUGIN, 1_700_000_000, Some("cordis-plugin.wasm"), artifact, &policy).unwrap();
    assert_eq!(anchored_kid, signer.public_key().key_id());
    assert_eq!(anchored_stmt, stmt);
    assert_eq!(entry.kind, DSSE_ATTESTATION_LEDGER_KIND);
    assert_eq!(entry.payload_hash, env.digest().unwrap());
  }
}

#[test]
fn resource_descriptor_camelcase_in_toto_v1_digest_algorithms() {
  let sha1_hex = "a".repeat(40);
  let sha256_hex = "b".repeat(64);
  let dir_hash_hex = "c".repeat(64);

  // Valid camelCase in-toto v1 algorithms: 40-char (SHA-1) and 64-char (SHA-256) git object digests + dirHash.
  for alg in ["gitCommit", "gitTree", "gitBlob", "gitTag"] {
    for valid_hex in [&sha1_hex, &sha256_hex] {
      let rd = ResourceDescriptor { name: Some("src".to_owned()), uri: None, digest: BTreeMap::from([(alg.to_owned(), valid_hex.clone())]), media_type: None };
      rd.validate_digests().unwrap_or_else(|e| panic!("expected {alg} len {} to succeed, got {e}", valid_hex.len()));
    }
  }
  let dir_rd = ResourceDescriptor { name: Some("tree".to_owned()), uri: None, digest: BTreeMap::from([("dirHash".to_owned(), dir_hash_hex)]), media_type: None };
  dir_rd.validate_digests().unwrap();

  // Invalid lengths and uppercase hex for git object algorithms rejected.
  for alg in ["gitCommit", "gitTree", "gitBlob", "gitTag"] {
    for bad_hex in ["a".repeat(38), "a".repeat(42), "a".repeat(62), "a".repeat(66), "A".repeat(40), "B".repeat(64)] {
      let rd = ResourceDescriptor { name: Some("src".to_owned()), uri: None, digest: BTreeMap::from([(alg.to_owned(), bad_hex.clone())]), media_type: None };
      assert!(matches!(rd.validate_digests(), Err(IntegrityError::InvalidHex(_))), "expected InvalidHex for {alg} value {bad_hex:?}");
    }
  }

  // Uppercase-initial, digit-initial, and punctuation-initial algorithm names remain rejected.
  for bad_alg in ["SHA256", "GitCommit", "DirHash", "1sha256", "-gitCommit", "_gitCommit", "git Commit"] {
    let rd = ResourceDescriptor { name: Some("src".to_owned()), uri: None, digest: BTreeMap::from([(bad_alg.to_owned(), sha1_hex.clone())]), media_type: None };
    assert!(matches!(rd.validate_digests(), Err(IntegrityError::Serialization(_))), "expected Serialization error for bad algorithm {bad_alg:?}");
  }
}

#[test]
fn slsa_provenance_policy_pins_dependency_digests_and_builder_version() {
  use cordis_integrity::{SlsaProvenancePolicy, verify_slsa_provenance_v1_at};

  let signer = kp(60);
  let artifact = b"slsa-pinned-release-artifact";
  let source_uri = "git+https://github.com/mustafa-phd/cordis@refs/heads/main";
  let git_commit = "0123456789abcdef0123456789abcdef01234567";
  let cargo_lock_blake3 = blake3_hash(b"cargo-lock-bytes").to_hex();

  let mut stmt = sample_slsa_statement(artifact);
  stmt.predicate.build_definition.resolved_dependencies[0].digest.insert("gitCommit".to_owned(), git_commit.to_owned());
  let env = DsseEnvelope::sign_statement_deterministic(signer.secret_key(), &stmt).unwrap();

  let mut store = TrustStore::new();
  store.insert_with_roles(signer.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();

  // Pinned dependency digests (multiple algorithms on same URI) and builder.version pass.
  let policy = SlsaProvenancePolicy::new()
    .allow_builder("https://cordis.dev/builders/ci/v1")
    .allow_build_type("https://cordis.dev/build/wasm-plugin/v1")
    .require_source_uri(source_uri)
    .require_dependency_digest(source_uri, "gitCommit", git_commit)
    .require_dependency_digest(source_uri, "blake3", &cargo_lock_blake3)
    .require_builder_version("cordis-builder", "1.0.0");
  verify_slsa_provenance_v1_at(&env, &store, KeyRoles::WASM_PLUGIN, 1_700_000_000, Some("cordis-plugin.wasm"), artifact, &policy).unwrap();

  // Dependency digest mismatch rejected.
  let wrong_digest_policy = SlsaProvenancePolicy::new().require_dependency_digest(source_uri, "gitCommit", "f".repeat(40));
  assert!(matches!(wrong_digest_policy.verify(&stmt.predicate), Err(IntegrityError::PolicyViolation(_))));

  // Missing dependency URI rejected.
  let missing_uri_policy = SlsaProvenancePolicy::new().require_dependency_digest("git+https://github.com/other/repo@main", "gitCommit", git_commit);
  assert!(matches!(missing_uri_policy.verify(&stmt.predicate), Err(IntegrityError::PolicyViolation(_))));

  // Invalid policy digest hex values (empty, uppercase, non-hex, odd-length) rejected with PolicyViolation.
  for bad_policy_hex in ["", &"A".repeat(40), "zzzz", "abc"] {
    let bad_hex_policy = SlsaProvenancePolicy::new().require_dependency_digest(source_uri, "gitCommit", bad_policy_hex);
    assert!(matches!(bad_hex_policy.verify(&stmt.predicate), Err(IntegrityError::PolicyViolation(_))), "expected PolicyViolation for policy hex {bad_policy_hex:?}");
  }

  // Split-entry bypass prevention: two descriptors sharing the same URI each carrying only one of two pinned digests MUST fail.
  let mut split_stmt = sample_slsa_statement(artifact);
  split_stmt.predicate.build_definition.resolved_dependencies = vec![
    ResourceDescriptor { name: Some("dep-a".to_owned()), uri: Some(source_uri.to_owned()), digest: BTreeMap::from([("gitCommit".to_owned(), git_commit.to_owned())]), media_type: None },
    ResourceDescriptor { name: Some("dep-b".to_owned()), uri: Some(source_uri.to_owned()), digest: BTreeMap::from([("blake3".to_owned(), cargo_lock_blake3.clone())]), media_type: None },
  ];
  let multi_alg_policy = SlsaProvenancePolicy::new().require_dependency_digest(source_uri, "gitCommit", git_commit).require_dependency_digest(source_uri, "blake3", &cargo_lock_blake3);
  assert!(matches!(multi_alg_policy.verify(&split_stmt.predicate), Err(IntegrityError::PolicyViolation(_))));

  // Multiple descriptors sharing the same URI pass when a single descriptor satisfies all pinned digests.
  split_stmt.predicate.build_definition.resolved_dependencies.push(ResourceDescriptor {
    name: Some("dep-full".to_owned()),
    uri: Some(source_uri.to_owned()),
    digest: BTreeMap::from([("gitCommit".to_owned(), git_commit.to_owned()), ("blake3".to_owned(), cargo_lock_blake3)]),
    media_type: None,
  });
  multi_alg_policy.verify(&split_stmt.predicate).unwrap();

  // builder.version missing component and mismatched version rejected.
  let missing_ver_policy = SlsaProvenancePolicy::new().require_builder_version("rustc", "1.100.1");
  assert!(matches!(missing_ver_policy.verify(&stmt.predicate), Err(IntegrityError::PolicyViolation(_))));

  let mismatched_ver_policy = SlsaProvenancePolicy::new().require_builder_version("cordis-builder", "2.0.0");
  assert!(matches!(mismatched_ver_policy.verify(&stmt.predicate), Err(IntegrityError::PolicyViolation(_))));
}
