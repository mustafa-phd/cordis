use std::collections::BTreeMap;

use cordis_integrity::{
  AttestationValue, DsseEnvelope, DsseSignature, IN_TOTO_PAYLOAD_TYPE, IN_TOTO_STATEMENT_V1_TYPE, InTotoStatement, IntegrityError, KeyRoles, MAX_ATTESTATION_VALUE_DEPTH, MAX_DSSE_ENVELOPE_BYTES,
  MAX_DSSE_PAYLOAD_BYTES, MAX_DSSE_SIGNATURES, MAX_IN_TOTO_SUBJECTS, MAX_SLSA_PARAMETER_ENTRIES, MAX_SLSA_PARAMETER_KEY_BYTES, MAX_SLSA_PARAMETERS_BYTES, ResourceDescriptor,
  SLSA_PROVENANCE_V1_PREDICATE_TYPE, SlsaBuildDefinition, SlsaBuildMetadata, SlsaBuilder, SlsaProvenanceV1, SlsaRunDetails, TrustStore, blake3_hash, dsse_pae,
};

use crate::common::kp;

fn sample_slsa_statement(artifact_bytes: &[u8]) -> InTotoStatement<SlsaProvenanceV1> {
  let mut subject = ResourceDescriptor::with_blake3("cordis-plugin.wasm", blake3_hash(artifact_bytes));
  subject.digest.insert("sha256".to_owned(), cordis_integrity::encode_hex_lower(&cordis_integrity::sha256_bytes(artifact_bytes)));
  subject.media_type = Some("application/wasm".to_owned());

  let mut builder_version = BTreeMap::new();
  builder_version.insert("cordis-builder".to_owned(), "1.0.0".to_owned());

  let provenance = SlsaProvenanceV1 {
    build_definition: SlsaBuildDefinition {
      build_type: "https://cordis.dev/build/wasm-plugin/v1".to_owned(),
      external_parameters: AttestationValue::try_from_json_object(serde_json::json!({ "target": "wasm32-wasip2", "profile": "release" })).unwrap(),
      internal_parameters: Some(AttestationValue::try_from_json_object(serde_json::json!({ "deterministic": true })).unwrap()),
      resolved_dependencies: vec![ResourceDescriptor {
        name: Some("Cargo.lock".to_owned()),
        uri: Some("git+https://github.com/mustafa-phd/cordis@refs/heads/main".to_owned()),
        digest: BTreeMap::from([("blake3".to_owned(), blake3_hash(b"cargo-lock-bytes").to_hex())]),
        ..ResourceDescriptor::default()
      }],
    },
    run_details: SlsaRunDetails {
      builder: SlsaBuilder { id: "https://cordis.dev/builders/ci/v1".to_owned(), version: builder_version, builder_dependencies: Vec::new() },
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
  let empty_rd = ResourceDescriptor { name: Some("x".to_owned()), ..ResourceDescriptor::default() };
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
    let bad = ResourceDescriptor { name: Some("x".to_owned()), digest: BTreeMap::from([("custom-alg".to_owned(), bad_hex.to_owned())]), ..ResourceDescriptor::default() };
    let res = bad.validate_digests();
    assert!(matches!(res, Err(IntegrityError::InvalidHex(_))), "expected InvalidHex for hex {bad_hex:?}, got: {res:?}");
  }
  let long_hex = ResourceDescriptor { name: Some("x".to_owned()), digest: BTreeMap::from([("custom-alg".to_owned(), "a".repeat(130))]), ..ResourceDescriptor::default() };
  let long_hex_res = long_hex.validate_digests();
  assert!(matches!(long_hex_res, Err(IntegrityError::LimitExceeded { kind: "in-toto digest hex bytes", .. })), "expected LimitExceeded for 130-char hex, got: {long_hex_res:?}");

  // Wrong byte lengths for blake3, sha256, sha384, sha512 rejected.
  for (alg, wrong_hex_len) in [("blake3", 62), ("sha256", 66), ("sha384", 64), ("sha512", 96)] {
    let bad = ResourceDescriptor { name: Some("x".to_owned()), digest: BTreeMap::from([(alg.to_owned(), "a".repeat(wrong_hex_len))]), ..ResourceDescriptor::default() };
    assert!(matches!(bad.validate_digests(), Err(IntegrityError::InvalidHex(_))), "expected InvalidHex for {alg} len {wrong_hex_len}");
  }

  // Exceeding MAX_IN_TOTO_DIGESTS_PER_SUBJECT rejected.
  let mut too_many_digests = BTreeMap::new();
  for i in 0..=MAX_IN_TOTO_DIGESTS_PER_SUBJECT {
    too_many_digests.insert(format!("alg-{i}"), "deadbeef".to_owned());
  }
  let over_rd = ResourceDescriptor { name: Some("x".to_owned()), digest: too_many_digests, ..ResourceDescriptor::default() };
  assert!(matches!(over_rd.validate_digests(), Err(IntegrityError::LimitExceeded { kind: "in-toto subject digests", .. })));

  // Missing blake3 digest rejected by verify_blake3.
  let sha256_only = ResourceDescriptor { name: Some("x".to_owned()), digest: BTreeMap::from([("sha256".to_owned(), "a".repeat(64))]), ..ResourceDescriptor::default() };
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
    .require_external_parameter("target", "wasm32-wasip2")
    .require_external_parameter("profile", "release");

  let now_secs = 1_767_225_700u64;
  let (kid, verified_stmt) = verify_slsa_provenance_v1_at(&env, &store, KeyRoles::WASM_PLUGIN, now_secs, Some("cordis-plugin.wasm"), artifact, &policy).unwrap();
  assert_eq!(kid, signer.public_key().key_id());
  assert_eq!(verified_stmt, stmt);

  // Wrong predicateType rejected by decode_typed_statement.
  let mut wrong_pred_stmt = stmt.clone();
  wrong_pred_stmt.predicate_type = "https://slsa.dev/provenance/v0.2".to_owned();
  let wrong_pred_env = DsseEnvelope::sign_statement_deterministic(signer.secret_key(), &wrong_pred_stmt).unwrap();
  assert!(matches!(wrong_pred_env.decode_typed_statement::<SlsaProvenanceV1>(), Err(IntegrityError::Serialization(_))));

  // Disallowed builder.id rejected with PolicyViolation.
  let bad_builder_policy = SlsaProvenancePolicy::new().allow_builder("https://other.dev/builder");
  assert!(matches!(verify_slsa_provenance_v1_at(&env, &store, KeyRoles::WASM_PLUGIN, now_secs, None, artifact, &bad_builder_policy), Err(IntegrityError::PolicyViolation(_))));

  // Disallowed buildType rejected with PolicyViolation.
  let bad_type_policy = SlsaProvenancePolicy::new().allow_build_type("https://other.dev/build/v2");
  assert!(matches!(verify_slsa_provenance_v1_at(&env, &store, KeyRoles::WASM_PLUGIN, now_secs, None, artifact, &bad_type_policy), Err(IntegrityError::PolicyViolation(_))));

  // Missing required source URI rejected with PolicyViolation.
  let bad_uri_policy = SlsaProvenancePolicy::new().require_source_uri("git+https://github.com/other/repo@main");
  assert!(matches!(verify_slsa_provenance_v1_at(&env, &store, KeyRoles::WASM_PLUGIN, now_secs, None, artifact, &bad_uri_policy), Err(IntegrityError::PolicyViolation(_))));

  // Mismatched externalParameters rejected with PolicyViolation.
  let bad_ext_policy = SlsaProvenancePolicy::new().require_external_parameter("profile", "debug");
  assert!(matches!(verify_slsa_provenance_v1_at(&env, &store, KeyRoles::WASM_PLUGIN, now_secs, None, artifact, &bad_ext_policy), Err(IntegrityError::PolicyViolation(_))));

  #[cfg(feature = "ledger")]
  {
    use cordis_integrity::{DSSE_ATTESTATION_LEDGER_KIND, IntegrityLedger, anchor_verified_slsa_provenance};
    let mut ledger = IntegrityLedger::new();
    let (anchored_kid, anchored_stmt, entry) = anchor_verified_slsa_provenance(&mut ledger, &env, &store, KeyRoles::WASM_PLUGIN, now_secs, Some("cordis-plugin.wasm"), artifact, &policy).unwrap();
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
      let rd = ResourceDescriptor { name: Some("src".to_owned()), digest: BTreeMap::from([(alg.to_owned(), valid_hex.clone())]), ..ResourceDescriptor::default() };
      rd.validate_digests().unwrap_or_else(|e| panic!("expected {alg} len {} to succeed, got {e}", valid_hex.len()));
    }
  }
  let dir_rd = ResourceDescriptor { name: Some("tree".to_owned()), digest: BTreeMap::from([("dirHash".to_owned(), dir_hash_hex)]), ..ResourceDescriptor::default() };
  dir_rd.validate_digests().unwrap();

  // Invalid lengths and uppercase hex for git object algorithms rejected.
  for alg in ["gitCommit", "gitTree", "gitBlob", "gitTag"] {
    for bad_hex in ["a".repeat(38), "a".repeat(42), "a".repeat(62), "a".repeat(66), "A".repeat(40), "B".repeat(64)] {
      let rd = ResourceDescriptor { name: Some("src".to_owned()), digest: BTreeMap::from([(alg.to_owned(), bad_hex.clone())]), ..ResourceDescriptor::default() };
      assert!(matches!(rd.validate_digests(), Err(IntegrityError::InvalidHex(_))), "expected InvalidHex for {alg} value {bad_hex:?}");
    }
  }

  // Uppercase-initial, digit-initial, and punctuation-initial algorithm names remain rejected.
  for bad_alg in ["SHA256", "GitCommit", "DirHash", "1sha256", "-gitCommit", "_gitCommit", "git Commit"] {
    let rd = ResourceDescriptor { name: Some("src".to_owned()), digest: BTreeMap::from([(bad_alg.to_owned(), sha1_hex.clone())]), ..ResourceDescriptor::default() };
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
  verify_slsa_provenance_v1_at(&env, &store, KeyRoles::WASM_PLUGIN, 1_767_225_700, Some("cordis-plugin.wasm"), artifact, &policy).unwrap();

  // Dependency digest mismatch rejected.
  let wrong_digest_policy = SlsaProvenancePolicy::new().allow_any_builder().allow_any_build_type().require_dependency_digest(source_uri, "gitCommit", "f".repeat(40));
  assert!(matches!(wrong_digest_policy.verify(&stmt.predicate), Err(IntegrityError::PolicyViolation(_))));

  // Missing dependency URI rejected.
  let missing_uri_policy = SlsaProvenancePolicy::new().allow_any_builder().allow_any_build_type().require_dependency_digest("git+https://github.com/other/repo@main", "gitCommit", git_commit);
  assert!(matches!(missing_uri_policy.verify(&stmt.predicate), Err(IntegrityError::PolicyViolation(_))));

  // Invalid policy digest hex values (empty, uppercase, non-hex, odd-length) rejected with PolicyViolation.
  for bad_policy_hex in ["", &"A".repeat(40), "zzzz", "abc"] {
    let bad_hex_policy = SlsaProvenancePolicy::new().allow_any_builder().allow_any_build_type().require_dependency_digest(source_uri, "gitCommit", bad_policy_hex);
    assert!(matches!(bad_hex_policy.verify(&stmt.predicate), Err(IntegrityError::PolicyViolation(_))), "expected PolicyViolation for policy hex {bad_policy_hex:?}");
  }

  // Split-entry bypass prevention: two descriptors sharing the same URI each carrying only one of two pinned digests MUST fail.
  let mut split_stmt = sample_slsa_statement(artifact);
  split_stmt.predicate.build_definition.resolved_dependencies = vec![
    ResourceDescriptor { name: Some("dep-a".to_owned()), uri: Some(source_uri.to_owned()), digest: BTreeMap::from([("gitCommit".to_owned(), git_commit.to_owned())]), ..ResourceDescriptor::default() },
    ResourceDescriptor {
      name: Some("dep-b".to_owned()),
      uri: Some(source_uri.to_owned()),
      digest: BTreeMap::from([("blake3".to_owned(), cargo_lock_blake3.clone())]),
      ..ResourceDescriptor::default()
    },
  ];
  let multi_alg_policy = SlsaProvenancePolicy::new()
    .allow_any_builder()
    .allow_any_build_type()
    .require_dependency_digest(source_uri, "gitCommit", git_commit)
    .require_dependency_digest(source_uri, "blake3", &cargo_lock_blake3);
  assert!(matches!(multi_alg_policy.verify(&split_stmt.predicate), Err(IntegrityError::PolicyViolation(_))));

  // Adding a matching descriptor alongside incomplete duplicate-URI descriptors MUST STILL fail (.all() semantics).
  split_stmt.predicate.build_definition.resolved_dependencies.push(ResourceDescriptor {
    name: Some("dep-full".to_owned()),
    uri: Some(source_uri.to_owned()),
    digest: BTreeMap::from([("gitCommit".to_owned(), git_commit.to_owned()), ("blake3".to_owned(), cargo_lock_blake3.clone())]),
    ..ResourceDescriptor::default()
  });
  assert!(matches!(multi_alg_policy.verify(&split_stmt.predicate), Err(IntegrityError::PolicyViolation(_))));

  // Multiple descriptors sharing the same URI pass ONLY when every matching descriptor satisfies all pinned digests.
  split_stmt.predicate.build_definition.resolved_dependencies = vec![
    ResourceDescriptor {
      name: Some("dep-1".to_owned()),
      uri: Some(source_uri.to_owned()),
      digest: BTreeMap::from([("gitCommit".to_owned(), git_commit.to_owned()), ("blake3".to_owned(), cargo_lock_blake3.clone())]),
      ..ResourceDescriptor::default()
    },
    ResourceDescriptor {
      name: Some("dep-2".to_owned()),
      uri: Some(source_uri.to_owned()),
      digest: BTreeMap::from([("gitCommit".to_owned(), git_commit.to_owned()), ("blake3".to_owned(), cargo_lock_blake3)]),
      ..ResourceDescriptor::default()
    },
  ];
  multi_alg_policy.verify(&split_stmt.predicate).unwrap();

  // builder.version missing component and mismatched version rejected.
  let missing_ver_policy = SlsaProvenancePolicy::new().allow_any_builder().allow_any_build_type().require_builder_version("rustc", "1.100.1");
  assert!(matches!(missing_ver_policy.verify(&stmt.predicate), Err(IntegrityError::PolicyViolation(_))));

  let mismatched_ver_policy = SlsaProvenancePolicy::new().allow_any_builder().allow_any_build_type().require_builder_version("cordis-builder", "2.0.0");
  assert!(matches!(mismatched_ver_policy.verify(&stmt.predicate), Err(IntegrityError::PolicyViolation(_))));
}

#[test]
fn slsa_v1_descriptor_and_builder_dependencies_roundtrip_and_compat() {
  use cordis_integrity::{decode_postcard, encode_postcard};

  let artifact = b"external-ci-slsa-v1-artifact";
  let artifact_blake3 = blake3_hash(artifact).to_hex();
  let toolchain_sha256 = "11".repeat(32);

  // External in-toto v1 / SLSA v1.0 JSON using downloadLocation, content, annotations, and builderDependencies.
  let external_json = serde_json::json!({
    "_type": IN_TOTO_STATEMENT_V1_TYPE,
    "subject": [{
      "name": "cordis-plugin.wasm",
      "digest": { "blake3": artifact_blake3 },
      "downloadLocation": "https://releases.cordis.dev/plugins/cordis-plugin.wasm",
      "mediaType": "application/wasm",
      "annotations": { "releaseChannel": "stable", "buildNumber": 42 }
    }],
    "predicateType": SLSA_PROVENANCE_V1_PREDICATE_TYPE,
    "predicate": {
      "buildDefinition": {
        "buildType": "https://slsa-framework.github.io/github-actions-buildtypes/workflow/v1",
        "externalParameters": { "workflow": "release.yml" },
        "resolvedDependencies": [
          {
            "uri": "git+https://github.com/mustafa-phd/cordis@refs/tags/v1.0.0",
            "downloadLocation": "https://github.com/mustafa-phd/cordis/archive/v1.0.0.tar.gz",
            "annotations": { "ref": "refs/tags/v1.0.0" }
          },
          {
            "name": "build-config.toml",
            "content": "cHJvZmlsZSA9ICJyZWxlYXNlIgo=",
            "mediaType": "application/toml"
          }
        ]
      },
      "runDetails": {
        "builder": {
          "id": "https://github.com/actions/runner/github-hosted",
          "version": { "runner": "2.320.0" },
          "builderDependencies": [{
            "name": "rustc-toolchain",
            "uri": "pkg:oci/rust@sha256:1111",
            "digest": { "sha256": toolchain_sha256 },
            "downloadLocation": "https://ghcr.io/v2/cordis/rust/manifests/1.100.1",
            "annotations": { "channel": "1.100.1", "hardened": true }
          }]
        },
        "byproducts": [{
          "name": "build.log",
          "content": "b2sK",
          "mediaType": "text/plain"
        }]
      }
    }
  });

  let stmt: InTotoStatement<SlsaProvenanceV1> = serde_json::from_value(external_json.clone()).unwrap();
  stmt.validate().unwrap();
  let roundtripped = serde_json::to_value(&stmt).unwrap();
  assert_eq!(roundtripped, external_json);

  // Verify DSSE sign + decode_typed_statement round-trip preserves all fields verbatim.
  let signer = kp(70);
  let env = DsseEnvelope::sign_statement_deterministic(signer.secret_key(), &stmt).unwrap();
  let decoded = env.decode_typed_statement::<SlsaProvenanceV1>().unwrap();
  assert_eq!(decoded, stmt);

  // Backward compatibility: legacy JSON omitting downloadLocation, content, annotations, and builderDependencies deserializes cleanly.
  let legacy_json = serde_json::json!({
    "_type": IN_TOTO_STATEMENT_V1_TYPE,
    "subject": [{ "name": "legacy.wasm", "digest": { "blake3": artifact_blake3 } }],
    "predicateType": SLSA_PROVENANCE_V1_PREDICATE_TYPE,
    "predicate": {
      "buildDefinition": {
        "buildType": "https://cordis.dev/build/v1",
        "externalParameters": {}
      },
      "runDetails": {
        "builder": { "id": "https://cordis.dev/builders/legacy" }
      }
    }
  });
  let legacy_stmt: InTotoStatement<SlsaProvenanceV1> = serde_json::from_value(legacy_json).unwrap();
  legacy_stmt.validate().unwrap();
  assert!(legacy_stmt.subject[0].download_location.is_none());
  assert!(legacy_stmt.subject[0].content.is_none());
  assert!(legacy_stmt.subject[0].annotations.is_none());
  assert!(legacy_stmt.predicate.run_details.builder.builder_dependencies.is_empty());
  let legacy_out = serde_json::to_string(&legacy_stmt).unwrap();
  assert!(!legacy_out.contains("downloadLocation"));
  assert!(!legacy_out.contains("builderDependencies"));

  // Postcard compatibility for ResourceDescriptor both with and without annotations / optional fields.
  let postcard_rd = ResourceDescriptor {
    name: Some("toolchain".to_owned()),
    uri: Some("pkg:oci/rust@1.100.1".to_owned()),
    digest: BTreeMap::from([("sha256".to_owned(), toolchain_sha256)]),
    download_location: Some("https://ghcr.io/cordis/rust".to_owned()),
    media_type: Some("application/vnd.oci.image.manifest.v1+json".to_owned()),
    content: Some("aGVsbG8=".to_owned()),
    annotations: None,
  };
  let encoded = encode_postcard(&postcard_rd).unwrap();
  let decoded_rd: ResourceDescriptor = decode_postcard(&encoded).unwrap();
  assert_eq!(decoded_rd, postcard_rd);

  let postcard_annotated = ResourceDescriptor {
    uri: Some("git+https://github.com/mustafa-phd/cordis@main".to_owned()),
    annotations: Some(BTreeMap::from([("channel".to_owned(), AttestationValue::from("stable")), ("build".to_owned(), AttestationValue::from(42u64))])),
    ..ResourceDescriptor::default()
  };
  let encoded_ann = encode_postcard(&postcard_annotated).unwrap();
  let decoded_ann: ResourceDescriptor = decode_postcard(&encoded_ann).unwrap();
  assert_eq!(decoded_ann, postcard_annotated);
}

#[test]
fn slsa_v1_split_descriptor_validation_and_bounds() {
  use cordis_integrity::{
    InTotoPredicate, MAX_IN_TOTO_DESCRIPTOR_ANNOTATION_KEY_BYTES, MAX_IN_TOTO_DESCRIPTOR_ANNOTATIONS, MAX_IN_TOTO_DESCRIPTOR_ANNOTATIONS_BYTES, MAX_IN_TOTO_DESCRIPTOR_CONTENT_BYTES,
    MAX_IN_TOTO_DESCRIPTOR_URI_BYTES,
  };

  let artifact = b"split-validation-artifact";
  let uri_only = ResourceDescriptor { uri: Some("git+https://github.com/mustafa-phd/cordis@main".to_owned()), ..ResourceDescriptor::default() };
  let content_only = ResourceDescriptor { content: Some("aGVsbG8=".to_owned()), ..ResourceDescriptor::default() };

  // URI-only and content-only pass validate_descriptor but fail strict validate_digests.
  uri_only.validate_descriptor().unwrap();
  content_only.validate_descriptor().unwrap();
  assert!(matches!(uri_only.validate_digests(), Err(IntegrityError::Serialization(_))));
  assert!(matches!(content_only.validate_digests(), Err(IntegrityError::Serialization(_))));

  // URI-only and content-only pass in resolvedDependencies, byproducts, and builderDependencies.
  let mut stmt = sample_slsa_statement(artifact);
  stmt.predicate.build_definition.resolved_dependencies = vec![uri_only.clone(), content_only.clone()];
  stmt.predicate.run_details.builder.builder_dependencies = vec![uri_only.clone(), content_only.clone()];
  stmt.predicate.run_details.byproducts = vec![uri_only.clone(), content_only.clone()];
  stmt.validate().unwrap();
  stmt.predicate.validate().unwrap();

  // Digest-less subject fails even if uri and content are set.
  let mut bad_subject = stmt.clone();
  bad_subject.subject[0] =
    ResourceDescriptor { name: Some("no-digest.wasm".to_owned()), uri: Some("https://example.com/a".to_owned()), content: Some("aGVsbG8=".to_owned()), ..ResourceDescriptor::default() };
  assert!(matches!(bad_subject.validate(), Err(IntegrityError::Serialization(_))));

  // Empty non-subject descriptors (nothing set, empty uri, or empty base64 content alone) fail.
  for empty_desc in [
    ResourceDescriptor::default(),
    ResourceDescriptor { name: Some("only-name".to_owned()), ..ResourceDescriptor::default() },
    ResourceDescriptor { uri: Some(String::new()), ..ResourceDescriptor::default() },
    ResourceDescriptor { content: Some(String::new()), ..ResourceDescriptor::default() },
  ] {
    assert!(matches!(empty_desc.validate_descriptor(), Err(IntegrityError::Serialization(_))));
  }

  // Invalid digest format on a non-subject descriptor fails even when uri is present.
  let mut bad_dep_digest = stmt.clone();
  bad_dep_digest.predicate.build_definition.resolved_dependencies =
    vec![ResourceDescriptor { uri: Some("https://example.com/dep".to_owned()), digest: BTreeMap::from([("sha256".to_owned(), "not-hex".to_owned())]), ..ResourceDescriptor::default() }];
  assert!(matches!(bad_dep_digest.predicate.validate(), Err(IntegrityError::InvalidHex(_))));

  // Invalid base64 content fails (both alone and with uri, and on subject).
  let bad_b64 = ResourceDescriptor { uri: Some("https://example.com/dep".to_owned()), content: Some("!!!invalid-base64!!!".to_owned()), ..ResourceDescriptor::default() };
  assert!(matches!(bad_b64.validate_descriptor(), Err(IntegrityError::Serialization(_))));

  let mut bad_subject_b64 = stmt.clone();
  bad_subject_b64.subject[0].content = Some("!!!invalid-base64!!!".to_owned());
  assert!(matches!(bad_subject_b64.validate(), Err(IntegrityError::Serialization(_))));

  // Oversized content fails with LimitExceeded.
  let oversized_b64 = "A".repeat((MAX_IN_TOTO_DESCRIPTOR_CONTENT_BYTES + 3).div_ceil(3) * 4);
  let huge_content = ResourceDescriptor { content: Some(oversized_b64), ..ResourceDescriptor::default() };
  assert!(matches!(huge_content.validate_descriptor(), Err(IntegrityError::LimitExceeded { kind: "in-toto descriptor content bytes", .. })));

  // Oversized uri and empty/oversized downloadLocation fail.
  let long_uri = ResourceDescriptor { uri: Some("a".repeat(MAX_IN_TOTO_DESCRIPTOR_URI_BYTES + 1)), ..ResourceDescriptor::default() };
  assert!(matches!(long_uri.validate_descriptor(), Err(IntegrityError::LimitExceeded { kind: "in-toto descriptor uri bytes", .. })));

  let empty_dl = ResourceDescriptor { uri: Some("https://example.com/x".to_owned()), download_location: Some(String::new()), ..ResourceDescriptor::default() };
  assert!(matches!(empty_dl.validate_descriptor(), Err(IntegrityError::Serialization(_))));

  let long_dl = ResourceDescriptor { uri: Some("https://example.com/x".to_owned()), download_location: Some("a".repeat(MAX_IN_TOTO_DESCRIPTOR_URI_BYTES + 1)), ..ResourceDescriptor::default() };
  assert!(matches!(long_dl.validate_descriptor(), Err(IntegrityError::LimitExceeded { kind: "in-toto descriptor downloadLocation bytes", .. })));

  // Annotations count, key bounds, and serialized byte bounds enforced.
  let too_many_ann: BTreeMap<String, AttestationValue> = (0..=MAX_IN_TOTO_DESCRIPTOR_ANNOTATIONS).map(|i| (format!("k{i}"), AttestationValue::from(i))).collect();
  let over_ann_count = ResourceDescriptor { uri: Some("https://example.com/x".to_owned()), annotations: Some(too_many_ann), ..ResourceDescriptor::default() };
  assert!(matches!(over_ann_count.validate_descriptor(), Err(IntegrityError::LimitExceeded { kind: "in-toto descriptor annotations", .. })));

  let empty_ann_key =
    ResourceDescriptor { uri: Some("https://example.com/x".to_owned()), annotations: Some(BTreeMap::from([(String::new(), AttestationValue::from(1))])), ..ResourceDescriptor::default() };
  assert!(matches!(empty_ann_key.validate_descriptor(), Err(IntegrityError::Serialization(_))));

  let long_ann_key = ResourceDescriptor {
    uri: Some("https://example.com/x".to_owned()),
    annotations: Some(BTreeMap::from([("k".repeat(MAX_IN_TOTO_DESCRIPTOR_ANNOTATION_KEY_BYTES + 1), AttestationValue::from(1))])),
    ..ResourceDescriptor::default()
  };
  assert!(matches!(long_ann_key.validate_descriptor(), Err(IntegrityError::LimitExceeded { kind: "in-toto descriptor annotation key bytes", .. })));

  let huge_ann_val = ResourceDescriptor {
    uri: Some("https://example.com/x".to_owned()),
    annotations: Some(BTreeMap::from([("blob".to_owned(), AttestationValue::from("x".repeat(MAX_IN_TOTO_DESCRIPTOR_ANNOTATIONS_BYTES + 1)))])),
    ..ResourceDescriptor::default()
  };
  assert!(matches!(huge_ann_val.validate_descriptor(), Err(IntegrityError::LimitExceeded { kind: "in-toto descriptor annotations bytes", .. })));

  // Excessive builderDependencies rejected with LimitExceeded.
  let mut too_many_builder_deps = sample_slsa_statement(artifact);
  too_many_builder_deps.predicate.run_details.builder.builder_dependencies =
    (0..=MAX_IN_TOTO_SUBJECTS).map(|i| ResourceDescriptor { uri: Some(format!("pkg:oci/tool-{i}@1.0")), ..ResourceDescriptor::default() }).collect();
  assert!(matches!(too_many_builder_deps.predicate.validate(), Err(IntegrityError::LimitExceeded { kind: "SLSA builderDependencies", .. })));
}

#[test]
fn slsa_provenance_policy_enforces_required_builder_dependencies() {
  use cordis_integrity::{SlsaProvenancePolicy, verify_slsa_provenance_v1_at};

  let signer = kp(80);
  let artifact = b"slsa-builder-dep-policy-artifact";
  let tool_uri = "pkg:oci/cordis-builder-image@1.100.1";
  let tool_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  let tool_blake3 = blake3_hash(b"cordis-builder-image-bytes").to_hex();

  let mut stmt = sample_slsa_statement(artifact);
  stmt.predicate.run_details.builder.builder_dependencies = vec![ResourceDescriptor {
    name: Some("builder-image".to_owned()),
    uri: Some(tool_uri.to_owned()),
    digest: BTreeMap::from([("sha256".to_owned(), tool_sha256.to_owned()), ("blake3".to_owned(), tool_blake3.clone())]),
    ..ResourceDescriptor::default()
  }];
  let env = DsseEnvelope::sign_statement_deterministic(signer.secret_key(), &stmt).unwrap();

  let mut store = TrustStore::new();
  store.insert_with_roles(signer.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();

  // Pinned builderDependencies digests (single + multi-algorithm) pass.
  let policy = SlsaProvenancePolicy::new()
    .allow_builder("https://cordis.dev/builders/ci/v1")
    .allow_build_type("https://cordis.dev/build/wasm-plugin/v1")
    .require_builder_dependency_digest(tool_uri, "sha256", tool_sha256)
    .require_builder_dependency_digest(tool_uri, "blake3", &tool_blake3);
  verify_slsa_provenance_v1_at(&env, &store, KeyRoles::WASM_PLUGIN, 1_767_225_700, Some("cordis-plugin.wasm"), artifact, &policy).unwrap();

  // Missing builderDependencies URI rejected with PolicyViolation.
  let missing_policy = SlsaProvenancePolicy::new().allow_any_builder().allow_any_build_type().require_builder_dependency_digest("pkg:oci/missing-tool@1.0", "sha256", tool_sha256);
  assert!(matches!(missing_policy.verify(&stmt.predicate), Err(IntegrityError::PolicyViolation(_))));

  // Mismatched builderDependencies digest rejected with PolicyViolation.
  let mismatch_policy = SlsaProvenancePolicy::new().allow_any_builder().allow_any_build_type().require_builder_dependency_digest(tool_uri, "sha256", "f".repeat(64));
  assert!(matches!(mismatch_policy.verify(&stmt.predicate), Err(IntegrityError::PolicyViolation(_))));

  // Invalid policy hex values rejected with PolicyViolation.
  for bad_hex in ["", &"A".repeat(64), "zzzz", "abc"] {
    let bad_policy = SlsaProvenancePolicy::new().allow_any_builder().allow_any_build_type().require_builder_dependency_digest(tool_uri, "sha256", bad_hex);
    assert!(matches!(bad_policy.verify(&stmt.predicate), Err(IntegrityError::PolicyViolation(_))), "expected PolicyViolation for {bad_hex:?}");
  }

  // Split-entry bypass prevention: two builderDependencies sharing the same URI each holding one of two pinned digests MUST fail.
  let mut split_stmt = sample_slsa_statement(artifact);
  split_stmt.predicate.run_details.builder.builder_dependencies = vec![
    ResourceDescriptor { uri: Some(tool_uri.to_owned()), digest: BTreeMap::from([("sha256".to_owned(), tool_sha256.to_owned())]), ..ResourceDescriptor::default() },
    ResourceDescriptor { uri: Some(tool_uri.to_owned()), digest: BTreeMap::from([("blake3".to_owned(), tool_blake3.clone())]), ..ResourceDescriptor::default() },
  ];
  assert!(matches!(policy.verify(&split_stmt.predicate), Err(IntegrityError::PolicyViolation(_))));

  // Adding a matching descriptor alongside incomplete duplicate-URI descriptors MUST STILL fail (.all() semantics).
  split_stmt.predicate.run_details.builder.builder_dependencies.push(ResourceDescriptor {
    uri: Some(tool_uri.to_owned()),
    digest: BTreeMap::from([("sha256".to_owned(), tool_sha256.to_owned()), ("blake3".to_owned(), tool_blake3.clone())]),
    ..ResourceDescriptor::default()
  });
  assert!(matches!(policy.verify(&split_stmt.predicate), Err(IntegrityError::PolicyViolation(_))));

  // Passes when all duplicate-URI descriptors carry all pinned digests.
  split_stmt.predicate.run_details.builder.builder_dependencies = vec![
    ResourceDescriptor {
      uri: Some(tool_uri.to_owned()),
      digest: BTreeMap::from([("sha256".to_owned(), tool_sha256.to_owned()), ("blake3".to_owned(), tool_blake3.clone())]),
      ..ResourceDescriptor::default()
    },
    ResourceDescriptor { uri: Some(tool_uri.to_owned()), digest: BTreeMap::from([("sha256".to_owned(), tool_sha256.to_owned()), ("blake3".to_owned(), tool_blake3)]), ..ResourceDescriptor::default() },
  ];
  policy.verify(&split_stmt.predicate).unwrap();
}

#[test]
fn slsa_provenance_policy_empty_allowlists_fail_closed_with_explicit_wildcards() {
  use cordis_integrity::SlsaProvenancePolicy;

  let stmt = sample_slsa_statement(b"fail-closed-artifact");

  // Default policy fails closed (both allowlists empty, wildcard flags false).
  assert!(matches!(SlsaProvenancePolicy::default().verify(&stmt.predicate), Err(IntegrityError::PolicyViolation(_))));

  // Allowing only builder without buildType fails closed.
  let builder_only = SlsaProvenancePolicy::new().allow_builder("https://cordis.dev/builders/ci/v1");
  assert!(matches!(builder_only.verify(&stmt.predicate), Err(IntegrityError::PolicyViolation(_))));

  // Allowing only buildType without builder fails closed.
  let type_only = SlsaProvenancePolicy::new().allow_build_type("https://cordis.dev/build/wasm-plugin/v1");
  assert!(matches!(type_only.verify(&stmt.predicate), Err(IntegrityError::PolicyViolation(_))));

  // Explicit opt-in wildcards pass.
  SlsaProvenancePolicy::new().allow_any_builder().allow_build_type("https://cordis.dev/build/wasm-plugin/v1").verify(&stmt.predicate).unwrap();
  SlsaProvenancePolicy::new().allow_builder("https://cordis.dev/builders/ci/v1").allow_any_build_type().verify(&stmt.predicate).unwrap();
  SlsaProvenancePolicy::new().allow_any_builder().allow_any_build_type().verify(&stmt.predicate).unwrap();
}

#[test]
fn slsa_verify_pinned_digests_rejects_tampered_duplicate_uri_descriptors() {
  use cordis_integrity::SlsaProvenancePolicy;

  let source_uri = "git+https://github.com/mustafa-phd/cordis@refs/heads/main";
  let good_blake3 = blake3_hash(b"cargo-lock-bytes").to_hex();
  let tampered_blake3 = blake3_hash(b"tampered-bytes").to_hex();

  let mut stmt = sample_slsa_statement(b"dup-uri-tamper");
  stmt.predicate.build_definition.resolved_dependencies.push(ResourceDescriptor {
    name: Some("tampered-dup".to_owned()),
    uri: Some(source_uri.to_owned()),
    digest: BTreeMap::from([("blake3".to_owned(), tampered_blake3.clone())]),
    ..ResourceDescriptor::default()
  });

  let dep_policy = SlsaProvenancePolicy::new().allow_any_builder().allow_any_build_type().require_dependency_digest(source_uri, "blake3", &good_blake3);
  assert!(matches!(dep_policy.verify(&stmt.predicate), Err(IntegrityError::PolicyViolation(_))));

  // Same check for builderDependencies.
  let tool_uri = "pkg:oci/builder@1.0";
  let mut bstmt = sample_slsa_statement(b"dup-builder-dep-tamper");
  bstmt.predicate.run_details.builder.builder_dependencies = vec![
    ResourceDescriptor { uri: Some(tool_uri.to_owned()), digest: BTreeMap::from([("blake3".to_owned(), good_blake3.clone())]), ..ResourceDescriptor::default() },
    ResourceDescriptor { uri: Some(tool_uri.to_owned()), digest: BTreeMap::from([("blake3".to_owned(), tampered_blake3)]), ..ResourceDescriptor::default() },
  ];
  let bdep_policy = SlsaProvenancePolicy::new().allow_any_builder().allow_any_build_type().require_builder_dependency_digest(tool_uri, "blake3", &good_blake3);
  assert!(matches!(bdep_policy.verify(&bstmt.predicate), Err(IntegrityError::PolicyViolation(_))));
}

#[test]
fn slsa_provenance_v1_validates_builder_version_and_metadata_bounds_and_rfc3339() {
  use cordis_integrity::{
    InTotoPredicate, MAX_SLSA_BUILDER_VERSION_KEY_BYTES, MAX_SLSA_BUILDER_VERSION_VALUE_BYTES, MAX_SLSA_BUILDER_VERSIONS, MAX_SLSA_INVOCATION_ID_BYTES, MAX_SLSA_TIMESTAMP_BYTES,
  };

  let base = sample_slsa_statement(b"bounds-check").predicate;
  base.validate().unwrap();

  // builder.version count limit.
  let mut too_many_versions = base.clone();
  too_many_versions.run_details.builder.version = (0..=MAX_SLSA_BUILDER_VERSIONS).map(|i| (format!("c-{i}"), "1.0".to_owned())).collect();
  assert!(matches!(too_many_versions.validate(), Err(IntegrityError::LimitExceeded { kind: "SLSA builder.version entries", .. })));

  // builder.version empty & oversized key.
  let mut empty_vkey = base.clone();
  empty_vkey.run_details.builder.version.insert(String::new(), "1.0".to_owned());
  assert!(matches!(empty_vkey.validate(), Err(IntegrityError::Serialization(_))));

  let mut long_vkey = base.clone();
  long_vkey.run_details.builder.version.insert("k".repeat(MAX_SLSA_BUILDER_VERSION_KEY_BYTES + 1), "1.0".to_owned());
  assert!(matches!(long_vkey.validate(), Err(IntegrityError::LimitExceeded { kind: "SLSA builder.version key bytes", .. })));

  // builder.version empty & oversized value.
  let mut empty_vval = base.clone();
  empty_vval.run_details.builder.version.insert("comp".to_owned(), String::new());
  assert!(matches!(empty_vval.validate(), Err(IntegrityError::Serialization(_))));

  let mut long_vval = base.clone();
  long_vval.run_details.builder.version.insert("comp".to_owned(), "v".repeat(MAX_SLSA_BUILDER_VERSION_VALUE_BYTES + 1));
  assert!(matches!(long_vval.validate(), Err(IntegrityError::LimitExceeded { kind: "SLSA builder.version value bytes", .. })));

  // metadata.invocation_id empty & oversized.
  let mut empty_inv = base.clone();
  empty_inv.run_details.metadata.as_mut().unwrap().invocation_id = Some(String::new());
  assert!(matches!(empty_inv.validate(), Err(IntegrityError::Serialization(_))));

  let mut long_inv = base.clone();
  long_inv.run_details.metadata.as_mut().unwrap().invocation_id = Some("i".repeat(MAX_SLSA_INVOCATION_ID_BYTES + 1));
  assert!(matches!(long_inv.validate(), Err(IntegrityError::LimitExceeded { kind: "SLSA metadata.invocationId bytes", .. })));

  // Valid RFC 3339 timestamps (UTC, lowercase t/z, fractional seconds, leap day, 23:59 UTC leap seconds, +/- offsets).
  for valid_ts in [
    "2026-01-01T00:00:00Z", "2016-12-31T23:59:60Z", "2024-02-29T23:59:60.123456789Z", "2024-03-01T05:29:60+05:30", "2024-02-29T18:59:60-05:00", "1969-12-31T23:59:60Z", "2000-02-29t12:30:45z",
    "2026-12-31T00:00:00-08:00",
  ] {
    let mut s = base.clone();
    s.run_details.metadata.as_mut().unwrap().started_on = Some(valid_ts.to_owned());
    s.run_details.metadata.as_mut().unwrap().finished_on = Some(valid_ts.to_owned());
    s.validate().unwrap_or_else(|e| panic!("expected valid RFC 3339 timestamp {valid_ts:?}, got {e:?}"));
  }

  // Invalid RFC 3339 timestamps rejected (including :60 outside 23:59 UTC).
  for bad_ts in [
    "", "not-a-timestamp", "2025-02-29T00:00:00Z", "1900-02-29T00:00:00Z", "2026-13-01T00:00:00Z", "2026-00-01T00:00:00Z", "2026-04-31T00:00:00Z", "2026-01-01T24:00:00Z", "2026-01-01T00:60:00Z",
    "2026-01-01T00:00:61Z", "2024-02-29T23:59:60.123456789+05:30", "2026-01-01T12:34:60Z", "2026-01-01T23:58:60Z", "2026-01-01T00:00:60Z", "2024-03-01T05:29:60-05:30", "1969-12-31T12:00:60Z",
    "2026-01-01T00:00:00.Z", "2026-01-01T00:00:00+24:00", "2026-01-01T00:00:00+00:60", "2026-01-01 00:00:00Z", "2026-01-01T00:00:00Zextra",
  ] {
    let mut s1 = base.clone();
    s1.run_details.metadata.as_mut().unwrap().started_on = Some(bad_ts.to_owned());
    assert!(matches!(s1.validate(), Err(IntegrityError::Serialization(_))), "expected Serialization error for started_on={bad_ts:?}");

    let mut s2 = base.clone();
    s2.run_details.metadata.as_mut().unwrap().finished_on = Some(bad_ts.to_owned());
    assert!(matches!(s2.validate(), Err(IntegrityError::Serialization(_))), "expected Serialization error for finished_on={bad_ts:?}");
  }

  let mut huge_ts = base.clone();
  huge_ts.run_details.metadata.as_mut().unwrap().started_on = Some(format!("2026-01-01T00:00:00.{}Z", "0".repeat(MAX_SLSA_TIMESTAMP_BYTES)));
  assert!(matches!(huge_ts.validate(), Err(IntegrityError::LimitExceeded { kind: "SLSA metadata.startedOn", .. })));
}

#[test]
fn slsa_v1_postcard_binary_tagged_roundtrip_without_embedded_json() {
  use cordis_integrity::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, decode_postcard_with_limits, encode_postcard_bounded};

  let complex_map = AttestationValue::try_from_json_object(serde_json::json!({
    "nullVal": null,
    "boolTrue": true,
    "boolFalse": false,
    "negInt": -42,
    "posUint": u64::MAX,
    "floatVal": 3.25,
    "text": "cordis-slsa",
    "nestedArr": [1, -2, "three", true, null, { "k": "v" }],
    "nestedObj": { "a": [10, 20], "b": { "c": false } }
  }))
  .unwrap();

  // ResourceDescriptor with rich annotations round-trips via bounded postcard with no embedded JSON string.
  let rd = ResourceDescriptor {
    name: Some("plugin.wasm".to_owned()),
    uri: Some("pkg:oci/plugin@1.0".to_owned()),
    digest: BTreeMap::from([("blake3".to_owned(), blake3_hash(b"plugin").to_hex())]),
    download_location: Some("https://releases.cordis.dev/plugin.wasm".to_owned()),
    media_type: Some("application/wasm".to_owned()),
    content: Some("aGVsbG8=".to_owned()),
    annotations: Some(BTreeMap::from([("meta".to_owned(), AttestationValue::Object(complex_map.clone())), ("flag".to_owned(), AttestationValue::Bool(true))])),
  };
  let rd_bytes = encode_postcard_bounded(&rd, DEFAULT_MAX_POSTCARD_BYTES).unwrap();
  assert!(!rd_bytes.windows(2).any(|w| w == b"{\""), "ResourceDescriptor postcard encoding must not embed JSON strings");
  let rd_decoded: ResourceDescriptor = decode_postcard_with_limits(&rd_bytes, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH).unwrap();
  assert_eq!(rd_decoded, rd);

  // SlsaBuildDefinition with populated and omitted optional fields round-trips via bounded postcard.
  let build_def = SlsaBuildDefinition {
    build_type: "https://cordis.dev/build/wasm-plugin/v1".to_owned(),
    external_parameters: complex_map,
    internal_parameters: Some(AttestationValue::try_from_json_object(serde_json::json!({ "runner": "hermetic", "retries": 0 })).unwrap()),
    resolved_dependencies: vec![rd.clone()],
  };
  let bd_bytes = encode_postcard_bounded(&build_def, DEFAULT_MAX_POSTCARD_BYTES).unwrap();
  assert!(!bd_bytes.windows(2).any(|w| w == b"{\""), "SlsaBuildDefinition postcard encoding must not embed JSON strings");
  let bd_decoded: SlsaBuildDefinition = decode_postcard_with_limits(&bd_bytes, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH).unwrap();
  assert_eq!(bd_decoded, build_def);

  let minimal_build_def =
    SlsaBuildDefinition { build_type: "https://cordis.dev/build/minimal/v1".to_owned(), external_parameters: BTreeMap::new(), internal_parameters: None, resolved_dependencies: Vec::new() };
  let min_bd_bytes = encode_postcard_bounded(&minimal_build_def, DEFAULT_MAX_POSTCARD_BYTES).unwrap();
  let min_bd_decoded: SlsaBuildDefinition = decode_postcard_with_limits(&min_bd_bytes, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH).unwrap();
  assert_eq!(min_bd_decoded, minimal_build_def);

  // Full SlsaProvenanceV1 and InTotoStatement<SlsaProvenanceV1> (both rich and minimal) round-trip via postcard.
  let full_stmt = sample_slsa_statement(b"postcard-full-stmt");
  let stmt_bytes = encode_postcard_bounded(&full_stmt, DEFAULT_MAX_POSTCARD_BYTES).unwrap();
  let stmt_decoded: InTotoStatement<SlsaProvenanceV1> = decode_postcard_with_limits(&stmt_bytes, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH).unwrap();
  assert_eq!(stmt_decoded, full_stmt);

  let minimal_prov = SlsaProvenanceV1 {
    build_definition: minimal_build_def,
    run_details: SlsaRunDetails {
      builder: SlsaBuilder { id: "https://cordis.dev/builders/min".to_owned(), version: BTreeMap::new(), builder_dependencies: Vec::new() },
      metadata: None,
      byproducts: Vec::new(),
    },
  };
  let min_prov_bytes = encode_postcard_bounded(&minimal_prov, DEFAULT_MAX_POSTCARD_BYTES).unwrap();
  let min_prov_decoded: SlsaProvenanceV1 = decode_postcard_with_limits(&min_prov_bytes, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH).unwrap();
  assert_eq!(min_prov_decoded, minimal_prov);

  // JSON round-trip remains untouched and human-readable.
  let json_val = serde_json::to_value(&build_def).unwrap();
  assert_eq!(serde_json::from_value::<SlsaBuildDefinition>(json_val).unwrap(), build_def);
}

#[test]
fn attestation_value_strict_numerics_slsa_bounds_and_dsse_base64() {
  use cordis_integrity::{InTotoPredicate, decode_postcard, encode_postcard};

  // 1. Non-finite floats fail in TryFrom, JSON/postcard serialization, postcard deserialization, and validation.
  for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
    assert!(matches!(AttestationValue::try_from(bad), Err(IntegrityError::Serialization(_))));
    let v = AttestationValue::Float(bad);
    let json_ser_err = serde_json::to_string(&v).unwrap_err().to_string();
    assert!(json_ser_err.contains("finite"), "expected non-finite float JSON serialize error, got: {json_ser_err}");
    assert_eq!(encode_postcard(&v), Err(postcard::Error::SerdeSerCustom));
    assert!(matches!(serde_json::Value::try_from(v.clone()), Err(IntegrityError::Serialization(ref msg)) if msg.contains("finite")));
    // Crafted raw postcard bytes for Float(bad): variant tag 4 + little-endian f64 bytes.
    let mut raw = vec![4u8];
    raw.extend_from_slice(&bad.to_le_bytes());
    assert_eq!(decode_postcard::<AttestationValue>(&raw), Err(postcard::Error::SerdeDeCustom));
  }

  // Int/Uint cross-equality and JSON conversion round-trip.
  assert_eq!(AttestationValue::Int(42), AttestationValue::Uint(42));
  assert_ne!(AttestationValue::Int(-1), AttestationValue::Uint(1));
  let orig = serde_json::json!({ "a": 1, "b": -5, "c": 2.5, "d": [true, null, "ok"] });
  let av = AttestationValue::try_from(orig.clone()).unwrap();
  assert_eq!(serde_json::Value::try_from(av.clone()).unwrap(), orig);
  assert_eq!(decode_postcard::<AttestationValue>(&encode_postcard(&av).unwrap()).unwrap(), av);

  // 2. Non-object externalParameters rejected at JSON deserialization.
  for non_obj in
    [r#"{"buildType":"https://x/v1","externalParameters":null}"#, r#"{"buildType":"https://x/v1","externalParameters":[1,2]}"#, r#"{"buildType":"https://x/v1","externalParameters":"str"}"#]
  {
    let err = serde_json::from_str::<SlsaBuildDefinition>(non_obj).unwrap_err().to_string();
    assert!(err.contains("invalid type"), "expected JSON type error for {non_obj}, got: {err}");
  }

  // 3. SLSA external_parameters & internal_parameters bounds (entries, keys, depth, byte budget, non-finite float).
  let base = sample_slsa_statement(b"slsa-param-bounds").predicate;

  let mut too_many_ext = base.clone();
  too_many_ext.build_definition.external_parameters = (0..=MAX_SLSA_PARAMETER_ENTRIES).map(|i| (format!("p{i}"), AttestationValue::from(i))).collect();
  assert!(matches!(too_many_ext.validate(), Err(IntegrityError::LimitExceeded { kind: "SLSA externalParameters entries", .. })));

  let mut empty_key_ext = base.clone();
  empty_key_ext.build_definition.external_parameters.insert(String::new(), AttestationValue::Bool(true));
  assert!(matches!(empty_key_ext.validate(), Err(IntegrityError::Serialization(_))));

  let mut long_key_int = base.clone();
  long_key_int.build_definition.internal_parameters = Some(BTreeMap::from([("k".repeat(MAX_SLSA_PARAMETER_KEY_BYTES + 1), AttestationValue::Bool(true))]));
  assert!(matches!(long_key_int.validate(), Err(IntegrityError::LimitExceeded { kind: "SLSA internalParameters key bytes", .. })));

  let mut huge_ext = base.clone();
  huge_ext.build_definition.external_parameters.insert("blob".to_owned(), AttestationValue::String("x".repeat(MAX_SLSA_PARAMETERS_BYTES + 1)));
  assert!(matches!(huge_ext.validate(), Err(IntegrityError::LimitExceeded { kind: "SLSA externalParameters bytes", .. })));

  let mut nan_ext = base.clone();
  nan_ext.build_definition.external_parameters.insert("bad".to_owned(), AttestationValue::Float(f64::NAN));
  assert!(matches!(nan_ext.validate(), Err(IntegrityError::Serialization(_))));

  let make_deep = |depth: usize| {
    let mut v = AttestationValue::Uint(1);
    for _ in 0..depth {
      v = AttestationValue::Array(vec![v]);
    }
    v
  };
  let mut ok_depth = base.clone();
  ok_depth.build_definition.external_parameters.insert("nest".to_owned(), make_deep(MAX_ATTESTATION_VALUE_DEPTH));
  ok_depth.validate().unwrap();

  let mut bad_depth = base.clone();
  bad_depth.build_definition.external_parameters.insert("nest".to_owned(), make_deep(MAX_ATTESTATION_VALUE_DEPTH + 1));
  assert!(matches!(bad_depth.validate(), Err(IntegrityError::Serialization(_))));

  // 4. Zero-allocation DSSE base64 validation edge cases in DsseEnvelope::from_json.
  let signer = kp(88);
  for payload in [&b""[..], b"a", b"ab", b"abc", b"abcd"] {
    let env = DsseEnvelope::sign_deterministic(signer.secret_key(), "application/octet-stream", payload).unwrap();
    let parsed = DsseEnvelope::from_json(&env.to_json().unwrap()).unwrap();
    assert_eq!(parsed.decode_payload().unwrap(), payload);
  }
  for bad_b64 in ["abc", "!!!=", "AB=A", "AB==", "ABC=", "A=AA", "===="] {
    let bad_json = format!(r#"{{"payloadType":"application/octet-stream","payload":"{bad_b64}","signatures":[]}}"#);
    assert!(matches!(DsseEnvelope::from_json(&bad_json), Err(IntegrityError::Serialization(_))), "expected Serialization error for base64 {bad_b64:?}");
  }
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
#[ignore = "performance benchmark; run with cargo test --release --all-features -p cordis-integrity --test attestation bench_attestation_perf -- --exact --ignored --nocapture"]
fn bench_attestation_perf() {
  use std::hint::black_box;
  use std::time::Instant;

  use cordis_integrity::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, decode_postcard_with_limits, encode_postcard_bounded};

  fn measure(name: &str, rounds: usize, iters: u32, mut f: impl FnMut()) {
    for _ in 0..(iters / 10).max(1) {
      f();
    }
    let mut samples = Vec::with_capacity(rounds);
    for _ in 0..rounds {
      let t0 = Instant::now();
      for _ in 0..iters {
        f();
      }
      samples.push(t0.elapsed().as_nanos() as f64 / f64::from(iters));
    }
    samples.sort_by(f64::total_cmp);
    let med = samples[rounds / 2];
    println!("{name:<42} {med:>8.1} ns/op  (median of {rounds} x {iters})");
  }

  let signer = kp(99);
  let payload_16k = vec![b'A'; 16 * 1024];
  let env_16k = DsseEnvelope::sign_deterministic(signer.secret_key(), "application/octet-stream", &payload_16k).unwrap();
  let env_16k_json = env_16k.to_json().unwrap();
  measure("dsse_from_json_16k", 7, 2_000, || {
    black_box(DsseEnvelope::from_json(black_box(&env_16k_json)).unwrap());
  });

  let rd_ann = ResourceDescriptor {
    name: Some("plugin.wasm".to_owned()),
    uri: Some("pkg:oci/plugin@1.0".to_owned()),
    digest: BTreeMap::from([("blake3".to_owned(), blake3_hash(b"plugin").to_hex())]),
    download_location: Some("https://releases.cordis.dev/plugin.wasm".to_owned()),
    media_type: Some("application/wasm".to_owned()),
    content: Some("aGVsbG8td29ybGQtZnJvbS1jb3JkaXM=".to_owned()),
    annotations: Some(BTreeMap::from([
      ("channel".to_owned(), AttestationValue::from("stable")),
      ("build".to_owned(), AttestationValue::from(42u64)),
      ("tags".to_owned(), AttestationValue::Array(vec!["wasm".into(), "slsa".into(), "v1".into()])),
      ("meta".to_owned(), AttestationValue::Object(BTreeMap::from([("env".to_owned(), "prod".into()), ("deterministic".to_owned(), true.into())]))),
    ])),
  };
  measure("resource_descriptor_validate_annotations", 7, 20_000, || {
    black_box(&rd_ann).validate_descriptor().unwrap();
  });

  let stmt = sample_slsa_statement(b"bench-artifact");
  measure("slsa_statement_postcard_roundtrip", 7, 10_000, || {
    let bytes = encode_postcard_bounded(black_box(&stmt), DEFAULT_MAX_POSTCARD_BYTES).unwrap();
    black_box(decode_postcard_with_limits::<InTotoStatement<SlsaProvenanceV1>>(&bytes, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH).unwrap());
  });
}

fn sample_slsa_vsa_statement(artifact_bytes: &[u8]) -> InTotoStatement<cordis_integrity::SlsaVerificationSummaryV1> {
  use cordis_integrity::{SlsaVerificationResult, SlsaVerificationSummaryV1, SlsaVsaVerifier};

  let mut subject = ResourceDescriptor::with_blake3("cordis-plugin.wasm", blake3_hash(artifact_bytes));
  subject.media_type = Some("application/wasm".to_owned());

  let vsa = SlsaVerificationSummaryV1 {
    verifier: SlsaVsaVerifier { id: "https://cordis.dev/verifiers/admission/v1".to_owned(), version: BTreeMap::from([("cordis-verifier".to_owned(), "1.2.0".to_owned())]) },
    time_verified: Some("2026-06-01T12:00:00Z".to_owned()),
    resource_uri: Some("pkg:oci/cordis-plugin@1.0.0".to_owned()),
    policy: Some(ResourceDescriptor {
      name: Some("prod-admission-policy.json".to_owned()),
      uri: Some("https://cordis.dev/policies/prod/v1".to_owned()),
      digest: BTreeMap::from([("blake3".to_owned(), blake3_hash(b"prod-policy-v1").to_hex())]),
      ..ResourceDescriptor::default()
    }),
    input_attestations: vec![ResourceDescriptor {
      name: Some("provenance.intoto.jsonl".to_owned()),
      uri: Some("https://cordis.dev/attestations/prov-001".to_owned()),
      digest: BTreeMap::from([("blake3".to_owned(), blake3_hash(b"prov-001-bytes").to_hex()), ("sha256".to_owned(), "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef".to_owned())]),
      ..ResourceDescriptor::default()
    }],
    verification_result: SlsaVerificationResult::Passed,
    verified_levels: vec!["SLSA_BUILD_LEVEL_3".to_owned(), "SLSA_SOURCE_LEVEL_2".to_owned()],
    dependency_levels: BTreeMap::from([("SLSA_BUILD_LEVEL_2".to_owned(), 4)]),
    slsa_version: Some("1.0".to_owned()),
  };

  InTotoStatement::slsa_vsa_v1(vec![subject], vsa)
}

#[test]
fn slsa_vsa_v1_sign_verify_policy_freshness_and_ledger_anchoring() {
  use cordis_integrity::{SLSA_VSA_V1_PREDICATE_TYPE, SlsaVerificationResult, SlsaVerificationSummaryV1, SlsaVsaPolicy, verify_slsa_vsa_v1_at};

  let signer = kp(110);
  let artifact = b"\x00asm\x01\x00\x00\x00cordis-vsa-verified-plugin";
  let stmt = sample_slsa_vsa_statement(artifact);
  assert_eq!(stmt.statement_type, IN_TOTO_STATEMENT_V1_TYPE);
  assert_eq!(stmt.predicate_type, SLSA_VSA_V1_PREDICATE_TYPE);

  // 2026-06-01T12:00:00Z = 1780315200 Unix seconds.
  let verified_ts: u64 = 1_780_315_200;
  let now_secs: u64 = verified_ts + 300; // 5 minutes later

  let env = DsseEnvelope::sign_statement_deterministic(signer.secret_key(), &stmt).unwrap();
  let wire = env.to_json().unwrap();
  let parsed_env = DsseEnvelope::from_json(&wire).unwrap();

  let mut store = TrustStore::new();
  store.insert_with_roles(signer.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();

  let policy_blake3 = blake3_hash(b"prod-policy-v1").to_hex();
  let prov_blake3 = blake3_hash(b"prov-001-bytes").to_hex();
  let prov_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

  let policy = SlsaVsaPolicy::new()
    .allow_verifier("https://cordis.dev/verifiers/admission/v1")
    .require_verified_level("SLSA_BUILD_LEVEL_3")
    .require_verified_level("SLSA_SOURCE_LEVEL_2")
    .require_verifier_version("cordis-verifier", "1.2.0")
    .require_resource_uri("pkg:oci/cordis-plugin@1.0.0")
    .require_policy_uri("https://cordis.dev/policies/prod/v1")
    .require_policy_digest("blake3", &policy_blake3)
    .require_input_attestation_digest("https://cordis.dev/attestations/prov-001", "blake3", &prov_blake3)
    .require_input_attestation_digest("https://cordis.dev/attestations/prov-001", "sha256", prov_sha256)
    .require_min_time_verified(verified_ts - 60)
    .with_max_age_secs(600)
    .require_slsa_version("1.0");

  let (kid, verified_stmt) = verify_slsa_vsa_v1_at(&parsed_env, &store, KeyRoles::WASM_PLUGIN, now_secs, Some("cordis-plugin.wasm"), artifact, &policy).unwrap();
  assert_eq!(kid, signer.public_key().key_id());
  assert_eq!(verified_stmt, stmt);

  // Tampered artifact fails with DigestMismatch.
  assert!(matches!(verify_slsa_vsa_v1_at(&parsed_env, &store, KeyRoles::WASM_PLUGIN, now_secs, Some("cordis-plugin.wasm"), b"tampered-plugin", &policy), Err(IntegrityError::DigestMismatch { .. })));

  // Wrong predicateType rejected by decode_typed_statement.
  let mut wrong_pred = stmt.clone();
  wrong_pred.predicate_type = SLSA_PROVENANCE_V1_PREDICATE_TYPE.to_owned();
  let wrong_pred_env = DsseEnvelope::sign_statement_deterministic(signer.secret_key(), &wrong_pred).unwrap();
  assert!(matches!(wrong_pred_env.decode_typed_statement::<SlsaVerificationSummaryV1>(), Err(IntegrityError::Serialization(_))));

  // FAILED verificationResult is ALWAYS rejected even with wildcard verifier and level.
  let mut failed_stmt = stmt.clone();
  failed_stmt.predicate.verification_result = SlsaVerificationResult::Failed;
  let failed_env = DsseEnvelope::sign_statement_deterministic(signer.secret_key(), &failed_stmt).unwrap();
  let permissive_policy = SlsaVsaPolicy::new().allow_any_verifier().allow_any_verified_level();
  assert!(matches!(verify_slsa_vsa_v1_at(&failed_env, &store, KeyRoles::WASM_PLUGIN, now_secs, None, artifact, &permissive_policy), Err(IntegrityError::PolicyViolation(_))));

  // Freshness checks: stale VSA (past max_age_secs), bounded future skew tolerance, excessive future-dated VSA, and pre-min_time_verified VSA.
  assert!(matches!(verify_slsa_vsa_v1_at(&parsed_env, &store, KeyRoles::WASM_PLUGIN, verified_ts + 601, None, artifact, &policy), Err(IntegrityError::PolicyViolation(_))));
  // 1-second and max default skew are tolerated; exceeding DEFAULT_SLSA_MAX_FUTURE_SKEW_SECS fails closed.
  verify_slsa_vsa_v1_at(&parsed_env, &store, KeyRoles::WASM_PLUGIN, verified_ts - 1, None, artifact, &policy).unwrap();
  verify_slsa_vsa_v1_at(&parsed_env, &store, KeyRoles::WASM_PLUGIN, verified_ts - cordis_integrity::DEFAULT_SLSA_MAX_FUTURE_SKEW_SECS, None, artifact, &policy).unwrap();
  assert!(matches!(
    verify_slsa_vsa_v1_at(&parsed_env, &store, KeyRoles::WASM_PLUGIN, verified_ts - cordis_integrity::DEFAULT_SLSA_MAX_FUTURE_SKEW_SECS - 1, None, artifact, &policy),
    Err(IntegrityError::PolicyViolation(_))
  ));
  let min_ts_policy = SlsaVsaPolicy::new().allow_any_verifier().allow_any_verified_level().require_min_time_verified(verified_ts + 1);
  assert!(matches!(min_ts_policy.verify(&stmt.predicate), Err(IntegrityError::PolicyViolation(_))));
  // Minimum-time-only policy also bounds future timestamps when verify_at is given an explicit clock.
  let min_only_vsa_policy = SlsaVsaPolicy::new().allow_any_verifier().allow_any_verified_level().require_min_time_verified(verified_ts - 60);
  min_only_vsa_policy.verify_at(&stmt.predicate, verified_ts - 1).unwrap();
  assert!(matches!(min_only_vsa_policy.verify_at(&stmt.predicate, verified_ts - cordis_integrity::DEFAULT_SLSA_MAX_FUTURE_SKEW_SECS - 1), Err(IntegrityError::PolicyViolation(_))));
  // Policy with max_age_secs fails closed when verify() is called without an explicit timestamp.
  assert!(matches!(policy.verify(&stmt.predicate), Err(IntegrityError::PolicyViolation(_))));
  // Timezone offset (+02:00) converts identically to UTC for freshness checks.
  let mut tz_vsa = stmt.predicate.clone();
  tz_vsa.time_verified = Some("2026-06-01T14:00:00+02:00".to_owned());
  policy.verify_at(&tz_vsa, now_secs).unwrap();

  // Valid 23:59:60 UTC leap seconds (both Z and offset-adjusted across UTC date boundary) clamp to
  // 2024-02-29T23:59:59Z (1_709_251_199) without rolling forward into 2024-03-01T00:00:00Z (1_709_251_200).
  let leap_clamped_ts: u64 = 1_709_251_199;
  for valid_leap_ts in ["2024-02-29T23:59:60Z", "2024-03-01T05:29:60+05:30", "2024-02-29T18:59:60-05:00"] {
    let mut leap_vsa = stmt.predicate.clone();
    leap_vsa.time_verified = Some(valid_leap_ts.to_owned());

    let boundary_policy = SlsaVsaPolicy::new().allow_any_verifier().allow_any_verified_level().require_min_time_verified(leap_clamped_ts).with_max_age_secs(10);
    boundary_policy.verify_at(&leap_vsa, leap_clamped_ts).unwrap();
    boundary_policy.verify_at(&leap_vsa, leap_clamped_ts + 10).unwrap();
    boundary_policy.verify_at(&leap_vsa, leap_clamped_ts - 1).unwrap();
    assert!(
      matches!(boundary_policy.verify_at(&leap_vsa, leap_clamped_ts - cordis_integrity::DEFAULT_SLSA_MAX_FUTURE_SKEW_SECS - 1), Err(IntegrityError::PolicyViolation(_))),
      "expected future-dated rejection for {valid_leap_ts}"
    );
    assert!(matches!(boundary_policy.verify_at(&leap_vsa, leap_clamped_ts + 11), Err(IntegrityError::PolicyViolation(_))), "expected max_age rejection for {valid_leap_ts}");

    let rolled_min_policy = SlsaVsaPolicy::new().allow_any_verifier().allow_any_verified_level().require_min_time_verified(leap_clamped_ts + 1);
    assert!(matches!(rolled_min_policy.verify(&leap_vsa), Err(IntegrityError::PolicyViolation(_))), "leap second {valid_leap_ts} must not roll forward to next day");
  }

  // Non-23:59 UTC :60 timestamps are rejected in VSA timeVerified.
  for bad_leap_ts in ["2024-02-29T23:59:60.123456789+05:30", "2026-06-01T12:00:60Z"] {
    let mut bad_leap_vsa = stmt.predicate.clone();
    bad_leap_vsa.time_verified = Some(bad_leap_ts.to_owned());
    assert!(matches!(permissive_policy.verify_at(&bad_leap_vsa, now_secs), Err(IntegrityError::Serialization(_))), "expected Serialization error for timeVerified={bad_leap_ts:?}");
  }

  // Unauthorized role and revoked key rejected.
  assert!(matches!(verify_slsa_vsa_v1_at(&parsed_env, &store, KeyRoles::CHECKPOINT, now_secs, None, artifact, &policy), Err(IntegrityError::UnauthorizedRole { .. })));

  #[cfg(feature = "ledger")]
  {
    use cordis_integrity::{DSSE_ATTESTATION_LEDGER_KIND, IntegrityLedger, anchor_verified_slsa_vsa, verify_inclusion};
    let mut ledger = IntegrityLedger::new();
    let (anchored_kid, anchored_stmt, entry) = anchor_verified_slsa_vsa(&mut ledger, &parsed_env, &store, KeyRoles::WASM_PLUGIN, now_secs, Some("cordis-plugin.wasm"), artifact, &policy).unwrap();
    assert_eq!(anchored_kid, signer.public_key().key_id());
    assert_eq!(anchored_stmt, stmt);
    assert_eq!(entry.kind, DSSE_ATTESTATION_LEDGER_KIND);
    assert_eq!(entry.payload_hash, parsed_env.digest().unwrap());
    let (seq, entry_hash) = (entry.seq, entry.entry_hash);
    let proof = ledger.merkle_inclusion_proof(seq).unwrap();
    verify_inclusion(&proof, &entry_hash, &ledger.merkle_root()).unwrap();
  }

  store.revoke(signer.public_key().key_id());
  assert_eq!(verify_slsa_vsa_v1_at(&parsed_env, &store, KeyRoles::WASM_PLUGIN, now_secs, None, artifact, &policy), Err(IntegrityError::RevokedKey(signer.public_key().key_id())));
}

#[test]
fn slsa_vsa_v1_policy_fail_closed_and_split_input_attestation_hardening() {
  use cordis_integrity::SlsaVsaPolicy;

  let base = sample_slsa_vsa_statement(b"vsa-policy-checks").predicate;
  let att_uri = "https://cordis.dev/attestations/prov-001";
  let prov_blake3 = blake3_hash(b"prov-001-bytes").to_hex();
  let prov_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

  // Fail-closed defaults: empty allowlists reject until explicit entries or wildcards are set.
  assert!(matches!(SlsaVsaPolicy::default().verify(&base), Err(IntegrityError::PolicyViolation(_))));
  assert!(matches!(SlsaVsaPolicy::new().allow_verifier("https://cordis.dev/verifiers/admission/v1").verify(&base), Err(IntegrityError::PolicyViolation(_))));
  assert!(matches!(SlsaVsaPolicy::new().require_verified_level("SLSA_BUILD_LEVEL_3").verify(&base), Err(IntegrityError::PolicyViolation(_))));
  SlsaVsaPolicy::new().allow_any_verifier().allow_any_verified_level().verify(&base).unwrap();

  // Mismatches on verifier, verifiedLevels, verifier version, resourceUri, policy URI/digest, slsaVersion.
  assert!(matches!(SlsaVsaPolicy::new().allow_verifier("https://other/v1").allow_any_verified_level().verify(&base), Err(IntegrityError::PolicyViolation(_))));
  assert!(matches!(SlsaVsaPolicy::new().allow_any_verifier().require_verified_level("SLSA_BUILD_LEVEL_4").verify(&base), Err(IntegrityError::PolicyViolation(_))));
  assert!(matches!(SlsaVsaPolicy::new().allow_any_verifier().allow_any_verified_level().require_verifier_version("cordis-verifier", "9.9.9").verify(&base), Err(IntegrityError::PolicyViolation(_))));
  assert!(matches!(SlsaVsaPolicy::new().allow_any_verifier().allow_any_verified_level().require_resource_uri("pkg:oci/other@1.0.0").verify(&base), Err(IntegrityError::PolicyViolation(_))));
  assert!(matches!(SlsaVsaPolicy::new().allow_any_verifier().allow_any_verified_level().require_policy_uri("https://other/policy").verify(&base), Err(IntegrityError::PolicyViolation(_))));
  assert!(matches!(SlsaVsaPolicy::new().allow_any_verifier().allow_any_verified_level().require_policy_digest("blake3", "f".repeat(64)).verify(&base), Err(IntegrityError::PolicyViolation(_))));
  assert!(matches!(SlsaVsaPolicy::new().allow_any_verifier().allow_any_verified_level().require_policy_digest("blake3", "NOT-HEX").verify(&base), Err(IntegrityError::PolicyViolation(_))));
  assert!(matches!(SlsaVsaPolicy::new().allow_any_verifier().allow_any_verified_level().require_slsa_version("0.2").verify(&base), Err(IntegrityError::PolicyViolation(_))));

  // Missing policy descriptor when policy digest required.
  let mut no_policy = base.clone();
  no_policy.policy = None;
  assert!(matches!(
    SlsaVsaPolicy::new().allow_any_verifier().allow_any_verified_level().require_policy_digest("blake3", blake3_hash(b"prod-policy-v1").to_hex()).verify(&no_policy),
    Err(IntegrityError::PolicyViolation(_))
  ));

  // Split-entry bypass prevention for inputAttestations: two descriptors with the same URI each holding one pinned digest MUST fail.
  let mut split_vsa = base;
  split_vsa.input_attestations = vec![
    ResourceDescriptor { uri: Some(att_uri.to_owned()), digest: BTreeMap::from([("blake3".to_owned(), prov_blake3.clone())]), ..ResourceDescriptor::default() },
    ResourceDescriptor { uri: Some(att_uri.to_owned()), digest: BTreeMap::from([("sha256".to_owned(), prov_sha256.to_owned())]), ..ResourceDescriptor::default() },
  ];
  let pinned = SlsaVsaPolicy::new()
    .allow_any_verifier()
    .allow_any_verified_level()
    .require_input_attestation_digest(att_uri, "blake3", &prov_blake3)
    .require_input_attestation_digest(att_uri, "sha256", prov_sha256);
  assert!(matches!(pinned.verify(&split_vsa), Err(IntegrityError::PolicyViolation(_))));
}

#[test]
fn slsa_vsa_v1_validation_bounds_json_and_postcard_roundtrip() {
  use cordis_integrity::{
    DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, InTotoPredicate, MAX_IN_TOTO_SUBJECTS, MAX_SLSA_VSA_DEPENDENCY_LEVELS, MAX_SLSA_VSA_LEVEL_BYTES, MAX_SLSA_VSA_VERIFIED_LEVELS,
    MAX_SLSA_VSA_VERSION_BYTES, SLSA_VSA_V1_PREDICATE_TYPE, SlsaVerificationResult, SlsaVerificationSummaryV1, SlsaVsaVerifier, decode_postcard_with_limits, encode_postcard_bounded,
  };

  let stmt = sample_slsa_vsa_statement(b"vsa-roundtrip-artifact");
  stmt.validate().unwrap();
  stmt.predicate.validate().unwrap();

  // Exact SLSA VSA v1.0 JSON schema round-trip (including camelCase field names and "PASSED"/"FAILED").
  let json_val = serde_json::to_value(&stmt).unwrap();
  assert_eq!(json_val["predicateType"], SLSA_VSA_V1_PREDICATE_TYPE);
  assert_eq!(json_val["predicate"]["verificationResult"], "PASSED");
  assert_eq!(json_val["predicate"]["timeVerified"], "2026-06-01T12:00:00Z");
  assert_eq!(json_val["predicate"]["resourceUri"], "pkg:oci/cordis-plugin@1.0.0");
  assert_eq!(json_val["predicate"]["slsaVersion"], "1.0");
  assert_eq!(serde_json::from_value::<InTotoStatement<SlsaVerificationSummaryV1>>(json_val).unwrap(), stmt);

  // Minimal VSA omits optional fields in JSON and still round-trips via both JSON and postcard.
  let min_vsa = SlsaVerificationSummaryV1 {
    verifier: SlsaVsaVerifier { id: "https://cordis.dev/verifiers/min".to_owned(), version: BTreeMap::new() },
    time_verified: None,
    resource_uri: None,
    policy: None,
    input_attestations: Vec::new(),
    verification_result: SlsaVerificationResult::Failed,
    verified_levels: Vec::new(),
    dependency_levels: BTreeMap::new(),
    slsa_version: None,
  };
  min_vsa.validate().unwrap();
  let min_json = serde_json::to_string(&min_vsa).unwrap();
  assert!(min_json.contains("\"verificationResult\":\"FAILED\""));
  assert!(min_json.contains("\"verifiedLevels\":[]"));
  assert!(!min_json.contains("timeVerified"));
  assert!(!min_json.contains("inputAttestations"));
  assert!(!min_json.contains("dependencyLevels"));
  assert_eq!(serde_json::from_str::<SlsaVerificationSummaryV1>(&min_json).unwrap(), min_vsa);

  // Postcard binary round-trip for both rich statement and minimal VSA.
  let rich_bytes = encode_postcard_bounded(&stmt, DEFAULT_MAX_POSTCARD_BYTES).unwrap();
  assert_eq!(decode_postcard_with_limits::<InTotoStatement<SlsaVerificationSummaryV1>>(&rich_bytes, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH).unwrap(), stmt);
  let min_bytes = encode_postcard_bounded(&min_vsa, DEFAULT_MAX_POSTCARD_BYTES).unwrap();
  assert_eq!(decode_postcard_with_limits::<SlsaVerificationSummaryV1>(&min_bytes, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH).unwrap(), min_vsa);

  // Structural & bounds validation.
  let base = stmt.predicate;
  let mut empty_id = base.clone();
  empty_id.verifier.id.clear();
  assert!(matches!(empty_id.validate(), Err(IntegrityError::Serialization(_))));

  let mut bad_ts = base.clone();
  bad_ts.time_verified = Some("2025-02-29T00:00:00Z".to_owned());
  assert!(matches!(bad_ts.validate(), Err(IntegrityError::Serialization(_))));

  let mut empty_level = base.clone();
  empty_level.verified_levels.push(String::new());
  assert!(matches!(empty_level.validate(), Err(IntegrityError::Serialization(_))));

  let mut long_level = base.clone();
  long_level.verified_levels.push("L".repeat(MAX_SLSA_VSA_LEVEL_BYTES + 1));
  assert!(matches!(long_level.validate(), Err(IntegrityError::LimitExceeded { kind: "SLSA VSA verifiedLevel bytes", .. })));

  let mut too_many_levels = base.clone();
  too_many_levels.verified_levels = (0..=MAX_SLSA_VSA_VERIFIED_LEVELS).map(|i| format!("LEVEL_{i}")).collect();
  assert!(matches!(too_many_levels.validate(), Err(IntegrityError::LimitExceeded { kind: "SLSA VSA verifiedLevels", .. })));

  let mut too_many_dep_levels = base.clone();
  too_many_dep_levels.dependency_levels = (0..=MAX_SLSA_VSA_DEPENDENCY_LEVELS).map(|i| (format!("DEP_{i}"), i as u64)).collect();
  assert!(matches!(too_many_dep_levels.validate(), Err(IntegrityError::LimitExceeded { kind: "SLSA VSA dependencyLevels", .. })));

  let mut long_slsa_ver = base.clone();
  long_slsa_ver.slsa_version = Some("1".repeat(MAX_SLSA_VSA_VERSION_BYTES + 1));
  assert!(matches!(long_slsa_ver.validate(), Err(IntegrityError::LimitExceeded { kind: "SLSA VSA slsaVersion bytes", .. })));

  let mut too_many_inputs = base;
  too_many_inputs.input_attestations = (0..=MAX_IN_TOTO_SUBJECTS).map(|i| ResourceDescriptor { uri: Some(format!("https://cordis.dev/att/{i}")), ..ResourceDescriptor::default() }).collect();
  assert!(matches!(too_many_inputs.validate(), Err(IntegrityError::LimitExceeded { kind: "SLSA VSA inputAttestations", .. })));
}

#[test]
fn attestation_rejects_duplicate_keys_in_json_and_postcard() {
  use cordis_integrity::{SlsaVerificationSummaryV1, SlsaVsaVerifier, decode_postcard, write_varint_u64};

  fn push_postcard_str(buf: &mut Vec<u8>, s: &str) {
    write_varint_u64(buf, s.len() as u64);
    buf.extend_from_slice(s.as_bytes());
  }

  // 1. AttestationValue duplicate keys (top-level & nested) in JSON.
  for json in [r#"{"a":1,"a":2}"#, r#"{"outer":{"dup":"first","dup":"second"}}"#, r#"[{"k":true,"k":false}]"#] {
    let err = serde_json::from_str::<AttestationValue>(json).unwrap_err().to_string();
    assert!(err.contains("duplicate key"), "expected duplicate key error for {json}, got: {err}");
  }

  // 2. AttestationValue duplicate keys in postcard: tag 7 (Object), len 2, "a" -> Uint(1), "a" -> Uint(2).
  let mut dup_av_postcard = vec![7u8, 2u8];
  push_postcard_str(&mut dup_av_postcard, "a");
  dup_av_postcard.extend_from_slice(&[3u8, 1u8]);
  push_postcard_str(&mut dup_av_postcard, "a");
  dup_av_postcard.extend_from_slice(&[3u8, 2u8]);
  assert_eq!(decode_postcard::<AttestationValue>(&dup_av_postcard), Err(cordis_integrity::PostcardError::SerdeDeCustom));

  // 3. ResourceDescriptor::digest & ResourceDescriptor::annotations duplicate keys in JSON.
  let dup_digest_json =
    r#"{"name":"a.wasm","digest":{"sha256":"0000000000000000000000000000000000000000000000000000000000000000","sha256":"ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"}}"#;
  let err = serde_json::from_str::<ResourceDescriptor>(dup_digest_json).unwrap_err().to_string();
  assert!(err.contains("duplicate key"), "expected duplicate key error for digest, got: {err}");

  let dup_ann_json = r#"{"uri":"https://example.com/a","annotations":{"env":"prod","env":"staging"}}"#;
  let err = serde_json::from_str::<ResourceDescriptor>(dup_ann_json).unwrap_err().to_string();
  assert!(err.contains("duplicate key"), "expected duplicate key error for annotations, got: {err}");

  let dup_nested_ann_json = r#"{"uri":"https://example.com/a","annotations":{"meta":{"x":1,"x":2}}}"#;
  let err = serde_json::from_str::<ResourceDescriptor>(dup_nested_ann_json).unwrap_err().to_string();
  assert!(err.contains("duplicate key"), "expected duplicate key error for nested annotations, got: {err}");

  // ResourceDescriptor::digest duplicate key in postcard:
  // fields: name=None(0), uri=None(0), digest=map(2, "blake3"->..., "blake3"->...), download_location=None(0), media_type=None(0), content=None(0), annotations=None(0)
  let mut dup_rd_postcard = vec![0u8, 0u8, 2u8];
  push_postcard_str(&mut dup_rd_postcard, "blake3");
  push_postcard_str(&mut dup_rd_postcard, &"0".repeat(64));
  push_postcard_str(&mut dup_rd_postcard, "blake3");
  push_postcard_str(&mut dup_rd_postcard, &"f".repeat(64));
  dup_rd_postcard.extend_from_slice(&[0u8, 0u8, 0u8, 0u8]);
  assert_eq!(decode_postcard::<ResourceDescriptor>(&dup_rd_postcard), Err(cordis_integrity::PostcardError::SerdeDeCustom));

  // 4. SlsaBuildDefinition::external_parameters & internal_parameters duplicate keys in JSON.
  let dup_ext_json = r#"{"buildType":"https://x/v1","externalParameters":{"target":"a","target":"b"}}"#;
  let err = serde_json::from_str::<SlsaBuildDefinition>(dup_ext_json).unwrap_err().to_string();
  assert!(err.contains("duplicate key"), "expected duplicate key error for externalParameters, got: {err}");

  let dup_int_json = r#"{"buildType":"https://x/v1","externalParameters":{},"internalParameters":{"k":1,"k":2}}"#;
  let err = serde_json::from_str::<SlsaBuildDefinition>(dup_int_json).unwrap_err().to_string();
  assert!(err.contains("duplicate key"), "expected duplicate key error for internalParameters, got: {err}");

  // SlsaBuildDefinition::external_parameters duplicate key in postcard.
  let mut dup_bd_postcard = Vec::new();
  push_postcard_str(&mut dup_bd_postcard, "https://x/v1");
  dup_bd_postcard.push(2u8); // external_parameters len = 2
  push_postcard_str(&mut dup_bd_postcard, "target");
  dup_bd_postcard.extend_from_slice(&[3u8, 1u8]);
  push_postcard_str(&mut dup_bd_postcard, "target");
  dup_bd_postcard.extend_from_slice(&[3u8, 2u8]);
  dup_bd_postcard.extend_from_slice(&[0u8, 0u8]); // internal_parameters=None, resolved_dependencies=[]
  assert_eq!(decode_postcard::<SlsaBuildDefinition>(&dup_bd_postcard), Err(cordis_integrity::PostcardError::SerdeDeCustom));

  // 5. SlsaBuilder::version duplicate keys in JSON & postcard.
  let dup_builder_ver_json = r#"{"id":"https://builder/v1","version":{"rustc":"1.0","rustc":"2.0"}}"#;
  let err = serde_json::from_str::<SlsaBuilder>(dup_builder_ver_json).unwrap_err().to_string();
  assert!(err.contains("duplicate key"), "expected duplicate key error for SlsaBuilder::version, got: {err}");

  let mut dup_builder_postcard = Vec::new();
  push_postcard_str(&mut dup_builder_postcard, "https://builder/v1");
  dup_builder_postcard.push(2u8);
  push_postcard_str(&mut dup_builder_postcard, "rustc");
  push_postcard_str(&mut dup_builder_postcard, "1.0");
  push_postcard_str(&mut dup_builder_postcard, "rustc");
  push_postcard_str(&mut dup_builder_postcard, "2.0");
  dup_builder_postcard.push(0u8); // builder_dependencies=[]
  assert_eq!(decode_postcard::<SlsaBuilder>(&dup_builder_postcard), Err(cordis_integrity::PostcardError::SerdeDeCustom));

  // 6. SlsaVsaVerifier::version duplicate keys in JSON & postcard.
  let dup_vsa_ver_json = r#"{"id":"https://verifier/v1","version":{"v":"1.0","v":"2.0"}}"#;
  let err = serde_json::from_str::<SlsaVsaVerifier>(dup_vsa_ver_json).unwrap_err().to_string();
  assert!(err.contains("duplicate key"), "expected duplicate key error for SlsaVsaVerifier::version, got: {err}");

  let mut dup_vsa_ver_postcard = Vec::new();
  push_postcard_str(&mut dup_vsa_ver_postcard, "https://verifier/v1");
  dup_vsa_ver_postcard.push(2u8);
  push_postcard_str(&mut dup_vsa_ver_postcard, "v");
  push_postcard_str(&mut dup_vsa_ver_postcard, "1.0");
  push_postcard_str(&mut dup_vsa_ver_postcard, "v");
  push_postcard_str(&mut dup_vsa_ver_postcard, "2.0");
  assert_eq!(decode_postcard::<SlsaVsaVerifier>(&dup_vsa_ver_postcard), Err(cordis_integrity::PostcardError::SerdeDeCustom));

  // 7. SlsaVerificationSummaryV1::dependency_levels duplicate keys in JSON & postcard.
  let dup_dep_levels_json = r#"{"verifier":{"id":"https://verifier/v1"},"verificationResult":"PASSED","dependencyLevels":{"L2":1,"L2":2}}"#;
  let err = serde_json::from_str::<SlsaVerificationSummaryV1>(dup_dep_levels_json).unwrap_err().to_string();
  assert!(err.contains("duplicate key"), "expected duplicate key error for dependencyLevels, got: {err}");

  let mut dup_vsa_postcard = Vec::new();
  push_postcard_str(&mut dup_vsa_postcard, "https://verifier/v1");
  dup_vsa_postcard.push(0u8); // verifier.version = {}
  dup_vsa_postcard.extend_from_slice(&[0u8, 0u8, 0u8, 0u8]); // time_verified, resource_uri, policy, input_attestations
  dup_vsa_postcard.push(0u8); // verification_result = Passed
  dup_vsa_postcard.push(0u8); // verified_levels = []
  dup_vsa_postcard.push(2u8); // dependency_levels len = 2
  push_postcard_str(&mut dup_vsa_postcard, "L2");
  dup_vsa_postcard.push(1u8);
  push_postcard_str(&mut dup_vsa_postcard, "L2");
  dup_vsa_postcard.push(2u8);
  dup_vsa_postcard.push(0u8); // slsa_version = None
  assert_eq!(decode_postcard::<SlsaVerificationSummaryV1>(&dup_vsa_postcard), Err(cordis_integrity::PostcardError::SerdeDeCustom));

  // 8. Duplicate struct fields in DSSE envelope JSON rejected.
  let dup_dsse_json = r#"{"payloadType":"a","payloadType":"b","payload":"","signatures":[]}"#;
  assert!(matches!(DsseEnvelope::from_json(dup_dsse_json), Err(IntegrityError::Serialization(ref m)) if m.contains("duplicate field")));
}

#[test]
fn attestation_enforces_depth_bounds_in_deserialization_and_try_from() {
  use cordis_integrity::{PostcardError, decode_postcard, encode_postcard};

  fn make_deep_json_arr(depth: usize) -> String {
    format!("{}1{}", "[".repeat(depth), "]".repeat(depth))
  }
  fn make_deep_json_obj(depth: usize) -> String {
    format!("{}1{}", r#"{"a":"#.repeat(depth), "}".repeat(depth))
  }
  fn make_deep_av_arr(depth: usize) -> AttestationValue {
    let mut v = AttestationValue::Uint(1);
    for _ in 0..depth {
      v = AttestationValue::Array(vec![v]);
    }
    v
  }
  fn make_deep_av_obj(depth: usize) -> AttestationValue {
    let mut v = AttestationValue::Uint(1);
    for _ in 0..depth {
      v = AttestationValue::Object(BTreeMap::from([("a".to_owned(), v)]));
    }
    v
  }

  // Exact MAX_ATTESTATION_VALUE_DEPTH succeeds in JSON, postcard, and both TryFrom directions.
  for (json_str, av) in
    [(make_deep_json_arr(MAX_ATTESTATION_VALUE_DEPTH), make_deep_av_arr(MAX_ATTESTATION_VALUE_DEPTH)), (make_deep_json_obj(MAX_ATTESTATION_VALUE_DEPTH), make_deep_av_obj(MAX_ATTESTATION_VALUE_DEPTH))]
  {
    let parsed: AttestationValue = serde_json::from_str(&json_str).unwrap();
    assert_eq!(parsed, av);
    let pc = encode_postcard(&av).unwrap();
    assert_eq!(decode_postcard::<AttestationValue>(&pc).unwrap(), av);
    let jv: serde_json::Value = serde_json::from_str(&json_str).unwrap();
    assert_eq!(AttestationValue::try_from(jv.clone()).unwrap(), av);
    assert_eq!(serde_json::Value::try_from(av).unwrap(), jv);
  }

  // MAX_ATTESTATION_VALUE_DEPTH + 1 fails closed in JSON, postcard, and both TryFrom directions.
  for (json_str, av) in [
    (make_deep_json_arr(MAX_ATTESTATION_VALUE_DEPTH + 1), make_deep_av_arr(MAX_ATTESTATION_VALUE_DEPTH + 1)),
    (make_deep_json_obj(MAX_ATTESTATION_VALUE_DEPTH + 1), make_deep_av_obj(MAX_ATTESTATION_VALUE_DEPTH + 1)),
  ] {
    let err = serde_json::from_str::<AttestationValue>(&json_str).unwrap_err().to_string();
    assert!(err.contains("depth"), "expected depth error for JSON, got: {err}");

    let pc = encode_postcard(&av).unwrap();
    assert_eq!(decode_postcard::<AttestationValue>(&pc), Err(PostcardError::SerdeDeCustom));

    let jv: serde_json::Value = serde_json::from_str(&json_str).unwrap();
    assert!(matches!(AttestationValue::try_from(jv), Err(IntegrityError::Serialization(ref m)) if m.contains("depth")));
    assert!(matches!(serde_json::Value::try_from(av), Err(IntegrityError::Serialization(ref m)) if m.contains("depth")));
  }

  // try_from_json_object matches validate_attestation_map depth semantics (depth 16 ok, depth 17 rejected).
  let ok_map_val: serde_json::Value = serde_json::from_str(&format!(r#"{{"nest":{}}}"#, make_deep_json_arr(MAX_ATTESTATION_VALUE_DEPTH))).unwrap();
  AttestationValue::try_from_json_object(ok_map_val).unwrap();
  let bad_map_val: serde_json::Value = serde_json::from_str(&format!(r#"{{"nest":{}}}"#, make_deep_json_arr(MAX_ATTESTATION_VALUE_DEPTH + 1))).unwrap();
  assert!(matches!(AttestationValue::try_from_json_object(bad_map_val), Err(IntegrityError::Serialization(ref m)) if m.contains("depth")));

  // Deep nesting inside SlsaBuildDefinition::externalParameters fails inline during JSON deserialization.
  let bad_slsa_json = format!(r#"{{"buildType":"https://x/v1","externalParameters":{{"nest":{}}}}}"#, make_deep_json_arr(MAX_ATTESTATION_VALUE_DEPTH + 1));
  let err = serde_json::from_str::<SlsaBuildDefinition>(&bad_slsa_json).unwrap_err().to_string();
  assert!(err.contains("depth"), "expected depth error for SlsaBuildDefinition, got: {err}");
}

#[test]
fn attestation_streaming_bounds_reject_oversized_inputs_without_unbounded_allocation() {
  use cordis_integrity::{
    MAX_DSSE_KEYID_BYTES, MAX_IN_TOTO_DESCRIPTOR_ANNOTATIONS, MAX_IN_TOTO_DIGESTS_PER_SUBJECT, MAX_SLSA_BUILDER_VERSIONS, MAX_SLSA_VSA_DEPENDENCY_LEVELS, MAX_SLSA_VSA_VERIFIED_LEVELS, PostcardError,
    SlsaVerificationSummaryV1, SlsaVsaVerifier, decode_postcard, write_varint_u64,
  };

  // 1. Streaming JSON bounds on DSSE envelope (too many signatures, oversized keyid, empty payloadType).
  let sigs_json: Vec<String> = (0..=MAX_DSSE_SIGNATURES).map(|_| r#"{"keyid":"aa","sig":""}"#.to_owned()).collect();
  let too_many_sigs_json = format!(r#"{{"payloadType":"application/octet-stream","payload":"","signatures":[{}]}}"#, sigs_json.join(","));
  assert!(matches!(DsseEnvelope::from_json(&too_many_sigs_json), Err(IntegrityError::Serialization(ref m)) if m.contains("DSSE signatures limit exceeded")));

  let long_keyid_json = format!(r#"{{"payloadType":"application/octet-stream","payload":"","signatures":[{{"keyid":"{}","sig":""}}]}}"#, "a".repeat(MAX_DSSE_KEYID_BYTES + 1));
  assert!(matches!(DsseEnvelope::from_json(&long_keyid_json), Err(IntegrityError::Serialization(ref m)) if m.contains("DSSE keyid bytes limit exceeded")));

  let empty_pt_json = r#"{"payloadType":"","payload":"","signatures":[]}"#;
  assert!(matches!(DsseEnvelope::from_json(empty_pt_json), Err(IntegrityError::Serialization(ref m)) if m.contains("DSSE payloadType cannot be empty")));

  // 2. Streaming JSON bounds on maps and sequences across attestation types.
  let over_digests: Vec<String> = (0..=MAX_IN_TOTO_DIGESTS_PER_SUBJECT).map(|i| format!(r#""alg{i}":"00""#)).collect();
  let over_digests_json = format!(r#"{{"digest":{{{}}}}}"#, over_digests.join(","));
  let err = serde_json::from_str::<ResourceDescriptor>(&over_digests_json).unwrap_err().to_string();
  assert!(err.contains("in-toto subject digests limit exceeded"), "unexpected error: {err}");

  let over_ann: Vec<String> = (0..=MAX_IN_TOTO_DESCRIPTOR_ANNOTATIONS).map(|i| format!(r#""k{i}":{i}"#)).collect();
  let over_ann_json = format!(r#"{{"annotations":{{{}}}}}"#, over_ann.join(","));
  let err = serde_json::from_str::<ResourceDescriptor>(&over_ann_json).unwrap_err().to_string();
  assert!(err.contains("in-toto descriptor annotations limit exceeded"), "unexpected error: {err}");

  let over_ext: Vec<String> = (0..=MAX_SLSA_PARAMETER_ENTRIES).map(|i| format!(r#""p{i}":{i}"#)).collect();
  let over_ext_json = format!(r#"{{"buildType":"https://x/v1","externalParameters":{{{}}}}}"#, over_ext.join(","));
  let err = serde_json::from_str::<SlsaBuildDefinition>(&over_ext_json).unwrap_err().to_string();
  assert!(err.contains("SLSA externalParameters entries limit exceeded"), "unexpected error: {err}");

  let huge_av_str = format!(r#""{}""#, "x".repeat(MAX_SLSA_PARAMETERS_BYTES + 1));
  let err = serde_json::from_str::<AttestationValue>(&huge_av_str).unwrap_err().to_string();
  assert!(err.contains("attestation value bytes limit exceeded"), "unexpected error: {err}");

  let over_builder_ver: Vec<String> = (0..=MAX_SLSA_BUILDER_VERSIONS).map(|i| format!(r#""c{i}":"1.0""#)).collect();
  let over_builder_ver_json = format!(r#"{{"id":"https://b/v1","version":{{{}}}}}"#, over_builder_ver.join(","));
  let err = serde_json::from_str::<SlsaBuilder>(&over_builder_ver_json).unwrap_err().to_string();
  assert!(err.contains("SLSA builder.version entries limit exceeded"), "unexpected error: {err}");

  let over_levels: Vec<String> = (0..=MAX_SLSA_VSA_VERIFIED_LEVELS).map(|i| format!(r#""L{i}""#)).collect();
  let over_levels_json = format!(r#"{{"verifier":{{"id":"https://v/v1"}},"verificationResult":"PASSED","verifiedLevels":[{}]}}"#, over_levels.join(","));
  let err = serde_json::from_str::<SlsaVerificationSummaryV1>(&over_levels_json).unwrap_err().to_string();
  assert!(err.contains("SLSA VSA verifiedLevels limit exceeded"), "unexpected error: {err}");

  let over_dep_levels: Vec<String> = (0..=MAX_SLSA_VSA_DEPENDENCY_LEVELS).map(|i| format!(r#""L{i}":{i}"#)).collect();
  let over_dep_levels_json = format!(r#"{{"verifier":{{"id":"https://v/v1"}},"verificationResult":"PASSED","dependencyLevels":{{{}}}}}"#, over_dep_levels.join(","));
  let err = serde_json::from_str::<SlsaVerificationSummaryV1>(&over_dep_levels_json).unwrap_err().to_string();
  assert!(err.contains("SLSA VSA dependencyLevels limit exceeded"), "unexpected error: {err}");

  // 3. Crafted postcard length-prefix OOM payloads (claiming 1_000_000 elements) fail via streaming
  // bound checks (`SerdeDeCustom`), NOT merely via premature EOF (`DeserializeUnexpectedEnd`).
  // Note: postcard's `MapAccess::size_hint` returns `Some(len)` (so truncated map headers trigger
  // `SerdeDeCustom` immediately), while `SeqAccess::size_hint` returns `None` (so sequence payloads
  // include `limit + 1` minimal elements to specifically exercise the streaming bound check).
  let huge_len = 1_000_000u64;

  // AttestationValue::Array claiming 1_000_000 elements, supplied with enough `Null` (0u8, 4+1 bytes each)
  // elements to exceed MAX_SLSA_PARAMETERS_BYTES before EOF.
  let mut pc_arr = vec![6u8];
  write_varint_u64(&mut pc_arr, huge_len);
  pc_arr.resize(pc_arr.len() + MAX_SLSA_PARAMETERS_BYTES / 5 + 2, 0u8);
  assert_eq!(decode_postcard::<AttestationValue>(&pc_arr), Err(PostcardError::SerdeDeCustom));

  // AttestationValue::Object claiming 1_000_000 entries (MapAccess::size_hint fails immediately).
  let mut pc_obj = vec![7u8];
  write_varint_u64(&mut pc_obj, huge_len);
  assert_eq!(decode_postcard::<AttestationValue>(&pc_obj), Err(PostcardError::SerdeDeCustom));

  // DsseEnvelope claiming 1_000_000 signatures, supplied with MAX_DSSE_SIGNATURES + 1 minimal signatures.
  let mut pc_dsse = vec![1u8, b'a', 0u8]; // payload_type="a", payload=""
  write_varint_u64(&mut pc_dsse, huge_len);
  for _ in 0..=MAX_DSSE_SIGNATURES {
    pc_dsse.extend_from_slice(&[0u8, 0u8]); // keyid="", sig=""
  }
  assert_eq!(decode_postcard::<DsseEnvelope>(&pc_dsse), Err(PostcardError::SerdeDeCustom));

  // SlsaVsaVerifier claiming 1_000_000 version entries (MapAccess::size_hint fails immediately).
  let mut pc_vsa_ver = vec![1u8, b'v']; // id="v"
  write_varint_u64(&mut pc_vsa_ver, huge_len);
  assert_eq!(decode_postcard::<SlsaVsaVerifier>(&pc_vsa_ver), Err(PostcardError::SerdeDeCustom));

  // InTotoStatement claiming 1_000_000 subjects, supplied with MAX_IN_TOTO_SUBJECTS + 1 empty ResourceDescriptors.
  let mut pc_stmt = vec![1u8, b't']; // statement_type="t"
  write_varint_u64(&mut pc_stmt, huge_len);
  for _ in 0..=MAX_IN_TOTO_SUBJECTS {
    pc_stmt.extend_from_slice(&[0u8; 7]);
  }
  assert_eq!(decode_postcard::<InTotoStatement<AttestationValue>>(&pc_stmt), Err(PostcardError::SerdeDeCustom));
}

#[test]
fn attestation_array_byte_budget_matches_validation_at_exact_boundary() {
  use cordis_integrity::{InTotoPredicate, MAX_IN_TOTO_DESCRIPTOR_ANNOTATIONS_BYTES, PostcardError, decode_postcard, encode_postcard};

  fn build_exact_map(target_bytes: usize, mut map: BTreeMap<String, AttestationValue>, pad_key: &str) -> BTreeMap<String, AttestationValue> {
    let base_len = serde_json::to_string(&map).unwrap().len();
    assert!(target_bytes >= base_len, "base map ({base_len} bytes) already exceeds target {target_bytes}");
    let pad = "x".repeat(target_bytes - base_len);
    match map.get_mut(pad_key).unwrap() {
      AttestationValue::Array(items) => match items.last_mut().unwrap() {
        AttestationValue::String(s) => s.push_str(&pad),
        other => panic!("expected trailing String in array for {pad_key}, got {other:?}"),
      },
      AttestationValue::String(s) => s.push_str(&pad),
      other => panic!("unexpected value for {pad_key}: {other:?}"),
    }
    assert_eq!(serde_json::to_string(&map).unwrap().len(), target_bytes);
    map
  }

  fn boundary_maps(target_bytes: usize) -> Vec<BTreeMap<String, AttestationValue>> {
    vec![
      // Single-element array.
      build_exact_map(target_bytes, BTreeMap::from([("a".to_owned(), AttestationValue::Array(vec![AttestationValue::String(String::new())]))]), "a"),
      // Multi-element array.
      build_exact_map(target_bytes, BTreeMap::from([("a".to_owned(), AttestationValue::Array(vec![AttestationValue::from("b"), AttestationValue::String(String::new())]))]), "a"),
      // Multiple and nested non-empty arrays in the same map.
      build_exact_map(
        target_bytes,
        BTreeMap::from([
          ("a".to_owned(), AttestationValue::Array(vec![AttestationValue::Uint(1)])),
          ("b".to_owned(), AttestationValue::Array(vec![AttestationValue::Array(vec![AttestationValue::Uint(2)]), AttestationValue::Array(vec![AttestationValue::Uint(3)])])),
          ("c".to_owned(), AttestationValue::Array(vec![AttestationValue::String(String::new())])),
        ]),
        "c",
      ),
      // Empty array alongside a padded string.
      build_exact_map(target_bytes, BTreeMap::from([("a".to_owned(), AttestationValue::Array(Vec::new())), ("b".to_owned(), AttestationValue::String(String::new()))]), "b"),
    ]
  }

  // 1. SLSA externalParameters and internalParameters at exact MAX_SLSA_PARAMETERS_BYTES.
  let base_prov = sample_slsa_statement(b"slsa-array-budget-boundary").predicate;
  for map in boundary_maps(MAX_SLSA_PARAMETERS_BYTES) {
    let mut ext_prov = base_prov.clone();
    ext_prov.build_definition.external_parameters = map.clone();
    ext_prov.build_definition.internal_parameters = None;
    ext_prov.validate().unwrap();
    let json = serde_json::to_string(&ext_prov).unwrap();
    assert_eq!(serde_json::from_str::<SlsaProvenanceV1>(&json).unwrap(), ext_prov);
    let pc = encode_postcard(&ext_prov).unwrap();
    assert_eq!(decode_postcard::<SlsaProvenanceV1>(&pc).unwrap(), ext_prov);

    let mut int_prov = base_prov.clone();
    int_prov.build_definition.external_parameters = BTreeMap::new();
    int_prov.build_definition.internal_parameters = Some(map);
    int_prov.validate().unwrap();
    let json = serde_json::to_string(&int_prov).unwrap();
    assert_eq!(serde_json::from_str::<SlsaProvenanceV1>(&json).unwrap(), int_prov);
    let pc = encode_postcard(&int_prov).unwrap();
    assert_eq!(decode_postcard::<SlsaProvenanceV1>(&pc).unwrap(), int_prov);
  }

  // SLSA parameters 1 byte over MAX_SLSA_PARAMETERS_BYTES must still be rejected.
  for over_map in boundary_maps(MAX_SLSA_PARAMETERS_BYTES + 1) {
    let mut ext_prov = base_prov.clone();
    ext_prov.build_definition.external_parameters = over_map.clone();
    ext_prov.build_definition.internal_parameters = None;
    assert!(matches!(ext_prov.validate(), Err(IntegrityError::LimitExceeded { kind: "SLSA externalParameters bytes", .. })));
    let json = serde_json::to_string(&ext_prov).unwrap();
    let err = serde_json::from_str::<SlsaProvenanceV1>(&json).unwrap_err().to_string();
    assert!(err.contains("SLSA externalParameters bytes limit exceeded"), "unexpected error: {err}");
    let pc = encode_postcard(&ext_prov).unwrap();
    assert_eq!(decode_postcard::<SlsaProvenanceV1>(&pc), Err(PostcardError::SerdeDeCustom));

    let mut int_prov = base_prov.clone();
    int_prov.build_definition.external_parameters = BTreeMap::new();
    int_prov.build_definition.internal_parameters = Some(over_map);
    assert!(matches!(int_prov.validate(), Err(IntegrityError::LimitExceeded { kind: "SLSA internalParameters bytes", .. })));
    let json = serde_json::to_string(&int_prov).unwrap();
    let err = serde_json::from_str::<SlsaProvenanceV1>(&json).unwrap_err().to_string();
    assert!(err.contains("SLSA internalParameters bytes limit exceeded"), "unexpected error: {err}");
    let pc = encode_postcard(&int_prov).unwrap();
    assert_eq!(decode_postcard::<SlsaProvenanceV1>(&pc), Err(PostcardError::SerdeDeCustom));
  }

  // 2. in-toto ResourceDescriptor::annotations at exact MAX_IN_TOTO_DESCRIPTOR_ANNOTATIONS_BYTES.
  for map in boundary_maps(MAX_IN_TOTO_DESCRIPTOR_ANNOTATIONS_BYTES) {
    let rd = ResourceDescriptor { uri: Some("https://example.com/artifact".to_owned()), annotations: Some(map), ..ResourceDescriptor::default() };
    rd.validate_descriptor().unwrap();
    let json = serde_json::to_string(&rd).unwrap();
    assert_eq!(serde_json::from_str::<ResourceDescriptor>(&json).unwrap(), rd);
    let pc = encode_postcard(&rd).unwrap();
    assert_eq!(decode_postcard::<ResourceDescriptor>(&pc).unwrap(), rd);
  }

  // in-toto annotations 1 byte over MAX_IN_TOTO_DESCRIPTOR_ANNOTATIONS_BYTES must still be rejected.
  for over_map in boundary_maps(MAX_IN_TOTO_DESCRIPTOR_ANNOTATIONS_BYTES + 1) {
    let rd = ResourceDescriptor { uri: Some("https://example.com/artifact".to_owned()), annotations: Some(over_map), ..ResourceDescriptor::default() };
    assert!(matches!(rd.validate_descriptor(), Err(IntegrityError::LimitExceeded { kind: "in-toto descriptor annotations bytes", .. })));
    let json = serde_json::to_string(&rd).unwrap();
    let err = serde_json::from_str::<ResourceDescriptor>(&json).unwrap_err().to_string();
    assert!(err.contains("in-toto descriptor annotations bytes limit exceeded"), "unexpected error: {err}");
    let pc = encode_postcard(&rd).unwrap();
    assert_eq!(decode_postcard::<ResourceDescriptor>(&pc), Err(PostcardError::SerdeDeCustom));
  }

  // 3. Standalone AttestationValue::Array at exact MAX_SLSA_PARAMETERS_BYTES and +1 byte over.
  // JSON `["x..."]` has 4 bytes of framing (`[`, `"`, `"`, `]`).
  let exact_arr = AttestationValue::Array(vec![AttestationValue::String("x".repeat(MAX_SLSA_PARAMETERS_BYTES - 4))]);
  let exact_arr_json = serde_json::to_string(&exact_arr).unwrap();
  assert_eq!(exact_arr_json.len(), MAX_SLSA_PARAMETERS_BYTES);
  assert_eq!(serde_json::from_str::<AttestationValue>(&exact_arr_json).unwrap(), exact_arr);
  assert_eq!(decode_postcard::<AttestationValue>(&encode_postcard(&exact_arr).unwrap()).unwrap(), exact_arr);

  let over_arr = AttestationValue::Array(vec![AttestationValue::String("x".repeat(MAX_SLSA_PARAMETERS_BYTES - 3))]);
  let over_arr_json = serde_json::to_string(&over_arr).unwrap();
  assert_eq!(over_arr_json.len(), MAX_SLSA_PARAMETERS_BYTES + 1);
  let err = serde_json::from_str::<AttestationValue>(&over_arr_json).unwrap_err().to_string();
  assert!(err.contains("attestation value bytes limit exceeded"), "unexpected error: {err}");
  assert_eq!(decode_postcard::<AttestationValue>(&encode_postcard(&over_arr).unwrap()), Err(PostcardError::SerdeDeCustom));
}

#[cfg(feature = "ledger")]
#[test]
fn ledger_entry_hash_and_checkpoint_witness_timestamps_verify_and_detect_tampering() {
  use cordis_integrity::{IntegrityLedger, LedgerEntry, VerifyPolicy};

  let log_signer = kp(91);
  let witness_a = kp(92);
  let witness_b = kp(93);
  let mut ledger = IntegrityLedger::new();
  let entry = ledger.append("ev.test", blake3_hash(b"payload")).unwrap().clone();

  assert_eq!(LedgerEntry::compute_entry_hash(entry.seq, &entry.prev_hash, &entry.payload_hash, &entry.kind), entry.entry_hash);
  entry.verify_hash().unwrap();

  let mut tampered = entry.clone();
  tampered.kind = "ev.other".to_owned();
  let expected = LedgerEntry::compute_entry_hash(tampered.seq, &tampered.prev_hash, &tampered.payload_hash, &tampered.kind);
  assert_eq!(tampered.verify_hash(), Err(IntegrityError::EntryHashMismatch { index: 0, expected, actual: tampered.entry_hash }));

  let mut witness_store = TrustStore::new();
  witness_store.insert_with_roles(witness_a.public_key().clone(), KeyRoles::WITNESS).unwrap();
  witness_store.insert_with_roles(witness_b.public_key().clone(), KeyRoles::WITNESS).unwrap();

  let mut cp = ledger.sign_checkpoint_deterministic(log_signer.secret_key()).unwrap();
  cp.cosign(witness_a.secret_key(), "witness-a", 1_700_001_000).unwrap();
  cp.cosign(witness_b.secret_key(), "witness-b", 1_700_001_500).unwrap();

  let policy = VerifyPolicy::with_public_key(log_signer.public_key()).with_witness_store(&witness_store).with_min_witnesses(2).at(1_700_002_000);
  assert_eq!(cp.verify_with_witness_timestamps(&policy).unwrap(), vec![1_700_001_000, 1_700_001_500]);
}

#[cfg(feature = "ledger")]
#[test]
fn verify_attestations_with_log_inclusion_accepts_expired_key_and_rejects_revoked_or_tampered() {
  use cordis_integrity::{
    AttestationLogInclusion, IntegrityLedger, SLSA_VSA_V1_PREDICATE_TYPE, SlsaProvenancePolicy, SlsaVerificationResult, SlsaVerificationSummaryV1, SlsaVsaPolicy, SlsaVsaVerifier, VerifyPolicy,
    anchor_verified_dsse_envelope, anchor_verified_slsa_provenance, anchor_verified_slsa_vsa, verify_dsse_envelope_with_log_inclusion, verify_slsa_provenance_v1_with_log_inclusion,
    verify_slsa_vsa_v1_with_log_inclusion,
  };

  let short_lived_signer = kp(94);
  let log_signer = kp(95);
  let witness_1 = kp(96);
  let witness_2 = kp(97);
  let witness_3 = kp(98);

  // Short-lived attestation signing key valid only during [1_700_000_000, 1_700_003_600].
  let sign_time = 1_700_001_000u64;
  let far_future = 1_700_100_000u64;

  let mut store = TrustStore::new();
  store.insert_with_window_and_roles(short_lived_signer.public_key().clone(), Some(1_700_000_000), Some(1_700_003_600), KeyRoles::WASM_PLUGIN).unwrap();

  let mut witness_store = TrustStore::new();
  for w in [&witness_1, &witness_2, &witness_3] {
    witness_store.insert_with_roles(w.public_key().clone(), KeyRoles::WITNESS).unwrap();
  }

  let artifact = b"cordis-offline-log-inclusion-artifact";
  let raw_env = DsseEnvelope::sign_deterministic(short_lived_signer.secret_key(), "application/vnd.cordis.test", b"hello-log").unwrap();
  let mut prov_stmt = sample_slsa_statement(artifact);
  let meta = prov_stmt.predicate.run_details.metadata.as_mut().unwrap();
  meta.started_on = Some("2023-11-14T22:19:00Z".to_owned());
  meta.finished_on = Some("2023-11-14T22:20:00Z".to_owned());
  let prov_env = DsseEnvelope::sign_statement_deterministic(short_lived_signer.secret_key(), &prov_stmt).unwrap();
  let prov_policy = SlsaProvenancePolicy::new()
    .allow_builder("https://cordis.dev/builders/ci/v1")
    .allow_build_type("https://cordis.dev/build/wasm-plugin/v1")
    .require_source_uri("git+https://github.com/mustafa-phd/cordis@refs/heads/main");

  // 2023-11-14T22:20:00Z = 1_700_000_400 (within 3600s of both sign_time=1_700_001_000 and median=1_700_001_200).
  let vsa_stmt = InTotoStatement::new(
    vec![ResourceDescriptor::with_blake3("cordis-plugin.wasm", blake3_hash(artifact))],
    SLSA_VSA_V1_PREDICATE_TYPE,
    SlsaVerificationSummaryV1 {
      verifier: SlsaVsaVerifier { id: "https://cordis.dev/verifiers/ci/v1".to_owned(), version: BTreeMap::new() },
      time_verified: Some("2023-11-14T22:20:00Z".to_owned()),
      resource_uri: Some("https://cordis.dev/releases/cordis-plugin.wasm".to_owned()),
      policy: None,
      input_attestations: Vec::new(),
      verification_result: SlsaVerificationResult::Passed,
      verified_levels: vec!["SLSA_BUILD_LEVEL_3".to_owned()],
      dependency_levels: BTreeMap::new(),
      slsa_version: Some("1.0".to_owned()),
    },
  );
  let vsa_env = DsseEnvelope::sign_statement_deterministic(short_lived_signer.secret_key(), &vsa_stmt).unwrap();
  let vsa_policy = SlsaVsaPolicy::new()
    .allow_verifier("https://cordis.dev/verifiers/ci/v1")
    .require_verified_level("SLSA_BUILD_LEVEL_3")
    .require_resource_uri("https://cordis.dev/releases/cordis-plugin.wasm")
    .with_max_age_secs(3600)
    .require_slsa_version("1.0");

  let mut ledger = IntegrityLedger::new();
  let (_, raw_entry) = anchor_verified_dsse_envelope(&mut ledger, &raw_env, &store, KeyRoles::WASM_PLUGIN, sign_time).unwrap();
  let raw_entry = raw_entry.clone();
  let (_, _, prov_entry) = anchor_verified_slsa_provenance(&mut ledger, &prov_env, &store, KeyRoles::WASM_PLUGIN, sign_time, Some("cordis-plugin.wasm"), artifact, &prov_policy).unwrap();
  let prov_entry = prov_entry.clone();
  let (_, _, vsa_entry) = anchor_verified_slsa_vsa(&mut ledger, &vsa_env, &store, KeyRoles::WASM_PLUGIN, sign_time, Some("cordis-plugin.wasm"), artifact, &vsa_policy).unwrap();
  let vsa_entry = vsa_entry.clone();

  let raw_proof = ledger.merkle_inclusion_proof(raw_entry.seq).unwrap();
  let prov_proof = ledger.merkle_inclusion_proof(prov_entry.seq).unwrap();
  let vsa_proof = ledger.merkle_inclusion_proof(vsa_entry.seq).unwrap();

  let mut cp = ledger.sign_checkpoint_deterministic(log_signer.secret_key()).unwrap();
  // Unsorted witness timestamps whose median is 1_700_001_200 (inside the short-lived key's window).
  cp.cosign(witness_1.secret_key(), "witness-1", 1_700_001_800).unwrap();
  cp.cosign(witness_2.secret_key(), "witness-2", 1_700_001_000).unwrap();
  cp.cosign(witness_3.secret_key(), "witness-3", 1_700_001_200).unwrap();

  // Direct verification in the far future fails because the short-lived signing key has expired.
  assert_eq!(
    raw_env.verify_with_trust_store_for_role_at(&store, KeyRoles::WASM_PLUGIN, far_future),
    Err(IntegrityError::Expired { key_id: short_lived_signer.public_key().key_id(), expires_at: 1_700_003_600, now: far_future })
  );

  // Offline log-inclusion verification succeeds at far_future using the median witness timestamp!
  let cp_policy = VerifyPolicy::with_public_key(log_signer.public_key()).with_witness_store(&witness_store).with_min_witnesses(3).at(far_future);

  let raw_inc = AttestationLogInclusion { entry: &raw_entry, inclusion_proof: &raw_proof, checkpoint: &cp, checkpoint_policy: &cp_policy };
  let (kid, payload, ts) = verify_dsse_envelope_with_log_inclusion(&raw_env, &store, KeyRoles::WASM_PLUGIN, &raw_inc).unwrap();
  assert_eq!(kid, short_lived_signer.public_key().key_id());
  assert_eq!(payload, b"hello-log");
  assert_eq!(ts, 1_700_001_200);

  let prov_inc = AttestationLogInclusion { entry: &prov_entry, inclusion_proof: &prov_proof, checkpoint: &cp, checkpoint_policy: &cp_policy };
  let (kid, stmt, ts) = verify_slsa_provenance_v1_with_log_inclusion(&prov_env, &store, KeyRoles::WASM_PLUGIN, Some("cordis-plugin.wasm"), artifact, &prov_policy, &prov_inc).unwrap();
  assert_eq!(kid, short_lived_signer.public_key().key_id());
  assert_eq!(stmt, prov_stmt);
  assert_eq!(ts, 1_700_001_200);

  let vsa_inc = AttestationLogInclusion { entry: &vsa_entry, inclusion_proof: &vsa_proof, checkpoint: &cp, checkpoint_policy: &cp_policy };
  let (kid, stmt, ts) = verify_slsa_vsa_v1_with_log_inclusion(&vsa_env, &store, KeyRoles::WASM_PLUGIN, Some("cordis-plugin.wasm"), artifact, &vsa_policy, &vsa_inc).unwrap();
  assert_eq!(kid, short_lived_signer.public_key().key_id());
  assert_eq!(stmt, vsa_stmt);
  assert_eq!(ts, 1_700_001_200);

  // Even witness count uses exact integer midpoint without overflow.
  let mut cp_even = ledger.sign_checkpoint_deterministic(log_signer.secret_key()).unwrap();
  cp_even.cosign(witness_1.secret_key(), "witness-1", 1_700_001_000).unwrap();
  cp_even.cosign(witness_2.secret_key(), "witness-2", 1_700_001_400).unwrap();
  let cp_even_policy = VerifyPolicy::with_public_key(log_signer.public_key()).with_witness_store(&witness_store).with_min_witnesses(2).at(far_future);
  let even_inc = AttestationLogInclusion { entry: &raw_entry, inclusion_proof: &raw_proof, checkpoint: &cp_even, checkpoint_policy: &cp_even_policy };
  let (_, _, even_ts) = verify_dsse_envelope_with_log_inclusion(&raw_env, &store, KeyRoles::WASM_PLUGIN, &even_inc).unwrap();
  assert_eq!(even_ts, 1_700_001_200);

  // Fail closed when min_witnesses == 0 (no authenticated witness timestamp).
  let no_witness_policy = VerifyPolicy::with_public_key(log_signer.public_key()).at(far_future);
  let no_witness_inc = AttestationLogInclusion { entry: &raw_entry, inclusion_proof: &raw_proof, checkpoint: &cp, checkpoint_policy: &no_witness_policy };
  assert!(matches!(
    verify_dsse_envelope_with_log_inclusion(&raw_env, &store, KeyRoles::WASM_PLUGIN, &no_witness_inc),
    Err(IntegrityError::PolicyViolation(ref m)) if m.contains("min_witnesses >= 1")
  ));

  // Fail closed on wrong entry kind.
  let mut bad_kind_entry = raw_entry.clone();
  bad_kind_entry.kind = "not.dsse".to_owned();
  let bad_kind_inc = AttestationLogInclusion { entry: &bad_kind_entry, inclusion_proof: &raw_proof, checkpoint: &cp, checkpoint_policy: &cp_policy };
  assert_eq!(verify_dsse_envelope_with_log_inclusion(&raw_env, &store, KeyRoles::WASM_PLUGIN, &bad_kind_inc), Err(IntegrityError::VerificationFailed));

  // Fail closed on tampered entry hash.
  let mut bad_hash_entry = raw_entry.clone();
  bad_hash_entry.payload_hash = blake3_hash(b"wrong-payload");
  let expected_hash = cordis_integrity::LedgerEntry::compute_entry_hash(bad_hash_entry.seq, &bad_hash_entry.prev_hash, &bad_hash_entry.payload_hash, &bad_hash_entry.kind);
  let bad_hash_inc = AttestationLogInclusion { entry: &bad_hash_entry, inclusion_proof: &raw_proof, checkpoint: &cp, checkpoint_policy: &cp_policy };
  assert_eq!(
    verify_dsse_envelope_with_log_inclusion(&raw_env, &store, KeyRoles::WASM_PLUGIN, &bad_hash_inc),
    Err(IntegrityError::EntryHashMismatch { index: 0, expected: expected_hash, actual: bad_hash_entry.entry_hash })
  );

  // Fail closed when entry & proof are valid for a DIFFERENT envelope (payload digest mismatch).
  assert_eq!(verify_dsse_envelope_with_log_inclusion(&prov_env, &store, KeyRoles::WASM_PLUGIN, &raw_inc), Err(IntegrityError::VerificationFailed));

  // Fail closed when witness timestamp is outside the signing key's validity window.
  let mut cp_late = ledger.sign_checkpoint_deterministic(log_signer.secret_key()).unwrap();
  cp_late.cosign(witness_1.secret_key(), "witness-1", 1_700_050_000).unwrap();
  let cp_late_policy = VerifyPolicy::with_public_key(log_signer.public_key()).with_witness_store(&witness_store).with_min_witnesses(1).at(far_future);
  let late_inc = AttestationLogInclusion { entry: &raw_entry, inclusion_proof: &raw_proof, checkpoint: &cp_late, checkpoint_policy: &cp_late_policy };
  assert_eq!(
    verify_dsse_envelope_with_log_inclusion(&raw_env, &store, KeyRoles::WASM_PLUGIN, &late_inc),
    Err(IntegrityError::Expired { key_id: short_lived_signer.public_key().key_id(), expires_at: 1_700_003_600, now: 1_700_050_000 })
  );

  // Fail closed when the signing key is revoked, even with valid historical log inclusion.
  store.revoke(short_lived_signer.public_key().key_id());
  assert_eq!(verify_dsse_envelope_with_log_inclusion(&raw_env, &store, KeyRoles::WASM_PLUGIN, &raw_inc), Err(IntegrityError::RevokedKey(short_lived_signer.public_key().key_id())));
  assert_eq!(
    verify_slsa_provenance_v1_with_log_inclusion(&prov_env, &store, KeyRoles::WASM_PLUGIN, Some("cordis-plugin.wasm"), artifact, &prov_policy, &prov_inc),
    Err(IntegrityError::RevokedKey(short_lived_signer.public_key().key_id()))
  );
  assert_eq!(
    verify_slsa_vsa_v1_with_log_inclusion(&vsa_env, &store, KeyRoles::WASM_PLUGIN, Some("cordis-plugin.wasm"), artifact, &vsa_policy, &vsa_inc),
    Err(IntegrityError::RevokedKey(short_lived_signer.public_key().key_id()))
  );
}

#[test]
fn slsa_provenance_v1_rejects_inverted_build_windows_and_allows_equal() {
  use cordis_integrity::InTotoPredicate;

  let base = sample_slsa_statement(b"build-window-ordering").predicate;

  // Equal and forward timestamps (whole-second, sub-second, trailing-zero equivalence, cross-timezone, pre-1970, and >9 fractional digits) pass.
  for (started, finished) in [
    ("2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
    ("2026-01-01T12:00:00+02:00", "2026-01-01T10:00:00Z"),
    ("2026-01-01T12:00:00+02:00", "2026-01-01T05:00:01-05:00"),
    ("2026-01-01T00:00:00.1Z", "2026-01-01T00:00:00.100Z"),
    ("2026-01-01T00:00:00.000Z", "2026-01-01T00:00:00Z"),
    ("2026-01-01T00:00:00Z", "2026-01-01T00:00:00.000Z"),
    ("2026-01-01T00:00:00.100Z", "2026-01-01T00:00:00.900Z"),
    ("2026-01-01T12:00:00.250+02:00", "2026-01-01T10:00:00.25Z"),
    ("2026-01-01T12:00:00.250+02:00", "2026-01-01T10:00:00.251Z"),
    ("1969-12-31T23:59:59.100Z", "1969-12-31T23:59:59.900Z"),
    ("2026-01-01T00:00:00.123456789001Z", "2026-01-01T00:00:00.123456789002Z"),
    ("2026-01-01T00:00:00.123456789001Z", "2026-01-01T00:00:00.12345678900100Z"),
    ("2016-12-31T23:59:59.5Z", "2016-12-31T23:59:60Z"),
    ("2016-12-31T23:59:60Z", "2016-12-31T23:59:60Z"),
    ("2016-12-31T23:59:60.000Z", "2016-12-31T23:59:60Z"),
    ("2016-12-31T23:59:60Z", "2016-12-31T23:59:60.5Z"),
    ("2016-12-31T23:59:60.5Z", "2017-01-01T00:00:00Z"),
    ("2016-12-31T23:59:60Z", "2017-01-01T05:29:60+05:30"),
    ("2016-12-31T18:59:59.5-05:00", "2017-01-01T05:29:60+05:30"),
    ("2016-12-31T18:59:60-05:00", "2017-01-01T05:29:60.250+05:30"),
  ] {
    let mut s = base.clone();
    let meta = s.run_details.metadata.as_mut().unwrap();
    meta.started_on = Some(started.to_owned());
    meta.finished_on = Some(finished.to_owned());
    s.validate().unwrap_or_else(|e| panic!("expected valid build window ({started}..={finished}), got {e:?}"));
  }

  // Single-sided timestamps (only startedOn or only finishedOn) pass.
  let mut started_only = base.clone();
  started_only.run_details.metadata.as_mut().unwrap().finished_on = None;
  started_only.validate().unwrap();

  let mut finished_only = base.clone();
  finished_only.run_details.metadata.as_mut().unwrap().started_on = None;
  finished_only.validate().unwrap();

  // Inverted build windows (whole-second, same-second sub-second, cross-timezone fractional, pre-1970, and >9 fractional digits) fail with Serialization error.
  for (started, finished) in [
    ("2026-01-01T00:01:00Z", "2026-01-01T00:00:59Z"),
    ("2026-01-01T12:00:00+02:00", "2026-01-01T09:59:59Z"),
    ("2026-01-01T05:00:00-05:00", "2026-01-01T11:59:59+02:00"),
    ("2026-01-01T00:00:00.900Z", "2026-01-01T00:00:00.100Z"),
    ("2026-01-01T00:00:00.001Z", "2026-01-01T00:00:00Z"),
    ("2026-01-01T12:00:00.500+02:00", "2026-01-01T10:00:00.499Z"),
    ("1969-12-31T23:59:59.900Z", "1969-12-31T23:59:59.100Z"),
    ("2026-01-01T00:00:00.123456789002Z", "2026-01-01T00:00:00.123456789001Z"),
    ("2016-12-31T23:59:60Z", "2016-12-31T23:59:59.5Z"),
    ("2016-12-31T23:59:60.5Z", "2016-12-31T23:59:60Z"),
    ("2017-01-01T00:00:00Z", "2016-12-31T23:59:60.5Z"),
    ("2017-01-01T05:29:60+05:30", "2016-12-31T18:59:59.999-05:00"),
    ("2017-01-01T05:29:60.250+05:30", "2016-12-31T18:59:60-05:00"),
  ] {
    let mut s = base.clone();
    let meta = s.run_details.metadata.as_mut().unwrap();
    meta.started_on = Some(started.to_owned());
    meta.finished_on = Some(finished.to_owned());
    let err = s.validate().expect_err(&format!("expected Serialization error for inverted build window ({started}..{finished})"));
    assert!(matches!(err, IntegrityError::Serialization(ref msg) if msg.contains(started) && msg.contains(finished)), "unexpected error for ({started}..{finished}): {err:?}");
  }
}

#[test]
fn slsa_provenance_policy_enforces_finished_on_freshness_and_byproducts() {
  use cordis_integrity::{SlsaProvenancePolicy, verify_slsa_provenance_v1_at};

  let signer = kp(120);
  let artifact = b"slsa-freshness-byproducts-artifact";
  let byproduct_uri = "https://cordis.dev/builds/inv-0001/build.log";
  let byproduct_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
  let byproduct_blake3 = blake3_hash(b"hermetic-build-log-bytes").to_hex();

  // sample_slsa_statement sets finished_on = "2026-01-01T00:01:00Z" = 1_767_225_660 Unix seconds.
  let finished_ts: u64 = 1_767_225_660;
  let now_secs: u64 = finished_ts + 300;

  let mut stmt = sample_slsa_statement(artifact);
  stmt.predicate.run_details.byproducts = vec![ResourceDescriptor {
    name: Some("build.log".to_owned()),
    uri: Some(byproduct_uri.to_owned()),
    digest: BTreeMap::from([("sha256".to_owned(), byproduct_sha256.to_owned()), ("blake3".to_owned(), byproduct_blake3.clone())]),
    media_type: Some("text/plain".to_owned()),
    ..ResourceDescriptor::default()
  }];
  let env = DsseEnvelope::sign_statement_deterministic(signer.secret_key(), &stmt).unwrap();

  let mut store = TrustStore::new();
  store.insert_with_roles(signer.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();

  let policy = SlsaProvenancePolicy::new()
    .allow_builder("https://cordis.dev/builders/ci/v1")
    .allow_build_type("https://cordis.dev/build/wasm-plugin/v1")
    .require_min_finished_on(finished_ts - 60)
    .with_max_age_secs(600)
    .require_byproduct_digest(byproduct_uri, "sha256", byproduct_sha256)
    .require_byproduct_digest(byproduct_uri, "blake3", &byproduct_blake3);

  // Direct verify_at and DSSE verify_slsa_provenance_v1_at pass within freshness window & exact boundaries.
  policy.verify_at(&stmt.predicate, finished_ts).unwrap();
  policy.verify_at(&stmt.predicate, now_secs).unwrap();
  policy.verify_at(&stmt.predicate, finished_ts + 600).unwrap();
  verify_slsa_provenance_v1_at(&env, &store, KeyRoles::WASM_PLUGIN, now_secs, Some("cordis-plugin.wasm"), artifact, &policy).unwrap();

  // Timezone-offset finishedOn converts identically to UTC for freshness checks.
  let mut tz_prov = stmt.predicate.clone();
  tz_prov.run_details.metadata.as_mut().unwrap().finished_on = Some("2026-01-01T02:01:00+02:00".to_owned());
  policy.verify_at(&tz_prov, now_secs).unwrap();

  // Stale finishedOn (exceeds max_age_secs) fails closed; bounded clock skew is tolerated while excessive future-dated finishedOn fails closed.
  assert!(matches!(policy.verify_at(&stmt.predicate, finished_ts + 601), Err(IntegrityError::PolicyViolation(_))));
  policy.verify_at(&stmt.predicate, finished_ts - 1).unwrap();
  policy.verify_at(&stmt.predicate, finished_ts - cordis_integrity::DEFAULT_SLSA_MAX_FUTURE_SKEW_SECS).unwrap();
  assert!(matches!(policy.verify_at(&stmt.predicate, finished_ts - cordis_integrity::DEFAULT_SLSA_MAX_FUTURE_SKEW_SECS - 1), Err(IntegrityError::PolicyViolation(_))));
  assert!(matches!(verify_slsa_provenance_v1_at(&env, &store, KeyRoles::WASM_PLUGIN, finished_ts + 601, None, artifact, &policy), Err(IntegrityError::PolicyViolation(_))));
  verify_slsa_provenance_v1_at(&env, &store, KeyRoles::WASM_PLUGIN, finished_ts - 1, None, artifact, &policy).unwrap();
  assert!(matches!(
    verify_slsa_provenance_v1_at(&env, &store, KeyRoles::WASM_PLUGIN, finished_ts - cordis_integrity::DEFAULT_SLSA_MAX_FUTURE_SKEW_SECS - 1, None, artifact, &policy),
    Err(IntegrityError::PolicyViolation(_))
  ));

  // min_finished_on_unix_secs rejects older finishedOn in both verify and verify_at, and bounds future timestamps when verify_at provides now_unix_secs.
  let min_policy = SlsaProvenancePolicy::new().allow_any_builder().allow_any_build_type().require_min_finished_on(finished_ts + 1);
  assert!(matches!(min_policy.verify(&stmt.predicate), Err(IntegrityError::PolicyViolation(_))));
  assert!(matches!(min_policy.verify_at(&stmt.predicate, now_secs), Err(IntegrityError::PolicyViolation(_))));
  let min_only_policy = SlsaProvenancePolicy::new().allow_any_builder().allow_any_build_type().require_min_finished_on(finished_ts - 60);
  min_only_policy.verify_at(&stmt.predicate, finished_ts - 1).unwrap();
  min_only_policy.verify_at(&stmt.predicate, finished_ts - cordis_integrity::DEFAULT_SLSA_MAX_FUTURE_SKEW_SECS).unwrap();
  assert!(matches!(min_only_policy.verify_at(&stmt.predicate, finished_ts - cordis_integrity::DEFAULT_SLSA_MAX_FUTURE_SKEW_SECS - 1), Err(IntegrityError::PolicyViolation(_))));
  assert!(matches!(
    cordis_integrity::verify_unix_timestamp_freshness(
      Some(finished_ts),
      Some(finished_ts - 60),
      None,
      Some(finished_ts - cordis_integrity::DEFAULT_SLSA_MAX_FUTURE_SKEW_SECS - 1),
      "SLSA",
      "metadata.finishedOn",
    ),
    Err(IntegrityError::PolicyViolation(_))
  ));

  // Policy with max_age_secs fails closed when verify() is called without an explicit timestamp.
  assert!(matches!(policy.verify(&stmt.predicate), Err(IntegrityError::PolicyViolation(_))));

  // Missing metadata or missing finishedOn fails closed when freshness bounds are configured.
  let mut no_meta = stmt.predicate.clone();
  no_meta.run_details.metadata = None;
  assert!(matches!(policy.verify_at(&no_meta, now_secs), Err(IntegrityError::PolicyViolation(_))));
  assert!(matches!(min_policy.verify(&no_meta), Err(IntegrityError::PolicyViolation(_))));

  let mut no_finished = stmt.predicate.clone();
  no_finished.run_details.metadata.as_mut().unwrap().finished_on = None;
  assert!(matches!(policy.verify_at(&no_finished, now_secs), Err(IntegrityError::PolicyViolation(_))));
  assert!(matches!(min_policy.verify(&no_finished), Err(IntegrityError::PolicyViolation(_))));

  // Byproduct pinning: missing URI, digest mismatch, and invalid policy hex fail closed.
  let missing_bp_policy = SlsaProvenancePolicy::new().allow_any_builder().allow_any_build_type().require_byproduct_digest("https://cordis.dev/builds/missing.log", "sha256", byproduct_sha256);
  assert!(matches!(missing_bp_policy.verify(&stmt.predicate), Err(IntegrityError::PolicyViolation(_))));

  let wrong_bp_policy = SlsaProvenancePolicy::new().allow_any_builder().allow_any_build_type().require_byproduct_digest(byproduct_uri, "sha256", "f".repeat(64));
  assert!(matches!(wrong_bp_policy.verify(&stmt.predicate), Err(IntegrityError::PolicyViolation(_))));

  for bad_hex in ["", &"A".repeat(64), "zzzz", "abc"] {
    let bad_policy = SlsaProvenancePolicy::new().allow_any_builder().allow_any_build_type().require_byproduct_digest(byproduct_uri, "sha256", bad_hex);
    assert!(matches!(bad_policy.verify(&stmt.predicate), Err(IntegrityError::PolicyViolation(_))), "expected PolicyViolation for byproduct hex {bad_hex:?}");
  }

  // Split-entry bypass prevention & duplicate-URI .all() semantics for byproducts.
  let bp_only_policy = SlsaProvenancePolicy::new()
    .allow_any_builder()
    .allow_any_build_type()
    .require_byproduct_digest(byproduct_uri, "sha256", byproduct_sha256)
    .require_byproduct_digest(byproduct_uri, "blake3", &byproduct_blake3);

  let mut split_prov = stmt.predicate.clone();
  split_prov.run_details.byproducts = vec![
    ResourceDescriptor { uri: Some(byproduct_uri.to_owned()), digest: BTreeMap::from([("sha256".to_owned(), byproduct_sha256.to_owned())]), ..ResourceDescriptor::default() },
    ResourceDescriptor { uri: Some(byproduct_uri.to_owned()), digest: BTreeMap::from([("blake3".to_owned(), byproduct_blake3.clone())]), ..ResourceDescriptor::default() },
  ];
  assert!(matches!(bp_only_policy.verify(&split_prov), Err(IntegrityError::PolicyViolation(_))));

  split_prov.run_details.byproducts.push(ResourceDescriptor {
    uri: Some(byproduct_uri.to_owned()),
    digest: BTreeMap::from([("sha256".to_owned(), byproduct_sha256.to_owned()), ("blake3".to_owned(), byproduct_blake3.clone())]),
    ..ResourceDescriptor::default()
  });
  assert!(matches!(bp_only_policy.verify(&split_prov), Err(IntegrityError::PolicyViolation(_))));

  split_prov.run_details.byproducts = vec![
    ResourceDescriptor {
      uri: Some(byproduct_uri.to_owned()),
      digest: BTreeMap::from([("sha256".to_owned(), byproduct_sha256.to_owned()), ("blake3".to_owned(), byproduct_blake3.clone())]),
      ..ResourceDescriptor::default()
    },
    ResourceDescriptor {
      uri: Some(byproduct_uri.to_owned()),
      digest: BTreeMap::from([("sha256".to_owned(), byproduct_sha256.to_owned()), ("blake3".to_owned(), byproduct_blake3)]),
      ..ResourceDescriptor::default()
    },
  ];
  bp_only_policy.verify(&split_prov).unwrap();

  #[cfg(feature = "ledger")]
  {
    use cordis_integrity::{IntegrityLedger, anchor_verified_slsa_provenance};
    let mut ledger = IntegrityLedger::new();
    anchor_verified_slsa_provenance(&mut ledger, &env, &store, KeyRoles::WASM_PLUGIN, now_secs, Some("cordis-plugin.wasm"), artifact, &policy).unwrap();
    assert!(matches!(
      anchor_verified_slsa_provenance(&mut ledger, &env, &store, KeyRoles::WASM_PLUGIN, finished_ts + 601, Some("cordis-plugin.wasm"), artifact, &policy),
      Err(IntegrityError::PolicyViolation(_))
    ));
    assert_eq!(ledger.total_count(), 1);
  }
}

#[cfg(feature = "ledger")]
#[test]
fn verify_slsa_provenance_v1_with_log_inclusion_enforces_freshness_and_byproducts() {
  use cordis_integrity::{AttestationLogInclusion, IntegrityLedger, SlsaProvenancePolicy, VerifyPolicy, anchor_verified_slsa_provenance, verify_slsa_provenance_v1_with_log_inclusion};

  let signer = kp(121);
  let log_signer = kp(122);
  let witness_1 = kp(123);
  let witness_2 = kp(124);
  let witness_3 = kp(125);

  // finished_on = "2026-01-01T00:01:00Z" = 1_767_225_660.
  let finished_ts: u64 = 1_767_225_660;
  let sign_time: u64 = finished_ts + 120;
  let far_future: u64 = finished_ts + 100_000;

  let mut store = TrustStore::new();
  store.insert_with_window_and_roles(signer.public_key().clone(), Some(finished_ts - 600), Some(finished_ts + 3_600), KeyRoles::WASM_PLUGIN).unwrap();

  let mut witness_store = TrustStore::new();
  for w in [&witness_1, &witness_2, &witness_3] {
    witness_store.insert_with_roles(w.public_key().clone(), KeyRoles::WITNESS).unwrap();
  }

  let artifact = b"slsa-log-inclusion-freshness-byproducts";
  let byproduct_uri = "https://cordis.dev/builds/inv-0001/sbom.cdx.json";
  let byproduct_blake3 = blake3_hash(b"sbom-payload").to_hex();

  let mut stmt = sample_slsa_statement(artifact);
  stmt.predicate.run_details.byproducts = vec![ResourceDescriptor {
    name: Some("sbom.cdx.json".to_owned()),
    uri: Some(byproduct_uri.to_owned()),
    digest: BTreeMap::from([("blake3".to_owned(), byproduct_blake3.clone())]),
    ..ResourceDescriptor::default()
  }];
  let env = DsseEnvelope::sign_statement_deterministic(signer.secret_key(), &stmt).unwrap();

  let policy = SlsaProvenancePolicy::new()
    .allow_builder("https://cordis.dev/builders/ci/v1")
    .allow_build_type("https://cordis.dev/build/wasm-plugin/v1")
    .require_min_finished_on(finished_ts)
    .with_max_age_secs(300)
    .require_byproduct_digest(byproduct_uri, "blake3", &byproduct_blake3);

  let mut ledger = IntegrityLedger::new();
  let (_, _, entry) = anchor_verified_slsa_provenance(&mut ledger, &env, &store, KeyRoles::WASM_PLUGIN, sign_time, Some("cordis-plugin.wasm"), artifact, &policy).unwrap();
  let entry = entry.clone();
  let proof = ledger.merkle_inclusion_proof(entry.seq).unwrap();

  // Checkpoint with median witness timestamp = finished_ts + 200 (within max_age_secs = 300).
  let mut cp = ledger.sign_checkpoint_deterministic(log_signer.secret_key()).unwrap();
  cp.cosign(witness_1.secret_key(), "w1", finished_ts + 150).unwrap();
  cp.cosign(witness_2.secret_key(), "w2", finished_ts + 200).unwrap();
  cp.cosign(witness_3.secret_key(), "w3", finished_ts + 260).unwrap();

  let cp_policy = VerifyPolicy::with_public_key(log_signer.public_key()).with_witness_store(&witness_store).with_min_witnesses(3).at(far_future);
  let inc = AttestationLogInclusion { entry: &entry, inclusion_proof: &proof, checkpoint: &cp, checkpoint_policy: &cp_policy };

  let (_, verified_stmt, log_ts) = verify_slsa_provenance_v1_with_log_inclusion(&env, &store, KeyRoles::WASM_PLUGIN, Some("cordis-plugin.wasm"), artifact, &policy, &inc).unwrap();
  assert_eq!(verified_stmt, stmt);
  assert_eq!(log_ts, finished_ts + 200);

  // Tighter max_age_secs (< 200s) fails closed against log_timestamp.
  let stale_policy = policy.clone().with_max_age_secs(199);
  assert!(matches!(
    verify_slsa_provenance_v1_with_log_inclusion(&env, &store, KeyRoles::WASM_PLUGIN, Some("cordis-plugin.wasm"), artifact, &stale_policy, &inc),
    Err(IntegrityError::PolicyViolation(_))
  ));

  // Wrong byproduct digest fails closed during log-inclusion verification.
  let bad_bp_policy = SlsaProvenancePolicy::new()
    .allow_builder("https://cordis.dev/builders/ci/v1")
    .allow_build_type("https://cordis.dev/build/wasm-plugin/v1")
    .with_max_age_secs(300)
    .require_byproduct_digest(byproduct_uri, "blake3", "f".repeat(64));
  assert!(matches!(
    verify_slsa_provenance_v1_with_log_inclusion(&env, &store, KeyRoles::WASM_PLUGIN, Some("cordis-plugin.wasm"), artifact, &bad_bp_policy, &inc),
    Err(IntegrityError::PolicyViolation(_))
  ));

  // Checkpoint whose median witness timestamp precedes finished_on rejects future-dated finishedOn.
  let mut cp_early = ledger.sign_checkpoint_deterministic(log_signer.secret_key()).unwrap();
  cp_early.cosign(witness_1.secret_key(), "w1", finished_ts - 10).unwrap();
  let cp_early_policy = VerifyPolicy::with_public_key(log_signer.public_key()).with_witness_store(&witness_store).with_min_witnesses(1).at(far_future);
  let early_inc = AttestationLogInclusion { entry: &entry, inclusion_proof: &proof, checkpoint: &cp_early, checkpoint_policy: &cp_early_policy };
  assert!(matches!(
    verify_slsa_provenance_v1_with_log_inclusion(&env, &store, KeyRoles::WASM_PLUGIN, Some("cordis-plugin.wasm"), artifact, &policy, &early_inc),
    Err(IntegrityError::PolicyViolation(_))
  ));
}

#[test]
fn attestation_json_facade_roundtrips_and_enforces_limits() {
  use cordis_integrity::codec::{decode_postcard, encode_postcard};

  // All AttestationValue variants round-trip through both JSON and postcard.
  let rich = AttestationValue::Object(BTreeMap::from([
    ("null".to_owned(), AttestationValue::Null),
    ("bool".to_owned(), AttestationValue::Bool(true)),
    ("int".to_owned(), AttestationValue::Int(-42)),
    ("uint".to_owned(), AttestationValue::Uint(u64::MAX)),
    ("float".to_owned(), AttestationValue::Float(1.5)),
    ("str".to_owned(), AttestationValue::String("cordis".to_owned())),
    ("arr".to_owned(), AttestationValue::Array(vec![AttestationValue::Int(1), AttestationValue::Bool(false)])),
  ]));
  let as_json = serde_json::Value::try_from(rich.clone()).expect("AttestationValue -> serde_json::Value");
  let from_json = AttestationValue::try_from(as_json.clone()).expect("serde_json::Value -> AttestationValue");
  assert_eq!(from_json, rich);
  let json_bytes = serde_json::to_vec(&rich).expect("serialize AttestationValue to JSON");
  let from_json_str: AttestationValue = serde_json::from_slice(&json_bytes).expect("deserialize AttestationValue from JSON");
  assert_eq!(from_json_str, rich);
  let pc_bytes = encode_postcard(&rich).expect("encode AttestationValue to postcard");
  let from_pc: AttestationValue = decode_postcard(&pc_bytes).expect("decode AttestationValue from postcard");
  assert_eq!(from_pc, rich);

  // Exact depth boundary: 16 nested arrays accepted, 17 rejected in both directions.
  let nest_att = |depth: usize| (0..depth).fold(AttestationValue::Null, |acc, _| AttestationValue::Array(vec![acc]));
  let nest_json = |depth: usize| (0..depth).fold(serde_json::Value::Null, |acc, _| serde_json::Value::Array(vec![acc]));

  let ok_att = nest_att(16);
  let ok_json = serde_json::Value::try_from(ok_att.clone()).expect("depth 16 -> json");
  assert_eq!(AttestationValue::try_from(ok_json).expect("depth 16 -> AttestationValue"), ok_att);

  assert!(matches!(serde_json::Value::try_from(nest_att(17)), Err(IntegrityError::Serialization(_))));
  assert!(matches!(AttestationValue::try_from(nest_json(17)), Err(IntegrityError::Serialization(_))));

  // Non-finite floats rejected on JSON conversion and serialization.
  for bad in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY] {
    let v = AttestationValue::Float(bad);
    assert!(serde_json::Value::try_from(v.clone()).is_err(), "non-finite {bad} must fail TryFrom");
    assert!(serde_json::to_string(&v).is_err(), "non-finite {bad} must fail JSON serialize");
  }

  // Duplicate JSON object keys rejected during AttestationValue deserialization.
  let dup_err = serde_json::from_str::<AttestationValue>(r#"{"k":1,"k":2}"#).unwrap_err();
  assert!(dup_err.to_string().contains("duplicate"), "expected duplicate-key error, got: {dup_err}");

  // DsseEnvelope JSON + postcard round-trip.
  let signer = kp(77);
  let stmt = sample_slsa_statement(b"codec-facade-regression-artifact");
  let env = DsseEnvelope::sign_statement_deterministic(signer.secret_key(), &stmt).unwrap();
  let env_json = env.to_json().expect("DsseEnvelope::to_json");
  let env_from_json = DsseEnvelope::from_json(&env_json).expect("DsseEnvelope::from_json");
  assert_eq!(env_from_json, env);
  let env_pc = encode_postcard(&env).expect("encode DsseEnvelope postcard");
  let env_from_pc: DsseEnvelope = decode_postcard(&env_pc).expect("decode DsseEnvelope postcard");
  assert_eq!(env_from_pc, env);
}

#[test]
fn dsse_and_slsa_verifiers_enforce_active_tuf_delegations_fail_closed() {
  use cordis_integrity::{
    PathDelegation, SLSA_VSA_V1_PREDICATE_TYPE, SlsaProvenancePolicy, SlsaVerificationResult, SlsaVerificationSummaryV1, SlsaVsaPolicy, SlsaVsaVerifier, verify_slsa_provenance_v1_at,
    verify_slsa_vsa_v1_at,
  };

  let signer = kp(181);
  let mut store = TrustStore::new();
  let kid = store.insert_with_window_and_roles(signer.public_key().clone(), Some(1_600_000_000), Some(1_800_000_000), KeyRoles::WASM_PLUGIN).unwrap();
  store.add_delegation(PathDelegation::new("acme-plugins", KeyRoles::WASM_PLUGIN, vec![kid], vec!["acme/*".into()], false).unwrap()).unwrap();

  let now = 1_700_000_500u64;
  let artifact = b"delegated-wasm-plugin-bytes";
  let raw_env = DsseEnvelope::sign_deterministic(signer.secret_key(), "application/vnd.cordis.test", b"payload").unwrap();

  // DsseEnvelope::verify_with_trust_store_for_role_and_path_at rejects None, Some(""), and unauthorized paths.
  let expected_empty = IntegrityError::UnauthorizedTargetPath { key_id: kid, role: KeyRoles::WASM_PLUGIN, target_path: String::new() };
  assert_eq!(raw_env.verify_with_trust_store_for_role_at(&store, KeyRoles::WASM_PLUGIN, now), Err(expected_empty.clone()));
  assert_eq!(raw_env.verify_with_trust_store_for_role_and_path_at(&store, KeyRoles::WASM_PLUGIN, None, now), Err(expected_empty.clone()));
  assert_eq!(raw_env.verify_with_trust_store_for_role_and_path_at(&store, KeyRoles::WASM_PLUGIN, Some(""), now), Err(expected_empty.clone()));
  assert_eq!(
    raw_env.verify_with_trust_store_for_role_and_path_at(&store, KeyRoles::WASM_PLUGIN, Some("other/plugin.wasm"), now),
    Err(IntegrityError::UnauthorizedTargetPath { key_id: kid, role: KeyRoles::WASM_PLUGIN, target_path: "other/plugin.wasm".into() })
  );
  let (verified_kid, verified_payload) = raw_env.verify_with_trust_store_for_role_and_path_at(&store, KeyRoles::WASM_PLUGIN, Some("acme/plugin.wasm"), now).unwrap();
  assert_eq!(verified_kid, kid);
  assert_eq!(verified_payload, b"payload");

  // Build SLSA provenance and VSA statements for an authorized subject ("acme/plugin.wasm").
  let mut prov_stmt = sample_slsa_statement(artifact);
  prov_stmt.subject = vec![ResourceDescriptor::with_blake3("acme/plugin.wasm", blake3_hash(artifact))];
  let prov_meta = prov_stmt.predicate.run_details.metadata.as_mut().unwrap();
  prov_meta.started_on = Some("2023-11-14T22:19:00Z".to_owned());
  prov_meta.finished_on = Some("2023-11-14T22:20:00Z".to_owned());
  let prov_env = DsseEnvelope::sign_statement_deterministic(signer.secret_key(), &prov_stmt).unwrap();
  let prov_policy = SlsaProvenancePolicy::new()
    .allow_builder("https://cordis.dev/builders/ci/v1")
    .allow_build_type("https://cordis.dev/build/wasm-plugin/v1")
    .require_source_uri("git+https://github.com/mustafa-phd/cordis@refs/heads/main");

  let (prov_kid_inferred, _) = verify_slsa_provenance_v1_at(&prov_env, &store, KeyRoles::WASM_PLUGIN, now, None, artifact, &prov_policy).unwrap();
  assert_eq!(prov_kid_inferred, kid);
  assert_eq!(verify_slsa_provenance_v1_at(&prov_env, &store, KeyRoles::WASM_PLUGIN, now, Some(""), artifact, &prov_policy), Err(expected_empty.clone()));
  assert_eq!(
    verify_slsa_provenance_v1_at(&prov_env, &store, KeyRoles::WASM_PLUGIN, now, Some("other/plugin.wasm"), artifact, &prov_policy),
    Err(IntegrityError::UnauthorizedTargetPath { key_id: kid, role: KeyRoles::WASM_PLUGIN, target_path: "other/plugin.wasm".into() })
  );
  let (prov_kid, _) = verify_slsa_provenance_v1_at(&prov_env, &store, KeyRoles::WASM_PLUGIN, now, Some("acme/plugin.wasm"), artifact, &prov_policy).unwrap();
  assert_eq!(prov_kid, kid);

  // SLSA VSA enforces the same active TUF delegations.
  let vsa_stmt = InTotoStatement::new(
    vec![ResourceDescriptor::with_blake3("acme/plugin.wasm", blake3_hash(artifact))],
    SLSA_VSA_V1_PREDICATE_TYPE,
    SlsaVerificationSummaryV1 {
      verifier: SlsaVsaVerifier { id: "https://cordis.dev/verifiers/ci/v1".to_owned(), version: BTreeMap::new() },
      time_verified: Some("2023-11-14T22:20:00Z".to_owned()),
      resource_uri: Some("https://cordis.dev/releases/acme/plugin.wasm".to_owned()),
      policy: None,
      input_attestations: Vec::new(),
      verification_result: SlsaVerificationResult::Passed,
      verified_levels: vec!["SLSA_BUILD_LEVEL_3".to_owned()],
      dependency_levels: BTreeMap::new(),
      slsa_version: Some("1.0".to_owned()),
    },
  );
  let vsa_env = DsseEnvelope::sign_statement_deterministic(signer.secret_key(), &vsa_stmt).unwrap();
  let vsa_policy = SlsaVsaPolicy::new()
    .allow_verifier("https://cordis.dev/verifiers/ci/v1")
    .require_verified_level("SLSA_BUILD_LEVEL_3")
    .require_resource_uri("https://cordis.dev/releases/acme/plugin.wasm")
    .require_slsa_version("1.0");

  let (vsa_kid_inferred, _) = verify_slsa_vsa_v1_at(&vsa_env, &store, KeyRoles::WASM_PLUGIN, now, None, artifact, &vsa_policy).unwrap();
  assert_eq!(vsa_kid_inferred, kid);
  assert_eq!(verify_slsa_vsa_v1_at(&vsa_env, &store, KeyRoles::WASM_PLUGIN, now, Some(""), artifact, &vsa_policy), Err(expected_empty));
  assert_eq!(
    verify_slsa_vsa_v1_at(&vsa_env, &store, KeyRoles::WASM_PLUGIN, now, Some("other/plugin.wasm"), artifact, &vsa_policy),
    Err(IntegrityError::UnauthorizedTargetPath { key_id: kid, role: KeyRoles::WASM_PLUGIN, target_path: "other/plugin.wasm".into() })
  );
  let (vsa_kid, _) = verify_slsa_vsa_v1_at(&vsa_env, &store, KeyRoles::WASM_PLUGIN, now, Some("acme/plugin.wasm"), artifact, &vsa_policy).unwrap();
  assert_eq!(vsa_kid, kid);
}

#[test]
fn format_rfc3339_utc_round_trips_with_slsa_rfc3339_parser() {
  use cordis_integrity::{SlsaBuildDefinition, SlsaBuildMetadata, SlsaBuilder, SlsaProvenanceV1, SlsaRunDetails, format_rfc3339_utc};

  let cases = [
    (0u64, "1970-01-01T00:00:00Z"),
    (951_782_400, "2000-02-29T00:00:00Z"),
    (951_827_696, "2000-02-29T12:34:56Z"),
    (1_700_000_000, "2023-11-14T22:13:20Z"),
    (1_709_251_199, "2024-02-29T23:59:59Z"),
    (4_107_542_400, "2100-03-01T00:00:00Z"),
  ];
  for (unix_secs, expected) in cases {
    let formatted = format_rfc3339_utc(unix_secs);
    assert_eq!(formatted, expected);
    let prov = SlsaProvenanceV1 {
      build_definition: SlsaBuildDefinition {
        build_type: "https://cordis.dev/build/v1".to_owned(),
        external_parameters: BTreeMap::new(),
        internal_parameters: None,
        resolved_dependencies: Vec::new(),
      },
      run_details: SlsaRunDetails {
        builder: SlsaBuilder { id: "https://cordis.dev/builder/v1".to_owned(), version: BTreeMap::new(), builder_dependencies: Vec::new() },
        metadata: Some(SlsaBuildMetadata { invocation_id: None, started_on: None, finished_on: Some(formatted) }),
        byproducts: Vec::new(),
      },
    };
    assert_eq!(prov.finished_on_unix_secs(), Some(unix_secs));
  }
}

#[test]
fn sha256_bytes_matches_fips_180_4_vectors() {
  use cordis_integrity::{encode_hex_lower, sha256_bytes};

  let vectors: &[(&[u8], &str)] = &[
    (b"", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    (b"abc", "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"),
    (b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"),
    (b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu", "cf5b16a778af8380036ce59e7b0492370b249b11e8f07a51afac45037afee9d1"),
  ];
  for &(input, expected_hex) in vectors {
    assert_eq!(encode_hex_lower(&sha256_bytes(input)), expected_hex);
  }
  // Exercise exact 55-byte (1 tail block) and 64-byte (1 full block + 1 tail block) boundaries.
  assert_eq!(encode_hex_lower(&sha256_bytes(&[b'a'; 55])), "9f4390f8d30c2dd92ec9f095b65e2b9ae9b0a925a5258e241c9f1e910f734318");
  assert_eq!(encode_hex_lower(&sha256_bytes(&[b'a'; 64])), "ffe054fe7ae0cb6dc65c3af9b61d5209f439851db43d0ba5997337df154668eb");
}

#[test]
fn in_toto_and_slsa_verify_sha256_subject_digests() {
  use cordis_integrity::{
    SLSA_VSA_V1_PREDICATE_TYPE, SlsaProvenancePolicy, SlsaVerificationResult, SlsaVerificationSummaryV1, SlsaVsaPolicy, SlsaVsaVerifier, encode_hex_lower, sha256_bytes, verify_slsa_provenance_v1_at,
    verify_slsa_vsa_v1_at,
  };

  let artifact = b"\x00asm\x01\x00\x00\x00standard-in-toto-sha256-artifact";
  let art_b = b"second-artifact-bytes";
  let actual_sha256 = sha256_bytes(artifact);
  let actual_sha256_hex = encode_hex_lower(&actual_sha256);

  // ResourceDescriptor::with_sha256, verify_sha256, and verify_digest.
  let rd = ResourceDescriptor::with_sha256("plugin.wasm", actual_sha256);
  rd.verify_sha256(artifact).unwrap();
  rd.verify_digest(artifact).unwrap();
  assert!(matches!(rd.verify_blake3(artifact), Err(IntegrityError::Serialization(_))));

  // Tampered artifact returns Sha256DigestMismatch with expected and actual hex.
  match rd.verify_sha256(b"tampered") {
    Err(IntegrityError::Sha256DigestMismatch { label, expected, actual }) => {
      assert_eq!(label, "plugin.wasm");
      assert_eq!(expected, actual_sha256_hex);
      assert_eq!(actual, encode_hex_lower(&sha256_bytes(b"tampered")));
    }
    other => panic!("expected Sha256DigestMismatch, got {other:?}"),
  }
  assert!(matches!(rd.verify_digest(b"tampered"), Err(IntegrityError::Sha256DigestMismatch { .. })));

  // Strict 64-char lowercase hex validation on sha256.
  for bad_hex in [actual_sha256_hex.to_ascii_uppercase(), actual_sha256_hex[..62].to_owned(), format!("{actual_sha256_hex}00"), "z".repeat(64)] {
    let bad_rd = ResourceDescriptor { name: Some("plugin.wasm".to_owned()), digest: BTreeMap::from([("sha256".to_owned(), bad_hex)]), ..ResourceDescriptor::default() };
    assert!(matches!(bad_rd.verify_sha256(artifact), Err(IntegrityError::InvalidHex(_))));
    assert!(matches!(bad_rd.verify_digest(artifact), Err(IntegrityError::InvalidHex(_))));
  }

  // Unsupported-only digest (gitCommit) rejected by verify_digest.
  let git_only = ResourceDescriptor { name: Some("plugin.wasm".to_owned()), digest: BTreeMap::from([("gitCommit".to_owned(), "a".repeat(40))]), ..ResourceDescriptor::default() };
  assert!(matches!(git_only.verify_digest(artifact), Err(IntegrityError::Serialization(_))));

  // Wrong blake3 + valid sha256 must NOT downgrade to sha256.
  let mut mixed_bad_b3 = ResourceDescriptor::with_blake3("plugin.wasm", blake3_hash(b"wrong-artifact"));
  mixed_bad_b3.digest.insert("sha256".to_owned(), actual_sha256_hex.clone());
  assert!(matches!(mixed_bad_b3.verify_digest(artifact), Err(IntegrityError::DigestMismatch { .. })));

  // Counterexample: valid blake3 + tampered all-zero sha256 MUST be rejected (never skip sha256 when blake3 passes).
  let mut mixed_bad_sha256 = ResourceDescriptor::with_blake3("plugin.wasm", blake3_hash(artifact));
  mixed_bad_sha256.digest.insert("sha256".to_owned(), "0".repeat(64));
  assert!(matches!(mixed_bad_sha256.verify_digest(artifact), Err(IntegrityError::Sha256DigestMismatch { .. })));

  // Valid blake3 + valid sha256 both present passes verify_digest.
  let mut mixed_both_valid = ResourceDescriptor::with_blake3("plugin.wasm", blake3_hash(artifact));
  mixed_both_valid.digest.insert("sha256".to_owned(), actual_sha256_hex.clone());
  mixed_both_valid.verify_digest(artifact).unwrap();

  // Multi-subject InTotoStatement verify_subject_sha256 & verify_subject_digest.
  let multi = InTotoStatement::new(
    vec![ResourceDescriptor::with_sha256("a.wasm", actual_sha256), ResourceDescriptor::with_sha256("b.wasm", sha256_bytes(art_b))],
    "https://example.com/pred/v1",
    serde_json::json!({}),
  );
  assert!(matches!(multi.verify_subject_sha256(None, artifact), Err(IntegrityError::Serialization(_))));
  multi.verify_subject_sha256(Some("a.wasm"), artifact).unwrap();
  multi.verify_subject_digest(Some("b.wasm"), art_b).unwrap();
  assert!(matches!(multi.verify_subject_sha256(Some("a.wasm"), art_b), Err(IntegrityError::Sha256DigestMismatch { .. })));

  // End-to-end DSSE-signed SLSA Provenance v1.0 with sha256-only subject.
  let signer = kp(210);
  let mut store = TrustStore::new();
  store.insert_with_roles(signer.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();

  let mut prov_stmt = sample_slsa_statement(artifact);
  prov_stmt.subject = vec![ResourceDescriptor::with_sha256("cordis-plugin.wasm", actual_sha256)];
  let prov_meta = prov_stmt.predicate.run_details.metadata.as_mut().unwrap();
  prov_meta.started_on = Some("2023-11-14T22:12:20Z".to_owned());
  prov_meta.finished_on = Some("2023-11-14T22:13:20Z".to_owned());
  let prov_env = DsseEnvelope::sign_statement_deterministic(signer.secret_key(), &prov_stmt).unwrap();
  let prov_policy = SlsaProvenancePolicy::new().allow_builder("https://cordis.dev/builders/ci/v1").allow_build_type("https://cordis.dev/build/wasm-plugin/v1");
  let (verified_kid, verified_stmt) = verify_slsa_provenance_v1_at(&prov_env, &store, KeyRoles::WASM_PLUGIN, 1_700_000_000, Some("cordis-plugin.wasm"), artifact, &prov_policy).unwrap();
  assert_eq!(verified_kid, signer.public_key().key_id());
  assert_eq!(verified_stmt, prov_stmt);
  assert!(matches!(
    verify_slsa_provenance_v1_at(&prov_env, &store, KeyRoles::WASM_PLUGIN, 1_700_000_000, Some("cordis-plugin.wasm"), b"tampered", &prov_policy),
    Err(IntegrityError::Sha256DigestMismatch { .. })
  ));

  // End-to-end DSSE-signed SLSA VSA v1.0 with sha256-only subject.
  let vsa_stmt = InTotoStatement::new(
    vec![ResourceDescriptor::with_sha256("cordis-plugin.wasm", actual_sha256)],
    SLSA_VSA_V1_PREDICATE_TYPE,
    SlsaVerificationSummaryV1 {
      verifier: SlsaVsaVerifier { id: "https://cordis.dev/verifiers/ci/v1".to_owned(), version: BTreeMap::new() },
      time_verified: Some("2023-11-14T22:13:20Z".to_owned()),
      resource_uri: Some("https://cordis.dev/releases/cordis-plugin.wasm".to_owned()),
      policy: None,
      input_attestations: Vec::new(),
      verification_result: SlsaVerificationResult::Passed,
      verified_levels: vec!["SLSA_BUILD_LEVEL_3".to_owned()],
      dependency_levels: BTreeMap::new(),
      slsa_version: Some("1.0".to_owned()),
    },
  );
  let vsa_env = DsseEnvelope::sign_statement_deterministic(signer.secret_key(), &vsa_stmt).unwrap();
  let vsa_policy = SlsaVsaPolicy::new().allow_verifier("https://cordis.dev/verifiers/ci/v1").require_verified_level("SLSA_BUILD_LEVEL_3");
  let (vsa_kid, _) = verify_slsa_vsa_v1_at(&vsa_env, &store, KeyRoles::WASM_PLUGIN, 1_700_000_000, None, artifact, &vsa_policy).unwrap();
  assert_eq!(vsa_kid, signer.public_key().key_id());
  assert!(matches!(verify_slsa_vsa_v1_at(&vsa_env, &store, KeyRoles::WASM_PLUGIN, 1_700_000_000, None, b"tampered", &vsa_policy), Err(IntegrityError::Sha256DigestMismatch { .. })));

  #[cfg(feature = "ledger")]
  {
    use cordis_integrity::{IntegrityLedger, anchor_verified_slsa_provenance, anchor_verified_slsa_vsa};
    let mut ledger = IntegrityLedger::new();
    let (_, _, e1) = anchor_verified_slsa_provenance(&mut ledger, &prov_env, &store, KeyRoles::WASM_PLUGIN, 1_700_000_000, Some("cordis-plugin.wasm"), artifact, &prov_policy).unwrap();
    assert_eq!(e1.seq, 0);
    let (_, _, e2) = anchor_verified_slsa_vsa(&mut ledger, &vsa_env, &store, KeyRoles::WASM_PLUGIN, 1_700_000_000, Some("cordis-plugin.wasm"), artifact, &vsa_policy).unwrap();
    assert_eq!(e2.seq, 1);
  }
}

#[test]
fn default_slsa_and_vsa_policies_enforce_future_skew_without_explicit_bounds() {
  use cordis_integrity::{
    DEFAULT_SLSA_MAX_FUTURE_SKEW_SECS, SLSA_VSA_V1_PREDICATE_TYPE, SlsaProvenancePolicy, SlsaVerificationResult, SlsaVerificationSummaryV1, SlsaVsaPolicy, SlsaVsaVerifier,
    verify_slsa_provenance_v1_at, verify_slsa_vsa_v1_at, verify_unix_timestamp_freshness,
  };

  let signer = kp(211);
  let mut store = TrustStore::new();
  store.insert_with_roles(signer.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();

  let artifact = b"future-skew-default-policy-artifact";
  // sample_slsa_statement sets finished_on = "2026-01-01T00:01:00Z" = 1_767_225_660.
  let ts: u64 = 1_767_225_660;
  let prov_stmt = sample_slsa_statement(artifact);
  let prov_env = DsseEnvelope::sign_statement_deterministic(signer.secret_key(), &prov_stmt).unwrap();

  // Default provenance policy with NO min_finished_on_unix_secs and NO max_age_secs.
  let prov_policy = SlsaProvenancePolicy::new().allow_builder("https://cordis.dev/builders/ci/v1").allow_build_type("https://cordis.dev/build/wasm-plugin/v1");
  assert!(prov_policy.min_finished_on_unix_secs.is_none());
  assert!(prov_policy.max_age_secs.is_none());

  // At timestamp or within 5s future skew passes; >5s future skew fails closed.
  prov_policy.verify_at(&prov_stmt.predicate, ts).unwrap();
  prov_policy.verify_at(&prov_stmt.predicate, ts - DEFAULT_SLSA_MAX_FUTURE_SKEW_SECS).unwrap();
  assert!(matches!(prov_policy.verify_at(&prov_stmt.predicate, ts - DEFAULT_SLSA_MAX_FUTURE_SKEW_SECS - 1), Err(IntegrityError::PolicyViolation(_))));
  verify_slsa_provenance_v1_at(&prov_env, &store, KeyRoles::WASM_PLUGIN, ts - DEFAULT_SLSA_MAX_FUTURE_SKEW_SECS, None, artifact, &prov_policy).unwrap();
  assert!(matches!(
    verify_slsa_provenance_v1_at(&prov_env, &store, KeyRoles::WASM_PLUGIN, ts - DEFAULT_SLSA_MAX_FUTURE_SKEW_SECS - 1, None, artifact, &prov_policy),
    Err(IntegrityError::PolicyViolation(_))
  ));

  // Direct freshness helpers also enforce future skew when min/max bounds are unset.
  prov_policy.verify_finished_on_freshness(Some(ts), Some(ts - DEFAULT_SLSA_MAX_FUTURE_SKEW_SECS)).unwrap();
  assert!(matches!(prov_policy.verify_finished_on_freshness(Some(ts), Some(ts - DEFAULT_SLSA_MAX_FUTURE_SKEW_SECS - 1)), Err(IntegrityError::PolicyViolation(_))));
  verify_unix_timestamp_freshness(Some(ts), None, None, Some(ts - DEFAULT_SLSA_MAX_FUTURE_SKEW_SECS), "SLSA", "metadata.finishedOn").unwrap();
  assert!(matches!(verify_unix_timestamp_freshness(Some(ts), None, None, Some(ts - DEFAULT_SLSA_MAX_FUTURE_SKEW_SECS - 1), "SLSA", "metadata.finishedOn"), Err(IntegrityError::PolicyViolation(_))));

  // Omitted finishedOn remains allowed when neither min nor max_age is configured,
  // while a future startedOn is still rejected relative to now_unix_secs.
  let mut no_finished = prov_stmt.predicate.clone();
  no_finished.run_details.metadata.as_mut().unwrap().finished_on = None;
  assert!(matches!(prov_policy.verify_at(&no_finished, ts - 10_000), Err(IntegrityError::PolicyViolation(_))));
  prov_policy.verify_at(&no_finished, ts).unwrap();
  no_finished.run_details.metadata.as_mut().unwrap().started_on = None;
  prov_policy.verify_at(&no_finished, ts - 10_000).unwrap();
  prov_policy.verify_finished_on_freshness(None, Some(ts - 10_000)).unwrap();

  // Default VSA policy with NO min_time_verified_unix_secs and NO max_age_secs.
  let vsa_stmt = InTotoStatement::new(
    vec![ResourceDescriptor::with_blake3("cordis-plugin.wasm", blake3_hash(artifact))],
    SLSA_VSA_V1_PREDICATE_TYPE,
    SlsaVerificationSummaryV1 {
      verifier: SlsaVsaVerifier { id: "https://cordis.dev/verifiers/ci/v1".to_owned(), version: BTreeMap::new() },
      time_verified: Some("2026-01-01T00:01:00Z".to_owned()),
      resource_uri: Some("https://cordis.dev/releases/cordis-plugin.wasm".to_owned()),
      policy: None,
      input_attestations: Vec::new(),
      verification_result: SlsaVerificationResult::Passed,
      verified_levels: vec!["SLSA_BUILD_LEVEL_3".to_owned()],
      dependency_levels: BTreeMap::new(),
      slsa_version: Some("1.0".to_owned()),
    },
  );
  let vsa_env = DsseEnvelope::sign_statement_deterministic(signer.secret_key(), &vsa_stmt).unwrap();
  let vsa_policy = SlsaVsaPolicy::new().allow_verifier("https://cordis.dev/verifiers/ci/v1").require_verified_level("SLSA_BUILD_LEVEL_3");
  assert!(vsa_policy.min_time_verified_unix_secs.is_none());
  assert!(vsa_policy.max_age_secs.is_none());

  vsa_policy.verify_at(&vsa_stmt.predicate, ts).unwrap();
  vsa_policy.verify_at(&vsa_stmt.predicate, ts - DEFAULT_SLSA_MAX_FUTURE_SKEW_SECS).unwrap();
  assert!(matches!(vsa_policy.verify_at(&vsa_stmt.predicate, ts - DEFAULT_SLSA_MAX_FUTURE_SKEW_SECS - 1), Err(IntegrityError::PolicyViolation(_))));
  verify_slsa_vsa_v1_at(&vsa_env, &store, KeyRoles::WASM_PLUGIN, ts - DEFAULT_SLSA_MAX_FUTURE_SKEW_SECS, None, artifact, &vsa_policy).unwrap();
  assert!(matches!(verify_slsa_vsa_v1_at(&vsa_env, &store, KeyRoles::WASM_PLUGIN, ts - DEFAULT_SLSA_MAX_FUTURE_SKEW_SECS - 1, None, artifact, &vsa_policy), Err(IntegrityError::PolicyViolation(_))));

  // Omitted timeVerified remains allowed when neither min nor max_age is configured.
  let mut no_time_vsa = vsa_stmt.predicate.clone();
  no_time_vsa.time_verified = None;
  vsa_policy.verify_at(&no_time_vsa, ts - 10_000).unwrap();

  #[cfg(feature = "ledger")]
  {
    use cordis_integrity::{
      AttestationLogInclusion, IntegrityLedger, VerifyPolicy, anchor_verified_slsa_provenance, anchor_verified_slsa_vsa, verify_slsa_provenance_v1_with_log_inclusion,
      verify_slsa_vsa_v1_with_log_inclusion,
    };

    let log_signer = kp(212);
    let witness = kp(213);
    let mut witness_store = TrustStore::new();
    witness_store.insert_with_roles(witness.public_key().clone(), KeyRoles::WITNESS).unwrap();

    let mut ledger = IntegrityLedger::new();
    let (_, _, prov_entry) = anchor_verified_slsa_provenance(&mut ledger, &prov_env, &store, KeyRoles::WASM_PLUGIN, ts, None, artifact, &prov_policy).unwrap();
    let prov_entry = prov_entry.clone();
    let (_, _, vsa_entry) = anchor_verified_slsa_vsa(&mut ledger, &vsa_env, &store, KeyRoles::WASM_PLUGIN, ts, None, artifact, &vsa_policy).unwrap();
    let vsa_entry = vsa_entry.clone();

    let prov_proof = ledger.merkle_inclusion_proof(prov_entry.seq).unwrap();
    let vsa_proof = ledger.merkle_inclusion_proof(vsa_entry.seq).unwrap();
    let mut early_cp = ledger.sign_checkpoint_deterministic(log_signer.secret_key()).unwrap();
    early_cp.cosign(witness.secret_key(), "w1", ts - DEFAULT_SLSA_MAX_FUTURE_SKEW_SECS - 1).unwrap();
    let cp_policy = VerifyPolicy::with_public_key(log_signer.public_key()).with_witness_store(&witness_store).with_min_witnesses(1).at(ts + 1_000);

    let prov_inc = AttestationLogInclusion { entry: &prov_entry, inclusion_proof: &prov_proof, checkpoint: &early_cp, checkpoint_policy: &cp_policy };
    let vsa_inc = AttestationLogInclusion { entry: &vsa_entry, inclusion_proof: &vsa_proof, checkpoint: &early_cp, checkpoint_policy: &cp_policy };
    assert!(matches!(verify_slsa_provenance_v1_with_log_inclusion(&prov_env, &store, KeyRoles::WASM_PLUGIN, None, artifact, &prov_policy, &prov_inc), Err(IntegrityError::PolicyViolation(_))));
    assert!(matches!(verify_slsa_vsa_v1_with_log_inclusion(&vsa_env, &store, KeyRoles::WASM_PLUGIN, None, artifact, &vsa_policy, &vsa_inc), Err(IntegrityError::PolicyViolation(_))));
  }
}

#[test]
fn sha384_and_sha512_bytes_match_fips_180_4_vectors() {
  use cordis_integrity::{encode_hex_lower, sha384_bytes, sha512_bytes};

  let sha384_vectors: &[(&[u8], &str)] = &[
    (b"", "38b060a751ac96384cd9327eb1b1e36a21fdb71114be07434c0cc7bf63f6e1da274edebfe76f65fbd51ad2f14898b95b"),
    (b"abc", "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"),
    (
      b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
      "09330c33f71147e83d192fc782cd1b4753111b173b3b05d22fa08086e3b0f712fcc7c71a557e2db966c3e9fa91746039",
    ),
  ];
  for &(input, expected_hex) in sha384_vectors {
    assert_eq!(encode_hex_lower(&sha384_bytes(input)), expected_hex);
  }
  assert_eq!(encode_hex_lower(&sha384_bytes(&[b'a'; 111])), "3c37955051cb5c3026f94d551d5b5e2ac38d572ae4e07172085fed81f8466b8f90dc23a8ffcdea0b8d8e58e8fdacc80a");
  assert_eq!(encode_hex_lower(&sha384_bytes(&[b'a'; 112])), "187d4e07cb306103c69967bf544d0dfbe9042577599c73c330abc0cb64c61236d5ed565ee19119d8c31779a38f791fcd");
  assert_eq!(encode_hex_lower(&sha384_bytes(&[b'a'; 128])), "edb12730a366098b3b2beac75a3bef1b0969b15c48e2163c23d96994f8d1bef760c7e27f3c464d3829f56c0d53808b0b");

  let sha512_vectors: &[(&[u8], &str)] = &[
    (b"", "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e"),
    (b"abc", "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f"),
    (
      b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
      "8e959b75dae313da8cf4f72814fc143f8f7779c6eb9f7fa17299aeadb6889018501d289e4900f7e4331b99dec4b5433ac7d329eeb6dd26545e96e55b874be909",
    ),
  ];
  for &(input, expected_hex) in sha512_vectors {
    assert_eq!(encode_hex_lower(&sha512_bytes(input)), expected_hex);
  }
  assert_eq!(encode_hex_lower(&sha512_bytes(&[b'a'; 111])), "fa9121c7b32b9e01733d034cfc78cbf67f926c7ed83e82200ef86818196921760b4beff48404df811b953828274461673c68d04e297b0eb7b2b4d60fc6b566a2");
  assert_eq!(encode_hex_lower(&sha512_bytes(&[b'a'; 112])), "c01d080efd492776a1c43bd23dd99d0a2e626d481e16782e75d54c2503b5dc32bd05f0f1ba33e568b88fd2d970929b719ecbb152f58f130a407c8830604b70ca");
  assert_eq!(encode_hex_lower(&sha512_bytes(&[b'a'; 128])), "b73d1929aa615934e61a871596b3f3b33359f42b8175602e89f7e06e5f658a243667807ed300314b95cacdd579f3e33abdfbe351909519a846d465c59582f321");
}

#[test]
fn in_toto_and_slsa_verify_sha384_and_sha512_subject_digests() {
  use cordis_integrity::{
    SLSA_VSA_V1_PREDICATE_TYPE, SlsaProvenancePolicy, SlsaVerificationResult, SlsaVerificationSummaryV1, SlsaVsaPolicy, SlsaVsaVerifier, encode_hex_lower, sha256_bytes, sha384_bytes, sha512_bytes,
    verify_slsa_provenance_v1_at, verify_slsa_vsa_v1_at,
  };

  let artifact = b"\x00asm\x01\x00\x00\x00standard-in-toto-sha384-sha512-artifact";
  let art_b = b"second-sha384-sha512-artifact";
  let actual_sha256_hex = encode_hex_lower(&sha256_bytes(artifact));
  let actual_sha384 = sha384_bytes(artifact);
  let actual_sha384_hex = encode_hex_lower(&actual_sha384);
  let actual_sha512 = sha512_bytes(artifact);
  let actual_sha512_hex = encode_hex_lower(&actual_sha512);

  // ResourceDescriptor::with_sha384, verify_sha384, and verify_digest.
  let rd384 = ResourceDescriptor::with_sha384("plugin.wasm", actual_sha384);
  rd384.verify_sha384(artifact).unwrap();
  rd384.verify_digest(artifact).unwrap();
  assert!(matches!(rd384.verify_sha512(artifact), Err(IntegrityError::Serialization(_))));
  match rd384.verify_sha384(b"tampered") {
    Err(IntegrityError::Sha384DigestMismatch { label, expected, actual }) => {
      assert_eq!(label, "plugin.wasm");
      assert_eq!(expected, actual_sha384_hex);
      assert_eq!(actual, encode_hex_lower(&sha384_bytes(b"tampered")));
    }
    other => panic!("expected Sha384DigestMismatch, got {other:?}"),
  }
  assert!(matches!(rd384.verify_digest(b"tampered"), Err(IntegrityError::Sha384DigestMismatch { .. })));

  // ResourceDescriptor::with_sha512, verify_sha512, and verify_digest.
  let rd512 = ResourceDescriptor::with_sha512("plugin.wasm", actual_sha512);
  rd512.verify_sha512(artifact).unwrap();
  rd512.verify_digest(artifact).unwrap();
  assert!(matches!(rd512.verify_sha384(artifact), Err(IntegrityError::Serialization(_))));
  match rd512.verify_sha512(b"tampered") {
    Err(IntegrityError::Sha512DigestMismatch { label, expected, actual }) => {
      assert_eq!(label, "plugin.wasm");
      assert_eq!(expected, actual_sha512_hex);
      assert_eq!(actual, encode_hex_lower(&sha512_bytes(b"tampered")));
    }
    other => panic!("expected Sha512DigestMismatch, got {other:?}"),
  }
  assert!(matches!(rd512.verify_digest(b"tampered"), Err(IntegrityError::Sha512DigestMismatch { .. })));

  // All 4 digests present together pass when all valid, and tampering ANY ONE fails without short-circuiting.
  let mut all_four = ResourceDescriptor::with_blake3("plugin.wasm", blake3_hash(artifact));
  all_four.digest.insert("sha256".to_owned(), actual_sha256_hex.clone());
  all_four.digest.insert("sha384".to_owned(), actual_sha384_hex.clone());
  all_four.digest.insert("sha512".to_owned(), actual_sha512_hex.clone());
  all_four.verify_digest(artifact).unwrap();

  let mut bad_384 = all_four.clone();
  bad_384.digest.insert("sha384".to_owned(), "0".repeat(96));
  assert!(matches!(bad_384.verify_digest(artifact), Err(IntegrityError::Sha384DigestMismatch { .. })));

  let mut bad_512 = all_four.clone();
  bad_512.digest.insert("sha512".to_owned(), "0".repeat(128));
  assert!(matches!(bad_512.verify_digest(artifact), Err(IntegrityError::Sha512DigestMismatch { .. })));

  let mut bad_256 = all_four.clone();
  bad_256.digest.insert("sha256".to_owned(), "0".repeat(64));
  assert!(matches!(bad_256.verify_digest(artifact), Err(IntegrityError::Sha256DigestMismatch { .. })));

  let mut bad_b3 = all_four.clone();
  bad_b3.digest.insert("blake3".to_owned(), "0".repeat(64));
  assert!(matches!(bad_b3.verify_digest(artifact), Err(IntegrityError::DigestMismatch { .. })));

  // Multi-subject InTotoStatement verify_subject_sha384 & verify_subject_sha512.
  let multi = InTotoStatement::new(
    vec![ResourceDescriptor::with_sha384("a.wasm", actual_sha384), ResourceDescriptor::with_sha512("b.wasm", sha512_bytes(art_b))],
    "https://example.com/pred/v1",
    serde_json::json!({}),
  );
  multi.verify_subject_sha384(Some("a.wasm"), artifact).unwrap();
  multi.verify_subject_sha512(Some("b.wasm"), art_b).unwrap();
  multi.verify_subject_digest(Some("a.wasm"), artifact).unwrap();
  multi.verify_subject_digest(Some("b.wasm"), art_b).unwrap();
  assert!(matches!(multi.verify_subject_sha384(Some("a.wasm"), art_b), Err(IntegrityError::Sha384DigestMismatch { .. })));
  assert!(matches!(multi.verify_subject_sha512(Some("b.wasm"), artifact), Err(IntegrityError::Sha512DigestMismatch { .. })));

  // End-to-end DSSE-signed SLSA Provenance v1.0 and SLSA VSA v1.0 with sha384-only and sha512-only subjects.
  let signer = kp(214);
  let mut store = TrustStore::new();
  store.insert_with_roles(signer.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();
  let now_secs = 1_767_225_700u64;

  let prov_policy = SlsaProvenancePolicy::new().allow_builder("https://cordis.dev/builders/ci/v1").allow_build_type("https://cordis.dev/build/wasm-plugin/v1");
  for (subject, expected_mismatch) in
    [(ResourceDescriptor::with_sha384("cordis-plugin.wasm", actual_sha384), "sha384"), (ResourceDescriptor::with_sha512("cordis-plugin.wasm", actual_sha512), "sha512")]
  {
    let mut prov_stmt = sample_slsa_statement(artifact);
    prov_stmt.subject = vec![subject.clone()];
    let prov_env = DsseEnvelope::sign_statement_deterministic(signer.secret_key(), &prov_stmt).unwrap();
    let (kid, verified) = verify_slsa_provenance_v1_at(&prov_env, &store, KeyRoles::WASM_PLUGIN, now_secs, Some("cordis-plugin.wasm"), artifact, &prov_policy).unwrap();
    assert_eq!(kid, signer.public_key().key_id());
    assert_eq!(verified, prov_stmt);

    let tampered = verify_slsa_provenance_v1_at(&prov_env, &store, KeyRoles::WASM_PLUGIN, now_secs, Some("cordis-plugin.wasm"), b"tampered", &prov_policy);
    match expected_mismatch {
      "sha384" => assert!(matches!(tampered, Err(IntegrityError::Sha384DigestMismatch { .. }))),
      "sha512" => assert!(matches!(tampered, Err(IntegrityError::Sha512DigestMismatch { .. }))),
      _ => unreachable!(),
    }

    let vsa_stmt = InTotoStatement::new(
      vec![subject],
      SLSA_VSA_V1_PREDICATE_TYPE,
      SlsaVerificationSummaryV1 {
        verifier: SlsaVsaVerifier { id: "https://cordis.dev/verifiers/ci/v1".to_owned(), version: BTreeMap::new() },
        time_verified: Some("2026-01-01T00:01:00Z".to_owned()),
        resource_uri: Some("https://cordis.dev/releases/cordis-plugin.wasm".to_owned()),
        policy: None,
        input_attestations: Vec::new(),
        verification_result: SlsaVerificationResult::Passed,
        verified_levels: vec!["SLSA_BUILD_LEVEL_3".to_owned()],
        dependency_levels: BTreeMap::new(),
        slsa_version: Some("1.0".to_owned()),
      },
    );
    let vsa_env = DsseEnvelope::sign_statement_deterministic(signer.secret_key(), &vsa_stmt).unwrap();
    let vsa_policy = SlsaVsaPolicy::new().allow_verifier("https://cordis.dev/verifiers/ci/v1").require_verified_level("SLSA_BUILD_LEVEL_3");
    verify_slsa_vsa_v1_at(&vsa_env, &store, KeyRoles::WASM_PLUGIN, now_secs, None, artifact, &vsa_policy).unwrap();
    let vsa_tampered = verify_slsa_vsa_v1_at(&vsa_env, &store, KeyRoles::WASM_PLUGIN, now_secs, None, b"tampered", &vsa_policy);
    match expected_mismatch {
      "sha384" => assert!(matches!(vsa_tampered, Err(IntegrityError::Sha384DigestMismatch { .. }))),
      "sha512" => assert!(matches!(vsa_tampered, Err(IntegrityError::Sha512DigestMismatch { .. }))),
      _ => unreachable!(),
    }
  }
}

#[test]
fn verify_single_subject_attestation_on_delegated_store_resolves_subject_name() {
  use cordis_integrity::{
    PathDelegation, SLSA_VSA_V1_PREDICATE_TYPE, SlsaProvenancePolicy, SlsaVerificationResult, SlsaVerificationSummaryV1, SlsaVsaPolicy, SlsaVsaVerifier, verify_slsa_provenance_v1_at,
    verify_slsa_vsa_v1_at,
  };

  let signer = kp(186);
  let mut store = TrustStore::new();
  let kid = store.insert_with_window_and_roles(signer.public_key().clone(), Some(1_600_000_000), Some(1_800_000_000), KeyRoles::WASM_PLUGIN).unwrap();
  store.add_delegation(PathDelegation::new("acme-plugins", KeyRoles::WASM_PLUGIN, vec![kid], vec!["acme/*".into()], false).unwrap()).unwrap();

  let now = 1_700_000_500u64;
  let artifact = b"single-subject-delegated-artifact";
  let prov_policy = SlsaProvenancePolicy::new()
    .allow_builder("https://cordis.dev/builders/ci/v1")
    .allow_build_type("https://cordis.dev/build/wasm-plugin/v1")
    .require_source_uri("git+https://github.com/mustafa-phd/cordis@refs/heads/main");

  let make_prov_env = |subjects: Vec<ResourceDescriptor>| {
    let mut stmt = sample_slsa_statement(artifact);
    stmt.subject = subjects;
    let meta = stmt.predicate.run_details.metadata.as_mut().unwrap();
    meta.started_on = Some("2023-11-14T22:19:00Z".to_owned());
    meta.finished_on = Some("2023-11-14T22:20:00Z".to_owned());
    DsseEnvelope::sign_statement_deterministic(signer.secret_key(), &stmt).unwrap()
  };

  // Authorized single subject succeeds with subject_name = None.
  let ok_env = make_prov_env(vec![ResourceDescriptor::with_blake3("acme/plugin.wasm", blake3_hash(artifact))]);
  let (verified_kid, _) = verify_slsa_provenance_v1_at(&ok_env, &store, KeyRoles::WASM_PLUGIN, now, None, artifact, &prov_policy).unwrap();
  assert_eq!(verified_kid, kid);

  // Unauthorized single subject fails with UnauthorizedTargetPath on the decoded subject name.
  let unauth_env = make_prov_env(vec![ResourceDescriptor::with_blake3("other/plugin.wasm", blake3_hash(artifact))]);
  assert_eq!(
    verify_slsa_provenance_v1_at(&unauth_env, &store, KeyRoles::WASM_PLUGIN, now, None, artifact, &prov_policy),
    Err(IntegrityError::UnauthorizedTargetPath { key_id: kid, role: KeyRoles::WASM_PLUGIN, target_path: "other/plugin.wasm".into() })
  );

  // Unnamed single subject fails closed under active delegations.
  let mut unnamed_desc = ResourceDescriptor::with_blake3("acme/plugin.wasm", blake3_hash(artifact));
  unnamed_desc.name = None;
  let unnamed_env = make_prov_env(vec![unnamed_desc.clone()]);
  assert_eq!(
    verify_slsa_provenance_v1_at(&unnamed_env, &store, KeyRoles::WASM_PLUGIN, now, None, artifact, &prov_policy),
    Err(IntegrityError::UnauthorizedTargetPath { key_id: kid, role: KeyRoles::WASM_PLUGIN, target_path: String::new() })
  );

  // Multi-subject statement still requires explicit subject_name.
  let multi_env = make_prov_env(vec![ResourceDescriptor::with_blake3("acme/a.wasm", blake3_hash(artifact)), ResourceDescriptor::with_blake3("acme/b.wasm", blake3_hash(artifact))]);
  assert!(matches!(verify_slsa_provenance_v1_at(&multi_env, &store, KeyRoles::WASM_PLUGIN, now, None, artifact, &prov_policy), Err(IntegrityError::Serialization(_))));

  // Same single-subject delegation behavior for SLSA VSA.
  let make_vsa_env = |subject: ResourceDescriptor| {
    let stmt = InTotoStatement::new(
      vec![subject],
      SLSA_VSA_V1_PREDICATE_TYPE,
      SlsaVerificationSummaryV1 {
        verifier: SlsaVsaVerifier { id: "https://cordis.dev/verifiers/ci/v1".to_owned(), version: BTreeMap::new() },
        time_verified: Some("2023-11-14T22:20:00Z".to_owned()),
        resource_uri: Some("https://cordis.dev/releases/acme/plugin.wasm".to_owned()),
        policy: None,
        input_attestations: Vec::new(),
        verification_result: SlsaVerificationResult::Passed,
        verified_levels: vec!["SLSA_BUILD_LEVEL_3".to_owned()],
        dependency_levels: BTreeMap::new(),
        slsa_version: Some("1.0".to_owned()),
      },
    );
    DsseEnvelope::sign_statement_deterministic(signer.secret_key(), &stmt).unwrap()
  };
  let vsa_policy = SlsaVsaPolicy::new().allow_verifier("https://cordis.dev/verifiers/ci/v1").require_verified_level("SLSA_BUILD_LEVEL_3");
  let vsa_ok = make_vsa_env(ResourceDescriptor::with_blake3("acme/plugin.wasm", blake3_hash(artifact)));
  assert_eq!(verify_slsa_vsa_v1_at(&vsa_ok, &store, KeyRoles::WASM_PLUGIN, now, None, artifact, &vsa_policy).unwrap().0, kid);
  let vsa_unauth = make_vsa_env(ResourceDescriptor::with_blake3("other/plugin.wasm", blake3_hash(artifact)));
  assert_eq!(
    verify_slsa_vsa_v1_at(&vsa_unauth, &store, KeyRoles::WASM_PLUGIN, now, None, artifact, &vsa_policy),
    Err(IntegrityError::UnauthorizedTargetPath { key_id: kid, role: KeyRoles::WASM_PLUGIN, target_path: "other/plugin.wasm".into() })
  );
  let vsa_unnamed = make_vsa_env(unnamed_desc);
  assert_eq!(
    verify_slsa_vsa_v1_at(&vsa_unnamed, &store, KeyRoles::WASM_PLUGIN, now, None, artifact, &vsa_policy),
    Err(IntegrityError::UnauthorizedTargetPath { key_id: kid, role: KeyRoles::WASM_PLUGIN, target_path: String::new() })
  );
}

#[test]
fn slsa_provenance_rejects_future_started_on_without_finished_on() {
  use cordis_integrity::{DEFAULT_SLSA_MAX_FUTURE_SKEW_SECS, SlsaProvenancePolicy, verify_slsa_provenance_v1_at};

  let signer = kp(187);
  let mut store = TrustStore::new();
  store.insert_with_roles(signer.public_key().clone(), KeyRoles::WASM_PLUGIN).unwrap();

  let artifact = b"started-on-only-artifact";
  let started_ts = 1_767_225_660u64; // 2026-01-01T00:01:00Z
  let mut stmt = sample_slsa_statement(artifact);
  let meta = stmt.predicate.run_details.metadata.as_mut().unwrap();
  meta.started_on = Some("2026-01-01T00:01:00Z".to_owned());
  meta.finished_on = None;
  let env = DsseEnvelope::sign_statement_deterministic(signer.secret_key(), &stmt).unwrap();

  let policy = SlsaProvenancePolicy::new().allow_builder("https://cordis.dev/builders/ci/v1").allow_build_type("https://cordis.dev/build/wasm-plugin/v1");

  // Offline verify (no now_unix_secs) and boundary skew succeed.
  policy.verify(&stmt.predicate).unwrap();
  let boundary_now = started_ts - DEFAULT_SLSA_MAX_FUTURE_SKEW_SECS;
  policy.verify_at(&stmt.predicate, boundary_now).unwrap();
  verify_slsa_provenance_v1_at(&env, &store, KeyRoles::WASM_PLUGIN, boundary_now, None, artifact, &policy).unwrap();

  // Future startedOn beyond DEFAULT_SLSA_MAX_FUTURE_SKEW_SECS is rejected even with finishedOn = None.
  let too_early_now = started_ts - DEFAULT_SLSA_MAX_FUTURE_SKEW_SECS - 1;
  let policy_err = policy.verify_at(&stmt.predicate, too_early_now).unwrap_err();
  assert!(matches!(policy_err, IntegrityError::PolicyViolation(ref msg) if msg.contains("metadata.startedOn")));
  let env_err = verify_slsa_provenance_v1_at(&env, &store, KeyRoles::WASM_PLUGIN, too_early_now, None, artifact, &policy).unwrap_err();
  assert!(matches!(env_err, IntegrityError::PolicyViolation(ref msg) if msg.contains("metadata.startedOn")));
}

#[test]
fn verify_multisig_dsse_attestation_path_delegation_with_derived_subject() {
  use cordis_integrity::{
    PathDelegation, SLSA_VSA_V1_PREDICATE_TYPE, SlsaProvenancePolicy, SlsaVerificationResult, SlsaVerificationSummaryV1, SlsaVsaPolicy, SlsaVsaVerifier, verify_slsa_provenance_v1_at,
    verify_slsa_vsa_v1_at,
  };

  let key_a = kp(190);
  let key_b = kp(191);
  let untrusted = kp(192);
  let mut store = TrustStore::new();
  let kid_a = store.insert_with_window_and_roles(key_a.public_key().clone(), Some(1_600_000_000), Some(1_800_000_000), KeyRoles::WASM_PLUGIN).unwrap();
  let kid_b = store.insert_with_window_and_roles(key_b.public_key().clone(), Some(1_600_000_000), Some(1_800_000_000), KeyRoles::WASM_PLUGIN).unwrap();
  store.add_delegation(PathDelegation::new("team-a", KeyRoles::WASM_PLUGIN, vec![kid_a], vec!["plugins/team-a/*".into()], false).unwrap()).unwrap();
  store.add_delegation(PathDelegation::new("team-b", KeyRoles::WASM_PLUGIN, vec![kid_b], vec!["plugins/team-b/*".into()], false).unwrap()).unwrap();

  let now = 1_700_000_500u64;
  let artifact = b"multisig-delegated-plugin-artifact";
  let prov_policy = SlsaProvenancePolicy::new()
    .allow_builder("https://cordis.dev/builders/ci/v1")
    .allow_build_type("https://cordis.dev/build/wasm-plugin/v1")
    .require_source_uri("git+https://github.com/mustafa-phd/cordis@refs/heads/main");
  let vsa_policy = SlsaVsaPolicy::new().allow_verifier("https://cordis.dev/verifiers/ci/v1").require_verified_level("SLSA_BUILD_LEVEL_3");

  let make_prov_stmt = |subject: ResourceDescriptor| {
    let mut stmt = sample_slsa_statement(artifact);
    stmt.subject = vec![subject];
    let meta = stmt.predicate.run_details.metadata.as_mut().unwrap();
    meta.started_on = Some("2023-11-14T22:19:00Z".to_owned());
    meta.finished_on = Some("2023-11-14T22:20:00Z".to_owned());
    stmt
  };
  let make_vsa_stmt = |subject: ResourceDescriptor| {
    InTotoStatement::new(
      vec![subject],
      SLSA_VSA_V1_PREDICATE_TYPE,
      SlsaVerificationSummaryV1 {
        verifier: SlsaVsaVerifier { id: "https://cordis.dev/verifiers/ci/v1".to_owned(), version: BTreeMap::new() },
        time_verified: Some("2023-11-14T22:20:00Z".to_owned()),
        resource_uri: Some("https://cordis.dev/releases/plugins/team-b/pkg.wasm".to_owned()),
        policy: None,
        input_attestations: Vec::new(),
        verification_result: SlsaVerificationResult::Passed,
        verified_levels: vec!["SLSA_BUILD_LEVEL_3".to_owned()],
        dependency_levels: BTreeMap::new(),
        slsa_version: Some("1.0".to_owned()),
      },
    )
  };
  let cosign_stmt = |stmt_a: DsseEnvelope, stmt_b: DsseEnvelope| {
    let mut env = stmt_a;
    env.signatures.extend(stmt_b.signatures);
    env
  };

  // 1. Co-signed Provenance & VSA with [sig(Key A), sig(Key B)] for plugins/team-b/pkg.wasm:
  //    subject_name = None matches subject_name = Some(...) and returns kid_b, independent of order.
  let team_b_subject = ResourceDescriptor::with_blake3("plugins/team-b/pkg.wasm", blake3_hash(artifact));
  let prov_stmt = make_prov_stmt(team_b_subject.clone());
  let prov_a = DsseEnvelope::sign_statement_deterministic(key_a.secret_key(), &prov_stmt).unwrap();
  let prov_b = DsseEnvelope::sign_statement_deterministic(key_b.secret_key(), &prov_stmt).unwrap();
  let prov_ab = cosign_stmt(prov_a.clone(), prov_b.clone());
  let prov_ba = cosign_stmt(prov_b.clone(), prov_a.clone());

  assert_eq!(verify_slsa_provenance_v1_at(&prov_ab, &store, KeyRoles::WASM_PLUGIN, now, Some("plugins/team-b/pkg.wasm"), artifact, &prov_policy).unwrap().0, kid_b);
  assert_eq!(verify_slsa_provenance_v1_at(&prov_ab, &store, KeyRoles::WASM_PLUGIN, now, None, artifact, &prov_policy).unwrap().0, kid_b);
  assert_eq!(verify_slsa_provenance_v1_at(&prov_ba, &store, KeyRoles::WASM_PLUGIN, now, None, artifact, &prov_policy).unwrap().0, kid_b);

  let vsa_stmt = make_vsa_stmt(team_b_subject);
  let vsa_a = DsseEnvelope::sign_statement_deterministic(key_a.secret_key(), &vsa_stmt).unwrap();
  let vsa_b = DsseEnvelope::sign_statement_deterministic(key_b.secret_key(), &vsa_stmt).unwrap();
  let vsa_ab = cosign_stmt(vsa_a.clone(), vsa_b.clone());
  let vsa_ba = cosign_stmt(vsa_b.clone(), vsa_a.clone());

  assert_eq!(verify_slsa_vsa_v1_at(&vsa_ab, &store, KeyRoles::WASM_PLUGIN, now, Some("plugins/team-b/pkg.wasm"), artifact, &vsa_policy).unwrap().0, kid_b);
  assert_eq!(verify_slsa_vsa_v1_at(&vsa_ab, &store, KeyRoles::WASM_PLUGIN, now, None, artifact, &vsa_policy).unwrap().0, kid_b);
  assert_eq!(verify_slsa_vsa_v1_at(&vsa_ba, &store, KeyRoles::WASM_PLUGIN, now, None, artifact, &vsa_policy).unwrap().0, kid_b);

  // 2. Prepended differently-scoped signature DoS attempt (untrusted + Key A prepended ahead of Key B).
  let prov_untrusted = DsseEnvelope::sign_statement_deterministic(untrusted.secret_key(), &prov_stmt).unwrap();
  let mut prov_dos = prov_untrusted;
  prov_dos.signatures.extend(prov_a.signatures.clone());
  prov_dos.signatures.extend(prov_b.signatures.clone());
  assert_eq!(verify_slsa_provenance_v1_at(&prov_dos, &store, KeyRoles::WASM_PLUGIN, now, None, artifact, &prov_policy).unwrap().0, kid_b);

  let vsa_untrusted = DsseEnvelope::sign_statement_deterministic(untrusted.secret_key(), &vsa_stmt).unwrap();
  let mut vsa_dos = vsa_untrusted;
  vsa_dos.signatures.extend(vsa_a.signatures);
  vsa_dos.signatures.extend(vsa_b.signatures);
  assert_eq!(verify_slsa_vsa_v1_at(&vsa_dos, &store, KeyRoles::WASM_PLUGIN, now, None, artifact, &vsa_policy).unwrap().0, kid_b);

  // 3. Neither signer delegated to decoded subject path -> UnauthorizedTargetPath (matching Some(...)).
  let team_c_subject = ResourceDescriptor::with_blake3("plugins/team-c/pkg.wasm", blake3_hash(artifact));
  let unauth_prov_stmt = make_prov_stmt(team_c_subject.clone());
  let unauth_prov =
    cosign_stmt(DsseEnvelope::sign_statement_deterministic(key_a.secret_key(), &unauth_prov_stmt).unwrap(), DsseEnvelope::sign_statement_deterministic(key_b.secret_key(), &unauth_prov_stmt).unwrap());
  let expected_unauth = IntegrityError::UnauthorizedTargetPath { key_id: kid_a, role: KeyRoles::WASM_PLUGIN, target_path: "plugins/team-c/pkg.wasm".into() };
  assert_eq!(verify_slsa_provenance_v1_at(&unauth_prov, &store, KeyRoles::WASM_PLUGIN, now, Some("plugins/team-c/pkg.wasm"), artifact, &prov_policy).unwrap_err(), expected_unauth);
  assert_eq!(verify_slsa_provenance_v1_at(&unauth_prov, &store, KeyRoles::WASM_PLUGIN, now, None, artifact, &prov_policy).unwrap_err(), expected_unauth);

  let unauth_vsa_stmt = make_vsa_stmt(team_c_subject);
  let unauth_vsa =
    cosign_stmt(DsseEnvelope::sign_statement_deterministic(key_a.secret_key(), &unauth_vsa_stmt).unwrap(), DsseEnvelope::sign_statement_deterministic(key_b.secret_key(), &unauth_vsa_stmt).unwrap());
  assert_eq!(verify_slsa_vsa_v1_at(&unauth_vsa, &store, KeyRoles::WASM_PLUGIN, now, None, artifact, &vsa_policy).unwrap_err(), expected_unauth);

  // Corrupted second signature from authorized Key B still fails with UnauthorizedTargetPath from Key A.
  let mut bad_second_sig = prov_ab.clone();
  bad_second_sig.signatures[1].sig = "AAAA".to_owned();
  assert_eq!(
    verify_slsa_provenance_v1_at(&bad_second_sig, &store, KeyRoles::WASM_PLUGIN, now, None, artifact, &prov_policy),
    Err(IntegrityError::UnauthorizedTargetPath { key_id: kid_a, role: KeyRoles::WASM_PLUGIN, target_path: "plugins/team-b/pkg.wasm".into() })
  );

  // 4. Unnamed subject (subject.name == None): rejected under active delegations, accepted on unrestricted store.
  let mut unnamed_subject = ResourceDescriptor::with_blake3("plugins/team-b/pkg.wasm", blake3_hash(artifact));
  unnamed_subject.name = None;
  let unnamed_prov_stmt = make_prov_stmt(unnamed_subject.clone());
  let unnamed_prov = cosign_stmt(
    DsseEnvelope::sign_statement_deterministic(key_a.secret_key(), &unnamed_prov_stmt).unwrap(),
    DsseEnvelope::sign_statement_deterministic(key_b.secret_key(), &unnamed_prov_stmt).unwrap(),
  );
  let expected_unnamed = IntegrityError::UnauthorizedTargetPath { key_id: kid_a, role: KeyRoles::WASM_PLUGIN, target_path: String::new() };
  assert_eq!(verify_slsa_provenance_v1_at(&unnamed_prov, &store, KeyRoles::WASM_PLUGIN, now, None, artifact, &prov_policy).unwrap_err(), expected_unnamed);

  let unnamed_vsa_stmt = make_vsa_stmt(unnamed_subject);
  let unnamed_vsa =
    cosign_stmt(DsseEnvelope::sign_statement_deterministic(key_a.secret_key(), &unnamed_vsa_stmt).unwrap(), DsseEnvelope::sign_statement_deterministic(key_b.secret_key(), &unnamed_vsa_stmt).unwrap());
  assert_eq!(verify_slsa_vsa_v1_at(&unnamed_vsa, &store, KeyRoles::WASM_PLUGIN, now, None, artifact, &vsa_policy).unwrap_err(), expected_unnamed);

  let mut unrestricted_store = TrustStore::new();
  unrestricted_store.insert_with_window_and_roles(key_a.public_key().clone(), Some(1_600_000_000), Some(1_800_000_000), KeyRoles::WASM_PLUGIN).unwrap();
  assert_eq!(verify_slsa_provenance_v1_at(&unnamed_prov, &unrestricted_store, KeyRoles::WASM_PLUGIN, now, None, artifact, &prov_policy).unwrap().0, kid_a);
  assert_eq!(verify_slsa_vsa_v1_at(&unnamed_vsa, &unrestricted_store, KeyRoles::WASM_PLUGIN, now, None, artifact, &vsa_policy).unwrap().0, kid_a);

  // 5. Forged/unauthenticated malformed-JSON payload is rejected before JSON decoding.
  let forged_env = DsseEnvelope::sign_deterministic(untrusted.secret_key(), IN_TOTO_PAYLOAD_TYPE, b"not-valid-json{{{").unwrap();
  let untrusted_kid = untrusted.public_key().key_id();
  assert_eq!(verify_slsa_provenance_v1_at(&forged_env, &store, KeyRoles::WASM_PLUGIN, now, None, artifact, &prov_policy), Err(IntegrityError::UntrustedKey(untrusted_kid)));
  assert_eq!(verify_slsa_vsa_v1_at(&forged_env, &store, KeyRoles::WASM_PLUGIN, now, None, artifact, &vsa_policy), Err(IntegrityError::UntrustedKey(untrusted_kid)));

  let mut tampered_env = DsseEnvelope::sign_deterministic(key_a.secret_key(), IN_TOTO_PAYLOAD_TYPE, b"{\"valid\":true}").unwrap();
  tampered_env.payload = "bm90LXZhbGlkLWpzb257e3s=".to_owned();
  assert_eq!(verify_slsa_provenance_v1_at(&tampered_env, &store, KeyRoles::WASM_PLUGIN, now, None, artifact, &prov_policy), Err(IntegrityError::VerificationFailed));
  assert_eq!(verify_slsa_vsa_v1_at(&tampered_env, &store, KeyRoles::WASM_PLUGIN, now, None, artifact, &vsa_policy), Err(IntegrityError::VerificationFailed));

  // 6. Ledger-anchored callers inherit the fix automatically.
  #[cfg(feature = "ledger")]
  {
    use cordis_integrity::{IntegrityLedger, anchor_verified_slsa_provenance, anchor_verified_slsa_vsa};
    let mut ledger = IntegrityLedger::new();
    let (p_kid, _, e0) = anchor_verified_slsa_provenance(&mut ledger, &prov_ab, &store, KeyRoles::WASM_PLUGIN, now, None, artifact, &prov_policy).unwrap();
    assert_eq!(p_kid, kid_b);
    assert_eq!(e0.seq, 0);
    let (v_kid, _, e1) = anchor_verified_slsa_vsa(&mut ledger, &vsa_ab, &store, KeyRoles::WASM_PLUGIN, now, None, artifact, &vsa_policy).unwrap();
    assert_eq!(v_kid, kid_b);
    assert_eq!(e1.seq, 1);
  }
}

#[test]
fn dsse_cosigning_and_m_of_n_threshold_verification() {
  use cordis_integrity::PathDelegation;

  let (k1, k2, k3, wrong_role_kp, expired_kp, rogue_kp) = (kp(140), kp(141), kp(142), kp(143), kp(144), kp(145));
  let (id1, id2, id3) = (k1.public_key().key_id(), k2.public_key().key_id(), k3.public_key().key_id());
  let payload = b"{\"release\":\"cordis-1.0.0\"}";

  // 1. Co-signing via sign_deterministic + add_signature_deterministic matches sign_multi_deterministic.
  let mut env = DsseEnvelope::sign_deterministic(k1.secret_key(), "application/json", payload).unwrap();
  env.add_signature_deterministic(k2.secret_key()).unwrap();
  env.add_signature_deterministic(k3.secret_key()).unwrap();
  let env_multi = DsseEnvelope::sign_multi_deterministic(&[k1.secret_key(), k2.secret_key(), k3.secret_key()], "application/json", payload).unwrap();
  assert_eq!(env, env_multi);
  assert_eq!(env.signatures.len(), 3);

  // Randomized sign_multi & add_signature also work.
  let mut env_rand = DsseEnvelope::sign_multi(&[k1.secret_key(), k2.secret_key()], "application/json", payload).unwrap();
  env_rand.add_signature(k3.secret_key()).unwrap();
  let (rand_signers, rand_payload) = env_rand.verify_with_keys_threshold(&[k1.public_key(), k2.public_key(), k3.public_key()], 3).unwrap();
  assert_eq!(rand_signers, vec![id1, id2, id3]);
  assert_eq!(rand_payload, payload);

  // sign_statement_multi_deterministic signs an in-toto statement with multiple keys.
  let stmt = sample_slsa_statement(b"multi-signed-artifact");
  let stmt_env = DsseEnvelope::sign_statement_multi_deterministic(&[k1.secret_key(), k2.secret_key()], &stmt).unwrap();
  assert_eq!(stmt_env.signatures.len(), 2);
  let (stmt_signers, _) = stmt_env.verify_with_keys_threshold(&[k1.public_key(), k2.public_key()], 2).unwrap();
  assert_eq!(stmt_signers, vec![id1, id2]);

  // Duplicate signer rejected during co-signing (including mixed-case hex keyid) and sign_multi.
  assert!(matches!(env.add_signature_deterministic(k2.secret_key()), Err(IntegrityError::PolicyViolation(_))));
  let mut upper_env = DsseEnvelope::sign_deterministic(k1.secret_key(), "application/json", payload).unwrap();
  upper_env.signatures[0].keyid = upper_env.signatures[0].keyid.to_ascii_uppercase();
  assert!(matches!(upper_env.add_signature_deterministic(k1.secret_key()), Err(IntegrityError::PolicyViolation(_))));
  assert!(matches!(DsseEnvelope::sign_multi_deterministic(&[k1.secret_key(), k1.secret_key()], "application/json", payload), Err(IntegrityError::PolicyViolation(_))));
  assert!(matches!(DsseEnvelope::sign_multi_deterministic(&[], "application/json", payload), Err(IntegrityError::PolicyViolation(_))));

  // 2. Explicit key-set threshold verification: 2-of-3, 3-of-3, duplicate rejection, and tamper fault tolerance.
  let (s2, p2) = env.verify_with_keys_threshold(&[k1.public_key(), k2.public_key(), k3.public_key()], 2).unwrap();
  assert_eq!(s2, vec![id1, id2]);
  assert_eq!(p2, payload);

  let (s3, _) = env.verify_with_keys_threshold(&[k1.public_key(), k2.public_key(), k3.public_key()], 3).unwrap();
  assert_eq!(s3, vec![id1, id2, id3]);

  // Duplicate signatures from the same key (even with different hex casing) MUST NOT satisfy threshold=2.
  let mut dup_env = DsseEnvelope::sign_deterministic(k1.secret_key(), "application/json", payload).unwrap();
  let mut dup_sig = dup_env.signatures[0].clone();
  dup_sig.keyid = dup_sig.keyid.to_ascii_uppercase();
  dup_env.signatures.push(dup_sig);
  assert_eq!(dup_env.verify_with_keys_threshold(&[k1.public_key(), k1.public_key()], 2), Err(IntegrityError::DsseThresholdNotMet { threshold: 2, valid_signatures: 1 }));

  // Tampering one signature leaves 2 valid signers: 2-of-3 succeeds, 3-of-3 fails with valid_signatures=2.
  let mut one_bad = env.clone();
  one_bad.signatures[1].sig = "AAAA".to_owned();
  let (s_ft, _) = one_bad.verify_with_keys_threshold(&[k1.public_key(), k2.public_key(), k3.public_key()], 2).unwrap();
  assert_eq!(s_ft, vec![id1, id3]);
  assert_eq!(one_bad.verify_with_keys_threshold(&[k1.public_key(), k2.public_key(), k3.public_key()], 3), Err(IntegrityError::DsseThresholdNotMet { threshold: 3, valid_signatures: 2 }));

  // Prepending a forged signature with k1's keyid does not DoS k1's genuine signature later in the list.
  let mut forged_first = DsseEnvelope::sign_deterministic(k1.secret_key(), "application/json", payload).unwrap();
  forged_first.signatures.insert(0, DsseSignature { keyid: id1.to_hex(), sig: "AAAA".to_owned() });
  let (s_recovered, _) = forged_first.verify_with_keys_threshold(&[k1.public_key()], 1).unwrap();
  assert_eq!(s_recovered, vec![id1]);

  // Invalid thresholds (0, > MAX_DSSE_SIGNATURES) and empty signatures fail closed.
  assert!(matches!(env.verify_with_keys_threshold(&[k1.public_key()], 0), Err(IntegrityError::PolicyViolation(_))));
  assert!(matches!(env.verify_with_keys_threshold(&[k1.public_key()], MAX_DSSE_SIGNATURES + 1), Err(IntegrityError::PolicyViolation(_))));
  let mut empty_sigs = env.clone();
  empty_sigs.signatures.clear();
  assert_eq!(empty_sigs.verify_with_keys_threshold(&[k1.public_key()], 1), Err(IntegrityError::DsseThresholdNotMet { threshold: 1, valid_signatures: 0 }));

  // Backward compatibility: single-signer verify_with_key still works on multi-signed envelopes.
  assert_eq!(env.verify_with_key(k2.public_key()).unwrap(), payload);
  assert_eq!(env.verify_with_key(rogue_kp.public_key()), Err(IntegrityError::VerificationFailed));

  // 3. TrustStore threshold verification with roles, validity windows, revocation, and path delegations.
  let mut store = TrustStore::new();
  store.insert_with_window_and_roles(k1.public_key().clone(), Some(100), Some(10_000), KeyRoles::WASM_PLUGIN).unwrap();
  store.insert_with_window_and_roles(k2.public_key().clone(), Some(100), Some(10_000), KeyRoles::WASM_PLUGIN).unwrap();
  store.insert_with_window_and_roles(k3.public_key().clone(), Some(100), Some(10_000), KeyRoles::WASM_PLUGIN).unwrap();
  store.insert_with_window_and_roles(wrong_role_kp.public_key().clone(), Some(100), Some(10_000), KeyRoles::CHECKPOINT).unwrap();
  store.insert_with_window_and_roles(expired_kp.public_key().clone(), Some(100), Some(500), KeyRoles::WASM_PLUGIN).unwrap();

  let (ts_signers, ts_payload) = env.verify_with_trust_store_threshold_at(&store, KeyRoles::WASM_PLUGIN, 3, 1_000).unwrap();
  assert_eq!(ts_signers, vec![id1, id2, id3]);
  assert_eq!(ts_payload, payload);

  // Wrong-role, expired, and untrusted signers do not count toward threshold.
  let mixed_env = DsseEnvelope::sign_multi_deterministic(&[k1.secret_key(), wrong_role_kp.secret_key(), expired_kp.secret_key(), rogue_kp.secret_key()], "application/json", payload).unwrap();
  assert_eq!(mixed_env.verify_with_trust_store_threshold_at(&store, KeyRoles::WASM_PLUGIN, 2, 1_000), Err(IntegrityError::DsseThresholdNotMet { threshold: 2, valid_signatures: 1 }));
  let (mixed_ok, _) = mixed_env.verify_with_trust_store_threshold_at(&store, KeyRoles::WASM_PLUGIN, 1, 1_000).unwrap();
  assert_eq!(mixed_ok, vec![id1]);

  // Revoking k3 leaves 2 valid authorized signers: 2-of-3 passes, 3-of-3 fails.
  store.revoke(id3);
  let (rev_signers, _) = env.verify_with_trust_store_threshold_at(&store, KeyRoles::WASM_PLUGIN, 2, 1_000).unwrap();
  assert_eq!(rev_signers, vec![id1, id2]);
  assert_eq!(env.verify_with_trust_store_threshold_at(&store, KeyRoles::WASM_PLUGIN, 3, 1_000), Err(IntegrityError::DsseThresholdNotMet { threshold: 3, valid_signatures: 2 }));

  // Single-signature threshold=1 preserves specific TrustStore error variant (RevokedKey).
  let single_revoked = DsseEnvelope::sign_deterministic(k3.secret_key(), "application/json", payload).unwrap();
  assert_eq!(single_revoked.verify_with_trust_store_threshold_at(&store, KeyRoles::WASM_PLUGIN, 1, 1_000), Err(IntegrityError::RevokedKey(id3)));

  // Path delegation enforcement with threshold: only k1 is delegated for plugins/acme/*, while both k1 and k2 are delegated for plugins/shared/*.
  store.add_delegation(PathDelegation::new("acme", KeyRoles::WASM_PLUGIN, vec![id1], vec!["plugins/acme/*".into()], true).unwrap()).unwrap();
  store.add_delegation(PathDelegation::new("shared", KeyRoles::WASM_PLUGIN, vec![id1, id2], vec!["plugins/shared/*".into()], true).unwrap()).unwrap();
  assert_eq!(
    env.verify_with_trust_store_for_role_and_path_threshold_at(&store, KeyRoles::WASM_PLUGIN, Some("plugins/acme/app.wasm"), 2, 1_000),
    Err(IntegrityError::DsseThresholdNotMet { threshold: 2, valid_signatures: 1 })
  );
  let (shared_signers, _) = env.verify_with_trust_store_for_role_and_path_threshold_at(&store, KeyRoles::WASM_PLUGIN, Some("plugins/shared/app.wasm"), 2, 1_000).unwrap();
  assert_eq!(shared_signers, vec![id1, id2]);

  // Duplicate signature from k1 cannot satisfy TrustStore threshold=2.
  assert_eq!(
    dup_env.verify_with_trust_store_for_role_and_path_threshold_at(&store, KeyRoles::WASM_PLUGIN, Some("plugins/acme/app.wasm"), 2, 1_000),
    Err(IntegrityError::DsseThresholdNotMet { threshold: 2, valid_signatures: 1 })
  );
}
