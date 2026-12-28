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
