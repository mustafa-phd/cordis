use crate::common::kp;
use cordis_integrity::codec::encode_postcard;
use cordis_integrity::{
  Blake3Hash, DelegatedRole, IntegrityError, KeyRoles, MlDsa65Keypair, PathDelegation, RootCounterSignature, SignedEnvelope, SignedSnapshotMeta, SignedTargetsMeta, SignedTimestampMeta,
  SignedTrustStoreUpdate, SnapshotEntry, SnapshotMeta, TUF_SNAPSHOT_VERSION, TUF_TARGETS_ROLE, TUF_TARGETS_VERSION, TUF_TIMESTAMP_VERSION, TargetEntry, TargetsDelegations, TargetsMeta,
  TargetsSignature, TimestampMeta, TrustStore, TrustStoreUpdate, TufMetadataState, TufTargetsVerifier, blake3_hash, sha256_bytes,
};

fn build_tuf_store(ts_kp: &MlDsa65Keypair, snap_kp: &MlDsa65Keypair) -> TrustStore {
  let mut store = TrustStore::new();
  store.insert_with_window_and_roles(ts_kp.public_key().clone(), Some(100), Some(10_000), KeyRoles::TIMESTAMP).unwrap();
  store.insert_with_window_and_roles(snap_kp.public_key().clone(), Some(100), Some(10_000), KeyRoles::SNAPSHOT).unwrap();
  store
}

fn sign_pair(ts_kp: &MlDsa65Keypair, snap_kp: &MlDsa65Keypair, ts_ver: u64, ts_exp: u64, snap_ver: u64, snap_exp: u64, entries: Vec<SnapshotEntry>) -> (Vec<u8>, Vec<u8>) {
  let snap_meta = SnapshotMeta::new(snap_ver, snap_exp, entries).unwrap();
  let signed_snap = SnapshotMeta::sign_deterministic(snap_kp.secret_key(), snap_meta).unwrap();
  let snap_bytes = signed_snap.to_postcard().unwrap();
  let ts_meta = TimestampMeta::for_snapshot_bytes(ts_ver, ts_exp, snap_ver, &snap_bytes);
  let signed_ts = TimestampMeta::sign_deterministic(ts_kp.secret_key(), ts_meta).unwrap();
  let ts_bytes = signed_ts.to_postcard().unwrap();
  (ts_bytes, snap_bytes)
}

#[test]
fn path_delegation_rejects_timestamp_and_snapshot_roles_via_api_and_wire() {
  let (root_kp, ts_kp, snap_kp, op_kp) = (kp(201), kp(202), kp(203), kp(204));
  let mut store = TrustStore::new();
  store.insert_with_roles(root_kp.public_key().clone(), KeyRoles::ROOT).unwrap();
  let ts_id = store.insert_with_roles(ts_kp.public_key().clone(), KeyRoles::TIMESTAMP).unwrap();
  let snap_id = store.insert_with_roles(snap_kp.public_key().clone(), KeyRoles::SNAPSHOT).unwrap();
  let op_id = store.insert_with_roles(op_kp.public_key().clone(), KeyRoles::OPERATIONAL).unwrap();

  let forbidden = [KeyRoles::TIMESTAMP, KeyRoles::SNAPSHOT, KeyRoles::TIMESTAMP | KeyRoles::WASM_PLUGIN, KeyRoles::SNAPSHOT | KeyRoles::CHECKPOINT, KeyRoles::TIMESTAMP | KeyRoles::SNAPSHOT];
  for roles in forbidden {
    assert!(matches!(PathDelegation::new("forbid-pat", roles, vec![op_id], vec!["acme/*".into()], false), Err(IntegrityError::PolicyViolation(_))));
    assert!(matches!(PathDelegation::new_hash_prefixes("forbid-hash", roles, vec![op_id], vec!["ab".into()], false), Err(IntegrityError::PolicyViolation(_))));
    let raw = PathDelegation { name: "forbid-raw".to_owned(), roles, key_ids: vec![ts_id, snap_id], path_patterns: vec!["acme/*".to_owned()], path_hash_prefixes: Vec::new(), terminating: false };
    assert!(matches!(store.add_delegation(raw), Err(IntegrityError::PolicyViolation(_))));
  }

  let keys = vec![root_kp.public_key().clone()];
  let empty_rev = Vec::<Blake3Hash>::new();
  let wins = vec![(None::<u64>, None::<u64>)];
  let roles = vec![KeyRoles::ROOT.bits()];
  let empty_names = Vec::<(Blake3Hash, String)>::new();
  let empty_prefixes = Vec::<String>::new();
  for forbidden_roles in forbidden {
    let wire = encode_postcard(&(
      &keys,
      &empty_rev,
      &wins,
      0u64,
      &roles,
      &empty_names,
      vec![("forbid-wire".to_owned(), forbidden_roles.bits(), vec![op_id], vec!["acme/*".to_owned()], empty_prefixes.clone(), false)],
      1u32,
    ))
    .unwrap();
    assert!(matches!(TrustStore::from_postcard(&wire), Err(IntegrityError::PolicyViolation(_))));
  }

  // TrustStore round-trip with TIMESTAMP and SNAPSHOT keys preserves roles and validity windows.
  let store_bytes = store.to_postcard().unwrap();
  let decoded = TrustStore::from_postcard(&store_bytes).unwrap();
  assert_eq!(decoded.roles(&ts_id), Some(KeyRoles::TIMESTAMP));
  assert_eq!(decoded.roles(&snap_id), Some(KeyRoles::SNAPSHOT));
}

#[test]
fn tuf_timestamp_and_snapshot_verify_advance_and_o1_lookup() {
  let (ts_kp, snap_kp) = (kp(205), kp(206));
  let store = build_tuf_store(&ts_kp, &snap_kp);

  let plugin_a_bytes = b"targets-role-a-v1";
  let plugin_b_bytes = b"targets-role-b-v2";
  let entry_a = SnapshotEntry::new("plugins/acme", 1, Some(plugin_a_bytes.len() as u64), Some(blake3_hash(plugin_a_bytes))).unwrap();
  let entry_b = SnapshotEntry::new("plugins/beta", 2, Some(plugin_b_bytes.len() as u64), Some(blake3_hash(plugin_b_bytes))).unwrap();

  // Pass entries unsorted to SnapshotMeta::new; it sorts canonically.
  let (ts_bytes_1, snap_bytes_1) = sign_pair(&ts_kp, &snap_kp, 1, 2_000, 1, 5_000, vec![entry_b.clone(), entry_a.clone()]);

  let mut state = TufMetadataState::new();
  let verified_1 = state.verify_and_advance_at(&store, &ts_bytes_1, &snap_bytes_1, 1_000).unwrap();
  assert_eq!(verified_1.timestamp_key_id(), ts_kp.public_key().key_id());
  assert_eq!(verified_1.snapshot_key_id(), snap_kp.public_key().key_id());
  assert_eq!(verified_1.snapshot_version(), 1);
  assert_eq!(verified_1.snapshot_expires_at(), 5_000);
  assert_eq!(verified_1.len(), 2);
  assert!(!verified_1.is_empty());
  assert_eq!(verified_1.get("plugins/acme"), Some(&entry_a));
  assert_eq!(verified_1.get("plugins/beta"), Some(&entry_b));
  assert_eq!(verified_1.get("plugins/missing"), None);

  // O(1) target role verification succeeds with matching version, length, and BLAKE3 digest.
  assert_eq!(verified_1.verify_target_role("plugins/acme", 1, Some(plugin_a_bytes)).unwrap(), &entry_a);
  assert!(
    matches!(verified_1.verify_target_role("plugins/acme", 0, None), Err(IntegrityError::TargetRoleRollback { target_role, current_version: 1, incoming_version: 0 }) if target_role == "plugins/acme")
  );
  assert!(matches!(verified_1.verify_target_role("plugins/acme", 2, None), Err(IntegrityError::PolicyViolation(_))));
  assert!(matches!(verified_1.verify_target_role("plugins/acme", 1, Some(b"short")), Err(IntegrityError::InvalidLength { .. })));
  assert!(matches!(verified_1.verify_target_role("plugins/acme", 1, Some(b"targets-role-a-vX")), Err(IntegrityError::DigestMismatch { .. })));
  assert!(matches!(verified_1.verify_target_role("plugins/unknown", 1, None), Err(IntegrityError::PolicyViolation(_))));

  // State advanced and round-trips through bounded canonical postcard.
  assert_eq!(state.timestamp_version, 1);
  assert_eq!(state.snapshot_version, 1);
  assert_eq!(state.target_role_versions.get("plugins/acme"), Some(&1));
  assert_eq!(state.target_role_versions.get("plugins/beta"), Some(&2));
  let state_bytes = state.to_postcard().unwrap();
  assert_eq!(TufMetadataState::from_postcard(&state_bytes).unwrap(), state);

  // Monotonic update advancing versions and adding a new target role succeeds.
  let entry_a_v2 = SnapshotEntry::new("plugins/acme", 2, None, None).unwrap();
  let entry_c_v1 = SnapshotEntry::new("plugins/gamma", 1, None, None).unwrap();
  let (ts_bytes_2, snap_bytes_2) = sign_pair(&ts_kp, &snap_kp, 2, 3_000, 2, 6_000, vec![entry_a_v2.clone(), entry_b.clone(), entry_c_v1.clone()]);
  let verified_2 = state.verify_and_advance_at(&store, &ts_bytes_2, &snap_bytes_2, 1_500).unwrap();
  assert_eq!(verified_2.len(), 3);
  assert_eq!(state.timestamp_version, 2);
  assert_eq!(state.snapshot_version, 2);
  assert_eq!(state.target_role_versions.get("plugins/acme"), Some(&2));
  assert_eq!(state.target_role_versions.get("plugins/gamma"), Some(&1));
}

#[test]
fn tuf_rejects_expiry_rollbacks_mismatches_and_wrong_roles() {
  let (ts_kp, snap_kp, root_kp, wasm_kp, cp_kp) = (kp(207), kp(208), kp(209), kp(210), kp(211));
  let mut store = build_tuf_store(&ts_kp, &snap_kp);
  store.insert_with_window_and_roles(root_kp.public_key().clone(), Some(100), Some(10_000), KeyRoles::ROOT).unwrap();
  store.insert_with_window_and_roles(wasm_kp.public_key().clone(), Some(100), Some(10_000), KeyRoles::WASM_PLUGIN).unwrap();
  store.insert_with_window_and_roles(cp_kp.public_key().clone(), Some(100), Some(10_000), KeyRoles::CHECKPOINT).unwrap();

  let e1 = SnapshotEntry::new("targets/core", 5, None, None).unwrap();
  let e2 = SnapshotEntry::new("targets/extra", 3, None, None).unwrap();
  let (ts_bytes, snap_bytes) = sign_pair(&ts_kp, &snap_kp, 10, 2_000, 7, 3_000, vec![e1.clone(), e2.clone()]);

  let mut state = TufMetadataState::new();
  state.verify_and_advance_at(&store, &ts_bytes, &snap_bytes, 1_500).unwrap();
  let saved_state = state.clone();

  // 1. Expired Timestamp metadata.
  assert_eq!(state.verify_and_advance_at(&store, &ts_bytes, &snap_bytes, 2_001), Err(IntegrityError::TimestampExpired { version: 10, expires_at: 2_000, now: 2_001 }));

  // 2. Expired Snapshot metadata (with fresh Timestamp).
  let (ts_fresh, snap_expired) = sign_pair(&ts_kp, &snap_kp, 11, 5_000, 8, 2_500, vec![e1.clone(), e2.clone()]);
  assert_eq!(state.verify_and_advance_at(&store, &ts_fresh, &snap_expired, 2_501), Err(IntegrityError::SnapshotExpired { version: 8, expires_at: 2_500, now: 2_501 }));

  // 3. Timestamp version rollback.
  let (ts_old, snap_ok) = sign_pair(&ts_kp, &snap_kp, 9, 5_000, 8, 5_000, vec![e1.clone(), e2.clone()]);
  assert_eq!(state.verify_and_advance_at(&store, &ts_old, &snap_ok, 1_500), Err(IntegrityError::TimestampRollback { current_version: 10, incoming_version: 9 }));

  // 4. Snapshot version rollback.
  let (ts_snap_old, snap_old) = sign_pair(&ts_kp, &snap_kp, 11, 5_000, 6, 5_000, vec![e1.clone(), e2.clone()]);
  assert_eq!(state.verify_and_advance_at(&store, &ts_snap_old, &snap_old, 1_500), Err(IntegrityError::SnapshotRollback { current_version: 7, incoming_version: 6 }));

  // 5. Snapshot length mismatch.
  let mut snap_extra = snap_bytes.clone();
  snap_extra.push(0x00);
  assert_eq!(state.verify_and_advance_at(&store, &ts_bytes, &snap_extra, 1_500), Err(IntegrityError::SnapshotLengthMismatch { expected: snap_bytes.len() as u64, actual: snap_extra.len() as u64 }));

  // 6. Snapshot BLAKE3 digest mismatch (same length, flipped byte).
  let mut snap_flipped = snap_bytes.clone();
  snap_flipped[0] ^= 0xFF;
  assert!(matches!(state.verify_and_advance_at(&store, &ts_bytes, &snap_flipped, 1_500), Err(IntegrityError::SnapshotDigestMismatch { .. })));

  // 7. Snapshot version mismatch against Timestamp's pinned snapshot_version.
  let snap_v8 = SnapshotMeta::sign_deterministic(snap_kp.secret_key(), SnapshotMeta::new(8, 5_000, vec![e1.clone(), e2.clone()]).unwrap()).unwrap().to_postcard().unwrap();
  let ts_pins_v9 = TimestampMeta::sign_deterministic(ts_kp.secret_key(), TimestampMeta::for_snapshot_bytes(11, 5_000, 9, &snap_v8)).unwrap().to_postcard().unwrap();
  assert_eq!(state.verify_and_advance_at(&store, &ts_pins_v9, &snap_v8, 1_500), Err(IntegrityError::SnapshotVersionMismatch { expected: 9, actual: 8 }));

  // 8. Target role version rollback.
  let e1_rolled = SnapshotEntry::new("targets/core", 4, None, None).unwrap();
  let (ts_tr_roll, snap_tr_roll) = sign_pair(&ts_kp, &snap_kp, 11, 5_000, 8, 5_000, vec![e1_rolled, e2.clone()]);
  assert_eq!(
    state.verify_and_advance_at(&store, &ts_tr_roll, &snap_tr_roll, 1_500),
    Err(IntegrityError::TargetRoleRollback { target_role: "targets/core".to_owned(), current_version: 5, incoming_version: 4 })
  );

  // 9. Target role omission (rollback-by-omission).
  let (ts_tr_omit, snap_tr_omit) = sign_pair(&ts_kp, &snap_kp, 11, 5_000, 8, 5_000, vec![e1.clone()]);
  assert_eq!(
    state.verify_and_advance_at(&store, &ts_tr_omit, &snap_tr_omit, 1_500),
    Err(IntegrityError::TargetRoleRollback { target_role: "targets/extra".to_owned(), current_version: 3, incoming_version: 0 })
  );

  // 10. Unauthorized signer roles for Timestamp (SNAPSHOT, ROOT, WASM_PLUGIN, CHECKPOINT).
  for wrong_kp in [&snap_kp, &root_kp, &wasm_kp, &cp_kp] {
    let bad_ts = TimestampMeta::sign_deterministic(wrong_kp.secret_key(), TimestampMeta::for_snapshot_bytes(11, 5_000, 7, &snap_bytes)).unwrap().to_postcard().unwrap();
    assert!(matches!(
      state.verify_and_advance_at(&store, &bad_ts, &snap_bytes, 1_500),
      Err(IntegrityError::UnauthorizedRole { required, .. }) if required == KeyRoles::TIMESTAMP
    ));
  }

  // 11. Unauthorized signer roles for Snapshot (TIMESTAMP, ROOT, WASM_PLUGIN, CHECKPOINT).
  for wrong_kp in [&ts_kp, &root_kp, &wasm_kp, &cp_kp] {
    let bad_snap = SnapshotMeta::sign_deterministic(wrong_kp.secret_key(), SnapshotMeta::new(8, 5_000, vec![e1.clone(), e2.clone()]).unwrap()).unwrap().to_postcard().unwrap();
    let ts_for_bad = TimestampMeta::sign_deterministic(ts_kp.secret_key(), TimestampMeta::for_snapshot_bytes(11, 5_000, 8, &bad_snap)).unwrap().to_postcard().unwrap();
    assert!(matches!(
      state.verify_and_advance_at(&store, &ts_for_bad, &bad_snap, 1_500),
      Err(IntegrityError::UnauthorizedRole { required, .. }) if required == KeyRoles::SNAPSHOT
    ));
  }

  // State must remain completely unchanged after all failed verifications.
  assert_eq!(state, saved_state);
}

#[test]
fn tuf_canonical_bounded_postcard_decoding_rejects_malformed_inputs() {
  let (ts_kp, snap_kp) = (kp(212), kp(213));
  let e_a = SnapshotEntry::new("alpha", 1, None, None).unwrap();
  let e_b = SnapshotEntry::new("beta", 1, None, None).unwrap();

  let (ts_bytes, snap_bytes) = sign_pair(&ts_kp, &snap_kp, 1, 2_000, 1, 2_000, vec![e_a.clone(), e_b.clone()]);

  // Valid round-trip.
  let decoded_ts: SignedTimestampMeta = TimestampMeta::from_postcard(&ts_bytes).unwrap();
  assert_eq!(decoded_ts.version, TUF_TIMESTAMP_VERSION);
  let decoded_snap: SignedSnapshotMeta = SnapshotMeta::from_postcard(&snap_bytes).unwrap();
  assert_eq!(decoded_snap.version, TUF_SNAPSHOT_VERSION);

  // Trailing bytes rejected before signature verification.
  let mut ts_trailing = ts_bytes.clone();
  ts_trailing.push(0xAA);
  assert!(matches!(TimestampMeta::from_postcard(&ts_trailing), Err(IntegrityError::Serialization(_))));

  let mut snap_trailing = snap_bytes.clone();
  snap_trailing.push(0xBB);
  assert!(matches!(SnapshotMeta::from_postcard(&snap_trailing), Err(IntegrityError::Serialization(_))));

  // Oversized payloads rejected.
  assert!(matches!(TimestampMeta::from_postcard_with_max_bytes(&ts_bytes, 16), Err(IntegrityError::LimitExceeded { .. })));
  assert!(matches!(SnapshotMeta::from_postcard_with_max_bytes(&snap_bytes, 16), Err(IntegrityError::LimitExceeded { .. })));

  // Out-of-order entries in raw postcard Snapshot rejected.
  let unsorted_body = SnapshotMeta { version: 1, expires_at: 2_000, entries: vec![e_b.clone(), e_a.clone()] };
  let unsorted_env = SignedEnvelope::sign_deterministic(snap_kp.secret_key(), TUF_SNAPSHOT_VERSION, unsorted_body, SnapshotMeta::signing_payload, b"cordis:integrity:tuf-snapshot:v1").unwrap();
  let unsorted_bytes = unsorted_env.to_postcard().unwrap();
  assert!(matches!(SnapshotMeta::from_postcard(&unsorted_bytes), Err(IntegrityError::Serialization(m)) if m.contains("out-of-order")));

  // Duplicate entries in raw postcard Snapshot rejected.
  let dup_body = SnapshotMeta { version: 1, expires_at: 2_000, entries: vec![e_a.clone(), e_a.clone()] };
  let dup_env = SignedEnvelope::sign_deterministic(snap_kp.secret_key(), TUF_SNAPSHOT_VERSION, dup_body, SnapshotMeta::signing_payload, b"cordis:integrity:tuf-snapshot:v1").unwrap();
  let dup_bytes = dup_env.to_postcard().unwrap();
  assert!(matches!(SnapshotMeta::from_postcard(&dup_bytes), Err(IntegrityError::Serialization(m)) if m.contains("duplicate")));

  // SnapshotMeta::new also rejects duplicate roles.
  assert!(matches!(SnapshotMeta::new(1, 2_000, vec![e_a.clone(), e_a]), Err(IntegrityError::Serialization(m)) if m.contains("duplicate")));

  // Empty and control-char target roles rejected.
  assert!(matches!(SnapshotEntry::new("", 1, None, None), Err(IntegrityError::Serialization(_))));
  assert!(matches!(SnapshotEntry::new("bad\nrole", 1, None, None), Err(IntegrityError::Serialization(_))));

  // State trailing bytes rejected.
  let state_bytes = TufMetadataState::new().to_postcard().unwrap();
  let mut state_trailing = state_bytes.clone();
  state_trailing.push(0xCC);
  assert!(matches!(TufMetadataState::from_postcard(&state_trailing), Err(IntegrityError::Serialization(_))));
}

#[test]
fn tuf_pins_digests_against_equal_version_equivocation_and_allows_idempotent_replay() {
  let (ts_kp, snap_kp) = (kp(214), kp(215));
  let store = build_tuf_store(&ts_kp, &snap_kp);

  let payload_a = b"targets-payload-authentic-v1";
  let payload_evil = b"targets-payload-equivocated!";
  let entry_good = SnapshotEntry::new("targets", 1, Some(payload_a.len() as u64), Some(blake3_hash(payload_a))).unwrap();
  let entry_evil = SnapshotEntry::new("targets", 1, Some(payload_evil.len() as u64), Some(blake3_hash(payload_evil))).unwrap();

  let (ts_v5, snap_v5) = sign_pair(&ts_kp, &snap_kp, 5, 2_000, 5, 3_000, vec![entry_good]);
  let mut state = TufMetadataState::new();
  state.verify_and_advance_at(&store, &ts_v5, &snap_v5, 1_000).unwrap();
  assert_eq!(state.timestamp_blake3, Some(blake3_hash(&ts_v5)));
  assert_eq!(state.snapshot_blake3, Some(blake3_hash(&snap_v5)));
  let saved_state = state.clone();

  // 1. Idempotent replay of identical signed bytes succeeds.
  let replayed = state.verify_and_advance_at(&store, &ts_v5, &snap_v5, 1_200).unwrap();
  assert_eq!(replayed.snapshot_version(), 5);
  assert_eq!(state, saved_state);

  // 2. Equal-version Timestamp equivocation (same ts_ver=5, different payload/expiry) is rejected.
  let (ts_v5_equiv, snap_v5_equiv) = sign_pair(&ts_kp, &snap_kp, 5, 2_500, 5, 3_000, vec![entry_evil.clone()]);
  assert!(matches!(
    state.verify_and_advance_at(&store, &ts_v5_equiv, &snap_v5_equiv, 1_200),
    Err(IntegrityError::DigestMismatch { label, expected, actual })
      if label == "TUF timestamp metadata" && expected == blake3_hash(&ts_v5) && actual == blake3_hash(&ts_v5_equiv)
  ));
  assert_eq!(state, saved_state);

  // 3. Equal-version Snapshot equivocation (newer ts_ver=6, same snap_ver=5, swapped targets hash) is rejected.
  let (ts_v6_equiv_snap, snap_v5_swapped) = sign_pair(&ts_kp, &snap_kp, 6, 2_500, 5, 3_000, vec![entry_evil]);
  assert!(matches!(
    state.verify_and_advance_at(&store, &ts_v6_equiv_snap, &snap_v5_swapped, 1_200),
    Err(IntegrityError::SnapshotDigestMismatch { expected, actual })
      if expected == blake3_hash(&snap_v5) && actual == blake3_hash(&snap_v5_swapped)
  ));
  assert_eq!(state, saved_state);

  // 4. Fresh Timestamp (ts_ver=6) pinning the exact same Snapshot bytes at snap_ver=5 succeeds.
  let ts_v6_same_snap = TimestampMeta::sign_deterministic(ts_kp.secret_key(), TimestampMeta::for_snapshot_bytes(6, 2_500, 5, &snap_v5)).unwrap().to_postcard().unwrap();
  state.verify_and_advance_at(&store, &ts_v6_same_snap, &snap_v5, 1_200).unwrap();
  assert_eq!(state.timestamp_version, 6);
  assert_eq!(state.snapshot_version, 5);
  assert_eq!(state.timestamp_blake3, Some(blake3_hash(&ts_v6_same_snap)));
  assert_eq!(state.snapshot_blake3, Some(blake3_hash(&snap_v5)));
}

#[test]
fn tuf_rejects_version_zero_and_invalid_state_invariants() {
  let (ts_kp, snap_kp) = (kp(216), kp(217));
  let store = build_tuf_store(&ts_kp, &snap_kp);

  let valid_entry = SnapshotEntry::new("targets", 1, None, None).unwrap();
  let (valid_ts_bytes, valid_snap_bytes) = sign_pair(&ts_kp, &snap_kp, 1, 2_000, 1, 2_000, vec![valid_entry.clone()]);

  // Constructors and canonical validators reject version 0.
  assert!(matches!(SnapshotEntry::new("targets", 0, None, None), Err(IntegrityError::Serialization(_))));
  assert!(matches!(SnapshotMeta::new(0, 2_000, vec![valid_entry.clone()]), Err(IntegrityError::Serialization(_))));
  let raw_zero_entry = SnapshotEntry { target_role: "targets".to_owned(), version: 0, length: None, blake3: None };
  assert!(matches!(SnapshotMeta::new(1, 2_000, vec![raw_zero_entry.clone()]), Err(IntegrityError::Serialization(_))));
  assert!(matches!(SnapshotMeta { version: 0, expires_at: 2_000, entries: vec![valid_entry.clone()] }.validate_canonical(), Err(IntegrityError::Serialization(_))));
  assert!(matches!(SnapshotMeta { version: 1, expires_at: 2_000, entries: vec![raw_zero_entry.clone()] }.validate_canonical(), Err(IntegrityError::Serialization(_))));

  // Timestamp signing rejects version == 0 and snapshot_version == 0.
  let ts_zero_ver = TimestampMeta::for_snapshot_bytes(0, 2_000, 1, &valid_snap_bytes);
  assert!(matches!(TimestampMeta::sign(ts_kp.secret_key(), ts_zero_ver.clone()), Err(IntegrityError::Serialization(_))));
  assert!(matches!(TimestampMeta::sign_deterministic(ts_kp.secret_key(), ts_zero_ver.clone()), Err(IntegrityError::Serialization(_))));
  let ts_zero_snap_ver = TimestampMeta::for_snapshot_bytes(1, 2_000, 0, &valid_snap_bytes);
  assert!(matches!(TimestampMeta::sign(ts_kp.secret_key(), ts_zero_snap_ver.clone()), Err(IntegrityError::Serialization(_))));
  assert!(matches!(TimestampMeta::sign_deterministic(ts_kp.secret_key(), ts_zero_snap_ver.clone()), Err(IntegrityError::Serialization(_))));

  // Wire decoders and verify_at reject raw signed envelopes with version 0.
  let raw_ts_zero_ver =
    SignedEnvelope::sign_deterministic(ts_kp.secret_key(), TUF_TIMESTAMP_VERSION, ts_zero_ver, TimestampMeta::signing_payload, b"cordis:integrity:tuf-timestamp:v1").unwrap().to_postcard().unwrap();
  let raw_ts_zero_snap = SignedEnvelope::sign_deterministic(ts_kp.secret_key(), TUF_TIMESTAMP_VERSION, ts_zero_snap_ver, TimestampMeta::signing_payload, b"cordis:integrity:tuf-timestamp:v1")
    .unwrap()
    .to_postcard()
    .unwrap();
  let raw_snap_zero_ver = SignedEnvelope::sign_deterministic(
    snap_kp.secret_key(),
    TUF_SNAPSHOT_VERSION,
    SnapshotMeta { version: 0, expires_at: 2_000, entries: vec![valid_entry] },
    SnapshotMeta::signing_payload,
    b"cordis:integrity:tuf-snapshot:v1",
  )
  .unwrap()
  .to_postcard()
  .unwrap();
  let raw_snap_zero_entry = SignedEnvelope::sign_deterministic(
    snap_kp.secret_key(),
    TUF_SNAPSHOT_VERSION,
    SnapshotMeta { version: 1, expires_at: 2_000, entries: vec![raw_zero_entry] },
    SnapshotMeta::signing_payload,
    b"cordis:integrity:tuf-snapshot:v1",
  )
  .unwrap()
  .to_postcard()
  .unwrap();

  assert!(matches!(TimestampMeta::from_postcard(&raw_ts_zero_ver), Err(IntegrityError::Serialization(_))));
  assert!(matches!(TimestampMeta::from_postcard(&raw_ts_zero_snap), Err(IntegrityError::Serialization(_))));
  assert!(matches!(SnapshotMeta::from_postcard(&raw_snap_zero_ver), Err(IntegrityError::Serialization(_))));
  assert!(matches!(SnapshotMeta::from_postcard(&raw_snap_zero_entry), Err(IntegrityError::Serialization(_))));

  let state = TufMetadataState::new();
  assert!(matches!(state.verify_at(&store, &raw_ts_zero_ver, &valid_snap_bytes, 1_000), Err(IntegrityError::Serialization(_))));
  assert!(matches!(state.verify_at(&store, &raw_ts_zero_snap, &valid_snap_bytes, 1_000), Err(IntegrityError::Serialization(_))));
  let ts_pointing_zero_entry = TimestampMeta::sign_deterministic(ts_kp.secret_key(), TimestampMeta::for_snapshot_bytes(1, 2_000, 1, &raw_snap_zero_entry)).unwrap().to_postcard().unwrap();
  assert!(matches!(state.verify_at(&store, &ts_pointing_zero_entry, &raw_snap_zero_entry, 1_000), Err(IntegrityError::Serialization(_))));
  assert!(state.verify_at(&store, &valid_ts_bytes, &valid_snap_bytes, 1_000).is_ok());

  // TufMetadataState postcard serialization & deserialization reject inconsistent invariants.
  let ts_h = blake3_hash(&valid_ts_bytes);
  let snap_h = blake3_hash(&valid_snap_bytes);
  let bad_states = [
    TufMetadataState { timestamp_version: 1, snapshot_version: 0, timestamp_blake3: None, snapshot_blake3: None, target_role_versions: Default::default() },
    TufMetadataState { timestamp_version: 0, snapshot_version: 0, timestamp_blake3: Some(ts_h), snapshot_blake3: None, target_role_versions: Default::default() },
    TufMetadataState { timestamp_version: 0, snapshot_version: 1, timestamp_blake3: None, snapshot_blake3: None, target_role_versions: Default::default() },
    TufMetadataState { timestamp_version: 0, snapshot_version: 0, timestamp_blake3: None, snapshot_blake3: Some(snap_h), target_role_versions: Default::default() },
    TufMetadataState { timestamp_version: 0, snapshot_version: 1, timestamp_blake3: None, snapshot_blake3: Some(snap_h), target_role_versions: [("targets".to_owned(), 1)].into_iter().collect() },
    TufMetadataState { timestamp_version: 1, snapshot_version: 0, timestamp_blake3: Some(ts_h), snapshot_blake3: None, target_role_versions: [("targets".to_owned(), 1)].into_iter().collect() },
    TufMetadataState {
      timestamp_version: 1,
      snapshot_version: 1,
      timestamp_blake3: Some(ts_h),
      snapshot_blake3: Some(snap_h),
      target_role_versions: [("targets".to_owned(), 0)].into_iter().collect(),
    },
  ];
  for bad in &bad_states {
    assert!(matches!(bad.to_postcard(), Err(IntegrityError::Serialization(_))));
    let wire = encode_postcard(bad).unwrap();
    assert!(matches!(TufMetadataState::from_postcard(&wire), Err(IntegrityError::Serialization(_))));
    assert!(matches!(bad.verify_at(&store, &valid_ts_bytes, &valid_snap_bytes, 1_000), Err(IntegrityError::Serialization(_))));
  }
}

#[test]
fn tuf_verify_target_role_fails_closed_when_pinned_bytes_omitted_and_avoids_length_truncation() {
  let (ts_kp, snap_kp) = (kp(218), kp(219));
  let store = build_tuf_store(&ts_kp, &snap_kp);

  let payload = b"delegated-targets-metadata-v1";
  let payload_digest = blake3_hash(payload);
  let huge_len = (u64::from(u32::MAX) + 1) + payload.len() as u64;

  let entries = vec![
    SnapshotEntry::new("role/unpinned", 1, None, None).unwrap(),
    SnapshotEntry::new("role/len-only", 1, Some(payload.len() as u64), None).unwrap(),
    SnapshotEntry::new("role/hash-only", 1, None, Some(payload_digest)).unwrap(),
    SnapshotEntry::new("role/both", 1, Some(payload.len() as u64), Some(payload_digest)).unwrap(),
    SnapshotEntry::new("role/huge-len", 1, Some(huge_len), None).unwrap(),
  ];
  let (ts_bytes, snap_bytes) = sign_pair(&ts_kp, &snap_kp, 1, 2_000, 1, 2_000, entries);
  let mut state = TufMetadataState::new();
  let verified = state.verify_and_advance_at(&store, &ts_bytes, &snap_bytes, 1_000).unwrap();

  // Unpinned role continues to allow None bytes.
  assert!(verified.verify_target_role("role/unpinned", 1, None).is_ok());

  // Length-pinned, BLAKE3-pinned, and dual-pinned entries fail closed when bytes are omitted.
  for role in ["role/len-only", "role/hash-only", "role/both"] {
    assert!(matches!(
      verified.verify_target_role(role, 1, None),
      Err(IntegrityError::PolicyViolation(msg)) if msg.contains(role)
    ));
    assert!(verified.verify_target_role(role, 1, Some(payload)).is_ok());
  }

  // Length > u32::MAX whose low 32 bits match payload.len() is rejected without truncation.
  match verified.verify_target_role("role/huge-len", 1, Some(payload)) {
    Err(IntegrityError::InvalidLength { expected, actual, .. }) => {
      assert_eq!(expected as u64, huge_len);
      assert_eq!(actual, payload.len());
    }
    Err(IntegrityError::PolicyViolation(msg)) => {
      assert!(msg.contains(&huge_len.to_string()));
    }
    other => panic!("expected lossless length mismatch error, got {other:?}"),
  }
}

fn build_full_tuf_store(ts_kp: &MlDsa65Keypair, snap_kp: &MlDsa65Keypair, target_kps: &[&MlDsa65Keypair]) -> TrustStore {
  let mut store = build_tuf_store(ts_kp, snap_kp);
  for tkp in target_kps {
    store.insert_with_window_and_roles(tkp.public_key().clone(), Some(100), Some(10_000), KeyRoles::TARGETS).unwrap();
  }
  store
}

fn sign_tuf_bundle(
  ts_kp: &MlDsa65Keypair, snap_kp: &MlDsa65Keypair, target_kps: &[&MlDsa65Keypair], (ts_ver, snap_ver, targets_ver): (u64, u64, u64), expires_at: u64, targets: Vec<TargetEntry>,
) -> (Vec<u8>, Vec<u8>, Vec<u8>) {
  let targets_meta = TargetsMeta::new(targets_ver, expires_at, targets).unwrap();
  let secret_keys: Vec<_> = target_kps.iter().map(|k| k.secret_key()).collect();
  let signed_targets = TargetsMeta::sign_multi_deterministic(&secret_keys, targets_meta).unwrap();
  let targets_bytes = signed_targets.to_postcard().unwrap();
  let entry = SnapshotEntry::new(TUF_TARGETS_ROLE, targets_ver, Some(targets_bytes.len() as u64), Some(blake3_hash(&targets_bytes))).unwrap();
  let (ts_bytes, snap_bytes) = sign_pair(ts_kp, snap_kp, ts_ver, expires_at, snap_ver, expires_at, vec![entry]);
  (ts_bytes, snap_bytes, targets_bytes)
}

#[test]
fn tuf_targets_end_to_end_verification_and_o1_artifact_lookup() {
  let (ts_kp, snap_kp, t_kp) = (kp(220), kp(221), kp(222));
  let store = build_full_tuf_store(&ts_kp, &snap_kp, &[&t_kp]);

  let wasm_bytes = b"\0asm\x01\0\0\0cordis-plugin-v1";
  let manifest_bytes = b"name = \"acme\"\nversion = \"1.0.0\"\n";
  // Provide targets unsorted and with non-canonical leading './' to confirm canonical normalization.
  let entry_manifest = TargetEntry::new("./plugins/acme/manifest.toml", manifest_bytes.len() as u64, blake3_hash(manifest_bytes)).unwrap();
  let entry_wasm = TargetEntry::for_bytes("/plugins/acme/app.wasm", wasm_bytes).unwrap();
  assert_eq!(entry_manifest.path, "plugins/acme/manifest.toml");
  assert_eq!(entry_wasm.path, "plugins/acme/app.wasm");
  assert_eq!(entry_wasm.sha256, Some(sha256_bytes(wasm_bytes)));

  let (ts_bytes, snap_bytes, targets_bytes) = sign_tuf_bundle(&ts_kp, &snap_kp, &[&t_kp], (1, 1, 1), 5_000, vec![entry_manifest.clone(), entry_wasm.clone()]);

  let mut state = TufMetadataState::new();
  let (verified_snap, verified_targets) = state.verify_and_advance_with_targets_at(&store, &ts_bytes, &snap_bytes, &targets_bytes, 1, 1_000).unwrap();
  assert_eq!(verified_snap.snapshot_version(), 1);
  assert_eq!(verified_targets.role(), TUF_TARGETS_ROLE);
  assert_eq!(verified_targets.version(), 1);
  assert_eq!(verified_targets.expires_at(), 5_000);
  assert_eq!(verified_targets.signer_key_ids(), &[t_kp.public_key().key_id()]);
  assert_eq!(verified_targets.targets_blake3(), blake3_hash(&targets_bytes));
  assert_eq!(verified_targets.len(), 2);
  assert!(!verified_targets.is_empty());

  // O(1) lookup normalizes paths and rejects traversal.
  assert_eq!(verified_targets.get("plugins/acme/app.wasm").unwrap(), Some(&entry_wasm));
  assert_eq!(verified_targets.get("./plugins/acme/app.wasm").unwrap(), Some(&entry_wasm));
  assert_eq!(verified_targets.get("plugins/acme/missing.wasm").unwrap(), None);
  assert!(matches!(verified_targets.get("../etc/passwd"), Err(IntegrityError::PolicyViolation(_))));

  // Artifact verification succeeds for exact bytes and fails closed on length, BLAKE3, SHA-256, or missing path.
  assert_eq!(verified_targets.verify_target_bytes("plugins/acme/app.wasm", wasm_bytes).unwrap(), &entry_wasm);
  assert_eq!(verified_targets.verify_target_bytes("plugins/acme/manifest.toml", manifest_bytes).unwrap(), &entry_manifest);
  assert!(matches!(verified_targets.verify_target_bytes("plugins/acme/app.wasm", b"short"), Err(IntegrityError::InvalidLength { .. })));
  let mut bad_wasm = wasm_bytes.to_vec();
  bad_wasm[0] ^= 0xFF;
  assert!(matches!(verified_targets.verify_target_bytes("plugins/acme/app.wasm", &bad_wasm), Err(IntegrityError::DigestMismatch { .. })));
  assert!(matches!(verified_targets.verify_target_bytes("plugins/acme/unknown.wasm", wasm_bytes), Err(IntegrityError::PolicyViolation(_))));

  // Crafted entry whose BLAKE3 matches but SHA-256 does not fails with Sha256DigestMismatch.
  let bad_sha256_entry = TargetEntry::new("plugins/acme/app.wasm", wasm_bytes.len() as u64, blake3_hash(wasm_bytes)).unwrap().with_sha256([0xAA; 32]);
  assert!(matches!(bad_sha256_entry.verify_bytes(wasm_bytes), Err(IntegrityError::Sha256DigestMismatch { .. })));

  // Monotonic v2 update advances state cleanly.
  let wasm_v2 = b"\0asm\x01\0\0\0cordis-plugin-v2-updated";
  let entry_v2 = TargetEntry::for_bytes("plugins/acme/app.wasm", wasm_v2).unwrap();
  let (ts_v2, snap_v2, targets_v2) = sign_tuf_bundle(&ts_kp, &snap_kp, &[&t_kp], (2, 2, 2), 6_000, vec![entry_v2]);
  let (_, verified_v2) = state.verify_and_advance_with_targets_at(&store, &ts_v2, &snap_v2, &targets_v2, 1, 1_500).unwrap();
  assert_eq!(verified_v2.version(), 2);
  assert_eq!(state.target_role_versions.get(TUF_TARGETS_ROLE), Some(&2));
  assert!(verified_v2.verify_target_bytes("plugins/acme/app.wasm", wasm_v2).is_ok());
}

#[test]
fn tuf_targets_threshold_multi_signature_and_fault_tolerance() {
  let (ts_kp, snap_kp, t1, t2, t3) = (kp(223), kp(224), kp(225), kp(226), kp(227));
  let mut store = build_full_tuf_store(&ts_kp, &snap_kp, &[&t1, &t2, &t3]);

  let artifact = b"threshold-verified-artifact";
  let entry = TargetEntry::for_bytes("releases/app.bin", artifact).unwrap();

  // Build 3-signer envelope using sign_deterministic + add_signature_deterministic.
  let meta = TargetsMeta::new(1, 5_000, vec![entry]).unwrap();
  let mut signed = TargetsMeta::sign_deterministic(t1.secret_key(), meta).unwrap();
  signed.add_signature_deterministic(t2.secret_key()).unwrap();
  signed.add_signature_deterministic(t3.secret_key()).unwrap();
  // Adding a duplicate key_id is rejected.
  assert!(matches!(signed.add_signature_deterministic(t2.secret_key()), Err(IntegrityError::PolicyViolation(_))));
  assert!(matches!(TargetsMeta::sign_multi_deterministic(&[t1.secret_key(), t1.secret_key()], signed.body.clone()), Err(IntegrityError::PolicyViolation(_))));

  let targets_bytes = signed.to_postcard().unwrap();
  let snap_entry = SnapshotEntry::new(TUF_TARGETS_ROLE, 1, Some(targets_bytes.len() as u64), Some(blake3_hash(&targets_bytes))).unwrap();
  let (ts_bytes, snap_bytes) = sign_pair(&ts_kp, &snap_kp, 1, 5_000, 1, 5_000, vec![snap_entry]);

  let state = TufMetadataState::new();
  // Threshold 2-of-3 and 3-of-3 succeed.
  let (_, vt3) = state.verify_with_targets_at(&store, &ts_bytes, &snap_bytes, &targets_bytes, 3, 1_000).unwrap();
  assert_eq!(vt3.signer_key_ids().len(), 3);
  assert!(vt3.verify_target_bytes("releases/app.bin", artifact).is_ok());

  // Threshold 0 or > MAX_SIGNATURES rejected.
  assert!(matches!(state.verify_with_targets_at(&store, &ts_bytes, &snap_bytes, &targets_bytes, 0, 1_000), Err(IntegrityError::PolicyViolation(_))));
  assert!(matches!(state.verify_with_targets_at(&store, &ts_bytes, &snap_bytes, &targets_bytes, SignedTargetsMeta::MAX_SIGNATURES + 1, 1_000), Err(IntegrityError::PolicyViolation(_))));

  // Revoking 1 of 3 keys still satisfies threshold 2-of-3, but fails threshold 3-of-3.
  store.revoke(t3.public_key().key_id());
  let (_, vt2) = state.verify_with_targets_at(&store, &ts_bytes, &snap_bytes, &targets_bytes, 2, 1_000).unwrap();
  assert_eq!(vt2.signer_key_ids().len(), 2);
  assert_eq!(
    state.verify_with_targets_at(&store, &ts_bytes, &snap_bytes, &targets_bytes, 3, 1_000),
    Err(IntegrityError::TargetsThresholdNotMet { target_role: TUF_TARGETS_ROLE.to_owned(), threshold: 3, valid_signatures: 2 })
  );

  // Revoking a second key causes threshold 2-of-3 to fail with valid_signatures == 1.
  store.revoke(t2.public_key().key_id());
  assert_eq!(
    state.verify_with_targets_at(&store, &ts_bytes, &snap_bytes, &targets_bytes, 2, 1_000),
    Err(IntegrityError::TargetsThresholdNotMet { target_role: TUF_TARGETS_ROLE.to_owned(), threshold: 2, valid_signatures: 1 })
  );
}

#[test]
fn tuf_targets_rejects_expiry_version_snapshot_hash_role_mismatch_and_invalid_keys() {
  let (ts_kp, snap_kp, t_kp, wrong_kp, exp_kp, fut_kp) = (kp(228), kp(229), kp(230), kp(231), kp(232), kp(233));
  let mut store = build_full_tuf_store(&ts_kp, &snap_kp, &[&t_kp]);
  store.insert_with_window_and_roles(wrong_kp.public_key().clone(), Some(100), Some(10_000), KeyRoles::WASM_PLUGIN).unwrap();
  let exp_id = store.insert_with_window_and_roles(exp_kp.public_key().clone(), Some(100), Some(999), KeyRoles::TARGETS).unwrap();
  let fut_id = store.insert_with_window_and_roles(fut_kp.public_key().clone(), Some(1_001), Some(10_000), KeyRoles::TARGETS).unwrap();

  let artifact = b"artifact-payload";
  let entry = TargetEntry::for_bytes("pkg/a.wasm", artifact).unwrap();
  let (ts_bytes, snap_bytes, targets_bytes) = sign_tuf_bundle(&ts_kp, &snap_kp, &[&t_kp], (1, 1, 5), 2_000, vec![entry.clone()]);

  let mut state = TufMetadataState::new();
  let saved_state = state.clone();

  // 1. Expired targets metadata (fresh Timestamp and Snapshot, expired Targets).
  let exp_targets = TargetsMeta::sign_deterministic(t_kp.secret_key(), TargetsMeta::new(5, 999, vec![entry.clone()]).unwrap()).unwrap().to_postcard().unwrap();
  let snap_for_exp = SnapshotEntry::new(TUF_TARGETS_ROLE, 5, Some(exp_targets.len() as u64), Some(blake3_hash(&exp_targets))).unwrap();
  let (ts_f, snap_f) = sign_pair(&ts_kp, &snap_kp, 1, 5_000, 1, 5_000, vec![snap_for_exp]);
  assert_eq!(
    state.verify_and_advance_with_targets_at(&store, &ts_f, &snap_f, &exp_targets, 1, 1_000),
    Err(IntegrityError::TargetsExpired { target_role: TUF_TARGETS_ROLE.to_owned(), version: 5, expires_at: 999, now: 1_000 })
  );
  // State must not have advanced when Targets failed!
  assert_eq!(state, saved_state);

  // 2. Snapshot length mismatch & digest mismatch.
  let mut targets_extra = targets_bytes.clone();
  targets_extra.push(0x00);
  assert_eq!(
    state.verify_with_targets_at(&store, &ts_bytes, &snap_bytes, &targets_extra, 1, 1_000),
    Err(IntegrityError::TargetsLengthMismatch { target_role: TUF_TARGETS_ROLE.to_owned(), expected: targets_bytes.len() as u64, actual: targets_extra.len() as u64 })
  );
  let mut targets_flipped = targets_bytes.clone();
  targets_flipped[0] ^= 0xFF;
  assert!(matches!(state.verify_with_targets_at(&store, &ts_bytes, &snap_bytes, &targets_flipped, 1, 1_000), Err(IntegrityError::TargetsDigestMismatch { .. })));

  // 3. Version mismatch (higher than snapshot) and rollback (lower than snapshot).
  let targets_v6 = TargetsMeta::sign_deterministic(t_kp.secret_key(), TargetsMeta::new(6, 5_000, vec![entry.clone()]).unwrap()).unwrap().to_postcard().unwrap();
  let targets_v4 = TargetsMeta::sign_deterministic(t_kp.secret_key(), TargetsMeta::new(4, 5_000, vec![entry.clone()]).unwrap()).unwrap().to_postcard().unwrap();
  let (ts_unpinned, snap_unpinned) = sign_pair(&ts_kp, &snap_kp, 1, 5_000, 1, 5_000, vec![SnapshotEntry::new(TUF_TARGETS_ROLE, 5, None, None).unwrap()]);
  assert_eq!(
    state.verify_with_targets_at(&store, &ts_unpinned, &snap_unpinned, &targets_v6, 1, 1_000),
    Err(IntegrityError::TargetsVersionMismatch { target_role: TUF_TARGETS_ROLE.to_owned(), expected: 5, actual: 6 })
  );
  assert_eq!(
    state.verify_with_targets_at(&store, &ts_unpinned, &snap_unpinned, &targets_v4, 1, 1_000),
    Err(IntegrityError::TargetRoleRollback { target_role: TUF_TARGETS_ROLE.to_owned(), current_version: 5, incoming_version: 4 })
  );

  // 4. Cross-role substitution rejected.
  let other_role = TargetsMeta::sign_deterministic(t_kp.secret_key(), TargetsMeta::new_for_role("other-role", 5, 5_000, vec![entry.clone()]).unwrap()).unwrap().to_postcard().unwrap();
  assert!(matches!(state.verify_with_targets_at(&store, &ts_unpinned, &snap_unpinned, &other_role, 1, 1_000), Err(IntegrityError::PolicyViolation(_))));

  // 5. Wrong role, expired key, and future key rejected.
  let wrong_role_bytes = TargetsMeta::sign_deterministic(wrong_kp.secret_key(), TargetsMeta::new(5, 5_000, vec![entry.clone()]).unwrap()).unwrap().to_postcard().unwrap();
  assert!(matches!(
    state.verify_with_targets_at(&store, &ts_unpinned, &snap_unpinned, &wrong_role_bytes, 1, 1_000),
    Err(IntegrityError::UnauthorizedRole { required, .. }) if required == KeyRoles::TARGETS
  ));
  let exp_key_bytes = TargetsMeta::sign_deterministic(exp_kp.secret_key(), TargetsMeta::new(5, 5_000, vec![entry.clone()]).unwrap()).unwrap().to_postcard().unwrap();
  assert_eq!(state.verify_with_targets_at(&store, &ts_unpinned, &snap_unpinned, &exp_key_bytes, 1, 1_000), Err(IntegrityError::Expired { key_id: exp_id, expires_at: 999, now: 1_000 }));
  let fut_key_bytes = TargetsMeta::sign_deterministic(fut_kp.secret_key(), TargetsMeta::new(5, 5_000, vec![entry]).unwrap()).unwrap().to_postcard().unwrap();
  assert_eq!(state.verify_with_targets_at(&store, &ts_unpinned, &snap_unpinned, &fut_key_bytes, 1, 1_000), Err(IntegrityError::NotYetValid { key_id: fut_id, not_before: 1_001, now: 1_000 }));
}

#[test]
fn tuf_targets_delegated_role_and_path_delegation_enforcement() {
  let (ts_kp, snap_kp, acme_kp) = (kp(234), kp(235), kp(236));
  let mut store = build_full_tuf_store(&ts_kp, &snap_kp, &[&acme_kp]);
  let acme_id = acme_kp.public_key().key_id();
  store.add_delegation(PathDelegation::new("acme-targets", KeyRoles::TARGETS, vec![acme_id], vec!["plugins/acme/*".into()], true).unwrap()).unwrap();

  let good_entry = TargetEntry::for_bytes("plugins/acme/mod.wasm", b"acme-mod").unwrap();
  let good_meta = TargetsMeta::new_for_role("plugins/acme", 1, 5_000, vec![good_entry]).unwrap();
  let good_bytes = TargetsMeta::sign_deterministic(acme_kp.secret_key(), good_meta).unwrap().to_postcard().unwrap();

  let bad_entry = TargetEntry::for_bytes("plugins/other/evil.wasm", b"evil-mod").unwrap();
  let bad_meta = TargetsMeta::new_for_role("plugins/acme", 1, 5_000, vec![bad_entry]).unwrap();
  let bad_bytes = TargetsMeta::sign_deterministic(acme_kp.secret_key(), bad_meta).unwrap().to_postcard().unwrap();

  let (ts_good, snap_good) = sign_pair(&ts_kp, &snap_kp, 1, 5_000, 1, 5_000, vec![SnapshotEntry::new("plugins/acme", 1, Some(good_bytes.len() as u64), Some(blake3_hash(&good_bytes))).unwrap()]);
  let (ts_bad, snap_bad) = sign_pair(&ts_kp, &snap_kp, 1, 5_000, 1, 5_000, vec![SnapshotEntry::new("plugins/acme", 1, Some(bad_bytes.len() as u64), Some(blake3_hash(&bad_bytes))).unwrap()]);

  let state = TufMetadataState::new();
  let vs_good = state.verify_at(&store, &ts_good, &snap_good, 1_000).unwrap();
  let vt_good = vs_good.verify_targets_for_role_at(&store, "plugins/acme", &good_bytes, 1, 1_000).unwrap();
  assert!(vt_good.verify_target_bytes("plugins/acme/mod.wasm", b"acme-mod").is_ok());

  let vs_bad = state.verify_at(&store, &ts_bad, &snap_bad, 1_000).unwrap();
  assert!(matches!(
    vs_bad.verify_targets_for_role_at(&store, "plugins/acme", &bad_bytes, 1, 1_000),
    Err(IntegrityError::UnauthorizedTargetPath { key_id, role, target_path }) if key_id == acme_id && role == KeyRoles::TARGETS && target_path == "plugins/other/evil.wasm"
  ));
}

#[test]
fn tuf_targets_canonical_bounded_postcard_decoding_rejects_malformed_inputs() {
  let (t1, t2) = (kp(237), kp(238));
  let e_a = TargetEntry::for_bytes("alpha.bin", b"a").unwrap();
  let e_b = TargetEntry::for_bytes("beta.bin", b"b").unwrap();

  let valid = TargetsMeta::sign_multi_deterministic(&[t1.secret_key(), t2.secret_key()], TargetsMeta::new(1, 5_000, vec![e_b.clone(), e_a.clone()]).unwrap()).unwrap();
  let valid_bytes = valid.to_postcard().unwrap();
  let decoded = TargetsMeta::from_postcard(&valid_bytes).unwrap();
  assert_eq!(decoded, valid);

  // Trailing byte and max_bytes limit rejected.
  let mut trailing = valid_bytes.clone();
  trailing.push(0x42);
  assert!(matches!(TargetsMeta::from_postcard(&trailing), Err(IntegrityError::Serialization(_))));
  assert!(matches!(TargetsMeta::from_postcard_with_max_bytes(&valid_bytes, 16), Err(IntegrityError::LimitExceeded { .. })));

  // Version 0 and duplicate targets rejected by constructors and wire decoder.
  assert!(matches!(TargetsMeta::new(0, 5_000, vec![e_a.clone()]), Err(IntegrityError::Serialization(_))));
  assert!(matches!(TargetsMeta::new(1, 5_000, vec![e_a.clone(), e_a.clone()]), Err(IntegrityError::Serialization(m)) if m.contains("duplicate")));

  // Raw wire with empty signatures rejected.
  let empty_sigs = SignedTargetsMeta { version: TUF_TARGETS_VERSION, body: valid.body.clone(), signatures: Vec::new() };
  assert!(matches!(TargetsMeta::from_postcard(&encode_postcard(&empty_sigs).unwrap()), Err(IntegrityError::Serialization(_))));

  // Raw wire with duplicate or out-of-order signatures rejected.
  let dup_sigs = SignedTargetsMeta { version: TUF_TARGETS_VERSION, body: valid.body.clone(), signatures: vec![valid.signatures[0].clone(), valid.signatures[0].clone()] };
  assert!(matches!(TargetsMeta::from_postcard(&encode_postcard(&dup_sigs).unwrap()), Err(IntegrityError::Serialization(m)) if m.contains("duplicate")));

  let reversed_sigs = SignedTargetsMeta { version: TUF_TARGETS_VERSION, body: valid.body.clone(), signatures: vec![valid.signatures[1].clone(), valid.signatures[0].clone()] };
  assert!(matches!(TargetsMeta::from_postcard(&encode_postcard(&reversed_sigs).unwrap()), Err(IntegrityError::Serialization(m)) if m.contains("out-of-order")));

  // Raw wire with out-of-order targets or non-canonical target path rejected.
  let unsorted_targets = SignedTargetsMeta {
    version: TUF_TARGETS_VERSION,
    body: TargetsMeta { role: TUF_TARGETS_ROLE.to_owned(), version: 1, expires_at: 5_000, targets: vec![e_b, e_a], delegations: None },
    signatures: vec![TargetsSignature { key_id: valid.signatures[0].key_id, signature: valid.signatures[0].signature.clone() }],
  };
  assert!(matches!(TargetsMeta::from_postcard(&encode_postcard(&unsorted_targets).unwrap()), Err(IntegrityError::Serialization(m)) if m.contains("out-of-order")));

  let non_canon_path = SignedTargetsMeta {
    version: TUF_TARGETS_VERSION,
    body: TargetsMeta {
      role: TUF_TARGETS_ROLE.to_owned(),
      version: 1,
      expires_at: 5_000,
      targets: vec![TargetEntry { path: "./alpha.bin".to_owned(), length: 1, blake3: blake3_hash(b"a"), sha256: None }],
      delegations: None,
    },
    signatures: vec![valid.signatures[0].clone()],
  };
  assert!(matches!(TargetsMeta::from_postcard(&encode_postcard(&non_canon_path).unwrap()), Err(IntegrityError::Serialization(m)) if m.contains("non-canonical")));
}

#[test]
fn root_threshold_m_of_n_verification_duplicate_rejection_and_wire_binding() {
  let (r1, r2, r3, op) = (kp(240), kp(241), kp(242), kp(243));
  let mut store = TrustStore::new();
  assert_eq!(store.root_threshold(), 1);
  assert!(matches!(store.set_root_threshold(0), Err(IntegrityError::PolicyViolation(_))));
  assert!(matches!(store.set_root_threshold(TrustStore::DEFAULT_MAX_ROOT_SIGNATURES + 1), Err(IntegrityError::PolicyViolation(_))));
  assert!(matches!(TrustStore::new().with_root_threshold(0), Err(IntegrityError::PolicyViolation(_))));

  store.insert_with_window_and_roles(r1.public_key().clone(), Some(100), Some(10_000), KeyRoles::ROOT).unwrap();
  store.insert_with_window_and_roles(r2.public_key().clone(), Some(100), Some(10_000), KeyRoles::ROOT).unwrap();
  store.insert_with_window_and_roles(r3.public_key().clone(), Some(100), Some(10_000), KeyRoles::ROOT).unwrap();
  store.set_root_threshold(2).unwrap();
  assert_eq!(store.root_threshold(), 2);

  // Wire round-trip preserves root_threshold in postcard and JSON, and digest binds root_threshold.
  let wire = store.to_postcard().unwrap();
  let rt = TrustStore::from_postcard(&wire).unwrap();
  assert_eq!(rt, store);
  assert_eq!(rt.root_threshold(), 2);
  let json_rt: TrustStore = serde_json::from_str(&serde_json::to_string(&store).unwrap()).unwrap();
  assert_eq!(json_rt.root_threshold(), 2);
  let store_t1 = store.clone().with_root_threshold(1).unwrap();
  assert_ne!(store.digest(b"dom"), store_t1.digest(b"dom"));

  // Next store adds an operational key while keeping threshold 2.
  let mut next = store.clone();
  let op_id = next.insert_with_roles(op.public_key().clone(), KeyRoles::OPERATIONAL).unwrap();

  // Insufficient threshold (1-of-3 when threshold is 2) fails.
  let single = TrustStoreUpdate::sign_deterministic(r1.secret_key(), 1, 5_000, next.clone()).unwrap();
  assert_eq!(store.verify_signed_update_at(&single, 1_000), Err(IntegrityError::TrustStoreRootThresholdNotMet { version: 1, threshold: 2, valid_signatures: 1 }));

  // Duplicate key IDs are rejected by signing APIs.
  assert!(matches!(TrustStoreUpdate::sign_multi_deterministic(&[r1.secret_key(), r1.secret_key()], 1, 5_000, next.clone()), Err(IntegrityError::PolicyViolation(_))));
  let mut dup_attempt = single.clone();
  assert!(matches!(TrustStoreUpdate::add_signature_deterministic(&mut dup_attempt, r1.secret_key()), Err(IntegrityError::PolicyViolation(_))));

  // Crafted in-memory duplicate key_id in additional_signatures is explicitly rejected with PolicyViolation.
  let mut crafted_dup = single.clone();
  crafted_dup.body.additional_signatures.push(RootCounterSignature { key_id: single.key_id, signature: single.signature.clone() });
  assert!(matches!(store.verify_signed_update_at(&crafted_dup, 1_000), Err(IntegrityError::PolicyViolation(_))));
  // Wire decoding also rejects duplicate primary key_id in additional_signatures.
  let crafted_wire = crafted_dup.to_postcard().unwrap();
  assert!(matches!(TrustStoreUpdate::from_postcard(&crafted_wire), Err(IntegrityError::Serialization(m)) if m.contains("duplicate")));

  // 2-of-3 distinct valid root keys pass via add_signature_deterministic and postcard round-trip.
  let mut two_of_three = single;
  TrustStoreUpdate::add_signature_deterministic(&mut two_of_three, r2.secret_key()).unwrap();
  let u_wire = two_of_three.to_postcard().unwrap();
  let u_rt = TrustStoreUpdate::from_postcard(&u_wire).unwrap();
  assert_eq!(u_rt, two_of_three);
  assert!(store.apply_signed_update_at(&u_rt, 1_000).is_ok());
  assert_eq!(store.version(), 1);
  assert_eq!(store.root_threshold(), 2);
  assert!(store.contains(&op_id));

  // Revoking one signer leaves only 1 valid signature on a 2-of-3 update -> rejected.
  let mut next_v2 = store.clone();
  next_v2.revoke(r3.public_key().key_id());
  let u_v2_bad = TrustStoreUpdate::sign_multi_deterministic(&[r1.secret_key(), r3.secret_key()], 2, 5_000, next_v2.clone()).unwrap();
  let mut store_with_r3_rev = store.clone();
  store_with_r3_rev.revoke(r3.public_key().key_id());
  assert_eq!(store_with_r3_rev.verify_signed_update_at(&u_v2_bad, 1_000), Err(IntegrityError::TrustStoreRootThresholdNotMet { version: 2, threshold: 2, valid_signatures: 1 }));
}

#[test]
fn root_threshold_m_of_n_rotation_upgrade_lockout_and_chain() {
  let (r1, r2, r3, r4, r5) = (kp(244), kp(245), kp(246), kp(247), kp(248));
  let mut store = TrustStore::new();
  store.insert_with_window_and_roles(r1.public_key().clone(), Some(100), Some(10_000), KeyRoles::ROOT).unwrap();

  // 1. Upgrade threshold 1 -> 2 while adding r2 and r3: requires both old (1) and new (2) thresholds.
  let mut v1_store = TrustStore::new().with_root_threshold(2).unwrap();
  for k in [&r1, &r2, &r3] {
    v1_store.insert_with_window_and_roles(k.public_key().clone(), Some(100), Some(10_000), KeyRoles::ROOT).unwrap();
  }
  let v1_only_r1 = TrustStoreUpdate::sign_deterministic(r1.secret_key(), 1, 5_000, v1_store.clone()).unwrap();
  assert_eq!(store.verify_signed_update_at(&v1_only_r1, 1_000), Err(IntegrityError::TrustStoreRootThresholdNotMet { version: 1, threshold: 2, valid_signatures: 1 }));

  let v1_ok = TrustStoreUpdate::sign_multi_deterministic(&[r1.secret_key(), r2.secret_key()], 1, 5_000, v1_store).unwrap();
  assert!(store.apply_signed_update_at(&v1_ok, 1_000).is_ok());
  assert_eq!(store.root_threshold(), 2);

  // 2. Root lockout rejected when incoming store has fewer active valid roots than root_threshold.
  let mut lockout_store = TrustStore::new().with_root_threshold(3).unwrap();
  lockout_store.insert_with_window_and_roles(r1.public_key().clone(), Some(100), Some(10_000), KeyRoles::ROOT).unwrap();
  lockout_store.insert_with_window_and_roles(r2.public_key().clone(), Some(100), Some(10_000), KeyRoles::ROOT).unwrap();
  let lockout_u = TrustStoreUpdate::sign_multi_deterministic(&[r1.secret_key(), r2.secret_key()], 2, 5_000, lockout_store).unwrap();
  assert_eq!(store.verify_signed_update_at(&lockout_u, 1_000), Err(IntegrityError::TrustStoreRootLockout { version: 2 }));

  // 3. Full root replacement {r1, r2, r3} (2-of-3) -> {r4, r5} (2-of-2):
  //    Requires >=2 signatures from old roots AND >=2 signatures from new roots.
  let mut v2_store = TrustStore::new().with_root_threshold(2).unwrap();
  v2_store.insert_with_window_and_roles(r4.public_key().clone(), Some(100), Some(10_000), KeyRoles::ROOT).unwrap();
  v2_store.insert_with_window_and_roles(r5.public_key().clone(), Some(100), Some(10_000), KeyRoles::ROOT).unwrap();

  let v2_missing_new = TrustStoreUpdate::sign_multi_deterministic(&[r1.secret_key(), r2.secret_key(), r4.secret_key()], 2, 5_000, v2_store.clone()).unwrap();
  assert_eq!(store.verify_signed_update_at(&v2_missing_new, 1_000), Err(IntegrityError::TrustStoreRootThresholdNotMet { version: 2, threshold: 2, valid_signatures: 1 }));

  let v2_ok = TrustStoreUpdate::sign_multi_deterministic(&[r1.secret_key(), r2.secret_key(), r4.secret_key(), r5.secret_key()], 2, 5_000, v2_store.clone()).unwrap();
  let v2_wire = v2_ok.to_postcard().unwrap();
  let v2_rt = TrustStoreUpdate::from_postcard(&v2_wire).unwrap();

  // 4. Chain verification applies v1 -> v2 atomically from a fresh v0 store.
  let mut chain_store = TrustStore::new();
  chain_store.insert_with_window_and_roles(r1.public_key().clone(), Some(100), Some(10_000), KeyRoles::ROOT).unwrap();
  assert!(chain_store.apply_signed_update_chain_at(&[v1_ok, v2_rt], 1_000).is_ok());
  assert_eq!(chain_store.version(), 2);
  assert_eq!(chain_store.root_threshold(), 2);
  assert!(chain_store.contains(&r4.public_key().key_id()));
  assert!(chain_store.contains(&r5.public_key().key_id()));
  assert!(!chain_store.contains(&r1.public_key().key_id()));
}

#[test]
fn tuf_targets_delegation_closes_empty_targets_named_role_and_terminating_bypasses() {
  let (ts_kp, snap_kp, sec_kp, acme_kp, fallback_kp, rogue_kp) = (kp(249), kp(250), kp(251), kp(252), kp(253), kp(254));
  let mut store = build_full_tuf_store(&ts_kp, &snap_kp, &[&sec_kp, &acme_kp, &fallback_kp, &rogue_kp]);
  let (sec_id, acme_id, fallback_id, rogue_id) = (sec_kp.public_key().key_id(), acme_kp.public_key().key_id(), fallback_kp.public_key().key_id(), rogue_kp.public_key().key_id());

  // Ordered delegations:
  // 1. Terminating critical rule for sec_id only.
  // 2. Named non-terminating rule "acme-role" for acme_id on plugins/acme/*.
  // 3. Broad fallback rule for fallback_id on **.
  // Note: rogue_id has KeyRoles::TARGETS in store, but is NOT in any delegation.
  store.add_delegation(PathDelegation::new("critical-role", KeyRoles::TARGETS, vec![sec_id], vec!["plugins/acme/critical/*".into()], true).unwrap()).unwrap();
  store.add_delegation(PathDelegation::new("acme-role", KeyRoles::TARGETS, vec![acme_id], vec!["plugins/acme/*".into()], false).unwrap()).unwrap();
  store.add_delegation(PathDelegation::new("fallback-role", KeyRoles::TARGETS, vec![fallback_id], vec!["**".into()], false).unwrap()).unwrap();
  assert!(store.delegation("acme-role").is_some());
  assert!(store.delegation("missing-role").is_none());

  let state = TufMetadataState::new();

  // 1. Empty targets bypass: rogue_id (undelegated) cannot sign an empty TargetsMeta!
  let empty_rogue = TargetsMeta::sign_deterministic(rogue_kp.secret_key(), TargetsMeta::new_for_role("unmatched-role", 1, 5_000, vec![]).unwrap()).unwrap().to_postcard().unwrap();
  let (ts_1, snap_1) = sign_pair(&ts_kp, &snap_kp, 1, 5_000, 1, 5_000, vec![SnapshotEntry::new("unmatched-role", 1, Some(empty_rogue.len() as u64), Some(blake3_hash(&empty_rogue))).unwrap()]);
  let vs_1 = state.verify_at(&store, &ts_1, &snap_1, 1_000).unwrap();
  assert!(matches!(
    vs_1.verify_targets_for_role_at(&store, "unmatched-role", &empty_rogue, 1, 1_000),
    Err(IntegrityError::UnauthorizedTargetPath { key_id, role, .. }) if key_id == rogue_id && role == KeyRoles::TARGETS
  ));

  // Delegated acme_id CAN sign an empty TargetsMeta for "acme-role".
  let empty_acme = TargetsMeta::sign_deterministic(acme_kp.secret_key(), TargetsMeta::new_for_role("acme-role", 1, 5_000, vec![]).unwrap()).unwrap().to_postcard().unwrap();
  let (ts_2, snap_2) = sign_pair(&ts_kp, &snap_kp, 1, 5_000, 1, 5_000, vec![SnapshotEntry::new("acme-role", 1, Some(empty_acme.len() as u64), Some(blake3_hash(&empty_acme))).unwrap()]);
  let vs_2 = state.verify_at(&store, &ts_2, &snap_2, 1_000).unwrap();
  assert!(vs_2.verify_targets_for_role_at(&store, "acme-role", &empty_acme, 1, 1_000).is_ok());

  // 2. Named role bypass: fallback_id (from "**") cannot forge TargetsMeta for named role "acme-role".
  let acme_entry = TargetEntry::for_bytes("plugins/acme/app.wasm", b"acme-app").unwrap();
  let forged_acme = TargetsMeta::sign_deterministic(fallback_kp.secret_key(), TargetsMeta::new_for_role("acme-role", 1, 5_000, vec![acme_entry]).unwrap()).unwrap().to_postcard().unwrap();
  let (ts_3, snap_3) = sign_pair(&ts_kp, &snap_kp, 1, 5_000, 1, 5_000, vec![SnapshotEntry::new("acme-role", 1, Some(forged_acme.len() as u64), Some(blake3_hash(&forged_acme))).unwrap()]);
  let vs_3 = state.verify_at(&store, &ts_3, &snap_3, 1_000).unwrap();
  assert!(matches!(
    vs_3.verify_targets_for_role_at(&store, "acme-role", &forged_acme, 1, 1_000),
    Err(IntegrityError::UnauthorizedTargetPath { key_id, role, .. }) if key_id == fallback_id && role == KeyRoles::TARGETS
  ));

  // 3. Terminating rule cannot be bypassed in single-signer OR multi-signer threshold verification!
  let crit_entry = TargetEntry::for_bytes("plugins/acme/critical/boot.wasm", b"critical-boot").unwrap();
  let crit_by_fallback =
    TargetsMeta::sign_deterministic(fallback_kp.secret_key(), TargetsMeta::new_for_role("fallback-role", 1, 5_000, vec![crit_entry.clone()]).unwrap()).unwrap().to_postcard().unwrap();
  let (ts_4, snap_4) =
    sign_pair(&ts_kp, &snap_kp, 1, 5_000, 1, 5_000, vec![SnapshotEntry::new("fallback-role", 1, Some(crit_by_fallback.len() as u64), Some(blake3_hash(&crit_by_fallback))).unwrap()]);
  let vs_4 = state.verify_at(&store, &ts_4, &snap_4, 1_000).unwrap();
  assert!(matches!(
    vs_4.verify_targets_for_role_at(&store, "fallback-role", &crit_by_fallback, 1, 1_000),
    Err(IntegrityError::UnauthorizedTargetPath { key_id, role, target_path }) if key_id == fallback_id && role == KeyRoles::TARGETS && target_path == "plugins/acme/critical/boot.wasm"
  ));

  // Multi-signer threshold=2 with [sec_kp, fallback_kp] on critical path: fallback_kp is terminated,
  // leaving only 1 valid authorized signer (sec_kp) -> fails with TargetsThresholdNotMet(valid=1).
  let crit_multi =
    TargetsMeta::sign_multi_deterministic(&[sec_kp.secret_key(), fallback_kp.secret_key()], TargetsMeta::new_for_role("targets", 1, 5_000, vec![crit_entry]).unwrap()).unwrap().to_postcard().unwrap();
  let (ts_5, snap_5) = sign_pair(&ts_kp, &snap_kp, 1, 5_000, 1, 5_000, vec![SnapshotEntry::new("targets", 1, Some(crit_multi.len() as u64), Some(blake3_hash(&crit_multi))).unwrap()]);
  let vs_5 = state.verify_at(&store, &ts_5, &snap_5, 1_000).unwrap();
  assert_eq!(
    vs_5.verify_targets_for_role_at(&store, "targets", &crit_multi, 2, 1_000),
    Err(IntegrityError::TargetsThresholdNotMet { target_role: "targets".to_owned(), threshold: 2, valid_signatures: 1 })
  );
  // Threshold=1 succeeds with sec_kp alone counted!
  let vt_ok = vs_5.verify_targets_for_role_at(&store, "targets", &crit_multi, 1, 1_000).unwrap();
  assert_eq!(vt_ok.signer_key_ids(), &[sec_id]);
}

#[test]
fn tuf_targets_verifier_caching_and_high_cardinality_delegation_correctness() {
  let (ts_kp, snap_kp) = (kp(178), kp(179));
  let target_kps: Vec<MlDsa65Keypair> = (0..6u8).map(|i| kp(180 + i)).collect();
  let target_refs: Vec<&MlDsa65Keypair> = target_kps.iter().collect();
  let mut store = build_full_tuf_store(&ts_kp, &snap_kp, &target_refs);
  let target_ids: Vec<Blake3Hash> = target_kps.iter().map(|k| k.public_key().key_id()).collect();

  // Add 24 unrelated delegations (mix of path patterns and hash prefixes) before the matching rule
  // to exercise single-pass per-target delegation evaluation across S=6 signers, T=128 targets, D=25 rules.
  for i in 0..16u8 {
    store.add_delegation(PathDelegation::new(format!("other-pat-{i}"), KeyRoles::TARGETS, vec![target_ids[0]], vec![format!("unrelated/ns-{i}/*")], false).unwrap()).unwrap();
  }
  for i in 0..8u8 {
    store.add_delegation(PathDelegation::new_hash_prefixes(format!("other-bin-{i}"), KeyRoles::TARGETS, vec![target_ids[0]], vec![format!("{i:02x}")], false).unwrap()).unwrap();
  }
  store.add_delegation(PathDelegation::new("releases-all", KeyRoles::TARGETS, target_ids.clone(), vec!["releases/**".into()], true).unwrap()).unwrap();

  let entries: Vec<TargetEntry> = (0..128usize)
    .map(|i| {
      let body = format!("artifact-payload-{i:04}");
      TargetEntry::for_bytes(format!("releases/pkg-{i:04}/mod.wasm"), body.as_bytes()).unwrap()
    })
    .collect();
  let meta = TargetsMeta::new_for_role("releases-all", 1, 5_000, entries).unwrap();
  let sks: Vec<_> = target_kps.iter().map(|k| k.secret_key()).collect();
  let signed_bytes = TargetsMeta::sign_multi_deterministic(&sks, meta).unwrap().to_postcard().unwrap();

  let snap_entry = SnapshotEntry::new("releases-all", 1, Some(signed_bytes.len() as u64), Some(blake3_hash(&signed_bytes))).unwrap();
  let (ts_bytes, snap_bytes) = sign_pair(&ts_kp, &snap_kp, 1, 5_000, 1, 5_000, vec![snap_entry]);
  let state = TufMetadataState::new();
  let verified_snap = state.verify_at(&store, &ts_bytes, &snap_bytes, 1_000).unwrap();

  let mut verifier = TufTargetsVerifier::new(&store, &verified_snap, 1_000);
  assert_eq!(verifier.cached_roles_len(), 0);

  // First verification populates cache with all 6 distinct verified signers.
  let vt = verifier.verify_role("releases-all", &signed_bytes, 4).unwrap();
  assert_eq!(vt.signer_key_ids().len(), 6);
  assert_eq!(vt.len(), 128);
  assert_eq!(verifier.cached_roles_len(), 1);
  assert!(verifier.get_role("releases-all").is_some());

  // Repeated verifications hit the O(1) cache cleanly.
  for _ in 0..16 {
    let cached = verifier.verify_role("releases-all", &signed_bytes, 6).unwrap();
    assert_eq!(cached.len(), 128);
  }
  assert!(verifier.verify_target_bytes("releases-all", "releases/pkg-0042/mod.wasm", b"artifact-payload-0042").is_ok());
  assert!(matches!(verifier.verify_target_bytes("releases-all", "releases/pkg-0042/mod.wasm", b"wrong"), Err(IntegrityError::InvalidLength { .. })));

  // Requesting a higher threshold than cached valid signatures fails closed (does not falsely hit cache).
  assert_eq!(verifier.verify_role("releases-all", &signed_bytes, 7), Err(IntegrityError::TargetsThresholdNotMet { target_role: "releases-all".to_owned(), threshold: 7, valid_signatures: 0 }));

  // Tampered bytes with same length fail closed against snapshot digest even when role is cached.
  let mut tampered = signed_bytes.clone();
  tampered[0] ^= 0xFF;
  assert!(matches!(verifier.verify_role("releases-all", &tampered, 1), Err(IntegrityError::TargetsDigestMismatch { .. })));
}

#[test]
fn trust_store_update_strict_primary_signer_bounds_version_and_symmetric_wire() {
  let (r1, r2, r3, op_kp, rogue_kp) = (kp(220), kp(221), kp(222), kp(223), kp(224));
  let mut store = TrustStore::new();
  store.insert_with_window_and_roles(r1.public_key().clone(), Some(100), Some(10_000), KeyRoles::ROOT).unwrap();
  store.insert_with_window_and_roles(r2.public_key().clone(), Some(100), Some(10_000), KeyRoles::ROOT).unwrap();
  store.insert_with_window_and_roles(r3.public_key().clone(), Some(100), Some(10_000), KeyRoles::ROOT).unwrap();
  store.insert_with_window_and_roles(op_kp.public_key().clone(), Some(100), Some(10_000), KeyRoles::OPERATIONAL).unwrap();
  store.set_root_threshold(2).unwrap();

  // sign_multi aligns store.version with update.body.version, and symmetric postcard+JSON roundtrip works.
  let next_store = store.clone();
  let multi = TrustStoreUpdate::sign_multi_deterministic(&[r1.secret_key(), r2.secret_key()], 1, 5_000, next_store).unwrap();
  assert_eq!(multi.body.store.version(), 1);
  assert_eq!(TrustStoreUpdate::from_postcard(&multi.to_postcard().unwrap()).unwrap(), multi);
  let json_rt: SignedTrustStoreUpdate = serde_json::from_str(&serde_json::to_string(&multi).unwrap()).unwrap();
  assert_eq!(json_rt, multi);

  // sign_rotation also aligns store.version with update.body.version.
  let rot_store = store.clone();
  let rot = TrustStoreUpdate::sign_rotation_deterministic(r1.secret_key(), r3.secret_key(), 1, 5_000, rot_store).unwrap();
  assert_eq!(rot.body.store.version(), 1);

  // Mismatched update.body.store.version != update.body.version is rejected with PolicyViolation.
  let mut mismatched = multi.clone();
  let mut bad_store = store.clone();
  bad_store.set_root_threshold(1).unwrap();
  let u_v1 = TrustStoreUpdate::sign_deterministic(r1.secret_key(), 1, 5_000, bad_store.clone()).unwrap();
  bad_store.apply_signed_update_at(&u_v1, 500).unwrap();
  let u_v2 = TrustStoreUpdate::sign_deterministic(r1.secret_key(), 2, 5_000, bad_store.clone()).unwrap();
  bad_store.apply_signed_update_at(&u_v2, 500).unwrap();
  mismatched.body.store = bad_store; // version 2 != body.version 1
  assert!(matches!(store.verify_signed_update_at(&mismatched, 500), Err(IntegrityError::PolicyViolation(_))));

  // Forged/untrusted primary signer is ALWAYS rejected even if additional_signatures alone satisfies threshold=2.
  let mut forged_primary = TrustStoreUpdate::sign_multi_deterministic(&[rogue_kp.secret_key(), r1.secret_key(), r2.secret_key()], 1, 5_000, store.clone()).unwrap();
  assert!(matches!(store.verify_signed_update_at(&forged_primary, 500), Err(IntegrityError::UntrustedKey(_))));

  // Wrong-role primary signer (OPERATIONAL) is rejected even with 2 valid ROOT additional signatures.
  let wrong_role_primary = TrustStoreUpdate::sign_multi_deterministic(&[op_kp.secret_key(), r1.secret_key(), r2.secret_key()], 1, 5_000, store.clone()).unwrap();
  assert!(matches!(store.verify_signed_update_at(&wrong_role_primary, 500), Err(IntegrityError::UnauthorizedRole { .. })));

  // Tampered primary signature is rejected even with 2 valid ROOT additional signatures.
  let mut bad_primary_sig = TrustStoreUpdate::sign_multi_deterministic(&[r1.secret_key(), r2.secret_key(), r3.secret_key()], 1, 5_000, store.clone()).unwrap();
  let mut sig_bytes = bad_primary_sig.signature.as_bytes().to_vec();
  sig_bytes[0] ^= 0xFF;
  bad_primary_sig.signature = cordis_integrity::MlDsa65Signature::try_from_slice(&sig_bytes).unwrap();
  assert!(matches!(store.verify_signed_update_at(&bad_primary_sig, 500), Err(IntegrityError::VerificationFailed)));

  // Duplicate additional key_id is rejected with PolicyViolation.
  let mut dup_add = multi.clone();
  let dup_entry = dup_add.body.additional_signatures[0].clone();
  dup_add.body.additional_signatures.push(dup_entry);
  assert!(matches!(store.verify_signed_update_at(&dup_add, 500), Err(IntegrityError::PolicyViolation(_))));

  // Exceeding DEFAULT_MAX_ROOT_SIGNATURES is rejected both in verify_signed_update_at and JSON Deserialize.
  let mut over_sigs = multi.clone();
  let template = over_sigs.body.additional_signatures[0].clone();
  over_sigs.body.additional_signatures = vec![template; TrustStore::DEFAULT_MAX_ROOT_SIGNATURES];
  assert!(matches!(store.verify_signed_update_at(&over_sigs, 500), Err(IntegrityError::LimitExceeded { kind: "trust store root signatures", limit: TrustStore::DEFAULT_MAX_ROOT_SIGNATURES, .. })));
  let over_json = serde_json::to_string(&over_sigs).unwrap();
  assert!(serde_json::from_str::<SignedTrustStoreUpdate>(&over_json).is_err());

  // Revoked primary signer is rejected even with 2 valid ROOT additional signatures.
  let mut rev_store = store.clone();
  rev_store.revoke(r1.public_key().key_id());
  forged_primary = TrustStoreUpdate::sign_multi_deterministic(&[r1.secret_key(), r2.secret_key(), r3.secret_key()], 1, 5_000, store.clone()).unwrap();
  assert!(matches!(rev_store.verify_signed_update_at(&forged_primary, 500), Err(IntegrityError::RevokedKey(_))));

  // Symmetric 8-tuple TrustStore rejects legacy 7-tuple postcard encoding.
  let legacy_7 = encode_postcard(&(
    vec![r1.public_key().clone()],
    Vec::<Blake3Hash>::new(),
    vec![(Some(100u64), Some(10_000u64))],
    0u64,
    vec![KeyRoles::ROOT.bits()],
    Vec::<(Blake3Hash, String)>::new(),
    Vec::<()>::new(),
  ))
  .unwrap();
  assert!(matches!(TrustStore::from_postcard(&legacy_7), Err(IntegrityError::Serialization(_))));
}

#[test]
fn delegation_index_parity_across_patterns_hash_bins_terminating_and_mutations() {
  let (k_exact, k_dir, k_wild, k_glob, k_hash1, k_hash2, k_hash3, k_fallback) = (kp(230), kp(231), kp(232), kp(233), kp(234), kp(235), kp(236), kp(237));
  let mut store = TrustStore::new();
  let ids: Vec<_> =
    [&k_exact, &k_dir, &k_wild, &k_glob, &k_hash1, &k_hash2, &k_hash3, &k_fallback].into_iter().map(|k| store.insert_with_roles(k.public_key().clone(), KeyRoles::TARGETS).unwrap()).collect();

  // Order matters when terminating=true across mixed buckets!
  // 0: exact terminating on "pkgs/special/app.wasm"
  store.add_delegation(PathDelegation::new("d-exact-term", KeyRoles::TARGETS, vec![ids[0]], vec!["pkgs/special/app.wasm".into()], true).unwrap()).unwrap();
  // 1: dir prefix on "pkgs/special/*" (should NOT be reached for "pkgs/special/app.wasm" due to d-exact-term)
  store.add_delegation(PathDelegation::new("d-dir", KeyRoles::TARGETS, vec![ids[1]], vec!["pkgs/special/*".into()], false).unwrap()).unwrap();
  // 2: single-segment wildcard with prefix+suffix
  store.add_delegation(PathDelegation::new("d-wild", KeyRoles::TARGETS, vec![ids[2]], vec!["plugins/pre*suf/mod.wasm".into()], false).unwrap()).unwrap();
  // 3: globstar terminating on "intl/**" (including UTF-8 paths)
  store.add_delegation(PathDelegation::new("d-glob-term", KeyRoles::TARGETS, vec![ids[3]], vec!["intl/**".into()], true).unwrap()).unwrap();
  // 4: exact path under "intl/**" that MUST be blocked by earlier terminating globstar
  store.add_delegation(PathDelegation::new("d-blocked-exact", KeyRoles::TARGETS, vec![ids[7]], vec!["intl/日本語/v1/pkg.wasm".into()], false).unwrap()).unwrap();

  let hash_target = "hashed/bin/artifact.tar.zst";
  let target_hex = blake3_hash(hash_target.as_bytes()).to_hex();
  store.add_delegation(PathDelegation::new_hash_prefixes("d-hash1", KeyRoles::TARGETS, vec![ids[4]], vec![target_hex[..1].to_owned()], false).unwrap()).unwrap();
  store.add_delegation(PathDelegation::new_hash_prefixes("d-hash2", KeyRoles::TARGETS, vec![ids[5]], vec![target_hex[..2].to_owned()], false).unwrap()).unwrap();
  store.add_delegation(PathDelegation::new_hash_prefixes("d-hash3", KeyRoles::TARGETS, vec![ids[6]], vec![target_hex[..3].to_owned()], false).unwrap()).unwrap();

  let is_auth = |s: &TrustStore, id: &Blake3Hash, p: &str| s.resolve_key_for_role_and_path_at(id, KeyRoles::TARGETS, p, 1_000).is_ok();

  // Exact terminating blocks later dir prefix.
  assert!(is_auth(&store, &ids[0], "pkgs/special/app.wasm"));
  assert!(!is_auth(&store, &ids[1], "pkgs/special/app.wasm"));
  // Non-exact sibling hits dir prefix.
  assert!(is_auth(&store, &ids[1], "pkgs/special/other.wasm"));
  // Single-segment wildcard matches.
  assert!(is_auth(&store, &ids[2], "plugins/pre-mid-suf/mod.wasm"));
  assert!(!is_auth(&store, &ids[2], "plugins/pre/nested/suf/mod.wasm"));
  // Globstar matches UTF-8 multi-segment path and blocks later exact delegation.
  assert!(is_auth(&store, &ids[3], "intl/日本語/v1/pkg.wasm"));
  assert!(!is_auth(&store, &ids[7], "intl/日本語/v1/pkg.wasm"));
  // 1-char, 2-char, and 3-char hash prefixes all match.
  assert!(is_auth(&store, &ids[4], hash_target));
  assert!(is_auth(&store, &ids[5], hash_target));
  assert!(is_auth(&store, &ids[6], hash_target));

  // Index updates cleanly on remove_delegation and clear_delegations.
  assert!(store.remove_delegation("d-glob-term").is_some());
  assert!(!is_auth(&store, &ids[3], "intl/日本語/v1/pkg.wasm"));
  assert!(is_auth(&store, &ids[7], "intl/日本語/v1/pkg.wasm"));
  // Clearing all delegations restores unrestricted role-wide authorization.
  store.clear_delegations();
  assert!(is_auth(&store, &ids[0], "pkgs/special/app.wasm"));
}

#[test]
fn tuf_targets_to_targets_multi_level_delegations_attenuation_terminating_and_thresholds() {
  let (ts_kp, snap_kp, root_targets_kp) = (kp(240), kp(241), kp(242));
  // Delegated keys are NOT inserted into TrustStore (no Root rotation required).
  let (team_a_kp1, team_a_kp2, sub_kp, fallback_kp, hash_kp) = (kp(243), kp(244), kp(245), kp(246), kp(247));

  let mut store = build_tuf_store(&ts_kp, &snap_kp);
  store.insert_with_window_and_roles(root_targets_kp.public_key().clone(), Some(100), Some(10_000), KeyRoles::TARGETS).unwrap();

  let sub_payload = b"sub-team-wasm-module-v1";
  let escape_payload = b"escape-attempt";
  let fallback_payload = b"fallback-module-v1";
  let hashed_path = "bins/hashed-artifact.bin";
  let hashed_payload = b"hashed-bin-payload";
  let hashed_prefix = blake3_hash(hashed_path.as_bytes()).to_hex()[..2].to_owned();

  // Level 2: `pkg-sub` has both an in-scope target and an out-of-scope target (tests path attenuation).
  let sub_meta = TargetsMeta::new_for_role(
    "pkg-sub",
    1,
    5_000,
    vec![TargetEntry::for_bytes("packages/team-a/sub/app.wasm", sub_payload).unwrap(), TargetEntry::for_bytes("packages/other/escape.wasm", escape_payload).unwrap()],
  )
  .unwrap();
  let sub_bytes = TargetsMeta::sign_deterministic(sub_kp.secret_key(), sub_meta).unwrap().to_postcard().unwrap();

  // Level 1: `team-a` (threshold 2!) delegates `packages/team-a/sub/*` and `packages/other/*` to `pkg-sub`.
  // Because `targets` only granted `packages/team-a/**` to `team-a`, `packages/other/*` MUST be attenuated.
  let team_a_del = TargetsDelegations::new(
    vec![sub_kp.public_key().clone()],
    vec![DelegatedRole::new("pkg-sub", vec![sub_kp.public_key().key_id()], 1, vec!["packages/team-a/sub/*".into(), "packages/other/*".into()], true).unwrap()],
  )
  .unwrap();
  let team_a_meta = TargetsMeta::new_for_role("team-a", 1, 5_000, Vec::new()).unwrap().with_delegations(team_a_del).unwrap();
  let team_a_bytes = TargetsMeta::sign_multi_deterministic(&[team_a_kp1.secret_key(), team_a_kp2.secret_key()], team_a_meta).unwrap().to_postcard().unwrap();

  // Sibling fallback role `team-fallback` defines `packages/team-a/missing.wasm` and `packages/open/ok.wasm`.
  let fallback_meta = TargetsMeta::new_for_role(
    "team-fallback",
    1,
    5_000,
    vec![TargetEntry::for_bytes("packages/team-a/missing.wasm", b"should-be-blocked").unwrap(), TargetEntry::for_bytes("packages/open/ok.wasm", fallback_payload).unwrap()],
  )
  .unwrap();
  let fallback_bytes = TargetsMeta::sign_deterministic(fallback_kp.secret_key(), fallback_meta).unwrap().to_postcard().unwrap();

  // Non-terminating `team-open` has no entry for `packages/open/ok.wasm`, so resolution falls through to `team-fallback`.
  let open_meta = TargetsMeta::new_for_role("team-open", 1, 5_000, Vec::new()).unwrap();
  let open_bytes = TargetsMeta::sign_deterministic(team_a_kp1.secret_key(), open_meta).unwrap().to_postcard().unwrap();

  // Hash-prefix delegated role `hash-bin`.
  let hash_meta = TargetsMeta::new_for_role("hash-bin", 1, 5_000, vec![TargetEntry::for_bytes(hashed_path, hashed_payload).unwrap()]).unwrap();
  let hash_bytes = TargetsMeta::sign_deterministic(hash_kp.secret_key(), hash_meta).unwrap().to_postcard().unwrap();

  // Level 0: top-level `targets` delegates to `team-a` (terminating, threshold 2), `team-open` (non-terminating),
  // `team-fallback`, and `hash-bin`.
  let top_del = TargetsDelegations::new(
    vec![team_a_kp1.public_key().clone(), team_a_kp2.public_key().clone(), fallback_kp.public_key().clone(), hash_kp.public_key().clone()],
    vec![
      DelegatedRole::new("team-a", vec![team_a_kp1.public_key().key_id(), team_a_kp2.public_key().key_id()], 2, vec!["packages/team-a/**".into()], true).unwrap(),
      DelegatedRole::new("team-open", vec![team_a_kp1.public_key().key_id()], 1, vec!["packages/open/*".into()], false).unwrap(),
      DelegatedRole::new("team-fallback", vec![fallback_kp.public_key().key_id()], 1, vec!["packages/**".into()], false).unwrap(),
      DelegatedRole::new_hash_prefixes("hash-bin", vec![hash_kp.public_key().key_id()], 1, vec![hashed_prefix], true).unwrap(),
    ],
  )
  .unwrap();
  let top_meta = TargetsMeta::new(1, 5_000, Vec::new()).unwrap().with_delegations(top_del).unwrap();
  let top_bytes = TargetsMeta::sign_deterministic(root_targets_kp.secret_key(), top_meta).unwrap().to_postcard().unwrap();

  let snap_entries = vec![
    SnapshotEntry::new(TUF_TARGETS_ROLE, 1, Some(top_bytes.len() as u64), Some(blake3_hash(&top_bytes))).unwrap(),
    SnapshotEntry::new("team-a", 1, Some(team_a_bytes.len() as u64), Some(blake3_hash(&team_a_bytes))).unwrap(),
    SnapshotEntry::new("pkg-sub", 1, Some(sub_bytes.len() as u64), Some(blake3_hash(&sub_bytes))).unwrap(),
    SnapshotEntry::new("team-open", 1, Some(open_bytes.len() as u64), Some(blake3_hash(&open_bytes))).unwrap(),
    SnapshotEntry::new("team-fallback", 1, Some(fallback_bytes.len() as u64), Some(blake3_hash(&fallback_bytes))).unwrap(),
    SnapshotEntry::new("hash-bin", 1, Some(hash_bytes.len() as u64), Some(blake3_hash(&hash_bytes))).unwrap(),
  ];
  let (ts_bytes, snap_bytes) = sign_pair(&ts_kp, &snap_kp, 1, 5_000, 1, 5_000, snap_entries);
  let state = TufMetadataState::new();
  let verified_snap = state.verify_at(&store, &ts_bytes, &snap_bytes, 1_000).unwrap();

  let mut verifier = TufTargetsVerifier::new(&store, &verified_snap, 1_000);
  verifier.verify_targets(&top_bytes, 1).unwrap();
  let fetch = |role: &str| -> Result<Option<Vec<u8>>, IntegrityError> {
    Ok(match role {
      "team-a" => Some(team_a_bytes.clone()),
      "pkg-sub" => Some(sub_bytes.clone()),
      "team-open" => Some(open_bytes.clone()),
      "team-fallback" => Some(fallback_bytes.clone()),
      "hash-bin" => Some(hash_bytes.clone()),
      _ => None,
    })
  };

  // Multi-level resolution succeeds without any Root rotation.
  let entry = verifier.resolve_target("packages/team-a/sub/app.wasm", fetch).unwrap().unwrap();
  assert_eq!(entry.length, sub_payload.len() as u64);
  verifier.verify_delegated_target_bytes("packages/team-a/sub/app.wasm", sub_payload, fetch).unwrap();
  assert!(matches!(verifier.verify_delegated_target_bytes("packages/team-a/sub/app.wasm", b"wrong", fetch), Err(IntegrityError::InvalidLength { .. })));

  // Path attenuation blocks child from authorizing paths outside parent's scope.
  assert_eq!(verifier.resolve_target("packages/other/escape.wasm", fetch).unwrap(), None);

  // Terminating `team-a` blocks backtracking to `team-fallback` for `packages/team-a/missing.wasm`.
  assert_eq!(verifier.resolve_target("packages/team-a/missing.wasm", fetch).unwrap(), None);

  // Non-terminating `team-open` falls through to `team-fallback` for `packages/open/ok.wasm`.
  verifier.verify_delegated_target_bytes("packages/open/ok.wasm", fallback_payload, fetch).unwrap();

  // Hash-prefix delegated role resolves and verifies payload bytes.
  verifier.verify_delegated_target_bytes(hashed_path, hashed_payload, fetch).unwrap();

  // Delegated threshold failure: if `team-a` has only 1 signature while threshold is 2, fail closed.
  let single_sig_team_a = TargetsMeta::sign_deterministic(
    team_a_kp1.secret_key(),
    TargetsMeta::new_for_role("team-a", 1, 5_000, Vec::new())
      .unwrap()
      .with_delegations(
        TargetsDelegations::new(vec![sub_kp.public_key().clone()], vec![DelegatedRole::new("pkg-sub", vec![sub_kp.public_key().key_id()], 1, vec!["packages/team-a/sub/*".into()], true).unwrap()])
          .unwrap(),
      )
      .unwrap(),
  )
  .unwrap()
  .to_postcard()
  .unwrap();
  let snap_bad_thresh = vec![
    SnapshotEntry::new(TUF_TARGETS_ROLE, 1, Some(top_bytes.len() as u64), Some(blake3_hash(&top_bytes))).unwrap(),
    SnapshotEntry::new("team-a", 1, Some(single_sig_team_a.len() as u64), Some(blake3_hash(&single_sig_team_a))).unwrap(),
  ];
  let (ts2, snap2) = sign_pair(&ts_kp, &snap_kp, 1, 5_000, 1, 5_000, snap_bad_thresh);
  let vs2 = TufMetadataState::new().verify_at(&store, &ts2, &snap2, 1_000).unwrap();
  let mut v2 = TufTargetsVerifier::new(&store, &vs2, 1_000);
  v2.verify_targets(&top_bytes, 1).unwrap();
  let err = v2
    .resolve_target("packages/team-a/sub/app.wasm", |r| match r {
      "team-a" => Ok(Some(single_sig_team_a.clone())),
      _ => Ok(None),
    })
    .unwrap_err();
  assert!(matches!(err, IntegrityError::TargetsThresholdNotMet { ref target_role, threshold: 2, valid_signatures: 0 } if target_role == "team-a"));
}

#[test]
fn tuf_targets_to_targets_cycle_protection_limits_and_wire_validation() {
  let (ts_kp, snap_kp, root_targets_kp, a_kp, b_kp) = (kp(250), kp(251), kp(252), kp(253), kp(254));
  let mut store = build_tuf_store(&ts_kp, &snap_kp);
  store.insert_with_window_and_roles(root_targets_kp.public_key().clone(), Some(100), Some(10_000), KeyRoles::TARGETS).unwrap();

  // Build cycle: targets -> role-a -> role-b -> role-a
  let role_a_meta = TargetsMeta::new_for_role("role-a", 1, 5_000, Vec::new())
    .unwrap()
    .with_delegations(TargetsDelegations::new(vec![b_kp.public_key().clone()], vec![DelegatedRole::new("role-b", vec![b_kp.public_key().key_id()], 1, vec!["cyc/**".into()], false).unwrap()]).unwrap())
    .unwrap();
  let role_b_meta = TargetsMeta::new_for_role("role-b", 1, 5_000, Vec::new())
    .unwrap()
    .with_delegations(TargetsDelegations::new(vec![a_kp.public_key().clone()], vec![DelegatedRole::new("role-a", vec![a_kp.public_key().key_id()], 1, vec!["cyc/**".into()], false).unwrap()]).unwrap())
    .unwrap();
  let top_meta = TargetsMeta::new(1, 5_000, Vec::new())
    .unwrap()
    .with_delegations(TargetsDelegations::new(vec![a_kp.public_key().clone()], vec![DelegatedRole::new("role-a", vec![a_kp.public_key().key_id()], 1, vec!["cyc/**".into()], false).unwrap()]).unwrap())
    .unwrap();

  let top_bytes = TargetsMeta::sign_deterministic(root_targets_kp.secret_key(), top_meta.clone()).unwrap().to_postcard().unwrap();
  let a_bytes = TargetsMeta::sign_deterministic(a_kp.secret_key(), role_a_meta).unwrap().to_postcard().unwrap();
  let b_bytes = TargetsMeta::sign_deterministic(b_kp.secret_key(), role_b_meta).unwrap().to_postcard().unwrap();

  // Round-trip TargetsMeta with delegations through postcard cleanly.
  let decoded = TargetsMeta::from_postcard(&top_bytes).unwrap();
  assert_eq!(decoded.body, top_meta);

  let snap_entries = vec![
    SnapshotEntry::new(TUF_TARGETS_ROLE, 1, Some(top_bytes.len() as u64), Some(blake3_hash(&top_bytes))).unwrap(),
    SnapshotEntry::new("role-a", 1, Some(a_bytes.len() as u64), Some(blake3_hash(&a_bytes))).unwrap(),
    SnapshotEntry::new("role-b", 1, Some(b_bytes.len() as u64), Some(blake3_hash(&b_bytes))).unwrap(),
  ];
  let (ts_bytes, snap_bytes) = sign_pair(&ts_kp, &snap_kp, 1, 5_000, 1, 5_000, snap_entries);
  let verified_snap = TufMetadataState::new().verify_at(&store, &ts_bytes, &snap_bytes, 1_000).unwrap();
  let fetch = |role: &str| -> Result<Option<Vec<u8>>, IntegrityError> {
    Ok(match role {
      "role-a" => Some(a_bytes.clone()),
      "role-b" => Some(b_bytes.clone()),
      _ => None,
    })
  };

  // Cycle terminates cleanly with Ok(None).
  let mut verifier = TufTargetsVerifier::new(&store, &verified_snap, 1_000);
  verifier.verify_targets(&top_bytes, 1).unwrap();
  assert_eq!(verifier.resolve_target("cyc/item.wasm", fetch).unwrap(), None);

  // Bounded depth limit returns LimitExceeded.
  assert!(matches!(verifier.resolve_target_with_limits("cyc/item.wasm", 1, 64, fetch), Err(IntegrityError::LimitExceeded { kind: "TUF delegation depth", limit: 1, actual: 2 })));

  // Bounded visited roles limit returns LimitExceeded (visited starts with "targets", so limit 2 allows "role-a" and rejects "role-b").
  assert!(matches!(verifier.resolve_target_with_limits("cyc/item.wasm", 16, 2, fetch), Err(IntegrityError::LimitExceeded { kind: "TUF delegated roles visited", limit: 2, actual: 3 })));

  // Validation rejects reserved names, threshold=0, threshold>keys, unknown key_ids, and mixed paths+hash_prefixes.
  for reserved in ["targets", "root", "timestamp", "snapshot"] {
    assert!(matches!(DelegatedRole::new(reserved, vec![a_kp.public_key().key_id()], 1, vec!["a/*".into()], false), Err(IntegrityError::PolicyViolation(_))));
  }
  assert!(matches!(DelegatedRole::new("r1", vec![a_kp.public_key().key_id()], 0, vec!["a/*".into()], false), Err(IntegrityError::PolicyViolation(_))));
  assert!(matches!(DelegatedRole::new("r1", vec![a_kp.public_key().key_id()], 2, vec!["a/*".into()], false), Err(IntegrityError::PolicyViolation(_))));
  let bad_role = DelegatedRole::new("r1", vec![b_kp.public_key().key_id()], 1, vec!["a/*".into()], false).unwrap();
  assert!(matches!(TargetsDelegations::new(vec![a_kp.public_key().clone()], vec![bad_role]), Err(IntegrityError::PolicyViolation(_))));
  let mut mixed = DelegatedRole::new("r1", vec![a_kp.public_key().key_id()], 1, vec!["a/*".into()], false).unwrap();
  mixed.path_hash_prefixes = vec!["ab".into()];
  assert!(matches!(TargetsDelegations::new(vec![a_kp.public_key().clone()], vec![mixed]), Err(IntegrityError::PolicyViolation(_))));
}

#[test]
fn tuf_targets_terminating_delegation_blocks_later_siblings_even_when_role_visited_earlier() {
  let (ts_kp, snap_kp, root_targets_kp, branch_a_kp, branch_b_kp, shared_kp, fallback_kp) = (kp(160), kp(161), kp(162), kp(163), kp(164), kp(165), kp(166));
  let mut store = build_tuf_store(&ts_kp, &snap_kp);
  store.insert_with_window_and_roles(root_targets_kp.public_key().clone(), Some(100), Some(10_000), KeyRoles::TARGETS).unwrap();

  // `shared` has no target for `pkg/blocked.wasm`.
  let shared_meta = TargetsMeta::new_for_role("shared", 1, 5_000, Vec::new()).unwrap();
  let shared_bytes = TargetsMeta::sign_deterministic(shared_kp.secret_key(), shared_meta).unwrap().to_postcard().unwrap();

  // `fallback` has `pkg/blocked.wasm`, which must NOT be reached after a terminating `shared` delegation.
  let fallback_meta = TargetsMeta::new_for_role("fallback", 1, 5_000, vec![TargetEntry::for_bytes("pkg/blocked.wasm", b"must-not-be-reached").unwrap()]).unwrap();
  let fallback_bytes = TargetsMeta::sign_deterministic(fallback_kp.secret_key(), fallback_meta).unwrap().to_postcard().unwrap();

  // `branch-a` delegates non-terminating to `shared`.
  let branch_a_meta = TargetsMeta::new_for_role("branch-a", 1, 5_000, Vec::new())
    .unwrap()
    .with_delegations(
      TargetsDelegations::new(vec![shared_kp.public_key().clone()], vec![DelegatedRole::new("shared", vec![shared_kp.public_key().key_id()], 1, vec!["pkg/**".into()], false).unwrap()]).unwrap(),
    )
    .unwrap();
  let branch_a_bytes = TargetsMeta::sign_deterministic(branch_a_kp.secret_key(), branch_a_meta).unwrap().to_postcard().unwrap();

  // `branch-b` delegates terminating to `shared` (same role name & key set already visited under `branch-a`).
  let branch_b_meta = TargetsMeta::new_for_role("branch-b", 1, 5_000, Vec::new())
    .unwrap()
    .with_delegations(
      TargetsDelegations::new(vec![shared_kp.public_key().clone()], vec![DelegatedRole::new("shared", vec![shared_kp.public_key().key_id()], 1, vec!["pkg/**".into()], true).unwrap()]).unwrap(),
    )
    .unwrap();
  let branch_b_bytes = TargetsMeta::sign_deterministic(branch_b_kp.secret_key(), branch_b_meta).unwrap().to_postcard().unwrap();

  // Case 1: top-level `targets` -> `branch-a` (visits `shared` non-terminating) -> `shared` (terminating) -> `fallback`.
  let top_direct_meta = TargetsMeta::new(1, 5_000, Vec::new())
    .unwrap()
    .with_delegations(
      TargetsDelegations::new(
        vec![branch_a_kp.public_key().clone(), shared_kp.public_key().clone(), fallback_kp.public_key().clone()],
        vec![
          DelegatedRole::new("branch-a", vec![branch_a_kp.public_key().key_id()], 1, vec!["pkg/**".into()], false).unwrap(),
          DelegatedRole::new("shared", vec![shared_kp.public_key().key_id()], 1, vec!["pkg/**".into()], true).unwrap(),
          DelegatedRole::new("fallback", vec![fallback_kp.public_key().key_id()], 1, vec!["pkg/**".into()], false).unwrap(),
        ],
      )
      .unwrap(),
    )
    .unwrap();
  let top_direct_bytes = TargetsMeta::sign_deterministic(root_targets_kp.secret_key(), top_direct_meta).unwrap().to_postcard().unwrap();

  let snap_direct = vec![
    SnapshotEntry::new(TUF_TARGETS_ROLE, 1, Some(top_direct_bytes.len() as u64), Some(blake3_hash(&top_direct_bytes))).unwrap(),
    SnapshotEntry::new("branch-a", 1, Some(branch_a_bytes.len() as u64), Some(blake3_hash(&branch_a_bytes))).unwrap(),
    SnapshotEntry::new("shared", 1, Some(shared_bytes.len() as u64), Some(blake3_hash(&shared_bytes))).unwrap(),
    SnapshotEntry::new("fallback", 1, Some(fallback_bytes.len() as u64), Some(blake3_hash(&fallback_bytes))).unwrap(),
  ];
  let (ts1, snap1) = sign_pair(&ts_kp, &snap_kp, 1, 5_000, 1, 5_000, snap_direct);
  let vs1 = TufMetadataState::new().verify_at(&store, &ts1, &snap1, 1_000).unwrap();
  let mut v1 = TufTargetsVerifier::new(&store, &vs1, 1_000);
  v1.verify_targets(&top_direct_bytes, 1).unwrap();

  let mut fetched_direct = Vec::new();
  let res1 = v1
    .resolve_target("pkg/blocked.wasm", |role| {
      fetched_direct.push(role.to_owned());
      Ok(match role {
        "branch-a" => Some(branch_a_bytes.clone()),
        "shared" => Some(shared_bytes.clone()),
        "fallback" => Some(fallback_bytes.clone()),
        _ => None,
      })
    })
    .unwrap();
  assert_eq!(res1, None);
  assert!(!fetched_direct.iter().any(|r| r == "fallback"), "fallback sibling must not be traversed after terminating shared role");

  // Case 2: nested terminating re-entry: `targets` -> `branch-a` -> `shared` (non-term), then `branch-b` -> `shared` (term), then `fallback`.
  let top_nested_meta = TargetsMeta::new(1, 5_000, Vec::new())
    .unwrap()
    .with_delegations(
      TargetsDelegations::new(
        vec![branch_a_kp.public_key().clone(), branch_b_kp.public_key().clone(), fallback_kp.public_key().clone()],
        vec![
          DelegatedRole::new("branch-a", vec![branch_a_kp.public_key().key_id()], 1, vec!["pkg/**".into()], false).unwrap(),
          DelegatedRole::new("branch-b", vec![branch_b_kp.public_key().key_id()], 1, vec!["pkg/**".into()], false).unwrap(),
          DelegatedRole::new("fallback", vec![fallback_kp.public_key().key_id()], 1, vec!["pkg/**".into()], false).unwrap(),
        ],
      )
      .unwrap(),
    )
    .unwrap();
  let top_nested_bytes = TargetsMeta::sign_deterministic(root_targets_kp.secret_key(), top_nested_meta).unwrap().to_postcard().unwrap();

  let snap_nested = vec![
    SnapshotEntry::new(TUF_TARGETS_ROLE, 1, Some(top_nested_bytes.len() as u64), Some(blake3_hash(&top_nested_bytes))).unwrap(),
    SnapshotEntry::new("branch-a", 1, Some(branch_a_bytes.len() as u64), Some(blake3_hash(&branch_a_bytes))).unwrap(),
    SnapshotEntry::new("branch-b", 1, Some(branch_b_bytes.len() as u64), Some(blake3_hash(&branch_b_bytes))).unwrap(),
    SnapshotEntry::new("shared", 1, Some(shared_bytes.len() as u64), Some(blake3_hash(&shared_bytes))).unwrap(),
    SnapshotEntry::new("fallback", 1, Some(fallback_bytes.len() as u64), Some(blake3_hash(&fallback_bytes))).unwrap(),
  ];
  let (ts2, snap2) = sign_pair(&ts_kp, &snap_kp, 1, 5_000, 1, 5_000, snap_nested);
  let vs2 = TufMetadataState::new().verify_at(&store, &ts2, &snap2, 1_000).unwrap();
  let mut v2 = TufTargetsVerifier::new(&store, &vs2, 1_000);
  v2.verify_targets(&top_nested_bytes, 1).unwrap();

  let mut fetched_nested = Vec::new();
  let res2 = v2
    .resolve_target("pkg/blocked.wasm", |role| {
      fetched_nested.push(role.to_owned());
      Ok(match role {
        "branch-a" => Some(branch_a_bytes.clone()),
        "branch-b" => Some(branch_b_bytes.clone()),
        "shared" => Some(shared_bytes.clone()),
        "fallback" => Some(fallback_bytes.clone()),
        _ => None,
      })
    })
    .unwrap();
  assert_eq!(res2, None);
  assert!(!fetched_nested.iter().any(|r| r == "fallback"), "fallback sibling must not be traversed after nested terminating shared role");
}

#[test]
fn tuf_targets_multipath_same_role_with_alternate_keys_and_thresholds() {
  let (ts_kp, snap_kp, root_targets_kp, b1_kp, b2_kp, wrong_kp, good_kp, extra_kp) = (kp(170), kp(171), kp(172), kp(173), kp(174), kp(175), kp(176), kp(177));
  let mut store = build_tuf_store(&ts_kp, &snap_kp);
  store.insert_with_window_and_roles(root_targets_kp.public_key().clone(), Some(100), Some(10_000), KeyRoles::TARGETS).unwrap();

  let payload = b"verified-via-alternate-key-path";
  let shared_meta = TargetsMeta::new_for_role("shared", 1, 5_000, vec![TargetEntry::for_bytes("pkg/app.wasm", payload).unwrap()]).unwrap();
  let shared_bytes = TargetsMeta::sign_deterministic(good_kp.secret_key(), shared_meta).unwrap().to_postcard().unwrap();

  // `branch-wrong` delegates `shared` under `wrong_kp` (fails verification), non-terminating.
  let branch_wrong_meta = TargetsMeta::new_for_role("branch-wrong", 1, 5_000, Vec::new())
    .unwrap()
    .with_delegations(
      TargetsDelegations::new(vec![wrong_kp.public_key().clone()], vec![DelegatedRole::new("shared", vec![wrong_kp.public_key().key_id()], 1, vec!["pkg/**".into()], false).unwrap()]).unwrap(),
    )
    .unwrap();
  let branch_wrong_bytes = TargetsMeta::sign_deterministic(b1_kp.secret_key(), branch_wrong_meta).unwrap().to_postcard().unwrap();

  // `branch-right` delegates `shared` under `good_kp` (valid alternate key), non-terminating.
  let branch_right_meta = TargetsMeta::new_for_role("branch-right", 1, 5_000, Vec::new())
    .unwrap()
    .with_delegations(
      TargetsDelegations::new(vec![good_kp.public_key().clone()], vec![DelegatedRole::new("shared", vec![good_kp.public_key().key_id()], 1, vec!["pkg/**".into()], false).unwrap()]).unwrap(),
    )
    .unwrap();
  let branch_right_bytes = TargetsMeta::sign_deterministic(b2_kp.secret_key(), branch_right_meta).unwrap().to_postcard().unwrap();

  let top_meta = TargetsMeta::new(1, 5_000, Vec::new())
    .unwrap()
    .with_delegations(
      TargetsDelegations::new(
        vec![b1_kp.public_key().clone(), b2_kp.public_key().clone()],
        vec![
          DelegatedRole::new("branch-wrong", vec![b1_kp.public_key().key_id()], 1, vec!["pkg/**".into()], false).unwrap(),
          DelegatedRole::new("branch-right", vec![b2_kp.public_key().key_id()], 1, vec!["pkg/**".into()], false).unwrap(),
        ],
      )
      .unwrap(),
    )
    .unwrap();
  let top_bytes = TargetsMeta::sign_deterministic(root_targets_kp.secret_key(), top_meta).unwrap().to_postcard().unwrap();

  let snap_entries = vec![
    SnapshotEntry::new(TUF_TARGETS_ROLE, 1, Some(top_bytes.len() as u64), Some(blake3_hash(&top_bytes))).unwrap(),
    SnapshotEntry::new("branch-wrong", 1, Some(branch_wrong_bytes.len() as u64), Some(blake3_hash(&branch_wrong_bytes))).unwrap(),
    SnapshotEntry::new("branch-right", 1, Some(branch_right_bytes.len() as u64), Some(blake3_hash(&branch_right_bytes))).unwrap(),
    SnapshotEntry::new("shared", 1, Some(shared_bytes.len() as u64), Some(blake3_hash(&shared_bytes))).unwrap(),
  ];
  let (ts1, snap1) = sign_pair(&ts_kp, &snap_kp, 1, 5_000, 1, 5_000, snap_entries);
  let vs1 = TufMetadataState::new().verify_at(&store, &ts1, &snap1, 1_000).unwrap();
  let mut v1 = TufTargetsVerifier::new(&store, &vs1, 1_000);
  v1.verify_targets(&top_bytes, 1).unwrap();

  let fetch = |role: &str| -> Result<Option<Vec<u8>>, IntegrityError> {
    Ok(match role {
      "branch-wrong" => Some(branch_wrong_bytes.clone()),
      "branch-right" => Some(branch_right_bytes.clone()),
      "shared" => Some(shared_bytes.clone()),
      _ => None,
    })
  };
  let entry = v1.verify_delegated_target_bytes("pkg/app.wasm", payload, fetch).unwrap();
  assert_eq!(entry.length, payload.len() as u64);

  // Distinct threshold on same key: first path requires threshold 2 (fails), second path requires threshold 1 (succeeds).
  let branch_thresh2_meta = TargetsMeta::new_for_role("branch-wrong", 1, 5_000, Vec::new())
    .unwrap()
    .with_delegations(
      TargetsDelegations::new(
        vec![good_kp.public_key().clone(), extra_kp.public_key().clone()],
        vec![DelegatedRole::new("shared", vec![good_kp.public_key().key_id(), extra_kp.public_key().key_id()], 2, vec!["pkg/**".into()], false).unwrap()],
      )
      .unwrap(),
    )
    .unwrap();
  let branch_thresh2_bytes = TargetsMeta::sign_deterministic(b1_kp.secret_key(), branch_thresh2_meta).unwrap().to_postcard().unwrap();
  let snap_thresh = vec![
    SnapshotEntry::new(TUF_TARGETS_ROLE, 1, Some(top_bytes.len() as u64), Some(blake3_hash(&top_bytes))).unwrap(),
    SnapshotEntry::new("branch-wrong", 1, Some(branch_thresh2_bytes.len() as u64), Some(blake3_hash(&branch_thresh2_bytes))).unwrap(),
    SnapshotEntry::new("branch-right", 1, Some(branch_right_bytes.len() as u64), Some(blake3_hash(&branch_right_bytes))).unwrap(),
    SnapshotEntry::new("shared", 1, Some(shared_bytes.len() as u64), Some(blake3_hash(&shared_bytes))).unwrap(),
  ];
  let (ts2, snap2) = sign_pair(&ts_kp, &snap_kp, 1, 5_000, 1, 5_000, snap_thresh);
  let vs2 = TufMetadataState::new().verify_at(&store, &ts2, &snap2, 1_000).unwrap();
  let mut v2 = TufTargetsVerifier::new(&store, &vs2, 1_000);
  v2.verify_targets(&top_bytes, 1).unwrap();
  v2.verify_delegated_target_bytes("pkg/app.wasm", payload, |role| {
    Ok(match role {
      "branch-wrong" => Some(branch_thresh2_bytes.clone()),
      "branch-right" => Some(branch_right_bytes.clone()),
      "shared" => Some(shared_bytes.clone()),
      _ => None,
    })
  })
  .unwrap();

  // Fail closed when only the mismatched-key path exists (no alternate valid path).
  let top_only_wrong_meta = TargetsMeta::new(1, 5_000, Vec::new())
    .unwrap()
    .with_delegations(
      TargetsDelegations::new(vec![b1_kp.public_key().clone()], vec![DelegatedRole::new("branch-wrong", vec![b1_kp.public_key().key_id()], 1, vec!["pkg/**".into()], false).unwrap()]).unwrap(),
    )
    .unwrap();
  let top_only_wrong_bytes = TargetsMeta::sign_deterministic(root_targets_kp.secret_key(), top_only_wrong_meta).unwrap().to_postcard().unwrap();
  let snap_only_wrong = vec![
    SnapshotEntry::new(TUF_TARGETS_ROLE, 1, Some(top_only_wrong_bytes.len() as u64), Some(blake3_hash(&top_only_wrong_bytes))).unwrap(),
    SnapshotEntry::new("branch-wrong", 1, Some(branch_wrong_bytes.len() as u64), Some(blake3_hash(&branch_wrong_bytes))).unwrap(),
    SnapshotEntry::new("shared", 1, Some(shared_bytes.len() as u64), Some(blake3_hash(&shared_bytes))).unwrap(),
  ];
  let (ts3, snap3) = sign_pair(&ts_kp, &snap_kp, 1, 5_000, 1, 5_000, snap_only_wrong);
  let vs3 = TufMetadataState::new().verify_at(&store, &ts3, &snap3, 1_000).unwrap();
  let mut v3 = TufTargetsVerifier::new(&store, &vs3, 1_000);
  v3.verify_targets(&top_only_wrong_bytes, 1).unwrap();
  let err = v3.resolve_target("pkg/app.wasm", fetch).unwrap_err();
  assert!(matches!(err, IntegrityError::UntrustedKey(id) if id == good_kp.public_key().key_id()));
}

#[test]
fn tuf_targets_cycle_with_distinct_keys_terminates_cleanly_and_honors_terminating_backedge() {
  let (ts_kp, snap_kp, root_targets_kp, a_kp1, a_kp2, b_kp, fallback_kp) = (kp(180), kp(181), kp(182), kp(183), kp(184), kp(185), kp(186));
  let mut store = build_tuf_store(&ts_kp, &snap_kp);
  store.insert_with_window_and_roles(root_targets_kp.public_key().clone(), Some(100), Some(10_000), KeyRoles::TARGETS).unwrap();

  let fallback_payload = b"after-non-terminating-cycle";
  let fallback_meta = TargetsMeta::new_for_role("fallback", 1, 5_000, vec![TargetEntry::for_bytes("cyc/found.wasm", fallback_payload).unwrap()]).unwrap();
  let fallback_bytes = TargetsMeta::sign_deterministic(fallback_kp.secret_key(), fallback_meta).unwrap().to_postcard().unwrap();

  // `role-a` is multi-signed by both `a_kp1` and `a_kp2`; `targets` trusts `a_kp1`, while `role-b` loops back to `role-a` with `a_kp2`.
  let role_a_meta = TargetsMeta::new_for_role("role-a", 1, 5_000, Vec::new())
    .unwrap()
    .with_delegations(TargetsDelegations::new(vec![b_kp.public_key().clone()], vec![DelegatedRole::new("role-b", vec![b_kp.public_key().key_id()], 1, vec!["cyc/**".into()], false).unwrap()]).unwrap())
    .unwrap();
  let role_a_bytes = TargetsMeta::sign_multi_deterministic(&[a_kp1.secret_key(), a_kp2.secret_key()], role_a_meta).unwrap().to_postcard().unwrap();

  let role_b_non_term_meta = TargetsMeta::new_for_role("role-b", 1, 5_000, Vec::new())
    .unwrap()
    .with_delegations(
      TargetsDelegations::new(vec![a_kp2.public_key().clone()], vec![DelegatedRole::new("role-a", vec![a_kp2.public_key().key_id()], 1, vec!["cyc/**".into()], false).unwrap()]).unwrap(),
    )
    .unwrap();
  let role_b_non_term_bytes = TargetsMeta::sign_deterministic(b_kp.secret_key(), role_b_non_term_meta).unwrap().to_postcard().unwrap();

  let role_b_term_meta = TargetsMeta::new_for_role("role-b", 1, 5_000, Vec::new())
    .unwrap()
    .with_delegations(
      TargetsDelegations::new(vec![a_kp2.public_key().clone()], vec![DelegatedRole::new("role-a", vec![a_kp2.public_key().key_id()], 1, vec!["cyc/**".into()], true).unwrap()]).unwrap(),
    )
    .unwrap();
  let role_b_term_bytes = TargetsMeta::sign_deterministic(b_kp.secret_key(), role_b_term_meta).unwrap().to_postcard().unwrap();

  let top_meta = TargetsMeta::new(1, 5_000, Vec::new())
    .unwrap()
    .with_delegations(
      TargetsDelegations::new(
        vec![a_kp1.public_key().clone(), fallback_kp.public_key().clone()],
        vec![
          DelegatedRole::new("role-a", vec![a_kp1.public_key().key_id()], 1, vec!["cyc/**".into()], false).unwrap(),
          DelegatedRole::new("fallback", vec![fallback_kp.public_key().key_id()], 1, vec!["cyc/**".into()], false).unwrap(),
        ],
      )
      .unwrap(),
    )
    .unwrap();
  let top_bytes = TargetsMeta::sign_deterministic(root_targets_kp.secret_key(), top_meta).unwrap().to_postcard().unwrap();

  // Non-terminating back-edge: cycle terminates cleanly without infinite recursion and falls through to `fallback`.
  let snap_non_term = vec![
    SnapshotEntry::new(TUF_TARGETS_ROLE, 1, Some(top_bytes.len() as u64), Some(blake3_hash(&top_bytes))).unwrap(),
    SnapshotEntry::new("role-a", 1, Some(role_a_bytes.len() as u64), Some(blake3_hash(&role_a_bytes))).unwrap(),
    SnapshotEntry::new("role-b", 1, Some(role_b_non_term_bytes.len() as u64), Some(blake3_hash(&role_b_non_term_bytes))).unwrap(),
    SnapshotEntry::new("fallback", 1, Some(fallback_bytes.len() as u64), Some(blake3_hash(&fallback_bytes))).unwrap(),
  ];
  let (ts1, snap1) = sign_pair(&ts_kp, &snap_kp, 1, 5_000, 1, 5_000, snap_non_term);
  let vs1 = TufMetadataState::new().verify_at(&store, &ts1, &snap1, 1_000).unwrap();
  let mut v1 = TufTargetsVerifier::new(&store, &vs1, 1_000);
  v1.verify_targets(&top_bytes, 1).unwrap();
  v1.verify_delegated_target_bytes("cyc/found.wasm", fallback_payload, |role| {
    Ok(match role {
      "role-a" => Some(role_a_bytes.clone()),
      "role-b" => Some(role_b_non_term_bytes.clone()),
      "fallback" => Some(fallback_bytes.clone()),
      _ => None,
    })
  })
  .unwrap();

  // Terminating back-edge: cycle terminates cleanly and blocks backtracking to `fallback`.
  let snap_term = vec![
    SnapshotEntry::new(TUF_TARGETS_ROLE, 1, Some(top_bytes.len() as u64), Some(blake3_hash(&top_bytes))).unwrap(),
    SnapshotEntry::new("role-a", 1, Some(role_a_bytes.len() as u64), Some(blake3_hash(&role_a_bytes))).unwrap(),
    SnapshotEntry::new("role-b", 1, Some(role_b_term_bytes.len() as u64), Some(blake3_hash(&role_b_term_bytes))).unwrap(),
    SnapshotEntry::new("fallback", 1, Some(fallback_bytes.len() as u64), Some(blake3_hash(&fallback_bytes))).unwrap(),
  ];
  let (ts2, snap2) = sign_pair(&ts_kp, &snap_kp, 1, 5_000, 1, 5_000, snap_term);
  let vs2 = TufMetadataState::new().verify_at(&store, &ts2, &snap2, 1_000).unwrap();
  let mut v2 = TufTargetsVerifier::new(&store, &vs2, 1_000);
  v2.verify_targets(&top_bytes, 1).unwrap();

  let mut fetched = Vec::new();
  let res = v2
    .resolve_target("cyc/found.wasm", |role| {
      fetched.push(role.to_owned());
      Ok(match role {
        "role-a" => Some(role_a_bytes.clone()),
        "role-b" => Some(role_b_term_bytes.clone()),
        "fallback" => Some(fallback_bytes.clone()),
        _ => None,
      })
    })
    .unwrap();
  assert_eq!(res, None);
  assert!(!fetched.iter().any(|r| r == "fallback"), "fallback sibling must not be traversed after terminating cyclic back-edge");
}

#[test]
fn tuf_delegation_rejects_revoked_key_expired_metadata_and_snapshot_mismatches() {
  let (ts_kp, snap_kp, root_targets_kp, del_kp) = (kp(190), kp(191), kp(192), kp(193));
  let mut store = build_tuf_store(&ts_kp, &snap_kp);
  store.insert_with_window_and_roles(root_targets_kp.public_key().clone(), Some(100), Some(10_000), KeyRoles::TARGETS).unwrap();

  let del_id = del_kp.public_key().key_id();
  let top_meta = TargetsMeta::new(1, 5_000, Vec::new())
    .unwrap()
    .with_delegations(TargetsDelegations::new(vec![del_kp.public_key().clone()], vec![DelegatedRole::new("team-sec", vec![del_id], 1, vec!["sec/**".into()], true).unwrap()]).unwrap())
    .unwrap();
  let top_bytes = TargetsMeta::sign_deterministic(root_targets_kp.secret_key(), top_meta).unwrap().to_postcard().unwrap();

  let target_entry = TargetEntry::for_bytes("sec/app.wasm", b"secure-wasm").unwrap();
  let child_meta = TargetsMeta::new_for_role("team-sec", 2, 5_000, vec![target_entry.clone()]).unwrap();
  let child_bytes = TargetsMeta::sign_deterministic(del_kp.secret_key(), child_meta).unwrap().to_postcard().unwrap();

  // 1. Revoked delegated key fails closed with IntegrityError::RevokedKey.
  let snap_ok = vec![
    SnapshotEntry::new(TUF_TARGETS_ROLE, 1, Some(top_bytes.len() as u64), Some(blake3_hash(&top_bytes))).unwrap(),
    SnapshotEntry::new("team-sec", 2, Some(child_bytes.len() as u64), Some(blake3_hash(&child_bytes))).unwrap(),
  ];
  let (ts_ok, snap_ok_bytes) = sign_pair(&ts_kp, &snap_kp, 1, 5_000, 1, 5_000, snap_ok);
  let mut revoked_store = store.clone();
  revoked_store.revoke(del_id);
  let vs_rev = TufMetadataState::new().verify_at(&revoked_store, &ts_ok, &snap_ok_bytes, 1_000).unwrap();
  let mut v_rev = TufTargetsVerifier::new(&revoked_store, &vs_rev, 1_000);
  v_rev.verify_targets(&top_bytes, 1).unwrap();
  assert_eq!(v_rev.resolve_target("sec/app.wasm", |r| Ok((r == "team-sec").then(|| child_bytes.clone()))), Err(IntegrityError::RevokedKey(del_id)));

  // 2. Expired delegated metadata fails closed with IntegrityError::TargetsExpired.
  let exp_child = TargetsMeta::sign_deterministic(del_kp.secret_key(), TargetsMeta::new_for_role("team-sec", 2, 999, vec![target_entry.clone()]).unwrap()).unwrap().to_postcard().unwrap();
  let snap_exp = vec![
    SnapshotEntry::new(TUF_TARGETS_ROLE, 1, Some(top_bytes.len() as u64), Some(blake3_hash(&top_bytes))).unwrap(),
    SnapshotEntry::new("team-sec", 2, Some(exp_child.len() as u64), Some(blake3_hash(&exp_child))).unwrap(),
  ];
  let (ts_exp, snap_exp_bytes) = sign_pair(&ts_kp, &snap_kp, 1, 5_000, 1, 5_000, snap_exp);
  let vs_exp = TufMetadataState::new().verify_at(&store, &ts_exp, &snap_exp_bytes, 1_000).unwrap();
  let mut v_exp = TufTargetsVerifier::new(&store, &vs_exp, 1_000);
  v_exp.verify_targets(&top_bytes, 1).unwrap();
  assert_eq!(
    v_exp.resolve_target("sec/app.wasm", |r| Ok((r == "team-sec").then(|| exp_child.clone()))),
    Err(IntegrityError::TargetsExpired { target_role: "team-sec".to_owned(), version: 2, expires_at: 999, now: 1_000 })
  );

  // 3. Snapshot length mismatch & digest mismatch on delegated role.
  let vs_ok = TufMetadataState::new().verify_at(&store, &ts_ok, &snap_ok_bytes, 1_000).unwrap();
  let mut v_len = TufTargetsVerifier::new(&store, &vs_ok, 1_000);
  v_len.verify_targets(&top_bytes, 1).unwrap();
  let mut child_extra = child_bytes.clone();
  child_extra.push(0x00);
  assert_eq!(
    v_len.resolve_target("sec/app.wasm", |r| Ok((r == "team-sec").then(|| child_extra.clone()))),
    Err(IntegrityError::TargetsLengthMismatch { target_role: "team-sec".to_owned(), expected: child_bytes.len() as u64, actual: child_extra.len() as u64 })
  );
  let mut child_flipped = child_bytes.clone();
  child_flipped[0] ^= 0xFF;
  assert!(matches!(
    v_len.resolve_target("sec/app.wasm", |r| Ok((r == "team-sec").then(|| child_flipped.clone()))),
    Err(IntegrityError::TargetsDigestMismatch { target_role, .. }) if target_role == "team-sec"
  ));

  // 4. Snapshot version rollback & version mismatch on delegated role (unpinned snapshot entry).
  let snap_unpinned = vec![SnapshotEntry::new(TUF_TARGETS_ROLE, 1, Some(top_bytes.len() as u64), Some(blake3_hash(&top_bytes))).unwrap(), SnapshotEntry::new("team-sec", 2, None, None).unwrap()];
  let (ts_u, snap_u_bytes) = sign_pair(&ts_kp, &snap_kp, 1, 5_000, 1, 5_000, snap_unpinned);
  let vs_u = TufMetadataState::new().verify_at(&store, &ts_u, &snap_u_bytes, 1_000).unwrap();
  let mut v_u = TufTargetsVerifier::new(&store, &vs_u, 1_000);
  v_u.verify_targets(&top_bytes, 1).unwrap();

  let child_v1 = TargetsMeta::sign_deterministic(del_kp.secret_key(), TargetsMeta::new_for_role("team-sec", 1, 5_000, vec![target_entry.clone()]).unwrap()).unwrap().to_postcard().unwrap();
  assert_eq!(
    v_u.resolve_target("sec/app.wasm", |r| Ok((r == "team-sec").then(|| child_v1.clone()))),
    Err(IntegrityError::TargetRoleRollback { target_role: "team-sec".to_owned(), current_version: 2, incoming_version: 1 })
  );

  let child_v3 = TargetsMeta::sign_deterministic(del_kp.secret_key(), TargetsMeta::new_for_role("team-sec", 3, 5_000, vec![target_entry]).unwrap()).unwrap().to_postcard().unwrap();
  assert_eq!(
    v_u.resolve_target("sec/app.wasm", |r| Ok((r == "team-sec").then(|| child_v3.clone()))),
    Err(IntegrityError::TargetsVersionMismatch { target_role: "team-sec".to_owned(), expected: 2, actual: 3 })
  );

  // 5. Delegated role omitted from Snapshot fails closed with PolicyViolation.
  let snap_missing = vec![SnapshotEntry::new(TUF_TARGETS_ROLE, 1, Some(top_bytes.len() as u64), Some(blake3_hash(&top_bytes))).unwrap()];
  let (ts_m, snap_m_bytes) = sign_pair(&ts_kp, &snap_kp, 1, 5_000, 1, 5_000, snap_missing);
  let vs_m = TufMetadataState::new().verify_at(&store, &ts_m, &snap_m_bytes, 1_000).unwrap();
  let mut v_m = TufTargetsVerifier::new(&store, &vs_m, 1_000);
  v_m.verify_targets(&top_bytes, 1).unwrap();
  assert!(matches!(
    v_m.resolve_target("sec/app.wasm", |r| Ok((r == "team-sec").then(|| child_bytes.clone()))),
    Err(IntegrityError::PolicyViolation(msg)) if msg.contains("team-sec")
  ));
}

#[test]
fn tuf_delegation_crafted_wire_inputs_rejected() {
  let (root_kp, k1, k2) = (kp(194), kp(195), kp(196));
  let (mut pk_a, mut pk_b) = (k1.public_key().clone(), k2.public_key().clone());
  if pk_a.key_id() > pk_b.key_id() {
    core::mem::swap(&mut pk_a, &mut pk_b);
  }
  let (id_a, id_b) = (pk_a.key_id(), pk_b.key_id());

  let valid_sig = TargetsMeta::sign_deterministic(root_kp.secret_key(), TargetsMeta::new(1, 5_000, Vec::new()).unwrap()).unwrap().signatures;
  let encode_with_del = |delegations: TargetsDelegations| -> Vec<u8> {
    let raw = SignedTargetsMeta {
      version: TUF_TARGETS_VERSION,
      body: TargetsMeta { role: TUF_TARGETS_ROLE.to_owned(), version: 1, expires_at: 5_000, targets: Vec::new(), delegations: Some(delegations) },
      signatures: valid_sig.clone(),
    };
    encode_postcard(&raw).unwrap()
  };

  let valid_role = DelegatedRole::new("role-a", vec![id_a], 1, vec!["pkg/*".into()], false).unwrap();

  // Unsorted delegation keys rejected.
  let unsorted_keys = encode_with_del(TargetsDelegations { keys: vec![pk_b.clone(), pk_a.clone()], roles: vec![valid_role.clone()] });
  assert!(matches!(TargetsMeta::from_postcard(&unsorted_keys), Err(IntegrityError::Serialization(m)) if m.contains("out-of-order")));

  // Duplicate delegation keys rejected.
  let dup_keys = encode_with_del(TargetsDelegations { keys: vec![pk_a.clone(), pk_a.clone()], roles: vec![valid_role.clone()] });
  assert!(matches!(TargetsMeta::from_postcard(&dup_keys), Err(IntegrityError::Serialization(m)) if m.contains("duplicate")));

  // Duplicate role names rejected.
  let dup_roles = encode_with_del(TargetsDelegations { keys: vec![pk_a.clone()], roles: vec![valid_role.clone(), valid_role.clone()] });
  assert!(matches!(TargetsMeta::from_postcard(&dup_roles), Err(IntegrityError::Serialization(m)) if m.contains("duplicate")));

  // Unsorted role key_ids rejected.
  let unsorted_role_keys = encode_with_del(TargetsDelegations {
    keys: vec![pk_a.clone(), pk_b.clone()],
    roles: vec![DelegatedRole { name: "role-a".to_owned(), key_ids: vec![id_b, id_a], threshold: 1, paths: vec!["pkg/*".to_owned()], path_hash_prefixes: Vec::new(), terminating: false }],
  });
  assert!(matches!(TargetsMeta::from_postcard(&unsorted_role_keys), Err(IntegrityError::Serialization(_))));

  // Non-canonical path pattern rejected.
  let non_canon_pat = encode_with_del(TargetsDelegations {
    keys: vec![pk_a.clone()],
    roles: vec![DelegatedRole { name: "role-a".to_owned(), key_ids: vec![id_a], threshold: 1, paths: vec!["./pkg/*".to_owned()], path_hash_prefixes: Vec::new(), terminating: false }],
  });
  assert!(matches!(TargetsMeta::from_postcard(&non_canon_pat), Err(IntegrityError::Serialization(m)) if m.contains("non-canonical")));

  // Non-canonical uppercase & unsorted hash prefixes rejected.
  let upper_pfx = encode_with_del(TargetsDelegations {
    keys: vec![pk_a.clone()],
    roles: vec![DelegatedRole { name: "role-a".to_owned(), key_ids: vec![id_a], threshold: 1, paths: Vec::new(), path_hash_prefixes: vec!["AB".to_owned()], terminating: false }],
  });
  assert!(matches!(TargetsMeta::from_postcard(&upper_pfx), Err(IntegrityError::Serialization(m)) if m.contains("non-canonical")));

  let unsorted_pfx = encode_with_del(TargetsDelegations {
    keys: vec![pk_a.clone()],
    roles: vec![DelegatedRole { name: "role-a".to_owned(), key_ids: vec![id_a], threshold: 1, paths: Vec::new(), path_hash_prefixes: vec!["ff".to_owned(), "00".to_owned()], terminating: false }],
  });
  assert!(matches!(TargetsMeta::from_postcard(&unsorted_pfx), Err(IntegrityError::Serialization(_))));

  // Reserved role name on wire rejected.
  let reserved_wire = encode_with_del(TargetsDelegations {
    keys: vec![pk_a.clone()],
    roles: vec![DelegatedRole { name: "root".to_owned(), key_ids: vec![id_a], threshold: 1, paths: vec!["pkg/*".to_owned()], path_hash_prefixes: Vec::new(), terminating: false }],
  });
  assert!(matches!(TargetsMeta::from_postcard(&reserved_wire), Err(IntegrityError::PolicyViolation(_))));

  // Threshold 0 and threshold > key_ids.len() on wire rejected.
  for bad_thresh in [0u32, 2u32] {
    let bad_t = encode_with_del(TargetsDelegations {
      keys: vec![pk_a.clone()],
      roles: vec![DelegatedRole { name: "role-a".to_owned(), key_ids: vec![id_a], threshold: bad_thresh, paths: vec!["pkg/*".to_owned()], path_hash_prefixes: Vec::new(), terminating: false }],
    });
    assert!(matches!(TargetsMeta::from_postcard(&bad_t), Err(IntegrityError::PolicyViolation(_))));
  }

  // Unknown key_id referenced by role on wire rejected.
  let unknown_kid = encode_with_del(TargetsDelegations {
    keys: vec![pk_a],
    roles: vec![DelegatedRole { name: "role-a".to_owned(), key_ids: vec![id_b], threshold: 1, paths: vec!["pkg/*".to_owned()], path_hash_prefixes: Vec::new(), terminating: false }],
  });
  assert!(matches!(TargetsMeta::from_postcard(&unknown_kid), Err(IntegrityError::PolicyViolation(_))));
}

#[test]
fn tuf_delegation_terminating_sibling_preserves_earlier_verification_error() {
  let (ts_kp, snap_kp, root_targets_kp, bad_kp, wrong_kp, term_kp) = (kp(197), kp(198), kp(199), kp(200), kp(121), kp(122));
  let mut store = build_tuf_store(&ts_kp, &snap_kp);
  store.insert_with_window_and_roles(root_targets_kp.public_key().clone(), Some(100), Some(10_000), KeyRoles::TARGETS).unwrap();

  let top_meta = TargetsMeta::new(1, 5_000, Vec::new())
    .unwrap()
    .with_delegations(
      TargetsDelegations::new(
        vec![bad_kp.public_key().clone(), term_kp.public_key().clone()],
        vec![
          // Non-terminating sibling comes first.
          DelegatedRole::new("non-term-bad", vec![bad_kp.public_key().key_id()], 1, vec!["pkg/**".into()], false).unwrap(),
          // Terminating sibling comes second.
          DelegatedRole::new("term-sibling", vec![term_kp.public_key().key_id()], 1, vec!["pkg/**".into()], true).unwrap(),
        ],
      )
      .unwrap(),
    )
    .unwrap();
  let top_bytes = TargetsMeta::sign_deterministic(root_targets_kp.secret_key(), top_meta).unwrap().to_postcard().unwrap();

  let term_empty = TargetsMeta::sign_deterministic(term_kp.secret_key(), TargetsMeta::new_for_role("term-sibling", 1, 5_000, Vec::new()).unwrap()).unwrap().to_postcard().unwrap();
  let term_with_target =
    TargetsMeta::sign_deterministic(term_kp.secret_key(), TargetsMeta::new_for_role("term-sibling", 1, 5_000, vec![TargetEntry::for_bytes("pkg/ok.wasm", b"found-in-term").unwrap()]).unwrap())
      .unwrap()
      .to_postcard()
      .unwrap();

  // Case A: Non-terminating sibling has wrong signature (UntrustedKey), later terminating sibling omits target -> MUST return UntrustedKey (NOT Ok(None)).
  let wrong_sig_bytes = TargetsMeta::sign_deterministic(wrong_kp.secret_key(), TargetsMeta::new_for_role("non-term-bad", 1, 5_000, Vec::new()).unwrap()).unwrap().to_postcard().unwrap();
  let snap_a = vec![
    SnapshotEntry::new(TUF_TARGETS_ROLE, 1, Some(top_bytes.len() as u64), Some(blake3_hash(&top_bytes))).unwrap(),
    SnapshotEntry::new("non-term-bad", 1, Some(wrong_sig_bytes.len() as u64), Some(blake3_hash(&wrong_sig_bytes))).unwrap(),
    SnapshotEntry::new("term-sibling", 1, Some(term_empty.len() as u64), Some(blake3_hash(&term_empty))).unwrap(),
  ];
  let (ts_a, snap_a_bytes) = sign_pair(&ts_kp, &snap_kp, 1, 5_000, 1, 5_000, snap_a);
  let vs_a = TufMetadataState::new().verify_at(&store, &ts_a, &snap_a_bytes, 1_000).unwrap();
  let mut v_a = TufTargetsVerifier::new(&store, &vs_a, 1_000);
  v_a.verify_targets(&top_bytes, 1).unwrap();
  assert_eq!(
    v_a.resolve_target("pkg/missing.wasm", |r| {
      Ok(match r {
        "non-term-bad" => Some(wrong_sig_bytes.clone()),
        "term-sibling" => Some(term_empty.clone()),
        _ => None,
      })
    }),
    Err(IntegrityError::UntrustedKey(wrong_kp.public_key().key_id()))
  );

  // Case B: Non-terminating sibling tampered (TargetsDigestMismatch), later terminating sibling omits target -> MUST return TargetsDigestMismatch.
  let mut tampered_bad = wrong_sig_bytes.clone();
  tampered_bad[0] ^= 0xFF;
  let mut v_b = TufTargetsVerifier::new(&store, &vs_a, 1_000);
  v_b.verify_targets(&top_bytes, 1).unwrap();
  assert!(matches!(
    v_b.resolve_target("pkg/missing.wasm", |r| {
      Ok(match r {
        "non-term-bad" => Some(tampered_bad.clone()),
        "term-sibling" => Some(term_empty.clone()),
        _ => None,
      })
    }),
    Err(IntegrityError::TargetsDigestMismatch { target_role, .. }) if target_role == "non-term-bad"
  ));

  // Case C: Non-terminating sibling rolled back (TargetRoleRollback), later terminating sibling omits target -> MUST return TargetRoleRollback.
  let snap_c = vec![
    SnapshotEntry::new(TUF_TARGETS_ROLE, 1, Some(top_bytes.len() as u64), Some(blake3_hash(&top_bytes))).unwrap(),
    SnapshotEntry::new("non-term-bad", 5, None, None).unwrap(),
    SnapshotEntry::new("term-sibling", 1, Some(term_empty.len() as u64), Some(blake3_hash(&term_empty))).unwrap(),
  ];
  let (ts_c, snap_c_bytes) = sign_pair(&ts_kp, &snap_kp, 1, 5_000, 1, 5_000, snap_c);
  let vs_c = TufMetadataState::new().verify_at(&store, &ts_c, &snap_c_bytes, 1_000).unwrap();
  let mut v_c = TufTargetsVerifier::new(&store, &vs_c, 1_000);
  v_c.verify_targets(&top_bytes, 1).unwrap();
  let rolled_back = TargetsMeta::sign_deterministic(bad_kp.secret_key(), TargetsMeta::new_for_role("non-term-bad", 2, 5_000, Vec::new()).unwrap()).unwrap().to_postcard().unwrap();
  assert_eq!(
    v_c.resolve_target("pkg/missing.wasm", |r| {
      Ok(match r {
        "non-term-bad" => Some(rolled_back.clone()),
        "term-sibling" => Some(term_empty.clone()),
        _ => None,
      })
    }),
    Err(IntegrityError::TargetRoleRollback { target_role: "non-term-bad".to_owned(), current_version: 5, incoming_version: 2 })
  );

  // Case D: If the later terminating sibling actually *finds* the target, resolution succeeds.
  let snap_d = vec![
    SnapshotEntry::new(TUF_TARGETS_ROLE, 1, Some(top_bytes.len() as u64), Some(blake3_hash(&top_bytes))).unwrap(),
    SnapshotEntry::new("non-term-bad", 1, Some(wrong_sig_bytes.len() as u64), Some(blake3_hash(&wrong_sig_bytes))).unwrap(),
    SnapshotEntry::new("term-sibling", 1, Some(term_with_target.len() as u64), Some(blake3_hash(&term_with_target))).unwrap(),
  ];
  let (ts_d, snap_d_bytes) = sign_pair(&ts_kp, &snap_kp, 1, 5_000, 1, 5_000, snap_d);
  let vs_d = TufMetadataState::new().verify_at(&store, &ts_d, &snap_d_bytes, 1_000).unwrap();
  let mut v_d = TufTargetsVerifier::new(&store, &vs_d, 1_000);
  v_d.verify_targets(&top_bytes, 1).unwrap();
  let found = v_d
    .resolve_target("pkg/ok.wasm", |r| {
      Ok(match r {
        "non-term-bad" => Some(wrong_sig_bytes.clone()),
        "term-sibling" => Some(term_with_target.clone()),
        _ => None,
      })
    })
    .unwrap()
    .unwrap();
  assert_eq!(found.path, "pkg/ok.wasm");
}

#[test]
fn tuf_delegation_differential_graph_matches_reference_dfs() {
  use std::collections::{BTreeMap, BTreeSet};

  let (ts_kp, snap_kp, root_kp) = (kp(130), kp(131), kp(132));
  let role_kps: Vec<MlDsa65Keypair> = (0..8u8).map(|i| kp(133 + i)).collect();
  let mut store = build_tuf_store(&ts_kp, &snap_kp);
  store.insert_with_window_and_roles(root_kp.public_key().clone(), Some(100), Some(10_000), KeyRoles::TARGETS).unwrap();

  let hash_p1 = "bins/h1-item.bin";
  let hash_p2 = "bins/h2-item.bin";
  let hash_p3 = "bins/h3-item.bin";
  let h1 = blake3_hash(hash_p1.as_bytes()).to_hex()[..1].to_owned();
  let h2 = blake3_hash(hash_p2.as_bytes()).to_hex()[..2].to_owned();
  let h3 = blake3_hash(hash_p3.as_bytes()).to_hex()[..3].to_owned();

  // Build a multi-level delegation graph with exact, dir-prefix, single-seg wildcard, globstar,
  // 1/2/3-char hash prefixes, terminating vs non-terminating, and attenuation.
  let role_metas: BTreeMap<&str, TargetsMeta> = BTreeMap::from([
    ("r-exact", TargetsMeta::new_for_role("r-exact", 1, 5_000, vec![TargetEntry::for_bytes("exact/only.wasm", b"exact").unwrap()]).unwrap()),
    ("r-dir", TargetsMeta::new_for_role("r-dir", 1, 5_000, vec![TargetEntry::for_bytes("dir/sub/a.wasm", b"dir-a").unwrap()]).unwrap()),
    (
      "r-wild",
      TargetsMeta::new_for_role("r-wild", 1, 5_000, vec![TargetEntry::for_bytes("wild/p-1-s/mod.wasm", b"wild").unwrap(), TargetEntry::for_bytes("wild/blocked.wasm", b"wild-blocked").unwrap()])
        .unwrap(),
    ),
    (
      "r-term",
      TargetsMeta::new_for_role("r-term", 1, 5_000, vec![TargetEntry::for_bytes("intl/日本語/ok.wasm", b"utf8-ok").unwrap()])
        .unwrap()
        .with_delegations(
          TargetsDelegations::new(
            vec![role_kps[7].public_key().clone()],
            vec![DelegatedRole::new("r-leaf", vec![role_kps[7].public_key().key_id()], 1, vec!["intl/sub/**".into(), "outside/**".into()], true).unwrap()],
          )
          .unwrap(),
        )
        .unwrap(),
    ),
    (
      "r-leaf",
      TargetsMeta::new_for_role("r-leaf", 1, 5_000, vec![TargetEntry::for_bytes("intl/sub/deep/app.wasm", b"leaf").unwrap(), TargetEntry::for_bytes("outside/escape.wasm", b"escape").unwrap()])
        .unwrap(),
    ),
    ("r-h1", TargetsMeta::new_for_role("r-h1", 1, 5_000, vec![TargetEntry::for_bytes(hash_p1, b"h1").unwrap()]).unwrap()),
    ("r-h2", TargetsMeta::new_for_role("r-h2", 1, 5_000, vec![TargetEntry::for_bytes(hash_p2, b"h2").unwrap()]).unwrap()),
    ("r-h3", TargetsMeta::new_for_role("r-h3", 1, 5_000, vec![TargetEntry::for_bytes(hash_p3, b"h3").unwrap()]).unwrap()),
    (
      "r-fallback",
      TargetsMeta::new_for_role(
        "r-fallback",
        1,
        5_000,
        vec![TargetEntry::for_bytes("intl/missing.wasm", b"must-not-reach").unwrap(), TargetEntry::for_bytes("dir/other.wasm", b"fallback-dir").unwrap()],
      )
      .unwrap(),
    ),
  ]);

  let key_for = |name: &str| -> &MlDsa65Keypair {
    match name {
      "r-exact" => &role_kps[0],
      "r-dir" => &role_kps[1],
      "r-wild" => &role_kps[2],
      "r-term" => &role_kps[3],
      "r-h1" => &role_kps[4],
      "r-h2" => &role_kps[5],
      "r-h3" => &role_kps[6],
      "r-leaf" => &role_kps[7],
      _ => &role_kps[0],
    }
  };

  let top_del = TargetsDelegations::new(
    role_kps.iter().map(|k| k.public_key().clone()).collect(),
    vec![
      DelegatedRole::new("r-exact", vec![key_for("r-exact").public_key().key_id()], 1, vec!["exact/only.wasm".into()], true).unwrap(),
      DelegatedRole::new("r-dir", vec![key_for("r-dir").public_key().key_id()], 1, vec!["dir/".into()], false).unwrap(),
      DelegatedRole::new("r-wild", vec![key_for("r-wild").public_key().key_id()], 1, vec!["wild/p-?-s/*.wasm".into()], false).unwrap(),
      DelegatedRole::new("r-term", vec![key_for("r-term").public_key().key_id()], 1, vec!["intl/**".into()], true).unwrap(),
      DelegatedRole::new_hash_prefixes("r-h1", vec![key_for("r-h1").public_key().key_id()], 1, vec![h1], false).unwrap(),
      DelegatedRole::new_hash_prefixes("r-h2", vec![key_for("r-h2").public_key().key_id()], 1, vec![h2], false).unwrap(),
      DelegatedRole::new_hash_prefixes("r-h3", vec![key_for("r-h3").public_key().key_id()], 1, vec![h3], false).unwrap(),
      DelegatedRole::new("r-fallback", vec![key_for("r-fallback").public_key().key_id()], 1, vec!["**".into()], false).unwrap(),
    ],
  )
  .unwrap();
  let top_meta = TargetsMeta::new(1, 5_000, Vec::new()).unwrap().with_delegations(top_del).unwrap();
  let top_bytes = TargetsMeta::sign_deterministic(root_kp.secret_key(), top_meta.clone()).unwrap().to_postcard().unwrap();

  let mut wire_map: BTreeMap<String, Vec<u8>> = BTreeMap::new();
  let mut snap_entries = vec![SnapshotEntry::new(TUF_TARGETS_ROLE, 1, Some(top_bytes.len() as u64), Some(blake3_hash(&top_bytes))).unwrap()];
  for (&name, meta) in &role_metas {
    let bytes = TargetsMeta::sign_deterministic(key_for(name).secret_key(), meta.clone()).unwrap().to_postcard().unwrap();
    snap_entries.push(SnapshotEntry::new(name, 1, Some(bytes.len() as u64), Some(blake3_hash(&bytes))).unwrap());
    wire_map.insert(name.to_owned(), bytes);
  }
  let (ts_bytes, snap_bytes) = sign_pair(&ts_kp, &snap_kp, 1, 5_000, 1, 5_000, snap_entries);
  let vs = TufMetadataState::new().verify_at(&store, &ts_bytes, &snap_bytes, 1_000).unwrap();
  let mut verifier = TufTargetsVerifier::new(&store, &vs, 1_000);
  verifier.verify_targets(&top_bytes, 1).unwrap();

  // Independent linear-scan reference DFS using PathDelegation::matches_path for differential comparison.
  fn ref_matches(role: &DelegatedRole, path: &str) -> bool {
    let dummy_id = blake3_hash(b"ref");
    let pd = if !role.path_hash_prefixes.is_empty() {
      PathDelegation::new_hash_prefixes(&role.name, KeyRoles::TARGETS, vec![dummy_id], role.path_hash_prefixes.clone(), role.terminating).unwrap()
    } else {
      PathDelegation::new(&role.name, KeyRoles::TARGETS, vec![dummy_id], role.paths.clone(), role.terminating).unwrap()
    };
    pd.matches_path(path).unwrap()
  }
  fn ref_dfs(metas: &BTreeMap<&str, TargetsMeta>, cur: &TargetsMeta, path: &str, visited: &mut BTreeSet<String>) -> (Option<TargetEntry>, bool) {
    if let Some(entry) = cur.targets.iter().find(|t| t.path == path) {
      return (Some(entry.clone()), false);
    }
    let Some(del) = &cur.delegations else { return (None, false) };
    for role in &del.roles {
      if !ref_matches(role, path) {
        continue;
      }
      if !visited.insert(role.name.clone()) {
        if role.terminating {
          return (None, true);
        }
        continue;
      }
      if let Some(child) = metas.get(role.name.as_str()) {
        let (found, term) = ref_dfs(metas, child, path, visited);
        if found.is_some() || term {
          return (found, term);
        }
      }
      if role.terminating {
        return (None, true);
      }
    }
    (None, false)
  }

  let probe_paths = [
    "exact/only.wasm", "exact/other.wasm", "dir/sub/a.wasm", "dir/other.wasm", "wild/p-1-s/mod.wasm", "wild/p-12-s/mod.wasm", "wild/blocked.wasm", "intl/日本語/ok.wasm", "intl/sub/deep/app.wasm",
    "intl/missing.wasm", "outside/escape.wasm", hash_p1, hash_p2, hash_p3, "completely/unknown.bin",
  ];

  let mut fetch_counts: BTreeMap<String, usize> = BTreeMap::new();
  for round in 0..2 {
    for path in probe_paths {
      let actual = verifier
        .resolve_target(path, |role| {
          *fetch_counts.entry(role.to_owned()).or_default() += 1;
          Ok(wire_map.get(role).cloned())
        })
        .unwrap();
      let mut visited = BTreeSet::from([TUF_TARGETS_ROLE.to_owned()]);
      let (expected, _) = ref_dfs(&role_metas, &top_meta, path, &mut visited);
      assert_eq!(actual, expected, "differential mismatch on round {round} for path {path:?}");
    }
  }
  // Every fetched role must have been verified & cached on the first round and never re-fetched on the second round.
  for (role, count) in &fetch_counts {
    assert_eq!(*count, 1, "role {role:?} should be fetched once and served from Arc cache thereafter");
  }
}
