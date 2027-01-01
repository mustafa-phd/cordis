use crate::common::kp;
use cordis_integrity::codec::encode_postcard;
use cordis_integrity::{
  Blake3Hash, IntegrityError, KeyRoles, MlDsa65Keypair, PathDelegation, SignedEnvelope, SignedSnapshotMeta, SignedTargetsMeta, SignedTimestampMeta, SnapshotEntry, SnapshotMeta, TUF_SNAPSHOT_VERSION,
  TUF_TARGETS_ROLE, TUF_TARGETS_VERSION, TUF_TIMESTAMP_VERSION, TargetEntry, TargetsMeta, TargetsSignature, TimestampMeta, TrustStore, TufMetadataState, blake3_hash, sha256_bytes,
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
    body: TargetsMeta { role: TUF_TARGETS_ROLE.to_owned(), version: 1, expires_at: 5_000, targets: vec![e_b, e_a] },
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
    },
    signatures: vec![valid.signatures[0].clone()],
  };
  assert!(matches!(TargetsMeta::from_postcard(&encode_postcard(&non_canon_path).unwrap()), Err(IntegrityError::Serialization(m)) if m.contains("non-canonical")));
}
