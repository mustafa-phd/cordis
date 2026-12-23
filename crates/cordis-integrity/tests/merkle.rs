use cordis_integrity::*;
use serde::Serialize;

/// Independent reference RFC 6962 MTH(D[0..n]) implementation for cross-checking
/// the incremental indexed Merkle tree inside `IntegrityLedger`.
fn reference_mth(entry_hashes: &[Blake3Hash]) -> Blake3Hash {
  match entry_hashes.len() {
    0 => merkle_empty_hash(),
    1 => merkle_leaf_hash(&entry_hashes[0]),
    n => {
      let k = 1usize << (usize::BITS - 1 - (n - 1).leading_zeros());
      let left = reference_mth(&entry_hashes[..k]);
      let right = reference_mth(&entry_hashes[k..]);
      merkle_node_hash(&left, &right)
    }
  }
}

#[test]
fn merkle_domain_separation_and_reference_roots() {
  let empty = IntegrityLedger::new();
  assert_eq!(empty.merkle_root(), merkle_empty_hash());
  assert_eq!(merkle_empty_hash(), blake3_hash(b""));

  let h0 = blake3_hash(b"entry-0");
  let h1 = blake3_hash(b"entry-1");
  let leaf0 = merkle_leaf_hash(&h0);
  let leaf1 = merkle_leaf_hash(&h1);
  let node01 = merkle_node_hash(&leaf0, &leaf1);

  // Leaf hashing must differ from raw entry hash and from interior node hashing (0x00 vs 0x01).
  assert_ne!(leaf0, h0);
  assert_ne!(leaf0, merkle_empty_hash());
  assert_ne!(node01, leaf0);
  assert_ne!(node01, leaf1);

  // Second-preimage resistance: hashing raw 64-byte concatenation with 0x00 differs from 0x01.
  let mut raw_leaf_like = Blake3Hasher::new();
  raw_leaf_like.update(&[0x00]).update(leaf0.as_bytes()).update(leaf1.as_bytes());
  assert_ne!(raw_leaf_like.finalize(), node01);

  // Incremental Merkle root matches reference RFC 6962 MTH across every size 0..=65.
  let mut ledger = IntegrityLedger::new();
  let mut hashes = Vec::new();
  for i in 0..65u64 {
    assert_eq!(ledger.merkle_root(), reference_mth(&hashes), "mismatch at size {i}");
    let entry = ledger.append(format!("op.{i}"), blake3_hash(&i.to_le_bytes())).clone();
    hashes.push(entry.entry_hash);
    assert_eq!(ledger.merkle_root(), reference_mth(&hashes), "mismatch after push {i}");
  }
  assert!(ledger.verify().is_ok());
}

#[test]
fn merkle_inclusion_proofs_across_all_sizes_and_tamper_rejection() {
  // Empty ledger rejects any inclusion proof request.
  let empty = IntegrityLedger::new();
  assert_eq!(empty.inclusion_proof(0), Err(IntegrityError::MerkleSequenceOutOfRange { seq: 0, tree_size: 0 }));

  // Exhaustively verify every entry for representative power-of-two and non-power-of-two sizes.
  let test_sizes = [1usize, 2, 3, 4, 5, 7, 8, 9, 15, 16, 17, 31, 32, 33];
  for &size in &test_sizes {
    let mut ledger = IntegrityLedger::new();
    let mut hashes = Vec::with_capacity(size);
    for i in 0..size as u64 {
      let e = ledger.append(format!("rec.{i}"), blake3_hash(&i.to_le_bytes()));
      hashes.push(e.entry_hash);
    }
    let root = ledger.merkle_root();
    assert_eq!(root, reference_mth(&hashes));

    for (i, entry_hash) in hashes.iter().enumerate() {
      let proof = ledger.inclusion_proof(i as u64).expect("inclusion proof for retained entry");
      assert_eq!(proof.leaf_index, i as u64);
      assert_eq!(proof.tree_size, size as u64);
      assert!(proof.audit_path.len() <= 64);
      verify_inclusion_proof(&proof, entry_hash, &root).expect("valid inclusion proof");

      // Postcard round-trip of inclusion proof.
      let encoded = proof.to_postcard().expect("encode inclusion proof");
      let decoded = MerkleInclusionProof::from_postcard(&encoded).expect("decode inclusion proof");
      assert_eq!(decoded, proof);
      verify_inclusion_proof(&decoded, entry_hash, &root).expect("decoded inclusion proof verifies");
    }

    // Out-of-range sequence fails with structured error.
    assert_eq!(ledger.inclusion_proof(size as u64), Err(IntegrityError::MerkleSequenceOutOfRange { seq: size as u64, tree_size: size as u64 }));
  }

  // Tamper checks on a non-power-of-two tree (size 9).
  let mut ledger = IntegrityLedger::new();
  for i in 0..9u64 {
    ledger.append(format!("t.{i}"), blake3_hash(&i.to_le_bytes()));
  }
  let root = ledger.merkle_root();
  let entry_hash = ledger.get(4).unwrap().entry_hash;
  let proof = ledger.inclusion_proof(4).unwrap();
  assert!(verify_inclusion_proof(&proof, &entry_hash, &root).is_ok());

  // 1. Tampered entry hash.
  let forged_leaf = blake3_hash(b"forged-entry-hash");
  assert!(matches!(verify_inclusion_proof(&proof, &forged_leaf, &root), Err(IntegrityError::DigestMismatch { .. })));

  // 2. Tampered sibling hash.
  let mut bad_sibling = proof.clone();
  bad_sibling.audit_path[0] = blake3_hash(b"tampered-sibling");
  assert!(matches!(verify_inclusion_proof(&bad_sibling, &entry_hash, &root), Err(IntegrityError::DigestMismatch { .. })));

  // 3. Tampered leaf index.
  let mut bad_index = proof.clone();
  bad_index.leaf_index = 5;
  assert!(verify_inclusion_proof(&bad_index, &entry_hash, &root).is_err());

  // 4. Tampered tree size (too small, too large, zero).
  let mut zero_size = proof.clone();
  zero_size.tree_size = 0;
  assert!(matches!(verify_inclusion_proof(&zero_size, &entry_hash, &root), Err(IntegrityError::InvalidMerkleProof(_))));

  let mut smaller_size = proof.clone();
  smaller_size.tree_size = 4;
  assert!(matches!(verify_inclusion_proof(&smaller_size, &entry_hash, &root), Err(IntegrityError::InvalidMerkleProof(_))));

  let mut smaller_depth = proof.clone();
  smaller_depth.tree_size = 8;
  assert!(matches!(verify_inclusion_proof(&smaller_depth, &entry_hash, &root), Err(IntegrityError::InvalidMerkleProof(_))));

  let mut deeper_size = proof.clone();
  deeper_size.tree_size = 17;
  assert!(matches!(verify_inclusion_proof(&deeper_size, &entry_hash, &root), Err(IntegrityError::InvalidMerkleProof(_))));

  // On rightmost leaf (seq 8 of 9), inflating tree_size to 16 is also rejected.
  let mut last_proof = ledger.inclusion_proof(8).unwrap();
  let last_hash = ledger.get(8).unwrap().entry_hash;
  assert!(verify_inclusion_proof(&last_proof, &last_hash, &root).is_ok());
  last_proof.tree_size = 16;
  assert!(matches!(verify_inclusion_proof(&last_proof, &last_hash, &root), Err(IntegrityError::InvalidMerkleProof(_))));

  // 5. Extra / missing sibling hashes.
  let mut extra_sibling = proof.clone();
  extra_sibling.audit_path.push(blake3_hash(b"extra"));
  assert!(matches!(verify_inclusion_proof(&extra_sibling, &entry_hash, &root), Err(IntegrityError::InvalidMerkleProof(_))));

  let mut truncated_path = proof.clone();
  truncated_path.audit_path.pop();
  assert!(matches!(verify_inclusion_proof(&truncated_path, &entry_hash, &root), Err(IntegrityError::InvalidMerkleProof(_))));

  // 6. Wrong expected root.
  assert!(matches!(verify_inclusion_proof(&proof, &entry_hash, &blake3_hash(b"wrong-root")), Err(IntegrityError::DigestMismatch { .. })));

  // 7. Trailing bytes rejected on postcard decode.
  let mut trailing = proof.to_postcard().unwrap();
  trailing.push(0x01);
  assert!(matches!(MerkleInclusionProof::from_postcard(&trailing), Err(IntegrityError::Serialization(_))));
}

#[test]
fn merkle_inclusion_proofs_after_bounded_eviction_and_postcard_roundtrip() {
  for max_entries in [1usize, 3, 4, 7, 8] {
    let mut full = IntegrityLedger::new();
    let mut bounded = IntegrityLedger::with_max_entries(max_entries);

    for i in 0..35u64 {
      let payload = blake3_hash(&i.to_le_bytes());
      full.append(format!("ev.{i}"), payload);
      bounded.append(format!("ev.{i}"), payload);

      // Evicted ledger's Merkle root MUST always match the unbounded ledger's root.
      assert_eq!(bounded.merkle_root(), full.merkle_root(), "root mismatch at max_entries={max_entries}, i={i}");
    }

    assert!(bounded.verify().is_ok());
    let evicted = bounded.evicted_count();
    let total = bounded.total_count();
    let root = bounded.merkle_root();

    // Every evicted sequence fails with MerkleEntryEvicted.
    for seq in 0..evicted {
      assert_eq!(bounded.inclusion_proof(seq), Err(IntegrityError::MerkleEntryEvicted { seq, evicted_count: evicted }));
    }

    // Every retained sequence succeeds and matches the full ledger's proof.
    for seq in evicted..total {
      let proof = bounded.inclusion_proof(seq).expect("retained inclusion proof after eviction");
      let full_proof = full.inclusion_proof(seq).expect("full inclusion proof");
      assert_eq!(proof, full_proof);
      let entry_hash = bounded.get(seq).unwrap().entry_hash;
      verify_inclusion_proof(&proof, &entry_hash, &root).expect("verify post-eviction inclusion proof");
    }

    // Out-of-range sequence fails with MerkleSequenceOutOfRange.
    assert_eq!(bounded.inclusion_proof(total), Err(IntegrityError::MerkleSequenceOutOfRange { seq: total, tree_size: total }));

    // Postcard round-trip preserves evicted peaks, merkle_root, and inclusion proofs.
    let wire = bounded.to_postcard().expect("encode evicted ledger");
    let restored = IntegrityLedger::from_postcard_verified(&wire).expect("decode evicted ledger");
    assert_eq!(restored.merkle_root(), root);
    for seq in evicted..total {
      let proof = restored.inclusion_proof(seq).expect("restored inclusion proof");
      let entry_hash = restored.get(seq).unwrap().entry_hash;
      verify_inclusion_proof(&proof, &entry_hash, &root).expect("restored proof verifies");
    }
  }
}

#[test]
fn merkle_consistency_proofs_exhaustive_and_fork_rejection() {
  let max_n = 33usize;
  let mut ledger = IntegrityLedger::new();
  let mut roots = vec![ledger.merkle_root()];
  for i in 0..max_n as u64 {
    ledger.append(format!("c.{i}"), blake3_hash(&i.to_le_bytes()));
    roots.push(ledger.merkle_root());
  }

  // Test every (old_size, new_size) pair with 0 <= old_size <= new_size <= max_n.
  for old_size in 0..=max_n {
    for new_size in old_size..=max_n {
      let proof = ledger.consistency_proof(old_size as u64, new_size as u64).expect("consistency proof");
      assert_eq!(proof.old_size, old_size as u64);
      assert_eq!(proof.new_size, new_size as u64);
      verify_consistency_proof(&proof, &roots[old_size], &roots[new_size]).unwrap_or_else(|e| panic!("consistency failed for ({old_size}, {new_size}): {e}"));
    }
  }

  // Postcard round-trip and trailing-byte rejection.
  let sample = ledger.consistency_proof(5, 17).unwrap();
  let wire = sample.to_postcard().unwrap();
  let decoded = MerkleConsistencyProof::from_postcard(&wire).unwrap();
  assert_eq!(decoded, sample);
  verify_consistency_proof(&decoded, &roots[5], &roots[17]).unwrap();

  let mut trailing = wire;
  trailing.push(0xFF);
  assert!(matches!(MerkleConsistencyProof::from_postcard(&trailing), Err(IntegrityError::Serialization(_))));

  // Invalid size arguments rejected.
  assert!(matches!(ledger.consistency_proof(10, 5), Err(IntegrityError::InvalidMerkleProof(_))));
  assert_eq!(ledger.consistency_proof(5, (max_n + 1) as u64), Err(IntegrityError::MerkleSequenceOutOfRange { seq: (max_n + 1) as u64, tree_size: max_n as u64 }));

  // Forked history detection: build a second ledger diverging at entry 2.
  let mut forked = IntegrityLedger::new();
  for i in 0..17u64 {
    let payload = if i == 2 { blake3_hash(b"diverged-entry-2") } else { blake3_hash(&i.to_le_bytes()) };
    forked.append(format!("c.{i}"), payload);
  }
  let forked_root_17 = forked.merkle_root();
  assert_ne!(forked_root_17, roots[17]);

  // Proof from original ledger cannot link original old_root(5) to forked new_root(17).
  assert!(matches!(verify_consistency_proof(&sample, &roots[5], &forked_root_17), Err(IntegrityError::DigestMismatch { .. })));

  // Proof from forked ledger cannot link original old_root(5) to forked new_root(17).
  let forked_proof = forked.consistency_proof(5, 17).unwrap();
  assert!(matches!(verify_consistency_proof(&forked_proof, &roots[5], &forked_root_17), Err(IntegrityError::DigestMismatch { .. })));

  // Tampering with a proof node is rejected.
  let mut bad_node = sample.clone();
  bad_node.proof_nodes[0] = blake3_hash(b"tampered-node");
  assert!(matches!(verify_consistency_proof(&bad_node, &roots[5], &roots[17]), Err(IntegrityError::DigestMismatch { .. })));

  // Extra or missing proof nodes are rejected.
  let mut extra_node = sample.clone();
  extra_node.proof_nodes.push(blake3_hash(b"extra"));
  assert!(matches!(verify_consistency_proof(&extra_node, &roots[5], &roots[17]), Err(IntegrityError::InvalidMerkleProof(_))));

  let mut missing_node = sample.clone();
  missing_node.proof_nodes.pop();
  assert!(matches!(verify_consistency_proof(&missing_node, &roots[5], &roots[17]), Err(IntegrityError::InvalidMerkleProof(_))));

  // Equal sizes with different roots rejected.
  let eq_proof = ledger.consistency_proof(8, 8).unwrap();
  assert!(matches!(verify_consistency_proof(&eq_proof, &roots[8], &roots[9]), Err(IntegrityError::DigestMismatch { .. })));

  // Empty old_size with non-empty old_root rejected.
  let zero_proof = ledger.consistency_proof(0, 8).unwrap();
  assert!(matches!(verify_consistency_proof(&zero_proof, &roots[1], &roots[8]), Err(IntegrityError::DigestMismatch { .. })));
}

#[test]
fn merkle_consistency_proofs_after_bounded_eviction() {
  let mut ledger = IntegrityLedger::with_max_entries(8);
  let mut roots = vec![ledger.merkle_root()];
  for i in 0..24u64 {
    ledger.append(format!("b.{i}"), blake3_hash(&i.to_le_bytes()));
    roots.push(ledger.merkle_root());
  }
  assert_eq!(ledger.evicted_count(), 16);
  assert_eq!(ledger.total_count(), 24);

  // Consistency proofs for old_size >= evicted_count (including power-of-two 16 and non-power-of-two 17..24) succeed.
  for old_size in 16..=24u64 {
    for new_size in old_size..=24u64 {
      let proof = ledger.consistency_proof(old_size, new_size).expect("post-eviction consistency proof");
      verify_consistency_proof(&proof, &roots[old_size as usize], &roots[new_size as usize]).expect("verify post-eviction consistency proof");
    }
  }

  // Interior evicted size (e.g. old_size = 5, inside evicted [0, 16)) fails cleanly with MerkleProofUnavailable.
  assert!(matches!(ledger.consistency_proof(5, 24), Err(IntegrityError::MerkleProofUnavailable(_))));

  // Also test non-power-of-two evicted_count (evicted_count = 13, total = 21).
  let mut ledger2 = IntegrityLedger::with_max_entries(8);
  let mut roots2 = vec![ledger2.merkle_root()];
  for i in 0..21u64 {
    ledger2.append(format!("np.{i}"), blake3_hash(&i.to_le_bytes()));
    roots2.push(ledger2.merkle_root());
  }
  assert_eq!(ledger2.evicted_count(), 13);
  for old_size in 13..=21u64 {
    let proof = ledger2.consistency_proof(old_size, 21).expect("non-pow2 post-eviction consistency");
    verify_consistency_proof(&proof, &roots2[old_size as usize], &roots2[21]).expect("verify non-pow2 post-eviction consistency");
  }
}

#[cfg(feature = "pqc")]
#[test]
fn ledger_checkpoint_v2_merkle_root_binding_and_v1_backward_compat() {
  let kp = MlDsa65Keypair::from_seed(&[0x91u8; ML_DSA_65_SEED_LEN]);
  let mut store = TrustStore::new();
  store.insert(kp.public_key().clone()).unwrap();

  let mut ledger = IntegrityLedger::new();
  for i in 0..7u64 {
    ledger.append(format!("event.{i}"), blake3_hash(&i.to_le_bytes()));
  }
  let cp_a = ledger.sign_checkpoint_deterministic(kp.secret_key()).expect("sign v2 checkpoint A");
  assert_eq!(cp_a.version, LEDGER_CHECKPOINT_VERSION_V2);
  assert_eq!(cp_a.entry_count, 7);
  assert_eq!(cp_a.head_hash, ledger.head());
  assert_eq!(cp_a.merkle_root, Some(ledger.merkle_root()));
  assert!(ledger.verify_checkpoint(&cp_a, kp.public_key()).is_ok());
  assert!(ledger.verify_checkpoint_with_trust_store(&cp_a, &store).is_ok());
  assert!(cp_a.verify_signature(kp.public_key()).is_ok());
  assert!(cp_a.verify_signature_with_trust_store(&store).is_ok());

  // Postcard round-trip of v2 checkpoint.
  let v2_wire = cp_a.to_postcard().expect("encode v2 checkpoint");
  let v2_decoded = LedgerCheckpoint::from_postcard(&v2_wire).expect("decode v2 checkpoint");
  assert_eq!(v2_decoded, cp_a);
  assert!(ledger.verify_checkpoint(&v2_decoded, kp.public_key()).is_ok());

  // Tampering with merkle_root is rejected by both verify_checkpoint and verify_checkpoint_with_trust_store.
  let mut bad_root = cp_a.clone();
  bad_root.merkle_root = Some(blake3_hash(b"forged-merkle-root"));
  assert!(matches!(ledger.verify_checkpoint(&bad_root, kp.public_key()), Err(IntegrityError::DigestMismatch { .. })));
  assert!(matches!(ledger.verify_checkpoint_with_trust_store(&bad_root, &store), Err(IntegrityError::DigestMismatch { .. })));
  assert_eq!(bad_root.verify_signature(kp.public_key()), Err(IntegrityError::VerificationFailed));

  // Missing merkle_root on v2 checkpoint is rejected.
  let mut missing_root = cp_a.clone();
  missing_root.merkle_root = None;
  assert!(matches!(ledger.verify_checkpoint(&missing_root, kp.public_key()), Err(IntegrityError::Serialization(_))));
  assert!(matches!(missing_root.verify_signature(kp.public_key()), Err(IntegrityError::Serialization(_))));

  // End-to-end light client + auditor flow across two v2 checkpoints A (size 7) -> B (size 15).
  for i in 7..15u64 {
    ledger.append(format!("event.{i}"), blake3_hash(&i.to_le_bytes()));
  }
  let cp_b = ledger.sign_checkpoint_deterministic(kp.secret_key()).expect("sign v2 checkpoint B");
  assert!(cp_b.verify_signature_with_trust_store(&store).is_ok());

  // Light client verifies entry 10 against signed checkpoint B without the full ledger.
  let inc_proof = ledger.inclusion_proof(10).unwrap();
  let entry_10 = ledger.get(10).unwrap().entry_hash;
  verify_inclusion_proof(&inc_proof, &entry_10, &cp_b.merkle_root.unwrap()).expect("light client inclusion check");

  // Auditor verifies append-only consistency between checkpoint A and checkpoint B.
  let cons_proof = ledger.consistency_proof(cp_a.entry_count, cp_b.entry_count).unwrap();
  verify_consistency_proof(&cons_proof, &cp_a.merkle_root.unwrap(), &cp_b.merkle_root.unwrap()).expect("auditor consistency check");

  // Version 1 checkpoint backward-compatible wire decoding and verification.
  #[derive(Serialize)]
  struct LegacyV1CheckpointWire {
    version: u16,
    entry_count: u64,
    head_hash: Blake3Hash,
    key_id: Blake3Hash,
    signature: MlDsa65Signature,
  }
  let v1_payload = LedgerCheckpoint::signing_payload(LEDGER_CHECKPOINT_VERSION_V1, ledger.total_count(), &ledger.head(), &kp.public_key().key_id());
  let v1_sig = kp.secret_key().sign_deterministic(v1_payload.as_bytes(), b"cordis:integrity:ledger-checkpoint:v1").expect("sign v1 checkpoint");
  let v1_wire = postcard::to_allocvec(&LegacyV1CheckpointWire {
    version: LEDGER_CHECKPOINT_VERSION_V1,
    entry_count: ledger.total_count(),
    head_hash: ledger.head(),
    key_id: kp.public_key().key_id(),
    signature: v1_sig,
  })
  .expect("encode legacy v1 wire");

  let v1_decoded = LedgerCheckpoint::from_postcard(&v1_wire).expect("decode legacy v1 checkpoint");
  assert_eq!(v1_decoded.version, LEDGER_CHECKPOINT_VERSION_V1);
  assert_eq!(v1_decoded.merkle_root, None);
  assert_eq!(v1_decoded.entry_count, 15);
  assert_eq!(v1_decoded.head_hash, ledger.head());
  assert!(ledger.verify_checkpoint(&v1_decoded, kp.public_key()).is_ok());
  assert!(ledger.verify_checkpoint_with_trust_store(&v1_decoded, &store).is_ok());
  assert!(v1_decoded.verify_signature(kp.public_key()).is_ok());

  // Re-encoding a v1 checkpoint preserves exact legacy 5-field wire bytes.
  assert_eq!(v1_decoded.to_postcard().unwrap(), v1_wire);

  // Trailing bytes on a v1 checkpoint are rejected.
  let mut v1_trailing = v1_wire;
  v1_trailing.push(0x00);
  assert!(matches!(LedgerCheckpoint::from_postcard(&v1_trailing), Err(IntegrityError::Serialization(_))));
}

#[cfg(feature = "pqc")]
#[test]
fn ledger_verify_and_evicted_peaks_tamper_detection() {
  let kp = MlDsa65Keypair::from_seed(&[0x92u8; ML_DSA_65_SEED_LEN]);
  let mut ledger = IntegrityLedger::with_max_entries(4);
  for i in 0..10u64 {
    ledger.append(format!("k.{i}"), blake3_hash(&i.to_le_bytes()));
  }
  let cp = ledger.sign_checkpoint_deterministic(kp.secret_key()).expect("sign evicted v2 checkpoint");
  assert_eq!(cp.merkle_root, Some(ledger.merkle_root()));

  // Tamper with the encoded evicted_peaks count (evicted_count=6 expects 2 peaks; provide 1).
  let bad_peak_count_wire = postcard::to_allocvec(&((ledger.evicted_count(), ledger.anchor_prev_hash(), ledger.entries()), vec![blake3_hash(b"only-one")])).unwrap();
  assert!(matches!(IntegrityLedger::from_postcard_verified(&bad_peak_count_wire), Err(IntegrityError::Serialization(msg)) if msg.contains("evicted merkle peak count")));

  // Tamper with an evicted peak hash: verify_checkpoint catches the forged merkle_root.
  let forged_peaks_wire = postcard::to_allocvec(&((ledger.evicted_count(), ledger.anchor_prev_hash(), ledger.entries()), vec![blake3_hash(b"fake-peak-0"), blake3_hash(b"fake-peak-1")])).unwrap();
  let forged_ledger = IntegrityLedger::from_postcard_verified(&forged_peaks_wire).expect("structurally valid entries");
  assert_ne!(forged_ledger.merkle_root(), ledger.merkle_root());
  assert!(matches!(forged_ledger.verify_checkpoint(&cp, kp.public_key()), Err(IntegrityError::DigestMismatch { label, .. }) if label.contains("merkle root")));

  // Legacy 3-field evicted ledger wire decodes cleanly for backward compatibility and fails
  // cleanly with MerkleProofUnavailable on proof/v2-sign requests.
  let legacy_evicted_wire = postcard::to_allocvec(&(ledger.evicted_count(), ledger.anchor_prev_hash(), ledger.entries())).unwrap();
  let legacy_restored = IntegrityLedger::from_postcard_verified(&legacy_evicted_wire).expect("legacy 3-field evicted ledger decodes");
  assert!(legacy_restored.verify().is_ok());
  assert!(matches!(legacy_restored.inclusion_proof(6), Err(IntegrityError::MerkleProofUnavailable(_))));
  assert!(matches!(legacy_restored.consistency_proof(6, 10), Err(IntegrityError::MerkleProofUnavailable(_))));
  assert!(matches!(legacy_restored.sign_checkpoint_deterministic(kp.secret_key()), Err(IntegrityError::MerkleProofUnavailable(_))));
}

#[cfg(feature = "pqc")]
#[test]
fn offline_verification_bundle_roundtrip_quorum_eviction_and_tamper_rejection() {
  let kp1 = MlDsa65Keypair::from_seed(&[0xe1u8; ML_DSA_65_SEED_LEN]);
  let kp2 = MlDsa65Keypair::from_seed(&[0xe2u8; ML_DSA_65_SEED_LEN]);
  let kp_unknown = MlDsa65Keypair::from_seed(&[0xe3u8; ML_DSA_65_SEED_LEN]);

  let mut store = TrustStore::new();
  let id1 = store.insert(kp1.public_key().clone()).unwrap();
  store.insert(kp2.public_key().clone()).unwrap();

  let mut ledger = IntegrityLedger::new();
  for i in 0..5u64 {
    ledger.append(format!("phase1.{i}"), blake3_hash(&i.to_le_bytes()));
  }
  let old_root = ledger.merkle_root();
  let old_size = ledger.total_count();

  for i in 5..12u64 {
    ledger.append(format!("phase2.{i}"), blake3_hash(&i.to_le_bytes()));
  }

  // 1. Freshly signed v2 bundle round-trips and verifies offline without the ledger.
  let bundle_v2 = ledger.sign_and_export_offline_bundle_deterministic(7, kp1.secret_key()).expect("export v2 bundle");
  assert_eq!(bundle_v2.version, OFFLINE_BUNDLE_VERSION_V1);
  assert_eq!(bundle_v2.entry.seq, 7);
  assert_eq!(bundle_v2.inclusion_proof.tree_size, 12);
  assert_eq!(bundle_v2.checkpoint.entry_count, 12);
  assert!(bundle_v2.consistency_proof.is_none());

  let wire = bundle_v2.to_postcard().expect("encode bundle");
  let decoded = OfflineVerificationBundle::from_postcard(&wire).expect("decode bundle");
  assert_eq!(decoded, bundle_v2);
  assert!(decoded.verify_offline(&store).is_ok());
  assert_eq!(decoded.verify_offline_quorum(&store, 1), Ok(1));
  assert_eq!(decoded.verify_offline_quorum(&store, 2), Err(IntegrityError::QuorumNotMet { required: 2, verified: 1 }));

  // 2. Malformed, trailing bytes, wrong bundle version, and oversized payload fail cleanly.
  let mut trailing = wire.clone();
  trailing.push(0x42);
  assert!(matches!(OfflineVerificationBundle::from_postcard(&trailing), Err(IntegrityError::Serialization(msg)) if msg.contains("trailing")));
  assert!(matches!(OfflineVerificationBundle::from_postcard(&wire[..wire.len() / 2]), Err(IntegrityError::Serialization(_))));
  assert!(matches!(OfflineVerificationBundle::from_postcard_with_max_bytes(&wire, wire.len() - 1), Err(IntegrityError::LimitExceeded { kind: "postcard bytes", .. })));

  let mut bad_ver = decoded.clone();
  bad_ver.version = 99;
  let bad_ver_wire = bad_ver.to_postcard().unwrap();
  assert!(matches!(OfflineVerificationBundle::from_postcard(&bad_ver_wire), Err(IntegrityError::Serialization(_))));
  assert!(matches!(bad_ver.verify_offline(&store), Err(IntegrityError::Serialization(_))));

  // 3. Tampered entry payload_hash / kind / entry_hash is rejected.
  let mut tampered_payload = decoded.clone();
  tampered_payload.entry.payload_hash = blake3_hash(b"forged-payload");
  assert!(matches!(tampered_payload.verify_offline(&store), Err(IntegrityError::EntryHashMismatch { index: 7, .. })));

  let mut tampered_kind = decoded.clone();
  tampered_kind.entry.kind = "evil.kind".into();
  assert!(matches!(tampered_kind.verify_offline(&store), Err(IntegrityError::EntryHashMismatch { index: 7, .. })));

  // 4. Mismatched inclusion_proof.tree_size vs checkpoint.entry_count is rejected.
  let mut bad_tree_size = decoded.clone();
  bad_tree_size.inclusion_proof.tree_size = 11;
  assert!(matches!(bad_tree_size.verify_offline(&store), Err(IntegrityError::InvalidMerkleProof(_))));

  // 5. Mismatched inclusion_proof.leaf_index vs entry.seq is rejected.
  let mut bad_leaf_idx = decoded.clone();
  bad_leaf_idx.inclusion_proof.leaf_index = 6;
  assert!(matches!(bad_leaf_idx.verify_offline(&store), Err(IntegrityError::InvalidMerkleProof(_))));

  // 6. Tampered inclusion proof sibling is rejected with DigestMismatch.
  let mut bad_sibling = decoded.clone();
  bad_sibling.inclusion_proof.audit_path[0] = blake3_hash(b"forged-sibling");
  assert!(matches!(bad_sibling.verify_offline(&store), Err(IntegrityError::DigestMismatch { .. })));

  // 7. Untrusted key is rejected.
  let untrusted_bundle = ledger.sign_and_export_offline_bundle_deterministic(7, kp_unknown.secret_key()).expect("export untrusted bundle");
  assert_eq!(untrusted_bundle.verify_offline(&store), Err(IntegrityError::UntrustedKey(kp_unknown.public_key().key_id())));

  // 8. V1 checkpoint lacking merkle_root is rejected by both export_offline_bundle and verify_offline.
  #[derive(Serialize)]
  struct LegacyV1Wire {
    version: u16,
    entry_count: u64,
    head_hash: Blake3Hash,
    key_id: Blake3Hash,
    signature: MlDsa65Signature,
  }
  let v1_payload = LedgerCheckpoint::signing_payload(LEDGER_CHECKPOINT_VERSION_V1, ledger.total_count(), &ledger.head(), &id1);
  let v1_sig = kp1.secret_key().sign_deterministic(v1_payload.as_bytes(), b"cordis:integrity:ledger-checkpoint:v1").unwrap();
  let v1_wire = postcard::to_allocvec(&LegacyV1Wire { version: LEDGER_CHECKPOINT_VERSION_V1, entry_count: ledger.total_count(), head_hash: ledger.head(), key_id: id1, signature: v1_sig }).unwrap();
  let cp_v1 = LedgerCheckpoint::from_postcard(&v1_wire).expect("decode v1");
  assert!(matches!(ledger.export_offline_bundle(7, cp_v1.clone(), None), Err(IntegrityError::Serialization(_))));

  let mut v1_bundle = decoded.clone();
  v1_bundle.checkpoint = cp_v1;
  assert!(matches!(v1_bundle.verify_offline(&store), Err(IntegrityError::Serialization(_))));

  // 9. V3 multisig checkpoint + consistency proof in OfflineVerificationBundle.
  let mut cp_v3 = ledger.sign_checkpoint_multisig_deterministic(kp1.secret_key()).expect("sign v3");
  cp_v3.cosign_deterministic(kp2.secret_key()).expect("cosign kp2");
  let cons_proof = ledger.consistency_proof(old_size, ledger.total_count()).expect("consistency proof");
  let bundle_v3 = ledger.export_offline_bundle(9, cp_v3, Some(cons_proof)).expect("export v3 bundle");
  let wire_v3 = bundle_v3.to_postcard().expect("encode v3 bundle");
  let decoded_v3 = OfflineVerificationBundle::from_postcard(&wire_v3).expect("decode v3 bundle");
  assert_eq!(decoded_v3, bundle_v3);
  assert!(decoded_v3.verify_offline(&store).is_ok());
  assert_eq!(decoded_v3.verify_offline_quorum(&store, 2), Ok(2));
  assert!(decoded_v3.verify_consistency(&old_root).is_ok());
  assert!(matches!(decoded_v3.verify_consistency(&blake3_hash(b"wrong-old-root")), Err(IntegrityError::DigestMismatch { .. })));

  // 10. Revoking kp1 rejects v2 bundle with RevokedKey and drops v3 bundle below threshold 2.
  store.revoke(id1);
  assert_eq!(decoded.verify_offline(&store), Err(IntegrityError::RevokedKey(id1)));
  assert_eq!(decoded_v3.verify_offline_quorum(&store, 2), Err(IntegrityError::QuorumNotMet { required: 2, verified: 1 }));
  assert_eq!(decoded_v3.verify_offline_quorum(&store, 1), Ok(1));

  // 11. Bounded evicted ledger exports and verifies offline bundles for retained entries.
  let mut evicted_ledger = IntegrityLedger::with_max_entries(4);
  for i in 0..10u64 {
    evicted_ledger.append(format!("ev.{i}"), blake3_hash(&i.to_le_bytes()));
  }
  assert_eq!(evicted_ledger.evicted_count(), 6);
  let evicted_bundle = evicted_ledger.sign_and_export_offline_bundle_deterministic(8, kp2.secret_key()).expect("export post-eviction bundle");
  let evicted_wire = evicted_bundle.to_postcard().expect("encode post-eviction bundle");
  let evicted_decoded = OfflineVerificationBundle::from_postcard(&evicted_wire).expect("decode post-eviction bundle");
  assert!(evicted_decoded.verify_offline(&store).is_ok());
  assert_eq!(evicted_ledger.sign_and_export_offline_bundle_deterministic(2, kp2.secret_key()), Err(IntegrityError::MerkleEntryEvicted { seq: 2, evicted_count: 6 }));
}
