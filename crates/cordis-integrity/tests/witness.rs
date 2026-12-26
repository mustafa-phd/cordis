#![forbid(unsafe_code)]
#![cfg(all(feature = "ledger", feature = "pqc"))]

use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use cordis_integrity::{
  AddCheckpointRequest, AddCheckpointResponse, Blake3Hash, FxHashMap, IntegrityError, IntegrityLedger, KeyRoles, LedgerCheckpoint, MemoryWitnessStore, MlDsa65Keypair, PosixWitnessStore,
  TEXT_PLAIN_CONTENT_TYPE, TLOG_SIZE_CONTENT_TYPE, TlogWitness, TrustStore, VerifyPolicy, WitnessAdvanceOutcome, WitnessCosignature, WitnessLogConfig, WitnessOriginState, WitnessStateStore,
  blake3_hash,
};

#[path = "../../../tests/common_temp_dir.rs"]
mod common_temp_dir;
use common_temp_dir::TempDir;

const ORIGIN_A: &str = "cordis.example/log/alpha";
const ORIGIN_B: &str = "cordis.example/log/beta";
const WITNESS_NAME: &str = "witness.cordis.example/v1";

fn kp(seed: u8) -> MlDsa65Keypair {
  MlDsa65Keypair::from_seed(&[seed; 32])
}

fn append_entries(ledger: &mut IntegrityLedger, range: std::ops::Range<u64>, prefix: &str) {
  for i in range {
    ledger.append(format!("{prefix}-{i}"), blake3_hash(&format!("{prefix}:{i}").into_bytes())).unwrap();
  }
}

fn build_request_wire(ledger: &IntegrityLedger, old_size: u64, log_kp: &MlDsa65Keypair, origin: &str, signer_name: &str) -> (LedgerCheckpoint, String) {
  let cp = ledger.sign_checkpoint_for_origin_deterministic(log_kp.secret_key(), origin).unwrap();
  let proof = ledger.merkle_consistency_proof(old_size).unwrap();
  let req = AddCheckpointRequest::new(old_size, proof.hashes, cp.clone()).unwrap();
  let wire = req.format(signer_name).unwrap();
  (cp, wire)
}

fn witness_with_memory(witness_kp: &MlDsa65Keypair, log_kp: &MlDsa65Keypair) -> TlogWitness<Arc<MemoryWitnessStore>> {
  let store = Arc::new(MemoryWitnessStore::new());
  let cfg = WitnessLogConfig::with_public_key(ORIGIN_A, log_kp.public_key().clone()).unwrap();
  TlogWitness::from_logs(witness_kp.secret_key().clone(), WITNESS_NAME, [cfg], store).unwrap().with_deterministic_signing(true)
}

#[test]
fn add_checkpoint_request_roundtrip_and_strict_framing_validation() {
  let log_kp = kp(1);
  let mut ledger = IntegrityLedger::new();
  append_entries(&mut ledger, 0..10, "rt");
  let cp = ledger.sign_checkpoint_for_origin_deterministic(log_kp.secret_key(), ORIGIN_A).unwrap();

  // 0 proof hashes
  let req0 = AddCheckpointRequest::new(0, Vec::new(), cp.clone()).unwrap();
  let wire0 = req0.format(ORIGIN_A).unwrap();
  assert!(wire0.starts_with("old 0\n\n"));
  let parsed0 = AddCheckpointRequest::parse(&wire0).unwrap();
  assert_eq!(parsed0.old_size, 0);
  assert!(parsed0.proof_hashes.is_empty());
  assert_eq!(parsed0.checkpoint, cp);

  // Multi-hash consistency proof
  let proof = ledger.merkle_consistency_proof(3).unwrap();
  assert!(!proof.hashes.is_empty());
  let req_multi = AddCheckpointRequest::new(3, proof.hashes.clone(), cp.clone()).unwrap();
  let wire_multi = req_multi.format(ORIGIN_A).unwrap();
  let parsed_multi = AddCheckpointRequest::parse(&wire_multi).unwrap();
  assert_eq!(parsed_multi.old_size, 3);
  assert_eq!(parsed_multi.proof_hashes, proof.hashes);
  assert_eq!(parsed_multi.checkpoint, cp);

  // Exactly 64 proof hashes (MAX_MERKLE_PROOF_LEN)
  let hashes64: Vec<Blake3Hash> = (0..64u8).map(|i| blake3_hash(&[i])).collect();
  let req64 = AddCheckpointRequest::new(1, hashes64.clone(), cp.clone()).unwrap();
  let wire64 = req64.format(ORIGIN_A).unwrap();
  let parsed64 = AddCheckpointRequest::parse(&wire64).unwrap();
  assert_eq!(parsed64.proof_hashes, hashes64);

  // >64 proof hashes rejected both in constructor and parser
  let hashes65: Vec<Blake3Hash> = (0..65u8).map(|i| blake3_hash(&[i])).collect();
  assert!(matches!(AddCheckpointRequest::new(1, hashes65, cp.clone()), Err(IntegrityError::LimitExceeded { limit: 64, actual: 65, .. })));
  let note = cp.to_c2sp_note(ORIGIN_A).unwrap();
  let mut too_many = String::from("old 1\n");
  for i in 0..65u8 {
    too_many.push_str(&BASE64_STANDARD.encode(blake3_hash(&[i]).as_bytes()));
    too_many.push('\n');
  }
  too_many.push('\n');
  too_many.push_str(&note);
  assert!(matches!(AddCheckpointRequest::parse(&too_many), Err(IntegrityError::LimitExceeded { limit: 64, actual: 65, .. })));

  // Reject CRLF
  let crlf = wire0.replace('\n', "\r\n");
  assert!(matches!(AddCheckpointRequest::parse(&crlf), Err(IntegrityError::Serialization(_))));

  // Reject non-canonical integers (leading zeros, negative, trailing space, empty)
  for bad_old in ["old 00", "old 01", "old -1", "old 1 ", "old ", "old 999999999999999999999999"] {
    let bad = format!("{bad_old}\n\n{note}");
    assert!(AddCheckpointRequest::parse(&bad).is_err(), "expected error for {bad_old:?}");
  }

  // Reject missing old prefix and missing blank line
  assert!(AddCheckpointRequest::parse(&format!("size 0\n\n{note}")).is_err());
  assert!(AddCheckpointRequest::parse(&format!("old 0\n{note}")).is_err());

  // Reject truncated base64 hash (31 bytes instead of 32) and invalid base64
  let short_b64 = BASE64_STANDARD.encode([0xAAu8; 31]);
  assert!(matches!(AddCheckpointRequest::parse(&format!("old 1\n{short_b64}\n\n{note}")), Err(IntegrityError::InvalidLength { expected: 32, actual: 31, .. })));
  assert!(AddCheckpointRequest::parse(&format!("old 1\nnot!valid!base64\n\n{note}")).is_err());
}

#[test]
fn witness_bootstrap_extensions_idempotent_recosign_and_end_to_end_verification() {
  let witness_kp = kp(10);
  let log_kp = kp(11);
  let witness = witness_with_memory(&witness_kp, &log_kp);

  // 1. Bootstrap from size 0 at empty tree (0 -> 0)
  let mut ledger = IntegrityLedger::new();
  let (cp0, wire0) = build_request_wire(&ledger, 0, &log_kp, ORIGIN_A, ORIGIN_A);
  let resp0 = witness.handle_add_checkpoint_at(&wire0, 1_700_000_000).unwrap();
  assert_eq!(resp0.status_code(), 200);
  assert_eq!(resp0.content_type(), TEXT_PLAIN_CONTENT_TYPE);
  assert_eq!(witness.store().load_origin(ORIGIN_A).unwrap(), Some(WitnessOriginState::empty()));

  // 2. Extend from 0 -> 5 -> 12 -> 25
  let mut prev_size = 0u64;
  for (step, target_size) in [(1_700_000_010u64, 5u64), (1_700_000_020, 12), (1_700_000_030, 25)] {
    append_entries(&mut ledger, prev_size..target_size, "grow");
    let (cp, wire) = build_request_wire(&ledger, prev_size, &log_kp, ORIGIN_A, ORIGIN_A);
    let resp = witness.handle_add_checkpoint_at(&wire, step).unwrap();
    assert_eq!(resp.status_code(), 200);
    let AddCheckpointResponse::Cosigned { cosignature, signature_line } = &resp else {
      panic!("expected Cosigned response, got {resp:?}");
    };
    assert_eq!(cosignature.signer_name, WITNESS_NAME);
    assert_eq!(cosignature.timestamp, step);
    assert_eq!(resp.body(), *signature_line);
    assert_eq!(resp.body_bytes(), signature_line.as_bytes());
    cosignature.verify(witness_kp.public_key(), &cp).unwrap();

    // End-to-end verification: append witness signature line to C2SP note and verify with TrustStore
    let mut witness_store = TrustStore::new();
    witness_store.insert_with_roles(witness_kp.public_key().clone(), KeyRoles::WITNESS).unwrap();
    let mut combined_note = cp.to_c2sp_note(ORIGIN_A).unwrap();
    combined_note.push_str(signature_line);
    let policy = VerifyPolicy::with_public_key(log_kp.public_key()).with_origin(ORIGIN_A).at(step).with_min_witnesses(1).with_witness_store(&witness_store).with_max_witness_skew_secs(5);
    let verified = LedgerCheckpoint::from_c2sp_note_verified(&combined_note, &policy).unwrap();
    assert_eq!(verified.cosignatures().len(), 1);
    assert_eq!(verified.cosignatures()[0], *cosignature);

    assert_eq!(witness.store().load_origin(ORIGIN_A).unwrap(), Some(WitnessOriginState { tree_size: target_size, merkle_root: ledger.merkle_root() }));
    prev_size = target_size;
  }

  // 3. Idempotent re-cosign at same size (25 -> 25) with same root and empty proof
  let (cp25, wire25_idem) = build_request_wire(&ledger, 25, &log_kp, ORIGIN_A, ORIGIN_A);
  let resp_idem = witness.handle_add_checkpoint_at(&wire25_idem, 1_700_000_040).unwrap();
  assert_eq!(resp_idem.status_code(), 200);
  let AddCheckpointResponse::Cosigned { cosignature, .. } = resp_idem else {
    panic!("expected idempotent Cosigned response");
  };
  assert_eq!(cosignature.timestamp, 1_700_000_040);
  cosignature.verify(witness_kp.public_key(), &cp25).unwrap();
  assert_eq!(witness.store().load_origin(ORIGIN_A).unwrap(), Some(WitnessOriginState { tree_size: 25, merkle_root: ledger.merkle_root() }));

  // 4. Backward compatibility of stateless cosign APIs
  let stateless = WitnessCosignature::sign(witness_kp.secret_key(), WITNESS_NAME, 1_700_000_050, &cp0).unwrap();
  stateless.verify(witness_kp.public_key(), &cp0).unwrap();
  let mut cp_mut = cp0.clone();
  cp_mut.cosign(witness_kp.secret_key(), WITNESS_NAME, 1_700_000_051).unwrap();
  assert_eq!(cp_mut.cosignatures().len(), 1);
}

#[test]
fn witness_conflict_split_view_rollback_and_strict_status_order() {
  let witness_kp = kp(20);
  let log_kp = kp(21);
  let wrong_kp = kp(22);
  let witness = witness_with_memory(&witness_kp, &log_kp);

  // Bootstrap to size 6
  let mut ledger = IntegrityLedger::new();
  append_entries(&mut ledger, 0..6, "main");
  let (_, wire_init) = build_request_wire(&ledger, 0, &log_kp, ORIGIN_A, ORIGIN_A);
  assert_eq!(witness.handle_add_checkpoint_at(&wire_init, 100).unwrap().status_code(), 200);
  let state_at_6 = WitnessOriginState { tree_size: 6, merkle_root: ledger.merkle_root() };

  // 409 Conflict on stale old_size (0 instead of 6)
  append_entries(&mut ledger, 6..10, "main");
  let (_, stale_wire) = build_request_wire(&ledger, 0, &log_kp, ORIGIN_A, ORIGIN_A);
  let conflict = witness.handle_add_checkpoint_at(&stale_wire, 101).unwrap();
  assert_eq!(conflict, AddCheckpointResponse::Conflict { known_size: 6 });
  assert_eq!(conflict.status_code(), 409);
  assert_eq!(conflict.content_type(), TLOG_SIZE_CONTENT_TYPE);
  assert_eq!(conflict.body(), "6\n");
  assert_eq!(witness.store().load_origin(ORIGIN_A).unwrap(), Some(state_at_6));

  // 422 Unprocessable on split-view at same size (6 with different Merkle root)
  let mut fork = IntegrityLedger::new();
  append_entries(&mut fork, 0..6, "fork");
  assert_ne!(fork.merkle_root(), state_at_6.merkle_root);
  let (_, split_wire) = build_request_wire(&fork, 6, &log_kp, ORIGIN_A, ORIGIN_A);
  let split_resp = witness.handle_add_checkpoint_at(&split_wire, 102).unwrap();
  assert_eq!(split_resp.status_code(), 422);
  assert_eq!(split_resp.content_type(), TEXT_PLAIN_CONTENT_TYPE);
  assert_eq!(witness.store().load_origin(ORIGIN_A).unwrap(), Some(state_at_6));

  // 422 Unprocessable on rollback (new_size 4 < stored 6)
  let mut shorter = IntegrityLedger::new();
  append_entries(&mut shorter, 0..4, "main");
  let cp_short = shorter.sign_checkpoint_for_origin_deterministic(log_kp.secret_key(), ORIGIN_A).unwrap();
  let rollback_wire = AddCheckpointRequest::new(6, Vec::new(), cp_short).unwrap().format(ORIGIN_A).unwrap();
  let rollback_resp = witness.handle_add_checkpoint_at(&rollback_wire, 103).unwrap();
  assert_eq!(rollback_resp.status_code(), 422);
  assert_eq!(witness.store().load_origin(ORIGIN_A).unwrap(), Some(state_at_6));

  // 422 Unprocessable on forged consistency proof (validly signed size 10, corrupted proof hash)
  let cp10 = ledger.sign_checkpoint_for_origin_deterministic(log_kp.secret_key(), ORIGIN_A).unwrap();
  let mut forged_hashes = ledger.merkle_consistency_proof(6).unwrap().hashes;
  forged_hashes[0] = blake3_hash(b"forged-proof-node");
  let forged_wire = AddCheckpointRequest::new(6, forged_hashes, cp10).unwrap().format(ORIGIN_A).unwrap();
  let forged_resp = witness.handle_add_checkpoint_at(&forged_wire, 104).unwrap();
  assert_eq!(forged_resp.status_code(), 422);
  assert_eq!(witness.store().load_origin(ORIGIN_A).unwrap(), Some(state_at_6));

  // 404 Not Found on unknown log origin (even if signed with wrong key)
  let (_, unknown_wire) = build_request_wire(&ledger, 0, &wrong_kp, ORIGIN_B, ORIGIN_B);
  let unknown_resp = witness.handle_add_checkpoint_at(&unknown_wire, 105).unwrap();
  assert_eq!(unknown_resp, AddCheckpointResponse::UnknownLog { origin: ORIGIN_B.to_owned() });
  assert_eq!(unknown_resp.status_code(), 404);
  assert_eq!(unknown_resp.content_type(), TEXT_PLAIN_CONTENT_TYPE);

  // 403 Forbidden on invalid signature (takes precedence over stale old_size 409)
  let wrong_cp = ledger.sign_checkpoint_for_origin_deterministic(wrong_kp.secret_key(), ORIGIN_A).unwrap();
  let wrong_key_wire = AddCheckpointRequest::new(999, Vec::new(), wrong_cp).unwrap().format(ORIGIN_A).unwrap();
  let forbidden_resp = witness.handle_add_checkpoint_at(&wrong_key_wire, 106).unwrap();
  assert_eq!(forbidden_resp.status_code(), 403);
  assert_eq!(forbidden_resp.content_type(), TEXT_PLAIN_CONTENT_TYPE);

  // 400 Bad Request on malformed framing (takes precedence over everything)
  let bad_resp = witness.handle_add_checkpoint_at("not-a-valid-request\n", 107).unwrap();
  assert_eq!(bad_resp.status_code(), 400);
  assert_eq!(bad_resp.content_type(), TEXT_PLAIN_CONTENT_TYPE);

  // TrustStore revocation -> 403 Forbidden
  let mut ts = TrustStore::new();
  ts.insert_with_roles(log_kp.public_key().clone(), KeyRoles::CHECKPOINT).unwrap();
  ts.revoke(log_kp.public_key().key_id());
  let revoked_cfg = WitnessLogConfig::with_trust_store(ORIGIN_A, Arc::new(ts)).unwrap();
  let mut logs = FxHashMap::default();
  logs.insert(ORIGIN_A.to_owned(), revoked_cfg);
  let revoked_witness = TlogWitness::new(witness_kp.secret_key().clone(), WITNESS_NAME, logs, MemoryWitnessStore::new()).unwrap();
  let revoked_resp = revoked_witness.handle_add_checkpoint_at(&wire_init, 108).unwrap();
  assert_eq!(revoked_resp.status_code(), 403);
}

#[test]
fn witness_concurrent_cas_race_returns_409_with_latest_known_size() {
  struct RacingStore {
    inner: MemoryWitnessStore,
    inject_race: AtomicBool,
    raced_state: WitnessOriginState,
  }
  impl WitnessStateStore for RacingStore {
    fn load_origin(&self, origin: &str) -> Result<Option<WitnessOriginState>, IntegrityError> {
      let res = self.inner.load_origin(origin);
      // Simulate a concurrent writer advancing the origin right after load_origin returns.
      if self.inject_race.swap(false, Ordering::AcqRel) {
        let _ = self.inner.advance_origin(origin, WitnessOriginState::empty(), self.raced_state);
      }
      res
    }
    fn advance_origin(&self, origin: &str, expected: WitnessOriginState, next: WitnessOriginState) -> Result<WitnessAdvanceOutcome, IntegrityError> {
      self.inner.advance_origin(origin, expected, next)
    }
  }

  let witness_kp = kp(30);
  let log_kp = kp(31);
  let mut ledger = IntegrityLedger::new();
  append_entries(&mut ledger, 0..4, "race");
  let (_, wire4) = build_request_wire(&ledger, 0, &log_kp, ORIGIN_A, ORIGIN_A);
  append_entries(&mut ledger, 4..9, "race");
  let raced_state = WitnessOriginState { tree_size: 9, merkle_root: ledger.merkle_root() };

  let store = Arc::new(RacingStore { inner: MemoryWitnessStore::new(), inject_race: AtomicBool::new(true), raced_state });
  let cfg = WitnessLogConfig::with_public_key(ORIGIN_A, log_kp.public_key().clone()).unwrap();
  let witness = TlogWitness::from_logs(witness_kp.secret_key().clone(), WITNESS_NAME, [cfg], Arc::clone(&store)).unwrap().with_deterministic_signing(true);

  let resp = witness.handle_add_checkpoint_at(&wire4, 200).unwrap();
  assert_eq!(resp, AddCheckpointResponse::Conflict { known_size: 9 });
  assert_eq!(resp.status_code(), 409);
  assert_eq!(resp.body(), "9\n");
  assert_eq!(store.inner.load_origin(ORIGIN_A).unwrap(), Some(raced_state));

  // Real multi-threaded race with Barrier (zero sleeps): 4 threads race 0 -> 4; exactly 1 wins.
  let shared_store = Arc::new(MemoryWitnessStore::new());
  let cfg_mt = WitnessLogConfig::with_public_key(ORIGIN_A, log_kp.public_key().clone()).unwrap();
  let mt_witness = Arc::new(TlogWitness::from_logs(witness_kp.secret_key().clone(), WITNESS_NAME, [cfg_mt], Arc::clone(&shared_store)).unwrap().with_deterministic_signing(true));
  let barrier = Arc::new(Barrier::new(4));
  let mut handles = Vec::new();
  for idx in 0..4u64 {
    let w = Arc::clone(&mt_witness);
    let b = Arc::clone(&barrier);
    let payload = wire4.clone();
    handles.push(thread::spawn(move || {
      b.wait();
      w.handle_add_checkpoint_at(&payload, 300 + idx).unwrap()
    }));
  }
  let outcomes: Vec<AddCheckpointResponse> = handles.into_iter().map(|h| h.join().unwrap()).collect();
  let ok_count = outcomes.iter().filter(|r| r.status_code() == 200).count();
  let conflict_count = outcomes.iter().filter(|r| **r == AddCheckpointResponse::Conflict { known_size: 4 }).count();
  assert_eq!(ok_count, 1);
  assert_eq!(conflict_count, 3);
}

#[test]
fn posix_witness_store_persists_across_reopen_leaves_no_temps_and_rejects_symlinks() {
  let tmp = TempDir::new("cordis-witness-posix");
  let witness_kp = kp(40);
  let log_kp = kp(41);
  let mut ledger = IntegrityLedger::new();
  append_entries(&mut ledger, 0..5, "posix");
  let (_, wire5) = build_request_wire(&ledger, 0, &log_kp, ORIGIN_A, ORIGIN_A);
  let root5 = ledger.merkle_root();

  // First session: bootstrap 0 -> 5 and drop store + witness
  {
    let store = PosixWitnessStore::new(tmp.path()).unwrap();
    let cfg = WitnessLogConfig::with_public_key(ORIGIN_A, log_kp.public_key().clone()).unwrap();
    let witness = TlogWitness::from_logs(witness_kp.secret_key().clone(), WITNESS_NAME, [cfg], store).unwrap().with_deterministic_signing(true);
    let resp = witness.handle_add_checkpoint_at(&wire5, 500).unwrap();
    assert_eq!(resp.status_code(), 200);
  }

  // Verify no leftover .tmp.* files in directory
  for entry in fs::read_dir(tmp.path()).unwrap() {
    let name = entry.unwrap().file_name().to_string_lossy().into_owned();
    assert!(!name.starts_with(".tmp."), "unexpected leftover temp file: {name}");
  }

  // Second session: reopen PosixWitnessStore, verify persisted state, stale 409, and valid extension 5 -> 11
  {
    let store = PosixWitnessStore::new(tmp.path()).unwrap();
    assert_eq!(store.load_origin(ORIGIN_A).unwrap(), Some(WitnessOriginState { tree_size: 5, merkle_root: root5 }));
    let cfg = WitnessLogConfig::with_public_key(ORIGIN_A, log_kp.public_key().clone()).unwrap();
    let witness = TlogWitness::from_logs(witness_kp.secret_key().clone(), WITNESS_NAME, [cfg], store).unwrap().with_deterministic_signing(true);

    // Replaying old_size=0 now returns 409 with known_size=5
    assert_eq!(witness.handle_add_checkpoint_at(&wire5, 501).unwrap(), AddCheckpointResponse::Conflict { known_size: 5 });

    // Extending 5 -> 11 succeeds and persists
    append_entries(&mut ledger, 5..11, "posix");
    let (_, wire11) = build_request_wire(&ledger, 5, &log_kp, ORIGIN_A, ORIGIN_A);
    let resp11 = witness.handle_add_checkpoint_at(&wire11, 502).unwrap();
    assert_eq!(resp11.status_code(), 200);
    assert_eq!(witness.store().load_origin(ORIGIN_A).unwrap(), Some(WitnessOriginState { tree_size: 11, merkle_root: ledger.merkle_root() }));
  }

  // Symlink rejection on Unix: place a symlink at ORIGIN_B's state path
  #[cfg(unix)]
  {
    use std::os::unix::fs::symlink;
    let store = PosixWitnessStore::new(tmp.path()).unwrap();
    let outside = TempDir::new("cordis-witness-outside");
    let target = outside.path().join("secret.txt");
    fs::write(&target, b"do-not-touch").unwrap();
    let link_path = store.origin_path(ORIGIN_B);
    symlink(&target, &link_path).unwrap();

    assert!(matches!(store.load_origin(ORIGIN_B), Err(IntegrityError::Io { .. })));
    let next = WitnessOriginState { tree_size: 1, merkle_root: blake3_hash(b"root1") };
    assert!(matches!(store.advance_origin(ORIGIN_B, WitnessOriginState::empty(), next), Err(IntegrityError::Io { .. })));
    assert_eq!(fs::read(&target).unwrap(), b"do-not-touch");
  }
}

#[test]
fn posix_witness_store_handles_concurrent_contention_atomically() {
  let tmp = TempDir::new("cordis-witness-posix-mt");
  let store = Arc::new(PosixWitnessStore::new(tmp.path()).unwrap());
  let witness_kp = kp(50);
  let log_kp = kp(51);
  let mut ledger = IntegrityLedger::new();
  append_entries(&mut ledger, 0..7, "posix-mt");
  let (_, wire7) = build_request_wire(&ledger, 0, &log_kp, ORIGIN_A, ORIGIN_A);

  let cfg = WitnessLogConfig::with_public_key(ORIGIN_A, log_kp.public_key().clone()).unwrap();
  let witness = Arc::new(TlogWitness::from_logs(witness_kp.secret_key().clone(), WITNESS_NAME, [cfg], Arc::clone(&store)).unwrap().with_deterministic_signing(true));
  let barrier = Arc::new(Barrier::new(4));
  let mut handles = Vec::new();
  for i in 0..4u64 {
    let w = Arc::clone(&witness);
    let b = Arc::clone(&barrier);
    let payload = wire7.clone();
    handles.push(thread::spawn(move || {
      b.wait();
      w.handle_add_checkpoint_at(&payload, 600 + i).unwrap()
    }));
  }
  let outcomes: Vec<AddCheckpointResponse> = handles.into_iter().map(|h| h.join().unwrap()).collect();
  assert_eq!(outcomes.iter().filter(|r| r.status_code() == 200).count(), 1);
  assert_eq!(outcomes.iter().filter(|r| **r == AddCheckpointResponse::Conflict { known_size: 7 }).count(), 3);
  assert_eq!(store.load_origin(ORIGIN_A).unwrap(), Some(WitnessOriginState { tree_size: 7, merkle_root: ledger.merkle_root() }));
}
