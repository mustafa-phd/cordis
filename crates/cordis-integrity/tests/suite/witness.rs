use std::fs;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;
use cordis_integrity::{
  AddCheckpointRequest, AddCheckpointResponse, Blake3Hash, C2spKeyType, DEFAULT_MAX_POSTCARD_BYTES, FxHashMap, GetCheckpointResponse, IntegrityError, IntegrityLedger, KeyRoles, LedgerCheckpoint,
  MemoryWitnessStore, MlDsa65Keypair, PosixWitnessStore, TEXT_PLAIN_CONTENT_TYPE, TLOG_SIZE_CONTENT_TYPE, TlogWitness, TrustStore, VerifyPolicy, WITNESS_NO_CACHE_CONTROL, WitnessAdvanceOutcome,
  WitnessCosignature, WitnessLogConfig, WitnessOriginState, WitnessStateStore, blake3_hash, encode_postcard_bounded,
};

use crate::common::kp;
use crate::common_temp_dir::TempDir;

const ORIGIN_A: &str = "cordis.example/log/alpha";
const ORIGIN_B: &str = "cordis.example/log/beta";
const WITNESS_NAME: &str = "witness.cordis.example/v1";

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
    assert!(matches!(AddCheckpointRequest::parse(&bad), Err(IntegrityError::Serialization(_))), "expected Serialization error for {bad_old:?}");
  }

  // Reject missing old prefix and missing blank line
  assert!(matches!(AddCheckpointRequest::parse(&format!("size 0\n\n{note}")), Err(IntegrityError::Serialization(_))));
  assert!(matches!(AddCheckpointRequest::parse(&format!("old 0\n{note}")), Err(IntegrityError::Serialization(_))));

  // Reject truncated base64 hash (31 bytes instead of 32) and invalid base64
  let short_b64 = BASE64_STANDARD.encode([0xAAu8; 31]);
  assert!(matches!(AddCheckpointRequest::parse(&format!("old 1\n{short_b64}\n\n{note}")), Err(IntegrityError::InvalidLength { expected: 32, actual: 31, .. })));
  assert!(matches!(AddCheckpointRequest::parse(&format!("old 1\nnot!valid!base64\n\n{note}")), Err(IntegrityError::Serialization(_))));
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

    assert_eq!(witness.store().load_origin(ORIGIN_A).unwrap(), Some(WitnessOriginState { tree_size: target_size, merkle_root: ledger.merkle_root(), head_hash: ledger.head() }));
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
  assert_eq!(witness.store().load_origin(ORIGIN_A).unwrap(), Some(WitnessOriginState { tree_size: 25, merkle_root: ledger.merkle_root(), head_hash: ledger.head() }));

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
  let state_at_6 = WitnessOriginState { tree_size: 6, merkle_root: ledger.merkle_root(), head_hash: ledger.head() };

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
  let raced_state = WitnessOriginState { tree_size: 9, merkle_root: ledger.merkle_root(), head_hash: ledger.head() };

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
  let head5 = ledger.head();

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
    assert_eq!(store.load_origin(ORIGIN_A).unwrap(), Some(WitnessOriginState { tree_size: 5, merkle_root: root5, head_hash: head5 }));
    let cfg = WitnessLogConfig::with_public_key(ORIGIN_A, log_kp.public_key().clone()).unwrap();
    let witness = TlogWitness::from_logs(witness_kp.secret_key().clone(), WITNESS_NAME, [cfg], store).unwrap().with_deterministic_signing(true);

    // Replaying old_size=0 now returns 409 with known_size=5
    assert_eq!(witness.handle_add_checkpoint_at(&wire5, 501).unwrap(), AddCheckpointResponse::Conflict { known_size: 5 });

    // Extending 5 -> 11 succeeds and persists
    append_entries(&mut ledger, 5..11, "posix");
    let (_, wire11) = build_request_wire(&ledger, 5, &log_kp, ORIGIN_A, ORIGIN_A);
    let resp11 = witness.handle_add_checkpoint_at(&wire11, 502).unwrap();
    assert_eq!(resp11.status_code(), 200);
    assert_eq!(witness.store().load_origin(ORIGIN_A).unwrap(), Some(WitnessOriginState { tree_size: 11, merkle_root: ledger.merkle_root(), head_hash: ledger.head() }));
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
    let next = WitnessOriginState { tree_size: 1, merkle_root: blake3_hash(b"root1"), head_hash: blake3_hash(b"head1") };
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
  assert_eq!(store.load_origin(ORIGIN_A).unwrap(), Some(WitnessOriginState { tree_size: 7, merkle_root: ledger.merkle_root(), head_hash: ledger.head() }));
}

#[test]
fn tlog_witness_from_logs_rejects_duplicate_origins() {
  let witness_kp = kp(60);
  let log_kp_1 = kp(61);
  let log_kp_2 = kp(62);
  let cfg1 = WitnessLogConfig::with_public_key(ORIGIN_A, log_kp_1.public_key().clone()).unwrap();
  let cfg2 = WitnessLogConfig::with_public_key(ORIGIN_A, log_kp_2.public_key().clone()).unwrap();
  let err = match TlogWitness::from_logs(witness_kp.secret_key().clone(), WITNESS_NAME, [cfg1, cfg2], MemoryWitnessStore::new()) {
    Ok(_) => panic!("expected duplicate origin error"),
    Err(err) => err,
  };
  assert!(matches!(err, IntegrityError::Serialization(ref msg) if msg.contains(ORIGIN_A)), "unexpected error: {err:?}");
}

#[test]
fn posix_witness_store_dual_instance_concurrency_prevents_split_view() {
  let tmp = TempDir::new("cordis-witness-dual-inst");
  let witness_kp = kp(63);
  let log_kp = kp(64);

  let mut fork_a = IntegrityLedger::new();
  append_entries(&mut fork_a, 0..4, "fork-a");
  let (_, wire_a) = build_request_wire(&fork_a, 0, &log_kp, ORIGIN_A, ORIGIN_A);

  let mut fork_b = IntegrityLedger::new();
  append_entries(&mut fork_b, 0..4, "fork-b");
  let (_, wire_b) = build_request_wire(&fork_b, 0, &log_kp, ORIGIN_A, ORIGIN_A);
  assert_ne!(fork_a.merkle_root(), fork_b.merkle_root());

  let barrier = Arc::new(Barrier::new(4));
  let mut handles = Vec::new();
  for idx in 0..4u64 {
    let dir = tmp.path().to_path_buf();
    let w_sk = witness_kp.secret_key().clone();
    let l_pk = log_kp.public_key().clone();
    let b = Arc::clone(&barrier);
    let wire = if idx % 2 == 0 { wire_a.clone() } else { wire_b.clone() };
    handles.push(thread::spawn(move || {
      let store = PosixWitnessStore::new(&dir).unwrap();
      let cfg = WitnessLogConfig::with_public_key(ORIGIN_A, l_pk).unwrap();
      let witness = TlogWitness::from_logs(w_sk, WITNESS_NAME, [cfg], store).unwrap().with_deterministic_signing(true);
      b.wait();
      witness.handle_add_checkpoint_at(&wire, 700 + idx).unwrap()
    }));
  }

  let outcomes: Vec<AddCheckpointResponse> = handles.into_iter().map(|h| h.join().unwrap()).collect();
  assert_eq!(outcomes.iter().filter(|r| r.status_code() == 200).count(), 1, "exactly one instance must win: {outcomes:?}");
  assert_eq!(outcomes.iter().filter(|r| **r == AddCheckpointResponse::Conflict { known_size: 4 }).count(), 3);

  let final_store = PosixWitnessStore::new(tmp.path()).unwrap();
  let final_state = final_store.load_origin(ORIGIN_A).unwrap().unwrap();
  assert_eq!(final_state.tree_size, 4);
  assert!(final_state.merkle_root == fork_a.merkle_root() || final_state.merkle_root == fork_b.merkle_root());

  let persisted_note = final_store.load_checkpoint(ORIGIN_A).unwrap().expect("winning fork must persist cosigned checkpoint note");
  let mut witness_ts = TrustStore::new();
  witness_ts.insert_with_roles(witness_kp.public_key().clone(), KeyRoles::WITNESS).unwrap();
  let verify_policy = VerifyPolicy::with_public_key(log_kp.public_key()).with_origin(ORIGIN_A).at(704).with_min_witnesses(1).with_witness_store(&witness_ts).with_max_witness_skew_secs(10);
  let verified_cp = LedgerCheckpoint::from_c2sp_note_verified(&persisted_note, &verify_policy).unwrap();
  assert_eq!(verified_cp.entry_count, final_state.tree_size);
  assert_eq!(verified_cp.merkle_root, final_state.merkle_root);
}

#[test]
#[ignore = "worker invoked by posix_witness_store_multiprocess_prevents_split_view"]
fn posix_witness_multiprocess_worker() {
  use std::io::{self, Read as _, Write as _};

  let Ok(dir) = std::env::var("CORDIS_WITNESS_MP_DIR") else { return };
  let fork = std::env::var("CORDIS_WITNESS_MP_FORK").unwrap_or_else(|_| "a".into());
  let idx: u64 = std::env::var("CORDIS_WITNESS_MP_IDX").ok().and_then(|s| s.parse().ok()).unwrap_or(0);

  let witness_kp = kp(65);
  let log_kp = kp(66);
  let mut ledger = IntegrityLedger::new();
  append_entries(&mut ledger, 0..5, &format!("mp-fork-{fork}"));
  let (_, wire) = build_request_wire(&ledger, 0, &log_kp, ORIGIN_A, ORIGIN_A);

  let store = PosixWitnessStore::new(&dir).unwrap();
  let cfg = WitnessLogConfig::with_public_key(ORIGIN_A, log_kp.public_key().clone()).unwrap();
  let witness = TlogWitness::from_logs(witness_kp.secret_key().clone(), WITNESS_NAME, [cfg], store).unwrap().with_deterministic_signing(true);

  let mut stdout = io::stdout().lock();
  writeln!(stdout, "READY").unwrap();
  stdout.flush().unwrap();
  let mut go = Vec::new();
  let _ = io::stdin().read_to_end(&mut go);

  let resp = witness.handle_add_checkpoint_at(&wire, 800 + idx).unwrap();
  writeln!(stdout, "STATUS:{}", resp.status_code()).unwrap();
  stdout.flush().unwrap();
}

#[test]
fn posix_witness_store_multiprocess_prevents_split_view() {
  use std::io::{BufRead as _, BufReader};
  use std::process::{Command, Stdio};

  let tmp = TempDir::new("cordis-witness-mp");
  let exe = std::env::current_exe().unwrap();
  let mut children = Vec::new();
  let mut stdins = Vec::new();
  let mut stdouts = Vec::new();

  for idx in 0..4u64 {
    let fork = if idx % 2 == 0 { "a" } else { "b" };
    let mut child = Command::new(&exe)
      .args(["--exact", "witness::posix_witness_multiprocess_worker", "--ignored", "--nocapture"])
      .env("CORDIS_WITNESS_MP_DIR", tmp.path())
      .env("CORDIS_WITNESS_MP_FORK", fork)
      .env("CORDIS_WITNESS_MP_IDX", idx.to_string())
      .stdin(Stdio::piped())
      .stdout(Stdio::piped())
      .stderr(Stdio::inherit())
      .spawn()
      .unwrap();
    let stdin = child.stdin.take().unwrap();
    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    loop {
      line.clear();
      let n = reader.read_line(&mut line).unwrap();
      assert!(n > 0, "worker exited before READY");
      if line.trim() == "READY" {
        break;
      }
    }
    stdins.push(stdin);
    stdouts.push(reader);
    children.push(child);
  }

  // Release all 4 OS processes simultaneously by closing their stdin pipes.
  drop(stdins);

  let mut statuses = Vec::new();
  for (mut child, mut reader) in children.into_iter().zip(stdouts) {
    let mut status_code = None;
    let mut line = String::new();
    while reader.read_line(&mut line).unwrap() > 0 {
      if let Some(rest) = line.trim().strip_prefix("STATUS:") {
        status_code = Some(rest.parse::<u16>().unwrap());
      }
      line.clear();
    }
    let exit = child.wait().unwrap();
    assert!(exit.success(), "worker failed with {exit}");
    statuses.push(status_code.expect("worker must emit STATUS:<code"));
  }

  assert_eq!(statuses.iter().filter(|&&c| c == 200).count(), 1, "exactly one process must win: {statuses:?}");
  assert_eq!(statuses.iter().filter(|&&c| c == 409).count(), 3, "other three processes must see 409 Conflict: {statuses:?}");

  let mut fork_a = IntegrityLedger::new();
  append_entries(&mut fork_a, 0..5, "mp-fork-a");
  let mut fork_b = IntegrityLedger::new();
  append_entries(&mut fork_b, 0..5, "mp-fork-b");
  let final_store = PosixWitnessStore::new(tmp.path()).unwrap();
  let final_state = final_store.load_origin(ORIGIN_A).unwrap().unwrap();
  assert_eq!(final_state.tree_size, 5);
  assert!(final_state.merkle_root == fork_a.merkle_root() || final_state.merkle_root == fork_b.merkle_root());

  let persisted_note = final_store.load_checkpoint(ORIGIN_A).unwrap().expect("winning process must persist cosigned checkpoint note");
  let witness_kp = kp(65);
  let log_kp = kp(66);
  let mut witness_ts = TrustStore::new();
  witness_ts.insert_with_roles(witness_kp.public_key().clone(), KeyRoles::WITNESS).unwrap();
  let verify_policy = VerifyPolicy::with_public_key(log_kp.public_key()).with_origin(ORIGIN_A).at(804).with_min_witnesses(1).with_witness_store(&witness_ts).with_max_witness_skew_secs(10);
  let verified_cp = LedgerCheckpoint::from_c2sp_note_verified(&persisted_note, &verify_policy).unwrap();
  assert_eq!(verified_cp.entry_count, final_state.tree_size);
  assert_eq!(verified_cp.merkle_root, final_state.merkle_root);
}

#[cfg(unix)]
#[test]
fn posix_witness_store_rejects_symlinked_root_parent_dir_and_lock_file() {
  use std::os::unix::fs::symlink;

  let outside = TempDir::new("cordis-witness-symlink-outside");
  let outside_dir = outside.path().join("external");
  fs::create_dir_all(&outside_dir).unwrap();
  let outside_file = outside.path().join("lock-target.txt");
  fs::write(&outside_file, b"untouched-lock-target").unwrap();

  let tmp = TempDir::new("cordis-witness-symlink-root");

  // 1. Symlink at store root and intermediate ancestor must be rejected.
  let root_link = tmp.path().join("root-link");
  symlink(&outside_dir, &root_link).unwrap();
  assert!(matches!(PosixWitnessStore::new(&root_link), Err(IntegrityError::Io { .. })));
  assert!(matches!(PosixWitnessStore::new(root_link.join("nested")), Err(IntegrityError::Io { .. })));
  assert!(!outside_dir.join("nested").exists());

  // 2. Parent-dir (`..`) component in store root must be rejected.
  assert!(matches!(PosixWitnessStore::new(tmp.path().join("sub/../escape")), Err(IntegrityError::Io { .. })));

  // 3. Planted symlink at the origin's exclusive lock file must be rejected without touching target.
  let real_root = tmp.path().join("real-witness");
  let store = PosixWitnessStore::new(&real_root).unwrap();
  let lock_path = real_root.join(format!("{}.lock", blake3_hash(ORIGIN_B.as_bytes()).to_hex()));
  symlink(&outside_file, &lock_path).unwrap();
  let next = WitnessOriginState { tree_size: 1, merkle_root: blake3_hash(b"root1"), head_hash: blake3_hash(b"head1") };
  assert!(matches!(store.advance_origin(ORIGIN_B, WitnessOriginState::empty(), next), Err(IntegrityError::Io { .. })));
  assert_eq!(fs::read(&outside_file).unwrap(), b"untouched-lock-target");
}

#[test]
fn trust_store_prefix_collision_with_revoked_tombstone_and_witness_verification() {
  let log_kp = kp(70);
  let witness_kp = kp(71);
  let active_id = witness_kp.public_key().key_id();
  let prefix: [u8; 4] = active_id.as_bytes()[..4].try_into().unwrap();

  // Craft a revoked tombstone sharing the exact 4-byte prefix that sorts strictly before active_id.
  let mut tombstone_bytes = [0u8; 32];
  tombstone_bytes[..4].copy_from_slice(&prefix);
  let tombstone = Blake3Hash::from_bytes(tombstone_bytes);
  assert!(tombstone < active_id, "tombstone must sort before active key ID");

  let mut ledger = IntegrityLedger::new();
  append_entries(&mut ledger, 0..4, "prefix-collision");
  let mut cp = ledger.sign_checkpoint_for_origin_deterministic(log_kp.secret_key(), ORIGIN_A).unwrap();
  let ts = 1_700_000_100u64;
  cp.cosign_deterministic(witness_kp.secret_key(), WITNESS_NAME, ts).unwrap();

  // 1. Revoked tombstone + active WITNESS key sharing prefix: key_ids_by_prefix returns both in order,
  //    and LedgerCheckpoint::verify recovers past the tombstone to verify with the active key.
  let mut mixed_store = TrustStore::new();
  mixed_store.revoke(tombstone);
  mixed_store.insert_with_roles(witness_kp.public_key().clone(), KeyRoles::WITNESS).unwrap();
  assert_eq!(mixed_store.key_ids_by_prefix(prefix).copied().collect::<Vec<_>>(), vec![tombstone, active_id]);

  let policy_mixed = VerifyPolicy::with_public_key(log_kp.public_key()).with_origin(ORIGIN_A).at(ts).with_min_witnesses(1).with_witness_store(&mixed_store);
  cp.verify(&policy_mixed).unwrap();

  // 2. Only revoked tombstone matches the prefix: LedgerCheckpoint::verify returns Err(IntegrityError::RevokedKey(tombstone)).
  let mut tombstone_only = TrustStore::new();
  tombstone_only.revoke(tombstone);
  assert_eq!(tombstone_only.key_ids_by_prefix(prefix).copied().collect::<Vec<_>>(), vec![tombstone]);

  let policy_revoked = VerifyPolicy::with_public_key(log_kp.public_key()).with_origin(ORIGIN_A).at(ts).with_min_witnesses(1).with_witness_store(&tombstone_only);
  assert_eq!(cp.verify(&policy_revoked), Err(IntegrityError::RevokedKey(tombstone)));
}

#[test]
fn trust_store_key_ids_by_prefix_boundary_zero_and_max_do_not_overflow_or_leak() {
  let zero_lo = Blake3Hash::from_bytes([0x00; 32]);
  let mut zero_hi_bytes = [0xFF; 32];
  zero_hi_bytes[..4].copy_from_slice(&[0x00, 0x00, 0x00, 0x00]);
  let zero_hi = Blake3Hash::from_bytes(zero_hi_bytes);

  let mut zero_neighbor_bytes = [0x00; 32];
  zero_neighbor_bytes[..4].copy_from_slice(&[0x00, 0x00, 0x00, 0x01]);
  let zero_neighbor = Blake3Hash::from_bytes(zero_neighbor_bytes);

  let mut ff_neighbor_bytes = [0xFF; 32];
  ff_neighbor_bytes[..4].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFE]);
  let ff_neighbor = Blake3Hash::from_bytes(ff_neighbor_bytes);

  let mut ff_lo_bytes = [0x00; 32];
  ff_lo_bytes[..4].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
  let ff_lo = Blake3Hash::from_bytes(ff_lo_bytes);
  let ff_hi = Blake3Hash::from_bytes([0xFF; 32]);

  let mut store = TrustStore::new();
  for id in [zero_lo, zero_hi, zero_neighbor, ff_neighbor, ff_lo, ff_hi] {
    store.revoke(id);
  }

  assert_eq!(store.key_ids_by_prefix([0x00; 4]).copied().collect::<Vec<_>>(), vec![zero_lo, zero_hi]);
  assert_eq!(store.key_ids_by_prefix([0x00, 0x00, 0x00, 0x01]).copied().collect::<Vec<_>>(), vec![zero_neighbor]);
  assert_eq!(store.key_ids_by_prefix([0xFF, 0xFF, 0xFF, 0xFE]).copied().collect::<Vec<_>>(), vec![ff_neighbor]);
  assert_eq!(store.key_ids_by_prefix([0xFF; 4]).copied().collect::<Vec<_>>(), vec![ff_lo, ff_hi]);
  assert!(store.key_ids_by_prefix([0x7F; 4]).next().is_none());
}

#[test]
fn monitor_get_checkpoint_returns_verified_note_updates_on_recosign_and_handles_prefixes() {
  let witness_kp = kp(80);
  let log_kp_a = kp(81);
  let log_kp_b = kp(82);
  let custom_signer = "log-b.cordis.example/signer";

  let store = Arc::new(MemoryWitnessStore::new());
  let cfg_a = WitnessLogConfig::with_public_key(ORIGIN_A, log_kp_a.public_key().clone()).unwrap();
  let cfg_b = WitnessLogConfig::with_public_key(ORIGIN_B, log_kp_b.public_key().clone()).unwrap().with_signer_name(custom_signer).unwrap();
  let witness = TlogWitness::from_logs(witness_kp.secret_key().clone(), WITNESS_NAME, [cfg_a, cfg_b], Arc::clone(&store)).unwrap().with_deterministic_signing(true);

  let hash_a = blake3_hash(ORIGIN_A.as_bytes()).to_hex();
  let hash_b = blake3_hash(ORIGIN_B.as_bytes()).to_hex();
  let unknown_hash = blake3_hash(b"cordis.example/log/unknown").to_hex();

  // Before any cosign: configured origins return Ok(None) / 404 Not Found.
  assert_eq!(witness.get_checkpoint(ORIGIN_A).unwrap(), None);
  assert_eq!(witness.get_checkpoint("cordis.example/log/unknown").unwrap(), None);
  let not_yet = witness.handle_get_checkpoint(&format!("/{hash_a}/checkpoint")).unwrap();
  assert_eq!(not_yet.status_code(), 404);
  assert_eq!(not_yet.content_type(), TEXT_PLAIN_CONTENT_TYPE);
  assert_eq!(not_yet.cache_control(), WITNESS_NO_CACHE_CONTROL);
  assert!(matches!(not_yet, GetCheckpointResponse::NotFound { .. }));

  // Unknown origin hash returns 404 Not Found.
  let unknown_resp = witness.handle_get_checkpoint(&format!("/{unknown_hash}/checkpoint")).unwrap();
  assert_eq!(unknown_resp.status_code(), 404);
  assert_eq!(unknown_resp.content_type(), TEXT_PLAIN_CONTENT_TYPE);
  assert_eq!(unknown_resp.cache_control(), WITNESS_NO_CACHE_CONTROL);

  // Cosign ORIGIN_A at tree_size=6, timestamp=1_700_001_000.
  let mut ledger_a = IntegrityLedger::new();
  append_entries(&mut ledger_a, 0..6, "mon-a");
  let (_, wire_a) = build_request_wire(&ledger_a, 0, &log_kp_a, ORIGIN_A, ORIGIN_A);
  let add_a = witness.handle_add_checkpoint_at(&wire_a, 1_700_001_000).unwrap();
  assert_eq!(add_a.status_code(), 200);

  let mut witness_ts = TrustStore::new();
  witness_ts.insert_with_roles(witness_kp.public_key().clone(), KeyRoles::WITNESS).unwrap();

  let note_a = witness.get_checkpoint(ORIGIN_A).unwrap().expect("checkpoint note must be stored");
  let resp_a = witness.handle_get_checkpoint(&format!("/{hash_a}/checkpoint")).unwrap();
  assert_eq!(resp_a.status_code(), 200);
  assert_eq!(resp_a.content_type(), TEXT_PLAIN_CONTENT_TYPE);
  assert_eq!(resp_a.cache_control(), WITNESS_NO_CACHE_CONTROL);
  assert_eq!(resp_a.body(), note_a);
  assert_eq!(resp_a.body_bytes(), note_a.as_bytes());
  assert_eq!(resp_a.clone().into_body_bytes(), note_a.as_bytes());

  let policy_a = VerifyPolicy::with_public_key(log_kp_a.public_key()).with_origin(ORIGIN_A).at(1_700_001_000).with_min_witnesses(1).with_witness_store(&witness_ts).with_max_witness_skew_secs(5);
  let verified_a = LedgerCheckpoint::from_c2sp_note_verified(&note_a, &policy_a).unwrap();
  assert_eq!(verified_a.entry_count, 6);
  assert_eq!(verified_a.merkle_root, ledger_a.merkle_root());
  assert_eq!(verified_a.cosignatures().len(), 1);
  assert_eq!(verified_a.cosignatures()[0].timestamp, 1_700_001_000);

  // Idempotent same-size re-cosign (6 -> 6) updates the stored checkpoint note with the latest timestamp.
  let (_, wire_a_idem) = build_request_wire(&ledger_a, 6, &log_kp_a, ORIGIN_A, ORIGIN_A);
  assert_eq!(witness.handle_add_checkpoint_at(&wire_a_idem, 1_700_001_050).unwrap().status_code(), 200);
  let note_a_updated = witness.get_checkpoint(ORIGIN_A).unwrap().unwrap();
  assert_ne!(note_a_updated, note_a);
  let policy_a_updated =
    VerifyPolicy::with_public_key(log_kp_a.public_key()).with_origin(ORIGIN_A).at(1_700_001_050).with_min_witnesses(1).with_witness_store(&witness_ts).with_max_witness_skew_secs(5);
  let verified_a_updated = LedgerCheckpoint::from_c2sp_note_verified(&note_a_updated, &policy_a_updated).unwrap();
  assert_eq!(verified_a_updated.cosignatures().len(), 1);
  assert_eq!(verified_a_updated.cosignatures()[0].timestamp, 1_700_001_050);

  // Custom log signer name on ORIGIN_B renders and verifies with that signer name.
  let mut ledger_b = IntegrityLedger::new();
  append_entries(&mut ledger_b, 0..3, "mon-b");
  let (_, wire_b) = build_request_wire(&ledger_b, 0, &log_kp_b, ORIGIN_B, custom_signer);
  assert_eq!(witness.handle_add_checkpoint_at(&wire_b, 1_700_001_100).unwrap().status_code(), 200);

  let resp_b_prefixed = witness.handle_get_checkpoint_with_prefix("/v1/monitor", &format!("/v1/monitor/{hash_b}/checkpoint")).unwrap();
  assert_eq!(resp_b_prefixed.status_code(), 200);
  assert_eq!(resp_b_prefixed.cache_control(), WITNESS_NO_CACHE_CONTROL);
  let policy_b = VerifyPolicy::with_public_key(log_kp_b.public_key())
    .with_origin(ORIGIN_B)
    .with_signer_name(custom_signer)
    .at(1_700_001_100)
    .with_min_witnesses(1)
    .with_witness_store(&witness_ts)
    .with_max_witness_skew_secs(5);
  let verified_b = LedgerCheckpoint::from_c2sp_note_verified(&resp_b_prefixed.body(), &policy_b).unwrap();
  assert_eq!(verified_b.entry_count, 3);
  assert_eq!(verified_b.cosignatures()[0].timestamp, 1_700_001_100);

  // Prefix without leading slash and with trailing slash both match cleanly.
  assert_eq!(witness.handle_get_checkpoint_with_prefix("v1/monitor/", &format!("/v1/monitor/{hash_b}/checkpoint")).unwrap().status_code(), 200);
  assert_eq!(witness.handle_get_checkpoint_with_prefix("", &format!("{hash_a}/checkpoint")).unwrap().status_code(), 200);
}

#[test]
fn monitor_get_checkpoint_rejects_malformed_uppercase_and_traversal_paths_with_400() {
  let witness_kp = kp(83);
  let log_kp = kp(84);
  let witness = witness_with_memory(&witness_kp, &log_kp);
  let valid_hash = blake3_hash(ORIGIN_A.as_bytes()).to_hex();
  let upper_hash = valid_hash.to_ascii_uppercase();
  let short_hash = &valid_hash[..63];
  let long_hash = format!("{valid_hash}0");
  let non_hex_hash = format!("g{}", &valid_hash[1..]);

  let bad_paths = [
    String::new(),
    "/".to_owned(),
    "/checkpoint".to_owned(),
    format!("/{valid_hash}"),
    format!("/{valid_hash}/"),
    format!("/{valid_hash}/other"),
    format!("/{valid_hash}/checkpoint/"),
    format!("/{valid_hash}/checkpoint/extra"),
    format!("/{valid_hash}/checkpoint?v=1"),
    format!("/{upper_hash}/checkpoint"),
    format!("/{short_hash}/checkpoint"),
    format!("/{long_hash}/checkpoint"),
    format!("/{non_hex_hash}/checkpoint"),
    format!("//{valid_hash}/checkpoint"),
    format!("/../{valid_hash}/checkpoint"),
    format!("/./{valid_hash}/checkpoint"),
    format!("/{valid_hash}/../checkpoint"),
    format!("/prefix/{valid_hash}/checkpoint"),
  ];

  for path in &bad_paths {
    let resp = witness.handle_get_checkpoint(path).unwrap();
    assert_eq!(resp.status_code(), 400, "expected 400 Bad Request for path {path:?}, got {resp:?}");
    assert_eq!(resp.content_type(), TEXT_PLAIN_CONTENT_TYPE);
    assert_eq!(resp.cache_control(), WITNESS_NO_CACHE_CONTROL);
    assert!(matches!(resp, GetCheckpointResponse::BadRequest { .. }));
  }

  // Invalid prefixes or prefix mismatches also return 400 Bad Request.
  for (prefix, path) in [
    ("../escape", format!("/../escape/{valid_hash}/checkpoint")),
    ("/v1/../monitor", format!("/v1/../monitor/{valid_hash}/checkpoint")),
    ("/v1//monitor", format!("/v1//monitor/{valid_hash}/checkpoint")),
    ("/v1/monitor", format!("/v1/monitor2/{valid_hash}/checkpoint")),
    ("/v1/monitor", format!("/{valid_hash}/checkpoint")),
  ] {
    let resp = witness.handle_get_checkpoint_with_prefix(prefix, &path).unwrap();
    assert_eq!(resp.status_code(), 400, "expected 400 for prefix={prefix:?} path={path:?}, got {resp:?}");
  }
}

#[test]
fn posix_witness_store_persists_checkpoint_note_across_reopen_and_upgrades_legacy_state_in_place() {
  let tmp = TempDir::new("cordis-witness-posix-checkpoint");
  let witness_kp = kp(85);
  let log_kp = kp(86);

  let mut ledger = IntegrityLedger::new();
  append_entries(&mut ledger, 0..4, "legacy");
  let legacy_state = WitnessOriginState { tree_size: 4, merkle_root: ledger.merkle_root(), head_hash: ledger.head() };

  // 1. Write a legacy 256-byte WitnessOriginState file directly (no trailing checkpoint note).
  {
    let store = PosixWitnessStore::new(tmp.path()).unwrap();
    let legacy_bytes = encode_postcard_bounded(&legacy_state, 256).unwrap();
    fs::write(store.origin_path(ORIGIN_A), &legacy_bytes).unwrap();
    assert_eq!(store.load_origin(ORIGIN_A).unwrap(), Some(legacy_state));
    assert_eq!(store.load_checkpoint(ORIGIN_A).unwrap(), None);

    let cfg = WitnessLogConfig::with_public_key(ORIGIN_A, log_kp.public_key().clone()).unwrap();
    let witness = TlogWitness::from_logs(witness_kp.secret_key().clone(), WITNESS_NAME, [cfg], store).unwrap().with_deterministic_signing(true);
    let hash_a = blake3_hash(ORIGIN_A.as_bytes()).to_hex();
    assert_eq!(witness.get_checkpoint(ORIGIN_A).unwrap(), None);
    let resp404 = witness.handle_get_checkpoint(&format!("/{hash_a}/checkpoint")).unwrap();
    assert_eq!(resp404.status_code(), 404);

    // 2. Extend from 4 -> 9: upgrades the legacy file in place to a full WitnessRecord.
    append_entries(&mut ledger, 4..9, "legacy");
    let (_, wire9) = build_request_wire(&ledger, 4, &log_kp, ORIGIN_A, ORIGIN_A);
    assert_eq!(witness.handle_add_checkpoint_at(&wire9, 1_700_002_000).unwrap().status_code(), 200);
  }

  // Verify zero leftover .tmp.* files after atomic upgrade.
  for entry in fs::read_dir(tmp.path()).unwrap() {
    let name = entry.unwrap().file_name().to_string_lossy().into_owned();
    assert!(!name.starts_with(".tmp."), "unexpected leftover temp file: {name}");
  }

  // 3. Reopen PosixWitnessStore and verify exact persisted cosigned checkpoint note.
  {
    let store = PosixWitnessStore::new(tmp.path()).unwrap();
    assert_eq!(store.load_origin(ORIGIN_A).unwrap(), Some(WitnessOriginState { tree_size: 9, merkle_root: ledger.merkle_root(), head_hash: ledger.head() }));
    let cfg = WitnessLogConfig::with_public_key(ORIGIN_A, log_kp.public_key().clone()).unwrap();
    let witness = TlogWitness::from_logs(witness_kp.secret_key().clone(), WITNESS_NAME, [cfg], store).unwrap().with_deterministic_signing(true);
    let hash_a = blake3_hash(ORIGIN_A.as_bytes()).to_hex();
    let resp200 = witness.handle_get_checkpoint(&format!("/{hash_a}/checkpoint")).unwrap();
    assert_eq!(resp200.status_code(), 200);
    assert_eq!(resp200.content_type(), TEXT_PLAIN_CONTENT_TYPE);
    assert_eq!(resp200.cache_control(), WITNESS_NO_CACHE_CONTROL);
    assert_eq!(witness.get_checkpoint(ORIGIN_A).unwrap().as_deref(), Some(resp200.body().as_str()));

    let mut witness_ts = TrustStore::new();
    witness_ts.insert_with_roles(witness_kp.public_key().clone(), KeyRoles::WITNESS).unwrap();
    let policy = VerifyPolicy::with_public_key(log_kp.public_key()).with_origin(ORIGIN_A).at(1_700_002_000).with_min_witnesses(1).with_witness_store(&witness_ts).with_max_witness_skew_secs(5);
    let verified = LedgerCheckpoint::from_c2sp_note_verified(&resp200.body(), &policy).unwrap();
    assert_eq!(verified.entry_count, 9);
    assert_eq!(verified.merkle_root, ledger.merkle_root());
    assert_eq!(verified.cosignatures()[0].timestamp, 1_700_002_000);
  }

  // 4. Reject oversized (> 64 KiB) state files cleanly.
  {
    let store = PosixWitnessStore::new(tmp.path()).unwrap();
    let oversized = vec![0u8; DEFAULT_MAX_POSTCARD_BYTES + 1];
    fs::write(store.origin_path(ORIGIN_B), &oversized).unwrap();
    assert!(matches!(store.load_checkpoint(ORIGIN_B), Err(IntegrityError::LimitExceeded { limit, .. }) if limit == DEFAULT_MAX_POSTCARD_BYTES));
  }
}

#[cfg(unix)]
#[test]
#[ignore = "worker invoked by posix_witness_store_sigkill_mid_add_checkpoint_recovers_without_split_view"]
fn posix_witness_sigkill_writer_worker() {
  use std::io::{self, Write as _};

  let Ok(dir) = std::env::var("CORDIS_WITNESS_SIGKILL_DIR") else { return };
  let steps: u64 = std::env::var("CORDIS_WITNESS_SIGKILL_STEPS").ok().and_then(|s| s.parse().ok()).unwrap_or(25);

  let witness_kp = kp(90);
  let log_kp_a = kp(91);
  let log_kp_b = kp(92);
  let store = PosixWitnessStore::new(&dir).unwrap();
  let start_a = store.load_origin(ORIGIN_A).unwrap().map_or(0, |s| s.tree_size);
  let start_b = store.load_origin(ORIGIN_B).unwrap().map_or(0, |s| s.tree_size);

  let mut ledger_a = IntegrityLedger::new();
  append_entries(&mut ledger_a, 0..start_a, "sk-wit-a");
  let mut ledger_b = IntegrityLedger::new();
  append_entries(&mut ledger_b, 0..start_b, "sk-wit-b");

  // Pre-build interleaved sequential add_checkpoint requests for ORIGIN_A and ORIGIN_B so the loop
  // spends maximum time inside PosixWitnessStore::advance_origin_with_checkpoint atomic write + rename.
  let mut requests = Vec::with_capacity((steps * 2) as usize);
  let (mut prev_a, mut prev_b) = (start_a, start_b);
  for _ in 0..steps {
    let next_a = prev_a + 1;
    append_entries(&mut ledger_a, prev_a..next_a, "sk-wit-a");
    let (_, wire_a) = build_request_wire(&ledger_a, prev_a, &log_kp_a, ORIGIN_A, ORIGIN_A);
    requests.push(('A', next_a, wire_a));
    prev_a = next_a;

    let next_b = prev_b + 1;
    append_entries(&mut ledger_b, prev_b..next_b, "sk-wit-b");
    let (_, wire_b) = build_request_wire(&ledger_b, prev_b, &log_kp_b, ORIGIN_B, ORIGIN_B);
    requests.push(('B', next_b, wire_b));
    prev_b = next_b;
  }

  let cfg_a = WitnessLogConfig::with_public_key(ORIGIN_A, log_kp_a.public_key().clone()).unwrap();
  let cfg_b = WitnessLogConfig::with_public_key(ORIGIN_B, log_kp_b.public_key().clone()).unwrap();
  let witness = TlogWitness::from_logs(witness_kp.secret_key().clone(), WITNESS_NAME, [cfg_a, cfg_b], store).unwrap().with_deterministic_signing(true);

  let mut stdout = io::stdout().lock();
  for (tag, target_size, wire) in requests {
    let resp = witness.handle_add_checkpoint_at(&wire, 1_700_100_000 + target_size).unwrap();
    assert_eq!(resp.status_code(), 200);
    writeln!(stdout, "STEP:{tag}:{target_size}").unwrap();
    stdout.flush().unwrap();
  }
}

#[cfg(unix)]
fn collect_witness_temp_files(dir: &std::path::Path, allowed_files: &std::collections::BTreeSet<String>, label: &str) -> std::collections::BTreeSet<String> {
  let mut temps = std::collections::BTreeSet::new();
  for entry in fs::read_dir(dir).unwrap().flatten() {
    let name = entry.file_name().to_string_lossy().into_owned();
    if allowed_files.contains(&name) {
      continue;
    }
    assert!(name.starts_with(".tmp."), "{label}: unexpected non-temp file {name:?} in witness directory {}", dir.display());
    temps.insert(name);
  }
  temps
}

#[cfg(unix)]
#[test]
fn posix_witness_store_sigkill_mid_add_checkpoint_recovers_without_split_view() {
  use std::collections::BTreeSet;
  use std::io::{BufRead as _, BufReader};
  use std::os::unix::process::ExitStatusExt as _;
  use std::process::{Command, Stdio};

  let tmp = TempDir::new("cordis-witness-sigkill");
  let witness_kp = kp(90);
  let log_kp_a = kp(91);
  let log_kp_b = kp(92);
  let mut witness_ts = TrustStore::new();
  witness_ts.insert_with_roles(witness_kp.public_key().clone(), KeyRoles::WITNESS).unwrap();

  let allowed_files: BTreeSet<String> = [ORIGIN_A, ORIGIN_B]
    .into_iter()
    .flat_map(|origin| {
      let hex = blake3_hash(origin.as_bytes()).to_hex();
      [format!("{hex}.state"), format!("{hex}.lock")]
    })
    .collect();

  let exe = std::env::current_exe().unwrap();
  let mut min_known_a = 0u64;
  let mut min_known_b = 0u64;

  for round in 0..3u64 {
    let mut child = Command::new(&exe)
      .args(["--exact", "witness::posix_witness_sigkill_writer_worker", "--ignored", "--nocapture"])
      .env("CORDIS_WITNESS_SIGKILL_DIR", tmp.path())
      .env("CORDIS_WITNESS_SIGKILL_STEPS", "25")
      .stdin(Stdio::null())
      .stdout(Stdio::piped())
      .stderr(Stdio::inherit())
      .spawn()
      .unwrap();
    let child_pid = child.id();

    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    let mut observed_a = 0u64;
    let mut observed_b = 0u64;
    let mut last_reported_a = min_known_a;
    let mut last_reported_b = min_known_b;
    while observed_a < 2 || observed_b < 2 {
      line.clear();
      let n = reader.read_line(&mut line).unwrap();
      assert!(n > 0, "round {round}: witness SIGKILL worker exited before completing 2 steps per origin (A={observed_a}, B={observed_b})");
      if let Some(rest) = line.trim().strip_prefix("STEP:A:")
        && let Ok(size) = rest.parse::<u64>()
      {
        last_reported_a = size;
        observed_a += 1;
      } else if let Some(rest) = line.trim().strip_prefix("STEP:B:")
        && let Ok(size) = rest.parse::<u64>()
      {
        last_reported_b = size;
        observed_b += 1;
      }
    }

    // Deliver real SIGKILL (kill -9) while the worker is executing the next add_checkpoint atomic rename.
    child.kill().unwrap();
    let status = child.wait().unwrap();
    assert_eq!(status.signal(), Some(9), "round {round}: expected worker killed by SIGKILL (9), got {status:?}");

    // Inspect directory before recovery: only expected state/lock files and recognized temp files from the killed child.
    let pre_recovery_temps = collect_witness_temp_files(tmp.path(), &allowed_files, &format!("round {round} post-kill"));
    let child_tmp_prefix = format!(".tmp.{child_pid}.");
    for name in &pre_recovery_temps {
      assert!(name.starts_with(&child_tmp_prefix), "round {round}: stale temp file {name:?} not belonging to killed worker pid {child_pid}");
    }

    // Reopen fresh PosixWitnessStore and verify zero corruption, zero rollback, and zero split-view for both origins.
    let store = PosixWitnessStore::new(tmp.path()).unwrap();
    let cfg_a = WitnessLogConfig::with_public_key(ORIGIN_A, log_kp_a.public_key().clone()).unwrap();
    let cfg_b = WitnessLogConfig::with_public_key(ORIGIN_B, log_kp_b.public_key().clone()).unwrap();
    let witness = TlogWitness::from_logs(witness_kp.secret_key().clone(), WITNESS_NAME, [cfg_a, cfg_b], store).unwrap().with_deterministic_signing(true);

    let origins = [(ORIGIN_A, &log_kp_a, "sk-wit-a", last_reported_a), (ORIGIN_B, &log_kp_b, "sk-wit-b", last_reported_b)];
    let mut next_known = [0u64; 2];

    for (idx, (origin, log_kp, prefix, last_reported)) in origins.into_iter().enumerate() {
      let state = witness.store().load_origin(origin).unwrap().unwrap_or_else(|| panic!("round {round}: {origin} must have durable persisted state"));
      assert!(state.tree_size >= last_reported, "round {round}: {origin} recovered tree_size {} < last reported {last_reported}", state.tree_size);

      let mut ref_ledger = IntegrityLedger::new();
      append_entries(&mut ref_ledger, 0..state.tree_size, prefix);
      assert_eq!(state.merkle_root, ref_ledger.merkle_root(), "round {round}: {origin} persisted root mismatch at size {}", state.tree_size);

      let persisted_note = witness.store().load_checkpoint(origin).unwrap().unwrap_or_else(|| panic!("round {round}: {origin} must include matching cosigned checkpoint note"));
      let verify_ts = 1_700_100_000 + state.tree_size;
      let verify_policy = VerifyPolicy::with_public_key(log_kp.public_key()).with_origin(origin).at(verify_ts).with_min_witnesses(1).with_witness_store(&witness_ts).with_max_witness_skew_secs(5);
      let verified_cp = LedgerCheckpoint::from_c2sp_note_verified(&persisted_note, &verify_policy).unwrap();
      assert_eq!(verified_cp.entry_count, state.tree_size);
      assert_eq!(verified_cp.merkle_root, state.merkle_root);

      // Stale old_size=0 returns 409 Conflict with recovered known_size.
      let (_, stale_wire) = build_request_wire(&ref_ledger, 0, log_kp, origin, origin);
      assert_eq!(witness.handle_add_checkpoint_at(&stale_wire, verify_ts + 1).unwrap(), AddCheckpointResponse::Conflict { known_size: state.tree_size });

      // Split-view fork at recovered tree_size is rejected with 422 Unprocessable.
      let mut fork = IntegrityLedger::new();
      append_entries(&mut fork, 0..state.tree_size, &format!("{prefix}-fork"));
      assert_ne!(fork.merkle_root(), state.merkle_root);
      let (_, fork_wire) = build_request_wire(&fork, state.tree_size, log_kp, origin, origin);
      assert_eq!(witness.handle_add_checkpoint_at(&fork_wire, verify_ts + 2).unwrap().status_code(), 422);

      // Advancing one more step succeeds cleanly (kernel released flock on SIGKILL; no stale lock or temp blocks writes).
      let next_size = state.tree_size + 1;
      append_entries(&mut ref_ledger, state.tree_size..next_size, prefix);
      let (_, next_wire) = build_request_wire(&ref_ledger, state.tree_size, log_kp, origin, origin);
      assert_eq!(witness.handle_add_checkpoint_at(&next_wire, 1_700_100_000 + next_size).unwrap().status_code(), 200);
      assert_eq!(witness.store().load_origin(origin).unwrap(), Some(WitnessOriginState { tree_size: next_size, merkle_root: ref_ledger.merkle_root(), head_hash: ref_ledger.head() }));

      next_known[idx] = next_size;
    }

    // Recovery writes must leave zero new stale temp files; clean up any crash orphans from the killed child before next round.
    let post_recovery_temps = collect_witness_temp_files(tmp.path(), &allowed_files, &format!("round {round} post-recovery"));
    let leaked_temps: Vec<_> = post_recovery_temps.difference(&pre_recovery_temps).collect();
    assert!(leaked_temps.is_empty(), "round {round}: recovery leaked stale temp files: {leaked_temps:?}");
    for orphan in post_recovery_temps {
      fs::remove_file(tmp.path().join(&orphan)).unwrap_or_else(|e| panic!("round {round}: failed to remove crash orphan {orphan}: {e}"));
    }
    assert!(collect_witness_temp_files(tmp.path(), &allowed_files, &format!("round {round} post-cleanup")).is_empty());

    min_known_a = next_known[0];
    min_known_b = next_known[1];
  }
}

#[test]
fn witness_stores_reject_same_size_equivocation_and_non_empty_zero_root() {
  fn assert_store_invariants<S: WitnessStateStore>(store: &S) {
    let empty = WitnessOriginState::empty();
    let bogus_zero = WitnessOriginState { tree_size: 0, merkle_root: blake3_hash(b"non-empty-zero-root"), head_hash: Blake3Hash::ZERO };
    let bogus_zero_head = WitnessOriginState { tree_size: 0, merkle_root: empty.merkle_root, head_hash: blake3_hash(b"non-zero-empty-head") };
    let state_5a = WitnessOriginState { tree_size: 5, merkle_root: blake3_hash(b"root-5a"), head_hash: blake3_hash(b"head-5a") };
    let state_5b = WitnessOriginState { tree_size: 5, merkle_root: blake3_hash(b"root-5b"), head_hash: blake3_hash(b"head-5a") };
    let state_5a_bad_head = WitnessOriginState { tree_size: 5, merkle_root: state_5a.merkle_root, head_hash: blake3_hash(b"head-5-equivocation") };
    let state_4 = WitnessOriginState { tree_size: 4, merkle_root: blake3_hash(b"root-4"), head_hash: blake3_hash(b"head-4") };

    // 1. advance_origin
    assert!(matches!(store.advance_origin(ORIGIN_A, empty, bogus_zero), Err(IntegrityError::DigestMismatch { .. })));
    assert!(matches!(store.advance_origin(ORIGIN_A, empty, bogus_zero_head), Err(IntegrityError::DigestMismatch { .. })));
    assert_eq!(store.load_origin(ORIGIN_A).unwrap(), None);

    assert_eq!(store.advance_origin(ORIGIN_A, empty, empty).unwrap(), WitnessAdvanceOutcome::Advanced);
    assert_eq!(store.load_origin(ORIGIN_A).unwrap(), Some(empty));

    assert!(matches!(store.advance_origin(ORIGIN_A, empty, bogus_zero), Err(IntegrityError::DigestMismatch { .. })));
    assert!(matches!(store.advance_origin(ORIGIN_A, empty, bogus_zero_head), Err(IntegrityError::DigestMismatch { .. })));
    assert_eq!(store.load_origin(ORIGIN_A).unwrap(), Some(empty));

    assert_eq!(store.advance_origin(ORIGIN_A, empty, state_5a).unwrap(), WitnessAdvanceOutcome::Advanced);
    assert_eq!(store.load_origin(ORIGIN_A).unwrap(), Some(state_5a));

    assert!(matches!(store.advance_origin(ORIGIN_A, state_5a, state_5b), Err(IntegrityError::DigestMismatch { .. })));
    assert!(matches!(store.advance_origin(ORIGIN_A, state_5a, state_5a_bad_head), Err(IntegrityError::DigestMismatch { .. })));
    assert_eq!(store.load_origin(ORIGIN_A).unwrap(), Some(state_5a));

    assert_eq!(store.advance_origin(ORIGIN_A, state_5a, state_5a).unwrap(), WitnessAdvanceOutcome::Advanced);
    assert_eq!(store.load_origin(ORIGIN_A).unwrap(), Some(state_5a));

    assert_eq!(store.advance_origin(ORIGIN_A, state_5a, state_4), Err(IntegrityError::SequenceMismatch { index: 0, expected: 5, actual: 4 }));
    assert_eq!(store.load_origin(ORIGIN_A).unwrap(), Some(state_5a));

    // 2. advance_origin_with_checkpoint
    assert!(matches!(store.advance_origin_with_checkpoint(ORIGIN_B, empty, bogus_zero, "note-bad"), Err(IntegrityError::DigestMismatch { .. })));
    assert!(matches!(store.advance_origin_with_checkpoint(ORIGIN_B, empty, bogus_zero_head, "note-bad-head"), Err(IntegrityError::DigestMismatch { .. })));
    assert_eq!(store.load_origin(ORIGIN_B).unwrap(), None);
    assert_eq!(store.load_checkpoint(ORIGIN_B).unwrap(), None);

    assert_eq!(store.advance_origin_with_checkpoint(ORIGIN_B, empty, empty, "note-0").unwrap(), WitnessAdvanceOutcome::Advanced);
    assert_eq!(store.load_origin(ORIGIN_B).unwrap(), Some(empty));
    assert_eq!(store.load_checkpoint(ORIGIN_B).unwrap().as_deref(), Some("note-0"));

    assert_eq!(store.advance_origin_with_checkpoint(ORIGIN_B, empty, state_5a, "note-5a").unwrap(), WitnessAdvanceOutcome::Advanced);
    assert_eq!(store.load_origin(ORIGIN_B).unwrap(), Some(state_5a));
    assert_eq!(store.load_checkpoint(ORIGIN_B).unwrap().as_deref(), Some("note-5a"));

    assert!(matches!(store.advance_origin_with_checkpoint(ORIGIN_B, state_5a, state_5b, "note-5b"), Err(IntegrityError::DigestMismatch { .. })));
    assert!(matches!(store.advance_origin_with_checkpoint(ORIGIN_B, state_5a, state_5a_bad_head, "note-5a-bad-head"), Err(IntegrityError::DigestMismatch { .. })));
    assert_eq!(store.load_origin(ORIGIN_B).unwrap(), Some(state_5a));
    assert_eq!(store.load_checkpoint(ORIGIN_B).unwrap().as_deref(), Some("note-5a"));

    assert_eq!(store.advance_origin_with_checkpoint(ORIGIN_B, state_5a, state_5a, "note-5a-updated").unwrap(), WitnessAdvanceOutcome::Advanced);
    assert_eq!(store.load_origin(ORIGIN_B).unwrap(), Some(state_5a));
    assert_eq!(store.load_checkpoint(ORIGIN_B).unwrap().as_deref(), Some("note-5a-updated"));
  }

  let mem = MemoryWitnessStore::new();
  assert_store_invariants(&mem);

  let tmp = TempDir::new("cordis-witness-equivocation");
  let posix = PosixWitnessStore::new(tmp.path()).unwrap();
  assert_store_invariants(&posix);
}

#[test]
fn witness_trust_store_recosign_replaces_stale_cosignature_timestamp() {
  let witness_kp = kp(95);
  let log_kp = kp(96);

  let mut ts = TrustStore::new();
  ts.insert_with_roles(log_kp.public_key().clone(), KeyRoles::CHECKPOINT).unwrap();
  ts.insert_witness(witness_kp.public_key().clone(), WITNESS_NAME).unwrap();
  let ts = Arc::new(ts);

  let cfg = WitnessLogConfig::with_trust_store(ORIGIN_A, Arc::clone(&ts)).unwrap();
  let witness = TlogWitness::from_logs(witness_kp.secret_key().clone(), WITNESS_NAME, [cfg], MemoryWitnessStore::new()).unwrap().with_deterministic_signing(true);

  let mut ledger = IntegrityLedger::new();
  append_entries(&mut ledger, 0..5, "truststore-recosign");

  // 1. Initial cosign at t1.
  let t1 = 1_700_005_000u64;
  let (_, wire_t1) = build_request_wire(&ledger, 0, &log_kp, ORIGIN_A, ORIGIN_A);
  let resp_t1 = witness.handle_add_checkpoint_at(&wire_t1, t1).unwrap();
  assert_eq!(resp_t1.status_code(), 200);
  let note_t1 = witness.get_checkpoint(ORIGIN_A).unwrap().expect("stored note at t1");
  let pol_t1 = VerifyPolicy::with_trust_store(ts.as_ref()).with_origin(ORIGIN_A).at(t1).with_min_witnesses(1).with_max_witness_skew_secs(5);
  let verified_t1 = LedgerCheckpoint::from_c2sp_note_verified(&note_t1, &pol_t1).unwrap();
  assert_eq!(verified_t1.cosignatures().len(), 1);
  assert_eq!(verified_t1.cosignatures()[0].timestamp, t1);

  // 2. Re-submit the already-cosigned checkpoint note at t2 > t1 under WitnessLogKey::TrustStore.
  let t2 = t1 + 100;
  let wire_t2 = format!("old 5\n\n{note_t1}");
  let resp_t2 = witness.handle_add_checkpoint_at(&wire_t2, t2).unwrap();
  assert_eq!(resp_t2.status_code(), 200);
  let AddCheckpointResponse::Cosigned { cosignature, .. } = resp_t2 else {
    panic!("expected Cosigned response at t2");
  };
  assert_eq!(cosignature.timestamp, t2);

  // Stored note must contain only the single fresh cosignature at t2 (no stale t1 shadowing).
  let note_t2 = witness.get_checkpoint(ORIGIN_A).unwrap().expect("stored note at t2");
  let raw_t2 = LedgerCheckpoint::from_c2sp_note(&note_t2).unwrap();
  assert_eq!(raw_t2.cosignatures().len(), 1);
  assert_eq!(raw_t2.cosignatures()[0].timestamp, t2);

  let pol_t2 = VerifyPolicy::with_trust_store(ts.as_ref()).with_origin(ORIGIN_A).at(t2).with_min_witnesses(1).with_max_witness_skew_secs(5);
  let verified_t2 = LedgerCheckpoint::from_c2sp_note_verified(&note_t2, &pol_t2).unwrap();
  assert_eq!(verified_t2.cosignatures().len(), 1);
  assert_eq!(verified_t2.cosignatures()[0].timestamp, t2);
}

#[test]
fn witness_log_config_and_e2e_verification_from_c2sp_vkeys() {
  let witness_kp = kp(97);
  let log_kp = kp(98);

  let log_vkey = log_kp.public_key().to_c2sp_vkey(ORIGIN_A, C2spKeyType::Checkpoint).unwrap();
  let witness_vkey = witness_kp.public_key().to_c2sp_vkey(WITNESS_NAME, C2spKeyType::Witness).unwrap();

  // WitnessLogConfig::from_c2sp_vkey rejects witness-typed keys
  assert!(matches!(WitnessLogConfig::from_c2sp_vkey(&witness_vkey), Err(IntegrityError::InvalidKey(_))));

  // Configure TlogWitness from a single checkpoint vkey string
  let cfg = WitnessLogConfig::from_c2sp_vkey(&log_vkey).unwrap();
  assert_eq!(cfg.origin, ORIGIN_A);
  assert_eq!(cfg.signer_name.as_deref(), Some(ORIGIN_A));
  let witness = TlogWitness::from_logs(witness_kp.secret_key().clone(), WITNESS_NAME, [cfg], MemoryWitnessStore::new()).unwrap().with_deterministic_signing(true);

  let mut ledger = IntegrityLedger::new();
  append_entries(&mut ledger, 0..4, "vkey-e2e");
  let (cp, wire) = build_request_wire(&ledger, 0, &log_kp, ORIGIN_A, ORIGIN_A);

  let now = 1_700_010_000u64;
  let resp = witness.handle_add_checkpoint_at(&wire, now).unwrap();
  assert_eq!(resp.status_code(), 200);
  let AddCheckpointResponse::Cosigned { cosignature, signature_line } = resp else {
    panic!("expected Cosigned response, got {resp:?}");
  };

  // Verify the cosigned C2SP note using a TrustStore populated exclusively via C2SP vkeys
  let mut store = TrustStore::new();
  let imported_log_id = store.insert_c2sp_vkey(&log_vkey).unwrap();
  let imported_witness_id = store.insert_c2sp_vkey_with_window(&witness_vkey, Some(now - 60), Some(now + 60)).unwrap();
  assert_eq!(store.export_c2sp_vkey(&imported_log_id, C2spKeyType::Checkpoint).unwrap(), log_vkey);
  assert_eq!(store.export_c2sp_vkey(&imported_witness_id, C2spKeyType::Witness).unwrap(), witness_vkey);

  let mut combined_note = cp.to_c2sp_note(ORIGIN_A).unwrap();
  combined_note.push_str(&signature_line);
  let policy = VerifyPolicy::with_trust_store(&store).with_origin(ORIGIN_A).at(now).with_min_witnesses(1).with_max_witness_skew_secs(5);
  let verified = LedgerCheckpoint::from_c2sp_note_verified(&combined_note, &policy).unwrap();
  assert_eq!(verified.cosignatures().len(), 1);
  assert_eq!(verified.cosignatures()[0], cosignature);

  // Stored witness note also verifies cleanly with the vkey-populated TrustStore
  let stored_note = witness.get_checkpoint(ORIGIN_A).unwrap().expect("stored witness note");
  let verified_stored = LedgerCheckpoint::from_c2sp_note_verified(&stored_note, &policy).unwrap();
  assert_eq!(verified_stored.cosignatures().len(), 1);
  assert_eq!(verified_stored.cosignatures()[0], cosignature);
}

#[test]
fn tlog_witness_stored_note_is_byte_identical_and_posix_prefix_handles_legacy_max_and_corrupt_states() {
  let tmp = TempDir::new("cordis-witness-prefix-c2sp");
  let witness_kp = kp(99);
  let log_kp_a = kp(100);
  let log_kp_b = kp(101);
  let custom_signer = "log-b.cordis.example/custom";

  let store = Arc::new(PosixWitnessStore::new(tmp.path()).unwrap());
  let cfg_a = WitnessLogConfig::with_public_key(ORIGIN_A, log_kp_a.public_key().clone()).unwrap();
  let cfg_b = WitnessLogConfig::with_public_key(ORIGIN_B, log_kp_b.public_key().clone()).unwrap().with_signer_name(custom_signer).unwrap();
  let witness = TlogWitness::from_logs(witness_kp.secret_key().clone(), WITNESS_NAME, [cfg_a, cfg_b], Arc::clone(&store)).unwrap().with_deterministic_signing(true);

  // 1. Byte-identical stored C2SP note vs manual cosign + to_c2sp_note (default and custom signer)
  let mut ledger_a = IntegrityLedger::new();
  append_entries(&mut ledger_a, 0..6, "exact-a");
  let (mut manual_a, wire_a) = build_request_wire(&ledger_a, 0, &log_kp_a, ORIGIN_A, ORIGIN_A);
  let ts_a = 1_700_020_000u64;
  assert_eq!(witness.handle_add_checkpoint_at(&wire_a, ts_a).unwrap().status_code(), 200);
  manual_a.cosign_deterministic(witness_kp.secret_key(), WITNESS_NAME, ts_a).unwrap();
  let expected_note_a = manual_a.to_c2sp_note(ORIGIN_A).unwrap();
  assert_eq!(store.load_checkpoint(ORIGIN_A).unwrap().as_deref(), Some(expected_note_a.as_str()));

  let mut ledger_b = IntegrityLedger::new();
  append_entries(&mut ledger_b, 0..4, "exact-b");
  let (mut manual_b, wire_b) = build_request_wire(&ledger_b, 0, &log_kp_b, ORIGIN_B, custom_signer);
  let ts_b = 1_700_020_010u64;
  assert_eq!(witness.handle_add_checkpoint_at(&wire_b, ts_b).unwrap().status_code(), 200);
  manual_b.cosign_deterministic(witness_kp.secret_key(), WITNESS_NAME, ts_b).unwrap();
  let expected_note_b = manual_b.to_c2sp_note(custom_signer).unwrap();
  assert_eq!(store.load_checkpoint(ORIGIN_B).unwrap().as_deref(), Some(expected_note_b.as_str()));

  // 2. Prefix decode handles note-bearing files, legacy max-varint (u64::MAX, 74-byte) files, and conflicts
  assert_eq!(store.load_origin(ORIGIN_A).unwrap(), Some(WitnessOriginState { tree_size: 6, merkle_root: ledger_a.merkle_root(), head_hash: ledger_a.head() }));
  assert_eq!(
    store.advance_origin(ORIGIN_A, WitnessOriginState::empty(), WitnessOriginState { tree_size: 7, merkle_root: blake3_hash(b"r7"), head_hash: blake3_hash(b"h7") }).unwrap(),
    WitnessAdvanceOutcome::Conflict { current: WitnessOriginState { tree_size: 6, merkle_root: ledger_a.merkle_root(), head_hash: ledger_a.head() } }
  );

  let max_origin = "cordis.example/log/max-varint";
  let max_state = WitnessOriginState { tree_size: u64::MAX, merkle_root: blake3_hash(b"max-root"), head_hash: blake3_hash(b"max-head") };
  let legacy_max_bytes = encode_postcard_bounded(&max_state, 128).unwrap();
  assert_eq!(legacy_max_bytes.len(), 74);
  fs::write(store.origin_path(max_origin), &legacy_max_bytes).unwrap();
  assert_eq!(store.load_origin(max_origin).unwrap(), Some(max_state));
  assert_eq!(store.load_checkpoint(max_origin).unwrap(), None);

  // 3. Truncated and non-canonical prefixes are rejected by both load_origin and advance_origin
  let corrupt_origin = "cordis.example/log/corrupt";
  for bad_bytes in [&[][..], &[0x01, 0x02, 0x03][..], &[0xFF; 64][..]] {
    fs::write(store.origin_path(corrupt_origin), bad_bytes).unwrap();
    assert!(matches!(store.load_origin(corrupt_origin), Err(IntegrityError::Serialization(_))), "expected Serialization error for {} bad bytes", bad_bytes.len());
    assert!(matches!(store.advance_origin(corrupt_origin, WitnessOriginState::empty(), WitnessOriginState::empty()), Err(IntegrityError::Serialization(_))));
  }
}

#[test]
fn tlog_witness_shared_trust_store_enforces_bound_signer_names_and_preserves_state() {
  let witness_kp = kp(102);
  let log_kp_a = kp(103);
  let log_kp_b = kp(104);
  let log_kp_custom = kp(105);
  let custom_signer = "log-custom.cordis.example/signer";

  let mut ts = TrustStore::new();
  ts.insert_c2sp_vkey(&log_kp_a.public_key().to_c2sp_vkey(ORIGIN_A, C2spKeyType::Checkpoint).unwrap()).unwrap();
  ts.insert_c2sp_vkey(&log_kp_b.public_key().to_c2sp_vkey(ORIGIN_B, C2spKeyType::Checkpoint).unwrap()).unwrap();
  ts.insert_c2sp_vkey(&log_kp_custom.public_key().to_c2sp_vkey(custom_signer, C2spKeyType::Checkpoint).unwrap()).unwrap();
  let ts = Arc::new(ts);

  let origin_c = "cordis.example/log/gamma";
  let cfg_a = WitnessLogConfig::with_trust_store(ORIGIN_A, Arc::clone(&ts)).unwrap();
  let cfg_b = WitnessLogConfig::with_trust_store(ORIGIN_B, Arc::clone(&ts)).unwrap();
  let cfg_c = WitnessLogConfig::with_trust_store(origin_c, Arc::clone(&ts)).unwrap().with_signer_name(custom_signer).unwrap();
  let store = Arc::new(MemoryWitnessStore::new());
  let witness = TlogWitness::from_logs(witness_kp.secret_key().clone(), WITNESS_NAME, [cfg_a, cfg_b, cfg_c], Arc::clone(&store)).unwrap().with_deterministic_signing(true);

  // Legitimate checkpoint for ORIGIN_A signed by log_kp_a succeeds
  let mut ledger_a = IntegrityLedger::new();
  append_entries(&mut ledger_a, 0..4, "bound-a");
  let (_, wire_a_ok) = build_request_wire(&ledger_a, 0, &log_kp_a, ORIGIN_A, ORIGIN_A);
  assert_eq!(witness.handle_add_checkpoint_at(&wire_a_ok, 1_700_030_000).unwrap().status_code(), 200);
  let expected_state_a = WitnessOriginState { tree_size: 4, merkle_root: ledger_a.merkle_root(), head_hash: ledger_a.head() };
  let expected_note_a = store.load_checkpoint(ORIGIN_A).unwrap();
  assert_eq!(store.load_origin(ORIGIN_A).unwrap(), Some(expected_state_a));

  // Cross-origin forgery: log_kp_b (bound to ORIGIN_B) signs an extension for ORIGIN_A with spoofed note signer ORIGIN_A
  append_entries(&mut ledger_a, 4..8, "bound-a");
  let (_, wire_a_forged) = build_request_wire(&ledger_a, 4, &log_kp_b, ORIGIN_A, ORIGIN_A);
  let resp_forged = witness.handle_add_checkpoint_at(&wire_a_forged, 1_700_030_010).unwrap();
  assert!(matches!(resp_forged, AddCheckpointResponse::Forbidden { .. }), "expected Forbidden, got {resp_forged:?}");
  assert_eq!(resp_forged.status_code(), 403);
  assert_eq!(store.load_origin(ORIGIN_A).unwrap(), Some(expected_state_a));
  assert_eq!(store.load_checkpoint(ORIGIN_A).unwrap(), expected_note_a);

  // Reverse cross-origin forgery: log_kp_a (bound to ORIGIN_A) signs for ORIGIN_B -> Forbidden and state remains None
  let mut ledger_b = IntegrityLedger::new();
  append_entries(&mut ledger_b, 0..3, "bound-b");
  let (_, wire_b_forged) = build_request_wire(&ledger_b, 0, &log_kp_a, ORIGIN_B, ORIGIN_B);
  assert!(matches!(witness.handle_add_checkpoint_at(&wire_b_forged, 1_700_030_020).unwrap(), AddCheckpointResponse::Forbidden { .. }));
  assert_eq!(store.load_origin(ORIGIN_B).unwrap(), None);

  // Custom with_signer_name: accepts key bound to custom_signer, rejects key bound to ORIGIN_A
  let mut ledger_c = IntegrityLedger::new();
  append_entries(&mut ledger_c, 0..2, "bound-c");
  let (_, wire_c_wrong) = build_request_wire(&ledger_c, 0, &log_kp_a, origin_c, custom_signer);
  assert!(matches!(witness.handle_add_checkpoint_at(&wire_c_wrong, 1_700_030_030).unwrap(), AddCheckpointResponse::Forbidden { .. }));
  assert_eq!(store.load_origin(origin_c).unwrap(), None);

  let (_, wire_c_ok) = build_request_wire(&ledger_c, 0, &log_kp_custom, origin_c, custom_signer);
  assert_eq!(witness.handle_add_checkpoint_at(&wire_c_ok, 1_700_030_040).unwrap().status_code(), 200);
  assert_eq!(store.load_origin(origin_c).unwrap(), Some(WitnessOriginState { tree_size: 2, merkle_root: ledger_c.merkle_root(), head_hash: ledger_c.head() }));
}

#[test]
fn witness_rejects_same_size_head_hash_equivocation_and_preserves_stored_note() {
  fn resign_with_head(mut cp: LedgerCheckpoint, head_hash: Blake3Hash, log_kp: &MlDsa65Keypair) -> LedgerCheckpoint {
    cp.head_hash = head_hash;
    let digest = LedgerCheckpoint::signing_payload_with_merkle_root(cp.version, &cp.origin, cp.entry_count, &cp.head_hash, &cp.merkle_root, &cp.key_id);
    cp.signature = log_kp.secret_key().sign_deterministic(digest.as_bytes(), b"cordis:integrity:ledger-checkpoint:v1").unwrap();
    cp
  }

  fn run_scenario<S: WitnessStateStore>(store: S) {
    let witness_kp = kp(106);
    let log_kp = kp(107);
    let cfg = WitnessLogConfig::with_public_key(ORIGIN_A, log_kp.public_key().clone()).unwrap();
    let witness = TlogWitness::from_logs(witness_kp.secret_key().clone(), WITNESS_NAME, [cfg], store).unwrap().with_deterministic_signing(true);

    // 1. Empty checkpoint (entry_count == 0) with non-zero head_hash is rejected with 422 before cosigning.
    let mut ledger = IntegrityLedger::new();
    let cp0 = ledger.sign_checkpoint_for_origin_deterministic(log_kp.secret_key(), ORIGIN_A).unwrap();
    let bogus_cp0 = resign_with_head(cp0, blake3_hash(b"bogus-empty-head"), &log_kp);
    let bogus_wire0 = AddCheckpointRequest::new(0, Vec::new(), bogus_cp0).unwrap().format(ORIGIN_A).unwrap();
    let resp0 = witness.handle_add_checkpoint_at(&bogus_wire0, 1_700_040_000).unwrap();
    assert!(matches!(resp0, AddCheckpointResponse::Unprocessable { .. }), "expected Unprocessable, got {resp0:?}");
    assert_eq!(resp0.status_code(), 422);
    assert_eq!(witness.store().load_origin(ORIGIN_A).unwrap(), None);
    assert_eq!(witness.store().load_checkpoint(ORIGIN_A).unwrap(), None);

    // 2. Valid bootstrap 0 -> 5 succeeds and records tree_size, merkle_root, and head_hash.
    append_entries(&mut ledger, 0..5, "head-eq");
    let (cp5, wire5) = build_request_wire(&ledger, 0, &log_kp, ORIGIN_A, ORIGIN_A);
    let resp5 = witness.handle_add_checkpoint_at(&wire5, 1_700_040_010).unwrap();
    assert_eq!(resp5.status_code(), 200);
    let expected_state5 = WitnessOriginState { tree_size: 5, merkle_root: ledger.merkle_root(), head_hash: ledger.head() };
    let original_note5 = witness.store().load_checkpoint(ORIGIN_A).unwrap().expect("stored note at size 5");
    assert_eq!(witness.store().load_origin(ORIGIN_A).unwrap(), Some(expected_state5));

    // 3. Same-size (5 -> 5), same-merkle_root, different-head_hash checkpoint is rejected with 422 and preserves stored note.
    let equivocating_head = blake3_hash(b"equivocating-head-at-5");
    assert_ne!(equivocating_head, ledger.head());
    let equivocating_cp5 = resign_with_head(cp5, equivocating_head, &log_kp);
    let equivocating_wire5 = AddCheckpointRequest::new(5, Vec::new(), equivocating_cp5).unwrap().format(ORIGIN_A).unwrap();
    let resp_equiv = witness.handle_add_checkpoint_at(&equivocating_wire5, 1_700_040_020).unwrap();
    assert!(matches!(resp_equiv, AddCheckpointResponse::Unprocessable { .. }), "expected Unprocessable, got {resp_equiv:?}");
    assert_eq!(resp_equiv.status_code(), 422);
    assert_eq!(witness.store().load_origin(ORIGIN_A).unwrap(), Some(expected_state5));
    assert_eq!(witness.store().load_checkpoint(ORIGIN_A).unwrap().as_deref(), Some(original_note5.as_str()));

    // 4. Identical same-size retry (5 -> 5) still succeeds and refreshes the cosignature.
    let (_, retry_wire5) = build_request_wire(&ledger, 5, &log_kp, ORIGIN_A, ORIGIN_A);
    let resp_retry = witness.handle_add_checkpoint_at(&retry_wire5, 1_700_040_030).unwrap();
    assert_eq!(resp_retry.status_code(), 200);
    assert_eq!(witness.store().load_origin(ORIGIN_A).unwrap(), Some(expected_state5));

    // 5. Larger tree size (5 -> 9) succeeds and updates head_hash.
    append_entries(&mut ledger, 5..9, "head-eq");
    let (_, wire9) = build_request_wire(&ledger, 5, &log_kp, ORIGIN_A, ORIGIN_A);
    let resp9 = witness.handle_add_checkpoint_at(&wire9, 1_700_040_040).unwrap();
    assert_eq!(resp9.status_code(), 200);
    assert_eq!(witness.store().load_origin(ORIGIN_A).unwrap(), Some(WitnessOriginState { tree_size: 9, merkle_root: ledger.merkle_root(), head_hash: ledger.head() }));
  }

  run_scenario(MemoryWitnessStore::new());

  let tmp = TempDir::new("cordis-witness-head-equivocation");
  run_scenario(PosixWitnessStore::new(tmp.path()).unwrap());
}

#[test]
fn verify_checkpoint_with_witness_timestamps_single_pass_and_tamper_rejection() {
  let log_kp = kp(110);
  let w1_kp = kp(111);
  let w2_kp = kp(112);
  let mut ledger = IntegrityLedger::new();
  append_entries(&mut ledger, 0..6, "single-pass");

  let bare_cp = ledger.sign_checkpoint_for_origin_deterministic(log_kp.secret_key(), ORIGIN_A).unwrap();
  let mut cp = bare_cp.clone();
  let c1 = cp.cosign(w1_kp.secret_key(), "witness-1", 1_700_050_200).unwrap().clone();
  let c2 = cp.cosign(w2_kp.secret_key(), "witness-2", 1_700_050_100).unwrap().clone();

  let mut primary_store = TrustStore::new();
  primary_store.insert_with_roles(log_kp.public_key().clone(), KeyRoles::CHECKPOINT).unwrap();
  let mut witness_store = TrustStore::new();
  witness_store.insert_with_roles(w1_kp.public_key().clone(), KeyRoles::WITNESS).unwrap();
  witness_store.insert_with_roles(w2_kp.public_key().clone(), KeyRoles::WITNESS).unwrap();

  // 1. min_witnesses > 0 returns exact sorted timestamps.
  let policy_quorum = VerifyPolicy::with_trust_store(&primary_store).with_origin(ORIGIN_A).with_witness_store(&witness_store).with_min_witnesses(2).at(1_700_050_150);
  let ts = ledger.verify_checkpoint_with_witness_timestamps(&cp, &policy_quorum).unwrap();
  assert_eq!(ts, vec![1_700_050_100, 1_700_050_200]);

  // 2. min_witnesses == 0 with witness_store still collects verified witness timestamps,
  //    and returns empty Vec when no cosignatures are present.
  let policy_zero = VerifyPolicy::with_trust_store(&primary_store).with_origin(ORIGIN_A).with_witness_store(&witness_store).at(1_700_050_150);
  assert_eq!(ledger.verify_checkpoint_with_witness_timestamps(&cp, &policy_zero).unwrap(), vec![1_700_050_100, 1_700_050_200]);
  assert!(ledger.verify_checkpoint_with_witness_timestamps(&bare_cp, &policy_zero).unwrap().is_empty());

  // 3. Untrusted primary key fails with UntrustedKey before witness verification.
  let empty_store = TrustStore::new();
  let untrusted_policy = VerifyPolicy::with_trust_store(&empty_store).with_origin(ORIGIN_A).with_witness_store(&witness_store).with_min_witnesses(2).at(1_700_050_150);
  assert!(matches!(ledger.verify_checkpoint_with_witness_timestamps(&cp, &untrusted_policy), Err(IntegrityError::UntrustedKey(_))));

  // 4. Tampered primary signature is rejected.
  let mut bad_primary = cp.clone();
  let mut sig_bytes = bad_primary.signature.as_bytes().to_vec();
  sig_bytes[0] ^= 0xFF;
  bad_primary.signature = cordis_integrity::MlDsa65Signature::try_from_slice(&sig_bytes).unwrap();
  assert!(matches!(ledger.verify_checkpoint_with_witness_timestamps(&bad_primary, &policy_quorum), Err(IntegrityError::VerificationFailed)));

  // 5. Tampered witness cosignature fails quorum.
  let mut bad_c1 = c1;
  let mut c_sig = bad_c1.signature.as_bytes().to_vec();
  c_sig[0] ^= 0xFF;
  bad_c1.signature = cordis_integrity::MlDsa65Signature::try_from_slice(&c_sig).unwrap();
  let mut bad_witness = bare_cp;
  bad_witness.add_cosignature(bad_c1).unwrap();
  bad_witness.add_cosignature(c2).unwrap();
  assert!(matches!(ledger.verify_checkpoint_with_witness_timestamps(&bad_witness, &policy_quorum), Err(IntegrityError::VerificationFailed)));
  // With min_witnesses == 0, only the 1 valid witness is counted.
  assert_eq!(ledger.verify_checkpoint_with_witness_timestamps(&bad_witness, &policy_zero).unwrap(), vec![1_700_050_100]);

  // 6. Ledger mismatch (head/count) is rejected.
  let mut other_ledger = IntegrityLedger::new();
  append_entries(&mut other_ledger, 0..6, "other-ledger");
  assert!(matches!(other_ledger.verify_checkpoint_with_witness_timestamps(&cp, &policy_quorum), Err(IntegrityError::DigestMismatch { .. })));
}

#[test]
fn tlog_witness_validates_effective_c2sp_signer_name_on_construction() {
  let witness_kp = kp(120);
  let log_kp = kp(121);
  let explicit_signer = "log.cordis.example/v1";

  for origin in ["cordis.example/log alpha", "cordis.example/log+alpha"] {
    // WitnessLogConfig allows spaces and '+' in origin so callers can chain .with_signer_name(...).
    let cfg = WitnessLogConfig::with_public_key(origin, log_kp.public_key().clone()).unwrap();

    // Without an explicit signer_name, both from_logs and new fail fast.
    let err_from_logs = match TlogWitness::from_logs(witness_kp.secret_key().clone(), WITNESS_NAME, [cfg.clone()], MemoryWitnessStore::new()) {
      Ok(_) => panic!("expected from_logs to reject invalid effective signer name for origin {origin:?}"),
      Err(err) => err,
    };
    assert!(matches!(err_from_logs, IntegrityError::Serialization(_)), "unexpected error: {err_from_logs:?}");

    let mut map = FxHashMap::default();
    map.insert(origin.to_owned(), cfg.clone());
    let err_new = match TlogWitness::new(witness_kp.secret_key().clone(), WITNESS_NAME, map, MemoryWitnessStore::new()) {
      Ok(_) => panic!("expected new to reject invalid effective signer name for origin {origin:?}"),
      Err(err) => err,
    };
    assert!(matches!(err_new, IntegrityError::Serialization(_)), "unexpected error: {err_new:?}");

    // With a valid explicit signer_name, construction succeeds and end-to-end cosigning works.
    let cfg_with_signer = cfg.with_signer_name(explicit_signer).unwrap();
    let witness = TlogWitness::from_logs(witness_kp.secret_key().clone(), WITNESS_NAME, [cfg_with_signer], MemoryWitnessStore::new()).unwrap().with_deterministic_signing(true);

    let mut ledger = IntegrityLedger::new();
    append_entries(&mut ledger, 0..3, "space-plus-origin");
    let (_, wire) = build_request_wire(&ledger, 0, &log_kp, origin, explicit_signer);
    let resp = witness.handle_add_checkpoint_at(&wire, 1_700_060_000).unwrap();
    assert_eq!(resp.status_code(), 200);

    let stored_note = witness.get_checkpoint(origin).unwrap().expect("cosigned note must be stored");
    let mut witness_ts = TrustStore::new();
    witness_ts.insert_with_roles(witness_kp.public_key().clone(), KeyRoles::WITNESS).unwrap();
    let policy = VerifyPolicy::with_public_key(log_kp.public_key())
      .with_origin(origin)
      .with_signer_name(explicit_signer)
      .at(1_700_060_000)
      .with_min_witnesses(1)
      .with_witness_store(&witness_ts)
      .with_max_witness_skew_secs(5);
    let verified = LedgerCheckpoint::from_c2sp_note_verified(&stored_note, &policy).unwrap();
    assert_eq!(verified.origin, origin);
    assert_eq!(verified.entry_count, 3);
    assert_eq!(verified.cosignatures().len(), 1);
  }
}
