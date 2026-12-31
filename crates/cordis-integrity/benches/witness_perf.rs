#![forbid(unsafe_code)]

mod common;

use std::hint::black_box;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

use cordis_integrity::{
  AddCheckpointRequest, IntegrityLedger, MemoryWitnessStore, MlDsa65Keypair, PosixWitnessStore, TlogWitness, WitnessLogConfig, WitnessOriginState, WitnessStateStore, blake3_hash,
};

const ORIGIN: &str = "cordis.example/bench/log";
const WITNESS_NAME: &str = "witness.cordis.example/v1";

static DIR_COUNTER: AtomicU64 = AtomicU64::new(0);

struct BenchTempDir(PathBuf);

impl BenchTempDir {
  fn new(tag: &str) -> Self {
    let id = DIR_COUNTER.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("cordis-bench-{tag}-{}-{id}", std::process::id()));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("create bench temp dir");
    Self(path)
  }
}

impl Drop for BenchTempDir {
  fn drop(&mut self) {
    let _ = std::fs::remove_dir_all(&self.0);
  }
}

fn bench_samples<F: FnMut()>(label: &str, samples: usize, iters_per_sample: usize, f: F) {
  common::bench_samples(label, samples, iters_per_sample, 3, "us", f);
}

fn build_wire(ledger: &IntegrityLedger, old_size: u64, log_kp: &MlDsa65Keypair) -> String {
  let cp = ledger.sign_checkpoint_for_origin_deterministic(log_kp.secret_key(), ORIGIN).expect("sign checkpoint");
  let proof = ledger.merkle_consistency_proof(old_size).expect("consistency proof");
  AddCheckpointRequest::new(old_size, proof.hashes, cp).expect("request").format(ORIGIN).expect("format request")
}

fn bench_posix_load_origin(samples: usize, iters: usize) {
  let witness_kp = MlDsa65Keypair::from_seed(&[11u8; 32]);
  let log_kp = MlDsa65Keypair::from_seed(&[12u8; 32]);
  let tmp = BenchTempDir::new("witness-load-origin");
  let store = PosixWitnessStore::new(&tmp.0).expect("posix witness store");
  let cfg = WitnessLogConfig::with_public_key(ORIGIN, log_kp.public_key().clone()).expect("log cfg");
  let witness = TlogWitness::from_logs(witness_kp.secret_key().clone(), WITNESS_NAME, [cfg], store).expect("witness").with_deterministic_signing(true);

  let mut ledger = IntegrityLedger::new();
  for i in 0..8u64 {
    ledger.append("bench.event", blake3_hash(&i.to_le_bytes())).expect("append");
  }
  let wire = build_wire(&ledger, 0, &log_kp);
  let resp = witness.handle_add_checkpoint_at(&wire, 1_700_000_000).expect("bootstrap");
  assert_eq!(resp.status_code(), 200);
  let store = witness.store();
  let expected = Some(WitnessOriginState { tree_size: 8, merkle_root: ledger.merkle_root(), head_hash: ledger.head() });

  bench_samples("posix_witness_store load_origin (note-bearing ~9KB .state)", samples, iters, || {
    let state = store.load_origin(black_box(ORIGIN)).expect("load_origin");
    debug_assert_eq!(state, expected);
    black_box(state);
  });
}

fn bench_handle_add_checkpoint_memory(samples: usize, iters: usize) {
  let witness_kp = MlDsa65Keypair::from_seed(&[21u8; 32]);
  let log_kp = MlDsa65Keypair::from_seed(&[22u8; 32]);
  let cfg = WitnessLogConfig::with_public_key(ORIGIN, log_kp.public_key().clone()).expect("log cfg");
  let witness = TlogWitness::from_logs(witness_kp.secret_key().clone(), WITNESS_NAME, [cfg], MemoryWitnessStore::new()).expect("witness").with_deterministic_signing(true);

  let mut ledger = IntegrityLedger::new();
  for i in 0..8u64 {
    ledger.append("bench.event", blake3_hash(&i.to_le_bytes())).expect("append");
  }
  let wire_init = build_wire(&ledger, 0, &log_kp);
  assert_eq!(witness.handle_add_checkpoint_at(&wire_init, 1_700_000_000).expect("init").status_code(), 200);
  let wire_recosign = build_wire(&ledger, 8, &log_kp);
  let mut ts = 1_700_000_001u64;

  bench_samples("tlog_witness(memory) handle_add_checkpoint_at", samples, iters, || {
    ts += 1;
    let resp = witness.handle_add_checkpoint_at(black_box(&wire_recosign), ts).expect("add_checkpoint");
    debug_assert_eq!(resp.status_code(), 200);
    black_box(resp);
  });
}

fn bench_handle_add_checkpoint_posix(samples: usize, iters: usize) {
  let witness_kp = MlDsa65Keypair::from_seed(&[31u8; 32]);
  let log_kp = MlDsa65Keypair::from_seed(&[32u8; 32]);
  let tmp = BenchTempDir::new("witness-add-cp");
  let store = PosixWitnessStore::new(&tmp.0).expect("posix witness store");
  let cfg = WitnessLogConfig::with_public_key(ORIGIN, log_kp.public_key().clone()).expect("log cfg");
  let witness = TlogWitness::from_logs(witness_kp.secret_key().clone(), WITNESS_NAME, [cfg], store).expect("witness").with_deterministic_signing(true);

  let mut ledger = IntegrityLedger::new();
  for i in 0..8u64 {
    ledger.append("bench.event", blake3_hash(&i.to_le_bytes())).expect("append");
  }
  let wire_init = build_wire(&ledger, 0, &log_kp);
  assert_eq!(witness.handle_add_checkpoint_at(&wire_init, 1_700_000_000).expect("init").status_code(), 200);
  let wire_recosign = build_wire(&ledger, 8, &log_kp);
  let mut ts = 1_700_000_001u64;

  bench_samples("tlog_witness(posix) handle_add_checkpoint_at", samples, iters, || {
    ts += 1;
    let resp = witness.handle_add_checkpoint_at(black_box(&wire_recosign), ts).expect("add_checkpoint");
    debug_assert_eq!(resp.status_code(), 200);
    black_box(resp);
  });
}

fn main() {
  if cfg!(debug_assertions) && !std::env::args().any(|arg| arg == "--bench") {
    bench_posix_load_origin(1, 1);
    bench_handle_add_checkpoint_memory(1, 1);
    bench_handle_add_checkpoint_posix(1, 1);
    return;
  }
  bench_posix_load_origin(11, 200);
  bench_handle_add_checkpoint_memory(9, 25);
  bench_handle_add_checkpoint_posix(9, 10);
}
