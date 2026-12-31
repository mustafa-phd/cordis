#![forbid(unsafe_code)]

use std::hint::black_box;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use cordis_integrity::{IntegrityLedger, LedgerLimits, PosixTileStore, blake3_hash};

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

fn bench_samples<F: FnMut()>(label: &str, samples: usize, iters_per_sample: usize, mut f: F) {
  for _ in 0..iters_per_sample.min(3) {
    f();
  }
  let mut us_per_op = Vec::with_capacity(samples);
  for _ in 0..samples {
    let start = Instant::now();
    for _ in 0..iters_per_sample {
      f();
    }
    us_per_op.push(start.elapsed().as_secs_f64() * 1e6 / iters_per_sample as f64);
  }
  us_per_op.sort_by(|a, b| a.total_cmp(b));
  let median = us_per_op[samples / 2];
  let min = us_per_op[0];
  println!("{label}: median={median:.2} us/op, min={min:.2} us/op [samples={samples}x{iters_per_sample}]");
}

fn bench_default_ledger(n: usize, samples: usize, proof_iters: usize) {
  let payloads: Vec<_> = (0..n as u64).map(|i| blake3_hash(&i.to_le_bytes())).collect();
  let mut ledger = IntegrityLedger::new();
  for &p in &payloads {
    ledger.append("audit.event", p).expect("append");
  }
  let root = ledger.merkle_root();

  let seqs = [0u64, (n / 3) as u64, (n / 2) as u64, (2 * n / 3) as u64, (n - 1) as u64];
  let mut idx = 0usize;
  bench_samples(&format!("default_ledger({n}) merkle_inclusion_proof"), samples, proof_iters, || {
    let seq = seqs[idx % seqs.len()];
    idx = idx.wrapping_add(1);
    let proof = ledger.merkle_inclusion_proof(black_box(seq)).expect("inclusion proof");
    black_box(proof);
  });

  let old_sizes = [(n / 3) as u64, (n / 2) as u64, (2 * n / 3) as u64];
  idx = 0;
  bench_samples(&format!("default_ledger({n}) merkle_consistency_proof"), samples, proof_iters, || {
    let old = old_sizes[idx % old_sizes.len()];
    idx = idx.wrapping_add(1);
    let proof = ledger.merkle_consistency_proof(black_box(old)).expect("consistency proof");
    black_box(proof);
  });

  idx = 0;
  bench_samples(&format!("default_ledger({n}) try_merkle_root_at"), samples, proof_iters, || {
    let at = old_sizes[idx % old_sizes.len()];
    idx = idx.wrapping_add(1);
    let h = ledger.try_merkle_root_at(black_box(at)).expect("root_at");
    black_box(h);
  });

  let append_samples = samples.min(5);
  bench_samples(&format!("default_ledger({n}) append_all"), append_samples, 1, || {
    let mut l = IntegrityLedger::new();
    for &p in &payloads {
      l.append("audit.event", p).expect("append");
    }
    assert_eq!(l.merkle_root(), root);
    black_box(l);
  });
}

fn bench_posix_evicted_inclusion(samples: usize, iters: usize) {
  let tmp = BenchTempDir::new("evicted-proof");
  let store = Arc::new(PosixTileStore::new(&tmp.0).expect("posix store"));
  let limits = LedgerLimits { max_entries: 64, ..LedgerLimits::default() };
  let mut ledger = IntegrityLedger::with_tile_store(limits, store);
  let batch: Vec<_> = (0..1_024u64).map(|i| ("audit.event", blake3_hash(&i.to_le_bytes()))).collect();
  ledger.append_batch(batch).expect("append_batch");

  let evicted_seqs = [17u64, 137, 255, 511, 777];
  let mut idx = 0usize;
  bench_samples("posix_evicted(1024) merkle_inclusion_proof", samples, iters, || {
    let seq = evicted_seqs[idx % evicted_seqs.len()];
    idx = idx.wrapping_add(1);
    let proof = ledger.merkle_inclusion_proof(black_box(seq)).expect("evicted inclusion proof");
    black_box(proof);
  });
}

fn bench_posix_wal_255_appends(samples: usize) {
  let kind = "cordis.integrity.audit.entry.payload.kind.benchmark.v1.event.recorded";
  let payloads: Vec<_> = (0..255u64).map(|i| blake3_hash(&i.to_le_bytes())).collect();
  bench_samples("posix_wal(255) sequential_append_leaf", samples, 1, || {
    let tmp = BenchTempDir::new("wal-255");
    let store = Arc::new(PosixTileStore::new(&tmp.0).expect("posix store"));
    let mut ledger = IntegrityLedger::with_tile_store(LedgerLimits::default(), store);
    for &p in &payloads {
      ledger.append(kind, p).expect("append");
    }
    black_box(ledger.merkle_root());
  });
}

fn main() {
  if cfg!(debug_assertions) && !std::env::args().any(|arg| arg == "--bench") {
    bench_default_ledger(64, 1, 1);
    return;
  }
  bench_default_ledger(1_024, 9, 20);
  bench_default_ledger(16_384, 7, 5);
  bench_default_ledger(65_536, 5, 2);
  bench_posix_evicted_inclusion(9, 25);
  bench_posix_wal_255_appends(7);
}
