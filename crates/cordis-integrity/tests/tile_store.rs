#![forbid(unsafe_code)]
#![cfg(feature = "ledger")]

use std::fs;
use std::hint::black_box;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Instant;

use cordis_integrity::{
  Blake3Hash, DEFAULT_LEDGER_MAX_ENTRIES, FULL_TILE_BYTES, IntegrityError, IntegrityLedger, LedgerLimits, MAX_TILE_LEVEL, MemoryTileStore, MerkleTileStore, PosixTileStore, TILE_HASH_LEN, TILE_HEIGHT,
  TILE_WIDTH, blake3_hash, format_tile_index, format_tile_path, verify_consistency, verify_inclusion,
};

struct TempDir(PathBuf);

impl TempDir {
  fn new(label: &str) -> Self {
    static NEXT_ID: AtomicU64 = AtomicU64::new(0);
    let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!("cordis-tile-test-{label}-{}-{id}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    Self(dir)
  }

  fn path(&self) -> &Path {
    &self.0
  }
}

impl Drop for TempDir {
  fn drop(&mut self) {
    let _ = fs::remove_dir_all(&self.0);
  }
}

struct CountingTileStore {
  inner: MemoryTileStore,
  reads: AtomicUsize,
}

impl CountingTileStore {
  fn new() -> Self {
    Self { inner: MemoryTileStore::new(), reads: AtomicUsize::new(0) }
  }

  fn reset_reads(&self) {
    self.reads.store(0, Ordering::Relaxed);
  }

  fn reads(&self) -> usize {
    self.reads.load(Ordering::Relaxed)
  }
}

impl MerkleTileStore for CountingTileStore {
  fn read_tile(&self, level: u8, index: u64, width: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError> {
    self.reads.fetch_add(1, Ordering::Relaxed);
    self.inner.read_tile(level, index, width)
  }

  fn write_tile(&self, level: u8, index: u64, hashes: &[Blake3Hash]) -> Result<(), IntegrityError> {
    self.inner.write_tile(level, index, hashes)
  }
}

#[test]
fn c2sp_tlog_tiles_constants_and_path_chunking() {
  assert_eq!(TILE_HEIGHT, 8);
  assert_eq!(TILE_WIDTH, 256);
  assert_eq!(TILE_HASH_LEN, 32);
  assert_eq!(FULL_TILE_BYTES, 8_192);
  assert_eq!(MAX_TILE_LEVEL, 7);

  // Base-1000 xNNN chunking across single, thousand, multi-million, and u64::MAX indices.
  assert_eq!(format_tile_index(0), "000");
  assert_eq!(format_tile_index(1), "001");
  assert_eq!(format_tile_index(42), "042");
  assert_eq!(format_tile_index(999), "999");
  assert_eq!(format_tile_index(1_000), "x001/000");
  assert_eq!(format_tile_index(1_234), "x001/234");
  assert_eq!(format_tile_index(1_000_000), "x001/x000/000");
  assert_eq!(format_tile_index(1_234_567), "x001/x234/567");
  assert_eq!(format_tile_index(123_456_789), "x123/x456/789");
  assert_eq!(format_tile_index(u64::MAX), "x018/x446/x744/x073/x709/x551/615");

  // Full and partial tile paths with empty, normal, and trailing-slash prefixes.
  assert_eq!(format_tile_path("", 0, 0, 256).unwrap(), "tile/0/000");
  assert_eq!(format_tile_path("", 0, 1_234, 5).unwrap(), "tile/0/x001/234.p/5");
  assert_eq!(format_tile_path("logs/prod", 1, 1_234_567, 256).unwrap(), "logs/prod/tile/1/x001/x234/567");
  assert_eq!(format_tile_path("logs/prod///", 2, 42, 255).unwrap(), "logs/prod/tile/2/042.p/255");

  // Validation errors for width 0, >256, level >7, and path traversal prefixes.
  assert!(matches!(format_tile_path("", 0, 0, 0), Err(IntegrityError::InvalidLength { actual: 0, .. })));
  assert!(matches!(format_tile_path("", 0, 0, 257), Err(IntegrityError::InvalidLength { actual: 257, .. })));
  assert!(matches!(format_tile_path("", 8, 0, 1), Err(IntegrityError::LimitExceeded { actual: 8, .. })));
  assert!(matches!(format_tile_path("../escape", 0, 0, 1), Err(IntegrityError::Serialization(_))));
  assert!(matches!(format_tile_path("/abs", 0, 0, 1), Err(IntegrityError::Serialization(_))));
}

#[test]
fn evicted_inclusion_and_consistency_proofs_across_multiple_tile_levels() {
  // Evict well past max_entries and span multiple level-0 tiles + level-1 partial tile.
  let total = 600u64;
  let mut ledger = IntegrityLedger::with_max_entries(32);
  let mut entry_hashes = Vec::with_capacity(total as usize);
  let mut roots = Vec::with_capacity(total as usize + 1);
  roots.push(ledger.merkle_root());

  for i in 0..total {
    let eh = ledger.append(format!("ev-{i}"), blake3_hash(&i.to_le_bytes())).unwrap().entry_hash;
    entry_hashes.push(eh);
    roots.push(ledger.merkle_root());
  }
  assert_eq!(ledger.evicted_count(), total - 32);
  let current_root = ledger.merkle_root();

  // Verify inclusion proofs for evicted entries (including 0, tile boundaries 255/256/511/512, and evicted_count - 1).
  for seq in [0u64, 1, 7, 127, 128, 255, 256, 257, 300, 511, 512, 567, 568, 599] {
    let proof = ledger.merkle_inclusion_proof(seq).unwrap();
    assert_eq!(proof.leaf_index, seq);
    assert_eq!(proof.tree_size, total);
    verify_inclusion(&proof, &entry_hashes[seq as usize], &current_root).unwrap();
  }

  // Verify consistency proofs for arbitrary old_size including non-peak evicted sizes.
  for old_size in [0u64, 1, 2, 3, 5, 17, 127, 128, 255, 256, 257, 333, 500, 511, 512, 567, 568, 599, 600] {
    let proof = ledger.merkle_consistency_proof(old_size).unwrap();
    assert_eq!(proof.old_size, old_size);
    assert_eq!(proof.new_size, total);
    verify_consistency(&proof, &roots[old_size as usize], &current_root).unwrap();
    assert_eq!(ledger.merkle_root_at(old_size), Some(roots[old_size as usize]));
  }

  // Clone isolation: diverging clones with default MemoryTileStore do not corrupt each other.
  let mut clone_a = ledger.clone();
  let mut clone_b = ledger.clone();
  let ea = clone_a.append("branch-a", blake3_hash(b"branch-a")).unwrap().entry_hash;
  let eb = clone_b.append("branch-b", blake3_hash(b"branch-b")).unwrap().entry_hash;
  assert_ne!(clone_a.merkle_root(), clone_b.merkle_root());
  verify_inclusion(&clone_a.merkle_inclusion_proof(total).unwrap(), &ea, &clone_a.merkle_root()).unwrap();
  verify_inclusion(&clone_b.merkle_inclusion_proof(total).unwrap(), &eb, &clone_b.merkle_root()).unwrap();
}

#[test]
fn evicted_proofs_past_default_ledger_max_entries_with_olog256_tile_reads() {
  // Exceed DEFAULT_LEDGER_MAX_ENTRIES (65_536) with a counting tile store to verify
  // both evicted proofs beyond 65,536 and O(log_256 N) tile read count.
  let total = (DEFAULT_LEDGER_MAX_ENTRIES as u64) + 512;
  let store = Arc::new(CountingTileStore::new());
  let limits = LedgerLimits { max_entries: 64, ..LedgerLimits::default() };
  let mut ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&store) as Arc<dyn MerkleTileStore>);

  let mut sample_entries = Vec::new();
  let mut sample_roots = Vec::new();
  let sample_seqs = [0u64, 1, 255, 256, 500, 32_768, 65_535, 65_536, total - 1];
  let sample_old_sizes = [1u64, 500, 12_345, 65_535, 65_536, 65_700];

  for i in 0..total {
    let eh = ledger.append("e", blake3_hash(&i.to_le_bytes())).unwrap().entry_hash;
    if sample_seqs.contains(&i) {
      sample_entries.push((i, eh));
    }
    if sample_old_sizes.contains(&(i + 1)) {
      sample_roots.push((i + 1, ledger.merkle_root()));
    }
  }
  assert!(ledger.evicted_count() > DEFAULT_LEDGER_MAX_ENTRIES as u64);
  let root = ledger.merkle_root();

  for (seq, eh) in sample_entries {
    store.reset_reads();
    let proof = ledger.merkle_inclusion_proof(seq).unwrap();
    let reads = store.reads();
    // At most 3 tile levels (L=0, L=1, L=2) for ~66k entries; active partial tile hits memory cache.
    assert!(reads <= 6, "expected O(log_256 N) tile reads for seq {seq}, got {reads}");
    verify_inclusion(&proof, &eh, &root).unwrap();
  }

  for (old_size, old_root) in sample_roots {
    let proof = ledger.merkle_consistency_proof(old_size).unwrap();
    verify_consistency(&proof, &old_root, &root).unwrap();
  }
}

#[test]
fn posix_tile_store_persistence_immutability_pruning_and_crash_safety() {
  let tmp = TempDir::new("posix");
  let store = Arc::new(PosixTileStore::with_prefix(tmp.path(), "audit/v1").unwrap());
  let limits = LedgerLimits { max_entries: 16, ..LedgerLimits::default() };
  let mut ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&store) as Arc<dyn MerkleTileStore>);

  let mut entry_hashes = Vec::new();
  let mut roots = vec![ledger.merkle_root()];

  // 1. Append 3 entries: verify partial tile grows and prunes superseded partial files.
  for i in 0..3u64 {
    let eh = ledger.append("p", blake3_hash(&i.to_le_bytes())).unwrap().entry_hash;
    entry_hashes.push(eh);
    roots.push(ledger.merkle_root());
  }
  assert!(!store.tile_path(0, 0, 1).unwrap().exists(), "superseded .p/1 must be pruned");
  assert!(!store.tile_path(0, 0, 2).unwrap().exists(), "superseded .p/2 must be pruned");
  let p3_path = store.tile_path(0, 0, 3).unwrap();
  assert!(p3_path.exists());
  assert_eq!(fs::metadata(&p3_path).unwrap().len(), 3 * TILE_HASH_LEN as u64);

  // 2. Simulate an interrupted atomic write by planting a truncated .tmp.* file alongside .p/3.
  let stray_tmp = p3_path.parent().unwrap().join(".tmp.999999.0");
  fs::write(&stray_tmp, b"truncated-partial-bytes").unwrap();
  assert_eq!(store.read_tile(0, 0, 3).unwrap().unwrap().len(), 3);

  // 3. Append through full tile completion (256) and into tile 1 (300 total).
  for i in 3..300u64 {
    let eh = ledger.append("p", blake3_hash(&i.to_le_bytes())).unwrap().entry_hash;
    entry_hashes.push(eh);
    roots.push(ledger.merkle_root());
  }
  let full_l0_0 = store.tile_path(0, 0, 256).unwrap();
  assert!(full_l0_0.exists());
  assert_eq!(fs::metadata(&full_l0_0).unwrap().len(), FULL_TILE_BYTES as u64);
  assert!(!p3_path.parent().unwrap().exists(), "000.p directory must be removed when full tile 0 completes");
  assert!(store.tile_path(0, 1, 44).unwrap().exists(), "partial tile (0, 1, 44) must exist");
  assert!(store.tile_path(1, 0, 1).unwrap().exists(), "level-1 partial tile (1, 0, 1) must exist");

  // 4. Full tiles are immutable: identical write is idempotent, differing write fails.
  let full_hashes = store.read_tile(0, 0, 256).unwrap().unwrap();
  store.write_tile(0, 0, &full_hashes).unwrap();
  let mut tampered = full_hashes;
  tampered[0] = blake3_hash(b"tampered-full-tile");
  assert!(matches!(store.write_tile(0, 0, &tampered), Err(IntegrityError::Io { .. })));

  // 5. Partial read of a completed tile falls back to the full tile cleanly.
  assert_eq!(store.read_tile(0, 0, 10).unwrap().unwrap().len(), 10);

  // 6. Persist ledger postcard wire, drop ledger + store, reopen PosixTileStore, and reload.
  let wire = ledger.to_postcard().unwrap();
  let saved_root = ledger.merkle_root();
  drop(ledger);
  drop(store);

  let reopened_store = Arc::new(PosixTileStore::with_prefix(tmp.path(), "audit/v1").unwrap());
  let mut reloaded = IntegrityLedger::from_postcard_verified_with_tile_store(&wire, limits, Arc::clone(&reopened_store) as Arc<dyn MerkleTileStore>).unwrap();
  assert_eq!(reloaded.merkle_root(), saved_root);
  assert_eq!(reloaded.evicted_count(), 300 - 16);

  // Verify evicted inclusion and non-peak consistency proofs post-reload.
  for seq in [0u64, 1, 127, 255, 256, 299] {
    let proof = reloaded.merkle_inclusion_proof(seq).unwrap();
    verify_inclusion(&proof, &entry_hashes[seq as usize], &saved_root).unwrap();
  }
  for old_size in [1u64, 3, 128, 255, 256, 257, 299] {
    let proof = reloaded.merkle_consistency_proof(old_size).unwrap();
    verify_consistency(&proof, &roots[old_size as usize], &saved_root).unwrap();
  }

  // 7. Continue appending on reloaded ledger across another tile boundary (300 -> 520) and verify.
  for i in 300..520u64 {
    let eh = reloaded.append("p", blake3_hash(&i.to_le_bytes())).unwrap().entry_hash;
    entry_hashes.push(eh);
    roots.push(reloaded.merkle_root());
  }
  let final_root = reloaded.merkle_root();
  assert!(reopened_store.tile_path(0, 1, 256).unwrap().exists());
  assert!(reopened_store.tile_path(1, 0, 2).unwrap().exists());
  verify_inclusion(&reloaded.merkle_inclusion_proof(0).unwrap(), &entry_hashes[0], &final_root).unwrap();
  verify_inclusion(&reloaded.merkle_inclusion_proof(300).unwrap(), &entry_hashes[300], &final_root).unwrap();
  verify_consistency(&reloaded.merkle_consistency_proof(257).unwrap(), &roots[257], &final_root).unwrap();

  // 8. Also test attach_tile_store on an already-deserialized ledger.
  let mut attached = IntegrityLedger::from_postcard_verified_with_limits(&reloaded.to_postcard().unwrap(), limits).unwrap();
  assert!(matches!(attached.merkle_inclusion_proof(0), Err(IntegrityError::SequenceMismatch { .. })));
  attached.attach_tile_store(reopened_store as Arc<dyn MerkleTileStore>);
  verify_inclusion(&attached.merkle_inclusion_proof(0).unwrap(), &entry_hashes[0], &final_root).unwrap();
}

#[test]
fn merkle_tile_store_ologn_scaling_benchmark() {
  // In debug builds run a fast sanity size; in --release run full 65,536 and 1,000,000 scaling benchmarks.
  let sizes: &[u64] = if cfg!(debug_assertions) { &[1_024, 4_096] } else { &[65_536, 1_000_000] };
  let mut inc_us_by_size = Vec::with_capacity(sizes.len());

  for &n in sizes {
    let mut ledger = IntegrityLedger::with_max_entries(256);
    let mut first_hash = Blake3Hash::ZERO;
    let mut mid_root = Blake3Hash::ZERO;
    for i in 0..n {
      let eh = ledger.append("b", blake3_hash(&i.to_le_bytes())).unwrap().entry_hash;
      if i == 0 {
        first_hash = eh;
      }
      if i + 1 == 500 {
        mid_root = ledger.merkle_root();
      }
    }
    let root = ledger.merkle_root();

    // Verify correctness on evicted seq 0 and evicted non-peak old_size 500.
    verify_inclusion(&ledger.merkle_inclusion_proof(0).unwrap(), &first_hash, &root).unwrap();
    verify_consistency(&ledger.merkle_consistency_proof(500).unwrap(), &mid_root, &root).unwrap();

    // Measure O(log N) inclusion and consistency proof latency.
    let iters = if cfg!(debug_assertions) { 16u64 } else { 200u64 };
    let t0 = Instant::now();
    for i in 0..iters {
      let seq = (i * 3_137 + 123) % n;
      black_box(ledger.merkle_inclusion_proof(seq).unwrap());
    }
    let inc_us = t0.elapsed().as_nanos() as f64 / iters as f64 / 1000.0;

    let t1 = Instant::now();
    for i in 0..iters {
      let old_size = (i * 3_137 + 123) % n + 1;
      black_box(ledger.merkle_consistency_proof(old_size).unwrap());
    }
    let con_us = t1.elapsed().as_nanos() as f64 / iters as f64 / 1000.0;

    println!("TILED O(log N) N={n}: inclusion={inc_us:.2} us/op, consistency={con_us:.2} us/op");
    inc_us_by_size.push(inc_us);
  }

  if !cfg!(debug_assertions) {
    // At N=65,536, prior O(N) baseline was ~19,389 us/op; tiled O(log N) must be well under 500 us/op.
    assert!(inc_us_by_size[0] < 500.0, "expected O(log N) inclusion latency < 500 us/op at 65,536, got {:.2}", inc_us_by_size[0]);
    // Going from 65,536 -> 1,000,000 (~15.26x entries), O(log N) latency must grow sub-linearly (< 4x).
    assert!(inc_us_by_size[1] < inc_us_by_size[0] * 4.0 + 50.0, "expected O(log N) scaling from 65,536 ({:.2} us) to 1,000,000 ({:.2} us)", inc_us_by_size[0], inc_us_by_size[1]);
  }
}
