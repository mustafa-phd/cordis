#![forbid(unsafe_code)]
#![cfg(feature = "ledger")]

use std::fs;
use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Instant;

use cordis_integrity::{
  Blake3Hash, DEFAULT_LEDGER_MAX_ENTRIES, FULL_TILE_BYTES, IntegrityError, IntegrityLedger, LedgerLimits, MAX_TILE_LEVEL, MemoryTileStore, MerkleTileStore, PosixTileStore, TILE_HASH_LEN, TILE_HEIGHT,
  TILE_WIDTH, TileWrite, blake3_hash, format_tile_index, format_tile_path, merkle_empty_root, tile_consistency_proof, tile_inclusion_proof, tile_merkle_root, verify_consistency, verify_inclusion,
};

#[path = "../../../tests/common_temp_dir.rs"]
mod common_temp_dir;
use common_temp_dir::TempDir;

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
  let mut ledger = IntegrityLedger::with_memory_tile_store(LedgerLimits { max_entries: 32, ..LedgerLimits::default() });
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
  attached.attach_tile_store(reopened_store as Arc<dyn MerkleTileStore>).unwrap();
  verify_inclusion(&attached.merkle_inclusion_proof(0).unwrap(), &entry_hashes[0], &final_root).unwrap();
}

#[test]
fn merkle_tile_store_ologn_scaling_benchmark() {
  // In debug builds run a fast sanity size; in --release run full 65,536 and 1,000,000 scaling benchmarks.
  let sizes: &[u64] = if cfg!(debug_assertions) { &[1_024, 4_096] } else { &[65_536, 1_000_000] };
  let mut inc_us_by_size = Vec::with_capacity(sizes.len());

  for &n in sizes {
    let mut ledger = IntegrityLedger::with_memory_tile_store(LedgerLimits { max_entries: 256, ..LedgerLimits::default() });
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

#[test]
fn posix_tile_store_rejects_shadowing_and_recovers_pruned_prefixes() {
  let tmp = TempDir::new("shadow-prefix");
  let store = PosixTileStore::new(tmp.path()).unwrap();
  let hashes: Vec<Blake3Hash> = (0..TILE_WIDTH as u64).map(|i| blake3_hash(&i.to_le_bytes())).collect();

  // Write partial width 5, then wider partial width 10; .p/5 is pruned.
  store.write_tile(0, 0, &hashes[..5]).unwrap();
  store.write_tile(0, 0, &hashes[..10]).unwrap();
  assert!(!store.tile_path(0, 0, 5).unwrap().exists(), "superseded .p/5 must be pruned");
  assert!(store.tile_path(0, 0, 10).unwrap().exists());

  // Reading pruned smaller prefixes succeeds by truncating the wider partial tile.
  assert_eq!(store.read_tile(0, 0, 3).unwrap().unwrap(), hashes[..3]);
  assert_eq!(store.read_tile(0, 0, 5).unwrap().unwrap(), hashes[..5]);

  // Identical narrower partial write is an idempotent no-op and does not recreate .p/5.
  store.write_tile(0, 0, &hashes[..5]).unwrap();
  assert!(!store.tile_path(0, 0, 5).unwrap().exists());

  // Diverging partial write against wider partial .p/10 fails with IntegrityError::Io.
  let mut bad_partial = hashes[..5].to_vec();
  bad_partial[2] = blake3_hash(b"diverging-partial");
  assert!(matches!(store.write_tile(0, 0, &bad_partial), Err(IntegrityError::Io { .. })));
  assert_eq!(store.read_tile(0, 0, 5).unwrap().unwrap(), hashes[..5]);

  // Complete the full tile: .p/ is pruned.
  store.write_tile(0, 0, &hashes).unwrap();
  assert!(store.tile_path(0, 0, TILE_WIDTH).unwrap().exists());
  assert!(!store.tile_path(0, 0, 10).unwrap().exists());

  // Partial write after full tile exists fails on differing bytes and leaves full-tile reads unchanged.
  assert!(matches!(store.write_tile(0, 0, &bad_partial), Err(IntegrityError::Io { .. })));
  assert!(!store.tile_path(0, 0, 5).unwrap().exists());
  assert_eq!(store.read_tile(0, 0, TILE_WIDTH).unwrap().unwrap(), hashes);
  assert_eq!(store.read_tile(0, 0, 5).unwrap().unwrap(), hashes[..5]);

  // Identical prefix write after full tile exists is an idempotent no-op.
  store.write_tile(0, 0, &hashes[..5]).unwrap();
  assert!(!store.tile_path(0, 0, 5).unwrap().exists());

  // Even if a rogue .p/5 file is manually planted on disk alongside an existing full tile,
  // full-tile-first reads ignore the rogue partial and an idempotent write prunes it.
  let rogue_path = store.tile_path(0, 0, 5).unwrap();
  fs::create_dir_all(rogue_path.parent().unwrap()).unwrap();
  let mut rogue_bytes = Vec::with_capacity(5 * TILE_HASH_LEN);
  for h in &bad_partial {
    rogue_bytes.extend_from_slice(h.as_bytes());
  }
  fs::write(&rogue_path, &rogue_bytes).unwrap();
  assert_eq!(store.read_tile(0, 0, 5).unwrap().unwrap(), hashes[..5], "full tile must take precedence over rogue partial");
  store.write_tile(0, 0, &hashes[..5]).unwrap();
  assert!(!rogue_path.exists(), "idempotent prefix write against full tile must prune rogue partials");

  // Crash recovery: persisted ledger snapshot at 300 entries reopens cleanly when PosixTileStore
  // already persisted 305 entries (pruning .p/44 in favor of .p/49).
  let crash_tmp = TempDir::new("crash-recovery");
  let crash_store = Arc::new(PosixTileStore::new(crash_tmp.path()).unwrap());
  let limits = LedgerLimits { max_entries: 16, ..LedgerLimits::default() };
  let mut ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&crash_store) as Arc<dyn MerkleTileStore>);
  let mut entry_hashes = Vec::new();
  for i in 0..300u64 {
    entry_hashes.push(ledger.append("c", blake3_hash(&i.to_le_bytes())).unwrap().entry_hash);
  }
  let snapshot_wire = ledger.to_postcard().unwrap();
  let snapshot_root = ledger.merkle_root();
  for i in 300..305u64 {
    ledger.append("c", blake3_hash(&i.to_le_bytes())).unwrap();
  }
  assert!(!crash_store.tile_path(0, 1, 44).unwrap().exists());
  assert!(crash_store.tile_path(0, 1, 49).unwrap().exists());
  drop(ledger);

  let recovered = IntegrityLedger::from_postcard_verified_with_tile_store(&snapshot_wire, limits, crash_store as Arc<dyn MerkleTileStore>).unwrap();
  assert_eq!(recovered.merkle_root(), snapshot_root);
  verify_inclusion(&recovered.merkle_inclusion_proof(0).unwrap(), &entry_hashes[0], &snapshot_root).unwrap();
  verify_inclusion(&recovered.merkle_inclusion_proof(256).unwrap(), &entry_hashes[256], &snapshot_root).unwrap();
}

struct FaultInjectingTileStore {
  inner: Arc<dyn MerkleTileStore>,
  fail_write_level: AtomicUsize,
  fail_read_level: AtomicUsize,
}

impl FaultInjectingTileStore {
  fn new(inner: Arc<dyn MerkleTileStore>) -> Self {
    Self { inner, fail_write_level: AtomicUsize::new(usize::MAX), fail_read_level: AtomicUsize::new(usize::MAX) }
  }
}

impl MerkleTileStore for FaultInjectingTileStore {
  fn read_tile(&self, level: u8, index: u64, width: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError> {
    if usize::from(level) == self.fail_read_level.load(Ordering::Relaxed) {
      return Err(IntegrityError::Io { path: format_tile_path("", level, index, width).unwrap_or_default(), message: "injected read failure".into() });
    }
    self.inner.read_tile(level, index, width)
  }

  fn write_tile(&self, level: u8, index: u64, hashes: &[Blake3Hash]) -> Result<(), IntegrityError> {
    if usize::from(level) == self.fail_write_level.load(Ordering::Relaxed) {
      return Err(IntegrityError::Io { path: format_tile_path("", level, index, hashes.len()).unwrap_or_default(), message: "injected write failure".into() });
    }
    self.inner.write_tile(level, index, hashes)
  }

  fn write_tiles(&self, batch: &[TileWrite<'_>]) -> Result<(), IntegrityError> {
    let fail_lvl = self.fail_write_level.load(Ordering::Relaxed);
    for tile in batch {
      if usize::from(tile.level) == fail_lvl {
        return Err(IntegrityError::Io { path: format_tile_path("", tile.level, tile.index, tile.hashes.len()).unwrap_or_default(), message: "injected batch write failure".into() });
      }
    }
    self.inner.write_tiles(batch)
  }
}

#[test]
fn multi_level_io_failure_leaves_no_stranded_full_tile_and_allows_retry() {
  // 1. Real POSIX filesystem I/O failure on level-1 at seq 255: block tile/1 creation with a regular file.
  let tmp = TempDir::new("rollover-io-fail");
  let posix = Arc::new(PosixTileStore::new(tmp.path()).unwrap());
  let limits = LedgerLimits { max_entries: 16, ..LedgerLimits::default() };
  let mut ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&posix) as Arc<dyn MerkleTileStore>);
  let mut entry_hashes = Vec::new();
  for i in 0..255u64 {
    entry_hashes.push(ledger.append("r", blake3_hash(&i.to_le_bytes())).unwrap().entry_hash);
  }
  let tile1_blocker = tmp.path().join("tile/1");
  fs::write(&tile1_blocker, b"block-dir-creation").unwrap();

  assert!(matches!(ledger.append("r", blake3_hash(b"aborted-255")), Err(IntegrityError::Io { .. })));
  assert_eq!(ledger.total_count(), 255);
  assert!(!posix.tile_path(0, 0, TILE_WIDTH).unwrap().exists(), "level-0 full tile must not be stranded after level-1 failure");
  for dir in [posix.tile_path(0, 0, TILE_WIDTH).unwrap().parent().unwrap().to_path_buf(), posix.tile_path(0, 0, 255).unwrap().parent().unwrap().to_path_buf()] {
    if let Ok(rd) = fs::read_dir(&dir) {
      for entry in rd.flatten() {
        assert!(!entry.file_name().to_string_lossy().starts_with(".tmp."), "no staged temp files may remain after error");
      }
    }
  }

  // Clear the filesystem fault and retry seq 255 with a DIFFERENT payload hash.
  fs::remove_file(&tile1_blocker).unwrap();
  let eh_255 = ledger.append("r", blake3_hash(b"retried-255")).unwrap().entry_hash;
  entry_hashes.push(eh_255);
  assert_eq!(ledger.total_count(), 256);
  assert!(posix.tile_path(0, 0, TILE_WIDTH).unwrap().exists());
  assert!(posix.tile_path(1, 0, 1).unwrap().exists());
  verify_inclusion(&ledger.merkle_inclusion_proof(0).unwrap(), &entry_hashes[0], &ledger.merkle_root()).unwrap();
  verify_inclusion(&ledger.merkle_inclusion_proof(255).unwrap(), &eh_255, &ledger.merkle_root()).unwrap();

  // 2. Injected level-1 read failure after cold reload at seq 511.
  for i in 256..511u64 {
    entry_hashes.push(ledger.append("r", blake3_hash(&i.to_le_bytes())).unwrap().entry_hash);
  }
  let wire_511 = ledger.to_postcard().unwrap();
  let faulty_posix = Arc::new(FaultInjectingTileStore::new(Arc::clone(&posix) as Arc<dyn MerkleTileStore>));
  let mut reloaded = IntegrityLedger::from_postcard_verified_with_tile_store(&wire_511, limits, Arc::clone(&faulty_posix) as Arc<dyn MerkleTileStore>).unwrap();
  faulty_posix.fail_read_level.store(1, Ordering::Relaxed);
  assert!(matches!(reloaded.append("r", blake3_hash(b"aborted-511")), Err(IntegrityError::Io { .. })));
  assert_eq!(reloaded.total_count(), 511);
  assert!(!posix.tile_path(0, 1, TILE_WIDTH).unwrap().exists(), "level-0 full tile 1 must not be written when level-1 read fails");
  faulty_posix.fail_read_level.store(usize::MAX, Ordering::Relaxed);
  let eh_511 = reloaded.append("r", blake3_hash(b"retried-511")).unwrap().entry_hash;
  assert_eq!(reloaded.total_count(), 512);
  verify_inclusion(&reloaded.merkle_inclusion_proof(511).unwrap(), &eh_511, &reloaded.merkle_root()).unwrap();

  // 3. Injected level-2 write failure at seq 65,535 (256 * 256 - 1 rollover).
  let mem = Arc::new(MemoryTileStore::new());
  let faulty_mem = Arc::new(FaultInjectingTileStore::new(Arc::clone(&mem) as Arc<dyn MerkleTileStore>));
  let mut big = IntegrityLedger::with_tile_store(limits, Arc::clone(&faulty_mem) as Arc<dyn MerkleTileStore>);
  let mut first_eh = Blake3Hash::ZERO;
  for i in 0..65_535u64 {
    let eh = big.append("b", blake3_hash(&i.to_le_bytes())).unwrap().entry_hash;
    if i == 0 {
      first_eh = eh;
    }
  }
  faulty_mem.fail_write_level.store(2, Ordering::Relaxed);
  assert!(matches!(big.append("b", blake3_hash(b"aborted-65535")), Err(IntegrityError::Io { .. })));
  assert_eq!(big.total_count(), 65_535);
  assert!(mem.read_tile(0, 255, TILE_WIDTH).unwrap().is_none(), "level-0 full tile 255 must not be committed on level-2 failure");
  assert!(mem.read_tile(1, 0, TILE_WIDTH).unwrap().is_none(), "level-1 full tile 0 must not be committed on level-2 failure");

  faulty_mem.fail_write_level.store(usize::MAX, Ordering::Relaxed);
  let eh_65535 = big.append("b", blake3_hash(b"retried-65535")).unwrap().entry_hash;
  assert_eq!(big.total_count(), 65_536);
  verify_inclusion(&big.merkle_inclusion_proof(0).unwrap(), &first_eh, &big.merkle_root()).unwrap();
  verify_inclusion(&big.merkle_inclusion_proof(65_535).unwrap(), &eh_65535, &big.merkle_root()).unwrap();
}

struct PoisonableTileStore {
  inner: MemoryTileStore,
  poison: AtomicBool,
}

impl PoisonableTileStore {
  fn new(inner: MemoryTileStore) -> Self {
    Self { inner, poison: AtomicBool::new(false) }
  }
}

impl MerkleTileStore for PoisonableTileStore {
  fn read_tile(&self, level: u8, index: u64, width: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError> {
    if self.poison.load(Ordering::Relaxed) {
      return Ok(Some(vec![blake3_hash(b"poisoned-tile-hash"); width]));
    }
    self.inner.read_tile(level, index, width)
  }

  fn write_tile(&self, level: u8, index: u64, hashes: &[Blake3Hash]) -> Result<(), IntegrityError> {
    self.inner.write_tile(level, index, hashes)
  }
}

#[test]
fn attach_tile_store_verifies_root_and_prefers_verified_in_memory_state() {
  let limits = LedgerLimits { max_entries: 16, ..LedgerLimits::default() };
  let valid_store = Arc::new(MemoryTileStore::new());
  let mut ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&valid_store) as Arc<dyn MerkleTileStore>);
  let mut roots = vec![ledger.merkle_root()];
  let mut entry_hashes = Vec::new();
  for i in 0..300u64 {
    let eh = ledger.append("v", blake3_hash(&i.to_le_bytes())).unwrap().entry_hash;
    entry_hashes.push(eh);
    roots.push(ledger.merkle_root());
  }
  let wire = ledger.to_postcard().unwrap();

  // Empty store rejected with SequenceMismatch; self.tiles remains None.
  let mut reloaded = IntegrityLedger::from_postcard_verified_with_limits(&wire, limits).unwrap();
  let empty_store = Arc::new(MemoryTileStore::new());
  assert!(matches!(reloaded.attach_tile_store(empty_store as Arc<dyn MerkleTileStore>), Err(IntegrityError::SequenceMismatch { .. })));
  assert!(matches!(reloaded.merkle_inclusion_proof(0), Err(IntegrityError::SequenceMismatch { .. })));

  // Stale store (only 200 entries) rejected with SequenceMismatch.
  let stale_store = Arc::new(MemoryTileStore::new());
  let mut stale_ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&stale_store) as Arc<dyn MerkleTileStore>);
  for i in 0..200u64 {
    stale_ledger.append("v", blake3_hash(&i.to_le_bytes())).unwrap();
  }
  assert!(matches!(reloaded.attach_tile_store(stale_store as Arc<dyn MerkleTileStore>), Err(IntegrityError::SequenceMismatch { .. })));

  // Tampered store (300 entries with different content) rejected with DigestMismatch.
  let tampered_store = Arc::new(MemoryTileStore::new());
  let mut tampered_ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&tampered_store) as Arc<dyn MerkleTileStore>);
  for i in 0..300u64 {
    tampered_ledger.append("tampered", blake3_hash(&i.to_le_bytes())).unwrap();
  }
  assert!(matches!(reloaded.attach_tile_store(Arc::clone(&tampered_store) as Arc<dyn MerkleTileStore>), Err(IntegrityError::DigestMismatch { .. })));
  assert!(matches!(IntegrityLedger::from_postcard_verified_with_tile_store(&wire, limits, tampered_store as Arc<dyn MerkleTileStore>), Err(IntegrityError::DigestMismatch { .. })));

  // Valid store attaches cleanly; even if external store is subsequently poisoned, verified
  // in-memory frontier, evicted_frontier peaks, and retained entries are never overridden.
  let poisonable = Arc::new(PoisonableTileStore::new((*valid_store).clone()));
  reloaded.attach_tile_store(Arc::clone(&poisonable) as Arc<dyn MerkleTileStore>).unwrap();
  poisonable.poison.store(true, Ordering::Relaxed);

  let evicted = reloaded.evicted_count();
  for k in evicted..=reloaded.total_count() {
    assert_eq!(reloaded.merkle_root_at(k), Some(roots[k as usize]), "retained prefix root at {k} must not be poisoned by external tiles");
  }
  // Peak-aligned evicted prefix (256 < evicted_count=284) resolves from evicted_frontier.
  assert_eq!(reloaded.merkle_root_at(256), Some(roots[256]));
  for seq in evicted..reloaded.total_count() {
    let proof = reloaded.merkle_inclusion_proof(seq).unwrap();
    verify_inclusion(&proof, &entry_hashes[seq as usize], &reloaded.merkle_root()).unwrap();
  }
}

#[test]
fn default_ledger_bounds_memory_and_matches_postcard_roundtrip() {
  let limits = LedgerLimits { max_entries: 64, ..LedgerLimits::default() };
  let mut ledger = IntegrityLedger::with_limits(limits);
  let mut retained_hashes = Vec::new();
  for i in 0..2_000u64 {
    let eh = ledger.append("m", blake3_hash(&i.to_le_bytes())).unwrap().entry_hash;
    if i >= 2_000 - 64 {
      retained_hashes.push((i, eh));
    }
  }
  assert_eq!(ledger.len(), 64);
  assert_eq!(ledger.evicted_count(), 1_936);
  assert_eq!(ledger.total_count(), 2_000);

  // Zero tile hashes retained: evicted leaves cannot be proven on default ledger.
  assert!(matches!(ledger.merkle_inclusion_proof(0), Err(IntegrityError::SequenceMismatch { .. })));
  assert!(matches!(ledger.merkle_inclusion_proof(1_935), Err(IntegrityError::SequenceMismatch { .. })));

  // Retained entries and post-postcard round-trip have identical proof capabilities.
  let rt = IntegrityLedger::from_postcard_verified_with_limits(&ledger.to_postcard().unwrap(), limits).unwrap();
  assert_eq!(rt.merkle_root(), ledger.merkle_root());
  assert!(matches!(rt.merkle_inclusion_proof(0), Err(IntegrityError::SequenceMismatch { .. })));
  for (seq, eh) in retained_hashes {
    let p_live = ledger.merkle_inclusion_proof(seq).unwrap();
    let p_rt = rt.merkle_inclusion_proof(seq).unwrap();
    assert_eq!(p_live, p_rt);
    verify_inclusion(&p_live, &eh, &ledger.merkle_root()).unwrap();
  }
}

#[test]
fn memory_tile_store_sparse_index_and_immutability() {
  let store = MemoryTileStore::new();
  let sparse_idx = u64::MAX / 256;
  let hashes: Vec<Blake3Hash> = (0..TILE_WIDTH as u64).map(|i| blake3_hash(&i.to_le_bytes())).collect();

  // Sparse index writes allocate only a single HashMap entry instead of resizing dense vectors.
  store.write_tile(0, sparse_idx, &hashes[..8]).unwrap();
  store.write_tile(MAX_TILE_LEVEL, u64::MAX / 1000, &hashes[..2]).unwrap();
  assert_eq!(store.read_tile(0, sparse_idx, 4).unwrap().unwrap(), hashes[..4]);
  assert_eq!(store.read_tile(0, sparse_idx, 8).unwrap().unwrap(), hashes[..8]);
  assert_eq!(store.read_tile(0, sparse_idx, 9).unwrap(), None);

  // Identical narrower partial is an idempotent no-op and does not shrink stored width.
  store.write_tile(0, sparse_idx, &hashes[..4]).unwrap();
  assert_eq!(store.read_tile(0, sparse_idx, 8).unwrap().unwrap(), hashes[..8]);

  // Diverging partial write fails with IntegrityError::Io.
  let mut bad = hashes[..4].to_vec();
  bad[1] = blake3_hash(b"bad-sparse");
  assert!(matches!(store.write_tile(0, sparse_idx, &bad), Err(IntegrityError::Io { .. })));

  // Complete full tile and verify full-tile immutability against both full and partial diverging writes.
  store.write_tile(0, sparse_idx, &hashes).unwrap();
  store.write_tile(0, sparse_idx, &hashes[..5]).unwrap();
  assert_eq!(store.read_tile(0, sparse_idx, TILE_WIDTH).unwrap().unwrap(), hashes);
  assert!(matches!(store.write_tile(0, sparse_idx, &bad), Err(IntegrityError::Io { .. })));

  // Atomic batch write_tiles: if one tile fails validation, no tile in the batch is committed.
  let batch = [TileWrite { level: 1, index: 42, hashes: &hashes[..3] }, TileWrite { level: 0, index: sparse_idx, hashes: &bad }];
  assert!(matches!(store.write_tiles(&batch), Err(IntegrityError::Io { .. })));
  assert_eq!(store.read_tile(1, 42, 3).unwrap(), None, "failed batch must not commit earlier tiles");
}

#[test]
fn format_tile_path_and_posix_store_reject_traversal_and_invalid_segments() {
  for bad in ["..\\escape", "C:\\escape", "a//b", "./a", "a/.", "a\0b", "/", "../escape", "/abs"] {
    assert!(matches!(format_tile_path(bad, 0, 0, 1), Err(IntegrityError::Serialization(_))), "expected format_tile_path to reject {bad:?}");
  }

  assert_eq!(format_tile_path("", 0, 0, TILE_WIDTH).unwrap(), "tile/0/000");
  assert_eq!(format_tile_path("log", 0, 0, TILE_WIDTH).unwrap(), "log/tile/0/000");
  assert_eq!(format_tile_path("v1/log/", 0, 0, 5).unwrap(), "v1/log/tile/0/000.p/5");

  let tmp = TempDir::new("prefix-validation");
  for bad in ["..\\escape", "C:\\escape", "a//b", "./a", "a/.", "a\0b", "/", "../escape", "/abs"] {
    assert!(matches!(PosixTileStore::with_prefix(tmp.path(), bad), Err(IntegrityError::Serialization(_))), "expected PosixTileStore::with_prefix to reject {bad:?}");
  }

  for (prefix, expected_rel) in [("", "tile/0/000"), ("log", "log/tile/0/000"), ("v1/log/", "v1/log/tile/0/000")] {
    let store = PosixTileStore::with_prefix(tmp.path(), prefix).unwrap();
    let path = store.tile_path(0, 0, TILE_WIDTH).unwrap();
    assert_eq!(path, tmp.path().join(expected_rel));
    assert!(path.starts_with(tmp.path()));
  }
}

#[test]
fn posix_tile_store_concurrent_promotion_reads_never_miss() {
  let tmp = TempDir::new("concurrent-promotion");
  let store = Arc::new(PosixTileStore::new(tmp.path()).unwrap());
  let hashes: Arc<Vec<Blake3Hash>> = Arc::new((0..TILE_WIDTH as u64).map(|i| blake3_hash(&i.to_le_bytes())).collect());

  for tile_idx in 0..4u64 {
    store.write_tile(0, tile_idx, &hashes[..1]).unwrap();
    let committed_width = Arc::new(AtomicUsize::new(1));
    let writers_done = Arc::new(AtomicBool::new(false));
    let start = Arc::new(std::sync::Barrier::new(6));

    let mut writers = Vec::new();
    for step in [1usize, 2usize] {
      let store = Arc::clone(&store);
      let hashes = Arc::clone(&hashes);
      let committed_width = Arc::clone(&committed_width);
      let start = Arc::clone(&start);
      writers.push(std::thread::spawn(move || {
        start.wait();
        let mut w = 2usize;
        while w <= TILE_WIDTH {
          store.write_tile(0, tile_idx, &hashes[..w]).unwrap();
          committed_width.fetch_max(w, Ordering::Release);
          if w == TILE_WIDTH {
            break;
          }
          w = (w + step).min(TILE_WIDTH);
        }
      }));
    }

    let mut readers = Vec::new();
    for reader_id in 0..4usize {
      let store = Arc::clone(&store);
      let hashes = Arc::clone(&hashes);
      let committed_width = Arc::clone(&committed_width);
      let writers_done = Arc::clone(&writers_done);
      let start = Arc::clone(&start);
      readers.push(std::thread::spawn(move || {
        start.wait();
        let mut iter = 0usize;
        loop {
          let max_w = committed_width.load(Ordering::Acquire);
          let w = match (iter + reader_id) % 3 {
            0 => 1,
            1 => max_w,
            _ => (max_w / 2).max(1),
          };
          let got = store.read_tile(0, tile_idx, w).unwrap().unwrap_or_else(|| panic!("committed tile {tile_idx} width {w} (max {max_w}) returned None during concurrent promotion"));
          assert_eq!(got, hashes[..w]);
          iter += 1;
          if writers_done.load(Ordering::Acquire) && iter >= 16 {
            break;
          }
        }
      }));
    }

    for writer in writers {
      writer.join().unwrap();
    }
    writers_done.store(true, Ordering::Release);
    for reader in readers {
      reader.join().unwrap();
    }

    assert_eq!(store.read_tile(0, tile_idx, TILE_WIDTH).unwrap().unwrap(), *hashes);
  }
}

#[cfg(unix)]
#[test]
fn posix_tile_store_prune_failure_does_not_wedge_ledger_appends() {
  use std::os::unix::fs::PermissionsExt;

  let tmp = TempDir::new("prune-nonfatal");
  let store = Arc::new(PosixTileStore::new(tmp.path()).unwrap());
  let limits = LedgerLimits { max_entries: 16, ..LedgerLimits::default() };
  let mut ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&store) as Arc<dyn MerkleTileStore>);
  let mut entry_hashes = Vec::new();
  for i in 0..255u64 {
    entry_hashes.push(ledger.append("p", blake3_hash(&i.to_le_bytes())).unwrap().entry_hash);
  }

  // Make tile/0/000.p read-only (0o500) so validation reads succeed and full-tile rename into tile/0/000
  // commits durably, while post-commit remove_dir_all(tile/0/000.p) fails with PermissionDenied.
  let pdir = store.tile_path(0, 0, 255).unwrap().parent().unwrap().to_path_buf();
  fs::set_permissions(&pdir, fs::Permissions::from_mode(0o500)).unwrap();

  let eh_255 = ledger.append("p", blake3_hash(&255u64.to_le_bytes())).unwrap().entry_hash;
  entry_hashes.push(eh_255);
  assert_eq!(ledger.total_count(), 256);
  assert!(store.tile_path(0, 0, TILE_WIDTH).unwrap().exists());

  // Subsequent appends must NOT be wedged by the earlier prune failure.
  for i in 256..265u64 {
    entry_hashes.push(ledger.append("p", blake3_hash(&i.to_le_bytes())).unwrap().entry_hash);
  }
  assert_eq!(ledger.total_count(), 265);
  let root = ledger.merkle_root();
  for seq in [0u64, 255, 256, 264] {
    verify_inclusion(&ledger.merkle_inclusion_proof(seq).unwrap(), &entry_hashes[seq as usize], &root).unwrap();
  }
}

#[test]
fn posix_tile_store_two_instances_sharing_root_write_concurrently() {
  let tmp = TempDir::new("two-instances-concurrent");
  let store_a = Arc::new(PosixTileStore::new(tmp.path()).unwrap());
  let store_b = Arc::new(PosixTileStore::new(tmp.path()).unwrap());
  let hashes: Arc<Vec<Blake3Hash>> = Arc::new((0..TILE_WIDTH as u64).map(|i| blake3_hash(&i.to_le_bytes())).collect());

  let threads_per_store = 4usize;
  let start = Arc::new(std::sync::Barrier::new(threads_per_store * 2));
  let mut handles = Vec::with_capacity(threads_per_store * 2);

  for tid in 0..threads_per_store {
    for (instance_idx, store) in [Arc::clone(&store_a), Arc::clone(&store_b)].into_iter().enumerate() {
      let hashes = Arc::clone(&hashes);
      let start = Arc::clone(&start);
      handles.push(std::thread::spawn(move || {
        start.wait();
        // Write both disjoint tiles and shared growing tiles concurrently across two distinct PosixTileStore instances.
        let unique_tile = (instance_idx * threads_per_store + tid) as u64;
        for w in [1usize, 16, 64, 128, TILE_WIDTH] {
          store.write_tile(0, unique_tile, &hashes[..w]).unwrap();
        }
        let shared_tile = 100 + (tid as u64);
        for w in (1..=TILE_WIDTH).step_by(17) {
          store.write_tile(0, shared_tile, &hashes[..w]).unwrap();
        }
        store.write_tile(0, shared_tile, &hashes).unwrap();
      }));
    }
  }

  for handle in handles {
    handle.join().unwrap();
  }

  for tile_idx in 0..(threads_per_store * 2) as u64 {
    assert_eq!(store_a.read_tile(0, tile_idx, TILE_WIDTH).unwrap().unwrap(), *hashes);
    assert_eq!(store_b.read_tile(0, tile_idx, TILE_WIDTH).unwrap().unwrap(), *hashes);
  }
  for tile_idx in 100..(100 + threads_per_store as u64) {
    assert_eq!(store_a.read_tile(0, tile_idx, TILE_WIDTH).unwrap().unwrap(), *hashes);
    assert_eq!(store_b.read_tile(0, tile_idx, TILE_WIDTH).unwrap().unwrap(), *hashes);
  }
}

#[test]
fn posix_tile_store_multi_handle_concurrent_promotion_reads_never_miss() {
  let tmp = TempDir::new("multi-handle-concurrent-promotion");
  let root = Arc::new(tmp.path().to_path_buf());
  let hashes: Arc<Vec<Blake3Hash>> = Arc::new((0..TILE_WIDTH as u64).map(|i| blake3_hash(&i.to_le_bytes())).collect());

  for tile_idx in 0..16u64 {
    let init_store = PosixTileStore::new(root.as_ref()).unwrap();
    init_store.write_tile(0, tile_idx, &hashes[..1]).unwrap();
    let committed_width = Arc::new(AtomicUsize::new(1));
    let writer_done = Arc::new(AtomicBool::new(false));
    let start = Arc::new(std::sync::Barrier::new(5));

    let writer = {
      let root = Arc::clone(&root);
      let hashes = Arc::clone(&hashes);
      let committed_width = Arc::clone(&committed_width);
      let start = Arc::clone(&start);
      std::thread::spawn(move || {
        // Dedicated PosixTileStore handle so per-instance RwLock does not serialize against readers.
        let store = PosixTileStore::new(root.as_ref()).unwrap();
        start.wait();
        for w in [2usize, 8, 32, 128, 255, TILE_WIDTH] {
          store.write_tile(0, tile_idx, &hashes[..w]).unwrap();
          committed_width.store(w, Ordering::Release);
        }
      })
    };

    let mut readers = Vec::with_capacity(4);
    for reader_id in 0..4usize {
      let root = Arc::clone(&root);
      let hashes = Arc::clone(&hashes);
      let committed_width = Arc::clone(&committed_width);
      let writer_done = Arc::clone(&writer_done);
      let start = Arc::clone(&start);
      readers.push(std::thread::spawn(move || {
        // Dedicated PosixTileStore handle per reader thread to exercise lock-free filesystem races.
        let store = PosixTileStore::new(root.as_ref()).unwrap();
        start.wait();
        let mut iter = 0usize;
        loop {
          let max_w = committed_width.load(Ordering::Acquire);
          let w = match (iter + reader_id) % 3 {
            0 => 1,
            1 => max_w,
            _ => (max_w / 2).max(1),
          };
          let got = store.read_tile(0, tile_idx, w).unwrap().unwrap_or_else(|| panic!("committed tile {tile_idx} width {w} (max {max_w}) returned None during multi-handle promotion"));
          assert_eq!(got, hashes[..w]);
          iter += 1;
          if writer_done.load(Ordering::Acquire) && iter >= 32 {
            break;
          }
        }
      }));
    }

    writer.join().unwrap();
    writer_done.store(true, Ordering::Release);
    for reader in readers {
      reader.join().unwrap();
    }

    let verifier = PosixTileStore::new(root.as_ref()).unwrap();
    assert_eq!(verifier.read_tile(0, tile_idx, TILE_WIDTH).unwrap().unwrap(), *hashes);
    assert_eq!(verifier.read_tile(0, tile_idx, 1).unwrap().unwrap(), hashes[..1]);
    assert_eq!(verifier.read_tile(0, 999_999, 1).unwrap(), None);
  }
}

#[cfg(unix)]
#[test]
fn posix_tile_store_temp_file_already_exists_retries_without_deleting_colliding_file() {
  use std::os::unix::fs::PermissionsExt;

  let probe_tmp = TempDir::new("temp-seq-probe");
  let probe_store = PosixTileStore::new(probe_tmp.path()).unwrap();
  let probe_parent = probe_store.tile_path(0, 0, TILE_WIDTH).unwrap().parent().unwrap().to_path_buf();
  fs::create_dir_all(&probe_parent).unwrap();
  fs::set_permissions(&probe_parent, fs::Permissions::from_mode(0o500)).unwrap();

  let hashes: Vec<Blake3Hash> = (0..TILE_WIDTH as u64).map(|i| blake3_hash(&i.to_le_bytes())).collect();
  let probe_err = probe_store.write_tile(0, 0, &hashes).unwrap_err();
  fs::set_permissions(&probe_parent, fs::Permissions::from_mode(0o700)).unwrap();
  let probe_path = match probe_err {
    IntegrityError::Io { path, .. } => path,
    other => panic!("expected IntegrityError::Io from read-only probe dir, got {other:?}"),
  };
  let pid = std::process::id();
  let prefix = format!(".tmp.{pid}.");
  let seq_str = probe_path.rsplit('/').next().and_then(|name| name.strip_prefix(&prefix)).expect("probe error path must end with .tmp.<pid>.<seq>");
  let base_seq: u64 = seq_str.parse().unwrap();

  let tmp = TempDir::new("temp-already-exists");
  let store = PosixTileStore::new(tmp.path()).unwrap();
  let target_parent = store.tile_path(0, 0, TILE_WIDTH).unwrap().parent().unwrap().to_path_buf();
  fs::create_dir_all(&target_parent).unwrap();

  let sentinel = b"foreign-writer-in-flight-temp";
  let mut colliding = Vec::new();
  for offset in 1..=32u64 {
    let p = target_parent.join(format!(".tmp.{pid}.{}", base_seq.wrapping_add(offset)));
    fs::write(&p, sentinel).unwrap();
    colliding.push(p);
  }

  store.write_tile(0, 0, &hashes).unwrap();
  assert_eq!(store.read_tile(0, 0, TILE_WIDTH).unwrap().unwrap(), hashes);

  for p in &colliding {
    assert_eq!(fs::read(p).unwrap(), sentinel, "colliding temp file {} must not be deleted or overwritten", p.display());
  }
}

#[test]
fn retained_range_proofs_and_historical_roots_use_attached_tile_store_in_ologn() {
  // All 2,048 entries are retained (evicted_count == 0); proofs and historical roots must use
  // the attached tile store in O(log_256 N) tile reads rather than linearly hashing all leaves.
  let total = 2_048u64;
  let store = Arc::new(CountingTileStore::new());
  let limits = LedgerLimits { max_entries: 4_096, ..LedgerLimits::default() };
  let mut ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&store) as Arc<dyn MerkleTileStore>);
  let mut entry_hashes = Vec::with_capacity(total as usize);
  let mut roots = Vec::with_capacity(total as usize + 1);
  roots.push(ledger.merkle_root());
  for i in 0..total {
    entry_hashes.push(ledger.append("ret", blake3_hash(&i.to_le_bytes())).unwrap().entry_hash);
    roots.push(ledger.merkle_root());
  }
  assert_eq!(ledger.evicted_count(), 0);
  let root = ledger.merkle_root();

  // Live ledger hits active partial-tile cache on level 1 (<= 6 reads); cold-reloaded ledger
  // has an empty active cache and must read retained subtrees from the attached tile store in O(log_256 N).
  let wire = ledger.to_postcard().unwrap();
  let reloaded = IntegrityLedger::from_postcard_verified_with_tile_store(&wire, limits, Arc::clone(&store) as Arc<dyn MerkleTileStore>).unwrap();
  assert_eq!(reloaded.evicted_count(), 0);

  for seq in [0u64, 1, 255, 256, 777, 1_500, total - 1] {
    store.reset_reads();
    let proof = reloaded.merkle_inclusion_proof(seq).unwrap();
    let reads = store.reads();
    assert!(reads > 0 && reads <= 6, "expected O(log_256 N) tile reads for retained seq {seq}, got {reads}");
    verify_inclusion(&proof, &entry_hashes[seq as usize], &root).unwrap();
    assert_eq!(ledger.merkle_inclusion_proof(seq).unwrap(), proof);
  }

  for old_size in [300u64, 512, 1_000, 1_777] {
    store.reset_reads();
    let proof = reloaded.merkle_consistency_proof(old_size).unwrap();
    let reads = store.reads();
    assert!(reads > 0 && reads <= 8, "expected O(log_256 N) tile reads for retained consistency {old_size}, got {reads}");
    verify_consistency(&proof, &roots[old_size as usize], &root).unwrap();
    assert_eq!(ledger.merkle_consistency_proof(old_size).unwrap(), proof);

    store.reset_reads();
    assert_eq!(reloaded.merkle_root_at(old_size), Some(roots[old_size as usize]));
    let root_reads = store.reads();
    assert!(root_reads > 0 && root_reads <= 6, "expected O(log_256 N) tile reads for retained root {old_size}, got {root_reads}");
    assert_eq!(ledger.merkle_root_at(old_size), Some(roots[old_size as usize]));
  }
}

#[test]
fn stateless_tile_root_and_proof_functions_match_ledger_and_preserve_io_errors() {
  let tmp = TempDir::new("stateless-tile-reader");
  let posix = Arc::new(PosixTileStore::new(tmp.path()).unwrap());
  let limits = LedgerLimits { max_entries: 16, ..LedgerLimits::default() };
  let mut ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&posix) as Arc<dyn MerkleTileStore>);
  let total = 600u64;
  let mut entry_hashes = Vec::with_capacity(total as usize);
  let mut roots = vec![ledger.merkle_root()];
  for i in 0..total {
    entry_hashes.push(ledger.append("s", blake3_hash(&i.to_le_bytes())).unwrap().entry_hash);
    roots.push(ledger.merkle_root());
  }
  let full_root = ledger.merkle_root();
  drop(ledger);

  // Stateless root, inclusion, and consistency directly over PosixTileStore without loading IntegrityLedger.
  assert_eq!(tile_merkle_root(posix.as_ref(), 0).unwrap(), merkle_empty_root());
  for size in [1u64, 2, 17, 255, 256, 257, 511, 512, 600] {
    assert_eq!(tile_merkle_root(posix.as_ref(), size).unwrap(), roots[size as usize]);
  }
  for seq in [0u64, 1, 127, 255, 256, 333, 511, 512, 599] {
    let proof = tile_inclusion_proof(posix.as_ref(), total, seq).unwrap();
    verify_inclusion(&proof, &entry_hashes[seq as usize], &full_root).unwrap();
  }
  for old_size in [0u64, 1, 17, 255, 256, 257, 400, 512, 600] {
    let proof = tile_consistency_proof(posix.as_ref(), old_size, total).unwrap();
    verify_consistency(&proof, &roots[old_size as usize], &full_root).unwrap();
  }

  // Out-of-range and missing-tile errors return SequenceMismatch.
  assert!(matches!(tile_inclusion_proof(posix.as_ref(), total, total), Err(IntegrityError::SequenceMismatch { .. })));
  assert!(matches!(tile_inclusion_proof(posix.as_ref(), 0, 0), Err(IntegrityError::SequenceMismatch { .. })));
  assert!(matches!(tile_consistency_proof(posix.as_ref(), total + 1, total), Err(IntegrityError::SequenceMismatch { .. })));
  let empty = MemoryTileStore::new();
  assert!(matches!(tile_merkle_root(&empty, 1), Err(IntegrityError::SequenceMismatch { .. })));
  assert!(matches!(tile_inclusion_proof(&empty, 1, 0), Err(IntegrityError::SequenceMismatch { .. })));
  assert!(matches!(tile_consistency_proof(&empty, 1, 2), Err(IntegrityError::SequenceMismatch { .. })));

  // Underlying tile store I/O errors are preserved (NOT converted to SequenceMismatch).
  let faulty = FaultInjectingTileStore::new(Arc::clone(&posix) as Arc<dyn MerkleTileStore>);
  faulty.fail_read_level.store(0, Ordering::Relaxed);
  assert!(matches!(tile_merkle_root(&faulty, total), Err(IntegrityError::Io { .. })));
  assert!(matches!(tile_inclusion_proof(&faulty, total, 0), Err(IntegrityError::Io { .. })));
  assert!(matches!(tile_consistency_proof(&faulty, 300, total), Err(IntegrityError::Io { .. })));
}

#[test]
fn retained_boundary_equivalence_across_untiled_memory_and_external_stores() {
  // Verify bit-for-bit cryptographic equivalence of merkle_root_at, inclusion proofs, and
  // consistency proofs across boundary sizes: 0, 1, 2, 255, 256, 257, and 65,536 (or 1,024 in debug).
  let max_size: u64 = if cfg!(debug_assertions) { 1_024 } else { DEFAULT_LEDGER_MAX_ENTRIES as u64 };
  let boundaries: &[u64] = if cfg!(debug_assertions) { &[0, 1, 2, 255, 256, 257, 1_024] } else { &[0, 1, 2, 255, 256, 257, 65_536] };

  let limits = LedgerLimits::default();
  let ext_store = Arc::new(MemoryTileStore::new());
  let mut untiled = IntegrityLedger::with_limits(limits);
  let mut mem_tiled = IntegrityLedger::with_memory_tile_store(limits);
  let mut ext_tiled = IntegrityLedger::with_tile_store(limits, Arc::clone(&ext_store) as Arc<dyn MerkleTileStore>);

  let mut entry_hashes = Vec::with_capacity(max_size as usize);
  let mut roots = Vec::with_capacity(max_size as usize + 1);
  roots.push(untiled.merkle_root());
  assert_eq!(mem_tiled.merkle_root(), roots[0]);
  assert_eq!(ext_tiled.merkle_root(), roots[0]);

  for i in 0..max_size {
    let payload = blake3_hash(&i.to_le_bytes());
    let e0 = untiled.append("eq", payload).unwrap().entry_hash;
    let e1 = mem_tiled.append("eq", payload).unwrap().entry_hash;
    let e2 = ext_tiled.append("eq", payload).unwrap().entry_hash;
    assert_eq!(e0, e1);
    assert_eq!(e0, e2);
    entry_hashes.push(e0);
    let r = untiled.merkle_root();
    assert_eq!(mem_tiled.merkle_root(), r);
    assert_eq!(ext_tiled.merkle_root(), r);
    roots.push(r);

    let size = i + 1;
    if size <= 257 && boundaries.contains(&size) {
      for &b in boundaries {
        if b <= size {
          assert_eq!(mem_tiled.merkle_root_at(b), Some(roots[b as usize]));
          assert_eq!(ext_tiled.merkle_root_at(b), Some(roots[b as usize]));
          assert_eq!(untiled.merkle_root_at(b), Some(roots[b as usize]));
          let c_u = untiled.merkle_consistency_proof(b).unwrap();
          let c_m = mem_tiled.merkle_consistency_proof(b).unwrap();
          let c_e = ext_tiled.merkle_consistency_proof(b).unwrap();
          assert_eq!(c_m, c_u);
          assert_eq!(c_e, c_u);
          verify_consistency(&c_m, &roots[b as usize], &r).unwrap();
        }
      }
      for seq in [0, size / 2, size - 1] {
        let p_u = untiled.merkle_inclusion_proof(seq).unwrap();
        let p_m = mem_tiled.merkle_inclusion_proof(seq).unwrap();
        let p_e = ext_tiled.merkle_inclusion_proof(seq).unwrap();
        assert_eq!(p_m, p_u);
        assert_eq!(p_e, p_u);
        verify_inclusion(&p_m, &entry_hashes[seq as usize], &r).unwrap();
      }
    }
  }

  let wire = ext_tiled.to_postcard().unwrap();
  let ext_reloaded = IntegrityLedger::from_postcard_verified_with_tile_store(&wire, limits, Arc::clone(&ext_store) as Arc<dyn MerkleTileStore>).unwrap();
  let final_root = roots[max_size as usize];

  for &b in boundaries {
    let expected = Some(roots[b as usize]);
    assert_eq!(mem_tiled.merkle_root_at(b), expected);
    assert_eq!(ext_tiled.merkle_root_at(b), expected);
    assert_eq!(ext_reloaded.merkle_root_at(b), expected);
    let c_u = untiled.merkle_consistency_proof(b).unwrap();
    let c_m = mem_tiled.merkle_consistency_proof(b).unwrap();
    let c_e = ext_tiled.merkle_consistency_proof(b).unwrap();
    let c_r = ext_reloaded.merkle_consistency_proof(b).unwrap();
    assert_eq!(c_m, c_u);
    assert_eq!(c_e, c_u);
    assert_eq!(c_r, c_u);
    verify_consistency(&c_m, &roots[b as usize], &final_root).unwrap();
  }

  for seq in [0u64, 1, 2, 255, 256, 257, max_size / 2, max_size - 1] {
    let p_u = untiled.merkle_inclusion_proof(seq).unwrap();
    let p_m = mem_tiled.merkle_inclusion_proof(seq).unwrap();
    let p_e = ext_tiled.merkle_inclusion_proof(seq).unwrap();
    let p_r = ext_reloaded.merkle_inclusion_proof(seq).unwrap();
    assert_eq!(p_m, p_u);
    assert_eq!(p_e, p_u);
    assert_eq!(p_r, p_u);
    verify_inclusion(&p_m, &entry_hashes[seq as usize], &final_root).unwrap();
  }
}

#[test]
fn retained_ledger_tile_proof_benchmark() {
  let n: u64 = if cfg!(debug_assertions) { 1_024 } else { DEFAULT_LEDGER_MAX_ENTRIES as u64 };
  let iters: u64 = if cfg!(debug_assertions) { 16 } else { 200 };
  let limits = LedgerLimits::default();

  let mut mem_ledger = IntegrityLedger::with_memory_tile_store(limits);
  let ext_store = Arc::new(MemoryTileStore::new());
  let mut ext_ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&ext_store) as Arc<dyn MerkleTileStore>);
  for i in 0..n {
    let payload = blake3_hash(&i.to_le_bytes());
    mem_ledger.append("ret", payload).unwrap();
    ext_ledger.append("ret", payload).unwrap();
  }
  assert_eq!(mem_ledger.evicted_count(), 0);
  assert_eq!(ext_ledger.evicted_count(), 0);

  let wire = ext_ledger.to_postcard().unwrap();
  let ext_reloaded = IntegrityLedger::from_postcard_verified_with_tile_store(&wire, limits, Arc::clone(&ext_store) as Arc<dyn MerkleTileStore>).unwrap();

  for (label, ledger) in [("memory", &mem_ledger), ("external-reloaded", &ext_reloaded)] {
    let t0 = Instant::now();
    for i in 0..iters {
      let sz = (i * 3_137 + 257) % n + 1;
      black_box(ledger.merkle_root_at(sz).unwrap());
    }
    let root_us = t0.elapsed().as_nanos() as f64 / iters as f64 / 1000.0;

    let t1 = Instant::now();
    for i in 0..iters {
      let seq = (i * 3_137 + 123) % n;
      black_box(ledger.merkle_inclusion_proof(seq).unwrap());
    }
    let inc_us = t1.elapsed().as_nanos() as f64 / iters as f64 / 1000.0;

    let t2 = Instant::now();
    for i in 0..iters {
      let old_size = (i * 3_137 + 257) % n + 1;
      black_box(ledger.merkle_consistency_proof(old_size).unwrap());
    }
    let con_us = t2.elapsed().as_nanos() as f64 / iters as f64 / 1000.0;

    println!("RETAINED ({label}) N={n}: root_at={root_us:.2} us/op, inclusion={inc_us:.2} us/op, consistency={con_us:.2} us/op");
    if !cfg!(debug_assertions) {
      assert!(root_us < 500.0, "{label} root_at too slow: {root_us:.2} us/op");
      assert!(inc_us < 500.0, "{label} inclusion too slow: {inc_us:.2} us/op");
      assert!(con_us < 500.0, "{label} consistency too slow: {con_us:.2} us/op");
    }
  }
}

#[test]
fn posix_tile_store_multi_instance_concurrent_promotion_reads_never_miss() {
  let tmp = TempDir::new("multi-instance-promotion");
  let writer_store = Arc::new(PosixTileStore::new(tmp.path()).unwrap());
  let reader_store = Arc::new(PosixTileStore::new(tmp.path()).unwrap());
  let hashes: Arc<Vec<Blake3Hash>> = Arc::new((0..TILE_WIDTH as u64).map(|i| blake3_hash(&i.to_le_bytes())).collect());

  for tile_idx in 0..8u64 {
    writer_store.write_tile(0, tile_idx, &hashes[..1]).unwrap();
    let committed_width = Arc::new(AtomicUsize::new(1));
    let writer_done = Arc::new(AtomicBool::new(false));
    let start = Arc::new(std::sync::Barrier::new(3));

    let ws = Arc::clone(&writer_store);
    let wh = Arc::clone(&hashes);
    let wc = Arc::clone(&committed_width);
    let wd = Arc::clone(&writer_done);
    let wb = Arc::clone(&start);
    let writer = std::thread::spawn(move || {
      wb.wait();
      for w in [2usize, 8, 32, 128, TILE_WIDTH] {
        ws.write_tile(0, tile_idx, &wh[..w]).unwrap();
        wc.store(w, Ordering::Release);
      }
      wd.store(true, Ordering::Release);
    });

    let mut readers = Vec::new();
    for rid in 0..2usize {
      let rs = Arc::clone(&reader_store);
      let rh = Arc::clone(&hashes);
      let rc = Arc::clone(&committed_width);
      let rd = Arc::clone(&writer_done);
      let rb = Arc::clone(&start);
      readers.push(std::thread::spawn(move || {
        rb.wait();
        let mut iter = 0usize;
        loop {
          let w = if (iter + rid).is_multiple_of(2) { 1 } else { rc.load(Ordering::Acquire) };
          let got = rs.read_tile(0, tile_idx, w).unwrap().unwrap_or_else(|| panic!("multi-instance read_tile(0, {tile_idx}, {w}) returned None during promotion"));
          assert_eq!(got, rh[..w]);
          iter += 1;
          if rd.load(Ordering::Acquire) && iter >= 32 {
            break;
          }
        }
      }));
    }

    writer.join().unwrap();
    for r in readers {
      r.join().unwrap();
    }
  }
}
