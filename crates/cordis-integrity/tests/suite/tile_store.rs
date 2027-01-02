use std::fs;
use std::hint::black_box;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Instant;

use cordis_integrity::{
  Blake3Hash, DEFAULT_LEDGER_MAX_ENTRIES, DEFAULT_LEDGER_MAX_KIND_BYTES, DataTileAppend, FULL_TILE_BYTES, IntegrityError, IntegrityLedger, LedgerEntry, LedgerLimits, MAX_DATA_TILE_BYTES,
  MAX_TILE_LEVEL, MemoryTileStore, MerkleTileStore, PosixTileStore, TILE_HASH_LEN, TILE_HEIGHT, TILE_WIDTH, TileAppend, TileWrite, blake3_hash, decode_data_tile, encode_data_tile,
  format_data_tile_path, format_tile_index, format_tile_path, merkle_empty_root, merkle_leaf_hash, merkle_node_hash, tile_consistency_proof, tile_inclusion_proof, tile_merkle_root,
  verify_consistency, verify_inclusion,
};

use crate::common::sample_ledger_entries;
use crate::common_temp_dir::TempDir;

fn tile_hashes() -> Vec<Blake3Hash> {
  (0..TILE_WIDTH as u64).map(|i| blake3_hash(&i.to_le_bytes())).collect()
}

fn append_n(ledger: &mut IntegrityLedger, range: std::ops::Range<u64>, kind: &str, hashes: &mut Vec<Blake3Hash>, roots: &mut Vec<Blake3Hash>) {
  for i in range {
    hashes.push(ledger.append(kind, blake3_hash(&i.to_le_bytes())).unwrap().entry_hash);
    roots.push(ledger.merkle_root());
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
    let fail = self.fail_write_level.load(Ordering::Relaxed);
    for t in batch {
      if usize::from(t.level) == fail {
        return Err(IntegrityError::Io { path: format_tile_path("", t.level, t.index, t.hashes.len()).unwrap_or_default(), message: "injected batch write failure".into() });
      }
    }
    self.inner.write_tiles(batch)
  }
}

struct PoisonableTileStore {
  inner: MemoryTileStore,
  poison: AtomicBool,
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
fn c2sp_tlog_tiles_constants_and_path_chunking() {
  assert_eq!((TILE_HEIGHT, TILE_WIDTH, TILE_HASH_LEN, FULL_TILE_BYTES, MAX_TILE_LEVEL), (8, 256, 32, 8_192, 7));
  for (n, expected) in [
    (0u64, "000"),
    (1, "001"),
    (42, "042"),
    (999, "999"),
    (1_000, "x001/000"),
    (1_234, "x001/234"),
    (1_000_000, "x001/x000/000"),
    (1_234_567, "x001/x234/567"),
    (123_456_789, "x123/x456/789"),
    (u64::MAX, "x018/x446/x744/x073/x709/x551/615"),
  ] {
    assert_eq!(format_tile_index(n), expected);
  }
  for (pfx, lvl, idx, w, expected) in [
    ("", 0, 0, 256, "tile/0/000"),
    ("", 0, 1_234, 5, "tile/0/x001/234.p/5"),
    ("logs/prod", 1, 1_234_567, 256, "logs/prod/tile/1/x001/x234/567"),
    ("logs/prod///", 2, 42, 255, "logs/prod/tile/2/042.p/255"),
  ] {
    assert_eq!(format_tile_path(pfx, lvl, idx, w).unwrap(), expected);
  }
  assert!(matches!(format_tile_path("", 0, 0, 0), Err(IntegrityError::InvalidLength { actual: 0, .. })));
  assert!(matches!(format_tile_path("", 0, 0, 257), Err(IntegrityError::InvalidLength { actual: 257, .. })));
  assert!(matches!(format_tile_path("", 8, 0, 1), Err(IntegrityError::LimitExceeded { actual: 8, .. })));
  assert!(matches!(format_tile_path("../escape", 0, 0, 1), Err(IntegrityError::Serialization(_))));
  assert!(matches!(format_tile_path("/abs", 0, 0, 1), Err(IntegrityError::Serialization(_))));
}

#[test]
fn evicted_inclusion_and_consistency_proofs_across_multiple_tile_levels() {
  let total = 600u64;
  let mut ledger = IntegrityLedger::with_memory_tile_store(LedgerLimits { max_entries: 32, ..LedgerLimits::default() });
  let (mut entry_hashes, mut roots) = (Vec::with_capacity(total as usize), vec![ledger.merkle_root()]);
  for i in 0..total {
    entry_hashes.push(ledger.append(format!("ev-{i}"), blake3_hash(&i.to_le_bytes())).unwrap().entry_hash);
    roots.push(ledger.merkle_root());
  }
  assert_eq!(ledger.evicted_count(), total - 32);
  let current_root = ledger.merkle_root();

  for seq in [0u64, 1, 7, 127, 128, 255, 256, 257, 300, 511, 512, 567, 568, 599] {
    let proof = ledger.merkle_inclusion_proof(seq).unwrap();
    assert_eq!((proof.leaf_index, proof.tree_size), (seq, total));
    verify_inclusion(&proof, &entry_hashes[seq as usize], &current_root).unwrap();
  }
  for old_size in [0u64, 1, 2, 3, 5, 17, 127, 128, 255, 256, 257, 333, 500, 511, 512, 567, 568, 599, 600] {
    let proof = ledger.merkle_consistency_proof(old_size).unwrap();
    assert_eq!((proof.old_size, proof.new_size), (old_size, total));
    verify_consistency(&proof, &roots[old_size as usize], &current_root).unwrap();
    assert_eq!(ledger.merkle_root_at(old_size), Some(roots[old_size as usize]));
  }

  let (mut clone_a, mut clone_b) = (ledger.clone(), ledger.clone());
  let ea = clone_a.append("branch-a", blake3_hash(b"branch-a")).unwrap().entry_hash;
  let eb = clone_b.append("branch-b", blake3_hash(b"branch-b")).unwrap().entry_hash;
  assert_ne!(clone_a.merkle_root(), clone_b.merkle_root());
  verify_inclusion(&clone_a.merkle_inclusion_proof(total).unwrap(), &ea, &clone_a.merkle_root()).unwrap();
  verify_inclusion(&clone_b.merkle_inclusion_proof(total).unwrap(), &eb, &clone_b.merkle_root()).unwrap();
}

#[test]
fn evicted_proofs_past_default_ledger_max_entries_with_olog256_tile_reads() {
  let total = (DEFAULT_LEDGER_MAX_ENTRIES as u64) + 512;
  let store = Arc::new(CountingTileStore::new());
  let mut ledger = IntegrityLedger::with_tile_store(LedgerLimits { max_entries: 64, ..LedgerLimits::default() }, Arc::clone(&store) as Arc<dyn MerkleTileStore>);
  let sample_seqs = [0u64, 1, 255, 256, 500, 32_768, 65_535, 65_536, total - 1];
  let sample_old_sizes = [1u64, 500, 12_345, 65_535, 65_536, 65_700];
  let (mut sample_entries, mut sample_roots) = (Vec::new(), Vec::new());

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
    assert!(store.reads() <= 6);
    verify_inclusion(&proof, &eh, &root).unwrap();
  }
  for (old_size, old_root) in sample_roots {
    verify_consistency(&ledger.merkle_consistency_proof(old_size).unwrap(), &old_root, &root).unwrap();
  }
}

#[test]
fn posix_tile_store_persistence_immutability_pruning_and_crash_safety() {
  let tmp = TempDir::new("posix");
  let store = Arc::new(PosixTileStore::with_prefix(tmp.path(), "audit/v1").unwrap());
  let limits = LedgerLimits { max_entries: 16, ..LedgerLimits::default() };
  let mut ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&store) as Arc<dyn MerkleTileStore>);
  let (mut entry_hashes, mut roots) = (Vec::new(), vec![ledger.merkle_root()]);

  append_n(&mut ledger, 0..3, "p", &mut entry_hashes, &mut roots);
  let wal0 = store.tile_wal_path(0, 0).unwrap();
  assert!(wal0.exists() && !store.tile_path(0, 0, 1).unwrap().exists() && !store.tile_path(0, 0, 2).unwrap().exists());
  assert_eq!(store.read_tile(0, 0, 3).unwrap().unwrap().len(), 3);

  fs::write(wal0.parent().unwrap().join(".tmp.999999.0"), b"truncated-partial-bytes").unwrap();
  assert_eq!(store.read_tile(0, 0, 3).unwrap().unwrap().len(), 3);

  append_n(&mut ledger, 3..300, "p", &mut entry_hashes, &mut roots);
  let full_l0_0 = store.tile_path(0, 0, 256).unwrap();
  assert_eq!(fs::metadata(&full_l0_0).unwrap().len(), FULL_TILE_BYTES as u64);
  assert!(!wal0.exists() && !wal0.parent().unwrap().exists() && store.tile_wal_path(0, 1).unwrap().exists() && store.tile_wal_path(1, 0).unwrap().exists());

  let full_hashes = store.read_tile(0, 0, 256).unwrap().unwrap();
  store.write_tile(0, 0, &full_hashes).unwrap();
  let mut tampered = full_hashes;
  tampered[0] = blake3_hash(b"tampered-full-tile");
  assert!(matches!(store.write_tile(0, 0, &tampered), Err(IntegrityError::Io { .. })));
  assert_eq!(store.read_tile(0, 0, 10).unwrap().unwrap().len(), 10);

  let (wire, saved_root) = (ledger.to_postcard().unwrap(), ledger.merkle_root());
  drop((ledger, store));

  let reopened = Arc::new(PosixTileStore::with_prefix(tmp.path(), "audit/v1").unwrap());
  let mut reloaded = IntegrityLedger::from_postcard_verified_with_tile_store(&wire, limits, Arc::clone(&reopened) as Arc<dyn MerkleTileStore>).unwrap();
  assert_eq!((reloaded.merkle_root(), reloaded.evicted_count()), (saved_root, 300 - 16));
  for seq in [0u64, 1, 127, 255, 256, 299] {
    verify_inclusion(&reloaded.merkle_inclusion_proof(seq).unwrap(), &entry_hashes[seq as usize], &saved_root).unwrap();
  }
  for old_size in [1u64, 3, 128, 255, 256, 257, 299] {
    verify_consistency(&reloaded.merkle_consistency_proof(old_size).unwrap(), &roots[old_size as usize], &saved_root).unwrap();
  }

  append_n(&mut reloaded, 300..520, "p", &mut entry_hashes, &mut roots);
  let final_root = reloaded.merkle_root();
  assert!(reopened.tile_path(0, 1, 256).unwrap().exists() && reopened.tile_wal_path(1, 0).unwrap().exists());
  for seq in [0u64, 300] {
    verify_inclusion(&reloaded.merkle_inclusion_proof(seq).unwrap(), &entry_hashes[seq as usize], &final_root).unwrap();
  }
  verify_consistency(&reloaded.merkle_consistency_proof(257).unwrap(), &roots[257], &final_root).unwrap();

  let mut attached = IntegrityLedger::from_postcard_verified_with_limits(&reloaded.to_postcard().unwrap(), limits).unwrap();
  assert!(matches!(attached.merkle_inclusion_proof(0), Err(IntegrityError::SequenceMismatch { .. })));
  attached.attach_tile_store(reopened as Arc<dyn MerkleTileStore>).unwrap();
  verify_inclusion(&attached.merkle_inclusion_proof(0).unwrap(), &entry_hashes[0], &final_root).unwrap();
}

#[test]
#[ignore = "performance benchmark; run with cargo test --release -p cordis-integrity --test tile_store -- --ignored"]
fn merkle_tile_store_ologn_scaling_benchmark() {
  let sizes: &[u64] = if cfg!(debug_assertions) { &[1_024, 4_096] } else { &[65_536, 1_000_000] };
  let iters = if cfg!(debug_assertions) { 16u64 } else { 200u64 };
  let mut inc_us_by_size = Vec::with_capacity(sizes.len());

  for &n in sizes {
    let mut ledger = IntegrityLedger::with_memory_tile_store(LedgerLimits { max_entries: 256, ..LedgerLimits::default() });
    let (mut first_hash, mut mid_root) = (Blake3Hash::ZERO, Blake3Hash::ZERO);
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
    verify_inclusion(&ledger.merkle_inclusion_proof(0).unwrap(), &first_hash, &root).unwrap();
    verify_consistency(&ledger.merkle_consistency_proof(500).unwrap(), &mid_root, &root).unwrap();

    let t0 = Instant::now();
    for i in 0..iters {
      black_box(ledger.merkle_inclusion_proof((i * 3_137 + 123) % n).unwrap());
    }
    let inc_us = t0.elapsed().as_nanos() as f64 / iters as f64 / 1000.0;
    let t1 = Instant::now();
    for i in 0..iters {
      black_box(ledger.merkle_consistency_proof((i * 3_137 + 123) % n + 1).unwrap());
    }
    let con_us = t1.elapsed().as_nanos() as f64 / iters as f64 / 1000.0;
    println!("TILED O(log N) N={n}: inclusion={inc_us:.2} us/op, consistency={con_us:.2} us/op");
    inc_us_by_size.push(inc_us);
  }
  assert!(inc_us_by_size[0] < 500.0);
  assert!(inc_us_by_size[1] < inc_us_by_size[0] * 4.0 + 50.0);
}

#[test]
fn posix_tile_store_rejects_shadowing_and_recovers_pruned_prefixes() {
  let tmp = TempDir::new("shadow-prefix");
  let store = PosixTileStore::new(tmp.path()).unwrap();
  let hashes = tile_hashes();

  store.write_tile(0, 0, &hashes[..5]).unwrap();
  store.write_tile(0, 0, &hashes[..10]).unwrap();
  assert!(!store.tile_path(0, 0, 5).unwrap().exists() && store.tile_wal_path(0, 0).unwrap().exists());
  assert_eq!((store.read_tile(0, 0, 3).unwrap().unwrap(), store.read_tile(0, 0, 5).unwrap().unwrap()), (hashes[..3].to_vec(), hashes[..5].to_vec()));
  store.write_tile(0, 0, &hashes[..5]).unwrap();
  assert!(!store.tile_path(0, 0, 5).unwrap().exists());

  let mut bad = hashes[..5].to_vec();
  bad[2] = blake3_hash(b"diverging-partial");
  assert!(matches!(store.write_tile(0, 0, &bad), Err(IntegrityError::Io { .. })));
  assert_eq!(store.read_tile(0, 0, 5).unwrap().unwrap(), hashes[..5]);

  store.write_tile(0, 0, &hashes).unwrap();
  assert!(store.tile_path(0, 0, TILE_WIDTH).unwrap().exists() && !store.tile_wal_path(0, 0).unwrap().exists());
  assert!(matches!(store.write_tile(0, 0, &bad), Err(IntegrityError::Io { .. })));
  assert!(!store.tile_path(0, 0, 5).unwrap().exists());
  assert_eq!((store.read_tile(0, 0, TILE_WIDTH).unwrap().unwrap(), store.read_tile(0, 0, 5).unwrap().unwrap()), (hashes.clone(), hashes[..5].to_vec()));
  store.write_tile(0, 0, &hashes[..5]).unwrap();
  assert!(!store.tile_path(0, 0, 5).unwrap().exists());

  let rogue = store.tile_path(0, 0, 5).unwrap();
  fs::create_dir_all(rogue.parent().unwrap()).unwrap();
  fs::write(&rogue, bad.iter().flat_map(|h| *h.as_bytes()).collect::<Vec<u8>>()).unwrap();
  assert_eq!(store.read_tile(0, 0, 5).unwrap().unwrap(), hashes[..5]);
  store.write_tile(0, 0, &hashes[..5]).unwrap();
  assert!(!rogue.exists());

  let crash_tmp = TempDir::new("crash-recovery");
  let crash_store = Arc::new(PosixTileStore::new(crash_tmp.path()).unwrap());
  let limits = LedgerLimits { max_entries: 16, ..LedgerLimits::default() };
  let mut ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&crash_store) as Arc<dyn MerkleTileStore>);
  let entry_hashes: Vec<_> = (0..300u64).map(|i| ledger.append("c", blake3_hash(&i.to_le_bytes())).unwrap().entry_hash).collect();
  let (snap_wire, snap_root) = (ledger.to_postcard().unwrap(), ledger.merkle_root());
  for i in 300..305u64 {
    ledger.append("c", blake3_hash(&i.to_le_bytes())).unwrap();
  }
  assert!(crash_store.tile_wal_path(0, 1).unwrap().exists() && crash_store.read_tile(0, 1, 49).unwrap().unwrap().len() == 49);
  drop(ledger);

  let recovered = IntegrityLedger::from_postcard_verified_with_tile_store(&snap_wire, limits, crash_store as Arc<dyn MerkleTileStore>).unwrap();
  assert_eq!(recovered.merkle_root(), snap_root);
  for seq in [0u64, 256] {
    verify_inclusion(&recovered.merkle_inclusion_proof(seq).unwrap(), &entry_hashes[seq as usize], &snap_root).unwrap();
  }
}

#[test]
fn multi_level_io_failure_leaves_no_stranded_full_tile_and_allows_retry() {
  let tmp = TempDir::new("rollover-io-fail");
  let posix = Arc::new(PosixTileStore::new(tmp.path()).unwrap());
  let limits = LedgerLimits { max_entries: 16, ..LedgerLimits::default() };
  let mut ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&posix) as Arc<dyn MerkleTileStore>);
  let mut entry_hashes: Vec<_> = (0..255u64).map(|i| ledger.append("r", blake3_hash(&i.to_le_bytes())).unwrap().entry_hash).collect();
  let blocker = tmp.path().join("tile/1");
  fs::write(&blocker, b"block-dir-creation").unwrap();

  assert!(matches!(ledger.append("r", blake3_hash(b"aborted-255")), Err(IntegrityError::Io { .. })));
  assert_eq!(ledger.total_count(), 255);
  assert!(!posix.tile_path(0, 0, TILE_WIDTH).unwrap().exists());
  for dir in [posix.tile_path(0, 0, TILE_WIDTH).unwrap().parent().unwrap().to_path_buf(), posix.tile_path(0, 0, 255).unwrap().parent().unwrap().to_path_buf()] {
    if let Ok(rd) = fs::read_dir(&dir) {
      for e in rd.flatten() {
        assert!(!e.file_name().to_string_lossy().starts_with(".tmp."));
      }
    }
  }

  fs::remove_file(&blocker).unwrap();
  let eh_255 = ledger.append("r", blake3_hash(b"retried-255")).unwrap().entry_hash;
  entry_hashes.push(eh_255);
  assert!(ledger.total_count() == 256 && posix.tile_path(0, 0, TILE_WIDTH).unwrap().exists() && posix.tile_wal_path(1, 0).unwrap().exists());
  verify_inclusion(&ledger.merkle_inclusion_proof(0).unwrap(), &entry_hashes[0], &ledger.merkle_root()).unwrap();
  verify_inclusion(&ledger.merkle_inclusion_proof(255).unwrap(), &eh_255, &ledger.merkle_root()).unwrap();

  for i in 256..511u64 {
    entry_hashes.push(ledger.append("r", blake3_hash(&i.to_le_bytes())).unwrap().entry_hash);
  }
  let faulty_posix = Arc::new(FaultInjectingTileStore::new(Arc::clone(&posix) as Arc<dyn MerkleTileStore>));
  let mut reloaded = IntegrityLedger::from_postcard_verified_with_tile_store(&ledger.to_postcard().unwrap(), limits, Arc::clone(&faulty_posix) as Arc<dyn MerkleTileStore>).unwrap();
  faulty_posix.fail_read_level.store(1, Ordering::Relaxed);
  assert!(matches!(reloaded.append("r", blake3_hash(b"aborted-511")), Err(IntegrityError::Io { .. })));
  assert!(reloaded.total_count() == 511 && !posix.tile_path(0, 1, TILE_WIDTH).unwrap().exists());
  faulty_posix.fail_read_level.store(usize::MAX, Ordering::Relaxed);
  let eh_511 = reloaded.append("r", blake3_hash(b"retried-511")).unwrap().entry_hash;
  assert_eq!(reloaded.total_count(), 512);
  verify_inclusion(&reloaded.merkle_inclusion_proof(511).unwrap(), &eh_511, &reloaded.merkle_root()).unwrap();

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
  assert!(big.total_count() == 65_535 && mem.read_tile(0, 255, TILE_WIDTH).unwrap().is_none() && mem.read_tile(1, 0, TILE_WIDTH).unwrap().is_none());
  faulty_mem.fail_write_level.store(usize::MAX, Ordering::Relaxed);
  let eh_65535 = big.append("b", blake3_hash(b"retried-65535")).unwrap().entry_hash;
  assert_eq!(big.total_count(), 65_536);
  verify_inclusion(&big.merkle_inclusion_proof(0).unwrap(), &first_eh, &big.merkle_root()).unwrap();
  verify_inclusion(&big.merkle_inclusion_proof(65_535).unwrap(), &eh_65535, &big.merkle_root()).unwrap();
}

#[test]
fn attach_tile_store_verifies_root_and_prefers_verified_in_memory_state() {
  let limits = LedgerLimits { max_entries: 16, ..LedgerLimits::default() };
  let valid_store = Arc::new(MemoryTileStore::new());
  let mut ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&valid_store) as Arc<dyn MerkleTileStore>);
  let (mut entry_hashes, mut roots) = (Vec::new(), vec![ledger.merkle_root()]);
  append_n(&mut ledger, 0..300, "v", &mut entry_hashes, &mut roots);
  let wire = ledger.to_postcard().unwrap();

  let mut reloaded = IntegrityLedger::from_postcard_verified_with_limits(&wire, limits).unwrap();
  assert!(matches!(reloaded.attach_tile_store(Arc::new(MemoryTileStore::new())), Err(IntegrityError::SequenceMismatch { .. })));
  assert!(matches!(reloaded.merkle_inclusion_proof(0), Err(IntegrityError::SequenceMismatch { .. })));

  let stale_store = Arc::new(MemoryTileStore::new());
  let mut stale = IntegrityLedger::with_tile_store(limits, Arc::clone(&stale_store) as Arc<dyn MerkleTileStore>);
  for i in 0..200u64 {
    stale.append("v", blake3_hash(&i.to_le_bytes())).unwrap();
  }
  assert!(matches!(reloaded.attach_tile_store(stale_store), Err(IntegrityError::SequenceMismatch { .. })));

  let tampered_store = Arc::new(MemoryTileStore::new());
  let mut tampered = IntegrityLedger::with_tile_store(limits, Arc::clone(&tampered_store) as Arc<dyn MerkleTileStore>);
  for i in 0..300u64 {
    tampered.append("tampered", blake3_hash(&i.to_le_bytes())).unwrap();
  }
  assert!(matches!(reloaded.attach_tile_store(Arc::clone(&tampered_store) as Arc<dyn MerkleTileStore>), Err(IntegrityError::DigestMismatch { .. })));
  assert!(matches!(IntegrityLedger::from_postcard_verified_with_tile_store(&wire, limits, tampered_store), Err(IntegrityError::DigestMismatch { .. })));

  let poisonable = Arc::new(PoisonableTileStore { inner: (*valid_store).clone(), poison: AtomicBool::new(false) });
  reloaded.attach_tile_store(Arc::clone(&poisonable) as Arc<dyn MerkleTileStore>).unwrap();
  poisonable.poison.store(true, Ordering::Relaxed);

  let evicted = reloaded.evicted_count();
  for k in evicted..=reloaded.total_count() {
    assert_eq!(reloaded.merkle_root_at(k), Some(roots[k as usize]));
  }
  assert_eq!(reloaded.merkle_root_at(256), Some(roots[256]));
  for seq in evicted..reloaded.total_count() {
    verify_inclusion(&reloaded.merkle_inclusion_proof(seq).unwrap(), &entry_hashes[seq as usize], &reloaded.merkle_root()).unwrap();
  }
}

#[test]
fn default_ledger_bounds_memory_and_matches_postcard_roundtrip() {
  let limits = LedgerLimits { max_entries: 64, ..LedgerLimits::default() };
  let mut ledger = IntegrityLedger::with_limits(limits);
  let retained: Vec<_> = (0..2_000u64)
    .filter_map(|i| {
      let eh = ledger.append("m", blake3_hash(&i.to_le_bytes())).unwrap().entry_hash;
      (i >= 2_000 - 64).then_some((i, eh))
    })
    .collect();
  assert_eq!((ledger.len(), ledger.evicted_count(), ledger.total_count()), (64, 1_936, 2_000));
  assert!(matches!(ledger.merkle_inclusion_proof(0), Err(IntegrityError::SequenceMismatch { .. })));
  assert!(matches!(ledger.merkle_inclusion_proof(1_935), Err(IntegrityError::SequenceMismatch { .. })));

  let rt = IntegrityLedger::from_postcard_verified_with_limits(&ledger.to_postcard().unwrap(), limits).unwrap();
  assert_eq!(rt.merkle_root(), ledger.merkle_root());
  assert!(matches!(rt.merkle_inclusion_proof(0), Err(IntegrityError::SequenceMismatch { .. })));
  for (seq, eh) in retained {
    let (p_live, p_rt) = (ledger.merkle_inclusion_proof(seq).unwrap(), rt.merkle_inclusion_proof(seq).unwrap());
    assert_eq!(p_live, p_rt);
    verify_inclusion(&p_live, &eh, &ledger.merkle_root()).unwrap();
  }
}

#[test]
fn memory_tile_store_sparse_index_and_immutability() {
  let (store, sparse_idx, hashes) = (MemoryTileStore::new(), u64::MAX / 256, tile_hashes());
  store.write_tile(0, sparse_idx, &hashes[..8]).unwrap();
  store.write_tile(MAX_TILE_LEVEL, u64::MAX / 1000, &hashes[..2]).unwrap();
  assert_eq!(
    (store.read_tile(0, sparse_idx, 4).unwrap().unwrap(), store.read_tile(0, sparse_idx, 8).unwrap().unwrap(), store.read_tile(0, sparse_idx, 9).unwrap()),
    (hashes[..4].to_vec(), hashes[..8].to_vec(), None)
  );

  store.write_tile(0, sparse_idx, &hashes[..4]).unwrap();
  assert_eq!(store.read_tile(0, sparse_idx, 8).unwrap().unwrap(), hashes[..8]);

  let mut bad = hashes[..4].to_vec();
  bad[1] = blake3_hash(b"bad-sparse");
  assert!(matches!(store.write_tile(0, sparse_idx, &bad), Err(IntegrityError::Io { .. })));

  store.write_tile(0, sparse_idx, &hashes).unwrap();
  store.write_tile(0, sparse_idx, &hashes[..5]).unwrap();
  assert_eq!(store.read_tile(0, sparse_idx, TILE_WIDTH).unwrap().unwrap(), hashes);
  assert!(matches!(store.write_tile(0, sparse_idx, &bad), Err(IntegrityError::Io { .. })));

  let batch = [TileWrite { level: 1, index: 42, hashes: &hashes[..3] }, TileWrite { level: 0, index: sparse_idx, hashes: &bad }];
  assert!(matches!(store.write_tiles(&batch), Err(IntegrityError::Io { .. })));
  assert_eq!(store.read_tile(1, 42, 3).unwrap(), None);
}

#[test]
fn format_tile_path_and_posix_store_reject_traversal_and_invalid_segments() {
  let bad_prefixes = ["..\\escape", "C:\\escape", "a//b", "./a", "a/.", "a\0b", "/", "../escape", "/abs"];
  let tmp = TempDir::new("prefix-validation");
  for bad in bad_prefixes {
    assert!(matches!(format_tile_path(bad, 0, 0, 1), Err(IntegrityError::Serialization(_))));
    assert!(matches!(PosixTileStore::with_prefix(tmp.path(), bad), Err(IntegrityError::Serialization(_))));
  }
  for (pfx, rel) in [("", "tile/0/000"), ("log", "log/tile/0/000"), ("v1/log/", "v1/log/tile/0/000")] {
    assert_eq!(format_tile_path(pfx, 0, 0, TILE_WIDTH).unwrap(), rel);
    let path = PosixTileStore::with_prefix(tmp.path(), pfx).unwrap().tile_path(0, 0, TILE_WIDTH).unwrap();
    assert_eq!(path, tmp.path().join(rel));
    assert!(path.starts_with(tmp.path()));
  }
  assert_eq!(format_tile_path("v1/log/", 0, 0, 5).unwrap(), "v1/log/tile/0/000.p/5");
}

#[derive(Clone, Copy)]
enum PromotionMode {
  Shared,
  DedicatedPerThread,
  TwoInstances,
}

fn run_concurrent_promotion(label: &str, mode: PromotionMode, tiles: u64, writer_steps: &[&[usize]], reader_count: usize, min_iters: usize) {
  let tmp = TempDir::new(label);
  let root = Arc::new(tmp.path().to_path_buf());
  let shared_a = Arc::new(PosixTileStore::new(root.as_ref()).unwrap());
  let shared_b = Arc::new(PosixTileStore::new(root.as_ref()).unwrap());
  let hashes = Arc::new(tile_hashes());

  let make_store = |is_writer: bool| -> Arc<PosixTileStore> {
    match mode {
      PromotionMode::Shared => Arc::clone(&shared_a),
      PromotionMode::DedicatedPerThread => Arc::new(PosixTileStore::new(root.as_ref()).unwrap()),
      PromotionMode::TwoInstances => Arc::clone(if is_writer { &shared_a } else { &shared_b }),
    }
  };

  for tile_idx in 0..tiles {
    shared_a.write_tile(0, tile_idx, &hashes[..1]).unwrap();
    let (committed, done, start) = (Arc::new(AtomicUsize::new(1)), Arc::new(AtomicBool::new(false)), Arc::new(std::sync::Barrier::new(writer_steps.len() + reader_count)));

    let writers: Vec<_> = writer_steps
      .iter()
      .map(|&widths| {
        let (store, hashes, committed, start, widths) = (make_store(true), Arc::clone(&hashes), Arc::clone(&committed), Arc::clone(&start), widths.to_vec());
        std::thread::spawn(move || {
          start.wait();
          for w in widths {
            store.write_tile(0, tile_idx, &hashes[..w]).unwrap();
            committed.fetch_max(w, Ordering::Release);
          }
        })
      })
      .collect();

    let readers: Vec<_> = (0..reader_count)
      .map(|rid| {
        let (store, hashes, committed, done, start) = (make_store(false), Arc::clone(&hashes), Arc::clone(&committed), Arc::clone(&done), Arc::clone(&start));
        std::thread::spawn(move || {
          start.wait();
          let mut iter = 0usize;
          loop {
            let max_w = committed.load(Ordering::Acquire);
            let w = match (iter + rid) % 3 {
              0 => 1,
              1 => max_w,
              _ => (max_w / 2).max(1),
            };
            let got = store.read_tile(0, tile_idx, w).unwrap().unwrap_or_else(|| panic!("tile {tile_idx} width {w} (max {max_w}) returned None"));
            assert_eq!(got, hashes[..w]);
            iter += 1;
            if done.load(Ordering::Acquire) && iter >= min_iters {
              break;
            }
          }
        })
      })
      .collect();

    for w in writers {
      w.join().unwrap();
    }
    done.store(true, Ordering::Release);
    for r in readers {
      r.join().unwrap();
    }
    let verifier = make_store(false);
    assert_eq!(verifier.read_tile(0, tile_idx, TILE_WIDTH).unwrap().unwrap(), *hashes);
    assert_eq!(verifier.read_tile(0, tile_idx, 1).unwrap().unwrap(), hashes[..1]);
    assert_eq!(verifier.read_tile(0, 999_999, 1).unwrap(), None);
  }
}

#[test]
fn posix_tile_store_concurrent_promotion_reads_never_miss() {
  let step1: Vec<usize> = (2..=TILE_WIDTH).collect();
  let mut step2: Vec<usize> = (2..TILE_WIDTH).step_by(2).collect();
  step2.push(TILE_WIDTH);
  run_concurrent_promotion("concurrent-promotion", PromotionMode::Shared, 4, &[&step1, &step2], 4, 16);
}

#[test]
fn posix_tile_store_multi_handle_concurrent_promotion_reads_never_miss() {
  run_concurrent_promotion("multi-handle-promotion", PromotionMode::DedicatedPerThread, 16, &[&[2, 8, 32, 128, 255, TILE_WIDTH]], 4, 32);
}

#[test]
fn posix_tile_store_multi_instance_concurrent_promotion_reads_never_miss() {
  run_concurrent_promotion("multi-instance-promotion", PromotionMode::TwoInstances, 8, &[&[2, 8, 32, 128, TILE_WIDTH]], 2, 32);
}

#[test]
fn posix_tile_store_prune_failure_does_not_wedge_ledger_appends() {
  let tmp = TempDir::new("prune-nonfatal");
  let store = Arc::new(PosixTileStore::new(tmp.path()).unwrap());
  let mut ledger = IntegrityLedger::with_tile_store(LedgerLimits { max_entries: 16, ..LedgerLimits::default() }, Arc::clone(&store) as Arc<dyn MerkleTileStore>);
  let mut entry_hashes: Vec<_> = (0..255u64).map(|i| ledger.append("p", blake3_hash(&i.to_le_bytes())).unwrap().entry_hash).collect();

  // Structural prune failure: a non-empty `.tmp.*` subdirectory inside the partial dir causes
  // both `remove_file` (EISDIR) and `remove_empty_dir` (ENOTEMPTY) to fail under all UIDs.
  let pdir = store.tile_path(0, 0, 255).unwrap().parent().unwrap().to_path_buf();
  let blocker = pdir.join(".tmp.undeletable");
  fs::create_dir_all(&blocker).unwrap();
  fs::write(blocker.join("keep"), b"x").unwrap();

  entry_hashes.push(ledger.append("p", blake3_hash(&255u64.to_le_bytes())).unwrap().entry_hash);
  assert!(ledger.total_count() == 256 && store.tile_path(0, 0, TILE_WIDTH).unwrap().exists());
  assert!(blocker.exists(), "colliding subdirectory must have blocked partial-dir pruning");
  for i in 256..265u64 {
    entry_hashes.push(ledger.append("p", blake3_hash(&i.to_le_bytes())).unwrap().entry_hash);
  }
  let root = ledger.merkle_root();
  for seq in [0u64, 255, 256, 264] {
    verify_inclusion(&ledger.merkle_inclusion_proof(seq).unwrap(), &entry_hashes[seq as usize], &root).unwrap();
  }
}

#[test]
fn posix_tile_store_two_instances_sharing_root_write_concurrently() {
  let tmp = TempDir::new("two-instances-concurrent");
  let (store_a, store_b, hashes) = (Arc::new(PosixTileStore::new(tmp.path()).unwrap()), Arc::new(PosixTileStore::new(tmp.path()).unwrap()), Arc::new(tile_hashes()));
  let threads_per_store = 4usize;
  let start = Arc::new(std::sync::Barrier::new(threads_per_store * 2));
  let mut handles = Vec::with_capacity(threads_per_store * 2);

  for tid in 0..threads_per_store {
    for (idx, store) in [Arc::clone(&store_a), Arc::clone(&store_b)].into_iter().enumerate() {
      let (hashes, start) = (Arc::clone(&hashes), Arc::clone(&start));
      handles.push(std::thread::spawn(move || {
        start.wait();
        let unique = (idx * threads_per_store + tid) as u64;
        for w in [1usize, 16, 64, 128, TILE_WIDTH] {
          store.write_tile(0, unique, &hashes[..w]).unwrap();
        }
        let shared = 100 + tid as u64;
        for w in (1..=TILE_WIDTH).step_by(17) {
          store.write_tile(0, shared, &hashes[..w]).unwrap();
        }
        store.write_tile(0, shared, &hashes).unwrap();
      }));
    }
  }
  for h in handles {
    h.join().unwrap();
  }
  for tile_idx in (0..(threads_per_store * 2) as u64).chain(100..(100 + threads_per_store as u64)) {
    assert_eq!(store_a.read_tile(0, tile_idx, TILE_WIDTH).unwrap().unwrap(), *hashes);
    assert_eq!(store_b.read_tile(0, tile_idx, TILE_WIDTH).unwrap().unwrap(), *hashes);
  }
}

#[test]
fn posix_tile_store_temp_file_already_exists_retries_without_deleting_colliding_file() {
  const CHILD_ENV: &str = "CORDIS_INTEGRITY_TEMP_SEQ_CHILD";
  if std::env::var_os(CHILD_ENV).is_none() {
    let output = std::process::Command::new(std::env::current_exe().unwrap())
      .args(["--exact", "tile_store::posix_tile_store_temp_file_already_exists_retries_without_deleting_colliding_file", "--nocapture"])
      .env(CHILD_ENV, "1")
      .output()
      .unwrap();
    assert!(output.status.success(), "clean-process temp-seq child failed:\nstdout:\n{}\nstderr:\n{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
    return;
  }

  // Fresh process starts with POSIX_TEMP_SEQ == 0, so pre-creating .tmp.{pid}.0..32 deterministically
  // forces AlreadyExists retries under both root and non-root UIDs without chmod traps.
  let tmp = TempDir::new("temp-already-exists");
  let store = PosixTileStore::new(tmp.path()).unwrap();
  let hashes = tile_hashes();
  let target_parent = store.tile_path(0, 0, TILE_WIDTH).unwrap().parent().unwrap().to_path_buf();
  fs::create_dir_all(&target_parent).unwrap();

  let pid = std::process::id();
  let sentinel = b"foreign-writer-in-flight-temp";
  let colliding: Vec<_> = (0..32u64)
    .map(|seq| {
      let p = target_parent.join(format!(".tmp.{pid}.{seq}"));
      fs::write(&p, sentinel).unwrap();
      p
    })
    .collect();

  store.write_tile(0, 0, &hashes).unwrap();
  assert_eq!(store.read_tile(0, 0, TILE_WIDTH).unwrap().unwrap(), hashes);
  for p in &colliding {
    assert_eq!(fs::read(p).unwrap(), sentinel);
  }
}

#[test]
fn retained_range_proofs_and_historical_roots_use_attached_tile_store_in_ologn() {
  let total = 2_048u64;
  let store = Arc::new(CountingTileStore::new());
  let limits = LedgerLimits { max_entries: 4_096, ..LedgerLimits::default() };
  let mut ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&store) as Arc<dyn MerkleTileStore>);
  let (mut entry_hashes, mut roots) = (Vec::with_capacity(total as usize), vec![ledger.merkle_root()]);
  append_n(&mut ledger, 0..total, "ret", &mut entry_hashes, &mut roots);
  assert_eq!(ledger.evicted_count(), 0);
  let root = ledger.merkle_root();

  let reloaded = IntegrityLedger::from_postcard_verified_with_tile_store(&ledger.to_postcard().unwrap(), limits, Arc::clone(&store) as Arc<dyn MerkleTileStore>).unwrap();
  assert_eq!(reloaded.evicted_count(), 0);

  for seq in [0u64, 1, 255, 256, 777, 1_500, total - 1] {
    store.reset_reads();
    let proof = reloaded.merkle_inclusion_proof(seq).unwrap();
    assert!((1..=6).contains(&store.reads()));
    verify_inclusion(&proof, &entry_hashes[seq as usize], &root).unwrap();
    assert_eq!(ledger.merkle_inclusion_proof(seq).unwrap(), proof);
  }
  for old_size in [300u64, 512, 1_000, 1_777] {
    store.reset_reads();
    let proof = reloaded.merkle_consistency_proof(old_size).unwrap();
    assert!((1..=8).contains(&store.reads()));
    verify_consistency(&proof, &roots[old_size as usize], &root).unwrap();
    assert_eq!(ledger.merkle_consistency_proof(old_size).unwrap(), proof);

    store.reset_reads();
    assert_eq!(reloaded.merkle_root_at(old_size), Some(roots[old_size as usize]));
    assert!((1..=6).contains(&store.reads()));
    assert_eq!(ledger.merkle_root_at(old_size), Some(roots[old_size as usize]));
  }
}

#[test]
fn stateless_tile_root_and_proof_functions_match_ledger_and_preserve_io_errors() {
  let tmp = TempDir::new("stateless-tile-reader");
  let posix = Arc::new(PosixTileStore::new(tmp.path()).unwrap());
  let mut ledger = IntegrityLedger::with_tile_store(LedgerLimits { max_entries: 16, ..LedgerLimits::default() }, Arc::clone(&posix) as Arc<dyn MerkleTileStore>);
  let total = 600u64;
  let (mut entry_hashes, mut roots) = (Vec::with_capacity(total as usize), vec![ledger.merkle_root()]);
  append_n(&mut ledger, 0..total, "s", &mut entry_hashes, &mut roots);
  let full_root = ledger.merkle_root();
  drop(ledger);

  assert_eq!(tile_merkle_root(posix.as_ref(), 0).unwrap(), merkle_empty_root());
  for size in [1u64, 2, 17, 255, 256, 257, 511, 512, 600] {
    assert_eq!(tile_merkle_root(posix.as_ref(), size).unwrap(), roots[size as usize]);
  }
  for seq in [0u64, 1, 127, 255, 256, 333, 511, 512, 599] {
    verify_inclusion(&tile_inclusion_proof(posix.as_ref(), total, seq).unwrap(), &entry_hashes[seq as usize], &full_root).unwrap();
  }
  for old_size in [0u64, 1, 17, 255, 256, 257, 400, 512, 600] {
    verify_consistency(&tile_consistency_proof(posix.as_ref(), old_size, total).unwrap(), &roots[old_size as usize], &full_root).unwrap();
  }

  let empty = MemoryTileStore::new();
  assert!(matches!(tile_inclusion_proof(posix.as_ref(), total, total), Err(IntegrityError::SequenceMismatch { .. })));
  assert!(matches!(tile_inclusion_proof(posix.as_ref(), 0, 0), Err(IntegrityError::SequenceMismatch { .. })));
  assert!(matches!(tile_consistency_proof(posix.as_ref(), total + 1, total), Err(IntegrityError::SequenceMismatch { .. })));
  assert!(matches!(tile_merkle_root(&empty, 1), Err(IntegrityError::SequenceMismatch { .. })));
  assert!(matches!(tile_inclusion_proof(&empty, 1, 0), Err(IntegrityError::SequenceMismatch { .. })));
  assert!(matches!(tile_consistency_proof(&empty, 1, 2), Err(IntegrityError::SequenceMismatch { .. })));

  let faulty = FaultInjectingTileStore::new(Arc::clone(&posix) as Arc<dyn MerkleTileStore>);
  faulty.fail_read_level.store(0, Ordering::Relaxed);
  assert!(matches!(tile_merkle_root(&faulty, total), Err(IntegrityError::Io { .. })));
  assert!(matches!(tile_inclusion_proof(&faulty, total, 0), Err(IntegrityError::Io { .. })));
  assert!(matches!(tile_consistency_proof(&faulty, 300, total), Err(IntegrityError::Io { .. })));
}

#[test]
fn retained_boundary_equivalence_across_untiled_memory_and_external_stores() {
  let max_size: u64 = DEFAULT_LEDGER_MAX_ENTRIES as u64;
  let boundaries: &[u64] = &[0, 1, 2, 255, 256, 257, 65_536];
  let limits = LedgerLimits::default();
  let ext_store = Arc::new(MemoryTileStore::new());
  let (mut untiled, mut mem_tiled, mut ext_tiled) =
    (IntegrityLedger::with_limits(limits), IntegrityLedger::with_memory_tile_store(limits), IntegrityLedger::with_tile_store(limits, Arc::clone(&ext_store) as Arc<dyn MerkleTileStore>));
  let (mut entry_hashes, mut roots) = (Vec::with_capacity(max_size as usize), vec![untiled.merkle_root()]);

  let check_equiv = |ledgers: &[&IntegrityLedger], size: u64, root: Blake3Hash, entry_hashes: &[Blake3Hash], roots: &[Blake3Hash]| {
    for &b in boundaries.iter().filter(|&&b| b <= size) {
      let c0 = ledgers[0].merkle_consistency_proof(b).unwrap();
      for l in ledgers {
        assert_eq!(l.merkle_root_at(b), Some(roots[b as usize]));
        assert_eq!(l.merkle_consistency_proof(b).unwrap(), c0);
      }
      verify_consistency(&c0, &roots[b as usize], &root).unwrap();
    }
    for seq in [0, size / 2, size - 1] {
      let p0 = ledgers[0].merkle_inclusion_proof(seq).unwrap();
      for l in ledgers {
        assert_eq!(l.merkle_inclusion_proof(seq).unwrap(), p0);
      }
      verify_inclusion(&p0, &entry_hashes[seq as usize], &root).unwrap();
    }
  };

  for i in 0..max_size {
    let payload = blake3_hash(&i.to_le_bytes());
    let (e0, e1, e2) = (untiled.append("eq", payload).unwrap().entry_hash, mem_tiled.append("eq", payload).unwrap().entry_hash, ext_tiled.append("eq", payload).unwrap().entry_hash);
    assert_eq!((e1, e2), (e0, e0));
    entry_hashes.push(e0);
    let r = untiled.merkle_root();
    assert_eq!((mem_tiled.merkle_root(), ext_tiled.merkle_root()), (r, r));
    roots.push(r);
    if i < 257 && boundaries.contains(&(i + 1)) {
      check_equiv(&[&untiled, &mem_tiled, &ext_tiled], i + 1, r, &entry_hashes, &roots);
    }
  }

  let ext_reloaded = IntegrityLedger::from_postcard_verified_with_tile_store(&ext_tiled.to_postcard().unwrap(), limits, ext_store).unwrap();
  let all = [&untiled, &mem_tiled, &ext_tiled, &ext_reloaded];
  let final_root = roots[max_size as usize];
  check_equiv(&all, max_size, final_root, &entry_hashes, &roots);
  for seq in [1u64, 2, 255, 256, 257] {
    let p0 = untiled.merkle_inclusion_proof(seq).unwrap();
    for l in &all[1..] {
      assert_eq!(l.merkle_inclusion_proof(seq).unwrap(), p0);
    }
    verify_inclusion(&p0, &entry_hashes[seq as usize], &final_root).unwrap();
  }
}

#[test]
#[ignore = "performance benchmark; run with cargo test --release -p cordis-integrity --test tile_store -- --ignored"]
fn retained_ledger_tile_proof_benchmark() {
  let (n, iters) = if cfg!(debug_assertions) { (1_024u64, 16u64) } else { (DEFAULT_LEDGER_MAX_ENTRIES as u64, 200u64) };
  let limits = LedgerLimits::default();
  let mut mem_ledger = IntegrityLedger::with_memory_tile_store(limits);
  let ext_store = Arc::new(MemoryTileStore::new());
  let mut ext_ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&ext_store) as Arc<dyn MerkleTileStore>);
  for i in 0..n {
    let p = blake3_hash(&i.to_le_bytes());
    mem_ledger.append("ret", p).unwrap();
    ext_ledger.append("ret", p).unwrap();
  }
  let ext_reloaded = IntegrityLedger::from_postcard_verified_with_tile_store(&ext_ledger.to_postcard().unwrap(), limits, ext_store).unwrap();

  for (label, ledger) in [("memory", &mem_ledger), ("external-reloaded", &ext_reloaded)] {
    let bench = |f: &dyn Fn(u64)| {
      let t = Instant::now();
      for i in 0..iters {
        f(i);
      }
      t.elapsed().as_nanos() as f64 / iters as f64 / 1000.0
    };
    let root_us = bench(&|i| {
      black_box(ledger.merkle_root_at((i * 3_137 + 257) % n + 1).unwrap());
    });
    let inc_us = bench(&|i| {
      black_box(ledger.merkle_inclusion_proof((i * 3_137 + 123) % n).unwrap());
    });
    let con_us = bench(&|i| {
      black_box(ledger.merkle_consistency_proof((i * 3_137 + 257) % n + 1).unwrap());
    });
    println!("RETAINED ({label}) N={n}: root_at={root_us:.2} us/op, inclusion={inc_us:.2} us/op, consistency={con_us:.2} us/op");
    assert!(root_us < 500.0 && inc_us < 500.0 && con_us < 500.0);
  }
}

#[cfg(unix)]
#[test]
fn posix_tile_store_rejects_planted_symlinks_inside_and_outside_root() {
  use std::os::unix::fs::symlink;

  let outside = TempDir::new("symlink-outside");
  let outside_file = outside.path().join("secret-tile");
  let hashes = tile_hashes();
  let full_bytes: Vec<u8> = hashes.iter().flat_map(|h| *h.as_bytes()).collect();
  fs::write(&outside_file, &full_bytes).unwrap();
  let outside_dir = outside.path().join("external-dir");
  fs::create_dir_all(&outside_dir).unwrap();
  let outside_sentinel = outside_dir.join("5");
  fs::write(&outside_sentinel, &full_bytes[..5 * TILE_HASH_LEN]).unwrap();

  let tmp = TempDir::new("symlink-root");
  let store = PosixTileStore::new(tmp.path()).unwrap();
  store.write_tile(0, 10, &hashes).unwrap();
  let valid_inside_file = store.tile_path(0, 10, TILE_WIDTH).unwrap();

  // 1. Leaf full tile symlink pointing outside root
  let link_outside = store.tile_path(0, 0, TILE_WIDTH).unwrap();
  symlink(&outside_file, &link_outside).unwrap();
  assert!(matches!(store.read_tile(0, 0, TILE_WIDTH), Err(IntegrityError::Io { .. })));
  assert!(matches!(store.read_tile(0, 0, 5), Err(IntegrityError::Io { .. })));
  assert!(matches!(store.write_tile(0, 0, &hashes), Err(IntegrityError::Io { .. })));

  // 2. Leaf full tile symlink pointing inside root
  let link_inside = store.tile_path(0, 1, TILE_WIDTH).unwrap();
  symlink(&valid_inside_file, &link_inside).unwrap();
  assert!(matches!(store.read_tile(0, 1, TILE_WIDTH), Err(IntegrityError::Io { .. })));
  assert!(matches!(store.write_tile(0, 1, &hashes), Err(IntegrityError::Io { .. })));

  // 3. Partial directory symlink pointing outside root; pruning must not follow or delete target
  let pdir_link = store.tile_path(0, 2, 5).unwrap().parent().unwrap().to_path_buf();
  symlink(&outside_dir, &pdir_link).unwrap();
  assert!(matches!(store.read_tile(0, 2, 5), Err(IntegrityError::Io { .. })));
  assert!(matches!(store.write_tile(0, 2, &hashes[..5]), Err(IntegrityError::Io { .. })));
  assert!(outside_sentinel.exists());

  // 4. Intermediate directory symlink (`tile/1` -> outside_dir)
  let lvl1_link = tmp.path().join("tile/1");
  symlink(&outside_dir, &lvl1_link).unwrap();
  assert!(matches!(store.read_tile(1, 0, TILE_WIDTH), Err(IntegrityError::Io { .. })));
  assert!(matches!(store.write_tile(1, 0, &hashes[..1]), Err(IntegrityError::Io { .. })));
  assert!(outside_sentinel.exists());
}

#[test]
fn posix_tile_store_concurrent_lock_free_reads_during_multi_stripe_writes() {
  let tmp = TempDir::new("lock-free-multi-stripe");
  let store = Arc::new(PosixTileStore::new(tmp.path()).unwrap());
  let hashes = Arc::new(tile_hashes());

  // Pre-seed cold full tiles and hot partial tiles across distinct stripes
  for idx in 0..8u64 {
    store.write_tile(0, 100 + idx, &hashes).unwrap();
    store.write_tile(0, idx, &hashes[..1]).unwrap();
  }

  let writers_n = 4usize;
  let readers_n = 4usize;
  let done = Arc::new(AtomicBool::new(false));
  let start = Arc::new(std::sync::Barrier::new(writers_n + readers_n));

  let writers: Vec<_> = (0..writers_n)
    .map(|wid| {
      let (store, hashes, start) = (Arc::clone(&store), Arc::clone(&hashes), Arc::clone(&start));
      std::thread::spawn(move || {
        start.wait();
        for offset in 0..2u64 {
          let tile_idx = (wid as u64) * 2 + offset;
          for w in [2usize, 8, 32, 128, 255, TILE_WIDTH] {
            store.write_tile(0, tile_idx, &hashes[..w]).unwrap();
          }
        }
      })
    })
    .collect();

  let readers: Vec<_> = (0..readers_n)
    .map(|rid| {
      let (store, hashes, done, start) = (Arc::clone(&store), Arc::clone(&hashes), Arc::clone(&done), Arc::clone(&start));
      std::thread::spawn(move || {
        start.wait();
        let mut iter = 0usize;
        loop {
          let hot_idx = ((iter + rid) % 8) as u64;
          let cold_idx = 100 + hot_idx;
          assert_eq!(store.read_tile(0, cold_idx, TILE_WIDTH).unwrap().unwrap(), *hashes);
          assert_eq!(store.read_tile(0, hot_idx, 1).unwrap().unwrap(), hashes[..1]);
          iter += 1;
          if done.load(Ordering::Acquire) && iter >= 64 {
            break;
          }
        }
      })
    })
    .collect();

  for w in writers {
    w.join().unwrap();
  }
  done.store(true, Ordering::Release);
  for r in readers {
    r.join().unwrap();
  }
  for idx in 0..8u64 {
    assert_eq!(store.read_tile(0, idx, TILE_WIDTH).unwrap().unwrap(), *hashes);
  }
}

#[test]
fn posix_tile_store_mid_batch_sync_failure_rolls_back_and_invalidates_active_slots() {
  let tmp = TempDir::new("mid-batch-rollback");
  let posix = Arc::new(PosixTileStore::new(tmp.path()).unwrap());
  let counting_reads = Arc::new(AtomicUsize::new(0));
  struct ReadCountingProxy {
    inner: Arc<PosixTileStore>,
    reads: Arc<AtomicUsize>,
  }
  impl MerkleTileStore for ReadCountingProxy {
    fn read_tile(&self, level: u8, index: u64, width: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError> {
      self.reads.fetch_add(1, Ordering::Relaxed);
      self.inner.read_tile(level, index, width)
    }
    fn write_tile(&self, level: u8, index: u64, hashes: &[Blake3Hash]) -> Result<(), IntegrityError> {
      self.inner.write_tile(level, index, hashes)
    }
    fn write_tiles(&self, batch: &[TileWrite<'_>]) -> Result<(), IntegrityError> {
      self.inner.write_tiles(batch)
    }
  }

  let proxy = Arc::new(ReadCountingProxy { inner: Arc::clone(&posix), reads: Arc::clone(&counting_reads) });
  let limits = LedgerLimits { max_entries: 16, ..LedgerLimits::default() };
  let mut ledger = IntegrityLedger::with_tile_store(limits, proxy as Arc<dyn MerkleTileStore>);
  let mut entry_hashes: Vec<_> = (0..255u64).map(|i| ledger.append("rb", blake3_hash(&i.to_le_bytes())).unwrap().entry_hash).collect();

  // Structural mid-batch commit failure: level 0 is already tracked in active_map so plan_tile
  // stages the temp file and appends level-1 partial WAL first, then publish_temp fails with
  // EISDIR/ENOTEMPTY because tile/0/000 is a non-empty directory (root- and platform-agnostic).
  let full_lvl0 = posix.tile_path(0, 0, TILE_WIDTH).unwrap();
  fs::create_dir_all(full_lvl0.join("blocker")).unwrap();

  let res = ledger.append("rb", blake3_hash(b"rollover-fail"));
  assert!(matches!(res, Err(IntegrityError::Io { .. })), "expected Io error on publish collision, got: {res:?}");
  assert!(full_lvl0.is_dir(), "colliding directory must remain untouched");
  fs::remove_dir_all(&full_lvl0).unwrap();
  assert_eq!(ledger.total_count(), 255);

  // Both newly published targets (level 1 partial WAL and level 0 full) must be rolled back,
  // and the superseded level-0 partial WAL (width 255) must remain intact (not pruned).
  assert!(!posix.tile_wal_path(1, 0).unwrap().exists());
  assert!(!posix.tile_path(0, 0, TILE_WIDTH).unwrap().exists());
  assert!(posix.tile_wal_path(0, 0).unwrap().exists());

  // Because LedgerTileStore::append_leaf invalidated active slots on write_tiles error,
  // the next append must reload verified partial state from the store via read_tile.
  let reads_before = counting_reads.load(Ordering::Relaxed);
  let eh_255 = ledger.append("rb", blake3_hash(b"rollover-retry")).unwrap().entry_hash;
  entry_hashes.push(eh_255);
  assert!(counting_reads.load(Ordering::Relaxed) > reads_before);
  assert_eq!(ledger.total_count(), 256);
  assert!(posix.tile_path(0, 0, TILE_WIDTH).unwrap().exists());
  assert!(posix.tile_wal_path(1, 0).unwrap().exists());
  verify_inclusion(&ledger.merkle_inclusion_proof(0).unwrap(), &entry_hashes[0], &ledger.merkle_root()).unwrap();
  verify_inclusion(&ledger.merkle_inclusion_proof(255).unwrap(), &eh_255, &ledger.merkle_root()).unwrap();
}

#[test]
fn posix_tile_store_ignores_non_canonical_partial_width_filenames() {
  let tmp = TempDir::new("non-canonical-partial");
  let store = PosixTileStore::new(tmp.path()).unwrap();
  let hashes = tile_hashes();
  let pdir = store.tile_path(0, 0, 1).unwrap().parent().unwrap().to_path_buf();
  fs::create_dir_all(&pdir).unwrap();

  let decoy_20_bytes: Vec<u8> = (0..20usize).flat_map(|i| *blake3_hash(&format!("decoy-{i}").into_bytes()).as_bytes()).collect();
  fs::write(pdir.join("020"), &decoy_20_bytes).unwrap();
  fs::write(pdir.join("+20"), &decoy_20_bytes).unwrap();

  // Neither leading-zero ("020") nor signed ("+20") partial filenames are recognized as valid widths.
  assert_eq!(store.read_tile(0, 0, 10).unwrap(), None);
  assert_eq!(store.read_tile(0, 0, 20).unwrap(), None);

  // Writing canonical partial width 5 succeeds without colliding with non-canonical decoy filenames.
  store.write_tile(0, 0, &hashes[..5]).unwrap();
  assert_eq!(store.read_tile(0, 0, 5).unwrap().unwrap(), hashes[..5]);
  assert_eq!(store.read_tile(0, 0, 10).unwrap(), None);
}

#[cfg(feature = "pqc")]
#[test]
fn verify_prefix_with_root_propagates_tile_store_io_error() {
  use cordis_integrity::{MlDsa65Keypair, VerifyPolicy};

  let kp = MlDsa65Keypair::from_seed(&[0x33u8; 32]);
  let pol = VerifyPolicy::with_public_key(kp.public_key());
  let limits = LedgerLimits { max_entries: 512, ..LedgerLimits::default() };

  let backing = Arc::new(MemoryTileStore::new());
  let mut ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&backing) as Arc<dyn MerkleTileStore>);
  for i in 0..260u64 {
    ledger.append("io", blake3_hash(&i.to_le_bytes())).unwrap();
  }
  let cp_260 = ledger.sign_checkpoint_deterministic(kp.secret_key()).unwrap();
  for i in 260..300u64 {
    ledger.append("io", blake3_hash(&i.to_le_bytes())).unwrap();
  }
  let cp_300 = ledger.sign_checkpoint_deterministic(kp.secret_key()).unwrap();
  let wire = ledger.to_postcard().unwrap();

  let faulty = Arc::new(FaultInjectingTileStore::new(Arc::clone(&backing) as Arc<dyn MerkleTileStore>));
  let reloaded = IntegrityLedger::from_postcard_verified_with_tile_store(&wire, limits, Arc::clone(&faulty) as Arc<dyn MerkleTileStore>).unwrap();

  // Healthy tile store verifies cleanly.
  assert_eq!(reloaded.try_merkle_root_at(260).unwrap(), Some(cp_260.merkle_root));
  assert!(reloaded.verify_extends_checkpoint(&cp_260, &pol).is_ok());
  assert!(reloaded.verify_checkpoint_continuity(&cp_260, &cp_300, &pol).is_ok());

  // Injecting a level-1 tile read error must propagate IntegrityError::Io rather than SequenceMismatch.
  faulty.fail_read_level.store(1, Ordering::Relaxed);
  assert!(matches!(reloaded.try_merkle_root_at(260), Err(IntegrityError::Io { .. })));
  assert!(matches!(reloaded.verify_extends_checkpoint(&cp_260, &pol), Err(IntegrityError::Io { .. })));
  assert!(matches!(reloaded.verify_checkpoint_continuity(&cp_260, &cp_300, &pol), Err(IntegrityError::Io { .. })));
}

#[test]
fn synthetic_level2_merkle_tile_boundary_65535_65536_65537() {
  fn fold_full_tile(hashes: &[Blake3Hash]) -> Blake3Hash {
    assert_eq!(hashes.len(), TILE_WIDTH);
    let mut layer = hashes.to_vec();
    while layer.len() > 1 {
      let mut next = Vec::with_capacity(layer.len() / 2);
      for pair in layer.as_chunks::<2>().0 {
        next.push(merkle_node_hash(&pair[0], &pair[1]));
      }
      layer = next;
    }
    layer[0]
  }

  let shared_entry = blake3_hash(b"synthetic-l2-shared");
  let shared_leaf = merkle_leaf_hash(&shared_entry);
  let shared_tile = vec![shared_leaf; TILE_WIDTH];
  let shared_l1 = fold_full_tile(&shared_tile);

  let e_0 = blake3_hash(b"synthetic-leaf-0");
  let e_255 = blake3_hash(b"synthetic-leaf-255");
  let mut tile_0 = vec![shared_leaf; TILE_WIDTH];
  tile_0[0] = merkle_leaf_hash(&e_0);
  tile_0[255] = merkle_leaf_hash(&e_255);
  let l1_0 = fold_full_tile(&tile_0);

  let e_65534 = blake3_hash(b"synthetic-leaf-65534");
  let e_65535 = blake3_hash(b"synthetic-leaf-65535");
  let mut tile_255 = vec![shared_leaf; TILE_WIDTH];
  tile_255[254] = merkle_leaf_hash(&e_65534);
  tile_255[255] = merkle_leaf_hash(&e_65535);
  let l1_255 = fold_full_tile(&tile_255);

  let e_65536 = blake3_hash(b"synthetic-leaf-65536");
  let tile_256 = vec![merkle_leaf_hash(&e_65536)];

  let store = CountingTileStore::new();
  store.write_tile(0, 0, &tile_0).unwrap();
  for idx in 1..255u64 {
    store.write_tile(0, idx, &shared_tile).unwrap();
  }
  store.write_tile(0, 255, &tile_255[..255]).unwrap();
  let mut l1_tile_0 = vec![shared_l1; TILE_WIDTH];
  l1_tile_0[0] = l1_0;
  l1_tile_0[255] = l1_255;
  store.write_tile(1, 0, &l1_tile_0[..255]).unwrap();

  // Boundary 1: 65_535 (one leaf short of level-2 rollover).
  let root_256 = tile_merkle_root(&store, 256).unwrap();
  assert_eq!(root_256, l1_0);
  let root_65535 = tile_merkle_root(&store, 65_535).unwrap();
  for (seq, eh) in [(0u64, e_0), (255, e_255), (256, shared_entry), (65_534, e_65534)] {
    store.reset_reads();
    let proof = tile_inclusion_proof(&store, 65_535, seq).unwrap();
    assert!(store.reads() <= 4, "expected O(log_256 N) tile reads at 65_535 for seq={seq}, got {}", store.reads());
    verify_inclusion(&proof, &eh, &root_65535).unwrap();
  }
  verify_consistency(&tile_consistency_proof(&store, 256, 65_535).unwrap(), &root_256, &root_65535).unwrap();

  // Boundary 2: 65_536 (exact level-2 tile 0 width-1 rollover).
  let l2_0 = fold_full_tile(&l1_tile_0);
  store.write_tile(0, 255, &tile_255).unwrap();
  store.write_tile(1, 0, &l1_tile_0).unwrap();
  store.write_tile(2, 0, &[l2_0]).unwrap();
  let root_65536 = tile_merkle_root(&store, 65_536).unwrap();
  assert_eq!(root_65536, l2_0);
  for (seq, eh) in [(0u64, e_0), (255, e_255), (65_534, e_65534), (65_535, e_65535)] {
    store.reset_reads();
    let proof = tile_inclusion_proof(&store, 65_536, seq).unwrap();
    assert!(store.reads() <= 4, "expected O(log_256 N) tile reads at 65_536 for seq={seq}, got {}", store.reads());
    verify_inclusion(&proof, &eh, &root_65536).unwrap();
  }
  verify_consistency(&tile_consistency_proof(&store, 65_535, 65_536).unwrap(), &root_65535, &root_65536).unwrap();

  // Boundary 3: 65_537 (first leaf past level-2 rollover, combining level-2 tile 0 with level-0 tile 256).
  store.write_tile(0, 256, &tile_256).unwrap();
  let root_65537 = tile_merkle_root(&store, 65_537).unwrap();
  assert_eq!(root_65537, merkle_node_hash(&l2_0, &tile_256[0]));
  for (seq, eh) in [(0u64, e_0), (65_535, e_65535), (65_536, e_65536)] {
    store.reset_reads();
    let proof = tile_inclusion_proof(&store, 65_537, seq).unwrap();
    assert!(store.reads() <= 4, "expected O(log_256 N) tile reads at 65_537 for seq={seq}, got {}", store.reads());
    verify_inclusion(&proof, &eh, &root_65537).unwrap();
  }
  verify_consistency(&tile_consistency_proof(&store, 65_535, 65_537).unwrap(), &root_65535, &root_65537).unwrap();
  verify_consistency(&tile_consistency_proof(&store, 65_536, 65_537).unwrap(), &root_65536, &root_65537).unwrap();
}

#[test]
fn posix_tile_store_rejects_oversized_tile_files_with_limit_exceeded() {
  let tmp = TempDir::new("posix-oversized-tile");
  let store = PosixTileStore::new(tmp.path()).unwrap();
  let hashes = tile_hashes();

  // Write a valid full tile (8,192 bytes) and a valid partial tile (width 3 -> 96 bytes).
  store.write_tile(0, 0, &hashes).unwrap();
  store.write_tile(0, 1, &hashes[..3]).unwrap();

  // Corrupt full tile on disk with 64 KiB (> FULL_TILE_BYTES).
  let full_path = store.tile_path(0, 0, TILE_WIDTH).unwrap();
  fs::write(&full_path, vec![0xABu8; 64 * 1024]).unwrap();
  // Read stops at FULL_TILE_BYTES + 1 = 8,193 bytes instead of allocating 64 KiB.
  assert_eq!(store.read_tile(0, 0, TILE_WIDTH), Err(IntegrityError::LimitExceeded { kind: "merkle tile bytes", limit: FULL_TILE_BYTES, actual: FULL_TILE_BYTES + 1 }));
  // Writing over the corrupted full tile also fails via bounded check_file_prefix.
  assert_eq!(store.write_tile(0, 0, &hashes), Err(IntegrityError::LimitExceeded { kind: "merkle tile bytes", limit: FULL_TILE_BYTES, actual: FULL_TILE_BYTES + 1 }));

  // Corrupt legacy partial tile (width 3 -> expected 96 bytes) on disk with 4,096 bytes.
  let partial_path = store.tile_path(0, 2, 3).unwrap();
  fs::create_dir_all(partial_path.parent().unwrap()).unwrap();
  fs::write(&partial_path, vec![0xCDu8; 4_096]).unwrap();
  assert_eq!(store.read_tile(0, 2, 3), Err(IntegrityError::LimitExceeded { kind: "merkle tile bytes", limit: 3 * TILE_HASH_LEN, actual: 3 * TILE_HASH_LEN + 1 }));

  // Corrupt WAL file on disk with 64 KiB (> MAX_HASH_WAL_BYTES).
  let wal_path = store.tile_wal_path(0, 1).unwrap();
  fs::write(&wal_path, vec![0xEFu8; 64 * 1024]).unwrap();
  assert!(matches!(store.read_tile(0, 1, 3), Err(IntegrityError::LimitExceeded { kind: "merkle tile bytes", .. })));
}

fn assert_no_temp_files(dir: &std::path::Path) {
  let Ok(entries) = fs::read_dir(dir) else { return };
  for entry in entries.flatten() {
    let path = entry.path();
    let name = entry.file_name();
    assert!(!name.to_string_lossy().starts_with(".tmp."), "leaked temp file: {}", path.display());
    if entry.file_type().is_ok_and(|ft| ft.is_dir()) {
      assert_no_temp_files(&path);
    }
  }
}

#[cfg(unix)]
#[test]
fn posix_tile_store_rejects_symlinked_root_parent_dir_and_pruning_symlinks() {
  use std::os::unix::fs::symlink;

  let outside = TempDir::new("tile-symlink-root-outside");
  let outside_dir = outside.path().join("external");
  fs::create_dir_all(&outside_dir).unwrap();
  let sentinel_partial = outside_dir.join("3");
  let sentinel_tmp = outside_dir.join(".tmp.1.0");
  fs::write(&sentinel_partial, b"keep-partial").unwrap();
  fs::write(&sentinel_tmp, b"keep-tmp").unwrap();

  let tmp = TempDir::new("tile-symlink-root-tests");

  // 1. Symlink at the store root itself must be rejected.
  let root_link = tmp.path().join("root-link");
  symlink(&outside_dir, &root_link).unwrap();
  assert!(matches!(PosixTileStore::new(&root_link), Err(IntegrityError::Io { .. })));

  // 2. Symlink at an intermediate ancestor of the store root must be rejected.
  let nested_under_link = root_link.join("nested/store");
  assert!(matches!(PosixTileStore::new(&nested_under_link), Err(IntegrityError::Io { .. })));
  assert!(!outside_dir.join("nested").exists());

  // 3. Dangling symlink at the store root must be rejected.
  let dangling_link = tmp.path().join("dangling-root");
  symlink(outside.path().join("does-not-exist"), &dangling_link).unwrap();
  assert!(matches!(PosixTileStore::new(&dangling_link), Err(IntegrityError::Io { .. })));

  // 4. Parent-dir (`..`) component in store root must be rejected.
  let parent_dir_root = tmp.path().join("sub/../escape");
  assert!(matches!(PosixTileStore::new(&parent_dir_root), Err(IntegrityError::Io { .. })));

  // 5. Partial-directory symlink must never be followed or have its contents deleted during NoOp pruning.
  let real_root = tmp.path().join("real-store");
  let store = PosixTileStore::new(&real_root).unwrap();
  let hashes = tile_hashes();
  store.write_tile(0, 6, &hashes).unwrap();
  let pdir_link = store.tile_path(0, 6, 3).unwrap().parent().unwrap().to_path_buf();
  symlink(&outside_dir, &pdir_link).unwrap();
  // Re-writing the identical full tile hits the NoOp + prune_superseded_partials path.
  store.write_tile(0, 6, &hashes).unwrap();
  assert!(sentinel_partial.exists());
  assert!(sentinel_tmp.exists());
  assert_no_temp_files(&real_root);
}

#[test]
fn posix_tile_store_write_tiles_cleans_all_staged_temps_on_errors() {
  let tmp = TempDir::new("tile-write-tiles-no-leaks");
  let store = Arc::new(PosixTileStore::new(tmp.path()).unwrap());
  let hashes_a = Arc::new(tile_hashes());
  let mut hashes_b_vec = tile_hashes();
  hashes_b_vec[0] = blake3_hash(b"diverging-tile-0");
  let hashes_b = Arc::new(hashes_b_vec);

  // 1. Multi-tile batch where levels 2 and 1 stage cleanly before level 0 fails prefix validation.
  store.write_tile(0, 10, &hashes_a[..2]).unwrap();
  let conflicting_batch =
    [TileWrite { level: 2, index: 10, hashes: &hashes_a[..2] }, TileWrite { level: 1, index: 10, hashes: &hashes_a[..2] }, TileWrite { level: 0, index: 10, hashes: &hashes_b[..4] }];
  assert!(matches!(store.write_tiles(&conflicting_batch), Err(IntegrityError::Io { .. })));
  assert_eq!(store.read_tile(2, 10, 2).unwrap(), None);
  assert_eq!(store.read_tile(1, 10, 2).unwrap(), None);
  assert_no_temp_files(tmp.path());

  // 2. Concurrent multi-tile prefix conflict under stripe locks (zero sleeps, Barrier-synchronized).
  for round in 0..8u64 {
    let base = 100 + round * 4;
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let (sa, sb, ha, hb, ba, bb) = (Arc::clone(&store), Arc::clone(&store), Arc::clone(&hashes_a), Arc::clone(&hashes_b), Arc::clone(&barrier), Arc::clone(&barrier));
    let ta = std::thread::spawn(move || {
      let batch = [
        TileWrite { level: 0, index: base, hashes: &ha[..4] },
        TileWrite { level: 0, index: base + 1, hashes: &ha[..4] },
        TileWrite { level: 0, index: base + 2, hashes: &ha[..4] },
        TileWrite { level: 0, index: base + 3, hashes: &ha[..4] },
      ];
      ba.wait();
      sa.write_tiles(&batch)
    });
    let tb = std::thread::spawn(move || {
      let batch = [
        TileWrite { level: 0, index: base, hashes: &hb[..4] },
        TileWrite { level: 0, index: base + 1, hashes: &hb[..4] },
        TileWrite { level: 0, index: base + 2, hashes: &hb[..4] },
        TileWrite { level: 0, index: base + 3, hashes: &hb[..4] },
      ];
      bb.wait();
      sb.write_tiles(&batch)
    });
    let (ra, rb) = (ta.join().unwrap(), tb.join().unwrap());
    assert!(ra.is_ok() ^ rb.is_ok(), "expected exactly one winner on round {round}: ra={ra:?}, rb={rb:?}");
    assert_no_temp_files(tmp.path());
  }

  // 3. Multi-tile batch encountering a planted symlink leaves zero staged temp files.
  #[cfg(unix)]
  {
    use std::os::unix::fs::symlink;
    let outside = TempDir::new("tile-batch-symlink-outside");
    let target = outside.path().join("outside-leaf");
    fs::write(&target, b"outside").unwrap();
    let link_path = store.tile_path(0, 501, TILE_WIDTH).unwrap();
    fs::create_dir_all(link_path.parent().unwrap()).unwrap();
    symlink(&target, &link_path).unwrap();

    let symlink_batch = [
      TileWrite { level: 2, index: 500, hashes: &hashes_a[..2] },
      TileWrite { level: 1, index: 500, hashes: &hashes_a[..2] },
      TileWrite { level: 0, index: 501, hashes: &hashes_a },
      TileWrite { level: 0, index: 502, hashes: &hashes_a[..3] },
    ];
    assert!(matches!(store.write_tiles(&symlink_batch), Err(IntegrityError::Io { .. })));
    assert_eq!(store.read_tile(2, 500, 2).unwrap(), None);
    assert_eq!(store.read_tile(1, 500, 2).unwrap(), None);
    assert_eq!(store.read_tile(0, 502, 3).unwrap(), None);
    assert_no_temp_files(tmp.path());
  }
}

#[test]
fn c2sp_data_tile_path_formatting_and_validation() {
  for (pfx, idx, w, expected) in [
    ("", 0, TILE_WIDTH, "tile/data/000"),
    ("", 0, 1, "tile/data/000.p/1"),
    ("", 1_234, 5, "tile/data/x001/234.p/5"),
    ("logs/prod", 1_234_567, TILE_WIDTH, "logs/prod/tile/data/x001/x234/567"),
    ("logs/prod///", 42, 255, "logs/prod/tile/data/042.p/255"),
    ("", u64::MAX, TILE_WIDTH, "tile/data/x018/x446/x744/x073/x709/x551/615"),
  ] {
    assert_eq!(format_data_tile_path(pfx, idx, w).unwrap(), expected);
  }
  assert!(matches!(format_data_tile_path("", 0, 0), Err(IntegrityError::InvalidLength { actual: 0, .. })));
  assert!(matches!(format_data_tile_path("", 0, TILE_WIDTH + 1), Err(IntegrityError::InvalidLength { actual: 257, .. })));
  for bad in ["..\\escape", "C:\\escape", "a//b", "./a", "a/.", "a\0b", "/", "../escape", "/abs"] {
    assert!(matches!(format_data_tile_path(bad, 0, 1), Err(IntegrityError::Serialization(_))));
  }
}

#[test]
fn data_tile_codec_roundtrip_and_bounded_limits() {
  let entries = sample_ledger_entries(TILE_WIDTH);
  for w in [1usize, 5, TILE_WIDTH] {
    let encoded = encode_data_tile(&entries[..w]).unwrap();
    assert_eq!(decode_data_tile(&encoded, w).unwrap(), entries[..w]);
    let wrong_w = if w == 1 { 2 } else { w - 1 };
    assert!(matches!(decode_data_tile(&encoded, wrong_w), Err(IntegrityError::InvalidLength { kind: "data tile entries", expected, actual }) if expected == wrong_w && actual == w));
    let mut with_trailing = encoded;
    with_trailing.push(0xAA);
    assert!(matches!(decode_data_tile(&with_trailing, w), Err(IntegrityError::Serialization(_))));
  }
  assert!(matches!(encode_data_tile(&[]), Err(IntegrityError::InvalidLength { actual: 0, .. })));
  let too_many = sample_ledger_entries(TILE_WIDTH + 1);
  assert!(matches!(encode_data_tile(&too_many), Err(IntegrityError::InvalidLength { actual: 257, .. })));

  let mut huge_kind = entries[0].clone();
  huge_kind.kind = "x".repeat(DEFAULT_LEDGER_MAX_KIND_BYTES + 1);
  assert!(matches!(encode_data_tile(&[huge_kind]), Err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", .. })));

  let oversized = vec![0u8; MAX_DATA_TILE_BYTES + 1];
  assert!(matches!(decode_data_tile(&oversized, 1), Err(IntegrityError::LimitExceeded { kind: "data tile bytes", .. })));

  // Forged varint claiming 257 entries (> TILE_WIDTH) must be rejected without allocating.
  let forged_count = [0x81u8, 0x02];
  assert!(matches!(decode_data_tile(&forged_count, 1), Err(IntegrityError::Serialization(_))));
}

#[test]
fn memory_tile_store_data_tiles_roundtrip_upgrades_and_immutability() {
  let store = MemoryTileStore::new();
  let entries = sample_ledger_entries(TILE_WIDTH);
  let sparse_idx = u64::MAX / 256;

  store.write_data_tile(sparse_idx, &entries[..5]).unwrap();
  assert_eq!(store.read_data_tile(sparse_idx, 1).unwrap().unwrap(), entries[..1]);
  assert_eq!(store.read_data_tile(sparse_idx, 5).unwrap().unwrap(), entries[..5]);
  assert_eq!(store.read_data_tile(sparse_idx, 6).unwrap(), None);

  store.write_data_tile(sparse_idx, &entries[..10]).unwrap();
  store.write_data_tile(sparse_idx, &entries[..5]).unwrap();
  assert_eq!(store.read_data_tile(sparse_idx, 10).unwrap().unwrap(), entries[..10]);

  let mut bad = entries[..5].to_vec();
  bad[2].kind = "diverging".into();
  assert!(matches!(store.write_data_tile(sparse_idx, &bad), Err(IntegrityError::Io { .. })));
  assert_eq!(store.read_data_tile(sparse_idx, 5).unwrap().unwrap(), entries[..5]);

  store.write_data_tile(sparse_idx, &entries).unwrap();
  store.write_data_tile(sparse_idx, &entries).unwrap();
  store.write_data_tile(sparse_idx, &entries[..5]).unwrap();
  assert_eq!(store.read_data_tile(sparse_idx, TILE_WIDTH).unwrap().unwrap(), entries);
  assert!(matches!(store.write_data_tile(sparse_idx, &bad), Err(IntegrityError::Io { .. })));

  // Atomic write_tiles_with_data rejects both if hash tile conflicts.
  let hashes = tile_hashes();
  store.write_tile(0, 7, &hashes[..3]).unwrap();
  let mut bad_hashes = hashes[..3].to_vec();
  bad_hashes[0] = blake3_hash(b"conflict");
  assert!(matches!(store.write_tiles_with_data(&[TileWrite { level: 0, index: 7, hashes: &bad_hashes }], Some((7, &entries[..3]))), Err(IntegrityError::Io { .. })));
  assert_eq!(store.read_data_tile(7, 3).unwrap(), None);
}

#[test]
fn posix_tile_store_data_tiles_roundtrip_upgrades_immutability_pruning_and_bounds() {
  let tmp = TempDir::new("posix-data-tiles");
  let store = PosixTileStore::with_prefix(tmp.path(), "audit/v1").unwrap();
  let entries = sample_ledger_entries(TILE_WIDTH);

  store.write_data_tile(0, &entries[..5]).unwrap();
  let wal = store.data_tile_wal_path(0).unwrap();
  assert!(wal.exists() && wal.ends_with("audit/v1/tile/data/000.p/wal"));
  assert_eq!(store.read_data_tile(0, 3).unwrap().unwrap(), entries[..3]);
  assert_eq!(store.read_data_tile(0, 5).unwrap().unwrap(), entries[..5]);
  assert_eq!(store.read_data_tile(0, 6).unwrap(), None);

  // Partial upgrade appends delta to WAL without creating legacy .p/<W> files.
  store.write_data_tile(0, &entries[..10]).unwrap();
  assert!(!store.data_tile_path(0, 5).unwrap().exists() && wal.exists());
  assert_eq!(store.read_data_tile(0, 5).unwrap().unwrap(), entries[..5]);
  assert_eq!(store.read_data_tile(0, 10).unwrap().unwrap(), entries[..10]);

  // Shorter matching prefix does not recreate legacy partial.
  store.write_data_tile(0, &entries[..5]).unwrap();
  assert!(!store.data_tile_path(0, 5).unwrap().exists());

  // Conflicting partial rejected.
  let mut bad = entries[..5].to_vec();
  bad[1].kind = "tampered-partial".into();
  assert!(matches!(store.write_data_tile(0, &bad), Err(IntegrityError::Io { .. })));

  // Stale temp file inside .p/ directory and WAL are cleaned on promotion to full tile.
  fs::write(wal.parent().unwrap().join(".tmp.999999.0"), b"stale-temp").unwrap();
  store.write_data_tile(0, &entries).unwrap();
  let full_path = store.data_tile_path(0, TILE_WIDTH).unwrap();
  assert!(full_path.exists() && full_path.ends_with("audit/v1/tile/data/000"));
  assert!(!wal.exists() && !wal.parent().unwrap().exists());
  assert_eq!(store.read_data_tile(0, TILE_WIDTH).unwrap().unwrap(), entries);
  assert_eq!(store.read_data_tile(0, 5).unwrap().unwrap(), entries[..5]);

  // Full tile is immutable.
  store.write_data_tile(0, &entries).unwrap();
  let mut tampered_full = entries.clone();
  tampered_full[0].kind = "tampered-full".into();
  assert!(matches!(store.write_data_tile(0, &tampered_full), Err(IntegrityError::Io { .. })));
  assert!(matches!(store.write_data_tile(0, &bad), Err(IntegrityError::Io { .. })));

  // Oversized file on disk is rejected with LimitExceeded.
  let oversized_path = store.data_tile_path(1, TILE_WIDTH).unwrap();
  fs::create_dir_all(oversized_path.parent().unwrap()).unwrap();
  fs::write(&oversized_path, vec![0u8; MAX_DATA_TILE_BYTES + 1]).unwrap();
  assert!(matches!(store.read_data_tile(1, TILE_WIDTH), Err(IntegrityError::LimitExceeded { kind: "data tile bytes", .. })));

  // Wrong entry count on disk is rejected with InvalidLength.
  let mismatch_path = store.data_tile_path(2, 5).unwrap();
  fs::create_dir_all(mismatch_path.parent().unwrap()).unwrap();
  fs::write(&mismatch_path, encode_data_tile(&entries[..3]).unwrap()).unwrap();
  assert!(matches!(store.read_data_tile(2, 5), Err(IntegrityError::InvalidLength { kind: "data tile entries", expected: 5, actual: 3 })));
}

#[test]
fn integrity_ledger_eviction_and_hash_verified_recovery_with_memory_and_posix_stores() {
  let limits = LedgerLimits { max_entries: 16, ..LedgerLimits::default() };
  let total = 300u64;

  // 1. In-memory built-in tile store (`with_memory_tile_store`) and external `MemoryTileStore`.
  let mem_ext = Arc::new(MemoryTileStore::new());
  let mut mem_builtin = IntegrityLedger::with_memory_tile_store(limits);
  let mut mem_attached = IntegrityLedger::with_tile_store(limits, Arc::clone(&mem_ext) as Arc<dyn MerkleTileStore>);
  let tmp = TempDir::new("ledger-data-recovery");
  let posix = Arc::new(PosixTileStore::with_prefix(tmp.path(), "prod/v1").unwrap());
  let mut posix_ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&posix) as Arc<dyn MerkleTileStore>);

  let mut expected_entries = Vec::with_capacity(total as usize);
  for i in 0..total {
    let kind = format!("audit-{i}");
    let payload = blake3_hash(&i.to_le_bytes());
    let e1 = mem_builtin.append(&kind, payload).unwrap().clone();
    let e2 = mem_attached.append(&kind, payload).unwrap().clone();
    let e3 = posix_ledger.append(&kind, payload).unwrap().clone();
    assert_eq!(e1, e2);
    assert_eq!(e1, e3);
    expected_entries.push(e1);
  }
  assert_eq!(posix_ledger.evicted_count(), total - 16);
  assert!(posix_ledger.get(0).is_none());
  assert!(posix_ledger.get(total - 17).is_none());
  assert!(posix_ledger.get(total - 16).is_some());

  for seq in 0..total {
    let exp = &expected_entries[seq as usize];
    assert_eq!(mem_builtin.get_verified(seq).unwrap().as_ref(), Some(exp));
    assert_eq!(mem_attached.get_verified(seq).unwrap().as_ref(), Some(exp));
    assert_eq!(posix_ledger.get_verified(seq).unwrap().as_ref(), Some(exp));
  }
  assert_eq!(posix_ledger.get_verified(total).unwrap(), None);

  // 2. External auditor verification: decode full C2SP data tile from disk and partial tile via store, matching leaf hashes.
  let raw_full = fs::read(posix.data_tile_path(0, TILE_WIDTH).unwrap()).unwrap();
  let decoded_full = decode_data_tile(&raw_full, TILE_WIDTH).unwrap();
  let level0_full = posix.read_tile(0, 0, TILE_WIDTH).unwrap().unwrap();
  assert_eq!(decoded_full.len(), level0_full.len());
  for (entry, &leaf_hash) in decoded_full.iter().zip(&level0_full) {
    assert_eq!(merkle_leaf_hash(&entry.entry_hash), leaf_hash);
  }
  let partial_w = (total as usize) - TILE_WIDTH;
  let decoded_partial = posix.read_data_tile(1, partial_w).unwrap().unwrap();
  let level0_partial = posix.read_tile(0, 1, partial_w).unwrap().unwrap();
  assert_eq!(decoded_partial.len(), level0_partial.len());
  for (entry, &leaf_hash) in decoded_partial.iter().zip(&level0_partial) {
    assert_eq!(merkle_leaf_hash(&entry.entry_hash), leaf_hash);
  }

  // 3. Reload from postcard + reattach PosixTileStore, recover evicted entries, and continue appending.
  let wire = posix_ledger.to_postcard().unwrap();
  drop((posix_ledger, posix));
  let reopened = Arc::new(PosixTileStore::with_prefix(tmp.path(), "prod/v1").unwrap());
  let mut reloaded = IntegrityLedger::from_postcard_verified_with_tile_store(&wire, limits, Arc::clone(&reopened) as Arc<dyn MerkleTileStore>).unwrap();
  for seq in [0u64, 1, 127, 255, 256, 283, 284, 299] {
    assert_eq!(reloaded.get_verified(seq).unwrap().as_ref(), Some(&expected_entries[seq as usize]));
  }
  for i in total..520u64 {
    expected_entries.push(reloaded.append(format!("audit-{i}"), blake3_hash(&i.to_le_bytes())).unwrap().clone());
  }
  assert!(reopened.data_tile_path(1, TILE_WIDTH).unwrap().exists());
  assert!(reopened.data_tile_wal_path(2).unwrap().exists());
  for seq in [0u64, 255, 256, 300, 511, 512, 519] {
    assert_eq!(reloaded.get_verified(seq).unwrap().as_ref(), Some(&expected_entries[seq as usize]));
  }

  // 4. Tamper detection on disk: modified kind, forged self-consistent entry, and wrong seq.
  let data_tile_0 = reopened.data_tile_path(0, TILE_WIDTH).unwrap();
  let original_bytes = fs::read(&data_tile_0).unwrap();

  let mut tampered_kind = expected_entries[..TILE_WIDTH].to_vec();
  tampered_kind[0].kind = "corrupted-kind".into();
  fs::write(&data_tile_0, encode_data_tile(&tampered_kind).unwrap()).unwrap();
  assert!(matches!(reloaded.get_verified(0), Err(IntegrityError::EntryHashMismatch { index: 0, .. })));

  let mut forged_ledger = IntegrityLedger::new();
  let forged_entry = forged_ledger.append("forged-kind", blake3_hash(b"forged")).unwrap().clone();
  let mut tampered_forged = expected_entries[..TILE_WIDTH].to_vec();
  tampered_forged[0] = forged_entry;
  fs::write(&data_tile_0, encode_data_tile(&tampered_forged).unwrap()).unwrap();
  assert!(matches!(reloaded.get_verified(0), Err(IntegrityError::DigestMismatch { .. })));

  let mut tampered_seq = expected_entries[..TILE_WIDTH].to_vec();
  tampered_seq[0] = expected_entries[1].clone();
  fs::write(&data_tile_0, encode_data_tile(&tampered_seq).unwrap()).unwrap();
  assert!(matches!(reloaded.get_verified(0), Err(IntegrityError::SequenceMismatch { index: 0, expected: 0, actual: 1 })));

  fs::write(&data_tile_0, original_bytes).unwrap();
  assert_eq!(reloaded.get_verified(0).unwrap().as_ref(), Some(&expected_entries[0]));

  // 5. Custom hash-only MerkleTileStore remains compatible via default data-tile methods.
  let hash_only = Arc::new(CountingTileStore::new());
  let mut hash_only_ledger = IntegrityLedger::with_tile_store(limits, hash_only);
  for i in 0..260u64 {
    hash_only_ledger.append("ho", blake3_hash(&i.to_le_bytes())).unwrap();
  }
  assert_eq!(hash_only_ledger.get_verified(0).unwrap(), None);
  assert_eq!(hash_only_ledger.get_verified(259).unwrap().unwrap().seq, 259);
}

#[test]
#[ignore = "worker invoked by posix_tile_store_multiprocess_tests"]
fn posix_tile_store_multiprocess_worker() {
  use std::io::{self, Read as _, Write as _};

  let Ok(dir) = std::env::var("CORDIS_TILE_MP_DIR") else { return };
  let prefix = std::env::var("CORDIS_TILE_MP_PREFIX").unwrap_or_default();
  let mode = std::env::var("CORDIS_TILE_MP_MODE").unwrap_or_else(|_| "conflict".into());
  let fork = std::env::var("CORDIS_TILE_MP_FORK").unwrap_or_else(|_| "a".into());
  let width: usize = std::env::var("CORDIS_TILE_MP_WIDTH").ok().and_then(|s| s.parse().ok()).unwrap_or(16);

  let mut ledger = IntegrityLedger::new();
  let mut entries = Vec::with_capacity(width);
  let mut hashes = Vec::with_capacity(width);
  for i in 0..width as u64 {
    let e = ledger.append(format!("mp-{fork}-{i}"), blake3_hash(format!("{fork}-{i}").as_bytes())).unwrap().clone();
    hashes.push(merkle_leaf_hash(&e.entry_hash));
    entries.push(e);
  }

  let store = PosixTileStore::with_prefix(&dir, &prefix).unwrap();
  let mut stdout = io::stdout().lock();
  writeln!(stdout, "READY").unwrap();
  stdout.flush().unwrap();
  let mut go = Vec::new();
  let _ = io::stdin().read_to_end(&mut go);

  let res = match mode.as_str() {
    "conflict" | "promote" => store.write_tiles_with_data(&[TileWrite { level: 0, index: 0, hashes: &hashes }], Some((0, &entries))),
    other => panic!("unknown worker mode: {other}"),
  };
  let status = match res {
    Ok(()) => "OK",
    Err(IntegrityError::Io { .. }) => "IO_ERR",
    Err(other) => panic!("unexpected error from PosixTileStore worker: {other:?}"),
  };
  writeln!(stdout, "STATUS:{status}").unwrap();
  stdout.flush().unwrap();
}

fn run_tile_mp_workers(dir: &std::path::Path, prefix: &str, mode: &str, specs: &[(&str, usize)]) -> Vec<String> {
  use std::io::{BufRead as _, BufReader};
  use std::process::{Command, Stdio};

  let exe = std::env::current_exe().unwrap();
  let (mut children, mut stdins, mut stdouts) = (Vec::new(), Vec::new(), Vec::new());
  for &(fork, width) in specs {
    let mut child = Command::new(&exe)
      .args(["--exact", "tile_store::posix_tile_store_multiprocess_worker", "--ignored", "--nocapture"])
      .env("CORDIS_TILE_MP_DIR", dir)
      .env("CORDIS_TILE_MP_PREFIX", prefix)
      .env("CORDIS_TILE_MP_MODE", mode)
      .env("CORDIS_TILE_MP_FORK", fork)
      .env("CORDIS_TILE_MP_WIDTH", width.to_string())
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
      assert!(n > 0, "tile worker exited before READY");
      if line.trim() == "READY" {
        break;
      }
    }
    stdins.push(stdin);
    stdouts.push(reader);
    children.push(child);
  }
  drop(stdins);

  let mut outcomes = Vec::with_capacity(children.len());
  for (mut child, mut reader) in children.into_iter().zip(stdouts) {
    let mut status = None;
    let mut line = String::new();
    while reader.read_line(&mut line).unwrap() > 0 {
      if let Some(rest) = line.trim().strip_prefix("STATUS:") {
        status = Some(rest.to_owned());
      }
      line.clear();
    }
    let exit = child.wait().unwrap();
    assert!(exit.success(), "tile worker failed with {exit}");
    outcomes.push(status.expect("tile worker must emit STATUS:<val>"));
  }
  outcomes
}

#[test]
fn posix_tile_store_multiprocess_conflict_and_promotion_convergence() {
  // 1. Conflicting same-width writes across 4 OS processes: one fork wins, conflicting fork gets IntegrityError::Io.
  let tmp_conflict = TempDir::new("tile-mp-conflict");
  let outcomes = run_tile_mp_workers(tmp_conflict.path(), "mp/v1", "conflict", &[("a", 16), ("b", 16), ("a", 16), ("b", 16)]);
  assert_eq!(outcomes.iter().filter(|s| s.as_str() == "OK").count(), 2, "expected winning fork processes to succeed: {outcomes:?}");
  assert_eq!(outcomes.iter().filter(|s| s.as_str() == "IO_ERR").count(), 2, "expected conflicting fork processes to return Io error: {outcomes:?}");
  assert_eq!(outcomes[0], outcomes[2], "same-fork writers must agree on outcome: {outcomes:?}");
  assert_eq!(outcomes[1], outcomes[3], "same-fork writers must agree on outcome: {outcomes:?}");
  assert_ne!(outcomes[0], outcomes[1], "opposite forks must not both succeed: {outcomes:?}");

  let store = PosixTileStore::with_prefix(tmp_conflict.path(), "mp/v1").unwrap();
  let winning_fork = if outcomes[0] == "OK" { "a" } else { "b" };
  let mut expected_ledger = IntegrityLedger::new();
  let mut expected_entries = Vec::with_capacity(16);
  let mut expected_hashes = Vec::with_capacity(16);
  for i in 0..16u64 {
    let e = expected_ledger.append(format!("mp-{winning_fork}-{i}"), blake3_hash(format!("{winning_fork}-{i}").as_bytes())).unwrap().clone();
    expected_hashes.push(merkle_leaf_hash(&e.entry_hash));
    expected_entries.push(e);
  }
  assert_eq!(store.read_tile(0, 0, 16).unwrap().as_deref(), Some(expected_hashes.as_slice()));
  assert_eq!(store.read_data_tile(0, 16).unwrap().as_deref(), Some(expected_entries.as_slice()));

  // 2. Compatible partial and full promotions across 4 OS processes converge to the full tile without data loss.
  let tmp_promote = TempDir::new("tile-mp-promote");
  let promote_outcomes = run_tile_mp_workers(tmp_promote.path(), "mp/v1", "promote", &[("c", 16), ("c", 64), ("c", 128), ("c", TILE_WIDTH)]);
  assert!(promote_outcomes.iter().all(|s| s == "OK"), "all compatible promotions must succeed: {promote_outcomes:?}");

  let pstore = PosixTileStore::with_prefix(tmp_promote.path(), "mp/v1").unwrap();
  let mut full_ledger = IntegrityLedger::new();
  let mut full_entries = Vec::with_capacity(TILE_WIDTH);
  let mut full_hashes = Vec::with_capacity(TILE_WIDTH);
  for i in 0..TILE_WIDTH as u64 {
    let e = full_ledger.append(format!("mp-c-{i}"), blake3_hash(format!("c-{i}").as_bytes())).unwrap().clone();
    full_hashes.push(merkle_leaf_hash(&e.entry_hash));
    full_entries.push(e);
  }
  assert!(pstore.tile_path(0, 0, TILE_WIDTH).unwrap().exists());
  assert!(pstore.data_tile_path(0, TILE_WIDTH).unwrap().exists());
  assert!(!pstore.tile_path(0, 0, 16).unwrap().parent().unwrap().exists());
  assert!(!pstore.data_tile_path(0, 16).unwrap().parent().unwrap().exists());
  assert_eq!(pstore.read_tile(0, 0, TILE_WIDTH).unwrap().as_deref(), Some(full_hashes.as_slice()));
  assert_eq!(pstore.read_data_tile(0, TILE_WIDTH).unwrap().as_deref(), Some(full_entries.as_slice()));

  // 3. Planted symlink at the prefix write lock file is rejected without touching external target.
  #[cfg(unix)]
  {
    use std::os::unix::fs::symlink;
    let tmp_sym = TempDir::new("tile-lock-symlink");
    let outside = TempDir::new("tile-lock-outside");
    let target = outside.path().join("lock-target.txt");
    fs::write(&target, b"do-not-touch").unwrap();
    let store_sym = PosixTileStore::with_prefix(tmp_sym.path(), "sym/v1").unwrap();
    fs::create_dir_all(tmp_sym.path().join("sym/v1")).unwrap();
    symlink(&target, tmp_sym.path().join("sym/v1/.write.lock")).unwrap();
    assert!(matches!(store_sym.write_tile(0, 0, &full_hashes[..1]), Err(IntegrityError::Io { .. })));
    assert_eq!(fs::read(&target).unwrap(), b"do-not-touch");
  }
}

#[test]
fn incremental_tile_append_correctness_error_recovery_and_corrupt_prefix_rejection() {
  let limits = LedgerLimits { max_entries: 16, ..LedgerLimits::default() };

  // 1. Byte-for-byte C2SP postcard equivalence across 127->128 varint transition and 255->256 rollover.
  let tmp = TempDir::new("inc-append-correctness");
  let posix = Arc::new(PosixTileStore::with_prefix(tmp.path(), "inc/v1").unwrap());
  let mem = Arc::new(MemoryTileStore::new());
  let mut posix_ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&posix) as Arc<dyn MerkleTileStore>);
  let mut mem_ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&mem) as Arc<dyn MerkleTileStore>);
  let mut entries = Vec::with_capacity(260);

  for i in 0..260u64 {
    let kind = format!("inc-entry-{i:03}");
    let payload = blake3_hash(&i.to_le_bytes());
    let ep = posix_ledger.append(&kind, payload).unwrap().clone();
    let em = mem_ledger.append(&kind, payload).unwrap().clone();
    assert_eq!(ep, em);
    entries.push(ep);

    let width = ((i & 0xFF) as usize) + 1;
    let tile_idx = i >> 8;
    if matches!(width, 1 | 127 | 128 | 255 | 256) || i == 259 {
      let start = (tile_idx as usize) * TILE_WIDTH;
      if width == TILE_WIDTH {
        let disk_bytes = fs::read(posix.data_tile_path(tile_idx, width).unwrap()).unwrap();
        assert_eq!(disk_bytes, encode_data_tile(&entries[start..start + width]).unwrap());
      } else {
        assert_eq!(posix.read_data_tile(tile_idx, width).unwrap().as_deref(), Some(&entries[start..start + width]));
      }
      assert_eq!(mem.read_data_tile(tile_idx, width).unwrap().as_deref(), Some(&entries[start..start + width]));
    }
  }
  assert_eq!(posix_ledger.merkle_root(), mem_ledger.merkle_root());
  for seq in [0u64, 126, 127, 128, 254, 255, 256, 259] {
    assert_eq!(posix_ledger.get_verified(seq).unwrap().as_ref(), Some(&entries[seq as usize]));
    assert_eq!(mem_ledger.get_verified(seq).unwrap().as_ref(), Some(&entries[seq as usize]));
  }

  // 2. Direct append_tiles_with_data validation, concurrent advancement fallback on MemoryTileStore and PosixTileStore, and custom store default.
  let leaves: Vec<Blake3Hash> = entries[..4].iter().map(|e| merkle_leaf_hash(&e.entry_hash)).collect();
  let mut diverging = entries[0].clone();
  diverging.kind = "diverging-entry".into();
  let diverging_leaf = blake3_hash(b"diverging-leaf");

  let assert_append_and_concurrent_fallback = |store: &dyn MerkleTileStore| {
    // Mismatched prior_width rejected with InvalidLength.
    assert!(matches!(
      store.append_tiles_with_data(&[TileAppend::new(0, 0, 1, leaves[0], &leaves[..1])], None),
      Err(IntegrityError::InvalidLength { kind: "merkle tile width", expected: 2, actual: 1 })
    ));
    assert!(matches!(
      store.append_tiles_with_data(&[], Some(DataTileAppend::new(0, 1, &entries[0], &entries[..1], None))),
      Err(IntegrityError::InvalidLength { kind: "data tile entries", expected: 2, actual: 1 })
    ));
    // Mismatched trailing hash or entry rejected with Serialization.
    assert!(matches!(store.append_tiles_with_data(&[TileAppend::new(0, 0, 0, leaves[1], &leaves[..1])], None), Err(IntegrityError::Serialization(_))));
    assert!(matches!(store.append_tiles_with_data(&[], Some(DataTileAppend::new(0, 0, &entries[1], &entries[..1], None))), Err(IntegrityError::Serialization(_))));

    // Normal incremental appends advance cleanly to width 2.
    store.append_tiles_with_data(&[TileAppend::new(0, 0, 0, leaves[0], &leaves[..1])], Some(DataTileAppend::new(0, 0, &entries[0], &entries[..1], None))).unwrap();
    store.append_tiles_with_data(&[TileAppend::new(0, 0, 1, leaves[1], &leaves[..2])], Some(DataTileAppend::new(0, 1, &entries[1], &entries[..2], None))).unwrap();

    // Skewed concurrent advancement: hash tile already advanced to width 3 while data tile is at width 2.
    // Fallback path reconciles existing_len != prior_width, preserving width-3 hash tile and advancing data tile to width 3.
    store.write_tile(0, 0, &leaves[..3]).unwrap();
    store.append_tiles_with_data(&[TileAppend::new(0, 0, 2, leaves[2], &leaves[..3])], Some(DataTileAppend::new(0, 2, &entries[2], &entries[..3], None))).unwrap();
    assert_eq!(store.read_tile(0, 0, 3).unwrap().as_deref(), Some(&leaves[..3]));
    assert_eq!(store.read_data_tile(0, 3).unwrap().as_deref(), Some(&entries[..3]));

    // Stale concurrent writers with compatible prefixes succeed without regressing the width-3 tiles.
    store.append_tiles_with_data(&[TileAppend::new(0, 0, 0, leaves[0], &leaves[..1])], Some(DataTileAppend::new(0, 0, &entries[0], &entries[..1], None))).unwrap();
    store.append_tiles_with_data(&[TileAppend::new(0, 0, 1, leaves[1], &leaves[..2])], Some(DataTileAppend::new(0, 1, &entries[1], &entries[..2], None))).unwrap();
    assert_eq!(store.read_tile(0, 0, 3).unwrap().as_deref(), Some(&leaves[..3]));
    assert_eq!(store.read_data_tile(0, 3).unwrap().as_deref(), Some(&entries[..3]));

    // Diverging stale hash or data writes fail with Io and leave width-3 tiles intact.
    assert!(matches!(store.append_tiles_with_data(&[TileAppend::new(0, 0, 0, diverging_leaf, &[diverging_leaf])], None), Err(IntegrityError::Io { .. })));
    assert!(matches!(store.append_tiles_with_data(&[], Some(DataTileAppend::new(0, 0, &diverging, std::slice::from_ref(&diverging), None))), Err(IntegrityError::Io { .. })));
    assert_eq!(store.read_tile(0, 0, 3).unwrap().as_deref(), Some(&leaves[..3]));
    assert_eq!(store.read_data_tile(0, 3).unwrap().as_deref(), Some(&entries[..3]));
  };

  assert_append_and_concurrent_fallback(&MemoryTileStore::new());
  let tmp_concurrent = TempDir::new("inc-append-concurrent-posix");
  let concurrent_posix = PosixTileStore::with_prefix(tmp_concurrent.path(), "conc/v1").unwrap();
  assert_append_and_concurrent_fallback(&concurrent_posix);

  // Custom MerkleTileStore relying on the trait's default append_tiles_with_data method.
  struct DefaultAppendStore {
    inner: MemoryTileStore,
    write_batch_calls: AtomicUsize,
  }
  impl MerkleTileStore for DefaultAppendStore {
    fn read_tile(&self, level: u8, index: u64, width: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError> {
      self.inner.read_tile(level, index, width)
    }
    fn write_tile(&self, level: u8, index: u64, hashes: &[Blake3Hash]) -> Result<(), IntegrityError> {
      self.inner.write_tile(level, index, hashes)
    }
    fn read_data_tile(&self, index: u64, width: usize) -> Result<Option<Vec<LedgerEntry>>, IntegrityError> {
      self.inner.read_data_tile(index, width)
    }
    fn write_data_tile(&self, index: u64, entries: &[LedgerEntry]) -> Result<(), IntegrityError> {
      self.inner.write_data_tile(index, entries)
    }
    fn write_tiles_with_data(&self, batch: &[TileWrite<'_>], data_tile: Option<(u64, &[LedgerEntry])>) -> Result<(), IntegrityError> {
      self.write_batch_calls.fetch_add(1, Ordering::Relaxed);
      self.inner.write_tiles_with_data(batch, data_tile)
    }
  }
  let default_store = Arc::new(DefaultAppendStore { inner: MemoryTileStore::new(), write_batch_calls: AtomicUsize::new(0) });
  default_store.append_tiles_with_data(&[TileAppend::new(0, 0, 0, leaves[0], &leaves[..1])], Some(DataTileAppend::new(0, 0, &entries[0], &entries[..1], None))).unwrap();
  assert_eq!(default_store.write_batch_calls.load(Ordering::Relaxed), 1);
  assert_eq!(default_store.read_tile(0, 0, 1).unwrap().as_deref(), Some(&leaves[..1]));
  assert_eq!(default_store.read_data_tile(0, 1).unwrap().as_deref(), Some(&entries[..1]));

  let custom_store = Arc::new(DefaultAppendStore { inner: MemoryTileStore::new(), write_batch_calls: AtomicUsize::new(0) });
  let mut custom_ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&custom_store) as Arc<dyn MerkleTileStore>);
  for i in 0..20u64 {
    let ep = custom_ledger.append(format!("inc-entry-{i:03}"), blake3_hash(&i.to_le_bytes())).unwrap().clone();
    assert_eq!(ep, entries[i as usize]);
  }
  assert_eq!(custom_store.write_batch_calls.load(Ordering::Relaxed), 20);
  for seq in [0u64, 1, 15, 16, 19] {
    assert_eq!(custom_ledger.get_verified(seq).unwrap().as_ref(), Some(&entries[seq as usize]));
  }
  assert_eq!(custom_ledger.merkle_root(), tile_merkle_root(custom_store.as_ref(), 20).unwrap());

  // 3. Corrupt-prefix rejection on PosixTileStore preserves exact IntegrityError variants and resets active buffer for clean retry.
  let tmp_corrupt = TempDir::new("inc-append-corrupt-prefix");
  let corrupt_posix = Arc::new(PosixTileStore::new(tmp_corrupt.path()).unwrap());
  let data_reads = Arc::new(AtomicUsize::new(0));
  struct DataReadCountingProxy {
    inner: Arc<PosixTileStore>,
    data_reads: Arc<AtomicUsize>,
  }
  impl MerkleTileStore for DataReadCountingProxy {
    fn read_tile(&self, level: u8, index: u64, width: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError> {
      self.inner.read_tile(level, index, width)
    }
    fn write_tile(&self, level: u8, index: u64, hashes: &[Blake3Hash]) -> Result<(), IntegrityError> {
      self.inner.write_tile(level, index, hashes)
    }
    fn read_data_tile(&self, index: u64, width: usize) -> Result<Option<Vec<LedgerEntry>>, IntegrityError> {
      self.data_reads.fetch_add(1, Ordering::Relaxed);
      self.inner.read_data_tile(index, width)
    }
    fn write_data_tile(&self, index: u64, entries: &[LedgerEntry]) -> Result<(), IntegrityError> {
      self.inner.write_data_tile(index, entries)
    }
    fn write_tiles_with_data(&self, batch: &[TileWrite<'_>], data_tile: Option<(u64, &[LedgerEntry])>) -> Result<(), IntegrityError> {
      self.inner.write_tiles_with_data(batch, data_tile)
    }
    fn append_tiles_with_data(&self, batch: &[TileAppend<'_>], data_tile: Option<DataTileAppend<'_>>) -> Result<(), IntegrityError> {
      self.inner.append_tiles_with_data(batch, data_tile)
    }
  }
  let proxy = Arc::new(DataReadCountingProxy { inner: Arc::clone(&corrupt_posix), data_reads: Arc::clone(&data_reads) });
  let mut ledger = IntegrityLedger::with_tile_store(limits, proxy as Arc<dyn MerkleTileStore>);
  let mut clean_entries = Vec::new();
  for i in 0..5u64 {
    clean_entries.push(ledger.append(format!("ok-{i}"), blake3_hash(&i.to_le_bytes())).unwrap().clone());
  }
  assert_eq!(data_reads.load(Ordering::Relaxed), 0);

  // Replace WAL with a legacy .p/5 file and advance the store generation via a second handle
  // so corrupt_posix invalidates its in-memory active index while ledger retains clean_entries.
  let wal5 = corrupt_posix.data_tile_wal_path(0).unwrap();
  fs::remove_file(&wal5).unwrap();
  let p5 = corrupt_posix.data_tile_path(0, 5).unwrap();
  let original_p5 = encode_data_tile(&clean_entries).unwrap();
  fs::write(&p5, &original_p5).unwrap();
  PosixTileStore::new(tmp_corrupt.path()).unwrap().write_tile(0, 999, &[blake3_hash(b"gen-bump")]).unwrap();

  // (a) Tampered content (same byte length, valid postcard) -> IntegrityError::Io.
  let mut tampered_entries = clean_entries.clone();
  tampered_entries[2].kind = "xx-2".into();
  fs::write(&p5, encode_data_tile(&tampered_entries).unwrap()).unwrap();
  assert!(matches!(ledger.append("ok-5", blake3_hash(b"5-a")), Err(IntegrityError::Io { .. })));
  assert_eq!(ledger.total_count(), 5);

  // (b) Wrong entry count on disk -> IntegrityError::InvalidLength.
  fs::write(&p5, encode_data_tile(&clean_entries[..3]).unwrap()).unwrap();
  assert!(matches!(ledger.append("ok-5", blake3_hash(b"5-b")), Err(IntegrityError::InvalidLength { kind: "data tile entries", expected: 5, actual: 3 })));
  assert_eq!(ledger.total_count(), 5);

  // (c) Oversized file on disk -> IntegrityError::LimitExceeded.
  fs::write(&p5, vec![0u8; MAX_DATA_TILE_BYTES + 1]).unwrap();
  assert!(matches!(ledger.append("ok-5", blake3_hash(b"5-c")), Err(IntegrityError::LimitExceeded { kind: "data tile bytes", .. })));
  assert_eq!(ledger.total_count(), 5);

  // (d) Corrupt postcard bytes on disk -> IntegrityError::Serialization.
  fs::write(&p5, [0x05u8, 0xFF]).unwrap();
  assert!(matches!(ledger.append("ok-5", blake3_hash(b"5-d")), Err(IntegrityError::Serialization(_))));
  assert_eq!(ledger.total_count(), 5);

  // (e) Restore valid prefix; active buffer was reset on error so retry reloads via read_data_tile and succeeds.
  fs::write(&p5, &original_p5).unwrap();
  let reads_before = data_reads.load(Ordering::Relaxed);
  let e5 = ledger.append("ok-5", blake3_hash(b"5-final")).unwrap().clone();
  clean_entries.push(e5);
  assert!(data_reads.load(Ordering::Relaxed) > reads_before);
  assert_eq!(ledger.total_count(), 6);
  assert_eq!(corrupt_posix.read_data_tile(0, 6).unwrap().as_deref(), Some(clean_entries.as_slice()));
}

#[test]
fn get_verified_rejects_forged_evicted_entries_via_merkle_inclusion() {
  let limits = LedgerLimits { max_entries: 16, ..LedgerLimits::default() };
  let tmp = TempDir::new("forged-evicted-reads");
  let posix = Arc::new(PosixTileStore::new(tmp.path()).unwrap());
  let mem = Arc::new(MemoryTileStore::new());
  let mut posix_ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&posix) as Arc<dyn MerkleTileStore>);
  let mut mem_ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&mem) as Arc<dyn MerkleTileStore>);
  let total = 600u64;
  let mut entries = Vec::with_capacity(total as usize);

  for i in 0..total {
    let payload = blake3_hash(&i.to_le_bytes());
    let ep = posix_ledger.append(format!("e-{i}"), payload).unwrap().clone();
    let em = mem_ledger.append(format!("e-{i}"), payload).unwrap().clone();
    assert_eq!(ep, em);
    entries.push(ep);
  }
  let wire = posix_ledger.to_postcard().unwrap();

  // Valid evicted reads and Ok(None) boundaries on both stores.
  for seq in [0u64, 127, 255, 256, 511, 599] {
    assert_eq!(posix_ledger.get_verified(seq).unwrap().as_ref(), Some(&entries[seq as usize]));
    assert_eq!(mem_ledger.get_verified(seq).unwrap().as_ref(), Some(&entries[seq as usize]));
  }
  assert_eq!(posix_ledger.get_verified(total).unwrap(), None);
  let untiled = IntegrityLedger::from_postcard_verified_with_limits(&wire, limits).unwrap();
  assert_eq!(untiled.get_verified(0).unwrap(), None);

  // Construct a self-consistent forged entry at seq 0 with a matching forged level-0 leaf hash.
  let mut forge_ledger = IntegrityLedger::new();
  let forged_entry = forge_ledger.append("forged-0", blake3_hash(b"forged-payload")).unwrap().clone();
  assert_eq!(forged_entry.seq, 0);
  let forged_leaf = merkle_leaf_hash(&forged_entry.entry_hash);

  let data_path = posix.data_tile_path(0, TILE_WIDTH).unwrap();
  let leaf_path = posix.tile_path(0, 0, TILE_WIDTH).unwrap();
  let lvl1_wal_path = posix.tile_wal_path(1, 0).unwrap();
  let lvl1_legacy_path = posix.tile_path(1, 0, 2).unwrap();
  let orig_data = fs::read(&data_path).unwrap();
  let orig_leaf = fs::read(&leaf_path).unwrap();
  let orig_lvl1_wal = fs::read(&lvl1_wal_path).unwrap();
  let orig_lvl1_hashes = posix.read_tile(1, 0, 2).unwrap().unwrap();

  let mut forged_data = entries[..TILE_WIDTH].to_vec();
  forged_data[0] = forged_entry;
  let forged_data_bytes = encode_data_tile(&forged_data).unwrap();
  let mut forged_leaf_bytes = orig_leaf.clone();
  forged_leaf_bytes[..TILE_HASH_LEN].copy_from_slice(forged_leaf.as_bytes());

  // 1. Pre-attach tampering: attach_tile_store checks O(log N) peak (level 1), get_verified rejects forged leaf.
  fs::write(&data_path, &forged_data_bytes).unwrap();
  fs::write(&leaf_path, &forged_leaf_bytes).unwrap();
  let pre_tampered = IntegrityLedger::from_postcard_verified_with_tile_store(&wire, limits, Arc::clone(&posix) as Arc<dyn MerkleTileStore>).unwrap();
  assert!(matches!(pre_tampered.get_verified(0), Err(IntegrityError::DigestMismatch { .. })));
  assert!(matches!(pre_tampered.get_verified(1), Err(IntegrityError::DigestMismatch { .. })));
  assert_eq!(pre_tampered.get_verified(256).unwrap().as_ref(), Some(&entries[256]));

  // 2. Post-attach tampering of tile/data/000 + tile/0/000 and higher-level tile/1/000.p/2.
  fs::write(&data_path, &orig_data).unwrap();
  fs::write(&leaf_path, &orig_leaf).unwrap();
  let attached = IntegrityLedger::from_postcard_verified_with_tile_store(&wire, limits, Arc::clone(&posix) as Arc<dyn MerkleTileStore>).unwrap();
  assert_eq!(attached.get_verified(0).unwrap().as_ref(), Some(&entries[0]));

  fs::write(&data_path, &forged_data_bytes).unwrap();
  fs::write(&leaf_path, &forged_leaf_bytes).unwrap();
  assert!(matches!(attached.get_verified(0), Err(IntegrityError::DigestMismatch { .. })));

  fs::write(&data_path, &orig_data).unwrap();
  fs::write(&leaf_path, &orig_leaf).unwrap();
  fs::remove_file(&lvl1_wal_path).unwrap();
  let mut tampered_lvl1 = Vec::with_capacity(2 * TILE_HASH_LEN);
  tampered_lvl1.extend_from_slice(blake3_hash(b"tampered-lvl1").as_bytes());
  tampered_lvl1.extend_from_slice(orig_lvl1_hashes[1].as_bytes());
  fs::write(&lvl1_legacy_path, &tampered_lvl1).unwrap();
  assert!(matches!(attached.get_verified(256), Err(IntegrityError::DigestMismatch { .. })));

  fs::remove_file(&lvl1_legacy_path).unwrap();
  fs::write(&lvl1_wal_path, &orig_lvl1_wal).unwrap();
  assert_eq!(attached.get_verified(256).unwrap().as_ref(), Some(&entries[256]));
}

#[test]
fn memory_tile_store_append_fast_path_rejects_conflicting_prefixes() {
  let mut ledger = IntegrityLedger::new();
  let entries: Vec<_> = (0..3u64).map(|i| ledger.append(format!("m-{i}"), blake3_hash(&i.to_le_bytes())).unwrap().clone()).collect();
  let leaves: Vec<_> = entries.iter().map(|e| merkle_leaf_hash(&e.entry_hash)).collect();
  let lvl1 = [blake3_hash(b"lvl1-0"), blake3_hash(b"lvl1-1")];

  let store = MemoryTileStore::new();
  store.append_tiles_with_data(&[TileAppend::new(0, 0, 0, leaves[0], &leaves[..1])], Some(DataTileAppend::new(0, 0, &entries[0], &entries[..1], None))).unwrap();
  store.append_tiles_with_data(&[TileAppend::new(0, 0, 1, leaves[1], &leaves[..2])], Some(DataTileAppend::new(0, 1, &entries[1], &entries[..2], None))).unwrap();
  store.append_tiles_with_data(&[TileAppend::new(1, 0, 0, lvl1[0], &lvl1[..1])], None).unwrap();

  // Conflicting hash prefix on fast path (prior_width == existing_len == 2) leaves hash and data tiles unchanged.
  let mut bad_leaves = leaves.clone();
  bad_leaves[0] = blake3_hash(b"conflicting-leaf-prefix");
  assert!(matches!(store.append_tiles_with_data(&[TileAppend::new(0, 0, 2, leaves[2], &bad_leaves)], Some(DataTileAppend::new(0, 2, &entries[2], &entries, None))), Err(IntegrityError::Io { .. })));
  assert_eq!(store.read_tile(0, 0, 2).unwrap().as_deref(), Some(&leaves[..2]));
  assert_eq!(store.read_tile(0, 0, 3).unwrap(), None);
  assert_eq!(store.read_data_tile(0, 2).unwrap().as_deref(), Some(&entries[..2]));
  assert_eq!(store.read_data_tile(0, 3).unwrap(), None);

  // Conflicting data prefix on fast path (prior_width == existing_len == 2) leaves hash and data tiles unchanged.
  let mut bad_entries = entries.clone();
  bad_entries[0].kind = "conflicting-entry-prefix".into();
  assert!(matches!(store.append_tiles_with_data(&[TileAppend::new(0, 0, 2, leaves[2], &leaves)], Some(DataTileAppend::new(0, 2, &entries[2], &bad_entries, None))), Err(IntegrityError::Io { .. })));
  assert_eq!(store.read_tile(0, 0, 2).unwrap().as_deref(), Some(&leaves[..2]));
  assert_eq!(store.read_tile(0, 0, 3).unwrap(), None);
  assert_eq!(store.read_data_tile(0, 2).unwrap().as_deref(), Some(&entries[..2]));
  assert_eq!(store.read_data_tile(0, 3).unwrap(), None);

  // Multi-level fast-path conflict on second batch item leaves all tiles unchanged.
  let bad_lvl1 = [blake3_hash(b"conflicting-lvl1-prefix"), lvl1[1]];
  assert!(matches!(
    store.append_tiles_with_data(&[TileAppend::new(0, 0, 2, leaves[2], &leaves), TileAppend::new(1, 0, 1, lvl1[1], &bad_lvl1)], Some(DataTileAppend::new(0, 2, &entries[2], &entries, None))),
    Err(IntegrityError::Io { .. })
  ));
  assert_eq!(store.read_tile(0, 0, 3).unwrap(), None);
  assert_eq!(store.read_tile(1, 0, 2).unwrap(), None);
  assert_eq!(store.read_data_tile(0, 3).unwrap(), None);

  // Valid fast-path append succeeds cleanly afterwards.
  store.append_tiles_with_data(&[TileAppend::new(0, 0, 2, leaves[2], &leaves), TileAppend::new(1, 0, 1, lvl1[1], &lvl1)], Some(DataTileAppend::new(0, 2, &entries[2], &entries, None))).unwrap();
  assert_eq!(store.read_tile(0, 0, 3).unwrap().as_deref(), Some(leaves.as_slice()));
  assert_eq!(store.read_tile(1, 0, 2).unwrap().as_deref(), Some(lvl1.as_slice()));
  assert_eq!(store.read_data_tile(0, 3).unwrap().as_deref(), Some(entries.as_slice()));
}

#[test]
#[ignore = "performance benchmark; run with cargo test --release -p cordis-integrity --all-features --test tile_store incremental_tile_append_benchmark -- --ignored --nocapture"]
fn incremental_tile_append_benchmark() {
  let limits = LedgerLimits { max_entries: 64, ..LedgerLimits::default() };
  for kind_len in [14usize, 512usize] {
    let kind = "k".repeat(kind_len);
    let payloads: Vec<_> = (0..TILE_WIDTH as u64).map(|i| blake3_hash(&i.to_le_bytes())).collect();

    // 1. Internal MemoryLevels baseline (5 runs, take median)
    let mut mem_builtin_runs = Vec::with_capacity(5);
    for _ in 0..5 {
      let mut ledger = IntegrityLedger::with_memory_tile_store(limits);
      let t0 = Instant::now();
      for &p in &payloads {
        black_box(ledger.append(kind.as_str(), p).unwrap().entry_hash);
      }
      mem_builtin_runs.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    mem_builtin_runs.sort_by(f64::total_cmp);

    // 2. External MemoryTileStore (5 runs, take median + width-1 & width-255 latencies)
    let mut mem_ext_runs = Vec::with_capacity(5);
    let (mut mem_w1_us, mut mem_w255_us) = (0.0f64, 0.0f64);
    for run in 0..5 {
      let store = Arc::new(MemoryTileStore::new());
      let mut ledger = IntegrityLedger::with_tile_store(limits, store as Arc<dyn MerkleTileStore>);
      let mut w1 = 0.0;
      let mut w255 = 0.0;
      let t0 = Instant::now();
      for (i, &p) in payloads.iter().enumerate() {
        let ts = Instant::now();
        black_box(ledger.append(kind.as_str(), p).unwrap().entry_hash);
        let dt = ts.elapsed().as_nanos() as f64 / 1000.0;
        if i == 0 {
          w1 = dt;
        } else if i == TILE_WIDTH - 1 {
          w255 = dt;
        }
      }
      mem_ext_runs.push(t0.elapsed().as_secs_f64() * 1000.0);
      if run == 2 {
        (mem_w1_us, mem_w255_us) = (w1, w255);
      }
    }
    mem_ext_runs.sort_by(f64::total_cmp);

    // 3. PosixTileStore (3 runs, take median + width-1 & width-255 latencies)
    let mut posix_runs = Vec::with_capacity(3);
    let mut posix_w1_runs = Vec::with_capacity(3);
    let mut posix_w255_runs = Vec::with_capacity(3);
    for _ in 0..3 {
      let tmp = TempDir::new("bench-posix-append");
      let store = Arc::new(PosixTileStore::new(tmp.path()).unwrap());
      let mut ledger = IntegrityLedger::with_tile_store(limits, store as Arc<dyn MerkleTileStore>);
      let (mut w1, mut w255) = (0.0, 0.0);
      let t0 = Instant::now();
      for (i, &p) in payloads.iter().enumerate() {
        let ts = Instant::now();
        black_box(ledger.append(kind.as_str(), p).unwrap().entry_hash);
        let dt = ts.elapsed().as_nanos() as f64 / 1000.0;
        if i == 0 {
          w1 = dt;
        } else if i == TILE_WIDTH - 1 {
          w255 = dt;
        }
      }
      posix_runs.push(t0.elapsed().as_secs_f64() * 1000.0);
      posix_w1_runs.push(w1);
      posix_w255_runs.push(w255);
    }
    posix_runs.sort_by(f64::total_cmp);
    posix_w1_runs.sort_by(f64::total_cmp);
    posix_w255_runs.sort_by(f64::total_cmp);

    println!(
      "BENCH kind_len={kind_len}: internal_mem={:.3}ms | memory_store={:.3}ms (w0={:.2}us, w255={:.2}us) | posix_store={:.3}ms (w0={:.2}us, w255={:.2}us)",
      mem_builtin_runs[2], mem_ext_runs[2], mem_w1_us, mem_w255_us, posix_runs[1], posix_w1_runs[1], posix_w255_runs[1]
    );
  }
}

#[test]
fn memory_levels_full_tile_internal_cache_population_and_proof_equivalence() {
  let hashes = tile_hashes();
  let entries = sample_ledger_entries(TILE_WIDTH);

  // 1. write_tiles_with_data populates internal Merkle cache only upon reaching TILE_WIDTH.
  let store_write = MemoryTileStore::new();
  store_write.write_tiles_with_data(&[TileWrite { level: 0, index: 0, hashes: &hashes[..TILE_WIDTH - 1] }], Some((0, &entries[..TILE_WIDTH - 1]))).unwrap();
  assert!(!store_write.is_tile_cached(0, 0));
  store_write.write_tiles_with_data(&[TileWrite { level: 0, index: 0, hashes: &hashes }], Some((0, &entries))).unwrap();
  assert!(store_write.is_tile_cached(0, 0));

  // 2. append_tiles_with_data populates internal Merkle cache on the 256th single-leaf append.
  let store_append = MemoryTileStore::new();
  for i in 0..TILE_WIDTH {
    store_append.append_tiles_with_data(&[TileAppend::new(0, 0, i, hashes[i], &hashes[..=i])], Some(DataTileAppend::new(0, i, &entries[i], &entries[..=i], None))).unwrap();
    assert_eq!(store_append.is_tile_cached(0, 0), i + 1 == TILE_WIDTH);
  }

  // 3. Cached subtree hashes at every height (0..=8) match across write_tiles_with_data, append_tiles_with_data, and direct RFC 9162 folding.
  let mut folded = hashes.clone();
  while folded.len() > 1 {
    folded = folded.as_chunks::<2>().0.iter().map(|p| merkle_node_hash(&p[0], &p[1])).collect();
  }
  let expected_root = folded[0];
  assert_eq!(store_write.complete_subtree_hash(0, 0, 0, 8, TILE_WIDTH), Some(expected_root));
  assert_eq!(store_append.complete_subtree_hash(0, 0, 0, 8, TILE_WIDTH), Some(expected_root));
  for rem_h in 0u32..=8 {
    let span = 1usize << rem_h;
    for off in (0..TILE_WIDTH).step_by(span) {
      let a = store_write.complete_subtree_hash(0, 0, off, rem_h, TILE_WIDTH).unwrap();
      let b = store_append.complete_subtree_hash(0, 0, off, rem_h, TILE_WIDTH).unwrap();
      assert_eq!(a, b);
    }
  }

  // 4. Proof equivalence with built-in MemoryLevels ledger.
  let limits = LedgerLimits { max_entries: 16, ..LedgerLimits::default() };
  let mut builtin = IntegrityLedger::with_memory_tile_store(limits);
  let ext_store = Arc::new(MemoryTileStore::new());
  let mut ext = IntegrityLedger::with_tile_store(limits, Arc::clone(&ext_store) as Arc<dyn MerkleTileStore>);
  for i in 0..300u64 {
    let p = blake3_hash(&i.to_le_bytes());
    builtin.append("cache-eq", p).unwrap();
    ext.append("cache-eq", p).unwrap();
  }
  assert!(ext_store.is_tile_cached(0, 0));
  assert!(!ext_store.is_tile_cached(0, 1));
  assert_eq!(builtin.merkle_root(), ext.merkle_root());
  for seq in [0u64, 1, 127, 255, 256, 299] {
    assert_eq!(builtin.merkle_inclusion_proof(seq).unwrap(), ext.merkle_inclusion_proof(seq).unwrap());
  }
  for old in [1u64, 128, 255, 256, 299] {
    assert_eq!(builtin.merkle_consistency_proof(old).unwrap(), ext.merkle_consistency_proof(old).unwrap());
  }
}

#[test]
fn posix_tile_store_256_single_leaf_appends_use_linear_wal_and_produce_exact_c2sp_full_tile() {
  let tmp = TempDir::new("posix-wal-linear");
  let store = Arc::new(PosixTileStore::with_prefix(tmp.path(), "wal/v1").unwrap());
  let limits = LedgerLimits { max_entries: 16, ..LedgerLimits::default() };
  let mut ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&store) as Arc<dyn MerkleTileStore>);

  let hash_wal = store.tile_wal_path(0, 0).unwrap();
  let data_wal = store.data_tile_wal_path(0).unwrap();
  let mut entries = Vec::with_capacity(TILE_WIDTH);
  let mut prev_hash_wal_len = 0u64;
  let mut prev_data_wal_len = 0u64;

  for i in 0..TILE_WIDTH as u64 {
    let entry = ledger.append("wal-leaf", blake3_hash(&i.to_le_bytes())).unwrap().clone();
    entries.push(entry);
    if i + 1 < TILE_WIDTH as u64 {
      let hw_len = fs::metadata(&hash_wal).unwrap().len();
      let dw_len = fs::metadata(&data_wal).unwrap().len();
      // Each single-leaf hash WAL record adds a constant ~43-byte delta (O(1) per leaf, O(N) total).
      let h_delta = hw_len - prev_hash_wal_len;
      assert!((40..=64).contains(&h_delta), "expected O(1) hash WAL delta at leaf {i}, got {h_delta}");
      assert!(dw_len > prev_data_wal_len);
      prev_hash_wal_len = hw_len;
      prev_data_wal_len = dw_len;
    }
  }

  // Total hash WAL size before promotion is O(N) (~11 KiB), not quadratic (~1 MiB).
  assert!(prev_hash_wal_len < 16 * 1024, "expected linear hash WAL size, got {prev_hash_wal_len}");
  // Promotion at leaf 256 removes WALs + .p/ directories and writes exact C2SP full tiles.
  assert!(!hash_wal.exists() && !hash_wal.parent().unwrap().exists());
  assert!(!data_wal.exists() && !data_wal.parent().unwrap().exists());

  let full_hash_bytes = fs::read(store.tile_path(0, 0, TILE_WIDTH).unwrap()).unwrap();
  assert_eq!(full_hash_bytes.len(), FULL_TILE_BYTES);
  let expected_hash_bytes: Vec<u8> = entries.iter().flat_map(|e| *merkle_leaf_hash(&e.entry_hash).as_bytes()).collect();
  assert_eq!(full_hash_bytes, expected_hash_bytes);

  let full_data_bytes = fs::read(store.data_tile_path(0, TILE_WIDTH).unwrap()).unwrap();
  assert_eq!(full_data_bytes, encode_data_tile(&entries).unwrap());

  for seq in [0u64, 1, 127, 128, 255] {
    verify_inclusion(&ledger.merkle_inclusion_proof(seq).unwrap(), &entries[seq as usize].entry_hash, &ledger.merkle_root()).unwrap();
    assert_eq!(ledger.get_verified(seq).unwrap().as_ref(), Some(&entries[seq as usize]));
  }
}

#[test]
fn posix_tile_store_wal_crash_recovery_discards_truncated_and_corrupt_tails() {
  use std::io::Write as _;

  let tmp = TempDir::new("posix-wal-crash");
  let limits = LedgerLimits { max_entries: 16, ..LedgerLimits::default() };
  let store = Arc::new(PosixTileStore::with_prefix(tmp.path(), "crash/v1").unwrap());
  let mut ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&store) as Arc<dyn MerkleTileStore>);

  let mut entries = Vec::with_capacity(TILE_WIDTH);
  for i in 0..10u64 {
    entries.push(ledger.append(format!("rec-{i}"), blake3_hash(&i.to_le_bytes())).unwrap().clone());
  }
  let saved_wire = ledger.to_postcard().unwrap();
  let saved_root = ledger.merkle_root();
  let hash_wal = store.tile_wal_path(0, 0).unwrap();
  let data_wal = store.data_tile_wal_path(0).unwrap();
  let clean_hash_wal_len = fs::metadata(&hash_wal).unwrap().len();
  let clean_data_wal_len = fs::metadata(&data_wal).unwrap().len();
  drop((ledger, store));

  // Simulate crash: append truncated frame to hash WAL and corrupt-checksum frame to data WAL.
  {
    let mut f = fs::OpenOptions::new().append(true).open(&hash_wal).unwrap();
    f.write_all(&[0x40, 0x00, 0x00, 0x00, 0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02]).unwrap();
  }
  {
    let mut f = fs::OpenOptions::new().append(true).open(&data_wal).unwrap();
    f.write_all(&[0x04, 0x00, 0x00, 0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xAA, 0xBB, 0xCC, 0xDD]).unwrap();
  }

  // Also plant a WAL containing ONLY a truncated first record at tile (0, 5) — must be discarded cleanly.
  let orphan_wal = tmp.path().join("crash/v1/tile/0/005.p/wal");
  fs::create_dir_all(orphan_wal.parent().unwrap()).unwrap();
  fs::write(&orphan_wal, [0x20, 0x00, 0x00]).unwrap();

  // Reopen store: recovery must truncate both torn tails back to exact clean offsets and drop orphan WAL.
  let recovered_store = Arc::new(PosixTileStore::with_prefix(tmp.path(), "crash/v1").unwrap());
  assert_eq!(fs::metadata(&hash_wal).unwrap().len(), clean_hash_wal_len);
  assert_eq!(fs::metadata(&data_wal).unwrap().len(), clean_data_wal_len);
  assert!(!orphan_wal.exists());

  let mut reloaded = IntegrityLedger::from_postcard_verified_with_tile_store(&saved_wire, limits, Arc::clone(&recovered_store) as Arc<dyn MerkleTileStore>).unwrap();
  assert_eq!(reloaded.merkle_root(), saved_root);
  assert_eq!(recovered_store.read_data_tile(0, 10).unwrap().as_deref(), Some(&entries[..10]));

  // Continue appending through leaf 256 to prove full-tile promotion succeeds cleanly after recovery.
  for i in 10..TILE_WIDTH as u64 {
    entries.push(reloaded.append(format!("rec-{i}"), blake3_hash(&i.to_le_bytes())).unwrap().clone());
  }
  assert!(!hash_wal.exists() && !data_wal.exists());
  assert_eq!(fs::read(recovered_store.data_tile_path(0, TILE_WIDTH).unwrap()).unwrap(), encode_data_tile(&entries).unwrap());
  for seq in [0u64, 9, 10, 255] {
    verify_inclusion(&reloaded.merkle_inclusion_proof(seq).unwrap(), &entries[seq as usize].entry_hash, &reloaded.merkle_root()).unwrap();
    assert_eq!(reloaded.get_verified(seq).unwrap().as_ref(), Some(&entries[seq as usize]));
  }
}

#[test]
fn posix_tile_store_wal_hardening_legacy_preservation_max_size_and_active_cache() {
  // 1. Corrupt/empty WAL recovery preserves committed legacy partial tile files.
  let tmp = TempDir::new("posix-wal-hardening");
  let hashes: Vec<Blake3Hash> = (0..10u64).map(|i| blake3_hash(&i.to_le_bytes())).collect();
  let legacy_pdir = tmp.path().join("tile/0/007.p");
  fs::create_dir_all(&legacy_pdir).unwrap();
  let legacy_path = legacy_pdir.join("2");
  let legacy_bytes: Vec<u8> = hashes[..2].iter().flat_map(|h| *h.as_bytes()).collect();
  fs::write(&legacy_path, &legacy_bytes).unwrap();
  let corrupt_wal = legacy_pdir.join("wal");
  fs::write(&corrupt_wal, [0x10u8, 0x00, 0x00]).unwrap();

  let store = PosixTileStore::new(tmp.path()).unwrap();
  assert!(!corrupt_wal.exists(), "corrupt zero-valid-byte WAL must be removed");
  assert!(legacy_path.exists(), "committed legacy partial tile must be preserved during recovery");
  assert_eq!(store.read_tile(0, 7, 2).unwrap().as_deref(), Some(&hashes[..2]));

  // 2. Rollback of a newly created WAL preserves committed legacy partial tiles.
  let legacy8_pdir = tmp.path().join("tile/0/008.p");
  fs::create_dir_all(&legacy8_pdir).unwrap();
  let legacy8_path = legacy8_pdir.join("2");
  fs::write(&legacy8_path, &legacy_bytes).unwrap();
  // Plant a regular file at tile/0/009.p so writing tile (0, 9) fails mid-batch after (0, 8) creates its WAL.
  let blocker = tmp.path().join("tile/0/009.p");
  fs::write(&blocker, b"block-wal-dir").unwrap();
  let batch = [TileWrite { level: 0, index: 8, hashes: &hashes[..4] }, TileWrite { level: 0, index: 9, hashes: &hashes[..2] }];
  assert!(matches!(store.write_tiles(&batch), Err(IntegrityError::Io { .. })));
  assert!(!legacy8_pdir.join("wal").exists(), "newly created WAL must be removed on rollback");
  assert!(legacy8_path.exists(), "committed legacy partial tile must be preserved on rollback");
  assert_eq!(store.read_tile(0, 8, 2).unwrap().as_deref(), Some(&hashes[..2]));
  fs::remove_file(&blocker).unwrap();

  // 3. Max-width (255) max-kind partial data tile is accepted in WAL and survives reopen.
  let tmp_max = TempDir::new("posix-wal-max-data");
  let max_store = PosixTileStore::new(tmp_max.path()).unwrap();
  let mut ledger = IntegrityLedger::new();
  let big_kind = "k".repeat(DEFAULT_LEDGER_MAX_KIND_BYTES);
  let max_entries: Vec<LedgerEntry> = (0..(TILE_WIDTH - 1) as u64).map(|i| ledger.append(&big_kind, blake3_hash(&i.to_le_bytes())).unwrap().clone()).collect();
  assert!(encode_data_tile(&max_entries).unwrap().len() <= MAX_DATA_TILE_BYTES);
  max_store.write_data_tile(0, &max_entries).unwrap();
  assert_eq!(max_store.read_data_tile(0, max_entries.len()).unwrap().as_deref(), Some(max_entries.as_slice()));
  let reopened_max = PosixTileStore::new(tmp_max.path()).unwrap();
  assert_eq!(reopened_max.read_data_tile(0, max_entries.len()).unwrap().as_deref(), Some(max_entries.as_slice()));

  // 4. Active-cache partial reads + incremental appends + generation-mismatch fallback.
  let tmp_cache = TempDir::new("posix-wal-active-cache");
  let s1 = PosixTileStore::new(tmp_cache.path()).unwrap();
  let s2 = PosixTileStore::new(tmp_cache.path()).unwrap();
  for w in 1..=5 {
    s1.write_tile(0, 0, &hashes[..w]).unwrap();
    assert_eq!(s1.read_tile(0, 0, w).unwrap().as_deref(), Some(&hashes[..w]));
  }
  // s2 writes a wider prefix, bumping .write.lock generation; s1 must see the updated prefix via disk fallback.
  s2.write_tile(0, 0, &hashes[..8]).unwrap();
  assert_eq!(s1.read_tile(0, 0, 8).unwrap().as_deref(), Some(&hashes[..8]));
}

#[cfg(unix)]
#[test]
fn posix_tile_store_syncs_newly_created_ancestor_dirs_on_wal_and_full_tile_commits() {
  use std::os::unix::fs::PermissionsExt;

  let hashes = tile_hashes();
  let set_mode = |p: &std::path::Path, mode: u32| fs::set_permissions(p, fs::Permissions::from_mode(mode)).unwrap();

  // 1. Store root (""): write-only (0o300) fails WAL creation and full-tile commit when a new child dir is created.
  {
    let tmp_wal = TempDir::new("ancestor-sync-root-wal");
    let store_wal = PosixTileStore::with_prefix(tmp_wal.path(), "ns").unwrap();
    set_mode(tmp_wal.path(), 0o300);
    let res = store_wal.write_tile(0, 0, &hashes[..2]);
    set_mode(tmp_wal.path(), 0o700);
    assert!(matches!(res, Err(IntegrityError::Io { .. })), "WAL creation must fail when store root is 0o300");

    let tmp_full = TempDir::new("ancestor-sync-root-full");
    let store_full = PosixTileStore::new(tmp_full.path()).unwrap();
    set_mode(tmp_full.path(), 0o300);
    let res = store_full.write_tile(0, 0, &hashes);
    set_mode(tmp_full.path(), 0o700);
    assert!(matches!(res, Err(IntegrityError::Io { .. })), "full-tile commit must fail when store root is 0o300");

    // Once store root is writable+readable again, creating tile/ succeeds.
    store_full.write_tile(0, 0, &hashes).unwrap();
    // Steady state: tile/ already exists, so writing another full tile or WAL under a 0o300 store root
    // must NOT sync the store root and must succeed.
    set_mode(tmp_full.path(), 0o300);
    let steady_full = store_full.write_tile(0, 1, &hashes);
    let steady_wal = store_full.write_tile(0, 2, &hashes[..3]);
    set_mode(tmp_full.path(), 0o700);
    steady_full.unwrap();
    steady_wal.unwrap();
  }

  // 2. prefix/ ("ns/"): write-only (0o300) fails WAL creation and full-tile commit when creating tile/.
  for full in [false, true] {
    let tmp = TempDir::new(if full { "ancestor-sync-prefix-full" } else { "ancestor-sync-prefix-wal" });
    let prefix_dir = tmp.path().join("ns");
    fs::create_dir_all(&prefix_dir).unwrap();
    let store = PosixTileStore::with_prefix(tmp.path(), "ns").unwrap();
    set_mode(&prefix_dir, 0o300);
    let res = if full { store.write_tile(0, 0, &hashes) } else { store.write_tile(0, 0, &hashes[..2]) };
    set_mode(&prefix_dir, 0o700);
    assert!(matches!(res, Err(IntegrityError::Io { .. })), "prefix/ 0o300 must fail (full={full})");
    if full {
      store.write_tile(0, 0, &hashes).unwrap();
    } else {
      store.write_tile(0, 0, &hashes[..2]).unwrap();
    }
  }

  // 3. tile/ ("ns/tile/"): write-only (0o300) fails WAL creation and full-tile commit when creating a new level dir.
  {
    let tmp = TempDir::new("ancestor-sync-tile-dir");
    let store = PosixTileStore::with_prefix(tmp.path(), "ns").unwrap();
    store.write_tile(0, 0, &hashes[..2]).unwrap();
    let tile_dir = tmp.path().join("ns/tile");

    set_mode(&tile_dir, 0o300);
    let wal_res = store.write_tile(1, 0, &hashes[..2]);
    let full_res = store.write_tile(2, 0, &hashes);
    set_mode(&tile_dir, 0o700);
    assert!(matches!(wal_res, Err(IntegrityError::Io { .. })), "tile/ 0o300 must fail WAL creation on new level");
    assert!(matches!(full_res, Err(IntegrityError::Io { .. })), "tile/ 0o300 must fail full-tile commit on new level");

    store.write_tile(1, 0, &hashes[..2]).unwrap();
    store.write_tile(2, 0, &hashes).unwrap();
  }

  // 4. Level directory ("ns/tile/0/"): write-only (0o300) fails WAL creation (new 001.p/) and full-tile commit (new x001/ shard).
  {
    let tmp = TempDir::new("ancestor-sync-level-dir");
    let store = PosixTileStore::with_prefix(tmp.path(), "ns").unwrap();
    store.write_tile(0, 0, &hashes[..2]).unwrap();
    let level_dir = tmp.path().join("ns/tile/0");

    set_mode(&level_dir, 0o300);
    let wal_res = store.write_tile(0, 1, &hashes[..2]);
    let full_res = store.write_tile(0, 1000, &hashes);
    set_mode(&level_dir, 0o700);
    assert!(matches!(wal_res, Err(IntegrityError::Io { .. })), "level dir 0o300 must fail WAL creation on new pdir");
    assert!(matches!(full_res, Err(IntegrityError::Io { .. })), "level dir 0o300 must fail full-tile commit on new shard");

    store.write_tile(0, 1, &hashes[..2]).unwrap();
    store.write_tile(0, 1000, &hashes).unwrap();
  }
}

#[test]
fn posix_active_tile_cache_validation_and_concurrent_reads() {
  let tmp = TempDir::new("active-tile-validation");
  let hashes = tile_hashes();
  let store_a = Arc::new(PosixTileStore::new(tmp.path()).unwrap());
  let store_b = PosixTileStore::new(tmp.path()).unwrap();

  // Populate active cache in store_a and verify cache hit.
  store_a.write_tile(0, 0, &hashes[..8]).unwrap();
  assert_eq!(store_a.read_tile(0, 0, 8).unwrap().as_deref(), Some(&hashes[..8]));
  assert_eq!(store_a.read_tile(0, 0, 4).unwrap().as_deref(), Some(&hashes[..4]));

  // Out-of-band WAL truncation without updating .write.lock must invalidate the active cache.
  let wal_path = store_a.tile_wal_path(0, 0).unwrap();
  let orig_wal = fs::read(&wal_path).unwrap();
  fs::write(&wal_path, &orig_wal[..orig_wal.len() - 1]).unwrap();
  assert_eq!(store_a.read_tile(0, 0, 8).unwrap(), None);

  // Restore WAL and verify external writer via store_b invalidates store_a's cache.
  fs::write(&wal_path, &orig_wal).unwrap();
  assert_eq!(store_a.read_tile(0, 0, 8).unwrap().as_deref(), Some(&hashes[..8]));
  store_b.write_tile(0, 0, &hashes[..16]).unwrap();
  assert_eq!(store_a.read_tile(0, 0, 16).unwrap().as_deref(), Some(&hashes[..16]));
  assert_eq!(store_a.read_tile(0, 0, 8).unwrap().as_deref(), Some(&hashes[..8]));

  // Out-of-band WAL removal must never return stale cached data.
  store_a.write_tile(0, 1, &hashes[..6]).unwrap();
  assert_eq!(store_a.read_tile(0, 1, 6).unwrap().as_deref(), Some(&hashes[..6]));
  fs::remove_file(store_a.tile_wal_path(0, 1).unwrap()).unwrap();
  assert_eq!(store_a.read_tile(0, 1, 6).unwrap(), None);

  // Concurrent local writes and prefix reads on the same PosixTileStore instance.
  let done = Arc::new(AtomicBool::new(false));
  let writer_store = Arc::clone(&store_a);
  let writer_hashes = hashes.clone();
  let writer_done = Arc::clone(&done);
  let writer = std::thread::spawn(move || {
    for w in 1..=32usize {
      writer_store.write_tile(0, 2, &writer_hashes[..w]).unwrap();
    }
    writer_done.store(true, Ordering::Release);
  });

  let mut readers = Vec::new();
  for _ in 0..3 {
    let reader_store = Arc::clone(&store_a);
    let reader_hashes = hashes.clone();
    let reader_done = Arc::clone(&done);
    readers.push(std::thread::spawn(move || {
      let mut prev_max = 0usize;
      while !reader_done.load(Ordering::Acquire) {
        for w in [1usize, 4, 8, 16, 24, 32] {
          if let Some(got) = reader_store.read_tile(0, 2, w).unwrap() {
            assert_eq!(got, reader_hashes[..w]);
            prev_max = prev_max.max(w);
          } else {
            assert!(w > prev_max, "observed width {prev_max} disappeared when reading {w}");
          }
        }
      }
      assert_eq!(reader_store.read_tile(0, 2, 32).unwrap().as_deref(), Some(&reader_hashes[..32]));
    }));
  }

  writer.join().unwrap();
  for r in readers {
    r.join().unwrap();
  }
}

#[cfg(unix)]
#[test]
fn posix_active_tile_cache_miss_skips_write_lock_read() {
  use std::os::unix::fs::PermissionsExt;

  let tmp = TempDir::new("active-tile-miss-no-lock-read");
  let store = PosixTileStore::new(tmp.path()).unwrap();
  let hashes = tile_hashes();
  let entries = sample_ledger_entries(TILE_WIDTH);

  store.write_tile(0, 0, &hashes).unwrap();
  store.write_data_tile(0, &entries).unwrap();
  store.write_tile(0, 1, &hashes[..8]).unwrap();

  let lock_path = tmp.path().join(".write.lock");
  fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o000)).unwrap();

  let full_prefix_res = store.read_tile(0, 0, 16);
  let full_tile_res = store.read_tile(0, 0, TILE_WIDTH);
  let absent_tile_res = store.read_tile(0, 99, 4);
  let full_data_prefix_res = store.read_data_tile(0, 16);
  let absent_data_res = store.read_data_tile(99, 4);
  let active_wider_miss_res = store.read_tile(0, 1, 16);
  let active_hit_res = store.read_tile(0, 1, 8);

  fs::set_permissions(&lock_path, fs::Permissions::from_mode(0o600)).unwrap();

  assert_eq!(full_prefix_res.unwrap().as_deref(), Some(&hashes[..16]));
  assert_eq!(full_tile_res.unwrap().as_deref(), Some(hashes.as_slice()));
  assert_eq!(absent_tile_res.unwrap(), None);
  assert_eq!(full_data_prefix_res.unwrap().as_deref(), Some(&entries[..16]));
  assert_eq!(absent_data_res.unwrap(), None);
  assert_eq!(active_wider_miss_res.unwrap(), None);
  assert!(matches!(active_hit_res, Err(IntegrityError::Io { .. })));

  assert_eq!(store.read_tile(0, 1, 8).unwrap().as_deref(), Some(&hashes[..8]));
}

#[test]
fn prefix_digest_forged_or_missing_preserves_exact_prefix_mismatch_errors() {
  let entries = sample_ledger_entries(4);
  let leaves: Vec<Blake3Hash> = entries.iter().map(|e| merkle_leaf_hash(&e.entry_hash)).collect();

  let check_store = |store: &dyn MerkleTileStore| {
    store.append_tiles_with_data(&[TileAppend::new(0, 0, 0, leaves[0], &leaves[..1])], Some(DataTileAppend::new(0, 0, &entries[0], &entries[..1], None))).unwrap();
    store.append_tiles_with_data(&[TileAppend::new(0, 0, 1, leaves[1], &leaves[..2])], Some(DataTileAppend::new(0, 1, &entries[1], &entries[..2], None))).unwrap();

    let mut bad_leaves = leaves[..3].to_vec();
    bad_leaves[0] = blake3_hash(b"tampered-hash-prefix");
    let err = store.append_tiles_with_data(&[TileAppend::new(0, 0, 2, leaves[2], &bad_leaves)], None).unwrap_err();
    assert!(matches!(err, IntegrityError::Io { ref message, .. } if message == "cannot overwrite existing Merkle tile prefix with differing content"), "unexpected hash error: {err:?}");

    let mut bad_entries = entries[..3].to_vec();
    bad_entries[1].kind = "tampered-data-prefix".into();
    let err = store.append_tiles_with_data(&[], Some(DataTileAppend::new(0, 2, &entries[2], &bad_entries, None))).unwrap_err();
    assert!(matches!(err, IntegrityError::Io { ref message, .. } if message == "cannot overwrite existing data tile prefix with differing content"), "unexpected data error: {err:?}");

    // Matching prefix succeeds via public constructors without caller-supplied prefix_digest.
    store.append_tiles_with_data(&[TileAppend::new(0, 0, 2, leaves[2], &leaves[..3])], Some(DataTileAppend::new(0, 2, &entries[2], &entries[..3], None))).unwrap();
    assert_eq!(store.read_tile(0, 0, 3).unwrap().as_deref(), Some(&leaves[..3]));
    assert_eq!(store.read_data_tile(0, 3).unwrap().as_deref(), Some(&entries[..3]));
  };

  check_store(&MemoryTileStore::new());
  let tmp = TempDir::new("prefix-digest-posix");
  check_store(&PosixTileStore::new(tmp.path()).unwrap());
}

#[test]
fn append_rejects_tampered_prefix_on_partial_and_full_promotion() {
  let entries = sample_ledger_entries(TILE_WIDTH);
  let leaves: Vec<Blake3Hash> = entries.iter().map(|e| merkle_leaf_hash(&e.entry_hash)).collect();
  let mutate_entry_preserving_hash: [fn(&mut LedgerEntry); 4] =
    [|e| e.kind = "tampered-kind".into(), |e| e.seq = e.seq.wrapping_add(1), |e| e.prev_hash = blake3_hash(b"tampered-prev"), |e| e.payload_hash = blake3_hash(b"tampered-payload")];

  let check_store = |store: &dyn MerkleTileStore| {
    // Seed 255 entries so the active partial tile is one entry away from full 256-entry promotion.
    store.write_tiles_with_data(&[TileWrite { level: 0, index: 0, hashes: &leaves[..254] }], Some((0, &entries[..254]))).unwrap();
    store.append_tiles_with_data(&[TileAppend::new(0, 0, 254, leaves[254], &leaves[..255])], Some(DataTileAppend::new(0, 254, &entries[254], &entries[..255], None))).unwrap();

    // Tampered hash prefix must be rejected on full 256-entry promotion and leave the tile unpromoted.
    let mut bad_leaves = leaves.clone();
    bad_leaves[0] = blake3_hash(b"tampered-full-hash-prefix");
    let err = store.append_tiles_with_data(&[TileAppend::new(0, 0, 255, leaves[255], &bad_leaves)], None).unwrap_err();
    assert!(matches!(err, IntegrityError::Io { ref message, .. } if message == "cannot overwrite existing Merkle tile prefix with differing content"), "unexpected hash error: {err:?}");
    assert_eq!(store.read_tile(0, 0, TILE_WIDTH).unwrap(), None);

    // Every LedgerEntry mutation preserving entry_hash must be rejected on full 256-entry promotion.
    for mutate in mutate_entry_preserving_hash {
      let mut bad_entries = entries.clone();
      mutate(&mut bad_entries[0]);
      assert_eq!(bad_entries[0].entry_hash, entries[0].entry_hash);
      let err = store.append_tiles_with_data(&[], Some(DataTileAppend::new(0, 255, &entries[255], &bad_entries, None))).unwrap_err();
      assert!(matches!(err, IntegrityError::Io { ref message, .. } if message == "cannot overwrite existing data tile prefix with differing content"), "unexpected data error: {err:?}");
      assert_eq!(store.read_data_tile(0, TILE_WIDTH).unwrap(), None);
    }

    // Untampered 256-entry promotion succeeds and preserves original prefix.
    store.append_tiles_with_data(&[TileAppend::new(0, 0, 255, leaves[255], &leaves)], Some(DataTileAppend::new(0, 255, &entries[255], &entries, None))).unwrap();
    assert_eq!(store.read_tile(0, 0, TILE_WIDTH).unwrap().as_deref(), Some(leaves.as_slice()));
    assert_eq!(store.read_data_tile(0, TILE_WIDTH).unwrap().as_deref(), Some(entries.as_slice()));
  };

  check_store(&MemoryTileStore::new());
  let tmp = TempDir::new("tampered-full-promotion-posix");
  check_store(&PosixTileStore::new(tmp.path()).unwrap());
}

#[test]
fn ledger_internal_prefix_digest_rejects_entry_hash_preserving_mutations() {
  struct TamperingDataReadStore {
    inner: Arc<dyn MerkleTileStore>,
    mutate: fn(&mut LedgerEntry),
  }
  impl MerkleTileStore for TamperingDataReadStore {
    fn read_tile(&self, level: u8, index: u64, width: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError> {
      self.inner.read_tile(level, index, width)
    }
    fn write_tile(&self, level: u8, index: u64, hashes: &[Blake3Hash]) -> Result<(), IntegrityError> {
      self.inner.write_tile(level, index, hashes)
    }
    fn read_data_tile(&self, index: u64, width: usize) -> Result<Option<Vec<LedgerEntry>>, IntegrityError> {
      Ok(self.inner.read_data_tile(index, width)?.map(|mut entries| {
        if let Some(first) = entries.first_mut() {
          (self.mutate)(first);
        }
        entries
      }))
    }
    fn write_data_tile(&self, index: u64, entries: &[LedgerEntry]) -> Result<(), IntegrityError> {
      self.inner.write_data_tile(index, entries)
    }
    fn write_tiles_with_data(&self, batch: &[TileWrite<'_>], data_tile: Option<(u64, &[LedgerEntry])>) -> Result<(), IntegrityError> {
      self.inner.write_tiles_with_data(batch, data_tile)
    }
    fn append_tiles_with_data(&self, batch: &[TileAppend<'_>], data_tile: Option<DataTileAppend<'_>>) -> Result<(), IntegrityError> {
      self.inner.append_tiles_with_data(batch, data_tile)
    }
  }

  let mutations: [fn(&mut LedgerEntry); 4] =
    [|e| e.kind = "mutated-kind".into(), |e| e.seq = e.seq.wrapping_add(1), |e| e.prev_hash = blake3_hash(b"mutated-prev"), |e| e.payload_hash = blake3_hash(b"mutated-payload")];

  // Exercise both partial append (width 2 -> 3) and full 256-entry promotion (width 255 -> 256).
  for initial_count in [2usize, TILE_WIDTH - 1] {
    for &mutate in &mutations {
      let check_store = |inner: Arc<dyn MerkleTileStore>| {
        let limits = LedgerLimits::default();
        let mut ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&inner));
        for i in 0..initial_count {
          ledger.append(format!("ev-{i}"), blake3_hash(&i.to_le_bytes())).unwrap();
        }
        let wire = ledger.to_postcard().unwrap();
        let original = inner.read_data_tile(0, initial_count).unwrap().unwrap();

        // Reloading through a store that returns an entry_hash-preserving mutated prefix forces
        // ActiveDataTile::from_existing to compute advance_data_prefix_digest over the mutated entry;
        // the digest must differ from the store's active prefix_digest and be rejected.
        let wrapper: Arc<dyn MerkleTileStore> = Arc::new(TamperingDataReadStore { inner: Arc::clone(&inner), mutate });
        let mut reloaded = IntegrityLedger::from_postcard_verified_with_tile_store(&wire, limits, wrapper).unwrap();
        let err = reloaded.append("next", blake3_hash(b"next")).unwrap_err();
        assert!(
          matches!(err, IntegrityError::Io { ref message, .. } if message == "cannot overwrite existing data tile prefix with differing content"),
          "unexpected error for count={initial_count}: {err:?}"
        );
        assert_eq!(inner.read_data_tile(0, initial_count + 1).unwrap(), None);
        assert_eq!(inner.read_data_tile(0, initial_count).unwrap().as_deref(), Some(original.as_slice()));
      };

      check_store(Arc::new(MemoryTileStore::new()));
      let tmp = TempDir::new(&format!("ledger-prefix-digest-{initial_count}"));
      check_store(Arc::new(PosixTileStore::new(tmp.path()).unwrap()));
    }
  }
}

#[test]
fn posix_write_lock_generation_change_invalidates_active_partial_cache() {
  let tmp = TempDir::new("posix-gen-invalidate");
  let store_a = PosixTileStore::new(tmp.path()).unwrap();
  let store_b = PosixTileStore::new(tmp.path()).unwrap();
  let hashes = tile_hashes();
  let entries = sample_ledger_entries(16);

  // Store A writes partial tile width 4 and warms both lock_reader and active WAL caches.
  store_a.write_tiles_with_data(&[TileWrite { level: 0, index: 0, hashes: &hashes[..4] }], Some((0, &entries[..4]))).unwrap();
  assert_eq!(store_a.read_tile(0, 0, 4).unwrap().as_deref(), Some(&hashes[..4]));
  assert_eq!(store_a.read_data_tile(0, 4).unwrap().as_deref(), Some(&entries[..4]));

  // Store B advances the same tile to width 10, bumping .write.lock generation.
  store_b.write_tiles_with_data(&[TileWrite { level: 0, index: 0, hashes: &hashes[..10] }], Some((0, &entries[..10]))).unwrap();

  // Store A detects the generation bump via cached lock_reader, invalidates its stale active cache, and reads fresh data.
  assert_eq!(store_a.read_tile(0, 0, 4).unwrap().as_deref(), Some(&hashes[..4]));
  assert_eq!(store_a.read_tile(0, 0, 10).unwrap().as_deref(), Some(&hashes[..10]));
  assert_eq!(store_a.read_data_tile(0, 10).unwrap().as_deref(), Some(&entries[..10]));

  // Store B promotes the tile to full (removing WAL); Store A reads from the full tile without stale cache hits.
  store_b.write_tile(0, 0, &hashes).unwrap();
  assert_eq!(store_a.read_tile(0, 0, 10).unwrap().as_deref(), Some(&hashes[..10]));
  assert_eq!(store_a.read_tile(0, 0, TILE_WIDTH).unwrap().as_deref(), Some(hashes.as_slice()));
}

#[test]
fn ledger_append_batch_matches_sequential_append_and_wal_recovery() {
  let limits = LedgerLimits { max_entries: 32, ..LedgerLimits::default() };
  let total = 600u64;

  // Sequential reference ledger on PosixTileStore.
  let tmp_seq = TempDir::new("append-batch-seq");
  let store_seq = Arc::new(PosixTileStore::new(tmp_seq.path()).unwrap());
  let mut seq_ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&store_seq) as Arc<dyn MerkleTileStore>);
  let mut entry_hashes = Vec::with_capacity(total as usize);
  for i in 0..total {
    entry_hashes.push(seq_ledger.append(format!("ev-{i}"), blake3_hash(&i.to_le_bytes())).unwrap().entry_hash);
  }

  // Batched ledger on PosixTileStore spanning partial, full-promotion, multi-tile, and empty batches.
  let tmp_batch = TempDir::new("append-batch-posix");
  let store_batch = Arc::new(PosixTileStore::new(tmp_batch.path()).unwrap());
  let mut batch_ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&store_batch) as Arc<dyn MerkleTileStore>);
  assert_eq!(batch_ledger.append_batch(std::iter::empty::<(&str, Blake3Hash)>()).unwrap(), 0);

  let mut cursor = 0u64;
  for chunk in [1u64, 15, 64, 176, 1, 300, 43] {
    let items = (cursor..cursor + chunk).map(|i| (format!("ev-{i}"), blake3_hash(&i.to_le_bytes())));
    assert_eq!(batch_ledger.append_batch(items).unwrap(), chunk as usize);
    cursor += chunk;
  }
  assert_eq!(cursor, total);

  // Validation error in a batch leaves ledger completely unchanged.
  let bad_kind = "k".repeat(DEFAULT_LEDGER_MAX_KIND_BYTES + 1);
  assert!(matches!(batch_ledger.append_batch([("ok", blake3_hash(b"ok")), (bad_kind.as_str(), blake3_hash(b"bad"))]), Err(IntegrityError::LimitExceeded { .. })));
  assert_eq!(batch_ledger.total_count(), total);

  // Identical Merkle roots, heads, evicted counts, and inclusion/consistency proofs.
  assert_eq!(batch_ledger.merkle_root(), seq_ledger.merkle_root());
  assert_eq!(batch_ledger.head(), seq_ledger.head());
  assert_eq!(batch_ledger.evicted_count(), seq_ledger.evicted_count());
  let root = batch_ledger.merkle_root();
  for seq in [0u64, 1, 15, 79, 255, 256, 257, 511, 512, 599] {
    let p_seq = seq_ledger.merkle_inclusion_proof(seq).unwrap();
    let p_batch = batch_ledger.merkle_inclusion_proof(seq).unwrap();
    assert_eq!(p_batch, p_seq);
    verify_inclusion(&p_batch, &entry_hashes[seq as usize], &root).unwrap();
    assert_eq!(batch_ledger.get_verified(seq).unwrap(), seq_ledger.get_verified(seq).unwrap());
  }

  // Reopen PosixTileStore from disk to verify WAL recovery matches sequential store.
  let wire = batch_ledger.to_postcard().unwrap();
  drop((batch_ledger, store_batch));
  let reopened = Arc::new(PosixTileStore::new(tmp_batch.path()).unwrap());
  let mut reloaded = IntegrityLedger::from_postcard_verified_with_tile_store(&wire, limits, Arc::clone(&reopened) as Arc<dyn MerkleTileStore>).unwrap();
  assert_eq!(reloaded.merkle_root(), root);
  assert_eq!(reopened.read_tile(0, 2, 88).unwrap(), store_seq.read_tile(0, 2, 88).unwrap());
  assert_eq!(reopened.read_data_tile(2, 88).unwrap(), store_seq.read_data_tile(2, 88).unwrap());

  // Subsequent single append after append_batch + reopen still succeeds with valid prefix digest.
  let next_eh = reloaded.append("after-batch", blake3_hash(b"after")).unwrap().entry_hash;
  verify_inclusion(&reloaded.merkle_inclusion_proof(total).unwrap(), &next_eh, &reloaded.merkle_root()).unwrap();
}

#[cfg(unix)]
#[test]
fn posix_tile_store_recovered_wal_serves_cache_hits_without_directory_walks() {
  use std::os::unix::fs::PermissionsExt;

  let tmp = TempDir::new("posix-recovered-no-dirwalk");
  let hashes = tile_hashes();
  let entries = sample_ledger_entries(16);
  {
    let store = PosixTileStore::new(tmp.path()).unwrap();
    store.write_tiles_with_data(&[TileWrite { level: 0, index: 0, hashes: &hashes[..8] }], Some((0, &entries[..8]))).unwrap();
  }

  let reopened = PosixTileStore::new(tmp.path()).unwrap();
  // Warm lazy lock_reader once, then remove traverse/read permissions from tile/0 and tile/data.
  assert_eq!(reopened.read_tile(0, 0, 8).unwrap().as_deref(), Some(&hashes[..8]));
  assert_eq!(reopened.read_data_tile(0, 8).unwrap().as_deref(), Some(&entries[..8]));

  let level0_dir = tmp.path().join("tile/0");
  let data_dir = tmp.path().join("tile/data");
  fs::set_permissions(&level0_dir, fs::Permissions::from_mode(0o000)).unwrap();
  fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o000)).unwrap();

  let hash_hit_full = reopened.read_tile(0, 0, 8);
  let hash_hit_prefix = reopened.read_tile(0, 0, 4);
  let data_hit_full = reopened.read_data_tile(0, 8);
  let data_hit_prefix = reopened.read_data_tile(0, 4);

  fs::set_permissions(&level0_dir, fs::Permissions::from_mode(0o700)).unwrap();
  fs::set_permissions(&data_dir, fs::Permissions::from_mode(0o700)).unwrap();

  assert_eq!(hash_hit_full.unwrap().as_deref(), Some(&hashes[..8]));
  assert_eq!(hash_hit_prefix.unwrap().as_deref(), Some(&hashes[..4]));
  assert_eq!(data_hit_full.unwrap().as_deref(), Some(&entries[..8]));
  assert_eq!(data_hit_prefix.unwrap().as_deref(), Some(&entries[..4]));
}

#[cfg(unix)]
#[test]
fn posix_tile_store_unlinked_write_lock_reopens_and_invalidates_cache() {
  let tmp = TempDir::new("posix-unlinked-write-lock");
  let hashes = tile_hashes();
  let store_a = PosixTileStore::new(tmp.path()).unwrap();
  let store_b = PosixTileStore::new(tmp.path()).unwrap();

  // Populate store_a cache and warm its cached .write.lock handle (gen == 1).
  store_a.write_tile(0, 0, &hashes[..4]).unwrap();
  assert_eq!(store_a.read_tile(0, 0, 4).unwrap().as_deref(), Some(&hashes[..4]));

  // Unlink .write.lock externally and let store_b recreate it with a new inode whose generation is also 1.
  let lock_path = tmp.path().join(".write.lock");
  fs::remove_file(&lock_path).unwrap();
  store_b.write_tile(0, 0, &hashes[..10]).unwrap();
  assert_eq!(fs::read(&lock_path).unwrap(), 1u64.to_le_bytes());

  // Even though disk_gen == 1 == store_a's previous local_gen, nlink() == 0 detects the unlinked inode,
  // reopens .write.lock, clears the stale cache, and serves fresh data from disk.
  assert_eq!(store_a.read_tile(0, 0, 10).unwrap().as_deref(), Some(&hashes[..10]));
  assert_eq!(store_a.read_tile(0, 0, 4).unwrap().as_deref(), Some(&hashes[..4]));

  // Unlinking .write.lock without recreating it also invalidates cached tiles when WAL is removed.
  store_a.write_tile(0, 1, &hashes[..6]).unwrap();
  assert_eq!(store_a.read_tile(0, 1, 6).unwrap().as_deref(), Some(&hashes[..6]));
  fs::remove_file(&lock_path).unwrap();
  fs::remove_file(store_a.tile_wal_path(0, 1).unwrap()).unwrap();
  assert_eq!(store_a.read_tile(0, 1, 6).unwrap(), None);
}

#[cfg(unix)]
#[test]
fn posix_tile_store_write_lock_gen_failure_propagates_error_without_advancing_gen() {
  const CHILD_ENV: &str = "CORDIS_INTEGRITY_LOCK_GEN_FAIL_DIR";
  let hashes = tile_hashes();
  if let Some(dir) = std::env::var_os(CHILD_ENV) {
    let dir = std::path::PathBuf::from(dir);
    let store = PosixTileStore::new(&dir).unwrap();
    // Tile (0, 0, 4) is already present, so commit_tiles performs no WAL writes and only persists
    // the next generation via write_lock_gen, which must fail with EFBIG under ulimit -f 0.
    let err = store.write_tile(0, 0, &hashes[..4]).unwrap_err();
    assert!(matches!(err, IntegrityError::Io { ref path, .. } if path.ends_with(".write.lock")), "expected .write.lock Io error, got {err:?}");
    assert_eq!(fs::read(dir.join(".write.lock")).unwrap(), 1u64.to_le_bytes());
    return;
  }

  let tmp = TempDir::new("posix-lock-gen-fail");
  {
    let store = PosixTileStore::new(tmp.path()).unwrap();
    store.write_tile(0, 0, &hashes[..4]).unwrap();
    assert_eq!(fs::read(tmp.path().join(".write.lock")).unwrap(), 1u64.to_le_bytes());
  }

  let exe = std::env::current_exe().unwrap();
  let output = std::process::Command::new("sh")
    .args(["-c", "trap '' XFSZ; ulimit -f 0; exec \"$1\" --exact tile_store::posix_tile_store_write_lock_gen_failure_propagates_error_without_advancing_gen --nocapture", "--"])
    .arg(&exe)
    .env(CHILD_ENV, tmp.path())
    .output()
    .unwrap();
  assert!(output.status.success(), "write_lock_gen failure child failed:\nstdout:\n{}\nstderr:\n{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
  assert_eq!(fs::read(tmp.path().join(".write.lock")).unwrap(), 1u64.to_le_bytes());
}

#[test]
#[ignore = "performance benchmark; run with cargo test --release -p cordis-integrity --all-features --test tile_store posix_tile_store_active_cache_hit_benchmark -- --ignored --nocapture"]
fn posix_tile_store_active_cache_hit_benchmark() {
  let tmp = TempDir::new("posix-cache-hit-bench");
  let store = Arc::new(PosixTileStore::new(tmp.path()).unwrap());
  let hashes = tile_hashes();
  let entries = sample_ledger_entries(TILE_WIDTH - 1);
  store.write_tiles_with_data(&[TileWrite { level: 0, index: 0, hashes: &hashes[..255] }], Some((0, &entries[..255]))).unwrap();

  // Warm lock_reader.
  assert_eq!(store.read_tile(0, 0, 255).unwrap().unwrap().len(), 255);
  assert_eq!(store.read_data_tile(0, 255).unwrap().unwrap().len(), 255);

  let iters = 20_000usize;
  let t0 = Instant::now();
  for _ in 0..iters {
    black_box(store.read_tile(0, 0, 255).unwrap().unwrap());
  }
  let st_hash_ns = t0.elapsed().as_nanos() as f64 / iters as f64;

  let threads = 4usize;
  let per_thread = 10_000usize;
  let start = Arc::new(std::sync::Barrier::new(threads));
  let t1 = Instant::now();
  let handles: Vec<_> = (0..threads)
    .map(|_| {
      let (s, b) = (Arc::clone(&store), Arc::clone(&start));
      std::thread::spawn(move || {
        b.wait();
        for _ in 0..per_thread {
          black_box(s.read_tile(0, 0, 255).unwrap().unwrap());
        }
      })
    })
    .collect();
  for h in handles {
    h.join().unwrap();
  }
  let mt_hash_ns = t1.elapsed().as_nanos() as f64 / (threads * per_thread) as f64;

  let start_data = Arc::new(std::sync::Barrier::new(threads));
  let t2 = Instant::now();
  let handles_data: Vec<_> = (0..threads)
    .map(|_| {
      let (s, b) = (Arc::clone(&store), Arc::clone(&start_data));
      std::thread::spawn(move || {
        b.wait();
        for _ in 0..2_000usize {
          black_box(s.read_data_tile(0, 255).unwrap().unwrap());
        }
      })
    })
    .collect();
  for h in handles_data {
    h.join().unwrap();
  }
  let mt_data_ns = t2.elapsed().as_nanos() as f64 / (threads * 2_000) as f64;

  // Post-recovery reads (after reopening store with active partial WAL on disk).
  drop(store);
  let reopened = Arc::new(PosixTileStore::new(tmp.path()).unwrap());
  assert_eq!(reopened.read_tile(0, 0, 255).unwrap().unwrap().len(), 255);
  let t3 = Instant::now();
  for _ in 0..iters {
    black_box(reopened.read_tile(0, 0, 255).unwrap().unwrap());
  }
  let rec_hash_ns = t3.elapsed().as_nanos() as f64 / iters as f64;

  println!("POSIX ACTIVE CACHE HIT: st_hash={st_hash_ns:.1} ns/op, mt4_hash={mt_hash_ns:.1} ns/op, mt4_data={mt_data_ns:.1} ns/op, post_recovery_hash={rec_hash_ns:.1} ns/op");
}

#[test]
fn memory_tile_store_complete_subtree_hash_validates_height_alignment_and_bounds() {
  fn expected_complete_root(slice: &[Blake3Hash]) -> Blake3Hash {
    let mut cur = slice.to_vec();
    while cur.len() > 1 {
      cur = cur.as_chunks::<2>().0.iter().map(|p| merkle_node_hash(&p[0], &p[1])).collect();
    }
    cur[0]
  }

  let hashes = tile_hashes();
  let store = MemoryTileStore::new();
  // Full tile at (level=0, index=0) with internal tree cache populated.
  store.write_tile(0, 0, &hashes).unwrap();
  assert!(store.is_tile_cached(0, 0));
  // Partial tile at (level=0, index=1) with 10 hashes (internal cache empty).
  store.write_tile(0, 1, &hashes[..10]).unwrap();
  assert!(!store.is_tile_cached(0, 1));

  // 1. Full tile rem_h = 9 must return None (must not return forged Blake3Hash::ZERO from internal[0]).
  assert_eq!(store.complete_subtree_hash(0, 0, 0, u32::from(TILE_HEIGHT) + 1, TILE_WIDTH), None);
  assert_eq!(store.complete_subtree_hash(0, 0, 0, 9, TILE_WIDTH), None);

  // 2. Out-of-bounds off, unaligned off, partial tile off >= width, width = 0, and width > TILE_WIDTH return None.
  assert_eq!(store.complete_subtree_hash(0, 0, TILE_WIDTH, 0, TILE_WIDTH), None);
  assert_eq!(store.complete_subtree_hash(0, 0, 1, 1, TILE_WIDTH), None);
  assert_eq!(store.complete_subtree_hash(0, 0, 2, 2, TILE_WIDTH), None);
  assert_eq!(store.complete_subtree_hash(0, 0, 128, 8, TILE_WIDTH), None);
  assert_eq!(store.complete_subtree_hash(0, 0, 0, 0, 0), None);
  assert_eq!(store.complete_subtree_hash(0, 0, 0, 0, TILE_WIDTH + 1), None);
  assert_eq!(store.complete_subtree_hash(0, 0, 3, 0, 2), None);
  assert_eq!(store.complete_subtree_hash(0, 0, 2, 1, 3), None);

  // Partial tile invalid queries: off >= width, off + span > width, unaligned, rem_h > 8, width = 0.
  assert_eq!(store.complete_subtree_hash(0, 1, 3, 0, 2), None);
  assert_eq!(store.complete_subtree_hash(0, 1, 10, 0, 10), None);
  assert_eq!(store.complete_subtree_hash(0, 1, 8, 2, 10), None);
  assert_eq!(store.complete_subtree_hash(0, 1, 1, 1, 10), None);
  assert_eq!(store.complete_subtree_hash(0, 1, 0, 0, 0), None);
  assert_eq!(store.complete_subtree_hash(0, 1, 0, 9, 10), None);
  assert_eq!(store.complete_subtree_hash(0, 1, 0, 0, 11), None);

  // 3. Overflow inputs rem_h = 64 / u32::MAX and off = usize::MAX return None without panicking.
  assert_eq!(store.complete_subtree_hash(0, 0, 0, 64, TILE_WIDTH), None);
  assert_eq!(store.complete_subtree_hash(0, 0, 0, u32::MAX, TILE_WIDTH), None);
  assert_eq!(store.complete_subtree_hash(0, 0, usize::MAX, 0, TILE_WIDTH), None);
  assert_eq!(store.complete_subtree_hash(0, 0, usize::MAX, 1, TILE_WIDTH), None);
  assert_eq!(store.complete_subtree_hash(0, 1, 0, 64, 10), None);
  assert_eq!(store.complete_subtree_hash(0, 1, usize::MAX, 0, 10), None);

  // 4. Valid aligned full-tile queries match expected_complete_root.
  assert_eq!(store.complete_subtree_hash(0, 0, 0, 8, TILE_WIDTH), Some(expected_complete_root(&hashes)));
  assert_eq!(store.complete_subtree_hash(0, 0, 255, 0, TILE_WIDTH), Some(hashes[255]));
  for rem_h in 0u32..=u32::from(TILE_HEIGHT) {
    let span = 1usize << rem_h;
    for off in (0..TILE_WIDTH).step_by(span) {
      assert_eq!(store.complete_subtree_hash(0, 0, off, rem_h, TILE_WIDTH), Some(expected_complete_root(&hashes[off..off + span])));
    }
  }
  // Full tile queried with a smaller width still validates bounds against width.
  assert_eq!(store.complete_subtree_hash(0, 0, 0, 4, 16), Some(expected_complete_root(&hashes[0..16])));
  assert_eq!(store.complete_subtree_hash(0, 0, 16, 0, 16), None);

  // 5. Valid aligned partial-tile queries match expected_complete_root.
  for &(off, rem_h, width) in &[(0usize, 0u32, 10usize), (9, 0, 10), (0, 1, 10), (8, 1, 10), (0, 2, 10), (4, 2, 10), (0, 3, 10), (0, 1, 2)] {
    let span = 1usize << rem_h;
    assert_eq!(store.complete_subtree_hash(0, 1, off, rem_h, width), Some(expected_complete_root(&hashes[off..off + span])));
  }
}

#[test]
fn evicted_inclusion_proof_reads_level0_tile_once() {
  struct Level0CountingStore {
    inner: PosixTileStore,
    level0_reads: AtomicUsize,
  }
  impl MerkleTileStore for Level0CountingStore {
    fn read_tile(&self, level: u8, index: u64, width: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError> {
      if level == 0 {
        self.level0_reads.fetch_add(1, Ordering::Relaxed);
      }
      self.inner.read_tile(level, index, width)
    }
    fn write_tile(&self, level: u8, index: u64, hashes: &[Blake3Hash]) -> Result<(), IntegrityError> {
      self.inner.write_tile(level, index, hashes)
    }
    fn write_tiles(&self, batch: &[TileWrite<'_>]) -> Result<(), IntegrityError> {
      self.inner.write_tiles(batch)
    }
    fn read_data_tile(&self, index: u64, width: usize) -> Result<Option<Vec<LedgerEntry>>, IntegrityError> {
      self.inner.read_data_tile(index, width)
    }
    fn write_data_tile(&self, index: u64, entries: &[LedgerEntry]) -> Result<(), IntegrityError> {
      self.inner.write_data_tile(index, entries)
    }
    fn write_tiles_with_data(&self, batch: &[TileWrite<'_>], data_tile: Option<(u64, &[LedgerEntry])>) -> Result<(), IntegrityError> {
      self.inner.write_tiles_with_data(batch, data_tile)
    }
    fn write_tiles_with_data_batch(&self, batch: &[TileWrite<'_>], data_tiles: &[(u64, &[LedgerEntry])]) -> Result<(), IntegrityError> {
      self.inner.write_tiles_with_data_batch(batch, data_tiles)
    }
    fn append_tiles_with_data(&self, batch: &[TileAppend<'_>], data_tile: Option<DataTileAppend<'_>>) -> Result<(), IntegrityError> {
      self.inner.append_tiles_with_data(batch, data_tile)
    }
  }

  let dir = TempDir::new("evicted-single-read");
  let store = Arc::new(Level0CountingStore { inner: PosixTileStore::new(dir.path()).unwrap(), level0_reads: AtomicUsize::new(0) });
  let limits = LedgerLimits { max_entries: 64, ..LedgerLimits::default() };
  let mut ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&store) as Arc<dyn MerkleTileStore>);
  let mut hashes = Vec::new();
  let mut roots = Vec::new();
  append_n(&mut ledger, 0..700, "evict", &mut hashes, &mut roots);
  assert_eq!(ledger.evicted_count(), 636);

  for seq in [0u64, 17, 255, 256, 399, 511] {
    store.level0_reads.store(0, Ordering::Relaxed);
    let proof = ledger.merkle_inclusion_proof(seq).unwrap();
    assert_eq!(store.level0_reads.load(Ordering::Relaxed), 1, "expected exactly 1 level-0 read for evicted seq={seq}");
    proof.verify_inclusion(&hashes[seq as usize], &ledger.merkle_root()).unwrap();
  }
  // Evicted seq=635 lies inside the active partial level-0 tile (512..700) and hits ActiveHashTile with 0 reads.
  store.level0_reads.store(0, Ordering::Relaxed);
  let proof = ledger.merkle_inclusion_proof(635).unwrap();
  assert_eq!(store.level0_reads.load(Ordering::Relaxed), 0);
  proof.verify_inclusion(&hashes[635], &ledger.merkle_root()).unwrap();
}

#[test]
fn default_hash_tile_index_matches_memory_and_posix_across_eviction_batch_and_postcard() {
  let dir = TempDir::new("hash-tile-index-parity");
  let posix = Arc::new(PosixTileStore::new(dir.path()).unwrap());
  let limits = LedgerLimits { max_entries: 400, ..LedgerLimits::default() };
  let mut default_l = IntegrityLedger::with_limits(limits);
  let mut mem_l = IntegrityLedger::with_memory_tile_store(limits);
  let mut posix_l = IntegrityLedger::with_tile_store(limits, posix);

  let mut entry_hashes = Vec::new();
  for i in 0..300u64 {
    let p = blake3_hash(&i.to_le_bytes());
    let h = default_l.append("ev.seq", p).unwrap().entry_hash;
    assert_eq!(mem_l.append("ev.seq", p).unwrap().entry_hash, h);
    assert_eq!(posix_l.append("ev.seq", p).unwrap().entry_hash, h);
    entry_hashes.push(h);
  }
  let batch: Vec<_> = (300..700u64).map(|i| ("ev.batch", blake3_hash(&i.to_le_bytes()))).collect();
  assert_eq!(default_l.append_batch(batch.clone()).unwrap(), 400);
  assert_eq!(mem_l.append_batch(batch.clone()).unwrap(), 400);
  assert_eq!(posix_l.append_batch(batch).unwrap(), 400);
  for seq in 300..700u64 {
    entry_hashes.push(default_l.get(seq).unwrap().entry_hash);
  }
  assert_eq!(default_l.evicted_count(), 300);
  assert_eq!(default_l.merkle_root(), mem_l.merkle_root());
  assert_eq!(default_l.merkle_root(), posix_l.merkle_root());

  let check_ledger = |l: &IntegrityLedger, tag: &str| {
    // Evicted entries must still be rejected without an attached tile store.
    for evicted_seq in [0u64, 1, 255, 299] {
      assert_eq!(l.merkle_inclusion_proof(evicted_seq), Err(IntegrityError::SequenceMismatch { index: 0, expected: evicted_seq, actual: 300 }), "{tag}: expected evicted seq={evicted_seq} rejected");
    }
    // Retained entries across straddling tile 1 (300..512) and tile 2 (512..700) must match memory & posix.
    for seq in [300u64, 301, 383, 384, 511, 512, 513, 639, 699] {
      let p_def = l.merkle_inclusion_proof(seq).unwrap();
      let p_mem = mem_l.merkle_inclusion_proof(seq).unwrap();
      let p_pos = posix_l.merkle_inclusion_proof(seq).unwrap();
      assert_eq!(p_def, p_mem, "{tag}: inclusion mismatch vs memory at seq={seq}");
      assert_eq!(p_def, p_pos, "{tag}: inclusion mismatch vs posix at seq={seq}");
      p_def.verify_inclusion(&entry_hashes[seq as usize], &l.merkle_root()).unwrap();
    }
    for old_size in [300u64, 301, 512, 600, 699] {
      let c_def = l.merkle_consistency_proof(old_size).unwrap();
      let c_mem = mem_l.merkle_consistency_proof(old_size).unwrap();
      let c_pos = posix_l.merkle_consistency_proof(old_size).unwrap();
      assert_eq!(c_def, c_mem, "{tag}: consistency mismatch vs memory at old_size={old_size}");
      assert_eq!(c_def, c_pos, "{tag}: consistency mismatch vs posix at old_size={old_size}");
      let r_def = l.try_merkle_root_at(old_size).unwrap().unwrap();
      assert_eq!(r_def, mem_l.try_merkle_root_at(old_size).unwrap().unwrap(), "{tag}: root_at mismatch at {old_size}");
      assert_eq!(r_def, posix_l.try_merkle_root_at(old_size).unwrap().unwrap(), "{tag}: root_at posix mismatch at {old_size}");
      c_def.verify_consistency(&r_def, &l.merkle_root()).unwrap();
    }
    // Non-peak historical root below evicted_count must remain None on default ledger.
    assert_eq!(l.try_merkle_root_at(299).unwrap(), None, "{tag}: expected None for non-peak evicted root_at(299)");
  };

  check_ledger(&default_l, "live");
  let wire = default_l.to_postcard().unwrap();
  let mut restored = IntegrityLedger::from_postcard_verified_with_limits(&wire, limits).unwrap();
  assert_eq!(restored, default_l);
  check_ledger(&restored, "restored");

  // Appending further after deserialization must continue updating and pruning cleanly.
  let extra_payload = blake3_hash(b"post-restore");
  let h_extra = restored.append("ev.post", extra_payload).unwrap().entry_hash;
  mem_l.append("ev.post", extra_payload).unwrap();
  assert_eq!(restored.evicted_count(), 301);
  assert_eq!(restored.merkle_inclusion_proof(300), Err(IntegrityError::SequenceMismatch { index: 0, expected: 300, actual: 301 }));
  let p_last = restored.merkle_inclusion_proof(700).unwrap();
  assert_eq!(p_last, mem_l.merkle_inclusion_proof(700).unwrap());
  p_last.verify_inclusion(&h_extra, &restored.merkle_root()).unwrap();
}

#[test]
fn posix_wal_pre_encoded_entry_fast_path_matches_encode_wal_frame_byte_for_byte() {
  let dir_fast = TempDir::new("wal-fast-path");
  let dir_generic = TempDir::new("wal-generic-path");
  let store_fast = Arc::new(PosixTileStore::new(dir_fast.path()).unwrap());
  let store_generic = PosixTileStore::new(dir_generic.path()).unwrap();

  let mut ledger = IntegrityLedger::with_tile_store(LedgerLimits::default(), Arc::clone(&store_fast) as Arc<dyn MerkleTileStore>);
  let mut entries = Vec::with_capacity(255);
  for i in 0..255u64 {
    let kind = if i < 128 { "wal.varint.1byte" } else { "wal.varint.2byte.payload.kind" };
    let entry = ledger.append(kind, blake3_hash(&i.to_le_bytes())).unwrap().clone();
    entries.push(entry);
    store_generic.write_data_tile(0, &entries).unwrap();
  }

  let wal_fast = fs::read(store_fast.data_tile_wal_path(0).unwrap()).unwrap();
  let wal_generic = fs::read(store_generic.data_tile_wal_path(0).unwrap()).unwrap();
  assert_eq!(wal_fast, wal_generic, "pre-encoded single-entry WAL frames must be byte-for-byte identical across start_width 0..=254");

  let reopened = PosixTileStore::new(dir_fast.path()).unwrap();
  assert_eq!(reopened.read_data_tile(0, 255).unwrap().unwrap(), entries);
}

#[test]
fn posix_active_vec_concurrent_reads_and_external_gen_invalidation() {
  let dir = TempDir::new("active-vec-concurrent");
  let store = Arc::new(PosixTileStore::new(dir.path()).unwrap());
  let expected_entries = sample_ledger_entries(255);
  let expected_hashes: Vec<_> = expected_entries.iter().map(|e| merkle_leaf_hash(&e.entry_hash)).collect();
  let committed = Arc::new(AtomicUsize::new(0));
  let done = Arc::new(AtomicBool::new(false));

  let reader_store = Arc::clone(&store);
  let reader_committed = Arc::clone(&committed);
  let reader_done = Arc::clone(&done);
  let reader_entries = expected_entries.clone();
  let reader_hashes = expected_hashes.clone();
  let reader = std::thread::spawn(move || {
    let mut reads = 0usize;
    loop {
      let w = reader_committed.load(Ordering::Acquire);
      if w > 0 {
        let h = reader_store.read_tile(0, 0, w).unwrap().unwrap();
        assert_eq!(h, reader_hashes[..w]);
        let d = reader_store.read_data_tile(0, w).unwrap().unwrap();
        assert_eq!(d, reader_entries[..w]);
        reads += 1;
      }
      if reader_done.load(Ordering::Acquire) && reader_committed.load(Ordering::Acquire) == 254 {
        break;
      }
      std::thread::yield_now();
    }
    assert!(reads > 0);
  });

  let mut ledger = IntegrityLedger::with_tile_store(LedgerLimits::default(), Arc::clone(&store) as Arc<dyn MerkleTileStore>);
  for (i, e) in expected_entries[..254].iter().enumerate() {
    let appended = ledger.append(&e.kind, e.payload_hash).unwrap();
    assert_eq!(appended.entry_hash, e.entry_hash);
    committed.store(i + 1, Ordering::Release);
  }
  done.store(true, Ordering::Release);
  reader.join().unwrap();

  // External writer instance bumps disk generation and appends entry 255.
  let external = PosixTileStore::new(dir.path()).unwrap();
  external.append_tiles_with_data(&[TileAppend::new(0, 0, 254, expected_hashes[254], &expected_hashes)], Some(DataTileAppend::new(0, 254, &expected_entries[254], &expected_entries, None))).unwrap();
  assert_eq!(store.read_tile(0, 0, 255).unwrap().unwrap(), expected_hashes);
  assert_eq!(store.read_data_tile(0, 255).unwrap().unwrap(), expected_entries);
}

#[test]
fn posix_commit_scratch_reuse_deferred_paths_pwrite_and_rollback_recovery() {
  let dir = TempDir::new("scratch-pwrite-rollback");
  let store = Arc::new(PosixTileStore::new(dir.path()).unwrap());
  let entries = sample_ledger_entries(258);
  let leaf_hashes: Vec<_> = entries.iter().map(|e| merkle_leaf_hash(&e.entry_hash)).collect();

  // 1. Cached WAL appends across 255 sequential leaves on tile 0.
  let mut ledger = IntegrityLedger::with_tile_store(LedgerLimits::default(), Arc::clone(&store) as Arc<dyn MerkleTileStore>);
  for e in &entries[..255] {
    let appended = ledger.append(&e.kind, e.payload_hash).unwrap();
    assert_eq!(appended.entry_hash, e.entry_hash);
  }
  assert!(store.tile_wal_path(0, 0).unwrap().exists());
  assert!(store.data_tile_wal_path(0).unwrap().exists());
  assert_eq!(store.read_tile(0, 0, 255).unwrap().unwrap(), leaf_hashes[..255]);
  assert_eq!(store.read_data_tile(0, 255).unwrap().unwrap(), entries[..255]);

  // 2. Full-tile promotion on leaf 255 (256th entry) prunes WAL and publishes immutable full tiles.
  let promoted = ledger.append(&entries[255].kind, entries[255].payload_hash).unwrap();
  assert_eq!(promoted.entry_hash, entries[255].entry_hash);
  assert!(store.tile_path(0, 0, TILE_WIDTH).unwrap().exists());
  assert!(store.data_tile_path(0, TILE_WIDTH).unwrap().exists());
  assert!(!store.tile_wal_path(0, 0).unwrap().exists());
  assert!(!store.data_tile_wal_path(0).unwrap().exists());
  assert_eq!(store.read_tile(0, 0, TILE_WIDTH).unwrap().unwrap(), leaf_hashes[..256]);
  assert_eq!(store.read_data_tile(0, TILE_WIDTH).unwrap().unwrap(), entries[..256]);

  // 3. Cross-instance generation invalidation via pwrite lock gen bump.
  let external = PosixTileStore::new(dir.path()).unwrap();
  external.append_tiles_with_data(&[TileAppend::new(0, 1, 0, leaf_hashes[256], &leaf_hashes[256..257])], Some(DataTileAppend::new(1, 0, &entries[256], &entries[256..257], None))).unwrap();
  assert_eq!(store.read_tile(0, 1, 1).unwrap().unwrap(), leaf_hashes[256..257]);
  assert_eq!(store.read_data_tile(1, 1).unwrap().unwrap(), entries[256..257]);

  // 4. Mid-batch I/O failure rollback: append to existing tile (0, 1) + data tile 1 while a blocker
  // prevents creating WAL for (1, 1), then verify rollback truncation & clean scratch retry.
  let wal_data_1 = store.data_tile_wal_path(1).unwrap();
  let wal_hash_0_1 = store.tile_wal_path(0, 1).unwrap();
  let prev_data_wal_len = fs::metadata(&wal_data_1).unwrap().len();
  let prev_hash_wal_len = fs::metadata(&wal_hash_0_1).unwrap().len();

  let blocker_pdir = store.tile_wal_path(1, 1).unwrap().parent().unwrap().to_path_buf();
  fs::create_dir_all(blocker_pdir.parent().unwrap()).unwrap();
  fs::write(&blocker_pdir, b"not-a-directory").unwrap();

  let level1_hash = [blake3_hash(b"level1-tile1-entry0")];
  let fail_res = store.append_tiles_with_data(
    &[TileAppend::new(0, 1, 1, leaf_hashes[257], &leaf_hashes[256..258]), TileAppend::new(1, 1, 0, level1_hash[0], &level1_hash)],
    Some(DataTileAppend::new(1, 1, &entries[257], &entries[256..258], None)),
  );
  assert!(matches!(fail_res, Err(IntegrityError::Io { .. })));
  // Earlier WALs in the failed batch must be truncated back to their pre-commit lengths.
  assert_eq!(fs::metadata(&wal_data_1).unwrap().len(), prev_data_wal_len);
  assert_eq!(fs::metadata(&wal_hash_0_1).unwrap().len(), prev_hash_wal_len);
  assert_eq!(store.read_tile(0, 1, 1).unwrap().unwrap(), leaf_hashes[256..257]);
  assert_eq!(store.read_data_tile(1, 1).unwrap().unwrap(), entries[256..257]);
  assert_eq!(store.read_tile(0, 1, 2).unwrap(), None);
  assert_eq!(store.read_data_tile(1, 2).unwrap(), None);

  // Remove the blocker and retry on the SAME store instance to confirm scratch buffers were cleared.
  fs::remove_file(&blocker_pdir).unwrap();
  store
    .append_tiles_with_data(
      &[TileAppend::new(0, 1, 1, leaf_hashes[257], &leaf_hashes[256..258]), TileAppend::new(1, 1, 0, level1_hash[0], &level1_hash)],
      Some(DataTileAppend::new(1, 1, &entries[257], &entries[256..258], None)),
    )
    .unwrap();
  assert_eq!(store.read_tile(0, 1, 2).unwrap().unwrap(), leaf_hashes[256..258]);
  assert_eq!(store.read_data_tile(1, 2).unwrap().unwrap(), entries[256..258]);
  assert_eq!(store.read_tile(1, 1, 1).unwrap().unwrap(), level1_hash);

  // Fresh reopen from disk matches exact on-disk WAL and full-tile state.
  let reopened = PosixTileStore::new(dir.path()).unwrap();
  assert_eq!(reopened.read_tile(0, 0, TILE_WIDTH).unwrap().unwrap(), leaf_hashes[..256]);
  assert_eq!(reopened.read_data_tile(0, TILE_WIDTH).unwrap().unwrap(), entries[..256]);
  assert_eq!(reopened.read_tile(0, 1, 2).unwrap().unwrap(), leaf_hashes[256..258]);
  assert_eq!(reopened.read_data_tile(1, 2).unwrap().unwrap(), entries[256..258]);
  assert_eq!(reopened.read_tile(1, 1, 1).unwrap().unwrap(), level1_hash);
}

#[cfg(unix)]
#[test]
#[ignore = "worker invoked by posix_tile_store_sigkill_mid_wal_append_and_promotion_recovers_cleanly"]
fn posix_tile_store_sigkill_writer_worker() {
  use std::io::{self, Write as _};

  let Ok(dir) = std::env::var("CORDIS_TILE_SIGKILL_DIR") else { return };
  let prefix = std::env::var("CORDIS_TILE_SIGKILL_PREFIX").unwrap_or_default();
  let start: u64 = std::env::var("CORDIS_TILE_SIGKILL_START").ok().and_then(|s| s.parse().ok()).unwrap_or(0);
  let max_count: u64 = std::env::var("CORDIS_TILE_SIGKILL_MAX").ok().and_then(|s| s.parse().ok()).unwrap_or(4_096);

  let limits = LedgerLimits { max_entries: 32, ..LedgerLimits::default() };
  let store = Arc::new(PosixTileStore::with_prefix(&dir, &prefix).unwrap());
  let mut ledger = if start == 0 {
    IntegrityLedger::with_tile_store(limits, store)
  } else {
    let mut l = IntegrityLedger::with_limits(limits);
    for i in 0..start {
      l.append(format!("sk-{i}"), blake3_hash(&i.to_le_bytes())).unwrap();
    }
    l.attach_tile_store(store).unwrap();
    l
  };

  let mut stdout = io::stdout().lock();
  for seq in start..max_count {
    ledger.append(format!("sk-{seq}"), blake3_hash(&seq.to_le_bytes())).unwrap();
    writeln!(stdout, "PROGRESS:{}", seq + 1).unwrap();
    stdout.flush().unwrap();
  }
  drop(stdout);

  if std::env::var_os("CORDIS_TILE_SIGKILL_HOLD_AT_MAX").is_some() {
    let mut buf = [0u8; 1];
    let _ = io::Read::read(&mut io::stdin(), &mut buf);
  }
}

#[cfg(unix)]
fn collect_tile_store_temps(root: &std::path::Path, label: &str) -> std::collections::BTreeSet<std::path::PathBuf> {
  fn walk(dir: &std::path::Path, root: &std::path::Path, label: &str, temps: &mut std::collections::BTreeSet<std::path::PathBuf>) {
    for entry in fs::read_dir(dir).unwrap().flatten() {
      let path = entry.path();
      if path.is_dir() {
        walk(&path, root, label, temps);
        continue;
      }
      let name = entry.file_name().to_string_lossy().into_owned();
      if name.starts_with(".tmp.") {
        temps.insert(path.strip_prefix(root).unwrap().to_path_buf());
      } else {
        let is_expected = name == "wal" || name == ".write.lock" || name.bytes().all(|b| b.is_ascii_digit()) || name.strip_suffix(".p").is_some_and(|s| s.bytes().all(|b| b.is_ascii_digit()));
        assert!(is_expected, "{label}: unexpected non-temp file in tile store: {}", path.display());
      }
    }
  }

  let mut temps = std::collections::BTreeSet::new();
  if root.exists() {
    walk(root, root, label, &mut temps);
  }
  temps
}

#[cfg(unix)]
#[test]
fn posix_tile_store_sigkill_mid_wal_append_and_promotion_recovers_cleanly() {
  use std::io::{BufRead as _, BufReader};
  use std::os::unix::process::ExitStatusExt as _;
  use std::process::{Command, Stdio};

  const PREFIX: &str = "sigkill/v1";
  const FINAL_TARGET: u64 = 520;
  let limits = LedgerLimits { max_entries: 32, ..LedgerLimits::default() };

  // Dynamically extendable deterministic reference entries, leaf hashes, and Merkle roots.
  struct RefState {
    ledger: IntegrityLedger,
    entries: Vec<LedgerEntry>,
    leaf_hashes: Vec<Blake3Hash>,
    entry_hashes: Vec<Blake3Hash>,
    roots: Vec<Blake3Hash>,
  }
  impl RefState {
    fn new(limits: LedgerLimits) -> Self {
      let ledger = IntegrityLedger::with_limits(limits);
      let roots = vec![ledger.merkle_root()];
      Self { ledger, entries: Vec::new(), leaf_hashes: Vec::new(), entry_hashes: Vec::new(), roots }
    }
    fn ensure_len(&mut self, target: u64) {
      while (self.entries.len() as u64) < target {
        let i = self.entries.len() as u64;
        let e = self.ledger.append(format!("sk-{i}"), blake3_hash(&i.to_le_bytes())).unwrap().clone();
        self.entry_hashes.push(e.entry_hash);
        self.leaf_hashes.push(merkle_leaf_hash(&e.entry_hash));
        self.entries.push(e);
        self.roots.push(self.ledger.merkle_root());
      }
    }
  }
  let mut refs = RefState::new(limits);
  refs.ensure_len(FINAL_TARGET);

  let probe_hash_count = |store: &PosixTileStore| -> u64 {
    let mut total = 0u64;
    for tile_idx in 0u64..64 {
      if store.read_tile(0, tile_idx, TILE_WIDTH).unwrap().is_some() {
        total += TILE_WIDTH as u64;
        continue;
      }
      let mut lo = 0usize;
      let mut hi = TILE_WIDTH - 1;
      while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        if store.read_tile(0, tile_idx, mid).unwrap().is_some() {
          lo = mid;
        } else {
          hi = mid - 1;
        }
      }
      total += lo as u64;
      break;
    }
    total
  };

  let probe_data_count = |store: &PosixTileStore| -> u64 {
    let mut total = 0u64;
    for tile_idx in 0u64..64 {
      if store.read_data_tile(tile_idx, TILE_WIDTH).unwrap().is_some() {
        total += TILE_WIDTH as u64;
        continue;
      }
      let mut lo = 0usize;
      let mut hi = TILE_WIDTH - 1;
      while lo < hi {
        let mid = (lo + hi).div_ceil(2);
        if store.read_data_tile(tile_idx, mid).unwrap().is_some() {
          lo = mid;
        } else {
          hi = mid - 1;
        }
      }
      total += lo as u64;
      break;
    }
    total
  };

  let spawn_and_sigkill = |dir: &std::path::Path, start: u64, kill_after: u64, max_count: u64, hold_at_max: bool| -> u64 {
    let exe = std::env::current_exe().unwrap();
    let mut cmd = Command::new(&exe);
    cmd
      .args(["--exact", "tile_store::posix_tile_store_sigkill_writer_worker", "--ignored", "--nocapture"])
      .env("CORDIS_TILE_SIGKILL_DIR", dir)
      .env("CORDIS_TILE_SIGKILL_PREFIX", PREFIX)
      .env("CORDIS_TILE_SIGKILL_START", start.to_string())
      .env("CORDIS_TILE_SIGKILL_MAX", max_count.to_string())
      .stdin(if hold_at_max { Stdio::piped() } else { Stdio::null() })
      .stdout(Stdio::piped())
      .stderr(Stdio::inherit());
    if hold_at_max {
      cmd.env("CORDIS_TILE_SIGKILL_HOLD_AT_MAX", "1");
    }
    let mut child = cmd.spawn().unwrap();
    let _stdin_hold = child.stdin.take();

    let mut reader = BufReader::new(child.stdout.take().unwrap());
    let mut line = String::new();
    let mut last_reported = start;
    loop {
      line.clear();
      let n = reader.read_line(&mut line).unwrap();
      assert!(n > 0, "tile SIGKILL worker exited before reaching PROGRESS:{kill_after} (last={last_reported})");
      if let Some(rest) = line.trim().strip_prefix("PROGRESS:")
        && let Ok(count) = rest.parse::<u64>()
      {
        last_reported = count;
        if count >= kill_after {
          break;
        }
      }
    }

    // Immediately deliver real SIGKILL (kill -9) while the worker is executing the next WAL append / promotion.
    child.kill().unwrap();
    let status = child.wait().unwrap();
    assert_eq!(status.signal(), Some(9), "expected worker to be terminated by SIGKILL (9), got {status:?}");
    last_reported
  };

  let tmp = TempDir::new("tile-sigkill");

  let verify_recovered = |refs: &mut RefState, store: &PosixTileStore, min_expected: u64, label: &str| -> u64 {
    let hash_count = probe_hash_count(store);
    let data_count = probe_data_count(store);
    assert!(hash_count >= min_expected, "{label}: recovered hash_count {hash_count} < reported {min_expected}");
    assert!(data_count == hash_count || data_count == hash_count + 1, "{label}: unexpected data/hash divergence: data_count={data_count}, hash_count={hash_count}");

    refs.ensure_len(hash_count.max(data_count));

    let check_hash = hash_count as usize;
    for tile_idx in 0..check_hash.div_ceil(TILE_WIDTH) {
      let start = tile_idx * TILE_WIDTH;
      let width = (check_hash - start).min(TILE_WIDTH);
      let got = store.read_tile(0, tile_idx as u64, width).unwrap().unwrap();
      assert_eq!(got, refs.leaf_hashes[start..start + width], "{label}: hash tile (0, {tile_idx}) mismatch");
    }

    let check_data = data_count as usize;
    for tile_idx in 0..check_data.div_ceil(TILE_WIDTH) {
      let start = tile_idx * TILE_WIDTH;
      let width = (check_data - start).min(TILE_WIDTH);
      let got = store.read_data_tile(tile_idx as u64, width).unwrap().unwrap();
      assert_eq!(got, refs.entries[start..start + width], "{label}: data tile {tile_idx} mismatch");
    }

    let root = tile_merkle_root(store, hash_count).unwrap();
    assert_eq!(root, refs.roots[hash_count as usize], "{label}: Merkle root mismatch at {hash_count}");
    verify_inclusion(&tile_inclusion_proof(store, hash_count, 0).unwrap(), &refs.entry_hashes[0], &root).unwrap();
    verify_inclusion(&tile_inclusion_proof(store, hash_count, hash_count - 1).unwrap(), &refs.entry_hashes[(hash_count - 1) as usize], &root).unwrap();
    verify_consistency(&tile_consistency_proof(store, 1, hash_count).unwrap(), &refs.roots[1], &root).unwrap();

    // Immutability / anti-split-view: conflicting write at tile (0, 0) must be rejected after recovery.
    assert!(matches!(store.write_tile(0, 0, &[blake3_hash(b"sigkill-split-view-fork")]), Err(IntegrityError::Io { .. })));
    hash_count
  };

  // Round 1: SIGKILL mid-WAL-append on active partial tile 0, strictly capped below 255 entries so Round 2
  // always crosses the 256-entry full-tile promotion boundary.
  let reported_r1 = spawn_and_sigkill(tmp.path(), 0, 16, 240, true);
  let _ = collect_tile_store_temps(tmp.path(), "round1-post-kill");
  let recovered_r1 = {
    let reopened = PosixTileStore::with_prefix(tmp.path(), PREFIX).unwrap();
    let r1_recovered_temps = collect_tile_store_temps(tmp.path(), "round1-post-recovery");
    assert!(r1_recovered_temps.is_empty(), "round1 recovery must sweep all orphaned temp files: {r1_recovered_temps:?}");
    verify_recovered(&mut refs, &reopened, reported_r1, "round1-wal-append")
  };
  assert!(recovered_r1 < 255, "round1 must remain below the 255-entry boundary so round2 always promotes tile 0 (got {recovered_r1})");

  // Advance close to the 256-entry full-tile promotion boundary.
  let start_r2 = if recovered_r1 < 252 {
    let reopened = Arc::new(PosixTileStore::with_prefix(tmp.path(), PREFIX).unwrap());
    let mut ledger = IntegrityLedger::with_limits(limits);
    for i in 0..recovered_r1 {
      ledger.append(format!("sk-{i}"), blake3_hash(&i.to_le_bytes())).unwrap();
    }
    ledger.attach_tile_store(reopened).unwrap();
    let batch: Vec<_> = (recovered_r1..252).map(|i| (format!("sk-{i}"), blake3_hash(&i.to_le_bytes()))).collect();
    ledger.append_batch(batch).unwrap();
    252
  } else {
    recovered_r1
  };
  assert!(start_r2 < 255, "round2 must start below entry 255 (got {start_r2})");
  let r1_post_temps = collect_tile_store_temps(tmp.path(), "round1-post-advance");
  assert!(r1_post_temps.is_empty(), "round1 recovery/advance leaked temp files: {r1_post_temps:?}");

  // Round 2: SIGKILL right as the worker enters the 256th append (full-tile promotion & level-1 tile write).
  let reported_r2 = spawn_and_sigkill(tmp.path(), start_r2, 255, 255 + 4_096, false);
  let _ = collect_tile_store_temps(tmp.path(), "round2-post-kill");
  let recovered_r2 = {
    let reopened = PosixTileStore::with_prefix(tmp.path(), PREFIX).unwrap();
    let r2_recovered_temps = collect_tile_store_temps(tmp.path(), "round2-post-recovery");
    assert!(r2_recovered_temps.is_empty(), "round2 recovery must sweep all orphaned temp files: {r2_recovered_temps:?}");
    verify_recovered(&mut refs, &reopened, reported_r2, "round2-tile-promotion")
  };

  // Continue appending on a fresh reopened store through final_target (>= 520) to verify zero wedged locks/WALs
  // and that no unexpected temp files block recovery or full-tile promotion.
  let final_target = recovered_r2.max(FINAL_TARGET);
  refs.ensure_len(final_target);
  if recovered_r2 < final_target {
    let reopened = Arc::new(PosixTileStore::with_prefix(tmp.path(), PREFIX).unwrap());
    let mut ledger = IntegrityLedger::with_limits(limits);
    for i in 0..recovered_r2 {
      ledger.append(format!("sk-{i}"), blake3_hash(&i.to_le_bytes())).unwrap();
    }
    ledger.attach_tile_store(reopened).unwrap();
    for i in recovered_r2..final_target {
      ledger.append(format!("sk-{i}"), blake3_hash(&i.to_le_bytes())).unwrap();
    }
    assert_eq!(ledger.merkle_root(), refs.roots[final_target as usize]);
  }

  let final_temps = collect_tile_store_temps(tmp.path(), "final-post-recovery");
  assert!(final_temps.is_empty(), "post-recovery appends/promotions leaked temp files: {final_temps:?}");

  let final_store = PosixTileStore::with_prefix(tmp.path(), PREFIX).unwrap();
  assert!(final_store.tile_path(0, 0, TILE_WIDTH).unwrap().exists());
  assert!(final_store.tile_path(0, 1, TILE_WIDTH).unwrap().exists());
  assert!(final_store.data_tile_path(0, TILE_WIDTH).unwrap().exists());
  assert!(final_store.data_tile_path(1, TILE_WIDTH).unwrap().exists());
  let final_root = tile_merkle_root(&final_store, final_target).unwrap();
  assert_eq!(final_root, refs.roots[final_target as usize]);
  for seq in [0u64, 127, 255, 256, 511, final_target - 1] {
    verify_inclusion(&tile_inclusion_proof(&final_store, final_target, seq).unwrap(), &refs.entry_hashes[seq as usize], &final_root).unwrap();
  }
  for old_size in [1u64, 255, 256, 512, final_target] {
    verify_consistency(&tile_consistency_proof(&final_store, old_size, final_target).unwrap(), &refs.roots[old_size as usize], &final_root).unwrap();
  }
}

#[derive(Clone, Copy)]
struct SplitMix64(u64);

impl SplitMix64 {
  const fn new(seed: u64) -> Self {
    Self(seed)
  }

  fn next_u64(&mut self) -> u64 {
    self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = self.0;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
  }

  fn gen_range(&mut self, upper: u64) -> u64 {
    debug_assert!(upper > 0);
    self.next_u64() % upper
  }

  fn gen_range_usize(&mut self, lo: usize, hi_inclusive: usize) -> usize {
    lo + (self.gen_range((hi_inclusive - lo + 1) as u64) as usize)
  }
}

fn assert_error_parity<T: core::fmt::Debug>(mem_res: Result<T, IntegrityError>, posix_res: Result<T, IntegrityError>, seed: u64, step: usize, op: &str) {
  match (mem_res, posix_res) {
    (Err(mem_err), Err(posix_err)) => {
      assert_eq!(std::mem::discriminant(&mem_err), std::mem::discriminant(&posix_err), "seed={seed:#018x} step={step} op={op}: error variant mismatch (mem={mem_err:?}, posix={posix_err:?})");
      if !matches!(mem_err, IntegrityError::Io { .. }) {
        assert_eq!(mem_err, posix_err, "seed={seed:#018x} step={step} op={op}: non-IO error payload mismatch");
      }
    }
    (mem_other, posix_other) => {
      panic!("seed={seed:#018x} step={step} op={op}: expected Err on both stores, got mem={mem_other:?}, posix={posix_other:?}");
    }
  }
}

fn verify_error_case_parity(mem_store: &MemoryTileStore, posix_store: &PosixTileStore, total: u64, rng: &mut SplitMix64, seed: u64, step: usize) {
  let oob_offset = 1 + rng.gen_range(16);
  assert_error_parity(tile_merkle_root(mem_store, total + oob_offset), tile_merkle_root(posix_store, total + oob_offset), seed, step, "tile_merkle_root(oob_size)");
  assert_error_parity(tile_inclusion_proof(mem_store, total, total), tile_inclusion_proof(posix_store, total, total), seed, step, "tile_inclusion_proof(leaf==size)");
  assert_error_parity(tile_inclusion_proof(mem_store, total, total + oob_offset), tile_inclusion_proof(posix_store, total, total + oob_offset), seed, step, "tile_inclusion_proof(leaf>size)");
  assert_error_parity(tile_inclusion_proof(mem_store, 0, 0), tile_inclusion_proof(posix_store, 0, 0), seed, step, "tile_inclusion_proof(empty)");
  assert_error_parity(tile_inclusion_proof(mem_store, total + oob_offset, 0), tile_inclusion_proof(posix_store, total + oob_offset, 0), seed, step, "tile_inclusion_proof(oob_tree_size)");
  assert_error_parity(tile_consistency_proof(mem_store, total + oob_offset, total), tile_consistency_proof(posix_store, total + oob_offset, total), seed, step, "tile_consistency_proof(old>new)");
  let oob_new = total + oob_offset;
  let valid_old = if total > 0 { 1 + rng.gen_range(total) } else { 1 };
  let oob_new_strict = oob_new.max(valid_old + 1);
  assert_error_parity(tile_consistency_proof(mem_store, valid_old, oob_new_strict), tile_consistency_proof(posix_store, valid_old, oob_new_strict), seed, step, "tile_consistency_proof(oob_new_size)");

  // Invalid tile coordinates (width 0, width > TILE_WIDTH, level > MAX_TILE_LEVEL).
  assert_error_parity(mem_store.read_tile(0, 0, 0), posix_store.read_tile(0, 0, 0), seed, step, "read_tile(width=0)");
  assert_error_parity(mem_store.read_tile(0, 0, TILE_WIDTH + 1), posix_store.read_tile(0, 0, TILE_WIDTH + 1), seed, step, "read_tile(width>256)");
  assert_error_parity(mem_store.read_tile(MAX_TILE_LEVEL + 1, 0, 1), posix_store.read_tile(MAX_TILE_LEVEL + 1, 0, 1), seed, step, "read_tile(level>max)");
  assert_error_parity(mem_store.read_data_tile(0, 0), posix_store.read_data_tile(0, 0), seed, step, "read_data_tile(width=0)");
  assert_error_parity(mem_store.read_data_tile(0, TILE_WIDTH + 1), posix_store.read_data_tile(0, TILE_WIDTH + 1), seed, step, "read_data_tile(width>256)");

  // Out-of-range existing-tile width and nonexistent tile index must return Ok(None) on both stores.
  let missing_tile_idx = (total / TILE_WIDTH as u64) + 1 + rng.gen_range(8);
  assert_eq!(
    mem_store.read_tile(0, missing_tile_idx, 1).unwrap(),
    posix_store.read_tile(0, missing_tile_idx, 1).unwrap(),
    "seed={seed:#018x} step={step} op=read_tile(missing_idx={missing_tile_idx})"
  );
  assert!(posix_store.read_tile(0, missing_tile_idx, 1).unwrap().is_none(), "seed={seed:#018x} step={step} op=read_tile(missing_idx={missing_tile_idx}): expected None");
  assert_eq!(
    mem_store.read_data_tile(missing_tile_idx, 1).unwrap(),
    posix_store.read_data_tile(missing_tile_idx, 1).unwrap(),
    "seed={seed:#018x} step={step} op=read_data_tile(missing_idx={missing_tile_idx})"
  );
  assert!(posix_store.read_data_tile(missing_tile_idx, 1).unwrap().is_none(), "seed={seed:#018x} step={step} op=read_data_tile(missing_idx={missing_tile_idx}): expected None");

  let rem = (total % TILE_WIDTH as u64) as usize;
  if rem > 0 {
    let active_tile = total / TILE_WIDTH as u64;
    let over_width = rem + 1;
    assert_eq!(
      mem_store.read_tile(0, active_tile, over_width).unwrap(),
      posix_store.read_tile(0, active_tile, over_width).unwrap(),
      "seed={seed:#018x} step={step} op=read_tile(over_partial_width={over_width})"
    );
    assert!(posix_store.read_tile(0, active_tile, over_width).unwrap().is_none(), "seed={seed:#018x} step={step} op=read_tile(over_partial_width={over_width}): expected None");
    assert_eq!(
      mem_store.read_data_tile(active_tile, over_width).unwrap(),
      posix_store.read_data_tile(active_tile, over_width).unwrap(),
      "seed={seed:#018x} step={step} op=read_data_tile(over_partial_width={over_width})"
    );
    assert!(posix_store.read_data_tile(active_tile, over_width).unwrap().is_none(), "seed={seed:#018x} step={step} op=read_data_tile(over_partial_width={over_width}): expected None");
  }

  // Conflicting overwrite of an existing tile prefix must fail with Io on both stores.
  if total > 0 {
    let conflicting = [blake3_hash(b"differential-conflicting-leaf")];
    assert_error_parity(mem_store.write_tile(0, 0, &conflicting), posix_store.write_tile(0, 0, &conflicting), seed, step, "write_tile(conflicting_prefix)");
  }
}

struct ShadowGroundTruth {
  entries: Vec<LedgerEntry>,
  entry_hashes: Vec<Blake3Hash>,
  leaf_hashes: Vec<Blake3Hash>,
  roots: Vec<Blake3Hash>,
}

impl ShadowGroundTruth {
  fn new() -> Self {
    Self { entries: Vec::new(), entry_hashes: Vec::new(), leaf_hashes: Vec::new(), roots: vec![merkle_empty_root()] }
  }

  fn len(&self) -> u64 {
    self.entries.len() as u64
  }

  fn push(&mut self, entry: LedgerEntry, root: Blake3Hash) {
    self.entry_hashes.push(entry.entry_hash);
    self.leaf_hashes.push(merkle_leaf_hash(&entry.entry_hash));
    self.entries.push(entry);
    self.roots.push(root);
  }
}

fn verify_full_persistence_parity(mem_store: &MemoryTileStore, posix_store: &PosixTileStore, truth: &ShadowGroundTruth, rng: &mut SplitMix64, seed: u64, step: usize) {
  let total = truth.len();
  let mem_root = tile_merkle_root(mem_store, total).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=reopen_root(mem, size={total}): {e:?}"));
  let posix_root = tile_merkle_root(posix_store, total).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=reopen_root(posix, size={total}): {e:?}"));
  assert_eq!(posix_root, mem_root, "seed={seed:#018x} step={step} op=reopen_root(size={total}): posix vs mem mismatch");
  assert_eq!(posix_root, truth.roots[total as usize], "seed={seed:#018x} step={step} op=reopen_root(size={total}): posix vs expected mismatch");

  // Verify every level-0 hash tile and data tile across the entire tree.
  let tile_count = (total as usize).div_ceil(TILE_WIDTH);
  for tile_idx in 0..tile_count {
    let start = tile_idx * TILE_WIDTH;
    let width = (truth.entries.len() - start).min(TILE_WIDTH);
    let mem_h = mem_store.read_tile(0, tile_idx as u64, width).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=reopen_read_tile(mem, 0, {tile_idx}, {width}): {e:?}"));
    let posix_h = posix_store.read_tile(0, tile_idx as u64, width).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=reopen_read_tile(posix, 0, {tile_idx}, {width}): {e:?}"));
    assert_eq!(posix_h, mem_h, "seed={seed:#018x} step={step} op=reopen_hash_tile(0, {tile_idx}, {width})");
    assert_eq!(posix_h.as_deref(), Some(&truth.leaf_hashes[start..start + width]), "seed={seed:#018x} step={step} op=reopen_hash_tile_ground_truth(0, {tile_idx}, {width})");

    let mem_d = mem_store.read_data_tile(tile_idx as u64, width).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=reopen_read_data_tile(mem, {tile_idx}, {width}): {e:?}"));
    let posix_d = posix_store.read_data_tile(tile_idx as u64, width).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=reopen_read_data_tile(posix, {tile_idx}, {width}): {e:?}"));
    assert_eq!(posix_d, mem_d, "seed={seed:#018x} step={step} op=reopen_data_tile({tile_idx}, {width})");
    assert_eq!(posix_d.as_deref(), Some(&truth.entries[start..start + width]), "seed={seed:#018x} step={step} op=reopen_data_tile_ground_truth({tile_idx}, {width})");
  }

  // Verify level-1 hash tiles once at least one full level-0 tile exists.
  let full_l0 = (total as usize) / TILE_WIDTH;
  if full_l0 > 0 {
    let l1_tiles = full_l0.div_ceil(TILE_WIDTH);
    for tile_idx in 0..l1_tiles {
      let start = tile_idx * TILE_WIDTH;
      let width = (full_l0 - start).min(TILE_WIDTH);
      let mem_h = mem_store.read_tile(1, tile_idx as u64, width).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=reopen_l1(mem, {tile_idx}, {width}): {e:?}"));
      let posix_h = posix_store.read_tile(1, tile_idx as u64, width).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=reopen_l1(posix, {tile_idx}, {width}): {e:?}"));
      assert_eq!(posix_h, mem_h, "seed={seed:#018x} step={step} op=reopen_l1_hash_tile({tile_idx}, {width})");
      assert!(posix_h.is_some(), "seed={seed:#018x} step={step} op=reopen_l1_hash_tile({tile_idx}, {width}): expected Some");
    }
  }

  // Verify boundary and sampled inclusion & consistency proofs across both stores.
  if total > 0 {
    let mut probe_seqs = vec![0u64, total - 1];
    for boundary in [1u64, 127, 128, 255, 256, 257, 511, 512, 513] {
      if boundary < total {
        probe_seqs.push(boundary);
      }
    }
    probe_seqs.push(rng.gen_range(total));
    for seq in probe_seqs {
      let mem_p = tile_inclusion_proof(mem_store, total, seq).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=reopen_inc(mem, total={total}, seq={seq}): {e:?}"));
      let posix_p = tile_inclusion_proof(posix_store, total, seq).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=reopen_inc(posix, total={total}, seq={seq}): {e:?}"));
      assert_eq!(posix_p, mem_p, "seed={seed:#018x} step={step} op=reopen_inc_parity(total={total}, seq={seq})");
      verify_inclusion(&posix_p, &truth.entry_hashes[seq as usize], &posix_root).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=reopen_verify_inc(total={total}, seq={seq}): {e:?}"));
    }
  }

  let mut probe_old_sizes = vec![0u64, total];
  for boundary in [1u64, 2, 128, 255, 256, 257, 511, 512, 513] {
    if boundary <= total {
      probe_old_sizes.push(boundary);
    }
  }
  if total > 0 {
    probe_old_sizes.push(rng.gen_range(total + 1));
  }
  for old_size in probe_old_sizes {
    let mem_c = tile_consistency_proof(mem_store, old_size, total).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=reopen_con(mem, old={old_size}, new={total}): {e:?}"));
    let posix_c = tile_consistency_proof(posix_store, old_size, total).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=reopen_con(posix, old={old_size}, new={total}): {e:?}"));
    assert_eq!(posix_c, mem_c, "seed={seed:#018x} step={step} op=reopen_con_parity(old={old_size}, new={total})");
    verify_consistency(&posix_c, &truth.roots[old_size as usize], &posix_root).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=reopen_verify_con(old={old_size}, new={total}): {e:?}"));
  }
}

fn append_batch_shadow(
  ledgers: (&mut IntegrityLedger, &mut IntegrityLedger), stores: (&MemoryTileStore, &PosixTileStore), truth: &mut ShadowGroundTruth, batch_len: usize, tag: &str, rng: &mut SplitMix64,
  ctx: (u64, usize),
) {
  let ((mem_ledger, posix_ledger), (mem_store, posix_store), (seed, step)) = (ledgers, stores, ctx);
  let prev_total = truth.len();
  let mut prev_hash = truth.entry_hashes.last().copied().unwrap_or(Blake3Hash::ZERO);
  let mut specs = Vec::with_capacity(batch_len);
  let mut batch_mem = Vec::with_capacity(batch_len);
  let mut batch_posix = Vec::with_capacity(batch_len);
  for j in 0..batch_len {
    let seq = prev_total + j as u64;
    let kind = format!("{tag}{}-{seq}", rng.gen_range(16));
    let payload_hash = blake3_hash(&rng.next_u64().to_le_bytes());
    let entry_hash = LedgerEntry::compute_entry_hash(seq, &prev_hash, &payload_hash, &kind);
    specs.push(LedgerEntry { seq, prev_hash, payload_hash, kind: kind.clone(), entry_hash });
    prev_hash = entry_hash;
    batch_mem.push((kind.clone(), payload_hash));
    batch_posix.push((kind, payload_hash));
  }
  let mem_added = mem_ledger.append_batch(batch_mem).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=append_batch(mem, len={batch_len}): {e:?}"));
  let posix_added = posix_ledger.append_batch(batch_posix).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=append_batch(posix, len={batch_len}): {e:?}"));
  assert_eq!((posix_added, mem_added), (batch_len, batch_len), "seed={seed:#018x} step={step} op=append_batch_count(len={batch_len})");
  assert_eq!(posix_ledger.merkle_root(), mem_ledger.merkle_root(), "seed={seed:#018x} step={step} op=append_batch_root(len={batch_len})");
  assert_eq!(posix_ledger.total_count(), mem_ledger.total_count(), "seed={seed:#018x} step={step} op=append_batch_total_count(len={batch_len})");

  for entry in specs {
    let intermediate = truth.len() + 1;
    let r_mem = tile_merkle_root(mem_store, intermediate).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=batch_tile_root(mem, size={intermediate}): {e:?}"));
    let r_posix = tile_merkle_root(posix_store, intermediate).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=batch_tile_root(posix, size={intermediate}): {e:?}"));
    assert_eq!(r_posix, r_mem, "seed={seed:#018x} step={step} op=batch_tile_root_parity(size={intermediate})");
    truth.push(entry, r_posix);
  }
  assert_eq!(*truth.roots.last().unwrap(), posix_ledger.merkle_root(), "seed={seed:#018x} step={step} op=batch_final_root_matches_ledger(total={})", truth.len());
}

fn run_seeded_tile_store_differential(seed: u64, prefix: &str, max_entries: usize, min_entries: u64, steps: usize) {
  let mut rng = SplitMix64::new(seed);
  let tmp = TempDir::new(&format!("diff-{seed:016x}"));
  let limits = LedgerLimits { max_entries, ..LedgerLimits::default() };

  let mem_store = Arc::new(MemoryTileStore::new());
  let mut mem_ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&mem_store) as Arc<dyn MerkleTileStore>);
  let mut posix_store = Arc::new(PosixTileStore::with_prefix(tmp.path(), prefix).unwrap_or_else(|e| panic!("seed={seed:#018x} step=0 op=open_posix(prefix={prefix:?}): {e:?}")));
  let mut posix_ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&posix_store) as Arc<dyn MerkleTileStore>);

  let mut truth = ShadowGroundTruth::new();
  let mut reopens = 0usize;

  for step in 0..steps {
    let total = truth.len();
    let op_pick = rng.gen_range(100);

    // Bias toward appends while below `min_entries` so every seed reliably crosses > 512 entries.
    let need_growth = total < min_entries;
    if (need_growth && op_pick < 30) || (!need_growth && op_pick < 18) {
      // Single leaf append.
      let seq = total;
      let kind = format!("s{}-{seq}-{}", rng.gen_range(8), rng.next_u64() & 0xFFFF);
      let payload = blake3_hash(&rng.next_u64().to_le_bytes());
      let mem_entry = mem_ledger.append(&kind, payload).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=append(mem, seq={seq}): {e:?}")).clone();
      let posix_entry = posix_ledger.append(&kind, payload).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=append(posix, seq={seq}): {e:?}")).clone();
      assert_eq!(posix_entry, mem_entry, "seed={seed:#018x} step={step} op=append_entry_parity(seq={seq})");

      let mem_root = mem_ledger.merkle_root();
      let posix_root = posix_ledger.merkle_root();
      assert_eq!(posix_root, mem_root, "seed={seed:#018x} step={step} op=append_root_parity(seq={seq})");
      assert_eq!(posix_ledger.total_count(), mem_ledger.total_count(), "seed={seed:#018x} step={step} op=append_total_count(seq={seq})");

      truth.push(posix_entry, posix_root);

      let new_total = truth.len();
      let stat_mem = tile_merkle_root(mem_store.as_ref(), new_total).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=append_tile_root(mem, size={new_total}): {e:?}"));
      let stat_posix = tile_merkle_root(posix_store.as_ref(), new_total).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=append_tile_root(posix, size={new_total}): {e:?}"));
      assert_eq!(stat_posix, stat_mem, "seed={seed:#018x} step={step} op=append_tile_root_parity(size={new_total})");
      assert_eq!(stat_posix, posix_root, "seed={seed:#018x} step={step} op=append_tile_root_matches_ledger(size={new_total})");
    } else if (need_growth && op_pick < 70) || (!need_growth && op_pick < 36) {
      // Batch leaf append (spans partial and full tile boundaries).
      let batch_len = rng.gen_range_usize(1, 48);
      append_batch_shadow((&mut mem_ledger, &mut posix_ledger), (mem_store.as_ref(), posix_store.as_ref()), &mut truth, batch_len, "b", &mut rng, (seed, step));
    } else if op_pick < 84 {
      // Proof & root verification across varying tree sizes.
      let query_size = rng.gen_range(total + 1);
      let mem_r = tile_merkle_root(mem_store.as_ref(), query_size).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=query_root(mem, size={query_size}): {e:?}"));
      let posix_r = tile_merkle_root(posix_store.as_ref(), query_size).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=query_root(posix, size={query_size}): {e:?}"));
      assert_eq!(posix_r, mem_r, "seed={seed:#018x} step={step} op=query_root_parity(size={query_size})");
      assert_eq!(posix_r, truth.roots[query_size as usize], "seed={seed:#018x} step={step} op=query_root_ground_truth(size={query_size})");
      assert_eq!(posix_ledger.merkle_root_at(query_size), Some(posix_r), "seed={seed:#018x} step={step} op=ledger_root_at(size={query_size})");

      if query_size > 0 {
        let leaf_idx = rng.gen_range(query_size);
        let mem_inc =
          tile_inclusion_proof(mem_store.as_ref(), query_size, leaf_idx).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=query_inc(mem, size={query_size}, leaf={leaf_idx}): {e:?}"));
        let posix_inc =
          tile_inclusion_proof(posix_store.as_ref(), query_size, leaf_idx).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=query_inc(posix, size={query_size}, leaf={leaf_idx}): {e:?}"));
        assert_eq!(posix_inc, mem_inc, "seed={seed:#018x} step={step} op=query_inc_parity(size={query_size}, leaf={leaf_idx})");
        verify_inclusion(&posix_inc, &truth.entry_hashes[leaf_idx as usize], &posix_r)
          .unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=verify_inc(size={query_size}, leaf={leaf_idx}): {e:?}"));

        // Also check ledger inclusion proof parity at current tree size.
        let cur_leaf = rng.gen_range(total);
        let mem_l_inc = mem_ledger.merkle_inclusion_proof(cur_leaf).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=ledger_inc(mem, seq={cur_leaf}): {e:?}"));
        let posix_l_inc = posix_ledger.merkle_inclusion_proof(cur_leaf).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=ledger_inc(posix, seq={cur_leaf}): {e:?}"));
        assert_eq!(posix_l_inc, mem_l_inc, "seed={seed:#018x} step={step} op=ledger_inc_parity(seq={cur_leaf})");
        verify_inclusion(&posix_l_inc, &truth.entry_hashes[cur_leaf as usize], &posix_ledger.merkle_root())
          .unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=verify_ledger_inc(seq={cur_leaf}): {e:?}"));
      }

      let old_size = rng.gen_range(query_size + 1);
      let new_size = old_size + rng.gen_range(total - old_size + 1);
      let mem_con = tile_consistency_proof(mem_store.as_ref(), old_size, new_size).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=query_con(mem, old={old_size}, new={new_size}): {e:?}"));
      let posix_con =
        tile_consistency_proof(posix_store.as_ref(), old_size, new_size).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=query_con(posix, old={old_size}, new={new_size}): {e:?}"));
      assert_eq!(posix_con, mem_con, "seed={seed:#018x} step={step} op=query_con_parity(old={old_size}, new={new_size})");
      verify_consistency(&posix_con, &truth.roots[old_size as usize], &truth.roots[new_size as usize])
        .unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=verify_con(old={old_size}, new={new_size}): {e:?}"));

      // Random tile hash & data tile slice read parity.
      if total > 0 {
        let tile_count = (total as usize).div_ceil(TILE_WIDTH);
        let tile_idx = rng.gen_range(tile_count as u64);
        let start = (tile_idx as usize) * TILE_WIDTH;
        let max_w = (truth.entries.len() - start).min(TILE_WIDTH);
        let w = rng.gen_range_usize(1, max_w);
        assert_eq!(posix_store.read_tile(0, tile_idx, w).unwrap(), mem_store.read_tile(0, tile_idx, w).unwrap(), "seed={seed:#018x} step={step} op=read_tile_slice(0, {tile_idx}, {w})");
        assert_eq!(posix_store.read_data_tile(tile_idx, w).unwrap(), mem_store.read_data_tile(tile_idx, w).unwrap(), "seed={seed:#018x} step={step} op=read_data_tile_slice({tile_idx}, {w})");
      }
    } else if op_pick < 92 {
      // Out-of-bounds / invalid-index / invalid-range error-case parity.
      verify_error_case_parity(mem_store.as_ref(), posix_store.as_ref(), total, &mut rng, seed, step);
    } else {
      // Close and reopen PosixTileStore, then verify full persistence parity.
      let wire = posix_ledger.to_postcard().unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=to_postcard: {e:?}"));
      let saved_root = posix_ledger.merkle_root();
      drop((posix_ledger, posix_store));

      posix_store = Arc::new(PosixTileStore::with_prefix(tmp.path(), prefix).unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=reopen_posix: {e:?}")));
      posix_ledger = IntegrityLedger::from_postcard_verified_with_tile_store(&wire, limits, Arc::clone(&posix_store) as Arc<dyn MerkleTileStore>)
        .unwrap_or_else(|e| panic!("seed={seed:#018x} step={step} op=reload_ledger: {e:?}"));
      assert_eq!(posix_ledger.merkle_root(), saved_root, "seed={seed:#018x} step={step} op=reopen_ledger_root_unchanged");
      assert_eq!(posix_ledger.merkle_root(), mem_ledger.merkle_root(), "seed={seed:#018x} step={step} op=reopen_ledger_root_matches_mem");
      assert_eq!(posix_ledger.total_count(), mem_ledger.total_count(), "seed={seed:#018x} step={step} op=reopen_ledger_total_count");

      verify_full_persistence_parity(mem_store.as_ref(), posix_store.as_ref(), &truth, &mut rng, seed, step);
      verify_error_case_parity(mem_store.as_ref(), posix_store.as_ref(), total, &mut rng, seed, step);
      reopens += 1;
    }
  }

  assert!(truth.len() >= min_entries, "seed={seed:#018x} step={steps} op=final_growth: expected >= {min_entries} entries, got {}", truth.len());
  assert!(reopens >= 1, "seed={seed:#018x} step={steps} op=final_reopens: expected at least 1 reopen cycle");

  // Always end with a final close, reopen, and exhaustive verification.
  let wire = posix_ledger.to_postcard().unwrap_or_else(|e| panic!("seed={seed:#018x} step={steps} op=final_to_postcard: {e:?}"));
  drop((posix_ledger, posix_store));
  let final_posix = Arc::new(PosixTileStore::with_prefix(tmp.path(), prefix).unwrap_or_else(|e| panic!("seed={seed:#018x} step={steps} op=final_reopen_posix: {e:?}")));
  let final_ledger = IntegrityLedger::from_postcard_verified_with_tile_store(&wire, limits, Arc::clone(&final_posix) as Arc<dyn MerkleTileStore>)
    .unwrap_or_else(|e| panic!("seed={seed:#018x} step={steps} op=final_reload_ledger: {e:?}"));
  assert_eq!(final_ledger.merkle_root(), mem_ledger.merkle_root(), "seed={seed:#018x} step={steps} op=final_root_parity");
  verify_full_persistence_parity(mem_store.as_ref(), final_posix.as_ref(), &truth, &mut rng, seed, steps);
  verify_error_case_parity(mem_store.as_ref(), final_posix.as_ref(), truth.len(), &mut rng, seed, steps);
}

#[test]
fn seeded_differential_posix_vs_memory_tile_store_shadow_mode() {
  let cases: &[(u64, &str, usize, u64, usize)] = &[
    (0xC0AD_1501_0000_0001, "", 16, 560, 140),
    (0xC0AD_1501_0000_0002, "diff/v1", 8, 580, 150),
    (0xC0AD_1501_0000_0003, "shadow/tiles/", 32, 600, 150),
    (0xC0AD_1501_0000_0004, "nested/a/b", 24, 540, 140),
  ];
  for &(seed, prefix, max_entries, min_entries, steps) in cases {
    run_seeded_tile_store_differential(seed, prefix, max_entries, min_entries, steps);
  }
}

#[test]
fn seeded_differential_boundary_and_error_parity_across_reopens() {
  const SEED: u64 = 0xB0AD_A41E_5120_0256;
  let mut rng = SplitMix64::new(SEED);
  let tmp = TempDir::new("diff-boundaries");
  let limits = LedgerLimits { max_entries: 16, ..LedgerLimits::default() };

  let mem_store = Arc::new(MemoryTileStore::new());
  let mut mem_ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&mem_store) as Arc<dyn MerkleTileStore>);
  let mut posix_store = Arc::new(PosixTileStore::with_prefix(tmp.path(), "bounds/v1").unwrap());
  let mut posix_ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&posix_store) as Arc<dyn MerkleTileStore>);

  let mut truth = ShadowGroundTruth::new();

  // Step through exact tile boundaries (0, 1, 255, 256, 257, 511, 512, 513, 520) with forced reopens.
  let checkpoints: &[u64] = &[0, 1, 255, 256, 257, 511, 512, 513, 520];
  for (step, &target) in checkpoints.iter().enumerate() {
    let cur = truth.len();
    if target > cur {
      let delta = (target - cur) as usize;
      if delta == 1 {
        let kind = format!("bnd-single-{cur}");
        let payload = blake3_hash(&rng.next_u64().to_le_bytes());
        let me = mem_ledger.append(&kind, payload).unwrap().clone();
        let pe = posix_ledger.append(&kind, payload).unwrap().clone();
        assert_eq!(pe, me, "seed={SEED:#018x} step={step} op=boundary_single_append(target={target})");
        truth.push(pe, posix_ledger.merkle_root());
      } else {
        append_batch_shadow((&mut mem_ledger, &mut posix_ledger), (mem_store.as_ref(), posix_store.as_ref()), &mut truth, delta, "bnd", &mut rng, (SEED, step));
      }
    }

    // Verify before reopen.
    verify_full_persistence_parity(mem_store.as_ref(), posix_store.as_ref(), &truth, &mut rng, SEED, step);
    verify_error_case_parity(mem_store.as_ref(), posix_store.as_ref(), target, &mut rng, SEED, step);

    // Close and reopen PosixTileStore right at this boundary, then re-verify.
    let wire = posix_ledger.to_postcard().unwrap();
    drop((posix_ledger, posix_store));
    posix_store = Arc::new(PosixTileStore::with_prefix(tmp.path(), "bounds/v1").unwrap());
    posix_ledger = IntegrityLedger::from_postcard_verified_with_tile_store(&wire, limits, Arc::clone(&posix_store) as Arc<dyn MerkleTileStore>).unwrap();
    assert_eq!(posix_ledger.merkle_root(), mem_ledger.merkle_root(), "seed={SEED:#018x} step={step} op=boundary_reopen_root(target={target})");
    verify_full_persistence_parity(mem_store.as_ref(), posix_store.as_ref(), &truth, &mut rng, SEED, step);
    verify_error_case_parity(mem_store.as_ref(), posix_store.as_ref(), target, &mut rng, SEED, step);
  }
}

#[test]
fn zero_clone_tile_read_methods_parity_and_dyn_compatibility() {
  struct DefaultOnlyProxy {
    inner: Arc<dyn MerkleTileStore>,
  }
  impl MerkleTileStore for DefaultOnlyProxy {
    fn read_tile(&self, level: u8, index: u64, width: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError> {
      self.inner.read_tile(level, index, width)
    }
    fn write_tile(&self, level: u8, index: u64, hashes: &[Blake3Hash]) -> Result<(), IntegrityError> {
      self.inner.write_tile(level, index, hashes)
    }
    fn read_data_tile(&self, index: u64, width: usize) -> Result<Option<Vec<LedgerEntry>>, IntegrityError> {
      self.inner.read_data_tile(index, width)
    }
    fn write_data_tile(&self, index: u64, entries: &[LedgerEntry]) -> Result<(), IntegrityError> {
      self.inner.write_data_tile(index, entries)
    }
  }

  let tmp = TempDir::new("zero-clone-parity");
  let hashes = tile_hashes();
  let entries = sample_ledger_entries(TILE_WIDTH);
  let mem = Arc::new(MemoryTileStore::new());
  let posix = Arc::new(PosixTileStore::new(tmp.path()).unwrap());

  for store in [Arc::clone(&mem) as Arc<dyn MerkleTileStore>, Arc::clone(&posix) as Arc<dyn MerkleTileStore>] {
    // Full tile at index 0, active partial tile (width 19) at index 1.
    store.write_tiles_with_data(&[TileWrite { level: 0, index: 0, hashes: &hashes }], Some((0, &entries))).unwrap();
    store.write_tiles_with_data(&[TileWrite { level: 0, index: 1, hashes: &hashes[..19] }], Some((1, &entries[..19]))).unwrap();
  }

  let proxy = Arc::new(DefaultOnlyProxy { inner: Arc::clone(&posix) as Arc<dyn MerkleTileStore> });
  let stores: [&dyn MerkleTileStore; 5] = [mem.as_ref(), posix.as_ref(), &mem, &posix, proxy.as_ref()];
  let expected_full_hash_bytes: Vec<u8> = hashes.iter().flat_map(|h| *h.as_bytes()).collect();
  let expected_partial_hash_bytes: Vec<u8> = hashes[..19].iter().flat_map(|h| *h.as_bytes()).collect();
  let expected_full_data_bytes = encode_data_tile(&entries).unwrap();
  let expected_partial_data_bytes = encode_data_tile(&entries[..19]).unwrap();

  for store in stores {
    assert_eq!(store.read_encoded_tile(0, 0, TILE_WIDTH).unwrap().as_deref(), Some(expected_full_hash_bytes.as_slice()));
    assert_eq!(store.read_encoded_tile(0, 1, 19).unwrap().as_deref(), Some(expected_partial_hash_bytes.as_slice()));
    assert_eq!(store.read_encoded_tile(0, 1, 7).unwrap().as_deref(), Some(&expected_partial_hash_bytes[..7 * 32]));
    assert_eq!(store.read_encoded_tile(0, 99, 4).unwrap(), None);
    assert!(matches!(store.read_encoded_tile(0, 0, 0), Err(IntegrityError::InvalidLength { .. })));
    assert!(matches!(store.read_encoded_tile(MAX_TILE_LEVEL + 1, 0, 1), Err(IntegrityError::LimitExceeded { .. })));

    assert_eq!(store.read_encoded_data_tile(0, TILE_WIDTH).unwrap().as_deref(), Some(expected_full_data_bytes.as_slice()));
    assert_eq!(store.read_encoded_data_tile(1, 19).unwrap().as_deref(), Some(expected_partial_data_bytes.as_slice()));
    assert_eq!(store.read_encoded_data_tile(99, 4).unwrap(), None);
    assert!(matches!(store.read_encoded_data_tile(0, 0), Err(IntegrityError::InvalidLength { .. })));

    assert_eq!(store.read_tile_hash(0, 0, TILE_WIDTH, 0).unwrap(), Some(hashes[0]));
    assert_eq!(store.read_tile_hash(0, 0, TILE_WIDTH, 255).unwrap(), Some(hashes[255]));
    assert_eq!(store.read_tile_hash(0, 1, 19, 13).unwrap(), Some(hashes[13]));
    assert_eq!(store.read_tile_hash(0, 1, 19, 19).unwrap(), None);
    assert_eq!(store.read_tile_hash(0, 99, 4, 0).unwrap(), None);

    assert_eq!(store.read_data_tile_entry(0, TILE_WIDTH, 0).unwrap(), Some(entries[0].clone()));
    assert_eq!(store.read_data_tile_entry(0, TILE_WIDTH, 255).unwrap(), Some(entries[255].clone()));
    assert_eq!(store.read_data_tile_entry(1, 19, 13).unwrap(), Some(entries[13].clone()));
    assert_eq!(store.read_data_tile_entry(1, 19, 19).unwrap(), None);
    assert_eq!(store.read_data_tile_entry(99, 4, 0).unwrap(), None);
  }

  let reader_mem = cordis_integrity::TlogTileReader::new(Arc::clone(&mem), || Ok(None));
  let reader_posix = cordis_integrity::TlogTileReader::new(Arc::clone(&posix), || Ok(None));
  for req in [
    cordis_integrity::TileRequest::HashTile { level: 0, index: 0, width: TILE_WIDTH },
    cordis_integrity::TileRequest::HashTile { level: 0, index: 1, width: 19 },
    cordis_integrity::TileRequest::DataTile { index: 0, width: TILE_WIDTH },
    cordis_integrity::TileRequest::DataTile { index: 1, width: 19 },
    cordis_integrity::TileRequest::HashTile { level: 0, index: 99, width: 4 },
    cordis_integrity::TileRequest::DataTile { index: 99, width: 4 },
  ] {
    assert_eq!(reader_posix.serve(req).unwrap(), reader_mem.serve(req).unwrap());
  }
}

#[test]
fn posix_zero_clone_and_batched_proof_invalidation_on_wal_and_lock_changes() {
  let tmp = TempDir::new("posix-batched-proof-invalidation");
  let store_a = Arc::new(PosixTileStore::new(tmp.path()).unwrap());
  let limits = LedgerLimits { max_entries: 16, ..LedgerLimits::default() };
  let mut ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&store_a) as Arc<dyn MerkleTileStore>);

  // 785 entries => 3 full level-0 tiles + 1 active partial level-0 tile (width 17)
  // and 1 active partial level-1 tile (width 3).
  let total = 785u64;
  let items: Vec<_> = (0..total).map(|i| (format!("ev-{i}"), blake3_hash(&i.to_le_bytes()))).collect();
  ledger.append_batch(items.iter().map(|(k, h)| (k.as_str(), *h))).unwrap();
  let expected_root = ledger.merkle_root();
  let wire = ledger.to_postcard().unwrap();

  // Reloaded ledger has empty in-ledger active caches, forcing get_verified through PosixTileStore::read_data_tile_entry + read_tile_hash.
  let reloaded = IntegrityLedger::from_postcard_verified_with_tile_store(&wire, limits, Arc::clone(&store_a) as Arc<dyn MerkleTileStore>).unwrap();
  for seq in [0u64, 255, 256, 768, 784] {
    assert_eq!(reloaded.get_verified(seq).unwrap().unwrap().seq, seq);
  }

  // Warm batched proofs across multiple active partial levels.
  assert_eq!(tile_merkle_root(store_a.as_ref(), total).unwrap(), expected_root);
  let inc = tile_inclusion_proof(store_a.as_ref(), total, 784).unwrap();
  let last_entry = reloaded.get_verified(784).unwrap().unwrap();
  verify_inclusion(&inc, &last_entry.entry_hash, &expected_root).unwrap();
  let cons = tile_consistency_proof(store_a.as_ref(), 300, total).unwrap();
  let root_300 = tile_merkle_root(store_a.as_ref(), 300).unwrap();
  verify_consistency(&cons, &root_300, &expected_root).unwrap();

  // 1. Out-of-band WAL truncation on level-1 active partial tile must invalidate batched proof reads immediately.
  let lvl1_wal = store_a.tile_wal_path(1, 0).unwrap();
  let orig_lvl1_wal = fs::read(&lvl1_wal).unwrap();
  fs::write(&lvl1_wal, &orig_lvl1_wal[..orig_lvl1_wal.len() - 1]).unwrap();
  let root_err = tile_merkle_root(store_a.as_ref(), total).unwrap_err();
  assert!(matches!(root_err, IntegrityError::SequenceMismatch { .. }), "expected ledger sequence mismatch on truncated WAL, got: {root_err}");
  let inc_err = tile_inclusion_proof(store_a.as_ref(), total, 784).unwrap_err();
  assert!(matches!(inc_err, IntegrityError::SequenceMismatch { .. }), "expected ledger sequence mismatch on truncated WAL, got: {inc_err}");
  let cons_err = tile_consistency_proof(store_a.as_ref(), 300, total).unwrap_err();
  assert!(matches!(cons_err, IntegrityError::SequenceMismatch { .. }), "expected ledger sequence mismatch on truncated WAL, got: {cons_err}");
  assert_eq!(store_a.read_encoded_tile(1, 0, 3).unwrap(), None);
  assert_eq!(store_a.read_tile_hash(1, 0, 3, 2).unwrap(), None);
  fs::write(&lvl1_wal, &orig_lvl1_wal).unwrap();
  assert_eq!(tile_merkle_root(store_a.as_ref(), total).unwrap(), expected_root);

  // 2. Out-of-band WAL removal on active data tile must invalidate read_encoded_data_tile and read_data_tile_entry.
  let data_wal = store_a.data_tile_wal_path(3).unwrap();
  let orig_data_wal = fs::read(&data_wal).unwrap();
  assert!(store_a.read_encoded_data_tile(3, 17).unwrap().is_some());
  assert!(store_a.read_data_tile_entry(3, 17, 16).unwrap().is_some());
  fs::remove_file(&data_wal).unwrap();
  assert_eq!(store_a.read_encoded_data_tile(3, 17).unwrap(), None);
  assert_eq!(store_a.read_data_tile_entry(3, 17, 16).unwrap(), None);
  fs::write(&data_wal, &orig_data_wal).unwrap();
  assert!(store_a.read_data_tile_entry(3, 17, 16).unwrap().is_some());

  // 3. External writer via store_b advances the ledger; store_a detects .write.lock generation bump and serves fresh proofs.
  let store_b = Arc::new(PosixTileStore::new(tmp.path()).unwrap());
  let mut ledger_b = IntegrityLedger::from_postcard_verified_with_tile_store(&wire, limits, Arc::clone(&store_b) as Arc<dyn MerkleTileStore>).unwrap();
  let new_entry = ledger_b.append("external-785", blake3_hash(b"external-785")).unwrap().clone();
  let new_root = ledger_b.merkle_root();
  assert_eq!(tile_merkle_root(store_a.as_ref(), total + 1).unwrap(), new_root);
  let inc_new = tile_inclusion_proof(store_a.as_ref(), total + 1, total).unwrap();
  verify_inclusion(&inc_new, &new_entry.entry_hash, &new_root).unwrap();
  assert_eq!(store_a.read_data_tile_entry(3, 18, 17).unwrap(), Some(new_entry));
}

#[test]
#[ignore = "performance benchmark; run with cargo test --release -p cordis-integrity --all-features --test suite tile_store::posix_tile_store_zero_clone_and_batched_proof_benchmark -- --ignored --nocapture"]
fn posix_tile_store_zero_clone_and_batched_proof_benchmark() {
  let tmp = TempDir::new("posix-zero-clone-bench");
  let store = Arc::new(PosixTileStore::new(tmp.path()).unwrap());
  let limits = LedgerLimits { max_entries: 16, ..LedgerLimits::default() };
  let mut ledger = IntegrityLedger::with_tile_store(limits, Arc::clone(&store) as Arc<dyn MerkleTileStore>);

  // 7 * 256 + 255 = 2047 entries => active partial tile at level 0 (width 255) and level 1 (width 7).
  let total: u64 = 7 * 256 + 255;
  let items: Vec<_> = (0..total).map(|i| (format!("bench-ev-{i}"), blake3_hash(&i.to_le_bytes()))).collect();
  ledger.append_batch(items.iter().map(|(k, h)| (k.as_str(), *h))).unwrap();
  let wire = ledger.to_postcard().unwrap();
  let reloaded = IntegrityLedger::from_postcard_verified_with_tile_store(&wire, limits, Arc::clone(&store) as Arc<dyn MerkleTileStore>).unwrap();
  let reader = cordis_integrity::TlogTileReader::new(Arc::clone(&store), || Ok(None));

  // Warm lock_reader (query total - 17, which is evicted from max_entries=16 ring buffer and sits in active partial tile 7).
  let evicted_in_partial = total - 17;
  assert_eq!(reader.serve(cordis_integrity::TileRequest::HashTile { level: 0, index: 7, width: 255 }).unwrap().status_code(), 200);
  assert_eq!(reader.serve(cordis_integrity::TileRequest::DataTile { index: 7, width: 255 }).unwrap().status_code(), 200);
  assert!(reloaded.get_verified(evicted_in_partial).unwrap().is_some());
  assert_eq!(tile_merkle_root(store.as_ref(), total).unwrap(), ledger.merkle_root());

  let iters = 10_000usize;
  let t0 = Instant::now();
  for _ in 0..iters {
    black_box(reader.serve(cordis_integrity::TileRequest::HashTile { level: 0, index: 7, width: 255 }).unwrap());
  }
  let serve_hash_ns = t0.elapsed().as_nanos() as f64 / iters as f64;

  let data_iters = 2_000usize;
  let t1 = Instant::now();
  for _ in 0..data_iters {
    black_box(reader.serve(cordis_integrity::TileRequest::DataTile { index: 7, width: 255 }).unwrap());
  }
  let serve_data_ns = t1.elapsed().as_nanos() as f64 / data_iters as f64;

  let t2 = Instant::now();
  for _ in 0..iters {
    black_box(reloaded.get_verified(evicted_in_partial).unwrap().unwrap());
  }
  let verified_entry_ns = t2.elapsed().as_nanos() as f64 / iters as f64;

  let t3 = Instant::now();
  for _ in 0..iters {
    black_box(tile_merkle_root(store.as_ref(), total).unwrap());
  }
  let merkle_root_ns = t3.elapsed().as_nanos() as f64 / iters as f64;

  let t4 = Instant::now();
  for _ in 0..iters {
    black_box(tile_inclusion_proof(store.as_ref(), total, total - 1).unwrap());
  }
  let inc_proof_ns = t4.elapsed().as_nanos() as f64 / iters as f64;

  let t5 = Instant::now();
  for _ in 0..iters {
    black_box(tile_consistency_proof(store.as_ref(), 512, total).unwrap());
  }
  let cons_proof_ns = t5.elapsed().as_nanos() as f64 / iters as f64;

  println!(
    "POSIX ZERO-CLONE & BATCHED PROOFS: serve_hash={serve_hash_ns:.1} ns/op, serve_data={serve_data_ns:.1} ns/op, verified_entry={verified_entry_ns:.1} ns/op, merkle_root={merkle_root_ns:.1} ns/op, inc_proof={inc_proof_ns:.1} ns/op, cons_proof={cons_proof_ns:.1} ns/op"
  );
}

#[test]
fn memory_read_session_blocks_writer_and_allows_parallel_readers() {
  use std::sync::{Barrier, mpsc};

  let store = Arc::new(MemoryTileStore::new());
  let initial_hashes = tile_hashes();
  store.write_tile(0, 0, &initial_hashes[..4]).unwrap();

  let writer_entered = Arc::new(Barrier::new(2));
  let writer_done = Arc::new(AtomicBool::new(false));
  let (done_tx, done_rx) = mpsc::channel();

  std::thread::scope(|s| {
    let store_w = Arc::clone(&store);
    let barrier_w = Arc::clone(&writer_entered);
    let done_w = Arc::clone(&writer_done);
    let next_hashes = initial_hashes[..8].to_vec();
    let writer = s.spawn(move || {
      barrier_w.wait();
      store_w.write_tile(0, 0, &next_hashes).unwrap();
      done_w.store(true, Ordering::Release);
      done_tx.send(()).unwrap();
    });

    store
      .with_tile_read_session(&mut |session| {
        writer_entered.wait();
        for _ in 0..64 {
          std::thread::yield_now();
          assert!(!writer_done.load(Ordering::Acquire), "writer must remain blocked while MemoryReadSession holds RwLockReadGuard");
        }
        // Snapshot still observes the pre-write width=4 tile and does not observe width=8 yet.
        assert_eq!(
          session.read_complete_subtree_hash(0, 0, 4, 0, 2)?,
          Some(merkle_node_hash(&merkle_node_hash(&initial_hashes[0], &initial_hashes[1]), &merkle_node_hash(&initial_hashes[2], &initial_hashes[3])))
        );
        assert_eq!(session.read_complete_subtree_hash(0, 0, 8, 0, 3)?, None);
        Ok(())
      })
      .unwrap();

    done_rx.recv().unwrap();
    writer.join().unwrap();
    assert!(writer_done.load(Ordering::Acquire));
  });

  // After the read session drops its guard, the writer's update is visible.
  assert_eq!(store.read_tile(0, 0, 8).unwrap().as_deref(), Some(&initial_hashes[..8]));

  // Two parallel read sessions can hold shared read guards simultaneously without blocking each other.
  let reader_barrier = Arc::new(Barrier::new(2));
  std::thread::scope(|s| {
    let store_a = Arc::clone(&store);
    let barrier_a = Arc::clone(&reader_barrier);
    let h1 = s.spawn(move || {
      store_a
        .with_tile_read_session(&mut |session| {
          barrier_a.wait();
          assert!(session.read_complete_subtree_hash(0, 0, 8, 0, 3)?.is_some());
          Ok(())
        })
        .unwrap();
    });
    let store_b = Arc::clone(&store);
    let barrier_b = Arc::clone(&reader_barrier);
    let h2 = s.spawn(move || {
      store_b
        .with_tile_read_session(&mut |session| {
          barrier_b.wait();
          assert!(session.read_complete_subtree_hash(0, 0, 8, 4, 2)?.is_some());
          Ok(())
        })
        .unwrap();
    });
    h1.join().unwrap();
    h2.join().unwrap();
  });
}

#[test]
fn memory_tile_store_concurrent_proofs_under_appends_and_parallel_readers() {
  use std::sync::atomic::AtomicU64;

  const TOTAL: u64 = 600;
  let store = Arc::new(MemoryTileStore::new());
  let mut ledger = IntegrityLedger::with_tile_store(LedgerLimits { max_entries: 32, ..LedgerLimits::default() }, Arc::clone(&store) as Arc<dyn MerkleTileStore>);

  // Pre-seed an initial prefix so readers can query immediately while appends run concurrently.
  let mut expected_entries = Vec::with_capacity(TOTAL as usize);
  let mut expected_roots = Vec::with_capacity(TOTAL as usize + 1);
  expected_roots.push(ledger.merkle_root());
  for i in 0..32u64 {
    let eh = ledger.append(format!("seed-{i}"), blake3_hash(&i.to_le_bytes())).unwrap().entry_hash;
    expected_entries.push(eh);
    expected_roots.push(ledger.merkle_root());
  }

  let committed_size = Arc::new(AtomicU64::new(32));
  let writer_finished = Arc::new(AtomicBool::new(false));
  let seed_entries = Arc::new(expected_entries.clone());
  let seed_roots = Arc::new(expected_roots.clone());

  std::thread::scope(|s| {
    let mut readers = Vec::new();
    for reader_id in 0..4u64 {
      let store_r = Arc::clone(&store);
      let committed_r = Arc::clone(&committed_size);
      let finished_r = Arc::clone(&writer_finished);
      let entries_r = Arc::clone(&seed_entries);
      let roots_r = Arc::clone(&seed_roots);
      readers.push(s.spawn(move || {
        let mut iterations = 0usize;
        loop {
          let size = committed_r.load(Ordering::Acquire);
          let root = tile_merkle_root(store_r.as_ref(), size).unwrap();
          let leaf_idx = (reader_id * 7) % 32;
          let inc = tile_inclusion_proof(store_r.as_ref(), size, leaf_idx).unwrap();
          verify_inclusion(&inc, &entries_r[leaf_idx as usize], &root).unwrap();
          let old_size = (reader_id + 1) * 8;
          let cons = tile_consistency_proof(store_r.as_ref(), old_size, size).unwrap();
          verify_consistency(&cons, &roots_r[old_size as usize], &root).unwrap();
          iterations += 1;
          if finished_r.load(Ordering::Acquire) && iterations >= 4 {
            break;
          }
          std::thread::yield_now();
        }
      }));
    }

    for i in 32..TOTAL {
      let eh = ledger.append(format!("live-{i}"), blake3_hash(&i.to_le_bytes())).unwrap().entry_hash;
      expected_entries.push(eh);
      expected_roots.push(ledger.merkle_root());
      committed_size.store(i + 1, Ordering::Release);
    }
    writer_finished.store(true, Ordering::Release);

    for r in readers {
      r.join().unwrap();
    }
  });

  // Final consistency check across the full 600-entry tree.
  let final_root = tile_merkle_root(store.as_ref(), TOTAL).unwrap();
  assert_eq!(final_root, expected_roots[TOTAL as usize]);
  for &old_size in &[1u64, 32, 255, 256, 257, 512, 599, TOTAL] {
    let cons = tile_consistency_proof(store.as_ref(), old_size, TOTAL).unwrap();
    verify_consistency(&cons, &expected_roots[old_size as usize], &final_root).unwrap();
  }
}
