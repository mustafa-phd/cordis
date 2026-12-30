#![forbid(unsafe_code)]
#![cfg(feature = "ledger")]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use cordis_integrity::{
  Blake3Hash, CheckpointProvider, FULL_TILE_BYTES, IntegrityError, IntegrityLedger, LedgerEntry, LedgerLimits, MAX_TILE_LEVEL, MemoryTileStore, MerkleTileStore, PosixTileStore,
  TILE_CHECKPOINT_CONTENT_TYPE, TILE_HASH_LEN, TILE_IMMUTABLE_CACHE_CONTROL, TILE_NO_CACHE_CONTROL, TILE_OCTET_STREAM_CONTENT_TYPE, TILE_WIDTH, TileReadResponse, TileRequest, TlogTileReader,
  blake3_hash, decode_data_tile, format_data_tile_path, format_tile_index, format_tile_path, parse_tile_index, parse_tile_path,
};

#[path = "../../../tests/common_temp_dir.rs"]
mod common_temp_dir;
use common_temp_dir::TempDir;

fn sample_hashes(count: usize, tag: u8) -> Vec<Blake3Hash> {
  (0..count as u64).map(|i| blake3_hash(&[&[tag], &i.to_le_bytes()[..]].concat())).collect()
}

fn sample_entries(count: usize) -> Vec<LedgerEntry> {
  let mut ledger = IntegrityLedger::new();
  (0..count).map(|i| ledger.append(format!("evt-{i}"), blake3_hash(&i.to_le_bytes())).unwrap().clone()).collect()
}

fn assert_hash_tile_bytes(body: &[u8], expected: &[Blake3Hash]) {
  let (chunks, rem) = body.as_chunks::<TILE_HASH_LEN>();
  assert!(rem.is_empty());
  assert_eq!(chunks.len(), expected.len());
  for (chunk, hash) in chunks.iter().zip(expected) {
    assert_eq!(chunk, hash.as_bytes());
  }
}

#[test]
fn parse_tile_index_roundtrips_canonical_and_rejects_non_canonical() {
  let indices = [0u64, 1, 7, 42, 99, 999, 1_000, 1_001, 1_234, 999_999, 1_000_000, 1_000_001, 1_234_567, 123_456_789, u64::MAX - 1, u64::MAX];
  for idx in indices {
    let formatted = format_tile_index(idx);
    assert_eq!(parse_tile_index(&formatted).unwrap(), idx, "round-trip failed for {idx} ({formatted})");
  }

  for bad in [
    "", "0", "00", "0000", "abc", "+01", "-01", "x000/000", "x000/001", "x000/x001/000", "x1/000", "x01/000", "x0001/000", "x001/0", "x001/00", "x001/0000", "x001", "x001/", "x001000", "x001//000",
    "X001/000", "000/", "000.p/1", "x018/x446/x744/x073/x709/x551/616", "x001/x000/x000/x000/x000/x000/x000/000",
  ] {
    assert!(parse_tile_index(bad).is_err(), "expected parse_tile_index to reject {bad:?}");
  }
}

#[test]
fn parse_tile_path_roundtrips_all_levels_chunks_widths_and_prefixes() {
  let indices = [0u64, 1, 999, 1_000, 1_000_000, 123_456_789, u64::MAX];

  for prefix in ["", "logs/v1", "logs/v1/"] {
    let expected_cp = if prefix.is_empty() { "/checkpoint".to_owned() } else { format!("/{}/checkpoint", prefix.trim_end_matches('/')) };
    assert_eq!(parse_tile_path(prefix, &expected_cp).unwrap(), TileRequest::Checkpoint);
    assert_eq!(parse_tile_path(prefix, expected_cp.trim_start_matches('/')).unwrap(), TileRequest::Checkpoint);
    assert!(!TileRequest::Checkpoint.is_partial());
    assert!(!TileRequest::Checkpoint.is_full_tile());

    for level in 0..=MAX_TILE_LEVEL {
      for &index in &indices {
        let full_path = format_tile_path(prefix, level, index, TILE_WIDTH).unwrap();
        let req = TileRequest::HashTile { level, index, width: TILE_WIDTH };
        assert!(req.is_full_tile());
        assert!(!req.is_partial());
        assert_eq!(parse_tile_path(prefix, &full_path).unwrap(), req);
        assert_eq!(parse_tile_path(prefix, &format!("/{full_path}")).unwrap(), req);
      }
    }

    for &index in &indices {
      let full_data = format_data_tile_path(prefix, index, TILE_WIDTH).unwrap();
      let req = TileRequest::DataTile { index, width: TILE_WIDTH };
      assert!(req.is_full_tile());
      assert!(!req.is_partial());
      assert_eq!(parse_tile_path(prefix, &full_data).unwrap(), req);
      assert_eq!(parse_tile_path(prefix, &format!("/{full_data}")).unwrap(), req);
    }
  }

  // Exhaustively verify every partial width 1..=255 for both hash and data tiles.
  for width in 1..TILE_WIDTH {
    let hash_path = format_tile_path("", 3, 1_000_000, width).unwrap();
    let parsed_hash = TileRequest::parse(&format!("/{hash_path}")).unwrap();
    assert_eq!(parsed_hash, TileRequest::HashTile { level: 3, index: 1_000_000, width });
    assert!(parsed_hash.is_partial());
    assert!(!parsed_hash.is_full_tile());

    let data_path = format_data_tile_path("prod/log", 42_000, width).unwrap();
    let parsed_data = TileRequest::parse_with_prefix("prod/log", &format!("/{data_path}")).unwrap();
    assert_eq!(parsed_data, TileRequest::DataTile { index: 42_000, width });
    assert!(parsed_data.is_partial());
    assert!(!parsed_data.is_full_tile());
  }
}

#[test]
fn parse_tile_path_rejects_non_canonical_and_unsafe_inputs() {
  let bad_paths = [
    "", "/", "//checkpoint", "/checkpoint/", "/checkpoint?foo=1", "/checkpoint#frag", "/checkpoint\0", "/tile/0/x000/000", "/tile/0/00", "/tile/0/0000", "/tile/0/000.p/0", "/tile/0/000.p/01",
    "/tile/0/000.p/001", "/tile/0/000.p/256", "/tile/0/000.p/999", "/tile/0/000.p/", "/tile/0/000.p", "/tile/0/000.p/1/", "/tile/data/000.p/0", "/tile/data/000.p/256", "/tile/data/x000/000",
    "/tile/8/000", "/tile/9/000", "/tile/00/000", "/tile/-1/000", "/tile//000", "/tile/0//000", "//tile/0/000", "/tile/0/000/", "/tile/data/000/", "/../checkpoint", "/tile/../0/000",
    "/tile/0/../000", "/tile/0/./000", "/tile/0/%2e%2e/000", "/tile/0/%2e/000", "/tile/0/000%00", "/tile/0/000\0", "/tile\\0\\000", "/tile/0/000\\1", "/tile/0/x018/x446/x744/x073/x709/x551/616",
    "/tiles/0/000", "/checkpoints",
  ];

  let reader = TlogTileReader::new(MemoryTileStore::new(), || Ok(Some("origin\n0\nroot\n\n".to_owned())));
  for bad in bad_paths {
    assert!(parse_tile_path("", bad).is_err(), "parse_tile_path should reject {bad:?}");
    let resp = reader.handle_request(bad).unwrap();
    assert_eq!(resp.status_code(), 400, "expected 400 for {bad:?}, got {resp:?}");
    assert_eq!(resp.content_type(), TILE_CHECKPOINT_CONTENT_TYPE);
    assert_eq!(resp.cache_control(), TILE_NO_CACHE_CONTROL);
    assert!(resp.body_bytes().ends_with(b"\n"));
  }

  // Prefix validation matches format_tile_path_with safety rules.
  for bad_prefix in ["/leading", "a//b", "a/./b", "a/../b", "..", ".", "a\\b", "a:b", "a\0b"] {
    assert!(parse_tile_path(bad_prefix, "/checkpoint").is_err(), "expected invalid prefix error for {bad_prefix:?}");
    assert!(TlogTileReader::with_prefix(MemoryTileStore::new(), || Ok(None), bad_prefix).is_err(), "expected with_prefix error for {bad_prefix:?}");
  }

  // Prefix mismatch returns 400.
  let prefixed = TlogTileReader::with_prefix(MemoryTileStore::new(), || Ok(Some("cp\n".to_owned())), "logs/v1/").unwrap();
  assert_eq!(prefixed.prefix(), "logs/v1");
  for wrong in ["/checkpoint", "/logs/v1", "/logs/v12/checkpoint", "/other/tile/0/000", "//logs/v1/checkpoint", "/logs/v1//checkpoint"] {
    assert_eq!(prefixed.handle_request(wrong).unwrap().status_code(), 400, "expected 400 for {wrong:?}");
  }
}

#[test]
fn tlog_tile_reader_serves_memory_store_with_compliant_headers_and_bodies() {
  let store = Arc::new(MemoryTileStore::new());
  let full_hashes = sample_hashes(TILE_WIDTH, 1);
  let partial_hashes = sample_hashes(12, 2);
  let full_entries = sample_entries(TILE_WIDTH);
  let partial_entries = sample_entries(7);

  store.write_tile(0, 0, &full_hashes).unwrap();
  store.write_tile(0, 1, &partial_hashes).unwrap();
  store.write_data_tile(0, &full_entries).unwrap();
  store.write_data_tile(1, &partial_entries).unwrap();

  let cp_note = "cordis.example/log\n268\nAAAA\n\n\u{2014} cordis.example/log BBBB\n".to_owned();
  let cp_present = Arc::new(AtomicBool::new(true));
  let cp_flag = Arc::clone(&cp_present);
  let cp_text = cp_note.clone();

  let reader = TlogTileReader::with_prefix(Arc::clone(&store), move || Ok(cp_flag.load(Ordering::Relaxed).then(|| cp_text.clone())), "logs/v1").unwrap();

  // /checkpoint (present)
  let cp_resp = reader.handle_request("/logs/v1/checkpoint").unwrap();
  assert_eq!(cp_resp.status_code(), 200);
  assert_eq!(cp_resp.content_type(), TILE_CHECKPOINT_CONTENT_TYPE);
  assert_eq!(cp_resp.cache_control(), TILE_NO_CACHE_CONTROL);
  assert_eq!(cp_resp.body_bytes(), cp_note.as_bytes());
  assert_eq!(cp_resp.into_body_bytes(), cp_note.as_bytes());

  // /checkpoint (missing -> 404)
  cp_present.store(false, Ordering::Relaxed);
  let missing_cp = reader.handle_request("/logs/v1/checkpoint").unwrap();
  assert_eq!(missing_cp.status_code(), 404);
  assert_eq!(missing_cp.content_type(), TILE_CHECKPOINT_CONTENT_TYPE);
  assert_eq!(missing_cp.cache_control(), TILE_NO_CACHE_CONTROL);

  // Full hash tile -> immutable cache + 8192 raw BLAKE3 bytes
  let full_hash_resp = reader.handle_request("/logs/v1/tile/0/000").unwrap();
  assert_eq!(full_hash_resp.status_code(), 200);
  assert_eq!(full_hash_resp.content_type(), TILE_OCTET_STREAM_CONTENT_TYPE);
  assert_eq!(full_hash_resp.cache_control(), TILE_IMMUTABLE_CACHE_CONTROL);
  let full_hash_bytes = full_hash_resp.body_bytes();
  assert_eq!(full_hash_bytes.len(), FULL_TILE_BYTES);
  assert_hash_tile_bytes(&full_hash_bytes, &full_hashes);

  // Partial hash tile -> no-cache + 12 * 32 raw BLAKE3 bytes
  let partial_hash_resp = reader.handle_request("/logs/v1/tile/0/001.p/12").unwrap();
  assert_eq!(partial_hash_resp.status_code(), 200);
  assert_eq!(partial_hash_resp.content_type(), TILE_OCTET_STREAM_CONTENT_TYPE);
  assert_eq!(partial_hash_resp.cache_control(), TILE_NO_CACHE_CONTROL);
  assert_hash_tile_bytes(&partial_hash_resp.body_bytes(), &partial_hashes);

  // Full data tile -> immutable cache + bounded postcard payload
  let full_data_resp = reader.handle_request("/logs/v1/tile/data/000").unwrap();
  assert_eq!(full_data_resp.status_code(), 200);
  assert_eq!(full_data_resp.content_type(), TILE_OCTET_STREAM_CONTENT_TYPE);
  assert_eq!(full_data_resp.cache_control(), TILE_IMMUTABLE_CACHE_CONTROL);
  assert_eq!(decode_data_tile(&full_data_resp.body_bytes(), TILE_WIDTH).unwrap(), full_entries);

  // Partial data tile -> no-cache + bounded postcard payload
  let partial_data_resp = reader.handle_request("/logs/v1/tile/data/001.p/7").unwrap();
  assert_eq!(partial_data_resp.status_code(), 200);
  assert_eq!(partial_data_resp.content_type(), TILE_OCTET_STREAM_CONTENT_TYPE);
  assert_eq!(partial_data_resp.cache_control(), TILE_NO_CACHE_CONTROL);
  assert_eq!(decode_data_tile(&partial_data_resp.body_bytes(), 7).unwrap(), partial_entries);

  // Missing hash and data tiles -> 404
  for missing in ["/logs/v1/tile/0/002", "/logs/v1/tile/0/001.p/13", "/logs/v1/tile/data/002", "/logs/v1/tile/data/001.p/8"] {
    let resp = reader.handle_request(missing).unwrap();
    assert_eq!(resp.status_code(), 404, "expected 404 for {missing}");
    assert_eq!(resp.content_type(), TILE_CHECKPOINT_CONTENT_TYPE);
    assert_eq!(resp.cache_control(), TILE_NO_CACHE_CONTROL);
  }
}

#[test]
fn tlog_tile_reader_serves_posix_tile_store_full_and_partial_tiles() {
  let tmp = TempDir::new("tile_reader_posix");
  let store = Arc::new(PosixTileStore::new(tmp.path()).unwrap());
  let mut ledger = IntegrityLedger::with_tile_store(LedgerLimits::default(), Arc::clone(&store) as Arc<dyn MerkleTileStore>);
  let total = TILE_WIDTH + 19;
  let entries: Vec<LedgerEntry> = (0..total).map(|i| ledger.append(format!("posix-{i}"), blake3_hash(&i.to_le_bytes())).unwrap().clone()).collect();

  let cp_note = format!("cordis.example/posix\n{total}\n{}\n\n", ledger.merkle_root().to_hex());
  let cp_clone = cp_note.clone();
  let reader = TlogTileReader::new(Arc::clone(&store), move || Ok(Some(cp_clone.clone())));

  let cp_resp = reader.handle_request("/checkpoint").unwrap();
  assert_eq!(cp_resp.status_code(), 200);
  assert_eq!(cp_resp.content_type(), TILE_CHECKPOINT_CONTENT_TYPE);
  assert_eq!(cp_resp.cache_control(), TILE_NO_CACHE_CONTROL);
  assert_eq!(cp_resp.body_bytes(), cp_note.as_bytes());

  // Level 0 full tile 0
  let l0_full = reader.handle_request("/tile/0/000").unwrap();
  assert_eq!(l0_full.status_code(), 200);
  assert_eq!(l0_full.content_type(), TILE_OCTET_STREAM_CONTENT_TYPE);
  assert_eq!(l0_full.cache_control(), TILE_IMMUTABLE_CACHE_CONTROL);
  assert_eq!(l0_full.body_bytes().len(), FULL_TILE_BYTES);

  // Level 0 partial tile 1 (width 19)
  let l0_partial = reader.handle_request("/tile/0/001.p/19").unwrap();
  assert_eq!(l0_partial.status_code(), 200);
  assert_eq!(l0_partial.content_type(), TILE_OCTET_STREAM_CONTENT_TYPE);
  assert_eq!(l0_partial.cache_control(), TILE_NO_CACHE_CONTROL);
  assert_eq!(l0_partial.body_bytes().len(), 19 * TILE_HASH_LEN);

  // Level 1 partial tile 0 (width 1, summarizing full level-0 tile 0)
  let l1_partial = reader.handle_request("/tile/1/000.p/1").unwrap();
  assert_eq!(l1_partial.status_code(), 200);
  assert_eq!(l1_partial.cache_control(), TILE_NO_CACHE_CONTROL);
  assert_eq!(l1_partial.body_bytes().len(), TILE_HASH_LEN);

  // Full and partial data tiles
  let data_full = reader.handle_request("/tile/data/000").unwrap();
  assert_eq!(data_full.status_code(), 200);
  assert_eq!(data_full.cache_control(), TILE_IMMUTABLE_CACHE_CONTROL);
  assert_eq!(decode_data_tile(&data_full.body_bytes(), TILE_WIDTH).unwrap(), entries[..TILE_WIDTH]);

  let data_partial = reader.handle_request("/tile/data/001.p/19").unwrap();
  assert_eq!(data_partial.status_code(), 200);
  assert_eq!(data_partial.cache_control(), TILE_NO_CACHE_CONTROL);
  assert_eq!(decode_data_tile(&data_partial.body_bytes(), 19).unwrap(), entries[TILE_WIDTH..]);

  // Missing tile beyond tree size
  let missing = reader.handle_request("/tile/0/002").unwrap();
  assert_eq!(missing.status_code(), 404);
}

struct FailingStore {
  wrong_len: bool,
}
impl MerkleTileStore for FailingStore {
  fn read_tile(&self, _level: u8, _index: u64, _width: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError> {
    if self.wrong_len { Ok(Some(vec![Blake3Hash::ZERO])) } else { Err(IntegrityError::Io { path: "tile/0/000".into(), message: "disk read error".into() }) }
  }
  fn write_tile(&self, _level: u8, _index: u64, _hashes: &[Blake3Hash]) -> Result<(), IntegrityError> {
    Ok(())
  }
  fn read_data_tile(&self, _index: u64, _width: usize) -> Result<Option<Vec<LedgerEntry>>, IntegrityError> {
    if self.wrong_len { Ok(Some(sample_entries(1))) } else { Err(IntegrityError::Io { path: "tile/data/000".into(), message: "data disk read error".into() }) }
  }
}

struct FailingCheckpoint;
impl CheckpointProvider for FailingCheckpoint {
  fn read_checkpoint(&self) -> Result<Option<String>, IntegrityError> {
    Err(IntegrityError::Io { path: "checkpoint".into(), message: "checkpoint store unavailable".into() })
  }
}

#[test]
fn tlog_tile_reader_maps_storage_failures_and_invalid_requests_cleanly() {
  let failing = TlogTileReader::new(FailingStore { wrong_len: false }, FailingCheckpoint);
  assert!(matches!(failing.handle_request("/checkpoint"), Err(IntegrityError::Io { .. })));
  assert!(matches!(failing.handle_request("/tile/0/000"), Err(IntegrityError::Io { .. })));
  assert!(matches!(failing.handle_request("/tile/data/000"), Err(IntegrityError::Io { .. })));

  // Store returning mismatched width is caught cleanly instead of serving corrupt payload.
  let wrong_len = TlogTileReader::new(FailingStore { wrong_len: true }, || Ok(None));
  assert!(matches!(wrong_len.handle_request("/tile/0/000"), Err(IntegrityError::InvalidLength { expected: 256, actual: 1, .. })));
  assert!(matches!(wrong_len.handle_request("/tile/data/000"), Err(IntegrityError::InvalidLength { expected: 256, actual: 1, .. })));

  // Direct serve() rejects manually constructed out-of-range TileRequest values with 400.
  for invalid_req in [
    TileRequest::HashTile { level: MAX_TILE_LEVEL + 1, index: 0, width: TILE_WIDTH },
    TileRequest::HashTile { level: 0, index: 0, width: 0 },
    TileRequest::HashTile { level: 0, index: 0, width: TILE_WIDTH + 1 },
    TileRequest::DataTile { index: 0, width: 0 },
    TileRequest::DataTile { index: 0, width: TILE_WIDTH + 1 },
  ] {
    let resp = wrong_len.serve(invalid_req).unwrap();
    assert!(matches!(resp, TileReadResponse::BadRequest { .. }));
    assert_eq!(resp.status_code(), 400);
  }
}
