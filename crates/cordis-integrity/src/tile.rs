//! C2SP `tlog-tiles` height-8 Merkle tile storage (`MemoryTileStore` and `PosixTileStore`).

use crate::codec::{DEFAULT_MAX_POSTCARD_DEPTH, StackOrVecBuf, StackOrVecFlavor, decode_postcard_with_limits, encode_postcard_bounded, postcard_varint_len};
use crate::error::{IntegrityError, check_bounded_str, check_limit, de_bounded_seq, map_decode_err, map_encode_bounded_err, ser_err};
use crate::fxhash::FxHashMap;
use crate::hash::{BLAKE3_HASH_LEN, Blake3Hash};
use crate::inline_map::InlineMap;
use crate::ledger::{DEFAULT_LEDGER_MAX_KIND_BYTES, LedgerEntry};
use crate::merkle::{MerkleConsistencyProof, MerkleInclusionProof, largest_power_of_two_less_than, merkle_empty_root, merkle_node_hash};
use serde::Deserialize;
use std::fmt::Write as _;
use std::sync::{PoisonError, RwLock};

pub const TILE_HEIGHT: u8 = 8;
pub const TILE_WIDTH: usize = 1 << TILE_HEIGHT;
pub const TILE_HASH_LEN: usize = BLAKE3_HASH_LEN;
pub const FULL_TILE_BYTES: usize = TILE_WIDTH * TILE_HASH_LEN;
pub const MAX_TILE_LEVEL: u8 = 7;
pub const MAX_DATA_TILE_BYTES: usize = 512 * 1024;
const TILE_LEVEL_COUNT: usize = (MAX_TILE_LEVEL as usize) + 1;
fn validate_tile_width(width: usize) -> Result<(), IntegrityError> {
  (width > 0 && width <= TILE_WIDTH).then_some(()).ok_or(IntegrityError::InvalidLength { kind: "merkle tile width", expected: TILE_WIDTH, actual: width })
}
fn validate_tile_coords(level: u8, width: usize) -> Result<(), IntegrityError> {
  check_limit(level as usize, MAX_TILE_LEVEL as usize, "merkle tile level")?;
  validate_tile_width(width)
}
/// Formats a C2SP `tlog-tiles` tile index using base-1000 `xNNN` path chunking without regex.
pub fn format_tile_index(mut rem: u64) -> String {
  let (mut groups, mut count) = ([0u16; 7], 0usize);
  while rem > 0 || count == 0 {
    (groups[count], count, rem) = ((rem % 1000) as u16, count + 1, rem / 1000);
  }
  let mut out = String::with_capacity(count * 5);
  (0..count).rev().for_each(|i| _ = if i > 0 { write!(out, "x{:03}/", groups[i]) } else { write!(out, "{:03}", groups[i]) });
  out
}
fn format_tile_path_with(prefix: &str, segment: impl core::fmt::Display, index: u64, width: usize) -> Result<String, IntegrityError> {
  validate_tile_width(width)?;
  let trimmed = prefix.trim_end_matches('/');
  let invalid = prefix.starts_with('/') || (!trimmed.is_empty() && (trimmed.bytes().any(|b| matches!(b, b'\\' | b':' | 0)) || trimmed.split('/').any(|s| s.is_empty() || s == "." || s == "..")));
  (!invalid).then_some(()).ok_or_else(|| IntegrityError::Serialization(format!("invalid tile path prefix: {prefix:?}")))?;
  let idx = format_tile_index(index);
  let mut out = String::with_capacity(trimmed.len() + idx.len() + 21);
  let _ = if trimmed.is_empty() { write!(out, "tile/{segment}/{idx}") } else { write!(out, "{trimmed}/tile/{segment}/{idx}") };
  (width < TILE_WIDTH).then(|| _ = write!(out, ".p/{width}"));
  Ok(out)
}
/// Formats a C2SP `tlog-tiles` path `<prefix>/tile/<L>/<N>[.p/<W>]` using base-1000 `xNNN` chunking.
pub fn format_tile_path(prefix: &str, level: u8, index: u64, width: usize) -> Result<String, IntegrityError> {
  check_limit(level as usize, MAX_TILE_LEVEL as usize, "merkle tile level")?;
  format_tile_path_with(prefix, level, index, width)
}
/// Formats a C2SP `tlog-tiles` data tile path `<prefix>/tile/data/<N>[.p/<W>]` using base-1000 `xNNN` chunking.
pub fn format_data_tile_path(prefix: &str, index: u64, width: usize) -> Result<String, IntegrityError> {
  format_tile_path_with(prefix, "data", index, width)
}
fn de_bounded_data_entries<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<LedgerEntry>, D::Error> {
  de_bounded_seq(d, TILE_WIDTH, "data tile entries")
}
#[derive(Deserialize)]
struct DataTileWire(#[serde(deserialize_with = "de_bounded_data_entries")] Vec<LedgerEntry>);
fn check_data_tile_kinds(entries: &[LedgerEntry]) -> Result<(), IntegrityError> {
  validate_tile_width(entries.len())?;
  entries.iter().try_for_each(|e| check_bounded_str(e.kind.len(), DEFAULT_LEDGER_MAX_KIND_BYTES, "ledger entry kind bytes", None))
}
fn check_data_tile_limits(entries: &[LedgerEntry]) -> Result<usize, IntegrityError> {
  check_data_tile_kinds(entries)?;
  let encoded_len = postcard::serialize_with_flavor(entries, postcard::ser_flavors::Size::default()).map_err(ser_err)?;
  check_limit(encoded_len, MAX_DATA_TILE_BYTES, "data tile bytes")?;
  Ok(encoded_len)
}
pub(crate) fn write_data_tile_header(buf: &mut [u8], width: usize) -> usize {
  if width < 128 {
    buf[1] = width as u8;
    1
  } else {
    buf[0] = ((width as u8) & 0x7F) | 0x80;
    buf[1] = (width >> 7) as u8;
    0
  }
}
pub(crate) fn encode_data_tile_entry_into(entry: &LedgerEntry, buf: &mut Vec<u8>, next_width: usize) -> Result<usize, IntegrityError> {
  check_bounded_str(entry.kind.len(), DEFAULT_LEDGER_MAX_KIND_BYTES, "ledger entry kind bytes", None)?;
  let hdr_pad = usize::from(next_width < 128);
  let (prev_len, max_buf_len) = (buf.len(), MAX_DATA_TILE_BYTES + hdr_pad);
  let (mut tmp, mut overflow) = (StackOrVecBuf::<0>::Heap(core::mem::take(buf)), None);
  let res = postcard::serialize_with_flavor(entry, StackOrVecFlavor::new(&mut tmp, max_buf_len, &mut overflow));
  *buf = tmp.into_vec();
  match res {
    Ok(()) => Ok(buf.len() - 2),
    Err(postcard::Error::SerializeBufferFull) if overflow.is_some() => {
      let entry_size = postcard::serialize_with_flavor(entry, postcard::ser_flavors::Size::default()).unwrap_or(overflow.unwrap_or(max_buf_len).saturating_sub(prev_len));
      let actual = prev_len.saturating_sub(hdr_pad).saturating_add(entry_size);
      buf.truncate(prev_len);
      Err(IntegrityError::LimitExceeded { kind: "data tile bytes", limit: MAX_DATA_TILE_BYTES, actual })
    }
    Err(err) => {
      buf.truncate(prev_len);
      Err(ser_err(err))
    }
  }
}
/// Encodes `1..=256` `LedgerEntry` records into a bounded `postcard` C2SP data tile payload.
pub fn encode_data_tile(entries: &[LedgerEntry]) -> Result<Vec<u8>, IntegrityError> {
  check_data_tile_kinds(entries)?;
  encode_postcard_bounded(entries, MAX_DATA_TILE_BYTES).map_err(|err| map_encode_bounded_err(entries, err, "data tile bytes"))
}
/// Decodes and validates a bounded `postcard` C2SP data tile payload with exact `expected_width` (`1..=256`).
pub fn decode_data_tile(bytes: &[u8], expected_width: usize) -> Result<Vec<LedgerEntry>, IntegrityError> {
  validate_tile_width(expected_width)?;
  let DataTileWire(entries) = decode_postcard_with_limits(bytes, MAX_DATA_TILE_BYTES, DEFAULT_MAX_POSTCARD_DEPTH).map_err(|err| map_decode_err(err, "data tile bytes", "data tile"))?;
  let actual = entries.len();
  (actual == expected_width).then_some(entries).ok_or(IntegrityError::InvalidLength { kind: "data tile entries", expected: expected_width, actual })
}
/// Computes the RFC 9162 Merkle root of a non-empty power-of-two slice (`1..=256` hashes).
pub(crate) fn merkle_complete_root(hashes: &[Blake3Hash]) -> Blake3Hash {
  let true = hashes.len() > 2 else { return if hashes.len() == 1 { hashes[0] } else { merkle_node_hash(&hashes[0], &hashes[1]) } };
  let (mut buf, mut n) = ([Blake3Hash::ZERO; TILE_WIDTH / 2], hashes.len() / 2);
  buf[..n].iter_mut().zip(hashes.as_chunks::<2>().0).for_each(|(dst, pair)| *dst = merkle_node_hash(&pair[0], &pair[1]));
  while n > 1 {
    n /= 2;
    (0..n).for_each(|i| buf[i] = merkle_node_hash(&buf[2 * i], &buf[2 * i + 1]));
  }
  buf[0]
}
#[derive(Debug, Clone, Copy)]
pub struct TileWrite<'a> {
  pub level: u8,
  pub index: u64,
  pub hashes: &'a [Blake3Hash],
}
#[derive(Debug, Clone, Copy)]
pub struct TileAppend<'a> {
  pub level: u8,
  pub index: u64,
  pub prior_width: usize,
  pub hash: Blake3Hash,
  pub hashes: &'a [Blake3Hash],
}
#[derive(Debug, Clone, Copy)]
pub struct DataTileAppend<'a> {
  pub index: u64,
  pub prior_width: usize,
  pub entry: &'a LedgerEntry,
  pub entries: &'a [LedgerEntry],
  pub encoded_entry: Option<&'a [u8]>,
  encoded_tile: Option<&'a [u8]>,
  entry_ends: Option<&'a [usize]>,
}
impl<'a> DataTileAppend<'a> {
  pub const fn new(index: u64, prior_width: usize, entry: &'a LedgerEntry, entries: &'a [LedgerEntry], encoded_entry: Option<&'a [u8]>) -> Self {
    Self { index, prior_width, entry, entries, encoded_entry, encoded_tile: None, entry_ends: None }
  }
  pub(crate) const fn with_encoded_tile(mut self, encoded_tile: &'a [u8], entry_ends: &'a [usize]) -> Self {
    self.encoded_tile = Some(encoded_tile);
    self.entry_ends = Some(entry_ends);
    self
  }
}
/// Pluggable storage backend for height-8 C2SP `tlog-tiles` Merkle hash and data tiles.
pub trait MerkleTileStore: Send + Sync {
  fn read_tile(&self, level: u8, index: u64, width: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError>;
  fn write_tile(&self, level: u8, index: u64, hashes: &[Blake3Hash]) -> Result<(), IntegrityError>;
  fn write_tiles(&self, batch: &[TileWrite<'_>]) -> Result<(), IntegrityError> {
    batch.iter().try_for_each(|t| self.write_tile(t.level, t.index, t.hashes))
  }
  fn read_data_tile(&self, _index: u64, _width: usize) -> Result<Option<Vec<LedgerEntry>>, IntegrityError> {
    Ok(None)
  }
  fn write_data_tile(&self, _index: u64, _entries: &[LedgerEntry]) -> Result<(), IntegrityError> {
    Ok(())
  }
  fn write_tiles_with_data(&self, batch: &[TileWrite<'_>], data_tile: Option<(u64, &[LedgerEntry])>) -> Result<(), IntegrityError> {
    if let Some((index, entries)) = data_tile {
      self.write_data_tile(index, entries)?;
    }
    self.write_tiles(batch)
  }
  fn append_tiles_with_data(&self, batch: &[TileAppend<'_>], data_tile: Option<DataTileAppend<'_>>) -> Result<(), IntegrityError> {
    let writes: Vec<_> = batch.iter().map(|t| TileWrite { level: t.level, index: t.index, hashes: t.hashes }).collect();
    self.write_tiles_with_data(&writes, data_tile.map(|d| (d.index, d.entries)))
  }
}
fn validate_append_inputs(batch: &[TileAppend<'_>], data_tile: Option<DataTileAppend<'_>>) -> Result<(), IntegrityError> {
  for t in batch {
    validate_tile_coords(t.level, t.hashes.len())?;
    (t.prior_width.checked_add(1) == Some(t.hashes.len())).then_some(()).ok_or(IntegrityError::InvalidLength {
      kind: "merkle tile width",
      expected: t.prior_width.saturating_add(1),
      actual: t.hashes.len(),
    })?;
    (t.hashes[t.prior_width] == t.hash).then_some(()).ok_or_else(|| IntegrityError::Serialization("incremental tile append hash does not match trailing hash".into()))?;
  }
  if let Some(d) = data_tile {
    validate_tile_width(d.entries.len())?;
    (d.prior_width.checked_add(1) == Some(d.entries.len())).then_some(()).ok_or(IntegrityError::InvalidLength {
      kind: "data tile entries",
      expected: d.prior_width.saturating_add(1),
      actual: d.entries.len(),
    })?;
    (d.entries[d.prior_width] == *d.entry).then_some(()).ok_or_else(|| IntegrityError::Serialization("incremental data tile append entry does not match trailing entry".into()))?;
  }
  Ok(())
}
fn tile_prefix_mismatch_err(path: String, is_full: bool, is_data: bool) -> IntegrityError {
  let message = match (is_full, is_data) {
    (true, false) => "cannot overwrite immutable full Merkle tile with differing content",
    (false, false) => "cannot overwrite existing Merkle tile prefix with differing content",
    (true, true) => "cannot overwrite immutable full data tile with differing content",
    (false, true) => "cannot overwrite existing data tile prefix with differing content",
  };
  IntegrityError::Io { path, message: message.into() }
}
fn check_tile_prefix_compatible(level: u8, index: u64, existing: &[Blake3Hash], incoming: &[Blake3Hash]) -> Result<(), IntegrityError> {
  let cmp = existing.len().min(incoming.len());
  (existing[..cmp] == incoming[..cmp])
    .then_some(())
    .ok_or_else(|| tile_prefix_mismatch_err(format_tile_path("", level, index, incoming.len()).unwrap_or_default(), existing.len() == TILE_WIDTH, false))
}
fn check_data_prefix_compatible(index: u64, existing: &[LedgerEntry], incoming: &[LedgerEntry]) -> Result<(), IntegrityError> {
  let cmp = existing.len().min(incoming.len());
  (existing[..cmp] == incoming[..cmp]).then_some(()).ok_or_else(|| tile_prefix_mismatch_err(format_data_tile_path("", index, incoming.len()).unwrap_or_default(), existing.len() == TILE_WIDTH, true))
}
fn coalesce_tile_batch<'a>(batch: &[TileWrite<'a>]) -> Result<Vec<TileWrite<'a>>, IntegrityError> {
  if batch.len() <= 1 {
    batch.first().map_or(Ok(()), |t| validate_tile_coords(t.level, t.hashes.len()))?;
    return Ok(batch.to_vec());
  }
  let (mut out, mut seen) = (Vec::<TileWrite<'a>>::with_capacity(batch.len()), InlineMap::<(u8, u64), usize, 16>::new());
  for &t in batch {
    validate_tile_coords(t.level, t.hashes.len())?;
    if let Some(&pos) = seen.get(&(t.level, t.index)) {
      check_tile_prefix_compatible(t.level, t.index, out[pos].hashes, t.hashes)?;
      (t.hashes.len() > out[pos].hashes.len()).then(|| out[pos] = t);
    } else {
      seen.insert((t.level, t.index), out.len());
      out.push(t);
    }
  }
  Ok(out)
}
#[derive(Debug, Clone)]
struct MemoryTile {
  hashes: Vec<Blake3Hash>,
  internal: Vec<Blake3Hash>,
}
impl MemoryTile {
  fn populate_internal_tree(&mut self) -> Blake3Hash {
    let mut tree = vec![Blake3Hash::ZERO; TILE_WIDTH];
    tree[TILE_WIDTH / 2..].iter_mut().zip(self.hashes.as_chunks::<2>().0).for_each(|(dst, pair)| *dst = merkle_node_hash(&pair[0], &pair[1]));
    (1..TILE_WIDTH / 2).rev().for_each(|i| tree[i] = merkle_node_hash(&tree[2 * i], &tree[2 * i + 1]));
    let root = tree[1];
    self.internal = tree;
    root
  }
}
#[derive(Debug, Clone, Default)]
struct MemoryDataTile {
  entries: Vec<LedgerEntry>,
  body_bytes: usize,
}
#[derive(Debug, Clone, Default)]
pub(crate) struct MemoryLevels {
  levels: [FxHashMap<u64, MemoryTile>; TILE_LEVEL_COUNT],
  seq_counts: [u64; TILE_LEVEL_COUNT],
  data_tiles: FxHashMap<u64, MemoryDataTile>,
}
impl MemoryLevels {
  pub(crate) fn push_leaf_entry(&mut self, entry: LedgerEntry, cur: Blake3Hash) {
    let tile = self.data_tiles.entry(entry.seq >> 8).or_insert_with(|| MemoryDataTile { entries: Vec::with_capacity(TILE_WIDTH), body_bytes: 0 });
    tile.entries.push(entry);
    self.push_leaf_hash(cur);
  }
  fn push_leaf_hash(&mut self, mut cur: Blake3Hash) {
    for level in 0..TILE_LEVEL_COUNT {
      let pos = self.seq_counts[level];
      let tile = self.levels[level].entry(pos >> 8).or_insert_with(|| MemoryTile { hashes: Vec::with_capacity(TILE_WIDTH), internal: Vec::new() });
      tile.hashes.push(cur);
      self.seq_counts[level] = pos + 1;
      let true = tile.hashes.len() == TILE_WIDTH else { break };
      cur = tile.populate_internal_tree();
    }
  }
  pub(crate) fn read_slice(&self, level: u8, index: u64, width: usize) -> Option<&[Blake3Hash]> {
    self.levels.get(usize::from(level))?.get(&index)?.hashes.get(..width)
  }
  pub(crate) fn read_data_slice(&self, index: u64, width: usize) -> Option<&[LedgerEntry]> {
    self.data_tiles.get(&index)?.entries.get(..width)
  }
  pub(crate) fn complete_subtree_hash(&self, level: u8, tile_idx: u64, off: usize, rem_h: u32, width: usize) -> Option<Blake3Hash> {
    let tile = self.levels.get(usize::from(level))?.get(&tile_idx).filter(|t| t.hashes.len() >= width)?;
    match (rem_h, tile.internal.is_empty()) {
      (0, _) => tile.hashes.get(off).copied(),
      (_, false) => tile.internal.get((TILE_WIDTH >> rem_h) + (off >> rem_h)).copied(),
      (_, true) => tile.hashes.get(off..off + (1usize << rem_h)).map(merkle_complete_root),
    }
  }
  fn is_tile_cached(&self, level: u8, index: u64) -> bool {
    self.levels.get(usize::from(level)).and_then(|m| m.get(&index)).is_some_and(|t| !t.internal.is_empty())
  }
  fn write_tiles_with_data(&mut self, batch: &[TileWrite<'_>], data_tile: Option<(u64, &[LedgerEntry])>) -> Result<(), IntegrityError> {
    let data_body_bytes = if let Some((index, entries)) = data_tile {
      let encoded_len = check_data_tile_limits(entries)?;
      self.data_tiles.get(&index).map_or(Ok(()), |ex| check_data_prefix_compatible(index, &ex.entries, entries))?;
      Some(encoded_len - postcard_varint_len(entries.len()))
    } else {
      None
    };
    let coalesced = coalesce_tile_batch(batch)?;
    coalesced.iter().try_for_each(|t| self.levels[usize::from(t.level)].get(&t.index).map_or(Ok(()), |ex| check_tile_prefix_compatible(t.level, t.index, &ex.hashes, t.hashes)))?;
    if let (Some((index, entries)), Some(body_bytes)) = (data_tile, data_body_bytes) {
      let ex = self.data_tiles.entry(index).or_default();
      if entries.len() > ex.entries.len() {
        ex.entries.extend_from_slice(&entries[ex.entries.len()..]);
        ex.body_bytes = body_bytes;
      }
    }
    for t in coalesced {
      let ex = self.levels[usize::from(t.level)].entry(t.index).or_insert_with(|| MemoryTile { hashes: Vec::new(), internal: Vec::new() });
      if t.hashes.len() > ex.hashes.len() {
        ex.hashes.extend_from_slice(&t.hashes[ex.hashes.len()..]);
        if ex.hashes.len() == TILE_WIDTH && ex.internal.is_empty() {
          ex.populate_internal_tree();
        }
      }
    }
    Ok(())
  }
  fn append_tiles_with_data(&mut self, batch: &[TileAppend<'_>], data_tile: Option<DataTileAppend<'_>>) -> Result<(), IntegrityError> {
    validate_append_inputs(batch, data_tile)?;
    let false = (batch.is_empty() && data_tile.is_none()) else { return Ok(()) };
    let (mut seen_levels, mut fast_path) = (0u8, true);
    for t in batch {
      let bit = 1u8 << t.level;
      let existing = self.levels[usize::from(t.level)].get(&t.index);
      if (seen_levels & bit) != 0 || existing.map_or(0, |ex| ex.hashes.len()) != t.prior_width {
        fast_path = false;
        break;
      }
      if let Some(ex) = existing {
        check_tile_prefix_compatible(t.level, t.index, &ex.hashes, t.hashes)?;
      }
      seen_levels |= bit;
    }
    let next_data_body = if fast_path && let Some(d) = data_tile {
      let existing = self.data_tiles.get(&d.index);
      if existing.map_or(0, |ex| ex.entries.len()) != d.prior_width {
        fast_path = false;
        None
      } else {
        check_bounded_str(d.entry.kind.len(), DEFAULT_LEDGER_MAX_KIND_BYTES, "ledger entry kind bytes", None)?;
        let _ = d.entry_ends;
        let entry_len = match d.encoded_tile.and(d.encoded_entry) {
          Some(bytes) => bytes.len(),
          None => postcard::serialize_with_flavor(d.entry, postcard::ser_flavors::Size::default()).map_err(ser_err)?,
        };
        let body_bytes = existing.map_or(0, |ex| ex.body_bytes).saturating_add(entry_len);
        check_limit(postcard_varint_len(d.entries.len()).saturating_add(body_bytes), MAX_DATA_TILE_BYTES, "data tile bytes")?;
        if let Some(ex) = existing {
          check_data_prefix_compatible(d.index, &ex.entries, d.entries)?;
        }
        Some((d.index, d.entry, body_bytes))
      }
    } else {
      None
    };
    if !fast_path {
      let writes: Vec<_> = batch.iter().map(|t| TileWrite { level: t.level, index: t.index, hashes: t.hashes }).collect();
      return self.write_tiles_with_data(&writes, data_tile.map(|d| (d.index, d.entries)));
    }
    if let Some((index, entry, body_bytes)) = next_data_body {
      let ex = self.data_tiles.entry(index).or_insert_with(|| MemoryDataTile { entries: Vec::with_capacity(TILE_WIDTH), body_bytes: 0 });
      ex.entries.push(entry.clone());
      ex.body_bytes = body_bytes;
    }
    for t in batch {
      let ex = self.levels[usize::from(t.level)].entry(t.index).or_insert_with(|| MemoryTile { hashes: Vec::with_capacity(TILE_WIDTH), internal: Vec::new() });
      ex.hashes.push(t.hash);
      if ex.hashes.len() == TILE_WIDTH && ex.internal.is_empty() {
        ex.populate_internal_tree();
      }
    }
    Ok(())
  }
}
/// In-memory C2SP `tlog-tiles` store backed by sparse level-indexed maps for O(1) indexed access.
#[derive(Debug, Default)]
pub struct MemoryTileStore {
  inner: RwLock<MemoryLevels>,
}
impl Clone for MemoryTileStore {
  fn clone(&self) -> Self {
    Self { inner: RwLock::new(self.inner.read().unwrap_or_else(PoisonError::into_inner).clone()) }
  }
}
impl MemoryTileStore {
  pub fn new() -> Self {
    Self::default()
  }
  /// Returns whether the internal Merkle tree cache is populated for the given full tile.
  pub fn is_tile_cached(&self, level: u8, index: u64) -> bool {
    self.inner.read().unwrap_or_else(PoisonError::into_inner).is_tile_cached(level, index)
  }
  /// Returns the cached or computed complete subtree hash within a tile for O(1) proof queries.
  pub fn complete_subtree_hash(&self, level: u8, tile_idx: u64, off: usize, rem_h: u32, width: usize) -> Option<Blake3Hash> {
    self.inner.read().unwrap_or_else(PoisonError::into_inner).complete_subtree_hash(level, tile_idx, off, rem_h, width)
  }
}
impl MerkleTileStore for MemoryTileStore {
  fn read_tile(&self, level: u8, index: u64, width: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError> {
    validate_tile_coords(level, width)?;
    Ok(self.inner.read().unwrap_or_else(PoisonError::into_inner).read_slice(level, index, width).map(<[Blake3Hash]>::to_vec))
  }
  fn write_tile(&self, level: u8, index: u64, hashes: &[Blake3Hash]) -> Result<(), IntegrityError> {
    self.write_tiles(&[TileWrite { level, index, hashes }])
  }
  fn write_tiles(&self, batch: &[TileWrite<'_>]) -> Result<(), IntegrityError> {
    self.write_tiles_with_data(batch, None)
  }
  fn read_data_tile(&self, index: u64, width: usize) -> Result<Option<Vec<LedgerEntry>>, IntegrityError> {
    validate_tile_width(width)?;
    Ok(self.inner.read().unwrap_or_else(PoisonError::into_inner).read_data_slice(index, width).map(<[LedgerEntry]>::to_vec))
  }
  fn write_data_tile(&self, index: u64, entries: &[LedgerEntry]) -> Result<(), IntegrityError> {
    self.write_tiles_with_data(&[], Some((index, entries)))
  }
  fn write_tiles_with_data(&self, batch: &[TileWrite<'_>], data_tile: Option<(u64, &[LedgerEntry])>) -> Result<(), IntegrityError> {
    self.inner.write().unwrap_or_else(PoisonError::into_inner).write_tiles_with_data(batch, data_tile)
  }
  fn append_tiles_with_data(&self, batch: &[TileAppend<'_>], data_tile: Option<DataTileAppend<'_>>) -> Result<(), IntegrityError> {
    self.inner.write().unwrap_or_else(PoisonError::into_inner).append_tiles_with_data(batch, data_tile)
  }
}
#[cfg(not(target_arch = "wasm32"))]
mod posix {
  use super::*;
  use crate::fs_confinement::open_dir_step;
  use crate::fxhash::fx_hash_str;
  use crate::hash::blake3_hash;
  use crate::posix::PosixRoot;
  use cap_std::fs::Dir as CapDir;
  use serde::Serialize;
  use std::borrow::Cow;
  use std::collections::HashSet;
  use std::ffi::OsStr;
  use std::fs::File;
  use std::io::{ErrorKind, Read as _, Seek as _, SeekFrom, Write as _};
  use std::path::{Path, PathBuf};
  use std::sync::Mutex;

  const WAL_FILE_NAME: &str = "wal";
  const WAL_HEADER_LEN: usize = 8;
  const MAX_HASH_WAL_BYTES: usize = FULL_TILE_BYTES * 2;
  const MAX_DATA_WAL_BYTES: usize = MAX_DATA_TILE_BYTES + 64 * 1024;

  #[derive(Serialize, Deserialize)]
  struct HashWalRecord {
    start_width: u16,
    hashes: Vec<Blake3Hash>,
  }
  #[derive(Serialize, Deserialize)]
  struct DataWalRecord {
    start_width: u16,
    entries: Vec<LedgerEntry>,
  }

  fn encode_wal_frame<T: Serialize>(rec: &T, max_payload: usize, kind: &'static str) -> Result<Vec<u8>, IntegrityError> {
    let payload = encode_postcard_bounded(rec, max_payload).map_err(|err| map_encode_bounded_err(rec, err, kind))?;
    let cksum = blake3_hash(&payload);
    let mut frame = Vec::with_capacity(WAL_HEADER_LEN + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
    frame.extend_from_slice(&cksum.as_bytes()[..4]);
    frame.extend_from_slice(&payload);
    Ok(frame)
  }

  fn replay_hash_wal(bytes: &[u8]) -> (Vec<Blake3Hash>, usize) {
    let (mut out, mut off) = (Vec::new(), 0usize);
    while bytes.len().saturating_sub(off) >= WAL_HEADER_LEN {
      let rec_len = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]) as usize;
      let cksum = &bytes[off + 4..off + 8];
      let Some(end) = off.checked_add(WAL_HEADER_LEN).and_then(|s| s.checked_add(rec_len)) else { break };
      if rec_len == 0 || rec_len > FULL_TILE_BYTES || end > bytes.len() {
        break;
      }
      let payload = &bytes[off + WAL_HEADER_LEN..end];
      if &blake3_hash(payload).as_bytes()[..4] != cksum {
        break;
      }
      let Ok(rec) = decode_postcard_with_limits::<HashWalRecord>(payload, FULL_TILE_BYTES, DEFAULT_MAX_POSTCARD_DEPTH) else { break };
      if usize::from(rec.start_width) != out.len() || rec.hashes.is_empty() || out.len() + rec.hashes.len() >= TILE_WIDTH {
        break;
      }
      out.extend(rec.hashes);
      off = end;
    }
    (out, off)
  }

  fn replay_data_wal(bytes: &[u8]) -> (Vec<LedgerEntry>, usize) {
    let (mut out, mut off) = (Vec::new(), 0usize);
    while bytes.len().saturating_sub(off) >= WAL_HEADER_LEN {
      let rec_len = u32::from_le_bytes([bytes[off], bytes[off + 1], bytes[off + 2], bytes[off + 3]]) as usize;
      let cksum = &bytes[off + 4..off + 8];
      let Some(end) = off.checked_add(WAL_HEADER_LEN).and_then(|s| s.checked_add(rec_len)) else { break };
      if rec_len == 0 || rec_len > MAX_DATA_TILE_BYTES || end > bytes.len() {
        break;
      }
      let payload = &bytes[off + WAL_HEADER_LEN..end];
      if &blake3_hash(payload).as_bytes()[..4] != cksum {
        break;
      }
      let Ok(rec) = decode_postcard_with_limits::<DataWalRecord>(payload, MAX_DATA_TILE_BYTES, DEFAULT_MAX_POSTCARD_DEPTH) else { break };
      if usize::from(rec.start_width) != out.len() || rec.entries.is_empty() || out.len() + rec.entries.len() >= TILE_WIDTH || rec.entries.iter().any(|e| e.kind.len() > DEFAULT_LEDGER_MAX_KIND_BYTES)
      {
        break;
      }
      out.extend(rec.entries);
      off = end;
    }
    (out, off)
  }

  fn read_lock_gen(lock_file: &mut File) -> u64 {
    let mut buf = [0u8; 8];
    if lock_file.seek(SeekFrom::Start(0)).is_ok() && lock_file.read_exact(&mut buf).is_ok() { u64::from_le_bytes(buf) } else { 0 }
  }

  fn write_lock_gen(lock_file: &mut File, generation: u64) {
    if lock_file.seek(SeekFrom::Start(0)).is_ok() {
      let _ = lock_file.write_all(&generation.to_le_bytes());
    }
  }

  struct ActiveHashTile {
    hashes: Vec<Blake3Hash>,
    wal_file: Option<File>,
    wal_len: u64,
  }
  struct ActiveDataTileEntry {
    entries: Vec<LedgerEntry>,
    wal_file: Option<File>,
    wal_len: u64,
  }
  #[derive(Default)]
  struct ActiveIndex {
    local_gen: u64,
    hash_tiles: FxHashMap<(u8, u64), ActiveHashTile>,
    data_tiles: FxHashMap<u64, ActiveDataTileEntry>,
  }

  struct IncomingDataTile<'a> {
    index: u64,
    entries: &'a [LedgerEntry],
    full_rel: PathBuf,
    pdir: PathBuf,
    wal_rel: PathBuf,
    pre_encoded_full: Option<Cow<'a, [u8]>>,
  }
  struct IncomingHashTile<'a> {
    level: u8,
    index: u64,
    hashes: &'a [Blake3Hash],
    full_rel: PathBuf,
    pdir: PathBuf,
    wal_rel: PathBuf,
  }

  enum DataAction<'a> {
    NoOp { prune_pdir: Option<(PathBuf, usize)> },
    PromoteFull { index: u64, full_rel: PathBuf, pdir: PathBuf, bytes: Cow<'a, [u8]> },
    AppendWal { index: u64, pdir: PathBuf, wal_rel: PathBuf, prev_len: u64, created_new: bool, frame: Vec<u8>, next_entries: Vec<LedgerEntry>, prune_legacy_below: Option<usize> },
  }
  enum HashAction {
    NoOp { prune_pdir: Option<(PathBuf, usize)> },
    PromoteFull { key: (u8, u64), full_rel: PathBuf, pdir: PathBuf, bytes: Vec<u8> },
    AppendWal { key: (u8, u64), pdir: PathBuf, wal_rel: PathBuf, prev_len: u64, created_new: bool, frame: Vec<u8>, next_hashes: Vec<Blake3Hash>, prune_legacy_below: Option<usize> },
  }

  enum WalRollback {
    Hash { key: (u8, u64), pdir: PathBuf, wal_rel: PathBuf, prev_len: u64, created_new: bool },
    Data { index: u64, pdir: PathBuf, wal_rel: PathBuf, prev_len: u64, created_new: bool },
  }
  struct PendingWal<K, V> {
    key: K,
    pdir: PathBuf,
    wal_rel: PathBuf,
    prev_len: u64,
    created_new: bool,
    frame: Vec<u8>,
    next_values: Vec<V>,
  }
  struct DoneWal<K, V> {
    key: K,
    values: Vec<V>,
    wal_file: Option<File>,
    wal_len: u64,
  }

  fn encode_hash_tile_bytes(hashes: &[Blake3Hash]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(hashes.len() * TILE_HASH_LEN);
    hashes.iter().for_each(|h| bytes.extend_from_slice(h.as_bytes()));
    bytes
  }
  fn parse_partial_width(name: &OsStr) -> Option<usize> {
    name.to_str().filter(|s| !s.is_empty() && !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit()))?.parse::<usize>().ok().filter(|&w| w < TILE_WIDTH)
  }
  fn parse_3digit(s: &str) -> Option<u64> {
    (s.len() == 3 && s.bytes().all(|b| b.is_ascii_digit())).then(|| s.parse::<u64>().ok()).flatten()
  }
  fn partial_rel_dir_for(full_rel: PathBuf) -> PathBuf {
    let mut os = full_rel.into_os_string();
    os.push(".p");
    PathBuf::from(os)
  }
  fn wal_rel_for_pdir(pdir: &Path) -> PathBuf {
    pdir.join(WAL_FILE_NAME)
  }

  /// Durable POSIX filesystem C2SP `tlog-tiles` store with `cap-std` confinement,
  /// lock-free reads, striped writer locks, append-only `postcard` WAL for active
  /// partial tiles, immutable 8,192-byte full hash tiles and bounded `postcard`
  /// full data tiles, and automatic pruning of superseded partial tiles and WALs.
  pub struct PosixTileStore {
    root: PosixRoot,
    prefix: String,
    active: Mutex<ActiveIndex>,
  }
  impl std::fmt::Debug for PosixTileStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
      f.debug_struct("PosixTileStore").field("root", &self.root).field("prefix", &self.prefix).finish()
    }
  }
  impl PosixTileStore {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, IntegrityError> {
      Self::with_prefix(root, "")
    }
    pub fn with_prefix(root: impl Into<PathBuf>, prefix: impl Into<String>) -> Result<Self, IntegrityError> {
      let prefix = prefix.into();
      format_tile_path(&prefix, 0, 0, TILE_WIDTH)?;
      let store = Self { root: PosixRoot::open(root.into(), "tile")?, prefix: prefix.trim_end_matches('/').to_owned(), active: Mutex::new(ActiveIndex::default()) };
      store.recover_wals()?;
      Ok(store)
    }
    pub fn root(&self) -> &Path {
      self.root.path()
    }
    pub fn prefix(&self) -> &str {
      &self.prefix
    }
    fn tile_rel_path(&self, level: u8, index: u64, width: usize) -> Result<PathBuf, IntegrityError> {
      Ok(PathBuf::from(format_tile_path(&self.prefix, level, index, width)?))
    }
    pub fn tile_path(&self, level: u8, index: u64, width: usize) -> Result<PathBuf, IntegrityError> {
      Ok(self.root().join(self.tile_rel_path(level, index, width)?))
    }
    /// Returns the filesystem path of the append-only partial WAL file for hash tile `(level, index)`.
    pub fn tile_wal_path(&self, level: u8, index: u64) -> Result<PathBuf, IntegrityError> {
      let full_rel = self.tile_rel_path(level, index, TILE_WIDTH)?;
      Ok(self.root().join(wal_rel_for_pdir(&partial_rel_dir_for(full_rel))))
    }
    fn data_tile_rel_path(&self, index: u64, width: usize) -> Result<PathBuf, IntegrityError> {
      Ok(PathBuf::from(format_data_tile_path(&self.prefix, index, width)?))
    }
    pub fn data_tile_path(&self, index: u64, width: usize) -> Result<PathBuf, IntegrityError> {
      Ok(self.root().join(self.data_tile_rel_path(index, width)?))
    }
    /// Returns the filesystem path of the append-only partial WAL file for data tile `index`.
    pub fn data_tile_wal_path(&self, index: u64) -> Result<PathBuf, IntegrityError> {
      let full_rel = self.data_tile_rel_path(index, TILE_WIDTH)?;
      Ok(self.root().join(wal_rel_for_pdir(&partial_rel_dir_for(full_rel))))
    }
    fn write_lock_rel_path(&self) -> PathBuf {
      if self.prefix.is_empty() { PathBuf::from(".write.lock") } else { PathBuf::from(format!("{}/.write.lock", self.prefix)) }
    }
    fn tile_base_rel(&self) -> PathBuf {
      if self.prefix.is_empty() { PathBuf::from("tile") } else { PathBuf::from(format!("{}/tile", self.prefix)) }
    }
    fn recover_wals(&self) -> Result<(), IntegrityError> {
      let base = self.tile_base_rel();
      let mut found_hash: Vec<(u8, u64, PathBuf, PathBuf)> = Vec::new();
      let mut found_data: Vec<(u64, PathBuf, PathBuf)> = Vec::new();
      let mut superseded_pdirs: Vec<PathBuf> = Vec::new();
      let _ = self.root.with_dir(&base, false, |tile_dir| {
        for level in 0..=MAX_TILE_LEVEL {
          let seg = level.to_string();
          if let Ok(lvl_dir) = open_dir_step(tile_dir, OsStr::new(&seg), false) {
            let rel = base.join(&seg);
            Self::scan_wal_tree(&lvl_dir, &rel, 0, &mut |idx, full_exists, pdir, wal_rel| {
              if full_exists {
                superseded_pdirs.push(pdir);
              } else {
                found_hash.push((level, idx, pdir, wal_rel));
              }
            });
          }
        }
        if let Ok(data_dir) = open_dir_step(tile_dir, OsStr::new("data"), false) {
          let rel = base.join("data");
          Self::scan_wal_tree(&data_dir, &rel, 0, &mut |idx, full_exists, pdir, wal_rel| {
            if full_exists {
              superseded_pdirs.push(pdir);
            } else {
              found_data.push((idx, pdir, wal_rel));
            }
          });
        }
        Ok(())
      });
      if found_hash.is_empty() && found_data.is_empty() && superseded_pdirs.is_empty() {
        return Ok(());
      }
      let (_guard, mut lock_file) = (self.root.lock_stripe(fx_hash_str(&self.prefix)), self.root.lock_exclusive(&self.write_lock_rel_path())?);
      let mut index = self.active.lock().unwrap_or_else(PoisonError::into_inner);
      index.local_gen = read_lock_gen(&mut lock_file);
      for pdir in superseded_pdirs {
        self.prune_superseded_partials_in(&pdir, TILE_WIDTH);
      }
      for (level, idx, pdir, wal_rel) in found_hash {
        if let Some(raw) = self.root.read_file(&wal_rel, MAX_HASH_WAL_BYTES, "merkle tile bytes")? {
          let (hashes, valid_len) = replay_hash_wal(&raw);
          if valid_len < raw.len() {
            if valid_len == 0 {
              let _ = self.root.remove_file(&wal_rel);
              self.prune_superseded_partials_in(&pdir, TILE_WIDTH);
              continue;
            }
            if let Some(f) = self.root.open_wal_file(&wal_rel, false)? {
              f.set_len(valid_len as u64).and_then(|()| f.sync_data()).map_err(|e| self.root.rel_err(&wal_rel, e))?;
            }
          }
          if !hashes.is_empty() {
            index.hash_tiles.insert((level, idx), ActiveHashTile { hashes, wal_file: None, wal_len: valid_len as u64 });
          }
        }
      }
      for (idx, pdir, wal_rel) in found_data {
        if let Some(raw) = self.root.read_file(&wal_rel, MAX_DATA_WAL_BYTES, "data tile bytes")? {
          let (entries, valid_len) = replay_data_wal(&raw);
          if valid_len < raw.len() {
            if valid_len == 0 {
              let _ = self.root.remove_file(&wal_rel);
              self.prune_superseded_partials_in(&pdir, TILE_WIDTH);
              continue;
            }
            if let Some(f) = self.root.open_wal_file(&wal_rel, false)? {
              f.set_len(valid_len as u64).and_then(|()| f.sync_data()).map_err(|e| self.root.rel_err(&wal_rel, e))?;
            }
          }
          if !entries.is_empty() {
            index.data_tiles.insert(idx, ActiveDataTileEntry { entries, wal_file: None, wal_len: valid_len as u64 });
          }
        }
      }
      Ok(())
    }
    fn scan_wal_tree(dir: &CapDir, rel_dir: &Path, acc: u64, on_wal: &mut impl FnMut(u64, bool, PathBuf, PathBuf)) {
      let Ok(entries) = dir.entries() else { return };
      for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else { continue };
        if !ft.is_dir() {
          continue;
        }
        let name = entry.file_name();
        let Some(s) = name.to_str() else { continue };
        if let Some(rest) = s.strip_prefix('x')
          && let Some(chunk) = parse_3digit(rest)
          && let Some(next_acc) = acc.checked_mul(1000).and_then(|v| v.checked_add(chunk))
          && let Ok(child) = open_dir_step(dir, &name, false)
        {
          Self::scan_wal_tree(&child, &rel_dir.join(&name), next_acc, on_wal);
        } else if let Some(stem) = s.strip_suffix(".p")
          && let Some(chunk) = parse_3digit(stem)
          && let Some(idx) = acc.checked_mul(1000).and_then(|v| v.checked_add(chunk))
          && let Ok(pdir_cap) = open_dir_step(dir, &name, false)
          && pdir_cap.symlink_metadata(Path::new(WAL_FILE_NAME)).is_ok_and(|m| m.is_file())
        {
          let full_exists = dir.symlink_metadata(Path::new(stem)).is_ok_and(|m| m.is_file());
          let pdir_rel = rel_dir.join(&name);
          let wal_rel = wal_rel_for_pdir(&pdir_rel);
          on_wal(idx, full_exists, pdir_rel, wal_rel);
        }
      }
    }
    fn read_tile_file(&self, rel: &Path, expected_hashes: usize, truncate_to: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError> {
      let expected = expected_hashes * TILE_HASH_LEN;
      let Some(bytes) = self.root.read_file(rel, expected.min(FULL_TILE_BYTES), "merkle tile bytes")? else { return Ok(None) };
      (bytes.len() == expected).then_some(()).ok_or(IntegrityError::InvalidLength { kind: "merkle tile bytes", expected, actual: bytes.len() })?;
      Ok(Some(bytes.as_chunks::<TILE_HASH_LEN>().0[..truncate_to.min(expected_hashes)].iter().map(|&c| Blake3Hash::from_bytes(c)).collect()))
    }
    fn read_data_tile_file(&self, rel: &Path, expected_entries: usize, truncate_to: usize) -> Result<Option<Vec<LedgerEntry>>, IntegrityError> {
      let Some(bytes) = self.root.read_file(rel, MAX_DATA_TILE_BYTES, "data tile bytes")? else { return Ok(None) };
      let mut entries = decode_data_tile(&bytes, expected_entries)?;
      entries.truncate(truncate_to.min(expected_entries));
      Ok(Some(entries))
    }
    fn read_hash_wal_prefix(&self, wal_rel: &Path, width: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError> {
      let Some(bytes) = self.root.read_file(wal_rel, MAX_HASH_WAL_BYTES, "merkle tile bytes")? else { return Ok(None) };
      let (mut hashes, _) = replay_hash_wal(&bytes);
      if hashes.len() >= width {
        hashes.truncate(width);
        Ok(Some(hashes))
      } else {
        Ok(None)
      }
    }
    fn read_data_wal_prefix(&self, wal_rel: &Path, width: usize) -> Result<Option<Vec<LedgerEntry>>, IntegrityError> {
      let Some(bytes) = self.root.read_file(wal_rel, MAX_DATA_WAL_BYTES, "data tile bytes")? else { return Ok(None) };
      let (mut entries, _) = replay_data_wal(&bytes);
      if entries.len() >= width {
        entries.truncate(width);
        Ok(Some(entries))
      } else {
        Ok(None)
      }
    }
    fn for_each_partial_entry(&self, pdir: &Path, mut f: impl FnMut(usize, &CapDir, &OsStr, PathBuf) -> Result<(), IntegrityError>) -> Result<(), IntegrityError> {
      self.root.with_dir(pdir, false, |pdir_cap| {
        let entries = match pdir_cap.entries() {
          Ok(it) => it,
          Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
          Err(e) => return Err(self.root.rel_err(pdir, e)),
        };
        for entry in entries {
          let name = match entry {
            Ok(e) => e.file_name(),
            Err(e) if e.kind() == ErrorKind::NotFound => continue,
            Err(e) => return Err(self.root.rel_err(pdir, e)),
          };
          parse_partial_width(&name).map(|w| f(w, pdir_cap, &name, pdir.join(&name))).transpose()?;
        }
        Ok(())
      })?;
      Ok(())
    }
    fn read_tile_with<T>(
      &self, full_rel: &Path, exact_rel: &Path, pdir: &Path, width: usize, mut read_file: impl FnMut(&Path, usize, usize) -> Result<Option<T>, IntegrityError>,
      mut read_wal: impl FnMut(&Path, usize) -> Result<Option<T>, IntegrityError>,
    ) -> Result<Option<T>, IntegrityError> {
      let true = width < TILE_WIDTH else { return read_file(full_rel, TILE_WIDTH, width) };
      let wal_rel = wal_rel_for_pdir(pdir);
      let mut retried_empty = false;
      for _ in 0..8 {
        if let Some(v) = read_file(full_rel, TILE_WIDTH, width)? {
          return Ok(Some(v));
        }
        if let Some(v) = read_wal(&wal_rel, width)? {
          return Ok(Some(v));
        }
        if let Some(v) = read_file(exact_rel, width, width)? {
          return Ok(Some(v));
        }
        let mut widest: Option<(usize, PathBuf)> = None;
        self.for_each_partial_entry(pdir, |w, _, _, p| ((w > width && widest.as_ref().is_none_or(|(b, _)| w > *b)).then(|| widest = Some((w, p))), Ok(())).1)?;
        let Some((w, wider_rel)) = widest else {
          let false = core::mem::replace(&mut retried_empty, true) else { return Ok(None) };
          continue;
        };
        if let Some(v) = read_file(&wider_rel, w, width)? {
          return Ok(Some(v));
        }
      }
      read_file(full_rel, TILE_WIDTH, width)
    }
    fn check_full_hash_prefix(&self, full_rel: &Path, incoming: &[Blake3Hash]) -> Result<bool, IntegrityError> {
      let (parent, leaf) = self.root.split_parent_leaf(full_rel)?;
      let Some(found) = self.root.with_dir(parent, false, |d| {
        let Some(existing) = self.root.read_leaf(d, full_rel, leaf, FULL_TILE_BYTES, "merkle tile bytes")? else { return Ok(false) };
        (existing.len() == FULL_TILE_BYTES).then_some(()).ok_or(IntegrityError::InvalidLength { kind: "merkle tile bytes", expected: FULL_TILE_BYTES, actual: existing.len() })?;
        let cmp_hashes = incoming.len().min(TILE_WIDTH);
        for (chunk, h) in existing.as_chunks::<TILE_HASH_LEN>().0[..cmp_hashes].iter().zip(incoming) {
          if chunk != h.as_bytes() {
            return Err(tile_prefix_mismatch_err(self.root().join(full_rel).display().to_string(), true, false));
          }
        }
        Ok(true)
      })?
      else {
        return Ok(false);
      };
      Ok(found)
    }
    fn check_full_data_prefix(&self, full_rel: &Path, incoming: &[LedgerEntry]) -> Result<bool, IntegrityError> {
      let (parent, leaf) = self.root.split_parent_leaf(full_rel)?;
      let Some(found) = self.root.with_dir(parent, false, |d| {
        let Some(raw) = self.root.read_leaf(d, full_rel, leaf, MAX_DATA_TILE_BYTES, "data tile bytes")? else { return Ok(false) };
        let existing = decode_data_tile(&raw, TILE_WIDTH)?;
        let cmp = existing.len().min(incoming.len());
        (existing[..cmp] == incoming[..cmp]).then_some(true).ok_or_else(|| tile_prefix_mismatch_err(self.root().join(full_rel).display().to_string(), true, true))
      })?
      else {
        return Ok(false);
      };
      Ok(found)
    }
    fn prune_superseded_partials_in(&self, pdir: &Path, width: usize) {
      let _ = self.root.with_dir(pdir, false, |c| {
        let is_stale = |n: &OsStr| parse_partial_width(n).is_some_and(|w| w < width) || (width == TILE_WIDTH && (n == OsStr::new(WAL_FILE_NAME) || n.to_str().is_some_and(|s| s.starts_with(".tmp."))));
        c.entries().into_iter().flatten().flatten().map(|e| e.file_name()).filter(|n| is_stale(n)).for_each(|n| _ = c.remove_file(Path::new(&n)));
        Ok(())
      });
      (width == TILE_WIDTH)
        .then(|| _ = self.root.split_parent_leaf(pdir).and_then(|(gp, leaf)| self.root.with_dir(gp, false, |c| c.remove_dir(Path::new(leaf)).map_err(|e| self.root.rel_err(gp, e)))));
    }
    fn plan_hash_tile(&self, index: &ActiveIndex, tile: &IncomingHashTile<'_>) -> Result<HashAction, IntegrityError> {
      let key = (tile.level, tile.index);
      if let Some(active) = index.hash_tiles.get(&key) {
        let cmp = active.hashes.len().min(tile.hashes.len());
        if active.hashes[..cmp] != tile.hashes[..cmp] {
          return Err(tile_prefix_mismatch_err(self.root().join(&tile.full_rel).display().to_string(), false, false));
        }
        if tile.hashes.len() <= active.hashes.len() {
          return Ok(HashAction::NoOp { prune_pdir: None });
        }
        if tile.hashes.len() == TILE_WIDTH {
          return Ok(HashAction::PromoteFull { key, full_rel: tile.full_rel.clone(), pdir: tile.pdir.clone(), bytes: encode_hash_tile_bytes(tile.hashes) });
        }
        let delta = HashWalRecord { start_width: active.hashes.len() as u16, hashes: tile.hashes[active.hashes.len()..].to_vec() };
        let frame = encode_wal_frame(&delta, FULL_TILE_BYTES, "merkle tile bytes")?;
        return Ok(HashAction::AppendWal {
          key,
          pdir: tile.pdir.clone(),
          wal_rel: tile.wal_rel.clone(),
          prev_len: active.wal_len,
          created_new: false,
          frame,
          next_hashes: tile.hashes.to_vec(),
          prune_legacy_below: None,
        });
      }
      if self.check_full_hash_prefix(&tile.full_rel, tile.hashes)? {
        return Ok(HashAction::NoOp { prune_pdir: Some((tile.pdir.clone(), TILE_WIDTH)) });
      }
      let wal_bytes = self.root.read_file(&tile.wal_rel, MAX_HASH_WAL_BYTES, "merkle tile bytes")?;
      let (mut existing, prev_len, had_wal) = match wal_bytes {
        Some(raw) => {
          let (h, valid_len) = replay_hash_wal(&raw);
          (h, valid_len as u64, valid_len > 0)
        }
        None => (Vec::new(), 0, false),
      };
      let mut widest_legacy = 0usize;
      if !had_wal {
        self.for_each_partial_entry(&tile.pdir, |w, pdir_cap, leaf, rel| {
          let expected = w * TILE_HASH_LEN;
          let Some(raw) = self.root.read_leaf(pdir_cap, &rel, leaf, expected.min(FULL_TILE_BYTES), "merkle tile bytes")? else { return Ok(()) };
          (raw.len() == expected).then_some(()).ok_or(IntegrityError::InvalidLength { kind: "merkle tile bytes", expected, actual: raw.len() })?;
          let legacy: Vec<Blake3Hash> = raw.as_chunks::<TILE_HASH_LEN>().0.iter().map(|&c| Blake3Hash::from_bytes(c)).collect();
          let cmp = legacy.len().min(tile.hashes.len());
          if legacy[..cmp] != tile.hashes[..cmp] {
            return Err(tile_prefix_mismatch_err(self.root().join(&rel).display().to_string(), false, false));
          }
          if w > widest_legacy {
            widest_legacy = w;
            existing = legacy;
          }
          Ok(())
        })?;
      } else {
        let cmp = existing.len().min(tile.hashes.len());
        if existing[..cmp] != tile.hashes[..cmp] {
          return Err(tile_prefix_mismatch_err(self.root().join(&tile.wal_rel).display().to_string(), false, false));
        }
      }
      if existing.len() >= tile.hashes.len() {
        return Ok(HashAction::NoOp { prune_pdir: (widest_legacy > 0).then(|| (tile.pdir.clone(), existing.len())) });
      }
      if tile.hashes.len() == TILE_WIDTH {
        return Ok(HashAction::PromoteFull { key, full_rel: tile.full_rel.clone(), pdir: tile.pdir.clone(), bytes: encode_hash_tile_bytes(tile.hashes) });
      }
      let (start_w, delta_slice, wal_off, created_new) = if had_wal { (existing.len() as u16, &tile.hashes[existing.len()..], prev_len, false) } else { (0u16, tile.hashes, 0u64, true) };
      let frame = encode_wal_frame(&HashWalRecord { start_width: start_w, hashes: delta_slice.to_vec() }, FULL_TILE_BYTES, "merkle tile bytes")?;
      Ok(HashAction::AppendWal {
        key,
        pdir: tile.pdir.clone(),
        wal_rel: tile.wal_rel.clone(),
        prev_len: wal_off,
        created_new,
        frame,
        next_hashes: tile.hashes.to_vec(),
        prune_legacy_below: (widest_legacy > 0).then_some(tile.hashes.len()),
      })
    }
    fn plan_data_tile<'a>(&self, index: &ActiveIndex, data: IncomingDataTile<'a>) -> Result<DataAction<'a>, IntegrityError> {
      let full_bytes_fn = |pre: Option<Cow<'a, [u8]>>, entries: &[LedgerEntry]| -> Result<Cow<'a, [u8]>, IntegrityError> {
        match pre {
          Some(b) => Ok(b),
          None => Ok(Cow::Owned(encode_data_tile(entries)?)),
        }
      };
      if let Some(active) = index.data_tiles.get(&data.index) {
        let cmp = active.entries.len().min(data.entries.len());
        if active.entries[..cmp] != data.entries[..cmp] {
          return Err(tile_prefix_mismatch_err(self.root().join(&data.full_rel).display().to_string(), false, true));
        }
        if data.entries.len() <= active.entries.len() {
          return Ok(DataAction::NoOp { prune_pdir: None });
        }
        if data.entries.len() == TILE_WIDTH {
          let bytes = full_bytes_fn(data.pre_encoded_full, data.entries)?;
          return Ok(DataAction::PromoteFull { index: data.index, full_rel: data.full_rel, pdir: data.pdir, bytes });
        }
        let delta = DataWalRecord { start_width: active.entries.len() as u16, entries: data.entries[active.entries.len()..].to_vec() };
        let frame = encode_wal_frame(&delta, MAX_DATA_TILE_BYTES, "data tile bytes")?;
        return Ok(DataAction::AppendWal {
          index: data.index,
          pdir: data.pdir,
          wal_rel: data.wal_rel,
          prev_len: active.wal_len,
          created_new: false,
          frame,
          next_entries: data.entries.to_vec(),
          prune_legacy_below: None,
        });
      }
      if self.check_full_data_prefix(&data.full_rel, data.entries)? {
        return Ok(DataAction::NoOp { prune_pdir: Some((data.pdir, TILE_WIDTH)) });
      }
      let wal_bytes = self.root.read_file(&data.wal_rel, MAX_DATA_WAL_BYTES, "data tile bytes")?;
      let (mut existing, prev_len, had_wal) = match wal_bytes {
        Some(raw) => {
          let (e, valid_len) = replay_data_wal(&raw);
          (e, valid_len as u64, valid_len > 0)
        }
        None => (Vec::new(), 0, false),
      };
      let mut widest_legacy = 0usize;
      if !had_wal {
        self.for_each_partial_entry(&data.pdir, |w, pdir_cap, leaf, rel| {
          let Some(raw) = self.root.read_leaf(pdir_cap, &rel, leaf, MAX_DATA_TILE_BYTES, "data tile bytes")? else { return Ok(()) };
          let legacy = decode_data_tile(&raw, w)?;
          let cmp = legacy.len().min(data.entries.len());
          if legacy[..cmp] != data.entries[..cmp] {
            return Err(tile_prefix_mismatch_err(self.root().join(&rel).display().to_string(), false, true));
          }
          if w > widest_legacy {
            widest_legacy = w;
            existing = legacy;
          }
          Ok(())
        })?;
      } else {
        let cmp = existing.len().min(data.entries.len());
        if existing[..cmp] != data.entries[..cmp] {
          return Err(tile_prefix_mismatch_err(self.root().join(&data.wal_rel).display().to_string(), false, true));
        }
      }
      if existing.len() >= data.entries.len() {
        return Ok(DataAction::NoOp { prune_pdir: (widest_legacy > 0).then_some((data.pdir, existing.len())) });
      }
      if data.entries.len() == TILE_WIDTH {
        let bytes = full_bytes_fn(data.pre_encoded_full, data.entries)?;
        return Ok(DataAction::PromoteFull { index: data.index, full_rel: data.full_rel, pdir: data.pdir, bytes });
      }
      let (start_w, delta_slice, wal_off, created_new) = if had_wal { (existing.len() as u16, &data.entries[existing.len()..], prev_len, false) } else { (0u16, data.entries, 0u64, true) };
      let frame = encode_wal_frame(&DataWalRecord { start_width: start_w, entries: delta_slice.to_vec() }, MAX_DATA_TILE_BYTES, "data tile bytes")?;
      Ok(DataAction::AppendWal {
        index: data.index,
        pdir: data.pdir,
        wal_rel: data.wal_rel,
        prev_len: wal_off,
        created_new,
        frame,
        next_entries: data.entries.to_vec(),
        prune_legacy_below: (widest_legacy > 0).then_some(data.entries.len()),
      })
    }
    fn write_wal_append(&self, file_opt: &mut Option<File>, wal_rel: &Path, prev_len: u64, frame: &[u8]) -> Result<u64, IntegrityError> {
      if file_opt.is_none() {
        *file_opt = self.root.open_wal_file(wal_rel, true)?;
      }
      let f = file_opt.as_mut().ok_or_else(|| self.root.rel_err(wal_rel, std::io::Error::new(ErrorKind::NotFound, "failed to open WAL file")))?;
      let cur_len = f.metadata().map_err(|e| self.root.rel_err(wal_rel, e))?.len();
      if cur_len != prev_len {
        f.set_len(prev_len).map_err(|e| self.root.rel_err(wal_rel, e))?;
      }
      f.seek(SeekFrom::Start(prev_len)).and_then(|_| f.write_all(frame)).and_then(|()| f.sync_data()).map_err(|e| self.root.rel_err(wal_rel, e))?;
      Ok(prev_len + frame.len() as u64)
    }
    fn commit_tiles(&self, incoming_data: Option<IncomingDataTile<'_>>, incoming_hashes: Vec<IncomingHashTile<'_>>) -> Result<(), IntegrityError> {
      let (_guard, mut lock_file) = (self.root.lock_stripe(fx_hash_str(&self.prefix)), self.root.lock_exclusive(&self.write_lock_rel_path())?);
      let mut index = self.active.lock().unwrap_or_else(PoisonError::into_inner);
      let disk_gen = read_lock_gen(&mut lock_file);
      if disk_gen != index.local_gen {
        index.hash_tiles.clear();
        index.data_tiles.clear();
        index.local_gen = disk_gen;
      }

      let data_action = incoming_data.map(|d| self.plan_data_tile(&index, d)).transpose()?;
      let mut hash_actions = Vec::with_capacity(incoming_hashes.len());
      for tile in &incoming_hashes {
        hash_actions.push(self.plan_hash_tile(&index, tile)?);
      }

      let mut staged_full = Vec::new();
      let mut prunes: Vec<(PathBuf, usize)> = Vec::new();
      let mut promoted_data_idx: Option<u64> = None;
      let mut promoted_hash_keys: Vec<(u8, u64)> = Vec::new();
      let mut pending_data_wal: Option<PendingWal<u64, LedgerEntry>> = None;
      let mut pending_hash_wals: Vec<PendingWal<(u8, u64), Blake3Hash>> = Vec::new();

      if let Some(action) = data_action {
        match action {
          DataAction::NoOp { prune_pdir } => {
            if let Some(p) = prune_pdir {
              prunes.push(p);
            }
          }
          DataAction::PromoteFull { index: idx, full_rel, pdir, bytes } => {
            staged_full.push((self.root.stage_temp(&full_rel, &bytes)?, full_rel));
            prunes.push((pdir, TILE_WIDTH));
            promoted_data_idx = Some(idx);
          }
          DataAction::AppendWal { index: idx, pdir, wal_rel, prev_len, created_new, frame, next_entries, prune_legacy_below } => {
            if let Some(w) = prune_legacy_below {
              prunes.push((pdir.clone(), w));
            }
            pending_data_wal = Some(PendingWal { key: idx, pdir, wal_rel, prev_len, created_new, frame, next_values: next_entries });
          }
        }
      }
      for action in hash_actions {
        match action {
          HashAction::NoOp { prune_pdir } => {
            if let Some(p) = prune_pdir {
              prunes.push(p);
            }
          }
          HashAction::PromoteFull { key, full_rel, pdir, bytes } => {
            staged_full.push((self.root.stage_temp(&full_rel, &bytes)?, full_rel));
            prunes.push((pdir, TILE_WIDTH));
            promoted_hash_keys.push(key);
          }
          HashAction::AppendWal { key, pdir, wal_rel, prev_len, created_new, frame, next_hashes, prune_legacy_below } => {
            if let Some(w) = prune_legacy_below {
              prunes.push((pdir.clone(), w));
            }
            pending_hash_wals.push(PendingWal { key, pdir, wal_rel, prev_len, created_new, frame, next_values: next_hashes });
          }
        }
      }

      let mut wal_rollbacks: Vec<WalRollback> = Vec::with_capacity(pending_hash_wals.len() + usize::from(pending_data_wal.is_some()));
      let mut data_wal_done: Option<DoneWal<u64, LedgerEntry>> = None;
      let mut hash_wals_done: Vec<DoneWal<(u8, u64), Blake3Hash>> = Vec::with_capacity(pending_hash_wals.len());
      let mut published_full: Vec<PathBuf> = Vec::with_capacity(staged_full.len());
      let mut synced_dirs: HashSet<PathBuf> = HashSet::with_capacity(staged_full.len());

      let commit_res: Result<(), IntegrityError> = (|| {
        if let Some(p) = pending_data_wal {
          let mut file_opt = index.data_tiles.get_mut(&p.key).and_then(|e| e.wal_file.take());
          let new_len = self.write_wal_append(&mut file_opt, &p.wal_rel, p.prev_len, &p.frame)?;
          wal_rollbacks.push(WalRollback::Data { index: p.key, pdir: p.pdir, wal_rel: p.wal_rel, prev_len: p.prev_len, created_new: p.created_new });
          data_wal_done = Some(DoneWal { key: p.key, values: p.next_values, wal_file: file_opt, wal_len: new_len });
        }
        for p in pending_hash_wals {
          let mut file_opt = index.hash_tiles.get_mut(&p.key).and_then(|e| e.wal_file.take());
          let new_len = self.write_wal_append(&mut file_opt, &p.wal_rel, p.prev_len, &p.frame)?;
          wal_rollbacks.push(WalRollback::Hash { key: p.key, pdir: p.pdir, wal_rel: p.wal_rel, prev_len: p.prev_len, created_new: p.created_new });
          hash_wals_done.push(DoneWal { key: p.key, values: p.next_values, wal_file: file_opt, wal_len: new_len });
        }
        for (staged, target) in staged_full {
          let (parent_rel, target_leaf) = self.root.split_parent_leaf(&target)?;
          self.root.with_ensured_dir(parent_rel, |d| self.root.publish_temp(staged, d, &target, target_leaf))?;
          synced_dirs.insert(parent_rel.to_path_buf());
          published_full.push(target);
        }
        synced_dirs.iter().try_for_each(|dir| self.root.sync_dir(dir))
      })();

      if let Err(err) = commit_res {
        drop(data_wal_done);
        drop(hash_wals_done);
        published_full.iter().rev().for_each(|t| _ = self.root.remove_file(t));
        for rb in wal_rollbacks.into_iter().rev() {
          match rb {
            WalRollback::Hash { key, pdir, wal_rel, prev_len, created_new } => {
              index.hash_tiles.remove(&key);
              if created_new {
                let _ = self.root.remove_file(&wal_rel);
                self.prune_superseded_partials_in(&pdir, TILE_WIDTH);
              } else if let Ok(Some(f)) = self.root.open_wal_file(&wal_rel, false) {
                let _ = f.set_len(prev_len).and_then(|()| f.sync_data());
              }
            }
            WalRollback::Data { index: idx, pdir, wal_rel, prev_len, created_new } => {
              index.data_tiles.remove(&idx);
              if created_new {
                let _ = self.root.remove_file(&wal_rel);
                self.prune_superseded_partials_in(&pdir, TILE_WIDTH);
              } else if let Ok(Some(f)) = self.root.open_wal_file(&wal_rel, false) {
                let _ = f.set_len(prev_len).and_then(|()| f.sync_data());
              }
            }
          }
        }
        return Err(err);
      }

      if let Some(d) = data_wal_done {
        index.data_tiles.insert(d.key, ActiveDataTileEntry { entries: d.values, wal_file: d.wal_file, wal_len: d.wal_len });
      }
      for d in hash_wals_done {
        index.hash_tiles.insert(d.key, ActiveHashTile { hashes: d.values, wal_file: d.wal_file, wal_len: d.wal_len });
      }
      if let Some(idx) = promoted_data_idx {
        index.data_tiles.remove(&idx);
      }
      for key in promoted_hash_keys {
        index.hash_tiles.remove(&key);
      }

      prunes.into_iter().for_each(|(pdir, w)| self.prune_superseded_partials_in(&pdir, w));
      index.local_gen = index.local_gen.wrapping_add(1);
      write_lock_gen(&mut lock_file, index.local_gen);
      Ok(())
    }
  }
  impl MerkleTileStore for PosixTileStore {
    fn read_tile(&self, level: u8, index: u64, width: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError> {
      validate_tile_coords(level, width)?;
      let full_rel = self.tile_rel_path(level, index, TILE_WIDTH)?;
      let exact_rel = self.tile_rel_path(level, index, width)?;
      let pdir = partial_rel_dir_for(full_rel.clone());
      self.read_tile_with(&full_rel, &exact_rel, &pdir, width, |rel, exp, trunc| self.read_tile_file(rel, exp, trunc), |wrel, w| self.read_hash_wal_prefix(wrel, w))
    }
    fn read_data_tile(&self, index: u64, width: usize) -> Result<Option<Vec<LedgerEntry>>, IntegrityError> {
      validate_tile_width(width)?;
      let full_rel = self.data_tile_rel_path(index, TILE_WIDTH)?;
      let exact_rel = self.data_tile_rel_path(index, width)?;
      let pdir = partial_rel_dir_for(full_rel.clone());
      self.read_tile_with(&full_rel, &exact_rel, &pdir, width, |rel, exp, trunc| self.read_data_tile_file(rel, exp, trunc), |wrel, w| self.read_data_wal_prefix(wrel, w))
    }
    fn write_tile(&self, level: u8, index: u64, hashes: &[Blake3Hash]) -> Result<(), IntegrityError> {
      self.write_tiles(&[TileWrite { level, index, hashes }])
    }
    fn write_tiles(&self, batch: &[TileWrite<'_>]) -> Result<(), IntegrityError> {
      self.write_tiles_with_data(batch, None)
    }
    fn write_data_tile(&self, index: u64, entries: &[LedgerEntry]) -> Result<(), IntegrityError> {
      self.write_tiles_with_data(&[], Some((index, entries)))
    }
    fn write_tiles_with_data(&self, batch: &[TileWrite<'_>], data_tile: Option<(u64, &[LedgerEntry])>) -> Result<(), IntegrityError> {
      let mut coalesced = coalesce_tile_batch(batch)?;
      let false = (coalesced.is_empty() && data_tile.is_none()) else { return Ok(()) };
      coalesced.sort_by(|a, b| b.level.cmp(&a.level).then_with(|| (a.hashes.len() == TILE_WIDTH).cmp(&(b.hashes.len() == TILE_WIDTH))));
      let incoming_data = if let Some((index, entries)) = data_tile {
        check_data_tile_limits(entries)?;
        let full_rel = self.data_tile_rel_path(index, TILE_WIDTH)?;
        let pdir = partial_rel_dir_for(full_rel.clone());
        let wal_rel = wal_rel_for_pdir(&pdir);
        let pre_encoded_full = (entries.len() == TILE_WIDTH).then(|| encode_data_tile(entries).map(Cow::Owned)).transpose()?;
        Some(IncomingDataTile { index, entries, full_rel, pdir, wal_rel, pre_encoded_full })
      } else {
        None
      };
      let mut incoming_hashes = Vec::with_capacity(coalesced.len());
      for tile in coalesced {
        let full_rel = self.tile_rel_path(tile.level, tile.index, TILE_WIDTH)?;
        let pdir = partial_rel_dir_for(full_rel.clone());
        let wal_rel = wal_rel_for_pdir(&pdir);
        incoming_hashes.push(IncomingHashTile { level: tile.level, index: tile.index, hashes: tile.hashes, full_rel, pdir, wal_rel });
      }
      self.commit_tiles(incoming_data, incoming_hashes)
    }
    fn append_tiles_with_data(&self, batch: &[TileAppend<'_>], data_tile: Option<DataTileAppend<'_>>) -> Result<(), IntegrityError> {
      validate_append_inputs(batch, data_tile)?;
      let false = (batch.is_empty() && data_tile.is_none()) else { return Ok(()) };
      let incoming_data = if let Some(d) = data_tile {
        let pre_encoded_full = if let Some(pre) = d.encoded_tile {
          check_bounded_str(d.entry.kind.len(), DEFAULT_LEDGER_MAX_KIND_BYTES, "ledger entry kind bytes", None)?;
          check_limit(pre.len(), MAX_DATA_TILE_BYTES, "data tile bytes")?;
          (d.entries.len() == TILE_WIDTH).then_some(Cow::Borrowed(pre))
        } else {
          check_data_tile_limits(d.entries)?;
          (d.entries.len() == TILE_WIDTH).then(|| encode_data_tile(d.entries).map(Cow::Owned)).transpose()?
        };
        let full_rel = self.data_tile_rel_path(d.index, TILE_WIDTH)?;
        let pdir = partial_rel_dir_for(full_rel.clone());
        let wal_rel = wal_rel_for_pdir(&pdir);
        Some(IncomingDataTile { index: d.index, entries: d.entries, full_rel, pdir, wal_rel, pre_encoded_full })
      } else {
        None
      };
      let writes: Vec<_> = batch.iter().map(|t| TileWrite { level: t.level, index: t.index, hashes: t.hashes }).collect();
      let mut coalesced = coalesce_tile_batch(&writes)?;
      coalesced.sort_by(|a, b| b.level.cmp(&a.level).then_with(|| (a.hashes.len() == TILE_WIDTH).cmp(&(b.hashes.len() == TILE_WIDTH))));
      let mut incoming_hashes = Vec::with_capacity(coalesced.len());
      for tile in coalesced {
        let full_rel = self.tile_rel_path(tile.level, tile.index, TILE_WIDTH)?;
        let pdir = partial_rel_dir_for(full_rel.clone());
        let wal_rel = wal_rel_for_pdir(&pdir);
        incoming_hashes.push(IncomingHashTile { level: tile.level, index: tile.index, hashes: tile.hashes, full_rel, pdir, wal_rel });
      }
      self.commit_tiles(incoming_data, incoming_hashes)
    }
  }
}
#[cfg(not(target_arch = "wasm32"))]
pub use posix::PosixTileStore;

pub(crate) type ProofTileCache = [Option<(u64, Vec<Blake3Hash>)>; TILE_LEVEL_COUNT];
pub(crate) fn tile_coords(tree_size: u64, lo: u64, height: u32) -> Option<(u8, u64, usize, usize, usize)> {
  let (level, count, shift) = ((height / 8) as u8, 1usize << (height % 8), 8 * (height / 8));
  let (global_idx, level_total) = (lo >> shift, tree_size >> shift);
  let (tile_idx, off, tile_start) = (global_idx >> 8, (global_idx & 0xFF) as usize, global_idx & !0xFF);
  let width = (level <= MAX_TILE_LEVEL && tile_start < level_total).then(|| (level_total - tile_start).min(TILE_WIDTH as u64) as usize)?;
  (off + count <= width).then_some((level, tile_idx, off, count, width))
}
pub(crate) fn tile_complete_subtree_hash<S: MerkleTileStore + ?Sized>(store: &S, tree_size: u64, lo: u64, height: u32, cache: &mut ProofTileCache) -> Result<Option<Blake3Hash>, IntegrityError> {
  let Some((level, tile_idx, off, count, width)) = tile_coords(tree_size, lo, height) else { return Ok(None) };
  let slot = &mut cache[usize::from(level)];
  if let Some(root) = slot.as_ref().filter(|(cidx, ch)| *cidx == tile_idx && ch.len() >= off + count).map(|(_, ch)| merkle_complete_root(&ch[off..off + count])) {
    return Ok(Some(root));
  }
  let Some(hashes) = store.read_tile(level, tile_idx, width)? else { return Ok(None) };
  let root = hashes.get(off..off + count).map(merkle_complete_root);
  root.is_some().then(|| *slot = Some((tile_idx, hashes)));
  Ok(root)
}
pub(crate) fn tile_subtree_hash_with<F: FnMut(u64, u32) -> Result<Option<Blake3Hash>, IntegrityError>>(mut pos: u64, hi: u64, mut complete: F) -> Result<Option<Blake3Hash>, IntegrityError> {
  let (mut peaks, mut count) = ([Blake3Hash::ZERO; 64], 0usize);
  while pos < hi {
    let h = 63 - (hi - pos).leading_zeros();
    let span = 1u64 << h;
    let Some(peak) = ((pos & (span - 1)) == 0).then(|| complete(pos, h)).transpose()?.flatten() else { return Ok(None) };
    (peaks[count], count, pos) = (peak, count + 1, pos + span);
  }
  Ok((count > 0).then(|| peaks[..count - 1].iter().rev().fold(peaks[count - 1], |acc, p| merkle_node_hash(p, &acc))))
}
pub(crate) fn build_inclusion_path_with<F: FnMut(u64, u64) -> Result<Option<Blake3Hash>, IntegrityError>>(
  target: u64, lo: u64, hi: u64, out: &mut Vec<Blake3Hash>, subtree: &mut F,
) -> Result<Option<()>, IntegrityError> {
  let true = hi - lo > 1 else { return Ok(Some(())) };
  let mid = lo + largest_power_of_two_less_than(hi - lo);
  let ((sub_lo, sub_hi), (sib_lo, sib_hi)) = if target < mid { ((lo, mid), (mid, hi)) } else { ((mid, hi), (lo, mid)) };
  let Some(()) = build_inclusion_path_with(target, sub_lo, sub_hi, out, subtree)? else { return Ok(None) };
  let Some(h) = subtree(sib_lo, sib_hi)? else { return Ok(None) };
  (out.push(h), Ok(Some(()))).1
}
pub(crate) fn build_consistency_subproof_with<F: FnMut(u64, u64) -> Result<Option<Blake3Hash>, IntegrityError>>(
  m: u64, lo: u64, hi: u64, complete: bool, out: &mut Vec<Blake3Hash>, subtree: &mut F,
) -> Result<Option<()>, IntegrityError> {
  let n = hi - lo;
  let false = m == n else { return if complete { Ok(Some(())) } else { Ok(subtree(lo, hi)?.map(|h| out.push(h))) } };
  let (k, mid) = (largest_power_of_two_less_than(n), lo + largest_power_of_two_less_than(n));
  let (next_m, (sub_lo, sub_hi), next_complete, (sib_lo, sib_hi)) = if m <= k { (m, (lo, mid), complete, (mid, hi)) } else { (m - k, (mid, hi), false, (lo, mid)) };
  let Some(()) = build_consistency_subproof_with(next_m, sub_lo, sub_hi, next_complete, out, subtree)? else { return Ok(None) };
  let Some(h) = subtree(sib_lo, sib_hi)? else { return Ok(None) };
  (out.push(h), Ok(Some(()))).1
}
pub fn tile_merkle_root<S: MerkleTileStore + ?Sized>(store: &S, tree_size: u64) -> Result<Blake3Hash, IntegrityError> {
  let true = tree_size > 0 else { return Ok(merkle_empty_root()) };
  let mut cache: ProofTileCache = Default::default();
  tile_subtree_hash_with(0, tree_size, |lo, h| tile_complete_subtree_hash(store, tree_size, lo, h, &mut cache))?.ok_or(IntegrityError::SequenceMismatch { index: 0, expected: tree_size, actual: 0 })
}
pub fn tile_inclusion_proof<S: MerkleTileStore + ?Sized>(store: &S, tree_size: u64, leaf_index: u64) -> Result<MerkleInclusionProof, IntegrityError> {
  (tree_size > 0 && leaf_index < tree_size).then_some(()).ok_or(IntegrityError::SequenceMismatch { index: 0, expected: tree_size, actual: leaf_index })?;
  let (mut cache, mut hashes, miss): (ProofTileCache, Vec<Blake3Hash>, _) = (Default::default(), Vec::new(), || IntegrityError::SequenceMismatch { index: 0, expected: leaf_index, actual: 0 });
  tile_complete_subtree_hash(store, tree_size, leaf_index, 0, &mut cache)?.ok_or_else(miss)?;
  let mut subtree = |lo: u64, hi: u64| tile_subtree_hash_with(lo, hi, |p, h| tile_complete_subtree_hash(store, tree_size, p, h, &mut cache));
  build_inclusion_path_with(leaf_index, 0, tree_size, &mut hashes, &mut subtree)?.ok_or_else(miss)?;
  Ok(MerkleInclusionProof { leaf_index, tree_size, hashes })
}
pub fn tile_consistency_proof<S: MerkleTileStore + ?Sized>(store: &S, old_size: u64, new_size: u64) -> Result<MerkleConsistencyProof, IntegrityError> {
  (old_size <= new_size).then_some(()).ok_or(IntegrityError::SequenceMismatch { index: 0, expected: old_size, actual: new_size })?;
  let true = (old_size > 0 && old_size < new_size) else { return Ok(MerkleConsistencyProof { old_size, new_size, hashes: Vec::new() }) };
  let (mut cache, mut hashes): (ProofTileCache, Vec<Blake3Hash>) = (Default::default(), Vec::new());
  let mut subtree = |lo: u64, hi: u64| tile_subtree_hash_with(lo, hi, |p, h| tile_complete_subtree_hash(store, new_size, p, h, &mut cache));
  build_consistency_subproof_with(old_size, 0, new_size, true, &mut hashes, &mut subtree)?.ok_or(IntegrityError::SequenceMismatch { index: 0, expected: old_size, actual: 0 })?;
  Ok(MerkleConsistencyProof { old_size, new_size, hashes })
}
