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
  pub(crate) encoded_tile: Option<&'a [u8]>,
  pub(crate) entry_ends: Option<&'a [usize]>,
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
      let mut tree = vec![Blake3Hash::ZERO; TILE_WIDTH];
      tree[TILE_WIDTH / 2..].iter_mut().zip(tile.hashes.as_chunks::<2>().0).for_each(|(dst, pair)| *dst = merkle_node_hash(&pair[0], &pair[1]));
      (1..TILE_WIDTH / 2).rev().for_each(|i| tree[i] = merkle_node_hash(&tree[2 * i], &tree[2 * i + 1]));
      cur = tree[1];
      tile.internal = tree;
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
      (t.hashes.len() > ex.hashes.len()).then(|| ex.hashes.extend_from_slice(&t.hashes[ex.hashes.len()..]));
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
  use crate::{fxhash::fx_hash_str, posix::PosixRoot};
  use cap_std::fs::Dir as CapDir;
  use std::borrow::Cow;
  use std::collections::HashSet;
  use std::ffi::OsStr;
  use std::io::ErrorKind;
  use std::path::{Path, PathBuf};

  struct PreparedDataTile<'a> {
    entries: &'a [LedgerEntry],
    full_rel: PathBuf,
    pdir: PathBuf,
    target_rel: PathBuf,
    bytes: Cow<'a, [u8]>,
    entry_ends: Option<&'a [usize]>,
    last_entry_len: Option<usize>,
  }
  struct PreparedHashTile {
    width: usize,
    full_rel: PathBuf,
    pdir: PathBuf,
    target_rel: PathBuf,
    bytes: Vec<u8>,
  }
  fn encode_hash_tile_bytes(hashes: &[Blake3Hash]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(hashes.len() * TILE_HASH_LEN);
    hashes.iter().for_each(|h| bytes.extend_from_slice(h.as_bytes()));
    bytes
  }
  fn matches_canonical_data_prefix(raw: &[u8], expected_w: usize, incoming_w: usize, incoming_bytes: &[u8], entry_ends: Option<&[usize]>, last_entry_len: Option<usize>) -> bool {
    if expected_w == incoming_w {
      return raw == incoming_bytes;
    }
    if expected_w == 0 || expected_w > incoming_w {
      return false;
    }
    let Some(incoming_bodies) = incoming_bytes.get(postcard_varint_len(incoming_w)..) else { return false };
    let prefix_body_len = if let Some(end) = entry_ends.and_then(|ends| ends.get(expected_w - 1).copied()) {
      end
    } else if expected_w + 1 == incoming_w {
      let Some(last_len) = last_entry_len else { return false };
      let Some(prefix_len) = incoming_bodies.len().checked_sub(last_len) else { return false };
      prefix_len
    } else {
      return false;
    };
    let Some(expected_body) = incoming_bodies.get(..prefix_body_len) else { return false };
    let expected_hdr = postcard_varint_len(expected_w);
    if raw.len() != expected_hdr + expected_body.len() {
      return false;
    }
    let hdr_ok = if expected_w < 128 { raw[0] == expected_w as u8 } else { raw[0] == (((expected_w as u8) & 0x7F) | 0x80) && raw[1] == (expected_w >> 7) as u8 };
    hdr_ok && raw[expected_hdr..] == *expected_body
  }

  fn parse_partial_width(name: &OsStr) -> Option<usize> {
    name.to_str().filter(|s| !s.is_empty() && !s.starts_with('0') && s.bytes().all(|b| b.is_ascii_digit()))?.parse::<usize>().ok().filter(|&w| w < TILE_WIDTH)
  }
  fn partial_rel_dir_for(full_rel: PathBuf) -> PathBuf {
    let mut os = full_rel.into_os_string();
    os.push(".p");
    PathBuf::from(os)
  }
  /// Durable POSIX filesystem C2SP `tlog-tiles` store with `cap-std` confinement,
  /// lock-free reads, striped writer locks, atomic partial updates, immutable 8,192-byte
  /// full hash tiles and bounded `postcard` full data tiles, and automatic non-recursive
  /// pruning of superseded partial tiles.
  #[derive(Debug)]
  pub struct PosixTileStore {
    root: PosixRoot,
    prefix: String,
  }
  impl PosixTileStore {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, IntegrityError> {
      Self::with_prefix(root, "")
    }
    pub fn with_prefix(root: impl Into<PathBuf>, prefix: impl Into<String>) -> Result<Self, IntegrityError> {
      let prefix = prefix.into();
      format_tile_path(&prefix, 0, 0, TILE_WIDTH)?;
      Ok(Self { root: PosixRoot::open(root.into(), "tile")?, prefix: prefix.trim_end_matches('/').to_owned() })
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
    fn data_tile_rel_path(&self, index: u64, width: usize) -> Result<PathBuf, IntegrityError> {
      Ok(PathBuf::from(format_data_tile_path(&self.prefix, index, width)?))
    }
    pub fn data_tile_path(&self, index: u64, width: usize) -> Result<PathBuf, IntegrityError> {
      Ok(self.root().join(self.data_tile_rel_path(index, width)?))
    }
    fn write_lock_rel_path(&self) -> PathBuf {
      if self.prefix.is_empty() { PathBuf::from(".write.lock") } else { PathBuf::from(format!("{}/.write.lock", self.prefix)) }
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
    ) -> Result<Option<T>, IntegrityError> {
      let true = width < TILE_WIDTH else { return read_file(full_rel, TILE_WIDTH, width) };
      let mut retried_empty = false;
      for _ in 0..8 {
        if let Some(v) = read_file(full_rel, TILE_WIDTH, width)?.map_or_else(|| read_file(exact_rel, width, width), |v| Ok(Some(v)))? {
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
    fn check_hash_leaf_prefix(&self, parent_dir: &CapDir, full_rel: &Path, leaf: &OsStr, expected_w: usize, bytes: &[u8], is_full: bool) -> Result<bool, IntegrityError> {
      let expected = expected_w * TILE_HASH_LEN;
      let Some(existing) = self.root.read_leaf(parent_dir, full_rel, leaf, expected.min(FULL_TILE_BYTES), "merkle tile bytes")? else { return Ok(false) };
      (existing.len() == expected).then_some(()).ok_or(IntegrityError::InvalidLength { kind: "merkle tile bytes", expected, actual: existing.len() })?;
      let cmp = existing.len().min(bytes.len());
      (existing[..cmp] == bytes[..cmp]).then_some(true).ok_or_else(|| tile_prefix_mismatch_err(self.root().join(full_rel).display().to_string(), is_full, false))
    }
    fn check_data_leaf_prefix(&self, parent_dir: &CapDir, full_rel: &Path, leaf: &OsStr, expected_w: usize, data: &PreparedDataTile<'_>, is_full: bool) -> Result<bool, IntegrityError> {
      let Some(raw) = self.root.read_leaf(parent_dir, full_rel, leaf, MAX_DATA_TILE_BYTES, "data tile bytes")? else { return Ok(false) };
      if matches_canonical_data_prefix(&raw, expected_w, data.entries.len(), &data.bytes, data.entry_ends, data.last_entry_len) {
        return Ok(true);
      }
      let existing = decode_data_tile(&raw, expected_w)?;
      let cmp = existing.len().min(data.entries.len());
      (existing[..cmp] == data.entries[..cmp]).then_some(true).ok_or_else(|| tile_prefix_mismatch_err(self.root().join(full_rel).display().to_string(), is_full, true))
    }
    fn validate_write_with(
      &self, full_rel: &Path, pdir: &Path, target_rel: &Path, width: usize, mut check_leaf: impl FnMut(&CapDir, &Path, &OsStr, usize, bool) -> Result<bool, IntegrityError>,
    ) -> Result<(Option<PathBuf>, usize), IntegrityError> {
      let (parent, leaf) = self.root.split_parent_leaf(full_rel)?;
      let false = self.root.with_dir(parent, false, |d| check_leaf(d, full_rel, leaf, TILE_WIDTH, true))? == Some(true) else { return Ok((None, TILE_WIDTH)) };
      let mut widest = 0usize;
      self.for_each_partial_entry(pdir, |w, pdir_cap, leaf, rel| {
        (check_leaf(pdir_cap, &rel, leaf, w, false)? && w >= width).then(|| widest = widest.max(w));
        Ok(())
      })?;
      Ok(if widest >= width { (None, widest) } else { (Some(target_rel.to_path_buf()), width) })
    }
    fn prune_superseded_partials_in(&self, pdir: &Path, width: usize) {
      let _ = self.root.with_dir(pdir, false, |c| {
        let is_stale = |n: &OsStr| parse_partial_width(n).is_some_and(|w| w < width) || (width == TILE_WIDTH && n.to_str().is_some_and(|s| s.starts_with(".tmp.")));
        c.entries().into_iter().flatten().flatten().map(|e| e.file_name()).filter(|n| is_stale(n)).for_each(|n| _ = c.remove_file(Path::new(&n)));
        Ok(())
      });
      (width == TILE_WIDTH)
        .then(|| _ = self.root.split_parent_leaf(pdir).and_then(|(gp, leaf)| self.root.with_dir(gp, false, |c| c.remove_dir(Path::new(leaf)).map_err(|e| self.root.rel_err(gp, e)))));
    }
    fn commit_prepared_tiles(&self, prepared_data: Option<PreparedDataTile<'_>>, prepared: Vec<PreparedHashTile>) -> Result<(), IntegrityError> {
      let (_guard, _file_lock) = (self.root.lock_stripe(fx_hash_str(&self.prefix)), self.root.lock_exclusive(&self.write_lock_rel_path())?);
      let cap = prepared.len() + usize::from(prepared_data.is_some());
      let (mut to_publish, mut prunes) = (Vec::with_capacity(cap), Vec::with_capacity(cap));
      if let Some(data) = prepared_data {
        let (target, prune_w) =
          self.validate_write_with(&data.full_rel, &data.pdir, &data.target_rel, data.entries.len(), |d, rel, leaf, w, full| self.check_data_leaf_prefix(d, rel, leaf, w, &data, full))?;
        if let Some(t) = target {
          to_publish.push((self.root.stage_temp(&t, &data.bytes)?, t));
        }
        prunes.push((data.pdir, prune_w));
      }
      for tile in prepared {
        let (target, prune_w) =
          self.validate_write_with(&tile.full_rel, &tile.pdir, &tile.target_rel, tile.width, |d, rel, leaf, w, full| self.check_hash_leaf_prefix(d, rel, leaf, w, &tile.bytes, full))?;
        if let Some(t) = target {
          to_publish.push((self.root.stage_temp(&t, &tile.bytes)?, t));
        }
        prunes.push((tile.pdir, prune_w));
      }
      let (mut published, mut synced_dirs) = (Vec::with_capacity(to_publish.len()), HashSet::with_capacity(to_publish.len()));
      let res: Result<(), IntegrityError> = (|| {
        for (staged, target) in to_publish {
          let (parent_rel, target_leaf) = self.root.split_parent_leaf(&target)?;
          self.root.with_ensured_dir(parent_rel, |d| staged.publish_to(&self.root, d, &target, target_leaf))?;
          synced_dirs.insert(parent_rel.to_path_buf());
          published.push(target);
        }
        synced_dirs.iter().try_for_each(|dir| self.root.sync_dir(dir))
      })();
      res.inspect_err(|_| published.iter().rev().for_each(|t| _ = self.root.remove_file(t)))?;
      prunes.into_iter().for_each(|(pdir, w)| self.prune_superseded_partials_in(&pdir, w));
      Ok(())
    }
  }
  impl MerkleTileStore for PosixTileStore {
    fn read_tile(&self, level: u8, index: u64, width: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError> {
      validate_tile_coords(level, width)?;
      let full_rel = self.tile_rel_path(level, index, TILE_WIDTH)?;
      let exact_rel = self.tile_rel_path(level, index, width)?;
      let pdir = partial_rel_dir_for(full_rel.clone());
      self.read_tile_with(&full_rel, &exact_rel, &pdir, width, |rel, exp, trunc| self.read_tile_file(rel, exp, trunc))
    }
    fn read_data_tile(&self, index: u64, width: usize) -> Result<Option<Vec<LedgerEntry>>, IntegrityError> {
      validate_tile_width(width)?;
      let full_rel = self.data_tile_rel_path(index, TILE_WIDTH)?;
      let exact_rel = self.data_tile_rel_path(index, width)?;
      let pdir = partial_rel_dir_for(full_rel.clone());
      self.read_tile_with(&full_rel, &exact_rel, &pdir, width, |rel, exp, trunc| self.read_data_tile_file(rel, exp, trunc))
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
      let prepared_data = if let Some((index, entries)) = data_tile {
        let bytes = Cow::Owned(encode_data_tile(entries)?);
        let (full_rel, target_rel) = (self.data_tile_rel_path(index, TILE_WIDTH)?, self.data_tile_rel_path(index, entries.len())?);
        Some(PreparedDataTile { entries, pdir: partial_rel_dir_for(full_rel.clone()), full_rel, target_rel, bytes, entry_ends: None, last_entry_len: None })
      } else {
        None
      };
      let mut prepared = Vec::with_capacity(coalesced.len());
      for tile in coalesced {
        let (full_rel, target_rel) = (self.tile_rel_path(tile.level, tile.index, TILE_WIDTH)?, self.tile_rel_path(tile.level, tile.index, tile.hashes.len())?);
        prepared.push(PreparedHashTile { width: tile.hashes.len(), pdir: partial_rel_dir_for(full_rel.clone()), full_rel, target_rel, bytes: encode_hash_tile_bytes(tile.hashes) });
      }
      self.commit_prepared_tiles(prepared_data, prepared)
    }
    fn append_tiles_with_data(&self, batch: &[TileAppend<'_>], data_tile: Option<DataTileAppend<'_>>) -> Result<(), IntegrityError> {
      validate_append_inputs(batch, data_tile)?;
      let false = (batch.is_empty() && data_tile.is_none()) else { return Ok(()) };
      let prepared_data = if let Some(d) = data_tile {
        let (bytes, entry_ends) = if let Some(pre_encoded) = d.encoded_tile {
          check_bounded_str(d.entry.kind.len(), DEFAULT_LEDGER_MAX_KIND_BYTES, "ledger entry kind bytes", None)?;
          check_limit(pre_encoded.len(), MAX_DATA_TILE_BYTES, "data tile bytes")?;
          (Cow::Borrowed(pre_encoded), d.entry_ends)
        } else {
          (Cow::Owned(encode_data_tile(d.entries)?), None)
        };
        let (full_rel, target_rel) = (self.data_tile_rel_path(d.index, TILE_WIDTH)?, self.data_tile_rel_path(d.index, d.entries.len())?);
        Some(PreparedDataTile { entries: d.entries, pdir: partial_rel_dir_for(full_rel.clone()), full_rel, target_rel, bytes, entry_ends, last_entry_len: d.encoded_entry.map(<[u8]>::len) })
      } else {
        None
      };
      let writes: Vec<_> = batch.iter().map(|t| TileWrite { level: t.level, index: t.index, hashes: t.hashes }).collect();
      let mut coalesced = coalesce_tile_batch(&writes)?;
      coalesced.sort_by(|a, b| b.level.cmp(&a.level).then_with(|| (a.hashes.len() == TILE_WIDTH).cmp(&(b.hashes.len() == TILE_WIDTH))));
      let mut prepared = Vec::with_capacity(coalesced.len());
      for tile in coalesced {
        let (full_rel, target_rel) = (self.tile_rel_path(tile.level, tile.index, TILE_WIDTH)?, self.tile_rel_path(tile.level, tile.index, tile.hashes.len())?);
        prepared.push(PreparedHashTile { width: tile.hashes.len(), pdir: partial_rel_dir_for(full_rel.clone()), full_rel, target_rel, bytes: encode_hash_tile_bytes(tile.hashes) });
      }
      self.commit_prepared_tiles(prepared_data, prepared)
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
