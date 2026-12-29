//! C2SP `tlog-tiles` height-8 Merkle tile storage (`MemoryTileStore` and `PosixTileStore`).

use crate::codec::{DEFAULT_MAX_POSTCARD_DEPTH, StackOrVecBuf, StackOrVecFlavor, decode_postcard_with_limits, encode_postcard_bounded, postcard_varint_len};
use crate::error::{IntegrityError, check_bounded_str, check_digest, check_limit, de_bounded_seq, map_decode_err, map_encode_bounded_err, ser_err};
use crate::fxhash::FxHashMap;
use crate::hash::{BLAKE3_HASH_LEN, Blake3Hash, Blake3Hasher};
use crate::inline_map::InlineMap;
use crate::ledger::{DEFAULT_LEDGER_MAX_KIND_BYTES, LedgerEntry};
use crate::merkle::{MerkleConsistencyProof, MerkleInclusionProof, largest_power_of_two_less_than, merkle_empty_root, merkle_leaf_hash, merkle_node_hash};
use serde::Deserialize;
use std::fmt::Write as _;
use std::sync::{Arc, PoisonError, RwLock};

pub const TILE_HEIGHT: u8 = 8;
pub const TILE_WIDTH: usize = 1 << TILE_HEIGHT;
pub const TILE_HASH_LEN: usize = BLAKE3_HASH_LEN;
pub const FULL_TILE_BYTES: usize = TILE_WIDTH * TILE_HASH_LEN;
pub const MAX_TILE_LEVEL: u8 = 7;
pub const MAX_DATA_TILE_BYTES: usize = 512 * 1024;
const TILE_LEVEL_COUNT: usize = (MAX_TILE_LEVEL as usize) + 1;
const HASH_PREFIX_KEY: [u8; BLAKE3_HASH_LEN] = *b"cordis:tile:hash-prefix:v1\0\0\0\0\0\0";
const DATA_PREFIX_KEY: [u8; BLAKE3_HASH_LEN] = *b"cordis:tile:data-prefix:v1\0\0\0\0\0\0";

#[inline]
fn advance_hash_prefix_digest(prev: Blake3Hash, hash: &Blake3Hash) -> Blake3Hash {
  let mut buf = [0u8; BLAKE3_HASH_LEN * 2];
  buf[..BLAKE3_HASH_LEN].copy_from_slice(prev.as_bytes());
  buf[BLAKE3_HASH_LEN..].copy_from_slice(hash.as_bytes());
  Blake3Hash::from_bytes(*blake3::keyed_hash(&HASH_PREFIX_KEY, &buf).as_bytes())
}

#[inline]
fn advance_data_prefix_digest(prev: Blake3Hash, entry: &LedgerEntry) -> Blake3Hash {
  let mut h = Blake3Hasher::new_keyed(&DATA_PREFIX_KEY);
  h.update(prev.as_bytes())
    .update(&entry.seq.to_le_bytes())
    .update(entry.prev_hash.as_bytes())
    .update(entry.payload_hash.as_bytes())
    .update(entry.entry_hash.as_bytes())
    .update_len_prefixed(entry.kind.as_bytes());
  h.finalize()
}

fn fold_hash_prefix_digest(mut acc: Blake3Hash, hashes: &[Blake3Hash]) -> Blake3Hash {
  for h in hashes {
    acc = advance_hash_prefix_digest(acc, h);
  }
  acc
}

fn fold_data_prefix_digest(mut acc: Blake3Hash, entries: &[LedgerEntry]) -> Blake3Hash {
  for e in entries {
    acc = advance_data_prefix_digest(acc, e);
  }
  acc
}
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
fn write_data_tile_header(buf: &mut [u8], width: usize) -> usize {
  if width < 128 {
    buf[1] = width as u8;
    1
  } else {
    buf[0] = ((width as u8) & 0x7F) | 0x80;
    buf[1] = (width >> 7) as u8;
    0
  }
}
fn encode_data_tile_entry_into(entry: &LedgerEntry, buf: &mut Vec<u8>, next_width: usize) -> Result<usize, IntegrityError> {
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
fn merkle_complete_root(hashes: &[Blake3Hash]) -> Blake3Hash {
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
  prefix_digest: Option<Blake3Hash>,
}
impl<'a> TileAppend<'a> {
  pub const fn new(level: u8, index: u64, prior_width: usize, hash: Blake3Hash, hashes: &'a [Blake3Hash]) -> Self {
    Self { level, index, prior_width, hash, hashes, prefix_digest: None }
  }
  const fn with_prefix_digest(mut self, prefix_digest: Blake3Hash) -> Self {
    self.prefix_digest = Some(prefix_digest);
    self
  }
}
#[derive(Debug, Clone, Copy)]
pub struct DataTileAppend<'a> {
  pub index: u64,
  pub prior_width: usize,
  pub entry: &'a LedgerEntry,
  pub entries: &'a [LedgerEntry],
  pub encoded_entry: Option<&'a [u8]>,
  prefix_digest: Option<Blake3Hash>,
  encoded_tile: Option<&'a [u8]>,
}
impl<'a> DataTileAppend<'a> {
  pub const fn new(index: u64, prior_width: usize, entry: &'a LedgerEntry, entries: &'a [LedgerEntry], encoded_entry: Option<&'a [u8]>) -> Self {
    Self { index, prior_width, entry, entries, encoded_entry, prefix_digest: None, encoded_tile: None }
  }
  const fn with_prefix_digest(mut self, prefix_digest: Blake3Hash) -> Self {
    self.prefix_digest = Some(prefix_digest);
    self
  }
  const fn with_encoded_tile(mut self, encoded_tile: &'a [u8]) -> Self {
    self.encoded_tile = Some(encoded_tile);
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
  fn write_tiles_with_data_batch(&self, batch: &[TileWrite<'_>], data_tiles: &[(u64, &[LedgerEntry])]) -> Result<(), IntegrityError> {
    for &(index, entries) in data_tiles {
      self.write_data_tile(index, entries)?;
    }
    self.write_tiles(batch)
  }
  fn append_tiles_with_data(&self, batch: &[TileAppend<'_>], data_tile: Option<DataTileAppend<'_>>) -> Result<(), IntegrityError> {
    let writes: Vec<_> = batch.iter().map(|t| TileWrite { level: t.level, index: t.index, hashes: t.hashes }).collect();
    self.write_tiles_with_data(&writes, data_tile.map(|d| (d.index, d.entries)))
  }
}
fn check_append_item<T: PartialEq>(prior: usize, items: &[T], trailing: &T, kind: &'static str, msg: &'static str) -> Result<(), IntegrityError> {
  (prior.checked_add(1) == Some(items.len())).then_some(()).ok_or(IntegrityError::InvalidLength { kind, expected: prior.saturating_add(1), actual: items.len() })?;
  (items[prior] == *trailing).then_some(()).ok_or_else(|| IntegrityError::Serialization(msg.into()))
}
fn validate_append_inputs(batch: &[TileAppend<'_>], data_tile: Option<DataTileAppend<'_>>) -> Result<(), IntegrityError> {
  for t in batch {
    validate_tile_coords(t.level, t.hashes.len())?;
    check_append_item(t.prior_width, t.hashes, &t.hash, "merkle tile width", "incremental tile append hash does not match trailing hash")?;
  }
  if let Some(d) = data_tile {
    validate_tile_width(d.entries.len())?;
    check_append_item(d.prior_width, d.entries, d.entry, "data tile entries", "incremental data tile append entry does not match trailing entry")?;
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
fn check_prefix_compatible<T: PartialEq>(existing: &[T], incoming: &[T], path: Result<String, IntegrityError>, is_data: bool) -> Result<(), IntegrityError> {
  let cmp = existing.len().min(incoming.len());
  (existing[..cmp] == incoming[..cmp]).then_some(()).ok_or_else(|| tile_prefix_mismatch_err(path.unwrap_or_default(), existing.len() == TILE_WIDTH, is_data))
}
fn check_tile_prefix_compatible(level: u8, index: u64, existing: &[Blake3Hash], incoming: &[Blake3Hash]) -> Result<(), IntegrityError> {
  check_prefix_compatible(existing, incoming, format_tile_path("", level, index, incoming.len()), false)
}
fn check_data_prefix_compatible(index: u64, existing: &[LedgerEntry], incoming: &[LedgerEntry]) -> Result<(), IntegrityError> {
  check_prefix_compatible(existing, incoming, format_data_tile_path("", index, incoming.len()), true)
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
type CoalescedDataTile<'a> = (u64, &'a [LedgerEntry], usize);
fn coalesce_data_batch<'a>(data_tiles: &[(u64, &'a [LedgerEntry])]) -> Result<Vec<CoalescedDataTile<'a>>, IntegrityError> {
  let (mut out, mut seen) = (Vec::<CoalescedDataTile<'a>>::with_capacity(data_tiles.len()), InlineMap::<u64, usize, 16>::new());
  for &(index, entries) in data_tiles {
    let encoded_len = check_data_tile_limits(entries)?;
    let body_bytes = encoded_len - postcard_varint_len(entries.len());
    if let Some(&pos) = seen.get(&index) {
      check_data_prefix_compatible(index, out[pos].1, entries)?;
      if entries.len() > out[pos].1.len() {
        out[pos] = (index, entries, body_bytes);
      }
    } else {
      seen.insert(index, out.len());
      out.push((index, entries, body_bytes));
    }
  }
  Ok(out)
}
#[derive(Debug, Clone)]
struct MemoryTile {
  hashes: Vec<Blake3Hash>,
  internal: Vec<Blake3Hash>,
  prefix_digest: Blake3Hash,
}
impl MemoryTile {
  fn with_capacity(cap: usize) -> Self {
    Self { hashes: Vec::with_capacity(cap), internal: Vec::new(), prefix_digest: Blake3Hash::ZERO }
  }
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
  prefix_digest: Blake3Hash,
}
#[derive(Debug, Clone, Default)]
struct MemoryLevels {
  levels: [FxHashMap<u64, MemoryTile>; TILE_LEVEL_COUNT],
  seq_counts: [u64; TILE_LEVEL_COUNT],
  data_tiles: FxHashMap<u64, MemoryDataTile>,
}
impl MemoryLevels {
  fn push_leaf_entry(&mut self, entry: LedgerEntry, cur: Blake3Hash) {
    let tile = self.data_tiles.entry(entry.seq >> 8).or_insert_with(|| MemoryDataTile { entries: Vec::with_capacity(TILE_WIDTH), body_bytes: 0, prefix_digest: Blake3Hash::ZERO });
    tile.entries.push(entry);
    self.push_leaf_hash(cur);
  }
  fn push_leaf_hash(&mut self, mut cur: Blake3Hash) {
    for level in 0..TILE_LEVEL_COUNT {
      let pos = self.seq_counts[level];
      let tile = self.levels[level].entry(pos >> 8).or_insert_with(|| MemoryTile::with_capacity(TILE_WIDTH));
      tile.hashes.push(cur);
      self.seq_counts[level] = pos + 1;
      let true = tile.hashes.len() == TILE_WIDTH else { break };
      cur = tile.populate_internal_tree();
    }
  }
  fn read_slice(&self, level: u8, index: u64, width: usize) -> Option<&[Blake3Hash]> {
    self.levels.get(usize::from(level))?.get(&index)?.hashes.get(..width)
  }
  fn read_data_slice(&self, index: u64, width: usize) -> Option<&[LedgerEntry]> {
    self.data_tiles.get(&index)?.entries.get(..width)
  }
  fn complete_subtree_hash(&self, level: u8, tile_idx: u64, off: usize, rem_h: u32, width: usize) -> Option<Blake3Hash> {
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
    self.write_tiles_with_data_batch(batch, data_tile.as_slice())
  }
  fn write_tiles_with_data_batch(&mut self, batch: &[TileWrite<'_>], data_tiles: &[(u64, &[LedgerEntry])]) -> Result<(), IntegrityError> {
    let coalesced_data = coalesce_data_batch(data_tiles)?;
    coalesced_data.iter().try_for_each(|&(index, entries, _)| self.data_tiles.get(&index).map_or(Ok(()), |ex| check_data_prefix_compatible(index, &ex.entries, entries)))?;
    let coalesced = coalesce_tile_batch(batch)?;
    coalesced.iter().try_for_each(|t| self.levels[usize::from(t.level)].get(&t.index).map_or(Ok(()), |ex| check_tile_prefix_compatible(t.level, t.index, &ex.hashes, t.hashes)))?;
    for (index, entries, body_bytes) in coalesced_data {
      let ex = self.data_tiles.entry(index).or_default();
      if entries.len() > ex.entries.len() {
        let added = &entries[ex.entries.len()..];
        ex.prefix_digest = fold_data_prefix_digest(ex.prefix_digest, added);
        ex.entries.extend_from_slice(added);
        ex.body_bytes = body_bytes;
      }
    }
    for t in coalesced {
      let ex = self.levels[usize::from(t.level)].entry(t.index).or_insert_with(|| MemoryTile::with_capacity(0));
      if t.hashes.len() > ex.hashes.len() {
        let added = &t.hashes[ex.hashes.len()..];
        ex.prefix_digest = fold_hash_prefix_digest(ex.prefix_digest, added);
        ex.hashes.extend_from_slice(added);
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
      if let Some(ex) = existing
        && t.prefix_digest != Some(ex.prefix_digest)
      {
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
        let entry_len = match d.encoded_tile.and(d.encoded_entry) {
          Some(bytes) => bytes.len(),
          None => postcard::serialize_with_flavor(d.entry, postcard::ser_flavors::Size::default()).map_err(ser_err)?,
        };
        let body_bytes = existing.map_or(0, |ex| ex.body_bytes).saturating_add(entry_len);
        check_limit(postcard_varint_len(d.entries.len()).saturating_add(body_bytes), MAX_DATA_TILE_BYTES, "data tile bytes")?;
        if let Some(ex) = existing
          && d.prefix_digest != Some(ex.prefix_digest)
        {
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
      let ex = self.data_tiles.entry(index).or_insert_with(|| MemoryDataTile { entries: Vec::with_capacity(TILE_WIDTH), body_bytes: 0, prefix_digest: Blake3Hash::ZERO });
      ex.prefix_digest = advance_data_prefix_digest(ex.prefix_digest, entry);
      ex.entries.push(entry.clone());
      ex.body_bytes = body_bytes;
    }
    for t in batch {
      let ex = self.levels[usize::from(t.level)].entry(t.index).or_insert_with(|| MemoryTile::with_capacity(TILE_WIDTH));
      ex.prefix_digest = advance_hash_prefix_digest(ex.prefix_digest, &t.hash);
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
  fn write_tiles_with_data_batch(&self, batch: &[TileWrite<'_>], data_tiles: &[(u64, &[LedgerEntry])]) -> Result<(), IntegrityError> {
    self.inner.write().unwrap_or_else(PoisonError::into_inner).write_tiles_with_data_batch(batch, data_tiles)
  }
  fn append_tiles_with_data(&self, batch: &[TileAppend<'_>], data_tile: Option<DataTileAppend<'_>>) -> Result<(), IntegrityError> {
    self.inner.write().unwrap_or_else(PoisonError::into_inner).append_tiles_with_data(batch, data_tile)
  }
}
#[cfg(not(target_arch = "wasm32"))]
#[path = "tile_wal.rs"]
mod posix;
#[cfg(not(target_arch = "wasm32"))]
pub use posix::PosixTileStore;

pub(crate) type ProofTileCache = [Option<(u64, Vec<Blake3Hash>)>; TILE_LEVEL_COUNT];
fn tile_coords(tree_size: u64, lo: u64, height: u32) -> Option<(u8, u64, usize, usize, usize)> {
  let (level, count, shift) = ((height / 8) as u8, 1usize << (height % 8), 8 * (height / 8));
  let (global_idx, level_total) = (lo >> shift, tree_size >> shift);
  let (tile_idx, off, tile_start) = (global_idx >> 8, (global_idx & 0xFF) as usize, global_idx & !0xFF);
  let width = (level <= MAX_TILE_LEVEL && tile_start < level_total).then(|| (level_total - tile_start).min(TILE_WIDTH as u64) as usize)?;
  (off + count <= width).then_some((level, tile_idx, off, count, width))
}
fn tile_complete_subtree_hash<S: MerkleTileStore + ?Sized>(store: &S, tree_size: u64, lo: u64, height: u32, cache: &mut ProofTileCache) -> Result<Option<Blake3Hash>, IntegrityError> {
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
fn tile_subtree_hash_with<F: FnMut(u64, u32) -> Result<Option<Blake3Hash>, IntegrityError>>(mut pos: u64, hi: u64, mut complete: F) -> Result<Option<Blake3Hash>, IntegrityError> {
  let (mut peaks, mut count) = ([Blake3Hash::ZERO; 64], 0usize);
  while pos < hi {
    let h = 63 - (hi - pos).leading_zeros();
    let span = 1u64 << h;
    let Some(peak) = ((pos & (span - 1)) == 0).then(|| complete(pos, h)).transpose()?.flatten() else { return Ok(None) };
    (peaks[count], count, pos) = (peak, count + 1, pos + span);
  }
  Ok((count > 0).then(|| peaks[..count - 1].iter().rev().fold(peaks[count - 1], |acc, p| merkle_node_hash(p, &acc))))
}
#[derive(Clone)]
struct ActiveHashTile {
  index: u64,
  hashes: Vec<Blake3Hash>,
  prefix_digest: Blake3Hash,
}
impl ActiveHashTile {
  fn new(index: u64) -> Self {
    Self { index, hashes: Vec::with_capacity(TILE_WIDTH), prefix_digest: Blake3Hash::ZERO }
  }
  fn from_existing(index: u64, mut hashes: Vec<Blake3Hash>) -> Self {
    let prefix_digest = fold_hash_prefix_digest(Blake3Hash::ZERO, &hashes);
    hashes.reserve(TILE_WIDTH.saturating_sub(hashes.len()));
    Self { index, hashes, prefix_digest }
  }
  fn push(&mut self, hash: Blake3Hash) -> Blake3Hash {
    let prior_digest = self.prefix_digest;
    self.hashes.push(hash);
    self.prefix_digest = advance_hash_prefix_digest(prior_digest, &hash);
    prior_digest
  }
}
#[derive(Clone)]
struct ActiveDataTile {
  index: u64,
  entries: Vec<LedgerEntry>,
  payload: Vec<u8>,
  hdr_off: usize,
  prefix_digest: Blake3Hash,
}
impl ActiveDataTile {
  fn new(index: u64) -> Self {
    let mut payload = Vec::with_capacity(256);
    payload.extend_from_slice(&[0, 0]);
    Self { index, entries: Vec::with_capacity(TILE_WIDTH), payload, hdr_off: 1, prefix_digest: Blake3Hash::ZERO }
  }
  fn from_existing(index: u64, entries: Vec<LedgerEntry>) -> Result<Self, IntegrityError> {
    let mut active = Self::new(index);
    for (i, entry) in entries.iter().enumerate() {
      encode_data_tile_entry_into(entry, &mut active.payload, i + 1)?;
      active.prefix_digest = advance_data_prefix_digest(active.prefix_digest, entry);
    }
    active.hdr_off = write_data_tile_header(&mut active.payload, entries.len());
    active.entries = entries;
    active.entries.reserve(TILE_WIDTH.saturating_sub(active.entries.len()));
    Ok(active)
  }
  fn push_entry(&mut self, entry: &LedgerEntry) -> Result<(usize, Blake3Hash), IntegrityError> {
    let (prev_end, prior_digest) = (self.payload.len() - 2, self.prefix_digest);
    let next_width = self.entries.len() + 1;
    encode_data_tile_entry_into(entry, &mut self.payload, next_width)?;
    self.entries.push(entry.clone());
    self.hdr_off = write_data_tile_header(&mut self.payload, next_width);
    self.prefix_digest = advance_data_prefix_digest(prior_digest, entry);
    Ok((prev_end, prior_digest))
  }
  fn encoded_tile(&self) -> &[u8] {
    &self.payload[self.hdr_off..]
  }
  fn encoded_entry(&self, prev_end: usize) -> &[u8] {
    &self.payload[2 + prev_end..]
  }
}
#[derive(Clone, Default)]
enum LedgerTileStoreInner {
  #[default]
  None,
  Memory(Box<MemoryLevels>),
  External {
    store: Arc<dyn MerkleTileStore>,
    active: Vec<Option<ActiveHashTile>>,
    active_data: Option<ActiveDataTile>,
  },
}
#[derive(Clone, Default)]
pub(crate) struct LedgerTileStore(LedgerTileStoreInner);
impl LedgerTileStore {
  pub(crate) fn memory() -> Self {
    Self(LedgerTileStoreInner::Memory(Box::default()))
  }
  pub(crate) fn external(store: Arc<dyn MerkleTileStore>) -> Self {
    Self(LedgerTileStoreInner::External { store, active: Vec::new(), active_data: None })
  }
  pub(crate) fn append_leaf(&mut self, entry: &LedgerEntry, mut cur: Blake3Hash) -> Result<(), IntegrityError> {
    match &mut self.0 {
      LedgerTileStoreInner::None => Ok(()),
      LedgerTileStoreInner::Memory(levels) => (levels.push_leaf_entry(entry.clone(), cur), Ok(())).1,
      LedgerTileStoreInner::External { store, active, active_data } => {
        let (seq, off) = (entry.seq, (entry.seq & 0xFF) as usize);
        let tile_idx = seq >> 8;
        if off + 1 < TILE_WIDTH
          && let Some(data) = active_data.as_mut().filter(|d| d.index == tile_idx && d.entries.len() == off)
          && let Some(Some(hash_tile)) = active.first_mut()
          && hash_tile.index == tile_idx
          && hash_tile.hashes.len() == off
        {
          let res = (|| -> Result<(), IntegrityError> {
            let (prev_end, data_prior_digest) = data.push_entry(entry)?;
            let hash_prior_digest = hash_tile.push(cur);
            let tile_append = TileAppend::new(0, tile_idx, off, cur, &hash_tile.hashes).with_prefix_digest(hash_prior_digest);
            let data_append = DataTileAppend::new(tile_idx, off, entry, &data.entries, Some(data.encoded_entry(prev_end))).with_encoded_tile(data.encoded_tile()).with_prefix_digest(data_prior_digest);
            store.append_tiles_with_data(&[tile_append], Some(data_append))
          })();
          if res.is_err() {
            *active_data = None;
            if let Some(slot) = active.first_mut() {
              *slot = None;
            }
          }
          return res;
        }
        let (mut prepared, mut prepared_len, mut prepared_data) = ([const { None::<(u8, usize, Blake3Hash, Blake3Hash, ActiveHashTile)> }; 8], 0usize, None::<(ActiveDataTile, usize, Blake3Hash)>);
        let res = (|| -> Result<(), IntegrityError> {
          let (data_idx, data_off) = (seq >> 8, (seq & 0xFF) as usize);
          let maybe_data = match active_data.take_if(|d| d.index == data_idx && d.entries.len() == data_off) {
            Some(d) => Some(d),
            None if data_off == 0 => Some(ActiveDataTile::new(data_idx)),
            None => store.read_data_tile(data_idx, data_off)?.map(|entries| ActiveDataTile::from_existing(data_idx, entries)).transpose()?,
          };
          if let Some(mut data) = maybe_data {
            let (prev_end, prior_digest) = data.push_entry(entry)?;
            prepared_data = Some((data, prev_end, prior_digest));
          }
          for level in 0..=MAX_TILE_LEVEL {
            let (global_idx, lvl) = (seq >> (8 * u32::from(level)), usize::from(level));
            let (tile_idx, off) = (global_idx >> 8, (global_idx & 0xFF) as usize);
            let mut tile = match active.get_mut(lvl).and_then(|s| s.take_if(|t| t.index == tile_idx && t.hashes.len() == off)) {
              Some(t) => t,
              None if off == 0 => ActiveHashTile::new(tile_idx),
              None => ActiveHashTile::from_existing(
                tile_idx,
                store
                  .read_tile(level, tile_idx, off)?
                  .ok_or_else(|| IntegrityError::Io { path: format_tile_path("", level, tile_idx, off).unwrap_or_default(), message: "missing partial tile in attached tile store".into() })?,
              ),
            };
            let appended_hash = cur;
            let prior_digest = tile.push(appended_hash);
            let done = tile.hashes.len() == TILE_WIDTH;
            done.then(|| cur = merkle_complete_root(&tile.hashes));
            prepared[prepared_len] = Some((level, off, appended_hash, prior_digest, tile));
            prepared_len += 1;
            let true = done else { break };
          }
          let mut appends = [TileAppend::new(0, 0, 0, Blake3Hash::ZERO, &[]); 8];
          for (dst, slot) in appends[..prepared_len].iter_mut().zip(prepared[..prepared_len].iter().rev()) {
            if let Some((l, prior_width, hash, prior_digest, t)) = slot.as_ref() {
              *dst = TileAppend::new(*l, t.index, *prior_width, *hash, &t.hashes).with_prefix_digest(*prior_digest);
            }
          }
          let data_append = prepared_data.as_ref().map(|(d, prev_end, prior_digest)| {
            DataTileAppend::new(d.index, d.entries.len() - 1, entry, &d.entries, Some(d.encoded_entry(*prev_end))).with_encoded_tile(d.encoded_tile()).with_prefix_digest(*prior_digest)
          });
          store.append_tiles_with_data(&appends[..prepared_len], data_append)
        })();
        if res.is_ok() {
          *active_data = prepared_data.map(|(d, _, _)| d).filter(|d| d.entries.len() != TILE_WIDTH);
        } else {
          *active_data = None;
        }
        for (lvl_u8, _, _, _, t) in prepared.into_iter().take(prepared_len).flatten() {
          let lvl = usize::from(lvl_u8);
          if res.is_ok() {
            (active.len() <= lvl).then(|| active.resize_with(lvl + 1, || None));
            active[lvl] = (t.hashes.len() != TILE_WIDTH).then_some(t);
          } else if let Some(s) = active.get_mut(lvl) {
            *s = None;
          }
        }
        res
      }
    }
  }
  pub(crate) fn append_leaves(&mut self, batch: &[(LedgerEntry, Blake3Hash)]) -> Result<(), IntegrityError> {
    let [(entry, leaf_hash)] = batch else {
      if batch.is_empty() {
        return Ok(());
      }
      return match &mut self.0 {
        LedgerTileStoreInner::None => Ok(()),
        LedgerTileStoreInner::Memory(levels) => {
          batch.iter().for_each(|(e, h)| levels.push_leaf_entry(e.clone(), *h));
          Ok(())
        }
        LedgerTileStoreInner::External { store, active, active_data } => {
          let (mut cur_data, mut full_data): (Option<ActiveDataTile>, Vec<ActiveDataTile>) = (None, Vec::new());
          let (mut cur_hashes, mut full_hashes, mut touched_levels): ([Option<ActiveHashTile>; TILE_LEVEL_COUNT], Vec<(u8, ActiveHashTile)>, u8) = ([const { None }; TILE_LEVEL_COUNT], Vec::new(), 0);
          let res = (|| -> Result<(), IntegrityError> {
            for (entry, leaf_hash) in batch {
              let (seq, mut cur) = (entry.seq, *leaf_hash);
              let (data_idx, data_off) = (seq >> 8, (seq & 0xFF) as usize);
              let maybe_data = match cur_data.take_if(|d| d.index == data_idx && d.entries.len() == data_off).or_else(|| active_data.take_if(|d| d.index == data_idx && d.entries.len() == data_off)) {
                Some(d) => Some(d),
                None if data_off == 0 => Some(ActiveDataTile::new(data_idx)),
                None => store.read_data_tile(data_idx, data_off)?.map(|entries| ActiveDataTile::from_existing(data_idx, entries)).transpose()?,
              };
              if let Some(mut data) = maybe_data {
                data.push_entry(entry)?;
                if data.entries.len() == TILE_WIDTH {
                  full_data.push(data);
                } else {
                  cur_data = Some(data);
                }
              }
              for level in 0..=MAX_TILE_LEVEL {
                let (global_idx, lvl) = (seq >> (8 * u32::from(level)), usize::from(level));
                let (tile_idx, off) = (global_idx >> 8, (global_idx & 0xFF) as usize);
                let mut tile = match cur_hashes[lvl]
                  .take_if(|t| t.index == tile_idx && t.hashes.len() == off)
                  .or_else(|| active.get_mut(lvl).and_then(|s| s.take_if(|t| t.index == tile_idx && t.hashes.len() == off)))
                {
                  Some(t) => t,
                  None if off == 0 => ActiveHashTile::new(tile_idx),
                  None => ActiveHashTile::from_existing(
                    tile_idx,
                    store
                      .read_tile(level, tile_idx, off)?
                      .ok_or_else(|| IntegrityError::Io { path: format_tile_path("", level, tile_idx, off).unwrap_or_default(), message: "missing partial tile in attached tile store".into() })?,
                  ),
                };
                touched_levels |= 1u8 << level;
                tile.push(cur);
                let done = tile.hashes.len() == TILE_WIDTH;
                if done {
                  cur = merkle_complete_root(&tile.hashes);
                  full_hashes.push((level, tile));
                } else {
                  cur_hashes[lvl] = Some(tile);
                  break;
                }
              }
            }
            let mut data_writes: Vec<(u64, &[LedgerEntry])> = Vec::with_capacity(full_data.len() + usize::from(cur_data.is_some()));
            full_data.iter().for_each(|d| data_writes.push((d.index, &d.entries)));
            if let Some(d) = cur_data.as_ref() {
              data_writes.push((d.index, &d.entries));
            }
            let mut hash_writes: Vec<TileWrite<'_>> = Vec::with_capacity(full_hashes.len() + usize::from(touched_levels.count_ones() as u8));
            for level in (0..=MAX_TILE_LEVEL).rev() {
              if let Some(t) = cur_hashes[usize::from(level)].as_ref() {
                hash_writes.push(TileWrite { level, index: t.index, hashes: &t.hashes });
              }
              for (l, t) in &full_hashes {
                if *l == level {
                  hash_writes.push(TileWrite { level, index: t.index, hashes: &t.hashes });
                }
              }
            }
            store.write_tiles_with_data_batch(&hash_writes, &data_writes)
          })();
          if res.is_ok() {
            *active_data = cur_data;
            for (lvl, slot) in cur_hashes.into_iter().enumerate() {
              if (touched_levels & (1u8 << lvl)) != 0 {
                (active.len() <= lvl).then(|| active.resize_with(lvl + 1, || None));
                active[lvl] = slot;
              }
            }
          } else {
            *active_data = None;
            for lvl in 0..TILE_LEVEL_COUNT {
              if (touched_levels & (1u8 << lvl)) != 0
                && let Some(s) = active.get_mut(lvl)
              {
                *s = None;
              }
            }
          }
          res
        }
      };
    };
    self.append_leaf(entry, *leaf_hash)
  }
  pub(crate) fn read_verified_entry(&self, tree_size: u64, seq: u64) -> Result<Option<LedgerEntry>, IntegrityError> {
    let Some((_, tile_idx, off, _, width)) = tile_coords(tree_size, seq, 0) else { return Ok(None) };
    let (entry, expected_leaf) = match &self.0 {
      LedgerTileStoreInner::None => return Ok(None),
      LedgerTileStoreInner::Memory(levels) => {
        let Some(entry) = levels.read_data_slice(tile_idx, width).and_then(|s| s.get(off)).cloned() else { return Ok(None) };
        let Some(leaf) = levels.read_slice(0, tile_idx, width).and_then(|s| s.get(off)).copied() else { return Ok(None) };
        (entry, leaf)
      }
      LedgerTileStoreInner::External { store, active, active_data } => {
        let entry = if let Some(e) = active_data.as_ref().filter(|d| d.index == tile_idx && d.entries.len() > off).map(|d| d.entries[off].clone()) {
          e
        } else if let Some(e) = store.read_data_tile(tile_idx, width)?.and_then(|mut v| (off < v.len()).then(|| v.swap_remove(off))) {
          e
        } else {
          return Ok(None);
        };
        let leaf = if let Some(h) = active.first().and_then(Option::as_ref).filter(|t| t.index == tile_idx && t.hashes.len() > off).map(|t| t.hashes[off]) {
          h
        } else if let Some(h) = store.read_tile(0, tile_idx, width)?.and_then(|v| v.get(off).copied()) {
          h
        } else {
          return Ok(None);
        };
        (entry, leaf)
      }
    };
    (entry.seq == seq).then_some(()).ok_or(IntegrityError::SequenceMismatch { index: off, expected: seq, actual: entry.seq })?;
    let computed = LedgerEntry::compute_entry_hash(entry.seq, &entry.prev_hash, &entry.payload_hash, &entry.kind);
    (entry.entry_hash == computed).then_some(()).ok_or(IntegrityError::EntryHashMismatch { index: off, expected: computed, actual: entry.entry_hash })?;
    check_digest("data tile leaf hash", expected_leaf, merkle_leaf_hash(&entry.entry_hash))?;
    Ok(Some(entry))
  }
  pub(crate) fn has_leaf(&self, tree_size: u64, seq: u64) -> Result<bool, IntegrityError> {
    let Some((_, tile_idx, off, _, width)) = tile_coords(tree_size, seq, 0) else { return Ok(false) };
    match &self.0 {
      LedgerTileStoreInner::None => Ok(false),
      LedgerTileStoreInner::Memory(levels) => Ok(levels.read_slice(0, tile_idx, width).is_some()),
      LedgerTileStoreInner::External { store, active, .. } => {
        Ok(active.first().and_then(Option::as_ref).is_some_and(|t| t.index == tile_idx && t.hashes.len() > off) || store.read_tile(0, tile_idx, width)?.is_some())
      }
    }
  }
  fn complete_subtree_hash(&self, tree_size: u64, lo: u64, height: u32, cache: &mut ProofTileCache) -> Result<Option<Blake3Hash>, IntegrityError> {
    let Some((level, tile_idx, off, count, width)) = tile_coords(tree_size, lo, height) else { return Ok(None) };
    match &self.0 {
      LedgerTileStoreInner::None => Ok(None),
      LedgerTileStoreInner::Memory(levels) => Ok(levels.complete_subtree_hash(level, tile_idx, off, height % 8, width)),
      LedgerTileStoreInner::External { store, active, .. } => match active.get(usize::from(level)).and_then(Option::as_ref).filter(|t| t.index == tile_idx && t.hashes.len() >= off + count) {
        Some(t) => Ok(Some(merkle_complete_root(&t.hashes[off..off + count]))),
        None => tile_complete_subtree_hash(store.as_ref(), tree_size, lo, height, cache),
      },
    }
  }
  pub(crate) fn subtree_hash(&self, tree_size: u64, pos: u64, hi: u64, cache: &mut ProofTileCache, only_if_fast: bool) -> Result<Option<Blake3Hash>, IntegrityError> {
    if only_if_fast && !matches!(self.0, LedgerTileStoreInner::Memory(_)) && hi - pos < TILE_WIDTH as u64 {
      return Ok(None);
    }
    tile_subtree_hash_with(pos, hi, |lo, h| self.complete_subtree_hash(tree_size, lo, h, cache))
  }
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
