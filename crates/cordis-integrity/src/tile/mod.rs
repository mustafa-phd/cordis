//! C2SP `tlog-tiles` height-8 Merkle tile storage (`PosixTileStore`).

use super::ledger::{DEFAULT_LEDGER_MAX_KIND_BYTES, LedgerEntry};
#[cfg(not(target_arch = "wasm32"))]
use crate::codec::postcard_varint_len;
use crate::codec::{DEFAULT_MAX_POSTCARD_DEPTH, StackOrVecBuf, StackOrVecFlavor, decode_postcard_with_limits, encode_postcard_bounded};
use crate::error::{IntegrityError, check_bounded_str, check_digest, check_limit, de_bounded_seq, map_decode_err, map_encode_bounded_err, ser_err};
use crate::fxhash::FxHashMap;
use crate::hash::{BLAKE3_HASH_LEN, Blake3Hash, Blake3Hasher};
#[cfg(not(target_arch = "wasm32"))]
use crate::inline_map::InlineMap;
use crate::merkle::{MerkleConsistencyProof, MerkleInclusionProof, largest_power_of_two_less_than, merkle_empty_root, merkle_leaf_hash, merkle_node_hash};
use serde::Deserialize;
use std::fmt::Write as _;
use std::sync::Arc;
#[cfg(not(target_arch = "wasm32"))]
use std::sync::PoisonError;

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

#[cfg(not(target_arch = "wasm32"))]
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
#[inline]
fn valid_subtree_span(width: usize, offset: usize, rem_h: u32) -> Option<usize> {
  if width > TILE_WIDTH || rem_h > u32::from(TILE_HEIGHT) {
    return None;
  }
  let count = 1usize << rem_h;
  ((offset & (count - 1)) == 0 && offset.checked_add(count).is_some_and(|end| end <= width)).then_some(count)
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
fn validate_tile_prefix(prefix: &str) -> Result<&str, IntegrityError> {
  let trimmed = prefix.trim_end_matches('/');
  let invalid = prefix.starts_with('/') || (!trimmed.is_empty() && (trimmed.bytes().any(|b| matches!(b, b'\\' | b':' | 0)) || trimmed.split('/').any(|s| s.is_empty() || s == "." || s == "..")));
  (!invalid).then_some(trimmed).ok_or_else(|| IntegrityError::Serialization(format!("invalid tile path prefix: {prefix:?}")))
}
#[cfg(not(target_arch = "wasm32"))]
#[inline]
fn parse_3_digits(b: &[u8]) -> Option<u64> {
  let [d0, d1, d2] = *b else { return None };
  let (a, b, c) = (d0.wrapping_sub(b'0'), d1.wrapping_sub(b'0'), d2.wrapping_sub(b'0'));
  (a <= 9 && b <= 9 && c <= 9).then(|| u64::from(a) * 100 + u64::from(b) * 10 + u64::from(c))
}
#[cfg(not(target_arch = "wasm32"))]
#[inline]
fn parse_partial_width_bytes(bytes: &[u8]) -> Option<usize> {
  let (&first, rest) = bytes.split_first()?;
  if !(b'1'..=b'9').contains(&first) || bytes.len() > 3 {
    return None;
  }
  let mut width = usize::from(first - b'0');
  for &b in rest {
    let d = b.wrapping_sub(b'0');
    if d > 9 {
      return None;
    }
    width = width * 10 + usize::from(d);
  }
  (width < TILE_WIDTH).then_some(width)
}
fn encode_hash_tile(hashes: &[Blake3Hash]) -> Vec<u8> {
  let mut out = Vec::with_capacity(hashes.len() * TILE_HASH_LEN);
  hashes.iter().for_each(|h| out.extend_from_slice(h.as_bytes()));
  out
}
fn format_tile_path_with(prefix: &str, segment: impl core::fmt::Display, index: u64, width: usize) -> Result<String, IntegrityError> {
  validate_tile_width(width)?;
  let trimmed = validate_tile_prefix(prefix)?;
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
#[cfg(not(target_arch = "wasm32"))]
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
/// Builds a 1-indexed binary heap of internal Merkle nodes for `1..=256` tile hashes.
fn build_internal_tree(hashes: &[Blake3Hash]) -> Vec<Blake3Hash> {
  let mut tree = vec![Blake3Hash::ZERO; TILE_WIDTH];
  let (mut count, mut base) = (hashes.len() / 2, TILE_WIDTH / 2);
  tree[base..base + count].iter_mut().zip(hashes.as_chunks::<2>().0).for_each(|(dst, pair)| *dst = merkle_node_hash(&pair[0], &pair[1]));
  while count > 1 {
    let child_base = base;
    base /= 2;
    count /= 2;
    (0..count).for_each(|i| tree[base + i] = merkle_node_hash(&tree[child_base + 2 * i], &tree[child_base + 2 * i + 1]));
  }
  tree
}
/// Incrementally updates the 1-indexed internal Merkle tree after pushing one hash onto `hashes`.
fn update_internal_tree_on_push(hashes: &[Blake3Hash], internal: &mut Vec<Blake3Hash>) {
  let len = hashes.len();
  if (len & 1) != 0 {
    return;
  }
  if internal.is_empty() {
    internal.resize(TILE_WIDTH, Blake3Hash::ZERO);
  }
  let mut idx = (TILE_WIDTH / 2) + (len / 2 - 1);
  internal[idx] = merkle_node_hash(&hashes[len - 2], &hashes[len - 1]);
  while idx > 1 && (idx & 1) == 1 {
    let parent = idx >> 1;
    internal[parent] = merkle_node_hash(&internal[idx - 1], &internal[idx]);
    idx = parent;
  }
}
/// Computes the RFC 9162 Merkle root of a non-empty power-of-two slice (`1..=256` hashes).
#[cfg(not(target_arch = "wasm32"))]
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
  const fn as_write(&self) -> TileWrite<'a> {
    TileWrite { level: self.level, index: self.index, hashes: self.hashes }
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
  const fn as_write(&self) -> (u64, &'a [LedgerEntry]) {
    (self.index, self.entries)
  }
}
/// Operation-scoped read session for amortized tile validation during Merkle root and proof queries.
pub trait TileReadSession {
  fn read_complete_subtree_hash(&mut self, level: u8, index: u64, width: usize, offset: usize, rem_h: u32) -> Result<Option<Blake3Hash>, IntegrityError>;
}
struct DefaultTileReadSession<'a, S: MerkleTileStore + ?Sized> {
  store: &'a S,
  cache: ProofTileCache,
}
impl<S: MerkleTileStore + ?Sized> TileReadSession for DefaultTileReadSession<'_, S> {
  fn read_complete_subtree_hash(&mut self, level: u8, index: u64, width: usize, offset: usize, rem_h: u32) -> Result<Option<Blake3Hash>, IntegrityError> {
    validate_tile_coords(level, width)?;
    let Some(count) = valid_subtree_span(width, offset, rem_h) else { return Ok(None) };
    ledger_store::read_cached_complete_subtree(self.store, &mut self.cache, ledger_store::TileCoords { level, tile_idx: index, offset, count, width }, rem_h)
  }
}
/// Pluggable storage backend for height-8 C2SP `tlog-tiles` Merkle hash and data tiles.
pub trait MerkleTileStore: Send + Sync {
  fn read_tile(&self, level: u8, index: u64, width: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError>;
  fn read_encoded_tile(&self, level: u8, index: u64, width: usize) -> Result<Option<Vec<u8>>, IntegrityError> {
    validate_tile_coords(level, width)?;
    let Some(hashes) = self.read_tile(level, index, width)? else { return Ok(None) };
    (hashes.len() == width).then_some(()).ok_or(IntegrityError::InvalidLength { kind: "merkle tile width", expected: width, actual: hashes.len() })?;
    Ok(Some(encode_hash_tile(&hashes)))
  }
  fn read_tile_hash(&self, level: u8, index: u64, width: usize, offset: usize) -> Result<Option<Blake3Hash>, IntegrityError> {
    validate_tile_coords(level, width)?;
    if offset >= width {
      return Ok(None);
    }
    Ok(self.read_tile(level, index, width)?.and_then(|v| v.get(offset).copied()))
  }
  fn write_tile(&self, level: u8, index: u64, hashes: &[Blake3Hash]) -> Result<(), IntegrityError>;
  fn write_tiles(&self, batch: &[TileWrite<'_>]) -> Result<(), IntegrityError> {
    batch.iter().try_for_each(|t| self.write_tile(t.level, t.index, t.hashes))
  }
  fn read_data_tile(&self, _index: u64, _width: usize) -> Result<Option<Vec<LedgerEntry>>, IntegrityError> {
    Ok(None)
  }
  fn read_encoded_data_tile(&self, index: u64, width: usize) -> Result<Option<Vec<u8>>, IntegrityError> {
    validate_tile_width(width)?;
    let Some(entries) = self.read_data_tile(index, width)? else { return Ok(None) };
    (entries.len() == width).then_some(()).ok_or(IntegrityError::InvalidLength { kind: "data tile entries", expected: width, actual: entries.len() })?;
    encode_data_tile(&entries).map(Some)
  }
  fn read_data_tile_entry(&self, index: u64, width: usize, offset: usize) -> Result<Option<LedgerEntry>, IntegrityError> {
    validate_tile_width(width)?;
    if offset >= width {
      return Ok(None);
    }
    Ok(self.read_data_tile(index, width)?.and_then(|mut v| (offset < v.len()).then(|| v.swap_remove(offset))))
  }
  /// Runs `f` with an operation-scoped read session.
  ///
  /// Callbacks must not invoke write methods on the same store because a shared read guard may
  /// remain held for the duration of `f`.
  fn with_tile_read_session(&self, f: &mut dyn FnMut(&mut dyn TileReadSession) -> Result<(), IntegrityError>) -> Result<(), IntegrityError> {
    let mut session = DefaultTileReadSession { store: self, cache: Default::default() };
    f(&mut session)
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
    let writes: Vec<_> = batch.iter().map(TileAppend::as_write).collect();
    self.write_tiles_with_data(&writes, data_tile.as_ref().map(DataTileAppend::as_write))
  }
}
impl<S: MerkleTileStore + ?Sized> MerkleTileStore for Arc<S> {
  fn read_tile(&self, level: u8, index: u64, width: usize) -> Result<Option<Vec<Blake3Hash>>, IntegrityError> {
    (**self).read_tile(level, index, width)
  }
  fn read_encoded_tile(&self, level: u8, index: u64, width: usize) -> Result<Option<Vec<u8>>, IntegrityError> {
    (**self).read_encoded_tile(level, index, width)
  }
  fn read_tile_hash(&self, level: u8, index: u64, width: usize, offset: usize) -> Result<Option<Blake3Hash>, IntegrityError> {
    (**self).read_tile_hash(level, index, width, offset)
  }
  fn write_tile(&self, level: u8, index: u64, hashes: &[Blake3Hash]) -> Result<(), IntegrityError> {
    (**self).write_tile(level, index, hashes)
  }
  fn write_tiles(&self, batch: &[TileWrite<'_>]) -> Result<(), IntegrityError> {
    (**self).write_tiles(batch)
  }
  fn read_data_tile(&self, index: u64, width: usize) -> Result<Option<Vec<LedgerEntry>>, IntegrityError> {
    (**self).read_data_tile(index, width)
  }
  fn read_encoded_data_tile(&self, index: u64, width: usize) -> Result<Option<Vec<u8>>, IntegrityError> {
    (**self).read_encoded_data_tile(index, width)
  }
  fn read_data_tile_entry(&self, index: u64, width: usize, offset: usize) -> Result<Option<LedgerEntry>, IntegrityError> {
    (**self).read_data_tile_entry(index, width, offset)
  }
  fn with_tile_read_session(&self, f: &mut dyn FnMut(&mut dyn TileReadSession) -> Result<(), IntegrityError>) -> Result<(), IntegrityError> {
    (**self).with_tile_read_session(f)
  }
  fn write_data_tile(&self, index: u64, entries: &[LedgerEntry]) -> Result<(), IntegrityError> {
    (**self).write_data_tile(index, entries)
  }
  fn write_tiles_with_data(&self, batch: &[TileWrite<'_>], data_tile: Option<(u64, &[LedgerEntry])>) -> Result<(), IntegrityError> {
    (**self).write_tiles_with_data(batch, data_tile)
  }
  fn write_tiles_with_data_batch(&self, batch: &[TileWrite<'_>], data_tiles: &[(u64, &[LedgerEntry])]) -> Result<(), IntegrityError> {
    (**self).write_tiles_with_data_batch(batch, data_tiles)
  }
  fn append_tiles_with_data(&self, batch: &[TileAppend<'_>], data_tile: Option<DataTileAppend<'_>>) -> Result<(), IntegrityError> {
    (**self).append_tiles_with_data(batch, data_tile)
  }
}
#[cfg(not(target_arch = "wasm32"))]
fn check_append_item<T: PartialEq>(prior: usize, items: &[T], trailing: &T, kind: &'static str, msg: &'static str) -> Result<(), IntegrityError> {
  (prior.checked_add(1) == Some(items.len())).then_some(()).ok_or(IntegrityError::InvalidLength { kind, expected: prior.saturating_add(1), actual: items.len() })?;
  (items[prior] == *trailing).then_some(()).ok_or_else(|| IntegrityError::Serialization(msg.into()))
}
#[cfg(not(target_arch = "wasm32"))]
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
#[cfg(not(target_arch = "wasm32"))]
fn tile_prefix_mismatch_err(path: String, is_full: bool, is_data: bool) -> IntegrityError {
  let message = match (is_full, is_data) {
    (true, false) => "cannot overwrite immutable full Merkle tile with differing content",
    (false, false) => "cannot overwrite existing Merkle tile prefix with differing content",
    (true, true) => "cannot overwrite immutable full data tile with differing content",
    (false, true) => "cannot overwrite existing data tile prefix with differing content",
  };
  IntegrityError::Io { path, message: message.into() }
}
#[cfg(not(target_arch = "wasm32"))]
fn check_prefix_compatible<T: PartialEq>(existing: &[T], incoming: &[T], path: Result<String, IntegrityError>, is_data: bool) -> Result<(), IntegrityError> {
  let cmp = existing.len().min(incoming.len());
  (existing[..cmp] == incoming[..cmp]).then_some(()).ok_or_else(|| tile_prefix_mismatch_err(path.unwrap_or_default(), existing.len() == TILE_WIDTH, is_data))
}
#[cfg(not(target_arch = "wasm32"))]
fn check_tile_prefix_compatible(level: u8, index: u64, existing: &[Blake3Hash], incoming: &[Blake3Hash]) -> Result<(), IntegrityError> {
  check_prefix_compatible(existing, incoming, format_tile_path("", level, index, incoming.len()), false)
}
#[cfg(not(target_arch = "wasm32"))]
fn check_data_prefix_compatible(index: u64, existing: &[LedgerEntry], incoming: &[LedgerEntry]) -> Result<(), IntegrityError> {
  check_prefix_compatible(existing, incoming, format_data_tile_path("", index, incoming.len()), true)
}
#[cfg(not(target_arch = "wasm32"))]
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
#[cfg(not(target_arch = "wasm32"))]
type CoalescedDataTile<'a> = (u64, &'a [LedgerEntry], usize);
#[cfg(not(target_arch = "wasm32"))]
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
mod ledger_store;
#[cfg(not(target_arch = "wasm32"))]
mod posix;
pub(in crate::transparency) use ledger_store::{LedgerTileStore, ProofTileCache, build_consistency_subproof_with, build_inclusion_path_with};
pub use ledger_store::{tile_consistency_proof, tile_inclusion_proof, tile_merkle_root};
#[cfg(not(target_arch = "wasm32"))]
pub use posix::PosixTileStore;
