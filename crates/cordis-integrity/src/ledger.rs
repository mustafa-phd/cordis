//! Tamper-evident BLAKE3 hash-chained audit ledger with ML-DSA-65 checkpoints.

#[cfg(feature = "pqc")]
pub use crate::checkpoint::*;
use crate::codec::{DEFAULT_MAX_POSTCARD_DEPTH, decode_postcard_canonical_seed_with_limits, encode_postcard_bounded};
use crate::error::{BoundedSeqSeed, BoundedStrSeed, ErrorSlot, IntegrityError, check_bounded_str, check_digest, check_limit, de_bounded_str, map_encode_bounded_err, ser_err, slot_check};
use crate::hash::{Blake3Hash, StackBlake3Hasher, blake3_hash_postcard};
use crate::merkle::{MAX_MERKLE_PROOF_LEN, MerkleConsistencyProof, MerkleFrontier, MerkleInclusionProof, largest_power_of_two_less_than, merkle_empty_root, merkle_leaf_hash, merkle_node_hash};
use crate::tile::{
  DataTileAppend, MAX_TILE_LEVEL, MemoryLevels, MerkleTileStore, ProofTileCache, TILE_WIDTH, TileAppend, build_consistency_subproof_with, build_inclusion_path_with, encode_data_tile_entry_into,
  format_tile_path, merkle_complete_root, tile_complete_subtree_hash, tile_coords, tile_merkle_root, tile_subtree_hash_with, write_data_tile_header,
};
#[cfg(feature = "c2sp")]
pub use crate::witness::*;
use serde::{Deserialize, Serialize, de};
use std::collections::VecDeque;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

pub const DEFAULT_LEDGER_MAX_ENTRIES: usize = 65_536;
pub const DEFAULT_LEDGER_MAX_BYTES: usize = 16 * 1024 * 1024;
pub const DEFAULT_LEDGER_MAX_KIND_BYTES: usize = 1024;
const LEDGER_DOMAIN: &[u8] = b"cordis:integrity:ledger:v1\0";
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LedgerLimits {
  pub max_entries: usize,
  pub max_bytes: usize,
  pub max_kind_bytes: usize,
}
impl Default for LedgerLimits {
  fn default() -> Self {
    Self { max_entries: DEFAULT_LEDGER_MAX_ENTRIES, max_bytes: DEFAULT_LEDGER_MAX_BYTES, max_kind_bytes: DEFAULT_LEDGER_MAX_KIND_BYTES }
  }
}
fn de_bounded_kind<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
  de_bounded_str(d, DEFAULT_LEDGER_MAX_KIND_BYTES, "ledger entry kind bytes", None)
}
fn check_anchor(evicted_count: u64, anchor: Blake3Hash, count: usize) -> Result<(), IntegrityError> {
  (evicted_count != 0 || anchor == Blake3Hash::ZERO).then_some(()).ok_or(IntegrityError::BrokenLink { index: 0, expected: Blake3Hash::ZERO, actual: anchor })?;
  (evicted_count == 0 || count > 0).then_some(()).ok_or(IntegrityError::SequenceMismatch { index: 0, expected: evicted_count, actual: 0 })?;
  evicted_count.checked_add(count as u64).map(|_| ()).ok_or(IntegrityError::SequenceMismatch { index: count, expected: u64::MAX, actual: evicted_count.saturating_add(count as u64) })
}
fn check_entry((index, expected_seq, expected_prev): (usize, u64, Blake3Hash), seq: u64, prev: Blake3Hash, payload: Blake3Hash, kind: &str, entry_hash: Blake3Hash) -> Result<(), IntegrityError> {
  (seq == expected_seq).then_some(()).ok_or(IntegrityError::SequenceMismatch { index, expected: expected_seq, actual: seq })?;
  (prev == expected_prev).then_some(()).ok_or(IntegrityError::BrokenLink { index, expected: expected_prev, actual: prev })?;
  let hash = LedgerEntry::compute_entry_hash(seq, &prev, &payload, kind);
  (entry_hash == hash).then_some(()).ok_or(IntegrityError::EntryHashMismatch { index, expected: hash, actual: entry_hash })
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerEntry {
  pub seq: u64,
  pub prev_hash: Blake3Hash,
  pub payload_hash: Blake3Hash,
  #[serde(deserialize_with = "de_bounded_kind")]
  pub kind: String,
  pub entry_hash: Blake3Hash,
}
impl LedgerEntry {
  fn compute_entry_hash(seq: u64, prev: &Blake3Hash, payload: &Blake3Hash, kind: &str) -> Blake3Hash {
    let mut h = StackBlake3Hasher::<384>::new();
    [LEDGER_DOMAIN, &seq.to_le_bytes(), prev.as_bytes(), payload.as_bytes()].into_iter().for_each(|p| h.update(p));
    h.update_len_prefixed(kind.as_bytes());
    h.finalize()
  }
}
#[derive(Clone, Copy)]
struct LedgerEntrySeed<'a> {
  max_kind_bytes: usize,
  err: &'a ErrorSlot,
}
impl<'de> de::Visitor<'de> for LedgerEntrySeed<'_> {
  type Value = LedgerEntry;
  fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("ledger entry")
  }
  fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<LedgerEntry, A::Error> {
    let entry_seq: u64 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(0, &self))?;
    let prev_hash: Blake3Hash = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(1, &self))?;
    let payload_hash: Blake3Hash = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(2, &self))?;
    let kind =
      seq.next_element_seed(BoundedStrSeed { max: self.max_kind_bytes, kind: "ledger entry kind bytes", empty_err: None, err: Some(self.err) })?.ok_or_else(|| de::Error::invalid_length(3, &self))?;
    let entry_hash: Blake3Hash = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(4, &self))?;
    Ok(LedgerEntry { seq: entry_seq, prev_hash, payload_hash, kind, entry_hash })
  }
}
impl<'de> de::DeserializeSeed<'de> for LedgerEntrySeed<'_> {
  type Value = LedgerEntry;
  fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<LedgerEntry, D::Error> {
    d.deserialize_struct("LedgerEntry", &["seq", "prev_hash", "payload_hash", "kind", "entry_hash"], self)
  }
}
struct LedgerEntriesSeed<'a> {
  limits: LedgerLimits,
  evicted_count: u64,
  anchor_prev_hash: Blake3Hash,
  frontier: MerkleFrontier,
  verify: bool,
  err: Option<&'a ErrorSlot>,
}
impl<'de> de::Visitor<'de> for LedgerEntriesSeed<'_> {
  type Value = (VecDeque<LedgerEntry>, MerkleFrontier);
  fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "a sequence of at most {} ledger entries", self.limits.max_entries)
  }
  fn visit_seq<A: de::SeqAccess<'de>>(mut self, mut seq: A) -> Result<Self::Value, A::Error> {
    if let Some(h) = seq.size_hint() {
      slot_check(self.err, check_limit(h, self.limits.max_entries, "ledger entries"))?;
      if self.verify {
        slot_check(self.err, check_anchor(self.evicted_count, self.anchor_prev_hash, h))?;
      }
    }
    let mut entries = VecDeque::with_capacity(seq.size_hint().map_or(0, |h| h.min(self.limits.max_entries).min(1024)));
    let mut prev = self.anchor_prev_hash;
    loop {
      let next = match self.err {
        Some(err) => seq.next_element_seed(LedgerEntrySeed { max_kind_bytes: self.limits.max_kind_bytes, err })?,
        None => seq.next_element::<LedgerEntry>()?,
      };
      let Some(entry) = next else { break };
      let index = entries.len();
      if index >= self.limits.max_entries {
        let actual = index.saturating_add(1).saturating_add(seq.size_hint().unwrap_or(0));
        return slot_check(self.err, Err(IntegrityError::LimitExceeded { kind: "ledger entries", limit: self.limits.max_entries, actual }));
      }
      if self.verify {
        let expected_seq =
          self.evicted_count.checked_add(index as u64).ok_or_else(|| IntegrityError::SequenceMismatch { index, expected: u64::MAX, actual: self.evicted_count.saturating_add(index as u64) });
        let expected_seq = slot_check(self.err, expected_seq)?;
        slot_check(self.err, check_entry((index, expected_seq, prev), entry.seq, entry.prev_hash, entry.payload_hash, &entry.kind, entry.entry_hash))?;
        prev = entry.entry_hash;
      }
      if self.evicted_count.checked_add((index + 1) as u64).is_some() {
        self.frontier.push_leaf_hash(merkle_leaf_hash(&entry.entry_hash));
      }
      entries.push_back(entry);
    }
    if self.verify {
      slot_check(self.err, check_anchor(self.evicted_count, self.anchor_prev_hash, entries.len()))?;
    }
    Ok((entries, self.frontier))
  }
}
impl<'de> de::DeserializeSeed<'de> for LedgerEntriesSeed<'_> {
  type Value = (VecDeque<LedgerEntry>, MerkleFrontier);
  fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
    d.deserialize_seq(self)
  }
}
struct LedgerSeed<'a> {
  limits: LedgerLimits,
  verify: bool,
  err: Option<&'a ErrorSlot>,
}
impl<'de> de::Visitor<'de> for LedgerSeed<'_> {
  type Value = IntegrityLedger;
  fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str("integrity ledger")
  }
  fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<IntegrityLedger, A::Error> {
    let evicted_count: u64 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(0, &self))?;
    let anchor_prev_hash: Blake3Hash = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(1, &self))?;
    if self.verify {
      slot_check(
        self.err,
        (evicted_count != 0 || anchor_prev_hash == Blake3Hash::ZERO).then_some(()).ok_or(IntegrityError::BrokenLink { index: 0, expected: Blake3Hash::ZERO, actual: anchor_prev_hash }),
      )?;
    }
    let peaks_seed = BoundedSeqSeed { max: MAX_MERKLE_PROOF_LEN, kind: "ledger evicted frontier peaks", err: self.err, elem: core::marker::PhantomData::<Blake3Hash> };
    let evicted_peaks = seq.next_element_seed(peaks_seed)?.ok_or_else(|| de::Error::invalid_length(2, &self))?;
    let evicted_frontier = slot_check(self.err, MerkleFrontier::from_parts(evicted_count, evicted_peaks))?;
    let limits = LedgerLimits { max_entries: self.limits.max_entries.max(1), ..self.limits };
    let entries_seed = LedgerEntriesSeed { limits, evicted_count, anchor_prev_hash, frontier: evicted_frontier.clone(), verify: self.verify, err: self.err };
    let (entries, frontier) = seq.next_element_seed(entries_seed)?.ok_or_else(|| de::Error::invalid_length(3, &self))?;
    Ok(IntegrityLedger { entries, limits, evicted_count, anchor_prev_hash, frontier, evicted_frontier, tiles: LedgerTileStore::None, verified: AtomicBool::new(self.verify) })
  }
}
impl<'de> de::DeserializeSeed<'de> for LedgerSeed<'_> {
  type Value = IntegrityLedger;
  fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<IntegrityLedger, D::Error> {
    d.deserialize_tuple(4, self)
  }
}
#[derive(Clone)]
struct ActiveDataTile {
  index: u64,
  entries: Vec<LedgerEntry>,
  payload: Vec<u8>,
  entry_ends: Vec<usize>,
  hdr_off: usize,
}
impl ActiveDataTile {
  fn new(index: u64) -> Self {
    let mut payload = Vec::with_capacity(256);
    payload.extend_from_slice(&[0, 0]);
    Self { index, entries: Vec::with_capacity(TILE_WIDTH), payload, entry_ends: Vec::with_capacity(TILE_WIDTH), hdr_off: 1 }
  }
  fn from_existing(index: u64, entries: Vec<LedgerEntry>) -> Result<Self, IntegrityError> {
    let mut active = Self::new(index);
    for (i, entry) in entries.iter().enumerate() {
      let end = encode_data_tile_entry_into(entry, &mut active.payload, i + 1)?;
      active.entry_ends.push(end);
    }
    active.hdr_off = write_data_tile_header(&mut active.payload, entries.len());
    active.entries = entries;
    active.entries.reserve(TILE_WIDTH.saturating_sub(active.entries.len()));
    Ok(active)
  }
  fn push_entry(&mut self, entry: &LedgerEntry) -> Result<usize, IntegrityError> {
    let prev_end = self.entry_ends.last().copied().unwrap_or(0);
    let next_width = self.entries.len() + 1;
    let new_end = encode_data_tile_entry_into(entry, &mut self.payload, next_width)?;
    self.entry_ends.push(new_end);
    self.entries.push(entry.clone());
    self.hdr_off = write_data_tile_header(&mut self.payload, next_width);
    Ok(prev_end)
  }
  fn encoded_tile(&self) -> &[u8] {
    &self.payload[self.hdr_off..]
  }
  fn encoded_entry(&self, prev_end: usize) -> &[u8] {
    &self.payload[2 + prev_end..]
  }
}
#[derive(Clone)]
enum LedgerTileStore {
  None,
  Memory(Box<MemoryLevels>),
  External { store: Arc<dyn MerkleTileStore>, active: Vec<Option<(u64, Vec<Blake3Hash>)>>, active_data: Option<ActiveDataTile> },
}
impl LedgerTileStore {
  fn append_leaf(&mut self, entry: &LedgerEntry, mut cur: Blake3Hash) -> Result<(), IntegrityError> {
    match self {
      Self::None => Ok(()),
      Self::Memory(levels) => (levels.push_leaf_entry(entry.clone(), cur), Ok(())).1,
      Self::External { store, active, active_data } => {
        let (seq, mut prepared, mut prepared_len, mut prepared_data) = (entry.seq, [const { None::<(u8, u64, usize, Blake3Hash, Vec<Blake3Hash>)> }; 8], 0usize, None::<(ActiveDataTile, usize)>);
        let res = (|| -> Result<(), IntegrityError> {
          let (data_idx, data_off) = (seq >> 8, (seq & 0xFF) as usize);
          let maybe_data = match active_data.take_if(|d| d.index == data_idx && d.entries.len() == data_off) {
            Some(d) => Some(d),
            None if data_off == 0 => Some(ActiveDataTile::new(data_idx)),
            None => store.read_data_tile(data_idx, data_off)?.map(|entries| ActiveDataTile::from_existing(data_idx, entries)).transpose()?,
          };
          if let Some(mut data) = maybe_data {
            let prev_end = data.push_entry(entry)?;
            prepared_data = Some((data, prev_end));
          }
          for level in 0..=MAX_TILE_LEVEL {
            let (global_idx, lvl) = (seq >> (8 * u32::from(level)), usize::from(level));
            let (tile_idx, off) = (global_idx >> 8, (global_idx & 0xFF) as usize);
            let mut hashes = match active.get_mut(lvl).and_then(|s| s.take_if(|(idx, h)| *idx == tile_idx && h.len() == off)) {
              Some((_, h)) => h,
              None if off == 0 => Vec::with_capacity(TILE_WIDTH),
              None => store
                .read_tile(level, tile_idx, off)?
                .ok_or_else(|| IntegrityError::Io { path: format_tile_path("", level, tile_idx, off).unwrap_or_default(), message: "missing partial tile in attached tile store".into() })?,
            };
            hashes.reserve(TILE_WIDTH.saturating_sub(hashes.len()));
            let appended_hash = cur;
            hashes.push(appended_hash);
            let done = hashes.len() == TILE_WIDTH;
            done.then(|| cur = merkle_complete_root(&hashes));
            prepared[prepared_len] = Some((level, tile_idx, off, appended_hash, hashes));
            prepared_len += 1;
            let true = done else { break };
          }
          let mut appends = [TileAppend { level: 0, index: 0, prior_width: 0, hash: Blake3Hash::ZERO, hashes: &[] }; 8];
          for (dst, slot) in appends[..prepared_len].iter_mut().zip(prepared[..prepared_len].iter().rev()) {
            let (l, idx, prior_width, hash, h) = slot.as_ref().expect("populated prepared slot");
            *dst = TileAppend { level: *l, index: *idx, prior_width: *prior_width, hash: *hash, hashes: h };
          }
          let data_append = prepared_data
            .as_ref()
            .map(|(d, prev_end)| DataTileAppend::new(d.index, d.entries.len() - 1, entry, &d.entries, Some(d.encoded_entry(*prev_end))).with_encoded_tile(d.encoded_tile(), &d.entry_ends));
          store.append_tiles_with_data(&appends[..prepared_len], data_append)
        })();
        if res.is_ok() {
          *active_data = prepared_data.map(|(d, _)| d).filter(|d| d.entries.len() != TILE_WIDTH);
        } else {
          *active_data = None;
        }
        for (lvl_u8, idx, _, _, h) in prepared.into_iter().take(prepared_len).flatten() {
          let lvl = usize::from(lvl_u8);
          if res.is_ok() {
            (active.len() <= lvl).then(|| active.resize_with(lvl + 1, || None));
            active[lvl] = (h.len() != TILE_WIDTH).then_some((idx, h));
          } else if let Some(s) = active.get_mut(lvl) {
            *s = None;
          }
        }
        res
      }
    }
  }
  fn read_verified_entry(&self, tree_size: u64, seq: u64) -> Result<Option<LedgerEntry>, IntegrityError> {
    let Some((_, tile_idx, off, _, width)) = tile_coords(tree_size, seq, 0) else { return Ok(None) };
    let (entry, expected_leaf) = match self {
      Self::None => return Ok(None),
      Self::Memory(levels) => {
        let Some(entry) = levels.read_data_slice(tile_idx, width).and_then(|s| s.get(off)).cloned() else { return Ok(None) };
        let Some(leaf) = levels.read_slice(0, tile_idx, width).and_then(|s| s.get(off)).copied() else { return Ok(None) };
        (entry, leaf)
      }
      Self::External { store, active, active_data } => {
        let entry = if let Some(e) = active_data.as_ref().filter(|d| d.index == tile_idx && d.entries.len() > off).map(|d| d.entries[off].clone()) {
          e
        } else if let Some(e) = store.read_data_tile(tile_idx, width)?.and_then(|mut v| (off < v.len()).then(|| v.swap_remove(off))) {
          e
        } else {
          return Ok(None);
        };
        let leaf = if let Some(h) = active.first().and_then(Option::as_ref).filter(|(idx, h)| *idx == tile_idx && h.len() > off).map(|(_, h)| h[off]) {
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
  fn has_leaf(&self, tree_size: u64, seq: u64) -> Result<bool, IntegrityError> {
    let Some((_, tile_idx, off, _, width)) = tile_coords(tree_size, seq, 0) else { return Ok(false) };
    match self {
      Self::None => Ok(false),
      Self::Memory(levels) => Ok(levels.read_slice(0, tile_idx, width).is_some()),
      Self::External { store, active, .. } => Ok(active.first().and_then(Option::as_ref).is_some_and(|(idx, h)| *idx == tile_idx && h.len() > off) || store.read_tile(0, tile_idx, width)?.is_some()),
    }
  }
  fn complete_subtree_hash(&self, tree_size: u64, lo: u64, height: u32, cache: &mut ProofTileCache) -> Result<Option<Blake3Hash>, IntegrityError> {
    let Some((level, tile_idx, off, count, width)) = tile_coords(tree_size, lo, height) else { return Ok(None) };
    match self {
      Self::None => Ok(None),
      Self::Memory(levels) => Ok(levels.complete_subtree_hash(level, tile_idx, off, height % 8, width)),
      Self::External { store, active, .. } => match active.get(usize::from(level)).and_then(Option::as_ref).filter(|(idx, h)| *idx == tile_idx && h.len() >= off + count) {
        Some((_, h)) => Ok(Some(merkle_complete_root(&h[off..off + count]))),
        None => tile_complete_subtree_hash(store.as_ref(), tree_size, lo, height, cache),
      },
    }
  }
  fn subtree_hash(&self, tree_size: u64, pos: u64, hi: u64, cache: &mut ProofTileCache) -> Result<Option<Blake3Hash>, IntegrityError> {
    tile_subtree_hash_with(pos, hi, |lo, h| self.complete_subtree_hash(tree_size, lo, h, cache))
  }
}
pub struct IntegrityLedger {
  entries: VecDeque<LedgerEntry>,
  limits: LedgerLimits,
  evicted_count: u64,
  anchor_prev_hash: Blake3Hash,
  frontier: MerkleFrontier,
  evicted_frontier: MerkleFrontier,
  tiles: LedgerTileStore,
  verified: AtomicBool,
}
impl Default for IntegrityLedger {
  fn default() -> Self {
    Self::with_limits(LedgerLimits::default())
  }
}
impl Clone for IntegrityLedger {
  fn clone(&self) -> Self {
    let (entries, frontier, evicted_frontier, tiles, verified) =
      (self.entries.clone(), self.frontier.clone(), self.evicted_frontier.clone(), self.tiles.clone(), AtomicBool::new(self.verified.load(Ordering::Acquire)));
    Self { entries, limits: self.limits, evicted_count: self.evicted_count, anchor_prev_hash: self.anchor_prev_hash, frontier, evicted_frontier, tiles, verified }
  }
}
impl PartialEq for IntegrityLedger {
  fn eq(&self, o: &Self) -> bool {
    self.evicted_count == o.evicted_count && self.anchor_prev_hash == o.anchor_prev_hash && self.evicted_frontier == o.evicted_frontier && self.frontier == o.frontier && self.entries == o.entries
  }
}
impl Eq for IntegrityLedger {}
impl fmt::Debug for IntegrityLedger {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("IntegrityLedger")
      .field("entries", &self.entries)
      .field("limits", &self.limits)
      .field("evicted_count", &self.evicted_count)
      .field("anchor_prev_hash", &self.anchor_prev_hash)
      .finish()
  }
}
impl Serialize for IntegrityLedger {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    (&self.evicted_count, &self.anchor_prev_hash, self.evicted_frontier.peaks(), &self.entries).serialize(s)
  }
}
impl<'de> Deserialize<'de> for IntegrityLedger {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    de::DeserializeSeed::deserialize(LedgerSeed { limits: LedgerLimits::default(), verify: false, err: None }, d)
  }
}
impl IntegrityLedger {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn with_max_entries(max_entries: usize) -> Self {
    Self::with_limits(LedgerLimits { max_entries: max_entries.clamp(1, DEFAULT_LEDGER_MAX_ENTRIES), ..LedgerLimits::default() })
  }
  fn with_limits_and_tiles(limits: LedgerLimits, tiles: LedgerTileStore) -> Self {
    let (entries, frontier, evicted_frontier, verified) = (VecDeque::new(), MerkleFrontier::new(), MerkleFrontier::new(), AtomicBool::new(true));
    Self { entries, limits: LedgerLimits { max_entries: limits.max_entries.max(1), ..limits }, evicted_count: 0, anchor_prev_hash: Blake3Hash::ZERO, frontier, evicted_frontier, tiles, verified }
  }
  pub fn with_limits(limits: LedgerLimits) -> Self {
    Self::with_limits_and_tiles(limits, LedgerTileStore::None)
  }
  pub fn with_memory_tile_store(limits: LedgerLimits) -> Self {
    Self::with_limits_and_tiles(limits, LedgerTileStore::Memory(Box::default()))
  }
  pub fn with_tile_store(limits: LedgerLimits, store: Arc<dyn MerkleTileStore>) -> Self {
    Self::with_limits_and_tiles(limits, LedgerTileStore::External { store, active: Vec::new(), active_data: None })
  }
  pub fn attach_tile_store(&mut self, store: Arc<dyn MerkleTileStore>) -> Result<(), IntegrityError> {
    let total = self.total_count();
    (total > 0).then(|| tile_merkle_root(store.as_ref(), total)).transpose()?.map_or(Ok(()), |r| check_digest("attached tile store merkle root", self.merkle_root(), r))?;
    self.tiles = LedgerTileStore::External { store, active: Vec::new(), active_data: None };
    Ok(())
  }
  pub fn with_attached_tile_store(mut self, store: Arc<dyn MerkleTileStore>) -> Result<Self, IntegrityError> {
    self.attach_tile_store(store)?;
    Ok(self)
  }
  pub fn from_postcard_verified_with_tile_store(bytes: &[u8], limits: LedgerLimits, store: Arc<dyn MerkleTileStore>) -> Result<Self, IntegrityError> {
    Self::from_postcard_verified_with_limits(bytes, limits)?.with_attached_tile_store(store)
  }
  pub fn limits(&self) -> LedgerLimits {
    self.limits
  }
  pub fn max_entries(&self) -> usize {
    self.limits.max_entries
  }
  pub fn evicted_count(&self) -> u64 {
    self.evicted_count
  }
  pub fn anchor_prev_hash(&self) -> Blake3Hash {
    self.anchor_prev_hash
  }
  pub fn total_count(&self) -> u64 {
    self.evicted_count.saturating_add(self.entries.len() as u64)
  }
  pub fn head(&self) -> Blake3Hash {
    self.entries.back().map_or(self.anchor_prev_hash, |e| e.entry_hash)
  }
  pub fn merkle_root(&self) -> Blake3Hash {
    self.frontier.root()
  }
  pub fn try_merkle_root_at(&self, entry_count: u64) -> Result<Option<Blake3Hash>, IntegrityError> {
    match entry_count {
      0 => Ok(Some(merkle_empty_root())),
      n if n == self.total_count() => Ok(Some(self.merkle_root())),
      n => self.subtree_hash(0, n, &mut Default::default()),
    }
  }
  pub fn merkle_root_at(&self, entry_count: u64) -> Option<Blake3Hash> {
    self.try_merkle_root_at(entry_count).ok().flatten()
  }
  pub fn head_at(&self, n: u64) -> Option<Blake3Hash> {
    (n >= self.evicted_count && n <= self.total_count()).then(|| if n == self.evicted_count { Some(self.anchor_prev_hash) } else { self.get(n - 1).map(|e| e.entry_hash) }).flatten()
  }
  pub fn get(&self, seq: u64) -> Option<&LedgerEntry> {
    seq.checked_sub(self.evicted_count).and_then(|off| usize::try_from(off).ok()).and_then(|i| self.entries.get(i))
  }
  /// Returns the entry at `seq`, reading directly from memory when retained or recovering
  /// and Merkle-inclusion-verifying evicted entries from the attached tile store.
  pub fn get_verified(&self, seq: u64) -> Result<Option<LedgerEntry>, IntegrityError> {
    let total = self.total_count();
    let true = seq < total else { return Ok(None) };
    self.ensure_verified()?;
    if let Some(entry) = self.get(seq) {
      return Ok(Some(entry.clone()));
    }
    let Some(entry) = self.tiles.read_verified_entry(total, seq)? else { return Ok(None) };
    self.merkle_inclusion_proof(seq)?.verify_inclusion(&entry.entry_hash, &self.merkle_root())?;
    Ok(Some(entry))
  }
  pub fn iter(&self) -> std::collections::vec_deque::Iter<'_, LedgerEntry> {
    self.entries.iter()
  }
  pub fn as_slices(&self) -> (&[LedgerEntry], &[LedgerEntry]) {
    self.entries.as_slices()
  }
  pub fn len(&self) -> usize {
    self.entries.len()
  }
  pub fn is_empty(&self) -> bool {
    self.entries.is_empty()
  }
  pub fn is_verified(&self) -> bool {
    self.verified.load(Ordering::Acquire)
  }
  fn check_kind(&self, kind: &str) -> Result<(), IntegrityError> {
    check_bounded_str(kind.len(), self.limits.max_kind_bytes, "ledger entry kind bytes", None)
  }
  pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
    check_limit(self.entries.len(), self.limits.max_entries, "ledger entries")?;
    let (s1, s2) = self.entries.as_slices();
    s1.iter().chain(s2.iter()).try_for_each(|e| self.check_kind(&e.kind))?;
    encode_postcard_bounded(self, self.limits.max_bytes).map_err(|err| map_encode_bounded_err(self, err, "ledger bytes"))
  }
  pub fn append_postcard<T: Serialize>(&mut self, kind: impl Into<String>, payload: &T) -> Result<&LedgerEntry, IntegrityError> {
    let kind = kind.into();
    self.check_kind(&kind)?;
    let payload_hash = blake3_hash_postcard(payload).map_err(ser_err)?;
    self.try_push_entry(kind, payload_hash)
  }
  pub fn from_postcard_verified(bytes: &[u8]) -> Result<Self, IntegrityError> {
    Self::from_postcard_verified_with_limits(bytes, LedgerLimits::default())
  }
  pub fn from_postcard_verified_with_limits(bytes: &[u8], limits: LedgerLimits) -> Result<Self, IntegrityError> {
    let limits = LedgerLimits { max_entries: limits.max_entries.max(1), ..limits };
    let err = ErrorSlot::new();
    let seed = LedgerSeed { limits, verify: true, err: Some(&err) };
    decode_postcard_canonical_seed_with_limits(seed, bytes, limits.max_bytes, DEFAULT_MAX_POSTCARD_DEPTH, "ledger bytes", "ledger", &err)
  }
  pub fn try_append(&mut self, kind: impl Into<String>, payload_hash: Blake3Hash) -> Result<&LedgerEntry, IntegrityError> {
    let kind = kind.into();
    self.check_kind(&kind)?;
    self.try_push_entry(kind, payload_hash)
  }
  pub fn append(&mut self, kind: impl Into<String>, payload_hash: Blake3Hash) -> Result<&LedgerEntry, IntegrityError> {
    self.try_append(kind, payload_hash)
  }
  fn try_push_entry(&mut self, kind: String, payload_hash: Blake3Hash) -> Result<&LedgerEntry, IntegrityError> {
    let seq_err = || IntegrityError::SequenceMismatch { index: self.entries.len(), expected: u64::MAX, actual: self.total_count() };
    let seq = self.evicted_count.checked_add(self.entries.len() as u64).filter(|&n| n < u64::MAX).ok_or_else(seq_err)?;
    let (prev_hash, evicting) = (self.head(), self.entries.len() >= self.limits.max_entries);
    let entry_hash = LedgerEntry::compute_entry_hash(seq, &prev_hash, &payload_hash, &kind);
    let leaf_hash = merkle_leaf_hash(&entry_hash);
    (!evicting || self.evicted_count.checked_add(1).is_some()).then_some(()).ok_or_else(seq_err)?;
    let entry = LedgerEntry { seq, prev_hash, payload_hash, kind, entry_hash };
    self.tiles.append_leaf(&entry, leaf_hash)?;
    if evicting && let Some(evicted) = self.entries.pop_front() {
      (self.evicted_frontier.len() == self.evicted_count).then(|| self.evicted_frontier.push(&evicted.entry_hash));
      self.evicted_count += 1;
      self.anchor_prev_hash = evicted.entry_hash;
    }
    let idx = self.entries.len();
    self.entries.push_back(entry);
    self.frontier.push_leaf_hash(leaf_hash);
    Ok(&self.entries[idx])
  }
  pub fn verify(&self) -> Result<(), IntegrityError> {
    check_anchor(self.evicted_count, self.anchor_prev_hash, self.entries.len())?;
    let (mut prev, (s1, s2)) = (self.anchor_prev_hash, self.entries.as_slices());
    for (index, e) in s1.iter().chain(s2.iter()).enumerate() {
      let expected_seq = self.evicted_count.checked_add(index as u64).ok_or(IntegrityError::SequenceMismatch { index, expected: u64::MAX, actual: self.evicted_count.saturating_add(index as u64) })?;
      check_entry((index, expected_seq, prev), e.seq, e.prev_hash, e.payload_hash, &e.kind, e.entry_hash)?;
      prev = e.entry_hash;
    }
    self.verified.store(true, Ordering::Release);
    Ok(())
  }
  pub(crate) fn ensure_verified(&self) -> Result<(), IntegrityError> {
    if self.verified.load(Ordering::Acquire) { Ok(()) } else { self.verify() }
  }
  pub fn verify_prefix(&self, entry_count: u64, head_hash: &Blake3Hash) -> Result<(), IntegrityError> {
    self.ensure_verified()?;
    let total = self.total_count();
    (total >= entry_count).then_some(()).ok_or(IntegrityError::SequenceMismatch { index: self.entries.len(), expected: entry_count, actual: total })?;
    let actual = self.head_at(entry_count).ok_or(IntegrityError::SequenceMismatch { index: 0, expected: entry_count, actual: self.evicted_count })?;
    check_digest("ledger checkpoint continuity", *head_hash, actual)
  }
  fn subtree_hash(&self, lo: u64, hi: u64, cache: &mut ProofTileCache) -> Result<Option<Blake3Hash>, IntegrityError> {
    let total = self.total_count();
    let true = (lo < hi && hi <= total) else { return Ok(None) };
    if let Some(h) = (self.frontier.len() == total).then(|| self.frontier.subtree_hash(lo, hi)).flatten() {
      return Ok(Some(h));
    }
    if hi <= self.evicted_count {
      let found = self.evicted_frontier.subtree_hash(lo, hi).map_or_else(|| self.tiles.subtree_hash(total, lo, hi, cache), |h| Ok(Some(h)))?;
      let false = (found.is_some() || hi - lo <= 1) else { return Ok(found) };
    } else if lo >= self.evicted_count {
      if let Some(h) = (matches!(self.tiles, LedgerTileStore::Memory(_)) || hi - lo >= TILE_WIDTH as u64).then(|| self.tiles.subtree_hash(total, lo, hi, cache)).transpose()?.flatten() {
        return Ok(Some(h));
      }
      let (Some(start), Some(end)) = (usize::try_from(lo - self.evicted_count).ok(), usize::try_from(hi - self.evicted_count).ok()) else { return Ok(None) };
      let ((s1, s2), mut f) = (self.entries.as_slices(), MerkleFrontier::new());
      s1[start.min(s1.len())..end.min(s1.len())].iter().chain(&s2[start.saturating_sub(s1.len())..end.saturating_sub(s1.len())]).for_each(|e| f.push(&e.entry_hash));
      return Ok(Some(f.root()));
    }
    let mid = lo + largest_power_of_two_less_than(hi - lo);
    let (Some(left), Some(right)) = (self.subtree_hash(lo, mid, cache)?, self.subtree_hash(mid, hi, cache)?) else { return Ok(None) };
    Ok(Some(merkle_node_hash(&left, &right)))
  }
  pub fn merkle_inclusion_proof(&self, seq: u64) -> Result<MerkleInclusionProof, IntegrityError> {
    self.ensure_verified()?;
    let tree_size = self.total_count();
    (seq < tree_size).then_some(()).ok_or(IntegrityError::SequenceMismatch { index: self.entries.len(), expected: tree_size, actual: seq })?;
    let evicted_err = || IntegrityError::SequenceMismatch { index: 0, expected: seq, actual: self.evicted_count };
    (self.evicted_frontier.len() == self.evicted_count && (seq >= self.evicted_count || self.tiles.has_leaf(tree_size, seq)?)).then_some(()).ok_or_else(evicted_err)?;
    let (mut hashes, mut cache): (Vec<Blake3Hash>, ProofTileCache) = (Vec::new(), Default::default());
    build_inclusion_path_with(seq, 0, tree_size, &mut hashes, &mut |lo, hi| self.subtree_hash(lo, hi, &mut cache))?.ok_or_else(evicted_err)?;
    Ok(MerkleInclusionProof { leaf_index: seq, tree_size, hashes })
  }
  pub fn merkle_consistency_proof(&self, old_size: u64) -> Result<MerkleConsistencyProof, IntegrityError> {
    self.ensure_verified()?;
    let new_size = self.total_count();
    (old_size <= new_size).then_some(()).ok_or(IntegrityError::SequenceMismatch { index: self.entries.len(), expected: old_size, actual: new_size })?;
    let true = (old_size > 0 && old_size < new_size) else { return Ok(MerkleConsistencyProof { old_size, new_size, hashes: Vec::new() }) };
    let evicted_err = || IntegrityError::SequenceMismatch { index: 0, expected: old_size, actual: self.evicted_count };
    (self.evicted_frontier.len() == self.evicted_count).then_some(()).ok_or_else(evicted_err)?;
    let (mut hashes, mut cache): (Vec<Blake3Hash>, ProofTileCache) = (Vec::new(), Default::default());
    build_consistency_subproof_with(old_size, 0, new_size, true, &mut hashes, &mut |lo, hi| self.subtree_hash(lo, hi, &mut cache))?.ok_or_else(evicted_err)?;
    Ok(MerkleConsistencyProof { old_size, new_size, hashes })
  }
}
