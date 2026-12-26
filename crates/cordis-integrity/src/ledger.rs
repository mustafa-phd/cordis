//! Tamper-evident BLAKE3 hash-chained audit ledger with ML-DSA-65 checkpoints.

use std::collections::VecDeque;
use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::de::{self, Visitor};
use serde::{Deserialize, Serialize};

#[cfg(feature = "pqc")]
pub use crate::checkpoint::*;
use crate::codec::{WireReader, encode_postcard_bounded};
use crate::error::{IntegrityError, de_bounded_seq, map_encode_bounded_err, ser_err};
use crate::hash::{Blake3Hash, Blake3Hasher, blake3_hash, blake3_hash_postcard};
use crate::merkle::{MAX_MERKLE_PROOF_LEN, MerkleConsistencyProof, MerkleFrontier, MerkleInclusionProof, largest_power_of_two_less_than, merkle_empty_root, merkle_leaf_hash, merkle_node_hash};
use crate::tile::{MAX_TILE_LEVEL, MemoryLevels, MerkleTileStore, TILE_WIDTH, TileWrite, format_tile_path, merkle_complete_root};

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
impl LedgerLimits {
  fn normalized(self) -> Self {
    Self { max_entries: self.max_entries.max(1), ..self }
  }
}

fn de_bounded_kind<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
  struct KindVisitor;
  impl Visitor<'_> for KindVisitor {
    type Value = String;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      write!(f, "ledger entry kind string (max {DEFAULT_LEDGER_MAX_KIND_BYTES} bytes)")
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<String, E> {
      if v.len() > DEFAULT_LEDGER_MAX_KIND_BYTES {
        return Err(E::custom(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: DEFAULT_LEDGER_MAX_KIND_BYTES, actual: v.len() }));
      }
      Ok(v.to_owned())
    }
  }
  d.deserialize_str(KindVisitor)
}

fn de_bounded_peaks<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Blake3Hash>, D::Error> {
  de_bounded_seq::<Blake3Hash, D>(d, MAX_MERKLE_PROOF_LEN, "ledger evicted frontier peaks")
}

fn de_bounded_entries<'de, D: serde::Deserializer<'de>>(d: D) -> Result<VecDeque<LedgerEntry>, D::Error> {
  de_bounded_seq::<LedgerEntry, D>(d, DEFAULT_LEDGER_MAX_ENTRIES, "ledger entries").map(VecDeque::from)
}

#[inline]
fn check_anchor(evicted_count: u64, anchor: Blake3Hash, count: usize) -> Result<(), IntegrityError> {
  if evicted_count == 0 && anchor != Blake3Hash::ZERO {
    return Err(IntegrityError::BrokenLink { index: 0, expected: Blake3Hash::ZERO, actual: anchor });
  }
  if evicted_count > 0 && count == 0 {
    return Err(IntegrityError::SequenceMismatch { index: 0, expected: evicted_count, actual: 0 });
  }
  if evicted_count.checked_add(count as u64).is_none() {
    return Err(IntegrityError::SequenceMismatch { index: count, expected: u64::MAX, actual: evicted_count.saturating_add(count as u64) });
  }
  Ok(())
}

#[inline]
fn check_entry(expected: (usize, u64, Blake3Hash), seq: u64, prev: Blake3Hash, payload: Blake3Hash, kind: &str, entry_hash: Blake3Hash) -> Result<(), IntegrityError> {
  let (index, expected_seq, expected_prev) = expected;
  if seq != expected_seq {
    return Err(IntegrityError::SequenceMismatch { index, expected: expected_seq, actual: seq });
  }
  if prev != expected_prev {
    return Err(IntegrityError::BrokenLink { index, expected: expected_prev, actual: prev });
  }
  let hash = LedgerEntry::compute_entry_hash(seq, &prev, &payload, kind);
  if entry_hash != hash {
    return Err(IntegrityError::EntryHashMismatch { index, expected: hash, actual: entry_hash });
  }
  Ok(())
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
const MIN_ENTRY_WIRE_BYTES: usize = 98;

impl LedgerEntry {
  fn compute_entry_hash(seq: u64, prev: &Blake3Hash, payload: &Blake3Hash, kind: &str) -> Blake3Hash {
    const TINY_MAX: usize = 64;
    const FAST_MAX: usize = 256;
    const D_LEN: usize = LEDGER_DOMAIN.len();
    const OFF_SEQ: usize = D_LEN;
    const OFF_PREV: usize = OFF_SEQ + 8;
    const OFF_PAY: usize = OFF_PREV + 32;
    const OFF_KLEN: usize = OFF_PAY + 32;
    const PREFIX: usize = OFF_KLEN + 8;

    #[inline]
    fn hash_with_buf<const N: usize>(seq: u64, prev: &Blake3Hash, payload: &Blake3Hash, kb: &[u8]) -> Blake3Hash {
      let mut buf = [0u8; N];
      buf[..D_LEN].copy_from_slice(LEDGER_DOMAIN);
      buf[OFF_SEQ..OFF_PREV].copy_from_slice(&seq.to_le_bytes());
      buf[OFF_PREV..OFF_PAY].copy_from_slice(prev.as_bytes());
      buf[OFF_PAY..OFF_KLEN].copy_from_slice(payload.as_bytes());
      buf[OFF_KLEN..PREFIX].copy_from_slice(&(kb.len() as u64).to_le_bytes());
      buf[PREFIX..PREFIX + kb.len()].copy_from_slice(kb);
      blake3_hash(&buf[..PREFIX + kb.len()])
    }

    let kb = kind.as_bytes();
    if kb.len() <= TINY_MAX {
      return hash_with_buf::<{ PREFIX + TINY_MAX }>(seq, prev, payload, kb);
    }
    if kb.len() <= FAST_MAX {
      return hash_with_buf::<{ PREFIX + FAST_MAX }>(seq, prev, payload, kb);
    }
    let mut h = Blake3Hasher::new();
    h.update(LEDGER_DOMAIN).update(&seq.to_le_bytes()).update(prev.as_bytes()).update(payload.as_bytes()).update_len_prefixed(kb);
    h.finalize()
  }
}

#[derive(Deserialize)]
struct LedgerWire(u64, Blake3Hash, #[serde(deserialize_with = "de_bounded_peaks")] Vec<Blake3Hash>, #[serde(deserialize_with = "de_bounded_entries")] VecDeque<LedgerEntry>);

#[derive(Clone)]
struct ActiveTile {
  index: u64,
  hashes: Vec<Blake3Hash>,
}

enum LedgerTileStore {
  None,
  Memory(Box<MemoryLevels>),
  External { store: Arc<dyn MerkleTileStore>, active: Vec<Option<ActiveTile>> },
}

impl Clone for LedgerTileStore {
  fn clone(&self) -> Self {
    match self {
      Self::None => Self::None,
      Self::Memory(m) => Self::Memory(m.clone()),
      Self::External { store, active } => Self::External { store: Arc::clone(store), active: active.clone() },
    }
  }
}

struct ProofTileCache {
  last: Option<(u8, u64, Vec<Blake3Hash>)>,
}

impl ProofTileCache {
  #[inline]
  const fn new() -> Self {
    Self { last: None }
  }
}

impl LedgerTileStore {
  fn append_leaf(&mut self, seq: u64, mut cur: Blake3Hash) -> Result<(), IntegrityError> {
    match self {
      Self::None => Ok(()),
      Self::Memory(levels) => {
        levels.push_leaf_hash(cur);
        Ok(())
      }
      Self::External { store, active } => {
        let mut prepared: Vec<(u8, ActiveTile, bool)> = Vec::new();
        let mut level = 0u8;
        let prep_res: Result<(), IntegrityError> = (|| {
          while level <= MAX_TILE_LEVEL {
            let global_idx = seq >> (8 * u32::from(level));
            let tile_idx = global_idx >> 8;
            let off = (global_idx & 0xFF) as usize;
            let lvl = usize::from(level);
            let cached = active.get(lvl).and_then(Option::as_ref).is_some_and(|at| at.index == tile_idx && at.hashes.len() == off);
            let mut at = if cached
              && let Some(slot) = active.get_mut(lvl)
              && let Some(at) = slot.take()
            {
              at
            } else {
              let hashes = if off == 0 {
                Vec::with_capacity(TILE_WIDTH)
              } else {
                let mut loaded = store
                  .read_tile(level, tile_idx, off)?
                  .ok_or_else(|| IntegrityError::Io { path: format_tile_path("", level, tile_idx, off).unwrap_or_default(), message: "missing partial tile in attached tile store".into() })?;
                loaded.reserve(TILE_WIDTH.saturating_sub(loaded.len()));
                loaded
              };
              ActiveTile { index: tile_idx, hashes }
            };
            at.hashes.push(cur);
            let completed = at.hashes.len() == TILE_WIDTH;
            if completed {
              cur = merkle_complete_root(&at.hashes);
            }
            prepared.push((level, at, cached));
            if completed {
              level += 1;
            } else {
              break;
            }
          }
          Ok(())
        })();

        let write_res = prep_res.and_then(|()| {
          let batch: Vec<TileWrite<'_>> = prepared.iter().rev().map(|(lvl, at, _)| TileWrite { level: *lvl, index: at.index, hashes: &at.hashes }).collect();
          store.write_tiles(&batch)
        });

        match write_res {
          Ok(()) => {
            for (lvl_u8, at, _) in prepared {
              let lvl = usize::from(lvl_u8);
              if active.len() <= lvl {
                active.resize_with(lvl + 1, || None);
              }
              active[lvl] = if at.hashes.len() == TILE_WIDTH { None } else { Some(at) };
            }
            Ok(())
          }
          Err(err) => {
            for (lvl_u8, mut at, cached) in prepared {
              if cached {
                at.hashes.pop();
                let lvl = usize::from(lvl_u8);
                if let Some(slot) = active.get_mut(lvl) {
                  *slot = Some(at);
                }
              }
            }
            Err(err)
          }
        }
      }
    }
  }

  fn has_leaf(&self, tree_size: u64, seq: u64) -> bool {
    let tile_idx = seq >> 8;
    let tile_start = tile_idx << 8;
    if tile_start >= tree_size {
      return false;
    }
    let width = (tree_size - tile_start).min(TILE_WIDTH as u64) as usize;
    let needed = ((seq & 0xFF) as usize) + 1;
    if needed > width {
      return false;
    }
    match self {
      Self::None => false,
      Self::Memory(levels) => levels.read_slice(0, tile_idx, width).is_some(),
      Self::External { store, active } => {
        if let Some(Some(at)) = active.first()
          && at.index == tile_idx
          && at.hashes.len() >= needed
        {
          return true;
        }
        store.read_tile(0, tile_idx, width).ok().flatten().is_some()
      }
    }
  }

  fn complete_subtree_hash(&self, tree_size: u64, lo: u64, height: u32, cache: &mut ProofTileCache) -> Option<Blake3Hash> {
    let level = (height / 8) as u8;
    if level > MAX_TILE_LEVEL {
      return None;
    }
    let rem_h = height % 8;
    let count = 1usize << rem_h;
    let shift = 8 * u32::from(level);
    let global_idx = lo >> shift;
    let tile_idx = global_idx >> 8;
    let off = (global_idx & 0xFF) as usize;
    let level_total = tree_size >> shift;
    let tile_start = tile_idx << 8;
    if tile_start >= level_total {
      return None;
    }
    let width = (level_total - tile_start).min(TILE_WIDTH as u64) as usize;
    if off + count > width {
      return None;
    }
    match self {
      Self::None => None,
      Self::Memory(levels) => {
        let slice = levels.read_slice(level, tile_idx, width)?;
        Some(merkle_complete_root(&slice[off..off + count]))
      }
      Self::External { store, active } => {
        if let Some(Some(at)) = active.get(usize::from(level))
          && at.index == tile_idx
          && at.hashes.len() >= off + count
        {
          return Some(merkle_complete_root(&at.hashes[off..off + count]));
        }
        if let Some((cl, cidx, ref chashes)) = cache.last
          && cl == level
          && cidx == tile_idx
          && chashes.len() >= off + count
        {
          return Some(merkle_complete_root(&chashes[off..off + count]));
        }
        let hashes = store.read_tile(level, tile_idx, width).ok()??;
        let root = merkle_complete_root(hashes.get(off..off + count)?);
        cache.last = Some((level, tile_idx, hashes));
        Some(root)
      }
    }
  }

  fn subtree_hash(&self, tree_size: u64, mut pos: u64, hi: u64, cache: &mut ProofTileCache) -> Option<Blake3Hash> {
    let mut peaks = [Blake3Hash::ZERO; 64];
    let mut count = 0usize;
    while pos < hi {
      let rem = hi - pos;
      let h = 63 - rem.leading_zeros();
      let span = 1u64 << h;
      if (pos & (span - 1)) != 0 {
        return None;
      }
      peaks[count] = self.complete_subtree_hash(tree_size, pos, h, cache)?;
      count += 1;
      pos += span;
    }
    if count == 0 {
      return None;
    }
    let mut acc = peaks[count - 1];
    for i in (0..count - 1).rev() {
      acc = merkle_node_hash(&peaks[i], &acc);
    }
    Some(acc)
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
    Self {
      entries: self.entries.clone(),
      limits: self.limits,
      evicted_count: self.evicted_count,
      anchor_prev_hash: self.anchor_prev_hash,
      frontier: self.frontier.clone(),
      evicted_frontier: self.evicted_frontier.clone(),
      tiles: self.tiles.clone(),
      verified: AtomicBool::new(self.verified.load(Ordering::Acquire)),
    }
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
    let LedgerWire(evicted, anchor, evicted_peaks, entries) = LedgerWire::deserialize(d)?;
    Self::from_wire(evicted, anchor, evicted_peaks, entries, LedgerLimits::default()).map_err(de::Error::custom)
  }
}

impl IntegrityLedger {
  pub fn new() -> Self {
    Self::default()
  }
  pub fn with_max_entries(max_entries: usize) -> Self {
    Self::with_limits(LedgerLimits { max_entries: max_entries.clamp(1, DEFAULT_LEDGER_MAX_ENTRIES), ..LedgerLimits::default() })
  }
  pub fn with_limits(limits: LedgerLimits) -> Self {
    Self {
      entries: VecDeque::new(),
      limits: limits.normalized(),
      evicted_count: 0,
      anchor_prev_hash: Blake3Hash::ZERO,
      frontier: MerkleFrontier::new(),
      evicted_frontier: MerkleFrontier::new(),
      tiles: LedgerTileStore::None,
      verified: AtomicBool::new(true),
    }
  }
  /// Creates an empty ledger with an explicit opt-in in-memory Merkle tile store for historical proofs.
  pub fn with_memory_tile_store(limits: LedgerLimits) -> Self {
    Self {
      entries: VecDeque::new(),
      limits: limits.normalized(),
      evicted_count: 0,
      anchor_prev_hash: Blake3Hash::ZERO,
      frontier: MerkleFrontier::new(),
      evicted_frontier: MerkleFrontier::new(),
      tiles: LedgerTileStore::Memory(Box::default()),
      verified: AtomicBool::new(true),
    }
  }
  /// Creates an empty ledger backed by a pluggable [`MerkleTileStore`] (such as `PosixTileStore`).
  pub fn with_tile_store(limits: LedgerLimits, store: Arc<dyn MerkleTileStore>) -> Self {
    Self {
      entries: VecDeque::new(),
      limits: limits.normalized(),
      evicted_count: 0,
      anchor_prev_hash: Blake3Hash::ZERO,
      frontier: MerkleFrontier::new(),
      evicted_frontier: MerkleFrontier::new(),
      tiles: LedgerTileStore::External { store, active: Vec::new() },
      verified: AtomicBool::new(true),
    }
  }
  /// Attaches an existing [`MerkleTileStore`] (e.g. a persisted `PosixTileStore`) after deserialization,
  /// verifying that the store's Merkle root at `self.total_count()` matches `self.merkle_root()`.
  pub fn attach_tile_store(&mut self, store: Arc<dyn MerkleTileStore>) -> Result<(), IntegrityError> {
    let total = self.total_count();
    let candidate = LedgerTileStore::External { store, active: Vec::new() };
    if total > 0 {
      let mut cache = ProofTileCache::new();
      let actual = candidate.subtree_hash(total, 0, total, &mut cache).ok_or(IntegrityError::SequenceMismatch { index: self.entries.len(), expected: total, actual: 0 })?;
      let expected = self.merkle_root();
      if actual != expected {
        return Err(IntegrityError::DigestMismatch { label: "attached tile store merkle root".into(), expected, actual });
      }
    }
    self.tiles = candidate;
    Ok(())
  }
  /// Builder-style variant of [`Self::attach_tile_store`].
  pub fn with_attached_tile_store(mut self, store: Arc<dyn MerkleTileStore>) -> Result<Self, IntegrityError> {
    self.attach_tile_store(store)?;
    Ok(self)
  }
  /// Decodes and verifies a postcard ledger and attaches an existing [`MerkleTileStore`].
  pub fn from_postcard_verified_with_tile_store(bytes: &[u8], limits: LedgerLimits, store: Arc<dyn MerkleTileStore>) -> Result<Self, IntegrityError> {
    Self::from_postcard_verified_with_limits(bytes, limits)?.with_attached_tile_store(store)
  }
  fn from_wire(evicted_count: u64, anchor_prev_hash: Blake3Hash, evicted_peaks: Vec<Blake3Hash>, entries: VecDeque<LedgerEntry>, limits: LedgerLimits) -> Result<Self, IntegrityError> {
    let evicted_frontier = MerkleFrontier::from_parts(evicted_count, evicted_peaks)?;
    let mut frontier = evicted_frontier.clone();
    if evicted_count.checked_add(entries.len() as u64).is_some() {
      for e in &entries {
        frontier.push_leaf_hash(merkle_leaf_hash(&e.entry_hash));
      }
    }
    Ok(Self { entries, limits: limits.normalized(), evicted_count, anchor_prev_hash, frontier, evicted_frontier, tiles: LedgerTileStore::None, verified: AtomicBool::new(false) })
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
  /// Returns the RFC-9162 BLAKE3 Merkle tree root over the ledger frontier.
  pub fn merkle_root(&self) -> Blake3Hash {
    self.frontier.root()
  }
  /// Returns the RFC-9162 BLAKE3 Merkle tree root at `entry_count`, or `None` if `entry_count`
  /// exceeds `total_count()` or cannot be reconstructed from the retained entries and evicted frontier.
  pub fn merkle_root_at(&self, entry_count: u64) -> Option<Blake3Hash> {
    if entry_count == 0 {
      return Some(merkle_empty_root());
    }
    if entry_count == self.total_count() {
      return Some(self.merkle_root());
    }
    let mut cache = ProofTileCache::new();
    self.subtree_hash(0, entry_count, &mut cache)
  }
  /// Returns the ledger head hash at `entry_count`, or `None` if `entry_count` was evicted
  /// (`< evicted_count()`) or exceeds `total_count()`.
  pub fn head_at(&self, entry_count: u64) -> Option<Blake3Hash> {
    if entry_count < self.evicted_count || entry_count > self.total_count() {
      return None;
    }
    if entry_count == self.evicted_count { Some(self.anchor_prev_hash) } else { self.get(entry_count - 1).map(|e| e.entry_hash) }
  }
  pub fn get(&self, seq: u64) -> Option<&LedgerEntry> {
    seq.checked_sub(self.evicted_count).and_then(|off| usize::try_from(off).ok()).and_then(|i| self.entries.get(i))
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
    if kind.len() > self.limits.max_kind_bytes {
      return Err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: self.limits.max_kind_bytes, actual: kind.len() });
    }
    Ok(())
  }

  pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
    if self.entries.len() > self.limits.max_entries {
      return Err(IntegrityError::LimitExceeded { kind: "ledger entries", limit: self.limits.max_entries, actual: self.entries.len() });
    }
    let (s1, s2) = self.entries.as_slices();
    for entry in s1.iter().chain(s2.iter()) {
      self.check_kind(&entry.kind)?;
    }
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
    let limits = limits.normalized();
    if bytes.len() > limits.max_bytes {
      return Err(IntegrityError::LimitExceeded { kind: "ledger bytes", limit: limits.max_bytes, actual: bytes.len() });
    }
    let mut r = WireReader::new(bytes, "ledger");
    let evicted_count = r.read_varint_u64()?;
    let anchor_prev_hash = r.read_hash()?;
    if evicted_count == 0 && anchor_prev_hash != Blake3Hash::ZERO {
      return Err(IntegrityError::BrokenLink { index: 0, expected: Blake3Hash::ZERO, actual: anchor_prev_hash });
    }
    let peaks_len = r.read_usize()?;
    if peaks_len > MAX_MERKLE_PROOF_LEN {
      return Err(IntegrityError::LimitExceeded { kind: "ledger evicted frontier peaks", limit: MAX_MERKLE_PROOF_LEN, actual: peaks_len });
    }
    let expected_peaks = evicted_count.count_ones() as usize;
    if peaks_len != expected_peaks {
      return Err(IntegrityError::Serialization(format!("merkle frontier peak count mismatch: expected {expected_peaks} for size {evicted_count}, got {peaks_len}")));
    }
    let mut evicted_peaks = Vec::with_capacity(peaks_len);
    for _ in 0..peaks_len {
      evicted_peaks.push(r.read_hash()?);
    }
    let evicted_frontier = MerkleFrontier::from_parts(evicted_count, evicted_peaks)?;
    let count = r.read_usize()?;
    if count > limits.max_entries {
      return Err(IntegrityError::LimitExceeded { kind: "ledger entries", limit: limits.max_entries, actual: count });
    }
    check_anchor(evicted_count, anchor_prev_hash, count)?;
    let max_possible = r.remaining().len() / MIN_ENTRY_WIRE_BYTES;
    let mut entries = VecDeque::new();
    let mut frontier = evicted_frontier.clone();
    let mut prev = anchor_prev_hash;
    for index in 0..count {
      let seq = r.read_varint_u64()?;
      let prev_hash = r.read_hash()?;
      let payload_hash = r.read_hash()?;
      let kind_len = r.read_usize()?;
      if kind_len > limits.max_kind_bytes {
        return Err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: limits.max_kind_bytes, actual: kind_len });
      }
      let kind_bytes = r.read_bytes(kind_len)?;
      let kind_str = core::str::from_utf8(kind_bytes).map_err(|e| ser_err(format!("failed to decode ledger: invalid UTF-8: {e}")))?;
      let entry_hash = r.read_hash()?;
      let expected_seq = evicted_count.checked_add(index as u64).ok_or(IntegrityError::SequenceMismatch { index, expected: u64::MAX, actual: evicted_count.saturating_add(index as u64) })?;
      check_entry((index, expected_seq, prev), seq, prev_hash, payload_hash, kind_str, entry_hash)?;
      prev = entry_hash;
      frontier.push_leaf_hash(merkle_leaf_hash(&entry_hash));
      if index == 0 && count > 1 {
        entries.reserve(count.min(max_possible));
      }
      entries.push_back(LedgerEntry { seq, prev_hash, payload_hash, kind: kind_str.to_owned(), entry_hash });
    }
    r.finish()?;
    Ok(Self { entries, limits, evicted_count, anchor_prev_hash, frontier, evicted_frontier, tiles: LedgerTileStore::None, verified: AtomicBool::new(true) })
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
    let seq = self.evicted_count.checked_add(self.entries.len() as u64).filter(|&n| n < u64::MAX).ok_or(IntegrityError::SequenceMismatch {
      index: self.entries.len(),
      expected: u64::MAX,
      actual: self.total_count(),
    })?;
    let prev_hash = self.head();
    let entry_hash = LedgerEntry::compute_entry_hash(seq, &prev_hash, &payload_hash, &kind);
    let leaf_hash = merkle_leaf_hash(&entry_hash);
    if self.entries.len() >= self.limits.max_entries && self.evicted_count.checked_add(1).is_none() {
      return Err(IntegrityError::SequenceMismatch { index: self.entries.len(), expected: u64::MAX, actual: self.total_count() });
    }
    self.tiles.append_leaf(seq, leaf_hash)?;
    if self.entries.len() >= self.limits.max_entries
      && let Some(evicted) = self.entries.pop_front()
    {
      if self.evicted_frontier.len() == self.evicted_count {
        self.evicted_frontier.push(&evicted.entry_hash);
      }
      self.evicted_count += 1;
      self.anchor_prev_hash = evicted.entry_hash;
    }
    let idx = self.entries.len();
    self.entries.push_back(LedgerEntry { seq, prev_hash, payload_hash, kind, entry_hash });
    self.frontier.push_leaf_hash(leaf_hash);
    Ok(&self.entries[idx])
  }

  pub fn verify(&self) -> Result<(), IntegrityError> {
    check_anchor(self.evicted_count, self.anchor_prev_hash, self.entries.len())?;
    let mut prev = self.anchor_prev_hash;
    let mut index = 0usize;
    let (s1, s2) = self.entries.as_slices();
    for slice in [s1, s2] {
      for e in slice {
        let expected_seq =
          self.evicted_count.checked_add(index as u64).ok_or(IntegrityError::SequenceMismatch { index, expected: u64::MAX, actual: self.evicted_count.saturating_add(index as u64) })?;
        check_entry((index, expected_seq, prev), e.seq, e.prev_hash, e.payload_hash, &e.kind, e.entry_hash)?;
        prev = e.entry_hash;
        index += 1;
      }
    }
    self.verified.store(true, Ordering::Release);
    Ok(())
  }

  pub(crate) fn ensure_verified(&self) -> Result<(), IntegrityError> {
    if self.verified.load(Ordering::Acquire) { Ok(()) } else { self.verify() }
  }

  /// Verifies that this ledger is a valid append-only extension of the pinned prefix
  /// `(entry_count, head_hash)`, rejecting rollback, truncation/eviction past `entry_count`,
  /// or diverging prefix hashes (forks).
  pub fn verify_prefix(&self, entry_count: u64, head_hash: &Blake3Hash) -> Result<(), IntegrityError> {
    self.ensure_verified()?;
    let total = self.total_count();
    if total < entry_count {
      return Err(IntegrityError::SequenceMismatch { index: self.entries.len(), expected: entry_count, actual: total });
    }
    if entry_count < self.evicted_count {
      return Err(IntegrityError::SequenceMismatch { index: 0, expected: entry_count, actual: self.evicted_count });
    }
    let actual = self.head_at(entry_count).ok_or(IntegrityError::SequenceMismatch { index: 0, expected: entry_count, actual: self.evicted_count })?;
    if actual != *head_hash {
      return Err(IntegrityError::DigestMismatch { label: "ledger checkpoint continuity".into(), expected: *head_hash, actual });
    }
    Ok(())
  }

  fn tile_subtree_hash(&self, pos: u64, hi: u64, cache: &mut ProofTileCache) -> Option<Blake3Hash> {
    self.tiles.subtree_hash(self.total_count(), pos, hi, cache)
  }

  fn subtree_hash(&self, lo: u64, hi: u64, cache: &mut ProofTileCache) -> Option<Blake3Hash> {
    if lo >= hi || hi > self.total_count() {
      return None;
    }
    if self.frontier.len() == self.total_count()
      && let Some(h) = self.frontier.subtree_hash(lo, hi)
    {
      return Some(h);
    }
    if hi <= self.evicted_count {
      if let Some(h) = self.evicted_frontier.subtree_hash(lo, hi) {
        return Some(h);
      }
      if let Some(h) = self.tile_subtree_hash(lo, hi, cache) {
        return Some(h);
      }
      if hi - lo <= 1 {
        return None;
      }
    }
    if lo >= self.evicted_count {
      let start = usize::try_from(lo - self.evicted_count).ok()?;
      let end = usize::try_from(hi - self.evicted_count).ok()?;
      let (s1, s2) = self.entries.as_slices();
      let first = &s1[start.min(s1.len())..end.min(s1.len())];
      let second = &s2[start.saturating_sub(s1.len())..end.saturating_sub(s1.len())];
      let mut stack = [Blake3Hash::ZERO; 64];
      let mut depth = 0usize;
      for (offset, e) in first.iter().chain(second.iter()).enumerate() {
        let mut cur = merkle_leaf_hash(&e.entry_hash);
        let mut s = offset as u64;
        while (s & 1) == 1 {
          depth -= 1;
          cur = merkle_node_hash(&stack[depth], &cur);
          s >>= 1;
        }
        stack[depth] = cur;
        depth += 1;
      }
      let mut acc = stack[depth - 1];
      while depth > 1 {
        depth -= 1;
        acc = merkle_node_hash(&stack[depth - 1], &acc);
      }
      return Some(acc);
    }
    let mid = lo + largest_power_of_two_less_than(hi - lo);
    Some(merkle_node_hash(&self.subtree_hash(lo, mid, cache)?, &self.subtree_hash(mid, hi, cache)?))
  }

  fn build_inclusion_path(&self, target: u64, lo: u64, hi: u64, out: &mut Vec<Blake3Hash>, cache: &mut ProofTileCache) -> Option<()> {
    let len = hi - lo;
    if len <= 1 {
      return Some(());
    }
    let mid = lo + largest_power_of_two_less_than(len);
    if target < mid {
      self.build_inclusion_path(target, lo, mid, out, cache)?;
      out.push(self.subtree_hash(mid, hi, cache)?);
    } else {
      self.build_inclusion_path(target, mid, hi, out, cache)?;
      out.push(self.subtree_hash(lo, mid, cache)?);
    }
    Some(())
  }

  fn build_consistency_subproof(&self, m: u64, lo: u64, hi: u64, complete: bool, out: &mut Vec<Blake3Hash>, cache: &mut ProofTileCache) -> Option<()> {
    let n = hi - lo;
    if m == n {
      if !complete {
        out.push(self.subtree_hash(lo, hi, cache)?);
      }
      return Some(());
    }
    let k = largest_power_of_two_less_than(n);
    let mid = lo + k;
    if m <= k {
      self.build_consistency_subproof(m, lo, mid, complete, out, cache)?;
      out.push(self.subtree_hash(mid, hi, cache)?);
    } else {
      self.build_consistency_subproof(m - k, mid, hi, false, out, cache)?;
      out.push(self.subtree_hash(lo, mid, cache)?);
    }
    Some(())
  }

  /// Generates an O(log N) RFC-9162 Merkle inclusion proof for entry `seq` (including evicted
  /// historical entries when the configured tile store holds historical tiles).
  pub fn merkle_inclusion_proof(&self, seq: u64) -> Result<MerkleInclusionProof, IntegrityError> {
    self.ensure_verified()?;
    let tree_size = self.total_count();
    if seq >= tree_size {
      return Err(IntegrityError::SequenceMismatch { index: self.entries.len(), expected: tree_size, actual: seq });
    }
    if self.evicted_frontier.len() != self.evicted_count || (seq < self.evicted_count && !self.tiles.has_leaf(tree_size, seq)) {
      return Err(IntegrityError::SequenceMismatch { index: 0, expected: seq, actual: self.evicted_count });
    }
    let mut hashes = Vec::new();
    let mut cache = ProofTileCache::new();
    self.build_inclusion_path(seq, 0, tree_size, &mut hashes, &mut cache).ok_or(IntegrityError::SequenceMismatch { index: 0, expected: seq, actual: self.evicted_count })?;
    Ok(MerkleInclusionProof { leaf_index: seq, tree_size, hashes })
  }

  /// Generates an O(log N) RFC-9162 Merkle consistency proof from `old_size` to `self.total_count()`.
  pub fn merkle_consistency_proof(&self, old_size: u64) -> Result<MerkleConsistencyProof, IntegrityError> {
    self.ensure_verified()?;
    let new_size = self.total_count();
    if old_size > new_size {
      return Err(IntegrityError::SequenceMismatch { index: self.entries.len(), expected: old_size, actual: new_size });
    }
    if old_size == 0 || old_size == new_size {
      return Ok(MerkleConsistencyProof { old_size, new_size, hashes: Vec::new() });
    }
    if self.evicted_frontier.len() != self.evicted_count {
      return Err(IntegrityError::SequenceMismatch { index: 0, expected: old_size, actual: self.evicted_count });
    }
    let mut hashes = Vec::new();
    let mut cache = ProofTileCache::new();
    self.build_consistency_subproof(old_size, 0, new_size, true, &mut hashes, &mut cache).ok_or(IntegrityError::SequenceMismatch { index: 0, expected: old_size, actual: self.evicted_count })?;
    Ok(MerkleConsistencyProof { old_size, new_size, hashes })
  }
}
