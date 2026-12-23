//! Tamper-evident BLAKE3 hash-chained audit ledger with an indexed RFC 6962
//! binary BLAKE3 Merkle tree and ML-DSA-65 checkpoints.

use std::cell::Cell;
use std::collections::VecDeque;
use std::fmt;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use crate::codec::{decode_postcard, encode_postcard};
use serde::de::DeserializeSeed;
use serde::{Deserialize, Serialize};

use crate::{Blake3Hash, Blake3Hasher, IntegrityError, blake3_hash, blake3_hash_postcard, ser_err};

pub const DEFAULT_LEDGER_MAX_ENTRIES: usize = 65_536;
const LEDGER_DOMAIN: &[u8] = b"cordis:integrity:ledger:v1\0";
const MERKLE_LEAF_PREFIX: u8 = 0x00;
const MERKLE_NODE_PREFIX: u8 = 0x01;

#[inline]
pub fn merkle_empty_hash() -> Blake3Hash {
  blake3_hash(b"")
}

#[inline]
pub fn merkle_leaf_hash(entry_hash: &Blake3Hash) -> Blake3Hash {
  let mut h = Blake3Hasher::new();
  h.update(&[MERKLE_LEAF_PREFIX]).update(entry_hash.as_bytes());
  h.finalize()
}

#[inline]
pub fn merkle_node_hash(left: &Blake3Hash, right: &Blake3Hash) -> Blake3Hash {
  let mut h = Blake3Hasher::new();
  h.update(&[MERKLE_NODE_PREFIX]).update(left.as_bytes()).update(right.as_bytes());
  h.finalize()
}

#[inline]
fn largest_pow2_lt(n: u64) -> u64 {
  debug_assert!(n >= 2);
  1u64 << (63 - (n - 1).leading_zeros())
}

fn fold_peak(peaks: &mut Vec<(u8, Blake3Hash)>, leaf: Blake3Hash) {
  let mut level = 0u8;
  let mut hash = leaf;
  while let Some(&(top_level, top_hash)) = peaks.last() {
    if top_level != level {
      break;
    }
    peaks.pop();
    hash = merkle_node_hash(&top_hash, &hash);
    level += 1;
  }
  peaks.push((level, hash));
}

fn fold_peaks_to_root(peaks: &[(u8, Blake3Hash)]) -> Blake3Hash {
  let mut iter = peaks.iter().rev();
  let Some(&(_, mut acc)) = iter.next() else {
    return merkle_empty_hash();
  };
  for &(_, left) in iter {
    acc = merkle_node_hash(&left, &acc);
  }
  acc
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleInclusionProof {
  pub leaf_index: u64,
  pub tree_size: u64,
  pub audit_path: Vec<Blake3Hash>,
}

impl MerkleInclusionProof {
  pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
    encode_postcard(self).map_err(ser_err)
  }

  pub fn from_postcard(bytes: &[u8]) -> Result<Self, IntegrityError> {
    decode_postcard(bytes).map_err(|e| match e {
      postcard::Error::DeserializeBadEncoding => IntegrityError::Serialization("unexpected trailing or malformed bytes after merkle inclusion proof".into()),
      other => ser_err(other),
    })
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleConsistencyProof {
  pub old_size: u64,
  pub new_size: u64,
  pub proof_nodes: Vec<Blake3Hash>,
}

impl MerkleConsistencyProof {
  pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
    encode_postcard(self).map_err(ser_err)
  }

  pub fn from_postcard(bytes: &[u8]) -> Result<Self, IntegrityError> {
    decode_postcard(bytes).map_err(|e| match e {
      postcard::Error::DeserializeBadEncoding => IntegrityError::Serialization("unexpected trailing or malformed bytes after merkle consistency proof".into()),
      other => ser_err(other),
    })
  }
}

pub fn verify_inclusion_proof(proof: &MerkleInclusionProof, entry_hash: &Blake3Hash, expected_root: &Blake3Hash) -> Result<(), IntegrityError> {
  if proof.tree_size == 0 || proof.leaf_index >= proof.tree_size {
    return Err(IntegrityError::InvalidMerkleProof(format!("leaf index {} out of range for tree size {}", proof.leaf_index, proof.tree_size)));
  }
  let mut fn_idx = proof.leaf_index;
  let mut sn = proof.tree_size - 1;
  let mut r = merkle_leaf_hash(entry_hash);
  for &p in &proof.audit_path {
    if sn == 0 {
      return Err(IntegrityError::InvalidMerkleProof("inclusion proof has extra sibling hashes".into()));
    }
    if (fn_idx & 1) == 1 || fn_idx == sn {
      r = merkle_node_hash(&p, &r);
      while (fn_idx & 1) == 0 && fn_idx != 0 {
        fn_idx >>= 1;
        sn >>= 1;
      }
    } else {
      r = merkle_node_hash(&r, &p);
    }
    fn_idx >>= 1;
    sn >>= 1;
  }
  if sn != 0 {
    return Err(IntegrityError::InvalidMerkleProof("inclusion proof is incomplete".into()));
  }
  if r != *expected_root {
    return Err(IntegrityError::DigestMismatch { label: "merkle inclusion root".into(), expected: *expected_root, actual: r });
  }
  Ok(())
}

pub fn verify_consistency_proof(proof: &MerkleConsistencyProof, old_root: &Blake3Hash, new_root: &Blake3Hash) -> Result<(), IntegrityError> {
  if proof.old_size > proof.new_size {
    return Err(IntegrityError::InvalidMerkleProof(format!("old_size {} exceeds new_size {}", proof.old_size, proof.new_size)));
  }
  if proof.old_size == 0 {
    if !proof.proof_nodes.is_empty() {
      return Err(IntegrityError::InvalidMerkleProof("non-empty consistency proof for empty old tree".into()));
    }
    let empty = merkle_empty_hash();
    if *old_root != empty {
      return Err(IntegrityError::DigestMismatch { label: "merkle consistency old root".into(), expected: empty, actual: *old_root });
    }
    if proof.new_size == 0 && *new_root != empty {
      return Err(IntegrityError::DigestMismatch { label: "merkle consistency new root".into(), expected: empty, actual: *new_root });
    }
    return Ok(());
  }
  if proof.old_size == proof.new_size {
    if !proof.proof_nodes.is_empty() {
      return Err(IntegrityError::InvalidMerkleProof("non-empty consistency proof for equal tree sizes".into()));
    }
    if old_root != new_root {
      return Err(IntegrityError::DigestMismatch { label: "merkle consistency root".into(), expected: *old_root, actual: *new_root });
    }
    return Ok(());
  }
  if proof.proof_nodes.is_empty() {
    return Err(IntegrityError::InvalidMerkleProof("empty consistency proof for distinct tree sizes".into()));
  }
  let mut fn_idx = proof.old_size - 1;
  let mut sn = proof.new_size - 1;
  let (mut fr, mut sr, nodes) = if proof.old_size.is_power_of_two() { (*old_root, *old_root, &proof.proof_nodes[..]) } else { (proof.proof_nodes[0], proof.proof_nodes[0], &proof.proof_nodes[1..]) };
  while (fn_idx & 1) == 1 {
    fn_idx >>= 1;
    sn >>= 1;
  }
  for &c in nodes {
    if sn == 0 {
      return Err(IntegrityError::InvalidMerkleProof("consistency proof has extra nodes".into()));
    }
    if (fn_idx & 1) == 1 || fn_idx == sn {
      fr = merkle_node_hash(&c, &fr);
      sr = merkle_node_hash(&c, &sr);
      while (fn_idx & 1) == 0 && fn_idx != 0 {
        fn_idx >>= 1;
        sn >>= 1;
      }
    } else {
      sr = merkle_node_hash(&sr, &c);
    }
    fn_idx >>= 1;
    sn >>= 1;
  }
  if sn != 0 {
    return Err(IntegrityError::InvalidMerkleProof("consistency proof is incomplete".into()));
  }
  if fr != *old_root {
    return Err(IntegrityError::DigestMismatch { label: "merkle consistency old root".into(), expected: *old_root, actual: fr });
  }
  if sr != *new_root {
    return Err(IntegrityError::DigestMismatch { label: "merkle consistency new root".into(), expected: *new_root, actual: sr });
  }
  Ok(())
}

#[derive(Clone, Debug)]
struct MerkleTree {
  levels: Vec<VecDeque<Blake3Hash>>,
  evicted_peaks: Option<Vec<(u8, Blake3Hash)>>,
  evicted_count: u64,
  total_count: u64,
  root: Blake3Hash,
}

impl MerkleTree {
  fn new() -> Self {
    Self { levels: Vec::new(), evicted_peaks: Some(Vec::new()), evicted_count: 0, total_count: 0, root: merkle_empty_hash() }
  }

  fn from_evicted_peaks(evicted_count: u64, peaks: Option<Vec<Blake3Hash>>) -> Self {
    let evicted_peaks = match peaks {
      Some(hashes) => {
        let mut leveled = Vec::with_capacity(hashes.len());
        let mut iter = hashes.into_iter();
        for bit in (0..64u8).rev() {
          if ((evicted_count >> bit) & 1) == 1
            && let Some(h) = iter.next()
          {
            leveled.push((bit, h));
          }
        }
        Some(leveled)
      }
      None if evicted_count == 0 => Some(Vec::new()),
      None => None,
    };
    let root = evicted_peaks.as_deref().map_or(Blake3Hash::ZERO, fold_peaks_to_root);
    Self { levels: Vec::new(), evicted_peaks, evicted_count, total_count: evicted_count, root }
  }

  fn has_evicted_prefix(&self) -> bool {
    self.evicted_peaks.is_some()
  }

  fn evicted_peak_hashes(&self) -> Option<Vec<Blake3Hash>> {
    self.evicted_peaks.as_ref().map(|p| p.iter().map(|&(_, h)| h).collect())
  }

  fn evicted_peaks(&self) -> Option<&[(u8, Blake3Hash)]> {
    self.evicted_peaks.as_deref()
  }

  fn root(&self) -> Blake3Hash {
    self.root
  }

  fn complete_node(&self, level: u8, idx: u64) -> Result<Blake3Hash, IntegrityError> {
    let lvl = level as usize;
    let base = self.evicted_count >> level;
    if lvl < self.levels.len()
      && idx >= base
      && let Ok(off) = usize::try_from(idx - base)
      && let Some(&h) = self.levels[lvl].get(off)
    {
      return Ok(h);
    }
    if let Some(peaks) = &self.evicted_peaks
      && ((self.evicted_count >> level) & 1) == 1
      && idx == (self.evicted_count >> level) - 1
      && let Some(&(_, h)) = peaks.iter().find(|&&(l, _)| l == level)
    {
      return Ok(h);
    }
    Err(IntegrityError::MerkleProofUnavailable(format!("subtree node (level={level}, index={idx}) is unavailable (evicted_count={})", self.evicted_count)))
  }

  fn sub_root(&self, start: u64, end: u64) -> Result<Blake3Hash, IntegrityError> {
    if start == end {
      return Ok(merkle_empty_hash());
    }
    let mut cursor = end;
    let mut rem = end - start;
    let mut acc: Option<Blake3Hash> = None;
    while rem > 0 {
      let level = rem.trailing_zeros() as u8;
      let step = 1u64 << level;
      cursor -= step;
      let node = self.complete_node(level, cursor >> level)?;
      acc = Some(match acc {
        None => node,
        Some(right) => merkle_node_hash(&node, &right),
      });
      rem -= step;
    }
    Ok(acc.unwrap_or_else(merkle_empty_hash))
  }

  fn push(&mut self, entry_hash: &Blake3Hash) {
    let seq = self.total_count;
    let new_total = seq.saturating_add(1);
    self.total_count = new_total;
    if self.evicted_peaks.is_none() {
      return;
    }
    if self.levels.is_empty() {
      self.levels.push(VecDeque::new());
    }
    self.levels[0].push_back(merkle_leaf_hash(entry_hash));
    let completed = new_total.trailing_zeros() as usize;
    for h in 1..=completed {
      let idx = seq >> h;
      let left = self.complete_node((h - 1) as u8, idx * 2).expect("left child must exist");
      let right = self.complete_node((h - 1) as u8, idx * 2 + 1).expect("right child must exist");
      let parent = merkle_node_hash(&left, &right);
      if self.levels.len() <= h {
        self.levels.resize_with(h + 1, VecDeque::new);
      }
      self.levels[h].push_back(parent);
    }
    self.root = self.sub_root(0, self.total_count).unwrap_or(Blake3Hash::ZERO);
  }

  fn evict_oldest(&mut self) {
    let new_evicted = self.evicted_count.saturating_add(1);
    if self.evicted_peaks.is_none() {
      self.evicted_count = new_evicted;
      return;
    }
    if let Some(leaf) = self.levels.first_mut().and_then(VecDeque::pop_front)
      && let Some(peaks) = &mut self.evicted_peaks
    {
      fold_peak(peaks, leaf);
    }
    let dropped_levels = new_evicted.trailing_zeros() as usize;
    for h in 1..=dropped_levels {
      if let Some(lvl) = self.levels.get_mut(h) {
        let _ = lvl.pop_front();
      }
    }
    self.evicted_count = new_evicted;
  }

  fn audit_path(&self, m: u64, start: u64, end: u64, out: &mut Vec<Blake3Hash>) -> Result<(), IntegrityError> {
    let n = end - start;
    if n <= 1 {
      return Ok(());
    }
    let k = largest_pow2_lt(n);
    if m < k {
      self.audit_path(m, start, start + k, out)?;
      out.push(self.sub_root(start + k, end)?);
    } else {
      self.audit_path(m - k, start + k, end, out)?;
      out.push(self.sub_root(start, start + k)?);
    }
    Ok(())
  }

  fn consistency_subproof(&self, m: u64, start: u64, end: u64, complete: bool, out: &mut Vec<Blake3Hash>) -> Result<(), IntegrityError> {
    let n = end - start;
    if m == n {
      if !complete {
        out.push(self.sub_root(start, end)?);
      }
      return Ok(());
    }
    let k = largest_pow2_lt(n);
    if m <= k {
      self.consistency_subproof(m, start, start + k, complete, out)?;
      out.push(self.sub_root(start + k, end)?);
    } else {
      self.consistency_subproof(m - k, start + k, end, false, out)?;
      out.push(self.sub_root(start, start + k)?);
    }
    Ok(())
  }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerEntry {
  pub seq: u64,
  pub prev_hash: Blake3Hash,
  pub payload_hash: Blake3Hash,
  pub kind: String,
  pub entry_hash: Blake3Hash,
}

impl LedgerEntry {
  fn compute_entry_hash(seq: u64, prev: &Blake3Hash, payload: &Blake3Hash, kind: &str) -> Blake3Hash {
    let mut h = Blake3Hasher::new();
    h.update(LEDGER_DOMAIN).update(&seq.to_le_bytes()).update(prev.as_bytes()).update(payload.as_bytes()).update_len_prefixed(kind.as_bytes());
    h.finalize()
  }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LedgerDecodeLimits {
  pub max_bytes: usize,
  pub max_entries: usize,
  pub max_kind_bytes: usize,
}

impl LedgerDecodeLimits {
  pub const DEFAULT_MAX_BYTES: usize = 16 * 1024 * 1024;
  pub const DEFAULT_MAX_ENTRIES: usize = DEFAULT_LEDGER_MAX_ENTRIES;
  pub const DEFAULT_MAX_KIND_BYTES: usize = 1024;
}

impl Default for LedgerDecodeLimits {
  fn default() -> Self {
    Self { max_bytes: Self::DEFAULT_MAX_BYTES, max_entries: Self::DEFAULT_MAX_ENTRIES, max_kind_bytes: Self::DEFAULT_MAX_KIND_BYTES }
  }
}

struct LedgerWire {
  evicted_count: u64,
  anchor_prev_hash: Blake3Hash,
  entries: VecDeque<LedgerEntry>,
}

struct BoundedStringSeed<'a> {
  max_bytes: usize,
  limit_err: &'a Cell<Option<IntegrityError>>,
}

impl<'de> DeserializeSeed<'de> for BoundedStringSeed<'_> {
  type Value = String;

  fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
    struct Visitor<'a> {
      max_bytes: usize,
      limit_err: &'a Cell<Option<IntegrityError>>,
    }

    impl serde::de::Visitor<'_> for Visitor<'_> {
      type Value = String;

      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a string of at most {} bytes", self.max_bytes)
      }

      fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<Self::Value, E> {
        if v.len() > self.max_bytes {
          self.limit_err.set(Some(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: self.max_bytes, actual: v.len() }));
          return Err(E::custom("ledger entry kind bytes limit exceeded"));
        }
        Ok(v.to_owned())
      }

      fn visit_string<E: serde::de::Error>(self, v: String) -> Result<Self::Value, E> {
        if v.len() > self.max_bytes {
          self.limit_err.set(Some(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: self.max_bytes, actual: v.len() }));
          return Err(E::custom("ledger entry kind bytes limit exceeded"));
        }
        Ok(v)
      }
    }

    d.deserialize_str(Visitor { max_bytes: self.max_bytes, limit_err: self.limit_err })
  }
}

struct BoundedEntrySeed<'a> {
  max_kind_bytes: usize,
  limit_err: &'a Cell<Option<IntegrityError>>,
}

impl<'de> DeserializeSeed<'de> for BoundedEntrySeed<'_> {
  type Value = LedgerEntry;

  fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
    struct Visitor<'a> {
      max_kind_bytes: usize,
      limit_err: &'a Cell<Option<IntegrityError>>,
    }

    impl<'de> serde::de::Visitor<'de> for Visitor<'_> {
      type Value = LedgerEntry;

      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a LedgerEntry")
      }

      fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let seq_num: u64 = seq.next_element()?.ok_or_else(|| serde::de::Error::invalid_length(0, &self))?;
        let prev_hash: Blake3Hash = seq.next_element()?.ok_or_else(|| serde::de::Error::invalid_length(1, &self))?;
        let payload_hash: Blake3Hash = seq.next_element()?.ok_or_else(|| serde::de::Error::invalid_length(2, &self))?;
        let kind: String = seq.next_element_seed(BoundedStringSeed { max_bytes: self.max_kind_bytes, limit_err: self.limit_err })?.ok_or_else(|| serde::de::Error::invalid_length(3, &self))?;
        let entry_hash: Blake3Hash = seq.next_element()?.ok_or_else(|| serde::de::Error::invalid_length(4, &self))?;
        Ok(LedgerEntry { seq: seq_num, prev_hash, payload_hash, kind, entry_hash })
      }
    }

    d.deserialize_tuple(5, Visitor { max_kind_bytes: self.max_kind_bytes, limit_err: self.limit_err })
  }
}

struct BoundedEntriesSeed<'a> {
  limits: LedgerDecodeLimits,
  limit_err: &'a Cell<Option<IntegrityError>>,
}

impl<'de> DeserializeSeed<'de> for BoundedEntriesSeed<'_> {
  type Value = VecDeque<LedgerEntry>;

  fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
    struct Visitor<'a> {
      limits: LedgerDecodeLimits,
      limit_err: &'a Cell<Option<IntegrityError>>,
    }

    impl<'de> serde::de::Visitor<'de> for Visitor<'_> {
      type Value = VecDeque<LedgerEntry>;

      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "a sequence of at most {} ledger entries", self.limits.max_entries)
      }

      fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let cap = seq.size_hint().unwrap_or(0).min(self.limits.max_entries).min(64);
        let mut entries = VecDeque::with_capacity(cap);
        while let Some(entry) = seq.next_element_seed(BoundedEntrySeed { max_kind_bytes: self.limits.max_kind_bytes, limit_err: self.limit_err })? {
          if entries.len() >= self.limits.max_entries {
            let actual = entries.len().saturating_add(1).saturating_add(seq.size_hint().unwrap_or(0));
            self.limit_err.set(Some(IntegrityError::LimitExceeded { kind: "ledger entries", limit: self.limits.max_entries, actual }));
            return Err(serde::de::Error::custom("ledger entries limit exceeded"));
          }
          entries.push_back(entry);
        }
        Ok(entries)
      }
    }

    d.deserialize_seq(Visitor { limits: self.limits, limit_err: self.limit_err })
  }
}

struct LedgerWireSeed<'a> {
  limits: LedgerDecodeLimits,
  limit_err: &'a Cell<Option<IntegrityError>>,
}

impl<'de> DeserializeSeed<'de> for LedgerWireSeed<'_> {
  type Value = LedgerWire;

  fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
    struct Visitor<'a> {
      limits: LedgerDecodeLimits,
      limit_err: &'a Cell<Option<IntegrityError>>,
    }

    impl<'de> serde::de::Visitor<'de> for Visitor<'_> {
      type Value = LedgerWire;

      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a LedgerWire")
      }

      fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let evicted_count: u64 = seq.next_element()?.ok_or_else(|| serde::de::Error::invalid_length(0, &self))?;
        let anchor_prev_hash: Blake3Hash = seq.next_element()?.ok_or_else(|| serde::de::Error::invalid_length(1, &self))?;
        let entries: VecDeque<LedgerEntry> = seq.next_element_seed(BoundedEntriesSeed { limits: self.limits, limit_err: self.limit_err })?.ok_or_else(|| serde::de::Error::invalid_length(2, &self))?;
        Ok(LedgerWire { evicted_count, anchor_prev_hash, entries })
      }
    }

    d.deserialize_tuple(3, Visitor { limits: self.limits, limit_err: self.limit_err })
  }
}

#[derive(Serialize)]
struct LedgerWireRef<'a> {
  evicted_count: u64,
  anchor_prev_hash: Blake3Hash,
  entries: &'a VecDeque<LedgerEntry>,
}

pub struct IntegrityLedger {
  entries: VecDeque<LedgerEntry>,
  max_entries: usize,
  evicted_count: u64,
  anchor_prev_hash: Blake3Hash,
  merkle: MerkleTree,
  contiguous_cache: OnceLock<Vec<LedgerEntry>>,
  verified: AtomicBool,
}

impl Default for IntegrityLedger {
  fn default() -> Self {
    Self::with_max_entries(DEFAULT_LEDGER_MAX_ENTRIES)
  }
}

impl Clone for IntegrityLedger {
  fn clone(&self) -> Self {
    Self {
      entries: self.entries.clone(),
      max_entries: self.max_entries,
      evicted_count: self.evicted_count,
      anchor_prev_hash: self.anchor_prev_hash,
      merkle: self.merkle.clone(),
      contiguous_cache: OnceLock::new(),
      verified: AtomicBool::new(self.verified.load(Ordering::Acquire)),
    }
  }
}

impl PartialEq for IntegrityLedger {
  fn eq(&self, other: &Self) -> bool {
    self.evicted_count == other.evicted_count && self.anchor_prev_hash == other.anchor_prev_hash && self.entries == other.entries
  }
}

impl Eq for IntegrityLedger {}

impl fmt::Debug for IntegrityLedger {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("IntegrityLedger")
      .field("entries", &self.entries)
      .field("max_entries", &self.max_entries)
      .field("evicted_count", &self.evicted_count)
      .field("anchor_prev_hash", &self.anchor_prev_hash)
      .field("merkle_root", &self.merkle.root())
      .finish()
  }
}

impl Serialize for IntegrityLedger {
  fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
    LedgerWireRef { evicted_count: self.evicted_count, anchor_prev_hash: self.anchor_prev_hash, entries: &self.entries }.serialize(s)
  }
}

impl<'de> Deserialize<'de> for IntegrityLedger {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    let limits = LedgerDecodeLimits::default();
    let limit_err = Cell::new(None);
    let w = LedgerWireSeed { limits, limit_err: &limit_err }.deserialize(d)?;
    Ok(Self::from_wire(w, limits.max_entries, None))
  }
}

impl IntegrityLedger {
  pub fn new() -> Self {
    Self::default()
  }

  pub fn with_max_entries(max_entries: usize) -> Self {
    Self {
      entries: VecDeque::new(),
      max_entries: max_entries.max(1),
      evicted_count: 0,
      anchor_prev_hash: Blake3Hash::ZERO,
      merkle: MerkleTree::new(),
      contiguous_cache: OnceLock::new(),
      verified: AtomicBool::new(true),
    }
  }

  fn from_wire(w: LedgerWire, max_entries: usize, evicted_peaks: Option<Vec<Blake3Hash>>) -> Self {
    let mut merkle = MerkleTree::from_evicted_peaks(w.evicted_count, evicted_peaks);
    for e in &w.entries {
      merkle.push(&e.entry_hash);
    }
    Self {
      entries: w.entries,
      max_entries: max_entries.max(1),
      evicted_count: w.evicted_count,
      anchor_prev_hash: w.anchor_prev_hash,
      merkle,
      contiguous_cache: OnceLock::new(),
      verified: AtomicBool::new(false),
    }
  }

  pub fn max_entries(&self) -> usize {
    self.max_entries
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

  pub fn merkle_root(&self) -> Blake3Hash {
    self.merkle.root()
  }

  pub fn inclusion_proof(&self, seq: u64) -> Result<MerkleInclusionProof, IntegrityError> {
    let tree_size = self.total_count();
    if seq >= tree_size {
      return Err(IntegrityError::MerkleSequenceOutOfRange { seq, tree_size });
    }
    if seq < self.evicted_count {
      return Err(IntegrityError::MerkleEntryEvicted { seq, evicted_count: self.evicted_count });
    }
    if !self.merkle.has_evicted_prefix() {
      return Err(IntegrityError::MerkleProofUnavailable("evicted prefix roots were not present in decoded ledger".into()));
    }
    let mut audit_path = Vec::new();
    self.merkle.audit_path(seq, 0, tree_size, &mut audit_path)?;
    Ok(MerkleInclusionProof { leaf_index: seq, tree_size, audit_path })
  }

  pub fn consistency_proof(&self, old_size: u64, new_size: u64) -> Result<MerkleConsistencyProof, IntegrityError> {
    let total = self.total_count();
    if old_size > new_size {
      return Err(IntegrityError::InvalidMerkleProof(format!("old_size {old_size} exceeds new_size {new_size}")));
    }
    if new_size > total {
      return Err(IntegrityError::MerkleSequenceOutOfRange { seq: new_size, tree_size: total });
    }
    if old_size == 0 || old_size == new_size {
      return Ok(MerkleConsistencyProof { old_size, new_size, proof_nodes: Vec::new() });
    }
    if !self.merkle.has_evicted_prefix() {
      return Err(IntegrityError::MerkleProofUnavailable("evicted prefix roots were not present in decoded ledger".into()));
    }
    let mut proof_nodes = Vec::new();
    self.merkle.consistency_subproof(old_size, 0, new_size, true, &mut proof_nodes)?;
    Ok(MerkleConsistencyProof { old_size, new_size, proof_nodes })
  }

  pub fn append_postcard<T: Serialize>(&mut self, kind: impl Into<String>, payload: &T) -> Result<&LedgerEntry, IntegrityError> {
    Ok(self.append(kind, blake3_hash_postcard(payload)?))
  }

  pub fn head(&self) -> Blake3Hash {
    self.entries.back().map_or(self.anchor_prev_hash, |e| e.entry_hash)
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

  pub fn entries(&self) -> &[LedgerEntry] {
    let (front, back) = self.entries.as_slices();
    if back.is_empty() {
      return front;
    }
    self.contiguous_cache.get_or_init(|| self.entries.iter().cloned().collect()).as_slice()
  }

  pub fn len(&self) -> usize {
    self.entries.len()
  }

  pub fn is_empty(&self) -> bool {
    self.entries.is_empty()
  }

  pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
    let wire = LedgerWireRef { evicted_count: self.evicted_count, anchor_prev_hash: self.anchor_prev_hash, entries: &self.entries };
    if self.evicted_count > 0
      && let Some(peaks) = self.merkle.evicted_peak_hashes()
    {
      return encode_postcard(&(wire, peaks)).map_err(ser_err);
    }
    encode_postcard(&wire).map_err(ser_err)
  }

  pub fn from_postcard_verified(bytes: &[u8]) -> Result<Self, IntegrityError> {
    Self::from_postcard_verified_with_limits(bytes, LedgerDecodeLimits::default())
  }

  pub fn from_postcard_verified_with_limits(bytes: &[u8], limits: LedgerDecodeLimits) -> Result<Self, IntegrityError> {
    if bytes.len() > limits.max_bytes {
      return Err(IntegrityError::LimitExceeded { kind: "ledger bytes", limit: limits.max_bytes, actual: bytes.len() });
    }
    let limit_err = Cell::new(None);
    let mut de = postcard::Deserializer::from_bytes(bytes);
    let w = LedgerWireSeed { limits, limit_err: &limit_err }.deserialize(&mut de).map_err(|e| {
      if let Some(err) = limit_err.take() {
        err
      } else {
        match e {
          postcard::Error::DeserializeBadEncoding => IntegrityError::Serialization("unexpected trailing or malformed bytes after ledger".into()),
          other => ser_err(other),
        }
      }
    })?;
    let rem = de.finalize().map_err(ser_err)?;
    let evicted_peaks = if rem.is_empty() {
      None
    } else if w.evicted_count > 0 {
      let peaks: Vec<Blake3Hash> = decode_postcard(rem).map_err(|e| match e {
        postcard::Error::DeserializeBadEncoding => IntegrityError::Serialization("unexpected trailing or malformed bytes after ledger".into()),
        other => ser_err(other),
      })?;
      let expected_peaks = w.evicted_count.count_ones() as usize;
      if peaks.len() != expected_peaks {
        return Err(IntegrityError::Serialization(format!("invalid evicted merkle peak count: expected {expected_peaks}, got {}", peaks.len())));
      }
      Some(peaks)
    } else {
      return Err(IntegrityError::Serialization("unexpected trailing or malformed bytes after ledger".into()));
    };
    let l = Self::from_wire(w, limits.max_entries, evicted_peaks);
    l.verify()?;
    Ok(l)
  }

  pub fn append(&mut self, kind: impl Into<String>, payload_hash: Blake3Hash) -> &LedgerEntry {
    let _ = self.contiguous_cache.take();
    let seq = self.total_count();
    let prev_hash = self.head();
    let kind = kind.into();
    let entry_hash = LedgerEntry::compute_entry_hash(seq, &prev_hash, &payload_hash, &kind);
    self.merkle.push(&entry_hash);
    if self.entries.len() >= self.max_entries
      && let Some(evicted) = self.entries.pop_front()
    {
      self.evicted_count = self.evicted_count.saturating_add(1);
      self.anchor_prev_hash = evicted.entry_hash;
      self.merkle.evict_oldest();
    }
    self.entries.push_back(LedgerEntry { seq, prev_hash, payload_hash, kind, entry_hash });
    self.entries.back().expect("pushed")
  }

  pub fn verify(&self) -> Result<(), IntegrityError> {
    if self.evicted_count == 0 && self.anchor_prev_hash != Blake3Hash::ZERO {
      return Err(IntegrityError::BrokenLink { index: 0, expected: Blake3Hash::ZERO, actual: self.anchor_prev_hash });
    }
    if self.evicted_count > 0 && self.entries.is_empty() {
      return Err(IntegrityError::SequenceMismatch { index: 0, expected: self.evicted_count, actual: 0 });
    }
    let mut prev = self.anchor_prev_hash;
    let mut merkle_peaks = self.merkle.evicted_peaks().map(|p| p.to_vec());
    for (index, e) in self.entries.iter().enumerate() {
      let Some(expected_seq) = self.evicted_count.checked_add(index as u64) else {
        return Err(IntegrityError::SequenceMismatch { index, expected: u64::MAX, actual: e.seq });
      };
      if e.seq != expected_seq {
        return Err(IntegrityError::SequenceMismatch { index, expected: expected_seq, actual: e.seq });
      }
      if e.prev_hash != prev {
        return Err(IntegrityError::BrokenLink { index, expected: prev, actual: e.prev_hash });
      }
      let expected = LedgerEntry::compute_entry_hash(e.seq, &e.prev_hash, &e.payload_hash, &e.kind);
      if e.entry_hash != expected {
        return Err(IntegrityError::EntryHashMismatch { index, expected, actual: e.entry_hash });
      }
      if let Some(peaks) = &mut merkle_peaks {
        fold_peak(peaks, merkle_leaf_hash(&e.entry_hash));
      }
      prev = e.entry_hash;
    }
    if let Some(peaks) = &merkle_peaks {
      if self.merkle.evicted_count != self.evicted_count {
        return Err(IntegrityError::SequenceMismatch { index: 0, expected: self.evicted_count, actual: self.merkle.evicted_count });
      }
      if self.merkle.total_count != self.total_count() {
        return Err(IntegrityError::SequenceMismatch { index: self.entries.len(), expected: self.total_count(), actual: self.merkle.total_count });
      }
      let expected_root = fold_peaks_to_root(peaks);
      let actual_root = self.merkle.root();
      if actual_root != expected_root {
        return Err(IntegrityError::DigestMismatch { label: "ledger merkle root".into(), expected: expected_root, actual: actual_root });
      }
    }
    self.verified.store(true, Ordering::Release);
    Ok(())
  }

  #[cfg(feature = "pqc")]
  fn ensure_verified(&self) -> Result<(), IntegrityError> {
    if self.verified.load(Ordering::Acquire) {
      return Ok(());
    }
    self.verify()
  }
}

#[cfg(feature = "pqc")]
mod pqc_ledger {
  use super::*;
  use crate::pqc::{
    MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature, MultiSignedEnvelope, SignatureEntry, SignedEnvelope, TrustStore, decode_versioned_postcard, decode_versioned_postcard_with_max_bytes,
    sign_digest,
  };
  use crate::sidecar_path_for;
  use std::path::{Path, PathBuf};

  pub const LEDGER_CHECKPOINT_VERSION_V1: u16 = 1;
  pub const LEDGER_CHECKPOINT_VERSION_V2: u16 = 2;
  pub const LEDGER_CHECKPOINT_VERSION_V3: u16 = 3;
  pub const OFFLINE_BUNDLE_VERSION_V1: u16 = 1;
  const LEDGER_CHECKPOINT_CONTEXT_V1: &[u8] = b"cordis:integrity:ledger-checkpoint:v1";
  const LEDGER_CHECKPOINT_CONTEXT_V2: &[u8] = b"cordis:integrity:ledger-checkpoint:v2";
  const LEDGER_CHECKPOINT_CONTEXT_V3: &[u8] = b"cordis:integrity:ledger-checkpoint:v3";
  const LEDGER_CHECKPOINT_SIDECAR_EXT: &str = "sig";
  const LEDGER_CHECKPOINT_DOMAIN_V1: &[u8] = b"cordis:integrity:ledger-checkpoint:v1\0";
  const LEDGER_CHECKPOINT_DOMAIN_V2: &[u8] = b"cordis:integrity:ledger-checkpoint:v2\0";
  const LEDGER_CHECKPOINT_DOMAIN_V3: &[u8] = b"cordis:integrity:ledger-checkpoint:v3\0";

  #[derive(Serialize)]
  struct LedgerCheckpointV1WireRef<'a> {
    version: u16,
    entry_count: u64,
    head_hash: &'a Blake3Hash,
    key_id: &'a Blake3Hash,
    signature: &'a MlDsa65Signature,
  }

  #[derive(Deserialize)]
  struct LedgerCheckpointV1Wire {
    version: u16,
    entry_count: u64,
    head_hash: Blake3Hash,
    key_id: Blake3Hash,
    signature: MlDsa65Signature,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct CheckpointBodyV1 {
    entry_count: u64,
    head_hash: Blake3Hash,
  }

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  struct CheckpointBodyV2 {
    entry_count: u64,
    head_hash: Blake3Hash,
    merkle_root: Blake3Hash,
  }

  fn checkpoint_digest_v1(v: u16, key_id: &Blake3Hash, body: &CheckpointBodyV1) -> Blake3Hash {
    LedgerCheckpoint::signing_payload(v, body.entry_count, &body.head_hash, key_id)
  }

  fn checkpoint_digest_v2(v: u16, key_id: &Blake3Hash, body: &CheckpointBodyV2) -> Blake3Hash {
    LedgerCheckpoint::signing_payload_v2(v, body.entry_count, &body.head_hash, &body.merkle_root, key_id)
  }

  fn checkpoint_digest_v3(v: u16, body: &CheckpointBodyV2) -> Blake3Hash {
    LedgerCheckpoint::signing_payload_v3(v, body.entry_count, &body.head_hash, &body.merkle_root)
  }

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct LedgerCheckpoint {
    pub version: u16,
    pub entry_count: u64,
    pub head_hash: Blake3Hash,
    pub merkle_root: Option<Blake3Hash>,
    pub key_id: Blake3Hash,
    pub signature: MlDsa65Signature,
    pub cosignatures: Vec<SignatureEntry>,
  }

  impl Serialize for LedgerCheckpoint {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
      match self.version {
        LEDGER_CHECKPOINT_VERSION_V1 => {
          LedgerCheckpointV1WireRef { version: self.version, entry_count: self.entry_count, head_hash: &self.head_hash, key_id: &self.key_id, signature: &self.signature }.serialize(s)
        }
        LEDGER_CHECKPOINT_VERSION_V3 => self.to_envelope_v3_unchecked().serialize(s),
        _ => self.to_envelope_v2_unchecked().serialize(s),
      }
    }
  }

  impl<'de> Deserialize<'de> for LedgerCheckpoint {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
      struct Visitor;
      impl<'de> serde::de::Visitor<'de> for Visitor {
        type Value = LedgerCheckpoint;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
          f.write_str("a versioned LedgerCheckpoint")
        }

        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
          let version: u16 = seq.next_element()?.ok_or_else(|| serde::de::Error::invalid_length(0, &self))?;
          if version == LEDGER_CHECKPOINT_VERSION_V1 {
            let entry_count: u64 = seq.next_element()?.ok_or_else(|| serde::de::Error::invalid_length(1, &self))?;
            let head_hash: Blake3Hash = seq.next_element()?.ok_or_else(|| serde::de::Error::invalid_length(2, &self))?;
            let key_id: Blake3Hash = seq.next_element()?.ok_or_else(|| serde::de::Error::invalid_length(3, &self))?;
            let signature: MlDsa65Signature = seq.next_element()?.ok_or_else(|| serde::de::Error::invalid_length(4, &self))?;
            Ok(LedgerCheckpoint { version, entry_count, head_hash, merkle_root: None, key_id, signature, cosignatures: Vec::new() })
          } else if version == LEDGER_CHECKPOINT_VERSION_V3 {
            let entry_count: u64 = seq.next_element()?.ok_or_else(|| serde::de::Error::invalid_length(1, &self))?;
            let head_hash: Blake3Hash = seq.next_element()?.ok_or_else(|| serde::de::Error::invalid_length(2, &self))?;
            let merkle_root: Blake3Hash = seq.next_element()?.ok_or_else(|| serde::de::Error::invalid_length(3, &self))?;
            let mut signatures: Vec<SignatureEntry> = seq.next_element()?.ok_or_else(|| serde::de::Error::invalid_length(4, &self))?;
            if signatures.is_empty() {
              return Err(serde::de::Error::custom("version 3 ledger checkpoint requires at least one signature"));
            }
            let first = signatures.remove(0);
            Ok(LedgerCheckpoint { version, entry_count, head_hash, merkle_root: Some(merkle_root), key_id: first.key_id, signature: first.signature, cosignatures: signatures })
          } else {
            let key_id: Blake3Hash = seq.next_element()?.ok_or_else(|| serde::de::Error::invalid_length(1, &self))?;
            let entry_count: u64 = seq.next_element()?.ok_or_else(|| serde::de::Error::invalid_length(2, &self))?;
            let head_hash: Blake3Hash = seq.next_element()?.ok_or_else(|| serde::de::Error::invalid_length(3, &self))?;
            let merkle_root: Blake3Hash = seq.next_element()?.ok_or_else(|| serde::de::Error::invalid_length(4, &self))?;
            let signature: MlDsa65Signature = seq.next_element()?.ok_or_else(|| serde::de::Error::invalid_length(5, &self))?;
            Ok(LedgerCheckpoint { version, entry_count, head_hash, merkle_root: Some(merkle_root), key_id, signature, cosignatures: Vec::new() })
          }
        }
      }
      d.deserialize_tuple(6, Visitor)
    }
  }

  impl LedgerCheckpoint {
    fn from_envelope_v2(env: SignedEnvelope<CheckpointBodyV2>) -> Self {
      Self {
        version: env.version,
        entry_count: env.body.entry_count,
        head_hash: env.body.head_hash,
        merkle_root: Some(env.body.merkle_root),
        key_id: env.key_id,
        signature: env.signature,
        cosignatures: Vec::new(),
      }
    }

    fn from_envelope_v3(mut env: MultiSignedEnvelope<CheckpointBodyV2>) -> Result<Self, IntegrityError> {
      if env.signatures.is_empty() {
        return Err(IntegrityError::Serialization("version 3 ledger checkpoint requires at least one signature".into()));
      }
      let first = env.signatures.remove(0);
      Ok(Self {
        version: env.version,
        entry_count: env.body.entry_count,
        head_hash: env.body.head_hash,
        merkle_root: Some(env.body.merkle_root),
        key_id: first.key_id,
        signature: first.signature,
        cosignatures: env.signatures,
      })
    }

    fn to_envelope_v1(&self) -> SignedEnvelope<CheckpointBodyV1> {
      SignedEnvelope { version: self.version, key_id: self.key_id, body: CheckpointBodyV1 { entry_count: self.entry_count, head_hash: self.head_hash }, signature: self.signature.clone() }
    }

    fn to_envelope_v2_unchecked(&self) -> SignedEnvelope<CheckpointBodyV2> {
      SignedEnvelope {
        version: self.version,
        key_id: self.key_id,
        body: CheckpointBodyV2 { entry_count: self.entry_count, head_hash: self.head_hash, merkle_root: self.merkle_root.unwrap_or(Blake3Hash::ZERO) },
        signature: self.signature.clone(),
      }
    }

    fn to_envelope_v3_unchecked(&self) -> MultiSignedEnvelope<CheckpointBodyV2> {
      MultiSignedEnvelope {
        version: self.version,
        body: CheckpointBodyV2 { entry_count: self.entry_count, head_hash: self.head_hash, merkle_root: self.merkle_root.unwrap_or(Blake3Hash::ZERO) },
        signatures: self.signatures(),
      }
    }

    pub fn signatures(&self) -> Vec<SignatureEntry> {
      let mut out = Vec::with_capacity(1 + self.cosignatures.len());
      out.push(SignatureEntry { key_id: self.key_id, signature: self.signature.clone() });
      out.extend(self.cosignatures.iter().cloned());
      out
    }

    pub fn signature_count(&self) -> usize {
      1 + self.cosignatures.len()
    }

    pub fn signing_payload(v: u16, n: u64, head: &Blake3Hash, key_id: &Blake3Hash) -> Blake3Hash {
      let mut h = Blake3Hasher::new();
      h.update(LEDGER_CHECKPOINT_DOMAIN_V1).update(&v.to_le_bytes()).update(&n.to_le_bytes()).update(head.as_bytes()).update(key_id.as_bytes());
      h.finalize()
    }

    pub fn signing_payload_v2(v: u16, n: u64, head: &Blake3Hash, merkle_root: &Blake3Hash, key_id: &Blake3Hash) -> Blake3Hash {
      let mut h = Blake3Hasher::new();
      h.update(LEDGER_CHECKPOINT_DOMAIN_V2).update(&v.to_le_bytes()).update(&n.to_le_bytes()).update(head.as_bytes()).update(merkle_root.as_bytes()).update(key_id.as_bytes());
      h.finalize()
    }

    pub fn signing_payload_v3(v: u16, n: u64, head: &Blake3Hash, merkle_root: &Blake3Hash) -> Blake3Hash {
      let mut h = Blake3Hasher::new();
      h.update(LEDGER_CHECKPOINT_DOMAIN_V3).update(&v.to_le_bytes()).update(&n.to_le_bytes()).update(head.as_bytes()).update(merkle_root.as_bytes());
      h.finalize()
    }

    fn cosign_with(&mut self, sk: &MlDsa65SecretKey, deterministic: bool) -> Result<(), IntegrityError> {
      if self.version != LEDGER_CHECKPOINT_VERSION_V3 {
        return Err(IntegrityError::Serialization(format!("co-signing requires ledger checkpoint version {LEDGER_CHECKPOINT_VERSION_V3}, got {}", self.version)));
      }
      let Some(merkle_root) = self.merkle_root else {
        return Err(IntegrityError::Serialization("version 3 ledger checkpoint missing merkle_root".into()));
      };
      let digest = Self::signing_payload_v3(self.version, self.entry_count, &self.head_hash, &merkle_root);
      let signature = sign_digest(sk, &digest, LEDGER_CHECKPOINT_CONTEXT_V3, deterministic)?;
      self.cosignatures.push(SignatureEntry { key_id: sk.key_id(), signature });
      Ok(())
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn cosign(&mut self, sk: &MlDsa65SecretKey) -> Result<(), IntegrityError> {
      self.cosign_with(sk, false)
    }

    pub fn cosign_deterministic(&mut self, sk: &MlDsa65SecretKey) -> Result<(), IntegrityError> {
      self.cosign_with(sk, true)
    }

    pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
      match self.version {
        LEDGER_CHECKPOINT_VERSION_V1 => {
          encode_postcard(&LedgerCheckpointV1WireRef { version: self.version, entry_count: self.entry_count, head_hash: &self.head_hash, key_id: &self.key_id, signature: &self.signature })
            .map_err(ser_err)
        }
        LEDGER_CHECKPOINT_VERSION_V3 => self.to_envelope_v3_unchecked().to_postcard(),
        _ => self.to_envelope_v2_unchecked().to_postcard(),
      }
    }

    pub fn sidecar_path_for(p: &Path) -> PathBuf {
      sidecar_path_for(p, LEDGER_CHECKPOINT_SIDECAR_EXT)
    }

    pub fn from_postcard(bytes: &[u8]) -> Result<Self, IntegrityError> {
      match postcard::take_from_bytes::<u16>(bytes) {
        Ok((LEDGER_CHECKPOINT_VERSION_V1, _)) => {
          let w: LedgerCheckpointV1Wire = decode_versioned_postcard(bytes, LEDGER_CHECKPOINT_VERSION_V1, |w: &LedgerCheckpointV1Wire| w.version, "ledger checkpoint")?;
          Ok(Self { version: w.version, entry_count: w.entry_count, head_hash: w.head_hash, merkle_root: None, key_id: w.key_id, signature: w.signature, cosignatures: Vec::new() })
        }
        Ok((LEDGER_CHECKPOINT_VERSION_V3, _)) => {
          let env = MultiSignedEnvelope::<CheckpointBodyV2>::from_postcard(bytes, LEDGER_CHECKPOINT_VERSION_V3, "ledger checkpoint")?;
          Self::from_envelope_v3(env)
        }
        _ => {
          let env = SignedEnvelope::<CheckpointBodyV2>::from_postcard(bytes, LEDGER_CHECKPOINT_VERSION_V2, "ledger checkpoint")?;
          Ok(Self::from_envelope_v2(env))
        }
      }
    }

    fn to_envelope_v2(&self) -> Result<SignedEnvelope<CheckpointBodyV2>, IntegrityError> {
      let Some(merkle_root) = self.merkle_root else {
        return Err(IntegrityError::Serialization("version 2 ledger checkpoint missing merkle_root".into()));
      };
      Ok(SignedEnvelope {
        version: self.version,
        key_id: self.key_id,
        body: CheckpointBodyV2 { entry_count: self.entry_count, head_hash: self.head_hash, merkle_root },
        signature: self.signature.clone(),
      })
    }

    fn to_envelope_v3(&self) -> Result<MultiSignedEnvelope<CheckpointBodyV2>, IntegrityError> {
      let Some(merkle_root) = self.merkle_root else {
        return Err(IntegrityError::Serialization("version 3 ledger checkpoint missing merkle_root".into()));
      };
      Ok(MultiSignedEnvelope { version: self.version, body: CheckpointBodyV2 { entry_count: self.entry_count, head_hash: self.head_hash, merkle_root }, signatures: self.signatures() })
    }

    pub fn verify_signature(&self, pk: &MlDsa65PublicKey) -> Result<(), IntegrityError> {
      match self.version {
        LEDGER_CHECKPOINT_VERSION_V1 => self.to_envelope_v1().verify_with_key(pk, LEDGER_CHECKPOINT_VERSION_V1, LEDGER_CHECKPOINT_CONTEXT_V1, checkpoint_digest_v1),
        LEDGER_CHECKPOINT_VERSION_V2 => self.to_envelope_v2()?.verify_with_key(pk, LEDGER_CHECKPOINT_VERSION_V2, LEDGER_CHECKPOINT_CONTEXT_V2, checkpoint_digest_v2),
        LEDGER_CHECKPOINT_VERSION_V3 => {
          let Some(merkle_root) = self.merkle_root else {
            return Err(IntegrityError::Serialization("version 3 ledger checkpoint missing merkle_root".into()));
          };
          let digest = Self::signing_payload_v3(self.version, self.entry_count, &self.head_hash, &merkle_root);
          let expected_id = pk.key_id();
          if self.signatures().iter().any(|entry| entry.key_id == expected_id && pk.verify(digest.as_bytes(), &entry.signature, LEDGER_CHECKPOINT_CONTEXT_V3)) {
            Ok(())
          } else {
            Err(IntegrityError::VerificationFailed)
          }
        }
        v => Err(IntegrityError::Serialization(format!("unsupported ledger checkpoint version {v}"))),
      }
    }

    pub fn verify_signature_with_trust_store(&self, store: &TrustStore) -> Result<(), IntegrityError> {
      match self.version {
        LEDGER_CHECKPOINT_VERSION_V1 => self.to_envelope_v1().verify_with_trust_store(store, LEDGER_CHECKPOINT_VERSION_V1, LEDGER_CHECKPOINT_CONTEXT_V1, checkpoint_digest_v1),
        LEDGER_CHECKPOINT_VERSION_V2 => self.to_envelope_v2()?.verify_with_trust_store(store, LEDGER_CHECKPOINT_VERSION_V2, LEDGER_CHECKPOINT_CONTEXT_V2, checkpoint_digest_v2),
        LEDGER_CHECKPOINT_VERSION_V3 => self.verify_quorum_with_trust_store(store, 1).map(|_| ()),
        v => Err(IntegrityError::Serialization(format!("unsupported ledger checkpoint version {v}"))),
      }
    }

    pub fn verify_quorum_with_trust_store(&self, store: &TrustStore, threshold: u16) -> Result<usize, IntegrityError> {
      if threshold == 0 {
        return Err(IntegrityError::InvalidThreshold { threshold });
      }
      match self.version {
        LEDGER_CHECKPOINT_VERSION_V1 => {
          let digest = Self::signing_payload(self.version, self.entry_count, &self.head_hash, &self.key_id);
          let sig = [SignatureEntry { key_id: self.key_id, signature: self.signature.clone() }];
          store.verify_quorum(&digest, LEDGER_CHECKPOINT_CONTEXT_V1, &sig, threshold)
        }
        LEDGER_CHECKPOINT_VERSION_V2 => {
          let Some(merkle_root) = self.merkle_root else {
            return Err(IntegrityError::Serialization("version 2 ledger checkpoint missing merkle_root".into()));
          };
          let digest = Self::signing_payload_v2(self.version, self.entry_count, &self.head_hash, &merkle_root, &self.key_id);
          let sig = [SignatureEntry { key_id: self.key_id, signature: self.signature.clone() }];
          store.verify_quorum(&digest, LEDGER_CHECKPOINT_CONTEXT_V2, &sig, threshold)
        }
        LEDGER_CHECKPOINT_VERSION_V3 => self.to_envelope_v3()?.verify_quorum(store, LEDGER_CHECKPOINT_VERSION_V3, LEDGER_CHECKPOINT_CONTEXT_V3, threshold, checkpoint_digest_v3),
        v => Err(IntegrityError::Serialization(format!("unsupported ledger checkpoint version {v}"))),
      }
    }
  }

  /// Self-contained versioned binary `postcard` proof bundle for offline verification of a single
  /// [`LedgerEntry`] against a signed [`LedgerCheckpoint`] without requiring the full ledger.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct OfflineVerificationBundle {
    pub version: u16,
    pub entry: LedgerEntry,
    pub inclusion_proof: MerkleInclusionProof,
    pub checkpoint: LedgerCheckpoint,
    pub consistency_proof: Option<MerkleConsistencyProof>,
  }

  impl OfflineVerificationBundle {
    pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
      encode_postcard(self).map_err(ser_err)
    }

    pub fn from_postcard(bytes: &[u8]) -> Result<Self, IntegrityError> {
      decode_versioned_postcard(bytes, OFFLINE_BUNDLE_VERSION_V1, |b: &Self| b.version, "offline verification bundle")
    }

    pub fn from_postcard_with_max_bytes(bytes: &[u8], max_bytes: usize) -> Result<Self, IntegrityError> {
      decode_versioned_postcard_with_max_bytes(bytes, max_bytes, OFFLINE_BUNDLE_VERSION_V1, |b: &Self| b.version, "offline verification bundle")
    }

    fn verify_offline_structure(&self) -> Result<Blake3Hash, IntegrityError> {
      if self.version != OFFLINE_BUNDLE_VERSION_V1 {
        return Err(IntegrityError::Serialization(format!("unsupported offline verification bundle version {} (expected {OFFLINE_BUNDLE_VERSION_V1})", self.version)));
      }
      let expected_entry_hash = LedgerEntry::compute_entry_hash(self.entry.seq, &self.entry.prev_hash, &self.entry.payload_hash, &self.entry.kind);
      if self.entry.entry_hash != expected_entry_hash {
        return Err(IntegrityError::EntryHashMismatch { index: usize::try_from(self.entry.seq).unwrap_or(usize::MAX), expected: expected_entry_hash, actual: self.entry.entry_hash });
      }
      if self.checkpoint.version == LEDGER_CHECKPOINT_VERSION_V1 {
        return Err(IntegrityError::Serialization("offline verification requires a v2 or v3 checkpoint with merkle_root".into()));
      }
      let Some(merkle_root) = self.checkpoint.merkle_root else {
        return Err(IntegrityError::Serialization("checkpoint missing merkle_root for offline verification".into()));
      };
      if self.inclusion_proof.tree_size != self.checkpoint.entry_count {
        return Err(IntegrityError::InvalidMerkleProof(format!("inclusion proof tree_size {} does not match checkpoint entry_count {}", self.inclusion_proof.tree_size, self.checkpoint.entry_count)));
      }
      if self.inclusion_proof.leaf_index != self.entry.seq {
        return Err(IntegrityError::InvalidMerkleProof(format!("inclusion proof leaf_index {} does not match entry seq {}", self.inclusion_proof.leaf_index, self.entry.seq)));
      }
      if let Some(cp) = &self.consistency_proof
        && (cp.new_size != self.checkpoint.entry_count || cp.old_size > cp.new_size)
      {
        return Err(IntegrityError::InvalidMerkleProof(format!("consistency proof ({}..={}) does not match checkpoint entry_count {}", cp.old_size, cp.new_size, self.checkpoint.entry_count)));
      }
      Ok(merkle_root)
    }

    pub fn verify_offline(&self, store: &TrustStore) -> Result<(), IntegrityError> {
      let merkle_root = self.verify_offline_structure()?;
      self.checkpoint.verify_signature_with_trust_store(store)?;
      verify_inclusion_proof(&self.inclusion_proof, &self.entry.entry_hash, &merkle_root)
    }

    pub fn verify_offline_quorum(&self, store: &TrustStore, threshold: u16) -> Result<usize, IntegrityError> {
      let merkle_root = self.verify_offline_structure()?;
      let verified = self.checkpoint.verify_quorum_with_trust_store(store, threshold)?;
      verify_inclusion_proof(&self.inclusion_proof, &self.entry.entry_hash, &merkle_root)?;
      Ok(verified)
    }

    pub fn verify_consistency(&self, old_root: &Blake3Hash) -> Result<(), IntegrityError> {
      let Some(cp) = &self.consistency_proof else {
        return Err(IntegrityError::MerkleProofUnavailable("offline bundle does not contain a consistency proof".into()));
      };
      let Some(new_root) = self.checkpoint.merkle_root else {
        return Err(IntegrityError::Serialization("checkpoint missing merkle_root for consistency verification".into()));
      };
      verify_consistency_proof(cp, old_root, &new_root)
    }
  }

  impl IntegrityLedger {
    #[cfg(not(target_arch = "wasm32"))]
    pub fn sign_checkpoint(&self, sk: &MlDsa65SecretKey) -> Result<LedgerCheckpoint, IntegrityError> {
      self.build_cp(sk, false)
    }

    pub fn sign_checkpoint_deterministic(&self, sk: &MlDsa65SecretKey) -> Result<LedgerCheckpoint, IntegrityError> {
      self.build_cp(sk, true)
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn sign_checkpoint_multisig(&self, sk: &MlDsa65SecretKey) -> Result<LedgerCheckpoint, IntegrityError> {
      self.build_cp_v3(sk, false)
    }

    pub fn sign_checkpoint_multisig_deterministic(&self, sk: &MlDsa65SecretKey) -> Result<LedgerCheckpoint, IntegrityError> {
      self.build_cp_v3(sk, true)
    }

    fn checkpoint_body_v2(&self) -> Result<CheckpointBodyV2, IntegrityError> {
      self.ensure_verified()?;
      if self.evicted_count > 0 && !self.merkle.has_evicted_prefix() {
        return Err(IntegrityError::MerkleProofUnavailable("cannot sign v2 checkpoint without evicted prefix roots".into()));
      }
      Ok(CheckpointBodyV2 { entry_count: self.total_count(), head_hash: self.head(), merkle_root: self.merkle_root() })
    }

    fn build_cp(&self, sk: &MlDsa65SecretKey, deterministic: bool) -> Result<LedgerCheckpoint, IntegrityError> {
      let body = self.checkpoint_body_v2()?;
      let env = if deterministic {
        SignedEnvelope::sign_deterministic(sk, LEDGER_CHECKPOINT_VERSION_V2, body, LEDGER_CHECKPOINT_CONTEXT_V2, checkpoint_digest_v2)?
      } else {
        #[cfg(not(target_arch = "wasm32"))]
        {
          SignedEnvelope::sign(sk, LEDGER_CHECKPOINT_VERSION_V2, body, LEDGER_CHECKPOINT_CONTEXT_V2, checkpoint_digest_v2)?
        }
        #[cfg(target_arch = "wasm32")]
        {
          SignedEnvelope::sign_deterministic(sk, LEDGER_CHECKPOINT_VERSION_V2, body, LEDGER_CHECKPOINT_CONTEXT_V2, checkpoint_digest_v2)?
        }
      };
      Ok(LedgerCheckpoint::from_envelope_v2(env))
    }

    fn build_cp_v3(&self, sk: &MlDsa65SecretKey, deterministic: bool) -> Result<LedgerCheckpoint, IntegrityError> {
      let body = self.checkpoint_body_v2()?;
      let env = if deterministic {
        MultiSignedEnvelope::sign_deterministic(sk, LEDGER_CHECKPOINT_VERSION_V3, body, LEDGER_CHECKPOINT_CONTEXT_V3, checkpoint_digest_v3)?
      } else {
        #[cfg(not(target_arch = "wasm32"))]
        {
          MultiSignedEnvelope::sign(sk, LEDGER_CHECKPOINT_VERSION_V3, body, LEDGER_CHECKPOINT_CONTEXT_V3, checkpoint_digest_v3)?
        }
        #[cfg(target_arch = "wasm32")]
        {
          MultiSignedEnvelope::sign_deterministic(sk, LEDGER_CHECKPOINT_VERSION_V3, body, LEDGER_CHECKPOINT_CONTEXT_V3, checkpoint_digest_v3)?
        }
      };
      LedgerCheckpoint::from_envelope_v3(env)
    }

    fn check_checkpoint_state(&self, cp: &LedgerCheckpoint) -> Result<(), IntegrityError> {
      if cp.version != LEDGER_CHECKPOINT_VERSION_V1 && cp.version != LEDGER_CHECKPOINT_VERSION_V2 && cp.version != LEDGER_CHECKPOINT_VERSION_V3 {
        return Err(IntegrityError::Serialization(format!("unsupported ledger checkpoint version {}", cp.version)));
      }
      let actual_count = self.total_count();
      if cp.entry_count != actual_count {
        return Err(IntegrityError::SequenceMismatch { index: self.entries.len(), expected: cp.entry_count, actual: actual_count });
      }
      let actual_head = self.head();
      if cp.head_hash != actual_head {
        return Err(IntegrityError::DigestMismatch { label: "ledger checkpoint head".into(), expected: cp.head_hash, actual: actual_head });
      }
      if cp.version == LEDGER_CHECKPOINT_VERSION_V2 || cp.version == LEDGER_CHECKPOINT_VERSION_V3 {
        let Some(expected_root) = cp.merkle_root else {
          return Err(IntegrityError::Serialization(format!("version {} ledger checkpoint missing merkle_root", cp.version)));
        };
        let actual_root = self.merkle_root();
        if expected_root != actual_root {
          return Err(IntegrityError::DigestMismatch { label: "ledger checkpoint merkle root".into(), expected: expected_root, actual: actual_root });
        }
      }
      Ok(())
    }

    pub fn verify_checkpoint(&self, cp: &LedgerCheckpoint, pk: &MlDsa65PublicKey) -> Result<(), IntegrityError> {
      self.check_checkpoint_state(cp)?;
      if cp.version != LEDGER_CHECKPOINT_VERSION_V3 && cp.key_id != pk.key_id() {
        return Err(IntegrityError::VerificationFailed);
      }
      self.ensure_verified()?;
      cp.verify_signature(pk)
    }

    pub fn verify_checkpoint_with_trust_store(&self, checkpoint: &LedgerCheckpoint, store: &TrustStore) -> Result<(), IntegrityError> {
      if checkpoint.version == LEDGER_CHECKPOINT_VERSION_V3 {
        return self.verify_checkpoint_quorum(checkpoint, store, 1).map(|_| ());
      }
      self.verify_checkpoint(checkpoint, store.resolve_key(&checkpoint.key_id)?)
    }

    pub fn verify_checkpoint_quorum(&self, cp: &LedgerCheckpoint, store: &TrustStore, threshold: u16) -> Result<usize, IntegrityError> {
      if threshold == 0 {
        return Err(IntegrityError::InvalidThreshold { threshold });
      }
      self.check_checkpoint_state(cp)?;
      self.ensure_verified()?;
      cp.verify_quorum_with_trust_store(store, threshold)
    }

    pub fn export_offline_bundle(&self, seq: u64, checkpoint: LedgerCheckpoint, consistency_proof: Option<MerkleConsistencyProof>) -> Result<OfflineVerificationBundle, IntegrityError> {
      self.ensure_verified()?;
      if checkpoint.version == LEDGER_CHECKPOINT_VERSION_V1 {
        return Err(IntegrityError::Serialization("offline verification bundle requires a v2 or v3 checkpoint with merkle_root".into()));
      }
      self.check_checkpoint_state(&checkpoint)?;
      if let Some(cp) = &consistency_proof
        && (cp.new_size != checkpoint.entry_count || cp.old_size > cp.new_size)
      {
        return Err(IntegrityError::InvalidMerkleProof(format!("consistency proof ({}..={}) does not match checkpoint entry_count {}", cp.old_size, cp.new_size, checkpoint.entry_count)));
      }
      let inclusion_proof = self.inclusion_proof(seq)?;
      let entry = self.get(seq).cloned().ok_or(IntegrityError::MerkleSequenceOutOfRange { seq, tree_size: self.total_count() })?;
      Ok(OfflineVerificationBundle { version: OFFLINE_BUNDLE_VERSION_V1, entry, inclusion_proof, checkpoint, consistency_proof })
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn sign_and_export_offline_bundle(&self, seq: u64, sk: &MlDsa65SecretKey) -> Result<OfflineVerificationBundle, IntegrityError> {
      let checkpoint = self.sign_checkpoint(sk)?;
      self.export_offline_bundle(seq, checkpoint, None)
    }

    pub fn sign_and_export_offline_bundle_deterministic(&self, seq: u64, sk: &MlDsa65SecretKey) -> Result<OfflineVerificationBundle, IntegrityError> {
      let checkpoint = self.sign_checkpoint_deterministic(sk)?;
      self.export_offline_bundle(seq, checkpoint, None)
    }
  }
}

#[cfg(feature = "pqc")]
pub use pqc_ledger::*;
