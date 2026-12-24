//! Tamper-evident BLAKE3 hash-chained audit ledger with ML-DSA-65 checkpoints.

use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::de::{self, Visitor};
use serde::{Deserialize, Serialize};

#[cfg(feature = "pqc")]
pub use crate::checkpoint::*;
use crate::codec::{DEFAULT_MAX_POSTCARD_DEPTH, decode_postcard_with_limits};
use crate::error::{DecodeGuard, IntegrityError, de_bounded_seq, map_decode_err, record_decode_err, ser_err, with_decode_state};
use crate::hash::{Blake3Hash, Blake3Hasher};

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
  struct KindVisitor(usize);
  impl Visitor<'_> for KindVisitor {
    type Value = String;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      write!(f, "ledger entry kind string (max {} bytes)", self.0)
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<String, E> {
      if v.len() > self.0 {
        return Err(record_decode_err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: self.0, actual: v.len() }));
      }
      Ok(v.to_owned())
    }
  }
  d.deserialize_str(KindVisitor(with_decode_state(|s| s.ledger_limits.1)))
}

fn de_bounded_entries<'de, D: serde::Deserializer<'de>>(d: D) -> Result<VecDeque<LedgerEntry>, D::Error> {
  de_bounded_seq::<LedgerEntry, D>(d, with_decode_state(|s| s.ledger_limits.0), "ledger entries").map(VecDeque::from)
}

#[inline]
fn varint_len(v: u64) -> usize {
  if v == 0 { 1 } else { (64 - v.leading_zeros() as usize).div_ceil(7) }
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
    let mut h = Blake3Hasher::new();
    h.update(LEDGER_DOMAIN).update(&seq.to_le_bytes()).update(prev.as_bytes()).update(payload.as_bytes()).update_len_prefixed(kind.as_bytes());
    h.finalize()
  }
}

#[derive(Deserialize)]
struct LedgerWire(u64, Blake3Hash, #[serde(deserialize_with = "de_bounded_entries")] VecDeque<LedgerEntry>);

pub struct IntegrityLedger {
  entries: VecDeque<LedgerEntry>,
  limits: LedgerLimits,
  evicted_count: u64,
  anchor_prev_hash: Blake3Hash,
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
      verified: AtomicBool::new(self.verified.load(Ordering::Acquire)),
    }
  }
}
impl PartialEq for IntegrityLedger {
  fn eq(&self, o: &Self) -> bool {
    self.evicted_count == o.evicted_count && self.anchor_prev_hash == o.anchor_prev_hash && self.entries == o.entries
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
    (&self.evicted_count, &self.anchor_prev_hash, &self.entries).serialize(s)
  }
}
impl<'de> Deserialize<'de> for IntegrityLedger {
  fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
    let limits = LedgerLimits::default();
    let _guard = DecodeGuard::enter_with(|s| s.ledger_limits = (limits.max_entries, limits.max_kind_bytes));
    let LedgerWire(evicted, anchor, entries) = LedgerWire::deserialize(d)?;
    Ok(Self::from_wire(evicted, anchor, entries, limits))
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
    Self { entries: VecDeque::new(), limits: limits.normalized(), evicted_count: 0, anchor_prev_hash: Blake3Hash::ZERO, verified: AtomicBool::new(true) }
  }
  fn from_wire(evicted_count: u64, anchor_prev_hash: Blake3Hash, entries: VecDeque<LedgerEntry>, limits: LedgerLimits) -> Self {
    Self { entries, limits: limits.normalized(), evicted_count, anchor_prev_hash, verified: AtomicBool::new(false) }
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
    let mut exact_len = varint_len(self.evicted_count) + 32 + varint_len(self.entries.len() as u64);
    for entry in &self.entries {
      self.check_kind(&entry.kind)?;
      exact_len = exact_len.saturating_add(varint_len(entry.seq) + 96 + varint_len(entry.kind.len() as u64) + entry.kind.len());
    }
    if exact_len > self.limits.max_bytes {
      return Err(IntegrityError::LimitExceeded { kind: "ledger bytes", limit: self.limits.max_bytes, actual: exact_len });
    }
    let mut buf = vec![0u8; exact_len];
    let written = postcard::to_slice(self, &mut buf).map_err(ser_err)?.len();
    buf.truncate(written);
    Ok(buf)
  }

  pub fn append_postcard<T: Serialize>(&mut self, kind: impl Into<String>, payload: &T) -> Result<&LedgerEntry, IntegrityError> {
    let kind = kind.into();
    self.check_kind(&kind)?;
    let mut hasher = Blake3Hasher::new();
    hasher.update_postcard(payload).map_err(ser_err)?;
    self.try_push_entry(kind, hasher.finalize())
  }

  pub fn from_postcard_verified(bytes: &[u8]) -> Result<Self, IntegrityError> {
    Self::from_postcard_verified_with_limits(bytes, LedgerLimits::default())
  }

  pub fn from_postcard_verified_with_limits(bytes: &[u8], limits: LedgerLimits) -> Result<Self, IntegrityError> {
    let limits = limits.normalized();
    let guard = DecodeGuard::enter_with(|s| s.ledger_limits = (limits.max_entries, limits.max_kind_bytes));
    let LedgerWire(evicted, anchor, entries) =
      decode_postcard_with_limits::<LedgerWire>(bytes, limits.max_bytes, DEFAULT_MAX_POSTCARD_DEPTH).map_err(|e| guard.take_err().unwrap_or_else(|| map_decode_err(e, "ledger bytes", "ledger")))?;
    let ledger = Self::from_wire(evicted, anchor, entries, limits);
    ledger.verify()?;
    Ok(ledger)
  }

  pub fn try_append(&mut self, kind: impl Into<String>, payload_hash: Blake3Hash) -> Result<&LedgerEntry, IntegrityError> {
    let kind = kind.into();
    self.check_kind(&kind)?;
    self.try_push_entry(kind, payload_hash)
  }

  pub fn append(&mut self, kind: impl Into<String>, payload_hash: Blake3Hash) -> &LedgerEntry {
    let mut kind = kind.into();
    if kind.len() > self.limits.max_kind_bytes {
      kind.truncate(kind.floor_char_boundary(self.limits.max_kind_bytes));
    }
    match self.try_push_entry(kind, payload_hash) {
      Ok(entry) => entry,
      Err(err) => panic!("integrity ledger sequence overflow: {err}"),
    }
  }

  fn try_push_entry(&mut self, kind: String, payload_hash: Blake3Hash) -> Result<&LedgerEntry, IntegrityError> {
    let seq = self.evicted_count.checked_add(self.entries.len() as u64).filter(|&n| n < u64::MAX).ok_or(IntegrityError::SequenceMismatch {
      index: self.entries.len(),
      expected: u64::MAX,
      actual: self.total_count(),
    })?;
    let prev_hash = self.head();
    let entry_hash = LedgerEntry::compute_entry_hash(seq, &prev_hash, &payload_hash, &kind);
    if self.entries.len() >= self.limits.max_entries
      && let Some(evicted) = self.entries.pop_front()
    {
      self.evicted_count += 1;
      self.anchor_prev_hash = evicted.entry_hash;
    }
    let idx = self.entries.len();
    self.entries.push_back(LedgerEntry { seq, prev_hash, payload_hash, kind, entry_hash });
    Ok(&self.entries[idx])
  }

  pub fn verify(&self) -> Result<(), IntegrityError> {
    if self.evicted_count == 0 && self.anchor_prev_hash != Blake3Hash::ZERO {
      return Err(IntegrityError::BrokenLink { index: 0, expected: Blake3Hash::ZERO, actual: self.anchor_prev_hash });
    }
    if self.evicted_count > 0 && self.entries.is_empty() {
      return Err(IntegrityError::SequenceMismatch { index: 0, expected: self.evicted_count, actual: 0 });
    }
    let mut prev = self.anchor_prev_hash;
    for (index, e) in self.entries.iter().enumerate() {
      let expected_seq = self.evicted_count.checked_add(index as u64).ok_or(IntegrityError::SequenceMismatch { index, expected: u64::MAX, actual: e.seq })?;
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
      prev = e.entry_hash;
    }
    if self.evicted_count.checked_add(self.entries.len() as u64).is_none() {
      return Err(IntegrityError::SequenceMismatch { index: self.entries.len(), expected: u64::MAX, actual: self.total_count() });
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
}
