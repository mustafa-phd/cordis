//! Tamper-evident BLAKE3 hash-chained audit ledger with ML-DSA-65 checkpoints.

use std::collections::VecDeque;
use std::fmt;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::de::{self, Visitor};
use serde::{Deserialize, Serialize};

#[cfg(feature = "pqc")]
pub use crate::checkpoint::*;
use crate::codec::{VarintErr, read_exact_32, read_varint_u64, varint_len_u64, write_varint_u64};
use crate::error::{IntegrityError, de_bounded_seq, ser_err};
use crate::hash::{Blake3Hash, Blake3Hasher, blake3_hash, blake3_hash_postcard};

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

#[inline]
fn map_varint_err(err: VarintErr) -> IntegrityError {
  match err {
    VarintErr::NonCanonical => IntegrityError::Serialization("failed to decode ledger: non-canonical varint encoding".into()),
    VarintErr::Eof => IntegrityError::Serialization("failed to decode ledger: unexpected end of input".into()),
    VarintErr::Overflow => IntegrityError::Serialization("failed to decode ledger: varint overflow".into()),
  }
}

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
    let LedgerWire(evicted, anchor, entries) = LedgerWire::deserialize(d)?;
    Ok(Self::from_wire(evicted, anchor, entries, LedgerLimits::default()))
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
    let (s1, s2) = self.entries.as_slices();
    let mut exact = varint_len_u64(self.evicted_count).saturating_add(32).saturating_add(varint_len_u64(self.entries.len() as u64));
    for entry in s1.iter().chain(s2.iter()) {
      self.check_kind(&entry.kind)?;
      exact = exact.saturating_add(96).saturating_add(varint_len_u64(entry.seq)).saturating_add(varint_len_u64(entry.kind.len() as u64)).saturating_add(entry.kind.len());
    }
    if exact > self.limits.max_bytes {
      return Err(IntegrityError::LimitExceeded { kind: "ledger bytes", limit: self.limits.max_bytes, actual: exact });
    }
    let mut buf = Vec::with_capacity(exact);
    write_varint_u64(&mut buf, self.evicted_count);
    buf.extend_from_slice(self.anchor_prev_hash.as_bytes());
    write_varint_u64(&mut buf, self.entries.len() as u64);
    for entry in s1.iter().chain(s2.iter()) {
      write_varint_u64(&mut buf, entry.seq);
      buf.extend_from_slice(entry.prev_hash.as_bytes());
      buf.extend_from_slice(entry.payload_hash.as_bytes());
      write_varint_u64(&mut buf, entry.kind.len() as u64);
      buf.extend_from_slice(entry.kind.as_bytes());
      buf.extend_from_slice(entry.entry_hash.as_bytes());
    }
    Ok(buf)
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
    let (evicted_count, rem) = read_varint_u64(bytes, true).map_err(map_varint_err)?;
    let (anchor_bytes, rem) = read_exact_32(rem).ok_or_else(|| IntegrityError::Serialization("failed to decode ledger: unexpected end of input".into()))?;
    let anchor_prev_hash = Blake3Hash::from_bytes(anchor_bytes);
    if evicted_count == 0 && anchor_prev_hash != Blake3Hash::ZERO {
      return Err(IntegrityError::BrokenLink { index: 0, expected: Blake3Hash::ZERO, actual: anchor_prev_hash });
    }
    let (count_u64, mut rem) = read_varint_u64(rem, true).map_err(map_varint_err)?;
    let count = usize::try_from(count_u64).unwrap_or(usize::MAX);
    if count > limits.max_entries {
      return Err(IntegrityError::LimitExceeded { kind: "ledger entries", limit: limits.max_entries, actual: count });
    }
    check_anchor(evicted_count, anchor_prev_hash, count)?;
    let max_possible = rem.len() / MIN_ENTRY_WIRE_BYTES;
    let mut entries = VecDeque::new();
    let mut prev = anchor_prev_hash;
    for index in 0..count {
      let (seq, r) = read_varint_u64(rem, true).map_err(map_varint_err)?;
      let (prev_bytes, r) = read_exact_32(r).ok_or_else(|| IntegrityError::Serialization("failed to decode ledger: unexpected end of input".into()))?;
      let (payload_bytes, r) = read_exact_32(r).ok_or_else(|| IntegrityError::Serialization("failed to decode ledger: unexpected end of input".into()))?;
      let (kind_len_u64, r) = read_varint_u64(r, true).map_err(map_varint_err)?;
      let kind_len = usize::try_from(kind_len_u64).unwrap_or(usize::MAX);
      if kind_len > limits.max_kind_bytes {
        return Err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: limits.max_kind_bytes, actual: kind_len });
      }
      let (kind_bytes, r) = r.split_at_checked(kind_len).ok_or_else(|| IntegrityError::Serialization("failed to decode ledger: unexpected end of input".into()))?;
      let kind_str = core::str::from_utf8(kind_bytes).map_err(|e| ser_err(format!("failed to decode ledger: invalid UTF-8: {e}")))?;
      let (entry_bytes, r) = read_exact_32(r).ok_or_else(|| IntegrityError::Serialization("failed to decode ledger: unexpected end of input".into()))?;
      rem = r;
      let prev_hash = Blake3Hash::from_bytes(prev_bytes);
      let payload_hash = Blake3Hash::from_bytes(payload_bytes);
      let entry_hash = Blake3Hash::from_bytes(entry_bytes);
      let expected_seq = evicted_count.checked_add(index as u64).ok_or(IntegrityError::SequenceMismatch { index, expected: u64::MAX, actual: evicted_count.saturating_add(index as u64) })?;
      check_entry((index, expected_seq, prev), seq, prev_hash, payload_hash, kind_str, entry_hash)?;
      prev = entry_hash;
      if index == 0 && count > 1 {
        entries.reserve(count.min(max_possible));
      }
      entries.push_back(LedgerEntry { seq, prev_hash, payload_hash, kind: kind_str.to_owned(), entry_hash });
    }
    if !rem.is_empty() {
      return Err(IntegrityError::Serialization(format!("failed to decode ledger (unexpected {} trailing byte(s))", rem.len())));
    }
    Ok(Self { entries, limits, evicted_count, anchor_prev_hash, verified: AtomicBool::new(true) })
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
    if self.entries.len() >= self.limits.max_entries {
      let next_evicted = self.evicted_count.checked_add(1).ok_or(IntegrityError::SequenceMismatch { index: self.entries.len(), expected: u64::MAX, actual: self.total_count() })?;
      if let Some(evicted) = self.entries.pop_front() {
        self.evicted_count = next_evicted;
        self.anchor_prev_hash = evicted.entry_hash;
      }
    }
    let idx = self.entries.len();
    self.entries.push_back(LedgerEntry { seq, prev_hash, payload_hash, kind, entry_hash });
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
}
