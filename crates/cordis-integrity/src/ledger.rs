//! Tamper-evident BLAKE3 hash-chained audit ledger with ML-DSA-65 checkpoints.

use std::collections::VecDeque;
use std::fmt;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};

use cordis_core::codec::{decode_postcard, encode_postcard};
use serde::{Deserialize, Serialize};

use crate::{Blake3Hash, Blake3Hasher, IntegrityError, blake3_hash_postcard, ser_err};

pub const DEFAULT_LEDGER_MAX_ENTRIES: usize = 65_536;
const LEDGER_DOMAIN: &[u8] = b"cordis:integrity:ledger:v1\0";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LedgerEntry {
  pub seq: u64,
  pub prev_hash: Blake3Hash,
  pub payload_hash: Blake3Hash,
  pub kind: String,
  pub entry_hash: Blake3Hash,
}

impl LedgerEntry {
  pub(crate) fn compute_entry_hash(seq: u64, prev: &Blake3Hash, payload: &Blake3Hash, kind: &str) -> Blake3Hash {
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

#[derive(Deserialize)]
struct LedgerWire {
  evicted_count: u64,
  anchor_prev_hash: Blake3Hash,
  entries: VecDeque<LedgerEntry>,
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
    let w = LedgerWire::deserialize(d)?;
    let limits = LedgerDecodeLimits::default();
    if w.entries.len() > limits.max_entries || w.entries.iter().any(|e| e.kind.len() > limits.max_kind_bytes) {
      return Err(serde::de::Error::custom("ledger decode limits exceeded"));
    }
    Ok(Self::from_wire(w, limits.max_entries))
  }
}

impl IntegrityLedger {
  pub fn new() -> Self {
    Self::default()
  }

  pub fn with_max_entries(max_entries: usize) -> Self {
    Self { entries: VecDeque::new(), max_entries: max_entries.max(1), evicted_count: 0, anchor_prev_hash: Blake3Hash::ZERO, contiguous_cache: OnceLock::new(), verified: AtomicBool::new(true) }
  }

  fn from_wire(w: LedgerWire, max_entries: usize) -> Self {
    Self {
      entries: w.entries,
      max_entries: max_entries.max(1),
      evicted_count: w.evicted_count,
      anchor_prev_hash: w.anchor_prev_hash,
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
    encode_postcard(self).map_err(ser_err)
  }

  pub fn from_postcard_verified(bytes: &[u8]) -> Result<Self, IntegrityError> {
    Self::from_postcard_verified_with_limits(bytes, LedgerDecodeLimits::default())
  }

  pub fn from_postcard_verified_with_limits(bytes: &[u8], limits: LedgerDecodeLimits) -> Result<Self, IntegrityError> {
    if bytes.len() > limits.max_bytes {
      return Err(IntegrityError::LimitExceeded { kind: "ledger bytes", limit: limits.max_bytes, actual: bytes.len() });
    }
    let w: LedgerWire = decode_postcard(bytes).map_err(|e| match e {
      postcard::Error::DeserializeBadEncoding => IntegrityError::Serialization("unexpected trailing or malformed bytes after ledger".into()),
      other => ser_err(other),
    })?;
    if w.entries.len() > limits.max_entries {
      return Err(IntegrityError::LimitExceeded { kind: "ledger entries", limit: limits.max_entries, actual: w.entries.len() });
    }
    if let Some(bad) = w.entries.iter().find(|e| e.kind.len() > limits.max_kind_bytes) {
      return Err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: limits.max_kind_bytes, actual: bad.kind.len() });
    }
    let l = Self::from_wire(w, limits.max_entries);
    l.verify()?;
    Ok(l)
  }

  pub fn append(&mut self, kind: impl Into<String>, payload_hash: Blake3Hash) -> &LedgerEntry {
    let _ = self.contiguous_cache.take();
    let seq = self.total_count();
    let prev_hash = self.head();
    let kind = kind.into();
    let entry_hash = LedgerEntry::compute_entry_hash(seq, &prev_hash, &payload_hash, &kind);
    if self.entries.len() >= self.max_entries
      && let Some(evicted) = self.entries.pop_front()
    {
      self.evicted_count = self.evicted_count.saturating_add(1);
      self.anchor_prev_hash = evicted.entry_hash;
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
      prev = e.entry_hash;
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
  use crate::pqc::{MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature, TrustStore, decode_versioned_postcard};
  use crate::sidecar_path_for;
  use std::path::{Path, PathBuf};

  const LEDGER_CHECKPOINT_VERSION: u16 = 1;
  const LEDGER_CHECKPOINT_CONTEXT: &[u8] = b"cordis:integrity:ledger-checkpoint:v1";
  const LEDGER_CHECKPOINT_SIDECAR_EXT: &str = "sig";
  const LEDGER_CHECKPOINT_DOMAIN: &[u8] = b"cordis:integrity:ledger-checkpoint:v1\0";

  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct LedgerCheckpoint {
    pub version: u16,
    pub entry_count: u64,
    pub head_hash: Blake3Hash,
    pub key_id: Blake3Hash,
    pub signature: MlDsa65Signature,
  }

  impl LedgerCheckpoint {
    pub fn signing_payload(v: u16, n: u64, head: &Blake3Hash, key_id: &Blake3Hash) -> Blake3Hash {
      let mut h = Blake3Hasher::new();
      h.update(LEDGER_CHECKPOINT_DOMAIN).update(&v.to_le_bytes()).update(&n.to_le_bytes()).update(head.as_bytes()).update(key_id.as_bytes());
      h.finalize()
    }

    pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
      encode_postcard(self).map_err(ser_err)
    }

    pub fn sidecar_path_for(p: &Path) -> PathBuf {
      sidecar_path_for(p, LEDGER_CHECKPOINT_SIDECAR_EXT)
    }

    pub fn from_postcard(bytes: &[u8]) -> Result<Self, IntegrityError> {
      decode_versioned_postcard(bytes, LEDGER_CHECKPOINT_VERSION, |cp: &Self| cp.version, "ledger checkpoint")
    }
  }

  impl IntegrityLedger {
    #[cfg(not(target_arch = "wasm32"))]
    pub fn sign_checkpoint(&self, sk: &MlDsa65SecretKey) -> Result<LedgerCheckpoint, IntegrityError> {
      self.build_cp(sk, |m, c| sk.sign(m, c))
    }

    pub fn sign_checkpoint_deterministic(&self, sk: &MlDsa65SecretKey) -> Result<LedgerCheckpoint, IntegrityError> {
      self.build_cp(sk, |m, c| sk.sign_deterministic(m, c))
    }

    fn build_cp(&self, sk: &MlDsa65SecretKey, sign: impl FnOnce(&[u8], &[u8]) -> Result<MlDsa65Signature, IntegrityError>) -> Result<LedgerCheckpoint, IntegrityError> {
      self.ensure_verified()?;
      let (entry_count, head_hash, key_id) = (self.total_count(), self.head(), sk.key_id());
      let payload = LedgerCheckpoint::signing_payload(LEDGER_CHECKPOINT_VERSION, entry_count, &head_hash, &key_id);
      Ok(LedgerCheckpoint { version: LEDGER_CHECKPOINT_VERSION, entry_count, head_hash, key_id, signature: sign(payload.as_bytes(), LEDGER_CHECKPOINT_CONTEXT)? })
    }

    pub fn verify_checkpoint(&self, cp: &LedgerCheckpoint, pk: &MlDsa65PublicKey) -> Result<(), IntegrityError> {
      if cp.version != LEDGER_CHECKPOINT_VERSION {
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
      if cp.key_id != pk.key_id() {
        return Err(IntegrityError::VerificationFailed);
      }
      self.ensure_verified()?;
      let payload = LedgerCheckpoint::signing_payload(cp.version, cp.entry_count, &cp.head_hash, &cp.key_id);
      pk.verify_strict(payload.as_bytes(), &cp.signature, LEDGER_CHECKPOINT_CONTEXT)
    }

    pub fn verify_checkpoint_with_trust_store(&self, checkpoint: &LedgerCheckpoint, store: &TrustStore) -> Result<(), IntegrityError> {
      self.verify_checkpoint(checkpoint, store.resolve_key(&checkpoint.key_id)?)
    }
  }
}

#[cfg(feature = "pqc")]
pub use pqc_ledger::*;
