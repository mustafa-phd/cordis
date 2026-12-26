//! Compact RFC-9162 / C2SP-aligned BLAKE3 Merkle frontier and O(log N) inclusion/consistency proofs.

use alloc::vec::Vec;
use serde::{Deserialize, Serialize};

use crate::error::IntegrityError;
use crate::hash::{BLAKE3_HASH_LEN, Blake3Hash, blake3_hash};

const MERKLE_LEAF_PREFIX: u8 = 0x00;
const MERKLE_NODE_PREFIX: u8 = 0x01;
pub(crate) const MAX_MERKLE_PROOF_LEN: usize = 64;

fn de_bounded_proof_hashes<'de, D: serde::Deserializer<'de>>(d: D) -> Result<Vec<Blake3Hash>, D::Error> {
  crate::error::de_bounded_seq(d, MAX_MERKLE_PROOF_LEN, "merkle proof hashes")
}

const MERKLE_EMPTY_ROOT: Blake3Hash = Blake3Hash::from_bytes([
  0xaf, 0x13, 0x49, 0xb9, 0xf5, 0xf9, 0xa1, 0xa6, 0xa0, 0x40, 0x4d, 0xea, 0x36, 0xdc, 0xc9, 0x49, 0x9b, 0xcb, 0x25, 0xc9, 0xad, 0xc1, 0x12, 0xb7, 0xcc, 0x9a, 0x93, 0xca, 0xe4, 0x1f, 0x32, 0x62,
]);

/// RFC 9162 empty tree root (`BLAKE3("")`).
#[inline]
pub const fn merkle_empty_root() -> Blake3Hash {
  MERKLE_EMPTY_ROOT
}

/// Domain-separated RFC 9162 leaf hash (`BLAKE3(0x00 || entry_hash)`).
#[inline]
pub fn merkle_leaf_hash(entry_hash: &Blake3Hash) -> Blake3Hash {
  let mut buf = [MERKLE_LEAF_PREFIX; 1 + BLAKE3_HASH_LEN];
  buf[1..].copy_from_slice(entry_hash.as_bytes());
  blake3_hash(&buf)
}

/// Domain-separated RFC 9162 interior node hash (`BLAKE3(0x01 || left || right)`).
#[inline]
pub fn merkle_node_hash(left: &Blake3Hash, right: &Blake3Hash) -> Blake3Hash {
  let mut buf = [MERKLE_NODE_PREFIX; 1 + 2 * BLAKE3_HASH_LEN];
  buf[1..1 + BLAKE3_HASH_LEN].copy_from_slice(left.as_bytes());
  buf[1 + BLAKE3_HASH_LEN..].copy_from_slice(right.as_bytes());
  blake3_hash(&buf)
}

/// Largest power of two strictly less than `n` (requires `n >= 2`).
#[cfg(feature = "ledger")]
#[inline]
pub(crate) const fn largest_power_of_two_less_than(n: u64) -> u64 {
  1u64 << (63 - (n - 1).leading_zeros())
}

#[inline]
fn fold_peaks(peaks: &[Blake3Hash]) -> Option<Blake3Hash> {
  let (&last, init) = peaks.split_last()?;
  Some(init.iter().rev().fold(last, |acc, left| merkle_node_hash(left, &acc)))
}

/// Compact O(log N) append-only BLAKE3 Merkle frontier storing at most 64 subtree peaks.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MerkleFrontier {
  size: u64,
  peaks: Vec<Blake3Hash>,
}

impl MerkleFrontier {
  pub const fn new() -> Self {
    Self { size: 0, peaks: Vec::new() }
  }
  #[cfg(feature = "ledger")]
  pub(crate) fn from_parts(size: u64, peaks: Vec<Blake3Hash>) -> Result<Self, IntegrityError> {
    let expected = size.count_ones() as usize;
    if peaks.len() != expected {
      return Err(IntegrityError::Serialization(alloc::format!("merkle frontier peak count mismatch: expected {expected} for size {size}, got {}", peaks.len())));
    }
    Ok(Self { size, peaks })
  }
  #[inline]
  pub const fn len(&self) -> u64 {
    self.size
  }
  #[inline]
  pub const fn is_empty(&self) -> bool {
    self.size == 0
  }
  #[inline]
  pub fn peaks(&self) -> &[Blake3Hash] {
    &self.peaks
  }
  pub fn push(&mut self, entry_hash: &Blake3Hash) {
    self.push_leaf_hash(merkle_leaf_hash(entry_hash));
  }
  #[inline]
  pub(crate) fn push_leaf_hash(&mut self, mut cur: Blake3Hash) {
    let mut s = self.size;
    while (s & 1) == 1 {
      if let Some(left) = self.peaks.pop() {
        cur = merkle_node_hash(&left, &cur);
      }
      s >>= 1;
    }
    self.peaks.push(cur);
    self.size += 1;
  }
  pub fn root(&self) -> Blake3Hash {
    fold_peaks(&self.peaks).unwrap_or_else(merkle_empty_root)
  }
  #[cfg(feature = "ledger")]
  pub(crate) fn subtree_hash(&self, lo: u64, hi: u64) -> Option<Blake3Hash> {
    if lo >= hi || hi > self.size {
      return None;
    }
    let (mut pos, mut rem, mut idx, mut start_idx, mut end_idx) = (0u64, self.size, 0usize, None, None);
    while rem != 0 {
      let span = 1u64 << (63 - rem.leading_zeros());
      if pos == lo {
        start_idx = Some(idx);
      }
      pos += span;
      idx += 1;
      if pos == hi {
        end_idx = Some(idx);
        break;
      }
      rem ^= span;
    }
    fold_peaks(self.peaks.get(start_idx?..end_idx?)?)
  }
}

/// Compact RFC 9162 Merkle inclusion (audit) proof for `leaf_index` in a tree of size `tree_size`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleInclusionProof {
  pub leaf_index: u64,
  pub tree_size: u64,
  #[serde(deserialize_with = "de_bounded_proof_hashes")]
  pub hashes: Vec<Blake3Hash>,
}
impl MerkleInclusionProof {
  pub fn verify_inclusion(&self, entry_hash: &Blake3Hash, root: &Blake3Hash) -> Result<(), IntegrityError> {
    verify_inclusion(self, entry_hash, root)
  }
}

#[inline]
fn check_merkle_digest(label: &str, expected: Blake3Hash, actual: Blake3Hash) -> Result<(), IntegrityError> {
  (expected == actual).then_some(()).ok_or_else(|| IntegrityError::DigestMismatch { label: label.into(), expected, actual })
}

#[inline]
fn advance_rfc9162(fn_idx: &mut u64, sn: &mut u64, hashes: &[Blake3Hash], mut step: impl FnMut(&Blake3Hash, bool)) -> Result<(), IntegrityError> {
  for h in hashes {
    if *sn == 0 {
      return Err(IntegrityError::VerificationFailed);
    }
    let is_left = (*fn_idx & 1) == 1 || *fn_idx == *sn;
    step(h, is_left);
    if is_left {
      while (*fn_idx & 1) == 0 && *fn_idx != 0 {
        *fn_idx >>= 1;
        *sn >>= 1;
      }
    }
    *fn_idx >>= 1;
    *sn >>= 1;
  }
  (*sn == 0).then_some(()).ok_or(IntegrityError::VerificationFailed)
}

/// Verifies an RFC 9162 [`MerkleInclusionProof`] against `entry_hash` and `root`.
pub fn verify_inclusion(proof: &MerkleInclusionProof, entry_hash: &Blake3Hash, root: &Blake3Hash) -> Result<(), IntegrityError> {
  if proof.tree_size == 0 || proof.leaf_index >= proof.tree_size {
    return Err(IntegrityError::SequenceMismatch { index: 0, expected: proof.tree_size, actual: proof.leaf_index });
  }
  if proof.hashes.len() > MAX_MERKLE_PROOF_LEN {
    return Err(IntegrityError::VerificationFailed);
  }
  let (mut fn_idx, mut sn, mut r) = (proof.leaf_index, proof.tree_size - 1, merkle_leaf_hash(entry_hash));
  advance_rfc9162(&mut fn_idx, &mut sn, &proof.hashes, |p, left| r = if left { merkle_node_hash(p, &r) } else { merkle_node_hash(&r, p) })?;
  check_merkle_digest("merkle inclusion proof", *root, r)
}

/// Compact RFC 9162 Merkle consistency proof authenticating append-only growth from `old_size` to `new_size`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MerkleConsistencyProof {
  pub old_size: u64,
  pub new_size: u64,
  #[serde(deserialize_with = "de_bounded_proof_hashes")]
  pub hashes: Vec<Blake3Hash>,
}
impl MerkleConsistencyProof {
  pub fn verify_consistency(&self, old_root: &Blake3Hash, new_root: &Blake3Hash) -> Result<(), IntegrityError> {
    verify_consistency(self, old_root, new_root)
  }
}

/// Verifies an RFC 9162 [`MerkleConsistencyProof`] between `(old_size, old_root)` and `(new_size, new_root)`.
pub fn verify_consistency(proof: &MerkleConsistencyProof, old_root: &Blake3Hash, new_root: &Blake3Hash) -> Result<(), IntegrityError> {
  if proof.old_size > proof.new_size {
    return Err(IntegrityError::SequenceMismatch { index: 0, expected: proof.old_size, actual: proof.new_size });
  }
  if proof.hashes.len() > MAX_MERKLE_PROOF_LEN {
    return Err(IntegrityError::VerificationFailed);
  }
  if proof.old_size == 0 {
    if !proof.hashes.is_empty() {
      return Err(IntegrityError::VerificationFailed);
    }
    check_merkle_digest("merkle consistency old root", merkle_empty_root(), *old_root)?;
    if proof.new_size == 0 {
      check_merkle_digest("merkle consistency new root", merkle_empty_root(), *new_root)?;
    }
    return Ok(());
  }
  if proof.old_size == proof.new_size {
    if !proof.hashes.is_empty() {
      return Err(IntegrityError::VerificationFailed);
    }
    return check_merkle_digest("merkle consistency root", *old_root, *new_root);
  }
  let (mut fn_idx, mut sn) = (proof.old_size - 1, proof.new_size - 1);
  while (fn_idx & 1) == 1 {
    fn_idx >>= 1;
    sn >>= 1;
  }
  let (first, rest) = if proof.old_size.is_power_of_two() {
    (*old_root, proof.hashes.as_slice())
  } else {
    let (&head, tail) = proof.hashes.split_first().ok_or(IntegrityError::VerificationFailed)?;
    (head, tail)
  };
  let (mut fr, mut sr) = (first, first);
  advance_rfc9162(&mut fn_idx, &mut sn, rest, |c, left| {
    if left {
      fr = merkle_node_hash(c, &fr);
      sr = merkle_node_hash(c, &sr);
    } else {
      sr = merkle_node_hash(&sr, c);
    }
  })?;
  check_merkle_digest("merkle consistency old root", *old_root, fr)?;
  check_merkle_digest("merkle consistency new root", *new_root, sr)
}
