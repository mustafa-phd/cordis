//! BLAKE3 hashing, post-quantum cryptography (FIPS 204 ML-DSA-65 & FIPS 203 ML-KEM-768),
//! revocation-aware trust stores, signed envelopes, and tamper-evident audit ledgers.
//!
//! # Audit Status
//!
//! The `fips204` (FIPS 204 ML-DSA-65) and `fips203` (FIPS 203 ML-KEM-768) crates used under
//! the `pqc` feature implement the NIST post-quantum standards in pure Rust, but have not
//! undergone an independent third-party cryptographic audit. Review their audit status before
//! relying on them for high-assurance production deployments.

use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fmt;
use std::path::{Path, PathBuf};

pub mod codec;
#[cfg(feature = "ledger")]
pub mod ledger;
#[cfg(feature = "pqc")]
pub mod pqc;

pub use codec::{
  DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, HexDecodeError, PostcardCodec, PostcardDecodeError, decode_hex_array, decode_hex_bytes, decode_postcard, decode_postcard_bounded,
  decode_postcard_with_limits, encode_hex_lower, encode_postcard, hex_nibble,
};
#[cfg(feature = "ledger")]
pub use ledger::*;
#[cfg(feature = "pqc")]
pub use pqc::*;

pub const BLAKE3_HASH_LEN: usize = 32;
pub(crate) const MAX_ML_DSA_65_CONTEXT_LEN: usize = 255;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntegrityError {
  InvalidLength { kind: &'static str, expected: usize, actual: usize },
  InvalidHex(String),
  InvalidKey(String),
  ContextTooLong { actual: usize },
  SigningFailed(String),
  VerificationFailed,
  BadCiphertext(String),
  RevokedKey(Blake3Hash),
  UntrustedKey(Blake3Hash),
  Serialization(String),
  SequenceMismatch { index: usize, expected: u64, actual: u64 },
  BrokenLink { index: usize, expected: Blake3Hash, actual: Blake3Hash },
  EntryHashMismatch { index: usize, expected: Blake3Hash, actual: Blake3Hash },
  DigestMismatch { label: String, expected: Blake3Hash, actual: Blake3Hash },
  LimitExceeded { kind: &'static str, limit: usize, actual: usize },
  MerkleEntryEvicted { seq: u64, evicted_count: u64 },
  MerkleSequenceOutOfRange { seq: u64, tree_size: u64 },
  MerkleProofUnavailable(String),
  InvalidMerkleProof(String),
  InvalidThreshold { threshold: u16 },
  QuorumNotMet { required: u16, verified: usize },
}

impl fmt::Display for IntegrityError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::InvalidLength { kind, expected, actual } => write!(f, "invalid {kind} length: expected {expected} bytes, got {actual}"),
      Self::InvalidHex(m) => write!(f, "invalid hex digest: {m}"),
      Self::InvalidKey(m) => write!(f, "invalid key: {m}"),
      Self::ContextTooLong { actual } => write!(f, "ML-DSA-65 context length {actual} exceeds maximum {MAX_ML_DSA_65_CONTEXT_LEN}"),
      Self::SigningFailed(m) => write!(f, "ML-DSA-65 signing failed: {m}"),
      Self::VerificationFailed => f.write_str("ML-DSA-65 signature verification failed"),
      Self::BadCiphertext(m) => write!(f, "invalid ML-KEM-768 ciphertext: {m}"),
      Self::RevokedKey(id) => write!(f, "ML-DSA-65 key {id} is revoked"),
      Self::UntrustedKey(id) => write!(f, "ML-DSA-65 key {id} is not trusted"),
      Self::Serialization(m) => write!(f, "integrity postcard serialization error: {m}"),
      Self::SequenceMismatch { index, expected, actual } => write!(f, "ledger sequence mismatch at entry {index}: expected {expected}, got {actual}"),
      Self::BrokenLink { index, expected, actual } => write!(f, "broken ledger hash link at entry {index}: expected prev_hash {expected}, got {actual}"),
      Self::EntryHashMismatch { index, expected, actual } => write!(f, "ledger entry hash mismatch at entry {index}: expected {expected}, got {actual}"),
      Self::DigestMismatch { label, expected, actual } => write!(f, "BLAKE3 digest mismatch for {label}: expected {expected}, got {actual}"),
      Self::LimitExceeded { kind, limit, actual } => write!(f, "{kind} limit exceeded: max {limit}, got {actual}"),
      Self::MerkleEntryEvicted { seq, evicted_count } => write!(f, "ledger entry {seq} was evicted (evicted_count={evicted_count})"),
      Self::MerkleSequenceOutOfRange { seq, tree_size } => write!(f, "ledger sequence {seq} out of range for tree size {tree_size}"),
      Self::MerkleProofUnavailable(m) => write!(f, "merkle proof unavailable: {m}"),
      Self::InvalidMerkleProof(m) => write!(f, "invalid merkle proof: {m}"),
      Self::InvalidThreshold { threshold } => write!(f, "invalid signature quorum threshold {threshold}: must be at least 1"),
      Self::QuorumNotMet { required, verified } => write!(f, "signature quorum not met: required {required} distinct valid signer(s), verified {verified}"),
    }
  }
}

impl std::error::Error for IntegrityError {}

pub(crate) fn to_arr<const N: usize>(slice: &[u8], kind: &'static str) -> Result<[u8; N], IntegrityError> {
  slice.try_into().map_err(|_| IntegrityError::InvalidLength { kind, expected: N, actual: slice.len() })
}

pub(crate) fn ser_err(e: impl fmt::Display) -> IntegrityError {
  IntegrityError::Serialization(e.to_string())
}

pub fn sidecar_path_for(path: &Path, ext: &str) -> PathBuf {
  let mut os = path.as_os_str().to_os_string();
  os.push(".");
  os.push(ext);
  PathBuf::from(os)
}

#[inline]
pub fn blake3_hash(d: &[u8]) -> Blake3Hash {
  Blake3Hash(*blake3::hash(d).as_bytes())
}

#[inline]
pub fn blake3_keyed_hash(k: &[u8; BLAKE3_HASH_LEN], d: &[u8]) -> Blake3Hash {
  Blake3Hash(*blake3::keyed_hash(k, d).as_bytes())
}

#[inline]
pub fn blake3_derive_key(c: &str, m: &[u8]) -> Blake3Hash {
  Blake3Hash(blake3::derive_key(c, m))
}

#[inline]
pub fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
  blake3::Hash::from(*a) == blake3::Hash::from(*b)
}

pub fn blake3_hash_postcard_with_domain<T: Serialize>(domain: &[u8], v: &T) -> Result<Blake3Hash, IntegrityError> {
  let mut hasher = blake3::Hasher::new();
  hasher.update(domain);
  postcard::serialize_with_flavor(v, Blake3Flavor(hasher)).map_err(ser_err)
}

pub fn blake3_hash_postcard<T: Serialize>(v: &T) -> Result<Blake3Hash, IntegrityError> {
  blake3_hash_postcard_with_domain(b"", v)
}

#[inline]
pub fn sha256_hex(d: &[u8]) -> String {
  crate::codec::encode_hex_lower(&sha256_bytes(d))
}

#[inline]
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
  Sha256::digest(data).into()
}

#[allow(clippy::derived_hash_with_manual_eq)]
#[derive(Clone, Copy, Eq, PartialOrd, Ord, Hash, Default, serde::Serialize, serde::Deserialize)]
#[repr(transparent)]
pub struct Blake3Hash([u8; BLAKE3_HASH_LEN]);

impl Blake3Hash {
  pub const ZERO: Self = Self([0u8; BLAKE3_HASH_LEN]);

  #[inline]
  pub const fn from_bytes(b: [u8; BLAKE3_HASH_LEN]) -> Self {
    Self(b)
  }

  #[inline]
  pub const fn as_bytes(&self) -> &[u8; BLAKE3_HASH_LEN] {
    &self.0
  }

  pub fn try_from_slice(s: &[u8]) -> Result<Self, IntegrityError> {
    to_arr(s, "BLAKE3 hash").map(Self)
  }

  pub fn to_hex(&self) -> String {
    crate::codec::encode_hex_lower(&self.0)
  }

  pub fn from_hex(h: &str) -> Result<Self, IntegrityError> {
    crate::codec::decode_hex_array::<BLAKE3_HASH_LEN>(h).map(Self).map_err(|e| IntegrityError::InvalidHex(e.to_string()))
  }
}

impl fmt::Debug for Blake3Hash {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "Blake3Hash({})", self.to_hex())
  }
}

impl PartialEq for Blake3Hash {
  #[inline]
  fn eq(&self, o: &Self) -> bool {
    blake3::Hash::from(self.0) == blake3::Hash::from(o.0)
  }
}

impl fmt::Display for Blake3Hash {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.to_hex())
  }
}

impl AsRef<[u8]> for Blake3Hash {
  fn as_ref(&self) -> &[u8] {
    &self.0
  }
}

impl From<[u8; BLAKE3_HASH_LEN]> for Blake3Hash {
  fn from(b: [u8; BLAKE3_HASH_LEN]) -> Self {
    Self(b)
  }
}

impl From<Blake3Hash> for [u8; BLAKE3_HASH_LEN] {
  fn from(h: Blake3Hash) -> Self {
    h.0
  }
}

#[derive(Clone)]
pub struct Blake3Hasher {
  inner: blake3::Hasher,
}

impl Default for Blake3Hasher {
  fn default() -> Self {
    Self::new()
  }
}

impl fmt::Debug for Blake3Hasher {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Blake3Hasher").finish_non_exhaustive()
  }
}

impl Blake3Hasher {
  pub fn new() -> Self {
    Self { inner: blake3::Hasher::new() }
  }

  pub fn update(&mut self, i: &[u8]) -> &mut Self {
    self.inner.update(i);
    self
  }

  pub fn update_len_prefixed(&mut self, i: &[u8]) -> &mut Self {
    self.inner.update(&(i.len() as u64).to_le_bytes()).update(i);
    self
  }

  pub fn finalize(&self) -> Blake3Hash {
    Blake3Hash(*self.inner.finalize().as_bytes())
  }
}

struct Blake3Flavor(blake3::Hasher);

impl postcard::ser_flavors::Flavor for Blake3Flavor {
  type Output = Blake3Hash;

  fn try_push(&mut self, b: u8) -> postcard::Result<()> {
    self.0.update(&[b]);
    Ok(())
  }

  fn try_extend(&mut self, b: &[u8]) -> postcard::Result<()> {
    self.0.update(b);
    Ok(())
  }

  fn finalize(self) -> postcard::Result<Blake3Hash> {
    Ok(Blake3Hash(*self.0.finalize().as_bytes()))
  }
}
