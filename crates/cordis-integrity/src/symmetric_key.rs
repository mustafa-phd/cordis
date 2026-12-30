//! 32-byte BLAKE3 symmetric authentication key and key-rotation ring.
//!
//! Designed as a `#![no_std]` + `alloc`, `wasm32`-compatible foundation shared across
//! subsystems that sign and verify symmetric MACs (such as HTTP signed cookies and
//! postponed SSR state envelopes).

use alloc::vec::Vec;
use core::fmt;

use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::IntegrityError;
use crate::hash::{BLAKE3_HASH_LEN, Blake3Hash, Blake3Hasher, blake3_hash, constant_time_eq_32};

/// Length in bytes of a [`SymmetricKey`] (256 bits / 32 bytes).
pub const SYMMETRIC_KEY_LEN: usize = BLAKE3_HASH_LEN;

/// 32-byte symmetric key for BLAKE3 keyed hashing / MACs.
///
/// Implements constant-time equality, redacted [`fmt::Debug`] output, and automatic
/// zeroization of key material on drop via [`ZeroizeOnDrop`].
#[derive(Clone, Eq)]
pub struct SymmetricKey([u8; SYMMETRIC_KEY_LEN]);

impl PartialEq for SymmetricKey {
  #[inline]
  fn eq(&self, other: &Self) -> bool {
    constant_time_eq_32(&self.0, &other.0)
  }
}

impl fmt::Debug for SymmetricKey {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_tuple("SymmetricKey").field(&"[REDACTED]").finish()
  }
}

impl Zeroize for SymmetricKey {
  fn zeroize(&mut self) {
    self.0.zeroize();
  }
}

impl ZeroizeOnDrop for SymmetricKey {}

impl Drop for SymmetricKey {
  fn drop(&mut self) {
    self.zeroize();
  }
}

impl SymmetricKey {
  /// Wraps a raw 32-byte key directly.
  #[inline]
  pub const fn from_bytes(bytes: [u8; SYMMETRIC_KEY_LEN]) -> Self {
    Self(bytes)
  }

  /// Derives a 32-byte key from arbitrary secret bytes using BLAKE3.
  #[inline]
  pub fn from_secret(secret: &[u8]) -> Self {
    Self(*blake3_hash(secret).as_bytes())
  }

  /// Wraps a 32-byte slice, returning [`IntegrityError::InvalidLength`] on mismatch.
  #[inline]
  pub fn try_from_slice(slice: &[u8]) -> Result<Self, IntegrityError> {
    crate::error::to_arr(slice, "symmetric key").map(Self)
  }

  /// Returns the underlying 32-byte key material.
  #[inline]
  pub const fn as_bytes(&self) -> &[u8; SYMMETRIC_KEY_LEN] {
    &self.0
  }

  /// Creates a keyed [`Blake3Hasher`] initialized with this key.
  #[inline]
  pub fn keyed_hasher(&self) -> Blake3Hasher {
    Blake3Hasher::new_keyed(&self.0)
  }

  /// Computes a single-shot BLAKE3 keyed hash (MAC) of `data`.
  #[inline]
  pub fn keyed_hash(&self, data: &[u8]) -> Blake3Hash {
    let mut h = self.keyed_hasher();
    h.update(data);
    h.finalize()
  }
}

impl AsRef<Self> for SymmetricKey {
  #[inline]
  fn as_ref(&self) -> &Self {
    self
  }
}

/// Primary signing key plus ordered fallback verification keys for zero-downtime key rotation.
#[derive(Clone, PartialEq, Eq)]
pub struct SymmetricKeyRing {
  primary: SymmetricKey,
  fallbacks: Vec<SymmetricKey>,
}

impl fmt::Debug for SymmetricKeyRing {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("SymmetricKeyRing").field("primary", &self.primary).field("fallbacks", &self.fallbacks.len()).finish()
  }
}

impl SymmetricKeyRing {
  /// Creates a key ring with the given primary signing key and no fallbacks.
  #[inline]
  pub const fn new(primary: SymmetricKey) -> Self {
    Self { primary, fallbacks: Vec::new() }
  }

  /// Appends a single fallback verification key to the ring.
  #[inline]
  pub fn with_fallback(mut self, key: SymmetricKey) -> Self {
    self.fallbacks.push(key);
    self
  }

  /// Appends multiple fallback verification keys to the ring.
  #[inline]
  pub fn with_fallbacks(mut self, keys: impl IntoIterator<Item = SymmetricKey>) -> Self {
    self.fallbacks.extend(keys);
    self
  }

  /// Returns the primary key used for signing and first-choice verification.
  #[inline]
  pub const fn primary(&self) -> &SymmetricKey {
    &self.primary
  }

  /// Returns the ordered fallback keys tried during verification.
  #[inline]
  pub fn fallbacks(&self) -> &[SymmetricKey] {
    &self.fallbacks
  }

  /// Iterates over the primary key followed by all fallback keys in order.
  #[inline]
  pub fn iter(&self) -> impl Iterator<Item = &SymmetricKey> {
    core::iter::once(&self.primary).chain(self.fallbacks.iter())
  }

  /// Verifies against the primary key first, then each fallback key in order.
  ///
  /// Returns `Some(false)` when verified by the primary key, `Some(true)` when
  /// verified by a fallback (rotated) key, or `None` when no key matches.
  #[inline]
  pub fn verify_with(&self, mut check: impl FnMut(&SymmetricKey) -> bool) -> Option<bool> {
    if check(&self.primary) {
      return Some(false);
    }
    self.fallbacks.iter().any(check).then_some(true)
  }
}

impl AsRef<SymmetricKey> for SymmetricKeyRing {
  #[inline]
  fn as_ref(&self) -> &SymmetricKey {
    &self.primary
  }
}

impl From<SymmetricKey> for SymmetricKeyRing {
  #[inline]
  fn from(primary: SymmetricKey) -> Self {
    Self::new(primary)
  }
}
