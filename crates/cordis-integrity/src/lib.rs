//! BLAKE3 & SHA-256 hashing, post-quantum cryptography (FIPS 204 ML-DSA-65),
//! revocation-aware trust stores, bounded postcard codec, and tamper-evident audit ledgers.
//!
//! # Audit Status
//!
//! The `fips204` (FIPS 204 ML-DSA-65) crate used under the `pqc` feature implements the NIST
//! post-quantum standard in pure Rust, but has not undergone an independent third-party
//! cryptographic audit. Review its audit status before relying on it for high-assurance
//! production deployments.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

#[cfg(feature = "hash")]
use alloc::string::{String, ToString};
#[cfg(feature = "hash")]
use core::fmt;
#[cfg(feature = "hash")]
use sha2::{Digest, Sha256};
#[cfg(feature = "std")]
use std::path::{Path, PathBuf};

pub use codec::{
  DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, HexDecodeError, PostcardCodec, PostcardDecodeError, decode_hex_array, decode_hex_bytes, decode_postcard, decode_postcard_bounded,
  decode_postcard_seed_with_limits, decode_postcard_with_limits, encode_hex_lower, encode_postcard, hex_nibble,
};
#[cfg(feature = "ledger")]
pub use ledger::*;
#[cfg(feature = "pqc")]
pub use pqc::*;

#[cfg(feature = "hash")]
pub const BLAKE3_HASH_LEN: usize = 32;
#[cfg(feature = "hash")]
const MAX_ML_DSA_65_CONTEXT_LEN: usize = 255;

#[cfg(feature = "hash")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IntegrityError {
  InvalidLength { kind: &'static str, expected: usize, actual: usize },
  InvalidHex(String),
  InvalidKey(String),
  ContextTooLong { actual: usize },
  SigningFailed(String),
  VerificationFailed,
  RevokedKey(Blake3Hash),
  UntrustedKey(Blake3Hash),
  Serialization(String),
  SequenceMismatch { index: usize, expected: u64, actual: u64 },
  BrokenLink { index: usize, expected: Blake3Hash, actual: Blake3Hash },
  EntryHashMismatch { index: usize, expected: Blake3Hash, actual: Blake3Hash },
  DigestMismatch { label: String, expected: Blake3Hash, actual: Blake3Hash },
  LimitExceeded { kind: &'static str, limit: usize, actual: usize },
  Io { path: String, message: String },
}

#[cfg(feature = "hash")]
impl fmt::Display for IntegrityError {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
      Self::InvalidLength { kind, expected, actual } => write!(f, "invalid {kind} length: expected {expected} bytes, got {actual}"),
      Self::InvalidHex(m) => write!(f, "invalid hex digest: {m}"),
      Self::InvalidKey(m) => write!(f, "invalid key: {m}"),
      Self::ContextTooLong { actual } => write!(f, "ML-DSA-65 context length {actual} exceeds maximum {MAX_ML_DSA_65_CONTEXT_LEN}"),
      Self::SigningFailed(m) => write!(f, "ML-DSA-65 signing failed: {m}"),
      Self::VerificationFailed => f.write_str("ML-DSA-65 signature verification failed"),
      Self::RevokedKey(id) => write!(f, "ML-DSA-65 key {id} is revoked"),
      Self::UntrustedKey(id) => write!(f, "ML-DSA-65 key {id} is not trusted"),
      Self::Serialization(m) => write!(f, "integrity postcard serialization error: {m}"),
      Self::SequenceMismatch { index, expected, actual } => write!(f, "ledger sequence mismatch at entry {index}: expected {expected}, got {actual}"),
      Self::BrokenLink { index, expected, actual } => write!(f, "broken ledger hash link at entry {index}: expected prev_hash {expected}, got {actual}"),
      Self::EntryHashMismatch { index, expected, actual } => write!(f, "ledger entry hash mismatch at entry {index}: expected {expected}, got {actual}"),
      Self::DigestMismatch { label, expected, actual } => write!(f, "BLAKE3 digest mismatch for {label}: expected {expected}, got {actual}"),
      Self::LimitExceeded { kind, limit, actual } => write!(f, "{kind} limit exceeded: max {limit}, got {actual}"),
      Self::Io { path, message } => write!(f, "I/O error for {path}: {message}"),
    }
  }
}

#[cfg(feature = "hash")]
impl core::error::Error for IntegrityError {}

#[cfg(feature = "hash")]
fn to_arr<const N: usize>(slice: &[u8], kind: &'static str) -> Result<[u8; N], IntegrityError> {
  slice.try_into().map_err(|_| IntegrityError::InvalidLength { kind, expected: N, actual: slice.len() })
}

#[cfg(any(feature = "ledger", feature = "pqc"))]
fn ser_err(e: impl fmt::Display) -> IntegrityError {
  IntegrityError::Serialization(e.to_string())
}

#[cfg(any(feature = "ledger", feature = "pqc"))]
fn map_decode_err(err: PostcardDecodeError, bytes_kind: &'static str, label: &str) -> IntegrityError {
  match err {
    PostcardDecodeError::PayloadTooLarge { actual, max } => IntegrityError::LimitExceeded { kind: bytes_kind, limit: max, actual },
    PostcardDecodeError::DepthExceeded { max } => IntegrityError::Serialization(format!("failed to decode {label}: nesting depth exceeded ({max})")),
    PostcardDecodeError::TrailingBytes { count } => IntegrityError::Serialization(format!("failed to decode {label} (unexpected {count} trailing byte(s))")),
    PostcardDecodeError::Postcard(postcard::Error::DeserializeBadEncoding) => IntegrityError::Serialization(format!("failed to decode {label} (invalid encoding or unexpected trailing byte)")),
    PostcardDecodeError::Postcard(other) => IntegrityError::Serialization(format!("failed to decode {label}: {other}")),
  }
}

#[cfg(feature = "std")]
pub fn sidecar_path_for(path: &Path, ext: &str) -> PathBuf {
  let mut os = path.as_os_str().to_os_string();
  os.push(".");
  os.push(ext);
  PathBuf::from(os)
}

#[cfg(feature = "hash")]
#[inline]
pub fn blake3_hash(d: &[u8]) -> Blake3Hash {
  Blake3Hash(*blake3::hash(d).as_bytes())
}

#[cfg(feature = "hash")]
#[inline]
pub fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
  blake3::Hash::from(*a) == blake3::Hash::from(*b)
}

#[cfg(feature = "hash")]
#[inline]
pub fn sha256_hex(d: &[u8]) -> String {
  crate::codec::encode_hex_lower(&sha256_bytes(d))
}

#[cfg(feature = "hash")]
#[inline]
pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
  Sha256::digest(data).into()
}

#[cfg(feature = "hash")]
#[allow(clippy::derived_hash_with_manual_eq)]
#[derive(Clone, Copy, Eq, PartialOrd, Ord, Hash, Default, serde::Serialize, serde::Deserialize)]
#[repr(transparent)]
pub struct Blake3Hash([u8; BLAKE3_HASH_LEN]);

#[cfg(feature = "hash")]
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
#[cfg(feature = "hash")]
impl fmt::Debug for Blake3Hash {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    write!(f, "Blake3Hash({})", self.to_hex())
  }
}
#[cfg(feature = "hash")]
impl PartialEq for Blake3Hash {
  #[inline]
  fn eq(&self, o: &Self) -> bool {
    blake3::Hash::from(self.0) == blake3::Hash::from(o.0)
  }
}
#[cfg(feature = "hash")]
impl fmt::Display for Blake3Hash {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.write_str(&self.to_hex())
  }
}
#[cfg(feature = "hash")]
impl AsRef<[u8]> for Blake3Hash {
  fn as_ref(&self) -> &[u8] {
    &self.0
  }
}
#[cfg(feature = "hash")]
impl From<[u8; BLAKE3_HASH_LEN]> for Blake3Hash {
  fn from(b: [u8; BLAKE3_HASH_LEN]) -> Self {
    Self(b)
  }
}
#[cfg(feature = "hash")]
impl From<Blake3Hash> for [u8; BLAKE3_HASH_LEN] {
  fn from(h: Blake3Hash) -> Self {
    h.0
  }
}

#[cfg(feature = "hash")]
#[derive(Clone)]
pub struct Blake3Hasher {
  inner: blake3::Hasher,
}
#[cfg(feature = "hash")]
impl Default for Blake3Hasher {
  fn default() -> Self {
    Self::new()
  }
}
#[cfg(feature = "hash")]
impl fmt::Debug for Blake3Hasher {
  fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    f.debug_struct("Blake3Hasher").finish_non_exhaustive()
  }
}
#[cfg(feature = "hash")]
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

/// Shared `postcard` binary serialization and strict ASCII hex helpers.
pub mod codec {
  use alloc::string::String;
  use alloc::vec;
  use alloc::vec::Vec;
  use core::cell::Cell;
  use core::fmt;
  use core::marker::PhantomData;
  use serde::Serialize;
  use serde::de::{self, DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor};

  pub const DEFAULT_MAX_POSTCARD_BYTES: usize = 4 * 1024 * 1024;
  pub const DEFAULT_MAX_POSTCARD_DEPTH: usize = 128;

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub enum PostcardDecodeError {
    PayloadTooLarge { actual: usize, max: usize },
    DepthExceeded { max: usize },
    TrailingBytes { count: usize },
    Postcard(postcard::Error),
  }

  impl fmt::Display for PostcardDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      match self {
        Self::PayloadTooLarge { actual, max } => write!(f, "postcard payload {actual} exceeds {max} bytes"),
        Self::DepthExceeded { max } => write!(f, "postcard nesting depth exceeded ({max})"),
        Self::TrailingBytes { count } => write!(f, "unexpected {count} trailing byte(s) in postcard"),
        Self::Postcard(e) => fmt::Display::fmt(e, f),
      }
    }
  }

  impl core::error::Error for PostcardDecodeError {}

  impl From<postcard::Error> for PostcardDecodeError {
    fn from(e: postcard::Error) -> Self {
      Self::Postcard(e)
    }
  }

  #[derive(Debug, Clone, Copy, PartialEq, Eq)]
  pub enum HexDecodeError {
    InvalidLength { expected: usize, actual: usize },
    OddLength { actual: usize },
    InvalidByte { offset: usize, byte: u8 },
  }

  impl fmt::Display for HexDecodeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      match self {
        Self::InvalidLength { expected, actual } => write!(f, "expected {expected} hex chars, got {actual}"),
        Self::OddLength { actual } => write!(f, "expected even number of hex chars, got {actual}"),
        Self::InvalidByte { offset, .. } => write!(f, "invalid hex byte at offset {offset}"),
      }
    }
  }

  impl core::error::Error for HexDecodeError {}

  #[inline]
  pub fn hex_nibble(b: u8) -> Option<u8> {
    match b {
      b'0'..=b'9' => Some(b - b'0'),
      b'a'..=b'f' => Some(b - b'a' + 10),
      b'A'..=b'F' => Some(b - b'A' + 10),
      _ => None,
    }
  }

  #[inline]
  pub fn encode_postcard<T: Serialize + ?Sized>(value: &T) -> Result<Vec<u8>, postcard::Error> {
    postcard::to_allocvec(value)
  }

  #[inline]
  pub fn decode_postcard<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, postcard::Error> {
    decode_postcard_bounded(bytes).map_err(|e| match e {
      PostcardDecodeError::Postcard(err) => err,
      PostcardDecodeError::PayloadTooLarge { .. } | PostcardDecodeError::DepthExceeded { .. } | PostcardDecodeError::TrailingBytes { .. } => postcard::Error::DeserializeBadEncoding,
    })
  }

  #[inline]
  pub fn decode_postcard_bounded<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, PostcardDecodeError> {
    decode_postcard_with_limits(bytes, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH)
  }

  pub fn decode_postcard_with_limits<T: DeserializeOwned>(bytes: &[u8], max_bytes: usize, max_depth: usize) -> Result<T, PostcardDecodeError> {
    decode_postcard_seed_with_limits(bytes, max_bytes, max_depth, PhantomData::<T>)
  }

  pub fn decode_postcard_seed_with_limits<'de, S: DeserializeSeed<'de>>(bytes: &'de [u8], max_bytes: usize, max_depth: usize, seed: S) -> Result<S::Value, PostcardDecodeError> {
    if bytes.len() > max_bytes {
      return Err(PostcardDecodeError::PayloadTooLarge { actual: bytes.len(), max: max_bytes });
    }
    let mut inner = postcard::Deserializer::from_bytes(bytes);
    let st = DepthState(Cell::new(0), max_depth, Cell::new(false));
    let val = seed.deserialize(DepthWrap(&mut inner, &st)).map_err(|e| if st.2.get() { PostcardDecodeError::DepthExceeded { max: max_depth } } else { e.into() })?;
    let rem = inner.finalize()?;
    if !rem.is_empty() {
      return Err(PostcardDecodeError::TrailingBytes { count: rem.len() });
    }
    Ok(val)
  }

  struct DepthState(Cell<usize>, usize, Cell<bool>);
  struct DepthGuard<'a>(&'a DepthState);

  impl Drop for DepthGuard<'_> {
    fn drop(&mut self) {
      self.0.0.set(self.0.0.get().saturating_sub(1));
    }
  }

  impl DepthState {
    fn enter<E: de::Error>(&self) -> Result<DepthGuard<'_>, E> {
      let cur = self.0.get();
      if cur >= self.1 {
        self.2.set(true);
        return Err(de::Error::custom("postcard nesting depth exceeded"));
      }
      self.0.set(cur + 1);
      Ok(DepthGuard(self))
    }
  }

  struct DepthWrap<'a, T>(T, &'a DepthState);

  macro_rules! impl_depth_wrap {
    (dl: $($m:ident($($a:ident: $t:ty),*)),*; dn: $($nm:ident($($na:ident: $nt:ty),*)),*; vv: $($vm:ident($($va:ident: $vt:ty)?)),*; vw: $($wm:ident<$wb:ident>),*) => {
      impl<'a, 'de, D: Deserializer<'de>> Deserializer<'de> for DepthWrap<'a, D> {
        type Error = D::Error;
        fn is_human_readable(&self) -> bool { self.0.is_human_readable() }
        $(fn $m<V: Visitor<'de>>(self, $($a: $t,)* v: V) -> Result<V::Value, Self::Error> { self.0.$m($($a,)* v) })*
        $(fn $nm<V: Visitor<'de>>(self, $($na: $nt,)* v: V) -> Result<V::Value, Self::Error> { let _g = self.1.enter::<Self::Error>()?; self.0.$nm($($na,)* DepthWrap(v, self.1)) })*
      }
      impl<'a, 'de, V: Visitor<'de>> Visitor<'de> for DepthWrap<'a, V> {
        type Value = V::Value;
        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { self.0.expecting(f) }
        $(fn $vm<E: de::Error>(self $(, $va: $vt)?) -> Result<Self::Value, E> { self.0.$vm($($va)?) })*
        $(fn $wm<T: $wb<'de>>(self, x: T) -> Result<Self::Value, T::Error> { self.0.$wm(DepthWrap(x, self.1)) })*
      }
      impl<'a, 'de, A: SeqAccess<'de>> SeqAccess<'de> for DepthWrap<'a, A> {
        type Error = A::Error;
        fn next_element_seed<T: DeserializeSeed<'de>>(&mut self, s: T) -> Result<Option<T::Value>, Self::Error> { self.0.next_element_seed(DepthWrap(s, self.1)) }
        fn size_hint(&self) -> Option<usize> { self.0.size_hint() }
      }
      impl<'a, 'de, A: MapAccess<'de>> MapAccess<'de> for DepthWrap<'a, A> {
        type Error = A::Error;
        fn next_key_seed<K: DeserializeSeed<'de>>(&mut self, s: K) -> Result<Option<K::Value>, Self::Error> { self.0.next_key_seed(DepthWrap(s, self.1)) }
        fn next_value_seed<V: DeserializeSeed<'de>>(&mut self, s: V) -> Result<V::Value, Self::Error> { self.0.next_value_seed(DepthWrap(s, self.1)) }
        fn next_entry_seed<K: DeserializeSeed<'de>, V: DeserializeSeed<'de>>(&mut self, k: K, v: V) -> Result<Option<(K::Value, V::Value)>, Self::Error> {
          self.0.next_entry_seed(DepthWrap(k, self.1), DepthWrap(v, self.1))
        }
        fn size_hint(&self) -> Option<usize> { self.0.size_hint() }
      }
      impl<'a, 'de, A: EnumAccess<'de>> EnumAccess<'de> for DepthWrap<'a, A> {
        type Error = A::Error;
        type Variant = DepthWrap<'a, A::Variant>;
        fn variant_seed<V: DeserializeSeed<'de>>(self, s: V) -> Result<(V::Value, Self::Variant), Self::Error> {
          let (v, r) = self.0.variant_seed(DepthWrap(s, self.1))?;
          Ok((v, DepthWrap(r, self.1)))
        }
      }
      impl<'a, 'de, A: VariantAccess<'de>> VariantAccess<'de> for DepthWrap<'a, A> {
        type Error = A::Error;
        fn unit_variant(self) -> Result<(), Self::Error> { self.0.unit_variant() }
        fn newtype_variant_seed<T: DeserializeSeed<'de>>(self, s: T) -> Result<T::Value, Self::Error> { self.0.newtype_variant_seed(DepthWrap(s, self.1)) }
        fn tuple_variant<V: Visitor<'de>>(self, l: usize, v: V) -> Result<V::Value, Self::Error> { self.0.tuple_variant(l, DepthWrap(v, self.1)) }
        fn struct_variant<V: Visitor<'de>>(self, f: &'static [&'static str], v: V) -> Result<V::Value, Self::Error> { self.0.struct_variant(f, DepthWrap(v, self.1)) }
      }
      impl<'a, 'de, T: DeserializeSeed<'de>> DeserializeSeed<'de> for DepthWrap<'a, T> {
        type Value = T::Value;
        fn deserialize<D: Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> { self.0.deserialize(DepthWrap(d, self.1)) }
      }
    };
  }

  impl_depth_wrap!(
    dl: deserialize_bool(), deserialize_i8(), deserialize_i16(), deserialize_i32(), deserialize_i64(), deserialize_i128(), deserialize_u8(), deserialize_u16(), deserialize_u32(), deserialize_u64(),
      deserialize_u128(), deserialize_f32(), deserialize_f64(), deserialize_char(), deserialize_str(), deserialize_string(), deserialize_bytes(), deserialize_byte_buf(), deserialize_unit(),
      deserialize_unit_struct(n: &'static str), deserialize_identifier();
    dn: deserialize_any(), deserialize_option(), deserialize_newtype_struct(n: &'static str), deserialize_seq(), deserialize_tuple(l: usize), deserialize_tuple_struct(n: &'static str, l: usize),
      deserialize_map(), deserialize_struct(n: &'static str, f: &'static [&'static str]), deserialize_enum(n: &'static str, v: &'static [&'static str]), deserialize_ignored_any();
    vv: visit_bool(v: bool), visit_i8(v: i8), visit_i16(v: i16), visit_i32(v: i32), visit_i64(v: i64), visit_i128(v: i128), visit_u8(v: u8), visit_u16(v: u16), visit_u32(v: u32),
      visit_u64(v: u64), visit_u128(v: u128), visit_f32(v: f32), visit_f64(v: f64), visit_char(v: char), visit_str(v: &str), visit_borrowed_str(v: &'de str), visit_string(v: String),
      visit_bytes(v: &[u8]), visit_borrowed_bytes(v: &'de [u8]), visit_byte_buf(v: Vec<u8>), visit_none(), visit_unit();
    vw: visit_some<Deserializer>, visit_newtype_struct<Deserializer>, visit_seq<SeqAccess>, visit_map<MapAccess>, visit_enum<EnumAccess>
  );

  pub fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
      out.push(HEX[(b >> 4) as usize] as char);
      out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
  }

  fn decode_hex_into(bytes: &[u8], out: &mut [u8]) -> Result<(), HexDecodeError> {
    for (i, &[hi_b, lo_b]) in bytes.as_chunks::<2>().0.iter().enumerate() {
      let hi = hex_nibble(hi_b).ok_or(HexDecodeError::InvalidByte { offset: i * 2, byte: hi_b })?;
      let lo = hex_nibble(lo_b).ok_or(HexDecodeError::InvalidByte { offset: i * 2 + 1, byte: lo_b })?;
      out[i] = (hi << 4) | lo;
    }
    Ok(())
  }

  pub fn decode_hex_array<const N: usize>(hex: &str) -> Result<[u8; N], HexDecodeError> {
    let b = hex.as_bytes();
    if b.len() != N * 2 {
      return Err(HexDecodeError::InvalidLength { expected: N * 2, actual: b.len() });
    }
    let mut out = [0u8; N];
    decode_hex_into(b, &mut out)?;
    Ok(out)
  }

  pub fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, HexDecodeError> {
    let b = hex.as_bytes();
    if !b.len().is_multiple_of(2) {
      return Err(HexDecodeError::OddLength { actual: b.len() });
    }
    let mut out = vec![0u8; b.len() / 2];
    decode_hex_into(b, &mut out)?;
    Ok(out)
  }

  pub trait PostcardCodec: Serialize + DeserializeOwned {
    #[inline]
    fn to_postcard(&self) -> Result<Vec<u8>, postcard::Error> {
      encode_postcard(self)
    }

    #[inline]
    fn from_postcard(bytes: &[u8]) -> Result<Self, postcard::Error> {
      decode_postcard(bytes)
    }

    #[inline]
    fn from_postcard_bounded(bytes: &[u8]) -> Result<Self, PostcardDecodeError> {
      decode_postcard_bounded(bytes)
    }

    #[inline]
    fn from_postcard_with_limits(bytes: &[u8], max_bytes: usize, max_depth: usize) -> Result<Self, PostcardDecodeError> {
      decode_postcard_with_limits(bytes, max_bytes, max_depth)
    }
  }

  impl<T: Serialize + DeserializeOwned> PostcardCodec for T {}
}

/// Tamper-evident BLAKE3 hash-chained audit ledger with ML-DSA-65 checkpoints.
#[cfg(feature = "ledger")]
pub mod ledger {
  use std::cell::Cell;
  use std::collections::VecDeque;
  use std::fmt;
  use std::sync::atomic::{AtomicBool, Ordering};

  use crate::codec::{DEFAULT_MAX_POSTCARD_DEPTH, decode_postcard_seed_with_limits, encode_postcard};
  use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
  use serde::{Deserialize, Serialize};

  use crate::{Blake3Hash, Blake3Hasher, IntegrityError, blake3_hash, map_decode_err, ser_err};

  pub const DEFAULT_LEDGER_MAX_ENTRIES: usize = 65_536;
  const DEFAULT_LEDGER_MAX_BYTES: usize = 16 * 1024 * 1024;
  const DEFAULT_LEDGER_MAX_KIND_BYTES: usize = 1024;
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
    fn compute_entry_hash(seq: u64, prev: &Blake3Hash, payload: &Blake3Hash, kind: &str) -> Blake3Hash {
      let mut h = Blake3Hasher::new();
      h.update(LEDGER_DOMAIN).update(&seq.to_le_bytes()).update(prev.as_bytes()).update(payload.as_bytes()).update_len_prefixed(kind.as_bytes());
      h.finalize()
    }
  }

  struct LedgerWire {
    evicted_count: u64,
    anchor_prev_hash: Blake3Hash,
    entries: VecDeque<LedgerEntry>,
  }

  struct BoundedKindSeed<'a> {
    max_kind_bytes: usize,
    limit_err: &'a Cell<Option<IntegrityError>>,
  }

  impl<'de> DeserializeSeed<'de> for BoundedKindSeed<'_> {
    type Value = String;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
      d.deserialize_str(self)
    }
  }

  impl<'de> Visitor<'de> for BoundedKindSeed<'_> {
    type Value = String;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      write!(f, "ledger entry kind string (max {} bytes)", self.max_kind_bytes)
    }
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
      if v.len() > self.max_kind_bytes {
        let err = IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: self.max_kind_bytes, actual: v.len() };
        let msg = err.to_string();
        self.limit_err.set(Some(err));
        return Err(E::custom(msg));
      }
      Ok(v.to_owned())
    }
    fn visit_string<E: de::Error>(self, v: String) -> Result<Self::Value, E> {
      if v.len() > self.max_kind_bytes {
        let err = IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: self.max_kind_bytes, actual: v.len() };
        let msg = err.to_string();
        self.limit_err.set(Some(err));
        return Err(E::custom(msg));
      }
      Ok(v)
    }
  }

  struct BoundedEntrySeed<'a> {
    max_kind_bytes: usize,
    limit_err: &'a Cell<Option<IntegrityError>>,
  }

  impl<'de> DeserializeSeed<'de> for BoundedEntrySeed<'_> {
    type Value = LedgerEntry;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
      const FIELDS: &[&str] = &["seq", "prev_hash", "payload_hash", "kind", "entry_hash"];
      d.deserialize_struct("LedgerEntry", FIELDS, self)
    }
  }

  impl<'de> Visitor<'de> for BoundedEntrySeed<'_> {
    type Value = LedgerEntry;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.write_str("struct LedgerEntry")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
      let seq_num = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(0, &self))?;
      let prev_hash = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(1, &self))?;
      let payload_hash = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(2, &self))?;
      let kind = seq.next_element_seed(BoundedKindSeed { max_kind_bytes: self.max_kind_bytes, limit_err: self.limit_err })?.ok_or_else(|| de::Error::invalid_length(3, &self))?;
      let entry_hash = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(4, &self))?;
      Ok(LedgerEntry { seq: seq_num, prev_hash, payload_hash, kind, entry_hash })
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
      let (mut seq_num, mut prev_hash, mut payload_hash, mut kind, mut entry_hash) = (None, None, None, None, None);
      while let Some(key) = map.next_key::<String>()? {
        match key.as_str() {
          "seq" => seq_num = Some(map.next_value()?),
          "prev_hash" => prev_hash = Some(map.next_value()?),
          "payload_hash" => payload_hash = Some(map.next_value()?),
          "kind" => kind = Some(map.next_value_seed(BoundedKindSeed { max_kind_bytes: self.max_kind_bytes, limit_err: self.limit_err })?),
          "entry_hash" => entry_hash = Some(map.next_value()?),
          _ => {
            let _: de::IgnoredAny = map.next_value()?;
          }
        }
      }
      Ok(LedgerEntry {
        seq: seq_num.ok_or_else(|| de::Error::missing_field("seq"))?,
        prev_hash: prev_hash.ok_or_else(|| de::Error::missing_field("prev_hash"))?,
        payload_hash: payload_hash.ok_or_else(|| de::Error::missing_field("payload_hash"))?,
        kind: kind.ok_or_else(|| de::Error::missing_field("kind"))?,
        entry_hash: entry_hash.ok_or_else(|| de::Error::missing_field("entry_hash"))?,
      })
    }
  }

  struct BoundedEntriesSeed<'a> {
    max_entries: usize,
    max_kind_bytes: usize,
    limit_err: &'a Cell<Option<IntegrityError>>,
  }

  impl<'de> DeserializeSeed<'de> for BoundedEntriesSeed<'_> {
    type Value = VecDeque<LedgerEntry>;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
      d.deserialize_seq(self)
    }
  }

  impl<'de> Visitor<'de> for BoundedEntriesSeed<'_> {
    type Value = VecDeque<LedgerEntry>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      write!(f, "a sequence of at most {} ledger entries", self.max_entries)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
      let mut entries = VecDeque::new();
      while let Some(entry) = seq.next_element_seed(BoundedEntrySeed { max_kind_bytes: self.max_kind_bytes, limit_err: self.limit_err })? {
        if entries.len() >= self.max_entries {
          let actual = entries.len().saturating_add(1).saturating_add(seq.size_hint().unwrap_or(0));
          let err = IntegrityError::LimitExceeded { kind: "ledger entries", limit: self.max_entries, actual };
          let msg = err.to_string();
          self.limit_err.set(Some(err));
          return Err(de::Error::custom(msg));
        }
        entries.push_back(entry);
      }
      Ok(entries)
    }
  }

  struct LedgerWireSeed<'a> {
    max_entries: usize,
    max_kind_bytes: usize,
    limit_err: &'a Cell<Option<IntegrityError>>,
  }

  impl<'de> DeserializeSeed<'de> for LedgerWireSeed<'_> {
    type Value = LedgerWire;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
      d.deserialize_tuple(3, self)
    }
  }

  impl<'de> Visitor<'de> for LedgerWireSeed<'_> {
    type Value = LedgerWire;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.write_str("IntegrityLedger wire tuple (evicted_count, anchor_prev_hash, entries)")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
      let evicted_count = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(0, &self))?;
      let anchor_prev_hash = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(1, &self))?;
      let entries = seq
        .next_element_seed(BoundedEntriesSeed { max_entries: self.max_entries, max_kind_bytes: self.max_kind_bytes, limit_err: self.limit_err })?
        .ok_or_else(|| de::Error::invalid_length(2, &self))?;
      Ok(LedgerWire { evicted_count, anchor_prev_hash, entries })
    }
  }

  pub struct IntegrityLedger {
    entries: VecDeque<LedgerEntry>,
    max_entries: usize,
    evicted_count: u64,
    anchor_prev_hash: Blake3Hash,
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
      (&self.evicted_count, &self.anchor_prev_hash, &self.entries).serialize(s)
    }
  }

  impl<'de> Deserialize<'de> for IntegrityLedger {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
      let limit_err = Cell::new(None);
      let w = LedgerWireSeed { max_entries: DEFAULT_LEDGER_MAX_ENTRIES, max_kind_bytes: DEFAULT_LEDGER_MAX_KIND_BYTES, limit_err: &limit_err }.deserialize(d)?;
      Ok(Self::from_wire(w, DEFAULT_LEDGER_MAX_ENTRIES))
    }
  }

  impl IntegrityLedger {
    pub fn new() -> Self {
      Self::default()
    }
    pub fn with_max_entries(max_entries: usize) -> Self {
      Self { entries: VecDeque::new(), max_entries: max_entries.max(1), evicted_count: 0, anchor_prev_hash: Blake3Hash::ZERO, verified: AtomicBool::new(true) }
    }
    fn from_wire(w: LedgerWire, max_entries: usize) -> Self {
      Self { entries: w.entries, max_entries: max_entries.max(1), evicted_count: w.evicted_count, anchor_prev_hash: w.anchor_prev_hash, verified: AtomicBool::new(false) }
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
    pub fn len(&self) -> usize {
      self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
      self.entries.is_empty()
    }
    pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
      encode_postcard(self).map_err(ser_err)
    }

    pub fn append_postcard<T: Serialize>(&mut self, kind: impl Into<String>, payload: &T) -> Result<&LedgerEntry, IntegrityError> {
      let bytes = encode_postcard(payload).map_err(ser_err)?;
      Ok(self.append(kind, blake3_hash(&bytes)))
    }

    pub fn from_postcard_verified(bytes: &[u8]) -> Result<Self, IntegrityError> {
      let limit_err = Cell::new(None);
      let seed = LedgerWireSeed { max_entries: DEFAULT_LEDGER_MAX_ENTRIES, max_kind_bytes: DEFAULT_LEDGER_MAX_KIND_BYTES, limit_err: &limit_err };
      let w = decode_postcard_seed_with_limits(bytes, DEFAULT_LEDGER_MAX_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, seed)
        .map_err(|e| limit_err.take().unwrap_or_else(|| map_decode_err(e, "ledger bytes", "ledger")))?;
      let l = Self::from_wire(w, DEFAULT_LEDGER_MAX_ENTRIES);
      l.verify()?;
      Ok(l)
    }

    pub fn append(&mut self, kind: impl Into<String>, payload_hash: Blake3Hash) -> &LedgerEntry {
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
      if self.evicted_count.checked_add(self.entries.len() as u64).is_none() {
        return Err(IntegrityError::SequenceMismatch { index: self.entries.len(), expected: u64::MAX, actual: self.total_count() });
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
  pub const LEDGER_CHECKPOINT_VERSION: u16 = 1;
  #[cfg(feature = "pqc")]
  const LEDGER_CHECKPOINT_CONTEXT: &[u8] = b"cordis:integrity:ledger-checkpoint:v1";
  #[cfg(feature = "pqc")]
  const LEDGER_CHECKPOINT_DOMAIN: &[u8] = b"cordis:integrity:ledger-checkpoint:v1\0";
  #[cfg(feature = "pqc")]
  const LEDGER_CHECKPOINT_SIDECAR_EXT: &str = "sig";

  #[cfg(feature = "pqc")]
  #[derive(Debug, Clone, PartialEq, Eq)]
  pub struct LedgerCheckpoint {
    pub version: u16,
    pub entry_count: u64,
    pub head_hash: Blake3Hash,
    pub key_id: Blake3Hash,
    pub signature: crate::pqc::MlDsa65Signature,
  }

  #[cfg(feature = "pqc")]
  impl Serialize for LedgerCheckpoint {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
      self.as_envelope_ref().serialize(s)
    }
  }

  #[cfg(feature = "pqc")]
  impl<'de> Deserialize<'de> for LedgerCheckpoint {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
      crate::pqc::SignedEnvelope::<(u64, Blake3Hash)>::deserialize(d).map(Self::from_envelope)
    }
  }

  #[cfg(feature = "pqc")]
  impl LedgerCheckpoint {
    pub fn signing_payload(v: u16, n: u64, head: &Blake3Hash, key_id: &Blake3Hash) -> Blake3Hash {
      let mut h = Blake3Hasher::new();
      h.update(LEDGER_CHECKPOINT_DOMAIN).update(&v.to_le_bytes()).update(&n.to_le_bytes()).update(head.as_bytes()).update(key_id.as_bytes());
      h.finalize()
    }
    fn as_envelope_ref(&self) -> crate::pqc::SignedEnvelopeRef<'_, (u64, &Blake3Hash)> {
      crate::pqc::SignedEnvelopeRef { version: self.version, key_id: &self.key_id, body: (self.entry_count, &self.head_hash), signature: &self.signature }
    }
    fn from_envelope(env: crate::pqc::SignedEnvelope<(u64, Blake3Hash)>) -> Self {
      Self { version: env.version, entry_count: env.body.0, head_hash: env.body.1, key_id: env.key_id, signature: env.signature }
    }
    pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
      self.as_envelope_ref().to_postcard()
    }
    pub fn sidecar_path_for(p: &std::path::Path) -> std::path::PathBuf {
      crate::sidecar_path_for(p, LEDGER_CHECKPOINT_SIDECAR_EXT)
    }
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, IntegrityError> {
      crate::pqc::SignedEnvelope::<(u64, Blake3Hash)>::from_postcard(bytes, LEDGER_CHECKPOINT_VERSION, "ledger checkpoint").map(Self::from_envelope)
    }
    pub fn verify_signature(&self, pk: &crate::pqc::MlDsa65PublicKey) -> Result<(), IntegrityError> {
      self.as_envelope_ref().verify_signature(LEDGER_CHECKPOINT_VERSION, pk, |v, key_id, &(n, head)| Self::signing_payload(v, n, head, key_id), LEDGER_CHECKPOINT_CONTEXT, "ledger checkpoint")
    }
    pub fn verify_signature_with_trust_store(&self, store: &crate::pqc::TrustStore) -> Result<(), IntegrityError> {
      self
        .as_envelope_ref()
        .verify_with_trust_store(LEDGER_CHECKPOINT_VERSION, store, |v, key_id, &(n, head)| Self::signing_payload(v, n, head, key_id), LEDGER_CHECKPOINT_CONTEXT, "ledger checkpoint")
        .map(|_| ())
    }
  }

  #[cfg(feature = "pqc")]
  impl IntegrityLedger {
    #[cfg(not(target_arch = "wasm32"))]
    pub fn sign_checkpoint(&self, sk: &crate::pqc::MlDsa65SecretKey) -> Result<LedgerCheckpoint, IntegrityError> {
      self.build_cp(sk, false)
    }
    pub fn sign_checkpoint_deterministic(&self, sk: &crate::pqc::MlDsa65SecretKey) -> Result<LedgerCheckpoint, IntegrityError> {
      self.build_cp(sk, true)
    }

    fn build_cp(&self, sk: &crate::pqc::MlDsa65SecretKey, deterministic: bool) -> Result<LedgerCheckpoint, IntegrityError> {
      self.ensure_verified()?;
      let env = crate::pqc::SignedEnvelope::sign_with(
        sk,
        LEDGER_CHECKPOINT_VERSION,
        (self.total_count(), self.head()),
        |v, key_id, &(n, head)| LedgerCheckpoint::signing_payload(v, n, &head, key_id),
        LEDGER_CHECKPOINT_CONTEXT,
        deterministic,
      )?;
      Ok(LedgerCheckpoint::from_envelope(env))
    }

    pub fn verify_checkpoint(&self, cp: &LedgerCheckpoint, pk: &crate::pqc::MlDsa65PublicKey) -> Result<(), IntegrityError> {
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
      cp.verify_signature(pk)
    }

    pub fn verify_checkpoint_with_trust_store(&self, checkpoint: &LedgerCheckpoint, store: &crate::pqc::TrustStore) -> Result<(), IntegrityError> {
      self.verify_checkpoint(checkpoint, store.resolve_key(&checkpoint.key_id)?)
    }
  }
}

/// Post-quantum signing (FIPS 204 ML-DSA-65) and revocation-aware [`TrustStore`].
#[cfg(feature = "pqc")]
pub mod pqc {
  use std::cell::Cell;
  use std::collections::{HashMap, HashSet};
  use std::fmt;
  use std::marker::PhantomData;
  use std::sync::Arc;

  use crate::codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, decode_postcard, decode_postcard_seed_with_limits, decode_postcard_with_limits, encode_postcard};
  use fips204::ml_dsa_65;
  use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
  use serde::de::{self, DeserializeOwned, DeserializeSeed, MapAccess, SeqAccess, Visitor};
  use serde::{Deserialize, Serialize};
  pub use zeroize::Zeroizing;
  use zeroize::{Zeroize, ZeroizeOnDrop};

  use crate::{Blake3Hash, Blake3Hasher, IntegrityError, MAX_ML_DSA_65_CONTEXT_LEN, blake3_hash, map_decode_err, ser_err, to_arr};

  pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = ml_dsa_65::PK_LEN;
  pub const ML_DSA_65_SECRET_KEY_LEN: usize = ml_dsa_65::SK_LEN;
  pub const ML_DSA_65_SIGNATURE_LEN: usize = ml_dsa_65::SIG_LEN;
  pub const ML_DSA_65_SEED_LEN: usize = 32;
  pub const ML_DSA_65_MAX_CONTEXT_LEN: usize = MAX_ML_DSA_65_CONTEXT_LEN;

  fn check_pqc_ctx(c: &[u8]) -> Result<(), IntegrityError> {
    (c.len() <= ML_DSA_65_MAX_CONTEXT_LEN).then_some(()).ok_or(IntegrityError::ContextTooLong { actual: c.len() })
  }

  macro_rules! impl_pqc_serde {
    ($ty:ty, $len:expr, $label:literal, |$s:ident| => $sl:expr) => {
      impl Serialize for $ty {
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
          let $s = self;
          s.serialize_bytes($sl)
        }
      }
      impl<'de> Deserialize<'de> for $ty {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
          struct FixedBytesVisitor;
          impl<'de> serde::de::Visitor<'de> for FixedBytesVisitor {
            type Value = $ty;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
              write!(f, "{} ({} bytes)", $label, $len)
            }

            fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
              if v.len() != $len {
                return Err(E::invalid_length(v.len(), &self));
              }
              <$ty>::try_from_slice(v).map_err(E::custom)
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
              if let Some(hint) = seq.size_hint()
                && hint > $len
              {
                return Err(serde::de::Error::invalid_length(hint, &self));
              }
              let mut buf = [0u8; $len];
              for (i, slot) in buf.iter_mut().enumerate() {
                *slot = seq.next_element()?.ok_or_else(|| serde::de::Error::invalid_length(i, &self))?;
              }
              if seq.next_element::<u8>()?.is_some() {
                return Err(serde::de::Error::invalid_length($len + 1, &self));
              }
              <$ty>::try_from_slice(&buf).map_err(serde::de::Error::custom)
            }
          }
          d.deserialize_bytes(FixedBytesVisitor)
        }
      }
    };
  }

  #[derive(Clone, PartialEq, Eq)]
  pub struct MlDsa65Signature {
    bytes: Box<[u8; ML_DSA_65_SIGNATURE_LEN]>,
  }

  impl MlDsa65Signature {
    pub fn from_bytes(b: [u8; ML_DSA_65_SIGNATURE_LEN]) -> Self {
      Self { bytes: Box::new(b) }
    }

    pub fn try_from_slice(s: &[u8]) -> Result<Self, IntegrityError> {
      to_arr(s, "ML-DSA-65 signature").map(Self::from_bytes)
    }

    pub fn as_bytes(&self) -> &[u8; ML_DSA_65_SIGNATURE_LEN] {
      &self.bytes
    }

    pub fn as_slice(&self) -> &[u8] {
      self.bytes.as_slice()
    }
  }

  impl fmt::Debug for MlDsa65Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.debug_struct("MlDsa65Signature").field("len", &ML_DSA_65_SIGNATURE_LEN).field("digest", &blake3_hash(self.as_slice())).finish()
    }
  }

  impl_pqc_serde!(MlDsa65Signature, ML_DSA_65_SIGNATURE_LEN, "ML-DSA-65 signature", |s| => s.as_slice());

  struct MlDsa65PublicKeyInner {
    key: ml_dsa_65::PublicKey,
    bytes: [u8; ML_DSA_65_PUBLIC_KEY_LEN],
    key_id: Blake3Hash,
  }

  #[derive(Clone)]
  pub struct MlDsa65PublicKey {
    inner: Arc<MlDsa65PublicKeyInner>,
  }

  impl MlDsa65PublicKey {
    fn from_parts(key: ml_dsa_65::PublicKey, bytes: [u8; ML_DSA_65_PUBLIC_KEY_LEN]) -> Self {
      let key_id = blake3_hash(&bytes);
      Self { inner: Arc::new(MlDsa65PublicKeyInner { key, bytes, key_id }) }
    }

    fn from_parsed(key: ml_dsa_65::PublicKey) -> Self {
      let bytes = key.clone().into_bytes();
      Self::from_parts(key, bytes)
    }

    pub fn try_from_slice(s: &[u8]) -> Result<Self, IntegrityError> {
      let bytes = to_arr::<ML_DSA_65_PUBLIC_KEY_LEN>(s, "ML-DSA-65 public key")?;
      let key = ml_dsa_65::PublicKey::try_from_bytes(bytes).map_err(|e| IntegrityError::InvalidKey(e.to_string()))?;
      Ok(Self::from_parts(key, bytes))
    }

    pub fn as_bytes(&self) -> &[u8; ML_DSA_65_PUBLIC_KEY_LEN] {
      &self.inner.bytes
    }

    pub fn to_bytes(&self) -> [u8; ML_DSA_65_PUBLIC_KEY_LEN] {
      self.inner.bytes
    }

    pub fn key_id(&self) -> Blake3Hash {
      self.inner.key_id
    }

    #[must_use]
    pub fn verify(&self, msg: &[u8], sig: &MlDsa65Signature, ctx: &[u8]) -> bool {
      if ctx.len() > ML_DSA_65_MAX_CONTEXT_LEN {
        return false;
      }
      self.inner.key.verify(msg, sig.as_bytes(), ctx)
    }

    pub fn verify_strict(&self, msg: &[u8], sig: &MlDsa65Signature, ctx: &[u8]) -> Result<(), IntegrityError> {
      check_pqc_ctx(ctx)?;
      self.verify(msg, sig, ctx).then_some(()).ok_or(IntegrityError::VerificationFailed)
    }
  }

  impl PartialEq for MlDsa65PublicKey {
    fn eq(&self, o: &Self) -> bool {
      Arc::ptr_eq(&self.inner, &o.inner) || (self.inner.key_id == o.inner.key_id && self.inner.bytes == o.inner.bytes)
    }
  }

  impl Eq for MlDsa65PublicKey {}

  impl fmt::Debug for MlDsa65PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.debug_struct("MlDsa65PublicKey").field("key_id", &self.key_id()).finish()
    }
  }

  impl_pqc_serde!(MlDsa65PublicKey, ML_DSA_65_PUBLIC_KEY_LEN, "ML-DSA-65 public key", |s| => s.as_bytes());

  #[derive(Clone)]
  pub struct MlDsa65SecretKey {
    inner: Option<Box<ml_dsa_65::PrivateKey>>,
    public: MlDsa65PublicKey,
  }

  impl Zeroize for MlDsa65SecretKey {
    fn zeroize(&mut self) {
      if let Some(mut sk) = self.inner.take() {
        (*sk).zeroize();
      }
      core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
  }

  impl ZeroizeOnDrop for MlDsa65SecretKey {}

  impl Drop for MlDsa65SecretKey {
    fn drop(&mut self) {
      self.zeroize();
    }
  }

  impl MlDsa65SecretKey {
    fn inner(&self) -> Result<&ml_dsa_65::PrivateKey, IntegrityError> {
      self.inner.as_deref().ok_or_else(|| IntegrityError::InvalidKey("ML-DSA-65 secret key has been zeroized".into()))
    }

    pub fn try_from_slice(s: &[u8]) -> Result<Self, IntegrityError> {
      let mut raw = to_arr::<ML_DSA_65_SECRET_KEY_LEN>(s, "ML-DSA-65 secret key")?;
      let res = ml_dsa_65::PrivateKey::try_from_bytes(raw);
      raw.zeroize();
      let inner = res.map_err(|e| IntegrityError::InvalidKey(e.to_string()))?;
      let public = MlDsa65PublicKey::from_parsed(inner.get_public_key());
      Ok(Self { inner: Some(Box::new(inner)), public })
    }

    pub fn try_to_bytes(&self) -> Result<Zeroizing<[u8; ML_DSA_65_SECRET_KEY_LEN]>, IntegrityError> {
      Ok(Zeroizing::new(self.inner()?.clone().into_bytes()))
    }

    pub fn key_id(&self) -> Blake3Hash {
      self.public.key_id()
    }

    pub fn public_key_ref(&self) -> &MlDsa65PublicKey {
      &self.public
    }

    pub fn public_key(&self) -> MlDsa65PublicKey {
      self.public.clone()
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn sign(&self, msg: &[u8], ctx: &[u8]) -> Result<MlDsa65Signature, IntegrityError> {
      check_pqc_ctx(ctx)?;
      self.inner()?.try_sign(msg, ctx).map(MlDsa65Signature::from_bytes).map_err(|e| IntegrityError::SigningFailed(e.to_string()))
    }

    pub fn sign_deterministic(&self, msg: &[u8], ctx: &[u8]) -> Result<MlDsa65Signature, IntegrityError> {
      check_pqc_ctx(ctx)?;
      self.inner()?.try_sign_with_seed(&[0u8; ML_DSA_65_SEED_LEN], msg, ctx).map(MlDsa65Signature::from_bytes).map_err(|e| IntegrityError::SigningFailed(e.to_string()))
    }
  }

  impl fmt::Debug for MlDsa65SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.debug_struct("MlDsa65SecretKey").field("bytes", &"[REDACTED]").finish()
    }
  }

  #[derive(Clone, Debug)]
  pub struct MlDsa65Keypair {
    public: MlDsa65PublicKey,
    secret: MlDsa65SecretKey,
  }

  impl MlDsa65Keypair {
    fn from_raw(pk: ml_dsa_65::PublicKey, sk: ml_dsa_65::PrivateKey) -> Self {
      let public = MlDsa65PublicKey::from_parsed(pk);
      let secret = MlDsa65SecretKey { inner: Some(Box::new(sk)), public: public.clone() };
      Self { public, secret }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn generate() -> Result<Self, IntegrityError> {
      ml_dsa_65::KG::try_keygen().map(|(pk, sk)| Self::from_raw(pk, sk)).map_err(|e| IntegrityError::SigningFailed(e.to_string()))
    }

    pub fn from_seed(seed: &[u8; ML_DSA_65_SEED_LEN]) -> Self {
      let (pk, sk) = ml_dsa_65::KG::keygen_from_seed(seed);
      Self::from_raw(pk, sk)
    }

    pub fn public_key(&self) -> &MlDsa65PublicKey {
      &self.public
    }

    pub fn secret_key(&self) -> &MlDsa65SecretKey {
      &self.secret
    }
  }

  /// O(1) ML-DSA-65 trust store with permanent revocation tracking and canonical sorted serde.
  #[derive(Debug, Clone, Default, PartialEq, Eq)]
  pub struct TrustStore {
    keys: HashMap<Blake3Hash, MlDsa65PublicKey>,
    revoked: HashSet<Blake3Hash>,
  }

  impl TrustStore {
    pub const DEFAULT_MAX_TRUST_STORE_FILE_BYTES: usize = 64 * 1024;
    pub const DEFAULT_MAX_TRUST_STORE_DIR_FILES: usize = 256;

    pub fn new() -> Self {
      Self::default()
    }

    pub fn with_key(mut self, pk: MlDsa65PublicKey) -> Self {
      let _ = self.insert(pk);
      self
    }

    pub fn insert(&mut self, pk: MlDsa65PublicKey) -> Result<Blake3Hash, IntegrityError> {
      let id = pk.key_id();
      if self.revoked.contains(&id) {
        return Err(IntegrityError::InvalidKey(format!("cannot insert revoked ML-DSA-65 key {id}")));
      }
      self.keys.insert(id, pk);
      Ok(id)
    }

    pub fn remove(&mut self, id: &Blake3Hash) -> Option<MlDsa65PublicKey> {
      self.keys.remove(id)
    }

    pub fn revoke(&mut self, id: Blake3Hash) -> bool {
      self.keys.remove(&id);
      self.revoked.insert(id)
    }

    pub fn extend_from(&mut self, other: Self) {
      for id in other.revoked {
        self.keys.remove(&id);
        self.revoked.insert(id);
      }
      for (id, pk) in other.keys {
        if !self.revoked.contains(&id) {
          self.keys.insert(id, pk);
        }
      }
    }

    pub fn get(&self, id: &Blake3Hash) -> Option<&MlDsa65PublicKey> {
      (!self.revoked.contains(id)).then(|| self.keys.get(id)).flatten()
    }

    pub fn resolve_key(&self, id: &Blake3Hash) -> Result<&MlDsa65PublicKey, IntegrityError> {
      if self.is_revoked(id) {
        return Err(IntegrityError::RevokedKey(*id));
      }
      self.get(id).ok_or(IntegrityError::UntrustedKey(*id))
    }

    pub fn contains(&self, id: &Blake3Hash) -> bool {
      !self.revoked.contains(id) && self.keys.contains_key(id)
    }

    pub fn is_revoked(&self, id: &Blake3Hash) -> bool {
      self.revoked.contains(id)
    }

    pub fn len(&self) -> usize {
      self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
      self.keys.is_empty()
    }

    pub fn digest(&self, domain: &[u8]) -> Blake3Hash {
      let mut active: Vec<Blake3Hash> = self.keys.keys().copied().collect();
      let mut revoked: Vec<Blake3Hash> = self.revoked.iter().copied().collect();
      active.sort_unstable();
      revoked.sort_unstable();
      let mut h = Blake3Hasher::new();
      h.update(domain).update(&(active.len() as u64).to_le_bytes());
      for id in active {
        h.update(id.as_bytes());
      }
      h.update(&(revoked.len() as u64).to_le_bytes());
      for id in revoked {
        h.update(id.as_bytes());
      }
      h.finalize()
    }

    pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
      encode_postcard(self).map_err(ser_err)
    }

    /// Decodes a full `TrustStore` bundle (with revocations),
    /// a single postcard-encoded `MlDsa65PublicKey`, or raw `ML_DSA_65_PUBLIC_KEY_LEN` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, IntegrityError> {
      if let Ok(store) = decode_postcard::<Self>(bytes) {
        return Ok(store);
      }
      let pk = decode_postcard::<MlDsa65PublicKey>(bytes)
        .ok()
        .or_else(|| MlDsa65PublicKey::try_from_slice(bytes).ok())
        .ok_or_else(|| IntegrityError::Serialization("failed to decode ML-DSA-65 public key or trust bundle".into()))?;
      let mut s = Self::new();
      let _ = s.insert(pk);
      Ok(s)
    }

    /// Loads a [`TrustStore`] from a single regular file or a directory of `.pk` / `.pub` /
    /// `.trust.postcard` files using `cordis_fs::safe_open` with strict symlink rejection and size/count bounds.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn load_from_path(path: &std::path::Path) -> Result<Self, IntegrityError> {
      use cordis_fs::safe_open::{SafeOpenOptions, open_dir_leaf_nofollow, open_file_leaf_nofollow, open_file_nofollow_in_dir};
      use std::io::Read as _;

      fn io_err(p: &std::path::Path, msg: impl fmt::Display) -> IntegrityError {
        IntegrityError::Io { path: p.display().to_string(), message: msg.to_string() }
      }
      fn read_bounded(file: std::fs::File, p: &std::path::Path, max_bytes: usize) -> Result<Vec<u8>, IntegrityError> {
        let meta = file.metadata().map_err(|e| io_err(p, e))?;
        if !meta.is_file() {
          return Err(io_err(p, format!("path {} is not a regular file", p.display())));
        }
        let len = meta.len();
        if len > max_bytes as u64 {
          return Err(IntegrityError::LimitExceeded { kind: "trust store file bytes", limit: max_bytes, actual: usize::try_from(len).unwrap_or(usize::MAX) });
        }
        let mut buf = Vec::with_capacity(usize::try_from(len).unwrap_or(max_bytes).min(max_bytes));
        file.take((max_bytes as u64).saturating_add(1)).read_to_end(&mut buf).map_err(|e| io_err(p, e))?;
        if buf.len() > max_bytes {
          return Err(IntegrityError::LimitExceeded { kind: "trust store file bytes", limit: max_bytes, actual: buf.len() });
        }
        Ok(buf)
      }

      let meta = std::fs::symlink_metadata(path).map_err(|e| io_err(path, e))?;
      if meta.file_type().is_symlink() {
        return Err(io_err(path, format!("trust key path {} must not be a symlink", path.display())));
      }
      if meta.is_file() {
        let file = open_file_leaf_nofollow(path, SafeOpenOptions::read_only()).map_err(|e| io_err(path, e))?;
        let bytes = read_bounded(file, path, Self::DEFAULT_MAX_TRUST_STORE_FILE_BYTES)?;
        return Self::from_postcard(&bytes);
      }
      if meta.is_dir() {
        let cap_dir = open_dir_leaf_nofollow(path).map_err(|e| io_err(path, e))?;
        let mut names = Vec::new();
        for (seen, entry) in cap_dir.entries().map_err(|e| io_err(path, e))?.enumerate() {
          if seen >= Self::DEFAULT_MAX_TRUST_STORE_DIR_FILES {
            return Err(IntegrityError::LimitExceeded { kind: "trust key directory entries", limit: Self::DEFAULT_MAX_TRUST_STORE_DIR_FILES, actual: seen + 1 });
          }
          let entry = entry.map_err(|e| io_err(path, e))?;
          let name = entry.file_name();
          let p = path.join(&name);
          let ok = name.to_str().is_some_and(|n| {
            let l = n.to_ascii_lowercase();
            l.ends_with(".pk") || l.ends_with(".pub") || l.ends_with(".trust.postcard")
          });
          if !ok {
            continue;
          }
          let ft = entry.file_type().map_err(|e| io_err(&p, e))?;
          if ft.is_dir() {
            continue;
          }
          if ft.is_symlink() {
            return Err(io_err(&p, format!("trust key path {} must be a regular file, not a symlink", p.display())));
          }
          names.push(name);
        }
        names.sort();
        let mut store = Self::new();
        for name in names {
          let p = path.join(&name);
          let file = open_file_nofollow_in_dir(&cap_dir, std::path::Path::new(&name), SafeOpenOptions::read_only()).map_err(|e| io_err(&p, e))?;
          let bytes = read_bounded(file, &p, Self::DEFAULT_MAX_TRUST_STORE_FILE_BYTES)?;
          store.extend_from(Self::from_postcard(&bytes)?);
        }
        return Ok(store);
      }
      Err(IntegrityError::Serialization(format!("trust key path {} is neither a regular file nor a directory", path.display())))
    }
  }

  impl Serialize for TrustStore {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
      let mut pairs: Vec<_> = self.keys.iter().map(|(&id, pk)| (id, pk)).collect();
      pairs.sort_unstable_by_key(|(id, _)| *id);
      let mut revoked: Vec<_> = self.revoked.iter().copied().collect();
      revoked.sort_unstable();
      let keys: Vec<_> = pairs.into_iter().map(|(_, pk)| pk.clone()).collect();
      (keys, revoked).serialize(s)
    }
  }

  impl<'de> Deserialize<'de> for TrustStore {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
      let (wire_keys, wire_revoked) = <(Vec<MlDsa65PublicKey>, Vec<Blake3Hash>)>::deserialize(d)?;
      let revoked: HashSet<_> = wire_revoked.into_iter().collect();
      let keys = wire_keys
        .into_iter()
        .filter_map(|pk| {
          let id = pk.key_id();
          (!revoked.contains(&id)).then_some((id, pk))
        })
        .collect();
      Ok(Self { keys, revoked })
    }
  }

  /// Borrowed view of a versioned ML-DSA-65 signed envelope for zero-clone serialization and verification.
  #[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
  #[serde(rename = "SignedEnvelope")]
  pub struct SignedEnvelopeRef<'a, B> {
    pub version: u16,
    pub key_id: &'a Blake3Hash,
    pub body: B,
    pub signature: &'a MlDsa65Signature,
  }

  impl<B> SignedEnvelopeRef<'_, B> {
    pub fn verify_signature(
      &self, expected_version: u16, pk: &MlDsa65PublicKey, payload_digest: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash, ctx: &[u8], label: &str,
    ) -> Result<(), IntegrityError> {
      if self.version != expected_version {
        return Err(IntegrityError::Serialization(format!("unsupported {label} version {} (expected {expected_version})", self.version)));
      }
      if *self.key_id != pk.key_id() {
        return Err(IntegrityError::VerificationFailed);
      }
      let digest = payload_digest(self.version, self.key_id, &self.body);
      pk.verify_strict(digest.as_bytes(), self.signature, ctx)
    }

    pub fn verify_with_trust_store(
      &self, expected_version: u16, store: &TrustStore, payload_digest: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash, ctx: &[u8], label: &str,
    ) -> Result<Blake3Hash, IntegrityError> {
      if self.version != expected_version {
        return Err(IntegrityError::Serialization(format!("unsupported {label} version {} (expected {expected_version})", self.version)));
      }
      let pk = store.resolve_key(self.key_id)?;
      let digest = payload_digest(self.version, self.key_id, &self.body);
      pk.verify_strict(digest.as_bytes(), self.signature, ctx)?;
      Ok(*self.key_id)
    }
  }

  impl<B: Serialize> SignedEnvelopeRef<'_, B> {
    pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
      encode_postcard(self).map_err(ser_err)
    }
  }

  /// Generic versioned ML-DSA-65 signed envelope with pre-allocation version validation.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct SignedEnvelope<B> {
    pub version: u16,
    pub key_id: Blake3Hash,
    pub body: B,
    pub signature: MlDsa65Signature,
  }

  struct VersionedEnvelopeSeed<'a, B> {
    expected_version: u16,
    label: &'a str,
    version_err: &'a Cell<Option<IntegrityError>>,
    _marker: PhantomData<B>,
  }

  impl<'de, B: DeserializeOwned> DeserializeSeed<'de> for VersionedEnvelopeSeed<'_, B> {
    type Value = SignedEnvelope<B>;

    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
      const FIELDS: &[&str] = &["version", "key_id", "body", "signature"];
      d.deserialize_struct("SignedEnvelope", FIELDS, self)
    }
  }

  impl<'de, B: DeserializeOwned> Visitor<'de> for VersionedEnvelopeSeed<'_, B> {
    type Value = SignedEnvelope<B>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      write!(f, "versioned {} envelope", self.label)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
      let version: u16 = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(0, &self))?;
      if version != self.expected_version {
        let err = IntegrityError::Serialization(format!("unsupported {} version {version} (expected {})", self.label, self.expected_version));
        let msg = err.to_string();
        self.version_err.set(Some(err));
        return Err(de::Error::custom(msg));
      }
      let key_id: Blake3Hash = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(1, &self))?;
      let body: B = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(2, &self))?;
      let signature: MlDsa65Signature = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(3, &self))?;
      Ok(SignedEnvelope { version, key_id, body, signature })
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
      let (mut version, mut key_id, mut body, mut signature) = (None, None, None, None);
      while let Some(key) = map.next_key::<String>()? {
        match key.as_str() {
          "version" => {
            let v: u16 = map.next_value()?;
            if v != self.expected_version {
              let err = IntegrityError::Serialization(format!("unsupported {} version {v} (expected {})", self.label, self.expected_version));
              let msg = err.to_string();
              self.version_err.set(Some(err));
              return Err(de::Error::custom(msg));
            }
            version = Some(v);
          }
          "key_id" => key_id = Some(map.next_value()?),
          "body" => body = Some(map.next_value()?),
          "signature" => signature = Some(map.next_value()?),
          _ => {
            let _: de::IgnoredAny = map.next_value()?;
          }
        }
      }
      Ok(SignedEnvelope {
        version: version.ok_or_else(|| de::Error::missing_field("version"))?,
        key_id: key_id.ok_or_else(|| de::Error::missing_field("key_id"))?,
        body: body.ok_or_else(|| de::Error::missing_field("body"))?,
        signature: signature.ok_or_else(|| de::Error::missing_field("signature"))?,
      })
    }
  }

  impl<B> SignedEnvelope<B> {
    pub fn as_ref(&self) -> SignedEnvelopeRef<'_, &B> {
      SignedEnvelopeRef { version: self.version, key_id: &self.key_id, body: &self.body, signature: &self.signature }
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn sign(sk: &MlDsa65SecretKey, version: u16, body: B, payload_digest: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash, ctx: &[u8]) -> Result<Self, IntegrityError> {
      Self::sign_with(sk, version, body, payload_digest, ctx, false)
    }

    pub fn sign_deterministic(sk: &MlDsa65SecretKey, version: u16, body: B, payload_digest: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash, ctx: &[u8]) -> Result<Self, IntegrityError> {
      Self::sign_with(sk, version, body, payload_digest, ctx, true)
    }

    pub fn sign_with(sk: &MlDsa65SecretKey, version: u16, body: B, payload_digest: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash, ctx: &[u8], deterministic: bool) -> Result<Self, IntegrityError> {
      let key_id = sk.key_id();
      let digest = payload_digest(version, &key_id, &body);
      let signature = sign_digest(sk, &digest, ctx, deterministic)?;
      Ok(Self { version, key_id, body, signature })
    }

    pub fn verify_signature(
      &self, expected_version: u16, pk: &MlDsa65PublicKey, payload_digest: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash, ctx: &[u8], label: &str,
    ) -> Result<(), IntegrityError> {
      self.as_ref().verify_signature(expected_version, pk, |v, k, b| payload_digest(v, k, b), ctx, label)
    }

    pub fn verify_with_trust_store(
      &self, expected_version: u16, store: &TrustStore, payload_digest: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash, ctx: &[u8], label: &str,
    ) -> Result<Blake3Hash, IntegrityError> {
      self.as_ref().verify_with_trust_store(expected_version, store, |v, k, b| payload_digest(v, k, b), ctx, label)
    }
  }

  impl<B: Serialize> SignedEnvelope<B> {
    pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
      encode_postcard(self).map_err(ser_err)
    }
  }

  impl<B: DeserializeOwned> SignedEnvelope<B> {
    pub fn from_postcard(bytes: &[u8], expected_version: u16, label: &str) -> Result<Self, IntegrityError> {
      Self::from_postcard_with_max_bytes(bytes, DEFAULT_MAX_POSTCARD_BYTES, expected_version, label)
    }

    pub fn from_postcard_with_max_bytes(bytes: &[u8], max_bytes: usize, expected_version: u16, label: &str) -> Result<Self, IntegrityError> {
      let version_err = Cell::new(None);
      let seed = VersionedEnvelopeSeed { expected_version, label, version_err: &version_err, _marker: PhantomData };
      decode_postcard_seed_with_limits(bytes, max_bytes, DEFAULT_MAX_POSTCARD_DEPTH, seed).map_err(|e| version_err.take().unwrap_or_else(|| map_decode_err(e, "postcard bytes", label)))
    }
  }

  pub fn sign_digest(sk: &MlDsa65SecretKey, digest: &Blake3Hash, ctx: &[u8], deterministic: bool) -> Result<MlDsa65Signature, IntegrityError> {
    #[cfg(not(target_arch = "wasm32"))]
    {
      if deterministic { sk.sign_deterministic(digest.as_bytes(), ctx) } else { sk.sign(digest.as_bytes(), ctx) }
    }
    #[cfg(target_arch = "wasm32")]
    {
      let _ = deterministic;
      sk.sign_deterministic(digest.as_bytes(), ctx)
    }
  }

  pub fn decode_versioned_postcard<T: for<'de> Deserialize<'de>>(bytes: &[u8], expected_version: u16, get_version: impl FnOnce(&T) -> u16, label: &str) -> Result<T, IntegrityError> {
    decode_versioned_postcard_with_max_bytes(bytes, DEFAULT_MAX_POSTCARD_BYTES, expected_version, get_version, label)
  }

  pub fn decode_versioned_postcard_with_max_bytes<T: for<'de> Deserialize<'de>>(
    bytes: &[u8], max_bytes: usize, expected_version: u16, get_version: impl FnOnce(&T) -> u16, label: &str,
  ) -> Result<T, IntegrityError> {
    let val: T = decode_postcard_with_limits(bytes, max_bytes, DEFAULT_MAX_POSTCARD_DEPTH).map_err(|e| map_decode_err(e, "postcard bytes", label))?;
    let v = get_version(&val);
    if v != expected_version {
      return Err(IntegrityError::Serialization(format!("unsupported {label} version {v} (expected {expected_version})")));
    }
    Ok(val)
  }
}
