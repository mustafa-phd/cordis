//! BLAKE3 hashing, post-quantum cryptography (FIPS 204 ML-DSA-65),
//! revocation-aware trust stores, bounded postcard codec, and tamper-evident audit ledgers.
//!
//! # Audit Status
//!
//! The `fips204` (FIPS 204 ML-DSA-65) crate used under the `pqc` feature implements the NIST
//! post-quantum standard in pure Rust, but has not undergone an independent third-party
//! cryptographic audit. Review its audit status before relying on it for high-assurance
//! production deployments.

#![forbid(unsafe_code)]
#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

pub use codec::{
  DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, HexDecodeError, PostcardCodec, PostcardDecodeError, decode_hex_array, decode_hex_bytes, decode_postcard, decode_postcard_bounded,
  decode_postcard_seed_with_limits, decode_postcard_with_limits, encode_hex_lower, encode_postcard, hex_nibble,
};
#[cfg(feature = "hash")]
pub use hash_core::*;
#[cfg(feature = "ledger")]
pub use ledger::*;
#[cfg(feature = "pqc")]
pub use pqc::*;

macro_rules! impl_display_error {
  ($ty:ty, |$s:ident, $f:ident| $body:expr) => {
    impl core::fmt::Display for $ty {
      fn fmt(&self, $f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let $s = self;
        $body
      }
    }
    impl core::error::Error for $ty {}
  };
}

#[cfg(feature = "std")]
pub fn sidecar_path_for(path: &std::path::Path, ext: &str) -> std::path::PathBuf {
  let mut os = path.as_os_str().to_os_string();
  os.push(".");
  os.push(ext);
  std::path::PathBuf::from(os)
}

#[cfg(feature = "hash")]
mod hash_core {
  use alloc::string::{String, ToString};
  use core::fmt::{self, Write as _};

  pub const BLAKE3_HASH_LEN: usize = 32;
  pub(super) const MAX_ML_DSA_65_CONTEXT_LEN: usize = 255;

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
    NotYetValid { key_id: Blake3Hash, not_before: u64, now: u64 },
    Expired { key_id: Blake3Hash, expires_at: u64, now: u64 },
    Serialization(String),
    SequenceMismatch { index: usize, expected: u64, actual: u64 },
    BrokenLink { index: usize, expected: Blake3Hash, actual: Blake3Hash },
    EntryHashMismatch { index: usize, expected: Blake3Hash, actual: Blake3Hash },
    DigestMismatch { label: String, expected: Blake3Hash, actual: Blake3Hash },
    LimitExceeded { kind: &'static str, limit: usize, actual: usize },
    Io { path: String, message: String },
  }

  impl_display_error!(IntegrityError, |s, f| match s {
    Self::InvalidLength { kind, expected, actual } => write!(f, "invalid {kind} length: expected {expected} bytes, got {actual}"),
    Self::InvalidHex(m) => write!(f, "invalid hex digest: {m}"),
    Self::InvalidKey(m) => write!(f, "invalid key: {m}"),
    Self::ContextTooLong { actual } => write!(f, "ML-DSA-65 context length {actual} exceeds maximum {MAX_ML_DSA_65_CONTEXT_LEN}"),
    Self::SigningFailed(m) => write!(f, "ML-DSA-65 signing failed: {m}"),
    Self::VerificationFailed => f.write_str("ML-DSA-65 signature verification failed"),
    Self::RevokedKey(id) => write!(f, "ML-DSA-65 key {id} is revoked"),
    Self::UntrustedKey(id) => write!(f, "ML-DSA-65 key {id} is not trusted"),
    Self::NotYetValid { key_id, not_before, now } => write!(f, "ML-DSA-65 key {key_id} is not yet valid: not_before {not_before}, now {now}"),
    Self::Expired { key_id, expires_at, now } => write!(f, "ML-DSA-65 key {key_id} is expired: expires_at {expires_at}, now {now}"),
    Self::Serialization(m) => write!(f, "integrity postcard serialization error: {m}"),
    Self::SequenceMismatch { index, expected, actual } => write!(f, "ledger sequence mismatch at entry {index}: expected {expected}, got {actual}"),
    Self::BrokenLink { index, expected, actual } => write!(f, "broken ledger hash link at entry {index}: expected prev_hash {expected}, got {actual}"),
    Self::EntryHashMismatch { index, expected, actual } => write!(f, "ledger entry hash mismatch at entry {index}: expected {expected}, got {actual}"),
    Self::DigestMismatch { label, expected, actual } => write!(f, "BLAKE3 digest mismatch for {label}: expected {expected}, got {actual}"),
    Self::LimitExceeded { kind, limit, actual } => write!(f, "{kind} limit exceeded: max {limit}, got {actual}"),
    Self::Io { path, message } => write!(f, "I/O error for {path}: {message}"),
  });

  pub(super) fn to_arr<const N: usize>(slice: &[u8], kind: &'static str) -> Result<[u8; N], IntegrityError> {
    slice.try_into().map_err(|_| IntegrityError::InvalidLength { kind, expected: N, actual: slice.len() })
  }
  #[cfg(any(feature = "ledger", feature = "pqc"))]
  pub(super) fn ser_err(e: impl fmt::Display) -> IntegrityError {
    IntegrityError::Serialization(e.to_string())
  }
  #[cfg(feature = "pqc")]
  pub(super) fn check_version(actual: u16, expected: u16, label: &str) -> Result<(), IntegrityError> {
    (actual == expected).then_some(()).ok_or_else(|| IntegrityError::Serialization(alloc::format!("unsupported {label} version {actual} (expected {expected})")))
  }
  #[inline]
  pub fn blake3_hash(d: &[u8]) -> Blake3Hash {
    Blake3Hash(*blake3::hash(d).as_bytes())
  }
  #[inline]
  pub fn constant_time_eq_32(a: &[u8; 32], b: &[u8; 32]) -> bool {
    blake3::Hash::from(*a) == blake3::Hash::from(*b)
  }

  #[cfg(any(feature = "ledger", feature = "pqc"))]
  pub(super) fn map_decode_err(err: crate::codec::PostcardDecodeError, bytes_kind: &'static str, label: &str) -> IntegrityError {
    use crate::codec::PostcardDecodeError as E;
    match err {
      E::PayloadTooLarge { actual, max } => IntegrityError::LimitExceeded { kind: bytes_kind, limit: max, actual },
      E::DepthExceeded { max } => IntegrityError::Serialization(alloc::format!("failed to decode {label}: nesting depth exceeded ({max})")),
      E::TrailingBytes { count } => IntegrityError::Serialization(alloc::format!("failed to decode {label} (unexpected {count} trailing byte(s))")),
      E::Postcard(postcard::Error::DeserializeBadEncoding) => IntegrityError::Serialization(alloc::format!("failed to decode {label} (invalid encoding or unexpected trailing byte)")),
      E::Postcard(other) => IntegrityError::Serialization(alloc::format!("failed to decode {label}: {other}")),
    }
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
  impl PartialEq for Blake3Hash {
    #[inline]
    fn eq(&self, o: &Self) -> bool {
      constant_time_eq_32(&self.0, &o.0)
    }
  }
  impl fmt::Display for Blake3Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      for &b in &self.0 {
        f.write_char(crate::codec::HEX_LOWER[(b >> 4) as usize] as char)?;
        f.write_char(crate::codec::HEX_LOWER[(b & 0x0f) as usize] as char)?;
      }
      Ok(())
    }
  }
  impl fmt::Debug for Blake3Hash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      write!(f, "Blake3Hash({self})")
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

  #[derive(Clone, Default)]
  pub struct Blake3Hasher {
    inner: blake3::Hasher,
  }

  impl fmt::Debug for Blake3Hasher {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.debug_struct("Blake3Hasher").finish_non_exhaustive()
    }
  }
  impl Blake3Hasher {
    pub fn new() -> Self {
      Self::default()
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
  pub(super) const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";

  #[derive(Debug, Clone, PartialEq, Eq)]
  pub enum PostcardDecodeError {
    PayloadTooLarge { actual: usize, max: usize },
    DepthExceeded { max: usize },
    TrailingBytes { count: usize },
    Postcard(postcard::Error),
  }
  impl_display_error!(PostcardDecodeError, |s, f| match s {
    Self::PayloadTooLarge { actual, max } => write!(f, "postcard payload {actual} exceeds {max} bytes"),
    Self::DepthExceeded { max } => write!(f, "postcard nesting depth exceeded ({max})"),
    Self::TrailingBytes { count } => write!(f, "unexpected {count} trailing byte(s) in postcard"),
    Self::Postcard(e) => fmt::Display::fmt(e, f),
  });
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
  impl_display_error!(HexDecodeError, |s, f| match s {
    Self::InvalidLength { expected, actual } => write!(f, "expected {expected} hex chars, got {actual}"),
    Self::OddLength { actual } => write!(f, "expected even number of hex chars, got {actual}"),
    Self::InvalidByte { offset, .. } => write!(f, "invalid hex byte at offset {offset}"),
  });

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
      _ => postcard::Error::DeserializeBadEncoding,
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
  struct DepthWrap<'a, T>(T, &'a DepthState);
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
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
      out.push(HEX_LOWER[(b >> 4) as usize] as char);
      out.push(HEX_LOWER[(b & 0x0f) as usize] as char);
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
  use crate::{Blake3Hash, Blake3Hasher, IntegrityError, blake3_hash, map_decode_err, ser_err};
  #[cfg(feature = "pqc")]
  pub use checkpoint::*;
  use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
  use serde::{Deserialize, Serialize};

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

  #[derive(Debug, Clone, PartialEq, Eq, Serialize)]
  pub struct LedgerEntry {
    pub seq: u64,
    pub prev_hash: Blake3Hash,
    pub payload_hash: Blake3Hash,
    pub kind: String,
    pub entry_hash: Blake3Hash,
  }
  impl<'de> Deserialize<'de> for LedgerEntry {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
      let err = Cell::new(None);
      EntrySeed(LedgerDecodeCtx { limits: LedgerLimits::default(), err: &err }).deserialize(d)
    }
  }
  impl LedgerEntry {
    fn compute_entry_hash(seq: u64, prev: &Blake3Hash, payload: &Blake3Hash, kind: &str) -> Blake3Hash {
      let mut h = Blake3Hasher::new();
      h.update(LEDGER_DOMAIN).update(&seq.to_le_bytes()).update(prev.as_bytes()).update(payload.as_bytes()).update_len_prefixed(kind.as_bytes());
      h.finalize()
    }
  }

  #[derive(Clone, Copy)]
  struct LedgerDecodeCtx<'a> {
    limits: LedgerLimits,
    err: &'a Cell<Option<IntegrityError>>,
  }
  impl LedgerDecodeCtx<'_> {
    fn fail<E: de::Error>(&self, kind: &'static str, limit: usize, actual: usize) -> E {
      let err = IntegrityError::LimitExceeded { kind, limit, actual };
      let msg = err.to_string();
      self.err.set(Some(err));
      E::custom(msg)
    }
  }

  macro_rules! ledger_seed {
    ($name:ident => $val:ty, |$s:ident, $d:ident| $de:expr, |$sf:ident, $f:ident| $exp:expr, { $($body:tt)* }) => {
      struct $name<'a>(LedgerDecodeCtx<'a>);
      impl<'de> DeserializeSeed<'de> for $name<'_> {
        type Value = $val;
        fn deserialize<D: serde::Deserializer<'de>>(self, $d: D) -> Result<Self::Value, D::Error> { let $s = self; $de }
      }
      impl<'de> Visitor<'de> for $name<'_> {
        type Value = $val;
        fn expecting(&self, $f: &mut fmt::Formatter<'_>) -> fmt::Result { let $sf = self; $exp }
        $($body)*
      }
    };
  }

  ledger_seed!(KindSeed => String, |s, d| d.deserialize_str(s), |s, f| write!(f, "ledger entry kind string (max {} bytes)", s.0.limits.max_kind_bytes), {
    fn visit_str<E: de::Error>(self, v: &str) -> Result<Self::Value, E> {
      if v.len() > self.0.limits.max_kind_bytes { return Err(self.0.fail("ledger entry kind bytes", self.0.limits.max_kind_bytes, v.len())); }
      Ok(v.to_owned())
    }
  });

  ledger_seed!(EntrySeed => LedgerEntry, |s, d| d.deserialize_struct("LedgerEntry", &["seq", "prev_hash", "payload_hash", "kind", "entry_hash"], s), |_s, f| f.write_str("struct LedgerEntry"), {
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
      Ok(LedgerEntry {
        seq: seq.next_element()?.ok_or_else(|| de::Error::invalid_length(0, &self))?,
        prev_hash: seq.next_element()?.ok_or_else(|| de::Error::invalid_length(1, &self))?,
        payload_hash: seq.next_element()?.ok_or_else(|| de::Error::invalid_length(2, &self))?,
        kind: seq.next_element_seed(KindSeed(self.0))?.ok_or_else(|| de::Error::invalid_length(3, &self))?,
        entry_hash: seq.next_element()?.ok_or_else(|| de::Error::invalid_length(4, &self))?,
      })
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
      #[derive(Deserialize)]
      #[serde(field_identifier, rename_all = "snake_case")]
      enum Field {
        Seq,
        PrevHash,
        PayloadHash,
        Kind,
        EntryHash,
        #[serde(other)]
        Ignore,
      }
      let (mut seq, mut prev_hash, mut payload_hash, mut kind, mut entry_hash) = (None, None, None, None, None);
      while let Some(field) = map.next_key::<Field>()? {
        match field {
          Field::Seq => {
            if seq.is_some() {
              return Err(de::Error::duplicate_field("seq"));
            }
            seq = Some(map.next_value()?);
          }
          Field::PrevHash => {
            if prev_hash.is_some() {
              return Err(de::Error::duplicate_field("prev_hash"));
            }
            prev_hash = Some(map.next_value()?);
          }
          Field::PayloadHash => {
            if payload_hash.is_some() {
              return Err(de::Error::duplicate_field("payload_hash"));
            }
            payload_hash = Some(map.next_value()?);
          }
          Field::Kind => {
            if kind.is_some() {
              return Err(de::Error::duplicate_field("kind"));
            }
            kind = Some(map.next_value_seed(KindSeed(self.0))?);
          }
          Field::EntryHash => {
            if entry_hash.is_some() {
              return Err(de::Error::duplicate_field("entry_hash"));
            }
            entry_hash = Some(map.next_value()?);
          }
          Field::Ignore => {
            let _: de::IgnoredAny = map.next_value()?;
          }
        }
      }
      Ok(LedgerEntry {
        seq: seq.ok_or_else(|| de::Error::missing_field("seq"))?,
        prev_hash: prev_hash.ok_or_else(|| de::Error::missing_field("prev_hash"))?,
        payload_hash: payload_hash.ok_or_else(|| de::Error::missing_field("payload_hash"))?,
        kind: kind.ok_or_else(|| de::Error::missing_field("kind"))?,
        entry_hash: entry_hash.ok_or_else(|| de::Error::missing_field("entry_hash"))?,
      })
    }
  });

  ledger_seed!(EntriesSeed => VecDeque<LedgerEntry>, |s, d| d.deserialize_seq(s), |s, f| write!(f, "a sequence of at most {} ledger entries", s.0.limits.max_entries), {
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
      let mut entries = VecDeque::new();
      while let Some(entry) = seq.next_element_seed(EntrySeed(self.0))? {
        if entries.len() >= self.0.limits.max_entries {
          let actual = entries.len().saturating_add(1).saturating_add(seq.size_hint().unwrap_or(0));
          return Err(self.0.fail("ledger entries", self.0.limits.max_entries, actual));
        }
        entries.push_back(entry);
      }
      Ok(entries)
    }
  });

  ledger_seed!(WireSeed => (u64, Blake3Hash, VecDeque<LedgerEntry>), |s, d| d.deserialize_tuple(3, s), |_s, f| f.write_str("IntegrityLedger wire tuple (evicted_count, anchor_prev_hash, entries)"), {
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
      Ok((
        seq.next_element()?.ok_or_else(|| de::Error::invalid_length(0, &self))?,
        seq.next_element()?.ok_or_else(|| de::Error::invalid_length(1, &self))?,
        seq.next_element_seed(EntriesSeed(self.0))?.ok_or_else(|| de::Error::invalid_length(2, &self))?,
      ))
    }
  });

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
      let err = Cell::new(None);
      let limits = LedgerLimits::default();
      let (evicted, anchor, entries) = WireSeed(LedgerDecodeCtx { limits, err: &err }).deserialize(d)?;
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

    pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
      if self.entries.len() > self.limits.max_entries {
        return Err(IntegrityError::LimitExceeded { kind: "ledger entries", limit: self.limits.max_entries, actual: self.entries.len() });
      }
      for entry in &self.entries {
        if entry.kind.len() > self.limits.max_kind_bytes {
          return Err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: self.limits.max_kind_bytes, actual: entry.kind.len() });
        }
      }
      let bytes = encode_postcard(self).map_err(ser_err)?;
      if bytes.len() > self.limits.max_bytes {
        return Err(IntegrityError::LimitExceeded { kind: "ledger bytes", limit: self.limits.max_bytes, actual: bytes.len() });
      }
      Ok(bytes)
    }

    pub fn append_postcard<T: Serialize>(&mut self, kind: impl Into<String>, payload: &T) -> Result<&LedgerEntry, IntegrityError> {
      let kind = kind.into();
      if kind.len() > self.limits.max_kind_bytes {
        return Err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: self.limits.max_kind_bytes, actual: kind.len() });
      }
      let payload_hash = blake3_hash(&encode_postcard(payload).map_err(ser_err)?);
      self.try_push_entry(kind, payload_hash)
    }

    pub fn from_postcard_verified(bytes: &[u8]) -> Result<Self, IntegrityError> {
      Self::from_postcard_verified_with_limits(bytes, LedgerLimits::default())
    }

    pub fn from_postcard_verified_with_limits(bytes: &[u8], limits: LedgerLimits) -> Result<Self, IntegrityError> {
      let limits = limits.normalized();
      let err = Cell::new(None);
      let seed = WireSeed(LedgerDecodeCtx { limits, err: &err });
      let (evicted, anchor, entries) =
        decode_postcard_seed_with_limits(bytes, limits.max_bytes, DEFAULT_MAX_POSTCARD_DEPTH, seed).map_err(|e| err.take().unwrap_or_else(|| map_decode_err(e, "ledger bytes", "ledger")))?;
      let ledger = Self::from_wire(evicted, anchor, entries, limits);
      ledger.verify()?;
      Ok(ledger)
    }

    pub fn try_append(&mut self, kind: impl Into<String>, payload_hash: Blake3Hash) -> Result<&LedgerEntry, IntegrityError> {
      let kind = kind.into();
      if kind.len() > self.limits.max_kind_bytes {
        return Err(IntegrityError::LimitExceeded { kind: "ledger entry kind bytes", limit: self.limits.max_kind_bytes, actual: kind.len() });
      }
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
  }

  #[cfg(feature = "pqc")]
  mod checkpoint {
    use std::path::{Path, PathBuf};
    use std::sync::atomic::Ordering;

    use serde::{Deserialize, Serialize};

    use super::IntegrityLedger;
    use crate::pqc::{MlDsa65PublicKey, MlDsa65SecretKey, MlDsa65Signature, SignedEnvelope, SignedEnvelopeRef, TrustStore};
    use crate::{Blake3Hash, Blake3Hasher, IntegrityError, check_version};

    pub const LEDGER_CHECKPOINT_VERSION: u16 = 1;
    const LEDGER_CHECKPOINT_CONTEXT: &[u8] = b"cordis:integrity:ledger-checkpoint:v1";
    const LEDGER_CHECKPOINT_DOMAIN: &[u8] = b"cordis:integrity:ledger-checkpoint:v1\0";
    const LEDGER_CHECKPOINT_LABEL: &str = "ledger checkpoint";

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct LedgerCheckpoint {
      pub version: u16,
      pub entry_count: u64,
      pub head_hash: Blake3Hash,
      pub key_id: Blake3Hash,
      pub signature: MlDsa65Signature,
    }

    impl Serialize for LedgerCheckpoint {
      fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        self.as_envelope_ref().serialize(s)
      }
    }
    impl<'de> Deserialize<'de> for LedgerCheckpoint {
      fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        SignedEnvelope::<(u64, Blake3Hash)>::deserialize(d).map(Self::from_envelope)
      }
    }
    impl LedgerCheckpoint {
      pub fn signing_payload(v: u16, n: u64, head: &Blake3Hash, key_id: &Blake3Hash) -> Blake3Hash {
        let mut h = Blake3Hasher::new();
        h.update(LEDGER_CHECKPOINT_DOMAIN).update(&v.to_le_bytes()).update(&n.to_le_bytes()).update(head.as_bytes()).update(key_id.as_bytes());
        h.finalize()
      }
      fn as_envelope_ref(&self) -> SignedEnvelopeRef<'_, (u64, &Blake3Hash)> {
        SignedEnvelopeRef { version: self.version, key_id: &self.key_id, body: (self.entry_count, &self.head_hash), signature: &self.signature }
      }
      fn from_envelope(env: SignedEnvelope<(u64, Blake3Hash)>) -> Self {
        Self { version: env.version, entry_count: env.body.0, head_hash: env.body.1, key_id: env.key_id, signature: env.signature }
      }
      pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
        self.as_envelope_ref().to_postcard()
      }
      pub fn sidecar_path_for(p: &Path) -> PathBuf {
        crate::sidecar_path_for(p, "sig")
      }
      pub fn from_postcard(bytes: &[u8]) -> Result<Self, IntegrityError> {
        SignedEnvelope::<(u64, Blake3Hash)>::from_postcard(bytes, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL).map(Self::from_envelope)
      }
      pub fn verify_signature(&self, pk: &MlDsa65PublicKey) -> Result<(), IntegrityError> {
        self.as_envelope_ref().verify_signature(LEDGER_CHECKPOINT_VERSION, pk, |v, k, &(n, head)| Self::signing_payload(v, n, head, k), LEDGER_CHECKPOINT_CONTEXT, LEDGER_CHECKPOINT_LABEL)
      }
      pub fn verify_signature_with_trust_store(&self, store: &TrustStore) -> Result<(), IntegrityError> {
        self
          .as_envelope_ref()
          .verify_with_trust_store(LEDGER_CHECKPOINT_VERSION, store, |v, k, &(n, head)| Self::signing_payload(v, n, head, k), LEDGER_CHECKPOINT_CONTEXT, LEDGER_CHECKPOINT_LABEL)
          .map(|_| ())
      }
    }

    impl IntegrityLedger {
      fn ensure_verified(&self) -> Result<(), IntegrityError> {
        if self.verified.load(Ordering::Acquire) { Ok(()) } else { self.verify() }
      }
      #[cfg(not(target_arch = "wasm32"))]
      pub fn sign_checkpoint(&self, sk: &MlDsa65SecretKey) -> Result<LedgerCheckpoint, IntegrityError> {
        self.build_cp(sk, false)
      }
      pub fn sign_checkpoint_deterministic(&self, sk: &MlDsa65SecretKey) -> Result<LedgerCheckpoint, IntegrityError> {
        self.build_cp(sk, true)
      }
      pub fn verify_checkpoint_with_trust_store(&self, checkpoint: &LedgerCheckpoint, store: &TrustStore) -> Result<(), IntegrityError> {
        self.verify_checkpoint(checkpoint, store.resolve_key(&checkpoint.key_id)?)
      }
      fn build_cp(&self, sk: &MlDsa65SecretKey, deterministic: bool) -> Result<LedgerCheckpoint, IntegrityError> {
        self.ensure_verified()?;
        SignedEnvelope::sign_with(
          sk,
          LEDGER_CHECKPOINT_VERSION,
          (self.total_count(), self.head()),
          |v, k, &(n, head)| LedgerCheckpoint::signing_payload(v, n, &head, k),
          LEDGER_CHECKPOINT_CONTEXT,
          deterministic,
        )
        .map(LedgerCheckpoint::from_envelope)
      }

      pub fn verify_checkpoint(&self, cp: &LedgerCheckpoint, pk: &MlDsa65PublicKey) -> Result<(), IntegrityError> {
        check_version(cp.version, LEDGER_CHECKPOINT_VERSION, LEDGER_CHECKPOINT_LABEL)?;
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

  use crate::codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, PostcardDecodeError, decode_postcard, decode_postcard_seed_with_limits, decode_postcard_with_limits, encode_postcard};
  use crate::{Blake3Hash, Blake3Hasher, IntegrityError, MAX_ML_DSA_65_CONTEXT_LEN, blake3_hash, check_version, map_decode_err, ser_err, to_arr};
  use fips204::ml_dsa_65;
  use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
  use serde::de::{self, DeserializeOwned, DeserializeSeed, SeqAccess, Visitor};
  use serde::{Deserialize, Serialize};
  pub use zeroize::Zeroizing;
  use zeroize::{Zeroize, ZeroizeOnDrop};

  pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = ml_dsa_65::PK_LEN;
  pub const ML_DSA_65_SECRET_KEY_LEN: usize = ml_dsa_65::SK_LEN;
  pub const ML_DSA_65_SIGNATURE_LEN: usize = ml_dsa_65::SIG_LEN;
  pub const ML_DSA_65_SEED_LEN: usize = 32;
  pub const ML_DSA_65_MAX_CONTEXT_LEN: usize = MAX_ML_DSA_65_CONTEXT_LEN;

  fn check_pqc_ctx(c: &[u8]) -> Result<(), IntegrityError> {
    (c.len() <= ML_DSA_65_MAX_CONTEXT_LEN).then_some(()).ok_or(IntegrityError::ContextTooLong { actual: c.len() })
  }

  fn de_fixed_bytes<'de, const N: usize, T, D: serde::Deserializer<'de>>(d: D, label: &'static str, parse: fn(&[u8]) -> Result<T, IntegrityError>) -> Result<T, D::Error> {
    struct FixedVisitor<const N: usize, T>(&'static str, fn(&[u8]) -> Result<T, IntegrityError>);
    impl<'de, const N: usize, T> Visitor<'de> for FixedVisitor<N, T> {
      type Value = T;

      fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({N} bytes)", self.0)
      }
      fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<T, E> {
        if v.len() != N {
          return Err(E::invalid_length(v.len(), &self));
        }
        (self.1)(v).map_err(E::custom)
      }

      fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<T, A::Error> {
        if let Some(hint) = seq.size_hint()
          && hint > N
        {
          return Err(de::Error::invalid_length(hint, &self));
        }
        let mut buf = [0u8; N];
        for (i, slot) in buf.iter_mut().enumerate() {
          *slot = seq.next_element()?.ok_or_else(|| de::Error::invalid_length(i, &self))?;
        }
        if seq.next_element::<u8>()?.is_some() {
          return Err(de::Error::invalid_length(N + 1, &self));
        }
        (self.1)(&buf).map_err(de::Error::custom)
      }
    }
    d.deserialize_bytes(FixedVisitor::<N, T>(label, parse))
  }

  macro_rules! impl_pqc_serde {
    ($ty:ty, $len:expr, $label:literal, $slice:ident) => {
      impl Serialize for $ty {
        fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
          s.serialize_bytes(self.$slice())
        }
      }
      impl<'de> Deserialize<'de> for $ty {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
          de_fixed_bytes::<$len, Self, D>(d, $label, Self::try_from_slice)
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

  impl_pqc_serde!(MlDsa65Signature, ML_DSA_65_SIGNATURE_LEN, "ML-DSA-65 signature", as_slice);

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
      Self { inner: Arc::new(MlDsa65PublicKeyInner { key_id: blake3_hash(&bytes), key, bytes }) }
    }
    fn from_parsed(key: ml_dsa_65::PublicKey) -> Self {
      let bytes = key.clone().into_bytes();
      Self::from_parts(key, bytes)
    }
    pub fn try_from_slice(s: &[u8]) -> Result<Self, IntegrityError> {
      let bytes = to_arr::<ML_DSA_65_PUBLIC_KEY_LEN>(s, "ML-DSA-65 public key")?;
      Ok(Self::from_parts(ml_dsa_65::PublicKey::try_from_bytes(bytes).map_err(|e| IntegrityError::InvalidKey(e.to_string()))?, bytes))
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
      ctx.len() <= ML_DSA_65_MAX_CONTEXT_LEN && self.inner.key.verify(msg, sig.as_bytes(), ctx)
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

  impl_pqc_serde!(MlDsa65PublicKey, ML_DSA_65_PUBLIC_KEY_LEN, "ML-DSA-65 public key", as_bytes);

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
  impl fmt::Debug for MlDsa65SecretKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.debug_struct("MlDsa65SecretKey").field("bytes", &"[REDACTED]").finish()
    }
  }
  impl MlDsa65SecretKey {
    fn inner(&self) -> Result<&ml_dsa_65::PrivateKey, IntegrityError> {
      self.inner.as_deref().ok_or_else(|| IntegrityError::InvalidKey("ML-DSA-65 secret key has been zeroized".into()))
    }
    pub fn try_from_slice(s: &[u8]) -> Result<Self, IntegrityError> {
      if s.len() != ML_DSA_65_SECRET_KEY_LEN {
        return Err(IntegrityError::InvalidLength { kind: "ML-DSA-65 secret key", expected: ML_DSA_65_SECRET_KEY_LEN, actual: s.len() });
      }
      let mut raw = Zeroizing::new([0u8; ML_DSA_65_SECRET_KEY_LEN]);
      raw.copy_from_slice(s);
      let res = ml_dsa_65::PrivateKey::try_from_bytes(*raw);
      raw.zeroize();
      let inner = res.map_err(|e| IntegrityError::InvalidKey(e.to_string()))?;
      let public = MlDsa65PublicKey::from_parsed(inner.get_public_key());
      Ok(Self { inner: Some(Box::new(inner)), public })
    }
    pub fn try_to_bytes(&self) -> Result<Zeroizing<[u8; ML_DSA_65_SECRET_KEY_LEN]>, IntegrityError> {
      const fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}
      assert_zeroize_on_drop::<ml_dsa_65::PrivateKey>();

      let mut raw = self.inner()?.clone().into_bytes();
      let mut out = Zeroizing::new([0u8; ML_DSA_65_SECRET_KEY_LEN]);
      out.copy_from_slice(&raw);
      raw.zeroize();
      core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
      Ok(out)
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

  #[derive(Clone, Debug)]
  pub struct MlDsa65Keypair {
    public: MlDsa65PublicKey,
    secret: MlDsa65SecretKey,
  }

  impl MlDsa65Keypair {
    fn from_raw(pk: ml_dsa_65::PublicKey, sk: ml_dsa_65::PrivateKey) -> Self {
      let public = MlDsa65PublicKey::from_parsed(pk);
      Self { secret: MlDsa65SecretKey { inner: Some(Box::new(sk)), public: public.clone() }, public }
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

  fn validate_window(id: &Blake3Hash, not_before: Option<u64>, expires_at: Option<u64>) -> Result<(), IntegrityError> {
    if let (Some(nb), Some(exp)) = (not_before, expires_at)
      && nb > exp
    {
      return Err(IntegrityError::InvalidKey(format!("inverted validity window for ML-DSA-65 key {id}: not_before {nb} > expires_at {exp}")));
    }
    Ok(())
  }

  #[derive(Debug, Clone, PartialEq, Eq)]
  struct TrustStoreEntry {
    key: MlDsa65PublicKey,
    not_before: Option<u64>,
    expires_at: Option<u64>,
  }

  /// O(1) ML-DSA-65 trust store with permanent revocation tracking, optional key validity windows,
  /// and canonical sorted serde.
  #[derive(Debug, Clone, Default, PartialEq, Eq)]
  pub struct TrustStore {
    keys: HashMap<Blake3Hash, TrustStoreEntry>,
    revoked: HashSet<Blake3Hash>,
  }

  impl TrustStore {
    pub const DEFAULT_MAX_TRUST_STORE_FILE_BYTES: usize = 64 * 1024;
    pub const DEFAULT_MAX_TRUST_STORE_DIR_FILES: usize = 256;
    pub const DEFAULT_MAX_TRUST_STORE_KEYS: usize = 1024;
    pub const DEFAULT_MAX_TRUST_STORE_REVOKED: usize = 4096;

    pub fn new() -> Self {
      Self::default()
    }
    pub fn with_key(mut self, pk: MlDsa65PublicKey) -> Self {
      let _ = self.insert(pk);
      self
    }
    pub fn remove(&mut self, id: &Blake3Hash) -> Option<MlDsa65PublicKey> {
      self.keys.remove(id).map(|entry| entry.key)
    }
    pub fn revoke(&mut self, id: Blake3Hash) -> bool {
      self.keys.remove(&id);
      self.revoked.insert(id)
    }
    pub fn get(&self, id: &Blake3Hash) -> Option<&MlDsa65PublicKey> {
      (!self.revoked.contains(id)).then(|| self.keys.get(id).map(|entry| &entry.key)).flatten()
    }
    /// Resolves a trusted key by ID using O(1) revocation and membership checks only.
    ///
    /// This method does **not** evaluate key validity windows (`not_before` / `expires_at`).
    /// Use [`Self::resolve_key_at`] when time-bounded validity enforcement is required.
    pub fn resolve_key(&self, id: &Blake3Hash) -> Result<&MlDsa65PublicKey, IntegrityError> {
      if self.is_revoked(id) { Err(IntegrityError::RevokedKey(*id)) } else { self.get(id).ok_or(IntegrityError::UntrustedKey(*id)) }
    }
    /// Resolves a trusted key by ID in O(1), enforcing revocation status and inclusive
    /// `[not_before, expires_at]` UNIX-second validity bounds at `now_unix_secs`.
    pub fn resolve_key_at(&self, id: &Blake3Hash, now_unix_secs: u64) -> Result<&MlDsa65PublicKey, IntegrityError> {
      if self.is_revoked(id) {
        return Err(IntegrityError::RevokedKey(*id));
      }
      let entry = self.keys.get(id).ok_or(IntegrityError::UntrustedKey(*id))?;
      if let Some(not_before) = entry.not_before
        && now_unix_secs < not_before
      {
        return Err(IntegrityError::NotYetValid { key_id: *id, not_before, now: now_unix_secs });
      }
      if let Some(expires_at) = entry.expires_at
        && now_unix_secs > expires_at
      {
        return Err(IntegrityError::Expired { key_id: *id, expires_at, now: now_unix_secs });
      }
      Ok(&entry.key)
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

    pub fn try_revoke(&mut self, id: Blake3Hash) -> Result<bool, IntegrityError> {
      if self.revoked.contains(&id) {
        self.keys.remove(&id);
        return Ok(false);
      }
      if self.revoked.len() >= Self::DEFAULT_MAX_TRUST_STORE_REVOKED {
        return Err(IntegrityError::LimitExceeded { kind: "trust store revocations", limit: Self::DEFAULT_MAX_TRUST_STORE_REVOKED, actual: self.revoked.len().saturating_add(1) });
      }
      self.keys.remove(&id);
      Ok(self.revoked.insert(id))
    }

    pub fn insert(&mut self, pk: MlDsa65PublicKey) -> Result<Blake3Hash, IntegrityError> {
      self.insert_with_window(pk, None, None)
    }

    pub fn insert_with_window(&mut self, pk: MlDsa65PublicKey, not_before: Option<u64>, expires_at: Option<u64>) -> Result<Blake3Hash, IntegrityError> {
      let id = pk.key_id();
      if self.revoked.contains(&id) {
        return Err(IntegrityError::InvalidKey(format!("cannot insert revoked ML-DSA-65 key {id}")));
      }
      validate_window(&id, not_before, expires_at)?;
      if !self.keys.contains_key(&id) && self.keys.len() >= Self::DEFAULT_MAX_TRUST_STORE_KEYS {
        return Err(IntegrityError::LimitExceeded { kind: "trust store keys", limit: Self::DEFAULT_MAX_TRUST_STORE_KEYS, actual: self.keys.len().saturating_add(1) });
      }
      self.keys.insert(id, TrustStoreEntry { key: pk, not_before, expires_at });
      Ok(id)
    }

    pub fn try_extend_from(&mut self, other: Self) -> Result<(), IntegrityError> {
      let new_revoked = other.revoked.iter().filter(|id| !self.revoked.contains(*id)).count();
      let total_revoked = self.revoked.len().saturating_add(new_revoked);
      if total_revoked > Self::DEFAULT_MAX_TRUST_STORE_REVOKED {
        return Err(IntegrityError::LimitExceeded { kind: "trust store revocations", limit: Self::DEFAULT_MAX_TRUST_STORE_REVOKED, actual: total_revoked });
      }
      let remaining_keys = self.keys.keys().filter(|id| !other.revoked.contains(*id)).count();
      let new_keys = other.keys.keys().filter(|id| !self.revoked.contains(*id) && !other.revoked.contains(*id) && !self.keys.contains_key(*id)).count();
      let total_keys = remaining_keys.saturating_add(new_keys);
      if total_keys > Self::DEFAULT_MAX_TRUST_STORE_KEYS {
        return Err(IntegrityError::LimitExceeded { kind: "trust store keys", limit: Self::DEFAULT_MAX_TRUST_STORE_KEYS, actual: total_keys });
      }
      for id in other.revoked {
        self.keys.remove(&id);
        self.revoked.insert(id);
      }
      for (id, entry) in other.keys {
        if !self.revoked.contains(&id) {
          self.keys.insert(id, entry);
        }
      }
      Ok(())
    }

    pub fn extend_from(&mut self, other: Self) {
      for id in other.revoked {
        self.revoke(id);
      }
      for (id, entry) in other.keys {
        if !self.revoked.contains(&id) {
          let _ = self.insert_with_window(entry.key, entry.not_before, entry.expires_at);
        }
      }
    }

    fn from_wire(wire_keys: Vec<MlDsa65PublicKey>, wire_revoked: Vec<Blake3Hash>, wire_windows: Option<Vec<(Option<u64>, Option<u64>)>>) -> Result<Self, IntegrityError> {
      let windows = match wire_windows {
        Some(w) if w.len() == wire_keys.len() => Some(w),
        Some(w) => {
          return Err(IntegrityError::Serialization(format!("trust store validity windows count ({}) does not match key count ({})", w.len(), wire_keys.len())));
        }
        None => None,
      };
      let revoked: HashSet<_> = wire_revoked.into_iter().collect();
      let mut keys = HashMap::with_capacity(wire_keys.len());
      for (idx, key) in wire_keys.into_iter().enumerate() {
        let (not_before, expires_at) = windows.as_ref().map_or((None, None), |w| w[idx]);
        let id = key.key_id();
        validate_window(&id, not_before, expires_at)?;
        if !revoked.contains(&id) {
          keys.insert(id, TrustStoreEntry { key, not_before, expires_at });
        }
      }
      Ok(Self { keys, revoked })
    }

    pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError> {
      if self.keys.len() > Self::DEFAULT_MAX_TRUST_STORE_KEYS {
        return Err(IntegrityError::LimitExceeded { kind: "trust store keys", limit: Self::DEFAULT_MAX_TRUST_STORE_KEYS, actual: self.keys.len() });
      }
      if self.revoked.len() > Self::DEFAULT_MAX_TRUST_STORE_REVOKED {
        return Err(IntegrityError::LimitExceeded { kind: "trust store revocations", limit: Self::DEFAULT_MAX_TRUST_STORE_REVOKED, actual: self.revoked.len() });
      }
      let bytes = encode_postcard(self).map_err(ser_err)?;
      if bytes.len() > DEFAULT_MAX_POSTCARD_BYTES {
        return Err(IntegrityError::LimitExceeded { kind: "trust store bytes", limit: DEFAULT_MAX_POSTCARD_BYTES, actual: bytes.len() });
      }
      Ok(bytes)
    }

    /// Decodes a full `TrustStore` bundle (windowed 3-tuple `(keys, revoked, windows)` or legacy
    /// 2-tuple `(keys, revoked)`), a single postcard-encoded `MlDsa65PublicKey`, or raw
    /// `ML_DSA_65_PUBLIC_KEY_LEN` bytes.
    pub fn from_postcard(bytes: &[u8]) -> Result<Self, IntegrityError> {
      if bytes.len() > DEFAULT_MAX_POSTCARD_BYTES {
        return Err(IntegrityError::LimitExceeded { kind: "trust store bytes", limit: DEFAULT_MAX_POSTCARD_BYTES, actual: bytes.len() });
      }
      let err = Cell::new(None);
      match decode_postcard_seed_with_limits(bytes, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, TrustStoreWireSeed { err: &err, allow_legacy_eof: false }) {
        Ok(store) => Ok(store),
        Err(decode_err) => {
          if matches!(decode_err, PostcardDecodeError::PayloadTooLarge { .. } | PostcardDecodeError::DepthExceeded { .. }) {
            return Err(map_decode_err(decode_err, "trust store bytes", "trust store"));
          }
          if let Ok(pk) = decode_postcard::<MlDsa65PublicKey>(bytes) {
            return Ok(Self::new().with_key(pk));
          }
          if let Some(seed_err) = err.take() {
            return Err(seed_err);
          }
          let legacy_err = Cell::new(None);
          match decode_postcard_seed_with_limits(bytes, DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, LegacyTrustStoreWireSeed(&legacy_err)) {
            Ok(store) => return Ok(store),
            Err(legacy_decode_err) => {
              if matches!(legacy_decode_err, PostcardDecodeError::PayloadTooLarge { .. } | PostcardDecodeError::DepthExceeded { .. }) {
                return Err(map_decode_err(legacy_decode_err, "trust store bytes", "trust store"));
              }
              if let Some(limit_err) = legacy_err.take() {
                return Err(limit_err);
              }
            }
          }
          if let Ok(pk) = MlDsa65PublicKey::try_from_slice(bytes) {
            return Ok(Self::new().with_key(pk));
          }
          Err(IntegrityError::Serialization("failed to decode ML-DSA-65 public key or trust bundle".into()))
        }
      }
    }

    pub fn digest(&self, domain: &[u8]) -> Blake3Hash {
      let mut active: Vec<(Blake3Hash, Option<u64>, Option<u64>)> = self.keys.iter().map(|(&id, entry)| (id, entry.not_before, entry.expires_at)).collect();
      active.sort_unstable_by_key(|(id, _, _)| *id);
      let mut revoked: Vec<Blake3Hash> = self.revoked.iter().copied().collect();
      revoked.sort_unstable();
      let mut h = Blake3Hasher::new();
      h.update(domain);
      h.update(&(active.len() as u64).to_le_bytes());
      for (id, not_before, expires_at) in &active {
        h.update(id.as_bytes());
        for bound in [not_before, expires_at] {
          match bound {
            Some(ts) => {
              h.update(&[1u8]);
              h.update(&ts.to_le_bytes());
            }
            None => {
              h.update(&[0u8]);
            }
          }
        }
      }
      h.update(&(revoked.len() as u64).to_le_bytes());
      for id in &revoked {
        h.update(id.as_bytes());
      }
      h.finalize()
    }

    /// Loads a [`TrustStore`] from a single regular file or a directory of `.pk` / `.pub` /
    /// `.trust.postcard` files with strict symlink/non-regular-file rejection and size/count bounds.
    #[cfg(not(target_arch = "wasm32"))]
    pub fn load_from_path(path: &std::path::Path) -> Result<Self, IntegrityError> {
      let io_err = |p: &std::path::Path, msg: &dyn fmt::Display| IntegrityError::Io { path: p.display().to_string(), message: msg.to_string() };
      let decode_loaded = |p: &std::path::Path, bytes: &[u8]| -> Result<Self, IntegrityError> {
        let is_raw_key_ext = p.file_name().and_then(|n| n.to_str()).is_some_and(|n| {
          let l = n.to_ascii_lowercase();
          l.ends_with(".pk") || l.ends_with(".pub")
        });
        if is_raw_key_ext && bytes.len() == ML_DSA_65_PUBLIC_KEY_LEN {
          return Ok(Self::new().with_key(MlDsa65PublicKey::try_from_slice(bytes)?));
        }
        Self::from_postcard(bytes)
      };
      let normalized: std::path::PathBuf = path.components().collect();
      reject_symlink_components(&normalized, path)?;
      let meta = std::fs::symlink_metadata(&normalized).map_err(|e| io_err(path, &e))?;
      if meta.file_type().is_symlink() {
        return Err(io_err(path, &format!("trust key path {} must not be a symlink", path.display())));
      }
      if meta.is_file() {
        let bytes = read_bounded_regular_file(path, Self::DEFAULT_MAX_TRUST_STORE_FILE_BYTES)?;
        return decode_loaded(&normalized, &bytes);
      }
      if !meta.is_dir() {
        return Err(IntegrityError::Serialization(format!("trust key path {} is neither a regular file nor a directory", path.display())));
      }
      let mut names = Vec::new();
      for (seen, entry) in std::fs::read_dir(&normalized).map_err(|e| io_err(path, &e))?.enumerate() {
        if seen >= Self::DEFAULT_MAX_TRUST_STORE_DIR_FILES {
          return Err(IntegrityError::LimitExceeded { kind: "trust key directory entries", limit: Self::DEFAULT_MAX_TRUST_STORE_DIR_FILES, actual: seen + 1 });
        }
        let entry = entry.map_err(|e| io_err(path, &e))?;
        let name = entry.file_name();
        if !name.to_str().is_some_and(|n| {
          let l = n.to_ascii_lowercase();
          l.ends_with(".pk") || l.ends_with(".pub") || l.ends_with(".trust.postcard")
        }) {
          continue;
        }
        let p = normalized.join(&name);
        let ft = entry.file_type().map_err(|e| io_err(&p, &e))?;
        if ft.is_symlink() {
          return Err(io_err(&p, &format!("trust key path {} must be a regular file, not a symlink", p.display())));
        }
        if ft.is_dir() {
          continue;
        }
        if !ft.is_file() {
          return Err(io_err(&p, &format!("path {} is not a regular file", p.display())));
        }
        names.push(name);
      }
      names.sort();
      let mut store = Self::new();
      for name in names {
        let p = normalized.join(&name);
        let bytes = read_bounded_regular_file(&p, Self::DEFAULT_MAX_TRUST_STORE_FILE_BYTES)?;
        store.try_extend_from(decode_loaded(&p, &bytes)?)?;
      }
      Ok(store)
    }
  }

  #[cfg(not(target_arch = "wasm32"))]
  fn reject_symlink_components(normalized: &std::path::Path, original: &std::path::Path) -> Result<(), IntegrityError> {
    let mut prefix = std::path::PathBuf::new();
    for comp in normalized.components() {
      prefix.push(comp.as_os_str());
      if matches!(comp, std::path::Component::Prefix(_) | std::path::Component::RootDir | std::path::Component::CurDir) {
        continue;
      }
      let meta = std::fs::symlink_metadata(&prefix).map_err(|e| IntegrityError::Io { path: original.display().to_string(), message: e.to_string() })?;
      if meta.file_type().is_symlink() {
        return Err(IntegrityError::Io { path: original.display().to_string(), message: format!("trust key path {} must not traverse symlink {}", original.display(), prefix.display()) });
      }
    }
    Ok(())
  }

  #[cfg(all(not(target_arch = "wasm32"), unix))]
  const fn unix_open_nofollow_nonblock_flags() -> i32 {
    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd", target_os = "openbsd", target_os = "netbsd", target_os = "dragonfly"))]
    {
      0x0100 | 0x0004 // O_NOFOLLOW | O_NONBLOCK
    }
    #[cfg(all(
      any(target_os = "linux", target_os = "android"),
      any(target_arch = "x86", target_arch = "x86_64", target_arch = "riscv32", target_arch = "riscv64", target_arch = "s390x", target_arch = "loongarch64")
    ))]
    {
      0x2_0000 | 0x0800 // O_NOFOLLOW | O_NONBLOCK
    }
    #[cfg(all(any(target_os = "linux", target_os = "android"), any(target_arch = "arm", target_arch = "aarch64", target_arch = "powerpc", target_arch = "powerpc64")))]
    {
      0x1_0000 | 0x0800 // O_NOFOLLOW | O_NONBLOCK
    }
    #[cfg(not(any(
      target_os = "macos",
      target_os = "ios",
      target_os = "freebsd",
      target_os = "openbsd",
      target_os = "netbsd",
      target_os = "dragonfly",
      all(
        any(target_os = "linux", target_os = "android"),
        any(
          target_arch = "x86",
          target_arch = "x86_64",
          target_arch = "riscv32",
          target_arch = "riscv64",
          target_arch = "s390x",
          target_arch = "loongarch64",
          target_arch = "arm",
          target_arch = "aarch64",
          target_arch = "powerpc",
          target_arch = "powerpc64"
        )
      )
    )))]
    {
      compile_error!("unsupported Unix target: O_NOFOLLOW | O_NONBLOCK flags must be explicitly defined")
    }
  }

  #[cfg(not(target_arch = "wasm32"))]
  fn read_bounded_regular_file(path: &std::path::Path, max: usize) -> Result<Vec<u8>, IntegrityError> {
    use std::io::Read as _;

    let io_err = |msg: &dyn fmt::Display| IntegrityError::Io { path: path.display().to_string(), message: msg.to_string() };
    let normalized: std::path::PathBuf = path.components().collect();
    reject_symlink_components(&normalized, path)?;
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
      use std::os::unix::fs::OpenOptionsExt as _;
      opts.custom_flags(unix_open_nofollow_nonblock_flags());
    }
    #[cfg(windows)]
    {
      use std::os::windows::fs::OpenOptionsExt as _;
      const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;
      opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }

    let file = opts
      .open(path)
      .map_err(|e| if std::fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) { io_err(&format!("trust key path {} must not be a symlink", path.display())) } else { io_err(&e) })?;
    let meta = file.metadata().map_err(|e| io_err(&e))?;
    if meta.file_type().is_symlink() {
      return Err(io_err(&format!("trust key path {} must not be a symlink", path.display())));
    }
    if !meta.is_file() {
      return Err(io_err(&format!("path {} is not a regular file", path.display())));
    }
    let len = meta.len();
    if len > max as u64 {
      return Err(IntegrityError::LimitExceeded { kind: "trust store file bytes", limit: max, actual: usize::try_from(len).unwrap_or(usize::MAX) });
    }
    let mut buf = Vec::with_capacity(usize::try_from(len).unwrap_or(max).min(max));
    file.take((max as u64).saturating_add(1)).read_to_end(&mut buf).map_err(|e| io_err(&e))?;
    if buf.len() > max {
      return Err(IntegrityError::LimitExceeded { kind: "trust store file bytes", limit: max, actual: buf.len() });
    }
    Ok(buf)
  }

  struct BoundedSeqSeed<'a, T> {
    max: usize,
    kind: &'static str,
    err: &'a Cell<Option<IntegrityError>>,
    _m: PhantomData<T>,
  }
  impl<T> BoundedSeqSeed<'_, T> {
    fn fail<E: de::Error>(&self, actual: usize) -> E {
      let err = IntegrityError::LimitExceeded { kind: self.kind, limit: self.max, actual };
      let msg = err.to_string();
      self.err.set(Some(err));
      E::custom(msg)
    }
  }
  impl<'de, T: Deserialize<'de>> DeserializeSeed<'de> for BoundedSeqSeed<'_, T> {
    type Value = Vec<T>;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
      d.deserialize_seq(self)
    }
  }
  impl<'de, T: Deserialize<'de>> Visitor<'de> for BoundedSeqSeed<'_, T> {
    type Value = Vec<T>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      write!(f, "a sequence of at most {} {}", self.max, self.kind)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
      if let Some(hint) = seq.size_hint()
        && hint > self.max
      {
        return Err(self.fail(hint));
      }
      let mut out = Vec::new();
      while let Some(item) = seq.next_element()? {
        if out.len() >= self.max {
          let actual = out.len().saturating_add(1).saturating_add(seq.size_hint().unwrap_or(0));
          return Err(self.fail(actual));
        }
        out.push(item);
      }
      Ok(out)
    }
  }

  struct TrackedBoundedSeqSeed<'a, T> {
    inner: BoundedSeqSeed<'a, T>,
    started: &'a Cell<bool>,
  }
  impl<'de, T: Deserialize<'de>> DeserializeSeed<'de> for TrackedBoundedSeqSeed<'_, T> {
    type Value = Vec<T>;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
      d.deserialize_seq(self)
    }
  }
  impl<'de, T: Deserialize<'de>> Visitor<'de> for TrackedBoundedSeqSeed<'_, T> {
    type Value = Vec<T>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      self.inner.expecting(f)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
      self.started.set(true);
      self.inner.visit_seq(seq)
    }
  }

  struct TrustStoreWireSeed<'a> {
    err: &'a Cell<Option<IntegrityError>>,
    allow_legacy_eof: bool,
  }
  impl<'de> DeserializeSeed<'de> for TrustStoreWireSeed<'_> {
    type Value = TrustStore;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
      d.deserialize_tuple(3, self)
    }
  }
  impl<'de> Visitor<'de> for TrustStoreWireSeed<'_> {
    type Value = TrustStore;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.write_str("TrustStore wire tuple (keys, revoked, windows)")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
      let keys_seed = BoundedSeqSeed::<MlDsa65PublicKey> { max: TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, kind: "trust store keys", err: self.err, _m: PhantomData };
      let revoked_seed = BoundedSeqSeed::<Blake3Hash> { max: TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED, kind: "trust store revocations", err: self.err, _m: PhantomData };
      let wire_keys = seq.next_element_seed(keys_seed)?.ok_or_else(|| de::Error::invalid_length(0, &self))?;
      let wire_revoked = seq.next_element_seed(revoked_seed)?.ok_or_else(|| de::Error::invalid_length(1, &self))?;
      let windows_started = Cell::new(false);
      let windows_seed = TrackedBoundedSeqSeed {
        inner: BoundedSeqSeed::<(Option<u64>, Option<u64>)> { max: TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, kind: "trust store keys", err: self.err, _m: PhantomData },
        started: &windows_started,
      };
      let wire_windows = match seq.next_element_seed(windows_seed) {
        Ok(Some(w)) => Some(w),
        Ok(None) if self.allow_legacy_eof => None,
        Ok(None) => return Err(de::Error::invalid_length(2, &self)),
        Err(_) if self.allow_legacy_eof && !windows_started.get() => None,
        Err(e) => return Err(e),
      };
      TrustStore::from_wire(wire_keys, wire_revoked, wire_windows).map_err(|e| {
        let msg = e.to_string();
        self.err.set(Some(e));
        de::Error::custom(msg)
      })
    }
  }

  struct LegacyTrustStoreWireSeed<'a>(&'a Cell<Option<IntegrityError>>);
  impl<'de> DeserializeSeed<'de> for LegacyTrustStoreWireSeed<'_> {
    type Value = TrustStore;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
      d.deserialize_tuple(2, self)
    }
  }
  impl<'de> Visitor<'de> for LegacyTrustStoreWireSeed<'_> {
    type Value = TrustStore;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.write_str("legacy TrustStore wire tuple (keys, revoked)")
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
      let keys_seed = BoundedSeqSeed::<MlDsa65PublicKey> { max: TrustStore::DEFAULT_MAX_TRUST_STORE_KEYS, kind: "trust store keys", err: self.0, _m: PhantomData };
      let revoked_seed = BoundedSeqSeed::<Blake3Hash> { max: TrustStore::DEFAULT_MAX_TRUST_STORE_REVOKED, kind: "trust store revocations", err: self.0, _m: PhantomData };
      let wire_keys = seq.next_element_seed(keys_seed)?.ok_or_else(|| de::Error::invalid_length(0, &self))?;
      let wire_revoked = seq.next_element_seed(revoked_seed)?.ok_or_else(|| de::Error::invalid_length(1, &self))?;
      TrustStore::from_wire(wire_keys, wire_revoked, None).map_err(de::Error::custom)
    }
  }

  impl Serialize for TrustStore {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
      let mut entries: Vec<&TrustStoreEntry> = self.keys.values().collect();
      entries.sort_unstable_by_key(|e| e.key.key_id());
      let keys: Vec<&MlDsa65PublicKey> = entries.iter().map(|e| &e.key).collect();
      let windows: Vec<(Option<u64>, Option<u64>)> = entries.iter().map(|e| (e.not_before, e.expires_at)).collect();
      let mut revoked: Vec<Blake3Hash> = self.revoked.iter().copied().collect();
      revoked.sort_unstable();
      (&keys, &revoked, &windows).serialize(s)
    }
  }
  impl<'de> Deserialize<'de> for TrustStore {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
      let err = Cell::new(None);
      TrustStoreWireSeed { err: &err, allow_legacy_eof: true }.deserialize(d)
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
      check_version(self.version, expected_version, label)?;
      if *self.key_id != pk.key_id() {
        return Err(IntegrityError::VerificationFailed);
      }
      pk.verify_strict(payload_digest(self.version, self.key_id, &self.body).as_bytes(), self.signature, ctx)
    }
    pub fn verify_with_trust_store(
      &self, expected_version: u16, store: &TrustStore, payload_digest: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash, ctx: &[u8], label: &str,
    ) -> Result<Blake3Hash, IntegrityError> {
      check_version(self.version, expected_version, label)?;
      let pk = store.resolve_key(self.key_id)?;
      pk.verify_strict(payload_digest(self.version, self.key_id, &self.body).as_bytes(), self.signature, ctx)?;
      Ok(*self.key_id)
    }
    pub fn verify_with_trust_store_at(
      &self, expected_version: u16, store: &TrustStore, now_unix_secs: u64, payload_digest: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash, ctx: &[u8], label: &str,
    ) -> Result<Blake3Hash, IntegrityError> {
      check_version(self.version, expected_version, label)?;
      let pk = store.resolve_key_at(self.key_id, now_unix_secs)?;
      pk.verify_strict(payload_digest(self.version, self.key_id, &self.body).as_bytes(), self.signature, ctx)?;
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
    expected: u16,
    label: &'a str,
    err: &'a Cell<Option<IntegrityError>>,
    _m: PhantomData<B>,
  }

  impl<B> VersionedEnvelopeSeed<'_, B> {
    fn check_ver<E: de::Error>(&self, v: u16) -> Result<u16, E> {
      if let Err(err) = check_version(v, self.expected, self.label) {
        let msg = err.to_string();
        self.err.set(Some(err));
        return Err(E::custom(msg));
      }
      Ok(v)
    }
  }
  impl<'de, B: DeserializeOwned> DeserializeSeed<'de> for VersionedEnvelopeSeed<'_, B> {
    type Value = SignedEnvelope<B>;
    fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<Self::Value, D::Error> {
      d.deserialize_struct("SignedEnvelope", &["version", "key_id", "body", "signature"], self)
    }
  }
  impl<'de, B: DeserializeOwned> Visitor<'de> for VersionedEnvelopeSeed<'_, B> {
    type Value = SignedEnvelope<B>;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      write!(f, "versioned {} envelope", self.label)
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
      Ok(SignedEnvelope {
        version: self.check_ver(seq.next_element()?.ok_or_else(|| de::Error::invalid_length(0, &self))?)?,
        key_id: seq.next_element()?.ok_or_else(|| de::Error::invalid_length(1, &self))?,
        body: seq.next_element()?.ok_or_else(|| de::Error::invalid_length(2, &self))?,
        signature: seq.next_element()?.ok_or_else(|| de::Error::invalid_length(3, &self))?,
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
      let signature = sign_digest(sk, &payload_digest(version, &key_id, &body), ctx, deterministic)?;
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
    pub fn verify_with_trust_store_at(
      &self, expected_version: u16, store: &TrustStore, now_unix_secs: u64, payload_digest: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash, ctx: &[u8], label: &str,
    ) -> Result<Blake3Hash, IntegrityError> {
      self.as_ref().verify_with_trust_store_at(expected_version, store, now_unix_secs, |v, k, b| payload_digest(v, k, b), ctx, label)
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
      let err = Cell::new(None);
      let seed = VersionedEnvelopeSeed { expected: expected_version, label, err: &err, _m: PhantomData };
      decode_postcard_seed_with_limits(bytes, max_bytes, DEFAULT_MAX_POSTCARD_DEPTH, seed).map_err(|e| err.take().unwrap_or_else(|| map_decode_err(e, "postcard bytes", label)))
    }
  }
  pub fn decode_versioned_postcard<T: for<'de> Deserialize<'de>>(bytes: &[u8], expected_version: u16, get_version: impl FnOnce(&T) -> u16, label: &str) -> Result<T, IntegrityError> {
    decode_versioned_postcard_with_max_bytes(bytes, DEFAULT_MAX_POSTCARD_BYTES, expected_version, get_version, label)
  }
  pub fn decode_versioned_postcard_with_max_bytes<T: for<'de> Deserialize<'de>>(
    bytes: &[u8], max_bytes: usize, expected_version: u16, get_version: impl FnOnce(&T) -> u16, label: &str,
  ) -> Result<T, IntegrityError> {
    let val: T = decode_postcard_with_limits(bytes, max_bytes, DEFAULT_MAX_POSTCARD_DEPTH).map_err(|e| map_decode_err(e, "postcard bytes", label))?;
    check_version(get_version(&val), expected_version, label)?;
    Ok(val)
  }

  pub fn sign_digest(sk: &MlDsa65SecretKey, digest: &Blake3Hash, ctx: &[u8], deterministic: bool) -> Result<MlDsa65Signature, IntegrityError> {
    #[cfg(not(target_arch = "wasm32"))]
    if !deterministic {
      return sk.sign(digest.as_bytes(), ctx);
    }
    let _ = deterministic;
    sk.sign_deterministic(digest.as_bytes(), ctx)
  }
}
