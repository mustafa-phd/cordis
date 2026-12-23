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

pub use codec::{
  DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, HexDecodeError, PostcardCodec, PostcardDecodeError, decode_hex_array, decode_hex_bytes, decode_postcard, decode_postcard_bounded,
  decode_postcard_with_limits, encode_hex_lower, encode_postcard, hex_nibble,
};
#[cfg(feature = "ledger")]
pub use ledger::*;
#[cfg(feature = "pqc")]
pub use pqc::*;

pub const BLAKE3_HASH_LEN: usize = 32;
const MAX_ML_DSA_65_CONTEXT_LEN: usize = 255;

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

fn to_arr<const N: usize>(slice: &[u8], kind: &'static str) -> Result<[u8; N], IntegrityError> {
  slice.try_into().map_err(|_| IntegrityError::InvalidLength { kind, expected: N, actual: slice.len() })
}

fn ser_err(e: impl fmt::Display) -> IntegrityError {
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

/// Shared `postcard` binary serialization and strict ASCII hex helpers.
pub mod codec {
  use serde::Serialize;
  use serde::de::{self, DeserializeOwned, DeserializeSeed, Deserializer, EnumAccess, MapAccess, SeqAccess, VariantAccess, Visitor};
  use std::cell::Cell;
  use std::fmt;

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

  impl std::error::Error for PostcardDecodeError {}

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

  impl std::error::Error for HexDecodeError {}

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
    if bytes.len() > max_bytes {
      return Err(PostcardDecodeError::PayloadTooLarge { actual: bytes.len(), max: max_bytes });
    }
    let mut inner = postcard::Deserializer::from_bytes(bytes);
    let st = DepthState(Cell::new(0), max_depth, Cell::new(false));
    let val = T::deserialize(DepthWrap(&mut inner, &st)).map_err(|e| if st.2.get() { PostcardDecodeError::DepthExceeded { max: max_depth } } else { e.into() })?;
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
        fn next_entry_seed<K: DeserializeSeed<'de>, V: DeserializeSeed<'de>>(&mut self, k: K, v: V) -> Result<Option<(K::Value, V::Value)>, Self::Error> { self.0.next_entry_seed(DepthWrap(k, self.1), DepthWrap(v, self.1)) }
        fn size_hint(&self) -> Option<usize> { self.0.size_hint() }
      }
      impl<'a, 'de, A: EnumAccess<'de>> EnumAccess<'de> for DepthWrap<'a, A> {
        type Error = A::Error;
        type Variant = DepthWrap<'a, A::Variant>;
        fn variant_seed<V: DeserializeSeed<'de>>(self, s: V) -> Result<(V::Value, Self::Variant), Self::Error> { let (v, r) = self.0.variant_seed(DepthWrap(s, self.1))?; Ok((v, DepthWrap(r, self.1))) }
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
    dl: deserialize_bool(), deserialize_i8(), deserialize_i16(), deserialize_i32(), deserialize_i64(), deserialize_i128(), deserialize_u8(), deserialize_u16(), deserialize_u32(), deserialize_u64(), deserialize_u128(), deserialize_f32(), deserialize_f64(), deserialize_char(), deserialize_str(), deserialize_string(), deserialize_bytes(), deserialize_byte_buf(), deserialize_unit(), deserialize_unit_struct(n: &'static str), deserialize_identifier();
    dn: deserialize_any(), deserialize_option(), deserialize_newtype_struct(n: &'static str), deserialize_seq(), deserialize_tuple(l: usize), deserialize_tuple_struct(n: &'static str, l: usize), deserialize_map(), deserialize_struct(n: &'static str, f: &'static [&'static str]), deserialize_enum(n: &'static str, v: &'static [&'static str]), deserialize_ignored_any();
    vv: visit_bool(v: bool), visit_i8(v: i8), visit_i16(v: i16), visit_i32(v: i32), visit_i64(v: i64), visit_i128(v: i128), visit_u8(v: u8), visit_u16(v: u16), visit_u32(v: u32), visit_u64(v: u64), visit_u128(v: u128), visit_f32(v: f32), visit_f64(v: f64), visit_char(v: char), visit_str(v: &str), visit_borrowed_str(v: &'de str), visit_string(v: String), visit_bytes(v: &[u8]), visit_borrowed_bytes(v: &'de [u8]), visit_byte_buf(v: Vec<u8>), visit_none(), visit_unit();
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

/// Tamper-evident BLAKE3 hash-chained audit ledger with an indexed RFC 6962
/// binary BLAKE3 Merkle tree and ML-DSA-65 checkpoints.
#[cfg(feature = "ledger")]
pub mod ledger {
  use std::cell::Cell;
  use std::collections::VecDeque;
  use std::fmt;
  use std::sync::OnceLock;
  use std::sync::atomic::{AtomicBool, Ordering};

  use crate::codec::{PostcardDecodeError, decode_postcard_bounded, encode_postcard};
  use serde::de::DeserializeSeed;
  use serde::{Deserialize, Serialize};

  use crate::{Blake3Hash, Blake3Hasher, IntegrityError, blake3_hash, blake3_hash_postcard, ser_err};

  pub const DEFAULT_LEDGER_MAX_ENTRIES: usize = 65_536;
  const LEDGER_DOMAIN: &[u8] = b"cordis:integrity:ledger:v1\0";
  const MERKLE_LEAF_PREFIX: u8 = 0x00;
  const MERKLE_NODE_PREFIX: u8 = 0x01;

  fn map_postcard_decode_err(err: PostcardDecodeError, label: &str) -> IntegrityError {
    match err {
      PostcardDecodeError::PayloadTooLarge { actual, max } => IntegrityError::LimitExceeded { kind: "postcard bytes", limit: max, actual },
      PostcardDecodeError::DepthExceeded { max } => IntegrityError::Serialization(format!("failed to decode {label}: nesting depth exceeded ({max})")),
      PostcardDecodeError::TrailingBytes { count } => IntegrityError::Serialization(format!("unexpected {count} trailing byte(s) after {label}")),
      PostcardDecodeError::Postcard(postcard::Error::DeserializeBadEncoding) => IntegrityError::Serialization(format!("unexpected trailing or malformed bytes after {label}")),
      PostcardDecodeError::Postcard(other) => ser_err(other),
    }
  }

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
      decode_postcard_bounded(bytes).map_err(|e| map_postcard_decode_err(e, "merkle inclusion proof"))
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
      decode_postcard_bounded(bytes).map_err(|e| map_postcard_decode_err(e, "merkle consistency proof"))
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
          let entries: VecDeque<LedgerEntry> =
            seq.next_element_seed(BoundedEntriesSeed { limits: self.limits, limit_err: self.limit_err })?.ok_or_else(|| serde::de::Error::invalid_length(2, &self))?;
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
        let peaks: Vec<Blake3Hash> = decode_postcard_bounded(rem).map_err(|e| map_postcard_decode_err(e, "ledger"))?;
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
          return Err(IntegrityError::InvalidMerkleProof(format!(
            "inclusion proof tree_size {} does not match checkpoint entry_count {}",
            self.inclusion_proof.tree_size, self.checkpoint.entry_count
          )));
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
}

/// Post-quantum signing (FIPS 204 ML-DSA-65), key exchange (FIPS 203 ML-KEM-768),
/// revocation-aware [`TrustStore`], and generic [`SignedEnvelope`].
#[cfg(feature = "pqc")]
pub mod pqc {
  use std::collections::{HashMap, HashSet};
  use std::fmt;
  use std::sync::Arc;

  use crate::codec::{DEFAULT_MAX_POSTCARD_BYTES, DEFAULT_MAX_POSTCARD_DEPTH, PostcardDecodeError, decode_postcard, decode_postcard_with_limits, encode_postcard};
  use fips203::ml_kem_768;
  use fips203::traits::{Decaps, Encaps, KeyGen as KemKeyGen, SerDes as KemSerDes};
  use fips204::ml_dsa_65;
  use fips204::traits::{KeyGen, SerDes, Signer, Verifier};
  use serde::{Deserialize, Serialize};
  use zeroize::Zeroize;

  use crate::{Blake3Hash, Blake3Hasher, IntegrityError, MAX_ML_DSA_65_CONTEXT_LEN, blake3_derive_key, blake3_hash, blake3_keyed_hash, constant_time_eq_32, ser_err, to_arr};

  pub const ML_DSA_65_PUBLIC_KEY_LEN: usize = ml_dsa_65::PK_LEN;
  pub const ML_DSA_65_SECRET_KEY_LEN: usize = ml_dsa_65::SK_LEN;
  pub const ML_DSA_65_SIGNATURE_LEN: usize = ml_dsa_65::SIG_LEN;
  pub const ML_DSA_65_SEED_LEN: usize = 32;
  pub const ML_DSA_65_MAX_CONTEXT_LEN: usize = MAX_ML_DSA_65_CONTEXT_LEN;

  pub const ML_KEM_768_EK_LEN: usize = ml_kem_768::EK_LEN;
  pub const ML_KEM_768_CT_LEN: usize = ml_kem_768::CT_LEN;
  pub const ML_KEM_768_SEED_LEN: usize = 32;
  const ML_KEM_SESSION_KEY_CONTEXT: &str = "cordis-integrity 2026-12 ML-KEM-768 session key";

  fn check_pqc_ctx(c: &[u8]) -> Result<(), IntegrityError> {
    (c.len() <= ML_DSA_65_MAX_CONTEXT_LEN).then_some(()).ok_or(IntegrityError::ContextTooLong { actual: c.len() })
  }

  fn zeroize_bytes(buf: &mut [u8]) {
    buf.zeroize();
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

  impl Drop for MlDsa65SecretKey {
    fn drop(&mut self) {
      if let Some(mut sk) = self.inner.take() {
        sk.zeroize();
      }
      core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
  }

  impl MlDsa65SecretKey {
    fn inner(&self) -> &ml_dsa_65::PrivateKey {
      self.inner.as_deref().expect("ML-DSA-65 secret key not dropped")
    }

    pub fn try_from_slice(s: &[u8]) -> Result<Self, IntegrityError> {
      let mut raw = to_arr::<ML_DSA_65_SECRET_KEY_LEN>(s, "ML-DSA-65 secret key")?;
      let res = ml_dsa_65::PrivateKey::try_from_bytes(raw);
      zeroize_bytes(&mut raw);
      let inner = res.map_err(|e| IntegrityError::InvalidKey(e.to_string()))?;
      let public = MlDsa65PublicKey::from_parsed(inner.get_public_key());
      Ok(Self { inner: Some(Box::new(inner)), public })
    }

    pub fn to_bytes(&self) -> [u8; ML_DSA_65_SECRET_KEY_LEN] {
      self.inner().clone().into_bytes()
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
      self.inner().try_sign(msg, ctx).map(MlDsa65Signature::from_bytes).map_err(|e| IntegrityError::SigningFailed(e.to_string()))
    }

    pub fn sign_deterministic(&self, msg: &[u8], ctx: &[u8]) -> Result<MlDsa65Signature, IntegrityError> {
      check_pqc_ctx(ctx)?;
      self.inner().try_sign_with_seed(&[0u8; ML_DSA_65_SEED_LEN], msg, ctx).map(MlDsa65Signature::from_bytes).map_err(|e| IntegrityError::SigningFailed(e.to_string()))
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

  // ---------------------------------------------------------------------------
  // FIPS 203 ML-KEM-768 key exchange
  // ---------------------------------------------------------------------------

  /// Shared session key derived from an ML-KEM-768 exchange, zeroized on drop.
  pub struct SessionKey([u8; 32]);

  impl Drop for SessionKey {
    fn drop(&mut self) {
      zeroize_bytes(&mut self.0);
    }
  }

  impl fmt::Debug for SessionKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.debug_struct("SessionKey").field("bytes", &"[REDACTED]").finish()
    }
  }

  impl SessionKey {
    fn derive_and_zeroize(mut shared: [u8; 32]) -> Self {
      let key = Self(*blake3_derive_key(ML_KEM_SESSION_KEY_CONTEXT, &shared).as_bytes());
      zeroize_bytes(&mut shared);
      key
    }

    pub fn tag(&self, message: &[u8]) -> [u8; 32] {
      *blake3_keyed_hash(&self.0, message).as_bytes()
    }

    /// Verify a MAC tag in constant time.
    #[must_use]
    pub fn check(&self, message: &[u8], tag: &[u8; 32]) -> bool {
      constant_time_eq_32(&self.tag(message), tag)
    }
  }

  /// Receiver side of an ML-KEM-768 key exchange.
  pub struct MlKem768Receiver {
    dk: ml_kem_768::DecapsKey,
    ek_bytes: Box<[u8; ML_KEM_768_EK_LEN]>,
  }

  impl Drop for MlKem768Receiver {
    fn drop(&mut self) {
      self.dk.zeroize();
      core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
  }

  impl fmt::Debug for MlKem768Receiver {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
      f.debug_struct("MlKem768Receiver").field("ek_digest", &blake3_hash(&self.ek_bytes[..])).finish_non_exhaustive()
    }
  }

  impl MlKem768Receiver {
    #[cfg(not(target_arch = "wasm32"))]
    pub fn generate() -> Result<Self, IntegrityError> {
      let (ek, dk) = ml_kem_768::KG::try_keygen().map_err(|e| IntegrityError::InvalidKey(e.to_string()))?;
      Ok(Self { dk, ek_bytes: Box::new(ek.into_bytes()) })
    }

    pub fn from_seed(d: [u8; ML_KEM_768_SEED_LEN], z: [u8; ML_KEM_768_SEED_LEN]) -> Self {
      let (ek, dk) = ml_kem_768::KG::keygen_from_seed(d, z);
      Self { dk, ek_bytes: Box::new(ek.into_bytes()) }
    }

    pub fn public(&self) -> &[u8] {
      &self.ek_bytes[..]
    }

    pub fn accept(&self, ciphertext: &[u8]) -> Result<SessionKey, IntegrityError> {
      let ct = ml_kem_768::CipherText::try_from_bytes(to_arr(ciphertext, "ML-KEM-768 ciphertext")?).map_err(|e| IntegrityError::BadCiphertext(e.to_string()))?;
      let ss = self.dk.try_decaps(&ct).map_err(|e| IntegrityError::BadCiphertext(e.to_string()))?;
      Ok(SessionKey::derive_and_zeroize(ss.into_bytes()))
    }
  }

  fn parse_kem_ek(public: &[u8]) -> Result<ml_kem_768::EncapsKey, IntegrityError> {
    ml_kem_768::EncapsKey::try_from_bytes(to_arr(public, "ML-KEM-768 public key")?).map_err(|e| IntegrityError::InvalidKey(e.to_string()))
  }

  /// Encapsulate a fresh session key for the owner of `public` (ML-KEM-768 encapsulation key).
  #[cfg(not(target_arch = "wasm32"))]
  pub fn offer(public: &[u8]) -> Result<(Vec<u8>, SessionKey), IntegrityError> {
    let (ss, ct) = parse_kem_ek(public)?.try_encaps().map_err(|e| IntegrityError::InvalidKey(e.to_string()))?;
    Ok((ct.into_bytes().to_vec(), SessionKey::derive_and_zeroize(ss.into_bytes())))
  }

  /// Deterministic ML-KEM-768 encapsulation (usable on `wasm32`).
  pub fn offer_with_seed(public: &[u8], seed: [u8; ML_KEM_768_SEED_LEN]) -> Result<(Vec<u8>, SessionKey), IntegrityError> {
    let (ss, ct) = parse_kem_ek(public)?.encaps_from_seed(&seed);
    Ok((ct.into_bytes().to_vec(), SessionKey::derive_and_zeroize(ss.into_bytes())))
  }

  // ---------------------------------------------------------------------------
  // Unified revocation-aware TrustStore
  // ---------------------------------------------------------------------------

  #[derive(Serialize, Deserialize)]
  struct TrustStoreWire {
    keys: Vec<MlDsa65PublicKey>,
    revoked: Vec<Blake3Hash>,
  }

  /// O(1) ML-DSA-65 trust store with permanent revocation tracking and canonical sorted serde.
  #[derive(Debug, Clone, Default, PartialEq, Eq)]
  pub struct TrustStore {
    keys: HashMap<Blake3Hash, MlDsa65PublicKey>,
    revoked: HashSet<Blake3Hash>,
  }

  impl TrustStore {
    pub fn new() -> Self {
      Self::default()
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

    /// Verifies that at least `threshold` distinct, non-revoked, trusted keys in this store
    /// produced valid ML-DSA-65 signatures over `digest` with context `ctx`.
    pub fn verify_quorum(&self, digest: &Blake3Hash, ctx: &[u8], signatures: &[SignatureEntry], threshold: u16) -> Result<usize, IntegrityError> {
      if threshold == 0 {
        return Err(IntegrityError::InvalidThreshold { threshold });
      }
      check_pqc_ctx(ctx)?;
      let required = usize::from(threshold);
      let mut verified = HashSet::with_capacity(signatures.len().min(required));
      for entry in signatures {
        if verified.contains(&entry.key_id) {
          continue;
        }
        if let Some(pk) = self.get(&entry.key_id)
          && pk.verify(digest.as_bytes(), &entry.signature, ctx)
        {
          verified.insert(entry.key_id);
          if verified.len() >= required {
            return Ok(verified.len());
          }
        }
      }
      Err(IntegrityError::QuorumNotMet { required: threshold, verified: verified.len() })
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
  }

  impl Serialize for TrustStore {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
      let mut pairs: Vec<_> = self.keys.iter().map(|(&id, pk)| (id, pk)).collect();
      pairs.sort_unstable_by_key(|(id, _)| *id);
      let mut revoked: Vec<_> = self.revoked.iter().copied().collect();
      revoked.sort_unstable();
      TrustStoreWire { keys: pairs.into_iter().map(|(_, pk)| pk.clone()).collect(), revoked }.serialize(s)
    }
  }

  impl<'de> Deserialize<'de> for TrustStore {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
      let wire = TrustStoreWire::deserialize(d)?;
      let revoked: HashSet<_> = wire.revoked.into_iter().collect();
      let keys = wire
        .keys
        .into_iter()
        .filter_map(|pk| {
          let id = pk.key_id();
          (!revoked.contains(&id)).then_some((id, pk))
        })
        .collect();
      Ok(Self { keys, revoked })
    }
  }

  // ---------------------------------------------------------------------------
  // Generic SignedEnvelope<B> & shared signing/decoding helpers
  // ---------------------------------------------------------------------------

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
    let val: T = decode_postcard_with_limits(bytes, max_bytes, DEFAULT_MAX_POSTCARD_DEPTH).map_err(|e| match e {
      PostcardDecodeError::PayloadTooLarge { actual, max } => IntegrityError::LimitExceeded { kind: "postcard bytes", limit: max, actual },
      PostcardDecodeError::TrailingBytes { count } => IntegrityError::Serialization(format!("failed to decode {label} (unexpected {count} trailing byte(s))")),
      PostcardDecodeError::DepthExceeded { max } => IntegrityError::Serialization(format!("failed to decode {label}: nesting depth exceeded ({max})")),
      PostcardDecodeError::Postcard(postcard::Error::DeserializeBadEncoding) => IntegrityError::Serialization(format!("failed to decode {label} (invalid encoding or unexpected trailing byte)")),
      PostcardDecodeError::Postcard(other) => IntegrityError::Serialization(format!("failed to decode {label}: {other}")),
    })?;
    let v = get_version(&val);
    if v != expected_version {
      return Err(IntegrityError::Serialization(format!("unsupported {label} version {v} (expected {expected_version})")));
    }
    Ok(val)
  }

  /// Generic versioned ML-DSA-65 signed envelope whose postcard wire layout serializes
  /// `(version, key_id, body, signature)` inline with zero framing bytes around `body`.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct SignedEnvelope<B> {
    pub version: u16,
    pub key_id: Blake3Hash,
    pub body: B,
    pub signature: MlDsa65Signature,
  }

  impl<B> SignedEnvelope<B> {
    fn sign_with(sk: &MlDsa65SecretKey, version: u16, body: B, ctx: &[u8], deterministic: bool, digest_fn: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash) -> Result<Self, IntegrityError> {
      let key_id = sk.key_id();
      let digest = digest_fn(version, &key_id, &body);
      let signature = sign_digest(sk, &digest, ctx, deterministic)?;
      Ok(Self { version, key_id, body, signature })
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn sign(sk: &MlDsa65SecretKey, version: u16, body: B, ctx: &[u8], digest_fn: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash) -> Result<Self, IntegrityError> {
      Self::sign_with(sk, version, body, ctx, false, digest_fn)
    }

    pub fn sign_deterministic(sk: &MlDsa65SecretKey, version: u16, body: B, ctx: &[u8], digest_fn: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash) -> Result<Self, IntegrityError> {
      Self::sign_with(sk, version, body, ctx, true, digest_fn)
    }

    pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError>
    where
      B: Serialize,
    {
      encode_postcard(self).map_err(ser_err)
    }

    pub fn from_postcard(bytes: &[u8], expected_version: u16, label: &str) -> Result<Self, IntegrityError>
    where
      B: for<'de> Deserialize<'de>,
    {
      decode_versioned_postcard(bytes, expected_version, |e: &Self| e.version, label)
    }

    pub fn verify_with_key(&self, pk: &MlDsa65PublicKey, expected_version: u16, ctx: &[u8], digest_fn: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash) -> Result<(), IntegrityError> {
      if self.version != expected_version {
        return Err(IntegrityError::Serialization(format!("unsupported envelope version {} (expected {expected_version})", self.version)));
      }
      if self.key_id != pk.key_id() {
        return Err(IntegrityError::VerificationFailed);
      }
      let digest = digest_fn(self.version, &self.key_id, &self.body);
      pk.verify_strict(digest.as_bytes(), &self.signature, ctx)
    }

    pub fn verify_with_trust_store(&self, store: &TrustStore, expected_version: u16, ctx: &[u8], digest_fn: impl FnOnce(u16, &Blake3Hash, &B) -> Blake3Hash) -> Result<(), IntegrityError> {
      self.verify_with_key(store.resolve_key(&self.key_id)?, expected_version, ctx, digest_fn)
    }
  }

  /// Compact signer entry pairing an ML-DSA-65 `key_id` with its signature.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct SignatureEntry {
    pub key_id: Blake3Hash,
    pub signature: MlDsa65Signature,
  }

  /// Generic versioned multi-signature ML-DSA-65 envelope serialized with binary `postcard`.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct MultiSignedEnvelope<B> {
    pub version: u16,
    pub body: B,
    pub signatures: Vec<SignatureEntry>,
  }

  impl<B> MultiSignedEnvelope<B> {
    fn sign_with(sk: &MlDsa65SecretKey, version: u16, body: B, ctx: &[u8], deterministic: bool, digest_fn: impl FnOnce(u16, &B) -> Blake3Hash) -> Result<Self, IntegrityError> {
      let digest = digest_fn(version, &body);
      let signature = sign_digest(sk, &digest, ctx, deterministic)?;
      Ok(Self { version, body, signatures: vec![SignatureEntry { key_id: sk.key_id(), signature }] })
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn sign(sk: &MlDsa65SecretKey, version: u16, body: B, ctx: &[u8], digest_fn: impl FnOnce(u16, &B) -> Blake3Hash) -> Result<Self, IntegrityError> {
      Self::sign_with(sk, version, body, ctx, false, digest_fn)
    }

    pub fn sign_deterministic(sk: &MlDsa65SecretKey, version: u16, body: B, ctx: &[u8], digest_fn: impl FnOnce(u16, &B) -> Blake3Hash) -> Result<Self, IntegrityError> {
      Self::sign_with(sk, version, body, ctx, true, digest_fn)
    }

    fn cosign_with(&mut self, sk: &MlDsa65SecretKey, ctx: &[u8], deterministic: bool, digest_fn: impl FnOnce(u16, &B) -> Blake3Hash) -> Result<(), IntegrityError> {
      let digest = digest_fn(self.version, &self.body);
      let signature = sign_digest(sk, &digest, ctx, deterministic)?;
      self.signatures.push(SignatureEntry { key_id: sk.key_id(), signature });
      Ok(())
    }

    #[cfg(not(target_arch = "wasm32"))]
    pub fn cosign(&mut self, sk: &MlDsa65SecretKey, ctx: &[u8], digest_fn: impl FnOnce(u16, &B) -> Blake3Hash) -> Result<(), IntegrityError> {
      self.cosign_with(sk, ctx, false, digest_fn)
    }

    pub fn cosign_deterministic(&mut self, sk: &MlDsa65SecretKey, ctx: &[u8], digest_fn: impl FnOnce(u16, &B) -> Blake3Hash) -> Result<(), IntegrityError> {
      self.cosign_with(sk, ctx, true, digest_fn)
    }

    pub fn to_postcard(&self) -> Result<Vec<u8>, IntegrityError>
    where
      B: Serialize,
    {
      encode_postcard(self).map_err(ser_err)
    }

    pub fn from_postcard(bytes: &[u8], expected_version: u16, label: &str) -> Result<Self, IntegrityError>
    where
      B: for<'de> Deserialize<'de>,
    {
      decode_versioned_postcard(bytes, expected_version, |e: &Self| e.version, label)
    }

    pub fn verify_quorum(&self, store: &TrustStore, expected_version: u16, ctx: &[u8], threshold: u16, digest_fn: impl FnOnce(u16, &B) -> Blake3Hash) -> Result<usize, IntegrityError> {
      if self.version != expected_version {
        return Err(IntegrityError::Serialization(format!("unsupported envelope version {} (expected {expected_version})", self.version)));
      }
      let digest = digest_fn(self.version, &self.body);
      store.verify_quorum(&digest, ctx, &self.signatures, threshold)
    }
  }
}
